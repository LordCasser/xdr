use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;
use tokio_stream::wrappers::ReceiverStream;

pub use xdr_host_status_ipc as status_proto;
pub use xdr_proto::pb;
pub use xdr_safepath as safepath;
pub use xdr_spool::{priority, receipts, spool};

// 全 crate 的 eprintln! 走统一日志出口（见 runtime/log.rs）：同名宏按文本作用域盖住 std 的，调用点不用改。
// 必须定义在所有 mod 之前，后面声明的模块才看得见
macro_rules! eprintln {
    ($($arg:tt)*) => {
        $crate::log::line(format_args!($($arg)*))
    };
}

#[path = "runtime/delivery.rs"]
mod delivery;
#[path = "runtime/enroll.rs"]
mod enroll;
#[path = "runtime/health.rs"]
mod health;
#[path = "runtime/log.rs"]
mod log;
#[path = "runtime/process_identity.rs"]
mod process_identity;
#[path = "runtime/status.rs"]
mod status;
#[path = "runtime/stop.rs"]
mod stop;
#[path = "runtime/upgrade.rs"]
mod upgrade;

mod collector;
mod policy;
mod respond;

use pb::agent_service_client::AgentServiceClient;
use xdr_proto::http_client::HttpClient;
use xdr_proto::{
    ControlMode, DataSinkKind, HttpEnrollRequest, HttpEnrollResponse, HttpPollRequest,
    HttpPollResponse, OpenCommandError, OpenedOpenC2, PAYLOAD_TYPE_OPENC2_COMMAND,
    PAYLOAD_TYPE_POLICY_BUNDLE, PAYLOAD_TYPE_TRUST_ROTATION, POLICY_KIND_AGENT_CONFIG,
    POLICY_KIND_LSM, PolicyBundlePayload, PolicyScopeContext, ResourceMeta, TrustRotationSummary,
    TrustState, UpstreamMode,
};

fn host_scope_ctx<'a>(agent_id: &'a str, group: &'a str) -> PolicyScopeContext<'a> {
    PolicyScopeContext {
        agent_id,
        service_name: None,
        group: Some(group),
    }
}

fn default_server_endpoint() -> String {
    format!("{}://127.0.0.1:8081", "http")
}

fn non_empty_env_str(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn parse_community_id_seed(raw: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    trimmed.parse::<u16>().map_err(|_| {
        format!(
            "非法的 {} 值 {raw:?}（必须在 0..=65535 范围内）",
            xdr_proto::COMMUNITY_ID_SEED_ENV
        )
    })
}

fn validate_community_id_seed_env() -> Result<u16, String> {
    match std::env::var(xdr_proto::COMMUNITY_ID_SEED_ENV) {
        Ok(raw) => parse_community_id_seed(&raw),
        Err(std::env::VarError::NotPresent) => Ok(0),
        Err(_) => Err(format!(
            "{} 包含非法非 UTF-8 字符",
            xdr_proto::COMMUNITY_ID_SEED_ENV
        )),
    }
}

/// 并发安全的双层 TUF-lite 信任状态控制器：先原子持久化 `trust-state.json` 再提交内存状态，
/// 同步刷新 `Health` 中的 `rootTrustVersion` 与 `signerKeyEpoch`。
#[derive(Clone)]
struct TrustController {
    state: Arc<Mutex<TrustState>>,
}

impl TrustController {
    fn new(initial: TrustState) -> Self {
        Self {
            state: Arc::new(Mutex::new(initial)),
        }
    }

    fn snapshot(&self) -> TrustState {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 首次纯 TOFU 钉扎 `command_signer`（仅在本机无 `RootTrust` 且无已固定公钥时生效，绝不覆盖已有锚点）。
    async fn pin_tofu(
        &self,
        queue: &delivery::Queue,
        policy_ctl: &policy::PolicyController,
        offered: &[u8],
    ) {
        if offered.is_empty() {
            return;
        }
        let mut candidate = self.snapshot();
        if let Some(existing) = &candidate.command_signer {
            if existing.pubkey.as_slice() != offered {
                eprintln!("控制面给出的指令签名公钥与本机已固定公钥不同，只认本机固定的公钥");
            }
            return;
        }
        if candidate.root.is_some() {
            return;
        }
        match candidate.pin_tofu_command_signer(offered) {
            Ok(true) => {
                let to_save = candidate.clone();
                match delivery::access(queue, move |spool| {
                    let _fs_guard = policy::acquire_self_defense_fs_read();
                    spool.save_trust_state(&to_save)
                })
                .await
                {
                    Ok(()) => {
                        policy_ctl.refresh_self_defense_inodes_async().await;
                        let root_ver = candidate.root_version();
                        let epoch = candidate.command_key_epoch();
                        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = candidate;
                        queue.health.set_trust_posture(root_ver, epoch);
                        eprintln!("已完成纯 TOFU 指令签名公钥首次钉扎（key_epoch={epoch}）");
                    }
                    Err(err) => {
                        eprintln!("持久化 TOFU 指令签名公钥失败，拒绝启用未落盘公钥：{err}");
                    }
                }
            }
            Ok(false) => {}
            Err(err) => eprintln!("忽略无效的 TOFU 指令签名公钥：{err}"),
        }
    }

    /// 校验并原子提交 `online_rotate` 或 `root_recover` DSSE 信封：落盘成功立即刷新自保护 Inode 再更新内存。
    async fn apply_rotation(
        &self,
        env: &pb::DsseEnvelope,
        agent_id: &str,
        now_unix: i64,
        queue: &delivery::Queue,
        policy_ctl: &policy::PolicyController,
    ) -> Result<TrustRotationSummary, String> {
        let mut next = self.snapshot();
        let summary = next.apply_rotation(env, agent_id, now_unix)?;
        let to_save = next.clone();
        delivery::access(queue, move |spool| {
            let _fs_guard = policy::acquire_self_defense_fs_read();
            spool.save_trust_state(&to_save)
        })
        .await
        .map_err(|e| format!("持久化信任轮换状态 trust-state.json 失败：{e}"))?;
        policy_ctl.refresh_self_defense_inodes_async().await;
        *self.state.lock().unwrap_or_else(|e| e.into_inner()) = next;
        queue
            .health
            .set_trust_posture(summary.root_version, summary.command_key_epoch);
        Ok(summary)
    }
}

/// 在线热配置控制器（Desired-State Reconciliation）：
/// 支持通过已签名的 `APPLY_CONFIG` 或 DSSE `agent_config` 策略包在不断开控制流与数据面的前提下，
/// 原子验证配置语法与单调递增版本号、持久化新会话并唤醒主循环平滑热切换采集代次。
#[derive(Clone)]
struct HotConfig {
    desired: Arc<Mutex<Option<pb::RegisterResponse>>>,
    notify: Arc<Notify>,
}

impl HotConfig {
    fn new(initial: Option<pb::RegisterResponse>) -> Self {
        Self {
            desired: Arc::new(Mutex::new(initial)),
            notify: Arc::new(Notify::new()),
        }
    }

    fn snapshot(&self) -> Option<pb::RegisterResponse> {
        self.desired
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 确保会话包含当前 `agent_id`；保留本地已生效的高版本热配置不因重连回退。
    fn ensure_agent(&self, agent_id: &str) -> pb::RegisterResponse {
        let mut guard = self.desired.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(cur) if cur.agent_id == agent_id => cur.clone(),
            _ => {
                let fresh = pb::RegisterResponse {
                    agent_id: agent_id.to_string(),
                    ..Default::default()
                };
                *guard = Some(fresh.clone());
                fresh
            }
        }
    }

    async fn apply_config_json(
        &self,
        agent_id: &str,
        config_json: &str,
        config_version: u64,
        queue: &delivery::Queue,
        policy_ctl: &policy::PolicyController,
    ) -> Result<(u64, &'static str), String> {
        let parsed = collector::Config::parse_strict(config_json, config_version)?;

        let next_session = {
            let mut guard = self.desired.lock().unwrap_or_else(|e| e.into_inner());
            let current_version = guard.as_ref().map_or(0, |s| s.config_version);
            if current_version > 0 && config_version < current_version {
                return Err(format!(
                    "拒绝回退配置版本：当前版本 {current_version}，指令版本 {config_version}"
                ));
            }
            let effective_version = parsed.config_version.max(current_version);
            let mut updated = guard.clone().unwrap_or_else(|| pb::RegisterResponse {
                agent_id: agent_id.to_string(),
                ..Default::default()
            });
            updated.agent_id = agent_id.to_string();
            updated.config_json = config_json.to_string();
            updated.config_version = effective_version;
            *guard = Some(updated.clone());
            updated
        };

        let to_save = next_session.clone();
        delivery::access(queue, move |spool| {
            let _fs_guard = policy::acquire_self_defense_fs_read();
            spool.save_session(&to_save)
        })
        .await
        .map_err(|err| format!("持久化热配置失败：{err}"))?;
        policy_ctl.refresh_self_defense_inodes_async().await;

        respond::exec::set_allowed(parsed.allow_remote_exec);
        queue
            .health
            .set_config_posture(next_session.config_version, parsed.coexistence_mode());
        self.notify.notify_one();
        Ok((next_session.config_version, parsed.coexistence_mode()))
    }

    /// 校验并应用 DSSE `agent_config` 策略包（`application/vnd.xdr.policy-bundle.v1+json`）。
    async fn apply_signed_bundle(
        &self,
        env: &pb::DsseEnvelope,
        trust: &TrustState,
        agent_id: &str,
        group: &str,
        queue: &delivery::Queue,
        policy_ctl: &policy::PolicyController,
    ) -> Result<(u64, &'static str), String> {
        let bundle = trust.verify_policy_bundle_with_context(
            env,
            host_scope_ctx(agent_id, group),
            POLICY_KIND_AGENT_CONFIG,
        )?;
        self.apply_config_json(
            agent_id,
            &bundle.raw_policy,
            bundle.policy_version,
            queue,
            policy_ctl,
        )
        .await
    }

    /// 注册/轮询响应携带的 DSSE 配置包追平：仅当版本严格高于当前版本或本地尚无配置时应用。
    async fn sync_signed_bundle(
        &self,
        env: &pb::DsseEnvelope,
        trust: &TrustState,
        agent_id: &str,
        group: &str,
        queue: &delivery::Queue,
        policy_ctl: &policy::PolicyController,
    ) {
        let bundle = match trust.verify_policy_bundle_with_context(
            env,
            host_scope_ctx(agent_id, group),
            POLICY_KIND_AGENT_CONFIG,
        ) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("拒绝未通过 DSSE 验签的采集配置包：{e}");
                return;
            }
        };
        let cur = self.snapshot().map_or(0, |s| s.config_version);
        if cur > 0 && bundle.policy_version <= cur {
            return;
        }
        if let Err(e) = self
            .apply_config_json(
                agent_id,
                &bundle.raw_policy,
                bundle.policy_version,
                queue,
                policy_ctl,
            )
            .await
        {
            eprintln!("采集配置包未生效（保持当前运行配置）：{e}");
        }
    }

    /// 执行已验签的 `APPLY_CONFIG` 指令：优先验签 `dsse_bundle`，未单独委派 `policy_signer` 时允许应用内联配置。
    async fn apply_command(
        &self,
        agent_id: &str,
        group: &str,
        cmd: &pb::Command,
        trust: &TrustState,
        queue: &delivery::Queue,
        policy_ctl: &policy::PolicyController,
    ) -> pb::CommandResult {
        let applied = if let Some(ref bundle_env) = cmd.dsse_bundle {
            self.apply_signed_bundle(bundle_env, trust, agent_id, group, queue, policy_ctl)
                .await
        } else if trust.policy_signer.is_some() {
            Err(
                "本机已委派独立 policy_signer，APPLY_CONFIG 必须附带 agent_config DSSE 策略包"
                    .into(),
            )
        } else {
            self.apply_config_json(
                agent_id,
                &cmd.config_json,
                cmd.config_version,
                queue,
                policy_ctl,
            )
            .await
        };

        match applied {
            Ok((ver, mode)) => {
                let mut outcome = respond::Outcome::ok(format!(
                    "已在线应用热配置（版本 {ver}，运行模式 {mode}）"
                ));
                outcome.applied_config_version = ver;
                respond::into_result(agent_id, &cmd.id, outcome)
            }
            Err(err) => respond::into_result(agent_id, &cmd.id, respond::Outcome::failed(err)),
        }
    }
}

fn apply_policy_command(
    agent_id: &str,
    group: &str,
    cmd: &pb::Command,
    policy_ctl: &policy::PolicyController,
    trust: &TrustState,
    health: &health::Health,
) -> pb::CommandResult {
    let applied = if let Some(ref bundle_env) = cmd.dsse_bundle {
        policy_ctl.apply_signed_bundle(bundle_env, trust, agent_id, group, health)
    } else if trust.policy_signer.is_some() {
        Err("本机已委派独立 policy_signer，APPLY_POLICY 必须附带 lsm_policy DSSE 策略包".into())
    } else {
        policy_ctl.apply_inline_in_memory(&cmd.policy_json, cmd.policy_version, health)
    };

    match applied {
        Ok(summary) => {
            let detail = match &summary.degrade_reason {
                Some(reason) => format!(
                    "已验证并生效 LSM 策略版本 {}（{} 条规则），当前宿主机降级为 {}：{}",
                    summary.version, summary.active_rules, summary.effective_mode, reason
                ),
                None => format!(
                    "已在内核双槽原子激活 LSM 策略版本 {}（模式 {}，{} 条规则 / {} 条子句）",
                    summary.version,
                    summary.effective_mode,
                    summary.active_rules,
                    summary.active_clauses
                ),
            };
            let mut outcome = respond::Outcome::ok(detail);
            outcome.applied_policy_version = summary.version;
            outcome.protection_mode = summary.effective_mode.to_string();
            respond::into_result(agent_id, &cmd.id, outcome)
        }
        Err(err) => respond::into_result(agent_id, &cmd.id, respond::Outcome::failed(err)),
    }
}

async fn apply_rotate_trust_command(
    agent_id: &str,
    cmd: &pb::Command,
    trust: &TrustController,
    policy_ctl: &policy::PolicyController,
    queue: &delivery::Queue,
) -> pb::CommandResult {
    let Some(ref rotation_env) = cmd.dsse_bundle else {
        return respond::into_result(
            agent_id,
            &cmd.id,
            respond::Outcome::failed("ROTATE_TRUST 缺少 DSSE 轮换信封"),
        );
    };
    let now = match unix_secs(std::time::SystemTime::now()) {
        Ok(n) => n,
        Err(err) => {
            return respond::into_result(agent_id, &cmd.id, respond::Outcome::failed(err));
        }
    };
    match trust
        .apply_rotation(rotation_env, agent_id, now, queue, policy_ctl)
        .await
    {
        Ok(summary) => respond::into_result(
            agent_id,
            &cmd.id,
            respond::Outcome::ok(format!(
                "已完成信任轮换（mode={:?}，root_version={}，command_key_epoch={}，updated_roles={:?}）",
                summary.mode,
                summary.root_version,
                summary.command_key_epoch,
                summary.updated_roles
            )),
        ),
        Err(err) => respond::into_result(agent_id, &cmd.id, respond::Outcome::failed(err)),
    }
}

fn load_bootstrap_root_trust_json() -> Result<Option<String>, String> {
    if let Some(inline) = non_empty_env_str(xdr_proto::ROOT_TRUST_JSON_ENV) {
        return Ok(Some(inline));
    }
    if let Some(path) = non_empty_env_str(xdr_proto::ROOT_TRUST_PATH_ENV) {
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("读取根信任配置文件 {path:?} 失败：{e}"))?;
        return Ok(Some(text));
    }
    if let Some(embedded) = option_env!("XDR_ROOT_TRUST_JSON") {
        let trimmed = embedded.trim();
        if !trimmed.is_empty() {
            return Ok(Some(trimmed.to_string()));
        }
    }
    Ok(None)
}

/// 初始化 `ControlMode::Static` 本地静态会话：复用或生成稳定 UUID `agent_id`，严格解析可选静态配置并持久化。
async fn init_static_session(
    queue: &delivery::Queue,
    policy_ctl: &policy::PolicyController,
    cached: Option<pb::RegisterResponse>,
    static_config_path: Option<&Path>,
) -> Result<pb::RegisterResponse, String> {
    let agent_id = cached
        .as_ref()
        .map(|s| s.agent_id.clone())
        .filter(|id| xdr_proto::is_canonical_non_nil_uuid(id))
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

    let (config_json, config_version) = match static_config_path {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("读取静态采集配置文件 {} 失败：{e}", path.display()))?;
            let parsed = collector::Config::parse_strict(&text, 0)?;
            (text, parsed.config_version)
        }
        None => cached
            .as_ref()
            .map(|s| (s.config_json.clone(), s.config_version))
            .unwrap_or_default(),
    };

    let session = pb::RegisterResponse {
        agent_id,
        config_json,
        config_version,
        ..Default::default()
    };
    let to_save = session.clone();
    delivery::access(queue, move |spool| {
        let _fs_guard = policy::acquire_self_defense_fs_read();
        spool.save_session(&to_save)
    })
    .await
    .map_err(|e| format!("持久化静态会话失败：{e}"))?;
    policy_ctl.refresh_self_defense_inodes_async().await;
    Ok(session)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["version"] => println!("{}", env!("CARGO_PKG_VERSION")),
        ["status"] => std::process::exit(status::print(false)),
        ["status", "--brief"] => std::process::exit(status::print(true)),
        ["uninstall-check"] => std::process::exit(respond::uninstall::check()),
        ["enroll-request", dir] => match enroll::request(dir.as_ref()) {
            Ok(json) => println!("{json}"),
            Err(e) => exit(&format!("生成接入请求失败：{e}")),
        },
        ["enroll-apply", dir] => {
            if let Err(e) = enroll::apply(dir.as_ref(), std::io::stdin()) {
                exit(&format!("写入接入配置失败：{e}"));
            }
        }
        _ => {
            #[cfg(windows)]
            log::to_file();
            eprintln!(
                "xdr-agent {} 启动，程序哈希 {}",
                env!("CARGO_PKG_VERSION"),
                upgrade::self_sha256().get(..12).unwrap_or("未知")
            );
            enroll::load_env_file(&enroll::default_env_file());
            agent();
        }
    }
}

fn exit(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(1)
}

#[tokio::main]
async fn agent() {
    // 1. 严格解析三正交运行模式、探针分组、零事件保活周期与 Community ID 种子：任何非法配置启动即 fail-closed 退出
    let upstream_mode = UpstreamMode::from_env().unwrap_or_else(|err| exit(&err));
    let control_mode = ControlMode::from_env().unwrap_or_else(|err| exit(&err));
    let data_sink = DataSinkKind::from_env(control_mode).unwrap_or_else(|err| exit(&err));
    let explicit_group = xdr_proto::group_from_env().unwrap_or_else(|err| exit(&err));
    let effective_group = explicit_group
        .clone()
        .unwrap_or_else(|| xdr_proto::DEFAULT_GROUP.to_string());
    let keepalive_interval_secs =
        xdr_proto::keepalive_interval_secs_from_env().unwrap_or_else(|err| exit(&err));
    let _community_id_seed = validate_community_id_seed_env().unwrap_or_else(|err| exit(&err));

    // 2. 解析控制面与数据面独立端点
    let control_endpoint = match control_mode {
        ControlMode::Grpc => Some(
            xdr_proto::topology::control_endpoint_from_env()
                .unwrap_or_else(default_server_endpoint),
        ),
        ControlMode::HttpsJson => Some(
            xdr_proto::topology::control_endpoint_from_env().unwrap_or_else(|| {
                exit("https-json 控制模式必须配置 XDR_CONTROL_ENDPOINT 或 XDR_SERVER")
            }),
        ),
        ControlMode::Static => None,
    };
    let otlp_endpoint = xdr_proto::topology::otlp_endpoint_from_env()
        .or_else(|| (control_mode == ControlMode::Grpc).then(default_server_endpoint));
    let jsonl_path = non_empty_env_str(xdr_proto::JSONL_PATH_ENV);

    let health = health::Health::new();
    health.set_upstream_mode(upstream_mode.as_str());
    health.set_control_mode(control_mode.as_str());
    health.set_data_sink(data_sink.as_str());

    let spool_scope = control_endpoint
        .as_deref()
        .or(otlp_endpoint.as_deref())
        .unwrap_or("static");
    let queue = delivery::open(spool_scope, health)
        .unwrap_or_else(|err| exit(&format!("无法打开本地事件缓存：{err}")));

    // 3. 加载并原子收敛双层 TUF-lite 信任状态（trust-state.json 损坏或冲突即 fail-closed）
    let trust_state_path = delivery::access(&queue, |spool| Ok(spool.trust_state_path()))
        .await
        .unwrap_or_else(|err| exit(&format!("无法获取信任状态路径：{err}")));
    let mut trust_state = delivery::access(&queue, |spool| spool.trust_state())
        .await
        .unwrap_or_else(|err| exit(&format!("无法加载本机信任状态 trust-state.json：{err}")));
    match load_bootstrap_root_trust_json() {
        Ok(Some(root_json)) => {
            let before = trust_state.clone();
            if let Err(err) = trust_state.apply_root_config_json(&root_json) {
                exit(&format!("加载静态离线根信任配置失败：{err}"));
            }
            if trust_state != before {
                let to_save = trust_state.clone();
                delivery::access(&queue, move |spool| {
                    let _fs_guard = policy::acquire_self_defense_fs_read();
                    spool.save_trust_state(&to_save)
                })
                .await
                .unwrap_or_else(|err| exit(&format!("持久化离线根信任配置失败：{err}")));
            }
        }
        Ok(None) => {}
        Err(err) => exit(&err),
    }
    queue
        .health
        .set_trust_posture(trust_state.root_version(), trust_state.command_key_epoch());
    let trust = TrustController::new(trust_state);

    // 4. 恢复本地缓存身份并在任何网络连接前强制复验与加载持久化内核 LSM 策略（消除冷启动空窗）
    let cached = delivery::access(&queue, |spool| spool.session())
        .await
        .unwrap_or_else(|err| exit(&format!("无法恢复注册身份：{err}")));
    let cached_agent_id = cached.as_ref().map(|s| s.agent_id.clone());

    let policy_ctl = policy::PolicyController::new();
    policy_ctl.set_trust_state_path(trust_state_path);
    policy_ctl.restore_on_boot(
        &trust.snapshot(),
        cached_agent_id.as_deref(),
        &effective_group,
        control_mode,
        &queue.health,
    );
    #[cfg(all(target_os = "linux", feature = "execblock"))]
    {
        respond::execblock_linux::restore();
        queue
            .health
            .set_ima_exec_block_available(respond::execblock_linux::probe_ima_available());
    }
    status::provision();
    respond::netblock::restore();
    respond::restore_isolation();
    let initial_isolated = tokio::task::spawn_blocking(respond::host_isolation_state)
        .await
        .ok()
        .flatten()
        .unwrap_or(false);
    queue.health.set_host_isolated(initial_isolated);
    policy_ctl.refresh_self_defense_inodes_async().await;
    tokio::spawn(status::serve(queue.health.clone()));

    // 5. 构造独立于控制面的数据面导出器（otlp-grpc / otlp-http / jsonl）
    let resource_meta = ResourceMeta {
        agent_id: cached_agent_id.clone().unwrap_or_default(),
        hostname: xdr_proto::resolve_effective_hostname(None),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        service_name: "xdr-agent".into(),
        service_version: env!("CARGO_PKG_VERSION").into(),
        upstream_mode: upstream_mode.as_str().into(),
        probe_layer: "host".into(),
        extra_attributes: Vec::new(),
    };
    let mut exporter = delivery::DataExporter::from_config(
        data_sink,
        resource_meta,
        otlp_endpoint.as_deref(),
        jsonl_path.as_deref(),
    )
    .unwrap_or_else(|err| exit(&format!("无法初始化数据面导出器：{err}")));

    eprintln!(
        "运行拓扑：upstream={} control={} data_sink={} root_version={} key_epoch={}",
        upstream_mode.as_str(),
        control_mode.as_str(),
        data_sink.as_str(),
        trust.snapshot().root_version(),
        trust.snapshot().command_key_epoch()
    );

    // 6. 按控制面模式分派主循环
    match control_mode {
        ControlMode::Static => {
            run_static_mode(
                &queue,
                &policy_ctl,
                cached,
                &mut exporter,
                keepalive_interval_secs,
            )
            .await;
        }
        ControlMode::Grpc => {
            let ep = control_endpoint.expect("gRPC 控制面端点已解析");
            run_grpc_mode(
                &ep,
                &queue,
                cached,
                explicit_group.as_deref(),
                &effective_group,
                policy_ctl,
                trust,
                &mut exporter,
                keepalive_interval_secs,
            )
            .await;
        }
        ControlMode::HttpsJson => {
            let ep = control_endpoint.expect("HTTPS-JSON 控制面端点已解析");
            run_https_json_mode(
                &ep,
                &queue,
                cached,
                explicit_group.as_deref(),
                &effective_group,
                policy_ctl,
                trust,
                &mut exporter,
                keepalive_interval_secs,
            )
            .await;
        }
    }
}

async fn run_static_mode(
    queue: &delivery::Queue,
    policy_ctl: &policy::PolicyController,
    cached: Option<pb::RegisterResponse>,
    exporter: &mut delivery::DataExporter,
    keepalive_interval_secs: u64,
) -> ! {
    let static_cfg_path = non_empty_env_str(xdr_proto::STATIC_CONFIG_PATH_ENV).map(PathBuf::from);
    let session = init_static_session(queue, policy_ctl, cached, static_cfg_path.as_deref())
        .await
        .unwrap_or_else(|err| exit(&err));
    eprintln!("静态模式就绪：本机身份 {}", session.agent_id);
    exporter.set_agent_id(&session.agent_id);
    let mut collector_task = Some(start_collection(queue, session.clone()));
    let stopping = stop::signal();
    tokio::pin!(stopping);

    let received = {
        let transfer =
            delivery::upload(queue, exporter, &session.agent_id, keepalive_interval_secs);
        tokio::pin!(transfer);
        tokio::select! {
            received = &mut stopping => received,
            _ = &mut transfer => unreachable!("upload 循环持续运行直至收到停止信号"),
        }
    };
    finish(
        queue,
        collector_task.take(),
        None,
        Some((exporter, &session.agent_id)),
        Some(received),
        0,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_grpc_mode(
    control_endpoint: &str,
    queue: &delivery::Queue,
    cached: Option<pb::RegisterResponse>,
    explicit_group: Option<&str>,
    effective_group: &str,
    policy_ctl: policy::PolicyController,
    trust: TrustController,
    exporter: &mut delivery::DataExporter,
    keepalive_interval_secs: u64,
) -> ! {
    let mut identity = cached.as_ref().map(|session| session.agent_id.clone());
    let hot_config = HotConfig::new(cached.clone());
    let mut collector_task = cached.map(|session| start_collection(queue, session));
    let stopping = stop::signal();
    tokio::pin!(stopping);

    loop {
        refresh_collection(queue, &hot_config, &policy_ctl, &mut collector_task).await;
        let registration = tokio::select! {
            result = register(control_endpoint, explicit_group) => result,
            received = &mut stopping => {
                let id_ref = identity.as_deref();
                let exp = id_ref.map(|id| (exporter, id));
                finish(queue, collector_task.take(), None, exp, Some(received), 0).await;
            }
        };
        match registration {
            Ok((mut client, raw_session)) => {
                let agent_id = raw_session.agent_id.clone();
                if !xdr_proto::is_canonical_non_nil_uuid(&agent_id) {
                    eprintln!(
                        "服务端返回非规范小写非零 UUID 的 agent_id {:?}，5 秒后重试",
                        agent_id
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                        received = &mut stopping => {
                            let id_ref = identity.as_deref();
                            let exp = id_ref.map(|id| (exporter, id));
                            finish(queue, collector_task.take(), None, exp, Some(received), 0).await;
                        }
                    }
                    continue;
                }
                if identity.as_ref().is_some_and(|id| id != &agent_id) {
                    let retired = delivery::access(queue, |spool| {
                        let _fs_guard = policy::acquire_self_defense_fs_read();
                        spool.retire_identity()
                    })
                    .await;
                    exit(&format!(
                        "服务端注册身份已变化（{} → {}），旧身份缓存移入隔离区：{retired:?}；重启后以新身份运行",
                        identity.as_deref().unwrap_or_default(),
                        agent_id
                    ));
                }

                // 严格按信任顺序处理注册响应：1) TOFU 钉扎 -> 2) 信任轮换/根恢复 -> 3) 配置包 -> 4) 策略包 -> 5) 升级清单
                trust
                    .pin_tofu(queue, &policy_ctl, &raw_session.command_signer)
                    .await;
                if let Some(ref rot_env) = raw_session.trust_rotation_dsse
                    && let Ok(now) = unix_secs(std::time::SystemTime::now())
                {
                    match trust
                        .apply_rotation(rot_env, &agent_id, now, queue, &policy_ctl)
                        .await
                    {
                        Ok(s) => eprintln!(
                            "注册期已应用信任轮换（{:?}，root_version={}，command_key_epoch={}）",
                            s.mode, s.root_version, s.command_key_epoch
                        ),
                        Err(e) => eprintln!("注册期拒绝无效信任轮换包：{e}"),
                    }
                }

                let trust_snap = trust.snapshot();
                if let Some(ref cfg_env) = raw_session.config_bundle_dsse {
                    hot_config
                        .sync_signed_bundle(
                            cfg_env,
                            &trust_snap,
                            &agent_id,
                            effective_group,
                            queue,
                            &policy_ctl,
                        )
                        .await;
                }
                if let Some(ref pol_env) = raw_session.policy_bundle_dsse {
                    policy_ctl.sync_policy_bundle(
                        pol_env,
                        &trust_snap,
                        &agent_id,
                        effective_group,
                        &queue.health,
                    );
                }

                let session = hot_config.ensure_agent(&agent_id);
                eprintln!("已注册（gRPC 控制面）：{agent_id}");

                if identity.is_none() {
                    let current_id = agent_id.clone();
                    let stale = delivery::access(queue, move |spool| {
                        Ok(spool
                            .front()?
                            .is_some_and(|b| b.events.iter().any(|e| e.agent_id != current_id)))
                    })
                    .await
                    .unwrap_or(false);
                    if stale {
                        let retired = delivery::access(queue, |spool| {
                            let _fs_guard = policy::acquire_self_defense_fs_read();
                            spool.retire_identity()
                        })
                        .await;
                        eprintln!("检测到残留旧身份缓存，已移入隔离区：{retired:?}");
                    }
                    let snapshot = session.clone();
                    delivery::access(queue, move |spool| {
                        let _fs_guard = policy::acquire_self_defense_fs_read();
                        spool.save_session(&snapshot)
                    })
                    .await
                    .unwrap_or_else(|err| exit(&format!("无法保存注册身份：{err}")));
                    policy_ctl.refresh_self_defense_inodes_async().await;
                    identity = Some(agent_id.clone());
                    collector_task = Some(start_collection(queue, session.clone()));
                }

                if let Some(ref rel_env) = raw_session.release_manifest_dsse
                    && upgrade::needs_upgrade(&trust.snapshot(), rel_env).is_some()
                {
                    eprintln!("检测到经校验的新版发布清单，开始自动升级");
                    let trust_for_upg = trust.snapshot();
                    let result = tokio::select! {
                        result = tokio::time::timeout(
                            Duration::from_secs(120),
                            upgrade::apply_grpc(&mut client, &trust_for_upg, rel_env),
                        ) => Ok(result),
                        received = &mut stopping => Err(received),
                    };
                    match result {
                        Ok(Ok(Ok(true))) => {
                            finish(
                                queue,
                                collector_task.take(),
                                Some((client, agent_id.clone())),
                                Some((exporter, &agent_id)),
                                None,
                                upgrade::EXIT_UPGRADED,
                            )
                            .await
                        }
                        Ok(Ok(Ok(false))) => {}
                        Ok(Ok(Err(err))) => eprintln!("自动升级失败，继续运行当前版本：{err}"),
                        Ok(Err(err)) => eprintln!("自动升级下载超时，继续运行当前版本：{err}"),
                        Err(received) => {
                            finish(
                                queue,
                                collector_task.take(),
                                Some((client, agent_id.clone())),
                                Some((exporter, &agent_id)),
                                Some(received),
                                0,
                            )
                            .await
                        }
                    }
                }

                exporter.set_agent_id(&agent_id);
                let mut commands = tokio::spawn(command_loop(
                    client.clone(),
                    agent_id.clone(),
                    explicit_group.map(str::to_string),
                    effective_group.to_string(),
                    hot_config.clone(),
                    policy_ctl.clone(),
                    trust.clone(),
                    queue.clone(),
                ));
                let reporting = tokio::spawn(health::report(
                    client.clone(),
                    agent_id.clone(),
                    queue.health.clone(),
                    delivery::keepalive_effective_interval(keepalive_interval_secs, &agent_id),
                ));
                reconcile_collector_stop(&hot_config, &mut collector_task);

                let stop_requested = {
                    let transfer =
                        delivery::upload(queue, exporter, &agent_id, keepalive_interval_secs);
                    tokio::pin!(transfer);
                    loop {
                        tokio::select! {
                            received = &mut stopping => break Some(received),
                            _ = &mut transfer => break None,
                            _ = &mut commands => break None,
                            _ = hot_config.notify.notified() => {
                                reconcile_collector_stop(&hot_config, &mut collector_task);
                            }
                            _ = tokio::time::sleep(Duration::from_millis(250)) => {
                                reconcile_collector_stop(&hot_config, &mut collector_task);
                                refresh_collection(queue, &hot_config, &policy_ctl, &mut collector_task).await;
                            }
                        }
                    }
                };
                commands.abort();
                reporting.abort();
                if let Some(received) = stop_requested {
                    finish(
                        queue,
                        collector_task.take(),
                        Some((client, agent_id.clone())),
                        Some((exporter, &agent_id)),
                        Some(received),
                        0,
                    )
                    .await;
                }
            }
            Err(err) => eprintln!("gRPC 控制面连接失败，采集缓存继续，5 秒后重试：{err}"),
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(5)) => {},
            received = &mut stopping => {
                let id_ref = identity.as_deref();
                let exp = id_ref.map(|id| (exporter, id));
                finish(queue, collector_task.take(), None, exp, Some(received), 0).await;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_https_json_mode(
    control_endpoint: &str,
    queue: &delivery::Queue,
    cached: Option<pb::RegisterResponse>,
    explicit_group: Option<&str>,
    effective_group: &str,
    policy_ctl: policy::PolicyController,
    trust: TrustController,
    exporter: &mut delivery::DataExporter,
    keepalive_interval_secs: u64,
) -> ! {
    let http_client = HttpClient::from_env()
        .unwrap_or_else(|err| exit(&format!("无法初始化 HTTPS-JSON 控制面客户端：{err}")));
    let mut identity = cached.as_ref().map(|session| session.agent_id.clone());
    let hot_config = HotConfig::new(cached.clone());
    let mut collector_task = cached.map(|session| start_collection(queue, session));
    let stopping = stop::signal();
    tokio::pin!(stopping);

    loop {
        refresh_collection(queue, &hot_config, &policy_ctl, &mut collector_task).await;
        let enrolled = tokio::select! {
            res = https_json_enroll(
                &http_client,
                control_endpoint,
                identity.as_deref(),
                explicit_group,
                &hot_config,
                &policy_ctl,
                &trust,
                queue,
            ) => res,
            received = &mut stopping => {
                let id_ref = identity.as_deref();
                let exp = id_ref.map(|id| (exporter, id));
                finish(queue, collector_task.take(), None, exp, Some(received), 0).await;
            }
        };

        let (agent_id, initial_poll_secs, pending_upgrade) = match enrolled {
            Ok(outcome) => outcome,
            Err(err) => {
                eprintln!("HTTPS-JSON 接入失败，采集缓存继续，5 秒后重试：{err}");
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {},
                    received = &mut stopping => {
                        let id_ref = identity.as_deref();
                        let exp = id_ref.map(|id| (exporter, id));
                        finish(queue, collector_task.take(), None, exp, Some(received), 0).await;
                    }
                }
                continue;
            }
        };

        if identity.as_ref().is_some_and(|id| id != &agent_id) {
            let retired = delivery::access(queue, |spool| {
                let _fs_guard = policy::acquire_self_defense_fs_read();
                spool.retire_identity()
            })
            .await;
            exit(&format!(
                "HTTPS-JSON 控制面注册身份已变化（{} → {}），旧身份缓存移入隔离区：{retired:?}；重启后以新身份运行",
                identity.as_deref().unwrap_or_default(),
                agent_id
            ));
        }

        let session = hot_config.ensure_agent(&agent_id);
        if identity.is_none() {
            let current_id = agent_id.clone();
            let stale = delivery::access(queue, move |spool| {
                Ok(spool
                    .front()?
                    .is_some_and(|b| b.events.iter().any(|e| e.agent_id != current_id)))
            })
            .await
            .unwrap_or(false);
            if stale {
                let retired = delivery::access(queue, |spool| {
                    let _fs_guard = policy::acquire_self_defense_fs_read();
                    spool.retire_identity()
                })
                .await;
                eprintln!("检测到残留旧身份缓存，已移入隔离区：{retired:?}");
            }
            let snapshot = session.clone();
            delivery::access(queue, move |spool| {
                let _fs_guard = policy::acquire_self_defense_fs_read();
                spool.save_session(&snapshot)
            })
            .await
            .unwrap_or_else(|err| exit(&format!("无法保存注册身份：{err}")));
            policy_ctl.refresh_self_defense_inodes_async().await;
            identity = Some(agent_id.clone());
            collector_task = Some(start_collection(queue, session.clone()));
        }

        if let Some(rel_env) = pending_upgrade
            && upgrade::needs_upgrade(&trust.snapshot(), &rel_env).is_some()
        {
            let trust_snap = trust.snapshot();
            let res = tokio::select! {
                res = tokio::time::timeout(
                    Duration::from_secs(120),
                    upgrade::apply_http(&http_client, &trust_snap, &rel_env),
                ) => Ok(res),
                received = &mut stopping => Err(received),
            };
            match res {
                Ok(Ok(Ok(true))) => {
                    finish(
                        queue,
                        collector_task.take(),
                        None,
                        Some((exporter, &agent_id)),
                        None,
                        upgrade::EXIT_UPGRADED,
                    )
                    .await
                }
                Ok(Ok(Ok(false))) => {}
                Ok(Ok(Err(err))) => eprintln!("HTTPS-JSON 自动升级失败，继续运行：{err}"),
                Ok(Err(err)) => eprintln!("HTTPS-JSON 自动升级超时，继续运行：{err}"),
                Err(received) => {
                    finish(
                        queue,
                        collector_task.take(),
                        None,
                        Some((exporter, &agent_id)),
                        Some(received),
                        0,
                    )
                    .await
                }
            }
        }

        exporter.set_agent_id(&agent_id);
        reconcile_collector_stop(&hot_config, &mut collector_task);

        let ctx = DispatchCtx {
            agent_id: agent_id.clone(),
            group: effective_group.to_string(),
            hot_config: hot_config.clone(),
            policy_ctl: policy_ctl.clone(),
            trust: trust.clone(),
            queue: queue.clone(),
            async_slots: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_ASYNC_CMDS)),
            stream_tx: None,
        };
        let mut poll_task = tokio::spawn(https_json_control_loop(
            http_client.clone(),
            control_endpoint.to_string(),
            ctx,
            initial_poll_secs,
            keepalive_interval_secs,
        ));

        let loop_exit = {
            let transfer = delivery::upload(queue, exporter, &agent_id, keepalive_interval_secs);
            tokio::pin!(transfer);
            loop {
                tokio::select! {
                    received = &mut stopping => break HttpLoopExit::Stop(received),
                    _ = &mut transfer => break HttpLoopExit::Restart,
                    res = &mut poll_task => match res {
                        Ok(Some(rel_env)) => break HttpLoopExit::Upgrade(rel_env),
                        _ => break HttpLoopExit::Restart,
                    },
                    _ = hot_config.notify.notified() => {
                        reconcile_collector_stop(&hot_config, &mut collector_task);
                    }
                    _ = tokio::time::sleep(Duration::from_millis(250)) => {
                        reconcile_collector_stop(&hot_config, &mut collector_task);
                        refresh_collection(queue, &hot_config, &policy_ctl, &mut collector_task).await;
                    }
                }
            }
        };
        poll_task.abort();

        match loop_exit {
            HttpLoopExit::Stop(received) => {
                finish(
                    queue,
                    collector_task.take(),
                    None,
                    Some((exporter, &agent_id)),
                    Some(received),
                    0,
                )
                .await;
            }
            HttpLoopExit::Upgrade(rel_env) => {
                let trust_snap = trust.snapshot();
                let res = tokio::select! {
                    res = tokio::time::timeout(
                        Duration::from_secs(120),
                        upgrade::apply_http(&http_client, &trust_snap, &rel_env),
                    ) => Ok(res),
                    received = &mut stopping => Err(received),
                };
                match res {
                    Ok(Ok(Ok(true))) => {
                        finish(
                            queue,
                            collector_task.take(),
                            None,
                            Some((exporter, &agent_id)),
                            None,
                            upgrade::EXIT_UPGRADED,
                        )
                        .await
                    }
                    Ok(Ok(Ok(false))) => {}
                    Ok(Ok(Err(err))) => eprintln!("HTTPS-JSON 自动升级失败，继续运行：{err}"),
                    Ok(Err(err)) => eprintln!("HTTPS-JSON 自动升级超时，继续运行：{err}"),
                    Err(received) => {
                        finish(
                            queue,
                            collector_task.take(),
                            None,
                            Some((exporter, &agent_id)),
                            Some(received),
                            0,
                        )
                        .await
                    }
                }
            }
            HttpLoopExit::Restart => {}
        }
    }
}

enum HttpLoopExit {
    Stop(stop::Received),
    Upgrade(pb::DsseEnvelope),
    Restart,
}

enum PollOutcome {
    Continue { next_poll_secs: u64 },
    UpgradePending(pb::DsseEnvelope),
}

#[allow(clippy::too_many_arguments)]
async fn https_json_enroll(
    http_client: &HttpClient,
    control_endpoint: &str,
    cached_agent_id: Option<&str>,
    explicit_group: Option<&str>,
    hot_config: &HotConfig,
    policy_ctl: &policy::PolicyController,
    trust: &TrustController,
    queue: &delivery::Queue,
) -> Result<(String, u64, Option<pb::DsseEnvelope>), String> {
    let effective_group = explicit_group.unwrap_or(xdr_proto::DEFAULT_GROUP);
    let url = delivery::join_control_path(control_endpoint, "/v1/xdr/enroll");
    let mut labels = std::collections::BTreeMap::new();
    if let Some(group) = explicit_group {
        labels.insert("group".to_string(), group.to_string());
    }
    let req = HttpEnrollRequest {
        hostname: xdr_proto::resolve_effective_hostname(None),
        os: std::env::consts::OS.into(),
        ip_addrs: local_ips(),
        agent_version: env!("CARGO_PKG_VERSION").into(),
        arch: std::env::consts::ARCH.into(),
        binary_sha256: upgrade::self_sha256().into(),
        probe_layer: "host".into(),
        labels,
        ..Default::default()
    };
    let encoded = serde_json::to_vec(&req).map_err(|e| format!("序列化 enroll 请求失败：{e}"))?;
    let resp = http_client
        .post_bytes(&url, "application/json", encoded, Duration::from_secs(30))
        .await?;

    // 允许只实现 /v1/xdr/{poll,receipts} 的极简控制面复用本地已缓存的规范 UUID agent_id
    if matches!(resp.status, 404 | 405)
        && let Some(id) = cached_agent_id.filter(|id| xdr_proto::is_canonical_non_nil_uuid(id))
    {
        eprintln!("HTTPS-JSON 控制面未提供 /v1/xdr/enroll，沿用已缓存身份 {id} 进入轮询");
        return Ok((id.to_string(), 15, None));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("POST /v1/xdr/enroll 返回状态码 {}", resp.status));
    }
    let parsed: HttpEnrollResponse =
        serde_json::from_slice(&resp.body).map_err(|e| format!("解析 enroll 响应失败：{e}"))?;
    if !xdr_proto::is_canonical_non_nil_uuid(&parsed.agent_id) {
        return Err(format!(
            "enroll 返回非规范小写非零 UUID agent_id {:?}",
            parsed.agent_id
        ));
    }
    queue.health.touch_contact();

    if let Some(ref hex_pk) = parsed.command_signer_hex {
        match xdr_proto::dsse::decode_pubkey32(hex_pk) {
            Ok(pk) => trust.pin_tofu(queue, policy_ctl, &pk).await,
            Err(err) => eprintln!("忽略无效的 enroll command_signer_hex：{err}"),
        }
    }
    if let Some(ref rot_doc) = parsed.trust_rotation_dsse {
        match rot_doc.to_pb() {
            Ok(pb_env) => {
                if let Ok(now) = unix_secs(std::time::SystemTime::now())
                    && let Err(e) = trust
                        .apply_rotation(&pb_env, &parsed.agent_id, now, queue, policy_ctl)
                        .await
                {
                    eprintln!("enroll 信任轮换包未通过校验：{e}");
                }
            }
            Err(e) => eprintln!("enroll 信任轮换 DSSE 解码失败：{e}"),
        }
    }
    let trust_snap = trust.snapshot();
    if let Some(ref cfg_doc) = parsed.config_bundle_dsse {
        match cfg_doc.to_pb() {
            Ok(pb_env) => {
                hot_config
                    .sync_signed_bundle(
                        &pb_env,
                        &trust_snap,
                        &parsed.agent_id,
                        effective_group,
                        queue,
                        policy_ctl,
                    )
                    .await;
            }
            Err(e) => eprintln!("enroll 配置包 DSSE 解码失败：{e}"),
        }
    }
    if let Some(ref pol_doc) = parsed.policy_bundle_dsse {
        match pol_doc.to_pb() {
            Ok(pb_env) => {
                policy_ctl.sync_policy_bundle(
                    &pb_env,
                    &trust_snap,
                    &parsed.agent_id,
                    effective_group,
                    &queue.health,
                );
            }
            Err(e) => eprintln!("enroll 策略包 DSSE 解码失败：{e}"),
        }
    }
    let release_env = parsed
        .release_manifest_dsse
        .as_ref()
        .and_then(|d| d.to_pb().ok());
    let poll_secs = parsed.poll_interval_secs.unwrap_or(15).clamp(1, 300);
    Ok((parsed.agent_id, poll_secs, release_env))
}

async fn https_json_control_loop(
    http_client: HttpClient,
    control_endpoint: String,
    ctx: DispatchCtx,
    initial_poll_secs: u64,
    keepalive_interval_secs: u64,
) -> Option<pb::DsseEnvelope> {
    let max_poll = keepalive_interval_secs.clamp(1, 300);
    let mut interval_secs = initial_poll_secs.clamp(1, max_poll);
    loop {
        ctx.queue.health.refresh_host_isolated().await;
        match https_json_poll_once(&http_client, &control_endpoint, &ctx).await {
            Ok(PollOutcome::Continue { next_poll_secs }) => {
                interval_secs = next_poll_secs.clamp(1, max_poll);
            }
            Ok(PollOutcome::UpgradePending(rel_env)) => {
                return Some(rel_env);
            }
            Err(err) => {
                eprintln!("HTTPS-JSON 轮询失败，{interval_secs} 秒后重试：{err}");
            }
        }
        tokio::time::sleep(Duration::from_secs(interval_secs)).await;
    }
}

/// 单次 `https-json` 控制面交互循环：
/// 1. 先补传本地持久化回执（`POST /v1/xdr/receipts`）；
/// 2. 携带当前配置/策略/信任版本与健康快照轮询（`POST /v1/xdr/poll`）；
/// 3. 按严格安全顺序应用轮换、配置包、策略包，并经共享 `dispatch_dsse_envelope` 分发 OpenC2 指令；
/// 4. 立即尝试回传本轮新产生的指令回执。
async fn https_json_poll_once(
    http_client: &HttpClient,
    control_endpoint: &str,
    ctx: &DispatchCtx,
) -> Result<PollOutcome, String> {
    if let Err(err) = delivery::upload_receipts_http_once(
        http_client,
        control_endpoint,
        &ctx.queue,
        &ctx.agent_id,
    )
    .await
    {
        eprintln!("HTTPS-JSON 轮询前补传回执失败（保留等待重试）：{err}");
    }

    let trust_snap = ctx.trust.snapshot();
    let poll_req = HttpPollRequest {
        agent_id: ctx.agent_id.clone(),
        config_version: ctx.queue.health.applied_config_version(),
        policy_version: ctx.policy_ctl.current_version(),
        signer_key_epoch: trust_snap.command_key_epoch(),
        root_trust_version: trust_snap.root_version(),
        health: Some(ctx.queue.health.snapshot_json()),
        app_policy_version: 0,
        network_policy_version: 0,
    };
    let encoded =
        serde_json::to_vec(&poll_req).map_err(|e| format!("序列化 poll 请求失败：{e}"))?;
    let url = delivery::join_control_path(control_endpoint, "/v1/xdr/poll");
    let resp = http_client
        .post_bytes(&url, "application/json", encoded, Duration::from_secs(30))
        .await?;
    if !(200..300).contains(&resp.status) {
        return Err(format!("POST /v1/xdr/poll 返回状态码 {}", resp.status));
    }
    let parsed: HttpPollResponse =
        serde_json::from_slice(&resp.body).map_err(|e| format!("解析 poll 响应失败：{e}"))?;
    ctx.queue.health.touch_contact();

    if let Some(ref rot_doc) = parsed.trust_rotation_dsse {
        match rot_doc.to_pb() {
            Ok(pb_env) => {
                if let Ok(now) = unix_secs(std::time::SystemTime::now())
                    && let Err(e) = ctx
                        .trust
                        .apply_rotation(&pb_env, &ctx.agent_id, now, &ctx.queue, &ctx.policy_ctl)
                        .await
                {
                    eprintln!("poll 信任轮换包未通过校验：{e}");
                }
            }
            Err(e) => eprintln!("poll 信任轮换 DSSE 解码失败：{e}"),
        }
    }

    let latest_trust = ctx.trust.snapshot();
    if let Some(ref cfg_doc) = parsed.config_bundle_dsse {
        match cfg_doc.to_pb() {
            Ok(pb_env) => {
                ctx.hot_config
                    .sync_signed_bundle(
                        &pb_env,
                        &latest_trust,
                        &ctx.agent_id,
                        &ctx.group,
                        &ctx.queue,
                        &ctx.policy_ctl,
                    )
                    .await;
            }
            Err(e) => eprintln!("poll 配置包 DSSE 解码失败：{e}"),
        }
    }
    if let Some(ref pol_doc) = parsed.policy_bundle_dsse {
        match pol_doc.to_pb() {
            Ok(pb_env) => {
                ctx.policy_ctl.sync_policy_bundle(
                    &pb_env,
                    &latest_trust,
                    &ctx.agent_id,
                    &ctx.group,
                    &ctx.queue.health,
                );
            }
            Err(e) => eprintln!("poll 策略包 DSSE 解码失败：{e}"),
        }
    }

    for doc in parsed.commands {
        match doc.to_pb() {
            Ok(env) => {
                if !dispatch_dsse_envelope(ctx, env).await {
                    break;
                }
            }
            Err(e) => {
                eprintln!("丢弃无法解码的 DSSE 指令信封（未认证，不发回执）：{e}");
            }
        }
    }

    // 执行完本轮指令后立即补传回执，降低回执延迟
    if let Err(err) = delivery::upload_receipts_http_once(
        http_client,
        control_endpoint,
        &ctx.queue,
        &ctx.agent_id,
    )
    .await
    {
        eprintln!("HTTPS-JSON 本轮回执上报失败（保留本地队列待重试）：{err}");
    }

    if let Some(ref rel_doc) = parsed.release_manifest_dsse
        && let Ok(rel_env) = rel_doc.to_pb()
        && upgrade::needs_upgrade(&ctx.trust.snapshot(), &rel_env).is_some()
    {
        return Ok(PollOutcome::UpgradePending(rel_env));
    }

    Ok(PollOutcome::Continue {
        next_poll_secs: parsed.next_poll_secs.unwrap_or(15).clamp(1, 300),
    })
}

/// 若期望配置与当前运行中的采集器不一致，发出优雅排空停止信号；排空完成后由 `refresh_collection` 原地拉起新代次。
fn reconcile_collector_stop(hot_config: &HotConfig, collection: &mut Option<Collection>) {
    let Some(desired) = hot_config.snapshot() else {
        return;
    };
    let Some(active) = collection.as_mut() else {
        return;
    };
    if (active.config_json != desired.config_json
        || active.config_version != desired.config_version)
        && let Some(stop) = active.stop.take()
    {
        let _ = stop.send(());
    }
}

async fn finish(
    queue: &delivery::Queue,
    collection: Option<Collection>,
    grpc_control: Option<(AgentServiceClient<tonic::transport::Channel>, String)>,
    data_flush: Option<(&mut delivery::DataExporter, &str)>,
    received: Option<stop::Received>,
    code: i32,
) -> ! {
    let mut grpc_control = grpc_control;
    if let Some(received) = received {
        let stopping = stop::describe(received).await;
        eprintln!(
            "收到 {}，发信号方 pid={} comm={:?}，系统状态 {:?}，关机={}",
            stopping.signal,
            stopping.sender_pid,
            stopping.sender_comm,
            stopping.system_state,
            stopping.shutdown
        );
        queue.health.stopping(stopping);
        if let Some((client, identity)) = grpc_control.as_mut()
            && let Err(err) =
                health::send(client, identity, &queue.health, Duration::from_millis(1500)).await
        {
            eprintln!("停止告知未送达：{}", err.code());
        }
    }
    let drained = drain_collection(collection, Duration::from_secs(5)).await;
    if let Some((exporter, identity)) = data_flush {
        match tokio::time::timeout(
            Duration::from_secs(3),
            delivery::flush(queue, exporter, identity),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => eprintln!("停止期间补传中断，已落盘批次保留：{err}"),
            Err(_) => eprintln!("停止期间补传未完成，已落盘批次留待下次补传"),
        }
    }
    match drained {
        Ok(()) => {
            eprintln!("采集入口已关闭，已接收事件落盘完成；未确认批次留待下次补传。退出码 {code}");
            std::process::exit(code);
        }
        Err(err) => exit(&format!(
            "停止排空失败，已落盘批次保留，内存中事件可能丢失：{err}"
        )),
    }
}

pub(crate) async fn drain_collection(
    collection: Option<Collection>,
    timeout: Duration,
) -> std::io::Result<()> {
    let Some(mut collection) = collection else {
        return Ok(());
    };
    if let Some(stop) = collection.stop.take() {
        let _ = stop.send(());
    }
    let result = tokio::time::timeout(timeout, &mut collection.task).await;
    match result {
        Ok(result) => result.map_err(std::io::Error::other)??,
        Err(_) => {
            collection.task.abort();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "等待事件落盘超时",
            ));
        }
    }
    Ok(())
}

pub(crate) struct Collection {
    pub(crate) task: tokio::task::JoinHandle<std::io::Result<()>>,
    pub(crate) stop: Option<tokio::sync::oneshot::Sender<()>>,
    pub(crate) config_json: String,
    pub(crate) config_version: u64,
}

async fn refresh_collection(
    queue: &delivery::Queue,
    hot_config: &HotConfig,
    policy_ctl: &policy::PolicyController,
    collection: &mut Option<Collection>,
) {
    if !collection
        .as_ref()
        .is_some_and(|value| value.task.is_finished())
    {
        return;
    }
    let previous = collection.take().expect("已检查采集任务");
    let was_reconfiguring = previous.stop.is_none();
    match previous.task.await {
        Ok(Ok(())) if was_reconfiguring => {
            if let Some(session) = hot_config.snapshot() {
                let snapshot = session.clone();
                delivery::access(queue, move |spool| {
                    let _fs_guard = policy::acquire_self_defense_fs_read();
                    spool.save_session(&snapshot)
                })
                .await
                .unwrap_or_else(|err| exit(&format!("保存采集配置失败：{err}")));
                policy_ctl.refresh_self_defense_inodes_async().await;
                *collection = Some(start_collection(queue, session));
            }
        }
        result => exit(&format!("事件持久化任务退出：{result:?}")),
    }
}

fn start_collection(queue: &delivery::Queue, session: pb::RegisterResponse) -> Collection {
    let mut cfg = collector::Config::parse(&session.config_json);
    if session.config_version > 0 {
        cfg.config_version = session.config_version;
    }
    let effective_version = cfg.config_version;
    respond::exec::set_allowed(cfg.allow_remote_exec);
    let events = collector::spawn(session.agent_id, cfg, queue.health.clone());
    let (stop, stopping) = tokio::sync::oneshot::channel();
    Collection {
        task: tokio::spawn(delivery::collect(queue.clone(), events, stopping)),
        stop: Some(stop),
        config_json: session.config_json,
        config_version: effective_version,
    }
}

async fn register(
    server: &str,
    explicit_group: Option<&str>,
) -> Result<
    (
        AgentServiceClient<tonic::transport::Channel>,
        pb::RegisterResponse,
    ),
    Box<dyn std::error::Error>,
> {
    let channel =
        tokio::time::timeout(Duration::from_secs(15), xdr_proto::tls::connect(server)).await??;
    let mut client = AgentServiceClient::new(channel);

    let resp = tokio::time::timeout(
        Duration::from_secs(30),
        client.register(register_request(explicit_group)),
    )
    .await??
    .into_inner();
    Ok((client, resp))
}

fn register_request(explicit_group: Option<&str>) -> pb::RegisterRequest {
    let mut labels = std::collections::HashMap::new();
    if let Some(group) = explicit_group {
        labels.insert("group".to_string(), group.to_string());
    }
    pb::RegisterRequest {
        hostname: xdr_proto::resolve_effective_hostname(None),
        os: std::env::consts::OS.into(),
        ip_addrs: local_ips(),
        agent_version: env!("CARGO_PKG_VERSION").into(),
        arch: std::env::consts::ARCH.into(),
        binary_sha256: upgrade::self_sha256().into(),
        probe_layer: pb::ProbeLayer::Host as i32,
        labels,
        ..Default::default()
    }
}

/// 同时并发执行的异步长耗时指令（Exec / FetchArtifact）上限，防风暴耗尽句柄或带宽
const MAX_CONCURRENT_ASYNC_CMDS: usize = 8;

fn unix_secs(now: std::time::SystemTime) -> Result<i64, String> {
    now.duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .map_err(|_| "本机系统时钟早于 Unix 纪元，拒绝验签".to_string())
}

/// `Grpc` 与 `HttpsJson` 共用的 DSSE 控制信封分发上下文
#[derive(Clone)]
struct DispatchCtx {
    agent_id: String,
    group: String,
    hot_config: HotConfig,
    policy_ctl: policy::PolicyController,
    trust: TrustController,
    queue: delivery::Queue,
    async_slots: Arc<tokio::sync::Semaphore>,
    stream_tx: Option<tokio::sync::mpsc::Sender<pb::CommandResult>>,
}

/// 统一 DSSE 信封校验与分发入口（`Grpc` 双向流与 `HttpsJson` 轮询共享 100% 一致的安全语义）：
/// - `openc2-command`：`AuthenticationFailed` 静默审计绝不回传回执；`SafetyRejected` 不执行动作直接记录 Failed 回执；
/// - `policy-bundle`：校验签名与 `min_valid_key_epoch` 后应用 `lsm_policy` 或 `agent_config`；
/// - `trust-rotation`：直接执行 `online_rotate` 或 2-of-3 `root_recover`（不受已失陷 `command_signer` 阻挡）。
async fn dispatch_dsse_envelope(ctx: &DispatchCtx, env: pb::DsseEnvelope) -> bool {
    match env.payload_type.as_str() {
        PAYLOAD_TYPE_OPENC2_COMMAND => {
            let now = match unix_secs(std::time::SystemTime::now()) {
                Ok(n) => n,
                Err(err) => {
                    eprintln!("拒绝未通过验签的 OpenC2 指令（时钟异常，不发回执）：{err}");
                    return true;
                }
            };
            let trust_snap = ctx.trust.snapshot();
            match trust_snap.open_openc2_command_detailed(&env, &ctx.agent_id, now) {
                Err(OpenCommandError::AuthenticationFailed(detail)) => {
                    eprintln!("拒绝未通过 DSSE 验签的 OpenC2 指令（未认证，不发回执）：{detail}");
                    true
                }
                Err(OpenCommandError::SafetyRejected {
                    command_id,
                    expires_unix,
                    reason,
                }) => {
                    eprintln!("已认证 OpenC2 指令 {command_id} 触发端侧安全前置门控：{reason}");
                    record_safety_rejection(ctx, &command_id, expires_unix, reason).await
                }
                Ok(OpenedOpenC2 {
                    command: cmd,
                    expires_unix,
                    ..
                }) => {
                    if matches!(
                        cmd.kind(),
                        pb::CommandKind::Exec | pb::CommandKind::FetchArtifact
                    ) {
                        match ctx.async_slots.clone().try_acquire_owned() {
                            Ok(permit) => {
                                let child_ctx = ctx.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    run_command(child_ctx, cmd, expires_unix).await;
                                });
                                true
                            }
                            Err(_) => {
                                let detail = format!(
                                    "并发异步指令数已达上限（{MAX_CONCURRENT_ASYNC_CMDS}），拒绝执行"
                                );
                                eprintln!("拒绝指令 {}: {detail}", cmd.id);
                                if let Some(tx) = &ctx.stream_tx {
                                    let _ = tx
                                        .send(pb::CommandResult {
                                            agent_id: ctx.agent_id.clone(),
                                            command_id: cmd.id,
                                            status: pb::command_result::Status::Failed as i32,
                                            detail,
                                            ..Default::default()
                                        })
                                        .await;
                                }
                                true
                            }
                        }
                    } else {
                        run_command(ctx.clone(), cmd, expires_unix).await
                    }
                }
            }
        }
        PAYLOAD_TYPE_POLICY_BUNDLE => {
            let Ok(peek) = serde_json::from_slice::<PolicyBundlePayload>(&env.payload) else {
                eprintln!("忽略无法解析载荷的 DSSE policy-bundle 信封");
                return true;
            };
            let trust_snap = ctx.trust.snapshot();
            match peek.policy_kind.as_str() {
                POLICY_KIND_LSM => {
                    match ctx.policy_ctl.apply_signed_bundle(
                        &env,
                        &trust_snap,
                        &ctx.agent_id,
                        &ctx.group,
                        &ctx.queue.health,
                    ) {
                        Ok(s) => eprintln!(
                            "已通过 DSSE 策略包更新内核 LSM 策略版本 {}（实际模式 {}）",
                            s.version, s.effective_mode
                        ),
                        Err(e) => eprintln!("拒绝 DSSE lsm_policy 策略包：{e}"),
                    }
                }
                POLICY_KIND_AGENT_CONFIG => {
                    match ctx
                        .hot_config
                        .apply_signed_bundle(
                            &env,
                            &trust_snap,
                            &ctx.agent_id,
                            &ctx.group,
                            &ctx.queue,
                            &ctx.policy_ctl,
                        )
                        .await
                    {
                        Ok((ver, mode)) => {
                            eprintln!("已通过 DSSE 配置包更新采集配置版本 {ver}（运行模式 {mode}）")
                        }
                        Err(e) => eprintln!("拒绝 DSSE agent_config 配置包：{e}"),
                    }
                }
                other => eprintln!("忽略未知 policy_kind 的 DSSE 策略包：{other:?}"),
            }
            true
        }
        PAYLOAD_TYPE_TRUST_ROTATION => {
            let now = match unix_secs(std::time::SystemTime::now()) {
                Ok(n) => n,
                Err(err) => {
                    eprintln!("拒绝信任轮换信封（时钟异常）：{err}");
                    return true;
                }
            };
            match ctx
                .trust
                .apply_rotation(&env, &ctx.agent_id, now, &ctx.queue, &ctx.policy_ctl)
                .await
            {
                Ok(summary) => eprintln!(
                    "已应用 DSSE 信任轮换（mode={:?}，root_version={}，command_key_epoch={}，updated_roles={:?}）",
                    summary.mode,
                    summary.root_version,
                    summary.command_key_epoch,
                    summary.updated_roles
                ),
                Err(err) => eprintln!("拒绝未通过校验的 DSSE 信任轮换信封：{err}"),
            }
            true
        }
        other => {
            eprintln!("忽略未知 DSSE payloadType {other:?}（未认证，不发回执）");
            true
        }
    }
}

async fn record_safety_rejection(
    ctx: &DispatchCtx,
    command_id: &str,
    expires_unix: i64,
    reason: String,
) -> bool {
    let result = pb::CommandResult {
        agent_id: ctx.agent_id.clone(),
        command_id: command_id.to_string(),
        status: pb::command_result::Status::Failed as i32,
        detail: reason,
        ..Default::default()
    };
    let id = ctx.agent_id.clone();
    let cid = command_id.to_string();
    match delivery::access(&ctx.queue, move |s| {
        let _fs_guard = policy::acquire_self_defense_fs_read();
        s.receipts.reserve(&id, &cid, expires_unix)
    })
    .await
    {
        Ok(true) => {
            ctx.policy_ctl.refresh_self_defense_inodes_async().await;
            let retained = result.clone();
            if let Err(err) = delivery::access(&ctx.queue, move |s| {
                let _fs_guard = policy::acquire_self_defense_fs_read();
                s.receipts.finish(retained)
            })
            .await
            {
                eprintln!(
                    "记录安全门控失败回执写盘异常（command_id={command_id}, agent_id={}），不发送未持久化回执：{err}",
                    ctx.agent_id
                );
                return true;
            }
            ctx.policy_ctl.refresh_self_defense_inodes_async().await;
            if let Some(tx) = &ctx.stream_tx {
                let _ = tx.send(result).await;
            }
            true
        }
        Ok(false) => {
            eprintln!("安全门控拒绝的指令已有回执记录，不重复回报：{command_id}");
            true
        }
        Err(err) => {
            eprintln!(
                "无法预留安全门控失败回执（command_id={command_id}, agent_id={}），不发送未持久化回执：{err}",
                ctx.agent_id
            );
            true
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn command_loop(
    client: AgentServiceClient<tonic::transport::Channel>,
    agent_id: String,
    explicit_group: Option<String>,
    effective_group: String,
    hot_config: HotConfig,
    policy_ctl: policy::PolicyController,
    trust: TrustController,
    queue: delivery::Queue,
) {
    let base_ctx = DispatchCtx {
        agent_id: agent_id.clone(),
        group: effective_group.clone(),
        hot_config: hot_config.clone(),
        policy_ctl: policy_ctl.clone(),
        trust: trust.clone(),
        queue: queue.clone(),
        async_slots: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_ASYNC_CMDS)),
        stream_tx: None,
    };
    let receiving = async {
        loop {
            command_stream(client.clone(), base_ctx.clone()).await;
            eprintln!("指令通道断开，5 秒后重连");
            tokio::time::sleep(Duration::from_secs(5)).await;
            if session_changed(
                client.clone(),
                &agent_id,
                explicit_group.as_deref(),
                &effective_group,
                &hot_config,
                &policy_ctl,
                &trust,
            )
            .await
            {
                eprintln!("分发版本、信任锚、采集配置、内核策略或注册身份已变，重新注册");
                return;
            }
        }
    };
    tokio::select! {
        _ = receiving => {}
        _ = delivery::upload_receipts(client.clone(), queue.clone(), agent_id.clone()) => {}
    }
}

async fn session_changed(
    mut client: AgentServiceClient<tonic::transport::Channel>,
    agent_id: &str,
    explicit_group: Option<&str>,
    effective_group: &str,
    hot_config: &HotConfig,
    policy_ctl: &policy::PolicyController,
    trust: &TrustController,
) -> bool {
    let cur_ver = hot_config.snapshot().map_or(0, |s| s.config_version);
    let cur_pol_ver = policy_ctl.current_version();
    let trust_snap = trust.snapshot();
    match tokio::time::timeout(
        Duration::from_secs(30),
        client.register(register_request(explicit_group)),
    )
    .await
    {
        Ok(Ok(resp)) => {
            let resp = resp.into_inner();
            let scope_ctx = host_scope_ctx(agent_id, effective_group);
            let config_advanced = resp.config_bundle_dsse.as_ref().is_some_and(|env| {
                trust_snap
                    .verify_policy_bundle_with_context(env, scope_ctx, POLICY_KIND_AGENT_CONFIG)
                    .is_ok_and(|b| b.policy_version > cur_ver)
            });
            let policy_advanced = resp.policy_bundle_dsse.as_ref().is_some_and(|env| {
                trust_snap
                    .verify_policy_bundle_with_context(env, scope_ctx, POLICY_KIND_LSM)
                    .is_ok_and(|b| b.policy_version > cur_pol_ver)
            });
            let upgrade_pending = resp
                .release_manifest_dsse
                .as_ref()
                .is_some_and(|env| upgrade::needs_upgrade(&trust_snap, env).is_some());
            resp.agent_id != agent_id
                || resp.trust_rotation_dsse.is_some()
                || config_advanced
                || policy_advanced
                || upgrade_pending
        }
        _ => false,
    }
}

async fn command_stream(
    mut client: AgentServiceClient<tonic::transport::Channel>,
    mut ctx: DispatchCtx,
) {
    let (tx, rx) = tokio::sync::mpsc::channel(32);
    if tx
        .send(pb::CommandResult {
            agent_id: ctx.agent_id.clone(),
            ..Default::default()
        })
        .await
        .is_err()
    {
        return;
    }

    let mut inbound = match client.commands(ReceiverStream::new(rx)).await {
        Ok(stream) => stream.into_inner(),
        Err(e) => {
            eprintln!("指令通道建立失败: {e}");
            return;
        }
    };

    ctx.stream_tx = Some(tx);

    while let Ok(Some(env)) = inbound.message().await {
        if !dispatch_dsse_envelope(&ctx, env).await {
            return;
        }
    }
}

async fn run_command(ctx: DispatchCtx, cmd: pb::Command, expires_unix: i64) -> bool {
    let id = ctx.agent_id.clone();
    let command = cmd.id.clone();
    match delivery::access(&ctx.queue, move |s| {
        let _fs_guard = policy::acquire_self_defense_fs_read();
        s.receipts.reserve(&id, &command, expires_unix)
    })
    .await
    {
        Ok(true) => {
            ctx.policy_ctl.refresh_self_defense_inodes_async().await;
        }
        Ok(false) => {
            eprintln!("指令已有执行记录，不重复执行: {}", cmd.id);
            return true;
        }
        Err(error) => {
            eprintln!(
                "无法持久预留回执，拒绝执行（command_id={}, agent_id={}）：{error}",
                cmd.id, ctx.agent_id
            );
            return false;
        }
    }
    let result = match cmd.kind() {
        pb::CommandKind::ApplyConfig => {
            ctx.hot_config
                .apply_command(
                    &ctx.agent_id,
                    &ctx.group,
                    &cmd,
                    &ctx.trust.snapshot(),
                    &ctx.queue,
                    &ctx.policy_ctl,
                )
                .await
        }
        pb::CommandKind::ApplyPolicy => apply_policy_command(
            &ctx.agent_id,
            &ctx.group,
            &cmd,
            &ctx.policy_ctl,
            &ctx.trust.snapshot(),
            &ctx.queue.health,
        ),
        pb::CommandKind::RotateTrust => {
            apply_rotate_trust_command(&ctx.agent_id, &cmd, &ctx.trust, &ctx.policy_ctl, &ctx.queue)
                .await
        }
        _ => respond::execute(&ctx.agent_id, &cmd).await,
    };
    match cmd.kind() {
        pb::CommandKind::IsolateHost | pb::CommandKind::UnisolateHost => {
            let fallback = (result.status == pb::command_result::Status::Succeeded as i32)
                .then_some(cmd.kind() == pb::CommandKind::IsolateHost);
            ctx.queue
                .health
                .refresh_host_isolated_after_command(fallback)
                .await;
            ctx.policy_ctl.refresh_self_defense_inodes_async().await;
        }
        pb::CommandKind::BlockNetwork | pb::CommandKind::UnblockNetwork => {
            ctx.policy_ctl.refresh_self_defense_inodes_async().await;
        }
        _ => {}
    }
    eprintln!("执行指令 {}: {}", cmd.id, result.detail);
    loop {
        let retained = result.clone();
        match delivery::access(&ctx.queue, move |s| {
            let _fs_guard = policy::acquire_self_defense_fs_read();
            s.receipts.finish(retained)
        })
        .await
        {
            Ok(()) => {
                ctx.policy_ctl.refresh_self_defense_inodes_async().await;
                if let Some(stream) = &ctx.stream_tx {
                    let _ = stream.send(result).await;
                }
                return true;
            }
            Err(error) => eprintln!("回执落盘失败，保留内存结果等待重写，不重执行: {error}"),
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

fn local_ips() -> Vec<String> {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| !i.is_loopback())
        .map(|i| i.addr.ip().to_string())
        .collect()
}

#[cfg(test)]
mod command_tests {
    use super::*;
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use pb::agent_service_server::{AgentService, AgentServiceServer};
    use std::collections::BTreeMap;
    use tonic::{Request, Response, Status, Streaming};
    use xdr_proto::DsseDoc;
    use xdr_proto::dsse::SigningKey;
    use xdr_proto::openc2::{
        HttpReceiptsRequest, HttpReceiptsResponse, OpenC2Action, OpenC2CommandEnvelope,
        OpenC2Target,
    };
    use xdr_proto::trust::{
        ReleaseManifestPayload, RoleKey, RoleKeyUpdate, RootTrust, TrustRole, TrustRotationMode,
        TrustRotationPayload, seal_openc2_command, seal_policy_bundle, seal_release_manifest,
        seal_trust_rotation,
    };

    fn local_uri(addr: std::net::SocketAddr) -> String {
        format!("{}://{addr}", "http")
    }

    fn test_policy_controller(dir: &std::path::Path) -> policy::PolicyController {
        let backend = policy::SimulatedKernelBackend::new(std::process::id());
        policy::PolicyController::with_path_and_backend(dir.join("lsm-policy.dsse.json"), backend)
    }

    fn test_queue() -> (std::path::PathBuf, delivery::Queue) {
        let dir = std::env::temp_dir().join(format!("command-test-{}", uuid::Uuid::new_v4()));
        let queue = delivery::Queue::new(
            spool::Spool::open(&dir, 4 * 1024 * 1024).unwrap(),
            health::Health::new(),
        );
        (dir, queue)
    }

    fn make_ctx(
        agent_id: &str,
        hot: HotConfig,
        pol: policy::PolicyController,
        trust: TrustController,
        queue: delivery::Queue,
        stream_tx: Option<tokio::sync::mpsc::Sender<pb::CommandResult>>,
    ) -> DispatchCtx {
        DispatchCtx {
            agent_id: agent_id.to_string(),
            group: xdr_proto::DEFAULT_GROUP.to_string(),
            hot_config: hot,
            policy_ctl: pol,
            trust,
            queue,
            async_slots: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_ASYNC_CMDS)),
            stream_tx,
        }
    }

    struct Server {
        seen: tokio::sync::mpsc::Sender<()>,
        results: Arc<Mutex<Vec<pb::CommandResult>>>,
        mode: Arc<std::sync::atomic::AtomicUsize>,
        release_manifest: Option<pb::DsseEnvelope>,
    }

    #[tonic::async_trait]
    impl AgentService for Server {
        async fn report_command_result(
            &self,
            request: Request<pb::CommandResult>,
        ) -> Result<Response<pb::CommandResultAck>, Status> {
            let result = request.into_inner();
            self.results.lock().unwrap().push(result.clone());
            match self.mode.load(std::sync::atomic::Ordering::SeqCst) {
                0 => Err(Status::unimplemented("精简控制面")),
                1 => Err(Status::unavailable("模拟持久接收后丢失 ACK")),
                2 => Ok(Response::new(pb::CommandResultAck {
                    command_id: uuid::Uuid::new_v4().to_string(),
                })),
                _ => Ok(Response::new(pb::CommandResultAck {
                    command_id: result.command_id,
                })),
            }
        }

        async fn report_health(
            &self,
            _: Request<pb::HealthRequest>,
        ) -> Result<Response<pb::HealthAck>, Status> {
            Err(Status::unimplemented("测试不使用状态通道"))
        }

        async fn register(
            &self,
            _: Request<pb::RegisterRequest>,
        ) -> Result<Response<pb::RegisterResponse>, Status> {
            match &self.release_manifest {
                Some(manifest) => Ok(Response::new(pb::RegisterResponse {
                    agent_id: "reconnect-test".into(),
                    release_manifest_dsse: Some(manifest.clone()),
                    ..Default::default()
                })),
                None => Err(Status::unimplemented("测试只使用指令流")),
            }
        }

        type DownloadAgentStream =
            tokio_stream::Iter<std::vec::IntoIter<Result<pb::AgentChunk, Status>>>;
        async fn download_agent(
            &self,
            _: Request<pb::DownloadRequest>,
        ) -> Result<Response<Self::DownloadAgentStream>, Status> {
            Err(Status::unimplemented("测试不下载安装包"))
        }

        type CommandsStream =
            tokio_stream::Iter<std::vec::IntoIter<Result<pb::DsseEnvelope, Status>>>;
        async fn commands(
            &self,
            request: Request<Streaming<pb::CommandResult>>,
        ) -> Result<Response<Self::CommandsStream>, Status> {
            let first = request.into_inner().message().await?.unwrap();
            assert_eq!(first.agent_id, "reconnect-test");
            self.seen.send(()).await.unwrap();
            Ok(Response::new(tokio_stream::iter(Vec::new())))
        }
    }

    #[tokio::test]
    async fn apply_config_command_updates_posture_persists_and_rejects_rollback() {
        let (dir, queue) = test_queue();
        let pol = test_policy_controller(&dir);
        let trust = TrustController::new(TrustState::default());
        let agent_id = uuid::Uuid::new_v4().to_string();
        let hot = HotConfig::new(Some(pb::RegisterResponse {
            agent_id: agent_id.clone(),
            config_json: r#"{"collectProcess":true}"#.into(),
            config_version: 2,
            ..Default::default()
        }));
        let exp = unix_secs(std::time::SystemTime::now()).unwrap() + 3600;
        let (stream, mut streamed) = tokio::sync::mpsc::channel(8);
        let ctx = make_ctx(
            &agent_id,
            hot.clone(),
            pol,
            trust,
            queue.clone(),
            Some(stream),
        );

        let upgrade_cmd = pb::Command {
            id: uuid::Uuid::new_v4().to_string(),
            kind: pb::CommandKind::ApplyConfig as i32,
            config_json: r#"{"collectProcess":false,"collectNetwork":false}"#.into(),
            config_version: 5,
            ..Default::default()
        };
        assert!(run_command(ctx.clone(), upgrade_cmd, exp).await);
        let r1 = streamed.recv().await.unwrap();
        assert_eq!(r1.status, pb::command_result::Status::Succeeded as i32);
        assert_eq!(r1.applied_config_version, 5);
        assert_eq!(queue.health.applied_config_version(), 5);

        let persisted = delivery::access(&queue, |s| s.session())
            .await
            .unwrap()
            .expect("热配置应落盘到 session");
        assert_eq!(persisted.config_version, 5);
        assert!(persisted.config_json.contains("\"collectProcess\":false"));

        let rollback_cmd = pb::Command {
            id: uuid::Uuid::new_v4().to_string(),
            kind: pb::CommandKind::ApplyConfig as i32,
            config_json: r#"{"collectProcess":true}"#.into(),
            config_version: 3,
            ..Default::default()
        };
        assert!(run_command(ctx.clone(), rollback_cmd, exp).await);
        let r2 = streamed.recv().await.unwrap();
        assert_eq!(r2.status, pb::command_result::Status::Failed as i32);
        assert!(r2.detail.contains("拒绝回退配置版本"));
        assert_eq!(hot.snapshot().unwrap().config_version, 5);

        let broken_cmd = pb::Command {
            id: uuid::Uuid::new_v4().to_string(),
            kind: pb::CommandKind::ApplyConfig as i32,
            config_json: "{broken-json".into(),
            config_version: 6,
            ..Default::default()
        };
        assert!(run_command(ctx, broken_cmd, exp).await);
        let r3 = streamed.recv().await.unwrap();
        assert_eq!(r3.status, pb::command_result::Status::Failed as i32);
        assert_eq!(hot.snapshot().unwrap().config_version, 5);

        drop(queue);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn apply_policy_command_enforces_dsse_monotonic_version_and_anti_lockout() {
        let (dir, queue) = test_queue();
        let pol = test_policy_controller(&dir);
        let sk = SigningKey::from_bytes(&[17u8; 32]);
        let trust = TrustController::new(TrustState {
            command_signer: Some(RoleKey {
                pubkey: sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            ..Default::default()
        });
        let agent_id = uuid::Uuid::new_v4().to_string();
        let hot = HotConfig::new(None);
        let exp = unix_secs(std::time::SystemTime::now()).unwrap() + 3600;
        let (stream, mut streamed) = tokio::sync::mpsc::channel(8);
        let ctx = make_ctx(&agent_id, hot, pol, trust, queue.clone(), Some(stream));

        let valid_v10 = r#"{
            "version": 10,
            "mode": "enforcing",
            "rules": [{
                "id": "protect-shadow",
                "ioaId": "IOA-CRED-10",
                "hook": "file_open",
                "selectors": [{
                    "matchPaths": { "operator": "in", "values": ["/etc/shadow"], "operations": ["read"] },
                    "matchProcess": { "inContainer": true }
                }],
                "action": { "kind": "sigkill", "errno": -13 }
            }]
        }"#;
        let bundle_v10 = seal_policy_bundle(
            &PolicyBundlePayload {
                scope: "fleet".into(),
                policy_kind: POLICY_KIND_LSM.into(),
                policy_version: 10,
                key_epoch: 1,
                raw_policy: valid_v10.into(),
            },
            &sk,
        )
        .unwrap();

        let cmd_v10 = pb::Command {
            id: uuid::Uuid::new_v4().to_string(),
            kind: pb::CommandKind::ApplyPolicy as i32,
            policy_version: 10,
            dsse_bundle: Some(bundle_v10),
            ..Default::default()
        };
        assert!(run_command(ctx.clone(), cmd_v10, exp).await);
        let res1 = streamed.recv().await.unwrap();
        assert_eq!(res1.status, pb::command_result::Status::Succeeded as i32);
        assert_eq!(res1.applied_policy_version, 10);
        assert_eq!(res1.protection_mode, "enforcing");
        assert_eq!(queue.health.applied_policy_version(), 10);
        assert_eq!(queue.health.protection_mode(), "enforcing");
        assert!(dir.join("lsm-policy.dsse.json").is_file());

        // 重放旧版本 v9 必须被拒绝，v10 继续生效
        let bundle_v9 = seal_policy_bundle(
            &PolicyBundlePayload {
                scope: "fleet".into(),
                policy_kind: POLICY_KIND_LSM.into(),
                policy_version: 9,
                key_epoch: 1,
                raw_policy: r#"{"version":9,"mode":"observe_only","rules":[]}"#.into(),
            },
            &sk,
        )
        .unwrap();
        let rollback_v9 = pb::Command {
            id: uuid::Uuid::new_v4().to_string(),
            kind: pb::CommandKind::ApplyPolicy as i32,
            policy_version: 9,
            dsse_bundle: Some(bundle_v9),
            ..Default::default()
        };
        assert!(run_command(ctx.clone(), rollback_v9, exp).await);
        let res2 = streamed.recv().await.unwrap();
        assert_eq!(res2.status, pb::command_result::Status::Failed as i32);
        assert!(res2.detail.contains("拒绝回退 LSM 策略版本"));
        assert_eq!(queue.health.applied_policy_version(), 10);

        // 误发全局封死 /bin/sh 的 v11 危险策略 -> 防自锁编译器静态拒绝，v10 继续在线生效
        let lockout_v11 = r#"{
            "version": 11,
            "mode": "enforcing",
            "rules": [{
                "id": "brick-host",
                "hook": "process_exec",
                "selectors": [{
                    "matchBinaries": { "operator": "in", "values": ["/bin/sh"] }
                }],
                "action": { "kind": "override" }
            }]
        }"#;
        let bundle_v11 = seal_policy_bundle(
            &PolicyBundlePayload {
                scope: "fleet".into(),
                policy_kind: POLICY_KIND_LSM.into(),
                policy_version: 11,
                key_epoch: 1,
                raw_policy: lockout_v11.into(),
            },
            &sk,
        )
        .unwrap();
        let cmd_v11 = pb::Command {
            id: uuid::Uuid::new_v4().to_string(),
            kind: pb::CommandKind::ApplyPolicy as i32,
            policy_version: 11,
            dsse_bundle: Some(bundle_v11),
            ..Default::default()
        };
        assert!(run_command(ctx, cmd_v11, exp).await);
        let res3 = streamed.recv().await.unwrap();
        assert_eq!(res3.status, pb::command_result::Status::Failed as i32);
        assert!(res3.detail.contains("防自锁拦截"));
        assert_eq!(queue.health.applied_policy_version(), 10);

        drop(queue);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// 端到端 DSSE + OpenC2 零信任状态机：
    /// 1) 伪造签名静默丢弃（绝不发回执）；
    /// 2) 合法签名但缺失 xdr_process_guid / xdr_allow_endpoints 触发 SafetyRejected 返回 Failed 回执；
    /// 3) 在线双签轮换推进 key_epoch；
    /// 4) 模拟在线私钥失陷被顶死至 key_epoch = u64::MAX，经 2-of-3 离线 RootTrust 夺回控制权并清除攻击者公钥。
    #[tokio::test]
    async fn dsse_openc2_silent_drop_safety_reject_rotation_and_root_rescue_from_u64_max() {
        let (dir, queue) = test_queue();
        let pol = test_policy_controller(&dir);
        let agent_id = uuid::Uuid::new_v4().to_string();
        let now = unix_secs(std::time::SystemTime::now()).unwrap();
        let exp = now + 3600;

        let r1 = SigningKey::from_bytes(&[1u8; 32]);
        let r2 = SigningKey::from_bytes(&[2u8; 32]);
        let r3 = SigningKey::from_bytes(&[3u8; 32]);
        let c1 = SigningKey::from_bytes(&[10u8; 32]);
        let c2 = SigningKey::from_bytes(&[20u8; 32]);
        let attacker = SigningKey::from_bytes(&[99u8; 32]);
        let c3_rescued = SigningKey::from_bytes(&[30u8; 32]);

        let initial_trust = TrustState {
            root: Some(RootTrust {
                version: 1,
                threshold: 2,
                root_pubkeys: vec![
                    r1.verifying_key().to_bytes(),
                    r2.verifying_key().to_bytes(),
                    r3.verifying_key().to_bytes(),
                ],
            }),
            command_signer: Some(RoleKey {
                pubkey: c1.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            ..Default::default()
        };
        let save_init = initial_trust.clone();
        delivery::access(&queue, move |s| s.save_trust_state(&save_init))
            .await
            .unwrap();
        let trust = TrustController::new(initial_trust);
        let hot = HotConfig::new(None);
        let (stream_tx, mut streamed) = tokio::sync::mpsc::channel(16);
        let ctx = make_ctx(
            &agent_id,
            hot,
            pol,
            trust.clone(),
            queue.clone(),
            Some(stream_tx),
        );

        // 1. 伪造签名指令 -> 静默丢弃，绝不写回执也不向控制流发包
        let forged_env = seal_openc2_command(
            &OpenC2CommandEnvelope {
                command_id: uuid::Uuid::new_v4().to_string(),
                target_agent_id: agent_id.clone(),
                issued_unix: now,
                expires_unix: exp,
                key_epoch: 1,
                action: OpenC2Action::Set,
                target: OpenC2Target::XdrConfig {
                    config_json: r#"{"collectNetwork":false}"#.into(),
                    config_version: 2,
                    bundle_dsse: None,
                },
                args: BTreeMap::new(),
            },
            &attacker,
        )
        .unwrap();
        assert!(dispatch_dsse_envelope(&ctx, forged_env).await);
        assert!(streamed.try_recv().is_err(), "未认证指令绝不能发回执");
        let agent_chk = agent_id.clone();
        let pending = delivery::access(&queue, move |s| s.receipts.pending(&agent_chk))
            .await
            .unwrap();
        assert!(pending.is_empty(), "未认证指令绝不能落盘回执");

        // 2. 已认证但缺失 xdr_process_guid（防 PID 复用）-> SafetyRejected 返回 Failed 回执
        let bad_kill_id = uuid::Uuid::new_v4().to_string();
        let bad_kill = seal_openc2_command(
            &OpenC2CommandEnvelope {
                command_id: bad_kill_id.clone(),
                target_agent_id: agent_id.clone(),
                issued_unix: now,
                expires_unix: exp,
                key_epoch: 1,
                action: OpenC2Action::Stop,
                target: OpenC2Target::Process {
                    pid: 12345,
                    xdr_process_guid: String::new(),
                },
                args: BTreeMap::new(),
            },
            &c1,
        )
        .unwrap();
        assert!(dispatch_dsse_envelope(&ctx, bad_kill).await);
        let r_kill = streamed.recv().await.unwrap();
        assert_eq!(r_kill.command_id, bad_kill_id);
        assert_eq!(r_kill.status, pb::command_result::Status::Failed as i32);
        assert!(
            r_kill.detail.contains("xdr_process_guid"),
            "{}",
            r_kill.detail
        );

        // 3. 已认证但缺失 xdr_allow_endpoints（防自锁）-> SafetyRejected 返回 Failed 回执
        let bad_iso_id = uuid::Uuid::new_v4().to_string();
        let bad_iso = seal_openc2_command(
            &OpenC2CommandEnvelope {
                command_id: bad_iso_id.clone(),
                target_agent_id: agent_id.clone(),
                issued_unix: now,
                expires_unix: exp,
                key_epoch: 1,
                action: OpenC2Action::Contain,
                target: OpenC2Target::Device {
                    xdr_allow_endpoints: vec![],
                },
                args: BTreeMap::new(),
            },
            &c1,
        )
        .unwrap();
        assert!(dispatch_dsse_envelope(&ctx, bad_iso).await);
        let r_iso = streamed.recv().await.unwrap();
        assert_eq!(r_iso.command_id, bad_iso_id);
        assert_eq!(r_iso.status, pb::command_result::Status::Failed as i32);
        assert!(
            r_iso.detail.contains("xdr_allow_endpoints"),
            "{}",
            r_iso.detail
        );

        // 4. 在线双签轮换 c1 -> c2 (key_epoch = 2)
        let rot_c1_c2 = seal_trust_rotation(
            &TrustRotationPayload {
                mode: TrustRotationMode::OnlineRotate,
                scope: "fleet".into(),
                issued_unix: now,
                expires_unix: exp,
                role: Some(TrustRole::Command),
                prev_pubkey: Some(c1.verifying_key().to_bytes()),
                next_pubkey: Some(c2.verifying_key().to_bytes()),
                next_key_epoch: Some(2),
                next_min_valid_key_epoch: Some(2),
                next_root_version: None,
                next_root: None,
                command_signer: None,
                policy_signer: None,
                release_signer: None,
                clear_policy_signer: false,
                clear_release_signer: false,
            },
            &[&c1, &c2],
        )
        .unwrap();
        assert!(dispatch_dsse_envelope(&ctx, rot_c1_c2).await);
        assert_eq!(trust.snapshot().command_key_epoch(), 2);
        assert_eq!(queue.health.snapshot_json()["signerKeyEpoch"], 2);

        // 5. 模拟 c2 失陷：攻击者将 command_signer 顶死至 key_epoch = u64::MAX
        let hostage_lock = seal_trust_rotation(
            &TrustRotationPayload {
                mode: TrustRotationMode::OnlineRotate,
                scope: "fleet".into(),
                issued_unix: now,
                expires_unix: exp,
                role: Some(TrustRole::Command),
                prev_pubkey: Some(c2.verifying_key().to_bytes()),
                next_pubkey: Some(attacker.verifying_key().to_bytes()),
                next_key_epoch: Some(u64::MAX),
                next_min_valid_key_epoch: Some(u64::MAX),
                next_root_version: None,
                next_root: None,
                command_signer: None,
                policy_signer: None,
                release_signer: None,
                clear_policy_signer: false,
                clear_release_signer: false,
            },
            &[&c2, &attacker],
        )
        .unwrap();
        assert!(dispatch_dsse_envelope(&ctx, hostage_lock).await);
        assert_eq!(trust.snapshot().command_key_epoch(), u64::MAX);

        // 6. 防守方用 2-of-3 离线 RootTrust (r1 + r3) 签发 root_recover (next_root_version=2) 破解 u64::MAX 人质锁定
        let rescue_env = seal_trust_rotation(
            &TrustRotationPayload {
                mode: TrustRotationMode::RootRecover,
                scope: "fleet".into(),
                issued_unix: now,
                expires_unix: exp,
                role: None,
                prev_pubkey: None,
                next_pubkey: None,
                next_key_epoch: None,
                next_min_valid_key_epoch: None,
                next_root_version: Some(2),
                next_root: None,
                command_signer: Some(RoleKeyUpdate {
                    pubkey: c3_rescued.verifying_key().to_bytes(),
                    key_epoch: 1,
                    min_valid_key_epoch: 1,
                }),
                policy_signer: None,
                release_signer: None,
                clear_policy_signer: false,
                clear_release_signer: false,
            },
            &[&r1, &r3],
        )
        .unwrap();
        assert!(dispatch_dsse_envelope(&ctx, rescue_env).await);
        assert_eq!(trust.snapshot().root_version(), 2);
        assert_eq!(trust.snapshot().command_key_epoch(), 1);
        let h_snap = queue.health.snapshot_json();
        assert_eq!(h_snap["rootTrustVersion"], 2);
        assert_eq!(h_snap["signerKeyEpoch"], 1);

        // 攻击者私钥签发的指令立即全部被静默拒绝
        let attacker_after = seal_openc2_command(
            &OpenC2CommandEnvelope {
                command_id: uuid::Uuid::new_v4().to_string(),
                target_agent_id: agent_id.clone(),
                issued_unix: now,
                expires_unix: exp,
                key_epoch: u64::MAX,
                action: OpenC2Action::Set,
                target: OpenC2Target::XdrConfig {
                    config_json: r#"{"collectProcess":false}"#.into(),
                    config_version: 9,
                    bundle_dsse: None,
                },
                args: BTreeMap::new(),
            },
            &attacker,
        )
        .unwrap();
        assert!(dispatch_dsse_envelope(&ctx, attacker_after).await);
        assert!(
            streamed.try_recv().is_err(),
            "根恢复后攻击者指令必须静默丢弃"
        );

        // 恢复后的新密钥 c3 正常签发并执行指令
        let valid_after_id = uuid::Uuid::new_v4().to_string();
        let valid_after = seal_openc2_command(
            &OpenC2CommandEnvelope {
                command_id: valid_after_id.clone(),
                target_agent_id: agent_id.clone(),
                issued_unix: now,
                expires_unix: exp,
                key_epoch: 1,
                action: OpenC2Action::Set,
                target: OpenC2Target::XdrConfig {
                    config_json: r#"{"collectNetwork":false}"#.into(),
                    config_version: 4,
                    bundle_dsse: None,
                },
                args: BTreeMap::new(),
            },
            &c3_rescued,
        )
        .unwrap();
        assert!(dispatch_dsse_envelope(&ctx, valid_after).await);
        let ok_res = streamed.recv().await.unwrap();
        assert_eq!(ok_res.command_id, valid_after_id);
        assert_eq!(ok_res.status, pb::command_result::Status::Succeeded as i32);
        assert_eq!(ok_res.applied_config_version, 4);

        // 重启后从 trust-state.json 恢复的状态保持 root_version=2 & c3
        let persisted_trust = delivery::access(&queue, |s| s.trust_state()).await.unwrap();
        assert_eq!(persisted_trust.root_version(), 2);
        assert_eq!(
            persisted_trust.command_signer.unwrap().pubkey,
            c3_rescued.verifying_key().to_bytes()
        );

        drop(queue);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// 端到端 HTTPS-JSON 控制面测试：`/v1/xdr/enroll` + `/v1/xdr/poll` + `/v1/xdr/receipts` 二阶段 ACK
    #[tokio::test]
    async fn https_json_end_to_end_enroll_poll_dispatch_and_two_phase_receipts() {
        let (dir, queue) = test_queue();
        queue.health.set_control_mode("https-json");
        queue.health.set_data_sink("otlp-http");
        let pol = test_policy_controller(&dir);
        let trust = TrustController::new(TrustState::default());
        let hot = HotConfig::new(None);

        let agent_id = uuid::Uuid::new_v4().to_string();
        let signer = SigningKey::from_bytes(&[55u8; 32]);
        let attacker = SigningKey::from_bytes(&[66u8; 32]);
        let now = unix_secs(std::time::SystemTime::now()).unwrap();
        let exp = now + 3600;

        let cmd_ok_id = uuid::Uuid::new_v4().to_string();
        let cmd_safety_id = uuid::Uuid::new_v4().to_string();
        let cmd_forged_id = uuid::Uuid::new_v4().to_string();

        let env_ok = seal_openc2_command(
            &OpenC2CommandEnvelope {
                command_id: cmd_ok_id.clone(),
                target_agent_id: agent_id.clone(),
                issued_unix: now,
                expires_unix: exp,
                key_epoch: 1,
                action: OpenC2Action::Set,
                target: OpenC2Target::XdrConfig {
                    config_json: r#"{"collectNetwork":false}"#.into(),
                    config_version: 3,
                    bundle_dsse: None,
                },
                args: BTreeMap::new(),
            },
            &signer,
        )
        .unwrap();
        let env_safety = seal_openc2_command(
            &OpenC2CommandEnvelope {
                command_id: cmd_safety_id.clone(),
                target_agent_id: agent_id.clone(),
                issued_unix: now,
                expires_unix: exp,
                key_epoch: 1,
                action: OpenC2Action::Stop,
                target: OpenC2Target::Process {
                    pid: 4242,
                    xdr_process_guid: String::new(),
                },
                args: BTreeMap::new(),
            },
            &signer,
        )
        .unwrap();
        let env_forged = seal_openc2_command(
            &OpenC2CommandEnvelope {
                command_id: cmd_forged_id.clone(),
                target_agent_id: agent_id.clone(),
                issued_unix: now,
                expires_unix: exp,
                key_epoch: 1,
                action: OpenC2Action::Delete,
                target: OpenC2Target::XdrAgent {
                    target: String::new(),
                },
                args: BTreeMap::new(),
            },
            &attacker,
        )
        .unwrap();

        let received_receipts = Arc::new(Mutex::new(Vec::<HttpReceiptsRequest>::new()));
        let seen_polls = Arc::new(Mutex::new(Vec::<HttpPollRequest>::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_agent = agent_id.clone();
        let srv_signer_hex = xdr_proto::dsse::encode_hex(&signer.verifying_key().to_bytes());
        let srv_cmds = vec![
            DsseDoc::from_pb(&env_forged),
            DsseDoc::from_pb(&env_safety),
            DsseDoc::from_pb(&env_ok),
        ];
        let srv_rcpts = received_receipts.clone();
        let srv_polls = seen_polls.clone();

        let server = tokio::spawn(async move {
            // 3 个请求：enroll -> poll -> receipts
            for _ in 0..3 {
                let (tcp, _) = listener.accept().await.unwrap();
                let io = TokioIo::new(tcp);
                let srv_agent = srv_agent.clone();
                let srv_signer_hex = srv_signer_hex.clone();
                let srv_cmds = srv_cmds.clone();
                let srv_rcpts = srv_rcpts.clone();
                let srv_polls = srv_polls.clone();
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                            let path = req.uri().path().to_string();
                            let srv_agent = srv_agent.clone();
                            let srv_signer_hex = srv_signer_hex.clone();
                            let srv_cmds = srv_cmds.clone();
                            let srv_rcpts = srv_rcpts.clone();
                            let srv_polls = srv_polls.clone();
                            async move {
                                let raw = req.collect().await.unwrap().to_bytes();
                                let resp_bytes = match path.as_str() {
                                    "/v1/xdr/enroll" => {
                                        let _: HttpEnrollRequest =
                                            serde_json::from_slice(&raw).unwrap();
                                        serde_json::to_vec(&HttpEnrollResponse {
                                            agent_id: srv_agent,
                                            command_signer_hex: Some(srv_signer_hex),
                                            trust_rotation_dsse: None,
                                            config_bundle_dsse: None,
                                            policy_bundle_dsse: None,
                                            release_manifest_dsse: None,
                                            poll_interval_secs: Some(5),
                                            ..Default::default()
                                        })
                                        .unwrap()
                                    }
                                    "/v1/xdr/poll" => {
                                        let poll_req: HttpPollRequest =
                                            serde_json::from_slice(&raw).unwrap();
                                        srv_polls.lock().unwrap().push(poll_req);
                                        serde_json::to_vec(&HttpPollResponse {
                                            commands: srv_cmds,
                                            trust_rotation_dsse: None,
                                            config_bundle_dsse: None,
                                            policy_bundle_dsse: None,
                                            release_manifest_dsse: None,
                                            app_policy_bundle_dsse: None,
                                            network_policy_bundle_dsse: None,
                                            workload_isolated: None,
                                            next_poll_secs: Some(10),
                                        })
                                        .unwrap()
                                    }
                                    "/v1/xdr/receipts" => {
                                        let r: HttpReceiptsRequest =
                                            serde_json::from_slice(&raw).unwrap();
                                        let acked = r
                                            .receipts
                                            .iter()
                                            .map(|item| item.command_id.clone())
                                            .collect();
                                        srv_rcpts.lock().unwrap().push(r);
                                        serde_json::to_vec(&HttpReceiptsResponse {
                                            acked_command_ids: acked,
                                            rejected_command_ids: vec![],
                                        })
                                        .unwrap()
                                    }
                                    other => panic!("意外路径 {other}"),
                                };
                                Ok::<_, hyper::Error>(
                                    hyper::Response::builder()
                                        .status(200)
                                        .body(Full::new(Bytes::from(resp_bytes)))
                                        .unwrap(),
                                )
                            }
                        }),
                    )
                    .await;
            }
        });

        let http = HttpClient::with_pem_files(None, None, None).unwrap();
        let base = format!("http://{addr}");
        let (enrolled_id, poll_secs, _) =
            https_json_enroll(&http, &base, None, None, &hot, &pol, &trust, &queue)
                .await
                .unwrap();
        assert_eq!(enrolled_id, agent_id);
        assert_eq!(poll_secs, 5);
        assert_eq!(trust.snapshot().command_key_epoch(), 1);

        let ctx = make_ctx(&enrolled_id, hot.clone(), pol, trust, queue.clone(), None);
        let outcome = https_json_poll_once(&http, &base, &ctx).await.unwrap();
        assert!(matches!(
            outcome,
            PollOutcome::Continue { next_poll_secs: 10 }
        ));
        assert_eq!(queue.health.applied_config_version(), 3);

        // 验证 poll 请求携带了最新态势快照
        {
            let polls = seen_polls.lock().unwrap();
            assert_eq!(polls.len(), 1);
            assert_eq!(polls[0].signer_key_epoch, 1);
            let h_val = polls[0].health.as_ref().unwrap();
            assert_eq!(h_val["controlMode"], "https-json");
            assert_eq!(h_val["dataSink"], "otlp-http");
        }

        // 验证 /v1/xdr/receipts 仅收到 2 条已认证指令回执（伪造指令被静默丢弃），且全部已销账
        {
            let rcpt_batches = received_receipts.lock().unwrap();
            assert_eq!(rcpt_batches.len(), 1);
            let rcpts = &rcpt_batches[0].receipts;
            assert_eq!(rcpts.len(), 2);
            assert!(!rcpts.iter().any(|r| r.command_id == cmd_forged_id));
            let ok_r = rcpts.iter().find(|r| r.command_id == cmd_ok_id).unwrap();
            assert_eq!(ok_r.status_code, 200);
            assert_eq!(ok_r.applied_config_version, 3);
            let rej_r = rcpts
                .iter()
                .find(|r| r.command_id == cmd_safety_id)
                .unwrap();
            assert_eq!(rej_r.status_code, 500);
        }

        let agent_chk = agent_id.clone();
        let left = delivery::access(&queue, move |s| s.receipts.pending(&agent_chk))
            .await
            .unwrap();
        assert!(left.is_empty(), "经二阶段 ACK 后本地待上报回执必须清空");

        server.await.unwrap();
        drop(queue);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// `Static` 模式测试：稳定 UUID 跨重启保持、本地静态配置严格加载、事件落盘并导出至 OCSF JSONL。
    #[tokio::test]
    async fn static_mode_persists_stable_uuid_loads_local_config_and_flushes_jsonl() {
        let dir = std::env::temp_dir().join(format!("xdr-static-mode-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let spool_dir = dir.join("spool");
        let cfg_file = dir.join("static-config.json");
        let jsonl_file = dir.join("events.ocsf.jsonl");
        std::fs::write(
            &cfg_file,
            r#"{"configVersion":4,"collectProcess":false,"collectNetwork":false}"#,
        )
        .unwrap();

        let queue = delivery::Queue::new(
            spool::Spool::open(&spool_dir, 8 << 20).unwrap(),
            health::Health::new(),
        );
        let pol = test_policy_controller(&dir);
        let s1 = init_static_session(&queue, &pol, None, Some(&cfg_file))
            .await
            .unwrap();
        assert!(uuid::Uuid::parse_str(&s1.agent_id).is_ok());
        assert_eq!(s1.config_version, 4);

        // 模拟重启：复用稳定 UUID
        let cached = delivery::access(&queue, |s| s.session()).await.unwrap();
        let s2 = init_static_session(&queue, &pol, cached, Some(&cfg_file))
            .await
            .unwrap();
        assert_eq!(s2.agent_id, s1.agent_id);

        // 非法静态配置必须 fail-closed 报错
        let bad_cfg = dir.join("broken.json");
        std::fs::write(&bad_cfg, "{not-valid").unwrap();
        assert!(
            init_static_session(&queue, &pol, Some(s2.clone()), Some(&bad_cfg))
                .await
                .is_err()
        );

        // 写入事件并导出至 OCSF JSONL
        let aid = s2.agent_id.clone();
        delivery::access(&queue, move |s| {
            s.append(vec![pb::AgentEvent {
                agent_id: aid,
                ts_unix_ns: 1_700_000_000_000_000_000,
                class_uid: 1007,
                activity_id: 1,
                priority: pb::EventPriority::Critical as i32,
                raw_json: r#"{"class_uid":1007,"process":{"name":"id"}}"#.into(),
                ..Default::default()
            }])
        })
        .await
        .unwrap();

        let mut exporter = delivery::DataExporter::with_jsonl(
            ResourceMeta {
                agent_id: s2.agent_id.clone(),
                hostname: "static-host".into(),
                os: "linux".into(),
                arch: "x86_64".into(),
                service_name: "xdr-agent".into(),
                service_version: "0.1.0".into(),
                upstream_mode: "direct".into(),
                probe_layer: "host".into(),
                extra_attributes: Vec::new(),
            },
            delivery::JsonlTarget::File(jsonl_file.clone()),
        );
        delivery::flush(&queue, &mut exporter, &s2.agent_id)
            .await
            .unwrap();
        let lines = std::fs::read_to_string(&jsonl_file).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(lines.trim()).unwrap();
        assert_eq!(parsed["class_uid"], 1007);
        assert_eq!(parsed["xdr"]["agent_id"], s2.agent_id);

        drop(queue);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn receipt_replays_after_lost_ack_and_restart() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (connections, incoming) = tokio::sync::mpsc::channel(4);
        let accept = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                if connections
                    .send(Ok::<_, std::io::Error>(socket))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let (seen, _) = tokio::sync::mpsc::channel(4);
        let results = Arc::<Mutex<Vec<pb::CommandResult>>>::default();
        let mode = Arc::<std::sync::atomic::AtomicUsize>::default();
        let server = tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(AgentServiceServer::new(Server {
                    seen,
                    release_manifest: None,
                    results: results.clone(),
                    mode: mode.clone(),
                }))
                .serve_with_incoming(ReceiverStream::new(incoming)),
        );
        let mut client = AgentServiceClient::connect(local_uri(addr)).await.unwrap();
        let dir = std::env::temp_dir().join(format!("receipt-rpc-test-{}", uuid::Uuid::new_v4()));
        let agent = uuid::Uuid::new_v4().to_string();
        let command = pb::Command {
            id: uuid::Uuid::new_v4().to_string(),
            ..Default::default()
        };
        let queue = delivery::Queue::new(
            spool::Spool::open(&dir, 4 * 1024 * 1024).unwrap(),
            health::Health::new(),
        );
        let hot = HotConfig::new(None);
        let pol = test_policy_controller(&dir);
        let trust = TrustController::new(TrustState::default());
        let exp = unix_secs(std::time::SystemTime::now()).unwrap() + 3600;
        let (stream, mut streamed) = tokio::sync::mpsc::channel(4);
        let ctx = make_ctx(
            &agent,
            hot.clone(),
            pol.clone(),
            trust.clone(),
            queue.clone(),
            Some(stream.clone()),
        );
        assert!(run_command(ctx.clone(), command.clone(), exp).await);
        assert!(run_command(ctx.clone(), command.clone(), exp).await);
        assert_eq!(streamed.recv().await.unwrap().command_id, command.id);
        assert!(streamed.try_recv().is_err());
        mode.store(1, std::sync::atomic::Ordering::SeqCst);
        assert!(
            delivery::upload_receipts_once(&mut client, &queue, &agent)
                .await
                .is_err()
        );
        drop(ctx);
        drop(queue);
        let queue = delivery::Queue::new(
            spool::Spool::open(&dir, 4 * 1024 * 1024).unwrap(),
            health::Health::new(),
        );
        mode.store(2, std::sync::atomic::Ordering::SeqCst);
        assert!(
            delivery::upload_receipts_once(&mut client, &queue, &agent)
                .await
                .is_err()
        );
        mode.store(3, std::sync::atomic::Ordering::SeqCst);
        delivery::upload_receipts_once(&mut client, &queue, &agent)
            .await
            .unwrap();
        delivery::upload_receipts_once(&mut client, &queue, &agent)
            .await
            .unwrap();
        {
            let received = results.lock().unwrap();
            assert_eq!(received.len(), 3);
            assert!(received.iter().all(|r| r == &received[0]));
        }

        let ctx2 = make_ctx(&agent, hot, pol, trust, queue.clone(), Some(stream));
        assert!(run_command(ctx2.clone(), command.clone(), exp).await);
        assert!(streamed.try_recv().is_err(), "ACK 后重放不得再次执行");

        let old = pb::Command {
            id: uuid::Uuid::new_v4().to_string(),
            ..Default::default()
        };
        assert!(run_command(ctx2, old, exp).await);
        mode.store(0, std::sync::atomic::Ordering::SeqCst);
        delivery::upload_receipts_once(&mut client, &queue, &agent)
            .await
            .unwrap();
        let left = delivery::access(&queue, {
            let agent = agent.clone();
            move |s| s.receipts.pending(&agent)
        })
        .await
        .unwrap();
        assert!(left.is_empty());
        drop(queue);
        server.abort();
        accept.abort();
        std::fs::remove_dir_all(dir).unwrap();
    }

    async fn command_server(
        release_manifest: Option<pb::DsseEnvelope>,
    ) -> (
        AgentServiceClient<tonic::transport::Channel>,
        tokio::sync::mpsc::Receiver<()>,
        [tokio::task::JoinHandle<()>; 2],
    ) {
        tokio::task::spawn_blocking(upgrade::self_sha256)
            .await
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (connections, incoming) = tokio::sync::mpsc::channel(4);
        let accept = tokio::spawn(async move {
            loop {
                let socket = listener.accept().await.map(|(s, _)| s);
                if connections.send(socket).await.is_err() {
                    return;
                }
            }
        });
        let (seen, calls) = tokio::sync::mpsc::channel(4);
        let server = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(AgentServiceServer::new(Server {
                    seen,
                    results: Default::default(),
                    mode: Default::default(),
                    release_manifest,
                }))
                .serve_with_incoming(ReceiverStream::new(incoming))
                .await;
        });
        let client = AgentServiceClient::connect(local_uri(addr)).await.unwrap();
        (client, calls, [server, accept])
    }

    #[tokio::test]
    async fn command_stream_reconnects_without_event_stream_restart() {
        let (client, mut calls, tasks) = command_server(None).await;
        let (dir, queue) = test_queue();
        let pol = test_policy_controller(&dir);
        let trust = TrustController::new(TrustState::default());
        let commands = tokio::spawn(command_loop(
            client,
            "reconnect-test".into(),
            None,
            xdr_proto::DEFAULT_GROUP.into(),
            HotConfig::new(None),
            pol,
            trust,
            queue,
        ));
        let result = tokio::time::timeout(Duration::from_secs(8), async {
            assert!(calls.recv().await.is_some());
            assert!(calls.recv().await.is_some());
        })
        .await;
        commands.abort();
        tasks.iter().for_each(|t| t.abort());
        let _ = commands.await;
        std::fs::remove_dir_all(dir).unwrap();
        result.unwrap();
    }

    #[tokio::test]
    async fn command_loop_ends_session_when_upgrade_is_pending() {
        let rel_sk = SigningKey::from_bytes(&[77u8; 32]);
        let manifest = seal_release_manifest(
            &ReleaseManifestPayload {
                version: "0.2.0".into(),
                platform: upgrade::current_platform(),
                sha256: "f".repeat(64),
                download_url: String::new(),
                key_epoch: Some(1),
            },
            Some(&rel_sk),
        )
        .unwrap();
        let (client, mut calls, tasks) = command_server(Some(manifest)).await;
        let (dir, queue) = test_queue();
        let pol = test_policy_controller(&dir);
        let trust = TrustController::new(TrustState {
            release_signer: Some(RoleKey {
                pubkey: rel_sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            ..Default::default()
        });
        let commands = tokio::spawn(command_loop(
            client,
            "reconnect-test".into(),
            None,
            xdr_proto::DEFAULT_GROUP.into(),
            HotConfig::new(None),
            pol,
            trust,
            queue,
        ));
        assert!(calls.recv().await.is_some(), "先建立一次指令流");
        let ended = tokio::time::timeout(Duration::from_secs(10), commands).await;
        tasks.iter().for_each(|t| t.abort());
        std::fs::remove_dir_all(dir).unwrap();
        assert!(ended.is_ok(), "有待升级时指令通道断开应结束会话");
    }

    #[test]
    fn clock_before_unix_epoch_is_rejected_not_zero() {
        let before = std::time::UNIX_EPOCH - Duration::from_secs(1);
        assert!(unix_secs(before).is_err());
        assert!(unix_secs(std::time::SystemTime::now()).unwrap() > 0);
    }

    #[test]
    fn validates_startup_community_id_seed_and_keepalive_interval_fail_closed() {
        assert_eq!(parse_community_id_seed("").unwrap(), 0);
        assert_eq!(parse_community_id_seed("0").unwrap(), 0);
        assert_eq!(parse_community_id_seed(" 65535 ").unwrap(), 65535);
        assert!(parse_community_id_seed("-1").is_err());
        assert!(parse_community_id_seed("65536").is_err());
        assert!(parse_community_id_seed("not-a-seed").is_err());

        assert_eq!(xdr_proto::parse_keepalive_interval_secs("").unwrap(), 1800);
        assert_eq!(xdr_proto::parse_keepalive_interval_secs("2").unwrap(), 2);
        assert!(xdr_proto::parse_keepalive_interval_secs("0").is_err());
        assert!(xdr_proto::parse_keepalive_interval_secs("86401").is_err());
        assert!(xdr_proto::parse_keepalive_interval_secs("abc").is_err());
    }

    #[tokio::test]
    async fn trust_state_mutations_immediately_refresh_self_defense_inodes() {
        let (dir, queue) = test_queue();
        let backend = policy::SimulatedKernelBackend::new(std::process::id());
        let pol = policy::PolicyController::with_path_and_backend(
            dir.join("lsm-policy.dsse.json"),
            backend.clone(),
        );
        let trust_path = delivery::access(&queue, |s| Ok(s.trust_state_path()))
            .await
            .unwrap();
        pol.set_trust_state_path(trust_path.clone());

        let c1 = SigningKey::from_bytes(&[41u8; 32]);
        let c2 = SigningKey::from_bytes(&[42u8; 32]);
        let trust = TrustController::new(TrustState::default());

        // 1. TOFU 首次钉扎落盘后立即刷新 PROTECTED_INODES
        trust
            .pin_tofu(&queue, &pol, &c1.verifying_key().to_bytes())
            .await;
        assert_eq!(
            backend
                .refresh_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert!(backend.last_protected.lock().unwrap().contains(&trust_path));

        // 2. 在线双签轮换原子替换 trust-state.json 后立即再次刷新 PROTECTED_INODES
        let now = unix_secs(std::time::SystemTime::now()).unwrap();
        let rot = seal_trust_rotation(
            &TrustRotationPayload {
                mode: TrustRotationMode::OnlineRotate,
                scope: "fleet".into(),
                issued_unix: now,
                expires_unix: now + 3600,
                role: Some(TrustRole::Command),
                prev_pubkey: Some(c1.verifying_key().to_bytes()),
                next_pubkey: Some(c2.verifying_key().to_bytes()),
                next_key_epoch: Some(2),
                next_min_valid_key_epoch: Some(2),
                next_root_version: None,
                next_root: None,
                command_signer: None,
                policy_signer: None,
                release_signer: None,
                clear_policy_signer: false,
                clear_release_signer: false,
            },
            &[&c1, &c2],
        )
        .unwrap();
        trust
            .apply_rotation(&rot, "agent-1", now, &queue, &pol)
            .await
            .unwrap();
        assert_eq!(
            backend
                .refresh_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            2
        );

        drop(queue);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn async_command_concurrency_is_capped_by_semaphore() {
        let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_ASYNC_CMDS));
        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT_ASYNC_CMDS {
            held.push(sem.clone().try_acquire_owned().expect("上限内应获准"));
        }
        assert!(
            sem.clone().try_acquire_owned().is_err(),
            "超过 {MAX_CONCURRENT_ASYNC_CMDS} 个并发异步指令应拒绝"
        );
        held.pop();
        assert!(
            sem.try_acquire_owned().is_ok(),
            "释放一个槽位后应恢复可获取"
        );
    }

    #[tokio::test]
    async fn non_uuid_command_id_is_rejected_without_receipt_and_safety_reserve_error_suppresses_unpersisted_send()
     {
        let (dir, queue) = test_queue();
        let pol = test_policy_controller(&dir);
        let sk = SigningKey::from_bytes(&[79u8; 32]);
        let trust = TrustController::new(TrustState {
            command_signer: Some(RoleKey {
                pubkey: sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            ..Default::default()
        });
        let agent_id = uuid::Uuid::new_v4().to_string();
        let hot = HotConfig::new(None);
        let now = unix_secs(std::time::SystemTime::now()).unwrap();
        let (stream, mut streamed) = tokio::sync::mpsc::channel(8);
        let ctx = make_ctx(
            &agent_id,
            hot.clone(),
            pol.clone(),
            trust.clone(),
            queue.clone(),
            Some(stream.clone()),
        );

        // 1. Valid Ed25519 signature with non-UUID / uppercase / nil command_id -> AuthenticationFailed:
        //    keep stream alive (`true`), zero receipt sent, zero receipt persisted.
        for bad_cid in [
            "cmd-host-non-uuid",
            "550E8400-E29B-41D4-A716-446655440000",
            "00000000-0000-0000-0000-000000000000",
        ] {
            let env = seal_openc2_command(
                &OpenC2CommandEnvelope {
                    command_id: bad_cid.into(),
                    target_agent_id: agent_id.clone(),
                    issued_unix: now - 5,
                    expires_unix: now + 3600,
                    key_epoch: 1,
                    action: OpenC2Action::Stop,
                    target: OpenC2Target::Process {
                        pid: 0,
                        xdr_process_guid: String::new(),
                    },
                    args: BTreeMap::new(),
                },
                &sk,
            )
            .unwrap();
            assert!(dispatch_dsse_envelope(&ctx, env).await);
        }
        assert!(
            streamed.try_recv().is_err(),
            "non-canonical command_id must never emit a streamed receipt"
        );
        let pending = delivery::access(&queue, {
            let aid = agent_id.clone();
            move |s| s.receipts.pending(&aid)
        })
        .await
        .unwrap();
        assert!(pending.is_empty());

        // 2. record_safety_rejection with un-reservable expires_unix <= 0 MUST NOT send unpersisted receipt!
        let valid_cid = uuid::Uuid::new_v4().to_string();
        assert!(record_safety_rejection(&ctx, &valid_cid, 0, "missing guid".into()).await);
        assert!(
            streamed.try_recv().is_err(),
            "reserve failure on SafetyRejected must NOT emit unpersisted receipt"
        );

        drop(ctx);
        drop(queue);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn https_json_enroll_rejects_non_canonical_agent_id_and_poll_short_circuits_on_reserve_failure()
     {
        let (dir, queue) = test_queue();
        let pol = test_policy_controller(&dir);
        let sk = SigningKey::from_bytes(&[81u8; 32]);
        let trust = TrustController::new(TrustState {
            command_signer: Some(RoleKey {
                pubkey: sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            ..Default::default()
        });
        let hot = HotConfig::new(None);
        let http_client = HttpClient::with_pem_bytes(None, None, None).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let endpoint = format!("http://{addr}");

        // Sequence of /v1/xdr/enroll responses:
        // 0: 404 (tests cached_agent_id fallback: non-UUID MUST fail, canonical UUID succeeds)
        // 1: 404 (with valid cached UUID)
        // 2: 200 uppercase UUID -> MUST fail
        // 3: 200 nil UUID -> MUST fail
        // 4: 200 whitespace-padded UUID -> MUST fail
        // 5: 200 canonical lowercase UUID -> MUST succeed
        let valid_uuid = uuid::Uuid::new_v4().to_string();
        let valid_uuid_srv = valid_uuid.clone();
        let poll_cid_1 = uuid::Uuid::new_v4().to_string();
        let poll_cid_2 = uuid::Uuid::new_v4().to_string();
        let now = unix_secs(std::time::SystemTime::now()).unwrap();
        let poll_cmd_1 = DsseDoc::from_pb(
            &seal_openc2_command(
                &OpenC2CommandEnvelope {
                    command_id: poll_cid_1.clone(),
                    target_agent_id: valid_uuid.clone(),
                    issued_unix: now - 5,
                    expires_unix: now + 3600,
                    key_epoch: 1,
                    action: OpenC2Action::Delete,
                    target: OpenC2Target::XdrAgent {
                        target: String::new(),
                    },
                    args: BTreeMap::new(),
                },
                &sk,
            )
            .unwrap(),
        );
        let poll_cmd_2 = DsseDoc::from_pb(
            &seal_openc2_command(
                &OpenC2CommandEnvelope {
                    command_id: poll_cid_2.clone(),
                    target_agent_id: valid_uuid.clone(),
                    issued_unix: now - 5,
                    expires_unix: now + 3600,
                    key_epoch: 1,
                    action: OpenC2Action::Delete,
                    target: OpenC2Target::XdrAgent {
                        target: String::new(),
                    },
                    args: BTreeMap::new(),
                },
                &sk,
            )
            .unwrap(),
        );

        let enroll_idx = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let enroll_idx_srv = Arc::clone(&enroll_idx);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let io = TokioIo::new(stream);
                let idx_c = Arc::clone(&enroll_idx_srv);
                let ok_aid = valid_uuid_srv.clone();
                let c1 = poll_cmd_1.clone();
                let c2 = poll_cmd_2.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let path = req.uri().path().to_string();
                        let idx_c = Arc::clone(&idx_c);
                        let ok_aid = ok_aid.clone();
                        let c1 = c1.clone();
                        let c2 = c2.clone();
                        async move {
                            let _ = req.into_body().collect().await;
                            match path.as_str() {
                                "/v1/xdr/enroll" => {
                                    let step =
                                        idx_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                    let (status, body) = match step {
                                        0 | 1 => (404, b"{}".to_vec()),
                                        2 => (
                                            200,
                                            serde_json::to_vec(&HttpEnrollResponse {
                                                agent_id: "550E8400-E29B-41D4-A716-446655440000"
                                                    .into(),
                                                ..Default::default()
                                            })
                                            .unwrap(),
                                        ),
                                        3 => (
                                            200,
                                            serde_json::to_vec(&HttpEnrollResponse {
                                                agent_id: "00000000-0000-0000-0000-000000000000"
                                                    .into(),
                                                ..Default::default()
                                            })
                                            .unwrap(),
                                        ),
                                        4 => (
                                            200,
                                            serde_json::to_vec(&HttpEnrollResponse {
                                                agent_id: format!(" {ok_aid} "),
                                                ..Default::default()
                                            })
                                            .unwrap(),
                                        ),
                                        _ => (
                                            200,
                                            serde_json::to_vec(&HttpEnrollResponse {
                                                agent_id: ok_aid,
                                                ..Default::default()
                                            })
                                            .unwrap(),
                                        ),
                                    };
                                    Ok::<_, hyper::Error>(
                                        hyper::Response::builder()
                                            .status(status)
                                            .body(Full::new(Bytes::from(body)))
                                            .unwrap(),
                                    )
                                }
                                "/v1/xdr/poll" => {
                                    let body = serde_json::to_vec(&HttpPollResponse {
                                        commands: vec![c1, c2],
                                        next_poll_secs: Some(15),
                                        ..Default::default()
                                    })
                                    .unwrap();
                                    Ok(hyper::Response::builder()
                                        .status(200)
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap())
                                }
                                "/v1/xdr/receipts" => {
                                    let body = serde_json::to_vec(&HttpReceiptsResponse {
                                        acked_command_ids: vec![],
                                        rejected_command_ids: vec![],
                                    })
                                    .unwrap();
                                    Ok(hyper::Response::builder()
                                        .status(200)
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap())
                                }
                                _ => Ok(hyper::Response::builder()
                                    .status(404)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap()),
                            }
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        // Step 0: 404 with non-canonical cached_agent_id MUST fail closed
        assert!(
            https_json_enroll(
                &http_client,
                &endpoint,
                Some("550E8400-E29B-41D4-A716-446655440000"),
                None,
                &hot,
                &pol,
                &trust,
                &queue
            )
            .await
            .is_err()
        );
        // Step 1: 404 with canonical cached_agent_id succeeds
        let (fallback_id, _, _) = https_json_enroll(
            &http_client,
            &endpoint,
            Some(&valid_uuid),
            None,
            &hot,
            &pol,
            &trust,
            &queue,
        )
        .await
        .unwrap();
        assert_eq!(fallback_id, valid_uuid);
        // Steps 2..=4: uppercase, nil, whitespace-padded UUIDs MUST fail
        for _ in 0..3 {
            assert!(
                https_json_enroll(
                    &http_client,
                    &endpoint,
                    None,
                    None,
                    &hot,
                    &pol,
                    &trust,
                    &queue
                )
                .await
                .is_err()
            );
        }
        // Step 5: canonical lowercase UUID succeeds
        let (enrolled_id, _, _) = https_json_enroll(
            &http_client,
            &endpoint,
            None,
            None,
            &hot,
            &pol,
            &trust,
            &queue,
        )
        .await
        .unwrap();
        assert_eq!(enrolled_id, valid_uuid);

        // Poll short-circuit test: fill 256 receipt slots so Receipts::reserve returns Err on cmd 1,
        // then verify https_json_poll_once breaks cleanly without executing cmd 1 or cmd 2.
        let aid_fill = valid_uuid.clone();
        delivery::access(&queue, move |s| {
            for i in 0..256u32 {
                let cid = format!("00000000-0000-4000-8000-{i:012}");
                let _ = s.receipts.reserve(&aid_fill, &cid, now + 3600);
            }
            Ok(())
        })
        .await
        .unwrap();
        let ctx = make_ctx(&valid_uuid, hot, pol, trust, queue.clone(), None);
        assert!(
            https_json_poll_once(&http_client, &endpoint, &ctx)
                .await
                .is_ok()
        );
        let pending = delivery::access(&queue, {
            let aid = valid_uuid.clone();
            move |s| s.receipts.pending(&aid)
        })
        .await
        .unwrap();
        assert!(!pending.iter().any(|r| r.command_id == poll_cid_1));
        assert!(!pending.iter().any(|r| r.command_id == poll_cid_2));

        srv.abort();
        drop(ctx);
        drop(queue);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn register_request_includes_group_label_only_when_explicit() {
        let unset = register_request(None);
        assert!(unset.labels.is_empty());

        let dmz = register_request(Some("dmz-web"));
        assert_eq!(dmz.labels.len(), 1);
        assert_eq!(dmz.labels.get("group").map(String::as_str), Some("dmz-web"));

        let explicit_default = register_request(Some(xdr_proto::DEFAULT_GROUP));
        assert_eq!(
            explicit_default.labels.get("group").map(String::as_str),
            Some("default")
        );
    }

    #[tokio::test]
    async fn agent_config_and_lsm_bundles_enforce_group_scope_and_reject_service_and_unregistered_agent_scope()
     {
        let (dir, queue) = test_queue();
        let pol = test_policy_controller(&dir);
        let sk = SigningKey::from_bytes(&[83u8; 32]);
        let trust_state = TrustState {
            command_signer: Some(RoleKey {
                pubkey: sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            ..Default::default()
        };
        let trust = TrustController::new(trust_state.clone());
        let hot = HotConfig::new(None);

        let seal_cfg = |scope: &str, ver: u64| {
            seal_policy_bundle(
                &PolicyBundlePayload {
                    scope: scope.into(),
                    policy_kind: POLICY_KIND_AGENT_CONFIG.into(),
                    policy_version: ver,
                    key_epoch: 1,
                    raw_policy: format!(r#"{{"configVersion":{ver},"collectNetwork":false}}"#),
                },
                &sk,
            )
            .unwrap()
        };
        let seal_lsm = |scope: &str, ver: u64| {
            seal_policy_bundle(
                &PolicyBundlePayload {
                    scope: scope.into(),
                    policy_kind: POLICY_KIND_LSM.into(),
                    policy_version: ver,
                    key_epoch: 1,
                    raw_policy: format!(r#"{{"version":{ver},"mode":"observe_only","rules":[]}}"#),
                },
                &sk,
            )
            .unwrap()
        };

        // 1. 未注册状态（agent_id = ""）：
        //    - host_scope_ctx("", "dmz-web") 下 agent_config 验签允许 "fleet" 与匹配 "group:dmz-web"，
        //      fail-closed 拒绝 "agent:*"、裸 <id>、不匹配 "group:other" 与 "service:*"
        let cfg_fleet_v1 = seal_cfg("fleet", 1);
        assert_eq!(
            trust_state
                .verify_policy_bundle_with_context(
                    &cfg_fleet_v1,
                    host_scope_ctx("", "dmz-web"),
                    POLICY_KIND_AGENT_CONFIG,
                )
                .expect("未注册态应接受 fleet agent_config 包")
                .policy_version,
            1
        );

        let cfg_grp_v2 = seal_cfg("group:dmz-web", 2);
        assert_eq!(
            trust_state
                .verify_policy_bundle_with_context(
                    &cfg_grp_v2,
                    host_scope_ctx("", "dmz-web"),
                    POLICY_KIND_AGENT_CONFIG,
                )
                .expect("未注册态应接受匹配 group:dmz-web agent_config 包")
                .policy_version,
            2
        );

        for rejected_scope in ["agent-1", "agent:agent-1", "group:other", "service:crm"] {
            let env = seal_cfg(rejected_scope, 3);
            assert!(
                trust_state
                    .verify_policy_bundle_with_context(
                        &env,
                        host_scope_ctx("", "dmz-web"),
                        POLICY_KIND_AGENT_CONFIG,
                    )
                    .is_err(),
                "未注册态 agent_config 必须拒绝 scope={rejected_scope:?}"
            );
            assert!(
                hot.apply_signed_bundle(&env, &trust_state, "", "dmz-web", &queue, &pol)
                    .await
                    .is_err(),
                "HotConfig::apply_signed_bundle 未注册态必须拒绝 scope={rejected_scope:?}"
            );
        }

        //    - 未注册态 lsm_policy 同样允许 "fleet" / "group:dmz-web"，拒绝 "agent:*" / 裸 <id>
        let lsm_unreg_grp = seal_lsm("group:dmz-web", 1);
        assert_eq!(
            pol.apply_signed_bundle(&lsm_unreg_grp, &trust_state, "", "dmz-web", &queue.health)
                .expect("未注册态应接受匹配 group:dmz-web lsm_policy 包")
                .version,
            1
        );
        for rejected_scope in ["agent-1", "agent:agent-1", "group:other", "service:crm"] {
            assert!(
                pol.apply_signed_bundle(
                    &seal_lsm(rejected_scope, 2),
                    &trust_state,
                    "",
                    "dmz-web",
                    &queue.health,
                )
                .is_err(),
                "未注册态 lsm_policy 必须拒绝 scope={rejected_scope:?}"
            );
        }

        // 2. 已注册状态通过统一 dispatch_dsse_envelope 校验 lsm_policy 与 agent_config 作用域隔离
        let agent_id = uuid::Uuid::new_v4().to_string();
        let mut ctx = make_ctx(
            &agent_id,
            hot.clone(),
            pol.clone(),
            trust,
            queue.clone(),
            None,
        );
        ctx.group = "dmz-web".to_string();

        // 先应用 fleet agent_config v1
        assert!(dispatch_dsse_envelope(&ctx, cfg_fleet_v1).await);
        assert_eq!(hot.snapshot().unwrap().config_version, 1);

        // 不匹配分组与 service:* 均不生效
        for bad_scope in ["group:other", "service:payments-api"] {
            assert!(dispatch_dsse_envelope(&ctx, seal_cfg(bad_scope, 5)).await);
            assert!(dispatch_dsse_envelope(&ctx, seal_lsm(bad_scope, 5)).await);
        }
        assert_eq!(hot.snapshot().unwrap().config_version, 1);
        assert_eq!(pol.current_version(), 1);

        // 匹配 group:dmz-web 与 fleet 正常生效
        assert!(dispatch_dsse_envelope(&ctx, seal_cfg("group:dmz-web", 4)).await);
        assert!(dispatch_dsse_envelope(&ctx, seal_lsm("group:dmz-web", 4)).await);
        assert_eq!(hot.snapshot().unwrap().config_version, 4);
        assert_eq!(pol.current_version(), 4);

        assert!(dispatch_dsse_envelope(&ctx, seal_lsm("fleet", 6)).await);
        assert_eq!(pol.current_version(), 6);

        drop(ctx);
        drop(queue);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn session_changed_detects_group_scoped_policy_and_config_updates_and_sends_group_label()
    {
        struct ScopedRegisterServer {
            seen_labels: Arc<Mutex<Vec<std::collections::HashMap<String, String>>>>,
            response: Arc<Mutex<pb::RegisterResponse>>,
        }

        #[tonic::async_trait]
        impl AgentService for ScopedRegisterServer {
            async fn report_command_result(
                &self,
                _: Request<pb::CommandResult>,
            ) -> Result<Response<pb::CommandResultAck>, Status> {
                Err(Status::unimplemented("unused"))
            }

            async fn report_health(
                &self,
                _: Request<pb::HealthRequest>,
            ) -> Result<Response<pb::HealthAck>, Status> {
                Err(Status::unimplemented("unused"))
            }

            async fn register(
                &self,
                request: Request<pb::RegisterRequest>,
            ) -> Result<Response<pb::RegisterResponse>, Status> {
                self.seen_labels
                    .lock()
                    .unwrap()
                    .push(request.into_inner().labels);
                Ok(Response::new(self.response.lock().unwrap().clone()))
            }

            type DownloadAgentStream =
                tokio_stream::Iter<std::vec::IntoIter<Result<pb::AgentChunk, Status>>>;
            async fn download_agent(
                &self,
                _: Request<pb::DownloadRequest>,
            ) -> Result<Response<Self::DownloadAgentStream>, Status> {
                Err(Status::unimplemented("unused"))
            }

            type CommandsStream =
                tokio_stream::Iter<std::vec::IntoIter<Result<pb::DsseEnvelope, Status>>>;
            async fn commands(
                &self,
                _: Request<Streaming<pb::CommandResult>>,
            ) -> Result<Response<Self::CommandsStream>, Status> {
                Err(Status::unimplemented("unused"))
            }
        }

        tokio::task::spawn_blocking(upgrade::self_sha256)
            .await
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (connections, incoming) = tokio::sync::mpsc::channel(4);
        let accept = tokio::spawn(async move {
            loop {
                let socket = listener.accept().await.map(|(s, _)| s);
                if connections.send(socket).await.is_err() {
                    return;
                }
            }
        });

        let agent_id = uuid::Uuid::new_v4().to_string();
        let seen_labels = Arc::new(Mutex::new(Vec::new()));
        let response = Arc::new(Mutex::new(pb::RegisterResponse {
            agent_id: agent_id.clone(),
            ..Default::default()
        }));
        let server = tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(AgentServiceServer::new(ScopedRegisterServer {
                    seen_labels: seen_labels.clone(),
                    response: response.clone(),
                }))
                .serve_with_incoming(ReceiverStream::new(incoming)),
        );
        let client = AgentServiceClient::connect(local_uri(addr)).await.unwrap();

        let (dir, queue) = test_queue();
        let pol = test_policy_controller(&dir);
        let sk = SigningKey::from_bytes(&[85u8; 32]);
        let trust = TrustController::new(TrustState {
            command_signer: Some(RoleKey {
                pubkey: sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            ..Default::default()
        });
        let hot = HotConfig::new(Some(pb::RegisterResponse {
            agent_id: agent_id.clone(),
            config_json: r#"{"configVersion":1}"#.into(),
            config_version: 1,
            ..Default::default()
        }));

        let seal_bundle = |scope: &str, kind: &str, ver: u64, raw: &str| {
            seal_policy_bundle(
                &PolicyBundlePayload {
                    scope: scope.into(),
                    policy_kind: kind.into(),
                    policy_version: ver,
                    key_epoch: 1,
                    raw_policy: raw.into(),
                },
                &sk,
            )
            .unwrap()
        };

        // 1. 不匹配分组的 group:other 与 service:crm 高版本包不得触发重连
        *response.lock().unwrap() = pb::RegisterResponse {
            agent_id: agent_id.clone(),
            policy_bundle_dsse: Some(seal_bundle(
                "group:other",
                POLICY_KIND_LSM,
                9,
                r#"{"version":9,"mode":"observe_only","rules":[]}"#,
            )),
            config_bundle_dsse: Some(seal_bundle(
                "service:crm",
                POLICY_KIND_AGENT_CONFIG,
                9,
                r#"{"configVersion":9}"#,
            )),
            ..Default::default()
        };
        assert!(
            !session_changed(
                client.clone(),
                &agent_id,
                Some("dmz-web"),
                "dmz-web",
                &hot,
                &pol,
                &trust,
            )
            .await
        );

        // 2. 匹配 group:dmz-web 的新版 lsm_policy 必须被 session_changed 检测到
        *response.lock().unwrap() = pb::RegisterResponse {
            agent_id: agent_id.clone(),
            policy_bundle_dsse: Some(seal_bundle(
                "group:dmz-web",
                POLICY_KIND_LSM,
                2,
                r#"{"version":2,"mode":"observe_only","rules":[]}"#,
            )),
            ..Default::default()
        };
        assert!(
            session_changed(
                client.clone(),
                &agent_id,
                Some("dmz-web"),
                "dmz-web",
                &hot,
                &pol,
                &trust,
            )
            .await
        );

        // 3. 匹配 group:dmz-web 的新版 agent_config 也必须被 session_changed 检测到
        *response.lock().unwrap() = pb::RegisterResponse {
            agent_id: agent_id.clone(),
            config_bundle_dsse: Some(seal_bundle(
                "group:dmz-web",
                POLICY_KIND_AGENT_CONFIG,
                3,
                r#"{"configVersion":3}"#,
            )),
            ..Default::default()
        };
        assert!(
            session_changed(
                client.clone(),
                &agent_id,
                Some("dmz-web"),
                "dmz-web",
                &hot,
                &pol,
                &trust,
            )
            .await
        );

        // 4. 验证 RegisterRequest 透传了显式 labels["group"] = "dmz-web"
        let captured = seen_labels.lock().unwrap();
        assert_eq!(captured.len(), 3);
        for labels in captured.iter() {
            assert_eq!(labels.get("group").map(String::as_str), Some("dmz-web"));
        }

        server.abort();
        accept.abort();
        drop(queue);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn https_json_enroll_propagates_explicit_group_and_syncs_group_scoped_bundles() {
        let (dir, queue) = test_queue();
        let pol = test_policy_controller(&dir);
        let sk = SigningKey::from_bytes(&[87u8; 32]);
        let trust = TrustController::new(TrustState {
            command_signer: Some(RoleKey {
                pubkey: sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            ..Default::default()
        });
        let hot = HotConfig::new(None);
        let agent_id = uuid::Uuid::new_v4().to_string();

        let cfg_env = seal_policy_bundle(
            &PolicyBundlePayload {
                scope: "group:dmz-web".into(),
                policy_kind: POLICY_KIND_AGENT_CONFIG.into(),
                policy_version: 5,
                key_epoch: 1,
                raw_policy: r#"{"configVersion":5,"collectNetwork":false}"#.into(),
            },
            &sk,
        )
        .unwrap();
        let lsm_env = seal_policy_bundle(
            &PolicyBundlePayload {
                scope: "group:dmz-web".into(),
                policy_kind: POLICY_KIND_LSM.into(),
                policy_version: 7,
                key_epoch: 1,
                raw_policy: r#"{"version":7,"mode":"observe_only","rules":[]}"#.into(),
            },
            &sk,
        )
        .unwrap();

        let seen_enroll = Arc::new(Mutex::new(Vec::<HttpEnrollRequest>::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_seen = seen_enroll.clone();
        let srv_aid = agent_id.clone();
        let srv_cfg = DsseDoc::from_pb(&cfg_env);
        let srv_lsm = DsseDoc::from_pb(&lsm_env);
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let io = TokioIo::new(tcp);
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    io,
                    service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let srv_seen = srv_seen.clone();
                        let srv_aid = srv_aid.clone();
                        let srv_cfg = srv_cfg.clone();
                        let srv_lsm = srv_lsm.clone();
                        async move {
                            let raw = req.collect().await.unwrap().to_bytes();
                            let parsed: HttpEnrollRequest = serde_json::from_slice(&raw).unwrap();
                            srv_seen.lock().unwrap().push(parsed);
                            let body = serde_json::to_vec(&HttpEnrollResponse {
                                agent_id: srv_aid,
                                config_bundle_dsse: Some(srv_cfg),
                                policy_bundle_dsse: Some(srv_lsm),
                                poll_interval_secs: Some(15),
                                ..Default::default()
                            })
                            .unwrap();
                            Ok::<_, hyper::Error>(
                                hyper::Response::builder()
                                    .status(200)
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    }),
                )
                .await;
        });

        let http = HttpClient::with_pem_files(None, None, None).unwrap();
        let base = format!("http://{addr}");
        let (enrolled_id, _, _) = https_json_enroll(
            &http,
            &base,
            None,
            Some("dmz-web"),
            &hot,
            &pol,
            &trust,
            &queue,
        )
        .await
        .unwrap();
        assert_eq!(enrolled_id, agent_id);
        assert_eq!(hot.snapshot().unwrap().config_version, 5);
        assert_eq!(pol.current_version(), 7);

        srv.await.unwrap();
        {
            let reqs = seen_enroll.lock().unwrap();
            assert_eq!(reqs.len(), 1);
            assert_eq!(
                reqs[0].labels.get("group").map(String::as_str),
                Some("dmz-web")
            );
        }

        drop(queue);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn state_mutations_refresh_self_defense_inodes_across_session_safety_reject_and_commands()
    {
        use std::sync::atomic::Ordering;

        let (dir, queue) = test_queue();
        let backend = policy::SimulatedKernelBackend::new(std::process::id());
        let pol = policy::PolicyController::with_path_and_backend(
            dir.join("lsm-policy.dsse.json"),
            backend.clone(),
        );
        let trust = TrustController::new(TrustState::default());
        let agent_id = uuid::Uuid::new_v4().to_string();
        let hot = HotConfig::new(None);
        let exp = unix_secs(std::time::SystemTime::now()).unwrap() + 3600;

        // 1. init_static_session (save_session) 必须刷新自保护 Inode
        let before_static = backend.refresh_calls.load(Ordering::SeqCst);
        let static_sess = init_static_session(&queue, &pol, None, None).await.unwrap();
        assert!(uuid::Uuid::parse_str(&static_sess.agent_id).is_ok());
        assert_eq!(
            backend.refresh_calls.load(Ordering::SeqCst),
            before_static + 1,
            "init_static_session 写盘 session 后必须刷新 PROTECTED_INODES"
        );

        // 2. HotConfig::apply_config_json (save_session) 必须刷新自保护 Inode
        let before_cfg = backend.refresh_calls.load(Ordering::SeqCst);
        hot.apply_config_json(
            &agent_id,
            r#"{"configVersion":2,"collectNetwork":false}"#,
            2,
            &queue,
            &pol,
        )
        .await
        .unwrap();
        assert_eq!(
            backend.refresh_calls.load(Ordering::SeqCst),
            before_cfg + 1,
            "HotConfig::apply_config_json 写盘 session 后必须刷新 PROTECTED_INODES"
        );

        let (stream_tx, mut streamed) = tokio::sync::mpsc::channel(8);
        let ctx = make_ctx(
            &agent_id,
            hot.clone(),
            pol.clone(),
            trust,
            queue.clone(),
            Some(stream_tx),
        );

        // 3. record_safety_rejection (reserve + finish) 必须刷新自保护 Inode（共 2 次）
        let before_reject = backend.refresh_calls.load(Ordering::SeqCst);
        let rej_cid = uuid::Uuid::new_v4().to_string();
        assert!(record_safety_rejection(&ctx, &rej_cid, exp, "missing allowlist".into()).await);
        let rej_res = streamed.recv().await.unwrap();
        assert_eq!(rej_res.command_id, rej_cid);
        assert_eq!(
            backend.refresh_calls.load(Ordering::SeqCst),
            before_reject + 2,
            "record_safety_rejection 在 reserve 与 finish 后必须各刷新一次 PROTECTED_INODES"
        );

        // 4. run_command (reserve + finish) 必须刷新自保护 Inode
        let before_cmd = backend.refresh_calls.load(Ordering::SeqCst);
        let cmd = pb::Command {
            id: uuid::Uuid::new_v4().to_string(),
            kind: pb::CommandKind::KillProcess as i32,
            pid: 0,
            ..Default::default()
        };
        assert!(run_command(ctx.clone(), cmd, exp).await);
        let _ = streamed.recv().await.unwrap();
        assert_eq!(
            backend.refresh_calls.load(Ordering::SeqCst),
            before_cmd + 2,
            "普通指令在 reserve 与 finish 后必须各刷新一次 PROTECTED_INODES"
        );

        // 5. IsolateHost 与 BlockNetwork 在执行后（finish 前）还必须额外触发一次自保护刷新（reserve + post-exec + finish = 3 次）
        for kind in [pb::CommandKind::IsolateHost, pb::CommandKind::BlockNetwork] {
            let before = backend.refresh_calls.load(Ordering::SeqCst);
            let c = pb::Command {
                id: uuid::Uuid::new_v4().to_string(),
                kind: kind as i32,
                ..Default::default()
            };
            assert!(run_command(ctx.clone(), c, exp).await);
            let _ = streamed.recv().await.unwrap();
            assert_eq!(
                backend.refresh_calls.load(Ordering::SeqCst),
                before + 3,
                "{kind:?} 必须在 reserve、执行后与 finish 各刷新一次 PROTECTED_INODES"
            );
        }

        drop(ctx);
        drop(queue);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    #[ignore = "由 sigterm_reaches_shutdown_listener 启动的隔离子进程"]
    async fn signal_listener_child() {
        let ready = std::env::var_os("XDR_TEST_SIGNAL_READY").expect("仅由父测试调用");
        let stopping = stop::signal();
        tokio::pin!(stopping);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut stopping)
                .await
                .is_err()
        );
        std::fs::write(ready, "ready").unwrap();
        let received = tokio::time::timeout(Duration::from_secs(5), &mut stopping)
            .await
            .unwrap();
        assert_eq!(received.signal, "SIGTERM");
        assert_eq!(
            received.sender_pid,
            std::os::unix::process::parent_id(),
            "发信号方是父测试进程"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sigterm_reaches_shutdown_listener() {
        let ready = std::env::temp_dir().join(format!("stop-signal-test-{}", uuid::Uuid::new_v4()));
        let child = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "shutdown_tests::signal_listener_child",
            ])
            .env("XDR_TEST_SIGNAL_READY", &ready)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            while !ready.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            // SAFETY: 纯 FFI 调用，只传 pid 与信号编号；子进程尚未被 wait 回收。
            unsafe { libc::kill(child.id().unwrap() as i32, libc::SIGTERM) },
            0
        );
        let result = tokio::time::timeout(Duration::from_secs(3), child.wait_with_output())
            .await
            .unwrap()
            .unwrap();
        std::fs::remove_file(ready).unwrap();
        assert!(result.status.success(), "{:?}", result);
    }

    #[tokio::test]
    async fn failed_writer_is_not_reported_as_flushed() {
        let task = tokio::spawn(async { Err(std::io::Error::other("模拟磁盘故障")) });
        let error = drain_collection(
            Some(Collection {
                task,
                stop: None,
                config_json: String::new(),
                config_version: 0,
            }),
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("模拟磁盘故障"));
    }

    #[tokio::test]
    async fn blocked_writer_times_out_and_is_aborted() {
        let (dropped, received) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _dropped = dropped;
            std::future::pending::<std::io::Result<()>>().await
        });
        let error = drain_collection(
            Some(Collection {
                task,
                stop: None,
                config_json: String::new(),
                config_version: 0,
            }),
            Duration::from_millis(20),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), received)
                .await
                .unwrap()
                .is_err()
        );
    }
}
