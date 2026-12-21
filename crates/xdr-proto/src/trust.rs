//! 双层 TUF-lite 零信任状态机：在线双签轮换、离线 M-of-N 冷根失陷恢复、三角色域隔离验签。
//!
//! 信任模型与不变量：
//! 1. **离线冷恢复根（`RootTrust`）**：包含单调 `version >= 1`、门限 `1 <= threshold <= N` 与 `N` 把互不相同的
//!    Ed25519 根公钥；当在线私钥泄露甚至被攻击者顶死至 `key_epoch = u64::MAX` 时，集齐 `threshold` 把不同根公钥
//!    签发 `next_root_version > root.version` 的 `root_recover` 包，即可无条件替换在线角色密钥并重置 `key_epoch`
//!    与 `min_valid_key_epoch`；
//! 2. **三角色槽位**：`command_signer`、`policy_signer`（未独立配置时平滑继承 `command_signer`）、
//!    `release_signer`（未委派时回退编译期 `XDR_RELEASE_PUBKEY`）；
//! 3. **在线双签轮换（`online_rotate`）**：必须同时包含旧固定私钥背书签名 + 新公钥持有证明（PoP）签名，
//!    且 `next_key_epoch > current.key_epoch`；
//! 4. **四大 DSSE `payloadType` 严格域隔离**：策略包无短 TTL（保障离线数月后重启仍能本地复验），
//!    指令与轮换包强制校验本机时钟 > 0、未过期与最大 TTL 上限。

use std::collections::BTreeSet;
use std::fmt;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::dsse::{
    self, PAYLOAD_TYPE_OPENC2_COMMAND, PAYLOAD_TYPE_POLICY_BUNDLE, PAYLOAD_TYPE_RELEASE_MANIFEST,
    PAYLOAD_TYPE_TRUST_ROTATION,
};
use crate::openc2::{OpenC2CommandEnvelope, OpenC2Target};
use crate::pb;

/// OpenC2 控制指令与在线双签轮换信封允许的最大剩余有效期（24 小时）
pub const MAX_TTL_SECS: i64 = 24 * 3600;

/// 离线冷根恢复仪式（`root_recover`）允许的最大剩余有效期（7 天，适应多持有人离线联署）
pub const MAX_ROOT_RECOVERY_TTL_SECS: i64 = 7 * 24 * 3600;

/// 允许的未来签发时钟偏差上限（5 分钟）
pub const MAX_CLOCK_SKEW_SECS: i64 = 300;

/// 单个 `RootTrust` 允许配置的离线根公钥硬上限（防大数组曲线解压缩 DoS，且确保不相交旧/新双根全量联署不超过 `MAX_DSSE_SIGNATURES`）
pub const MAX_ROOT_PUBKEYS: usize = 16;

const _: () = assert!(2 * MAX_ROOT_PUBKEYS <= crate::dsse::MAX_DSSE_SIGNATURES);

/// 持久化内核 BPF-LSM 策略包的 `policy_kind` 常量
pub const POLICY_KIND_LSM: &str = "lsm_policy";

/// 持久化探针采集配置包的 `policy_kind` 常量
pub const POLICY_KIND_AGENT_CONFIG: &str = "agent_config";

/// 持久化应用层 RASP 安全策略包的 `policy_kind` 常量
pub const POLICY_KIND_APP: &str = "app_policy";

/// 持久化网络层安全策略包的 `policy_kind` 常量
pub const POLICY_KIND_NETWORK: &str = "network_policy";

/// 离线 M-of-N 冷恢复根信任锚（JSON 中以 64 位小写十六进制字符串持久化公钥）
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RootTrust {
    pub version: u64,
    pub threshold: u32,
    #[serde(with = "hex_pubkeys")]
    pub root_pubkeys: Vec<[u8; 32]>,
}

impl RootTrust {
    pub fn validate(&self) -> Result<(), String> {
        if self.version < 1 {
            return Err("RootTrust version 必须 >= 1".into());
        }
        if self.root_pubkeys.is_empty() {
            return Err("RootTrust root_pubkeys 不能为空".into());
        }
        if self.root_pubkeys.len() > MAX_ROOT_PUBKEYS {
            return Err(format!(
                "RootTrust root_pubkeys 数量 {} 超过上限 {MAX_ROOT_PUBKEYS}",
                self.root_pubkeys.len()
            ));
        }
        if self.threshold < 1 || (self.threshold as usize) > self.root_pubkeys.len() {
            return Err(format!(
                "RootTrust threshold ({}) 必须在 1..={} 范围内",
                self.threshold,
                self.root_pubkeys.len()
            ));
        }
        let mut seen = BTreeSet::new();
        for pk in &self.root_pubkeys {
            dsse::validate_verifying_key(pk)
                .map_err(|e| format!("RootTrust 包含无效或弱 Ed25519 公钥：{e}"))?;
            if !seen.insert(*pk) {
                return Err("RootTrust root_pubkeys 包含重复公钥".into());
            }
        }
        Ok(())
    }

    /// 忽略公钥列表顺序，判断两份 `RootTrust` 是否具有相同版本、门限与公钥集合。
    fn same_trust_set(&self, other: &Self) -> bool {
        if self.version != other.version
            || self.threshold != other.threshold
            || self.root_pubkeys.len() != other.root_pubkeys.len()
        {
            return false;
        }
        let a: BTreeSet<[u8; 32]> = self.root_pubkeys.iter().copied().collect();
        let b: BTreeSet<[u8; 32]> = other.root_pubkeys.iter().copied().collect();
        a == b
    }
}

/// 单个逻辑角色当前固定的 Ed25519 公钥及单调/撤销纪元水位
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RoleKey {
    #[serde(with = "hex_pubkey")]
    pub pubkey: [u8; 32],
    pub key_epoch: u64,
    pub min_valid_key_epoch: u64,
}

impl RoleKey {
    pub fn validate(&self, role_label: &str) -> Result<(), String> {
        dsse::validate_verifying_key(&self.pubkey)
            .map_err(|e| format!("{role_label} 包含无效或弱 Ed25519 公钥：{e}"))?;
        if self.key_epoch < 1 {
            return Err(format!("{role_label} key_epoch 必须 >= 1"));
        }
        if self.min_valid_key_epoch < 1 || self.min_valid_key_epoch > self.key_epoch {
            return Err(format!(
                "{role_label} min_valid_key_epoch ({}) 必须在 1..={} 范围内",
                self.min_valid_key_epoch, self.key_epoch
            ));
        }
        Ok(())
    }
}

/// 双层信任状态机中的三个逻辑角色槽位
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrustRole {
    Command,
    Policy,
    Release,
}

/// 信任轮换载荷运行模式
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrustRotationMode {
    OnlineRotate,
    RootRecover,
}

/// 离线根恢复载荷中用于无条件替换单个在线角色的密钥规格
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RoleKeyUpdate {
    #[serde(with = "hex_pubkey")]
    pub pubkey: [u8; 32],
    pub key_epoch: u64,
    pub min_valid_key_epoch: u64,
}

impl RoleKeyUpdate {
    fn into_validated_role_key(self, label: &str) -> Result<RoleKey, String> {
        let rk = RoleKey {
            pubkey: self.pubkey,
            key_epoch: self.key_epoch,
            min_valid_key_epoch: self.min_valid_key_epoch,
        };
        rk.validate(label)?;
        Ok(rk)
    }
}

/// `application/vnd.xdr.trust-rotation.v1+json` DSSE 内部载荷
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TrustRotationPayload {
    pub mode: TrustRotationMode,
    /// `"fleet"` 或具体 `agent_id`
    pub scope: String,
    pub issued_unix: i64,
    pub expires_unix: i64,

    // --- OnlineRotate 专用字段 ---
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<TrustRole>,
    #[serde(
        default,
        with = "opt_hex_pubkey",
        skip_serializing_if = "Option::is_none"
    )]
    pub prev_pubkey: Option<[u8; 32]>,
    #[serde(
        default,
        with = "opt_hex_pubkey",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_pubkey: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_key_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_min_valid_key_epoch: Option<u64>,

    // --- RootRecover 专用字段 ---
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_root_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_root: Option<RootTrust>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_signer: Option<RoleKeyUpdate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_signer: Option<RoleKeyUpdate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_signer: Option<RoleKeyUpdate>,
    /// `root_recover` 专用：显式吊销并清空独立委派的 `policy_signer`（与设置 `policy_signer` 互斥）
    #[serde(default, skip_serializing_if = "is_false")]
    pub clear_policy_signer: bool,
    /// `root_recover` 专用：显式吊销并清空独立委派的 `release_signer`（与设置 `release_signer` 互斥）
    #[serde(default, skip_serializing_if = "is_false")]
    pub clear_release_signer: bool,
}

/// 预认证最小轮换头：在针对本机既有受信任公钥完成 DSSE 验签前，仅解析路由与时间窗字段，
/// 避免未认证请求触发 `next_root` 或 `RoleKeyUpdate` 公钥集合的反序列化与曲线点解压（L1-HIGH-02）。
#[derive(Deserialize)]
struct RotationPreAuthHeader {
    mode: TrustRotationMode,
    scope: String,
    issued_unix: i64,
    expires_unix: i64,
    #[serde(default)]
    role: Option<TrustRole>,
}

/// 信任轮换或根恢复执行成功后的摘要（用于健康态势与审计回执）
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustRotationSummary {
    pub mode: TrustRotationMode,
    pub root_version: u64,
    pub updated_roles: Vec<TrustRole>,
    pub command_key_epoch: u64,
}

/// `application/vnd.xdr.policy-bundle.v1+json` DSSE 内部载荷（持久化配置与内核策略包）
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PolicyBundlePayload {
    /// `"fleet"`、`"<agent_id>"`、`"agent:<agent_id>"`、`"service:<service_name>"`（仅 `app_policy`）或 `"group:<group_name>"`
    pub scope: String,
    /// 例如 `"lsm_policy"`、`"agent_config"`、`"app_policy"` 或 `"network_policy"`
    pub policy_kind: String,
    pub policy_version: u64,
    pub key_epoch: u64,
    pub raw_policy: String,
}

/// 持久化策略包（[`PolicyBundlePayload::scope`]）的端到端密码学作用域。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PolicyScope {
    /// 集群全局基线策略（`"fleet"`）
    Fleet,
    /// 单探针精确覆写（`"<agent_id>"` 或 `"agent:<agent_id>"`）
    Agent(String),
    /// 应用/协议网关服务级策略（`"service:<service_name>"`，仅限 `app_policy`）
    Service(String),
    /// 分组级策略（`"group:<group_name>"`）
    Group(String),
}

impl PolicyScope {
    /// 返回作用域的规范字符串表示：`"fleet"`、`"agent:<id>"`、`"service:<svc>"` 或 `"group:<grp>"`。
    pub fn canonical_string(&self) -> String {
        match self {
            Self::Fleet => "fleet".to_string(),
            Self::Agent(id) => format!("agent:{id}"),
            Self::Service(svc) => format!("service:{svc}"),
            Self::Group(grp) => format!("group:{grp}"),
        }
    }

    pub fn agent_id(&self) -> Option<&str> {
        match self {
            Self::Agent(id) => Some(id.as_str()),
            _ => None,
        }
    }

    pub fn service_name(&self) -> Option<&str> {
        match self {
            Self::Service(svc) => Some(svc.as_str()),
            _ => None,
        }
    }

    pub fn group_name(&self) -> Option<&str> {
        match self {
            Self::Group(grp) => Some(grp.as_str()),
            _ => None,
        }
    }
}

impl fmt::Display for PolicyScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fleet => f.write_str("fleet"),
            Self::Agent(id) => write!(f, "agent:{id}"),
            Self::Service(svc) => write!(f, "service:{svc}"),
            Self::Group(grp) => write!(f, "group:{grp}"),
        }
    }
}

/// Fail-closed 解析并校验 `PolicyBundlePayload.scope`：
/// - `"fleet"` -> [`PolicyScope::Fleet`]；
/// - `"service:<name>"` -> [`PolicyScope::Service`]（仅允许 `policy_kind` 为 `None` 或 `Some("app_policy")`）；
/// - `"group:<name>"` -> [`PolicyScope::Group`]；
/// - `"agent:<id>"` 或裸 `"<id>"` -> [`PolicyScope::Agent`]；
/// - 任何空串、首尾空白、未知 `<prefix>:`、保留字 `"fleet"` 作为目标值、通配符 `'*'`、额外 `':'`、
///   超 `128` 字节或含控制/空白/零宽/双向字符的值一律 fail-closed 拒绝，绝不降级为裸 `agent_id`。
pub fn parse_policy_scope(raw: &str, policy_kind: Option<&str>) -> Result<PolicyScope, String> {
    if raw.is_empty() {
        return Err("策略包作用域不能为空".into());
    }
    if raw != raw.trim() {
        return Err(format!("策略包作用域不得包含首尾空白：{raw:?}"));
    }
    if raw == "fleet" {
        return Ok(PolicyScope::Fleet);
    }
    if let Some(rest) = raw.strip_prefix("service:") {
        let svc = crate::topology::parse_scope_target_name("policy service scope", rest)?;
        if policy_kind.is_some_and(|k| k != POLICY_KIND_APP) {
            return Err("service:<name> 作用域仅允许用于 app_policy".into());
        }
        return Ok(PolicyScope::Service(svc));
    }
    if let Some(rest) = raw.strip_prefix("group:") {
        let grp = crate::topology::parse_scope_target_name("policy group scope", rest)?;
        return Ok(PolicyScope::Group(grp));
    }
    if let Some(rest) = raw.strip_prefix("agent:") {
        let id = crate::topology::parse_scope_target_name("policy agent scope", rest)?;
        return Ok(PolicyScope::Agent(id));
    }
    if raw.contains(':') {
        return Err(format!("未知的策略包作用域前缀：{raw:?}"));
    }
    let id = crate::topology::parse_scope_target_name("policy agent scope", raw)?;
    Ok(PolicyScope::Agent(id))
}

/// 探针端执行 [`TrustState::verify_policy_bundle_with_context`] 所需的本地认证上下文。
///
/// 未注册冷启动阶段 `agent_id` MUST 传入空串 `""`（绝不传 `"fleet"`），确保 `agent:*` 策略包被拒，
/// 而 `"fleet"` 与匹配本机分组/服务名的作用域仍可按端到端签名正常校验。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyScopeContext<'a> {
    pub agent_id: &'a str,
    pub service_name: Option<&'a str>,
    pub group: Option<&'a str>,
}

/// `application/vnd.xdr.release-manifest.v1+json` DSSE 内部载荷（离线发布升级清单）
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReleaseManifestPayload {
    pub version: String,
    pub platform: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub download_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_epoch: Option<u64>,
}

/// 验签并安全门控通过后的 OpenC2 指令解封结果
#[derive(Clone, Debug, PartialEq)]
pub struct OpenedOpenC2 {
    pub envelope: OpenC2CommandEnvelope,
    pub command: pb::Command,
    pub expires_unix: i64,
}

/// OpenC2 指令解封错误分类：
/// - `AuthenticationFailed`：验签、身份、有效期或撤销纪元未通过，Agent 必须静默审计且绝不回传回执；
/// - `SafetyRejected`：已通过合法签名认证，但动作缺失防复用或防自锁前置参数，Agent 应在执行任何系统动作前直接返回失败回执。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenCommandError {
    AuthenticationFailed(String),
    SafetyRejected {
        command_id: String,
        expires_unix: i64,
        reason: String,
    },
}

impl fmt::Display for OpenCommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthenticationFailed(msg) => f.write_str(msg),
            Self::SafetyRejected { reason, .. } => f.write_str(reason),
        }
    }
}

impl std::error::Error for OpenCommandError {}

/// 原子持久化于 `trust-state.json` 的双层零信任状态
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<RootTrust>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_signer: Option<RoleKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_signer: Option<RoleKey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_signer: Option<RoleKey>,
}

impl TrustState {
    /// 校验内存中或刚从磁盘读出的信任状态是否满足全部结构不变量。
    pub fn validate(&self) -> Result<(), String> {
        if let Some(root) = &self.root {
            root.validate()?;
        }
        if let Some(k) = &self.command_signer {
            k.validate("command_signer")?;
        }
        if let Some(k) = &self.policy_signer {
            k.validate("policy_signer")?;
        }
        if let Some(k) = &self.release_signer {
            k.validate("release_signer")?;
        }
        Ok(())
    }

    pub fn root_version(&self) -> u64 {
        self.root.as_ref().map_or(0, |r| r.version)
    }

    pub fn command_key_epoch(&self) -> u64 {
        self.command_signer.as_ref().map_or(0, |k| k.key_epoch)
    }

    /// 策略验签公钥：若已独立委派 `policy_signer` 则优先使用，否则平滑继承 `command_signer`。
    pub fn effective_policy_signer(&self) -> Option<&RoleKey> {
        self.policy_signer.as_ref().or(self.command_signer.as_ref())
    }

    /// 发布清单验签公钥：优先使用已委派的 `release_signer`，否则回退编译期 `XDR_RELEASE_PUBKEY`。
    pub fn effective_release_signer(
        &self,
        compile_time_hex: Option<&str>,
    ) -> Result<Option<[u8; 32]>, String> {
        if let Some(rs) = &self.release_signer {
            rs.validate("release_signer")?;
            return Ok(Some(rs.pubkey));
        }
        match compile_time_hex.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(None),
            Some(hex) => dsse::decode_pubkey32(hex)
                .map(Some)
                .map_err(|_| "编译时嵌入的发布公钥无效，拒绝升级".to_string()),
        }
    }

    /// 从 JSON 加载静态预置的离线冷恢复根配置（如 `XDR_ROOT_TRUST_JSON` / `XDR_ROOT_TRUST_PATH`）。
    /// 校验 `version >= 1`、`1 <= threshold <= N` 与互异合法公钥；绝不降级磁盘上已恢复的更高 `root.version`。
    pub fn apply_root_config_json(&mut self, json: &str) -> Result<(), String> {
        let incoming: RootTrust =
            serde_json::from_str(json).map_err(|e| format!("RootTrust JSON 解析失败：{e}"))?;
        incoming.validate()?;
        match &self.root {
            None => {
                self.root = Some(incoming);
                Ok(())
            }
            Some(cur) => {
                if incoming.version > cur.version {
                    self.root = Some(incoming);
                    Ok(())
                } else if incoming.version == cur.version {
                    if incoming.same_trust_set(cur) {
                        Ok(())
                    } else {
                        Err("RootTrust 同版本配置与本机已固定根锚冲突，拒绝覆盖".into())
                    }
                } else {
                    // 磁盘已通过更高版本 root_recover 演进，启动读取旧版静态文件时绝不降级
                    Ok(())
                }
            }
        }
    }

    /// 纯 TOFU 首次钉扎指令签名公钥：仅当本机既无 `RootTrust` 又无已固定 `command_signer` 时才允许钉扎在
    /// `key_epoch = 1, min_valid_key_epoch = 1`；绝不覆盖已有公钥。
    /// 返回 `Ok(true)` 表示本次发生了新钉扎（调用方应持久化），`Ok(false)` 表示未变更。
    pub fn pin_tofu_command_signer(&mut self, offered: &[u8]) -> Result<bool, String> {
        if self.root.is_some() || self.command_signer.is_some() {
            return Ok(false);
        }
        if offered.is_empty() {
            return Ok(false);
        }
        let pubkey: [u8; 32] = offered
            .try_into()
            .map_err(|_| "TOFU 指令签名公钥长度必须为 32 字节".to_string())?;
        dsse::validate_verifying_key(&pubkey)
            .map_err(|e| format!("TOFU 指令签名公钥无效或为弱密钥：{e}"))?;
        self.command_signer = Some(RoleKey {
            pubkey,
            key_epoch: 1,
            min_valid_key_epoch: 1,
        });
        Ok(true)
    }

    /// 验证并应用 `application/vnd.xdr.trust-rotation.v1+json` DSSE 轮换或离线冷根恢复信封。
    /// 失败时保证 `self` 原封不动（原子切换）。
    pub fn apply_rotation(
        &mut self,
        env: &pb::DsseEnvelope,
        agent_id: &str,
        now_unix: i64,
    ) -> Result<TrustRotationSummary, String> {
        if now_unix <= 0 {
            return Err("本机系统时钟异常，拒绝信任轮换".into());
        }
        if env.payload_type != PAYLOAD_TYPE_TRUST_ROTATION {
            return Err(format!(
                "信任轮换 DSSE payloadType 域隔离不匹配：{:?}",
                env.payload_type
            ));
        }
        if env.payload.len() > dsse::MAX_DSSE_PAYLOAD_BYTES {
            return Err(format!(
                "信任轮换 DSSE payload 大小 {} 字节超过上限 {} 字节",
                env.payload.len(),
                dsse::MAX_DSSE_PAYLOAD_BYTES
            ));
        }
        if env.signatures.is_empty() || env.signatures.len() > dsse::MAX_DSSE_SIGNATURES {
            return Err(format!(
                "信任轮换 DSSE 签名数量 {} 不在 1..={} 范围内",
                env.signatures.len(),
                dsse::MAX_DSSE_SIGNATURES
            ));
        }

        // L1-HIGH-02：先仅解析最小路由/时间窗头，完成对本机当前受信任公钥的密码学验签后，
        // 才反序列化并解压载荷中的 `next_root` / `RoleKeyUpdate` / `next_pubkey`
        let header: RotationPreAuthHeader = serde_json::from_slice(&env.payload)
            .map_err(|e| format!("信任轮换载荷头解析失败：{e}"))?;
        if !scope_matches(&header.scope, agent_id) {
            return Err(format!("信任轮换作用域 {:?} 不适用于本机", header.scope));
        }

        let max_ttl = match header.mode {
            TrustRotationMode::OnlineRotate => MAX_TTL_SECS,
            TrustRotationMode::RootRecover => MAX_ROOT_RECOVERY_TTL_SECS,
        };
        validate_time_window(
            header.issued_unix,
            header.expires_unix,
            now_unix,
            max_ttl,
            "信任轮换信封",
        )?;

        match header.mode {
            TrustRotationMode::OnlineRotate => {
                let role = header
                    .role
                    .ok_or_else(|| "online_rotate 缺少目标 role".to_string())?;
                let cur = self
                    .role_slot(role)
                    .ok_or_else(|| format!("角色 {role:?} 尚未固定公钥，无法执行在线双签轮换"))?
                    .clone();
                cur.validate("current_role")?;

                // 先验证旧固定私钥背书签名，拒绝未认证载荷触发后续公钥反序列化
                dsse::verify_by_key(env, &cur.pubkey)
                    .map_err(|_| "online_rotate 缺少有效的旧固定私钥背书签名".to_string())?;

                let payload: TrustRotationPayload = serde_json::from_slice(&env.payload)
                    .map_err(|e| format!("信任轮换载荷解析失败：{e}"))?;
                if payload.clear_policy_signer || payload.clear_release_signer {
                    return Err(
                        "online_rotate 不支持 clear_policy_signer / clear_release_signer".into(),
                    );
                }
                let prev_pubkey = payload
                    .prev_pubkey
                    .ok_or_else(|| "online_rotate 缺少 prev_pubkey".to_string())?;
                let next_pubkey = payload
                    .next_pubkey
                    .ok_or_else(|| "online_rotate 缺少 next_pubkey".to_string())?;
                let next_key_epoch = payload
                    .next_key_epoch
                    .ok_or_else(|| "online_rotate 缺少 next_key_epoch".to_string())?;

                if cur.pubkey != prev_pubkey {
                    return Err("online_rotate prev_pubkey 与本机当前固定公钥不匹配".into());
                }
                dsse::validate_verifying_key(&next_pubkey)
                    .map_err(|e| format!("online_rotate next_pubkey 无效或为弱密钥：{e}"))?;
                if next_key_epoch <= cur.key_epoch {
                    return Err(format!(
                        "online_rotate next_key_epoch ({next_key_epoch}) 必须严格大于当前纪元 ({})",
                        cur.key_epoch
                    ));
                }
                let next_min_valid = match payload.next_min_valid_key_epoch {
                    Some(m) => {
                        if m < cur.min_valid_key_epoch || m > next_key_epoch {
                            return Err(format!(
                                "online_rotate next_min_valid_key_epoch ({m}) 必须在 {}..={next_key_epoch} 范围内",
                                cur.min_valid_key_epoch
                            ));
                        }
                        m
                    }
                    None => cur.min_valid_key_epoch,
                };

                // 强制双签第二重：新私钥持有证明（PoP）签名
                dsse::verify_by_key(env, &next_pubkey)
                    .map_err(|_| "online_rotate 缺少有效的新私钥持有证明（PoP）签名".to_string())?;

                let updated = RoleKey {
                    pubkey: next_pubkey,
                    key_epoch: next_key_epoch,
                    min_valid_key_epoch: next_min_valid,
                };
                updated.validate("online_rotate")?;
                *self.role_slot_mut(role) = Some(updated);

                Ok(TrustRotationSummary {
                    mode: TrustRotationMode::OnlineRotate,
                    root_version: self.root_version(),
                    updated_roles: vec![role],
                    command_key_epoch: self.command_key_epoch(),
                })
            }
            TrustRotationMode::RootRecover => {
                let cur_root = self
                    .root
                    .as_ref()
                    .ok_or_else(|| "本机未配置离线 RootTrust，无法执行 root_recover".to_string())?
                    .clone();
                cur_root.validate()?;

                // 先验证当前根集合中至少 threshold 把互不相同的根公钥签名通过，再反序列化 next_root/角色公钥
                dsse::verify_threshold(env, &cur_root.root_pubkeys, cur_root.threshold as usize)?;

                let payload: TrustRotationPayload = serde_json::from_slice(&env.payload)
                    .map_err(|e| format!("信任轮换载荷解析失败：{e}"))?;

                let next_root_version = payload
                    .next_root_version
                    .ok_or_else(|| "root_recover 缺少 next_root_version".to_string())?;
                if next_root_version <= cur_root.version {
                    return Err(format!(
                        "root_recover next_root_version ({next_root_version}) 必须严格大于当前根版本 ({})",
                        cur_root.version
                    ));
                }

                if payload.clear_policy_signer && payload.policy_signer.is_some() {
                    return Err("root_recover clear_policy_signer 与 policy_signer 更新互斥".into());
                }
                if payload.clear_release_signer && payload.release_signer.is_some() {
                    return Err(
                        "root_recover clear_release_signer 与 release_signer 更新互斥".into(),
                    );
                }

                let next_root = if let Some(nr) = payload.next_root {
                    nr.validate()?;
                    if nr.version != next_root_version {
                        return Err(format!(
                            "root_recover next_root.version ({}) 与 next_root_version ({next_root_version}) 不一致",
                            nr.version
                        ));
                    }
                    // L1-MED-03：更换离线根集合时强制要求新根集合同时满足门限联署证明，防止误换不可用新根永久锁死
                    dsse::verify_threshold(env, &nr.root_pubkeys, nr.threshold as usize).map_err(
                        |e| format!("root_recover 更换根密钥集缺少新根集合门限联署证明：{e}"),
                    )?;
                    nr
                } else {
                    RootTrust {
                        version: next_root_version,
                        threshold: cur_root.threshold,
                        root_pubkeys: cur_root.root_pubkeys.clone(),
                    }
                };

                let new_cmd = payload
                    .command_signer
                    .map(|u| u.into_validated_role_key("command_signer"))
                    .transpose()?;
                let new_pol = payload
                    .policy_signer
                    .map(|u| u.into_validated_role_key("policy_signer"))
                    .transpose()?;
                let new_rel = payload
                    .release_signer
                    .map(|u| u.into_validated_role_key("release_signer"))
                    .transpose()?;

                // 全部校验通过后原子提交，彻底破解 key_epoch = u64::MAX 人质锁定
                self.root = Some(next_root);
                let mut updated_roles = Vec::new();
                if let Some(rk) = new_cmd {
                    self.command_signer = Some(rk);
                    updated_roles.push(TrustRole::Command);
                }
                if payload.clear_policy_signer {
                    self.policy_signer = None;
                    updated_roles.push(TrustRole::Policy);
                } else if let Some(rk) = new_pol {
                    self.policy_signer = Some(rk);
                    updated_roles.push(TrustRole::Policy);
                }
                if payload.clear_release_signer {
                    self.release_signer = None;
                    updated_roles.push(TrustRole::Release);
                } else if let Some(rk) = new_rel {
                    self.release_signer = Some(rk);
                    updated_roles.push(TrustRole::Release);
                }

                Ok(TrustRotationSummary {
                    mode: TrustRotationMode::RootRecover,
                    root_version: self.root_version(),
                    updated_roles,
                    command_key_epoch: self.command_key_epoch(),
                })
            }
        }
    }

    /// 校验持久化策略/配置 DSSE 包，并按本机认证上下文 `ctx` 执行端到端密码学作用域匹配
    /// （无短 TTL，保障离线重启数月后仍可通过本地复验；强制校验 `payloadType` 域隔离、
    /// 有效策略公钥签名、`min_valid_key_epoch <= key_epoch <= signer.key_epoch`、`policy_kind`
    /// 与 [`PolicyScope`] 作用域绑定）。
    pub fn verify_policy_bundle_with_context(
        &self,
        env: &pb::DsseEnvelope,
        ctx: PolicyScopeContext<'_>,
        expected_kind: &str,
    ) -> Result<PolicyBundlePayload, String> {
        if env.payload_type != PAYLOAD_TYPE_POLICY_BUNDLE {
            return Err(format!(
                "策略包 DSSE payloadType 域隔离不匹配：{:?}",
                env.payload_type
            ));
        }
        let signer = self
            .effective_policy_signer()
            .ok_or_else(|| "本机未固定策略签名公钥，拒绝加载策略包".to_string())?;
        signer.validate("effective_policy_signer")?;
        dsse::verify_by_key(env, &signer.pubkey)?;

        let payload: PolicyBundlePayload =
            serde_json::from_slice(&env.payload).map_err(|e| format!("策略包载荷解析失败：{e}"))?;
        if payload.key_epoch < signer.min_valid_key_epoch {
            return Err(format!(
                "策略包密钥纪元 {} 低于最低有效纪元 {}（已被撤销）",
                payload.key_epoch, signer.min_valid_key_epoch
            ));
        }
        if payload.key_epoch > signer.key_epoch {
            return Err(format!(
                "策略包密钥纪元 {} 超过当前固定纪元 {}（拒绝未来纪元）",
                payload.key_epoch, signer.key_epoch
            ));
        }
        if payload.policy_kind != expected_kind {
            return Err(format!(
                "策略包类型不匹配：期望 {expected_kind:?}，实际 {:?}",
                payload.policy_kind
            ));
        }
        let scope = parse_policy_scope(&payload.scope, Some(expected_kind))?;
        let matched = match &scope {
            PolicyScope::Fleet => true,
            PolicyScope::Agent(id) => !ctx.agent_id.is_empty() && ctx.agent_id == id,
            PolicyScope::Service(svc) => {
                expected_kind == POLICY_KIND_APP
                    && ctx.service_name.is_some_and(|s| !s.is_empty() && s == svc)
            }
            PolicyScope::Group(grp) => ctx.group.is_some_and(|g| !g.is_empty() && g == grp),
        };
        if !matched {
            return Err(format!("策略包作用域 {:?} 不适用于本机", payload.scope));
        }
        Ok(payload)
    }

    /// 校验持久化策略/配置 DSSE 包（向后兼容入口：`service_name = None`、`group = None`，
    /// 对 `service:*` 与 `group:*` 策略包 fail-closed 拒绝）。
    pub fn verify_policy_bundle(
        &self,
        env: &pb::DsseEnvelope,
        agent_id: &str,
        expected_kind: &str,
    ) -> Result<PolicyBundlePayload, String> {
        self.verify_policy_bundle_with_context(
            env,
            PolicyScopeContext {
                agent_id,
                service_name: None,
                group: None,
            },
            expected_kind,
        )
    }

    /// 校验离线发布升级清单 DSSE 包：强制 fail-closed 验证有效发布公钥（委派 `release_signer` 或
    /// 编译期 `XDR_RELEASE_PUBKEY`）DSSE 签名、`payloadType`、动态角色 `key_epoch` 上下界、平台匹配与 64 位小写 SHA-256。
    pub fn verify_release_manifest(
        &self,
        env: &pb::DsseEnvelope,
        compile_time_pubkey: Option<&str>,
        expected_platform: &str,
    ) -> Result<ReleaseManifestPayload, String> {
        if env.payload_type != PAYLOAD_TYPE_RELEASE_MANIFEST {
            return Err(format!(
                "发布清单 DSSE payloadType 域隔离不匹配：{:?}",
                env.payload_type
            ));
        }
        // L1-CRIT-01：严格 fail-closed，未配置任何发布签名公钥时一律拒绝自动升级，绝不跳过 DSSE 验签
        let pk = self
            .effective_release_signer(compile_time_pubkey)?
            .ok_or_else(|| {
                "本机未配置发布签名公钥（release_signer / XDR_RELEASE_PUBKEY），拒绝自动升级"
                    .to_string()
            })?;
        dsse::verify_by_key(env, &pk)
            .map_err(|_| "安装包发布清单 DSSE 签名无效，拒绝升级".to_string())?;
        let payload: ReleaseManifestPayload = serde_json::from_slice(&env.payload)
            .map_err(|e| format!("发布清单载荷解析失败：{e}"))?;
        // L1-CRIT-02：固定了动态 release_signer 时，必须携带 key_epoch 且满足上下界约束
        if let Some(rs) = &self.release_signer {
            let epoch = payload.key_epoch.ok_or_else(|| {
                "本机已固定 release_signer，发布清单缺少必填字段 key_epoch".to_string()
            })?;
            if epoch < rs.min_valid_key_epoch {
                return Err(format!(
                    "发布清单密钥纪元 {epoch} 低于最低有效纪元 {}（已被撤销）",
                    rs.min_valid_key_epoch
                ));
            }
            if epoch > rs.key_epoch {
                return Err(format!(
                    "发布清单密钥纪元 {epoch} 超过当前固定纪元 {}（拒绝未来纪元）",
                    rs.key_epoch
                ));
            }
        }
        if payload.version.trim().is_empty() {
            return Err("发布清单缺少版本号".into());
        }
        if payload.platform != expected_platform {
            return Err(format!(
                "发布清单平台不匹配：期望 {expected_platform:?}，实际 {:?}",
                payload.platform
            ));
        }
        if !dsse::is_valid_sha256_hex(&payload.sha256) {
            return Err("发布清单 SHA-256 摘要格式无效（必须为 64 位小写十六进制）".into());
        }
        Ok(payload)
    }

    /// 验签、防重放窗口检查并执行 OpenC2 安全前置校验，返回解封后的指令。
    pub fn open_openc2_command(
        &self,
        env: &pb::DsseEnvelope,
        agent_id: &str,
        now_unix: i64,
    ) -> Result<OpenedOpenC2, String> {
        self.open_openc2_command_detailed(env, agent_id, now_unix)
            .map_err(|e| e.to_string())
    }

    /// 带详细错误分类的 OpenC2 指令解封：调用方可据此区分「未认证静默丢弃（不发回执）」与
    /// 「已认证但触发高危动作安全门控（返回 Failed 回执）」。
    pub fn open_openc2_command_detailed(
        &self,
        env: &pb::DsseEnvelope,
        agent_id: &str,
        now_unix: i64,
    ) -> Result<OpenedOpenC2, OpenCommandError> {
        if now_unix <= 0 {
            return Err(OpenCommandError::AuthenticationFailed(
                "本机系统时钟异常，拒绝验签".into(),
            ));
        }
        if env.payload_type != PAYLOAD_TYPE_OPENC2_COMMAND {
            return Err(OpenCommandError::AuthenticationFailed(format!(
                "指令 DSSE payloadType 域隔离不匹配：{:?}",
                env.payload_type
            )));
        }
        let signer = self.command_signer.as_ref().ok_or_else(|| {
            OpenCommandError::AuthenticationFailed("本机未固定指令签名公钥，拒绝执行指令".into())
        })?;
        signer
            .validate("command_signer")
            .map_err(OpenCommandError::AuthenticationFailed)?;
        dsse::verify_by_key(env, &signer.pubkey).map_err(OpenCommandError::AuthenticationFailed)?;

        let envelope: OpenC2CommandEnvelope =
            serde_json::from_slice(&env.payload).map_err(|e| {
                OpenCommandError::AuthenticationFailed(format!("OpenC2 载荷解析失败：{e}"))
            })?;

        if agent_id.is_empty() || envelope.target_agent_id != agent_id {
            return Err(OpenCommandError::AuthenticationFailed(format!(
                "指令签给 {}，不是本机",
                envelope.target_agent_id
            )));
        }
        crate::openc2::validate_command_id(&envelope.command_id)
            .map_err(OpenCommandError::AuthenticationFailed)?;
        validate_time_window(
            envelope.issued_unix,
            envelope.expires_unix,
            now_unix,
            MAX_TTL_SECS,
            "指令",
        )
        .map_err(OpenCommandError::AuthenticationFailed)?;
        if envelope.key_epoch < signer.min_valid_key_epoch {
            return Err(OpenCommandError::AuthenticationFailed(format!(
                "指令密钥纪元 {} 低于最低有效纪元 {}（已被撤销）",
                envelope.key_epoch, signer.min_valid_key_epoch
            )));
        }
        if envelope.key_epoch > signer.key_epoch {
            return Err(OpenCommandError::AuthenticationFailed(format!(
                "指令密钥纪元 {} 超过当前固定纪元 {}（拒绝未来纪元）",
                envelope.key_epoch, signer.key_epoch
            )));
        }

        // 到此为止已通过完整密码学与防重放认证；以下为 OpenC2 防误杀/防自锁与角色分离硬前置门控
        if let Err(reason) = envelope.validate_safety() {
            return Err(OpenCommandError::SafetyRejected {
                command_id: envelope.command_id,
                expires_unix: envelope.expires_unix,
                reason,
            });
        }
        // L1-MED-01：若本机已独立委派 policy_signer，禁止通过无 bundle_dsse 的内联配置/策略指令绕过策略角色分离
        if self.policy_signer.is_some()
            && matches!(
                envelope.target,
                OpenC2Target::XdrConfig {
                    bundle_dsse: None,
                    ..
                } | OpenC2Target::XdrPolicy {
                    bundle_dsse: None,
                    ..
                } | OpenC2Target::XdrAppPolicy {
                    bundle_dsse: None,
                    ..
                } | OpenC2Target::XdrNetworkPolicy {
                    bundle_dsse: None,
                    ..
                }
            )
        {
            return Err(OpenCommandError::SafetyRejected {
                command_id: envelope.command_id,
                expires_unix: envelope.expires_unix,
                reason: "本机已委派独立 policy_signer，配置/策略下发必须附带独立签名的 bundle_dsse"
                    .into(),
            });
        }
        let command =
            envelope
                .to_pb_command()
                .map_err(|reason| OpenCommandError::SafetyRejected {
                    command_id: envelope.command_id.clone(),
                    expires_unix: envelope.expires_unix,
                    reason,
                })?;
        let expires_unix = envelope.expires_unix;
        Ok(OpenedOpenC2 {
            envelope,
            command,
            expires_unix,
        })
    }

    fn role_slot(&self, role: TrustRole) -> Option<&RoleKey> {
        match role {
            TrustRole::Command => self.command_signer.as_ref(),
            TrustRole::Policy => self.policy_signer.as_ref(),
            TrustRole::Release => self.release_signer.as_ref(),
        }
    }

    fn role_slot_mut(&mut self, role: TrustRole) -> &mut Option<RoleKey> {
        match role {
            TrustRole::Command => &mut self.command_signer,
            TrustRole::Policy => &mut self.policy_signer,
            TrustRole::Release => &mut self.release_signer,
        }
    }
}

/// 便捷签发辅助：将 OpenC2 指令信封封装为 DSSE 信封。
pub fn seal_openc2_command(
    envelope: &OpenC2CommandEnvelope,
    key: &SigningKey,
) -> Result<pb::DsseEnvelope, String> {
    let payload =
        serde_json::to_vec(envelope).map_err(|e| format!("OpenC2 载荷序列化失败：{e}"))?;
    Ok(dsse::sign(PAYLOAD_TYPE_OPENC2_COMMAND, payload, key))
}

/// 便捷签发辅助：将策略/配置包封装为 DSSE 信封。
pub fn seal_policy_bundle(
    bundle: &PolicyBundlePayload,
    key: &SigningKey,
) -> Result<pb::DsseEnvelope, String> {
    let payload = serde_json::to_vec(bundle).map_err(|e| format!("策略包序列化失败：{e}"))?;
    Ok(dsse::sign(PAYLOAD_TYPE_POLICY_BUNDLE, payload, key))
}

/// 便捷签发辅助：将发布升级清单封装为 DSSE 信封（`key = None` 时签发无签名清单供开源未嵌公钥构建测试）。
pub fn seal_release_manifest(
    manifest: &ReleaseManifestPayload,
    key: Option<&SigningKey>,
) -> Result<pb::DsseEnvelope, String> {
    let payload = serde_json::to_vec(manifest).map_err(|e| format!("发布清单序列化失败：{e}"))?;
    match key {
        Some(sk) => Ok(dsse::sign(PAYLOAD_TYPE_RELEASE_MANIFEST, payload, sk)),
        None => Ok(pb::DsseEnvelope {
            payload_type: PAYLOAD_TYPE_RELEASE_MANIFEST.into(),
            payload,
            signatures: Vec::new(),
        }),
    }
}

/// 便捷签发辅助：使用一把或多把私钥联署信任轮换 / 离线根恢复 DSSE 信封。
pub fn seal_trust_rotation(
    rotation: &TrustRotationPayload,
    keys: &[&SigningKey],
) -> Result<pb::DsseEnvelope, String> {
    let payload =
        serde_json::to_vec(rotation).map_err(|e| format!("信任轮换载荷序列化失败：{e}"))?;
    let mut env = pb::DsseEnvelope {
        payload_type: PAYLOAD_TYPE_TRUST_ROTATION.into(),
        payload,
        signatures: Vec::with_capacity(keys.len()),
    };
    for key in keys {
        dsse::add_signature(&mut env, key);
    }
    Ok(env)
}

/// 仅用于 `TrustRotationPayload.scope`：严格仅接受 `"fleet"` 或精确 `agent_id`，
/// 绝不开放 `service:` / `group:` / 任意含 `:` 前缀作用域。
fn scope_matches(scope: &str, agent_id: &str) -> bool {
    scope == "fleet" || (!agent_id.is_empty() && !scope.contains(':') && scope == agent_id)
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// 统一校验签名信封的时间窗（L1-MED-04）：
/// 1. `issued_unix > 0`；
/// 2. `issued_unix <= now_unix + 300`（防止远期预签发信封）；
/// 3. `expires_unix >= issued_unix` 且 `expires_unix - issued_unix <= max_ttl`；
/// 4. `now_unix <= expires_unix` 且剩余有效期 `expires_unix - now_unix <= max_ttl`。
fn validate_time_window(
    issued_unix: i64,
    expires_unix: i64,
    now_unix: i64,
    max_ttl: i64,
    label: &str,
) -> Result<(), String> {
    if issued_unix <= 0 {
        return Err(format!("{label} issued_unix 必须大于 0"));
    }
    if i128::from(issued_unix) > i128::from(now_unix) + i128::from(MAX_CLOCK_SKEW_SECS) {
        return Err(format!(
            "{label} issued_unix ({issued_unix}) 超前本机时间 ({now_unix}) 超过 {MAX_CLOCK_SKEW_SECS} 秒"
        ));
    }
    if expires_unix < issued_unix {
        return Err(format!(
            "{label} expires_unix ({expires_unix}) 不得早于 issued_unix ({issued_unix})"
        ));
    }
    let span = i128::from(expires_unix) - i128::from(issued_unix);
    if span > i128::from(max_ttl) {
        return Err(format!(
            "{label} 签发跨度过长（{span} 秒，上限 {max_ttl} 秒）"
        ));
    }
    if now_unix > expires_unix {
        return Err(format!(
            "{label} 已于 {expires_unix} 过期（本机时间 {now_unix}）"
        ));
    }
    let remaining = i128::from(expires_unix) - i128::from(now_unix);
    if remaining > i128::from(max_ttl) {
        return Err(format!(
            "{label} 剩余有效期过长（{remaining} 秒，上限 {max_ttl} 秒）"
        ));
    }
    Ok(())
}

mod hex_pubkey {
    use super::*;

    pub fn serialize<S: Serializer>(pk: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&dsse::encode_hex(pk))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(deserializer)?;
        dsse::decode_pubkey32(&s).map_err(serde::de::Error::custom)
    }
}

mod opt_hex_pubkey {
    use super::*;

    pub fn serialize<S: Serializer>(
        pk: &Option<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match pk {
            Some(bytes) => serializer.serialize_some(&dsse::encode_hex(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(s) => dsse::decode_pubkey32(&s)
                .map(Some)
                .map_err(serde::de::Error::custom),
        }
    }
}

mod hex_pubkeys {
    use serde::de::{SeqAccess, Visitor};

    use super::*;

    pub fn serialize<S: Serializer>(keys: &[[u8; 32]], serializer: S) -> Result<S::Ok, S::Error> {
        let hexes: Vec<String> = keys.iter().map(|k| dsse::encode_hex(k)).collect();
        hexes.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<[u8; 32]>, D::Error> {
        struct BoundedPubkeySeq;

        impl<'de> Visitor<'de> for BoundedPubkeySeq {
            type Value = Vec<[u8; 32]>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(
                    f,
                    "最多 {MAX_ROOT_PUBKEYS} 个 64 位十六进制 Ed25519 公钥数组"
                )
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let cap = seq.size_hint().unwrap_or(0).min(MAX_ROOT_PUBKEYS);
                let mut out = Vec::with_capacity(cap);
                while let Some(hex) = seq.next_element::<String>()? {
                    if out.len() >= MAX_ROOT_PUBKEYS {
                        return Err(serde::de::Error::custom(format!(
                            "RootTrust root_pubkeys 数量超过上限 {MAX_ROOT_PUBKEYS}"
                        )));
                    }
                    let pk = dsse::decode_pubkey32(&hex).map_err(serde::de::Error::custom)?;
                    out.push(pk);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_seq(BoundedPubkeySeq)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::openc2::{OpenC2Action, OpenC2Target};

    fn sk(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn pk(key: &SigningKey) -> [u8; 32] {
        key.verifying_key().to_bytes()
    }

    #[test]
    fn tofu_pins_once_and_blocks_when_root_trust_configured() {
        let k1 = sk(1);
        let k2 = sk(2);
        let mut st = TrustState::default();
        assert!(!st.pin_tofu_command_signer(&[]).unwrap());
        assert!(st.pin_tofu_command_signer(&pk(&k1)).unwrap());
        assert_eq!(st.command_signer.as_ref().unwrap().pubkey, pk(&k1));
        assert_eq!(st.command_key_epoch(), 1);
        // 已有公钥绝不被二次覆盖
        assert!(!st.pin_tofu_command_signer(&pk(&k2)).unwrap());
        assert_eq!(st.command_signer.as_ref().unwrap().pubkey, pk(&k1));

        // 已预置 RootTrust 时禁止纯 TOFU
        let r1 = sk(10);
        let mut rooted = TrustState::default();
        let root_json = serde_json::json!({
            "version": 1,
            "threshold": 1,
            "root_pubkeys": [dsse::encode_hex(&pk(&r1))],
        })
        .to_string();
        rooted.apply_root_config_json(&root_json).unwrap();
        assert!(!rooted.pin_tofu_command_signer(&pk(&k1)).unwrap());
        assert!(rooted.command_signer.is_none());
    }

    #[test]
    fn root_config_validates_invariants_and_never_downgrades() {
        let r1 = sk(1);
        let r2 = sk(2);
        let mut st = TrustState::default();

        // 非法门限、重复公钥、version=0 全部拒绝
        assert!(
            st.apply_root_config_json(
                &serde_json::json!({
                    "version": 0, "threshold": 1, "root_pubkeys": [dsse::encode_hex(&pk(&r1))]
                })
                .to_string()
            )
            .is_err()
        );
        assert!(
            st.apply_root_config_json(
                &serde_json::json!({
                    "version": 1, "threshold": 2, "root_pubkeys": [dsse::encode_hex(&pk(&r1))]
                })
                .to_string()
            )
            .is_err()
        );
        assert!(
            st.apply_root_config_json(
                &serde_json::json!({
                    "version": 1, "threshold": 2,
                    "root_pubkeys": [dsse::encode_hex(&pk(&r1)), dsse::encode_hex(&pk(&r1))]
                })
                .to_string()
            )
            .is_err()
        );

        let v2 = serde_json::json!({
            "version": 2,
            "threshold": 1,
            "root_pubkeys": [dsse::encode_hex(&pk(&r2))]
        })
        .to_string();
        let v1 = serde_json::json!({
            "version": 1,
            "threshold": 1,
            "root_pubkeys": [dsse::encode_hex(&pk(&r1))]
        })
        .to_string();

        st.apply_root_config_json(&v2).unwrap();
        assert_eq!(st.root_version(), 2);
        // 重启时再次加载旧版静态配置不得降级
        st.apply_root_config_json(&v1).unwrap();
        assert_eq!(st.root_version(), 2);
        assert_eq!(st.root.as_ref().unwrap().root_pubkeys, vec![pk(&r2)]);
        // 同版本但公钥不同必须报错
        let v2_conflict = serde_json::json!({
            "version": 2,
            "threshold": 1,
            "root_pubkeys": [dsse::encode_hex(&pk(&r1))]
        })
        .to_string();
        assert!(st.apply_root_config_json(&v2_conflict).is_err());
    }

    #[test]
    fn online_rotate_requires_dual_signatures_and_monotonic_epoch() {
        let old_k = sk(1);
        let new_k = sk(2);
        let mut st = TrustState::default();
        st.pin_tofu_command_signer(&pk(&old_k)).unwrap();

        let now = 1_700_000_000i64;
        let rot = TrustRotationPayload {
            mode: TrustRotationMode::OnlineRotate,
            scope: "fleet".into(),
            issued_unix: now - 10,
            expires_unix: now + 3600,
            role: Some(TrustRole::Command),
            prev_pubkey: Some(pk(&old_k)),
            next_pubkey: Some(pk(&new_k)),
            next_key_epoch: Some(2),
            next_min_valid_key_epoch: Some(2),
            next_root_version: None,
            next_root: None,
            command_signer: None,
            policy_signer: None,
            release_signer: None,
            clear_policy_signer: false,
            clear_release_signer: false,
        };

        // 只有旧私钥签名（缺少新私钥 PoP）-> 拒绝
        let only_old = seal_trust_rotation(&rot, &[&old_k]).unwrap();
        assert!(st.apply_rotation(&only_old, "agent-1", now).is_err());

        // 只有新私钥签名（缺少旧私钥背书）-> 拒绝
        let only_new = seal_trust_rotation(&rot, &[&new_k]).unwrap();
        assert!(st.apply_rotation(&only_new, "agent-1", now).is_err());

        // 双签通过
        let dual = seal_trust_rotation(&rot, &[&old_k, &new_k]).unwrap();
        let summary = st.apply_rotation(&dual, "agent-1", now).unwrap();
        assert_eq!(summary.mode, TrustRotationMode::OnlineRotate);
        assert_eq!(summary.command_key_epoch, 2);
        assert_eq!(st.command_signer.as_ref().unwrap().pubkey, pk(&new_k));
        assert_eq!(st.command_signer.as_ref().unwrap().min_valid_key_epoch, 2);

        // 重放同一轮换包或非递增纪元 -> 拒绝
        assert!(st.apply_rotation(&dual, "agent-1", now).is_err());
    }

    #[test]
    fn root_recover_defeats_u64_max_hostage_compromise() {
        let r1 = sk(10);
        let r2 = sk(11);
        let r3 = sk(12);
        let original = sk(20);
        let attacker = sk(99);
        let fresh = sk(30);

        let now = 1_700_000_000i64;
        let mut st = TrustState {
            root: Some(RootTrust {
                version: 1,
                threshold: 2,
                root_pubkeys: vec![pk(&r1), pk(&r2), pk(&r3)],
            }),
            command_signer: Some(RoleKey {
                pubkey: pk(&original),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            policy_signer: None,
            release_signer: None,
        };

        // 1. 攻击者窃取在线私钥并将探针顶死到 key_epoch = u64::MAX
        let hijack = TrustRotationPayload {
            mode: TrustRotationMode::OnlineRotate,
            scope: "fleet".into(),
            issued_unix: now,
            expires_unix: now + 3600,
            role: Some(TrustRole::Command),
            prev_pubkey: Some(pk(&original)),
            next_pubkey: Some(pk(&attacker)),
            next_key_epoch: Some(u64::MAX),
            next_min_valid_key_epoch: Some(u64::MAX),
            next_root_version: None,
            next_root: None,
            command_signer: None,
            policy_signer: None,
            release_signer: None,
            clear_policy_signer: false,
            clear_release_signer: false,
        };
        let hijack_env = seal_trust_rotation(&hijack, &[&original, &attacker]).unwrap();
        st.apply_rotation(&hijack_env, "agent-1", now).unwrap();
        assert_eq!(st.command_key_epoch(), u64::MAX);

        // 2. 防守方通过 2-of-3 离线冷根签发 root_recover (next_root_version = 2) 夺回控制权并重置 key_epoch = 1
        let recover = TrustRotationPayload {
            mode: TrustRotationMode::RootRecover,
            scope: "fleet".into(),
            issued_unix: now,
            expires_unix: now + 3 * 24 * 3600,
            role: None,
            prev_pubkey: None,
            next_pubkey: None,
            next_key_epoch: None,
            next_min_valid_key_epoch: None,
            next_root_version: Some(2),
            next_root: None,
            command_signer: Some(RoleKeyUpdate {
                pubkey: pk(&fresh),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            policy_signer: None,
            release_signer: None,
            clear_policy_signer: false,
            clear_release_signer: false,
        };

        // 仅 1 把根钥匙（或同一把签两次）必须拒绝
        let one_root = seal_trust_rotation(&recover, &[&r1, &r1]).unwrap();
        assert!(st.apply_rotation(&one_root, "agent-1", now).is_err());

        // 2 把不同根钥匙通过！
        let two_roots = seal_trust_rotation(&recover, &[&r1, &r3]).unwrap();
        let summary = st.apply_rotation(&two_roots, "agent-1", now).unwrap();
        assert_eq!(summary.mode, TrustRotationMode::RootRecover);
        assert_eq!(summary.root_version, 2);
        assert_eq!(summary.command_key_epoch, 1);
        assert_eq!(st.command_signer.as_ref().unwrap().pubkey, pk(&fresh));

        // 攻击者私钥签发的指令立即被拒绝，新合法私钥正常放行
        let make_cmd = |signer: &SigningKey, epoch: u64| {
            let env = OpenC2CommandEnvelope {
                command_id: "00000000-0000-4000-8000-000000000301".into(),
                target_agent_id: "agent-1".into(),
                issued_unix: now,
                expires_unix: now + 600,
                key_epoch: epoch,
                action: OpenC2Action::Deny,
                target: OpenC2Target::XdrNetwork {
                    target: "198.51.100.1".into(),
                },
                args: BTreeMap::new(),
            };
            seal_openc2_command(&env, signer).unwrap()
        };
        assert!(
            st.open_openc2_command(&make_cmd(&attacker, u64::MAX), "agent-1", now)
                .is_err()
        );
        assert!(
            st.open_openc2_command(&make_cmd(&fresh, 1), "agent-1", now)
                .is_ok()
        );
        // 恢复包本身不得重放
        assert!(st.apply_rotation(&two_roots, "agent-1", now).is_err());
    }

    #[test]
    fn policy_bundle_verifies_without_ttl_and_enforces_min_valid_key_epoch() {
        let cmd_k = sk(1);
        let pol_k = sk(2);
        let mut st = TrustState::default();
        st.pin_tofu_command_signer(&pk(&cmd_k)).unwrap();

        // 未独立配置 policy_signer 时继承 command_signer
        let b1 = PolicyBundlePayload {
            scope: "fleet".into(),
            policy_kind: POLICY_KIND_LSM.into(),
            policy_version: 3,
            key_epoch: 1,
            raw_policy: r#"{"version":3,"mode":"enforcing","rules":[]}"#.into(),
        };
        let env1 = seal_policy_bundle(&b1, &cmd_k).unwrap();
        let ok = st
            .verify_policy_bundle(&env1, "agent-1", POLICY_KIND_LSM)
            .unwrap();
        assert_eq!(ok.policy_version, 3);

        // 独立委派 policy_signer 且 min_valid_key_epoch = 2 后，旧纪元策略包被拒绝
        st.policy_signer = Some(RoleKey {
            pubkey: pk(&pol_k),
            key_epoch: 2,
            min_valid_key_epoch: 2,
        });
        assert!(
            st.verify_policy_bundle(&env1, "agent-1", POLICY_KIND_LSM)
                .is_err()
        );

        let revoked_epoch = PolicyBundlePayload {
            key_epoch: 1,
            ..b1.clone()
        };
        let env_revoked = seal_policy_bundle(&revoked_epoch, &pol_k).unwrap();
        assert!(
            st.verify_policy_bundle(&env_revoked, "agent-1", POLICY_KIND_LSM)
                .is_err()
        );

        let valid_v2 = PolicyBundlePayload { key_epoch: 2, ..b1 };
        let env_ok = seal_policy_bundle(&valid_v2, &pol_k).unwrap();
        assert!(
            st.verify_policy_bundle(&env_ok, "agent-1", POLICY_KIND_LSM)
                .is_ok()
        );
        // 错把策略包当配置包加载 -> 拒绝
        assert!(
            st.verify_policy_bundle(&env_ok, "agent-1", POLICY_KIND_AGENT_CONFIG)
                .is_err()
        );
        // 错把 LSM 策略包当应用层或网络层策略包加载 -> 拒绝
        assert!(
            st.verify_policy_bundle(&env_ok, "agent-1", POLICY_KIND_APP)
                .is_err()
        );
        assert!(
            st.verify_policy_bundle(&env_ok, "agent-1", POLICY_KIND_NETWORK)
                .is_err()
        );
    }

    #[test]
    fn network_policy_bundle_verifies_independently_and_isolates_policy_kind() {
        let pol_k = sk(10);
        let st = TrustState {
            policy_signer: Some(RoleKey {
                pubkey: pk(&pol_k),
                key_epoch: 3,
                min_valid_key_epoch: 2,
            }),
            ..Default::default()
        };

        let net_bundle = PolicyBundlePayload {
            scope: "net-sensor-1".into(),
            policy_kind: POLICY_KIND_NETWORK.into(),
            policy_version: 6,
            key_epoch: 3,
            raw_policy: r#"{"version":6,"mode":"enforcing"}"#.into(),
        };
        let env = seal_policy_bundle(&net_bundle, &pol_k).unwrap();
        let verified = st
            .verify_policy_bundle(&env, "net-sensor-1", POLICY_KIND_NETWORK)
            .unwrap();
        assert_eq!(verified.policy_kind, POLICY_KIND_NETWORK);
        assert_eq!(verified.policy_version, 6);

        // 域隔离：network_policy 不得冒充 lsm_policy / app_policy / agent_config，且受 scope 与撤销纪元约束
        for other in [POLICY_KIND_LSM, POLICY_KIND_APP, POLICY_KIND_AGENT_CONFIG] {
            assert!(
                st.verify_policy_bundle(&env, "net-sensor-1", other)
                    .is_err()
            );
        }
        assert!(
            st.verify_policy_bundle(&env, "other-sensor", POLICY_KIND_NETWORK)
                .is_err()
        );

        let revoked = PolicyBundlePayload {
            key_epoch: 1,
            ..net_bundle
        };
        let revoked_env = seal_policy_bundle(&revoked, &pol_k).unwrap();
        assert!(
            st.verify_policy_bundle(&revoked_env, "net-sensor-1", POLICY_KIND_NETWORK)
                .is_err()
        );
    }

    #[test]
    fn app_policy_bundle_verifies_independently_and_isolates_policy_kind() {
        let pol_k = sk(9);
        let st = TrustState {
            policy_signer: Some(RoleKey {
                pubkey: pk(&pol_k),
                key_epoch: 3,
                min_valid_key_epoch: 2,
            }),
            ..Default::default()
        };

        let app_bundle = PolicyBundlePayload {
            scope: "app-agent-1".into(),
            policy_kind: POLICY_KIND_APP.into(),
            policy_version: 5,
            key_epoch: 3,
            raw_policy: r#"{"version":5,"mode":"compatible"}"#.into(),
        };
        let env = seal_policy_bundle(&app_bundle, &pol_k).unwrap();
        let verified = st
            .verify_policy_bundle(&env, "app-agent-1", POLICY_KIND_APP)
            .unwrap();
        assert_eq!(verified.policy_kind, POLICY_KIND_APP);
        assert_eq!(verified.policy_version, 5);

        // 域隔离：app_policy 不得冒充 lsm_policy 或 agent_config，且受 scope 与 min_valid_key_epoch 约束
        assert!(
            st.verify_policy_bundle(&env, "app-agent-1", POLICY_KIND_LSM)
                .is_err()
        );
        assert!(
            st.verify_policy_bundle(&env, "app-agent-1", POLICY_KIND_AGENT_CONFIG)
                .is_err()
        );
        assert!(
            st.verify_policy_bundle(&env, "other-agent", POLICY_KIND_APP)
                .is_err()
        );

        let revoked = PolicyBundlePayload {
            key_epoch: 1,
            ..app_bundle
        };
        let revoked_env = seal_policy_bundle(&revoked, &pol_k).unwrap();
        assert!(
            st.verify_policy_bundle(&revoked_env, "app-agent-1", POLICY_KIND_APP)
                .is_err()
        );
    }

    #[test]
    fn release_manifest_checks_signature_platform_and_sha256() {
        let rel_k = sk(77);
        let rel_hex = dsse::encode_hex(&pk(&rel_k));
        let st = TrustState::default();

        let manifest = ReleaseManifestPayload {
            version: "0.2.0".into(),
            platform: "linux-amd64".into(),
            sha256: "a".repeat(64),
            download_url: String::new(),
            key_epoch: Some(1),
        };
        let signed = seal_release_manifest(&manifest, Some(&rel_k)).unwrap();
        assert_eq!(
            st.verify_release_manifest(&signed, Some(&rel_hex), "linux-amd64")
                .unwrap(),
            manifest
        );
        // 平台不匹配 -> 拒绝
        assert!(
            st.verify_release_manifest(&signed, Some(&rel_hex), "linux-arm64")
                .is_err()
        );
        // 未签名但配置了公钥 -> 拒绝
        let unsigned = seal_release_manifest(&manifest, None).unwrap();
        assert!(
            st.verify_release_manifest(&unsigned, Some(&rel_hex), "linux-amd64")
                .is_err()
        );
        // L1-CRIT-01：未配置任何发布公钥时必须 fail-closed 拒绝，绝不跳过验签
        assert!(
            st.verify_release_manifest(&unsigned, None, "linux-amd64")
                .is_err()
        );
        // 坏 SHA-256 格式 -> 拒绝
        let bad_sha = ReleaseManifestPayload {
            sha256: "NOT_HEX".into(),
            ..manifest
        };
        let bad_env = seal_release_manifest(&bad_sha, Some(&rel_k)).unwrap();
        assert!(
            st.verify_release_manifest(&bad_env, Some(&rel_hex), "linux-amd64")
                .is_err()
        );
    }

    #[test]
    fn rejects_unsigned_release_manifest_when_no_release_key_configured() {
        let st = TrustState::default();
        let manifest = ReleaseManifestPayload {
            version: "0.2.0".into(),
            platform: "linux-amd64".into(),
            sha256: "a".repeat(64),
            download_url: "https://dl.example/xdr-agent".into(),
            key_epoch: None,
        };
        let unsigned = seal_release_manifest(&manifest, None).unwrap();
        let err = st
            .verify_release_manifest(&unsigned, None, "linux-amd64")
            .expect_err("未配置发布公钥时必须 fail-closed 拒绝");
        assert!(err.contains("未配置发布签名公钥"), "{err}");

        // 即使传入空字符串或空白 compile_time_pubkey 也必须 fail-closed 拒绝
        assert!(
            st.verify_release_manifest(&unsigned, Some("   "), "linux-amd64")
                .is_err()
        );
        // 即使携带某个未钉扎私钥的签名，没有固定公钥也必须拒绝
        let random_sk = sk(88);
        let signed_unknown = seal_release_manifest(&manifest, Some(&random_sk)).unwrap();
        assert!(
            st.verify_release_manifest(&signed_unknown, None, "linux-amd64")
                .is_err()
        );
    }

    #[test]
    fn rejects_release_manifest_missing_key_epoch_when_release_signer_pinned() {
        let rel_k = sk(78);
        let st = TrustState {
            release_signer: Some(RoleKey {
                pubkey: pk(&rel_k),
                key_epoch: 4,
                min_valid_key_epoch: 2,
            }),
            ..Default::default()
        };

        let missing_epoch = ReleaseManifestPayload {
            version: "0.3.0".into(),
            platform: "linux-amd64".into(),
            sha256: "b".repeat(64),
            download_url: String::new(),
            key_epoch: None,
        };
        let env_missing = seal_release_manifest(&missing_epoch, Some(&rel_k)).unwrap();
        let err = st
            .verify_release_manifest(&env_missing, None, "linux-amd64")
            .expect_err("固定 release_signer 时缺失 key_epoch 必须拒绝");
        assert!(err.contains("key_epoch"), "{err}");

        // 低于 min_valid_key_epoch -> 拒绝
        let revoked = ReleaseManifestPayload {
            key_epoch: Some(1),
            ..missing_epoch.clone()
        };
        assert!(
            st.verify_release_manifest(
                &seal_release_manifest(&revoked, Some(&rel_k)).unwrap(),
                None,
                "linux-amd64"
            )
            .is_err()
        );

        // 高于当前 key_epoch（未来纪元）-> 拒绝
        let future = ReleaseManifestPayload {
            key_epoch: Some(5),
            ..missing_epoch.clone()
        };
        assert!(
            st.verify_release_manifest(
                &seal_release_manifest(&future, Some(&rel_k)).unwrap(),
                None,
                "linux-amd64"
            )
            .is_err()
        );

        // 合法范围 [min_valid_key_epoch, key_epoch] -> 通过
        let ok = ReleaseManifestPayload {
            key_epoch: Some(3),
            ..missing_epoch
        };
        assert_eq!(
            st.verify_release_manifest(
                &seal_release_manifest(&ok, Some(&rel_k)).unwrap(),
                None,
                "linux-amd64"
            )
            .unwrap(),
            ok
        );
    }

    #[test]
    fn rejects_future_key_epoch_across_openc2_and_policy_bundle() {
        let cmd_k = sk(51);
        let pol_k = sk(52);
        let st = TrustState {
            command_signer: Some(RoleKey {
                pubkey: pk(&cmd_k),
                key_epoch: 3,
                min_valid_key_epoch: 2,
            }),
            policy_signer: Some(RoleKey {
                pubkey: pk(&pol_k),
                key_epoch: 4,
                min_valid_key_epoch: 2,
            }),
            ..Default::default()
        };
        let now = 1_700_000_000i64;

        // OpenC2 未来纪元 key_epoch = 4 > 3 -> AuthenticationFailed
        let future_cmd = OpenC2CommandEnvelope {
            command_id: "00000000-0000-4000-8000-000000000302".into(),
            target_agent_id: "agent-1".into(),
            issued_unix: now,
            expires_unix: now + 600,
            key_epoch: 4,
            action: OpenC2Action::Deny,
            target: OpenC2Target::XdrNetwork {
                target: "198.51.100.1".into(),
            },
            args: BTreeMap::new(),
        };
        let env_cmd = seal_openc2_command(&future_cmd, &cmd_k).unwrap();
        assert!(matches!(
            st.open_openc2_command_detailed(&env_cmd, "agent-1", now),
            Err(OpenCommandError::AuthenticationFailed(_))
        ));

        // 策略包未来纪元 key_epoch = 5 > 4 -> Err
        let future_pol = PolicyBundlePayload {
            scope: "fleet".into(),
            policy_kind: POLICY_KIND_LSM.into(),
            policy_version: 2,
            key_epoch: 5,
            raw_policy: "{}".into(),
        };
        let env_pol = seal_policy_bundle(&future_pol, &pol_k).unwrap();
        assert!(
            st.verify_policy_bundle(&env_pol, "agent-1", POLICY_KIND_LSM)
                .is_err()
        );
    }

    #[test]
    fn enforces_policy_signer_role_separation_and_time_window_bounds() {
        let cmd_k = sk(61);
        let pol_k = sk(62);
        let st = TrustState {
            command_signer: Some(RoleKey {
                pubkey: pk(&cmd_k),
                key_epoch: 2,
                min_valid_key_epoch: 1,
            }),
            policy_signer: Some(RoleKey {
                pubkey: pk(&pol_k),
                key_epoch: 2,
                min_valid_key_epoch: 1,
            }),
            ..Default::default()
        };
        let now = 1_700_000_000i64;

        // L1-MED-01：委派独立 policy_signer 后，所有 4 类无 bundle_dsse 的内联配置/策略指令一律拒绝
        for target in [
            OpenC2Target::XdrConfig {
                config_json: "{}".into(),
                config_version: 1,
                bundle_dsse: None,
            },
            OpenC2Target::XdrPolicy {
                policy_json: "{}".into(),
                policy_version: 1,
                bundle_dsse: None,
            },
            OpenC2Target::XdrAppPolicy {
                policy_json: "{}".into(),
                policy_version: 1,
                bundle_dsse: None,
            },
            OpenC2Target::XdrNetworkPolicy {
                policy_json: "{}".into(),
                policy_version: 1,
                bundle_dsse: None,
            },
        ] {
            let cmd = OpenC2CommandEnvelope {
                command_id: "00000000-0000-4000-8000-000000000303".into(),
                target_agent_id: "agent-1".into(),
                issued_unix: now,
                expires_unix: now + 600,
                key_epoch: 2,
                action: OpenC2Action::Update,
                target,
                args: BTreeMap::new(),
            };
            let env = seal_openc2_command(&cmd, &cmd_k).unwrap();
            assert!(matches!(
                st.open_openc2_command_detailed(&env, "agent-1", now),
                Err(OpenCommandError::SafetyRejected { .. })
            ));
        }

        // L1-MED-04：OpenC2 时间窗校验（issued_unix <= 0 / 未来 > 300s / expires < issued / expires - issued > MAX_TTL）
        let make_timed = |issued: i64, expires: i64| {
            seal_openc2_command(
                &OpenC2CommandEnvelope {
                    command_id: "00000000-0000-4000-8000-000000000304".into(),
                    target_agent_id: "agent-1".into(),
                    issued_unix: issued,
                    expires_unix: expires,
                    key_epoch: 2,
                    action: OpenC2Action::Deny,
                    target: OpenC2Target::XdrNetwork {
                        target: "198.51.100.1".into(),
                    },
                    args: BTreeMap::new(),
                },
                &cmd_k,
            )
            .unwrap()
        };
        assert!(matches!(
            st.open_openc2_command_detailed(&make_timed(0, now + 60), "agent-1", now),
            Err(OpenCommandError::AuthenticationFailed(_))
        ));
        assert!(matches!(
            st.open_openc2_command_detailed(&make_timed(now + 301, now + 600), "agent-1", now),
            Err(OpenCommandError::AuthenticationFailed(_))
        ));
        assert!(matches!(
            st.open_openc2_command_detailed(&make_timed(now + 100, now + 50), "agent-1", now),
            Err(OpenCommandError::AuthenticationFailed(_))
        ));
        assert!(matches!(
            st.open_openc2_command_detailed(
                &make_timed(now - 1000, now - 1000 + MAX_TTL_SECS + 1),
                "agent-1",
                now
            ),
            Err(OpenCommandError::AuthenticationFailed(_))
        ));
        // 合法 300s 内轻微超前允许通过
        assert!(
            st.open_openc2_command_detailed(&make_timed(now + 300, now + 600), "agent-1", now)
                .is_ok()
        );
    }

    #[test]
    fn enforces_root_pubkey_cap_pre_auth_order_next_root_cosign_and_role_clear() {
        // L1-HIGH-02 / REV-H01：RootTrust 反序列化与 validate 均拒绝 > 16 把公钥
        let mut keys_17 = Vec::new();
        for i in 1..=17u8 {
            keys_17.push(dsse::encode_hex(&pk(&sk(i))));
        }
        let oversized_json = serde_json::json!({
            "version": 1,
            "threshold": 1,
            "root_pubkeys": keys_17,
        })
        .to_string();
        assert!(serde_json::from_str::<RootTrust>(&oversized_json).is_err());

        let oversized_struct = RootTrust {
            version: 1,
            threshold: 1,
            root_pubkeys: (1..=17u8).map(|i| pk(&sk(i))).collect(),
        };
        assert!(oversized_struct.validate().is_err());

        // L1-LOW：同版本 RootTrust 按公钥集合无序比对（顺序不同视为等价）
        let r1 = sk(101);
        let r2 = sk(102);
        let mut st = TrustState::default();
        let root_a = serde_json::json!({
            "version": 1,
            "threshold": 2,
            "root_pubkeys": [dsse::encode_hex(&pk(&r1)), dsse::encode_hex(&pk(&r2))]
        })
        .to_string();
        let root_b_reordered = serde_json::json!({
            "version": 1,
            "threshold": 2,
            "root_pubkeys": [dsse::encode_hex(&pk(&r2)), dsse::encode_hex(&pk(&r1))]
        })
        .to_string();
        st.apply_root_config_json(&root_a).unwrap();
        st.apply_root_config_json(&root_b_reordered).unwrap();

        // L1-HIGH-02：未认证的 root_recover 即使塞入非法 next_root，也先在验签阶段失败
        let now = 1_700_000_000i64;
        let attacker = sk(200);
        let unauth_payload = serde_json::json!({
            "mode": "root_recover",
            "scope": "fleet",
            "issued_unix": now,
            "expires_unix": now + 3600,
            "next_root_version": 2,
            "next_root": {
                "version": 2,
                "threshold": 1,
                "root_pubkeys": ["not-a-valid-hex-key"]
            }
        });
        let unauth_env = dsse::sign(
            PAYLOAD_TYPE_TRUST_ROTATION,
            serde_json::to_vec(&unauth_payload).unwrap(),
            &attacker,
        );
        let err = st.apply_rotation(&unauth_env, "agent-1", now).unwrap_err();
        assert!(
            err.contains("门限验签"),
            "未认证请求必须在解析 next_root 公钥前于门限验签阶段被拦截：{err}"
        );

        // L1-MED-04：apply_rotation 拒绝非法时间窗
        let bad_time = TrustRotationPayload {
            mode: TrustRotationMode::RootRecover,
            scope: "fleet".into(),
            issued_unix: now + 301,
            expires_unix: now + 3600,
            role: None,
            prev_pubkey: None,
            next_pubkey: None,
            next_key_epoch: None,
            next_min_valid_key_epoch: None,
            next_root_version: Some(2),
            next_root: None,
            command_signer: None,
            policy_signer: None,
            release_signer: None,
            clear_policy_signer: false,
            clear_release_signer: false,
        };
        assert!(
            st.apply_rotation(
                &seal_trust_rotation(&bad_time, &[&r1, &r2]).unwrap(),
                "agent-1",
                now
            )
            .is_err()
        );

        // L1-MED-03：更换 next_root 时必须同时具备旧根集合 + 新根集合门限联署证明
        let nr1 = sk(111);
        let nr2 = sk(112);
        let pol_k = sk(120);
        let rel_k = sk(121);
        st.policy_signer = Some(RoleKey {
            pubkey: pk(&pol_k),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        });
        st.release_signer = Some(RoleKey {
            pubkey: pk(&rel_k),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        });

        let rotate_root = TrustRotationPayload {
            mode: TrustRotationMode::RootRecover,
            scope: "fleet".into(),
            issued_unix: now,
            expires_unix: now + 3600,
            role: None,
            prev_pubkey: None,
            next_pubkey: None,
            next_key_epoch: None,
            next_min_valid_key_epoch: None,
            next_root_version: Some(2),
            next_root: Some(RootTrust {
                version: 2,
                threshold: 2,
                root_pubkeys: vec![pk(&nr1), pk(&nr2)],
            }),
            command_signer: None,
            policy_signer: None,
            release_signer: None,
            clear_policy_signer: true,
            clear_release_signer: true,
        };
        // 仅旧根联署、缺新根联署 -> 拒绝
        let only_old_roots = seal_trust_rotation(&rotate_root, &[&r1, &r2]).unwrap();
        assert!(st.apply_rotation(&only_old_roots, "agent-1", now).is_err());
        assert_eq!(st.root_version(), 1);
        assert!(st.policy_signer.is_some());
        assert!(st.release_signer.is_some());

        // clear_policy_signer 与 policy_signer 更新互斥 -> 拒绝
        let conflict_clear = TrustRotationPayload {
            policy_signer: Some(RoleKeyUpdate {
                pubkey: pk(&pol_k),
                key_epoch: 2,
                min_valid_key_epoch: 2,
            }),
            ..rotate_root.clone()
        };
        let conflict_env = seal_trust_rotation(&conflict_clear, &[&r1, &r2, &nr1, &nr2]).unwrap();
        assert!(st.apply_rotation(&conflict_env, "agent-1", now).is_err());

        // 旧根 + 新根同时满足门限联署 -> 成功切换根并清空 policy_signer / release_signer
        let cosigned = seal_trust_rotation(&rotate_root, &[&r1, &r2, &nr1, &nr2]).unwrap();
        let summary = st.apply_rotation(&cosigned, "agent-1", now).unwrap();
        assert_eq!(summary.root_version, 2);
        assert!(st.policy_signer.is_none());
        assert!(st.release_signer.is_none());
        assert!(summary.updated_roles.contains(&TrustRole::Policy));
        assert!(summary.updated_roles.contains(&TrustRole::Release));

        // 弱公钥拒绝钉扎到 TOFU
        let mut weak_st = TrustState::default();
        let mut identity_pk = [0u8; 32];
        identity_pk[0] = 1;
        assert!(weak_st.pin_tofu_command_signer(&identity_pk).is_err());
    }

    #[test]
    fn open_openc2_command_separates_auth_failure_from_safety_rejection() {
        let k = sk(5);
        let mut st = TrustState::default();
        st.pin_tofu_command_signer(&pk(&k)).unwrap();
        let now = 1_700_000_000i64;

        // 1. 合法签名但缺失 xdr_process_guid -> SafetyRejected（command_id 为规范 UUID）
        let unsafe_cid = "00000000-0000-4000-8000-000000000305";
        let unsafe_kill = OpenC2CommandEnvelope {
            command_id: unsafe_cid.into(),
            target_agent_id: "agent-1".into(),
            issued_unix: now,
            expires_unix: now + 600,
            key_epoch: 1,
            action: OpenC2Action::Stop,
            target: OpenC2Target::Process {
                pid: 99,
                xdr_process_guid: String::new(),
            },
            args: BTreeMap::new(),
        };
        let env = seal_openc2_command(&unsafe_kill, &k).unwrap();
        assert!(matches!(
            st.open_openc2_command_detailed(&env, "agent-1", now),
            Err(OpenCommandError::SafetyRejected { ref command_id, .. }) if command_id == unsafe_cid
        ));
        assert!(st.open_openc2_command(&env, "agent-1", now).is_err());

        // 1b. 合法签名但 command_id 为非规范 UUID / 大写 UUID / 全零 Nil UUID -> AuthenticationFailed（绝不进 SafetyRejected）
        for bad_cid in [
            "cmd-non-uuid",
            "cmd-550e8400-e29b-41d4-a716-446655440000",
            "550E8400-E29B-41D4-A716-446655440000",
            "00000000-0000-0000-0000-000000000000",
        ] {
            let malformed = OpenC2CommandEnvelope {
                command_id: bad_cid.into(),
                target: OpenC2Target::Process {
                    pid: 99,
                    xdr_process_guid: String::new(),
                },
                ..unsafe_kill.clone()
            };
            let malformed_env = seal_openc2_command(&malformed, &k).unwrap();
            assert!(
                matches!(
                    st.open_openc2_command_detailed(&malformed_env, "agent-1", now),
                    Err(OpenCommandError::AuthenticationFailed(_))
                ),
                "非规范 command_id {bad_cid:?} 必须归入 AuthenticationFailed，不得进入 SafetyRejected"
            );
        }

        // 2. 跨主机重放 -> AuthenticationFailed（绝不回传回执）
        assert!(matches!(
            st.open_openc2_command_detailed(&env, "agent-other", now),
            Err(OpenCommandError::AuthenticationFailed(_))
        ));

        // 3. TTL > 24h -> AuthenticationFailed
        let long_ttl = OpenC2CommandEnvelope {
            expires_unix: now + MAX_TTL_SECS + 1,
            target: OpenC2Target::Process {
                pid: 99,
                xdr_process_guid: "g-99".into(),
            },
            ..unsafe_kill.clone()
        };
        let env_long = seal_openc2_command(&long_ttl, &k).unwrap();
        assert!(matches!(
            st.open_openc2_command_detailed(&env_long, "agent-1", now),
            Err(OpenCommandError::AuthenticationFailed(_))
        ));

        // 4. 域隔离：把策略包塞进指令入口 -> AuthenticationFailed
        let pol = PolicyBundlePayload {
            scope: "agent-1".into(),
            policy_kind: POLICY_KIND_LSM.into(),
            policy_version: 1,
            key_epoch: 1,
            raw_policy: "{}".into(),
        };
        let pol_env = seal_policy_bundle(&pol, &k).unwrap();
        assert!(matches!(
            st.open_openc2_command_detailed(&pol_env, "agent-1", now),
            Err(OpenCommandError::AuthenticationFailed(_))
        ));
    }

    #[test]
    fn rejects_17_key_root_trust_and_accepts_16_key_boundary() {
        let keys_16: Vec<String> = (1..=16u8).map(|i| dsse::encode_hex(&pk(&sk(i)))).collect();
        let json_16 = serde_json::json!({
            "version": 1,
            "threshold": 16,
            "root_pubkeys": keys_16,
        })
        .to_string();
        let mut st = TrustState::default();
        st.apply_root_config_json(&json_16)
            .expect("16 把根公钥恰好达到 MAX_ROOT_PUBKEYS 应通过");
        assert_eq!(st.root.as_ref().unwrap().root_pubkeys.len(), 16);

        let keys_17: Vec<String> = (1..=17u8).map(|i| dsse::encode_hex(&pk(&sk(i)))).collect();
        let json_17 = serde_json::json!({
            "version": 2,
            "threshold": 1,
            "root_pubkeys": keys_17,
        })
        .to_string();
        let err_json = serde_json::from_str::<RootTrust>(&json_17)
            .expect_err("17 把根公钥反序列化必须拒绝")
            .to_string();
        assert!(err_json.contains("16"), "{err_json}");

        let err_apply = st
            .apply_root_config_json(&json_17)
            .expect_err("apply_root_config_json 必须拒绝 17 把根公钥");
        assert!(err_apply.contains("16"), "{err_apply}");

        let struct_17 = RootTrust {
            version: 2,
            threshold: 1,
            root_pubkeys: (1..=17u8).map(|i| pk(&sk(i))).collect(),
        };
        let err_validate = struct_17
            .validate()
            .expect_err("RootTrust::validate 必须拒绝 17 把根公钥");
        assert!(err_validate.contains("16"), "{err_validate}");
    }

    #[test]
    fn verifies_full_disjoint_16_of_16_dual_quorum_root_recover() {
        let old_sks: Vec<SigningKey> = (1..=16u8).map(sk).collect();
        let new_sks: Vec<SigningKey> = (17..=32u8).map(sk).collect();
        let old_pks: Vec<[u8; 32]> = old_sks.iter().map(pk).collect();
        let new_pks: Vec<[u8; 32]> = new_sks.iter().map(pk).collect();

        let mut st = TrustState {
            root: Some(RootTrust {
                version: 1,
                threshold: 16,
                root_pubkeys: old_pks,
            }),
            ..Default::default()
        };

        let now = 1_700_000_000i64;
        let payload = TrustRotationPayload {
            mode: TrustRotationMode::RootRecover,
            scope: "fleet".into(),
            issued_unix: now,
            expires_unix: now + 3600,
            role: None,
            prev_pubkey: None,
            next_pubkey: None,
            next_key_epoch: None,
            next_min_valid_key_epoch: None,
            next_root_version: Some(2),
            next_root: Some(RootTrust {
                version: 2,
                threshold: 16,
                root_pubkeys: new_pks.clone(),
            }),
            command_signer: None,
            policy_signer: None,
            release_signer: None,
            clear_policy_signer: false,
            clear_release_signer: false,
        };

        let mut all_signers: Vec<&SigningKey> = Vec::with_capacity(32);
        all_signers.extend(old_sks.iter());
        all_signers.extend(new_sks.iter());
        assert_eq!(all_signers.len(), dsse::MAX_DSSE_SIGNATURES);

        // 缺少任意 1 把签名（31 条）时必须拒绝，且原根状态保持不变
        let partial_env = seal_trust_rotation(&payload, &all_signers[..31]).unwrap();
        assert!(st.apply_rotation(&partial_env, "agent-1", now).is_err());
        assert_eq!(st.root_version(), 1);

        // 完整 16-of-16 旧根 + 16-of-16 不相交新根（共 32 条签名）须无损通过 DSSE JSON 往返与校验
        let full_env = seal_trust_rotation(&payload, &all_signers).unwrap();
        assert_eq!(full_env.signatures.len(), 32);
        let round_tripped = dsse::DsseDoc::from_pb(&full_env)
            .to_json_string()
            .and_then(|s| dsse::DsseDoc::from_json_str(&s))
            .and_then(|doc| doc.to_pb())
            .expect("32 条签名的双门限 root_recover 必须通过 DsseDoc JSON 往返");

        let summary = st
            .apply_rotation(&round_tripped, "agent-1", now)
            .expect("完全不相交 16-of-16 -> 16-of-16 双门限 root_recover 必须成功");
        assert_eq!(summary.mode, TrustRotationMode::RootRecover);
        assert_eq!(summary.root_version, 2);
        assert_eq!(st.root.as_ref().unwrap().version, 2);
        assert_eq!(st.root.as_ref().unwrap().threshold, 16);
        assert_eq!(st.root.as_ref().unwrap().root_pubkeys, new_pks);
    }

    #[test]
    fn parses_policy_scope_valid_and_adversarial_inputs_fail_closed() {
        // 1. Fleet
        for kind in [
            None,
            Some(POLICY_KIND_LSM),
            Some(POLICY_KIND_AGENT_CONFIG),
            Some(POLICY_KIND_APP),
            Some(POLICY_KIND_NETWORK),
        ] {
            let s = parse_policy_scope("fleet", kind).unwrap();
            assert_eq!(s, PolicyScope::Fleet);
            assert_eq!(s.canonical_string(), "fleet");
            assert_eq!(s.to_string(), "fleet");
            assert_eq!(s.agent_id(), None);
            assert_eq!(s.service_name(), None);
            assert_eq!(s.group_name(), None);
        }

        // 2. service:<name> allows '/' and ONLY app_policy (or None)
        for kind in [None, Some(POLICY_KIND_APP)] {
            let s = parse_policy_scope("service:crm/espocrm", kind).unwrap();
            assert_eq!(s, PolicyScope::Service("crm/espocrm".into()));
            assert_eq!(s.canonical_string(), "service:crm/espocrm");
            assert_eq!(s.to_string(), "service:crm/espocrm");
            assert_eq!(s.service_name(), Some("crm/espocrm"));
            assert_eq!(s.agent_id(), None);
            assert_eq!(s.group_name(), None);
        }
        for forbidden_kind in [
            Some(POLICY_KIND_LSM),
            Some(POLICY_KIND_NETWORK),
            Some(POLICY_KIND_AGENT_CONFIG),
        ] {
            assert!(
                parse_policy_scope("service:crm/espocrm", forbidden_kind).is_err(),
                "service:* must be rejected for {forbidden_kind:?}"
            );
        }

        // 3. group:<name> allowed across all policy kinds
        for kind in [
            None,
            Some(POLICY_KIND_LSM),
            Some(POLICY_KIND_AGENT_CONFIG),
            Some(POLICY_KIND_APP),
            Some(POLICY_KIND_NETWORK),
        ] {
            let s = parse_policy_scope("group:dmz-web", kind).unwrap();
            assert_eq!(s, PolicyScope::Group("dmz-web".into()));
            assert_eq!(s.canonical_string(), "group:dmz-web");
            assert_eq!(s.group_name(), Some("dmz-web"));
            assert_eq!(s.agent_id(), None);
            assert_eq!(s.service_name(), None);
        }

        // 4. agent:<id> and bare <id> normalize to PolicyScope::Agent(<id>)
        for raw in ["agent:agent-42", "agent-42"] {
            let s = parse_policy_scope(raw, Some(POLICY_KIND_LSM)).unwrap();
            assert_eq!(s, PolicyScope::Agent("agent-42".into()));
            assert_eq!(s.canonical_string(), "agent:agent-42");
            assert_eq!(s.agent_id(), Some("agent-42"));
            assert_eq!(s.service_name(), None);
            assert_eq!(s.group_name(), None);
        }

        // 5. Exact 128-byte boundary accepted; 129-byte rejected for bare & prefixed scopes
        let max_128 = "x".repeat(crate::topology::MAX_SCOPE_TARGET_BYTES);
        let over_129 = "x".repeat(crate::topology::MAX_SCOPE_TARGET_BYTES + 1);
        assert_eq!(
            parse_policy_scope(&max_128, Some(POLICY_KIND_APP)).unwrap(),
            PolicyScope::Agent(max_128.clone())
        );
        assert_eq!(
            parse_policy_scope(&format!("agent:{max_128}"), Some(POLICY_KIND_APP)).unwrap(),
            PolicyScope::Agent(max_128.clone())
        );
        assert_eq!(
            parse_policy_scope(&format!("service:{max_128}"), Some(POLICY_KIND_APP)).unwrap(),
            PolicyScope::Service(max_128.clone())
        );
        assert_eq!(
            parse_policy_scope(&format!("group:{max_128}"), Some(POLICY_KIND_APP)).unwrap(),
            PolicyScope::Group(max_128)
        );
        for over in [
            over_129.clone(),
            format!("agent:{over_129}"),
            format!("service:{over_129}"),
            format!("group:{over_129}"),
        ] {
            assert!(
                parse_policy_scope(&over, Some(POLICY_KIND_APP)).is_err(),
                "expected >128B rejection for {over:?}"
            );
        }

        // 6. Adversarial / malformed scopes MUST fail closed (never fall back to bare agent_id)
        for bad in [
            "",
            " ",
            " fleet",
            "fleet ",
            "fleet\n",
            "agent:fleet",
            "service:fleet",
            "group:fleet",
            "agent:",
            "service:",
            "group:",
            ":",
            ":agent-1",
            "agent: agent-1",
            "service: crm/espocrm",
            "group: dmz-web",
            "servce:crm/espocrm",
            "SERVICE:crm/espocrm",
            "Group:dmz-web",
            "Agent:agent-1",
            "fleet:all",
            "tenant:acme",
            "*",
            "agent:*",
            "service:*",
            "group:*",
            "group:prod*",
            "agent:a:b",
            "service:a:b",
            "group:a:b",
            "agent:a\nb",
            "service:crm\x00evil",
            "group:dmz\u{00A0}web",
            "service:crm\u{200B}ok",
            "service:crm\u{202E}ok",
            "group:dmz\u{2066}web",
            "agent:id\u{FEFF}1",
            "bare\u{202E}id",
            "bare\u{0085}id",
        ] {
            assert!(
                parse_policy_scope(bad, Some(POLICY_KIND_APP)).is_err(),
                "expected parse_policy_scope to reject {bad:?}"
            );
            assert!(
                parse_policy_scope(bad, None).is_err(),
                "expected parse_policy_scope(_, None) to reject {bad:?}"
            );
        }
    }

    #[test]
    fn verify_policy_bundle_with_context_enforces_scope_isolation_and_unregistered_cold_start() {
        let pol_k = sk(91);
        let st = TrustState {
            policy_signer: Some(RoleKey {
                pubkey: pk(&pol_k),
                key_epoch: 2,
                min_valid_key_epoch: 1,
            }),
            ..Default::default()
        };

        let sign_bundle = |scope: &str, kind: &str| {
            let bundle = PolicyBundlePayload {
                scope: scope.into(),
                policy_kind: kind.into(),
                policy_version: 7,
                key_epoch: 2,
                raw_policy: r#"{"version":7}"#.into(),
            };
            seal_policy_bundle(&bundle, &pol_k).unwrap()
        };

        // 1. service:crm/espocrm (app_policy) survives Pod rebuild (new agent_id) and isolates other services
        let svc_env = sign_bundle("service:crm/espocrm", POLICY_KIND_APP);
        let crm_ctx = PolicyScopeContext {
            agent_id: "pod-rebuilt-99",
            service_name: Some("crm/espocrm"),
            group: Some("default"),
        };
        assert_eq!(
            st.verify_policy_bundle_with_context(&svc_env, crm_ctx, POLICY_KIND_APP)
                .unwrap()
                .policy_version,
            7
        );
        // Unregistered cold start (agent_id = "") with matching service_name passes
        assert!(
            st.verify_policy_bundle_with_context(
                &svc_env,
                PolicyScopeContext {
                    agent_id: "",
                    service_name: Some("crm/espocrm"),
                    group: Some("default"),
                },
                POLICY_KIND_APP
            )
            .is_ok()
        );
        // Different service or missing/empty service_name MUST reject
        for wrong_svc in [Some("payments-api"), Some(""), None] {
            assert!(
                st.verify_policy_bundle_with_context(
                    &svc_env,
                    PolicyScopeContext {
                        agent_id: "pod-rebuilt-99",
                        service_name: wrong_svc,
                        group: Some("default"),
                    },
                    POLICY_KIND_APP
                )
                .is_err()
            );
        }
        // Legacy verify_policy_bundle (service_name = None) MUST fail-closed on service:*
        assert!(
            st.verify_policy_bundle(&svc_env, "pod-rebuilt-99", POLICY_KIND_APP)
                .is_err()
        );

        // 2. service:* signed for lsm_policy / network_policy / agent_config MUST be rejected
        for non_app_kind in [
            POLICY_KIND_LSM,
            POLICY_KIND_NETWORK,
            POLICY_KIND_AGENT_CONFIG,
        ] {
            let illegal_svc_env = sign_bundle("service:crm/espocrm", non_app_kind);
            assert!(
                st.verify_policy_bundle_with_context(
                    &illegal_svc_env,
                    PolicyScopeContext {
                        agent_id: "host-1",
                        service_name: Some("crm/espocrm"),
                        group: Some("dmz-web"),
                    },
                    non_app_kind,
                )
                .is_err(),
                "service:* must be rejected for {non_app_kind}"
            );
        }

        // 3. group:dmz-web matches exact group across lsm_policy / network_policy / app_policy
        for kind in [POLICY_KIND_LSM, POLICY_KIND_NETWORK, POLICY_KIND_APP] {
            let grp_env = sign_bundle("group:dmz-web", kind);
            assert!(
                st.verify_policy_bundle_with_context(
                    &grp_env,
                    PolicyScopeContext {
                        agent_id: "host-1",
                        service_name: None,
                        group: Some("dmz-web"),
                    },
                    kind
                )
                .is_ok()
            );
            // Unregistered cold start (agent_id = "") accepts matching group:*
            assert!(
                st.verify_policy_bundle_with_context(
                    &grp_env,
                    PolicyScopeContext {
                        agent_id: "",
                        service_name: None,
                        group: Some("dmz-web"),
                    },
                    kind
                )
                .is_ok()
            );
            // Different / missing / empty group MUST reject
            for wrong_grp in [Some("default"), Some(""), None] {
                assert!(
                    st.verify_policy_bundle_with_context(
                        &grp_env,
                        PolicyScopeContext {
                            agent_id: "host-1",
                            service_name: None,
                            group: wrong_grp,
                        },
                        kind
                    )
                    .is_err()
                );
            }
            // Legacy verify_policy_bundle (group = None) MUST fail-closed on group:*
            assert!(st.verify_policy_bundle(&grp_env, "host-1", kind).is_err());
        }

        // 4. agent:<id> and bare <id> match exact non-empty agent_id and reject unregistered ""
        for raw_agent_scope in ["agent:host-42", "host-42"] {
            let agent_env = sign_bundle(raw_agent_scope, POLICY_KIND_LSM);
            assert!(
                st.verify_policy_bundle_with_context(
                    &agent_env,
                    PolicyScopeContext {
                        agent_id: "host-42",
                        service_name: None,
                        group: Some("default"),
                    },
                    POLICY_KIND_LSM
                )
                .is_ok()
            );
            assert!(
                st.verify_policy_bundle(&agent_env, "host-42", POLICY_KIND_LSM)
                    .is_ok()
            );
            // Unregistered cold start (agent_id = "") MUST reject agent:*
            assert!(
                st.verify_policy_bundle_with_context(
                    &agent_env,
                    PolicyScopeContext {
                        agent_id: "",
                        service_name: None,
                        group: Some("default"),
                    },
                    POLICY_KIND_LSM
                )
                .is_err()
            );
            assert!(
                st.verify_policy_bundle(&agent_env, "host-other", POLICY_KIND_LSM)
                    .is_err()
            );
        }

        // 5. fleet matches both registered and unregistered cold start (agent_id = "")
        let fleet_env = sign_bundle("fleet", POLICY_KIND_LSM);
        assert!(
            st.verify_policy_bundle_with_context(
                &fleet_env,
                PolicyScopeContext {
                    agent_id: "",
                    service_name: None,
                    group: None,
                },
                POLICY_KIND_LSM
            )
            .is_ok()
        );

        // 6. Malformed signed scopes (agent:fleet, unknown prefix, wildcard, BiDi) MUST fail closed
        for bad_scope in [
            "agent:fleet",
            "servce:crm/espocrm",
            "group:*",
            "service:crm\u{202E}espocrm",
        ] {
            let bad_env = sign_bundle(bad_scope, POLICY_KIND_APP);
            assert!(
                st.verify_policy_bundle_with_context(
                    &bad_env,
                    PolicyScopeContext {
                        agent_id: "fleet",
                        service_name: Some("crm/espocrm"),
                        group: Some("*"),
                    },
                    POLICY_KIND_APP
                )
                .is_err(),
                "signed malformed scope {bad_scope:?} must be rejected"
            );
        }
    }

    #[test]
    fn trust_rotation_strictly_rejects_service_group_and_agent_prefixed_scopes() {
        let old_k = sk(141);
        let new_k = sk(142);
        let r1 = sk(143);
        let now = 1_700_000_000i64;

        let base_state = || TrustState {
            root: Some(RootTrust {
                version: 1,
                threshold: 1,
                root_pubkeys: vec![pk(&r1)],
            }),
            command_signer: Some(RoleKey {
                pubkey: pk(&old_k),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            policy_signer: None,
            release_signer: None,
        };

        for forbidden_scope in [
            "service:crm/espocrm",
            "group:dmz-web",
            "agent:agent-1",
            "unknown:agent-1",
        ] {
            // OnlineRotate with service:/group:/agent: MUST be rejected
            let online_rot = TrustRotationPayload {
                mode: TrustRotationMode::OnlineRotate,
                scope: forbidden_scope.into(),
                issued_unix: now - 5,
                expires_unix: now + 3600,
                role: Some(TrustRole::Command),
                prev_pubkey: Some(pk(&old_k)),
                next_pubkey: Some(pk(&new_k)),
                next_key_epoch: Some(2),
                next_min_valid_key_epoch: Some(2),
                next_root_version: None,
                next_root: None,
                command_signer: None,
                policy_signer: None,
                release_signer: None,
                clear_policy_signer: false,
                clear_release_signer: false,
            };
            let online_env = seal_trust_rotation(&online_rot, &[&old_k, &new_k]).unwrap();
            let mut st = base_state();
            assert!(
                st.apply_rotation(&online_env, "agent-1", now).is_err(),
                "OnlineRotate must reject scope {forbidden_scope:?}"
            );
            // Even if agent_id literally matched the colon-bearing string, colon scopes are still rejected
            assert!(
                st.apply_rotation(&online_env, forbidden_scope, now)
                    .is_err(),
                "OnlineRotate must never match colon-bearing scope {forbidden_scope:?}"
            );

            // RootRecover with service:/group:/agent: MUST be rejected
            let root_rec = TrustRotationPayload {
                mode: TrustRotationMode::RootRecover,
                scope: forbidden_scope.into(),
                issued_unix: now - 5,
                expires_unix: now + 3600,
                role: None,
                prev_pubkey: None,
                next_pubkey: None,
                next_key_epoch: None,
                next_min_valid_key_epoch: None,
                next_root_version: Some(2),
                next_root: None,
                command_signer: Some(RoleKeyUpdate {
                    pubkey: pk(&new_k),
                    key_epoch: 1,
                    min_valid_key_epoch: 1,
                }),
                policy_signer: None,
                release_signer: None,
                clear_policy_signer: false,
                clear_release_signer: false,
            };
            let root_env = seal_trust_rotation(&root_rec, &[&r1]).unwrap();
            let mut st2 = base_state();
            assert!(
                st2.apply_rotation(&root_env, "agent-1", now).is_err(),
                "RootRecover must reject scope {forbidden_scope:?}"
            );
            assert!(
                st2.apply_rotation(&root_env, forbidden_scope, now).is_err(),
                "RootRecover must never match colon-bearing scope {forbidden_scope:?}"
            );
        }

        // Sanity: exact bare agent_id still works for TrustRotationPayload
        let exact_rot = TrustRotationPayload {
            mode: TrustRotationMode::OnlineRotate,
            scope: "agent-1".into(),
            issued_unix: now - 5,
            expires_unix: now + 3600,
            role: Some(TrustRole::Command),
            prev_pubkey: Some(pk(&old_k)),
            next_pubkey: Some(pk(&new_k)),
            next_key_epoch: Some(2),
            next_min_valid_key_epoch: Some(2),
            next_root_version: None,
            next_root: None,
            command_signer: None,
            policy_signer: None,
            release_signer: None,
            clear_policy_signer: false,
            clear_release_signer: false,
        };
        let exact_env = seal_trust_rotation(&exact_rot, &[&old_k, &new_k]).unwrap();
        let mut st_ok = base_state();
        assert!(st_ok.apply_rotation(&exact_env, "agent-1", now).is_ok());
    }
}
