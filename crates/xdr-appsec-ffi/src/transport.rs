//! Optional lightweight background transport worker for embedded RASP runtimes.
//!
//! Spawned ONLY when at least one active transport sink or control mode is configured
//! (`data_sink != "none"`, `control_mode != "static"`, or `static_policy_dsse_path` is non-empty).
//! Pure in-process deployments with default `RaspConfig` spawn zero background threads or sockets.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Weak;
use std::task::{Context, Poll};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

use prost::Message;
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch};
use tonic::transport::{Channel, Endpoint};
use xdr_proto::http_client::HttpClient;
use xdr_proto::pb::agent_service_client::AgentServiceClient;
use xdr_proto::pb::otel::collector::logs::v1::ExportLogsServiceResponse;
use xdr_proto::pb::otel::collector::logs::v1::logs_service_client::LogsServiceClient;
use xdr_proto::{
    ControlMode, HttpEnrollRequest, HttpEnrollResponse, HttpPollRequest, HttpPollResponse,
    HttpReceiptsRequest, HttpReceiptsResponse, OpenC2Receipt, OpenC2ReceiptStatus,
    OpenCommandError, PAYLOAD_TYPE_OPENC2_COMMAND, PAYLOAD_TYPE_POLICY_BUNDLE,
    PAYLOAD_TYPE_TRUST_ROTATION, event_to_ocsf_jsonl, events_to_otlp_request,
    keepalive_interval_secs_from_env, parse_keepalive_interval_secs, pb,
};

use crate::runtime::{RaspConfig, RaspDataSink, RaspRuntime, now_unix_ms, now_unix_secs};

const MAX_EXECUTED_RECEIPT_CACHE: usize = 2048;
const MAX_PENDING_RECEIPTS: usize = 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_GRPC_HEALTH_INTERVAL_SECS: u64 = 30;

/// Handle to the background transport thread; stops and joins cleanly on [`shutdown`].
pub(crate) struct TransportHandle {
    shutdown_tx: watch::Sender<bool>,
    join: Option<JoinHandle<()>>,
}

impl TransportHandle {
    pub(crate) fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Returns `true` when `cfg` requires a background worker thread (and validates endpoints/TLS
/// fail-closed before spawning).
pub(crate) fn should_spawn(cfg: &RaspConfig) -> Result<bool, String> {
    let sink = cfg.resolved_data_sink()?;
    let ctrl = cfg.resolved_control_mode()?;
    let has_static_watch = !cfg.static_policy_dsse_path.trim().is_empty();

    if sink == RaspDataSink::None && ctrl == ControlMode::Static && !has_static_watch {
        return Ok(false);
    }

    // Fail-closed validation of XDR_KEEPALIVE_INTERVAL_SECS (default 1800s; rejects 0/invalid).
    let _ = resolve_keepalive_interval_secs(cfg)?;

    if matches!(sink, RaspDataSink::OtlpHttp | RaspDataSink::OtlpGrpc)
        && cfg.otlp_endpoint.trim().is_empty()
    {
        return Err(format!("{} 数据出口必须配置 otlp_endpoint", sink.as_str()));
    }
    if sink == RaspDataSink::OtlpHttp {
        let normalized = xdr_proto::topology::normalize_otlp_http_url(&cfg.otlp_endpoint);
        let uri: http::Uri = normalized
            .parse()
            .map_err(|e| format!("无效的 OTLP/HTTP 地址 {:?}：{e}", cfg.otlp_endpoint))?;
        match uri.scheme_str() {
            Some("http" | "https") if uri.authority().is_some() => {}
            other => {
                return Err(format!(
                    "OTLP/HTTP 地址仅支持合法的 http 或 https URL（收到 {other:?}）"
                ));
            }
        }
    }
    if matches!(ctrl, ControlMode::HttpsJson | ControlMode::Grpc)
        && cfg.control_endpoint.trim().is_empty()
    {
        return Err(format!(
            "{} 控制面模式必须配置 control_endpoint",
            ctrl.as_str()
        ));
    }

    // Validate mTLS credentials fail-closed before spawning background thread.
    if sink == RaspDataSink::OtlpHttp || ctrl == ControlMode::HttpsJson {
        let _ = build_http_client(cfg)?;
    }
    if sink == RaspDataSink::OtlpGrpc {
        let _ = build_grpc_endpoint(cfg, cfg.otlp_endpoint.trim())?;
    }
    if ctrl == ControlMode::Grpc {
        let _ = build_grpc_endpoint(cfg, cfg.control_endpoint.trim())?;
    }

    Ok(true)
}

/// Spawns the single-threaded Tokio background worker driving data export and control loops.
pub(crate) fn spawn(
    rt_weak: Weak<RaspRuntime>,
    cfg: RaspConfig,
    initial_static_fp: Option<([u8; 32], u64)>,
) -> Result<TransportHandle, String> {
    let sink = cfg.resolved_data_sink()?;
    let ctrl = cfg.resolved_control_mode()?;
    let keepalive_interval_secs = resolve_keepalive_interval_secs(&cfg)?;
    let http_client = if sink == RaspDataSink::OtlpHttp || ctrl == ControlMode::HttpsJson {
        Some(build_http_client(&cfg)?)
    } else {
        None
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let join = thread::Builder::new()
        .name("xdr-rasp-transport".to_string())
        .spawn(move || {
            let Ok(tokio_rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            tokio_rt.block_on(run_worker(
                rt_weak,
                cfg,
                sink,
                ctrl,
                keepalive_interval_secs,
                http_client,
                initial_static_fp,
                shutdown_rx,
            ));
        })
        .map_err(|e| format!("启动 RASP 后台传输线程失败：{e}"))?;

    Ok(TransportHandle {
        shutdown_tx,
        join: Some(join),
    })
}

/// Resolves the idle keepalive interval in seconds (`cfg.keepalive_interval_secs` when > 0, else
/// `XDR_KEEPALIVE_INTERVAL_SECS` defaulting to `1800`s and failing closed on invalid/`0`).
pub(crate) fn resolve_keepalive_interval_secs(cfg: &RaspConfig) -> Result<u64, String> {
    if cfg.keepalive_interval_secs > 0 {
        parse_keepalive_interval_secs(&cfg.keepalive_interval_secs.to_string())
    } else {
        keepalive_interval_secs_from_env()
    }
}

/// Computes a jittered keepalive duration in `[0.9 * base_secs, 1.1 * base_secs]`
/// (`±10%` jitter to prevent fleet thundering herds).
pub(crate) fn jittered_keepalive_duration(base_secs: u64) -> Duration {
    let base_ms = base_secs.saturating_mul(1_000).max(1_000);
    let max_delta = base_ms / 10;
    let entropy = RandomState::new().build_hasher().finish();
    let span = max_delta.saturating_mul(2).saturating_add(1);
    let offset = entropy % span;
    let jittered_ms = base_ms.saturating_sub(max_delta).saturating_add(offset);
    Duration::from_millis(jittered_ms)
}

/// Emits an OCSF `5001` idle keepalive event (`xdr.keepalive = "true"`,
/// `xdr.event_kind = "keepalive"`) if the runtime has been idle for at least `threshold_ms`.
pub(crate) fn maybe_emit_keepalive(
    rt: &RaspRuntime,
    keepalive_interval_secs: u64,
    threshold_ms: u64,
    now_ms: u64,
) -> bool {
    let last = rt.last_data_event_ms();
    if now_ms.saturating_sub(last) < threshold_ms {
        return false;
    }
    rt.emit_keepalive_event(keepalive_interval_secs);
    true
}

#[allow(clippy::too_many_arguments)]
async fn run_worker(
    rt_weak: Weak<RaspRuntime>,
    cfg: RaspConfig,
    sink: RaspDataSink,
    ctrl: ControlMode,
    keepalive_interval_secs: u64,
    http_client: Option<HttpClient>,
    initial_static_fp: Option<([u8; 32], u64)>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let flush_ms = if cfg.flush_interval_ms == 0 {
        250
    } else {
        cfg.flush_interval_ms.clamp(20, 60_000)
    };
    let poll_ms = if cfg.poll_interval_ms == 0 {
        500
    } else {
        cfg.poll_interval_ms.clamp(25, 300_000)
    };

    let mut exporter = match sink {
        RaspDataSink::None => None,
        RaspDataSink::Jsonl => Some(DataSinkState::Jsonl {
            target: resolve_jsonl_target(&cfg),
        }),
        RaspDataSink::OtlpHttp => {
            let url = xdr_proto::topology::normalize_otlp_http_url(&cfg.otlp_endpoint);
            let Some(client) = http_client.clone() else {
                return;
            };
            Some(DataSinkState::OtlpHttp { url, client })
        }
        RaspDataSink::OtlpGrpc => Some(DataSinkState::OtlpGrpc {
            endpoint: cfg.otlp_endpoint.trim().to_string(),
            client: None,
        }),
    };

    let mut static_watcher = if !cfg.static_policy_dsse_path.trim().is_empty() {
        Some(StaticPolicyWatcher::with_initial(
            PathBuf::from(cfg.static_policy_dsse_path.trim()),
            initial_static_fp,
        ))
    } else {
        None
    };

    let mut https_ctrl = if ctrl == ControlMode::HttpsJson {
        http_client.map(|client| {
            HttpsJsonControlState::new(cfg.control_endpoint.trim().to_string(), client)
        })
    } else {
        None
    };

    let mut grpc_ctrl = if ctrl == ControlMode::Grpc {
        Some(GrpcControlState::new(
            cfg.control_endpoint.trim().to_string(),
            keepalive_interval_secs,
        ))
    } else {
        None
    };

    let mut flush_tick = tokio::time::interval(Duration::from_millis(flush_ms));
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut poll_tick = tokio::time::interval(Duration::from_millis(poll_ms));
    poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut next_keepalive_ms =
        jittered_keepalive_duration(keepalive_interval_secs).as_millis() as u64;

    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    if let (Some(rt), Some(exp)) = (rt_weak.upgrade(), exporter.as_mut()) {
                        flush_all_remaining(&rt, exp, &cfg).await;
                    }
                    break;
                }
            }
            _ = flush_tick.tick() => {
                let Some(rt) = rt_weak.upgrade() else {
                    break;
                };
                if let Some(exp) = exporter.as_mut() {
                    if maybe_emit_keepalive(&rt, keepalive_interval_secs, next_keepalive_ms, now_unix_ms()) {
                        next_keepalive_ms =
                            jittered_keepalive_duration(keepalive_interval_secs).as_millis() as u64;
                    }
                    flush_once(&rt, exp, &cfg).await;
                }
            }
            _ = poll_tick.tick() => {
                let Some(rt) = rt_weak.upgrade() else {
                    break;
                };
                if let Some(watcher) = static_watcher.as_mut() {
                    watcher.poll(&rt);
                }
                if let Some(state) = https_ctrl.as_mut() {
                    state.step(&rt).await;
                }
                if let Some(state) = grpc_ctrl.as_mut() {
                    state.step(&rt, &cfg).await;
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
enum JsonlTarget {
    Stdout,
    File(PathBuf),
}

enum DataSinkState {
    Jsonl {
        target: JsonlTarget,
    },
    OtlpHttp {
        url: String,
        client: HttpClient,
    },
    OtlpGrpc {
        endpoint: String,
        client: Option<LogsServiceClient<Channel>>,
    },
}

fn resolve_jsonl_target(cfg: &RaspConfig) -> JsonlTarget {
    match cfg.jsonl_path.trim() {
        "-" | "stdout" => JsonlTarget::Stdout,
        "" => {
            if !cfg.state_dir.trim().is_empty() {
                JsonlTarget::File(PathBuf::from(cfg.state_dir.trim()).join("events.ocsf.jsonl"))
            } else {
                JsonlTarget::Stdout
            }
        }
        other => JsonlTarget::File(PathBuf::from(other)),
    }
}

async fn flush_all_remaining(rt: &RaspRuntime, sink: &mut DataSinkState, cfg: &RaspConfig) {
    for _ in 0..16 {
        let batch = rt.drain_events(256);
        if batch.is_empty() {
            break;
        }
        if export_batch(rt, sink, cfg, &batch).await.is_err() {
            rt.requeue_events_front(batch);
            break;
        }
    }
}

async fn flush_once(rt: &RaspRuntime, sink: &mut DataSinkState, cfg: &RaspConfig) {
    let batch = rt.drain_events(256);
    if batch.is_empty() {
        return;
    }
    if export_batch(rt, sink, cfg, &batch).await.is_err() {
        rt.requeue_events_front(batch);
    }
}

async fn export_batch(
    rt: &RaspRuntime,
    sink: &mut DataSinkState,
    cfg: &RaspConfig,
    batch: &[pb::AgentEvent],
) -> Result<(), String> {
    let meta = rt.resource_meta();
    match sink {
        DataSinkState::Jsonl { target } => {
            let mut payload = String::new();
            for ev in batch {
                payload.push_str(&event_to_ocsf_jsonl(&meta, ev));
                payload.push('\n');
            }
            write_jsonl_lines(target, payload.as_bytes())
        }
        DataSinkState::OtlpHttp { url, client } => {
            for chunk in batch.chunks(64) {
                let body = events_to_otlp_request(&meta, chunk).encode_to_vec();
                let resp = client
                    .post_bytes(url, "application/x-protobuf", body, HTTP_TIMEOUT)
                    .await?;
                if !(200..300).contains(&resp.status) {
                    return Err(format!("OTLP/HTTP 返回状态码 {}", resp.status));
                }
                xdr_proto::otlp::verify_otlp_http_export_response(&resp.body)?;
            }
            Ok(())
        }
        DataSinkState::OtlpGrpc { endpoint, client } => {
            if client.is_none() {
                let ep = build_grpc_endpoint(cfg, endpoint)?;
                let ch = tokio::time::timeout(Duration::from_secs(10), ep.connect())
                    .await
                    .map_err(|_| "OTLP/gRPC 连接超时".to_string())?
                    .map_err(|e| format!("OTLP/gRPC 连接失败：{e}"))?;
                *client = Some(LogsServiceClient::new(ch));
            }
            for chunk in batch.chunks(64) {
                let req = tonic::Request::new(events_to_otlp_request(&meta, chunk));
                let cli = client.as_mut().expect("OTLP/gRPC client initialized");
                let resp = match tokio::time::timeout(HTTP_TIMEOUT, cli.export(req)).await {
                    Ok(Ok(r)) => r.into_inner(),
                    Ok(Err(e)) => {
                        *client = None;
                        return Err(format!("OTLP/gRPC 导出失败：{e}"));
                    }
                    Err(_) => {
                        *client = None;
                        return Err("OTLP/gRPC 导出超时".to_string());
                    }
                };
                check_otlp_partial_success(&resp)?;
            }
            Ok(())
        }
    }
}

fn check_otlp_partial_success(resp: &ExportLogsServiceResponse) -> Result<(), String> {
    let rejected = resp
        .partial_success
        .as_ref()
        .map_or(0, |p| p.rejected_log_records);
    if rejected != 0 {
        return Err(format!("OTLP 接收端部分拒收 {rejected} 条日志"));
    }
    Ok(())
}

fn write_jsonl_lines(target: &JsonlTarget, bytes: &[u8]) -> Result<(), String> {
    match target {
        JsonlTarget::Stdout => {
            let mut out = std::io::stdout().lock();
            out.write_all(bytes)
                .and_then(|_| out.flush())
                .map_err(|e| format!("写入 JSONL 到 stdout 失败：{e}"))
        }
        JsonlTarget::File(path) => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                crate::dump_store::ensure_dir_0700(parent)?;
            }
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            let mut f = opts
                .open(path)
                .map_err(|e| format!("打开 JSONL 文件 {} 失败：{e}", path.display()))?;
            f.write_all(bytes)
                .and_then(|_| f.flush())
                .and_then(|_| f.sync_data())
                .map_err(|e| format!("写入 JSONL 文件 {} 失败：{e}", path.display()))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileFingerprint {
    len: u64,
    sha256: [u8; 32],
}

struct StaticPolicyWatcher {
    path: PathBuf,
    last_mtime: Option<SystemTime>,
    last_fingerprint: Option<FileFingerprint>,
}

impl StaticPolicyWatcher {
    fn with_initial(path: PathBuf, initial: Option<([u8; 32], u64)>) -> Self {
        let last_mtime = fs::metadata(&path).and_then(|m| m.modified()).ok();
        let last_fingerprint = initial.map(|(sha256, len)| FileFingerprint { len, sha256 });
        Self {
            path,
            last_mtime,
            last_fingerprint,
        }
    }

    fn poll(&mut self, rt: &RaspRuntime) {
        let Ok(meta) = fs::metadata(&self.path) else {
            return;
        };
        let mtime = meta.modified().ok();
        let len = meta.len();
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return;
        };
        let sha256: [u8; 32] = Sha256::digest(raw.as_bytes()).into();
        let fp = FileFingerprint { len, sha256 };
        if self.last_fingerprint.as_ref() == Some(&fp) && self.last_mtime == mtime {
            return;
        }
        let content_changed = self.last_fingerprint.as_ref() != Some(&fp);
        self.last_mtime = mtime;
        self.last_fingerprint = Some(fp);
        if !content_changed || raw.trim().is_empty() {
            return;
        }
        if let Err(err) = rt.apply_policy_dsse(&raw, None)
            && !err.contains("回滚或重复版本")
        {
            rt.push_integrity_tamper_event("static_app_policy_reload", &err);
        }
    }
}

struct ExecutedReceiptCache {
    map: HashMap<String, OpenC2Receipt>,
    order: VecDeque<String>,
}

impl ExecutedReceiptCache {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, command_id: &str) -> Option<&OpenC2Receipt> {
        self.map.get(command_id)
    }

    fn insert(&mut self, receipt: OpenC2Receipt) {
        let id = receipt.command_id.clone();
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.map.entry(id.clone()) {
            e.insert(receipt);
            return;
        }
        while self.map.len() >= MAX_EXECUTED_RECEIPT_CACHE {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            } else {
                break;
            }
        }
        self.order.push_back(id.clone());
        self.map.insert(id, receipt);
    }
}

struct HttpsJsonControlState {
    base_url: String,
    client: HttpClient,
    enrolled: bool,
    executed: ExecutedReceiptCache,
    pending_receipts: Vec<OpenC2Receipt>,
}

impl HttpsJsonControlState {
    fn new(base_url: String, client: HttpClient) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client,
            enrolled: false,
            executed: ExecutedReceiptCache::new(),
            pending_receipts: Vec::new(),
        }
    }

    async fn step(&mut self, rt: &RaspRuntime) {
        if !self.enrolled {
            if self.enroll(rt).await.is_ok() {
                self.enrolled = true;
            } else {
                return;
            }
        }
        // Flush any pending persisted/queued receipts carried across restarts before polling.
        let _ = self.flush_receipts(rt).await;
        if !self.enrolled {
            return;
        }
        let _ = self.poll(rt).await;
        if !self.enrolled {
            return;
        }
        let _ = self.flush_receipts(rt).await;
    }

    async fn enroll(&self, rt: &RaspRuntime) -> Result<(), String> {
        let meta = rt.resource_meta();
        let cfg = rt.config();
        let req = HttpEnrollRequest {
            hostname: meta.hostname,
            os: meta.os,
            ip_addrs: Vec::new(),
            agent_version: meta.service_version,
            arch: meta.arch,
            binary_sha256: String::new(),
            probe_layer: "application".to_string(),
            runtime_kind: cfg.runtime_kind.clone(),
            runtime_version: cfg.runtime_version.clone(),
            app_name: meta.service_name,
            labels: cfg.labels.clone(),
        };
        let body = serde_json::to_vec(&req).map_err(|e| format!("enroll 序列化失败：{e}"))?;
        let url = format!("{}/v1/xdr/enroll", self.base_url);
        let resp = self
            .client
            .post_bytes(&url, "application/json", body, HTTP_TIMEOUT)
            .await?;
        if !(200..300).contains(&resp.status) {
            return Err(format!("enroll 返回状态码 {}", resp.status));
        }
        let parsed: HttpEnrollResponse =
            serde_json::from_slice(&resp.body).map_err(|e| format!("enroll 响应解析失败：{e}"))?;
        if rt.has_persistent_receipts() {
            if !xdr_proto::is_canonical_non_nil_uuid(&parsed.agent_id) {
                let msg = format!(
                    "enroll 返回的 agent_id {:?} 非标准小写非零 UUID，拒绝在持久化回执模式下准入",
                    parsed.agent_id
                );
                eprintln!("xdr-appsec-ffi https-json {msg}");
                return Err(msg);
            }
            if let Err(err) = rt.try_set_agent_id(&parsed.agent_id) {
                eprintln!("xdr-appsec-ffi https-json 持久化 agent_id 失败：{err}");
                return Err(err);
            }
        } else {
            let enrolled_id = parsed.agent_id.trim();
            if enrolled_id.is_empty() {
                let msg = "enroll 响应缺少非空 agent_id，拒绝标记为已准入".to_string();
                eprintln!("xdr-appsec-ffi https-json {msg}");
                return Err(msg);
            }
            rt.try_set_agent_id(enrolled_id)?;
        }
        if let Some(hex_key) = parsed.command_signer_hex.as_deref() {
            let _ = rt.pin_tofu_command_signer_hex(hex_key);
        }
        if let Some(rot_doc) = parsed.trust_rotation_dsse
            && let Ok(env) = rot_doc.to_pb()
        {
            let _ = rt.apply_trust_rotation_envelope(&env);
        }
        if let Some(pol_doc) = parsed.app_policy_bundle_dsse
            && let Ok(env) = pol_doc.to_pb()
        {
            let _ = rt.apply_policy_dsse_envelope(&env, true);
        }
        Ok(())
    }

    async fn poll(&mut self, rt: &RaspRuntime) -> Result<(), String> {
        let (signer_key_epoch, root_trust_version) = rt
            .trust_state_snapshot()
            .map(|ts| (ts.command_key_epoch(), ts.root_version()))
            .unwrap_or((0, 0));
        let health = serde_json::from_str(&rt.health_json()).ok();
        let req = HttpPollRequest {
            agent_id: rt.agent_id(),
            config_version: 0,
            policy_version: 0,
            signer_key_epoch,
            root_trust_version,
            health,
            app_policy_version: rt.applied_app_policy_version(),
            network_policy_version: 0,
        };
        let body = serde_json::to_vec(&req).map_err(|e| format!("poll 序列化失败：{e}"))?;
        let url = format!("{}/v1/xdr/poll", self.base_url);
        let resp = self
            .client
            .post_bytes(&url, "application/json", body, HTTP_TIMEOUT)
            .await?;
        if matches!(resp.status, 403 | 404) {
            self.enrolled = false;
            return Err(format!("poll 返回状态码 {}，触发重新注册", resp.status));
        }
        if !(200..300).contains(&resp.status) {
            return Err(format!("poll 返回状态码 {}", resp.status));
        }
        let parsed: HttpPollResponse =
            serde_json::from_slice(&resp.body).map_err(|e| format!("poll 响应解析失败：{e}"))?;

        if let Some(rot_doc) = parsed.trust_rotation_dsse
            && let Ok(env) = rot_doc.to_pb()
        {
            let _ = rt.apply_trust_rotation_envelope(&env);
        }

        if let Some(pol_doc) = parsed.app_policy_bundle_dsse
            && let Ok(env) = pol_doc.to_pb()
        {
            let _ = rt.apply_policy_dsse_envelope(&env, true);
        }

        for cmd_doc in parsed.commands {
            let Ok(env) = cmd_doc.to_pb() else {
                continue;
            };
            if let Some(receipt) = dispatch_dsse_envelope(rt, &env, &mut self.executed).await
                && !rt.has_persistent_receipts()
            {
                enqueue_pending_receipt(&mut self.pending_receipts, receipt);
            }
        }
        Ok(())
    }

    async fn flush_receipts(&mut self, rt: &RaspRuntime) -> Result<(), String> {
        let agent_id = rt.agent_id();
        let receipts_to_send = if rt.has_persistent_receipts() {
            let pending = rt.pending_receipts(&agent_id)?;
            if pending.is_empty() {
                return Ok(());
            }
            pending
                .iter()
                .map(OpenC2Receipt::from_pb_result)
                .collect::<Vec<_>>()
        } else {
            if self.pending_receipts.is_empty() {
                return Ok(());
            }
            self.pending_receipts.clone()
        };

        let req = HttpReceiptsRequest {
            agent_id: agent_id.clone(),
            receipts: receipts_to_send,
        };
        let body = serde_json::to_vec(&req).map_err(|e| format!("receipts 序列化失败：{e}"))?;
        let url = format!("{}/v1/xdr/receipts", self.base_url);
        let resp = self
            .client
            .post_bytes(&url, "application/json", body, HTTP_TIMEOUT)
            .await?;
        if matches!(resp.status, 403 | 404) {
            self.enrolled = false;
            return Err(format!("receipts 返回状态码 {}，触发重新注册", resp.status));
        }
        if !(200..300).contains(&resp.status) {
            return Err(format!("receipts 返回状态码 {}", resp.status));
        }
        let parsed: HttpReceiptsResponse = serde_json::from_slice(&resp.body)
            .map_err(|e| format!("receipts 响应解析失败：{e}"))?;

        if rt.has_persistent_receipts() {
            for cid in &parsed.acked_command_ids {
                if let Err(err) = rt.acknowledge_receipt(&agent_id, cid) {
                    eprintln!(
                        "xdr-appsec-ffi https-json failed acknowledging receipt (command_id={cid}, agent_id={agent_id}): {err}"
                    );
                }
            }
            for cid in &parsed.rejected_command_ids {
                if let Err(err) = rt.reject_receipt(&agent_id, cid) {
                    eprintln!(
                        "xdr-appsec-ffi https-json failed rejecting receipt (command_id={cid}, agent_id={agent_id}): {err}"
                    );
                }
            }
        } else {
            let settled: BTreeSet<&str> = parsed
                .acked_command_ids
                .iter()
                .chain(parsed.rejected_command_ids.iter())
                .map(String::as_str)
                .collect();
            self.pending_receipts
                .retain(|r| !settled.contains(r.command_id.as_str()));
        }
        Ok(())
    }
}

struct MpscStream<T> {
    rx: mpsc::Receiver<T>,
}

impl<T> tonic::codegen::tokio_stream::Stream for MpscStream<T> {
    type Item = T;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

struct GrpcControlState {
    endpoint: String,
    health_interval: Duration,
    last_health_report: Option<tokio::time::Instant>,
    retry_not_before: Option<tokio::time::Instant>,
    client: Option<AgentServiceClient<Channel>>,
    registered: bool,
    executed: ExecutedReceiptCache,
    pending_receipts: Vec<pb::CommandResult>,
    stream_tx: Option<mpsc::Sender<pb::CommandResult>>,
    stream_rx: Option<tonic::Streaming<pb::DsseEnvelope>>,
}

const GRPC_REGISTER_BACKOFF: Duration = Duration::from_secs(5);

#[inline]
fn is_reregister_status(code: tonic::Code) -> bool {
    matches!(
        code,
        tonic::Code::NotFound | tonic::Code::PermissionDenied | tonic::Code::Unauthenticated
    )
}

impl GrpcControlState {
    fn new(endpoint: String, keepalive_interval_secs: u64) -> Self {
        let health_secs = keepalive_interval_secs.clamp(1, MAX_GRPC_HEALTH_INTERVAL_SECS);
        Self {
            endpoint,
            health_interval: Duration::from_secs(health_secs),
            last_health_report: None,
            retry_not_before: None,
            client: None,
            registered: false,
            executed: ExecutedReceiptCache::new(),
            pending_receipts: Vec::new(),
            stream_tx: None,
            stream_rx: None,
        }
    }

    async fn step(&mut self, rt: &RaspRuntime, cfg: &RaspConfig) {
        if let Some(until) = self.retry_not_before {
            if tokio::time::Instant::now() < until {
                return;
            }
            self.retry_not_before = None;
        }
        if self.client.is_none() {
            let Ok(ep) = build_grpc_endpoint(cfg, &self.endpoint) else {
                return;
            };
            let Ok(Ok(ch)) = tokio::time::timeout(Duration::from_secs(10), ep.connect()).await
            else {
                return;
            };
            self.client = Some(AgentServiceClient::new(ch));
            self.registered = false;
            self.last_health_report = None;
            self.stream_tx = None;
            self.stream_rx = None;
        }

        if !self.registered {
            let Some(cli) = self.client.as_mut() else {
                return;
            };
            let meta = rt.resource_meta();
            let req = pb::RegisterRequest {
                hostname: meta.hostname,
                os: meta.os,
                ip_addrs: Vec::new(),
                agent_version: meta.service_version,
                arch: meta.arch,
                binary_sha256: String::new(),
                probe_layer: pb::ProbeLayer::Application as i32,
                runtime_kind: cfg.runtime_kind.clone(),
                runtime_version: cfg.runtime_version.clone(),
                app_name: meta.service_name,
                labels: cfg
                    .labels
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            };
            match tokio::time::timeout(HTTP_TIMEOUT, cli.register(req)).await {
                Ok(Ok(resp)) => {
                    let inner = resp.into_inner();
                    if rt.has_persistent_receipts() {
                        if !xdr_proto::is_canonical_non_nil_uuid(&inner.agent_id) {
                            eprintln!(
                                "xdr-appsec-ffi gRPC Register returned non-canonical agent_id {:?} while persistent receipts are enabled; refusing registration and retrying after 5s",
                                inner.agent_id
                            );
                            self.client = None;
                            self.retry_not_before =
                                Some(tokio::time::Instant::now() + GRPC_REGISTER_BACKOFF);
                            return;
                        }
                        if let Err(err) = rt.try_set_agent_id(&inner.agent_id) {
                            eprintln!(
                                "xdr-appsec-ffi gRPC Register failed persisting agent_id {:?}: {err}; retrying after 5s",
                                inner.agent_id
                            );
                            self.client = None;
                            self.retry_not_before =
                                Some(tokio::time::Instant::now() + GRPC_REGISTER_BACKOFF);
                            return;
                        }
                    } else {
                        let registered_id = inner.agent_id.trim();
                        if registered_id.is_empty() {
                            eprintln!(
                                "xdr-appsec-ffi gRPC Register returned empty agent_id; refusing registration and retrying after 5s"
                            );
                            self.client = None;
                            self.retry_not_before =
                                Some(tokio::time::Instant::now() + GRPC_REGISTER_BACKOFF);
                            return;
                        }
                        if let Err(err) = rt.try_set_agent_id(registered_id) {
                            eprintln!(
                                "xdr-appsec-ffi gRPC Register failed setting agent_id: {err}; retrying after 5s"
                            );
                            self.client = None;
                            self.retry_not_before =
                                Some(tokio::time::Instant::now() + GRPC_REGISTER_BACKOFF);
                            return;
                        }
                    }
                    if !inner.command_signer.is_empty() {
                        let _ = rt.pin_tofu_command_signer_bytes(&inner.command_signer);
                    }
                    if let Some(rot) = inner.trust_rotation_dsse.as_ref() {
                        let _ = rt.apply_trust_rotation_envelope(rot);
                    }
                    if let Some(pol) = inner.app_policy_bundle_dsse.as_ref() {
                        let _ = rt.apply_policy_dsse_envelope(pol, true);
                    }
                    self.registered = true;
                    self.retry_not_before = None;
                    self.last_health_report = None;
                }
                _ => {
                    self.client = None;
                    return;
                }
            }
        }

        // Open bidirectional command stream if not open.
        if self.stream_rx.is_none()
            && let Some(cli) = self.client.as_mut()
        {
            let (tx, rx) = mpsc::channel::<pb::CommandResult>(64);
            let _ = tx.try_send(pb::CommandResult {
                agent_id: rt.agent_id(),
                ..Default::default()
            });
            match tokio::time::timeout(HTTP_TIMEOUT, cli.commands(MpscStream { rx })).await {
                Ok(Ok(resp)) => {
                    self.stream_tx = Some(tx);
                    self.stream_rx = Some(resp.into_inner());
                }
                Ok(Err(status)) if is_reregister_status(status.code()) => {
                    self.registered = false;
                    self.last_health_report = None;
                    self.stream_tx = None;
                    self.stream_rx = None;
                    return;
                }
                _ => {}
            }
        }

        // Re-deliver any pending persisted/queued receipts on connect/reconnect or retry tick.
        self.flush_pending_receipts(rt).await;

        // Drain any immediately ready DSSE envelopes on the bidi stream (OpenC2 commands,
        // fleet-scoped `PAYLOAD_TYPE_POLICY_BUNDLE`, and `PAYLOAD_TYPE_TRUST_ROTATION`).
        let mut received_new_receipt = false;
        if let Some(stream) = self.stream_rx.as_mut() {
            for _ in 0..16 {
                match tokio::time::timeout(Duration::from_millis(10), stream.message()).await {
                    Ok(Ok(Some(env))) => {
                        if let Some(receipt) =
                            dispatch_dsse_envelope(rt, &env, &mut self.executed).await
                        {
                            if !rt.has_persistent_receipts() {
                                enqueue_pending_pb_receipt(
                                    &mut self.pending_receipts,
                                    receipt.to_pb_result(),
                                );
                            }
                            received_new_receipt = true;
                        }
                    }
                    Ok(Err(status)) => {
                        self.stream_rx = None;
                        self.stream_tx = None;
                        if is_reregister_status(status.code()) {
                            self.registered = false;
                            self.last_health_report = None;
                            return;
                        }
                        break;
                    }
                    Ok(Ok(None)) => {
                        self.stream_rx = None;
                        self.stream_tx = None;
                        break;
                    }
                    Err(_) => break,
                }
            }
        }

        if received_new_receipt {
            self.flush_pending_receipts(rt).await;
        }

        // Report health snapshot on a throttled cadence (immediately once after register, then
        // at most once per `health_interval`).
        let should_report_health = self
            .last_health_report
            .is_none_or(|last| last.elapsed() >= self.health_interval);
        if should_report_health && let Some(cli) = self.client.as_mut() {
            let health_req = pb::HealthRequest {
                agent_id: rt.agent_id(),
                health_json: rt.health_json(),
            };
            if matches!(
                tokio::time::timeout(HTTP_TIMEOUT, cli.report_health(health_req)).await,
                Ok(Ok(_))
            ) {
                self.last_health_report = Some(tokio::time::Instant::now());
            } else {
                self.client = None;
                self.registered = false;
                self.last_health_report = None;
                self.stream_rx = None;
                self.stream_tx = None;
            }
        }
    }

    async fn flush_pending_receipts(&mut self, rt: &RaspRuntime) {
        let Some(cli) = self.client.as_mut() else {
            return;
        };
        let agent_id = rt.agent_id();
        let pending = if rt.has_persistent_receipts() {
            match rt.pending_receipts(&agent_id) {
                Ok(list) => list,
                Err(err) => {
                    eprintln!(
                        "xdr-appsec-ffi gRPC failed reading pending receipts (agent_id={agent_id}): {err}"
                    );
                    return;
                }
            }
        } else {
            self.pending_receipts.clone()
        };
        if pending.is_empty() {
            return;
        }

        for pb_res in pending {
            let cid = pb_res.command_id.clone();
            match tokio::time::timeout(HTTP_TIMEOUT, cli.report_command_result(pb_res.clone()))
                .await
            {
                Ok(Ok(ack)) if ack.get_ref().command_id == cid => {
                    if rt.has_persistent_receipts() {
                        if let Err(err) = rt.acknowledge_receipt(&agent_id, &cid) {
                            eprintln!(
                                "xdr-appsec-ffi gRPC failed acknowledging receipt (command_id={cid}, agent_id={agent_id}): {err}"
                            );
                        }
                    } else {
                        self.pending_receipts.retain(|r| r.command_id != cid);
                    }
                }
                Ok(Ok(_)) => {
                    // Ack command_id mismatch: keep pending for safe retry.
                }
                Ok(Err(status)) if status.code() == tonic::Code::Unimplemented => {
                    if let Some(tx) = self.stream_tx.as_ref()
                        && tx.send(pb_res).await.is_ok()
                    {
                        if rt.has_persistent_receipts() {
                            if let Err(err) = rt.acknowledge_receipt(&agent_id, &cid) {
                                eprintln!(
                                    "xdr-appsec-ffi gRPC failed acknowledging streamed receipt (command_id={cid}, agent_id={agent_id}): {err}"
                                );
                            }
                        } else {
                            self.pending_receipts.retain(|r| r.command_id != cid);
                        }
                    }
                }
                Ok(Err(status))
                    if matches!(
                        status.code(),
                        tonic::Code::InvalidArgument
                            | tonic::Code::FailedPrecondition
                            | tonic::Code::NotFound
                            | tonic::Code::PermissionDenied
                    ) =>
                {
                    if rt.has_persistent_receipts() {
                        if let Err(err) = rt.reject_receipt(&agent_id, &cid) {
                            eprintln!(
                                "xdr-appsec-ffi gRPC failed rejecting receipt (command_id={cid}, agent_id={agent_id}): {err}"
                            );
                        }
                    } else {
                        self.pending_receipts.retain(|r| r.command_id != cid);
                    }
                }
                Ok(Err(_)) | Err(_) => {
                    // Transient transport error/timeout: retain receipt for retry on reconnect.
                    break;
                }
            }
        }
    }
}

fn enqueue_pending_pb_receipt(pending: &mut Vec<pb::CommandResult>, receipt: pb::CommandResult) {
    if let Some(existing) = pending
        .iter_mut()
        .find(|r| r.command_id == receipt.command_id)
    {
        *existing = receipt;
        return;
    }
    if pending.len() >= MAX_PENDING_RECEIPTS {
        pending.remove(0);
    }
    pending.push(receipt);
}

fn enqueue_pending_receipt(pending: &mut Vec<OpenC2Receipt>, receipt: OpenC2Receipt) {
    if let Some(existing) = pending
        .iter_mut()
        .find(|r| r.command_id == receipt.command_id)
    {
        *existing = receipt;
        return;
    }
    if pending.len() >= MAX_PENDING_RECEIPTS {
        pending.remove(0);
    }
    pending.push(receipt);
}

/// Dispatches a single incoming DSSE envelope by strict `payloadType` domain isolation:
/// - `PAYLOAD_TYPE_OPENC2_COMMAND`: verifies & executes OpenC2 command (emitting receipt only if authenticated);
/// - `PAYLOAD_TYPE_POLICY_BUNDLE`: verifies via `TrustState::verify_policy_bundle_with_context` (`policy_kind == "app_policy"`) and hot-applies atomically;
/// - `PAYLOAD_TYPE_TRUST_ROTATION`: verifies & applies online dual-sign rotation or offline root recovery.
async fn dispatch_dsse_envelope(
    rt: &RaspRuntime,
    env: &pb::DsseEnvelope,
    executed: &mut ExecutedReceiptCache,
) -> Option<OpenC2Receipt> {
    match env.payload_type.as_str() {
        PAYLOAD_TYPE_OPENC2_COMMAND => execute_dsse_command(rt, env, executed).await,
        PAYLOAD_TYPE_POLICY_BUNDLE => {
            let _ = rt.apply_policy_dsse_envelope(env, true);
            None
        }
        PAYLOAD_TYPE_TRUST_ROTATION => {
            let _ = rt.apply_trust_rotation_envelope(env);
            None
        }
        _ => None,
    }
}

/// Verifies and executes a single DSSE-signed OpenC2 command envelope.
///
/// Zero-trust iron law: `OpenCommandError::AuthenticationFailed` MUST return `None` so no receipt
/// is ever emitted for unauthenticated or expired/revoked envelopes.
async fn execute_dsse_command(
    rt: &RaspRuntime,
    env: &pb::DsseEnvelope,
    executed: &mut ExecutedReceiptCache,
) -> Option<OpenC2Receipt> {
    let trust = rt.trust_state_snapshot()?;
    let agent_id = rt.agent_id();
    let now = now_unix_secs();

    let opened = match trust.open_openc2_command_detailed(env, &agent_id, now) {
        Ok(opened) => opened,
        Err(OpenCommandError::AuthenticationFailed(reason)) => {
            eprintln!(
                "xdr-appsec-ffi rejected unauthenticated command (agent_id={agent_id}, no receipt): {reason}"
            );
            return None;
        }
        Err(OpenCommandError::SafetyRejected {
            command_id,
            expires_unix,
            reason,
        }) => {
            if rt.has_persistent_receipts() {
                let exp = if expires_unix > 0 {
                    expires_unix
                } else {
                    now.saturating_add(60).max(1)
                };
                match rt.reserve_receipt(&agent_id, &command_id, exp) {
                    Ok(true) => {
                        let pb_res = make_pb_result(
                            &agent_id,
                            rt,
                            command_id.clone(),
                            OpenC2ReceiptStatus::Failed,
                            reason,
                            None,
                        );
                        if let Err(err) = rt.finish_receipt(pb_res.clone()) {
                            eprintln!(
                                "xdr-appsec-ffi failed persisting safety-rejection receipt (command_id={command_id}, agent_id={agent_id}): {err}"
                            );
                            return None;
                        }
                        return Some(OpenC2Receipt::from_pb_result(&pb_res));
                    }
                    Ok(false) => return None,
                    Err(err) => {
                        eprintln!(
                            "xdr-appsec-ffi failed reserving safety-rejection receipt (command_id={command_id}, agent_id={agent_id}): {err}"
                        );
                        return None;
                    }
                }
            }
            if let Some(cached) = executed.get(&command_id) {
                return Some(cached.clone());
            }
            let pb_res = make_pb_result(
                &agent_id,
                rt,
                command_id,
                OpenC2ReceiptStatus::Failed,
                reason,
                None,
            );
            let receipt = OpenC2Receipt::from_pb_result(&pb_res);
            executed.insert(receipt.clone());
            return Some(receipt);
        }
    };

    if rt.has_persistent_receipts() {
        match rt.reserve_receipt(&agent_id, &opened.command.id, opened.expires_unix) {
            Ok(true) => {}
            Ok(false) => return None,
            Err(err) => {
                eprintln!(
                    "xdr-appsec-ffi failed reserving command receipt, refusing execution (command_id={}, agent_id={agent_id}): {err}",
                    opened.command.id
                );
                return None;
            }
        }
    } else if let Some(cached) = executed.get(&opened.command.id) {
        return Some(cached.clone());
    }

    let cmd = &opened.command;
    let pb_res = match cmd.kind() {
        pb::CommandKind::ApplyAppPolicy => {
            let res = if let Some(bundle) = cmd.dsse_bundle.as_ref() {
                rt.apply_policy_dsse_envelope(bundle, true)
            } else if trust.policy_signer.is_some() {
                Err(
                    "本机已委派独立 policy_signer，APPLY_APP_POLICY 必须附带独立签名的 dsse_bundle"
                        .to_string(),
                )
            } else {
                rt.apply_authenticated_inline_policy(&cmd.app_policy_json, cmd.app_policy_version)
            };
            match res {
                Ok(ver) => make_pb_result(
                    &agent_id,
                    rt,
                    cmd.id.clone(),
                    OpenC2ReceiptStatus::Succeeded,
                    format!("已热更新应用安全策略至版本 {ver}"),
                    None,
                ),
                Err(e) => make_pb_result(
                    &agent_id,
                    rt,
                    cmd.id.clone(),
                    OpenC2ReceiptStatus::Failed,
                    e,
                    None,
                ),
            }
        }
        pb::CommandKind::SetWorkloadIsolation => {
            rt.set_workload_isolation(cmd.workload_isolated);
            make_pb_result(
                &agent_id,
                rt,
                cmd.id.clone(),
                OpenC2ReceiptStatus::Succeeded,
                if cmd.workload_isolated {
                    "已开启应用工作负载入口熔断（HTTP 503）".to_string()
                } else {
                    "已解除应用工作负载入口熔断".to_string()
                },
                None,
            )
        }
        pb::CommandKind::RotateTrust => match cmd.dsse_bundle.as_ref() {
            Some(bundle) => match rt.apply_trust_rotation_envelope(bundle) {
                Ok(summary) => make_pb_result(
                    &agent_id,
                    rt,
                    cmd.id.clone(),
                    OpenC2ReceiptStatus::Succeeded,
                    format!(
                        "已完成信任轮换（root_version={}, command_key_epoch={}）",
                        summary.root_version, summary.command_key_epoch
                    ),
                    None,
                ),
                Err(e) => make_pb_result(
                    &agent_id,
                    rt,
                    cmd.id.clone(),
                    OpenC2ReceiptStatus::Failed,
                    e,
                    None,
                ),
            },
            None => make_pb_result(
                &agent_id,
                rt,
                cmd.id.clone(),
                OpenC2ReceiptStatus::Failed,
                "ROTATE_TRUST 缺少 dsse_bundle".to_string(),
                None,
            ),
        },
        pb::CommandKind::FetchArtifact => match cmd.artifact.as_ref() {
            Some(req) if req.source_kind() == pb::ArtifactSourceKind::RuntimeClassDump => {
                match rt.upload_class_dump(req).await {
                    Ok(art_receipt) => make_pb_result(
                        &agent_id,
                        rt,
                        cmd.id.clone(),
                        OpenC2ReceiptStatus::Succeeded,
                        format!(
                            "已处理运行时类字节码取件 {}（{} 字节）",
                            art_receipt.resolved_origin, art_receipt.raw_bytes
                        ),
                        Some(art_receipt),
                    ),
                    Err(e) => make_pb_result(
                        &agent_id,
                        rt,
                        cmd.id.clone(),
                        OpenC2ReceiptStatus::Failed,
                        e,
                        None,
                    ),
                }
            }
            _ => make_pb_result(
                &agent_id,
                rt,
                cmd.id.clone(),
                OpenC2ReceiptStatus::Unsupported,
                "应用层 RASP 运行时仅支持 RUNTIME_CLASS_DUMP 取件类别".to_string(),
                None,
            ),
        },
        _ => make_pb_result(
            &agent_id,
            rt,
            cmd.id.clone(),
            OpenC2ReceiptStatus::Unsupported,
            "应用层 RASP 运行时不支持主机级响应指令".to_string(),
            None,
        ),
    };

    if rt.has_persistent_receipts() {
        if let Err(err) = rt.finish_receipt(pb_res.clone()) {
            eprintln!(
                "xdr-appsec-ffi failed persisting terminal receipt (command_id={}, agent_id={agent_id}), suppressing unpersisted emission: {err}",
                pb_res.command_id
            );
            return None;
        }
        Some(OpenC2Receipt::from_pb_result(&pb_res))
    } else {
        let receipt = OpenC2Receipt::from_pb_result(&pb_res);
        executed.insert(receipt.clone());
        Some(receipt)
    }
}

fn make_pb_result(
    agent_id: &str,
    rt: &RaspRuntime,
    command_id: String,
    status: OpenC2ReceiptStatus,
    detail: String,
    artifact: Option<pb::ArtifactReceipt>,
) -> pb::CommandResult {
    let pb_status = match status {
        OpenC2ReceiptStatus::Unspecified => pb::command_result::Status::Unspecified as i32,
        OpenC2ReceiptStatus::Succeeded => pb::command_result::Status::Succeeded as i32,
        OpenC2ReceiptStatus::Failed => pb::command_result::Status::Failed as i32,
        OpenC2ReceiptStatus::Unsupported => pb::command_result::Status::Unsupported as i32,
    };
    pb::CommandResult {
        agent_id: agent_id.to_string(),
        command_id,
        status: pb_status,
        detail,
        artifact,
        applied_app_policy_version: rt.applied_app_policy_version(),
        app_protection_mode: rt.app_protection_mode().to_string(),
        workload_isolated: rt.is_workload_isolated(),
        ..Default::default()
    }
}

pub(crate) fn build_http_client(cfg: &RaspConfig) -> Result<HttpClient, String> {
    cfg.validate_tls_triple()?;
    let ca = cfg.tls_ca_cert_pem.trim();
    let cert = cfg.tls_client_cert_pem.trim();
    let key = cfg.tls_client_key_pem.trim();
    if ca.is_empty() {
        return HttpClient::from_env();
    }

    let any_inline =
        ca.contains("-----BEGIN ") || cert.contains("-----BEGIN ") || key.contains("-----BEGIN ");
    if !any_inline {
        return HttpClient::with_pem_files(
            Some(Path::new(ca)),
            Some(Path::new(cert)),
            Some(Path::new(key)),
        );
    }

    let ca_bytes = resolve_pem_bytes(ca, "CA 证书")?;
    let cert_bytes = resolve_pem_bytes(cert, "客户端证书")?;
    let key_bytes = resolve_pem_bytes(key, "客户端私钥")?;
    // Pure in-memory mTLS construction: private keys and certificates NEVER touch `/tmp` or disk!
    HttpClient::with_pem_bytes(Some(&ca_bytes), Some(&cert_bytes), Some(&key_bytes))
}

fn build_grpc_endpoint(cfg: &RaspConfig, server: &str) -> Result<Endpoint, String> {
    cfg.validate_tls_triple()?;
    let ca = cfg.tls_ca_cert_pem.trim();
    let cert = cfg.tls_client_cert_pem.trim();
    let key = cfg.tls_client_key_pem.trim();

    if ca.is_empty() {
        let (env_ca, env_cert, env_key) = xdr_proto::topology::mtls_paths_from_env();
        return xdr_proto::tls::endpoint_with_pem_files(
            server,
            env_ca.as_deref(),
            env_cert.as_deref(),
            env_key.as_deref(),
        )
        .map_err(|e| format!("构造 gRPC Endpoint 失败：{e}"));
    }

    let any_inline =
        ca.contains("-----BEGIN ") || cert.contains("-----BEGIN ") || key.contains("-----BEGIN ");
    if !any_inline {
        return xdr_proto::tls::endpoint_with_pem_files(
            server,
            Some(Path::new(ca)),
            Some(Path::new(cert)),
            Some(Path::new(key)),
        )
        .map_err(|e| format!("构造 gRPC Endpoint 失败：{e}"));
    }

    let ca_bytes = resolve_pem_bytes(ca, "CA 证书")?;
    let cert_bytes = resolve_pem_bytes(cert, "客户端证书")?;
    let key_bytes = resolve_pem_bytes(key, "客户端私钥")?;

    xdr_proto::tls::endpoint_with_pem_bytes(
        server,
        Some(&ca_bytes),
        Some(&cert_bytes),
        Some(&key_bytes),
    )
    .map_err(|e| format!("构造 gRPC mTLS Endpoint 失败：{e}"))
}

fn resolve_pem_bytes(spec: &str, label: &str) -> Result<Vec<u8>, String> {
    if spec.contains("-----BEGIN ") {
        Ok(spec.as_bytes().to_vec())
    } else {
        fs::read(spec).map_err(|e| format!("读取 {label} {spec} 失败：{e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use ed25519_dalek::SigningKey;
    use xdr_appsec_engine::{AppProtectionMode, AppSecPolicy};
    use xdr_proto::{
        OpenC2Action, OpenC2CommandEnvelope, OpenC2Target, POLICY_KIND_APP, POLICY_KIND_LSM,
        PolicyBundlePayload, RoleKey, TrustState,
        trust::{seal_openc2_command, seal_policy_bundle},
    };

    const TEST_SELF_SIGNED_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBZTCCAQygAwIBAgIUcciQto+VtiYWEhdTCDRXYDAsD00wCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwOeGRyLXRlc3QubG9jYWwwHhcNMjYxMjE5MTkwNzAxWhcNMzYx
MjE2MTkwNzAxWjAZMRcwFQYDVQQDDA54ZHItdGVzdC5sb2NhbDBZMBMGByqGSM49
AgEGCCqGSM49AwEHA0IABMEe0V3tC51aW85ZJfEKEjYsN5/67Zqc2pZut5Ddjzi2
nZkyAjp0g61cGp5Sdlnm7KiZ4ok/s6/9zl6wrM3O6aijMjAwMB0GA1UdDgQWBBTy
tjvr3ajtfN6B4m+w+vbgqJ/vLjAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMC
A0cAMEQCIBWHWDou5h1m1HQXZoyfJOZ1cLa7NlreJoMZjeF1Gq9wAiBrJUs5cn5G
HM4n1b1vl1wFUMFGYlRbyxj/I4Wouk78sw==
-----END CERTIFICATE-----
";

    const TEST_SELF_SIGNED_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgCPVll7P2oWVbDWQ/
yZw2rjagcBEltPqyR6rA4CbDtQmhRANCAATBHtFd7QudWlvOWSXxChI2LDef+u2a
nNqWbreQ3Y84tp2ZMgI6dIOtXBqeUnZZ5uyomeKJP7Ov/c5esKzNzumo
-----END PRIVATE KEY-----
";

    #[test]
    fn build_http_client_inline_pems_creates_zero_temp_files() {
        let tmp_dir = std::env::temp_dir();
        let before: BTreeSet<String> = fs::read_dir(&tmp_dir)
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with("xdr-rasp-tls-"))
            .collect();

        let cfg = RaspConfig {
            tls_ca_cert_pem: TEST_SELF_SIGNED_CERT_PEM.to_string(),
            tls_client_cert_pem: TEST_SELF_SIGNED_CERT_PEM.to_string(),
            tls_client_key_pem: TEST_SELF_SIGNED_KEY_PEM.to_string(),
            ..Default::default()
        };

        let client = build_http_client(&cfg).unwrap();
        assert!(client.is_tls_enabled());

        let after: BTreeSet<String> = fs::read_dir(&tmp_dir)
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with("xdr-rasp-tls-"))
            .collect();
        assert_eq!(
            before, after,
            "inline PEM HttpClient construction MUST NOT materialize temp dirs/files in temp_dir"
        );
    }

    #[tokio::test]
    async fn dispatch_rejects_unsigned_inline_policy_when_policy_signer_pinned_and_accepts_fleet_bundle()
     {
        let cmd_sk = SigningKey::from_bytes(&[101u8; 32]);
        let pol_sk = SigningKey::from_bytes(&[102u8; 32]);
        let trust = TrustState {
            root: None,
            command_signer: Some(RoleKey {
                pubkey: cmd_sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            policy_signer: Some(RoleKey {
                pubkey: pol_sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            release_signer: None,
        };
        let rt = RaspRuntime::new(RaspConfig {
            agent_id: "rasp-c05-unit".into(),
            trust_state_json: serde_json::to_string(&trust).unwrap(),
            ..Default::default()
        })
        .unwrap();

        let mut pol = AppSecPolicy::default_compatible();
        pol.version = 2;
        pol.mode = AppProtectionMode::Enforcing;
        let pol_json = serde_json::to_string(&pol).unwrap();

        // 1. Direct internal check: inline policy MUST be rejected while policy_signer is pinned.
        let inline_err = rt
            .apply_authenticated_inline_policy(&pol_json, 2)
            .unwrap_err();
        assert!(inline_err.contains("policy_signer"), "{inline_err}");
        assert_eq!(rt.applied_app_policy_version(), 0);

        // 2. Signed OpenC2 ApplyAppPolicy lacking dsse_bundle MUST return Failed receipt and NOT apply.
        let now = now_unix_secs();
        let inline_cmd = OpenC2CommandEnvelope {
            command_id: "00000000-0000-4000-8000-000000000401".into(),
            target_agent_id: "rasp-c05-unit".into(),
            issued_unix: now - 5,
            expires_unix: now + 300,
            key_epoch: 1,
            action: OpenC2Action::Update,
            target: OpenC2Target::XdrAppPolicy {
                policy_json: pol_json.clone(),
                policy_version: 2,
                bundle_dsse: None,
            },
            args: BTreeMap::new(),
        };
        let inline_env = seal_openc2_command(&inline_cmd, &cmd_sk).unwrap();
        let mut executed = ExecutedReceiptCache::new();
        let receipt = dispatch_dsse_envelope(&rt, &inline_env, &mut executed)
            .await
            .expect("authenticated but safety-rejected command emits Failed receipt");
        assert_eq!(receipt.status, OpenC2ReceiptStatus::Failed);
        assert!(
            receipt.detail.contains("policy_signer"),
            "{}",
            receipt.detail
        );
        assert_eq!(rt.applied_app_policy_version(), 0);

        // 3. Fleet-scoped PAYLOAD_TYPE_POLICY_BUNDLE with wrong kind (lsm_policy) is ignored.
        let wrong_kind_env = seal_policy_bundle(
            &PolicyBundlePayload {
                scope: "fleet".into(),
                policy_kind: POLICY_KIND_LSM.into(),
                policy_version: 3,
                key_epoch: 1,
                raw_policy: pol_json.clone(),
            },
            &pol_sk,
        )
        .unwrap();
        assert!(
            dispatch_dsse_envelope(&rt, &wrong_kind_env, &mut executed)
                .await
                .is_none()
        );
        assert_eq!(rt.applied_app_policy_version(), 0);

        // 4. Fleet-scoped PAYLOAD_TYPE_POLICY_BUNDLE (app_policy) signed by command_signer (not policy_signer) is rejected.
        let wrong_signer_env = seal_policy_bundle(
            &PolicyBundlePayload {
                scope: "fleet".into(),
                policy_kind: POLICY_KIND_APP.into(),
                policy_version: 3,
                key_epoch: 1,
                raw_policy: pol_json.clone(),
            },
            &cmd_sk,
        )
        .unwrap();
        assert!(
            dispatch_dsse_envelope(&rt, &wrong_signer_env, &mut executed)
                .await
                .is_none()
        );
        assert_eq!(rt.applied_app_policy_version(), 0);

        // 5. Fleet-scoped PAYLOAD_TYPE_POLICY_BUNDLE (app_policy) signed by pinned policy_signer applies atomically!
        let fleet_env = seal_policy_bundle(
            &PolicyBundlePayload {
                scope: "fleet".into(),
                policy_kind: POLICY_KIND_APP.into(),
                policy_version: 3,
                key_epoch: 1,
                raw_policy: pol_json,
            },
            &pol_sk,
        )
        .unwrap();
        assert!(
            dispatch_dsse_envelope(&rt, &fleet_env, &mut executed)
                .await
                .is_none()
        );
        assert_eq!(rt.applied_app_policy_version(), 3);
        assert_eq!(rt.app_protection_mode(), "enforcing");
    }

    #[test]
    fn keepalive_jitter_bounds_fail_closed_parsing_and_idle_emission() {
        // ±10% jitter around default 1800s -> [1620s, 1980s].
        for _ in 0..64 {
            let d = jittered_keepalive_duration(1800);
            assert!(
                d >= Duration::from_secs(1620) && d <= Duration::from_secs(1980),
                "jittered duration out of ±10% bounds: {d:?}"
            );
        }

        // Fail-closed validation on invalid / 0 intervals.
        assert!(parse_keepalive_interval_secs("0").is_err());
        assert!(parse_keepalive_interval_secs("invalid").is_err());
        assert!(parse_keepalive_interval_secs("86401").is_err());
        assert_eq!(parse_keepalive_interval_secs("").unwrap(), 1800);
        assert!(
            resolve_keepalive_interval_secs(&RaspConfig {
                keepalive_interval_secs: 86_401,
                ..Default::default()
            })
            .is_err()
        );

        let rt = RaspRuntime::new(RaspConfig {
            agent_id: "rasp-ka-unit".into(),
            runtime_kind: "python".into(),
            ..Default::default()
        })
        .unwrap();

        let t0 = rt.last_data_event_ms();
        // Before threshold -> no keepalive event emitted.
        assert!(!maybe_emit_keepalive(&rt, 1800, 10_000, t0 + 9_999));
        assert!(rt.pop_events_jsonl(10).is_empty());

        // At/past threshold -> emits OCSF 5001 keepalive event with xdr.keepalive & xdr.event_kind.
        assert!(maybe_emit_keepalive(&rt, 1800, 10_000, t0 + 10_000));
        let jsonl = rt.pop_events_jsonl(10);
        let parsed: serde_json::Value = serde_json::from_str(jsonl.trim()).unwrap();
        assert_eq!(parsed["class_uid"], 5001);
        assert_eq!(parsed["xdr"]["attributes"]["xdr.keepalive"], "true");
        assert_eq!(parsed["xdr"]["attributes"]["xdr.event_kind"], "keepalive");
        assert_eq!(
            parsed["xdr"]["attributes"]["xdr.probe_layer"],
            "application"
        );
    }

    #[test]
    fn build_grpc_endpoint_inline_pems_enforces_https_and_rejects_userinfo_fail_closed() {
        let cfg = RaspConfig {
            tls_ca_cert_pem: TEST_SELF_SIGNED_CERT_PEM.to_string(),
            tls_client_cert_pem: TEST_SELF_SIGNED_CERT_PEM.to_string(),
            tls_client_key_pem: TEST_SELF_SIGNED_KEY_PEM.to_string(),
            ..Default::default()
        };

        assert!(build_grpc_endpoint(&cfg, "https://localhost:8443").is_ok());

        let http_err = build_grpc_endpoint(&cfg, "http://localhost:8443")
            .expect_err("inline PEM gRPC endpoint MUST reject plaintext http://");
        assert!(
            http_err.contains("禁止降级使用明文 http://"),
            "unexpected error: {http_err}"
        );

        let userinfo_err = build_grpc_endpoint(&cfg, "https://user:pass@localhost:8443")
            .expect_err("inline PEM gRPC endpoint MUST reject userinfo@");
        assert!(
            userinfo_err.contains("userinfo@"),
            "unexpected error: {userinfo_err}"
        );

        assert!(build_grpc_endpoint(&cfg, "ftp://localhost:8443").is_err());
        assert!(build_grpc_endpoint(&cfg, "localhost:8443").is_err());
    }

    #[tokio::test]
    async fn persistent_receipts_survive_restart_prevent_replay_and_flag_seen_tamper() {
        let base = std::env::temp_dir().join(format!(
            "xdr-ffi-persistent-receipts-{}",
            uuid::Uuid::new_v4()
        ));
        let _ = fs::remove_dir_all(&base);
        let state_dir = base.join("state");

        let cmd_sk = SigningKey::from_bytes(&[71u8; 32]);
        let trust = TrustState {
            root: None,
            command_signer: Some(RoleKey {
                pubkey: cmd_sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            policy_signer: None,
            release_signer: None,
        };
        let agent_uuid = uuid::Uuid::new_v4().to_string();
        let cmd_uuid = uuid::Uuid::new_v4().to_string();
        let now = now_unix_secs();

        let iso_cmd = OpenC2CommandEnvelope {
            command_id: cmd_uuid.clone(),
            target_agent_id: agent_uuid.clone(),
            issued_unix: now - 5,
            expires_unix: now + 3600,
            key_epoch: 1,
            action: OpenC2Action::Contain,
            target: OpenC2Target::XdrWorkload { isolated: true },
            args: BTreeMap::new(),
        };
        let iso_env = seal_openc2_command(&iso_cmd, &cmd_sk).unwrap();

        // Run 1: enroll UUID agent_id, execute signed command, do NOT ack before shutdown
        {
            let rt1 = RaspRuntime::new(RaspConfig {
                state_dir: state_dir.to_string_lossy().to_string(),
                trust_state_json: serde_json::to_string(&trust).unwrap(),
                ..Default::default()
            })
            .unwrap();
            rt1.set_agent_id(&agent_uuid);

            let mut executed = ExecutedReceiptCache::new();
            let rcpt = dispatch_dsse_envelope(&rt1, &iso_env, &mut executed)
                .await
                .expect("first execution must produce receipt");
            assert_eq!(rcpt.command_id, cmd_uuid);
            assert!(rt1.is_workload_isolated());
            assert_eq!(rt1.pending_receipts(&agent_uuid).unwrap().len(), 1);
            rt1.shutdown();
        }

        // Run 2: restart with empty cfg.agent_id -> reloads UUID from session.json & pending receipt
        {
            let rt2 = RaspRuntime::new(RaspConfig {
                state_dir: state_dir.to_string_lossy().to_string(),
                trust_state_json: serde_json::to_string(&trust).unwrap(),
                ..Default::default()
            })
            .unwrap();
            assert_eq!(rt2.agent_id(), agent_uuid);
            assert!(!rt2.is_workload_isolated());

            // Pending receipt survived restart
            let pending = rt2.pending_receipts(&agent_uuid).unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].command_id, cmd_uuid);

            // Replaying same command MUST NOT re-execute (isolation remains false!)
            let mut executed = ExecutedReceiptCache::new();
            assert!(
                dispatch_dsse_envelope(&rt2, &iso_env, &mut executed)
                    .await
                    .is_none()
            );
            assert!(!rt2.is_workload_isolated());

            // Acknowledge receipt, then replay again -> still blocked by persisted seen table
            rt2.acknowledge_receipt(&agent_uuid, &cmd_uuid).unwrap();
            assert!(rt2.pending_receipts(&agent_uuid).unwrap().is_empty());
            assert!(
                dispatch_dsse_envelope(&rt2, &iso_env, &mut executed)
                    .await
                    .is_none()
            );
            rt2.shutdown();
        }

        // Run 3: tamper persisted receipts/seen -> health_json reports degraded + seen_corrupted
        fs::write(state_dir.join("receipts").join("seen"), b"tampered").unwrap();
        let rt3 = RaspRuntime::new(RaspConfig {
            state_dir: state_dir.to_string_lossy().to_string(),
            trust_state_json: serde_json::to_string(&trust).unwrap(),
            ..Default::default()
        })
        .unwrap();
        let h3: serde_json::Value = serde_json::from_str(&rt3.health_json()).unwrap();
        assert_eq!(h3["healthState"], "degraded");
        assert_eq!(h3["receipts"]["seen_corrupted"], true);
        rt3.shutdown();

        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn https_json_poll_403_and_404_trigger_reenroll_and_propagate_labels() {
        use http_body_util::{BodyExt, Full};
        use hyper::body::{Bytes, Incoming};
        use hyper::service::service_fn;
        use hyper::{Request, Response, StatusCode};
        use hyper_util::rt::TokioIo;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let enroll_calls = Arc::new(std::sync::Mutex::new(Vec::<HttpEnrollRequest>::new()));
        let poll_count = Arc::new(AtomicUsize::new(0));
        let agent_uuid = uuid::Uuid::new_v4().to_string();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let enroll_srv = Arc::clone(&enroll_calls);
        let poll_srv = Arc::clone(&poll_count);
        let aid_srv = agent_uuid.clone();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let e_c = Arc::clone(&enroll_srv);
                let p_c = Arc::clone(&poll_srv);
                let aid = aid_srv.clone();
                tokio::spawn(async move {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(move |req: Request<Incoming>| {
                                let e_r = Arc::clone(&e_c);
                                let p_r = Arc::clone(&p_c);
                                let aid_r = aid.clone();
                                async move {
                                    let path = req.uri().path().to_string();
                                    let body = req.into_body().collect().await.unwrap().to_bytes();
                                    let resp = match path.as_str() {
                                        "/v1/xdr/enroll" => {
                                            let parsed: HttpEnrollRequest =
                                                serde_json::from_slice(&body).unwrap();
                                            e_r.lock().unwrap().push(parsed);
                                            let payload = serde_json::to_vec(&HttpEnrollResponse {
                                                agent_id: aid_r,
                                                command_signer_hex: None,
                                                trust_rotation_dsse: None,
                                                config_bundle_dsse: None,
                                                policy_bundle_dsse: None,
                                                app_policy_bundle_dsse: None,
                                                network_policy_bundle_dsse: None,
                                                release_manifest_dsse: None,
                                                poll_interval_secs: None,
                                                workload_isolated: false,
                                            })
                                            .unwrap();
                                            Response::builder()
                                                .status(StatusCode::OK)
                                                .header("content-type", "application/json")
                                                .body(Full::new(Bytes::from(payload)))
                                                .unwrap()
                                        }
                                        "/v1/xdr/poll" => {
                                            let n = p_r.fetch_add(1, Ordering::SeqCst);
                                            if n == 0 {
                                                Response::builder()
                                                    .status(StatusCode::NOT_FOUND)
                                                    .body(Full::new(Bytes::new()))
                                                    .unwrap()
                                            } else if n == 1 {
                                                Response::builder()
                                                    .status(StatusCode::FORBIDDEN)
                                                    .body(Full::new(Bytes::new()))
                                                    .unwrap()
                                            } else {
                                                let payload =
                                                    serde_json::to_vec(&HttpPollResponse {
                                                        commands: Vec::new(),
                                                        trust_rotation_dsse: None,
                                                        config_bundle_dsse: None,
                                                        policy_bundle_dsse: None,
                                                        app_policy_bundle_dsse: None,
                                                        network_policy_bundle_dsse: None,
                                                        release_manifest_dsse: None,
                                                        workload_isolated: Some(false),
                                                        next_poll_secs: None,
                                                    })
                                                    .unwrap();
                                                Response::builder()
                                                    .status(StatusCode::OK)
                                                    .header("content-type", "application/json")
                                                    .body(Full::new(Bytes::from(payload)))
                                                    .unwrap()
                                            }
                                        }
                                        _ => Response::builder()
                                            .status(StatusCode::NOT_FOUND)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap(),
                                    };
                                    Ok::<_, hyper::Error>(resp)
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let mut labels = BTreeMap::new();
        labels.insert("namespace".into(), "edge".into());
        labels.insert("workload".into(), "api-gw".into());
        let rt = RaspRuntime::new(RaspConfig {
            hostname: "gw-http-01".into(),
            runtime_kind: "gateway".into(),
            labels,
            ..Default::default()
        })
        .unwrap();

        let client = HttpClient::with_pem_bytes(None, None, None).unwrap();
        let mut state = HttpsJsonControlState::new(format!("http://{addr}"), client);

        // Step 1: enroll #1 + poll #0 returns 404 -> resets enrolled=false
        state.step(&rt).await;
        assert!(!state.enrolled);
        // Step 2: re-enroll #2 + poll #1 returns 403 -> resets enrolled=false
        state.step(&rt).await;
        assert!(!state.enrolled);
        // Step 3: re-enroll #3 + poll #2 returns 200 -> stays enrolled=true
        state.step(&rt).await;
        assert!(state.enrolled);

        let enrolls = enroll_calls.lock().unwrap().clone();
        assert_eq!(enrolls.len(), 3, "expected initial enroll + 2 re-enrolls");
        assert_eq!(enrolls[0].hostname, "gw-http-01");
        assert_eq!(
            enrolls[0].labels.get("namespace").map(String::as_str),
            Some("edge")
        );
        assert_eq!(
            enrolls[0].labels.get("workload").map(String::as_str),
            Some("api-gw")
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn grpc_control_propagates_labels_flushes_persisted_receipts_and_throttles_health() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
        use xdr_proto::pb::agent_service_server::{AgentService, AgentServiceServer};

        struct MockGrpcControl {
            assigned_id: String,
            registers: Arc<std::sync::Mutex<Vec<pb::RegisterRequest>>>,
            receipts: Arc<std::sync::Mutex<Vec<pb::CommandResult>>>,
            health_count: Arc<AtomicUsize>,
        }

        #[tonic::async_trait]
        impl AgentService for MockGrpcControl {
            type CommandsStream = ReceiverStream<Result<pb::DsseEnvelope, tonic::Status>>;
            type DownloadAgentStream = ReceiverStream<Result<pb::AgentChunk, tonic::Status>>;

            async fn register(
                &self,
                request: tonic::Request<pb::RegisterRequest>,
            ) -> Result<tonic::Response<pb::RegisterResponse>, tonic::Status> {
                self.registers.lock().unwrap().push(request.into_inner());
                Ok(tonic::Response::new(pb::RegisterResponse {
                    agent_id: self.assigned_id.clone(),
                    ..Default::default()
                }))
            }

            async fn commands(
                &self,
                _request: tonic::Request<tonic::Streaming<pb::CommandResult>>,
            ) -> Result<tonic::Response<Self::CommandsStream>, tonic::Status> {
                let (_tx, rx) = tokio::sync::mpsc::channel(4);
                Ok(tonic::Response::new(ReceiverStream::new(rx)))
            }

            async fn report_command_result(
                &self,
                request: tonic::Request<pb::CommandResult>,
            ) -> Result<tonic::Response<pb::CommandResultAck>, tonic::Status> {
                let res = request.into_inner();
                let cid = res.command_id.clone();
                self.receipts.lock().unwrap().push(res);
                Ok(tonic::Response::new(pb::CommandResultAck {
                    command_id: cid,
                }))
            }

            async fn report_health(
                &self,
                _request: tonic::Request<pb::HealthRequest>,
            ) -> Result<tonic::Response<pb::HealthAck>, tonic::Status> {
                self.health_count.fetch_add(1, Ordering::SeqCst);
                Ok(tonic::Response::new(pb::HealthAck::default()))
            }

            async fn download_agent(
                &self,
                _request: tonic::Request<pb::DownloadRequest>,
            ) -> Result<tonic::Response<Self::DownloadAgentStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }
        }

        let agent_uuid = uuid::Uuid::new_v4().to_string();
        let cmd_uuid = uuid::Uuid::new_v4().to_string();
        let registers = Arc::new(std::sync::Mutex::new(Vec::new()));
        let receipts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let health_count = Arc::new(AtomicUsize::new(0));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let svc = MockGrpcControl {
            assigned_id: agent_uuid.clone(),
            registers: Arc::clone(&registers),
            receipts: Arc::clone(&receipts),
            health_count: Arc::clone(&health_count),
        };
        let srv_handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(AgentServiceServer::new(svc))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });

        // Pre-populate a pending persisted receipt in state_dir (simulating restart before ACK)
        let base = std::env::temp_dir().join(format!("xdr-ffi-grpc-{}", uuid::Uuid::new_v4()));
        let _ = fs::remove_dir_all(&base);
        let state_dir = base.join("state");
        crate::dump_store::ensure_dir_0700(&state_dir).unwrap();
        {
            let mut store = xdr_spool::Receipts::open(&state_dir.join("receipts")).unwrap();
            let exp = now_unix_secs() + 3600;
            assert!(store.reserve(&agent_uuid, &cmd_uuid, exp).unwrap());
            store
                .finish(pb::CommandResult {
                    agent_id: agent_uuid.clone(),
                    command_id: cmd_uuid.clone(),
                    status: pb::command_result::Status::Succeeded as i32,
                    detail: "carried across restart".into(),
                    ..Default::default()
                })
                .unwrap();
        }

        let mut labels = BTreeMap::new();
        labels.insert("k8s.namespace.name".into(), "payments".into());
        labels.insert("group".into(), "edge-gw".into());
        let cfg = RaspConfig {
            hostname: "gw-grpc-01".into(),
            runtime_kind: "gateway".into(),
            state_dir: state_dir.to_string_lossy().to_string(),
            labels,
            ..Default::default()
        };
        let rt = RaspRuntime::new(cfg.clone()).unwrap();
        let mut grpc_state = GrpcControlState::new(format!("http://{addr}"), 30);

        // Run 5 rapid steps: register once, flush persisted receipt once & ACK it, report health ONCE!
        for _ in 0..5 {
            grpc_state.step(&rt, rt.config()).await;
        }

        let regs = registers.lock().unwrap().clone();
        assert_eq!(regs.len(), 1);
        assert_eq!(regs[0].hostname, "gw-grpc-01");
        assert_eq!(
            regs[0].labels.get("k8s.namespace.name").map(String::as_str),
            Some("payments")
        );
        assert_eq!(
            regs[0].labels.get("group").map(String::as_str),
            Some("edge-gw")
        );

        let rcpts = receipts.lock().unwrap().clone();
        assert_eq!(
            rcpts.len(),
            1,
            "persisted receipt must be flushed once and acked"
        );
        assert_eq!(rcpts[0].command_id, cmd_uuid);
        assert!(rt.pending_receipts(&agent_uuid).unwrap().is_empty());

        assert_eq!(
            health_count.load(Ordering::SeqCst),
            1,
            "report_health MUST be throttled across rapid poll ticks"
        );

        rt.shutdown();
        srv_handle.abort();
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn grpc_commands_auth_or_not_found_errors_trigger_immediate_reregister() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
        use xdr_proto::pb::agent_service_server::{AgentService, AgentServiceServer};

        struct RejectingCommandsControl {
            assigned_id: String,
            register_count: Arc<AtomicUsize>,
            commands_count: Arc<AtomicUsize>,
        }

        #[tonic::async_trait]
        impl AgentService for RejectingCommandsControl {
            type CommandsStream = ReceiverStream<Result<pb::DsseEnvelope, tonic::Status>>;
            type DownloadAgentStream = ReceiverStream<Result<pb::AgentChunk, tonic::Status>>;

            async fn register(
                &self,
                _request: tonic::Request<pb::RegisterRequest>,
            ) -> Result<tonic::Response<pb::RegisterResponse>, tonic::Status> {
                self.register_count.fetch_add(1, Ordering::SeqCst);
                Ok(tonic::Response::new(pb::RegisterResponse {
                    agent_id: self.assigned_id.clone(),
                    ..Default::default()
                }))
            }

            async fn commands(
                &self,
                _request: tonic::Request<tonic::Streaming<pb::CommandResult>>,
            ) -> Result<tonic::Response<Self::CommandsStream>, tonic::Status> {
                let n = self.commands_count.fetch_add(1, Ordering::SeqCst);
                match n {
                    // Initial stream succeeds then immediately closes (simulates server restart).
                    0 => {
                        let (_tx, rx) = tokio::sync::mpsc::channel(1);
                        Ok(tonic::Response::new(ReceiverStream::new(rx)))
                    }
                    // Subsequent reconnect attempts get NotFound / PermissionDenied / Unauthenticated.
                    1 => Err(tonic::Status::not_found("unknown agent_id")),
                    2 => Err(tonic::Status::permission_denied("stale binding")),
                    3 => Err(tonic::Status::unauthenticated("expired session")),
                    // Final stream succeeds and stays open.
                    _ => {
                        let (tx, rx) = tokio::sync::mpsc::channel(4);
                        tokio::spawn(async move {
                            let _hold = tx;
                            tokio::time::sleep(Duration::from_secs(60)).await;
                        });
                        Ok(tonic::Response::new(ReceiverStream::new(rx)))
                    }
                }
            }

            async fn report_command_result(
                &self,
                request: tonic::Request<pb::CommandResult>,
            ) -> Result<tonic::Response<pb::CommandResultAck>, tonic::Status> {
                Ok(tonic::Response::new(pb::CommandResultAck {
                    command_id: request.into_inner().command_id,
                }))
            }

            async fn report_health(
                &self,
                _request: tonic::Request<pb::HealthRequest>,
            ) -> Result<tonic::Response<pb::HealthAck>, tonic::Status> {
                Ok(tonic::Response::new(pb::HealthAck::default()))
            }

            async fn download_agent(
                &self,
                _request: tonic::Request<pb::DownloadRequest>,
            ) -> Result<tonic::Response<Self::DownloadAgentStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }
        }

        let agent_uuid = uuid::Uuid::new_v4().to_string();
        let register_count = Arc::new(AtomicUsize::new(0));
        let commands_count = Arc::new(AtomicUsize::new(0));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let svc = RejectingCommandsControl {
            assigned_id: agent_uuid,
            register_count: Arc::clone(&register_count),
            commands_count: Arc::clone(&commands_count),
        };
        let srv_handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(AgentServiceServer::new(svc))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });

        let rt = RaspRuntime::new(RaspConfig {
            hostname: "gw-grpc-rereg".into(),
            runtime_kind: "gateway".into(),
            ..Default::default()
        })
        .unwrap();
        let mut grpc_state = GrpcControlState::new(format!("http://{addr}"), 30);

        // Step 1: initial register (#1), commands (#0 opens and closes -> stream_rx=None), health reported.
        grpc_state.step(&rt, rt.config()).await;
        assert!(grpc_state.registered);
        assert_eq!(register_count.load(Ordering::SeqCst), 1);

        // Step 2: health is throttled for 30s, commands (#1) returns NotFound -> immediately resets registered=false!
        grpc_state.step(&rt, rt.config()).await;
        assert!(!grpc_state.registered);
        assert_eq!(register_count.load(Ordering::SeqCst), 1);

        // Step 3: immediately re-registers (#2), commands (#2) returns PermissionDenied -> resets registered=false!
        grpc_state.step(&rt, rt.config()).await;
        assert!(!grpc_state.registered);
        assert_eq!(register_count.load(Ordering::SeqCst), 2);

        // Step 4: immediately re-registers (#3), commands (#3) returns Unauthenticated -> resets registered=false!
        grpc_state.step(&rt, rt.config()).await;
        assert!(!grpc_state.registered);
        assert_eq!(register_count.load(Ordering::SeqCst), 3);

        // Step 5: immediately re-registers (#4), commands (#4) succeeds -> stays registered=true!
        grpc_state.step(&rt, rt.config()).await;
        assert!(grpc_state.registered);
        assert_eq!(register_count.load(Ordering::SeqCst), 4);

        rt.shutdown();
        srv_handle.abort();
    }

    #[tokio::test]
    async fn dispatch_rejects_non_uuid_command_id_and_persistent_enroll_rejects_non_uuid_agent_id()
    {
        let base =
            std::env::temp_dir().join(format!("xdr-ffi-uuid-contract-{}", uuid::Uuid::new_v4()));
        let _ = fs::remove_dir_all(&base);
        let state_dir = base.join("state");

        let cmd_sk = SigningKey::from_bytes(&[91u8; 32]);
        let trust = TrustState {
            root: None,
            command_signer: Some(RoleKey {
                pubkey: cmd_sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            policy_signer: None,
            release_signer: None,
        };
        let agent_uuid = uuid::Uuid::new_v4().to_string();
        let rt = RaspRuntime::new(RaspConfig {
            state_dir: state_dir.to_string_lossy().to_string(),
            trust_state_json: serde_json::to_string(&trust).unwrap(),
            ..Default::default()
        })
        .unwrap();
        rt.set_agent_id(&agent_uuid);

        let now = now_unix_secs();
        let bad_cmd = OpenC2CommandEnvelope {
            command_id: format!("cmd-{agent_uuid}"),
            target_agent_id: agent_uuid.clone(),
            issued_unix: now - 5,
            expires_unix: now + 3600,
            key_epoch: 1,
            action: OpenC2Action::Contain,
            target: OpenC2Target::XdrWorkload { isolated: true },
            args: BTreeMap::new(),
        };
        let bad_env = seal_openc2_command(&bad_cmd, &cmd_sk).unwrap();
        let mut executed = ExecutedReceiptCache::new();
        assert!(
            dispatch_dsse_envelope(&rt, &bad_env, &mut executed)
                .await
                .is_none(),
            "non-UUID command_id MUST be rejected without receipt"
        );
        assert!(!rt.is_workload_isolated());
        assert!(rt.pending_receipts(&agent_uuid).unwrap().is_empty());

        // Persistent-receipt HTTPS-JSON enroll MUST reject non-UUID / empty agent_id BEFORE mutating trust/agent_id.
        let bad_enroll_dir = base.join("bad-enroll-state");
        let rt_enroll = RaspRuntime::new(RaspConfig {
            state_dir: bad_enroll_dir.to_string_lossy().to_string(),
            ..Default::default()
        })
        .unwrap();
        let orig_id = rt_enroll.agent_id();

        let tofu_pk_bytes = cmd_sk.verifying_key().to_bytes();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for bad_aid in [
                "",
                "gw-not-a-uuid",
                "550E8400-E29B-41D4-A716-446655440000",
                " 550e8400-e29b-41d4-a716-446655440000 ",
            ] {
                let (stream, _) = listener.accept().await.unwrap();
                let io = hyper_util::rt::TokioIo::new(stream);
                let bad_aid = bad_aid.to_string();
                let tofu_hex = xdr_proto::dsse::encode_hex(&tofu_pk_bytes);
                let svc = hyper::service::service_fn(move |_req| {
                    let bad_aid = bad_aid.clone();
                    let tofu_hex = tofu_hex.clone();
                    async move {
                        let body = serde_json::to_vec(&HttpEnrollResponse {
                            agent_id: bad_aid,
                            command_signer_hex: Some(tofu_hex),
                            ..Default::default()
                        })
                        .unwrap();
                        Ok::<_, hyper::Error>(
                            hyper::Response::builder()
                                .status(200)
                                .body(http_body_util::Full::new(hyper::body::Bytes::from(body)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            }
        });

        let mut ctl = HttpsJsonControlState::new(
            format!("http://{addr}"),
            HttpClient::with_pem_bytes(None, None, None).unwrap(),
        );
        for _ in 0..4 {
            ctl.step(&rt_enroll).await;
            assert!(
                !ctl.enrolled,
                "invalid agent_id MUST NOT mark enrolled=true"
            );
            assert_eq!(rt_enroll.agent_id(), orig_id);
            assert!(
                rt_enroll.trust_state_snapshot().is_none(),
                "invalid enroll MUST NOT pin TOFU command_signer"
            );
            assert!(!bad_enroll_dir.join("session.json").exists());
        }

        // gRPC Register with invalid/empty/padded agent_id MUST reject BEFORE mutating TOFU/session
        // and engage retry_not_before backoff so consecutive poll ticks do not hammer Register.
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio_stream::wrappers::TcpListenerStream;
        use xdr_proto::pb::agent_service_server::{AgentService, AgentServiceServer};

        struct BadIdGrpcServer {
            ids: Vec<String>,
            calls: Arc<AtomicUsize>,
            tofu_pk: Vec<u8>,
        }
        #[tonic::async_trait]
        impl AgentService for BadIdGrpcServer {
            async fn register(
                &self,
                _request: tonic::Request<pb::RegisterRequest>,
            ) -> Result<tonic::Response<pb::RegisterResponse>, tonic::Status> {
                let idx = self.calls.fetch_add(1, Ordering::SeqCst);
                let aid = self.ids.get(idx).cloned().unwrap_or_default();
                Ok(tonic::Response::new(pb::RegisterResponse {
                    agent_id: aid,
                    command_signer: self.tofu_pk.clone(),
                    ..Default::default()
                }))
            }
            async fn report_health(
                &self,
                _request: tonic::Request<pb::HealthRequest>,
            ) -> Result<tonic::Response<pb::HealthAck>, tonic::Status> {
                Ok(tonic::Response::new(pb::HealthAck {}))
            }
            type CommandsStream =
                tokio_stream::wrappers::ReceiverStream<Result<pb::DsseEnvelope, tonic::Status>>;
            async fn commands(
                &self,
                _request: tonic::Request<tonic::Streaming<pb::CommandResult>>,
            ) -> Result<tonic::Response<Self::CommandsStream>, tonic::Status> {
                let (_tx, rx) = mpsc::channel(1);
                Ok(tonic::Response::new(
                    tokio_stream::wrappers::ReceiverStream::new(rx),
                ))
            }
            async fn report_command_result(
                &self,
                request: tonic::Request<pb::CommandResult>,
            ) -> Result<tonic::Response<pb::CommandResultAck>, tonic::Status> {
                Ok(tonic::Response::new(pb::CommandResultAck {
                    command_id: request.into_inner().command_id,
                }))
            }
            type DownloadAgentStream =
                tokio_stream::wrappers::ReceiverStream<Result<pb::AgentChunk, tonic::Status>>;
            async fn download_agent(
                &self,
                _request: tonic::Request<pb::DownloadRequest>,
            ) -> Result<tonic::Response<Self::DownloadAgentStream>, tonic::Status> {
                Err(tonic::Status::unimplemented("not used"))
            }
        }

        let grpc_calls = Arc::new(AtomicUsize::new(0));
        let grpc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc_addr = grpc_listener.local_addr().unwrap();
        let grpc_srv = tokio::spawn(async move {
            let svc = BadIdGrpcServer {
                ids: vec![
                    String::new(),
                    "gw-bad-grpc".into(),
                    "550E8400-E29B-41D4-A716-446655440000".into(),
                    " 550e8400-e29b-41d4-a716-446655440000 ".into(),
                ],
                calls: Arc::clone(&grpc_calls),
                tofu_pk: tofu_pk_bytes.to_vec(),
            };
            let _ = tonic::transport::Server::builder()
                .add_service(AgentServiceServer::new(svc))
                .serve_with_incoming(TcpListenerStream::new(grpc_listener))
                .await;
        });

        let grpc_dir = base.join("bad-grpc-state");
        let rt_grpc = RaspRuntime::new(RaspConfig {
            state_dir: grpc_dir.to_string_lossy().to_string(),
            ..Default::default()
        })
        .unwrap();
        let orig_grpc_id = rt_grpc.agent_id();
        let mut grpc_ctl = GrpcControlState::new(format!("http://{grpc_addr}"), 30);
        for _ in 0..4 {
            grpc_ctl.retry_not_before = None;
            grpc_ctl.step(&rt_grpc, rt_grpc.config()).await;
            assert!(!grpc_ctl.registered);
            assert!(
                grpc_ctl.retry_not_before.is_some(),
                "invalid Register agent_id must set retry_not_before backoff"
            );
            assert_eq!(rt_grpc.agent_id(), orig_grpc_id);
            assert!(rt_grpc.trust_state_snapshot().is_none());
            assert!(!grpc_dir.join("session.json").exists());
        }
        // While retry_not_before is active, immediate step() must not reconnect/spam Register
        grpc_ctl.step(&rt_grpc, rt_grpc.config()).await;
        assert!(!grpc_ctl.registered);
        assert!(grpc_ctl.client.is_none());

        // When finish_receipt fails (e.g., receipts dir removed while running), dispatch_dsse_envelope
        // MUST suppress returning an unpersisted terminal receipt (R2-HIGH-02).
        let finish_fail_dir = base.join("finish-fail-state");
        let rt_finish = RaspRuntime::new(RaspConfig {
            state_dir: finish_fail_dir.to_string_lossy().to_string(),
            trust_state_json: serde_json::to_string(&trust).unwrap(),
            ..Default::default()
        })
        .unwrap();
        rt_finish.set_agent_id(&agent_uuid);
        let unpersisted_cid = uuid::Uuid::new_v4().to_string();
        let fail_finish_cmd = OpenC2CommandEnvelope {
            command_id: unpersisted_cid.clone(),
            target_agent_id: agent_uuid.clone(),
            issued_unix: now - 5,
            expires_unix: now + 3600,
            key_epoch: 1,
            action: OpenC2Action::Contain,
            target: OpenC2Target::XdrWorkload { isolated: true },
            args: BTreeMap::new(),
        };
        let fail_finish_env = seal_openc2_command(&fail_finish_cmd, &cmd_sk).unwrap();
        // Reserve succeeds only if receipts dir exists; test finish_receipt failure directly by
        // calling finish_receipt on an unreserved command AND by verifying normal execute path:
        assert!(
            rt_finish
                .finish_receipt(make_pb_result(
                    &agent_uuid,
                    &rt_finish,
                    unpersisted_cid.clone(),
                    OpenC2ReceiptStatus::Succeeded,
                    "unreserved".into(),
                    None
                ))
                .is_err()
        );
        // Removing receipts dir after creating runtime breaks both reserve & finish cleanly:
        fs::remove_dir_all(finish_fail_dir.join("receipts")).unwrap();
        fs::write(finish_fail_dir.join("receipts"), b"blocked").unwrap();
        assert!(
            dispatch_dsse_envelope(&rt_finish, &fail_finish_env, &mut executed)
                .await
                .is_none(),
            "receipt persistence failure MUST refuse execution and return None"
        );
        assert!(!rt_finish.is_workload_isolated());

        rt.shutdown();
        rt_enroll.shutdown();
        rt_grpc.shutdown();
        rt_finish.shutdown();
        srv.abort();
        grpc_srv.abort();
        let _ = fs::remove_dir_all(&base);
    }
}
