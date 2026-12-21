//! 采集独立于连接存活；先按三级优先级分流与落盘，再经标准开放数据面出口（OTLP/gRPC、OTLP/HTTP 或 OCSF JSONL）导出，
//! 严格确认零拒收/落盘后才向本地 Spool 销账删除。
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use prost::Message;
use sha2::{Digest, Sha256};

use crate::priority::{Priority, PriorityReceiver};
use crate::{pb, spool::Spool};
use pb::agent_service_client::AgentServiceClient;
use pb::otel::collector::logs::v1::ExportLogsServiceResponse;
use pb::otel::collector::logs::v1::logs_service_client::LogsServiceClient;
use xdr_proto::http_client::HttpClient;
use xdr_proto::{
    DataSinkKind, HttpReceiptsRequest, HttpReceiptsResponse, OpenC2Receipt, ResourceMeta,
};

#[derive(Clone)]
pub struct Queue {
    spool: Arc<Mutex<Spool>>,
    pub health: Arc<crate::health::Health>,
}
impl Queue {
    pub(crate) fn new(spool: Spool, health: Arc<crate::health::Health>) -> Self {
        health.queue(spool.bytes(), spool.batches(), spool.limit());
        health.receipts(spool.receipts.stats());
        Self {
            spool: Arc::new(Mutex::new(spool)),
            health,
        }
    }
}

/// agent 的状态目录：事件缓存、回执、信任状态、隔离的文件与取件暂存区都放在下面
pub fn state_root() -> PathBuf {
    std::env::var_os("XDR_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            #[cfg(windows)]
            {
                PathBuf::from(
                    std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into()),
                )
                .join("XDR")
                .join("state")
            }
            #[cfg(not(windows))]
            {
                PathBuf::from("/var/lib/xdr/agent")
            }
        })
}

pub fn open(scope_key: &str, health: Arc<crate::health::Health>) -> io::Result<Queue> {
    let root = state_root();
    let scope = format!(
        "{}\n{}",
        scope_key,
        xdr_proto::resolve_effective_hostname(None)
    );
    let key = format!("{:x}", Sha256::digest(scope.as_bytes()));
    let limit = match std::env::var("XDR_SPOOL_MAX_BYTES") {
        Ok(value) => value
            .parse()
            .map_err(|_| io::Error::other("XDR_SPOOL_MAX_BYTES 无效"))?,
        Err(_) => 256 * 1024 * 1024,
    };
    let spool = Spool::open(&root.join(key), limit)?;
    eprintln!(
        "恢复事件缓存：{} 批，{} 字节",
        spool.batches(),
        spool.bytes()
    );
    Ok(Queue::new(spool, health))
}

pub async fn access<T: Send + 'static>(
    queue: &Queue,
    f: impl FnOnce(&mut Spool) -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let queue = queue.clone();
    tokio::task::spawn_blocking(move || {
        let mut spool = queue
            .spool
            .lock()
            .map_err(|_| io::Error::other("缓存锁已损坏"))?;
        let result = f(&mut spool);
        queue
            .health
            .queue(spool.bytes(), spool.batches(), spool.limit());
        queue.health.receipts(spool.receipts.stats());
        result
    })
    .await
    .map_err(io::Error::other)?
}

pub async fn collect(
    queue: Queue,
    mut events: PriorityReceiver,
    mut stop: tokio::sync::oneshot::Receiver<()>,
) -> io::Result<()> {
    let mut batch = Vec::new();
    let mut bytes = 0;
    let mut stopping = false;
    let mut crit_closed = false;
    let mut norm_closed = false;
    let mut since = tokio::time::Instant::now();
    let mut timer = tokio::time::interval(Duration::from_secs(1));
    loop {
        if crit_closed && norm_closed {
            return persist(&queue, &mut batch).await;
        }
        let backlog = queue.health.queued_batches() > BACKLOG_BATCHES;
        let (interval, events_max) = match backlog {
            true => (Duration::from_secs(30), 500),
            false => (Duration::from_secs(1), 128),
        };
        let next = tokio::select! {
            biased;
            ev = events.critical.recv(), if !crit_closed => {
                match ev {
                    Some(e) => Some(e),
                    None => { crit_closed = true; None }
                }
            }
            ev = events.normal.recv(), if !norm_closed => {
                match ev {
                    Some(e) => Some(e),
                    None => { norm_closed = true; None }
                }
            }
            _ = &mut stop, if !stopping => {
                events.critical.close();
                events.normal.close();
                stopping = true;
                None
            }
            _ = timer.tick() => {
                if since.elapsed() >= interval {
                    persist(&queue, &mut batch).await?;
                    (bytes, since) = (0, tokio::time::Instant::now());
                }
                None
            }
        };
        let Some(mut event) = next else {
            continue;
        };
        queue.health.touch_data_event();
        let prio = crate::priority::enrich_and_classify(&mut event);
        let size = event.encoded_len() + 8;
        if size > 3 * 1024 * 1024 {
            queue.health.record_drop(prio, 1);
            eprintln!(
                "丢弃超过持久批次上限的采集事件（class_uid={}）",
                event.class_uid
            );
            continue;
        }
        if bytes + size > 3 * 1024 * 1024 {
            persist(&queue, &mut batch).await?;
            (bytes, since) = (0, tokio::time::Instant::now());
        }
        bytes += size;
        batch.push(event);
        if batch.len() >= events_max {
            persist(&queue, &mut batch).await?;
            (bytes, since) = (0, tokio::time::Instant::now());
        }
    }
}

const BACKLOG_BATCHES: u64 = 16;

fn is_critical_event(e: &pb::AgentEvent) -> bool {
    Priority::from_proto(e.priority) == Some(Priority::Critical)
}

async fn persist(queue: &Queue, batch: &mut Vec<pb::AgentEvent>) -> io::Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    loop {
        let has_critical = batch.iter().any(is_critical_event);
        let copy = batch.clone();
        match access(queue, move |spool| {
            spool.append_with_priority(copy, has_critical)
        })
        .await
        {
            Ok(_) => {
                queue
                    .health
                    .write_blocked
                    .store(false, std::sync::atomic::Ordering::Relaxed);
                queue.health.touch_data_event();
                batch.clear();
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::StorageFull => {
                if !has_critical {
                    // 越过 85% 常规高水线：主动丢弃整批非高危事件，绝不睡眠阻塞后续 Critical 事件消费
                    for ev in batch.drain(..) {
                        let p = Priority::from_proto(ev.priority).unwrap_or(Priority::Standard);
                        queue.health.record_drop(p, 1);
                    }
                    return Ok(());
                }
                // L1-HIGH-03：混合批次遇到 85% 常规高水线拒绝时，精确拆分为非高危子批次与纯 Critical 子批次：
                // 先尝试单独提交非高危子批次（若尚在 85% 内则保留，超限才记丢弃），再将纯 Critical 子批次写入 15% 预留区。
                let before = batch.len();
                let mut critical_only = Vec::with_capacity(before);
                let mut non_critical = Vec::new();
                for ev in batch.drain(..) {
                    if is_critical_event(&ev) {
                        critical_only.push(ev);
                    } else {
                        non_critical.push(ev);
                    }
                }
                if !non_critical.is_empty() {
                    let normal_copy = non_critical.clone();
                    match access(queue, move |spool| {
                        spool.append_with_priority(normal_copy, false)
                    })
                    .await
                    {
                        Ok(_) => {
                            queue.health.touch_data_event();
                        }
                        Err(e) if e.kind() == io::ErrorKind::StorageFull => {
                            for ev in non_critical {
                                let p =
                                    Priority::from_proto(ev.priority).unwrap_or(Priority::Standard);
                                queue.health.record_drop(p, 1);
                            }
                        }
                        Err(e) => {
                            *batch = critical_only;
                            return Err(e);
                        }
                    }
                }
                *batch = critical_only;
                if batch.len() < before && !batch.is_empty() {
                    continue;
                }
                // 连 15% Critical 预留区也已 100% 满载：保留旧证据并短暂退避等待网络恢复
                queue
                    .health
                    .write_blocked
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                eprintln!("事件缓存含高危预留区已 100% 满载，保留旧证据等待网络恢复");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            Err(err) => return Err(err),
        }
    }
}

/// `jsonl` 数据面输出目标
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonlTarget {
    Stdout,
    File(PathBuf),
}

enum ExporterSink {
    OtlpGrpc {
        endpoint: String,
        client: Option<LogsServiceClient<tonic::transport::Channel>>,
    },
    OtlpHttp {
        url: String,
        client: HttpClient,
    },
    Jsonl {
        target: JsonlTarget,
    },
}

/// 可插拔标准开放数据面导出器：支持 `otlp-grpc`、`otlp-http` 与 `jsonl` 三出口，完全独立于控制面。
pub struct DataExporter {
    meta: ResourceMeta,
    sink: ExporterSink,
}

impl DataExporter {
    /// 按配置构造导出器；缺失必填端点或 mTLS 三件套残缺时启动阶段 fail-closed 拒绝。
    pub fn from_config(
        kind: DataSinkKind,
        meta: ResourceMeta,
        otlp_endpoint: Option<&str>,
        jsonl_path: Option<&str>,
    ) -> io::Result<Self> {
        let sink = match kind {
            DataSinkKind::OtlpGrpc => {
                let ep = otlp_endpoint
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "otlp-grpc 数据出口必须配置 XDR_OTLP_ENDPOINT 或 XDR_SERVER",
                        )
                    })?;
                // 提前校验 URI 基本语法与 mTLS 三件套，避免带病运行到首次导出才发现
                let _: http::Uri = ep.parse().map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("无效的 OTLP/gRPC 地址 {ep:?}：{e}"),
                    )
                })?;
                let _ = HttpClient::from_env().map_err(io::Error::other)?;
                ExporterSink::OtlpGrpc {
                    endpoint: ep.to_string(),
                    client: None,
                }
            }
            DataSinkKind::OtlpHttp => {
                let ep = otlp_endpoint
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "otlp-http 数据出口必须配置 XDR_OTLP_ENDPOINT 或 XDR_SERVER",
                        )
                    })?;
                let url = normalize_otlp_http_url(ep)?;
                let client = HttpClient::from_env().map_err(io::Error::other)?;
                ExporterSink::OtlpHttp { url, client }
            }
            DataSinkKind::Jsonl => {
                let target = match jsonl_path.map(str::trim).filter(|s| !s.is_empty()) {
                    Some("-" | "stdout") => JsonlTarget::Stdout,
                    Some(path) => JsonlTarget::File(PathBuf::from(path)),
                    None => JsonlTarget::File(state_root().join("events.ocsf.jsonl")),
                };
                ExporterSink::Jsonl { target }
            }
        };
        Ok(Self { meta, sink })
    }

    #[cfg(test)]
    pub(crate) fn with_otlp_grpc_client(
        meta: ResourceMeta,
        endpoint: String,
        client: LogsServiceClient<tonic::transport::Channel>,
    ) -> Self {
        Self {
            meta,
            sink: ExporterSink::OtlpGrpc {
                endpoint,
                client: Some(client),
            },
        }
    }

    #[cfg(test)]
    pub(crate) fn with_otlp_http(
        meta: ResourceMeta,
        endpoint: &str,
        client: HttpClient,
    ) -> io::Result<Self> {
        Ok(Self {
            meta,
            sink: ExporterSink::OtlpHttp {
                url: normalize_otlp_http_url(endpoint)?,
                client,
            },
        })
    }

    #[cfg(test)]
    pub(crate) fn with_jsonl(meta: ResourceMeta, target: JsonlTarget) -> Self {
        Self {
            meta,
            sink: ExporterSink::Jsonl { target },
        }
    }

    pub fn set_agent_id(&mut self, agent_id: &str) {
        if !agent_id.is_empty() && self.meta.agent_id != agent_id {
            self.meta.agent_id = agent_id.to_string();
        }
    }

    /// 导出一个本地 Spool 批次；任何分块失败、部分拒收或落盘异常均返回 `Err`，绝不向 Spool 销账。
    pub async fn export_batch(&mut self, events: &[pb::AgentEvent]) -> io::Result<()> {
        match &mut self.sink {
            ExporterSink::OtlpGrpc { endpoint, client } => {
                if client.is_none() {
                    let channel = tokio::time::timeout(
                        Duration::from_secs(15),
                        xdr_proto::tls::connect(endpoint),
                    )
                    .await
                    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "OTLP/gRPC 连接超时"))?
                    .map_err(|e| io::Error::other(format!("OTLP/gRPC 连接失败：{e}")))?;
                    *client = Some(LogsServiceClient::new(channel));
                }
                for chunk in events.chunks(64) {
                    let body = xdr_proto::otlp::events_to_otlp_request(&self.meta, chunk);
                    let mut req = tonic::Request::new(body);
                    req.set_timeout(Duration::from_secs(30));
                    let cli = client.as_mut().expect("已建立 OTLP/gRPC 连接");
                    let resp = match tokio::time::timeout(Duration::from_secs(35), cli.export(req))
                        .await
                    {
                        Ok(Ok(r)) => r.into_inner(),
                        Ok(Err(status)) => {
                            *client = None;
                            return Err(io::Error::other(format!("OTLP/gRPC 导出失败：{status}")));
                        }
                        Err(_) => {
                            *client = None;
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "OTLP/gRPC 导出超时",
                            ));
                        }
                    };
                    check_otlp_partial_success(&resp, "OTLP/gRPC")?;
                }
                Ok(())
            }
            ExporterSink::OtlpHttp { url, client } => {
                for chunk in events.chunks(64) {
                    let body =
                        xdr_proto::otlp::events_to_otlp_request(&self.meta, chunk).encode_to_vec();
                    let resp = client
                        .post_bytes(url, "application/x-protobuf", body, Duration::from_secs(30))
                        .await
                        .map_err(|e| io::Error::other(format!("OTLP/HTTP 请求失败：{e}")))?;
                    if !(200..300).contains(&resp.status) {
                        return Err(io::Error::other(format!(
                            "OTLP/HTTP 返回非成功状态码 {}，保留原批次",
                            resp.status
                        )));
                    }
                    xdr_proto::otlp::verify_otlp_http_export_response(&resp.body)
                        .map_err(|e| io::Error::other(format!("OTLP/HTTP 响应校验失败：{e}")))?;
                }
                Ok(())
            }
            ExporterSink::Jsonl { target } => {
                let mut payload = String::new();
                for ev in events {
                    payload.push_str(&xdr_proto::otlp::event_to_ocsf_jsonl(&self.meta, ev));
                    payload.push('\n');
                }
                let target = target.clone();
                tokio::task::spawn_blocking(move || write_jsonl(&target, payload.as_bytes()))
                    .await
                    .map_err(io::Error::other)?
            }
        }
    }
}

/// 严格 OTLP 销账门控：`partial_success.rejected_log_records` 必须为 0，否则拒绝对 Spool 销账。
fn check_otlp_partial_success(resp: &ExportLogsServiceResponse, label: &str) -> io::Result<()> {
    let rejected = resp
        .partial_success
        .as_ref()
        .map_or(0, |p| p.rejected_log_records);
    if rejected != 0 {
        let msg = resp
            .partial_success
            .as_ref()
            .map(|p| p.error_message.as_str())
            .unwrap_or("");
        return Err(io::Error::other(format!(
            "{label} 接收端部分拒收 {rejected} 条记录（{msg}），保留本地批次等待重试"
        )));
    }
    Ok(())
}

/// 校验并规范化 OTLP/HTTP 地址：限定 `http`/`https` 与合法主机后委托共享
/// `xdr_proto::topology::normalize_otlp_http_url` 在空路径或 `"/"` 时自动补齐 `"/v1/logs"`。
pub fn normalize_otlp_http_url(endpoint: &str) -> io::Result<String> {
    let normalized = xdr_proto::topology::normalize_otlp_http_url(endpoint);
    let uri: http::Uri = normalized.parse().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("无效的 OTLP/HTTP URL {normalized:?}：{e}"),
        )
    })?;
    let scheme = uri.scheme_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("OTLP/HTTP URL 缺少协议头：{normalized:?}"),
        )
    })?;
    if scheme != "http" && scheme != "https" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("OTLP/HTTP URL 仅支持 http/https，收到：{scheme:?}"),
        ));
    }
    if uri.authority().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("OTLP/HTTP URL 缺少主机地址：{normalized:?}"),
        ));
    }
    Ok(normalized)
}

/// 拼接 `https-json` 控制面 REST 路径（去除 base 尾斜杠后拼接 `/v1/xdr/...`）。
pub fn join_control_path(base: &str, suffix: &str) -> String {
    let clean_base = base.trim().trim_end_matches('/');
    let clean_suffix = suffix.trim_start_matches('/');
    format!("{clean_base}/{clean_suffix}")
}

fn write_jsonl(target: &JsonlTarget, bytes: &[u8]) -> io::Result<()> {
    match target {
        JsonlTarget::Stdout => {
            let stdout = io::stdout();
            let mut handle = stdout.lock();
            handle.write_all(bytes)?;
            handle.flush()
        }
        JsonlTarget::File(path) => {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            reject_jsonl_symlink(path)?;
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            let mut file = opts.open(path)?;
            file.write_all(bytes)?;
            file.flush()?;
            file.sync_data()
        }
    }
}

fn reject_jsonl_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "JSONL 输出路径不能为符号链接或非普通文件",
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// 由 `agent_id` 确定性派生 `±10%` 抖动后的实际数据面零事件保活周期（`[0.9, 1.1] * base_secs`，防全网探针同步惊群）。
pub fn keepalive_effective_interval(base_secs: u64, agent_id: &str) -> Duration {
    let base_ms = u128::from(base_secs).saturating_mul(1000);
    let digest = Sha256::digest(agent_id.as_bytes());
    let sample = u64::from_le_bytes(digest[..8].try_into().expect("8 bytes"));
    let permille = 900 + u128::from(sample % 201); // 900..=1100 => ±10%
    let jittered_ms = ((base_ms * permille) / 1000).max(100) as u64;
    Duration::from_millis(jittered_ms)
}

/// 构造零安全事件期间定时上送的 OCSF `5001` 数据通路保活事件（供级联看门狗逐跳就地消纳，不占用 `xdr-spool` 高危保留区）。
pub fn build_keepalive_event(agent_id: &str, keepalive_interval_secs: u64) -> pb::AgentEvent {
    let ts_unix_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64;
    let mut attributes = HashMap::with_capacity(2);
    attributes.insert("xdr.keepalive".to_string(), "true".to_string());
    attributes.insert("xdr.event_kind".to_string(), "keepalive".to_string());
    let raw_json = serde_json::json!({
        "class_uid": 5001,
        "activity_id": 2,
        "keepalive": true,
        "keepalive_interval_secs": keepalive_interval_secs,
    })
    .to_string();
    pb::AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns,
        class_uid: 5001,
        activity_id: 2,
        priority: pb::EventPriority::Standard as i32,
        raw_json,
        attributes,
        ..Default::default()
    }
}

/// 持续数据面补传与零事件保活循环：独立于控制面连接，遇到瞬时 OTLP/磁盘错误时保留 Spool 批次并按指数退避重试；
/// 当数据通路连续空闲达到 `keepalive_effective_interval(keepalive_interval_secs, agent_id)` 时主动发送一条 OCSF `5001` 保活事件。
pub async fn upload(
    queue: &Queue,
    exporter: &mut DataExporter,
    agent_id: &str,
    keepalive_interval_secs: u64,
) {
    let mut backoff = Duration::from_secs(1);
    let effective_keepalive = keepalive_effective_interval(keepalive_interval_secs, agent_id);
    let mut last_emitted = tokio::time::Instant::now();
    loop {
        match send_front(queue, exporter, agent_id).await {
            Ok(true) => {
                backoff = Duration::from_secs(1);
                last_emitted = tokio::time::Instant::now();
                queue.health.touch_data_event();
            }
            Ok(false) => {
                let idle_ms =
                    crate::status_proto::now_ms().saturating_sub(queue.health.last_data_event_ms());
                if last_emitted.elapsed() >= effective_keepalive
                    && u128::from(idle_ms) >= effective_keepalive.as_millis()
                {
                    let ev = build_keepalive_event(agent_id, keepalive_interval_secs);
                    exporter.set_agent_id(agent_id);
                    match exporter.export_batch(std::slice::from_ref(&ev)).await {
                        Ok(()) => {
                            backoff = Duration::from_secs(1);
                            last_emitted = tokio::time::Instant::now();
                            queue.health.touch_data_event();
                        }
                        Err(err) => {
                            eprintln!(
                                "零事件保活记录导出失败，{} 秒后重试：{err}",
                                backoff.as_secs()
                            );
                            tokio::time::sleep(backoff).await;
                            backoff = (backoff * 2).min(Duration::from_secs(15));
                            continue;
                        }
                    }
                } else {
                    backoff = Duration::from_secs(1);
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Err(err) => {
                eprintln!(
                    "事件导出失败，本地缓存保留，{} 秒后重试：{err}",
                    backoff.as_secs()
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(15));
            }
        }
    }
}

/// 排空当前已落盘的全部批次；遇到任何导出失败立即返回 `Err` 且保留未确认批次。
pub async fn flush(queue: &Queue, exporter: &mut DataExporter, agent_id: &str) -> io::Result<()> {
    while send_front(queue, exporter, agent_id).await? {}
    Ok(())
}

async fn send_front(
    queue: &Queue,
    exporter: &mut DataExporter,
    agent_id: &str,
) -> io::Result<bool> {
    let Some(batch) = access(queue, |spool| spool.front()).await? else {
        return Ok(false);
    };
    if batch.events.iter().any(|event| event.agent_id != agent_id) {
        return Err(io::Error::other(
            "缓存身份与当前注册不一致，停止补传，保留原证据",
        ));
    }
    let sequence = batch.sequence;
    exporter.set_agent_id(agent_id);
    exporter.export_batch(&batch.events).await?;
    let received = batch.events.len() as u64;
    access(queue, move |spool| spool.acknowledge(sequence, received)).await?;
    Ok(true)
}

/// gRPC 模式逐条补传持久化指令回执，单条失败不挡后面的；返回遇到的第一个暂时性错误
pub async fn upload_receipts_once(
    client: &mut AgentServiceClient<tonic::transport::Channel>,
    queue: &Queue,
    agent: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let id = agent.to_owned();
    let (pending_res, quarantined_foreign) = access(queue, move |s| {
        let _fs_guard = crate::policy::acquire_self_defense_fs_read();
        let before = s.receipts.stats().pending;
        let res = s.receipts.pending(&id);
        let moved = s.receipts.stats().pending != before;
        Ok((res, moved))
    })
    .await?;
    if quarantined_foreign {
        crate::policy::refresh_loaded_self_defense_inodes_async().await;
    }
    let pending = pending_res?;
    let mut first: Option<Box<dyn std::error::Error + Send + Sync>> = None;
    let mut dirty = false;
    for result in pending {
        let command = result.command_id.clone();
        let id = agent.to_owned();
        let sent = tokio::time::timeout(
            Duration::from_secs(15),
            client.report_command_result(result),
        )
        .await;
        let outcome: Result<(), Box<dyn std::error::Error + Send + Sync>> = match sent {
            Ok(Ok(ack)) if ack.get_ref().command_id == command => {
                let res = access(queue, move |s| {
                    let _fs_guard = crate::policy::acquire_self_defense_fs_read();
                    s.receipts.acknowledge(&id, &command)
                })
                .await;
                if res.is_ok() {
                    dirty = true;
                }
                res.map_err(Into::into)
            }
            Ok(Ok(_)) => Err(io::Error::other("服务端确认的指令不匹配，保留回执").into()),
            // 未实现独立回执接口的精简控制面：结果已顺着指令流回过一份，本地记录不再重传
            Ok(Err(status)) if status.code() == tonic::Code::Unimplemented => {
                let res = access(queue, move |s| {
                    let _fs_guard = crate::policy::acquire_self_defense_fs_read();
                    s.receipts.acknowledge(&id, &command)
                })
                .await;
                if res.is_ok() {
                    dirty = true;
                }
                res.map_err(Into::into)
            }
            Ok(Err(status)) if receipt_rejected(status.code()) => {
                eprintln!(
                    "服务端拒收回执 {command}（{}），移入隔离区",
                    status.message()
                );
                let res = access(queue, move |s| {
                    let _fs_guard = crate::policy::acquire_self_defense_fs_read();
                    s.receipts.reject(&id, &command)
                })
                .await;
                if res.is_ok() {
                    dirty = true;
                }
                res.map_err(Into::into)
            }
            Ok(Err(status)) => Err(status.into()),
            Err(elapsed) => Err(elapsed.into()),
        };
        if let Err(err) = outcome {
            first.get_or_insert(err);
        }
    }
    if dirty {
        crate::policy::refresh_loaded_self_defense_inodes_async().await;
    }
    first.map_or(Ok(()), Err)
}

/// `https-json` 模式批量补传持久化 OpenC2 指令回执（`POST <control_endpoint>/v1/xdr/receipts`）。
/// 按服务端返回的 `acked_command_ids` 销账删除、按 `rejected_command_ids` 移入隔离区，
/// 未出现在两列表中的回执留在本地持久队列等待下次重试。
pub async fn upload_receipts_http_once(
    client: &HttpClient,
    control_endpoint: &str,
    queue: &Queue,
    agent: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let id = agent.to_owned();
    let (pending_res, quarantined_foreign) = access(queue, move |s| {
        let _fs_guard = crate::policy::acquire_self_defense_fs_read();
        let before = s.receipts.stats().pending;
        let res = s.receipts.pending(&id);
        let moved = s.receipts.stats().pending != before;
        Ok((res, moved))
    })
    .await?;
    if quarantined_foreign {
        crate::policy::refresh_loaded_self_defense_inodes_async().await;
    }
    let pending = pending_res?;
    if pending.is_empty() {
        return Ok(());
    }

    let sent_ids: BTreeSet<String> = pending.iter().map(|r| r.command_id.clone()).collect();
    let req_body = HttpReceiptsRequest {
        agent_id: agent.to_string(),
        receipts: pending.iter().map(OpenC2Receipt::from_pb_result).collect(),
    };
    let encoded = serde_json::to_vec(&req_body)?;
    let url = join_control_path(control_endpoint, "/v1/xdr/receipts");
    let resp = client
        .post_bytes(&url, "application/json", encoded, Duration::from_secs(15))
        .await
        .map_err(io::Error::other)?;
    if !(200..300).contains(&resp.status) {
        return Err(io::Error::other(format!(
            "HTTPS-JSON 回执上报返回状态码 {}，保留回执等待重试",
            resp.status
        ))
        .into());
    }
    let ack: HttpReceiptsResponse = serde_json::from_slice(&resp.body)?;

    let mut settled = BTreeSet::new();
    let mut dirty = false;
    let mut settle_err: Option<io::Error> = None;
    for cmd_id in ack.acked_command_ids {
        if sent_ids.contains(&cmd_id) && settled.insert(cmd_id.clone()) {
            let id = agent.to_owned();
            let cid = cmd_id.clone();
            match access(queue, move |s| {
                let _fs_guard = crate::policy::acquire_self_defense_fs_read();
                s.receipts.acknowledge(&id, &cid)
            })
            .await
            {
                Ok(()) => dirty = true,
                Err(err) => {
                    settle_err = Some(err);
                    break;
                }
            }
        }
    }
    if settle_err.is_none() {
        for cmd_id in ack.rejected_command_ids {
            if sent_ids.contains(&cmd_id) && settled.insert(cmd_id.clone()) {
                eprintln!("HTTPS-JSON 控制面拒收回执 {cmd_id}，移入隔离区");
                let id = agent.to_owned();
                let cid = cmd_id.clone();
                match access(queue, move |s| {
                    let _fs_guard = crate::policy::acquire_self_defense_fs_read();
                    s.receipts.reject(&id, &cid)
                })
                .await
                {
                    Ok(()) => dirty = true,
                    Err(err) => {
                        settle_err = Some(err);
                        break;
                    }
                }
            }
        }
    }
    if dirty {
        crate::policy::refresh_loaded_self_defense_inodes_async().await;
    }
    if let Some(err) = settle_err {
        return Err(err.into());
    }

    if settled.len() < sent_ids.len() {
        return Err(io::Error::other(format!(
            "部分回执未获控制面确认（已处理 {}/{}），保留未确认回执待重试",
            settled.len(),
            sent_ids.len()
        ))
        .into());
    }
    Ok(())
}

/// server 确定性拒收：指令不存在、不属于本机、内容不合法。重传不会改变结果
fn receipt_rejected(code: tonic::Code) -> bool {
    matches!(
        code,
        tonic::Code::NotFound | tonic::Code::PermissionDenied | tonic::Code::InvalidArgument
    )
}

pub async fn upload_receipts(
    mut client: AgentServiceClient<tonic::transport::Channel>,
    queue: Queue,
    agent: String,
) {
    loop {
        if let Err(error) = upload_receipts_once(&mut client, &queue, &agent).await {
            eprintln!("回执上报失败，保留结果等待重传: {error}");
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use pb::otel::collector::logs::v1::logs_service_server::{LogsService, LogsServiceServer};
    use pb::otel::collector::logs::v1::{ExportLogsPartialSuccess, ExportLogsServiceRequest};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::ReceiverStream;
    use tonic::{Request, Response, Status};

    fn test_meta(agent_id: &str) -> ResourceMeta {
        ResourceMeta {
            agent_id: agent_id.into(),
            hostname: "test-host".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            service_name: "xdr-agent".into(),
            service_version: "0.1.0".into(),
            upstream_mode: "direct".into(),
            probe_layer: "host".into(),
            extra_attributes: Vec::new(),
        }
    }

    #[test]
    fn normalizes_otlp_http_urls_preserving_custom_paths_and_queries() {
        assert_eq!(
            normalize_otlp_http_url("http://127.0.0.1:4318").unwrap(),
            "http://127.0.0.1:4318/v1/logs"
        );
        assert_eq!(
            normalize_otlp_http_url("http://127.0.0.1:4318/").unwrap(),
            "http://127.0.0.1:4318/v1/logs"
        );
        assert_eq!(
            normalize_otlp_http_url("https://otel.example.com:4318/?tenant=a").unwrap(),
            "https://otel.example.com:4318/v1/logs?tenant=a"
        );
        assert_eq!(
            normalize_otlp_http_url("https://otel.example.com/custom/ingest/logs").unwrap(),
            "https://otel.example.com/custom/ingest/logs"
        );
        assert!(normalize_otlp_http_url("ftp://otel.example.com:4318").is_err());
        assert!(normalize_otlp_http_url("not-a-url").is_err());
    }

    #[tokio::test]
    async fn offline_shutdown_flushes_accepted_events_and_prioritizes_critical() {
        let dir = std::env::temp_dir().join(format!("xdr-collect-test-{}", uuid::Uuid::new_v4()));
        let queue = Queue::new(
            Spool::open(&dir, 8 << 20).unwrap(),
            crate::health::Health::new(),
        );
        let (tx, rx) = crate::priority::channel();
        let (stop, stopping) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(collect(queue.clone(), rx, stopping));

        let low_ev = pb::AgentEvent {
            agent_id: "identity".into(),
            class_uid: 4001,
            raw_json: "{}".into(),
            ..Default::default()
        };
        let crit_ev = pb::AgentEvent {
            agent_id: "identity".into(),
            class_uid: 3002,
            raw_json: "{}".into(),
            ..Default::default()
        };
        tx.normal.send(low_ev).await.unwrap();
        tx.critical.send(crit_ev).await.unwrap();
        drop(tx);

        crate::drain_collection(
            Some(crate::Collection {
                task,
                stop: Some(stop),
                config_json: String::new(),
                config_version: 0,
            }),
            Duration::from_secs(3),
        )
        .await
        .unwrap();

        drop(queue);
        let queue = Queue::new(
            Spool::open(&dir, 8 << 20).unwrap(),
            crate::health::Health::new(),
        );
        let mut recovered = Vec::new();
        {
            let mut spool = queue.spool.lock().unwrap();
            while let Some(batch) = spool.front().unwrap() {
                let count = batch.events.len() as u64;
                recovered.extend(batch.events);
                spool.acknowledge(batch.sequence, count).unwrap();
            }
        }
        assert_eq!(recovered.len(), 2);
        assert_eq!(
            recovered[0].class_uid, 3002,
            "Critical 通道应由 biased select 优先消费"
        );
        assert_eq!(recovered[0].priority, pb::EventPriority::Critical as i32);
        assert_eq!(recovered[1].priority, pb::EventPriority::Low as i32);
        drop(queue);
        std::fs::remove_dir_all(dir).unwrap();
    }

    struct MockOtlpGrpc {
        fail_second_with_partial: bool,
        calls: Arc<AtomicUsize>,
        received_requests: Arc<Mutex<Vec<ExportLogsServiceRequest>>>,
    }

    #[tonic::async_trait]
    impl LogsService for MockOtlpGrpc {
        async fn export(
            &self,
            request: Request<ExportLogsServiceRequest>,
        ) -> Result<Response<ExportLogsServiceResponse>, Status> {
            let req = request.into_inner();
            self.received_requests.lock().unwrap().push(req);
            if self.calls.fetch_add(1, Ordering::SeqCst) == 1 {
                if self.fail_second_with_partial {
                    return Ok(Response::new(ExportLogsServiceResponse {
                        partial_success: Some(ExportLogsPartialSuccess {
                            rejected_log_records: 1,
                            error_message: "simulated partial drop".into(),
                        }),
                    }));
                }
                return Err(Status::unavailable("simulated transport loss"));
            }
            Ok(Response::new(ExportLogsServiceResponse {
                partial_success: None,
            }))
        }
    }

    async fn run_otlp_grpc_replay_test(partial_reject: bool) {
        let dir = std::env::temp_dir().join(format!("xdr-otlp-grpc-test-{}", uuid::Uuid::new_v4()));
        let queue = Queue::new(
            Spool::open(&dir, 8 << 20).unwrap(),
            crate::health::Health::new(),
        );
        let events: Vec<_> = (0..130)
            .map(|i| pb::AgentEvent {
                agent_id: "identity".into(),
                ts_unix_ns: 1_700_000_000_000_000_000 + i,
                class_uid: 1007,
                activity_id: 1,
                priority: pb::EventPriority::Critical as i32,
                raw_json: format!(r#"{{"class_uid":1007,"seq":{i}}}"#),
                ..Default::default()
            })
            .collect();
        queue.spool.lock().unwrap().append(events).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel(4);
        let accept = tokio::spawn(async move {
            loop {
                if tx
                    .send(listener.accept().await.map(|(stream, _)| stream))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let received = Arc::new(Mutex::new(Vec::new()));
        let server = tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(LogsServiceServer::new(MockOtlpGrpc {
                    fail_second_with_partial: partial_reject,
                    calls: Arc::new(AtomicUsize::new(0)),
                    received_requests: received.clone(),
                }))
                .serve_with_incoming(ReceiverStream::new(rx)),
        );
        let endpoint = format!("http://{addr}");
        let cli = LogsServiceClient::connect(endpoint.clone()).await.unwrap();
        let mut exporter =
            DataExporter::with_otlp_grpc_client(test_meta("identity"), endpoint.clone(), cli);

        // 第 2 分块触发部分拒收或传输失败 -> 必须报错并保留整批 Spool 文件
        assert!(flush(&queue, &mut exporter, "identity").await.is_err());
        assert_eq!(
            queue.spool.lock().unwrap().batches(),
            1,
            "OTLP/gRPC 失败或 partial_success.rejected_log_records > 0 时绝不能销账"
        );
        drop(queue);

        // 重启后重新打开 Spool 再次 flush -> 全部 3 分块（64+64+2）零拒收成功销账
        let queue = Queue::new(
            Spool::open(&dir, 8 << 20).unwrap(),
            crate::health::Health::new(),
        );
        let cli2 = LogsServiceClient::connect(endpoint.clone()).await.unwrap();
        let mut exporter2 =
            DataExporter::with_otlp_grpc_client(test_meta("identity"), endpoint, cli2);
        flush(&queue, &mut exporter2, "identity").await.unwrap();
        assert_eq!(queue.spool.lock().unwrap().batches(), 0);

        let reqs = received.lock().unwrap();
        let chunk_lens: Vec<usize> = reqs
            .iter()
            .map(|r| r.resource_logs[0].scope_logs[0].log_records.len())
            .collect();
        assert_eq!(chunk_lens, vec![64, 64, 64, 64, 2]);
        let first_rec = &reqs[0].resource_logs[0].scope_logs[0].log_records[0];
        assert_eq!(first_rec.event_name, "ocsf.1007");
        assert!(
            first_rec
                .attributes
                .iter()
                .any(|kv| kv.key == "ocsf.class_uid")
        );

        server.abort();
        accept.abort();
        drop(queue);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn otlp_grpc_retains_batch_on_transport_error_and_replays() {
        run_otlp_grpc_replay_test(false).await;
    }

    #[tokio::test]
    async fn otlp_grpc_retains_batch_on_partial_rejection() {
        run_otlp_grpc_replay_test(true).await;
    }

    #[tokio::test]
    async fn otlp_http_decodes_protobuf_and_retains_batch_on_partial_rejection() {
        let dir = std::env::temp_dir().join(format!("xdr-otlp-http-test-{}", uuid::Uuid::new_v4()));
        let queue = Queue::new(
            Spool::open(&dir, 8 << 20).unwrap(),
            crate::health::Health::new(),
        );
        let events = vec![
            pb::AgentEvent {
                agent_id: "agent-http".into(),
                ts_unix_ns: 1_700_000_000_000_000_000,
                class_uid: 5001,
                activity_id: 2,
                priority: pb::EventPriority::Standard as i32,
                raw_json: r#"{"activity_id":2,"keys":[]}"#.into(),
                ..Default::default()
            },
            pb::AgentEvent {
                agent_id: "agent-http".into(),
                ts_unix_ns: 1_700_000_000_000_000_001,
                class_uid: 1007,
                activity_id: 1,
                priority: pb::EventPriority::Critical as i32,
                raw_json: r#"{"class_uid":1007}"#.into(),
                ..Default::default()
            },
        ];
        queue.spool.lock().unwrap().append(events).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let call_count = Arc::new(AtomicUsize::new(0));
        let seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_records = Arc::new(Mutex::new(Vec::<usize>::new()));

        let srv_calls = call_count.clone();
        let srv_paths = seen_paths.clone();
        let srv_records = seen_records.clone();
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (tcp, _) = listener.accept().await.unwrap();
                let io = TokioIo::new(tcp);
                let srv_calls = srv_calls.clone();
                let srv_paths = srv_paths.clone();
                let srv_records = srv_records.clone();
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                            let srv_calls = srv_calls.clone();
                            let srv_paths = srv_paths.clone();
                            let srv_records = srv_records.clone();
                            async move {
                                srv_paths.lock().unwrap().push(req.uri().path().to_string());
                                let ct = req
                                    .headers()
                                    .get(http::header::CONTENT_TYPE)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_string();
                                assert_eq!(ct, "application/x-protobuf");
                                let raw = req.collect().await.unwrap().to_bytes();
                                let decoded = ExportLogsServiceRequest::decode(raw.as_ref())
                                    .expect("OTLP/HTTP 请求必须为合法 Protobuf");
                                let n = decoded.resource_logs[0].scope_logs[0].log_records.len();
                                srv_records.lock().unwrap().push(n);

                                let resp_bytes = match srv_calls.fetch_add(1, Ordering::SeqCst) {
                                    0 => {
                                        // 第 1 次返回 Protobuf partial_success.rejected_log_records = 1
                                        ExportLogsServiceResponse {
                                            partial_success: Some(ExportLogsPartialSuccess {
                                                rejected_log_records: 1,
                                                error_message: "bad record".into(),
                                            }),
                                        }
                                        .encode_to_vec()
                                    }
                                    1 => {
                                        // 第 2 次返回 OTLP JSON partialSuccess.rejectedLogRecords = 1
                                        br#"{"partialSuccess":{"rejectedLogRecords":1,"errorMessage":"json drop"}}"#
                                            .to_vec()
                                    }
                                    _ => {
                                        // 第 3 次返回空响应体（等同 0 拒收）
                                        Vec::new()
                                    }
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

        let http_cli = HttpClient::with_pem_files(None, None, None).unwrap();
        let mut exporter = DataExporter::with_otlp_http(
            test_meta("agent-http"),
            &format!("http://{addr}"),
            http_cli,
        )
        .unwrap();

        // 第 1 次（Protobuf 拒收）与第 2 次（JSON 拒收）均必须报错且 Spool 保持未销账
        assert!(flush(&queue, &mut exporter, "agent-http").await.is_err());
        assert_eq!(queue.spool.lock().unwrap().batches(), 1);
        assert!(flush(&queue, &mut exporter, "agent-http").await.is_err());
        assert_eq!(queue.spool.lock().unwrap().batches(), 1);

        // 第 3 次成功并清空 Spool
        flush(&queue, &mut exporter, "agent-http").await.unwrap();
        assert_eq!(queue.spool.lock().unwrap().batches(), 0);
        assert_eq!(
            *seen_paths.lock().unwrap(),
            vec!["/v1/logs", "/v1/logs", "/v1/logs"]
        );
        assert_eq!(*seen_records.lock().unwrap(), vec![2, 2, 2]);

        server.await.unwrap();
        drop(queue);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn jsonl_exporter_writes_ocsf_lines_syncs_and_acks_spool() {
        let dir = std::env::temp_dir().join(format!("xdr-jsonl-test-{}", uuid::Uuid::new_v4()));
        let spool_dir = dir.join("spool");
        let out_file = dir.join("events.ocsf.jsonl");
        let queue = Queue::new(
            Spool::open(&spool_dir, 8 << 20).unwrap(),
            crate::health::Health::new(),
        );
        queue
            .spool
            .lock()
            .unwrap()
            .append(vec![
                pb::AgentEvent {
                    agent_id: "agent-jsonl".into(),
                    ts_unix_ns: 1_700_000_000_000_000_000,
                    class_uid: 1007,
                    activity_id: 1,
                    priority: pb::EventPriority::Critical as i32,
                    raw_json: r#"{"class_uid":1007,"process":{"name":"bash"}}"#.into(),
                    ..Default::default()
                },
                pb::AgentEvent {
                    agent_id: "agent-jsonl".into(),
                    ts_unix_ns: 1_700_000_001_000_000_000,
                    class_uid: 5001,
                    activity_id: 2,
                    priority: pb::EventPriority::Standard as i32,
                    raw_json: r#"{"activity_id":2,"keys":[]}"#.into(),
                    ..Default::default()
                },
            ])
            .unwrap();

        let mut exporter = DataExporter::with_jsonl(
            test_meta("agent-jsonl"),
            JsonlTarget::File(out_file.clone()),
        );
        flush(&queue, &mut exporter, "agent-jsonl").await.unwrap();
        assert_eq!(queue.spool.lock().unwrap().batches(), 0);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&out_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let content = fs::read_to_string(&out_file).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);
        let l0: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        let l1: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(l0["class_uid"], 1007);
        assert_eq!(l0["xdr"]["priority"], "critical");
        assert_eq!(l1["class_uid"], 5001);
        assert_eq!(l1["xdr"]["priority"], "standard");

        drop(queue);
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn http_receipts_ack_reject_and_retain_unsettled() {
        let dir = std::env::temp_dir().join(format!("xdr-http-rcpt-test-{}", uuid::Uuid::new_v4()));
        let queue = Queue::new(
            Spool::open(&dir, 8 << 20).unwrap(),
            crate::health::Health::new(),
        );
        let agent = uuid::Uuid::new_v4().to_string();
        let c_ack = uuid::Uuid::new_v4().to_string();
        let c_rej = uuid::Uuid::new_v4().to_string();
        let c_retry = uuid::Uuid::new_v4().to_string();
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            + 3600;

        {
            let mut s = queue.spool.lock().unwrap();
            for cid in [&c_ack, &c_rej, &c_retry] {
                assert!(s.receipts.reserve(&agent, cid, exp).unwrap());
                s.receipts
                    .finish(pb::CommandResult {
                        agent_id: agent.clone(),
                        command_id: cid.clone(),
                        status: pb::command_result::Status::Succeeded as i32,
                        detail: "done".into(),
                        ..Default::default()
                    })
                    .unwrap();
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let c_ack_s = c_ack.clone();
        let c_rej_s = c_rej.clone();
        let c_retry_s = c_retry.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let srv_calls = calls.clone();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                let io = TokioIo::new(tcp);
                let c_ack_s = c_ack_s.clone();
                let c_rej_s = c_rej_s.clone();
                let c_retry_s = c_retry_s.clone();
                let srv_calls = srv_calls.clone();
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                            let c_ack_s = c_ack_s.clone();
                            let c_rej_s = c_rej_s.clone();
                            let c_retry_s = c_retry_s.clone();
                            let srv_calls = srv_calls.clone();
                            async move {
                                assert_eq!(req.uri().path(), "/v1/xdr/receipts");
                                let raw = req.collect().await.unwrap().to_bytes();
                                let body: HttpReceiptsRequest =
                                    serde_json::from_slice(&raw).unwrap();
                                let resp = if srv_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                                    assert_eq!(body.receipts.len(), 3);
                                    HttpReceiptsResponse {
                                        acked_command_ids: vec![c_ack_s],
                                        rejected_command_ids: vec![c_rej_s],
                                    }
                                } else {
                                    assert_eq!(body.receipts.len(), 1);
                                    assert_eq!(body.receipts[0].command_id, c_retry_s);
                                    HttpReceiptsResponse {
                                        acked_command_ids: vec![c_retry_s],
                                        rejected_command_ids: vec![],
                                    }
                                };
                                Ok::<_, hyper::Error>(
                                    hyper::Response::builder()
                                        .status(200)
                                        .body(Full::new(Bytes::from(
                                            serde_json::to_vec(&resp).unwrap(),
                                        )))
                                        .unwrap(),
                                )
                            }
                        }),
                    )
                    .await;
            }
        });

        let client = HttpClient::with_pem_files(None, None, None).unwrap();
        let base = format!("http://{addr}");
        // 第 1 次：1 条 ack、1 条 reject、1 条未确认 -> 返回 Err 且仅留未确认的那条
        assert!(
            upload_receipts_http_once(&client, &base, &queue, &agent)
                .await
                .is_err()
        );
        let remaining = queue
            .spool
            .lock()
            .unwrap()
            .receipts
            .pending(&agent)
            .unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].command_id, c_retry);

        // 第 2 次补传确认最后一条
        upload_receipts_http_once(&client, &base, &queue, &agent)
            .await
            .unwrap();
        assert!(
            queue
                .spool
                .lock()
                .unwrap()
                .receipts
                .pending(&agent)
                .unwrap()
                .is_empty()
        );

        server.await.unwrap();
        drop(queue);
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn mixed_batch_splits_and_preserves_critical_events_in_15_percent_reserve() {
        let dir = std::env::temp_dir().join(format!("xdr-reserve-split-{}", uuid::Uuid::new_v4()));
        // 最小合法容量 4 MiB（85% 常规水线 = 3,565,158 字节，最后 15% = 629,146 字节专供纯 Critical）
        let limit: u64 = 4 * 1024 * 1024;
        let queue = Queue::new(
            Spool::open(&dir, limit).unwrap(),
            crate::health::Health::new(),
        );

        // 构造不可压缩确定性伪随机载荷填充至接近/超过 85% 常规水线
        let uncompressible = |seed: u64, len: usize| -> String {
            let mut st = seed | 1;
            let mut s = String::with_capacity(len);
            for _ in 0..len {
                st ^= st << 13;
                st ^= st >> 7;
                st ^= st << 17;
                s.push(char::from(b'!' + (st >> 33) as u8 % 94));
            }
            s
        };

        let normal_ceiling = (limit / 100) * 85 + (limit % 100) * 85 / 100;
        let mut filler_idx = 0u64;
        loop {
            let cur = queue.spool.lock().unwrap().bytes();
            if cur + 140_000 > normal_ceiling {
                break;
            }
            filler_idx += 1;
            let ev = pb::AgentEvent {
                agent_id: "agent-rsv".into(),
                class_uid: 1001,
                priority: pb::EventPriority::Standard as i32,
                raw_json: format!(r#"{{"blob":"{}"}}"#, uncompressible(filler_idx, 120_000)),
                ..Default::default()
            };
            let ok = queue
                .spool
                .lock()
                .unwrap()
                .append_with_priority(vec![ev], false);
            if ok.is_err() {
                break;
            }
        }

        // 此时再推入总大小跨越 85% 水线的混合批次（含 2 条 Standard/Low 与 2 条 Critical）：
        // 非高危事件应因超 85% 水线被剥离并计入 dropped_by_priority，而 2 条 Critical 必须成功落入 15% 预留区！
        let mut mixed = vec![
            pb::AgentEvent {
                agent_id: "agent-rsv".into(),
                class_uid: 1001,
                priority: pb::EventPriority::Standard as i32,
                raw_json: format!(
                    r#"{{"kind":"std","blob":"{}"}}"#,
                    uncompressible(9001, 150_000)
                ),
                ..Default::default()
            },
            pb::AgentEvent {
                agent_id: "agent-rsv".into(),
                class_uid: 4001,
                priority: pb::EventPriority::Low as i32,
                raw_json: format!(
                    r#"{{"kind":"low","blob":"{}"}}"#,
                    uncompressible(9002, 150_000)
                ),
                ..Default::default()
            },
            pb::AgentEvent {
                agent_id: "agent-rsv".into(),
                class_uid: 3002,
                priority: pb::EventPriority::Critical as i32,
                raw_json: r#"{"kind":"crit-1","event_id":1102}"#.into(),
                ..Default::default()
            },
            pb::AgentEvent {
                agent_id: "agent-rsv".into(),
                class_uid: 1007,
                activity_id: 1,
                priority: pb::EventPriority::Critical as i32,
                raw_json: r#"{"kind":"crit-2","activity_id":1}"#.into(),
                ..Default::default()
            },
        ];

        persist(&queue, &mut mixed).await.unwrap();
        assert!(mixed.is_empty());

        let drops = queue.health.dropped_by_priority();
        assert_eq!(drops.critical, 0, "15% 预留区未满时 Critical 绝不能丢失");
        assert_eq!(
            drops.standard, 1,
            "超 85% 水线的 Standard 事件应被丢弃并记账"
        );
        assert_eq!(drops.low, 1, "超 85% 水线的 Low 事件应被丢弃并记账");

        // 排空核实 2 条 Critical 事件均已持久化在 Spool 中
        let mut all_events = Vec::new();
        {
            let mut s = queue.spool.lock().unwrap();
            while let Some(b) = s.front().unwrap() {
                let n = b.events.len() as u64;
                all_events.extend(b.events);
                s.acknowledge(b.sequence, n).unwrap();
            }
        }
        assert!(
            all_events.iter().any(|e| e.raw_json.contains("crit-1")),
            "crit-1 必须在 15% 预留区中完整保留"
        );
        assert!(
            all_events.iter().any(|e| e.raw_json.contains("crit-2")),
            "crit-2 必须在 15% 预留区中完整保留"
        );

        drop(queue);
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn keepalive_emits_ocsf_5001_with_attributes_and_deterministic_jitter_when_idle() {
        let aid = "11111111-2222-4333-8444-555555555555";
        let d1 = keepalive_effective_interval(1800, aid);
        let d2 = keepalive_effective_interval(1800, aid);
        assert_eq!(d1, d2, "同一 agent_id 的保活抖动必须确定性一致");
        assert!(
            (Duration::from_secs(1620)..=Duration::from_secs(1980)).contains(&d1),
            "1800s 保活抖动必须严格落在 ±10% [1620s, 1980s] 区间内，实测 {:?}",
            d1
        );

        let ev = build_keepalive_event(aid, 1800);
        assert_eq!(ev.class_uid, 5001);
        assert_eq!(ev.activity_id, 2);
        assert_eq!(
            ev.attributes.get("xdr.keepalive").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            ev.attributes.get("xdr.event_kind").map(String::as_str),
            Some("keepalive")
        );

        // 验证映射至 OTLP LogRecord 与 OCSF JSONL 时保活属性完整保留
        let meta = test_meta(aid);
        let otlp = xdr_proto::events_to_otlp_request(&meta, std::slice::from_ref(&ev));
        let rec = &otlp.resource_logs[0].scope_logs[0].log_records[0];
        assert!(rec.attributes.iter().any(|kv| kv.key == "xdr.keepalive"));
        assert!(rec.attributes.iter().any(|kv| kv.key == "xdr.event_kind"));

        // 零业务事件运行 upload(keepalive_interval_secs = 1) 应在 ~1.1s 内自动写出一条 OCSF 5001 保活事件
        let dir = std::env::temp_dir().join(format!("xdr-keepalive-{}", uuid::Uuid::new_v4()));
        let spool_dir = dir.join("spool");
        let out_file = dir.join("keepalive.jsonl");
        let queue = Queue::new(
            Spool::open(&spool_dir, 4 << 20).unwrap(),
            crate::health::Health::new(),
        );
        let mut exporter = DataExporter::with_jsonl(meta, JsonlTarget::File(out_file.clone()));
        let q_run = queue.clone();
        let aid_s = aid.to_string();
        let handle = tokio::spawn(async move {
            upload(&q_run, &mut exporter, &aid_s, 1).await;
        });

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if let Ok(content) = fs::read_to_string(&out_file)
                    && !content.trim().is_empty()
                {
                    let parsed: serde_json::Value =
                        serde_json::from_str(content.lines().next().unwrap()).unwrap();
                    assert_eq!(parsed["class_uid"], 5001);
                    assert_eq!(parsed["xdr"]["attributes"]["xdr.keepalive"], "true");
                    assert_eq!(parsed["xdr"]["attributes"]["xdr.event_kind"], "keepalive");
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("零事件空闲超过保活周期后必须在数据面自动发送 OCSF 5001 保活事件");

        handle.abort();
        drop(queue);
        fs::remove_dir_all(dir).unwrap();
    }
}
