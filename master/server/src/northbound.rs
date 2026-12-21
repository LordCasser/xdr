//! Two-tier priority Northbound exporter (`otlp-grpc`, `otlp-http`, `jsonl`) backed by durable
//! `xdr-spool` for Protected events and volatile shed-first queuing for Sheddable `5020` rollups.
//!
//! Guarantees:
//! 1. **Protected Tier** (`OCSF 2005` Incidents, `Critical`, promoted causal subgraphs, `5001`/`5020`
//!    snapshots, `xdr.watchdog.*`): persisted in `xdr_spool::Spool` on upstream failure and acked ONLY
//!    when `rejected_log_records == 0`; woken immediately via `Notify` on `Critical`/`watchdog` events;
//! 2. **Sheddable Tier** (`xdr.rollup == "true"`): kept strictly in a bounded volatile ring; dropped
//!    first under upstream outage or backpressure so rollups NEVER consume Protected `xdr-spool` space!

use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use prost::Message;
use tokio::sync::{Mutex, Notify};
use xdr_proto::otlp::{
    ResourceMeta, event_to_ocsf_jsonl, events_to_otlp_request, verify_otlp_http_export_response,
};
use xdr_proto::pb;
use xdr_proto::pb::otel::collector::logs::v1::logs_service_client::LogsServiceClient;
use xdr_proto::topology::{DataSinkKind, normalize_otlp_http_url};
use xdr_spool::{Priority, Spool};

use crate::conduits::tls_util::{build_http_client, build_tonic_endpoint, ensure_private_dir};
use crate::config::{NorthboundConfig, UpstreamParentConfig};

/// Max events packed into a single OTLP export / spool batch (respecting `xdr-spool` 500-event cap).
const MAX_NORTHBOUND_BATCH: usize = 250;
/// Max serialized protobuf payload bytes packed into a single spool/export batch (`<= 3 MiB`,
/// staying safely below `xdr-spool` 4 MiB frame cap and OTLP 4 MiB wire cap; `REV-H23`).
const MAX_SPOOL_BATCH_BYTES: usize = 3 * 1024 * 1024;
/// Conservative per-event protobuf framing overhead inside `StoredBatch`.
const EVENT_FRAME_OVERHEAD_BYTES: usize = 16;

/// Observable counters for northbound delivery and rollup shedding.
#[derive(Default)]
pub struct NorthboundMetrics {
    pub protected_enqueued: AtomicU64,
    pub protected_exported: AtomicU64,
    pub protected_spooled: AtomicU64,
    pub protected_export_failures: AtomicU64,
    pub protected_dropped_overflow: AtomicU64,
    pub sheddable_enqueued: AtomicU64,
    pub sheddable_exported: AtomicU64,
    pub sheddable_dropped: AtomicU64,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct NorthboundMetricsSnapshot {
    pub protected_enqueued: u64,
    pub protected_exported: u64,
    pub protected_spooled: u64,
    pub protected_export_failures: u64,
    pub protected_dropped_overflow: u64,
    pub sheddable_enqueued: u64,
    pub sheddable_exported: u64,
    pub sheddable_dropped: u64,
    pub spool_batches: usize,
    pub spool_bytes: u64,
}

enum ExportTarget {
    OtlpGrpc {
        endpoint: String,
        ca: Option<crate::config::PemSource>,
        cert: Option<crate::config::PemSource>,
        key: Option<crate::config::PemSource>,
        /// Cached gRPC channel/client; cleared on transport error to force clean reconnect.
        cached_client: Box<Mutex<Option<LogsServiceClient<tonic::transport::Channel>>>>,
    },
    OtlpHttp {
        url: String,
        client: xdr_proto::http_client::HttpClient,
    },
    Jsonl {
        path: Option<std::path::PathBuf>,
    },
}

struct NorthboundInner {
    spool: Option<Spool>,
    protected_mem: VecDeque<pb::AgentEvent>,
    sheddable_mem: VecDeque<pb::AgentEvent>,
    recent_exported_protected: VecDeque<pb::AgentEvent>,
    upstream_healthy: bool,
}

/// Two-tier northbound exporter shared across correlator, filter pipeline, and cascade watchdog.
pub struct NorthboundExporter {
    meta: ResourceMeta,
    max_protected_mem: usize,
    max_sheddable: usize,
    flush_interval: Duration,
    target: ExportTarget,
    inner: Mutex<NorthboundInner>,
    /// Serializes outbound flush passes so concurrent callers cannot double-send or race spool ACKs,
    /// while leaving `enqueue_protected` / `enqueue_sheddable` completely unblocked by network I/O.
    flush_lock: Mutex<()>,
    notify_immediate: Arc<Notify>,
    pub metrics: NorthboundMetrics,
}

impl NorthboundExporter {
    /// Opens the Protected `xdr-spool` and constructs a `NorthboundExporter`.
    /// When `upstream_parent` is `Some`, routes Protected + Sheddable exports to the parent Master's
    /// OTLP receiver (so sub-Masters seamlessly forward upward through the cascade tree!).
    pub fn open(
        master_node_id: &str,
        data_dir: &Path,
        cfg: &NorthboundConfig,
        upstream_parent: Option<&UpstreamParentConfig>,
    ) -> Result<Arc<Self>, String> {
        let spool_dir = data_dir.join("northbound-spool");
        ensure_private_dir(&spool_dir)
            .map_err(|e| format!("failed to create northbound spool dir: {e}"))?;
        let spool = Spool::open(&spool_dir, cfg.spool_limit_bytes)
            .map_err(|e| format!("failed to open northbound xdr-spool: {e}"))?;

        let target = if let Some(parent) = upstream_parent {
            let sink_kind = DataSinkKind::parse(&parent.data_sink)?;
            match sink_kind {
                DataSinkKind::OtlpGrpc => ExportTarget::OtlpGrpc {
                    endpoint: parent.data_otlp_endpoint.clone(),
                    ca: parent.ca_pem.clone(),
                    cert: parent.client_cert_pem.clone(),
                    key: parent.client_key_pem.clone(),
                    cached_client: Box::new(Mutex::new(None)),
                },
                DataSinkKind::OtlpHttp => {
                    let client = build_http_client(
                        parent.ca_pem.as_ref(),
                        parent.client_cert_pem.as_ref(),
                        parent.client_key_pem.as_ref(),
                    )?;
                    let url = normalize_otlp_http_url(&parent.data_otlp_endpoint);
                    ExportTarget::OtlpHttp { url, client }
                }
                DataSinkKind::Jsonl => {
                    return Err("upstream_parent.data_sink cannot be jsonl".into());
                }
            }
        } else {
            match cfg.sink_kind()? {
                DataSinkKind::OtlpGrpc => {
                    let endpoint = cfg
                        .endpoint
                        .clone()
                        .ok_or_else(|| "northbound otlp-grpc requires endpoint".to_string())?;
                    ExportTarget::OtlpGrpc {
                        endpoint,
                        ca: cfg.ca_pem.clone(),
                        cert: cfg.client_cert_pem.clone(),
                        key: cfg.client_key_pem.clone(),
                        cached_client: Box::new(Mutex::new(None)),
                    }
                }
                DataSinkKind::OtlpHttp => {
                    let endpoint = cfg
                        .endpoint
                        .clone()
                        .ok_or_else(|| "northbound otlp-http requires endpoint".to_string())?;
                    let client = build_http_client(
                        cfg.ca_pem.as_ref(),
                        cfg.client_cert_pem.as_ref(),
                        cfg.client_key_pem.as_ref(),
                    )?;
                    ExportTarget::OtlpHttp {
                        url: normalize_otlp_http_url(&endpoint),
                        client,
                    }
                }
                DataSinkKind::Jsonl => ExportTarget::Jsonl {
                    path: cfg.jsonl_path.clone(),
                },
            }
        };

        let hostname = xdr_proto::resolve_effective_hostname(None);
        let meta = ResourceMeta {
            agent_id: master_node_id.to_string(),
            hostname,
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            service_name: "xdr-master".to_string(),
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            upstream_mode: if upstream_parent.is_some() {
                "master".to_string()
            } else {
                "direct".to_string()
            },
            probe_layer: "master".to_string(),
            extra_attributes: Vec::new(),
        };

        Ok(Arc::new(Self {
            meta,
            max_protected_mem: cfg.max_protected_mem_events.max(16),
            max_sheddable: cfg.max_sheddable_events.max(16),
            flush_interval: Duration::from_millis(cfg.flush_interval_ms.max(10)),
            target,
            inner: Mutex::new(NorthboundInner {
                spool: Some(spool),
                protected_mem: VecDeque::new(),
                sheddable_mem: VecDeque::new(),
                recent_exported_protected: VecDeque::new(),
                upstream_healthy: true,
            }),
            flush_lock: Mutex::new(()),
            notify_immediate: Arc::new(Notify::new()),
            metrics: NorthboundMetrics::default(),
        }))
    }

    /// Returns the OTLP `ResourceMeta` stamped onto northbound exports.
    pub fn resource_meta(&self) -> &ResourceMeta {
        &self.meta
    }

    /// Enqueues Protected events (Incidents, Critical, promoted subgraphs, 5001/5020, watchdog alerts).
    /// If `immediate` is `true` (e.g. `Critical` or `xdr.watchdog.*`), wakes the flush loop immediately!
    /// Enforces hard ceiling `max_protected_mem` (dropping oldest non-Critical entries first).
    pub async fn enqueue_protected(&self, events: Vec<pb::AgentEvent>, immediate: bool) {
        if events.is_empty() {
            return;
        }
        let count = events.len() as u64;
        {
            let mut inner = self.inner.lock().await;
            inner.protected_mem.extend(events);
            enforce_protected_mem_cap(
                &mut inner.protected_mem,
                self.max_protected_mem,
                &self.metrics,
            );
        }
        self.metrics
            .protected_enqueued
            .fetch_add(count, Ordering::Relaxed);
        if immediate {
            self.notify_immediate.notify_one();
        }
    }

    /// Enqueues Sheddable `5020` rollup events. Under upstream outage or capacity pressure,
    /// oldest rollups are shed immediately and NEVER touch Protected `xdr-spool`.
    pub async fn enqueue_sheddable(&self, events: Vec<pb::AgentEvent>) {
        if events.is_empty() {
            return;
        }
        let mut inner = self.inner.lock().await;
        if !inner.upstream_healthy {
            self.metrics
                .sheddable_dropped
                .fetch_add(events.len() as u64, Ordering::Relaxed);
            return;
        }
        for ev in events {
            if inner.sheddable_mem.len() >= self.max_sheddable {
                inner.sheddable_mem.pop_front();
                self.metrics
                    .sheddable_dropped
                    .fetch_add(1, Ordering::Relaxed);
            }
            inner.sheddable_mem.push_back(ev);
            self.metrics
                .sheddable_enqueued
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Deterministically flushes remaining in-memory Protected events to `xdr-spool` if needed
    /// and closes the spool handle, immediately releasing its filesystem lock.
    pub async fn close(&self) {
        let mut inner = self.inner.lock().await;
        if !inner.protected_mem.is_empty() {
            spill_mem_protected_to_spool(&mut inner, self.max_protected_mem, &self.metrics);
        }
        inner.spool.take();
    }

    /// Performs a single deterministic flush pass:
    /// 1. Drains any spooled Protected batches first (`rejected_log_records == 0` exact ack);
    /// 2. Exports in-memory Protected batches (spilling to `xdr-spool` on upstream failure!);
    /// 3. Exports Sheddable rollups ONLY while upstream is healthy (shedding them on outage!).
    pub async fn flush_once(&self) -> Result<usize, String> {
        let _flush_guard = self.flush_lock.lock().await;
        let mut exported_total = 0usize;

        // 1. Drain durable xdr-spool Protected batches in FIFO order
        loop {
            let front_opt = {
                let mut inner = self.inner.lock().await;
                let Some(spool) = inner.spool.as_mut() else {
                    return Ok(exported_total);
                };
                spool
                    .front()
                    .map_err(|e| format!("northbound spool front failed: {e}"))?
            };
            let Some(batch) = front_opt else {
                break;
            };
            let batch_len = batch.events.len();
            match self.send_batch(&batch.events).await {
                Ok(()) => {
                    let mut inner = self.inner.lock().await;
                    if let Some(spool) = inner.spool.as_mut() {
                        spool
                            .acknowledge(batch.sequence, batch_len as u64)
                            .map_err(|e| format!("northbound spool ack failed: {e}"))?;
                    }
                    inner.upstream_healthy = true;
                    record_recent(&mut inner.recent_exported_protected, &batch.events);
                    self.metrics
                        .protected_exported
                        .fetch_add(batch_len as u64, Ordering::Relaxed);
                    exported_total += batch_len;
                }
                Err(err) => {
                    let mut inner = self.inner.lock().await;
                    inner.upstream_healthy = false;
                    // Shed volatile rollups immediately during outage to prevent OOM
                    let dropped = inner.sheddable_mem.len() as u64;
                    inner.sheddable_mem.clear();
                    self.metrics
                        .sheddable_dropped
                        .fetch_add(dropped, Ordering::Relaxed);
                    self.metrics
                        .protected_export_failures
                        .fetch_add(1, Ordering::Relaxed);
                    // Also spill any in-memory protected events to durable xdr-spool!
                    spill_mem_protected_to_spool(&mut inner, self.max_protected_mem, &self.metrics);
                    return Err(err);
                }
            }
        }

        // 2. Drain in-memory Protected events (bounded by both <= 250 events and <= 3 MiB bytes)
        loop {
            let chunk: Vec<pb::AgentEvent> = {
                let mut inner = self.inner.lock().await;
                drain_bounded_chunk(&mut inner.protected_mem)
            };
            if chunk.is_empty() {
                break;
            }
            let chunk_len = chunk.len();
            match self.send_batch(&chunk).await {
                Ok(()) => {
                    let mut inner = self.inner.lock().await;
                    inner.upstream_healthy = true;
                    record_recent(&mut inner.recent_exported_protected, &chunk);
                    self.metrics
                        .protected_exported
                        .fetch_add(chunk_len as u64, Ordering::Relaxed);
                    exported_total += chunk_len;
                }
                Err(err) => {
                    let mut inner = self.inner.lock().await;
                    inner.upstream_healthy = false;
                    // Put chunk back and spill Protected events into durable xdr-spool
                    for ev in chunk.into_iter().rev() {
                        inner.protected_mem.push_front(ev);
                    }
                    spill_mem_protected_to_spool(&mut inner, self.max_protected_mem, &self.metrics);
                    let dropped = inner.sheddable_mem.len() as u64;
                    inner.sheddable_mem.clear();
                    self.metrics
                        .sheddable_dropped
                        .fetch_add(dropped, Ordering::Relaxed);
                    self.metrics
                        .protected_export_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(err);
                }
            }
        }

        // 3. Export Sheddable rollups ONLY while upstream is healthy
        loop {
            let chunk: Vec<pb::AgentEvent> = {
                let mut inner = self.inner.lock().await;
                if !inner.upstream_healthy {
                    break;
                }
                drain_bounded_chunk(&mut inner.sheddable_mem)
            };
            if chunk.is_empty() {
                break;
            }
            let chunk_len = chunk.len();
            match self.send_batch(&chunk).await {
                Ok(()) => {
                    self.metrics
                        .sheddable_exported
                        .fetch_add(chunk_len as u64, Ordering::Relaxed);
                    exported_total += chunk_len;
                }
                Err(_) => {
                    // Upstream failed while sending Sheddable rollups: shed them (NEVER spool!)
                    let mut inner = self.inner.lock().await;
                    inner.upstream_healthy = false;
                    let remaining = inner.sheddable_mem.len() as u64;
                    inner.sheddable_mem.clear();
                    self.metrics
                        .sheddable_dropped
                        .fetch_add(chunk_len as u64 + remaining, Ordering::Relaxed);
                    break;
                }
            }
        }

        Ok(exported_total)
    }

    /// Sends a hop-local data-plane keepalive directly to remote OTLP northbound
    /// (`otlp-http` / `otlp-grpc`) without touching `protected_mem` or `xdr-spool`.
    pub async fn send_keepalive_direct(&self, ev: pb::AgentEvent) -> Result<(), String> {
        match &self.target {
            ExportTarget::OtlpGrpc { .. } | ExportTarget::OtlpHttp { .. } => {
                self.send_batch(&[ev]).await
            }
            ExportTarget::Jsonl { .. } => Ok(()),
        }
    }

    /// Background exporter loop driven by `flush_interval` OR immediate `Critical`/`watchdog` notifications.
    pub async fn run_background(self: Arc<Self>, mut shutdown: tokio::sync::watch::Receiver<bool>) {
        loop {
            tokio::select! {
                _ = self.notify_immediate.notified() => {
                    let _ = self.flush_once().await;
                }
                _ = tokio::time::sleep(self.flush_interval) => {
                    let _ = self.flush_once().await;
                }
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        let _ = self.flush_once().await;
                        break;
                    }
                }
            }
        }
    }

    /// Sends one batch directly to the configured target, requiring exact `rejected_log_records == 0`.
    async fn send_batch(&self, events: &[pb::AgentEvent]) -> Result<(), String> {
        if events.is_empty() {
            return Ok(());
        }
        match &self.target {
            ExportTarget::OtlpGrpc {
                endpoint,
                ca,
                cert,
                key,
                cached_client,
            } => {
                let mut client = {
                    let existing = cached_client.lock().await.clone();
                    if let Some(c) = existing {
                        c
                    } else {
                        let ep = build_tonic_endpoint(
                            endpoint,
                            ca.as_ref(),
                            cert.as_ref(),
                            key.as_ref(),
                        )?;
                        let channel = ep
                            .connect()
                            .await
                            .map_err(|e| format!("northbound OTLP gRPC connect failed: {e}"))?;
                        let c = LogsServiceClient::new(channel);
                        *cached_client.lock().await = Some(c.clone());
                        c
                    }
                };
                let req = events_to_otlp_request(&self.meta, events);
                let resp = match client.export(req).await {
                    Ok(r) => r.into_inner(),
                    Err(e) => {
                        // Invalidate cached channel on transport/RPC error so next flush reconnects cleanly
                        *cached_client.lock().await = None;
                        return Err(format!("northbound OTLP gRPC Export RPC failed: {e}"));
                    }
                };
                let rejected = resp
                    .partial_success
                    .as_ref()
                    .map_or(0, |p| p.rejected_log_records);
                if rejected != 0 {
                    return Err(format!(
                        "northbound OTLP gRPC partial rejection: rejected_log_records={rejected}"
                    ));
                }
                Ok(())
            }
            ExportTarget::OtlpHttp { url, client } => {
                let req = events_to_otlp_request(&self.meta, events);
                let wire = req.encode_to_vec();
                let resp = client
                    .post_bytes(url, "application/x-protobuf", wire, Duration::from_secs(10))
                    .await
                    .map_err(|e| format!("northbound OTLP HTTP POST failed: {e}"))?;
                if !(200..300).contains(&resp.status) {
                    return Err(format!(
                        "northbound OTLP HTTP non-2xx status {}",
                        resp.status
                    ));
                }
                verify_otlp_http_export_response(&resp.body)?;
                Ok(())
            }
            ExportTarget::Jsonl { path } => {
                if let Some(p) = path {
                    if let Some(parent) = p.parent()
                        && !parent.as_os_str().is_empty()
                        && !parent.exists()
                    {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::DirBuilderExt;
                            std::fs::DirBuilder::new()
                                .recursive(true)
                                .mode(0o700)
                                .create(parent)
                                .map_err(|e| {
                                    format!(
                                        "failed creating jsonl parent dir {}: {e}",
                                        parent.display()
                                    )
                                })?;
                        }
                        #[cfg(not(unix))]
                        std::fs::create_dir_all(parent).map_err(|e| {
                            format!("failed creating jsonl parent dir {}: {e}", parent.display())
                        })?;
                    }
                    let mut opts = OpenOptions::new();
                    opts.create(true).append(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600)
                            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                    }
                    let mut f = opts
                        .open(p)
                        .map_err(|e| format!("failed to open jsonl sink {}: {e}", p.display()))?;
                    xdr_safepath::verify_open_regular_fd(&f, p, false).map_err(|e| {
                        format!(
                            "jsonl sink {} failed regular-file safepath verification: {e}",
                            p.display()
                        )
                    })?;
                    for ev in events {
                        let line = event_to_ocsf_jsonl(&self.meta, ev);
                        writeln!(f, "{line}")
                            .map_err(|e| format!("failed writing jsonl sink: {e}"))?;
                    }
                    f.flush()
                        .map_err(|e| format!("failed flushing jsonl sink: {e}"))?;
                    f.sync_data()
                        .map_err(|e| format!("failed syncing jsonl sink: {e}"))?;
                }
                Ok(())
            }
        }
    }

    pub async fn metrics_snapshot(&self) -> NorthboundMetricsSnapshot {
        let inner = self.inner.lock().await;
        NorthboundMetricsSnapshot {
            protected_enqueued: self.metrics.protected_enqueued.load(Ordering::Relaxed),
            protected_exported: self.metrics.protected_exported.load(Ordering::Relaxed),
            protected_spooled: self.metrics.protected_spooled.load(Ordering::Relaxed),
            protected_export_failures: self
                .metrics
                .protected_export_failures
                .load(Ordering::Relaxed),
            protected_dropped_overflow: self
                .metrics
                .protected_dropped_overflow
                .load(Ordering::Relaxed),
            sheddable_enqueued: self.metrics.sheddable_enqueued.load(Ordering::Relaxed),
            sheddable_exported: self.metrics.sheddable_exported.load(Ordering::Relaxed),
            sheddable_dropped: self.metrics.sheddable_dropped.load(Ordering::Relaxed),
            spool_batches: inner.spool.as_ref().map_or(0, Spool::batches),
            spool_bytes: inner.spool.as_ref().map_or(0, Spool::bytes),
        }
    }

    pub async fn recent_protected_events(&self) -> Vec<pb::AgentEvent> {
        let inner = self.inner.lock().await;
        inner.recent_exported_protected.iter().cloned().collect()
    }
}

/// Strictly aligned with `xdr-spool`'s pure-Critical reserve predicate (`REV-H23`):
/// ONLY events with `Priority::Critical` belong in Critical spool batches so `Standard`-priority
/// `2005` events (such as `app_instance_offline`) route into `std_all` instead of causing
/// `xdr-spool` 85%-watermark rejection and aborting genuine Critical spills!
fn is_critical_protected_event(ev: &pb::AgentEvent) -> bool {
    Priority::from_proto(ev.priority) == Some(Priority::Critical)
}

/// Fail-closed parser for OTLP/HTTP `ExportLogsServiceResponse` delegating directly to
/// `xdr_proto::otlp::verify_otlp_http_export_response` (`REV-H02`).
pub fn parse_otlp_http_response(body: &[u8]) -> Result<(), String> {
    verify_otlp_http_export_response(body)
}

fn drain_bounded_chunk(mem: &mut VecDeque<pb::AgentEvent>) -> Vec<pb::AgentEvent> {
    let mut chunk = Vec::new();
    let mut bytes = 0usize;
    while chunk.len() < MAX_NORTHBOUND_BATCH {
        let Some(front) = mem.front() else {
            break;
        };
        let ev_bytes = front
            .encoded_len()
            .saturating_add(EVENT_FRAME_OVERHEAD_BYTES);
        if !chunk.is_empty() && bytes.saturating_add(ev_bytes) > MAX_SPOOL_BATCH_BYTES {
            break;
        }
        bytes = bytes.saturating_add(ev_bytes);
        if let Some(ev) = mem.pop_front() {
            chunk.push(ev);
        }
    }
    chunk
}

fn chunk_events_for_spool(events: Vec<pb::AgentEvent>) -> Vec<Vec<pb::AgentEvent>> {
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    let mut current_bytes = 0usize;
    for ev in events {
        let ev_bytes = ev.encoded_len().saturating_add(EVENT_FRAME_OVERHEAD_BYTES);
        if !current.is_empty()
            && (current.len() >= MAX_NORTHBOUND_BATCH
                || current_bytes.saturating_add(ev_bytes) > MAX_SPOOL_BATCH_BYTES)
        {
            chunks.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current_bytes = current_bytes.saturating_add(ev_bytes);
        current.push(ev);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

fn enforce_protected_mem_cap(
    mem: &mut VecDeque<pb::AgentEvent>,
    max_cap: usize,
    metrics: &NorthboundMetrics,
) {
    while mem.len() > max_cap {
        // Prefer dropping the oldest non-Critical event first so Critical 2005/watchdog survive!
        if let Some(pos) = mem.iter().position(|e| !is_critical_protected_event(e)) {
            mem.remove(pos);
        } else {
            mem.pop_front();
        }
        metrics
            .protected_dropped_overflow
            .fetch_add(1, Ordering::Relaxed);
    }
}

/// Splits in-memory Protected events into pure-Critical batches (`is_critical = true` -> enters
/// `xdr-spool`'s dedicated 15% Critical reserve!) and Standard batches (`is_critical = false`),
/// chunking each stream by BOTH `<= 250` events AND `<= 3 MiB` serialized payload bytes (`REV-H23`).
fn spill_mem_protected_to_spool(
    inner: &mut NorthboundInner,
    max_protected_mem: usize,
    metrics: &NorthboundMetrics,
) {
    let mut crit_all = Vec::new();
    let mut std_all = Vec::new();
    while let Some(ev) = inner.protected_mem.pop_front() {
        if is_critical_protected_event(&ev) {
            crit_all.push(ev);
        } else {
            std_all.push(ev);
        }
    }

    let mut unspooled_crit: Vec<pb::AgentEvent> = Vec::new();
    let mut unspooled_std: Vec<pb::AgentEvent> = Vec::new();

    // Spill Critical batches FIRST into xdr-spool's 15% Critical reserve!
    let mut crit_chunks = chunk_events_for_spool(crit_all).into_iter();
    while let Some(batch) = crit_chunks.next() {
        let append_res = inner
            .spool
            .as_mut()
            .map(|s| s.append_with_priority(batch.clone(), true));
        match append_res {
            Some(Ok(_)) => {
                metrics
                    .protected_spooled
                    .fetch_add(batch.len() as u64, Ordering::Relaxed);
            }
            _ => {
                unspooled_crit.extend(batch);
                for rem in crit_chunks {
                    unspooled_crit.extend(rem);
                }
                break;
            }
        }
    }

    // Spill Standard Protected batches into the 85% normal spool partition
    let mut std_chunks = chunk_events_for_spool(std_all).into_iter();
    while let Some(batch) = std_chunks.next() {
        let append_res = inner
            .spool
            .as_mut()
            .map(|s| s.append_with_priority(batch.clone(), false));
        match append_res {
            Some(Ok(_)) => {
                metrics
                    .protected_spooled
                    .fetch_add(batch.len() as u64, Ordering::Relaxed);
            }
            _ => {
                unspooled_std.extend(batch);
                for rem in std_chunks {
                    unspooled_std.extend(rem);
                }
                break;
            }
        }
    }

    // Put any unspooled events back into bounded protected_mem (Critical preserved ahead of Standard)
    for ev in unspooled_crit {
        inner.protected_mem.push_back(ev);
    }
    for ev in unspooled_std {
        inner.protected_mem.push_back(ev);
    }
    enforce_protected_mem_cap(&mut inner.protected_mem, max_protected_mem, metrics);
}

fn record_recent(ring: &mut VecDeque<pb::AgentEvent>, events: &[pb::AgentEvent]) {
    for ev in events {
        if ring.len() >= 1024 {
            ring.pop_front();
        }
        ring.push_back(ev.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn spills_protected_to_spool_during_outage_and_sheds_rollups() {
        let dir = std::env::temp_dir().join(format!("xdr-nb-{}", uuid::Uuid::new_v4()));
        // Point to an unreachable port first to simulate upstream outage
        let cfg = NorthboundConfig {
            sink: "otlp-http".into(),
            endpoint: Some("http://127.0.0.1:1".into()),
            spool_limit_bytes: 8 * 1024 * 1024,
            ..Default::default()
        };
        let nb = NorthboundExporter::open("m1", &dir, &cfg, None).unwrap();

        let crit = pb::AgentEvent {
            agent_id: "h-1".into(),
            ts_unix_ns: 1_700_000_000_000_000_000,
            class_uid: 2005,
            priority: pb::EventPriority::Critical as i32,
            raw_json: r#"{"class_uid":2005}"#.into(),
            ..Default::default()
        };
        let rollup = pb::AgentEvent {
            agent_id: "h-1".into(),
            ts_unix_ns: 1_700_000_000_000_000_000,
            class_uid: 5020,
            priority: pb::EventPriority::Low as i32,
            raw_json: r#"{"class_uid":5020,"rollup":true}"#.into(),
            ..Default::default()
        };

        nb.enqueue_protected(vec![crit], true).await;
        nb.enqueue_sheddable(vec![rollup.clone(), rollup]).await;

        assert!(nb.flush_once().await.is_err());
        let snap = nb.metrics_snapshot().await;
        assert_eq!(
            snap.protected_spooled, 1,
            "protected event must spill to xdr-spool"
        );
        assert_eq!(snap.spool_batches, 1);
        assert_eq!(
            snap.sheddable_dropped, 2,
            "sheddable rollups must be shed, never spooled"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mixed_batch_splits_critical_to_spool_reserve_json_rejection_fails_closed_and_mem_is_bounded()
     {
        // 1. Fail-closed OTLP/HTTP JSON & protobuf response parsing
        assert!(parse_otlp_http_response(b"").is_ok());
        assert!(parse_otlp_http_response(b"{}").is_ok());
        assert!(
            parse_otlp_http_response(br#"{"partialSuccess":{"rejectedLogRecords":0}}"#).is_ok()
        );
        assert!(
            parse_otlp_http_response(br#"{"partialSuccess":{"rejectedLogRecords":3}}"#).is_err()
        );
        assert!(
            parse_otlp_http_response(br#"{"partialSuccess":{"rejectedLogRecords":"5"}}"#).is_err()
        );
        assert!(parse_otlp_http_response(b"not-valid-protobuf-or-json\xff\xff").is_err());

        // 2. Mixed Standard + Critical spill splits into separate batches so Critical enters 15% reserve!
        let dir = std::env::temp_dir().join(format!("xdr-nb-split-{}", uuid::Uuid::new_v4()));
        let cfg = NorthboundConfig {
            sink: "otlp-http".into(),
            endpoint: Some("http://127.0.0.1:1".into()),
            spool_limit_bytes: 4 * 1024 * 1024,
            max_protected_mem_events: 20,
            ..Default::default()
        };
        let nb = NorthboundExporter::open("m1", &dir, &cfg, None).unwrap();

        let std_ev = pb::AgentEvent {
            agent_id: "h-1".into(),
            ts_unix_ns: 1_700_000_000_000_000_000,
            class_uid: 5001,
            priority: pb::EventPriority::Standard as i32,
            raw_json: r#"{"class_uid":5001}"#.into(),
            ..Default::default()
        };
        let crit_ev = pb::AgentEvent {
            agent_id: "h-1".into(),
            ts_unix_ns: 1_700_000_000_000_000_001,
            class_uid: 2005,
            priority: pb::EventPriority::Critical as i32,
            raw_json: r#"{"class_uid":2005}"#.into(),
            ..Default::default()
        };
        // Enqueue mixed [Standard, Critical] in a single batch
        nb.enqueue_protected(vec![std_ev.clone(), crit_ev.clone()], false)
            .await;
        assert!(nb.flush_once().await.is_err());
        let snap = nb.metrics_snapshot().await;
        assert_eq!(snap.protected_spooled, 2);
        // Split into 2 distinct spool batches: 1 pure-Critical + 1 pure-Standard!
        assert_eq!(snap.spool_batches, 2);

        // 3. Bounded protected_mem drops oldest non-Critical events first when exceeding hard cap!
        let mut flood = Vec::new();
        for _ in 0..30 {
            flood.push(std_ev.clone());
        }
        flood.push(crit_ev);
        nb.enqueue_protected(flood, false).await;
        {
            let inner = nb.inner.lock().await;
            assert!(inner.protected_mem.len() <= 20);
            assert!(
                inner.protected_mem.iter().any(|e| e.class_uid == 2005),
                "Critical 2005 event must survive non-Critical overflow eviction"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn standard_2005_does_not_poison_critical_spool_reserve_chunks_3mib_and_hardens_jsonl() {
        // 1. Standard-priority 2005 (e.g. app_instance_offline) MUST NOT be classified as
        //    Critical protected event so xdr-spool's 15% Critical reserve never rejects crit_all!
        let std_2005 = pb::AgentEvent {
            agent_id: "h-1".into(),
            ts_unix_ns: 1_700_000_000_000_000_000,
            class_uid: 2005,
            priority: pb::EventPriority::Standard as i32,
            raw_json: r#"{"class_uid":2005,"event_kind":"xdr.watchdog.app_instance_offline"}"#
                .into(),
            ..Default::default()
        };
        let crit_2005 = pb::AgentEvent {
            agent_id: "h-1".into(),
            ts_unix_ns: 1_700_000_000_000_000_001,
            class_uid: 2005,
            priority: pb::EventPriority::Critical as i32,
            raw_json: r#"{"class_uid":2005,"event_kind":"xdr.watchdog.probe_tampered_or_silent"}"#
                .into(),
            ..Default::default()
        };
        assert!(!is_critical_protected_event(&std_2005));
        assert!(is_critical_protected_event(&crit_2005));

        let dir = std::env::temp_dir().join(format!("xdr-nb-h23-{}", uuid::Uuid::new_v4()));
        let cfg = NorthboundConfig {
            sink: "otlp-http".into(),
            endpoint: Some("http://127.0.0.1:1".into()),
            spool_limit_bytes: 4 * 1024 * 1024,
            ..Default::default()
        };
        let nb = NorthboundExporter::open("m1", &dir, &cfg, None).unwrap();
        // Mix Standard 2005 and Critical 2005 -> MUST split into 2 pure-priority batches!
        nb.enqueue_protected(vec![std_2005, crit_2005], false).await;
        assert!(nb.flush_once().await.is_err());
        let snap = nb.metrics_snapshot().await;
        assert_eq!(snap.protected_spooled, 2);
        assert_eq!(
            snap.spool_batches, 2,
            "Standard 2005 and Critical 2005 must spill into separate priority batches"
        );

        // 2. Oversized batch (4 events x 1 MiB = 4 MiB > 3 MiB cap) chunks cleanly into <= 3 MiB frames!
        let big_payload = "A".repeat(1024 * 1024);
        let big_events: Vec<pb::AgentEvent> = (0..4)
            .map(|i| pb::AgentEvent {
                agent_id: "h-big".into(),
                ts_unix_ns: 1_700_000_000_000_000_000 + i,
                class_uid: 2005,
                priority: pb::EventPriority::Critical as i32,
                raw_json: big_payload.clone(),
                ..Default::default()
            })
            .collect();
        let chunks = chunk_events_for_spool(big_events);
        assert!(
            chunks.len() >= 2,
            "4 MiB batch must split into multiple <= 3 MiB spool chunks, got {}",
            chunks.len()
        );
        for chunk in &chunks {
            assert!(chunk.len() <= MAX_NORTHBOUND_BATCH);
            let total_bytes: usize = chunk.iter().map(prost::Message::encoded_len).sum();
            assert!(
                total_bytes <= MAX_SPOOL_BATCH_BYTES,
                "chunk encoded bytes {total_bytes} exceeded 3 MiB cap"
            );
        }

        // 3. Hardened JSONL sink creates 0o600 regular file and refuses symlink targets (`REV-H02`)!
        let jsonl_path = dir.join("out.jsonl");
        let nb_jsonl = NorthboundExporter::open(
            "m1",
            &dir.join("jsonl-state"),
            &NorthboundConfig {
                sink: "jsonl".into(),
                jsonl_path: Some(jsonl_path.clone()),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        nb_jsonl
            .enqueue_protected(
                vec![pb::AgentEvent {
                    agent_id: "h-jsonl".into(),
                    ts_unix_ns: 1_700_000_000_000_000_000,
                    class_uid: 2005,
                    priority: pb::EventPriority::Critical as i32,
                    raw_json: r#"{"class_uid":2005}"#.into(),
                    ..Default::default()
                }],
                true,
            )
            .await;
        nb_jsonl.flush_once().await.unwrap();
        assert!(jsonl_path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&jsonl_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "northbound JSONL file must be created 0o600");

            // Symlink JSONL destination MUST be rejected fail-closed via O_NOFOLLOW!
            let sym_target = dir.join("real-target.jsonl");
            let sym_path = dir.join("symlink-out.jsonl");
            std::fs::write(&sym_target, "").unwrap();
            std::os::unix::fs::symlink(&sym_target, &sym_path).unwrap();
            let nb_sym = NorthboundExporter::open(
                "m1",
                &dir.join("sym-state"),
                &NorthboundConfig {
                    sink: "jsonl".into(),
                    jsonl_path: Some(sym_path),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
            nb_sym
                .enqueue_protected(
                    vec![pb::AgentEvent {
                        agent_id: "h-sym".into(),
                        ts_unix_ns: 1_700_000_000_000_000_000,
                        class_uid: 2005,
                        priority: pb::EventPriority::Critical as i32,
                        raw_json: r#"{"class_uid":2005}"#.into(),
                        ..Default::default()
                    }],
                    true,
                )
                .await;
            assert!(
                nb_sym.flush_once().await.is_err(),
                "northbound JSONL sink must refuse writing through a symlink"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn send_keepalive_direct_bypasses_spool_and_ships_otlp_resource_and_interval() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!("xdr-nb-ka-{}", uuid::Uuid::new_v4()));

        // 1. Unreachable OTLP HTTP target MUST fail cleanly without writing to xdr-spool.
        let unreachable = NorthboundExporter::open(
            "zone-a-01",
            &dir.join("unreach"),
            &NorthboundConfig {
                sink: "otlp-http".into(),
                endpoint: Some("http://127.0.0.1:1".into()),
                spool_limit_bytes: 4 * 1024 * 1024,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let ka_err = crate::cascade::build_master_data_keepalive("zone-a-01", 60, 13);
        assert!(unreachable.send_keepalive_direct(ka_err).await.is_err());
        let snap = unreachable.metrics_snapshot().await;
        assert_eq!(snap.spool_batches, 0);
        assert_eq!(snap.protected_spooled, 0);

        // 2. Reachable OTLP HTTP target receives canonical xdr-master Resource & keepalive attributes.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end;
            loop {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos + 4;
                    break;
                }
            }
            let headers = String::from_utf8_lossy(&buf[..header_end]);
            let content_len: usize = headers
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap();
            while buf.len() < header_end + content_len {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
            }
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
            )
            .await
            .unwrap();
            buf[header_end..header_end + content_len].to_vec()
        });

        let live = NorthboundExporter::open(
            "zone-a-01",
            &dir.join("live"),
            &NorthboundConfig {
                sink: "otlp-http".into(),
                endpoint: Some(format!("http://{addr}/api/v1/lm/external/otlp/v1/logs")),
                spool_limit_bytes: 4 * 1024 * 1024,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let ka_ev = crate::cascade::build_master_data_keepalive("zone-a-01", 60, 13);
        live.send_keepalive_direct(ka_ev).await.unwrap();

        let body = captured.await.unwrap();
        let otel_req = xdr_proto::pb::otel::collector::logs::v1::ExportLogsServiceRequest::decode(
            body.as_slice(),
        )
        .expect("valid OTLP protobuf");
        let rl = &otel_req.resource_logs[0];
        let res_attrs = &rl.resource.as_ref().unwrap().attributes;
        let find_attr =
            |attrs: &[xdr_proto::pb::otel::common::v1::KeyValue], key: &str| -> Option<String> {
                attrs.iter().find(|kv| kv.key == key).and_then(|kv| {
                    match kv.value.as_ref()?.value.as_ref()? {
                        xdr_proto::pb::otel::common::v1::any_value::Value::StringValue(s) => {
                            Some(s.clone())
                        }
                        _ => None,
                    }
                })
            };
        assert_eq!(
            find_attr(res_attrs, "service.name").as_deref(),
            Some("xdr-master")
        );
        assert_eq!(
            find_attr(res_attrs, "xdr.agent.id").as_deref(),
            Some("zone-a-01")
        );
        assert_eq!(
            find_attr(res_attrs, "xdr.probe_layer").as_deref(),
            Some("master")
        );

        let lr = &rl.scope_logs[0].log_records[0];
        assert_eq!(
            find_attr(&lr.attributes, "xdr.keepalive").as_deref(),
            Some("true")
        );
        assert_eq!(
            find_attr(&lr.attributes, "xdr.event_kind").as_deref(),
            Some("keepalive")
        );
        assert_eq!(
            find_attr(&lr.attributes, "xdr.keepalive_interval_secs").as_deref(),
            Some("60")
        );
        assert_eq!(
            find_attr(&lr.attributes, "xdr.subtree_count").as_deref(),
            Some("13")
        );
        let body_str = match lr.body.as_ref().unwrap().value.as_ref().unwrap() {
            xdr_proto::pb::otel::common::v1::any_value::Value::StringValue(s) => s.as_str(),
            _ => panic!("expected string body"),
        };
        let body_json: serde_json::Value = serde_json::from_str(body_str).unwrap();
        assert_eq!(body_json["keepalive"], serde_json::json!(true));
        assert_eq!(body_json["keepalive_interval_secs"], serde_json::json!(60));
        assert_eq!(body_json["subtree_count"], serde_json::json!(13));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
