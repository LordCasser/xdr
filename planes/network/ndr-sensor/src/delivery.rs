//! Priority event spooling (`L1-HIGH-03` 85%/15% Critical-only reserve split)
//! and pluggable open data-plane exporters (`otlp-grpc`, `otlp-http`, `jsonl`)
//! with strict zero-rejection OTLP ACK gating.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use prost::Message;

use xdr_proto::http_client::HttpClient;
use xdr_proto::pb::otel::collector::logs::v1::logs_service_client::LogsServiceClient;
use xdr_proto::pb::{AgentEvent, EventPriority};
use xdr_proto::{DataSinkKind, ResourceMeta, event_to_ocsf_jsonl, events_to_otlp_request};
use xdr_spool::{LOW_PRIORITY_RESERVE_SLOTS, Priority, PriorityReceiver, PrioritySender, Spool};

use crate::health::SensorHealth;

const MAX_BATCH_WIRE_BYTES: usize = 3 * 1024 * 1024;
const EXPORT_CHUNK_EVENTS: usize = 64;
const BACKLOG_BATCHES: u64 = 16;

/// Thread-safe handle wrapping [`xdr_spool::Spool`] and updating [`SensorHealth`].
#[derive(Clone)]
pub struct SpoolQueue {
    spool: Arc<Mutex<Spool>>,
    pub health: Arc<SensorHealth>,
}

impl SpoolQueue {
    pub fn open(dir: &Path, limit: u64, health: Arc<SensorHealth>) -> io::Result<Self> {
        let spool = Spool::open(dir, limit)?;
        health.queue(spool.bytes(), spool.batches(), spool.limit());
        health.receipts(spool.receipts.stats());
        Ok(Self {
            spool: Arc::new(Mutex::new(spool)),
            health,
        })
    }

    /// Executes a synchronous closure with exclusive access to the underlying [`Spool`].
    pub fn with_spool<T>(&self, f: impl FnOnce(&mut Spool) -> io::Result<T>) -> io::Result<T> {
        let mut spool = self
            .spool
            .lock()
            .map_err(|_| io::Error::other("spool mutex poisoned"))?;
        let res = f(&mut spool);
        self.health
            .queue(spool.bytes(), spool.batches(), spool.limit());
        self.health.receipts(spool.receipts.stats());
        res
    }

    /// Async wrapper executing `f` inside `spawn_blocking` to avoid blocking the Tokio runtime.
    pub async fn access<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Spool) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let q = self.clone();
        tokio::task::spawn_blocking(move || q.with_spool(f))
            .await
            .map_err(io::Error::other)?
    }
}

/// Non-blocking priority enqueue into the dual-channel memory queue.
///
/// Proactively sheds `Low` priority events when the normal channel has fewer
/// than 25% free slots, preserving headroom for `Standard` and `Critical`.
///
/// Only real network capture telemetry/findings (`counts_as_data = true`) reset
/// `last_data_event_ms`; internal `5020` self-audit and `5001` keepalive events
/// pass `counts_as_data = false` so periodic self-audits never starve idle
/// keepalive emission (`R-L4-C16`).
pub fn enqueue_event_with_data_flag(
    tx: &PrioritySender,
    event: AgentEvent,
    health: &SensorHealth,
    counts_as_data: bool,
) {
    let prio = Priority::from_proto(event.priority).unwrap_or(Priority::Standard);
    match prio {
        Priority::Critical => {
            if tx.critical.try_send(event).is_err() {
                health.record_drop(Priority::Critical, 1);
            } else if counts_as_data {
                health.touch_data_event();
            }
        }
        Priority::Standard => {
            if tx.normal.try_send(event).is_err() {
                health.record_drop(Priority::Standard, 1);
            } else if counts_as_data {
                health.touch_data_event();
            }
        }
        Priority::Low => {
            if tx.normal.capacity() < LOW_PRIORITY_RESERVE_SLOTS
                || tx.normal.try_send(event).is_err()
            {
                health.record_drop(Priority::Low, 1);
            } else if counts_as_data {
                health.touch_data_event();
            }
        }
    }
}

/// Enqueues a real network telemetry/finding/asset event and refreshes the idle
/// keepalive timer.
pub fn enqueue_event(tx: &PrioritySender, event: AgentEvent, health: &SensorHealth) {
    enqueue_event_with_data_flag(tx, event, health, true);
}

/// Enqueues an internal sensor posture/keepalive event without resetting the
/// idle network data-event timer (`R-L4-C16`).
pub fn enqueue_internal_event(tx: &PrioritySender, event: AgentEvent, health: &SensorHealth) {
    enqueue_event_with_data_flag(tx, event, health, false);
}

fn is_critical(ev: &AgentEvent) -> bool {
    Priority::from_proto(ev.priority) == Some(Priority::Critical)
}

/// Drains `PriorityReceiver` (`biased` toward `critical`) and persists batches
/// into [`SpoolQueue`] with `L1-HIGH-03` 85%/15% Critical-only splitting.
pub async fn collect_to_spool(
    queue: SpoolQueue,
    mut rx: PriorityReceiver,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    let mut batch = Vec::new();
    let mut bytes = 0usize;
    let mut stopping = *stop.borrow();
    if stopping {
        rx.critical.close();
        rx.normal.close();
    }
    let mut crit_closed = false;
    let mut norm_closed = false;
    let mut since = tokio::time::Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(1));

    loop {
        if crit_closed && norm_closed {
            return persist_batch(&queue, &mut batch, &mut stop).await;
        }
        let backlog = queue.health.queued_batches() > BACKLOG_BATCHES;
        let (flush_interval, max_events) = if backlog {
            (Duration::from_secs(10), 500)
        } else {
            (Duration::from_secs(1), 128)
        };

        let next = tokio::select! {
            biased;
            ev = rx.critical.recv(), if !crit_closed => {
                match ev {
                    Some(e) => Some(e),
                    None => { crit_closed = true; None }
                }
            }
            ev = rx.normal.recv(), if !norm_closed => {
                match ev {
                    Some(e) => Some(e),
                    None => { norm_closed = true; None }
                }
            }
            res = stop.changed(), if !stopping => {
                if res.is_err() || *stop.borrow() {
                    rx.critical.close();
                    rx.normal.close();
                    stopping = true;
                }
                None
            }
            _ = tick.tick() => {
                if since.elapsed() >= flush_interval {
                    persist_batch(&queue, &mut batch, &mut stop).await?;
                    bytes = 0;
                    since = tokio::time::Instant::now();
                }
                None
            }
        };

        let Some(mut event) = next else {
            continue;
        };
        if event.priority == EventPriority::Unspecified as i32 {
            event.priority = EventPriority::Standard as i32;
        }
        let size = event.encoded_len() + 8;
        if size > MAX_BATCH_WIRE_BYTES {
            let prio = Priority::from_proto(event.priority).unwrap_or(Priority::Standard);
            queue.health.record_drop(prio, 1);
            continue;
        }
        if bytes + size > MAX_BATCH_WIRE_BYTES {
            persist_batch(&queue, &mut batch, &mut stop).await?;
            bytes = 0;
            since = tokio::time::Instant::now();
        }
        bytes += size;
        batch.push(event);
        if batch.len() >= max_events {
            persist_batch(&queue, &mut batch, &mut stop).await?;
            bytes = 0;
            since = tokio::time::Instant::now();
        }
    }
}

/// Persists a batch into `Spool` obeying `L1-HIGH-03`:
/// - Above the 85% normal watermark, pure non-critical batches are dropped
///   immediately without sleeping so `Critical` alerts never stall.
/// - Mixed batches strip non-critical events so pure `Critical` alerts enter
///   the protected 15% high-severity reserve.
/// - When even the 15% Critical reserve is 100% full, backoff wakes immediately
///   when `stop` fires so shutdown never deadlocks (`R-L4-C16`).
pub async fn persist_batch(
    queue: &SpoolQueue,
    batch: &mut Vec<AgentEvent>,
    stop: &mut tokio::sync::watch::Receiver<bool>,
) -> io::Result<()> {
    if batch.is_empty() {
        return Ok(());
    }

    loop {
        let has_critical = batch.iter().any(is_critical);
        let copy = batch.clone();
        match queue
            .access(move |spool| spool.append_with_priority(copy, has_critical))
            .await
        {
            Ok(_) => {
                queue
                    .health
                    .write_blocked
                    .store(false, std::sync::atomic::Ordering::Relaxed);
                batch.clear();
                return Ok(());
            }
            Err(err) if err.kind() == io::ErrorKind::StorageFull => {
                if !has_critical {
                    for ev in batch.drain(..) {
                        let p = Priority::from_proto(ev.priority).unwrap_or(Priority::Standard);
                        queue.health.record_drop(p, 1);
                    }
                    return Ok(());
                }
                let before = batch.len();
                let mut kept = Vec::with_capacity(before);
                for ev in batch.drain(..) {
                    if is_critical(&ev) {
                        kept.push(ev);
                    } else {
                        let p = Priority::from_proto(ev.priority).unwrap_or(Priority::Standard);
                        queue.health.record_drop(p, 1);
                    }
                }
                *batch = kept;
                if batch.len() < before && !batch.is_empty() {
                    continue;
                }
                // Even the 15% Critical reserve is 100% full: back off briefly,
                // waking immediately if shutdown is requested.
                queue
                    .health
                    .write_blocked
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                if *stop.borrow() {
                    let dropped = batch.len() as u64;
                    batch.clear();
                    queue.health.record_drop(Priority::Critical, dropped);
                    return Ok(());
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                    changed = stop.changed() => {
                        if changed.is_err() || *stop.borrow() {
                            let dropped = batch.len() as u64;
                            batch.clear();
                            queue.health.record_drop(Priority::Critical, dropped);
                            return Ok(());
                        }
                    }
                }
            }
            Err(err) => return Err(err),
        }
    }
}

/// Destination for `DataSinkKind::Jsonl`.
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

/// Pluggable open data-plane exporter (`otlp-grpc`, `otlp-http`, `jsonl`).
pub struct DataExporter {
    meta: ResourceMeta,
    shared_agent_id: Arc<ArcSwap<String>>,
    sink: ExporterSink,
}

impl DataExporter {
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
                            "otlp-grpc requires XDR_OTLP_ENDPOINT or XDR_SERVER",
                        )
                    })?;
                let _: http::Uri = ep.parse().map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid OTLP/gRPC endpoint {ep:?}: {e}"),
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
                            "otlp-http requires XDR_OTLP_ENDPOINT or XDR_SERVER",
                        )
                    })?;
                let url = xdr_proto::topology::normalize_otlp_http_url(ep);
                let uri: http::Uri = url.parse().map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid OTLP/HTTP URL {ep:?}: {e}"),
                    )
                })?;
                if !matches!(uri.scheme_str(), Some("http" | "https")) || uri.authority().is_none()
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "OTLP/HTTP URL must be http(s) with host authority",
                    ));
                }
                let client = HttpClient::from_env().map_err(io::Error::other)?;
                ExporterSink::OtlpHttp { url, client }
            }
            DataSinkKind::Jsonl => {
                let target = match jsonl_path.map(str::trim).filter(|s| !s.is_empty()) {
                    None | Some("-") | Some("stdout") => JsonlTarget::Stdout,
                    Some(path) => JsonlTarget::File(PathBuf::from(path)),
                };
                ExporterSink::Jsonl { target }
            }
        };
        let shared_agent_id = Arc::new(ArcSwap::from_pointee(meta.agent_id.clone()));
        Ok(Self {
            meta,
            shared_agent_id,
            sink,
        })
    }

    /// Binds this exporter to a dynamically updated shared `agent_id` (`R-L4-C12`)
    /// so `ResourceMeta.agent_id` immediately reflects post-enrollment identity.
    pub fn with_shared_agent_id(mut self, agent_id: Arc<ArcSwap<String>>) -> Self {
        self.meta.agent_id = (**agent_id.load()).clone();
        self.shared_agent_id = agent_id;
        self
    }

    pub fn set_agent_id(&mut self, agent_id: impl Into<String>) {
        let id = agent_id.into();
        self.meta.agent_id = id.clone();
        self.shared_agent_id.store(Arc::new(id));
    }

    fn refresh_agent_id(&mut self) {
        let current = self.shared_agent_id.load();
        if self.meta.agent_id != **current {
            self.meta.agent_id = (**current).clone();
        }
    }

    /// Exports one batch of events; returns `Ok(())` ONLY when zero records are
    /// rejected (OTLP `partial_success.rejected_log_records == 0`) or JSONL is
    /// flushed and synced to disk.
    pub async fn export_batch(&mut self, events: &[AgentEvent]) -> io::Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        self.refresh_agent_id();
        match &mut self.sink {
            ExporterSink::OtlpGrpc { endpoint, client } => {
                if client.is_none() {
                    let ch = xdr_proto::tls::connect(endpoint)
                        .await
                        .map_err(|e| io::Error::other(format!("OTLP/gRPC connect failed: {e}")))?;
                    *client = Some(LogsServiceClient::new(ch));
                }
                let grpc = client.as_mut().expect("connected above");
                for chunk in events.chunks(EXPORT_CHUNK_EVENTS) {
                    let req = events_to_otlp_request(&self.meta, chunk);
                    let resp = match grpc.export(req).await {
                        Ok(r) => r.into_inner(),
                        Err(e) => {
                            *client = None;
                            return Err(io::Error::other(format!("OTLP/gRPC export failed: {e}")));
                        }
                    };
                    if let Some(partial) = resp.partial_success
                        && partial.rejected_log_records != 0
                    {
                        return Err(io::Error::other(format!(
                            "OTLP/gRPC partial rejection ({} records rejected: {})",
                            partial.rejected_log_records, partial.error_message
                        )));
                    }
                }
                Ok(())
            }
            ExporterSink::OtlpHttp { url, client } => {
                for chunk in events.chunks(EXPORT_CHUNK_EVENTS) {
                    let req = events_to_otlp_request(&self.meta, chunk);
                    let wire = req.encode_to_vec();
                    let resp = client
                        .post_bytes(url, "application/x-protobuf", wire, Duration::from_secs(30))
                        .await
                        .map_err(io::Error::other)?;
                    if !(200..300).contains(&resp.status) {
                        return Err(io::Error::other(format!(
                            "OTLP/HTTP returned HTTP {}",
                            resp.status
                        )));
                    }
                    xdr_proto::otlp::verify_otlp_http_export_response(&resp.body)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                }
                Ok(())
            }
            ExporterSink::Jsonl { target } => {
                let mut rendered = String::new();
                for ev in events {
                    let line = event_to_ocsf_jsonl(&self.meta, ev);
                    rendered.push_str(&line);
                    rendered.push('\n');
                }
                write_jsonl_target(target, rendered.as_bytes())
            }
        }
    }

    /// Exports and acknowledges all currently queued batches from `queue` until empty
    /// or the first transient failure.
    pub async fn drain_spool(&mut self, queue: &SpoolQueue) -> io::Result<usize> {
        let mut exported_events = 0usize;
        while let Some(batch) = queue.access(Spool::front).await? {
            self.export_batch(&batch.events).await?;
            let count = batch.events.len();
            let seq = batch.sequence;
            queue
                .access(move |spool| spool.acknowledge(seq, count as u64))
                .await?;
            exported_events += count;
        }
        Ok(exported_events)
    }
}

/// Continuously drains persisted batches from `queue` via `exporter` until `stop` fires.
pub async fn run_export_loop(
    queue: SpoolQueue,
    mut exporter: DataExporter,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut backoff = Duration::from_millis(200);
    loop {
        match exporter.drain_spool(&queue).await {
            Ok(count) => {
                if count > 0 {
                    backoff = Duration::from_millis(200);
                }
                if *stop.borrow() {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                    _ = stop.changed() => {}
                }
            }
            Err(err) => {
                eprintln!("xdr-ndr-sensor data export failed (retrying in {backoff:?}): {err}");
                if *stop.borrow() {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    _ = stop.changed() => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

fn write_jsonl_target(target: &JsonlTarget, bytes: &[u8]) -> io::Result<()> {
    match target {
        JsonlTarget::Stdout => {
            let mut out = io::stdout().lock();
            out.write_all(bytes)?;
            out.flush()
        }
        JsonlTarget::File(path) => {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            if let Ok(meta) = fs::symlink_metadata(path)
                && !meta.file_type().is_file()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "refusing to append JSONL output to symlink or non-regular file",
                ));
            }
            let mut opts = OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            let mut f = opts.open(path)?;
            f.write_all(bytes)?;
            f.flush()?;
            f.sync_data()
        }
    }
}

/// Builds default OTLP [`ResourceMeta`] for the network NDR sensor.
pub fn build_resource_meta(agent_id: impl Into<String>, upstream_mode: &str) -> ResourceMeta {
    ResourceMeta {
        agent_id: agent_id.into(),
        hostname: xdr_proto::resolve_effective_hostname(None),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        service_name: "xdr-ndr-sensor".to_string(),
        service_version: env!("CARGO_PKG_VERSION").to_string(),
        upstream_mode: upstream_mode.to_string(),
        probe_layer: "network".to_string(),
        extra_attributes: Vec::new(),
    }
}
