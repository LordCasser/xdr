//! Lock-free health and self-audit posture tracking for `xdr-ndr-sensor`.
//!
//! Surfaces Linux `AF_PACKET` `PACKET_STATISTICS` kernel drops, worker engine
//! telemetry, `Spool` backlog & priority drops, receipt health, TUF-lite trust
//! epochs, and boot-time `network-policy.dsse.json` integrity tamper state.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use xdr_netsec_engine::WorkerStats;
use xdr_spool::{Priority, ReceiptHealth};

#[derive(Clone, Copy, Default, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DroppedByPriority {
    pub critical: u64,
    pub standard: u64,
    pub low: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthSnapshot {
    pub boot_id: String,
    pub sequence: u64,
    pub reported_unix_ms: u64,
    pub probe_layer: &'static str,
    pub upstream_mode: &'static str,
    pub control_mode: &'static str,
    pub data_sink: &'static str,
    pub capture_backend: String,
    pub signer_key_epoch: u64,
    pub root_trust_version: u64,
    pub applied_network_policy_version: u64,
    pub passive_mode: &'static str,
    pub active_dpi_rules: u64,
    pub policy_integrity_tampered: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_tamper_reason: Option<String>,
    pub kernel_rx_packets: u64,
    pub kernel_rx_drops: u64,
    pub kernel_freeze_q_cnt: u64,
    pub engine_packets_processed: u64,
    pub engine_bytes_processed: u64,
    pub engine_active_sessions: u64,
    pub engine_flows_shunted: u64,
    pub engine_findings_emitted: u64,
    pub engine_files_carved: u64,
    pub queue_bytes: u64,
    pub queue_batches: u64,
    pub queue_limit_bytes: u64,
    pub dropped_events: u64,
    pub dropped_by_priority: DroppedByPriority,
    pub write_blocked: bool,
    pub receipts: ReceiptHealth,
    pub keepalive_sent: u64,
}

pub struct SensorHealth {
    boot_id: String,
    sequence: AtomicU64,
    upstream_mode: Mutex<&'static str>,
    control_mode: Mutex<&'static str>,
    data_sink: Mutex<&'static str>,
    capture_backend: Mutex<String>,
    signer_key_epoch: AtomicU64,
    root_trust_version: AtomicU64,
    applied_network_policy_version: AtomicU64,
    passive_mode: Mutex<&'static str>,
    active_dpi_rules: AtomicU64,
    policy_integrity_tampered: AtomicBool,
    policy_tamper_reason: Mutex<Option<String>>,
    kernel_rx_packets: AtomicU64,
    kernel_rx_drops: AtomicU64,
    kernel_freeze_q_cnt: AtomicU64,
    worker_stats: Mutex<Vec<WorkerStats>>,
    queue_bytes: AtomicU64,
    queue_batches: AtomicU64,
    queue_limit_bytes: AtomicU64,
    dropped: AtomicU64,
    dropped_critical: AtomicU64,
    dropped_standard: AtomicU64,
    dropped_low: AtomicU64,
    pub write_blocked: AtomicBool,
    receipts: Mutex<ReceiptHealth>,
    keepalive_sent: AtomicU64,
    last_data_event_ms: AtomicU64,
}

impl SensorHealth {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            boot_id: uuid::Uuid::new_v4().to_string(),
            sequence: AtomicU64::new(0),
            upstream_mode: Mutex::new("direct"),
            control_mode: Mutex::new("grpc"),
            data_sink: Mutex::new("otlp-grpc"),
            capture_backend: Mutex::new("uninitialized".into()),
            signer_key_epoch: AtomicU64::new(0),
            root_trust_version: AtomicU64::new(0),
            applied_network_policy_version: AtomicU64::new(0),
            passive_mode: Mutex::new("alerting"),
            active_dpi_rules: AtomicU64::new(0),
            policy_integrity_tampered: AtomicBool::new(false),
            policy_tamper_reason: Mutex::new(None),
            kernel_rx_packets: AtomicU64::new(0),
            kernel_rx_drops: AtomicU64::new(0),
            kernel_freeze_q_cnt: AtomicU64::new(0),
            worker_stats: Mutex::new(Vec::new()),
            queue_bytes: AtomicU64::new(0),
            queue_batches: AtomicU64::new(0),
            queue_limit_bytes: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            dropped_critical: AtomicU64::new(0),
            dropped_standard: AtomicU64::new(0),
            dropped_low: AtomicU64::new(0),
            write_blocked: AtomicBool::new(false),
            receipts: Mutex::new(ReceiptHealth::default()),
            keepalive_sent: AtomicU64::new(0),
            last_data_event_ms: AtomicU64::new(now_unix_ms()),
        })
    }

    pub fn set_topology(
        &self,
        upstream_mode: &'static str,
        control_mode: &'static str,
        data_sink: &'static str,
    ) {
        *self.upstream_mode.lock().unwrap_or_else(|e| e.into_inner()) = upstream_mode;
        *self.control_mode.lock().unwrap_or_else(|e| e.into_inner()) = control_mode;
        *self.data_sink.lock().unwrap_or_else(|e| e.into_inner()) = data_sink;
    }

    pub fn set_capture_backend(&self, backend: impl Into<String>) {
        *self
            .capture_backend
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = backend.into();
    }

    pub fn capture_backend(&self) -> String {
        self.capture_backend
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_trust_posture(&self, signer_key_epoch: u64, root_trust_version: u64) {
        self.signer_key_epoch
            .store(signer_key_epoch, Ordering::Relaxed);
        self.root_trust_version
            .store(root_trust_version, Ordering::Relaxed);
    }

    pub fn set_policy_posture(
        &self,
        version: u64,
        passive_mode: &'static str,
        active_dpi_rules: usize,
    ) {
        self.applied_network_policy_version
            .store(version, Ordering::Relaxed);
        *self.passive_mode.lock().unwrap_or_else(|e| e.into_inner()) = passive_mode;
        self.active_dpi_rules
            .store(active_dpi_rules as u64, Ordering::Relaxed);
    }

    pub fn set_policy_integrity_tampered(&self, tampered: bool, reason: Option<String>) {
        self.policy_integrity_tampered
            .store(tampered, Ordering::Relaxed);
        *self
            .policy_tamper_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = reason;
    }

    pub fn policy_integrity_tampered(&self) -> bool {
        self.policy_integrity_tampered.load(Ordering::Relaxed)
    }

    pub fn applied_network_policy_version(&self) -> u64 {
        self.applied_network_policy_version.load(Ordering::Relaxed)
    }

    pub fn signer_key_epoch(&self) -> u64 {
        self.signer_key_epoch.load(Ordering::Relaxed)
    }

    pub fn root_trust_version(&self) -> u64 {
        self.root_trust_version.load(Ordering::Relaxed)
    }

    pub fn add_kernel_stats(&self, packets: u64, drops: u64, freeze_q_cnt: u64) {
        self.kernel_rx_packets.fetch_add(packets, Ordering::Relaxed);
        self.kernel_rx_drops.fetch_add(drops, Ordering::Relaxed);
        self.kernel_freeze_q_cnt
            .fetch_add(freeze_q_cnt, Ordering::Relaxed);
    }

    pub fn kernel_rx_drops(&self) -> u64 {
        self.kernel_rx_drops.load(Ordering::Relaxed)
    }

    /// Initializes or resets per-worker stats slots for `num_workers` capture workers.
    pub fn init_workers(&self, num_workers: usize) {
        let mut vec = self.worker_stats.lock().unwrap_or_else(|e| e.into_inner());
        vec.clear();
        vec.resize(num_workers.max(1), WorkerStats::default());
    }

    /// Updates cumulative telemetry counters for a single `worker_id` without
    /// clobbering other workers' counters (`R-L4-C04`).
    pub fn update_worker_stats(&self, worker_id: usize, stats: WorkerStats) {
        let mut vec = self.worker_stats.lock().unwrap_or_else(|e| e.into_inner());
        if worker_id >= vec.len() {
            vec.resize(worker_id + 1, WorkerStats::default());
        }
        vec[worker_id] = stats;
    }

    /// Returns exact summed [`WorkerStats`] across all active workers.
    pub fn aggregated_worker_stats(&self) -> WorkerStats {
        let vec = self.worker_stats.lock().unwrap_or_else(|e| e.into_inner());
        let mut sum = WorkerStats::default();
        for w in vec.iter() {
            sum.packets_processed = sum.packets_processed.saturating_add(w.packets_processed);
            sum.bytes_processed = sum.bytes_processed.saturating_add(w.bytes_processed);
            sum.malformed_frames = sum.malformed_frames.saturating_add(w.malformed_frames);
            sum.bad_checksum_dropped = sum
                .bad_checksum_dropped
                .saturating_add(w.bad_checksum_dropped);
            sum.tunnel_depth_exceeded = sum
                .tunnel_depth_exceeded
                .saturating_add(w.tunnel_depth_exceeded);
            sum.ip_fragments_reassembled = sum
                .ip_fragments_reassembled
                .saturating_add(w.ip_fragments_reassembled);
            sum.active_sessions = sum.active_sessions.saturating_add(w.active_sessions);
            sum.sessions_evicted = sum.sessions_evicted.saturating_add(w.sessions_evicted);
            sum.flows_shunted = sum.flows_shunted.saturating_add(w.flows_shunted);
            sum.shunted_packets = sum.shunted_packets.saturating_add(w.shunted_packets);
            sum.shunted_bytes = sum.shunted_bytes.saturating_add(w.shunted_bytes);
            sum.tcp_gaps = sum.tcp_gaps.saturating_add(w.tcp_gaps);
            sum.tcp_overlap_evasions = sum
                .tcp_overlap_evasions
                .saturating_add(w.tcp_overlap_evasions);
            sum.paws_rejected = sum.paws_rejected.saturating_add(w.paws_rejected);
            sum.spoofed_rst_dropped = sum
                .spoofed_rst_dropped
                .saturating_add(w.spoofed_rst_dropped);
            sum.fuel_exhausted = sum.fuel_exhausted.saturating_add(w.fuel_exhausted);
            sum.dns_loops_rejected = sum.dns_loops_rejected.saturating_add(w.dns_loops_rejected);
            sum.files_carved = sum.files_carved.saturating_add(w.files_carved);
            sum.findings_emitted = sum.findings_emitted.saturating_add(w.findings_emitted);
        }
        sum
    }

    pub fn queue(&self, bytes: u64, batches: usize, limit: u64) {
        self.queue_bytes.store(bytes, Ordering::Relaxed);
        self.queue_batches.store(batches as u64, Ordering::Relaxed);
        self.queue_limit_bytes.store(limit, Ordering::Relaxed);
    }

    pub fn queued_batches(&self) -> u64 {
        self.queue_batches.load(Ordering::Relaxed)
    }

    pub fn receipts(&self, stats: ReceiptHealth) {
        *self.receipts.lock().unwrap_or_else(|e| e.into_inner()) = stats;
    }

    pub fn record_drop(&self, priority: Priority, count: u64) {
        if count == 0 {
            return;
        }
        self.dropped.fetch_add(count, Ordering::Relaxed);
        match priority {
            Priority::Critical => self.dropped_critical.fetch_add(count, Ordering::Relaxed),
            Priority::Standard => self.dropped_standard.fetch_add(count, Ordering::Relaxed),
            Priority::Low => self.dropped_low.fetch_add(count, Ordering::Relaxed),
        };
    }

    pub fn touch_data_event(&self) {
        self.last_data_event_ms
            .store(now_unix_ms(), Ordering::Relaxed);
    }

    pub fn last_data_event_ms(&self) -> u64 {
        self.last_data_event_ms.load(Ordering::Relaxed)
    }

    pub fn record_keepalive_sent(&self) {
        self.keepalive_sent.fetch_add(1, Ordering::Relaxed);
        self.touch_data_event();
    }

    pub fn snapshot(&self) -> HealthSnapshot {
        let seq = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        let eng = self.aggregated_worker_stats();
        HealthSnapshot {
            boot_id: self.boot_id.clone(),
            sequence: seq,
            reported_unix_ms: now_unix_ms(),
            probe_layer: "network",
            upstream_mode: *self.upstream_mode.lock().unwrap_or_else(|e| e.into_inner()),
            control_mode: *self.control_mode.lock().unwrap_or_else(|e| e.into_inner()),
            data_sink: *self.data_sink.lock().unwrap_or_else(|e| e.into_inner()),
            capture_backend: self.capture_backend(),
            signer_key_epoch: self.signer_key_epoch.load(Ordering::Relaxed),
            root_trust_version: self.root_trust_version.load(Ordering::Relaxed),
            applied_network_policy_version: self
                .applied_network_policy_version
                .load(Ordering::Relaxed),
            passive_mode: *self.passive_mode.lock().unwrap_or_else(|e| e.into_inner()),
            active_dpi_rules: self.active_dpi_rules.load(Ordering::Relaxed),
            policy_integrity_tampered: self.policy_integrity_tampered.load(Ordering::Relaxed),
            policy_tamper_reason: self
                .policy_tamper_reason
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            kernel_rx_packets: self.kernel_rx_packets.load(Ordering::Relaxed),
            kernel_rx_drops: self.kernel_rx_drops.load(Ordering::Relaxed),
            kernel_freeze_q_cnt: self.kernel_freeze_q_cnt.load(Ordering::Relaxed),
            engine_packets_processed: eng.packets_processed,
            engine_bytes_processed: eng.bytes_processed,
            engine_active_sessions: eng.active_sessions as u64,
            engine_flows_shunted: eng.flows_shunted,
            engine_findings_emitted: eng.findings_emitted,
            engine_files_carved: eng.files_carved,
            queue_bytes: self.queue_bytes.load(Ordering::Relaxed),
            queue_batches: self.queue_batches.load(Ordering::Relaxed),
            queue_limit_bytes: self.queue_limit_bytes.load(Ordering::Relaxed),
            dropped_events: self.dropped.load(Ordering::Relaxed),
            dropped_by_priority: DroppedByPriority {
                critical: self.dropped_critical.load(Ordering::Relaxed),
                standard: self.dropped_standard.load(Ordering::Relaxed),
                low: self.dropped_low.load(Ordering::Relaxed),
            },
            write_blocked: self.write_blocked.load(Ordering::Relaxed),
            receipts: self
                .receipts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            keepalive_sent: self.keepalive_sent.load(Ordering::Relaxed),
        }
    }

    pub fn snapshot_json(&self) -> String {
        serde_json::to_string(&self.snapshot()).unwrap_or_else(|_| "{}".to_string())
    }
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn now_unix_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
