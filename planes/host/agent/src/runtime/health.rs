//! 独立状态快照；不从“有连接”推断采集完整，也不把未启用的内核阻断虚报为生效。
use crate::pb;
use crate::priority::Priority;
use pb::agent_service_client::AgentServiceClient;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 降级原因上限（字节）
#[cfg(target_os = "linux")]
const MAX_REASON: usize = 256;
/// 双向文本控制符（U+200E/F、U+202A–202E、U+2066–2069）能把通知里的文字顺序弄乱
#[cfg(target_os = "linux")]
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Capability {
    pub path: String,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "is_zero")]
    pub rebuilds: u32,
    #[serde(skip_serializing_if = "is_zero")]
    pub recoveries: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

#[derive(Clone, Copy, Default)]
pub struct Liveness {
    pub reason: Option<&'static str>,
    pub rebuilds: u32,
    pub recoveries: u32,
}

#[derive(Default)]
struct Capabilities {
    generation: u64,
    values: BTreeMap<String, Capability>,
    liveness: BTreeMap<String, Liveness>,
}

pub use xdr_spool::ReceiptHealth;

#[derive(Clone, Copy, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DroppedByPriority {
    pub critical: u64,
    pub standard: u64,
    pub low: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Stopping {
    pub at_unix_ms: i64,
    pub signal: &'static str,
    pub sender_pid: u32,
    pub sender_comm: String,
    pub system_state: String,
    pub shutdown: bool,
}

pub struct Health {
    boot_id: String,
    sequence: AtomicU64,
    pub dropped: Arc<AtomicU64>,
    dropped_critical: AtomicU64,
    dropped_standard: AtomicU64,
    dropped_low: AtomicU64,
    applied_config_version: AtomicU64,
    coexistence_mode: Mutex<&'static str>,
    upstream_mode: Mutex<&'static str>,
    control_mode: Mutex<&'static str>,
    data_sink: Mutex<&'static str>,
    signer_key_epoch: AtomicU64,
    root_trust_version: AtomicU64,
    applied_policy_version: AtomicU64,
    protection_mode: Mutex<&'static str>,
    configured_protection_mode: Mutex<&'static str>,
    active_lsm_rules: AtomicU64,
    lsm_kernel_attached: AtomicBool,
    ima_exec_block_available: AtomicBool,
    lsm_degrade_reason: Mutex<Option<String>>,
    policy_integrity_tampered: AtomicBool,
    bytes: AtomicU64,
    batches: AtomicU64,
    limit: AtomicU64,
    pub write_blocked: AtomicBool,
    last_contact_ms: AtomicU64,
    last_data_event_ms: AtomicU64,
    capabilities: Mutex<Capabilities>,
    receipts: Mutex<ReceiptHealth>,
    stopping: Mutex<Option<Stopping>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    boot_id: String,
    sequence: u64,
    reported_unix_ms: u64,
    applied_config_version: u64,
    coexistence_mode: &'static str,
    upstream_mode: &'static str,
    control_mode: &'static str,
    data_sink: &'static str,
    signer_key_epoch: u64,
    root_trust_version: u64,
    applied_policy_version: u64,
    protection_mode: &'static str,
    configured_protection_mode: &'static str,
    active_lsm_rules: u64,
    lsm_kernel_attached: bool,
    ima_exec_block_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    lsm_degrade_reason: Option<String>,
    policy_integrity_tampered: bool,
    queue_bytes: u64,
    queue_batches: u64,
    queue_limit_bytes: u64,
    dropped_events: u64,
    dropped_by_priority: DroppedByPriority,
    write_blocked: bool,
    capabilities: BTreeMap<String, Capability>,
    receipts: ReceiptHealth,
    #[serde(skip_serializing_if = "Option::is_none")]
    stopping: Option<Stopping>,
}

impl Health {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            boot_id: uuid::Uuid::new_v4().to_string(),
            sequence: AtomicU64::new(0),
            dropped: Arc::new(AtomicU64::new(0)),
            dropped_critical: AtomicU64::new(0),
            dropped_standard: AtomicU64::new(0),
            dropped_low: AtomicU64::new(0),
            applied_config_version: AtomicU64::new(0),
            coexistence_mode: Mutex::new("unified_single_probe"),
            upstream_mode: Mutex::new("direct"),
            control_mode: Mutex::new("grpc"),
            data_sink: Mutex::new("otlp-grpc"),
            signer_key_epoch: AtomicU64::new(0),
            root_trust_version: AtomicU64::new(0),
            applied_policy_version: AtomicU64::new(0),
            protection_mode: Mutex::new("disabled"),
            configured_protection_mode: Mutex::new("disabled"),
            active_lsm_rules: AtomicU64::new(0),
            lsm_kernel_attached: AtomicBool::new(false),
            ima_exec_block_available: AtomicBool::new(false),
            lsm_degrade_reason: Mutex::new(None),
            policy_integrity_tampered: AtomicBool::new(false),
            bytes: AtomicU64::new(0),
            batches: AtomicU64::new(0),
            limit: AtomicU64::new(0),
            write_blocked: AtomicBool::new(false),
            last_contact_ms: AtomicU64::new(0),
            last_data_event_ms: AtomicU64::new(crate::status_proto::now_ms()),
            capabilities: Mutex::new(Capabilities::default()),
            receipts: Mutex::new(ReceiptHealth::default()),
            stopping: Mutex::new(None),
        })
    }

    pub fn last_contact_ms(&self) -> u64 {
        self.last_contact_ms.load(Ordering::Relaxed)
    }

    pub fn touch_contact(&self) {
        self.last_contact_ms
            .store(crate::status_proto::now_ms(), Ordering::Relaxed);
    }

    pub fn last_data_event_ms(&self) -> u64 {
        self.last_data_event_ms.load(Ordering::Relaxed)
    }

    pub fn touch_data_event(&self) {
        self.last_data_event_ms
            .store(crate::status_proto::now_ms(), Ordering::Relaxed);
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

    pub fn dropped_by_priority(&self) -> DroppedByPriority {
        DroppedByPriority {
            critical: self.dropped_critical.load(Ordering::Relaxed),
            standard: self.dropped_standard.load(Ordering::Relaxed),
            low: self.dropped_low.load(Ordering::Relaxed),
        }
    }

    pub fn set_config_posture(&self, version: u64, coexistence_mode: &'static str) {
        self.applied_config_version
            .store(version, Ordering::Relaxed);
        *self
            .coexistence_mode
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = coexistence_mode;
    }

    pub fn set_upstream_mode(&self, mode: &'static str) {
        *self.upstream_mode.lock().unwrap_or_else(|e| e.into_inner()) = mode;
    }

    pub fn set_control_mode(&self, mode: &'static str) {
        *self.control_mode.lock().unwrap_or_else(|e| e.into_inner()) = mode;
    }

    pub fn control_mode(&self) -> &'static str {
        *self.control_mode.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_data_sink(&self, sink: &'static str) {
        *self.data_sink.lock().unwrap_or_else(|e| e.into_inner()) = sink;
    }

    pub fn set_trust_posture(&self, root_version: u64, signer_key_epoch: u64) {
        self.root_trust_version
            .store(root_version, Ordering::Relaxed);
        self.signer_key_epoch
            .store(signer_key_epoch, Ordering::Relaxed);
    }

    pub fn set_policy_integrity_tampered(&self, tampered: bool, reason: Option<String>) {
        self.policy_integrity_tampered
            .store(tampered, Ordering::Relaxed);
        if tampered {
            self.applied_policy_version.store(0, Ordering::Relaxed);
            self.active_lsm_rules.store(0, Ordering::Relaxed);
            self.lsm_kernel_attached.store(false, Ordering::Relaxed);
            *self
                .protection_mode
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = "unavailable";
            *self
                .lsm_degrade_reason
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = reason;
        }
    }

    #[cfg(test)]
    pub fn policy_integrity_tampered(&self) -> bool {
        self.policy_integrity_tampered.load(Ordering::Relaxed)
    }

    pub fn applied_config_version(&self) -> u64 {
        self.applied_config_version.load(Ordering::Relaxed)
    }

    pub fn set_policy_posture(
        &self,
        version: u64,
        effective_mode: &'static str,
        configured_mode: &'static str,
        active_rules: usize,
        kernel_attached: bool,
        degrade_reason: Option<String>,
    ) {
        self.applied_policy_version
            .store(version, Ordering::Relaxed);
        *self
            .protection_mode
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = effective_mode;
        *self
            .configured_protection_mode
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = configured_mode;
        self.active_lsm_rules
            .store(active_rules as u64, Ordering::Relaxed);
        self.lsm_kernel_attached
            .store(kernel_attached, Ordering::Relaxed);
        *self
            .lsm_degrade_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = degrade_reason;
    }

    #[cfg_attr(not(all(target_os = "linux", feature = "execblock")), allow(dead_code))]
    pub fn set_ima_exec_block_available(&self, available: bool) {
        self.ima_exec_block_available
            .store(available, Ordering::Relaxed);
    }

    pub fn applied_policy_version(&self) -> u64 {
        self.applied_policy_version.load(Ordering::Relaxed)
    }

    pub fn protection_mode(&self) -> &'static str {
        *self
            .protection_mode
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub fn collection(&self) -> crate::status_proto::Collection {
        use crate::status_proto::Collection;
        let caps = self.capabilities();
        if caps.is_empty() {
            Collection::Starting
        } else if caps.values().any(|c| c.state == "degraded") {
            Collection::Degraded
        } else {
            Collection::Ok
        }
    }

    pub fn stopping(&self, stopping: Stopping) {
        *self.stopping.lock().unwrap_or_else(|e| e.into_inner()) = Some(stopping);
    }

    pub fn queued_batches(&self) -> u64 {
        self.batches.load(Ordering::Relaxed)
    }
    pub fn receipts(&self, stats: ReceiptHealth) {
        *self.receipts.lock().unwrap_or_else(|e| e.into_inner()) = stats;
    }
    pub fn queue(&self, bytes: u64, batches: usize, limit: u64) {
        self.bytes.store(bytes, Ordering::Relaxed);
        self.batches.store(batches as u64, Ordering::Relaxed);
        self.limit.store(limit, Ordering::Relaxed);
    }
    pub fn begin(&self, enabled: &[(&str, bool)]) -> u64 {
        let mut caps = self.capabilities.lock().unwrap_or_else(|e| e.into_inner());
        caps.generation += 1;
        caps.values = enabled
            .iter()
            .map(|(name, on)| {
                (
                    name.to_string(),
                    Capability {
                        path: String::new(),
                        state: if *on { "unknown" } else { "disabled" }.into(),
                        ..Default::default()
                    },
                )
            })
            .collect();
        caps.liveness.clear();
        caps.generation
    }
    pub fn capability(&self, generation: u64, name: &str, path: &str, state: &str) {
        self.set(
            generation,
            name,
            Capability {
                path: path.into(),
                state: state.into(),
                ..Default::default()
            },
        );
    }
    #[cfg(target_os = "linux")]
    pub fn degraded(&self, generation: u64, name: &str, path: &str, reason: &str) {
        let reason: String = reason
            .chars()
            .map(|c| {
                if c.is_control() || is_bidi_control(c) {
                    '?'
                } else {
                    c
                }
            })
            .collect();
        let reason = &reason[..reason.floor_char_boundary(MAX_REASON)];
        self.set(
            generation,
            name,
            Capability {
                path: path.into(),
                state: "degraded".into(),
                reason: Some(reason.into()),
                ..Default::default()
            },
        );
    }
    fn set(&self, generation: u64, name: &str, capability: Capability) {
        let mut caps = self.capabilities.lock().unwrap_or_else(|e| e.into_inner());
        if caps.generation == generation {
            caps.values.insert(name.into(), capability);
        }
    }
    #[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
    pub fn liveness(&self, generation: u64, name: &str, liveness: Liveness) {
        let mut caps = self.capabilities.lock().unwrap_or_else(|e| e.into_inner());
        if caps.generation == generation {
            caps.liveness.insert(name.into(), liveness);
        }
    }
    fn capabilities(&self) -> BTreeMap<String, Capability> {
        let caps = self.capabilities.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = caps.values.clone();
        for (name, l) in &caps.liveness {
            let Some(c) = out.get_mut(name) else {
                continue;
            };
            c.recoveries = l.recoveries;
            if let Some(reason) = l.reason
                && (c.state == "active" || c.state == "degraded")
            {
                c.state = "degraded".into();
                c.reason = Some(reason.into());
                c.rebuilds = l.rebuilds;
            }
        }
        out
    }
    fn build_snapshot(&self) -> Snapshot {
        let coexistence_mode = *self
            .coexistence_mode
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let upstream_mode = *self.upstream_mode.lock().unwrap_or_else(|e| e.into_inner());
        let control_mode = *self.control_mode.lock().unwrap_or_else(|e| e.into_inner());
        let data_sink = *self.data_sink.lock().unwrap_or_else(|e| e.into_inner());
        let protection_mode = self.protection_mode();
        let configured_protection_mode = *self
            .configured_protection_mode
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let lsm_degrade_reason = self
            .lsm_degrade_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        Snapshot {
            receipts: self
                .receipts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            boot_id: self.boot_id.clone(),
            sequence: self.sequence.fetch_add(1, Ordering::Relaxed) + 1,
            reported_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64,
            applied_config_version: self.applied_config_version(),
            coexistence_mode,
            upstream_mode,
            control_mode,
            data_sink,
            signer_key_epoch: self.signer_key_epoch.load(Ordering::Relaxed),
            root_trust_version: self.root_trust_version.load(Ordering::Relaxed),
            applied_policy_version: self.applied_policy_version(),
            protection_mode,
            configured_protection_mode,
            active_lsm_rules: self.active_lsm_rules.load(Ordering::Relaxed),
            lsm_kernel_attached: self.lsm_kernel_attached.load(Ordering::Relaxed),
            ima_exec_block_available: self.ima_exec_block_available.load(Ordering::Relaxed),
            lsm_degrade_reason,
            policy_integrity_tampered: self.policy_integrity_tampered.load(Ordering::Relaxed),
            queue_bytes: self.bytes.load(Ordering::Relaxed),
            queue_batches: self.batches.load(Ordering::Relaxed),
            queue_limit_bytes: self.limit.load(Ordering::Relaxed),
            dropped_events: self.dropped.load(Ordering::Relaxed),
            dropped_by_priority: self.dropped_by_priority(),
            write_blocked: self.write_blocked.load(Ordering::Relaxed),
            capabilities: self.capabilities(),
            stopping: self
                .stopping
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        }
    }

    pub(crate) fn json(&self) -> String {
        serde_json::to_string(&self.build_snapshot()).expect("状态快照不含非 JSON 类型")
    }

    pub(crate) fn snapshot_json(&self) -> serde_json::Value {
        serde_json::to_value(self.build_snapshot()).expect("状态快照不含非 JSON 类型")
    }
}

pub async fn report(
    mut client: AgentServiceClient<tonic::transport::Channel>,
    agent_id: String,
    health: Arc<Health>,
    keepalive_interval: Duration,
) {
    let period = Duration::from_secs(15)
        .min(keepalive_interval)
        .max(Duration::from_millis(250));
    loop {
        if let Err(err) = send(&mut client, &agent_id, &health, Duration::from_secs(5)).await {
            if err.code() == tonic::Code::Unimplemented {
                eprintln!("服务端尚不支持采集状态上报");
                return;
            }
            eprintln!("采集状态上报失败：{}", err.code());
        }
        tokio::time::sleep(period).await;
    }
}

pub async fn send(
    client: &mut AgentServiceClient<tonic::transport::Channel>,
    agent_id: &str,
    health: &Health,
    timeout: Duration,
) -> Result<(), tonic::Status> {
    let mut request = tonic::Request::new(pb::HealthRequest {
        agent_id: agent_id.to_string(),
        health_json: health.json(),
    });
    request.set_timeout(timeout);
    tokio::time::timeout(timeout, client.report_health(request))
        .await
        .map_err(|_| tonic::Status::deadline_exceeded("采集状态上报超时"))??;
    health.touch_contact();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn old_collector_cannot_overwrite_new_configuration_and_reports_policy_and_priority_drops() {
        let health = Health::new();
        let initial: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert_eq!(initial["upstreamMode"], "direct");
        assert_eq!(initial["controlMode"], "grpc");
        assert_eq!(initial["dataSink"], "otlp-grpc");
        assert_eq!(initial["signerKeyEpoch"], 0);
        assert_eq!(initial["rootTrustVersion"], 0);
        assert_eq!(initial["policyIntegrityTampered"], false);
        health.set_upstream_mode("master");
        health.set_control_mode("https-json");
        health.set_data_sink("otlp-http");
        health.set_trust_posture(2, 5);
        health.set_config_posture(7, "modular_selective");
        health.set_policy_posture(12, "enforcing", "enforcing", 4, true, None);
        let first = health.begin(&[("process", false), ("files", true)]);
        health.capability(first, "files", "fanotify", "active");
        let next = health.begin(&[("process", true), ("network", false)]);
        health.capability(first, "process", "etw", "active");
        let value = health.snapshot_json();
        assert_eq!(value["capabilities"]["process"]["state"], "unknown");
        assert_eq!(value["capabilities"]["network"]["state"], "disabled");
        assert_eq!(value["appliedConfigVersion"], 7);
        assert_eq!(value["coexistenceMode"], "modular_selective");
        assert_eq!(value["upstreamMode"], "master");
        assert_eq!(value["controlMode"], "https-json");
        assert_eq!(value["dataSink"], "otlp-http");
        assert_eq!(value["rootTrustVersion"], 2);
        assert_eq!(value["signerKeyEpoch"], 5);
        assert_eq!(value["appliedPolicyVersion"], 12);
        assert_eq!(value["protectionMode"], "enforcing");
        assert_eq!(value["activeLsmRules"], 4);
        assert_eq!(value["lsmKernelAttached"], true);
        assert_eq!(value["policyIntegrityTampered"], false);

        health.set_policy_integrity_tampered(true, Some("DSSE 篡改".into()));
        assert!(health.policy_integrity_tampered());
        let tampered = health.snapshot_json();
        assert_eq!(tampered["policyIntegrityTampered"], true);
        assert_eq!(tampered["protectionMode"], "unavailable");
        assert_eq!(tampered["lsmKernelAttached"], false);
        assert_eq!(tampered["lsmDegradeReason"], "DSSE 篡改");

        health.capability(next, "process", "netlink", "active");
        health.record_drop(Priority::Low, 5);
        health.record_drop(Priority::Standard, 2);
        let value: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert_eq!(value["droppedEvents"], 7);
        assert_eq!(value["droppedByPriority"]["low"], 5);
        assert_eq!(value["droppedByPriority"]["standard"], 2);
        assert_eq!(value["droppedByPriority"]["critical"], 0);
        assert_eq!(value["sequence"], 4);
    }

    #[test]
    fn ima_exec_block_available_defaults_false_and_reflects_updates() {
        let health = Health::new();
        let initial = health.snapshot_json();
        assert_eq!(initial["imaExecBlockAvailable"], false);

        health.set_ima_exec_block_available(true);
        assert_eq!(health.snapshot_json()["imaExecBlockAvailable"], true);

        let serialized: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert_eq!(serialized["imaExecBlockAvailable"], true);

        health.set_ima_exec_block_available(false);
        assert_eq!(health.snapshot_json()["imaExecBlockAvailable"], false);
    }

    #[test]
    fn stopping_is_reported_only_after_stop_with_newer_sequence() {
        let health = Health::new();
        let before: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert!(before.get("stopping").is_none());
        health.stopping(Stopping {
            at_unix_ms: 1_700_000_000_123,
            signal: "SIGTERM",
            sender_pid: 1,
            sender_comm: "systemd".into(),
            system_state: "running".into(),
            shutdown: false,
        });
        let after: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert!(after["sequence"].as_u64() > before["sequence"].as_u64());
        assert_eq!(after["stopping"]["signal"], "SIGTERM");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn degraded_carries_bounded_reason() {
        let health = Health::new();
        let generation = health.begin(&[("software", true)]);
        health.degraded(generation, "software", "rpm", &"包".repeat(100));
        let value: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        let software = &value["capabilities"]["software"];
        assert_eq!(software["state"], "degraded");
        let reason = software["reason"].as_str().unwrap();
        assert_eq!(reason.len(), 255);
        health.degraded(generation, "software", "rpm", "a\tb\u{202E}c\u{1b}");
        let value: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert_eq!(value["capabilities"]["software"]["reason"], "a?b?c?");
    }

    fn silent(rebuilds: u32, recoveries: u32) -> Liveness {
        Liveness {
            reason: Some("收不到"),
            rebuilds,
            recoveries,
        }
    }

    #[test]
    fn silence_overlays_reported_state() {
        let health = Health::new();
        let generation = health.begin(&[("process", true), ("files", true)]);
        health.capability(generation, "process", "etw", "active");
        health.capability(generation, "files", "rdcw", "unavailable");
        health.liveness(generation, "process", silent(2, 0));
        health.liveness(generation, "files", silent(1, 0));
        let value: serde_json::Value = serde_json::from_str(&health.json()).unwrap();
        assert_eq!(value["capabilities"]["process"]["state"], "degraded");
        assert_eq!(value["capabilities"]["process"]["rebuilds"], 2);
        assert_eq!(value["capabilities"]["files"]["state"], "unavailable");
    }
}
