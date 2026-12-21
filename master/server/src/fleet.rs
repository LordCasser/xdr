//! Fleet probe registry, mTLS certificate-to-`agent_id` identity binding,
//! normalized shared-IP (`non_unique_ip`) detection, health state machine,
//! and anti-poisoning bounded clock calibration.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use xdr_proto::pb;

use crate::conduits::tls_util::{PeerIdentity, unix_now_ms, write_atomic};
use crate::config::{canonicalize_ip, parse_canonical_ip};

/// Maximum reported IP addresses retained per probe (bounds memory & prevents poisoning).
pub const MAX_REPORTED_IPS_PER_PROBE: usize = 32;
/// Maximum byte length of string fields in `RegistrationInput` (`REV-M13`).
pub const MAX_REG_FIELD_LEN: usize = 256;
/// Maximum number of labels accepted in `RegistrationInput` (`REV-M13`).
pub const MAX_REG_LABELS_COUNT: usize = 64;
/// Maximum byte length of each label key in `RegistrationInput` (`REV-M13`).
pub const MAX_REG_LABEL_KEY_LEN: usize = 128;
/// Maximum byte length of each label value in `RegistrationInput` (`REV-M13`).
pub const MAX_REG_LABEL_VAL_LEN: usize = 512;
/// Maximum raw `ip_addrs` entries inspected during registration (`REV-M13`).
pub const MAX_RAW_REG_IP_ADDRS: usize = 256;
/// Rolling sample window for median clock offset calculation.
pub const CLOCK_SAMPLE_WINDOW: usize = 9;
/// Hard clamp on calibrated clock offset: ±15 minutes (`900_000_000_000 ns`).
pub const MAX_CLOCK_OFFSET_NS: i64 = 15 * 60 * 1_000_000_000;
/// Future timestamp skew threshold before clamping & flagging `timestamp_anomaly` (60s).
pub const FUTURE_EVENT_SKEW_NS: i64 = 60 * 1_000_000_000;
/// Past-timestamp divergence threshold for live non-spooled events (60s).
pub const PAST_EVENT_DIVERGENCE_NS: i64 = 60 * 1_000_000_000;
/// Live backdate evasion detection window matching the exact-community_id fallback window (300s).
pub const LIVE_BACKDATE_WINDOW_NS: i64 = 300 * 1_000_000_000;
/// Number of consecutive clean heartbeats/events required to decay probe-level `timestamp_anomaly`.
pub const CLEAN_STREAK_FOR_ANOMALY_DECAY: u32 = 3;
/// Default offline probe IP claim expiration (24h).
pub const DEFAULT_OFFLINE_IP_TTL_MS: u64 = 24 * 3600 * 1000;

/// Normalizes isolation flags strictly according to the authenticated [`pb::ProbeLayer`].
///
/// Invariants:
/// - `!isolation_reported` -> `(false, false, false, false)`
/// - `ProbeLayer::Application` -> `(workload_isolated, workload_isolated, false, true)`
/// - `ProbeLayer::Host` -> `(host_isolated, false, host_isolated, true)`
/// - `ProbeLayer::Master | ProbeLayer::Network | ProbeLayer::Cloud | ProbeLayer::Unspecified`
///   -> `(false, false, false, false)` (fail-closed)
pub fn normalize_layer_isolation(
    layer: pb::ProbeLayer,
    workload_isolated: bool,
    host_isolated: bool,
    isolation_reported: bool,
) -> (bool, bool, bool, bool) {
    if !isolation_reported {
        return (false, false, false, false);
    }
    match layer {
        pb::ProbeLayer::Application => (workload_isolated, workload_isolated, false, true),
        pb::ProbeLayer::Host => (host_isolated, false, host_isolated, true),
        pb::ProbeLayer::Master
        | pb::ProbeLayer::Network
        | pb::ProbeLayer::Cloud
        | pb::ProbeLayer::Unspecified => (false, false, false, false),
    }
}

/// Probe health state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeHealthState {
    Healthy,
    Degraded,
    Stale,
    Offline,
    /// Descendant probe sitting behind a disconnected sub-Master (suppresses leaf alarm storm).
    BehindBrokenMaster,
}

/// Untrusted client-reported graceful stop metadata (`Health.stopping`).
/// NEVER directly suppresses watchdog alerts; only grants a brief grace window before mandatory back-check,
/// and continues passive-witness monitoring even after initial back-check completes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoppingReport {
    pub observed_at_ms: u64,
    pub shutdown: bool,
    pub signal: String,
    pub backcheck_completed: bool,
    #[serde(default)]
    pub tamper_escalated: bool,
}

/// Bounded anti-poisoning clock calibrator per probe.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockCalibrator {
    /// Recent `(received_ms - reported_ms) * 1_000_000` samples (max 9).
    samples_ns: VecDeque<i64>,
    /// Current calibrated offset (`server_ns - probe_ns`), clamped to `±15 min`.
    pub clock_offset_ns: i64,
    /// `true` when raw median skew exceeded `±15 min` (attacker or broken NTP).
    pub clock_skew_excessive: bool,
    /// Probe-level anomaly flag; decays automatically after consecutive clean heartbeats/events.
    pub timestamp_anomaly: bool,
    /// Most recent clean live calibrated timestamp observed (detects abrupt backward jumps).
    #[serde(default)]
    last_calibrated_ts_ns: Option<i64>,
    /// Most recent control heartbeat arrival timestamp in ms.
    #[serde(default)]
    last_heartbeat_received_ms: Option<u64>,
    /// Consecutive clean heartbeats/events observed since last anomaly.
    #[serde(default)]
    clean_streak: u32,
}

/// Result of calibrating an incoming event timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CalibratedTimestamp {
    pub calibrated_ts_ns: i64,
    pub timestamp_anomaly: bool,
    pub was_future_clamped: bool,
}

impl ClockCalibrator {
    /// Records a heartbeat clock sample when `reported_unix_ms` is present (`> 0`).
    /// When `reported_unix_ms` is `None` or `0` (e.g., `RaspRuntime`), keeps `clock_offset_ns = 0`
    /// without marking skew or degrading health.
    pub fn record_heartbeat(&mut self, reported_unix_ms: Option<u64>, received_unix_ms: u64) {
        self.last_heartbeat_received_ms = Some(received_unix_ms);
        let Some(reported_ms) = reported_unix_ms.filter(|&v| v > 0) else {
            return;
        };
        let diff_ms = (received_unix_ms as i128) - (reported_ms as i128);
        let diff_ns =
            (diff_ms.saturating_mul(1_000_000)).clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        if self.samples_ns.len() >= CLOCK_SAMPLE_WINDOW {
            self.samples_ns.pop_front();
        }
        self.samples_ns.push_back(diff_ns);

        let mut sorted: Vec<i64> = self.samples_ns.iter().copied().collect();
        sorted.sort_unstable();
        let median = sorted[sorted.len() / 2];

        if median.unsigned_abs() > (MAX_CLOCK_OFFSET_NS as u64) {
            self.clock_skew_excessive = true;
            self.timestamp_anomaly = true;
            self.clean_streak = 0;
            self.clock_offset_ns = median.clamp(-MAX_CLOCK_OFFSET_NS, MAX_CLOCK_OFFSET_NS);
        } else {
            self.clock_skew_excessive = false;
            self.clock_offset_ns = median;
            self.clean_streak = self.clean_streak.saturating_add(1);
            if self.clean_streak >= CLEAN_STREAK_FOR_ANOMALY_DECAY {
                self.timestamp_anomaly = false;
            }
        }
    }

    /// Pure read-only preview calibration (zero state mutation; used during atomic OTLP validation).
    pub fn peek_calibrate_event(
        &self,
        raw_ts_ns: i64,
        arrival_ts_ns: i64,
        is_spooled: bool,
    ) -> CalibratedTimestamp {
        if raw_ts_ns <= 0 {
            return CalibratedTimestamp {
                calibrated_ts_ns: arrival_ts_ns,
                timestamp_anomaly: self.clock_skew_excessive,
                was_future_clamped: false,
            };
        }
        let mut calibrated = raw_ts_ns.saturating_add(self.clock_offset_ns);
        let mut was_future_clamped = false;
        let mut per_event_anomaly = self.clock_skew_excessive;

        // 1. Detect & clamp forged future timestamps (`calibrated > arrival + 60s`).
        if calibrated > arrival_ts_ns.saturating_add(FUTURE_EVENT_SKEW_NS) {
            calibrated = arrival_ts_ns;
            was_future_clamped = true;
            per_event_anomaly = true;
        }

        // 2. Cross-check forward jump relative to heartbeat-derived probe clock.
        if !self.samples_ns.is_empty() {
            let expected_probe_now = arrival_ts_ns.saturating_sub(self.clock_offset_ns);
            if raw_ts_ns > expected_probe_now.saturating_add(FUTURE_EVENT_SKEW_NS) {
                per_event_anomaly = true;
            }
        }

        // 3. Detect abrupt backward timestamp forgery on LIVE non-spooled events while
        //    distinguishing genuine late `Spool` replays (either explicitly marked spooled OR
        //    older than the live 5-minute window when no live event has moved ahead of them).
        if !is_spooled && !was_future_clamped {
            let abrupt_live_jump = self.last_calibrated_ts_ns.is_some_and(|last_cal| {
                calibrated < last_cal.saturating_sub(PAST_EVENT_DIVERGENCE_NS)
            });
            let arrival_ms = (arrival_ts_ns.max(0) as u64) / 1_000_000;
            let has_recent_heartbeat = self
                .last_heartbeat_received_ms
                .is_some_and(|hb_ms| arrival_ms.saturating_sub(hb_ms) <= 60_000);
            let live_backdate_gap = has_recent_heartbeat
                && calibrated < arrival_ts_ns.saturating_sub(PAST_EVENT_DIVERGENCE_NS)
                && calibrated >= arrival_ts_ns.saturating_sub(LIVE_BACKDATE_WINDOW_NS);
            if abrupt_live_jump || live_backdate_gap {
                per_event_anomaly = true;
            }
        }

        CalibratedTimestamp {
            calibrated_ts_ns: calibrated,
            timestamp_anomaly: per_event_anomaly,
            was_future_clamped,
        }
    }

    /// Calibrates an event timestamp and commits calibrator tracking state (with non-sticky decay).
    pub fn calibrate_event_with_spool(
        &mut self,
        raw_ts_ns: i64,
        arrival_ts_ns: i64,
        is_spooled: bool,
    ) -> CalibratedTimestamp {
        let res = self.peek_calibrate_event(raw_ts_ns, arrival_ts_ns, is_spooled);
        if res.timestamp_anomaly {
            self.timestamp_anomaly = true;
            self.clean_streak = 0;
        } else {
            self.clean_streak = self.clean_streak.saturating_add(1);
            if self.clean_streak >= CLEAN_STREAK_FOR_ANOMALY_DECAY {
                self.timestamp_anomaly = false;
            }
            // Track high-water mark of clean live events to detect subsequent abrupt backward jumps
            if !is_spooled
                && raw_ts_ns > 0
                && arrival_ts_ns.abs_diff(res.calibrated_ts_ns) <= (PAST_EVENT_DIVERGENCE_NS as u64)
            {
                let next_hwm = self
                    .last_calibrated_ts_ns
                    .map_or(res.calibrated_ts_ns, |prev| prev.max(res.calibrated_ts_ns));
                self.last_calibrated_ts_ns = Some(next_hwm);
            }
        }
        res
    }

    /// Calibrates a live non-spooled event timestamp against `arrival_ts_ns`.
    pub fn calibrate_event(&mut self, raw_ts_ns: i64, arrival_ts_ns: i64) -> CalibratedTimestamp {
        self.calibrate_event_with_spool(raw_ts_ns, arrival_ts_ns, false)
    }
}

/// Full probe / sub-Master record maintained in `FleetRegistry`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProbeRecord {
    pub agent_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_fp: Option<String>,
    pub probe_layer: i32,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub agent_version: String,
    pub group: String,
    pub runtime_kind: String,
    pub app_name: String,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// Immutable IP address extracted from the authenticated TCP/mTLS socket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub immutable_peer_ip: Option<IpAddr>,
    /// Operator-verified IP address (explicitly configured out-of-band via Admin API).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_ip: Option<IpAddr>,
    /// Self-reported IPs (canonicalized, capped at 32; NEVER trusted for active back-check).
    #[serde(default)]
    pub reported_ips: Vec<IpAddr>,
    pub config_version: u64,
    pub policy_version: u64,
    pub app_policy_version: u64,
    pub network_policy_version: u64,
    pub signer_key_epoch: u64,
    pub root_trust_version: u64,
    pub health_state: ProbeHealthState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub degraded_reason: Option<String>,
    pub policy_integrity_tampered: bool,
    pub registered_at_ms: u64,
    pub last_control_seen_ms: u64,
    pub last_data_seen_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_keepalive_secs: Option<u64>,
    pub effective_keepalive_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopping: Option<StoppingReport>,
    pub clock: ClockCalibrator,
    #[serde(default)]
    pub isolated: bool,
    #[serde(default)]
    pub workload_isolated: bool,
    #[serde(default)]
    pub host_isolated: bool,
    #[serde(default)]
    pub isolation_reported: bool,
    #[serde(skip)]
    pub last_isolation_cmd_dispatched_ms: u64,
}

impl ProbeRecord {
    pub fn probe_layer_enum(&self) -> pb::ProbeLayer {
        pb::ProbeLayer::try_from(self.probe_layer).unwrap_or(pb::ProbeLayer::Unspecified)
    }

    pub fn is_sub_master(&self) -> bool {
        self.probe_layer == pb::ProbeLayer::Master as i32
    }

    pub fn is_degraded_or_unhealthy(&self) -> bool {
        self.policy_integrity_tampered
            || matches!(
                self.health_state,
                ProbeHealthState::Degraded | ProbeHealthState::Stale | ProbeHealthState::Offline
            )
    }
}

/// Registration input normalized from either gRPC `RegisterRequest` or HTTP `HttpEnrollRequest`.
#[derive(Clone, Debug, Default)]
pub struct RegistrationInput {
    pub requested_agent_id: Option<String>,
    pub hostname: String,
    pub os: String,
    pub ip_addrs: Vec<String>,
    pub agent_version: String,
    pub arch: String,
    pub probe_layer: i32,
    pub runtime_kind: String,
    pub app_name: String,
    pub labels: BTreeMap<String, String>,
}

/// Parsed health update normalized from gRPC `HealthRequest` or HTTP `HttpPollRequest.health`.
#[derive(Clone, Debug, Default)]
pub struct ParsedHealthUpdate {
    pub reported_unix_ms: Option<u64>,
    pub config_version: Option<u64>,
    pub policy_version: Option<u64>,
    pub app_policy_version: Option<u64>,
    pub network_policy_version: Option<u64>,
    pub signer_key_epoch: Option<u64>,
    pub root_trust_version: Option<u64>,
    pub policy_integrity_tampered: bool,
    pub degraded_reason: Option<String>,
    pub explicit_degraded: bool,
    pub stopping: Option<(bool, String)>,
    pub keepalive_interval_secs: Option<u64>,
    pub workload_isolated: Option<bool>,
    pub host_isolated: Option<bool>,
}

impl ParsedHealthUpdate {
    pub fn from_json(v: &serde_json::Value) -> Self {
        let mut out = Self::default();
        let Some(obj) = v.as_object() else {
            return out;
        };

        out.reported_unix_ms = obj
            .get("reportedUnixMs")
            .or_else(|| obj.get("reported_unix_ms"))
            .and_then(|x| x.as_u64());
        out.config_version = obj
            .get("appliedConfigVersion")
            .or_else(|| obj.get("applied_config_version"))
            .or_else(|| obj.get("config_version"))
            .and_then(|x| x.as_u64());
        out.policy_version = obj
            .get("appliedPolicyVersion")
            .or_else(|| obj.get("applied_policy_version"))
            .or_else(|| obj.get("policy_version"))
            .and_then(|x| x.as_u64());
        out.app_policy_version = obj
            .get("appliedAppPolicyVersion")
            .or_else(|| obj.get("applied_app_policy_version"))
            .or_else(|| obj.get("app_policy_version"))
            .and_then(|x| x.as_u64());
        out.network_policy_version = obj
            .get("appliedNetworkPolicyVersion")
            .or_else(|| obj.get("applied_network_policy_version"))
            .or_else(|| obj.get("network_policy_version"))
            .and_then(|x| x.as_u64());
        out.signer_key_epoch = obj
            .get("signerKeyEpoch")
            .or_else(|| obj.get("signer_key_epoch"))
            .and_then(|x| x.as_u64());
        out.root_trust_version = obj
            .get("rootTrustVersion")
            .or_else(|| obj.get("root_trust_version"))
            .and_then(|x| x.as_u64());
        out.policy_integrity_tampered = obj
            .get("policyIntegrityTampered")
            .or_else(|| obj.get("policy_integrity_tampered"))
            .and_then(|x| x.as_bool())
            .unwrap_or(false);

        if let Some(reason) = obj
            .get("policyTamperReason")
            .or_else(|| obj.get("policy_tamper_reason"))
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.policy_integrity_tampered = true;
            out.explicit_degraded = true;
            if out.degraded_reason.is_none() {
                out.degraded_reason = Some(reason.to_string());
            }
        }
        if let Some(reason) = obj
            .get("lsmDegradeReason")
            .or_else(|| obj.get("degraded_reason"))
            .or_else(|| obj.get("degradeReason"))
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.degraded_reason = Some(reason.to_string());
            out.explicit_degraded = true;
        }
        if let Some(caps) = obj.get("capabilities").and_then(|c| c.as_object()) {
            for (cap_name, cap_val) in caps {
                if cap_val
                    .get("state")
                    .and_then(|s| s.as_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("degraded"))
                {
                    out.explicit_degraded = true;
                    if out.degraded_reason.is_none() {
                        let reason = cap_val
                            .get("reason")
                            .and_then(|r| r.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        out.degraded_reason = Some(match reason {
                            Some(r) => format!("capability {cap_name} degraded: {r}"),
                            None => format!("capability {cap_name} degraded"),
                        });
                    }
                }
            }
        }
        if let Some(state_str) = obj
            .get("healthState")
            .or_else(|| obj.get("health_state"))
            .and_then(|x| x.as_str())
            && matches!(
                state_str.to_ascii_lowercase().as_str(),
                "degraded" | "unhealthy"
            )
        {
            out.explicit_degraded = true;
            if out.degraded_reason.is_none() {
                out.degraded_reason = Some("probe reported degraded healthState".into());
            }
        }
        if obj
            .get("writeBlocked")
            .or_else(|| obj.get("write_blocked"))
            .and_then(|x| x.as_bool())
            .unwrap_or(false)
        {
            out.explicit_degraded = true;
            if out.degraded_reason.is_none() {
                out.degraded_reason = Some("spool write_blocked".into());
            }
        }
        if obj
            .get("receipts")
            .and_then(|r| r.get("seen_corrupted").or_else(|| r.get("seenCorrupted")))
            .and_then(|x| x.as_bool())
            .unwrap_or(false)
        {
            out.explicit_degraded = true;
            if out.degraded_reason.is_none() {
                out.degraded_reason = Some("receipts seen_corrupted".into());
            }
        }

        if let Some(stopping_val) = obj.get("stopping") {
            match stopping_val {
                serde_json::Value::Bool(true) => {
                    out.stopping = Some((false, "SIGTERM".to_string()));
                }
                serde_json::Value::Object(m) => {
                    let shutdown = m.get("shutdown").and_then(|x| x.as_bool()).unwrap_or(false);
                    let sig = m
                        .get("signal")
                        .and_then(|x| x.as_str())
                        .unwrap_or("SIGTERM")
                        .to_string();
                    out.stopping = Some((shutdown, sig));
                }
                _ => {}
            }
        }

        out.keepalive_interval_secs = obj
            .get("keepalive_interval_secs")
            .or_else(|| obj.get("keepaliveIntervalSecs"))
            .and_then(|x| x.as_u64())
            .filter(|&v| v > 0);

        out.workload_isolated = obj
            .get("workloadIsolated")
            .or_else(|| obj.get("workload_isolated"))
            .and_then(|x| x.as_bool());
        out.host_isolated = obj
            .get("hostIsolated")
            .or_else(|| obj.get("host_isolated"))
            .and_then(|x| x.as_bool());

        out
    }
}

/// Persisted `cert_fp <-> agent_id` identity binding entry written atomically to
/// `<data_dir>/fleet-bindings.json` so restarts cannot be raced to hijack existing `agent_id`s.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedBindingEntry {
    cert_fp: String,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    probe_layer: i32,
    #[serde(default)]
    app_name: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedFleetBindings {
    /// `agent_id` -> authoritative mTLS binding metadata.
    bindings: BTreeMap<String, PersistedBindingEntry>,
}

/// Fleet registry tracking all direct probes/sub-Masters, persistent mTLS bindings, shared IPs, and clocks.
pub struct FleetRegistry {
    bindings_path: Option<PathBuf>,
    probes: BTreeMap<String, ProbeRecord>,
    persisted_bindings: BTreeMap<String, PersistedBindingEntry>,
    cert_bindings: BTreeMap<String, BTreeSet<String>>,
    /// IP -> set of active host identities claiming that IP (for dynamic `non_unique_ip` detection).
    ip_claims: BTreeMap<IpAddr, BTreeSet<String>>,
    max_agents_per_cert: usize,
    default_keepalive_secs: u64,
    max_allowed_keepalive_secs: u64,
    offline_ip_ttl_ms: u64,
}

impl FleetRegistry {
    /// Creates an in-memory `FleetRegistry` without disk persistence (for unit tests).
    pub fn new(
        max_agents_per_cert: usize,
        default_keepalive_secs: u64,
        max_allowed_keepalive_secs: u64,
    ) -> Self {
        Self::open(
            None,
            max_agents_per_cert,
            default_keepalive_secs,
            max_allowed_keepalive_secs,
        )
        .expect("in-memory FleetRegistry initialization cannot fail")
    }

    /// Opens a `FleetRegistry` backed by `<data_dir>/fleet-bindings.json` (when `data_dir` is `Some`),
    /// reloading all prior `cert_fp <-> agent_id` bindings atomically across restarts.
    pub fn open(
        data_dir: Option<&Path>,
        max_agents_per_cert: usize,
        default_keepalive_secs: u64,
        max_allowed_keepalive_secs: u64,
    ) -> Result<Self, String> {
        let bindings_path = data_dir.map(|d| d.join("fleet-bindings.json"));
        let mut persisted_bindings = BTreeMap::new();
        let mut cert_bindings: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        if let Some(path) = &bindings_path
            && path.exists()
        {
            let raw = std::fs::read_to_string(path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let loaded: PersistedFleetBindings = serde_json::from_str(&raw)
                .map_err(|e| format!("corrupted {}: {e}", path.display()))?;
            for (agent_id, entry) in loaded.bindings {
                cert_bindings
                    .entry(entry.cert_fp.clone())
                    .or_default()
                    .insert(agent_id.clone());
                persisted_bindings.insert(agent_id, entry);
            }
        }

        Ok(Self {
            bindings_path,
            probes: BTreeMap::new(),
            persisted_bindings,
            cert_bindings,
            ip_claims: BTreeMap::new(),
            max_agents_per_cert: max_agents_per_cert.max(1),
            default_keepalive_secs: default_keepalive_secs.max(1),
            max_allowed_keepalive_secs: max_allowed_keepalive_secs
                .max(default_keepalive_secs.max(1)),
            offline_ip_ttl_ms: DEFAULT_OFFLINE_IP_TTL_MS,
        })
    }

    fn persist_bindings(&self) -> Result<(), String> {
        let Some(path) = &self.bindings_path else {
            return Ok(());
        };
        let payload = PersistedFleetBindings {
            bindings: self.persisted_bindings.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|e| format!("failed to serialize fleet-bindings.json: {e}"))?;
        write_atomic(path, &bytes).map_err(|e| format!("failed to persist {}: {e}", path.display()))
    }

    /// Registers or re-registers a probe/sub-Master, enforcing persistent mTLS `cert_fp <-> agent_id`
    /// binding and anti-hijack invariants. Untrusted `labels["agent_id"]` / `labels["master_node_id"]`
    /// are NEVER read here; only canonical `input.requested_agent_id` is honored.
    pub fn register(
        &mut self,
        peer: &PeerIdentity,
        input: RegistrationInput,
        now_ms: u64,
    ) -> Result<ProbeRecord, String> {
        validate_registration_input(&input)?;
        let explicit_id = input
            .requested_agent_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let agent_id = if let Some(id) = explicit_id {
            id
        } else if let Some(fp) = &peer.cert_fp {
            // Reuse existing agent_id (live OR persisted from before restart) if same cert +
            // hostname + layer + app_name reconnects.
            self.cert_bindings
                .get(fp)
                .and_then(|ids| {
                    ids.iter().find(|id| {
                        self.probes.get(*id).is_some_and(|p| {
                            p.hostname == input.hostname
                                && p.probe_layer == input.probe_layer
                                && p.app_name == input.app_name
                        }) || self.persisted_bindings.get(*id).is_some_and(|b| {
                            b.cert_fp == *fp
                                && b.hostname == input.hostname
                                && b.probe_layer == input.probe_layer
                                && b.app_name == input.app_name
                        })
                    })
                })
                .cloned()
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string())
        } else {
            uuid::Uuid::new_v4().to_string()
        };

        // Enforce mTLS cert_fp <-> agent_id anti-hijack (live AND persisted across restarts) & binding cap
        if let Some(fp) = &peer.cert_fp {
            if let Some(existing) = self.probes.get(&agent_id)
                && let Some(existing_fp) = &existing.cert_fp
                && existing_fp != fp
            {
                return Err(format!(
                    "mTLS hijack rejected: agent_id {agent_id:?} is already bound to a different client certificate"
                ));
            }
            if let Some(persisted) = self.persisted_bindings.get(&agent_id)
                && persisted.cert_fp != *fp
            {
                return Err(format!(
                    "mTLS hijack rejected: agent_id {agent_id:?} is persistently bound to a different client certificate"
                ));
            }
            let already_bound = self
                .cert_bindings
                .get(fp)
                .is_some_and(|set| set.contains(&agent_id));
            let current_count = self.cert_bindings.get(fp).map_or(0, BTreeSet::len);
            if !already_bound && current_count >= self.max_agents_per_cert {
                return Err(format!(
                    "mTLS certificate binding limit exceeded (max {} agents per certificate)",
                    self.max_agents_per_cert
                ));
            }

            let prev_entry = self.persisted_bindings.get(&agent_id).cloned();
            let needs_persist = match &prev_entry {
                None => true,
                Some(prev) => {
                    prev.cert_fp != *fp
                        || prev.probe_layer != input.probe_layer
                        || (prev.hostname.is_empty() && !input.hostname.is_empty())
                        || (prev.app_name.is_empty() && !input.app_name.is_empty())
                }
            };
            if needs_persist {
                let new_entry = PersistedBindingEntry {
                    cert_fp: fp.clone(),
                    hostname: match &prev_entry {
                        Some(p) if !p.hostname.is_empty() => p.hostname.clone(),
                        _ => input.hostname.clone(),
                    },
                    probe_layer: input.probe_layer,
                    app_name: match &prev_entry {
                        Some(p) if !p.app_name.is_empty() => p.app_name.clone(),
                        _ => input.app_name.clone(),
                    },
                };
                self.persisted_bindings.insert(agent_id.clone(), new_entry);
                if let Err(e) = self.persist_bindings() {
                    if let Some(prev) = prev_entry {
                        self.persisted_bindings.insert(agent_id.clone(), prev);
                    } else {
                        self.persisted_bindings.remove(&agent_id);
                    }
                    return Err(e);
                }
            }
            self.cert_bindings
                .entry(fp.clone())
                .or_default()
                .insert(agent_id.clone());
        }

        // Parse & canonicalize up to 32 self-reported IPs
        let mut reported_ips =
            Vec::with_capacity(input.ip_addrs.len().min(MAX_REPORTED_IPS_PER_PROBE));
        let mut dedup_ips = BTreeSet::new();
        for raw_ip in input.ip_addrs.iter().take(MAX_RAW_REG_IP_ADDRS) {
            if reported_ips.len() >= MAX_REPORTED_IPS_PER_PROBE {
                break;
            }
            if raw_ip.len() > 64 {
                continue;
            }
            if let Some(ip) = parse_canonical_ip(raw_ip)
                && dedup_ips.insert(ip)
            {
                reported_ips.push(ip);
            }
        }

        // Remove stale IP claims for this agent before re-adding.
        // Key IP claims by host identity (hostname when present, else agent_id) and exclude
        // co-located non-host probes (e.g. Application RASP sharing its host's IP) from falsely
        // turning a unique host IP into `non_unique_ip`.
        let is_host_ip_owner = matches!(
            pb::ProbeLayer::try_from(input.probe_layer).unwrap_or(pb::ProbeLayer::Unspecified),
            pb::ProbeLayer::Host | pb::ProbeLayer::Unspecified | pb::ProbeLayer::Cloud
        );
        let host_claim_key = if !input.hostname.trim().is_empty() {
            input.hostname.trim().to_string()
        } else {
            agent_id.clone()
        };
        if let Some(prev) = self.probes.get(&agent_id) {
            let prev_key = if !prev.hostname.trim().is_empty() {
                prev.hostname.trim().to_string()
            } else {
                prev.agent_id.clone()
            };
            for old_ip in &prev.reported_ips {
                if let Some(set) = self.ip_claims.get_mut(old_ip) {
                    set.remove(&prev_key);
                    if set.is_empty() {
                        self.ip_claims.remove(old_ip);
                    }
                }
            }
        }
        if is_host_ip_owner {
            for &ip in &reported_ips {
                self.ip_claims
                    .entry(ip)
                    .or_default()
                    .insert(host_claim_key.clone());
            }
        }

        let immutable_peer_ip = Some(canonicalize_ip(peer.remote_addr.ip()));
        let group = input
            .labels
            .get("group")
            .filter(|s| !s.is_empty())
            .cloned()
            .unwrap_or_else(|| xdr_proto::DEFAULT_GROUP.to_string());

        let effective_keepalive = input
            .labels
            .get("keepalive_interval_secs")
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&v| v > 0)
            .map(|v| v.min(self.max_allowed_keepalive_secs))
            .unwrap_or(self.default_keepalive_secs);

        let record = if let Some(existing) = self.probes.get_mut(&agent_id) {
            let layer_changed = existing.probe_layer != input.probe_layer;
            existing.cert_fp = peer.cert_fp.clone().or_else(|| existing.cert_fp.clone());
            existing.probe_layer = input.probe_layer;
            if layer_changed {
                existing.isolated = false;
                existing.workload_isolated = false;
                existing.host_isolated = false;
                existing.isolation_reported = false;
                existing.last_isolation_cmd_dispatched_ms = 0;
            }
            existing.hostname = input.hostname;
            existing.os = input.os;
            existing.arch = input.arch;
            existing.agent_version = input.agent_version;
            existing.group = group;
            existing.runtime_kind = input.runtime_kind;
            existing.app_name = input.app_name;
            existing.labels = input.labels;
            existing.immutable_peer_ip = immutable_peer_ip;
            existing.reported_ips = reported_ips;
            existing.health_state = ProbeHealthState::Healthy;
            existing.degraded_reason = None;
            existing.last_control_seen_ms = now_ms;
            if existing.last_data_seen_ms == 0 {
                existing.last_data_seen_ms = now_ms;
            }
            existing.effective_keepalive_secs = effective_keepalive;
            existing.stopping = None;
            existing.clone()
        } else {
            let rec = ProbeRecord {
                agent_id: agent_id.clone(),
                cert_fp: peer.cert_fp.clone(),
                probe_layer: input.probe_layer,
                hostname: input.hostname,
                os: input.os,
                arch: input.arch,
                agent_version: input.agent_version,
                group,
                runtime_kind: input.runtime_kind,
                app_name: input.app_name,
                labels: input.labels,
                immutable_peer_ip,
                verified_ip: None,
                reported_ips,
                config_version: 0,
                policy_version: 0,
                app_policy_version: 0,
                network_policy_version: 0,
                signer_key_epoch: 0,
                root_trust_version: 0,
                health_state: ProbeHealthState::Healthy,
                degraded_reason: None,
                policy_integrity_tampered: false,
                registered_at_ms: now_ms,
                last_control_seen_ms: now_ms,
                last_data_seen_ms: now_ms,
                reported_keepalive_secs: None,
                effective_keepalive_secs: effective_keepalive,
                stopping: None,
                clock: ClockCalibrator::default(),
                isolated: false,
                workload_isolated: false,
                host_isolated: false,
                isolation_reported: false,
                last_isolation_cmd_dispatched_ms: 0,
            };
            self.probes.insert(agent_id, rec.clone());
            rec
        };
        Ok(record)
    }

    /// Verifies that `peer` (when mTLS is enabled) is cryptographically bound to `agent_id`.
    pub fn verify_direct_peer_binding(
        &self,
        peer: &PeerIdentity,
        agent_id: &str,
    ) -> Result<(), String> {
        let Some(fp) = &peer.cert_fp else {
            return Ok(());
        };
        let Some(probe) = self.probes.get(agent_id) else {
            return Err(format!(
                "unknown agent_id {agent_id:?} not bound to mTLS certificate"
            ));
        };
        if probe.cert_fp.as_deref() != Some(fp.as_str()) {
            return Err(format!(
                "mTLS certificate fingerprint mismatch for agent_id {agent_id:?}"
            ));
        }
        Ok(())
    }

    /// Read-only validation determining whether an unregistered `agent_id` arriving over OTLP
    /// with a valid `probe_ca_pem` mTLS client cert may be cleanly auto-bound (`REV-H03`).
    /// Returns `Ok(true)` if auto-binding will consume a new slot on `cert_fp`, `Ok(false)` if
    /// already persistently bound to this same `cert_fp`, or `Err` on conflict/limit/invalid input.
    pub fn validate_otlp_auto_bind(
        &self,
        peer: &PeerIdentity,
        agent_id: &str,
        pending_new_slots_for_fp: usize,
    ) -> Result<bool, String> {
        let trimmed = agent_id.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_REG_FIELD_LEN
            || trimmed.bytes().any(|b| b.is_ascii_control())
            || trimmed == "fleet"
            || trimmed.contains(':')
            || trimmed.contains('*')
            || xdr_proto::parse_scope_target_name("agent_id", trimmed).is_err()
        {
            return Err("invalid agent_id for OTLP auto-bind".into());
        }
        if peer.is_master_peer_ca {
            return Err("master_peer_ca certificate cannot auto-bind via OTLP".into());
        }
        let Some(fp) = peer.cert_fp.as_deref().filter(|s| !s.is_empty()) else {
            return Err(
                "OTLP auto-bind requires non-empty mTLS client certificate fingerprint".into(),
            );
        };
        if let Some(existing) = self.probes.get(trimmed)
            && let Some(existing_fp) = &existing.cert_fp
            && existing_fp != fp
        {
            return Err(format!(
                "mTLS hijack rejected: agent_id {trimmed:?} is already bound to a different client certificate"
            ));
        }
        if let Some(persisted) = self.persisted_bindings.get(trimmed)
            && persisted.cert_fp != fp
        {
            return Err(format!(
                "mTLS hijack rejected: agent_id {trimmed:?} is persistently bound to a different client certificate"
            ));
        }
        let already_bound = self
            .cert_bindings
            .get(fp)
            .is_some_and(|set| set.contains(trimmed));
        let current_count = self.cert_bindings.get(fp).map_or(0, BTreeSet::len);
        if !already_bound
            && current_count.saturating_add(pending_new_slots_for_fp) >= self.max_agents_per_cert
        {
            return Err(format!(
                "mTLS certificate binding limit exceeded (max {} agents per certificate)",
                self.max_agents_per_cert
            ));
        }
        Ok(!already_bound)
    }

    /// Records a control-plane heartbeat/health update from an authenticated probe.
    pub fn record_health(
        &mut self,
        agent_id: &str,
        update: ParsedHealthUpdate,
        now_ms: u64,
    ) -> Result<ProbeRecord, String> {
        let probe = self
            .probes
            .get_mut(agent_id)
            .ok_or_else(|| format!("agent_id {agent_id:?} is not registered"))?;

        probe.last_control_seen_ms = now_ms;
        if let Some(v) = update.config_version {
            probe.config_version = v;
        }
        if let Some(v) = update.policy_version {
            probe.policy_version = v;
        }
        if let Some(v) = update.app_policy_version {
            probe.app_policy_version = v;
        }
        if let Some(v) = update.network_policy_version {
            probe.network_policy_version = v;
        }
        if let Some(v) = update.signer_key_epoch {
            probe.signer_key_epoch = v;
        }
        if let Some(v) = update.root_trust_version {
            probe.root_trust_version = v;
        }
        if let Some(ka) = update.keepalive_interval_secs {
            probe.reported_keepalive_secs = Some(ka);
            probe.effective_keepalive_secs = ka.min(self.max_allowed_keepalive_secs);
        }

        probe
            .clock
            .record_heartbeat(update.reported_unix_ms, now_ms);
        probe.policy_integrity_tampered = update.policy_integrity_tampered;

        if let Some((shutdown, signal)) = update.stopping {
            if probe.stopping.is_none() {
                probe.stopping = Some(StoppingReport {
                    observed_at_ms: now_ms,
                    shutdown,
                    signal,
                    backcheck_completed: false,
                    tamper_escalated: false,
                });
            }
        } else if let Some(s) = &probe.stopping {
            // REV-H20: NEVER clear an active StoppingReport on a control-only heartbeat while
            // last_data_seen_ms < stopping.observed_at_ms (prevents stopping-toggle evasion!).
            if probe.last_data_seen_ms >= s.observed_at_ms {
                probe.stopping = None;
            }
        }

        if update.policy_integrity_tampered || update.explicit_degraded {
            probe.health_state = ProbeHealthState::Degraded;
            probe.degraded_reason = update.degraded_reason.or_else(|| {
                update
                    .policy_integrity_tampered
                    .then(|| "policyIntegrityTampered".into())
            });
        } else {
            probe.health_state = ProbeHealthState::Healthy;
            probe.degraded_reason = None;
        }

        let prev_reported = probe.isolation_reported;
        let prev_isolated = probe.isolated;
        let layer = probe.probe_layer_enum();
        match layer {
            pb::ProbeLayer::Application => {
                if let Some(v) = update.workload_isolated {
                    probe.workload_isolated = v;
                    probe.isolation_reported = true;
                }
            }
            pb::ProbeLayer::Host => {
                if let Some(v) = update.host_isolated {
                    probe.host_isolated = v;
                    probe.isolation_reported = true;
                }
            }
            pb::ProbeLayer::Master
            | pb::ProbeLayer::Network
            | pb::ProbeLayer::Cloud
            | pb::ProbeLayer::Unspecified => {}
        }
        let (isolated, workload_isolated, host_isolated, isolation_reported) =
            normalize_layer_isolation(
                layer,
                probe.workload_isolated,
                probe.host_isolated,
                probe.isolation_reported,
            );
        probe.isolated = isolated;
        probe.workload_isolated = workload_isolated;
        probe.host_isolated = host_isolated;
        probe.isolation_reported = isolation_reported;
        if prev_reported && probe.isolation_reported && prev_isolated != probe.isolated {
            probe.last_isolation_cmd_dispatched_ms =
                probe.last_isolation_cmd_dispatched_ms.max(now_ms);
        }

        Ok(probe.clone())
    }

    /// Advances a direct probe's isolation watermark monotonically to at least `watermark`.
    pub fn advance_isolation_watermark(&mut self, agent_id: &str, watermark: u64) {
        if let Some(probe) = self.probes.get_mut(agent_id) {
            probe.last_isolation_cmd_dispatched_ms =
                probe.last_isolation_cmd_dispatched_ms.max(watermark);
        }
    }

    /// Records a probe-confirmed isolation transition from an authenticated `Succeeded` OpenC2
    /// terminal receipt for a direct probe.
    ///
    /// Returns:
    /// - `None` if `agent_id` is not registered directly in `self.probes`;
    /// - `Some(false)` if `transition.dispatched_at_ms < probe.last_isolation_cmd_dispatched_ms`,
    ///   if the probe's authenticated `ProbeLayer` does not match `transition.state`, or if the
    ///   normalized isolation fields did not change;
    /// - `Some(true)` if any of `(isolated, workload_isolated, host_isolated, isolation_reported)`
    ///   changed.
    pub fn record_isolation_receipt(
        &mut self,
        agent_id: &str,
        transition: crate::rollout::IsolationTransition,
    ) -> Option<bool> {
        let probe = self.probes.get_mut(agent_id)?;
        if transition.dispatched_at_ms < probe.last_isolation_cmd_dispatched_ms {
            return Some(false);
        }
        let layer = probe.probe_layer_enum();
        let prev = (
            probe.isolated,
            probe.workload_isolated,
            probe.host_isolated,
            probe.isolation_reported,
        );
        match (layer, transition.state) {
            (pb::ProbeLayer::Application, crate::rollout::IsolationTargetState::Workload(v)) => {
                probe.workload_isolated = v;
                probe.isolation_reported = true;
            }
            (pb::ProbeLayer::Host, crate::rollout::IsolationTargetState::Host(v)) => {
                probe.host_isolated = v;
                probe.isolation_reported = true;
            }
            _ => return Some(false),
        }
        probe.last_isolation_cmd_dispatched_ms = transition.dispatched_at_ms;
        let next = normalize_layer_isolation(
            layer,
            probe.workload_isolated,
            probe.host_isolated,
            probe.isolation_reported,
        );
        probe.isolated = next.0;
        probe.workload_isolated = next.1;
        probe.host_isolated = next.2;
        probe.isolation_reported = next.3;
        Some(prev != next)
    }

    /// Updates `last_data_seen_ms` when a direct child sends data or a hop-local keepalive.
    pub fn record_data_seen(&mut self, agent_id: &str, now_ms: u64) {
        if let Some(p) = self.probes.get_mut(agent_id) {
            p.last_data_seen_ms = p.last_data_seen_ms.max(now_ms);
        }
    }

    /// Read-only preview of event timestamp calibration (zero state mutation; used by atomic OTLP validation).
    pub fn peek_calibrate_event_ts(
        &self,
        agent_id: &str,
        raw_ts_ns: i64,
        arrival_ts_ns: i64,
        is_spooled: bool,
    ) -> CalibratedTimestamp {
        if let Some(p) = self.probes.get(agent_id) {
            p.clock
                .peek_calibrate_event(raw_ts_ns, arrival_ts_ns, is_spooled)
        } else {
            CalibratedTimestamp {
                calibrated_ts_ns: if raw_ts_ns > 0 {
                    raw_ts_ns
                } else {
                    arrival_ts_ns
                },
                timestamp_anomaly: false,
                was_future_clamped: false,
            }
        }
    }

    /// Calibrates an event timestamp for `agent_id` (with explicit spool flag) and commits calibrator state.
    pub fn calibrate_event_ts_with_spool(
        &mut self,
        agent_id: &str,
        raw_ts_ns: i64,
        arrival_ts_ns: i64,
        is_spooled: bool,
    ) -> CalibratedTimestamp {
        if let Some(p) = self.probes.get_mut(agent_id) {
            p.clock
                .calibrate_event_with_spool(raw_ts_ns, arrival_ts_ns, is_spooled)
        } else {
            CalibratedTimestamp {
                calibrated_ts_ns: if raw_ts_ns > 0 {
                    raw_ts_ns
                } else {
                    arrival_ts_ns
                },
                timestamp_anomaly: false,
                was_future_clamped: false,
            }
        }
    }

    /// Calibrates a live event timestamp for `agent_id`.
    pub fn calibrate_event_ts(
        &mut self,
        agent_id: &str,
        raw_ts_ns: i64,
        arrival_ts_ns: i64,
    ) -> CalibratedTimestamp {
        self.calibrate_event_ts_with_spool(agent_id, raw_ts_ns, arrival_ts_ns, false)
    }

    /// Sets an operator-verified IP for a probe (via Admin API).
    pub fn set_verified_ip(&mut self, agent_id: &str, ip: Option<IpAddr>) -> Result<(), String> {
        let p = self
            .probes
            .get_mut(agent_id)
            .ok_or_else(|| format!("agent_id {agent_id:?} not found"))?;
        p.verified_ip = ip.map(canonicalize_ip);
        Ok(())
    }

    /// Sets health state explicitly (used by Watchdog / Cascade).
    pub fn set_health_state(
        &mut self,
        agent_id: &str,
        state: ProbeHealthState,
        reason: Option<String>,
    ) {
        if let Some(p) = self.probes.get_mut(agent_id) {
            p.health_state = state;
            p.degraded_reason = reason;
        }
    }

    /// Marks `stopping.backcheck_completed = true` after mandatory initial active back-check executes
    /// (passive witness monitoring continues until `tamper_escalated = true` or clean reconnect!).
    pub fn mark_stopping_backchecked(&mut self, agent_id: &str) {
        if let Some(p) = self.probes.get_mut(agent_id)
            && let Some(s) = &mut p.stopping
        {
            s.backcheck_completed = true;
        }
    }

    /// Marks `stopping.tamper_escalated = true` after `HostAliveAfterGracefulStop` / `AppAliveRaspTampered` fires.
    pub fn mark_stopping_tamper_escalated(&mut self, agent_id: &str) {
        if let Some(p) = self.probes.get_mut(agent_id)
            && let Some(s) = &mut p.stopping
        {
            s.backcheck_completed = true;
            s.tamper_escalated = true;
        }
    }

    /// Determines whether `ip` is a pre-seeded special/bridge address OR claimed by `>= 2` active probes.
    pub fn is_non_unique_ip(&self, ip: IpAddr) -> bool {
        let ip = canonicalize_ip(ip);
        if is_preseeded_non_unique_ip(ip) {
            return true;
        }
        self.ip_claims.get(&ip).is_some_and(|set| set.len() >= 2)
    }

    /// Prunes IP claims belonging to probes offline longer than `offline_ip_ttl_ms`.
    pub fn prune_stale_ip_claims(&mut self, now_ms: u64) {
        let expired_agents: Vec<String> = self
            .probes
            .values()
            .filter(|p| {
                p.health_state == ProbeHealthState::Offline
                    && now_ms.saturating_sub(p.last_control_seen_ms.max(p.last_data_seen_ms))
                        > self.offline_ip_ttl_ms
            })
            .map(|p| p.agent_id.clone())
            .collect();

        for agent_id in expired_agents {
            if let Some(p) = self.probes.get(&agent_id) {
                let claim_key = if !p.hostname.trim().is_empty() {
                    p.hostname.trim().to_string()
                } else {
                    p.agent_id.clone()
                };
                for ip in &p.reported_ips {
                    if let Some(set) = self.ip_claims.get_mut(ip) {
                        set.remove(&claim_key);
                        if set.is_empty() {
                            self.ip_claims.remove(ip);
                        }
                    }
                }
            }
        }
    }

    pub fn get(&self, agent_id: &str) -> Option<&ProbeRecord> {
        self.probes.get(agent_id)
    }

    pub fn all_probes(&self) -> Vec<ProbeRecord> {
        self.probes.values().cloned().collect()
    }

    pub fn probe_count(&self) -> usize {
        self.probes.len()
    }

    pub fn group_size(&self, group: &str) -> usize {
        self.probes.values().filter(|p| p.group == group).count()
    }

    pub fn probe_group(&self, agent_id: &str) -> String {
        self.probes
            .get(agent_id)
            .map(|p| p.group.clone())
            .unwrap_or_else(|| "default".to_string())
    }

    pub fn probes_in_group(&self, group: &str) -> Vec<String> {
        self.probes
            .values()
            .filter(|p| !p.is_sub_master() && (group == "*" || p.group == group))
            .map(|p| p.agent_id.clone())
            .collect()
    }

    pub fn find_agent_by_unique_ip(&self, ip: IpAddr) -> Option<String> {
        let ip = canonicalize_ip(ip);
        if self.is_non_unique_ip(ip) {
            return None;
        }
        self.ip_claims.get(&ip).and_then(|set| {
            (set.len() == 1)
                .then(|| set.iter().next().cloned())
                .flatten()
        })
    }

    /// Returns whether `ip` is a shared `immutable_peer_ip` across `>= 2` distinct host identities
    /// (`cert_fp` when mTLS is active, else `hostname` / `agent_id`), so co-located `HOST` +
    /// `APPLICATION` probes or same-cert registrations on one host never falsely disable back-checking.
    pub fn is_shared_peer_ip(&self, ip: IpAddr) -> bool {
        let ip = canonicalize_ip(ip);
        let mut distinct_hosts = BTreeSet::new();
        for p in self.probes.values() {
            if p.immutable_peer_ip != Some(ip) {
                continue;
            }
            let host_id = if let Some(fp) = &p.cert_fp {
                format!("cert:{fp}")
            } else if !p.hostname.trim().is_empty() {
                format!("host:{}", p.hostname.trim())
            } else {
                format!("agent:{}", p.agent_id)
            };
            distinct_hosts.insert(host_id);
            if distinct_hosts.len() >= 2 {
                return true;
            }
        }
        false
    }

    /// Returns `true` iff `probe`'s trusted IP has been reassigned to a distinct active host
    /// since `since_ms` (expires stale `stopping_witness_monitors` upon DHCP/IP reuse, `REV-M14`).
    pub fn is_ip_reassigned(&self, probe: &ProbeRecord, since_ms: u64) -> bool {
        let Some(target_ip) = probe.verified_ip.or(probe.immutable_peer_ip) else {
            return false;
        };
        let target_ip = canonicalize_ip(target_ip);
        self.probes.values().any(|other| {
            if other.agent_id == probe.agent_id || other.health_state == ProbeHealthState::Offline {
                return false;
            }
            // Co-located probes sharing the same host cert or hostname are the SAME host, not IP reuse.
            if probe.cert_fp.is_some() && other.cert_fp == probe.cert_fp {
                return false;
            }
            if !probe.hostname.trim().is_empty() && other.hostname.trim() == probe.hostname.trim() {
                return false;
            }
            let seen_after = other.registered_at_ms >= since_ms
                || other.last_control_seen_ms > since_ms
                || other.last_data_seen_ms > since_ms;
            if !seen_after {
                return false;
            }
            other.verified_ip == Some(target_ip)
                || other.immutable_peer_ip == Some(target_ip)
                || other.reported_ips.contains(&target_ip)
        })
    }

    /// Updates `offline_ip_ttl_ms` (test helper).
    pub fn set_offline_ip_ttl_ms(&mut self, ttl_ms: u64) {
        self.offline_ip_ttl_ms = ttl_ms;
    }

    /// Convenience timestamp getter.
    pub fn now_ms() -> u64 {
        unix_now_ms()
    }
}

fn validate_registration_input(input: &RegistrationInput) -> Result<(), String> {
    if let Some(id) = &input.requested_agent_id
        && !id.is_empty()
    {
        if id.len() > MAX_REG_FIELD_LEN {
            return Err(format!(
                "requested_agent_id length {} exceeds max {MAX_REG_FIELD_LEN}",
                id.len()
            ));
        }
        if id == "fleet" || id.contains(':') || id.contains('*') {
            return Err(format!(
                "requested_agent_id {id:?} must not be \"fleet\" or contain ':' or '*'"
            ));
        }
        xdr_proto::parse_scope_target_name("agent_id", id)?;
    }
    if let Some(group) = input.labels.get("group")
        && !group.is_empty()
    {
        xdr_proto::parse_group_name(group)?;
    }
    for (name, val) in [
        ("hostname", input.hostname.as_str()),
        ("os", input.os.as_str()),
        ("arch", input.arch.as_str()),
        ("agent_version", input.agent_version.as_str()),
        ("runtime_kind", input.runtime_kind.as_str()),
        ("app_name", input.app_name.as_str()),
    ] {
        if val.len() > MAX_REG_FIELD_LEN {
            return Err(format!(
                "registration field {name} length {} exceeds max {MAX_REG_FIELD_LEN}",
                val.len()
            ));
        }
    }
    if input.labels.len() > MAX_REG_LABELS_COUNT {
        return Err(format!(
            "registration labels count {} exceeds max {MAX_REG_LABELS_COUNT}",
            input.labels.len()
        ));
    }
    for (k, v) in &input.labels {
        if k.len() > MAX_REG_LABEL_KEY_LEN {
            return Err(format!(
                "registration label key length {} exceeds max {MAX_REG_LABEL_KEY_LEN}",
                k.len()
            ));
        }
        if v.len() > MAX_REG_LABEL_VAL_LEN {
            return Err(format!(
                "registration label value length {} exceeds max {MAX_REG_LABEL_VAL_LEN}",
                v.len()
            ));
        }
    }
    Ok(())
}

/// Pre-seeded non-unique IP classifier: loopback, link-local, unspecified, multicast, broadcast,
/// IMDS (`100.100.100.200`), and standard local container bridge gateways (`172.17.0.1`, etc.).
pub fn is_preseeded_non_unique_ip(ip: IpAddr) -> bool {
    let ip = canonicalize_ip(ip);
    match ip {
        IpAddr::V4(v4) => {
            v4.octets()[0] == 0
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4 == Ipv4Addr::new(100, 100, 100, 200)
                || v4 == Ipv4Addr::new(168, 63, 129, 16)
                || v4 == Ipv4Addr::new(172, 17, 0, 1)
                || v4 == Ipv4Addr::new(172, 18, 0, 1)
                || v4 == Ipv4Addr::new(10, 88, 0, 1)
                || v4 == Ipv4Addr::new(192, 168, 122, 1)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn peer_with_fp(ip: &str, fp: &str) -> PeerIdentity {
        PeerIdentity {
            remote_addr: SocketAddr::new(ip.parse().unwrap(), 50000),
            cert_fp: Some(fp.to_string()),
            is_master_peer_ca: false,
            is_admin_ca: false,
        }
    }

    #[test]
    fn clock_calibration_90s_drift_absent_reported_ms_and_poison_clamping() {
        let mut reg = FleetRegistry::new(4, 1800, 3600);
        let now_ms = 1_700_000_000_000u64;

        // Host B is 90s fast
        let peer_b = peer_with_fp("10.0.1.2", &"b".repeat(64));
        let rec_b = reg
            .register(
                &peer_b,
                RegistrationInput {
                    requested_agent_id: Some("host-b".into()),
                    hostname: "host-b".into(),
                    probe_layer: pb::ProbeLayer::Host as i32,
                    ..Default::default()
                },
                now_ms,
            )
            .unwrap();
        assert_eq!(rec_b.agent_id, "host-b");

        for i in 0..9u64 {
            let rx = now_ms + i * 1000;
            let reported_fast = rx + 90_000; // 90s fast
            reg.record_health(
                "host-b",
                ParsedHealthUpdate {
                    reported_unix_ms: Some(reported_fast),
                    ..Default::default()
                },
                rx,
            )
            .unwrap();
        }
        let b = reg.get("host-b").unwrap();
        assert_eq!(b.clock.clock_offset_ns, -90_000_000_000);
        assert!(!b.clock.clock_skew_excessive);
        assert_eq!(b.health_state, ProbeHealthState::Healthy);

        // RASP probe omits reportedUnixMs -> offset stays 0, healthy, no false alarm
        let peer_r = peer_with_fp("10.0.1.3", &"r".repeat(64));
        reg.register(
            &peer_r,
            RegistrationInput {
                requested_agent_id: Some("rasp-1".into()),
                hostname: "app-1".into(),
                probe_layer: pb::ProbeLayer::Application as i32,
                ..Default::default()
            },
            now_ms,
        )
        .unwrap();
        reg.record_health(
            "rasp-1",
            ParsedHealthUpdate {
                reported_unix_ms: None,
                ..Default::default()
            },
            now_ms + 1000,
        )
        .unwrap();
        let r = reg.get("rasp-1").unwrap();
        assert_eq!(r.clock.clock_offset_ns, 0);
        assert!(!r.clock.clock_skew_excessive);
        assert_eq!(r.health_state, ProbeHealthState::Healthy);

        // Compromised probe claims +4h skew & +30m future event timestamp
        let peer_x = peer_with_fp("10.0.1.4", &"x".repeat(64));
        reg.register(
            &peer_x,
            RegistrationInput {
                requested_agent_id: Some("evil-1".into()),
                hostname: "evil-1".into(),
                probe_layer: pb::ProbeLayer::Host as i32,
                ..Default::default()
            },
            now_ms,
        )
        .unwrap();
        reg.record_health(
            "evil-1",
            ParsedHealthUpdate {
                reported_unix_ms: Some(now_ms + 4 * 3600 * 1000),
                ..Default::default()
            },
            now_ms,
        )
        .unwrap();
        let x = reg.get("evil-1").unwrap();
        assert!(x.clock.clock_skew_excessive);
        assert_eq!(x.clock.clock_offset_ns, -MAX_CLOCK_OFFSET_NS);

        let arrival_ns = (now_ms as i64) * 1_000_000;
        let future_event_ns = arrival_ns + 30 * 60 * 1_000_000_000;
        let cal = reg.calibrate_event_ts("evil-1", future_event_ns, arrival_ns);
        assert!(cal.was_future_clamped);
        assert!(cal.timestamp_anomaly);
        assert_eq!(cal.calibrated_ts_ns, arrival_ns);
    }

    #[test]
    fn enforces_mtls_binding_and_normalizes_shared_ips() {
        let mut reg = FleetRegistry::new(2, 1800, 3600);
        let now = 1_700_000_000_000;
        let peer_a = peer_with_fp("10.0.0.10", &"a".repeat(64));
        let peer_b = peer_with_fp("10.0.0.11", &"b".repeat(64));

        reg.register(
            &peer_a,
            RegistrationInput {
                requested_agent_id: Some("agent-a".into()),
                hostname: "a".into(),
                ip_addrs: vec!["::ffff:10.0.0.10".into(), "172.17.0.2".into()],
                ..Default::default()
            },
            now,
        )
        .unwrap();

        // Cert B attempting to hijack agent-a must be rejected
        assert!(
            reg.register(
                &peer_b,
                RegistrationInput {
                    requested_agent_id: Some("agent-a".into()),
                    hostname: "hijack".into(),
                    ..Default::default()
                },
                now,
            )
            .is_err()
        );
        assert!(reg.verify_direct_peer_binding(&peer_b, "agent-a").is_err());
        assert!(reg.verify_direct_peer_binding(&peer_a, "agent-a").is_ok());

        // Second probe also reports 172.17.0.2 -> becomes non_unique_ip
        reg.register(
            &peer_b,
            RegistrationInput {
                requested_agent_id: Some("agent-b".into()),
                hostname: "b".into(),
                ip_addrs: vec!["10.0.0.11".into(), "172.17.0.2".into()],
                ..Default::default()
            },
            now,
        )
        .unwrap();
        assert!(reg.is_non_unique_ip("172.17.0.2".parse().unwrap()));
        assert!(reg.is_non_unique_ip("172.17.0.1".parse().unwrap()));
        assert!(!reg.is_non_unique_ip("10.0.0.10".parse().unwrap()));
        assert!(!reg.is_non_unique_ip("::ffff:10.0.0.10".parse().unwrap()));
    }

    #[test]
    fn persists_cert_bindings_across_restart_and_deduplicates_colocated_peer_ip() {
        let dir = std::env::temp_dir().join(format!("xdr-fleet-bind-{}", uuid::Uuid::new_v4()));
        let now = 1_700_000_000_000u64;
        let peer_a = peer_with_fp("10.50.0.10", &"a".repeat(64));
        let peer_b = peer_with_fp("10.50.0.10", &"b".repeat(64));

        // 1. Register co-located HOST + APPLICATION probes sharing same host cert on 10.50.0.10
        let host_id;
        {
            let mut reg = FleetRegistry::open(Some(&dir), 4, 1800, 3600).unwrap();
            let h = reg
                .register(
                    &peer_a,
                    RegistrationInput {
                        requested_agent_id: None,
                        hostname: "app-host-1".into(),
                        probe_layer: pb::ProbeLayer::Host as i32,
                        ..Default::default()
                    },
                    now,
                )
                .unwrap();
            host_id = h.agent_id;
            let _rasp = reg
                .register(
                    &peer_a,
                    RegistrationInput {
                        requested_agent_id: None,
                        hostname: "app-host-1".into(),
                        probe_layer: pb::ProbeLayer::Application as i32,
                        app_name: "payments".into(),
                        ..Default::default()
                    },
                    now,
                )
                .unwrap();
            // Same cert_fp -> NOT a shared NAT peer IP!
            assert!(!reg.is_shared_peer_ip("10.50.0.10".parse().unwrap()));
        }

        // 2. Reopen FleetRegistry (simulating Master restart):
        //    - peer_b attempting to hijack host_id MUST be rejected even before peer_a reconnects!
        //    - peer_a reconnecting cleanly reuses host_id!
        //    - peer_b registering its own agent from same IP DOES mark 10.50.0.10 shared!
        {
            let mut reopened = FleetRegistry::open(Some(&dir), 4, 1800, 3600).unwrap();
            assert!(
                reopened
                    .register(
                        &peer_b,
                        RegistrationInput {
                            requested_agent_id: Some(host_id.clone()),
                            hostname: "hijack".into(),
                            ..Default::default()
                        },
                        now + 1000,
                    )
                    .is_err()
            );
            let rejoined = reopened
                .register(
                    &peer_a,
                    RegistrationInput {
                        requested_agent_id: None,
                        hostname: "app-host-1".into(),
                        probe_layer: pb::ProbeLayer::Host as i32,
                        ..Default::default()
                    },
                    now + 2000,
                )
                .unwrap();
            assert_eq!(rejoined.agent_id, host_id);

            let _other = reopened
                .register(
                    &peer_b,
                    RegistrationInput {
                        requested_agent_id: None,
                        hostname: "nat-neighbor".into(),
                        probe_layer: pb::ProbeLayer::Host as i32,
                        ..Default::default()
                    },
                    now + 3000,
                )
                .unwrap();
            assert!(reopened.is_shared_peer_ip("10.50.0.10".parse().unwrap()));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_live_past_timestamp_forgery_and_decays_single_ntp_step() {
        let mut reg = FleetRegistry::new(4, 1800, 3600);
        let now_ms = 1_700_000_000_000u64;
        let now_ns = (now_ms as i64) * 1_000_000;
        let peer = PeerIdentity::plaintext("10.0.2.5:50000".parse().unwrap());
        reg.register(
            &peer,
            RegistrationInput {
                requested_agent_id: Some("h1".into()),
                hostname: "h1".into(),
                ..Default::default()
            },
            now_ms,
        )
        .unwrap();

        // Probe is online & synchronized
        reg.record_health(
            "h1",
            ParsedHealthUpdate {
                reported_unix_ms: Some(now_ms),
                ..Default::default()
            },
            now_ms,
        )
        .unwrap();

        // Live event backdated by 120s (in 60s..300s evasion gap) -> flagged per-event anomaly!
        let forged = reg.calibrate_event_ts("h1", now_ns - 120_000_000_000, now_ns);
        assert!(forged.timestamp_anomaly);

        // Next clean event immediately returns per-event timestamp_anomaly == false (no sticky latch!)
        let clean1 = reg.calibrate_event_ts("h1", now_ns + 1_000_000_000, now_ns + 1_000_000_000);
        assert!(!clean1.timestamp_anomaly);
        let clean2 = reg.calibrate_event_ts("h1", now_ns + 2_000_000_000, now_ns + 2_000_000_000);
        assert!(!clean2.timestamp_anomaly);
        let clean3 = reg.calibrate_event_ts("h1", now_ns + 3_000_000_000, now_ns + 3_000_000_000);
        assert!(!clean3.timestamp_anomaly);
        // After 3 clean events, probe-level flag also decays to false!
        assert!(!reg.get("h1").unwrap().clock.timestamp_anomaly);

        // Genuine spooled event (marked is_spooled = true) 30 min old is NOT flagged anomalous!
        let spooled = reg.calibrate_event_ts_with_spool(
            "h1",
            now_ns - 1_800_000_000_000,
            now_ns + 4_000_000_000,
            true,
        );
        assert!(!spooled.timestamp_anomaly);
    }

    #[test]
    fn parses_degraded_capabilities_tamper_reason_caps_registration_and_skips_redundant_binding_fsync()
     {
        let dir = std::env::temp_dir().join(format!("xdr-fleet-m02-{}", uuid::Uuid::new_v4()));
        let mut reg = FleetRegistry::open(Some(&dir), 4, 1800, 3600).unwrap();
        let now_ms = 1_700_000_000_000u64;
        let peer = peer_with_fp("10.60.0.10", &"c".repeat(64));

        // 1. RegistrationInput size/count caps reject oversized fields & excess labels (`REV-M13`)
        assert!(
            reg.register(
                &peer,
                RegistrationInput {
                    hostname: "x".repeat(MAX_REG_FIELD_LEN + 1),
                    ..Default::default()
                },
                now_ms,
            )
            .is_err()
        );
        let mut too_many_labels = BTreeMap::new();
        for i in 0..=MAX_REG_LABELS_COUNT {
            too_many_labels.insert(format!("k{i}"), "v".into());
        }
        assert!(
            reg.register(
                &peer,
                RegistrationInput {
                    hostname: "ok-host".into(),
                    labels: too_many_labels,
                    ..Default::default()
                },
                now_ms,
            )
            .is_err()
        );

        // 2. Register once -> creates fleet-bindings.json; re-registering unchanged binding skips rewrite (`REV-L06`)
        let rec = reg
            .register(
                &peer,
                RegistrationInput {
                    requested_agent_id: Some("cap-host-1".into()),
                    hostname: "cap-host-1".into(),
                    probe_layer: pb::ProbeLayer::Host as i32,
                    ..Default::default()
                },
                now_ms,
            )
            .unwrap();
        let bind_path = dir.join("fleet-bindings.json");
        let old_mtime =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&bind_path)
            .unwrap()
            .set_modified(old_mtime)
            .unwrap();
        reg.register(
            &peer,
            RegistrationInput {
                requested_agent_id: Some(rec.agent_id.clone()),
                hostname: "cap-host-1-renamed".into(),
                probe_layer: pb::ProbeLayer::Host as i32,
                ..Default::default()
            },
            now_ms + 5000,
        )
        .unwrap();
        let after_mtime = std::fs::metadata(&bind_path).unwrap().modified().unwrap();
        assert_eq!(
            after_mtime, old_mtime,
            "unchanged (agent_id, cert_fp, probe_layer) must skip redundant fleet-bindings.json rewrite"
        );

        // 3. Parse capabilities.<cap>.state == "degraded" alone AND policyTamperReason,
        //    reportedUnixMs, signerKeyEpoch, rootTrustVersion (`REV-M02`)
        let cap_only = serde_json::json!({
            "capabilities": {
                "lsm_enforcer": { "state": "degraded", "reason": "btf unavailable" },
                "ebpf_telemetry": { "state": "active" }
            }
        });
        let parsed_cap = ParsedHealthUpdate::from_json(&cap_only);
        assert!(parsed_cap.explicit_degraded);
        assert!(!parsed_cap.policy_integrity_tampered);
        assert!(
            parsed_cap
                .degraded_reason
                .as_deref()
                .is_some_and(|r| r.contains("lsm_enforcer")),
            "expected capability name in degraded_reason, got {:?}",
            parsed_cap.degraded_reason
        );

        let hj = serde_json::json!({
            "reportedUnixMs": now_ms + 6000,
            "signerKeyEpoch": 3,
            "rootTrustVersion": 2,
            "policyTamperReason": "bpf-map-checksum-mismatch",
            "capabilities": {
                "lsm_enforcer": { "state": "degraded", "reason": "btf unavailable" }
            }
        });
        let parsed = ParsedHealthUpdate::from_json(&hj);
        assert!(parsed.explicit_degraded);
        assert!(parsed.policy_integrity_tampered);
        assert_eq!(parsed.reported_unix_ms, Some(now_ms + 6000));
        assert_eq!(parsed.signer_key_epoch, Some(3));
        assert_eq!(parsed.root_trust_version, Some(2));
        assert_eq!(
            parsed.degraded_reason.as_deref(),
            Some("bpf-map-checksum-mismatch")
        );

        let updated = reg
            .record_health("cap-host-1", parsed, now_ms + 6000)
            .unwrap();
        assert_eq!(updated.health_state, ProbeHealthState::Degraded);
        assert!(updated.policy_integrity_tampered);
        assert_eq!(updated.signer_key_epoch, 3);
        assert_eq!(updated.root_trust_version, 2);

        // 4. REV-H20: Active StoppingReport is NOT cleared by a control-only heartbeat while
        //    last_data_seen_ms < stopping.observed_at_ms, and IS cleared once fresh data arrives!
        reg.record_health(
            "cap-host-1",
            ParsedHealthUpdate {
                stopping: Some((false, "SIGTERM".into())),
                ..Default::default()
            },
            now_ms + 10_000,
        )
        .unwrap();
        assert!(reg.get("cap-host-1").unwrap().stopping.is_some());

        // Control-only heartbeat without fresh data -> StoppingReport MUST remain active!
        reg.record_health("cap-host-1", ParsedHealthUpdate::default(), now_ms + 15_000)
            .unwrap();
        assert!(
            reg.get("cap-host-1").unwrap().stopping.is_some(),
            "control-only heartbeat must NOT clear active StoppingReport while data conduit is silent"
        );

        // Once fresh data arrives at >= stopping.observed_at_ms, next healthy heartbeat clears it!
        reg.record_data_seen("cap-host-1", now_ms + 16_000);
        reg.record_health("cap-host-1", ParsedHealthUpdate::default(), now_ms + 17_000)
            .unwrap();
        assert!(
            reg.get("cap-host-1").unwrap().stopping.is_none(),
            "StoppingReport should clear once both data and control resume"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validates_requested_agent_id_and_group_label_fail_closed() {
        let mut reg = FleetRegistry::new(4, 1800, 3600);
        let now = 1_700_000_000_000u64;
        let peer = PeerIdentity::plaintext("10.0.5.10:50000".parse().unwrap());

        for bad_id in [
            "fleet",
            "agent:foo",
            "service:crm",
            "host-*",
            " host-1",
            "host-1 ",
            "host\x001",
            &"a".repeat(xdr_proto::MAX_SCOPE_TARGET_BYTES + 1),
        ] {
            assert!(
                reg.register(
                    &peer,
                    RegistrationInput {
                        requested_agent_id: Some(bad_id.into()),
                        hostname: "h".into(),
                        ..Default::default()
                    },
                    now,
                )
                .is_err(),
                "requested_agent_id {bad_id:?} must be rejected"
            );
        }

        for bad_group in [
            "fleet",
            "*",
            "prod*",
            "group:prod",
            " prod",
            "prod ",
            "   ",
            "prod\nline",
        ] {
            let mut labels = BTreeMap::new();
            labels.insert("group".into(), bad_group.into());
            assert!(
                reg.register(
                    &peer,
                    RegistrationInput {
                        requested_agent_id: Some("valid-agent-1".into()),
                        hostname: "h".into(),
                        labels,
                        ..Default::default()
                    },
                    now,
                )
                .is_err(),
                "labels[group]={bad_group:?} must be rejected"
            );
        }

        let mut ok_labels = BTreeMap::new();
        ok_labels.insert("group".into(), "dmz-web/tier1".into());
        let ok = reg
            .register(
                &peer,
                RegistrationInput {
                    requested_agent_id: Some("valid-agent-1".into()),
                    hostname: "h".into(),
                    labels: ok_labels,
                    ..Default::default()
                },
                now,
            )
            .unwrap();
        assert_eq!(ok.group, "dmz-web/tier1");

        // Empty labels["group"] falls back cleanly to "default"
        let mut empty_grp_labels = BTreeMap::new();
        empty_grp_labels.insert("group".into(), String::new());
        let ok_default = reg
            .register(
                &peer,
                RegistrationInput {
                    requested_agent_id: Some("valid-agent-2".into()),
                    hostname: "h2".into(),
                    labels: empty_grp_labels,
                    ..Default::default()
                },
                now,
            )
            .unwrap();
        assert_eq!(ok_default.group, xdr_proto::DEFAULT_GROUP);
    }

    #[test]
    fn normalize_layer_isolation_enforces_strict_layer_and_reported_invariants() {
        for layer in [
            pb::ProbeLayer::Unspecified,
            pb::ProbeLayer::Host,
            pb::ProbeLayer::Application,
            pb::ProbeLayer::Network,
            pb::ProbeLayer::Cloud,
            pb::ProbeLayer::Master,
        ] {
            // !isolation_reported MUST always normalize to all false
            assert_eq!(
                normalize_layer_isolation(layer, true, true, false),
                (false, false, false, false),
                "unreported layer {layer:?} must normalize to all false"
            );
        }

        // Application: only workload_isolated counts; host_isolated is always cleared
        assert_eq!(
            normalize_layer_isolation(pb::ProbeLayer::Application, true, true, true),
            (true, true, false, true)
        );
        assert_eq!(
            normalize_layer_isolation(pb::ProbeLayer::Application, false, true, true),
            (false, false, false, true)
        );

        // Host: only host_isolated counts; workload_isolated is always cleared
        assert_eq!(
            normalize_layer_isolation(pb::ProbeLayer::Host, true, true, true),
            (true, false, true, true)
        );
        assert_eq!(
            normalize_layer_isolation(pb::ProbeLayer::Host, true, false, true),
            (false, false, false, true)
        );

        // Master / Network / Cloud / Unspecified: strictly fail-closed!
        for denied in [
            pb::ProbeLayer::Master,
            pb::ProbeLayer::Network,
            pb::ProbeLayer::Cloud,
            pb::ProbeLayer::Unspecified,
        ] {
            assert_eq!(
                normalize_layer_isolation(denied, true, true, true),
                (false, false, false, false),
                "disallowed layer {denied:?} must fail closed"
            );
        }
    }

    #[test]
    fn health_isolation_strict_bool_parsing_layer_gating_reregister_and_receipt_ordering() {
        // 1. Strict .as_bool() parsing in ParsedHealthUpdate::from_json
        let strict_non_bools = serde_json::json!({
            "workloadIsolated": "true",
            "hostIsolated": 1
        });
        let p_bad = ParsedHealthUpdate::from_json(&strict_non_bools);
        assert_eq!(p_bad.workload_isolated, None);
        assert_eq!(p_bad.host_isolated, None);

        let snake = serde_json::json!({
            "workload_isolated": true,
            "host_isolated": false
        });
        let p_snake = ParsedHealthUpdate::from_json(&snake);
        assert_eq!(p_snake.workload_isolated, Some(true));
        assert_eq!(p_snake.host_isolated, Some(false));

        let camel = serde_json::json!({
            "workloadIsolated": false,
            "hostIsolated": true
        });
        let p_camel = ParsedHealthUpdate::from_json(&camel);
        assert_eq!(p_camel.workload_isolated, Some(false));
        assert_eq!(p_camel.host_isolated, Some(true));

        let mut reg = FleetRegistry::new(8, 30, 60);
        let now = 1_700_000_000_000u64;
        let peer_app = peer_with_fp("10.1.0.1", &"a".repeat(64));
        let peer_host = peer_with_fp("10.1.0.2", &"b".repeat(64));
        let peer_net = peer_with_fp("10.1.0.3", &"c".repeat(64));
        let peer_master = peer_with_fp("10.1.0.4", &"d".repeat(64));
        let peer_cloud = peer_with_fp("10.1.0.5", &"e".repeat(64));

        // 2. Fresh registrations start with all 4 bools false & last_isolation_cmd_dispatched_ms == 0
        let app = reg
            .register(
                &peer_app,
                RegistrationInput {
                    requested_agent_id: Some("app-1".into()),
                    hostname: "app-1".into(),
                    probe_layer: pb::ProbeLayer::Application as i32,
                    ..Default::default()
                },
                now,
            )
            .unwrap();
        assert!(
            !app.isolated
                && !app.workload_isolated
                && !app.host_isolated
                && !app.isolation_reported
        );
        assert_eq!(app.last_isolation_cmd_dispatched_ms, 0);

        reg.register(
            &peer_host,
            RegistrationInput {
                requested_agent_id: Some("host-1".into()),
                hostname: "host-1".into(),
                probe_layer: pb::ProbeLayer::Host as i32,
                ..Default::default()
            },
            now,
        )
        .unwrap();
        for (peer, id, layer) in [
            (&peer_net, "net-1", pb::ProbeLayer::Network),
            (&peer_master, "master-1", pb::ProbeLayer::Master),
            (&peer_cloud, "cloud-1", pb::ProbeLayer::Cloud),
        ] {
            reg.register(
                peer,
                RegistrationInput {
                    requested_agent_id: Some(id.into()),
                    hostname: id.into(),
                    probe_layer: layer as i32,
                    ..Default::default()
                },
                now,
            )
            .unwrap();
        }

        // 3. Cross-layer Health & disallowed-layer Health MUST be ignored without setting isolation_reported
        let app_cross = reg
            .record_health(
                "app-1",
                ParsedHealthUpdate {
                    host_isolated: Some(true),
                    ..Default::default()
                },
                now + 100,
            )
            .unwrap();
        assert!(!app_cross.isolation_reported && !app_cross.isolated && !app_cross.host_isolated);

        let host_cross = reg
            .record_health(
                "host-1",
                ParsedHealthUpdate {
                    workload_isolated: Some(true),
                    ..Default::default()
                },
                now + 100,
            )
            .unwrap();
        assert!(
            !host_cross.isolation_reported && !host_cross.isolated && !host_cross.workload_isolated
        );

        for id in ["net-1", "master-1", "cloud-1"] {
            let p = reg
                .record_health(
                    id,
                    ParsedHealthUpdate {
                        workload_isolated: Some(true),
                        host_isolated: Some(true),
                        ..Default::default()
                    },
                    now + 100,
                )
                .unwrap();
            assert!(
                !p.isolated && !p.workload_isolated && !p.host_isolated && !p.isolation_reported,
                "disallowed layer probe {id} must ignore isolation health fields"
            );
        }

        // 4. record_isolation_receipt: unknown -> None; layer mismatch -> Some(false) without mutating
        assert_eq!(
            reg.record_isolation_receipt(
                "missing-agent",
                crate::rollout::IsolationTransition {
                    state: crate::rollout::IsolationTargetState::Workload(true),
                    dispatched_at_ms: 1000,
                },
            ),
            None
        );
        assert_eq!(
            reg.record_isolation_receipt(
                "app-1",
                crate::rollout::IsolationTransition {
                    state: crate::rollout::IsolationTargetState::Host(true),
                    dispatched_at_ms: 1000,
                },
            ),
            Some(false)
        );
        assert!(!reg.get("app-1").unwrap().isolation_reported);
        assert_eq!(
            reg.get("app-1").unwrap().last_isolation_cmd_dispatched_ms,
            0
        );
        assert_eq!(
            reg.record_isolation_receipt(
                "net-1",
                crate::rollout::IsolationTransition {
                    state: crate::rollout::IsolationTargetState::Workload(true),
                    dispatched_at_ms: 1000,
                },
            ),
            Some(false)
        );
        assert!(!reg.get("net-1").unwrap().isolation_reported);

        // 5. Out-of-order late receipt cannot clobber newer state
        assert_eq!(
            reg.record_isolation_receipt(
                "app-1",
                crate::rollout::IsolationTransition {
                    state: crate::rollout::IsolationTargetState::Workload(false),
                    dispatched_at_ms: 2000,
                },
            ),
            Some(true)
        );
        let a_after_allow = reg.get("app-1").unwrap();
        assert!(
            !a_after_allow.isolated
                && !a_after_allow.workload_isolated
                && a_after_allow.isolation_reported
        );
        assert_eq!(a_after_allow.last_isolation_cmd_dispatched_ms, 2000);

        // Delayed older Contain (t=1000 < 2000) MUST be ignored!
        assert_eq!(
            reg.record_isolation_receipt(
                "app-1",
                crate::rollout::IsolationTransition {
                    state: crate::rollout::IsolationTargetState::Workload(true),
                    dispatched_at_ms: 1000,
                },
            ),
            Some(false)
        );
        assert!(!reg.get("app-1").unwrap().isolated);

        // Newer Contain (t=3000 >= 2000) succeeds
        assert_eq!(
            reg.record_isolation_receipt(
                "app-1",
                crate::rollout::IsolationTransition {
                    state: crate::rollout::IsolationTargetState::Workload(true),
                    dispatched_at_ms: 3000,
                },
            ),
            Some(true)
        );
        assert!(reg.get("app-1").unwrap().isolated && reg.get("app-1").unwrap().workload_isolated);

        // 6. Re-register same layer preserves isolation fields; changing layer resets all 5!
        let same_layer = reg
            .register(
                &peer_app,
                RegistrationInput {
                    requested_agent_id: Some("app-1".into()),
                    hostname: "app-1".into(),
                    probe_layer: pb::ProbeLayer::Application as i32,
                    ..Default::default()
                },
                now + 500,
            )
            .unwrap();
        assert!(
            same_layer.isolated && same_layer.workload_isolated && same_layer.isolation_reported
        );
        assert_eq!(same_layer.last_isolation_cmd_dispatched_ms, 3000);

        let changed_layer = reg
            .register(
                &peer_app,
                RegistrationInput {
                    requested_agent_id: Some("app-1".into()),
                    hostname: "app-1".into(),
                    probe_layer: pb::ProbeLayer::Host as i32,
                    ..Default::default()
                },
                now + 600,
            )
            .unwrap();
        assert!(
            !changed_layer.isolated
                && !changed_layer.workload_isolated
                && !changed_layer.host_isolated
                && !changed_layer.isolation_reported
        );
        assert_eq!(changed_layer.last_isolation_cmd_dispatched_ms, 0);

        // Host Health.hostIsolated=true works cleanly (initial report: prev_reported == false -> watermark stays 0)
        let h_iso = reg
            .record_health(
                "host-1",
                ParsedHealthUpdate {
                    host_isolated: Some(true),
                    ..Default::default()
                },
                now + 700,
            )
            .unwrap();
        assert!(
            h_iso.isolated
                && h_iso.host_isolated
                && !h_iso.workload_isolated
                && h_iso.isolation_reported
        );
        assert_eq!(
            h_iso.last_isolation_cmd_dispatched_ms, 0,
            "initial Health report (prev_reported == false) must not advance watermark"
        );

        // 7. Same-value Health (in-flight pre-command heartbeat) MUST NOT advance watermark;
        //    authoritative transition (true -> false) MUST advance watermark to now_ms and reject older receipts!
        let h_same = reg
            .record_health(
                "host-1",
                ParsedHealthUpdate {
                    host_isolated: Some(true),
                    ..Default::default()
                },
                now + 800,
            )
            .unwrap();
        assert_eq!(
            h_same.last_isolation_cmd_dispatched_ms, 0,
            "same-value Health must preserve watermark so in-flight pre-command heartbeats do not block receipts"
        );

        let h_uniso = reg
            .record_health(
                "host-1",
                ParsedHealthUpdate {
                    host_isolated: Some(false),
                    ..Default::default()
                },
                now + 900,
            )
            .unwrap();
        assert!(!h_uniso.isolated && !h_uniso.host_isolated && h_uniso.isolation_reported);
        assert_eq!(
            h_uniso.last_isolation_cmd_dispatched_ms,
            now + 900,
            "authoritative Health transition (true -> false) must advance watermark to now_ms"
        );

        // Delayed pre-transition Contain receipt (< now + 900) MUST be rejected!
        assert_eq!(
            reg.record_isolation_receipt(
                "host-1",
                crate::rollout::IsolationTransition {
                    state: crate::rollout::IsolationTargetState::Host(true),
                    dispatched_at_ms: now + 850,
                },
            ),
            Some(false)
        );
        assert!(!reg.get("host-1").unwrap().isolated);

        // Newer post-transition Contain receipt (>= now + 900) MUST succeed!
        assert_eq!(
            reg.record_isolation_receipt(
                "host-1",
                crate::rollout::IsolationTransition {
                    state: crate::rollout::IsolationTargetState::Host(true),
                    dispatched_at_ms: now + 901,
                },
            ),
            Some(true)
        );
        assert!(reg.get("host-1").unwrap().isolated && reg.get("host-1").unwrap().host_isolated);
    }
}
