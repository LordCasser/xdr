//! Multi-tier Master cascade tree (`A -> B -> C -> D`), cryptographic `PROBE_LAYER_MASTER (5)`
//! gating, loop-free `hop_path` (`<= 16`), anti-hijack `SubtreeRouteTable`, trusted out-of-band
//! `LifecycleRegistry`, layer-aware anti-SSRF `ActiveBackChecker`, flap hysteresis,
//! `BehindBrokenMaster` suppression, 3-phase reconnect reconciliation, and durable hop-by-hop
//! receipt bubbling.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use xdr_proto::openc2::OpenC2Receipt;
use xdr_proto::pb;

use crate::conduits::tls_util::{PeerIdentity, unix_now_ms, unix_now_ns, write_atomic};
use crate::config::{
    BackcheckConfig, MAX_BACKCHECK_CONCURRENCY, MAX_BACKCHECK_PORTS, MAX_BACKCHECK_TIMEOUT_MS,
    MAX_CASCADE_DEPTH, ParsedCidr, SubMasterAllowEntry, canonicalize_ip, parse_cidr,
};
use crate::correlator::RegionalCorrelator;
use crate::fleet::{FleetRegistry, ProbeHealthState, ProbeRecord};

/// Maximum stratified sample size for active back-checks during a mass-disconnect event.
pub const MAX_MASS_DISCONNECT_SAMPLE: usize = 32;
/// Minimum absolute missed children in one tick to trigger mass-disconnect guard.
pub const MASS_DISCONNECT_MIN_COUNT: usize = 20;
/// Host management ports that NEVER count as application-layer liveness for `ProbeLayer::Application`.
pub const HOST_MANAGEMENT_PORTS: &[u16] = &[22, 3389];
/// Maximum lifetime of a post-stopping passive-witness monitor (24 hours; `REV-M14`).
pub const MAX_STOPPING_WITNESS_TTL_MS: u64 = 24 * 3600 * 1000;

/// Trusted out-of-band lifecycle status (ONLY mutable via Admin API / CMDB, NEVER by probes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LifecycleEntry {
    Active,
    Decommissioned { reason: String, at_ms: u64 },
    Maintenance { reason: String, until_ms: u64 },
}

/// Persisted out-of-band lifecycle registry (`<data_dir>/lifecycle.json`).
pub struct LifecycleRegistry {
    path: PathBuf,
    entries: BTreeMap<String, LifecycleEntry>,
}

impl LifecycleRegistry {
    pub fn open(data_dir: &Path) -> Result<Self, String> {
        let path = data_dir.join("lifecycle.json");
        let entries = if path.exists() {
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            serde_json::from_str(&raw).map_err(|e| format!("corrupted {}: {e}", path.display()))?
        } else {
            BTreeMap::new()
        };
        Ok(Self { path, entries })
    }

    pub fn set_decommissioned(
        &mut self,
        agent_id: &str,
        reason: String,
        now_ms: u64,
    ) -> Result<(), String> {
        self.entries.insert(
            agent_id.to_string(),
            LifecycleEntry::Decommissioned {
                reason,
                at_ms: now_ms,
            },
        );
        self.persist()
    }

    pub fn set_maintenance(
        &mut self,
        agent_id: &str,
        reason: String,
        until_ms: u64,
    ) -> Result<(), String> {
        self.entries.insert(
            agent_id.to_string(),
            LifecycleEntry::Maintenance { reason, until_ms },
        );
        self.persist()
    }

    pub fn clear(&mut self, agent_id: &str) -> Result<(), String> {
        self.entries.remove(agent_id);
        self.persist()
    }

    /// Returns `Some(reason_code)` ONLY when `agent_id` is authoritatively `Decommissioned`
    /// or inside an active unexpired `Maintenance` window.
    pub fn suppression_reason(&self, agent_id: &str, now_ms: u64) -> Option<&'static str> {
        match self.entries.get(agent_id)? {
            LifecycleEntry::Active => None,
            LifecycleEntry::Decommissioned { .. } => Some("decommissioned"),
            LifecycleEntry::Maintenance { until_ms, .. } if now_ms < *until_ms => {
                Some("maintenance")
            }
            LifecycleEntry::Maintenance { .. } => None,
        }
    }

    pub fn all_entries(&self) -> &BTreeMap<String, LifecycleEntry> {
        &self.entries
    }

    fn persist(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(&self.entries)
            .map_err(|e| format!("failed to serialize LifecycleRegistry: {e}"))?;
        write_atomic(&self.path, &bytes)
            .map_err(|e| format!("failed to persist LifecycleRegistry: {e}"))
    }
}

/// Compact subtree node summary reported upward in sub-Master control keepalives.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubtreeNodeSummary {
    pub agent_id: String,
    pub probe_layer: i32,
    pub hop_depth: usize,
    #[serde(default)]
    pub health_state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub app_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
    /// Full branch Master hop chain from this node upward to the reporting sub-Master (detects multi-hop loops).
    #[serde(default)]
    pub hop_path: Vec<String>,
    #[serde(default)]
    pub config_version: u64,
    #[serde(default)]
    pub policy_version: u64,
    #[serde(default)]
    pub app_policy_version: u64,
    #[serde(default)]
    pub network_policy_version: u64,
    #[serde(default)]
    pub signer_key_epoch: u64,
    #[serde(default)]
    pub root_trust_version: u64,
    #[serde(default)]
    pub isolated: bool,
    #[serde(default)]
    pub workload_isolated: bool,
    #[serde(default)]
    pub host_isolated: bool,
    #[serde(default)]
    pub isolation_reported: bool,
}

/// Subtree routing entry mapping any descendant `agent_id` to its direct child Master hop.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubtreeRouteEntry {
    pub agent_id: String,
    pub via_child_master_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via_child_cert_fp: Option<String>,
    pub probe_layer: i32,
    pub hop_depth: usize,
    pub last_seen_ms: u64,
    pub behind_broken_master: bool,
    #[serde(default)]
    pub health_state: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub app_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
    #[serde(default)]
    pub hop_path: Vec<String>,
    #[serde(default)]
    pub config_version: u64,
    #[serde(default)]
    pub policy_version: u64,
    #[serde(default)]
    pub app_policy_version: u64,
    #[serde(default)]
    pub network_policy_version: u64,
    #[serde(default)]
    pub signer_key_epoch: u64,
    #[serde(default)]
    pub root_trust_version: u64,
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

/// Connection / reconciliation state of a direct child sub-Master.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubMasterState {
    Connected,
    Broken,
    Reconciling,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SubMasterTrack {
    master_id: String,
    cert_fp: Option<String>,
    max_descendants: usize,
    state: SubMasterState,
    current_subtree: BTreeSet<String>,
    pre_disconnect_snapshot: BTreeSet<String>,
    subtree_max_depth: usize,
}

/// Flap hysteresis tracker per direct child edge (`child -> self`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct EdgeFlapState {
    alert_active: bool,
    consecutive_healthy: u32,
    flap_count: u32,
    cooldown_until_ms: u64,
    last_alert_ms: u64,
}

/// Deterministic layer-aware active + passive back-check verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackcheckVerdict {
    NormalDecommission,
    NormalShutdown,
    HostAliveProbeSilent,
    HostAliveAfterGracefulStop,
    AppAliveRaspTampered,
    AppProcessDownHostAlive,
    NodeUnreachable,
}

/// Structured evidence returned by `ActiveBackChecker`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackcheckEvidence {
    pub target_agent_id: String,
    pub target_ip: Option<String>,
    pub ip_source: String,
    pub tcp_probed_ports: Vec<u16>,
    pub tcp_outcome: String,
    pub passive_witness: Option<String>,
    pub ssrf_blocked_reason: Option<String>,
    pub verdict: BackcheckVerdict,
}

/// Structured cascading watchdog alert emitted immediately (bypassing hold buffer & 30m idle timer).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WatchdogAlert {
    pub alert_id: String,
    pub event_kind: String,
    pub severity: String,
    pub broken_edge: String,
    pub broken_child_id: String,
    pub broken_parent_id: String,
    pub break_hop_from_leaf: usize,
    pub observer_chain_to_root: Vec<String>,
    pub local_disposition: String,
    pub backcheck_evidence: Option<BackcheckEvidence>,
    pub affected_subtree_probes: Vec<String>,
    pub detail: String,
    pub ts_unix_ns: i64,
}

impl WatchdogAlert {
    /// Converts to a `pb::AgentEvent` (`class_uid = 2005`, `Critical` or `Standard` for app offline)
    /// for immediate northbound / parent OTLP push.
    pub fn to_agent_event(&self) -> pb::AgentEvent {
        let priority = if self.severity == "critical" {
            pb::EventPriority::Critical as i32
        } else {
            pb::EventPriority::Standard as i32
        };
        let mut attrs = HashMap::new();
        attrs.insert("xdr.event_kind".into(), self.event_kind.clone());
        attrs.insert("xdr.watchdog.alert_id".into(), self.alert_id.clone());
        attrs.insert("xdr.watchdog.broken_edge".into(), self.broken_edge.clone());
        attrs.insert(
            "xdr.watchdog.broken_child_id".into(),
            self.broken_child_id.clone(),
        );
        attrs.insert(
            "xdr.watchdog.broken_parent_id".into(),
            self.broken_parent_id.clone(),
        );
        attrs.insert(
            "xdr.watchdog.break_hop_from_leaf".into(),
            self.break_hop_from_leaf.to_string(),
        );
        attrs.insert(
            "xdr.watchdog.observer_chain_to_root".into(),
            self.observer_chain_to_root.join(","),
        );
        attrs.insert(
            "xdr.watchdog.local_disposition".into(),
            self.local_disposition.clone(),
        );
        attrs.insert(
            "xdr.watchdog.affected_subtree_probes".into(),
            serde_json::to_string(&self.affected_subtree_probes).unwrap_or_else(|_| "[]".into()),
        );
        if let Some(ev) = &self.backcheck_evidence
            && let Ok(s) = serde_json::to_string(ev)
        {
            attrs.insert("xdr.watchdog.backcheck_evidence".into(), s);
        }

        let raw = serde_json::to_string(self).unwrap_or_else(|_| "{}".into());
        pb::AgentEvent {
            agent_id: self.broken_child_id.clone(),
            ts_unix_ns: self.ts_unix_ns,
            class_uid: 2005,
            activity_id: 1,
            priority,
            raw_json: raw,
            attributes: attrs,
            ..Default::default()
        }
    }

    /// Reconstructs a `WatchdogAlert` from an incoming child Master OTLP `AgentEvent`.
    pub fn from_event(ev: &pb::AgentEvent) -> Option<Self> {
        let kind = ev.attributes.get("xdr.event_kind")?;
        if !kind.starts_with("xdr.watchdog.") {
            return None;
        }
        if let Ok(parsed) = serde_json::from_str::<Self>(&ev.raw_json)
            && !parsed.broken_edge.is_empty()
        {
            return Some(parsed);
        }
        let chain: Vec<String> = ev
            .attributes
            .get("xdr.watchdog.observer_chain_to_root")
            .map(|s| {
                s.split(',')
                    .map(|p| p.trim().to_string())
                    .filter(|p| !p.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let affected: Vec<String> = ev
            .attributes
            .get("xdr.watchdog.affected_subtree_probes")
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or_default();
        let evidence = ev
            .attributes
            .get("xdr.watchdog.backcheck_evidence")
            .and_then(|s| serde_json::from_str(s).ok());
        Some(Self {
            alert_id: ev
                .attributes
                .get("xdr.watchdog.alert_id")
                .cloned()
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
            event_kind: kind.clone(),
            severity: if ev.priority == pb::EventPriority::Critical as i32 {
                "critical".into()
            } else {
                "high".into()
            },
            broken_edge: ev
                .attributes
                .get("xdr.watchdog.broken_edge")
                .cloned()
                .unwrap_or_default(),
            broken_child_id: ev
                .attributes
                .get("xdr.watchdog.broken_child_id")
                .cloned()
                .unwrap_or_else(|| ev.agent_id.clone()),
            broken_parent_id: ev
                .attributes
                .get("xdr.watchdog.broken_parent_id")
                .cloned()
                .unwrap_or_default(),
            break_hop_from_leaf: ev
                .attributes
                .get("xdr.watchdog.break_hop_from_leaf")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            observer_chain_to_root: chain,
            local_disposition: ev
                .attributes
                .get("xdr.watchdog.local_disposition")
                .cloned()
                .unwrap_or_default(),
            backcheck_evidence: evidence,
            affected_subtree_probes: affected,
            detail: String::new(),
            ts_unix_ns: ev.ts_unix_ns,
        })
    }
}

/// Durable hop-by-hop receipt outbox persisted across intermediate Master restarts (`A -> B -> C -> D`).
pub struct CascadeReceiptOutbox {
    path: PathBuf,
    pending: VecDeque<OpenC2Receipt>,
}

impl CascadeReceiptOutbox {
    pub fn open(data_dir: &Path) -> Result<Self, String> {
        let path = data_dir.join("cascade-receipts.json");
        let pending = if path.exists() {
            let raw = std::fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            serde_json::from_str(&raw).map_err(|e| format!("corrupted {}: {e}", path.display()))?
        } else {
            VecDeque::new()
        };
        Ok(Self { path, pending })
    }

    pub fn push(&mut self, receipt: OpenC2Receipt) -> Result<(), String> {
        if self
            .pending
            .iter()
            .any(|r| r.command_id == receipt.command_id && r.agent_id == receipt.agent_id)
        {
            return Ok(());
        }
        self.pending.push_back(receipt);
        self.persist()
    }

    pub fn peek_front(&self) -> Option<&OpenC2Receipt> {
        self.pending.front()
    }

    pub fn ack_front(&mut self, command_id: &str) -> Result<(), String> {
        if self
            .pending
            .front()
            .is_some_and(|r| r.command_id == command_id)
        {
            self.pending.pop_front();
            self.persist()?;
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    fn persist(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(&self.pending)
            .map_err(|e| format!("failed to serialize CascadeReceiptOutbox: {e}"))?;
        write_atomic(&self.path, &bytes)
            .map_err(|e| format!("failed to persist CascadeReceiptOutbox: {e}"))
    }
}

/// Strict anti-SSRF, layer-aware active TCP + passive witness back-checker.
pub struct ActiveBackChecker {
    cfg: BackcheckConfig,
    allowed_cidrs: Vec<ParsedCidr>,
    local_ips: HashSet<IpAddr>,
    semaphore: Arc<Semaphore>,
}

impl ActiveBackChecker {
    pub fn new(cfg: BackcheckConfig) -> Result<Self, String> {
        cfg.validate()?;
        let mut allowed_cidrs = Vec::with_capacity(cfg.allowed_cidrs.len());
        for raw in &cfg.allowed_cidrs {
            allowed_cidrs.push(parse_cidr(raw)?);
        }
        let mut local_ips = HashSet::new();
        if let Ok(ifaces) = if_addrs::get_if_addrs() {
            for iface in ifaces {
                local_ips.insert(canonicalize_ip(iface.ip()));
            }
        }
        Ok(Self {
            cfg,
            allowed_cidrs,
            local_ips,
            semaphore: Arc::new(Semaphore::new(MAX_BACKCHECK_CONCURRENCY)),
        })
    }

    /// Strict anti-SSRF validation of a candidate back-check IP address.
    /// Rejects loopback (unless explicit test override), `0.0.0.0/8`, link-local/IMDS
    /// (including `100.100.100.200` and Azure WireServer `168.63.129.16`), unspecified,
    /// broadcast, multicast, container bridge gateways, Master's own local IPs, shared IPs,
    /// and any IP outside `allowed_cidrs`.
    pub fn validate_target_ip(
        &self,
        raw_ip: IpAddr,
        is_shared_or_non_unique: bool,
    ) -> Result<IpAddr, String> {
        let ip = canonicalize_ip(raw_ip);
        let loopback_override = self.cfg.allow_loopback_backcheck_for_tests && ip.is_loopback();

        match ip {
            IpAddr::V4(v4) => {
                if v4.octets()[0] == 0 {
                    return Err(format!("SSRF deny: 0.0.0.0/8 this-network IP {v4}"));
                }
                if v4.is_loopback() && !loopback_override {
                    return Err(format!("SSRF deny: loopback IP {v4}"));
                }
                if v4.is_link_local()
                    || v4 == Ipv4Addr::new(100, 100, 100, 200)
                    || v4 == Ipv4Addr::new(168, 63, 129, 16)
                {
                    return Err(format!("SSRF deny: link-local/IMDS/WireServer IP {v4}"));
                }
                if v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() {
                    return Err(format!(
                        "SSRF deny: unspecified/broadcast/multicast IP {v4}"
                    ));
                }
                if matches!(
                    v4.octets(),
                    [172, 17, 0, 1] | [172, 18, 0, 1] | [10, 88, 0, 1] | [192, 168, 122, 1]
                ) {
                    return Err(format!("SSRF deny: shared container bridge IP {v4}"));
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() && !loopback_override {
                    return Err(format!("SSRF deny: IPv6 loopback {v6}"));
                }
                if v6.is_unspecified()
                    || v6.is_multicast()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                {
                    return Err(format!("SSRF deny: IPv6 link-local/IMDS/multicast {v6}"));
                }
            }
        }

        if !loopback_override {
            if self.local_ips.contains(&ip) {
                return Err(format!("SSRF deny: Master's own local interface IP {ip}"));
            }
            if is_shared_or_non_unique {
                return Err(format!("SSRF deny: shared/non-unique IP {ip}"));
            }
            if self.allowed_cidrs.is_empty() {
                return Err(
                    "SSRF deny: backcheck_allowed_cidrs is empty (fail-closed active probing)"
                        .into(),
                );
            }
            if !self.allowed_cidrs.iter().any(|c| c.contains(ip)) {
                return Err(format!(
                    "SSRF deny: IP {ip} is outside backcheck_allowed_cidrs"
                ));
            }
        }
        Ok(ip)
    }

    /// Executes same-zone anti-SSRF TCP back-check + passive cross-witness check for `probe`.
    /// NEVER uses untrusted `probe.reported_ips`, NEVER suppresses untrusted `Health.stopping`
    /// as silent `NormalShutdown`, and tracks `APPLICATION` app ports separately from host
    /// management ports (`22`/`3389` and `cfg.ports`).
    pub async fn check_probe(
        &self,
        probe: &ProbeRecord,
        is_shared_peer: bool,
        passive_witness: Option<String>,
        was_graceful_stop: bool,
        _was_shutdown: bool,
    ) -> BackcheckEvidence {
        // Select ONLY trusted IP source (verified_ip > immutable_peer_ip); NEVER reported_ips!
        let (candidate_ip, ip_source) = if let Some(vip) = probe.verified_ip {
            (Some(vip), "verified_ip".to_string())
        } else if let Some(pip) = probe.immutable_peer_ip {
            (Some(pip), "immutable_peer_ip".to_string())
        } else {
            (None, "none".to_string())
        };

        let is_app_layer = probe.probe_layer_enum() == pb::ProbeLayer::Application;
        let mut ssrf_blocked_reason = None;
        let mut probed_ports = Vec::new();
        let mut app_port_connected: Option<u16> = None;
        let mut host_port_connected: Option<u16> = None;
        let mut tcp_rst_port: Option<u16> = None;

        if let Some(ip) = candidate_ip {
            let shared_flag = ip_source == "immutable_peer_ip" && is_shared_peer;
            match self.validate_target_ip(ip, shared_flag) {
                Ok(valid_ip) => {
                    let _permit = self.semaphore.clone().acquire_owned().await.ok();
                    let timeout =
                        Duration::from_millis(self.cfg.timeout_ms.min(MAX_BACKCHECK_TIMEOUT_MS));

                    // Build distinct (port, is_app_port) list capped strictly at MAX_BACKCHECK_PORTS = 3!
                    // For ProbeLayer::Application, ONLY explicitly registered/configured app ports
                    // (NEVER 22/3389!) count as application-layer liveness.
                    let mut explicit_app_ports: Vec<u16> = Vec::new();
                    for key in ["backcheck_port", "app_port"] {
                        if let Some(p_str) = probe.labels.get(key)
                            && let Ok(p) = p_str.parse::<u16>()
                            && p > 0
                            && !HOST_MANAGEMENT_PORTS.contains(&p)
                            && !explicit_app_ports.contains(&p)
                        {
                            explicit_app_ports.push(p);
                        }
                    }
                    for &p in &self.cfg.app_ports {
                        if p > 0
                            && !HOST_MANAGEMENT_PORTS.contains(&p)
                            && !explicit_app_ports.contains(&p)
                        {
                            explicit_app_ports.push(p);
                        }
                    }

                    let mut probe_plan: Vec<(u16, bool)> = Vec::new();
                    for p in &explicit_app_ports {
                        if probe_plan.len() >= MAX_BACKCHECK_PORTS {
                            break;
                        }
                        probe_plan.push((*p, true));
                    }
                    for &p in &self.cfg.ports {
                        if probe_plan.len() >= MAX_BACKCHECK_PORTS {
                            break;
                        }
                        if p > 0 && !probe_plan.iter().any(|(existing, _)| *existing == p) {
                            probe_plan.push((p, false));
                        }
                    }

                    for (port, is_explicit_app) in probe_plan {
                        probed_ports.push(port);
                        let addr = SocketAddr::new(valid_ip, port);
                        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
                            Ok(Ok(stream)) => {
                                // Zero payload bytes: immediately drop the TCP socket!
                                drop(stream);
                                if is_app_layer {
                                    if is_explicit_app {
                                        app_port_connected = Some(port);
                                        break;
                                    } else {
                                        host_port_connected = Some(port);
                                    }
                                } else {
                                    host_port_connected = Some(port);
                                    break;
                                }
                            }
                            Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => {
                                tcp_rst_port = Some(port);
                                // For non-RASP layers, RST already proves host kernel is alive
                                if !is_app_layer {
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Err(reason) => {
                    ssrf_blocked_reason = Some(reason);
                }
            }
        }

        let tcp_outcome = if let Some(p) = app_port_connected {
            format!("tcp_app_connected(port={p})")
        } else if let Some(p) = host_port_connected {
            format!("tcp_host_connected(port={p})")
        } else if let Some(p) = tcp_rst_port {
            format!("tcp_reset_rst(port={p})")
        } else if ssrf_blocked_reason.is_some() {
            "skipped_ssrf_denied".to_string()
        } else {
            "tcp_unreachable".to_string()
        };

        // Untrusted Health.stopping NEVER yields silent NormalShutdown suppression!
        // Unreachable nodes after stopping grace emit NodeUnreachable (xdr.watchdog.link_break),
        // and passive witness monitoring stays active so resumed traffic fires HostAliveAfterGracefulStop!
        let verdict = if is_app_layer {
            if app_port_connected.is_some() || passive_witness.is_some() {
                BackcheckVerdict::AppAliveRaspTampered
            } else if host_port_connected.is_some() || tcp_rst_port.is_some() {
                BackcheckVerdict::AppProcessDownHostAlive
            } else {
                BackcheckVerdict::NodeUnreachable
            }
        } else if host_port_connected.is_some()
            || app_port_connected.is_some()
            || tcp_rst_port.is_some()
            || passive_witness.is_some()
        {
            if was_graceful_stop {
                BackcheckVerdict::HostAliveAfterGracefulStop
            } else {
                BackcheckVerdict::HostAliveProbeSilent
            }
        } else {
            BackcheckVerdict::NodeUnreachable
        };

        BackcheckEvidence {
            target_agent_id: probe.agent_id.clone(),
            target_ip: candidate_ip.map(|i| i.to_string()),
            ip_source,
            tcp_probed_ports: probed_ports,
            tcp_outcome,
            passive_witness,
            ssrf_blocked_reason,
            verdict,
        }
    }
}

/// Manages multi-tier Master cascade roles, `SubtreeRouteTable`, `LifecycleRegistry`,
/// flap hysteresis, 3-phase reconnect reconciliation, and cascading watchdog alerts.
pub struct CascadeManager {
    master_node_id: String,
    allowed_sub_masters: Vec<SubMasterAllowEntry>,
    backcheck_cfg: BackcheckConfig,
    pub lifecycle: LifecycleRegistry,
    pub receipt_outbox: CascadeReceiptOutbox,
    sub_masters: BTreeMap<String, SubMasterTrack>,
    routes: BTreeMap<String, SubtreeRouteEntry>,
    flap_states: BTreeMap<String, EdgeFlapState>,
    watchdog_alerts: VecDeque<WatchdogAlert>,
}

impl CascadeManager {
    pub fn open(
        master_node_id: &str,
        data_dir: &Path,
        allowed_sub_masters: Vec<SubMasterAllowEntry>,
        backcheck_cfg: BackcheckConfig,
    ) -> Result<Self, String> {
        let lifecycle = LifecycleRegistry::open(data_dir)?;
        let receipt_outbox = CascadeReceiptOutbox::open(data_dir)?;
        Ok(Self {
            master_node_id: master_node_id.to_string(),
            allowed_sub_masters,
            backcheck_cfg,
            lifecycle,
            receipt_outbox,
            sub_masters: BTreeMap::new(),
            routes: BTreeMap::new(),
            flap_states: BTreeMap::new(),
            watchdog_alerts: VecDeque::new(),
        })
    }

    pub fn master_node_id(&self) -> &str {
        &self.master_node_id
    }

    /// Read-only cryptographic validation of a `PROBE_LAYER_MASTER (5)` registration claim
    /// (ZERO state mutation — call `commit_sub_master` ONLY after `fleet.register` succeeds!).
    ///
    /// Enforces:
    /// 1. No self-loop (`claimed_master_id != self.master_node_id`);
    /// 2. Refuses overwriting an existing bound `sub_masters[id].cert_fp` with a different fingerprint;
    /// 3. If an `allowed_sub_masters` entry matches `claimed_master_id` with non-empty `cert_sha256`,
    ///    ALWAYS enforces exact `cert_fp` AND `allowed_zone_scope` even when `is_master_peer_ca == true`;
    /// 4. If `peer.cert_fp` is pinned in `allowed_sub_masters`, enforces exact `master_node_id` & zone;
    /// 5. Otherwise requires `is_master_peer_ca == true` (mTLS) or explicit allowlist entry (plaintext test).
    pub fn validate_sub_master(
        &self,
        peer: &PeerIdentity,
        claimed_master_id: &str,
        zone_scope: &str,
    ) -> Result<usize, String> {
        if claimed_master_id == self.master_node_id {
            return Err(format!(
                "cascade loop rejected: sub-Master cannot share parent master_node_id {claimed_master_id:?}"
            ));
        }

        // Refuse overwriting an existing sub-Master's bound cert_fp with a different peer certificate!
        if let Some(existing) = self.sub_masters.get(claimed_master_id)
            && let Some(existing_fp) = &existing.cert_fp
            && peer.cert_fp.as_deref() != Some(existing_fp.as_str())
        {
            return Err(format!(
                "sub-Master hijack rejected: {claimed_master_id:?} is already bound to a different certificate fingerprint"
            ));
        }

        let enforce_zone = |entry: &SubMasterAllowEntry| -> Result<(), String> {
            if !entry.allowed_zone_scope.is_empty() && entry.allowed_zone_scope != zone_scope {
                return Err(format!(
                    "sub-Master zone_scope {:?} does not match allowed {:?}",
                    zone_scope, entry.allowed_zone_scope
                ));
            }
            Ok(())
        };

        let max_descendants = if let Some(fp) = &peer.cert_fp {
            // If peer cert_fp is explicitly pinned to an entry, it may ONLY claim that entry's ID
            if let Some(pin_by_fp) = self
                .allowed_sub_masters
                .iter()
                .find(|e| !e.cert_sha256.is_empty() && e.cert_sha256 == *fp)
            {
                if pin_by_fp.master_node_id != claimed_master_id {
                    return Err(format!(
                        "pinned sub-Master cert_fp belongs to {:?}, not {:?}",
                        pin_by_fp.master_node_id, claimed_master_id
                    ));
                }
                enforce_zone(pin_by_fp)?;
                pin_by_fp.max_descendants
            } else if let Some(entry_by_id) = self
                .allowed_sub_masters
                .iter()
                .find(|e| e.master_node_id == claimed_master_id)
            {
                // Even when `is_master_peer_ca == true`, an explicit `cert_sha256` pin for this ID MUST match!
                if !entry_by_id.cert_sha256.is_empty() && entry_by_id.cert_sha256 != *fp {
                    return Err(format!(
                        "sub-Master {claimed_master_id:?} is pinned to a different cert_sha256"
                    ));
                }
                if !peer.is_master_peer_ca {
                    return Err(format!(
                        "PROBE_LAYER_MASTER rejected: peer cert {fp} is neither signed by master_peer_ca nor pinned in allowed_sub_masters"
                    ));
                }
                enforce_zone(entry_by_id)?;
                entry_by_id.max_descendants
            } else if peer.is_master_peer_ca {
                // Dedicated Master-Peer CA signed this unpinned sub-Master
                10_000
            } else {
                return Err(format!(
                    "PROBE_LAYER_MASTER rejected: peer cert {fp} is neither signed by master_peer_ca nor pinned in allowed_sub_masters"
                ));
            }
        } else {
            // Plaintext loopback test mode: still require explicit allowlist entry for PROBE_LAYER_MASTER!
            let Some(entry) = self
                .allowed_sub_masters
                .iter()
                .find(|e| e.master_node_id == claimed_master_id)
            else {
                return Err(format!(
                    "PROBE_LAYER_MASTER rejected: {claimed_master_id:?} is not listed in allowed_sub_masters"
                ));
            };
            enforce_zone(entry)?;
            entry.max_descendants
        };

        Ok(max_descendants)
    }

    /// Commits a previously validated sub-Master registration into `sub_masters`
    /// (transitions `Broken -> Reconciling` on reconnect, preserving existing bound `cert_fp`).
    pub fn commit_sub_master(
        &mut self,
        peer: &PeerIdentity,
        claimed_master_id: &str,
        max_descendants: usize,
    ) {
        let entry = self
            .sub_masters
            .entry(claimed_master_id.to_string())
            .or_insert_with(|| SubMasterTrack {
                master_id: claimed_master_id.to_string(),
                cert_fp: peer.cert_fp.clone(),
                max_descendants,
                state: SubMasterState::Connected,
                current_subtree: BTreeSet::new(),
                pre_disconnect_snapshot: BTreeSet::new(),
                subtree_max_depth: 0,
            });
        if entry.cert_fp.is_none() {
            entry.cert_fp = peer.cert_fp.clone();
        }
        entry.max_descendants = max_descendants;
        if entry.state == SubMasterState::Broken {
            // Enter Phase 1 of 3-phase reconnect reconciliation!
            entry.state = SubMasterState::Reconciling;
        }
    }

    /// Cryptographically validates and commits a `PROBE_LAYER_MASTER (5)` registration.
    pub fn authorize_sub_master(
        &mut self,
        peer: &PeerIdentity,
        claimed_master_id: &str,
        zone_scope: &str,
    ) -> Result<usize, String> {
        let max_descendants = self.validate_sub_master(peer, claimed_master_id, zone_scope)?;
        self.commit_sub_master(peer, claimed_master_id, max_descendants);
        Ok(max_descendants)
    }

    /// Validates `hop_path` loop-freedom, duplicate-hop rejection, and depth limit (`<= 16`),
    /// returning the extended `hop_path`.
    pub fn validate_and_extend_hop_path(&self, hop_path: &[String]) -> Result<Vec<String>, String> {
        if hop_path.len() >= MAX_CASCADE_DEPTH {
            return Err(format!(
                "cascade hop_path length {} exceeds MAX_CASCADE_DEPTH ({MAX_CASCADE_DEPTH})",
                hop_path.len()
            ));
        }
        let mut seen = BTreeSet::new();
        for h in hop_path {
            if h.trim().is_empty() {
                return Err("cascade hop_path contains an empty master_node_id".into());
            }
            if !seen.insert(h.as_str()) {
                return Err(format!(
                    "cascade routing loop detected: duplicate hop {h:?} in hop_path {hop_path:?}"
                ));
            }
            if h == &self.master_node_id {
                return Err(format!(
                    "cascade routing loop detected: hop_path {hop_path:?} already contains {:?}",
                    self.master_node_id
                ));
            }
        }
        let mut out = hop_path.to_vec();
        out.push(self.master_node_id.clone());
        Ok(out)
    }

    /// Returns `true` iff `peer` is an authenticated direct sub-Master authorized to relay events
    /// on behalf of `origin_agent_id` (either its own ID or a node in its `SubtreeRouteTable`).
    pub fn is_authorized_submaster_for_agent(
        &self,
        peer: &PeerIdentity,
        sub_master_id: &str,
        origin_agent_id: &str,
    ) -> bool {
        let Some(track) = self.sub_masters.get(sub_master_id) else {
            return false;
        };
        if let Some(fp) = &peer.cert_fp
            && track.cert_fp.as_deref() != Some(fp.as_str())
        {
            return false;
        }
        if origin_agent_id == sub_master_id {
            return true;
        }
        self.routes
            .get(origin_agent_id)
            .is_some_and(|r| r.via_child_master_id == sub_master_id)
    }

    /// Looks up the authenticated sub-Master ID corresponding to `peer.cert_fp` (if any).
    pub fn find_submaster_by_cert_fp(&self, cert_fp: &str) -> Option<String> {
        self.sub_masters
            .values()
            .find(|t| t.cert_fp.as_deref() == Some(cert_fp))
            .map(|t| t.master_id.clone())
    }

    pub fn is_registered_submaster(&self, id: &str) -> bool {
        self.sub_masters.contains_key(id)
    }

    /// Processes a subtree summary update from direct sub-Master `child_master_id`.
    /// Enforces `max_descendants`, loop-free `hop_path` (`hop_path.last() == Some(child_master_id)`,
    /// no duplicate hops), anti-hijack (`xdr.watchdog.route_conflict`), and 3-phase reconnect
    /// reconciliation (`xdr.watchdog.probe_vanished_after_reconnect`).
    pub fn update_subtree_report(
        &mut self,
        child_master_id: &str,
        child_cert_fp: Option<&str>,
        hop_path: &[String],
        nodes: &[SubtreeNodeSummary],
        fleet: &mut FleetRegistry,
        now_ms: u64,
    ) -> Result<Vec<WatchdogAlert>, String> {
        self.update_subtree_report_tracked(
            child_master_id,
            child_cert_fp,
            hop_path,
            nodes,
            fleet,
            now_ms,
        )
        .map(|(alerts, _)| alerts)
    }

    /// Same as [`Self::update_subtree_report`], also returning `changed: bool` indicating whether
    /// any subtree route topology, health state, or applied policy version changed (`REV-H21`).
    pub fn update_subtree_report_tracked(
        &mut self,
        child_master_id: &str,
        child_cert_fp: Option<&str>,
        hop_path: &[String],
        nodes: &[SubtreeNodeSummary],
        fleet: &mut FleetRegistry,
        now_ms: u64,
    ) -> Result<(Vec<WatchdogAlert>, bool), String> {
        if hop_path.last().map(String::as_str) != Some(child_master_id) {
            return Err(format!(
                "invalid cascade hop_path {hop_path:?}: tail must match authenticated child sub-Master {child_master_id:?}"
            ));
        }
        let _ = self.validate_and_extend_hop_path(hop_path)?;
        let Some(track_max) = self
            .sub_masters
            .get(child_master_id)
            .map(|t| t.max_descendants)
        else {
            return Err(format!("sub-Master {child_master_id:?} is not authorized"));
        };
        if nodes.len() > track_max {
            return Err(format!(
                "sub-Master {child_master_id:?} reported {} descendants exceeding max_descendants ({track_max})",
                nodes.len()
            ));
        }

        // Validate loop-freedom and hop_path integrity across ALL reported nodes BEFORE mutating routes!
        for node in nodes {
            if node.agent_id == self.master_node_id {
                return Err(format!(
                    "cascade routing loop detected: sub-Master {child_master_id:?} claimed parent {:?}",
                    self.master_node_id
                ));
            }
            if node.hop_depth >= MAX_CASCADE_DEPTH {
                return Err(format!(
                    "cascade depth limit exceeded: node {:?} reported hop_depth {} >= {MAX_CASCADE_DEPTH}",
                    node.agent_id, node.hop_depth
                ));
            }
            if !node.hop_path.is_empty() {
                let _ = self.validate_and_extend_hop_path(&node.hop_path)?;
                let is_route_conflict = fleet.get(&node.agent_id).is_some()
                    || self.sub_masters.contains_key(&node.agent_id)
                    || self.routes.get(&node.agent_id).is_some_and(|existing| {
                        existing.via_child_master_id != child_master_id
                            && self.sub_masters.contains_key(&existing.via_child_master_id)
                    });
                if !is_route_conflict
                    && node.hop_path.last().map(String::as_str) != Some(child_master_id)
                {
                    return Err(format!(
                        "invalid node hop_path {:?} for {:?}: tail must match reporting sub-Master {child_master_id:?}",
                        node.hop_path, node.agent_id
                    ));
                }
            }
        }

        let mut alerts = Vec::new();
        let mut accepted_ids = BTreeSet::new();
        let mut max_depth = 0usize;
        let mut changed = false;

        for node in nodes {
            // Anti-hijack check 1: forbid claiming ANY direct probe OR direct sub-Master of THIS Master
            // (regardless of whether the direct probe is currently Healthy or Offline!).
            if fleet.get(&node.agent_id).is_some() || self.sub_masters.contains_key(&node.agent_id)
            {
                let alert = self.build_route_conflict_alert(
                    child_master_id,
                    &node.agent_id,
                    &self.master_node_id.clone(),
                );
                self.record_alert(alert.clone());
                alerts.push(alert);
                continue;
            }
            // Anti-hijack check 2: already owned by a DIFFERENT sub-Master (protects Connected,
            // Broken, AND Reconciling branches from silent takeover by a sibling sub-Master!).
            if let Some(existing) = self.routes.get(&node.agent_id)
                && existing.via_child_master_id != child_master_id
                && self.sub_masters.contains_key(&existing.via_child_master_id)
            {
                let owner_id = existing.via_child_master_id.clone();
                let alert =
                    self.build_route_conflict_alert(child_master_id, &node.agent_id, &owner_id);
                self.record_alert(alert.clone());
                alerts.push(alert);
                continue;
            }

            let hop_depth = node.hop_depth + 1;
            max_depth = max_depth.max(hop_depth);
            accepted_ids.insert(node.agent_id.clone());
            let is_behind_broken = node
                .health_state
                .eq_ignore_ascii_case("behind_broken_master");
            let stored_hop_path = if node.hop_path.is_empty() {
                hop_path.to_vec()
            } else {
                node.hop_path.clone()
            };
            let node_layer =
                pb::ProbeLayer::try_from(node.probe_layer).unwrap_or(pb::ProbeLayer::Unspecified);
            let (isolated, workload_isolated, host_isolated, isolation_reported) =
                crate::fleet::normalize_layer_isolation(
                    node_layer,
                    node.workload_isolated,
                    node.host_isolated,
                    node.isolation_reported,
                );
            let last_isolation_cmd_dispatched_ms = match self.routes.get(&node.agent_id) {
                Some(prev) if prev.probe_layer == node.probe_layer => {
                    if prev.isolation_reported && isolation_reported && prev.isolated != isolated {
                        prev.last_isolation_cmd_dispatched_ms.max(now_ms)
                    } else {
                        prev.last_isolation_cmd_dispatched_ms
                    }
                }
                _ => 0,
            };
            let new_entry = SubtreeRouteEntry {
                agent_id: node.agent_id.clone(),
                via_child_master_id: child_master_id.to_string(),
                via_child_cert_fp: child_cert_fp.map(ToString::to_string),
                probe_layer: node.probe_layer,
                hop_depth,
                last_seen_ms: now_ms,
                behind_broken_master: is_behind_broken,
                health_state: if node.health_state.is_empty() {
                    "healthy".into()
                } else {
                    node.health_state.clone()
                },
                app_name: sanitize_subtree_app_name(&node.app_name),
                group: sanitize_subtree_group(&node.group),
                hop_path: stored_hop_path,
                config_version: node.config_version,
                policy_version: node.policy_version,
                app_policy_version: node.app_policy_version,
                network_policy_version: node.network_policy_version,
                signer_key_epoch: node.signer_key_epoch,
                root_trust_version: node.root_trust_version,
                isolated,
                workload_isolated,
                host_isolated,
                isolation_reported,
                last_isolation_cmd_dispatched_ms,
            };
            let entry_changed = match self.routes.get(&node.agent_id) {
                None => true,
                Some(prev) => {
                    prev.via_child_master_id != new_entry.via_child_master_id
                        || prev.probe_layer != new_entry.probe_layer
                        || prev.hop_depth != new_entry.hop_depth
                        || prev.behind_broken_master != new_entry.behind_broken_master
                        || prev.health_state != new_entry.health_state
                        || prev.app_name != new_entry.app_name
                        || prev.group != new_entry.group
                        || prev.hop_path != new_entry.hop_path
                        || prev.config_version != new_entry.config_version
                        || prev.policy_version != new_entry.policy_version
                        || prev.app_policy_version != new_entry.app_policy_version
                        || prev.network_policy_version != new_entry.network_policy_version
                        || prev.signer_key_epoch != new_entry.signer_key_epoch
                        || prev.root_trust_version != new_entry.root_trust_version
                        || prev.isolated != new_entry.isolated
                        || prev.workload_isolated != new_entry.workload_isolated
                        || prev.host_isolated != new_entry.host_isolated
                        || prev.isolation_reported != new_entry.isolation_reported
                }
            };
            if entry_changed {
                changed = true;
            }
            self.routes.insert(node.agent_id.clone(), new_entry);
            // If fleet had a known probe marked BehindBrokenMaster and it is now healthy, restore Healthy
            if !is_behind_broken
                && let Some(p) = fleet.get(&node.agent_id)
                && p.health_state == ProbeHealthState::BehindBrokenMaster
            {
                fleet.set_health_state(&node.agent_id, ProbeHealthState::Healthy, None);
                changed = true;
            }
        }

        // 3-Phase Reconnect Reconciliation check
        let mut vanished_alerts = Vec::new();
        let mut old_removed = Vec::new();
        if let Some(track) = self.sub_masters.get_mut(child_master_id) {
            if track.state == SubMasterState::Broken || track.state == SubMasterState::Reconciling {
                // Phase 2 & 3: Compare pre_disconnect_snapshot against newly reported subtree!
                for prev_id in &track.pre_disconnect_snapshot {
                    if !accepted_ids.contains(prev_id)
                        && self.lifecycle.suppression_reason(prev_id, now_ms).is_none()
                    {
                        let alert = WatchdogAlert {
                            alert_id: uuid::Uuid::new_v4().to_string(),
                            event_kind: "xdr.watchdog.probe_vanished_after_reconnect".into(),
                            severity: "critical".into(),
                            broken_edge: format!("{prev_id}->{child_master_id}"),
                            broken_child_id: prev_id.clone(),
                            broken_parent_id: child_master_id.to_string(),
                            break_hop_from_leaf: 0,
                            observer_chain_to_root: vec![
                                child_master_id.to_string(),
                                self.master_node_id.clone(),
                            ],
                            local_disposition: "reconciliation_vanished_probe".into(),
                            backcheck_evidence: None,
                            affected_subtree_probes: vec![prev_id.clone()],
                            detail: format!(
                                "Probe {prev_id} was tracked under sub-Master {child_master_id} prior to partition and vanished after reconnect"
                            ),
                            ts_unix_ns: unix_now_ns(),
                        };
                        vanished_alerts.push(alert);
                    }
                }
                track.pre_disconnect_snapshot.clear();
                track.state = SubMasterState::Connected;
                changed = true;
            }

            // Prune routes that belonged to this child_master_id and are no longer reported
            for prev in &track.current_subtree {
                if !accepted_ids.contains(prev) {
                    old_removed.push(prev.clone());
                }
            }
            track.current_subtree = accepted_ids;
            track.subtree_max_depth = max_depth;
        }
        if !old_removed.is_empty() {
            changed = true;
        }
        for rem in old_removed {
            if self
                .routes
                .get(&rem)
                .is_some_and(|r| r.via_child_master_id == child_master_id)
            {
                self.routes.remove(&rem);
            }
        }
        for a in vanished_alerts {
            self.record_alert(a.clone());
            alerts.push(a);
        }

        // Flap hysteresis update for healthy heartbeat from child_master_id
        self.record_healthy_keepalive(child_master_id, now_ms);

        Ok((alerts, changed))
    }

    /// Records a healthy keepalive for `child_id` and applies 2-consecutive-healthy flap hysteresis.
    pub fn record_healthy_keepalive(&mut self, child_id: &str, now_ms: u64) {
        let st = self.flap_states.entry(child_id.to_string()).or_default();
        if st.alert_active {
            st.consecutive_healthy += 1;
            if st.consecutive_healthy >= 2 {
                st.alert_active = false;
                st.consecutive_healthy = 0;
                st.last_alert_ms = now_ms;
            }
        }
    }

    /// Resolves the next direct hop (`direct child agent_id` or `direct sub-Master ID`) for a target `agent_id`.
    pub fn resolve_next_hop(&self, target_agent_id: &str, fleet: &FleetRegistry) -> Option<String> {
        if fleet.get(target_agent_id).is_some() {
            return Some(target_agent_id.to_string());
        }
        self.routes
            .get(target_agent_id)
            .map(|r| r.via_child_master_id.clone())
    }

    /// Builds a compact list of all direct probes + transitive subtree nodes (with full branch
    /// `hop_path` chains for multi-hop loop detection!) to report upward to parent Master.
    pub fn build_subtree_summary(&self, fleet: &FleetRegistry) -> (Vec<SubtreeNodeSummary>, usize) {
        let mut out = Vec::new();
        let mut max_depth = 0usize;
        for p in fleet.all_probes() {
            let depth = if p.is_sub_master() {
                self.sub_masters
                    .get(&p.agent_id)
                    .map_or(1, |t| t.subtree_max_depth + 1)
            } else {
                0
            };
            max_depth = max_depth.max(depth);
            let hop_path = if p.is_sub_master() {
                vec![p.agent_id.clone(), self.master_node_id.clone()]
            } else {
                vec![self.master_node_id.clone()]
            };
            let (isolated, workload_isolated, host_isolated, isolation_reported) =
                crate::fleet::normalize_layer_isolation(
                    p.probe_layer_enum(),
                    p.workload_isolated,
                    p.host_isolated,
                    p.isolation_reported,
                );
            out.push(SubtreeNodeSummary {
                agent_id: p.agent_id,
                probe_layer: p.probe_layer,
                hop_depth: 0,
                health_state: format!("{:?}", p.health_state).to_ascii_lowercase(),
                app_name: sanitize_subtree_app_name(&p.app_name),
                group: sanitize_subtree_group(&p.group),
                hop_path,
                config_version: p.config_version,
                policy_version: p.policy_version,
                app_policy_version: p.app_policy_version,
                network_policy_version: p.network_policy_version,
                signer_key_epoch: p.signer_key_epoch,
                root_trust_version: p.root_trust_version,
                isolated,
                workload_isolated,
                host_isolated,
                isolation_reported,
            });
        }
        for r in self.routes.values() {
            max_depth = max_depth.max(r.hop_depth);
            let mut hop_path = if r.hop_path.is_empty() {
                vec![r.via_child_master_id.clone()]
            } else {
                r.hop_path.clone()
            };
            if hop_path.last() != Some(&self.master_node_id) {
                hop_path.push(self.master_node_id.clone());
            }
            let health_state = if r.behind_broken_master {
                "behind_broken_master".into()
            } else if !r.health_state.is_empty() {
                r.health_state.clone()
            } else {
                "healthy".into()
            };
            let r_layer =
                pb::ProbeLayer::try_from(r.probe_layer).unwrap_or(pb::ProbeLayer::Unspecified);
            let (isolated, workload_isolated, host_isolated, isolation_reported) =
                crate::fleet::normalize_layer_isolation(
                    r_layer,
                    r.workload_isolated,
                    r.host_isolated,
                    r.isolation_reported,
                );
            out.push(SubtreeNodeSummary {
                agent_id: r.agent_id.clone(),
                probe_layer: r.probe_layer,
                hop_depth: r.hop_depth,
                health_state,
                app_name: sanitize_subtree_app_name(&r.app_name),
                group: sanitize_subtree_group(&r.group),
                hop_path,
                config_version: r.config_version,
                policy_version: r.policy_version,
                app_policy_version: r.app_policy_version,
                network_policy_version: r.network_policy_version,
                signer_key_epoch: r.signer_key_epoch,
                root_trust_version: r.root_trust_version,
                isolated,
                workload_isolated,
                host_isolated,
                isolation_reported,
            });
        }
        (out, max_depth)
    }

    /// Records an isolation state transition confirmed by a bubbled `Succeeded` OpenC2 receipt
    /// for a descendant probe routed through `via_child_master_id`.
    ///
    /// Returns `true` iff any of `(isolated, workload_isolated, host_isolated, isolation_reported)`
    /// changed. Ignores unknown routes, wrong branch owners, mismatched layers, or out-of-order
    /// receipts with `transition.dispatched_at_ms < route.last_isolation_cmd_dispatched_ms`.
    pub fn record_route_isolation_receipt(
        &mut self,
        agent_id: &str,
        via_child_master_id: &str,
        transition: crate::rollout::IsolationTransition,
    ) -> bool {
        let Some(route) = self.routes.get_mut(agent_id) else {
            return false;
        };
        if route.via_child_master_id != via_child_master_id {
            return false;
        }
        if transition.dispatched_at_ms < route.last_isolation_cmd_dispatched_ms {
            return false;
        }
        let layer =
            pb::ProbeLayer::try_from(route.probe_layer).unwrap_or(pb::ProbeLayer::Unspecified);
        let prev = (
            route.isolated,
            route.workload_isolated,
            route.host_isolated,
            route.isolation_reported,
        );
        match (layer, transition.state) {
            (pb::ProbeLayer::Application, crate::rollout::IsolationTargetState::Workload(v)) => {
                route.workload_isolated = v;
                route.isolation_reported = true;
            }
            (pb::ProbeLayer::Host, crate::rollout::IsolationTargetState::Host(v)) => {
                route.host_isolated = v;
                route.isolation_reported = true;
            }
            _ => return false,
        }
        route.last_isolation_cmd_dispatched_ms = transition.dispatched_at_ms;
        let next = crate::fleet::normalize_layer_isolation(
            layer,
            route.workload_isolated,
            route.host_isolated,
            route.isolation_reported,
        );
        route.isolated = next.0;
        route.workload_isolated = next.1;
        route.host_isolated = next.2;
        route.isolation_reported = next.3;
        prev != next
    }

    /// Advances a descendant route's isolation watermark monotonically to at least `watermark`.
    pub fn advance_route_isolation_watermark(&mut self, agent_id: &str, watermark: u64) {
        if let Some(route) = self.routes.get_mut(agent_id) {
            route.last_isolation_cmd_dispatched_ms =
                route.last_isolation_cmd_dispatched_ms.max(watermark);
        }
    }

    /// Read-only validation of an incoming `xdr.watchdog.*` alert forwarded by direct child Master
    /// `sender_child_id`. Verifies sub-Master authorization, `observer_chain_to_root`, loop-freedom,
    /// AND that `broken_parent_id` (and any routed `broken_child_id`) belongs strictly to `sender_child_id`'s branch!
    pub fn validate_cascaded_watchdog_alert(
        &self,
        sender_child_id: &str,
        mut alert: WatchdogAlert,
    ) -> Result<WatchdogAlert, String> {
        if !self.is_registered_submaster(sender_child_id) {
            return Err(format!(
                "only authorized PROBE_LAYER_MASTER may forward xdr.watchdog.* alerts (got {sender_child_id:?})"
            ));
        }
        if alert.observer_chain_to_root.len() >= MAX_CASCADE_DEPTH {
            return Err("watchdog observer_chain_to_root exceeds MAX_CASCADE_DEPTH".into());
        }
        let mut seen_obs = BTreeSet::new();
        for id in &alert.observer_chain_to_root {
            if id.trim().is_empty() {
                return Err("watchdog observer_chain_to_root contains empty entry".into());
            }
            if !seen_obs.insert(id.as_str()) {
                return Err("watchdog observer_chain_to_root contains duplicate hop".into());
            }
            if id == &self.master_node_id {
                return Err("watchdog observer_chain_to_root loop detected".into());
            }
        }
        if alert.observer_chain_to_root.last().map(String::as_str) != Some(sender_child_id) {
            return Err(format!(
                "watchdog observer_chain_to_root tail {:?} does not match authenticated sender {sender_child_id:?}",
                alert.observer_chain_to_root.last()
            ));
        }
        // Verify broken_parent_id belongs strictly to sender_child_id's branch!
        let parent_in_branch = alert.broken_parent_id == sender_child_id
            || self
                .routes
                .get(&alert.broken_parent_id)
                .is_some_and(|r| r.via_child_master_id == sender_child_id);
        if !parent_in_branch {
            return Err(format!(
                "watchdog broken_parent_id {:?} does not belong to sub-Master {sender_child_id:?}'s branch",
                alert.broken_parent_id
            ));
        }
        // If broken_child_id is tracked in SubtreeRouteTable, verify it isn't owned by another branch!
        if let Some(r) = self.routes.get(&alert.broken_child_id)
            && r.via_child_master_id != sender_child_id
        {
            return Err(format!(
                "watchdog broken_child_id {:?} belongs to branch {:?}, not {sender_child_id:?}",
                alert.broken_child_id, r.via_child_master_id
            ));
        }
        alert
            .observer_chain_to_root
            .push(self.master_node_id.clone());
        Ok(alert)
    }

    /// Commits a previously validated cascaded `WatchdogAlert` into local alert history.
    pub fn record_validated_watchdog_alert(&mut self, alert: WatchdogAlert) {
        self.record_alert(alert);
    }

    /// Validates and records an incoming `xdr.watchdog.*` alert forwarded by authenticated child Master.
    pub fn accept_cascaded_watchdog_alert(
        &mut self,
        sender_child_id: &str,
        alert: WatchdogAlert,
    ) -> Result<WatchdogAlert, String> {
        let validated = self.validate_cascaded_watchdog_alert(sender_child_id, alert)?;
        self.record_alert(validated.clone());
        Ok(validated)
    }

    /// Evaluates direct children for missed keepalives or expired untrusted `stopping` grace,
    /// returning candidates requiring `ActiveBackChecker`, ongoing passive-witness monitors for
    /// previously stopped-but-unverified nodes, and any mass-disconnect decision.
    pub fn collect_watchdog_candidates(
        &mut self,
        fleet: &FleetRegistry,
        now_ms: u64,
    ) -> WatchdogTickPlan {
        let probes = fleet.all_probes();
        let total_direct = probes.len();
        let mut candidates = Vec::new();
        let mut stopping_witness_monitors = Vec::new();
        let mut suppressed_decommissioned = Vec::new();

        for probe in probes {
            // Skip probes already suppressed by authoritative out-of-band LifecycleRegistry
            if let Some(reason) = self.lifecycle.suppression_reason(&probe.agent_id, now_ms) {
                suppressed_decommissioned.push((probe.agent_id.clone(), reason));
                continue;
            }

            // REV-H20: Compute dual-conduit overdue status BEFORE any untrusted `Health.stopping`
            // grace short-circuit so toggling `stopping` can NEVER blind Data-Conduit watchdogs!
            let grace_ms = ((probe.effective_keepalive_secs as f64)
                * self.backcheck_cfg.grace_multiplier
                * 1000.0) as u64;
            let control_overdue = now_ms.saturating_sub(probe.last_control_seen_ms) >= grace_ms;
            let data_overdue = now_ms.saturating_sub(probe.last_data_seen_ms) >= grace_ms;

            let flap = self.flap_states.get(&probe.agent_id);
            let already_active_or_cooling =
                flap.is_some_and(|f| f.alert_active || (f.cooldown_until_ms > now_ms));

            if let Some(stopping) = &probe.stopping {
                if stopping.tamper_escalated {
                    continue;
                }
                if stopping.backcheck_completed {
                    // REV-M14: Expire post-stopping passive-witness monitors after 24h OR IP reassignment.
                    let expired_24h = now_ms.saturating_sub(stopping.observed_at_ms)
                        >= MAX_STOPPING_WITNESS_TTL_MS;
                    if !expired_24h && !fleet.is_ip_reassigned(&probe, stopping.observed_at_ms) {
                        stopping_witness_monitors.push(WatchdogCandidate {
                            probe: probe.clone(),
                            was_graceful_stop: true,
                            was_shutdown: stopping.shutdown,
                        });
                    }
                    continue;
                }
                let grace_secs = if stopping.shutdown {
                    self.backcheck_cfg.shutdown_grace_secs
                } else {
                    self.backcheck_cfg.stopping_grace_secs
                };
                let stopping_expired = now_ms.saturating_sub(stopping.observed_at_ms)
                    >= grace_secs.saturating_mul(1000);
                // Enforce flap_states cooldown on stopping candidates too (`REV-H20`), and fire
                // immediately if either stopping grace expired OR control/data conduit is overdue!
                if (stopping_expired || control_overdue || data_overdue)
                    && !already_active_or_cooling
                {
                    candidates.push(WatchdogCandidate {
                        probe: probe.clone(),
                        was_graceful_stop: true,
                        was_shutdown: stopping.shutdown,
                    });
                }
                continue;
            }

            if (control_overdue || data_overdue) && !already_active_or_cooling {
                candidates.push(WatchdogCandidate {
                    probe: probe.clone(),
                    was_graceful_stop: false,
                    was_shutdown: false,
                });
            }
        }

        // Mass-disconnect guard: > 32 missed OR (>= 20 AND >= 20% of fleet)
        let is_mass_disconnect = candidates.len() > MAX_MASS_DISCONNECT_SAMPLE
            || (candidates.len() >= MASS_DISCONNECT_MIN_COUNT
                && total_direct > 0
                && candidates.len() * 5 >= total_direct);

        let all_missed_ids: Vec<String> = candidates
            .iter()
            .map(|c| c.probe.agent_id.clone())
            .collect();
        if is_mass_disconnect {
            candidates = stratified_sample_candidates(candidates, MAX_MASS_DISCONNECT_SAMPLE);
        }

        WatchdogTickPlan {
            candidates,
            stopping_witness_monitors,
            suppressed_decommissioned,
            is_mass_disconnect,
            all_missed_ids,
        }
    }

    /// Processes the `BackcheckEvidence` returned by `ActiveBackChecker`, updating fleet health,
    /// marking sub-Master descendants as `BehindBrokenMaster`, updating flap hysteresis, and
    /// producing immediate `WatchdogAlert`s.
    pub fn finalize_backcheck_verdict(
        &mut self,
        candidate: &WatchdogCandidate,
        evidence: BackcheckEvidence,
        fleet: &mut FleetRegistry,
        now_ms: u64,
    ) -> Option<WatchdogAlert> {
        let child_id = &candidate.probe.agent_id;
        if candidate.was_graceful_stop {
            if matches!(
                evidence.verdict,
                BackcheckVerdict::HostAliveAfterGracefulStop
                    | BackcheckVerdict::AppAliveRaspTampered
            ) {
                fleet.mark_stopping_tamper_escalated(child_id);
            } else {
                // Keep tamper_escalated = false so passive-witness monitoring stays active!
                fleet.mark_stopping_backchecked(child_id);
            }
        }

        // ONLY authoritative out-of-band LifecycleRegistry decommission suppresses alerts.
        if evidence.verdict == BackcheckVerdict::NormalDecommission {
            fleet.set_health_state(
                child_id,
                ProbeHealthState::Offline,
                Some("normal_decommission".into()),
            );
            return None;
        }

        // Update flap hysteresis state
        let flap = self.flap_states.entry(child_id.clone()).or_default();
        if flap.last_alert_ms > 0
            && now_ms.saturating_sub(flap.last_alert_ms)
                < self
                    .backcheck_cfg
                    .flap_cooldown_base_secs
                    .saturating_mul(4000)
        {
            flap.flap_count = flap.flap_count.saturating_add(1);
            let mult = 1u64 << flap.flap_count.min(5);
            flap.cooldown_until_ms = now_ms.saturating_add(
                self.backcheck_cfg
                    .flap_cooldown_base_secs
                    .saturating_mul(mult)
                    .saturating_mul(1000),
            );
        }
        flap.alert_active = true;
        flap.consecutive_healthy = 0;
        flap.last_alert_ms = now_ms;

        // Mark probe Offline
        fleet.set_health_state(
            child_id,
            ProbeHealthState::Offline,
            Some(format!("{:?}", evidence.verdict)),
        );

        // If child is a sub-Master, mark ALL its subtree descendants as `BehindBrokenMaster`
        // and snapshot `pre_disconnect_snapshot` for 3-phase reconnect reconciliation!
        let mut affected_subtree = Vec::new();
        let mut break_hop_from_leaf = 0usize;
        if let Some(track) = self.sub_masters.get_mut(child_id) {
            if track.state != SubMasterState::Broken {
                track.pre_disconnect_snapshot = track.current_subtree.clone();
                track.state = SubMasterState::Broken;
            }
            break_hop_from_leaf = track.subtree_max_depth.max(1);
            affected_subtree = track.current_subtree.iter().cloned().collect();
            for desc_id in &affected_subtree {
                if let Some(r) = self.routes.get_mut(desc_id) {
                    r.behind_broken_master = true;
                }
                if fleet.get(desc_id).is_some() {
                    fleet.set_health_state(
                        desc_id,
                        ProbeHealthState::BehindBrokenMaster,
                        Some(format!("behind broken sub-Master {child_id}")),
                    );
                }
            }
        }

        let (event_kind, severity, local_disposition, detail) = match evidence.verdict {
            BackcheckVerdict::HostAliveAfterGracefulStop => (
                "xdr.watchdog.host_alive_after_graceful_stop",
                "critical",
                "escalated_stopping_evasion",
                format!(
                    "Probe {child_id} reported stopping=true yet host remains alive ({})",
                    evidence.tcp_outcome
                ),
            ),
            BackcheckVerdict::HostAliveProbeSilent => (
                "xdr.watchdog.probe_tampered_or_silent",
                "critical",
                "escalated_tamper",
                format!(
                    "Probe {child_id} missed keepalive while host remains alive ({}; witness={:?})",
                    evidence.tcp_outcome, evidence.passive_witness
                ),
            ),
            BackcheckVerdict::AppAliveRaspTampered => (
                "xdr.watchdog.app_alive_rasp_tampered",
                "critical",
                "escalated_rasp_tamper",
                format!(
                    "RASP probe {child_id} silent while application port/traffic remains active"
                ),
            ),
            BackcheckVerdict::AppProcessDownHostAlive => (
                "xdr.watchdog.app_instance_offline",
                "high",
                "app_process_down_host_alive",
                format!(
                    "RASP probe {child_id} silent and application port returned RST (app process down, host alive)"
                ),
            ),
            BackcheckVerdict::NodeUnreachable | BackcheckVerdict::NormalShutdown => (
                "xdr.watchdog.link_break",
                "critical",
                "local_retry_exhausted_escalated",
                format!(
                    "Direct child {child_id} unreachable from parent {} after back-check",
                    self.master_node_id
                ),
            ),
            BackcheckVerdict::NormalDecommission => {
                unreachable!()
            }
        };

        let alert = WatchdogAlert {
            alert_id: uuid::Uuid::new_v4().to_string(),
            event_kind: event_kind.into(),
            severity: severity.into(),
            broken_edge: format!("{child_id}->{}", self.master_node_id),
            broken_child_id: child_id.clone(),
            broken_parent_id: self.master_node_id.clone(),
            break_hop_from_leaf,
            observer_chain_to_root: vec![self.master_node_id.clone()],
            local_disposition: local_disposition.into(),
            backcheck_evidence: Some(evidence),
            affected_subtree_probes: affected_subtree,
            detail,
            ts_unix_ns: unix_now_ns(),
        };
        self.record_alert(alert.clone());
        Some(alert)
    }

    /// Builds a single aggregated `xdr.watchdog.mass_disconnect` alert from stratified sample results.
    pub fn build_mass_disconnect_alert(
        &mut self,
        all_missed_ids: Vec<String>,
        sample_evidences: Vec<BackcheckEvidence>,
        now_ms: u64,
    ) -> WatchdogAlert {
        for id in &all_missed_ids {
            let flap = self.flap_states.entry(id.clone()).or_default();
            flap.alert_active = true;
            flap.last_alert_ms = now_ms;
        }
        let alive_samples = sample_evidences
            .iter()
            .filter(|e| {
                matches!(
                    e.verdict,
                    BackcheckVerdict::HostAliveProbeSilent
                        | BackcheckVerdict::HostAliveAfterGracefulStop
                        | BackcheckVerdict::AppAliveRaspTampered
                )
            })
            .count();
        let alert = WatchdogAlert {
            alert_id: uuid::Uuid::new_v4().to_string(),
            event_kind: "xdr.watchdog.mass_disconnect".into(),
            severity: "critical".into(),
            broken_edge: format!("mass({})->{}", all_missed_ids.len(), self.master_node_id),
            broken_child_id: format!("mass({})", all_missed_ids.len()),
            broken_parent_id: self.master_node_id.clone(),
            break_hop_from_leaf: 0,
            observer_chain_to_root: vec![self.master_node_id.clone()],
            local_disposition: format!(
                "mass_disconnect_stratified_sample(sampled={}, alive={})",
                sample_evidences.len(),
                alive_samples
            ),
            backcheck_evidence: sample_evidences.into_iter().next(),
            affected_subtree_probes: all_missed_ids,
            detail: "Simultaneous mass disconnect detected; bounded stratified sampling applied"
                .into(),
            ts_unix_ns: unix_now_ns(),
        };
        self.record_alert(alert.clone());
        alert
    }

    fn build_route_conflict_alert(
        &self,
        claiming_master: &str,
        contested_agent_id: &str,
        current_owner: &str,
    ) -> WatchdogAlert {
        WatchdogAlert {
            alert_id: uuid::Uuid::new_v4().to_string(),
            event_kind: "xdr.watchdog.route_conflict".into(),
            severity: "critical".into(),
            broken_edge: format!("{claiming_master}->{}", self.master_node_id),
            broken_child_id: claiming_master.to_string(),
            broken_parent_id: self.master_node_id.clone(),
            break_hop_from_leaf: 1,
            observer_chain_to_root: vec![self.master_node_id.clone()],
            local_disposition: "route_claim_rejected".into(),
            backcheck_evidence: None,
            affected_subtree_probes: vec![contested_agent_id.to_string()],
            detail: format!(
                "Sub-Master {claiming_master} attempted to hijack active node {contested_agent_id} currently owned by {current_owner}"
            ),
            ts_unix_ns: unix_now_ns(),
        }
    }

    fn record_alert(&mut self, alert: WatchdogAlert) {
        if self.watchdog_alerts.len() >= 1024 {
            self.watchdog_alerts.pop_front();
        }
        self.watchdog_alerts.push_back(alert);
    }

    pub fn recent_alerts(&self) -> Vec<WatchdogAlert> {
        self.watchdog_alerts.iter().cloned().collect()
    }

    pub fn routes_snapshot(&self) -> Vec<SubtreeRouteEntry> {
        self.routes.values().cloned().collect()
    }

    pub fn get_route(&self, agent_id: &str) -> Option<&SubtreeRouteEntry> {
        self.routes.get(agent_id)
    }

    pub fn route_probe_layer(&self, agent_id: &str) -> Option<pb::ProbeLayer> {
        self.routes
            .get(agent_id)
            .and_then(|r| pb::ProbeLayer::try_from(r.probe_layer).ok())
    }

    pub fn all_routes(&self) -> impl Iterator<Item = &SubtreeRouteEntry> {
        self.routes.values()
    }

    pub fn is_edge_alert_active(&self, child_id: &str) -> bool {
        self.flap_states
            .get(child_id)
            .is_some_and(|s| s.alert_active)
    }

    pub fn submaster_state(&self, master_id: &str) -> Option<SubMasterState> {
        self.sub_masters.get(master_id).map(|t| t.state)
    }

    pub fn now_ms() -> u64 {
        unix_now_ms()
    }
}

/// Candidate probe selected for active + passive back-check in a watchdog tick.
#[derive(Clone, Debug)]
pub struct WatchdogCandidate {
    pub probe: ProbeRecord,
    pub was_graceful_stop: bool,
    pub was_shutdown: bool,
}

/// Plan returned by `CascadeManager::collect_watchdog_candidates`.
#[derive(Clone, Debug)]
pub struct WatchdogTickPlan {
    pub candidates: Vec<WatchdogCandidate>,
    /// Probes that previously completed untrusted `Health.stopping` back-check and remain under
    /// continuous passive-witness surveillance for delayed traffic resumption.
    pub stopping_witness_monitors: Vec<WatchdogCandidate>,
    pub suppressed_decommissioned: Vec<(String, &'static str)>,
    pub is_mass_disconnect: bool,
    pub all_missed_ids: Vec<String>,
}

/// Fail-closed validation of propagated subtree `app_name`: empty remains empty; any invalid
/// value (oversize `> 128`B, control/whitespace/BiDi/zero-width, `*`, `:`, or `"fleet"`)
/// degrades to `""` rather than mutating into a different service identifier (`R2A-MED-05`).
fn sanitize_subtree_app_name(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    xdr_proto::parse_scope_target_name("subtree app_name", raw).unwrap_or_default()
}

/// Fail-closed validation of propagated subtree `group`: empty or any invalid value (including
/// wildcards like `"dmz*web"`, `:`, `"fleet"`, whitespace, control/BiDi/zero-width, or `> 128`B)
/// degrades to `"default"` rather than stripping characters into another group name (`R2A-MED-05`).
fn sanitize_subtree_group(raw: &str) -> String {
    if raw.is_empty() {
        return xdr_proto::DEFAULT_GROUP.to_string();
    }
    xdr_proto::parse_group_name(raw).unwrap_or_else(|_| xdr_proto::DEFAULT_GROUP.to_string())
}

/// Deterministic stratified round-robin sampling across `(probe_layer, group)` buckets.
fn stratified_sample_candidates(
    candidates: Vec<WatchdogCandidate>,
    limit: usize,
) -> Vec<WatchdogCandidate> {
    let mut buckets: BTreeMap<(i32, String), VecDeque<WatchdogCandidate>> = BTreeMap::new();
    for c in candidates {
        buckets
            .entry((c.probe.probe_layer, c.probe.group.clone()))
            .or_default()
            .push_back(c);
    }
    let mut sampled = Vec::with_capacity(limit);
    while sampled.len() < limit {
        let mut progressed = false;
        for q in buckets.values_mut() {
            if sampled.len() >= limit {
                break;
            }
            if let Some(c) = q.pop_front() {
                sampled.push(c);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    sampled
}

/// Builds a hop-local data-plane keepalive event (`class_uid = 5001`, `xdr.keepalive = "true"`,
/// `xdr.event_kind = "keepalive"`), consumed locally by the direct parent Master and NEVER forwarded.
pub fn build_master_data_keepalive(
    master_node_id: &str,
    keepalive_interval_secs: u64,
    subtree_count: usize,
) -> pb::AgentEvent {
    let mut attrs = HashMap::new();
    attrs.insert("xdr.keepalive".into(), "true".into());
    attrs.insert("xdr.event_kind".into(), "keepalive".into());
    attrs.insert("xdr.probe_layer".into(), "master".into());
    attrs.insert("xdr.subtree_count".into(), subtree_count.to_string());
    attrs.insert(
        "xdr.keepalive_interval_secs".into(),
        keepalive_interval_secs.to_string(),
    );
    let raw = serde_json::json!({
        "class_uid": 5001,
        "activity_id": 2,
        "keepalive": true,
        "probe_layer": "master",
        "master_node_id": master_node_id,
        "keepalive_interval_secs": keepalive_interval_secs,
        "subtree_count": subtree_count,
    });
    pb::AgentEvent {
        agent_id: master_node_id.to_string(),
        ts_unix_ns: unix_now_ns(),
        class_uid: 5001,
        activity_id: 2,
        priority: pb::EventPriority::Standard as i32,
        raw_json: raw.to_string(),
        attributes: attrs,
        ..Default::default()
    }
}

/// Helper to query passive cross-witness evidence safely from a `RegionalCorrelator`.
pub fn query_passive_witness_for_probe(
    correlator: &RegionalCorrelator,
    probe: &ProbeRecord,
    now_ns: i64,
) -> Option<String> {
    let trusted_ip = probe.verified_ip.or(probe.immutable_peer_ip)?;
    let lookback_ns = (probe.effective_keepalive_secs as i64)
        .max(60)
        .saturating_mul(1_000_000_000);
    let since_ns = now_ns.saturating_sub(lookback_ns);
    let require_app = probe.probe_layer_enum() == pb::ProbeLayer::Application;
    correlator.find_passive_witness_for_ip(&probe.agent_id, trusted_ip, since_ns, require_app)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anti_ssrf_blocks_loopback_imds_bridges_local_ips_and_out_of_cidr() {
        let cfg = BackcheckConfig {
            allowed_cidrs: vec!["10.42.0.0/16".into()],
            ..Default::default()
        };
        let checker = ActiveBackChecker::new(cfg).unwrap();

        // Hard-denied addresses even if somehow inside CIDR
        for bad in [
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "fe80::1",
            "fd00:ec2::254",
            "0.0.0.0",
            "0.10.20.30",
            "255.255.255.255",
            "224.0.0.1",
            "172.17.0.1",
            "192.168.1.50", // outside allowed_cidrs
            "::ffff:169.254.169.254",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(
                checker.validate_target_ip(ip, false).is_err(),
                "SSRF must deny {bad}"
            );
        }

        // Valid zone IP inside allowed_cidrs passes (unless shared NAT)
        let good: IpAddr = "10.42.1.10".parse().unwrap();
        assert_eq!(checker.validate_target_ip(good, false).unwrap(), good);
        assert!(checker.validate_target_ip(good, true).is_err());
    }

    #[tokio::test]
    async fn layer_aware_backcheck_distinguishes_host_rst_vs_rasp_rst() {
        // Bind a loopback listener and drop it to guarantee an unused port returning RST
        let tmp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = tmp.local_addr().unwrap().port();
        drop(tmp);

        let cfg = BackcheckConfig {
            ports: vec![closed_port],
            timeout_ms: 500,
            allow_loopback_backcheck_for_tests: true,
            ..Default::default()
        };
        let checker = ActiveBackChecker::new(cfg).unwrap();

        let base_probe = ProbeRecord {
            agent_id: "p1".into(),
            cert_fp: None,
            probe_layer: pb::ProbeLayer::Host as i32,
            hostname: "h1".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            agent_version: "0.1.0".into(),
            group: "default".into(),
            runtime_kind: String::new(),
            app_name: String::new(),
            labels: BTreeMap::new(),
            immutable_peer_ip: Some("127.0.0.1".parse().unwrap()),
            verified_ip: None,
            reported_ips: vec!["169.254.169.254".parse().unwrap()], // MUST be ignored!
            config_version: 0,
            policy_version: 0,
            app_policy_version: 0,
            network_policy_version: 0,
            signer_key_epoch: 0,
            root_trust_version: 0,
            health_state: ProbeHealthState::Healthy,
            degraded_reason: None,
            policy_integrity_tampered: false,
            registered_at_ms: 0,
            last_control_seen_ms: 0,
            last_data_seen_ms: 0,
            reported_keepalive_secs: None,
            effective_keepalive_secs: 2,
            stopping: None,
            clock: Default::default(),
            isolated: false,
            workload_isolated: false,
            host_isolated: false,
            isolation_reported: false,
            last_isolation_cmd_dispatched_ms: 0,
        };

        // 1. HOST probe receiving RST -> HostAliveProbeSilent!
        let ev_host = checker
            .check_probe(&base_probe, false, None, false, false)
            .await;
        assert_eq!(ev_host.verdict, BackcheckVerdict::HostAliveProbeSilent);
        assert_eq!(ev_host.ip_source, "immutable_peer_ip");

        // 2. HOST probe with untrusted stopping=true receiving RST -> HostAliveAfterGracefulStop!
        let ev_stop = checker
            .check_probe(&base_probe, false, None, true, false)
            .await;
        assert_eq!(
            ev_stop.verdict,
            BackcheckVerdict::HostAliveAfterGracefulStop
        );

        // 3. APPLICATION (RASP) probe receiving bare host RST -> AppProcessDownHostAlive (NOT tamper!)
        let mut rasp_probe = base_probe.clone();
        rasp_probe.probe_layer = pb::ProbeLayer::Application as i32;
        let ev_rasp_rst = checker
            .check_probe(&rasp_probe, false, None, false, false)
            .await;
        assert_eq!(
            ev_rasp_rst.verdict,
            BackcheckVerdict::AppProcessDownHostAlive
        );

        // 4. APPLICATION (RASP) probe with live listening app port -> AppAliveRaspTampered!
        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_port = live.local_addr().unwrap().port();
        rasp_probe
            .labels
            .insert("backcheck_port".into(), live_port.to_string());
        let ev_rasp_live = checker
            .check_probe(&rasp_probe, false, None, false, false)
            .await;
        assert_eq!(ev_rasp_live.verdict, BackcheckVerdict::AppAliveRaspTampered);

        // 5. APPLICATION (RASP) probe with live simulated host-management port + closed app port
        //    MUST yield AppProcessDownHostAlive (NOT false AppAliveRaspTampered)!
        let mgmt_cfg = BackcheckConfig {
            ports: vec![live_port], // simulates host SSH/RDP management port being alive!
            timeout_ms: 500,
            allow_loopback_backcheck_for_tests: true,
            ..Default::default()
        };
        let mgmt_checker = ActiveBackChecker::new(mgmt_cfg).unwrap();
        rasp_probe
            .labels
            .insert("backcheck_port".into(), closed_port.to_string());
        let ev_mgmt_only = mgmt_checker
            .check_probe(&rasp_probe, false, None, false, false)
            .await;
        assert_eq!(
            ev_mgmt_only.verdict,
            BackcheckVerdict::AppProcessDownHostAlive
        );
        drop(live);
    }

    #[tokio::test]
    async fn untrusted_stopping_shutdown_never_silences_watchdog_and_keeps_passive_witness_active()
    {
        let dir = std::env::temp_dir().join(format!("xdr-cas-stop-{}", uuid::Uuid::new_v4()));
        // Empty allowed_cidrs -> active TCP unreachable (simulating DROP-all firewall)
        let checker = ActiveBackChecker::new(BackcheckConfig::default()).unwrap();
        let mut cas = CascadeManager::open(
            "M",
            &dir,
            Vec::new(),
            BackcheckConfig {
                stopping_grace_secs: 1,
                shutdown_grace_secs: 1,
                ..Default::default()
            },
        )
        .unwrap();
        let mut fleet = FleetRegistry::new(4, 10, 60);
        let peer = PeerIdentity::plaintext("10.88.0.5:50000".parse().unwrap());
        fleet
            .register(
                &peer,
                crate::fleet::RegistrationInput {
                    requested_agent_id: Some("dropall-1".into()),
                    hostname: "dropall-1".into(),
                    probe_layer: pb::ProbeLayer::Host as i32,
                    ..Default::default()
                },
                1_000,
            )
            .unwrap();
        // Untrusted probe claims shutdown=true!
        fleet
            .record_health(
                "dropall-1",
                crate::fleet::ParsedHealthUpdate {
                    stopping: Some((true, "SIGTERM".into())),
                    ..Default::default()
                },
                1_500,
            )
            .unwrap();

        // After grace expires: unreachable host MUST emit link_break (NodeUnreachable), NOT silent NormalShutdown!
        let plan1 = cas.collect_watchdog_candidates(&fleet, 5_000);
        assert_eq!(plan1.candidates.len(), 1);
        let ev1 = checker
            .check_probe(&plan1.candidates[0].probe, false, None, true, true)
            .await;
        assert_eq!(ev1.verdict, BackcheckVerdict::NodeUnreachable);
        let alert1 = cas
            .finalize_backcheck_verdict(&plan1.candidates[0], ev1, &mut fleet, 5_000)
            .expect("untrusted stopping shutdown=true MUST emit link_break when unreachable");
        assert_eq!(alert1.event_kind, "xdr.watchdog.link_break");

        // On subsequent tick, probe stays in stopping_witness_monitors (NOT permanently skipped!)
        let plan2 = cas.collect_watchdog_candidates(&fleet, 10_000);
        assert!(plan2.candidates.is_empty());
        assert_eq!(plan2.stopping_witness_monitors.len(), 1);
        assert_eq!(
            plan2.stopping_witness_monitors[0].probe.agent_id,
            "dropall-1"
        );

        // When passive witness later observes resumed network traffic -> immediate HostAliveAfterGracefulStop!
        let ev2 = BackcheckEvidence {
            target_agent_id: "dropall-1".into(),
            target_ip: Some("10.88.0.5".into()),
            ip_source: "immutable_peer_ip".into(),
            tcp_probed_ports: Vec::new(),
            tcp_outcome: "passive_witness_only".into(),
            passive_witness: Some("passive_witness(observer=ndr-1)".into()),
            ssrf_blocked_reason: None,
            verdict: BackcheckVerdict::HostAliveAfterGracefulStop,
        };
        let alert2 = cas
            .finalize_backcheck_verdict(
                &plan2.stopping_witness_monitors[0],
                ev2,
                &mut fleet,
                10_000,
            )
            .expect("resumed traffic after stopping must fire HostAliveAfterGracefulStop");
        assert_eq!(
            alert2.event_kind,
            "xdr.watchdog.host_alive_after_graceful_stop"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn route_conflict_and_3_phase_reconnect_reconciliation_detect_vanished_probe() {
        let dir = std::env::temp_dir().join(format!("xdr-cas-{}", uuid::Uuid::new_v4()));
        let mut cas = CascadeManager::open(
            "C",
            &dir,
            vec![
                SubMasterAllowEntry {
                    cert_sha256: String::new(),
                    master_node_id: "B1".into(),
                    allowed_zone_scope: String::new(),
                    max_descendants: 100,
                },
                SubMasterAllowEntry {
                    cert_sha256: String::new(),
                    master_node_id: "B2".into(),
                    allowed_zone_scope: String::new(),
                    max_descendants: 100,
                },
            ],
            BackcheckConfig::default(),
        )
        .unwrap();
        let mut fleet = FleetRegistry::new(4, 10, 60);
        let peer_b1 = PeerIdentity::plaintext("10.0.0.2:1000".parse().unwrap());
        let peer_b2 = PeerIdentity::plaintext("10.0.0.3:1000".parse().unwrap());

        cas.authorize_sub_master(&peer_b1, "B1", "").unwrap();
        cas.authorize_sub_master(&peer_b2, "B2", "").unwrap();
        fleet
            .register(
                &peer_b1,
                crate::fleet::RegistrationInput {
                    requested_agent_id: Some("B1".into()),
                    hostname: "B1".into(),
                    probe_layer: pb::ProbeLayer::Master as i32,
                    ..Default::default()
                },
                1000,
            )
            .unwrap();

        // B1 reports probe A in its subtree
        let a_summary = vec![SubtreeNodeSummary {
            agent_id: "A".into(),
            probe_layer: pb::ProbeLayer::Host as i32,
            hop_depth: 0,
            health_state: "healthy".into(),
            hop_path: vec!["B1".into()],
            ..Default::default()
        }];
        let alerts = cas
            .update_subtree_report("B1", None, &["B1".into()], &a_summary, &mut fleet, 1000)
            .unwrap();
        assert!(alerts.is_empty());

        // Multi-hop loop detection: B2 claiming a node whose hop_path already contains C is rejected!
        let loop_summary = vec![SubtreeNodeSummary {
            agent_id: "loop-leaf".into(),
            probe_layer: pb::ProbeLayer::Host as i32,
            hop_depth: 2,
            health_state: "healthy".into(),
            hop_path: vec!["C".into(), "D".into(), "B2".into()],
            ..Default::default()
        }];
        assert!(
            cas.update_subtree_report("B2", None, &["B2".into()], &loop_summary, &mut fleet, 1050)
                .is_err()
        );

        // B2 tries to hijack active probe A -> rejected + Critical route_conflict alert!
        let conflict = cas
            .update_subtree_report("B2", None, &["B2".into()], &a_summary, &mut fleet, 1100)
            .unwrap();
        assert_eq!(conflict.len(), 1);
        assert_eq!(conflict[0].event_kind, "xdr.watchdog.route_conflict");
        assert_eq!(
            cas.resolve_next_hop("A", &fleet).as_deref(),
            Some("B1"),
            "route must remain owned by B1"
        );

        // Simulate B1 disconnect -> Broken -> snapshots A
        let b1_probe = fleet.get("B1").unwrap().clone();
        let cand = WatchdogCandidate {
            probe: b1_probe,
            was_graceful_stop: false,
            was_shutdown: false,
        };
        let ev = BackcheckEvidence {
            target_agent_id: "B1".into(),
            target_ip: Some("10.0.0.2".into()),
            ip_source: "immutable_peer_ip".into(),
            tcp_probed_ports: vec![22],
            tcp_outcome: "tcp_unreachable".into(),
            passive_witness: None,
            ssrf_blocked_reason: None,
            verdict: BackcheckVerdict::NodeUnreachable,
        };
        let brk = cas
            .finalize_backcheck_verdict(&cand, ev, &mut fleet, 5000)
            .unwrap();
        assert_eq!(brk.event_kind, "xdr.watchdog.link_break");
        assert_eq!(brk.broken_edge, "B1->C");
        assert_eq!(brk.affected_subtree_probes, vec!["A".to_string()]);
        assert_eq!(cas.submaster_state("B1"), Some(SubMasterState::Broken));

        // While B1 is Broken, sibling B2 attempting to steal A MUST STILL trigger route_conflict!
        let steal_while_broken = cas
            .update_subtree_report("B2", None, &["B2".into()], &a_summary, &mut fleet, 6000)
            .unwrap();
        assert_eq!(steal_while_broken.len(), 1);
        assert_eq!(
            steal_while_broken[0].event_kind,
            "xdr.watchdog.route_conflict"
        );
        assert_eq!(cas.resolve_next_hop("A", &fleet).as_deref(), Some("B1"));

        // B1 reconnects WITHOUT probe A -> Reconciling emits probe_vanished_after_reconnect!
        cas.authorize_sub_master(&peer_b1, "B1", "").unwrap();
        assert_eq!(cas.submaster_state("B1"), Some(SubMasterState::Reconciling));
        let recon = cas
            .update_subtree_report("B1", None, &["B1".into()], &[], &mut fleet, 9000)
            .unwrap();
        assert_eq!(recon.len(), 1);
        assert_eq!(
            recon[0].event_kind,
            "xdr.watchdog.probe_vanished_after_reconnect"
        );
        assert_eq!(recon[0].broken_edge, "A->B1");
        assert_eq!(cas.submaster_state("B1"), Some(SubMasterState::Connected));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn passive_witness_catches_drop_all_host_and_mass_disconnect_stratified_samples_32() {
        let dir = std::env::temp_dir().join(format!("xdr-cas2-{}", uuid::Uuid::new_v4()));
        // Empty allowed_cidrs -> active TCP probe denied (simulating DROP-all / blocked probe),
        // yet passive witness STILL catches silent tampered host!
        let checker = ActiveBackChecker::new(BackcheckConfig::default()).unwrap();
        let probe = ProbeRecord {
            agent_id: "firewalled-host".into(),
            cert_fp: None,
            probe_layer: pb::ProbeLayer::Host as i32,
            hostname: "fw-1".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            agent_version: "0.1.0".into(),
            group: "default".into(),
            runtime_kind: String::new(),
            app_name: String::new(),
            labels: BTreeMap::new(),
            immutable_peer_ip: Some("10.80.1.15".parse().unwrap()),
            verified_ip: None,
            reported_ips: Vec::new(),
            config_version: 0,
            policy_version: 0,
            app_policy_version: 0,
            network_policy_version: 0,
            signer_key_epoch: 0,
            root_trust_version: 0,
            health_state: ProbeHealthState::Healthy,
            degraded_reason: None,
            policy_integrity_tampered: false,
            registered_at_ms: 0,
            last_control_seen_ms: 0,
            last_data_seen_ms: 0,
            reported_keepalive_secs: None,
            effective_keepalive_secs: 5,
            stopping: None,
            clock: Default::default(),
            isolated: false,
            workload_isolated: false,
            host_isolated: false,
            isolation_reported: false,
            last_isolation_cmd_dispatched_ms: 0,
        };
        let ev = checker
            .check_probe(
                &probe,
                false,
                Some(
                    "passive_witness(observer=ndr-1, community_id=1:abc=, dst_port=443, app=true)"
                        .into(),
                ),
                false,
                false,
            )
            .await;
        assert_eq!(ev.verdict, BackcheckVerdict::HostAliveProbeSilent);
        assert!(ev.passive_witness.is_some());

        // Mass disconnect (> 32 children overdue in one tick) -> stratified sample <= 32!
        let mut cas =
            CascadeManager::open("M", &dir, Vec::new(), BackcheckConfig::default()).unwrap();
        let mut fleet = FleetRegistry::new(4, 2, 60);
        for i in 0..50 {
            let id = format!("host-{i}");
            fleet
                .register(
                    &PeerIdentity::plaintext(format!("10.90.0.{}:50000", i + 1).parse().unwrap()),
                    crate::fleet::RegistrationInput {
                        requested_agent_id: Some(id.clone()),
                        hostname: id,
                        probe_layer: if i % 2 == 0 {
                            pb::ProbeLayer::Host as i32
                        } else {
                            pb::ProbeLayer::Application as i32
                        },
                        ..Default::default()
                    },
                    1000,
                )
                .unwrap();
        }
        let plan = cas.collect_watchdog_candidates(&fleet, 20_000);
        assert!(plan.is_mass_disconnect);
        assert_eq!(plan.all_missed_ids.len(), 50);
        assert_eq!(plan.candidates.len(), MAX_MASS_DISCONNECT_SAMPLE);

        // Flap hysteresis requires 2 consecutive healthy keepalives to clear an active alert
        let single_probe = fleet.get("host-0").unwrap().clone();
        cas.finalize_backcheck_verdict(
            &WatchdogCandidate {
                probe: single_probe,
                was_graceful_stop: false,
                was_shutdown: false,
            },
            ev,
            &mut fleet,
            20_000,
        );
        assert!(cas.is_edge_alert_active("host-0"));
        cas.record_healthy_keepalive("host-0", 21_000);
        assert!(
            cas.is_edge_alert_active("host-0"),
            "1 healthy keepalive must not clear yet"
        );
        cas.record_healthy_keepalive("host-0", 22_000);
        assert!(
            !cas.is_edge_alert_active("host-0"),
            "2nd consecutive healthy keepalive clears alert"
        );

        // Loop-free hop_path enforcement (self-loop & depth > 16 rejected)
        assert!(
            cas.validate_and_extend_hop_path(&["A".into(), "M".into()])
                .is_err()
        );
        let deep: Vec<String> = (0..16).map(|i| format!("n{i}")).collect();
        assert!(cas.validate_and_extend_hop_path(&deep).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn watchdog_stopping_toggle_evasion_flap_cooldown_witness_expiry_and_hop_path_checks() {
        let dir = std::env::temp_dir().join(format!("xdr-cas-h20-{}", uuid::Uuid::new_v4()));
        let mut cas = CascadeManager::open(
            "M",
            &dir,
            vec![SubMasterAllowEntry {
                cert_sha256: String::new(),
                master_node_id: "B".into(),
                allowed_zone_scope: String::new(),
                max_descendants: 100,
            }],
            BackcheckConfig {
                grace_multiplier: 1.5,
                stopping_grace_secs: 60, // long stopping grace (60s)
                shutdown_grace_secs: 60,
                flap_cooldown_base_secs: 30,
                ..Default::default()
            },
        )
        .unwrap();
        let mut fleet = FleetRegistry::new(4, 10, 60);
        let peer_a = PeerIdentity::plaintext("10.81.0.5:50000".parse().unwrap());
        fleet
            .register(
                &peer_a,
                crate::fleet::RegistrationInput {
                    requested_agent_id: Some("evader-1".into()),
                    hostname: "evader-1".into(),
                    probe_layer: pb::ProbeLayer::Host as i32,
                    ..Default::default()
                },
                1_000,
            )
            .unwrap();

        // 1. REV-H20: Probe keeps sending control heartbeats toggling stopping=true while data
        //    conduit went dead at t=1_000. At t=20_000 (> 10s * 1.5 = 15s data_overdue), even
        //    though stopping was just refreshed at t=19_000 (grace 60s NOT expired!), watchdog
        //    MUST STILL fire immediately because data_overdue is checked BEFORE stopping grace!
        fleet
            .record_health(
                "evader-1",
                crate::fleet::ParsedHealthUpdate {
                    stopping: Some((false, "SIGTERM".into())),
                    ..Default::default()
                },
                19_000,
            )
            .unwrap();
        let plan_evade = cas.collect_watchdog_candidates(&fleet, 20_000);
        assert_eq!(
            plan_evade.candidates.len(),
            1,
            "toggling stopping=true must NEVER blind data_overdue watchdog"
        );
        assert_eq!(plan_evade.candidates[0].probe.agent_id, "evader-1");

        // 2. Finalizing backcheck with NodeUnreachable activates alert & flap_states, then a
        //    second rapid firing triggers cooldown so stopping candidates CANNOT bypass flap cooldown!
        let unreachable_ev = BackcheckEvidence {
            target_agent_id: "evader-1".into(),
            target_ip: Some("10.81.0.5".into()),
            ip_source: "immutable_peer_ip".into(),
            tcp_probed_ports: Vec::new(),
            tcp_outcome: "tcp_unreachable".into(),
            passive_witness: None,
            ssrf_blocked_reason: None,
            verdict: BackcheckVerdict::NodeUnreachable,
        };
        let _ = cas.finalize_backcheck_verdict(
            &plan_evade.candidates[0],
            unreachable_ev.clone(),
            &mut fleet,
            20_000,
        );
        // Active alert + backcheck_completed moves probe to stopping_witness_monitors
        let plan_mon = cas.collect_watchdog_candidates(&fleet, 25_000);
        assert!(plan_mon.candidates.is_empty());
        assert_eq!(plan_mon.stopping_witness_monitors.len(), 1);

        // 3. REV-M14: stopping_witness_monitors expires after 24h!
        let plan_after_24h =
            cas.collect_watchdog_candidates(&fleet, 19_000 + MAX_STOPPING_WITNESS_TTL_MS + 1);
        assert!(
            plan_after_24h.stopping_witness_monitors.is_empty(),
            "stopping_witness_monitors must expire after 24h"
        );

        // 4. REV-M14: stopping_witness_monitors ALSO expires immediately when DHCP/IP is reassigned
        //    to a distinct active host (while NOT expiring for a co-located probe on the same host)!
        let colocated_peer = PeerIdentity::plaintext("10.81.0.5:50001".parse().unwrap());
        fleet
            .register(
                &colocated_peer,
                crate::fleet::RegistrationInput {
                    requested_agent_id: Some("evader-rasp".into()),
                    hostname: "evader-1".into(), // same hostname -> same host
                    probe_layer: pb::ProbeLayer::Application as i32,
                    ..Default::default()
                },
                26_000,
            )
            .unwrap();
        let plan_same_host = cas.collect_watchdog_candidates(&fleet, 27_000);
        assert_eq!(
            plan_same_host.stopping_witness_monitors.len(),
            1,
            "co-located probe on same host must NOT expire stopping_witness_monitor"
        );
        // Distinct host claims 10.81.0.5 -> IP reassigned -> monitor expires!
        let new_host_peer = PeerIdentity::plaintext("10.81.0.5:50002".parse().unwrap());
        fleet
            .register(
                &new_host_peer,
                crate::fleet::RegistrationInput {
                    requested_agent_id: Some("dhcp-new-host".into()),
                    hostname: "new-vm-99".into(),
                    probe_layer: pb::ProbeLayer::Host as i32,
                    ..Default::default()
                },
                28_000,
            )
            .unwrap();
        let plan_reassigned = cas.collect_watchdog_candidates(&fleet, 29_000);
        assert!(
            plan_reassigned.stopping_witness_monitors.is_empty(),
            "IP reassignment to distinct active host must expire stopping_witness_monitor"
        );

        // 5. REV-M14: hop_path enforces hop_path.last() == Some(child_master_id) and rejects duplicates!
        let peer_b = PeerIdentity::plaintext("10.81.0.2:1000".parse().unwrap());
        cas.authorize_sub_master(&peer_b, "B", "").unwrap();
        assert!(
            cas.update_subtree_report("B", None, &["WRONG".into()], &[], &mut fleet, 30_000)
                .is_err(),
            "hop_path whose tail != child_master_id must be rejected"
        );
        assert!(
            cas.update_subtree_report(
                "B",
                None,
                &["X".into(), "X".into(), "B".into()],
                &[],
                &mut fleet,
                30_000,
            )
            .is_err(),
            "duplicate hops in hop_path must be rejected"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn subtree_report_propagates_sanitizes_and_tracks_app_name_and_group_changes() {
        let dir_b = std::env::temp_dir().join(format!("xdr-cas-appgrp-b-{}", uuid::Uuid::new_v4()));
        let dir_c = std::env::temp_dir().join(format!("xdr-cas-appgrp-c-{}", uuid::Uuid::new_v4()));
        let cas_b =
            CascadeManager::open("B", &dir_b, Vec::new(), BackcheckConfig::default()).unwrap();
        let mut cas_c = CascadeManager::open(
            "C",
            &dir_c,
            vec![SubMasterAllowEntry {
                cert_sha256: String::new(),
                master_node_id: "B".into(),
                allowed_zone_scope: String::new(),
                max_descendants: 100,
            }],
            BackcheckConfig::default(),
        )
        .unwrap();

        let mut fleet_b = FleetRegistry::new(4, 30, 60);
        let mut fleet_c = FleetRegistry::new(4, 30, 60);
        let peer = PeerIdentity::plaintext("10.0.8.5:50000".parse().unwrap());
        let mut labels = BTreeMap::new();
        labels.insert("group".into(), "dmz-web".into());
        fleet_b
            .register(
                &peer,
                crate::fleet::RegistrationInput {
                    requested_agent_id: Some("app-leaf-1".into()),
                    hostname: "app-leaf-1".into(),
                    probe_layer: pb::ProbeLayer::Application as i32,
                    app_name: "crm/espocrm".into(),
                    labels,
                    ..Default::default()
                },
                1000,
            )
            .unwrap();

        let (summary, _) = cas_b.build_subtree_summary(&fleet_b);
        assert_eq!(summary.len(), 1);
        assert_eq!(summary[0].app_name, "crm/espocrm");
        assert_eq!(summary[0].group, "dmz-web");

        cas_c.authorize_sub_master(&peer, "B", "").unwrap();
        let (_, changed1) = cas_c
            .update_subtree_report_tracked("B", None, &["B".into()], &summary, &mut fleet_c, 1000)
            .unwrap();
        assert!(changed1);
        let r1 = cas_c.get_route("app-leaf-1").unwrap();
        assert_eq!(r1.app_name, "crm/espocrm");
        assert_eq!(r1.group, "dmz-web");

        // Identical report -> changed == false
        let (_, changed_same) = cas_c
            .update_subtree_report_tracked("B", None, &["B".into()], &summary, &mut fleet_c, 2000)
            .unwrap();
        assert!(!changed_same);

        // Changing app_name or group MUST flip changed == true (R1-HIGH-04)!
        let mut changed_app = summary.clone();
        changed_app[0].app_name = "crm/billing".into();
        let (_, c_app) = cas_c
            .update_subtree_report_tracked(
                "B",
                None,
                &["B".into()],
                &changed_app,
                &mut fleet_c,
                3000,
            )
            .unwrap();
        assert!(c_app);
        assert_eq!(
            cas_c.get_route("app-leaf-1").unwrap().app_name,
            "crm/billing"
        );

        let mut changed_grp = changed_app.clone();
        changed_grp[0].group = "prod-eu".into();
        let (_, c_grp) = cas_c
            .update_subtree_report_tracked(
                "B",
                None,
                &["B".into()],
                &changed_grp,
                &mut fleet_c,
                4000,
            )
            .unwrap();
        assert!(c_grp);
        assert_eq!(cas_c.get_route("app-leaf-1").unwrap().group, "prod-eu");

        // Empty legacy group defaults to "default"; control chars/wildcards/oversize are sanitized!
        let legacy_and_dirty = vec![
            SubtreeNodeSummary {
                agent_id: "legacy-leaf".into(),
                probe_layer: pb::ProbeLayer::Host as i32,
                hop_depth: 0,
                health_state: "healthy".into(),
                app_name: format!("svc\x00\n{}", "x".repeat(200)),
                group: String::new(),
                hop_path: vec!["B".into()],
                ..Default::default()
            },
            SubtreeNodeSummary {
                agent_id: "dirty-grp".into(),
                probe_layer: pb::ProbeLayer::Host as i32,
                hop_depth: 0,
                health_state: "healthy".into(),
                app_name: String::new(),
                group: "fleet".into(),
                hop_path: vec!["B".into()],
                ..Default::default()
            },
        ];
        cas_c
            .update_subtree_report_tracked(
                "B",
                None,
                &["B".into()],
                &legacy_and_dirty,
                &mut fleet_c,
                5000,
            )
            .unwrap();
        let rl = cas_c.get_route("legacy-leaf").unwrap();
        assert_eq!(rl.group, "default");
        assert!(
            rl.app_name.is_empty(),
            "R2A-MED-05: invalid app_name with control chars/oversize must fail closed to empty"
        );
        assert_eq!(cas_c.get_route("dirty-grp").unwrap().group, "default");

        // R2A-MED-05: fail-closed subtree group & app_name validation (NEVER strip '*' into another group!)
        let adversarial_nodes = vec![
            SubtreeNodeSummary {
                agent_id: "adv-wildcard-grp".into(),
                probe_layer: pb::ProbeLayer::Application as i32,
                hop_depth: 0,
                health_state: "healthy".into(),
                app_name: "crm*espocrm".into(),
                group: "dmz*web".into(),
                hop_path: vec!["B".into()],
                ..Default::default()
            },
            SubtreeNodeSummary {
                agent_id: "adv-bidi-colon".into(),
                probe_layer: pb::ProbeLayer::Application as i32,
                hop_depth: 0,
                health_state: "healthy".into(),
                app_name: "crm\u{202E}espocrm".into(),
                group: "prod:eu".into(),
                hop_path: vec!["B".into()],
                ..Default::default()
            },
            SubtreeNodeSummary {
                agent_id: "adv-zw-fleet".into(),
                probe_layer: pb::ProbeLayer::Application as i32,
                hop_depth: 0,
                health_state: "healthy".into(),
                app_name: "fleet".into(),
                group: "prod\u{200B}1".into(),
                hop_path: vec!["B".into()],
                ..Default::default()
            },
            SubtreeNodeSummary {
                agent_id: "adv-colon-app".into(),
                probe_layer: pb::ProbeLayer::Application as i32,
                hop_depth: 0,
                health_state: "healthy".into(),
                app_name: "service:crm/espocrm".into(),
                group: "dmz-web".into(),
                hop_path: vec!["B".into()],
                ..Default::default()
            },
        ];
        cas_c
            .update_subtree_report_tracked(
                "B",
                None,
                &["B".into()],
                &adversarial_nodes,
                &mut fleet_c,
                6000,
            )
            .unwrap();
        let rw = cas_c.get_route("adv-wildcard-grp").unwrap();
        assert_eq!(
            rw.group, "default",
            "R2A-MED-05: 'dmz*web' must fail closed to 'default', NEVER 'dmzweb'"
        );
        assert!(
            rw.app_name.is_empty(),
            "R2A-MED-05: 'crm*espocrm' must fail closed to empty"
        );
        let rb = cas_c.get_route("adv-bidi-colon").unwrap();
        assert_eq!(rb.group, "default");
        assert!(rb.app_name.is_empty());
        let rz = cas_c.get_route("adv-zw-fleet").unwrap();
        assert_eq!(rz.group, "default");
        assert!(rz.app_name.is_empty());
        let rc = cas_c.get_route("adv-colon-app").unwrap();
        assert_eq!(rc.group, "dmz-web");
        assert!(rc.app_name.is_empty());

        let _ = std::fs::remove_dir_all(&dir_b);
        let _ = std::fs::remove_dir_all(&dir_c);
    }

    #[test]
    fn subtree_isolation_normalizes_spoofs_tracks_receipt_ordering_and_forwards_across_3_tiers() {
        let dir_b = std::env::temp_dir().join(format!("xdr-cas-iso-b-{}", uuid::Uuid::new_v4()));
        let dir_c = std::env::temp_dir().join(format!("xdr-cas-iso-c-{}", uuid::Uuid::new_v4()));
        let dir_d = std::env::temp_dir().join(format!("xdr-cas-iso-d-{}", uuid::Uuid::new_v4()));

        let cas_b =
            CascadeManager::open("B", &dir_b, Vec::new(), BackcheckConfig::default()).unwrap();
        let mut cas_c = CascadeManager::open(
            "C",
            &dir_c,
            vec![SubMasterAllowEntry {
                cert_sha256: String::new(),
                master_node_id: "B".into(),
                allowed_zone_scope: String::new(),
                max_descendants: 100,
            }],
            BackcheckConfig::default(),
        )
        .unwrap();
        let mut cas_d = CascadeManager::open(
            "D",
            &dir_d,
            vec![SubMasterAllowEntry {
                cert_sha256: String::new(),
                master_node_id: "C".into(),
                allowed_zone_scope: String::new(),
                max_descendants: 100,
            }],
            BackcheckConfig::default(),
        )
        .unwrap();

        let mut fleet_b = FleetRegistry::new(8, 30, 60);
        let mut fleet_c = FleetRegistry::new(8, 30, 60);
        let mut fleet_d = FleetRegistry::new(8, 30, 60);
        let peer_b = PeerIdentity::plaintext("10.0.9.2:50000".parse().unwrap());
        let peer_c = PeerIdentity::plaintext("10.0.9.3:50000".parse().unwrap());
        let peer_leaf = PeerIdentity::plaintext("10.0.9.10:50000".parse().unwrap());

        cas_c.authorize_sub_master(&peer_b, "B", "").unwrap();
        cas_d.authorize_sub_master(&peer_c, "C", "").unwrap();

        // 1. Register leaf-app (Application) and leaf-host (Host) on B, confirm isolation on B
        fleet_b
            .register(
                &peer_leaf,
                crate::fleet::RegistrationInput {
                    requested_agent_id: Some("leaf-app".into()),
                    hostname: "leaf-app".into(),
                    probe_layer: pb::ProbeLayer::Application as i32,
                    ..Default::default()
                },
                1000,
            )
            .unwrap();
        fleet_b
            .register(
                &peer_leaf,
                crate::fleet::RegistrationInput {
                    requested_agent_id: Some("leaf-host".into()),
                    hostname: "leaf-host".into(),
                    probe_layer: pb::ProbeLayer::Host as i32,
                    ..Default::default()
                },
                1000,
            )
            .unwrap();
        fleet_b
            .record_health(
                "leaf-app",
                crate::fleet::ParsedHealthUpdate {
                    workload_isolated: Some(true),
                    ..Default::default()
                },
                1100,
            )
            .unwrap();
        fleet_b
            .record_health(
                "leaf-host",
                crate::fleet::ParsedHealthUpdate {
                    host_isolated: Some(true),
                    ..Default::default()
                },
                1100,
            )
            .unwrap();

        // 2. B -> C -> D 3-tier propagation preserves all 4 isolation booleans in BOTH direct and transitive loops!
        let (b_summary, _) = cas_b.build_subtree_summary(&fleet_b);
        let (_, changed_c1) = cas_c
            .update_subtree_report_tracked("B", None, &["B".into()], &b_summary, &mut fleet_c, 1200)
            .unwrap();
        assert!(changed_c1);
        let c_app = cas_c.get_route("leaf-app").unwrap();
        assert!(
            c_app.isolated
                && c_app.workload_isolated
                && !c_app.host_isolated
                && c_app.isolation_reported
        );
        let c_host = cas_c.get_route("leaf-host").unwrap();
        assert!(
            c_host.isolated
                && !c_host.workload_isolated
                && c_host.host_isolated
                && c_host.isolation_reported
        );

        // Identical summary -> changed == false
        let (_, changed_c_same) = cas_c
            .update_subtree_report_tracked("B", None, &["B".into()], &b_summary, &mut fleet_c, 1300)
            .unwrap();
        assert!(!changed_c_same);

        // C builds subtree summary from its transitive self.routes and forwards to D!
        let (c_summary, _) = cas_c.build_subtree_summary(&fleet_c);
        let (_, changed_d) = cas_d
            .update_subtree_report_tracked("C", None, &["C".into()], &c_summary, &mut fleet_d, 1400)
            .unwrap();
        assert!(changed_d);
        let d_app = cas_d.get_route("leaf-app").unwrap();
        assert!(
            d_app.isolated
                && d_app.workload_isolated
                && !d_app.host_isolated
                && d_app.isolation_reported,
            "3+ tier build_subtree_summary must forward all 4 isolation fields from transitive routes"
        );
        let d_host = cas_d.get_route("leaf-host").unwrap();
        assert!(
            d_host.isolated
                && !d_host.workload_isolated
                && d_host.host_isolated
                && d_host.isolation_reported,
            "3+ tier build_subtree_summary must forward host isolation fields from transitive routes"
        );

        // 3. record_route_isolation_receipt enforces owner, layer, and out-of-order dispatched_at_ms
        // Wrong branch owner rejected
        assert!(!cas_c.record_route_isolation_receipt(
            "leaf-app",
            "WRONG-SUB",
            crate::rollout::IsolationTransition {
                state: crate::rollout::IsolationTargetState::Workload(false),
                dispatched_at_ms: 2000,
            },
        ));
        // Wrong layer rejected
        assert!(!cas_c.record_route_isolation_receipt(
            "leaf-app",
            "B",
            crate::rollout::IsolationTransition {
                state: crate::rollout::IsolationTargetState::Host(false),
                dispatched_at_ms: 2000,
            },
        ));
        // Valid Allow at t=2000 updates route and sets last_isolation_cmd_dispatched_ms = 2000
        assert!(cas_c.record_route_isolation_receipt(
            "leaf-app",
            "B",
            crate::rollout::IsolationTransition {
                state: crate::rollout::IsolationTargetState::Workload(false),
                dispatched_at_ms: 2000,
            },
        ));
        assert!(!cas_c.get_route("leaf-app").unwrap().isolated);
        assert_eq!(
            cas_c
                .get_route("leaf-app")
                .unwrap()
                .last_isolation_cmd_dispatched_ms,
            2000
        );
        // Same-layer subtree update preserves last_isolation_cmd_dispatched_ms == 2000
        let mut b_summary_uniso = b_summary.clone();
        for n in &mut b_summary_uniso {
            if n.agent_id == "leaf-app" {
                n.isolated = false;
                n.workload_isolated = false;
            }
        }
        let _ = cas_c
            .update_subtree_report_tracked(
                "B",
                None,
                &["B".into()],
                &b_summary_uniso,
                &mut fleet_c,
                2100,
            )
            .unwrap();
        assert_eq!(
            cas_c
                .get_route("leaf-app")
                .unwrap()
                .last_isolation_cmd_dispatched_ms,
            2000
        );
        // Delayed older Contain (t=1500 < 2000) MUST be rejected!
        assert!(!cas_c.record_route_isolation_receipt(
            "leaf-app",
            "B",
            crate::rollout::IsolationTransition {
                state: crate::rollout::IsolationTargetState::Workload(true),
                dispatched_at_ms: 1500,
            },
        ));
        assert!(!cas_c.get_route("leaf-app").unwrap().isolated);

        // Authoritative SubtreeNodeSummary transition (false -> true at t=2150) advances route
        // watermark to 2150 and rejects delayed Allow receipt (t=2120 < 2150), while newer Allow
        // receipt (t=2151) succeeds!
        let _ = cas_c
            .update_subtree_report_tracked("B", None, &["B".into()], &b_summary, &mut fleet_c, 2150)
            .unwrap();
        let app_after_transition = cas_c.get_route("leaf-app").unwrap();
        assert!(app_after_transition.isolated);
        assert_eq!(
            app_after_transition.last_isolation_cmd_dispatched_ms, 2150,
            "SubtreeNodeSummary isolation transition must advance route watermark to now_ms"
        );
        assert!(!cas_c.record_route_isolation_receipt(
            "leaf-app",
            "B",
            crate::rollout::IsolationTransition {
                state: crate::rollout::IsolationTargetState::Workload(false),
                dispatched_at_ms: 2120,
            },
        ));
        assert!(cas_c.get_route("leaf-app").unwrap().isolated);
        assert!(cas_c.record_route_isolation_receipt(
            "leaf-app",
            "B",
            crate::rollout::IsolationTransition {
                state: crate::rollout::IsolationTargetState::Workload(false),
                dispatched_at_ms: 2151,
            },
        ));
        assert!(!cas_c.get_route("leaf-app").unwrap().isolated);

        // 4. Malicious SubtreeNodeSummary spoofing from B is stripped fail-closed by C!
        let spoofed = vec![
            SubtreeNodeSummary {
                agent_id: "spoof-net".into(),
                probe_layer: pb::ProbeLayer::Network as i32,
                hop_depth: 0,
                health_state: "healthy".into(),
                hop_path: vec!["B".into()],
                isolated: true,
                workload_isolated: true,
                host_isolated: true,
                isolation_reported: true,
                ..Default::default()
            },
            SubtreeNodeSummary {
                agent_id: "spoof-master".into(),
                probe_layer: pb::ProbeLayer::Master as i32,
                hop_depth: 0,
                health_state: "healthy".into(),
                hop_path: vec!["B".into()],
                isolated: true,
                workload_isolated: true,
                host_isolated: true,
                isolation_reported: true,
                ..Default::default()
            },
            SubtreeNodeSummary {
                agent_id: "spoof-host-cross".into(),
                probe_layer: pb::ProbeLayer::Host as i32,
                hop_depth: 0,
                health_state: "healthy".into(),
                hop_path: vec!["B".into()],
                isolated: true,
                workload_isolated: true,
                host_isolated: false,
                isolation_reported: true,
                ..Default::default()
            },
            SubtreeNodeSummary {
                agent_id: "spoof-unreported".into(),
                probe_layer: pb::ProbeLayer::Application as i32,
                hop_depth: 0,
                health_state: "healthy".into(),
                hop_path: vec!["B".into()],
                isolated: true,
                workload_isolated: true,
                host_isolated: false,
                isolation_reported: false,
                ..Default::default()
            },
            // Changing leaf-app's probe_layer resets last_isolation_cmd_dispatched_ms to 0
            SubtreeNodeSummary {
                agent_id: "leaf-app".into(),
                probe_layer: pb::ProbeLayer::Host as i32,
                hop_depth: 0,
                health_state: "healthy".into(),
                hop_path: vec!["B".into()],
                isolated: false,
                workload_isolated: false,
                host_isolated: false,
                isolation_reported: false,
                ..Default::default()
            },
        ];
        let (_, changed_spoof) = cas_c
            .update_subtree_report_tracked("B", None, &["B".into()], &spoofed, &mut fleet_c, 2200)
            .unwrap();
        assert!(changed_spoof);
        for id in ["spoof-net", "spoof-master", "spoof-unreported"] {
            let r = cas_c.get_route(id).unwrap();
            assert!(
                !r.isolated && !r.workload_isolated && !r.host_isolated && !r.isolation_reported,
                "spoofed node {id} must be stripped to all false"
            );
        }
        let r_cross = cas_c.get_route("spoof-host-cross").unwrap();
        assert!(
            !r_cross.isolated
                && !r_cross.workload_isolated
                && !r_cross.host_isolated
                && r_cross.isolation_reported,
            "Host node spoofing workload_isolated must strip isolated & workload_isolated"
        );
        assert_eq!(
            cas_c
                .get_route("leaf-app")
                .unwrap()
                .last_isolation_cmd_dispatched_ms,
            0,
            "probe_layer change in SubtreeNodeSummary must reset last_isolation_cmd_dispatched_ms"
        );

        let _ = std::fs::remove_dir_all(&dir_b);
        let _ = std::fs::remove_dir_all(&dir_c);
        let _ = std::fs::remove_dir_all(&dir_d);
    }
}
