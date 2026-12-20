//! Configuration schema, Zero-Key invariant enforcement, and fail-closed startup validation
//! for the 100% deterministic multi-tier `xdr-master` server.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};
use xdr_proto::topology::{
    DEFAULT_KEEPALIVE_INTERVAL_SECS, DataSinkKind, community_id_seed_from_env,
    keepalive_interval_secs_from_env, parse_keepalive_interval_secs,
};
use xdr_proto::trust::TrustState;

/// Default maximum OTLP wire & decompressed body size (4 MiB).
pub const MAX_OTLP_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum `AnyValue` nesting depth for OTLP decoding.
pub const MAX_OTLP_ANYVALUE_DEPTH: usize = 16;
/// Maximum cascade tree depth (`hop_path.len() <= 16`).
pub const MAX_CASCADE_DEPTH: usize = 16;
/// Maximum number of active back-check ports per probe.
pub const MAX_BACKCHECK_PORTS: usize = 3;
/// Maximum active back-check per-port TCP connect timeout (2,000 ms).
pub const MAX_BACKCHECK_TIMEOUT_MS: u64 = 2_000;
/// Maximum global concurrent active back-check probes.
pub const MAX_BACKCHECK_CONCURRENCY: usize = 16;
/// Maximum allowed missed-keepalive grace multiplier (`1.2..=10.0`).
pub const MAX_BACKCHECK_GRACE_MULTIPLIER: f64 = 10.0;
/// Minimum required Admin Bearer token byte length (256-bit = 32 bytes).
pub const MIN_ADMIN_BEARER_TOKEN_BYTES: usize = 32;
/// Forbidden JSON field names that indicate accidental private key material in config or trust state.
const FORBIDDEN_PRIVATE_KEY_FIELDS: &[&str] = &[
    "private_key",
    "privatekey",
    "privkey",
    "privkey_hex",
    "signing_key",
    "signingkey",
    "signing_key_hex",
    "signing_key_pem",
    "secret_key",
    "secretkey",
    "secret_hex",
    "seed",
    "seed_hex",
    "private_key_hex",
    "private_key_pem",
    "sk",
];

/// Inline PEM bytes or file path for TLS server/client/CA certificates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PemSource {
    Inline { pem: String },
    File { path: PathBuf },
}

impl PemSource {
    pub fn inline(pem: impl Into<String>) -> Self {
        Self::Inline { pem: pem.into() }
    }

    pub fn file(path: impl Into<PathBuf>) -> Self {
        Self::File { path: path.into() }
    }

    pub fn load_bytes(&self) -> Result<Vec<u8>, String> {
        match self {
            Self::Inline { pem } => {
                if pem.trim().is_empty() {
                    return Err("inline PEM source cannot be empty".into());
                }
                Ok(pem.as_bytes().to_vec())
            }
            Self::File { path } => std::fs::read(path)
                .map_err(|e| format!("failed to read PEM file {}: {e}", path.display())),
        }
    }
}

/// TLS server certificate and private key pair for listener endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsIdentityConfig {
    pub cert: PemSource,
    pub key: PemSource,
}

/// Explicitly pinned sub-Master authorization record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubMasterAllowEntry {
    /// Expected leaf certificate SHA-256 hex (64 lowercase hex chars). Empty only in insecure test mode.
    #[serde(default)]
    pub cert_sha256: String,
    /// Logical sub-Master identifier (`master_node_id`).
    pub master_node_id: String,
    /// Optional zone scope restriction label.
    #[serde(default)]
    pub allowed_zone_scope: String,
    /// Maximum number of descendants this sub-Master may claim in `SubtreeRouteTable`.
    #[serde(default = "default_max_descendants")]
    pub max_descendants: usize,
}

fn default_max_descendants() -> usize {
    10_000
}

/// Parent Master connection config for non-root sub-Masters (`B`, `C`, ... in `A -> B -> C -> D`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamParentConfig {
    /// Control gRPC endpoint of parent Master (e.g. `https://parent:8443` or `http://127.0.0.1:...`).
    pub control_grpc_endpoint: String,
    /// Optional control HTTP endpoint fallback (`https://parent:8444`).
    #[serde(default)]
    pub control_http_endpoint: Option<String>,
    /// Data OTLP endpoint of parent Master (`otlp-grpc` or `otlp-http`).
    pub data_otlp_endpoint: String,
    /// Data OTLP protocol (`otlp-grpc` or `otlp-http`).
    #[serde(default = "default_parent_sink")]
    pub data_sink: String,
    /// Optional mTLS client credentials for authenticating to parent Master (CA + leaf cert + leaf key).
    #[serde(default)]
    pub ca_pem: Option<PemSource>,
    #[serde(default)]
    pub client_cert_pem: Option<PemSource>,
    #[serde(default)]
    pub client_key_pem: Option<PemSource>,
    /// Optional explicit zone label reported on registration.
    #[serde(default)]
    pub zone_scope: String,
}

fn default_parent_sink() -> String {
    "otlp-grpc".to_string()
}

/// Northbound export destination for root Master (or standalone regional Master).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NorthboundConfig {
    /// `"otlp-grpc"`, `"otlp-http"`, or `"jsonl"`.
    #[serde(default = "default_northbound_sink")]
    pub sink: String,
    /// Target OTLP URL (for `otlp-grpc` / `otlp-http`).
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Output JSONL file path (for `jsonl` sink).
    #[serde(default)]
    pub jsonl_path: Option<PathBuf>,
    /// Optional mTLS client certs for northbound OTLP.
    #[serde(default)]
    pub ca_pem: Option<PemSource>,
    #[serde(default)]
    pub client_cert_pem: Option<PemSource>,
    #[serde(default)]
    pub client_key_pem: Option<PemSource>,
    /// Local `xdr-spool` byte cap for Protected tier events (default 64 MiB, min 4 MiB).
    #[serde(default = "default_spool_limit_bytes")]
    pub spool_limit_bytes: u64,
    /// Hard ceiling on in-memory Protected queue depth when disk spool is also full (default 16,384).
    #[serde(default = "default_max_protected_mem_events")]
    pub max_protected_mem_events: usize,
    /// Maximum volatile queue depth for Sheddable rollup events.
    #[serde(default = "default_sheddable_cap")]
    pub max_sheddable_events: usize,
    /// Batch flush interval in milliseconds (non-immediate batches).
    #[serde(default = "default_flush_interval_ms")]
    pub flush_interval_ms: u64,
}

fn default_northbound_sink() -> String {
    "jsonl".to_string()
}
fn default_spool_limit_bytes() -> u64 {
    64 * 1024 * 1024
}
fn default_max_protected_mem_events() -> usize {
    16_384
}
fn default_sheddable_cap() -> usize {
    4_096
}
fn default_flush_interval_ms() -> u64 {
    250
}

impl Default for NorthboundConfig {
    fn default() -> Self {
        Self {
            sink: default_northbound_sink(),
            endpoint: None,
            jsonl_path: None,
            ca_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
            spool_limit_bytes: default_spool_limit_bytes(),
            max_protected_mem_events: default_max_protected_mem_events(),
            max_sheddable_events: default_sheddable_cap(),
            flush_interval_ms: default_flush_interval_ms(),
        }
    }
}

impl NorthboundConfig {
    pub fn sink_kind(&self) -> Result<DataSinkKind, String> {
        DataSinkKind::parse(&self.sink)
    }
}

/// Active same-zone anti-SSRF back-check and watchdog configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BackcheckConfig {
    /// Explicit CIDR allowlist of zone subnets eligible for active TCP back-check.
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    /// Up to 3 host TCP ports to probe (zero payload bytes).
    #[serde(default = "default_backcheck_ports")]
    pub ports: Vec<u16>,
    /// Optional explicit application ports (never 22/3389) used for `ProbeLayer::Application` back-checks.
    #[serde(default)]
    pub app_ports: Vec<u16>,
    /// Per-port TCP connect timeout in ms (`<= 2000`).
    #[serde(default = "default_backcheck_timeout_ms")]
    pub timeout_ms: u64,
    /// Missed keepalive grace multiplier (`effective_keepalive * grace_multiplier`, `1.2..=10.0`).
    #[serde(default = "default_grace_multiplier")]
    pub grace_multiplier: f64,
    /// Untrusted `Health.stopping` (non-shutdown) grace window in seconds (default 30s).
    #[serde(default = "default_stopping_grace_secs")]
    pub stopping_grace_secs: u64,
    /// Untrusted `Health.stopping` (`shutdown=true`) grace window in seconds (default 60s).
    #[serde(default = "default_shutdown_grace_secs")]
    pub shutdown_grace_secs: u64,
    /// Maximum allowed keepalive interval accepted from any child (prevents watchdog bypass).
    #[serde(default = "default_max_allowed_keepalive_secs")]
    pub max_allowed_keepalive_secs: u64,
    /// Base flap cooldown in seconds for oscillating edges.
    #[serde(default = "default_flap_cooldown_base_secs")]
    pub flap_cooldown_base_secs: u64,
    /// Watchdog evaluation tick period in milliseconds.
    #[serde(default = "default_watchdog_tick_ms")]
    pub watchdog_tick_ms: u64,
    /// Test-only switch allowing loopback TCP targets in unit/integration tests.
    /// Production defaults to `false` (strictly forbidding loopback).
    #[serde(default)]
    pub allow_loopback_backcheck_for_tests: bool,
}

fn default_backcheck_ports() -> Vec<u16> {
    vec![22, 443, 3389]
}
fn default_backcheck_timeout_ms() -> u64 {
    1_000
}
fn default_grace_multiplier() -> f64 {
    2.5
}
fn default_stopping_grace_secs() -> u64 {
    30
}
fn default_shutdown_grace_secs() -> u64 {
    60
}
fn default_max_allowed_keepalive_secs() -> u64 {
    3_600
}
fn default_flap_cooldown_base_secs() -> u64 {
    30
}
fn default_watchdog_tick_ms() -> u64 {
    1_000
}

impl Default for BackcheckConfig {
    fn default() -> Self {
        Self {
            allowed_cidrs: Vec::new(),
            ports: default_backcheck_ports(),
            app_ports: Vec::new(),
            timeout_ms: default_backcheck_timeout_ms(),
            grace_multiplier: default_grace_multiplier(),
            stopping_grace_secs: default_stopping_grace_secs(),
            shutdown_grace_secs: default_shutdown_grace_secs(),
            max_allowed_keepalive_secs: default_max_allowed_keepalive_secs(),
            flap_cooldown_base_secs: default_flap_cooldown_base_secs(),
            watchdog_tick_ms: default_watchdog_tick_ms(),
            allow_loopback_backcheck_for_tests: false,
        }
    }
}

impl BackcheckConfig {
    /// Strict fail-closed validation of back-check bounds (`ports <= 3`, `timeout <= 2000ms`,
    /// `1.2 <= grace_multiplier <= 10.0`, valid CIDRs).
    pub fn validate(&self) -> Result<(), String> {
        if self.ports.len() > MAX_BACKCHECK_PORTS {
            return Err(format!(
                "backcheck.ports length ({}) exceeds max {MAX_BACKCHECK_PORTS}",
                self.ports.len()
            ));
        }
        if self.app_ports.len() > MAX_BACKCHECK_PORTS {
            return Err(format!(
                "backcheck.app_ports length ({}) exceeds max {MAX_BACKCHECK_PORTS}",
                self.app_ports.len()
            ));
        }
        if self.timeout_ms == 0 || self.timeout_ms > MAX_BACKCHECK_TIMEOUT_MS {
            return Err(format!(
                "backcheck.timeout_ms ({}) must be in 1..={MAX_BACKCHECK_TIMEOUT_MS}",
                self.timeout_ms
            ));
        }
        if !self.grace_multiplier.is_finite()
            || self.grace_multiplier < 1.2
            || self.grace_multiplier > MAX_BACKCHECK_GRACE_MULTIPLIER
        {
            return Err(format!(
                "backcheck.grace_multiplier ({}) must be finite in 1.2..={MAX_BACKCHECK_GRACE_MULTIPLIER}",
                self.grace_multiplier
            ));
        }
        for cidr in &self.allowed_cidrs {
            parse_cidr(cidr).map_err(|e| format!("invalid backcheck.allowed_cidrs entry: {e}"))?;
        }
        Ok(())
    }
}

/// Data conduit ingestion & backpressure limits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataConduitConfig {
    /// Total ingestion queue capacity (bottom 80% normal, top 20% reserved strictly for Critical/watchdog).
    #[serde(default = "default_ingest_queue_capacity")]
    pub ingest_queue_capacity: usize,
    /// Per-agent token bucket capacity (burst events).
    #[serde(default = "default_per_agent_burst")]
    pub per_agent_rate_burst: u32,
    /// Per-agent token bucket refill rate (events per second).
    #[serde(default = "default_per_agent_rps")]
    pub per_agent_rate_per_sec: u32,
    /// Maximum OTLP wire & decompressed body bytes (`<= 4 MiB`).
    #[serde(default = "default_max_otlp_bytes")]
    pub max_otlp_payload_bytes: usize,
    /// Body read timeout in seconds (`<= 15`).
    #[serde(default = "default_body_read_timeout_secs")]
    pub body_read_timeout_secs: u64,
}

fn default_ingest_queue_capacity() -> usize {
    4_096
}
fn default_per_agent_burst() -> u32 {
    2_000
}
fn default_per_agent_rps() -> u32 {
    500
}
fn default_max_otlp_bytes() -> usize {
    MAX_OTLP_PAYLOAD_BYTES
}
fn default_body_read_timeout_secs() -> u64 {
    15
}

impl Default for DataConduitConfig {
    fn default() -> Self {
        Self {
            ingest_queue_capacity: default_ingest_queue_capacity(),
            per_agent_rate_burst: default_per_agent_burst(),
            per_agent_rate_per_sec: default_per_agent_rps(),
            max_otlp_payload_bytes: default_max_otlp_bytes(),
            body_read_timeout_secs: default_body_read_timeout_secs(),
        }
    }
}

/// Out-of-band artifact staging & disk quota limits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactConfig {
    /// Global disk quota across stored artifacts in bytes (default 2 GiB).
    #[serde(default = "default_artifact_disk_quota")]
    pub global_disk_quota_bytes: u64,
    /// Default max per-upload bytes if caller passes 0 (default 100 MiB).
    #[serde(default = "default_artifact_max_upload")]
    pub default_max_upload_bytes: u64,
    /// Maximum upload token TTL in seconds (`<= 900` = 15m).
    #[serde(default = "default_artifact_max_ttl")]
    pub max_token_ttl_secs: u64,
    /// Upload read timeout in seconds.
    #[serde(default = "default_artifact_timeout")]
    pub upload_timeout_secs: u64,
}

fn default_artifact_disk_quota() -> u64 {
    2 * 1024 * 1024 * 1024
}
fn default_artifact_max_upload() -> u64 {
    100 * 1024 * 1024
}
fn default_artifact_max_ttl() -> u64 {
    900
}
fn default_artifact_timeout() -> u64 {
    60
}

impl Default for ArtifactConfig {
    fn default() -> Self {
        Self {
            global_disk_quota_bytes: default_artifact_disk_quota(),
            default_max_upload_bytes: default_artifact_max_upload(),
            max_token_ttl_secs: default_artifact_max_ttl(),
            upload_timeout_secs: default_artifact_timeout(),
        }
    }
}

/// Correlator & edge WAL capacity bounds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelatorConfig {
    #[serde(default = "default_global_index_cap")]
    pub global_lineage_cap: usize,
    #[serde(default = "default_per_agent_lineage_cap")]
    pub per_agent_lineage_cap: usize,
    #[serde(default = "default_global_flow_cap")]
    pub global_flow_cap: usize,
    #[serde(default = "default_per_agent_flow_cap")]
    pub per_agent_flow_cap: usize,
    #[serde(default = "default_global_anchor_cap")]
    pub global_anchor_cap: usize,
    #[serde(default = "default_per_agent_anchor_cap")]
    pub per_agent_anchor_cap: usize,
    /// Late spool retroactive stitching TTL in seconds (default 2 hours = 7200s).
    #[serde(default = "default_late_spool_ttl_secs")]
    pub late_spool_ttl_secs: u64,
    /// Normal calibrated timestamp stitching window in seconds (default 15s).
    #[serde(default = "default_stitch_window_secs")]
    pub stitch_window_secs: u64,
    /// Fallback exact-`community_id` window when `timestamp_anomaly` is active (default 300s).
    #[serde(default = "default_anomaly_fallback_window_secs")]
    pub anomaly_fallback_window_secs: u64,
    /// Max bytes per rotating WAL segment (default 16 MiB).
    #[serde(default = "default_wal_segment_bytes")]
    pub wal_max_segment_bytes: u64,
    /// Global in-memory causal edge cap (heaviest-producer evicted when exceeded).
    #[serde(default = "default_global_edge_cap")]
    pub global_edge_cap: usize,
    /// Per-agent in-memory causal edge cap.
    #[serde(default = "default_per_agent_edge_cap")]
    pub per_agent_edge_cap: usize,
    /// Corelight Community ID v1 seed.
    #[serde(default = "community_id_seed_from_env")]
    pub community_id_seed: u16,
}

fn default_global_index_cap() -> usize {
    65_536
}
fn default_per_agent_lineage_cap() -> usize {
    2_048
}
fn default_global_flow_cap() -> usize {
    65_536
}
fn default_per_agent_flow_cap() -> usize {
    2_048
}
fn default_global_anchor_cap() -> usize {
    65_536
}
fn default_per_agent_anchor_cap() -> usize {
    2_048
}
fn default_late_spool_ttl_secs() -> u64 {
    7_200
}
fn default_stitch_window_secs() -> u64 {
    15
}
fn default_anomaly_fallback_window_secs() -> u64 {
    300
}
fn default_wal_segment_bytes() -> u64 {
    16 * 1024 * 1024
}
fn default_global_edge_cap() -> usize {
    65_536
}
fn default_per_agent_edge_cap() -> usize {
    4_096
}

impl Default for CorrelatorConfig {
    fn default() -> Self {
        Self {
            global_lineage_cap: default_global_index_cap(),
            per_agent_lineage_cap: default_per_agent_lineage_cap(),
            global_flow_cap: default_global_flow_cap(),
            per_agent_flow_cap: default_per_agent_flow_cap(),
            global_anchor_cap: default_global_anchor_cap(),
            per_agent_anchor_cap: default_per_agent_anchor_cap(),
            late_spool_ttl_secs: default_late_spool_ttl_secs(),
            stitch_window_secs: default_stitch_window_secs(),
            anomaly_fallback_window_secs: default_anomaly_fallback_window_secs(),
            wal_max_segment_bytes: default_wal_segment_bytes(),
            global_edge_cap: default_global_edge_cap(),
            per_agent_edge_cap: default_per_agent_edge_cap(),
            community_id_seed: community_id_seed_from_env(),
        }
    }
}

/// Edge FP reduction & RegionalHoldBuffer parameters.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FilterConfig {
    /// Hold TTL in seconds for routine Low events before folding into OCSF 5020 rollups (default 900s = 15m).
    #[serde(default = "default_hold_ttl_secs")]
    pub hold_ttl_secs: u64,
    /// Global held event cap.
    #[serde(default = "default_hold_global_cap")]
    pub hold_global_cap: usize,
    /// Per-probe held event quota.
    #[serde(default = "default_hold_per_agent_cap")]
    pub hold_per_agent_cap: usize,
    /// Max events promoted per triggering alert/incident (default 256).
    #[serde(default = "default_max_promoted")]
    pub max_promoted_events: usize,
    /// Prevalence window duration in seconds (default 300s).
    #[serde(default = "default_prevalence_window_secs")]
    pub prevalence_window_secs: u64,
    /// Minimum distinct authenticated hosts required for Low/observe_only prevalence suppression.
    #[serde(default = "default_prevalence_min_hosts")]
    pub prevalence_min_hosts: usize,
    /// Minimum fraction of group size required for prevalence suppression.
    #[serde(default = "default_prevalence_ratio")]
    pub prevalence_ratio: f64,
    /// Consecutive windows required before suppressing.
    #[serde(default = "default_prevalence_windows")]
    pub prevalence_required_windows: usize,
}

fn default_hold_ttl_secs() -> u64 {
    900
}
fn default_hold_global_cap() -> usize {
    65_536
}
fn default_hold_per_agent_cap() -> usize {
    2_048
}
fn default_max_promoted() -> usize {
    256
}
fn default_prevalence_window_secs() -> u64 {
    300
}
fn default_prevalence_min_hosts() -> usize {
    5
}
fn default_prevalence_ratio() -> f64 {
    0.5
}
fn default_prevalence_windows() -> usize {
    2
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            hold_ttl_secs: default_hold_ttl_secs(),
            hold_global_cap: default_hold_global_cap(),
            hold_per_agent_cap: default_hold_per_agent_cap(),
            max_promoted_events: default_max_promoted(),
            prevalence_window_secs: default_prevalence_window_secs(),
            prevalence_min_hosts: default_prevalence_min_hosts(),
            prevalence_ratio: default_prevalence_ratio(),
            prevalence_required_windows: default_prevalence_windows(),
        }
    }
}

/// Top-level `xdr-master` server configuration.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MasterConfig {
    /// Unique identifier for this Master node (used in `hop_path`, `broken_edge`, `observer_chain_to_root`).
    pub master_node_id: String,
    /// Persistent state directory (WAL, rollouts, lifecycle, artifacts, northbound spool).
    pub data_dir: PathBuf,
    /// Public-key-only `TrustState` JSON path (Zero-Key invariant: private keys strictly rejected!).
    #[serde(default)]
    pub trust_state_path: Option<PathBuf>,
    /// Optional inline public-key-only `TrustState` (primarily for tests / immutable boot).
    #[serde(default)]
    pub initial_trust_state: Option<TrustState>,

    // --- Four physically isolated listener bind addresses ---
    /// Southbound control gRPC (`xdr.agent.v1.AgentService`).
    pub control_grpc_addr: SocketAddr,
    /// Southbound control HTTPS-JSON (`/v1/xdr/{enroll,poll,receipts}`).
    pub control_http_addr: SocketAddr,
    /// Southbound data OTLP gRPC (`LogsService/Export`).
    pub data_otlp_grpc_addr: SocketAddr,
    /// Southbound data OTLP HTTP (`POST /v1/logs`).
    pub data_otlp_http_addr: SocketAddr,
    /// Dedicated out-of-band artifact upload listener (Server-TLS `with_no_client_auth`).
    pub artifact_upload_addr: SocketAddr,
    /// Dedicated management Admin API listener (defaults to `127.0.0.1`).
    pub admin_api_addr: SocketAddr,

    // --- TLS / mTLS configuration ---
    /// Server cert/key used by Control, Data, Artifact, and (unless overridden) Admin listeners.
    #[serde(default)]
    pub server_tls: Option<TlsIdentityConfig>,
    /// Fleet probe CA PEM for mTLS client verification on Control and Data conduits.
    #[serde(default)]
    pub probe_ca_pem: Option<PemSource>,
    /// Optional separate Master-Peer CA PEM authorizing `PROBE_LAYER_MASTER (5)` sub-Masters.
    #[serde(default)]
    pub master_peer_ca_pem: Option<PemSource>,
    /// Explicitly pinned sub-Masters (`cert_sha256` -> `master_node_id` / `max_descendants`).
    #[serde(default)]
    pub allowed_sub_masters: Vec<SubMasterAllowEntry>,
    /// Optional dedicated Admin CA PEM (MUST be disjoint from `probe_ca_pem`).
    #[serde(default)]
    pub admin_ca_pem: Option<PemSource>,
    /// Optional Admin Bearer token (`>= 32` bytes when set; checked constant-time).
    #[serde(default)]
    pub admin_bearer_token: Option<String>,
    /// Maximum distinct `agent_id`s bound to a single mTLS client certificate fingerprint.
    #[serde(default = "default_max_agents_per_cert")]
    pub max_agents_per_cert: usize,

    // --- Multi-tier cascade & northbound export ---
    /// Optional parent Master for sub-Masters (`B`/`C` in `A -> B -> C -> D`).
    #[serde(default)]
    pub upstream_parent: Option<UpstreamParentConfig>,
    /// Northbound sink (used when `upstream_parent` is `None`, or for local audit tee).
    #[serde(default)]
    pub northbound: NorthboundConfig,

    // --- Watchdog, keepalive, backpressure, correlation, filtering ---
    /// Idle keepalive interval in seconds (`XDR_KEEPALIVE_INTERVAL_SECS`, default 1800s).
    #[serde(default = "default_keepalive_secs")]
    pub keepalive_interval_secs: u64,
    #[serde(default)]
    pub backcheck: BackcheckConfig,
    #[serde(default)]
    pub data: DataConduitConfig,
    #[serde(default)]
    pub artifact: ArtifactConfig,
    #[serde(default)]
    pub correlator: CorrelatorConfig,
    #[serde(default)]
    pub filter: FilterConfig,
    /// Explicit test-only switch permitting unauthenticated loopback Admin API (`127.0.0.1` / `::1`).
    /// Production (`from_env()` and JSON default) is strictly `false` (fail-closed!).
    #[serde(default)]
    pub allow_insecure_loopback_for_tests: bool,
}

fn default_max_agents_per_cert() -> usize {
    4
}
fn default_keepalive_secs() -> u64 {
    DEFAULT_KEEPALIVE_INTERVAL_SECS
}

impl MasterConfig {
    /// Creates a loopback ephemeral-port configuration suitable for local development and tests.
    pub fn ephemeral_loopback(master_node_id: impl Into<String>, data_dir: PathBuf) -> Self {
        let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        Self {
            master_node_id: master_node_id.into(),
            data_dir,
            trust_state_path: None,
            initial_trust_state: None,
            control_grpc_addr: lo,
            control_http_addr: lo,
            data_otlp_grpc_addr: lo,
            data_otlp_http_addr: lo,
            artifact_upload_addr: lo,
            admin_api_addr: lo,
            server_tls: None,
            probe_ca_pem: None,
            master_peer_ca_pem: None,
            allowed_sub_masters: Vec::new(),
            admin_ca_pem: None,
            admin_bearer_token: None,
            max_agents_per_cert: default_max_agents_per_cert(),
            upstream_parent: None,
            northbound: NorthboundConfig::default(),
            keepalive_interval_secs: DEFAULT_KEEPALIVE_INTERVAL_SECS,
            backcheck: BackcheckConfig::default(),
            data: DataConduitConfig::default(),
            artifact: ArtifactConfig::default(),
            correlator: CorrelatorConfig::default(),
            filter: FilterConfig::default(),
            allow_insecure_loopback_for_tests: true,
        }
    }

    /// Loads configuration from environment variables (or `XDR_MASTER_CONFIG` JSON file).
    pub fn from_env() -> Result<Self, String> {
        let keepalive_env = keepalive_interval_secs_from_env()?;
        if let Ok(path) = std::env::var("XDR_MASTER_CONFIG")
            && !path.trim().is_empty()
        {
            let raw = std::fs::read_to_string(path.trim())
                .map_err(|e| format!("failed to read XDR_MASTER_CONFIG {path:?}: {e}"))?;
            reject_private_key_fields_in_json(&raw, "XDR_MASTER_CONFIG")?;
            let mut cfg: Self = serde_json::from_str(&raw)
                .map_err(|e| format!("invalid XDR_MASTER_CONFIG JSON: {e}"))?;
            if std::env::var("XDR_KEEPALIVE_INTERVAL_SECS").is_ok() {
                cfg.keepalive_interval_secs = keepalive_env;
            }
            cfg.validate()?;
            return Ok(cfg);
        }

        let master_node_id = std::env::var("XDR_MASTER_NODE_ID")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                gethostname::gethostname()
                    .to_string_lossy()
                    .trim()
                    .to_string()
            });
        let data_dir = std::env::var("XDR_MASTER_DATA_DIR")
            .ok()
            .map(|s| PathBuf::from(s.trim()))
            .unwrap_or_else(|| PathBuf::from("/var/lib/xdr/master"));
        let trust_state_path = std::env::var("XDR_MASTER_TRUST_STATE_PATH")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        let parse_addr = |env: &str, default: &str| -> Result<SocketAddr, String> {
            let raw = std::env::var(env).unwrap_or_else(|_| default.to_string());
            raw.trim()
                .parse::<SocketAddr>()
                .map_err(|e| format!("invalid {env}={raw:?}: {e}"))
        };

        let server_cert = opt_env_path("XDR_MASTER_TLS_CERT");
        let server_key = opt_env_path("XDR_MASTER_TLS_KEY");
        let server_tls = match (server_cert, server_key) {
            (Some(c), Some(k)) => Some(TlsIdentityConfig {
                cert: PemSource::file(c),
                key: PemSource::file(k),
            }),
            (None, None) => None,
            _ => {
                return Err(
                    "XDR_MASTER_TLS_CERT and XDR_MASTER_TLS_KEY must be set together".into(),
                );
            }
        };

        let mut cfg = Self {
            master_node_id,
            data_dir,
            trust_state_path,
            initial_trust_state: None,
            control_grpc_addr: parse_addr("XDR_MASTER_CONTROL_GRPC_ADDR", "127.0.0.1:8443")?,
            control_http_addr: parse_addr("XDR_MASTER_CONTROL_HTTP_ADDR", "127.0.0.1:8444")?,
            data_otlp_grpc_addr: parse_addr("XDR_MASTER_DATA_GRPC_ADDR", "127.0.0.1:4317")?,
            data_otlp_http_addr: parse_addr("XDR_MASTER_DATA_HTTP_ADDR", "127.0.0.1:4318")?,
            artifact_upload_addr: parse_addr("XDR_MASTER_ARTIFACT_ADDR", "127.0.0.1:8445")?,
            admin_api_addr: parse_addr("XDR_MASTER_ADMIN_ADDR", "127.0.0.1:8446")?,
            server_tls,
            probe_ca_pem: opt_env_path("XDR_MASTER_PROBE_CA").map(PemSource::file),
            master_peer_ca_pem: opt_env_path("XDR_MASTER_PEER_CA").map(PemSource::file),
            allowed_sub_masters: Vec::new(),
            admin_ca_pem: opt_env_path("XDR_MASTER_ADMIN_CA").map(PemSource::file),
            admin_bearer_token: std::env::var("XDR_MASTER_ADMIN_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            max_agents_per_cert: default_max_agents_per_cert(),
            upstream_parent: None,
            northbound: NorthboundConfig {
                sink: std::env::var("XDR_DATA_SINK").unwrap_or_else(|_| "jsonl".to_string()),
                endpoint: std::env::var("XDR_OTLP_ENDPOINT").ok(),
                jsonl_path: opt_env_path("XDR_JSONL_PATH"),
                ..NorthboundConfig::default()
            },
            keepalive_interval_secs: keepalive_env,
            backcheck: BackcheckConfig::default(),
            data: DataConduitConfig::default(),
            artifact: ArtifactConfig::default(),
            correlator: CorrelatorConfig::default(),
            filter: FilterConfig::default(),
            allow_insecure_loopback_for_tests: false,
        };
        if let Ok(cidrs) = std::env::var("XDR_MASTER_BACKCHECK_CIDRS") {
            cfg.backcheck.allowed_cidrs = cidrs
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        cfg.validate()?;
        Ok(cfg)
    }

    /// Strict fail-closed startup validation.
    pub fn validate(&self) -> Result<(), String> {
        if self.master_node_id.trim().is_empty()
            || self
                .master_node_id
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == ',' || c == '>')
        {
            return Err(format!(
                "invalid master_node_id {:?}: must be non-empty without whitespace/control/','/'>'",
                self.master_node_id
            ));
        }

        // Validate keepalive interval strictly (`1..=86400`, fail-closed on 0)
        parse_keepalive_interval_secs(&self.keepalive_interval_secs.to_string())?;

        // Validate data conduit hard ceilings
        if self.data.max_otlp_payload_bytes == 0
            || self.data.max_otlp_payload_bytes > MAX_OTLP_PAYLOAD_BYTES
        {
            return Err(format!(
                "data.max_otlp_payload_bytes ({}) must be in 1..={MAX_OTLP_PAYLOAD_BYTES}",
                self.data.max_otlp_payload_bytes
            ));
        }
        if self.data.ingest_queue_capacity < 10 {
            return Err("data.ingest_queue_capacity must be >= 10".into());
        }
        if self.data.body_read_timeout_secs == 0 || self.data.body_read_timeout_secs > 15 {
            return Err("data.body_read_timeout_secs must be in 1..=15".into());
        }

        // Validate backcheck hard ceilings (`ports <= 3`, `timeout <= 2000ms`, `1.2 <= grace <= 10.0`)
        self.backcheck.validate()?;

        // Validate artifact bounds
        if self.artifact.max_token_ttl_secs == 0 || self.artifact.max_token_ttl_secs > 900 {
            return Err("artifact.max_token_ttl_secs must be in 1..=900 (<= 15m)".into());
        }
        if self.artifact.global_disk_quota_bytes == 0 {
            return Err("artifact.global_disk_quota_bytes must be > 0".into());
        }

        // Validate northbound sink & TLS/mTLS configuration (REV-H22)
        let nb_sink = self.northbound.sink_kind()?;
        if self.northbound.spool_limit_bytes < 4 * 1024 * 1024 {
            return Err("northbound.spool_limit_bytes must be >= 4 MiB".into());
        }
        if self.northbound.max_protected_mem_events == 0 {
            return Err("northbound.max_protected_mem_events must be > 0".into());
        }
        validate_mtls_all_or_nothing(
            "northbound",
            self.northbound.ca_pem.as_ref(),
            self.northbound.client_cert_pem.as_ref(),
            self.northbound.client_key_pem.as_ref(),
        )?;
        match nb_sink {
            DataSinkKind::OtlpGrpc | DataSinkKind::OtlpHttp => {
                if self.upstream_parent.is_none() {
                    let ep = self
                        .northbound
                        .endpoint
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            format!(
                                "northbound.sink={:?} requires a non-empty northbound.endpoint",
                                self.northbound.sink
                            )
                        })?;
                    validate_outbound_endpoint(
                        "northbound.endpoint",
                        ep,
                        self.northbound.ca_pem.as_ref(),
                        self.northbound.client_cert_pem.as_ref(),
                        self.northbound.client_key_pem.as_ref(),
                        self.allow_insecure_loopback_for_tests,
                    )?;
                } else if let Some(ep) = self
                    .northbound
                    .endpoint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    validate_outbound_endpoint(
                        "northbound.endpoint",
                        ep,
                        self.northbound.ca_pem.as_ref(),
                        self.northbound.client_cert_pem.as_ref(),
                        self.northbound.client_key_pem.as_ref(),
                        self.allow_insecure_loopback_for_tests,
                    )?;
                }
            }
            DataSinkKind::Jsonl => {
                if let Some(ep) = self
                    .northbound
                    .endpoint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    validate_outbound_endpoint(
                        "northbound.endpoint",
                        ep,
                        self.northbound.ca_pem.as_ref(),
                        self.northbound.client_cert_pem.as_ref(),
                        self.northbound.client_key_pem.as_ref(),
                        self.allow_insecure_loopback_for_tests,
                    )?;
                }
            }
        }

        // Validate upstream_parent cascade sink & TLS/mTLS configuration (REV-H22)
        if let Some(parent) = &self.upstream_parent {
            let parent_sink = DataSinkKind::parse(&parent.data_sink)
                .map_err(|e| format!("invalid upstream_parent.data_sink: {e}"))?;
            if parent_sink == DataSinkKind::Jsonl {
                return Err("upstream_parent.data_sink cannot be \"jsonl\"".into());
            }
            validate_mtls_all_or_nothing(
                "upstream_parent",
                parent.ca_pem.as_ref(),
                parent.client_cert_pem.as_ref(),
                parent.client_key_pem.as_ref(),
            )?;
            validate_outbound_endpoint(
                "upstream_parent.control_grpc_endpoint",
                &parent.control_grpc_endpoint,
                parent.ca_pem.as_ref(),
                parent.client_cert_pem.as_ref(),
                parent.client_key_pem.as_ref(),
                self.allow_insecure_loopback_for_tests,
            )?;
            if let Some(http_ep) = parent
                .control_http_endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                validate_outbound_endpoint(
                    "upstream_parent.control_http_endpoint",
                    http_ep,
                    parent.ca_pem.as_ref(),
                    parent.client_cert_pem.as_ref(),
                    parent.client_key_pem.as_ref(),
                    self.allow_insecure_loopback_for_tests,
                )?;
            }
            validate_outbound_endpoint(
                "upstream_parent.data_otlp_endpoint",
                &parent.data_otlp_endpoint,
                parent.ca_pem.as_ref(),
                parent.client_cert_pem.as_ref(),
                parent.client_key_pem.as_ref(),
                self.allow_insecure_loopback_for_tests,
            )?;
        }

        // Validate Admin Bearer token entropy if provided
        if let Some(tok) = &self.admin_bearer_token
            && tok.len() < MIN_ADMIN_BEARER_TOKEN_BYTES
        {
            return Err(format!(
                "admin_bearer_token must be at least {MIN_ADMIN_BEARER_TOKEN_BYTES} bytes (256-bit)"
            ));
        }

        // Validate TLS pairing
        if (self.probe_ca_pem.is_some()
            || self.master_peer_ca_pem.is_some()
            || self.admin_ca_pem.is_some())
            && self.server_tls.is_none()
        {
            return Err("CA PEM configured without server_tls certificate/key".into());
        }

        // Disjoint Admin CA vs Probe CA AND Master-Peer CA invariants
        if let Some(admin_ca) = &self.admin_ca_pem {
            let admin_ders = load_cert_der_set(admin_ca)?;
            if let Some(probe_ca) = &self.probe_ca_pem {
                let probe_ders = load_cert_der_set(probe_ca)?;
                if !probe_ders.is_disjoint(&admin_ders) {
                    return Err(
                        "admin_ca_pem MUST be cryptographically disjoint from probe_ca_pem".into(),
                    );
                }
            }
            if let Some(peer_ca) = &self.master_peer_ca_pem {
                let peer_ders = load_cert_der_set(peer_ca)?;
                if !peer_ders.is_disjoint(&admin_ders) {
                    return Err(
                        "admin_ca_pem MUST be cryptographically disjoint from master_peer_ca_pem"
                            .into(),
                    );
                }
            }
        }

        // Fail-closed Admin API auth gate (requires auth even on loopback unless test switch is enabled)
        let has_admin_auth = self.admin_bearer_token.is_some() || self.admin_ca_pem.is_some();
        if !self.admin_api_addr.ip().is_loopback() {
            let has_tls = self.server_tls.is_some();
            if !has_tls || !has_admin_auth {
                return Err(format!(
                    "refusing non-loopback admin_api_addr ({}) without BOTH server_tls AND admin auth (admin_bearer_token or disjoint admin_ca_pem)",
                    self.admin_api_addr
                ));
            }
        } else if !has_admin_auth && !self.allow_insecure_loopback_for_tests {
            return Err(format!(
                "refusing unauthenticated admin_api_addr ({}): configure admin_bearer_token or disjoint admin_ca_pem",
                self.admin_api_addr
            ));
        }

        // Fail-closed non-loopback Control & Data mTLS gate
        let has_fleet_mtls = self.server_tls.is_some()
            && (self.probe_ca_pem.is_some() || self.master_peer_ca_pem.is_some());
        for (name, addr) in [
            ("control_grpc_addr", self.control_grpc_addr),
            ("control_http_addr", self.control_http_addr),
            ("data_otlp_grpc_addr", self.data_otlp_grpc_addr),
            ("data_otlp_http_addr", self.data_otlp_http_addr),
        ] {
            if !addr.ip().is_loopback() && !has_fleet_mtls {
                return Err(format!(
                    "refusing non-loopback {name} ({addr}) without server_tls AND fleet mTLS CA (probe_ca_pem or master_peer_ca_pem)"
                ));
            }
        }
        if !self.artifact_upload_addr.ip().is_loopback() && self.server_tls.is_none() {
            return Err(format!(
                "refusing non-loopback artifact_upload_addr ({}) without server_tls",
                self.artifact_upload_addr
            ));
        }

        // Validate pinned sub-Masters
        for entry in &self.allowed_sub_masters {
            if entry.master_node_id.trim().is_empty() {
                return Err("allowed_sub_masters entry missing master_node_id".into());
            }
            if !entry.cert_sha256.is_empty()
                && !xdr_proto::dsse::is_valid_sha256_hex(&entry.cert_sha256)
            {
                return Err(format!(
                    "allowed_sub_masters cert_sha256 {:?} must be 64 lowercase hex chars",
                    entry.cert_sha256
                ));
            }
            if entry.max_descendants == 0 {
                return Err("allowed_sub_masters max_descendants must be > 0".into());
            }
        }

        // Validate Zero-Key invariant on trust_state_path if file already exists
        if let Some(path) = &self.trust_state_path
            && path.exists()
        {
            let _ = load_public_trust_state(path)?;
        }
        if let Some(ts) = &self.initial_trust_state {
            ts.validate()
                .map_err(|e| format!("initial_trust_state invalid: {e}"))?;
        }

        // Validate distinct non-zero listener ports (if ports are explicitly non-zero)
        let explicit_addrs = [
            ("control_grpc", self.control_grpc_addr),
            ("control_http", self.control_http_addr),
            ("data_otlp_grpc", self.data_otlp_grpc_addr),
            ("data_otlp_http", self.data_otlp_http_addr),
            ("artifact_upload", self.artifact_upload_addr),
            ("admin_api", self.admin_api_addr),
        ];
        let mut seen_addrs: BTreeMap<SocketAddr, &str> = BTreeMap::new();
        for (name, addr) in explicit_addrs {
            if addr.port() != 0
                && let Some(prev) = seen_addrs.insert(addr, name)
            {
                return Err(format!(
                    "conduits {prev} and {name} cannot share bind address {addr} (strict 4-conduit physical isolation)"
                ));
            }
        }

        Ok(())
    }
}

fn validate_mtls_all_or_nothing(
    label: &str,
    ca: Option<&PemSource>,
    cert: Option<&PemSource>,
    key: Option<&PemSource>,
) -> Result<bool, String> {
    match (ca, cert, key) {
        (Some(_), Some(_), Some(_)) => Ok(true),
        (None, None, None) => Ok(false),
        _ => Err(format!(
            "{label}: partial mTLS configuration rejected (ca_pem, client_cert_pem, and client_key_pem must all be set together)"
        )),
    }
}

fn parse_http_url_loopback(label: &str, url: &str) -> Result<(bool, bool), String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("{label}: invalid URL {url:?}"));
    }
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!(
            "{label}: URL {url:?} must start with https:// or http://"
        ));
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(format!("{label}: URL {url:?} missing host"));
    }
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .ok_or_else(|| format!("{label}: malformed IPv6 host in URL {url:?}"))?;
        &bracketed[..end]
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err(format!("{label}: URL {url:?} missing valid host"));
    }
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || parse_canonical_ip(host).is_some_and(|ip| ip.is_loopback());
    Ok((is_https, is_loopback))
}

fn validate_outbound_endpoint(
    label: &str,
    url: &str,
    ca: Option<&PemSource>,
    cert: Option<&PemSource>,
    key: Option<&PemSource>,
    allow_insecure_loopback: bool,
) -> Result<(), String> {
    let has_mtls = validate_mtls_all_or_nothing(label, ca, cert, key)?;
    let (is_https, is_loopback) = parse_http_url_loopback(label, url)?;

    if has_mtls && !is_https {
        return Err(format!(
            "{label}: mTLS credentials configured; refusing plaintext http:// URL {url:?}"
        ));
    }
    if !is_loopback {
        if !is_https {
            return Err(format!(
                "{label}: refusing plaintext http:// for non-loopback endpoint {url:?}"
            ));
        }
        if !has_mtls {
            return Err(format!(
                "{label}: non-loopback endpoint {url:?} requires https:// with full mTLS (ca_pem, client_cert_pem, client_key_pem)"
            ));
        }
    } else if is_https && !has_mtls {
        return Err(format!(
            "{label}: https:// endpoint {url:?} requires full mTLS (ca_pem, client_cert_pem, client_key_pem)"
        ));
    } else if !is_https && !allow_insecure_loopback {
        return Err(format!(
            "{label}: refusing plaintext http:// loopback endpoint {url:?} without https:// + full mTLS"
        ));
    }
    Ok(())
}

/// Loads a public-key-only `TrustState` JSON file using `xdr-safepath` FD verification
/// (rejecting symlinks/FIFOs/pseudo-filesystems), strictly rejecting any private key fields.
pub fn load_public_trust_state(path: &Path) -> Result<TrustState, String> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed to open trust_state_path {}: {e}", path.display()))?;
    let meta = xdr_safepath::verify_open_regular_fd(&file, path, false)?;
    if meta.len() > 256 * 1024 {
        return Err("trust_state_path exceeds 256 KiB hard limit".into());
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .map_err(|e| format!("failed to read trust_state_path {}: {e}", path.display()))?;
    parse_public_trust_state_json(&raw)
}

/// Parses a public-key-only `TrustState` JSON string, rejecting any private/secret key fields.
pub fn parse_public_trust_state_json(raw: &str) -> Result<TrustState, String> {
    reject_private_key_fields_in_json(raw, "trust_state")?;
    let state: TrustState =
        serde_json::from_str(raw).map_err(|e| format!("invalid TrustState JSON: {e}"))?;
    state.validate()?;
    Ok(state)
}

/// Recursively inspects parsed JSON to ensure zero private/secret key fields exist (Zero-Key invariant).
pub fn reject_private_key_fields_in_json(raw: &str, label: &str) -> Result<(), String> {
    let val: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid JSON in {label}: {e}"))?;
    check_no_private_keys(&val, label)
}

fn check_no_private_keys(val: &serde_json::Value, label: &str) -> Result<(), String> {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                let norm = lower.replace(['-', '_'], "");
                let is_forbidden = FORBIDDEN_PRIVATE_KEY_FIELDS.contains(&lower.as_str())
                    || norm.contains("privkey")
                    || norm.contains("privatekey")
                    || norm.contains("secretkey")
                    || norm.contains("signingkey")
                    || norm.contains("secrethex")
                    || norm.contains("seedhex")
                    || (norm.contains("seed") && lower != "community_id_seed");
                if is_forbidden {
                    return Err(format!(
                        "Zero-Key violation in {label}: forbidden private key field {k:?} rejected"
                    ));
                }
                check_no_private_keys(v, label)?;
            }
            Ok(())
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                check_no_private_keys(item, label)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn load_cert_der_set(src: &PemSource) -> Result<BTreeSet<Vec<u8>>, String> {
    let bytes = src.load_bytes()?;
    let certs = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse CA PEM: {e}"))?;
    if certs.is_empty() {
        return Err("CA PEM contains no valid certificates".into());
    }
    Ok(certs.into_iter().map(|c| c.as_ref().to_vec()).collect())
}

fn opt_env_path(name: &str) -> Option<PathBuf> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

/// Parsed IPv4/IPv6 CIDR prefix for strict deterministic subnet matching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParsedCidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl ParsedCidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonicalize_ip(ip);
        match (self, ip) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *net,
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *net,
            _ => false,
        }
    }
}

/// Normalizes IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to native IPv4.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Parses a strict IPv4 (`a.b.c.d/prefix`) or IPv6 (`addr/prefix`) CIDR notation.
pub fn parse_cidr(raw: &str) -> Result<ParsedCidr, String> {
    let trimmed = raw.trim();
    let (ip_part, prefix_part) = trimmed
        .split_once('/')
        .ok_or_else(|| format!("CIDR {raw:?} missing '/' prefix length"))?;
    let ip: IpAddr = ip_part
        .parse()
        .map_err(|_| format!("invalid IP in CIDR {raw:?}"))?;
    let ip = canonicalize_ip(ip);
    let prefix: u32 = prefix_part
        .parse()
        .map_err(|_| format!("invalid prefix length in CIDR {raw:?}"))?;
    match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return Err(format!("IPv4 prefix {prefix} > 32 in {raw:?}"));
            }
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            Ok(ParsedCidr::V4 {
                net: u32::from(v4) & mask,
                mask,
            })
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return Err(format!("IPv6 prefix {prefix} > 128 in {raw:?}"));
            }
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
            Ok(ParsedCidr::V6 {
                net: u128::from(v6) & mask,
                mask,
            })
        }
    }
}

/// Canonical `IpAddr` parsing helper that also normalizes `::ffff:a.b.c.d` -> IPv4.
pub fn parse_canonical_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
    if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
        return Some(IpAddr::V4(v4));
    }
    trimmed
        .parse::<Ipv6Addr>()
        .ok()
        .map(|v6| canonicalize_ip(IpAddr::V6(v6)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_private_key_fields_in_trust_state() {
        let bad = r#"{"command_signer":{"pubkey":"00","key_epoch":1},"private_key":"deadbeef"}"#;
        let err = parse_public_trust_state_json(bad).unwrap_err();
        assert!(err.contains("Zero-Key violation"), "{err}");

        let nested_bad =
            r#"{"root":{"version":1,"threshold":1,"root_pubkeys":[],"signingKey":"1234"}}"#;
        assert!(parse_public_trust_state_json(nested_bad).is_err());

        // Exact `xdr-ctl keygen` JSON output shape MUST be rejected!
        let xdr_ctl_keygen = r#"{
            "role": "command",
            "key_id": "0123456789abcdef",
            "pubkey_hex": "1111111111111111111111111111111111111111111111111111111111111111",
            "privkey_hex": "2222222222222222222222222222222222222222222222222222222222222222"
        }"#;
        let err_ctl = parse_public_trust_state_json(xdr_ctl_keygen).unwrap_err();
        assert!(err_ctl.contains("Zero-Key violation"), "{err_ctl}");
        assert!(reject_private_key_fields_in_json(xdr_ctl_keygen, "XDR_MASTER_CONFIG").is_err());

        // Other private key variants also rejected
        for field in [
            "privkey",
            "secret_hex",
            "seed_hex",
            "private_key_pem",
            "signing_key_pem",
            "ed25519_privkey",
            "my-secret-key",
        ] {
            let s = format!(r#"{{"{field}":"deadbeef"}}"#);
            assert!(
                reject_private_key_fields_in_json(&s, "test").is_err(),
                "expected {field} to be rejected"
            );
        }

        // Legitimate MasterConfig with community_id_seed passes Zero-Key scanner & round-trips;
        // unknown top-level field is rejected by #[serde(deny_unknown_fields)].
        let dir = std::env::temp_dir().join(format!("xdr-cfg-zk-{}", uuid::Uuid::new_v4()));
        let cfg = MasterConfig::ephemeral_loopback("master-zk", dir);
        let serialized = serde_json::to_string(&cfg).unwrap();
        assert!(reject_private_key_fields_in_json(&serialized, "cfg").is_ok());
        let mut val: serde_json::Value = serde_json::from_str(&serialized).unwrap();
        val.as_object_mut()
            .unwrap()
            .insert("unknown_extra_field".into(), serde_json::Value::Bool(true));
        assert!(serde_json::from_value::<MasterConfig>(val).is_err());
    }

    #[test]
    fn enforces_admin_auth_default_disjoint_cas_and_non_loopback_mtls_and_grace_cap() {
        let dir = std::env::temp_dir().join(format!("xdr-cfg-sec-{}", uuid::Uuid::new_v4()));
        let mut cfg = MasterConfig::ephemeral_loopback("master-sec", dir);
        cfg.allow_insecure_loopback_for_tests = false;

        // Loopback Admin API WITHOUT auth fails closed when test bypass is false
        let err = cfg.validate().unwrap_err();
        assert!(err.contains("unauthenticated admin_api_addr"), "{err}");

        // Adding 256-bit bearer token satisfies loopback Admin auth
        cfg.admin_bearer_token = Some("a".repeat(32));
        assert!(cfg.validate().is_ok());

        // Non-loopback control/data listeners MUST fail closed without server_tls + fleet CA
        let mut bad_ctl = cfg.clone();
        bad_ctl.control_grpc_addr = "0.0.0.0:8443".parse().unwrap();
        assert!(bad_ctl.validate().is_err());

        let mut bad_data = cfg.clone();
        bad_data.data_otlp_http_addr = "0.0.0.0:4318".parse().unwrap();
        assert!(bad_data.validate().is_err());

        // admin_ca_pem MUST be disjoint from master_peer_ca_pem as well as probe_ca_pem
        let peer_ca = crate::conduits::tls_util::EphemeralCa::generate("peer-ca").unwrap();
        let (srv_cert, srv_key, _) = peer_ca.issue_leaf(&["127.0.0.1"]).unwrap();
        let mut bad_ca = cfg.clone();
        bad_ca.server_tls = Some(TlsIdentityConfig {
            cert: PemSource::inline(srv_cert),
            key: PemSource::inline(srv_key),
        });
        bad_ca.master_peer_ca_pem = Some(PemSource::inline(peer_ca.ca_pem.clone()));
        bad_ca.admin_ca_pem = Some(PemSource::inline(peer_ca.ca_pem));
        let err_ca = bad_ca.validate().unwrap_err();
        assert!(err_ca.contains("master_peer_ca_pem"), "{err_ca}");

        // grace_multiplier > 10.0 fails closed
        let mut bad_grace = cfg.clone();
        bad_grace.backcheck.grace_multiplier = 10.5;
        assert!(bad_grace.validate().is_err());
    }

    #[test]
    fn refuses_non_loopback_admin_without_tls_and_auth() {
        let dir = std::env::temp_dir().join(format!("xdr-cfg-{}", uuid::Uuid::new_v4()));
        let mut cfg = MasterConfig::ephemeral_loopback("master-1", dir);
        cfg.admin_api_addr = "0.0.0.0:8446".parse().unwrap();
        let err = cfg.validate().unwrap_err();
        assert!(
            err.contains("refusing non-loopback admin_api_addr"),
            "{err}"
        );

        // Even with bearer token alone, no TLS still fails closed
        cfg.admin_bearer_token = Some("a".repeat(32));
        assert!(cfg.validate().is_err());

        // Short bearer token fails even on loopback
        cfg.admin_api_addr = "127.0.0.1:8446".parse().unwrap();
        cfg.admin_bearer_token = Some("short".into());
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn validates_zero_keepalive_and_shared_ports_fail_closed() {
        let dir = std::env::temp_dir().join(format!("xdr-cfg2-{}", uuid::Uuid::new_v4()));
        let mut cfg = MasterConfig::ephemeral_loopback("master-1", dir);
        cfg.keepalive_interval_secs = 0;
        assert!(cfg.validate().is_err());

        cfg.keepalive_interval_secs = 30;
        cfg.control_grpc_addr = "127.0.0.1:9001".parse().unwrap();
        cfg.data_otlp_grpc_addr = "127.0.0.1:9001".parse().unwrap();
        let err = cfg.validate().unwrap_err();
        assert!(err.contains("4-conduit physical isolation"), "{err}");
    }

    #[test]
    fn cidr_and_ipv4_mapped_ipv6_canonicalization() {
        let cidr = parse_cidr("10.20.0.0/16").unwrap();
        assert!(cidr.contains("10.20.3.4".parse().unwrap()));
        assert!(cidr.contains("::ffff:10.20.3.4".parse().unwrap()));
        assert!(!cidr.contains("10.21.0.1".parse().unwrap()));
    }

    #[test]
    fn validates_northbound_and_upstream_parent_mtls_and_sink_configs() {
        let dir = std::env::temp_dir().join(format!("xdr-cfg-h22-{}", uuid::Uuid::new_v4()));
        let base = MasterConfig::ephemeral_loopback("master-h22", dir);

        // 1. Invalid northbound.sink rejected
        let mut bad_sink = base.clone();
        bad_sink.northbound.sink = "kafka".into();
        assert!(bad_sink.validate().is_err());

        // 2. Partial mTLS on northbound rejected
        let mut partial_nb = base.clone();
        partial_nb.northbound.sink = "otlp-http".into();
        partial_nb.northbound.endpoint = Some("https://10.0.0.5:4318/v1/logs".into());
        partial_nb.northbound.ca_pem = Some(PemSource::inline("ca"));
        let err = partial_nb.validate().unwrap_err();
        assert!(err.contains("partial mTLS"), "{err}");

        // 3. Non-loopback http:// rejected EVEN when allow_insecure_loopback_for_tests == true!
        let mut remote_http = base.clone();
        remote_http.allow_insecure_loopback_for_tests = true;
        remote_http.northbound.sink = "otlp-http".into();
        remote_http.northbound.endpoint = Some("http://10.0.0.5:4318/v1/logs".into());
        let err = remote_http.validate().unwrap_err();
        assert!(err.contains("non-loopback"), "{err}");

        // 4. Non-loopback https:// WITHOUT full mTLS rejected
        let mut remote_no_mtls = base.clone();
        remote_no_mtls.northbound.sink = "otlp-grpc".into();
        remote_no_mtls.northbound.endpoint = Some("https://siem.example.com:4317".into());
        assert!(remote_no_mtls.validate().is_err());

        // 5. Non-loopback https:// WITH full mTLS passes!
        let mut remote_ok = remote_no_mtls;
        remote_ok.northbound.ca_pem = Some(PemSource::inline("ca"));
        remote_ok.northbound.client_cert_pem = Some(PemSource::inline("cert"));
        remote_ok.northbound.client_key_pem = Some(PemSource::inline("key"));
        assert!(remote_ok.validate().is_ok());

        // 6. Loopback http:// rejected when allow_insecure_loopback_for_tests == false
        let mut lo_prod = base.clone();
        lo_prod.allow_insecure_loopback_for_tests = false;
        lo_prod.admin_bearer_token = Some("a".repeat(32));
        lo_prod.northbound.sink = "otlp-http".into();
        lo_prod.northbound.endpoint = Some("http://127.0.0.1:4318/v1/logs".into());
        assert!(lo_prod.validate().is_err());

        // 7. upstream_parent validation: rejects jsonl, partial mTLS, non-loopback http://,
        //    and accepts non-loopback https:// + full mTLS!
        let mut up_jsonl = base.clone();
        up_jsonl.upstream_parent = Some(UpstreamParentConfig {
            control_grpc_endpoint: "http://127.0.0.1:8443".into(),
            control_http_endpoint: None,
            data_otlp_endpoint: "http://127.0.0.1:4317".into(),
            data_sink: "jsonl".into(),
            ca_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
            zone_scope: String::new(),
        });
        assert!(up_jsonl.validate().is_err());

        let mut up_remote_http = base.clone();
        up_remote_http.allow_insecure_loopback_for_tests = true;
        up_remote_http.upstream_parent = Some(UpstreamParentConfig {
            control_grpc_endpoint: "http://10.1.2.3:8443".into(),
            control_http_endpoint: None,
            data_otlp_endpoint: "http://10.1.2.3:4317".into(),
            data_sink: "otlp-grpc".into(),
            ca_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
            zone_scope: String::new(),
        });
        assert!(up_remote_http.validate().is_err());

        let mut up_remote_ok = base;
        up_remote_ok.upstream_parent = Some(UpstreamParentConfig {
            control_grpc_endpoint: "https://parent.internal:8443".into(),
            control_http_endpoint: Some("https://parent.internal:8444".into()),
            data_otlp_endpoint: "https://parent.internal:4318".into(),
            data_sink: "otlp-http".into(),
            ca_pem: Some(PemSource::inline("ca")),
            client_cert_pem: Some(PemSource::inline("cert")),
            client_key_pem: Some(PemSource::inline("key")),
            zone_scope: "zone-a".into(),
        });
        assert!(up_remote_ok.validate().is_ok());
    }
}
