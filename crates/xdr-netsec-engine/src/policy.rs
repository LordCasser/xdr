//! Declarative passive network intrusion detection policy (`NetSecPolicy`),
//! bytecode rule opcodes (`BinOp`), and multi-format Threat Intelligence
//! ingestion (`text`, `csv`, `STIX 2.1` JSON).

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::community_id::canonicalize_ip;
use crate::protocols::AppProtocol;

/// Default byte threshold after which encrypted sessions with extracted
/// handshake metadata enter *Retina* `Shunted` fast-path.
pub const DEFAULT_SHUNT_AFTER_BYTES: u64 = 32_768;
/// Default maximum concurrent sessions tracked per worker.
pub const DEFAULT_MAX_SESSIONS: usize = 65_536;
/// Default session idle timeout in milliseconds.
pub const DEFAULT_SESSION_IDLE_TIMEOUT_MS: u64 = 120_000;
/// Default maximum out-of-order TCP bytes buffered per flow direction.
pub const DEFAULT_MAX_OOO_BYTES_PER_FLOW: usize = 65_536;
/// Default global out-of-order TCP byte cap across all sessions in a worker.
pub const DEFAULT_MAX_TOTAL_OOO_BYTES: usize = 67_108_864;
/// Default `Fuel` step budget per packet/payload inspection.
pub const DEFAULT_FUEL_PER_INSPECTION: u32 = 50_000;
/// Default HTTP request/response pairing timeout in milliseconds.
pub const DEFAULT_PAIR_TIMEOUT_MS: u64 = 15_000;
/// Default maximum bytes carved for a single extracted file.
pub const DEFAULT_MAX_CARVE_FILE_BYTES: usize = 16_777_216;
/// Default global in-memory carve buffer budget across all concurrent flows in a worker (`64 MiB`).
pub const DEFAULT_MAX_TOTAL_CARVE_BYTES: usize = 64 * 1024 * 1024;
/// Default Shannon entropy threshold for DNS tunneling / DGA subdomain labels.
pub const DEFAULT_DNS_ENTROPY_THRESHOLD: f64 = 3.8;
/// Default minimum DNS subdomain label length for entropy tunneling detection.
pub const DEFAULT_DNS_MIN_LABEL_LEN: usize = 24;
/// Default minimum packets before *Whisper* DFT beacon scoring evaluates.
pub const DEFAULT_WHISPER_MIN_PACKETS: usize = 16;
/// Default minimum distinct short-flow targets/ports before *HyperVision* alerts.
pub const DEFAULT_HYPERVISION_SCAN_TARGET_THRESHOLD: usize = 8;
/// Default maximum source IP nodes retained in *HyperVision* flow interaction graph.
pub const DEFAULT_HYPERVISION_MAX_NODES: usize = 16_384;
/// Default maximum total directed edges retained across all *HyperVision* nodes.
pub const DEFAULT_HYPERVISION_MAX_EDGES: usize = 65_536;
/// Default sliding window duration in seconds for *HyperVision*.
pub const DEFAULT_HYPERVISION_WINDOW_SECS: u64 = 60;
/// Maximum number of declarative DPI rules accepted in one policy.
pub const MAX_POLICY_RULES: usize = 4_096;
/// Maximum total threat intelligence indicators accepted in one policy.
pub const MAX_THREAT_INTEL_ENTRIES: usize = 100_000;
/// Maximum byte length for a single `BinOp::SliceEq` literal operand.
pub const MAX_SLICE_EQ_BYTES: usize = 256;
/// Maximum number of exact `(ip, port)` endpoints allowed in
/// [`NetSecPolicy::beacon_exclude_endpoints`].
pub const MAX_BEACON_EXCLUDE_ENDPOINTS: usize = 1_024;

/// Operating mode for the strictly passive network sensor.
///
/// Neither mode ever drops or modifies network traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PassiveMode {
    /// Emits telemetry/assets and records findings as audit/observe without
    /// triggering critical forensic capture tags.
    ObserveOnly,
    /// Emits `Critical` OCSF `2004` intrusion findings and tags flows/files
    /// for forensic capture.
    #[default]
    Alerting,
}

/// Policy parsing or validation error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    pub message: String,
}

impl PolicyError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PolicyError {}

/// Declarative policy configuring budgets, DPI/bytecode rules, and threat intelligence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetSecPolicy {
    #[serde(default = "default_policy_version")]
    pub policy_version: u64,
    #[serde(default)]
    pub mode: PassiveMode,
    #[serde(default)]
    pub community_id_seed: u16,
    /// Optional explicit Community ID seed override set when JSON explicitly specifies
    /// `community_id_seed` (including `0`) or `community_id_seed_override`, allowing callers
    /// to distinguish an explicit `0` from an omitted field (`R-L4-C18`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub community_id_seed_override: Option<u16>,
    #[serde(default = "default_shunt_after_bytes")]
    pub shunt_after_bytes: u64,
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
    #[serde(default = "default_session_idle_timeout_ms")]
    pub session_idle_timeout_ms: u64,
    #[serde(default = "default_max_ooo_bytes_per_flow")]
    pub max_ooo_bytes_per_flow: usize,
    #[serde(default = "default_max_total_ooo_bytes")]
    pub max_total_ooo_bytes: usize,
    #[serde(default = "default_fuel_per_inspection")]
    pub fuel_per_inspection: u32,
    #[serde(default = "default_pair_timeout_ms")]
    pub pair_timeout_ms: u64,
    #[serde(default = "default_max_carve_file_bytes")]
    pub max_carve_file_bytes: usize,
    #[serde(default = "default_max_total_carve_bytes")]
    pub max_total_carve_bytes: usize,
    #[serde(default = "default_dns_entropy_threshold")]
    pub dns_entropy_threshold: f64,
    #[serde(default = "default_dns_min_label_len")]
    pub dns_min_label_len: usize,
    #[serde(default = "default_whisper_min_packets")]
    pub whisper_min_packets: usize,
    #[serde(default = "default_hypervision_scan_target_threshold")]
    pub hypervision_scan_target_threshold: usize,
    #[serde(default = "default_hypervision_max_nodes")]
    pub hypervision_max_nodes: usize,
    #[serde(default = "default_hypervision_max_edges")]
    pub hypervision_max_edges: usize,
    #[serde(default = "default_hypervision_window_secs")]
    pub hypervision_window_secs: u64,
    #[serde(default)]
    pub hypervision_allowlist_cidrs: Vec<String>,
    /// Exact `(ip, port)` endpoints (e.g. `"10.42.0.1:8444"`, `"[::1]:8444"`) excluded
    /// from encrypted beacon alerting (`IOA-NET-ENC-01` / `IOA-NET-ENC-02`).
    #[serde(default)]
    pub beacon_exclude_endpoints: Vec<String>,
    #[serde(default)]
    pub rules: Vec<DpiRule>,
    #[serde(default)]
    pub threat_intel: ThreatIntelBundle,
}

fn default_policy_version() -> u64 {
    1
}
fn default_shunt_after_bytes() -> u64 {
    DEFAULT_SHUNT_AFTER_BYTES
}
fn default_max_sessions() -> usize {
    DEFAULT_MAX_SESSIONS
}
fn default_session_idle_timeout_ms() -> u64 {
    DEFAULT_SESSION_IDLE_TIMEOUT_MS
}
fn default_max_ooo_bytes_per_flow() -> usize {
    DEFAULT_MAX_OOO_BYTES_PER_FLOW
}
fn default_max_total_ooo_bytes() -> usize {
    DEFAULT_MAX_TOTAL_OOO_BYTES
}
fn default_fuel_per_inspection() -> u32 {
    DEFAULT_FUEL_PER_INSPECTION
}
fn default_pair_timeout_ms() -> u64 {
    DEFAULT_PAIR_TIMEOUT_MS
}
fn default_max_carve_file_bytes() -> usize {
    DEFAULT_MAX_CARVE_FILE_BYTES
}
fn default_max_total_carve_bytes() -> usize {
    DEFAULT_MAX_TOTAL_CARVE_BYTES
}
fn default_dns_entropy_threshold() -> f64 {
    DEFAULT_DNS_ENTROPY_THRESHOLD
}
fn default_dns_min_label_len() -> usize {
    DEFAULT_DNS_MIN_LABEL_LEN
}
fn default_whisper_min_packets() -> usize {
    DEFAULT_WHISPER_MIN_PACKETS
}
fn default_hypervision_scan_target_threshold() -> usize {
    DEFAULT_HYPERVISION_SCAN_TARGET_THRESHOLD
}
fn default_hypervision_max_nodes() -> usize {
    DEFAULT_HYPERVISION_MAX_NODES
}
fn default_hypervision_max_edges() -> usize {
    DEFAULT_HYPERVISION_MAX_EDGES
}
fn default_hypervision_window_secs() -> u64 {
    DEFAULT_HYPERVISION_WINDOW_SECS
}

impl Default for NetSecPolicy {
    fn default() -> Self {
        Self {
            policy_version: default_policy_version(),
            mode: PassiveMode::default(),
            community_id_seed: 0,
            community_id_seed_override: None,
            shunt_after_bytes: DEFAULT_SHUNT_AFTER_BYTES,
            max_sessions: DEFAULT_MAX_SESSIONS,
            session_idle_timeout_ms: DEFAULT_SESSION_IDLE_TIMEOUT_MS,
            max_ooo_bytes_per_flow: DEFAULT_MAX_OOO_BYTES_PER_FLOW,
            max_total_ooo_bytes: DEFAULT_MAX_TOTAL_OOO_BYTES,
            fuel_per_inspection: DEFAULT_FUEL_PER_INSPECTION,
            pair_timeout_ms: DEFAULT_PAIR_TIMEOUT_MS,
            max_carve_file_bytes: DEFAULT_MAX_CARVE_FILE_BYTES,
            max_total_carve_bytes: DEFAULT_MAX_TOTAL_CARVE_BYTES,
            dns_entropy_threshold: DEFAULT_DNS_ENTROPY_THRESHOLD,
            dns_min_label_len: DEFAULT_DNS_MIN_LABEL_LEN,
            whisper_min_packets: DEFAULT_WHISPER_MIN_PACKETS,
            hypervision_scan_target_threshold: DEFAULT_HYPERVISION_SCAN_TARGET_THRESHOLD,
            hypervision_max_nodes: DEFAULT_HYPERVISION_MAX_NODES,
            hypervision_max_edges: DEFAULT_HYPERVISION_MAX_EDGES,
            hypervision_window_secs: DEFAULT_HYPERVISION_WINDOW_SECS,
            hypervision_allowlist_cidrs: Vec::new(),
            beacon_exclude_endpoints: Vec::new(),
            rules: Vec::new(),
            threat_intel: ThreatIntelBundle::default(),
        }
    }
}

impl NetSecPolicy {
    /// Parses a JSON string strictly (rejecting unknown fields) and validates
    /// all budgets, rule definitions, bytecode invariants, and threat intel entries.
    pub fn from_json_strict(input: &str) -> Result<Self, PolicyError> {
        #[derive(Deserialize)]
        struct SeedProbe {
            #[serde(default)]
            community_id_seed: Option<u16>,
        }

        let mut policy: Self = serde_json::from_str(input)
            .map_err(|e| PolicyError::new(format!("invalid NetSecPolicy JSON: {e}")))?;

        if let Some(explicit_override) = policy.community_id_seed_override {
            policy.community_id_seed = explicit_override;
        } else if let Ok(probe) = serde_json::from_str::<SeedProbe>(input)
            && let Some(explicit_seed) = probe.community_id_seed
        {
            policy.community_id_seed_override = Some(explicit_seed);
        }

        policy.validate()?;
        Ok(policy)
    }

    /// Returns `true` if `community_id_seed` (or `community_id_seed_override`) was
    /// explicitly set, including an explicit `0`.
    #[must_use]
    pub fn has_explicit_community_id_seed(&self) -> bool {
        self.community_id_seed_override.is_some()
    }

    /// Resolves the effective Community ID v1 seed, honoring an explicit policy
    /// seed (even `0`) over `default_seed`, and falling back to `default_seed`
    /// only when the policy omitted the seed.
    #[must_use]
    pub fn effective_community_id_seed(&self, default_seed: u16) -> u16 {
        if let Some(explicit) = self.community_id_seed_override {
            explicit
        } else if self.community_id_seed != 0 {
            self.community_id_seed
        } else {
            default_seed
        }
    }

    /// Validates all policy fields and invariants.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.max_sessions == 0 || self.max_sessions > 4_000_000 {
            return Err(PolicyError::new(
                "max_sessions must be in range 1..=4_000_000",
            ));
        }
        if self.session_idle_timeout_ms < 100 {
            return Err(PolicyError::new("session_idle_timeout_ms must be >= 100"));
        }
        if self.max_ooo_bytes_per_flow < 1_024 {
            return Err(PolicyError::new("max_ooo_bytes_per_flow must be >= 1024"));
        }
        if self.max_total_ooo_bytes < self.max_ooo_bytes_per_flow {
            return Err(PolicyError::new(
                "max_total_ooo_bytes must be >= max_ooo_bytes_per_flow",
            ));
        }
        if self.fuel_per_inspection < 10 {
            return Err(PolicyError::new("fuel_per_inspection must be >= 10"));
        }
        if self.pair_timeout_ms < 100 {
            return Err(PolicyError::new("pair_timeout_ms must be >= 100"));
        }
        if self.max_carve_file_bytes < 1_024 {
            return Err(PolicyError::new("max_carve_file_bytes must be >= 1024"));
        }
        if self.max_total_carve_bytes < 1_024 {
            return Err(PolicyError::new("max_total_carve_bytes must be >= 1024"));
        }
        if !self.dns_entropy_threshold.is_finite()
            || !(0.5..=8.0).contains(&self.dns_entropy_threshold)
        {
            return Err(PolicyError::new(
                "dns_entropy_threshold must be finite and in 0.5..=8.0",
            ));
        }
        if self.dns_min_label_len == 0 || self.dns_min_label_len > 253 {
            return Err(PolicyError::new("dns_min_label_len must be in 1..=253"));
        }
        if !(4..=32).contains(&self.whisper_min_packets) {
            return Err(PolicyError::new("whisper_min_packets must be in 4..=32"));
        }
        if self.hypervision_scan_target_threshold < 2 {
            return Err(PolicyError::new(
                "hypervision_scan_target_threshold must be >= 2",
            ));
        }
        if self.hypervision_max_nodes < 16 || self.hypervision_max_nodes > 1_000_000 {
            return Err(PolicyError::new(
                "hypervision_max_nodes must be in range 16..=1_000_000",
            ));
        }
        if self.hypervision_max_edges < 16 || self.hypervision_max_edges > 4_000_000 {
            return Err(PolicyError::new(
                "hypervision_max_edges must be in range 16..=4_000_000",
            ));
        }
        if self.hypervision_window_secs < 5 || self.hypervision_window_secs > 3_600 {
            return Err(PolicyError::new(
                "hypervision_window_secs must be in range 5..=3600",
            ));
        }
        for cidr in &self.hypervision_allowlist_cidrs {
            if parse_ipv4_cidr(cidr).is_err() && parse_ipv6_cidr(cidr).is_err() {
                return Err(PolicyError::new(format!(
                    "invalid hypervision_allowlist_cidrs entry `{cidr}`"
                )));
            }
        }
        if self.beacon_exclude_endpoints.len() > MAX_BEACON_EXCLUDE_ENDPOINTS {
            return Err(PolicyError::new(format!(
                "beacon_exclude_endpoints count {} exceeds maximum {MAX_BEACON_EXCLUDE_ENDPOINTS}",
                self.beacon_exclude_endpoints.len()
            )));
        }
        for ep in &self.beacon_exclude_endpoints {
            let _ = parse_beacon_exclude_endpoint(ep)?;
        }
        if self.rules.len() > MAX_POLICY_RULES {
            return Err(PolicyError::new(format!(
                "rules count {} exceeds maximum {MAX_POLICY_RULES}",
                self.rules.len()
            )));
        }

        let mut seen_ids = HashSet::with_capacity(self.rules.len());
        for rule in &self.rules {
            if rule.id.trim().is_empty() {
                return Err(PolicyError::new("rule id must not be empty"));
            }
            if !seen_ids.insert(rule.id.as_str()) {
                return Err(PolicyError::new(format!("duplicate rule id `{}`", rule.id)));
            }
            if !(1..=5).contains(&rule.severity) {
                return Err(PolicyError::new(format!(
                    "rule `{}` severity {} must be in 1..=5",
                    rule.id, rule.severity
                )));
            }
            if rule.anchors.is_empty()
                && rule.regex.is_none()
                && rule.field_predicates.is_empty()
                && rule.bytecode.is_empty()
            {
                return Err(PolicyError::new(format!(
                    "rule `{}` must specify at least one anchor, regex, field_predicate, or bytecode",
                    rule.id
                )));
            }
            for anchor in &rule.anchors {
                if anchor.is_empty() {
                    return Err(PolicyError::new(format!(
                        "rule `{}` contains an empty anchor",
                        rule.id
                    )));
                }
            }
            for pred in &rule.field_predicates {
                if pred.field.trim().is_empty() {
                    return Err(PolicyError::new(format!(
                        "rule `{}` contains a field predicate with empty field name",
                        rule.id
                    )));
                }
            }
            validate_bytecode(&rule.id, &rule.bytecode)?;
        }

        self.threat_intel.validate()?;
        Ok(())
    }
}

fn validate_bytecode(rule_id: &str, ops: &[BinOp]) -> Result<(), PolicyError> {
    if ops.len() > 1_024 {
        return Err(PolicyError::new(format!(
            "rule `{rule_id}` bytecode exceeds 1024 instructions"
        )));
    }
    for (pc, op) in ops.iter().enumerate() {
        match op {
            BinOp::JumpRelForward(delta)
            | BinOp::JumpIfZeroForward(delta)
            | BinOp::JumpIfNonZeroForward(delta) => {
                if *delta == 0 {
                    return Err(PolicyError::new(format!(
                        "rule `{rule_id}` instruction {pc} has invalid zero jump delta (must be >= 1)"
                    )));
                }
                if pc.saturating_add(*delta) > ops.len() {
                    return Err(PolicyError::new(format!(
                        "rule `{rule_id}` instruction {pc} jumps past end of bytecode"
                    )));
                }
            }
            BinOp::SliceEq { bytes, .. }
                if bytes.is_empty() || bytes.len() > MAX_SLICE_EQ_BYTES =>
            {
                return Err(PolicyError::new(format!(
                    "rule `{rule_id}` instruction {pc} SliceEq bytes length {} must be in 1..={MAX_SLICE_EQ_BYTES}",
                    bytes.len()
                )));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Declarative deep packet inspection rule compiled into `CompiledRuleDb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DpiRule {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub ioa_id: String,
    pub severity: u8,
    #[serde(default)]
    pub protocol: Option<AppProtocol>,
    #[serde(default)]
    pub anchors: Vec<String>,
    #[serde(default)]
    pub regex: Option<String>,
    #[serde(default)]
    pub field_predicates: Vec<FieldPredicate>,
    #[serde(default)]
    pub bytecode: Vec<BinOp>,
}

/// Structured predicate evaluated lazily against [`crate::protocols::ProtocolView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldPredicate {
    pub field: String,
    pub op: FieldMatchOp,
    pub value: String,
}

/// Match operator for a [`FieldPredicate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldMatchOp {
    Equals,
    Contains,
    StartsWith,
    EndsWith,
    EqualsIgnoreCase,
    ContainsIgnoreCase,
}

impl FieldMatchOp {
    #[must_use]
    pub fn matches(self, actual: &str, expected: &str) -> bool {
        match self {
            Self::Equals => actual == expected,
            Self::Contains => actual.contains(expected),
            Self::StartsWith => actual.starts_with(expected),
            Self::EndsWith => actual.ends_with(expected),
            Self::EqualsIgnoreCase => actual.eq_ignore_ascii_case(expected),
            Self::ContainsIgnoreCase => {
                contains_ignore_ascii_case(actual.as_bytes(), expected.as_bytes())
            }
        }
    }
}

/// Zero-allocation ASCII case-insensitive substring search.
#[inline]
#[must_use]
pub(crate) fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Acyclic, forward-only stack VM bytecode instruction bounded by `Fuel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BinOp {
    ReadU8(usize),
    ReadU16Be(usize),
    ReadU32Be(usize),
    PushU64(u64),
    BitAnd,
    Eq,
    Gt,
    Lt,
    SliceEq {
        offset: usize,
        bytes: Vec<u8>,
    },
    /// Unconditional strictly-forward relative jump (`delta >= 1`).
    JumpRelForward(usize),
    /// Pops top of stack and jumps forward by `delta` (`delta >= 1`) if zero.
    JumpIfZeroForward(usize),
    /// Pops top of stack and jumps forward by `delta` (`delta >= 1`) if non-zero.
    JumpIfNonZeroForward(usize),
    ReturnMatch,
    ReturnNoMatch,
}

/// Multi-IOC Threat Intelligence bundle embedded in [`NetSecPolicy`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreatIntelBundle {
    #[serde(default)]
    pub ipv4_cidrs: Vec<String>,
    #[serde(default)]
    pub ipv6_cidrs: Vec<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub ja4: Vec<String>,
    #[serde(default)]
    pub sha256: Vec<String>,
}

impl ThreatIntelBundle {
    /// Merges indicators from `other` into `self`, deduplicating normalized entries.
    pub fn merge(&mut self, other: ThreatIntelBundle) {
        for v in other.ipv4_cidrs {
            if !self.ipv4_cidrs.contains(&v) {
                self.ipv4_cidrs.push(v);
            }
        }
        for v in other.ipv6_cidrs {
            if !self.ipv6_cidrs.contains(&v) {
                self.ipv6_cidrs.push(v);
            }
        }
        for v in other.domains {
            let norm = normalize_domain(&v);
            if !norm.is_empty() && !self.domains.contains(&norm) {
                self.domains.push(norm);
            }
        }
        for v in other.ja4 {
            let trimmed = v.trim().to_string();
            if !trimmed.is_empty() && !self.ja4.contains(&trimmed) {
                self.ja4.push(trimmed);
            }
        }
        for v in other.sha256 {
            let norm = v.trim().to_ascii_lowercase();
            if !norm.is_empty() && !self.sha256.contains(&norm) {
                self.sha256.push(norm);
            }
        }
    }

    /// Validates all CIDR prefixes, domains, JA4 strings, and SHA-256 hashes.
    pub fn validate(&self) -> Result<(), PolicyError> {
        let total = self
            .ipv4_cidrs
            .len()
            .saturating_add(self.ipv6_cidrs.len())
            .saturating_add(self.domains.len())
            .saturating_add(self.ja4.len())
            .saturating_add(self.sha256.len());
        if total > MAX_THREAT_INTEL_ENTRIES {
            return Err(PolicyError::new(format!(
                "threat_intel entry count {total} exceeds maximum {MAX_THREAT_INTEL_ENTRIES}"
            )));
        }
        for cidr in &self.ipv4_cidrs {
            parse_ipv4_cidr(cidr)?;
        }
        for cidr in &self.ipv6_cidrs {
            parse_ipv6_cidr(cidr)?;
        }
        for domain in &self.domains {
            let norm = normalize_domain(domain);
            if norm.is_empty() || norm.len() > 253 {
                return Err(PolicyError::new(format!("invalid TI domain `{domain}`")));
            }
        }
        for fp in &self.ja4 {
            if fp.trim().is_empty() {
                return Err(PolicyError::new("empty TI JA4 fingerprint"));
            }
        }
        for hash in &self.sha256 {
            if !is_valid_sha256_hex(hash.trim()) {
                return Err(PolicyError::new(format!(
                    "invalid TI SHA-256 hash `{hash}`"
                )));
            }
        }
        Ok(())
    }
}

/// Parses plain-text line-oriented threat intelligence feeds.
///
/// Supports optional explicit type prefixes (`ip:`, `cidr:`, `domain:`, `ja4:`,
/// `sha256:`) or automatic indicator classification. Comments starting with `#`
/// and blank lines are ignored.
pub fn parse_ti_text(input: &str) -> Result<ThreatIntelBundle, PolicyError> {
    let mut bundle = ThreatIntelBundle::default();
    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some((prefix, rest)) = line.split_once(':') {
            let p_lower = prefix.trim().to_ascii_lowercase();
            if matches!(
                p_lower.as_str(),
                "ip" | "ipv4" | "ipv6" | "cidr" | "domain" | "ja4" | "sha256"
            ) {
                insert_typed_indicator(&mut bundle, &p_lower, rest.trim(), line_no)?;
                continue;
            }
        }
        insert_auto_indicator(&mut bundle, line, line_no)?;
    }
    bundle.validate()?;
    Ok(bundle)
}

/// Parses CSV threat intelligence feeds (`type,value[,...]`).
///
/// Skips comment lines (`#`), blank lines, and recognized header lines such as
/// `type,value` or `indicator_type,indicator`.
pub fn parse_ti_csv(input: &str) -> Result<ThreatIntelBundle, PolicyError> {
    let mut bundle = ThreatIntelBundle::default();
    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols = split_csv_row(line);
        let Some(col0) = cols.first().map(|s| s.trim()) else {
            continue;
        };
        let Some(col1) = cols.get(1).map(|s| s.trim()) else {
            insert_auto_indicator(&mut bundle, col0, line_no)?;
            continue;
        };

        let c0_lower = col0.to_ascii_lowercase();
        if idx == 0
            && matches!(
                c0_lower.as_str(),
                "type" | "indicator_type" | "ioc_type" | "kind"
            )
        {
            continue;
        }
        insert_typed_indicator(&mut bundle, &c0_lower, col1, line_no)?;
    }
    bundle.validate()?;
    Ok(bundle)
}

/// Parses STIX 2.1 JSON bundles, indicator arrays, or single indicator objects.
///
/// Extracts standard STIX 2.1 patterns:
/// - `[ipv4-addr:value = '...']`
/// - `[ipv6-addr:value = '...']`
/// - `[domain-name:value = '...']`
/// - `[file:hashes.'SHA-256' = '...']`
/// - `[x-xdr-ja4:value = '...']`
/// - `[network-traffic:extensions.'ja4' = '...']`
pub fn parse_ti_stix21_json(input: &str) -> Result<ThreatIntelBundle, PolicyError> {
    let value: serde_json::Value = serde_json::from_str(input)
        .map_err(|e| PolicyError::new(format!("invalid STIX 2.1 JSON: {e}")))?;
    let mut bundle = ThreatIntelBundle::default();

    let objects: Vec<&serde_json::Value> = if let Some(arr) = value.as_array() {
        arr.iter().collect()
    } else if let Some(arr) = value.get("objects").and_then(|v| v.as_array()) {
        arr.iter().collect()
    } else if value.is_object() {
        vec![&value]
    } else {
        return Err(PolicyError::new("STIX 2.1 JSON must be object or array"));
    };

    for obj in objects {
        if obj.get("type").and_then(|v| v.as_str()) != Some("indicator") {
            continue;
        }
        let Some(pattern) = obj.get("pattern").and_then(|v| v.as_str()) else {
            continue;
        };
        parse_stix_pattern(pattern, &mut bundle)?;
    }

    bundle.validate()?;
    Ok(bundle)
}

fn parse_stix_pattern(pattern: &str, bundle: &mut ThreatIntelBundle) -> Result<(), PolicyError> {
    // R-L4-11: Refuse/skip compound STIX patterns containing `AND`, `NOT`, or
    // `FOLLOWEDBY` operators outside quoted strings so multi-condition rules
    // (e.g. `[domain-name:value = 'github.com' AND file:name = 'evil.exe']` or
    // negated indicators) are NEVER flattened into standalone malicious IOCs.
    if stix_has_unsupported_boolean_op(pattern) {
        return Ok(());
    }

    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes.get(i) == Some(&b'[') {
            i += 1;
            let start = i;
            let mut in_single = false;
            while i < bytes.len() {
                let b = bytes.get(i).copied().unwrap_or(0);
                if b == b'\'' {
                    in_single = !in_single;
                } else if b == b']' && !in_single {
                    break;
                }
                i += 1;
            }
            let expr = pattern.get(start..i).unwrap_or("");
            parse_stix_expression(expr, bundle)?;
        }
        i += 1;
    }
    Ok(())
}

fn stix_has_unsupported_boolean_op(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut in_single = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes.get(i).copied().unwrap_or(0);
        if b == b'\'' {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if !in_single {
            let prev_boundary = i == 0
                || bytes
                    .get(i - 1)
                    .is_some_and(|&p| !p.is_ascii_alphanumeric() && p != b'_');
            if prev_boundary {
                let rest = bytes.get(i..).unwrap_or(&[]);
                for kw in [
                    b"AND".as_slice(),
                    b"NOT".as_slice(),
                    b"FOLLOWEDBY".as_slice(),
                ] {
                    if rest.len() >= kw.len()
                        && rest
                            .get(..kw.len())
                            .is_some_and(|head| head.eq_ignore_ascii_case(kw))
                    {
                        let after_boundary = rest
                            .get(kw.len())
                            .is_none_or(|&n| !n.is_ascii_alphanumeric() && n != b'_');
                        if after_boundary {
                            return true;
                        }
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn parse_stix_expression(expr: &str, bundle: &mut ThreatIntelBundle) -> Result<(), PolicyError> {
    // Only pure single-IOC or OR expressions reach here; split OR outside single quotes.
    let mut clauses = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let bytes = expr.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes.get(i).copied().unwrap_or(0);
        if b == b'\'' {
            in_single = !in_single;
            i += 1;
            continue;
        }
        if !in_single {
            let rest = expr.get(i..).unwrap_or("");
            if rest.len() >= 4
                && rest
                    .as_bytes()
                    .get(..4)
                    .is_some_and(|w| w.eq_ignore_ascii_case(b" OR "))
            {
                clauses.push(expr.get(start..i).unwrap_or(""));
                i += 4;
                start = i;
                continue;
            }
        }
        i += 1;
    }
    clauses.push(expr.get(start..).unwrap_or(""));

    for clause in clauses {
        let Some((lhs_raw, rhs_raw)) = clause.split_once('=') else {
            continue;
        };
        let lhs = lhs_raw.trim().trim_matches(|c| c == '(' || c == ')').trim();
        let rhs = rhs_raw.trim().trim_matches(|c| c == '(' || c == ')').trim();
        let Some(val) = extract_quoted_stix_value(rhs) else {
            continue;
        };

        let lhs_lower = lhs.to_ascii_lowercase();
        if lhs_lower == "ipv4-addr:value" {
            insert_typed_indicator(bundle, "ipv4", val, 0)?;
        } else if lhs_lower == "ipv6-addr:value" {
            insert_typed_indicator(bundle, "ipv6", val, 0)?;
        } else if lhs_lower == "domain-name:value" {
            insert_typed_indicator(bundle, "domain", val, 0)?;
        } else if lhs_lower == "file:hashes.'sha-256'"
            || lhs_lower == "file:hashes.\"sha-256\""
            || lhs_lower == "file:hashes.sha-256"
        {
            insert_typed_indicator(bundle, "sha256", val, 0)?;
        } else if lhs_lower == "x-xdr-ja4:value"
            || lhs_lower == "network-traffic:extensions.'ja4'"
            || lhs_lower == "network-traffic:extensions.\"ja4\""
            || lhs_lower == "network-traffic:extensions.ja4"
        {
            insert_typed_indicator(bundle, "ja4", val, 0)?;
        }
    }
    Ok(())
}

fn extract_quoted_stix_value(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return Some(inner);
    }
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Some(inner);
    }
    None
}

fn split_csv_row(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    cur.push('"');
                    let _ = chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                out.push(std::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

fn insert_typed_indicator(
    bundle: &mut ThreatIntelBundle,
    kind: &str,
    val: &str,
    line_no: usize,
) -> Result<(), PolicyError> {
    let v = val.trim();
    if v.is_empty() {
        return Err(PolicyError::new(format!(
            "empty TI value on line {line_no}"
        )));
    }
    match kind {
        "ipv4" | "ipv4-addr" => {
            parse_ipv4_cidr(v)?;
            push_unique(&mut bundle.ipv4_cidrs, v.to_string());
        }
        "ipv6" | "ipv6-addr" => {
            parse_ipv6_cidr(v)?;
            push_unique(&mut bundle.ipv6_cidrs, v.to_string());
        }
        "ip" | "cidr" => {
            if parse_ipv4_cidr(v).is_ok() {
                push_unique(&mut bundle.ipv4_cidrs, v.to_string());
            } else if parse_ipv6_cidr(v).is_ok() {
                push_unique(&mut bundle.ipv6_cidrs, v.to_string());
            } else {
                return Err(PolicyError::new(format!(
                    "invalid IP/CIDR `{v}` on line {line_no}"
                )));
            }
        }
        "domain" | "domain-name" => {
            let norm = normalize_domain(v);
            if norm.is_empty() {
                return Err(PolicyError::new(format!(
                    "invalid domain `{v}` on line {line_no}"
                )));
            }
            push_unique(&mut bundle.domains, norm);
        }
        "ja4" | "x-xdr-ja4" => {
            push_unique(&mut bundle.ja4, v.to_string());
        }
        "sha256" | "sha-256" | "file_sha256" | "hash" => {
            let norm = v.to_ascii_lowercase();
            if !is_valid_sha256_hex(&norm) {
                return Err(PolicyError::new(format!(
                    "invalid SHA-256 `{v}` on line {line_no}"
                )));
            }
            push_unique(&mut bundle.sha256, norm);
        }
        other => {
            return Err(PolicyError::new(format!(
                "unsupported TI indicator type `{other}` on line {line_no}"
            )));
        }
    }
    Ok(())
}

fn insert_auto_indicator(
    bundle: &mut ThreatIntelBundle,
    token: &str,
    line_no: usize,
) -> Result<(), PolicyError> {
    if parse_ipv4_cidr(token).is_ok() {
        push_unique(&mut bundle.ipv4_cidrs, token.to_string());
        return Ok(());
    }
    if parse_ipv6_cidr(token).is_ok() {
        push_unique(&mut bundle.ipv6_cidrs, token.to_string());
        return Ok(());
    }
    if is_valid_sha256_hex(token) {
        push_unique(&mut bundle.sha256, token.to_ascii_lowercase());
        return Ok(());
    }
    if looks_like_ja4(token) {
        push_unique(&mut bundle.ja4, token.to_string());
        return Ok(());
    }
    let norm = normalize_domain(token);
    if !norm.is_empty() && norm.contains('.') {
        push_unique(&mut bundle.domains, norm);
        return Ok(());
    }
    Err(PolicyError::new(format!(
        "unrecognized TI indicator `{token}` on line {line_no}"
    )))
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

/// Normalizes a domain name to lowercase with leading/trailing dots stripped.
#[must_use]
pub fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_matches('.').to_ascii_lowercase()
}

/// Returns `true` if `s` is a valid 64-character hexadecimal SHA-256 digest.
#[must_use]
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn looks_like_ja4(s: &str) -> bool {
    let mut parts = s.split('_');
    let (Some(a), Some(b), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    a.len() == 10
        && matches!(a.as_bytes().first(), Some(b't' | b'q' | b'd'))
        && b.len() == 12
        && c.len() == 12
        && b.bytes().all(|x| x.is_ascii_hexdigit())
        && c.bytes().all(|x| x.is_ascii_hexdigit())
}

/// Parses an exact beacon exclusion endpoint via strict [`SocketAddr::from_str`]
/// (`"10.42.0.1:8444"` or `"[::1]:8444"`), requiring `port > 0`, rejecting IPv6
/// zone/scope IDs, and canonicalizing IPv4-mapped IPv6 addresses to IPv4.
pub fn parse_beacon_exclude_endpoint(raw: &str) -> Result<(IpAddr, u16), PolicyError> {
    let addr = SocketAddr::from_str(raw).map_err(|_| {
        PolicyError::new(format!(
            "invalid beacon_exclude_endpoints entry `{raw}` (expected IP:port or [IPv6]:port)"
        ))
    })?;
    if addr.port() == 0 {
        return Err(PolicyError::new(format!(
            "invalid beacon_exclude_endpoints entry `{raw}`: port must be > 0"
        )));
    }
    if let SocketAddr::V6(v6) = addr
        && v6.scope_id() != 0
    {
        return Err(PolicyError::new(format!(
            "invalid beacon_exclude_endpoints entry `{raw}`: IPv6 scope_id is not permitted"
        )));
    }
    Ok((canonicalize_ip(addr.ip()), addr.port()))
}

/// Parses an IPv4 address or CIDR string into `(network_u32, mask_u32)`.
pub(crate) fn parse_ipv4_cidr(input: &str) -> Result<(u32, u32), PolicyError> {
    let (ip_str, prefix_len) = match input.split_once('/') {
        Some((ip, p)) => {
            let prefix: u32 = p
                .parse()
                .map_err(|_| PolicyError::new(format!("invalid IPv4 CIDR prefix `{input}`")))?;
            if prefix > 32 {
                return Err(PolicyError::new(format!(
                    "IPv4 CIDR prefix > 32 in `{input}`"
                )));
            }
            (ip, prefix)
        }
        None => (input, 32),
    };
    let addr: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| PolicyError::new(format!("invalid IPv4 address `{input}`")))?;
    let mask = if prefix_len == 0 {
        0u32
    } else {
        u32::MAX.checked_shl(32 - prefix_len).unwrap_or(0)
    };
    Ok((u32::from(addr) & mask, mask))
}

/// Parses an IPv6 address or CIDR string into `(network_u128, mask_u128)`.
pub(crate) fn parse_ipv6_cidr(input: &str) -> Result<(u128, u128), PolicyError> {
    let (ip_str, prefix_len) = match input.split_once('/') {
        Some((ip, p)) => {
            let prefix: u32 = p
                .parse()
                .map_err(|_| PolicyError::new(format!("invalid IPv6 CIDR prefix `{input}`")))?;
            if prefix > 128 {
                return Err(PolicyError::new(format!(
                    "IPv6 CIDR prefix > 128 in `{input}`"
                )));
            }
            (ip, prefix)
        }
        None => (input, 128),
    };
    let addr: Ipv6Addr = ip_str
        .parse()
        .map_err(|_| PolicyError::new(format!("invalid IPv6 address `{input}`")))?;
    let mask = if prefix_len == 0 {
        0u128
    } else {
        u128::MAX.checked_shl(128 - prefix_len).unwrap_or(0)
    };
    Ok((u128::from(addr) & mask, mask))
}

/// Convenience helper for testing IP containment in parsed CIDR tuples.
#[allow(dead_code)]
pub(crate) fn ip_matches_v4(ip: IpAddr, net: u32, mask: u32) -> bool {
    match ip {
        IpAddr::V4(v4) => (u32::from(v4) & mask) == net,
        IpAddr::V6(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ti_text_csv_and_stix21() {
        let txt = r#"
            # Threat intel feed
            198.51.100.0/24
            2001:db8:bad::/48
            c2.evil.example
            t13d1516h2_8daaf6152771_b0da82dd1658
            aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        "#;
        let ti_txt = parse_ti_text(txt).expect("valid text TI");
        assert_eq!(ti_txt.ipv4_cidrs, vec!["198.51.100.0/24"]);
        assert_eq!(ti_txt.ipv6_cidrs, vec!["2001:db8:bad::/48"]);
        assert_eq!(ti_txt.domains, vec!["c2.evil.example"]);
        assert_eq!(ti_txt.ja4, vec!["t13d1516h2_8daaf6152771_b0da82dd1658"]);
        assert_eq!(
            ti_txt.sha256,
            vec!["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
        );

        let csv = "type,value,note\n\
                   ipv4,203.0.113.7,scanner\n\
                   domain,MALWARE.EXAMPLE.,dropper\n\
                   ja4,q13d0304h3_0123456789ab_fedcba987654,c2\n\
                   sha256,BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB,pe\n";
        let ti_csv = parse_ti_csv(csv).expect("valid CSV TI");
        assert_eq!(ti_csv.ipv4_cidrs, vec!["203.0.113.7"]);
        assert_eq!(ti_csv.domains, vec!["malware.example"]);
        assert_eq!(ti_csv.ja4, vec!["q13d0304h3_0123456789ab_fedcba987654"]);
        assert_eq!(
            ti_csv.sha256,
            vec!["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]
        );

        let stix = r#"{
            "type": "bundle",
            "id": "bundle--11111111-1111-4111-8111-111111111111",
            "objects": [
                {"type": "indicator", "pattern": "[ipv4-addr:value = '192.0.2.55']"},
                {"type": "indicator", "pattern": "[domain-name:value = 'exfil.bad.example']"},
                {"type": "indicator", "pattern": "[file:hashes.'SHA-256' = 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc']"},
                {"type": "indicator", "pattern": "[x-xdr-ja4:value = 't13d1516h2_8daaf6152771_02713d6af862']"},
                {"type": "indicator", "pattern": "[network-traffic:extensions.'ja4' = 'q13d0305h3_112233445566_665544332211']"}
            ]
        }"#;
        let ti_stix = parse_ti_stix21_json(stix).expect("valid STIX 2.1 TI");
        assert_eq!(ti_stix.ipv4_cidrs, vec!["192.0.2.55"]);
        assert_eq!(ti_stix.domains, vec!["exfil.bad.example"]);
        assert_eq!(
            ti_stix.sha256,
            vec!["cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"]
        );
        assert_eq!(ti_stix.ja4.len(), 2);
    }

    #[test]
    fn strict_policy_rejects_unknown_fields_and_zero_jump() {
        let bad_field = r#"{"mode": "alerting", "unknown_knob": 42}"#;
        assert!(NetSecPolicy::from_json_strict(bad_field).is_err());

        let mut p = NetSecPolicy::default();
        p.rules.push(DpiRule {
            id: "bad-loop".into(),
            title: "bad".into(),
            ioa_id: "IOA-1".into(),
            severity: 4,
            protocol: None,
            anchors: vec![],
            regex: None,
            field_predicates: vec![],
            bytecode: vec![BinOp::JumpRelForward(0)],
        });
        assert!(p.validate().is_err());

        // R-L4-11: STIX 2.1 AND / NOT compound patterns must be refused/skipped cleanly.
        let compound_stix = r#"{
            "type": "bundle",
            "objects": [
                {"type": "indicator", "pattern": "[domain-name:value = 'github.com' AND file:hashes.'SHA-256' = 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd']"},
                {"type": "indicator", "pattern": "[NOT ipv4-addr:value = '1.1.1.1']"},
                {"type": "indicator", "pattern": "[domain-name:value = 'a.evil.example' OR domain-name:value = 'b.evil.example']"}
            ]
        }"#;
        let ti = parse_ti_stix21_json(compound_stix).expect("parse compound stix");
        assert!(
            !ti.domains.contains(&"github.com".to_string()),
            "AND pattern must NOT flatten github.com as standalone malicious domain"
        );
        assert!(
            ti.ipv4_cidrs.is_empty(),
            "NOT pattern must NOT extract negated IP"
        );
        assert_eq!(ti.domains, vec!["a.evil.example", "b.evil.example"]);

        // R-L4-14: SliceEq > 256 bytes rejected.
        let mut p2 = NetSecPolicy::default();
        p2.rules.push(DpiRule {
            id: "oversized-slice".into(),
            title: "bad".into(),
            ioa_id: "IOA-2".into(),
            severity: 3,
            protocol: None,
            anchors: vec![],
            regex: None,
            field_predicates: vec![],
            bytecode: vec![BinOp::SliceEq {
                offset: 0,
                bytes: vec![0x41; MAX_SLICE_EQ_BYTES + 1],
            }],
        });
        assert!(p2.validate().is_err());

        // R-L4-C18: Explicit community_id_seed: 0 in JSON is distinguished from omitted seed.
        let omitted = NetSecPolicy::from_json_strict(r#"{"mode": "alerting"}"#).expect("omitted");
        assert!(!omitted.has_explicit_community_id_seed());
        assert_eq!(omitted.effective_community_id_seed(1337), 1337);

        let explicit_zero =
            NetSecPolicy::from_json_strict(r#"{"mode": "alerting", "community_id_seed": 0}"#)
                .expect("explicit zero");
        assert!(explicit_zero.has_explicit_community_id_seed());
        assert_eq!(explicit_zero.community_id_seed, 0);
        assert_eq!(explicit_zero.effective_community_id_seed(1337), 0);

        let explicit_val =
            NetSecPolicy::from_json_strict(r#"{"community_id_seed": 42}"#).expect("explicit 42");
        assert!(explicit_val.has_explicit_community_id_seed());
        assert_eq!(explicit_val.effective_community_id_seed(1337), 42);

        // R-L4-C03: max_total_carve_bytes defaults to 64 MiB and validates >= 1024.
        assert_eq!(omitted.max_total_carve_bytes, DEFAULT_MAX_TOTAL_CARVE_BYTES);
        assert!(NetSecPolicy::from_json_strict(r#"{"max_total_carve_bytes": 512}"#).is_err());
    }

    #[test]
    fn beacon_exclude_endpoints_validation_enforces_cap_port_and_socket_addr_format() {
        // Valid IPv4, IPv6, and IPv4-mapped IPv6 entries parse and canonicalize cleanly.
        assert_eq!(
            parse_beacon_exclude_endpoint("10.42.0.1:8444").expect("v4"),
            (IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1)), 8444)
        );
        assert_eq!(
            parse_beacon_exclude_endpoint("[::1]:8444").expect("v6"),
            (IpAddr::V6(Ipv6Addr::LOCALHOST), 8444)
        );
        assert_eq!(
            parse_beacon_exclude_endpoint("[::ffff:10.42.0.1]:8444").expect("v4-mapped"),
            (IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1)), 8444)
        );

        // Exactly MAX_BEACON_EXCLUDE_ENDPOINTS entries is accepted.
        let max_policy = NetSecPolicy {
            beacon_exclude_endpoints: (1..=MAX_BEACON_EXCLUDE_ENDPOINTS)
                .map(|i| format!("10.42.{}.{}:8444", i / 256, i % 256))
                .collect(),
            ..NetSecPolicy::default()
        };
        assert!(max_policy.validate().is_ok());

        // > MAX_BEACON_EXCLUDE_ENDPOINTS entries is rejected.
        let mut over_cap = max_policy;
        over_cap
            .beacon_exclude_endpoints
            .push("10.42.99.99:8444".to_string());
        assert!(over_cap.validate().is_err());

        // Port 0 and malformed strings are rejected.
        for bad in [
            "10.42.0.1:0",
            "[::1]:0",
            "10.42.0.1",
            "example.com:8444",
            "",
            "::1:8444",
            " 10.42.0.1:8444",
            "[fe80::1%1]:8444",
            "10.42.0.1:99999",
        ] {
            let p = NetSecPolicy {
                beacon_exclude_endpoints: vec![bad.to_string()],
                ..NetSecPolicy::default()
            };
            assert!(
                p.validate().is_err(),
                "malformed beacon_exclude_endpoints entry `{bad}` must be rejected"
            );
        }
    }
}
