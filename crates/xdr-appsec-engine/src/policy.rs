//! Declarative application runtime protection policy schema.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::fuel::{DEFAULT_FUEL_BUDGET, clamp_fuel_budget};

const fn default_true() -> bool {
    true
}

const fn default_fuel_budget() -> u32 {
    DEFAULT_FUEL_BUDGET
}

const fn default_block_http_status() -> u16 {
    403
}

/// Maximum number of client IP/CIDR entries allowed in [`AppSecPolicy::blocked_client_cidrs`].
pub const MAX_BLOCKED_CLIENT_CIDRS: usize = 4_096;

/// Application runtime enforcement mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppProtectionMode {
    /// Never block requests; convert would-be blocks to audit telemetry.
    ObserveOnly,
    /// Block high-confidence findings; audit lower-confidence heuristics.
    #[default]
    Compatible,
    /// Block all matched rules and detectors (subject to overrides/exemptions).
    Enforcing,
}

impl AppProtectionMode {
    /// Canonical lowercase snake_case representation for telemetry and control plane.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ObserveOnly => "observe_only",
            Self::Compatible => "compatible",
            Self::Enforcing => "enforcing",
        }
    }
}

/// Per-category detection toggles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SinkToggles {
    #[serde(default = "default_true")]
    pub sql: bool,
    #[serde(default = "default_true")]
    pub command: bool,
    #[serde(default = "default_true")]
    pub file_path: bool,
    #[serde(default = "default_true")]
    pub ssrf: bool,
    #[serde(default = "default_true")]
    pub deserialization: bool,
    #[serde(default = "default_true")]
    pub jvm_class: bool,
    #[serde(default = "default_true")]
    pub python_pickle: bool,
    #[serde(default = "default_true")]
    pub vm_detectors: bool,
    #[serde(default = "default_true")]
    pub virtual_patches: bool,
}

impl Default for SinkToggles {
    fn default() -> Self {
        Self {
            sql: true,
            command: true,
            file_path: true,
            ssrf: true,
            deserialization: true,
            jvm_class: true,
            python_pickle: true,
            vm_detectors: true,
            virtual_patches: true,
        }
    }
}

/// Post-DNS SSRF address-class policy and allowlists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SsrfPolicy {
    #[serde(default = "default_true")]
    pub block_imds: bool,
    #[serde(default = "default_true")]
    pub block_loopback: bool,
    #[serde(default = "default_true")]
    pub block_link_local: bool,
    #[serde(default = "default_true")]
    pub block_private_rfc1918: bool,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

impl Default for SsrfPolicy {
    fn default() -> Self {
        Self {
            block_imds: true,
            block_loopback: true,
            block_link_local: true,
            block_private_rfc1918: true,
            allowed_cidrs: Vec::new(),
            allowed_hosts: Vec::new(),
        }
    }
}

/// Cross-runtime SQL lexical policy and `ORDER BY` / `GROUP BY` identifier allowlist.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SqlPolicy {
    #[serde(default)]
    pub allowed_order_by_columns: Vec<String>,
}

/// Request or sink field inspected by a [`VirtualPatchRule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchTarget {
    Path,
    Query,
    Header,
    Param,
    SinkTarget,
}

/// Bounded linear-time virtual patch rule evaluated via `aho-corasick` + `regex-automata`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualPatchRule {
    pub id: String,
    #[serde(default)]
    pub ioa_id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub route_prefix: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub targets: Vec<PatchTarget>,
    #[serde(default)]
    pub literals: Vec<String>,
    #[serde(default)]
    pub dfa_pattern: Option<String>,
    #[serde(default)]
    pub block_in_compatible: bool,
    #[serde(default = "default_block_http_status")]
    pub http_status: u16,
}

/// Scoped exemption suppressing matching rules/detectors on specific routes or targets.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExemptionRule {
    pub rule_or_detector_id: Option<String>,
    pub route_prefix: Option<String>,
    pub target_prefix: Option<String>,
}

/// Per-detector or per-rule enforcement override.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectorOverride {
    Disabled,
    AuditOnly,
    Enforce,
}

/// JVM-specific policy overrides.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct JvmPolicyOverrides {
    pub allowed_deser_prefixes: Vec<String>,
    pub blocked_deser_prefixes: Vec<String>,
    pub allow_dynamic_class_prefixes: Vec<String>,
}

/// Python-specific policy overrides.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PythonPolicyOverrides {
    pub allowed_pickle_modules: Vec<String>,
}

/// Node.js-specific policy overrides.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeJsPolicyOverrides {
    pub allowed_proto_keys: Vec<String>,
}

/// Go-specific policy overrides.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GolangPolicyOverrides {
    pub allowed_order_by_columns: Vec<String>,
}

/// Language-specific policy extensions and fine-grained detector mode overrides.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuntimePolicyOverrides {
    pub jvm: JvmPolicyOverrides,
    pub python: PythonPolicyOverrides,
    pub nodejs: NodeJsPolicyOverrides,
    pub golang: GolangPolicyOverrides,
    pub detector_modes: BTreeMap<String, DetectorOverride>,
}

/// Top-level declarative policy consumed by [`crate::Engine`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSecPolicy {
    pub version: u64,
    pub mode: AppProtectionMode,
    #[serde(default = "default_fuel_budget")]
    pub fuel_budget: u32,
    pub sinks: SinkToggles,
    pub ssrf_policy: SsrfPolicy,
    #[serde(default)]
    pub sql_policy: SqlPolicy,
    pub virtual_patches: Vec<VirtualPatchRule>,
    #[serde(default)]
    pub blocked_client_cidrs: Vec<String>,
    pub exemptions: Vec<ExemptionRule>,
    pub runtime_overrides: RuntimePolicyOverrides,
}

impl Default for AppSecPolicy {
    fn default() -> Self {
        Self::default_compatible()
    }
}

impl AppSecPolicy {
    /// Returns the baseline production-safe `compatible` policy.
    pub fn default_compatible() -> Self {
        Self {
            version: 1,
            mode: AppProtectionMode::Compatible,
            fuel_budget: DEFAULT_FUEL_BUDGET,
            sinks: SinkToggles::default(),
            ssrf_policy: SsrfPolicy::default(),
            sql_policy: SqlPolicy::default(),
            virtual_patches: Vec::new(),
            blocked_client_cidrs: Vec::new(),
            exemptions: Vec::new(),
            runtime_overrides: RuntimePolicyOverrides::default(),
        }
    }

    /// Parses JSON into an [`AppSecPolicy`] and clamps deterministic bounds.
    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let mut policy: Self =
            serde_json::from_str(raw).map_err(|e| format!("invalid appsec policy json: {e}"))?;
        policy.normalize();
        Ok(policy)
    }

    /// Clamps fuel budget and normalizes default HTTP status codes.
    pub fn normalize(&mut self) {
        self.fuel_budget = clamp_fuel_budget(self.fuel_budget);
        for vp in &mut self.virtual_patches {
            if vp.http_status == 0 {
                vp.http_status = default_block_http_status();
            }
        }
    }
}
