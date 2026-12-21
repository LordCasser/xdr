//! Request context, sink payloads, VM detection reports, and verdict types.

use core::str::FromStr;

use serde::{Deserialize, Serialize};

/// OCSF class UID for RASP sink / VM runtime detections (`Application Lifecycle / App Security`).
pub const OCSF_CLASS_RASP_DETECTION: u32 = 6002;
/// OCSF class UID for HTTP entry / virtual patch enforcement.
pub const OCSF_CLASS_ENTRY_PATCH: u32 = 6003;

/// Supported SQL dialects for lexical tokenization.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum SqlDialect {
    #[default]
    Ansi = 0,
    MySql = 1,
    Postgres = 2,
    Sqlite = 3,
    Mssql = 4,
}

impl SqlDialect {
    /// Decodes a wire discriminant into a [`SqlDialect`].
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Ansi),
            1 => Some(Self::MySql),
            2 => Some(Self::Postgres),
            3 => Some(Self::Sqlite),
            4 => Some(Self::Mssql),
            _ => None,
        }
    }

    /// Encodes this dialect as its 1-byte wire discriminant.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Parses common dialect strings case-insensitively.
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "ansi" | "standard" | "sql" => Some(Self::Ansi),
            "mysql" | "mariadb" => Some(Self::MySql),
            "postgres" | "postgresql" | "pg" | "pgx" => Some(Self::Postgres),
            "sqlite" | "sqlite3" => Some(Self::Sqlite),
            "mssql" | "sqlserver" | "tsql" | "t-sql" => Some(Self::Mssql),
            _ => None,
        }
    }
}

impl FromStr for SqlDialect {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s).ok_or_else(|| format!("unknown sql dialect: {s}"))
    }
}

/// Sink category discriminator used in binary TLV frames and telemetry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum SinkKind {
    Sql = 1,
    CommandExec = 2,
    FileAccess = 3,
    SsrfConnect = 4,
    JvmClassLoad = 5,
    PythonPickle = 6,
    DeserTarget = 7,
}

impl SinkKind {
    /// Decodes a wire discriminant into a [`SinkKind`].
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Sql),
            2 => Some(Self::CommandExec),
            3 => Some(Self::FileAccess),
            4 => Some(Self::SsrfConnect),
            5 => Some(Self::JvmClassLoad),
            6 => Some(Self::PythonPickle),
            7 => Some(Self::DeserTarget),
            _ => None,
        }
    }

    /// Encodes this sink kind as its 1-byte wire discriminant.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Trust level assigned to [`RequestContext::client_ip`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ClientIpTrust {
    #[default]
    Untrusted = 0,
    DirectSocket = 1,
    TrustedProxy = 2,
}

impl ClientIpTrust {
    /// Decodes a wire discriminant into a [`ClientIpTrust`].
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Untrusted),
            1 => Some(Self::DirectSocket),
            2 => Some(Self::TrustedProxy),
            _ => None,
        }
    }

    /// Encodes this trust level as its 1-byte wire discriminant.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the canonical lowercase snake_case label for telemetry.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::DirectSocket => "direct_socket",
            Self::TrustedProxy => "trusted_proxy",
        }
    }

    /// Returns `true` when `client_ip` was authenticated via a direct socket or trusted proxy.
    #[inline]
    pub const fn is_trusted(self) -> bool {
        matches!(self, Self::DirectSocket | Self::TrustedProxy)
    }
}

/// Active HTTP/RPC request context propagated across async/thread boundaries.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestContext {
    pub request_id: String,
    pub trace_id: String,
    pub span_id: String,
    pub client_ip: String,
    #[serde(default)]
    pub peer_ip: String,
    #[serde(default)]
    pub client_ip_trust: ClientIpTrust,
    pub method: String,
    pub path: String,
    pub route: String,
    pub query: String,
    pub user_id: String,
    pub headers: Vec<(String, String)>,
    pub param_values: Vec<String>,
}

impl RequestContext {
    /// Returns `true` when any external request metadata or user parameter is bound.
    pub fn is_present(&self) -> bool {
        !self.request_id.is_empty()
            || !self.trace_id.is_empty()
            || !self.span_id.is_empty()
            || !self.client_ip.is_empty()
            || !self.peer_ip.is_empty()
            || !self.method.is_empty()
            || !self.path.is_empty()
            || !self.route.is_empty()
            || !self.query.is_empty()
            || !self.user_id.is_empty()
            || !self.headers.is_empty()
            || !self.param_values.is_empty()
    }

    /// Returns normalized route if set, falling back to the raw request path.
    #[inline]
    pub fn effective_route(&self) -> &str {
        if !self.route.is_empty() {
            &self.route
        } else {
            &self.path
        }
    }
}

/// Concrete sink payload evaluated on Path A (`EvalLexicalSink`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SinkPayload {
    Sql {
        dialect: SqlDialect,
        query: String,
        parameterized: bool,
    },
    CommandExec {
        program: String,
        args: Vec<String>,
        via_shell: bool,
    },
    FileAccess {
        path: String,
        write: bool,
        archive_root: Option<String>,
    },
    SsrfConnect {
        host_or_url: String,
        resolved_ips: Vec<String>,
        port: u16,
    },
    JvmClassLoad {
        class_name: String,
        has_code_source: bool,
        bytecode: Vec<u8>,
    },
    PythonPickle {
        data: Vec<u8>,
    },
    DeserTarget {
        runtime: String,
        type_name: String,
        hierarchy: Vec<String>,
        jndi_uri: String,
    },
}

impl SinkPayload {
    /// Returns the corresponding [`SinkKind`].
    pub const fn kind(&self) -> SinkKind {
        match self {
            Self::Sql { .. } => SinkKind::Sql,
            Self::CommandExec { .. } => SinkKind::CommandExec,
            Self::FileAccess { .. } => SinkKind::FileAccess,
            Self::SsrfConnect { .. } => SinkKind::SsrfConnect,
            Self::JvmClassLoad { .. } => SinkKind::JvmClassLoad,
            Self::PythonPickle { .. } => SinkKind::PythonPickle,
            Self::DeserTarget { .. } => SinkKind::DeserTarget,
        }
    }

    /// Returns the primary string target for exemption/virtual-patch matching.
    pub fn primary_target(&self) -> &str {
        match self {
            Self::Sql { query, .. } => query,
            Self::CommandExec { program, .. } => program,
            Self::FileAccess { path, .. } => path,
            Self::SsrfConnect { host_or_url, .. } => host_or_url,
            Self::JvmClassLoad { class_name, .. } => class_name,
            Self::PythonPickle { .. } => "python.pickle",
            Self::DeserTarget {
                type_name,
                jndi_uri,
                ..
            } => {
                if !jndi_uri.is_empty() {
                    jndi_uri
                } else {
                    type_name
                }
            }
        }
    }
}

/// Language-native VM detector finding adjudicated on Path B (`ReportVmDetection`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmDetectionReport {
    pub runtime: String,
    pub detector_id: String,
    pub category: String,
    pub high_confidence: bool,
    pub summary: String,
    pub evidence: String,
    pub stack_frames: Vec<String>,
    pub dump_id: String,
}

/// Final enforcement action produced by [`crate::Engine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum VerdictAction {
    Allow = 0,
    AuditWouldBlock = 1,
    BlockRequest = 2,
    CircuitIsolated = 3,
    FailOpenBudget = 4,
}

impl VerdictAction {
    /// Decodes a wire discriminant into a [`VerdictAction`].
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Allow),
            1 => Some(Self::AuditWouldBlock),
            2 => Some(Self::BlockRequest),
            3 => Some(Self::CircuitIsolated),
            4 => Some(Self::FailOpenBudget),
            _ => None,
        }
    }

    /// Encodes this action as its 1-byte wire discriminant.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns `true` when the caller MUST abort the active request.
    #[inline]
    pub const fn should_block(self) -> bool {
        matches!(self, Self::BlockRequest | Self::CircuitIsolated)
    }

    /// Returns `true` when a security telemetry event should be emitted.
    #[inline]
    pub const fn emit_event(self) -> bool {
        !matches!(self, Self::Allow)
    }
}

/// Rich structured decision returned by all [`crate::Engine`] entrypoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct EvalResult {
    pub action: VerdictAction,
    pub http_status: u16,
    pub rule_id: String,
    pub ioa_id: String,
    pub category: String,
    pub enforcement_action: &'static str,
    pub detail: String,
    pub evidence: String,
    pub fuel_consumed: u32,
    pub class_uid: u32,
    pub dump_id: Option<String>,
}

impl EvalResult {
    /// Clean allow verdict.
    pub fn allow(class_uid: u32, fuel_consumed: u32) -> Self {
        Self {
            action: VerdictAction::Allow,
            http_status: 200,
            rule_id: String::new(),
            ioa_id: String::new(),
            category: String::new(),
            enforcement_action: "allow",
            detail: String::new(),
            evidence: String::new(),
            fuel_consumed,
            class_uid,
            dump_id: None,
        }
    }

    /// Fail-open verdict produced when deterministic [`crate::Fuel`] is exhausted.
    pub fn fail_open_budget(class_uid: u32, fuel_consumed: u32) -> Self {
        Self {
            action: VerdictAction::FailOpenBudget,
            http_status: 200,
            rule_id: "engine.fuel_budget_exceeded".to_string(),
            ioa_id: "IOA-APP-FUEL-001".to_string(),
            category: "engine_degraded".to_string(),
            enforcement_action: "fail_open_budget",
            detail: "evaluation fuel budget exceeded; fail-open applied".to_string(),
            evidence: String::new(),
            fuel_consumed,
            class_uid,
            dump_id: None,
        }
    }

    /// Workload circuit-isolation verdict returning HTTP 503.
    pub fn circuit_isolated(fuel_consumed: u32) -> Self {
        Self {
            action: VerdictAction::CircuitIsolated,
            http_status: 503,
            rule_id: "workload.circuit_isolated".to_string(),
            ioa_id: "IOA-APP-ISOLATE-001".to_string(),
            category: "workload_isolation".to_string(),
            enforcement_action: "circuit_isolated",
            detail: "workload entrance isolated by control plane".to_string(),
            evidence: String::new(),
            fuel_consumed,
            class_uid: OCSF_CLASS_ENTRY_PATCH,
            dump_id: None,
        }
    }
}
