//! Configuration parsing, environment variable contracts, and built-in
//! baseline network intrusion detection policy for `xdr-ndr-sensor`.

use std::path::PathBuf;

use xdr_netsec_engine::{
    AppProtocol, DpiRule, FieldMatchOp, FieldPredicate, NetSecPolicy, PassiveMode,
};
use xdr_proto::topology::{
    control_endpoint_from_env, otlp_endpoint_from_env, try_community_id_seed_from_env,
};
use xdr_proto::{
    ControlMode, DataSinkKind, UpstreamMode, group_from_env, keepalive_interval_secs_from_env,
};

pub const NDR_IFACE_ENV: &str = "XDR_NDR_IFACE";
pub const NDR_WORKERS_ENV: &str = "XDR_NDR_WORKERS";
pub const NDR_PROMISC_ENV: &str = "XDR_NDR_PROMISC";
pub const NDR_FANOUT_GROUP_ENV: &str = "XDR_NDR_FANOUT_GROUP";
pub const NDR_FANOUT_MODE_ENV: &str = "XDR_NDR_FANOUT_MODE";
pub const NDR_DATA_DIR_ENV: &str = "XDR_NDR_DATA_DIR";
pub const NDR_PCAP_DIR_ENV: &str = "XDR_NDR_PCAP_DIR";
pub const NDR_PCAP_MAX_BYTES_ENV: &str = "XDR_NDR_PCAP_MAX_BYTES";
pub const NDR_PCAP_PER_FLOW_MAX_BYTES_ENV: &str = "XDR_NDR_PCAP_PER_FLOW_MAX_BYTES";
pub const NDR_EXTRACTED_DIR_ENV: &str = "XDR_NDR_EXTRACTED_DIR";
pub const NDR_EXTRACTED_MAX_BYTES_ENV: &str = "XDR_NDR_EXTRACTED_MAX_BYTES";
pub const NDR_STATIC_POLICY_PATH_ENV: &str = "XDR_NDR_STATIC_POLICY_PATH";
pub const ALLOW_INSECURE_ARTIFACT_HTTP_ENV: &str = "XDR_ALLOW_INSECURE_ARTIFACT_HTTP";

/// Default local PCAP ring disk cap (256 MiB).
pub const DEFAULT_PCAP_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// Default per-flow PCAP capture budget (4 MiB) to prevent elephant flows from flushing the ring.
pub const DEFAULT_PCAP_PER_FLOW_MAX_BYTES: u64 = 4 * 1024 * 1024;
/// Default carved-file vault disk cap (128 MiB).
pub const DEFAULT_EXTRACTED_MAX_BYTES: u64 = 128 * 1024 * 1024;
/// Default local event spool disk cap (256 MiB).
pub const DEFAULT_SPOOL_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum workers permitted for multi-worker capture dispatch.
pub const MAX_WORKERS: usize = 64;

/// Linux `AF_PACKET` fanout algorithm selection (NEVER sets `PACKET_FANOUT_FLAG_DEFRAG`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FanoutMode {
    /// `PACKET_FANOUT_HASH` (kernel flow hash without IP defragmentation).
    #[default]
    Hash,
    /// `PACKET_FANOUT_QM` (NIC symmetric RSS queue mapping without IP defragmentation).
    QueueMapping,
}

impl FanoutMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hash" => Ok(Self::Hash),
            "qm" | "queue_mapping" | "rss" => Ok(Self::QueueMapping),
            _ => Err(format!(
                "{NDR_FANOUT_MODE_ENV} only supports `hash` or `qm`, got {raw:?}"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hash => "hash",
            Self::QueueMapping => "qm",
        }
    }
}

/// Complete runtime configuration for `xdr-ndr-sensor`.
#[derive(Debug, Clone)]
pub struct SensorConfig {
    pub upstream_mode: UpstreamMode,
    pub control_mode: ControlMode,
    pub data_sink: DataSinkKind,
    pub otlp_endpoint: Option<String>,
    pub control_endpoint: Option<String>,
    pub jsonl_path: Option<String>,
    pub data_dir: PathBuf,
    pub spool_dir: PathBuf,
    pub spool_max_bytes: u64,
    pub pcap_dir: PathBuf,
    pub pcap_max_bytes: u64,
    pub pcap_per_flow_max_bytes: u64,
    pub extracted_dir: PathBuf,
    pub extracted_max_bytes: u64,
    pub staging_dir: PathBuf,
    pub policy_dsse_path: PathBuf,
    pub static_policy_path: Option<PathBuf>,
    pub iface: Option<String>,
    pub workers: usize,
    pub promisc: bool,
    pub fanout_group: u16,
    pub fanout_mode: FanoutMode,
    pub community_id_seed: u16,
    pub keepalive_interval_secs: u64,
    pub self_audit_interval_secs: u64,
    pub allow_insecure_artifact_http: bool,
    /// Optional explicit probe group from `XDR_GROUP` (defaults to `None`; effective group
    /// falls back to [`xdr_proto::DEFAULT_GROUP`] via [`Self::effective_group`]).
    pub group: Option<String>,
}

impl SensorConfig {
    /// Builds a configuration rooted at `data_dir` with sensible defaults for tests and offline use.
    pub fn for_data_dir(data_dir: PathBuf) -> Self {
        Self {
            upstream_mode: UpstreamMode::Direct,
            control_mode: ControlMode::Static,
            data_sink: DataSinkKind::Jsonl,
            otlp_endpoint: None,
            control_endpoint: None,
            jsonl_path: Some(
                data_dir
                    .join("events.ocsf.jsonl")
                    .to_string_lossy()
                    .into_owned(),
            ),
            spool_dir: data_dir.join("spool"),
            spool_max_bytes: 16 * 1024 * 1024,
            pcap_dir: data_dir.join("pcap-ring"),
            pcap_max_bytes: DEFAULT_PCAP_MAX_BYTES,
            pcap_per_flow_max_bytes: DEFAULT_PCAP_PER_FLOW_MAX_BYTES,
            extracted_dir: data_dir.join("carved"),
            extracted_max_bytes: DEFAULT_EXTRACTED_MAX_BYTES,
            staging_dir: data_dir.join("staging"),
            policy_dsse_path: data_dir.join("network-policy.dsse.json"),
            static_policy_path: None,
            iface: None,
            workers: 1,
            promisc: true,
            fanout_group: 42,
            fanout_mode: FanoutMode::Hash,
            community_id_seed: 0,
            keepalive_interval_secs: xdr_proto::DEFAULT_KEEPALIVE_INTERVAL_SECS,
            self_audit_interval_secs: 60,
            allow_insecure_artifact_http: false,
            group: None,
            data_dir,
        }
    }

    /// Returns the effective probe group (`XDR_GROUP` when explicitly configured,
    /// otherwise [`xdr_proto::DEFAULT_GROUP`] = `"default"`).
    #[must_use]
    pub fn effective_group(&self) -> &str {
        self.group.as_deref().unwrap_or(xdr_proto::DEFAULT_GROUP)
    }

    /// Parses sensor configuration from `XDR_*` environment variables with fail-closed validation.
    pub fn from_env() -> Result<Self, String> {
        let upstream_mode = UpstreamMode::from_env()?;
        let control_mode = ControlMode::from_env()?;
        let data_sink = DataSinkKind::from_env(control_mode)?;
        let otlp_endpoint = otlp_endpoint_from_env();
        let control_endpoint = control_endpoint_from_env();
        let keepalive_interval_secs = keepalive_interval_secs_from_env()?;
        let community_id_seed = try_community_id_seed_from_env()?;
        let group = group_from_env()?;

        let data_dir = std::env::var_os(NDR_DATA_DIR_ENV)
            .filter(|v| !v.is_empty())
            .or_else(|| std::env::var_os("XDR_STATE_DIR").filter(|v| !v.is_empty()))
            .map(PathBuf::from)
            .unwrap_or_else(default_data_dir);

        let spool_dir = data_dir.join("spool");
        let spool_max_bytes = parse_env_u64("XDR_SPOOL_MAX_BYTES", DEFAULT_SPOOL_MAX_BYTES)?;

        let pcap_dir = std::env::var_os(NDR_PCAP_DIR_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("pcap-ring"));
        let pcap_max_bytes = parse_env_u64(NDR_PCAP_MAX_BYTES_ENV, DEFAULT_PCAP_MAX_BYTES)?;
        let pcap_per_flow_max_bytes = parse_env_u64(
            NDR_PCAP_PER_FLOW_MAX_BYTES_ENV,
            DEFAULT_PCAP_PER_FLOW_MAX_BYTES,
        )?;

        let extracted_dir = std::env::var_os(NDR_EXTRACTED_DIR_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("carved"));
        let extracted_max_bytes =
            parse_env_u64(NDR_EXTRACTED_MAX_BYTES_ENV, DEFAULT_EXTRACTED_MAX_BYTES)?;

        let staging_dir = data_dir.join("staging");
        let policy_dsse_path = data_dir.join("network-policy.dsse.json");

        let static_policy_path = std::env::var_os(NDR_STATIC_POLICY_PATH_ENV)
            .filter(|v| !v.is_empty())
            .or_else(|| {
                std::env::var_os(xdr_proto::STATIC_POLICY_PATH_ENV).filter(|v| !v.is_empty())
            })
            .map(PathBuf::from);

        let jsonl_path = std::env::var(xdr_proto::JSONL_PATH_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                Some(
                    data_dir
                        .join("events.ocsf.jsonl")
                        .to_string_lossy()
                        .into_owned(),
                )
            });

        let iface = std::env::var(NDR_IFACE_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let workers = match std::env::var(NDR_WORKERS_ENV) {
            Ok(raw) if !raw.trim().is_empty() => {
                let n: usize = raw
                    .trim()
                    .parse()
                    .map_err(|_| format!("invalid {NDR_WORKERS_ENV} value {raw:?}"))?;
                if n == 0 || n > MAX_WORKERS {
                    return Err(format!(
                        "{NDR_WORKERS_ENV} must be in 1..={MAX_WORKERS}, got {n}"
                    ));
                }
                n
            }
            _ => 1,
        };

        let promisc = match std::env::var(NDR_PROMISC_ENV) {
            Ok(raw) if !raw.trim().is_empty() => match raw.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" => true,
                "0" | "false" | "no" => false,
                _ => {
                    return Err(format!("invalid {NDR_PROMISC_ENV} boolean value {raw:?}"));
                }
            },
            _ => true,
        };

        let fanout_group = match std::env::var(NDR_FANOUT_GROUP_ENV) {
            Ok(raw) if !raw.trim().is_empty() => raw
                .trim()
                .parse::<u16>()
                .map_err(|_| format!("invalid {NDR_FANOUT_GROUP_ENV} u16 value {raw:?}"))?,
            _ => 42,
        };

        let fanout_mode = match std::env::var(NDR_FANOUT_MODE_ENV) {
            Ok(raw) if !raw.trim().is_empty() => FanoutMode::parse(&raw)?,
            _ => FanoutMode::Hash,
        };

        let allow_insecure_artifact_http = std::env::var(ALLOW_INSECURE_ARTIFACT_HTTP_ENV)
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE"));

        Ok(Self {
            upstream_mode,
            control_mode,
            data_sink,
            otlp_endpoint,
            control_endpoint,
            jsonl_path,
            data_dir,
            spool_dir,
            spool_max_bytes,
            pcap_dir,
            pcap_max_bytes,
            pcap_per_flow_max_bytes,
            extracted_dir,
            extracted_max_bytes,
            staging_dir,
            policy_dsse_path,
            static_policy_path,
            iface,
            workers,
            promisc,
            fanout_group,
            fanout_mode,
            community_id_seed,
            keepalive_interval_secs,
            self_audit_interval_secs: 60,
            allow_insecure_artifact_http,
            group,
        })
    }

    /// Recomputes derived paths when `data_dir` is overridden (e.g. via CLI `--data-dir`).
    pub fn set_data_dir(&mut self, data_dir: PathBuf) {
        self.spool_dir = data_dir.join("spool");
        self.pcap_dir = data_dir.join("pcap-ring");
        self.extracted_dir = data_dir.join("carved");
        self.staging_dir = data_dir.join("staging");
        self.policy_dsse_path = data_dir.join("network-policy.dsse.json");
        self.data_dir = data_dir;
    }
}

fn default_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into()))
            .join("XDR")
            .join("ndr-sensor")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/var/lib/xdr/ndr-sensor")
    }
}

fn parse_env_u64(name: &str, default: u64) -> Result<u64, String> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("invalid {name} u64 value {raw:?}")),
        _ => Ok(default),
    }
}

/// Built-in baseline network detection policy used on clean startup and as
/// fail-safe fallback when persisted `network-policy.dsse.json` fails boot-time
/// DSSE integrity verification (so the sensor never goes blind).
pub fn default_baseline_policy(community_id_seed: u16) -> NetSecPolicy {
    NetSecPolicy {
        policy_version: 1,
        mode: PassiveMode::Alerting,
        community_id_seed,
        rules: vec![
            DpiRule {
                id: "builtin.http.sqli_union".into(),
                title: "HTTP SQL Injection (UNION SELECT / Boolean Tautology)".into(),
                ioa_id: "IOA-NET-HTTP-SQLI-01".into(),
                severity: 5,
                protocol: Some(AppProtocol::Http),
                anchors: vec!["select".into()],
                regex: Some(
                    r"[Uu][Nn][Ii][Oo][Nn]([ \t]|%20|\+)+([Aa][Ll][Ll]([ \t]|%20|\+)+)?[Ss][Ee][Ll][Ee][Cc][Tt]"
                        .into(),
                ),
                field_predicates: vec![],
                bytecode: vec![],
            },
            DpiRule {
                id: "builtin.http.sqli_tautology".into(),
                title: "HTTP SQL Injection Boolean Tautology / Stacked Query".into(),
                ioa_id: "IOA-NET-HTTP-SQLI-02".into(),
                severity: 4,
                protocol: Some(AppProtocol::Http),
                anchors: vec!["or".into()],
                regex: Some(
                    r"('|%27)([ \t]|%20|\+)*[Oo][Rr]([ \t]|%20|\+)*('|%27)?1('|%27)?=('|%27)?1"
                        .into(),
                ),
                field_predicates: vec![],
                bytecode: vec![],
            },
            DpiRule {
                id: "builtin.http.rce_command_injection".into(),
                title: "HTTP Remote Command Execution / Shell Injection".into(),
                ioa_id: "IOA-NET-HTTP-RCE-01".into(),
                severity: 5,
                protocol: Some(AppProtocol::Http),
                anchors: vec!["cmd=".into()],
                regex: Some(
                    r"[Cc][Mm][Dd]=[^& \t\r\n]*(/bin/(sh|bash)|whoami|cat([ \t]|%20|\+)+/etc/passwd|curl([ \t]|%20|\+)+http|wget([ \t]|%20|\+)+http)"
                        .into(),
                ),
                field_predicates: vec![],
                bytecode: vec![],
            },
            DpiRule {
                id: "builtin.http.rce_jndi_lookup".into(),
                title: "HTTP JNDI Injection / Log4Shell Exploit Attempt".into(),
                ioa_id: "IOA-NET-HTTP-RCE-02".into(),
                severity: 5,
                protocol: Some(AppProtocol::Http),
                anchors: vec!["${jndi:".into()],
                regex: Some(r"\$\{[Jj][Nn][Dd][Ii]:(ldap|ldaps|rmi|dns|iiop)://".into()),
                field_predicates: vec![],
                bytecode: vec![],
            },
            DpiRule {
                id: "builtin.http.path_traversal".into(),
                title: "HTTP Directory Traversal to Sensitive System File".into(),
                ioa_id: "IOA-NET-HTTP-LFI-01".into(),
                severity: 4,
                protocol: Some(AppProtocol::Http),
                anchors: vec!["/etc/passwd".into()],
                regex: None,
                field_predicates: vec![FieldPredicate {
                    field: "http.uri".into(),
                    op: FieldMatchOp::ContainsIgnoreCase,
                    value: "..".into(),
                }],
                bytecode: vec![],
            },
        ],
        ..NetSecPolicy::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sensor_config_effective_group_defaults_to_default_and_honors_explicit_value() {
        let mut cfg = SensorConfig::for_data_dir(PathBuf::from("/tmp/xdr-ndr-group-test"));
        assert!(cfg.group.is_none());
        assert_eq!(cfg.effective_group(), xdr_proto::DEFAULT_GROUP);
        assert_eq!(cfg.effective_group(), "default");

        cfg.group = Some("dmz-net".to_string());
        assert_eq!(cfg.effective_group(), "dmz-net");
    }
}
