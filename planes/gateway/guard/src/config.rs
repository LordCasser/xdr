//! Configuration parsing, fail-closed `XDR_*` environment validation, CLI flags,
//! and shared `xdr-appsec-ffi::RaspConfig` construction.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use xdr_appsec_engine::{AppProtectionMode, AppSecPolicy};
use xdr_appsec_ffi::{RaspConfig, RaspRuntime};
use xdr_proto::topology::{control_endpoint_from_env, mtls_paths_from_env, otlp_endpoint_from_env};
use xdr_proto::{
    ControlMode, DataSinkKind, RootTrust, TRUSTED_PROXIES_ENV, TrustState, TrustedProxyExtractor,
    UpstreamMode, group_from_env, keepalive_interval_secs_from_env, resolve_effective_hostname,
};

pub const DEFAULT_LISTEN_ADDR: &str = "0.0.0.0:8080";
pub const DEFAULT_UPSTREAM_ADDR: &str = "127.0.0.1:18080";
pub const DEFAULT_SERVICE_NAME: &str = "xdr-gateway";
pub const DEFAULT_MAX_CONNS: usize = 1024;
pub const DEFAULT_MAX_INSPECT_BODY_BYTES: usize = 256 * 1024;
pub const DEFAULT_MAX_INSPECT_PACKET_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_IO_TIMEOUT_SECS: u64 = 30;

/// Supported wire-protocol proxy modes for `xdr-gateway-guard`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GuardMode {
    #[default]
    Http,
    FastCgi,
    MySql,
}

impl GuardMode {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "http" => Ok(Self::Http),
            "fastcgi" => Ok(Self::FastCgi),
            "mysql" | "mariadb" => Ok(Self::MySql),
            other => Err(format!(
                "unsupported guard mode {other:?} (expected http, fastcgi, or mysql)"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::FastCgi => "fastcgi",
            Self::MySql => "mysql",
        }
    }

    pub const fn runtime_kind(self) -> &'static str {
        match self {
            Self::Http => "gateway-http",
            Self::FastCgi => "gateway-fastcgi",
            Self::MySql => "gateway-mysql",
        }
    }
}

/// Complete validated configuration for `xdr-gateway-guard`.
#[derive(Clone, Debug)]
pub struct GuardConfig {
    pub mode: GuardMode,
    pub listen_addr: String,
    pub upstream_addr: String,
    pub service_name: String,
    pub service_version: String,
    pub group: Option<String>,
    pub hostname: String,
    pub k8s_namespace: String,
    pub k8s_pod_name: String,
    pub k8s_pod_uid: String,
    pub workload_name: String,
    pub state_dir: String,
    pub max_conns: usize,
    pub max_inspect_body_bytes: usize,
    pub max_inspect_packet_bytes: usize,
    pub io_timeout: Duration,
    pub upstream_mode: UpstreamMode,
    pub control_mode: ControlMode,
    pub data_sink: DataSinkKind,
    pub control_endpoint: Option<String>,
    pub otlp_endpoint: Option<String>,
    pub jsonl_path: String,
    pub static_policy_dsse_path: String,
    pub trust_state_json: String,
    pub tls_ca_path: String,
    pub tls_cert_path: String,
    pub tls_key_path: String,
    pub keepalive_interval_secs: u64,
    pub initial_policy_mode: Option<AppProtectionMode>,
    pub trusted_proxies_raw: String,
    pub trusted_proxies: TrustedProxyExtractor,
}

impl GuardConfig {
    /// Parses configuration from `XDR_*` environment variables and CLI arguments (fail-closed).
    pub fn from_env_and_args(args: &[String]) -> Result<Self, String> {
        let mode_env = env_trimmed("XDR_GUARD_MODE");
        let mut mode = match mode_env.as_deref() {
            Some(v) => GuardMode::parse(v)?,
            None => GuardMode::Http,
        };

        let mut listen_addr = normalize_listen_addr(
            &env_trimmed("XDR_LISTEN_ADDR").unwrap_or_else(|| DEFAULT_LISTEN_ADDR.to_string()),
        );
        let mut upstream_addr = normalize_upstream_addr(
            &env_trimmed("XDR_UPSTREAM_ADDR").unwrap_or_else(|| DEFAULT_UPSTREAM_ADDR.to_string()),
        )?;

        let mut service_name =
            env_trimmed("XDR_SERVICE_NAME").unwrap_or_else(|| DEFAULT_SERVICE_NAME.to_string());
        let service_version = env_trimmed("XDR_SERVICE_VERSION")
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
        let hostname = resolve_effective_hostname(None);
        let mut k8s_namespace = env_trimmed("XDR_K8S_NAMESPACE").unwrap_or_default();
        let mut k8s_pod_name = env_trimmed("XDR_K8S_POD_NAME").unwrap_or_default();
        let mut k8s_pod_uid = env_trimmed("XDR_K8S_POD_UID").unwrap_or_default();
        let mut workload_name = env_trimmed("XDR_WORKLOAD_NAME").unwrap_or_default();
        let mut state_dir = env_trimmed("XDR_STATE_DIR").unwrap_or_else(default_state_dir);

        let mut max_conns = parse_env_positive_usize("XDR_GATEWAY_MAX_CONNS", DEFAULT_MAX_CONNS)?;
        let mut max_inspect_body_bytes = parse_env_positive_usize(
            "XDR_GATEWAY_MAX_INSPECT_BODY_BYTES",
            DEFAULT_MAX_INSPECT_BODY_BYTES,
        )?;
        let mut max_inspect_packet_bytes = parse_env_positive_usize(
            "XDR_GATEWAY_MAX_INSPECT_PACKET_BYTES",
            DEFAULT_MAX_INSPECT_PACKET_BYTES,
        )?;
        let mut io_timeout_secs =
            parse_env_positive_u64("XDR_GATEWAY_IO_TIMEOUT_SECS", DEFAULT_IO_TIMEOUT_SECS)?;

        let upstream_mode = UpstreamMode::from_env()?;
        let control_mode = ControlMode::from_env()?;
        let data_sink = DataSinkKind::from_env(control_mode)?;
        let control_endpoint = control_endpoint_from_env();
        let otlp_endpoint = otlp_endpoint_from_env();
        let jsonl_path = env_trimmed(xdr_proto::JSONL_PATH_ENV).unwrap_or_default();
        let static_policy_dsse_path = env_trimmed("XDR_APP_POLICY_PATH")
            .or_else(|| env_trimmed(xdr_proto::STATIC_POLICY_PATH_ENV))
            .unwrap_or_default();

        let trust_state_json = load_trust_state_from_env()?;
        let (ca_opt, cert_opt, key_opt) = mtls_paths_from_env();
        let tls_ca_path = path_opt_to_string(ca_opt);
        let tls_cert_path = path_opt_to_string(cert_opt);
        let tls_key_path = path_opt_to_string(key_opt);

        let keepalive_interval_secs = keepalive_interval_secs_from_env()?;
        let group = group_from_env()?;
        let (trusted_proxies_raw, trusted_proxies) =
            parse_trusted_proxies_env_result(std::env::var(TRUSTED_PROXIES_ENV))?;
        let initial_policy_mode = match env_trimmed("XDR_POLICY_MODE").as_deref() {
            Some(v) => Some(parse_policy_mode(v)?),
            None => None,
        };

        let mut i = 0usize;
        while i < args.len() {
            let flag = args[i].as_str();
            let (name, inline_val) = match flag.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (flag, None),
            };
            let take_val = |idx: &mut usize,
                            inline: Option<&str>,
                            flag_name: &str|
             -> Result<String, String> {
                if let Some(v) = inline {
                    Ok(v.to_string())
                } else {
                    *idx += 1;
                    args.get(*idx)
                        .cloned()
                        .ok_or_else(|| format!("{flag_name} requires a value"))
                }
            };

            match name {
                "--mode" => {
                    let val = take_val(&mut i, inline_val, "--mode")?;
                    mode = GuardMode::parse(&val)?;
                }
                "--listen" => {
                    let val = take_val(&mut i, inline_val, "--listen")?;
                    listen_addr = normalize_listen_addr(&val);
                }
                "--upstream" => {
                    let val = take_val(&mut i, inline_val, "--upstream")?;
                    upstream_addr = normalize_upstream_addr(&val)?;
                }
                "--service" => {
                    service_name = take_val(&mut i, inline_val, "--service")?
                        .trim()
                        .to_string();
                }
                "--namespace" => {
                    k8s_namespace = take_val(&mut i, inline_val, "--namespace")?
                        .trim()
                        .to_string();
                }
                "--pod" => {
                    k8s_pod_name = take_val(&mut i, inline_val, "--pod")?.trim().to_string();
                }
                "--pod-uid" => {
                    k8s_pod_uid = take_val(&mut i, inline_val, "--pod-uid")?
                        .trim()
                        .to_string();
                }
                "--workload" => {
                    workload_name = take_val(&mut i, inline_val, "--workload")?
                        .trim()
                        .to_string();
                }
                "--state-dir" => {
                    state_dir = take_val(&mut i, inline_val, "--state-dir")?
                        .trim()
                        .to_string();
                }
                "--max-conns" => {
                    let val = take_val(&mut i, inline_val, "--max-conns")?;
                    max_conns = parse_positive_usize("--max-conns", &val)?;
                }
                "--max-inspect-body-bytes" => {
                    let val = take_val(&mut i, inline_val, "--max-inspect-body-bytes")?;
                    max_inspect_body_bytes =
                        parse_positive_usize("--max-inspect-body-bytes", &val)?;
                }
                "--max-inspect-packet-bytes" => {
                    let val = take_val(&mut i, inline_val, "--max-inspect-packet-bytes")?;
                    max_inspect_packet_bytes =
                        parse_positive_usize("--max-inspect-packet-bytes", &val)?;
                }
                "--io-timeout-secs" => {
                    let val = take_val(&mut i, inline_val, "--io-timeout-secs")?;
                    io_timeout_secs = parse_positive_u64("--io-timeout-secs", &val)?;
                }
                other => return Err(format!("unknown CLI flag {other:?}")),
            }
            i += 1;
        }

        if service_name.is_empty() {
            service_name = DEFAULT_SERVICE_NAME.to_string();
        }
        if workload_name.is_empty() {
            workload_name = match service_name.split_once('/') {
                Some((_, after)) if !after.is_empty() => after.to_string(),
                _ => service_name.clone(),
            };
        }

        Ok(Self {
            mode,
            listen_addr,
            upstream_addr,
            service_name,
            service_version,
            group,
            hostname,
            k8s_namespace,
            k8s_pod_name,
            k8s_pod_uid,
            workload_name,
            state_dir,
            max_conns,
            max_inspect_body_bytes,
            max_inspect_packet_bytes,
            io_timeout: Duration::from_secs(io_timeout_secs),
            upstream_mode,
            control_mode,
            data_sink,
            control_endpoint,
            otlp_endpoint,
            jsonl_path,
            static_policy_dsse_path,
            trust_state_json,
            tls_ca_path,
            tls_cert_path,
            tls_key_path,
            keepalive_interval_secs,
            initial_policy_mode,
            trusted_proxies_raw,
            trusted_proxies,
        })
    }

    /// Builds a clean standalone config suitable for in-process integration tests.
    pub fn standalone(
        mode: GuardMode,
        listen_addr: impl Into<String>,
        upstream_addr: impl Into<String>,
    ) -> Self {
        Self {
            mode,
            listen_addr: listen_addr.into(),
            upstream_addr: upstream_addr.into(),
            service_name: DEFAULT_SERVICE_NAME.to_string(),
            service_version: env!("CARGO_PKG_VERSION").to_string(),
            group: None,
            hostname: "localhost".to_string(),
            k8s_namespace: String::new(),
            k8s_pod_name: String::new(),
            k8s_pod_uid: String::new(),
            workload_name: DEFAULT_SERVICE_NAME.to_string(),
            state_dir: String::new(),
            max_conns: DEFAULT_MAX_CONNS,
            max_inspect_body_bytes: DEFAULT_MAX_INSPECT_BODY_BYTES,
            max_inspect_packet_bytes: DEFAULT_MAX_INSPECT_PACKET_BYTES,
            io_timeout: Duration::from_secs(DEFAULT_IO_TIMEOUT_SECS),
            upstream_mode: UpstreamMode::Direct,
            control_mode: ControlMode::Static,
            data_sink: DataSinkKind::Jsonl,
            control_endpoint: None,
            otlp_endpoint: None,
            jsonl_path: String::new(),
            static_policy_dsse_path: String::new(),
            trust_state_json: String::new(),
            tls_ca_path: String::new(),
            tls_cert_path: String::new(),
            tls_key_path: String::new(),
            keepalive_interval_secs: xdr_proto::DEFAULT_KEEPALIVE_INTERVAL_SECS,
            initial_policy_mode: None,
            trusted_proxies_raw: String::new(),
            trusted_proxies: TrustedProxyExtractor::default(),
        }
    }

    /// Converts this gateway config into the shared Tier 1 [`RaspConfig`].
    pub fn to_rasp_config(&self) -> Result<RaspConfig, String> {
        let mut labels = BTreeMap::new();
        if !self.k8s_namespace.is_empty() {
            labels.insert("k8s.namespace.name".to_string(), self.k8s_namespace.clone());
        }
        if !self.k8s_pod_name.is_empty() {
            labels.insert("k8s.pod.name".to_string(), self.k8s_pod_name.clone());
        }
        if !self.k8s_pod_uid.is_empty() {
            labels.insert("k8s.pod.uid".to_string(), self.k8s_pod_uid.clone());
        }
        if !self.workload_name.is_empty() {
            labels.insert("workload_name".to_string(), self.workload_name.clone());
        }
        if let Some(ref g) = self.group {
            labels.insert("group".to_string(), g.clone());
        }

        let (allow_unsigned_local_policy, initial_policy_json) = match self.initial_policy_mode {
            Some(mode) => {
                let mut pol = AppSecPolicy::default_compatible();
                pol.mode = mode;
                let json = serde_json::to_string(&pol)
                    .map_err(|e| format!("serialize initial policy failed: {e}"))?;
                (true, json)
            }
            None => (false, String::new()),
        };

        Ok(RaspConfig {
            agent_id: String::new(),
            service_name: self.service_name.clone(),
            service_version: self.service_version.clone(),
            runtime_kind: self.mode.runtime_kind().to_string(),
            runtime_version: env!("CARGO_PKG_VERSION").to_string(),
            hostname: self.hostname.clone(),
            upstream_mode: self.upstream_mode.as_str().to_string(),
            control_mode: self.control_mode.as_str().to_string(),
            control_endpoint: self.control_endpoint.clone().unwrap_or_default(),
            data_sink: self.data_sink.as_str().to_string(),
            otlp_endpoint: self.otlp_endpoint.clone().unwrap_or_default(),
            jsonl_path: self.jsonl_path.clone(),
            state_dir: self.state_dir.clone(),
            static_policy_dsse_path: self.static_policy_dsse_path.clone(),
            trust_state_json: self.trust_state_json.clone(),
            initial_policy_json,
            allow_unsigned_local_policy,
            dump_dir: String::new(),
            tls_ca_cert_pem: self.tls_ca_path.clone(),
            tls_client_cert_pem: self.tls_cert_path.clone(),
            tls_client_key_pem: self.tls_key_path.clone(),
            flush_interval_ms: 250,
            poll_interval_ms: 1000,
            keepalive_interval_secs: self.keepalive_interval_secs,
            trusted_proxies: self.trusted_proxies_raw.clone(),
            labels,
        })
    }

    /// Initializes the shared zero-trust [`RaspRuntime`] backed by Tier 1 `xdr-appsec-ffi`.
    pub fn build_runtime(&self) -> Result<std::sync::Arc<RaspRuntime>, String> {
        let rasp_cfg = self.to_rasp_config()?;
        RaspRuntime::new(rasp_cfg)
    }
}

pub fn parse_policy_mode(raw: &str) -> Result<AppProtectionMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "observe_only" | "observe-only" | "observe" => Ok(AppProtectionMode::ObserveOnly),
        "compatible" => Ok(AppProtectionMode::Compatible),
        "enforcing" | "enforce" => Ok(AppProtectionMode::Enforcing),
        other => Err(format!(
            "XDR_POLICY_MODE only supports observe_only, compatible, or enforcing, got {other:?}"
        )),
    }
}

pub fn normalize_listen_addr(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(port) = trimmed.strip_prefix(':') {
        format!("0.0.0.0:{port}")
    } else {
        trimmed.to_string()
    }
}

pub fn normalize_upstream_addr(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("upstream address must not be empty".to_string());
    }
    if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        return Err(
            "upstream TLS termination is not supported in this gateway build; configure local plaintext sidecar upstream"
                .to_string(),
        );
    }
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        let uri: http::Uri = trimmed
            .parse()
            .map_err(|_| format!("invalid upstream URL {raw:?}"))?;
        let authority = uri
            .authority()
            .ok_or_else(|| format!("invalid upstream URL {raw:?}"))?;
        let host = authority.host();
        if host.is_empty() {
            return Err(format!("invalid upstream URL {raw:?}"));
        }
        let port = authority.port_u16().unwrap_or(80);
        return Ok(format!("{host}:{port}"));
    }
    Ok(trimmed.to_string())
}

fn load_trust_state_from_env() -> Result<String, String> {
    if let Some(raw_json) = env_trimmed(xdr_proto::ROOT_TRUST_JSON_ENV) {
        return parse_trust_state_or_root_json(&raw_json);
    }
    let path_opt = env_trimmed(xdr_proto::ROOT_TRUST_PATH_ENV)
        .or_else(|| env_trimmed("XDR_TRUST_STATE_PATH"))
        .or_else(|| env_trimmed("XDR_TRUST_STATE_FILE"));
    if let Some(path) = path_opt {
        let content = std::fs::read_to_string(&path)
            .map_err(|e| format!("failed reading trust state file {path:?}: {e}"))?;
        return parse_trust_state_or_root_json(&content);
    }
    Ok(String::new())
}

/// Accepts either a full [`TrustState`] JSON document or a standalone [`RootTrust`] JSON document,
/// validating fail-closed and returning canonical `TrustState` JSON for [`RaspConfig`].
pub fn parse_trust_state_or_root_json(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("trust state JSON must not be empty".to_string());
    }
    if let Ok(ts) = serde_json::from_str::<TrustState>(trimmed)
        && (ts.root.is_some()
            || ts.command_signer.is_some()
            || ts.policy_signer.is_some()
            || ts.release_signer.is_some())
    {
        ts.validate()?;
        return serde_json::to_string(&ts).map_err(|e| format!("serialize TrustState failed: {e}"));
    }
    if let Ok(root) = serde_json::from_str::<RootTrust>(trimmed) {
        root.validate()?;
        let ts = TrustState {
            root: Some(root),
            command_signer: None,
            policy_signer: None,
            release_signer: None,
        };
        ts.validate()?;
        return serde_json::to_string(&ts)
            .map_err(|e| format!("serialize RootTrust wrapper failed: {e}"));
    }
    Err("invalid trust JSON: expected valid TrustState or RootTrust JSON".to_string())
}

fn default_state_dir() -> String {
    #[cfg(windows)]
    {
        PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into()))
            .join("XDR")
            .join("gateway")
            .to_string_lossy()
            .into_owned()
    }
    #[cfg(not(windows))]
    {
        "/var/lib/xdr/gateway".to_string()
    }
}

fn env_trimmed(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_trusted_proxies_env_result(
    res: Result<String, std::env::VarError>,
) -> Result<(String, TrustedProxyExtractor), String> {
    match res {
        Ok(raw) => {
            let trimmed = raw.trim().to_string();
            let extractor = TrustedProxyExtractor::parse(&trimmed)?;
            Ok((trimmed, extractor))
        }
        Err(std::env::VarError::NotPresent) => {
            Ok((String::new(), TrustedProxyExtractor::default()))
        }
        Err(std::env::VarError::NotUnicode(_)) => Err(format!(
            "{TRUSTED_PROXIES_ENV} contains invalid non-UTF-8 characters"
        )),
    }
}

fn path_opt_to_string(p: Option<PathBuf>) -> String {
    p.map(|v| v.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn parse_env_positive_usize(name: &str, default: usize) -> Result<usize, String> {
    match env_trimmed(name) {
        Some(raw) => parse_positive_usize(name, &raw),
        None => Ok(default),
    }
}

fn parse_positive_usize(label: &str, raw: &str) -> Result<usize, String> {
    let v: usize = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid integer for {label}: {raw:?}"))?;
    if v == 0 {
        return Err(format!("{label} must be > 0"));
    }
    Ok(v)
}

fn parse_env_positive_u64(name: &str, default: u64) -> Result<u64, String> {
    match env_trimmed(name) {
        Some(raw) => parse_positive_u64(name, &raw),
        None => Ok(default),
    }
}

fn parse_positive_u64(label: &str, raw: &str) -> Result<u64, String> {
    let v: u64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid integer for {label}: {raw:?}"))?;
    if v == 0 {
        return Err(format!("{label} must be > 0"));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_guard_modes_and_normalizes_addrs() {
        assert_eq!(GuardMode::parse("http").unwrap(), GuardMode::Http);
        assert_eq!(GuardMode::parse("FASTCGI").unwrap(), GuardMode::FastCgi);
        assert_eq!(GuardMode::parse("mysql").unwrap(), GuardMode::MySql);
        assert!(GuardMode::parse("postgres").is_err());

        assert_eq!(normalize_listen_addr(":8080"), "0.0.0.0:8080");
        assert_eq!(normalize_listen_addr("127.0.0.1:9000"), "127.0.0.1:9000");
        assert_eq!(
            normalize_upstream_addr("http://127.0.0.1:18080/").unwrap(),
            "127.0.0.1:18080"
        );
        assert_eq!(
            normalize_upstream_addr("http://127.0.0.1/").unwrap(),
            "127.0.0.1:80"
        );
        assert_eq!(
            normalize_upstream_addr("http://[::1]/").unwrap(),
            "[::1]:80"
        );
        assert_eq!(
            normalize_upstream_addr("http://[::1]:8080/api").unwrap(),
            "[::1]:8080"
        );
        assert_eq!(
            normalize_upstream_addr("http://[2001:db8::1]").unwrap(),
            "[2001:db8::1]:80"
        );
        assert!(normalize_upstream_addr("http://[::1").is_err());
        assert!(normalize_upstream_addr("https://backend:443").is_err());
        assert!(normalize_upstream_addr("https://[::1]/").is_err());
    }

    #[test]
    fn wraps_standalone_root_trust_and_populates_rasp_labels() {
        let mut cfg = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", "127.0.0.1:18080");
        cfg.service_name = "retail/catalog".to_string();
        cfg.k8s_namespace = "prod".to_string();
        cfg.k8s_pod_name = "catalog-0".to_string();
        cfg.k8s_pod_uid = "uid-123".to_string();
        cfg.workload_name = "catalog".to_string();

        let rc = cfg.to_rasp_config().unwrap();
        assert_eq!(rc.runtime_kind, "gateway-http");
        assert_eq!(rc.service_name, "retail/catalog");
        assert_eq!(
            rc.labels.get("k8s.namespace.name").map(String::as_str),
            Some("prod")
        );
        assert_eq!(
            rc.labels.get("k8s.pod.name").map(String::as_str),
            Some("catalog-0")
        );
        assert_eq!(
            rc.labels.get("k8s.pod.uid").map(String::as_str),
            Some("uid-123")
        );
        assert_eq!(
            rc.labels.get("workload_name").map(String::as_str),
            Some("catalog")
        );
        assert!(!rc.labels.contains_key("group"));
        assert!(rc.trusted_proxies.is_empty());
    }

    #[test]
    fn propagates_group_and_trusted_proxies_raw_and_fails_closed() {
        let mut cfg = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", "127.0.0.1:18080");
        cfg.service_name = "crm/espocrm".to_string();
        cfg.group = Some("dmz-web".to_string());
        cfg.trusted_proxies_raw = "127.0.0.1/32,10.0.0.0/8".to_string();
        cfg.trusted_proxies = TrustedProxyExtractor::parse(&cfg.trusted_proxies_raw).unwrap();

        let mut rc = cfg.to_rasp_config().unwrap();
        assert_eq!(rc.labels.get("group").map(String::as_str), Some("dmz-web"));
        assert_eq!(rc.trusted_proxies, "127.0.0.1/32,10.0.0.0/8");

        rc.data_sink = "none".to_string();
        let rt = RaspRuntime::new(rc).unwrap();
        assert_eq!(rt.effective_group(), "dmz-web");

        // Invalid group names fail closed both in xdr-proto and RaspRuntime initialization.
        for bad in ["fleet", "dmz*web", "group:a", " padded ", "bad\ngroup"] {
            assert!(
                xdr_proto::parse_group_name(bad).is_err(),
                "expected parse_group_name to reject {bad:?}"
            );
            let mut bad_cfg =
                GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", "127.0.0.1:18080");
            bad_cfg.group = Some(bad.to_string());
            let mut bad_rc = bad_cfg.to_rasp_config().unwrap();
            bad_rc.data_sink = "none".to_string();
            assert!(
                RaspRuntime::new(bad_rc).is_err(),
                "expected RaspRuntime::new to reject invalid group {bad:?}"
            );
        }

        // parse_trusted_proxies_env_result retains trimmed raw CSV and fails closed on invalid/non-UTF-8.
        let (raw_none, ext_none) =
            parse_trusted_proxies_env_result(Err(std::env::VarError::NotPresent)).unwrap();
        assert!(raw_none.is_empty());
        assert!(ext_none.is_empty());

        let (raw_ok, ext_ok) =
            parse_trusted_proxies_env_result(Ok(" 127.0.0.1/32, 10.0.0.0/8 ".to_string())).unwrap();
        assert_eq!(raw_ok, "127.0.0.1/32, 10.0.0.0/8");
        assert!(!ext_ok.is_empty());
        assert!(ext_ok.is_trusted("10.1.2.3".parse().unwrap()));

        assert!(
            parse_trusted_proxies_env_result(Ok("not-a-cidr".to_string())).is_err(),
            "malformed CIDR must fail closed"
        );
        assert!(
            parse_trusted_proxies_env_result(Err(std::env::VarError::NotUnicode(
                std::ffi::OsString::from("bad")
            )))
            .is_err(),
            "non-UTF-8 XDR_TRUSTED_PROXIES must fail closed"
        );
    }
}
