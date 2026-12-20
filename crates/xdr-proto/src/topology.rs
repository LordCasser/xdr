//! 探针上行连接拓扑模式、标准数据面出口与开放控制面运行模式解析。
//!
//! 将数据面出口（`XDR_DATA_SINK`）与控制面入口（`XDR_CONTROL_MODE`）彻底正交解耦：
//! - 上行拓扑：`XDR_UPSTREAM_MODE = direct | master`（默认 `direct`）；
//! - 数据面出口：`XDR_DATA_SINK = otlp-grpc | otlp-http | jsonl`；
//! - 控制面模式：`XDR_CONTROL_MODE = grpc | https-json | static`（默认 `grpc`）；
//! - 任何显式传入的非法枚举值均在启动阶段 fail-closed 报错拒绝，绝不静默回退。

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// 通用上游服务端 / Master 节点默认地址环境变量名
pub const SERVER_ENV: &str = "XDR_SERVER";

/// 探针上行连接拓扑模式环境变量名（支持 `direct` / `master`，未设置时默认 `direct`）
pub const UPSTREAM_MODE_ENV: &str = "XDR_UPSTREAM_MODE";

/// 独立 OTLP 数据面接收端地址环境变量名（未设置时回退 `XDR_SERVER`）
pub const OTLP_ENDPOINT_ENV: &str = "XDR_OTLP_ENDPOINT";

/// 独立控制面地址环境变量名（未设置时回退 `XDR_SERVER`）
pub const CONTROL_ENDPOINT_ENV: &str = "XDR_CONTROL_ENDPOINT";

/// 数据面导出协议选择（`otlp-grpc` / `otlp-http` / `jsonl`）
pub const DATA_SINK_ENV: &str = "XDR_DATA_SINK";

/// 控制面接入模式选择（`grpc` / `https-json` / `static`）
pub const CONTROL_MODE_ENV: &str = "XDR_CONTROL_MODE";

/// `jsonl` 数据面导出文件路径环境变量名（`-` 或未设置时按调用方约定输出至 stdout 或默认文件）
pub const JSONL_PATH_ENV: &str = "XDR_JSONL_PATH";

/// 离线冷恢复根信任配置 JSON 字符串环境变量名
pub const ROOT_TRUST_JSON_ENV: &str = "XDR_ROOT_TRUST_JSON";

/// 离线冷恢复根信任配置 JSON 文件路径环境变量名
pub const ROOT_TRUST_PATH_ENV: &str = "XDR_ROOT_TRUST_PATH";

/// `static` 控制面本地静态采集配置文件路径环境变量名
pub const STATIC_CONFIG_PATH_ENV: &str = "XDR_STATIC_CONFIG_PATH";

/// `static` 控制面本地静态内核 LSM 策略文件路径环境变量名
pub const STATIC_POLICY_PATH_ENV: &str = "XDR_STATIC_POLICY_PATH";

/// 严格 mTLS 证书三件套环境变量名（必须全部配置或全部不配置）
pub const CA_ENV: &str = "XDR_CA";
pub const CERT_ENV: &str = "XDR_CERT";
pub const KEY_ENV: &str = "XDR_KEY";

/// 级联看门狗零事件定时保活周期环境变量名（秒，默认 1800 = 30 分钟）
pub const KEEPALIVE_INTERVAL_SECS_ENV: &str = "XDR_KEEPALIVE_INTERVAL_SECS";

/// 默认零事件定时保活周期（30 分钟）
pub const DEFAULT_KEEPALIVE_INTERVAL_SECS: u64 = 1800;

/// Corelight Community ID v1 种子环境变量名（默认 0）
pub const COMMUNITY_ID_SEED_ENV: &str = "XDR_COMMUNITY_ID_SEED";

/// 从环境变量解析保活周期（秒）；未设置时返回 `DEFAULT_KEEPALIVE_INTERVAL_SECS`（1800s），非法或 0 值返回错误。
pub fn keepalive_interval_secs_from_env() -> Result<u64, String> {
    match std::env::var(KEEPALIVE_INTERVAL_SECS_ENV) {
        Ok(raw) => parse_keepalive_interval_secs(&raw),
        Err(std::env::VarError::NotPresent) => Ok(DEFAULT_KEEPALIVE_INTERVAL_SECS),
        Err(_) => Err(format!(
            "{KEEPALIVE_INTERVAL_SECS_ENV} 包含非法非 UTF-8 字符"
        )),
    }
}

/// 校验保活周期字符串（允许 `1..=86400` 秒）。
pub fn parse_keepalive_interval_secs(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_KEEPALIVE_INTERVAL_SECS);
    }
    let secs: u64 = trimmed
        .parse()
        .map_err(|_| format!("非法的 {KEEPALIVE_INTERVAL_SECS_ENV} 值 {raw:?}"))?;
    if secs == 0 || secs > 86_400 {
        return Err(format!(
            "{KEEPALIVE_INTERVAL_SECS_ENV} 必须在 1..=86400 秒范围内（当前 {secs}）"
        ));
    }
    Ok(secs)
}

/// 从环境变量严格解析 `Community ID v1` 种子（未设置或为空时默认 `0`，非法值 fail-closed 报错）。
pub fn try_community_id_seed_from_env() -> Result<u16, String> {
    let raw = match std::env::var(COMMUNITY_ID_SEED_ENV) {
        Ok(v) => v,
        Err(_) => return Ok(0),
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    trimmed
        .parse::<u16>()
        .map_err(|e| format!("{COMMUNITY_ID_SEED_ENV} 值非法（需为 0..=65535）：{trimmed:?} ({e})"))
}

/// 从环境变量解析 `Community ID v1` 种子（默认 `0`）。
pub fn community_id_seed_from_env() -> u16 {
    try_community_id_seed_from_env().unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UpstreamMode {
    /// 直连上游分析/可观测平台
    #[default]
    Direct,
    /// 经 XDR 控制面 Master 节点汇聚与管控
    Master,
}

impl UpstreamMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Master => "master",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "direct" => Ok(Self::Direct),
            "master" => Ok(Self::Master),
            _ => Err(format!(
                "{UPSTREAM_MODE_ENV} 仅支持 direct 或 master，收到：{raw:?}"
            )),
        }
    }

    /// `None` 或纯空白默认 `Direct`，显式非空值严格校验。
    pub fn from_optional_str(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim).filter(|v| !v.is_empty()) {
            None => Ok(Self::Direct),
            Some(v) => Self::parse(v),
        }
    }

    pub fn from_env() -> Result<Self, String> {
        let raw = std::env::var(UPSTREAM_MODE_ENV).ok();
        Self::from_optional_str(raw.as_deref())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ControlMode {
    /// 长连接 gRPC 双向控制流（`xdr.agent.v1.AgentService`）
    #[default]
    Grpc,
    /// 零 `.proto` 门槛的极简 REST HTTPS-JSON 控制面（`/v1/xdr/{enroll,poll,receipts}`）
    HttpsJson,
    /// 免控制面纯本地静态配置/策略模式
    Static,
}

impl ControlMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Grpc => "grpc",
            Self::HttpsJson => "https-json",
            Self::Static => "static",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "grpc" => Ok(Self::Grpc),
            "https-json" => Ok(Self::HttpsJson),
            "static" => Ok(Self::Static),
            _ => Err(format!(
                "{CONTROL_MODE_ENV} 仅支持 grpc、https-json 或 static，收到：{raw:?}"
            )),
        }
    }

    /// `None` 或纯空白默认 `Grpc`，显式非空值严格校验。
    pub fn from_optional_str(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim).filter(|v| !v.is_empty()) {
            None => Ok(Self::Grpc),
            Some(v) => Self::parse(v),
        }
    }

    pub fn from_env() -> Result<Self, String> {
        let raw = std::env::var(CONTROL_MODE_ENV).ok();
        Self::from_optional_str(raw.as_deref())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataSinkKind {
    /// 标准 CNCF OTLP/gRPC（`opentelemetry.proto.collector.logs.v1.LogsService/Export`）
    OtlpGrpc,
    /// 标准 CNCF OTLP/HTTP（`POST /v1/logs`，`application/x-protobuf`）
    OtlpHttp,
    /// 本地标准 OCSF JSONL 文件或 stdout 输出
    Jsonl,
}

impl DataSinkKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OtlpGrpc => "otlp-grpc",
            Self::OtlpHttp => "otlp-http",
            Self::Jsonl => "jsonl",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "otlp-grpc" => Ok(Self::OtlpGrpc),
            "otlp-http" => Ok(Self::OtlpHttp),
            "jsonl" => Ok(Self::Jsonl),
            _ => Err(format!(
                "{DATA_SINK_ENV} 仅支持 otlp-grpc、otlp-http 或 jsonl，收到：{raw:?}"
            )),
        }
    }

    /// 当显式配置非空值时严格校验（非法值直接报错）；
    /// 未显式配置时，若处于 `ControlMode::Static` 且未配置 `XDR_OTLP_ENDPOINT` / `XDR_SERVER`，
    /// 默认落到 `Jsonl`，否则默认 `OtlpGrpc`。
    pub fn from_optional_str(
        raw: Option<&str>,
        control_mode: ControlMode,
        has_otlp_or_server_endpoint: bool,
    ) -> Result<Self, String> {
        match raw.map(str::trim).filter(|v| !v.is_empty()) {
            Some(v) => Self::parse(v),
            None => {
                if control_mode == ControlMode::Static && !has_otlp_or_server_endpoint {
                    Ok(Self::Jsonl)
                } else {
                    Ok(Self::OtlpGrpc)
                }
            }
        }
    }

    pub fn from_env(control_mode: ControlMode) -> Result<Self, String> {
        let raw = std::env::var(DATA_SINK_ENV).ok();
        let has_endpoint = otlp_endpoint_from_env().is_some();
        Self::from_optional_str(raw.as_deref(), control_mode, has_endpoint)
    }
}

/// 解析 OTLP 数据面目标地址：优先取 `XDR_OTLP_ENDPOINT`，缺省时回退 `XDR_SERVER`。
pub fn resolve_otlp_endpoint(otlp_env: Option<&str>, server_env: Option<&str>) -> Option<String> {
    non_empty_trimmed(otlp_env).or_else(|| non_empty_trimmed(server_env))
}

/// 解析控制面目标地址：优先取 `XDR_CONTROL_ENDPOINT`，缺省时回退 `XDR_SERVER`。
pub fn resolve_control_endpoint(
    control_env: Option<&str>,
    server_env: Option<&str>,
) -> Option<String> {
    non_empty_trimmed(control_env).or_else(|| non_empty_trimmed(server_env))
}

pub fn otlp_endpoint_from_env() -> Option<String> {
    let otlp = std::env::var(OTLP_ENDPOINT_ENV).ok();
    let server = std::env::var(SERVER_ENV).ok();
    resolve_otlp_endpoint(otlp.as_deref(), server.as_deref())
}

pub fn control_endpoint_from_env() -> Option<String> {
    let ctrl = std::env::var(CONTROL_ENDPOINT_ENV).ok();
    let server = std::env::var(SERVER_ENV).ok();
    resolve_control_endpoint(ctrl.as_deref(), server.as_deref())
}

fn non_empty_trimmed(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned)
}

/// 规范化 OTLP/HTTP 日志导出端点 URL：
/// - 去除首尾空白；
/// - 仅当路径为空或根路径 `"/"` 时自动补齐 `"/v1/logs"`；
/// - 完整保留自定义网关路径（如 `/ingest/otlp`）、查询串（`?...`）与片段（`#...`）；
/// - 缺少合法 `scheme://authority` 时原样返回去空白后的字符串，绝不 panic。
pub fn normalize_otlp_http_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(scheme_end) = trimmed.find("://") else {
        return trimmed.to_string();
    };
    let scheme = &trimmed[..scheme_end];
    if scheme.is_empty() || scheme.contains(['/', '?', '#']) {
        return trimmed.to_string();
    }
    let after_scheme = scheme_end + 3;
    let rest = &trimmed[after_scheme..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() {
        return trimmed.to_string();
    }
    let after_authority = &rest[auth_end..];
    let suffix_start = after_authority
        .find(['?', '#'])
        .unwrap_or(after_authority.len());
    let path = &after_authority[..suffix_start];
    let suffix = &after_authority[suffix_start..];
    if path.is_empty() || path == "/" {
        format!("{}{authority}/v1/logs{suffix}", &trimmed[..after_scheme])
    } else {
        trimmed.to_string()
    }
}

/// 规范化单个可选路径环境变量：过滤空串与纯空白值，供 `tls.rs` 与 `http_client.rs` 共享。
pub fn normalize_env_path(raw: Option<&OsStr>) -> Option<PathBuf> {
    let os = raw?;
    if let Some(s) = os.to_str() {
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
    } else {
        (!os.is_empty()).then(|| PathBuf::from(os))
    }
}

/// 规范化已传入的 PEM 文件路径引用：过滤空路径与纯空白路径。
pub fn normalize_pem_path(path: Option<&Path>) -> Option<&Path> {
    let p = path?;
    if let Some(s) = p.as_os_str().to_str() {
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| Path::new(trimmed))
    } else {
        (!p.as_os_str().is_empty()).then_some(p)
    }
}

/// 从 `XDR_CA` / `XDR_CERT` / `XDR_KEY` 环境变量统一读取并规范化 mTLS 证书路径三件套。
pub fn mtls_paths_from_env() -> (Option<PathBuf>, Option<PathBuf>, Option<PathBuf>) {
    (
        normalize_env_path(std::env::var_os(CA_ENV).as_deref()),
        normalize_env_path(std::env::var_os(CERT_ENV).as_deref()),
        normalize_env_path(std::env::var_os(KEY_ENV).as_deref()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_upstream_mode_strictly() {
        assert_eq!(UpstreamMode::parse("direct").unwrap(), UpstreamMode::Direct);
        assert_eq!(
            UpstreamMode::parse("  master \n").unwrap(),
            UpstreamMode::Master
        );
        assert_eq!(UpstreamMode::Direct.as_str(), "direct");
        assert_eq!(UpstreamMode::Master.as_str(), "master");
        assert_eq!(
            UpstreamMode::from_optional_str(None).unwrap(),
            UpstreamMode::Direct
        );
        assert_eq!(
            UpstreamMode::from_optional_str(Some("   ")).unwrap(),
            UpstreamMode::Direct
        );
        assert!(UpstreamMode::parse("").is_err());
        assert!(UpstreamMode::parse("relay").is_err());
        assert!(UpstreamMode::parse("master\nXDR_KEY=/tmp/evil").is_err());
    }

    #[test]
    fn parses_control_mode_strictly() {
        assert_eq!(ControlMode::parse("grpc").unwrap(), ControlMode::Grpc);
        assert_eq!(
            ControlMode::parse(" https-json ").unwrap(),
            ControlMode::HttpsJson
        );
        assert_eq!(ControlMode::parse("static").unwrap(), ControlMode::Static);
        assert_eq!(
            ControlMode::from_optional_str(None).unwrap(),
            ControlMode::Grpc
        );
        assert_eq!(ControlMode::HttpsJson.as_str(), "https-json");
        assert_eq!(ControlMode::Static.as_str(), "static");
        assert!(ControlMode::parse("websocket").is_err());
        assert!(ControlMode::from_optional_str(Some("invalid")).is_err());
    }

    #[test]
    fn resolves_data_sink_defaults_and_rejects_invalid() {
        assert_eq!(
            DataSinkKind::from_optional_str(None, ControlMode::Static, false).unwrap(),
            DataSinkKind::Jsonl
        );
        assert_eq!(
            DataSinkKind::from_optional_str(None, ControlMode::Static, true).unwrap(),
            DataSinkKind::OtlpGrpc
        );
        assert_eq!(
            DataSinkKind::from_optional_str(None, ControlMode::Grpc, false).unwrap(),
            DataSinkKind::OtlpGrpc
        );
        assert_eq!(
            DataSinkKind::from_optional_str(Some("otlp-http"), ControlMode::Static, false).unwrap(),
            DataSinkKind::OtlpHttp
        );
        assert_eq!(
            DataSinkKind::from_optional_str(Some("jsonl"), ControlMode::Grpc, true).unwrap(),
            DataSinkKind::Jsonl
        );
        assert!(DataSinkKind::from_optional_str(Some("kafka"), ControlMode::Grpc, true).is_err());
        assert!(DataSinkKind::parse("").is_err());
    }

    #[test]
    fn resolves_endpoints_with_server_fallback() {
        assert_eq!(
            resolve_otlp_endpoint(Some("http://otel:4317"), Some("http://srv:8081")).as_deref(),
            Some("http://otel:4317")
        );
        assert_eq!(
            resolve_otlp_endpoint(Some("  "), Some("http://srv:8081")).as_deref(),
            Some("http://srv:8081")
        );
        assert_eq!(resolve_otlp_endpoint(None, None), None);
        assert_eq!(
            resolve_control_endpoint(Some("https://ctrl:8443"), Some("http://srv:8081")).as_deref(),
            Some("https://ctrl:8443")
        );
        assert_eq!(
            resolve_control_endpoint(None, Some("http://srv:8081")).as_deref(),
            Some("http://srv:8081")
        );
    }

    #[test]
    fn normalizes_mtls_env_and_pem_paths_consistently() {
        assert_eq!(normalize_env_path(None), None);
        assert_eq!(normalize_env_path(Some(OsStr::new(""))), None);
        assert_eq!(normalize_env_path(Some(OsStr::new("  \t\n "))), None);
        assert_eq!(
            normalize_env_path(Some(OsStr::new(" /etc/xdr/ca.pem \n"))),
            Some(PathBuf::from("/etc/xdr/ca.pem"))
        );

        assert_eq!(normalize_pem_path(None), None);
        assert_eq!(normalize_pem_path(Some(Path::new(""))), None);
        assert_eq!(normalize_pem_path(Some(Path::new("   "))), None);
        assert_eq!(
            normalize_pem_path(Some(Path::new(" /etc/xdr/agent.key "))),
            Some(Path::new("/etc/xdr/agent.key"))
        );
    }

    #[test]
    fn normalizes_otlp_http_url_preserving_custom_paths_queries_and_fragments() {
        // 根路径（无路径或 "/"）自动补齐 /v1/logs，含端口、IPv6、查询串与片段
        assert_eq!(
            normalize_otlp_http_url("https://gw.example"),
            "https://gw.example/v1/logs"
        );
        assert_eq!(
            normalize_otlp_http_url("https://gw.example/"),
            "https://gw.example/v1/logs"
        );
        assert_eq!(
            normalize_otlp_http_url("  https://gw.example:4318 \n"),
            "https://gw.example:4318/v1/logs"
        );
        assert_eq!(
            normalize_otlp_http_url("https://[::1]:4318/"),
            "https://[::1]:4318/v1/logs"
        );
        assert_eq!(
            normalize_otlp_http_url("https://[::1]:4318"),
            "https://[::1]:4318/v1/logs"
        );
        assert_eq!(
            normalize_otlp_http_url("https://gw.example?tenant=prod"),
            "https://gw.example/v1/logs?tenant=prod"
        );
        assert_eq!(
            normalize_otlp_http_url("https://gw.example/?tenant=prod"),
            "https://gw.example/v1/logs?tenant=prod"
        );
        assert_eq!(
            normalize_otlp_http_url("https://gw.example#frag"),
            "https://gw.example/v1/logs#frag"
        );
        assert_eq!(
            normalize_otlp_http_url("https://gw.example/?tenant=prod&next=/a/b#c?d"),
            "https://gw.example/v1/logs?tenant=prod&next=/a/b#c?d"
        );

        // 已有 /v1/logs 或自定义网关路径保持原样（含尾部斜杠、查询串与片段）
        assert_eq!(
            normalize_otlp_http_url("https://gw.example/v1/logs?tenant=prod"),
            "https://gw.example/v1/logs?tenant=prod"
        );
        assert_eq!(
            normalize_otlp_http_url("https://gw.example/ingest/otlp"),
            "https://gw.example/ingest/otlp"
        );
        assert_eq!(
            normalize_otlp_http_url("https://gw.example/ingest/otlp/"),
            "https://gw.example/ingest/otlp/"
        );
        assert_eq!(
            normalize_otlp_http_url("https://gw.example/ingest/otlp?tenant=prod#s1"),
            "https://gw.example/ingest/otlp?tenant=prod#s1"
        );

        // 幂等性
        let once = normalize_otlp_http_url("https://gw.example/?tenant=prod");
        assert_eq!(normalize_otlp_http_url(&once), once);

        // 无 scheme:// 或空 authority 边界输入不 panic
        assert_eq!(normalize_otlp_http_url(""), "");
        assert_eq!(normalize_otlp_http_url("   "), "");
        assert_eq!(
            normalize_otlp_http_url(" gw.example:4318 "),
            "gw.example:4318"
        );
        assert_eq!(normalize_otlp_http_url("/v1/logs"), "/v1/logs");
        assert_eq!(
            normalize_otlp_http_url("foo?next=https://bar"),
            "foo?next=https://bar"
        );
        assert_eq!(normalize_otlp_http_url("https://"), "https://");
    }
}
