//! 探针上行连接拓扑模式、标准数据面出口与开放控制面运行模式解析。
//!
//! 将数据面出口（`XDR_DATA_SINK`）与控制面入口（`XDR_CONTROL_MODE`）彻底正交解耦：
//! - 上行拓扑：`XDR_UPSTREAM_MODE = direct | master`（默认 `direct`）；
//! - 数据面出口：`XDR_DATA_SINK = otlp-grpc | otlp-http | jsonl`；
//! - 控制面模式：`XDR_CONTROL_MODE = grpc | https-json | static`（默认 `grpc`）；
//! - 任何显式传入的非法枚举值均在启动阶段 fail-closed 报错拒绝，绝不静默回退。

use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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

/// 统一主机名覆写环境变量名（全仓 5 个数据/控制面组件唯一解析源）
pub const HOSTNAME_ENV: &str = "XDR_HOSTNAME";

/// 统一探针分组标识环境变量名（跨端侧防护面与控制面共享，未设置时由调用方回落至 [`DEFAULT_GROUP`]）
pub const GROUP_ENV: &str = "XDR_GROUP";

/// 探针未显式配置分组时的默认分组名
pub const DEFAULT_GROUP: &str = "default";

/// 策略作用域目标名称与分组名称的最大 UTF-8 字节长度
pub const MAX_SCOPE_TARGET_BYTES: usize = 128;

/// 可信反向代理 CIDR / IP 列表环境变量名（逗号分隔，空或未设置表示零可信代理）
pub const TRUSTED_PROXIES_ENV: &str = "XDR_TRUSTED_PROXIES";

/// 规范化主机名最大 UTF-8 字节长度（RFC 1035 DNS 域名上限）
pub const MAX_HOSTNAME_BYTES: usize = 253;

/// `X-Forwarded-For` 从右向左最多扫描跳数上限
pub const MAX_XFF_HOPS: usize = 64;

/// 审计展示字段 `untrusted_xff_claim` 最大 UTF-8 字节长度
pub const MAX_XFF_CLAIM_BYTES: usize = 256;

fn truncate_utf8_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// 清洗主机名：移除全部 ASCII 控制字符、修剪首尾空白并按 UTF-8 字符边界安全截断至 `<= 253` 字节。
pub fn sanitize_hostname(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|ch| !ch.is_ascii_control()).collect();
    let trimmed = cleaned.trim();
    truncate_utf8_boundary(trimmed, MAX_HOSTNAME_BYTES)
        .trim()
        .to_string()
}

/// 统一解析当前探针有效主机名：
/// 1. 优先采用显式 `override_val`；
/// 2. 其次读取环境变量 `XDR_HOSTNAME`（非 `wasm32` 目标）；
/// 3. 再次读取操作系统 `gethostname()`（非 `wasm32` 目标）；
/// 4. 全部为空时回退 `"localhost"`。
pub fn resolve_effective_hostname(override_val: Option<&str>) -> String {
    if let Some(raw) = override_val {
        let s = sanitize_hostname(raw);
        if !s.is_empty() {
            return s;
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        if let Ok(raw) = std::env::var(HOSTNAME_ENV) {
            let s = sanitize_hostname(&raw);
            if !s.is_empty() {
                return s;
            }
        }
        let sys_host = gethostname::gethostname();
        let s = sanitize_hostname(&sys_host.to_string_lossy());
        if !s.is_empty() {
            return s;
        }
    }
    "localhost".to_string()
}

fn is_forbidden_scope_target_char(c: char) -> bool {
    c == '*'
        || c == ':'
        || c.is_ascii_control()
        || crate::otlp::is_forbidden_key_char(c)
        || c == '\u{061C}'
}

/// Fail-closed 校验策略作用域目标名或探针分组名（如 `agent_id`、`service_name`、`group`）：
/// - 拒绝空串、首尾空白（不做静默修剪）及 UTF-8 长度超过 [`MAX_SCOPE_TARGET_BYTES`]（128 字节）；
/// - 拒绝保留关键字 `"fleet"`（防止与全局作用域混淆）；
/// - 拒绝通配符 `'*'`、分隔符 `':'`、ASCII/Unicode 控制字符、Unicode 空白及零宽/双向格式控制字符；
/// - 允许 `'/'` 以支持 Kubernetes/微服务命名（如 `"crm/espocrm"`）。
pub fn parse_scope_target_name(label: &str, raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err(format!("{label} 不能为空"));
    }
    if raw != raw.trim() {
        return Err(format!("{label} 不得包含首尾空白：{raw:?}"));
    }
    if raw.len() > MAX_SCOPE_TARGET_BYTES {
        return Err(format!(
            "{label} 长度 {} 字节超过上限 {MAX_SCOPE_TARGET_BYTES} 字节",
            raw.len()
        ));
    }
    if raw == "fleet" {
        return Err(format!("{label} 不得使用保留关键字 \"fleet\""));
    }
    if raw.chars().any(is_forbidden_scope_target_char) {
        return Err(format!(
            "{label} 包含非法字符（禁止 '*'、':'、空白、控制、零宽或双向格式字符）：{raw:?}"
        ));
    }
    Ok(raw.to_string())
}

/// Fail-closed 校验探针分组名（供 `XDR_GROUP`、`labels["group"]` 与控制面注册共享，不做静默修剪）。
pub fn parse_group_name(raw: &str) -> Result<String, String> {
    parse_scope_target_name(GROUP_ENV, raw)
}

#[cfg(not(target_arch = "wasm32"))]
fn parse_group_env_result(
    res: Result<String, std::env::VarError>,
) -> Result<Option<String>, String> {
    match res {
        Ok(val) if val.is_empty() => Ok(None),
        Ok(val) => parse_group_name(&val).map(Some),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{GROUP_ENV} 包含非法非 UTF-8 字符")),
    }
}

/// 从环境变量 `XDR_GROUP` 严格读取可选分组名：
/// - 未设置或空字符串 `""` 返回 `Ok(None)`；
/// - 任意非空值（含纯空白、换行、通配符、保留字 `"fleet"`、控制/零宽/双向字符或非 UTF-8）均 fail-closed 返回错误。
#[cfg(not(target_arch = "wasm32"))]
pub fn group_from_env() -> Result<Option<String>, String> {
    parse_group_env_result(std::env::var(GROUP_ENV))
}

/// 客户端 IP 提取结果的信任等级（反 `X-Forwarded-For` 投毒契约）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpTrust {
    /// 直接连接对端套接字 IP（无 XFF，或外网直连对端附带的 XFF 已丢弃）
    DirectSocket,
    /// 经由已配置可信反向代理链从右向左核实剥离得到的源 IP
    TrustedProxy,
    /// 内网/回环对端携带 XFF 但不在 `XDR_TRUSTED_PROXIES` 内，或可信代理链首跳即遇畸形 XFF（L0 隔离）
    UntrustedClaim,
}

impl IpTrust {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::DirectSocket => "direct_socket",
            Self::TrustedProxy => "trusted_proxy",
            Self::UntrustedClaim => "untrusted_claim",
        }
    }
}

/// 客户端 IP 提取结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIpResult {
    pub client_ip: IpAddr,
    pub trust: IpTrust,
    pub untrusted_xff_claim: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CidrEntry {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl CidrEntry {
    fn from_v4(addr: Ipv4Addr, prefix: u8) -> Self {
        let mask = if prefix == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix)
        };
        Self::V4 {
            network: u32::from(addr) & mask,
            mask,
        }
    }

    fn from_v6(addr: Ipv6Addr, prefix: u8) -> Self {
        let mask = if prefix == 0 {
            0u128
        } else {
            !0u128 << (128 - prefix)
        };
        Self::V6 {
            network: u128::from(addr) & mask,
            mask,
        }
    }

    fn matches(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            _ => false,
        }
    }
}

fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || a == 127
                || (a == 169 && b == 254)
                || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => {
            let s0 = v6.segments()[0];
            v6.is_loopback() || (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80
        }
    }
}

fn parse_port_strict(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u16>().ok()
}

fn parse_xff_hop_ip(token: &str) -> Option<IpAddr> {
    let s = token.trim();
    if s.is_empty() || s.contains('%') {
        return None;
    }
    if let Some(rest_after_open) = s.strip_prefix('[') {
        let close = rest_after_open.find(']')?;
        let inner = &rest_after_open[..close];
        let tail = &rest_after_open[close + 1..];
        let v6: Ipv6Addr = inner.parse().ok()?;
        if !tail.is_empty() {
            let port_str = tail.strip_prefix(':')?;
            let _ = parse_port_strict(port_str)?;
        }
        return Some(canonicalize_ip(IpAddr::V6(v6)));
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(canonicalize_ip(ip));
    }
    if let Some((ip_part, port_part)) = s.split_once(':') {
        let v4: Ipv4Addr = ip_part.parse().ok()?;
        let _ = parse_port_strict(port_part)?;
        return Some(IpAddr::V4(v4));
    }
    None
}

/// 清洗并汇总未受信任 `X-Forwarded-For` 声明值（用于审计展示，绝不作为可信主键）：
/// 合并非空头（`", "` 分隔）、剥离全部 ASCII 控制字符、修剪空白并按 UTF-8 边界截断至 `<= 256` 字节。
pub fn sanitize_xff_claim(headers: &[&str]) -> String {
    let mut joined = String::new();
    for raw in headers {
        let cleaned: String = raw.chars().filter(|ch| !ch.is_ascii_control()).collect();
        let trimmed = cleaned.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !joined.is_empty() {
            joined.push_str(", ");
        }
        joined.push_str(trimmed);
    }
    truncate_utf8_boundary(joined.trim(), MAX_XFF_CLAIM_BYTES)
        .trim()
        .to_string()
}

/// 纯 Rust 零外部依赖反 `X-Forwarded-For` 投毒客户端 IP 提取器（支持 `--no-default-features` 与 `wasm32`）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxyExtractor {
    cidrs: Vec<CidrEntry>,
}

impl TrustedProxyExtractor {
    /// Fail-closed 解析逗号分隔的 IPv4/IPv6 CIDR 或单 IP 列表；空白串返回空集合；
    /// 自动将 IPv4 映射 IPv6（`::ffff:a.b.c.d`）归一化为 IPv4；任意畸形条目或越界前缀报错拒绝。
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        let mut cidrs = Vec::new();
        for item in trimmed.split(',') {
            let entry = item.trim();
            if entry.is_empty() {
                return Err(format!("{TRUSTED_PROXIES_ENV} 包含空条目：{raw:?}"));
            }
            if entry.contains('%') {
                return Err(format!(
                    "{TRUSTED_PROXIES_ENV} 禁止包含 zone identifier：{entry:?}"
                ));
            }
            let cidr = if let Some((ip_str, prefix_str)) = entry.split_once('/') {
                if prefix_str.contains('/')
                    || prefix_str.is_empty()
                    || !prefix_str.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(format!(
                        "{TRUSTED_PROXIES_ENV} 包含非法 CIDR 前缀：{entry:?}"
                    ));
                }
                let prefix: u8 = prefix_str.parse().map_err(|_| {
                    format!("{TRUSTED_PROXIES_ENV} 包含非法 CIDR 前缀长度：{entry:?}")
                })?;
                let ip: IpAddr = ip_str
                    .trim()
                    .parse()
                    .map_err(|_| format!("{TRUSTED_PROXIES_ENV} 包含非法 IP：{entry:?}"))?;
                match ip {
                    IpAddr::V4(v4) => {
                        if prefix > 32 {
                            return Err(format!(
                                "{TRUSTED_PROXIES_ENV} IPv4 CIDR 前缀超出 0..=32：{entry:?}"
                            ));
                        }
                        CidrEntry::from_v4(v4, prefix)
                    }
                    IpAddr::V6(v6) => {
                        if prefix > 128 {
                            return Err(format!(
                                "{TRUSTED_PROXIES_ENV} IPv6 CIDR 前缀超出 0..=128：{entry:?}"
                            ));
                        }
                        if let Some(v4) = v6.to_ipv4_mapped()
                            && prefix >= 96
                        {
                            CidrEntry::from_v4(v4, prefix - 96)
                        } else {
                            CidrEntry::from_v6(v6, prefix)
                        }
                    }
                }
            } else {
                let ip: IpAddr = entry
                    .parse()
                    .map_err(|_| format!("{TRUSTED_PROXIES_ENV} 包含非法 IP：{entry:?}"))?;
                match canonicalize_ip(ip) {
                    IpAddr::V4(v4) => CidrEntry::from_v4(v4, 32),
                    IpAddr::V6(v6) => CidrEntry::from_v6(v6, 128),
                }
            };
            cidrs.push(cidr);
        }
        Ok(Self { cidrs })
    }

    /// 从环境变量 `XDR_TRUSTED_PROXIES` 解析可信代理集合；未设置或纯空白返回空集合。
    #[cfg(not(target_arch = "wasm32"))]
    pub fn from_env() -> Result<Self, String> {
        match std::env::var(TRUSTED_PROXIES_ENV) {
            Ok(raw) => Self::parse(&raw),
            Err(std::env::VarError::NotPresent) => Ok(Self::default()),
            Err(_) => Err(format!("{TRUSTED_PROXIES_ENV} 包含非法非 UTF-8 字符")),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.cidrs.is_empty()
    }

    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        let canonical = canonicalize_ip(ip);
        self.cidrs.iter().any(|entry| entry.matches(canonical))
    }

    /// 遵循 RFC 9110 §5.3 从右向左剥离多条 `X-Forwarded-For` 头，最多扫描 `64` 跳，
    /// 遇畸形或空片段立即 fail-closed 回退至上一个已核实跳数。
    pub fn extract_client_ip_headers(
        &self,
        peer_ip: IpAddr,
        xff_headers: &[&str],
    ) -> ClientIpResult {
        let peer_ip = canonicalize_ip(peer_ip);
        let has_non_empty_xff = xff_headers.iter().any(|h| !h.trim().is_empty());

        if !self.is_trusted(peer_ip) {
            if has_non_empty_xff && is_private_or_local_ip(peer_ip) {
                return ClientIpResult {
                    client_ip: peer_ip,
                    trust: IpTrust::UntrustedClaim,
                    untrusted_xff_claim: Some(sanitize_xff_claim(xff_headers)),
                };
            }
            return ClientIpResult {
                client_ip: peer_ip,
                trust: IpTrust::DirectSocket,
                untrusted_xff_claim: None,
            };
        }

        if !has_non_empty_xff {
            return ClientIpResult {
                client_ip: peer_ip,
                trust: IpTrust::DirectSocket,
                untrusted_xff_claim: None,
            };
        }

        let mut last_verified = peer_ip;
        let mut peeled_any = false;
        let mut hops_scanned = 0usize;

        'outer: for header in xff_headers.iter().rev() {
            for raw_hop in header.split(',').rev() {
                if hops_scanned >= MAX_XFF_HOPS {
                    break 'outer;
                }
                hops_scanned += 1;

                let Some(hop_ip) = parse_xff_hop_ip(raw_hop) else {
                    return if peeled_any {
                        ClientIpResult {
                            client_ip: last_verified,
                            trust: IpTrust::TrustedProxy,
                            untrusted_xff_claim: None,
                        }
                    } else {
                        ClientIpResult {
                            client_ip: peer_ip,
                            trust: IpTrust::UntrustedClaim,
                            untrusted_xff_claim: Some(sanitize_xff_claim(xff_headers)),
                        }
                    };
                };

                if self.is_trusted(hop_ip) {
                    last_verified = hop_ip;
                    peeled_any = true;
                } else {
                    return ClientIpResult {
                        client_ip: hop_ip,
                        trust: IpTrust::TrustedProxy,
                        untrusted_xff_claim: None,
                    };
                }
            }
        }

        ClientIpResult {
            client_ip: last_verified,
            trust: IpTrust::TrustedProxy,
            untrusted_xff_claim: None,
        }
    }

    /// 单条可选 `X-Forwarded-For` 头的便捷提取入口。
    pub fn extract_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> ClientIpResult {
        match xff {
            Some(header) => self.extract_client_ip_headers(peer_ip, &[header]),
            None => self.extract_client_ip_headers(peer_ip, &[]),
        }
    }
}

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

    #[test]
    fn sanitizes_and_resolves_effective_hostname_safely() {
        assert_eq!(sanitize_hostname("  prod-web-01\r\n "), "prod-web-01");
        assert_eq!(sanitize_hostname("\x00\x07web\x1f-02\x7f"), "web-02");
        assert_eq!(sanitize_hostname("  \x00\t\n "), "");

        // 253-byte UTF-8 boundary truncation (3-byte CJK chars)
        let cjk = "主".repeat(100); // 300 bytes
        let truncated = sanitize_hostname(&cjk);
        assert!(truncated.len() <= MAX_HOSTNAME_BYTES);
        assert_eq!(truncated.len(), 252); // 84 * 3 = 252 <= 253
        assert!(truncated.chars().all(|c| c == '主'));

        // Explicit override wins over env/system hostname
        assert_eq!(
            resolve_effective_hostname(Some("  node-alpha\x07\n ")),
            "node-alpha"
        );
        // Empty/control-only override falls back to env/system/localhost (never empty)
        let fallback = resolve_effective_hostname(Some(" \x00\n "));
        assert!(!fallback.is_empty());
        assert!(fallback.len() <= MAX_HOSTNAME_BYTES);
        assert!(!fallback.chars().any(|c| c.is_ascii_control()));
    }

    #[test]
    fn trusted_proxy_extractor_parses_cidrs_and_rejects_malformed_fail_closed() {
        let empty = TrustedProxyExtractor::parse("   ").unwrap();
        assert!(empty.is_empty());
        assert!(!empty.is_trusted("10.0.0.1".parse().unwrap()));

        let ext = TrustedProxyExtractor::parse(
            "10.0.0.0/8, 192.168.1.5, ::1, 2001:db8:1::/48, ::ffff:172.16.0.0/108, ::ffff:198.51.100.1",
        )
        .unwrap();
        assert!(!ext.is_empty());
        assert!(ext.is_trusted("10.255.0.1".parse().unwrap()));
        assert!(ext.is_trusted("::ffff:10.1.2.3".parse().unwrap()));
        assert!(ext.is_trusted("192.168.1.5".parse().unwrap()));
        assert!(!ext.is_trusted("192.168.1.6".parse().unwrap()));
        assert!(ext.is_trusted("::1".parse().unwrap()));
        assert!(ext.is_trusted("2001:db8:1::dead:beef".parse().unwrap()));
        assert!(!ext.is_trusted("2001:db8:2::1".parse().unwrap()));
        // IPv4-mapped CIDR ::ffff:172.16.0.0/108 => 172.16.0.0/12
        assert!(ext.is_trusted("172.31.255.254".parse().unwrap()));
        assert!(ext.is_trusted("::ffff:172.20.0.1".parse().unwrap()));
        assert!(!ext.is_trusted("172.32.0.1".parse().unwrap()));
        // Single IPv4-mapped IP ::ffff:198.51.100.1 => 198.51.100.1/32
        assert!(ext.is_trusted("198.51.100.1".parse().unwrap()));
        assert!(ext.is_trusted("::ffff:198.51.100.1".parse().unwrap()));

        // /0 prefix works without shift overflow
        let all_v4 = TrustedProxyExtractor::parse("0.0.0.0/0, ::/0").unwrap();
        assert!(all_v4.is_trusted("203.0.113.1".parse().unwrap()));
        assert!(all_v4.is_trusted("2001:db8::1".parse().unwrap()));

        // Malformed entries must fail-closed
        for bad in [
            "10.0.0.1,",
            ",10.0.0.1",
            "10.0.0.1,,10.0.0.2",
            "not-an-ip",
            "10.0.0.0/33",
            "::1/129",
            "10.0.0.0/",
            "10.0.0.0/+24",
            "10.0.0.0/-1",
            "10.0.0.0/24/16",
            "fe80::1%eth0",
            "10.0.0.1:8080",
        ] {
            assert!(
                TrustedProxyExtractor::parse(bad).is_err(),
                "expected fail-closed error for {bad:?}"
            );
        }
    }

    #[test]
    fn trusted_proxy_extractor_anti_spoofing_multi_xff_and_fail_closed_edge_cases() {
        let ext = TrustedProxyExtractor::parse("10.0.0.0/8, fd00::/8").unwrap();
        let empty = TrustedProxyExtractor::default();

        // 1. Untrusted private/loopback/link-local/CGNAT/ULA peer with XFF => UntrustedClaim
        for private_peer in [
            "10.0.0.1",
            "172.16.5.1",
            "192.168.0.10",
            "127.0.0.1",
            "169.254.10.20",
            "100.64.0.5",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:10.0.0.5",
        ] {
            let peer: IpAddr = private_peer.parse().unwrap();
            let res = empty.extract_client_ip(peer, Some("203.0.113.9\x07\r\n"));
            assert_eq!(res.trust, IpTrust::UntrustedClaim, "peer={private_peer}");
            assert_eq!(res.trust.as_str(), "untrusted_claim");
            assert_eq!(res.client_ip, canonicalize_ip(peer));
            assert_eq!(res.untrusted_xff_claim.as_deref(), Some("203.0.113.9"));
        }

        // Untrusted private peer without XFF => DirectSocket
        let direct_priv = empty.extract_client_ip("10.0.0.1".parse().unwrap(), None);
        assert_eq!(direct_priv.trust, IpTrust::DirectSocket);
        assert_eq!(direct_priv.trust.as_str(), "direct_socket");
        assert_eq!(direct_priv.untrusted_xff_claim, None);

        // 2. Untrusted PUBLIC peer with spoofed XFF => DirectSocket (never trusts XFF, no L0 noise)
        let pub_peer: IpAddr = "198.51.100.7".parse().unwrap();
        let res_pub = ext.extract_client_ip(pub_peer, Some("1.1.1.1"));
        assert_eq!(res_pub.trust, IpTrust::DirectSocket);
        assert_eq!(res_pub.client_ip, pub_peer);
        assert_eq!(res_pub.untrusted_xff_claim, None);

        // 3. Trusted peer with no/blank XFF => DirectSocket
        let res_no_xff = ext.extract_client_ip_headers("10.0.0.1".parse().unwrap(), &["  ", ""]);
        assert_eq!(res_no_xff.trust, IpTrust::DirectSocket);
        assert_eq!(res_no_xff.client_ip, "10.0.0.1".parse::<IpAddr>().unwrap());

        // 4. Trusted peer with spoofed left hop + multi-header RFC 9110 §5.3 right-to-left peel
        let res_multi = ext.extract_client_ip_headers(
            "::ffff:10.0.0.1".parse().unwrap(),
            &["1.1.1.1, 203.0.113.42:54321", "10.0.0.2, [fd00::10]:443"],
        );
        assert_eq!(res_multi.trust, IpTrust::TrustedProxy);
        assert_eq!(res_multi.trust.as_str(), "trusted_proxy");
        assert_eq!(
            res_multi.client_ip,
            "203.0.113.42".parse::<IpAddr>().unwrap()
        );
        assert_eq!(res_multi.untrusted_xff_claim, None);

        // 5. All supported hop syntax variants (plain IPv6, bracketed IPv6, bracketed+port, ::ffff:)
        for (xff, expected) in [
            ("2001:db8::9", "2001:db8::9"),
            ("[2001:db8::9]", "2001:db8::9"),
            ("[2001:db8::9]:8443", "2001:db8::9"),
            ("::ffff:203.0.113.7", "203.0.113.7"),
            ("[::ffff:203.0.113.7]:1234", "203.0.113.7"),
            ("203.0.113.8:9000", "203.0.113.8"),
        ] {
            let res = ext.extract_client_ip("10.0.0.1".parse().unwrap(), Some(xff));
            assert_eq!(res.trust, IpTrust::TrustedProxy, "xff={xff}");
            assert_eq!(res.client_ip, expected.parse::<IpAddr>().unwrap());
        }

        // 6. Fail-closed on malformed / empty / %zone hops
        for bad_rightmost in [
            "203.0.113.5, ",
            "203.0.113.5, not_an_ip",
            "fe80::1%eth0",
            "[fe80::1%25eth0]:443",
            "[1.2.3.4]:80",
            "203.0.113.5:99999",
            "203.0.113.5:+80",
            "203.0.113.5:",
        ] {
            let res = ext.extract_client_ip("10.0.0.1".parse().unwrap(), Some(bad_rightmost));
            assert_eq!(res.trust, IpTrust::UntrustedClaim, "xff={bad_rightmost}");
            assert_eq!(res.client_ip, "10.0.0.1".parse::<IpAddr>().unwrap());
            assert!(res.untrusted_xff_claim.is_some());
        }

        // Malformed hop AFTER peeling a valid trusted hop => stops at last_verified (10.0.0.9)
        let res_mid_bad = ext.extract_client_ip(
            "10.0.0.1".parse().unwrap(),
            Some("203.0.113.5, fe80::1%eth0, 10.0.0.9"),
        );
        assert_eq!(res_mid_bad.trust, IpTrust::TrustedProxy);
        assert_eq!(res_mid_bad.client_ip, "10.0.0.9".parse::<IpAddr>().unwrap());
        assert_eq!(res_mid_bad.untrusted_xff_claim, None);

        // 7. All hops trusted => returns leftmost trusted hop
        let res_all_trusted =
            ext.extract_client_ip("10.0.0.1".parse().unwrap(), Some("10.0.0.3, 10.0.0.2"));
        assert_eq!(res_all_trusted.trust, IpTrust::TrustedProxy);
        assert_eq!(
            res_all_trusted.client_ip,
            "10.0.0.3".parse::<IpAddr>().unwrap()
        );

        // 8. 64-hop cap prevents unbounded traversal
        let mut hops = vec!["203.0.113.99".to_string()];
        for i in 1..=70u8 {
            hops.push(format!("10.0.0.{i}"));
        }
        let long_xff = hops.join(", ");
        let res_cap = ext.extract_client_ip("10.0.0.250".parse().unwrap(), Some(&long_xff));
        assert_eq!(res_cap.trust, IpTrust::TrustedProxy);
        // Rightmost 64 hops are 10.0.0.70 down to 10.0.0.7; stops before 10.0.0.6 / 203.0.113.99
        assert_eq!(res_cap.client_ip, "10.0.0.7".parse::<IpAddr>().unwrap());

        // 9. sanitize_xff_claim truncation & control char stripping
        let long_claim = sanitize_xff_claim(&[
            "  ",
            &format!("1.2.3.4\x07\n, {}", "你".repeat(100)),
            "5.6.7.8",
        ]);
        assert!(long_claim.len() <= MAX_XFF_CLAIM_BYTES);
        assert!(!long_claim.chars().any(|c| c.is_ascii_control()));
        assert!(long_claim.starts_with("1.2.3.4, "));
    }

    #[test]
    fn parses_scope_target_names_and_group_names_fail_closed() {
        assert_eq!(GROUP_ENV, "XDR_GROUP");
        assert_eq!(DEFAULT_GROUP, "default");
        assert_eq!(MAX_SCOPE_TARGET_BYTES, 128);

        // Valid names including '/' for K8s/service identifiers and exact 128-byte boundary
        let exact_128 = "a".repeat(MAX_SCOPE_TARGET_BYTES);
        let cjk_126 = "组".repeat(42);
        for ok in [
            "default",
            "dmz-web",
            "prod-db",
            "prod_db.01",
            "crm/espocrm",
            "ns-prod/payments/api-v2",
            "agent-550e8400-e29b-41d4-a716-446655440000",
            "Fleet",
            "fleet-01",
            exact_128.as_str(),
            cjk_126.as_str(),
        ] {
            assert_eq!(
                parse_scope_target_name("test", ok).unwrap(),
                ok,
                "expected valid scope target: {ok:?}"
            );
            assert_eq!(
                parse_group_name(ok).unwrap(),
                ok,
                "expected valid group name: {ok:?}"
            );
        }

        // Rejected empty, untrimmed, reserved "fleet", wildcards, colons, >128B, ASCII/Unicode controls & BiDi/zero-width
        let over_128_ascii = "a".repeat(MAX_SCOPE_TARGET_BYTES + 1);
        let over_128_cjk = "组".repeat(43); // 129 bytes
        for bad in [
            "",
            " ",
            "   ",
            " dmz-web",
            "dmz-web ",
            " dmz-web ",
            "dmz-web\n",
            "dmz-web\r\n",
            "\tdmz-web",
            "dmz web",
            "dmz\tweb",
            "dmz\nweb",
            "dmz\u{00A0}web", // NBSP
            "dmz\u{3000}web", // ideographic space
            "dmz\u{2028}web", // line separator
            "dmz\u{2029}web", // paragraph separator
            "fleet",          // exact reserved keyword
            "*",
            "prod*",
            "*prod",
            "prod*\n",
            "a:b",
            ":abc",
            "group:dmz-web",
            "a\x00b",
            "a\x07b",
            "a\x1fb",
            "a\x7fb",
            "a\u{0085}b", // C1 NEL
            "a\u{009F}b", // C1 APC
            "a\u{200B}b", // ZWSP
            "a\u{200C}b", // ZWNJ
            "a\u{200D}b", // ZWJ
            "a\u{200E}b", // LRM
            "a\u{200F}b", // RLM
            "a\u{202A}b", // LRE
            "a\u{202B}b", // RLE
            "a\u{202C}b", // PDF
            "a\u{202D}b", // LRO
            "a\u{202E}b", // RLO
            "a\u{2060}b", // WJ
            "a\u{2066}b", // LRI
            "a\u{2067}b", // RLI
            "a\u{2068}b", // FSI
            "a\u{2069}b", // PDI
            "a\u{206F}b", // nominal digit shapes
            "a\u{FEFF}b", // BOM
            "a\u{061C}b", // Arabic Letter Mark
            over_128_ascii.as_str(),
            over_128_cjk.as_str(),
        ] {
            assert!(
                parse_scope_target_name("test", bad).is_err(),
                "expected parse_scope_target_name to reject {bad:?}"
            );
            assert!(
                parse_group_name(bad).is_err(),
                "expected parse_group_name to reject {bad:?}"
            );
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn group_from_env_result_returns_none_only_for_unset_or_empty_and_fails_closed_otherwise() {
        use std::env::VarError;
        use std::ffi::OsString;

        assert_eq!(parse_group_env_result(Err(VarError::NotPresent)), Ok(None));
        assert_eq!(parse_group_env_result(Ok(String::new())), Ok(None));
        assert_eq!(
            parse_group_env_result(Ok("dmz-web".to_string())),
            Ok(Some("dmz-web".to_string()))
        );
        assert_eq!(
            parse_group_env_result(Ok("crm/espocrm".to_string())),
            Ok(Some("crm/espocrm".to_string()))
        );

        // Whitespace-only, trailing newline, wildcard, reserved "fleet", non-UTF8 MUST fail closed
        for bad in [
            " ",
            "   ",
            "\n",
            "prod\n",
            "prod*",
            "prod*\n",
            " dmz-web ",
            "fleet",
            "group:dmz",
            "dmz\u{202E}web",
        ] {
            assert!(
                parse_group_env_result(Ok(bad.to_string())).is_err(),
                "expected group env fail-closed error for {bad:?}"
            );
        }
        assert!(parse_group_env_result(Err(VarError::NotUnicode(OsString::from("bad")))).is_err());
    }
}
