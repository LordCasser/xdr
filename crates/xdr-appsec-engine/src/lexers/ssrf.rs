//! Post-DNS real IPv4/IPv6 (including `::ffff:0:0/96` unwrapping and legacy IP literal forms)
//! and cloud instance metadata (IMDS) SSRF validator.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::fuel::{BudgetExceeded, Fuel};
use crate::lexers::{Finding, truncate_evidence};
use crate::policy::SsrfPolicy;

const CLOUD_IMDS_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "instance-data",
    "metadata.tencentyun.com",
    "metadata.packet.net",
];

/// Evaluates an outbound SSRF connection target after DNS resolution.
pub(crate) fn analyze(
    host_or_url: &str,
    resolved_ips: &[String],
    port: u16,
    policy: &SsrfPolicy,
    fuel: &mut Fuel,
) -> Result<Option<Finding>, BudgetExceeded> {
    fuel.consume_usize(host_or_url.len().max(1))?;

    // Reject ambiguous authority sections containing `\` or `@` (URL parser-differential bypasses
    // such as `http://trusted.host@169.254.169.254/` or `http://169.254.169.254\@trusted.host/`).
    if has_ambiguous_authority(host_or_url) {
        return Ok(Some(Finding {
            rule_id: "ssrf.authority_confusion".to_string(),
            ioa_id: "IOA-APP-SSRF-005".to_string(),
            category: "ssrf".to_string(),
            high_confidence: true,
            detail: format!(
                "outbound URL authority contains ambiguous '@' or '\\' delimiter:{port}"
            ),
            evidence: truncate_evidence(host_or_url, 180),
        }));
    }

    let host = extract_host(host_or_url);
    let allowed_cidrs = parse_cidrs(&policy.allowed_cidrs, fuel)?;

    if !host.is_empty() && is_host_allowed(&host, &policy.allowed_hosts, fuel)? {
        // Even when a hostname is allowlisted, STILL inspect post-DNS `resolved_ips` against
        // cloud IMDS addresses unless explicitly permitted by `allowed_cidrs` (prevents DNS rebinding).
        if policy.block_imds {
            for raw_ip in resolved_ips {
                fuel.consume_usize(raw_ip.len().max(1))?;
                if let Some(ip) = parse_ip_flexible(raw_ip) {
                    let canon = canonicalize_ip(ip);
                    if is_ip_in_cidrs(canon, &allowed_cidrs, fuel)? {
                        continue;
                    }
                    if is_cloud_imds_ip(canon) {
                        return Ok(Some(Finding {
                            rule_id: "ssrf.cloud_imds".to_string(),
                            ioa_id: "IOA-APP-SSRF-001".to_string(),
                            category: "ssrf".to_string(),
                            high_confidence: true,
                            detail: format!(
                                "post-DNS IP `{canon}` (from `{raw_ip}`) targets cloud IMDS:{port}"
                            ),
                            evidence: truncate_evidence(raw_ip, 180),
                        }));
                    }
                }
            }
        }
        return Ok(None);
    }

    // 1. Check cloud metadata hostnames directly.
    if policy.block_imds && !host.is_empty() {
        let host_lower = host.to_ascii_lowercase();
        if CLOUD_IMDS_HOSTS
            .iter()
            .any(|&h| host_lower == h || host_lower.ends_with(&format!(".{h}")))
        {
            return Ok(Some(Finding {
                rule_id: "ssrf.cloud_imds".to_string(),
                ioa_id: "IOA-APP-SSRF-001".to_string(),
                category: "ssrf".to_string(),
                high_confidence: true,
                detail: format!("outbound request targets cloud metadata host `{host}`:{port}"),
                evidence: truncate_evidence(host_or_url, 180),
            }));
        }
    }

    // 2. Collect all candidate IPs: post-DNS resolved IPs + literal IP in host_or_url.
    let mut candidates: Vec<(IpAddr, String)> = Vec::with_capacity(resolved_ips.len() + 1);
    for raw_ip in resolved_ips {
        fuel.consume_usize(raw_ip.len().max(1))?;
        if let Some(ip) = parse_ip_flexible(raw_ip) {
            candidates.push((canonicalize_ip(ip), raw_ip.clone()));
        }
    }
    if !host.is_empty() {
        fuel.consume(2)?;
        if let Some(ip) = parse_ip_flexible(&host) {
            candidates.push((canonicalize_ip(ip), host.clone()));
        }
    }

    // 3. Validate each canonical IP against SSRF policy & CIDR allowlist.
    for (ip, raw_label) in candidates {
        fuel.consume(2)?;
        if is_ip_in_cidrs(ip, &allowed_cidrs, fuel)? {
            continue;
        }
        if let Some(finding) = classify_blocked_ip(ip, &raw_label, port, policy) {
            return Ok(Some(finding));
        }
    }

    Ok(None)
}

fn classify_blocked_ip(
    ip: IpAddr,
    raw_label: &str,
    port: u16,
    policy: &SsrfPolicy,
) -> Option<Finding> {
    if policy.block_imds && is_cloud_imds_ip(ip) {
        return Some(Finding {
            rule_id: "ssrf.cloud_imds".to_string(),
            ioa_id: "IOA-APP-SSRF-001".to_string(),
            category: "ssrf".to_string(),
            high_confidence: true,
            detail: format!("post-DNS IP `{ip}` (from `{raw_label}`) targets cloud IMDS:{port}"),
            evidence: truncate_evidence(raw_label, 180),
        });
    }

    if policy.block_loopback && is_loopback_or_unspecified(ip) {
        return Some(Finding {
            rule_id: "ssrf.loopback".to_string(),
            ioa_id: "IOA-APP-SSRF-002".to_string(),
            category: "ssrf".to_string(),
            high_confidence: true,
            detail: format!("post-DNS IP `{ip}` targets loopback/unspecified address:{port}"),
            evidence: truncate_evidence(raw_label, 180),
        });
    }

    if policy.block_link_local && is_link_local(ip) {
        return Some(Finding {
            rule_id: "ssrf.link_local".to_string(),
            ioa_id: "IOA-APP-SSRF-003".to_string(),
            category: "ssrf".to_string(),
            high_confidence: true,
            detail: format!("post-DNS IP `{ip}` targets link-local network:{port}"),
            evidence: truncate_evidence(raw_label, 180),
        });
    }

    if policy.block_private_rfc1918 && is_private_network(ip) {
        return Some(Finding {
            rule_id: "ssrf.private_network".to_string(),
            ioa_id: "IOA-APP-SSRF-004".to_string(),
            category: "ssrf".to_string(),
            high_confidence: true,
            detail: format!("post-DNS IP `{ip}` targets private RFC1918/CGNAT/ULA network:{port}"),
            evidence: truncate_evidence(raw_label, 180),
        });
    }

    if is_multicast_or_reserved(ip) {
        return Some(Finding {
            rule_id: "ssrf.reserved_network".to_string(),
            ioa_id: "IOA-APP-SSRF-004".to_string(),
            category: "ssrf".to_string(),
            high_confidence: true,
            detail: format!("post-DNS IP `{ip}` targets multicast/broadcast/reserved range:{port}"),
            evidence: truncate_evidence(raw_label, 180),
        });
    }

    None
}

fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            // IPv4-mapped IPv6 (`::ffff:0:0/96`).
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return IpAddr::V4(mapped);
            }
            let segs = v6.segments();
            let octets = v6.octets();
            // SIIT IPv4-translated (`::ffff:0:0:0/96`, RFC 2765).
            if segs[0..6] == [0, 0, 0, 0, 0xffff, 0] {
                return IpAddr::V4(Ipv4Addr::new(
                    octets[12], octets[13], octets[14], octets[15],
                ));
            }
            // NAT64 Well-Known Prefix (`64:ff9b::/96`, RFC 6052).
            if segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
                return IpAddr::V4(Ipv4Addr::new(
                    octets[12], octets[13], octets[14], octets[15],
                ));
            }
            // 6to4 (`2002::/16`, RFC 3056): embedded IPv4 in bytes 2..6.
            if segs[0] == 0x2002 {
                return IpAddr::V4(Ipv4Addr::new(octets[2], octets[3], octets[4], octets[5]));
            }
            // Teredo (`2001:0000::/32`, RFC 4380): obfuscated client IPv4 in bytes 12..16 XOR 0xff.
            if segs[0] == 0x2001 && segs[1] == 0x0000 {
                return IpAddr::V4(Ipv4Addr::new(
                    octets[12] ^ 0xff,
                    octets[13] ^ 0xff,
                    octets[14] ^ 0xff,
                    octets[15] ^ 0xff,
                ));
            }
            // Deprecated IPv4-compatible `::a.b.c.d` except `::` and `::1`.
            if segs[0..6] == [0, 0, 0, 0, 0, 0] && !(segs[6] == 0 && segs[7] <= 1) {
                return IpAddr::V4(Ipv4Addr::new(
                    octets[12], octets[13], octets[14], octets[15],
                ));
            }
            IpAddr::V6(v6)
        }
    }
}

fn is_cloud_imds_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o == [169, 254, 169, 254]
                || o == [169, 254, 170, 2]
                || o == [169, 254, 169, 253]
                || o == [100, 100, 100, 200]
                || o == [192, 0, 0, 192]
        }
        IpAddr::V6(v6) => {
            // AWS EC2 IPv6 IMDS: `fd00:ec2::254`
            v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

fn is_loopback_or_unspecified(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified() || v4.octets()[0] == 0,
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    }
}

fn is_private_network(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // RFC 1918 + RFC 6598 CGNAT (`100.64.0.0/10`).
            v4.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn is_multicast_or_reserved(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            // IPv4 multicast (`224.0.0.0/4`), benchmarking (`198.18.0.0/15`),
            // and reserved/broadcast (`240.0.0.0/4`, includes `255.255.255.255`).
            v4.is_multicast() || (o[0] == 198 && (o[1] & 0xfe) == 18) || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            // IPv6 multicast (`ff00::/8`).
            v6.is_multicast()
        }
    }
}

fn is_host_allowed(
    host: &str,
    allowed_hosts: &[String],
    fuel: &mut Fuel,
) -> Result<bool, BudgetExceeded> {
    let host_lower = host.to_ascii_lowercase();
    for allowed in allowed_hosts {
        fuel.consume(1)?;
        let a = allowed.trim().to_ascii_lowercase();
        if a.is_empty() {
            continue;
        }
        if let Some(suffix) = a.strip_prefix('.') {
            if host_lower == suffix || host_lower.ends_with(&a) {
                return Ok(true);
            }
        } else if host_lower == a {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Returns `true` when the raw URL authority (before `/`, `?`, or `#`) contains `\` or `@`,
/// which trigger host-extraction parser differentials across HTTP client libraries.
fn has_ambiguous_authority(input: &str) -> bool {
    let s = input.trim();
    if s.is_empty() {
        return false;
    }
    let after_scheme = if let Some(idx) = s.find("://") {
        &s[idx + 3..]
    } else {
        s
    };
    let raw_authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    raw_authority.contains('\\') || raw_authority.contains('@')
}

/// Extracts the hostname or IP literal from a URL or bare `host[:port]` string.
fn extract_host(input: &str) -> String {
    let s = input.trim();
    if s.is_empty() {
        return String::new();
    }

    // Strip URL scheme if present (`http://`, `https://`, `gopher://`, etc.).
    let after_scheme = if let Some(idx) = s.find("://") {
        &s[idx + 3..]
    } else {
        s
    };

    // Strip path/backslash/query/fragment.
    let authority = after_scheme
        .split(['/', '\\', '?', '#'])
        .next()
        .unwrap_or(after_scheme);

    // Strip userinfo (`user:pass@`) defensively if called directly.
    let host_port = authority.rsplit('@').next().unwrap_or(authority);

    // Bracketed IPv6 literal `[::1]:8080`.
    if let Some(rest) = host_port.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
        return rest.to_string();
    }

    // Unbracketed bare IPv6 (contains >= 2 colons).
    if host_port.bytes().filter(|&b| b == b':').count() >= 2 {
        return host_port.to_string();
    }

    // Standard `host:port`.
    if let Some((h, _p)) = host_port.rsplit_once(':') {
        h.trim_end_matches('.').to_string()
    } else {
        host_port.trim_end_matches('.').to_string()
    }
}

/// Parses standard IPv4/IPv6 plus legacy decimal/hex/octal IPv4 encodings used in SSRF bypasses.
fn parse_ip_flexible(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.is_empty() {
        return None;
    }
    // Strip IPv6 zone index (`fe80::1%eth0`).
    let no_zone = trimmed.split('%').next().unwrap_or(trimmed);

    if let Ok(ip) = no_zone.parse::<IpAddr>() {
        return Some(ip);
    }

    // Single integer IPv4 (decimal `2852039166`, hex `0xa9fea9fe`, or octal `025177524776`).
    if !no_zone.contains('.') && !no_zone.contains(':') {
        if let Some(val) = parse_c_u32(no_zone) {
            return Some(IpAddr::V4(Ipv4Addr::from(val)));
        }
        return None;
    }

    // Dotted octal/hex/shortened IPv4 (`0251.0376.0251.0376`, `0x7f.0.0.1`, `127.1`).
    if no_zone.contains('.') && !no_zone.contains(':') {
        let parts: Vec<&str> = no_zone.split('.').collect();
        if (2..=4).contains(&parts.len()) {
            let mut vals = Vec::with_capacity(parts.len());
            for part in &parts {
                vals.push(parse_c_u32(part)?);
            }
            let ip_u32 = match vals.as_slice() {
                [a, b] if *a <= 0xff && *b <= 0x00ff_ffff => (*a << 24) | *b,
                [a, b, c] if *a <= 0xff && *b <= 0xff && *c <= 0xffff => {
                    (*a << 24) | (*b << 16) | *c
                }
                [a, b, c, d] if *a <= 0xff && *b <= 0xff && *c <= 0xff && *d <= 0xff => {
                    (*a << 24) | (*b << 16) | (*c << 8) | *d
                }
                _ => return None,
            };
            return Some(IpAddr::V4(Ipv4Addr::from(ip_u32)));
        }
    }

    None
}

fn parse_c_u32(s: &str) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else if s.starts_with('0') && s.len() > 1 {
        u32::from_str_radix(&s[1..], 8).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

#[derive(Clone, Copy)]
enum Cidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

fn parse_cidrs(raw_cidrs: &[String], fuel: &mut Fuel) -> Result<Vec<Cidr>, BudgetExceeded> {
    let mut out = Vec::with_capacity(raw_cidrs.len());
    for raw in raw_cidrs {
        fuel.consume(1)?;
        let Some((ip_part, prefix_part)) = raw.trim().split_once('/') else {
            if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                match canonicalize_ip(ip) {
                    IpAddr::V4(v4) => out.push(Cidr::V4 {
                        network: u32::from(v4),
                        mask: u32::MAX,
                    }),
                    IpAddr::V6(v6) => out.push(Cidr::V6 {
                        network: u128::from(v6),
                        mask: u128::MAX,
                    }),
                }
            }
            continue;
        };
        let Ok(ip) = ip_part.trim().parse::<IpAddr>() else {
            continue;
        };
        let Ok(prefix) = prefix_part.trim().parse::<u32>() else {
            continue;
        };
        match ip {
            IpAddr::V4(v4) if prefix <= 32 => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                out.push(Cidr::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                });
            }
            IpAddr::V6(v6) if prefix <= 128 => {
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                out.push(Cidr::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                });
            }
            _ => {}
        }
    }
    Ok(out)
}

fn is_ip_in_cidrs(ip: IpAddr, cidrs: &[Cidr], fuel: &mut Fuel) -> Result<bool, BudgetExceeded> {
    for cidr in cidrs {
        fuel.consume(1)?;
        match (ip, *cidr) {
            (IpAddr::V4(v4), Cidr::V4 { network, mask }) if (u32::from(v4) & mask) == network => {
                return Ok(true);
            }
            (IpAddr::V6(v6), Cidr::V6 { network, mask }) if (u128::from(v6) & mask) == network => {
                return Ok(true);
            }
            _ => {}
        }
    }
    Ok(false)
}
