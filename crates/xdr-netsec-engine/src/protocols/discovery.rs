//! Passive `Fact -> Claim` network asset discovery (`AssetRegistry`) supporting
//! SSH banners, DHCP (`Option 12` Hostname, `Option 55` PRL fingerprint, `Option 81` FQDN),
//! mDNS, NBNS, SMB2 NTLM Type-2 `CHALLENGE`, FTP banners, and HTTP `Server` headers.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

use crate::frame::{read_u16_be, read_u32_be};
use crate::protocols::dns::decode_dns_name;

/// Maximum deduplicated [`AssetClaim`] IP entries held in [`AssetRegistry`].
pub const MAX_ASSET_CLAIMS: usize = 16_384;
/// Maximum values retained per attribute vector on a single [`AssetClaim`].
const MAX_CLAIM_ITEMS: usize = 16;

/// Protocol source that produced a passive [`AssetFact`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetFactSource {
    SshBanner,
    Dhcp,
    Mdns,
    Nbns,
    SmbNtlmChallenge,
    FtpBanner,
    HttpServer,
}

/// Single passive observation extracted from network traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetFact {
    pub ip: IpAddr,
    pub source: AssetFactSource,
    pub hostname: Option<String>,
    pub domain: Option<String>,
    pub os_hint: Option<String>,
    pub service_banner: Option<String>,
    pub dhcp_fingerprint: Option<String>,
    pub observed_port: Option<u16>,
    pub ts_ns: u64,
}

/// Deduplicated passive asset claim per IP address (maps to OCSF `5001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetClaim {
    pub ip: IpAddr,
    pub hostnames: Vec<String>,
    pub domains: Vec<String>,
    pub os_hints: Vec<String>,
    pub service_banners: Vec<String>,
    pub dhcp_fingerprints: Vec<String>,
    pub open_ports: Vec<u16>,
    pub sources: Vec<AssetFactSource>,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
}

#[derive(Debug)]
struct RegistryEntry {
    claim: AssetClaim,
    dirty: bool,
    touch_gen: u64,
}

/// Bounded passive asset registry merging `AssetFact`s into deduplicated `AssetClaim`s
/// with O(1) amortized generation-tagged LRU eviction (`R-L4-C11`).
#[derive(Debug, Default)]
pub struct AssetRegistry {
    entries: HashMap<IpAddr, RegistryEntry>,
    lru: VecDeque<(IpAddr, u64)>,
    next_gen: u64,
}

impl AssetRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            lru: VecDeque::new(),
            next_gen: 1,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Merges a passive [`AssetFact`] into the deduplicated [`AssetClaim`] for `fact.ip`.
    pub fn observe(&mut self, fact: AssetFact) {
        if !self.entries.contains_key(&fact.ip) && self.entries.len() >= MAX_ASSET_CLAIMS {
            self.evict_one_lru();
        }

        let epoch = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        self.push_lru(fact.ip, epoch);

        let entry = self
            .entries
            .entry(fact.ip)
            .or_insert_with(|| RegistryEntry {
                claim: AssetClaim {
                    ip: fact.ip,
                    hostnames: Vec::new(),
                    domains: Vec::new(),
                    os_hints: Vec::new(),
                    service_banners: Vec::new(),
                    dhcp_fingerprints: Vec::new(),
                    open_ports: Vec::new(),
                    sources: Vec::new(),
                    first_seen_ns: fact.ts_ns,
                    last_seen_ns: fact.ts_ns,
                },
                dirty: true,
                touch_gen: epoch,
            });
        entry.touch_gen = epoch;

        let c = &mut entry.claim;
        if fact.ts_ns > c.last_seen_ns {
            c.last_seen_ns = fact.ts_ns;
        }
        if fact.ts_ns < c.first_seen_ns {
            c.first_seen_ns = fact.ts_ns;
        }

        let mut changed = false;
        changed |= push_bounded_unique(&mut c.sources, fact.source);
        if let Some(h) = fact.hostname.and_then(|s| sanitize_text(&s, 128)) {
            changed |= push_bounded_unique(&mut c.hostnames, h);
        }
        if let Some(d) = fact.domain.and_then(|s| sanitize_text(&s, 128)) {
            changed |= push_bounded_unique(&mut c.domains, d);
        }
        if let Some(os) = fact.os_hint.and_then(|s| sanitize_text(&s, 128)) {
            changed |= push_bounded_unique(&mut c.os_hints, os);
        }
        if let Some(b) = fact.service_banner.and_then(|s| sanitize_text(&s, 200)) {
            changed |= push_bounded_unique(&mut c.service_banners, b);
        }
        if let Some(fp) = fact.dhcp_fingerprint.and_then(|s| sanitize_text(&s, 160)) {
            changed |= push_bounded_unique(&mut c.dhcp_fingerprints, fp);
        }
        if let Some(port) = fact.observed_port
            && port != 0
        {
            changed |= push_bounded_unique(&mut c.open_ports, port);
        }

        if changed {
            entry.dirty = true;
        }
    }

    /// Drains all updated [`AssetClaim`]s since the last drain.
    pub fn drain_claims(&mut self) -> Vec<AssetClaim> {
        let mut out = Vec::new();
        for entry in self.entries.values_mut() {
            if entry.dirty {
                entry.dirty = false;
                out.push(entry.claim.clone());
            }
        }
        out
    }

    fn push_lru(&mut self, ip: IpAddr, epoch: u64) {
        self.lru.push_back((ip, epoch));
        if self.lru.len() > MAX_ASSET_CLAIMS * 4 {
            self.lru
                .retain(|(k, g)| self.entries.get(k).is_some_and(|e| e.touch_gen == *g));
        }
    }

    fn evict_one_lru(&mut self) {
        while let Some((k, g)) = self.lru.pop_front() {
            if self.entries.get(&k).is_some_and(|e| e.touch_gen == g) {
                self.entries.remove(&k);
                return;
            }
        }
        if let Some(any_key) = self.entries.keys().next().copied() {
            self.entries.remove(&any_key);
        }
    }
}

fn push_bounded_unique<T: PartialEq>(vec: &mut Vec<T>, item: T) -> bool {
    if vec.len() >= MAX_CLAIM_ITEMS || vec.contains(&item) {
        return false;
    }
    vec.push(item);
    true
}

fn sanitize_text(raw: &str, max_len: usize) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|&c| !c.is_control())
        .take(max_len)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Extracts an SSH identification banner (`SSH-2.0-...`) and optional OS hint.
#[must_use]
pub fn parse_ssh_banner(
    payload: &[u8],
    src_ip: IpAddr,
    src_port: u16,
    ts_ns: u64,
) -> Option<(String, AssetFact)> {
    if !payload.starts_with(b"SSH-") {
        return None;
    }
    let line_end = payload
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(payload.len())
        .min(255);
    let raw = payload.get(..line_end)?;
    let banner = std::str::from_utf8(raw).ok()?.trim().to_string();
    if banner.len() < 7 {
        return None;
    }

    let lower = banner.to_ascii_lowercase();
    let os_hint = if lower.contains("ubuntu") {
        Some("Ubuntu Linux".to_string())
    } else if lower.contains("debian") {
        Some("Debian Linux".to_string())
    } else if lower.contains("freebsd") {
        Some("FreeBSD".to_string())
    } else if lower.contains("windows") {
        Some("Windows".to_string())
    } else {
        None
    };

    let fact = AssetFact {
        ip: src_ip,
        source: AssetFactSource::SshBanner,
        hostname: None,
        domain: None,
        os_hint,
        service_banner: Some(banner.clone()),
        dhcp_fingerprint: None,
        observed_port: Some(src_port),
        ts_ns,
    };
    Some((banner, fact))
}

/// Detects an RFC 4253 binary SSH `SSH_MSG_NEWKEYS` (message type `21`) packet
/// inside `payload` (scanning past any preceding cleartext banner or key-exchange packets).
#[must_use]
pub fn contains_ssh_newkeys(payload: &[u8]) -> bool {
    let mut tracker = SshKexTracker::default();
    tracker.feed(payload);
    tracker.newkeys_seen
}

/// Parses RFC 4253 binary SSH packets in `payload` and returns `true` if an
/// `SSH_MSG_KEXINIT` (type `20`) message advertises `"none"` in either
/// `encryption_algorithms_client_to_server` or `encryption_algorithms_server_to_client`
/// (`R-L4-C05`).
#[must_use]
pub fn ssh_kexinit_offers_none_cipher(payload: &[u8]) -> bool {
    let mut tracker = SshKexTracker::default();
    tracker.feed(payload);
    tracker.none_cipher_offered
}

/// Maximum bytes buffered per direction while reassembling pre-`NEWKEYS` SSH
/// binary packets (`SSH_MSG_KEXINIT` / `SSH_MSG_NEWKEYS`).
const MAX_SSH_KEX_BUF: usize = 8_192;

/// Bounded per-direction RFC 4253 SSH key-exchange inspector tracking
/// `SSH_MSG_KEXINIT` (`20`, checking for `"none"` encryption) and
/// `SSH_MSG_NEWKEYS` (`21`) across split or coalesced TCP segments (`R-L4-C05`).
#[derive(Debug, Default)]
pub struct SshKexTracker {
    buf: Vec<u8>,
    banner_skipped: bool,
    pub kexinit_seen: bool,
    pub none_cipher_offered: bool,
    pub newkeys_seen: bool,
}

impl SshKexTracker {
    pub fn on_gap(&mut self) {
        self.buf.clear();
    }

    pub fn clear_buf(&mut self) {
        self.buf.clear();
        self.buf.shrink_to_fit();
    }

    /// Feeds contiguous TCP stream bytes for one SSH direction prior to `NEWKEYS`.
    pub fn feed(&mut self, chunk: &[u8]) {
        if self.newkeys_seen || chunk.is_empty() {
            return;
        }
        if self.buf.len().saturating_add(chunk.len()) > MAX_SSH_KEX_BUF {
            self.buf.clear();
            return;
        }
        self.buf.extend_from_slice(chunk);

        // Skip leading ASCII `SSH-...` identification line if present.
        if !self.banner_skipped {
            if self.buf.starts_with(b"SSH-") {
                let Some(nl) = self.buf.iter().position(|&b| b == b'\n') else {
                    return;
                };
                self.buf.drain(..=nl);
                self.banner_skipped = true;
            } else if self.buf.len() >= 4 {
                // Mid-stream binary packet without leading ASCII banner.
                self.banner_skipped = true;
            } else {
                return;
            }
        }

        let mut pkts = 0usize;
        while self.buf.len() >= 6 && pkts < 32 {
            pkts += 1;
            let Some(pkt_len) = read_u32_be(&self.buf, 0).and_then(|v| usize::try_from(v).ok())
            else {
                self.buf.clear();
                break;
            };
            if !(2..=65_536).contains(&pkt_len) {
                self.buf.clear();
                break;
            }
            let Some(total_len) = 4usize.checked_add(pkt_len) else {
                self.buf.clear();
                break;
            };
            if self.buf.len() < total_len {
                // Wait for next TCP segment to complete binary SSH packet.
                break;
            }
            let pad_len = usize::from(self.buf.get(4).copied().unwrap_or(255));
            let payload_end = total_len.saturating_sub(pad_len);
            if pad_len < pkt_len
                && payload_end > 5
                && let Some(payload) = self.buf.get(5..payload_end)
            {
                let msg_type = payload.first().copied().unwrap_or(0);
                match msg_type {
                    20 => {
                        self.kexinit_seen = true;
                        if parse_ssh_kexinit_has_none_cipher(payload) {
                            self.none_cipher_offered = true;
                        }
                    }
                    21 if pkt_len <= 64 => {
                        self.newkeys_seen = true;
                        self.buf.clear();
                        return;
                    }
                    _ => {}
                }
            }
            self.buf.drain(..total_len);
        }
    }
}

/// Parses an RFC 4253 §7.1 `SSH_MSG_KEXINIT` payload (`payload[0] == 20`) and
/// returns `true` if `"none"` appears in either `encryption_algorithms_client_to_server`
/// or `encryption_algorithms_server_to_client`.
fn parse_ssh_kexinit_has_none_cipher(payload: &[u8]) -> bool {
    // 1 byte msg_type (20) + 16 bytes cookie = 17 bytes before first name-list.
    if payload.len() < 17 || payload.first() != Some(&20) {
        return false;
    }
    let mut pos = 17usize;
    for list_idx in 0..4usize {
        let Some(list_len) = read_u32_be(payload, pos).and_then(|v| usize::try_from(v).ok()) else {
            return false;
        };
        let Some(start) = pos.checked_add(4) else {
            return false;
        };
        let Some(end) = start.checked_add(list_len) else {
            return false;
        };
        let Some(raw) = payload.get(start..end) else {
            return false;
        };
        pos = end;

        // list_idx 2 = encryption_algorithms_client_to_server
        // list_idx 3 = encryption_algorithms_server_to_client
        if matches!(list_idx, 2 | 3)
            && let Ok(text) = std::str::from_utf8(raw)
            && text
                .split(',')
                .any(|alg| alg.trim().eq_ignore_ascii_case("none"))
        {
            return true;
        }
    }
    false
}

/// Parses a DHCP packet (RFC 2131/2132) extracting `Option 12` (Hostname),
/// `Option 55` (Parameter Request List fingerprint), and `Option 81` (FQDN).
#[must_use]
pub fn parse_dhcp_fact(payload: &[u8], fallback_src_ip: IpAddr, ts_ns: u64) -> Option<AssetFact> {
    if payload.len() < 240 {
        return None;
    }
    let op = *payload.first()?;
    if op != 1 && op != 2 {
        return None;
    }
    if payload.get(236..240) != Some(&[99, 130, 83, 99]) {
        return None;
    }

    let ciaddr = read_u32_be(payload, 12).map(Ipv4Addr::from)?;
    let yiaddr = read_u32_be(payload, 16).map(Ipv4Addr::from)?;

    let mut req_ip: Option<Ipv4Addr> = None;
    let mut hostname: Option<String> = None;
    let mut domain: Option<String> = None;
    let mut prl: Option<String> = None;

    let mut pos = 240usize;
    let mut steps = 0usize;
    while pos < payload.len() && steps < 128 {
        steps += 1;
        let opt = *payload.get(pos)?;
        pos += 1;
        if opt == 0 {
            continue; // Pad
        }
        if opt == 255 {
            break; // End
        }
        let len = usize::from(*payload.get(pos)?);
        pos += 1;
        let end = pos.checked_add(len)?;
        let data = payload.get(pos..end)?;
        pos = end;

        match opt {
            12 if !data.is_empty() => {
                hostname = Some(String::from_utf8_lossy(data).into_owned());
            }
            50 if data.len() == 4 => {
                let bytes: [u8; 4] = data.try_into().ok()?;
                req_ip = Some(Ipv4Addr::from(bytes));
            }
            55 if !data.is_empty() => {
                let list: Vec<String> = data.iter().map(|b| b.to_string()).collect();
                prl = Some(list.join(","));
            }
            81 if data.len() > 3 => {
                // Option 81: flags(1) + rcode1(1) + rcode2(1) + FQDN
                let fqdn = String::from_utf8_lossy(data.get(3..).unwrap_or(&[])).into_owned();
                let trimmed = fqdn.trim_matches('.').to_string();
                if !trimmed.is_empty() {
                    if let Some((host, dom)) = trimmed.split_once('.') {
                        if hostname.is_none() {
                            hostname = Some(host.to_string());
                        }
                        domain = Some(dom.to_string());
                    } else if hostname.is_none() {
                        hostname = Some(trimmed);
                    }
                }
            }
            _ => {}
        }
    }

    if hostname.is_none() && domain.is_none() && prl.is_none() {
        return None;
    }

    let ip = if !ciaddr.is_unspecified() {
        IpAddr::V4(ciaddr)
    } else if !yiaddr.is_unspecified() {
        IpAddr::V4(yiaddr)
    } else if let Some(r) = req_ip {
        IpAddr::V4(r)
    } else {
        fallback_src_ip
    };

    Some(AssetFact {
        ip,
        source: AssetFactSource::Dhcp,
        hostname,
        domain,
        os_hint: None,
        service_banner: None,
        dhcp_fingerprint: prl,
        observed_port: None,
        ts_ns,
    })
}

/// Extracts passive hostname facts from mDNS (UDP 5353) responses/queries.
#[must_use]
pub fn parse_mdns_facts(payload: &[u8], src_ip: IpAddr, ts_ns: u64) -> Vec<AssetFact> {
    let mut facts = Vec::new();
    if payload.len() < 12 {
        return facts;
    }
    let qdcount = usize::from(read_u16_be(payload, 4).unwrap_or(0));
    let ancount = usize::from(read_u16_be(payload, 6).unwrap_or(0));
    let mut pos = 12usize;

    for _ in 0..qdcount.min(16) {
        let Ok((name, next)) = decode_dns_name(payload, pos) else {
            return facts;
        };
        pos = match next.checked_add(4) {
            Some(p) if p <= payload.len() => p,
            _ => return facts,
        };
        if name.ends_with(".local") && ancount == 0 {
            facts.push(AssetFact {
                ip: src_ip,
                source: AssetFactSource::Mdns,
                hostname: Some(name),
                domain: Some("local".to_string()),
                os_hint: None,
                service_banner: None,
                dhcp_fingerprint: None,
                observed_port: Some(5353),
                ts_ns,
            });
        }
    }

    for _ in 0..ancount.min(32) {
        let Ok((name, next)) = decode_dns_name(payload, pos) else {
            break;
        };
        let Some(rtype) = read_u16_be(payload, next) else {
            break;
        };
        let Some(rdlen) = read_u16_be(payload, next + 8).map(usize::from) else {
            break;
        };
        let Some(rdata_start) = next.checked_add(10) else {
            break;
        };
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            break;
        };
        let Some(rdata) = payload.get(rdata_start..rdata_end) else {
            break;
        };
        pos = rdata_end;

        let target_ip = match (rtype, rdata.len()) {
            (1, 4) => <[u8; 4]>::try_from(rdata)
                .ok()
                .map(|arr| IpAddr::V4(Ipv4Addr::from(arr))),
            (28, 16) => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(rdata);
                Some(IpAddr::V6(std::net::Ipv6Addr::from(arr)))
            }
            _ => None,
        };

        if let Some(ip) = target_ip
            && !name.is_empty()
        {
            facts.push(AssetFact {
                ip,
                source: AssetFactSource::Mdns,
                hostname: Some(name),
                domain: Some("local".to_string()),
                os_hint: None,
                service_banner: None,
                dhcp_fingerprint: None,
                observed_port: Some(5353),
                ts_ns,
            });
        }
    }

    facts
}

/// Extracts NetBIOS hostnames from NBNS (UDP 137) RFC 1001/1002 packets.
#[must_use]
pub fn parse_nbns_facts(payload: &[u8], src_ip: IpAddr, ts_ns: u64) -> Vec<AssetFact> {
    let mut facts = Vec::new();
    if payload.len() < 12 {
        return facts;
    }
    let qdcount = usize::from(read_u16_be(payload, 4).unwrap_or(0));
    let ancount = usize::from(read_u16_be(payload, 6).unwrap_or(0));
    let mut pos = 12usize;

    for _ in 0..qdcount.min(8) {
        let Ok((encoded, next)) = decode_dns_name(payload, pos) else {
            return facts;
        };
        pos = match next.checked_add(4) {
            Some(p) if p <= payload.len() => p,
            _ => return facts,
        };
        if let Some(nb_name) = decode_netbios_first_level(&encoded)
            && ancount == 0
        {
            facts.push(AssetFact {
                ip: src_ip,
                source: AssetFactSource::Nbns,
                hostname: Some(nb_name),
                domain: None,
                os_hint: None,
                service_banner: None,
                dhcp_fingerprint: None,
                observed_port: Some(137),
                ts_ns,
            });
        }
    }

    for _ in 0..ancount.min(8) {
        let Ok((encoded, next)) = decode_dns_name(payload, pos) else {
            break;
        };
        let Some(rdlen) = read_u16_be(payload, next + 8).map(usize::from) else {
            break;
        };
        let Some(rdata_start) = next.checked_add(10) else {
            break;
        };
        let Some(rdata_end) = rdata_start.checked_add(rdlen) else {
            break;
        };
        let Some(rdata) = payload.get(rdata_start..rdata_end) else {
            break;
        };
        pos = rdata_end;

        if let Some(nb_name) = decode_netbios_first_level(&encoded) {
            // NBNS NB record RDATA is 2 bytes flags + 4 bytes IPv4.
            let target_ip = rdata
                .get(2..6)
                .and_then(|s| <[u8; 4]>::try_from(s).ok())
                .map_or(src_ip, |arr| IpAddr::V4(Ipv4Addr::from(arr)));
            facts.push(AssetFact {
                ip: target_ip,
                source: AssetFactSource::Nbns,
                hostname: Some(nb_name),
                domain: None,
                os_hint: None,
                service_banner: None,
                dhcp_fingerprint: None,
                observed_port: Some(137),
                ts_ns,
            });
        }
    }

    facts
}

/// Decodes an RFC 1001 32-character NetBIOS first-level encoded label.
fn decode_netbios_first_level(label: &str) -> Option<String> {
    let first = label.split('.').next()?.to_ascii_uppercase();
    let bytes = first.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    let mut decoded = Vec::with_capacity(16);
    for &[b0, b1] in bytes.as_chunks::<2>().0 {
        let hi = b0.checked_sub(b'A')?;
        let lo = b1.checked_sub(b'A')?;
        if hi > 15 || lo > 15 {
            return None;
        }
        decoded.push((hi << 4) | lo);
    }
    // Strip the 16th NetBIOS suffix byte and trailing ASCII spaces.
    let name_part = decoded.get(..15)?;
    let s = String::from_utf8_lossy(name_part).trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dhcp_ssh_nbns_merge_into_deduplicated_asset_claims() {
        let mut reg = AssetRegistry::new();
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42));

        // 1. SSH banner
        let (banner, ssh_fact) =
            parse_ssh_banner(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n", ip, 22, 100)
                .expect("ssh fact");
        assert_eq!(banner, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13");
        reg.observe(ssh_fact);

        // 2. DHCP packet with Option 12, Option 55, Option 81
        let mut dhcp = vec![0u8; 240];
        dhcp[0] = 1; // BOOTREQUEST
        dhcp[12..16].copy_from_slice(&[10, 0, 0, 42]);
        dhcp[236..240].copy_from_slice(&[99, 130, 83, 99]);
        dhcp.extend_from_slice(&[12, 6]);
        dhcp.extend_from_slice(b"ws-042");
        dhcp.extend_from_slice(&[55, 4, 1, 3, 6, 15]);
        dhcp.extend_from_slice(&[81, 18, 0, 0, 0]);
        dhcp.extend_from_slice(b"ws-042.corp.lan");
        dhcp.push(255);
        let dhcp_fact = parse_dhcp_fact(&dhcp, ip, 200).expect("dhcp fact");
        reg.observe(dhcp_fact);

        let claims = reg.drain_claims();
        assert_eq!(claims.len(), 1);
        let claim = &claims[0];
        assert_eq!(claim.ip, ip);
        assert_eq!(claim.hostnames, vec!["ws-042"]);
        assert_eq!(claim.domains, vec!["corp.lan"]);
        assert_eq!(claim.os_hints, vec!["Ubuntu Linux"]);
        assert_eq!(claim.dhcp_fingerprints, vec!["1,3,6,15"]);
        assert_eq!(claim.open_ports, vec![22]);
        assert!(reg.drain_claims().is_empty());

        // R-L4-C05: SSH_MSG_KEXINIT with "none" encryption algorithm detected cleanly.
        let build_kexinit = |enc_c2s: &str, enc_s2c: &str| -> Vec<u8> {
            let mut payload = vec![20u8];
            payload.extend_from_slice(&[0xab; 16]); // cookie
            for list in [
                "curve25519-sha256",
                "ssh-ed25519",
                enc_c2s,
                enc_s2c,
                "hmac-sha2-256",
                "hmac-sha2-256",
                "none",
                "none",
                "",
                "",
            ] {
                payload.extend_from_slice(&(list.len() as u32).to_be_bytes());
                payload.extend_from_slice(list.as_bytes());
            }
            payload.push(0); // first_kex_packet_follows
            payload.extend_from_slice(&0u32.to_be_bytes());
            let pad_len = 8usize;
            let pkt_len = (1 + payload.len() + pad_len) as u32;
            let mut pkt = Vec::new();
            pkt.extend_from_slice(&pkt_len.to_be_bytes());
            pkt.push(pad_len as u8);
            pkt.extend_from_slice(&payload);
            pkt.extend_from_slice(&vec![0u8; pad_len]);
            pkt
        };
        let safe_kex = build_kexinit("aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com");
        let none_kex = build_kexinit("aes128-ctr,none", "aes128-ctr");
        assert!(!ssh_kexinit_offers_none_cipher(&safe_kex));
        assert!(ssh_kexinit_offers_none_cipher(&none_kex));
    }
}
