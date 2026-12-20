//! UDP & TCP DNS wire dissector with 16-hop compression pointer loop guard and
//! Shannon entropy / long-label / burst DNS tunneling & DGA detector.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::frame::read_u16_be;

/// Hard maximum compression pointer jumps permitted per DNS name.
pub const MAX_DNS_POINTER_HOPS: usize = 16;
/// Maximum DNS presentation name length per RFC 1035.
const MAX_DNS_NAME_LEN: usize = 255;
/// Maximum distinct apex domains tracked in [`DnsTunnelTracker`].
const MAX_APEX_TRACKED: usize = 4_096;
/// Sliding window for distinct high-entropy subdomain burst tracking (`60s`).
const DNS_BURST_WINDOW_NS: u64 = 60_000_000_000;
/// Minimum distinct high-entropy subdomains under one apex before burst alert fires.
const DNS_BURST_DISTINCT_THRESHOLD: usize = 8;

/// Errors returned while decoding hostile or malformed DNS messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsError {
    Truncated,
    CompressionLoop,
    InvalidLabel,
}

/// Parsed DNS query or response record emitted in [`crate::WorkerOutput::dns_events`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsTransaction {
    pub community_id: String,
    pub tx_id: u16,
    pub is_response: bool,
    pub rcode: u8,
    pub qname: String,
    pub qtype: u16,
    pub answers: Vec<String>,
    pub max_label_entropy: f64,
    pub max_label_len: usize,
    pub ts_ns: u64,
}

/// Alert emitted when [`DnsTunnelTracker`] detects DNS tunneling or DGA activity.
#[derive(Debug, Clone, PartialEq)]
pub struct DnsTunnelAlert {
    pub qname: String,
    pub entropy: f64,
    pub label_len: usize,
    pub detail: String,
}

/// Maximum buffered DNS-over-TCP stream bytes per direction (`64 KiB`).
const MAX_TCP_DNS_BUF: usize = 65_536;

/// Stateful RFC 1035 §4.2.2 DNS-over-TCP 2-byte length-prefixed message framer (`R-L4-08`).
#[derive(Debug, Default)]
pub struct TcpDnsFramer {
    buf: Vec<u8>,
}

impl TcpDnsFramer {
    pub fn on_gap(&mut self) {
        self.buf.clear();
    }

    /// Feeds contiguous TCP bytes and yields zero or more complete raw DNS messages.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if chunk.is_empty() {
            return out;
        }
        if self.buf.len().saturating_add(chunk.len()) > MAX_TCP_DNS_BUF {
            self.buf.clear();
        }
        self.buf.extend_from_slice(chunk);

        let mut safety = 0usize;
        while self.buf.len() >= 2 && safety < 32 {
            safety += 1;
            let msg_len = usize::from(read_u16_be(&self.buf, 0).unwrap_or(0));
            if !(12..=MAX_TCP_DNS_BUF).contains(&msg_len) {
                self.buf.clear();
                break;
            }
            let total = 2usize.saturating_add(msg_len);
            if self.buf.len() < total {
                break;
            }
            if let Some(msg) = self.buf.get(2..total) {
                out.push(msg.to_vec());
            }
            self.buf.drain(..total);
        }
        out
    }
}

/// Quick structural check used by Port-as-Hint L7 sniffing.
#[must_use]
pub fn looks_like_dns(payload: &[u8]) -> bool {
    if payload.len() < 12 {
        return false;
    }
    let qd = read_u16_be(payload, 4).unwrap_or(0);
    let an = read_u16_be(payload, 6).unwrap_or(0);
    let ns = read_u16_be(payload, 8).unwrap_or(0);
    let ar = read_u16_be(payload, 10).unwrap_or(0);
    let total_rr = u32::from(qd) + u32::from(an) + u32::from(ns) + u32::from(ar);
    if total_rr == 0 || qd > 16 || total_rr > 128 {
        return false;
    }
    if qd > 0 {
        decode_dns_name(payload, 12).is_ok()
    } else {
        true
    }
}

/// Parses a UDP or TCP DNS message (stripping the 2-byte TCP length prefix when `is_tcp`).
pub fn parse_dns_message(
    raw: &[u8],
    is_tcp: bool,
    community_id: &str,
    ts_ns: u64,
) -> Result<DnsTransaction, DnsError> {
    let msg = if is_tcp {
        if raw.len() < 14 {
            return Err(DnsError::Truncated);
        }
        let msg_len = usize::from(read_u16_be(raw, 0).ok_or(DnsError::Truncated)?);
        let end = 2usize.checked_add(msg_len).ok_or(DnsError::Truncated)?;
        raw.get(2..end).ok_or(DnsError::Truncated)?
    } else {
        raw
    };

    if msg.len() < 12 {
        return Err(DnsError::Truncated);
    }

    let tx_id = read_u16_be(msg, 0).ok_or(DnsError::Truncated)?;
    let flags = read_u16_be(msg, 2).ok_or(DnsError::Truncated)?;
    let is_response = (flags & 0x8000) != 0;
    let rcode = (flags & 0x000f) as u8;
    let qdcount = usize::from(read_u16_be(msg, 4).ok_or(DnsError::Truncated)?);
    let ancount = usize::from(read_u16_be(msg, 6).ok_or(DnsError::Truncated)?);

    let mut pos = 12usize;
    let mut qname = String::new();
    let mut qtype = 0u16;

    for idx in 0..qdcount.min(16) {
        let (name, next) = decode_dns_name(msg, pos)?;
        let qt = read_u16_be(msg, next).ok_or(DnsError::Truncated)?;
        let _qc = read_u16_be(msg, next + 2).ok_or(DnsError::Truncated)?;
        pos = next.checked_add(4).ok_or(DnsError::Truncated)?;
        if idx == 0 {
            qname = name;
            qtype = qt;
        }
    }

    let mut answers = Vec::new();
    for _ in 0..ancount.min(32) {
        let (_, next) = decode_dns_name(msg, pos)?;
        let rtype = read_u16_be(msg, next).ok_or(DnsError::Truncated)?;
        let rdlen = usize::from(read_u16_be(msg, next + 8).ok_or(DnsError::Truncated)?);
        let rdata_start = next.checked_add(10).ok_or(DnsError::Truncated)?;
        let rdata_end = rdata_start.checked_add(rdlen).ok_or(DnsError::Truncated)?;
        let rdata = msg.get(rdata_start..rdata_end).ok_or(DnsError::Truncated)?;

        match rtype {
            // A
            1 if rdata.len() == 4 => {
                if let Ok(arr) = <[u8; 4]>::try_from(rdata) {
                    answers.push(Ipv4Addr::from(arr).to_string());
                }
            }
            // AAAA
            28 if rdata.len() == 16 => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(rdata);
                answers.push(Ipv6Addr::from(arr).to_string());
            }
            // CNAME (5) / NS (2) / PTR (12)
            2 | 5 | 12 => {
                if let Ok((target, _)) = decode_dns_name(msg, rdata_start) {
                    answers.push(target);
                }
            }
            // TXT (16)
            16 => {
                let mut tpos = 0usize;
                let mut combined = String::new();
                while tpos < rdata.len() {
                    let tlen = usize::from(rdata.get(tpos).copied().unwrap_or(0));
                    tpos += 1;
                    let Some(end) = tpos.checked_add(tlen) else {
                        break;
                    };
                    let Some(chunk) = rdata.get(tpos..end) else {
                        break;
                    };
                    combined.push_str(&String::from_utf8_lossy(chunk));
                    tpos = end;
                }
                if !combined.is_empty() {
                    answers.push(combined);
                }
            }
            _ => {}
        }

        pos = rdata_end;
    }

    let (max_label_entropy, max_label_len) = subdomain_entropy_metrics(&qname);

    Ok(DnsTransaction {
        community_id: community_id.to_string(),
        tx_id,
        is_response,
        rcode,
        qname,
        qtype,
        answers,
        max_label_entropy,
        max_label_len,
        ts_ns,
    })
}

/// Decodes a DNS wire-format name with a strict [`MAX_DNS_POINTER_HOPS`] loop guard.
///
/// Returns `(normalized_lowercase_name, offset_immediately_after_wire_name)`.
pub fn decode_dns_name(msg: &[u8], start_offset: usize) -> Result<(String, usize), DnsError> {
    if start_offset >= msg.len() {
        return Err(DnsError::Truncated);
    }

    let mut cur = start_offset;
    let mut jumped = false;
    let mut after_first_jump = start_offset;
    let mut hops = 0usize;
    let mut labels_seen = 0usize;
    let mut out = String::new();

    loop {
        if labels_seen > 128 {
            return Err(DnsError::CompressionLoop);
        }
        let len_byte = *msg.get(cur).ok_or(DnsError::Truncated)?;

        if len_byte == 0 {
            let final_next = if jumped { after_first_jump } else { cur + 1 };
            return Ok((out, final_next));
        }

        match len_byte & 0xc0 {
            0xc0 => {
                hops += 1;
                if hops > MAX_DNS_POINTER_HOPS {
                    return Err(DnsError::CompressionLoop);
                }
                let lo = *msg.get(cur + 1).ok_or(DnsError::Truncated)?;
                let ptr = (usize::from(len_byte & 0x3f) << 8) | usize::from(lo);
                if ptr >= msg.len() {
                    return Err(DnsError::Truncated);
                }
                // R-L4-08: Reject self-loops AND forward compression pointers (RFC 1035 §4.1.4).
                if ptr >= cur {
                    return Err(DnsError::CompressionLoop);
                }
                if !jumped {
                    after_first_jump = cur + 2;
                    jumped = true;
                }
                cur = ptr;
            }
            0x00 => {
                let label_len = usize::from(len_byte);
                let label_start = cur + 1;
                let label_end = label_start
                    .checked_add(label_len)
                    .ok_or(DnsError::Truncated)?;
                let label_bytes = msg.get(label_start..label_end).ok_or(DnsError::Truncated)?;

                if !out.is_empty() {
                    out.push('.');
                }
                if out.len().saturating_add(label_len) > MAX_DNS_NAME_LEN {
                    return Err(DnsError::InvalidLabel);
                }
                for &b in label_bytes {
                    out.push(b.to_ascii_lowercase() as char);
                }
                cur = label_end;
                labels_seen += 1;
            }
            _ => return Err(DnsError::InvalidLabel),
        }
    }
}

/// Computes base-2 Shannon entropy (bits/symbol) over the byte distribution of `s`.
#[must_use]
pub fn shannon_entropy(s: &str) -> f64 {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / len;
            h -= p * p.log2();
        }
    }
    h
}

/// Returns `(max_entropy, max_len)` across subdomain labels (excluding 2-label apex)
/// and the concatenated subdomain prefix.
fn subdomain_entropy_metrics(qname: &str) -> (f64, usize) {
    let labels: Vec<&str> = qname
        .trim_matches('.')
        .split('.')
        .filter(|l| !l.is_empty())
        .collect();
    if labels.len() < 3 {
        return (0.0, 0);
    }

    let sub_labels = &labels[..labels.len() - 2];
    let mut max_h = 0.0f64;
    let mut max_len = 0usize;

    for &lbl in sub_labels {
        let h = shannon_entropy(lbl);
        if lbl.len() > max_len {
            max_len = lbl.len();
        }
        if h > max_h {
            max_h = h;
        }
    }

    if sub_labels.len() > 1 {
        let joined: String = sub_labels.concat();
        let h = shannon_entropy(&joined);
        if joined.len() > max_len {
            max_len = joined.len();
        }
        if h > max_h {
            max_h = h;
        }
    }

    (max_h, max_len)
}

#[derive(Debug)]
struct ApexBurstState {
    window_start_ns: u64,
    last_seen_ns: u64,
    touch_gen: u64,
    distinct_subdomains: HashSet<String>,
    alerted: bool,
}

/// Stateful DNS tunneling & DGA detector evaluating single-query Shannon entropy
/// and multi-query high-entropy subdomain bursts per apex domain with O(1)
/// amortized generation-tagged LRU eviction (`R-L4-C11`).
#[derive(Debug, Default)]
pub struct DnsTunnelTracker {
    apexes: HashMap<String, ApexBurstState>,
    lru: VecDeque<(String, u64)>,
    next_gen: u64,
}

impl DnsTunnelTracker {
    #[must_use]
    pub fn new() -> Self {
        Self {
            apexes: HashMap::new(),
            lru: VecDeque::new(),
            next_gen: 1,
        }
    }

    pub fn expire(&mut self, now_ns: u64) {
        self.apexes
            .retain(|_, st| now_ns.saturating_sub(st.last_seen_ns) <= DNS_BURST_WINDOW_NS);
    }

    fn push_lru(&mut self, apex: String, epoch: u64) {
        self.lru.push_back((apex, epoch));
        if self.lru.len() > MAX_APEX_TRACKED * 4 {
            self.lru
                .retain(|(k, g)| self.apexes.get(k).is_some_and(|st| st.touch_gen == *g));
        }
    }

    fn evict_one_lru(&mut self) {
        while let Some((k, g)) = self.lru.pop_front() {
            if self.apexes.get(&k).is_some_and(|st| st.touch_gen == g) {
                self.apexes.remove(&k);
                return;
            }
        }
        if let Some(any_key) = self.apexes.keys().next().cloned() {
            self.apexes.remove(&any_key);
        }
    }

    /// Evaluates a parsed DNS query `qname` using multi-signal scoring (`R-L4-08`):
    /// - Single long high-entropy label
    /// - Multi-label concatenated total length + hex/base32 charset encoding
    /// - Unique encoded/high-entropy subdomain burst under the same apex domain.
    pub fn inspect(
        &mut self,
        qname: &str,
        entropy_threshold: f64,
        min_label_len: usize,
        ts_ns: u64,
    ) -> Option<DnsTunnelAlert> {
        let qname_lower = qname.trim().trim_matches('.').to_ascii_lowercase();
        let labels: Vec<&str> = qname_lower.split('.').filter(|l| !l.is_empty()).collect();
        if labels.len() < 3 {
            return None;
        }
        let sub_labels = &labels[..labels.len() - 2];
        let apex = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);

        for &lbl in sub_labels {
            if lbl.len() >= min_label_len {
                let h = shannon_entropy(lbl);
                if h >= entropy_threshold {
                    let lbl_len = lbl.len();
                    return Some(DnsTunnelAlert {
                        qname: qname_lower,
                        entropy: h,
                        label_len: lbl_len,
                        detail: format!(
                            "DNS tunneling/DGA suspected on `{qname}` (label_len={lbl_len}, entropy={h:.2} >= {entropy_threshold:.2})"
                        ),
                    });
                }
            }
        }

        let joined = sub_labels.concat();
        let joined_h = shannon_entropy(&joined);
        let sub_label_count = sub_labels.len();
        if sub_label_count > 1 && joined.len() >= min_label_len {
            let is_hex_or_b32 = is_encoded_tunnel_charset(&joined);
            let multi_label_threshold = if is_hex_or_b32 && sub_label_count >= 2 {
                (entropy_threshold - 0.55).max(3.1)
            } else {
                entropy_threshold
            };
            if joined_h >= multi_label_threshold {
                let joined_len = joined.len();
                return Some(DnsTunnelAlert {
                    qname: qname_lower,
                    entropy: joined_h,
                    label_len: joined_len,
                    detail: format!(
                        "DNS tunneling/DGA suspected on multi-label `{qname}` (labels={sub_label_count}, total_sub_len={joined_len}, hex_b32={is_hex_or_b32}, entropy={joined_h:.2})"
                    ),
                });
            }
        }

        let burst_h_floor = (entropy_threshold - 0.45).max(2.8);
        if joined.len() >= 12 && (joined_h >= burst_h_floor || is_encoded_tunnel_charset(&joined)) {
            if !self.apexes.contains_key(&apex) && self.apexes.len() >= MAX_APEX_TRACKED {
                self.evict_one_lru();
            }

            let epoch = self.next_gen;
            self.next_gen = self.next_gen.wrapping_add(1);
            self.push_lru(apex.clone(), epoch);

            let state = self
                .apexes
                .entry(apex.clone())
                .or_insert_with(|| ApexBurstState {
                    window_start_ns: ts_ns,
                    last_seen_ns: ts_ns,
                    touch_gen: epoch,
                    distinct_subdomains: HashSet::new(),
                    alerted: false,
                });
            if ts_ns.saturating_sub(state.window_start_ns) > DNS_BURST_WINDOW_NS {
                state.window_start_ns = ts_ns;
                state.distinct_subdomains.clear();
                state.alerted = false;
            }
            state.last_seen_ns = ts_ns;
            state.touch_gen = epoch;
            if state.distinct_subdomains.len() < 64 {
                state.distinct_subdomains.insert(joined.clone());
            }

            if !state.alerted && state.distinct_subdomains.len() >= DNS_BURST_DISTINCT_THRESHOLD {
                state.alerted = true;
                return Some(DnsTunnelAlert {
                    qname: qname_lower,
                    entropy: joined_h,
                    label_len: joined.len(),
                    detail: format!(
                        "DNS tunneling/DGA burst under apex `{apex}` ({} distinct encoded/high-entropy subdomains)",
                        state.distinct_subdomains.len()
                    ),
                });
            }
        }

        None
    }
}

fn is_encoded_tunnel_charset(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 16 {
        return false;
    }
    let digits = bytes.iter().filter(|b| b.is_ascii_digit()).count();
    let hex_chars = bytes.iter().filter(|b| b.is_ascii_hexdigit()).count();
    let b32_chars = bytes
        .iter()
        .filter(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
        .count();
    let has_digit_mix = digits * 5 >= bytes.len() && digits < bytes.len();
    has_digit_mix && (hex_chars * 10 >= bytes.len() * 9 || b32_chars * 10 >= bytes.len() * 9)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn build_dns_query(tx_id: u16, qname: &str, qtype: u16) -> Vec<u8> {
        let mut msg = vec![0u8; 12];
        msg[0..2].copy_from_slice(&tx_id.to_be_bytes());
        msg[2..4].copy_from_slice(&0x0100u16.to_be_bytes()); // standard query
        msg[4..6].copy_from_slice(&1u16.to_be_bytes()); // qdcount = 1
        for label in qname.trim_matches('.').split('.') {
            msg.push(label.len() as u8);
            msg.extend_from_slice(label.as_bytes());
        }
        msg.push(0);
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes()); // IN
        msg
    }

    #[test]
    fn dns_compression_pointer_loop_rejected_safely() {
        // Self-looping pointer at offset 12 pointing back to offset 12 (0xc0, 0x0c)
        let mut loop_pkt = vec![0u8; 12];
        loop_pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
        loop_pkt.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(
            parse_dns_message(&loop_pkt, false, "1:test", 1),
            Err(DnsError::CompressionLoop)
        );

        // Two-node cycle: offset 12 -> 14, offset 14 -> 12
        let mut cycle_pkt = vec![0u8; 12];
        cycle_pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
        cycle_pkt.extend_from_slice(&[0xc0, 0x0e, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(
            parse_dns_message(&cycle_pkt, false, "1:test", 1),
            Err(DnsError::CompressionLoop)
        );

        // R-L4-08: Forward compression pointer (offset 12 -> 16) rejected!
        let mut fwd_pkt = vec![0u8; 12];
        fwd_pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
        fwd_pkt.extend_from_slice(&[0xc0, 0x10, 0x00, 0x01, 0x03, b'a', b'b', b'c', 0x00]);
        assert_eq!(
            parse_dns_message(&fwd_pkt, false, "1:test", 1),
            Err(DnsError::CompressionLoop)
        );
    }

    #[test]
    fn dns_tunneling_catches_15_char_multi_label_hex_and_tcp_framing() {
        let mut tracker = DnsTunnelTracker::new();
        let hex_tunnel = "4a8f1c9e2b7d3e0.9c1b5f3a8e2d4c7.exfil.evil.example";
        assert!(
            tracker.inspect(hex_tunnel, 3.8, 24, 100).is_some(),
            "multi-label 15-char hex tunnel should be caught by multi-signal score"
        );

        let raw = build_dns_query(0x1122, "TCP.EXAMPLE.COM", 1);
        let mut framed = Vec::new();
        framed.extend_from_slice(&(raw.len() as u16).to_be_bytes());
        framed.extend_from_slice(&raw);
        let mut framer = TcpDnsFramer::default();
        assert!(framer.feed(&framed[..5]).is_empty());
        let msgs = framer.feed(&framed[5..]);
        assert_eq!(msgs.len(), 1);
        let tx = parse_dns_message(&msgs[0], false, "1:tcpdns", 50).expect("tcp dns");
        assert_eq!(tx.qname, "tcp.example.com");
    }

    #[test]
    fn dns_tunneling_detects_high_entropy_long_label_and_ignores_benign() {
        let mut tracker = DnsTunnelTracker::new();

        let benign = build_dns_query(1, "www.example.com", 1);
        let parsed_b = parse_dns_message(&benign, false, "1:b", 10).expect("benign dns");
        assert_eq!(parsed_b.qname, "www.example.com");
        assert!(tracker.inspect(&parsed_b.qname, 3.8, 24, 10).is_none());

        // High-entropy base32/hex exfiltration subdomain (40 chars)
        let tunnel_name = "a8f3k9m2p7q4r1z6x5w0v8n3b2c9d4e7f1g6h5j2.tunnel.evil.example";
        let tunnel = build_dns_query(2, tunnel_name, 16);
        let parsed_t = parse_dns_message(&tunnel, false, "1:t", 20).expect("tunnel dns");
        let alert = tracker
            .inspect(&parsed_t.qname, 3.8, 24, 20)
            .expect("high-entropy DNS tunneling alert");
        assert!(alert.entropy >= 3.8);
        assert!(alert.label_len >= 24);
    }
}
