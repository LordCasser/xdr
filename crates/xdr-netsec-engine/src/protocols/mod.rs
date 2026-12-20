//! Port-as-Hint L7 protocol sniffers, lazy [`ProtocolView`] field accessors,
//! and protocol dissectors (`HTTP/1.x`, `DNS`, `TLS`, `QUIC Initial`, `SMB2`,
//! `FTP`, `TFTP`, `SSH`, `DHCP`, `mDNS`, `NBNS`).

pub mod discovery;
pub mod dns;
pub mod http;
pub mod quic_initial;
pub mod smb_ftp_tftp;
pub mod tls_ja4;

use serde::{Deserialize, Serialize};

use crate::protocols::quic_initial::{QUIC_V1_VERSION, QUIC_V2_VERSION};

/// Recognized application-layer protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppProtocol {
    #[default]
    Unknown,
    Http,
    Dns,
    Tls,
    Quic,
    Ssh,
    Smb2,
    Ftp,
    Tftp,
    Dhcp,
    Mdns,
    Nbns,
}

/// Zero-copy lazy view of parsed L7 fields evaluated by [`crate::matcher::CompiledRuleDb`].
#[derive(Debug, Default)]
pub struct ProtocolView<'a> {
    pub protocol: AppProtocol,
    pub http_method: Option<&'a str>,
    pub http_uri: Option<&'a str>,
    pub http_host: Option<&'a str>,
    pub http_user_agent: Option<&'a str>,
    pub http_status: Option<&'a str>,
    pub dns_qname: Option<&'a str>,
    pub tls_sni: Option<&'a str>,
    pub tls_ja4: Option<&'a str>,
    pub smb_path: Option<&'a str>,
    pub ssh_banner: Option<&'a str>,
}

impl<'a> ProtocolView<'a> {
    #[must_use]
    pub fn new(protocol: AppProtocol) -> Self {
        Self {
            protocol,
            ..Self::default()
        }
    }

    /// Resolves a structured field name (e.g., `"http.uri"`, `"dns.qname"`,
    /// `"tls.sni"`, `"tls.ja4"`, `"smb.path"`, `"ssh.banner"`).
    #[must_use]
    pub fn get(&self, field: &str) -> Option<&'a str> {
        match field {
            "http.method" => self.http_method,
            "http.uri" => self.http_uri,
            "http.host" => self.http_host,
            "http.user_agent" => self.http_user_agent,
            "http.status" => self.http_status,
            "dns.qname" => self.dns_qname,
            "tls.sni" => self.tls_sni,
            "tls.ja4" => self.tls_ja4,
            "smb.path" => self.smb_path,
            "ssh.banner" => self.ssh_banner,
            _ => None,
        }
    }
}

/// Port-as-Hint L7 protocol sniffer: payload magic and wire grammar ALWAYS take
/// precedence over TCP/UDP port numbers; ports are only consulted as tie-breakers.
#[must_use]
pub fn sniff_protocol(payload: &[u8], is_udp: bool, src_port: u16, dst_port: u16) -> AppProtocol {
    if payload.is_empty() {
        return AppProtocol::Unknown;
    }

    if is_udp {
        return sniff_udp_protocol(payload, src_port, dst_port);
    }
    sniff_tcp_protocol(payload, src_port, dst_port)
}

fn sniff_tcp_protocol(payload: &[u8], src_port: u16, dst_port: u16) -> AppProtocol {
    // 1. SMB2 magic (`\xfeSMB` raw or after 4-byte NetBIOS session framing).
    if payload.starts_with(b"\xfeSMB")
        || (payload.first() == Some(&0x00) && payload.get(4..8) == Some(b"\xfeSMB"))
    {
        return AppProtocol::Smb2;
    }

    // 2. SSH banner (`SSH-2.0-` or `SSH-1.`).
    if payload.starts_with(b"SSH-2.") || payload.starts_with(b"SSH-1.") {
        return AppProtocol::Ssh;
    }

    // 3. TLS Handshake record (`0x16`, major `0x03`, minor `0x00..=0x04`, ClientHello/ServerHello).
    if payload.len() >= 6
        && payload.first() == Some(&0x16)
        && payload.get(1) == Some(&0x03)
        && payload.get(2).is_some_and(|&m| m <= 0x04)
        && matches!(payload.get(5), Some(0x01 | 0x02))
    {
        return AppProtocol::Tls;
    }

    // 4. HTTP/1.x request or response grammar (works on ANY port, e.g. 8443).
    if looks_like_http1(payload) {
        return AppProtocol::Http;
    }

    // 5. FTP banner or command line.
    if looks_like_ftp(payload, src_port, dst_port) {
        return AppProtocol::Ftp;
    }

    // 6. TCP DNS (2-byte big-endian length prefix + valid DNS header).
    // R-L4-C15: Port-as-Hint — on port 53 accept length-prefixed DNS (including pipelined);
    // on non-53 ports detect TCP DNS when `2 + len == payload.len()` and `looks_like_dns` succeeds.
    if payload.len() >= 14 {
        let len = usize::from(u16::from_be_bytes([
            payload.first().copied().unwrap_or(0),
            payload.get(1).copied().unwrap_or(0),
        ]));
        if len >= 12 {
            let is_dns_port = src_port == 53 || dst_port == 53;
            let len_matches = if is_dns_port {
                payload.len() >= 2 + len
            } else {
                payload.len() == 2 + len
            };
            if len_matches
                && let Some(msg) = payload.get(2..2 + len)
                && dns::looks_like_dns(msg)
            {
                return AppProtocol::Dns;
            }
        }
    }

    AppProtocol::Unknown
}

fn sniff_udp_protocol(payload: &[u8], src_port: u16, dst_port: u16) -> AppProtocol {
    // 1. DHCP magic cookie `[99, 130, 83, 99]` at offset 236..240.
    if payload.len() >= 240
        && matches!(payload.first(), Some(1 | 2))
        && payload.get(236..240) == Some(&[99, 130, 83, 99])
    {
        return AppProtocol::Dhcp;
    }

    // 2. QUIC v1 / v2 Long Header Initial packet (independent of port).
    if payload.len() >= 18 {
        let first = payload.first().copied().unwrap_or(0);
        if (first & 0xc0) == 0xc0 {
            let ver = u32::from_be_bytes([
                payload.get(1).copied().unwrap_or(0),
                payload.get(2).copied().unwrap_or(0),
                payload.get(3).copied().unwrap_or(0),
                payload.get(4).copied().unwrap_or(0),
            ]);
            let pkt_type = (first & 0x30) >> 4;
            if (ver == QUIC_V1_VERSION && pkt_type == 0)
                || (ver == QUIC_V2_VERSION && pkt_type == 1)
            {
                return AppProtocol::Quic;
            }
        }
    }

    // 3. TFTP RRQ/WRQ (or DATA with port 69 hint).
    if smb_ftp_tftp::looks_like_tftp(payload, src_port, dst_port) {
        return AppProtocol::Tftp;
    }

    // 4. DNS / mDNS / NBNS wire grammar (port only disambiguates mDNS 5353 & NBNS 137).
    if dns::looks_like_dns(payload) {
        if src_port == 5353 || dst_port == 5353 {
            return AppProtocol::Mdns;
        }
        if src_port == 137 || dst_port == 137 {
            return AppProtocol::Nbns;
        }
        return AppProtocol::Dns;
    }

    AppProtocol::Unknown
}

fn looks_like_http1(payload: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
        b"HTTP/1.0 ",
        b"HTTP/1.1 ",
    ];
    PREFIXES.iter().any(|p| payload.starts_with(p))
}

fn looks_like_ftp(payload: &[u8], src_port: u16, dst_port: u16) -> bool {
    if payload.starts_with(b"220 ") || payload.starts_with(b"220-") {
        // Confirm ASCII line ending or FTP hint.
        let lower_head = payload
            .get(..payload.len().min(64))
            .unwrap_or(payload)
            .to_ascii_lowercase();
        if src_port == 21 || dst_port == 21 || lower_head.windows(3).any(|w| w == b"ftp") {
            return true;
        }
    }
    const FTP_CMDS: &[&[u8]] = &[
        b"USER ",
        b"PASS ",
        b"RETR ",
        b"STOR ",
        b"PASV\r\n",
        b"EPSV\r\n",
        b"PORT ",
    ];
    FTP_CMDS.iter().any(|c| payload.starts_with(c))
}
