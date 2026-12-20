//! Zero-copy L2–L4 packet dissector, bounded tunnel unwrapper (max 3 layers:
//! `802.1Q`, `802.1ad QinQ`, `MPLS`, `PPPoE`, `VXLAN` 4789/8472, `Geneve` 6081,
//! `GRE` / `ERSPAN` II & III, `IP-in-IP` 4/41), checksum & TCP Timestamp (RFC 7323)
//! validation, and bounded LRU anti-evasion IPv4/IPv6 fragment reassembly (`IpDefragPool`).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::community_id::{IP_PROTO_ICMP, IP_PROTO_ICMPV6, IP_PROTO_TCP, IP_PROTO_UDP};

/// Maximum number of tunnel encapsulation layers stripped per frame.
pub const MAX_TUNNEL_LAYERS: u8 = 3;
/// Maximum number of IPv6 extension headers traversed per frame.
pub const MAX_IPV6_EXT_HEADERS: usize = 8;
/// Maximum concurrent fragment reassembly groups in [`IpDefragPool`].
pub const MAX_DEFRAG_GROUPS: usize = 1_024;
/// Maximum fragments accepted per fragment reassembly group (R-L4-02).
pub const MAX_DEFRAG_FRAGS_PER_GROUP: usize = 64;
/// Global memory ceiling across all active fragment groups in [`IpDefragPool`] (`8 MiB`).
pub const MAX_DEFRAG_BYTES: usize = 8 * 1024 * 1024;
/// Fragment reassembly group TTL in nanoseconds (`5_000 ms`).
pub const DEFRAG_TTL_NS: u64 = 5_000_000_000;
/// Maximum reassembled IP payload length (`65_535` bytes).
pub const MAX_DEFRAG_PAYLOAD_BYTES: usize = 65_535;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const ETHERTYPE_VLAN_8021Q: u16 = 0x8100;
const ETHERTYPE_VLAN_8021AD: u16 = 0x88a8;
const ETHERTYPE_MPLS_UNICAST: u16 = 0x8847;
const ETHERTYPE_MPLS_MULTICAST: u16 = 0x8848;
const ETHERTYPE_PPPOE_SESSION: u16 = 0x8864;
const ETHERTYPE_TEB: u16 = 0x6558;
const ETHERTYPE_ERSPAN_II: u16 = 0x88be;
const ETHERTYPE_ERSPAN_III: u16 = 0x22eb;

const IP_PROTO_IPIP_V4: u8 = 4;
const IP_PROTO_IPIP_V6: u8 = 41;
const IP_PROTO_GRE: u8 = 47;
const UDP_PORT_VXLAN: u16 = 4789;
const UDP_PORT_VXLAN_LINUX: u16 = 8472;
const UDP_PORT_GENEVE: u16 = 6081;

/// Capture-layer packet metadata provided by NIC / `AF_PACKET` / PCAP callers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PacketMeta {
    /// Set `true` when hardware RX checksum offload left checksum fields uncomputed
    /// (`TP_STATUS_CSUMNOTREADY`).
    pub csum_not_ready: bool,
    /// Hardware-stripped outer VLAN TCI (`tp_vlan_tci`) when NIC VLAN offloading is active.
    pub vlan_tci: Option<u16>,
}

/// Data link encapsulation type matching libpcap DLT constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum LinkType {
    Ethernet = 1,
    RawIp = 101,
    LinuxSll = 113,
    LinuxSll2 = 276,
}

impl LinkType {
    /// Converts a libpcap/pcapng link-layer header type (DLT) number into [`LinkType`].
    #[must_use]
    pub fn from_dlt(dlt: u32) -> Option<Self> {
        match dlt {
            1 => Some(Self::Ethernet),
            101 => Some(Self::RawIp),
            113 => Some(Self::LinuxSll),
            276 => Some(Self::LinuxSll2),
            _ => None,
        }
    }

    /// Returns the libpcap DLT integer value.
    #[must_use]
    pub fn dlt(self) -> u32 {
        self as u32
    }
}

/// Outer encapsulation metadata collected while stripping up to [`MAX_TUNNEL_LAYERS`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelMeta {
    pub vlan_ids: Vec<u16>,
    pub vni: Option<u32>,
    pub outer_src: Option<IpAddr>,
    pub outer_dst: Option<IpAddr>,
    pub layers_stripped: u8,
    pub depth_limit_hit: bool,
}

impl TunnelMeta {
    /// Returns a tenant/tunnel isolation domain identifier (`VNI` if present,
    /// otherwise the outermost `802.1Q`/`802.1ad` VLAN ID) used to scope
    /// `SessionTable` keys across overlapping RFC 1918 overlays.
    #[must_use]
    pub fn tunnel_domain(&self) -> Option<u32> {
        self.vni
            .or_else(|| self.vlan_ids.first().copied().map(u32::from))
    }
}

/// Decoded TCP header fields including RFC 7323 Timestamp option (`TSval`/`TSecr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub data_offset: u8,
    pub flags: u8,
    pub window: u16,
    pub ts_val: Option<u32>,
    pub ts_ecr: Option<u32>,
}

impl TcpHeader {
    #[inline]
    #[must_use]
    pub fn fin(self) -> bool {
        (self.flags & 0x01) != 0
    }
    #[inline]
    #[must_use]
    pub fn syn(self) -> bool {
        (self.flags & 0x02) != 0
    }
    #[inline]
    #[must_use]
    pub fn rst(self) -> bool {
        (self.flags & 0x04) != 0
    }
    #[inline]
    #[must_use]
    pub fn psh(self) -> bool {
        (self.flags & 0x08) != 0
    }
    #[inline]
    #[must_use]
    pub fn ack_flag(self) -> bool {
        (self.flags & 0x10) != 0
    }
    #[inline]
    #[must_use]
    pub fn urg(self) -> bool {
        (self.flags & 0x20) != 0
    }
}

/// Decoded UDP header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: u16,
}

/// Decoded L4 transport header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportHeader {
    Tcp(TcpHeader),
    Udp(UdpHeader),
    Icmp { icmp_type: u8, icmp_code: u8 },
    IcmpV6 { icmp_type: u8, icmp_code: u8 },
    Fragment { protocol: u8 },
    Other { protocol: u8 },
}

impl TransportHeader {
    /// Returns `(src_port, dst_port)` for TCP/UDP or `(type, code)` for ICMP/ICMPv6.
    #[must_use]
    pub fn ports(self) -> (u16, u16) {
        match self {
            Self::Tcp(t) => (t.src_port, t.dst_port),
            Self::Udp(u) => (u.src_port, u.dst_port),
            Self::Icmp {
                icmp_type,
                icmp_code,
            }
            | Self::IcmpV6 {
                icmp_type,
                icmp_code,
            } => (u16::from(icmp_type), u16::from(icmp_code)),
            Self::Fragment { .. } | Self::Other { .. } => (0, 0),
        }
    }
}

/// IPv4/IPv6 fragment descriptor present when a packet is fragmented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpFragmentInfo {
    pub id: u32,
    pub offset_bytes: u16,
    pub more_fragments: bool,
    pub is_ipv6: bool,
}

/// Zero-copy view into a parsed L2–L4 network frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameView<'pkt> {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub ip_proto: u8,
    pub ttl: u8,
    pub l3_payload: &'pkt [u8],
    pub transport: TransportHeader,
    pub payload: &'pkt [u8],
    pub fragment: Option<IpFragmentInfo>,
    /// `true` when an RFC 6946 IPv6 Atomic Fragment (`offset == 0 && !MF`) was traversed.
    pub ipv6_atomic_fragment: bool,
    /// `true` when IPv4/TCP/UDP checksum verification failed.
    pub bad_checksum: bool,
    pub tunnel: TunnelMeta,
    pub wire_len: usize,
}

/// Errors returned while decoding malformed or unsupported frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    Truncated,
    UnsupportedEtherType(u16),
    InvalidIpVersion(u8),
    InvalidHeaderLength,
    Ipv6ExtHeaderLimit,
    TunnelDepthExceeded,
}

enum NextLayer<'pkt> {
    Ethernet(&'pkt [u8]),
    EtherType(u16, &'pkt [u8]),
    RawIp(&'pkt [u8]),
}

/// Zero-copy parses an incoming raw packet with default [`PacketMeta`].
pub fn parse_frame<'pkt>(
    link_type: LinkType,
    raw: &'pkt [u8],
) -> Result<FrameView<'pkt>, FrameError> {
    parse_frame_with_meta(link_type, raw, PacketMeta::default())
}

/// Zero-copy parses an incoming raw packet starting at `link_type` using `meta`,
/// stripping up to [`MAX_TUNNEL_LAYERS`] layers of `802.1Q`, `802.1ad QinQ`,
/// `MPLS`, `PPPoE`, `VXLAN` (4789/8472), `Geneve` (6081), `GRE`/`ERSPAN`, and
/// `IP-in-IP` (4/41).
pub fn parse_frame_with_meta<'pkt>(
    link_type: LinkType,
    raw: &'pkt [u8],
    meta: PacketMeta,
) -> Result<FrameView<'pkt>, FrameError> {
    let mut tunnel = TunnelMeta::default();
    if let Some(tci) = meta.vlan_tci {
        tunnel.vlan_ids.push(tci & 0x0fff);
    }

    let initial_layer = match link_type {
        LinkType::Ethernet => NextLayer::Ethernet(raw),
        LinkType::RawIp => NextLayer::RawIp(raw),
        LinkType::LinuxSll => {
            let proto = read_u16_be(raw, 14).ok_or(FrameError::Truncated)?;
            let rest = raw.get(16..).ok_or(FrameError::Truncated)?;
            NextLayer::EtherType(proto, rest)
        }
        LinkType::LinuxSll2 => {
            let proto = read_u16_be(raw, 0).ok_or(FrameError::Truncated)?;
            let rest = raw.get(20..).ok_or(FrameError::Truncated)?;
            NextLayer::EtherType(proto, rest)
        }
    };

    parse_layers(initial_layer, tunnel, raw.len(), meta)
}

/// Re-parses a defragmented IPv4/IPv6 payload, continuing IPv6 extension-header
/// traversal and bounded tunnel unwrapping within remaining [`MAX_TUNNEL_LAYERS`].
#[allow(clippy::too_many_arguments)]
pub fn parse_after_defrag<'pkt>(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    first_proto: u8,
    ttl: u8,
    is_ipv6: bool,
    reassembled: &'pkt [u8],
    outer_tunnel: &TunnelMeta,
    meta: PacketMeta,
) -> Result<FrameView<'pkt>, FrameError> {
    let mut tunnel = outer_tunnel.clone();

    let (ip_proto, l3_payload, atomic_frag, checksum_dst) = if is_ipv6 {
        let ext = walk_ipv6_extensions(first_proto, reassembled)?;
        (
            ext.ip_proto,
            ext.l3_payload,
            ext.atomic_fragment,
            ext.checksum_dst.map(IpAddr::V6).unwrap_or(dst_ip),
        )
    } else {
        (first_proto, reassembled, false, dst_ip)
    };

    let (transport, l4_payload) = parse_transport(ip_proto, l3_payload)?;
    let bad_checksum = !verify_l4_checksum(src_ip, checksum_dst, ip_proto, l3_payload, meta);

    if !bad_checksum
        && let Some((next, vni_opt)) = try_unwrap_tunnel(ip_proto, transport, l4_payload)
    {
        if tunnel.layers_stripped >= MAX_TUNNEL_LAYERS {
            tunnel.depth_limit_hit = true;
            return Ok(FrameView {
                src_ip,
                dst_ip,
                ip_proto,
                ttl,
                l3_payload,
                transport,
                payload: l4_payload,
                fragment: None,
                ipv6_atomic_fragment: atomic_frag,
                bad_checksum,
                tunnel,
                wire_len: reassembled.len(),
            });
        }
        if tunnel.outer_src.is_none() {
            tunnel.outer_src = Some(src_ip);
            tunnel.outer_dst = Some(dst_ip);
        }
        if let Some(vni) = vni_opt {
            tunnel.vni = Some(vni);
        }
        tunnel.layers_stripped = tunnel.layers_stripped.saturating_add(1);
        return parse_layers(next, tunnel, reassembled.len(), meta);
    }

    Ok(FrameView {
        src_ip,
        dst_ip,
        ip_proto,
        ttl,
        l3_payload,
        transport,
        payload: l4_payload,
        fragment: None,
        ipv6_atomic_fragment: atomic_frag,
        bad_checksum,
        tunnel,
        wire_len: reassembled.len(),
    })
}

fn parse_layers<'pkt>(
    mut layer: NextLayer<'pkt>,
    mut tunnel: TunnelMeta,
    wire_len: usize,
    meta: PacketMeta,
) -> Result<FrameView<'pkt>, FrameError> {
    // Bounded outer loop: each iteration finishes the innermost IP packet or
    // strips at least one tunnel layer (max MAX_TUNNEL_LAYERS).
    for _ in 0..=MAX_TUNNEL_LAYERS {
        let (ethertype, mut buf) = match layer {
            NextLayer::Ethernet(eth) => {
                let et = read_u16_be(eth, 12).ok_or(FrameError::Truncated)?;
                let rest = eth.get(14..).ok_or(FrameError::Truncated)?;
                (et, rest)
            }
            NextLayer::EtherType(et, rest) => (et, rest),
            NextLayer::RawIp(ip_bytes) => {
                let first = *ip_bytes.first().ok_or(FrameError::Truncated)?;
                let ver = first >> 4;
                let et = match ver {
                    4 => ETHERTYPE_IPV4,
                    6 => ETHERTYPE_IPV6,
                    other => return Err(FrameError::InvalidIpVersion(other)),
                };
                (et, ip_bytes)
            }
        };

        // Strip stacked L2 encapsulations (802.1Q, 802.1ad QinQ, MPLS, PPPoE) within MAX_TUNNEL_LAYERS.
        let mut cur_et = ethertype;
        let mut loop_guard = 0u8;
        let mut switched_to_eth = false;
        while loop_guard <= MAX_TUNNEL_LAYERS + 1 {
            loop_guard = loop_guard.saturating_add(1);
            match cur_et {
                ETHERTYPE_VLAN_8021Q | ETHERTYPE_VLAN_8021AD => {
                    if tunnel.layers_stripped >= MAX_TUNNEL_LAYERS {
                        tunnel.depth_limit_hit = true;
                        return Err(FrameError::TunnelDepthExceeded);
                    }
                    let tci = read_u16_be(buf, 0).ok_or(FrameError::Truncated)?;
                    let next_et = read_u16_be(buf, 2).ok_or(FrameError::Truncated)?;
                    buf = buf.get(4..).ok_or(FrameError::Truncated)?;
                    tunnel.vlan_ids.push(tci & 0x0fff);
                    tunnel.layers_stripped = tunnel.layers_stripped.saturating_add(1);
                    cur_et = next_et;
                }
                ETHERTYPE_MPLS_UNICAST | ETHERTYPE_MPLS_MULTICAST => {
                    if tunnel.layers_stripped >= MAX_TUNNEL_LAYERS {
                        tunnel.depth_limit_hit = true;
                        return Err(FrameError::TunnelDepthExceeded);
                    }
                    let (label, rest) = strip_mpls_stack(buf)?;
                    if tunnel.vni.is_none() {
                        tunnel.vni = Some(label);
                    }
                    tunnel.layers_stripped = tunnel.layers_stripped.saturating_add(1);
                    buf = rest;
                    let first_nibble = buf.first().copied().ok_or(FrameError::Truncated)? >> 4;
                    match first_nibble {
                        4 => cur_et = ETHERTYPE_IPV4,
                        6 => cur_et = ETHERTYPE_IPV6,
                        _ => {
                            // Pseudowire inner Ethernet II
                            layer = NextLayer::Ethernet(buf);
                            switched_to_eth = true;
                            break;
                        }
                    }
                }
                ETHERTYPE_PPPOE_SESSION => {
                    if tunnel.layers_stripped >= MAX_TUNNEL_LAYERS {
                        tunnel.depth_limit_hit = true;
                        return Err(FrameError::TunnelDepthExceeded);
                    }
                    if buf.len() < 8 {
                        return Err(FrameError::Truncated);
                    }
                    let ver_type = *buf.first().ok_or(FrameError::Truncated)?;
                    let code = *buf.get(1).ok_or(FrameError::Truncated)?;
                    if ver_type != 0x11 || code != 0x00 {
                        return Err(FrameError::InvalidHeaderLength);
                    }
                    let ppp_proto = read_u16_be(buf, 6).ok_or(FrameError::Truncated)?;
                    buf = buf.get(8..).ok_or(FrameError::Truncated)?;
                    tunnel.layers_stripped = tunnel.layers_stripped.saturating_add(1);
                    cur_et = match ppp_proto {
                        0x0021 => ETHERTYPE_IPV4,
                        0x0057 => ETHERTYPE_IPV6,
                        other => return Err(FrameError::UnsupportedEtherType(other)),
                    };
                }
                _ => break,
            }
        }
        if switched_to_eth {
            continue;
        }

        let ip = match cur_et {
            ETHERTYPE_IPV4 => parse_ipv4(buf, meta)?,
            ETHERTYPE_IPV6 => parse_ipv6(buf)?,
            other => return Err(FrameError::UnsupportedEtherType(other)),
        };

        // Fragmented IP packets must go to IpDefragPool before L4 / tunnel inspection.
        if let Some(frag) = ip.fragment {
            return Ok(FrameView {
                src_ip: ip.src_ip,
                dst_ip: ip.dst_ip,
                ip_proto: ip.ip_proto,
                ttl: ip.ttl,
                l3_payload: ip.l3_payload,
                transport: TransportHeader::Fragment {
                    protocol: ip.ip_proto,
                },
                payload: ip.l3_payload,
                fragment: Some(frag),
                ipv6_atomic_fragment: ip.atomic_fragment,
                bad_checksum: ip.bad_ip_checksum,
                tunnel,
                wire_len,
            });
        }

        let (transport, l4_payload) = parse_transport(ip.ip_proto, ip.l3_payload)?;
        let bad_l4_csum = !verify_l4_checksum(
            ip.src_ip,
            ip.checksum_dst_ip,
            ip.ip_proto,
            ip.l3_payload,
            meta,
        );
        let bad_checksum = ip.bad_ip_checksum || bad_l4_csum;

        // Check for VXLAN (4789/8472), Geneve (6081), GRE/ERSPAN, or IP-in-IP (4/41).
        if !bad_checksum
            && let Some((next, vni_opt)) = try_unwrap_tunnel(ip.ip_proto, transport, l4_payload)
        {
            if tunnel.layers_stripped >= MAX_TUNNEL_LAYERS {
                tunnel.depth_limit_hit = true;
                return Ok(FrameView {
                    src_ip: ip.src_ip,
                    dst_ip: ip.dst_ip,
                    ip_proto: ip.ip_proto,
                    ttl: ip.ttl,
                    l3_payload: ip.l3_payload,
                    transport,
                    payload: l4_payload,
                    fragment: None,
                    ipv6_atomic_fragment: ip.atomic_fragment,
                    bad_checksum,
                    tunnel,
                    wire_len,
                });
            }
            if tunnel.outer_src.is_none() {
                tunnel.outer_src = Some(ip.src_ip);
                tunnel.outer_dst = Some(ip.dst_ip);
            }
            if let Some(vni) = vni_opt {
                tunnel.vni = Some(vni);
            }
            tunnel.layers_stripped = tunnel.layers_stripped.saturating_add(1);
            layer = next;
            continue;
        }

        return Ok(FrameView {
            src_ip: ip.src_ip,
            dst_ip: ip.dst_ip,
            ip_proto: ip.ip_proto,
            ttl: ip.ttl,
            l3_payload: ip.l3_payload,
            transport,
            payload: l4_payload,
            fragment: None,
            ipv6_atomic_fragment: ip.atomic_fragment,
            bad_checksum,
            tunnel,
            wire_len,
        });
    }

    tunnel.depth_limit_hit = true;
    Err(FrameError::TunnelDepthExceeded)
}

fn strip_mpls_stack(buf: &[u8]) -> Result<(u32, &[u8]), FrameError> {
    let mut pos = 0usize;
    let mut outer_label = 0u32;
    for idx in 0..8 {
        let entry = read_u32_be(buf, pos).ok_or(FrameError::Truncated)?;
        if idx == 0 {
            outer_label = entry >> 12;
        }
        pos += 4;
        let bos = (entry & 0x0100) != 0;
        if bos {
            let rest = buf.get(pos..).ok_or(FrameError::Truncated)?;
            return Ok((outer_label, rest));
        }
    }
    Err(FrameError::TunnelDepthExceeded)
}

struct ParsedIp<'pkt> {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    /// RFC 8200 §8.1 effective destination address used for L4 pseudo-header checksum
    /// (equals `dst_ip` unless overridden by an IPv6 Routing Header with `segments_left > 0`).
    checksum_dst_ip: IpAddr,
    ip_proto: u8,
    ttl: u8,
    l3_payload: &'pkt [u8],
    fragment: Option<IpFragmentInfo>,
    atomic_fragment: bool,
    bad_ip_checksum: bool,
}

fn parse_ipv4<'pkt>(buf: &'pkt [u8], meta: PacketMeta) -> Result<ParsedIp<'pkt>, FrameError> {
    if buf.len() < 20 {
        return Err(FrameError::Truncated);
    }
    let ver_ihl = *buf.first().ok_or(FrameError::Truncated)?;
    let version = ver_ihl >> 4;
    if version != 4 {
        return Err(FrameError::InvalidIpVersion(version));
    }
    let ihl = usize::from(ver_ihl & 0x0f) * 4;
    if ihl < 20 || buf.len() < ihl {
        return Err(FrameError::InvalidHeaderLength);
    }
    let total_len = usize::from(read_u16_be(buf, 2).ok_or(FrameError::Truncated)?);
    if total_len < ihl || total_len > buf.len() {
        return Err(FrameError::InvalidHeaderLength);
    }
    let id = u32::from(read_u16_be(buf, 4).ok_or(FrameError::Truncated)?);
    let flags_frag = read_u16_be(buf, 6).ok_or(FrameError::Truncated)?;
    let more_fragments = (flags_frag & 0x2000) != 0;
    let offset_bytes = (flags_frag & 0x1fff).saturating_mul(8);
    let ttl = *buf.get(8).ok_or(FrameError::Truncated)?;
    let ip_proto = *buf.get(9).ok_or(FrameError::Truncated)?;
    let _stored_csum = read_u16_be(buf, 10).ok_or(FrameError::Truncated)?;
    // R-L4-C01: ONLY skip IPv4 header checksum verification when `meta.csum_not_ready` is true;
    // NEVER exempt `stored_csum == 0`!
    let bad_ip_checksum = if meta.csum_not_ready {
        false
    } else {
        buf.get(..ihl)
            .is_none_or(|hdr| !ipv4_header_checksum_valid(hdr))
    };

    let src_bytes: [u8; 4] = buf
        .get(12..16)
        .and_then(|s| s.try_into().ok())
        .ok_or(FrameError::Truncated)?;
    let dst_bytes: [u8; 4] = buf
        .get(16..20)
        .and_then(|s| s.try_into().ok())
        .ok_or(FrameError::Truncated)?;

    let l3_payload = buf.get(ihl..total_len).ok_or(FrameError::Truncated)?;
    let fragment = if more_fragments || offset_bytes > 0 {
        Some(IpFragmentInfo {
            id,
            offset_bytes,
            more_fragments,
            is_ipv6: false,
        })
    } else {
        None
    };

    let dst_ip = IpAddr::V4(Ipv4Addr::from(dst_bytes));
    Ok(ParsedIp {
        src_ip: IpAddr::V4(Ipv4Addr::from(src_bytes)),
        dst_ip,
        checksum_dst_ip: dst_ip,
        ip_proto,
        ttl,
        l3_payload,
        fragment,
        atomic_fragment: false,
        bad_ip_checksum,
    })
}

struct Ipv6ExtResult<'pkt> {
    ip_proto: u8,
    l3_payload: &'pkt [u8],
    fragment: Option<IpFragmentInfo>,
    atomic_fragment: bool,
    checksum_dst: Option<Ipv6Addr>,
}

fn parse_ipv6<'pkt>(buf: &'pkt [u8]) -> Result<ParsedIp<'pkt>, FrameError> {
    if buf.len() < 40 {
        return Err(FrameError::Truncated);
    }
    let first = *buf.first().ok_or(FrameError::Truncated)?;
    let version = first >> 4;
    if version != 6 {
        return Err(FrameError::InvalidIpVersion(version));
    }
    let payload_len = usize::from(read_u16_be(buf, 4).ok_or(FrameError::Truncated)?);
    let end = 40usize
        .checked_add(payload_len)
        .ok_or(FrameError::InvalidHeaderLength)?;
    if end > buf.len() {
        return Err(FrameError::Truncated);
    }
    let next_hdr = *buf.get(6).ok_or(FrameError::Truncated)?;
    let ttl = *buf.get(7).ok_or(FrameError::Truncated)?;
    let src_bytes: [u8; 16] = buf
        .get(8..24)
        .and_then(|s| s.try_into().ok())
        .ok_or(FrameError::Truncated)?;
    let dst_bytes: [u8; 16] = buf
        .get(24..40)
        .and_then(|s| s.try_into().ok())
        .ok_or(FrameError::Truncated)?;

    let slice = buf.get(40..end).ok_or(FrameError::Truncated)?;
    let ext = walk_ipv6_extensions(next_hdr, slice)?;
    let dst_v6 = Ipv6Addr::from(dst_bytes);
    let checksum_dst_ip = IpAddr::V6(ext.checksum_dst.unwrap_or(dst_v6));

    Ok(ParsedIp {
        src_ip: IpAddr::V6(Ipv6Addr::from(src_bytes)),
        dst_ip: IpAddr::V6(dst_v6),
        checksum_dst_ip,
        ip_proto: ext.ip_proto,
        ttl,
        l3_payload: ext.l3_payload,
        fragment: ext.fragment,
        atomic_fragment: ext.atomic_fragment,
        bad_ip_checksum: false,
    })
}

fn walk_ipv6_extensions<'pkt>(
    mut next_hdr: u8,
    mut slice: &'pkt [u8],
) -> Result<Ipv6ExtResult<'pkt>, FrameError> {
    let mut fragment = None;
    let mut atomic_fragment = false;
    let mut checksum_dst: Option<Ipv6Addr> = None;

    for _ in 0..MAX_IPV6_EXT_HEADERS {
        match next_hdr {
            // Hop-by-Hop (0), Destination Options (60)
            0 | 60 => {
                if slice.len() < 8 {
                    return Err(FrameError::Truncated);
                }
                let nh = *slice.first().ok_or(FrameError::Truncated)?;
                let ext_len = (usize::from(*slice.get(1).ok_or(FrameError::Truncated)?) + 1) * 8;
                slice = slice.get(ext_len..).ok_or(FrameError::Truncated)?;
                next_hdr = nh;
            }
            // Routing Header (43): extract RFC 8200 §8.1 final destination when segments_left > 0.
            43 => {
                if slice.len() < 8 {
                    return Err(FrameError::Truncated);
                }
                let nh = *slice.first().ok_or(FrameError::Truncated)?;
                let ext_len = (usize::from(*slice.get(1).ok_or(FrameError::Truncated)?) + 1) * 8;
                let hdr = slice.get(..ext_len).ok_or(FrameError::Truncated)?;
                let routing_type = *hdr.get(2).ok_or(FrameError::Truncated)?;
                let segments_left = *hdr.get(3).ok_or(FrameError::Truncated)?;
                if segments_left > 0 {
                    match routing_type {
                        // SRv6 Segment Routing Header (RFC 8754): Segment List[0] at bytes 8..24 is final dst.
                        4 => {
                            let last_entry = usize::from(*hdr.get(4).ok_or(FrameError::Truncated)?);
                            let min_list_end = 8usize
                                .saturating_add(last_entry.saturating_add(1).saturating_mul(16));
                            if ext_len >= 24
                                && min_list_end <= ext_len
                                && let Some(addr_bytes) = hdr.get(8..24)
                                && let Ok(octets) = <[u8; 16]>::try_from(addr_bytes)
                            {
                                checksum_dst = Some(Ipv6Addr::from(octets));
                            }
                        }
                        // Type 0 (RFC 2460): final destination is the last 16-byte address (`segments[n-1]`).
                        0 => {
                            let body_len = ext_len.saturating_sub(8);
                            if body_len >= 16
                                && body_len.is_multiple_of(16)
                                && let Some(addr_bytes) = hdr.get(ext_len - 16..ext_len)
                                && let Ok(octets) = <[u8; 16]>::try_from(addr_bytes)
                            {
                                checksum_dst = Some(Ipv6Addr::from(octets));
                            }
                        }
                        // Type 2 (Mobile IPv6, RFC 6275): single home address at bytes 8..24.
                        2 => {
                            if ext_len == 24
                                && segments_left == 1
                                && let Some(addr_bytes) = hdr.get(8..24)
                                && let Ok(octets) = <[u8; 16]>::try_from(addr_bytes)
                            {
                                checksum_dst = Some(Ipv6Addr::from(octets));
                            }
                        }
                        _ => {}
                    }
                }
                slice = slice.get(ext_len..).ok_or(FrameError::Truncated)?;
                next_hdr = nh;
            }
            // Fragment Header (44)
            44 => {
                if slice.len() < 8 {
                    return Err(FrameError::Truncated);
                }
                let nh = *slice.first().ok_or(FrameError::Truncated)?;
                let frag_field = read_u16_be(slice, 2).ok_or(FrameError::Truncated)?;
                let offset_bytes = frag_field & 0xfff8;
                let more_fragments = (frag_field & 0x0001) != 0;
                let id = read_u32_be(slice, 4).ok_or(FrameError::Truncated)?;
                slice = slice.get(8..).ok_or(FrameError::Truncated)?;
                next_hdr = nh;
                if more_fragments || offset_bytes > 0 {
                    fragment = Some(IpFragmentInfo {
                        id,
                        offset_bytes,
                        more_fragments,
                        is_ipv6: true,
                    });
                    return Ok(Ipv6ExtResult {
                        ip_proto: next_hdr,
                        l3_payload: slice,
                        fragment,
                        atomic_fragment,
                        checksum_dst,
                    });
                }
                // R-L4-02: RFC 6946 IPv6 Atomic Fragment (offset == 0 && !MF).
                // Continue traversing subsequent extension headers instead of breaking!
                atomic_fragment = true;
            }
            // Authentication Header (51)
            51 => {
                if slice.len() < 8 {
                    return Err(FrameError::Truncated);
                }
                let nh = *slice.first().ok_or(FrameError::Truncated)?;
                let ext_len = (usize::from(*slice.get(1).ok_or(FrameError::Truncated)?) + 2) * 4;
                slice = slice.get(ext_len..).ok_or(FrameError::Truncated)?;
                next_hdr = nh;
            }
            _ => {
                return Ok(Ipv6ExtResult {
                    ip_proto: next_hdr,
                    l3_payload: slice,
                    fragment,
                    atomic_fragment,
                    checksum_dst,
                });
            }
        }
    }

    // R-L4-C18: Allow exactly `MAX_IPV6_EXT_HEADERS` (8) extension headers followed by
    // an upper-layer protocol (TCP/UDP/etc.); only error if `next_hdr` is STILL an
    // extension header after traversing 8 headers.
    if matches!(next_hdr, 0 | 43 | 44 | 51 | 60) {
        return Err(FrameError::Ipv6ExtHeaderLimit);
    }
    Ok(Ipv6ExtResult {
        ip_proto: next_hdr,
        l3_payload: slice,
        fragment,
        atomic_fragment,
        checksum_dst,
    })
}

/// Parses an L4 transport header (including RFC 7323 TCP Timestamp option)
/// and returns `(TransportHeader, l4_payload)`.
pub fn parse_transport(
    ip_proto: u8,
    l3_payload: &[u8],
) -> Result<(TransportHeader, &[u8]), FrameError> {
    match ip_proto {
        IP_PROTO_TCP => {
            if l3_payload.len() < 20 {
                return Err(FrameError::Truncated);
            }
            let src_port = read_u16_be(l3_payload, 0).ok_or(FrameError::Truncated)?;
            let dst_port = read_u16_be(l3_payload, 2).ok_or(FrameError::Truncated)?;
            let seq = read_u32_be(l3_payload, 4).ok_or(FrameError::Truncated)?;
            let ack = read_u32_be(l3_payload, 8).ok_or(FrameError::Truncated)?;
            let data_off_byte = *l3_payload.get(12).ok_or(FrameError::Truncated)?;
            let data_offset = data_off_byte >> 4;
            let hdr_len = usize::from(data_offset) * 4;
            if hdr_len < 20 || hdr_len > l3_payload.len() {
                return Err(FrameError::InvalidHeaderLength);
            }
            let flags = *l3_payload.get(13).ok_or(FrameError::Truncated)?;
            let window = read_u16_be(l3_payload, 14).ok_or(FrameError::Truncated)?;
            let (ts_val, ts_ecr) = if hdr_len > 20 {
                parse_tcp_timestamps(l3_payload.get(20..hdr_len).unwrap_or(&[]))
            } else {
                (None, None)
            };
            let payload = l3_payload.get(hdr_len..).ok_or(FrameError::Truncated)?;
            Ok((
                TransportHeader::Tcp(TcpHeader {
                    src_port,
                    dst_port,
                    seq,
                    ack,
                    data_offset,
                    flags,
                    window,
                    ts_val,
                    ts_ecr,
                }),
                payload,
            ))
        }
        IP_PROTO_UDP => {
            if l3_payload.len() < 8 {
                return Err(FrameError::Truncated);
            }
            let src_port = read_u16_be(l3_payload, 0).ok_or(FrameError::Truncated)?;
            let dst_port = read_u16_be(l3_payload, 2).ok_or(FrameError::Truncated)?;
            let length = read_u16_be(l3_payload, 4).ok_or(FrameError::Truncated)?;
            let udp_len = usize::from(length);
            if udp_len < 8 || udp_len > l3_payload.len() {
                return Err(FrameError::InvalidHeaderLength);
            }
            let payload = l3_payload.get(8..udp_len).ok_or(FrameError::Truncated)?;
            Ok((
                TransportHeader::Udp(UdpHeader {
                    src_port,
                    dst_port,
                    length,
                }),
                payload,
            ))
        }
        IP_PROTO_ICMP => {
            if l3_payload.len() < 4 {
                return Err(FrameError::Truncated);
            }
            let icmp_type = *l3_payload.first().ok_or(FrameError::Truncated)?;
            let icmp_code = *l3_payload.get(1).ok_or(FrameError::Truncated)?;
            let payload = l3_payload.get(4..).unwrap_or(&[]);
            Ok((
                TransportHeader::Icmp {
                    icmp_type,
                    icmp_code,
                },
                payload,
            ))
        }
        IP_PROTO_ICMPV6 => {
            if l3_payload.len() < 4 {
                return Err(FrameError::Truncated);
            }
            let icmp_type = *l3_payload.first().ok_or(FrameError::Truncated)?;
            let icmp_code = *l3_payload.get(1).ok_or(FrameError::Truncated)?;
            let payload = l3_payload.get(4..).unwrap_or(&[]);
            Ok((
                TransportHeader::IcmpV6 {
                    icmp_type,
                    icmp_code,
                },
                payload,
            ))
        }
        other => Ok((TransportHeader::Other { protocol: other }, l3_payload)),
    }
}

fn parse_tcp_timestamps(opts: &[u8]) -> (Option<u32>, Option<u32>) {
    let mut pos = 0usize;
    while pos < opts.len() {
        let kind = opts.get(pos).copied().unwrap_or(0);
        match kind {
            0 => break, // EOL
            1 => {
                pos += 1; // NOP
            }
            8 => {
                let len = usize::from(opts.get(pos + 1).copied().unwrap_or(0));
                if len == 10 && pos + 10 <= opts.len() {
                    return (read_u32_be(opts, pos + 2), read_u32_be(opts, pos + 6));
                }
                if len < 2 {
                    break;
                }
                pos = pos.saturating_add(len);
            }
            _ => {
                let len = usize::from(opts.get(pos + 1).copied().unwrap_or(0));
                if len < 2 {
                    break;
                }
                pos = pos.saturating_add(len);
            }
        }
    }
    (None, None)
}

fn ones_complement_sum(mut acc: u32, data: &[u8]) -> u32 {
    let (chunks, rem) = data.as_chunks::<2>();
    for &[b0, b1] in chunks {
        acc = acc.wrapping_add(u32::from(u16::from_be_bytes([b0, b1])));
    }
    if let Some(&last) = rem.first() {
        acc = acc.wrapping_add(u32::from(u16::from_be_bytes([last, 0])));
    }
    acc
}

fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff).wrapping_add(sum >> 16);
    }
    sum as u16
}

/// Computes an RFC 1071 IPv4 header checksum (exposed for verification/tests).
#[must_use]
pub fn compute_ipv4_checksum(hdr: &[u8]) -> u16 {
    let sum = ones_complement_sum(0, hdr);
    !fold_checksum(sum)
}

/// Computes an RFC 1071 TCP/UDP transport checksum over the IPv4/IPv6 pseudo-header
/// and `l4_segment` (ignoring any existing bytes at the checksum field offset).
#[must_use]
pub fn compute_l4_checksum(src_ip: IpAddr, dst_ip: IpAddr, ip_proto: u8, l4_segment: &[u8]) -> u16 {
    let csum_offset = match ip_proto {
        IP_PROTO_TCP if l4_segment.len() >= 18 => 16usize,
        IP_PROTO_UDP if l4_segment.len() >= 8 => 6usize,
        _ => return 0,
    };

    let mut acc = 0u32;
    match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            acc = ones_complement_sum(acc, &s.octets());
            acc = ones_complement_sum(acc, &d.octets());
            acc = acc.wrapping_add(u32::from(ip_proto));
            acc = acc.wrapping_add(l4_segment.len() as u32);
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            acc = ones_complement_sum(acc, &s.octets());
            acc = ones_complement_sum(acc, &d.octets());
            let len_be = (l4_segment.len() as u32).to_be_bytes();
            acc = ones_complement_sum(acc, &len_be);
            acc = acc.wrapping_add(u32::from(ip_proto));
        }
        _ => return 0,
    }

    // Sum header bytes before checksum field, zeroed checksum slot, and trailing bytes.
    // Both 16 (TCP) and 6 (UDP) are even offsets so 16-bit alignment is preserved.
    acc = ones_complement_sum(acc, l4_segment.get(..csum_offset).unwrap_or(&[]));
    acc = ones_complement_sum(acc, l4_segment.get(csum_offset + 2..).unwrap_or(&[]));

    let csum = !fold_checksum(acc);
    if ip_proto == IP_PROTO_UDP && csum == 0 {
        0xffff
    } else {
        csum
    }
}

fn ipv4_header_checksum_valid(hdr: &[u8]) -> bool {
    fold_checksum(ones_complement_sum(0, hdr)) == 0xffff
}

fn verify_l4_checksum(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    ip_proto: u8,
    l3_payload: &[u8],
    meta: PacketMeta,
) -> bool {
    if meta.csum_not_ready {
        return true;
    }
    let (stored_csum, payload_for_sum) = match ip_proto {
        IP_PROTO_TCP => {
            let Some(c) = read_u16_be(l3_payload, 16) else {
                return false;
            };
            (c, l3_payload)
        }
        IP_PROTO_UDP => {
            let Some(c) = read_u16_be(l3_payload, 6) else {
                return false;
            };
            let udp_len = usize::from(read_u16_be(l3_payload, 4).unwrap_or(0));
            let Some(slice) = l3_payload.get(..udp_len) else {
                return false;
            };
            (c, slice)
        }
        _ => return true,
    };

    // R-L4-C01: ONLY exempt `stored_csum == 0` for IPv4 UDP (RFC 768).
    // IPv6 UDP with zero checksum is explicitly forbidden by RFC 8200 §8.1,
    // and TCP checksum `0x0000` is NEVER exempt from RFC 1071 verification.
    if stored_csum == 0 && ip_proto == IP_PROTO_UDP {
        return src_ip.is_ipv4();
    }

    let mut acc = 0u32;
    match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            acc = ones_complement_sum(acc, &s.octets());
            acc = ones_complement_sum(acc, &d.octets());
            acc = acc.wrapping_add(u32::from(ip_proto));
            acc = acc.wrapping_add(payload_for_sum.len() as u32);
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            acc = ones_complement_sum(acc, &s.octets());
            acc = ones_complement_sum(acc, &d.octets());
            let len_be = (payload_for_sum.len() as u32).to_be_bytes();
            acc = ones_complement_sum(acc, &len_be);
            acc = acc.wrapping_add(u32::from(ip_proto));
        }
        _ => return false,
    }
    acc = ones_complement_sum(acc, payload_for_sum);
    fold_checksum(acc) == 0xffff
}

fn try_unwrap_tunnel<'pkt>(
    ip_proto: u8,
    transport: TransportHeader,
    payload: &'pkt [u8],
) -> Option<(NextLayer<'pkt>, Option<u32>)> {
    if let TransportHeader::Udp(udp) = transport {
        if (udp.dst_port == UDP_PORT_VXLAN || udp.dst_port == UDP_PORT_VXLAN_LINUX)
            && payload.len() >= 8
        {
            let flags = *payload.first()?;
            if (flags & 0x08) != 0 {
                let b4 = *payload.get(4)?;
                let b5 = *payload.get(5)?;
                let b6 = *payload.get(6)?;
                let vni = (u32::from(b4) << 16) | (u32::from(b5) << 8) | u32::from(b6);
                let inner = payload.get(8..)?;
                return Some((NextLayer::Ethernet(inner), Some(vni)));
            }
        }
        if udp.dst_port == UDP_PORT_GENEVE && payload.len() >= 8 {
            let ver_opt = *payload.first()?;
            if (ver_opt >> 6) == 0 {
                let opt_len = usize::from(ver_opt & 0x3f) * 4;
                let hdr_len = 8usize.checked_add(opt_len)?;
                if payload.len() >= hdr_len {
                    let proto = read_u16_be(payload, 2)?;
                    let b4 = *payload.get(4)?;
                    let b5 = *payload.get(5)?;
                    let b6 = *payload.get(6)?;
                    let vni = (u32::from(b4) << 16) | (u32::from(b5) << 8) | u32::from(b6);
                    let inner = payload.get(hdr_len..)?;
                    return map_tunnel_inner_proto(proto, 0, inner).map(|nl| (nl, Some(vni)));
                }
            }
        }
    }

    if ip_proto == IP_PROTO_GRE && payload.len() >= 4 {
        let flags_ver = read_u16_be(payload, 0)?;
        if (flags_ver & 0x0007) == 0 {
            let proto = read_u16_be(payload, 2)?;
            let mut hdr_len = 4usize;
            if (flags_ver & 0x8000) != 0 {
                hdr_len = hdr_len.saturating_add(4);
            }
            if (flags_ver & 0x2000) != 0 {
                hdr_len = hdr_len.saturating_add(4);
            }
            if (flags_ver & 0x1000) != 0 {
                hdr_len = hdr_len.saturating_add(4);
            }
            if payload.len() >= hdr_len {
                let inner = payload.get(hdr_len..)?;
                return map_tunnel_inner_proto(proto, flags_ver, inner).map(|nl| (nl, None));
            }
        }
    }

    // IP-in-IP (proto 4 = IPv4-in-IP, proto 41 = IPv6-in-IP)
    if (ip_proto == IP_PROTO_IPIP_V4 && payload.len() >= 20)
        || (ip_proto == IP_PROTO_IPIP_V6 && payload.len() >= 40)
    {
        return Some((NextLayer::RawIp(payload), None));
    }

    None
}

fn map_tunnel_inner_proto<'pkt>(
    proto: u16,
    gre_flags: u16,
    inner: &'pkt [u8],
) -> Option<NextLayer<'pkt>> {
    match proto {
        ETHERTYPE_TEB => Some(NextLayer::Ethernet(inner)),
        ETHERTYPE_IPV4 => Some(NextLayer::EtherType(ETHERTYPE_IPV4, inner)),
        ETHERTYPE_IPV6 => Some(NextLayer::EtherType(ETHERTYPE_IPV6, inner)),
        ETHERTYPE_VLAN_8021Q | ETHERTYPE_VLAN_8021AD => Some(NextLayer::EtherType(proto, inner)),
        ETHERTYPE_ERSPAN_II => {
            // ERSPAN Type II: 8-byte header when GRE Sequence bit (0x1000) is set;
            // Type I (no sequence bit) carries inner Ethernet directly.
            if (gre_flags & 0x1000) != 0 {
                inner.get(8..).map(NextLayer::Ethernet)
            } else {
                Some(NextLayer::Ethernet(inner))
            }
        }
        ETHERTYPE_ERSPAN_III => {
            // ERSPAN Type III: 12-byte base header + optional 8-byte platform subheader when O bit set.
            let b11 = *inner.get(11)?;
            let skip = if (b11 & 0x01) != 0 { 20 } else { 12 };
            inner.get(skip..).map(NextLayer::Ethernet)
        }
        _ => None,
    }
}

/// Anti-evasion alerts emitted by [`IpDefragPool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpDefragAlert {
    /// First IPv4/IPv6 fragment truncates basic TCP (<20B) or UDP (<8B) header,
    /// or subsequent fragment starts inside the basic transport header.
    TinyFragment { detail: String },
    /// Overlapping IPv4 conflicting fragments or ANY IPv6 overlapping fragments (RFC 5722).
    OverlapEvasion { detail: String },
    /// Fragmentation anomaly: >64 fragments, non-8-byte-aligned non-final fragment,
    /// or IPv6 extension-header limit evasion.
    DefragEvasion { detail: String },
}

/// Outcome of inserting a fragmented IP packet into [`IpDefragPool`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefragOutcome {
    pub reassembled: Option<Vec<u8>>,
    /// Preserved `next_hdr` / `ip_proto` from the first fragment (`offset == 0`).
    pub reassembled_proto: Option<u8>,
    pub alerts: Vec<IpDefragAlert>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct DefragKey {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    /// `Some(proto)` for IPv4; `None` for IPv6 per RFC 8200 §4.5 (keyed on src, dst, id).
    ip_proto: Option<u8>,
    id: u32,
    /// Outer tenant/tunnel isolation domain (`VNI` or outer `VLAN`, `R-L4-C18`).
    tunnel_domain: Option<u32>,
}

#[derive(Debug, Clone)]
struct FragmentPiece {
    offset: usize,
    data: Vec<u8>,
}

#[derive(Debug, Clone)]
struct DefragGroup {
    first_ts_ns: u64,
    last_ts_ns: u64,
    touch_gen: u64,
    first_frag_proto: Option<u8>,
    total_len: Option<usize>,
    group_bytes: usize,
    pieces: Vec<FragmentPiece>,
}

/// Bounded IPv4/IPv6 fragment reassembly pool with global `8 MiB` byte cap,
/// O(1) amortized LRU eviction, RFC 8200 IPv6 keying, and RFC 5722 overlap rejection.
#[derive(Debug, Default)]
pub struct IpDefragPool {
    groups: HashMap<DefragKey, DefragGroup>,
    lru: VecDeque<(DefragKey, u64)>,
    next_gen: u64,
    total_bytes: usize,
}

impl IpDefragPool {
    #[must_use]
    pub fn new() -> Self {
        Self {
            groups: HashMap::new(),
            lru: VecDeque::new(),
            next_gen: 1,
            total_bytes: 0,
        }
    }

    #[must_use]
    pub fn active_groups(&self) -> usize {
        self.groups.len()
    }

    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Expires fragment groups older than [`DEFRAG_TTL_NS`].
    pub fn expire(&mut self, now_ns: u64) -> usize {
        let expired: Vec<DefragKey> = self
            .groups
            .iter()
            .filter(|(_, g)| now_ns.saturating_sub(g.first_ts_ns) > DEFRAG_TTL_NS)
            .map(|(k, _)| *k)
            .collect();
        let count = expired.len();
        for k in expired {
            self.remove_group(&k);
        }
        count
    }

    /// Inserts an IP fragment described by `frame` and returns any anti-evasion
    /// alerts plus the reassembled L3 payload once all fragments have arrived.
    pub fn insert(&mut self, ts_ns: u64, frame: &FrameView<'_>) -> DefragOutcome {
        let mut outcome = DefragOutcome::default();
        let Some(frag) = frame.fragment else {
            return outcome;
        };

        let offset = usize::from(frag.offset_bytes);
        let payload = frame.l3_payload;

        // R-L4-02: Non-final IPv4/IPv6 fragments MUST be 8-byte aligned (RFC 791 / RFC 8200).
        if frag.more_fragments && (payload.is_empty() || !payload.len().is_multiple_of(8)) {
            outcome.alerts.push(IpDefragAlert::DefragEvasion {
                detail: format!(
                    "non-final IP fragment length {} is not a positive multiple of 8 (id={})",
                    payload.len(),
                    frag.id
                ),
            });
            return outcome;
        }

        // Detect TINY_FRAGMENT_EVASION (RFC 1858 / truncated L4 header).
        if let Some(min_l4) = match frame.ip_proto {
            IP_PROTO_TCP => Some(20usize),
            IP_PROTO_UDP => Some(8usize),
            _ => None,
        } {
            if offset == 0 && frag.more_fragments && payload.len() < min_l4 {
                outcome.alerts.push(IpDefragAlert::TinyFragment {
                    detail: format!(
                        "first IP fragment ({}B) truncates proto {} basic header (<{}B)",
                        payload.len(),
                        frame.ip_proto,
                        min_l4
                    ),
                });
            } else if offset > 0 && offset < min_l4 {
                outcome.alerts.push(IpDefragAlert::TinyFragment {
                    detail: format!(
                        "IP fragment offset {offset} overlaps proto {} basic header (<{min_l4}B)",
                        frame.ip_proto
                    ),
                });
            }
        }

        let Some(end) = offset.checked_add(payload.len()) else {
            return outcome;
        };
        if end > MAX_DEFRAG_PAYLOAD_BYTES {
            outcome.alerts.push(IpDefragAlert::DefragEvasion {
                detail: format!(
                    "IP fragment end {end} exceeds maximum IP payload {MAX_DEFRAG_PAYLOAD_BYTES}"
                ),
            });
            return outcome;
        }

        // R-L4-02 & R-L4-C18: IPv6 DefragKey omits ip_proto per RFC 8200 §4.5 and scopes
        // by outer tunnel_domain to isolate overlapping RFC 1918 overlays.
        let key = DefragKey {
            src_ip: frame.src_ip,
            dst_ip: frame.dst_ip,
            ip_proto: if frag.is_ipv6 {
                None
            } else {
                Some(frame.ip_proto)
            },
            id: frag.id,
            tunnel_domain: frame.tunnel.tunnel_domain(),
        };

        // Enforce global MAX_DEFRAG_BYTES and MAX_DEFRAG_GROUPS via O(1) amortized LRU eviction.
        if !self.groups.contains_key(&key) {
            while self.groups.len() >= MAX_DEFRAG_GROUPS
                || self.total_bytes.saturating_add(payload.len()) > MAX_DEFRAG_BYTES
            {
                if !self.evict_one_lru() {
                    break;
                }
            }
        } else {
            while self.total_bytes.saturating_add(payload.len()) > MAX_DEFRAG_BYTES {
                if !self.evict_one_lru_excluding(&key) {
                    break;
                }
            }
        }

        let epoch = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        self.push_lru(key, epoch);

        let group = self.groups.entry(key).or_insert_with(|| DefragGroup {
            first_ts_ns: ts_ns,
            last_ts_ns: ts_ns,
            touch_gen: epoch,
            first_frag_proto: None,
            total_len: None,
            group_bytes: 0,
            pieces: Vec::new(),
        });

        if ts_ns.saturating_sub(group.first_ts_ns) > DEFRAG_TTL_NS {
            self.total_bytes = self.total_bytes.saturating_sub(group.group_bytes);
            group.first_ts_ns = ts_ns;
            group.first_frag_proto = None;
            group.total_len = None;
            group.group_bytes = 0;
            group.pieces.clear();
        }
        group.last_ts_ns = ts_ns;
        group.touch_gen = epoch;

        if offset == 0 && group.first_frag_proto.is_none() {
            group.first_frag_proto = Some(frame.ip_proto);
        }

        // Check duplicate pieces & overlaps.
        let mut is_exact_dup = false;
        let mut overlap_conflict = false;
        let mut ipv6_any_overlap = false;

        for existing in &group.pieces {
            let e_start = existing.offset;
            let e_end = e_start.saturating_add(existing.data.len());
            if e_start == offset && existing.data.as_slice() == payload {
                is_exact_dup = true;
                break;
            }
            let ov_start = offset.max(e_start);
            let ov_end = end.min(e_end);
            if ov_start < ov_end {
                if frag.is_ipv6 {
                    // RFC 5722: ANY overlapping IPv6 fragments MUST be discarded and flagged!
                    ipv6_any_overlap = true;
                    break;
                }
                let new_slice = payload.get(ov_start - offset..ov_end - offset);
                let old_slice = existing.data.get(ov_start - e_start..ov_end - e_start);
                if new_slice != old_slice {
                    overlap_conflict = true;
                    break;
                }
            }
        }

        if ipv6_any_overlap {
            outcome.alerts.push(IpDefragAlert::OverlapEvasion {
                detail: format!(
                    "RFC 5722 forbidden IPv6 fragment overlap at offset {offset}..{end} (id={})",
                    frag.id
                ),
            });
            self.remove_group(&key);
            return outcome;
        }

        if is_exact_dup {
            return outcome;
        }

        if overlap_conflict {
            outcome.alerts.push(IpDefragAlert::OverlapEvasion {
                detail: format!(
                    "conflicting IPv4 fragment overlap at offset {offset}..{end} (id={})",
                    frag.id
                ),
            });
        }

        if !frag.more_fragments {
            if let Some(prev_total) = group.total_len {
                if prev_total != end {
                    outcome.alerts.push(IpDefragAlert::OverlapEvasion {
                        detail: format!(
                            "conflicting final IP fragment length {end} vs {prev_total} (id={})",
                            frag.id
                        ),
                    });
                }
            } else {
                group.total_len = Some(end);
            }
        }

        // Enforce per-group fragment cap (64) with explicit IP_DEFRAG_EVASION alert.
        if group.pieces.len() >= MAX_DEFRAG_FRAGS_PER_GROUP {
            outcome.alerts.push(IpDefragAlert::DefragEvasion {
                detail: format!(
                    "IP fragment group exceeded {MAX_DEFRAG_FRAGS_PER_GROUP} fragments (id={})",
                    frag.id
                ),
            });
            self.remove_group(&key);
            return outcome;
        }

        if self.total_bytes.saturating_add(payload.len()) > MAX_DEFRAG_BYTES {
            self.remove_group(&key);
            return outcome;
        }

        group.group_bytes = group.group_bytes.saturating_add(payload.len());
        self.total_bytes = self.total_bytes.saturating_add(payload.len());
        group.pieces.push(FragmentPiece {
            offset,
            data: payload.to_vec(),
        });

        let assembled = group
            .total_len
            .and_then(|total| try_assemble(&group.pieces, total))
            .map(|buf| (buf, group.first_frag_proto.unwrap_or(frame.ip_proto)));

        if let Some((buf, proto)) = assembled {
            outcome.reassembled = Some(buf);
            outcome.reassembled_proto = Some(proto);
            self.remove_group(&key);
        }

        outcome
    }

    fn push_lru(&mut self, key: DefragKey, epoch: u64) {
        self.lru.push_back((key, epoch));
        if self.lru.len() > MAX_DEFRAG_GROUPS * 4 {
            self.lru
                .retain(|(k, g)| self.groups.get(k).is_some_and(|grp| grp.touch_gen == *g));
        }
    }

    fn remove_group(&mut self, key: &DefragKey) {
        if let Some(g) = self.groups.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(g.group_bytes);
        }
    }

    fn evict_one_lru(&mut self) -> bool {
        while let Some((k, g)) = self.lru.pop_front() {
            if self.groups.get(&k).is_some_and(|grp| grp.touch_gen == g) {
                self.remove_group(&k);
                return true;
            }
        }
        if let Some(oldest) = self
            .groups
            .iter()
            .min_by_key(|(_, g)| g.last_ts_ns)
            .map(|(k, _)| *k)
        {
            self.remove_group(&oldest);
            return true;
        }
        false
    }

    fn evict_one_lru_excluding(&mut self, keep: &DefragKey) -> bool {
        while let Some((k, g)) = self.lru.pop_front() {
            if k == *keep {
                continue;
            }
            if self.groups.get(&k).is_some_and(|grp| grp.touch_gen == g) {
                self.remove_group(&k);
                return true;
            }
        }
        if let Some(oldest) = self
            .groups
            .iter()
            .filter(|(k, _)| *k != keep)
            .min_by_key(|(_, g)| g.last_ts_ns)
            .map(|(k, _)| *k)
        {
            self.remove_group(&oldest);
            return true;
        }
        false
    }
}

/// First-seen wins reassembly of `[0..total_len)`.
fn try_assemble(pieces: &[FragmentPiece], total_len: usize) -> Option<Vec<u8>> {
    if total_len == 0 || total_len > MAX_DEFRAG_PAYLOAD_BYTES {
        return None;
    }

    let mut intervals: Vec<(usize, usize)> = pieces
        .iter()
        .map(|p| {
            (
                p.offset,
                p.offset.saturating_add(p.data.len()).min(total_len),
            )
        })
        .collect();
    intervals.sort_unstable_by_key(|&(start, _)| start);

    let mut covered = 0usize;
    for (start, end) in intervals {
        if start > covered {
            return None;
        }
        if end > covered {
            covered = end;
        }
        if covered >= total_len {
            break;
        }
    }
    if covered < total_len {
        return None;
    }

    let mut out = vec![0u8; total_len];
    let mut filled = vec![false; total_len];
    for piece in pieces {
        for (i, &byte) in piece.data.iter().enumerate() {
            let pos = piece.offset.saturating_add(i);
            if pos >= total_len {
                break;
            }
            if let (Some(slot), Some(flag)) = (out.get_mut(pos), filled.get_mut(pos))
                && !*flag
            {
                *slot = byte;
                *flag = true;
            }
        }
    }
    Some(out)
}

#[inline]
pub(crate) fn read_u16_be(buf: &[u8], offset: usize) -> Option<u16> {
    let b0 = *buf.get(offset)?;
    let b1 = *buf.get(offset.checked_add(1)?)?;
    Some(u16::from_be_bytes([b0, b1]))
}

#[inline]
pub(crate) fn read_u32_be(buf: &[u8], offset: usize) -> Option<u32> {
    let b0 = *buf.get(offset)?;
    let b1 = *buf.get(offset.checked_add(1)?)?;
    let b2 = *buf.get(offset.checked_add(2)?)?;
    let b3 = *buf.get(offset.checked_add(3)?)?;
    Some(u32::from_be_bytes([b0, b1, b2, b3]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_packet(
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        id: u16,
        flags_frag: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = (20 + payload.len()) as u16;
        let mut v = vec![0u8; 20];
        v[0] = 0x45;
        v[2..4].copy_from_slice(&total.to_be_bytes());
        v[4..6].copy_from_slice(&id.to_be_bytes());
        v[6..8].copy_from_slice(&flags_frag.to_be_bytes());
        v[8] = 64;
        v[9] = proto;
        v[12..16].copy_from_slice(&src);
        v[16..20].copy_from_slice(&dst);
        let ip_csum = compute_ipv4_checksum(&v[..20]);
        v[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        let mut l4 = payload.to_vec();
        if (flags_frag & 0x3fff) == 0 && proto == IP_PROTO_TCP && l4.len() >= 20 {
            let tcp_csum = compute_l4_checksum(
                IpAddr::V4(Ipv4Addr::from(src)),
                IpAddr::V4(Ipv4Addr::from(dst)),
                IP_PROTO_TCP,
                &l4,
            );
            l4[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
        }
        v.extend_from_slice(&l4);
        v
    }

    fn build_tcp_segment(
        src_port: u16,
        dst_port: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut v = vec![0u8; 20];
        v[0..2].copy_from_slice(&src_port.to_be_bytes());
        v[2..4].copy_from_slice(&dst_port.to_be_bytes());
        v[4..8].copy_from_slice(&seq.to_be_bytes());
        v[12] = 5 << 4;
        v[13] = flags;
        v[14..16].copy_from_slice(&65535u16.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    fn build_udp_datagram(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let len = (8 + payload.len()) as u16;
        let mut v = Vec::with_capacity(usize::from(len));
        v.extend_from_slice(&src_port.to_be_bytes());
        v.extend_from_slice(&dst_port.to_be_bytes());
        v.extend_from_slice(&len.to_be_bytes());
        v.extend_from_slice(&0u16.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    fn build_eth(ethertype: u16, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0u8; 14];
        v[12..14].copy_from_slice(&ethertype.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    #[test]
    fn vlan_and_vxlan_tunnel_unwrap_and_loop_guard() {
        let inner_tcp = build_tcp_segment(54321, 80, 100, 0x18, b"GET / HTTP/1.1\r\n");
        let inner_ip =
            build_ipv4_packet([10, 0, 1, 5], [10, 0, 2, 9], IP_PROTO_TCP, 1, 0, &inner_tcp);
        let inner_eth = build_eth(ETHERTYPE_IPV4, &inner_ip);

        // VXLAN header on port 8472 (Linux VXLAN port) with VNI = 0x010203
        let mut vxlan = vec![0x08, 0, 0, 0, 0x01, 0x02, 0x03, 0];
        vxlan.extend_from_slice(&inner_eth);
        let outer_udp = build_udp_datagram(40000, UDP_PORT_VXLAN_LINUX, &vxlan);
        let outer_ip = build_ipv4_packet(
            [172, 16, 0, 1],
            [172, 16, 0, 2],
            IP_PROTO_UDP,
            2,
            0,
            &outer_udp,
        );

        let mut vlan_frame = vec![0u8; 14];
        vlan_frame[12..14].copy_from_slice(&ETHERTYPE_VLAN_8021Q.to_be_bytes());
        vlan_frame.extend_from_slice(&42u16.to_be_bytes());
        vlan_frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        vlan_frame.extend_from_slice(&outer_ip);

        let view = parse_frame(LinkType::Ethernet, &vlan_frame).expect("valid VLAN+VXLAN frame");
        assert_eq!(view.src_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)));
        assert_eq!(view.dst_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 2, 9)));
        assert_eq!(view.transport.ports(), (54321, 80));
        assert_eq!(view.payload, b"GET / HTTP/1.1\r\n");
        assert_eq!(view.tunnel.vlan_ids, vec![42]);
        assert_eq!(view.tunnel.vni, Some(0x010203));
        assert_eq!(view.tunnel.tunnel_domain(), Some(0x010203));
        assert_eq!(view.tunnel.layers_stripped, 2);
        assert!(!view.tunnel.depth_limit_hit);

        // 4 nested GRE layers stop safely at 3 layers with depth_limit_hit = true.
        let mut nested =
            build_ipv4_packet([10, 1, 1, 1], [10, 1, 1, 2], IP_PROTO_TCP, 9, 0, &inner_tcp);
        for i in 0..4u8 {
            let mut gre = vec![0x00, 0x00, 0x08, 0x00];
            gre.extend_from_slice(&nested);
            nested = build_ipv4_packet(
                [192, 168, i, 1],
                [192, 168, i, 2],
                IP_PROTO_GRE,
                10 + u16::from(i),
                0,
                &gre,
            );
        }
        let nested_eth = build_eth(ETHERTYPE_IPV4, &nested);
        let bounded =
            parse_frame(LinkType::Ethernet, &nested_eth).expect("stops safely at layer 3");
        assert_eq!(bounded.tunnel.layers_stripped, MAX_TUNNEL_LAYERS);
        assert!(bounded.tunnel.depth_limit_hit);
        assert_eq!(bounded.ip_proto, IP_PROTO_GRE);
    }

    #[test]
    fn mpls_pppoe_erspan_and_ipip_tunnels_unwrap_and_checksums_validate() {
        let inner_udp = build_udp_datagram(5300, 53, b"hello");
        let inner_ip =
            build_ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], IP_PROTO_UDP, 1, 0, &inner_udp);

        // Valid IPv4 checksum passes; corrupted checksum sets bad_checksum = true.
        let ok_view = parse_frame(LinkType::RawIp, &inner_ip).expect("valid csum");
        assert!(!ok_view.bad_checksum);

        let mut bad_ip = inner_ip.clone();
        bad_ip[10] ^= 0xff;
        let bad_view = parse_frame(LinkType::RawIp, &bad_ip).expect("parses with bad flag");
        assert!(bad_view.bad_checksum);
        let offloaded = parse_frame_with_meta(
            LinkType::RawIp,
            &bad_ip,
            PacketMeta {
                csum_not_ready: true,
                vlan_tci: Some(77),
            },
        )
        .expect("csum_not_ready bypasses checksum check");
        assert!(!offloaded.bad_checksum);
        assert_eq!(offloaded.tunnel.vlan_ids, vec![77]);

        // MPLS (label 1000, BoS=1) -> IPv4
        let mut mpls_frame = Vec::new();
        mpls_frame.extend_from_slice(&((1000u32 << 12) | 0x0140).to_be_bytes());
        mpls_frame.extend_from_slice(&inner_ip);
        let mpls_eth = build_eth(ETHERTYPE_MPLS_UNICAST, &mpls_frame);
        let v_mpls = parse_frame(LinkType::Ethernet, &mpls_eth).expect("MPLS");
        assert_eq!(v_mpls.payload, b"hello");
        assert_eq!(v_mpls.tunnel.vni, Some(1000));

        // PPPoE Session -> IPv4
        let mut pppoe = vec![0x11, 0x00, 0x00, 0x01, 0x00, 0x20, 0x00, 0x21];
        pppoe.extend_from_slice(&inner_ip);
        let pppoe_eth = build_eth(ETHERTYPE_PPPOE_SESSION, &pppoe);
        let v_pppoe = parse_frame(LinkType::Ethernet, &pppoe_eth).expect("PPPoE");
        assert_eq!(v_pppoe.payload, b"hello");

        // ERSPAN Type II (GRE seq bit + 8-byte ERSPAN header -> Ethernet -> IPv4)
        let mut erspan_gre = vec![0x10, 0x00, 0x88, 0xbe, 0, 0, 0, 1]; // GRE + seq
        erspan_gre.extend_from_slice(&[0x10, 0, 0, 0, 0, 0, 0, 0]); // 8B ERSPAN II
        erspan_gre.extend_from_slice(&build_eth(ETHERTYPE_IPV4, &inner_ip));
        let outer_erspan = build_ipv4_packet(
            [192, 0, 2, 1],
            [192, 0, 2, 2],
            IP_PROTO_GRE,
            7,
            0,
            &erspan_gre,
        );
        let v_erspan = parse_frame(LinkType::RawIp, &outer_erspan).expect("ERSPAN II");
        assert_eq!(v_erspan.payload, b"hello");

        // IP-in-IP (proto 4)
        let ipip = build_ipv4_packet(
            [198, 51, 100, 1],
            [198, 51, 100, 2],
            IP_PROTO_IPIP_V4,
            8,
            0,
            &inner_ip,
        );
        let v_ipip = parse_frame(LinkType::RawIp, &ipip).expect("IP-in-IP");
        assert_eq!(v_ipip.payload, b"hello");
    }

    #[test]
    fn ipv6_atomic_fragment_rfc5722_overlap_and_9_plus_frags_supported() {
        // R-L4-02: IPv6 Atomic Fragment (offset == 0 && !MF) must continue parsing L4 instead of erroring!
        let mut inner_tcp = build_tcp_segment(1234, 443, 99, 0x18, b"ATOMIC_PAYLOAD");
        let src_v6 = IpAddr::V6(Ipv6Addr::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]));
        let dst_v6 = IpAddr::V6(Ipv6Addr::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ]));
        let tcp_csum = compute_l4_checksum(src_v6, dst_v6, IP_PROTO_TCP, &inner_tcp);
        inner_tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
        let mut v6_body = Vec::new();
        // Fragment header: next=6 (TCP), offset=0, MF=0, id=0x55
        v6_body.extend_from_slice(&[IP_PROTO_TCP, 0, 0x00, 0x00, 0, 0, 0, 0x55]);
        v6_body.extend_from_slice(&inner_tcp);
        let mut v6_pkt = vec![0u8; 40];
        v6_pkt[0] = 0x60;
        v6_pkt[4..6].copy_from_slice(&(v6_body.len() as u16).to_be_bytes());
        v6_pkt[6] = 44; // Fragment header
        v6_pkt[7] = 64;
        v6_pkt[23] = 1;
        v6_pkt[39] = 2;
        v6_pkt.extend_from_slice(&v6_body);

        let parsed = parse_frame(LinkType::RawIp, &v6_pkt).expect("IPv6 atomic fragment parses L4");
        assert!(!parsed.bad_checksum);
        assert!(parsed.ipv6_atomic_fragment);
        assert!(parsed.fragment.is_none());
        assert_eq!(parsed.payload, b"ATOMIC_PAYLOAD");

        // R-L4-02: 10-fragment IPv4 reassembly succeeds (cap raised to 64, no 9-frag silent drop!).
        let mut pool = IpDefragPool::new();
        let mut full_udp = build_udp_datagram(4000, 53, &[0x42u8; 72]); // 80 bytes total = 10 * 8B
        for i in 0..10usize {
            let mf = if i < 9 { 0x2000u16 } else { 0u16 };
            let off_units = i as u16; // each unit = 8 bytes
            let frag = build_ipv4_packet(
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                IP_PROTO_UDP,
                500,
                mf | off_units,
                &full_udp[i * 8..(i + 1) * 8],
            );
            let fv = parse_frame(LinkType::RawIp, &frag).expect("frag");
            let out = pool.insert(1_000 + i as u64, &fv);
            if i < 9 {
                assert!(out.reassembled.is_none());
            } else {
                assert_eq!(out.reassembled.as_deref(), Some(full_udp.as_slice()));
            }
        }
        full_udp.clear();

        // R-L4-02: IPv6 ANY overlap (even identical bytes!) triggers RFC 5722 OverlapEvasion and drops group.
        let mk_v6_frag = |nh: u8, off: u16, mf: bool, data: &[u8]| -> Vec<u8> {
            let mut body = Vec::new();
            let ff = (off & 0xfff8) | u16::from(mf);
            body.extend_from_slice(&[nh, 0]);
            body.extend_from_slice(&ff.to_be_bytes());
            body.extend_from_slice(&0x0000_9999u32.to_be_bytes());
            body.extend_from_slice(data);
            let mut h = vec![0u8; 40];
            h[0] = 0x60;
            h[4..6].copy_from_slice(&(body.len() as u16).to_be_bytes());
            h[6] = 44;
            h[7] = 64;
            h[23] = 1;
            h[39] = 2;
            h.extend_from_slice(&body);
            h
        };
        // Even with differing next_hdr on fragment 2, RFC 8200 DefragKey matches on (src, dst, id)!
        let f1 = mk_v6_frag(IP_PROTO_UDP, 0, true, b"12345678ABCDEFGH");
        let f2 = mk_v6_frag(IP_PROTO_TCP, 8, false, b"ABCDEFGHZZZZZZZZ");
        let v1 = parse_frame(LinkType::RawIp, &f1).expect("v1");
        let v2 = parse_frame(LinkType::RawIp, &f2).expect("v2");
        assert!(pool.insert(10, &v1).alerts.is_empty());
        let o2 = pool.insert(20, &v2);
        assert!(
            o2.alerts
                .iter()
                .any(|a| matches!(a, IpDefragAlert::OverlapEvasion { .. })),
            "RFC 5722 requires alerting & dropping on ANY IPv6 fragment overlap"
        );
        assert!(o2.reassembled.is_none());
    }

    #[test]
    fn ip_defrag_detects_tiny_fragment_and_overlap_evasion() {
        let mut pool = IpDefragPool::new();
        let tiny_frag_ip = build_ipv4_packet(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            IP_PROTO_TCP,
            77,
            0x2000,
            &[0x12, 0x34, 0x00, 0x50, 0, 0, 0, 1],
        );
        let view = parse_frame(LinkType::RawIp, &tiny_frag_ip).expect("fragment view");
        let out = pool.insert(1_000_000, &view);
        assert!(
            out.alerts
                .iter()
                .any(|a| matches!(a, IpDefragAlert::TinyFragment { .. }))
        );

        // Non-8-byte-aligned non-final fragment triggers DefragEvasion.
        let unaligned = build_ipv4_packet(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            IP_PROTO_UDP,
            78,
            0x2000,
            b"123456789", // 9 bytes, not multiple of 8!
        );
        let vu = parse_frame(LinkType::RawIp, &unaligned).expect("unaligned");
        let ou = pool.insert(1_500_000, &vu);
        assert!(
            ou.alerts
                .iter()
                .any(|a| matches!(a, IpDefragAlert::DefragEvasion { .. }))
        );

        let f1 = build_ipv4_packet(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            IP_PROTO_UDP,
            88,
            0x2000,
            b"12345678ABCDEFGH",
        );
        let f2 = build_ipv4_packet(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            IP_PROTO_UDP,
            88,
            0x0001,
            b"XXXXXXXXZZZZ",
        );
        let v1 = parse_frame(LinkType::RawIp, &f1).expect("f1");
        let v2 = parse_frame(LinkType::RawIp, &f2).expect("f2");
        assert!(pool.insert(2_000_000, &v1).alerts.is_empty());
        let o2 = pool.insert(2_001_000, &v2);
        assert!(
            o2.alerts
                .iter()
                .any(|a| matches!(a, IpDefragAlert::OverlapEvasion { .. }))
        );
        assert_eq!(
            o2.reassembled.as_deref(),
            Some(b"12345678ABCDEFGHZZZZ".as_slice())
        );
    }

    #[test]
    fn linux_sll_sll2_qinq_geneve_ipv6_defrag_and_adversarial_inputs_never_panic() {
        let inner_udp = build_udp_datagram(5000, 53, b"dns-payload");
        let inner_ip =
            build_ipv4_packet([10, 5, 0, 1], [10, 5, 0, 2], IP_PROTO_UDP, 1, 0, &inner_udp);

        let mut sll = vec![0u8; 16];
        sll[14..16].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        sll.extend_from_slice(&inner_ip);
        assert_eq!(
            parse_frame(LinkType::LinuxSll, &sll).expect("SLL").payload,
            b"dns-payload"
        );

        let mut sll2 = vec![0u8; 20];
        sll2[0..2].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        sll2.extend_from_slice(&inner_ip);
        assert_eq!(
            parse_frame(LinkType::LinuxSll2, &sll2)
                .expect("SLL2")
                .payload,
            b"dns-payload"
        );

        let mut geneve = vec![0x00, 0x00, 0x08, 0x00, 0xab, 0xcd, 0xef, 0x00];
        geneve.extend_from_slice(&inner_ip);
        let outer_udp = build_udp_datagram(55555, UDP_PORT_GENEVE, &geneve);
        let outer_ip = build_ipv4_packet(
            [172, 20, 0, 1],
            [172, 20, 0, 2],
            IP_PROTO_UDP,
            2,
            0,
            &outer_udp,
        );
        let mut qinq = vec![0u8; 14];
        qinq[12..14].copy_from_slice(&ETHERTYPE_VLAN_8021AD.to_be_bytes());
        qinq.extend_from_slice(&100u16.to_be_bytes());
        qinq.extend_from_slice(&ETHERTYPE_VLAN_8021Q.to_be_bytes());
        qinq.extend_from_slice(&200u16.to_be_bytes());
        qinq.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        qinq.extend_from_slice(&outer_ip);
        let v_gen = parse_frame(LinkType::Ethernet, &qinq).expect("QinQ + Geneve");
        assert_eq!(v_gen.tunnel.vlan_ids, vec![100, 200]);
        assert_eq!(v_gen.tunnel.vni, Some(0xabcdef));
        assert_eq!(v_gen.tunnel.layers_stripped, 3);

        let mut vlan4 = vec![0u8; 14];
        vlan4[12..14].copy_from_slice(&ETHERTYPE_VLAN_8021Q.to_be_bytes());
        for vid in 1..=4u16 {
            vlan4.extend_from_slice(&vid.to_be_bytes());
            let next = if vid < 4 {
                ETHERTYPE_VLAN_8021Q
            } else {
                ETHERTYPE_IPV4
            };
            vlan4.extend_from_slice(&next.to_be_bytes());
        }
        vlan4.extend_from_slice(&inner_ip);
        assert_eq!(
            parse_frame(LinkType::Ethernet, &vlan4),
            Err(FrameError::TunnelDepthExceeded)
        );

        for lt in [
            LinkType::Ethernet,
            LinkType::RawIp,
            LinkType::LinuxSll,
            LinkType::LinuxSll2,
        ] {
            for len in 0..48 {
                let _ = parse_frame(lt, &vec![0u8; len]);
                let _ = parse_frame(lt, &vec![0xffu8; len]);
            }
        }
    }

    #[test]
    fn strict_zero_checksum_rejection_ipv6_8_ext_headers_and_defrag_tunnel_domain() {
        // R-L4-C01: TCP with checksum=0x0000 and PacketMeta::default() -> bad_checksum = true.
        let mut ipv4_tcp = build_ipv4_packet(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            IP_PROTO_TCP,
            1,
            0,
            &build_tcp_segment(12345, 80, 1, 0x18, b"PAYLOAD"),
        );
        assert!(
            !parse_frame(LinkType::RawIp, &ipv4_tcp)
                .expect("valid")
                .bad_checksum
        );
        // Zero out TCP checksum field: MUST fail verification!
        ipv4_tcp[20 + 16..20 + 18].copy_from_slice(&0u16.to_be_bytes());
        assert!(
            parse_frame(LinkType::RawIp, &ipv4_tcp)
                .expect("parses")
                .bad_checksum,
            "TCP checksum 0x0000 must fail verification when csum_not_ready is false"
        );
        // Offloaded packet with csum_not_ready == true bypasses verification.
        assert!(
            !parse_frame_with_meta(
                LinkType::RawIp,
                &ipv4_tcp,
                PacketMeta {
                    csum_not_ready: true,
                    vlan_tci: None,
                },
            )
            .expect("offloaded")
            .bad_checksum
        );

        // R-L4-C01: IPv4 header checksum == 0x0000 MUST fail when csum_not_ready is false.
        let mut zero_ip_csum = build_ipv4_packet(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            IP_PROTO_UDP,
            2,
            0,
            &build_udp_datagram(5300, 53, b"hi"),
        );
        assert!(
            !parse_frame(LinkType::RawIp, &zero_ip_csum)
                .expect("ipv4 udp zero csum ok per RFC 768")
                .bad_checksum
        );
        zero_ip_csum[10..12].copy_from_slice(&0u16.to_be_bytes());
        assert!(
            parse_frame(LinkType::RawIp, &zero_ip_csum)
                .expect("parses")
                .bad_checksum,
            "IPv4 header checksum 0x0000 must NOT be skipped"
        );

        // R-L4-C01: IPv6 UDP with checksum == 0x0000 MUST fail (RFC 8200 §8.1).
        let udp_zero = build_udp_datagram(5300, 53, b"v6udp");
        let mut v6_udp = vec![0u8; 40];
        v6_udp[0] = 0x60;
        v6_udp[4..6].copy_from_slice(&(udp_zero.len() as u16).to_be_bytes());
        v6_udp[6] = IP_PROTO_UDP;
        v6_udp[7] = 64;
        v6_udp[23] = 1;
        v6_udp[39] = 2;
        v6_udp.extend_from_slice(&udp_zero);
        assert!(
            parse_frame(LinkType::RawIp, &v6_udp)
                .expect("parses v6 udp")
                .bad_checksum,
            "IPv6 UDP checksum 0x0000 is forbidden by RFC 8200 §8.1"
        );

        // R-L4-C18: IPv6 packet with exactly MAX_IPV6_EXT_HEADERS (8) extension headers + TCP succeeds;
        // 9 extension headers fails with FrameError::Ipv6ExtHeaderLimit!
        let build_v6_with_n_ext = |n_ext: usize| -> Vec<u8> {
            let src_v6 = IpAddr::V6(Ipv6Addr::from([
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ]));
            let dst_v6 = IpAddr::V6(Ipv6Addr::from([
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
            ]));
            let mut tcp = build_tcp_segment(4000, 80, 1, 0x18, b"OK8EXT");
            let csum = compute_l4_checksum(src_v6, dst_v6, IP_PROTO_TCP, &tcp);
            tcp[16..18].copy_from_slice(&csum.to_be_bytes());

            let mut body = Vec::new();
            for i in 0..n_ext {
                let next = if i + 1 == n_ext { IP_PROTO_TCP } else { 60 };
                // Destination Options (60), hdr_ext_len = 0 -> 8 bytes total
                body.extend_from_slice(&[next, 0, 0, 0, 0, 0, 0, 0]);
            }
            body.extend_from_slice(&tcp);

            let mut pkt = vec![0u8; 40];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(body.len() as u16).to_be_bytes());
            pkt[6] = 60;
            pkt[7] = 64;
            pkt[23] = 1;
            pkt[39] = 2;
            pkt.extend_from_slice(&body);
            pkt
        };
        let pkt8 = build_v6_with_n_ext(MAX_IPV6_EXT_HEADERS);
        let ok8 = parse_frame(LinkType::RawIp, &pkt8)
            .expect("exactly 8 IPv6 ext headers followed by TCP must succeed");
        assert!(!ok8.bad_checksum);
        assert_eq!(ok8.payload, b"OK8EXT");
        let pkt9 = build_v6_with_n_ext(MAX_IPV6_EXT_HEADERS + 1);
        assert_eq!(
            parse_frame(LinkType::RawIp, &pkt9),
            Err(FrameError::Ipv6ExtHeaderLimit)
        );

        // R-L4-C18: DefragKey includes tunnel_domain so overlapping RFC 1918 fragments across
        // different VLANs reassemble independently without cross-tenant corruption.
        let mut pool = IpDefragPool::new();
        let make_vlan_frag = |vid: u16, ff: u16, data: &[u8]| -> Vec<u8> {
            let ip = build_ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], IP_PROTO_UDP, 900, ff, data);
            let mut f = vec![0u8; 14];
            f[12..14].copy_from_slice(&ETHERTYPE_VLAN_8021Q.to_be_bytes());
            f.extend_from_slice(&vid.to_be_bytes());
            f.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
            f.extend_from_slice(&ip);
            f
        };
        let b10_f1 = make_vlan_frag(10, 0x2000, b"TENANT_A");
        let b20_f1 = make_vlan_frag(20, 0x2000, b"TENANT_B");
        let b10_f2 = make_vlan_frag(10, 0x0001, b"_END_10!");
        let b20_f2 = make_vlan_frag(20, 0x0001, b"_END_20!");
        let v10_f1 = parse_frame(LinkType::Ethernet, &b10_f1).expect("v10 f1");
        let v20_f1 = parse_frame(LinkType::Ethernet, &b20_f1).expect("v20 f1");
        let v10_f2 = parse_frame(LinkType::Ethernet, &b10_f2).expect("v10 f2");
        let v20_f2 = parse_frame(LinkType::Ethernet, &b20_f2).expect("v20 f2");
        assert!(pool.insert(1, &v10_f1).reassembled.is_none());
        assert!(pool.insert(2, &v20_f1).reassembled.is_none());
        let o10 = pool.insert(3, &v10_f2);
        let o20 = pool.insert(4, &v20_f2);
        assert!(o10.alerts.is_empty());
        assert!(o20.alerts.is_empty());
        assert_eq!(
            o10.reassembled.as_deref(),
            Some(b"TENANT_A_END_10!".as_slice())
        );
        assert_eq!(
            o20.reassembled.as_deref(),
            Some(b"TENANT_B_END_20!".as_slice())
        );
    }

    #[test]
    fn rev_l04_ipv6_routing_header_srv6_and_type0_type2_pseudo_header_checksum() {
        let src_v6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);
        let transit_v6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0xaa);
        let final_v6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0xff);

        // 1. SRv6 Routing Header (Type 4, RFC 8754): Segment List[0] = final_v6, Segment List[1] = transit_v6.
        let mut tcp = build_tcp_segment(44321, 443, 100, 0x18, b"SRV6_OK");
        let valid_csum =
            compute_l4_checksum(IpAddr::V6(src_v6), IpAddr::V6(final_v6), IP_PROTO_TCP, &tcp);
        tcp[16..18].copy_from_slice(&valid_csum.to_be_bytes());

        // SRH: next_hdr=TCP(6), hdr_ext_len=4 ((4+1)*8 = 40B = 8B base + 2*16B segments),
        // routing_type=4, segments_left=1, last_entry=1, flags=0, tag=0.
        let mut srh = vec![IP_PROTO_TCP, 4, 4, 1, 1, 0, 0, 0];
        srh.extend_from_slice(&final_v6.octets()); // Segment List[0] = final destination
        srh.extend_from_slice(&transit_v6.octets()); // Segment List[1] = transit hop

        let mut body = srh.clone();
        body.extend_from_slice(&tcp);
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(body.len() as u16).to_be_bytes());
        pkt[6] = 43; // Routing Header
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src_v6.octets());
        pkt[24..40].copy_from_slice(&transit_v6.octets());
        pkt.extend_from_slice(&body);

        let parsed = parse_frame(LinkType::RawIp, &pkt).expect("SRv6 packet parses");
        assert!(
            !parsed.bad_checksum,
            "SRv6 Type 4 with segments_left > 0 must verify L4 checksum against Segment List[0]"
        );
        assert_eq!(parsed.payload, b"SRV6_OK");

        // Same SRv6 packet with segments_left = 0 must verify against IPv6 header dst (transit_v6),
        // so checksum computed over final_v6 must now fail!
        let mut pkt_sl0 = pkt.clone();
        pkt_sl0[40 + 3] = 0; // segments_left = 0
        let parsed_sl0 = parse_frame(LinkType::RawIp, &pkt_sl0).expect("SRv6 sl=0 parses");
        assert!(
            parsed_sl0.bad_checksum,
            "when segments_left == 0, IPv6 header dst must be used for L4 checksum"
        );

        // 2. Routing Header Type 0 (2 segments: [transit_v6, final_v6]) -> final dst is segments[n-1]!
        let mut rh0 = vec![IP_PROTO_TCP, 4, 0, 2, 0, 0, 0, 0];
        rh0.extend_from_slice(&transit_v6.octets());
        rh0.extend_from_slice(&final_v6.octets());
        let mut body0 = rh0;
        body0.extend_from_slice(&tcp);
        let mut pkt0 = vec![0u8; 40];
        pkt0[0] = 0x60;
        pkt0[4..6].copy_from_slice(&(body0.len() as u16).to_be_bytes());
        pkt0[6] = 43;
        pkt0[7] = 64;
        pkt0[8..24].copy_from_slice(&src_v6.octets());
        pkt0[24..40].copy_from_slice(&transit_v6.octets());
        pkt0.extend_from_slice(&body0);
        let parsed0 = parse_frame(LinkType::RawIp, &pkt0).expect("RH0 parses");
        assert!(
            !parsed0.bad_checksum,
            "Type 0 Routing Header must use last address segments[n-1] for L4 checksum"
        );

        // 3. Routing Header Type 2 (Mobile IPv6, 1 home address = final_v6, segments_left = 1).
        let mut rh2 = vec![IP_PROTO_TCP, 2, 2, 1, 0, 0, 0, 0];
        rh2.extend_from_slice(&final_v6.octets());
        let mut body2 = rh2;
        body2.extend_from_slice(&tcp);
        let mut pkt2 = vec![0u8; 40];
        pkt2[0] = 0x60;
        pkt2[4..6].copy_from_slice(&(body2.len() as u16).to_be_bytes());
        pkt2[6] = 43;
        pkt2[7] = 64;
        pkt2[8..24].copy_from_slice(&src_v6.octets());
        pkt2[24..40].copy_from_slice(&transit_v6.octets());
        pkt2.extend_from_slice(&body2);
        let parsed2 = parse_frame(LinkType::RawIp, &pkt2).expect("RH2 parses");
        assert!(
            !parsed2.bad_checksum,
            "Type 2 Routing Header must use single home address for L4 checksum"
        );
    }
}
