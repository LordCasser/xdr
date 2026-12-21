//! Self-contained `#![forbid(unsafe_code)]` RFC 3174 SHA-1 and Corelight
//! `Community ID v1` flow hash generator.
//!
//! Keeping this implementation self-contained avoids coupling `xdr-netsec-engine`
//! to `xdr-proto` protobuf code generation while guaranteeing bit-identical
//! Corelight `Community ID v1` output across native and `wasm32-unknown-unknown`.

use std::net::IpAddr;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

/// Default Corelight Community ID v1 seed (`0`).
pub const DEFAULT_COMMUNITY_ID_SEED: u16 = 0;

/// IP protocol number for ICMPv4.
pub const IP_PROTO_ICMP: u8 = 1;
/// IP protocol number for TCP.
pub const IP_PROTO_TCP: u8 = 6;
/// IP protocol number for UDP.
pub const IP_PROTO_UDP: u8 = 17;
/// IP protocol number for ICMPv6.
pub const IP_PROTO_ICMPV6: u8 = 58;
/// IP protocol number for SCTP.
pub const IP_PROTO_SCTP: u8 = 132;

/// Computes the Corelight `Community ID v1` string for any IP flow.
///
/// - For TCP (`6`), UDP (`17`), and SCTP (`132`), hashes canonicalized
///   `(src_ip, src_port) <-> (dst_ip, dst_port)`.
/// - For ICMP (`1`) and ICMPv6 (`58`), interprets `src_port` as ICMP type and
///   `dst_port` as ICMP code and applies Corelight one-way/two-way mapping.
/// - For all other IP protocols, hashes canonicalized `(src_ip, dst_ip, proto)`.
#[must_use]
pub fn community_id_v1(
    seed: u16,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto: u8,
    src_port: u16,
    dst_port: u16,
) -> String {
    match proto {
        IP_PROTO_TCP | IP_PROTO_UDP | IP_PROTO_SCTP => {
            community_id_v1_transport(seed, src_ip, dst_ip, proto, src_port, dst_port)
        }
        IP_PROTO_ICMP => {
            community_id_v1_icmp(seed, src_ip, dst_ip, false, src_port as u8, dst_port as u8)
        }
        IP_PROTO_ICMPV6 => {
            community_id_v1_icmp(seed, src_ip, dst_ip, true, src_port as u8, dst_port as u8)
        }
        _ => community_id_v1_ip(seed, src_ip, dst_ip, proto),
    }
}

/// Computes the Corelight `Community ID v1` string for an ICMPv4 or ICMPv6 flow.
#[must_use]
pub fn community_id_v1_icmp(
    seed: u16,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    is_ipv6: bool,
    icmp_type: u8,
    icmp_code: u8,
) -> String {
    let src_ip = canonicalize_ip(src_ip);
    let dst_ip = canonicalize_ip(dst_ip);
    let proto = if is_ipv6 {
        IP_PROTO_ICMPV6
    } else {
        IP_PROTO_ICMP
    };
    let (p1, p2, is_one_way) = if is_ipv6 {
        icmpv6_port_equivalents(icmp_type, icmp_code)
    } else {
        icmpv4_port_equivalents(icmp_type, icmp_code)
    };

    let (a_ip, b_ip, a_port, b_port) = if is_one_way || is_ordered(src_ip, p1, dst_ip, p2) {
        (src_ip, dst_ip, p1, p2)
    } else {
        (dst_ip, src_ip, p2, p1)
    };

    hash_community_id(seed, a_ip, b_ip, proto, Some((a_port, b_port)))
}

/// Computes the Corelight `Community ID v1` string for a portless IP protocol
/// (such as GRE `47` or ESP `50`).
#[must_use]
pub fn community_id_v1_ip(seed: u16, src_ip: IpAddr, dst_ip: IpAddr, proto: u8) -> String {
    let src_ip = canonicalize_ip(src_ip);
    let dst_ip = canonicalize_ip(dst_ip);
    let (a_ip, b_ip) = if cmp_ip(src_ip, dst_ip).is_le() {
        (src_ip, dst_ip)
    } else {
        (dst_ip, src_ip)
    };
    hash_community_id(seed, a_ip, b_ip, proto, None)
}

fn community_id_v1_transport(
    seed: u16,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto: u8,
    src_port: u16,
    dst_port: u16,
) -> String {
    let src_ip = canonicalize_ip(src_ip);
    let dst_ip = canonicalize_ip(dst_ip);
    let (a_ip, b_ip, a_port, b_port) = if is_ordered(src_ip, src_port, dst_ip, dst_port) {
        (src_ip, dst_ip, src_port, dst_port)
    } else {
        (dst_ip, src_ip, dst_port, src_port)
    };
    hash_community_id(seed, a_ip, b_ip, proto, Some((a_port, b_port)))
}

fn icmpv4_port_equivalents(mtype: u8, mcode: u8) -> (u16, u16, bool) {
    let rev: Option<u8> = match mtype {
        8 => Some(0),   // Echo -> Echo Reply
        0 => Some(8),   // Echo Reply -> Echo
        10 => Some(9),  // Router Solicitation -> Router Advertisement
        9 => Some(10),  // Router Advertisement -> Router Solicitation
        13 => Some(14), // Timestamp -> Timestamp Reply
        14 => Some(13), // Timestamp Reply -> Timestamp
        15 => Some(16), // Info Request -> Info Reply
        16 => Some(15), // Info Reply -> Info Request
        17 => Some(18), // Address Mask Request -> Reply
        18 => Some(17), // Address Mask Reply -> Request
        _ => None,
    };
    match rev {
        Some(r) => (u16::from(mtype), u16::from(r), false),
        None => (u16::from(mtype), u16::from(mcode), true),
    }
}

fn icmpv6_port_equivalents(mtype: u8, mcode: u8) -> (u16, u16, bool) {
    let rev: Option<u8> = match mtype {
        128 => Some(129), // Echo Request -> Reply
        129 => Some(128), // Echo Reply -> Request
        130 => Some(131), // MLD Listener Query -> Report
        131 => Some(130), // MLD Listener Report -> Query
        133 => Some(134), // Router Solicitation -> Advertisement
        134 => Some(133), // Router Advertisement -> Solicitation
        135 => Some(136), // Neighbor Solicitation -> Advertisement
        136 => Some(135), // Neighbor Advertisement -> Solicitation
        139 => Some(140), // ICMPv6 Node Info Query -> Response
        140 => Some(139), // ICMPv6 Node Info Response -> Query
        144 => Some(145), // HAAD Request -> Reply
        145 => Some(144), // HAAD Reply -> Request
        146 => Some(147), // Mobile Prefix Solicitation -> Advertisement
        147 => Some(146), // Mobile Prefix Advertisement -> Solicitation
        _ => None,
    };
    match rev {
        Some(r) => (u16::from(mtype), u16::from(r), false),
        None => (u16::from(mtype), u16::from(mcode), true),
    }
}

/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to native IPv4.
#[must_use]
#[inline]
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn cmp_ip(a: IpAddr, b: IpAddr) -> std::cmp::Ordering {
    match (a, b) {
        (IpAddr::V4(va), IpAddr::V4(vb)) => va.octets().cmp(&vb.octets()),
        (IpAddr::V6(va), IpAddr::V6(vb)) => va.octets().cmp(&vb.octets()),
        (IpAddr::V4(_), IpAddr::V6(_)) => std::cmp::Ordering::Less,
        (IpAddr::V6(_), IpAddr::V4(_)) => std::cmp::Ordering::Greater,
    }
}

fn is_ordered(src_ip: IpAddr, src_port: u16, dst_ip: IpAddr, dst_port: u16) -> bool {
    match cmp_ip(src_ip, dst_ip) {
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Greater => false,
        std::cmp::Ordering::Equal => src_port <= dst_port,
    }
}

fn hash_community_id(
    seed: u16,
    a_ip: IpAddr,
    b_ip: IpAddr,
    proto: u8,
    ports: Option<(u16, u16)>,
) -> String {
    let mut sha1 = Sha1::new();
    sha1.update(&seed.to_be_bytes());
    match a_ip {
        IpAddr::V4(v4) => sha1.update(&v4.octets()),
        IpAddr::V6(v6) => sha1.update(&v6.octets()),
    }
    match b_ip {
        IpAddr::V4(v4) => sha1.update(&v4.octets()),
        IpAddr::V6(v6) => sha1.update(&v6.octets()),
    }
    sha1.update(&[proto, 0u8]);
    if let Some((a_port, b_port)) = ports {
        sha1.update(&a_port.to_be_bytes());
        sha1.update(&b_port.to_be_bytes());
    }
    let digest = sha1.finalize();
    let mut out = String::with_capacity(30);
    out.push_str("1:");
    BASE64_STANDARD.encode_string(digest, &mut out);
    out
}

/// Pure-Rust `#![forbid(unsafe_code)]` RFC 3174 SHA-1 implementation.
#[derive(Debug, Clone)]
pub(crate) struct Sha1 {
    state: [u32; 5],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl Sha1 {
    pub(crate) fn new() -> Self {
        Self {
            state: [
                0x6745_2301,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ],
            block: [0u8; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        if self.block_len > 0 {
            let take = (64 - self.block_len).min(data.len());
            if let (Some(dst), Some(src)) = (
                self.block.get_mut(self.block_len..self.block_len + take),
                data.get(..take),
            ) {
                dst.copy_from_slice(src);
            }
            self.block_len += take;
            data = data.get(take..).unwrap_or(&[]);
            if self.block_len == 64 {
                let blk = self.block;
                self.compress(&blk);
                self.block_len = 0;
            }
        }

        while data.len() >= 64 {
            if let Some(chunk) = data.get(..64) {
                let mut blk = [0u8; 64];
                blk.copy_from_slice(chunk);
                self.compress(&blk);
                data = data.get(64..).unwrap_or(&[]);
            } else {
                break;
            }
        }

        if !data.is_empty() {
            if let Some(dst) = self.block.get_mut(..data.len()) {
                dst.copy_from_slice(data);
            }
            self.block_len = data.len();
        }
    }

    pub(crate) fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);

        if self.block_len > 56 {
            let pad = 64 - self.block_len;
            let zeros = [0u8; 64];
            if let Some(z) = zeros.get(..pad) {
                self.update(z);
            }
        }

        let pad = 56 - self.block_len;
        let zeros = [0u8; 56];
        if let Some(z) = zeros.get(..pad) {
            self.update(z);
        }

        self.update(&bit_len.to_be_bytes());

        let mut out = [0u8; 20];
        for (idx, word) in self.state.iter().enumerate() {
            let bytes = word.to_be_bytes();
            if let Some(dst) = out.get_mut(idx * 4..idx * 4 + 4) {
                dst.copy_from_slice(&bytes);
            }
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let base = i * 4;
            let b0 = block.get(base).copied().unwrap_or(0);
            let b1 = block.get(base + 1).copied().unwrap_or(0);
            let b2 = block.get(base + 2).copied().unwrap_or(0);
            let b3 = block.get(base + 3).copied().unwrap_or(0);
            *word = u32::from_be_bytes([b0, b1, b2, b3]);
        }
        for i in 16..80 {
            let val = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
            w[i] = val.rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = self.state;

        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    #[test]
    fn sha1_rfc3174_vectors() {
        let mut h = Sha1::new();
        h.update(b"abc");
        assert_eq!(
            hex(&h.finalize()),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );

        let mut h2 = Sha1::new();
        h2.update(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
        assert_eq!(
            hex(&h2.finalize()),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn community_id_v1_golden_vector_and_symmetry() {
        let src = IpAddr::V4(Ipv4Addr::new(128, 232, 110, 120));
        let dst = IpAddr::V4(Ipv4Addr::new(66, 35, 250, 204));
        let fwd = community_id_v1(0, src, dst, IP_PROTO_TCP, 34855, 80);
        let rev = community_id_v1(0, dst, src, IP_PROTO_TCP, 80, 34855);
        assert_eq!(fwd, "1:LQU9qZlK+B5F3KDmev6m5PMibrg=");
        assert_eq!(fwd, rev);
    }

    #[test]
    fn community_id_v1_icmp_echo_symmetry_and_one_way() {
        let a = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let b = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let req = community_id_v1_icmp(0, a, b, false, 8, 0);
        let rep = community_id_v1_icmp(0, b, a, false, 0, 0);
        assert_eq!(req, rep);

        // ICMP Destination Unreachable (type 3) is one-way.
        let unreach_ab = community_id_v1_icmp(0, a, b, false, 3, 1);
        let unreach_ba = community_id_v1_icmp(0, b, a, false, 3, 1);
        assert_ne!(unreach_ab, unreach_ba);
    }

    #[test]
    fn community_id_v1_ipv6_and_portless_ip() {
        let a = IpAddr::V6(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0x200, 0x86ff, 0xfe05, 0x80da,
        ));
        let b = IpAddr::V6(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0x260, 0x97ff, 0xfe07, 0x69ea,
        ));
        assert_eq!(
            community_id_v1(0, a, b, IP_PROTO_UDP, 5353, 5353),
            community_id_v1(0, b, a, IP_PROTO_UDP, 5353, 5353)
        );
        assert_eq!(
            community_id_v1_ip(0, a, b, 47),
            community_id_v1_ip(0, b, a, 47)
        );

        // R-L4-09: ICMPv6 Node Info Query (139) <-> Response (140) symmetry.
        assert_eq!(
            community_id_v1_icmp(0, a, b, true, 139, 0),
            community_id_v1_icmp(0, b, a, true, 140, 0)
        );

        // R-L4-09: IPv4-mapped IPv6 addresses canonicalize to native IPv4 before hashing.
        let v4_a_mapped = IpAddr::V6(Ipv4Addr::new(128, 232, 110, 120).to_ipv6_mapped());
        let v4_b_mapped = IpAddr::V6(Ipv4Addr::new(66, 35, 250, 204).to_ipv6_mapped());
        assert_eq!(
            community_id_v1(0, v4_a_mapped, v4_b_mapped, IP_PROTO_TCP, 34855, 80),
            "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
        );
    }
}
