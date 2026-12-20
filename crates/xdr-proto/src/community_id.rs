#![forbid(unsafe_code)]
//! 标准 Corelight Community ID v1（Flow Hashing）纯 Rust 零外部依赖实现。
//!
//! 用于在主机防护面（`planes/host`）、网络防护面（`planes/network`）、Zeek、Suricata 与 SIEM 之间
//! 生成确定性、方向对称的跨平面网络连接关联标识（如 `"1:LQU9qZlK+B5F3KDmev6m5PMibrg="`）。
//!
//! 内置自包含纯 Rust RFC 3174 SHA-1 实现，零额外第三方 crate、零 `unsafe`，
//! 支持 `--no-default-features` 与 `wasm32-unknown-unknown` 编译目标。

use std::cmp::Ordering;
use std::net::IpAddr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ICMPV6: u8 = 58;
const PROTO_SCTP: u8 = 132;

/// 计算传输层协议（TCP=6、UDP=17、SCTP=132 等）的 Corelight Community ID v1。
///
/// - 若 `proto` 为 `1`（ICMPv4）或 `58`（ICMPv6），按 Corelight ICMP 规则委托至
///   [`community_id_v1_icmp`]（将 `src_port`/`dst_port` 低 8 位视为 `type`/`code`）；
/// - 若 `proto` 为无端口 IP 协议（非 TCP/UDP/SCTP/ICMP/ICMPv6），按 Corelight 规范委托至
///   [`community_id_v1_ip`] 省略端口字节；
/// - IPv4-mapped IPv6（`::ffff:a.b.c.d`）在哈希前规范化为原生 IPv4。
pub fn community_id_v1(
    seed: u16,
    proto: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
) -> String {
    match proto {
        PROTO_ICMP => {
            community_id_v1_icmp(seed, false, src_ip, dst_ip, src_port as u8, dst_port as u8)
        }
        PROTO_ICMPV6 => {
            community_id_v1_icmp(seed, true, src_ip, dst_ip, src_port as u8, dst_port as u8)
        }
        PROTO_TCP | PROTO_UDP | PROTO_SCTP => {
            hash_with_ports(seed, proto, src_ip, dst_ip, src_port, dst_port, false)
        }
        _ => community_id_v1_ip(seed, proto, src_ip, dst_ip),
    }
}

/// 计算 ICMPv4（`is_ipv6 = false`，`proto = 1`）或 ICMPv6（`is_ipv6 = true`，`proto = 58`）的
/// Corelight Community ID v1。
///
/// 互逆请求/响应类型自动映射伪端口对并执行双向排序；非互逆类型（如不可达、超时）置 `one_way = true`
/// 保留原始端点顺序，将 `(icmp_type, icmp_code)` 作为伪端口参与摘要计算。
pub fn community_id_v1_icmp(
    seed: u16,
    is_ipv6: bool,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    icmp_type: u8,
    icmp_code: u8,
) -> String {
    let (proto, reciprocal) = if is_ipv6 {
        (PROTO_ICMPV6, icmpv6_reciprocal(icmp_type))
    } else {
        (PROTO_ICMP, icmpv4_reciprocal(icmp_type))
    };

    let (p1, p2, one_way) = match reciprocal {
        Some(recip) => (u16::from(icmp_type), u16::from(recip), false),
        None => (u16::from(icmp_type), u16::from(icmp_code), true),
    };

    hash_with_ports(seed, proto, src_ip, dst_ip, p1, p2, one_way)
}

/// 计算无端口 IP 协议（如 GRE=47、ESP=50、AH=51 等）的 Corelight Community ID v1。
///
/// 按 Corelight 规范仅对端点 IP 排序并省略端口字节：
/// `seed.to_be_bytes() || low_ip || high_ip || [proto, 0x00]`。
pub fn community_id_v1_ip(seed: u16, proto: u8, src_ip: IpAddr, dst_ip: IpAddr) -> String {
    let src_ip = canonicalize_ip(src_ip);
    let dst_ip = canonicalize_ip(dst_ip);
    let (low_ip, high_ip) = if cmp_ip(src_ip, dst_ip) == Ordering::Greater {
        (dst_ip, src_ip)
    } else {
        (src_ip, dst_ip)
    };

    // 最大长度：2 (seed) + 16 (low_ip) + 16 (high_ip) + 2 (proto, pad) = 36 字节
    let mut buf = [0u8; 40];
    let mut len = 0;
    push_bytes(&mut buf, &mut len, &seed.to_be_bytes());
    push_ip(&mut buf, &mut len, low_ip);
    push_ip(&mut buf, &mut len, high_ip);
    push_bytes(&mut buf, &mut len, &[proto, 0x00]);

    format_digest(&buf[..len])
}

fn hash_with_ports(
    seed: u16,
    proto: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    one_way: bool,
) -> String {
    let src_ip = canonicalize_ip(src_ip);
    let dst_ip = canonicalize_ip(dst_ip);
    let (low_ip, high_ip, low_port, high_port) =
        if one_way || cmp_endpoint(src_ip, src_port, dst_ip, dst_port) != Ordering::Greater {
            (src_ip, dst_ip, src_port, dst_port)
        } else {
            (dst_ip, src_ip, dst_port, src_port)
        };

    // 最大长度：2 (seed) + 16 (low_ip) + 16 (high_ip) + 2 (proto, pad) + 4 (ports) = 40 字节
    let mut buf = [0u8; 40];
    let mut len = 0;
    push_bytes(&mut buf, &mut len, &seed.to_be_bytes());
    push_ip(&mut buf, &mut len, low_ip);
    push_ip(&mut buf, &mut len, high_ip);
    push_bytes(&mut buf, &mut len, &[proto, 0x00]);
    push_bytes(&mut buf, &mut len, &low_port.to_be_bytes());
    push_bytes(&mut buf, &mut len, &high_port.to_be_bytes());

    format_digest(&buf[..len])
}

fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn format_digest(input: &[u8]) -> String {
    let digest = sha1(input);
    let mut out = String::with_capacity(30);
    out.push_str("1:");
    STANDARD.encode_string(digest, &mut out);
    out
}

fn cmp_ip(a: IpAddr, b: IpAddr) -> Ordering {
    match (a, b) {
        (IpAddr::V4(va), IpAddr::V4(vb)) => va.octets().cmp(&vb.octets()),
        (IpAddr::V6(va), IpAddr::V6(vb)) => va.octets().cmp(&vb.octets()),
        // 混合地址族时按规范将 IPv4 排在 IPv6 之前
        (IpAddr::V4(_), IpAddr::V6(_)) => Ordering::Less,
        (IpAddr::V6(_), IpAddr::V4(_)) => Ordering::Greater,
    }
}

fn cmp_endpoint(a_ip: IpAddr, a_port: u16, b_ip: IpAddr, b_port: u16) -> Ordering {
    cmp_ip(a_ip, b_ip).then_with(|| a_port.to_be_bytes().cmp(&b_port.to_be_bytes()))
}

fn push_bytes(buf: &mut [u8; 40], len: &mut usize, bytes: &[u8]) {
    let end = *len + bytes.len();
    buf[*len..end].copy_from_slice(bytes);
    *len = end;
}

fn push_ip(buf: &mut [u8; 40], len: &mut usize, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => push_bytes(buf, len, &v4.octets()),
        IpAddr::V6(v6) => push_bytes(buf, len, &v6.octets()),
    }
}

fn icmpv4_reciprocal(icmp_type: u8) -> Option<u8> {
    match icmp_type {
        8 => Some(0), // Echo Request <-> Echo Reply
        0 => Some(8),
        13 => Some(14), // Timestamp Request <-> Timestamp Reply
        14 => Some(13),
        15 => Some(16), // Information Request <-> Information Reply
        16 => Some(15),
        17 => Some(18), // Address Mask Request <-> Address Mask Reply
        18 => Some(17),
        10 => Some(9), // Router Solicitation <-> Router Advertisement
        9 => Some(10),
        _ => None,
    }
}

fn icmpv6_reciprocal(icmp_type: u8) -> Option<u8> {
    match icmp_type {
        128 => Some(129), // Echo Request <-> Echo Reply
        129 => Some(128),
        130 => Some(131), // MLD Listener Query <-> MLD Listener Report
        131 => Some(130),
        133 => Some(134), // Router Solicitation <-> Router Advertisement
        134 => Some(133),
        135 => Some(136), // Neighbor Solicitation <-> Neighbor Advertisement
        136 => Some(135),
        139 => Some(140), // Node Information Query <-> Node Information Response
        140 => Some(139),
        144 => Some(145), // HAAD Request <-> HAAD Reply
        145 => Some(144),
        146 => Some(147), // Mobile Prefix Solicitation <-> Advertisement
        147 => Some(146),
        _ => None,
    }
}

/// 自包含纯 Rust RFC 3174 SHA-1（仅用于标准 Corelight Community ID v1 流标识）。
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        sha1_compress(&mut h, block);
    }

    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_tail = if rem.len() < 56 { 64 } else { 128 };
    tail[total_tail - 8..total_tail].copy_from_slice(&bit_len.to_be_bytes());

    let (tail_blocks, _) = tail[..total_tail].as_chunks::<64>();
    for block in tail_blocks {
        sha1_compress(&mut h, block);
    }

    let mut out = [0u8; 20];
    let (out_chunks, _) = out.as_chunks_mut::<4>();
    for (chunk, word) in out_chunks.iter_mut().zip(h) {
        *chunk = word.to_be_bytes();
    }
    out
}

fn sha1_compress(h: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    let (words, _) = block.as_chunks::<4>();
    for (dst, &chunk) in w[..16].iter_mut().zip(words) {
        *dst = u32::from_be_bytes(chunk);
    }
    for i in 16..80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }

    let [mut a, mut b, mut c, mut d, mut e] = *h;
    for (i, &word) in w.iter().enumerate() {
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
            .wrapping_add(word);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }

    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    #[test]
    fn sha1_matches_rfc3174_vectors() {
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn matches_official_corelight_tcp_golden_vector_and_reverse() {
        let src: IpAddr = "128.232.110.120".parse().unwrap();
        let dst: IpAddr = "66.35.250.204".parse().unwrap();
        let forward = community_id_v1(0, 6, src, dst, 34855, 80);
        let reverse = community_id_v1(0, 6, dst, src, 80, 34855);
        assert_eq!(forward, "1:LQU9qZlK+B5F3KDmev6m5PMibrg=");
        assert_eq!(reverse, "1:LQU9qZlK+B5F3KDmev6m5PMibrg=");
    }

    #[test]
    fn supports_nonzero_seed_vector() {
        let src: IpAddr = "128.232.110.120".parse().unwrap();
        let dst: IpAddr = "66.35.250.204".parse().unwrap();
        let s0 = community_id_v1(0, 6, src, dst, 34855, 80);
        let s1 = community_id_v1(1, 6, src, dst, 34855, 80);
        let s1_rev = community_id_v1(1, 6, dst, src, 80, 34855);
        assert_eq!(s1, "1:3V71V58M3Ksw/yuFALMcW0LAHvc=");
        assert_eq!(s1, s1_rev);
        assert_ne!(s0, s1);
    }

    #[test]
    fn udp_and_sctp_symmetry_including_same_ip_tiebreak() {
        let a: IpAddr = "192.168.1.52".parse().unwrap();
        let b: IpAddr = "8.8.8.8".parse().unwrap();
        let udp_fwd = community_id_v1(0, 17, a, b, 54585, 53);
        let udp_rev = community_id_v1(0, 17, b, a, 53, 54585);
        assert_eq!(udp_fwd, "1:d/FP5EW3wiY1vCndhwleRRKHowQ=");
        assert_eq!(udp_fwd, udp_rev);

        // 同 IP 不同端口按端口大端序对称排序
        let loop_ip: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            community_id_v1(0, 132, loop_ip, loop_ip, 50000, 9000),
            community_id_v1(0, 132, loop_ip, loop_ip, 9000, 50000)
        );
    }

    #[test]
    fn ipv6_and_mixed_family_symmetry() {
        let v6a: IpAddr = "fe80::2c2:c6ff:fe00:1".parse().unwrap();
        let v6b: IpAddr = "fe80::2c2:c6ff:fe00:2".parse().unwrap();
        let fwd = community_id_v1(0, 6, v6a, v6b, 443, 51234);
        let rev = community_id_v1(0, 6, v6b, v6a, 51234, 443);
        assert_eq!(fwd, "1:GDpm5H+cBK4U+esQI1etPHzTauE=");
        assert_eq!(fwd, rev);

        let v4: IpAddr = "192.168.1.1".parse().unwrap();
        assert_eq!(
            community_id_v1(0, 6, v4, v6a, 12345, 443),
            community_id_v1(0, 6, v6a, v4, 443, 12345)
        );
    }

    #[test]
    fn icmpv4_reciprocal_symmetry_and_one_way_ordering() {
        let client: IpAddr = "192.168.0.89".parse().unwrap();
        let server: IpAddr = "192.168.0.1".parse().unwrap();

        let req = community_id_v1_icmp(0, false, client, server, 8, 0);
        let rep = community_id_v1_icmp(0, false, server, client, 0, 0);
        assert_eq!(req, "1:X0snYXpgwiv9TZtqg64sgzUn6Dk=");
        assert_eq!(req, rep);
        // 经 community_id_v1(..., proto=1, ...) 委托保持一致
        assert_eq!(community_id_v1(0, 1, client, server, 8, 0), req);
        assert_eq!(community_id_v1(0, 1, server, client, 0, 0), rep);

        // 其余 ICMPv4 互逆对
        for (a_type, b_type) in [(13, 14), (15, 16), (17, 18), (10, 9)] {
            assert_eq!(
                community_id_v1_icmp(0, false, client, server, a_type, 0),
                community_id_v1_icmp(0, false, server, client, b_type, 0)
            );
        }

        // 非互逆 ICMPv4（如 Destination Unreachable type=3, code=1）保留单向顺序，不互换端点
        let unreach_ab = community_id_v1_icmp(0, false, client, server, 3, 1);
        let unreach_ba = community_id_v1_icmp(0, false, server, client, 3, 1);
        assert_eq!(unreach_ab, "1:LXCfhMUFbYXe+CEMrQuZCbiLY3o=");
        assert_ne!(unreach_ab, unreach_ba);
    }

    #[test]
    fn icmpv6_reciprocal_symmetry_and_one_way_ordering() {
        let a: IpAddr = "fe80::200:86ff:fe05:80da".parse().unwrap();
        let b: IpAddr = "fe80::260:97ff:fe07:69ea".parse().unwrap();

        let req = community_id_v1_icmp(0, true, a, b, 128, 0);
        let rep = community_id_v1_icmp(0, true, b, a, 129, 0);
        assert_eq!(req, "1:QrVnZEjGihSsEkRF1XxqheQ1Za8=");
        assert_eq!(req, rep);
        assert_eq!(community_id_v1(0, 58, a, b, 128, 0), req);
        assert_eq!(community_id_v1(0, 58, b, a, 129, 0), rep);

        for (a_type, b_type) in [
            (130, 131),
            (133, 134),
            (135, 136),
            (139, 140),
            (144, 145),
            (146, 147),
        ] {
            assert_eq!(
                community_id_v1_icmp(0, true, a, b, a_type, 0),
                community_id_v1_icmp(0, true, b, a, b_type, 0)
            );
            assert_eq!(
                community_id_v1(0, 58, a, b, u16::from(a_type), 0),
                community_id_v1(0, 58, b, a, u16::from(b_type), 0)
            );
        }

        // 非互逆 ICMPv6（Packet Too Big type=2, code=0）不交换端点
        assert_ne!(
            community_id_v1_icmp(0, true, a, b, 2, 0),
            community_id_v1_icmp(0, true, b, a, 2, 0)
        );
    }

    #[test]
    fn non_port_ip_protocol_omits_ports_and_is_symmetric() {
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let fwd = community_id_v1_ip(0, 47, a, b);
        let rev = community_id_v1_ip(0, 47, b, a);
        assert_eq!(fwd, "1:+KlEHDT0vJgzs/eNmzHq0aSpRYw=");
        assert_eq!(fwd, rev);
        // 无端口协议经 community_id_v1 委托至 community_id_v1_ip，忽略端口字节保持一致
        assert_eq!(fwd, community_id_v1(0, 47, a, b, 0, 0));
        assert_eq!(fwd, community_id_v1(0, 47, a, b, 1234, 5678));
    }

    #[test]
    fn ipv4_mapped_ipv6_canonicalizes_to_native_ipv4() {
        let mapped_src: IpAddr = "::ffff:128.232.110.120".parse().unwrap();
        let mapped_dst: IpAddr = "::ffff:66.35.250.204".parse().unwrap();
        let native_src: IpAddr = "128.232.110.120".parse().unwrap();
        let native_dst: IpAddr = "66.35.250.204".parse().unwrap();

        assert_eq!(
            community_id_v1(0, 6, mapped_src, mapped_dst, 34855, 80),
            "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
        );
        assert_eq!(
            community_id_v1(0, 6, mapped_src, native_dst, 34855, 80),
            "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
        );
        assert_eq!(
            community_id_v1(0, 6, native_src, mapped_dst, 34855, 80),
            "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
        );
        assert_eq!(
            community_id_v1_ip(0, 47, mapped_src, mapped_dst),
            community_id_v1_ip(0, 47, native_src, native_dst)
        );
    }
}
