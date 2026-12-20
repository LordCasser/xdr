//! Pure passive read-only packet capture abstraction, offline `.pcap`/`.pcapng`
//! reader/writer, Linux `AF_PACKET TPACKET_V3` RX-only backend, and
//! deterministic inner-flow symmetric sharding for multi-worker dispatch.

pub mod pcap;

#[cfg(target_os = "linux")]
pub mod linux_afpacket;

use std::hash::{Hash, Hasher};
use std::io;
use std::net::IpAddr;

use xdr_netsec_engine::{LinkType, PacketMeta, parse_frame_with_meta};

/// One captured network frame with nanosecond timestamp and capture metadata.
#[derive(Debug, Clone)]
pub struct CapturedPacket {
    pub ts_ns: u64,
    pub link_type: LinkType,
    pub meta: PacketMeta,
    pub data: Vec<u8>,
}

/// Cumulative kernel/capture statistics reported by a [`PacketSource`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CaptureStats {
    pub packets: u64,
    pub drops: u64,
    pub freeze_q_cnt: u64,
}

/// Outcome of polling a [`PacketSource`] for the next frame.
#[derive(Debug)]
pub enum PacketPoll {
    /// A captured frame is available for inspection.
    Packet(CapturedPacket),
    /// No frame arrived within the live poll interval; callers should run
    /// periodic housekeeping (`flush_expired`, `drain_asset_claims`,
    /// `poll_stats_delta`, and lock-free policy reload checks).
    Timeout,
    /// Clean end-of-stream or graceful stop requested.
    Eof,
}

/// Unified read-only packet source abstraction shared by live `AF_PACKET`
/// capture and deterministic offline `.pcap`/`.pcapng` replay.
pub trait PacketSource: Send {
    /// Human-readable backend identifier surfaced in `Health` & `CommandResult`.
    fn backend_name(&self) -> &'static str;

    /// Returns the next captured packet, [`PacketPoll::Timeout`] on quiet-link
    /// poll expiry, [`PacketPoll::Eof`] on clean EOF / stop, or `Err` on fatal
    /// capture failure.
    fn next_packet(&mut self) -> io::Result<PacketPoll>;

    /// Reads and drains incremental kernel/source drop statistics since the
    /// last call (returns zero deltas for offline PCAP sources).
    fn poll_stats_delta(&mut self) -> CaptureStats {
        CaptureStats::default()
    }
}

/// Deterministic symmetric inner-flow shard selector for multi-worker dispatch.
///
/// Unwraps up to 3 encapsulation layers (`802.1Q`, `QinQ`, `VXLAN`, `Geneve`,
/// `GRE`/`ERSPAN`, `MPLS`, `PPPoE`, `IP-in-IP`) via `xdr-netsec-engine` and
/// hashes the canonical inner `(tunnel_domain, min(src_ip, dst_ip), max(src_ip, dst_ip))`
/// 2-tuple so:
/// 1. Both directions (client -> server and server -> client) of any plain or
///    tunneled flow (even with random outer UDP source ports) ALWAYS land on
///    the exact same worker shard;
/// 2. All IPv4/IPv6 fragments of a datagram AND unfragmented handshake/data
///    segments of the same TCP/UDP flow ALWAYS land on the exact same worker's
///    `IpDefragPool` and `SessionTable` (`R-L4-C04`).
#[must_use]
pub fn symmetric_inner_flow_shard(
    link_type: LinkType,
    raw: &[u8],
    meta: PacketMeta,
    num_workers: usize,
) -> usize {
    if num_workers <= 1 {
        return 0;
    }

    let mut h = Fnv1aHasher::new();
    match parse_frame_with_meta(link_type, raw, meta) {
        Ok(frame) => {
            let domain = frame.tunnel.tunnel_domain().unwrap_or(0);
            domain.hash(&mut h);
            let (ip_lo, ip_hi) = canonical_ip_pair(frame.src_ip, frame.dst_ip);
            ip_lo.hash(&mut h);
            ip_hi.hash(&mut h);
        }
        Err(_) => {
            // Malformed or depth-exceeding frame: deterministic fallback hash.
            raw.get(..raw.len().min(64)).unwrap_or(&[]).hash(&mut h);
        }
    }

    (h.finish() as usize) % num_workers
}

fn canonical_ip_pair(a: IpAddr, b: IpAddr) -> (IpAddr, IpAddr) {
    if a <= b { (a, b) } else { (b, a) }
}

/// Deterministic 64-bit FNV-1a hasher with SplitMix64 finalization so low bits
/// have uniform avalanche under power-of-two worker counts (e.g. `workers = 4`).
struct Fnv1aHasher(u64);

impl Fnv1aHasher {
    fn new() -> Self {
        Self(0xcbf2_9ce4_8422_2325)
    }
}

impl Hasher for Fnv1aHasher {
    fn finish(&self) -> u64 {
        let mut z = self.0;
        z ^= z >> 30;
        z = z.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z ^= z >> 27;
        z = z.wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 ^= u64::from(b);
            self.0 = self.0.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
}
