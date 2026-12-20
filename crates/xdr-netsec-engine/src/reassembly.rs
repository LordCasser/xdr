//! Bounded bidirectional TCP stream reassembly (`Gap-Never-Joins`,
//! highest-offset OOO eviction keeping `next_seq` anchored, peer-ACK & idle-gap
//! progression, Ptacek-Newsham `TCP_OVERLAP_EVASION`, baseline TTL drop detection,
//! RFC 7323 PAWS, RFC 5961 strict in-window `RST`, 5-tuple reuse) and two-tier
//! *Retina*-capable `SessionTable`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;

use crate::community_id::community_id_v1;
use crate::frame::{TcpHeader, TunnelMeta};

/// Sliding recent-delivered byte window per direction used to detect
/// differing-payload overlapping TCP retransmissions (`TCP_OVERLAP_EVASION`).
pub const RECENT_DELIVERED_WINDOW_BYTES: usize = 8_192;

/// Maximum accepted forward/backward TCP sequence distance from `next_seq` (`16 MiB`).
pub const MAX_TCP_WINDOW_JUMP: u32 = 16 * 1024 * 1024;

/// Half-open / unestablished session idle timeout (`10s`, R-L4-13).
pub const HALF_OPEN_TIMEOUT_NS: u64 = 10_000_000_000;

/// Delayed teardown grace period after in-window `FIN` / `RST` (`2s`, R-L4-03).
pub const CLOSING_GRACE_NS: u64 = 2_000_000_000;

/// Idle gap timeout (`5s`, R-L4-01) before advancing over an unfillable OOO gap.
pub const GAP_IDLE_TIMEOUT_NS: u64 = 5_000_000_000;

/// Minimum sudden IP TTL drop considered a TTL-evasion decoy anomaly (R-L4-01).
const TTL_DROP_ANOMALY_DELTA: u8 = 10;

/// Normalized bidirectional 5-tuple + optional tunnel isolation domain key.
///
/// Including `tunnel_domain` (`VNI` or outer `VLAN`) isolates overlapping RFC 1918
/// overlays inside [`SessionTable`] while preserving standard 5-tuple Corelight
/// `Community ID v1` on [`Session::community_id`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub ip_a: IpAddr,
    pub port_a: u16,
    pub ip_b: IpAddr,
    pub port_b: u16,
    pub proto: u8,
    pub tunnel_domain: Option<u32>,
}

impl FlowKey {
    /// Constructs a canonical bidirectional [`FlowKey`] and returns `(key, src_is_a)`.
    #[must_use]
    pub fn canonical(
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        proto: u8,
    ) -> (Self, bool) {
        Self::canonical_with_domain(src_ip, src_port, dst_ip, dst_port, proto, None)
    }

    /// Constructs a canonical bidirectional [`FlowKey`] scoped by `tunnel_domain`.
    #[must_use]
    pub fn canonical_with_domain(
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        proto: u8,
        tunnel_domain: Option<u32>,
    ) -> (Self, bool) {
        if (src_ip, src_port) <= (dst_ip, dst_port) {
            (
                Self {
                    ip_a: src_ip,
                    port_a: src_port,
                    ip_b: dst_ip,
                    port_b: dst_port,
                    proto,
                    tunnel_domain,
                },
                true,
            )
        } else {
            (
                Self {
                    ip_a: dst_ip,
                    port_a: dst_port,
                    ip_b: src_ip,
                    port_b: src_port,
                    proto,
                    tunnel_domain,
                },
                false,
            )
        }
    }
}

/// Direction of a packet relative to the session initiator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowDirection {
    ClientToServer,
    ServerToClient,
}

/// Type-level enforcement of the `Gap-Never-Joins` invariant: non-contiguous
/// future chunks are never concatenated across a missing sequence gap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent {
    Data(Vec<u8>),
    Gap { missing_bytes: u64 },
}

/// Result of feeding one TCP segment into [`TcpStreamHalf`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TcpReassemblyResult {
    pub events: Vec<StreamEvent>,
    pub overlap_evasion: bool,
    pub gap_overflow: bool,
    pub ttl_drop_anomaly: bool,
    pub paws_rejected: bool,
    pub gap_count: u64,
    pub ooo_bytes_delta: isize,
}

/// One direction of a TCP stream with bounded out-of-order reassembly,
/// highest-offset eviction, TTL baseline & PAWS validation, and separate `fin_seq`.
#[derive(Debug, Default)]
pub struct TcpStreamHalf {
    initialized: bool,
    /// Next expected **payload byte** sequence number (NEVER shifted by `FIN`).
    next_seq: u32,
    /// Recorded `FIN` sequence number tracked separately so `FIN+PSH` retransmits
    /// never shift `recent_window` or trigger false `TCP_OVERLAP_EVASION` (R-L4-03).
    fin_seq: Option<u32>,
    delivered_offset: u64,
    recent_window: VecDeque<u8>,
    ooo: BTreeMap<u64, Vec<u8>>,
    ooo_bytes: usize,
    gap_since_ns: Option<u64>,
    baseline_ttl: Option<u8>,
    ts_recent: Option<u32>,
}

impl TcpStreamHalf {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    #[must_use]
    pub fn next_seq(&self) -> u32 {
        self.next_seq
    }

    #[must_use]
    pub fn fin_seen(&self) -> bool {
        self.fin_seq.is_some()
    }

    #[must_use]
    pub fn ooo_bytes(&self) -> usize {
        self.ooo_bytes
    }

    #[must_use]
    pub fn baseline_ttl(&self) -> Option<u8> {
        self.baseline_ttl
    }

    /// Checks whether `ttl` represents a sudden drop `>= TTL_DROP_ANOMALY_DELTA`
    /// compared to this direction's established baseline TTL.
    #[must_use]
    pub fn is_ttl_drop(&self, ttl: u8) -> bool {
        self.baseline_ttl
            .is_some_and(|base| ttl.saturating_add(TTL_DROP_ANOMALY_DELTA) <= base)
    }

    /// Checks RFC 7323 PAWS: returns `true` if `tcp.ts_val` is strictly older
    /// than `ts_recent` (wrapped signed 32-bit comparison).
    #[must_use]
    pub fn is_paws_stale(&self, ts_val: Option<u32>) -> bool {
        if let (Some(ts), Some(recent)) = (ts_val, self.ts_recent) {
            (ts.wrapping_sub(recent) as i32) < 0
        } else {
            false
        }
    }

    /// Validates that an incoming segment from this direction is eligible to
    /// confirm peer progress via its `ACK` field (`R-L4-C02`):
    /// - this direction is already initialized;
    /// - `tcp.ts_val` passes RFC 7323 PAWS;
    /// - `ttl` is not a sudden low-TTL drop decoy;
    /// - `tcp.seq` is within [`MAX_TCP_WINDOW_JUMP`] of `self.next_seq`.
    #[must_use]
    pub fn is_valid_ack_sender(&self, tcp: TcpHeader, ttl: u8) -> bool {
        if !self.initialized {
            return false;
        }
        if self.is_paws_stale(tcp.ts_val) {
            return false;
        }
        if ttl > 0 && self.is_ttl_drop(ttl) {
            return false;
        }
        let data_seq = if tcp.syn() {
            tcp.seq.wrapping_add(1)
        } else {
            tcp.seq
        };
        let rel = data_seq.wrapping_sub(self.next_seq) as i32;
        rel.unsigned_abs() <= MAX_TCP_WINDOW_JUMP
    }

    /// RFC 5961 strict in-window `RST` check: returns `true` iff `rst_seq` is
    /// exact `next_seq` (or `fin_seq`), not PAWS-stale, and not a low-TTL decoy.
    #[must_use]
    pub fn is_valid_rst(&self, tcp: TcpHeader, ttl: u8) -> bool {
        if (ttl > 0 && self.is_ttl_drop(ttl)) || self.is_paws_stale(tcp.ts_val) {
            return false;
        }
        if !self.initialized {
            return true;
        }
        tcp.seq == self.next_seq
            || self
                .fin_seq
                .is_some_and(|f| tcp.seq == f || tcp.seq == f.wrapping_add(1))
    }

    /// Context-aware `RST` validation (`R-L4-C06`):
    /// - Always enforces `!is_ttl_drop(ttl)` and `!is_paws_stale(tcp.ts_val)`.
    /// - When `shunted == true`, bypasses strict `tcp.seq == self.next_seq` equality
    ///   (since `next_seq` stopped tracking bytes at the shunt point).
    /// - When `!self.initialized` on a session where `opp.is_initialized()` is `true`,
    ///   requires `tcp.ack_flag()` with `tcp.ack` within [`MAX_TCP_WINDOW_JUMP`] of
    ///   `opp.next_seq()` to reject blind unacked `RST` spoofing from an unseen direction.
    #[must_use]
    pub fn is_valid_rst_with_peer(
        &self,
        opp: &Self,
        tcp: TcpHeader,
        ttl: u8,
        shunted: bool,
    ) -> bool {
        if (ttl > 0 && self.is_ttl_drop(ttl)) || self.is_paws_stale(tcp.ts_val) {
            return false;
        }
        if shunted {
            return true;
        }
        if !self.initialized {
            if opp.is_initialized() {
                if !tcp.ack_flag() {
                    return false;
                }
                let ack_rel = tcp.ack.wrapping_sub(opp.next_seq()) as i32;
                return ack_rel.unsigned_abs() <= MAX_TCP_WINDOW_JUMP;
            }
            return true;
        }
        tcp.seq == self.next_seq
            || self
                .fin_seq
                .is_some_and(|f| tcp.seq == f || tcp.seq == f.wrapping_add(1))
    }

    /// Drops all out-of-order buffers (used when *Retina* shunts the flow) and
    /// returns the number of freed OOO bytes.
    pub fn clear_ooo(&mut self) -> usize {
        let freed = self.ooo_bytes;
        self.ooo.clear();
        self.ooo_bytes = 0;
        self.gap_since_ns = None;
        self.recent_window.clear();
        freed
    }

    /// Feeds a TCP segment into this stream direction while enforcing:
    /// - `rel.unsigned_abs()` overflow-free window check (`R-L4-03`);
    /// - RFC 7323 PAWS timestamp validation & baseline TTL drop decoy rejection (`R-L4-01`);
    /// - Highest-offset OOO eviction on budget overflow keeping `next_seq` anchored (`R-L4-01`);
    /// - Separate `fin_seq` tracking preventing `FIN+PSH` overlap FPs (`R-L4-03`).
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_segment(
        &mut self,
        tcp: TcpHeader,
        payload: &[u8],
        ttl: u8,
        ts_ns: u64,
        max_flow_ooo: usize,
        global_ooo_available: usize,
    ) -> TcpReassemblyResult {
        let mut res = TcpReassemblyResult::default();
        let initial_ooo = self.ooo_bytes;

        // 0. RFC 7323 PAWS check before mutating any state.
        if self.is_paws_stale(tcp.ts_val) {
            res.paws_rejected = true;
            return res;
        }

        if !self.initialized {
            self.initialized = true;
            self.next_seq = if tcp.syn() {
                tcp.seq.wrapping_add(1)
            } else {
                tcp.seq
            };
            self.delivered_offset = 0;
            if ttl > 0 {
                self.baseline_ttl = Some(ttl);
            }
            if let Some(ts) = tcp.ts_val {
                self.ts_recent = Some(ts);
            }
        }

        let ttl_dropped = ttl > 0 && self.is_ttl_drop(ttl);
        // R-L4-C09: Reject ANY segment with a sudden TTL drop regardless of whether
        // rel < 0, rel == 0, or rel > 0, BEFORE accepting payload bytes or mutating state!
        if ttl_dropped {
            res.ttl_drop_anomaly = true;
            return res;
        }

        let data_seq = if tcp.syn() {
            tcp.seq.wrapping_add(1)
        } else {
            tcp.seq
        };

        let rel = data_seq.wrapping_sub(self.next_seq) as i32;
        // R-L4-03: unsigned_abs() avoids i32::MIN.abs() panic!
        if rel.unsigned_abs() > MAX_TCP_WINDOW_JUMP {
            return res;
        }

        if payload.is_empty() {
            if tcp.fin() {
                self.fin_seq = Some(tcp.seq);
            }
            if let Some(ts) = tcp.ts_val
                && !self.is_paws_stale(Some(ts))
            {
                self.ts_recent = Some(ts);
            }
            if self.baseline_ttl.is_none() && ttl > 0 {
                self.baseline_ttl = Some(ttl);
            }
            return res;
        }

        let mut slice = payload;

        // 1. Check overlap with already-delivered recent window when rel < 0.
        let seg_offset = if rel < 0 {
            let back = usize::try_from(rel.unsigned_abs()).unwrap_or(usize::MAX);
            let overlap_len = back.min(slice.len());
            if overlap_len > 0 && !self.recent_window.is_empty() {
                let win_len = self.recent_window.len();
                let check_start_in_seg = back.saturating_sub(win_len);
                if check_start_in_seg < overlap_len {
                    let check_count = overlap_len - check_start_in_seg;
                    let win_start = win_len.saturating_sub(back.min(win_len));
                    for i in 0..check_count {
                        let expected = self.recent_window.get(win_start + i).copied();
                        let actual = slice.get(check_start_in_seg + i).copied();
                        if expected != actual {
                            res.overlap_evasion = true;
                            break;
                        }
                    }
                }
            }
            // Preserve first-seen bytes: discard already-delivered prefix.
            slice = slice.get(overlap_len..).unwrap_or(&[]);
            if slice.is_empty() {
                if tcp.fin() {
                    self.fin_seq = Some(data_seq.wrapping_add(payload.len() as u32));
                }
                return res;
            }
            self.delivered_offset
        } else {
            self.delivered_offset.saturating_add(u64::from(rel as u32))
        };

        // R-L4-C09: Keep baseline_ttl anchored to the initial handshake / first packet
        // (NEVER monotonically ratchet upward on arbitrary single high-TTL segments).
        if self.baseline_ttl.is_none() && ttl > 0 {
            self.baseline_ttl = Some(ttl);
        }
        if let Some(ts) = tcp.ts_val {
            self.ts_recent = Some(ts);
        }

        if tcp.fin() {
            // R-L4-03: record FIN sequence separately without shifting data next_seq!
            self.fin_seq = Some(data_seq.wrapping_add(payload.len() as u32));
        }

        // 2. Fast-path: in-order segment with no overlapping OOO segments.
        if seg_offset == self.delivered_offset && self.ooo.is_empty() {
            self.deliver_contiguous(slice, &mut res.events);
            return res;
        }

        // 3. Compare against existing OOO segments (first-seen wins).
        let uncovered = self.diff_and_carve_uncovered(seg_offset, slice, &mut res.overlap_evasion);
        let effective_cap = max_flow_ooo.min(self.ooo_bytes.saturating_add(global_ooo_available));

        // 4. Insert uncovered sub-intervals WITHOUT ever skipping next_seq past an
        //    unreceived head or clearing recent_window (R-L4-01!).
        for (off, data) in uncovered {
            if off == self.delivered_offset {
                self.deliver_contiguous(&data, &mut res.events);
                // REV-M11: Drain buffered OOO segments that just became contiguous
                // immediately in this same packet so trailing sub-intervals don't stall
                // or falsely overflow the OOO buffer!
                self.drain_contiguous(&mut res.events);
                continue;
            }
            if self.ooo_bytes.saturating_add(data.len()) <= effective_cap {
                self.ooo_bytes = self.ooo_bytes.saturating_add(data.len());
                self.ooo.insert(off, data);
                if self.gap_since_ns.is_none() {
                    self.gap_since_ns = Some(ts_ns);
                }
                continue;
            }

            // OOO budget overflow: flag TCP_GAP_OVERFLOW and evict the furthest-ahead
            // (highest-offset) buffered segments so the missing head stays protected!
            res.gap_overflow = true;
            while self.ooo_bytes.saturating_add(data.len()) > effective_cap {
                let Some((&hi_off, _)) = self.ooo.iter().next_back() else {
                    break;
                };
                if hi_off <= off {
                    // Incoming segment is itself further ahead than all buffered entries;
                    // drop incoming segment rather than evicting closer-to-head bytes!
                    break;
                }
                if let Some(evicted) = self.ooo.remove(&hi_off) {
                    self.ooo_bytes = self.ooo_bytes.saturating_sub(evicted.len());
                }
            }

            if self.ooo_bytes.saturating_add(data.len()) <= effective_cap {
                self.ooo_bytes = self.ooo_bytes.saturating_add(data.len());
                self.ooo.insert(off, data);
                if self.gap_since_ns.is_none() {
                    self.gap_since_ns = Some(ts_ns);
                }
            }
        }

        // 5. Drain any newly contiguous buffered OOO segments (never crossing a gap).
        self.drain_contiguous(&mut res.events);
        if self.ooo.is_empty() {
            self.gap_since_ns = None;
        }

        res.ooo_bytes_delta = self.ooo_bytes as isize - initial_ooo as isize;
        res
    }

    /// Advances across an unfillable OOO gap ONLY when the peer's valid in-window
    /// `ACK` proves the receiver already accepted bytes past `self.next_seq` (R-L4-01).
    pub fn advance_by_peer_ack(&mut self, peer_ack: u32) -> TcpReassemblyResult {
        let mut res = TcpReassemblyResult::default();
        if !self.initialized || self.ooo.is_empty() {
            return res;
        }
        let ack_rel = peer_ack.wrapping_sub(self.next_seq) as i32;
        if ack_rel <= 0 || ack_rel.unsigned_abs() > MAX_TCP_WINDOW_JUMP {
            return res;
        }

        let initial_ooo = self.ooo_bytes;
        let ack_target_offset = self
            .delivered_offset
            .saturating_add(u64::from(ack_rel as u32));

        // Only advance across the gap if our earliest buffered OOO chunk starts at
        // or before the peer's confirmed ACK.
        let Some(&earliest_start) = self.ooo.keys().next() else {
            return res;
        };
        if earliest_start > self.delivered_offset && earliest_start <= ack_target_offset {
            let missing = earliest_start - self.delivered_offset;
            self.advance_over_gap(missing, &mut res);
            self.drain_contiguous(&mut res.events);
            if self.ooo.is_empty() {
                self.gap_since_ns = None;
            }
        }

        res.ooo_bytes_delta = self.ooo_bytes as isize - initial_ooo as isize;
        res
    }

    /// Advances across an unfillable OOO gap once it has stayed stalled past
    /// [`GAP_IDLE_TIMEOUT_NS`] during `flush_expired` (R-L4-01).
    pub fn flush_idle_gap(&mut self, now_ns: u64) -> TcpReassemblyResult {
        let mut res = TcpReassemblyResult::default();
        let Some(since) = self.gap_since_ns else {
            return res;
        };
        if now_ns.saturating_sub(since) < GAP_IDLE_TIMEOUT_NS || self.ooo.is_empty() {
            return res;
        }

        let initial_ooo = self.ooo_bytes;
        if let Some(&earliest_start) = self.ooo.keys().next()
            && earliest_start > self.delivered_offset
        {
            let missing = earliest_start - self.delivered_offset;
            self.advance_over_gap(missing, &mut res);
            self.drain_contiguous(&mut res.events);
        }
        if self.ooo.is_empty() {
            self.gap_since_ns = None;
        } else {
            self.gap_since_ns = Some(now_ns);
        }

        res.ooo_bytes_delta = self.ooo_bytes as isize - initial_ooo as isize;
        res
    }

    fn diff_and_carve_uncovered(
        &self,
        seg_start: u64,
        slice: &[u8],
        overlap_evasion: &mut bool,
    ) -> Vec<(u64, Vec<u8>)> {
        let seg_end = seg_start.saturating_add(slice.len() as u64);
        let mut cursor = seg_start;
        let mut uncovered = Vec::new();

        for (&e_start, e_data) in &self.ooo {
            let e_end = e_start.saturating_add(e_data.len() as u64);
            if e_end <= seg_start {
                continue;
            }
            if e_start >= seg_end {
                break;
            }

            if cursor < e_start {
                let s_idx = (cursor - seg_start) as usize;
                let e_idx = (e_start - seg_start) as usize;
                if let Some(chunk) = slice.get(s_idx..e_idx)
                    && !chunk.is_empty()
                {
                    uncovered.push((cursor, chunk.to_vec()));
                }
            }

            let ov_start = seg_start.max(e_start);
            let ov_end = seg_end.min(e_end);
            if ov_start < ov_end {
                let new_start = (ov_start - seg_start) as usize;
                let new_end = (ov_end - seg_start) as usize;
                let old_start = (ov_start - e_start) as usize;
                let old_end = (ov_end - e_start) as usize;
                if slice.get(new_start..new_end) != e_data.get(old_start..old_end) {
                    *overlap_evasion = true;
                }
            }

            if e_end > cursor {
                cursor = e_end;
            }
            if cursor >= seg_end {
                break;
            }
        }

        if cursor < seg_end {
            let s_idx = (cursor - seg_start) as usize;
            if let Some(chunk) = slice.get(s_idx..)
                && !chunk.is_empty()
            {
                uncovered.push((cursor, chunk.to_vec()));
            }
        }

        uncovered
    }

    fn drain_contiguous(&mut self, events: &mut Vec<StreamEvent>) {
        while let Some(&start) = self.ooo.keys().next() {
            if start > self.delivered_offset {
                // Gap exists: NEVER join across the gap!
                break;
            }
            let Some(data) = self.ooo.remove(&start) else {
                break;
            };
            self.ooo_bytes = self.ooo_bytes.saturating_sub(data.len());
            let skip =
                usize::try_from(self.delivered_offset.saturating_sub(start)).unwrap_or(data.len());
            if let Some(rem) = data.get(skip..)
                && !rem.is_empty()
            {
                self.deliver_contiguous(rem, events);
            }
        }
    }

    fn deliver_contiguous(&mut self, bytes: &[u8], events: &mut Vec<StreamEvent>) {
        if bytes.is_empty() {
            return;
        }
        self.delivered_offset = self.delivered_offset.saturating_add(bytes.len() as u64);
        self.next_seq = self.next_seq.wrapping_add(bytes.len() as u32);
        self.push_recent(bytes);

        if let Some(StreamEvent::Data(last)) = events.last_mut() {
            last.extend_from_slice(bytes);
        } else {
            events.push(StreamEvent::Data(bytes.to_vec()));
        }
    }

    fn advance_over_gap(&mut self, missing: u64, res: &mut TcpReassemblyResult) {
        self.delivered_offset = self.delivered_offset.saturating_add(missing);
        self.next_seq = self.next_seq.wrapping_add(missing as u32);
        self.recent_window.clear();
        res.gap_count = res.gap_count.saturating_add(1);
        res.events.push(StreamEvent::Gap {
            missing_bytes: missing,
        });
    }

    fn push_recent(&mut self, bytes: &[u8]) {
        if bytes.len() >= RECENT_DELIVERED_WINDOW_BYTES {
            self.recent_window.clear();
            let start = bytes.len() - RECENT_DELIVERED_WINDOW_BYTES;
            if let Some(tail) = bytes.get(start..) {
                self.recent_window.extend(tail.iter().copied());
            }
            return;
        }
        let excess = self
            .recent_window
            .len()
            .saturating_add(bytes.len())
            .saturating_sub(RECENT_DELIVERED_WINDOW_BYTES);
        for _ in 0..excess {
            let _ = self.recent_window.pop_front();
        }
        self.recent_window.extend(bytes.iter().copied());
    }
}

/// Per-flow bidirectional session state tracked in [`SessionTable`].
#[derive(Debug)]
pub struct Session<L7> {
    pub key: FlowKey,
    pub community_id: String,
    pub client_ip: IpAddr,
    pub server_ip: IpAddr,
    pub client_port: u16,
    pub server_port: u16,
    pub ip_proto: u8,
    pub initiator_is_a: bool,
    pub tunnel: TunnelMeta,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub packets_c2s: u64,
    pub packets_s2c: u64,
    pub bytes_c2s: u64,
    pub bytes_s2c: u64,
    pub initial_syn_seq: Option<u32>,
    pub syn_ts_ns: Option<u64>,
    pub syn_ack_ts_ns: Option<u64>,
    /// Neutral TCP handshake round-trip time estimate in milliseconds.
    pub xdr_rtt_ms: Option<f64>,
    pub c2s: TcpStreamHalf,
    pub s2c: TcpStreamHalf,
    pub gap_count: u64,
    /// `true` once bidirectional/established flow activity has occurred (two-tier LRU).
    pub established: bool,
    /// Timestamp when a valid in-window `FIN` or `RST` started the closing grace period.
    pub closing_since_ns: Option<u64>,
    /// *Retina* Early Flow Shunt flag.
    pub shunted: bool,
    pub ti_ip_checked: bool,
    pub closed_emitted: bool,
    touch_gen: u64,
    pub l7: L7,
}

impl<L7: Default> Session<L7> {
    /// Returns the direction of a packet sent from `(src_ip, src_port)`.
    #[inline]
    #[must_use]
    pub fn direction(&self, src_is_a: bool) -> FlowDirection {
        if src_is_a == self.initiator_is_a {
            FlowDirection::ClientToServer
        } else {
            FlowDirection::ServerToClient
        }
    }

    /// Total L4 payload bytes observed across both directions.
    #[inline]
    #[must_use]
    pub fn total_payload_bytes(&self) -> u64 {
        self.bytes_c2s.saturating_add(self.bytes_s2c)
    }

    /// Returns `true` if a new `SYN` (non-ACK) with a fresh ISN should reuse this
    /// closed/reset 5-tuple incarnation (R-L4-03).
    #[must_use]
    pub fn is_reusable_for_new_syn(&self, syn_seq: u32) -> bool {
        let is_closing =
            self.closing_since_ns.is_some() || self.c2s.fin_seen() || self.s2c.fin_seen();
        is_closing && self.initial_syn_seq != Some(syn_seq)
    }

    /// Cleanly resets all session state (including `shunted = false`) when a valid
    /// new `SYN` reuses a previously finished/reset 5-tuple, returning freed OOO bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn reset_for_reuse(
        &mut self,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        src_is_a: bool,
        syn_seq: u32,
        tunnel: &TunnelMeta,
        ts_ns: u64,
    ) -> usize {
        let freed = self.c2s.clear_ooo().saturating_add(self.s2c.clear_ooo());
        self.client_ip = src_ip;
        self.server_ip = dst_ip;
        self.client_port = src_port;
        self.server_port = dst_port;
        self.initiator_is_a = src_is_a;
        self.tunnel = tunnel.clone();
        self.first_seen_ns = ts_ns;
        self.last_seen_ns = ts_ns;
        self.packets_c2s = 0;
        self.packets_s2c = 0;
        self.bytes_c2s = 0;
        self.bytes_s2c = 0;
        self.initial_syn_seq = Some(syn_seq);
        self.syn_ts_ns = Some(ts_ns);
        self.syn_ack_ts_ns = None;
        self.xdr_rtt_ms = None;
        self.c2s = TcpStreamHalf::new();
        self.s2c = TcpStreamHalf::new();
        self.gap_count = 0;
        self.established = false;
        self.closing_since_ns = None;
        self.shunted = false;
        self.ti_ip_checked = false;
        self.closed_emitted = false;
        self.l7 = L7::default();
        freed
    }

    /// Updates neutral `xdr_rtt_ms` from TCP handshake flags and returns `true`
    /// when the caller should promote this session via [`SessionTable::mark_established`]
    /// (`R-L4-C19`: leaves `self.established` untouched so `mark_established` performs
    /// the LRU tier transition).
    pub fn observe_tcp_handshake(
        &mut self,
        dir: FlowDirection,
        tcp: TcpHeader,
        ts_ns: u64,
    ) -> bool {
        if tcp.syn() && !tcp.ack_flag() && dir == FlowDirection::ClientToServer {
            if self.syn_ts_ns.is_none() {
                self.syn_ts_ns = Some(ts_ns);
            }
            if self.initial_syn_seq.is_none() {
                self.initial_syn_seq = Some(tcp.seq);
            }
            false
        } else if tcp.syn() && tcp.ack_flag() && dir == FlowDirection::ServerToClient {
            if self.syn_ack_ts_ns.is_none()
                && let Some(syn_ts) = self.syn_ts_ns
            {
                self.syn_ack_ts_ns = Some(ts_ns);
                if ts_ns >= syn_ts {
                    self.xdr_rtt_ms = Some((ts_ns - syn_ts) as f64 / 1_000_000.0);
                }
            }
            !self.established
        } else if !tcp.syn() && !tcp.rst() && (tcp.ack_flag() || self.packets_s2c > 0) {
            !self.established
        } else {
            false
        }
    }
}

/// Two-tier bounded session table with O(1) amortized LRU eviction (evicting
/// unestablished half-open 1-packet SYN flows before established flows) and
/// global OOO byte cap.
#[derive(Debug)]
pub struct SessionTable<L7> {
    sessions: HashMap<FlowKey, Session<L7>>,
    unestablished_lru: VecDeque<(FlowKey, u64)>,
    established_lru: VecDeque<(FlowKey, u64)>,
    next_gen: u64,
    max_sessions: usize,
    max_ooo_bytes_per_flow: usize,
    max_total_ooo_bytes: usize,
    total_ooo_bytes: usize,
    sessions_evicted: u64,
}

impl<L7: Default> SessionTable<L7> {
    #[must_use]
    pub fn new(
        max_sessions: usize,
        max_ooo_bytes_per_flow: usize,
        max_total_ooo_bytes: usize,
    ) -> Self {
        Self {
            sessions: HashMap::new(),
            unestablished_lru: VecDeque::new(),
            established_lru: VecDeque::new(),
            next_gen: 1,
            max_sessions: max_sessions.max(1),
            max_ooo_bytes_per_flow,
            max_total_ooo_bytes,
            total_ooo_bytes: 0,
            sessions_evicted: 0,
        }
    }

    pub fn update_limits(
        &mut self,
        max_sessions: usize,
        max_ooo_bytes_per_flow: usize,
        max_total_ooo_bytes: usize,
    ) {
        self.max_sessions = max_sessions.max(1);
        self.max_ooo_bytes_per_flow = max_ooo_bytes_per_flow;
        self.max_total_ooo_bytes = max_total_ooo_bytes;
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    #[must_use]
    pub fn total_ooo_bytes(&self) -> usize {
        self.total_ooo_bytes
    }

    #[must_use]
    pub fn sessions_evicted(&self) -> u64 {
        self.sessions_evicted
    }

    #[must_use]
    pub fn max_ooo_bytes_per_flow(&self) -> usize {
        self.max_ooo_bytes_per_flow
    }

    #[must_use]
    pub fn global_ooo_available(&self) -> usize {
        self.max_total_ooo_bytes
            .saturating_sub(self.total_ooo_bytes)
    }

    pub fn adjust_total_ooo(&mut self, delta: isize) {
        if delta >= 0 {
            self.total_ooo_bytes = self.total_ooo_bytes.saturating_add(delta as usize);
        } else {
            self.total_ooo_bytes = self.total_ooo_bytes.saturating_sub(delta.unsigned_abs());
        }
    }

    /// Looks up or inserts a session, orienting `src` as server if the first
    /// observed packet is `SYN+ACK` (`first_is_syn_ack == true`), and isolating
    /// keys by `tunnel.tunnel_domain()`.
    #[allow(clippy::too_many_arguments)]
    pub fn get_or_create(
        &mut self,
        seed: u16,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
        ip_proto: u8,
        tunnel: &TunnelMeta,
        first_is_syn_ack: bool,
        first_is_syn_only: bool,
        ts_ns: u64,
    ) -> (&mut Session<L7>, FlowDirection, bool, Option<Session<L7>>) {
        let (key, src_is_a) = FlowKey::canonical_with_domain(
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            ip_proto,
            tunnel.tunnel_domain(),
        );
        let epoch = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);

        let mut evicted = None;
        let already_exists = self.sessions.contains_key(&key);
        if !already_exists && self.sessions.len() >= self.max_sessions {
            evicted = self.evict_one_two_tier();
        }

        let mut is_new = false;
        let est_for_lru = if let Some(existing) = self.sessions.get(&key) {
            existing.established
        } else {
            !first_is_syn_only
        };
        self.push_lru(key, epoch, est_for_lru);

        let s = self.sessions.entry(key).or_insert_with(|| {
            is_new = true;
            // Standard 5-tuple Community ID v1 (independent of tunnel_domain).
            let cid = community_id_v1(seed, src_ip, dst_ip, ip_proto, src_port, dst_port);
            // R-L4-13: If first observed packet is SYN+ACK, orient sender as server!
            let (client_ip, server_ip, client_port, server_port, initiator_is_a) =
                if first_is_syn_ack {
                    (dst_ip, src_ip, dst_port, src_port, !src_is_a)
                } else {
                    (src_ip, dst_ip, src_port, dst_port, src_is_a)
                };
            Session {
                key,
                community_id: cid,
                client_ip,
                server_ip,
                client_port,
                server_port,
                ip_proto,
                initiator_is_a,
                tunnel: tunnel.clone(),
                first_seen_ns: ts_ns,
                last_seen_ns: ts_ns,
                packets_c2s: 0,
                packets_s2c: 0,
                bytes_c2s: 0,
                bytes_s2c: 0,
                initial_syn_seq: None,
                syn_ts_ns: None,
                syn_ack_ts_ns: None,
                xdr_rtt_ms: None,
                c2s: TcpStreamHalf::new(),
                s2c: TcpStreamHalf::new(),
                gap_count: 0,
                established: !first_is_syn_only,
                closing_since_ns: None,
                shunted: false,
                ti_ip_checked: false,
                closed_emitted: false,
                touch_gen: epoch,
                l7: L7::default(),
            }
        });
        s.last_seen_ns = ts_ns;
        s.touch_gen = epoch;
        let dir = s.direction(src_is_a);
        (s, dir, is_new, evicted)
    }

    /// Promotes a session from unestablished to established LRU tier (`R-L4-C19`).
    pub fn mark_established(&mut self, key: &FlowKey) {
        if let Some(s) = self.sessions.get_mut(key)
            && !s.established
        {
            s.established = true;
            let epoch = self.next_gen;
            self.next_gen = self.next_gen.wrapping_add(1);
            s.touch_gen = epoch;
            self.push_lru(*key, epoch, true);
        }
    }

    /// Places a reused half-open session back into the unestablished LRU tier.
    pub fn mark_unestablished(&mut self, key: &FlowKey) {
        if let Some(s) = self.sessions.get_mut(key) {
            s.established = false;
            let epoch = self.next_gen;
            self.next_gen = self.next_gen.wrapping_add(1);
            s.touch_gen = epoch;
            self.push_lru(*key, epoch, false);
        }
    }

    /// Activates *Retina* Early Flow Shunting on `key`, dropping OOO buffers immediately.
    pub fn shunt_session(&mut self, key: &FlowKey) -> bool {
        if let Some(s) = self.sessions.get_mut(key) {
            if s.shunted {
                return false;
            }
            s.shunted = true;
            let freed = s.c2s.clear_ooo().saturating_add(s.s2c.clear_ooo());
            self.total_ooo_bytes = self.total_ooo_bytes.saturating_sub(freed);
            return true;
        }
        false
    }

    pub fn get_mut(&mut self, key: &FlowKey) -> Option<&mut Session<L7>> {
        self.sessions.get_mut(key)
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Session<L7>> {
        self.sessions.values_mut()
    }

    /// Expires:
    /// - Closing sessions past [`CLOSING_GRACE_NS`];
    /// - Unestablished half-open sessions idle past [`HALF_OPEN_TIMEOUT_NS`] (`10s`);
    /// - Established sessions idle past `idle_timeout_ns`.
    pub fn expire_idle(&mut self, now_ns: u64, idle_timeout_ns: u64) -> Vec<Session<L7>> {
        let expired_keys: Vec<FlowKey> = self
            .sessions
            .iter()
            .filter(|(_, s)| {
                if let Some(closing_ts) = s.closing_since_ns
                    && now_ns.saturating_sub(closing_ts) >= CLOSING_GRACE_NS
                {
                    return true;
                }
                let limit = if s.established {
                    idle_timeout_ns
                } else {
                    HALF_OPEN_TIMEOUT_NS.min(idle_timeout_ns)
                };
                now_ns.saturating_sub(s.last_seen_ns) >= limit
            })
            .map(|(k, _)| *k)
            .collect();

        let mut removed = Vec::with_capacity(expired_keys.len());
        for k in expired_keys {
            if let Some(s) = self.sessions.remove(&k) {
                let freed = s.c2s.ooo_bytes().saturating_add(s.s2c.ooo_bytes());
                self.total_ooo_bytes = self.total_ooo_bytes.saturating_sub(freed);
                removed.push(s);
            }
        }
        removed
    }

    fn push_lru(&mut self, key: FlowKey, epoch: u64, established: bool) {
        let limit = self.max_sessions.saturating_mul(4).max(64);
        if established {
            self.established_lru.push_back((key, epoch));
            if self.established_lru.len() > limit {
                self.established_lru.retain(|(k, g)| {
                    self.sessions
                        .get(k)
                        .is_some_and(|s| s.established && s.touch_gen == *g)
                });
            }
        } else {
            self.unestablished_lru.push_back((key, epoch));
            if self.unestablished_lru.len() > limit {
                self.unestablished_lru.retain(|(k, g)| {
                    self.sessions
                        .get(k)
                        .is_some_and(|s| !s.established && s.touch_gen == *g)
                });
            }
        }
    }

    /// Two-tier eviction: ALWAYS evict unestablished half-open flows first,
    /// falling back to oldest established flow only when none remain (R-L4-13).
    fn evict_one_two_tier(&mut self) -> Option<Session<L7>> {
        while let Some((k, g)) = self.unestablished_lru.pop_front() {
            let live = self
                .sessions
                .get(&k)
                .is_some_and(|s| !s.established && s.touch_gen == g);
            if live && let Some(s) = self.sessions.remove(&k) {
                let freed = s.c2s.ooo_bytes().saturating_add(s.s2c.ooo_bytes());
                self.total_ooo_bytes = self.total_ooo_bytes.saturating_sub(freed);
                self.sessions_evicted = self.sessions_evicted.saturating_add(1);
                return Some(s);
            }
        }
        if let Some(oldest_unest) = self
            .sessions
            .iter()
            .filter(|(_, s)| !s.established)
            .min_by_key(|(_, s)| s.last_seen_ns)
            .map(|(k, _)| *k)
        {
            let s = self.sessions.remove(&oldest_unest)?;
            let freed = s.c2s.ooo_bytes().saturating_add(s.s2c.ooo_bytes());
            self.total_ooo_bytes = self.total_ooo_bytes.saturating_sub(freed);
            self.sessions_evicted = self.sessions_evicted.saturating_add(1);
            return Some(s);
        }

        while let Some((k, g)) = self.established_lru.pop_front() {
            let live = self
                .sessions
                .get(&k)
                .is_some_and(|s| s.established && s.touch_gen == g);
            if live && let Some(s) = self.sessions.remove(&k) {
                let freed = s.c2s.ooo_bytes().saturating_add(s.s2c.ooo_bytes());
                self.total_ooo_bytes = self.total_ooo_bytes.saturating_sub(freed);
                self.sessions_evicted = self.sessions_evicted.saturating_add(1);
                return Some(s);
            }
        }
        let oldest = self
            .sessions
            .iter()
            .min_by_key(|(_, s)| s.last_seen_ns)
            .map(|(k, _)| *k)?;
        let s = self.sessions.remove(&oldest)?;
        let freed = s.c2s.ooo_bytes().saturating_add(s.s2c.ooo_bytes());
        self.total_ooo_bytes = self.total_ooo_bytes.saturating_sub(freed);
        self.sessions_evicted = self.sessions_evicted.saturating_add(1);
        Some(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn mk_tcp(seq: u32, flags: u8) -> TcpHeader {
        TcpHeader {
            src_port: 12345,
            dst_port: 80,
            seq,
            ack: 0,
            data_offset: 5,
            flags,
            window: 65535,
            ts_val: None,
            ts_ecr: None,
        }
    }

    #[test]
    fn identical_retransmit_and_fin_psh_retransmit_never_false_positive() {
        let mut half = TcpStreamHalf::new();
        let _ = half.ingest_segment(mk_tcp(100, 0x02), b"", 64, 1, 65_536, 65_536);

        let r1 = half.ingest_segment(mk_tcp(101, 0x18), b"GET /safe ", 64, 2, 65_536, 65_536);
        assert!(!r1.overlap_evasion);
        assert_eq!(r1.events, vec![StreamEvent::Data(b"GET /safe ".to_vec())]);

        // Identical retransmission -> silent, no alert.
        let r2 = half.ingest_segment(mk_tcp(101, 0x18), b"GET /safe ", 64, 3, 65_536, 65_536);
        assert!(!r2.overlap_evasion);
        assert!(r2.events.is_empty());

        // R-L4-03: FIN+PSH followed by identical FIN+PSH retransmission -> ZERO false overlap alert!
        let r_fin1 = half.ingest_segment(mk_tcp(111, 0x19), b"HTTP/1.1", 64, 4, 65_536, 65_536);
        assert!(!r_fin1.overlap_evasion);
        let r_fin2 = half.ingest_segment(mk_tcp(111, 0x19), b"HTTP/1.1", 64, 5, 65_536, 65_536);
        assert!(
            !r_fin2.overlap_evasion,
            "identical FIN+PSH retransmit must NOT trigger TCP_OVERLAP_EVASION"
        );

        // Differing overlap retransmission -> alert, first-seen preserved.
        let r3 = half.ingest_segment(mk_tcp(105, 0x18), b"/evil", 64, 6, 65_536, 65_536);
        assert!(r3.overlap_evasion);
    }

    #[test]
    fn i32_min_seq_no_panic_paws_and_ttl_drop_decoy_rejected() {
        let mut half = TcpStreamHalf::new();
        let mut t1 = mk_tcp(1000, 0x18);
        t1.ts_val = Some(5000);
        let _ = half.ingest_segment(t1, b"HELLO", 64, 10, 65_536, 65_536);

        // R-L4-03: seq == next_seq ^ 0x8000_0000 causes rel == i32::MIN — MUST NOT panic!
        let hostile_seq = half.next_seq() ^ 0x8000_0000;
        let r_min = half.ingest_segment(mk_tcp(hostile_seq, 0x18), b"BOOM", 64, 11, 65_536, 65_536);
        assert!(r_min.events.is_empty());

        // R-L4-01: Stale RFC 7323 TCP Timestamp (PAWS) rejected cleanly.
        let mut stale = mk_tcp(1005, 0x18);
        stale.ts_val = Some(4000);
        let r_paws = half.ingest_segment(stale, b"STALE", 64, 12, 65_536, 65_536);
        assert!(r_paws.paws_rejected);
        assert!(r_paws.events.is_empty());

        // R-L4-01: Sudden TTL drop >= 10 with overlapping seq flagged as TTL decoy.
        let r_ttl = half.ingest_segment(mk_tcp(1000, 0x18), b"DECOY", 50, 13, 65_536, 65_536);
        assert!(r_ttl.ttl_drop_anomaly);

        // R-L4-C09: Single high-TTL (255) segment MUST NOT ratchet baseline_ttl upward from 64!
        let r_hi = half.ingest_segment(mk_tcp(1005, 0x18), b"HI", 255, 14, 65_536, 65_536);
        assert!(!r_hi.ttl_drop_anomaly);
        assert_eq!(half.baseline_ttl(), Some(64));
        // Subsequent normal TTL=64 retransmit, FIN, and RST produce ZERO anomalies!
        let r_re = half.ingest_segment(mk_tcp(1005, 0x18), b"HI", 64, 15, 65_536, 65_536);
        assert!(!r_re.ttl_drop_anomaly);
        assert!(!r_re.overlap_evasion);
        let r_fin = half.ingest_segment(mk_tcp(1007, 0x11), b"", 64, 16, 65_536, 65_536);
        assert!(!r_fin.ttl_drop_anomaly);
        assert!(half.is_valid_rst(mk_tcp(1007, 0x04), 64));

        // R-L4-C09: Low-TTL decoy at rel == 0 (in-order!) is rejected BEFORE accepting payload,
        // leaving next_seq unchanged so real TTL=64 payload delivers cleanly!
        let mut h2 = TcpStreamHalf::new();
        let _ = h2.ingest_segment(mk_tcp(2000, 0x02), b"", 64, 1, 65_536, 65_536);
        let r_decoy = h2.ingest_segment(mk_tcp(2001, 0x18), b"FAKE_DECOY", 5, 2, 65_536, 65_536);
        assert!(r_decoy.ttl_drop_anomaly);
        assert!(r_decoy.events.is_empty());
        assert_eq!(h2.next_seq(), 2001);
        let r_real = h2.ingest_segment(mk_tcp(2001, 0x18), b"REAL_EXPLOIT", 64, 3, 65_536, 65_536);
        assert!(!r_real.ttl_drop_anomaly);
        assert_eq!(
            r_real.events,
            vec![StreamEvent::Data(b"REAL_EXPLOIT".to_vec())]
        );
    }

    #[test]
    fn ooo_overflow_evicts_highest_offset_never_skips_head_and_advances_only_on_ack_or_timeout() {
        let mut half = TcpStreamHalf::new();
        let r1 = half.ingest_segment(mk_tcp(1000, 0x18), b"EV", 64, 100, 16, 16);
        assert_eq!(r1.events, vec![StreamEvent::Data(b"EV".to_vec())]);
        assert_eq!(half.next_seq(), 1002);

        // Gap at 1002..1010; buffer 10B at 1010.
        let r2 = half.ingest_segment(mk_tcp(1010, 0x18), b"IL_PAYLOAD", 64, 200, 16, 16);
        assert!(r2.events.is_empty());
        assert!(!r2.gap_overflow);

        // Flood far-ahead OOO chunk at 1050 (10B) exceeding 16B cap:
        // R-L4-01: MUST emit gap_overflow and KEEP next_seq anchored at 1002!
        let r3 = half.ingest_segment(mk_tcp(1050, 0x18), b"FAR_JUNK_X", 64, 300, 16, 16);
        assert!(r3.gap_overflow);
        assert_eq!(
            half.next_seq(),
            1002,
            "OOO flood must NEVER skip unreceived head"
        );
        assert!(r3.events.is_empty());

        // Peer ACK confirms receiver advanced to 1020 -> NOW gap advances cleanly without gluing EV + IL!
        let r_ack = half.advance_by_peer_ack(1020);
        assert_eq!(r_ack.gap_count, 1);
        assert_eq!(
            r_ack.events,
            vec![
                StreamEvent::Gap { missing_bytes: 8 },
                StreamEvent::Data(b"IL_PAYLOAD".to_vec()),
            ]
        );
    }

    #[test]
    fn two_tier_session_eviction_and_syn_ack_server_orientation() {
        let mut table: SessionTable<()> = SessionTable::new(3, 4096, 16_384);
        let tunnel = TunnelMeta::default();

        // 1 established flow + 2 half-open SYN-only flows
        let _ = table.get_or_create(
            0,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            1001,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            443,
            6,
            &tunnel,
            false,
            false, // established
            1_000,
        );
        let _ = table.get_or_create(
            0,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)),
            2001,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            443,
            6,
            &tunnel,
            false,
            true, // half-open SYN-only
            2_000,
        );
        let _ = table.get_or_create(
            0,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)),
            2002,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            443,
            6,
            &tunnel,
            false,
            true, // half-open SYN-only
            3_000,
        );

        // Adding a 4th session must evict half-open port 2001 BEFORE established port 1001!
        let (_, _, _, evicted) = table.get_or_create(
            0,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)),
            2003,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            443,
            6,
            &tunnel,
            false,
            true,
            4_000,
        );
        let ev = evicted.expect("evicted half-open session");
        assert!(!ev.established);
        assert_eq!(ev.client_port, 2001);

        // R-L4-13: Mid-stream SYN+ACK orients sender as server.
        let mut t2: SessionTable<()> = SessionTable::new(4, 4096, 16_384);
        let (s, dir, _, _) = t2.get_or_create(
            0,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            443,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            55555,
            6,
            &tunnel,
            true, // first_is_syn_ack!
            false,
            10_000,
        );
        assert_eq!(dir, FlowDirection::ServerToClient);
        assert_eq!(s.server_port, 443);
        assert_eq!(s.client_port, 55555);

        // R-L4-C19: observe_tcp_handshake leaves established=false so mark_established
        // actually promotes the session out of unestablished_lru into established_lru!
        let mut t3: SessionTable<()> = SessionTable::new(2, 4096, 16_384);
        let (k1, should_est) = {
            let (s1, _, _, _) = t3.get_or_create(
                0,
                IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)),
                30001,
                IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)),
                443,
                6,
                &tunnel,
                false,
                true, // starts unestablished!
                100,
            );
            assert!(!s1.established);
            let k = s1.key;
            let promote =
                s1.observe_tcp_handshake(FlowDirection::ServerToClient, mk_tcp(500, 0x12), 200);
            assert!(promote);
            assert!(
                !s1.established,
                "observe_tcp_handshake must not flip established before mark_established"
            );
            (k, promote)
        };
        if should_est {
            t3.mark_established(&k1);
        }
        assert!(t3.get_mut(&k1).expect("k1").established);

        // Add a half-open SYN flow (30002), then a 3rd SYN flow (30003) -> MUST evict
        // half-open 30002 and KEEP promoted established 30001!
        let _ = t3.get_or_create(
            0,
            IpAddr::V4(Ipv4Addr::new(10, 1, 0, 9)),
            30002,
            IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)),
            443,
            6,
            &tunnel,
            false,
            true,
            300,
        );
        let (_, _, _, ev3) = t3.get_or_create(
            0,
            IpAddr::V4(Ipv4Addr::new(10, 1, 0, 9)),
            30003,
            IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)),
            443,
            6,
            &tunnel,
            false,
            true,
            400,
        );
        let ev3 = ev3.expect("evicted unestablished flow");
        assert_eq!(ev3.client_port, 30002);
        assert!(t3.get_mut(&k1).is_some(), "promoted flow must survive");
    }

    #[test]
    fn rev_m11_in_order_step4_drains_contiguous_ooo_immediately_in_same_packet() {
        let mut half = TcpStreamHalf::new();
        let _ = half.ingest_segment(mk_tcp(1000, 0x02), b"", 64, 1, 4, 4);
        assert_eq!(half.next_seq(), 1001);

        // Buffer OOO segment at offset 4..8 ("BBBB"), saturating max_flow_ooo = 4.
        let r_ooo = half.ingest_segment(mk_tcp(1005, 0x18), b"BBBB", 64, 2, 4, 4);
        assert!(r_ooo.events.is_empty());
        assert!(!r_ooo.gap_overflow);
        assert_eq!(half.ooo_bytes(), 4);

        // Single spanning segment covering 0..12 ("AAAABBBBCCCC"):
        // Step 3 produces uncovered=[(0, "AAAA"), (8, "CCCC")].
        // After delivering "AAAA", Step 4 MUST drain "BBBB" immediately so "CCCC"
        // is also delivered contiguous in the exact same packet with ZERO gap_overflow!
        let r_span = half.ingest_segment(mk_tcp(1001, 0x18), b"AAAABBBBCCCC", 64, 3, 4, 0);
        assert!(
            !r_span.gap_overflow,
            "trailing bytes after drained OOO must not falsely trigger gap_overflow"
        );
        assert_eq!(
            r_span.events,
            vec![StreamEvent::Data(b"AAAABBBBCCCC".to_vec())]
        );
        assert_eq!(half.ooo_bytes(), 0);
        assert_eq!(r_span.ooo_bytes_delta, -4);
        assert_eq!(half.next_seq(), 1013);
    }
}
