//! Zero-decryption encrypted traffic intrusion radars (`R-L4-11`):
//! - **Whisper (`WhisperTracker`)**: sliding-window (`W = 32`) pure-Rust DFT
//!   frequency-domain spectral scoring for periodic jittered encrypted C2 beacons,
//!   with tiny constant-payload keepalive suppression.
//! - **Cross-Flow Whisper (`CrossFlowBeaconTracker`)**: bounded `(src_ip, dst_ip, dst_port)`
//!   callback IAT + DFT tracker (up to `16_384` tuples, 30-min window) catching
//!   short-connection periodic HTTPS/QUIC C2 beacons.
//! - **HyperVision (`HyperVisionGraph`)**: configurable sliding-window directed
//!   flow interaction graph honoring `hypervision_max_nodes`, `hypervision_max_edges`,
//!   `hypervision_window_secs`, `hypervision_allowlist_cidrs`, and short/failed
//!   flow weighting (`SYN`-only, `RST`, low-packet sweeps).

use std::collections::{HashMap, HashSet, VecDeque};
use std::f64::consts::TAU;
use std::net::IpAddr;

use crate::community_id::canonicalize_ip;
use crate::matcher::CidrAllowlist;
use crate::reassembly::{FlowDirection, FlowKey};

/// Fixed *Whisper* sliding packet window size.
pub const WHISPER_WINDOW_SIZE: usize = 32;
/// Maximum concurrent flows tracked in [`WhisperTracker`].
pub const MAX_WHISPER_FLOWS: usize = 16_384;
/// Number of uniform time bins used in time-domain arrival DFT.
const TIME_DFT_BINS: usize = 64;
/// Maximum tiny constant keepalive payload length suppressed by Whisper (`32 B`).
const TINY_KEEPALIVE_MAX_BYTES: usize = 32;

/// Maximum `(src_ip, dst_ip, dst_port)` tuples tracked for cross-flow C2 beacons.
pub const MAX_CROSS_FLOW_TUPLES: usize = 16_384;
/// Cross-flow beacon sliding window (`30 minutes` in nanoseconds).
pub const CROSS_FLOW_WINDOW_NS: u64 = 1_800_000_000_000;
/// Maximum connection timestamps retained per cross-flow tuple.
const CROSS_FLOW_HISTORY: usize = 24;
/// Minimum short-flow callbacks required before cross-flow beacon scoring alerts.
const CROSS_FLOW_MIN_CALLBACKS: usize = 6;

/// Default *HyperVision* sliding time window in nanoseconds (`60s`).
pub const HYPERVISION_WINDOW_NS: u64 = 60_000_000_000;
/// Default maximum concurrent source IP nodes in [`HyperVisionGraph`].
pub const MAX_HYPERVISION_NODES: usize = 16_384;
/// Maximum directed `(dst_ip, dst_port)` edges retained per source IP.
const MAX_EDGES_PER_SOURCE: usize = 256;
/// Maximum average packets per flow considered a short probe / scan edge.
const SHORT_FLOW_MAX_PACKETS_PER_FLOW: u64 = 4;

/// Alert emitted when [`WhisperTracker`] or [`CrossFlowBeaconTracker`] detects
/// a periodic encrypted beacon.
#[derive(Debug, Clone, PartialEq)]
pub struct WhisperBeaconAlert {
    pub spectral_concentration: f64,
    pub spectral_flatness: f64,
    pub mean_iat_ms: f64,
    pub detail: String,
}

#[derive(Debug, Clone, Copy)]
struct PacketSample {
    ts_ns: u64,
    len: usize,
    is_c2s: bool,
}

#[derive(Debug)]
struct WhisperFlowState {
    samples: VecDeque<PacketSample>,
    last_seen_ns: u64,
    touch_gen: u64,
    alerted: bool,
}

/// *Whisper* frequency-domain periodic C2 beacon detector with O(1) amortized
/// generation-tagged LRU eviction (`R-L4-C11`).
#[derive(Debug, Default)]
pub struct WhisperTracker {
    flows: HashMap<FlowKey, WhisperFlowState>,
    lru: VecDeque<(FlowKey, u64)>,
    next_gen: u64,
}

impl WhisperTracker {
    #[must_use]
    pub fn new() -> Self {
        Self {
            flows: HashMap::new(),
            lru: VecDeque::new(),
            next_gen: 1,
        }
    }

    #[must_use]
    pub fn active_flows(&self) -> usize {
        self.flows.len()
    }

    /// Removes flow states idle for longer than `idle_timeout_ns`.
    pub fn expire(&mut self, now_ns: u64, idle_timeout_ns: u64) {
        self.flows
            .retain(|_, st| now_ns.saturating_sub(st.last_seen_ns) < idle_timeout_ns);
    }

    fn push_lru(&mut self, key: FlowKey, epoch: u64) {
        self.lru.push_back((key, epoch));
        if self.lru.len() > MAX_WHISPER_FLOWS * 4 {
            self.lru
                .retain(|(k, g)| self.flows.get(k).is_some_and(|st| st.touch_gen == *g));
        }
    }

    fn evict_one_lru(&mut self) {
        while let Some((k, g)) = self.lru.pop_front() {
            if self.flows.get(&k).is_some_and(|st| st.touch_gen == g) {
                self.flows.remove(&k);
                return;
            }
        }
        if let Some(any_key) = self.flows.keys().next().copied() {
            self.flows.remove(&any_key);
        }
    }

    /// Observes one packet `(len, dir, ts_ns)` on `key` and evaluates DFT spectral
    /// beacon scores once at least `min_packets` samples have been accumulated.
    pub fn observe(
        &mut self,
        key: FlowKey,
        pkt_len: usize,
        dir: FlowDirection,
        ts_ns: u64,
        min_packets: usize,
    ) -> Option<WhisperBeaconAlert> {
        if pkt_len == 0 {
            return None;
        }

        if !self.flows.contains_key(&key) && self.flows.len() >= MAX_WHISPER_FLOWS {
            self.evict_one_lru();
        }

        let epoch = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        self.push_lru(key, epoch);

        let state = self.flows.entry(key).or_insert_with(|| WhisperFlowState {
            samples: VecDeque::with_capacity(WHISPER_WINDOW_SIZE),
            last_seen_ns: ts_ns,
            touch_gen: epoch,
            alerted: false,
        });

        state.last_seen_ns = ts_ns;
        state.touch_gen = epoch;
        if state.samples.len() >= WHISPER_WINDOW_SIZE {
            let _ = state.samples.pop_front();
        }
        state.samples.push_back(PacketSample {
            ts_ns,
            len: pkt_len,
            is_c2s: dir == FlowDirection::ClientToServer,
        });

        let req_min = min_packets.clamp(4, WHISPER_WINDOW_SIZE);
        if state.alerted || state.samples.len() < req_min {
            return None;
        }

        let alert = evaluate_whisper_window(&state.samples)?;
        state.alerted = true;
        Some(alert)
    }
}

fn evaluate_whisper_window(samples: &VecDeque<PacketSample>) -> Option<WhisperBeaconAlert> {
    let n = samples.len();
    if n < 4 {
        return None;
    }

    let first_ts = samples.front()?.ts_ns;
    let last_ts = samples.back()?.ts_ns;
    let span_ns = last_ts.saturating_sub(first_ts);
    if span_ns == 0 {
        return None;
    }
    let span_ms = span_ns as f64 / 1_000_000.0;
    let mean_iat_ms = span_ms / ((n - 1) as f64);

    if mean_iat_ms < 20.0 {
        return None;
    }

    // R-L4-11: Suppress pure tiny constant-payload keepalives (e.g. 1B TCP keepalive
    // or identical <=32B ping/pong frames with zero length variance).
    let mut min_len = usize::MAX;
    let mut max_len = 0usize;
    let mut iats_ms = Vec::with_capacity(n - 1);
    let mut signed_len = Vec::with_capacity(n);
    let mut log_iat = Vec::with_capacity(n);
    let mut total_len = 0usize;
    let mut has_c2s = false;
    let mut has_s2c = false;
    let mut prev_ts = first_ts;

    for (idx, s) in samples.iter().enumerate() {
        min_len = min_len.min(s.len);
        max_len = max_len.max(s.len);
        total_len = total_len.saturating_add(s.len);
        if s.is_c2s {
            has_c2s = true;
        } else {
            has_s2c = true;
        }
        let sign = if s.is_c2s { 1.0 } else { -1.0 };
        signed_len.push(sign * (1.0 + s.len as f64).ln());

        let iat = if idx == 0 {
            mean_iat_ms
        } else {
            let dt = s.ts_ns.saturating_sub(prev_ts) as f64 / 1_000_000.0;
            iats_ms.push(dt);
            dt
        };
        prev_ts = s.ts_ns;
        log_iat.push((1.0 + iat).ln());
    }

    if max_len <= TINY_KEEPALIVE_MAX_BYTES && min_len == max_len {
        return None;
    }

    let avg_len = total_len as f64 / (n as f64);
    let (cv_iat, _) = mean_and_cv(&iats_ms);

    // 1. Packet-index DFT on signed log-length & log-IAT.
    if has_c2s && has_s2c {
        let len_spec = dft_power_spectrum(&signed_len);
        let iat_spec = dft_power_spectrum(&log_iat);
        let c2s_iats = directional_iats(samples, true);
        let (cv_c2s_iat, mean_c2s_iat) = mean_and_cv(&c2s_iats);

        let strong_len_rhythm =
            len_spec.concentration >= 0.55 && len_spec.flatness <= 0.25 && len_spec.ac_energy > 0.5;
        let regular_beacon_cadence =
            (c2s_iats.len() >= 4 && mean_c2s_iat >= 40.0 && cv_c2s_iat <= 0.35)
                || (iat_spec.concentration >= 0.45 && iat_spec.flatness <= 0.30);

        if strong_len_rhythm && regular_beacon_cadence {
            return Some(WhisperBeaconAlert {
                spectral_concentration: len_spec.concentration,
                spectral_flatness: len_spec.flatness,
                mean_iat_ms,
                detail: format!(
                    "Whisper DFT detected periodic bidirectional encrypted beacon (concentration={:.2}, flatness={:.2}, mean_iat={:.1}ms)",
                    len_spec.concentration, len_spec.flatness, mean_iat_ms
                ),
            });
        }
    }

    // 2. Time-binned arrival DFT over TIME_DFT_BINS uniform slots.
    if avg_len < 1_200.0 && cv_iat <= 0.32 {
        let mut bins = vec![0.0f64; TIME_DFT_BINS];
        for s in samples {
            let rel = s.ts_ns.saturating_sub(first_ts) as f64 / (span_ns as f64);
            let idx =
                ((rel * ((TIME_DFT_BINS - 1) as f64)).round() as usize).min(TIME_DFT_BINS - 1);
            if let Some(slot) = bins.get_mut(idx) {
                *slot += (1.0 + s.len as f64).ln();
            }
        }
        let time_spec = dft_power_spectrum(&bins);
        if time_spec.peak_to_mean >= 3.5 && time_spec.flatness <= 0.55 {
            return Some(WhisperBeaconAlert {
                spectral_concentration: time_spec.concentration,
                spectral_flatness: time_spec.flatness,
                mean_iat_ms,
                detail: format!(
                    "Whisper time-domain DFT detected periodic encrypted beacon (peak_ratio={:.2}, flatness={:.2}, cv_iat={:.2}, mean_iat={:.1}ms)",
                    time_spec.peak_to_mean, time_spec.flatness, cv_iat, mean_iat_ms
                ),
            });
        }
    }

    None
}

#[derive(Debug)]
struct CrossFlowTupleState {
    timestamps: VecDeque<u64>,
    last_seen_ns: u64,
    touch_gen: u64,
    last_alert_ns: Option<u64>,
}

#[must_use]
pub fn is_internal_or_special_ip(ip: IpAddr) -> bool {
    let v4 = match ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(mapped) => mapped,
            None => {
                let segs = v6.segments();
                let is_ula = (segs[0] & 0xfe00) == 0xfc00;
                let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
                return v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || is_ula
                    || is_link_local;
            }
        },
    };
    let o = v4.octets();
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || is_cgnat
        || v4.is_multicast()
        || v4.is_broadcast()
        || v4.is_unspecified()
}

/// Well-known plaintext infrastructure ports excluded from encrypted beacon
/// alerts so routine DNS, NTP, SNMP, and HTTP healthchecks do not false-positive
/// without blinding encrypted C2 / control-plane ports (`:443`, `:6443`, `:8443`, etc.).
#[must_use]
#[inline]
pub fn is_excluded_infra_beacon_port(port: u16) -> bool {
    matches!(port, 53 | 80 | 123 | 161 | 8080)
}

/// Bounded cross-flow `(src_ip, dst_ip, dst_port)` beacon IAT + DFT tracker
/// (up to `16_384` tuples, 30-min sliding window, O(1) amortized LRU eviction)
/// for detecting short-connection periodic HTTPS/TLS/QUIC C2 callbacks (`R-L4-11`, `R-L4-C11`).
#[derive(Debug, Default)]
pub struct CrossFlowBeaconTracker {
    tuples: HashMap<(IpAddr, IpAddr, u16), CrossFlowTupleState>,
    lru: VecDeque<((IpAddr, IpAddr, u16), u64)>,
    next_gen: u64,
}

impl CrossFlowBeaconTracker {
    #[must_use]
    pub fn new() -> Self {
        Self {
            tuples: HashMap::new(),
            lru: VecDeque::new(),
            next_gen: 1,
        }
    }

    #[must_use]
    pub fn active_tuples(&self) -> usize {
        self.tuples.len()
    }

    pub fn expire(&mut self, now_ns: u64) {
        self.tuples
            .retain(|_, st| now_ns.saturating_sub(st.last_seen_ns) <= CROSS_FLOW_WINDOW_NS);
    }

    fn push_lru(&mut self, key: (IpAddr, IpAddr, u16), epoch: u64) {
        self.lru.push_back((key, epoch));
        if self.lru.len() > MAX_CROSS_FLOW_TUPLES * 4 {
            self.lru
                .retain(|(k, g)| self.tuples.get(k).is_some_and(|st| st.touch_gen == *g));
        }
    }

    fn evict_one_lru(&mut self) {
        while let Some((k, g)) = self.lru.pop_front() {
            if self.tuples.get(&k).is_some_and(|st| st.touch_gen == g) {
                self.tuples.remove(&k);
                return;
            }
        }
        if let Some(any_key) = self.tuples.keys().next().copied() {
            self.tuples.remove(&any_key);
        }
    }

    /// Convenience wrapper without an allowlist (still excludes routine infra ports).
    pub fn observe_new_connection(
        &mut self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        dst_port: u16,
        ts_ns: u64,
    ) -> Option<WhisperBeaconAlert> {
        self.observe_new_connection_with_allowlist(
            src_ip,
            dst_ip,
            dst_port,
            ts_ns,
            &CidrAllowlist::default(),
        )
    }

    /// Records a newly initiated connection `(client_ip -> server_ip:server_port)` at `ts_ns`,
    /// honoring `allowlist` (`hypervision_allowlist_cidrs`) and excluding well-known
    /// plaintext infrastructure ports (`53`, `80`, `123`, `161`, `8080`).
    pub fn observe_new_connection_with_allowlist(
        &mut self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        dst_port: u16,
        ts_ns: u64,
        allowlist: &CidrAllowlist,
    ) -> Option<WhisperBeaconAlert> {
        let empty = HashSet::new();
        self.observe_new_connection_with_exclusions(
            src_ip, dst_ip, dst_port, ts_ns, allowlist, &empty,
        )
    }

    /// Records a newly initiated encrypted connection using the session's canonical
    /// `(client_ip, server_ip, server_port)`, honoring `allowlist`, plaintext infra
    /// port exclusions (`53`, `80`, `123`, `161`, `8080`), and exact `(server_ip, server_port)`
    /// exclusions (normalizing IPv4-mapped IPv6 addresses to IPv4).
    pub fn observe_new_connection_with_exclusions(
        &mut self,
        client_ip: IpAddr,
        server_ip: IpAddr,
        server_port: u16,
        ts_ns: u64,
        allowlist: &CidrAllowlist,
        excluded_endpoints: &HashSet<(IpAddr, u16)>,
    ) -> Option<WhisperBeaconAlert> {
        let canon_client = canonicalize_ip(client_ip);
        let canon_server = canonicalize_ip(server_ip);
        if allowlist.contains(canon_client)
            || allowlist.contains(canon_server)
            || is_excluded_infra_beacon_port(server_port)
            || excluded_endpoints.contains(&(canon_server, server_port))
        {
            return None;
        }

        let key = (canon_client, canon_server, server_port);
        if !self.tuples.contains_key(&key) && self.tuples.len() >= MAX_CROSS_FLOW_TUPLES {
            self.evict_one_lru();
        }

        let epoch = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        self.push_lru(key, epoch);

        let st = self
            .tuples
            .entry(key)
            .or_insert_with(|| CrossFlowTupleState {
                timestamps: VecDeque::with_capacity(CROSS_FLOW_HISTORY),
                last_seen_ns: ts_ns,
                touch_gen: epoch,
                last_alert_ns: None,
            });
        st.last_seen_ns = ts_ns;
        st.touch_gen = epoch;

        // Prune timestamps older than 30-minute window.
        while let Some(&front) = st.timestamps.front() {
            if ts_ns.saturating_sub(front) > CROSS_FLOW_WINDOW_NS {
                let _ = st.timestamps.pop_front();
            } else {
                break;
            }
        }
        if st.timestamps.len() >= CROSS_FLOW_HISTORY {
            let _ = st.timestamps.pop_front();
        }
        st.timestamps.push_back(ts_ns);

        if let Some(last_alert) = st.last_alert_ns
            && ts_ns.saturating_sub(last_alert) < CROSS_FLOW_WINDOW_NS
        {
            return None;
        }
        if st.timestamps.len() < CROSS_FLOW_MIN_CALLBACKS {
            return None;
        }

        let first = *st.timestamps.front()?;
        let last = *st.timestamps.back()?;
        let span_ns = last.saturating_sub(first);
        if span_ns == 0 {
            return None;
        }

        let mut iats_ms = Vec::with_capacity(st.timestamps.len() - 1);
        let mut prev = first;
        for &t in st.timestamps.iter().skip(1) {
            iats_ms.push(t.saturating_sub(prev) as f64 / 1_000_000.0);
            prev = t;
        }

        let (cv_iat, mean_iat_ms) = mean_and_cv(&iats_ms);
        // Cross-flow beacons typically sleep >= 1s with tight jitter (CV <= 0.25).
        if mean_iat_ms < 1_000.0 || cv_iat > 0.25 {
            return None;
        }

        let mut bins = vec![0.0f64; TIME_DFT_BINS];
        for &t in &st.timestamps {
            let rel = t.saturating_sub(first) as f64 / (span_ns as f64);
            let idx =
                ((rel * ((TIME_DFT_BINS - 1) as f64)).round() as usize).min(TIME_DFT_BINS - 1);
            if let Some(slot) = bins.get_mut(idx) {
                *slot += 1.0;
            }
        }
        let spec = dft_power_spectrum(&bins);
        if spec.peak_to_mean >= 3.0 {
            st.last_alert_ns = Some(ts_ns);
            return Some(WhisperBeaconAlert {
                spectral_concentration: spec.concentration,
                spectral_flatness: spec.flatness,
                mean_iat_ms,
                detail: format!(
                    "Whisper cross-flow tracker detected periodic C2 callbacks {canon_client}->{canon_server}:{server_port} (count={}, mean_iat={:.1}ms, cv={:.2}, peak_ratio={:.2})",
                    st.timestamps.len(),
                    mean_iat_ms,
                    cv_iat,
                    spec.peak_to_mean
                ),
            });
        }

        None
    }
}

#[derive(Debug, Clone, Copy)]
struct SpectrumMetrics {
    concentration: f64,
    flatness: f64,
    peak_to_mean: f64,
    ac_energy: f64,
}

fn dft_power_spectrum(signal: &[f64]) -> SpectrumMetrics {
    let n = signal.len();
    if n < 4 {
        return SpectrumMetrics {
            concentration: 0.0,
            flatness: 1.0,
            peak_to_mean: 0.0,
            ac_energy: 0.0,
        };
    }

    let mean = signal.iter().sum::<f64>() / (n as f64);
    let half = n / 2;
    let mut powers = Vec::with_capacity(half);
    let mut sum_p = 0.0f64;
    let mut max_p = 0.0f64;
    let mut sum_log_p = 0.0f64;
    let eps = 1e-12f64;

    for f in 1..=half {
        let mut re = 0.0f64;
        let mut im = 0.0f64;
        for (k, &x) in signal.iter().enumerate() {
            let centered = x - mean;
            let angle = TAU * (f as f64) * (k as f64) / (n as f64);
            re += centered * angle.cos();
            im -= centered * angle.sin();
        }
        let p = (re * re + im * im) / (n as f64);
        powers.push(p);
        sum_p += p;
        if p > max_p {
            max_p = p;
        }
        sum_log_p += (p + eps).ln();
    }

    if sum_p <= eps || powers.is_empty() {
        return SpectrumMetrics {
            concentration: 0.0,
            flatness: 1.0,
            peak_to_mean: 0.0,
            ac_energy: 0.0,
        };
    }

    let m = powers.len() as f64;
    let arith_mean = sum_p / m;
    let geom_mean = (sum_log_p / m).exp();
    let flatness = (geom_mean / arith_mean).clamp(0.0, 1.0);
    let concentration = (max_p / sum_p).clamp(0.0, 1.0);
    let peak_to_mean = max_p / arith_mean;

    SpectrumMetrics {
        concentration,
        flatness,
        peak_to_mean,
        ac_energy: sum_p,
    }
}

fn directional_iats(samples: &VecDeque<PacketSample>, is_c2s: bool) -> Vec<f64> {
    let mut out = Vec::new();
    let mut prev: Option<u64> = None;
    for s in samples {
        if s.is_c2s == is_c2s {
            if let Some(p) = prev {
                out.push(s.ts_ns.saturating_sub(p) as f64 / 1_000_000.0);
            }
            prev = Some(s.ts_ns);
        }
    }
    out
}

fn mean_and_cv(values: &[f64]) -> (f64, f64) {
    if values.is_empty() {
        return (1.0, 0.0);
    }
    let n = values.len() as f64;
    let mean = values.iter().sum::<f64>() / n;
    if mean <= 1e-9 {
        return (1.0, 0.0);
    }
    let var = values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / n;
    (var.sqrt() / mean, mean)
}

/// Alert emitted when [`HyperVisionGraph`] detects lateral sweeps or short-flow spraying.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HyperVisionAlert {
    pub src_ip: IpAddr,
    pub distinct_short_hosts: usize,
    pub distinct_short_ports: usize,
    pub detail: String,
}

/// Configurable bounds passed to [`HyperVisionGraph::observe_configured`].
#[derive(Debug, Clone, Copy)]
pub struct HyperVisionConfig {
    pub scan_target_threshold: usize,
    pub max_nodes: usize,
    pub max_edges: usize,
    pub window_ns: u64,
}

impl Default for HyperVisionConfig {
    fn default() -> Self {
        Self {
            scan_target_threshold: 8,
            max_nodes: MAX_HYPERVISION_NODES,
            max_edges: 65_536,
            window_ns: HYPERVISION_WINDOW_NS,
        }
    }
}

#[derive(Debug, Clone)]
struct EdgeStats {
    flow_count: u32,
    established_flows: u32,
    failed_or_short_flows: u32,
    packet_count: u64,
    byte_count: u64,
    last_seen_ns: u64,
    touch_gen: u64,
}

#[derive(Debug)]
struct SourceGraphNode {
    last_seen_ns: u64,
    touch_gen: u64,
    edges: HashMap<(IpAddr, u16), EdgeStats>,
    edge_lru: VecDeque<((IpAddr, u16), u64)>,
    edge_next_gen: u64,
    last_alert_ns: Option<u64>,
}

impl SourceGraphNode {
    fn push_edge_lru(&mut self, edge_key: (IpAddr, u16), epoch: u64) {
        self.edge_lru.push_back((edge_key, epoch));
        if self.edge_lru.len() > MAX_EDGES_PER_SOURCE * 4 {
            self.edge_lru
                .retain(|(k, g)| self.edges.get(k).is_some_and(|e| e.touch_gen == *g));
        }
    }

    fn evict_one_edge_lru(&mut self) -> bool {
        while let Some((k, g)) = self.edge_lru.pop_front() {
            if self.edges.get(&k).is_some_and(|e| e.touch_gen == g) {
                self.edges.remove(&k);
                return true;
            }
        }
        if let Some(any_key) = self.edges.keys().next().copied() {
            self.edges.remove(&any_key);
            return true;
        }
        false
    }
}

/// *HyperVision* bounded sliding-window directed flow interaction graph with
/// O(1) amortized generation-tagged LRU eviction (`R-L4-11`, `R-L4-C11`).
#[derive(Debug, Default)]
pub struct HyperVisionGraph {
    nodes: HashMap<IpAddr, SourceGraphNode>,
    lru: VecDeque<(IpAddr, u64)>,
    next_gen: u64,
    total_edges: usize,
}

impl HyperVisionGraph {
    #[must_use]
    pub fn new() -> Self {
        Self {
            nodes: HashMap::new(),
            lru: VecDeque::new(),
            next_gen: 1,
            total_edges: 0,
        }
    }

    #[must_use]
    pub fn active_nodes(&self) -> usize {
        self.nodes.len()
    }

    #[must_use]
    pub fn total_edges(&self) -> usize {
        self.total_edges
    }

    /// Expires source nodes inactive for longer than `window_ns`.
    pub fn expire(&mut self, now_ns: u64) {
        self.expire_with_window(now_ns, HYPERVISION_WINDOW_NS);
    }

    pub fn expire_with_window(&mut self, now_ns: u64, window_ns: u64) {
        let stale: Vec<IpAddr> = self
            .nodes
            .iter()
            .filter(|(_, n)| now_ns.saturating_sub(n.last_seen_ns) > window_ns)
            .map(|(ip, _)| *ip)
            .collect();
        for ip in stale {
            if let Some(removed) = self.nodes.remove(&ip) {
                self.total_edges = self.total_edges.saturating_sub(removed.edges.len());
            }
        }
    }

    fn push_node_lru(&mut self, ip: IpAddr, epoch: u64, max_nodes: usize) {
        self.lru.push_back((ip, epoch));
        let limit = max_nodes.saturating_mul(4).max(64);
        if self.lru.len() > limit {
            self.lru
                .retain(|(k, g)| self.nodes.get(k).is_some_and(|n| n.touch_gen == *g));
        }
    }

    fn evict_one_node_lru(&mut self, exclude: Option<IpAddr>) -> bool {
        while let Some((k, g)) = self.lru.pop_front() {
            if exclude == Some(k) {
                continue;
            }
            if self.nodes.get(&k).is_some_and(|n| n.touch_gen == g) {
                if let Some(removed) = self.nodes.remove(&k) {
                    self.total_edges = self.total_edges.saturating_sub(removed.edges.len());
                }
                return true;
            }
        }
        if let Some(any_key) = self.nodes.keys().copied().find(|&ip| exclude != Some(ip)) {
            if let Some(removed) = self.nodes.remove(&any_key) {
                self.total_edges = self.total_edges.saturating_sub(removed.edges.len());
            }
            return true;
        }
        false
    }

    /// Convenience wrapper recording a failed/short probe using default bounds and no allowlist.
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        dst_port: u16,
        is_new_flow: bool,
        bytes: usize,
        ts_ns: u64,
        scan_target_threshold: usize,
    ) -> Option<HyperVisionAlert> {
        let cfg = HyperVisionConfig {
            scan_target_threshold,
            ..HyperVisionConfig::default()
        };
        let empty = CidrAllowlist::default();
        self.observe_configured(
            src_ip,
            dst_ip,
            dst_port,
            is_new_flow,
            true,
            bytes,
            ts_ns,
            cfg,
            &empty,
        )
    }

    /// Records a directed flow interaction `src_ip -> (dst_ip, dst_port)` enforcing
    /// configured node/edge/window caps, allowlist CIDRs, and short/failed flow weighting.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_configured(
        &mut self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        dst_port: u16,
        is_new_flow: bool,
        is_failed_probe: bool,
        bytes: usize,
        ts_ns: u64,
        cfg: HyperVisionConfig,
        allowlist: &CidrAllowlist,
    ) -> Option<HyperVisionAlert> {
        self.observe_flow_outcome(
            src_ip,
            dst_ip,
            dst_port,
            is_failed_probe,
            !is_failed_probe && is_new_flow,
            1,
            bytes as u64,
            ts_ns,
            cfg,
            allowlist,
        )
    }

    /// Records the final or established outcome of a flow (`src_ip -> (dst_ip, dst_port)`),
    /// distinguishing completed `established_flows` from failed/short probes (`!established`
    /// expiration or `RST` with `<= 4` total bidirectional packets) (`R-L4-C11`).
    #[allow(clippy::too_many_arguments)]
    pub fn observe_flow_outcome(
        &mut self,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        dst_port: u16,
        is_failed_probe: bool,
        is_established_flow: bool,
        packets: u64,
        bytes: u64,
        ts_ns: u64,
        cfg: HyperVisionConfig,
        allowlist: &CidrAllowlist,
    ) -> Option<HyperVisionAlert> {
        let src_ip = canonicalize_ip(src_ip);
        let dst_ip = canonicalize_ip(dst_ip);
        if allowlist.contains(src_ip) {
            return None;
        }

        let max_nodes = cfg.max_nodes.max(16);
        let max_edges = cfg.max_edges.max(16);
        let window_ns = cfg.window_ns.max(1_000_000_000);

        if !self.nodes.contains_key(&src_ip) {
            while self.nodes.len() >= max_nodes {
                if !self.evict_one_node_lru(None) {
                    break;
                }
            }
        }

        let edge_key = (dst_ip, dst_port);
        let need_new_edge = self
            .nodes
            .get(&src_ip)
            .is_none_or(|n| !n.edges.contains_key(&edge_key));
        if need_new_edge {
            while self.total_edges >= max_edges {
                if !self.evict_one_node_lru(Some(src_ip)) {
                    break;
                }
            }
        }

        let node_epoch = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);
        self.push_node_lru(src_ip, node_epoch, max_nodes);

        let node = self.nodes.entry(src_ip).or_insert_with(|| SourceGraphNode {
            last_seen_ns: ts_ns,
            touch_gen: node_epoch,
            edges: HashMap::new(),
            edge_lru: VecDeque::new(),
            edge_next_gen: 1,
            last_alert_ns: None,
        });

        node.last_seen_ns = ts_ns;
        node.touch_gen = node_epoch;
        let before_edges = node.edges.len();
        node.edges
            .retain(|_, e| ts_ns.saturating_sub(e.last_seen_ns) <= window_ns);
        self.total_edges = self
            .total_edges
            .saturating_sub(before_edges.saturating_sub(node.edges.len()));

        if !node.edges.contains_key(&edge_key)
            && node.edges.len() >= MAX_EDGES_PER_SOURCE
            && node.evict_one_edge_lru()
        {
            self.total_edges = self.total_edges.saturating_sub(1);
        }

        let inserted = !node.edges.contains_key(&edge_key);
        if inserted && self.total_edges >= max_edges {
            return None;
        }
        let edge_epoch = node.edge_next_gen;
        node.edge_next_gen = node.edge_next_gen.wrapping_add(1);
        node.push_edge_lru(edge_key, edge_epoch);

        let edge = node.edges.entry(edge_key).or_insert_with(|| EdgeStats {
            flow_count: 0,
            established_flows: 0,
            failed_or_short_flows: 0,
            packet_count: 0,
            byte_count: 0,
            last_seen_ns: ts_ns,
            touch_gen: edge_epoch,
        });
        if inserted {
            self.total_edges = self.total_edges.saturating_add(1);
        }
        edge.flow_count = edge.flow_count.saturating_add(1);
        if is_failed_probe {
            edge.failed_or_short_flows = edge.failed_or_short_flows.saturating_add(1);
        } else if is_established_flow {
            edge.established_flows = edge.established_flows.saturating_add(1);
        }
        edge.packet_count = edge.packet_count.saturating_add(packets.max(1));
        edge.byte_count = edge.byte_count.saturating_add(bytes);
        edge.last_seen_ns = ts_ns;
        edge.touch_gen = edge_epoch;

        // Only failed/short probe observations can trigger lateral scan alerts.
        if !is_failed_probe {
            return None;
        }

        if let Some(last_alert) = node.last_alert_ns
            && ts_ns.saturating_sub(last_alert) < window_ns
        {
            return None;
        }

        let mut short_hosts: HashSet<IpAddr> = HashSet::new();
        let mut short_endpoints: usize = 0;

        for (&(d_ip, _d_port), stats) in &node.edges {
            let flows = u64::from(stats.flow_count.max(1));
            let avg_pkts = stats.packet_count / flows;
            // Only count edges dominated by failed/short probes (never established traffic).
            if stats.failed_or_short_flows > stats.established_flows
                && avg_pkts <= SHORT_FLOW_MAX_PACKETS_PER_FLOW
            {
                short_hosts.insert(d_ip);
                short_endpoints = short_endpoints.saturating_add(1);
            }
        }

        let threshold = cfg.scan_target_threshold.max(2);
        if short_hosts.len() >= threshold || short_endpoints >= threshold {
            node.last_alert_ns = Some(ts_ns);
            return Some(HyperVisionAlert {
                src_ip,
                distinct_short_hosts: short_hosts.len(),
                distinct_short_ports: short_endpoints,
                detail: format!(
                    "HyperVision graph detected lateral scan / short-flow spray from {src_ip} (short_hosts={}, short_endpoints={}, threshold={threshold})",
                    short_hosts.len(),
                    short_endpoints
                ),
            });
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn sample_flow_key(port: u16) -> FlowKey {
        FlowKey::canonical(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
            port,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)),
            443,
            6,
        )
        .0
    }

    #[test]
    fn whisper_flags_periodic_jittered_beacons_suppresses_tiny_keepalives_and_bulk() {
        let mut tracker = WhisperTracker::new();
        let key_bidir = sample_flow_key(40001);
        let jitters_ms: [i64; 10] = [0, 45, -60, 70, -40, 55, -50, 35, -65, 25];
        let mut ts_ns: u64 = 1_000_000_000;
        let mut alerted_bidir = false;
        for (i, &jitter_ms) in jitters_ms.iter().enumerate() {
            let req_len = 128 + (i % 3) * 8;
            if tracker
                .observe(key_bidir, req_len, FlowDirection::ClientToServer, ts_ns, 16)
                .is_some()
            {
                alerted_bidir = true;
            }
            ts_ns += 12_000_000;
            let resp_len = 240 + (i % 4) * 16;
            if tracker
                .observe(
                    key_bidir,
                    resp_len,
                    FlowDirection::ServerToClient,
                    ts_ns,
                    16,
                )
                .is_some()
            {
                alerted_bidir = true;
            }
            let sleep_ms = (1000i64 + jitter_ms) as u64;
            ts_ns += sleep_ms * 1_000_000;
        }
        assert!(
            alerted_bidir,
            "periodic bidirectional beacon should trigger Whisper"
        );

        // R-L4-11: Tiny constant-payload keepalives (16B every 1000ms) MUST be suppressed!
        let key_ka = sample_flow_key(40009);
        let mut ts_ka = 1_000_000_000u64;
        let mut alerted_ka = false;
        for _ in 0..20 {
            if tracker
                .observe(key_ka, 16, FlowDirection::ClientToServer, ts_ka, 16)
                .is_some()
            {
                alerted_ka = true;
            }
            ts_ka += 1_000_000_000;
        }
        assert!(
            !alerted_ka,
            "tiny constant-payload keepalive must be suppressed"
        );

        // Irregular bulk transfer -> NO alert.
        let key_bulk = sample_flow_key(40003);
        let bulk_pattern: [(usize, FlowDirection, u64); 24] = [
            (1448, FlowDirection::ServerToClient, 1),
            (1448, FlowDirection::ServerToClient, 2),
            (64, FlowDirection::ClientToServer, 3),
            (1448, FlowDirection::ServerToClient, 140),
            (890, FlowDirection::ServerToClient, 2),
            (1448, FlowDirection::ServerToClient, 1),
            (72, FlowDirection::ClientToServer, 420),
            (1448, FlowDirection::ServerToClient, 5),
            (310, FlowDirection::ClientToServer, 900),
            (1448, FlowDirection::ServerToClient, 3),
            (1448, FlowDirection::ServerToClient, 2),
            (512, FlowDirection::ServerToClient, 75),
            (60, FlowDirection::ClientToServer, 12),
            (1448, FlowDirection::ServerToClient, 1500),
            (1448, FlowDirection::ServerToClient, 2),
            (1024, FlowDirection::ServerToClient, 4),
            (64, FlowDirection::ClientToServer, 330),
            (1448, FlowDirection::ServerToClient, 1),
            (220, FlowDirection::ClientToServer, 80),
            (1448, FlowDirection::ServerToClient, 2),
            (1448, FlowDirection::ServerToClient, 1),
            (64, FlowDirection::ClientToServer, 640),
            (1300, FlowDirection::ServerToClient, 6),
            (95, FlowDirection::ClientToServer, 210),
        ];
        let mut ts_b: u64 = 1_000_000_000;
        let mut alerted_bulk = false;
        for (len, dir, dt_ms) in bulk_pattern {
            ts_b += dt_ms * 1_000_000;
            if tracker.observe(key_bulk, len, dir, ts_b, 16).is_some() {
                alerted_bulk = true;
            }
        }
        assert!(!alerted_bulk);

        // R-L4-11: Cross-flow short-connection HTTPS C2 callbacks (every 60s +/- 5% jitter).
        let mut cf = CrossFlowBeaconTracker::new();
        let src = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 50));
        let c2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
        let mut t = 1_000_000_000u64;
        let mut cf_alert = None;
        for j in [0i64, 2_000, -1_500, 1_000, -2_000, 1_500, -1_000] {
            if let Some(a) = cf.observe_new_connection(src, c2, 443, t) {
                cf_alert = Some(a);
            }
            t += (60_000 + j) as u64 * 1_000_000;
        }
        assert!(
            cf_alert.is_some(),
            "periodic short-connection cross-flow HTTPS callbacks should alert"
        );

        // R-L4-C11 / OWN-C03: Cross-flow tracker excludes ONLY traditional plaintext infra
        // ports (53, 80, 123, 161, 8080), allowlist CIDRs, and exact excluded endpoints.
        for port in [53u16, 80, 123, 161, 8080] {
            assert!(is_excluded_infra_beacon_port(port));
        }
        for port in [443u16, 4317, 4318, 6443, 8102, 8443, 8444, 8445, 8446, 9443] {
            assert!(
                !is_excluded_infra_beacon_port(port),
                "port {port} must NOT be hardcoded-excluded in is_excluded_infra_beacon_port"
            );
        }

        let cf_allow = CidrAllowlist::compile(&["10.0.0.50/32".to_string()]).expect("allowlist");
        let mut cf_filtered = CrossFlowBeaconTracker::new();
        let mut t2 = 1_000_000_000u64;
        for port in [53u16, 80, 123, 161, 8080] {
            for _ in 0..8 {
                assert!(
                    cf_filtered
                        .observe_new_connection(src, c2, port, t2)
                        .is_none(),
                    "plaintext infra port {port} must not false-positive in CrossFlowBeaconTracker"
                );
                t2 += 60_000_000_000;
            }
        }

        // External :8443 periodic C2 callbacks MUST alert (not blinded).
        let mut cf_8443 = CrossFlowBeaconTracker::new();
        let mut t_8443 = 1_000_000_000u64;
        let mut alerted_8443 = false;
        for _ in 0..8 {
            if cf_8443
                .observe_new_connection(src, c2, 8443, t_8443)
                .is_some()
            {
                alerted_8443 = true;
            }
            t_8443 += 60_000_000_000;
        }
        assert!(
            alerted_8443,
            "external :8443 periodic C2 beacon must trigger CrossFlowBeaconTracker"
        );

        // East-west RFC1918 / CGNAT / IPv6 ULA periodic beacons MUST alert when not excluded.
        let east_west_pairs: [(IpAddr, IpAddr, &str); 3] = [
            (
                IpAddr::V4(Ipv4Addr::new(10, 42, 0, 9)),
                IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1)),
                "RFC1918",
            ),
            (
                IpAddr::V4(Ipv4Addr::new(100, 64, 1, 10)),
                IpAddr::V4(Ipv4Addr::new(100, 64, 1, 20)),
                "CGNAT",
            ),
            (
                "fd00:10::1".parse().expect("v6 ula src"),
                "fd00:10::2".parse().expect("v6 ula dst"),
                "IPv6 ULA",
            ),
        ];
        for (ew_src, ew_dst, label) in east_west_pairs {
            let mut cf_ew = CrossFlowBeaconTracker::new();
            let mut t_ew = 1_000_000_000u64;
            let mut alerted_ew = false;
            for _ in 0..8 {
                if cf_ew
                    .observe_new_connection(ew_src, ew_dst, 9443, t_ew)
                    .is_some()
                {
                    alerted_ew = true;
                }
                t_ew += 60_000_000_000;
            }
            assert!(
                alerted_ew,
                "{label} east-west :9443 beacon must trigger CrossFlowBeaconTracker"
            );
        }

        // Exact endpoint exclusion suppresses 10.42.0.1:8444 (including ::ffff:10.42.0.1)
        // while keeping 10.42.0.1:8443 and 10.42.0.1:6443 active.
        let mut excluded = HashSet::new();
        excluded.insert((IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1)), 8444));
        let empty_allow = CidrAllowlist::default();
        let internal_cli = IpAddr::V4(Ipv4Addr::new(10, 42, 0, 9));
        let internal_gw = IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1));
        let internal_gw_mapped = IpAddr::V6(Ipv4Addr::new(10, 42, 0, 1).to_ipv6_mapped());
        let mut cf_ep = CrossFlowBeaconTracker::new();
        let mut t_ep = 1_000_000_000u64;
        for _ in 0..8 {
            assert!(
                cf_ep
                    .observe_new_connection_with_exclusions(
                        internal_cli,
                        internal_gw,
                        8444,
                        t_ep,
                        &empty_allow,
                        &excluded,
                    )
                    .is_none()
            );
            assert!(
                cf_ep
                    .observe_new_connection_with_exclusions(
                        internal_cli,
                        internal_gw_mapped,
                        8444,
                        t_ep,
                        &empty_allow,
                        &excluded,
                    )
                    .is_none()
            );
            t_ep += 60_000_000_000;
        }
        assert_eq!(cf_ep.active_tuples(), 0);
        for active_port in [8443u16, 6443] {
            let mut alerted = false;
            let mut t_p = 1_000_000_000u64;
            for _ in 0..8 {
                if cf_ep
                    .observe_new_connection_with_exclusions(
                        internal_cli,
                        internal_gw,
                        active_port,
                        t_p,
                        &empty_allow,
                        &excluded,
                    )
                    .is_some()
                {
                    alerted = true;
                }
                t_p += 60_000_000_000;
            }
            assert!(
                alerted,
                "10.42.0.1:{active_port} must still trigger when only 10.42.0.1:8444 is excluded"
            );
        }

        // Allowlisted dst_ip or src_ip MUST NOT alert.
        for _ in 0..8 {
            assert!(
                cf_filtered
                    .observe_new_connection_with_allowlist(src, c2, 443, t2, &cf_allow)
                    .is_none(),
                "allowlisted source IP must not alert in CrossFlowBeaconTracker"
            );
            assert!(
                cf_filtered
                    .observe_new_connection_with_allowlist(c2, src, 443, t2, &cf_allow)
                    .is_none(),
                "allowlisted destination IP must not alert in CrossFlowBeaconTracker"
            );
            t2 += 60_000_000_000;
        }
    }

    #[test]
    fn hypervision_detects_lateral_scan_and_honors_allowlist_and_edge_caps() {
        let mut graph = HyperVisionGraph::new();
        let src = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 5));
        let mut triggered = None;
        for host_octet in 1..=8u8 {
            let dst = IpAddr::V4(Ipv4Addr::new(10, 10, 0, 100 + host_octet));
            let ts = u64::from(host_octet) * 2_000_000_000;
            if let Some(alert) = graph.observe(src, dst, 445, true, 74, ts, 8) {
                triggered = Some(alert);
            }
        }
        let alert = triggered.expect("horizontal SMB scan across 8 hosts should trigger");
        assert_eq!(alert.src_ip, src);
        assert_eq!(alert.distinct_short_hosts, 8);

        // Allowlisted scanner (e.g. authorized vulnerability scanner CIDR) MUST NOT alert!
        let allowlist = CidrAllowlist::compile(&["10.10.0.0/24".to_string()]).expect("allowlist");
        let mut graph2 = HyperVisionGraph::new();
        let cfg = HyperVisionConfig::default();
        for host_octet in 1..=12u8 {
            let dst = IpAddr::V4(Ipv4Addr::new(10, 20, 0, host_octet));
            assert!(
                graph2
                    .observe_configured(
                        src,
                        dst,
                        445,
                        true,
                        true,
                        74,
                        u64::from(host_octet) * 1_000_000_000,
                        cfg,
                        &allowlist,
                    )
                    .is_none()
            );
        }

        // R-L4-C11: 50,000 spoofed-IP insertions into HyperVisionGraph & CrossFlowBeaconTracker
        // stay strictly bounded and run in O(1) amortized time!
        let mut hv_stress = HyperVisionGraph::new();
        let mut cf_stress = CrossFlowBeaconTracker::new();
        let empty_allow = CidrAllowlist::default();
        let stress_cfg = HyperVisionConfig {
            max_nodes: 4_096,
            max_edges: 8_192,
            ..HyperVisionConfig::default()
        };
        let dst_fixed = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        for i in 0..50_000u32 {
            let spoof_ip = IpAddr::V4(Ipv4Addr::from(0x0b00_0000u32.wrapping_add(i)));
            let ts = u64::from(i).saturating_mul(1_000);
            let _ = hv_stress.observe_flow_outcome(
                spoof_ip,
                dst_fixed,
                445,
                true,
                false,
                1,
                60,
                ts,
                stress_cfg,
                &empty_allow,
            );
            let _ = cf_stress.observe_new_connection(spoof_ip, dst_fixed, 443, ts);
        }
        assert!(hv_stress.active_nodes() <= 4_096);
        assert!(hv_stress.total_edges() <= 8_192);
        assert!(cf_stress.active_tuples() <= MAX_CROSS_FLOW_TUPLES);
    }

    #[test]
    fn hypervision_canonicalizes_ipv4_and_ipv4_mapped_ipv6_into_single_source_node() {
        let mut graph = HyperVisionGraph::new();
        let cfg = HyperVisionConfig {
            scan_target_threshold: 8,
            ..HyperVisionConfig::default()
        };
        let empty_allow = CidrAllowlist::default();

        let src_v4 = IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3));
        let src_mapped = IpAddr::V6(Ipv4Addr::new(10, 1, 2, 3).to_ipv6_mapped());

        // First 4 failed probes arrive as plain IPv4 `10.1.2.3`; next 4 arrive as
        // IPv4-mapped IPv6 `::ffff:10.1.2.3` (including an IPv4-mapped destination IP).
        let mut triggered = None;
        for host_octet in 1..=8u8 {
            let src = if host_octet <= 4 { src_v4 } else { src_mapped };
            let dst_v4 = Ipv4Addr::new(10, 1, 20, host_octet);
            let dst = if host_octet % 2 == 0 {
                IpAddr::V6(dst_v4.to_ipv6_mapped())
            } else {
                IpAddr::V4(dst_v4)
            };
            let ts = u64::from(host_octet) * 1_000_000_000;
            if let Some(alert) =
                graph.observe_flow_outcome(src, dst, 445, true, false, 1, 74, ts, cfg, &empty_allow)
            {
                triggered = Some(alert);
            }
        }

        assert_eq!(
            graph.active_nodes(),
            1,
            "IPv4 and IPv4-mapped IPv6 flows from 10.1.2.3 must merge into one source node"
        );
        let alert = triggered.expect(
            "mixed IPv4 + IPv4-mapped IPv6 probes across 8 hosts must merge and trigger HyperVision alert",
        );
        assert_eq!(alert.src_ip, src_v4);
        assert_eq!(alert.distinct_short_hosts, 8);
        assert_eq!(alert.distinct_short_ports, 8);

        // Allowlist compiled from IPv4 CIDR must also suppress IPv4-mapped IPv6 source probes.
        let allowlist = CidrAllowlist::compile(&["10.1.2.0/24".to_string()]).expect("allowlist");
        let mut graph_allow = HyperVisionGraph::new();
        for host_octet in 1..=10u8 {
            let dst = IpAddr::V4(Ipv4Addr::new(10, 1, 30, host_octet));
            assert!(
                graph_allow
                    .observe_flow_outcome(
                        src_mapped,
                        dst,
                        445,
                        true,
                        false,
                        1,
                        74,
                        u64::from(host_octet) * 1_000_000_000,
                        cfg,
                        &allowlist,
                    )
                    .is_none()
            );
        }
        assert_eq!(graph_allow.active_nodes(), 0);
    }
}
