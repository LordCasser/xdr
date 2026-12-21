#![forbid(unsafe_code)]
//! Pure-Rust `#![forbid(unsafe_code)]` passive network intrusion detection and
//! zero-copy DPI engine (`native` + `wasm32-unknown-unknown` + `linux-musl`).
//!
//! Strictly passive: this engine never modifies, injects, or drops packets.

pub mod carver;
pub mod community_id;
pub mod encrypted_radar;
pub mod frame;
pub mod matcher;
pub mod policy;
pub mod protocols;
pub mod reassembly;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use carver::{
    ActiveCarve, ExtractedFile, FileMagicKind, NON_MAGIC_CARVE_BUFFER_CUTOFF, detect_file_magic,
};
pub use community_id::{
    DEFAULT_COMMUNITY_ID_SEED, IP_PROTO_ICMP, IP_PROTO_ICMPV6, IP_PROTO_SCTP, IP_PROTO_TCP,
    IP_PROTO_UDP, canonicalize_ip, community_id_v1, community_id_v1_icmp, community_id_v1_ip,
};
pub use encrypted_radar::{
    CROSS_FLOW_WINDOW_NS, CrossFlowBeaconTracker, HYPERVISION_WINDOW_NS, HyperVisionAlert,
    HyperVisionConfig, HyperVisionGraph, MAX_CROSS_FLOW_TUPLES, WHISPER_WINDOW_SIZE,
    WhisperBeaconAlert, WhisperTracker, is_excluded_infra_beacon_port, is_internal_or_special_ip,
};
pub use frame::{
    DEFRAG_TTL_NS, DefragOutcome, FrameError, FrameView, IpDefragAlert, IpDefragPool,
    IpFragmentInfo, LinkType, MAX_DEFRAG_BYTES, MAX_DEFRAG_FRAGS_PER_GROUP, MAX_DEFRAG_GROUPS,
    MAX_IPV6_EXT_HEADERS, MAX_TUNNEL_LAYERS, PacketMeta, TcpHeader, TransportHeader, TunnelMeta,
    UdpHeader, compute_ipv4_checksum, compute_l4_checksum, parse_after_defrag, parse_frame,
    parse_frame_with_meta, parse_transport,
};
pub use matcher::{
    BytecodeOutcome, CidrAllowlist, CompiledNetSecPolicy, CompiledRuleDb, FuelCounter,
    MAX_RULE_DFA_BYTES, RuleEvalOutcome, RuleMatch, ThreatIntelDb, execute_bytecode,
};
pub use policy::{
    BinOp, DEFAULT_MAX_TOTAL_CARVE_BYTES, DpiRule, FieldMatchOp, FieldPredicate,
    MAX_BEACON_EXCLUDE_ENDPOINTS, MAX_POLICY_RULES, MAX_SLICE_EQ_BYTES, MAX_THREAT_INTEL_ENTRIES,
    NetSecPolicy, PassiveMode, PolicyError, ThreatIntelBundle, parse_beacon_exclude_endpoint,
    parse_ti_csv, parse_ti_stix21_json, parse_ti_text,
};
pub use protocols::discovery::{
    AssetClaim, AssetFact, AssetFactSource, AssetRegistry, SshKexTracker, contains_ssh_newkeys,
    ssh_kexinit_offers_none_cipher,
};
pub use protocols::dns::{
    DnsError, DnsTransaction, DnsTunnelTracker, MAX_DNS_POINTER_HOPS, TcpDnsFramer,
};
pub use protocols::http::{HttpSessionState, HttpTransaction};
pub use protocols::quic_initial::{
    QUIC_V1_INITIAL_SALT, QUIC_V1_VERSION, QUIC_V2_INITIAL_SALT, QUIC_V2_VERSION,
    QuicCryptoAssembler, QuicError, QuicInitialInfo, QuicInitialKeys, derive_initial_keys,
    is_valid_quic_server_packet, parse_quic_client_initial,
};
pub use protocols::smb_ftp_tftp::{MAX_SMB_SPARSE_ZERO_FILL, Smb2SessionState};
pub use protocols::tls_ja4::{
    TLS13_HELLO_RETRY_REQUEST_RANDOM, TlsClientHelloInfo, TlsHandshakeInfo, TlsParseError,
    TlsServerHelloInfo, contains_tls_application_data, is_null_cipher, parse_tls_handshake_message,
    parse_tls_record_handshake,
};
pub use protocols::{AppProtocol, ProtocolView, sniff_protocol};
pub use reassembly::{
    CLOSING_GRACE_NS, FlowDirection, FlowKey, GAP_IDLE_TIMEOUT_NS, HALF_OPEN_TIMEOUT_NS,
    MAX_TCP_WINDOW_JUMP, RECENT_DELIVERED_WINDOW_BYTES, Session, SessionTable, StreamEvent,
    TcpReassemblyResult, TcpStreamHalf,
};

use carver::CarveBudget;
use protocols::discovery::{parse_dhcp_fact, parse_mdns_facts, parse_nbns_facts, parse_ssh_banner};
use protocols::dns::parse_dns_message;
use protocols::smb_ftp_tftp::{TftpSessionState, parse_ftp_control};

/// Maximum buffered TLS handshake record bytes per direction before discarding.
const MAX_TLS_HANDSHAKE_BUF: usize = 18_432;
/// Maximum initial TCP bytes buffered per direction while `protocol == AppProtocol::Unknown`
/// to allow re-sniffing split headers / 2-byte TCP DNS length prefixes (`R-L4-C15`).
const MAX_TCP_SNIFF_BUF: usize = 64;

/// Intrusion detection finding emitted by [`NetSecWorker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntrusionFinding {
    pub rule_id: String,
    pub title: String,
    pub ioa_id: String,
    pub severity: u8,
    pub mode: PassiveMode,
    /// `true` in [`PassiveMode::Alerting`], `false` in [`PassiveMode::ObserveOnly`].
    pub forensic_capture: bool,
    pub community_id: String,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub ip_proto: u8,
    pub protocol: AppProtocol,
    pub detail: String,
    pub evidence: String,
    pub ts_ns: u64,
}

/// Session-level network telemetry record emitted on handshake completion, close, or eviction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowTelemetry {
    pub community_id: String,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub ip_proto: u8,
    pub protocol: AppProtocol,
    pub packets_c2s: u64,
    pub packets_s2c: u64,
    pub bytes_c2s: u64,
    pub bytes_s2c: u64,
    pub shunted: bool,
    pub gap_count: u64,
    /// Neutral TCP SYN/SYN-ACK round-trip time in milliseconds.
    pub xdr_rtt_ms: Option<f64>,
    pub tls_sni: Option<String>,
    pub tls_ja4: Option<String>,
    /// Neutral TLS ServerHello metadata fingerprint.
    pub xdr_tls_server_fp: Option<String>,
    pub ssh_banner: Option<String>,
    pub tunnel: TunnelMeta,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
}

/// Output produced by [`NetSecWorker::process_packet`] or [`NetSecWorker::flush_expired`].
#[derive(Debug, Default)]
pub struct WorkerOutput {
    pub community_id: Option<String>,
    /// Additional portless/fragment Community IDs linked to this packet when IP
    /// defragmentation completes (allowing forensic PCAP rings to stitch leading
    /// fragments to the reassembled 5-tuple flow, `R-L4-C18`).
    pub related_community_ids: Vec<String>,
    pub findings: Vec<IntrusionFinding>,
    pub flow_events: Vec<FlowTelemetry>,
    pub http_events: Vec<HttpTransaction>,
    pub dns_events: Vec<DnsTransaction>,
    pub extracted_files: Vec<ExtractedFile>,
}

/// Cumulative worker health and resource telemetry counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerStats {
    pub packets_processed: u64,
    pub bytes_processed: u64,
    pub malformed_frames: u64,
    pub bad_checksum_dropped: u64,
    pub tunnel_depth_exceeded: u64,
    pub ip_fragments_reassembled: u64,
    pub active_sessions: usize,
    pub sessions_evicted: u64,
    pub flows_shunted: u64,
    pub shunted_packets: u64,
    pub shunted_bytes: u64,
    pub tcp_gaps: u64,
    pub tcp_overlap_evasions: u64,
    pub paws_rejected: u64,
    pub spoofed_rst_dropped: u64,
    pub fuel_exhausted: u64,
    pub dns_loops_rejected: u64,
    pub files_carved: u64,
    pub findings_emitted: u64,
}

#[derive(Debug, Default)]
struct L7SessionState {
    protocol: AppProtocol,
    // Strict Early Flow Shunting eligibility flags (R-L4-06, R-L4-C05).
    tls_client_hello_seen: bool,
    tls_server_hello_seen: bool,
    tls_non_null_cipher: bool,
    tls_appdata_c2s: bool,
    tls_appdata_s2c: bool,
    ssh_banner_c2s: bool,
    ssh_banner_s2c: bool,
    ssh_newkeys_c2s: bool,
    ssh_newkeys_s2c: bool,
    ssh_none_cipher_seen: bool,
    ssh_kex_c2s: SshKexTracker,
    ssh_kex_s2c: SshKexTracker,
    quic_initial_parsed: bool,
    quic_version: Option<u32>,
    quic_server_handshake_seen: bool,
    // Initial TCP sniff prefix buffers (<= 64B per direction, R-L4-C15).
    sniff_c2s_buf: Vec<u8>,
    sniff_s2c_buf: Vec<u8>,
    sniff_c2s_done: bool,
    sniff_s2c_done: bool,
    // HyperVision / CrossFlow outcome deduplication (R-L4-C11).
    hypervision_recorded: bool,
    cross_flow_beacon_counted: bool,
    // Extracted metadata.
    tls_sni: Option<String>,
    tls_ja4: Option<String>,
    xdr_tls_server_fp: Option<String>,
    ssh_banner: Option<String>,
    tls_c2s_buf: Vec<u8>,
    tls_s2c_buf: Vec<u8>,
    tls_c2s_done: bool,
    tls_s2c_done: bool,
    http: Option<HttpSessionState>,
    tcp_dns_c2s: Option<TcpDnsFramer>,
    tcp_dns_s2c: Option<TcpDnsFramer>,
    smb: Option<Smb2SessionState>,
    ftp_filename: Option<String>,
    ftp_carve: Option<ActiveCarve>,
    tftp: Option<TftpSessionState>,
}

impl L7SessionState {
    fn has_active_carve(&self) -> bool {
        self.ftp_carve.is_some()
            || self
                .smb
                .as_ref()
                .is_some_and(Smb2SessionState::has_active_carve)
            || self
                .http
                .as_ref()
                .is_some_and(HttpSessionState::has_active_carve)
            || self
                .tftp
                .as_ref()
                .is_some_and(TftpSessionState::has_active_carve)
    }

    fn buffered_carve_bytes(&self) -> usize {
        self.ftp_carve
            .as_ref()
            .map_or(0, ActiveCarve::buffered_bytes)
            .saturating_add(
                self.smb
                    .as_ref()
                    .map_or(0, Smb2SessionState::buffered_carve_bytes),
            )
            .saturating_add(
                self.http
                    .as_ref()
                    .map_or(0, HttpSessionState::buffered_carve_bytes),
            )
            .saturating_add(
                self.tftp
                    .as_ref()
                    .map_or(0, TftpSessionState::buffered_carve_bytes),
            )
    }

    /// Strict R-L4-06 / R-L4-C05 shunting gate: ONLY mutually verified encrypted channels
    /// with bidirectional traffic may shunt; NEVER HTTP, SMB2, DNS, FTP, TFTP,
    /// DHCP, Unknown, TLS-NULL (incl. RFC 9150), SSH `"none"`, HRR-only TLS,
    /// non-QUIC UDP replies, or unidirectional/asymmetric flows.
    fn is_shunt_eligible(&self, packets_c2s: u64, packets_s2c: u64) -> bool {
        if packets_c2s == 0 || packets_s2c == 0 || self.has_active_carve() {
            return false;
        }
        match self.protocol {
            AppProtocol::Tls => {
                self.tls_client_hello_seen
                    && self.tls_server_hello_seen
                    && self.tls_non_null_cipher
                    && self.tls_appdata_c2s
                    && self.tls_appdata_s2c
            }
            AppProtocol::Ssh => {
                self.ssh_banner_c2s
                    && self.ssh_banner_s2c
                    && self.ssh_newkeys_c2s
                    && self.ssh_newkeys_s2c
                    && !self.ssh_none_cipher_seen
            }
            AppProtocol::Quic => self.quic_initial_parsed && self.quic_server_handshake_seen,
            _ => false,
        }
    }

    fn clear_for_shunt(&mut self) -> usize {
        let freed = self.buffered_carve_bytes();
        self.tls_c2s_buf.clear();
        self.tls_c2s_buf.shrink_to_fit();
        self.tls_s2c_buf.clear();
        self.tls_s2c_buf.shrink_to_fit();
        self.ssh_kex_c2s.clear_buf();
        self.ssh_kex_s2c.clear_buf();
        self.sniff_c2s_buf.clear();
        self.sniff_c2s_buf.shrink_to_fit();
        self.sniff_s2c_buf.clear();
        self.sniff_s2c_buf.shrink_to_fit();
        self.http = None;
        self.tcp_dns_c2s = None;
        self.tcp_dns_s2c = None;
        self.smb = None;
        self.ftp_carve = None;
        self.tftp = None;
        freed
    }

    fn snapshot_protocol_fields(&self) -> OwnedProtocolFields {
        let (http_method, http_uri, http_host, http_user_agent, http_status) =
            if let Some(http) = &self.http {
                (
                    http.last_method.clone(),
                    http.last_uri.clone(),
                    http.last_host.clone(),
                    http.last_user_agent.clone(),
                    http.last_status_str.clone(),
                )
            } else {
                (None, None, None, None, None)
            };
        OwnedProtocolFields {
            http_method,
            http_uri,
            http_host,
            http_user_agent,
            http_status,
            tls_sni: self.tls_sni.clone(),
            tls_ja4: self.tls_ja4.clone(),
            smb_path: self.smb.as_ref().and_then(|smb| smb.last_path.clone()),
            ssh_banner: self.ssh_banner.clone(),
        }
    }
}

#[derive(Debug, Default)]
struct OwnedProtocolFields {
    http_method: Option<String>,
    http_uri: Option<String>,
    http_host: Option<String>,
    http_user_agent: Option<String>,
    http_status: Option<String>,
    tls_sni: Option<String>,
    tls_ja4: Option<String>,
    smb_path: Option<String>,
    ssh_banner: Option<String>,
}

impl OwnedProtocolFields {
    fn as_view<'a>(
        &'a self,
        protocol: AppProtocol,
        dns_qname: Option<&'a str>,
    ) -> ProtocolView<'a> {
        ProtocolView {
            protocol,
            http_method: self.http_method.as_deref(),
            http_uri: self.http_uri.as_deref(),
            http_host: self.http_host.as_deref(),
            http_user_agent: self.http_user_agent.as_deref(),
            http_status: self.http_status.as_deref(),
            dns_qname,
            tls_sni: self.tls_sni.as_deref(),
            tls_ja4: self.tls_ja4.as_deref(),
            smb_path: self.smb_path.as_deref(),
            ssh_banner: self.ssh_banner.as_deref(),
        }
    }
}

fn output_carved_bytes(out: &WorkerOutput) -> usize {
    out.extracted_files
        .iter()
        .fold(0usize, |acc, f| acc.saturating_add(f.bytes.len()))
}

/// Top-level single-threaded packet processing worker suitable for per-core
/// `AF_PACKET` fanout threads, offline PCAP replay, and `wasm32` embedding.
#[derive(Debug)]
pub struct NetSecWorker {
    compiled: Arc<CompiledNetSecPolicy>,
    defrag: IpDefragPool,
    sessions: SessionTable<L7SessionState>,
    total_carve_bytes: usize,
    quic_crypto: QuicCryptoAssembler,
    dns_tunnel: DnsTunnelTracker,
    whisper: WhisperTracker,
    cross_flow_beacon: CrossFlowBeaconTracker,
    hypervision: HyperVisionGraph,
    assets: AssetRegistry,
    stats: WorkerStats,
}

impl NetSecWorker {
    /// Creates a new [`NetSecWorker`] bound to an immutable compiled policy.
    #[must_use]
    pub fn new(compiled: Arc<CompiledNetSecPolicy>) -> Self {
        let p = &compiled.policy;
        Self {
            sessions: SessionTable::new(
                p.max_sessions,
                p.max_ooo_bytes_per_flow,
                p.max_total_ooo_bytes,
            ),
            compiled,
            defrag: IpDefragPool::new(),
            total_carve_bytes: 0,
            quic_crypto: QuicCryptoAssembler::new(),
            dns_tunnel: DnsTunnelTracker::new(),
            whisper: WhisperTracker::new(),
            cross_flow_beacon: CrossFlowBeaconTracker::new(),
            hypervision: HyperVisionGraph::new(),
            assets: AssetRegistry::new(),
            stats: WorkerStats::default(),
        }
    }

    /// Returns total bytes currently buffered across all active in-memory file carves (`R-L4-C03`).
    #[must_use]
    pub fn total_carve_bytes(&self) -> usize {
        self.total_carve_bytes
    }

    /// Atomically swaps the active compiled policy (hot policy convergence).
    pub fn swap_policy(&mut self, compiled: Arc<CompiledNetSecPolicy>) {
        let p = &compiled.policy;
        self.sessions.update_limits(
            p.max_sessions,
            p.max_ooo_bytes_per_flow,
            p.max_total_ooo_bytes,
        );
        self.compiled = compiled;
    }

    /// Returns a reference to the active [`NetSecPolicy`].
    #[must_use]
    pub fn policy(&self) -> &NetSecPolicy {
        &self.compiled.policy
    }

    /// Returns a snapshot of cumulative worker telemetry counters.
    #[must_use]
    pub fn stats(&self) -> WorkerStats {
        let mut s = self.stats;
        s.active_sessions = self.sessions.len();
        s.sessions_evicted = self.sessions.sessions_evicted();
        s
    }

    /// Drains all newly observed or updated passive [`AssetClaim`] records.
    pub fn drain_asset_claims(&mut self) -> Vec<AssetClaim> {
        self.assets.drain_claims()
    }

    /// Processes one raw network frame captured at deterministic timestamp `ts_ns`
    /// with default [`PacketMeta`].
    pub fn process_packet(&mut self, ts_ns: u64, link_type: LinkType, raw: &[u8]) -> WorkerOutput {
        self.process_packet_with_meta(ts_ns, link_type, raw, PacketMeta::default())
    }

    /// Processes one raw network frame with capture-layer [`PacketMeta`]
    /// (`csum_not_ready`, hardware-stripped `vlan_tci`).
    pub fn process_packet_with_meta(
        &mut self,
        ts_ns: u64,
        link_type: LinkType,
        raw: &[u8],
        meta: PacketMeta,
    ) -> WorkerOutput {
        let mut out = WorkerOutput::default();
        self.stats.packets_processed = self.stats.packets_processed.saturating_add(1);
        self.stats.bytes_processed = self.stats.bytes_processed.saturating_add(raw.len() as u64);

        let unspec = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let initial_frame = match parse_frame_with_meta(link_type, raw, meta) {
            Ok(f) => f,
            Err(FrameError::TunnelDepthExceeded) => {
                self.stats.tunnel_depth_exceeded =
                    self.stats.tunnel_depth_exceeded.saturating_add(1);
                self.push_finding(
                    &mut out,
                    "builtin.tunnel.depth_evasion",
                    "Tunnel Nesting Depth Evasion Exceeded 3 Layers",
                    "IOA-NET-EVASION-04",
                    5,
                    "",
                    unspec,
                    unspec,
                    0,
                    0,
                    0,
                    AppProtocol::Unknown,
                    "packet exceeded maximum 3-layer tunnel encapsulation bound".to_string(),
                    String::new(),
                    ts_ns,
                );
                return out;
            }
            Err(FrameError::Ipv6ExtHeaderLimit) => {
                self.stats.malformed_frames = self.stats.malformed_frames.saturating_add(1);
                self.push_finding(
                    &mut out,
                    "builtin.ip.defrag_evasion",
                    "IPv6 Extension Header Chain Exceeded 8 Headers",
                    "IOA-NET-EVASION-07",
                    5,
                    "",
                    unspec,
                    unspec,
                    0,
                    0,
                    44,
                    AppProtocol::Unknown,
                    "IPv6 packet exceeded maximum 8 extension header limit".to_string(),
                    String::new(),
                    ts_ns,
                );
                return out;
            }
            Err(_) => {
                self.stats.malformed_frames = self.stats.malformed_frames.saturating_add(1);
                return out;
            }
        };

        // R-L4-01: Reject invalid non-zero IPv4/TCP/UDP checksums as evasion decoys!
        if initial_frame.bad_checksum {
            self.stats.bad_checksum_dropped = self.stats.bad_checksum_dropped.saturating_add(1);
            return out;
        }

        if initial_frame.tunnel.depth_limit_hit {
            self.stats.tunnel_depth_exceeded = self.stats.tunnel_depth_exceeded.saturating_add(1);
            let outer_cid = community_id_v1_ip(
                self.compiled.policy.community_id_seed,
                initial_frame.src_ip,
                initial_frame.dst_ip,
                initial_frame.ip_proto,
            );
            self.push_finding(
                &mut out,
                "builtin.tunnel.depth_evasion",
                "Tunnel Nesting Depth Evasion Exceeded 3 Layers",
                "IOA-NET-EVASION-04",
                5,
                &outer_cid,
                initial_frame.src_ip,
                initial_frame.dst_ip,
                0,
                0,
                initial_frame.ip_proto,
                AppProtocol::Unknown,
                "packet exceeded maximum 3-layer tunnel encapsulation bound".to_string(),
                format!("layers={}", initial_frame.tunnel.layers_stripped),
                ts_ns,
            );
        }

        // R-L4-02: Emit telemetry/finding on RFC 6946 IPv6 Atomic Fragment while continuing L4 DPI.
        if initial_frame.ipv6_atomic_fragment {
            let (sp, dp) = initial_frame.transport.ports();
            let cid = community_id_v1(
                self.compiled.policy.community_id_seed,
                initial_frame.src_ip,
                initial_frame.dst_ip,
                initial_frame.ip_proto,
                sp,
                dp,
            );
            self.push_finding(
                &mut out,
                "builtin.ip.ipv6_atomic_fragment",
                "RFC 6946 IPv6 Atomic Fragment Detected",
                "IOA-NET-EVASION-08",
                3,
                &cid,
                initial_frame.src_ip,
                initial_frame.dst_ip,
                sp,
                dp,
                initial_frame.ip_proto,
                AppProtocol::Unknown,
                "IPv6 Fragment Header with offset=0 and MF=0 traversed; continuing L4 inspection"
                    .to_string(),
                String::new(),
                ts_ns,
            );
        }

        // Handle fragmented IPv4/IPv6 packets + post-defrag IPv6 ext header & tunnel unwrapping.
        let owned_reassembled: Option<Vec<u8>>;
        let frame: FrameView<'_> = if let Some(frag) = initial_frame.fragment {
            let defrag_out = self.defrag.insert(ts_ns, &initial_frame);
            let frag_cid = community_id_v1_ip(
                self.compiled.policy.community_id_seed,
                initial_frame.src_ip,
                initial_frame.dst_ip,
                initial_frame.ip_proto,
            );
            for alert in defrag_out.alerts {
                let (rule_id, title, ioa_id, detail) = match alert {
                    IpDefragAlert::TinyFragment { detail } => (
                        "builtin.ip.tiny_fragment",
                        "IP Tiny Fragment Evasion Detected",
                        "IOA-NET-EVASION-02",
                        detail,
                    ),
                    IpDefragAlert::OverlapEvasion { detail } => (
                        "builtin.ip.overlap_evasion",
                        "IP Conflicting Fragment Overlap Evasion Detected",
                        "IOA-NET-EVASION-03",
                        detail,
                    ),
                    IpDefragAlert::DefragEvasion { detail } => (
                        "builtin.ip.defrag_evasion",
                        "IP Defragmentation Evasion Detected",
                        "IOA-NET-EVASION-07",
                        detail,
                    ),
                };
                self.push_finding(
                    &mut out,
                    rule_id,
                    title,
                    ioa_id,
                    5,
                    &frag_cid,
                    initial_frame.src_ip,
                    initial_frame.dst_ip,
                    0,
                    0,
                    initial_frame.ip_proto,
                    AppProtocol::Unknown,
                    detail,
                    String::new(),
                    ts_ns,
                );
            }

            let Some(buf) = defrag_out.reassembled else {
                out.community_id = Some(frag_cid);
                return out;
            };
            let first_proto = defrag_out
                .reassembled_proto
                .unwrap_or(initial_frame.ip_proto);
            // R-L4-C18: Record portless fragment Community ID(s) on `related_community_ids`
            // so forensic PCAP rings can stitch leading fragments to the reassembled 5-tuple!
            let first_frag_cid = community_id_v1_ip(
                self.compiled.policy.community_id_seed,
                initial_frame.src_ip,
                initial_frame.dst_ip,
                first_proto,
            );
            out.related_community_ids.push(first_frag_cid.clone());
            if frag_cid != first_frag_cid {
                out.related_community_ids.push(frag_cid.clone());
            }

            self.stats.ip_fragments_reassembled =
                self.stats.ip_fragments_reassembled.saturating_add(1);
            owned_reassembled = Some(buf);
            let Some(ref reasm_slice) = owned_reassembled else {
                return out;
            };
            match parse_after_defrag(
                initial_frame.src_ip,
                initial_frame.dst_ip,
                first_proto,
                initial_frame.ttl,
                frag.is_ipv6,
                reasm_slice,
                &initial_frame.tunnel,
                meta,
            ) {
                Ok(re_frame) => {
                    if re_frame.bad_checksum {
                        self.stats.bad_checksum_dropped =
                            self.stats.bad_checksum_dropped.saturating_add(1);
                        return out;
                    }
                    if re_frame.tunnel.depth_limit_hit {
                        self.stats.tunnel_depth_exceeded =
                            self.stats.tunnel_depth_exceeded.saturating_add(1);
                        self.push_finding(
                            &mut out,
                            "builtin.tunnel.depth_evasion",
                            "Tunnel Nesting Depth Evasion Exceeded 3 Layers",
                            "IOA-NET-EVASION-04",
                            5,
                            &frag_cid,
                            re_frame.src_ip,
                            re_frame.dst_ip,
                            0,
                            0,
                            re_frame.ip_proto,
                            AppProtocol::Unknown,
                            "defragmented packet exceeded maximum 3-layer tunnel bound".to_string(),
                            String::new(),
                            ts_ns,
                        );
                    }
                    re_frame
                }
                Err(FrameError::Ipv6ExtHeaderLimit) => {
                    self.push_finding(
                        &mut out,
                        "builtin.ip.defrag_evasion",
                        "Post-Defrag IPv6 Extension Header Chain Exceeded 8 Headers",
                        "IOA-NET-EVASION-07",
                        5,
                        &frag_cid,
                        initial_frame.src_ip,
                        initial_frame.dst_ip,
                        0,
                        0,
                        first_proto,
                        AppProtocol::Unknown,
                        "post-defrag IPv6 packet exceeded maximum 8 extension headers".to_string(),
                        String::new(),
                        ts_ns,
                    );
                    return out;
                }
                Err(FrameError::TunnelDepthExceeded) => {
                    self.stats.tunnel_depth_exceeded =
                        self.stats.tunnel_depth_exceeded.saturating_add(1);
                    self.push_finding(
                        &mut out,
                        "builtin.tunnel.depth_evasion",
                        "Post-Defrag Tunnel Nesting Depth Exceeded 3 Layers",
                        "IOA-NET-EVASION-04",
                        5,
                        &frag_cid,
                        initial_frame.src_ip,
                        initial_frame.dst_ip,
                        0,
                        0,
                        first_proto,
                        AppProtocol::Unknown,
                        "post-defrag packet exceeded maximum 3-layer tunnel bound".to_string(),
                        String::new(),
                        ts_ns,
                    );
                    return out;
                }
                Err(_) => {
                    self.stats.malformed_frames = self.stats.malformed_frames.saturating_add(1);
                    return out;
                }
            }
        } else {
            initial_frame
        };

        let transport = frame.transport;
        let payload = frame.payload;
        let (src_port, dst_port) = transport.ports();
        let seed = self.compiled.policy.community_id_seed;

        let (first_is_syn_ack, first_is_syn_only) = match transport {
            TransportHeader::Tcp(t) => (t.syn() && t.ack_flag(), t.syn() && !t.ack_flag()),
            _ => (false, false),
        };

        // Session lookup / creation (tunnel_domain isolated + SYN+ACK server orientation).
        let (flow_key, cid, dir, is_new_session, evicted_session) = {
            let (s, d, is_new, evicted) = self.sessions.get_or_create(
                seed,
                frame.src_ip,
                src_port,
                frame.dst_ip,
                dst_port,
                frame.ip_proto,
                &frame.tunnel,
                first_is_syn_ack,
                first_is_syn_only,
                ts_ns,
            );
            (s.key, s.community_id.clone(), d, is_new, evicted)
        };

        out.community_id = Some(cid.clone());
        out.related_community_ids.retain(|id| id != &cid);

        if let Some(evicted) = evicted_session {
            self.finalize_removed_session(evicted, ts_ns, &mut out);
        }

        // R-L4-03: Detect valid new SYN reusing a previously closed/reset 5-tuple!
        let mut reused_session = false;
        if let TransportHeader::Tcp(tcp) = transport
            && tcp.syn()
            && !tcp.ack_flag()
            && !is_new_session
            && self
                .sessions
                .get_mut(&flow_key)
                .is_some_and(|s| s.is_reusable_for_new_syn(tcp.seq))
        {
            self.finalize_live_session_carves(
                flow_key,
                &cid,
                frame.src_ip,
                frame.dst_ip,
                src_port,
                dst_port,
                frame.ip_proto,
                ts_ns,
                &mut out,
            );
            self.emit_flow_telemetry_if_needed(flow_key, true, &mut out);
            let (_, src_is_a) = FlowKey::canonical_with_domain(
                frame.src_ip,
                src_port,
                frame.dst_ip,
                dst_port,
                frame.ip_proto,
                frame.tunnel.tunnel_domain(),
            );
            let (freed_ooo, freed_carve) = if let Some(s) = self.sessions.get_mut(&flow_key) {
                let c = s.l7.buffered_carve_bytes();
                let o = s.reset_for_reuse(
                    frame.src_ip,
                    src_port,
                    frame.dst_ip,
                    dst_port,
                    src_is_a,
                    tcp.seq,
                    &frame.tunnel,
                    ts_ns,
                );
                (o, c)
            } else {
                (0, 0)
            };
            self.sessions.adjust_total_ooo(-(freed_ooo as isize));
            self.total_carve_bytes = self.total_carve_bytes.saturating_sub(freed_carve);
            self.sessions.mark_unestablished(&flow_key);
            reused_session = true;
        }
        let effective_dir = if reused_session {
            FlowDirection::ClientToServer
        } else {
            dir
        };

        // 1. Threat Intelligence IP / CIDR check (once per session incarnation).
        let need_ti_ip = self
            .sessions
            .get_mut(&flow_key)
            .is_some_and(|s| !s.ti_ip_checked);
        if need_ti_ip {
            if let Some(s) = self.sessions.get_mut(&flow_key) {
                s.ti_ip_checked = true;
            }
            for (ip, label) in [(frame.src_ip, "src_ip"), (frame.dst_ip, "dst_ip")] {
                if let Some(cidr) = self.compiled.threat_intel.match_ip(ip) {
                    let cidr_owned = cidr.to_string();
                    self.push_finding(
                        &mut out,
                        "ti.ip.match",
                        "Threat Intelligence Malicious IP Match",
                        "IOA-NET-TI-IP",
                        5,
                        &cid,
                        frame.src_ip,
                        frame.dst_ip,
                        src_port,
                        dst_port,
                        frame.ip_proto,
                        AppProtocol::Unknown,
                        format!("{label} {ip} matched TI CIDR `{cidr_owned}`"),
                        ip.to_string(),
                        ts_ns,
                    );
                }
            }
        }

        // 2. Stage 2: Transport dispatch + strict Retina Early Flow Shunting + TCP reassembly.
        //    Note (R-L4-C11): HyperVision outcomes are recorded on flow completion/RST/expiration
        //    (NEVER on active opening SYNs), and CrossFlowBeaconTracker applies allowlist CIDRs
        //    and excludes plaintext/infra ports and plaintext UDP protocols.
        match transport {
            TransportHeader::Tcp(tcp) => {
                self.process_tcp_packet(
                    flow_key,
                    &cid,
                    effective_dir,
                    tcp,
                    payload,
                    frame.ttl,
                    frame.src_ip,
                    frame.dst_ip,
                    src_port,
                    dst_port,
                    ts_ns,
                    &mut out,
                );
            }
            TransportHeader::Udp(_) => {
                self.process_udp_packet(
                    flow_key,
                    &cid,
                    effective_dir,
                    payload,
                    frame.src_ip,
                    frame.dst_ip,
                    src_port,
                    dst_port,
                    ts_ns,
                    &mut out,
                );
            }
            TransportHeader::Icmp { .. }
            | TransportHeader::IcmpV6 { .. }
            | TransportHeader::Other { .. }
            | TransportHeader::Fragment { .. } => {
                if let Some(s) = self.sessions.get_mut(&flow_key) {
                    update_counters(s, effective_dir, payload.len());
                }
                if !payload.is_empty() {
                    let view = ProtocolView::new(AppProtocol::Unknown);
                    self.run_rule_db(
                        payload,
                        &view,
                        &cid,
                        frame.src_ip,
                        frame.dst_ip,
                        src_port,
                        dst_port,
                        frame.ip_proto,
                        ts_ns,
                        &mut out,
                    );
                }
            }
        }

        out
    }

    /// Flushes timed-out HTTP pending requests, stalled TCP idle gaps, expired
    /// IP fragment groups, QUIC partial CRYPTO buffers, and idle/closing sessions.
    pub fn flush_expired(&mut self, now_ns: u64) -> WorkerOutput {
        let mut out = WorkerOutput::default();
        self.defrag.expire(now_ns);
        self.quic_crypto.expire(now_ns);
        self.dns_tunnel.expire(now_ns);
        self.cross_flow_beacon.expire(now_ns);

        let hv_window_ns = self
            .compiled
            .policy
            .hypervision_window_secs
            .saturating_mul(1_000_000_000);
        self.hypervision.expire_with_window(now_ns, hv_window_ns);

        let idle_timeout_ns = self
            .compiled
            .policy
            .session_idle_timeout_ms
            .saturating_mul(1_000_000);
        let pair_timeout_ns = self
            .compiled
            .policy
            .pair_timeout_ms
            .saturating_mul(1_000_000);

        self.whisper.expire(now_ns, idle_timeout_ns);

        // Flush HTTP PairTimeout orphan requests & stalled TCP idle gaps across live sessions.
        let mut ooo_delta_total = 0isize;
        let mut gap_deltas = 0u64;
        for session in self.sessions.iter_mut() {
            if let Some(http) = session.l7.http.as_mut() {
                let expired =
                    http.flush_pair_timeouts(now_ns, pair_timeout_ns, &session.community_id);
                out.http_events.extend(expired);
            }
            let r_c2s = session.c2s.flush_idle_gap(now_ns);
            let r_s2c = session.s2c.flush_idle_gap(now_ns);
            ooo_delta_total += r_c2s.ooo_bytes_delta + r_s2c.ooo_bytes_delta;
            gap_deltas = gap_deltas.saturating_add(r_c2s.gap_count + r_s2c.gap_count);
            session.gap_count = session
                .gap_count
                .saturating_add(r_c2s.gap_count + r_s2c.gap_count);
        }
        self.sessions.adjust_total_ooo(ooo_delta_total);
        self.stats.tcp_gaps = self.stats.tcp_gaps.saturating_add(gap_deltas);

        // Expire idle/half-open/closing sessions cleanly.
        let expired_sessions = self.sessions.expire_idle(now_ns, idle_timeout_ns);
        for session in expired_sessions {
            self.finalize_removed_session(session, now_ns, &mut out);
        }

        out
    }

    #[allow(clippy::too_many_arguments)]
    fn process_tcp_packet(
        &mut self,
        flow_key: FlowKey,
        cid: &str,
        dir: FlowDirection,
        tcp: TcpHeader,
        payload: &[u8],
        ttl: u8,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ts_ns: u64,
        out: &mut WorkerOutput,
    ) {
        // R-L4-03 & R-L4-C06: Context-aware RST validation BEFORE mutating session!
        // - Shunted flows bypass strict `tcp.seq == next_seq` while still enforcing TTL & PAWS.
        // - Uninitialized directions when peer is initialized require `ACK` within window.
        if tcp.rst() {
            let (valid_rst, proto_now) =
                self.sessions
                    .get_mut(&flow_key)
                    .map_or((true, AppProtocol::Unknown), |s| {
                        let (half, opp) = match dir {
                            FlowDirection::ClientToServer => (&s.c2s, &s.s2c),
                            FlowDirection::ServerToClient => (&s.s2c, &s.c2s),
                        };
                        (
                            half.is_valid_rst_with_peer(opp, tcp, ttl, s.shunted),
                            s.l7.protocol,
                        )
                    });
            if !valid_rst {
                self.stats.spoofed_rst_dropped = self.stats.spoofed_rst_dropped.saturating_add(1);
                self.push_finding(
                    out,
                    "builtin.tcp.spoofed_rst_anomaly",
                    "Spoofed Out-of-Window or Low-TTL TCP RST Rejected",
                    "IOA-NET-EVASION-06",
                    4,
                    cid,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    IP_PROTO_TCP,
                    proto_now,
                    format!(
                        "rejected non-RFC-5961 TCP RST (seq={}, ttl={ttl}) without tearing down session",
                        tcp.seq
                    ),
                    format!("seq={} ttl={ttl}", tcp.seq),
                    ts_ns,
                );
                return;
            }

            // Valid RST enters delayed teardown grace period (CLOSING_GRACE_NS).
            let hv_info = if let Some(s) = self.sessions.get_mut(&flow_key) {
                update_counters(s, dir, payload.len());
                if s.closing_since_ns.is_none() {
                    s.closing_since_ns = Some(ts_ns);
                }
                let total_pkts = s.packets_c2s.saturating_add(s.packets_s2c);
                let total_bytes = s.bytes_c2s.saturating_add(s.bytes_s2c);
                let should_record_hv = !s.l7.hypervision_recorded;
                if should_record_hv {
                    s.l7.hypervision_recorded = true;
                }
                if should_record_hv {
                    let is_failed_probe = !s.established || total_pkts <= 4;
                    Some((
                        s.client_ip,
                        s.server_ip,
                        s.client_port,
                        s.server_port,
                        s.l7.protocol,
                        is_failed_probe,
                        s.established && !is_failed_probe,
                        total_pkts,
                        total_bytes,
                    ))
                } else {
                    None
                }
            } else {
                None
            };
            if let Some((c_ip, s_ip, c_port, s_port, proto, is_failed, is_est, pkts, bytes)) =
                hv_info
            {
                self.record_hypervision_outcome(
                    cid,
                    c_ip,
                    s_ip,
                    c_port,
                    s_port,
                    IP_PROTO_TCP,
                    proto,
                    is_failed,
                    is_est,
                    pkts,
                    bytes,
                    ts_ns,
                    out,
                );
            }
            self.finalize_live_session_carves(
                flow_key,
                cid,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                IP_PROTO_TCP,
                ts_ns,
                out,
            );
            self.emit_flow_telemetry_if_needed(flow_key, true, out);
            return;
        }

        // Retina Early Flow Shunting fast-path (only reachable if strict R-L4-06/C05 gate passed).
        let is_shunted = self.sessions.get_mut(&flow_key).is_some_and(|s| s.shunted);
        if is_shunted {
            if let Some(s) = self.sessions.get_mut(&flow_key) {
                update_counters(s, dir, payload.len());
            }
            self.stats.shunted_packets = self.stats.shunted_packets.saturating_add(1);
            self.stats.shunted_bytes = self
                .stats
                .shunted_bytes
                .saturating_add(payload.len() as u64);
            self.observe_whisper(
                flow_key,
                cid,
                payload.len(),
                dir,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                IP_PROTO_TCP,
                ts_ns,
                out,
            );
            if tcp.fin() {
                let hv_info = if let Some(s) = self.sessions.get_mut(&flow_key) {
                    if s.closing_since_ns.is_none() {
                        s.closing_since_ns = Some(ts_ns);
                    }
                    if !s.l7.hypervision_recorded {
                        s.l7.hypervision_recorded = true;
                        Some((
                            s.client_ip,
                            s.server_ip,
                            s.client_port,
                            s.server_port,
                            s.l7.protocol,
                            s.packets_c2s.saturating_add(s.packets_s2c),
                            s.bytes_c2s.saturating_add(s.bytes_s2c),
                        ))
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((c_ip, s_ip, c_port, s_port, proto, pkts, bytes)) = hv_info {
                    self.record_hypervision_outcome(
                        cid,
                        c_ip,
                        s_ip,
                        c_port,
                        s_port,
                        IP_PROTO_TCP,
                        proto,
                        false,
                        true,
                        pkts,
                        bytes,
                        ts_ns,
                        out,
                    );
                }
                self.emit_flow_telemetry_if_needed(flow_key, true, out);
            }
            return;
        }

        // R-L4-C02: Pre-validate sender eligibility for `advance_by_peer_ack` BEFORE
        // `ingest_segment` mutates `self_half.initialized` / `next_seq`, and ONLY run
        // `advance_by_peer_ack` AFTER the sender segment is validated and accepted!
        let sender_ack_eligible = tcp.ack_flag()
            && self.sessions.get_mut(&flow_key).is_some_and(|s| {
                let self_half = match dir {
                    FlowDirection::ClientToServer => &s.c2s,
                    FlowDirection::ServerToClient => &s.s2c,
                };
                self_half.is_valid_ack_sender(tcp, ttl)
            });

        // Bounded bidirectional TCP reassembly with PAWS, TTL-drop, highest-offset OOO eviction.
        let max_flow_ooo = self.sessions.max_ooo_bytes_per_flow();
        let global_avail = self.sessions.global_ooo_available();
        let reasm = {
            let Some(s) = self.sessions.get_mut(&flow_key) else {
                return;
            };
            let half = match dir {
                FlowDirection::ClientToServer => &mut s.c2s,
                FlowDirection::ServerToClient => &mut s.s2c,
            };
            let r = half.ingest_segment(tcp, payload, ttl, ts_ns, max_flow_ooo, global_avail);
            if r.gap_count > 0 {
                s.gap_count = s.gap_count.saturating_add(r.gap_count);
            }
            r
        };
        self.sessions.adjust_total_ooo(reasm.ooo_bytes_delta);

        if reasm.paws_rejected {
            self.stats.paws_rejected = self.stats.paws_rejected.saturating_add(1);
            return;
        }

        let proto_now = self
            .sessions
            .get_mut(&flow_key)
            .map_or(AppProtocol::Unknown, |s| s.l7.protocol);

        if reasm.ttl_drop_anomaly {
            self.push_finding(
                out,
                "builtin.tcp.ttl_evasion_anomaly",
                "Sudden IP TTL Drop on TCP Segment (TTL Decoy Evasion)",
                "IOA-NET-EVASION-09",
                5,
                cid,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                IP_PROTO_TCP,
                proto_now,
                format!("rejected TCP segment with sudden TTL drop (ttl={ttl})"),
                format!("seq={} ttl={ttl}", tcp.seq),
                ts_ns,
            );
            return;
        }

        // Update counters & handshake RTT, promoting into `established_lru` via `mark_established` (R-L4-C19).
        let should_establish = if let Some(s) = self.sessions.get_mut(&flow_key) {
            update_counters(s, dir, payload.len());
            s.observe_tcp_handshake(dir, tcp, ts_ns)
        } else {
            false
        };
        if should_establish {
            self.sessions.mark_established(&flow_key);
        }

        if reasm.gap_overflow {
            self.push_finding(
                out,
                "builtin.tcp.gap_overflow",
                "TCP Out-of-Order Buffer Overflow (Highest-Offset Evicted, Head Anchored)",
                "IOA-NET-EVASION-05",
                4,
                cid,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                IP_PROTO_TCP,
                proto_now,
                "TCP out-of-order buffer reached budget; evicted furthest-ahead segments while keeping next_seq anchored at missing head".to_string(),
                format!("seq={} len={}", tcp.seq, payload.len()),
                ts_ns,
            );
        }

        if reasm.gap_count > 0 {
            self.stats.tcp_gaps = self.stats.tcp_gaps.saturating_add(reasm.gap_count);
        }

        if reasm.overlap_evasion {
            self.stats.tcp_overlap_evasions = self.stats.tcp_overlap_evasions.saturating_add(1);
            self.push_finding(
                out,
                "builtin.tcp.overlap_evasion",
                "TCP Conflicting Payload Overlap Evasion Detected",
                "IOA-NET-EVASION-01",
                5,
                cid,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                IP_PROTO_TCP,
                proto_now,
                "TCP segment overlaps previously seen sequence range with conflicting payload bytes".to_string(),
                format!("seq={} len={}", tcp.seq, payload.len()),
                ts_ns,
            );
        }

        self.dispatch_stream_events(
            flow_key,
            cid,
            dir,
            reasm.events,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            ts_ns,
            out,
        );

        // R-L4-C02: Advance opposite half's OOO gap ONLY AFTER validating/accepting
        // the sender's packet on its own initialized half!
        if sender_ack_eligible {
            let opp_dir = match dir {
                FlowDirection::ClientToServer => FlowDirection::ServerToClient,
                FlowDirection::ServerToClient => FlowDirection::ClientToServer,
            };
            let opp_ack_res = self.sessions.get_mut(&flow_key).map(|s| {
                let opp_half = match opp_dir {
                    FlowDirection::ClientToServer => &mut s.c2s,
                    FlowDirection::ServerToClient => &mut s.s2c,
                };
                let r = opp_half.advance_by_peer_ack(tcp.ack);
                if r.gap_count > 0 {
                    s.gap_count = s.gap_count.saturating_add(r.gap_count);
                }
                r
            });
            if let Some(r_opp) = opp_ack_res {
                self.sessions.adjust_total_ooo(r_opp.ooo_bytes_delta);
                if r_opp.gap_count > 0 {
                    self.stats.tcp_gaps = self.stats.tcp_gaps.saturating_add(r_opp.gap_count);
                }
                if !r_opp.events.is_empty() {
                    self.dispatch_stream_events(
                        flow_key,
                        cid,
                        opp_dir,
                        r_opp.events,
                        dst_ip,
                        src_ip,
                        dst_port,
                        src_port,
                        ts_ns,
                        out,
                    );
                }
            }
        }

        self.maybe_record_cross_flow_beacon(flow_key, cid, IP_PROTO_TCP, ts_ns, out);
        let proto_after = self
            .sessions
            .get_mut(&flow_key)
            .map_or(AppProtocol::Unknown, |s| s.l7.protocol);
        if matches!(proto_after, AppProtocol::Tls | AppProtocol::Ssh) && !payload.is_empty() {
            self.observe_whisper(
                flow_key,
                cid,
                payload.len(),
                dir,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                IP_PROTO_TCP,
                ts_ns,
                out,
            );
        }

        // Check strict R-L4-06 / R-L4-C05 Retina Early Flow Shunting eligibility.
        self.maybe_shunt_flow(flow_key);

        // R-L4-C11: Record established long-lived flow in HyperVision once bidirectional
        // traffic exceeds the short-probe packet bound (> 4 packets).
        let established_hv = if let Some(s) = self.sessions.get_mut(&flow_key) {
            let total_pkts = s.packets_c2s.saturating_add(s.packets_s2c);
            if s.established && !s.l7.hypervision_recorded && total_pkts > 4 {
                s.l7.hypervision_recorded = true;
                Some((
                    s.client_ip,
                    s.server_ip,
                    s.client_port,
                    s.server_port,
                    s.l7.protocol,
                    total_pkts,
                    s.bytes_c2s.saturating_add(s.bytes_s2c),
                ))
            } else {
                None
            }
        } else {
            None
        };
        if let Some((c_ip, s_ip, c_port, s_port, proto, pkts, bytes)) = established_hv {
            self.record_hypervision_outcome(
                cid,
                c_ip,
                s_ip,
                c_port,
                s_port,
                IP_PROTO_TCP,
                proto,
                false,
                true,
                pkts,
                bytes,
                ts_ns,
                out,
            );
        }

        if tcp.fin() {
            let fin_hv = if let Some(s) = self.sessions.get_mut(&flow_key) {
                if s.closing_since_ns.is_none() {
                    s.closing_since_ns = Some(ts_ns);
                }
                if !s.l7.hypervision_recorded {
                    s.l7.hypervision_recorded = true;
                    Some((
                        s.client_ip,
                        s.server_ip,
                        s.client_port,
                        s.server_port,
                        s.l7.protocol,
                        !s.established,
                        s.established,
                        s.packets_c2s.saturating_add(s.packets_s2c),
                        s.bytes_c2s.saturating_add(s.bytes_s2c),
                    ))
                } else {
                    None
                }
            } else {
                None
            };
            if let Some((c_ip, s_ip, c_port, s_port, proto, is_failed, is_est, pkts, bytes)) =
                fin_hv
            {
                self.record_hypervision_outcome(
                    cid,
                    c_ip,
                    s_ip,
                    c_port,
                    s_port,
                    IP_PROTO_TCP,
                    proto,
                    is_failed,
                    is_est,
                    pkts,
                    bytes,
                    ts_ns,
                    out,
                );
            }
            self.finalize_live_session_carves(
                flow_key,
                cid,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                IP_PROTO_TCP,
                ts_ns,
                out,
            );
            self.emit_flow_telemetry_if_needed(flow_key, true, out);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_stream_events(
        &mut self,
        flow_key: FlowKey,
        cid: &str,
        dir: FlowDirection,
        events: Vec<StreamEvent>,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ts_ns: u64,
        out: &mut WorkerOutput,
    ) {
        for ev in events {
            match ev {
                StreamEvent::Gap { .. } => {
                    let mut freed_carve = 0usize;
                    if let Some(s) = self.sessions.get_mut(&flow_key) {
                        if let Some(http) = s.l7.http.as_mut() {
                            freed_carve = freed_carve.saturating_add(http.on_gap(dir));
                        }
                        if let Some(smb) = s.l7.smb.as_mut() {
                            smb.on_gap(dir);
                        }
                        if dir == FlowDirection::ClientToServer {
                            if let Some(td) = s.l7.tcp_dns_c2s.as_mut() {
                                td.on_gap();
                            }
                            s.l7.tls_c2s_buf.clear();
                            s.l7.ssh_kex_c2s.on_gap();
                            s.l7.sniff_c2s_buf.clear();
                        } else {
                            if let Some(td) = s.l7.tcp_dns_s2c.as_mut() {
                                td.on_gap();
                            }
                            s.l7.tls_s2c_buf.clear();
                            s.l7.ssh_kex_s2c.on_gap();
                            s.l7.sniff_s2c_buf.clear();
                        }
                    }
                    self.total_carve_bytes = self.total_carve_bytes.saturating_sub(freed_carve);
                }
                StreamEvent::Data(chunk) => {
                    self.process_l7_chunk(
                        flow_key,
                        cid,
                        dir,
                        false,
                        &chunk,
                        src_ip,
                        dst_ip,
                        src_port,
                        dst_port,
                        IP_PROTO_TCP,
                        ts_ns,
                        out,
                    );
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_udp_packet(
        &mut self,
        flow_key: FlowKey,
        cid: &str,
        dir: FlowDirection,
        payload: &[u8],
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ts_ns: u64,
        out: &mut WorkerOutput,
    ) {
        let shunted = {
            let Some(s) = self.sessions.get_mut(&flow_key) else {
                return;
            };
            update_counters(s, dir, payload.len());
            s.shunted
        };

        if shunted {
            self.stats.shunted_packets = self.stats.shunted_packets.saturating_add(1);
            self.stats.shunted_bytes = self
                .stats
                .shunted_bytes
                .saturating_add(payload.len() as u64);
            self.observe_whisper(
                flow_key,
                cid,
                payload.len(),
                dir,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                IP_PROTO_UDP,
                ts_ns,
                out,
            );
            return;
        }

        if !payload.is_empty() {
            self.process_l7_chunk(
                flow_key,
                cid,
                dir,
                true,
                payload,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                IP_PROTO_UDP,
                ts_ns,
                out,
            );
        }

        self.maybe_record_cross_flow_beacon(flow_key, cid, IP_PROTO_UDP, ts_ns, out);
        let proto_after = self
            .sessions
            .get_mut(&flow_key)
            .map_or(AppProtocol::Unknown, |s| s.l7.protocol);
        if matches!(proto_after, AppProtocol::Quic | AppProtocol::Unknown) && !payload.is_empty() {
            self.observe_whisper(
                flow_key,
                cid,
                payload.len(),
                dir,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                IP_PROTO_UDP,
                ts_ns,
                out,
            );
        }

        self.maybe_shunt_flow(flow_key);
    }

    #[allow(clippy::too_many_arguments)]
    fn process_l7_chunk(
        &mut self,
        flow_key: FlowKey,
        cid: &str,
        dir: FlowDirection,
        is_udp: bool,
        chunk: &[u8],
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ip_proto: u8,
        ts_ns: u64,
        out: &mut WorkerOutput,
    ) {
        let mut proto = self
            .sessions
            .get_mut(&flow_key)
            .map_or(AppProtocol::Unknown, |s| s.l7.protocol);

        // Port-as-Hint L7 sniffing (magic/grammar FIRST), with R-L4-C15 64-byte initial
        // TCP direction buffering so split 2-byte TCP DNS length prefixes, HTTP methods,
        // SSH banners, TLS headers, or NetBIOS SMB2 headers re-sniff cleanly!
        let owned_sniffed: Vec<u8>;
        let effective_chunk: &[u8] = if proto == AppProtocol::Unknown {
            if is_udp {
                let detected = sniff_protocol(chunk, true, src_port, dst_port);
                if detected != AppProtocol::Unknown {
                    proto = detected;
                    if let Some(s) = self.sessions.get_mut(&flow_key) {
                        s.l7.protocol = detected;
                    }
                }
                chunk
            } else if let Some(s) = self.sessions.get_mut(&flow_key) {
                let (sbuf, sdone) = match dir {
                    FlowDirection::ClientToServer => {
                        (&mut s.l7.sniff_c2s_buf, &mut s.l7.sniff_c2s_done)
                    }
                    FlowDirection::ServerToClient => {
                        (&mut s.l7.sniff_s2c_buf, &mut s.l7.sniff_s2c_done)
                    }
                };
                if !*sdone && !sbuf.is_empty() {
                    let mut combined = Vec::with_capacity(sbuf.len().saturating_add(chunk.len()));
                    combined.extend_from_slice(sbuf);
                    combined.extend_from_slice(chunk);
                    let detected = sniff_protocol(&combined, false, src_port, dst_port);
                    if detected != AppProtocol::Unknown {
                        proto = detected;
                        s.l7.protocol = detected;
                        sbuf.clear();
                        *sdone = true;
                        owned_sniffed = combined;
                        &owned_sniffed
                    } else {
                        if combined.len() <= MAX_TCP_SNIFF_BUF {
                            *sbuf = combined;
                        } else {
                            sbuf.clear();
                            *sdone = true;
                        }
                        chunk
                    }
                } else {
                    let detected = sniff_protocol(chunk, false, src_port, dst_port);
                    if detected != AppProtocol::Unknown {
                        proto = detected;
                        s.l7.protocol = detected;
                        *sdone = true;
                    } else if !*sdone {
                        if chunk.len() <= MAX_TCP_SNIFF_BUF {
                            sbuf.extend_from_slice(chunk);
                        } else {
                            *sdone = true;
                        }
                    }
                    chunk
                }
            } else {
                chunk
            }
        } else {
            chunk
        };

        let max_carve = self.compiled.policy.max_carve_file_bytes;
        let max_total_carve = self.compiled.policy.max_total_carve_bytes;
        let mut dns_qname_owned: Option<String> = None;
        let mut extra_decoded_bodies: Vec<(Vec<u8>, u64)> = Vec::new();
        let mut single_http_msg_id: Option<u64> = None;

        match proto {
            AppProtocol::Http => {
                let feed_out = {
                    let Some(s) = self.sessions.get_mut(&flow_key) else {
                        return;
                    };
                    let http = s.l7.http.get_or_insert_with(HttpSessionState::new);
                    let mut budget = CarveBudget::new(&mut self.total_carve_bytes, max_total_carve);
                    http.feed_with_budget(
                        dir,
                        effective_chunk,
                        cid,
                        ts_ns,
                        max_carve,
                        &mut budget,
                        &self.compiled.threat_intel,
                    )
                };

                for anomaly in feed_out.smuggling_anomalies {
                    self.push_finding(
                        out,
                        "builtin.http.smuggling_anomaly",
                        "HTTP Request/Response Smuggling or Decompression Anomaly",
                        "IOA-NET-HTTP-SMUGGLE",
                        5,
                        cid,
                        src_ip,
                        dst_ip,
                        src_port,
                        dst_port,
                        ip_proto,
                        AppProtocol::Http,
                        anomaly,
                        truncate_ascii(effective_chunk, 120),
                        ts_ns,
                    );
                }

                if let Some(host) = feed_out.observed_host {
                    let host_only = host.split(':').next().unwrap_or(&host);
                    if let Some(dom) = self.compiled.threat_intel.match_domain(host_only) {
                        let dom_owned = dom.to_string();
                        self.push_finding(
                            out,
                            "ti.domain.match",
                            "Threat Intelligence Malicious HTTP Host Match",
                            "IOA-NET-TI-DOMAIN",
                            5,
                            cid,
                            src_ip,
                            dst_ip,
                            src_port,
                            dst_port,
                            ip_proto,
                            AppProtocol::Http,
                            format!("HTTP Host `{host}` matched TI domain `{dom_owned}`"),
                            host,
                            ts_ns,
                        );
                    }
                }
                if let Some(banner) = feed_out.observed_server_banner {
                    self.assets.observe(AssetFact {
                        ip: src_ip,
                        source: AssetFactSource::HttpServer,
                        hostname: None,
                        domain: None,
                        os_hint: None,
                        service_banner: Some(banner),
                        dhcp_fingerprint: None,
                        observed_port: Some(src_port),
                        ts_ns,
                    });
                }
                for (carved, ti_hit) in feed_out.carved_files {
                    self.handle_carved_file(
                        carved, ti_hit, src_ip, dst_ip, src_port, dst_port, ip_proto, ts_ns, out,
                    );
                }
                single_http_msg_id = feed_out.single_msg_id;
                extra_decoded_bodies = feed_out
                    .decoded_bodies
                    .into_iter()
                    .enumerate()
                    .map(|(i, b)| {
                        (
                            b,
                            feed_out.decoded_body_msg_ids.get(i).copied().unwrap_or(0),
                        )
                    })
                    .collect();
                out.http_events.extend(feed_out.transactions);
            }

            AppProtocol::Dns => {
                // R-L4-08: Support stateful 2-byte length-prefixed DNS-over-TCP framing!
                let dns_messages: Vec<Vec<u8>> = if is_udp {
                    vec![effective_chunk.to_vec()]
                } else {
                    let Some(s) = self.sessions.get_mut(&flow_key) else {
                        return;
                    };
                    let framer = match dir {
                        FlowDirection::ClientToServer => {
                            s.l7.tcp_dns_c2s.get_or_insert_with(TcpDnsFramer::default)
                        }
                        FlowDirection::ServerToClient => {
                            s.l7.tcp_dns_s2c.get_or_insert_with(TcpDnsFramer::default)
                        }
                    };
                    framer.feed(effective_chunk)
                };

                for msg in dns_messages {
                    match parse_dns_message(&msg, false, cid, ts_ns) {
                        Ok(tx) => {
                            dns_qname_owned = Some(tx.qname.clone());
                            if let Some(dom) = self.compiled.threat_intel.match_domain(&tx.qname) {
                                let dom_owned = dom.to_string();
                                self.push_finding(
                                    out,
                                    "ti.domain.match",
                                    "Threat Intelligence Malicious DNS Domain Match",
                                    "IOA-NET-TI-DOMAIN",
                                    5,
                                    cid,
                                    src_ip,
                                    dst_ip,
                                    src_port,
                                    dst_port,
                                    ip_proto,
                                    AppProtocol::Dns,
                                    format!(
                                        "DNS query `{}` matched TI domain `{dom_owned}`",
                                        tx.qname
                                    ),
                                    tx.qname.clone(),
                                    ts_ns,
                                );
                            }
                            let ent_thr = self.compiled.policy.dns_entropy_threshold;
                            let min_lbl = self.compiled.policy.dns_min_label_len;
                            if let Some(alert) =
                                self.dns_tunnel.inspect(&tx.qname, ent_thr, min_lbl, ts_ns)
                            {
                                self.push_finding(
                                    out,
                                    "builtin.dns.tunneling",
                                    "DNS Tunneling / DGA High-Entropy Subdomain Detected",
                                    "IOA-NET-DNS-01",
                                    4,
                                    cid,
                                    src_ip,
                                    dst_ip,
                                    src_port,
                                    dst_port,
                                    ip_proto,
                                    AppProtocol::Dns,
                                    alert.detail,
                                    alert.qname,
                                    ts_ns,
                                );
                            }
                            out.dns_events.push(tx);
                        }
                        Err(DnsError::CompressionLoop) => {
                            self.stats.dns_loops_rejected =
                                self.stats.dns_loops_rejected.saturating_add(1);
                        }
                        Err(_) => {}
                    }
                }
            }

            AppProtocol::Tls => {
                // Track bidirectional post-handshake ApplicationData (0x17) for R-L4-06 shunting gate.
                if contains_tls_application_data(effective_chunk)
                    && let Some(s) = self.sessions.get_mut(&flow_key)
                {
                    match dir {
                        FlowDirection::ClientToServer => s.l7.tls_appdata_c2s = true,
                        FlowDirection::ServerToClient => s.l7.tls_appdata_s2c = true,
                    }
                }

                let parsed = {
                    let Some(s) = self.sessions.get_mut(&flow_key) else {
                        return;
                    };
                    let (buf, done) = match dir {
                        FlowDirection::ClientToServer => {
                            (&mut s.l7.tls_c2s_buf, &mut s.l7.tls_c2s_done)
                        }
                        FlowDirection::ServerToClient => {
                            (&mut s.l7.tls_s2c_buf, &mut s.l7.tls_s2c_done)
                        }
                    };
                    if *done {
                        None
                    } else {
                        let avail = MAX_TLS_HANDSHAKE_BUF.saturating_sub(buf.len());
                        let take = avail.min(effective_chunk.len());
                        if let Some(sl) = effective_chunk.get(..take) {
                            buf.extend_from_slice(sl);
                        }
                        match parse_tls_record_handshake(buf) {
                            Ok(Some(hs)) => {
                                *done = true;
                                buf.clear();
                                buf.shrink_to_fit();
                                Some(hs)
                            }
                            Ok(None) => {
                                if buf.len() >= MAX_TLS_HANDSHAKE_BUF {
                                    *done = true;
                                    buf.clear();
                                    buf.shrink_to_fit();
                                }
                                None
                            }
                            Err(_) => {
                                *done = true;
                                buf.clear();
                                buf.shrink_to_fit();
                                None
                            }
                        }
                    }
                };

                // R-L4-C05: Verify ClientHello arrives on ClientToServer and ServerHello on ServerToClient!
                if let Some(hs) = parsed {
                    match hs {
                        TlsHandshakeInfo::ClientHello(ch)
                            if dir == FlowDirection::ClientToServer =>
                        {
                            if let Some(s) = self.sessions.get_mut(&flow_key) {
                                s.l7.tls_ja4 = Some(ch.ja4.clone());
                                s.l7.tls_sni = ch.sni.clone();
                                s.l7.tls_client_hello_seen = true;
                            }
                            self.check_tls_ti(
                                &ch,
                                cid,
                                src_ip,
                                dst_ip,
                                src_port,
                                dst_port,
                                ip_proto,
                                AppProtocol::Tls,
                                ts_ns,
                                out,
                            );
                        }
                        TlsHandshakeInfo::ServerHello(sh)
                            if dir == FlowDirection::ServerToClient =>
                        {
                            if let Some(s) = self.sessions.get_mut(&flow_key) {
                                s.l7.xdr_tls_server_fp = Some(sh.xdr_tls_server_fp);
                                s.l7.tls_server_hello_seen = true;
                                s.l7.tls_non_null_cipher = !is_null_cipher(sh.cipher_suite);
                            }
                            self.emit_flow_telemetry_if_needed(flow_key, false, out);
                        }
                        _ => {}
                    }
                }
            }

            AppProtocol::Quic => {
                // R-L4-C05: Require BOTH valid client Initial (`ClientToServer`) AND
                // server-originated (`ServerToClient`) valid QUIC Long Header (Initial/Handshake
                // matching version) or Short Header (`(b0 & 0xc0) == 0x40`, len >= 18).
                let (already_parsed, expected_ver) =
                    self.sessions.get_mut(&flow_key).map_or((false, None), |s| {
                        (s.l7.quic_initial_parsed, s.l7.quic_version)
                    });
                if already_parsed {
                    if dir == FlowDirection::ServerToClient
                        && is_valid_quic_server_packet(effective_chunk, expected_ver)
                        && let Some(s) = self.sessions.get_mut(&flow_key)
                    {
                        s.l7.quic_server_handshake_seen = true;
                    }
                } else if dir == FlowDirection::ClientToServer
                    && let Ok(Some(qinfo)) =
                        self.quic_crypto.ingest_datagram(effective_chunk, ts_ns)
                {
                    if let Some(s) = self.sessions.get_mut(&flow_key) {
                        s.l7.tls_ja4 = Some(qinfo.client_hello.ja4.clone());
                        s.l7.tls_sni = qinfo.client_hello.sni.clone();
                        s.l7.quic_initial_parsed = true;
                        s.l7.quic_version = Some(qinfo.version);
                    }
                    self.check_tls_ti(
                        &qinfo.client_hello,
                        cid,
                        src_ip,
                        dst_ip,
                        src_port,
                        dst_port,
                        ip_proto,
                        AppProtocol::Quic,
                        ts_ns,
                        out,
                    );
                    self.emit_flow_telemetry_if_needed(flow_key, false, out);
                }
            }

            AppProtocol::Ssh => {
                if let Some((banner, fact)) =
                    parse_ssh_banner(effective_chunk, src_ip, src_port, ts_ns)
                {
                    if let Some(s) = self.sessions.get_mut(&flow_key) {
                        if s.l7.ssh_banner.is_none() {
                            s.l7.ssh_banner = Some(banner);
                        }
                        match dir {
                            FlowDirection::ClientToServer => s.l7.ssh_banner_c2s = true,
                            FlowDirection::ServerToClient => s.l7.ssh_banner_s2c = true,
                        }
                    }
                    self.assets.observe(fact);
                }
                // R-L4-C05: Parse SSH_MSG_KEXINIT (type 20) for `"none"` encryption cipher
                // and SSH_MSG_NEWKEYS (type 21) across single or split TCP segments.
                if let Some(s) = self.sessions.get_mut(&flow_key) {
                    let tracker = match dir {
                        FlowDirection::ClientToServer => &mut s.l7.ssh_kex_c2s,
                        FlowDirection::ServerToClient => &mut s.l7.ssh_kex_s2c,
                    };
                    tracker.feed(effective_chunk);
                    let none_offered = tracker.none_cipher_offered;
                    let newkeys = tracker.newkeys_seen;
                    if none_offered {
                        s.l7.ssh_none_cipher_seen = true;
                    }
                    if newkeys {
                        match dir {
                            FlowDirection::ClientToServer => s.l7.ssh_newkeys_c2s = true,
                            FlowDirection::ServerToClient => s.l7.ssh_newkeys_s2c = true,
                        }
                    }
                }
            }

            AppProtocol::Smb2 => {
                let mut out_carve_rem = max_total_carve.saturating_sub(output_carved_bytes(out));
                let smb_out = {
                    let Some(s) = self.sessions.get_mut(&flow_key) else {
                        return;
                    };
                    let smb = s.l7.smb.get_or_insert_with(Smb2SessionState::default);
                    let mut budget = CarveBudget::new(&mut self.total_carve_bytes, max_total_carve);
                    smb.feed_with_budget(
                        dir,
                        effective_chunk,
                        src_ip,
                        src_port,
                        cid,
                        ts_ns,
                        max_carve,
                        &mut budget,
                        &mut out_carve_rem,
                        &self.compiled.threat_intel,
                    )
                };
                for fact in smb_out.asset_facts {
                    self.assets.observe(fact);
                }
                for (carved, ti_hit) in smb_out.carved_files {
                    self.handle_carved_file(
                        carved, ti_hit, src_ip, dst_ip, src_port, dst_port, ip_proto, ts_ns, out,
                    );
                }
            }

            AppProtocol::Ftp => {
                let ctrl = parse_ftp_control(effective_chunk, src_ip, src_port, ts_ns);
                if let Some(fact) = ctrl.banner_fact {
                    self.assets.observe(fact);
                }
                if let Some(s) = self.sessions.get_mut(&flow_key) {
                    if let Some(fname) = ctrl.transfer_filename {
                        s.l7.ftp_filename = Some(fname);
                    } else if detect_file_magic(effective_chunk).is_some()
                        || s.l7.ftp_carve.is_some()
                    {
                        let fname = s.l7.ftp_filename.clone();
                        let carve = s.l7.ftp_carve.get_or_insert_with(|| {
                            ActiveCarve::new(AppProtocol::Ftp, cid.to_string(), fname, max_carve)
                        });
                        let mut budget =
                            CarveBudget::new(&mut self.total_carve_bytes, max_total_carve);
                        let delta = carve.push_bounded(effective_chunk, budget.available());
                        budget.apply_delta(delta);
                    }
                }
            }

            AppProtocol::Tftp => {
                let carved = {
                    let Some(s) = self.sessions.get_mut(&flow_key) else {
                        return;
                    };
                    let tftp = s.l7.tftp.get_or_insert_with(TftpSessionState::default);
                    let mut budget = CarveBudget::new(&mut self.total_carve_bytes, max_total_carve);
                    tftp.feed_with_budget(
                        effective_chunk,
                        cid,
                        max_carve,
                        &mut budget,
                        &self.compiled.threat_intel,
                    )
                };
                if let Some((file, ti_hit)) = carved {
                    self.handle_carved_file(
                        file, ti_hit, src_ip, dst_ip, src_port, dst_port, ip_proto, ts_ns, out,
                    );
                }
            }

            AppProtocol::Dhcp => {
                if let Some(fact) = parse_dhcp_fact(effective_chunk, src_ip, ts_ns) {
                    self.assets.observe(fact);
                }
            }

            AppProtocol::Mdns => {
                for fact in parse_mdns_facts(effective_chunk, src_ip, ts_ns) {
                    self.assets.observe(fact);
                }
            }

            AppProtocol::Nbns => {
                for fact in parse_nbns_facts(effective_chunk, src_ip, ts_ns) {
                    self.assets.observe(fact);
                }
            }

            AppProtocol::Unknown => {
                if !is_udp
                    && (detect_file_magic(effective_chunk).is_some()
                        || self
                            .sessions
                            .get_mut(&flow_key)
                            .is_some_and(|s| s.l7.ftp_carve.is_some()))
                    && let Some(s) = self.sessions.get_mut(&flow_key)
                {
                    let carve = s.l7.ftp_carve.get_or_insert_with(|| {
                        ActiveCarve::new(AppProtocol::Ftp, cid.to_string(), None, max_carve)
                    });
                    let mut budget = CarveBudget::new(&mut self.total_carve_bytes, max_total_carve);
                    let delta = carve.push_bounded(effective_chunk, budget.available());
                    budget.apply_delta(delta);
                }
            }
        }

        // Stage 4: Evaluate CompiledRuleDb on raw chunk AND any streamed decompressed HTTP bodies
        // sharing ONE FuelCounter per packet (`REV-M09`) and deduplicating per-HTTP-message rules.
        let fields = self
            .sessions
            .get_mut(&flow_key)
            .map(|s| s.l7.snapshot_protocol_fields())
            .unwrap_or_default();
        let view = fields.as_view(proto, dns_qname_owned.as_deref());

        let mut fuel = FuelCounter::new(self.compiled.policy.fuel_per_inspection);
        let mut exhausted = self.run_rule_db_with_fuel_live(
            effective_chunk,
            &view,
            &mut fuel,
            single_http_msg_id.map(|mid| (flow_key, mid)),
            cid,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            ip_proto,
            ts_ns,
            out,
        );
        if !exhausted {
            for (decoded, msg_id) in &extra_decoded_bodies {
                exhausted = self.run_rule_db_with_fuel_live(
                    decoded,
                    &view,
                    &mut fuel,
                    (*msg_id != 0).then_some((flow_key, *msg_id)),
                    cid,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    ip_proto,
                    ts_ns,
                    out,
                );
                if exhausted {
                    break;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_tls_ti(
        &mut self,
        ch: &TlsClientHelloInfo,
        cid: &str,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ip_proto: u8,
        proto: AppProtocol,
        ts_ns: u64,
        out: &mut WorkerOutput,
    ) {
        if let Some(hit) = self.compiled.threat_intel.match_ja4(&ch.ja4) {
            let hit_owned = hit.to_string();
            self.push_finding(
                out,
                "ti.tls.ja4",
                "Threat Intelligence Malicious JA4 Fingerprint Match",
                "IOA-NET-TI-JA4",
                5,
                cid,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ip_proto,
                proto,
                format!("ClientHello JA4 `{hit_owned}` matched Threat Intelligence"),
                hit_owned,
                ts_ns,
            );
        }
        if let Some(sni) = &ch.sni
            && let Some(dom) = self.compiled.threat_intel.match_domain(sni)
        {
            let dom_owned = dom.to_string();
            self.push_finding(
                out,
                "ti.domain.match",
                "Threat Intelligence Malicious TLS/QUIC SNI Match",
                "IOA-NET-TI-DOMAIN",
                5,
                cid,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ip_proto,
                proto,
                format!("TLS/QUIC SNI `{sni}` matched TI domain `{dom_owned}`"),
                sni.clone(),
                ts_ns,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_rule_db(
        &mut self,
        payload: &[u8],
        view: &ProtocolView<'_>,
        cid: &str,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ip_proto: u8,
        ts_ns: u64,
        out: &mut WorkerOutput,
    ) {
        let mut fuel = FuelCounter::new(self.compiled.policy.fuel_per_inspection);
        let _ = self.run_rule_db_with_fuel_live(
            payload, view, &mut fuel, None, cid, src_ip, dst_ip, src_port, dst_port, ip_proto,
            ts_ns, out,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn run_rule_db_with_fuel_live(
        &mut self,
        payload: &[u8],
        view: &ProtocolView<'_>,
        fuel: &mut FuelCounter,
        http_dedup: Option<(FlowKey, u64)>,
        cid: &str,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ip_proto: u8,
        ts_ns: u64,
        out: &mut WorkerOutput,
    ) -> bool {
        let mut eval = self
            .compiled
            .rule_db
            .evaluate_with_fuel(payload, view, fuel);
        if let Some((fk, msg_id)) = http_dedup
            && let Some(s) = self.sessions.get_mut(&fk)
            && let Some(http) = s.l7.http.as_mut()
        {
            eval.matches
                .retain(|m| http.record_rule_fired(msg_id, &m.rule_id));
        }
        self.emit_rule_eval_matches(
            eval,
            payload,
            view.protocol,
            cid,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            ip_proto,
            ts_ns,
            out,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_rule_eval_matches(
        &mut self,
        eval: RuleEvalOutcome,
        payload: &[u8],
        protocol: AppProtocol,
        cid: &str,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ip_proto: u8,
        ts_ns: u64,
        out: &mut WorkerOutput,
    ) -> bool {
        if eval.fuel_exhausted {
            self.stats.fuel_exhausted = self.stats.fuel_exhausted.saturating_add(1);
        }
        for m in eval.matches {
            self.push_finding(
                out,
                &m.rule_id,
                &m.title,
                &m.ioa_id,
                m.severity,
                cid,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ip_proto,
                protocol,
                m.detail,
                truncate_ascii(payload, 120),
                ts_ns,
            );
        }
        eval.fuel_exhausted
    }

    fn maybe_record_cross_flow_beacon(
        &mut self,
        flow_key: FlowKey,
        cid: &str,
        ip_proto: u8,
        ts_ns: u64,
        out: &mut WorkerOutput,
    ) {
        let beacon_conn = if let Some(s) = self.sessions.get_mut(&flow_key) {
            if matches!(
                s.l7.protocol,
                AppProtocol::Tls | AppProtocol::Ssh | AppProtocol::Quic
            ) && !s.l7.cross_flow_beacon_counted
            {
                s.l7.cross_flow_beacon_counted = true;
                Some((
                    s.client_ip,
                    s.server_ip,
                    s.client_port,
                    s.server_port,
                    s.first_seen_ns,
                    s.l7.protocol,
                ))
            } else {
                None
            }
        } else {
            None
        };
        if let Some((c_ip, s_ip, c_port, s_port, first_ts, proto)) = beacon_conn
            && let Some(alert) = self
                .cross_flow_beacon
                .observe_new_connection_with_exclusions(
                    c_ip,
                    s_ip,
                    s_port,
                    first_ts,
                    &self.compiled.hypervision_allowlist,
                    &self.compiled.beacon_exclude_endpoints,
                )
        {
            self.push_finding(
                out,
                "builtin.encrypted.whisper_cross_flow_beacon",
                "Whisper Cross-Flow Periodic Encrypted Beacon Detected",
                "IOA-NET-ENC-02",
                4,
                cid,
                c_ip,
                s_ip,
                c_port,
                s_port,
                ip_proto,
                proto,
                alert.detail,
                format!("mean_iat_ms={:.1}", alert.mean_iat_ms),
                ts_ns,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn observe_whisper(
        &mut self,
        flow_key: FlowKey,
        cid: &str,
        pkt_len: usize,
        dir: FlowDirection,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ip_proto: u8,
        ts_ns: u64,
        out: &mut WorkerOutput,
    ) {
        let Some((client_ip, server_ip, server_port, proto)) = self
            .sessions
            .get_mut(&flow_key)
            .map(|s| (s.client_ip, s.server_ip, s.server_port, s.l7.protocol))
        else {
            return;
        };
        if self.compiled.hypervision_allowlist.contains(client_ip)
            || self.compiled.hypervision_allowlist.contains(server_ip)
            || is_excluded_infra_beacon_port(server_port)
            || self
                .compiled
                .is_beacon_endpoint_excluded(server_ip, server_port)
        {
            return;
        }
        let min_pkts = self.compiled.policy.whisper_min_packets;
        if let Some(alert) = self
            .whisper
            .observe(flow_key, pkt_len, dir, ts_ns, min_pkts)
        {
            self.push_finding(
                out,
                "builtin.encrypted.whisper_beacon",
                "Whisper DFT Periodic Encrypted Beacon Detected",
                "IOA-NET-ENC-01",
                4,
                cid,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ip_proto,
                proto,
                alert.detail,
                format!(
                    "conc={:.2} flat={:.2} mean_iat_ms={:.1}",
                    alert.spectral_concentration, alert.spectral_flatness, alert.mean_iat_ms
                ),
                ts_ns,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_hypervision_outcome(
        &mut self,
        cid: &str,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ip_proto: u8,
        protocol: AppProtocol,
        is_failed_probe: bool,
        is_established_flow: bool,
        packets: u64,
        bytes: u64,
        ts_ns: u64,
        out: &mut WorkerOutput,
    ) {
        let hv_cfg = HyperVisionConfig {
            scan_target_threshold: self.compiled.policy.hypervision_scan_target_threshold,
            max_nodes: self.compiled.policy.hypervision_max_nodes,
            max_edges: self.compiled.policy.hypervision_max_edges,
            window_ns: self
                .compiled
                .policy
                .hypervision_window_secs
                .saturating_mul(1_000_000_000),
        };
        if let Some(alert) = self.hypervision.observe_flow_outcome(
            src_ip,
            dst_ip,
            dst_port,
            is_failed_probe,
            is_established_flow,
            packets,
            bytes,
            ts_ns,
            hv_cfg,
            &self.compiled.hypervision_allowlist,
        ) {
            self.push_finding(
                out,
                "builtin.graph.hypervision_lateral_scan",
                "HyperVision Lateral Scan / Short-Flow Spray Detected",
                "IOA-NET-LATERAL-01",
                4,
                cid,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ip_proto,
                protocol,
                alert.detail,
                format!(
                    "hosts={} endpoints={}",
                    alert.distinct_short_hosts, alert.distinct_short_ports
                ),
                ts_ns,
            );
        }
    }

    fn maybe_shunt_flow(&mut self, flow_key: FlowKey) {
        let shunt_after = self.compiled.policy.shunt_after_bytes;
        let should_shunt = self.sessions.get_mut(&flow_key).is_some_and(|s| {
            !s.shunted
                && s.l7.is_shunt_eligible(s.packets_c2s, s.packets_s2c)
                && s.total_payload_bytes() > shunt_after
        });

        if should_shunt && self.sessions.shunt_session(&flow_key) {
            let freed_carve = if let Some(s) = self.sessions.get_mut(&flow_key) {
                s.l7.clear_for_shunt()
            } else {
                0
            };
            self.total_carve_bytes = self.total_carve_bytes.saturating_sub(freed_carve);
            self.stats.flows_shunted = self.stats.flows_shunted.saturating_add(1);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_carved_file(
        &mut self,
        mut file: ExtractedFile,
        ti_hit: bool,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ip_proto: u8,
        ts_ns: u64,
        out: &mut WorkerOutput,
    ) {
        // REV-H17: Enforce per-WorkerOutput materialized carved-file byte ceiling
        // (<= max_total_carve_bytes) so expiring bursts never materialize unbounded memory.
        let remaining_out_bytes = self
            .compiled
            .policy
            .max_total_carve_bytes
            .saturating_sub(output_carved_bytes(out));
        if file.bytes.len() > remaining_out_bytes {
            file.bytes.truncate(remaining_out_bytes);
            file.bytes.shrink_to_fit();
            file.truncated = true;
            file.stored_sha256 = carver::hex_lower(&Sha256::digest(&file.bytes));
        }
        self.stats.files_carved = self.stats.files_carved.saturating_add(1);
        if ti_hit {
            let cid = file.community_id.clone();
            let sha = file.sha256.clone();
            let proto = file.protocol;
            self.push_finding(
                out,
                "ti.file.sha256",
                "Threat Intelligence Malicious File SHA-256 Match",
                "IOA-NET-TI-SHA256",
                5,
                &cid,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ip_proto,
                proto,
                format!(
                    "Carved file `{}` matched TI SHA-256 `{sha}`",
                    file.artifact_id
                ),
                sha,
                ts_ns,
            );
        }
        out.extracted_files.push(file);
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_live_session_carves(
        &mut self,
        flow_key: FlowKey,
        cid: &str,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ip_proto: u8,
        ts_ns: u64,
        out: &mut WorkerOutput,
    ) {
        let mut carved_batch = Vec::new();
        let mut http_txs = Vec::new();
        let mut http_anomalies = Vec::new();
        let mut http_decoded: Vec<(Vec<u8>, u64)> = Vec::new();
        let mut http_fields = OwnedProtocolFields::default();
        let max_carve = self.compiled.policy.max_carve_file_bytes;
        let max_total_carve = self.compiled.policy.max_total_carve_bytes;
        let mut out_carve_rem = max_total_carve.saturating_sub(output_carved_bytes(out));

        if let Some(s) = self.sessions.get_mut(&flow_key) {
            let mut budget = CarveBudget::new(&mut self.total_carve_bytes, max_total_carve);
            if let Some(http) = s.l7.http.as_mut() {
                let close_out = http.finalize_on_close_with_budget(
                    cid,
                    &mut budget,
                    &self.compiled.threat_intel,
                );
                http_txs.extend(close_out.transactions);
                http_anomalies.extend(close_out.smuggling_anomalies);
                for (i, body) in close_out.decoded_bodies.into_iter().enumerate() {
                    let mid = close_out.decoded_body_msg_ids.get(i).copied().unwrap_or(0);
                    http_decoded.push((body, mid));
                }
                for (file, ti_hit) in close_out.carved_files {
                    out_carve_rem = out_carve_rem.saturating_sub(file.bytes.len());
                    carved_batch.push((file, ti_hit));
                }
            }
            if !http_decoded.is_empty() {
                http_fields = s.l7.snapshot_protocol_fields();
            }
            if let Some(smb) = s.l7.smb.as_mut() {
                carved_batch.extend(smb.finalize_all_with_budget(
                    cid,
                    max_carve,
                    &mut budget,
                    &mut out_carve_rem,
                    &self.compiled.threat_intel,
                ));
            }
            if let Some(carve) = s.l7.ftp_carve.take() {
                budget.release(carve.buffered_bytes());
                if let Some(item) = carve.finish(&self.compiled.threat_intel) {
                    carved_batch.push(item);
                }
            }
            if let Some(tftp) = s.l7.tftp.as_mut() {
                let tftp_bytes = tftp.buffered_carve_bytes();
                if let Some(item) = tftp.finalize_on_close(&self.compiled.threat_intel) {
                    carved_batch.push(item);
                }
                budget.release(tftp_bytes);
            }
        }

        out.http_events.extend(http_txs);
        for anomaly in http_anomalies {
            self.push_finding(
                out,
                "builtin.http.smuggling_anomaly",
                "HTTP Request/Response Smuggling or Decompression Anomaly",
                "IOA-NET-HTTP-SMUGGLE",
                5,
                cid,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ip_proto,
                AppProtocol::Http,
                anomaly,
                String::new(),
                ts_ns,
            );
        }
        if !http_decoded.is_empty() {
            // REV-M09: Populate ProtocolView from s.l7.http & share one FuelCounter across
            // final UntilClose decoded body chunks while deduplicating per-message rule_ids.
            let view = http_fields.as_view(AppProtocol::Http, None);
            let mut fuel = FuelCounter::new(self.compiled.policy.fuel_per_inspection);
            for (decoded, msg_id) in &http_decoded {
                let exhausted = self.run_rule_db_with_fuel_live(
                    decoded,
                    &view,
                    &mut fuel,
                    (*msg_id != 0).then_some((flow_key, *msg_id)),
                    cid,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    ip_proto,
                    ts_ns,
                    out,
                );
                if exhausted {
                    break;
                }
            }
        }
        for (file, ti_hit) in carved_batch {
            self.handle_carved_file(
                file, ti_hit, src_ip, dst_ip, src_port, dst_port, ip_proto, ts_ns, out,
            );
        }
    }

    fn emit_flow_telemetry_if_needed(
        &mut self,
        flow_key: FlowKey,
        mark_closed: bool,
        out: &mut WorkerOutput,
    ) {
        if let Some(s) = self.sessions.get_mut(&flow_key) {
            if mark_closed && s.closed_emitted {
                return;
            }
            if mark_closed {
                s.closed_emitted = true;
            }
            out.flow_events.push(session_to_flow_telemetry(s));
        }
    }

    fn finalize_removed_session(
        &mut self,
        mut s: Session<L7SessionState>,
        now_ns: u64,
        out: &mut WorkerOutput,
    ) {
        let cid = s.community_id.clone();
        let max_carve = self.compiled.policy.max_carve_file_bytes;
        let max_total_carve = self.compiled.policy.max_total_carve_bytes;
        let initial_carve = s.l7.buffered_carve_bytes();
        let mut carved_batch = Vec::new();
        let mut http_anomalies = Vec::new();
        let mut http_decoded: Vec<(Vec<u8>, u64)> = Vec::new();
        let mut out_carve_rem = max_total_carve.saturating_sub(output_carved_bytes(out));

        {
            let mut budget = CarveBudget::new(&mut self.total_carve_bytes, max_total_carve);
            if let Some(http) = s.l7.http.as_mut() {
                let pair_timeout_ns = self
                    .compiled
                    .policy
                    .pair_timeout_ms
                    .saturating_mul(1_000_000);
                out.http_events
                    .extend(http.flush_pair_timeouts(now_ns, pair_timeout_ns, &cid));
                let close_out = http.finalize_on_close_with_budget(
                    &cid,
                    &mut budget,
                    &self.compiled.threat_intel,
                );
                out.http_events.extend(close_out.transactions);
                http_anomalies.extend(close_out.smuggling_anomalies);
                for (i, body) in close_out.decoded_bodies.into_iter().enumerate() {
                    let mid = close_out.decoded_body_msg_ids.get(i).copied().unwrap_or(0);
                    http_decoded.push((body, mid));
                }
                for (file, ti_hit) in close_out.carved_files {
                    out_carve_rem = out_carve_rem.saturating_sub(file.bytes.len());
                    carved_batch.push((file, ti_hit));
                }
            }
            if let Some(smb) = s.l7.smb.as_mut() {
                carved_batch.extend(smb.finalize_all_with_budget(
                    &cid,
                    max_carve,
                    &mut budget,
                    &mut out_carve_rem,
                    &self.compiled.threat_intel,
                ));
            }
            if let Some(carve) = s.l7.ftp_carve.take() {
                budget.release(carve.buffered_bytes());
                if let Some(item) = carve.finish(&self.compiled.threat_intel) {
                    carved_batch.push(item);
                }
            }
            if let Some(tftp) = s.l7.tftp.as_mut() {
                let tftp_bytes = tftp.buffered_carve_bytes();
                if let Some(item) = tftp.finalize_on_close(&self.compiled.threat_intel) {
                    carved_batch.push(item);
                }
                budget.release(tftp_bytes);
            }
        }
        // Defensive cleanup for any leftover buffered bytes on evicted session.
        let remaining_carve = s.l7.buffered_carve_bytes();
        if remaining_carve > 0 {
            self.total_carve_bytes = self.total_carve_bytes.saturating_sub(remaining_carve);
        }
        let _ = initial_carve;

        for anomaly in http_anomalies {
            self.push_finding(
                out,
                "builtin.http.smuggling_anomaly",
                "HTTP Request/Response Smuggling or Decompression Anomaly",
                "IOA-NET-HTTP-SMUGGLE",
                5,
                &cid,
                s.client_ip,
                s.server_ip,
                s.client_port,
                s.server_port,
                s.ip_proto,
                AppProtocol::Http,
                anomaly,
                String::new(),
                now_ns,
            );
        }
        if !http_decoded.is_empty() {
            // REV-M09: Populate ProtocolView from s.l7.http on evicted/expired UntilClose HTTP
            // responses and share one FuelCounter with per-message rule_id deduplication.
            let http_fields = s.l7.snapshot_protocol_fields();
            let view = http_fields.as_view(AppProtocol::Http, None);
            let mut fuel = FuelCounter::new(self.compiled.policy.fuel_per_inspection);
            for (decoded, msg_id) in &http_decoded {
                let mut eval = self
                    .compiled
                    .rule_db
                    .evaluate_with_fuel(decoded, &view, &mut fuel);
                if *msg_id != 0
                    && let Some(http) = s.l7.http.as_mut()
                {
                    eval.matches
                        .retain(|m| http.record_rule_fired(*msg_id, &m.rule_id));
                }
                let exhausted = self.emit_rule_eval_matches(
                    eval,
                    decoded,
                    AppProtocol::Http,
                    &cid,
                    s.client_ip,
                    s.server_ip,
                    s.client_port,
                    s.server_port,
                    s.ip_proto,
                    now_ns,
                    out,
                );
                if exhausted {
                    break;
                }
            }
        }

        for (file, ti_hit) in carved_batch {
            self.handle_carved_file(
                file,
                ti_hit,
                s.client_ip,
                s.server_ip,
                s.client_port,
                s.server_port,
                s.ip_proto,
                now_ns,
                out,
            );
        }

        // R-L4-C11: Record unestablished/expired flow outcome into HyperVisionGraph
        // on expiration/eviction (catching SYN-only & unanswered UDP lateral sweeps!).
        if !s.l7.hypervision_recorded && matches!(s.ip_proto, IP_PROTO_TCP | IP_PROTO_UDP) {
            s.l7.hypervision_recorded = true;
            let total_pkts = s.packets_c2s.saturating_add(s.packets_s2c);
            let total_bytes = s.bytes_c2s.saturating_add(s.bytes_s2c);
            let (is_failed, is_est) = if s.ip_proto == IP_PROTO_TCP {
                (!s.established, s.established)
            } else {
                let unanswered = s.packets_s2c == 0 && s.packets_c2s <= 2;
                (unanswered, !unanswered)
            };
            self.record_hypervision_outcome(
                &cid,
                s.client_ip,
                s.server_ip,
                s.client_port,
                s.server_port,
                s.ip_proto,
                s.l7.protocol,
                is_failed,
                is_est,
                total_pkts,
                total_bytes,
                now_ns,
                out,
            );
        }

        if !s.closed_emitted {
            out.flow_events.push(session_to_flow_telemetry(&s));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_finding(
        &mut self,
        out: &mut WorkerOutput,
        rule_id: &str,
        title: &str,
        ioa_id: &str,
        severity: u8,
        community_id: &str,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        ip_proto: u8,
        protocol: AppProtocol,
        detail: String,
        evidence: String,
        ts_ns: u64,
    ) {
        let mode = self.compiled.policy.mode;
        let forensic_capture = mode == PassiveMode::Alerting;
        self.stats.findings_emitted = self.stats.findings_emitted.saturating_add(1);
        out.findings.push(IntrusionFinding {
            rule_id: rule_id.to_string(),
            title: title.to_string(),
            ioa_id: ioa_id.to_string(),
            severity,
            mode,
            forensic_capture,
            community_id: community_id.to_string(),
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            ip_proto,
            protocol,
            detail,
            evidence,
            ts_ns,
        });
    }
}

fn update_counters(s: &mut Session<L7SessionState>, dir: FlowDirection, payload_len: usize) {
    match dir {
        FlowDirection::ClientToServer => {
            s.packets_c2s = s.packets_c2s.saturating_add(1);
            s.bytes_c2s = s.bytes_c2s.saturating_add(payload_len as u64);
        }
        FlowDirection::ServerToClient => {
            s.packets_s2c = s.packets_s2c.saturating_add(1);
            s.bytes_s2c = s.bytes_s2c.saturating_add(payload_len as u64);
        }
    }
}

fn session_to_flow_telemetry(s: &Session<L7SessionState>) -> FlowTelemetry {
    FlowTelemetry {
        community_id: s.community_id.clone(),
        src_ip: s.client_ip,
        dst_ip: s.server_ip,
        src_port: s.client_port,
        dst_port: s.server_port,
        ip_proto: s.ip_proto,
        protocol: s.l7.protocol,
        packets_c2s: s.packets_c2s,
        packets_s2c: s.packets_s2c,
        bytes_c2s: s.bytes_c2s,
        bytes_s2c: s.bytes_s2c,
        shunted: s.shunted,
        gap_count: s.gap_count,
        xdr_rtt_ms: s.xdr_rtt_ms,
        tls_sni: s.l7.tls_sni.clone(),
        tls_ja4: s.l7.tls_ja4.clone(),
        xdr_tls_server_fp: s.l7.xdr_tls_server_fp.clone(),
        ssh_banner: s.l7.ssh_banner.clone(),
        tunnel: s.tunnel.clone(),
        first_seen_ns: s.first_seen_ns,
        last_seen_ns: s.last_seen_ns,
    }
}

fn truncate_ascii(bytes: &[u8], max_len: usize) -> String {
    let take = bytes.len().min(max_len);
    let mut out = String::with_capacity(take);
    for &b in bytes.get(..take).unwrap_or(&[]) {
        if (0x20..=0x7e).contains(&b) {
            out.push(b as char);
        } else {
            out.push('.');
        }
    }
    out
}

#[cfg(test)]
mod integration_tests {
    use super::*;
    use crate::protocols::dns::tests::build_dns_query;
    use crate::protocols::quic_initial::build_protected_quic_initial_packet;
    use crate::protocols::smb_ftp_tftp::tests::{
        build_ntlm_type2_challenge_smb2, build_ntlm_type3_authenticate_smb2,
    };
    use crate::protocols::tls_ja4::tests::build_test_client_hello_handshake;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use sha2::{Digest, Sha256};
    use std::io::Write;

    fn mk_eth_ipv6(
        src: std::net::Ipv6Addr,
        dst: std::net::Ipv6Addr,
        proto: u8,
        l4: &[u8],
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 14 + 40];
        pkt[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        pkt[14] = 0x60;
        pkt[18..20].copy_from_slice(&(l4.len() as u16).to_be_bytes());
        pkt[20] = proto;
        pkt[21] = 64;
        pkt[22..38].copy_from_slice(&src.octets());
        pkt[38..54].copy_from_slice(&dst.octets());
        let mut l4_buf = l4.to_vec();
        if proto == IP_PROTO_TCP && l4_buf.len() >= 20 {
            let csum = compute_l4_checksum(IpAddr::V6(src), IpAddr::V6(dst), IP_PROTO_TCP, &l4_buf);
            l4_buf[16..18].copy_from_slice(&csum.to_be_bytes());
        } else if proto == IP_PROTO_UDP && l4_buf.len() >= 8 {
            let raw_csum =
                compute_l4_checksum(IpAddr::V6(src), IpAddr::V6(dst), IP_PROTO_UDP, &l4_buf);
            let csum = if raw_csum == 0 { 0xffff } else { raw_csum };
            l4_buf[6..8].copy_from_slice(&csum.to_be_bytes());
        }
        pkt.extend_from_slice(&l4_buf);
        pkt
    }

    fn mk_eth_ipv4(
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        id: u16,
        flags_frag: u16,
        l4: &[u8],
    ) -> Vec<u8> {
        mk_eth_ipv4_ttl(src, dst, proto, id, flags_frag, 64, l4)
    }

    fn mk_eth_ipv4_ttl(
        src: [u8; 4],
        dst: [u8; 4],
        proto: u8,
        id: u16,
        flags_frag: u16,
        ttl: u8,
        l4: &[u8],
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 14 + 20];
        pkt[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let total = (20 + l4.len()) as u16;
        pkt[14] = 0x45;
        pkt[16..18].copy_from_slice(&total.to_be_bytes());
        pkt[18..20].copy_from_slice(&id.to_be_bytes());
        pkt[20..22].copy_from_slice(&flags_frag.to_be_bytes());
        pkt[22] = ttl;
        pkt[23] = proto;
        pkt[26..30].copy_from_slice(&src);
        pkt[30..34].copy_from_slice(&dst);
        let ip_csum = compute_ipv4_checksum(&pkt[14..34]);
        pkt[24..26].copy_from_slice(&ip_csum.to_be_bytes());
        let mut l4_buf = l4.to_vec();
        if (flags_frag & 0x3fff) == 0 && proto == IP_PROTO_TCP && l4_buf.len() >= 20 {
            let tcp_csum = compute_l4_checksum(
                IpAddr::V4(Ipv4Addr::from(src)),
                IpAddr::V4(Ipv4Addr::from(dst)),
                IP_PROTO_TCP,
                &l4_buf,
            );
            l4_buf[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
        }
        pkt.extend_from_slice(&l4_buf);
        pkt
    }

    #[allow(clippy::too_many_arguments)]
    fn mk_tcp_ts(
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        ts_val: u32,
        ts_ecr: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut seg = vec![0u8; 32]; // 20B base + 12B options (NOP, NOP, TS(10))
        seg[0..2].copy_from_slice(&src_port.to_be_bytes());
        seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
        seg[4..8].copy_from_slice(&seq.to_be_bytes());
        seg[8..12].copy_from_slice(&ack.to_be_bytes());
        seg[12] = 8 << 4; // 32-byte header
        seg[13] = flags;
        seg[14..16].copy_from_slice(&65535u16.to_be_bytes());
        seg[20] = 1; // NOP
        seg[21] = 1; // NOP
        seg[22] = 8; // Timestamp kind
        seg[23] = 10; // Timestamp length
        seg[24..28].copy_from_slice(&ts_val.to_be_bytes());
        seg[28..32].copy_from_slice(&ts_ecr.to_be_bytes());
        seg.extend_from_slice(payload);
        seg
    }

    fn mk_tcp(
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut seg = vec![0u8; 20];
        seg[0..2].copy_from_slice(&src_port.to_be_bytes());
        seg[2..4].copy_from_slice(&dst_port.to_be_bytes());
        seg[4..8].copy_from_slice(&seq.to_be_bytes());
        seg[8..12].copy_from_slice(&ack.to_be_bytes());
        seg[12] = 5 << 4;
        seg[13] = flags;
        seg[14..16].copy_from_slice(&65535u16.to_be_bytes());
        seg.extend_from_slice(payload);
        seg
    }

    fn mk_udp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let len = (8 + payload.len()) as u16;
        let mut dg = Vec::with_capacity(usize::from(len));
        dg.extend_from_slice(&src_port.to_be_bytes());
        dg.extend_from_slice(&dst_port.to_be_bytes());
        dg.extend_from_slice(&len.to_be_bytes());
        dg.extend_from_slice(&0u16.to_be_bytes());
        dg.extend_from_slice(payload);
        dg
    }

    fn wrap_tls_record(rec_type: u8, payload: &[u8]) -> Vec<u8> {
        let mut rec = Vec::with_capacity(5 + payload.len());
        rec.push(rec_type);
        rec.extend_from_slice(&0x0303u16.to_be_bytes());
        rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        rec.extend_from_slice(payload);
        rec
    }

    fn build_server_hello_record(cipher: u16) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0x33u8; 32]);
        body.push(0); // sid
        body.extend_from_slice(&cipher.to_be_bytes());
        body.push(0); // compression
        // supported_versions = 0x0304
        body.extend_from_slice(&6u16.to_be_bytes());
        body.extend_from_slice(&0x002bu16.to_be_bytes());
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x0304u16.to_be_bytes());
        let mut hs = vec![0x02, 0, 0, body.len() as u8];
        hs.extend_from_slice(&body);
        wrap_tls_record(0x16, &hs)
    }

    #[test]
    fn non_standard_port_8443_http_sniffing_pair_timeout_and_pe_carving() {
        let mut pe_bytes = vec![0u8; 96];
        pe_bytes[0..4].copy_from_slice(b"MZ\x90\x00");
        pe_bytes[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe_bytes[64..68].copy_from_slice(b"PE\0\0");
        let pe_sha = carver::hex_lower(&Sha256::digest(&pe_bytes));

        let mut policy = NetSecPolicy::default();
        policy.threat_intel.sha256.push(pe_sha.clone());
        let compiled = Arc::new(CompiledNetSecPolicy::compile(policy).expect("compile"));
        let mut worker = NetSecWorker::new(compiled);

        let cli = [10, 0, 1, 10];
        let srv = [10, 0, 2, 20];

        let syn = mk_eth_ipv4(
            cli,
            srv,
            IP_PROTO_TCP,
            1,
            0,
            &mk_tcp(50000, 8443, 100, 0, 0x02, b""),
        );
        let synack = mk_eth_ipv4(
            srv,
            cli,
            IP_PROTO_TCP,
            2,
            0,
            &mk_tcp(8443, 50000, 500, 101, 0x12, b""),
        );
        let _ = worker.process_packet(1_000_000_000, LinkType::Ethernet, &syn);
        let _ = worker.process_packet(1_025_000_000, LinkType::Ethernet, &synack);

        let req_bytes =
            b"GET /drop/malware.exe HTTP/1.1\r\nHost: files.example\r\nUser-Agent: curl/8.0\r\n\r\n";
        let req_pkt = mk_eth_ipv4(
            cli,
            srv,
            IP_PROTO_TCP,
            3,
            0,
            &mk_tcp(50000, 8443, 101, 501, 0x18, req_bytes),
        );
        let _ = worker.process_packet(1_050_000_000, LinkType::Ethernet, &req_pkt);

        let mut resp_bytes = format!(
            "HTTP/1.1 200 OK\r\nServer: CustomDropper/1.0\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            pe_bytes.len()
        )
        .into_bytes();
        resp_bytes.extend_from_slice(&pe_bytes);
        let resp_pkt = mk_eth_ipv4(
            srv,
            cli,
            IP_PROTO_TCP,
            4,
            0,
            &mk_tcp(
                8443,
                50000,
                501,
                101 + req_bytes.len() as u32,
                0x18,
                &resp_bytes,
            ),
        );
        let out = worker.process_packet(1_080_000_000, LinkType::Ethernet, &resp_pkt);

        assert_eq!(out.http_events.len(), 1);
        assert_eq!(out.http_events[0].status, Some(200));
        assert_eq!(out.http_events[0].uri.as_deref(), Some("/drop/malware.exe"));
        assert!(out.http_events[0].xdr_http_header_fp.is_some());
        assert_eq!(out.extracted_files.len(), 1);
        assert_eq!(out.extracted_files[0].kind, Some(FileMagicKind::Pe));
        assert_eq!(out.extracted_files[0].sha256, pe_sha);
        assert_eq!(
            out.extracted_files[0].filename.as_deref(),
            Some("malware.exe")
        );
        assert!(
            out.findings.iter().any(|f| f.rule_id == "ti.file.sha256"),
            "carved PE SHA-256 must fire TI alert"
        );

        let orphan_req = b"GET /slow-endpoint HTTP/1.1\r\nHost: files.example\r\n\r\n";
        let orphan_pkt = mk_eth_ipv4(
            cli,
            srv,
            IP_PROTO_TCP,
            5,
            0,
            &mk_tcp(
                50000,
                8443,
                101 + req_bytes.len() as u32,
                501 + resp_bytes.len() as u32,
                0x18,
                orphan_req,
            ),
        );
        let _ = worker.process_packet(2_000_000_000, LinkType::Ethernet, &orphan_pkt);
        let flushed = worker.flush_expired(20_000_000_000);
        assert!(
            flushed
                .http_events
                .iter()
                .any(|h| h.timed_out && h.uri.as_deref() == Some("/slow-endpoint"))
        );
    }

    #[test]
    fn strict_retina_shunt_gate_tls_null_rejection_and_5tuple_reuse_reset() {
        let ch_quic = build_test_client_hello_handshake(
            "c2.quic.example",
            "h3",
            &[0x1301, 0x1302],
            &[(0x002b, vec![2, 0x03, 0x04])],
        );
        let dcid: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let quic_raw = build_protected_quic_initial_packet(QUIC_V1_VERSION, &dcid, 2, &ch_quic);
        let expected_ja4 = parse_quic_client_initial(&quic_raw)
            .expect("parse quic")
            .client_hello
            .ja4;

        let mut policy = NetSecPolicy {
            shunt_after_bytes: 2_048,
            ..NetSecPolicy::default()
        };
        policy.threat_intel.ja4.push(expected_ja4.clone());
        let compiled = Arc::new(CompiledNetSecPolicy::compile(policy).expect("compile"));
        let mut worker = NetSecWorker::new(compiled);

        // 1. QUIC Initial packet triggers JA4 extraction + TI alert.
        let quic_eth = mk_eth_ipv4(
            [10, 1, 0, 5],
            [198, 51, 100, 10],
            IP_PROTO_UDP,
            10,
            0,
            &mk_udp(55000, 443, &quic_raw),
        );
        let q_out = worker.process_packet(1_000_000_000, LinkType::Ethernet, &quic_eth);
        assert!(q_out.findings.iter().any(|f| f.rule_id == "ti.tls.ja4"));

        // 2. R-L4-06: TLS with NULL cipher (0x003b) MUST NEVER shunt even with >2 KiB AppData!
        let tls_ch = wrap_tls_record(
            0x16,
            &build_test_client_hello_handshake(
                "null.example.com",
                "h2",
                &[0x003b],
                &[(0x002b, vec![2, 0x03, 0x03])],
            ),
        );
        let null_sh = build_server_hello_record(0x003b);
        let app_chunk = wrap_tls_record(0x17, &[0xaa; 1_500]);
        let cli_null = [10, 1, 0, 99];
        let srv_null = [93, 184, 216, 99];
        let _ = worker.process_packet(
            1_500_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                cli_null,
                srv_null,
                IP_PROTO_TCP,
                1,
                0,
                &mk_tcp(44400, 443, 100, 0, 0x18, &tls_ch),
            ),
        );
        let _ = worker.process_packet(
            1_510_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                srv_null,
                cli_null,
                IP_PROTO_TCP,
                2,
                0,
                &mk_tcp(443, 44400, 500, 100 + tls_ch.len() as u32, 0x18, &null_sh),
            ),
        );
        let _ = worker.process_packet(
            1_520_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                cli_null,
                srv_null,
                IP_PROTO_TCP,
                3,
                0,
                &mk_tcp(
                    44400,
                    443,
                    100 + tls_ch.len() as u32,
                    500 + null_sh.len() as u32,
                    0x18,
                    &app_chunk,
                ),
            ),
        );
        let _ = worker.process_packet(
            1_530_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                srv_null,
                cli_null,
                IP_PROTO_TCP,
                4,
                0,
                &mk_tcp(
                    443,
                    44400,
                    500 + null_sh.len() as u32,
                    100 + tls_ch.len() as u32 + app_chunk.len() as u32,
                    0x18,
                    &app_chunk,
                ),
            ),
        );
        assert_eq!(
            worker.stats().flows_shunted,
            0,
            "TLS-NULL cipher flow MUST NEVER shunt"
        );

        // 3. Valid TLS 1.3 (ClientHello + non-NULL ServerHello 0x1301 + bidirectional AppData > 2048B) -> SHUNTS!
        let valid_ch = wrap_tls_record(
            0x16,
            &build_test_client_hello_handshake(
                "cdn.example.com",
                "h2",
                &[0x1301, 0x1302],
                &[(0x002b, vec![2, 0x03, 0x04])],
            ),
        );
        let valid_sh = build_server_hello_record(0x1301);
        let cli = [10, 1, 0, 6];
        let srv = [93, 184, 216, 34];
        let mut c_seq = 1000u32;
        let mut s_seq = 5000u32;
        let _ = worker.process_packet(
            2_000_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                cli,
                srv,
                IP_PROTO_TCP,
                20,
                0,
                &mk_tcp(44444, 443, c_seq, 0, 0x02, b""),
            ),
        );
        c_seq += 1;
        let _ = worker.process_packet(
            2_005_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                srv,
                cli,
                IP_PROTO_TCP,
                21,
                0,
                &mk_tcp(443, 44444, s_seq, c_seq, 0x12, b""),
            ),
        );
        s_seq += 1;
        let _ = worker.process_packet(
            2_010_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                cli,
                srv,
                IP_PROTO_TCP,
                22,
                0,
                &mk_tcp(44444, 443, c_seq, s_seq, 0x18, &valid_ch),
            ),
        );
        c_seq += valid_ch.len() as u32;
        let _ = worker.process_packet(
            2_020_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                srv,
                cli,
                IP_PROTO_TCP,
                23,
                0,
                &mk_tcp(443, 44444, s_seq, c_seq, 0x18, &valid_sh),
            ),
        );
        s_seq += valid_sh.len() as u32;
        // Bidirectional ApplicationData (0x17) totaling > 2048B
        let _ = worker.process_packet(
            2_030_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                cli,
                srv,
                IP_PROTO_TCP,
                24,
                0,
                &mk_tcp(44444, 443, c_seq, s_seq, 0x18, &app_chunk),
            ),
        );
        c_seq += app_chunk.len() as u32;
        let _ = worker.process_packet(
            2_040_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                srv,
                cli,
                IP_PROTO_TCP,
                25,
                0,
                &mk_tcp(443, 44444, s_seq, c_seq, 0x18, &app_chunk),
            ),
        );
        s_seq += app_chunk.len() as u32;
        // Next packet hits shunted fast-path!
        let _ = worker.process_packet(
            2_050_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                cli,
                srv,
                IP_PROTO_TCP,
                26,
                0,
                &mk_tcp(44444, 443, c_seq, s_seq, 0x18, &app_chunk),
            ),
        );
        assert_eq!(worker.stats().flows_shunted, 1);
        assert!(worker.stats().shunted_packets >= 1);

        // 4. R-L4-03: Valid FIN followed by a new SYN reusing the EXACT same 5-tuple MUST reset shunted=false!
        let _ = worker.process_packet(
            2_060_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                cli,
                srv,
                IP_PROTO_TCP,
                27,
                0,
                &mk_tcp(44444, 443, c_seq + app_chunk.len() as u32, s_seq, 0x11, b""),
            ),
        );
        let shunted_before_reuse = worker.stats().shunted_packets;
        let _ = worker.process_packet(
            2_100_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                cli,
                srv,
                IP_PROTO_TCP,
                28,
                0,
                &mk_tcp(44444, 443, 99_000, 0, 0x02, b""),
            ),
        );
        let _ = worker.process_packet(
            2_110_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                cli,
                srv,
                IP_PROTO_TCP,
                29,
                0,
                &mk_tcp(
                    44444,
                    443,
                    99_001,
                    0,
                    0x18,
                    b"GET /reused HTTP/1.1\r\nHost: x\r\n\r\n",
                ),
            ),
        );
        assert_eq!(
            worker.stats().shunted_packets,
            shunted_before_reuse,
            "new SYN reusing 5-tuple must reset shunted=false so cleartext HTTP is inspected"
        );
    }

    #[test]
    fn adversarial_spoofed_rst_bad_checksum_tunnel_evasion_and_gzip_dpi() {
        let mut policy = NetSecPolicy::default();
        policy.rules.push(DpiRule {
            id: "dpi.gzip.secret".into(),
            title: "Decompressed HTTP secret exploit".into(),
            ioa_id: "IOA-HTTP-GZ".into(),
            severity: 5,
            protocol: Some(AppProtocol::Http),
            anchors: vec!["EXPLOIT_STAGE2".into()],
            regex: None,
            field_predicates: vec![],
            bytecode: vec![],
        });
        let compiled = Arc::new(CompiledNetSecPolicy::compile(policy).expect("compile"));
        let mut worker = NetSecWorker::new(compiled);

        let cli = [10, 7, 0, 1];
        let srv = [10, 7, 0, 2];

        // 1. R-L4-01: Invalid non-zero IPv4 checksum packet rejected before touching session state.
        let mut bad_csum_pkt = mk_eth_ipv4(
            cli,
            srv,
            IP_PROTO_TCP,
            1,
            0,
            &mk_tcp(5000, 80, 100, 0, 0x18, b"EXPLOIT_STAGE2"),
        );
        bad_csum_pkt[24..26].copy_from_slice(&0xdead_u16.to_be_bytes());
        let bad_out = worker.process_packet(1_000_000_000, LinkType::Ethernet, &bad_csum_pkt);
        assert!(bad_out.findings.is_empty());
        assert_eq!(worker.stats().bad_checksum_dropped, 1);

        // 2. R-L4-03: Out-of-window spoofed RST rejected with builtin.tcp.spoofed_rst_anomaly,
        //    and session stays alive to catch gzipped EXPLOIT_STAGE2!
        let _ = worker.process_packet(
            2_000_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                cli,
                srv,
                IP_PROTO_TCP,
                2,
                0,
                &mk_tcp(5000, 80, 100, 0, 0x02, b""),
            ),
        );
        let _ = worker.process_packet(
            2_010_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                srv,
                cli,
                IP_PROTO_TCP,
                3,
                0,
                &mk_tcp(80, 5000, 500, 101, 0x12, b""),
            ),
        );
        let req = b"GET /p HTTP/1.1\r\nHost: target\r\n\r\n";
        let _ = worker.process_packet(
            2_020_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                cli,
                srv,
                IP_PROTO_TCP,
                4,
                0,
                &mk_tcp(5000, 80, 101, 501, 0x18, req),
            ),
        );
        // Spoofed RST with wrong seq 999999 -> MUST NOT kill session!
        let spoof_rst = worker.process_packet(
            2_025_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4_ttl(
                cli,
                srv,
                IP_PROTO_TCP,
                5,
                0,
                40, // also low TTL!
                &mk_tcp(5000, 80, 999_999, 501, 0x04, b""),
            ),
        );
        assert!(
            spoof_rst
                .findings
                .iter()
                .any(|f| f.rule_id == "builtin.tcp.spoofed_rst_anomaly")
        );
        assert_eq!(worker.stats().spoofed_rst_dropped, 1);

        // Gzipped HTTP response arrives AFTER spoofed RST -> decoded via flate2 and caught by CompiledRuleDb!
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"hidden EXPLOIT_STAGE2 payload").expect("gz");
        let gz_body = gz.finish().expect("gz finish");
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gz_body.len()
        )
        .into_bytes();
        resp.extend_from_slice(&gz_body);
        let resp_out = worker.process_packet(
            2_030_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                srv,
                cli,
                IP_PROTO_TCP,
                6,
                0,
                &mk_tcp(80, 5000, 501, 101 + req.len() as u32, 0x18, &resp),
            ),
        );
        assert!(
            resp_out
                .findings
                .iter()
                .any(|f| f.rule_id == "dpi.gzip.secret"),
            "decompressed HTTP gzip body must fire DPI rule even after spoofed RST"
        );

        // 3. R-L4-12: >3 VLAN layers emit builtin.tunnel.depth_evasion.
        let mut vlan4 = vec![0u8; 14];
        vlan4[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        for vid in 1..=4u16 {
            vlan4.extend_from_slice(&vid.to_be_bytes());
            let next = if vid < 4 { 0x8100u16 } else { 0x0800u16 };
            vlan4.extend_from_slice(&next.to_be_bytes());
        }
        vlan4.extend_from_slice(&[0x45; 20]);
        let td_out = worker.process_packet(3_000_000_000, LinkType::Ethernet, &vlan4);
        assert!(
            td_out
                .findings
                .iter()
                .any(|f| f.rule_id == "builtin.tunnel.depth_evasion")
        );
    }

    #[test]
    fn smb2_asset_discovery_never_stores_type3_and_dns_tunnel_and_tiny_frag_alert() {
        let compiled =
            Arc::new(CompiledNetSecPolicy::compile(NetSecPolicy::default()).expect("compile"));
        let mut worker = NetSecWorker::new(compiled);

        let srv = [10, 2, 0, 10];
        let cli = [10, 2, 0, 50];
        let t2 = build_ntlm_type2_challenge_smb2("FILESRV01", "ad.corp.local", 10, 0, 17763);
        let t3 = build_ntlm_type3_authenticate_smb2(b"NTLMV2_SECRET_HASH_DO_NOT_STORE_9999");

        let p_t2 = mk_eth_ipv4(
            srv,
            cli,
            IP_PROTO_TCP,
            1,
            0,
            &mk_tcp(445, 52000, 100, 1, 0x18, &t2),
        );
        let p_t3 = mk_eth_ipv4(
            cli,
            srv,
            IP_PROTO_TCP,
            2,
            0,
            &mk_tcp(52000, 445, 1, 100 + t2.len() as u32, 0x18, &t3),
        );
        let _ = worker.process_packet(1_000_000_000, LinkType::Ethernet, &p_t2);
        let _ = worker.process_packet(1_010_000_000, LinkType::Ethernet, &p_t3);

        let claims = worker.drain_asset_claims();
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].hostnames, vec!["FILESRV01"]);
        assert_eq!(claims[0].domains, vec!["ad.corp.local"]);
        assert_eq!(claims[0].os_hints, vec!["Windows 10.0.17763"]);
        let serialized = serde_json::to_string(&claims).expect("json");
        assert!(!serialized.contains("NTLMV2_SECRET_HASH_DO_NOT_STORE_9999"));

        let dns_raw = build_dns_query(
            0x4242,
            "k9x4m2q7p8w1z5v3n6b0c8f2j7h4r9t1y6d3.exfil.bad.example",
            16,
        );
        let dns_eth = mk_eth_ipv4(
            [10, 2, 0, 50],
            [8, 8, 8, 8],
            IP_PROTO_UDP,
            3,
            0,
            &mk_udp(54000, 53, &dns_raw),
        );
        let dns_out = worker.process_packet(2_000_000_000, LinkType::Ethernet, &dns_eth);
        assert_eq!(dns_out.dns_events.len(), 1);
        assert!(
            dns_out
                .findings
                .iter()
                .any(|f| f.rule_id == "builtin.dns.tunneling")
        );

        let tiny_eth = mk_eth_ipv4(
            [10, 2, 0, 99],
            [10, 2, 0, 10],
            IP_PROTO_TCP,
            404,
            0x2000,
            &[0x12, 0x34, 0x00, 0x50, 0, 0, 0, 1],
        );
        let tiny_out = worker.process_packet(3_000_000_000, LinkType::Ethernet, &tiny_eth);
        assert!(
            tiny_out
                .findings
                .iter()
                .any(|f| f.rule_id == "builtin.ip.tiny_fragment" && f.severity == 5)
        );
    }

    #[test]
    fn whisper_and_hypervision_end_to_end_via_netsec_worker() {
        let policy = NetSecPolicy {
            whisper_min_packets: 16,
            hypervision_scan_target_threshold: 8,
            ..NetSecPolicy::default()
        };
        let compiled = Arc::new(CompiledNetSecPolicy::compile(policy).expect("compile"));
        let mut worker = NetSecWorker::new(compiled);

        let cli = [10, 9, 0, 2];
        let c2 = [203, 0, 113, 88];
        let tls_ch = wrap_tls_record(
            0x16,
            &build_test_client_hello_handshake(
                "updates.beacon.example",
                "h2",
                &[0x1301],
                &[(0x002b, vec![2, 0x03, 0x04])],
            ),
        );
        let mut c_seq = 1000u32;
        let mut s_seq = 5000u32;
        let mut ts = 1_000_000_000u64;
        let _ = worker.process_packet(
            ts,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                cli,
                c2,
                IP_PROTO_TCP,
                1,
                0,
                &mk_tcp(41000, 443, c_seq, 0, 0x18, &tls_ch),
            ),
        );
        c_seq += tls_ch.len() as u32;
        ts += 1_000_000_000;

        let jitters: [i64; 10] = [0, 40, -50, 60, -30, 50, -40, 30, -55, 20];
        let mut whisper_alerted = false;
        for (idx, &jit) in jitters.iter().enumerate() {
            let req = vec![0x17u8; 120 + (idx % 3) * 8];
            let o1 = worker.process_packet(
                ts,
                LinkType::Ethernet,
                &mk_eth_ipv4(
                    cli,
                    c2,
                    IP_PROTO_TCP,
                    10 + idx as u16,
                    0,
                    &mk_tcp(41000, 443, c_seq, s_seq, 0x18, &req),
                ),
            );
            c_seq += req.len() as u32;
            if o1
                .findings
                .iter()
                .any(|f| f.rule_id == "builtin.encrypted.whisper_beacon")
            {
                whisper_alerted = true;
            }
            ts += 15_000_000;
            let resp = vec![0x17u8; 240 + (idx % 4) * 12];
            let o2 = worker.process_packet(
                ts,
                LinkType::Ethernet,
                &mk_eth_ipv4(
                    c2,
                    cli,
                    IP_PROTO_TCP,
                    100 + idx as u16,
                    0,
                    &mk_tcp(443, 41000, s_seq, c_seq, 0x18, &resp),
                ),
            );
            s_seq += resp.len() as u32;
            if o2
                .findings
                .iter()
                .any(|f| f.rule_id == "builtin.encrypted.whisper_beacon")
            {
                whisper_alerted = true;
            }
            ts += (1_000 + jit) as u64 * 1_000_000;
        }
        assert!(whisper_alerted);

        let scanner = [10, 9, 0, 77];
        let mut hv_alerted = false;
        for host in 1..=8u8 {
            let target = [10, 9, 1, host];
            let syn = mk_eth_ipv4(
                scanner,
                target,
                IP_PROTO_TCP,
                200 + u16::from(host),
                0,
                &mk_tcp(50000 + u16::from(host), 445, 1, 0, 0x02, b""),
            );
            let out = worker.process_packet(
                50_000_000_000 + u64::from(host) * 3_000_000_000,
                LinkType::Ethernet,
                &syn,
            );
            assert!(
                !out.findings
                    .iter()
                    .any(|f| f.rule_id == "builtin.graph.hypervision_lateral_scan"),
                "active opening SYNs must NOT prematurely trigger HyperVision"
            );
        }
        // Once the 8 unestablished half-open SYN flows expire past HALF_OPEN_TIMEOUT_NS,
        // HyperVision records them as failed probes and fires!
        let expired = worker.flush_expired(90_000_000_000);
        if expired
            .findings
            .iter()
            .any(|f| f.rule_id == "builtin.graph.hypervision_lateral_scan")
        {
            hv_alerted = true;
        }
        assert!(hv_alerted);
    }

    #[test]
    fn encrypted_beacons_detect_8443_east_west_src_port_8080_and_honor_exact_endpoint_exclusions() {
        use std::net::Ipv6Addr;

        let tls_ch = wrap_tls_record(
            0x16,
            &build_test_client_hello_handshake(
                "updates.c2.example",
                "h2",
                &[0x1301],
                &[(0x002b, vec![2, 0x03, 0x04])],
            ),
        );
        let tls_sh = build_server_hello_record(0x1301);

        // 1. Plaintext bare TCP SYN never triggers IOA-NET-ENC-02; external :8443 TLS C2 DOES trigger.
        {
            let policy = NetSecPolicy {
                mode: PassiveMode::Alerting,
                ..NetSecPolicy::default()
            };
            let mut worker = NetSecWorker::new(Arc::new(
                CompiledNetSecPolicy::compile(policy).expect("compile"),
            ));
            let pod_ip = [10, 42, 0, 9];
            let ext_c2 = [198, 51, 100, 77];

            let mut ts = 1_000_000_000u64;
            for i in 0..10u16 {
                let plain_out = worker.process_packet(
                    ts,
                    LinkType::Ethernet,
                    &mk_eth_ipv4(
                        pod_ip,
                        ext_c2,
                        IP_PROTO_TCP,
                        10 + i,
                        0,
                        &mk_tcp(45000 + i, 9000, 500, 0, 0x02, b""),
                    ),
                );
                assert!(
                    !plain_out
                        .findings
                        .iter()
                        .any(|f| f.ioa_id == "IOA-NET-ENC-02"),
                    "plaintext bare SYN must not trigger IOA-NET-ENC-02"
                );
                ts += 60_000_000_000;
            }

            let mut ext_8443_alerted = false;
            let mut t_8443 = 1_000_000_000_000u64;
            for i in 0..8u16 {
                let sport = 52000 + i;
                let _ = worker.process_packet(
                    t_8443,
                    LinkType::Ethernet,
                    &mk_eth_ipv4(
                        pod_ip,
                        ext_c2,
                        IP_PROTO_TCP,
                        600 + i,
                        0,
                        &mk_tcp(sport, 8443, 1000, 0, 0x02, b""),
                    ),
                );
                let out_ch = worker.process_packet(
                    t_8443 + 2_000_000,
                    LinkType::Ethernet,
                    &mk_eth_ipv4(
                        pod_ip,
                        ext_c2,
                        IP_PROTO_TCP,
                        700 + i,
                        0,
                        &mk_tcp(sport, 8443, 1001, 2000, 0x18, &tls_ch),
                    ),
                );
                if out_ch.findings.iter().any(|f| f.ioa_id == "IOA-NET-ENC-02") {
                    ext_8443_alerted = true;
                }
                t_8443 += 60_000_000_000;
            }
            assert!(
                ext_8443_alerted,
                "external :8443 periodic TLS C2 beacon must trigger IOA-NET-ENC-02"
            );
        }

        // 2. East-west RFC1918, CGNAT (100.64.0.0/10), and IPv6 ULA periodic TLS beacons on :9443
        //    MUST ALL trigger IOA-NET-ENC-02 (no blanket internal-IP blinding).
        for (src, dst, label) in [
            ([10, 42, 0, 9], [10, 42, 0, 50], "RFC1918"),
            ([100, 64, 1, 2], [100, 64, 1, 3], "CGNAT"),
        ] {
            let mut worker = NetSecWorker::new(Arc::new(
                CompiledNetSecPolicy::compile(NetSecPolicy::default()).expect("compile"),
            ));
            let mut alerted = false;
            let mut t = 1_000_000_000u64;
            for i in 0..8u16 {
                let sport = 53000 + i;
                let _ = worker.process_packet(
                    t,
                    LinkType::Ethernet,
                    &mk_eth_ipv4(
                        src,
                        dst,
                        IP_PROTO_TCP,
                        1 + i,
                        0,
                        &mk_tcp(sport, 9443, 1000, 0, 0x02, b""),
                    ),
                );
                let out_ch = worker.process_packet(
                    t + 2_000_000,
                    LinkType::Ethernet,
                    &mk_eth_ipv4(
                        src,
                        dst,
                        IP_PROTO_TCP,
                        100 + i,
                        0,
                        &mk_tcp(sport, 9443, 1001, 2000, 0x18, &tls_ch),
                    ),
                );
                if out_ch.findings.iter().any(|f| f.ioa_id == "IOA-NET-ENC-02") {
                    alerted = true;
                }
                t += 60_000_000_000;
            }
            assert!(
                alerted,
                "{label} east-west :9443 periodic TLS beacon must trigger IOA-NET-ENC-02"
            );
        }
        {
            let mut worker = NetSecWorker::new(Arc::new(
                CompiledNetSecPolicy::compile(NetSecPolicy::default()).expect("compile"),
            ));
            let ula_src: Ipv6Addr = "fd00:42::10".parse().expect("ula src");
            let ula_dst: Ipv6Addr = "fd00:42::20".parse().expect("ula dst");
            let mut alerted = false;
            let mut t = 1_000_000_000u64;
            for i in 0..8u16 {
                let sport = 54000 + i;
                let _ = worker.process_packet(
                    t,
                    LinkType::Ethernet,
                    &mk_eth_ipv6(
                        ula_src,
                        ula_dst,
                        IP_PROTO_TCP,
                        &mk_tcp(sport, 9443, 1000, 0, 0x02, b""),
                    ),
                );
                let out_ch = worker.process_packet(
                    t + 2_000_000,
                    LinkType::Ethernet,
                    &mk_eth_ipv6(
                        ula_src,
                        ula_dst,
                        IP_PROTO_TCP,
                        &mk_tcp(sport, 9443, 1001, 2000, 0x18, &tls_ch),
                    ),
                );
                if out_ch.findings.iter().any(|f| f.ioa_id == "IOA-NET-ENC-02") {
                    alerted = true;
                }
                t += 60_000_000_000;
            }
            assert!(
                alerted,
                "IPv6 ULA east-west :9443 periodic TLS beacon must trigger IOA-NET-ENC-02"
            );
        }

        // 3. Client binding src_port = 8080 to :9443 C2 MUST trigger BOTH IOA-NET-ENC-02
        //    (cross-flow) AND IOA-NET-ENC-01 (intra-flow Whisper) — zero src_port bypass!
        {
            let policy = NetSecPolicy {
                whisper_min_packets: 16,
                ..NetSecPolicy::default()
            };
            let mut worker = NetSecWorker::new(Arc::new(
                CompiledNetSecPolicy::compile(policy).expect("compile"),
            ));
            let cli = [10, 42, 0, 9];
            let c2 = [198, 51, 100, 99];

            // 3a. Cross-flow repeated TLS callbacks reusing src_port=8080 -> :9443.
            let mut cf_alerted = false;
            let mut t = 1_000_000_000u64;
            for i in 0..8u32 {
                let isn = 10_000 + i * 50_000;
                let _ = worker.process_packet(
                    t,
                    LinkType::Ethernet,
                    &mk_eth_ipv4(
                        cli,
                        c2,
                        IP_PROTO_TCP,
                        (1 + i * 3) as u16,
                        0,
                        &mk_tcp(8080, 9443, isn, 0, 0x02, b""),
                    ),
                );
                let out_ch = worker.process_packet(
                    t + 2_000_000,
                    LinkType::Ethernet,
                    &mk_eth_ipv4(
                        cli,
                        c2,
                        IP_PROTO_TCP,
                        (2 + i * 3) as u16,
                        0,
                        &mk_tcp(8080, 9443, isn + 1, 2000, 0x18, &tls_ch),
                    ),
                );
                if out_ch.findings.iter().any(|f| f.ioa_id == "IOA-NET-ENC-02") {
                    cf_alerted = true;
                }
                let _ = worker.process_packet(
                    t + 4_000_000,
                    LinkType::Ethernet,
                    &mk_eth_ipv4(
                        cli,
                        c2,
                        IP_PROTO_TCP,
                        (3 + i * 3) as u16,
                        0,
                        &mk_tcp(8080, 9443, isn + 1 + tls_ch.len() as u32, 2000, 0x11, b""),
                    ),
                );
                t += 60_000_000_000;
            }
            assert!(
                cf_alerted,
                "client connecting from src_port=8080 to :9443 must trigger IOA-NET-ENC-02"
            );

            // 3b. Intra-flow Whisper beacon from src_port=8080 -> :9443.
            let mut w_worker = NetSecWorker::new(Arc::new(
                CompiledNetSecPolicy::compile(NetSecPolicy {
                    whisper_min_packets: 16,
                    ..NetSecPolicy::default()
                })
                .expect("compile"),
            ));
            let mut c_seq = 1000u32;
            let mut s_seq = 5000u32;
            let mut wt = 1_000_000_000u64;
            let _ = w_worker.process_packet(
                wt,
                LinkType::Ethernet,
                &mk_eth_ipv4(
                    cli,
                    c2,
                    IP_PROTO_TCP,
                    1,
                    0,
                    &mk_tcp(8080, 9443, c_seq, 0, 0x18, &tls_ch),
                ),
            );
            c_seq += tls_ch.len() as u32;
            wt += 1_000_000_000;
            let mut whisper_alerted = false;
            for (idx, &jit) in [0i64, 40, -50, 60, -30, 50, -40, 30, -55, 20]
                .iter()
                .enumerate()
            {
                let req = vec![0x17u8; 120 + (idx % 3) * 8];
                let o1 = w_worker.process_packet(
                    wt,
                    LinkType::Ethernet,
                    &mk_eth_ipv4(
                        cli,
                        c2,
                        IP_PROTO_TCP,
                        10 + idx as u16,
                        0,
                        &mk_tcp(8080, 9443, c_seq, s_seq, 0x18, &req),
                    ),
                );
                c_seq += req.len() as u32;
                wt += 15_000_000;
                let resp = vec![0x17u8; 240 + (idx % 4) * 12];
                let o2 = w_worker.process_packet(
                    wt,
                    LinkType::Ethernet,
                    &mk_eth_ipv4(
                        c2,
                        cli,
                        IP_PROTO_TCP,
                        100 + idx as u16,
                        0,
                        &mk_tcp(9443, 8080, s_seq, c_seq, 0x18, &resp),
                    ),
                );
                s_seq += resp.len() as u32;
                if o1
                    .findings
                    .iter()
                    .chain(o2.findings.iter())
                    .any(|f| f.ioa_id == "IOA-NET-ENC-01")
                {
                    whisper_alerted = true;
                }
                wt += (1_000 + jit) as u64 * 1_000_000;
            }
            assert!(
                whisper_alerted,
                "client using src_port=8080 to :9443 must not bypass Whisper IOA-NET-ENC-01"
            );
        }

        // 4. beacon_exclude_endpoints = ["10.42.0.1:8444"] suppresses BOTH C2S and S2C packets
        //    for 10.42.0.1:8444 (including IPv4-mapped IPv6 ::ffff:10.42.0.1) across Whisper &
        //    CrossFlowBeaconTracker, while 10.42.0.1:8443 and 10.42.0.1:6443 STILL detect beacons!
        {
            let policy = NetSecPolicy {
                whisper_min_packets: 16,
                beacon_exclude_endpoints: vec!["10.42.0.1:8444".to_string()],
                ..NetSecPolicy::default()
            };
            let mut worker = NetSecWorker::new(Arc::new(
                CompiledNetSecPolicy::compile(policy).expect("compile"),
            ));
            let cli_v4 = [10, 42, 0, 9];
            let srv_v4 = [10, 42, 0, 1];
            let cli_mapped = Ipv4Addr::from(cli_v4).to_ipv6_mapped();
            let srv_mapped = Ipv4Addr::from(srv_v4).to_ipv6_mapped();

            // 4a. Bidirectional C2S+S2C periodic TLS flow to 10.42.0.1:8444 (IPv4) & ::ffff:10.42.0.1:8444.
            let mut c_seq = 1000u32;
            let mut s_seq = 5000u32;
            let mut wt = 1_000_000_000u64;
            let _ = worker.process_packet(
                wt,
                LinkType::Ethernet,
                &mk_eth_ipv4(
                    cli_v4,
                    srv_v4,
                    IP_PROTO_TCP,
                    1,
                    0,
                    &mk_tcp(41100, 8444, c_seq, 0, 0x18, &tls_ch),
                ),
            );
            c_seq += tls_ch.len() as u32;
            let _ = worker.process_packet(
                wt + 1_000_000,
                LinkType::Ethernet,
                &mk_eth_ipv4(
                    srv_v4,
                    cli_v4,
                    IP_PROTO_TCP,
                    2,
                    0,
                    &mk_tcp(8444, 41100, s_seq, c_seq, 0x18, &tls_sh),
                ),
            );
            s_seq += tls_sh.len() as u32;
            wt += 1_000_000_000;

            let mut m_c_seq = 1000u32;
            let mut m_s_seq = 5000u32;
            let _ = worker.process_packet(
                wt,
                LinkType::Ethernet,
                &mk_eth_ipv6(
                    cli_mapped,
                    srv_mapped,
                    IP_PROTO_TCP,
                    &mk_tcp(41101, 8444, m_c_seq, 0, 0x18, &tls_ch),
                ),
            );
            m_c_seq += tls_ch.len() as u32;
            let _ = worker.process_packet(
                wt + 1_000_000,
                LinkType::Ethernet,
                &mk_eth_ipv6(
                    srv_mapped,
                    cli_mapped,
                    IP_PROTO_TCP,
                    &mk_tcp(8444, 41101, m_s_seq, m_c_seq, 0x18, &tls_sh),
                ),
            );
            m_s_seq += tls_sh.len() as u32;
            wt += 1_000_000_000;

            for (idx, &jit) in [0i64, 40, -50, 60, -30, 50, -40, 30, -55, 20]
                .iter()
                .enumerate()
            {
                let req = vec![0x17u8; 128 + (idx % 3) * 8];
                let resp = vec![0x17u8; 256 + (idx % 4) * 16];
                let o_v4_c2s = worker.process_packet(
                    wt,
                    LinkType::Ethernet,
                    &mk_eth_ipv4(
                        cli_v4,
                        srv_v4,
                        IP_PROTO_TCP,
                        20 + idx as u16,
                        0,
                        &mk_tcp(41100, 8444, c_seq, s_seq, 0x18, &req),
                    ),
                );
                c_seq += req.len() as u32;
                let o_v4_s2c = worker.process_packet(
                    wt + 15_000_000,
                    LinkType::Ethernet,
                    &mk_eth_ipv4(
                        srv_v4,
                        cli_v4,
                        IP_PROTO_TCP,
                        120 + idx as u16,
                        0,
                        &mk_tcp(8444, 41100, s_seq, c_seq, 0x18, &resp),
                    ),
                );
                s_seq += resp.len() as u32;

                let o_v6_c2s = worker.process_packet(
                    wt + 20_000_000,
                    LinkType::Ethernet,
                    &mk_eth_ipv6(
                        cli_mapped,
                        srv_mapped,
                        IP_PROTO_TCP,
                        &mk_tcp(41101, 8444, m_c_seq, m_s_seq, 0x18, &req),
                    ),
                );
                m_c_seq += req.len() as u32;
                let o_v6_s2c = worker.process_packet(
                    wt + 35_000_000,
                    LinkType::Ethernet,
                    &mk_eth_ipv6(
                        srv_mapped,
                        cli_mapped,
                        IP_PROTO_TCP,
                        &mk_tcp(8444, 41101, m_s_seq, m_c_seq, 0x18, &resp),
                    ),
                );
                m_s_seq += resp.len() as u32;

                for o in [&o_v4_c2s, &o_v4_s2c, &o_v6_c2s, &o_v6_s2c] {
                    assert!(
                        !o.findings
                            .iter()
                            .any(|f| f.ioa_id.starts_with("IOA-NET-ENC-")),
                        "excluded endpoint 10.42.0.1:8444 (C2S & S2C, IPv4 & v4-mapped) must not alert"
                    );
                }
                wt += (1_000 + jit) as u64 * 1_000_000;
            }
            // White-box S2C parity check: neither C2S nor S2C packets ever entered WhisperTracker
            // or CrossFlowBeaconTracker for the excluded endpoint!
            assert_eq!(
                worker.whisper.active_flows(),
                0,
                "excluded endpoint C2S & S2C packets must not enter WhisperTracker"
            );
            assert_eq!(
                worker.cross_flow_beacon.active_tuples(),
                0,
                "excluded endpoint must not enter CrossFlowBeaconTracker"
            );

            // 4b. Repeated short flows to 10.42.0.1:8444 stay silent; 10.42.0.1:8443 and :6443 ALERT!
            let mut t_ep = 100_000_000_000u64;
            for i in 0..8u16 {
                let sport = 55000 + i;
                let _ = worker.process_packet(
                    t_ep,
                    LinkType::Ethernet,
                    &mk_eth_ipv4(
                        cli_v4,
                        srv_v4,
                        IP_PROTO_TCP,
                        200 + i,
                        0,
                        &mk_tcp(sport, 8444, 100, 0, 0x02, b""),
                    ),
                );
                let out_ch = worker.process_packet(
                    t_ep + 1_000_000,
                    LinkType::Ethernet,
                    &mk_eth_ipv4(
                        cli_v4,
                        srv_v4,
                        IP_PROTO_TCP,
                        300 + i,
                        0,
                        &mk_tcp(sport, 8444, 101, 200, 0x18, &tls_ch),
                    ),
                );
                assert!(
                    !out_ch
                        .findings
                        .iter()
                        .any(|f| f.ioa_id.starts_with("IOA-NET-ENC-"))
                );
                t_ep += 60_000_000_000;
            }
            assert_eq!(worker.cross_flow_beacon.active_tuples(), 0);

            for (port_idx, active_port) in [8443u16, 6443].into_iter().enumerate() {
                let mut alerted = false;
                let mut t_p = 1_000_000_000_000u64 + (port_idx as u64) * 1_000_000_000_000;
                for i in 0..8u16 {
                    let sport = 56000 + (port_idx as u16) * 100 + i;
                    let _ = worker.process_packet(
                        t_p,
                        LinkType::Ethernet,
                        &mk_eth_ipv4(
                            cli_v4,
                            srv_v4,
                            IP_PROTO_TCP,
                            400 + i,
                            0,
                            &mk_tcp(sport, active_port, 100, 0, 0x02, b""),
                        ),
                    );
                    let out_ch = worker.process_packet(
                        t_p + 1_000_000,
                        LinkType::Ethernet,
                        &mk_eth_ipv4(
                            cli_v4,
                            srv_v4,
                            IP_PROTO_TCP,
                            500 + i,
                            0,
                            &mk_tcp(sport, active_port, 101, 200, 0x18, &tls_ch),
                        ),
                    );
                    if out_ch.findings.iter().any(|f| f.ioa_id == "IOA-NET-ENC-02") {
                        alerted = true;
                    }
                    t_p += 60_000_000_000;
                }
                assert!(
                    alerted,
                    "10.42.0.1:{active_port} must still trigger IOA-NET-ENC-02 when only :8444 is excluded"
                );
            }
        }

        // 5. UDP QUIC counts ONCE per flow via cross_flow_beacon_counted latch:
        //    - 8 periodic QUIC packets on ONE 5-tuple must NOT trigger IOA-NET-ENC-02;
        //    - 8 distinct periodic QUIC flows to :9443 DO trigger IOA-NET-ENC-02.
        {
            let ch_quic = build_test_client_hello_handshake(
                "quic.c2.example",
                "h3",
                &[0x1301],
                &[(0x002b, vec![2, 0x03, 0x04])],
            );
            let cli = [10, 42, 0, 9];
            let c2 = [198, 51, 100, 88];

            let mut single_flow_worker = NetSecWorker::new(Arc::new(
                CompiledNetSecPolicy::compile(NetSecPolicy::default()).expect("compile"),
            ));
            let mut ts = 1_000_000_000u64;
            for i in 0..8u32 {
                let dcid = [0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04];
                let quic_pkt =
                    build_protected_quic_initial_packet(QUIC_V1_VERSION, &dcid, i + 1, &ch_quic);
                let out = single_flow_worker.process_packet(
                    ts,
                    LinkType::Ethernet,
                    &mk_eth_ipv4(
                        cli,
                        c2,
                        IP_PROTO_UDP,
                        (1 + i) as u16,
                        0,
                        &mk_udp(57000, 9443, &quic_pkt),
                    ),
                );
                assert!(
                    !out.findings.iter().any(|f| f.ioa_id == "IOA-NET-ENC-02"),
                    "multiple QUIC packets on a single flow must count only once in CrossFlowBeaconTracker"
                );
                ts += 60_000_000_000;
            }

            let mut multi_flow_worker = NetSecWorker::new(Arc::new(
                CompiledNetSecPolicy::compile(NetSecPolicy::default()).expect("compile"),
            ));
            let mut quic_cf_alerted = false;
            let mut t_q = 1_000_000_000u64;
            for i in 0..8u16 {
                let dcid = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, (i >> 8) as u8, i as u8];
                let quic_pkt =
                    build_protected_quic_initial_packet(QUIC_V1_VERSION, &dcid, 1, &ch_quic);
                let out = multi_flow_worker.process_packet(
                    t_q,
                    LinkType::Ethernet,
                    &mk_eth_ipv4(
                        cli,
                        c2,
                        IP_PROTO_UDP,
                        100 + i,
                        0,
                        &mk_udp(58000 + i, 9443, &quic_pkt),
                    ),
                );
                if out.findings.iter().any(|f| f.ioa_id == "IOA-NET-ENC-02") {
                    quic_cf_alerted = true;
                }
                t_q += 60_000_000_000;
            }
            assert!(
                quic_cf_alerted,
                "periodic distinct UDP QUIC flows to :9443 must trigger IOA-NET-ENC-02"
            );
        }
    }

    #[test]
    fn gap_overflow_anchors_head_observe_only_swap_rtt_and_smb_tftp_carving() {
        let mut policy = NetSecPolicy {
            mode: PassiveMode::ObserveOnly,
            max_ooo_bytes_per_flow: 1_024,
            max_total_ooo_bytes: 4_096,
            ..NetSecPolicy::default()
        };
        policy.rules.push(DpiRule {
            id: "dpi.test.evil".into(),
            title: "Evil marker".into(),
            ioa_id: "IOA-TEST-1".into(),
            severity: 5,
            protocol: None,
            anchors: vec!["EVIL".into()],
            regex: None,
            field_predicates: vec![],
            bytecode: vec![],
        });
        let compiled_obs =
            Arc::new(CompiledNetSecPolicy::compile(policy.clone()).expect("compile"));
        let mut worker = NetSecWorker::new(compiled_obs);

        let c = [10, 8, 0, 1];
        let s = [10, 8, 0, 2];
        let _ = worker.process_packet(
            1_000_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                c,
                s,
                IP_PROTO_TCP,
                1,
                0,
                &mk_tcp(45000, 9000, 100, 0, 0x02, b""),
            ),
        );
        let _ = worker.process_packet(
            1_025_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                s,
                c,
                IP_PROTO_TCP,
                2,
                0,
                &mk_tcp(9000, 45000, 200, 101, 0x12, b""),
            ),
        );

        // R-L4-01: Send "EV" at 101, leave gap at 103..107, flood >1024B OOO junk at 107!
        // Engine MUST emit builtin.tcp.gap_overflow AND keep head anchored at 103 so when
        // real payload "xxEVILyy" arrives at 103 it is STILL detected!
        let o1 = worker.process_packet(
            1_030_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                c,
                s,
                IP_PROTO_TCP,
                3,
                0,
                &mk_tcp(45000, 9000, 101, 201, 0x18, b"EV"),
            ),
        );
        let ooo_flood = vec![b'J'; 1_200];
        let o2 = worker.process_packet(
            1_035_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                c,
                s,
                IP_PROTO_TCP,
                4,
                0,
                &mk_tcp(45000, 9000, 107, 201, 0x18, &ooo_flood),
            ),
        );
        assert!(o1.findings.is_empty());
        assert!(
            o2.findings
                .iter()
                .any(|f| f.rule_id == "builtin.tcp.gap_overflow"),
            "OOO flood must emit builtin.tcp.gap_overflow"
        );

        // Now head packet arrives at anchored seq 103 -> caught in ObserveOnly (forensic_capture = false)!
        let o3 = worker.process_packet(
            1_040_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                c,
                s,
                IP_PROTO_TCP,
                5,
                0,
                &mk_tcp(45000, 9000, 103, 201, 0x18, b"xxEVILyy"),
            ),
        );
        assert_eq!(o3.findings.len(), 1);
        assert_eq!(o3.findings[0].mode, PassiveMode::ObserveOnly);
        assert!(!o3.findings[0].forensic_capture);

        // Hot-swap to Alerting -> forensic_capture = true + FIN emits FlowTelemetry with xdr_rtt_ms == 25.0!
        policy.mode = PassiveMode::Alerting;
        worker.swap_policy(Arc::new(
            CompiledNetSecPolicy::compile(policy).expect("compile"),
        ));
        let o4 = worker.process_packet(
            1_045_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                c,
                s,
                IP_PROTO_TCP,
                6,
                0,
                &mk_tcp(45000, 9000, 111, 201, 0x19, b"EVIL"),
            ),
        );
        assert_eq!(o4.findings.len(), 1);
        assert_eq!(o4.findings[0].mode, PassiveMode::Alerting);
        assert!(o4.findings[0].forensic_capture);
        assert_eq!(o4.flow_events.len(), 1);
        assert_eq!(o4.flow_events[0].xdr_rtt_ms, Some(25.0));

        // TFTP WRQ + DATA script carving
        let mut wrq = vec![0x00, 0x02];
        wrq.extend_from_slice(b"implant.sh\0octet\0");
        let mut data = vec![0x00, 0x03, 0x00, 0x01];
        data.extend_from_slice(b"#!/bin/sh\nid\n");
        let _ = worker.process_packet(
            2_000_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(c, s, IP_PROTO_UDP, 20, 0, &mk_udp(48000, 69, &wrq)),
        );
        let tftp_out = worker.process_packet(
            2_005_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(c, s, IP_PROTO_UDP, 21, 0, &mk_udp(48000, 69, &data)),
        );
        assert_eq!(tftp_out.extracted_files.len(), 1);
        assert_eq!(tftp_out.extracted_files[0].protocol, AppProtocol::Tftp);
        assert_eq!(
            tftp_out.extracted_files[0].kind,
            Some(FileMagicKind::Script)
        );
        assert_eq!(
            tftp_out.extracted_files[0].filename.as_deref(),
            Some("implant.sh")
        );

        // SMB2 CREATE + WRITE ELF carving finalized on TCP FIN
        let mut smb_create = vec![0u8; 64 + 56];
        smb_create[0..4].copy_from_slice(b"\xfeSMB");
        smb_create[12..14].copy_from_slice(&0x0005u16.to_le_bytes());
        let name_u16: Vec<u8> = "drop.elf"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let name_off = smb_create.len() as u16;
        smb_create[108..110].copy_from_slice(&name_off.to_le_bytes());
        smb_create[110..112].copy_from_slice(&(name_u16.len() as u16).to_le_bytes());
        smb_create.extend_from_slice(&name_u16);
        let mut nb_create = vec![0, 0, (smb_create.len() >> 8) as u8, smb_create.len() as u8];
        nb_create.extend_from_slice(&smb_create);

        let elf_bytes = b"\x7fELF\x02\x01\x01\x00PAYLOAD_BYTES";
        let mut smb_write = vec![0u8; 64 + 48];
        smb_write[0..4].copy_from_slice(b"\xfeSMB");
        smb_write[12..14].copy_from_slice(&0x0009u16.to_le_bytes());
        let data_off = smb_write.len() as u16;
        smb_write[66..68].copy_from_slice(&data_off.to_le_bytes());
        smb_write[68..72].copy_from_slice(&(elf_bytes.len() as u32).to_le_bytes());
        smb_write.extend_from_slice(elf_bytes);
        let mut nb_write = vec![0, 0, (smb_write.len() >> 8) as u8, smb_write.len() as u8];
        nb_write.extend_from_slice(&smb_write);

        let _ = worker.process_packet(
            3_000_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                c,
                s,
                IP_PROTO_TCP,
                30,
                0,
                &mk_tcp(49000, 445, 1, 1, 0x18, &nb_create),
            ),
        );
        let smb_out = worker.process_packet(
            3_010_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                c,
                s,
                IP_PROTO_TCP,
                31,
                0,
                &mk_tcp(49000, 445, 1 + nb_create.len() as u32, 1, 0x19, &nb_write),
            ),
        );
        assert_eq!(smb_out.extracted_files.len(), 1);
        assert_eq!(smb_out.extracted_files[0].protocol, AppProtocol::Smb2);
        assert_eq!(smb_out.extracted_files[0].kind, Some(FileMagicKind::Elf));
        assert_eq!(
            smb_out.extracted_files[0].filename.as_deref(),
            Some("drop.elf")
        );
    }

    #[test]
    fn ssh_newkeys_shunt_vs_http_never_shunts_vxlan_vni_isolation_and_ipv6_atomic_dpi() {
        let mut policy = NetSecPolicy {
            shunt_after_bytes: 512,
            ..NetSecPolicy::default()
        };
        policy.rules.push(DpiRule {
            id: "dpi.atomic.hit".into(),
            title: "Atomic fragment payload hit".into(),
            ioa_id: "IOA-ATOMIC".into(),
            severity: 5,
            protocol: None,
            anchors: vec!["ATOMIC_SECRET".into()],
            regex: None,
            field_predicates: vec![],
            bytecode: vec![],
        });
        let compiled = Arc::new(CompiledNetSecPolicy::compile(policy).expect("compile"));
        let mut worker = NetSecWorker::new(compiled);

        // 1. R-L4-02: IPv6 Atomic Fragment emits telemetry finding AND runs DPI on inner TCP payload!
        let mut inner_tcp = mk_tcp(42000, 8080, 10, 0, 0x18, b"ATOMIC_SECRET_DATA");
        let src_v6 = IpAddr::V6(std::net::Ipv6Addr::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]));
        let dst_v6 = IpAddr::V6(std::net::Ipv6Addr::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ]));
        let v6_tcp_csum = compute_l4_checksum(src_v6, dst_v6, IP_PROTO_TCP, &inner_tcp);
        inner_tcp[16..18].copy_from_slice(&v6_tcp_csum.to_be_bytes());
        let mut v6_body = vec![IP_PROTO_TCP, 0, 0, 0, 0, 0, 0, 1]; // Fragment header offset=0, MF=0
        v6_body.extend_from_slice(&inner_tcp);
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&(v6_body.len() as u16).to_be_bytes());
        v6[6] = 44;
        v6[7] = 64;
        v6[23] = 1;
        v6[39] = 2;
        v6.extend_from_slice(&v6_body);
        let a_out = worker.process_packet(1_000_000_000, LinkType::RawIp, &v6);
        assert!(
            a_out
                .findings
                .iter()
                .any(|f| f.rule_id == "builtin.ip.ipv6_atomic_fragment")
        );
        assert!(a_out.findings.iter().any(|f| f.rule_id == "dpi.atomic.hit"));

        // 2. R-L4-06: HTTP > 512B MUST NEVER shunt; SSH with bidirectional banners + NEWKEYS DOES shunt!
        let c = [10, 4, 0, 1];
        let s = [10, 4, 0, 2];
        let _ = worker.process_packet(
            2_000_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                c,
                s,
                IP_PROTO_TCP,
                1,
                0,
                &mk_tcp(
                    50001,
                    80,
                    1,
                    1,
                    0x18,
                    b"GET /big HTTP/1.1\r\nHost: a\r\n\r\n",
                ),
            ),
        );
        let big_http_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n{}",
            "X".repeat(1024)
        );
        let _ = worker.process_packet(
            2_010_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                s,
                c,
                IP_PROTO_TCP,
                2,
                0,
                &mk_tcp(80, 50001, 1, 31, 0x18, big_http_resp.as_bytes()),
            ),
        );
        assert_eq!(worker.stats().flows_shunted, 0, "HTTP must NEVER shunt");

        // SSH bidirectional banners + bidirectional SSH_MSG_NEWKEYS (21) + >512B -> SHUNTS!
        let mut ssh_c2s_banner = b"SSH-2.0-OpenSSH_9.6\r\n".to_vec();
        let ssh_newkeys = [0u8, 0, 0, 12, 10, 21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        ssh_c2s_banner.extend_from_slice(&ssh_newkeys);
        let mut ssh_s2c_banner = b"SSH-2.0-OpenSSH_9.6\r\n".to_vec();
        ssh_s2c_banner.extend_from_slice(&ssh_newkeys);
        let _ = worker.process_packet(
            3_000_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                c,
                s,
                IP_PROTO_TCP,
                10,
                0,
                &mk_tcp(50002, 22, 1, 1, 0x18, &ssh_c2s_banner),
            ),
        );
        let _ = worker.process_packet(
            3_010_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                s,
                c,
                IP_PROTO_TCP,
                11,
                0,
                &mk_tcp(
                    22,
                    50002,
                    1,
                    1 + ssh_c2s_banner.len() as u32,
                    0x18,
                    &ssh_s2c_banner,
                ),
            ),
        );
        let enc_ssh = vec![0x99u8; 600];
        let _ = worker.process_packet(
            3_020_000_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                c,
                s,
                IP_PROTO_TCP,
                12,
                0,
                &mk_tcp(
                    50002,
                    22,
                    1 + ssh_c2s_banner.len() as u32,
                    1 + ssh_s2c_banner.len() as u32,
                    0x18,
                    &enc_ssh,
                ),
            ),
        );
        assert_eq!(
            worker.stats().flows_shunted,
            1,
            "SSH after bidirectional NEWKEYS should shunt"
        );

        // 3. R-L4-12: Two overlapping RFC 1918 5-tuples in VXLAN VNI 100 vs VNI 200 keep isolated sessions
        //    while producing identical standard 5-tuple Corelight Community ID v1!
        let wrap_vxlan = |vni: u32, inner_payload: &[u8]| -> Vec<u8> {
            let inner = mk_eth_ipv4(
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                IP_PROTO_TCP,
                1,
                0,
                &mk_tcp(12345, 80, 100, 0, 0x18, inner_payload),
            );
            let mut vx = vec![
                0x08,
                0,
                0,
                0,
                ((vni >> 16) & 0xff) as u8,
                ((vni >> 8) & 0xff) as u8,
                (vni & 0xff) as u8,
                0,
            ];
            vx.extend_from_slice(&inner);
            mk_eth_ipv4(
                [172, 16, 0, 1],
                [172, 16, 0, 2],
                IP_PROTO_UDP,
                50,
                0,
                &mk_udp(40000, 4789, &vx),
            )
        };
        let active_before = worker.stats().active_sessions;
        let out_v100 = worker.process_packet(
            4_000_000_000,
            LinkType::Ethernet,
            &wrap_vxlan(100, b"TENANT_A"),
        );
        let out_v200 = worker.process_packet(
            4_001_000_000,
            LinkType::Ethernet,
            &wrap_vxlan(200, b"TENANT_B"),
        );
        assert_eq!(out_v100.community_id, out_v200.community_id);
        assert_eq!(
            worker.stats().active_sessions,
            active_before + 2,
            "VXLAN VNI 100 and VNI 200 must maintain isolated sessions in SessionTable"
        );
        assert!(
            out_v200.findings.is_empty(),
            "distinct VNI tenant payload at same seq must NOT trigger false TCP_OVERLAP_EVASION"
        );
    }

    #[test]
    fn r_l4_c01_zero_tcp_checksum_dropped_with_zero_session_mutation() {
        let mut policy = NetSecPolicy::default();
        policy.rules.push(DpiRule {
            id: "dpi.csum.test".into(),
            title: "Marker".into(),
            ioa_id: "IOA-CSUM".into(),
            severity: 5,
            protocol: None,
            anchors: vec!["EXPLOIT".into()],
            regex: None,
            field_predicates: vec![],
            bytecode: vec![],
        });
        let compiled = Arc::new(CompiledNetSecPolicy::compile(policy).expect("compile"));
        let mut worker = NetSecWorker::new(compiled);

        let mut pkt = mk_eth_ipv4(
            [10, 11, 0, 1],
            [10, 11, 0, 2],
            IP_PROTO_TCP,
            1,
            0,
            &mk_tcp(51000, 80, 100, 0, 0x18, b"EXPLOIT"),
        );
        // Zero out TCP checksum field while leaving valid IPv4 header checksum.
        pkt[14 + 20 + 16..14 + 20 + 18].copy_from_slice(&0u16.to_be_bytes());
        let view = parse_frame(LinkType::Ethernet, &pkt).expect("parses");
        assert!(view.bad_checksum);

        let out = worker.process_packet(1_000_000_000, LinkType::Ethernet, &pkt);
        assert!(out.findings.is_empty());
        assert_eq!(worker.stats().bad_checksum_dropped, 1);
        assert_eq!(worker.stats().active_sessions, 0, "zero session mutation");
    }

    #[test]
    fn r_l4_c02_and_c09_ack_sender_gating_and_ttl_decoy_and_ratchet_immunity() {
        let mut policy = NetSecPolicy::default();
        policy.rules.push(DpiRule {
            id: "dpi.head.exploit".into(),
            title: "Head exploit".into(),
            ioa_id: "IOA-HEAD".into(),
            severity: 5,
            protocol: None,
            anchors: vec!["HEAD_EXPLOIT".into()],
            regex: None,
            field_predicates: vec![],
            bytecode: vec![],
        });
        let compiled = Arc::new(CompiledNetSecPolicy::compile(policy).expect("compile"));
        let mut worker = NetSecWorker::new(compiled);

        let cli = [10, 12, 0, 1];
        let srv = [10, 12, 0, 2];

        // 3-way handshake with TSval=5000 and TTL=64.
        let _ = worker.process_packet(
            1_000,
            LinkType::Ethernet,
            &mk_eth_ipv4_ttl(
                cli,
                srv,
                IP_PROTO_TCP,
                1,
                0,
                64,
                &mk_tcp_ts(52000, 8080, 1000, 0, 0x02, 5000, 0, b""),
            ),
        );
        let _ = worker.process_packet(
            2_000,
            LinkType::Ethernet,
            &mk_eth_ipv4_ttl(
                srv,
                cli,
                IP_PROTO_TCP,
                2,
                0,
                64,
                &mk_tcp_ts(8080, 52000, 2000, 1001, 0x12, 9000, 5000, b""),
            ),
        );

        // Put OOO segment on c2s at seq 1013 (gap at 1001..1013).
        let _ = worker.process_packet(
            3_000,
            LinkType::Ethernet,
            &mk_eth_ipv4_ttl(
                cli,
                srv,
                IP_PROTO_TCP,
                3,
                0,
                64,
                &mk_tcp_ts(52000, 8080, 1013, 2001, 0x18, 5010, 9000, b"_TAIL"),
            ),
        );

        // R-L4-C02: Inject spoofed low-TTL, PAWS-stale, and out-of-window s2c ACKs trying to
        // jump c2s.next_seq past 1001..1013! NONE of them may advance c2s.next_seq!
        let low_ttl_ack = worker.process_packet(
            4_000,
            LinkType::Ethernet,
            &mk_eth_ipv4_ttl(
                srv,
                cli,
                IP_PROTO_TCP,
                4,
                0,
                5,
                &mk_tcp_ts(8080, 52000, 2001, 1018, 0x10, 9010, 5010, b""),
            ),
        );
        assert!(
            low_ttl_ack
                .findings
                .iter()
                .any(|f| f.rule_id == "builtin.tcp.ttl_evasion_anomaly")
        );
        let _paws_stale_ack = worker.process_packet(
            5_000,
            LinkType::Ethernet,
            &mk_eth_ipv4_ttl(
                srv,
                cli,
                IP_PROTO_TCP,
                5,
                0,
                64,
                &mk_tcp_ts(8080, 52000, 2001, 1018, 0x10, 1000, 5010, b""),
            ),
        );
        assert_eq!(worker.stats().paws_rejected, 1);
        let _oow_ack = worker.process_packet(
            6_000,
            LinkType::Ethernet,
            &mk_eth_ipv4_ttl(
                srv,
                cli,
                IP_PROTO_TCP,
                6,
                0,
                64,
                &mk_tcp_ts(
                    8080,
                    52000,
                    2001u32.wrapping_add(50_000_000),
                    1018,
                    0x10,
                    9020,
                    5010,
                    b"",
                ),
            ),
        );
        assert_eq!(
            worker.stats().tcp_gaps,
            0,
            "c2s.next_seq must not jump early"
        );

        // R-L4-C09: Inject TTL=5 decoy at seq == next_seq (1001) BEFORE real exploit ->
        // decoy MUST be rejected with ttl_evasion_anomaly and NOT advance next_seq!
        let decoy_out = worker.process_packet(
            7_000,
            LinkType::Ethernet,
            &mk_eth_ipv4_ttl(
                cli,
                srv,
                IP_PROTO_TCP,
                7,
                0,
                5,
                &mk_tcp_ts(52000, 8080, 1001, 2001, 0x18, 5020, 9000, b"BENIGN_DECOY"),
            ),
        );
        assert!(
            decoy_out
                .findings
                .iter()
                .any(|f| f.rule_id == "builtin.tcp.ttl_evasion_anomaly")
        );

        // Now real TTL=64 head exploit arrives at seq == 1001 -> delivered to DPI and fires!
        let real_out = worker.process_packet(
            8_000,
            LinkType::Ethernet,
            &mk_eth_ipv4_ttl(
                cli,
                srv,
                IP_PROTO_TCP,
                8,
                0,
                64,
                &mk_tcp_ts(52000, 8080, 1001, 2001, 0x18, 5030, 9000, b"HEAD_EXPLOIT"),
            ),
        );
        assert!(
            real_out
                .findings
                .iter()
                .any(|f| f.rule_id == "dpi.head.exploit"),
            "real head exploit must trigger DPI after rejecting spoofed ACKs and low-TTL decoy"
        );

        // R-L4-C09(a): TTL=255 packet does NOT ratchet baseline_ttl from 64, so subsequent
        // TTL=64 retransmit, FIN, and RST emit ZERO false anomalies!
        let hi_out = worker.process_packet(
            9_000,
            LinkType::Ethernet,
            &mk_eth_ipv4_ttl(
                cli,
                srv,
                IP_PROTO_TCP,
                9,
                0,
                255,
                &mk_tcp_ts(52000, 8080, 1018, 2001, 0x18, 5040, 9000, b"OK"),
            ),
        );
        assert!(hi_out.findings.is_empty());
        let retx_out = worker.process_packet(
            10_000,
            LinkType::Ethernet,
            &mk_eth_ipv4_ttl(
                cli,
                srv,
                IP_PROTO_TCP,
                10,
                0,
                64,
                &mk_tcp_ts(52000, 8080, 1018, 2001, 0x18, 5050, 9000, b"OK"),
            ),
        );
        assert!(retx_out.findings.is_empty());
        let fin_out = worker.process_packet(
            11_000,
            LinkType::Ethernet,
            &mk_eth_ipv4_ttl(
                cli,
                srv,
                IP_PROTO_TCP,
                11,
                0,
                64,
                &mk_tcp_ts(52000, 8080, 1020, 2001, 0x11, 5060, 9000, b""),
            ),
        );
        assert!(fin_out.findings.is_empty());
        let rst_out = worker.process_packet(
            12_000,
            LinkType::Ethernet,
            &mk_eth_ipv4_ttl(
                cli,
                srv,
                IP_PROTO_TCP,
                12,
                0,
                64,
                &mk_tcp_ts(52000, 8080, 1020, 2001, 0x04, 5070, 9000, b""),
            ),
        );
        assert!(rst_out.findings.is_empty());
    }

    #[test]
    fn r_l4_c03_global_carve_budget_64_concurrent_4mib_http_and_smb2_transfers() {
        let cap = 16 * 1024 * 1024; // 16 MiB global cap
        let policy = NetSecPolicy {
            max_carve_file_bytes: 8 * 1024 * 1024,
            max_total_carve_bytes: cap,
            ..NetSecPolicy::default()
        };
        let compiled = Arc::new(CompiledNetSecPolicy::compile(policy).expect("compile"));
        let mut worker = NetSecWorker::new(compiled);

        let chunk_sz = 512 * 1024; // 512 KiB chunks * 8 = 4 MiB per flow
        let pe_prefix_chunk = {
            let mut v = vec![0x41u8; chunk_sz];
            v[0..4].copy_from_slice(b"MZ\x90\x00");
            v
        };
        let body_chunk = vec![0x42u8; chunk_sz];
        let mut ts = 1_000_000_000u64;

        // 32 concurrent HTTP PE transfers + 32 concurrent SMB2 ELF transfers = 64 * 4 MiB = 256 MiB.
        let mut http_seqs = [1u32; 32];
        let mut smb_seqs = [1u32; 32];

        for (i, seq) in http_seqs.iter_mut().enumerate() {
            let cli = [10, 20, 0, (i + 1) as u8];
            let srv = [10, 20, 1, 1];
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                4 * 1024 * 1024
            );
            let _ = worker.process_packet(
                ts,
                LinkType::Ethernet,
                &mk_eth_ipv4(
                    srv,
                    cli,
                    IP_PROTO_TCP,
                    i as u16,
                    0,
                    &mk_tcp(80, 40000 + i as u16, *seq, 1, 0x18, hdr.as_bytes()),
                ),
            );
            *seq = seq.wrapping_add(hdr.len() as u32);
            ts += 1_000;
        }

        // Stream 8 chunks of 512 KiB across all 64 concurrent flows.
        for round in 0..8usize {
            for (i, seq) in http_seqs.iter_mut().enumerate() {
                let cli = [10, 20, 0, (i + 1) as u8];
                let srv = [10, 20, 1, 1];
                let data = if round == 0 {
                    &pe_prefix_chunk
                } else {
                    &body_chunk
                };
                // Feed in 32 KiB TCP segments so IPv4 total_len stays <= 65535.
                for seg in data.chunks(32 * 1024) {
                    let _ = worker.process_packet(
                        ts,
                        LinkType::Ethernet,
                        &mk_eth_ipv4(
                            srv,
                            cli,
                            IP_PROTO_TCP,
                            100,
                            0,
                            &mk_tcp(80, 40000 + i as u16, *seq, 1, 0x18, seg),
                        ),
                    );
                    *seq = seq.wrapping_add(seg.len() as u32);
                    assert!(
                        worker.total_carve_bytes() <= cap,
                        "HTTP carve budget {} exceeded 16 MiB cap",
                        worker.total_carve_bytes()
                    );
                    ts += 100;
                }
            }

            // 32 concurrent SMB2 4 MiB WRITE transfers (512 KiB SMB2 WRITE PDU per round).
            for (i, seq) in smb_seqs.iter_mut().enumerate() {
                let cli = [10, 21, 0, (i + 1) as u8];
                let srv = [10, 21, 1, 1];
                let fid = [i as u8 + 1; 16];
                let mut payload = vec![0x55u8; chunk_sz];
                if round == 0 {
                    payload[0..4].copy_from_slice(b"\x7fELF");
                }
                let mut smb = vec![0u8; 64 + 48];
                smb[0..4].copy_from_slice(b"\xfeSMB");
                smb[12..14].copy_from_slice(&0x0009u16.to_le_bytes()); // WRITE
                let data_off = smb.len() as u16;
                smb[66..68].copy_from_slice(&data_off.to_le_bytes());
                smb[68..72].copy_from_slice(&(payload.len() as u32).to_le_bytes());
                let file_off = (round * chunk_sz) as u64;
                smb[72..80].copy_from_slice(&file_off.to_le_bytes());
                smb[80..96].copy_from_slice(&fid);
                smb.extend_from_slice(&payload);

                let nb_len = smb.len() as u32;
                let mut nb = Vec::with_capacity(4 + smb.len());
                nb.push(0x00);
                nb.push(((nb_len >> 16) & 0xff) as u8);
                nb.push(((nb_len >> 8) & 0xff) as u8);
                nb.push((nb_len & 0xff) as u8);
                nb.extend_from_slice(&smb);

                for seg in nb.chunks(32 * 1024) {
                    let _ = worker.process_packet(
                        ts,
                        LinkType::Ethernet,
                        &mk_eth_ipv4(
                            cli,
                            srv,
                            IP_PROTO_TCP,
                            200,
                            0,
                            &mk_tcp(45000 + i as u16, 445, *seq, 1, 0x18, seg),
                        ),
                    );
                    *seq = seq.wrapping_add(seg.len() as u32);
                    assert!(
                        worker.total_carve_bytes() <= cap,
                        "SMB2 carve budget {} exceeded 16 MiB cap",
                        worker.total_carve_bytes()
                    );
                    ts += 100;
                }
            }
        }

        // Expire all flows -> global carve budget MUST drop cleanly back to 0!
        let _ = worker.flush_expired(ts + 300_000_000_000);
        assert_eq!(worker.total_carve_bytes(), 0);
    }

    #[test]
    fn r_l4_c05_c06_c08_shunt_hardening_shunted_rst_zero_fp_and_split_tls_client_hello() {
        // Prepare split TLS ClientHello across two 0x16 records (32B + remainder).
        let ch_raw = build_test_client_hello_handshake(
            "split.c2.example",
            "h2",
            &[0x1301, 0x1302],
            &[(0x002b, vec![2, 0x03, 0x04])],
        );
        let full_ch_rec = wrap_tls_record(0x16, &ch_raw);
        let expected_ja4 = match parse_tls_record_handshake(&full_ch_rec).expect("full ch") {
            Some(TlsHandshakeInfo::ClientHello(c)) => c.ja4,
            other => panic!("expected ClientHello, got {other:?}"),
        };

        let mut policy = NetSecPolicy {
            shunt_after_bytes: 1_024,
            ..NetSecPolicy::default()
        };
        policy.threat_intel.ja4.push(expected_ja4);
        policy
            .threat_intel
            .domains
            .push("split.c2.example".to_string());
        let compiled = Arc::new(CompiledNetSecPolicy::compile(policy).expect("compile"));
        let mut worker = NetSecWorker::new(compiled);

        // 1. R-L4-C05: QUIC client Initial + arbitrary 1-byte non-QUIC UDP reply MUST NEVER shunt!
        let ch_quic = build_test_client_hello_handshake(
            "ok.quic.example",
            "h3",
            &[0x1301],
            &[(0x002b, vec![2, 0x03, 0x04])],
        );
        let dcid: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let quic_init = build_protected_quic_initial_packet(QUIC_V1_VERSION, &dcid, 1, &ch_quic);
        let q_cli = [10, 30, 0, 1];
        let q_srv = [10, 30, 0, 2];
        let _ = worker.process_packet(
            1_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                q_cli,
                q_srv,
                IP_PROTO_UDP,
                1,
                0,
                &mk_udp(55001, 443, &quic_init),
            ),
        );
        // 1-byte non-QUIC server reply + >1 KiB client padding -> MUST NOT shunt!
        let _ = worker.process_packet(
            2_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(q_srv, q_cli, IP_PROTO_UDP, 2, 0, &mk_udp(443, 55001, b"X")),
        );
        let _ = worker.process_packet(
            3_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                q_cli,
                q_srv,
                IP_PROTO_UDP,
                3,
                0,
                &mk_udp(55001, 443, &[0x40; 1_400]),
            ),
        );
        assert_eq!(
            worker.stats().flows_shunted,
            0,
            "1-byte non-QUIC reply must NEVER allow QUIC shunting"
        );

        // 2. R-L4-C05: RFC 9150 TLS 1.3 NULL ciphers (0xC0B4 / 0xC0B5) MUST NEVER shunt!
        let app_chunk = wrap_tls_record(0x17, &[0xaa; 1_200]);
        for (idx, null_cipher) in [0xc0b4u16, 0xc0b5u16].iter().enumerate() {
            let c = [10, 31, 0, (idx + 1) as u8];
            let s = [10, 31, 1, 1];
            let sh = build_server_hello_record(*null_cipher);
            let _ = worker.process_packet(
                10_000 + idx as u64 * 100,
                LinkType::Ethernet,
                &mk_eth_ipv4(
                    c,
                    s,
                    IP_PROTO_TCP,
                    1,
                    0,
                    &mk_tcp(41000, 443, 1, 1, 0x18, &full_ch_rec),
                ),
            );
            let _ = worker.process_packet(
                10_010 + idx as u64 * 100,
                LinkType::Ethernet,
                &mk_eth_ipv4(
                    s,
                    c,
                    IP_PROTO_TCP,
                    2,
                    0,
                    &mk_tcp(443, 41000, 1, 1 + full_ch_rec.len() as u32, 0x18, &sh),
                ),
            );
            let _ = worker.process_packet(
                10_020 + idx as u64 * 100,
                LinkType::Ethernet,
                &mk_eth_ipv4(
                    c,
                    s,
                    IP_PROTO_TCP,
                    3,
                    0,
                    &mk_tcp(
                        41000,
                        443,
                        1 + full_ch_rec.len() as u32,
                        1 + sh.len() as u32,
                        0x18,
                        &app_chunk,
                    ),
                ),
            );
            let _ = worker.process_packet(
                10_030 + idx as u64 * 100,
                LinkType::Ethernet,
                &mk_eth_ipv4(
                    s,
                    c,
                    IP_PROTO_TCP,
                    4,
                    0,
                    &mk_tcp(
                        443,
                        41000,
                        1 + sh.len() as u32,
                        1 + full_ch_rec.len() as u32 + app_chunk.len() as u32,
                        0x18,
                        &app_chunk,
                    ),
                ),
            );
        }
        assert_eq!(
            worker.stats().flows_shunted,
            0,
            "RFC 9150 TLS 1.3 NULL ciphers 0xC0B4/0xC0B5 must NEVER shunt"
        );

        // 3. R-L4-C05: SSH with "none" encryption algorithm in SSH_MSG_KEXINIT MUST NEVER shunt!
        let build_ssh_kexinit = |enc_c2s: &str, enc_s2c: &str| -> Vec<u8> {
            let mut pl = vec![20u8];
            pl.extend_from_slice(&[0x11; 16]);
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
                pl.extend_from_slice(&(list.len() as u32).to_be_bytes());
                pl.extend_from_slice(list.as_bytes());
            }
            pl.push(0);
            pl.extend_from_slice(&0u32.to_be_bytes());
            let pad = 8usize;
            let pkt_len = (1 + pl.len() + pad) as u32;
            let mut out = Vec::new();
            out.extend_from_slice(&pkt_len.to_be_bytes());
            out.push(pad as u8);
            out.extend_from_slice(&pl);
            out.extend_from_slice(&vec![0u8; pad]);
            out
        };
        let ssh_newkeys = [0u8, 0, 0, 12, 10, 21, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut ssh_c = b"SSH-2.0-OpenSSH_9.6\r\n".to_vec();
        ssh_c.extend_from_slice(&build_ssh_kexinit("none,aes128-ctr", "aes128-ctr"));
        ssh_c.extend_from_slice(&ssh_newkeys);
        let mut ssh_s = b"SSH-2.0-OpenSSH_9.6\r\n".to_vec();
        ssh_s.extend_from_slice(&build_ssh_kexinit("none", "none"));
        ssh_s.extend_from_slice(&ssh_newkeys);
        let sc = [10, 32, 0, 1];
        let ss = [10, 32, 0, 2];
        let _ = worker.process_packet(
            20_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                sc,
                ss,
                IP_PROTO_TCP,
                1,
                0,
                &mk_tcp(52000, 22, 1, 1, 0x18, &ssh_c),
            ),
        );
        let _ = worker.process_packet(
            20_010,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                ss,
                sc,
                IP_PROTO_TCP,
                2,
                0,
                &mk_tcp(22, 52000, 1, 1 + ssh_c.len() as u32, 0x18, &ssh_s),
            ),
        );
        let _ = worker.process_packet(
            20_020,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                sc,
                ss,
                IP_PROTO_TCP,
                3,
                0,
                &mk_tcp(
                    52000,
                    22,
                    1 + ssh_c.len() as u32,
                    1 + ssh_s.len() as u32,
                    0x18,
                    &vec![0x77; 1_400],
                ),
            ),
        );
        assert_eq!(
            worker.stats().flows_shunted,
            0,
            "SSH with \"none\" cipher in KEXINIT must NEVER shunt"
        );

        // 4. R-L4-C08 + R-L4-C06: ClientHello split across TWO 0x16 records (32B + remainder)
        //    triggers BOTH ti.tls.ja4 & ti.domain.match, then shunts and transfers 100 KiB,
        //    then closes with normal RST -> ZERO spoofed_rst_anomaly + emits FlowTelemetry!
        let rec1 = wrap_tls_record(0x16, &ch_raw[..32]);
        let rec2 = wrap_tls_record(0x16, &ch_raw[32..]);
        let valid_sh = build_server_hello_record(0x1301);
        let tc = [10, 33, 0, 1];
        let tsrv = [10, 33, 0, 2];
        let mut cseq = 1000u32;
        let mut sseq = 5000u32;
        let _ = worker.process_packet(
            30_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                tc,
                tsrv,
                IP_PROTO_TCP,
                1,
                0,
                &mk_tcp(43000, 443, cseq, 0, 0x02, b""),
            ),
        );
        cseq += 1;
        // R-L4-C06: Before s2c is initialized, a blind unacked RST from s2c MUST be rejected!
        let blind_rst = worker.process_packet(
            30_001,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                tsrv,
                tc,
                IP_PROTO_TCP,
                2,
                0,
                &mk_tcp(443, 43000, 9999, 0, 0x04, b""),
            ),
        );
        assert!(
            blind_rst
                .findings
                .iter()
                .any(|f| f.rule_id == "builtin.tcp.spoofed_rst_anomaly"),
            "blind unacked RST from uninitialized peer must be rejected"
        );
        let _ = worker.process_packet(
            30_005,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                tsrv,
                tc,
                IP_PROTO_TCP,
                3,
                0,
                &mk_tcp(443, 43000, sseq, cseq, 0x12, b""),
            ),
        );
        sseq += 1;
        // Record 1 (32B of ClientHello)
        let o_r1 = worker.process_packet(
            30_010,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                tc,
                tsrv,
                IP_PROTO_TCP,
                4,
                0,
                &mk_tcp(43000, 443, cseq, sseq, 0x18, &rec1),
            ),
        );
        cseq += rec1.len() as u32;
        assert!(o_r1.findings.is_empty());
        // Record 2 (remainder of ClientHello) -> extracts JA4 & SNI and fires TI!
        let o_r2 = worker.process_packet(
            30_020,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                tc,
                tsrv,
                IP_PROTO_TCP,
                5,
                0,
                &mk_tcp(43000, 443, cseq, sseq, 0x18, &rec2),
            ),
        );
        cseq += rec2.len() as u32;
        assert!(
            o_r2.findings.iter().any(|f| f.rule_id == "ti.tls.ja4"),
            "split 0x16 ClientHello must fire ti.tls.ja4"
        );
        assert!(
            o_r2.findings.iter().any(|f| f.rule_id == "ti.domain.match"),
            "split 0x16 ClientHello must fire ti.domain.match"
        );

        let _ = worker.process_packet(
            30_030,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                tsrv,
                tc,
                IP_PROTO_TCP,
                6,
                0,
                &mk_tcp(443, 43000, sseq, cseq, 0x18, &valid_sh),
            ),
        );
        sseq += valid_sh.len() as u32;
        let _ = worker.process_packet(
            30_040,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                tc,
                tsrv,
                IP_PROTO_TCP,
                7,
                0,
                &mk_tcp(43000, 443, cseq, sseq, 0x18, &app_chunk),
            ),
        );
        cseq += app_chunk.len() as u32;
        let _ = worker.process_packet(
            30_050,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                tsrv,
                tc,
                IP_PROTO_TCP,
                8,
                0,
                &mk_tcp(443, 43000, sseq, cseq, 0x18, &app_chunk),
            ),
        );
        sseq += app_chunk.len() as u32;
        assert_eq!(worker.stats().flows_shunted, 1);

        // Transfer 100 KiB past the shunt point (cseq advances by 100 KiB while next_seq stays frozen!).
        let bulk_tls = vec![0xbb; 1_024];
        for i in 0..100u32 {
            let _ = worker.process_packet(
                30_100 + u64::from(i),
                LinkType::Ethernet,
                &mk_eth_ipv4(
                    tc,
                    tsrv,
                    IP_PROTO_TCP,
                    20 + i as u16,
                    0,
                    &mk_tcp(43000, 443, cseq, sseq, 0x18, &bulk_tls),
                ),
            );
            cseq += bulk_tls.len() as u32;
        }
        // Close shunted TLS 1.3 flow with normal RST at cseq (+100 KiB past shunt point):
        // MUST emit ZERO spoofed_rst_anomaly AND emit FlowTelemetry!
        let shunted_rst = worker.process_packet(
            31_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                tc,
                tsrv,
                IP_PROTO_TCP,
                200,
                0,
                &mk_tcp(43000, 443, cseq, sseq, 0x14, b""),
            ),
        );
        assert!(
            !shunted_rst
                .findings
                .iter()
                .any(|f| f.rule_id == "builtin.tcp.spoofed_rst_anomaly"),
            "shunted flow normal RST must NOT false-positive spoofed_rst_anomaly"
        );
        assert_eq!(shunted_rst.flow_events.len(), 1);
        assert!(shunted_rst.flow_events[0].shunted);
    }

    #[test]
    fn r_l4_c11_c15_c18_16_normal_http_no_hypervision_split_tcp_dns_and_defrag_related_cids() {
        let mut policy = NetSecPolicy {
            hypervision_scan_target_threshold: 8,
            ..NetSecPolicy::default()
        };
        policy
            .threat_intel
            .domains
            .push("splitdns.evil.example".to_string());
        let compiled = Arc::new(CompiledNetSecPolicy::compile(policy).expect("compile"));
        let mut worker = NetSecWorker::new(compiled);

        // 1. R-L4-C11: 16 normal completed TCP+HTTP connections from 1 client to 16 hosts
        //    MUST NOT fire HyperVision!
        let client = [10, 40, 0, 5];
        let mut ts = 1_000_000_000u64;
        for h in 1..=16u8 {
            let srv = [10, 40, 1, h];
            let cp = 45000 + u16::from(h);
            let req = b"GET /health HTTP/1.1\r\nHost: ok\r\n\r\n";
            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
            for pkt in [
                mk_eth_ipv4(
                    client,
                    srv,
                    IP_PROTO_TCP,
                    1,
                    0,
                    &mk_tcp(cp, 80, 100, 0, 0x02, b""),
                ),
                mk_eth_ipv4(
                    srv,
                    client,
                    IP_PROTO_TCP,
                    2,
                    0,
                    &mk_tcp(80, cp, 500, 101, 0x12, b""),
                ),
                mk_eth_ipv4(
                    client,
                    srv,
                    IP_PROTO_TCP,
                    3,
                    0,
                    &mk_tcp(cp, 80, 101, 501, 0x18, req),
                ),
                mk_eth_ipv4(
                    srv,
                    client,
                    IP_PROTO_TCP,
                    4,
                    0,
                    &mk_tcp(80, cp, 501, 101 + req.len() as u32, 0x18, resp),
                ),
                mk_eth_ipv4(
                    client,
                    srv,
                    IP_PROTO_TCP,
                    5,
                    0,
                    &mk_tcp(
                        cp,
                        80,
                        101 + req.len() as u32,
                        501 + resp.len() as u32,
                        0x11,
                        b"",
                    ),
                ),
            ] {
                let out = worker.process_packet(ts, LinkType::Ethernet, &pkt);
                assert!(
                    !out.findings
                        .iter()
                        .any(|f| f.rule_id == "builtin.graph.hypervision_lateral_scan"),
                    "normal completed HTTP connection to host {h} must NOT fire HyperVision"
                );
                ts += 10_000_000;
            }
        }
        let flushed = worker.flush_expired(ts + 300_000_000_000);
        assert!(
            !flushed
                .findings
                .iter()
                .any(|f| f.rule_id == "builtin.graph.hypervision_lateral_scan")
        );

        // 2. R-L4-C15: Split 2-byte TCP DNS length prefix on NON-53 port (53530) re-sniffs cleanly!
        let dns_raw = build_dns_query(0x7788, "a.splitdns.evil.example", 1);
        let prefix = (dns_raw.len() as u16).to_be_bytes();
        let d_cli = [10, 41, 0, 1];
        let d_srv = [10, 41, 0, 2];
        let _ = worker.process_packet(
            ts + 1,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                d_cli,
                d_srv,
                IP_PROTO_TCP,
                1,
                0,
                &mk_tcp(51111, 53530, 100, 1, 0x18, &prefix),
            ),
        );
        let dns_out = worker.process_packet(
            ts + 2,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                d_cli,
                d_srv,
                IP_PROTO_TCP,
                2,
                0,
                &mk_tcp(51111, 53530, 102, 1, 0x18, &dns_raw),
            ),
        );
        assert_eq!(dns_out.dns_events.len(), 1);
        assert_eq!(dns_out.dns_events[0].qname, "a.splitdns.evil.example");
        assert!(
            dns_out
                .findings
                .iter()
                .any(|f| f.rule_id == "ti.domain.match"),
            "split 2-byte prefix TCP DNS on non-53 port must be sniffed & matched"
        );

        // 3. R-L4-C18: Fragmented IPv4 UDP packet exposes portless fragment CID in related_community_ids!
        let f_cli = [10, 42, 0, 1];
        let f_srv = [10, 42, 0, 2];
        let udp_full = mk_udp(54321, 53, &dns_raw);
        let split = 16usize; // multiple of 8
        let frag1 = mk_eth_ipv4(f_cli, f_srv, IP_PROTO_UDP, 777, 0x2000, &udp_full[..split]);
        let frag2 = mk_eth_ipv4(
            f_cli,
            f_srv,
            IP_PROTO_UDP,
            777,
            (split / 8) as u16,
            &udp_full[split..],
        );
        let out_f1 = worker.process_packet(ts + 10, LinkType::Ethernet, &frag1);
        let portless_cid = out_f1.community_id.clone().expect("frag1 portless cid");
        let out_f2 = worker.process_packet(ts + 20, LinkType::Ethernet, &frag2);
        assert_ne!(out_f2.community_id.as_deref(), Some(portless_cid.as_str()));
        assert!(
            out_f2.related_community_ids.contains(&portless_cid),
            "reassembled fragment output must carry portless fragment CID in related_community_ids"
        );
    }

    #[test]
    fn r_l4_c07_worker_end_to_end_corrupt_gzip_trailer_70k_stream_and_chunk_trailers() {
        let mut policy = NetSecPolicy::default();
        policy.rules.push(DpiRule {
            id: "dpi.gz.evasion".into(),
            title: "Decompressed HTTP exploit".into(),
            ioa_id: "IOA-GZ-EVASION".into(),
            severity: 5,
            protocol: Some(AppProtocol::Http),
            anchors: vec!["GZIP_DEEP_EXPLOIT".into()],
            regex: None,
            field_predicates: vec![],
            bytecode: vec![],
        });
        let compiled = Arc::new(CompiledNetSecPolicy::compile(policy).expect("compile"));
        let mut worker = NetSecWorker::new(compiled);

        let cli = [10, 50, 0, 1];
        let srv = [10, 50, 0, 2];

        // (a) Gzipped PE + exploit with corrupted trailer still fires DPI, carves PE, and flags smuggling_anomaly!
        let mut pe_body = b"MZ\x90\x00".to_vec();
        pe_body.extend_from_slice(&[0u8; 56]);
        pe_body.extend_from_slice(&64u32.to_le_bytes());
        pe_body.extend_from_slice(b"PE\0\0GZIP_DEEP_EXPLOIT");
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&pe_body).expect("gz");
        let mut corrupt_gz = gz.finish().expect("gz finish");
        let n = corrupt_gz.len();
        corrupt_gz[n - 1] ^= 0xff;
        corrupt_gz[n - 5] ^= 0xff;

        let req = b"GET /bad.exe HTTP/1.1\r\nHost: a\r\n\r\n";
        let _ = worker.process_packet(
            1_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                cli,
                srv,
                IP_PROTO_TCP,
                1,
                0,
                &mk_tcp(55000, 80, 1, 1, 0x18, req),
            ),
        );
        let mut resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            corrupt_gz.len()
        )
        .into_bytes();
        resp.extend_from_slice(&corrupt_gz);
        let out_a = worker.process_packet(
            2_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                srv,
                cli,
                IP_PROTO_TCP,
                2,
                0,
                &mk_tcp(80, 55000, 1, 1 + req.len() as u32, 0x18, &resp),
            ),
        );
        assert!(
            out_a.findings.iter().any(|f| f.rule_id == "dpi.gz.evasion"),
            "corrupt gzip trailer must still trigger DPI"
        );
        assert!(
            out_a
                .findings
                .iter()
                .any(|f| f.rule_id == "builtin.http.smuggling_anomaly"),
            "corrupt gzip trailer must emit builtin.http.smuggling_anomaly"
        );
        assert_eq!(out_a.extracted_files.len(), 1);
        assert_eq!(out_a.extracted_files[0].kind, Some(FileMagicKind::Pe));

        // (b) 70 KiB gzipped padding + exploit past 64 KiB cap still triggers DPI via streaming overlap!
        let mut big = Vec::with_capacity(72 * 1024);
        let mut rng: u32 = 0xfeed_beef;
        for _ in 0..(70 * 1024) {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            big.push(b'a' + ((rng >> 24) as u8 % 26));
        }
        big.extend_from_slice(b"GZIP_DEEP_EXPLOIT");
        let mut gz_big = GzEncoder::new(Vec::new(), Compression::default());
        gz_big.write_all(&big).expect("gz big");
        let big_gz = gz_big.finish().expect("gz big finish");
        let mut resp_big = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            big_gz.len()
        )
        .into_bytes();
        resp_big.extend_from_slice(&big_gz);
        let mut sseq = 1u32;
        let mut deep_hit = false;
        for seg in resp_big.chunks(16 * 1024) {
            let o = worker.process_packet(
                3_000 + u64::from(sseq),
                LinkType::Ethernet,
                &mk_eth_ipv4(
                    srv,
                    cli,
                    IP_PROTO_TCP,
                    10,
                    0,
                    &mk_tcp(80, 55001, sseq, 1, 0x18, seg),
                ),
            );
            sseq += seg.len() as u32;
            if o.findings.iter().any(|f| f.rule_id == "dpi.gz.evasion") {
                deep_hit = true;
            }
        }
        assert!(deep_hit, "70 KiB gzipped padding + exploit must fire DPI");
        assert_eq!(worker.total_carve_bytes(), 0);
    }

    #[test]
    fn rev_h17_smb2_sparse_burst_expiration_obeys_output_ceiling_and_budget() {
        let policy = NetSecPolicy {
            max_carve_file_bytes: 16 * 1024 * 1024,
            max_total_carve_bytes: 256 * 1024, // 256 KiB total ceiling
            session_idle_timeout_ms: 5_000,
            ..NetSecPolicy::default()
        };
        let compiled = Arc::new(CompiledNetSecPolicy::compile(policy).expect("compile"));
        let mut worker = NetSecWorker::new(compiled);

        let mk_nb_write = |fid: [u8; 16], off: u64, payload: &[u8]| -> Vec<u8> {
            let mut cmd = vec![0u8; 64 + 48];
            cmd[0..4].copy_from_slice(b"\xfeSMB");
            cmd[12..14].copy_from_slice(&0x0009u16.to_le_bytes()); // SMB2 WRITE
            let data_off = cmd.len() as u16;
            cmd[66..68].copy_from_slice(&data_off.to_le_bytes());
            cmd[68..72].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            cmd[72..80].copy_from_slice(&off.to_le_bytes());
            cmd[80..96].copy_from_slice(&fid);
            cmd.extend_from_slice(payload);
            let nb_len = cmd.len() as u32;
            let mut nb = vec![
                0x00,
                ((nb_len >> 16) & 0xff) as u8,
                ((nb_len >> 8) & 0xff) as u8,
                (nb_len & 0xff) as u8,
            ];
            nb.extend_from_slice(&cmd);
            nb
        };

        // 24 distinct SMB2 sessions each writing 4B PE magic at offset 0 + 1B at 16MiB - 1
        // (only 120 raw bytes total, which previously synthesized 24 * 16 MiB = 384 MiB on expire!).
        for i in 0u16..24 {
            let cli = [10, 80, (i >> 8) as u8, (i & 0xff) as u8];
            let srv = [10, 81, 0, 1];
            let sport = 40_000 + i;
            let fid = [i as u8; 16];
            let w0 = mk_nb_write(fid, 0, b"MZ\x90\x00");
            let w_far = mk_nb_write(fid, (16 * 1024 * 1024) - 1, b"X");

            let _ = worker.process_packet(
                1_000_000 + u64::from(i),
                LinkType::Ethernet,
                &mk_eth_ipv4(
                    cli,
                    srv,
                    IP_PROTO_TCP,
                    1,
                    0,
                    &mk_tcp(sport, 445, 100, 1, 0x18, &w0),
                ),
            );
            let _ = worker.process_packet(
                1_001_000 + u64::from(i),
                LinkType::Ethernet,
                &mk_eth_ipv4(
                    cli,
                    srv,
                    IP_PROTO_TCP,
                    2,
                    0,
                    &mk_tcp(sport, 445, 100 + w0.len() as u32, 1, 0x18, &w_far),
                ),
            );
        }
        assert_eq!(worker.total_carve_bytes(), 24 * 5);

        // Expire all 24 sessions in ONE flush_expired call.
        let flushed = worker.flush_expired(20_000_000_000);
        let materialized_total: usize = flushed.extracted_files.iter().map(|f| f.bytes.len()).sum();
        assert!(
            materialized_total <= 256 * 1024,
            "per-WorkerOutput carved bytes {materialized_total} exceeded max_total_carve_bytes (256 KiB)"
        );
        assert!(!flushed.extracted_files.is_empty());
        for f in &flushed.extracted_files {
            assert!(f.truncated, "sparse 16 MiB file must be marked truncated");
            assert!(f.bytes.len() <= 4 + MAX_SMB_SPARSE_ZERO_FILL);
            assert_eq!(
                f.stored_sha256,
                carver::hex_lower(&Sha256::digest(&f.bytes))
            );
        }
        assert_eq!(
            worker.total_carve_bytes(),
            0,
            "CarveBudget must return to 0 after expiring all SMB2 sessions"
        );
    }

    #[test]
    fn rev_m09_overlap_dedup_shared_fuel_and_until_close_protocol_view() {
        // 1. Chunk-overlap dedup: token inside last 256 bytes of chunk #1 appears in BOTH
        //    chunk #1 (64 KiB) and chunk #2 (256B overlap + tail) -> MUST fire ONCE per HTTP message!
        let mut policy = NetSecPolicy::default();
        policy.rules.push(DpiRule {
            id: "dpi.http.overlap_once".into(),
            title: "Overlap dedup token".into(),
            ioa_id: "IOA-OVERLAP-DEDUP".into(),
            severity: 5,
            protocol: Some(AppProtocol::Http),
            anchors: vec!["OVERLAP_RULE_TOKEN".into()],
            regex: None,
            field_predicates: vec![],
            bytecode: vec![],
        });
        let compiled = Arc::new(CompiledNetSecPolicy::compile(policy).expect("compile"));
        let mut worker = NetSecWorker::new(compiled);

        let mut body_plain = Vec::with_capacity(70 * 1024);
        let mut rng: u32 = 0x1357_9bdf;
        for _ in 0..65_450 {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            body_plain.push(b'a' + ((rng >> 24) as u8 % 26));
        }
        body_plain.extend_from_slice(b"OVERLAP_RULE_TOKEN");
        for _ in 0..(4 * 1024) {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            body_plain.push(b'a' + ((rng >> 24) as u8 % 26));
        }
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&body_plain).expect("gz write");
        let gz_bytes = gz.finish().expect("gz finish");

        let cli = [10, 60, 0, 1];
        let srv = [10, 60, 0, 2];
        let mut cseq = 1u32;
        let mut sseq = 1u32;

        // Send TWO keep-alive HTTP request/response exchanges with the same overlapping body.
        let mut total_hits = 0usize;
        for round in 0..2u32 {
            let req = format!("GET /item/{round} HTTP/1.1\r\nHost: dedup.example\r\n\r\n");
            let _ = worker.process_packet(
                10_000 + u64::from(round) * 1_000,
                LinkType::Ethernet,
                &mk_eth_ipv4(
                    cli,
                    srv,
                    IP_PROTO_TCP,
                    1,
                    0,
                    &mk_tcp(51000, 80, cseq, sseq, 0x18, req.as_bytes()),
                ),
            );
            cseq = cseq.wrapping_add(req.len() as u32);

            let mut resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                gz_bytes.len()
            )
            .into_bytes();
            resp.extend_from_slice(&gz_bytes);
            let mut round_hits = 0usize;
            for (idx, seg) in resp.chunks(16 * 1024).enumerate() {
                let o = worker.process_packet(
                    10_100 + u64::from(round) * 1_000 + idx as u64,
                    LinkType::Ethernet,
                    &mk_eth_ipv4(
                        srv,
                        cli,
                        IP_PROTO_TCP,
                        2,
                        0,
                        &mk_tcp(80, 51000, sseq, cseq, 0x18, seg),
                    ),
                );
                sseq = sseq.wrapping_add(seg.len() as u32);
                round_hits += o
                    .findings
                    .iter()
                    .filter(|f| f.rule_id == "dpi.http.overlap_once")
                    .count();
            }
            assert_eq!(
                round_hits, 1,
                "overlapping 64 KiB boundary chunks must fire rule exactly ONCE for message {round}"
            );
            total_hits += round_hits;
        }
        assert_eq!(total_hits, 2, "second HTTP message must still fire once");

        // 2. Shared FuelCounter per packet across effective_chunk + extra_decoded_bodies:
        //    130 KiB moderately compressible gzipped body (< 100x ratio, < 6 KiB on wire)
        //    in ONE IPv4 packet -> 3 decoded chunks (64 KiB + 64 KiB + ~2 KiB).
        //    Each 64 KiB chunk costs 512 fuel for AC scan; budget=900 allows chunk #1 (512)
        //    but exhausts on chunk #2 (512+512 > 900) BEFORE reaching chunk #3's tail token!
        let mut seed_block = Vec::with_capacity(4 * 1024);
        let mut r2: u32 = 0x2468_ace0;
        for _ in 0..(4 * 1024) {
            r2 = r2.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            seed_block.push(b'a' + ((r2 >> 24) as u8 % 26));
        }
        let mut big_plain = Vec::with_capacity(132 * 1024);
        for _ in 0..33 {
            big_plain.extend_from_slice(&seed_block);
        }
        big_plain.extend_from_slice(b"SHARED_FUEL_LATE_TOKEN");
        let mut gz_big = GzEncoder::new(Vec::new(), Compression::best());
        gz_big.write_all(&big_plain).expect("gz big");
        let gz_big_bytes = gz_big.finish().expect("gz big finish");
        assert!(
            gz_big_bytes.len() * 100 > big_plain.len() && gz_big_bytes.len() < 16 * 1024,
            "compressed size {} must fit in one IPv4 packet without triggering 100x bomb cap",
            gz_big_bytes.len()
        );
        let mut big_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gz_big_bytes.len()
        )
        .into_bytes();
        big_resp.extend_from_slice(&gz_big_bytes);

        let mk_fuel_worker = |fuel_limit: u32| -> NetSecWorker {
            let mut p = NetSecPolicy {
                fuel_per_inspection: fuel_limit,
                ..NetSecPolicy::default()
            };
            p.rules.push(DpiRule {
                id: "dpi.http.shared_fuel".into(),
                title: "Shared fuel test".into(),
                ioa_id: "IOA-FUEL".into(),
                severity: 5,
                protocol: Some(AppProtocol::Http),
                anchors: vec!["SHARED_FUEL_LATE_TOKEN".into()],
                regex: None,
                field_predicates: vec![],
                bytecode: vec![],
            });
            NetSecWorker::new(Arc::new(CompiledNetSecPolicy::compile(p).expect("compile")))
        };

        // Tight budget (900): if fuel were reset per decoded chunk, chunk #3 (~2 KiB, cost ~18)
        // would have succeeded; shared FuelCounter MUST exhaust before chunk #3!
        let mut w_tight = mk_fuel_worker(900);
        let o_tight = w_tight.process_packet(
            20_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                srv,
                cli,
                IP_PROTO_TCP,
                3,
                0,
                &mk_tcp(80, 52000, 1, 1, 0x18, &big_resp),
            ),
        );
        assert!(
            w_tight.stats().fuel_exhausted > 0,
            "shared FuelCounter must exhaust across multi-chunk decoded bodies"
        );
        assert!(
            !o_tight
                .findings
                .iter()
                .any(|f| f.rule_id == "dpi.http.shared_fuel"),
            "late chunk #3 must not run once shared per-packet fuel budget is exhausted"
        );

        // Ample budget (50_000): chunk #3 runs and fires!
        let mut w_ample = mk_fuel_worker(50_000);
        let o_ample = w_ample.process_packet(
            20_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                srv,
                cli,
                IP_PROTO_TCP,
                4,
                0,
                &mk_tcp(80, 52001, 1, 1, 0x18, &big_resp),
            ),
        );
        assert_eq!(w_ample.stats().fuel_exhausted, 0);
        assert!(
            o_ample
                .findings
                .iter()
                .any(|f| f.rule_id == "dpi.http.shared_fuel"),
            "ample fuel budget must inspect chunk #3 and match"
        );

        // 3. UntilClose HTTP response close (FIN) AND eviction (flush_expired) MUST populate
        //    ProtocolView from s.l7.http (method, uri, host, user_agent, status)!
        let mut uc_policy = NetSecPolicy {
            session_idle_timeout_ms: 5_000,
            ..NetSecPolicy::default()
        };
        uc_policy.rules.push(DpiRule {
            id: "dpi.http.until_close_pv".into(),
            title: "UntilClose ProtocolView rule".into(),
            ioa_id: "IOA-UNTIL-CLOSE".into(),
            severity: 5,
            protocol: Some(AppProtocol::Http),
            anchors: vec!["UNTIL_CLOSE_BODY_EXPLOIT".into()],
            regex: None,
            field_predicates: vec![
                FieldPredicate {
                    field: "http.method".into(),
                    op: FieldMatchOp::Equals,
                    value: "GET".into(),
                },
                FieldPredicate {
                    field: "http.uri".into(),
                    op: FieldMatchOp::Equals,
                    value: "/until-close/dl".into(),
                },
                FieldPredicate {
                    field: "http.host".into(),
                    op: FieldMatchOp::Equals,
                    value: "close.example".into(),
                },
                FieldPredicate {
                    field: "http.user_agent".into(),
                    op: FieldMatchOp::Equals,
                    value: "CloseBot/1".into(),
                },
                FieldPredicate {
                    field: "http.status".into(),
                    op: FieldMatchOp::Equals,
                    value: "200".into(),
                },
            ],
            bytecode: vec![],
        });
        let mut w_uc = NetSecWorker::new(Arc::new(
            CompiledNetSecPolicy::compile(uc_policy).expect("compile"),
        ));

        let mut uc_gz_enc = GzEncoder::new(Vec::new(), Compression::default());
        uc_gz_enc
            .write_all(b"UNTIL_CLOSE_BODY_EXPLOIT")
            .expect("uc gz");
        let uc_gz = uc_gz_enc.finish().expect("uc gz finish");
        let uc_req =
            b"GET /until-close/dl HTTP/1.1\r\nHost: close.example\r\nUser-Agent: CloseBot/1\r\n\r\n";
        let uc_resp_hdr = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n";

        // (3a) FIN close path (`finalize_live_session_carves`):
        let sport_fin = 53000u16;
        let _ = w_uc.process_packet(
            1_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                cli,
                srv,
                IP_PROTO_TCP,
                10,
                0,
                &mk_tcp(sport_fin, 80, 1, 1, 0x18, uc_req),
            ),
        );
        let _ = w_uc.process_packet(
            2_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                srv,
                cli,
                IP_PROTO_TCP,
                11,
                0,
                &mk_tcp(80, sport_fin, 1, 1 + uc_req.len() as u32, 0x18, uc_resp_hdr),
            ),
        );
        let (fk_fin, _) = FlowKey::canonical(
            IpAddr::V4(Ipv4Addr::from(cli)),
            sport_fin,
            IpAddr::V4(Ipv4Addr::from(srv)),
            80,
            IP_PROTO_TCP,
        );
        w_uc.sessions
            .get_mut(&fk_fin)
            .expect("fin session")
            .l7
            .http
            .as_mut()
            .expect("http state")
            .feed_active_without_segment_flush_for_test(FlowDirection::ServerToClient, &uc_gz);
        let o_fin = w_uc.process_packet(
            3_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                srv,
                cli,
                IP_PROTO_TCP,
                12,
                0,
                &mk_tcp(
                    80,
                    sport_fin,
                    1 + uc_resp_hdr.len() as u32,
                    1 + uc_req.len() as u32,
                    0x11, // FIN+ACK
                    b"",
                ),
            ),
        );
        assert!(
            o_fin
                .findings
                .iter()
                .any(|f| f.rule_id == "dpi.http.until_close_pv"),
            "UntilClose FIN close must populate ProtocolView from s.l7.http"
        );

        // (3b) Eviction / idle expiration path (`finalize_removed_session`):
        let sport_evict = 53001u16;
        let _ = w_uc.process_packet(
            4_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                cli,
                srv,
                IP_PROTO_TCP,
                13,
                0,
                &mk_tcp(sport_evict, 80, 1, 1, 0x18, uc_req),
            ),
        );
        let _ = w_uc.process_packet(
            5_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                srv,
                cli,
                IP_PROTO_TCP,
                14,
                0,
                &mk_tcp(
                    80,
                    sport_evict,
                    1,
                    1 + uc_req.len() as u32,
                    0x18,
                    uc_resp_hdr,
                ),
            ),
        );
        let (fk_evict, _) = FlowKey::canonical(
            IpAddr::V4(Ipv4Addr::from(cli)),
            sport_evict,
            IpAddr::V4(Ipv4Addr::from(srv)),
            80,
            IP_PROTO_TCP,
        );
        w_uc.sessions
            .get_mut(&fk_evict)
            .expect("evict session")
            .l7
            .http
            .as_mut()
            .expect("http state")
            .feed_active_without_segment_flush_for_test(FlowDirection::ServerToClient, &uc_gz);
        let o_evict = w_uc.flush_expired(20_000_000_000);
        assert!(
            o_evict
                .findings
                .iter()
                .any(|f| f.rule_id == "dpi.http.until_close_pv"),
            "UntilClose eviction must populate ProtocolView from s.l7.http"
        );
    }

    #[test]
    fn rev_l04_tls_buffers_shrink_to_fit_on_completion_and_hrr_invalid_followup() {
        let compiled = Arc::new(CompiledNetSecPolicy::compile(NetSecPolicy::default()).unwrap());
        let mut worker = NetSecWorker::new(compiled);

        let cli = [10, 70, 0, 1];
        let srv = [10, 70, 0, 2];
        let ch = wrap_tls_record(
            0x16,
            &build_test_client_hello_handshake(
                "shrink.example",
                "h2",
                &[0x1301],
                &[(0x002b, vec![2, 0x03, 0x04])],
            ),
        );
        let sh = build_server_hello_record(0x1301);

        // Flow 1: normal handshake completes -> both tls_c2s_buf and tls_s2c_buf release heap capacity!
        let _ = worker.process_packet(
            1_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                cli,
                srv,
                IP_PROTO_TCP,
                1,
                0,
                &mk_tcp(54000, 443, 1, 1, 0x18, &ch),
            ),
        );
        let _ = worker.process_packet(
            2_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                srv,
                cli,
                IP_PROTO_TCP,
                2,
                0,
                &mk_tcp(443, 54000, 1, 1 + ch.len() as u32, 0x18, &sh),
            ),
        );
        let (fk1, _) = FlowKey::canonical(
            IpAddr::V4(Ipv4Addr::from(cli)),
            54000,
            IpAddr::V4(Ipv4Addr::from(srv)),
            443,
            IP_PROTO_TCP,
        );
        let s1 = worker.sessions.get_mut(&fk1).expect("flow 1");
        assert!(s1.l7.tls_c2s_done);
        assert!(s1.l7.tls_s2c_done);
        assert_eq!(s1.l7.tls_c2s_buf.capacity(), 0);
        assert_eq!(s1.l7.tls_s2c_buf.capacity(), 0);

        // Flow 2: HRR followed by non-handshake AppData (0x17) -> errors out immediately,
        // marks tls_s2c_done = true, and shrinks tls_s2c_buf capacity to 0!
        let mut hrr = sh.clone();
        hrr[5 + 4 + 2..5 + 4 + 34].copy_from_slice(&TLS13_HELLO_RETRY_REQUEST_RANDOM);
        let app = wrap_tls_record(0x17, &[0xde, 0xad, 0xbe, 0xef]);

        let _ = worker.process_packet(
            3_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                cli,
                srv,
                IP_PROTO_TCP,
                3,
                0,
                &mk_tcp(54001, 443, 1, 1, 0x18, &ch),
            ),
        );
        let _ = worker.process_packet(
            4_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                srv,
                cli,
                IP_PROTO_TCP,
                4,
                0,
                &mk_tcp(443, 54001, 1, 1 + ch.len() as u32, 0x18, &hrr),
            ),
        );
        let _ = worker.process_packet(
            5_000,
            LinkType::Ethernet,
            &mk_eth_ipv4(
                srv,
                cli,
                IP_PROTO_TCP,
                5,
                0,
                &mk_tcp(
                    443,
                    54001,
                    1 + hrr.len() as u32,
                    1 + ch.len() as u32,
                    0x18,
                    &app,
                ),
            ),
        );
        let (fk2, _) = FlowKey::canonical(
            IpAddr::V4(Ipv4Addr::from(cli)),
            54001,
            IpAddr::V4(Ipv4Addr::from(srv)),
            443,
            IP_PROTO_TCP,
        );
        let s2 = worker.sessions.get_mut(&fk2).expect("flow 2");
        assert!(s2.l7.tls_s2c_done);
        assert!(!s2.l7.tls_server_hello_seen);
        assert_eq!(s2.l7.tls_s2c_buf.capacity(), 0);
    }
}
