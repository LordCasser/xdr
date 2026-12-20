//! 100% deterministic regional cross-host and cross-plane correlator with strict per-`agent_id`
//! quota isolation, post-NAT `Community ID v1` stitching, 2-hour late `Spool` retroactive
//! stitching, NDR passive cross-witnessing, RASP `trace_id` stitching, and milestone-throttled
//! `lateral_spray` detection.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xdr_proto::community_id::community_id_v1;
use xdr_proto::dsse::encode_hex;
use xdr_proto::pb;
use xdr_spool::Priority;

use crate::config::{CorrelatorConfig, canonicalize_ip, parse_canonical_ip};
use crate::edge_wal::{CausalEdge, CausalEdgeStore, EdgeConfidence, EdgeKind};
use crate::fleet::FleetRegistry;

/// Maximum multi-candidate slots retained per `community_id` / `trace_id` key.
pub const MAX_CANDIDATES_PER_FLOW_KEY: usize = 8;
/// Maximum candidate slots a single `agent_id` may occupy inside one flow/trace key ring.
pub const MAX_CANDIDATES_PER_KEY_PER_AGENT: usize = 2;
/// Ambiguity threshold for competing candidates (`1 second` in nanoseconds).
pub const AMBIGUOUS_CANDIDATE_DELTA_NS: u64 = 1_000_000_000;
/// Maximum process ancestry depth walked during lineage/promotion queries.
pub const MAX_LINEAGE_DEPTH: usize = 16;
/// Sliding window for `lateral_spray` distinct victim tracking (60 minutes).
pub const LATERAL_SPRAY_WINDOW_NS: i64 = 60 * 60 * 1_000_000_000;
/// Global cap on passive IP witness entries retained for `ActiveBackChecker`.
pub const MAX_PASSIVE_WITNESS_GLOBAL: usize = 16_384;
/// Per-observer cap on passive IP witness entries.
pub const MAX_PASSIVE_WITNESS_PER_AGENT: usize = 512;
/// Per-`(ip, observer)` cap inside each passive IP witness ring.
pub const MAX_PASSIVE_WITNESS_PER_IP_PER_AGENT: usize = 2;
/// TTL for passive IP witness entries (2 hours).
pub const PASSIVE_WITNESS_TTL_NS: i64 = 2 * 3600 * 1_000_000_000;
/// Global cap on tracked `lateral_spray` source buckets.
pub const MAX_SPRAY_BUCKETS: usize = 8_192;
/// Per-reporting-agent cap on `lateral_spray` source buckets.
pub const MAX_SPRAY_BUCKETS_PER_REPORTER: usize = 256;
/// Max distinct victims retained per `lateral_spray` source bucket.
pub const MAX_SPRAY_VICTIMS_PER_BUCKET: usize = 1_024;

/// Normalized internal event representation produced at ingestion after clock calibration.
#[derive(Clone, Debug)]
pub struct CorrelatedEvent {
    pub event_id: String,
    pub agent_id: String,
    pub hostname: String,
    pub probe_layer: pb::ProbeLayer,
    pub class_uid: u32,
    pub activity_id: u32,
    pub priority: Priority,
    pub raw_ts_ns: i64,
    pub calibrated_ts_ns: i64,
    pub arrival_ts_ns: i64,
    pub timestamp_anomaly: bool,
    pub process_guid: String,
    pub parent_process_guid: String,
    pub username: String,
    pub conn_tuple: String,
    pub nat_conn_tuple: String,
    pub community_id: String,
    pub nat_community_id: String,
    pub trace_id: String,
    pub span_id: String,
    pub session_uid: String,
    pub target_path: String,
    pub rule_id: String,
    pub action: String,
    pub mode: String,
    pub event_kind: String,
    pub raw_json: String,
    pub attributes: BTreeMap<String, String>,
    pub original_event: pb::AgentEvent,
}

impl CorrelatedEvent {
    /// Returns the canonical graph entity key for this event's process (or host fallback).
    pub fn entity_key(&self) -> String {
        if !self.process_guid.is_empty() {
            format!("process:{}:{}", self.agent_id, self.process_guid)
        } else if !self.session_uid.is_empty() {
            format!("session:{}:{}", self.agent_id, self.session_uid)
        } else {
            format!("host:{}", self.agent_id)
        }
    }

    /// Computes a deterministic event ID from canonical coordinates.
    pub fn compute_event_id(
        agent_id: &str,
        raw_ts_ns: i64,
        class_uid: u32,
        process_guid: &str,
        community_id: &str,
        raw_json: &str,
    ) -> String {
        let mut h = Sha256::new();
        h.update(agent_id.as_bytes());
        h.update(b"|");
        h.update(raw_ts_ns.to_le_bytes());
        h.update(class_uid.to_le_bytes());
        h.update(process_guid.as_bytes());
        h.update(community_id.as_bytes());
        h.update(raw_json.as_bytes());
        encode_hex(&h.finalize()[..16])
    }
}

/// Parsed 5-tuple extracted from `conn_tuple` / `nat_conn_tuple`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedConnTuple {
    pub proto: u8,
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub inbound: bool,
}

/// Parses `proto:src_ip:src_port>dst_ip:dst_port` (outbound `>` / `->`) or `<` (inbound).
pub fn parse_conn_tuple(raw: &str) -> Option<ParsedConnTuple> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (proto, rest) = if let Some(r) = trimmed.strip_prefix("tcp:") {
        (6u8, r)
    } else if let Some(r) = trimmed.strip_prefix("udp:") {
        (17u8, r)
    } else if let Some(r) = trimmed.strip_prefix("sctp:") {
        (132u8, r)
    } else if let Some(r) = trimmed.strip_prefix("icmp:") {
        (1u8, r)
    } else {
        (6u8, trimmed)
    };

    let (lhs, rhs, inbound) = if let Some((a, b)) = rest.split_once("->") {
        (a, b, false)
    } else if let Some((a, b)) = rest.split_once("<-") {
        (a, b, true)
    } else if let Some((a, b)) = rest.split_once('>') {
        (a, b, false)
    } else if let Some((a, b)) = rest.split_once('<') {
        (a, b, true)
    } else {
        return None;
    };

    let (src_ip, src_port) = parse_ip_port(lhs)?;
    let (dst_ip, dst_port) = parse_ip_port(rhs)?;
    Some(ParsedConnTuple {
        proto,
        src_ip: canonicalize_ip(src_ip),
        src_port,
        dst_ip: canonicalize_ip(dst_ip),
        dst_port,
        inbound,
    })
}

fn parse_ip_port(s: &str) -> Option<(IpAddr, u16)> {
    let s = s.trim();
    if let Some(after_bracket) = s.strip_prefix('[') {
        let (ip_str, rest) = after_bracket.split_once(']')?;
        let port = rest.strip_prefix(':')?.parse::<u16>().ok()?;
        return Some((parse_canonical_ip(ip_str)?, port));
    }
    let (ip_str, port_str) = s.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok()?;
    Some((parse_canonical_ip(ip_str)?, port))
}

/// Process lineage metadata stored in `ProcessLineageIndex`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcessNode {
    pub agent_id: String,
    pub process_guid: String,
    pub parent_process_guid: String,
    pub username: String,
    pub session_uid: String,
    pub target_path: String,
    pub ts_ns: i64,
    pub seq: u64,
}

/// Outbound flow candidate stored in `OutboundFlowIndex` (max 8 per key).
#[derive(Clone, Debug)]
pub struct OutboundFlowEntry {
    pub event_id: String,
    pub agent_id: String,
    pub process_guid: String,
    pub calibrated_ts_ns: i64,
    pub timestamp_anomaly: bool,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub is_nat: bool,
    pub seq: u64,
}

/// Inbound anchor stored in `InboundAnchorIndex` (`2h` TTL for retroactive late `Spool` stitching).
#[derive(Clone, Debug)]
pub struct InboundAnchorEntry {
    pub event_id: String,
    pub agent_id: String,
    pub process_guid: String,
    pub session_uid: String,
    pub class_uid: u32,
    pub calibrated_ts_ns: i64,
    pub arrival_ts_ns: i64,
    pub timestamp_anomaly: bool,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub seq: u64,
}

/// Passive NDR sensor observation stored in `NdrFlowIndex`.
#[derive(Clone, Debug)]
pub struct NdrFlowEntry {
    pub sensor_agent_id: String,
    pub community_id: String,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: u16,
    pub detail: String,
    pub calibrated_ts_ns: i64,
    pub seq: u64,
}

/// Trace index record linking App RASP and host/service events sharing `trace_id`.
#[derive(Clone, Debug)]
pub struct TraceEntry {
    pub event_id: String,
    pub agent_id: String,
    pub entity_key: String,
    pub probe_layer: pb::ProbeLayer,
    pub calibrated_ts_ns: i64,
    pub seq: u64,
}

/// Synthesized `xdr.master.*` incident (OCSF `2005`, `Critical`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MasterIncident {
    pub incident_id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub primary_agent_id: String,
    pub involved_agents: Vec<String>,
    pub involved_event_ids: Vec<String>,
    pub edge_ids: Vec<String>,
    pub community_ids: Vec<String>,
    pub trace_ids: Vec<String>,
    pub session_uids: Vec<String>,
    pub detail: String,
    pub ts_unix_ns: i64,
    pub promoted_truncated_count: usize,
}

impl MasterIncident {
    /// Converts this incident into a `Critical` OCSF `2005` `pb::AgentEvent` for Protected northbound export.
    pub fn to_agent_event(&self, master_node_id: &str) -> pb::AgentEvent {
        let mut attrs = HashMap::new();
        attrs.insert("xdr.event_kind".into(), self.rule_id.clone());
        attrs.insert("xdr.incident_id".into(), self.incident_id.clone());
        attrs.insert("xdr.master_node_id".into(), master_node_id.to_string());
        attrs.insert("xdr.origin_agent_id".into(), self.primary_agent_id.clone());
        attrs.insert("rule_id".into(), self.rule_id.clone());
        if self.promoted_truncated_count > 0 {
            attrs.insert(
                "xdr.promoted_truncated_count".into(),
                self.promoted_truncated_count.to_string(),
            );
        }
        let raw = serde_json::json!({
            "class_uid": 2005,
            "activity_id": 1,
            "severity": self.severity,
            "incident_id": self.incident_id,
            "rule_id": self.rule_id,
            "title": self.title,
            "detail": self.detail,
            "primary_agent_id": self.primary_agent_id,
            "involved_agents": self.involved_agents,
            "involved_event_ids": self.involved_event_ids,
            "edge_ids": self.edge_ids,
            "promoted_truncated_count": self.promoted_truncated_count,
        });
        pb::AgentEvent {
            agent_id: self.primary_agent_id.clone(),
            ts_unix_ns: self.ts_unix_ns,
            class_uid: 2005,
            activity_id: 1,
            priority: pb::EventPriority::Critical as i32,
            community_id: self.community_ids.first().cloned().unwrap_or_default(),
            trace_id: self.trace_ids.first().cloned().unwrap_or_default(),
            session_uid: self.session_uids.first().cloned().unwrap_or_default(),
            raw_json: raw.to_string(),
            attributes: attrs,
            ..Default::default()
        }
    }
}

/// Output produced by correlating a single event.
#[derive(Clone, Debug, Default)]
pub struct CorrelationOutcome {
    pub new_edges: Vec<CausalEdge>,
    pub new_incidents: Vec<MasterIncident>,
}

/// Lateral spray tracker per canonical source.
#[derive(Default)]
struct SprayBucket {
    /// victim_agent_id -> latest ts_ns
    victims: BTreeMap<String, i64>,
    last_milestone_emitted: usize,
    last_updated_ts_ns: i64,
    owner_reporter: String,
}

/// Passive IP traffic witness record for `ActiveBackChecker`.
#[derive(Clone, Debug)]
struct PassiveWitness {
    observer_agent_id: String,
    community_id: String,
    ts_ns: i64,
    is_app_traffic: bool,
    dst_port: u16,
    seq: u64,
}

/// Per-agent quota-isolated deterministic regional correlator.
pub struct RegionalCorrelator {
    cfg: CorrelatorConfig,
    seq: u64,
    edge_store: CausalEdgeStore,

    // --- ProcessLineageIndex (quota-isolated) ---
    lineage: HashMap<(String, String), ProcessNode>,
    lineage_by_agent: HashMap<String, VecDeque<(String, String)>>,

    // --- OutboundFlowIndex (quota-isolated, max 8 per key, max 2 per (key, agent)) ---
    outbound_flows: HashMap<String, VecDeque<OutboundFlowEntry>>,
    outbound_by_agent: HashMap<String, VecDeque<(String, u64)>>,
    outbound_total: usize,

    // --- InboundAnchorIndex (quota-isolated, 2h TTL, max 8 per key, max 2 per (key, agent)) ---
    inbound_anchors: HashMap<String, VecDeque<InboundAnchorEntry>>,
    inbound_by_agent: HashMap<String, VecDeque<(String, u64)>>,
    inbound_total: usize,

    // --- NdrFlowIndex (quota-isolated) ---
    ndr_flows: HashMap<String, VecDeque<NdrFlowEntry>>,
    ndr_by_agent: HashMap<String, VecDeque<(String, u64)>>,
    ndr_total: usize,

    // --- TraceIndex (quota-isolated) ---
    traces: HashMap<String, VecDeque<TraceEntry>>,
    traces_by_agent: HashMap<String, VecDeque<(String, u64)>>,
    traces_total: usize,

    // --- Bounded Lateral Spray & Passive Witness ---
    spray: HashMap<String, SprayBucket>,
    spray_by_reporter: HashMap<String, VecDeque<String>>,
    passive_ip_witnesses: HashMap<IpAddr, VecDeque<PassiveWitness>>,
    passive_by_agent: HashMap<String, VecDeque<(IpAddr, u64)>>,
    passive_total: usize,

    // --- Metrics ---
    pub evicted_over_quota_entries: u64,
}

impl RegionalCorrelator {
    pub fn open(wal_dir: &Path, cfg: CorrelatorConfig) -> Result<Self, String> {
        let edge_store = CausalEdgeStore::open_with_caps(
            wal_dir,
            cfg.wal_max_segment_bytes,
            cfg.global_edge_cap,
            cfg.per_agent_edge_cap,
        )
        .map_err(|e| format!("failed to open CausalEdgeStore WAL: {e}"))?;
        Ok(Self {
            cfg,
            seq: 1,
            edge_store,
            lineage: HashMap::new(),
            lineage_by_agent: HashMap::new(),
            outbound_flows: HashMap::new(),
            outbound_by_agent: HashMap::new(),
            outbound_total: 0,
            inbound_anchors: HashMap::new(),
            inbound_by_agent: HashMap::new(),
            inbound_total: 0,
            ndr_flows: HashMap::new(),
            ndr_by_agent: HashMap::new(),
            ndr_total: 0,
            traces: HashMap::new(),
            traces_by_agent: HashMap::new(),
            traces_total: 0,
            spray: HashMap::new(),
            spray_by_reporter: HashMap::new(),
            passive_ip_witnesses: HashMap::new(),
            passive_by_agent: HashMap::new(),
            passive_total: 0,
            evicted_over_quota_entries: 0,
        })
    }

    pub fn passive_witness_len(&self) -> usize {
        self.passive_total
    }

    pub fn spray_bucket_len(&self) -> usize {
        self.spray.len()
    }

    fn next_seq(&mut self) -> u64 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    pub fn edge_store(&self) -> &CausalEdgeStore {
        &self.edge_store
    }

    pub fn lineage_len(&self) -> usize {
        self.lineage.len()
    }

    pub fn lineage_len_for_agent(&self, agent_id: &str) -> usize {
        self.lineage_by_agent.get(agent_id).map_or(0, VecDeque::len)
    }

    pub fn inbound_anchor_len(&self) -> usize {
        self.inbound_total
    }

    pub fn inbound_anchor_len_for_agent(&self, agent_id: &str) -> usize {
        self.inbound_by_agent.get(agent_id).map_or(0, VecDeque::len)
    }

    /// Processes a normalized, clock-calibrated event and returns newly stitched edges and
    /// any newly triggered `lateral_spray` incidents.
    pub fn ingest(&mut self, ev: &CorrelatedEvent, fleet: &FleetRegistry) -> CorrelationOutcome {
        let mut out = CorrelationOutcome::default();

        // 1. Single-host process lineage & `spawned` edge
        if !ev.process_guid.is_empty() {
            self.record_lineage(ev, &mut out);
        }

        // 2. Passive NDR observation (`probe_layer == Network`)
        if ev.probe_layer == pb::ProbeLayer::Network {
            self.ingest_ndr_event(ev, &mut out);
        }

        // 3. Cross-host network / login flow stitching (symmetric forward & retroactive reverse)
        let (wire_cid, wire_tuple, is_nat) = self.resolve_effective_wire_flow(ev);
        if let Some(tuple) = wire_tuple {
            self.record_passive_witness(
                ev,
                tuple.src_ip,
                tuple.dst_ip,
                tuple.dst_port,
                wire_cid.as_deref().unwrap_or(""),
            );
        } else if let Some((src_ip, dst_ip, dst_port)) = extract_ips_from_json(&ev.raw_json) {
            self.record_passive_witness(
                ev,
                src_ip,
                dst_ip,
                dst_port,
                wire_cid.as_deref().unwrap_or(""),
            );
        } else if ev.class_uid == 3002
            && let Some(src_ip) = extract_auth_3002_src_ip(&ev.raw_json)
        {
            self.record_passive_witness_for_ip(
                ev,
                src_ip,
                false,
                0,
                wire_cid.as_deref().unwrap_or(""),
            );
        }

        if let Some(cid) = wire_cid {
            let endpoints_unique = self.wire_endpoints_are_unique(ev, wire_tuple, fleet);
            if endpoints_unique && ev.probe_layer != pb::ProbeLayer::Network {
                let direction = detect_flow_direction(ev, wire_tuple);
                match direction {
                    FlowDir::Outbound => {
                        self.record_outbound_flow(ev, &cid, wire_tuple, is_nat);
                        // Retroactive reverse match against existing InboundAnchorIndex (2h late Spool!)
                        self.stitch_outbound_against_inbound(ev, &cid, is_nat, &mut out);
                        // Check NDR witness on same community_id
                        self.stitch_host_with_ndr(ev, &cid, &mut out);
                    }
                    FlowDir::Inbound => {
                        self.record_inbound_anchor(ev, &cid, wire_tuple);
                        // Forward match against OutboundFlowIndex
                        self.stitch_inbound_against_outbound(ev, &cid, &mut out);
                        self.stitch_host_with_ndr(ev, &cid, &mut out);
                    }
                }
            }
        }

        // 4. App RASP trace_id stitching
        if !ev.trace_id.is_empty() {
            self.record_and_stitch_trace(ev, &mut out);
        }

        // 5. Lateral spray tracking (60m window, >= 3 distinct authenticated victims, milestone dedup)
        self.track_lateral_spray(ev, fleet, &mut out);

        out
    }

    fn record_lineage(&mut self, ev: &CorrelatedEvent, out: &mut CorrelationOutcome) {
        let key = (ev.agent_id.clone(), ev.process_guid.clone());
        if !self.lineage.contains_key(&key) {
            // Quota isolation: enforce per-agent cap first, then global cap by evicting heaviest producer
            self.enforce_lineage_quota(&ev.agent_id);
            let seq = self.next_seq();
            self.lineage.insert(
                key.clone(),
                ProcessNode {
                    agent_id: ev.agent_id.clone(),
                    process_guid: ev.process_guid.clone(),
                    parent_process_guid: ev.parent_process_guid.clone(),
                    username: ev.username.clone(),
                    session_uid: ev.session_uid.clone(),
                    target_path: ev.target_path.clone(),
                    ts_ns: ev.calibrated_ts_ns,
                    seq,
                },
            );
            self.lineage_by_agent
                .entry(ev.agent_id.clone())
                .or_default()
                .push_back(key);
        } else if let Some(node) = self.lineage.get_mut(&key) {
            if node.parent_process_guid.is_empty() && !ev.parent_process_guid.is_empty() {
                node.parent_process_guid = ev.parent_process_guid.clone();
            }
            if node.session_uid.is_empty() && !ev.session_uid.is_empty() {
                node.session_uid = ev.session_uid.clone();
            }
        }

        if !ev.parent_process_guid.is_empty() && ev.parent_process_guid != ev.process_guid {
            let src = format!("process:{}:{}", ev.agent_id, ev.parent_process_guid);
            let dst = format!("process:{}:{}", ev.agent_id, ev.process_guid);
            let edge_id =
                CausalEdge::compute_id(EdgeKind::Spawned, &src, &dst, "", &ev.session_uid, "");
            let edge = CausalEdge {
                edge_id,
                kind: EdgeKind::Spawned,
                confidence: EdgeConfidence::Exact,
                src_entity: src,
                dst_entity: dst,
                src_agent_id: ev.agent_id.clone(),
                dst_agent_id: ev.agent_id.clone(),
                community_id: String::new(),
                session_uid: ev.session_uid.clone(),
                trace_id: String::new(),
                ndr_sensor_id: None,
                ndr_evidence: None,
                observed_ts_ns: ev.calibrated_ts_ns,
                retroactive: false,
            };
            if self.edge_store.insert(edge.clone()).unwrap_or(false) {
                out.new_edges.push(edge);
            }
        }
    }

    fn enforce_lineage_quota(&mut self, incoming_agent: &str) {
        if let Some(q) = self.lineage_by_agent.get_mut(incoming_agent)
            && q.len() >= self.cfg.per_agent_lineage_cap
            && let Some(old_k) = q.pop_front()
        {
            self.lineage.remove(&old_k);
            self.evicted_over_quota_entries += 1;
        }
        while self.lineage.len() >= self.cfg.global_lineage_cap {
            let victim_agent = self
                .lineage_by_agent
                .iter()
                .filter(|(_, q)| !q.is_empty())
                .max_by_key(|(_, q)| q.len())
                .map(|(a, _)| a.clone());
            let Some(agent) = victim_agent else {
                break;
            };
            if let Some(q) = self.lineage_by_agent.get_mut(&agent)
                && let Some(old_k) = q.pop_front()
            {
                self.lineage.remove(&old_k);
                self.evicted_over_quota_entries += 1;
            }
        }
    }

    /// Resolves the effective post-NAT wire `community_id` and tuple.
    /// INVARIANT: when `nat_community_id` or `nat_conn_tuple` exists, NEVER return pre-NAT keys!
    fn resolve_effective_wire_flow(
        &self,
        ev: &CorrelatedEvent,
    ) -> (Option<String>, Option<ParsedConnTuple>, bool) {
        if !ev.nat_community_id.is_empty() || !ev.nat_conn_tuple.is_empty() {
            let tuple = parse_conn_tuple(&ev.nat_conn_tuple);
            let cid = if !ev.nat_community_id.is_empty() {
                Some(ev.nat_community_id.clone())
            } else {
                tuple.map(|t| {
                    community_id_v1(
                        self.cfg.community_id_seed,
                        t.proto,
                        t.src_ip,
                        t.dst_ip,
                        t.src_port,
                        t.dst_port,
                    )
                })
            };
            return (cid, tuple, true);
        }

        let tuple = parse_conn_tuple(&ev.conn_tuple);
        let cid = if !ev.community_id.is_empty() {
            Some(ev.community_id.clone())
        } else {
            tuple.map(|t| {
                community_id_v1(
                    self.cfg.community_id_seed,
                    t.proto,
                    t.src_ip,
                    t.dst_ip,
                    t.src_port,
                    t.dst_port,
                )
            })
        };
        (cid, tuple, false)
    }

    fn wire_endpoints_are_unique(
        &self,
        ev: &CorrelatedEvent,
        tuple: Option<ParsedConnTuple>,
        fleet: &FleetRegistry,
    ) -> bool {
        if let Some(t) = tuple {
            if fleet.is_non_unique_ip(t.src_ip) || fleet.is_non_unique_ip(t.dst_ip) {
                return false;
            }
            return true;
        }
        if let Some((src_ip, dst_ip, _)) = extract_ips_from_json(&ev.raw_json)
            && (fleet.is_non_unique_ip(src_ip) || fleet.is_non_unique_ip(dst_ip))
        {
            return false;
        }
        true
    }

    fn record_outbound_flow(
        &mut self,
        ev: &CorrelatedEvent,
        cid: &str,
        tuple: Option<ParsedConnTuple>,
        is_nat: bool,
    ) {
        self.enforce_outbound_quota(&ev.agent_id);
        let seq = self.next_seq();
        let entry = OutboundFlowEntry {
            event_id: ev.event_id.clone(),
            agent_id: ev.agent_id.clone(),
            process_guid: ev.process_guid.clone(),
            calibrated_ts_ns: ev.calibrated_ts_ns,
            timestamp_anomaly: ev.timestamp_anomaly,
            src_ip: tuple.map(|t| t.src_ip),
            dst_ip: tuple.map(|t| t.dst_ip),
            dst_port: tuple.map_or(0, |t| t.dst_port),
            is_nat,
            seq,
        };
        let mut popped: Vec<(String, u64)> = Vec::new();
        {
            let ring = self.outbound_flows.entry(cid.to_string()).or_default();
            // Per-(key, agent_id) slot cap: one noisy host cannot evict victim candidates on the same key
            let same_agent_count = ring.iter().filter(|e| e.agent_id == ev.agent_id).count();
            if same_agent_count >= MAX_CANDIDATES_PER_KEY_PER_AGENT
                && let Some(pos) = ring.iter().position(|e| e.agent_id == ev.agent_id)
                && let Some(old) = ring.remove(pos)
            {
                self.outbound_total = self.outbound_total.saturating_sub(1);
                popped.push((old.agent_id, old.seq));
            }
            if ring.len() >= MAX_CANDIDATES_PER_FLOW_KEY
                && let Some(old) = ring.pop_front()
            {
                self.outbound_total = self.outbound_total.saturating_sub(1);
                popped.push((old.agent_id, old.seq));
            }
            ring.push_back(entry);
            self.outbound_total += 1;
        }
        for (old_agent, old_seq) in popped {
            prune_agent_key_seq(&mut self.outbound_by_agent, &old_agent, cid, old_seq);
        }
        self.outbound_by_agent
            .entry(ev.agent_id.clone())
            .or_default()
            .push_back((cid.to_string(), seq));
    }

    fn enforce_outbound_quota(&mut self, incoming_agent: &str) {
        if self
            .outbound_by_agent
            .get(incoming_agent)
            .is_some_and(|q| q.len() >= self.cfg.per_agent_flow_cap)
        {
            self.evict_one_outbound(incoming_agent);
        }
        while self.outbound_total >= self.cfg.global_flow_cap {
            let heaviest = self
                .outbound_by_agent
                .iter()
                .filter(|(_, q)| !q.is_empty())
                .max_by_key(|(_, q)| q.len())
                .map(|(a, _)| a.clone());
            let Some(agent) = heaviest else {
                break;
            };
            self.evict_one_outbound(&agent);
        }
    }

    fn evict_one_outbound(&mut self, agent_id: &str) {
        if let Some(q) = self.outbound_by_agent.get_mut(agent_id)
            && let Some((cid, seq)) = q.pop_front()
            && let Some(ring) = self.outbound_flows.get_mut(&cid)
        {
            let before = ring.len();
            ring.retain(|e| e.seq != seq);
            let removed = before - ring.len();
            self.outbound_total = self.outbound_total.saturating_sub(removed);
            if ring.is_empty() {
                self.outbound_flows.remove(&cid);
            }
            if removed > 0 {
                self.evicted_over_quota_entries += 1;
            }
        }
    }

    fn record_inbound_anchor(
        &mut self,
        ev: &CorrelatedEvent,
        cid: &str,
        tuple: Option<ParsedConnTuple>,
    ) {
        self.prune_expired_inbound_anchors(ev.arrival_ts_ns);
        self.enforce_inbound_quota(&ev.agent_id);
        let seq = self.next_seq();
        let entry = InboundAnchorEntry {
            event_id: ev.event_id.clone(),
            agent_id: ev.agent_id.clone(),
            process_guid: ev.process_guid.clone(),
            session_uid: ev.session_uid.clone(),
            class_uid: ev.class_uid,
            calibrated_ts_ns: ev.calibrated_ts_ns,
            arrival_ts_ns: ev.arrival_ts_ns,
            timestamp_anomaly: ev.timestamp_anomaly,
            src_ip: tuple.map(|t| t.src_ip),
            dst_ip: tuple.map(|t| t.dst_ip),
            dst_port: tuple.map_or(0, |t| t.dst_port),
            seq,
        };
        let mut popped: Vec<(String, u64)> = Vec::new();
        {
            let ring = self.inbound_anchors.entry(cid.to_string()).or_default();
            let same_agent_count = ring.iter().filter(|e| e.agent_id == ev.agent_id).count();
            if same_agent_count >= MAX_CANDIDATES_PER_KEY_PER_AGENT
                && let Some(pos) = ring.iter().position(|e| e.agent_id == ev.agent_id)
                && let Some(old) = ring.remove(pos)
            {
                self.inbound_total = self.inbound_total.saturating_sub(1);
                popped.push((old.agent_id, old.seq));
            }
            if ring.len() >= MAX_CANDIDATES_PER_FLOW_KEY
                && let Some(old) = ring.pop_front()
            {
                self.inbound_total = self.inbound_total.saturating_sub(1);
                popped.push((old.agent_id, old.seq));
            }
            ring.push_back(entry);
            self.inbound_total += 1;
        }
        for (old_agent, old_seq) in popped {
            prune_agent_key_seq(&mut self.inbound_by_agent, &old_agent, cid, old_seq);
        }
        self.inbound_by_agent
            .entry(ev.agent_id.clone())
            .or_default()
            .push_back((cid.to_string(), seq));
    }

    fn prune_expired_inbound_anchors(&mut self, now_arrival_ns: i64) {
        let ttl_ns = (self.cfg.late_spool_ttl_secs as i64).saturating_mul(1_000_000_000);
        let cutoff = now_arrival_ns.saturating_sub(ttl_ns);
        let mut removed_any = false;
        self.inbound_anchors.retain(|_, ring| {
            let before = ring.len();
            ring.retain(|a| a.arrival_ts_ns >= cutoff);
            let removed = before - ring.len();
            if removed > 0 {
                self.inbound_total = self.inbound_total.saturating_sub(removed);
                removed_any = true;
            }
            !ring.is_empty()
        });
        if removed_any {
            // Lazily keep agent queues bounded by retaining keys that still exist
            let existing: HashSet<(String, u64)> = self
                .inbound_anchors
                .iter()
                .flat_map(|(cid, ring)| ring.iter().map(move |e| (cid.clone(), e.seq)))
                .collect();
            for q in self.inbound_by_agent.values_mut() {
                q.retain(|item| existing.contains(item));
            }
        }
    }

    fn enforce_inbound_quota(&mut self, incoming_agent: &str) {
        if self
            .inbound_by_agent
            .get(incoming_agent)
            .is_some_and(|q| q.len() >= self.cfg.per_agent_anchor_cap)
        {
            self.evict_one_inbound(incoming_agent);
        }
        while self.inbound_total >= self.cfg.global_anchor_cap {
            let heaviest = self
                .inbound_by_agent
                .iter()
                .filter(|(_, q)| !q.is_empty())
                .max_by_key(|(_, q)| q.len())
                .map(|(a, _)| a.clone());
            let Some(agent) = heaviest else {
                break;
            };
            self.evict_one_inbound(&agent);
        }
    }

    fn evict_one_inbound(&mut self, agent_id: &str) {
        if let Some(q) = self.inbound_by_agent.get_mut(agent_id)
            && let Some((cid, seq)) = q.pop_front()
            && let Some(ring) = self.inbound_anchors.get_mut(&cid)
        {
            let before = ring.len();
            ring.retain(|e| e.seq != seq);
            let removed = before - ring.len();
            self.inbound_total = self.inbound_total.saturating_sub(removed);
            if ring.is_empty() {
                self.inbound_anchors.remove(&cid);
            }
            if removed > 0 {
                self.evicted_over_quota_entries += 1;
            }
        }
    }

    /// Forward stitching: inbound event on Host B looks up outbound candidates on Host A.
    fn stitch_inbound_against_outbound(
        &mut self,
        inbound_ev: &CorrelatedEvent,
        cid: &str,
        out: &mut CorrelationOutcome,
    ) {
        let Some(candidates) = self.outbound_flows.get(cid) else {
            return;
        };
        let normal_win_ns: u64 = self.cfg.stitch_window_secs.saturating_mul(1_000_000_000);
        let fallback_win_ns: u64 = self
            .cfg
            .anomaly_fallback_window_secs
            .saturating_mul(1_000_000_000);

        let mut matches: Vec<(u64, bool, OutboundFlowEntry)> = Vec::new();
        for cand in candidates {
            if cand.agent_id == inbound_ev.agent_id {
                continue;
            }
            let dt = inbound_ev.calibrated_ts_ns.abs_diff(cand.calibrated_ts_ns);
            let anomaly = inbound_ev.timestamp_anomaly || cand.timestamp_anomaly;
            if dt <= normal_win_ns {
                matches.push((dt, false, cand.clone()));
            } else if anomaly && dt <= fallback_win_ns {
                matches.push((dt, true, cand.clone()));
            }
        }
        if matches.is_empty() {
            return;
        }
        matches.sort_by_key(|(dt, _, _)| *dt);
        let (best_dt, used_fallback, best) = &matches[0];

        // Ambiguity check: competing distinct process within <= 1s degrades confidence
        let ambiguous = matches.iter().skip(1).any(|(dt, _, other)| {
            (other.agent_id != best.agent_id || other.process_guid != best.process_guid)
                && dt.saturating_sub(*best_dt) <= AMBIGUOUS_CANDIDATE_DELTA_NS
        });

        let confidence = if ambiguous {
            EdgeConfidence::LateralInferred
        } else if *used_fallback {
            EdgeConfidence::TimestampAnomalyFallback
        } else {
            EdgeConfidence::Exact
        };

        let kind = if inbound_ev.class_uid == 3002 || !inbound_ev.session_uid.is_empty() {
            EdgeKind::RemoteLogin
        } else if best.is_nat {
            EdgeKind::NatRemoteConnect
        } else {
            EdgeKind::RemoteConnect
        };

        let src_entity = if !best.process_guid.is_empty() {
            format!("process:{}:{}", best.agent_id, best.process_guid)
        } else {
            format!("host:{}", best.agent_id)
        };
        let dst_entity = inbound_ev.entity_key();
        let (ndr_sensor_id, ndr_evidence) = self.lookup_ndr_witness(cid);

        let edge_id = CausalEdge::compute_id(
            kind,
            &src_entity,
            &dst_entity,
            cid,
            &inbound_ev.session_uid,
            &inbound_ev.trace_id,
        );
        let edge = CausalEdge {
            edge_id,
            kind,
            confidence,
            src_entity,
            dst_entity,
            src_agent_id: best.agent_id.clone(),
            dst_agent_id: inbound_ev.agent_id.clone(),
            community_id: cid.to_string(),
            session_uid: inbound_ev.session_uid.clone(),
            trace_id: inbound_ev.trace_id.clone(),
            ndr_sensor_id,
            ndr_evidence,
            observed_ts_ns: inbound_ev.calibrated_ts_ns,
            retroactive: false,
        };
        if self.edge_store.insert(edge.clone()).unwrap_or(false) {
            out.new_edges.push(edge);
        }
    }

    /// Retroactive reverse stitching: late outbound `4001` from Host A matches buffered
    /// `InboundAnchorIndex` on Host B (surviving up to 2h `Spool` outage!) with symmetric
    /// `<= 1s` competing-candidate ambiguity degradation.
    fn stitch_outbound_against_inbound(
        &mut self,
        outbound_ev: &CorrelatedEvent,
        cid: &str,
        is_nat: bool,
        out: &mut CorrelationOutcome,
    ) {
        let Some(anchors) = self.inbound_anchors.get(cid).cloned() else {
            return;
        };
        let normal_win_ns: u64 = self.cfg.stitch_window_secs.saturating_mul(1_000_000_000);
        let fallback_win_ns: u64 = self
            .cfg
            .anomaly_fallback_window_secs
            .saturating_mul(1_000_000_000);
        let (ndr_sensor_id, ndr_evidence) = self.lookup_ndr_witness(cid);

        let mut matches: Vec<(u64, bool, InboundAnchorEntry)> = Vec::new();
        for anchor in anchors {
            if anchor.agent_id == outbound_ev.agent_id {
                continue;
            }
            let dt = anchor
                .calibrated_ts_ns
                .abs_diff(outbound_ev.calibrated_ts_ns);
            let anomaly = anchor.timestamp_anomaly || outbound_ev.timestamp_anomaly;
            if dt <= normal_win_ns {
                matches.push((dt, false, anchor));
            } else if anomaly && dt <= fallback_win_ns {
                matches.push((dt, true, anchor));
            }
        }
        if matches.is_empty() {
            return;
        }
        matches.sort_by_key(|(dt, _, _)| *dt);
        let (best_dt, used_fallback, best) = &matches[0];

        // Symmetric ambiguity check: competing distinct process/session/host within <= 1s degrades to LateralInferred
        let ambiguous = matches.iter().skip(1).any(|(dt, _, other)| {
            (other.agent_id != best.agent_id
                || other.process_guid != best.process_guid
                || other.session_uid != best.session_uid)
                && dt.saturating_sub(*best_dt) <= AMBIGUOUS_CANDIDATE_DELTA_NS
        });

        let confidence = if ambiguous {
            EdgeConfidence::LateralInferred
        } else if *used_fallback {
            EdgeConfidence::TimestampAnomalyFallback
        } else {
            EdgeConfidence::Exact
        };

        let kind = if best.class_uid == 3002 || !best.session_uid.is_empty() {
            EdgeKind::RemoteLogin
        } else if is_nat {
            EdgeKind::NatRemoteConnect
        } else {
            EdgeKind::RemoteConnect
        };
        let src_entity = outbound_ev.entity_key();
        let dst_entity = if !best.process_guid.is_empty() {
            format!("process:{}:{}", best.agent_id, best.process_guid)
        } else if !best.session_uid.is_empty() {
            format!("session:{}:{}", best.agent_id, best.session_uid)
        } else {
            format!("host:{}", best.agent_id)
        };

        let edge_id =
            CausalEdge::compute_id(kind, &src_entity, &dst_entity, cid, &best.session_uid, "");
        let edge = CausalEdge {
            edge_id,
            kind,
            confidence,
            src_entity,
            dst_entity,
            src_agent_id: outbound_ev.agent_id.clone(),
            dst_agent_id: best.agent_id.clone(),
            community_id: cid.to_string(),
            session_uid: best.session_uid.clone(),
            trace_id: String::new(),
            ndr_sensor_id,
            ndr_evidence,
            observed_ts_ns: best.calibrated_ts_ns,
            retroactive: true,
        };
        if self.edge_store.insert(edge.clone()).unwrap_or(false) {
            out.new_edges.push(edge);
        }
    }

    fn ingest_ndr_event(&mut self, ev: &CorrelatedEvent, out: &mut CorrelationOutcome) {
        let (wire_cid, tuple, _) = self.resolve_effective_wire_flow(ev);
        let Some(cid) = wire_cid else {
            return;
        };
        let (src_ip, dst_ip, dst_port) = if let Some(t) = tuple {
            (Some(t.src_ip), Some(t.dst_ip), t.dst_port)
        } else if let Some((s, d, p)) = extract_ips_from_json(&ev.raw_json) {
            (Some(s), Some(d), p)
        } else {
            (None, None, 0)
        };

        if let (Some(s), Some(d)) = (src_ip, dst_ip) {
            self.record_passive_witness(ev, s, d, dst_port, &cid);
        }

        // Enforce NDR quota
        if self
            .ndr_by_agent
            .get(&ev.agent_id)
            .is_some_and(|q| q.len() >= self.cfg.per_agent_flow_cap)
        {
            self.evict_one_ndr(&ev.agent_id);
        }
        while self.ndr_total >= self.cfg.global_flow_cap {
            let heaviest = self
                .ndr_by_agent
                .iter()
                .filter(|(_, q)| !q.is_empty())
                .max_by_key(|(_, q)| q.len())
                .map(|(a, _)| a.clone());
            let Some(a) = heaviest else {
                break;
            };
            self.evict_one_ndr(&a);
        }

        let seq = self.next_seq();
        let detail = if !ev.rule_id.is_empty() {
            format!("ndr_rule={}", ev.rule_id)
        } else {
            format!("ndr_class={}", ev.class_uid)
        };
        let entry = NdrFlowEntry {
            sensor_agent_id: ev.agent_id.clone(),
            community_id: cid.clone(),
            src_ip,
            dst_ip,
            dst_port,
            detail: detail.clone(),
            calibrated_ts_ns: ev.calibrated_ts_ns,
            seq,
        };
        let mut popped: Vec<(String, u64)> = Vec::new();
        {
            let ring = self.ndr_flows.entry(cid.clone()).or_default();
            let same_agent_count = ring
                .iter()
                .filter(|e| e.sensor_agent_id == ev.agent_id)
                .count();
            if same_agent_count >= MAX_CANDIDATES_PER_KEY_PER_AGENT
                && let Some(pos) = ring.iter().position(|e| e.sensor_agent_id == ev.agent_id)
                && let Some(old) = ring.remove(pos)
            {
                self.ndr_total = self.ndr_total.saturating_sub(1);
                popped.push((old.sensor_agent_id, old.seq));
            }
            if ring.len() >= MAX_CANDIDATES_PER_FLOW_KEY
                && let Some(old) = ring.pop_front()
            {
                self.ndr_total = self.ndr_total.saturating_sub(1);
                popped.push((old.sensor_agent_id, old.seq));
            }
            ring.push_back(entry);
            self.ndr_total += 1;
        }
        for (old_agent, old_seq) in popped {
            prune_agent_key_seq(&mut self.ndr_by_agent, &old_agent, &cid, old_seq);
        }
        self.ndr_by_agent
            .entry(ev.agent_id.clone())
            .or_default()
            .push_back((cid.clone(), seq));

        // Retroactively enrich existing edges on this community_id and emit NdrWitnessedFlow
        let existing_edges: Vec<CausalEdge> = self
            .edge_store
            .edges_by_community_id(&cid)
            .into_iter()
            .cloned()
            .collect();
        for mut existing in existing_edges {
            if existing.ndr_sensor_id.is_none() {
                existing.ndr_sensor_id = Some(ev.agent_id.clone());
                existing.ndr_evidence = Some(detail.clone());
                if self.edge_store.insert(existing.clone()).unwrap_or(false) {
                    out.new_edges.push(existing);
                }
            }
        }
        if let Some(outbounds) = self.outbound_flows.get(&cid).cloned() {
            for ob in outbounds {
                let dst = if !ob.process_guid.is_empty() {
                    format!("process:{}:{}", ob.agent_id, ob.process_guid)
                } else {
                    format!("host:{}", ob.agent_id)
                };
                let src = format!("ndr:{}", ev.agent_id);
                let edge_id =
                    CausalEdge::compute_id(EdgeKind::NdrWitnessedFlow, &src, &dst, &cid, "", "");
                let edge = CausalEdge {
                    edge_id,
                    kind: EdgeKind::NdrWitnessedFlow,
                    confidence: EdgeConfidence::Exact,
                    src_entity: src,
                    dst_entity: dst,
                    src_agent_id: ev.agent_id.clone(),
                    dst_agent_id: ob.agent_id.clone(),
                    community_id: cid.clone(),
                    session_uid: String::new(),
                    trace_id: String::new(),
                    ndr_sensor_id: Some(ev.agent_id.clone()),
                    ndr_evidence: Some(detail.clone()),
                    observed_ts_ns: ev.calibrated_ts_ns,
                    retroactive: false,
                };
                if self.edge_store.insert(edge.clone()).unwrap_or(false) {
                    out.new_edges.push(edge);
                }
            }
        }
    }

    fn evict_one_ndr(&mut self, agent_id: &str) {
        if let Some(q) = self.ndr_by_agent.get_mut(agent_id)
            && let Some((cid, seq)) = q.pop_front()
            && let Some(ring) = self.ndr_flows.get_mut(&cid)
        {
            let before = ring.len();
            ring.retain(|e| e.seq != seq);
            self.ndr_total = self.ndr_total.saturating_sub(before - ring.len());
            if ring.is_empty() {
                self.ndr_flows.remove(&cid);
            }
        }
    }

    fn stitch_host_with_ndr(
        &mut self,
        host_ev: &CorrelatedEvent,
        cid: &str,
        out: &mut CorrelationOutcome,
    ) {
        let Some((sensor_id, detail)) = self.lookup_ndr_witness_pair(cid) else {
            return;
        };
        let src = format!("ndr:{sensor_id}");
        let dst = host_ev.entity_key();
        let edge_id = CausalEdge::compute_id(EdgeKind::NdrWitnessedFlow, &src, &dst, cid, "", "");
        let edge = CausalEdge {
            edge_id,
            kind: EdgeKind::NdrWitnessedFlow,
            confidence: EdgeConfidence::Exact,
            src_entity: src,
            dst_entity: dst,
            src_agent_id: sensor_id.clone(),
            dst_agent_id: host_ev.agent_id.clone(),
            community_id: cid.to_string(),
            session_uid: String::new(),
            trace_id: String::new(),
            ndr_sensor_id: Some(sensor_id),
            ndr_evidence: Some(detail),
            observed_ts_ns: host_ev.calibrated_ts_ns,
            retroactive: false,
        };
        if self.edge_store.insert(edge.clone()).unwrap_or(false) {
            out.new_edges.push(edge);
        }
    }

    fn lookup_ndr_witness(&self, cid: &str) -> (Option<String>, Option<String>) {
        match self.lookup_ndr_witness_pair(cid) {
            Some((s, d)) => (Some(s), Some(d)),
            None => (None, None),
        }
    }

    fn lookup_ndr_witness_pair(&self, cid: &str) -> Option<(String, String)> {
        self.ndr_flows
            .get(cid)
            .and_then(|ring| ring.back())
            .map(|e| (e.sensor_agent_id.clone(), e.detail.clone()))
    }

    fn record_and_stitch_trace(&mut self, ev: &CorrelatedEvent, out: &mut CorrelationOutcome) {
        if self
            .traces_by_agent
            .get(&ev.agent_id)
            .is_some_and(|q| q.len() >= self.cfg.per_agent_flow_cap)
        {
            self.evict_one_trace(&ev.agent_id);
        }
        while self.traces_total >= self.cfg.global_flow_cap {
            let heaviest = self
                .traces_by_agent
                .iter()
                .filter(|(_, q)| !q.is_empty())
                .max_by_key(|(_, q)| q.len())
                .map(|(a, _)| a.clone());
            let Some(a) = heaviest else {
                break;
            };
            self.evict_one_trace(&a);
        }

        let seq = self.next_seq();
        let entity_key = ev.entity_key();

        // Stitch with existing entries sharing the same trace_id
        if let Some(existing) = self.traces.get(&ev.trace_id).cloned() {
            for other in existing {
                if other.entity_key == entity_key {
                    continue;
                }
                let (src_ent, src_agent, dst_ent, dst_agent) =
                    if ev.probe_layer == pb::ProbeLayer::Application {
                        (
                            entity_key.clone(),
                            ev.agent_id.clone(),
                            other.entity_key.clone(),
                            other.agent_id.clone(),
                        )
                    } else {
                        (
                            other.entity_key.clone(),
                            other.agent_id.clone(),
                            entity_key.clone(),
                            ev.agent_id.clone(),
                        )
                    };
                let edge_id = CausalEdge::compute_id(
                    EdgeKind::AppRequestHandled,
                    &src_ent,
                    &dst_ent,
                    "",
                    "",
                    &ev.trace_id,
                );
                let edge = CausalEdge {
                    edge_id,
                    kind: EdgeKind::AppRequestHandled,
                    confidence: EdgeConfidence::Exact,
                    src_entity: src_ent,
                    dst_entity: dst_ent,
                    src_agent_id: src_agent,
                    dst_agent_id: dst_agent,
                    community_id: String::new(),
                    session_uid: String::new(),
                    trace_id: ev.trace_id.clone(),
                    ndr_sensor_id: None,
                    ndr_evidence: None,
                    observed_ts_ns: ev.calibrated_ts_ns,
                    retroactive: false,
                };
                if self.edge_store.insert(edge.clone()).unwrap_or(false) {
                    out.new_edges.push(edge);
                }
            }
        }

        let mut popped: Vec<(String, u64)> = Vec::new();
        {
            let ring = self.traces.entry(ev.trace_id.clone()).or_default();
            let same_agent_count = ring.iter().filter(|e| e.agent_id == ev.agent_id).count();
            if same_agent_count >= MAX_CANDIDATES_PER_KEY_PER_AGENT
                && let Some(pos) = ring.iter().position(|e| e.agent_id == ev.agent_id)
                && let Some(old) = ring.remove(pos)
            {
                self.traces_total = self.traces_total.saturating_sub(1);
                popped.push((old.agent_id, old.seq));
            }
            if ring.len() >= MAX_CANDIDATES_PER_FLOW_KEY
                && let Some(old) = ring.pop_front()
            {
                self.traces_total = self.traces_total.saturating_sub(1);
                popped.push((old.agent_id, old.seq));
            }
            ring.push_back(TraceEntry {
                event_id: ev.event_id.clone(),
                agent_id: ev.agent_id.clone(),
                entity_key,
                probe_layer: ev.probe_layer,
                calibrated_ts_ns: ev.calibrated_ts_ns,
                seq,
            });
            self.traces_total += 1;
        }
        for (old_agent, old_seq) in popped {
            prune_agent_key_seq(&mut self.traces_by_agent, &old_agent, &ev.trace_id, old_seq);
        }
        self.traces_by_agent
            .entry(ev.agent_id.clone())
            .or_default()
            .push_back((ev.trace_id.clone(), seq));
    }

    fn evict_one_trace(&mut self, agent_id: &str) {
        if let Some(q) = self.traces_by_agent.get_mut(agent_id)
            && let Some((tid, seq)) = q.pop_front()
            && let Some(ring) = self.traces.get_mut(&tid)
        {
            let before = ring.len();
            ring.retain(|e| e.seq != seq);
            self.traces_total = self.traces_total.saturating_sub(before - ring.len());
            if ring.is_empty() {
                self.traces.remove(&tid);
            }
        }
    }

    fn record_passive_witness(
        &mut self,
        ev: &CorrelatedEvent,
        src_ip: IpAddr,
        dst_ip: IpAddr,
        dst_port: u16,
        community_id: &str,
    ) {
        // REV-M14: Only infer `is_app_traffic = true` from `dst_port` / `app.protocol` on `dst_ip`
        // (the listening application server), NEVER on `src_ip` (an outbound client)!
        let src_is_app = ev.probe_layer == pb::ProbeLayer::Application;
        let dst_is_app = src_is_app
            || matches!(dst_port, 80 | 443 | 8080 | 8443 | 3000 | 5000 | 8000)
            || ev
                .attributes
                .get("app.protocol")
                .is_some_and(|p| p == "http");
        let canon_src = canonicalize_ip(src_ip);
        let canon_dst = canonicalize_ip(dst_ip);
        if canon_src == canon_dst {
            self.record_passive_witness_for_ip(ev, canon_dst, dst_is_app, dst_port, community_id);
        } else {
            self.record_passive_witness_for_ip(ev, canon_src, src_is_app, 0, community_id);
            self.record_passive_witness_for_ip(ev, canon_dst, dst_is_app, dst_port, community_id);
        }
    }

    fn record_passive_witness_for_ip(
        &mut self,
        ev: &CorrelatedEvent,
        ip: IpAddr,
        is_app: bool,
        dst_port: u16,
        community_id: &str,
    ) {
        let ip = canonicalize_ip(ip);
        // Enforce per-observer cap, lazy TTL pruning, and global heaviest-observer eviction!
        self.enforce_passive_witness_quota(&ev.agent_id, ev.arrival_ts_ns);

        let seq = self.next_seq();
        let mut popped: Vec<(String, u64)> = Vec::new();
        {
            let ring = self.passive_ip_witnesses.entry(ip).or_default();
            let same_obs = ring
                .iter()
                .filter(|w| w.observer_agent_id == ev.agent_id)
                .count();
            if same_obs >= MAX_PASSIVE_WITNESS_PER_IP_PER_AGENT
                && let Some(pos) = ring.iter().position(|w| w.observer_agent_id == ev.agent_id)
                && let Some(old) = ring.remove(pos)
            {
                self.passive_total = self.passive_total.saturating_sub(1);
                popped.push((old.observer_agent_id, old.seq));
            }
            if ring.len() >= 16
                && let Some(old) = ring.pop_front()
            {
                self.passive_total = self.passive_total.saturating_sub(1);
                popped.push((old.observer_agent_id, old.seq));
            }
            ring.push_back(PassiveWitness {
                observer_agent_id: ev.agent_id.clone(),
                community_id: community_id.to_string(),
                ts_ns: ev.arrival_ts_ns,
                is_app_traffic: is_app,
                dst_port,
                seq,
            });
            self.passive_total += 1;
        }
        for (old_obs, old_seq) in popped {
            if let Some(q) = self.passive_by_agent.get_mut(&old_obs) {
                q.retain(|&(q_ip, q_seq)| !(q_ip == ip && q_seq == old_seq));
                if q.is_empty() {
                    self.passive_by_agent.remove(&old_obs);
                }
            }
        }
        self.passive_by_agent
            .entry(ev.agent_id.clone())
            .or_default()
            .push_back((ip, seq));
    }

    fn enforce_passive_witness_quota(&mut self, incoming_observer: &str, now_arrival_ns: i64) {
        let per_agent_cap = MAX_PASSIVE_WITNESS_PER_AGENT.min(self.cfg.per_agent_flow_cap.max(1));
        let global_cap = MAX_PASSIVE_WITNESS_GLOBAL.min(self.cfg.global_flow_cap.max(1));
        while self
            .passive_by_agent
            .get(incoming_observer)
            .is_some_and(|q| q.len() >= per_agent_cap)
        {
            if !self.evict_one_passive_witness(incoming_observer) {
                break;
            }
        }
        if self.passive_total >= global_cap {
            let cutoff = now_arrival_ns.saturating_sub(PASSIVE_WITNESS_TTL_NS);
            let mut removed_any = false;
            self.passive_ip_witnesses.retain(|_, ring| {
                let before = ring.len();
                ring.retain(|w| w.ts_ns >= cutoff);
                let removed = before - ring.len();
                if removed > 0 {
                    self.passive_total = self.passive_total.saturating_sub(removed);
                    removed_any = true;
                }
                !ring.is_empty()
            });
            if removed_any {
                let live: HashSet<(IpAddr, u64)> = self
                    .passive_ip_witnesses
                    .iter()
                    .flat_map(|(&ip, ring)| ring.iter().map(move |w| (ip, w.seq)))
                    .collect();
                self.passive_by_agent.retain(|_, q| {
                    q.retain(|item| live.contains(item));
                    !q.is_empty()
                });
            }
        }
        while self.passive_total >= global_cap {
            let heaviest = self
                .passive_by_agent
                .iter()
                .filter(|(_, q)| !q.is_empty())
                .max_by_key(|(_, q)| q.len())
                .map(|(a, _)| a.clone());
            let Some(agent) = heaviest else {
                break;
            };
            if !self.evict_one_passive_witness(&agent) {
                break;
            }
        }
    }

    fn evict_one_passive_witness(&mut self, observer: &str) -> bool {
        loop {
            let next = self
                .passive_by_agent
                .get_mut(observer)
                .and_then(VecDeque::pop_front);
            if self
                .passive_by_agent
                .get(observer)
                .is_some_and(VecDeque::is_empty)
            {
                self.passive_by_agent.remove(observer);
            }
            let Some((ip, seq)) = next else {
                return false;
            };
            if let Some(ring) = self.passive_ip_witnesses.get_mut(&ip) {
                let before = ring.len();
                ring.retain(|w| w.seq != seq);
                let removed = before - ring.len();
                self.passive_total = self.passive_total.saturating_sub(removed);
                if ring.is_empty() {
                    self.passive_ip_witnesses.remove(&ip);
                }
                if removed > 0 {
                    self.evicted_over_quota_entries += 1;
                    return true;
                }
            }
        }
    }

    /// Queries passive cross-witness evidence for `target_ip` observed by ANY *other* authenticated
    /// sensor/host since `since_arrival_ns`. Used by `ActiveBackChecker` to detect tampered/silenced
    /// probes even behind DROP-all host firewalls!
    pub fn find_passive_witness_for_ip(
        &self,
        target_agent_id: &str,
        target_ip: IpAddr,
        since_arrival_ns: i64,
        require_app_traffic: bool,
    ) -> Option<String> {
        let ip = canonicalize_ip(target_ip);
        let ring = self.passive_ip_witnesses.get(&ip)?;
        ring.iter().rev().find_map(|w| {
            if w.observer_agent_id != target_agent_id
                && w.ts_ns >= since_arrival_ns
                && (!require_app_traffic || w.is_app_traffic)
            {
                Some(format!(
                    "passive_witness(observer={}, community_id={}, dst_port={}, app={})",
                    w.observer_agent_id, w.community_id, w.dst_port, w.is_app_traffic
                ))
            } else {
                None
            }
        })
    }

    fn track_lateral_spray(
        &mut self,
        ev: &CorrelatedEvent,
        fleet: &FleetRegistry,
        out: &mut CorrelationOutcome,
    ) {
        // Collect (canonical_source, victim_agent_id) pairs from newly stitched cross-host edges
        // OR inbound 3002 auth events with a unique source IP.
        let mut pairs: Vec<(String, String, Vec<String>)> = Vec::new();
        for edge in &out.new_edges {
            if matches!(
                edge.kind,
                EdgeKind::RemoteConnect | EdgeKind::NatRemoteConnect | EdgeKind::RemoteLogin
            ) && edge.src_agent_id != edge.dst_agent_id
            {
                pairs.push((
                    format!("agent:{}", edge.src_agent_id),
                    edge.dst_agent_id.clone(),
                    vec![edge.edge_id.clone()],
                ));
            }
        }
        // REV-H04: Real host `3002` auth events carry `src_endpoint.ip` without `dst_endpoint`
        // and `conn_tuple = ""`. Require OCSF auth failure (`status_id == 2`, where `1 = Success`
        // and `2 = Failure` per OCSF & host `authwatch.rs`/`authwatch_win.rs`) and `activity_id == 1`
        // (Logon) when present so successful logins and Logoff (`activity_id == 2`) never spray!
        if pairs.is_empty()
            && ev.class_uid == 3002
            && is_auth_3002_logon_failure(ev)
            && let Some(src_ip) = extract_auth_3002_src_ip(&ev.raw_json)
                .or_else(|| parse_conn_tuple(&ev.conn_tuple).map(|t| t.src_ip))
            && !fleet.is_non_unique_ip(src_ip)
        {
            pairs.push((format!("ip:{src_ip}"), ev.agent_id.clone(), Vec::new()));
        }

        for (src_key, victim_agent_id, edge_ids) in pairs {
            if fleet.get(&victim_agent_id).is_none() {
                continue;
            }
            let cutoff = ev.calibrated_ts_ns.saturating_sub(LATERAL_SPRAY_WINDOW_NS);
            if !self.spray.contains_key(&src_key) {
                self.enforce_spray_quota(&ev.agent_id, cutoff);
                self.spray.insert(
                    src_key.clone(),
                    SprayBucket {
                        victims: BTreeMap::new(),
                        last_milestone_emitted: 0,
                        last_updated_ts_ns: ev.calibrated_ts_ns,
                        owner_reporter: ev.agent_id.clone(),
                    },
                );
                self.spray_by_reporter
                    .entry(ev.agent_id.clone())
                    .or_default()
                    .push_back(src_key.clone());
            }
            let bucket = self.spray.get_mut(&src_key).expect("spray bucket present");
            bucket.last_updated_ts_ns = ev.calibrated_ts_ns;
            bucket.victims.retain(|_, ts| *ts >= cutoff);
            if bucket.victims.len() < 3 {
                bucket.last_milestone_emitted = 0;
            }
            if !bucket.victims.contains_key(&victim_agent_id)
                && bucket.victims.len() >= MAX_SPRAY_VICTIMS_PER_BUCKET
                && let Some(oldest_victim) = bucket
                    .victims
                    .iter()
                    .min_by_key(|(_, ts)| **ts)
                    .map(|(k, _)| k.clone())
            {
                bucket.victims.remove(&oldest_victim);
            }
            bucket
                .victims
                .insert(victim_agent_id.clone(), ev.calibrated_ts_ns);
            let distinct = bucket.victims.len();

            if is_spray_milestone(distinct) && distinct > bucket.last_milestone_emitted {
                bucket.last_milestone_emitted = distinct;
                let victims: Vec<String> = bucket.victims.keys().cloned().collect();
                let mut h = Sha256::new();
                h.update(b"lateral_spray|");
                h.update(src_key.as_bytes());
                h.update(distinct.to_le_bytes());
                let incident_id = encode_hex(&h.finalize()[..16]);

                out.new_incidents.push(MasterIncident {
                    incident_id,
                    rule_id: "xdr.master.lateral_spray".into(),
                    title: format!("Lateral spray from {src_key} reaching {distinct} hosts"),
                    severity: "critical".into(),
                    primary_agent_id: victim_agent_id,
                    involved_agents: victims,
                    involved_event_ids: vec![ev.event_id.clone()],
                    edge_ids,
                    community_ids: if !ev.community_id.is_empty() {
                        vec![ev.community_id.clone()]
                    } else {
                        Vec::new()
                    },
                    trace_ids: Vec::new(),
                    session_uids: if !ev.session_uid.is_empty() {
                        vec![ev.session_uid.clone()]
                    } else {
                        Vec::new()
                    },
                    detail: format!(
                        "Canonical source {src_key} touched {distinct} distinct authenticated hosts within 60m"
                    ),
                    ts_unix_ns: ev.calibrated_ts_ns,
                    promoted_truncated_count: 0,
                });
            }
        }
    }

    fn enforce_spray_quota(&mut self, reporter_agent_id: &str, cutoff_ts_ns: i64) {
        // 1. Per-reporter bucket cap first (1 noisy probe fabricating 3002 IPs evicts only its own)
        while self
            .spray_by_reporter
            .get(reporter_agent_id)
            .is_some_and(|q| q.len() >= MAX_SPRAY_BUCKETS_PER_REPORTER)
        {
            if !self.evict_one_spray_bucket(reporter_agent_id) {
                break;
            }
        }
        // 2. If global cap reached, lazily prune expired buckets first
        if self.spray.len() >= MAX_SPRAY_BUCKETS {
            self.spray
                .retain(|_, b| b.last_updated_ts_ns >= cutoff_ts_ns);
            self.spray_by_reporter.retain(|_, q| {
                q.retain(|k| self.spray.contains_key(k));
                !q.is_empty()
            });
        }
        // 3. Enforce global cap by evicting from heaviest reporter
        while self.spray.len() >= MAX_SPRAY_BUCKETS {
            let heaviest = self
                .spray_by_reporter
                .iter()
                .filter(|(_, q)| !q.is_empty())
                .max_by_key(|(_, q)| q.len())
                .map(|(a, _)| a.clone());
            let Some(rep) = heaviest else {
                break;
            };
            if !self.evict_one_spray_bucket(&rep) {
                break;
            }
        }
    }

    fn evict_one_spray_bucket(&mut self, reporter: &str) -> bool {
        loop {
            let next_key = self
                .spray_by_reporter
                .get_mut(reporter)
                .and_then(VecDeque::pop_front);
            if self
                .spray_by_reporter
                .get(reporter)
                .is_some_and(VecDeque::is_empty)
            {
                self.spray_by_reporter.remove(reporter);
            }
            let Some(k) = next_key else {
                return false;
            };
            if let Some(removed) = self.spray.remove(&k) {
                if removed.owner_reporter != reporter
                    && let Some(q) = self.spray_by_reporter.get_mut(&removed.owner_reporter)
                {
                    q.retain(|x| x != &k);
                }
                self.evicted_over_quota_entries += 1;
                return true;
            }
        }
    }

    /// Cycle-safe ancestor walk (`<= max_depth`, capped at `MAX_LINEAGE_DEPTH = 16`).
    pub fn ancestors_of(
        &self,
        agent_id: &str,
        process_guid: &str,
        max_depth: usize,
    ) -> Vec<String> {
        let depth_cap = max_depth.min(MAX_LINEAGE_DEPTH);
        let mut visited = HashSet::new();
        visited.insert(process_guid.to_string());
        let mut out = Vec::new();
        let mut cur = process_guid.to_string();

        for _ in 0..depth_cap {
            let Some(node) = self.lineage.get(&(agent_id.to_string(), cur)) else {
                break;
            };
            if node.parent_process_guid.is_empty()
                || !visited.insert(node.parent_process_guid.clone())
            {
                break;
            }
            out.push(node.parent_process_guid.clone());
            cur = node.parent_process_guid.clone();
        }
        out
    }

    /// Returns `true` iff `candidate_guid` is `ancestor_guid` or a descendant within `<= max_depth` hops
    /// (strictly cycle-safe).
    pub fn is_descendant_of(
        &self,
        agent_id: &str,
        ancestor_guid: &str,
        candidate_guid: &str,
        max_depth: usize,
    ) -> bool {
        if ancestor_guid.is_empty() || candidate_guid.is_empty() {
            return false;
        }
        if ancestor_guid == candidate_guid {
            return true;
        }
        self.ancestors_of(agent_id, candidate_guid, max_depth)
            .iter()
            .any(|a| a == ancestor_guid)
    }

    /// Checks whether a remote causal edge links `src_agent:src_guid` (or any of its ancestors)
    /// to `dst_agent:dst_guid` / `dst_session` (or any ancestor of `dst_guid`).
    pub fn has_remote_causal_link(
        &self,
        src_agent: &str,
        src_guid: &str,
        dst_agent: &str,
        dst_guid: &str,
        dst_session: &str,
    ) -> Option<String> {
        let mut src_entities = BTreeSet::new();
        src_entities.insert(format!("host:{src_agent}"));
        if !src_guid.is_empty() {
            src_entities.insert(format!("process:{src_agent}:{src_guid}"));
            for anc in self.ancestors_of(src_agent, src_guid, MAX_LINEAGE_DEPTH) {
                src_entities.insert(format!("process:{src_agent}:{anc}"));
            }
        }

        let mut dst_entities = BTreeSet::new();
        dst_entities.insert(format!("host:{dst_agent}"));
        if !dst_guid.is_empty() {
            dst_entities.insert(format!("process:{dst_agent}:{dst_guid}"));
            for anc in self.ancestors_of(dst_agent, dst_guid, MAX_LINEAGE_DEPTH) {
                dst_entities.insert(format!("process:{dst_agent}:{anc}"));
            }
        }
        if !dst_session.is_empty() {
            dst_entities.insert(format!("session:{dst_agent}:{dst_session}"));
        }

        for se in &src_entities {
            for edge in self.edge_store.outgoing_edges(se) {
                if !matches!(
                    edge.kind,
                    EdgeKind::RemoteConnect | EdgeKind::NatRemoteConnect | EdgeKind::RemoteLogin
                ) {
                    continue;
                }
                if dst_entities.contains(&edge.dst_entity)
                    || (!dst_session.is_empty()
                        && edge.dst_agent_id == dst_agent
                        && edge.session_uid == dst_session)
                {
                    return Some(edge.edge_id.clone());
                }
            }
        }
        None
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FlowDir {
    Outbound,
    Inbound,
}

fn detect_flow_direction(ev: &CorrelatedEvent, tuple: Option<ParsedConnTuple>) -> FlowDir {
    if ev.class_uid == 3002 || ev.class_uid == 6002 || ev.class_uid == 6003 {
        return FlowDir::Inbound;
    }
    if let Some(dir) = ev
        .attributes
        .get("xdr.direction")
        .or_else(|| ev.attributes.get("direction"))
    {
        if dir.eq_ignore_ascii_case("inbound") {
            return FlowDir::Inbound;
        }
        if dir.eq_ignore_ascii_case("outbound") {
            return FlowDir::Outbound;
        }
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&ev.raw_json)
        && let Some(dir) = v
            .get("connection_info")
            .and_then(|c| c.get("direction"))
            .and_then(|d| d.as_str())
    {
        if dir.eq_ignore_ascii_case("inbound") {
            return FlowDir::Inbound;
        }
        if dir.eq_ignore_ascii_case("outbound") {
            return FlowDir::Outbound;
        }
    }
    if tuple.is_some_and(|t| t.inbound) {
        return FlowDir::Inbound;
    }
    // 4001 with activity_id == 2 is inbound/accept; activity_id == 1 is outbound/open
    if ev.class_uid == 4001 && ev.activity_id == 2 {
        return FlowDir::Inbound;
    }
    if ev.class_uid == 1007 && !ev.session_uid.is_empty() {
        return FlowDir::Inbound;
    }
    FlowDir::Outbound
}

/// Extracts `src_endpoint.ip` from OCSF `3002` authentication JSON WITHOUT requiring `dst_endpoint`
/// (`REV-H04`: matches real Linux `authwatch.rs` and Windows `authwatch_win.rs` event payloads).
pub fn extract_auth_3002_src_ip(raw: &str) -> Option<IpAddr> {
    if raw.trim().is_empty() {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    let src_s = v
        .get("src_endpoint")
        .and_then(|e| e.get("ip"))
        .and_then(|s| s.as_str())?;
    parse_canonical_ip(src_s)
}

/// Returns `true` iff an OCSF `3002` event represents a failed Logon attempt:
/// - OCSF `status_id == 2` (Failure; `1` is Success per OCSF and host `authwatch.rs`/`authwatch_win.rs`);
/// - OCSF `activity_id == 1` (Logon) when present (excluding `2` = Logoff and non-Logon activities).
fn is_auth_3002_logon_failure(ev: &CorrelatedEvent) -> bool {
    let parsed = (!ev.raw_json.trim().is_empty())
        .then(|| serde_json::from_str::<serde_json::Value>(&ev.raw_json).ok())
        .flatten();

    let activity_id = parsed
        .as_ref()
        .and_then(|v| v.get("activity_id").and_then(|x| x.as_u64()))
        .or_else(|| (ev.activity_id != 0).then_some(u64::from(ev.activity_id)));
    if let Some(aid) = activity_id
        && aid != 1
    {
        return false;
    }

    let status_id = parsed
        .as_ref()
        .and_then(|v| v.get("status_id").and_then(|x| x.as_u64()))
        .or_else(|| {
            ev.attributes
                .get("ocsf.status_id")
                .or_else(|| ev.attributes.get("status_id"))
                .and_then(|s| s.parse::<u64>().ok())
        });
    status_id == Some(2)
}

fn extract_ips_from_json(raw: &str) -> Option<(IpAddr, IpAddr, u16)> {
    if raw.trim().is_empty() {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    let src_s = v
        .get("src_endpoint")
        .and_then(|e| e.get("ip"))
        .and_then(|s| s.as_str())?;
    let dst_s = v
        .get("dst_endpoint")
        .and_then(|e| e.get("ip"))
        .and_then(|s| s.as_str())?;
    let dst_port = v
        .get("dst_endpoint")
        .and_then(|e| e.get("port"))
        .and_then(|p| p.as_u64())
        .unwrap_or(0) as u16;
    Some((
        parse_canonical_ip(src_s)?,
        parse_canonical_ip(dst_s)?,
        dst_port,
    ))
}

fn prune_agent_key_seq(
    by_agent: &mut HashMap<String, VecDeque<(String, u64)>>,
    agent_id: &str,
    key: &str,
    seq: u64,
) {
    if let Some(q) = by_agent.get_mut(agent_id) {
        q.retain(|(k, s)| !(k == key && *s == seq));
        if q.is_empty() {
            by_agent.remove(agent_id);
        }
    }
}

fn is_spray_milestone(count: usize) -> bool {
    matches!(count, 3 | 5 | 10 | 25 | 50) || (count >= 100 && count.is_multiple_of(50))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conduits::tls_util::PeerIdentity;
    use crate::fleet::RegistrationInput;

    fn mk_event(
        agent_id: &str,
        class_uid: u32,
        ts_ns: i64,
        process_guid: &str,
        parent: &str,
    ) -> CorrelatedEvent {
        CorrelatedEvent {
            event_id: uuid::Uuid::new_v4().to_string(),
            agent_id: agent_id.into(),
            hostname: agent_id.into(),
            probe_layer: pb::ProbeLayer::Host,
            class_uid,
            activity_id: 1,
            priority: Priority::Standard,
            raw_ts_ns: ts_ns,
            calibrated_ts_ns: ts_ns,
            arrival_ts_ns: ts_ns,
            timestamp_anomaly: false,
            process_guid: process_guid.into(),
            parent_process_guid: parent.into(),
            username: "root".into(),
            conn_tuple: String::new(),
            nat_conn_tuple: String::new(),
            community_id: String::new(),
            nat_community_id: String::new(),
            trace_id: String::new(),
            span_id: String::new(),
            session_uid: String::new(),
            target_path: String::new(),
            rule_id: String::new(),
            action: String::new(),
            mode: String::new(),
            event_kind: String::new(),
            raw_json: "{}".into(),
            attributes: BTreeMap::new(),
            original_event: pb::AgentEvent::default(),
        }
    }

    #[test]
    fn quota_isolation_prevents_flooding_host_from_evicting_victim_and_stitches_late_snat_spool() {
        let dir = std::env::temp_dir().join(format!("xdr-corr-{}", uuid::Uuid::new_v4()));
        let cfg = CorrelatorConfig {
            global_lineage_cap: 20,
            per_agent_lineage_cap: 10,
            global_anchor_cap: 20,
            per_agent_anchor_cap: 10,
            ..Default::default()
        };

        let mut corr = RegionalCorrelator::open(&dir, cfg).unwrap();
        let mut fleet = FleetRegistry::new(4, 1800, 3600);
        let now_ms = 1_700_000_000_000u64;
        for (id, ip) in [
            ("host-a", "10.10.1.5"),
            ("host-b", "10.10.2.9"),
            ("flood-x", "10.10.3.1"),
        ] {
            fleet
                .register(
                    &PeerIdentity::plaintext(format!("{ip}:50000").parse().unwrap()),
                    RegistrationInput {
                        requested_agent_id: Some(id.into()),
                        hostname: id.into(),
                        ip_addrs: vec![ip.into()],
                        probe_layer: pb::ProbeLayer::Host as i32,
                        ..Default::default()
                    },
                    now_ms,
                )
                .unwrap();
        }

        let t0 = 1_700_000_000_000_000_000i64;
        let wire_cid = community_id_v1(
            0,
            6,
            "10.10.1.5".parse().unwrap(),
            "10.10.2.9".parse().unwrap(),
            42000,
            22,
        );

        // 1. Victim host-b reports inbound 3002 login at T0
        let mut login_b = mk_event("host-b", 3002, t0 + 2_000_000_000, "sshd-b", "systemd-b");
        login_b.session_uid = "sess-b-1".into();
        login_b.community_id = wire_cid.clone();
        login_b.conn_tuple = "tcp:10.10.1.5:42000<10.10.2.9:22".into();
        corr.ingest(&login_b, &fleet);

        // 2. Noisy flood-x injects 100 events (way above global cap = 20!)
        for i in 0..100 {
            let mut flood = mk_event(
                "flood-x",
                1007,
                t0 + (i as i64) * 1000,
                &format!("p-{i}"),
                "init",
            );
            flood.community_id = format!("1:flood{i:022}=");
            flood
                .attributes
                .insert("direction".into(), "inbound".into());
            corr.ingest(&flood, &fleet);
        }
        // Victim host-b lineage & anchor MUST STILL BE INTACT!
        assert_eq!(corr.lineage_len_for_agent("host-b"), 1);
        assert_eq!(corr.inbound_anchor_len_for_agent("host-b"), 1);

        // 3. 30 minutes later, host-a replays late Spool outbound 4001 with container SNAT
        let mut late_a = mk_event("host-a", 4001, t0, "ssh-a", "bash-a");
        late_a.arrival_ts_ns = t0 + 30 * 60 * 1_000_000_000;
        late_a.conn_tuple = "tcp:172.17.0.2:42000>10.10.2.9:22".into(); // pre-NAT container IP
        late_a.nat_conn_tuple = "tcp:10.10.1.5:42000>10.10.2.9:22".into(); // post-NAT wire IP
        late_a.nat_community_id = wire_cid.clone();
        let res = corr.ingest(&late_a, &fleet);

        assert!(
            res.new_edges.iter().any(|e| {
                e.kind == EdgeKind::RemoteLogin
                    && e.retroactive
                    && e.src_entity == "process:host-a:ssh-a"
                    && e.dst_entity == "process:host-b:sshd-b"
                    && e.confidence == EdgeConfidence::Exact
            }),
            "expected retroactive RemoteLogin edge, got {:?}",
            res.new_edges
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lateral_spray_triggers_at_3_victims_and_deduplicates_milestones() {
        let dir = std::env::temp_dir().join(format!("xdr-spray-{}", uuid::Uuid::new_v4()));
        let mut corr = RegionalCorrelator::open(&dir, CorrelatorConfig::default()).unwrap();
        let mut fleet = FleetRegistry::new(4, 1800, 3600);
        let now_ms = 1_700_000_000_000u64;
        for i in 1..=6 {
            let id = format!("victim-{i}");
            let ip = format!("10.20.0.{i}");
            fleet
                .register(
                    &PeerIdentity::plaintext(format!("{ip}:50000").parse().unwrap()),
                    RegistrationInput {
                        requested_agent_id: Some(id.clone()),
                        hostname: id,
                        ip_addrs: vec![ip],
                        ..Default::default()
                    },
                    now_ms,
                )
                .unwrap();
        }
        let t0 = 1_700_000_000_000_000_000i64;
        let mut incident_counts = Vec::new();
        for i in 1..=6 {
            let mut ev = mk_event(
                &format!("victim-{i}"),
                3002,
                t0 + i * 1_000_000_000,
                "sshd",
                "init",
            );
            ev.raw_json =
                r#"{"activity_id":1,"status_id":2,"src_endpoint":{"ip":"10.99.0.5"}}"#.into();
            ev.conn_tuple = format!("tcp:10.99.0.5:4000{i}<10.20.0.{i}:22");
            let res = corr.ingest(&ev, &fleet);
            incident_counts.push(res.new_incidents.len());
        }
        // Milestones: victim 1 -> 0, 2 -> 0, 3 -> 1, 4 -> 0, 5 -> 1, 6 -> 0
        assert_eq!(incident_counts, vec![0, 0, 1, 0, 1, 0]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn degrades_ambiguous_candidates_blocks_non_unique_ip_and_widens_on_timestamp_anomaly() {
        let dir = std::env::temp_dir().join(format!("xdr-edge-cases-{}", uuid::Uuid::new_v4()));
        let mut corr = RegionalCorrelator::open(&dir, CorrelatorConfig::default()).unwrap();
        let mut fleet = FleetRegistry::new(4, 1800, 3600);
        let now_ms = 1_700_000_000_000u64;
        for (id, ip) in [("host-a", "10.70.0.1"), ("host-b", "10.70.0.2")] {
            fleet
                .register(
                    &PeerIdentity::plaintext(format!("{ip}:50000").parse().unwrap()),
                    RegistrationInput {
                        requested_agent_id: Some(id.into()),
                        hostname: id.into(),
                        ip_addrs: vec![ip.into(), "172.17.0.2".into()],
                        ..Default::default()
                    },
                    now_ms,
                )
                .unwrap();
        }
        let t0 = 1_700_000_000_000_000_000i64;

        // 1. Shared non_unique_ip (172.17.0.2 without SNAT) MUST NOT stitch cross-host!
        let bad_cid = community_id_v1(
            0,
            6,
            "172.17.0.2".parse().unwrap(),
            "10.70.0.2".parse().unwrap(),
            40000,
            22,
        );
        let mut out_non_uniq = mk_event("host-a", 4001, t0, "p-a", "init");
        out_non_uniq.community_id = bad_cid.clone();
        out_non_uniq.conn_tuple = "tcp:172.17.0.2:40000>10.70.0.2:22".into();
        corr.ingest(&out_non_uniq, &fleet);

        let mut in_non_uniq = mk_event("host-b", 3002, t0 + 500_000_000, "sshd", "init");
        in_non_uniq.community_id = bad_cid;
        in_non_uniq.conn_tuple = "tcp:172.17.0.2:40000<10.70.0.2:22".into();
        let res_non_uniq = corr.ingest(&in_non_uniq, &fleet);
        assert!(
            res_non_uniq
                .new_edges
                .iter()
                .all(|e| e.kind == EdgeKind::Spawned),
            "non_unique_ip must never produce cross-host edge"
        );

        // 2. Two competing processes on host-a within <= 1s on same community_id -> LateralInferred!
        let amb_cid = community_id_v1(
            0,
            6,
            "10.70.0.1".parse().unwrap(),
            "10.70.0.2".parse().unwrap(),
            41000,
            80,
        );
        let mut p1 = mk_event("host-a", 4001, t0, "proc-1", "init");
        p1.community_id = amb_cid.clone();
        p1.conn_tuple = "tcp:10.70.0.1:41000>10.70.0.2:80".into();
        let mut p2 = mk_event("host-a", 4001, t0 + 300_000_000, "proc-2", "init");
        p2.community_id = amb_cid.clone();
        p2.conn_tuple = "tcp:10.70.0.1:41000>10.70.0.2:80".into();
        corr.ingest(&p1, &fleet);
        corr.ingest(&p2, &fleet);

        let mut in_amb = mk_event("host-b", 4001, t0 + 400_000_000, "nginx", "init");
        in_amb.activity_id = 2;
        in_amb.community_id = amb_cid;
        in_amb.conn_tuple = "tcp:10.70.0.1:41000<10.70.0.2:80".into();
        let res_amb = corr.ingest(&in_amb, &fleet);
        assert!(
            res_amb
                .new_edges
                .iter()
                .any(|e| e.kind == EdgeKind::RemoteConnect
                    && e.confidence == EdgeConfidence::LateralInferred),
            "expected degraded LateralInferred confidence, got {:?}",
            res_amb.new_edges
        );

        // 3. Timestamp anomaly widens exact community_id fallback window up to 300s!
        let anom_cid = community_id_v1(
            0,
            6,
            "10.70.0.1".parse().unwrap(),
            "10.70.0.2".parse().unwrap(),
            42000,
            443,
        );
        let mut out_anom = mk_event("host-a", 4001, t0, "evil-proc", "init");
        out_anom.timestamp_anomaly = true;
        out_anom.community_id = anom_cid.clone();
        out_anom.conn_tuple = "tcp:10.70.0.1:42000>10.70.0.2:443".into();
        corr.ingest(&out_anom, &fleet);

        // 120s apart (exceeds normal 15s window, inside 300s anomaly fallback window)
        let mut in_anom = mk_event("host-b", 4001, t0 + 120_000_000_000, "srv", "init");
        in_anom.activity_id = 2;
        in_anom.community_id = anom_cid;
        in_anom.conn_tuple = "tcp:10.70.0.1:42000<10.70.0.2:443".into();
        let res_anom = corr.ingest(&in_anom, &fleet);
        assert!(
            res_anom.new_edges.iter().any(|e| {
                e.kind == EdgeKind::RemoteConnect
                    && e.confidence == EdgeConfidence::TimestampAnomalyFallback
            }),
            "expected TimestampAnomalyFallback match on exact community_id"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn retroactive_ambiguity_i64_min_no_panic_and_bounded_witness_spray_maps() {
        let dir = std::env::temp_dir().join(format!("xdr-corr-adv-{}", uuid::Uuid::new_v4()));
        let mut corr = RegionalCorrelator::open(&dir, CorrelatorConfig::default()).unwrap();
        let mut fleet = FleetRegistry::new(4, 1800, 3600);
        let now_ms = 1_700_000_000_000u64;
        for (id, ip) in [
            ("host-a", "10.71.0.1"),
            ("host-b", "10.71.0.2"),
            ("noisy-1", "10.71.0.9"),
        ] {
            fleet
                .register(
                    &PeerIdentity::plaintext(format!("{ip}:50000").parse().unwrap()),
                    RegistrationInput {
                        requested_agent_id: Some(id.into()),
                        hostname: id.into(),
                        ip_addrs: vec![ip.into()],
                        ..Default::default()
                    },
                    now_ms,
                )
                .unwrap();
        }
        let t0 = 1_700_000_000_000_000_000i64;

        // 1. i64::MIN calibrated timestamp MUST NOT panic in forward or retroactive stitching!
        let min_cid = community_id_v1(
            0,
            6,
            "10.71.0.1".parse().unwrap(),
            "10.71.0.2".parse().unwrap(),
            43000,
            22,
        );
        let mut extreme_out = mk_event("host-a", 4001, i64::MIN, "proc-min", "init");
        extreme_out.community_id = min_cid.clone();
        extreme_out.conn_tuple = "tcp:10.71.0.1:43000>10.71.0.2:22".into();
        corr.ingest(&extreme_out, &fleet);

        let mut extreme_in = mk_event("host-b", 3002, t0, "sshd-min", "init");
        extreme_in.community_id = min_cid;
        extreme_in.conn_tuple = "tcp:10.71.0.1:43000<10.71.0.2:22".into();
        let _ = corr.ingest(&extreme_in, &fleet);

        // 2. Retroactive <= 1s competing inbound anchors degrade confidence to LateralInferred!
        let retro_cid = community_id_v1(
            0,
            6,
            "10.71.0.1".parse().unwrap(),
            "10.71.0.2".parse().unwrap(),
            43001,
            22,
        );
        let mut anc1 = mk_event("host-b", 3002, t0 + 100_000_000, "sshd-1", "init");
        anc1.session_uid = "s1".into();
        anc1.community_id = retro_cid.clone();
        anc1.conn_tuple = "tcp:10.71.0.1:43001<10.71.0.2:22".into();
        let mut anc2 = mk_event("host-b", 3002, t0 + 300_000_000, "sshd-2", "init");
        anc2.session_uid = "s2".into();
        anc2.community_id = retro_cid.clone();
        anc2.conn_tuple = "tcp:10.71.0.1:43001<10.71.0.2:22".into();
        corr.ingest(&anc1, &fleet);
        corr.ingest(&anc2, &fleet);

        let mut late_out = mk_event("host-a", 4001, t0, "ssh-late", "init");
        late_out.community_id = retro_cid;
        late_out.conn_tuple = "tcp:10.71.0.1:43001>10.71.0.2:22".into();
        let retro_res = corr.ingest(&late_out, &fleet);
        assert!(
            retro_res.new_edges.iter().any(|e| {
                e.kind == EdgeKind::RemoteLogin
                    && e.retroactive
                    && e.confidence == EdgeConfidence::LateralInferred
            }),
            "expected retroactive LateralInferred degradation, got {:?}",
            retro_res.new_edges
        );

        // 3. 1 noisy probe flooding 2,000 unique IPs & 3002 spray sources MUST stay strictly bounded!
        for i in 0..2_000u32 {
            let mut ev = mk_event(
                "noisy-1",
                3002,
                t0 + (i as i64) * 1000,
                &format!("p-{i}"),
                "init",
            );
            let b = (i / 250) as u8;
            let c = (i % 250) as u8 + 1;
            ev.raw_json = format!(
                r#"{{"activity_id":1,"status_id":2,"src_endpoint":{{"ip":"10.88.{b}.{c}"}}}}"#
            );
            ev.conn_tuple = format!("tcp:10.88.{b}.{c}:40000<10.71.0.9:22");
            corr.ingest(&ev, &fleet);
        }
        assert!(
            corr.passive_witness_len() <= MAX_PASSIVE_WITNESS_PER_AGENT + 16,
            "passive witnesses exceeded bound: {}",
            corr.passive_witness_len()
        );
        assert!(
            corr.spray_bucket_len() <= MAX_SPRAY_BUCKETS_PER_REPORTER + 16,
            "spray buckets exceeded bound: {}",
            corr.spray_bucket_len()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn real_host_3002_auth_json_without_dst_endpoint_triggers_spray_only_on_failure_and_witness_app_flag_is_dst_only()
     {
        let dir = std::env::temp_dir().join(format!("xdr-corr-h04-{}", uuid::Uuid::new_v4()));
        let mut corr = RegionalCorrelator::open(&dir, CorrelatorConfig::default()).unwrap();
        let mut fleet = FleetRegistry::new(4, 1800, 3600);
        let now_ms = 1_700_000_000_000u64;
        for i in 1..=5 {
            let id = format!("auth-host-{i}");
            let ip = format!("10.95.0.{i}");
            fleet
                .register(
                    &PeerIdentity::plaintext(format!("{ip}:50000").parse().unwrap()),
                    RegistrationInput {
                        requested_agent_id: Some(id.clone()),
                        hostname: id,
                        ip_addrs: vec![ip],
                        ..Default::default()
                    },
                    now_ms,
                )
                .unwrap();
        }
        let t0 = 1_700_000_000_000_000_000i64;

        // 1. Successful logins (status_id=1) across 4 distinct hosts with real host authwatch JSON
        //    (src_endpoint.ip present, dst_endpoint absent, conn_tuple="") MUST NOT trigger spray!
        for i in 1..=4 {
            let mut ev = mk_event(
                &format!("auth-host-{i}"),
                3002,
                t0 + i * 1_000_000_000,
                "sshd",
                "init",
            );
            ev.conn_tuple.clear();
            ev.raw_json = r#"{"class_uid":3002,"activity_id":1,"status_id":1,"user":{"name":"ops"},"src_endpoint":{"ip":"10.99.8.1"},"service":{"name":"sshd"}}"#.into();
            let res = corr.ingest(&ev, &fleet);
            assert!(
                res.new_incidents.is_empty(),
                "successful logon (status_id=1) must never trigger lateral spray"
            );
        }

        // 2. Logoff events (activity_id=2) across 4 distinct hosts MUST NOT trigger spray!
        for i in 1..=4 {
            let mut ev = mk_event(
                &format!("auth-host-{i}"),
                3002,
                t0 + 10_000_000_000 + i * 1_000_000_000,
                "sshd",
                "init",
            );
            ev.activity_id = 2;
            ev.conn_tuple.clear();
            ev.raw_json = r#"{"class_uid":3002,"activity_id":2,"status_id":2,"user":{"name":"ops"},"src_endpoint":{"ip":"10.99.8.2"},"service":{"name":"sshd"}}"#.into();
            let res = corr.ingest(&ev, &fleet);
            assert!(
                res.new_incidents.is_empty(),
                "logoff (activity_id=2) must never trigger lateral spray"
            );
        }

        // 3. Real host authwatch failed logon (activity_id=1, status_id=2, src_endpoint.ip ONLY,
        //    no dst_endpoint, conn_tuple="") triggers lateral_spray at 3rd distinct victim host!
        let mut fired_on = Vec::new();
        for i in 1..=4 {
            let mut ev = mk_event(
                &format!("auth-host-{i}"),
                3002,
                t0 + 20_000_000_000 + i * 1_000_000_000,
                "sshd",
                "init",
            );
            ev.conn_tuple.clear();
            ev.raw_json = r#"{"class_uid":3002,"activity_id":1,"status_id":2,"user":{"name":"alice"},"src_endpoint":{"ip":"10.99.8.99"},"service":{"name":"sshd"}}"#.into();
            let res = corr.ingest(&ev, &fleet);
            if res
                .new_incidents
                .iter()
                .any(|inc| inc.rule_id == "xdr.master.lateral_spray")
            {
                fired_on.push(i);
            }
        }
        assert_eq!(
            fired_on,
            vec![3],
            "failed logon without dst_endpoint must trigger lateral_spray at milestone 3"
        );

        // 4. REV-M14: Outbound host connection to dst_port=443 marks is_app_traffic=true ONLY on
        //    dst_ip (10.95.0.2), NEVER on src_ip (10.95.0.1)!
        let mut ndr_ev = mk_event("ndr-1", 4001, t0 + 30_000_000_000, "", "");
        ndr_ev.probe_layer = pb::ProbeLayer::Network;
        ndr_ev.conn_tuple = "tcp:10.95.0.1:51234>10.95.0.2:443".into();
        ndr_ev.community_id = community_id_v1(
            0,
            6,
            "10.95.0.1".parse().unwrap(),
            "10.95.0.2".parse().unwrap(),
            51234,
            443,
        );
        corr.ingest(&ndr_ev, &fleet);
        assert!(
            corr.find_passive_witness_for_ip(
                "rasp-on-src",
                "10.95.0.1".parse().unwrap(),
                t0,
                true,
            )
            .is_none(),
            "outbound client src_ip hitting port 443 must NOT be treated as app traffic"
        );
        assert!(
            corr.find_passive_witness_for_ip(
                "host-on-src",
                "10.95.0.1".parse().unwrap(),
                t0,
                false,
            )
            .is_some(),
            "host-level passive witness should still see src_ip"
        );
        assert!(
            corr.find_passive_witness_for_ip(
                "rasp-on-dst",
                "10.95.0.2".parse().unwrap(),
                t0,
                true,
            )
            .is_some(),
            "dst_ip receiving port 443 traffic SHOULD satisfy app-traffic witness"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
