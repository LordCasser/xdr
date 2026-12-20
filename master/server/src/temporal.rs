//! Bounded, causal-graph-constrained deterministic temporal detection engine.
//!
//! Supports:
//! - `SameProcess`
//! - `DescendantOf { max_depth: 16 }` (cycle-safe!)
//! - `SameLoginSession`
//! - `ViaRemoteEdge` (stitched cross-host `RemoteConnect`/`NatRemoteConnect`/`RemoteLogin`)
//! - `ViaTraceId` (cross-plane RASP <-> Host)
//! - Bounded per-`(rule_id, entity)` partial state cap (`<= 16`) preventing $O(N^2)$ explosion
//! - 2-hour late-event & retroactive-edge re-evaluation with deterministic SHA-256 snapshot-hash idempotency.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xdr_proto::dsse::encode_hex;
use xdr_proto::pb;

use crate::correlator::{CorrelatedEvent, MAX_LINEAGE_DEPTH, MasterIncident, RegionalCorrelator};
use crate::edge_wal::CausalEdge;

/// Maximum buffered stage events retained per `(rule_id, stage_index, entity_key)` (prevents $O(N^2)$ explosion).
pub const MAX_PARTIAL_STATES_PER_ENTITY: usize = 16;
/// Global cap per rule stage buffer.
pub const MAX_STAGE_BUFFER_PER_RULE: usize = 4_096;
/// Per-`agent_id` cap per rule stage buffer (prevents 1 noisy host with unique `process_guid`s from evicting victims).
pub const MAX_STAGE_ENTRIES_PER_AGENT_PER_RULE: usize = 512;
/// Default 2-hour late-event retention window for retroactive re-evaluation.
pub const DEFAULT_TEMPORAL_LATE_TTL_NS: i64 = 2 * 3600 * 1_000_000_000;

/// Causal constraint required between consecutive stages of a temporal rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CausalConstraint {
    SameProcess,
    DescendantOf { max_depth: usize },
    SameLoginSession,
    ViaRemoteEdge,
    ViaTraceId,
}

/// Deterministic event matcher for one stage of a temporal rule.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StagePredicate {
    /// Allowed OCSF `class_uid`s (empty = any).
    #[serde(default)]
    pub class_uids: Vec<u32>,
    /// Optional required probe layer.
    #[serde(default)]
    pub probe_layer: Option<i32>,
    /// Optional substring matches on `target_path` or `raw_json` (OR semantics if non-empty).
    #[serde(default)]
    pub path_or_body_contains_any: Vec<String>,
    /// Optional required non-empty `session_uid`.
    #[serde(default)]
    pub require_session_uid: bool,
    /// Optional required non-empty `trace_id`.
    #[serde(default)]
    pub require_trace_id: bool,
    /// Optional required `rule_id` prefix.
    #[serde(default)]
    pub rule_id_prefix: Option<String>,
}

impl StagePredicate {
    pub fn matches(&self, ev: &CorrelatedEvent) -> bool {
        if !self.class_uids.is_empty() && !self.class_uids.contains(&ev.class_uid) {
            return false;
        }
        if let Some(layer) = self.probe_layer
            && ev.probe_layer as i32 != layer
        {
            return false;
        }
        if self.require_session_uid && ev.session_uid.is_empty() {
            return false;
        }
        if self.require_trace_id && ev.trace_id.is_empty() {
            return false;
        }
        if let Some(pref) = &self.rule_id_prefix
            && !ev.rule_id.starts_with(pref)
        {
            return false;
        }
        if !self.path_or_body_contains_any.is_empty() {
            let hit = self
                .path_or_body_contains_any
                .iter()
                .any(|needle| ev.target_path.contains(needle) || ev.raw_json.contains(needle));
            if !hit {
                return false;
            }
        }
        true
    }
}

/// Ordered multi-stage causal temporal detection rule.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TemporalRule {
    pub id: String,
    pub title: String,
    pub window_secs: u64,
    pub stages: Vec<StagePredicate>,
    /// Constraints between `stages[i]` and `stages[i + 1]` (`len == stages.len() - 1`).
    pub constraints: Vec<CausalConstraint>,
}

/// Compact buffered evidence for a single matched stage candidate.
#[derive(Clone, Debug)]
struct StageSnapshot {
    event_id: String,
    agent_id: String,
    process_guid: String,
    session_uid: String,
    trace_id: String,
    community_id: String,
    calibrated_ts_ns: i64,
    arrival_ts_ns: i64,
}

impl StageSnapshot {
    fn from_event(ev: &CorrelatedEvent) -> Self {
        Self {
            event_id: ev.event_id.clone(),
            agent_id: ev.agent_id.clone(),
            process_guid: ev.process_guid.clone(),
            session_uid: ev.session_uid.clone(),
            trace_id: ev.trace_id.clone(),
            community_id: if !ev.nat_community_id.is_empty() {
                ev.nat_community_id.clone()
            } else {
                ev.community_id.clone()
            },
            calibrated_ts_ns: ev.calibrated_ts_ns,
            arrival_ts_ns: ev.arrival_ts_ns,
        }
    }

    fn entity_bucket(&self) -> String {
        if !self.process_guid.is_empty() {
            format!("{}:{}", self.agent_id, self.process_guid)
        } else if !self.session_uid.is_empty() {
            format!("{}:sess:{}", self.agent_id, self.session_uid)
        } else {
            self.agent_id.clone()
        }
    }
}

#[derive(Default)]
struct RuleStageStore {
    /// stage_idx -> entity_bucket -> bounded deque (<= MAX_PARTIAL_STATES_PER_ENTITY)
    by_stage: Vec<HashMap<String, VecDeque<StageSnapshot>>>,
    /// Per-agent entry counts across all entity buckets for fair heaviest-agent eviction
    agent_counts: Vec<HashMap<String, usize>>,
    /// Per-agent FIFO order `(entity_bucket, event_id)` for O(1) per-agent eviction
    agent_fifo: Vec<HashMap<String, VecDeque<(String, String)>>>,
    /// Secondary indexes for O(1) causal lookups instead of O(N^2) Cartesian scans
    by_stage_agent: Vec<HashMap<String, Vec<StageSnapshot>>>,
    by_stage_trace: Vec<HashMap<String, Vec<StageSnapshot>>>,
    by_stage_session: Vec<HashMap<(String, String), Vec<StageSnapshot>>>,
    total_per_stage: Vec<usize>,
}

impl RuleStageStore {
    fn new(stage_count: usize) -> Self {
        Self {
            by_stage: vec![HashMap::new(); stage_count],
            agent_counts: vec![HashMap::new(); stage_count],
            agent_fifo: vec![HashMap::new(); stage_count],
            by_stage_agent: vec![HashMap::new(); stage_count],
            by_stage_trace: vec![HashMap::new(); stage_count],
            by_stage_session: vec![HashMap::new(); stage_count],
            total_per_stage: vec![0; stage_count],
        }
    }

    fn rebuild_secondary_indexes(&mut self, stage_idx: usize) {
        self.by_stage_agent[stage_idx].clear();
        self.by_stage_trace[stage_idx].clear();
        self.by_stage_session[stage_idx].clear();
        self.agent_counts[stage_idx].clear();
        for q in self.by_stage[stage_idx].values() {
            for s in q {
                *self.agent_counts[stage_idx]
                    .entry(s.agent_id.clone())
                    .or_insert(0) += 1;
                self.by_stage_agent[stage_idx]
                    .entry(s.agent_id.clone())
                    .or_default()
                    .push(s.clone());
                if !s.trace_id.is_empty() {
                    self.by_stage_trace[stage_idx]
                        .entry(s.trace_id.clone())
                        .or_default()
                        .push(s.clone());
                }
                if !s.session_uid.is_empty() {
                    self.by_stage_session[stage_idx]
                        .entry((s.agent_id.clone(), s.session_uid.clone()))
                        .or_default()
                        .push(s.clone());
                }
            }
        }
    }

    fn decrement_agent_count(&mut self, stage_idx: usize, agent_id: &str) {
        if let Some(c) = self.agent_counts[stage_idx].get_mut(agent_id) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.agent_counts[stage_idx].remove(agent_id);
            }
        }
    }

    fn evict_oldest_for_agent(&mut self, stage_idx: usize, agent_id: &str) -> bool {
        loop {
            let next = self.agent_fifo[stage_idx]
                .get_mut(agent_id)
                .and_then(VecDeque::pop_front);
            if self.agent_fifo[stage_idx]
                .get(agent_id)
                .is_some_and(VecDeque::is_empty)
            {
                self.agent_fifo[stage_idx].remove(agent_id);
            }
            let Some((bucket, event_id)) = next else {
                // Fallback scan if FIFO drifted after expiry pruning
                let fallback_bucket = self.by_stage[stage_idx]
                    .iter()
                    .find(|(_, q)| q.front().is_some_and(|s| s.agent_id == agent_id))
                    .map(|(b, _)| b.clone());
                let Some(b) = fallback_bucket else {
                    self.agent_counts[stage_idx].remove(agent_id);
                    return false;
                };
                let removed_empty = if let Some(q) = self.by_stage[stage_idx].get_mut(&b)
                    && q.pop_front().is_some()
                {
                    Some(q.is_empty())
                } else {
                    None
                };
                if let Some(is_empty) = removed_empty {
                    self.total_per_stage[stage_idx] =
                        self.total_per_stage[stage_idx].saturating_sub(1);
                    self.decrement_agent_count(stage_idx, agent_id);
                    if is_empty {
                        self.by_stage[stage_idx].remove(&b);
                    }
                    return true;
                }
                return false;
            };
            let removed_empty = if let Some(q) = self.by_stage[stage_idx].get_mut(&bucket)
                && let Some(pos) = q.iter().position(|s| s.event_id == event_id)
            {
                q.remove(pos);
                Some(q.is_empty())
            } else {
                None
            };
            if let Some(is_empty) = removed_empty {
                self.total_per_stage[stage_idx] = self.total_per_stage[stage_idx].saturating_sub(1);
                self.decrement_agent_count(stage_idx, agent_id);
                if is_empty {
                    self.by_stage[stage_idx].remove(&bucket);
                }
                return true;
            }
        }
    }
}

/// Deterministic causal-graph-constrained temporal detection engine.
pub struct TemporalEngine {
    rules: Vec<TemporalRule>,
    stores: Vec<RuleStageStore>,
    /// Snapshot-hash idempotency set: `sha256(rule_id | sorted(event_ids))`.
    emitted_hashes: HashSet<String>,
    emitted_order: VecDeque<String>,
    late_ttl_ns: i64,
}

impl TemporalEngine {
    /// Creates a `TemporalEngine` loaded with the built-in deterministic multi-step rules.
    pub fn with_default_rules() -> Self {
        Self::new(default_temporal_rules())
    }

    pub fn new(rules: Vec<TemporalRule>) -> Self {
        let stores = rules
            .iter()
            .map(|r| RuleStageStore::new(r.stages.len()))
            .collect();
        Self {
            rules,
            stores,
            emitted_hashes: HashSet::new(),
            emitted_order: VecDeque::new(),
            late_ttl_ns: DEFAULT_TEMPORAL_LATE_TTL_NS,
        }
    }

    /// Evaluates a newly ingested event AND any newly stitched (including retroactive) causal edges
    /// against all temporal rules using O(1) causal-graph-indexed lookups, returning deduplicated
    /// `MasterIncident` hits.
    pub fn evaluate(
        &mut self,
        ev: &CorrelatedEvent,
        new_edges: &[CausalEdge],
        correlator: &RegionalCorrelator,
    ) -> Vec<MasterIncident> {
        let mut incidents = Vec::new();
        let relevant_edge_src_agents: BTreeSet<String> = new_edges
            .iter()
            .filter(|e| {
                e.retroactive
                    || matches!(
                        e.kind,
                        crate::edge_wal::EdgeKind::RemoteConnect
                            | crate::edge_wal::EdgeKind::NatRemoteConnect
                            | crate::edge_wal::EdgeKind::RemoteLogin
                            | crate::edge_wal::EdgeKind::AppRequestHandled
                    )
            })
            .map(|e| e.src_agent_id.clone())
            .collect();

        let snap = StageSnapshot::from_event(ev);
        let cutoff = ev.arrival_ts_ns.saturating_sub(self.late_ttl_ns);

        for rule_idx in 0..self.rules.len() {
            let mut matched_stages = Vec::new();
            let stage_count = self.rules[rule_idx].stages.len();
            if stage_count < 2 || self.rules[rule_idx].constraints.len() != stage_count - 1 {
                continue;
            }

            // Insert event into every stage whose predicate matches
            for stage_idx in 0..stage_count {
                if self.rules[rule_idx].stages[stage_idx].matches(ev) {
                    insert_bounded_stage(
                        &mut self.stores[rule_idx],
                        stage_idx,
                        snap.clone(),
                        cutoff,
                    );
                    matched_stages.push(stage_idx);
                }
            }

            // Only evaluate when at least one stage has candidates for ALL stages
            if self.stores[rule_idx].total_per_stage.contains(&0) {
                continue;
            }
            if matched_stages.is_empty() && relevant_edge_src_agents.is_empty() {
                continue;
            }

            // Determine focused Stage-0 seed candidates instead of scanning all Stage-0 entries globally!
            let mut seed_agents: BTreeSet<String> = relevant_edge_src_agents.clone();
            if matched_stages.contains(&0) {
                seed_agents.insert(ev.agent_id.clone());
            }
            // If a later stage matched (e.g. stage 1 or stage 2 on host B), include host B AND any
            // remote source agents that have an incoming remote edge into host B (or same trace_id).
            if matched_stages.iter().any(|&s| s > 0) {
                seed_agents.insert(ev.agent_id.clone());
                if !ev.trace_id.is_empty()
                    && let Some(tr_seeds) =
                        self.stores[rule_idx].by_stage_trace[0].get(&ev.trace_id)
                {
                    for s in tr_seeds {
                        seed_agents.insert(s.agent_id.clone());
                    }
                }
                // O(1) indexed lookup of remote source agents with an edge into ev.agent_id!
                for src_agent in correlator
                    .edge_store()
                    .incoming_remote_src_agents(&ev.agent_id)
                {
                    seed_agents.insert(src_agent.to_string());
                }
            }

            let hits = evaluate_rule_indexed(
                &self.rules[rule_idx],
                &self.stores[rule_idx],
                &seed_agents,
                correlator,
            );
            let rule_id = self.rules[rule_idx].id.clone();
            let rule_title = self.rules[rule_idx].title.clone();
            for (chain, edge_ids) in hits {
                if let Some(inc) =
                    self.dedup_and_build_incident(&rule_id, &rule_title, &chain, edge_ids)
                {
                    incidents.push(inc);
                }
            }
        }
        incidents
    }

    fn dedup_and_build_incident(
        &mut self,
        rule_id: &str,
        rule_title: &str,
        chain: &[StageSnapshot],
        edge_ids: Vec<String>,
    ) -> Option<MasterIncident> {
        let mut sorted_ids: Vec<String> = chain.iter().map(|s| s.event_id.clone()).collect();
        sorted_ids.sort();
        let mut h = Sha256::new();
        h.update(rule_id.as_bytes());
        for id in &sorted_ids {
            h.update(b"|");
            h.update(id.as_bytes());
        }
        let snap_hash = encode_hex(&h.finalize()[..16]);
        if !self.emitted_hashes.insert(snap_hash.clone()) {
            return None;
        }
        self.emitted_order.push_back(snap_hash.clone());
        while self.emitted_order.len() > 16_384 {
            if let Some(old) = self.emitted_order.pop_front() {
                self.emitted_hashes.remove(&old);
            }
        }

        let involved_agents: Vec<String> = chain
            .iter()
            .map(|s| s.agent_id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let community_ids: Vec<String> = chain
            .iter()
            .filter(|s| !s.community_id.is_empty())
            .map(|s| s.community_id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let trace_ids: Vec<String> = chain
            .iter()
            .filter(|s| !s.trace_id.is_empty())
            .map(|s| s.trace_id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let session_uids: Vec<String> = chain
            .iter()
            .filter(|s| !s.session_uid.is_empty())
            .map(|s| s.session_uid.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let last = chain.last()?;

        Some(MasterIncident {
            incident_id: snap_hash,
            rule_id: rule_id.to_string(),
            title: rule_title.to_string(),
            severity: "critical".into(),
            primary_agent_id: last.agent_id.clone(),
            involved_agents,
            involved_event_ids: chain.iter().map(|s| s.event_id.clone()).collect(),
            edge_ids,
            community_ids,
            trace_ids,
            session_uids,
            detail: format!(
                "Deterministic causal temporal chain matched {rule_id} ({} stages)",
                chain.len()
            ),
            ts_unix_ns: last.calibrated_ts_ns,
            promoted_truncated_count: 0,
        })
    }
}

fn insert_bounded_stage(
    store: &mut RuleStageStore,
    stage_idx: usize,
    snap: StageSnapshot,
    cutoff_arrival_ns: i64,
) {
    // Prune expired entries first
    let map = &mut store.by_stage[stage_idx];
    let mut removed = 0usize;
    map.retain(|_, q| {
        let before = q.len();
        q.retain(|s| s.arrival_ts_ns >= cutoff_arrival_ns);
        removed += before - q.len();
        !q.is_empty()
    });
    store.total_per_stage[stage_idx] = store.total_per_stage[stage_idx].saturating_sub(removed);

    let mut evicted = removed > 0;
    if removed > 0 {
        store.rebuild_secondary_indexes(stage_idx);
    }

    let bucket = snap.entity_bucket();
    if store.by_stage[stage_idx]
        .get(&bucket)
        .is_some_and(|q| q.iter().any(|s| s.event_id == snap.event_id))
    {
        return;
    }

    // 1. Per-entity partial-state cap
    if let Some(q) = store.by_stage[stage_idx].get_mut(&bucket)
        && q.len() >= MAX_PARTIAL_STATES_PER_ENTITY
        && let Some(old) = q.pop_front()
    {
        store.total_per_stage[stage_idx] = store.total_per_stage[stage_idx].saturating_sub(1);
        store.decrement_agent_count(stage_idx, &old.agent_id);
        evicted = true;
    }

    // 2. Per-agent stage cap (prevents 1 noisy host with 5,000 unique process_guids from evicting victims!)
    while store.agent_counts[stage_idx]
        .get(&snap.agent_id)
        .copied()
        .unwrap_or(0)
        >= MAX_STAGE_ENTRIES_PER_AGENT_PER_RULE
    {
        if !store.evict_oldest_for_agent(stage_idx, &snap.agent_id) {
            break;
        }
        evicted = true;
    }

    // Insert new snapshot
    store.by_stage[stage_idx]
        .entry(bucket.clone())
        .or_default()
        .push_back(snap.clone());
    store.total_per_stage[stage_idx] += 1;
    *store.agent_counts[stage_idx]
        .entry(snap.agent_id.clone())
        .or_insert(0) += 1;
    store.agent_fifo[stage_idx]
        .entry(snap.agent_id.clone())
        .or_default()
        .push_back((bucket, snap.event_id.clone()));

    // 3. Enforce global stage buffer cap by evicting from the HEAVIEST agent_id first (NOT largest entity bucket!)
    while store.total_per_stage[stage_idx] > MAX_STAGE_BUFFER_PER_RULE {
        let heaviest_agent = store.agent_counts[stage_idx]
            .iter()
            .filter(|(_, c)| **c > 0)
            .max_by_key(|(_, c)| **c)
            .map(|(a, _)| a.clone());
        let Some(agent) = heaviest_agent else {
            break;
        };
        if !store.evict_oldest_for_agent(stage_idx, &agent) {
            break;
        }
        evicted = true;
    }

    if evicted {
        store.rebuild_secondary_indexes(stage_idx);
    } else {
        store.by_stage_agent[stage_idx]
            .entry(snap.agent_id.clone())
            .or_default()
            .push(snap.clone());
        if !snap.trace_id.is_empty() {
            store.by_stage_trace[stage_idx]
                .entry(snap.trace_id.clone())
                .or_default()
                .push(snap.clone());
        }
        if !snap.session_uid.is_empty() {
            store.by_stage_session[stage_idx]
                .entry((snap.agent_id.clone(), snap.session_uid.clone()))
                .or_default()
                .push(snap);
        }
    }
}

fn evaluate_rule_indexed(
    rule: &TemporalRule,
    store: &RuleStageStore,
    seed_agents: &BTreeSet<String>,
    correlator: &RegionalCorrelator,
) -> Vec<(Vec<StageSnapshot>, Vec<String>)> {
    if seed_agents.is_empty() {
        return Vec::new();
    }
    let window_ns: u64 = rule.window_secs.saturating_mul(1_000_000_000);
    let mut results = Vec::new();

    for agent in seed_agents {
        let Some(s0_list) = store.by_stage_agent[0].get(agent) else {
            continue;
        };
        for s0 in s0_list {
            let mut chain = vec![s0.clone()];
            let mut edges = Vec::new();
            search_next_stage_indexed(
                rule,
                store,
                1,
                s0.calibrated_ts_ns,
                window_ns,
                correlator,
                &mut chain,
                &mut edges,
                &mut results,
            );
            if results.len() >= 64 {
                return results;
            }
        }
    }
    results
}

#[allow(clippy::too_many_arguments)]
fn search_next_stage_indexed(
    rule: &TemporalRule,
    store: &RuleStageStore,
    stage_idx: usize,
    start_ts_ns: i64,
    window_ns: u64,
    correlator: &RegionalCorrelator,
    chain: &mut Vec<StageSnapshot>,
    edges: &mut Vec<String>,
    results: &mut Vec<(Vec<StageSnapshot>, Vec<String>)>,
) {
    if stage_idx >= rule.stages.len() {
        results.push((chain.clone(), edges.clone()));
        return;
    }
    let prev = chain.last().expect("non-empty chain").clone();
    let constraint = rule.constraints[stage_idx - 1];

    // Indexed candidate narrowing: O(1) lookup by causal constraint instead of global Cartesian scan!
    let narrowed: Vec<&StageSnapshot> = match constraint {
        CausalConstraint::SameProcess => store.by_stage[stage_idx]
            .get(&prev.entity_bucket())
            .map(|q| q.iter().collect())
            .unwrap_or_default(),
        CausalConstraint::DescendantOf { .. } => store.by_stage_agent[stage_idx]
            .get(&prev.agent_id)
            .map(|v| v.iter().collect())
            .unwrap_or_default(),
        CausalConstraint::SameLoginSession => {
            if prev.session_uid.is_empty() {
                Vec::new()
            } else {
                store.by_stage_session[stage_idx]
                    .get(&(prev.agent_id.clone(), prev.session_uid.clone()))
                    .map(|v| v.iter().collect())
                    .unwrap_or_default()
            }
        }
        CausalConstraint::ViaTraceId => {
            if prev.trace_id.is_empty() {
                Vec::new()
            } else {
                store.by_stage_trace[stage_idx]
                    .get(&prev.trace_id)
                    .map(|v| v.iter().collect())
                    .unwrap_or_default()
            }
        }
        CausalConstraint::ViaRemoteEdge => {
            // Check outgoing remote edges from prev (or its ancestors) FIRST!
            // Routine background events with zero remote edges return immediately in O(1)!
            let mut dst_agents = BTreeSet::new();
            let mut src_entities = Vec::with_capacity(4);
            src_entities.push(format!("host:{}", prev.agent_id));
            if !prev.process_guid.is_empty() {
                src_entities.push(format!("process:{}:{}", prev.agent_id, prev.process_guid));
                for anc in
                    correlator.ancestors_of(&prev.agent_id, &prev.process_guid, MAX_LINEAGE_DEPTH)
                {
                    src_entities.push(format!("process:{}:{anc}", prev.agent_id));
                }
            }
            for se in &src_entities {
                for edge in correlator.edge_store().outgoing_edges(se) {
                    if matches!(
                        edge.kind,
                        crate::edge_wal::EdgeKind::RemoteConnect
                            | crate::edge_wal::EdgeKind::NatRemoteConnect
                            | crate::edge_wal::EdgeKind::RemoteLogin
                    ) && edge.dst_agent_id != prev.agent_id
                    {
                        dst_agents.insert(edge.dst_agent_id.clone());
                    }
                }
            }
            let mut cands = Vec::new();
            for dst_agent in dst_agents {
                if let Some(v) = store.by_stage_agent[stage_idx].get(&dst_agent) {
                    cands.extend(v.iter());
                }
            }
            cands
        }
    };

    for cand in narrowed {
        if cand.event_id == prev.event_id {
            continue;
        }
        // Allow small calibration jitter (±15s) across cross-host boundaries while enforcing total window
        if cand.calibrated_ts_ns < prev.calibrated_ts_ns.saturating_sub(15_000_000_000) {
            continue;
        }
        if cand.calibrated_ts_ns.abs_diff(start_ts_ns) > window_ns {
            continue;
        }
        let Some(matched_edge) = check_constraint(constraint, &prev, cand, correlator) else {
            continue;
        };
        chain.push(cand.clone());
        let pushed_edge = if let Some(eid) = matched_edge {
            edges.push(eid);
            true
        } else {
            false
        };
        search_next_stage_indexed(
            rule,
            store,
            stage_idx + 1,
            start_ts_ns,
            window_ns,
            correlator,
            chain,
            edges,
            results,
        );
        if pushed_edge {
            edges.pop();
        }
        chain.pop();
        if results.len() >= 64 {
            return;
        }
    }
}

/// Evaluates causal constraint between `prev` and `cur`.
/// Returns `Some(Option<edge_id>)` on match, `None` when not causally linked.
fn check_constraint(
    constraint: CausalConstraint,
    prev: &StageSnapshot,
    cur: &StageSnapshot,
    correlator: &RegionalCorrelator,
) -> Option<Option<String>> {
    match constraint {
        CausalConstraint::SameProcess => (prev.agent_id == cur.agent_id
            && !prev.process_guid.is_empty()
            && prev.process_guid == cur.process_guid)
            .then_some(None),
        CausalConstraint::DescendantOf { max_depth } => {
            if prev.agent_id != cur.agent_id {
                return None;
            }
            let cap = max_depth.min(MAX_LINEAGE_DEPTH);
            correlator
                .is_descendant_of(&prev.agent_id, &prev.process_guid, &cur.process_guid, cap)
                .then_some(None)
        }
        CausalConstraint::SameLoginSession => (prev.agent_id == cur.agent_id
            && !prev.session_uid.is_empty()
            && prev.session_uid == cur.session_uid)
            .then_some(None),
        CausalConstraint::ViaRemoteEdge => {
            if prev.agent_id == cur.agent_id {
                return None;
            }
            correlator
                .has_remote_causal_link(
                    &prev.agent_id,
                    &prev.process_guid,
                    &cur.agent_id,
                    &cur.process_guid,
                    &cur.session_uid,
                )
                .map(Some)
        }
        CausalConstraint::ViaTraceId => {
            (!prev.trace_id.is_empty() && prev.trace_id == cur.trace_id).then_some(None)
        }
    }
}

/// Built-in 100% deterministic multi-step causal temporal detection rules.
pub fn default_temporal_rules() -> Vec<TemporalRule> {
    vec![
        // 1. Cross-host lateral movement -> remote login/connect -> descendant sensitive exec/file access
        TemporalRule {
            id: "xdr.master.temporal.lateral_remote_exec".into(),
            title: "Cross-host lateral connection followed by descendant sensitive execution"
                .into(),
            window_secs: 1800,
            stages: vec![
                StagePredicate {
                    class_uids: vec![4001],
                    ..Default::default()
                },
                StagePredicate {
                    class_uids: vec![3002, 4001],
                    ..Default::default()
                },
                StagePredicate {
                    class_uids: vec![1007, 1001, 1005],
                    path_or_body_contains_any: vec![
                        "/etc/shadow".into(),
                        "/root/.ssh".into(),
                        "whoami".into(),
                        "id".into(),
                        "curl".into(),
                        "chmod".into(),
                        "sh".into(),
                    ],
                    ..Default::default()
                },
            ],
            constraints: vec![
                CausalConstraint::ViaRemoteEdge,
                CausalConstraint::DescendantOf {
                    max_depth: MAX_LINEAGE_DEPTH,
                },
            ],
        },
        // 2. App RASP finding -> Host process execution / outbound connect sharing trace_id
        TemporalRule {
            id: "xdr.master.temporal.rasp_to_host_exec".into(),
            title: "Application RASP detection linked via trace_id to host process execution"
                .into(),
            window_secs: 600,
            stages: vec![
                StagePredicate {
                    class_uids: vec![6002, 6003],
                    probe_layer: Some(pb::ProbeLayer::Application as i32),
                    require_trace_id: true,
                    ..Default::default()
                },
                StagePredicate {
                    class_uids: vec![1007, 4001],
                    probe_layer: Some(pb::ProbeLayer::Host as i32),
                    require_trace_id: true,
                    ..Default::default()
                },
            ],
            constraints: vec![CausalConstraint::ViaTraceId],
        },
        // 3. Process / Login -> descendant kernel module load (1005)
        TemporalRule {
            id: "xdr.master.temporal.descendant_kernel_module".into(),
            title: "Process ancestry chain culminating in kernel module load".into(),
            window_secs: 600,
            stages: vec![
                StagePredicate {
                    class_uids: vec![3002, 1007],
                    ..Default::default()
                },
                StagePredicate {
                    class_uids: vec![1005],
                    ..Default::default()
                },
            ],
            constraints: vec![CausalConstraint::DescendantOf {
                max_depth: MAX_LINEAGE_DEPTH,
            }],
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conduits::tls_util::PeerIdentity;
    use crate::config::CorrelatorConfig;
    use crate::fleet::{FleetRegistry, RegistrationInput};
    use std::collections::BTreeMap;
    use xdr_proto::community_id::community_id_v1;
    use xdr_spool::Priority;

    fn mk_ev(
        id: &str,
        agent: &str,
        class_uid: u32,
        ts: i64,
        guid: &str,
        parent: &str,
    ) -> CorrelatedEvent {
        CorrelatedEvent {
            event_id: id.into(),
            agent_id: agent.into(),
            hostname: agent.into(),
            probe_layer: pb::ProbeLayer::Host,
            class_uid,
            activity_id: 1,
            priority: Priority::Standard,
            raw_ts_ns: ts,
            calibrated_ts_ns: ts,
            arrival_ts_ns: ts,
            timestamp_anomaly: false,
            process_guid: guid.into(),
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
    fn retroactive_remote_edge_triggers_temporal_and_ignores_unrelated_ops_process() {
        let dir = std::env::temp_dir().join(format!("xdr-temp-{}", uuid::Uuid::new_v4()));
        let mut corr = RegionalCorrelator::open(&dir, CorrelatorConfig::default()).unwrap();
        let mut temp = TemporalEngine::with_default_rules();
        let mut fleet = FleetRegistry::new(4, 1800, 3600);
        let now_ms = 1_700_000_000_000u64;
        for (id, ip) in [("host-a", "10.50.0.1"), ("host-b", "10.50.0.2")] {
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
        let cid = community_id_v1(
            0,
            6,
            "10.50.0.1".parse().unwrap(),
            "10.50.0.2".parse().unwrap(),
            51000,
            22,
        );

        // Host B: inbound login (sshd-b)
        let mut b_login = mk_ev(
            "ev-b-login",
            "host-b",
            3002,
            t0 + 1_000_000_000,
            "sshd-b",
            "init",
        );
        b_login.community_id = cid.clone();
        b_login.session_uid = "sess-1".into();
        let o1 = corr.ingest(&b_login, &fleet);
        assert!(temp.evaluate(&b_login, &o1.new_edges, &corr).is_empty());

        // Host B: UNRELATED ops process reading /etc/shadow (must NOT false-positive!)
        let mut b_unrelated = mk_ev(
            "ev-b-ops",
            "host-b",
            1001,
            t0 + 3_000_000_000,
            "ops-cron",
            "cron-root",
        );
        b_unrelated.target_path = "/etc/shadow".into();
        let o_unrel = corr.ingest(&b_unrelated, &fleet);
        assert!(
            temp.evaluate(&b_unrelated, &o_unrel.new_edges, &corr)
                .is_empty()
        );

        // Host B: descendant child of sshd-b reading /etc/shadow
        let mut b_child = mk_ev(
            "ev-b-evil",
            "host-b",
            1001,
            t0 + 5_000_000_000,
            "sh-child",
            "sshd-b",
        );
        b_child.target_path = "/etc/shadow".into();
        let o2 = corr.ingest(&b_child, &fleet);
        assert!(temp.evaluate(&b_child, &o2.new_edges, &corr).is_empty());

        // 30 minutes later: Host A late Spool outbound 4001 arrives -> stitches & triggers temporal!
        let mut a_out = mk_ev("ev-a-out", "host-a", 4001, t0, "ssh-a", "bash-a");
        a_out.arrival_ts_ns = t0 + 30 * 60 * 1_000_000_000;
        a_out.nat_community_id = cid;
        a_out.nat_conn_tuple = "tcp:10.50.0.1:51000>10.50.0.2:22".into();
        let o3 = corr.ingest(&a_out, &fleet);
        let hits = temp.evaluate(&a_out, &o3.new_edges, &corr);

        assert_eq!(hits.len(), 1, "expected exactly 1 temporal incident");
        assert_eq!(hits[0].rule_id, "xdr.master.temporal.lateral_remote_exec");
        assert!(
            hits[0]
                .involved_event_ids
                .contains(&"ev-b-evil".to_string())
        );
        assert!(!hits[0].involved_event_ids.contains(&"ev-b-ops".to_string()));

        // Re-evaluating identical event produces 0 duplicates (snapshot-hash idempotency!)
        let dup = temp.evaluate(&a_out, &o3.new_edges, &corr);
        assert!(dup.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn noisy_probe_unique_guids_cannot_evict_victim_temporal_state_and_i64_min_no_panic() {
        let dir = std::env::temp_dir().join(format!("xdr-temp-adv-{}", uuid::Uuid::new_v4()));
        let mut corr = RegionalCorrelator::open(&dir, CorrelatorConfig::default()).unwrap();
        let mut temp = TemporalEngine::with_default_rules();
        let mut fleet = FleetRegistry::new(4, 1800, 3600);
        let now_ms = 1_700_000_000_000u64;
        for (id, ip) in [("victim", "10.51.0.1"), ("noisy", "10.51.0.9")] {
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
        // Victim records 2 stage-0 events under 1 entity bucket (len == 2!)
        for i in 0..2 {
            let v = mk_ev(
                &format!("v-login-{i}"),
                "victim",
                3002,
                t0 + i * 1_000_000,
                "sshd-v",
                "init",
            );
            let o = corr.ingest(&v, &fleet);
            let _ = temp.evaluate(&v, &o.new_edges, &corr);
        }

        // Attacker floods 5,000 UNIQUE process_guids (each entity bucket has len == 1!)
        for i in 0..5_000 {
            let n = mk_ev(
                &format!("noisy-{i}"),
                "noisy",
                1007,
                t0 + (i as i64) * 1_000,
                &format!("unique-guid-{i}"),
                "init",
            );
            let o = corr.ingest(&n, &fleet);
            let _ = temp.evaluate(&n, &o.new_edges, &corr);
        }

        // Extreme i64::MIN timestamp MUST NOT panic during temporal evaluation!
        let extreme = mk_ev("v-min", "victim", 1005, i64::MIN, "kmod-min", "sshd-v");
        let oe = corr.ingest(&extreme, &fleet);
        let _ = temp.evaluate(&extreme, &oe.new_edges, &corr);

        // Victim's stage-0 state MUST STILL BE INTACT and trigger descendant_kernel_module!
        let kmod = mk_ev(
            "v-kmod",
            "victim",
            1005,
            t0 + 10_000_000_000,
            "insmod-v",
            "sshd-v",
        );
        let ok = corr.ingest(&kmod, &fleet);
        let hits = temp.evaluate(&kmod, &ok.new_edges, &corr);
        assert!(
            hits.iter()
                .any(|h| h.rule_id == "xdr.master.temporal.descendant_kernel_module"),
            "victim temporal state must survive 5,000 unique-guid flood from noisy probe"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
