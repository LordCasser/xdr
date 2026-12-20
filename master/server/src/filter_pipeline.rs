//! 100% deterministic edge false-positive reduction, hard non-suppression floor,
//! per-probe quota-isolated `RegionalHoldBuffer`, cycle-safe causal subgraph promotion
//! (max 16 hops, max 256 events + `promoted_truncated_count`), and compact OCSF `5020` noise folding.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use serde::{Deserialize, Serialize};
use xdr_proto::pb;
use xdr_spool::Priority;

use crate::config::FilterConfig;
use crate::correlator::{CorrelatedEvent, MAX_LINEAGE_DEPTH, MasterIncident, RegionalCorrelator};

/// Maximum total `(group, signature)` buckets retained by `FleetPrevalenceTracker`.
pub const MAX_PREVALENCE_BUCKETS: usize = 8_192;
/// Maximum distinct `(group, signature)` buckets a single `agent_id` may contribute to simultaneously.
pub const MAX_PREVALENCE_SIGS_PER_AGENT: usize = 512;

/// Operator-defined deterministic scoped suppression rule (still strictly subject to the non-suppression floor).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedSuppressionRule {
    pub id: String,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub class_uid: Option<u32>,
    #[serde(default)]
    pub rule_id: Option<String>,
    #[serde(default)]
    pub target_path_prefix: Option<String>,
}

impl ScopedSuppressionRule {
    pub fn matches(&self, ev: &CorrelatedEvent, group: &str) -> bool {
        if let Some(g) = &self.group
            && g != "*"
            && g != group
        {
            return false;
        }
        if let Some(c) = self.class_uid
            && c != ev.class_uid
        {
            return false;
        }
        if let Some(r) = &self.rule_id
            && r != &ev.rule_id
        {
            return false;
        }
        if let Some(pref) = &self.target_path_prefix
            && !ev.target_path.starts_with(pref)
        {
            return false;
        }
        true
    }
}

/// Returns `true` iff `ev` is an aggregated Sheddable `5020` rollup emitted by a sub-Master.
pub fn is_rollup_event(ev: &CorrelatedEvent) -> bool {
    ev.attributes
        .get("xdr.rollup")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        || ev.event_kind.eq_ignore_ascii_case("rollup")
}

fn effective_action(ev: &CorrelatedEvent) -> &str {
    if !ev.action.trim().is_empty() {
        return ev.action.trim();
    }
    ev.attributes
        .get("enforcement_action")
        .or_else(|| ev.attributes.get("action"))
        .or_else(|| ev.attributes.get("lsm_action"))
        .or_else(|| ev.attributes.get("rasp.action"))
        .map(|s| s.trim())
        .unwrap_or("")
}

fn effective_mode(ev: &CorrelatedEvent) -> &str {
    if !ev.mode.trim().is_empty() {
        return ev.mode.trim();
    }
    ev.attributes
        .get("protection_mode")
        .or_else(|| ev.attributes.get("mode"))
        .or_else(|| ev.attributes.get("lsm_mode"))
        .or_else(|| ev.attributes.get("app_protection_mode"))
        .map(|s| s.trim())
        .unwrap_or("")
}

fn is_blocked_action(action: &str) -> bool {
    matches!(
        action.trim().to_ascii_lowercase().as_str(),
        "block"
            | "override"
            | "sigkill"
            | "deny"
            | "blocked"
            | "block_request"
            | "circuit_isolated"
    )
}

fn is_explicit_blocked_attr(ev: &CorrelatedEvent) -> bool {
    ev.attributes
        .get("lsm_blocked")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        || ev
            .attributes
            .get("rasp.blocked")
            .is_some_and(|v| v.eq_ignore_ascii_case("true"))
        || matches!(
            effective_action(ev).to_ascii_lowercase().as_str(),
            "block_request" | "circuit_isolated"
        )
}

/// Core non-suppression floor excluding routine `Low` events that only carry `timestamp_anomaly`
/// (which stay exempt from suppression but still enter `RegionalHoldBuffer`).
fn is_hard_protected_event(ev: &CorrelatedEvent) -> bool {
    // Cascaded Sheddable 5020 rollups are NEVER promoted to Protected!
    if is_rollup_event(ev) {
        return false;
    }
    if ev.priority == Priority::Critical {
        return true;
    }
    // Asset & software inventory snapshots (5001/5020 non-rollup) and findings/incidents (2004/2005)
    if matches!(ev.class_uid, 5001 | 5020 | 2004 | 2005) {
        return true;
    }
    // Explicit LSM/RASP active block flags are ALWAYS non-suppressible regardless of `mode`
    if is_explicit_blocked_attr(ev) {
        return true;
    }
    // Any enforcing or compatible active block (case-insensitive)
    let mode_lower = effective_mode(ev).to_ascii_lowercase();
    let is_active_mode = matches!(mode_lower.as_str(), "enforcing" | "compatible");
    if is_active_mode && is_blocked_action(effective_action(ev)) {
        return true;
    }
    if ev
        .attributes
        .get("policy_integrity_tampered")
        .or_else(|| ev.attributes.get("policyIntegrityTampered"))
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        return true;
    }
    let kind_lower = ev.event_kind.to_ascii_lowercase();
    let rule_lower = ev.rule_id.to_ascii_lowercase();
    for s in [&kind_lower, &rule_lower] {
        if s.starts_with("xdr.watchdog.")
            || s.starts_with("xdr.master.")
            || s.contains("evasion")
            || s.contains("tamper")
        {
            return true;
        }
    }
    false
}

/// Hard non-suppression floor: events returning `true` MUST NEVER be suppressed by
/// `FleetPrevalence` or scoped rules. Cascaded `xdr.rollup == "true"` events always return `false`.
pub fn is_never_suppressible(ev: &CorrelatedEvent) -> bool {
    if is_rollup_event(ev) {
        return false;
    }
    if is_hard_protected_event(ev) {
        return true;
    }
    ev.timestamp_anomaly
}

struct PrevalenceBucket {
    windows: BTreeMap<u64, HashSet<String>>,
    last_win: u64,
}

/// Multi-window prevalence tracker strictly restricted to `Low` severity or explicit `observe_only` rules,
/// with strict global & per-`agent_id` caps + TTL pruning preventing cardinality OOM.
pub struct FleetPrevalenceTracker {
    window_secs: u64,
    min_hosts: usize,
    ratio: f64,
    required_windows: usize,
    /// `(group, sig_key)` -> bounded window sets
    buckets: HashMap<(String, String), PrevalenceBucket>,
    /// Per-agent FIFO of distinct `(group, sig_key)` buckets this agent contributed to
    sigs_by_agent: HashMap<String, VecDeque<(String, String)>>,
    /// Fast membership check `(agent_id, group, sig_key)` avoiding duplicate FIFO entries
    agent_sig_set: HashSet<(String, String, String)>,
}

impl FleetPrevalenceTracker {
    pub fn new(window_secs: u64, min_hosts: usize, ratio: f64, required_windows: usize) -> Self {
        Self {
            window_secs: window_secs.max(1),
            min_hosts: min_hosts.max(1),
            ratio: ratio.clamp(0.0, 1.0),
            required_windows: required_windows.max(1),
            buckets: HashMap::new(),
            sigs_by_agent: HashMap::new(),
            agent_sig_set: HashSet::new(),
        }
    }

    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    fn evict_one_for_agent(&mut self, agent_id: &str) -> bool {
        loop {
            let next_key = self
                .sigs_by_agent
                .get_mut(agent_id)
                .and_then(VecDeque::pop_front);
            if self
                .sigs_by_agent
                .get(agent_id)
                .is_some_and(VecDeque::is_empty)
            {
                self.sigs_by_agent.remove(agent_id);
            }
            let Some((group, sig)) = next_key else {
                return false;
            };
            self.agent_sig_set
                .remove(&(agent_id.to_string(), group.clone(), sig.clone()));
            let key = (group, sig);
            if let Some(bucket) = self.buckets.get_mut(&key) {
                let mut removed_any = false;
                bucket.windows.retain(|_, agents| {
                    if agents.remove(agent_id) {
                        removed_any = true;
                    }
                    !agents.is_empty()
                });
                if bucket.windows.is_empty() {
                    self.buckets.remove(&key);
                    return true;
                }
                if removed_any {
                    return true;
                }
            }
        }
    }

    fn prune_expired(&mut self, keep_from: u64) {
        let mut removed_keys = Vec::new();
        for (key, bucket) in &mut self.buckets {
            if bucket.last_win < keep_from {
                removed_keys.push(key.clone());
                continue;
            }
            bucket.windows.retain(|&w, _| w >= keep_from);
            if bucket.windows.is_empty() {
                removed_keys.push(key.clone());
            }
        }
        for key in removed_keys {
            if let Some(bucket) = self.buckets.remove(&key) {
                for agents in bucket.windows.values() {
                    for a in agents {
                        self.agent_sig_set
                            .remove(&(a.clone(), key.0.clone(), key.1.clone()));
                    }
                }
            }
        }
        // Lazily drop dead keys from per-agent FIFO queues
        self.sigs_by_agent.retain(|agent, q| {
            q.retain(|k| self.buckets.contains_key(k));
            if q.is_empty() {
                let _ = agent;
                false
            } else {
                true
            }
        });
    }

    /// Observes an event and returns `true` iff it qualifies for multi-window prevalence suppression.
    pub fn observe_and_should_suppress(
        &mut self,
        ev: &CorrelatedEvent,
        group: &str,
        group_size: usize,
    ) -> bool {
        if is_never_suppressible(ev) {
            return false;
        }
        // Strictly limited to Low priority or explicit observe_only rules
        if ev.priority != Priority::Low && !effective_mode(ev).eq_ignore_ascii_case("observe_only")
        {
            return false;
        }

        let ts_secs = (ev.calibrated_ts_ns.max(0) as u64) / 1_000_000_000;
        let win = ts_secs / self.window_secs;
        let keep_from = win.saturating_sub((self.required_windows as u64) + 2);
        let sig = format!(
            "{}|{}|{}|{}",
            ev.class_uid, ev.activity_id, ev.rule_id, ev.target_path
        );
        let key = (group.to_string(), sig);

        let triple = (ev.agent_id.clone(), key.0.clone(), key.1.clone());
        if !self.agent_sig_set.contains(&triple) {
            // 1. Per-agent signature cap first (prevents 1 noisy probe from flooding unique paths!)
            while self
                .sigs_by_agent
                .get(&ev.agent_id)
                .is_some_and(|q| q.len() >= MAX_PREVALENCE_SIGS_PER_AGENT)
            {
                if !self.evict_one_for_agent(&ev.agent_id) {
                    break;
                }
            }
            // 2. Global bucket cap: prune expired first, then evict from heaviest agent
            if !self.buckets.contains_key(&key) && self.buckets.len() >= MAX_PREVALENCE_BUCKETS {
                self.prune_expired(keep_from);
            }
            while !self.buckets.contains_key(&key) && self.buckets.len() >= MAX_PREVALENCE_BUCKETS {
                let heaviest = self
                    .sigs_by_agent
                    .iter()
                    .filter(|(_, q)| !q.is_empty())
                    .max_by_key(|(_, q)| q.len())
                    .map(|(a, _)| a.clone());
                let Some(agent) = heaviest else {
                    break;
                };
                if !self.evict_one_for_agent(&agent) {
                    break;
                }
            }
            self.agent_sig_set.insert(triple);
            self.sigs_by_agent
                .entry(ev.agent_id.clone())
                .or_default()
                .push_back(key.clone());
        }

        let bucket = self.buckets.entry(key).or_insert_with(|| PrevalenceBucket {
            windows: BTreeMap::new(),
            last_win: win,
        });
        bucket.last_win = bucket.last_win.max(win);
        bucket
            .windows
            .entry(win)
            .or_default()
            .insert(ev.agent_id.clone());

        // Retain only recent windows to keep memory strictly bounded
        bucket.windows.retain(|&w, _| w >= keep_from);

        let ratio_hosts = ((group_size as f64) * self.ratio).ceil() as usize;
        let threshold = self.min_hosts.max(ratio_hosts);

        // Require `required_windows` consecutive windows ending at `win` to all meet `threshold`
        for offset in 0..(self.required_windows as u64) {
            let Some(w) = win.checked_sub(offset) else {
                return false;
            };
            let count = bucket.windows.get(&w).map_or(0, HashSet::len);
            if count < threshold {
                return false;
            }
        }
        true
    }
}

/// Held low-value background event awaiting either causal promotion or expiration into an OCSF 5020 rollup.
#[derive(Clone, Debug)]
struct HeldEntry {
    event_id: String,
    agent_id: String,
    hostname: String,
    process_guid: String,
    community_id: String,
    trace_id: String,
    session_uid: String,
    class_uid: u32,
    activity_id: u32,
    rule_id: String,
    calibrated_ts_ns: i64,
    inserted_ms: u64,
    original_event: pb::AgentEvent,
}

/// Result of routing a single event + any newly triggered incidents through `FilterPipeline`.
#[derive(Clone, Debug, Default)]
pub struct FilterDecision {
    /// Protected events that must be sent immediately via Protected northbound tier (`xdr-spool` backed).
    pub protected_events: Vec<pb::AgentEvent>,
    /// Sheddable rollup summaries produced by folding expired unpromoted noise.
    pub sheddable_rollups: Vec<pb::AgentEvent>,
    /// Number of events suppressed by prevalence / scoped rules.
    pub suppressed_count: u64,
    /// Number of events held locally in `RegionalHoldBuffer`.
    pub held_count: u64,
    /// Number of held events promoted by causal subgraph recovery.
    pub promoted_count: u64,
    /// Number of matching held events truncated past `max_promoted_events`.
    pub promoted_truncated_count: usize,
}

/// Per-event routing context passed into [`FilterPipeline::process`].
#[derive(Clone, Copy, Debug)]
pub struct FilterContext<'a> {
    pub group: &'a str,
    pub group_size: usize,
    pub master_node_id: &'a str,
    pub now_ms: u64,
}

/// Complete deterministic edge FP reduction + quota-isolated `RegionalHoldBuffer` pipeline.
pub struct FilterPipeline {
    cfg: FilterConfig,
    prevalence: FleetPrevalenceTracker,
    scoped_rules: Vec<ScopedSuppressionRule>,

    seq: u64,
    held: BTreeMap<u64, HeldEntry>,
    held_by_agent: HashMap<String, VecDeque<u64>>,
    /// Exact live per-agent held count (decremented atomically on `remove_held_seq`).
    held_count_by_agent: HashMap<String, usize>,
    held_by_entity: HashMap<String, Vec<u64>>,
    held_by_community_id: HashMap<String, Vec<u64>>,
    held_by_trace_id: HashMap<String, Vec<u64>>,
    held_by_session_uid: HashMap<String, Vec<u64>>,

    // Counters
    pub total_suppressed: u64,
    pub total_held_inserted: u64,
    pub total_promoted: u64,
    pub total_rolled_up_events: u64,
    pub total_rollups_emitted: u64,
    pub total_evicted_over_quota: u64,
}

impl FilterPipeline {
    pub fn new(cfg: FilterConfig, scoped_rules: Vec<ScopedSuppressionRule>) -> Self {
        let prevalence = FleetPrevalenceTracker::new(
            cfg.prevalence_window_secs,
            cfg.prevalence_min_hosts,
            cfg.prevalence_ratio,
            cfg.prevalence_required_windows,
        );
        Self {
            cfg,
            prevalence,
            scoped_rules,
            seq: 1,
            held: BTreeMap::new(),
            held_by_agent: HashMap::new(),
            held_count_by_agent: HashMap::new(),
            held_by_entity: HashMap::new(),
            held_by_community_id: HashMap::new(),
            held_by_trace_id: HashMap::new(),
            held_by_session_uid: HashMap::new(),
            total_suppressed: 0,
            total_held_inserted: 0,
            total_promoted: 0,
            total_rolled_up_events: 0,
            total_rollups_emitted: 0,
            total_evicted_over_quota: 0,
        }
    }

    pub fn held_len(&self) -> usize {
        self.held.len()
    }

    pub fn held_len_for_agent(&self, agent_id: &str) -> usize {
        self.held_count_by_agent.get(agent_id).copied().unwrap_or(0)
    }

    pub fn prevalence_bucket_len(&self) -> usize {
        self.prevalence.bucket_count()
    }

    /// Evaluates an ingested event plus any synthesized `MasterIncident`s against the FP filter
    /// and `RegionalHoldBuffer`, returning Protected events (including promoted causal subgraphs)
    /// and any Sheddable rollups.
    pub fn process(
        &mut self,
        ev: &CorrelatedEvent,
        incidents: &mut [MasterIncident],
        correlator: &RegionalCorrelator,
        ctx: FilterContext<'_>,
    ) -> FilterDecision {
        let mut decision = FilterDecision::default();

        // 1. Handle any synthesized MasterIncidents first (always Protected + promote causal subgraph!)
        for inc in incidents.iter_mut() {
            let (promoted, truncated) = self.promote_for_incident(inc, correlator);
            inc.promoted_truncated_count = truncated;
            decision.promoted_count += promoted.len() as u64;
            decision.promoted_truncated_count += truncated;
            self.total_promoted += promoted.len() as u64;
            decision.protected_events.extend(promoted);
            decision
                .protected_events
                .push(inc.to_agent_event(ctx.master_node_id));
        }

        // 2. Incoming cascaded 5020 rollups from sub-Masters ALWAYS route to Sheddable (NEVER Protected!)
        if is_rollup_event(ev) {
            decision.sheddable_rollups.push(ev.original_event.clone());
            return decision;
        }

        // 3. Check hard Protected bypass floor (never suppressed AND bypasses RegionalHoldBuffer).
        //    Routine `Low` events that ONLY have `ev.timestamp_anomaly` do NOT bypass RegionalHoldBuffer
        //    (preventing NTP glitches from flooding Protected northbound), though they are never suppressed!
        if is_hard_protected_event(ev) || (ev.timestamp_anomaly && ev.priority != Priority::Low) {
            let triggers_promotion = ev.priority == Priority::Critical
                || matches!(ev.class_uid, 2004 | 2005)
                || is_explicit_blocked_attr(ev)
                || is_blocked_action(effective_action(ev));
            let mut orig = ev.original_event.clone();
            if triggers_promotion {
                let (promoted, truncated) = self.promote_for_event(ev, correlator);
                decision.promoted_count += promoted.len() as u64;
                decision.promoted_truncated_count += truncated;
                self.total_promoted += promoted.len() as u64;
                if truncated > 0 {
                    orig.attributes
                        .insert("xdr.promoted_truncated_count".into(), truncated.to_string());
                }
                decision.protected_events.extend(promoted);
            }
            decision.protected_events.push(orig);
            return decision;
        }

        // 4. Routine Low event with timestamp_anomaly skips suppression (never dropped) and enters HoldBuffer
        if !is_never_suppressible(ev) {
            // Check explicit scoped suppression rules
            if self.scoped_rules.iter().any(|r| r.matches(ev, ctx.group)) {
                self.total_suppressed += 1;
                decision.suppressed_count += 1;
                return decision;
            }

            // Multi-window FleetPrevalence suppression (strictly Low / observe_only)
            if self
                .prevalence
                .observe_and_should_suppress(ev, ctx.group, ctx.group_size)
            {
                self.total_suppressed += 1;
                decision.suppressed_count += 1;
                return decision;
            }
        }

        // 5. Routine Low telemetry enters quota-isolated RegionalHoldBuffer
        if ev.priority == Priority::Low {
            self.insert_held(ev, ctx.now_ms);
            decision.held_count += 1;
            return decision;
        }

        // 6. Non-suppressed Standard telemetry passes straight to Protected northbound
        decision.protected_events.push(ev.original_event.clone());
        decision
    }

    fn insert_held(&mut self, ev: &CorrelatedEvent, now_ms: u64) {
        // Per-agent quota eviction first (based on EXACT live held count!)
        if self.held_len_for_agent(&ev.agent_id) >= self.cfg.hold_per_agent_cap {
            self.evict_oldest_for_agent(&ev.agent_id);
        }
        // Global quota eviction: evict heaviest LIVE producer first!
        while self.held.len() >= self.cfg.hold_global_cap {
            let heaviest = self
                .held_count_by_agent
                .iter()
                .filter(|(_, c)| **c > 0)
                .max_by_key(|(_, c)| **c)
                .map(|(a, _)| a.clone());
            let Some(agent) = heaviest else {
                break;
            };
            self.evict_oldest_for_agent(&agent);
        }

        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        let eff_cid = if !ev.nat_community_id.is_empty() {
            ev.nat_community_id.clone()
        } else {
            ev.community_id.clone()
        };

        let entry = HeldEntry {
            event_id: ev.event_id.clone(),
            agent_id: ev.agent_id.clone(),
            hostname: ev.hostname.clone(),
            process_guid: ev.process_guid.clone(),
            community_id: eff_cid.clone(),
            trace_id: ev.trace_id.clone(),
            session_uid: ev.session_uid.clone(),
            class_uid: ev.class_uid,
            activity_id: ev.activity_id,
            rule_id: ev.rule_id.clone(),
            calibrated_ts_ns: ev.calibrated_ts_ns,
            inserted_ms: now_ms,
            original_event: ev.original_event.clone(),
        };

        self.held.insert(seq, entry);
        self.held_by_agent
            .entry(ev.agent_id.clone())
            .or_default()
            .push_back(seq);
        *self
            .held_count_by_agent
            .entry(ev.agent_id.clone())
            .or_insert(0) += 1;
        if !ev.process_guid.is_empty() {
            let ent = format!("process:{}:{}", ev.agent_id, ev.process_guid);
            self.held_by_entity.entry(ent).or_default().push(seq);
        }
        if !eff_cid.is_empty() {
            self.held_by_community_id
                .entry(eff_cid)
                .or_default()
                .push(seq);
        }
        if !ev.trace_id.is_empty() {
            self.held_by_trace_id
                .entry(ev.trace_id.clone())
                .or_default()
                .push(seq);
        }
        if !ev.session_uid.is_empty() {
            self.held_by_session_uid
                .entry(ev.session_uid.clone())
                .or_default()
                .push(seq);
        }
        self.total_held_inserted += 1;
    }

    fn evict_oldest_for_agent(&mut self, agent_id: &str) {
        loop {
            let next_seq = self
                .held_by_agent
                .get_mut(agent_id)
                .and_then(VecDeque::pop_front);
            if self
                .held_by_agent
                .get(agent_id)
                .is_some_and(VecDeque::is_empty)
            {
                self.held_by_agent.remove(agent_id);
            }
            let Some(seq) = next_seq else {
                self.held_count_by_agent.remove(agent_id);
                break;
            };
            if self.remove_held_seq(seq).is_some() {
                self.total_evicted_over_quota += 1;
                break;
            }
        }
    }

    fn remove_held_seq(&mut self, seq: u64) -> Option<HeldEntry> {
        let entry = self.held.remove(&seq)?;
        if let Some(c) = self.held_count_by_agent.get_mut(&entry.agent_id) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.held_count_by_agent.remove(&entry.agent_id);
            }
        }
        if !entry.process_guid.is_empty() {
            let ent = format!("process:{}:{}", entry.agent_id, entry.process_guid);
            if let Some(v) = self.held_by_entity.get_mut(&ent) {
                v.retain(|&s| s != seq);
                if v.is_empty() {
                    self.held_by_entity.remove(&ent);
                }
            }
        }
        if !entry.community_id.is_empty()
            && let Some(v) = self.held_by_community_id.get_mut(&entry.community_id)
        {
            v.retain(|&s| s != seq);
            if v.is_empty() {
                self.held_by_community_id.remove(&entry.community_id);
            }
        }
        if !entry.trace_id.is_empty()
            && let Some(v) = self.held_by_trace_id.get_mut(&entry.trace_id)
        {
            v.retain(|&s| s != seq);
            if v.is_empty() {
                self.held_by_trace_id.remove(&entry.trace_id);
            }
        }
        if !entry.session_uid.is_empty()
            && let Some(v) = self.held_by_session_uid.get_mut(&entry.session_uid)
        {
            v.retain(|&s| s != seq);
            if v.is_empty() {
                self.held_by_session_uid.remove(&entry.session_uid);
            }
        }
        Some(entry)
    }

    /// Cycle-safe causal subgraph promotion starting from a triggering `CorrelatedEvent`.
    /// Enforces `visited` cycle guard, max 16 hops, and `max_promoted_events = 256` cap.
    pub fn promote_for_event(
        &mut self,
        seed: &CorrelatedEvent,
        correlator: &RegionalCorrelator,
    ) -> (Vec<pb::AgentEvent>, usize) {
        let mut seed_entities = Vec::new();
        if !seed.process_guid.is_empty() {
            seed_entities.push((seed.agent_id.clone(), seed.process_guid.clone()));
        }
        let mut seed_cids = Vec::new();
        if !seed.nat_community_id.is_empty() {
            seed_cids.push(seed.nat_community_id.clone());
        } else if !seed.community_id.is_empty() {
            seed_cids.push(seed.community_id.clone());
        }
        let mut seed_traces = Vec::new();
        if !seed.trace_id.is_empty() {
            seed_traces.push(seed.trace_id.clone());
        }
        let mut seed_sessions = Vec::new();
        if !seed.session_uid.is_empty() {
            seed_sessions.push(seed.session_uid.clone());
        }
        self.promote_subgraph(
            &seed_entities,
            &seed_cids,
            &seed_traces,
            &seed_sessions,
            correlator,
        )
    }

    /// Cycle-safe causal subgraph promotion starting from a synthesized `MasterIncident`.
    pub fn promote_for_incident(
        &mut self,
        inc: &MasterIncident,
        correlator: &RegionalCorrelator,
    ) -> (Vec<pb::AgentEvent>, usize) {
        let mut seed_entities = Vec::new();
        for eid in &inc.edge_ids {
            if let Some(edge) = correlator.edge_store().get(eid) {
                for ent in [&edge.src_entity, &edge.dst_entity] {
                    if let Some((agent, guid)) = parse_process_entity(ent) {
                        seed_entities.push((agent, guid));
                    }
                }
            }
        }
        self.promote_subgraph(
            &seed_entities,
            &inc.community_ids,
            &inc.trace_ids,
            &inc.session_uids,
            correlator,
        )
    }

    fn promote_subgraph(
        &mut self,
        seed_processes: &[(String, String)],
        seed_cids: &[String],
        seed_traces: &[String],
        seed_sessions: &[String],
        correlator: &RegionalCorrelator,
    ) -> (Vec<pb::AgentEvent>, usize) {
        // Cycle-safe BFS across lineage ancestors + CausalEdgeStore up to MAX_LINEAGE_DEPTH (16) hops
        let mut visited_entities: HashSet<String> = HashSet::new();
        let mut frontier: VecDeque<(String, usize)> = VecDeque::new();
        let mut cids: HashSet<String> = seed_cids.iter().cloned().collect();
        let mut traces: HashSet<String> = seed_traces.iter().cloned().collect();
        let mut sessions: HashSet<String> = seed_sessions.iter().cloned().collect();

        for (agent, guid) in seed_processes {
            let ent = format!("process:{agent}:{guid}");
            if visited_entities.insert(ent.clone()) {
                frontier.push_back((ent, 0));
            }
            for anc in correlator.ancestors_of(agent, guid, MAX_LINEAGE_DEPTH) {
                let anc_ent = format!("process:{agent}:{anc}");
                if visited_entities.insert(anc_ent.clone()) {
                    frontier.push_back((anc_ent, 1));
                }
            }
        }

        // Expand via community_id / trace_id / session_uid edges as well
        for cid in seed_cids {
            for edge in correlator.edge_store().edges_by_community_id(cid) {
                for ent in [&edge.src_entity, &edge.dst_entity] {
                    if visited_entities.insert(ent.clone()) {
                        frontier.push_back((ent.clone(), 0));
                    }
                }
            }
        }
        for tid in seed_traces {
            for edge in correlator.edge_store().edges_by_trace_id(tid) {
                for ent in [&edge.src_entity, &edge.dst_entity] {
                    if visited_entities.insert(ent.clone()) {
                        frontier.push_back((ent.clone(), 0));
                    }
                }
            }
        }
        for sid in seed_sessions {
            for edge in correlator.edge_store().edges_by_session_uid(sid) {
                for ent in [&edge.src_entity, &edge.dst_entity] {
                    if visited_entities.insert(ent.clone()) {
                        frontier.push_back((ent.clone(), 0));
                    }
                }
            }
        }

        while let Some((entity, depth)) = frontier.pop_front() {
            if depth >= MAX_LINEAGE_DEPTH {
                continue;
            }
            if let Some((agent, guid)) = parse_process_entity(&entity) {
                for anc in correlator.ancestors_of(&agent, &guid, MAX_LINEAGE_DEPTH - depth) {
                    let anc_ent = format!("process:{agent}:{anc}");
                    if visited_entities.insert(anc_ent.clone()) {
                        frontier.push_back((anc_ent, depth + 1));
                    }
                }
            }
            for edge in correlator
                .edge_store()
                .incoming_edges(&entity)
                .into_iter()
                .chain(correlator.edge_store().outgoing_edges(&entity))
            {
                if !edge.community_id.is_empty() {
                    cids.insert(edge.community_id.clone());
                }
                if !edge.trace_id.is_empty() {
                    traces.insert(edge.trace_id.clone());
                }
                if !edge.session_uid.is_empty() {
                    sessions.insert(edge.session_uid.clone());
                }
                for neighbor in [&edge.src_entity, &edge.dst_entity] {
                    if visited_entities.insert(neighbor.clone()) {
                        frontier.push_back((neighbor.clone(), depth + 1));
                    }
                }
            }
        }

        // Gather all matching held sequence numbers deterministically
        let mut candidate_seqs: Vec<u64> = Vec::new();
        let mut seen_seq: HashSet<u64> = HashSet::new();
        for ent in &visited_entities {
            if let Some(seqs) = self.held_by_entity.get(ent) {
                for &s in seqs {
                    if seen_seq.insert(s) {
                        candidate_seqs.push(s);
                    }
                }
            }
        }
        for cid in &cids {
            if let Some(seqs) = self.held_by_community_id.get(cid) {
                for &s in seqs {
                    if seen_seq.insert(s) {
                        candidate_seqs.push(s);
                    }
                }
            }
        }
        for tid in &traces {
            if let Some(seqs) = self.held_by_trace_id.get(tid) {
                for &s in seqs {
                    if seen_seq.insert(s) {
                        candidate_seqs.push(s);
                    }
                }
            }
        }
        for sid in &sessions {
            if let Some(seqs) = self.held_by_session_uid.get(sid) {
                for &s in seqs {
                    if seen_seq.insert(s) {
                        candidate_seqs.push(s);
                    }
                }
            }
        }
        candidate_seqs.sort_unstable();

        let cap = self.cfg.max_promoted_events;
        let truncated = candidate_seqs.len().saturating_sub(cap);
        let mut promoted = Vec::with_capacity(candidate_seqs.len().min(cap));
        for seq in candidate_seqs.into_iter().take(cap) {
            if let Some(mut entry) = self.remove_held_seq(seq) {
                entry
                    .original_event
                    .attributes
                    .insert("xdr.promoted".into(), "true".into());
                // REV-H23: Elevate promoted causal subgraph events to Critical priority so
                // `xdr-spool` preserves them inside its 15% Critical reserve!
                entry.original_event.priority = pb::EventPriority::Critical as i32;
                promoted.push(entry.original_event);
            }
        }
        (promoted, truncated)
    }

    /// Folds expired unpromoted background events into compact OCSF `5020` rollup summaries
    /// (`>= 90%` volume reduction) destined for the Sheddable northbound tier.
    pub fn flush_expired_rollups(
        &mut self,
        now_ms: u64,
        master_node_id: &str,
    ) -> Vec<pb::AgentEvent> {
        let ttl_ms = self.cfg.hold_ttl_secs.saturating_mul(1000);
        let expired_seqs: Vec<u64> = self
            .held
            .iter()
            .filter(|(_, e)| now_ms.saturating_sub(e.inserted_ms) >= ttl_ms)
            .map(|(&seq, _)| seq)
            .collect();
        if expired_seqs.is_empty() {
            return Vec::new();
        }

        // Group by (agent_id, class_uid, activity_id, rule_id)
        #[derive(Default)]
        struct RollupAcc {
            count: u64,
            first_ts_ns: i64,
            last_ts_ns: i64,
            hostname: String,
            sample_event_ids: Vec<String>,
        }
        let mut groups: BTreeMap<(String, u32, u32, String), RollupAcc> = BTreeMap::new();
        for seq in expired_seqs {
            let Some(entry) = self.remove_held_seq(seq) else {
                continue;
            };
            self.total_rolled_up_events += 1;
            let key = (
                entry.agent_id,
                entry.class_uid,
                entry.activity_id,
                entry.rule_id,
            );
            let acc = groups.entry(key).or_default();
            if acc.hostname.is_empty() && !entry.hostname.is_empty() {
                acc.hostname = entry.hostname;
            }
            if acc.count == 0 || entry.calibrated_ts_ns < acc.first_ts_ns {
                acc.first_ts_ns = entry.calibrated_ts_ns;
            }
            if entry.calibrated_ts_ns > acc.last_ts_ns {
                acc.last_ts_ns = entry.calibrated_ts_ns;
            }
            if acc.sample_event_ids.len() < 4 {
                acc.sample_event_ids.push(entry.event_id);
            }
            acc.count += 1;
        }

        // Clean drained agent queues lazily
        self.held_by_agent.retain(|_, q| {
            q.retain(|seq| self.held.contains_key(seq));
            !q.is_empty()
        });

        let mut rollups = Vec::with_capacity(groups.len());
        for ((agent_id, class_uid, activity_id, rule_id), acc) in groups {
            let mut attrs = HashMap::new();
            attrs.insert("xdr.rollup".into(), "true".into());
            attrs.insert("xdr.event_kind".into(), "rollup".into());
            attrs.insert("xdr.origin_agent_id".into(), agent_id.clone());
            if !acc.hostname.is_empty() {
                attrs.insert("xdr.origin_hostname".into(), acc.hostname.clone());
            }
            attrs.insert("xdr.rollup.count".into(), acc.count.to_string());
            attrs.insert("xdr.rollup.source_class_uid".into(), class_uid.to_string());
            attrs.insert("xdr.master_node_id".into(), master_node_id.to_string());
            if !rule_id.is_empty() {
                attrs.insert("rule_id".into(), rule_id.clone());
            }
            let raw = serde_json::json!({
                "class_uid": 5020,
                "activity_id": 2,
                "rollup": true,
                "source_class_uid": class_uid,
                "source_activity_id": activity_id,
                "rule_id": rule_id,
                "rollup_count": acc.count,
                "first_ts_ns": acc.first_ts_ns,
                "last_ts_ns": acc.last_ts_ns,
                "sample_event_ids": acc.sample_event_ids,
            });
            rollups.push(pb::AgentEvent {
                agent_id,
                ts_unix_ns: acc.last_ts_ns,
                class_uid: 5020,
                activity_id: 2,
                priority: pb::EventPriority::Low as i32,
                raw_json: raw.to_string(),
                attributes: attrs,
                ..Default::default()
            });
        }
        self.total_rollups_emitted += rollups.len() as u64;
        rollups
    }
}

fn parse_process_entity(ent: &str) -> Option<(String, String)> {
    let rest = ent.strip_prefix("process:")?;
    let (agent, guid) = rest.split_once(':')?;
    Some((agent.to_string(), guid.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conduits::tls_util::PeerIdentity;
    use crate::config::CorrelatorConfig;
    use crate::fleet::{FleetRegistry, RegistrationInput};

    fn low_ev(
        agent: &str,
        ts_ns: i64,
        guid: &str,
        parent: &str,
        class_uid: u32,
    ) -> CorrelatedEvent {
        CorrelatedEvent {
            event_id: uuid::Uuid::new_v4().to_string(),
            agent_id: agent.into(),
            hostname: agent.into(),
            probe_layer: pb::ProbeLayer::Host,
            class_uid,
            activity_id: 1,
            priority: Priority::Low,
            raw_ts_ns: ts_ns,
            calibrated_ts_ns: ts_ns,
            arrival_ts_ns: ts_ns,
            timestamp_anomaly: false,
            process_guid: guid.into(),
            parent_process_guid: parent.into(),
            username: "app".into(),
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
            original_event: pb::AgentEvent {
                agent_id: agent.into(),
                ts_unix_ns: ts_ns,
                class_uid,
                activity_id: 1,
                priority: pb::EventPriority::Low as i32,
                process_guid: guid.into(),
                parent_process_guid: parent.into(),
                raw_json: "{}".into(),
                ..Default::default()
            },
        }
    }

    #[test]
    fn achieves_over_90_pct_noise_reduction_promotes_ancestors_and_survives_cyclic_lineage() {
        let dir = std::env::temp_dir().join(format!("xdr-fp-{}", uuid::Uuid::new_v4()));
        let mut corr = RegionalCorrelator::open(&dir, CorrelatorConfig::default()).unwrap();
        let mut fleet = FleetRegistry::new(4, 1800, 3600);
        let now_ms = 1_700_000_000_000u64;
        for i in 1..=6 {
            let id = format!("h-{i}");
            fleet
                .register(
                    &PeerIdentity::plaintext(format!("10.0.0.{i}:50000").parse().unwrap()),
                    RegistrationInput {
                        requested_agent_id: Some(id.clone()),
                        hostname: id,
                        ..Default::default()
                    },
                    now_ms,
                )
                .unwrap();
        }

        let cfg = FilterConfig {
            hold_ttl_secs: 10,
            prevalence_min_hosts: 999, // test pure hold+rollup + promotion
            ..Default::default()
        };
        let mut pipe = FilterPipeline::new(cfg, Vec::new());

        let t0 = 1_700_000_000_000_000_000i64;
        let ctx = FilterContext {
            group: "default",
            group_size: 6,
            master_node_id: "m1",
            now_ms,
        };
        // 1,000 routine Low events across 6 hosts
        for i in 0..1000 {
            let host = format!("h-{}", (i % 6) + 1);
            let ev = low_ev(
                &host,
                t0 + (i as i64) * 1000,
                &format!("bg-{i}"),
                "init",
                4001,
            );
            let d = pipe.process(&ev, &mut [], &corr, ctx);
            assert!(d.protected_events.is_empty());
        }

        // Cyclic parent pointers dirty data: cyc-a <-> cyc-b, plus real ancestor chain p0 -> p1 -> p2
        let cyc_a = low_ev("h-1", t0 + 2_000_000, "cyc-a", "cyc-b", 4001);
        let cyc_b = low_ev("h-1", t0 + 2_001_000, "cyc-b", "cyc-a", 4001);
        corr.ingest(&cyc_a, &fleet);
        corr.ingest(&cyc_b, &fleet);
        pipe.process(&cyc_a, &mut [], &corr, ctx);
        pipe.process(&cyc_b, &mut [], &corr, ctx);

        // Critical event on cyc-a MUST terminate safely (no infinite loop!) and promote cyc-a & cyc-b
        let mut crit = low_ev("h-1", t0 + 3_000_000, "cyc-a", "cyc-b", 1007);
        crit.priority = Priority::Critical;
        crit.original_event.priority = pb::EventPriority::Critical as i32;
        let dec = pipe.process(&crit, &mut [], &corr, ctx);
        assert_eq!(dec.promoted_count, 2);
        assert_eq!(dec.protected_events.len(), 3); // 2 promoted + 1 critical

        // 5001 asset snapshot bypasses hold buffer immediately
        let snap = low_ev("h-2", t0 + 4_000_000, "snap", "", 5001);
        let snap_dec = pipe.process(&snap, &mut [], &corr, ctx);
        assert_eq!(snap_dec.protected_events.len(), 1);

        // Expire held background events -> compact rollups (6 rollups vs 1,000 events = 99.4% reduction!)
        let rollups = pipe.flush_expired_rollups(now_ms + 20_000, "m1");
        assert_eq!(rollups.len(), 6);
        assert!(
            rollups.len() * 10 <= 1000,
            "expected >= 90% volume reduction"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prevalence_suppresses_only_low_across_multi_windows_never_critical_or_enforcing_block() {
        let dir = std::env::temp_dir().join(format!("xdr-prev-{}", uuid::Uuid::new_v4()));
        let corr = RegionalCorrelator::open(&dir, CorrelatorConfig::default()).unwrap();
        let cfg = FilterConfig {
            prevalence_window_secs: 60,
            prevalence_min_hosts: 3,
            prevalence_ratio: 0.5,
            prevalence_required_windows: 2,
            ..Default::default()
        };
        let mut pipe = FilterPipeline::new(cfg, Vec::new());

        let t0 = 1_700_000_040_000_000_000i64; // window W
        let t1 = t0 + 60_000_000_000; // window W + 1
        let ctx1 = FilterContext {
            group: "grp",
            group_size: 4,
            master_node_id: "m1",
            now_ms: 1000,
        };
        let ctx2 = FilterContext {
            group: "grp",
            group_size: 4,
            master_node_id: "m1",
            now_ms: 2000,
        };
        // Window W: 3 distinct hosts emit same Low observe_only rule -> NOT suppressed yet (only 1 window)
        for i in 1..=3 {
            let mut ev = low_ev(&format!("h-{i}"), t0, "p", "", 4001);
            ev.rule_id = "obs.noisy".into();
            ev.mode = "observe_only".into();
            let d = pipe.process(&ev, &mut [], &corr, ctx1);
            assert_eq!(d.suppressed_count, 0);
        }
        // Window W + 1: 3rd distinct host completes 2nd consecutive window -> suppressed!
        let mut suppressed_in_w2 = 0;
        for i in 1..=3 {
            let mut ev = low_ev(&format!("h-{i}"), t1, "p", "", 4001);
            ev.rule_id = "obs.noisy".into();
            ev.mode = "observe_only".into();
            let d = pipe.process(&ev, &mut [], &corr, ctx2);
            suppressed_in_w2 += d.suppressed_count;
        }
        assert!(suppressed_in_w2 >= 1);

        // Enforcing block on the exact same rule_id is NEVER suppressed, and promotes same-process held context!
        let mut block = low_ev("h-1", t1, "p", "", 4001);
        block.rule_id = "obs.noisy".into();
        block.mode = "enforcing".into();
        block.action = "override".into();
        let d_block = pipe.process(&block, &mut [], &corr, ctx2);
        assert_eq!(d_block.suppressed_count, 0);
        assert!(!d_block.protected_events.is_empty());
        assert_eq!(d_block.promoted_count, 2);

        // Promotion hard cap (256) with promoted_truncated_count tracking
        let cfg_cap = FilterConfig {
            hold_global_cap: 1024,
            hold_per_agent_cap: 512,
            max_promoted_events: 256,
            prevalence_min_hosts: 999,
            ..Default::default()
        };
        let mut pipe_cap = FilterPipeline::new(cfg_cap, Vec::new());
        for i in 0..300 {
            let ev = low_ev("h-cap", t0 + i * 1000, "busy-proc", "init", 4001);
            pipe_cap.process(&ev, &mut [], &corr, ctx1);
        }
        let mut crit_cap = low_ev("h-cap", t0 + 999_000, "busy-proc", "init", 1007);
        crit_cap.priority = Priority::Critical;
        crit_cap.original_event.priority = pb::EventPriority::Critical as i32;
        let dec_cap = pipe_cap.process(&crit_cap, &mut [], &corr, ctx1);
        assert_eq!(dec_cap.promoted_count, 256);
        assert_eq!(dec_cap.promoted_truncated_count, 44);
        // Verify xdr.promoted_truncated_count is attached onto ev.original_event!
        let trigger_ev = dec_cap.protected_events.last().unwrap();
        assert_eq!(
            trigger_ev
                .attributes
                .get("xdr.promoted_truncated_count")
                .map(String::as_str),
            Some("44")
        );
        // Verify exact live held count for h-cap dropped from 300 -> 44 after promoting 256!
        assert_eq!(pipe_cap.held_len_for_agent("h-cap"), 44);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cascaded_rollups_route_to_sheddable_blocked_attrs_promote_and_prevalence_is_bounded() {
        let dir = std::env::temp_dir().join(format!("xdr-fp-adv-{}", uuid::Uuid::new_v4()));
        let corr = RegionalCorrelator::open(&dir, CorrelatorConfig::default()).unwrap();
        let mut pipe = FilterPipeline::new(FilterConfig::default(), Vec::new());
        let t0 = 1_700_000_000_000_000_000i64;
        let ctx = FilterContext {
            group: "default",
            group_size: 4,
            master_node_id: "parent-m",
            now_ms: 1000,
        };

        // 1. Incoming cascaded 5020 rollup MUST NOT be protected -> routes strictly to sheddable_rollups!
        let mut cascaded_rollup = low_ev("leaf-1", t0, "p", "", 5020);
        cascaded_rollup
            .attributes
            .insert("xdr.rollup".into(), "true".into());
        assert!(!is_never_suppressible(&cascaded_rollup));
        let d_roll = pipe.process(&cascaded_rollup, &mut [], &corr, ctx);
        assert!(d_roll.protected_events.is_empty());
        assert_eq!(d_roll.sheddable_rollups.len(), 1);

        // 2. Routine Low event with timestamp_anomaly enters HoldBuffer (does NOT flood Protected!)
        let mut low_anom = low_ev("leaf-1", t0 + 1000, "proc-x", "", 4001);
        low_anom.timestamp_anomaly = true;
        let d_anom = pipe.process(&low_anom, &mut [], &corr, ctx);
        assert!(d_anom.protected_events.is_empty());
        assert_eq!(d_anom.held_count, 1);
        assert_eq!(pipe.held_len_for_agent("leaf-1"), 1);

        // 3. lsm_blocked="true" without mode set is unconditionally non-suppressible AND promotes proc-x!
        let mut lsm_blk = low_ev("leaf-1", t0 + 2000, "proc-x", "", 1007);
        lsm_blk
            .attributes
            .insert("lsm_blocked".into(), "true".into());
        assert!(is_never_suppressible(&lsm_blk));
        let d_lsm = pipe.process(&lsm_blk, &mut [], &corr, ctx);
        assert_eq!(d_lsm.promoted_count, 1);
        assert_eq!(d_lsm.protected_events.len(), 2);
        assert_eq!(pipe.held_len_for_agent("leaf-1"), 0);

        // 4. rasp.blocked="true" and uppercase ENFORCING/BLOCK are also unconditionally non-suppressible
        let mut rasp_blk = low_ev("leaf-2", t0 + 3000, "app-1", "", 6002);
        rasp_blk
            .attributes
            .insert("rasp.blocked".into(), "TRUE".into());
        assert!(is_never_suppressible(&rasp_blk));
        let mut upper_blk = low_ev("leaf-2", t0 + 4000, "app-2", "", 1007);
        upper_blk.mode = "ENFORCING".into();
        upper_blk.action = "BLOCK".into();
        assert!(is_never_suppressible(&upper_blk));

        // 5. 1 noisy probe with 5,000 unique target_paths MUST stay strictly bounded in prevalence tracker!
        for i in 0..5_000 {
            let mut noisy = low_ev(
                "noisy-host",
                t0 + (i as i64) * 1000,
                &format!("p-{i}"),
                "",
                1001,
            );
            noisy.target_path = format!("/tmp/random-path-{i}");
            let _ = pipe.process(&noisy, &mut [], &corr, ctx);
        }
        assert!(
            pipe.prevalence_bucket_len() <= MAX_PREVALENCE_SIGS_PER_AGENT,
            "prevalence buckets exceeded per-agent bound: {}",
            pipe.prevalence_bucket_len()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn promoted_events_elevate_to_critical_recognizes_rasp_actions_and_preserves_origin_hostname() {
        let dir = std::env::temp_dir().join(format!("xdr-fp-h23-{}", uuid::Uuid::new_v4()));
        let mut corr = RegionalCorrelator::open(&dir, CorrelatorConfig::default()).unwrap();
        let fleet = FleetRegistry::new(4, 1800, 3600);
        let cfg = FilterConfig {
            hold_ttl_secs: 5,
            prevalence_min_hosts: 999,
            ..Default::default()
        };
        let mut pipe = FilterPipeline::new(cfg, Vec::new());
        let t0 = 1_700_000_000_000_000_000i64;
        let ctx = FilterContext {
            group: "default",
            group_size: 4,
            master_node_id: "m1",
            now_ms: 1000,
        };

        // Hold a Low ancestor event with a distinct leaf hostname
        let mut anc = low_ev("leaf-1", t0, "proc-parent", "init", 4001);
        anc.hostname = "app-host-prod-9".into();
        corr.ingest(&anc, &fleet);
        let d_hold = pipe.process(&anc, &mut [], &corr, ctx);
        assert!(d_hold.protected_events.is_empty());

        // Triggering child event with REV-M01 enforcement_action = "block_request" (Low priority!)
        // must be non-suppressible AND promote ancestor with priority elevated to Critical!
        let mut child = low_ev("leaf-1", t0 + 1000, "proc-child", "proc-parent", 6002);
        child.action = "block_request".into();
        child.mode = "compatible".into();
        corr.ingest(&child, &fleet);
        assert!(is_never_suppressible(&child));

        let dec = pipe.process(&child, &mut [], &corr, ctx);
        assert_eq!(dec.promoted_count, 1);
        let promoted = &dec.protected_events[0];
        assert_eq!(
            promoted.attributes.get("xdr.promoted").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            promoted.priority,
            pb::EventPriority::Critical as i32,
            "promoted causal subgraph event MUST be elevated to EventPriority::Critical"
        );

        // Hold another Low event and flush expired rollup -> xdr.origin_hostname propagated!
        let mut bg = low_ev("leaf-2", t0 + 2000, "bg-proc", "init", 4001);
        bg.hostname = "leaf-hostname-42".into();
        pipe.process(&bg, &mut [], &corr, ctx);
        let rollups = pipe.flush_expired_rollups(20_000, "m1");
        assert_eq!(rollups.len(), 1);
        assert_eq!(
            rollups[0]
                .attributes
                .get("xdr.origin_hostname")
                .map(String::as_str),
            Some("leaf-hostname-42")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
