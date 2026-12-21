//! Zero-Key cryptographic pre-flight verification, Tier 1 policy compiler validation,
//! forward-monotonic rollback enforcement, staged ring rollouts (`Canary -> Ring1 -> Ring2 -> Global`),
//! baseline-delta health circuit breaker, and atomic `Halted` persistence.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use xdr_proto::dsse::{
    self, DsseDoc, PAYLOAD_TYPE_OPENC2_COMMAND, PAYLOAD_TYPE_POLICY_BUNDLE,
    PAYLOAD_TYPE_TRUST_ROTATION,
};
use xdr_proto::openc2::{
    OpenC2Action, OpenC2CommandEnvelope, OpenC2Receipt, OpenC2ReceiptStatus, OpenC2Target,
};
use xdr_proto::pb;
use xdr_proto::trust::{
    OpenedOpenC2, POLICY_KIND_AGENT_CONFIG, POLICY_KIND_APP, POLICY_KIND_LSM, POLICY_KIND_NETWORK,
    PolicyBundlePayload, PolicyScope, TrustRotationSummary, TrustState, parse_policy_scope,
};

use crate::cascade::CascadeManager;
use crate::conduits::tls_util::{unix_now_ms, unix_now_secs, write_atomic};
use crate::fleet::{FleetRegistry, ProbeHealthState};

/// Standard protected `xdr-agent` deployment paths passed into `xdr-lsm-policy` anti-self-lockout compiler.
pub const STANDARD_PROTECTED_AGENT_EXES: &[&str] = &[
    "/usr/local/bin/xdr-agent",
    "/usr/bin/xdr-agent",
    "/opt/xdr/bin/xdr-agent",
];

/// Hard cap on retained `dispatched_commands` entries (`REV-M13`).
pub const MAX_DISPATCHED_COMMANDS: usize = 4_096;

/// Hard cap on retained terminal (`Completed` / `Halted`) rollout records (`REV-M13`).
pub const MAX_TERMINAL_ROLLOUTS: usize = 256;

/// Hard cap on distinct agent keys retained in `PersistedRolloutStore::agent_bundles` (`R1-MED-01`).
pub const MAX_SCOPED_AGENT_BUNDLES: usize = 4_096;

/// Hard cap on distinct service keys retained in `PersistedRolloutStore::service_bundles` (`R1-MED-01`).
pub const MAX_SCOPED_SERVICE_BUNDLES: usize = 1_024;

/// Hard cap on distinct group keys retained in `PersistedRolloutStore::group_bundles` (`R1-MED-01`).
pub const MAX_SCOPED_GROUP_BUNDLES: usize = 1_024;

/// Hard cap on total `(canonical_scope, policy_kind)` tombstone entries retained in
/// `PersistedRolloutStore::cleared_scopes` (`R2A-HIGH-03`).
pub const MAX_CLEARED_SCOPE_TOMBSTONES: usize = 4_096;

/// Hard cap on per-agent isolation command watermarks retained in
/// `PersistedRolloutStore::last_isolation_cmd_order`.
pub const MAX_ISOLATION_CMD_WATERMARKS: usize = 8_192;

/// Stage of a phased cluster rollout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutRing {
    Canary,
    Ring1,
    Ring2,
    Global,
}

impl RolloutRing {
    pub fn next(self) -> Option<Self> {
        match self {
            Self::Canary => Some(Self::Ring1),
            Self::Ring1 => Some(Self::Ring2),
            Self::Ring2 => Some(Self::Global),
            Self::Global => None,
        }
    }
}

/// Persisted lifecycle state of a rollout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RolloutState {
    InProgress {
        current_ring: RolloutRing,
    },
    /// Paused because `> 25%` of active ring probes are `BehindBrokenMaster` (NOT a false `Halted` rollback!).
    PausedAwaitingQuorum {
        current_ring: RolloutRing,
        uncertain_probes: usize,
        ring_size: usize,
    },
    /// Circuit-breaker tripped; atomically persisted to disk and NEVER auto-resumed across restarts.
    Halted {
        tripped_ring: RolloutRing,
        reason: String,
        halted_at_ms: u64,
        rollback_dispatched: bool,
    },
    Completed {
        completed_at_ms: u64,
    },
}

/// Circuit-breaker thresholds for staged rollout evaluation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CircuitBreakerPolicy {
    /// Minimum absolute count of NEWLY degraded/tampered/silent authenticated probes in the active ring.
    #[serde(default = "default_min_degraded_count")]
    pub min_degraded_count: usize,
    /// Minimum ratio of NEWLY degraded probes relative to baseline-healthy eligible probes (`0.0..=1.0`).
    #[serde(default = "default_max_degraded_ratio")]
    pub max_degraded_ratio: f64,
    /// Optional explicit ring assignments (`Canary`, `Ring1`, `Ring2`, `Global`).
    #[serde(default)]
    pub ring_targets: BTreeMap<RolloutRing, Vec<String>>,
    /// Optional target group filter (`"*"` or specific group name).
    #[serde(default = "default_group_wildcard")]
    pub target_group: String,
    /// Bake window in seconds before automatically advancing to next ring once healthy.
    #[serde(default = "default_bake_secs")]
    pub bake_secs: u64,
}

fn default_min_degraded_count() -> usize {
    2
}
fn default_max_degraded_ratio() -> f64 {
    0.10
}
fn default_group_wildcard() -> String {
    "*".to_string()
}
fn default_bake_secs() -> u64 {
    60
}

impl Default for CircuitBreakerPolicy {
    fn default() -> Self {
        Self {
            min_degraded_count: default_min_degraded_count(),
            max_degraded_ratio: default_max_degraded_ratio(),
            ring_targets: BTreeMap::new(),
            target_group: default_group_wildcard(),
            bake_secs: default_bake_secs(),
        }
    }
}

impl CircuitBreakerPolicy {
    /// Validates fail-closed circuit-breaker thresholds (`min_degraded_count >= 1`,
    /// `0.0 < max_degraded_ratio <= 1.0`, finite / non-NaN).
    pub fn validate(&self) -> Result<(), String> {
        if self.min_degraded_count < 1 {
            return Err("circuit_breaker.min_degraded_count must be >= 1".into());
        }
        if !self.max_degraded_ratio.is_finite()
            || self.max_degraded_ratio <= 0.0
            || self.max_degraded_ratio > 1.0
        {
            return Err(format!(
                "circuit_breaker.max_degraded_ratio ({}) must be finite and in (0.0, 1.0]",
                self.max_degraded_ratio
            ));
        }
        Ok(())
    }
}

/// Submission payload for creating a staged rollout via Admin API or direct library call.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RolloutSubmission {
    pub rollout_id: Option<String>,
    pub policy_kind: String,
    /// Raw pre-signed CNCF DSSE v1 policy bundle (forwarded byte-for-byte unchanged!).
    pub target_bundle: DsseDoc,
    /// Optional pre-signed forward-monotonic recovery bundle (`rollback_version > target_version` MANDATORY).
    #[serde(default)]
    pub rollback_bundle: Option<DsseDoc>,
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerPolicy,
}

/// Active/persisted rollout record.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RolloutRecord {
    pub rollout_id: String,
    pub policy_kind: String,
    pub target_version: u64,
    pub rollback_version: Option<u64>,
    pub target_bundle: DsseDoc,
    pub rollback_bundle: Option<DsseDoc>,
    pub circuit_breaker: CircuitBreakerPolicy,
    pub state: RolloutState,
    pub created_at_ms: u64,
    pub ring_started_at_ms: u64,
    /// Materialized members of the currently active ring.
    pub active_ring_members: Vec<String>,
    /// Members of the active ring that were ALREADY degraded/offline BEFORE ring dispatch (baseline delta!).
    pub baseline_degraded: BTreeSet<String>,
    /// Probes that have been queued the target bundle in this rollout.
    pub dispatched_agents: BTreeSet<String>,
    /// Probes that have been queued the forward-monotonic rollback bundle.
    pub rollback_agents: BTreeSet<String>,
}

/// Dispatched command tracking record for receipt validation & auditability.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DispatchedCommand {
    pub command_id: String,
    pub target_agent_id: String,
    pub routed_via_child: String,
    pub dsse: DsseDoc,
    pub dispatched_at_ms: u64,
    pub expires_unix: i64,
    pub terminal_receipt: Option<OpenC2Receipt>,
    /// `true` iff this command arrived from an upstream parent Master (`record_forwarded_command`);
    /// `false` for commands submitted locally on this Master (`submit_command`).
    #[serde(default)]
    pub originated_from_parent: bool,
}

/// Confirmed target isolation state derived from a `Succeeded` OpenC2 command receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsolationTargetState {
    Workload(bool),
    Host(bool),
}

/// Probe-confirmed isolation state transition paired with the command's dispatch timestamp (`ms`)
/// for out-of-order late-receipt protection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsolationTransition {
    pub state: IsolationTargetState,
    pub dispatched_at_ms: u64,
}

/// Outcome of recording a terminal OpenC2 command receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordedReceipt {
    pub accepted: bool,
    pub originated_from_parent: bool,
    pub isolation_transition: Option<IsolationTransition>,
}

/// Outcome of clearing a persisted scoped policy override via Admin API / parent cascade.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyScopeClearResult {
    pub cleared: bool,
    pub scope: String,
    pub removed_count: usize,
    pub cleared_version: Option<u64>,
}

/// Error returned by [`RolloutManager::clear_policy_scope`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyScopeClearError {
    InvalidArgument(String),
    Conflict(String),
    Internal(String),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedRolloutStore {
    rollouts: BTreeMap<String, RolloutRecord>,
    dispatched_commands: BTreeMap<String, DispatchedCommand>,
    latest_trust_rotation: Option<DsseDoc>,
    /// Latest accepted global cluster policy bundles by `policy_kind` (for enroll/poll delivery).
    latest_bundles: BTreeMap<String, DsseDoc>,
    /// Persisted single-agent / explicit-subset policy bundles (`canonical_agent_id -> policy_kind -> DsseDoc`).
    #[serde(default)]
    agent_bundles: BTreeMap<String, BTreeMap<String, DsseDoc>>,
    /// Persisted service-scoped policy bundles (`service_name -> policy_kind -> DsseDoc`).
    #[serde(default)]
    service_bundles: BTreeMap<String, BTreeMap<String, DsseDoc>>,
    /// Persisted group-scoped policy bundles (`group_name -> policy_kind -> DsseDoc`).
    #[serde(default)]
    group_bundles: BTreeMap<String, BTreeMap<String, DsseDoc>>,
    /// Persisted monotonic scope-clear tombstones (`canonical_scope -> policy_kind -> cleared_max_version`)
    /// replayed to offline/restarted sub-Masters before active bundles on reconnect (`R2A-HIGH-03`).
    #[serde(default)]
    cleared_scopes: BTreeMap<String, BTreeMap<String, u64>>,
    /// Retained latest signed `SET_WORKLOAD_ISOLATION` (`isolated = true`) DSSE command and its
    /// expiry timestamp per agent (`REV-M13`), re-enqueued on reconnect so zero-trust probes
    /// receive cryptographic isolation authority rather than trusting `RegisterResponse.workload_isolated`.
    #[serde(default)]
    workload_isolation_commands: BTreeMap<String, (DsseDoc, i64)>,
    /// Strictly monotonic command dispatch order counter persisted across restarts so command
    /// ordering never collides within the same millisecond or regresses across NTP step-backs.
    #[serde(default)]
    last_dispatch_order: u64,
    /// Persisted per-agent highest confirmed isolation command dispatch order (bounded by
    /// [`MAX_ISOLATION_CMD_WATERMARKS`]), preventing delayed older `Succeeded` receipts from
    /// rolling back newer isolation state across Master restarts.
    #[serde(default)]
    last_isolation_cmd_order: BTreeMap<String, u64>,
}

/// Outcome of a single `evaluate_rollouts` tick.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RolloutEvalReport {
    pub halted_rollouts: Vec<String>,
    pub paused_quorum_rollouts: Vec<String>,
    pub advanced_rollouts: Vec<String>,
    pub completed_rollouts: Vec<String>,
    /// Affected `(target_agent_id, bundle)` deliveries produced by Halted rollbacks or ring promotions
    /// so `MasterState` can resolve `next_hop` and push immediately over live gRPC streams!
    pub deliveries: Vec<(String, DsseDoc)>,
    /// Completed `Fleet` / `Service` / `Group` policy bundles to broadcast to all direct sub-Masters
    /// so sub-Masters persist them locally and clear stale in-memory overrides (`R1-CRIT-02`, `R1-HIGH-03`).
    pub completed_scope_broadcasts: Vec<DsseDoc>,
    /// Completed single-agent scoped bundles `(direct_submaster_id, doc)` targeted solely at the
    /// sub-Master owning that descendant agent.
    pub completed_submaster_syncs: Vec<(String, DsseDoc)>,
}

/// Manages Zero-Key `TrustState`, pre-flight policy/command verification, staged rollouts,
/// pending per-agent DSSE delivery queues, and durable command receipts.
pub struct RolloutManager {
    data_dir: PathBuf,
    rollouts_path: PathBuf,
    trust_state_path: PathBuf,
    trust_state: ArcSwap<TrustState>,
    store: PersistedRolloutStore,
    /// Pending DSSE envelopes to deliver to each direct child (`agent_id` or direct sub-Master ID).
    pending_envelopes: BTreeMap<String, VecDeque<DsseDoc>>,
    /// Per-agent policy bundle overrides (e.g. rollback bundle targeting ONLY Ring 0).
    agent_policy_overrides: BTreeMap<(String, String), DsseDoc>,
}

impl RolloutManager {
    /// Opens or initializes `RolloutManager`, loading persisted `TrustState` and `rollouts.json`
    /// (preserving `Halted` states so restarts NEVER auto-resume halted rollouts!).
    pub fn open(
        data_dir: &Path,
        trust_state_path: Option<&Path>,
        initial_trust_state: Option<TrustState>,
    ) -> Result<Self, String> {
        let rollouts_path = data_dir.join("rollouts.json");
        let persisted_trust_path = trust_state_path
            .map(Path::to_path_buf)
            .unwrap_or_else(|| data_dir.join("trust-state.json"));

        let trust_state = if persisted_trust_path.exists() {
            crate::config::load_public_trust_state(&persisted_trust_path)?
        } else if let Some(ts) = initial_trust_state {
            ts.validate()?;
            ts
        } else {
            TrustState::default()
        };

        let mut store = if rollouts_path.exists() {
            let raw = std::fs::read_to_string(&rollouts_path)
                .map_err(|e| format!("failed to read {}: {e}", rollouts_path.display()))?;
            serde_json::from_str::<PersistedRolloutStore>(&raw)
                .map_err(|e| format!("corrupted {}: {e}", rollouts_path.display()))?
        } else {
            PersistedRolloutStore::default()
        };
        store.last_dispatch_order = store
            .last_dispatch_order
            .max(
                store
                    .dispatched_commands
                    .values()
                    .map(|c| c.dispatched_at_ms)
                    .max()
                    .unwrap_or(0),
            )
            .max(
                store
                    .last_isolation_cmd_order
                    .values()
                    .copied()
                    .max()
                    .unwrap_or(0),
            );

        let mut mgr = Self {
            data_dir: data_dir.to_path_buf(),
            rollouts_path,
            trust_state_path: persisted_trust_path,
            trust_state: ArcSwap::from_pointee(trust_state),
            store,
            pending_envelopes: BTreeMap::new(),
            agent_policy_overrides: BTreeMap::new(),
        };
        mgr.prune_isolation_cmd_order(None);

        // 1. Re-populate target overrides for active InProgress / PausedAwaitingQuorum rollouts
        //    (recording highest version if multiple active rollouts ever touched the same slot).
        let active_targets: Vec<(String, u64, Vec<String>, DsseDoc)> = mgr
            .store
            .rollouts
            .values()
            .filter_map(|r| {
                if matches!(
                    r.state,
                    RolloutState::InProgress { .. } | RolloutState::PausedAwaitingQuorum { .. }
                ) {
                    Some((
                        r.policy_kind.clone(),
                        r.target_version,
                        r.dispatched_agents.iter().cloned().collect(),
                        r.target_bundle.clone(),
                    ))
                } else {
                    None
                }
            })
            .collect();
        for (kind, target_ver, agents, tb) in active_targets {
            for agent in agents {
                let key = (agent, kind.clone());
                let existing_ver = mgr
                    .agent_policy_overrides
                    .get(&key)
                    .and_then(extract_bundle_version)
                    .unwrap_or(0);
                if target_ver >= existing_ver {
                    mgr.agent_policy_overrides.insert(key, tb.clone());
                }
            }
        }

        // 2. Re-populate rollback overrides ONLY for un-superseded Halted rollouts (NEVER resume
        //    target push, and NEVER regress a newer InProgress target or newer Completed persisted
        //    bundle — R2A-HIGH-01!).
        let halted_rollbacks: Vec<(String, u64, Vec<String>, DsseDoc)> = mgr
            .store
            .rollouts
            .values()
            .filter_map(|r| {
                let rb_ver = r.rollback_version?;
                let rb = r.rollback_bundle.as_ref()?;
                let active_agents: Vec<String> = r
                    .rollback_agents
                    .iter()
                    .filter(|agent| mgr.is_halted_rollback_active(r, Some(agent.as_str())))
                    .cloned()
                    .collect();
                if active_agents.is_empty() {
                    None
                } else {
                    Some((r.policy_kind.clone(), rb_ver, active_agents, rb.clone()))
                }
            })
            .collect();
        for (kind, rb_ver, agents, rb) in halted_rollbacks {
            for agent in agents {
                let key = (agent, kind.clone());
                let existing_ver = mgr
                    .agent_policy_overrides
                    .get(&key)
                    .and_then(extract_bundle_version)
                    .unwrap_or(0);
                if rb_ver > existing_ver {
                    mgr.agent_policy_overrides.insert(key, rb.clone());
                }
            }
        }

        Ok(mgr)
    }

    /// Returns `true` iff `rec` is a `Halted { rollback_dispatched: true, .. }` rollout whose
    /// forward-monotonic rollback (`rollback_version`) has NOT been superseded by a strictly newer
    /// persisted bundle (or higher cleared tombstone) or a strictly newer `InProgress` /
    /// `PausedAwaitingQuorum` / `Completed` rollout covering the same scope/agent and `policy_kind`
    /// (`R2A-HIGH-01`).
    pub fn is_halted_rollback_active(&self, rec: &RolloutRecord, agent_id: Option<&str>) -> bool {
        if !matches!(
            rec.state,
            RolloutState::Halted {
                rollback_dispatched: true,
                ..
            }
        ) {
            return false;
        }
        let Some(rb_ver) = rec.rollback_version else {
            return false;
        };
        if rec.rollback_bundle.is_none() {
            return false;
        }
        let kind = rec.policy_kind.as_str();
        let rec_scope = extract_bundle_payload(&rec.target_bundle)
            .and_then(|p| parse_policy_scope(&p.scope, Some(kind)).ok());

        // 1. Check strictly newer persisted bundles (or higher cleared tombstones) covering this scope/agent.
        if self
            .store
            .latest_bundles
            .get(kind)
            .and_then(extract_bundle_version)
            .is_some_and(|v| v > rb_ver)
        {
            return false;
        }
        match &rec_scope {
            Some(PolicyScope::Service(svc)) => {
                if self
                    .store
                    .service_bundles
                    .get(svc)
                    .and_then(|m| m.get(kind))
                    .and_then(extract_bundle_version)
                    .is_some_and(|v| v > rb_ver)
                {
                    return false;
                }
            }
            Some(PolicyScope::Group(grp)) => {
                if self
                    .store
                    .group_bundles
                    .get(grp)
                    .and_then(|m| m.get(kind))
                    .and_then(extract_bundle_version)
                    .is_some_and(|v| v > rb_ver)
                {
                    return false;
                }
            }
            Some(PolicyScope::Agent(id)) => {
                if self
                    .store
                    .agent_bundles
                    .get(id)
                    .and_then(|m| m.get(kind))
                    .and_then(extract_bundle_version)
                    .is_some_and(|v| v > rb_ver)
                {
                    return false;
                }
            }
            Some(PolicyScope::Fleet) | None => {
                if rec.circuit_breaker.target_group != "*"
                    && self
                        .store
                        .group_bundles
                        .get(&rec.circuit_breaker.target_group)
                        .and_then(|m| m.get(kind))
                        .and_then(extract_bundle_version)
                        .is_some_and(|v| v > rb_ver)
                {
                    return false;
                }
            }
        }
        if let Some(ref scope) = rec_scope
            && *scope != PolicyScope::Fleet
            && self
                .store
                .cleared_scopes
                .get(&scope.canonical_string())
                .and_then(|m| m.get(kind))
                .is_some_and(|&v| v > rb_ver)
        {
            return false;
        }
        if let Some(aid) = agent_id {
            if self
                .store
                .agent_bundles
                .get(aid)
                .and_then(|m| m.get(kind))
                .and_then(extract_bundle_version)
                .is_some_and(|v| v > rb_ver)
            {
                return false;
            }
            let agent_scope_key = PolicyScope::Agent(aid.to_string()).canonical_string();
            if self
                .store
                .cleared_scopes
                .get(&agent_scope_key)
                .and_then(|m| m.get(kind))
                .is_some_and(|&v| v > rb_ver)
            {
                return false;
            }
        }

        // 2. Check strictly newer InProgress / PausedAwaitingQuorum / Completed rollouts.
        let superseded_by_other = self.store.rollouts.values().any(|other| {
            if other.rollout_id == rec.rollout_id
                || other.policy_kind != kind
                || other.target_version <= rb_ver
            {
                return false;
            }
            let is_completed = matches!(other.state, RolloutState::Completed { .. });
            let is_active = matches!(
                other.state,
                RolloutState::InProgress { .. } | RolloutState::PausedAwaitingQuorum { .. }
            );
            if !is_completed && !is_active {
                return false;
            }
            let other_scope = extract_bundle_payload(&other.target_bundle)
                .and_then(|p| parse_policy_scope(&p.scope, Some(kind)).ok());
            let other_is_global_fleet = other_scope == Some(PolicyScope::Fleet)
                && other.circuit_breaker.ring_targets.is_empty()
                && other.circuit_breaker.target_group == "*";

            if let Some(aid) = agent_id {
                if is_completed && other_is_global_fleet {
                    return true;
                }
                if other.dispatched_agents.contains(aid) {
                    return true;
                }
                if is_completed {
                    if other_scope.as_ref() == Some(&PolicyScope::Agent(aid.to_string())) {
                        return true;
                    }
                    if rec_scope.is_some()
                        && other_scope == rec_scope
                        && other.circuit_breaker.ring_targets.is_empty()
                    {
                        return true;
                    }
                }
                false
            } else {
                if is_completed && other_is_global_fleet {
                    return true;
                }
                if rec_scope.is_some()
                    && other_scope == rec_scope
                    && other.circuit_breaker.ring_targets.is_empty()
                {
                    return true;
                }
                if !rec.rollback_agents.is_empty()
                    && rec
                        .rollback_agents
                        .iter()
                        .all(|a| other.dispatched_agents.contains(a))
                {
                    return true;
                }
                false
            }
        });

        !superseded_by_other
    }

    pub fn trust_state(&self) -> Arc<TrustState> {
        self.trust_state.load_full()
    }

    /// Updates in-memory and atomically persisted `TrustState` using a pre-signed DSSE
    /// `TrustRotation` / `RootRecovery` bundle. Applies to Master's own `TrustState` FIRST
    /// so subsequent new-epoch bundles pass Master pre-flight!
    pub fn submit_trust_rotation(
        &mut self,
        doc: DsseDoc,
        master_node_id: &str,
        now_unix: i64,
        direct_children: &[String],
    ) -> Result<TrustRotationSummary, String> {
        let env = doc.to_pb()?;
        if env.payload_type != PAYLOAD_TYPE_TRUST_ROTATION {
            return Err(format!(
                "expected {PAYLOAD_TYPE_TRUST_ROTATION}, got {:?}",
                env.payload_type
            ));
        }
        let mut candidate = (*self.trust_state.load_full()).clone();
        let summary = candidate.apply_rotation(&env, master_node_id, now_unix)?;
        // Persist trust-state atomically before mutating memory
        let bytes = serde_json::to_vec_pretty(&candidate)
            .map_err(|e| format!("failed to serialize TrustState: {e}"))?;
        write_atomic(&self.trust_state_path, &bytes)
            .map_err(|e| format!("failed to persist TrustState: {e}"))?;
        self.trust_state.store(Arc::new(candidate));
        self.store.latest_trust_rotation = Some(doc.clone());
        self.persist_store()?;

        for child in direct_children {
            self.enqueue_envelope(child, doc.clone());
        }
        Ok(summary)
    }

    /// Pre-flight verifies a pre-signed CNCF DSSE policy bundle for a multi-host/scoped rollout
    /// (`fleet`, `service:<name>` [for `app_policy`], or `group:<name>`), verifying Ed25519 signature,
    /// `key_epoch`, `PolicyScope`, and Tier 1 compiler.
    pub fn verify_policy_bundle_preflight(
        &self,
        doc: &DsseDoc,
        expected_kind: &str,
    ) -> Result<PolicyBundlePayload, String> {
        self.verify_policy_bundle_preflight_for_target(doc, expected_kind, None)
    }

    /// Pre-flight verifies a pre-signed CNCF DSSE policy bundle with explicit target scope validation:
    /// - Always parses `payload.scope` via `xdr_proto::parse_policy_scope(&payload.scope, Some(expected_kind))`;
    /// - When `single_target_agent` is `None` (multi-host/service/group rollout): accepts `Fleet`,
    ///   `Service(_)` (only for `app_policy`), and `Group(_)`, rejecting single-agent scopes;
    /// - When `single_target_agent` is `Some(id)`: accepts `Fleet`, `Service(_)`, `Group(_)`, or
    ///   `Agent(target_id)` iff `target_id == id` (both bare `<id>` and `"agent:<id>"`).
    pub fn verify_policy_bundle_preflight_for_target(
        &self,
        doc: &DsseDoc,
        expected_kind: &str,
        single_target_agent: Option<&str>,
    ) -> Result<PolicyBundlePayload, String> {
        let payload = self.verify_policy_bundle_inner(doc, Some(expected_kind))?;
        let scope = parse_policy_scope(&payload.scope, Some(expected_kind))?;
        match (&scope, single_target_agent) {
            (PolicyScope::Agent(id), None) => {
                return Err(format!(
                    "single-agent PolicyBundlePayload.scope ({id:?}) cannot be used for multi-host rollout"
                ));
            }
            (PolicyScope::Agent(id), Some(target)) if id != target => {
                return Err(format!(
                    "PolicyBundlePayload.scope {:?} does not match target agent_id {target:?}",
                    payload.scope
                ));
            }
            _ => {}
        }
        Ok(payload)
    }

    /// Pre-flight verifies a pre-signed CNCF DSSE policy bundle of any supported `policy_kind`
    /// (verifying Ed25519 signature BEFORE parsing JSON payload!). Used by sub-Masters before forwarding:
    /// - Parses `scope = parse_policy_scope(&payload.scope, Some(&payload.policy_kind))?`;
    /// - `target_agents == Some(targets)`: `PolicyScope::Agent(id)` requires `targets.len() == 1 && targets[0] == id`;
    ///   `PolicyScope::Fleet`, `PolicyScope::Service(_)`, and `PolicyScope::Group(_)` are valid for multi-target rings (`R1-HIGH-03`);
    /// - `target_agents == None`: accepts any valid `PolicyScope`.
    pub fn verify_policy_bundle_preflight_any_kind(
        &self,
        doc: &DsseDoc,
        target_agents: Option<&[String]>,
    ) -> Result<PolicyBundlePayload, String> {
        let payload = self.verify_policy_bundle_inner(doc, None)?;
        let scope = parse_policy_scope(&payload.scope, Some(&payload.policy_kind))?;
        if let Some(targets) = target_agents
            && let PolicyScope::Agent(id) = &scope
            && !(targets.len() == 1 && targets[0] == *id)
        {
            return Err(format!(
                "PolicyBundlePayload.scope {:?} requires single exact target {:?}, got {:?}",
                payload.scope, id, targets
            ));
        }
        Ok(payload)
    }

    fn verify_policy_bundle_inner(
        &self,
        doc: &DsseDoc,
        expected_kind: Option<&str>,
    ) -> Result<PolicyBundlePayload, String> {
        let env = doc.to_pb()?;
        if env.payload_type != PAYLOAD_TYPE_POLICY_BUNDLE {
            return Err(format!(
                "policy bundle payloadType mismatch: expected {PAYLOAD_TYPE_POLICY_BUNDLE}, got {:?}",
                env.payload_type
            ));
        }
        let ts = self.trust_state.load();
        let signer = ts.effective_policy_signer().ok_or_else(|| {
            "Master TrustState has no pinned policy_signer / command_signer".to_string()
        })?;
        signer.validate("effective_policy_signer")?;
        // Cryptographic verify_strict BEFORE deserializing untrusted payload JSON!
        dsse::verify_by_key(&env, &signer.pubkey)?;

        let payload: PolicyBundlePayload = serde_json::from_slice(&env.payload)
            .map_err(|e| format!("invalid PolicyBundlePayload JSON: {e}"))?;
        if payload.key_epoch < signer.min_valid_key_epoch {
            return Err(format!(
                "policy bundle key_epoch {} < min_valid_key_epoch {} (revoked)",
                payload.key_epoch, signer.min_valid_key_epoch
            ));
        }
        if payload.key_epoch > signer.key_epoch {
            return Err(format!(
                "policy bundle key_epoch {} > current key_epoch {}",
                payload.key_epoch, signer.key_epoch
            ));
        }
        if let Some(kind) = expected_kind
            && payload.policy_kind != kind
        {
            return Err(format!(
                "policy_kind mismatch: expected {kind:?}, got {:?}",
                payload.policy_kind
            ));
        }
        if payload.policy_version == 0 {
            return Err("policy_version must be > 0".into());
        }

        // Run Tier 1 compiler & enforce inner-vs-outer policy_version match
        compile_and_check_inner_version(
            &payload.policy_kind,
            payload.policy_version,
            &payload.raw_policy,
        )?;
        Ok(payload)
    }

    /// Pre-flight verifies a pre-signed CNCF DSSE OpenC2 command (signature first, then TTL,
    /// key epoch, non-empty `target_agent_id`, `validate_safety()`, and ANY embedded OR inline policy!).
    pub fn verify_openc2_command_preflight(
        &self,
        doc: &DsseDoc,
        now_unix: i64,
    ) -> Result<OpenedOpenC2, String> {
        let env = doc.to_pb()?;
        if env.payload_type != PAYLOAD_TYPE_OPENC2_COMMAND {
            return Err(format!(
                "OpenC2 command payloadType mismatch: expected {PAYLOAD_TYPE_OPENC2_COMMAND}, got {:?}",
                env.payload_type
            ));
        }
        let ts = self.trust_state.load();
        let signer = ts
            .command_signer
            .as_ref()
            .ok_or_else(|| "Master TrustState has no pinned command_signer".to_string())?;
        signer.validate("command_signer")?;
        // Cryptographic verify_strict BEFORE parsing untrusted JSON payload
        dsse::verify_by_key(&env, &signer.pubkey)?;

        let parsed: OpenC2CommandEnvelope = serde_json::from_slice(&env.payload)
            .map_err(|e| format!("invalid OpenC2CommandEnvelope JSON: {e}"))?;
        if parsed.target_agent_id.trim().is_empty() {
            return Err("OpenC2 command missing target_agent_id".into());
        }
        let opened = ts.open_openc2_command(&env, &parsed.target_agent_id, now_unix)?;
        let target_id = opened.envelope.target_agent_id.as_str();

        // Pre-flight verify BOTH embedded DSSE bundles AND inline policy_json / config_json,
        // rejecting conflicting or mismatched non-empty inline JSON / outer version alongside bundle_dsse (REV-M12)!
        match &opened.envelope.target {
            OpenC2Target::XdrPolicy {
                bundle_dsse: Some(b),
                policy_json,
                policy_version,
            } => {
                let payload = self.verify_policy_bundle_preflight_for_target(
                    b,
                    POLICY_KIND_LSM,
                    Some(target_id),
                )?;
                verify_bundle_inline_consistency(
                    POLICY_KIND_LSM,
                    &payload,
                    policy_json,
                    *policy_version,
                )?;
            }
            OpenC2Target::XdrPolicy {
                bundle_dsse: None,
                policy_json,
                policy_version,
            } if !policy_json.trim().is_empty() => {
                compile_and_check_inner_version(POLICY_KIND_LSM, *policy_version, policy_json)?;
            }
            OpenC2Target::XdrAppPolicy {
                bundle_dsse: Some(b),
                policy_json,
                policy_version,
            } => {
                let payload = self.verify_policy_bundle_preflight_for_target(
                    b,
                    POLICY_KIND_APP,
                    Some(target_id),
                )?;
                verify_bundle_inline_consistency(
                    POLICY_KIND_APP,
                    &payload,
                    policy_json,
                    *policy_version,
                )?;
            }
            OpenC2Target::XdrAppPolicy {
                bundle_dsse: None,
                policy_json,
                policy_version,
            } if !policy_json.trim().is_empty() => {
                compile_and_check_inner_version(POLICY_KIND_APP, *policy_version, policy_json)?;
            }
            OpenC2Target::XdrNetworkPolicy {
                bundle_dsse: Some(b),
                policy_json,
                policy_version,
            } => {
                let payload = self.verify_policy_bundle_preflight_for_target(
                    b,
                    POLICY_KIND_NETWORK,
                    Some(target_id),
                )?;
                verify_bundle_inline_consistency(
                    POLICY_KIND_NETWORK,
                    &payload,
                    policy_json,
                    *policy_version,
                )?;
            }
            OpenC2Target::XdrNetworkPolicy {
                bundle_dsse: None,
                policy_json,
                policy_version,
            } if !policy_json.trim().is_empty() => {
                compile_and_check_inner_version(POLICY_KIND_NETWORK, *policy_version, policy_json)?;
            }
            OpenC2Target::XdrConfig {
                bundle_dsse: Some(b),
                config_json,
                config_version,
            } => {
                let payload = self.verify_policy_bundle_preflight_for_target(
                    b,
                    POLICY_KIND_AGENT_CONFIG,
                    Some(target_id),
                )?;
                verify_bundle_inline_consistency(
                    POLICY_KIND_AGENT_CONFIG,
                    &payload,
                    config_json,
                    *config_version,
                )?;
            }
            OpenC2Target::XdrConfig {
                bundle_dsse: None,
                config_json,
                config_version,
            } if !config_json.trim().is_empty() => {
                compile_and_check_inner_version(
                    POLICY_KIND_AGENT_CONFIG,
                    *config_version,
                    config_json,
                )?;
            }
            _ => {}
        }

        Ok(opened)
    }

    /// Submits a staged rollout after full Zero-Key DSSE + `PolicyScope` + Tier 1 compiler +
    /// circuit-breaker + forward-monotonic rollback validation. Captures pre-ring baseline health of Ring 0 (`Canary`).
    pub fn submit_rollout(
        &mut self,
        submission: RolloutSubmission,
        fleet: &FleetRegistry,
        cascade: &CascadeManager,
        now_ms: u64,
    ) -> Result<RolloutRecord, String> {
        submission.circuit_breaker.validate()?;

        let target_payload = self
            .verify_policy_bundle_inner(&submission.target_bundle, Some(&submission.policy_kind))?;
        let target_scope =
            parse_policy_scope(&target_payload.scope, Some(&submission.policy_kind))?;
        let target_version = target_payload.policy_version;

        // Validate target_scope against circuit_breaker.target_group and explicit ring_targets (R1-HIGH-03, R1-HIGH-04)
        validate_rollout_scope_against_cb(
            &target_scope,
            &submission.policy_kind,
            &submission.circuit_breaker,
            fleet,
            cascade,
        )?;

        let rollback_version = if let Some(rb) = &submission.rollback_bundle {
            let rb_payload = self.verify_policy_bundle_inner(rb, Some(&submission.policy_kind))?;
            let rb_scope = parse_policy_scope(&rb_payload.scope, Some(&submission.policy_kind))?;
            if rb_payload.policy_version <= target_version {
                return Err(format!(
                    "forward-monotonic rollback invariant violated: rollback_version ({}) MUST be strictly greater than target_version ({target_version})",
                    rb_payload.policy_version
                ));
            }
            if rb_scope != target_scope && rb_scope != PolicyScope::Fleet {
                return Err(format!(
                    "rollback_bundle scope ({rb_scope}) must match target_bundle scope ({target_scope}) or be \"fleet\""
                ));
            }
            Some(rb_payload.policy_version)
        } else {
            None
        };

        // Pre-check scoped persisted map capacity so excess new scope keys fail fast (R1-MED-01).
        self.check_scoped_store_capacity(&target_scope, &submission.circuit_breaker)?;

        let rollout_id = submission
            .rollout_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        if self.store.rollouts.contains_key(&rollout_id) {
            return Err(format!("rollout_id {rollout_id:?} already exists"));
        }

        let initial_ring = RolloutRing::Canary;
        let members = resolve_ring_members(
            initial_ring,
            &submission.policy_kind,
            &target_scope,
            &submission.circuit_breaker,
            fleet,
            cascade,
        );
        let baseline_degraded = capture_baseline_degraded(&members, fleet, cascade);

        let mut dispatched_agents = BTreeSet::new();
        for agent_id in &members {
            self.agent_policy_overrides.insert(
                (agent_id.clone(), submission.policy_kind.clone()),
                submission.target_bundle.clone(),
            );
            // Queue directly only for direct probes; transitive subtree probes are wrapped & routed
            // ring-scoped via `MasterState::dispatch_policy_deliveries`!
            if fleet.get(agent_id).is_some() {
                self.enqueue_envelope(agent_id, submission.target_bundle.clone());
            }
            dispatched_agents.insert(agent_id.clone());
        }

        let record = RolloutRecord {
            rollout_id: rollout_id.clone(),
            policy_kind: submission.policy_kind,
            target_version,
            rollback_version,
            target_bundle: submission.target_bundle,
            rollback_bundle: submission.rollback_bundle,
            circuit_breaker: submission.circuit_breaker,
            state: RolloutState::InProgress {
                current_ring: initial_ring,
            },
            created_at_ms: now_ms,
            ring_started_at_ms: now_ms,
            active_ring_members: members,
            baseline_degraded,
            dispatched_agents,
            rollback_agents: BTreeSet::new(),
        };

        self.store.rollouts.insert(rollout_id, record.clone());
        self.persist_store()?;
        Ok(record)
    }

    fn check_scoped_store_capacity(
        &self,
        target_scope: &PolicyScope,
        cb: &CircuitBreakerPolicy,
    ) -> Result<(), String> {
        if !cb.ring_targets.is_empty() {
            let unique_new = cb
                .ring_targets
                .values()
                .flat_map(|v| v.iter())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .filter(|id| !self.store.agent_bundles.contains_key(id.as_str()))
                .count();
            if self.store.agent_bundles.len().saturating_add(unique_new) > MAX_SCOPED_AGENT_BUNDLES
            {
                return Err(format!(
                    "scoped agent_bundles store cap exceeded (max {MAX_SCOPED_AGENT_BUNDLES})"
                ));
            }
            return Ok(());
        }
        match target_scope {
            PolicyScope::Fleet if cb.target_group != "*" => {
                if !self.store.group_bundles.contains_key(&cb.target_group)
                    && self.store.group_bundles.len() >= MAX_SCOPED_GROUP_BUNDLES
                {
                    return Err(format!(
                        "scoped group_bundles store cap exceeded (max {MAX_SCOPED_GROUP_BUNDLES})"
                    ));
                }
            }
            PolicyScope::Fleet => {}
            PolicyScope::Service(svc) => {
                if !self.store.service_bundles.contains_key(svc)
                    && self.store.service_bundles.len() >= MAX_SCOPED_SERVICE_BUNDLES
                {
                    return Err(format!(
                        "scoped service_bundles store cap exceeded (max {MAX_SCOPED_SERVICE_BUNDLES})"
                    ));
                }
            }
            PolicyScope::Group(grp) => {
                if !self.store.group_bundles.contains_key(grp)
                    && self.store.group_bundles.len() >= MAX_SCOPED_GROUP_BUNDLES
                {
                    return Err(format!(
                        "scoped group_bundles store cap exceeded (max {MAX_SCOPED_GROUP_BUNDLES})"
                    ));
                }
            }
            PolicyScope::Agent(id) => {
                if !self.store.agent_bundles.contains_key(id)
                    && self.store.agent_bundles.len() >= MAX_SCOPED_AGENT_BUNDLES
                {
                    return Err(format!(
                        "scoped agent_bundles store cap exceeded (max {MAX_SCOPED_AGENT_BUNDLES})"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Evaluates active staged rollouts against live fleet health AND multi-tier `SubtreeRouteTable`:
    /// - Checks `BehindBrokenMaster` quorum (`> 25%` -> `PausedAwaitingQuorum`, NOT false `Halted`!),
    ///   including transitive descendants in `CascadeManager` without requiring them in `FleetRegistry`;
    /// - Computes baseline-delta newly degraded/tampered/silent authenticated probes without
    ///   double-subtracting probes that are both `baseline_degraded` and `BehindBrokenMaster`;
    /// - Trips `Halted` ONLY when BOTH `new_degraded >= min_degraded_count` AND `new_ratio >= max_degraded_ratio`;
    /// - Atomically persists `Halted` to disk and returns affected `(agent_id, bundle)` deliveries
    ///   so live gRPC probes receive forward-monotonic rollbacks and ring promotions immediately!
    pub fn evaluate_rollouts(
        &mut self,
        fleet: &FleetRegistry,
        cascade: &CascadeManager,
        now_ms: u64,
    ) -> Result<RolloutEvalReport, String> {
        let mut report = RolloutEvalReport::default();
        let mut dirty = false;

        let rollout_ids: Vec<String> = self.store.rollouts.keys().cloned().collect();
        for rid in rollout_ids {
            let Some(rec) = self.store.rollouts.get(&rid).cloned() else {
                continue;
            };
            let current_ring = match &rec.state {
                RolloutState::InProgress { current_ring }
                | RolloutState::PausedAwaitingQuorum { current_ring, .. } => *current_ring,
                RolloutState::Halted { .. } | RolloutState::Completed { .. } => continue,
            };

            let ring_size = rec.active_ring_members.len();
            let mut uncertain = 0usize;
            let mut baseline_healthy_eligible = 0usize;
            let mut newly_degraded = 0usize;
            let mut applied_count = 0usize;

            for agent_id in &rec.active_ring_members {
                let was_baseline_degraded = rec.baseline_degraded.contains(agent_id);
                if let Some(probe) = fleet.get(agent_id) {
                    if probe.health_state == ProbeHealthState::BehindBrokenMaster {
                        uncertain += 1;
                        continue;
                    }
                    if !was_baseline_degraded {
                        baseline_healthy_eligible += 1;
                    }
                    if probe.is_degraded_or_unhealthy() {
                        if !was_baseline_degraded {
                            newly_degraded += 1;
                        }
                    } else {
                        let applied_ver = match rec.policy_kind.as_str() {
                            POLICY_KIND_LSM => probe.policy_version,
                            POLICY_KIND_APP => probe.app_policy_version,
                            POLICY_KIND_NETWORK => probe.network_policy_version,
                            POLICY_KIND_AGENT_CONFIG => probe.config_version,
                            _ => probe.policy_version,
                        };
                        if applied_ver >= rec.target_version {
                            applied_count += 1;
                        }
                    }
                } else if let Some(route) = cascade.get_route(agent_id) {
                    if route.behind_broken_master {
                        uncertain += 1;
                        continue;
                    }
                    if !was_baseline_degraded {
                        baseline_healthy_eligible += 1;
                    }
                    if matches!(
                        route.health_state.to_ascii_lowercase().as_str(),
                        "degraded" | "stale" | "offline"
                    ) {
                        if !was_baseline_degraded {
                            newly_degraded += 1;
                        }
                    } else {
                        // REV-C05: Check transitive descendant's applied policy version axis
                        // propagated via SubtreeNodeSummary -> SubtreeRouteEntry!
                        let route_ver = match rec.policy_kind.as_str() {
                            POLICY_KIND_LSM => route.policy_version,
                            POLICY_KIND_APP => route.app_policy_version,
                            POLICY_KIND_NETWORK => route.network_policy_version,
                            POLICY_KIND_AGENT_CONFIG => route.config_version,
                            _ => route.policy_version,
                        };
                        if route_ver >= rec.target_version {
                            applied_count += 1;
                        }
                    }
                }
            }

            // Quorum protection: > 25% uncertain (`BehindBrokenMaster`) -> PausedAwaitingQuorum
            if ring_size > 0 && uncertain * 4 > ring_size {
                if !matches!(rec.state, RolloutState::PausedAwaitingQuorum { .. }) {
                    if let Some(slot) = self.store.rollouts.get_mut(&rid) {
                        slot.state = RolloutState::PausedAwaitingQuorum {
                            current_ring,
                            uncertain_probes: uncertain,
                            ring_size,
                        };
                    }
                    report.paused_quorum_rollouts.push(rid.clone());
                    dirty = true;
                }
                continue;
            } else if matches!(rec.state, RolloutState::PausedAwaitingQuorum { .. }) {
                if let Some(slot) = self.store.rollouts.get_mut(&rid) {
                    slot.state = RolloutState::InProgress { current_ring };
                }
                dirty = true;
            }

            // Baseline-delta double threshold circuit breaker
            let new_ratio = if baseline_healthy_eligible == 0 {
                0.0
            } else {
                newly_degraded as f64 / baseline_healthy_eligible as f64
            };

            if newly_degraded >= rec.circuit_breaker.min_degraded_count
                && new_ratio >= rec.circuit_breaker.max_degraded_ratio
            {
                let reason = format!(
                    "circuit breaker tripped on {current_ring:?}: {newly_degraded}/{baseline_healthy_eligible} newly degraded ({:.1}%) >= thresholds ({}, {:.1}%)",
                    new_ratio * 100.0,
                    rec.circuit_breaker.min_degraded_count,
                    rec.circuit_breaker.max_degraded_ratio * 100.0
                );
                let mut rollback_dispatched = false;
                let mut rollback_agents = BTreeSet::new();
                if let Some(rb) = &rec.rollback_bundle {
                    // Dispatch forward-monotonic rollback ONLY to the affected ring!
                    for agent_id in &rec.active_ring_members {
                        self.agent_policy_overrides
                            .insert((agent_id.clone(), rec.policy_kind.clone()), rb.clone());
                        if fleet.get(agent_id).is_some() {
                            self.enqueue_envelope(agent_id, rb.clone());
                        }
                        report.deliveries.push((agent_id.clone(), rb.clone()));
                        rollback_agents.insert(agent_id.clone());
                    }
                    rollback_dispatched = true;
                }
                if let Some(slot) = self.store.rollouts.get_mut(&rid) {
                    slot.state = RolloutState::Halted {
                        tripped_ring: current_ring,
                        reason,
                        halted_at_ms: now_ms,
                        rollback_dispatched,
                    };
                    slot.rollback_agents = rollback_agents;
                }
                // Persist IMMEDIATELY so even an instant crash preserves Halted state
                self.prune_terminal_rollouts();
                self.persist_store()?;
                report.halted_rollouts.push(rid.clone());
                continue;
            }

            // Advance ring if bake window elapsed and all healthy eligible members applied the target version
            let bake_elapsed = now_ms.saturating_sub(rec.ring_started_at_ms)
                >= rec.circuit_breaker.bake_secs.saturating_mul(1000);
            let all_applied =
                baseline_healthy_eligible > 0 && applied_count >= baseline_healthy_eligible;
            if bake_elapsed && (all_applied || ring_size == 0) {
                let target_scope = extract_bundle_payload(&rec.target_bundle)
                    .and_then(|p| parse_policy_scope(&p.scope, Some(&rec.policy_kind)).ok())
                    .unwrap_or(PolicyScope::Fleet);

                if let Some(next_ring) = current_ring.next() {
                    let next_members = resolve_ring_members(
                        next_ring,
                        &rec.policy_kind,
                        &target_scope,
                        &rec.circuit_breaker,
                        fleet,
                        cascade,
                    );
                    let next_baseline = capture_baseline_degraded(&next_members, fleet, cascade);
                    for agent_id in &next_members {
                        self.agent_policy_overrides.insert(
                            (agent_id.clone(), rec.policy_kind.clone()),
                            rec.target_bundle.clone(),
                        );
                        if fleet.get(agent_id).is_some() {
                            self.enqueue_envelope(agent_id, rec.target_bundle.clone());
                        }
                        report
                            .deliveries
                            .push((agent_id.clone(), rec.target_bundle.clone()));
                    }
                    if let Some(slot) = self.store.rollouts.get_mut(&rid) {
                        slot.state = RolloutState::InProgress {
                            current_ring: next_ring,
                        };
                        slot.ring_started_at_ms = now_ms;
                        slot.active_ring_members = next_members.clone();
                        slot.baseline_degraded = next_baseline;
                        slot.dispatched_agents.extend(next_members);
                    }
                    report.advanced_rollouts.push(rid.clone());
                    dirty = true;
                } else {
                    // Strict completion write matrix with monotonic version & cap protection (R1-CRIT-02, R1-MED-01).
                    if !rec.circuit_breaker.ring_targets.is_empty() {
                        let mut targets_to_persist: BTreeSet<String> =
                            rec.dispatched_agents.clone();
                        if let PolicyScope::Agent(ref id) = target_scope {
                            targets_to_persist.insert(id.clone());
                        }
                        let new_keys = targets_to_persist
                            .iter()
                            .filter(|aid| !self.store.agent_bundles.contains_key(aid.as_str()))
                            .count();
                        if self.store.agent_bundles.len().saturating_add(new_keys)
                            > MAX_SCOPED_AGENT_BUNDLES
                        {
                            return Err(format!(
                                "scoped agent_bundles store cap exceeded (max {MAX_SCOPED_AGENT_BUNDLES})"
                            ));
                        }
                        for aid in &targets_to_persist {
                            upsert_scoped_bundle(
                                &mut self.store.agent_bundles,
                                MAX_SCOPED_AGENT_BUNDLES,
                                aid,
                                &rec.policy_kind,
                                rec.target_bundle.clone(),
                                rec.target_version,
                            )?;
                            self.clear_tombstone_if_superseded(
                                &PolicyScope::Agent(aid.clone()).canonical_string(),
                                &rec.policy_kind,
                                rec.target_version,
                            );
                            if let PolicyScope::Agent(ref id) = target_scope
                                && aid == id
                                && let Some(route) = cascade.get_route(aid)
                            {
                                report.completed_submaster_syncs.push((
                                    route.via_child_master_id.clone(),
                                    rec.target_bundle.clone(),
                                ));
                            }
                        }
                    } else {
                        match &target_scope {
                            PolicyScope::Fleet if rec.circuit_breaker.target_group == "*" => {
                                upsert_fleet_bundle(
                                    &mut self.store.latest_bundles,
                                    &rec.policy_kind,
                                    rec.target_bundle.clone(),
                                    rec.target_version,
                                );
                                report
                                    .completed_scope_broadcasts
                                    .push(rec.target_bundle.clone());
                            }
                            PolicyScope::Fleet => {
                                upsert_scoped_bundle(
                                    &mut self.store.group_bundles,
                                    MAX_SCOPED_GROUP_BUNDLES,
                                    &rec.circuit_breaker.target_group,
                                    &rec.policy_kind,
                                    rec.target_bundle.clone(),
                                    rec.target_version,
                                )?;
                                self.clear_tombstone_if_superseded(
                                    &PolicyScope::Group(rec.circuit_breaker.target_group.clone())
                                        .canonical_string(),
                                    &rec.policy_kind,
                                    rec.target_version,
                                );
                            }
                            PolicyScope::Service(svc) => {
                                upsert_scoped_bundle(
                                    &mut self.store.service_bundles,
                                    MAX_SCOPED_SERVICE_BUNDLES,
                                    svc,
                                    &rec.policy_kind,
                                    rec.target_bundle.clone(),
                                    rec.target_version,
                                )?;
                                self.clear_tombstone_if_superseded(
                                    &target_scope.canonical_string(),
                                    &rec.policy_kind,
                                    rec.target_version,
                                );
                                report
                                    .completed_scope_broadcasts
                                    .push(rec.target_bundle.clone());
                            }
                            PolicyScope::Group(grp) => {
                                upsert_scoped_bundle(
                                    &mut self.store.group_bundles,
                                    MAX_SCOPED_GROUP_BUNDLES,
                                    grp,
                                    &rec.policy_kind,
                                    rec.target_bundle.clone(),
                                    rec.target_version,
                                )?;
                                self.clear_tombstone_if_superseded(
                                    &target_scope.canonical_string(),
                                    &rec.policy_kind,
                                    rec.target_version,
                                );
                                report
                                    .completed_scope_broadcasts
                                    .push(rec.target_bundle.clone());
                            }
                            PolicyScope::Agent(id) => {
                                upsert_scoped_bundle(
                                    &mut self.store.agent_bundles,
                                    MAX_SCOPED_AGENT_BUNDLES,
                                    id,
                                    &rec.policy_kind,
                                    rec.target_bundle.clone(),
                                    rec.target_version,
                                )?;
                                self.clear_tombstone_if_superseded(
                                    &target_scope.canonical_string(),
                                    &rec.policy_kind,
                                    rec.target_version,
                                );
                                if let Some(route) = cascade.get_route(id) {
                                    report.completed_submaster_syncs.push((
                                        route.via_child_master_id.clone(),
                                        rec.target_bundle.clone(),
                                    ));
                                }
                            }
                        }
                    }

                    if let Some(slot) = self.store.rollouts.get_mut(&rid) {
                        slot.state = RolloutState::Completed {
                            completed_at_ms: now_ms,
                        };
                    }

                    // Override cleanup (R1-CRIT-02): remove (aid, policy_kind) ONLY IF it still holds
                    // this rollout's target_bundle AND no other active/paused/halted-rollback rollout claims it!
                    for aid in &rec.dispatched_agents {
                        let key = (aid.clone(), rec.policy_kind.clone());
                        let matches_this_target = self
                            .agent_policy_overrides
                            .get(&key)
                            .is_some_and(|existing| *existing == rec.target_bundle);
                        if !matches_this_target {
                            continue;
                        }
                        if !self.is_agent_claimed_by_other_active_rollout(
                            Some(&rid),
                            aid,
                            &rec.policy_kind,
                        ) {
                            self.agent_policy_overrides.remove(&key);
                        }
                    }

                    report.completed_rollouts.push(rid.clone());
                    dirty = true;
                }
            }
        }

        if dirty {
            self.prune_terminal_rollouts();
            self.persist_store()?;
        }
        Ok(report)
    }

    fn next_dispatch_order(&mut self) -> u64 {
        let next = self
            .store
            .last_dispatch_order
            .saturating_add(1)
            .max(unix_now_ms());
        self.store.last_dispatch_order = next;
        next
    }

    /// Advances the monotonic dispatch-order floor to at least `floor` so that even if NTP steps
    /// backward immediately after a `Health` / `SubtreeNodeSummary` watermark update, the next
    /// dispatched command still receives a strictly greater order.
    pub fn advance_dispatch_order_floor(&mut self, floor: u64) {
        if floor > self.store.last_dispatch_order {
            self.store.last_dispatch_order = floor;
        }
    }

    /// Allocates a strictly greater monotonic order (`>= now_ms` and strictly greater than every
    /// previously dispatched command) for an authoritative `Health` / `SubtreeNodeSummary`
    /// isolation state transition.
    pub fn advance_order_for_isolation_transition(&mut self, now_ms: u64) -> u64 {
        let next = self.store.last_dispatch_order.saturating_add(1).max(now_ms);
        self.store.last_dispatch_order = next;
        next
    }

    fn prune_isolation_cmd_order(&mut self, keep_agent_id: Option<&str>) {
        while self.store.last_isolation_cmd_order.len() > MAX_ISOLATION_CMD_WATERMARKS {
            let victim_id = self
                .store
                .last_isolation_cmd_order
                .iter()
                .filter(|(id, _)| keep_agent_id != Some(id.as_str()))
                .min_by_key(|(_, order)| **order)
                .map(|(id, _)| id.clone())
                .or_else(|| {
                    self.store
                        .last_isolation_cmd_order
                        .iter()
                        .min_by_key(|(_, order)| **order)
                        .map(|(id, _)| id.clone())
                });
            let Some(id) = victim_id else {
                break;
            };
            self.store.last_isolation_cmd_order.remove(&id);
        }
    }

    /// Submits a verified pre-signed DSSE OpenC2 command locally on this Master and queues it for delivery.
    pub fn submit_command(
        &mut self,
        doc: DsseDoc,
        route_via_child: &str,
        now_unix: i64,
    ) -> Result<DispatchedCommand, String> {
        let opened = self.verify_openc2_command_preflight(&doc, now_unix)?;
        let cmd_id = opened.envelope.command_id.clone();
        let target = opened.envelope.target_agent_id.clone();
        self.record_workload_isolation_if_applicable(&opened.envelope, &doc, opened.expires_unix);
        let dispatched_at_ms = self.next_dispatch_order();
        let rec = DispatchedCommand {
            command_id: cmd_id.clone(),
            target_agent_id: target,
            routed_via_child: route_via_child.to_string(),
            dsse: doc.clone(),
            dispatched_at_ms,
            expires_unix: opened.expires_unix,
            terminal_receipt: None,
            originated_from_parent: false,
        };
        self.store.dispatched_commands.insert(cmd_id, rec.clone());
        self.prune_dispatched_commands(now_unix);
        self.enqueue_envelope(route_via_child, doc);
        self.persist_store()?;
        Ok(rec)
    }

    /// Records a forwarded command dispatched down a child Master branch (for intermediate sub-Masters).
    pub fn record_forwarded_command(
        &mut self,
        command_id: String,
        target_agent_id: String,
        routed_via_child: String,
        doc: DsseDoc,
        expires_unix: i64,
    ) -> Result<(), String> {
        xdr_proto::validate_command_id(&command_id)?;
        let pb_env = doc
            .to_pb()
            .map_err(|e| format!("invalid forwarded DSSE command envelope: {e}"))?;
        let env: OpenC2CommandEnvelope = serde_json::from_slice(&pb_env.payload)
            .map_err(|e| format!("invalid forwarded OpenC2CommandEnvelope JSON: {e}"))?;
        if env.command_id != command_id {
            return Err(format!(
                "forwarded command_id mismatch: header {:?} != inner DSSE {:?}",
                command_id, env.command_id
            ));
        }
        if env.target_agent_id != target_agent_id {
            return Err(format!(
                "forwarded target_agent_id mismatch: header {:?} != inner DSSE {:?}",
                target_agent_id, env.target_agent_id
            ));
        }
        self.record_workload_isolation_if_applicable(&env, &doc, expires_unix);
        let dispatched_at_ms = self.next_dispatch_order();
        let rec = DispatchedCommand {
            command_id: command_id.clone(),
            target_agent_id,
            routed_via_child: routed_via_child.clone(),
            dsse: doc.clone(),
            dispatched_at_ms,
            expires_unix,
            terminal_receipt: None,
            originated_from_parent: true,
        };
        self.store.dispatched_commands.insert(command_id, rec);
        self.prune_dispatched_commands(unix_now_secs());
        self.enqueue_envelope(&routed_via_child, doc);
        self.persist_store()
    }

    /// Records a terminal command execution receipt after validating `(command_id, agent_id)` was
    /// dispatched along `sender_child_id`'s branch. Clears heavy `dsse` payload on completion
    /// (`REV-M13`) and persists atomically before returning.
    ///
    /// Duplicate terminal receipts are idempotent no-ops: existing `terminal_receipt` is NOT
    /// overwritten and `isolation_transition` is `None`.
    pub fn record_receipt(
        &mut self,
        sender_child_id: &str,
        receipt: OpenC2Receipt,
    ) -> Result<RecordedReceipt, String> {
        let Some(cmd) = self.store.dispatched_commands.get_mut(&receipt.command_id) else {
            return Ok(RecordedReceipt {
                accepted: false,
                originated_from_parent: false,
                isolation_transition: None,
            });
        };
        if cmd.target_agent_id != receipt.agent_id || cmd.routed_via_child != sender_child_id {
            return Err(format!(
                "receipt rejected: command_id {:?} was dispatched for {:?} via {:?}, not {:?} via {:?}",
                receipt.command_id,
                cmd.target_agent_id,
                cmd.routed_via_child,
                receipt.agent_id,
                sender_child_id
            ));
        }
        let originated_from_parent = cmd.originated_from_parent;
        if cmd.terminal_receipt.is_some() {
            return Ok(RecordedReceipt {
                accepted: true,
                originated_from_parent,
                isolation_transition: None,
            });
        }
        let dispatched_at_ms = cmd.dispatched_at_ms;
        let decoded_isolation = if receipt.status == OpenC2ReceiptStatus::Succeeded {
            extract_isolation_target_state(&cmd.dsse)
        } else {
            None
        };
        let agent_id = receipt.agent_id.clone();
        cmd.terminal_receipt = Some(receipt);
        // Clear heavy DSSE payload & signatures once terminal receipt is durably recorded (`REV-M13`).
        cmd.dsse.payload.clear();
        cmd.dsse.signatures.clear();

        let isolation_transition = if let Some(state) = decoded_isolation {
            let prev_order = self
                .store
                .last_isolation_cmd_order
                .get(&agent_id)
                .copied()
                .unwrap_or(0);
            if dispatched_at_ms < prev_order {
                None
            } else {
                self.store
                    .last_isolation_cmd_order
                    .insert(agent_id.clone(), dispatched_at_ms);
                self.prune_isolation_cmd_order(Some(&agent_id));
                Some(IsolationTransition {
                    state,
                    dispatched_at_ms,
                })
            }
        } else {
            None
        };

        self.persist_store()?;
        Ok(RecordedReceipt {
            accepted: true,
            originated_from_parent,
            isolation_transition,
        })
    }

    /// Re-enqueues the retained signed `SET_WORKLOAD_ISOLATION` DSSE command when an isolated agent
    /// reconnects (if still unexpired), returning `true` iff the agent currently has an active
    /// unexpired workload isolation command (`REV-M13`).
    ///
    /// Legacy pre-`v0.1.2` retained isolation documents carrying non-UUID `command_id`s are
    /// unenforceable on upgraded probes; they are logged, pruned from retained state, and return
    /// `false` so operators are warned instead of seeing false-positive isolation status.
    pub fn requeue_workload_isolation_on_reconnect(
        &mut self,
        agent_id: &str,
        now_unix: i64,
    ) -> bool {
        let Some((doc, exp)) = self
            .store
            .workload_isolation_commands
            .get(agent_id)
            .cloned()
        else {
            return false;
        };
        if exp <= now_unix {
            return false;
        }
        if !has_valid_isolation_command_id(&doc) {
            eprintln!(
                "xdr-master warning: pruning legacy retained SET_WORKLOAD_ISOLATION command for agent_id={agent_id} with non-canonical UUID command_id; re-issue isolation with a canonical lowercase UUID"
            );
            self.store.workload_isolation_commands.remove(agent_id);
            if let Err(err) = self.persist_store() {
                eprintln!(
                    "xdr-master warning: failed persisting pruned legacy workload_isolation_commands for agent_id={agent_id}: {err}"
                );
            }
            return false;
        }
        let already_queued = self
            .pending_envelopes
            .get(agent_id)
            .is_some_and(|q| q.iter().any(|existing| existing == &doc));
        if !already_queued {
            self.enqueue_envelope(agent_id, doc);
        }
        true
    }

    /// Returns whether `agent_id` has an active unexpired signed `SET_WORKLOAD_ISOLATION` command
    /// carrying a canonical lowercase non-nil UUID `command_id`.
    pub fn is_workload_isolated(&self, agent_id: &str, now_unix: i64) -> bool {
        self.store
            .workload_isolation_commands
            .get(agent_id)
            .is_some_and(|(doc, exp)| *exp > now_unix && has_valid_isolation_command_id(doc))
    }

    fn record_workload_isolation_if_applicable(
        &mut self,
        envelope: &OpenC2CommandEnvelope,
        doc: &DsseDoc,
        expires_unix: i64,
    ) {
        let effective_isolated = match (envelope.action, &envelope.target) {
            (OpenC2Action::Contain, OpenC2Target::XdrWorkload { .. }) => Some(true),
            (OpenC2Action::Allow, OpenC2Target::XdrWorkload { .. }) => Some(false),
            (OpenC2Action::Set, OpenC2Target::XdrWorkload { isolated }) => Some(*isolated),
            _ => None,
        };
        if let Some(isolated) = effective_isolated {
            if isolated {
                self.store.workload_isolation_commands.insert(
                    envelope.target_agent_id.clone(),
                    (doc.clone(), expires_unix),
                );
            } else {
                self.store
                    .workload_isolation_commands
                    .remove(&envelope.target_agent_id);
            }
        }
    }

    fn prune_dispatched_commands(&mut self, now_unix: i64) {
        while self.store.dispatched_commands.len() > MAX_DISPATCHED_COMMANDS {
            // Prefer evicting oldest terminal command first, then oldest expired, then oldest overall.
            let victim_id = self
                .store
                .dispatched_commands
                .iter()
                .filter(|(_, c)| c.terminal_receipt.is_some())
                .min_by_key(|(_, c)| c.dispatched_at_ms)
                .map(|(id, _)| id.clone())
                .or_else(|| {
                    self.store
                        .dispatched_commands
                        .iter()
                        .filter(|(_, c)| c.expires_unix <= now_unix)
                        .min_by_key(|(_, c)| c.dispatched_at_ms)
                        .map(|(id, _)| id.clone())
                })
                .or_else(|| {
                    self.store
                        .dispatched_commands
                        .iter()
                        .min_by_key(|(_, c)| c.dispatched_at_ms)
                        .map(|(id, _)| id.clone())
                });
            let Some(id) = victim_id else {
                break;
            };
            self.store.dispatched_commands.remove(&id);
        }
    }

    fn prune_terminal_rollouts(&mut self) {
        loop {
            let terminal_count = self
                .store
                .rollouts
                .values()
                .filter(|r| {
                    matches!(
                        r.state,
                        RolloutState::Completed { .. } | RolloutState::Halted { .. }
                    )
                })
                .count();
            if terminal_count <= MAX_TERMINAL_ROLLOUTS {
                break;
            }
            // Prefer evicting oldest Completed rollouts first, preserving Halted audit records longer.
            let victim_id = self
                .store
                .rollouts
                .iter()
                .filter_map(|(id, r)| match r.state {
                    RolloutState::Completed { completed_at_ms } => {
                        Some((id.clone(), completed_at_ms))
                    }
                    _ => None,
                })
                .min_by_key(|(_, ts)| *ts)
                .map(|(id, _)| id)
                .or_else(|| {
                    self.store
                        .rollouts
                        .iter()
                        .filter_map(|(id, r)| match r.state {
                            RolloutState::Halted { halted_at_ms, .. } => {
                                Some((id.clone(), halted_at_ms))
                            }
                            _ => None,
                        })
                        .min_by_key(|(_, ts)| *ts)
                        .map(|(id, _)| id)
                });
            let Some(id) = victim_id else {
                break;
            };
            self.store.rollouts.remove(&id);
        }
    }

    pub fn enqueue_envelope(&mut self, child_id: &str, doc: DsseDoc) {
        self.pending_envelopes
            .entry(child_id.to_string())
            .or_default()
            .push_back(doc);
    }

    /// Enqueues `doc` for `child_id` only if an identical envelope is not already queued.
    pub fn enqueue_envelope_dedup(&mut self, child_id: &str, doc: DsseDoc) {
        let q = self
            .pending_envelopes
            .entry(child_id.to_string())
            .or_default();
        if !q.iter().any(|existing| existing == &doc) {
            q.push_back(doc);
        }
    }

    /// Re-enqueues unsent DSSE envelopes at the front of `child_id`'s queue (preserving FIFO order
    /// when a live gRPC stream channel was full).
    pub fn requeue_envelopes_front(&mut self, child_id: &str, docs: Vec<DsseDoc>) {
        if docs.is_empty() {
            return;
        }
        let q = self
            .pending_envelopes
            .entry(child_id.to_string())
            .or_default();
        for doc in docs.into_iter().rev() {
            q.push_front(doc);
        }
    }

    /// Explicitly sets a per-agent policy override (used by sub-Masters receiving ring-scoped dispatches).
    pub fn set_agent_policy_override(&mut self, agent_id: &str, policy_kind: &str, doc: DsseDoc) {
        self.agent_policy_overrides
            .insert((agent_id.to_string(), policy_kind.to_string()), doc);
    }

    /// Version-aware per-agent override insertion (`R2A-CRIT-01`):
    /// checks the probe's existing `desired_bundle_for_probe(...)` version and ONLY inserts into
    /// `agent_policy_overrides` (returning `true`) when `incoming_version >= existing_version` and
    /// the target agent slot is not suppressed by a higher-or-equal persisted clear tombstone.
    /// Refuses to regress a higher-version persisted baseline (e.g. emergency `Fleet` `v5`) with
    /// a stale ring dispatch (`v2`), while allowing forward-monotonic rollbacks (`rb_ver > target_ver`).
    #[allow(clippy::too_many_arguments)]
    pub fn set_agent_policy_override_if_not_superseded(
        &mut self,
        agent_id: &str,
        probe_layer: pb::ProbeLayer,
        app_name: &str,
        group: &str,
        policy_kind: &str,
        incoming_version: u64,
        doc: DsseDoc,
    ) -> bool {
        if probe_layer == pb::ProbeLayer::Master
            || !layer_matches_policy_kind(probe_layer, policy_kind)
        {
            return false;
        }
        if self.is_superseded_by_cleared_tombstone(
            &PolicyScope::Agent(agent_id.to_string()),
            policy_kind,
            incoming_version,
        ) {
            return false;
        }
        let existing_version = self
            .desired_bundle_for_probe(agent_id, probe_layer, app_name, group, policy_kind)
            .and_then(|existing| extract_bundle_version(&existing))
            .unwrap_or(0);
        if incoming_version < existing_version {
            return false;
        }
        self.agent_policy_overrides
            .insert((agent_id.to_string(), policy_kind.to_string()), doc);
        true
    }

    /// Pops all currently queued DSSE envelopes for `child_id` (used by gRPC stream and HTTP poll).
    pub fn drain_envelopes(&mut self, child_id: &str) -> Vec<DsseDoc> {
        self.pending_envelopes
            .remove(child_id)
            .map(|q| q.into_iter().collect())
            .unwrap_or_default()
    }

    /// Resolves the desired policy bundle for a specific registered probe using strict
    /// layer gating, active/halted override precedence, and version-first / specificity-tiebreak
    /// resolution across persisted scoped slots (`R1-CRIT-02`).
    pub fn desired_bundle_for_probe(
        &self,
        agent_id: &str,
        probe_layer: pb::ProbeLayer,
        app_name: &str,
        group: &str,
        policy_kind: &str,
    ) -> Option<DsseDoc> {
        if probe_layer == pb::ProbeLayer::Master
            || !layer_matches_policy_kind(probe_layer, policy_kind)
        {
            return None;
        }
        if let Some(ov) = self
            .agent_policy_overrides
            .get(&(agent_id.to_string(), policy_kind.to_string()))
        {
            return Some(ov.clone());
        }

        let candidates: [(Option<&DsseDoc>, u8); 4] = [
            (
                self.store
                    .agent_bundles
                    .get(agent_id)
                    .and_then(|m| m.get(policy_kind)),
                3,
            ),
            (
                if policy_kind == POLICY_KIND_APP && !app_name.is_empty() {
                    self.store
                        .service_bundles
                        .get(app_name)
                        .and_then(|m| m.get(policy_kind))
                } else {
                    None
                },
                2,
            ),
            (
                if !group.is_empty() {
                    self.store
                        .group_bundles
                        .get(group)
                        .and_then(|m| m.get(policy_kind))
                } else {
                    None
                },
                1,
            ),
            (self.store.latest_bundles.get(policy_kind), 0),
        ];

        candidates
            .into_iter()
            .filter_map(|(doc_opt, rank)| {
                let doc = doc_opt?;
                let ver = extract_bundle_version(doc).unwrap_or(0);
                Some((ver, rank, doc))
            })
            .max_by_key(|(ver, rank, _)| (*ver, *rank))
            .map(|(_, _, doc)| doc.clone())
    }

    /// Returns desired policy bundle DSSE for `(agent_id, policy_kind)` checking active/halted
    /// overrides first, then version-first resolution across `(agent_bundles[agent_id], latest_bundles)`.
    pub fn desired_bundle_for(&self, agent_id: &str, policy_kind: &str) -> Option<DsseDoc> {
        if let Some(ov) = self
            .agent_policy_overrides
            .get(&(agent_id.to_string(), policy_kind.to_string()))
        {
            return Some(ov.clone());
        }
        let agent_doc = self
            .store
            .agent_bundles
            .get(agent_id)
            .and_then(|m| m.get(policy_kind));
        let fleet_doc = self.store.latest_bundles.get(policy_kind);
        match (agent_doc, fleet_doc) {
            (Some(a), Some(f)) => {
                let va = extract_bundle_version(a).unwrap_or(0);
                let vf = extract_bundle_version(f).unwrap_or(0);
                if (va, 3u8) >= (vf, 0u8) {
                    Some(a.clone())
                } else {
                    Some(f.clone())
                }
            }
            (Some(a), None) => Some(a.clone()),
            (None, Some(f)) => Some(f.clone()),
            (None, None) => None,
        }
    }

    /// Returns `true` iff a persisted scope-clear tombstone for `(scope, policy_kind)` has
    /// `cleared_max_version >= version`, meaning `version` was already cleared and must not be
    /// resurrected by a stale cascaded envelope (`R2A-HIGH-03`).
    pub fn is_superseded_by_cleared_tombstone(
        &self,
        scope: &PolicyScope,
        policy_kind: &str,
        version: u64,
    ) -> bool {
        if *scope == PolicyScope::Fleet {
            return false;
        }
        self.store
            .cleared_scopes
            .get(&scope.canonical_string())
            .and_then(|m| m.get(policy_kind))
            .is_some_and(|&cleared_ver| version <= cleared_ver)
    }

    /// Returns all persisted monotonic scope-clear tombstones `(canonical_scope, policy_kind, cleared_max_version)`
    /// for sub-Master reconnect catch-up replay BEFORE active persisted bundles (`R2A-HIGH-03`).
    pub fn persisted_cleared_scope_tombstones(&self) -> Vec<(String, String, u64)> {
        let mut out = Vec::new();
        for (scope_str, inner) in &self.store.cleared_scopes {
            for (kind, &ver) in inner {
                out.push((scope_str.clone(), kind.clone(), ver));
            }
        }
        out
    }

    /// Returns persisted tombstones matching `(canonical_scope, policy_kind)` if any.
    pub fn cleared_scope_tombstones_for(
        &self,
        canonical_scope: &str,
        policy_kind: Option<&str>,
    ) -> Vec<(String, u64)> {
        let Some(inner) = self.store.cleared_scopes.get(canonical_scope) else {
            return Vec::new();
        };
        if let Some(kind) = policy_kind {
            inner
                .get(kind)
                .map(|&v| vec![(kind.to_string(), v)])
                .unwrap_or_default()
        } else {
            inner.iter().map(|(k, &v)| (k.clone(), v)).collect()
        }
    }

    fn record_cleared_scope_tombstone(
        &mut self,
        canonical_scope: &str,
        policy_kind: &str,
        max_version: u64,
    ) -> bool {
        if let Some(existing) = self
            .store
            .cleared_scopes
            .get(canonical_scope)
            .and_then(|m| m.get(policy_kind))
        {
            if max_version <= *existing {
                return false;
            }
            if let Some(inner) = self.store.cleared_scopes.get_mut(canonical_scope) {
                inner.insert(policy_kind.to_string(), max_version);
            }
            return true;
        }

        // Evict lowest-version tombstone(s) if at capacity (R2A-HIGH-03).
        while self.total_cleared_scope_tombstones() >= MAX_CLEARED_SCOPE_TOMBSTONES {
            let victim = self
                .store
                .cleared_scopes
                .iter()
                .flat_map(|(s, inner)| inner.iter().map(move |(k, &v)| (v, s.clone(), k.clone())))
                .min_by(|a, b| {
                    a.0.cmp(&b.0)
                        .then_with(|| a.1.cmp(&b.1))
                        .then_with(|| a.2.cmp(&b.2))
                })
                .map(|(_, s, k)| (s, k));
            let Some((vic_scope, vic_kind)) = victim else {
                break;
            };
            if let Some(inner) = self.store.cleared_scopes.get_mut(&vic_scope) {
                inner.remove(&vic_kind);
                if inner.is_empty() {
                    self.store.cleared_scopes.remove(&vic_scope);
                }
            }
        }

        self.store
            .cleared_scopes
            .entry(canonical_scope.to_string())
            .or_default()
            .insert(policy_kind.to_string(), max_version);
        true
    }

    fn total_cleared_scope_tombstones(&self) -> usize {
        self.store.cleared_scopes.values().map(BTreeMap::len).sum()
    }

    fn clear_tombstone_if_superseded(
        &mut self,
        canonical_scope: &str,
        policy_kind: &str,
        new_version: u64,
    ) -> bool {
        let Some(inner) = self.store.cleared_scopes.get_mut(canonical_scope) else {
            return false;
        };
        let removed = if inner
            .get(policy_kind)
            .is_some_and(|&cleared_ver| new_version > cleared_ver)
        {
            inner.remove(policy_kind).is_some()
        } else {
            false
        };
        if inner.is_empty() {
            self.store.cleared_scopes.remove(canonical_scope);
        }
        removed
    }

    /// Persists a cascaded `PAYLOAD_TYPE_POLICY_BUNDLE` received from parent Master monotonically
    /// into `latest_bundles` / `service_bundles` / `group_bundles` / `agent_bundles`, honors
    /// persisted scope-clear tombstones (`R2A-HIGH-03`), AND removes superseded in-memory
    /// `agent_policy_overrides` (`override_version <= version`) matching `scope` (`R1-CRIT-02`, `R1-HIGH-03`).
    pub fn record_cascaded_policy_bundle(
        &mut self,
        scope: &PolicyScope,
        policy_kind: &str,
        version: u64,
        doc: DsseDoc,
    ) -> Result<(), String> {
        if self.is_superseded_by_cleared_tombstone(scope, policy_kind, version) {
            return Ok(());
        }
        let updated = match scope {
            PolicyScope::Fleet => {
                upsert_fleet_bundle(&mut self.store.latest_bundles, policy_kind, doc, version)
            }
            PolicyScope::Service(svc) => upsert_scoped_bundle(
                &mut self.store.service_bundles,
                MAX_SCOPED_SERVICE_BUNDLES,
                svc,
                policy_kind,
                doc,
                version,
            )?,
            PolicyScope::Group(grp) => upsert_scoped_bundle(
                &mut self.store.group_bundles,
                MAX_SCOPED_GROUP_BUNDLES,
                grp,
                policy_kind,
                doc,
                version,
            )?,
            PolicyScope::Agent(id) => upsert_scoped_bundle(
                &mut self.store.agent_bundles,
                MAX_SCOPED_AGENT_BUNDLES,
                id,
                policy_kind,
                doc,
                version,
            )?,
        };
        let tombstone_removed = if *scope != PolicyScope::Fleet {
            self.clear_tombstone_if_superseded(&scope.canonical_string(), policy_kind, version)
        } else {
            false
        };

        // Remove superseded in-memory overrides matching `scope` whose version <= `version`
        // (unless owned by a local active/paused/un-superseded halted-rollback rollout).
        let to_remove: Vec<(String, String)> = self
            .agent_policy_overrides
            .iter()
            .filter_map(|((aid, kind), existing)| {
                if kind != policy_kind {
                    return None;
                }
                let existing_ver = extract_bundle_version(existing).unwrap_or(0);
                if existing_ver > version {
                    return None;
                }
                let scope_matches = match scope {
                    PolicyScope::Fleet => true,
                    PolicyScope::Agent(id) => aid == id,
                    PolicyScope::Service(_) | PolicyScope::Group(_) => {
                        extract_bundle_payload(existing)
                            .and_then(|p| parse_policy_scope(&p.scope, Some(kind)).ok())
                            .as_ref()
                            == Some(scope)
                    }
                };
                if !scope_matches {
                    return None;
                }
                if self.is_agent_claimed_by_other_active_rollout(None, aid, kind) {
                    return None;
                }
                Some((aid.clone(), kind.clone()))
            })
            .collect();
        for key in to_remove {
            self.agent_policy_overrides.remove(&key);
        }

        if updated || tombstone_removed {
            self.persist_store()?;
        }
        Ok(())
    }

    /// Removes superseded in-memory overrides (`override_version <= min_version`) for an explicit
    /// list of matching direct leaf probes (e.g. direct probes whose `app_name` or `group` matched
    /// a cascaded `Service`/`Group` policy bundle).
    pub fn clear_superseded_overrides_for_agents(
        &mut self,
        agents: &[String],
        policy_kind: &str,
        min_version: u64,
    ) {
        for aid in agents {
            let key = (aid.clone(), policy_kind.to_string());
            let should_remove = self
                .agent_policy_overrides
                .get(&key)
                .is_some_and(|existing| {
                    extract_bundle_version(existing).unwrap_or(0) <= min_version
                })
                && !self.is_agent_claimed_by_other_active_rollout(None, aid, policy_kind);
            if should_remove {
                self.agent_policy_overrides.remove(&key);
            }
        }
    }

    /// Clears persisted scoped policy entries for a non-fleet `PolicyScope` (optionally restricted to
    /// a single `policy_kind`), rejecting `"fleet"` (`InvalidArgument`) and blocking if any active,
    /// paused, or un-superseded halted-with-rollback rollout targets that scope (`Conflict`)
    /// (`R1-CRIT-02`, `R2A-HIGH-01`, `R2A-HIGH-02`, `R2A-HIGH-03`).
    pub fn clear_policy_scope(
        &mut self,
        raw_scope: &str,
        policy_kind: Option<&str>,
    ) -> Result<PolicyScopeClearResult, PolicyScopeClearError> {
        self.clear_policy_scope_with_max_version(raw_scope, policy_kind, None)
            .map(|(res, _)| res)
    }

    /// Version-bounded variant of [`Self::clear_policy_scope`] used by Admin clears (`max_version = None`)
    /// and cascaded `PAYLOAD_TYPE_MASTER_SCOPE_CLEAR` envelopes (`max_version = Some(cleared_max_version)`).
    /// Returns `(result, recorded_tombstones)` where `recorded_tombstones` lists `(policy_kind, cleared_max_version)`
    /// entries to propagate downward to sub-Masters (`R2A-HIGH-03`).
    pub fn clear_policy_scope_with_max_version(
        &mut self,
        raw_scope: &str,
        policy_kind: Option<&str>,
        max_version: Option<u64>,
    ) -> Result<(PolicyScopeClearResult, Vec<(String, u64)>), PolicyScopeClearError> {
        if let Some(kind) = policy_kind
            && !is_supported_policy_kind(kind)
        {
            return Err(PolicyScopeClearError::InvalidArgument(format!(
                "unsupported policy_kind {kind:?}"
            )));
        }
        let scope = parse_policy_scope(raw_scope, policy_kind)
            .map_err(PolicyScopeClearError::InvalidArgument)?;
        if scope == PolicyScope::Fleet {
            return Err(PolicyScopeClearError::InvalidArgument(
                "clearing global fleet baseline scope is forbidden".into(),
            ));
        }

        let check_agent = match &scope {
            PolicyScope::Agent(id) => Some(id.as_str()),
            _ => None,
        };
        for (rid, rec) in &self.store.rollouts {
            let is_blocking = match &rec.state {
                RolloutState::InProgress { .. } | RolloutState::PausedAwaitingQuorum { .. } => true,
                RolloutState::Halted {
                    rollback_dispatched: true,
                    ..
                } => self.is_halted_rollback_active(rec, check_agent),
                _ => false,
            };
            if !is_blocking {
                continue;
            }
            if policy_kind.is_some_and(|k| k != rec.policy_kind) {
                continue;
            }
            if rollout_targets_scope(rec, &scope) {
                return Err(PolicyScopeClearError::Conflict(format!(
                    "cannot clear scope {} while rollout {rid:?} is active or holds un-superseded rollback state",
                    scope.canonical_string()
                )));
            }
        }

        let canonical_scope = scope.canonical_string();
        let mut removed_count = 0usize;
        let mut cleared_version: Option<u64> = None;
        let mut removed_kinds: Vec<(String, u64)> = Vec::new();
        let mut retained_newer_kinds: BTreeSet<String> = BTreeSet::new();

        {
            let (target_map, outer_key) = match &scope {
                PolicyScope::Agent(id) => (&mut self.store.agent_bundles, id.as_str()),
                PolicyScope::Service(svc) => (&mut self.store.service_bundles, svc.as_str()),
                PolicyScope::Group(grp) => (&mut self.store.group_bundles, grp.as_str()),
                PolicyScope::Fleet => unreachable!(),
            };

            if let Some(kind) = policy_kind {
                if let Some(inner) = target_map.get_mut(outer_key) {
                    if let Some(stored_doc) = inner.get(kind) {
                        let stored_ver = extract_bundle_version(stored_doc).unwrap_or(0);
                        if max_version.is_none_or(|mv| stored_ver <= mv) {
                            inner.remove(kind);
                            removed_count += 1;
                            removed_kinds.push((kind.to_string(), stored_ver));
                            if stored_ver > 0 {
                                cleared_version = Some(
                                    cleared_version.map_or(stored_ver, |cur| cur.max(stored_ver)),
                                );
                            }
                        } else {
                            retained_newer_kinds.insert(kind.to_string());
                        }
                    }
                    if inner.is_empty() {
                        target_map.remove(outer_key);
                    }
                }
            } else if let Some(inner) = target_map.get_mut(outer_key) {
                let mut to_remove_keys = Vec::new();
                for (k, stored_doc) in inner.iter() {
                    let stored_ver = extract_bundle_version(stored_doc).unwrap_or(0);
                    if max_version.is_none_or(|mv| stored_ver <= mv) {
                        to_remove_keys.push((k.clone(), stored_ver));
                    } else {
                        retained_newer_kinds.insert(k.clone());
                    }
                }
                for (k, stored_ver) in to_remove_keys {
                    inner.remove(&k);
                    removed_count += 1;
                    removed_kinds.push((k, stored_ver));
                    if stored_ver > 0 {
                        cleared_version =
                            Some(cleared_version.map_or(stored_ver, |cur| cur.max(stored_ver)));
                    }
                }
                if inner.is_empty() {
                    target_map.remove(outer_key);
                }
            }
        }

        // Record persisted monotonic tombstones (R2A-HIGH-03).
        let mut tombstones_to_propagate: Vec<(String, u64)> = Vec::new();
        let mut tombstone_changed = false;
        if let Some(kind) = policy_kind {
            if !retained_newer_kinds.contains(kind) {
                let removed_ver = removed_kinds
                    .iter()
                    .find(|(k, _)| k == kind)
                    .map(|(_, v)| *v)
                    .filter(|&v| v > 0);
                let tomb_ver = match (removed_ver, max_version) {
                    (Some(rv), Some(mv)) => Some(rv.max(mv)),
                    (Some(rv), None) => Some(rv),
                    (None, Some(mv)) => Some(mv),
                    (None, None) => None,
                };
                if let Some(tv) = tomb_ver {
                    if self.record_cleared_scope_tombstone(&canonical_scope, kind, tv) {
                        tombstone_changed = true;
                    }
                    let effective = self
                        .store
                        .cleared_scopes
                        .get(&canonical_scope)
                        .and_then(|m| m.get(kind))
                        .copied()
                        .unwrap_or(tv);
                    tombstones_to_propagate.push((kind.to_string(), effective));
                }
            }
        } else {
            for (k, rv) in &removed_kinds {
                let tv = max_version.map_or(*rv, |mv| mv.max(*rv));
                if tv > 0 {
                    if self.record_cleared_scope_tombstone(&canonical_scope, k, tv) {
                        tombstone_changed = true;
                    }
                    let effective = self
                        .store
                        .cleared_scopes
                        .get(&canonical_scope)
                        .and_then(|m| m.get(k))
                        .copied()
                        .unwrap_or(tv);
                    tombstones_to_propagate.push((k.clone(), effective));
                }
            }
            // Transit sub-Master with no local stored bundle still records & forwards versioned tombstones.
            if let Some(mv) = max_version
                && removed_kinds.is_empty()
            {
                let applicable_kinds: &[&str] = match &scope {
                    PolicyScope::Service(_) => &[POLICY_KIND_APP],
                    PolicyScope::Group(_) | PolicyScope::Agent(_) => &[
                        POLICY_KIND_LSM,
                        POLICY_KIND_APP,
                        POLICY_KIND_NETWORK,
                        POLICY_KIND_AGENT_CONFIG,
                    ],
                    PolicyScope::Fleet => &[],
                };
                for &k in applicable_kinds {
                    if !retained_newer_kinds.contains(k) {
                        if self.record_cleared_scope_tombstone(&canonical_scope, k, mv) {
                            tombstone_changed = true;
                        }
                        let effective = self
                            .store
                            .cleared_scopes
                            .get(&canonical_scope)
                            .and_then(|m| m.get(k))
                            .copied()
                            .unwrap_or(mv);
                        tombstones_to_propagate.push((k.to_string(), effective));
                    }
                }
            }
        }

        // Defense-in-depth (R2A-HIGH-02): drop stale in-memory overrides belonging to this cleared scope,
        // NEVER removing any `(aid, kind)` claimed by an active/paused/un-superseded halted-rollback rollout
        // or exceeding `max_version`!
        let overrides_to_remove: Vec<(String, String)> = self
            .agent_policy_overrides
            .iter()
            .filter_map(|((aid, kind), doc)| {
                if policy_kind.is_some_and(|k| k != kind) {
                    return None;
                }
                if let Some(mv) = max_version {
                    let ov_ver = extract_bundle_version(doc).unwrap_or(0);
                    if ov_ver > mv {
                        return None;
                    }
                }
                let matches_scope = match &scope {
                    PolicyScope::Agent(id) => aid == id,
                    PolicyScope::Service(_) | PolicyScope::Group(_) => {
                        let doc_scope = extract_bundle_payload(doc)
                            .and_then(|p| parse_policy_scope(&p.scope, Some(kind)).ok());
                        doc_scope.as_ref() == Some(&scope)
                    }
                    PolicyScope::Fleet => false,
                };
                if !matches_scope {
                    return None;
                }
                if self.is_agent_claimed_by_other_active_rollout(None, aid, kind) {
                    return None;
                }
                Some((aid.clone(), kind.clone()))
            })
            .collect();
        for key in overrides_to_remove {
            self.agent_policy_overrides.remove(&key);
        }

        if removed_count > 0 || tombstone_changed {
            self.persist_store()
                .map_err(PolicyScopeClearError::Internal)?;
        }

        Ok((
            PolicyScopeClearResult {
                cleared: removed_count > 0,
                scope: canonical_scope,
                removed_count,
                cleared_version,
            },
            tombstones_to_propagate,
        ))
    }

    /// Collects all persisted bundles a reconnecting sub-Master needs to catch up (`R1-HIGH-03`, `R2A-CRIT-01`):
    /// - First element: raw `PAYLOAD_TYPE_POLICY_BUNDLE` docs whose inner cryptographic `PolicyScope`
    ///   matches their storage slot (`Fleet`, `Group`, `Service`, and non-superseded descendant `Agent(id)`),
    ///   safe for direct persistence on the sub-Master without scope widening;
    /// - Second element: `(descendant_agent_id, doc)` pairs for explicit-subset `agent_bundles` whose
    ///   inner `PolicyScope` is broader than `Agent(id)` (e.g. `"fleet"` from `ring_targets`), which
    ///   the caller wraps in `MasterRingDispatchPayload` so they never widen globally on sub-Masters.
    /// - Any `agent_bundles[aid][kind]` whose `policy_version` is strictly lower than the highest
    ///   persisted baseline across `latest_bundles[kind]` (and matching `group_bundles`/`service_bundles`
    ///   when probe metadata is known from `fleet`/`cascade`) is OMITTED so reconnect catch-up NEVER
    ///   resurrects stale `agent_policy_overrides` over a higher-version baseline (`R2A-CRIT-01`).
    pub fn persisted_bundles_for_submaster_catchup(
        &self,
        descendant_ids: &BTreeSet<String>,
        fleet: &FleetRegistry,
        cascade: &CascadeManager,
    ) -> (Vec<DsseDoc>, Vec<(String, DsseDoc)>) {
        let mut raw_docs = Vec::new();
        let mut wrapped_agent_docs = Vec::new();

        for (kind, doc) in &self.store.latest_bundles {
            if extract_bundle_payload(doc)
                .and_then(|p| parse_policy_scope(&p.scope, Some(kind)).ok())
                == Some(PolicyScope::Fleet)
            {
                raw_docs.push(doc.clone());
            }
        }
        for (grp, inner) in &self.store.group_bundles {
            for (kind, doc) in inner {
                if extract_bundle_payload(doc)
                    .and_then(|p| parse_policy_scope(&p.scope, Some(kind)).ok())
                    == Some(PolicyScope::Group(grp.clone()))
                {
                    raw_docs.push(doc.clone());
                }
            }
        }
        for (svc, inner) in &self.store.service_bundles {
            for (kind, doc) in inner {
                if extract_bundle_payload(doc)
                    .and_then(|p| parse_policy_scope(&p.scope, Some(kind)).ok())
                    == Some(PolicyScope::Service(svc.clone()))
                {
                    raw_docs.push(doc.clone());
                }
            }
        }
        for aid in descendant_ids {
            if let Some(inner) = self.store.agent_bundles.get(aid) {
                let meta = probe_meta_known(aid, fleet, cascade);
                for (kind, doc) in inner {
                    let doc_ver = extract_bundle_version(doc).unwrap_or(0);
                    let mut baseline_ver = self
                        .store
                        .latest_bundles
                        .get(kind)
                        .and_then(extract_bundle_version)
                        .unwrap_or(0);
                    if let Some((_, ref app_name, ref group)) = meta {
                        if !group.is_empty()
                            && let Some(g_ver) = self
                                .store
                                .group_bundles
                                .get(group)
                                .and_then(|m| m.get(kind))
                                .and_then(extract_bundle_version)
                        {
                            baseline_ver = baseline_ver.max(g_ver);
                        }
                        if kind == POLICY_KIND_APP
                            && !app_name.is_empty()
                            && let Some(s_ver) = self
                                .store
                                .service_bundles
                                .get(app_name)
                                .and_then(|m| m.get(kind))
                                .and_then(extract_bundle_version)
                        {
                            baseline_ver = baseline_ver.max(s_ver);
                        }
                    }
                    if doc_ver < baseline_ver {
                        continue;
                    }
                    let parsed = extract_bundle_payload(doc)
                        .and_then(|p| parse_policy_scope(&p.scope, Some(kind)).ok());
                    if parsed == Some(PolicyScope::Agent(aid.clone())) {
                        raw_docs.push(doc.clone());
                    } else {
                        wrapped_agent_docs.push((aid.clone(), doc.clone()));
                    }
                }
            }
        }
        (raw_docs, wrapped_agent_docs)
    }

    fn is_agent_claimed_by_other_active_rollout(
        &self,
        exclude_rollout_id: Option<&str>,
        agent_id: &str,
        policy_kind: &str,
    ) -> bool {
        self.store.rollouts.iter().any(|(other_id, other)| {
            if exclude_rollout_id.is_some_and(|ex| other_id == ex)
                || other.policy_kind != policy_kind
            {
                return false;
            }
            match &other.state {
                RolloutState::InProgress { .. } | RolloutState::PausedAwaitingQuorum { .. } => {
                    other.dispatched_agents.contains(agent_id)
                }
                RolloutState::Halted {
                    rollback_dispatched: true,
                    ..
                } => {
                    other.rollback_agents.contains(agent_id)
                        && self.is_halted_rollback_active(other, Some(agent_id))
                }
                _ => false,
            }
        })
    }

    pub fn latest_fleet_bundle(&self, policy_kind: &str) -> Option<&DsseDoc> {
        self.store.latest_bundles.get(policy_kind)
    }

    pub fn scoped_service_bundle(&self, service: &str, policy_kind: &str) -> Option<&DsseDoc> {
        self.store
            .service_bundles
            .get(service)
            .and_then(|m| m.get(policy_kind))
    }

    pub fn scoped_group_bundle(&self, group: &str, policy_kind: &str) -> Option<&DsseDoc> {
        self.store
            .group_bundles
            .get(group)
            .and_then(|m| m.get(policy_kind))
    }

    pub fn scoped_agent_bundle(&self, agent_id: &str, policy_kind: &str) -> Option<&DsseDoc> {
        self.store
            .agent_bundles
            .get(agent_id)
            .and_then(|m| m.get(policy_kind))
    }

    pub fn agent_override_for(&self, agent_id: &str, policy_kind: &str) -> Option<&DsseDoc> {
        self.agent_policy_overrides
            .get(&(agent_id.to_string(), policy_kind.to_string()))
    }

    pub fn latest_trust_rotation(&self) -> Option<DsseDoc> {
        self.store.latest_trust_rotation.clone()
    }

    pub fn get_rollout(&self, rollout_id: &str) -> Option<&RolloutRecord> {
        self.store.rollouts.get(rollout_id)
    }

    pub fn all_rollouts(&self) -> Vec<RolloutRecord> {
        self.store.rollouts.values().cloned().collect()
    }

    pub fn get_command(&self, command_id: &str) -> Option<&DispatchedCommand> {
        self.store.dispatched_commands.get(command_id)
    }

    pub fn all_commands(&self) -> Vec<DispatchedCommand> {
        self.store.dispatched_commands.values().cloned().collect()
    }

    fn persist_store(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(&self.store)
            .map_err(|e| format!("failed to serialize rollout store: {e}"))?;
        write_atomic(&self.rollouts_path, &bytes).map_err(|e| {
            format!(
                "failed to atomically persist {}: {e}",
                self.rollouts_path.display()
            )
        })
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn now_unix() -> i64 {
        unix_now_secs()
    }
}

fn verify_bundle_inline_consistency(
    kind: &str,
    bundle_payload: &PolicyBundlePayload,
    inline_json: &str,
    outer_version: u64,
) -> Result<(), String> {
    if outer_version > 0 && outer_version != bundle_payload.policy_version {
        return Err(format!(
            "OpenC2 {kind} outer policy_version ({outer_version}) conflicts with signed bundle_dsse policy_version ({})",
            bundle_payload.policy_version
        ));
    }
    if !inline_json.trim().is_empty() && inline_json != bundle_payload.raw_policy {
        return Err(format!(
            "OpenC2 {kind} supplies non-empty inline policy/config JSON that conflicts with signed bundle_dsse payload"
        ));
    }
    Ok(())
}

/// Runs the exact Tier 1 static compiler & anti-self-lockout verifier for each policy kind
/// and enforces inner-vs-outer `policy_version` equality.
pub fn compile_and_check_inner_version(
    policy_kind: &str,
    outer_version: u64,
    raw_policy: &str,
) -> Result<(), String> {
    match policy_kind {
        POLICY_KIND_LSM => {
            let pol: xdr_lsm_policy::LsmPolicy = serde_json::from_str(raw_policy)
                .map_err(|e| format!("invalid LsmPolicy JSON: {e}"))?;
            if pol.version != outer_version {
                return Err(format!(
                    "LsmPolicy inner version ({}) != outer DSSE policy_version ({outer_version})",
                    pol.version
                ));
            }
            xdr_lsm_policy::compiler::compile_with_protected_exes(
                &pol,
                STANDARD_PROTECTED_AGENT_EXES,
            )
            .map_err(|e| format!("xdr-lsm-policy pre-flight compile failed: {e}"))?;
            Ok(())
        }
        POLICY_KIND_APP => {
            let pol = xdr_appsec_engine::AppSecPolicy::from_json_str(raw_policy)
                .map_err(|e| format!("invalid AppSecPolicy JSON: {e}"))?;
            if pol.version != outer_version {
                return Err(format!(
                    "AppSecPolicy inner version ({}) != outer DSSE policy_version ({outer_version})",
                    pol.version
                ));
            }
            xdr_appsec_engine::CompiledAppPolicy::compile(pol)
                .map_err(|e| format!("xdr-appsec-engine pre-flight compile failed: {e}"))?;
            Ok(())
        }
        POLICY_KIND_NETWORK => {
            let pol: xdr_netsec_engine::NetSecPolicy = serde_json::from_str(raw_policy)
                .map_err(|e| format!("invalid NetSecPolicy JSON: {e}"))?;
            if pol.policy_version != outer_version {
                return Err(format!(
                    "NetSecPolicy inner policy_version ({}) != outer DSSE policy_version ({outer_version})",
                    pol.policy_version
                ));
            }
            xdr_netsec_engine::CompiledNetSecPolicy::compile(pol)
                .map_err(|e| format!("xdr-netsec-engine pre-flight compile failed: {e}"))?;
            Ok(())
        }
        POLICY_KIND_AGENT_CONFIG => {
            let val: serde_json::Value = serde_json::from_str(raw_policy)
                .map_err(|e| format!("invalid agent_config JSON: {e}"))?;
            if !val.is_object() {
                return Err("agent_config must be a JSON object".into());
            }
            if let Some(inner_v) = val
                .get("version")
                .or_else(|| val.get("config_version"))
                .and_then(|v| v.as_u64())
                && inner_v != outer_version
            {
                return Err(format!(
                    "agent_config inner version ({inner_v}) != outer policy_version ({outer_version})"
                ));
            }
            Ok(())
        }
        other => Err(format!("unsupported policy_kind {other:?}")),
    }
}

/// Returns `true` iff `layer` is eligible to receive policies of `policy_kind`.
pub fn layer_matches_policy_kind(layer: pb::ProbeLayer, policy_kind: &str) -> bool {
    match policy_kind {
        POLICY_KIND_LSM => matches!(
            layer,
            pb::ProbeLayer::Host | pb::ProbeLayer::Cloud | pb::ProbeLayer::Unspecified
        ),
        POLICY_KIND_APP => layer == pb::ProbeLayer::Application,
        POLICY_KIND_NETWORK => layer == pb::ProbeLayer::Network,
        POLICY_KIND_AGENT_CONFIG => matches!(
            layer,
            pb::ProbeLayer::Host | pb::ProbeLayer::Cloud | pb::ProbeLayer::Unspecified
        ),
        _ => layer != pb::ProbeLayer::Master,
    }
}

pub(crate) fn extract_bundle_payload(doc: &DsseDoc) -> Option<PolicyBundlePayload> {
    let pb_env = doc.to_pb().ok()?;
    serde_json::from_slice::<PolicyBundlePayload>(&pb_env.payload).ok()
}

pub(crate) fn extract_bundle_version(doc: &DsseDoc) -> Option<u64> {
    extract_bundle_payload(doc).map(|p| p.policy_version)
}

fn is_supported_policy_kind(kind: &str) -> bool {
    matches!(
        kind,
        POLICY_KIND_LSM | POLICY_KIND_APP | POLICY_KIND_NETWORK | POLICY_KIND_AGENT_CONFIG
    )
}

fn upsert_fleet_bundle(
    map: &mut BTreeMap<String, DsseDoc>,
    policy_kind: &str,
    doc: DsseDoc,
    new_version: u64,
) -> bool {
    if let Some(existing) = map.get(policy_kind)
        && let Some(existing_ver) = extract_bundle_version(existing)
        && new_version < existing_ver
    {
        return false;
    }
    map.insert(policy_kind.to_string(), doc);
    true
}

fn upsert_scoped_bundle(
    map: &mut BTreeMap<String, BTreeMap<String, DsseDoc>>,
    max_outer: usize,
    outer_key: &str,
    policy_kind: &str,
    doc: DsseDoc,
    new_version: u64,
) -> Result<bool, String> {
    if !map.contains_key(outer_key) && map.len() >= max_outer {
        return Err(format!(
            "scoped policy bundle store cap exceeded ({max_outer} distinct keys)"
        ));
    }
    let inner = map.entry(outer_key.to_string()).or_default();
    if let Some(existing) = inner.get(policy_kind)
        && let Some(existing_ver) = extract_bundle_version(existing)
        && new_version < existing_ver
    {
        return Ok(false);
    }
    inner.insert(policy_kind.to_string(), doc);
    Ok(true)
}

fn probe_meta_known(
    id: &str,
    fleet: &FleetRegistry,
    cascade: &CascadeManager,
) -> Option<(pb::ProbeLayer, String, String)> {
    if let Some(p) = fleet.get(id) {
        Some((p.probe_layer_enum(), p.app_name.clone(), p.group.clone()))
    } else if let Some(r) = cascade.get_route(id) {
        let layer = pb::ProbeLayer::try_from(r.probe_layer).unwrap_or(pb::ProbeLayer::Unspecified);
        let grp = if r.group.is_empty() {
            xdr_proto::DEFAULT_GROUP.to_string()
        } else {
            r.group.clone()
        };
        Some((layer, r.app_name.clone(), grp))
    } else {
        None
    }
}

fn probe_matches_scope_and_group(
    layer: pb::ProbeLayer,
    app_name: &str,
    group: &str,
    policy_kind: &str,
    target_scope: &PolicyScope,
    target_group: &str,
) -> bool {
    if layer == pb::ProbeLayer::Master || !layer_matches_policy_kind(layer, policy_kind) {
        return false;
    }
    match target_scope {
        PolicyScope::Fleet => target_group == "*" || group == target_group,
        PolicyScope::Service(svc) => policy_kind == POLICY_KIND_APP && app_name == svc,
        PolicyScope::Group(grp) => group == grp && (target_group == "*" || target_group == grp),
        PolicyScope::Agent(_) => true,
    }
}

fn validate_rollout_scope_against_cb(
    target_scope: &PolicyScope,
    policy_kind: &str,
    cb: &CircuitBreakerPolicy,
    fleet: &FleetRegistry,
    cascade: &CascadeManager,
) -> Result<(), String> {
    // R2A-MED-03: fail-closed validation of EVERY explicit ring_targets agent_id.
    for id in cb.ring_targets.values().flatten() {
        xdr_proto::parse_scope_target_name("ring_targets agent_id", id)?;
    }

    match target_scope {
        PolicyScope::Service(svc) => {
            if policy_kind != POLICY_KIND_APP {
                return Err(format!(
                    "service scope {svc:?} is only allowed for {POLICY_KIND_APP:?}, got {policy_kind:?}"
                ));
            }
            if cb.target_group != "*" {
                return Err(format!(
                    "service-scoped rollout ({svc:?}) requires circuit_breaker.target_group == \"*\", got {:?}",
                    cb.target_group
                ));
            }
            for id in cb.ring_targets.values().flatten() {
                if let Some((layer, app_name, _)) = probe_meta_known(id, fleet, cascade) {
                    if !layer_matches_policy_kind(layer, policy_kind) {
                        return Err(format!(
                            "ring_targets probe {id:?} layer {layer:?} does not match policy_kind {policy_kind:?}"
                        ));
                    }
                    if app_name != *svc {
                        return Err(format!(
                            "ring_targets probe {id:?} app_name {app_name:?} does not match service scope {svc:?}"
                        ));
                    }
                }
            }
        }
        PolicyScope::Group(grp) => {
            if cb.target_group != "*" && cb.target_group != *grp {
                return Err(format!(
                    "group-scoped rollout ({grp:?}) conflicts with circuit_breaker.target_group {:?}",
                    cb.target_group
                ));
            }
            for id in cb.ring_targets.values().flatten() {
                if let Some((layer, _, group)) = probe_meta_known(id, fleet, cascade) {
                    if !layer_matches_policy_kind(layer, policy_kind) {
                        return Err(format!(
                            "ring_targets probe {id:?} layer {layer:?} does not match policy_kind {policy_kind:?}"
                        ));
                    }
                    if group != *grp {
                        return Err(format!(
                            "ring_targets probe {id:?} group {group:?} does not match group scope {grp:?}"
                        ));
                    }
                }
            }
        }
        PolicyScope::Agent(id) => {
            if cb.target_group != "*" {
                return Err(format!(
                    "agent-scoped rollout ({id:?}) requires circuit_breaker.target_group == \"*\", got {:?}",
                    cb.target_group
                ));
            }
            if !cb.ring_targets.is_empty() {
                for listed in cb.ring_targets.values().flatten() {
                    if listed != id {
                        return Err(format!(
                            "agent-scoped rollout ({id:?}) conflicts with ring_targets entry {listed:?}"
                        ));
                    }
                    if let Some((layer, _, _)) = probe_meta_known(listed, fleet, cascade)
                        && !layer_matches_policy_kind(layer, policy_kind)
                    {
                        return Err(format!(
                            "ring_targets probe {listed:?} layer {layer:?} does not match policy_kind {policy_kind:?}"
                        ));
                    }
                }
            }
        }
        PolicyScope::Fleet => {
            if cb.target_group != "*" {
                // R2A-MED-01: forbid group-filtered Fleet split-brain; enforce end-to-end cryptographic
                // group binding by requiring `scope = "group:<target_group>"` when ring_targets is empty.
                if cb.ring_targets.is_empty() {
                    return Err(format!(
                        "fleet-scoped rollout cannot filter by circuit_breaker.target_group ({:?}) without explicit ring_targets; sign the policy bundle with scope \"group:{}\" for end-to-end cryptographic group binding",
                        cb.target_group, cb.target_group
                    ));
                }
                xdr_proto::parse_group_name(&cb.target_group)?;
            }
            for id in cb.ring_targets.values().flatten() {
                if let Some((layer, _, group)) = probe_meta_known(id, fleet, cascade) {
                    if !layer_matches_policy_kind(layer, policy_kind) {
                        return Err(format!(
                            "ring_targets probe {id:?} layer {layer:?} does not match policy_kind {policy_kind:?}"
                        ));
                    }
                    if cb.target_group != "*" && group != cb.target_group {
                        return Err(format!(
                            "ring_targets probe {id:?} group {group:?} does not match circuit_breaker.target_group {:?}",
                            cb.target_group
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn rollout_targets_scope(rec: &RolloutRecord, clear_scope: &PolicyScope) -> bool {
    let rec_scope = extract_bundle_payload(&rec.target_bundle)
        .and_then(|p| parse_policy_scope(&p.scope, Some(&rec.policy_kind)).ok());
    match clear_scope {
        PolicyScope::Fleet => rec_scope == Some(PolicyScope::Fleet),
        PolicyScope::Service(svc) => rec_scope.as_ref() == Some(&PolicyScope::Service(svc.clone())),
        PolicyScope::Group(grp) => {
            rec_scope.as_ref() == Some(&PolicyScope::Group(grp.clone()))
                || (rec_scope == Some(PolicyScope::Fleet)
                    && rec.circuit_breaker.ring_targets.is_empty()
                    && rec.circuit_breaker.target_group == *grp)
        }
        PolicyScope::Agent(id) => {
            // R2A-HIGH-02: check unconditionally across both explicit ring_targets AND auto-ringed rollouts!
            rec_scope.as_ref() == Some(&PolicyScope::Agent(id.clone()))
                || rec
                    .circuit_breaker
                    .ring_targets
                    .values()
                    .any(|v| v.iter().any(|x| x == id))
                || rec.dispatched_agents.contains(id)
                || rec.rollback_agents.contains(id)
        }
    }
}

fn resolve_ring_members(
    ring: RolloutRing,
    policy_kind: &str,
    target_scope: &PolicyScope,
    cb: &CircuitBreakerPolicy,
    fleet: &FleetRegistry,
    cascade: &CascadeManager,
) -> Vec<String> {
    if !cb.ring_targets.is_empty() {
        let Some(explicit) = cb.ring_targets.get(&ring) else {
            return Vec::new();
        };
        return explicit
            .iter()
            .filter(|id| {
                if let PolicyScope::Agent(target_id) = target_scope
                    && id.as_str() != target_id.as_str()
                {
                    return false;
                }
                if let Some((layer, app_name, group)) = probe_meta_known(id, fleet, cascade) {
                    probe_matches_scope_and_group(
                        layer,
                        &app_name,
                        &group,
                        policy_kind,
                        target_scope,
                        &cb.target_group,
                    )
                } else {
                    true
                }
            })
            .cloned()
            .collect();
    }

    let mut eligible: BTreeSet<String> = BTreeSet::new();
    match target_scope {
        PolicyScope::Agent(id) => {
            let layer_ok = match probe_meta_known(id, fleet, cascade) {
                Some((layer, _, _)) => {
                    layer != pb::ProbeLayer::Master && layer_matches_policy_kind(layer, policy_kind)
                }
                None => true,
            };
            if layer_ok {
                eligible.insert(id.clone());
            }
        }
        PolicyScope::Service(svc) => {
            if policy_kind == POLICY_KIND_APP {
                for p in fleet.all_probes() {
                    if !p.is_sub_master()
                        && layer_matches_policy_kind(p.probe_layer_enum(), policy_kind)
                        && p.app_name == *svc
                    {
                        eligible.insert(p.agent_id);
                    }
                }
                for r in cascade.all_routes() {
                    let layer = pb::ProbeLayer::try_from(r.probe_layer)
                        .unwrap_or(pb::ProbeLayer::Unspecified);
                    if layer != pb::ProbeLayer::Master
                        && layer_matches_policy_kind(layer, policy_kind)
                        && r.app_name == *svc
                    {
                        eligible.insert(r.agent_id.clone());
                    }
                }
            }
        }
        PolicyScope::Group(grp) => {
            for p in fleet.all_probes() {
                if !p.is_sub_master()
                    && layer_matches_policy_kind(p.probe_layer_enum(), policy_kind)
                    && p.group == *grp
                {
                    eligible.insert(p.agent_id);
                }
            }
            for r in cascade.all_routes() {
                let layer =
                    pb::ProbeLayer::try_from(r.probe_layer).unwrap_or(pb::ProbeLayer::Unspecified);
                let route_group = if r.group.is_empty() {
                    xdr_proto::DEFAULT_GROUP
                } else {
                    r.group.as_str()
                };
                if layer != pb::ProbeLayer::Master
                    && layer_matches_policy_kind(layer, policy_kind)
                    && route_group == grp.as_str()
                {
                    eligible.insert(r.agent_id.clone());
                }
            }
        }
        PolicyScope::Fleet => {
            for p in fleet.all_probes() {
                if !p.is_sub_master()
                    && layer_matches_policy_kind(p.probe_layer_enum(), policy_kind)
                    && (cb.target_group == "*" || p.group == cb.target_group)
                {
                    eligible.insert(p.agent_id);
                }
            }
            for r in cascade.all_routes() {
                let layer =
                    pb::ProbeLayer::try_from(r.probe_layer).unwrap_or(pb::ProbeLayer::Unspecified);
                let route_group = if r.group.is_empty() {
                    xdr_proto::DEFAULT_GROUP
                } else {
                    r.group.as_str()
                };
                if layer != pb::ProbeLayer::Master
                    && layer_matches_policy_kind(layer, policy_kind)
                    && (cb.target_group == "*" || route_group == cb.target_group.as_str())
                {
                    eligible.insert(r.agent_id.clone());
                }
            }
        }
    }

    let all: Vec<String> = eligible.into_iter().collect();
    if all.is_empty() {
        return Vec::new();
    }
    let n = all.len();
    match ring {
        RolloutRing::Canary => {
            let take = (n / 20).max(1);
            all.into_iter().take(take).collect()
        }
        RolloutRing::Ring1 => {
            let start = (n / 20).max(1);
            let end = (n / 5).max(start + 1).min(n);
            all.into_iter().skip(start).take(end - start).collect()
        }
        RolloutRing::Ring2 => {
            let start = (n / 5).max(2).min(n);
            let end = (n / 2).max(start + 1).min(n);
            all.into_iter().skip(start).take(end - start).collect()
        }
        RolloutRing::Global => all,
    }
}

fn capture_baseline_degraded(
    members: &[String],
    fleet: &FleetRegistry,
    cascade: &CascadeManager,
) -> BTreeSet<String> {
    members
        .iter()
        .filter(|id| {
            if let Some(p) = fleet.get(id) {
                p.is_degraded_or_unhealthy()
            } else if let Some(r) = cascade.get_route(id) {
                !r.behind_broken_master
                    && matches!(
                        r.health_state.to_ascii_lowercase().as_str(),
                        "degraded" | "stale" | "offline"
                    )
            } else {
                false
            }
        })
        .cloned()
        .collect()
}

/// Decodes an `OpenC2CommandEnvelope` from `doc` and maps the 5 supported isolation
/// `(action, target)` pairs to their confirmed [`IsolationTargetState`].
fn extract_isolation_target_state(doc: &DsseDoc) -> Option<IsolationTargetState> {
    if doc.payload.is_empty() {
        return None;
    }
    let pb_env = doc.to_pb().ok()?;
    let env: OpenC2CommandEnvelope = serde_json::from_slice(&pb_env.payload).ok()?;
    match (env.action, &env.target) {
        (OpenC2Action::Contain, OpenC2Target::Device { .. }) => {
            Some(IsolationTargetState::Host(true))
        }
        (OpenC2Action::Allow, OpenC2Target::Device { .. }) => {
            Some(IsolationTargetState::Host(false))
        }
        (OpenC2Action::Contain, OpenC2Target::XdrWorkload { .. }) => {
            Some(IsolationTargetState::Workload(true))
        }
        (OpenC2Action::Allow, OpenC2Target::XdrWorkload { .. }) => {
            Some(IsolationTargetState::Workload(false))
        }
        (OpenC2Action::Set, OpenC2Target::XdrWorkload { isolated }) => {
            Some(IsolationTargetState::Workload(*isolated))
        }
        _ => None,
    }
}

/// Returns `true` iff `doc` decodes to an `OpenC2CommandEnvelope` whose `command_id` is a
/// canonical lowercase non-nil UUID (used to ignore unenforceable legacy retained isolation docs).
fn has_valid_isolation_command_id(doc: &DsseDoc) -> bool {
    doc.to_pb()
        .ok()
        .and_then(|pb_env| serde_json::from_slice::<OpenC2CommandEnvelope>(&pb_env.payload).ok())
        .is_some_and(|env| xdr_proto::is_canonical_non_nil_uuid(&env.command_id))
}

/// Converts a `DsseDoc` to a `pb::DsseEnvelope` with loss-free round trip.
pub fn doc_to_pb_lossless(doc: &DsseDoc) -> Result<pb::DsseEnvelope, String> {
    doc.to_pb()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conduits::tls_util::PeerIdentity;
    use crate::fleet::{ParsedHealthUpdate, RegistrationInput};
    use ed25519_dalek::SigningKey;
    use xdr_proto::trust::RoleKey;

    fn sign_policy_with_scope(
        sk: &SigningKey,
        scope: &str,
        kind: &str,
        version: u64,
        raw_policy: &str,
    ) -> DsseDoc {
        let payload = PolicyBundlePayload {
            scope: scope.into(),
            policy_kind: kind.into(),
            policy_version: version,
            key_epoch: 1,
            raw_policy: raw_policy.into(),
        };
        let env = dsse::sign(
            PAYLOAD_TYPE_POLICY_BUNDLE,
            serde_json::to_vec(&payload).unwrap(),
            sk,
        );
        DsseDoc::from_pb(&env)
    }

    fn sign_policy(sk: &SigningKey, kind: &str, version: u64, raw_policy: &str) -> DsseDoc {
        sign_policy_with_scope(sk, "fleet", kind, version, raw_policy)
    }

    fn trust_for(sk: &SigningKey) -> TrustState {
        TrustState {
            root: None,
            command_signer: Some(RoleKey {
                pubkey: sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            policy_signer: None,
            release_signer: None,
        }
    }

    #[test]
    fn rejects_self_locking_lsm_and_non_monotonic_rollback_and_persists_halted() {
        let dir = std::env::temp_dir().join(format!("xdr-rollout-{}", uuid::Uuid::new_v4()));
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let mut mgr = RolloutManager::open(&dir, None, Some(trust_for(&sk))).unwrap();
        let cas = CascadeManager::open("M", &dir, Vec::new(), Default::default()).unwrap();
        let mut fleet = FleetRegistry::new(4, 1800, 3600);
        let now = 1_700_000_000_000;

        for i in 0..4 {
            let id = format!("canary-{i}");
            let peer = PeerIdentity::plaintext(format!("10.0.0.{}:50000", 10 + i).parse().unwrap());
            fleet
                .register(
                    &peer,
                    RegistrationInput {
                        requested_agent_id: Some(id.clone()),
                        hostname: id,
                        probe_layer: pb::ProbeLayer::Host as i32,
                        ..Default::default()
                    },
                    now,
                )
                .unwrap();
        }
        // Pre-existing degraded probe canary-3 (baseline!)
        fleet
            .record_health(
                "canary-3",
                ParsedHealthUpdate {
                    explicit_degraded: true,
                    degraded_reason: Some("pre-existing".into()),
                    ..Default::default()
                },
                now,
            )
            .unwrap();

        // 1. Self-locking LSM policy blocking /bin/bash must be rejected pre-flight!
        let self_lock_lsm = r#"{
            "version": 10,
            "mode": "enforcing",
            "rules": [{
                "id": "lockout",
                "hook": "process_exec",
                "selectors": [{ "matchBinaries": { "operator": "in", "values": ["/bin/bash"] } }],
                "action": { "kind": "override" }
            }]
        }"#;
        let bad_lsm_doc = sign_policy(&sk, POLICY_KIND_LSM, 10, self_lock_lsm);
        assert!(
            mgr.verify_policy_bundle_preflight(&bad_lsm_doc, POLICY_KIND_LSM)
                .is_err()
        );

        // 2. Valid v10 target, INVALID v9 rollback (rollback_version <= target_version) -> rejected!
        let valid_v10 = r#"{"version": 10, "mode": "observe_only", "rules": []}"#;
        let valid_v9 = r#"{"version": 9, "mode": "observe_only", "rules": []}"#;
        let valid_v11 = r#"{"version": 11, "mode": "observe_only", "rules": []}"#;
        let doc_v10 = sign_policy(&sk, POLICY_KIND_LSM, 10, valid_v10);
        let doc_v9 = sign_policy(&sk, POLICY_KIND_LSM, 9, valid_v9);
        let doc_v11 = sign_policy(&sk, POLICY_KIND_LSM, 11, valid_v11);

        let mut ring_targets = BTreeMap::new();
        ring_targets.insert(
            RolloutRing::Canary,
            vec![
                "canary-0".into(),
                "canary-1".into(),
                "canary-2".into(),
                "canary-3".into(),
            ],
        );

        let err = mgr
            .submit_rollout(
                RolloutSubmission {
                    rollout_id: Some("r-bad".into()),
                    policy_kind: POLICY_KIND_LSM.into(),
                    target_bundle: doc_v10.clone(),
                    rollback_bundle: Some(doc_v9),
                    circuit_breaker: CircuitBreakerPolicy {
                        min_degraded_count: 2,
                        max_degraded_ratio: 0.5,
                        ring_targets: ring_targets.clone(),
                        ..Default::default()
                    },
                },
                &fleet,
                &cas,
                now,
            )
            .unwrap_err();
        assert!(err.contains("forward-monotonic rollback"), "{err}");

        // 3. Submit valid v10 + forward-monotonic v11 rollback
        mgr.submit_rollout(
            RolloutSubmission {
                rollout_id: Some("r-good".into()),
                policy_kind: POLICY_KIND_LSM.into(),
                target_bundle: doc_v10,
                rollback_bundle: Some(doc_v11.clone()),
                circuit_breaker: CircuitBreakerPolicy {
                    min_degraded_count: 2,
                    max_degraded_ratio: 0.5,
                    ring_targets,
                    ..Default::default()
                },
            },
            &fleet,
            &cas,
            now,
        )
        .unwrap();

        // Only 1 newly degraded (canary-0); baseline canary-3 is NOT double-counted -> should NOT halt!
        fleet
            .record_health(
                "canary-0",
                ParsedHealthUpdate {
                    policy_integrity_tampered: true,
                    ..Default::default()
                },
                now + 1000,
            )
            .unwrap();
        let rep1 = mgr.evaluate_rollouts(&fleet, &cas, now + 1000).unwrap();
        assert!(rep1.halted_rollouts.is_empty());

        // Second newly degraded (canary-1) -> 2/3 (66.7%) >= (2, 50%) -> Halted + v11 rollback!
        fleet
            .record_health(
                "canary-1",
                ParsedHealthUpdate {
                    explicit_degraded: true,
                    degraded_reason: Some("attach failed".into()),
                    ..Default::default()
                },
                now + 2000,
            )
            .unwrap();
        let rep2 = mgr.evaluate_rollouts(&fleet, &cas, now + 2000).unwrap();
        assert_eq!(rep2.halted_rollouts, vec!["r-good".to_string()]);
        assert_eq!(rep2.deliveries.len(), 4);
        assert_eq!(
            mgr.desired_bundle_for("canary-0", POLICY_KIND_LSM).as_ref(),
            Some(&doc_v11)
        );

        // Restart RolloutManager -> MUST remain Halted and NEVER auto-resume!
        let mut reopened = RolloutManager::open(&dir, None, Some(trust_for(&sk))).unwrap();
        assert!(matches!(
            reopened.get_rollout("r-good").unwrap().state,
            RolloutState::Halted {
                rollback_dispatched: true,
                ..
            }
        ));
        let rep3 = reopened
            .evaluate_rollouts(&fleet, &cas, now + 999_000)
            .unwrap();
        assert!(rep3.advanced_rollouts.is_empty());
        assert!(rep3.completed_rollouts.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_scope_inline_openc2_preflight_cb_bounds_layer_filter_and_inprogress_restore() {
        let dir = std::env::temp_dir().join(format!("xdr-rollout-adv-{}", uuid::Uuid::new_v4()));
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let mut mgr = RolloutManager::open(&dir, None, Some(trust_for(&sk))).unwrap();
        let cas = CascadeManager::open("M", &dir, Vec::new(), Default::default()).unwrap();
        let mut fleet = FleetRegistry::new(4, 1800, 3600);
        let now = 1_700_000_000_000u64;

        for (id, layer) in [
            ("host-1", pb::ProbeLayer::Host),
            ("rasp-1", pb::ProbeLayer::Application),
        ] {
            let peer = PeerIdentity::plaintext("10.0.1.5:50000".parse().unwrap());
            fleet
                .register(
                    &peer,
                    RegistrationInput {
                        requested_agent_id: Some(id.into()),
                        hostname: id.into(),
                        probe_layer: layer as i32,
                        ..Default::default()
                    },
                    now,
                )
                .unwrap();
        }

        let valid_v1 = r#"{"version": 1, "mode": "observe_only", "rules": []}"#;
        // 1. Validate PolicyScope preflight: valid group scope passes, wildcard/unknown/wrong-kind
        //    and single-host scope on multi-host rollout are rejected!
        let group_scope = sign_policy_with_scope(&sk, "group:prod", POLICY_KIND_LSM, 1, valid_v1);
        assert!(
            mgr.verify_policy_bundle_preflight(&group_scope, POLICY_KIND_LSM)
                .is_ok(),
            "valid group:<name> scope must be accepted on multi-host preflight"
        );
        for bad_scope in ["group:*", "tenant:foo", "service:crm/espocrm"] {
            let bad_doc = sign_policy_with_scope(&sk, bad_scope, POLICY_KIND_LSM, 1, valid_v1);
            assert!(
                mgr.verify_policy_bundle_preflight(&bad_doc, POLICY_KIND_LSM)
                    .is_err(),
                "invalid scope {bad_scope:?} for lsm_policy must be rejected"
            );
        }
        let single_scope = sign_policy_with_scope(&sk, "host-1", POLICY_KIND_LSM, 1, valid_v1);
        assert!(
            mgr.verify_policy_bundle_preflight(&single_scope, POLICY_KIND_LSM)
                .is_err(),
            "single-host scope must be rejected for multi-host rollout"
        );
        assert!(
            mgr.verify_policy_bundle_preflight_for_target(
                &single_scope,
                POLICY_KIND_LSM,
                Some("host-2")
            )
            .is_err()
        );
        assert!(
            mgr.verify_policy_bundle_preflight_for_target(
                &single_scope,
                POLICY_KIND_LSM,
                Some("host-1")
            )
            .is_ok()
        );
        let prefixed_agent =
            sign_policy_with_scope(&sk, "agent:host-1", POLICY_KIND_LSM, 1, valid_v1);
        assert!(
            mgr.verify_policy_bundle_preflight_for_target(
                &prefixed_agent,
                POLICY_KIND_LSM,
                Some("host-1")
            )
            .is_ok()
        );
        assert!(
            mgr.verify_policy_bundle_preflight_for_target(
                &prefixed_agent,
                POLICY_KIND_LSM,
                Some("host-2")
            )
            .is_err()
        );

        // 2. Inline OpenC2 XdrPolicy with bundle_dsse=None containing self-locking /bin/bash MUST fail pre-flight!
        let now_s = unix_now_secs();
        let bad_inline_cmd = OpenC2CommandEnvelope {
            command_id: uuid::Uuid::new_v4().to_string(),
            target_agent_id: "host-1".into(),
            issued_unix: now_s - 5,
            expires_unix: now_s + 3600,
            key_epoch: 1,
            action: xdr_proto::openc2::OpenC2Action::Update,
            target: OpenC2Target::XdrPolicy {
                policy_json: r#"{
                    "version": 1,
                    "mode": "enforcing",
                    "rules": [{
                        "id": "lock-bash",
                        "hook": "process_exec",
                        "selectors": [{ "matchBinaries": { "operator": "in", "values": ["/bin/bash"] } }],
                        "action": { "kind": "override" }
                    }]
                }"#
                .into(),
                policy_version: 1,
                bundle_dsse: None,
            },
            args: BTreeMap::new(),
        };
        let bad_inline_doc = DsseDoc::from_pb(&dsse::sign(
            PAYLOAD_TYPE_OPENC2_COMMAND,
            serde_json::to_vec(&bad_inline_cmd).unwrap(),
            &sk,
        ));
        assert!(
            mgr.verify_openc2_command_preflight(&bad_inline_doc, now_s)
                .is_err(),
            "self-locking inline OpenC2 policy must fail Master pre-flight"
        );

        // 3. Invalid CircuitBreakerPolicy bounds rejected!
        let fleet_doc = sign_policy(&sk, POLICY_KIND_LSM, 1, valid_v1);
        for bad_cb in [
            CircuitBreakerPolicy {
                min_degraded_count: 0,
                ..Default::default()
            },
            CircuitBreakerPolicy {
                max_degraded_ratio: 0.0,
                ..Default::default()
            },
            CircuitBreakerPolicy {
                max_degraded_ratio: f64::NAN,
                ..Default::default()
            },
            CircuitBreakerPolicy {
                max_degraded_ratio: 1.5,
                ..Default::default()
            },
        ] {
            assert!(
                mgr.submit_rollout(
                    RolloutSubmission {
                        rollout_id: Some("r-bad-cb".into()),
                        policy_kind: POLICY_KIND_LSM.into(),
                        target_bundle: fleet_doc.clone(),
                        rollback_bundle: None,
                        circuit_breaker: bad_cb,
                    },
                    &fleet,
                    &cas,
                    now,
                )
                .is_err()
            );
        }

        // 4. LSM rollout filters out Application RASP probe & restores InProgress override on restart!
        let rec = mgr
            .submit_rollout(
                RolloutSubmission {
                    rollout_id: Some("r-layer".into()),
                    policy_kind: POLICY_KIND_LSM.into(),
                    target_bundle: fleet_doc.clone(),
                    rollback_bundle: None,
                    circuit_breaker: CircuitBreakerPolicy::default(),
                },
                &fleet,
                &cas,
                now,
            )
            .unwrap();
        assert_eq!(rec.active_ring_members, vec!["host-1".to_string()]);
        let reopened = RolloutManager::open(&dir, None, Some(trust_for(&sk))).unwrap();
        assert_eq!(
            reopened
                .desired_bundle_for("host-1", POLICY_KIND_LSM)
                .as_ref(),
            Some(&fleet_doc)
        );
        assert!(
            reopened
                .desired_bundle_for("rasp-1", POLICY_KIND_LSM)
                .is_none()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_conflicting_inline_and_bundle_bounds_history_clears_dsse_and_requeues_isolation() {
        let dir = std::env::temp_dir().join(format!("xdr-rollout-m12-{}", uuid::Uuid::new_v4()));
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let mut mgr = RolloutManager::open(&dir, None, Some(trust_for(&sk))).unwrap();
        let now_s = unix_now_secs();

        // 1. REV-M12: OpenC2 XdrPolicy carrying BOTH bundle_dsse AND conflicting non-empty
        //    policy_json MUST be rejected!
        let valid_v1 = r#"{"version": 1, "mode": "observe_only", "rules": []}"#;
        let bundle_v1 = sign_policy(&sk, POLICY_KIND_LSM, 1, valid_v1);
        let conflict_cmd = OpenC2CommandEnvelope {
            command_id: uuid::Uuid::new_v4().to_string(),
            target_agent_id: "host-1".into(),
            issued_unix: now_s - 5,
            expires_unix: now_s + 3600,
            key_epoch: 1,
            action: OpenC2Action::Update,
            target: OpenC2Target::XdrPolicy {
                policy_json: r#"{"version": 1, "mode": "enforcing", "rules": []}"#.into(),
                policy_version: 1,
                bundle_dsse: Some(bundle_v1.clone()),
            },
            args: BTreeMap::new(),
        };
        let conflict_doc = DsseDoc::from_pb(&dsse::sign(
            PAYLOAD_TYPE_OPENC2_COMMAND,
            serde_json::to_vec(&conflict_cmd).unwrap(),
            &sk,
        ));
        let err = mgr
            .verify_openc2_command_preflight(&conflict_doc, now_s)
            .unwrap_err();
        assert!(err.contains("conflicts with signed bundle_dsse"), "{err}");

        // Matching inline JSON (or empty inline JSON) with bundle_dsse passes!
        let ok_cmd = OpenC2CommandEnvelope {
            command_id: uuid::Uuid::new_v4().to_string(),
            target_agent_id: "host-1".into(),
            issued_unix: now_s - 5,
            expires_unix: now_s + 3600,
            key_epoch: 1,
            action: OpenC2Action::Update,
            target: OpenC2Target::XdrPolicy {
                policy_json: String::new(),
                policy_version: 1,
                bundle_dsse: Some(bundle_v1),
            },
            args: BTreeMap::new(),
        };
        let ok_doc = DsseDoc::from_pb(&dsse::sign(
            PAYLOAD_TYPE_OPENC2_COMMAND,
            serde_json::to_vec(&ok_cmd).unwrap(),
            &sk,
        ));
        assert!(mgr.verify_openc2_command_preflight(&ok_doc, now_s).is_ok());

        // 2. REV-M13: Terminal receipt clears heavy dsse payload & signatures from dispatched_commands!
        let cmd_id = uuid::Uuid::new_v4().to_string();
        let iso_cmd = OpenC2CommandEnvelope {
            command_id: cmd_id.clone(),
            target_agent_id: "host-1".into(),
            issued_unix: now_s - 5,
            expires_unix: now_s + 3600,
            key_epoch: 1,
            action: OpenC2Action::Contain,
            target: OpenC2Target::XdrWorkload { isolated: true },
            args: BTreeMap::new(),
        };
        let iso_doc = DsseDoc::from_pb(&dsse::sign(
            PAYLOAD_TYPE_OPENC2_COMMAND,
            serde_json::to_vec(&iso_cmd).unwrap(),
            &sk,
        ));
        mgr.submit_command(iso_doc.clone(), "host-1", now_s)
            .unwrap();
        // Drain initial delivery
        let initial = mgr.drain_envelopes("host-1");
        assert_eq!(initial, vec![iso_doc.clone()]);
        assert!(mgr.is_workload_isolated("host-1", now_s));

        // Record terminal receipt -> heavy dsse payload cleared!
        let rec_res = mgr
            .record_receipt(
                "host-1",
                OpenC2Receipt {
                    agent_id: "host-1".into(),
                    command_id: cmd_id.clone(),
                    status_code: 200,
                    status: xdr_proto::openc2::OpenC2ReceiptStatus::Succeeded,
                    detail: "isolated".into(),
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                    truncated: false,
                    artifact: None,
                    applied_config_version: 0,
                    applied_policy_version: 0,
                    protection_mode: String::new(),
                    applied_app_policy_version: 0,
                    app_protection_mode: String::new(),
                    workload_isolated: true,
                    applied_network_policy_version: None,
                    network_capture_backend: None,
                },
            )
            .unwrap();
        assert!(rec_res.accepted);
        let stored_cmd = mgr.get_command(&cmd_id).unwrap();
        assert!(
            stored_cmd.dsse.payload.is_empty() && stored_cmd.dsse.signatures.is_empty(),
            "heavy DSSE payload/signatures must be cleared after terminal receipt"
        );

        // 3. REV-M13: Reconnect re-enqueues retained signed SET_WORKLOAD_ISOLATION DSSE command!
        assert!(mgr.requeue_workload_isolation_on_reconnect("host-1", now_s + 10));
        let re_queued = mgr.drain_envelopes("host-1");
        assert_eq!(
            re_queued,
            vec![iso_doc],
            "reconnecting isolated agent must receive retained signed SET_WORKLOAD_ISOLATION DSSE"
        );

        // Un-isolating via OpenC2 Allow clears retained isolation command!
        let uniso_cmd = OpenC2CommandEnvelope {
            command_id: uuid::Uuid::new_v4().to_string(),
            target_agent_id: "host-1".into(),
            issued_unix: now_s - 1,
            expires_unix: now_s + 3600,
            key_epoch: 1,
            action: OpenC2Action::Allow,
            target: OpenC2Target::XdrWorkload { isolated: false },
            args: BTreeMap::new(),
        };
        let uniso_doc = DsseDoc::from_pb(&dsse::sign(
            PAYLOAD_TYPE_OPENC2_COMMAND,
            serde_json::to_vec(&uniso_cmd).unwrap(),
            &sk,
        ));
        mgr.submit_command(uniso_doc, "host-1", now_s).unwrap();
        assert!(!mgr.is_workload_isolated("host-1", now_s));
        let _ = mgr.drain_envelopes("host-1");
        assert!(!mgr.requeue_workload_isolation_on_reconnect("host-1", now_s + 10));

        // 4. REV-M13: Bounds check on dispatched_commands (<= 4_096) and terminal rollouts (<= 256)
        for i in 0..(MAX_DISPATCHED_COMMANDS + 25) {
            let cid = format!("hist-cmd-{i}");
            mgr.store.dispatched_commands.insert(
                cid.clone(),
                DispatchedCommand {
                    command_id: cid,
                    target_agent_id: "host-1".into(),
                    routed_via_child: "host-1".into(),
                    dsse: DsseDoc {
                        payload_type: PAYLOAD_TYPE_OPENC2_COMMAND.into(),
                        payload: String::new(),
                        signatures: Vec::new(),
                    },
                    dispatched_at_ms: i as u64,
                    expires_unix: now_s + 3600,
                    terminal_receipt: Some(OpenC2Receipt {
                        agent_id: "host-1".into(),
                        command_id: format!("hist-cmd-{i}"),
                        status_code: 200,
                        status: xdr_proto::openc2::OpenC2ReceiptStatus::Succeeded,
                        detail: String::new(),
                        exit_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                        truncated: false,
                        artifact: None,
                        applied_config_version: 0,
                        applied_policy_version: 0,
                        protection_mode: String::new(),
                        applied_app_policy_version: 0,
                        app_protection_mode: String::new(),
                        workload_isolated: false,
                        applied_network_policy_version: None,
                        network_capture_backend: None,
                    }),
                    originated_from_parent: false,
                },
            );
        }
        mgr.prune_dispatched_commands(now_s);
        assert!(
            mgr.store.dispatched_commands.len() <= MAX_DISPATCHED_COMMANDS,
            "dispatched_commands must stay <= {MAX_DISPATCHED_COMMANDS}, got {}",
            mgr.store.dispatched_commands.len()
        );

        let dummy_bundle = sign_policy(&sk, POLICY_KIND_LSM, 1, valid_v1);
        for i in 0..(MAX_TERMINAL_ROLLOUTS + 20) {
            let rid = format!("term-roll-{i}");
            mgr.store.rollouts.insert(
                rid.clone(),
                RolloutRecord {
                    rollout_id: rid,
                    policy_kind: POLICY_KIND_LSM.into(),
                    target_version: 1,
                    target_bundle: dummy_bundle.clone(),
                    rollback_bundle: None,
                    rollback_version: None,
                    circuit_breaker: CircuitBreakerPolicy::default(),
                    state: RolloutState::Completed {
                        completed_at_ms: i as u64,
                    },
                    created_at_ms: i as u64,
                    ring_started_at_ms: i as u64,
                    active_ring_members: Vec::new(),
                    baseline_degraded: BTreeSet::new(),
                    dispatched_agents: BTreeSet::new(),
                    rollback_agents: BTreeSet::new(),
                },
            );
        }
        mgr.prune_terminal_rollouts();
        assert!(
            mgr.store.rollouts.len() <= MAX_TERMINAL_ROLLOUTS,
            "terminal rollouts must stay <= {MAX_TERMINAL_ROLLOUTS}, got {}",
            mgr.store.rollouts.len()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn agent_config_only_matches_host_layers() {
        assert!(layer_matches_policy_kind(
            pb::ProbeLayer::Host,
            POLICY_KIND_AGENT_CONFIG
        ));
        assert!(layer_matches_policy_kind(
            pb::ProbeLayer::Cloud,
            POLICY_KIND_AGENT_CONFIG
        ));
        assert!(layer_matches_policy_kind(
            pb::ProbeLayer::Unspecified,
            POLICY_KIND_AGENT_CONFIG
        ));
        assert!(!layer_matches_policy_kind(
            pb::ProbeLayer::Application,
            POLICY_KIND_AGENT_CONFIG
        ));
        assert!(!layer_matches_policy_kind(
            pb::ProbeLayer::Network,
            POLICY_KIND_AGENT_CONFIG
        ));
        assert!(!layer_matches_policy_kind(
            pb::ProbeLayer::Master,
            POLICY_KIND_AGENT_CONFIG
        ));
    }

    #[test]
    fn preflight_and_forward_reject_non_uuid_command_id_and_prune_legacy_retained_isolation() {
        let dir = std::env::temp_dir().join(format!(
            "xdr-rollout-uuid-contract-{}",
            uuid::Uuid::new_v4()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let sk = SigningKey::from_bytes(&[83u8; 32]);
        let trust = TrustState {
            command_signer: Some(RoleKey {
                pubkey: sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            ..Default::default()
        };
        let mut mgr = RolloutManager::open(&dir, None, Some(trust)).unwrap();
        let now_s = unix_now_secs();

        for bad_cid in [
            "cmd-host1-1700000000",
            "550E8400-E29B-41D4-A716-446655440000",
            "00000000-0000-0000-0000-000000000000",
        ] {
            let bad_env = OpenC2CommandEnvelope {
                command_id: bad_cid.into(),
                target_agent_id: "host-1".into(),
                issued_unix: now_s - 5,
                expires_unix: now_s + 3600,
                key_epoch: 1,
                action: OpenC2Action::Contain,
                target: OpenC2Target::XdrWorkload { isolated: true },
                args: BTreeMap::new(),
            };
            let bad_doc = DsseDoc::from_pb(&dsse::sign(
                PAYLOAD_TYPE_OPENC2_COMMAND,
                serde_json::to_vec(&bad_env).unwrap(),
                &sk,
            ));
            assert!(
                mgr.verify_openc2_command_preflight(&bad_doc, now_s)
                    .is_err(),
                "preflight must reject {bad_cid:?}"
            );
            assert!(
                mgr.submit_command(bad_doc.clone(), "host-1", now_s)
                    .is_err(),
                "submit_command must reject {bad_cid:?}"
            );
            assert!(
                mgr.record_forwarded_command(
                    bad_cid.into(),
                    "host-1".into(),
                    "sub-1".into(),
                    bad_doc,
                    now_s + 3600,
                )
                .is_err(),
                "record_forwarded_command must reject {bad_cid:?}"
            );
        }
        assert!(mgr.store.dispatched_commands.is_empty());

        // record_forwarded_command MUST also reject mismatched inner DSSE command_id / target_agent_id
        let valid_cid_a = uuid::Uuid::new_v4().to_string();
        let valid_cid_b = uuid::Uuid::new_v4().to_string();
        let valid_env = OpenC2CommandEnvelope {
            command_id: valid_cid_a.clone(),
            target_agent_id: "host-1".into(),
            issued_unix: now_s - 5,
            expires_unix: now_s + 3600,
            key_epoch: 1,
            action: OpenC2Action::Contain,
            target: OpenC2Target::XdrWorkload { isolated: true },
            args: BTreeMap::new(),
        };
        let valid_doc = DsseDoc::from_pb(&dsse::sign(
            PAYLOAD_TYPE_OPENC2_COMMAND,
            serde_json::to_vec(&valid_env).unwrap(),
            &sk,
        ));
        assert!(
            mgr.record_forwarded_command(
                valid_cid_b,
                "host-1".into(),
                "sub-1".into(),
                valid_doc.clone(),
                now_s + 3600,
            )
            .is_err(),
            "record_forwarded_command must reject mismatched inner command_id"
        );
        assert!(
            mgr.record_forwarded_command(
                valid_cid_a,
                "host-other".into(),
                "sub-1".into(),
                valid_doc,
                now_s + 3600,
            )
            .is_err(),
            "record_forwarded_command must reject mismatched inner target_agent_id"
        );
        assert!(mgr.store.dispatched_commands.is_empty());
        assert!(mgr.store.workload_isolation_commands.is_empty());

        // Simulate legacy v0.1.1 rollouts.json carrying an unexpired non-UUID isolation doc
        let legacy_iso = OpenC2CommandEnvelope {
            command_id: "cmd-legacy-iso-1".into(),
            target_agent_id: "host-1".into(),
            issued_unix: now_s - 5,
            expires_unix: now_s + 3600,
            key_epoch: 1,
            action: OpenC2Action::Contain,
            target: OpenC2Target::XdrWorkload { isolated: true },
            args: BTreeMap::new(),
        };
        let legacy_doc = DsseDoc::from_pb(&dsse::sign(
            PAYLOAD_TYPE_OPENC2_COMMAND,
            serde_json::to_vec(&legacy_iso).unwrap(),
            &sk,
        ));
        mgr.store
            .workload_isolation_commands
            .insert("host-1".into(), (legacy_doc, now_s + 3600));
        assert!(
            !mgr.is_workload_isolated("host-1", now_s),
            "legacy non-UUID isolation doc MUST NOT report false-positive workload_isolated=true"
        );
        assert!(
            !mgr.requeue_workload_isolation_on_reconnect("host-1", now_s),
            "legacy non-UUID isolation doc MUST NOT be re-enqueued"
        );
        assert!(
            !mgr.store.workload_isolation_commands.contains_key("host-1"),
            "legacy non-UUID isolation doc must be pruned"
        );
        assert!(mgr.drain_envelopes("host-1").is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scoped_rollouts_isolation_version_first_resolution_clear_caps_and_v012_compat() {
        let dir = std::env::temp_dir().join(format!("xdr-rollout-scoped-{}", uuid::Uuid::new_v4()));
        let sk = SigningKey::from_bytes(&[47u8; 32]);
        let mut mgr = RolloutManager::open(&dir, None, Some(trust_for(&sk))).unwrap();
        let cas = CascadeManager::open("M", &dir, Vec::new(), Default::default()).unwrap();
        let mut fleet = FleetRegistry::new(16, 1800, 3600);
        let now = 1_700_000_000_000u64;

        let register_app = |fleet: &mut FleetRegistry, id: &str, app: &str, grp: &str| {
            let mut labels = BTreeMap::new();
            labels.insert("group".into(), grp.into());
            fleet
                .register(
                    &PeerIdentity::plaintext("10.10.0.5:50000".parse().unwrap()),
                    RegistrationInput {
                        requested_agent_id: Some(id.into()),
                        hostname: id.into(),
                        probe_layer: pb::ProbeLayer::Application as i32,
                        app_name: app.into(),
                        labels,
                        ..Default::default()
                    },
                    now,
                )
                .unwrap();
        };
        register_app(&mut fleet, "agent-a", "crm/espocrm", "prod");
        register_app(&mut fleet, "agent-pay", "payments-api", "prod");
        fleet
            .register(
                &PeerIdentity::plaintext("10.10.0.6:50000".parse().unwrap()),
                RegistrationInput {
                    requested_agent_id: Some("host-1".into()),
                    hostname: "host-1".into(),
                    probe_layer: pb::ProbeLayer::Host as i32,
                    ..Default::default()
                },
                now,
            )
            .unwrap();

        let app_json = |v: u64| format!(r#"{{"version":{v},"mode":"observe_only"}}"#);
        let lsm_json = |v: u64| format!(r#"{{"version":{v},"mode":"observe_only","rules":[]}}"#);

        let app_fleet_v1 = sign_policy_with_scope(&sk, "fleet", POLICY_KIND_APP, 1, &app_json(1));
        let app_crm_v2 =
            sign_policy_with_scope(&sk, "service:crm/espocrm", POLICY_KIND_APP, 2, &app_json(2));
        let app_agent_a_v3 =
            sign_policy_with_scope(&sk, "agent:agent-a", POLICY_KIND_APP, 3, &app_json(3));
        let app_fleet_v5 = sign_policy_with_scope(&sk, "fleet", POLICY_KIND_APP, 5, &app_json(5));
        let app_crm_v6 =
            sign_policy_with_scope(&sk, "service:crm/espocrm", POLICY_KIND_APP, 6, &app_json(6));

        // 0. Validation matrix rejections (R1-HIGH-03, R1-HIGH-04):
        //    - service scope on lsm_policy rejected
        let bad_lsm_svc =
            sign_policy_with_scope(&sk, "service:crm/espocrm", POLICY_KIND_LSM, 1, &lsm_json(1));
        assert!(
            mgr.submit_rollout(
                RolloutSubmission {
                    rollout_id: Some("bad-lsm-svc".into()),
                    policy_kind: POLICY_KIND_LSM.into(),
                    target_bundle: bad_lsm_svc,
                    rollback_bundle: None,
                    circuit_breaker: CircuitBreakerPolicy::default(),
                },
                &fleet,
                &cas,
                now,
            )
            .is_err()
        );
        //    - service scope with target_group != "*" rejected
        assert!(
            mgr.submit_rollout(
                RolloutSubmission {
                    rollout_id: Some("bad-svc-grp".into()),
                    policy_kind: POLICY_KIND_APP.into(),
                    target_bundle: app_crm_v2.clone(),
                    rollback_bundle: None,
                    circuit_breaker: CircuitBreakerPolicy {
                        target_group: "prod".into(),
                        ..Default::default()
                    },
                },
                &fleet,
                &cas,
                now,
            )
            .is_err()
        );
        //    - service scope with mismatched ring_targets app_name rejected
        let mut bad_rt = BTreeMap::new();
        bad_rt.insert(RolloutRing::Canary, vec!["agent-pay".into()]);
        assert!(
            mgr.submit_rollout(
                RolloutSubmission {
                    rollout_id: Some("bad-svc-rt".into()),
                    policy_kind: POLICY_KIND_APP.into(),
                    target_bundle: app_crm_v2.clone(),
                    rollback_bundle: None,
                    circuit_breaker: CircuitBreakerPolicy {
                        ring_targets: bad_rt,
                        ..Default::default()
                    },
                },
                &fleet,
                &cas,
                now,
            )
            .is_err()
        );
        //    - service scope with mismatched service rollback bundle rejected
        let bad_other_svc_v9 = sign_policy_with_scope(
            &sk,
            "service:payments-api",
            POLICY_KIND_APP,
            9,
            &app_json(9),
        );
        assert!(
            mgr.submit_rollout(
                RolloutSubmission {
                    rollout_id: Some("bad-svc-rb".into()),
                    policy_kind: POLICY_KIND_APP.into(),
                    target_bundle: app_crm_v2.clone(),
                    rollback_bundle: Some(bad_other_svc_v9),
                    circuit_breaker: CircuitBreakerPolicy::default(),
                },
                &fleet,
                &cas,
                now,
            )
            .is_err()
        );
        //    - group scope with conflicting target_group rejected
        let grp_prod_v1 =
            sign_policy_with_scope(&sk, "group:prod", POLICY_KIND_APP, 1, &app_json(1));
        assert!(
            mgr.submit_rollout(
                RolloutSubmission {
                    rollout_id: Some("bad-grp-conflict".into()),
                    policy_kind: POLICY_KIND_APP.into(),
                    target_bundle: grp_prod_v1,
                    rollback_bundle: None,
                    circuit_breaker: CircuitBreakerPolicy {
                        target_group: "staging".into(),
                        ..Default::default()
                    },
                },
                &fleet,
                &cas,
                now,
            )
            .is_err()
        );
        //    - agent scope with conflicting ring_targets rejected
        let mut bad_agent_rt = BTreeMap::new();
        bad_agent_rt.insert(RolloutRing::Canary, vec!["agent-pay".into()]);
        assert!(
            mgr.submit_rollout(
                RolloutSubmission {
                    rollout_id: Some("bad-agent-rt".into()),
                    policy_kind: POLICY_KIND_APP.into(),
                    target_bundle: app_agent_a_v3.clone(),
                    rollback_bundle: None,
                    circuit_breaker: CircuitBreakerPolicy {
                        ring_targets: bad_agent_rt,
                        ..Default::default()
                    },
                },
                &fleet,
                &cas,
                now,
            )
            .is_err()
        );

        let drive_to_completion = |mgr: &mut RolloutManager,
                                   fleet: &mut FleetRegistry,
                                   cas: &CascadeManager,
                                   rid: &str,
                                   agents: &[&str],
                                   ver: u64,
                                   ts: &mut u64| {
            for _ in 0..8 {
                for &aid in agents {
                    fleet
                        .record_health(
                            aid,
                            ParsedHealthUpdate {
                                app_policy_version: Some(ver),
                                ..Default::default()
                            },
                            *ts,
                        )
                        .unwrap();
                }
                *ts += 1000;
                let _ = mgr.evaluate_rollouts(fleet, cas, *ts).unwrap();
                if matches!(
                    mgr.get_rollout(rid).unwrap().state,
                    RolloutState::Completed { .. }
                ) {
                    return;
                }
            }
            panic!("rollout {rid} did not complete");
        };

        let mut ts = now + 1000;

        // 1. Complete global fleet v1 -> persisted in latest_bundles
        mgr.submit_rollout(
            RolloutSubmission {
                rollout_id: Some("r-fleet-v1".into()),
                policy_kind: POLICY_KIND_APP.into(),
                target_bundle: app_fleet_v1.clone(),
                rollback_bundle: None,
                circuit_breaker: CircuitBreakerPolicy {
                    bake_secs: 0,
                    ..Default::default()
                },
            },
            &fleet,
            &cas,
            ts,
        )
        .unwrap();
        drive_to_completion(
            &mut mgr,
            &mut fleet,
            &cas,
            "r-fleet-v1",
            &["agent-a", "agent-pay"],
            1,
            &mut ts,
        );
        assert_eq!(
            mgr.latest_fleet_bundle(POLICY_KIND_APP),
            Some(&app_fleet_v1)
        );

        // 2. Complete scoped service:crm/espocrm v2 -> does NOT overwrite latest_bundles (still v1)!
        mgr.submit_rollout(
            RolloutSubmission {
                rollout_id: Some("r-crm-v2".into()),
                policy_kind: POLICY_KIND_APP.into(),
                target_bundle: app_crm_v2.clone(),
                rollback_bundle: None,
                circuit_breaker: CircuitBreakerPolicy {
                    bake_secs: 0,
                    ..Default::default()
                },
            },
            &fleet,
            &cas,
            ts,
        )
        .unwrap();
        // While active, clearing service:crm/espocrm MUST return Conflict!
        assert!(matches!(
            mgr.clear_policy_scope("service:crm/espocrm", Some(POLICY_KIND_APP)),
            Err(PolicyScopeClearError::Conflict(_))
        ));
        drive_to_completion(
            &mut mgr,
            &mut fleet,
            &cas,
            "r-crm-v2",
            &["agent-a"],
            2,
            &mut ts,
        );
        assert_eq!(
            mgr.latest_fleet_bundle(POLICY_KIND_APP),
            Some(&app_fleet_v1)
        );
        assert_eq!(
            mgr.scoped_service_bundle("crm/espocrm", POLICY_KIND_APP),
            Some(&app_crm_v2)
        );
        assert!(
            mgr.agent_override_for("agent-a", POLICY_KIND_APP).is_none(),
            "R1-CRIT-02: completed rollout must clear matching agent_policy_overrides"
        );

        // 3. Complete single-agent agent:agent-a v3 (without explicit ring_targets!) -> keyed by bare "agent-a", does NOT overwrite fleet v1 or service v2!
        mgr.submit_rollout(
            RolloutSubmission {
                rollout_id: Some("r-agent-a-v3".into()),
                policy_kind: POLICY_KIND_APP.into(),
                target_bundle: app_agent_a_v3.clone(),
                rollback_bundle: None,
                circuit_breaker: CircuitBreakerPolicy {
                    bake_secs: 0,
                    ..Default::default()
                },
            },
            &fleet,
            &cas,
            ts,
        )
        .unwrap();
        drive_to_completion(
            &mut mgr,
            &mut fleet,
            &cas,
            "r-agent-a-v3",
            &["agent-a"],
            3,
            &mut ts,
        );
        assert_eq!(
            mgr.latest_fleet_bundle(POLICY_KIND_APP),
            Some(&app_fleet_v1)
        );
        assert_eq!(
            mgr.scoped_service_bundle("crm/espocrm", POLICY_KIND_APP),
            Some(&app_crm_v2)
        );
        assert_eq!(
            mgr.scoped_agent_bundle("agent-a", POLICY_KIND_APP),
            Some(&app_agent_a_v3)
        );

        // 4. Restart RolloutManager -> verify persistence & container recreate resolution!
        let mut reopened = RolloutManager::open(&dir, None, Some(trust_for(&sk))).unwrap();
        assert_eq!(
            reopened.desired_bundle_for_probe(
                "agent-a",
                pb::ProbeLayer::Application,
                "crm/espocrm",
                "prod",
                POLICY_KIND_APP,
            ),
            Some(app_agent_a_v3.clone())
        );
        assert_eq!(
            reopened.desired_bundle_for_probe(
                "agent-crm-new",
                pb::ProbeLayer::Application,
                "crm/espocrm",
                "prod",
                POLICY_KIND_APP,
            ),
            Some(app_crm_v2.clone()),
            "recreated pod with new UUID must inherit persisted service_bundles[crm/espocrm] v2"
        );
        assert_eq!(
            reopened.desired_bundle_for_probe(
                "agent-pay",
                pb::ProbeLayer::Application,
                "payments-api",
                "prod",
                POLICY_KIND_APP,
            ),
            Some(app_fleet_v1.clone())
        );
        // Host layer probe must NEVER receive app_policy!
        assert_eq!(
            reopened.desired_bundle_for_probe(
                "host-1",
                pb::ProbeLayer::Host,
                "crm/espocrm",
                "prod",
                POLICY_KIND_APP,
            ),
            None
        );

        // 5. Emergency global fleet v5 beats stale service v2 AND stale agent v3 (R1-CRIT-02)!
        reopened
            .submit_rollout(
                RolloutSubmission {
                    rollout_id: Some("r-fleet-v5".into()),
                    policy_kind: POLICY_KIND_APP.into(),
                    target_bundle: app_fleet_v5.clone(),
                    rollback_bundle: None,
                    circuit_breaker: CircuitBreakerPolicy {
                        bake_secs: 0,
                        ..Default::default()
                    },
                },
                &fleet,
                &cas,
                ts,
            )
            .unwrap();
        drive_to_completion(
            &mut reopened,
            &mut fleet,
            &cas,
            "r-fleet-v5",
            &["agent-a", "agent-pay"],
            5,
            &mut ts,
        );
        assert_eq!(
            reopened.desired_bundle_for_probe(
                "agent-crm-v5",
                pb::ProbeLayer::Application,
                "crm/espocrm",
                "prod",
                POLICY_KIND_APP,
            ),
            Some(app_fleet_v5.clone()),
            "R1-CRIT-02: higher-version global fleet v5 MUST win over stale service:crm/espocrm v2"
        );
        assert_eq!(
            reopened.desired_bundle_for_probe(
                "agent-a",
                pb::ProbeLayer::Application,
                "crm/espocrm",
                "prod",
                POLICY_KIND_APP,
            ),
            Some(app_fleet_v5.clone()),
            "R1-CRIT-02: higher-version global fleet v5 MUST win over stale agent-a v3"
        );

        // Newer scoped service v6 beats fleet v5; equal-version tiebreak prefers narrower scope!
        reopened
            .record_cascaded_policy_bundle(
                &PolicyScope::Service("crm/espocrm".into()),
                POLICY_KIND_APP,
                6,
                app_crm_v6.clone(),
            )
            .unwrap();
        assert_eq!(
            reopened.desired_bundle_for_probe(
                "agent-crm-v6",
                pb::ProbeLayer::Application,
                "crm/espocrm",
                "prod",
                POLICY_KIND_APP,
            ),
            Some(app_crm_v6.clone())
        );

        // 6. clear_policy_scope rejects "fleet" and clears service:crm/espocrm with cleared_version=Some(6)
        assert!(matches!(
            reopened.clear_policy_scope("fleet", None),
            Err(PolicyScopeClearError::InvalidArgument(_))
        ));
        let cleared = reopened
            .clear_policy_scope("service:crm/espocrm", Some(POLICY_KIND_APP))
            .unwrap();
        assert!(cleared.cleared);
        assert_eq!(cleared.scope, "service:crm/espocrm");
        assert_eq!(cleared.removed_count, 1);
        assert_eq!(cleared.cleared_version, Some(6));
        assert_eq!(
            reopened.desired_bundle_for_probe(
                "agent-crm-after-clear",
                pb::ProbeLayer::Application,
                "crm/espocrm",
                "prod",
                POLICY_KIND_APP,
            ),
            Some(app_fleet_v5.clone())
        );

        // 7. Backward compatibility: load a v0.1.2 rollouts.json WITHOUT agent_bundles/service_bundles/group_bundles!
        let dir_compat =
            std::env::temp_dir().join(format!("xdr-rollout-v012-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir_compat).unwrap();
        let v012_json = serde_json::json!({
            "rollouts": {},
            "dispatched_commands": {},
            "latest_trust_rotation": null,
            "latest_bundles": {
                "app_policy": app_fleet_v1,
            },
            "workload_isolation_commands": {}
        });
        std::fs::write(
            dir_compat.join("rollouts.json"),
            serde_json::to_vec_pretty(&v012_json).unwrap(),
        )
        .unwrap();
        let compat_mgr = RolloutManager::open(&dir_compat, None, Some(trust_for(&sk))).unwrap();
        assert_eq!(
            compat_mgr.desired_bundle_for_probe(
                "any-app",
                pb::ProbeLayer::Application,
                "crm/espocrm",
                "default",
                POLICY_KIND_APP,
            ),
            Some(app_fleet_v1.clone())
        );

        // 8. Scoped bundle map cap enforcement (R1-MED-01): 1,025th distinct service key is rejected!
        for i in 0..MAX_SCOPED_SERVICE_BUNDLES {
            reopened
                .store
                .service_bundles
                .entry(format!("svc-cap-{i}"))
                .or_default()
                .insert(POLICY_KIND_APP.into(), app_crm_v2.clone());
        }
        let overflow_svc = sign_policy_with_scope(
            &sk,
            "service:svc-cap-overflow",
            POLICY_KIND_APP,
            2,
            &app_json(2),
        );
        assert!(
            reopened
                .record_cascaded_policy_bundle(
                    &PolicyScope::Service("svc-cap-overflow".into()),
                    POLICY_KIND_APP,
                    2,
                    overflow_svc.clone(),
                )
                .is_err(),
            "R1-MED-01: exceeding MAX_SCOPED_SERVICE_BUNDLES must fail closed"
        );
        assert!(
            reopened
                .submit_rollout(
                    RolloutSubmission {
                        rollout_id: Some("r-overflow-svc".into()),
                        policy_kind: POLICY_KIND_APP.into(),
                        target_bundle: overflow_svc,
                        rollback_bundle: None,
                        circuit_breaker: CircuitBreakerPolicy::default(),
                    },
                    &fleet,
                    &cas,
                    ts,
                )
                .is_err(),
            "R1-MED-01: submit_rollout must reject new service scope when cap is reached"
        );
        // Updating an EXISTING key within the cap still succeeds monotonically!
        assert!(
            reopened
                .record_cascaded_policy_bundle(
                    &PolicyScope::Service("svc-cap-0".into()),
                    POLICY_KIND_APP,
                    6,
                    app_crm_v6,
                )
                .is_ok()
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir_compat);
    }

    #[test]
    fn gate_r2_scope_a_adversarial_regressions() {
        let dir = std::env::temp_dir().join(format!("xdr-rollout-r2a-{}", uuid::Uuid::new_v4()));
        let sk = SigningKey::from_bytes(&[73u8; 32]);
        let mut mgr = RolloutManager::open(&dir, None, Some(trust_for(&sk))).unwrap();
        let cas = CascadeManager::open("M", &dir, Vec::new(), Default::default()).unwrap();
        let mut fleet = FleetRegistry::new(16, 1800, 3600);
        let now = 1_700_000_000_000u64;

        let register_app = |fleet: &mut FleetRegistry, id: &str, app: &str, grp: &str| {
            let mut labels = BTreeMap::new();
            labels.insert("group".into(), grp.into());
            fleet
                .register(
                    &PeerIdentity::plaintext("10.20.0.5:50000".parse().unwrap()),
                    RegistrationInput {
                        requested_agent_id: Some(id.into()),
                        hostname: id.into(),
                        probe_layer: pb::ProbeLayer::Application as i32,
                        app_name: app.into(),
                        labels,
                        ..Default::default()
                    },
                    now,
                )
                .unwrap();
        };
        register_app(&mut fleet, "agent-a", "crm/espocrm", "prod");
        register_app(&mut fleet, "agent-b", "crm/espocrm", "prod");
        register_app(&mut fleet, "agent-other", "payments-api", "staging");

        let app_json = |v: u64| format!(r#"{{"version":{v},"mode":"observe_only"}}"#);
        let fleet_v1 = sign_policy_with_scope(&sk, "fleet", POLICY_KIND_APP, 1, &app_json(1));
        let fleet_v2 = sign_policy_with_scope(&sk, "fleet", POLICY_KIND_APP, 2, &app_json(2));
        let fleet_v5 = sign_policy_with_scope(&sk, "fleet", POLICY_KIND_APP, 5, &app_json(5));
        let fleet_v6 = sign_policy_with_scope(&sk, "fleet", POLICY_KIND_APP, 6, &app_json(6));
        let crm_v2 =
            sign_policy_with_scope(&sk, "service:crm/espocrm", POLICY_KIND_APP, 2, &app_json(2));
        let crm_v3 =
            sign_policy_with_scope(&sk, "service:crm/espocrm", POLICY_KIND_APP, 3, &app_json(3));
        let crm_v4 =
            sign_policy_with_scope(&sk, "service:crm/espocrm", POLICY_KIND_APP, 4, &app_json(4));
        let crm_v7 =
            sign_policy_with_scope(&sk, "service:crm/espocrm", POLICY_KIND_APP, 7, &app_json(7));

        let drive_complete = |mgr: &mut RolloutManager,
                              fleet: &mut FleetRegistry,
                              cas: &CascadeManager,
                              rid: &str,
                              agents: &[&str],
                              ver: u64,
                              ts: &mut u64| {
            for _ in 0..8 {
                for &aid in agents {
                    fleet
                        .record_health(
                            aid,
                            ParsedHealthUpdate {
                                app_policy_version: Some(ver),
                                ..Default::default()
                            },
                            *ts,
                        )
                        .unwrap();
                }
                *ts += 1000;
                let _ = mgr.evaluate_rollouts(fleet, cas, *ts).unwrap();
                if matches!(
                    mgr.get_rollout(rid).unwrap().state,
                    RolloutState::Completed { .. }
                ) {
                    return;
                }
            }
            panic!("rollout {rid} did not complete");
        };

        // 1. R2A-MED-01: Fleet with target_group != "*" and empty ring_targets MUST be rejected!
        let err_m1 = mgr
            .submit_rollout(
                RolloutSubmission {
                    rollout_id: Some("r-fleet-grp-split".into()),
                    policy_kind: POLICY_KIND_APP.into(),
                    target_bundle: fleet_v1.clone(),
                    rollback_bundle: None,
                    circuit_breaker: CircuitBreakerPolicy {
                        target_group: "prod".into(),
                        ..Default::default()
                    },
                },
                &fleet,
                &cas,
                now,
            )
            .unwrap_err();
        assert!(
            err_m1.contains("group:prod"),
            "R2A-MED-01 error must direct caller to sign with scope \"group:prod\", got: {err_m1}"
        );

        // 2. R2A-MED-03: Every explicit ring_targets ID MUST pass parse_scope_target_name!
        for bad_id in [
            "",
            "fleet",
            "agent:agent-a",
            "bad*agent",
            "bad\nagent",
            " leading",
            &"a".repeat(129),
        ] {
            let mut rt = BTreeMap::new();
            rt.insert(RolloutRing::Canary, vec![bad_id.to_string()]);
            assert!(
                mgr.submit_rollout(
                    RolloutSubmission {
                        rollout_id: Some(format!("r-bad-rt-{}", bad_id.len())),
                        policy_kind: POLICY_KIND_APP.into(),
                        target_bundle: fleet_v1.clone(),
                        rollback_bundle: None,
                        circuit_breaker: CircuitBreakerPolicy {
                            ring_targets: rt,
                            ..Default::default()
                        },
                    },
                    &fleet,
                    &cas,
                    now,
                )
                .is_err(),
                "R2A-MED-03 must reject invalid ring_targets ID {bad_id:?}"
            );
        }

        // 3. R2A-HIGH-02: Auto-ringed rollout (ring_targets empty) MUST block clear_policy_scope("agent:<id>") with 409!
        let mut ts = now + 1000;
        let auto_rec = mgr
            .submit_rollout(
                RolloutSubmission {
                    rollout_id: Some("r-auto-crm-v2".into()),
                    policy_kind: POLICY_KIND_APP.into(),
                    target_bundle: crm_v2.clone(),
                    rollback_bundle: Some(crm_v3.clone()),
                    circuit_breaker: CircuitBreakerPolicy {
                        min_degraded_count: 1,
                        max_degraded_ratio: 0.5,
                        bake_secs: 0,
                        ..Default::default()
                    },
                },
                &fleet,
                &cas,
                ts,
            )
            .unwrap();
        assert!(auto_rec.circuit_breaker.ring_targets.is_empty());
        let first_dispatched = auto_rec.active_ring_members[0].clone();
        assert!(
            matches!(
                mgr.clear_policy_scope(&format!("agent:{first_dispatched}"), Some(POLICY_KIND_APP)),
                Err(PolicyScopeClearError::Conflict(_))
            ),
            "R2A-HIGH-02: clear_policy_scope(\"agent:<id>\") must return 409 Conflict for active auto-ringed rollout"
        );
        assert!(
            mgr.agent_override_for(&first_dispatched, POLICY_KIND_APP)
                .is_some(),
            "R2A-HIGH-02: active auto-ringed override must remain intact after rejected clear"
        );

        // 4. R2A-HIGH-01: Trip Halted rollback (v3) on r-auto-crm-v2, then verify:
        //    (a) un-superseded Halted blocks clear_policy_scope for BOTH service and affected agent (409);
        //    (b) newer InProgress v4 survives restart WITHOUT regressing to v3;
        //    (c) newer Completed v4 survives restart WITHOUT resurrecting v3 AND unlocks clear_policy_scope (200);
        //    (d) after clear + restart (even if Completed rollout is pruned!), old Halted v3 NEVER resurrects!
        ts += 1000;
        fleet
            .record_health(
                &first_dispatched,
                ParsedHealthUpdate {
                    explicit_degraded: true,
                    degraded_reason: Some("bad canary".into()),
                    ..Default::default()
                },
                ts,
            )
            .unwrap();
        let halt_rep = mgr.evaluate_rollouts(&fleet, &cas, ts).unwrap();
        assert_eq!(halt_rep.halted_rollouts, vec!["r-auto-crm-v2".to_string()]);
        assert!(
            matches!(
                mgr.clear_policy_scope("service:crm/espocrm", Some(POLICY_KIND_APP)),
                Err(PolicyScopeClearError::Conflict(_))
            ),
            "un-superseded Halted rollback must block service clear with 409"
        );
        assert!(
            matches!(
                mgr.clear_policy_scope(&format!("agent:{first_dispatched}"), Some(POLICY_KIND_APP)),
                Err(PolicyScopeClearError::Conflict(_))
            ),
            "R2A-HIGH-02: un-superseded auto-ringed Halted rollback must block agent clear with 409"
        );

        // Recover probe health and launch newer v4 rollout (InProgress)
        ts += 1000;
        fleet
            .record_health(
                &first_dispatched,
                ParsedHealthUpdate {
                    explicit_degraded: false,
                    ..Default::default()
                },
                ts,
            )
            .unwrap();
        mgr.submit_rollout(
            RolloutSubmission {
                rollout_id: Some("r-crm-v4".into()),
                policy_kind: POLICY_KIND_APP.into(),
                target_bundle: crm_v4.clone(),
                rollback_bundle: None,
                circuit_breaker: CircuitBreakerPolicy {
                    bake_secs: 0,
                    ..Default::default()
                },
            },
            &fleet,
            &cas,
            ts,
        )
        .unwrap();

        // Restart while v4 is InProgress: MUST keep v4 override (NEVER regress to halted v3!)
        let mut reopened_inprog = RolloutManager::open(&dir, None, Some(trust_for(&sk))).unwrap();
        assert_eq!(
            reopened_inprog.desired_bundle_for_probe(
                &first_dispatched,
                pb::ProbeLayer::Application,
                "crm/espocrm",
                "prod",
                POLICY_KIND_APP,
            ),
            Some(crm_v4.clone()),
            "R2A-HIGH-01: restart during newer InProgress v4 MUST NOT regress to historical Halted v3"
        );

        // Complete v4 and restart again: MUST serve v4 AND allow clear_policy_scope (NOT permanent 409!)
        drive_complete(
            &mut reopened_inprog,
            &mut fleet,
            &cas,
            "r-crm-v4",
            &["agent-a", "agent-b"],
            4,
            &mut ts,
        );
        let mut reopened_done = RolloutManager::open(&dir, None, Some(trust_for(&sk))).unwrap();
        assert!(
            reopened_done
                .agent_override_for(&first_dispatched, POLICY_KIND_APP)
                .is_none(),
            "R2A-HIGH-01: superseded Halted v3 must NOT re-populate agent_policy_overrides on restart"
        );
        assert_eq!(
            reopened_done.desired_bundle_for_probe(
                &first_dispatched,
                pb::ProbeLayer::Application,
                "crm/espocrm",
                "prod",
                POLICY_KIND_APP,
            ),
            Some(crm_v4.clone())
        );

        // R2A-HIGH-01 & R2A-HIGH-03: clear_policy_scope succeeds and persists tombstone (v4)
        let cleared_crm = reopened_done
            .clear_policy_scope("service:crm/espocrm", Some(POLICY_KIND_APP))
            .unwrap();
        assert!(cleared_crm.cleared);
        assert_eq!(cleared_crm.cleared_version, Some(4));
        assert_eq!(
            reopened_done.persisted_cleared_scope_tombstones(),
            vec![(
                "service:crm/espocrm".to_string(),
                POLICY_KIND_APP.to_string(),
                4
            )]
        );
        // Simulate r-crm-v4 being evicted by terminal pruning while r-auto-crm-v2 (Halted v3) remains!
        reopened_done.store.rollouts.remove("r-crm-v4");
        reopened_done.persist_store().unwrap();
        let mut reopened_after_clear =
            RolloutManager::open(&dir, None, Some(trust_for(&sk))).unwrap();
        assert!(
            reopened_after_clear
                .agent_override_for(&first_dispatched, POLICY_KIND_APP)
                .is_none(),
            "R2A-HIGH-01: cleared tombstone v4 > halted v3 must keep halted v3 suppressed even if Completed rollout was pruned"
        );

        // 5. R2A-HIGH-03: Monotonic tombstone semantics (reject stale v2, clear tombstone on v7 > v4,
        //    and version-bounded clear refuses to delete v7 when cleared_max_version = Some(4))
        reopened_after_clear
            .record_cascaded_policy_bundle(
                &PolicyScope::Service("crm/espocrm".into()),
                POLICY_KIND_APP,
                2,
                crm_v2.clone(),
            )
            .unwrap();
        assert!(
            reopened_after_clear
                .scoped_service_bundle("crm/espocrm", POLICY_KIND_APP)
                .is_none(),
            "R2A-HIGH-03: stale cascaded v2 <= tombstone v4 must not resurrect cleared scope"
        );
        reopened_after_clear
            .record_cascaded_policy_bundle(
                &PolicyScope::Service("crm/espocrm".into()),
                POLICY_KIND_APP,
                7,
                crm_v7.clone(),
            )
            .unwrap();
        assert_eq!(
            reopened_after_clear.scoped_service_bundle("crm/espocrm", POLICY_KIND_APP),
            Some(&crm_v7)
        );
        assert!(
            reopened_after_clear
                .persisted_cleared_scope_tombstones()
                .is_empty(),
            "R2A-HIGH-03: strictly newer persisted v7 > v4 must remove tombstone"
        );
        let (stale_clear_res, _) = reopened_after_clear
            .clear_policy_scope_with_max_version(
                "service:crm/espocrm",
                Some(POLICY_KIND_APP),
                Some(4),
            )
            .unwrap();
        assert!(!stale_clear_res.cleared);
        assert_eq!(
            reopened_after_clear.scoped_service_bundle("crm/espocrm", POLICY_KIND_APP),
            Some(&crm_v7),
            "R2A-HIGH-03: stale MasterScopeClearPayload(cleared_max_version=4) must NOT delete newer local v7"
        );

        // 6. R2A-CRIT-01: Sub-Master catch-up omits stale agent_bundles under higher baseline &
        //    set_agent_policy_override_if_not_superseded rejects v2 over v5 while allowing rollback v6 > v5!
        reopened_after_clear
            .clear_policy_scope("service:crm/espocrm", Some(POLICY_KIND_APP))
            .unwrap();
        let mut subset_rt = BTreeMap::new();
        subset_rt.insert(RolloutRing::Canary, vec!["agent-a".into()]);
        reopened_after_clear
            .submit_rollout(
                RolloutSubmission {
                    rollout_id: Some("r-subset-v2".into()),
                    policy_kind: POLICY_KIND_APP.into(),
                    target_bundle: fleet_v2.clone(),
                    rollback_bundle: None,
                    circuit_breaker: CircuitBreakerPolicy {
                        ring_targets: subset_rt,
                        bake_secs: 0,
                        ..Default::default()
                    },
                },
                &fleet,
                &cas,
                ts,
            )
            .unwrap();
        drive_complete(
            &mut reopened_after_clear,
            &mut fleet,
            &cas,
            "r-subset-v2",
            &["agent-a"],
            2,
            &mut ts,
        );
        assert_eq!(
            reopened_after_clear.scoped_agent_bundle("agent-a", POLICY_KIND_APP),
            Some(&fleet_v2)
        );
        // Emergency global Fleet v5 completes!
        reopened_after_clear
            .record_cascaded_policy_bundle(
                &PolicyScope::Fleet,
                POLICY_KIND_APP,
                5,
                fleet_v5.clone(),
            )
            .unwrap();
        let descendants: BTreeSet<String> = ["agent-a".to_string()].into_iter().collect();
        let (raw_docs, wrapped_agent_docs) = reopened_after_clear
            .persisted_bundles_for_submaster_catchup(&descendants, &fleet, &cas);
        assert!(
            raw_docs.contains(&fleet_v5),
            "catch-up must include emergency Fleet v5"
        );
        assert!(
            wrapped_agent_docs.is_empty(),
            "R2A-CRIT-01: catch-up MUST omit stale agent_bundles[agent-a] v2 when latest_bundles has v5"
        );
        // Directly calling set_agent_policy_override_if_not_superseded with stale v2 over v5 returns false!
        assert!(
            !reopened_after_clear.set_agent_policy_override_if_not_superseded(
                "agent-a",
                pb::ProbeLayer::Application,
                "crm/espocrm",
                "prod",
                POLICY_KIND_APP,
                2,
                fleet_v2.clone(),
            ),
            "R2A-CRIT-01: stale v2 ring dispatch must NOT overwrite Fleet v5 baseline"
        );
        assert!(
            reopened_after_clear
                .agent_override_for("agent-a", POLICY_KIND_APP)
                .is_none()
        );
        // Forward-monotonic rollback v6 > v5 MUST succeed!
        assert!(
            reopened_after_clear.set_agent_policy_override_if_not_superseded(
                "agent-a",
                pb::ProbeLayer::Application,
                "crm/espocrm",
                "prod",
                POLICY_KIND_APP,
                6,
                fleet_v6.clone(),
            ),
            "R2A-CRIT-01: forward-monotonic v6 > v5 must be accepted"
        );
        assert_eq!(
            reopened_after_clear.agent_override_for("agent-a", POLICY_KIND_APP),
            Some(&fleet_v6)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_receipt_extracts_isolation_transitions_is_idempotent_and_ignores_failures() {
        let dir = std::env::temp_dir().join(format!("xdr-rollout-iso-{}", uuid::Uuid::new_v4()));
        let sk = SigningKey::from_bytes(&[73u8; 32]);
        let trust = TrustState {
            root: None,
            command_signer: Some(RoleKey {
                pubkey: sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            policy_signer: None,
            release_signer: None,
        };
        let mut mgr = RolloutManager::open(&dir, None, Some(trust)).unwrap();
        let now_s = unix_now_secs();

        let sign_cmd =
            |agent: &str, action: OpenC2Action, target: OpenC2Target| -> (String, DsseDoc) {
                let cid = uuid::Uuid::new_v4().to_string();
                let env = OpenC2CommandEnvelope {
                    command_id: cid.clone(),
                    target_agent_id: agent.into(),
                    issued_unix: now_s - 5,
                    expires_unix: now_s + 3600,
                    key_epoch: 1,
                    action,
                    target,
                    args: BTreeMap::new(),
                };
                let doc = DsseDoc::from_pb(&dsse::sign(
                    PAYLOAD_TYPE_OPENC2_COMMAND,
                    serde_json::to_vec(&env).unwrap(),
                    &sk,
                ));
                (cid, doc)
            };
        let make_receipt =
            |agent: &str, cid: &str, status: OpenC2ReceiptStatus, detail: &str| OpenC2Receipt {
                agent_id: agent.into(),
                command_id: cid.into(),
                status_code: if status == OpenC2ReceiptStatus::Succeeded {
                    200
                } else {
                    500
                },
                status,
                detail: detail.into(),
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                truncated: false,
                artifact: None,
                applied_config_version: 0,
                applied_policy_version: 0,
                protection_mode: String::new(),
                applied_app_policy_version: 0,
                app_protection_mode: String::new(),
                workload_isolated: false,
                applied_network_policy_version: None,
                network_capture_backend: None,
            };

        // 1. All 5 isolation (action, target) combinations return exact IsolationTransition on Succeeded
        let cases = [
            (
                "host-1",
                OpenC2Action::Contain,
                OpenC2Target::Device {
                    xdr_allow_endpoints: vec!["10.0.0.1:8443".into()],
                },
                IsolationTargetState::Host(true),
            ),
            (
                "host-1",
                OpenC2Action::Allow,
                OpenC2Target::Device {
                    xdr_allow_endpoints: Vec::new(),
                },
                IsolationTargetState::Host(false),
            ),
            (
                "app-1",
                OpenC2Action::Contain,
                OpenC2Target::XdrWorkload { isolated: true },
                IsolationTargetState::Workload(true),
            ),
            (
                "app-1",
                OpenC2Action::Allow,
                OpenC2Target::XdrWorkload { isolated: false },
                IsolationTargetState::Workload(false),
            ),
            (
                "app-1",
                OpenC2Action::Set,
                OpenC2Target::XdrWorkload { isolated: true },
                IsolationTargetState::Workload(true),
            ),
            (
                "app-1",
                OpenC2Action::Set,
                OpenC2Target::XdrWorkload { isolated: false },
                IsolationTargetState::Workload(false),
            ),
        ];

        for (agent, action, target, expected_state) in cases {
            let (cid, doc) = sign_cmd(agent, action, target);
            let dispatched = mgr.submit_command(doc, agent, now_s).unwrap();
            let rec = mgr
                .record_receipt(
                    agent,
                    make_receipt(agent, &cid, OpenC2ReceiptStatus::Succeeded, "ok"),
                )
                .unwrap();
            assert!(rec.accepted);
            assert!(!rec.originated_from_parent);
            assert_eq!(
                rec.isolation_transition,
                Some(IsolationTransition {
                    state: expected_state,
                    dispatched_at_ms: dispatched.dispatched_at_ms,
                })
            );

            // Duplicate terminal receipt is idempotent: accepted=true, isolation_transition=None,
            // and MUST NOT overwrite the original terminal_receipt!
            let dup = mgr
                .record_receipt(
                    agent,
                    make_receipt(agent, &cid, OpenC2ReceiptStatus::Failed, "spoofed-dup"),
                )
                .unwrap();
            assert!(dup.accepted);
            assert_eq!(dup.isolation_transition, None);
            let stored = mgr
                .get_command(&cid)
                .unwrap()
                .terminal_receipt
                .as_ref()
                .unwrap();
            assert_eq!(stored.status, OpenC2ReceiptStatus::Succeeded);
            assert_eq!(stored.detail, "ok");
        }

        // 2. Non-Succeeded statuses (Failed / Unsupported / Unspecified) NEVER yield IsolationTransition
        for bad_status in [
            OpenC2ReceiptStatus::Failed,
            OpenC2ReceiptStatus::Unsupported,
            OpenC2ReceiptStatus::Unspecified,
        ] {
            let (cid, doc) = sign_cmd(
                "app-1",
                OpenC2Action::Contain,
                OpenC2Target::XdrWorkload { isolated: true },
            );
            mgr.submit_command(doc, "app-1", now_s).unwrap();
            let rec = mgr
                .record_receipt("app-1", make_receipt("app-1", &cid, bad_status, "err"))
                .unwrap();
            assert!(rec.accepted);
            assert_eq!(
                rec.isolation_transition, None,
                "status {bad_status:?} must NEVER emit IsolationTransition"
            );
        }

        // 3. Non-isolation command returns isolation_transition == None even on Succeeded
        let (non_iso_cid, non_iso_doc) = sign_cmd(
            "host-1",
            OpenC2Action::Deny,
            OpenC2Target::XdrNetwork {
                target: "203.0.113.5".into(),
            },
        );
        mgr.submit_command(non_iso_doc, "host-1", now_s).unwrap();
        let non_iso_rec = mgr
            .record_receipt(
                "host-1",
                make_receipt("host-1", &non_iso_cid, OpenC2ReceiptStatus::Succeeded, "ok"),
            )
            .unwrap();
        assert!(non_iso_rec.accepted);
        assert_eq!(non_iso_rec.isolation_transition, None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn monotonic_dispatch_order_persisted_isolation_watermark_and_cap_enforcement() {
        let dir =
            std::env::temp_dir().join(format!("xdr-rollout-iso-mono-{}", uuid::Uuid::new_v4()));
        let sk = SigningKey::from_bytes(&[79u8; 32]);
        let trust = TrustState {
            root: None,
            command_signer: Some(RoleKey {
                pubkey: sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            policy_signer: None,
            release_signer: None,
        };
        let now_s = unix_now_secs();
        let sign_cmd =
            |agent: &str, action: OpenC2Action, target: OpenC2Target| -> (String, DsseDoc) {
                let cid = uuid::Uuid::new_v4().to_string();
                let env = OpenC2CommandEnvelope {
                    command_id: cid.clone(),
                    target_agent_id: agent.into(),
                    issued_unix: now_s - 5,
                    expires_unix: now_s + 3600,
                    key_epoch: 1,
                    action,
                    target,
                    args: BTreeMap::new(),
                };
                let doc = DsseDoc::from_pb(&dsse::sign(
                    PAYLOAD_TYPE_OPENC2_COMMAND,
                    serde_json::to_vec(&env).unwrap(),
                    &sk,
                ));
                (cid, doc)
            };
        let make_succeeded = |agent: &str, cid: &str| OpenC2Receipt {
            agent_id: agent.into(),
            command_id: cid.into(),
            status_code: 200,
            status: OpenC2ReceiptStatus::Succeeded,
            detail: "ok".into(),
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            artifact: None,
            applied_config_version: 0,
            applied_policy_version: 0,
            protection_mode: String::new(),
            applied_app_policy_version: 0,
            app_protection_mode: String::new(),
            workload_isolated: false,
            applied_network_policy_version: None,
            network_capture_backend: None,
        };

        let (cid_1, doc_1) = sign_cmd(
            "app-1",
            OpenC2Action::Contain,
            OpenC2Target::XdrWorkload { isolated: true },
        );
        let (cid_2, doc_2) = sign_cmd(
            "app-1",
            OpenC2Action::Allow,
            OpenC2Target::XdrWorkload { isolated: false },
        );
        let (cid_fwd, doc_fwd) = sign_cmd(
            "app-2",
            OpenC2Action::Contain,
            OpenC2Target::XdrWorkload { isolated: true },
        );

        let (ord_1, ord_2, ord_fwd) = {
            let mut mgr = RolloutManager::open(&dir, None, Some(trust.clone())).unwrap();
            // 1. Same-ms burst across submit_command + record_forwarded_command is strictly monotonic
            let d1 = mgr.submit_command(doc_1, "app-1", now_s).unwrap();
            let d2 = mgr.submit_command(doc_2, "app-1", now_s).unwrap();
            mgr.record_forwarded_command(
                cid_fwd.clone(),
                "app-2".into(),
                "sub-b".into(),
                doc_fwd,
                now_s + 3600,
            )
            .unwrap();
            let d_fwd = mgr.get_command(&cid_fwd).unwrap().dispatched_at_ms;
            assert!(
                d2.dispatched_at_ms > d1.dispatched_at_ms,
                "same-ms submit_command must assign strictly increasing dispatched_at_ms"
            );
            assert!(
                d_fwd > d2.dispatched_at_ms,
                "record_forwarded_command must share strict monotonic dispatch order"
            );

            // 2. cmd_2 (Allow) completes Succeeded while cmd_1 (Contain) remains un-acked
            let rec2 = mgr
                .record_receipt("app-1", make_succeeded("app-1", &cid_2))
                .unwrap();
            assert!(rec2.accepted);
            assert_eq!(
                rec2.isolation_transition,
                Some(IsolationTransition {
                    state: IsolationTargetState::Workload(false),
                    dispatched_at_ms: d2.dispatched_at_ms,
                })
            );
            (d1.dispatched_at_ms, d2.dispatched_at_ms, d_fwd)
        };

        // 3. Restart RolloutManager: persisted watermark blocks delayed cmd_1 receipt!
        let mut mgr_restarted = RolloutManager::open(&dir, None, Some(trust.clone())).unwrap();
        let late_rec1 = mgr_restarted
            .record_receipt("app-1", make_succeeded("app-1", &cid_1))
            .unwrap();
        assert!(late_rec1.accepted);
        assert_eq!(
            late_rec1.isolation_transition, None,
            "delayed pre-restart cmd_1 ({ord_1}) must NOT emit isolation_transition after persisted cmd_2 ({ord_2})"
        );
        assert!(
            mgr_restarted
                .get_command(&cid_1)
                .unwrap()
                .terminal_receipt
                .is_some()
        );

        // 4. Subsequent command after restart AND after simulated backward wall-clock floor
        //    strictly advances dispatch order.
        let (cid_4, doc_4) = sign_cmd(
            "app-1",
            OpenC2Action::Contain,
            OpenC2Target::XdrWorkload { isolated: true },
        );
        let d4 = mgr_restarted.submit_command(doc_4, "app-1", now_s).unwrap();
        assert!(d4.dispatched_at_ms > ord_fwd);
        let rec4 = mgr_restarted
            .record_receipt("app-1", make_succeeded("app-1", &cid_4))
            .unwrap();
        assert_eq!(
            rec4.isolation_transition,
            Some(IsolationTransition {
                state: IsolationTargetState::Workload(true),
                dispatched_at_ms: d4.dispatched_at_ms,
            })
        );

        let future_floor = unix_now_ms() + 120_000;
        mgr_restarted.advance_dispatch_order_floor(future_floor);
        let (_cid_5, doc_5) = sign_cmd(
            "app-1",
            OpenC2Action::Allow,
            OpenC2Target::XdrWorkload { isolated: false },
        );
        let d5 = mgr_restarted.submit_command(doc_5, "app-1", now_s).unwrap();
        assert_eq!(
            d5.dispatched_at_ms,
            future_floor + 1,
            "advance_dispatch_order_floor must guarantee strictly greater order even under backward wall-clock"
        );

        // 5. Legacy rollouts.json without `last_dispatch_order` reconstructs floor on open()
        let rollouts_json_path = dir.join("rollouts.json");
        let mut raw_val: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&rollouts_json_path).unwrap()).unwrap();
        raw_val
            .as_object_mut()
            .unwrap()
            .remove("last_dispatch_order");
        std::fs::write(
            &rollouts_json_path,
            serde_json::to_vec_pretty(&raw_val).unwrap(),
        )
        .unwrap();
        let mut mgr_legacy = RolloutManager::open(&dir, None, Some(trust)).unwrap();
        let (_cid_6, doc_6) = sign_cmd(
            "app-1",
            OpenC2Action::Contain,
            OpenC2Target::XdrWorkload { isolated: true },
        );
        let d6 = mgr_legacy.submit_command(doc_6, "app-1", now_s).unwrap();
        assert!(
            d6.dispatched_at_ms > d5.dispatched_at_ms,
            "open() must reconstruct last_dispatch_order from dispatched_commands & last_isolation_cmd_order"
        );

        // 6. Cap enforcement bounds last_isolation_cmd_order to MAX_ISOLATION_CMD_WATERMARKS (8192)
        mgr_legacy.store.last_isolation_cmd_order.clear();
        for i in 0..(MAX_ISOLATION_CMD_WATERMARKS + 25) {
            mgr_legacy
                .store
                .last_isolation_cmd_order
                .insert(format!("agent-{i:05}"), (i as u64) + 1);
        }
        mgr_legacy.prune_isolation_cmd_order(Some("agent-00000"));
        assert_eq!(
            mgr_legacy.store.last_isolation_cmd_order.len(),
            MAX_ISOLATION_CMD_WATERMARKS
        );
        assert!(
            mgr_legacy
                .store
                .last_isolation_cmd_order
                .contains_key("agent-00000"),
            "kept agent_id must not be evicted by its own insert prune"
        );
        assert!(
            !mgr_legacy
                .store
                .last_isolation_cmd_order
                .contains_key("agent-00001"),
            "lowest-order entries must be pruned first"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
