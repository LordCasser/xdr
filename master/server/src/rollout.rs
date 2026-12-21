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
use xdr_proto::openc2::{OpenC2Action, OpenC2CommandEnvelope, OpenC2Receipt, OpenC2Target};
use xdr_proto::pb;
use xdr_proto::trust::{
    OpenedOpenC2, POLICY_KIND_AGENT_CONFIG, POLICY_KIND_APP, POLICY_KIND_LSM, POLICY_KIND_NETWORK,
    PolicyBundlePayload, TrustRotationSummary, TrustState,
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

/// Outcome of recording a terminal OpenC2 command receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordedReceipt {
    pub accepted: bool,
    pub originated_from_parent: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedRolloutStore {
    rollouts: BTreeMap<String, RolloutRecord>,
    dispatched_commands: BTreeMap<String, DispatchedCommand>,
    latest_trust_rotation: Option<DsseDoc>,
    /// Latest accepted cluster policy bundles by `policy_kind` (for enroll/poll delivery).
    latest_bundles: BTreeMap<String, DsseDoc>,
    /// Retained latest signed `SET_WORKLOAD_ISOLATION` (`isolated = true`) DSSE command and its
    /// expiry timestamp per agent (`REV-M13`), re-enqueued on reconnect so zero-trust probes
    /// receive cryptographic isolation authority rather than trusting `RegisterResponse.workload_isolated`.
    #[serde(default)]
    workload_isolation_commands: BTreeMap<String, (DsseDoc, i64)>,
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

        let store = if rollouts_path.exists() {
            let raw = std::fs::read_to_string(&rollouts_path)
                .map_err(|e| format!("failed to read {}: {e}", rollouts_path.display()))?;
            serde_json::from_str::<PersistedRolloutStore>(&raw)
                .map_err(|e| format!("corrupted {}: {e}", rollouts_path.display()))?
        } else {
            PersistedRolloutStore::default()
        };

        let mut mgr = Self {
            data_dir: data_dir.to_path_buf(),
            rollouts_path,
            trust_state_path: persisted_trust_path,
            trust_state: ArcSwap::from_pointee(trust_state),
            store,
            pending_envelopes: BTreeMap::new(),
            agent_policy_overrides: BTreeMap::new(),
        };

        // 1. Re-populate target overrides for active InProgress / PausedAwaitingQuorum rollouts
        let active_targets: Vec<(String, Vec<String>, DsseDoc)> = mgr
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
                        r.dispatched_agents.iter().cloned().collect(),
                        r.target_bundle.clone(),
                    ))
                } else {
                    None
                }
            })
            .collect();
        for (kind, agents, tb) in active_targets {
            for agent in agents {
                mgr.agent_policy_overrides
                    .insert((agent, kind.clone()), tb.clone());
            }
        }

        // 2. Re-populate rollback overrides for any previously Halted rollouts (NEVER resume target push!).
        let halted_rollbacks: Vec<(String, Vec<String>, DsseDoc)> = mgr
            .store
            .rollouts
            .values()
            .filter_map(|r| {
                if let RolloutState::Halted {
                    rollback_dispatched: true,
                    ..
                } = &r.state
                {
                    r.rollback_bundle.as_ref().map(|rb| {
                        (
                            r.policy_kind.clone(),
                            r.rollback_agents.iter().cloned().collect(),
                            rb.clone(),
                        )
                    })
                } else {
                    None
                }
            })
            .collect();
        for (kind, agents, rb) in halted_rollbacks {
            for agent in agents {
                mgr.agent_policy_overrides
                    .insert((agent, kind.clone()), rb.clone());
            }
        }

        Ok(mgr)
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

    /// Pre-flight verifies a pre-signed CNCF DSSE policy bundle for a multi-host/fleet rollout
    /// (requiring `payload.scope == "fleet"`), verifying Ed25519 signature, `key_epoch`, and Tier 1 compiler.
    pub fn verify_policy_bundle_preflight(
        &self,
        doc: &DsseDoc,
        expected_kind: &str,
    ) -> Result<PolicyBundlePayload, String> {
        self.verify_policy_bundle_preflight_for_target(doc, expected_kind, None)
    }

    /// Pre-flight verifies a pre-signed CNCF DSSE policy bundle with explicit target scope validation:
    /// - When `single_target_agent` is `None` (multi-host/group rollout): requires `payload.scope == "fleet"`;
    /// - When `single_target_agent` is `Some(id)`: allows `payload.scope == "fleet"` OR exact `payload.scope == id`.
    ///
    /// Always rejects `"group:*"`, empty scopes, wildcards, and mismatched single-host scopes.
    pub fn verify_policy_bundle_preflight_for_target(
        &self,
        doc: &DsseDoc,
        expected_kind: &str,
        single_target_agent: Option<&str>,
    ) -> Result<PolicyBundlePayload, String> {
        let payload = self.verify_policy_bundle_inner(doc, Some(expected_kind))?;
        validate_policy_bundle_scope(&payload.scope, single_target_agent)?;
        Ok(payload)
    }

    /// Pre-flight verifies a pre-signed CNCF DSSE policy bundle of any supported `policy_kind`
    /// (verifying Ed25519 signature BEFORE parsing JSON payload!). Used by sub-Masters before forwarding:
    /// - `target_agents == Some([single])`: allows `"fleet"` or exact `single`;
    /// - `target_agents == Some(multi)`: multi-host ring dispatch REQUIRES `payload.scope == "fleet"`;
    /// - `target_agents == None`: raw downstream bundle allows `"fleet"` or concrete non-wildcard `agent_id`.
    pub fn verify_policy_bundle_preflight_any_kind(
        &self,
        doc: &DsseDoc,
        target_agents: Option<&[String]>,
    ) -> Result<PolicyBundlePayload, String> {
        let payload = self.verify_policy_bundle_inner(doc, None)?;
        match target_agents {
            Some([single]) => validate_policy_bundle_scope(&payload.scope, Some(single))?,
            Some(_) => validate_policy_bundle_scope(&payload.scope, None)?,
            None => validate_concrete_or_fleet_scope(&payload.scope)?,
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

    /// Submits a staged rollout after full Zero-Key DSSE + scope + Tier 1 compiler + circuit-breaker +
    /// forward-monotonic rollback validation. Captures pre-ring baseline health of Ring 0 (`Canary`).
    pub fn submit_rollout(
        &mut self,
        submission: RolloutSubmission,
        fleet: &FleetRegistry,
        cascade: &CascadeManager,
        now_ms: u64,
    ) -> Result<RolloutRecord, String> {
        submission.circuit_breaker.validate()?;

        // Determine if rollout explicitly targets a single unique agent_id (otherwise requires scope == "fleet")
        let explicit_unique_agents: BTreeSet<&str> = submission
            .circuit_breaker
            .ring_targets
            .values()
            .flat_map(|v| v.iter().map(String::as_str))
            .collect();
        let single_target_agent = if !submission.circuit_breaker.ring_targets.is_empty()
            && explicit_unique_agents.len() == 1
        {
            explicit_unique_agents.into_iter().next()
        } else {
            None
        };

        let target_payload = self.verify_policy_bundle_preflight_for_target(
            &submission.target_bundle,
            &submission.policy_kind,
            single_target_agent,
        )?;
        let target_version = target_payload.policy_version;

        let rollback_version = if let Some(rb) = &submission.rollback_bundle {
            let rb_payload = self.verify_policy_bundle_preflight_for_target(
                rb,
                &submission.policy_kind,
                single_target_agent,
            )?;
            if rb_payload.policy_version <= target_version {
                return Err(format!(
                    "forward-monotonic rollback invariant violated: rollback_version ({}) MUST be strictly greater than target_version ({target_version})",
                    rb_payload.policy_version
                ));
            }
            Some(rb_payload.policy_version)
        } else {
            None
        };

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
                if let Some(next_ring) = current_ring.next() {
                    let next_members = resolve_ring_members(
                        next_ring,
                        &rec.policy_kind,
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
                    if let Some(slot) = self.store.rollouts.get_mut(&rid) {
                        slot.state = RolloutState::Completed {
                            completed_at_ms: now_ms,
                        };
                    }
                    self.store
                        .latest_bundles
                        .insert(rec.policy_kind.clone(), rec.target_bundle.clone());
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
        let rec = DispatchedCommand {
            command_id: cmd_id.clone(),
            target_agent_id: target,
            routed_via_child: route_via_child.to_string(),
            dsse: doc.clone(),
            dispatched_at_ms: unix_now_ms(),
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
        let rec = DispatchedCommand {
            command_id: command_id.clone(),
            target_agent_id,
            routed_via_child: routed_via_child.clone(),
            dsse: doc.clone(),
            dispatched_at_ms: unix_now_ms(),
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
    pub fn record_receipt(
        &mut self,
        sender_child_id: &str,
        receipt: OpenC2Receipt,
    ) -> Result<RecordedReceipt, String> {
        let Some(cmd) = self.store.dispatched_commands.get_mut(&receipt.command_id) else {
            return Ok(RecordedReceipt {
                accepted: false,
                originated_from_parent: false,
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
        cmd.terminal_receipt = Some(receipt);
        // Clear heavy DSSE payload & signatures once terminal receipt is durably recorded (`REV-M13`).
        cmd.dsse.payload.clear();
        cmd.dsse.signatures.clear();
        self.persist_store()?;
        Ok(RecordedReceipt {
            accepted: true,
            originated_from_parent,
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

    /// Pops all currently queued DSSE envelopes for `child_id` (used by gRPC stream and HTTP poll).
    pub fn drain_envelopes(&mut self, child_id: &str) -> Vec<DsseDoc> {
        self.pending_envelopes
            .remove(child_id)
            .map(|q| q.into_iter().collect())
            .unwrap_or_default()
    }

    /// Returns desired policy bundle DSSE for `(agent_id, policy_kind)` if any override or global bundle exists.
    pub fn desired_bundle_for(&self, agent_id: &str, policy_kind: &str) -> Option<DsseDoc> {
        self.agent_policy_overrides
            .get(&(agent_id.to_string(), policy_kind.to_string()))
            .cloned()
            .or_else(|| self.store.latest_bundles.get(policy_kind).cloned())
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

fn validate_policy_bundle_scope(
    scope: &str,
    single_target_agent: Option<&str>,
) -> Result<(), String> {
    let trimmed = scope.trim();
    if trimmed.is_empty() {
        return Err("PolicyBundlePayload.scope cannot be empty".into());
    }
    if trimmed.starts_with("group:") || trimmed.contains('*') {
        return Err(format!(
            "PolicyBundlePayload.scope {trimmed:?} is rejected: probes accept only \"fleet\" or exact target agent_id"
        ));
    }
    match single_target_agent {
        None => {
            if trimmed != "fleet" {
                return Err(format!(
                    "multi-host/group rollout requires PolicyBundlePayload.scope == \"fleet\", got {trimmed:?}"
                ));
            }
        }
        Some(target) => {
            if trimmed != "fleet" && trimmed != target {
                return Err(format!(
                    "PolicyBundlePayload.scope {trimmed:?} does not match target agent_id {target:?}"
                ));
            }
        }
    }
    Ok(())
}

fn validate_concrete_or_fleet_scope(scope: &str) -> Result<(), String> {
    let trimmed = scope.trim();
    if trimmed.is_empty() || trimmed.starts_with("group:") || trimmed.contains('*') {
        return Err(format!(
            "PolicyBundlePayload.scope {trimmed:?} is invalid (must be \"fleet\" or concrete agent_id)"
        ));
    }
    Ok(())
}

fn resolve_ring_members(
    ring: RolloutRing,
    policy_kind: &str,
    cb: &CircuitBreakerPolicy,
    fleet: &FleetRegistry,
    cascade: &CascadeManager,
) -> Vec<String> {
    if let Some(explicit) = cb.ring_targets.get(&ring) {
        return explicit
            .iter()
            .filter(|id| {
                if let Some(p) = fleet.get(id) {
                    layer_matches_policy_kind(p.probe_layer_enum(), policy_kind)
                } else if let Some(layer) = cascade.route_probe_layer(id) {
                    layer_matches_policy_kind(layer, policy_kind)
                } else {
                    true
                }
            })
            .cloned()
            .collect();
    }
    let mut eligible: BTreeSet<String> = fleet
        .probes_in_group(&cb.target_group)
        .into_iter()
        .filter(|id| {
            fleet
                .get(id)
                .is_some_and(|p| layer_matches_policy_kind(p.probe_layer_enum(), policy_kind))
        })
        .collect();
    if cb.target_group == "*" {
        for r in cascade.all_routes() {
            let layer =
                pb::ProbeLayer::try_from(r.probe_layer).unwrap_or(pb::ProbeLayer::Unspecified);
            if layer != pb::ProbeLayer::Master && layer_matches_policy_kind(layer, policy_kind) {
                eligible.insert(r.agent_id.clone());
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
        // 1. Reject "group:*" scope and mismatched single-host scope!
        let group_scope = sign_policy_with_scope(&sk, "group:prod", POLICY_KIND_LSM, 1, valid_v1);
        assert!(
            mgr.verify_policy_bundle_preflight(&group_scope, POLICY_KIND_LSM)
                .is_err()
        );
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
}
