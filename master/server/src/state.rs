//! Central shared `MasterState` wiring FleetRegistry, RolloutManager, RegionalCorrelator,
//! TemporalEngine, FilterPipeline, CascadeManager, ActiveBackChecker, ArtifactStore,
//! NorthboundExporter, 80%/20% atomic ingestion queue, watchdog loop, and upstream sub-Master loop.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use prost::Message;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use xdr_proto::dsse::{
    DsseDoc, PAYLOAD_TYPE_OPENC2_COMMAND, PAYLOAD_TYPE_POLICY_BUNDLE, PAYLOAD_TYPE_TRUST_ROTATION,
};
use xdr_proto::openc2::{OpenC2Receipt, OpenC2ReceiptStatus};
use xdr_proto::otlp::{ResourceMeta, events_to_otlp_request, verify_otlp_http_export_response};
use xdr_proto::pb;
use xdr_proto::pb::agent_service_client::AgentServiceClient;
use xdr_proto::pb::otel::collector::logs::v1::logs_service_client::LogsServiceClient;
use xdr_proto::topology::{DataSinkKind, normalize_otlp_http_url};
use xdr_proto::trust::{
    POLICY_KIND_AGENT_CONFIG, POLICY_KIND_APP, POLICY_KIND_LSM, POLICY_KIND_NETWORK, PolicyScope,
    TrustRotationSummary, parse_policy_scope,
};

use crate::cascade::{
    ActiveBackChecker, BackcheckEvidence, BackcheckVerdict, CascadeManager, SubtreeNodeSummary,
    WatchdogAlert, build_master_data_keepalive, query_passive_witness_for_probe,
};
use crate::conduits::artifact_http::ArtifactStore;
use crate::conduits::tls_util::{
    PeerIdentity, build_http_client, build_tonic_endpoint, ensure_private_dir, unix_now_ms,
    unix_now_ns, unix_now_secs,
};
use crate::config::MasterConfig;
use crate::correlator::{CorrelatedEvent, MasterIncident, RegionalCorrelator};
use crate::filter_pipeline::{FilterContext, FilterPipeline, ScopedSuppressionRule};
use crate::fleet::{FleetRegistry, ParsedHealthUpdate, ProbeRecord, RegistrationInput};
use crate::northbound::{NorthboundExporter, NorthboundMetricsSnapshot};
use crate::rollout::{
    DispatchedCommand, PolicyScopeClearError, PolicyScopeClearResult, RolloutManager,
    RolloutRecord, RolloutSubmission, layer_matches_policy_kind,
};
use crate::temporal::TemporalEngine;

/// Internal parent-to-sub-Master transport wrapper for ring-scoped rollout dispatches.
/// Carries the target recipient list alongside the untouched, byte-for-byte pre-signed DSSE policy bundle.
pub const PAYLOAD_TYPE_MASTER_RING_DISPATCH: &str =
    "application/vnd.xdr.master-ring-dispatch.v1+json";

/// Internal parent-to-sub-Master transport wrapper for cascading persisted policy scope clears.
pub const PAYLOAD_TYPE_MASTER_SCOPE_CLEAR: &str = "application/vnd.xdr.master-scope-clear.v1+json";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct MasterRingDispatchPayload {
    target_agent_ids: Vec<String>,
    policy_bundle_dsse: DsseDoc,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MasterScopeClearPayload {
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared_max_version: Option<u64>,
}

/// Standardized authorization / validation error mapped identically to gRPC `Status` and HTTP status.
#[derive(Clone, Debug)]
pub enum ControlError {
    PermissionDenied(String),
    InvalidArgument(String),
    NotFound(String),
    Internal(String),
}

impl ControlError {
    pub fn into_tonic(self) -> tonic::Status {
        match self {
            Self::PermissionDenied(m) => tonic::Status::permission_denied(m),
            Self::InvalidArgument(m) => tonic::Status::invalid_argument(m),
            Self::NotFound(m) => tonic::Status::not_found(m),
            Self::Internal(m) => tonic::Status::internal(m),
        }
    }

    pub fn http_status(&self) -> http::StatusCode {
        match self {
            Self::PermissionDenied(_) => http::StatusCode::FORBIDDEN,
            Self::InvalidArgument(_) => http::StatusCode::BAD_REQUEST,
            Self::NotFound(_) => http::StatusCode::NOT_FOUND,
            Self::Internal(_) => http::StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::PermissionDenied(m)
            | Self::InvalidArgument(m)
            | Self::NotFound(m)
            | Self::Internal(m) => m,
        }
    }
}

/// Unified response bundles returned on `Register` / `enroll` / `poll`.
#[derive(Clone, Debug, Default)]
pub struct ControlDeliveryBundle {
    pub agent_id: String,
    pub commands: Vec<DsseDoc>,
    pub trust_rotation_dsse: Option<DsseDoc>,
    pub config_bundle_dsse: Option<DsseDoc>,
    pub policy_bundle_dsse: Option<DsseDoc>,
    pub app_policy_bundle_dsse: Option<DsseDoc>,
    pub network_policy_bundle_dsse: Option<DsseDoc>,
    /// Informational hint matching retained active signed `SET_WORKLOAD_ISOLATION` command
    /// (actual enforcement ALWAYS arrives via the re-enqueued signed DSSE command).
    pub workload_isolated: bool,
}

/// Token bucket per-agent rate limiter for OTLP data ingestion.
struct AgentBucket {
    tokens: f64,
    last_refill_ms: u64,
}

/// Whole-batch atomic ingestion queue enforcing 80% normal cap + 20% Critical/watchdog reservation.
pub struct AtomicIngestQueue {
    capacity: usize,
    normal_limit: usize,
    queue: Mutex<VecDeque<CorrelatedEvent>>,
    notify: Notify,
    paused: AtomicBool,
}

impl AtomicIngestQueue {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(10);
        let normal_limit = (cap * 80) / 100;
        Self {
            capacity: cap,
            normal_limit,
            queue: Mutex::new(VecDeque::new()),
            notify: Notify::new(),
            paused: AtomicBool::new(false),
        }
    }

    /// Atomically enqueues ALL records in `batch` or rejects ALL records (0 enqueued).
    pub fn try_enqueue_batch(
        &self,
        batch: Vec<CorrelatedEvent>,
        is_critical_batch: bool,
    ) -> Result<(), usize> {
        if batch.is_empty() {
            return Ok(());
        }
        let batch_len = batch.len();
        let limit = if is_critical_batch {
            self.capacity
        } else {
            self.normal_limit
        };
        let mut q = self.queue.lock().unwrap();
        if q.len().saturating_add(batch_len) > limit {
            return Err(batch_len);
        }
        q.extend(batch);
        drop(q);
        self.notify.notify_one();
        Ok(())
    }

    pub fn pop_front(&self) -> Option<CorrelatedEvent> {
        if self.paused.load(Ordering::Acquire) {
            return None;
        }
        self.queue.lock().unwrap().pop_front()
    }

    pub fn len(&self) -> usize {
        self.queue.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.lock().unwrap().is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn normal_limit(&self) -> usize {
        self.normal_limit
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Release);
        if !paused {
            self.notify.notify_one();
        }
    }

    pub async fn wait_for_work(&self) {
        self.notify.notified().await;
    }
}

/// Global observable counters exposed via `GET /v1/admin/metrics`.
#[derive(Default)]
pub struct MasterMetrics {
    pub otlp_records_accepted: AtomicU64,
    pub otlp_batches_rejected_backpressure: AtomicU64,
    pub otlp_records_rejected_backpressure: AtomicU64,
    pub otlp_batches_rejected_rate_limit: AtomicU64,
    pub otlp_batches_rejected_oversized: AtomicU64,
    pub otlp_batches_rejected_auth: AtomicU64,
    pub data_keepalives_consumed_locally: AtomicU64,
    pub control_auth_failures: AtomicU64,
    pub watchdog_alerts_emitted: AtomicU64,
    pub watchdog_alerts_forwarded: AtomicU64,
    pub incidents_synthesized: AtomicU64,
}

#[derive(Clone, Debug, Serialize)]
pub struct MasterMetricsSnapshot {
    pub master_node_id: String,
    pub fleet_count: usize,
    pub subtree_routes_count: usize,
    pub ingest_queue_len: usize,
    pub ingest_queue_capacity: usize,
    pub causal_edges_count: usize,
    pub held_events_count: usize,
    pub otlp_records_accepted: u64,
    pub otlp_batches_rejected_backpressure: u64,
    pub otlp_records_rejected_backpressure: u64,
    pub otlp_batches_rejected_rate_limit: u64,
    pub otlp_batches_rejected_oversized: u64,
    pub otlp_batches_rejected_auth: u64,
    pub data_keepalives_consumed_locally: u64,
    pub control_auth_failures: u64,
    pub watchdog_alerts_emitted: u64,
    pub watchdog_alerts_forwarded: u64,
    pub incidents_synthesized: u64,
    pub filter_suppressed: u64,
    pub filter_promoted: u64,
    pub filter_rollups_emitted: u64,
    pub filter_rolled_up_events: u64,
    pub northbound: NorthboundMetricsSnapshot,
}

/// Central thread-safe shared state for a single `xdr-master` instance.
///
/// # Global Lock Order Invariant (MANDATORY — Prevents AB-BA Deadlocks)
///
/// Whenever multiple `std::sync::Mutex` fields on `MasterState` are held simultaneously,
/// callers MUST acquire them strictly in this total order:
///
/// 1. `fleet`
/// 2. `cascade`
/// 3. `rollout`
/// 4. `correlator`
/// 5. `temporal`
/// 6. `filter`
///
/// Auxiliary leaf locks (`rate_buckets`, `priority_rate_buckets`, `live_streams`,
/// `recent_incidents`) are ALWAYS acquired alone and NEVER nested with any core lock.
/// No `std::sync::MutexGuard` may ever be held across an `.await` point.
pub struct MasterState {
    pub config: MasterConfig,
    pub fleet: Mutex<FleetRegistry>,
    pub cascade: Mutex<CascadeManager>,
    pub rollout: Mutex<RolloutManager>,
    pub correlator: Mutex<RegionalCorrelator>,
    pub temporal: Mutex<TemporalEngine>,
    pub filter: Mutex<FilterPipeline>,
    pub backchecker: Arc<ActiveBackChecker>,
    pub artifacts: Arc<ArtifactStore>,
    pub northbound: Arc<NorthboundExporter>,
    pub ingest_queue: Arc<AtomicIngestQueue>,
    rate_buckets: Mutex<HashMap<String, AgentBucket>>,
    /// Dedicated per-agent rate bucket for Critical / watchdog / keepalive batches (never unbounded!).
    priority_rate_buckets: Mutex<HashMap<String, AgentBucket>>,
    /// `child_id -> (monotonic stream_id, live gRPC Commands sender)`.
    live_streams: Mutex<HashMap<String, (u64, mpsc::Sender<pb::DsseEnvelope>)>>,
    next_stream_id: AtomicU64,
    recent_incidents: Mutex<VecDeque<MasterIncident>>,
    receipt_bubble_notify: Arc<Notify>,
    /// Notifies `run_upstream_submaster_loop` whenever subtree topology, health, or applied
    /// policy versions change so parent Master learns of updates in `< 1s` (`REV-H21`).
    pub subtree_dirty_notify: Arc<Notify>,
    pub metrics: MasterMetrics,
}

impl MasterState {
    pub fn open(config: MasterConfig) -> Result<Arc<Self>, String> {
        config.validate()?;
        ensure_private_dir(&config.data_dir).map_err(|e| {
            format!(
                "failed to prepare data_dir {}: {e}",
                config.data_dir.display()
            )
        })?;

        let fleet = FleetRegistry::open(
            Some(&config.data_dir),
            config.max_agents_per_cert,
            config.keepalive_interval_secs,
            config.backcheck.max_allowed_keepalive_secs,
        )?;
        let rollout = RolloutManager::open(
            &config.data_dir,
            config.trust_state_path.as_deref(),
            config.initial_trust_state.clone(),
        )?;
        let wal_dir = config.data_dir.join("edge-wal");
        let correlator = RegionalCorrelator::open(&wal_dir, config.correlator.clone())?;
        let temporal = TemporalEngine::with_default_rules();
        let filter =
            FilterPipeline::new(config.filter.clone(), Vec::<ScopedSuppressionRule>::new());
        let cascade = CascadeManager::open(
            &config.master_node_id,
            &config.data_dir,
            config.allowed_sub_masters.clone(),
            config.backcheck.clone(),
        )?;
        let backchecker = Arc::new(ActiveBackChecker::new(config.backcheck.clone())?);
        let artifacts = ArtifactStore::open(&config.data_dir, config.artifact.clone())?;
        let northbound = NorthboundExporter::open(
            &config.master_node_id,
            &config.data_dir,
            &config.northbound,
            config.upstream_parent.as_ref(),
        )?;
        let ingest_queue = Arc::new(AtomicIngestQueue::new(config.data.ingest_queue_capacity));

        Ok(Arc::new(Self {
            config,
            fleet: Mutex::new(fleet),
            cascade: Mutex::new(cascade),
            rollout: Mutex::new(rollout),
            correlator: Mutex::new(correlator),
            temporal: Mutex::new(temporal),
            filter: Mutex::new(filter),
            backchecker,
            artifacts,
            northbound,
            ingest_queue,
            rate_buckets: Mutex::new(HashMap::new()),
            priority_rate_buckets: Mutex::new(HashMap::new()),
            live_streams: Mutex::new(HashMap::new()),
            next_stream_id: AtomicU64::new(1),
            recent_incidents: Mutex::new(VecDeque::new()),
            receipt_bubble_notify: Arc::new(Notify::new()),
            subtree_dirty_notify: Arc::new(Notify::new()),
            metrics: MasterMetrics::default(),
        }))
    }

    /// Unified registration gate shared by gRPC `Register` and HTTP `/v1/xdr/enroll`.
    ///
    /// Security invariants:
    /// - Non-`MASTER` leaf probes MUST NOT supply untrusted `labels["agent_id"]` or
    ///   `labels["master_node_id"]`, nor claim `self.master_node_id` or any `allowed_sub_masters` ID;
    /// - `PROBE_LAYER_MASTER` claims use ONE canonical `claimed_id`, validated atomically alongside
    ///   `fleet.register` under global lock order `fleet -> cascade` with ZERO partial state on error!
    pub fn handle_register(
        &self,
        peer: &PeerIdentity,
        mut input: RegistrationInput,
    ) -> Result<ControlDeliveryBundle, ControlError> {
        let now_ms = unix_now_ms();
        let is_master_claim = input.probe_layer == pb::ProbeLayer::Master as i32;

        let record = if is_master_claim {
            let claimed_id = input
                .requested_agent_id
                .clone()
                .or_else(|| input.labels.get("master_node_id").cloned())
                .or_else(|| (!input.hostname.trim().is_empty()).then(|| input.hostname.clone()))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ControlError::InvalidArgument(
                        "PROBE_LAYER_MASTER registration requires master_node_id".into(),
                    )
                })?;
            if claimed_id
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == ',' || c == '>')
            {
                return Err(ControlError::InvalidArgument(format!(
                    "invalid sub-Master master_node_id {claimed_id:?}"
                )));
            }
            let zone = input
                .labels
                .get("zone_scope")
                .map(String::as_str)
                .unwrap_or("")
                .to_string();
            // Pass ONE canonical claimed_id into fleet.register so FleetRegistry and CascadeManager
            // always bind the exact same identifier!
            input.requested_agent_id = Some(claimed_id.clone());

            // Global lock order: fleet -> cascade. Validate read-only FIRST, commit fleet.register
            // BEFORE mutating cascade.sub_masters so rejected claims leave ZERO partial state!
            let mut fleet = self.fleet.lock().unwrap();
            let mut cas = self.cascade.lock().unwrap();
            let max_descendants =
                cas.validate_sub_master(peer, &claimed_id, &zone)
                    .map_err(|e| {
                        self.metrics
                            .control_auth_failures
                            .fetch_add(1, Ordering::Relaxed);
                        ControlError::PermissionDenied(e)
                    })?;
            let rec = fleet.register(peer, input, now_ms).map_err(|e| {
                self.metrics
                    .control_auth_failures
                    .fetch_add(1, Ordering::Relaxed);
                ControlError::PermissionDenied(e)
            })?;
            cas.commit_sub_master(peer, &claimed_id, max_descendants);
            rec
        } else {
            // Reject untrusted identity-claiming labels on non-MASTER leaf probes!
            if input.labels.contains_key("agent_id") || input.labels.contains_key("master_node_id")
            {
                self.metrics
                    .control_auth_failures
                    .fetch_add(1, Ordering::Relaxed);
                return Err(ControlError::PermissionDenied(
                    "leaf probes are forbidden from supplying untrusted labels[\"agent_id\"] or labels[\"master_node_id\"]"
                        .into(),
                ));
            }
            let mut fleet = self.fleet.lock().unwrap();
            let cas = self.cascade.lock().unwrap();
            if let Some(req_id) = input
                .requested_agent_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let reserved = req_id == self.config.master_node_id
                    || self
                        .config
                        .allowed_sub_masters
                        .iter()
                        .any(|e| e.master_node_id == req_id)
                    || cas.is_registered_submaster(req_id);
                if reserved {
                    self.metrics
                        .control_auth_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(ControlError::PermissionDenied(format!(
                        "leaf probe forbidden from squatting reserved Master ID {req_id:?}"
                    )));
                }
            }
            fleet.register(peer, input, now_ms).map_err(|e| {
                self.metrics
                    .control_auth_failures
                    .fetch_add(1, Ordering::Relaxed);
                ControlError::PermissionDenied(e)
            })?
        };

        // REV-H21: Notify upstream parent Master promptly when a child registers or reconnects.
        self.subtree_dirty_notify.notify_one();

        // REV-M13: Re-enqueue retained signed SET_WORKLOAD_ISOLATION DSSE command on reconnect
        // so zero-trust probes enforce isolation cryptographically rather than trusting the bool hint.
        let now_unix = unix_now_secs();
        {
            let mut rollout = self.rollout.lock().unwrap();
            let _ = rollout.requeue_workload_isolation_on_reconnect(&record.agent_id, now_unix);
        }

        // R1-HIGH-03 / R2A-CRIT-01 / R2A-HIGH-03: Catch up reconnecting sub-Masters by replaying
        // persisted monotonic scope-clear tombstones BEFORE active persisted bundles (omitting
        // any agent_bundles superseded by a strictly higher persisted baseline).
        // Strictly adheres to global lock order `fleet -> cascade -> rollout`.
        if record.is_sub_master() {
            {
                let fleet = self.fleet.lock().unwrap();
                let cas = self.cascade.lock().unwrap();
                let mut rollout = self.rollout.lock().unwrap();
                let descendant_ids: BTreeSet<String> = cas
                    .all_routes()
                    .filter(|r| r.via_child_master_id == record.agent_id)
                    .map(|r| r.agent_id.clone())
                    .collect();
                for (scope_str, kind, cleared_ver) in rollout.persisted_cleared_scope_tombstones() {
                    let owned_by_other_branch = parse_policy_scope(&scope_str, Some(&kind))
                        .ok()
                        .and_then(|s| match s {
                            PolicyScope::Agent(id) => cas
                                .get_route(&id)
                                .map(|r| r.via_child_master_id != record.agent_id),
                            _ => None,
                        })
                        .unwrap_or(false);
                    if owned_by_other_branch {
                        continue;
                    }
                    if let Some(clear_doc) =
                        build_scope_clear_doc(scope_str, Some(kind), Some(cleared_ver))
                    {
                        rollout.enqueue_envelope_dedup(&record.agent_id, clear_doc);
                    }
                }
                let (raw_docs, wrapped_agent_docs) =
                    rollout.persisted_bundles_for_submaster_catchup(&descendant_ids, &fleet, &cas);
                for doc in raw_docs {
                    rollout.enqueue_envelope_dedup(&record.agent_id, doc);
                }
                for (aid, doc) in wrapped_agent_docs {
                    if let Some(wrapped) = build_ring_dispatch_doc(vec![aid], doc) {
                        rollout.enqueue_envelope_dedup(&record.agent_id, wrapped);
                    }
                }
            }
            self.push_live_if_connected(&record.agent_id);
        }

        let bundle = self.build_delivery_bundle(&record.agent_id, false);
        Ok(bundle)
    }

    /// Unified health & poll handler shared by gRPC `ReportHealth` and HTTP `/v1/xdr/poll`.
    /// Also parses sub-Master subtree summaries & triggers 3-phase reconnect reconciliation!
    /// Strictly respects global lock order `fleet -> cascade -> rollout`.
    pub async fn handle_health_or_poll(
        &self,
        peer: &PeerIdentity,
        agent_id: &str,
        health_json: Option<&serde_json::Value>,
        drain_commands: bool,
    ) -> Result<ControlDeliveryBundle, ControlError> {
        let now_ms = unix_now_ms();
        // Verify mTLS cert_fp <-> agent_id identity binding and record health under fleet lock
        let update = health_json
            .map(ParsedHealthUpdate::from_json)
            .unwrap_or_default();
        let (probe, mut subtree_dirty) = {
            let mut fleet = self.fleet.lock().unwrap();
            if let Err(e) = fleet.verify_direct_peer_binding(peer, agent_id) {
                self.metrics
                    .control_auth_failures
                    .fetch_add(1, Ordering::Relaxed);
                return Err(ControlError::PermissionDenied(e));
            }
            let prev_state = fleet.get(agent_id).map(|p| {
                (
                    p.health_state,
                    p.config_version,
                    p.policy_version,
                    p.app_policy_version,
                    p.network_policy_version,
                    p.signer_key_epoch,
                    p.root_trust_version,
                    p.policy_integrity_tampered,
                    p.isolated,
                    p.workload_isolated,
                    p.host_isolated,
                    p.isolation_reported,
                )
            });
            let prev_iso = fleet
                .get(agent_id)
                .map(|p| (p.isolation_reported, p.isolated));
            let updated = fleet
                .record_health(agent_id, update, now_ms)
                .map_err(ControlError::NotFound)?;
            let next_state = (
                updated.health_state,
                updated.config_version,
                updated.policy_version,
                updated.app_policy_version,
                updated.network_policy_version,
                updated.signer_key_epoch,
                updated.root_trust_version,
                updated.policy_integrity_tampered,
                updated.isolated,
                updated.workload_isolated,
                updated.host_isolated,
                updated.isolation_reported,
            );
            if prev_iso.is_some_and(|(prev_rep, prev_isolated)| {
                prev_rep && updated.isolation_reported && prev_isolated != updated.isolated
            }) {
                // Global lock order: fleet (1) -> rollout (3).
                // Advance dispatch order monotonically past all prior commands and `now_ms`,
                // and pin the probe watermark so delayed same-ms / NTP-step-back receipts
                // cannot roll back this authoritative live `Health` transition.
                let transition_order = self
                    .rollout
                    .lock()
                    .unwrap()
                    .advance_order_for_isolation_transition(now_ms);
                fleet.advance_isolation_watermark(agent_id, transition_order);
            }
            (updated, prev_state != Some(next_state))
        };

        // Pre-parse subtree payload outside locks, then acquire STRICTLY in global order `fleet -> cascade`!
        let parsed_subtree = if probe.is_sub_master()
            && let Some(hj) = health_json
            && let Some(nodes_val) = hj.get("subtree_nodes")
            && let Ok(nodes) = serde_json::from_value::<Vec<SubtreeNodeSummary>>(nodes_val.clone())
        {
            let hop_path: Vec<String> = hj
                .get("hop_path")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_else(|| vec![agent_id.to_string()]);
            Some((hop_path, nodes))
        } else {
            None
        };

        let mut immediate_alerts: Vec<WatchdogAlert> = Vec::new();
        let mut newly_added_descendants: BTreeSet<String> = BTreeSet::new();
        {
            if let Some((hop_path, nodes)) = parsed_subtree {
                // Global lock order: fleet (1) -> cascade (2) -> rollout (3)! (Zero AB-BA deadlock!)
                let mut fleet = self.fleet.lock().unwrap();
                let mut cas = self.cascade.lock().unwrap();
                let prev_routes: HashMap<String, (i32, bool, bool)> = nodes
                    .iter()
                    .filter_map(|n| {
                        cas.get_route(&n.agent_id).map(|r| {
                            (
                                n.agent_id.clone(),
                                (r.probe_layer, r.isolation_reported, r.isolated),
                            )
                        })
                    })
                    .collect();
                match cas.update_subtree_report_tracked(
                    agent_id,
                    peer.cert_fp.as_deref(),
                    &hop_path,
                    &nodes,
                    &mut fleet,
                    now_ms,
                ) {
                    Ok((alerts, routes_changed)) => {
                        immediate_alerts.extend(alerts);
                        if routes_changed {
                            subtree_dirty = true;
                        }
                        let mut transitioned_routes: Vec<String> = Vec::new();
                        for n in &nodes {
                            if let Some(route) = cas.get_route(&n.agent_id)
                                && route.via_child_master_id == agent_id
                            {
                                if !prev_routes.contains_key(&n.agent_id) {
                                    newly_added_descendants.insert(n.agent_id.clone());
                                } else if let Some(&(prev_layer, prev_rep, prev_iso)) =
                                    prev_routes.get(&n.agent_id)
                                    && prev_layer == route.probe_layer
                                    && prev_rep
                                    && route.isolation_reported
                                    && prev_iso != route.isolated
                                {
                                    transitioned_routes.push(n.agent_id.clone());
                                }
                            }
                        }
                        if !transitioned_routes.is_empty() {
                            let transition_order = self
                                .rollout
                                .lock()
                                .unwrap()
                                .advance_order_for_isolation_transition(now_ms);
                            for aid in transitioned_routes {
                                cas.advance_route_isolation_watermark(&aid, transition_order);
                            }
                        }
                    }
                    Err(e) => return Err(ControlError::InvalidArgument(e)),
                }
            } else {
                self.cascade
                    .lock()
                    .unwrap()
                    .record_healthy_keepalive(agent_id, now_ms);
            }
        }

        // Sync persisted single-agent bundles for any newly learned descendants to this sub-Master.
        // Strictly adheres to global lock order `fleet -> cascade -> rollout`.
        if !newly_added_descendants.is_empty() {
            let mut enqueued_any = false;
            {
                let fleet = self.fleet.lock().unwrap();
                let cas = self.cascade.lock().unwrap();
                let mut rollout = self.rollout.lock().unwrap();
                let (raw_docs, wrapped_agent_docs) = rollout
                    .persisted_bundles_for_submaster_catchup(
                        &newly_added_descendants,
                        &fleet,
                        &cas,
                    );
                // Only enqueue Agent-scoped docs for newly added descendants (global/service/group
                // were already synced on Register or completion broadcast).
                for doc in raw_docs {
                    if let Some(p) = crate::rollout::extract_bundle_payload(&doc)
                        && matches!(
                            parse_policy_scope(&p.scope, Some(&p.policy_kind)),
                            Ok(PolicyScope::Agent(_))
                        )
                    {
                        rollout.enqueue_envelope_dedup(agent_id, doc);
                        enqueued_any = true;
                    }
                }
                for (aid, doc) in wrapped_agent_docs {
                    if let Some(wrapped) = build_ring_dispatch_doc(vec![aid], doc) {
                        rollout.enqueue_envelope_dedup(agent_id, wrapped);
                        enqueued_any = true;
                    }
                }
            }
            if enqueued_any {
                self.push_live_if_connected(agent_id);
            }
        }

        if subtree_dirty {
            self.subtree_dirty_notify.notify_one();
        }

        if !immediate_alerts.is_empty() {
            self.emit_watchdog_alerts_immediately(immediate_alerts)
                .await;
        }

        // Evaluate staged rollouts against fresh health snapshot & SubtreeRouteTable (`fleet -> cascade -> rollout`)
        // and immediately push affected Halted rollbacks, ring promotions, or completed scope broadcasts!
        self.evaluate_rollouts_tick(now_ms);

        Ok(self.build_delivery_bundle(agent_id, drain_commands))
    }

    /// Unified terminal command receipt handler shared by gRPC `ReportCommandResult`,
    /// gRPC `Commands` stream, and HTTP `/v1/xdr/receipts`.
    /// Persists locally AND bubbles upward via durable `CascadeReceiptOutbox` ONLY when the
    /// command originated from an upstream parent Master (`originated_from_parent == true`)!
    pub fn handle_receipt(
        &self,
        peer: &PeerIdentity,
        explicit_sender_hint: Option<&str>,
        receipt: OpenC2Receipt,
    ) -> Result<bool, ControlError> {
        // Identify the direct child caller cryptographically when mTLS is active
        let direct_sender = if let Some(fp) = &peer.cert_fp {
            // Check direct probe match first, then authenticated sub-Master match
            let direct_ok = self
                .fleet
                .lock()
                .unwrap()
                .verify_direct_peer_binding(peer, &receipt.agent_id)
                .is_ok();
            if direct_ok {
                receipt.agent_id.clone()
            } else if let Some(sm_id) = self.cascade.lock().unwrap().find_submaster_by_cert_fp(fp) {
                if let Some(hint) = explicit_sender_hint
                    && hint != sm_id
                {
                    self.metrics
                        .control_auth_failures
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(ControlError::PermissionDenied(format!(
                        "mTLS sub-Master cert belongs to {sm_id:?}, not {hint:?}"
                    )));
                }
                sm_id
            } else {
                self.metrics
                    .control_auth_failures
                    .fetch_add(1, Ordering::Relaxed);
                return Err(ControlError::PermissionDenied(format!(
                    "mTLS cert does not authorize receipt for agent_id {:?}",
                    receipt.agent_id
                )));
            }
        } else {
            // Plaintext test mode: use explicit sender hint (for sub-Master bubbling) or agent_id
            explicit_sender_hint
                .map(ToString::to_string)
                .unwrap_or_else(|| receipt.agent_id.clone())
        };

        let recorded = {
            let mut rollout = self.rollout.lock().unwrap();
            rollout
                .record_receipt(&direct_sender, receipt.clone())
                .map_err(|e| {
                    self.metrics
                        .control_auth_failures
                        .fetch_add(1, Ordering::Relaxed);
                    ControlError::PermissionDenied(e)
                })?
        };

        // Update confirmed probe/route isolation state AFTER releasing `rollout` lock,
        // strictly following global lock order `fleet -> cascade`.
        if recorded.accepted
            && let Some(tr) = recorded.isolation_transition
        {
            let isolation_changed = {
                let mut fleet = self.fleet.lock().unwrap();
                let mut cas = self.cascade.lock().unwrap();
                match fleet.record_isolation_receipt(&receipt.agent_id, tr) {
                    Some(changed) => changed,
                    None => {
                        cas.record_route_isolation_receipt(&receipt.agent_id, &direct_sender, tr)
                    }
                }
            };
            if isolation_changed {
                self.subtree_dirty_notify.notify_one();
            }
        }

        // Only bubble receipts upward if the command actually originated from our upstream parent!
        // Locally submitted commands on sub-Master B MUST NOT enter B's receipt_outbox!
        if recorded.accepted
            && recorded.originated_from_parent
            && self.config.upstream_parent.is_some()
        {
            let mut cas = self.cascade.lock().unwrap();
            cas.receipt_outbox
                .push(receipt)
                .map_err(ControlError::Internal)?;
            self.receipt_bubble_notify.notify_one();
        }
        Ok(recorded.accepted)
    }

    fn build_delivery_bundle(&self, agent_id: &str, drain_commands: bool) -> ControlDeliveryBundle {
        // Read probe metadata from fleet and drop fleet lock IMMEDIATELY before locking rollout!
        let probe_meta = self
            .fleet
            .lock()
            .unwrap()
            .get(agent_id)
            .map(|p| (p.probe_layer_enum(), p.app_name.clone(), p.group.clone()));

        let mut rollout = self.rollout.lock().unwrap();
        let commands = if drain_commands {
            rollout.drain_envelopes(agent_id)
        } else {
            Vec::new()
        };
        let workload_isolated = rollout.is_workload_isolated(agent_id, unix_now_secs());
        let (
            config_bundle_dsse,
            policy_bundle_dsse,
            app_policy_bundle_dsse,
            network_policy_bundle_dsse,
        ) = if let Some((layer, app_name, group)) = probe_meta {
            (
                rollout.desired_bundle_for_probe(
                    agent_id,
                    layer,
                    &app_name,
                    &group,
                    POLICY_KIND_AGENT_CONFIG,
                ),
                rollout.desired_bundle_for_probe(
                    agent_id,
                    layer,
                    &app_name,
                    &group,
                    POLICY_KIND_LSM,
                ),
                rollout.desired_bundle_for_probe(
                    agent_id,
                    layer,
                    &app_name,
                    &group,
                    POLICY_KIND_APP,
                ),
                rollout.desired_bundle_for_probe(
                    agent_id,
                    layer,
                    &app_name,
                    &group,
                    POLICY_KIND_NETWORK,
                ),
            )
        } else {
            // R1-LOW-01: fail-closed when probe metadata is missing from FleetRegistry.
            (None, None, None, None)
        };
        ControlDeliveryBundle {
            agent_id: agent_id.to_string(),
            commands,
            trust_rotation_dsse: rollout.latest_trust_rotation(),
            config_bundle_dsse,
            policy_bundle_dsse,
            app_policy_bundle_dsse,
            network_policy_bundle_dsse,
            workload_isolated,
        }
    }

    /// Evaluates active rollouts under global lock order `fleet -> cascade -> rollout`, then
    /// dispatches ring/rollback deliveries and broadcasts completed scoped bundles to sub-Masters.
    pub fn evaluate_rollouts_tick(&self, now_ms: u64) {
        let report = {
            let fleet = self.fleet.lock().unwrap();
            let cas = self.cascade.lock().unwrap();
            let mut rollout = self.rollout.lock().unwrap();
            rollout
                .evaluate_rollouts(&fleet, &cas, now_ms)
                .unwrap_or_default()
        };
        if !report.deliveries.is_empty() {
            self.dispatch_policy_deliveries(&report.deliveries);
        }
        if !report.completed_scope_broadcasts.is_empty()
            || !report.completed_submaster_syncs.is_empty()
        {
            self.broadcast_completed_scopes(
                &report.completed_scope_broadcasts,
                &report.completed_submaster_syncs,
            );
        }
    }

    fn broadcast_completed_scopes(
        &self,
        broadcasts: &[DsseDoc],
        targeted_syncs: &[(String, DsseDoc)],
    ) {
        let sub_masters: Vec<String> = if broadcasts.is_empty() {
            Vec::new()
        } else {
            self.fleet
                .lock()
                .unwrap()
                .all_probes()
                .into_iter()
                .filter(|p| p.is_sub_master())
                .map(|p| p.agent_id)
                .collect()
        };
        let mut to_push: BTreeSet<String> = BTreeSet::new();
        {
            let mut rollout = self.rollout.lock().unwrap();
            for sm_id in &sub_masters {
                for doc in broadcasts {
                    rollout.enqueue_envelope(sm_id, doc.clone());
                }
                to_push.insert(sm_id.clone());
            }
            for (sm_id, doc) in targeted_syncs {
                rollout.enqueue_envelope(sm_id, doc.clone());
                to_push.insert(sm_id.clone());
            }
        }
        for sm_id in to_push {
            self.push_live_if_connected(&sm_id);
        }
    }

    /// Clears a non-fleet persisted policy scope locally and propagates versioned
    /// `PAYLOAD_TYPE_MASTER_SCOPE_CLEAR` downward to all direct sub-Masters (`R1-CRIT-02`, `R2A-HIGH-03`).
    pub fn clear_policy_scope(
        &self,
        raw_scope: &str,
        policy_kind: Option<&str>,
    ) -> Result<PolicyScopeClearResult, PolicyScopeClearError> {
        self.clear_policy_scope_inner(raw_scope, policy_kind, None)
    }

    fn clear_policy_scope_inner(
        &self,
        raw_scope: &str,
        policy_kind: Option<&str>,
        max_version: Option<u64>,
    ) -> Result<PolicyScopeClearResult, PolicyScopeClearError> {
        let (res, propagate_docs) = {
            let mut rollout = self.rollout.lock().unwrap();
            let (res, recorded_tombstones) =
                rollout.clear_policy_scope_with_max_version(raw_scope, policy_kind, max_version)?;
            let mut docs = Vec::new();
            if !recorded_tombstones.is_empty() {
                for (kind, ver) in recorded_tombstones {
                    if let Some(doc) =
                        build_scope_clear_doc(res.scope.clone(), Some(kind), Some(ver))
                    {
                        docs.push(doc);
                    }
                }
            } else {
                let existing_tombstones =
                    rollout.cleared_scope_tombstones_for(&res.scope, policy_kind);
                if !existing_tombstones.is_empty() {
                    for (kind, ver) in existing_tombstones {
                        if let Some(doc) =
                            build_scope_clear_doc(res.scope.clone(), Some(kind), Some(ver))
                        {
                            docs.push(doc);
                        }
                    }
                } else if let Some(doc) = build_scope_clear_doc(
                    res.scope.clone(),
                    policy_kind.map(ToString::to_string),
                    max_version.or(res.cleared_version),
                ) {
                    docs.push(doc);
                }
            }
            (res, docs)
        };

        if !propagate_docs.is_empty() {
            let sub_masters: Vec<String> = self
                .fleet
                .lock()
                .unwrap()
                .all_probes()
                .into_iter()
                .filter(|p| p.is_sub_master())
                .map(|p| p.agent_id)
                .collect();
            if !sub_masters.is_empty() {
                {
                    let mut rollout = self.rollout.lock().unwrap();
                    for sm_id in &sub_masters {
                        for doc in &propagate_docs {
                            rollout.enqueue_envelope_dedup(sm_id, doc.clone());
                        }
                    }
                }
                for sm_id in &sub_masters {
                    self.push_live_if_connected(sm_id);
                }
            }
        }
        Ok(res)
    }

    /// Registers a live gRPC `Commands` stream sender for `child_id` with a monotonic `stream_id`,
    /// immediately flushes queued DSSE envelopes (re-enqueuing any unsent envelopes on full channel),
    /// and returns the assigned `stream_id` so old closing streams can NEVER detach newer streams.
    pub fn attach_command_stream(
        &self,
        child_id: &str,
        tx: mpsc::Sender<pb::DsseEnvelope>,
    ) -> Result<u64, String> {
        let stream_id = self.next_stream_id.fetch_add(1, Ordering::Relaxed);
        self.live_streams
            .lock()
            .unwrap()
            .insert(child_id.to_string(), (stream_id, tx.clone()));

        let queued = self.rollout.lock().unwrap().drain_envelopes(child_id);
        let mut failed = Vec::new();
        for doc in queued {
            match doc.to_pb() {
                Ok(env) => {
                    if tx.try_send(env).is_err() {
                        failed.push(doc);
                    }
                }
                Err(_) => failed.push(doc),
            }
        }
        if !failed.is_empty() {
            self.rollout
                .lock()
                .unwrap()
                .requeue_envelopes_front(child_id, failed);
        }
        Ok(stream_id)
    }

    /// Detaches `child_id`'s live gRPC stream ONLY IF the stored `stream_id` matches `stream_id`
    /// (prevents a stale closing stream from evicting a newer replacement stream!).
    pub fn detach_command_stream(&self, child_id: &str, stream_id: u64) {
        let mut map = self.live_streams.lock().unwrap();
        if map
            .get(child_id)
            .is_some_and(|(existing_id, _)| *existing_id == stream_id)
        {
            map.remove(child_id);
        }
    }

    /// Pushes queued DSSE envelopes to `child_id`'s live gRPC stream if connected, re-enqueuing
    /// unsent envelopes in FIFO order if the channel is full or closed.
    pub fn push_live_if_connected(&self, child_id: &str) {
        let tx_opt = self
            .live_streams
            .lock()
            .unwrap()
            .get(child_id)
            .map(|(_, tx)| tx.clone());
        let Some(tx) = tx_opt else {
            return;
        };
        let queued = self.rollout.lock().unwrap().drain_envelopes(child_id);
        let mut failed = Vec::new();
        for doc in queued {
            match doc.to_pb() {
                Ok(env) => {
                    if tx.try_send(env).is_err() {
                        failed.push(doc);
                    }
                }
                Err(_) => failed.push(doc),
            }
        }
        if !failed.is_empty() {
            self.rollout
                .lock()
                .unwrap()
                .requeue_envelopes_front(child_id, failed);
        }
    }

    /// Routes `(target_agent_id, bundle)` rollout deliveries:
    /// - Direct probes receive their already-queued raw DSSE bundle immediately via live gRPC push;
    /// - Transitive subtree probes are grouped by direct sub-Master `next_hop` into a ring-scoped
    ///   `PAYLOAD_TYPE_MASTER_RING_DISPATCH` wrapper carrying the untouched pre-signed DSSE bundle
    ///   so sub-Masters NEVER spray Canary bundles to 100% of their direct children!
    fn dispatch_policy_deliveries(&self, deliveries: &[(String, DsseDoc)]) {
        if deliveries.is_empty() {
            return;
        }
        let mut direct_hops: Vec<String> = Vec::new();
        // Group transitive targets by (next_hop, raw_bundle_json_key) -> (bundle, targets)
        let mut submaster_groups: HashMap<(String, String), (DsseDoc, Vec<String>)> =
            HashMap::new();

        {
            let fleet = self.fleet.lock().unwrap();
            let cas = self.cascade.lock().unwrap();
            for (agent_id, bundle) in deliveries {
                let Some(hop) = cas.resolve_next_hop(agent_id, &fleet) else {
                    continue;
                };
                if hop == *agent_id {
                    if !direct_hops.contains(&hop) {
                        direct_hops.push(hop);
                    }
                } else {
                    let bkey = serde_json::to_string(bundle).unwrap_or_default();
                    let entry = submaster_groups
                        .entry((hop, bkey))
                        .or_insert_with(|| (bundle.clone(), Vec::new()));
                    if !entry.1.contains(agent_id) {
                        entry.1.push(agent_id.clone());
                    }
                }
            }
        }

        let mut submaster_hops: Vec<String> = Vec::new();
        if !submaster_groups.is_empty() {
            let mut rollout = self.rollout.lock().unwrap();
            for ((hop, _), (bundle, targets)) in submaster_groups {
                if let Some(wrapped) = build_ring_dispatch_doc(targets, bundle) {
                    rollout.enqueue_envelope(&hop, wrapped);
                    if !submaster_hops.contains(&hop) {
                        submaster_hops.push(hop);
                    }
                }
            }
        }

        for hop in direct_hops.into_iter().chain(submaster_hops) {
            self.push_live_if_connected(&hop);
        }
    }

    /// Submits a pre-signed DSSE OpenC2 command (Admin API or direct test), resolves its direct or
    /// transitive `SubtreeRouteTable` next hop (`D -> C -> B -> A`), verifies cryptographically,
    /// persists dispatch tracking, and pushes live if connected!
    pub fn submit_command(&self, doc: DsseDoc) -> Result<DispatchedCommand, String> {
        let now_unix = unix_now_secs();
        let opened = self
            .rollout
            .lock()
            .unwrap()
            .verify_openc2_command_preflight(&doc, now_unix)?;
        let target_agent_id = opened.envelope.target_agent_id.clone();

        let next_hop = {
            let fleet = self.fleet.lock().unwrap();
            let cas = self.cascade.lock().unwrap();
            cas.resolve_next_hop(&target_agent_id, &fleet)
                .ok_or_else(|| {
                    format!(
                        "no route to target_agent_id {target_agent_id:?} in FleetRegistry or SubtreeRouteTable"
                    )
                })?
        };

        let dispatched = {
            let mut rollout = self.rollout.lock().unwrap();
            rollout.submit_command(doc, &next_hop, now_unix)?
        };
        self.push_live_if_connected(&next_hop);
        Ok(dispatched)
    }

    /// Submits a staged rollout after full Zero-Key pre-flight & forward-monotonic rollback check.
    /// Strictly respects global lock order `fleet -> cascade -> rollout`.
    pub fn submit_rollout(&self, submission: RolloutSubmission) -> Result<RolloutRecord, String> {
        let now_ms = unix_now_ms();
        let record = {
            let fleet = self.fleet.lock().unwrap();
            let cas = self.cascade.lock().unwrap();
            let mut rollout = self.rollout.lock().unwrap();
            rollout.submit_rollout(submission, &fleet, &cas, now_ms)?
        };
        let deliveries: Vec<(String, DsseDoc)> = record
            .active_ring_members
            .iter()
            .map(|agent| (agent.clone(), record.target_bundle.clone()))
            .collect();
        self.dispatch_policy_deliveries(&deliveries);
        Ok(record)
    }

    /// Submits a pre-signed `TrustRotation` / `RootRecovery` DSSE bundle, applying it to this
    /// Master's own `TrustState` FIRST, then forwarding byte-for-byte to all direct children!
    pub fn submit_trust_rotation(&self, doc: DsseDoc) -> Result<TrustRotationSummary, String> {
        let now_unix = unix_now_secs();
        let direct_children: Vec<String> = self
            .fleet
            .lock()
            .unwrap()
            .all_probes()
            .into_iter()
            .map(|p| p.agent_id)
            .collect();
        let summary = {
            let mut rollout = self.rollout.lock().unwrap();
            rollout.submit_trust_rotation(
                doc,
                &self.config.master_node_id,
                now_unix,
                &direct_children,
            )?
        };
        for child in &direct_children {
            self.push_live_if_connected(child);
        }
        Ok(summary)
    }

    /// Atomically checks and consumes per-agent OTLP token buckets across all senders in a batch.
    /// Uses a dedicated `priority_rate_buckets` pool for Critical/watchdog/keepalive records so
    /// normal floods never starve priority traffic while untrusted leaf probes can NEVER bypass
    /// rate limiting completely!
    pub fn check_batch_rate_limit(
        &self,
        sender_costs: &HashMap<String, usize>,
        use_priority_bucket: bool,
    ) -> bool {
        if sender_costs.is_empty() {
            return true;
        }
        let now_ms = unix_now_ms();
        let burst = self.config.data.per_agent_rate_burst as f64;
        let rps = self.config.data.per_agent_rate_per_sec as f64;
        let mut map = if use_priority_bucket {
            self.priority_rate_buckets.lock().unwrap()
        } else {
            self.rate_buckets.lock().unwrap()
        };

        // Pass 1: refill and verify ALL senders have enough tokens (atomic all-or-nothing!)
        for (agent_id, &count) in sender_costs {
            let cost = count.max(1) as f64;
            let bucket = map.entry(agent_id.clone()).or_insert_with(|| AgentBucket {
                tokens: burst,
                last_refill_ms: now_ms,
            });
            let elapsed_secs = now_ms.saturating_sub(bucket.last_refill_ms) as f64 / 1000.0;
            if elapsed_secs > 0.0 {
                bucket.tokens = (bucket.tokens + elapsed_secs * rps).min(burst);
                bucket.last_refill_ms = now_ms;
            }
            if bucket.tokens < cost {
                return false;
            }
        }
        // Pass 2: deduct tokens atomically
        for (agent_id, &count) in sender_costs {
            let cost = count.max(1) as f64;
            if let Some(bucket) = map.get_mut(agent_id) {
                bucket.tokens -= cost;
            }
        }
        true
    }

    /// Checks per-agent OTLP token bucket rate limit (`true` = allowed, `false` = rate limited).
    pub fn check_agent_rate_limit(&self, agent_id: &str, batch_len: usize) -> bool {
        let mut map = HashMap::with_capacity(1);
        map.insert(agent_id.to_string(), batch_len.max(1));
        self.check_batch_rate_limit(&map, false)
    }

    /// Processes a single ingested event through:
    /// `RegionalCorrelator -> TemporalEngine -> FilterPipeline -> NorthboundExporter`.
    pub async fn process_single_event(&self, ev: CorrelatedEvent) {
        let now_ms = unix_now_ms();
        let (group, group_size) = {
            let fleet = self.fleet.lock().unwrap();
            let g = fleet.probe_group(&ev.agent_id);
            let sz = fleet.group_size(&g).max(1);
            (g, sz)
        };

        let (mut incidents, decision) = {
            let fleet = self.fleet.lock().unwrap();
            let mut corr = self.correlator.lock().unwrap();
            let corr_out = corr.ingest(&ev, &fleet);

            let mut temporal = self.temporal.lock().unwrap();
            let temp_incidents = temporal.evaluate(&ev, &corr_out.new_edges, &corr);
            drop(temporal);

            let mut all_incidents = corr_out.new_incidents;
            all_incidents.extend(temp_incidents);

            let mut filter = self.filter.lock().unwrap();
            let dec = filter.process(
                &ev,
                &mut all_incidents,
                &corr,
                FilterContext {
                    group: &group,
                    group_size,
                    master_node_id: &self.config.master_node_id,
                    now_ms,
                },
            );
            (all_incidents, dec)
        };

        if !incidents.is_empty() {
            self.metrics
                .incidents_synthesized
                .fetch_add(incidents.len() as u64, Ordering::Relaxed);
            let mut rec = self.recent_incidents.lock().unwrap();
            for inc in incidents.drain(..) {
                if rec.len() >= 1024 {
                    rec.pop_front();
                }
                rec.push_back(inc);
            }
        }

        if !decision.protected_events.is_empty() {
            let is_urgent = decision
                .protected_events
                .iter()
                .any(|e| e.priority == pb::EventPriority::Critical as i32 || e.class_uid == 2005);
            self.northbound
                .enqueue_protected(decision.protected_events, is_urgent)
                .await;
        }
        if !decision.sheddable_rollups.is_empty() {
            self.northbound
                .enqueue_sheddable(decision.sheddable_rollups)
                .await;
        }
    }

    /// Emits `xdr.watchdog.*` alerts IMMEDIATELY to Protected northbound (bypassing hold buffer
    /// and 30m idle keepalive timer) and forces immediate flush!
    pub async fn emit_watchdog_alerts_immediately(&self, alerts: Vec<WatchdogAlert>) {
        if alerts.is_empty() {
            return;
        }
        self.metrics
            .watchdog_alerts_emitted
            .fetch_add(alerts.len() as u64, Ordering::Relaxed);
        let events: Vec<pb::AgentEvent> =
            alerts.iter().map(WatchdogAlert::to_agent_event).collect();
        self.northbound.enqueue_protected(events, true).await;
    }

    /// Runs one complete deterministic watchdog tick:
    /// 1. Collects overdue / `stopping`-expired direct children (respecting `LifecycleRegistry`);
    /// 2. Executes anti-SSRF layer-aware `ActiveBackChecker` + passive cross-witness check;
    /// 3. Marks broken sub-Master descendants `BehindBrokenMaster` and evaluates rollout quorum;
    /// 4. Immediately escalates `xdr.watchdog.*` alerts upward;
    /// 5. Flushes expired `RegionalHoldBuffer` noise into compact `5020` Sheddable rollups.
    pub async fn run_watchdog_tick(&self, now_ms: u64) -> Vec<WatchdogAlert> {
        let plan = {
            let mut fleet = self.fleet.lock().unwrap();
            fleet.prune_stale_ip_claims(now_ms);
            let mut cas = self.cascade.lock().unwrap();
            cas.collect_watchdog_candidates(&fleet, now_ms)
        };

        let mut emitted = Vec::new();
        let now_ns = (now_ms as i64).saturating_mul(1_000_000);

        if plan.is_mass_disconnect {
            let mut evidences = Vec::with_capacity(plan.candidates.len());
            for cand in &plan.candidates {
                let (is_shared, witness) = {
                    let fleet = self.fleet.lock().unwrap();
                    let shared = cand.probe.immutable_peer_ip.is_some_and(|ip| {
                        fleet.is_shared_peer_ip(ip) || fleet.is_non_unique_ip(ip)
                    });
                    let corr = self.correlator.lock().unwrap();
                    let w = query_passive_witness_for_probe(&corr, &cand.probe, now_ns);
                    (shared, w)
                };
                let ev = self
                    .backchecker
                    .check_probe(
                        &cand.probe,
                        is_shared,
                        witness,
                        cand.was_graceful_stop,
                        cand.was_shutdown,
                    )
                    .await;
                evidences.push(ev);
            }
            let alert = self.cascade.lock().unwrap().build_mass_disconnect_alert(
                plan.all_missed_ids,
                evidences,
                now_ms,
            );
            emitted.push(alert);
        } else {
            for cand in &plan.candidates {
                let (is_shared, witness) = {
                    let fleet = self.fleet.lock().unwrap();
                    let shared = cand.probe.immutable_peer_ip.is_some_and(|ip| {
                        fleet.is_shared_peer_ip(ip) || fleet.is_non_unique_ip(ip)
                    });
                    let corr = self.correlator.lock().unwrap();
                    let w = query_passive_witness_for_probe(&corr, &cand.probe, now_ns);
                    (shared, w)
                };
                let ev = self
                    .backchecker
                    .check_probe(
                        &cand.probe,
                        is_shared,
                        witness,
                        cand.was_graceful_stop,
                        cand.was_shutdown,
                    )
                    .await;
                let alert_opt = {
                    let mut fleet = self.fleet.lock().unwrap();
                    let mut cas = self.cascade.lock().unwrap();
                    cas.finalize_backcheck_verdict(cand, ev, &mut fleet, now_ms)
                };
                self.subtree_dirty_notify.notify_one();
                if let Some(alert) = alert_opt {
                    emitted.push(alert);
                }
            }
        }

        // Continuous passive-witness monitoring for probes that previously reported untrusted Health.stopping:
        // if resumed network/NDR traffic is observed later, fire HostAliveAfterGracefulStop immediately!
        for mon in &plan.stopping_witness_monitors {
            let witness = {
                let corr = self.correlator.lock().unwrap();
                query_passive_witness_for_probe(&corr, &mon.probe, now_ns)
            };
            if let Some(w) = witness {
                let verdict = if mon.probe.probe_layer_enum() == pb::ProbeLayer::Application {
                    BackcheckVerdict::AppAliveRaspTampered
                } else {
                    BackcheckVerdict::HostAliveAfterGracefulStop
                };
                let (target_ip, ip_source) = if let Some(vip) = mon.probe.verified_ip {
                    (Some(vip.to_string()), "verified_ip".to_string())
                } else if let Some(pip) = mon.probe.immutable_peer_ip {
                    (Some(pip.to_string()), "immutable_peer_ip".to_string())
                } else {
                    (None, "none".to_string())
                };
                let ev = BackcheckEvidence {
                    target_agent_id: mon.probe.agent_id.clone(),
                    target_ip,
                    ip_source,
                    tcp_probed_ports: Vec::new(),
                    tcp_outcome: "passive_witness_resumed".into(),
                    passive_witness: Some(w),
                    ssrf_blocked_reason: None,
                    verdict,
                };
                let alert_opt = {
                    let mut fleet = self.fleet.lock().unwrap();
                    let mut cas = self.cascade.lock().unwrap();
                    cas.finalize_backcheck_verdict(mon, ev, &mut fleet, now_ms)
                };
                self.subtree_dirty_notify.notify_one();
                if let Some(alert) = alert_opt {
                    emitted.push(alert);
                }
            }
        }

        // Re-evaluate rollouts (e.g., shifting to PausedAwaitingQuorum when probes are BehindBrokenMaster!)
        // Strictly adheres to global lock order: fleet -> cascade -> rollout!
        self.evaluate_rollouts_tick(now_ms);

        // Flush expired unpromoted Low noise into compact 5020 rollups
        let rollups = {
            let mut filter = self.filter.lock().unwrap();
            filter.flush_expired_rollups(now_ms, &self.config.master_node_id)
        };
        if !rollups.is_empty() {
            self.northbound.enqueue_sheddable(rollups).await;
        }

        if !emitted.is_empty() {
            self.emit_watchdog_alerts_immediately(emitted.clone()).await;
        }
        emitted
    }

    /// Background worker draining `AtomicIngestQueue` into the correlation/filtering pipeline.
    pub async fn run_ingest_worker(
        self: Arc<Self>,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        loop {
            while let Some(ev) = self.ingest_queue.pop_front() {
                self.process_single_event(ev).await;
            }
            tokio::select! {
                _ = self.ingest_queue.wait_for_work() => {}
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        while let Some(ev) = self.ingest_queue.pop_front() {
                            self.process_single_event(ev).await;
                        }
                        break;
                    }
                }
            }
        }
    }

    /// Background watchdog & rollout timer loop.
    pub async fn run_watchdog_loop(
        self: Arc<Self>,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        let tick = Duration::from_millis(self.config.backcheck.watchdog_tick_ms.max(50));
        loop {
            tokio::select! {
                _ = tokio::time::sleep(tick) => {
                    let _ = self.run_watchdog_tick(unix_now_ms()).await;
                }
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    }

    fn keepalive_jittered_duration(&self) -> Duration {
        let keepalive_secs = self.config.keepalive_interval_secs.max(1);
        // Deterministic ±10% jitter derived from master_node_id hash (avoiding thundering herd)
        let jitter_ms = {
            let h = self.config.master_node_id.bytes().fold(0u64, |acc, b| {
                acc.wrapping_mul(31).wrapping_add(u64::from(b))
            });
            let span = (keepalive_secs * 200).max(1); // ±10% -> 20% span in ms
            let offset = (h % span) as i64 - ((keepalive_secs * 100) as i64);
            ((keepalive_secs as i64) * 1000 + offset).max(200) as u64
        };
        Duration::from_millis(jitter_ms)
    }

    fn build_local_data_keepalive(&self) -> pb::AgentEvent {
        let subtree_count = {
            let fleet = self.fleet.lock().unwrap();
            let cas = self.cascade.lock().unwrap();
            cas.build_subtree_summary(&fleet).0.len()
        };
        build_master_data_keepalive(
            &self.config.master_node_id,
            self.config.keepalive_interval_secs.max(1),
            subtree_count,
        )
    }

    /// Top-level `xdr-master` periodic northbound data-plane keepalive loop when `upstream_parent`
    /// is `None` (direct connection to SOC LM). Emits directly to `northbound` without entering `xdr-spool`.
    pub async fn run_northbound_data_keepalive_loop(
        self: Arc<Self>,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        let mut interval = tokio::time::interval(self.keepalive_jittered_duration());
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let _ = self.send_northbound_data_keepalive().await;
                }
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    }

    /// Emits a single hop-local keepalive packet directly via `northbound` (`OtlpHttp`/`OtlpGrpc`).
    pub async fn send_northbound_data_keepalive(&self) -> Result<(), String> {
        let ev = self.build_local_data_keepalive();
        self.northbound.send_keepalive_direct(ev).await
    }

    /// Upstream sub-Master client loop (`B -> C`, `C -> D`):
    /// - Registers as `PROBE_LAYER_MASTER = 5`;
    /// - Keeps bidirectional `Commands` stream open to route `D -> C -> B -> A` commands & policies;
    /// - Sends periodic control keepalives (with subtree summaries) + hop-local data keepalives on
    ///   `keepalive_interval_secs` (`±10%` deterministic jitter);
    /// - Drains durable `CascadeReceiptOutbox` (`A -> B -> C -> D`) reliably across restarts!
    pub async fn run_upstream_submaster_loop(
        self: Arc<Self>,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        let Some(parent_cfg) = self.config.upstream_parent.clone() else {
            return;
        };
        let keepalive_secs = self.config.keepalive_interval_secs.max(1);
        let ka_dur = self.keepalive_jittered_duration();

        loop {
            if *shutdown.borrow() {
                break;
            }
            let ep = match build_tonic_endpoint(
                &parent_cfg.control_grpc_endpoint,
                parent_cfg.ca_pem.as_ref(),
                parent_cfg.client_cert_pem.as_ref(),
                parent_cfg.client_key_pem.as_ref(),
            ) {
                Ok(e) => e,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
            };
            let Ok(channel) = ep.connect().await else {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(300)) => continue,
                    _ = shutdown.changed() => break,
                }
            };
            let mut client = AgentServiceClient::new(channel.clone())
                .max_decoding_message_size(16 * 1024 * 1024);

            // 1. Register as PROBE_LAYER_MASTER = 5
            let reg_req = self.build_parent_register_request(&parent_cfg, keepalive_secs);
            let reg_resp = match client.register(reg_req).await {
                Ok(r) => r.into_inner(),
                Err(_) => {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(300)) => continue,
                        _ = shutdown.changed() => break,
                    }
                }
            };
            // Process RegisterResponse.trust_rotation_dsse immediately so offline sub-Masters
            // catch up to rotated signer epochs BEFORE receiving new-epoch commands/policies!
            if let Some(rot_env) = reg_resp.trust_rotation_dsse {
                let rot_doc = DsseDoc::from_pb(&rot_env);
                let _ = self.submit_trust_rotation(rot_doc);
            }

            // 2. Immediately send initial control health + subtree summary + data keepalive
            let _ = self.send_parent_control_keepalive(&mut client).await;
            let _ = self.send_parent_data_keepalive(&parent_cfg).await;
            let _ = self.drain_parent_receipts(&mut client).await;

            // 3. Open bidirectional Commands stream for D -> C -> B -> A command & policy relay
            let (cmd_tx, cmd_rx) = mpsc::channel::<pb::CommandResult>(64);
            // Send handshake message identifying this sub-Master
            let _ = cmd_tx
                .send(pb::CommandResult {
                    agent_id: self.config.master_node_id.clone(),
                    command_id: String::new(),
                    ..Default::default()
                })
                .await;
            let mut cmd_stream = match client.commands(ReceiverStream::new(cmd_rx)).await {
                Ok(resp) => resp.into_inner(),
                Err(_) => {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(300)) => continue,
                        _ = shutdown.changed() => break,
                    }
                }
            };

            let mut ka_interval = tokio::time::interval(ka_dur);
            ka_interval.tick().await; // consume immediate first tick
            let mut receipt_poll = tokio::time::interval(Duration::from_millis(200));

            loop {
                tokio::select! {
                    msg = cmd_stream.message() => {
                        match msg {
                            Ok(Some(env)) => {
                                self.handle_parent_downstream_envelope(env);
                            }
                            _ => break, // stream broken -> reconnect
                        }
                    }
                    _ = self.subtree_dirty_notify.notified() => {
                        // REV-H21: Coalesce rapid subtree topology/health/version updates with a
                        // short 100ms debounce so parent learns of changes in < 1s even when
                        // keepalive_interval_secs = 1800.
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                            res = shutdown.changed() => {
                                if res.is_err() || *shutdown.borrow() {
                                    return;
                                }
                            }
                        }
                        // Consume any permit coalesced during the 100ms debounce sleep.
                        let _ = tokio::select! {
                            biased;
                            _ = self.subtree_dirty_notify.notified() => true,
                            _ = std::future::ready(()) => false,
                        };
                        if self.send_parent_control_keepalive(&mut client).await.is_err() {
                            break;
                        }
                    }
                    _ = ka_interval.tick() => {
                        if self.send_parent_control_keepalive(&mut client).await.is_err() {
                            break;
                        }
                        let _ = self.send_parent_data_keepalive(&parent_cfg).await;
                    }
                    _ = self.receipt_bubble_notify.notified() => {
                        let _ = self.drain_parent_receipts(&mut client).await;
                    }
                    _ = receipt_poll.tick() => {
                        let _ = self.drain_parent_receipts(&mut client).await;
                    }
                    res = shutdown.changed() => {
                        if res.is_err() || *shutdown.borrow() {
                            return;
                        }
                    }
                }
            }
        }
    }

    async fn send_parent_control_keepalive(
        &self,
        client: &mut AgentServiceClient<tonic::transport::Channel>,
    ) -> Result<(), String> {
        let (nodes, max_depth) = {
            let fleet = self.fleet.lock().unwrap();
            let cas = self.cascade.lock().unwrap();
            cas.build_subtree_summary(&fleet)
        };
        let payload = serde_json::json!({
            "master_node_id": self.config.master_node_id,
            "reportedUnixMs": unix_now_ms(),
            "keepalive_interval_secs": self.config.keepalive_interval_secs,
            "subtree_count": nodes.len(),
            "subtree_max_depth": max_depth,
            "subtree_nodes": nodes,
            "hop_path": [self.config.master_node_id],
        });
        client
            .report_health(pb::HealthRequest {
                agent_id: self.config.master_node_id.clone(),
                health_json: payload.to_string(),
            })
            .await
            .map_err(|e| format!("parent ReportHealth failed: {e}"))?;
        Ok(())
    }

    fn build_parent_register_request(
        &self,
        parent_cfg: &crate::config::UpstreamParentConfig,
        keepalive_secs: u64,
    ) -> pb::RegisterRequest {
        let mut labels = HashMap::new();
        labels.insert("master_node_id".into(), self.config.master_node_id.clone());
        labels.insert("keepalive_interval_secs".into(), keepalive_secs.to_string());
        if !parent_cfg.zone_scope.is_empty() {
            labels.insert("zone_scope".into(), parent_cfg.zone_scope.clone());
        }
        pb::RegisterRequest {
            hostname: xdr_proto::resolve_effective_hostname(None),
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            agent_version: env!("CARGO_PKG_VERSION").into(),
            probe_layer: pb::ProbeLayer::Master as i32,
            labels,
            ..Default::default()
        }
    }

    fn build_parent_keepalive_meta(&self) -> ResourceMeta {
        ResourceMeta {
            agent_id: self.config.master_node_id.clone(),
            hostname: xdr_proto::resolve_effective_hostname(None),
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            service_name: "xdr-master".into(),
            service_version: env!("CARGO_PKG_VERSION").into(),
            upstream_mode: "master".into(),
            probe_layer: "master".into(),
            extra_attributes: Vec::new(),
        }
    }

    async fn send_parent_data_keepalive(
        &self,
        parent_cfg: &crate::config::UpstreamParentConfig,
    ) -> Result<(), String> {
        let ev = self.build_local_data_keepalive();
        let meta = self.build_parent_keepalive_meta();
        let req = events_to_otlp_request(&meta, &[ev]);
        match DataSinkKind::parse(&parent_cfg.data_sink)? {
            DataSinkKind::OtlpGrpc => {
                let ep = build_tonic_endpoint(
                    &parent_cfg.data_otlp_endpoint,
                    parent_cfg.ca_pem.as_ref(),
                    parent_cfg.client_cert_pem.as_ref(),
                    parent_cfg.client_key_pem.as_ref(),
                )?;
                let ch = ep
                    .connect()
                    .await
                    .map_err(|e| format!("parent OTLP gRPC connect failed: {e}"))?;
                let mut logs_client = LogsServiceClient::new(ch);
                logs_client
                    .export(req)
                    .await
                    .map_err(|e| format!("parent data keepalive failed: {e}"))?;
                Ok(())
            }
            DataSinkKind::OtlpHttp => {
                let client = build_http_client(
                    parent_cfg.ca_pem.as_ref(),
                    parent_cfg.client_cert_pem.as_ref(),
                    parent_cfg.client_key_pem.as_ref(),
                )?;
                let url = normalize_otlp_http_url(&parent_cfg.data_otlp_endpoint);
                let resp = client
                    .post_bytes(
                        &url,
                        "application/x-protobuf",
                        req.encode_to_vec(),
                        Duration::from_secs(5),
                    )
                    .await?;
                if !(200..300).contains(&resp.status) {
                    return Err(format!(
                        "parent data keepalive HTTP non-2xx status {}",
                        resp.status
                    ));
                }
                verify_otlp_http_export_response(&resp.body)?;
                Ok(())
            }
            DataSinkKind::Jsonl => Ok(()),
        }
    }

    async fn drain_parent_receipts(
        &self,
        client: &mut AgentServiceClient<tonic::transport::Channel>,
    ) -> Result<(), String> {
        loop {
            let next_opt = self
                .cascade
                .lock()
                .unwrap()
                .receipt_outbox
                .peek_front()
                .cloned();
            let Some(receipt) = next_opt else {
                break;
            };
            let mut req = tonic::Request::new(receipt.to_pb_result());
            if let Ok(val) = self.config.master_node_id.parse() {
                req.metadata_mut().insert("x-xdr-sender-id", val);
            }
            match client.report_command_result(req).await {
                Ok(resp) => {
                    let ack = resp.into_inner();
                    if ack.command_id == receipt.command_id {
                        let _ = self
                            .cascade
                            .lock()
                            .unwrap()
                            .receipt_outbox
                            .ack_front(&receipt.command_id);
                    } else {
                        break;
                    }
                }
                Err(status) => match status.code() {
                    // Permanent parent rejections MUST be popped & audit-logged so one poison-pill
                    // receipt can NEVER block all subsequent cascaded receipts!
                    tonic::Code::NotFound
                    | tonic::Code::PermissionDenied
                    | tonic::Code::InvalidArgument => {
                        eprintln!(
                            "xdr-master ({}) dropping permanently rejected cascaded receipt command_id={} agent_id={} code={:?} msg={}",
                            self.config.master_node_id,
                            receipt.command_id,
                            receipt.agent_id,
                            status.code(),
                            status.message()
                        );
                        let _ = self
                            .cascade
                            .lock()
                            .unwrap()
                            .receipt_outbox
                            .ack_front(&receipt.command_id);
                        continue;
                    }
                    // Transient transport/availability errors stay queued for retry
                    _ => {
                        return Err(format!("parent ReportCommandResult failed: {status}"));
                    }
                },
            }
        }
        Ok(())
    }

    /// Handles a raw DSSE envelope received from parent Master (`D -> C -> B -> A`).
    /// Preserves raw DSSE bytes untouched (zero-key end-to-end fidelity!).
    fn handle_parent_downstream_envelope(&self, env: pb::DsseEnvelope) {
        let doc = DsseDoc::from_pb(&env);
        let now_unix = unix_now_secs();
        match env.payload_type.as_str() {
            PAYLOAD_TYPE_TRUST_ROTATION => {
                // Apply to own TrustState FIRST so subsequent new-epoch bundles verify cleanly!
                let _ = self.submit_trust_rotation(doc);
            }
            PAYLOAD_TYPE_OPENC2_COMMAND => {
                let opened = match self
                    .rollout
                    .lock()
                    .unwrap()
                    .verify_openc2_command_preflight(&doc, now_unix)
                {
                    Ok(o) => o,
                    Err(e) => {
                        eprintln!(
                            "xdr-master ({}) rejected parent downstream OpenC2 command preflight: {e}",
                            self.config.master_node_id
                        );
                        return;
                    }
                };
                let target = opened.envelope.target_agent_id.clone();
                if target == self.config.master_node_id {
                    // Targeted directly at this Master node itself -> emit succeeded receipt upward
                    let receipt = OpenC2Receipt {
                        agent_id: self.config.master_node_id.clone(),
                        command_id: opened.envelope.command_id,
                        status_code: 200,
                        status: OpenC2ReceiptStatus::Succeeded,
                        detail: "applied on sub-Master".into(),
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
                    let _ = self.cascade.lock().unwrap().receipt_outbox.push(receipt);
                    self.receipt_bubble_notify.notify_one();
                    return;
                }
                let next_hop = {
                    let fleet = self.fleet.lock().unwrap();
                    let cas = self.cascade.lock().unwrap();
                    cas.resolve_next_hop(&target, &fleet)
                };
                if let Some(hop) = next_hop {
                    let cid = opened.envelope.command_id.clone();
                    if let Err(err) = self.rollout.lock().unwrap().record_forwarded_command(
                        cid.clone(),
                        target.clone(),
                        hop.clone(),
                        doc,
                        opened.expires_unix,
                    ) {
                        eprintln!(
                            "xdr-master ({}) failed recording forwarded OpenC2 command (command_id={cid}, target={target}, hop={hop}): {err}",
                            self.config.master_node_id
                        );
                        return;
                    }
                    self.push_live_if_connected(&hop);
                }
            }
            PAYLOAD_TYPE_MASTER_RING_DISPATCH => {
                // Ring-scoped policy dispatch from parent Master: ALWAYS verify inner DSSE policy
                // bundle pre-flight FIRST, then deliver ONLY to specified ring targets (NEVER spray!).
                let Ok(dispatch) =
                    serde_json::from_slice::<MasterRingDispatchPayload>(&env.payload)
                else {
                    return;
                };
                if dispatch.target_agent_ids.is_empty() {
                    return;
                }
                let payload = match self
                    .rollout
                    .lock()
                    .unwrap()
                    .verify_policy_bundle_preflight_any_kind(
                        &dispatch.policy_bundle_dsse,
                        Some(&dispatch.target_agent_ids),
                    ) {
                    Ok(p) => p,
                    Err(_) => return,
                };
                let Ok(scope) = parse_policy_scope(&payload.scope, Some(&payload.policy_kind))
                else {
                    return;
                };
                let mut direct_targets: Vec<(String, pb::ProbeLayer, String, String)> = Vec::new();
                let mut child_submaster_targets: HashMap<String, Vec<String>> = HashMap::new();
                {
                    let fleet = self.fleet.lock().unwrap();
                    let cas = self.cascade.lock().unwrap();
                    for target_id in dispatch.target_agent_ids {
                        let Some(hop) = cas.resolve_next_hop(&target_id, &fleet) else {
                            continue;
                        };
                        if hop == target_id {
                            if let Some(p) = fleet.get(&target_id)
                                && !p.is_sub_master()
                                && layer_matches_policy_kind(
                                    p.probe_layer_enum(),
                                    &payload.policy_kind,
                                )
                                && match &scope {
                                    PolicyScope::Fleet => true,
                                    PolicyScope::Agent(id) => p.agent_id == *id,
                                    PolicyScope::Service(svc) => p.app_name == *svc,
                                    PolicyScope::Group(grp) => p.group == *grp,
                                }
                            {
                                direct_targets.push((
                                    target_id,
                                    p.probe_layer_enum(),
                                    p.app_name.clone(),
                                    p.group.clone(),
                                ));
                            }
                        } else {
                            let list = child_submaster_targets.entry(hop).or_default();
                            if !list.contains(&target_id) {
                                list.push(target_id);
                            }
                        }
                    }
                }
                let mut to_push: Vec<String> = Vec::new();
                {
                    let mut rollout = self.rollout.lock().unwrap();
                    for (target_id, layer, app_name, group) in &direct_targets {
                        // R2A-CRIT-01: refuse to overwrite/push stale ring dispatch over a strictly
                        // higher-version desired policy (e.g. emergency Fleet v5), while allowing
                        // forward-monotonic rollbacks (rb_ver > target_ver).
                        if rollout.set_agent_policy_override_if_not_superseded(
                            target_id,
                            *layer,
                            app_name,
                            group,
                            &payload.policy_kind,
                            payload.policy_version,
                            dispatch.policy_bundle_dsse.clone(),
                        ) {
                            rollout
                                .enqueue_envelope(target_id, dispatch.policy_bundle_dsse.clone());
                            to_push.push(target_id.clone());
                        }
                    }
                    for (hop, targets) in child_submaster_targets {
                        if let Some(wrapped) =
                            build_ring_dispatch_doc(targets, dispatch.policy_bundle_dsse.clone())
                        {
                            rollout.enqueue_envelope(&hop, wrapped);
                            to_push.push(hop);
                        }
                    }
                }
                for hop in to_push {
                    self.push_live_if_connected(&hop);
                }
            }
            PAYLOAD_TYPE_MASTER_SCOPE_CLEAR => {
                let Ok(clear_req) = serde_json::from_slice::<MasterScopeClearPayload>(&env.payload)
                else {
                    return;
                };
                if let Err(err) = self.clear_policy_scope_inner(
                    &clear_req.scope,
                    clear_req.policy_kind.as_deref(),
                    clear_req.cleared_max_version,
                ) {
                    eprintln!(
                        "xdr-master ({}) ignored parent scope clear ({:?}): {err:?}",
                        self.config.master_node_id, clear_req.scope
                    );
                }
            }
            PAYLOAD_TYPE_POLICY_BUNDLE => {
                // ALWAYS run full Zero-Key DSSE + Tier 1 compiler + PolicyScope pre-flight BEFORE persisting/forwarding!
                let payload = match self
                    .rollout
                    .lock()
                    .unwrap()
                    .verify_policy_bundle_preflight_any_kind(&doc, None)
                {
                    Ok(p) => p,
                    Err(_) => return,
                };
                let Ok(scope) = parse_policy_scope(&payload.scope, Some(&payload.policy_kind))
                else {
                    return;
                };

                // Persist monotonically into this sub-Master's scoped store & clear superseded overrides (R1-CRIT-02, R1-HIGH-03, R2A-HIGH-03).
                {
                    let mut rollout = self.rollout.lock().unwrap();
                    if rollout.is_superseded_by_cleared_tombstone(
                        &scope,
                        &payload.policy_kind,
                        payload.policy_version,
                    ) {
                        return;
                    }
                    if let Err(err) = rollout.record_cascaded_policy_bundle(
                        &scope,
                        &payload.policy_kind,
                        payload.policy_version,
                        doc.clone(),
                    ) {
                        eprintln!(
                            "xdr-master ({}) failed persisting cascaded policy bundle ({}): {err}",
                            self.config.master_node_id, scope
                        );
                        return;
                    }
                }

                match &scope {
                    PolicyScope::Agent(id) => {
                        // Single-agent scoped bundle (bare or "agent:<id>"): route ONLY to exact target's next_hop!
                        let next_hop = {
                            let fleet = self.fleet.lock().unwrap();
                            let cas = self.cascade.lock().unwrap();
                            cas.resolve_next_hop(id, &fleet).filter(|hop| {
                                if hop == id {
                                    fleet.get(id).is_some_and(|p| {
                                        !p.is_sub_master()
                                            && layer_matches_policy_kind(
                                                p.probe_layer_enum(),
                                                &payload.policy_kind,
                                            )
                                    })
                                } else {
                                    true
                                }
                            })
                        };
                        if let Some(hop) = next_hop {
                            self.rollout.lock().unwrap().enqueue_envelope(&hop, doc);
                            self.push_live_if_connected(&hop);
                        }
                    }
                    PolicyScope::Service(svc) => {
                        let (direct_leaves, sub_masters): (Vec<String>, Vec<String>) = {
                            let fleet = self.fleet.lock().unwrap();
                            let mut leaves = Vec::new();
                            let mut sms = Vec::new();
                            for p in fleet.all_probes() {
                                if p.is_sub_master() {
                                    sms.push(p.agent_id);
                                } else if p.probe_layer_enum() == pb::ProbeLayer::Application
                                    && p.app_name == *svc
                                {
                                    leaves.push(p.agent_id);
                                }
                            }
                            (leaves, sms)
                        };
                        {
                            let mut rollout = self.rollout.lock().unwrap();
                            rollout.clear_superseded_overrides_for_agents(
                                &direct_leaves,
                                &payload.policy_kind,
                                payload.policy_version,
                            );
                            for target in direct_leaves.iter().chain(sub_masters.iter()) {
                                rollout.enqueue_envelope(target, doc.clone());
                            }
                        }
                        for target in direct_leaves.iter().chain(sub_masters.iter()) {
                            self.push_live_if_connected(target);
                        }
                    }
                    PolicyScope::Group(grp) => {
                        let (direct_leaves, sub_masters): (Vec<String>, Vec<String>) = {
                            let fleet = self.fleet.lock().unwrap();
                            let mut leaves = Vec::new();
                            let mut sms = Vec::new();
                            for p in fleet.all_probes() {
                                if p.is_sub_master() {
                                    sms.push(p.agent_id);
                                } else if layer_matches_policy_kind(
                                    p.probe_layer_enum(),
                                    &payload.policy_kind,
                                ) && p.group == *grp
                                {
                                    leaves.push(p.agent_id);
                                }
                            }
                            (leaves, sms)
                        };
                        {
                            let mut rollout = self.rollout.lock().unwrap();
                            rollout.clear_superseded_overrides_for_agents(
                                &direct_leaves,
                                &payload.policy_kind,
                                payload.policy_version,
                            );
                            for target in direct_leaves.iter().chain(sub_masters.iter()) {
                                rollout.enqueue_envelope(target, doc.clone());
                            }
                        }
                        for target in direct_leaves.iter().chain(sub_masters.iter()) {
                            self.push_live_if_connected(target);
                        }
                    }
                    PolicyScope::Fleet => {
                        let eligible_children: Vec<String> = self
                            .fleet
                            .lock()
                            .unwrap()
                            .all_probes()
                            .into_iter()
                            .filter(|p| {
                                p.is_sub_master()
                                    || layer_matches_policy_kind(
                                        p.probe_layer_enum(),
                                        &payload.policy_kind,
                                    )
                            })
                            .map(|p| p.agent_id)
                            .collect();
                        {
                            let mut rollout = self.rollout.lock().unwrap();
                            for child in &eligible_children {
                                rollout.enqueue_envelope(child, doc.clone());
                            }
                        }
                        for child in &eligible_children {
                            self.push_live_if_connected(child);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    pub fn recent_incidents(&self) -> Vec<MasterIncident> {
        self.recent_incidents
            .lock()
            .unwrap()
            .iter()
            .cloned()
            .collect()
    }

    pub fn recent_watchdog_alerts(&self) -> Vec<WatchdogAlert> {
        self.cascade.lock().unwrap().recent_alerts()
    }

    pub async fn metrics_snapshot(&self) -> MasterMetricsSnapshot {
        let fleet_count = self.fleet.lock().unwrap().probe_count();
        let subtree_routes_count = self.cascade.lock().unwrap().routes_snapshot().len();
        let causal_edges_count = self.correlator.lock().unwrap().edge_store().len();
        let (
            held_events_count,
            filter_suppressed,
            filter_promoted,
            filter_rollups_emitted,
            filter_rolled_up_events,
        ) = {
            let f = self.filter.lock().unwrap();
            (
                f.held_len(),
                f.total_suppressed,
                f.total_promoted,
                f.total_rollups_emitted,
                f.total_rolled_up_events,
            )
        };
        let northbound = self.northbound.metrics_snapshot().await;
        MasterMetricsSnapshot {
            master_node_id: self.config.master_node_id.clone(),
            fleet_count,
            subtree_routes_count,
            ingest_queue_len: self.ingest_queue.len(),
            ingest_queue_capacity: self.ingest_queue.capacity(),
            causal_edges_count,
            held_events_count,
            otlp_records_accepted: self.metrics.otlp_records_accepted.load(Ordering::Relaxed),
            otlp_batches_rejected_backpressure: self
                .metrics
                .otlp_batches_rejected_backpressure
                .load(Ordering::Relaxed),
            otlp_records_rejected_backpressure: self
                .metrics
                .otlp_records_rejected_backpressure
                .load(Ordering::Relaxed),
            otlp_batches_rejected_rate_limit: self
                .metrics
                .otlp_batches_rejected_rate_limit
                .load(Ordering::Relaxed),
            otlp_batches_rejected_oversized: self
                .metrics
                .otlp_batches_rejected_oversized
                .load(Ordering::Relaxed),
            otlp_batches_rejected_auth: self
                .metrics
                .otlp_batches_rejected_auth
                .load(Ordering::Relaxed),
            data_keepalives_consumed_locally: self
                .metrics
                .data_keepalives_consumed_locally
                .load(Ordering::Relaxed),
            control_auth_failures: self.metrics.control_auth_failures.load(Ordering::Relaxed),
            watchdog_alerts_emitted: self.metrics.watchdog_alerts_emitted.load(Ordering::Relaxed),
            watchdog_alerts_forwarded: self
                .metrics
                .watchdog_alerts_forwarded
                .load(Ordering::Relaxed),
            incidents_synthesized: self.metrics.incidents_synthesized.load(Ordering::Relaxed),
            filter_suppressed,
            filter_promoted,
            filter_rollups_emitted,
            filter_rolled_up_events,
            northbound,
        }
    }

    pub fn probe_snapshot(&self) -> Vec<ProbeRecord> {
        self.fleet.lock().unwrap().all_probes()
    }

    pub fn now_ns() -> i64 {
        unix_now_ns()
    }
}

fn build_ring_dispatch_doc(target_agent_ids: Vec<String>, bundle: DsseDoc) -> Option<DsseDoc> {
    let payload = MasterRingDispatchPayload {
        target_agent_ids,
        policy_bundle_dsse: bundle,
    };
    let bytes = serde_json::to_vec(&payload).ok()?;
    Some(DsseDoc {
        payload_type: PAYLOAD_TYPE_MASTER_RING_DISPATCH.to_string(),
        payload: STANDARD.encode(bytes),
        signatures: Vec::new(),
    })
}

fn build_scope_clear_doc(
    scope: String,
    policy_kind: Option<String>,
    cleared_max_version: Option<u64>,
) -> Option<DsseDoc> {
    let payload = MasterScopeClearPayload {
        scope,
        policy_kind,
        cleared_max_version,
    };
    let bytes = serde_json::to_vec(&payload).ok()?;
    Some(DsseDoc {
        payload_type: PAYLOAD_TYPE_MASTER_SCOPE_CLEAR.to_string(),
        payload: STANDARD.encode(bytes),
        signatures: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SubMasterAllowEntry;
    use ed25519_dalek::SigningKey;
    use std::collections::BTreeMap;
    use xdr_proto::dsse;
    use xdr_proto::openc2::{OpenC2Action, OpenC2CommandEnvelope, OpenC2Target};
    use xdr_proto::trust::{RoleKey, TrustState};

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_health_watchdog_and_submit_command_never_deadlock() {
        let dir = std::env::temp_dir().join(format!("xdr-lock-stress-{}", uuid::Uuid::new_v4()));
        let sk = SigningKey::from_bytes(&[33u8; 32]);
        let mut cfg = MasterConfig::ephemeral_loopback("stress-root", dir.clone());
        cfg.initial_trust_state = Some(TrustState {
            root: None,
            command_signer: Some(RoleKey {
                pubkey: sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            policy_signer: None,
            release_signer: None,
        });
        cfg.allowed_sub_masters.push(SubMasterAllowEntry {
            cert_sha256: String::new(),
            master_node_id: "sub-1".into(),
            allowed_zone_scope: String::new(),
            max_descendants: 500,
        });
        let state = MasterState::open(cfg).unwrap();

        let peer_sm = PeerIdentity::plaintext("10.1.0.2:50000".parse().unwrap());
        state
            .handle_register(
                &peer_sm,
                RegistrationInput {
                    requested_agent_id: Some("sub-1".into()),
                    hostname: "sub-1".into(),
                    probe_layer: pb::ProbeLayer::Master as i32,
                    ..Default::default()
                },
            )
            .unwrap();
        let initial_hj = serde_json::json!({
            "hop_path": ["sub-1"],
            "subtree_nodes": [{
                "agent_id": "leaf-1",
                "probe_layer": pb::ProbeLayer::Host as i32,
                "hop_depth": 0,
                "health_state": "healthy",
                "hop_path": ["sub-1"]
            }]
        });
        state
            .handle_health_or_poll(&peer_sm, "sub-1", Some(&initial_hj), false)
            .await
            .unwrap();

        let stress = async {
            let mut tasks = Vec::new();

            // 1. Hammer handle_health_or_poll with subtree_nodes
            for _ in 0..2 {
                let st = state.clone();
                let peer = peer_sm.clone();
                let hj = initial_hj.clone();
                tasks.push(tokio::spawn(async move {
                    for _ in 0..80 {
                        let _ = st
                            .handle_health_or_poll(&peer, "sub-1", Some(&hj), false)
                            .await;
                    }
                }));
            }

            // 2. Hammer run_watchdog_tick concurrently
            {
                let st = state.clone();
                tasks.push(tokio::spawn(async move {
                    let base = unix_now_ms();
                    for i in 0..80 {
                        let _ = st.run_watchdog_tick(base + i * 10).await;
                    }
                }));
            }

            // 3. Hammer submit_command concurrently targeting transitive leaf-1
            {
                let st = state.clone();
                let sk_c = sk.clone();
                tasks.push(tokio::spawn(async move {
                    let now = unix_now_secs();
                    for i in 0..80 {
                        let env_payload = OpenC2CommandEnvelope {
                            command_id: format!("00000000-0000-4000-8000-{i:012}"),
                            target_agent_id: "leaf-1".into(),
                            issued_unix: now - 5,
                            expires_unix: now + 3600,
                            key_epoch: 1,
                            action: OpenC2Action::Deny,
                            target: OpenC2Target::XdrNetwork {
                                target: "198.51.100.42".into(),
                            },
                            args: BTreeMap::new(),
                        };
                        let doc = DsseDoc::from_pb(&dsse::sign(
                            PAYLOAD_TYPE_OPENC2_COMMAND,
                            serde_json::to_vec(&env_payload).unwrap(),
                            &sk_c,
                        ));
                        let _ = st.submit_command(doc);
                    }
                }));
            }

            for t in tasks {
                t.await.unwrap();
            }
        };

        tokio::time::timeout(Duration::from_secs(10), stress)
            .await
            .expect("deadlock detected during concurrent health/watchdog/command stress test");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn submaster_hijack_and_leaf_squatting_rejected_without_corrupting_b1() {
        let dir = std::env::temp_dir().join(format!("xdr-hijack-{}", uuid::Uuid::new_v4()));
        let fp_b1 = "1".repeat(64);
        let fp_b2 = "2".repeat(64);
        let fp_leaf = "3".repeat(64);

        let mut cfg = MasterConfig::ephemeral_loopback("root-c", dir.clone());
        cfg.allowed_sub_masters.push(SubMasterAllowEntry {
            cert_sha256: fp_b1.clone(),
            master_node_id: "B1".into(),
            allowed_zone_scope: "zone-a".into(),
            max_descendants: 100,
        });
        let state = MasterState::open(cfg.clone()).unwrap();

        // 1. Leaf probe trying to supply labels["agent_id"] / labels["master_node_id"] -> REJECTED!
        let peer_leaf = PeerIdentity {
            remote_addr: "10.0.0.50:50000".parse().unwrap(),
            cert_fp: Some(fp_leaf.clone()),
            is_master_peer_ca: false,
            is_admin_ca: false,
        };
        let mut bad_labels = BTreeMap::new();
        bad_labels.insert("master_node_id".into(), "B1".into());
        assert!(
            state
                .handle_register(
                    &peer_leaf,
                    RegistrationInput {
                        hostname: "evil-leaf".into(),
                        probe_layer: pb::ProbeLayer::Host as i32,
                        labels: bad_labels,
                        ..Default::default()
                    }
                )
                .is_err()
        );
        // Leaf probe trying to squat B1 via requested_agent_id -> REJECTED!
        assert!(
            state
                .handle_register(
                    &peer_leaf,
                    RegistrationInput {
                        requested_agent_id: Some("B1".into()),
                        hostname: "evil-leaf".into(),
                        probe_layer: pb::ProbeLayer::Host as i32,
                        ..Default::default()
                    }
                )
                .is_err()
        );

        // 2. Legitimate B1 registers with pinned cert & matching zone_scope
        let peer_b1 = PeerIdentity {
            remote_addr: "10.0.0.10:50000".parse().unwrap(),
            cert_fp: Some(fp_b1.clone()),
            is_master_peer_ca: true,
            is_admin_ca: false,
        };
        let mut b1_labels = BTreeMap::new();
        b1_labels.insert("master_node_id".into(), "B1".into());
        b1_labels.insert("zone_scope".into(), "zone-a".into());
        let reg_b1 = state
            .handle_register(
                &peer_b1,
                RegistrationInput {
                    hostname: "B1".into(),
                    probe_layer: pb::ProbeLayer::Master as i32,
                    labels: b1_labels.clone(),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(reg_b1.agent_id, "B1");

        // 3. Sibling B2 with valid master_peer_ca cert attempting to hijack B1 -> REJECTED without corrupting B1!
        let peer_b2 = PeerIdentity {
            remote_addr: "10.0.0.11:50000".parse().unwrap(),
            cert_fp: Some(fp_b2.clone()),
            is_master_peer_ca: true,
            is_admin_ca: false,
        };
        assert!(
            state
                .handle_register(
                    &peer_b2,
                    RegistrationInput {
                        hostname: "B1".into(),
                        probe_layer: pb::ProbeLayer::Master as i32,
                        labels: b1_labels.clone(),
                        ..Default::default()
                    }
                )
                .is_err()
        );
        // B1's binding MUST remain intact for fp_b1 (NOT overwritten by fp_b2)!
        assert_eq!(
            state
                .cascade
                .lock()
                .unwrap()
                .find_submaster_by_cert_fp(&fp_b1)
                .as_deref(),
            Some("B1")
        );
        assert!(
            state
                .cascade
                .lock()
                .unwrap()
                .find_submaster_by_cert_fp(&fp_b2)
                .is_none()
        );
        // B2 attempting receipt forgery for B1's branch MUST fail!
        let fake_receipt = OpenC2Receipt {
            agent_id: "leaf-under-b1".into(),
            command_id: "00000000-0000-4000-8000-000000000001".into(),
            status_code: 200,
            status: OpenC2ReceiptStatus::Succeeded,
            detail: "forged".into(),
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
        assert!(
            state
                .handle_receipt(&peer_b2, Some("B1"), fake_receipt)
                .is_err()
        );

        // 4. Restart MasterState -> fleet-bindings.json persists B1 <-> fp_b1 across restart!
        drop(state);
        let mut cfg_unpinned = MasterConfig::ephemeral_loopback("root-c", dir.clone());
        // Even without a static cert_sha256 pin, persisted fleet-bindings.json blocks B2 from hijacking B1!
        cfg_unpinned.allowed_sub_masters.clear();
        let restarted = MasterState::open(cfg_unpinned).unwrap();
        assert!(
            restarted
                .handle_register(
                    &peer_b2,
                    RegistrationInput {
                        hostname: "B1".into(),
                        probe_layer: pb::ProbeLayer::Master as i32,
                        labels: b1_labels.clone(),
                        ..Default::default()
                    }
                )
                .is_err(),
            "persisted fleet-bindings.json must block B2 hijack after restart"
        );
        // Legitimate B1 re-registers cleanly after restart!
        assert!(
            restarted
                .handle_register(
                    &peer_b1,
                    RegistrationInput {
                        hostname: "B1".into(),
                        probe_layer: pb::ProbeLayer::Master as i32,
                        labels: b1_labels,
                        ..Default::default()
                    }
                )
                .is_ok()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn monotonic_stream_id_prevents_old_stream_from_detaching_replacement() {
        let dir = std::env::temp_dir().join(format!("xdr-stream-id-{}", uuid::Uuid::new_v4()));
        let cfg = MasterConfig::ephemeral_loopback("m-stream", dir.clone());
        let state = MasterState::open(cfg).unwrap();

        let (tx1, _rx1) = mpsc::channel::<pb::DsseEnvelope>(4);
        let (tx2, mut rx2) = mpsc::channel::<pb::DsseEnvelope>(4);
        let sid1 = state.attach_command_stream("agent-1", tx1).unwrap();
        let sid2 = state.attach_command_stream("agent-1", tx2).unwrap();
        assert!(sid2 > sid1);

        // Old stream closing MUST NOT detach replacement stream sid2!
        state.detach_command_stream("agent-1", sid1);
        state.rollout.lock().unwrap().enqueue_envelope(
            "agent-1",
            DsseDoc {
                payload_type: "test".into(),
                payload: STANDARD.encode(b"{}"),
                signatures: Vec::new(),
            },
        );
        state.push_live_if_connected("agent-1");
        assert!(
            rx2.try_recv().is_ok(),
            "replacement stream must remain attached after stale stream detaches"
        );

        state.detach_command_stream("agent-1", sid2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn submaster_parent_reg_keepalive_and_northbound_share_resolved_hostname() {
        const CHILD_GUARD_ENV: &str = "XDR_TEST_SUBMASTER_HOST_CHILD";
        const TEST_XDR_HOSTNAME: &str = "edge-master-host-42.zone-b";
        const TEST_MASTER_NODE_ID: &str = "sub-master-logical-99";

        fn otlp_res_attr(
            req: &pb::otel::collector::logs::v1::ExportLogsServiceRequest,
            key: &str,
        ) -> Option<String> {
            let res = req.resource_logs.first()?.resource.as_ref()?;
            res.attributes.iter().find_map(|kv| {
                if kv.key != key {
                    return None;
                }
                match kv.value.as_ref()?.value.as_ref()? {
                    pb::otel::common::v1::any_value::Value::StringValue(s) => Some(s.clone()),
                    _ => None,
                }
            })
        }

        fn verify_state_hostname_consistency(node_id: &str, expected_hostname: &str) {
            let dir =
                std::env::temp_dir().join(format!("xdr-submaster-host-{}", uuid::Uuid::new_v4()));
            let parent_cfg = crate::config::UpstreamParentConfig {
                control_grpc_endpoint: "http://127.0.0.1:18443".into(),
                control_http_endpoint: None,
                data_otlp_endpoint: "http://127.0.0.1:14317".into(),
                data_sink: "otlp-grpc".into(),
                ca_pem: None,
                client_cert_pem: None,
                client_key_pem: None,
                zone_scope: "zone-b".into(),
            };
            let mut cfg = MasterConfig::ephemeral_loopback(node_id, dir.clone());
            cfg.upstream_parent = Some(parent_cfg.clone());
            let state = MasterState::open(cfg).unwrap();

            // 1. Parent gRPC RegisterRequest uses resolved XDR_HOSTNAME while preserving master_node_id label
            let reg_req = state.build_parent_register_request(&parent_cfg, 30);
            assert_eq!(reg_req.hostname, expected_hostname);
            assert_eq!(
                reg_req.labels.get("master_node_id").map(String::as_str),
                Some(node_id)
            );
            assert_eq!(
                reg_req.labels.get("zone_scope").map(String::as_str),
                Some("zone-b")
            );

            // 2. Parent data keepalive ResourceMeta & OTLP payload use the exact same XDR_HOSTNAME
            let ka_meta = state.build_parent_keepalive_meta();
            assert_eq!(ka_meta.hostname, expected_hostname);
            assert_eq!(ka_meta.agent_id, node_id);
            let ka_ev = build_master_data_keepalive(node_id, 30, 2);
            let ka_req = events_to_otlp_request(&ka_meta, std::slice::from_ref(&ka_ev));
            assert_eq!(
                otlp_res_attr(&ka_req, "host.name").as_deref(),
                Some(expected_hostname)
            );
            assert_eq!(
                otlp_res_attr(&ka_req, "xdr.agent.id").as_deref(),
                Some(node_id)
            );

            // 3. Northbound OTLP exporter ResourceMeta & OTLP payload match identically
            let nb_meta = state.northbound.resource_meta();
            assert_eq!(nb_meta.hostname, expected_hostname);
            assert_eq!(nb_meta.agent_id, node_id);
            let nb_req = events_to_otlp_request(nb_meta, std::slice::from_ref(&ka_ev));
            assert_eq!(
                otlp_res_attr(&nb_req, "host.name").as_deref(),
                Some(expected_hostname)
            );
            assert_eq!(
                otlp_res_attr(&nb_req, "xdr.agent.id").as_deref(),
                Some(node_id)
            );

            let _ = std::fs::remove_dir_all(&dir);
        }

        if std::env::var_os(CHILD_GUARD_ENV).is_some() {
            // Isolated child process with XDR_MASTER_NODE_ID != XDR_HOSTNAME (zero unsafe env mutation)
            assert_eq!(
                std::env::var("XDR_MASTER_NODE_ID").as_deref(),
                Ok(TEST_MASTER_NODE_ID)
            );
            assert_eq!(
                xdr_proto::resolve_effective_hostname(None),
                TEST_XDR_HOSTNAME
            );
            assert_ne!(TEST_MASTER_NODE_ID, TEST_XDR_HOSTNAME);
            verify_state_hostname_consistency(TEST_MASTER_NODE_ID, TEST_XDR_HOSTNAME);
            return;
        }

        // In-process check with distinct logical node_id != current resolved hostname
        let current_host = xdr_proto::resolve_effective_hostname(None);
        let distinct_node_id = if current_host == TEST_MASTER_NODE_ID {
            "sub-master-logical-100"
        } else {
            TEST_MASTER_NODE_ID
        };
        verify_state_hostname_consistency(distinct_node_id, &current_host);

        // Spawn isolated child process to verify explicit XDR_HOSTNAME != XDR_MASTER_NODE_ID env override
        let exe = std::env::current_exe().expect("current test binary path");
        let output = std::process::Command::new(exe)
            .env(CHILD_GUARD_ENV, "1")
            .env("XDR_HOSTNAME", TEST_XDR_HOSTNAME)
            .env("XDR_MASTER_NODE_ID", TEST_MASTER_NODE_ID)
            .args([
                "--exact",
                "state::tests::submaster_parent_reg_keepalive_and_northbound_share_resolved_hostname",
                "--nocapture",
            ])
            .output()
            .expect("spawn child test process");
        assert!(
            output.status.success(),
            "child env hostname test failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
