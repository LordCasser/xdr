//! DSSE v1 + TUF-lite zero-trust control plane, lock-free `ArcSwap` hot
//! network policy convergence (`APPLY_NETWORK_POLICY = 22`), boot-time
//! `network-policy.dsse.json` cold integrity verification (`R-L4-09` & `R-L4-10`),
//! three-mode control loops (`grpc` / `https-json` / `static`), and idle
//! keepalive / self-audit scheduler (`XDR_KEEPALIVE_INTERVAL_SECS`).

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::sync::Semaphore;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;

use xdr_netsec_engine::{
    CompiledNetSecPolicy, NetSecPolicy, PassiveMode, PolicyError, canonicalize_ip,
};
use xdr_proto::http_client::HttpClient;
use xdr_proto::pb::agent_service_client::AgentServiceClient;
use xdr_proto::pb::command_result::Status;
use xdr_proto::pb::{
    AgentEvent, Command, CommandKind, CommandResult, DsseEnvelope, HealthRequest, ProbeLayer,
    RegisterRequest, RegisterResponse,
};
use xdr_proto::{
    ControlMode, DEFAULT_GROUP, DsseDoc, HttpEnrollRequest, HttpEnrollResponse, HttpPollRequest,
    HttpPollResponse, HttpReceiptsRequest, HttpReceiptsResponse, OpenC2Receipt, OpenCommandError,
    PAYLOAD_TYPE_OPENC2_COMMAND, PAYLOAD_TYPE_POLICY_BUNDLE, PAYLOAD_TYPE_TRUST_ROTATION,
    POLICY_KIND_NETWORK, PolicyScopeContext, ROOT_TRUST_JSON_ENV, ROOT_TRUST_PATH_ENV, TrustState,
    parse_group_name,
};
use xdr_spool::PrioritySender;

use crate::config::{SensorConfig, default_baseline_policy};
use crate::delivery::{SpoolQueue, enqueue_internal_event};
use crate::forensics::ForensicsManager;
use crate::health::{SensorHealth, now_unix_ms, now_unix_secs};
use crate::ocsf;

/// Hard maximum size for persisted `network-policy.dsse.json` (`4 MiB`).
const MAX_POLICY_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum simultaneously spawned background command tasks (e.g. `FETCH_ARTIFACT`).
const MAX_BACKGROUND_COMMAND_TASKS: usize = 16;

fn passive_mode_label(mode: PassiveMode) -> &'static str {
    match mode {
        PassiveMode::ObserveOnly => "observe_only",
        PassiveMode::Alerting => "alerting",
    }
}

/// Normalizes local `agent_id` for `PolicyScopeContext` verification (`R1-HIGH-04`):
/// absent or pre-enrollment `"unregistered"` sentinel MUST become `""` — NEVER `"fleet"`.
fn normalize_scope_agent_id(agent_id: &str) -> &str {
    if agent_id.is_empty() || agent_id == "unregistered" {
        ""
    } else {
        agent_id
    }
}

fn normalize_local_beacon_endpoints(endpoints: Vec<(IpAddr, u16)>) -> Vec<(IpAddr, u16)> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (ip, port) in endpoints {
        if port == 0 {
            continue;
        }
        let pair = (canonicalize_ip(ip), port);
        if seen.insert(pair) {
            out.push(pair);
        }
    }
    out
}

fn apply_local_beacon_exclusions(
    compiled: &mut CompiledNetSecPolicy,
    local_endpoints: &[(IpAddr, u16)],
) {
    for &(ip, port) in local_endpoints {
        compiled.add_beacon_exclude_endpoint(ip, port);
    }
}

/// Lock-free compiled network policy manager backed by [`ArcSwap`].
///
/// Packet-processing workers inspect [`PolicyManager::generation`] atomically
/// and load [`Arc<CompiledNetSecPolicy>`] without ever taking a lock.
pub struct PolicyManager {
    policy_dsse_path: PathBuf,
    default_seed: u16,
    group: Option<String>,
    local_beacon_exclude_endpoints: Vec<(IpAddr, u16)>,
    active: ArcSwap<CompiledNetSecPolicy>,
    applied_version: AtomicU64,
    generation: AtomicU64,
    persist_lock: Mutex<()>,
}

impl PolicyManager {
    /// Initializes the manager with the built-in baseline detection policy.
    pub fn new(policy_dsse_path: PathBuf, default_seed: u16) -> Result<Arc<Self>, String> {
        Self::new_with_beacon_exclusions_and_group(policy_dsse_path, default_seed, Vec::new(), None)
    }

    /// Initializes the manager with the built-in baseline detection policy and
    /// an optional validated explicit `XDR_GROUP` value.
    pub fn new_with_group(
        policy_dsse_path: PathBuf,
        default_seed: u16,
        group: Option<String>,
    ) -> Result<Arc<Self>, String> {
        Self::new_with_beacon_exclusions_and_group(
            policy_dsse_path,
            default_seed,
            Vec::new(),
            group,
        )
    }

    /// Initializes the manager with built-in baseline rules plus sensor-local
    /// configured control/OTLP `(server_ip, server_port)` exclusions merged
    /// onto each compiled policy AFTER remote policy validation (`OWN-H04`).
    pub fn new_with_beacon_exclusions(
        policy_dsse_path: PathBuf,
        default_seed: u16,
        local_beacon_exclude_endpoints: Vec<(IpAddr, u16)>,
    ) -> Result<Arc<Self>, String> {
        Self::new_with_beacon_exclusions_and_group(
            policy_dsse_path,
            default_seed,
            local_beacon_exclude_endpoints,
            None,
        )
    }

    /// Initializes the manager with built-in baseline rules, sensor-local
    /// control/OTLP `(server_ip, server_port)` exclusions, and an optional
    /// explicit `XDR_GROUP` validated fail-closed via [`parse_group_name`].
    pub fn new_with_beacon_exclusions_and_group(
        policy_dsse_path: PathBuf,
        default_seed: u16,
        local_beacon_exclude_endpoints: Vec<(IpAddr, u16)>,
        group: Option<String>,
    ) -> Result<Arc<Self>, String> {
        let validated_group = match group {
            Some(raw) => Some(parse_group_name(&raw)?),
            None => None,
        };
        let normalized = normalize_local_beacon_endpoints(local_beacon_exclude_endpoints);
        let baseline = default_baseline_policy(default_seed);
        let mut compiled = CompiledNetSecPolicy::compile(baseline)
            .map_err(|e| format!("failed compiling baseline NetSecPolicy: {e}"))?;
        apply_local_beacon_exclusions(&mut compiled, &normalized);
        Ok(Arc::new(Self {
            policy_dsse_path,
            default_seed,
            group: validated_group,
            local_beacon_exclude_endpoints: normalized,
            active: ArcSwap::from_pointee(compiled),
            applied_version: AtomicU64::new(0),
            generation: AtomicU64::new(1),
            persist_lock: Mutex::new(()),
        }))
    }

    /// Returns the explicitly configured `XDR_GROUP`, if any (used for control-plane
    /// registration `labels["group"]`).
    #[must_use]
    pub fn explicit_group(&self) -> Option<&str> {
        self.group.as_deref()
    }

    /// Returns the effective probe group used for [`PolicyScopeContext`] verification
    /// (`XDR_GROUP` if explicitly configured, otherwise [`DEFAULT_GROUP`] = `"default"`).
    #[must_use]
    pub fn effective_group(&self) -> &str {
        self.group.as_deref().unwrap_or(DEFAULT_GROUP)
    }

    /// Validates and compiles a remote/persisted `NetSecPolicy` FIRST (enforcing
    /// the remote `MAX_BEACON_EXCLUDE_ENDPOINTS` cap before local merging), and
    /// only after compilation succeeds merges sensor-local control/OTLP endpoints.
    fn compile_with_local_exclusions(
        &self,
        policy: NetSecPolicy,
    ) -> Result<CompiledNetSecPolicy, PolicyError> {
        let mut compiled = CompiledNetSecPolicy::compile(policy)?;
        apply_local_beacon_exclusions(&mut compiled, &self.local_beacon_exclude_endpoints);
        Ok(compiled)
    }

    pub fn policy_path(&self) -> &Path {
        &self.policy_dsse_path
    }

    /// Lock-free load of the currently active compiled policy.
    pub fn load(&self) -> Arc<CompiledNetSecPolicy> {
        self.active.load_full()
    }

    /// Monotonic generation counter bumped on every policy hot-swap.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Returns the currently applied monotonic remote/persisted policy version
    /// (`0` if running on built-in defaults only).
    pub fn applied_version(&self) -> u64 {
        self.applied_version.load(Ordering::Acquire)
    }

    /// Boot-time cold verification (`R-L4-10`): reloads `<data_dir>/network-policy.dsse.json`
    /// BEFORE any remote control-plane connection and re-verifies its DSSE signature,
    /// `policy_signer`, `min_valid_key_epoch`, and `policy_kind == "network_policy"`.
    ///
    /// If tampered, corrupt, revoked, or unverifiable:
    /// 1. Preserves the tampered file on disk for forensics;
    /// 2. Refuses to load it and falls back to built-in default rules;
    /// 3. Marks `health.policy_integrity_tampered = true`;
    /// 4. Returns an immediate `Critical` OCSF `5020` alert (`xdr.policy.integrity_tampered`).
    pub fn restore_on_boot(
        &self,
        trust: &TrustState,
        agent_id: Option<&str>,
        control_mode: ControlMode,
        static_policy_path: Option<&Path>,
        health: &SensorHealth,
    ) -> Option<AgentEvent> {
        let effective_path = if control_mode == ControlMode::Static {
            static_policy_path.unwrap_or(&self.policy_dsse_path)
        } else {
            &self.policy_dsse_path
        };

        if trust.effective_policy_signer().is_some() {
            match read_regular_bounded(effective_path) {
                Ok(None) => {
                    health.set_policy_integrity_tampered(false, None);
                    self.sync_baseline_health(health);
                    return None;
                }
                Ok(Some(bytes)) => {
                    let verify_res = (|| -> Result<(u64, Arc<CompiledNetSecPolicy>), String> {
                        let text = String::from_utf8(bytes)
                            .map_err(|e| format!("persisted policy DSSE is not UTF-8: {e}"))?;
                        let doc = DsseDoc::from_json_str(&text)
                            .map_err(|e| format!("persisted policy is not valid DSSE JSON: {e}"))?;
                        let pb_env = doc.to_pb()?;
                        let effective_agent_id =
                            agent_id.map(normalize_scope_agent_id).unwrap_or("");
                        let bundle = trust.verify_policy_bundle_with_context(
                            &pb_env,
                            PolicyScopeContext {
                                agent_id: effective_agent_id,
                                service_name: None,
                                group: Some(self.effective_group()),
                            },
                            POLICY_KIND_NETWORK,
                        )?;
                        let mut policy = NetSecPolicy::from_json_strict(&bundle.raw_policy)
                            .map_err(|e| format!("invalid NetSecPolicy JSON: {e}"))?;
                        if policy.policy_version != bundle.policy_version {
                            return Err(format!(
                                "policy_version mismatch: bundle={} vs policy={}",
                                bundle.policy_version, policy.policy_version
                            ));
                        }
                        policy.community_id_seed =
                            policy.effective_community_id_seed(self.default_seed);
                        let ver = policy.policy_version;
                        let compiled = self
                            .compile_with_local_exclusions(policy)
                            .map_err(|e| format!("failed compiling persisted NetSecPolicy: {e}"))?;
                        Ok((ver, Arc::new(compiled)))
                    })();

                    match verify_res {
                        Ok((ver, compiled)) => {
                            self.commit_compiled(ver, compiled, health);
                            health.set_policy_integrity_tampered(false, None);
                            return None;
                        }
                        Err(reason) => {
                            self.fallback_to_baseline(health);
                            health.set_policy_integrity_tampered(true, Some(reason.clone()));
                            eprintln!(
                                "CRITICAL: boot-time verification of {} failed (preserving file & falling back to built-in default rules): {reason}",
                                effective_path.display()
                            );
                            return Some(ocsf::build_policy_tamper_alert(
                                agent_id.unwrap_or("unregistered"),
                                &effective_path.display().to_string(),
                                &reason,
                            ));
                        }
                    }
                }
                Err(reason) => {
                    self.fallback_to_baseline(health);
                    health.set_policy_integrity_tampered(true, Some(reason.clone()));
                    eprintln!(
                        "CRITICAL: failed reading persisted policy {} (falling back to built-in default rules): {reason}",
                        effective_path.display()
                    );
                    return Some(ocsf::build_policy_tamper_alert(
                        agent_id.unwrap_or("unregistered"),
                        &effective_path.display().to_string(),
                        &reason,
                    ));
                }
            }
        }

        // No pinned signer yet (`trust.effective_policy_signer().is_none()`):
        // - If `trust.root.is_some()` (even in `Static` mode!), NEVER fall back to
        //   loading an unsigned static policy (`R-L4-C13`).
        // - In remote modes (`Grpc` / `HttpsJson`), if `<data_dir>/network-policy.dsse.json`
        //   already exists on disk without a pinned signer, treat it as unverifiable/tampered,
        //   preserve it for forensics, fall back to built-in baseline, and emit `Critical` `5020`.
        if trust.root.is_some() || control_mode != ControlMode::Static {
            match read_regular_bounded(effective_path) {
                Ok(None) => {
                    health.set_policy_integrity_tampered(false, None);
                    self.sync_baseline_health(health);
                    return None;
                }
                Ok(Some(_)) => {
                    let reason = if trust.root.is_some() {
                        "RootTrust anchor is configured without a verified policy/command signer: refusing unsigned or unverifiable policy file on disk".to_string()
                    } else {
                        format!(
                            "persisted policy {} exists on disk in {} mode while no policy/command signer is pinned in trust-state.json",
                            effective_path.display(),
                            control_mode.as_str()
                        )
                    };
                    self.fallback_to_baseline(health);
                    health.set_policy_integrity_tampered(true, Some(reason.clone()));
                    eprintln!(
                        "CRITICAL: boot-time verification of {} failed (preserving file & falling back to built-in default rules): {reason}",
                        effective_path.display()
                    );
                    return Some(ocsf::build_policy_tamper_alert(
                        agent_id.unwrap_or("unregistered"),
                        &effective_path.display().to_string(),
                        &reason,
                    ));
                }
                Err(reason) => {
                    self.fallback_to_baseline(health);
                    health.set_policy_integrity_tampered(true, Some(reason.clone()));
                    eprintln!(
                        "CRITICAL: failed reading persisted policy {} (falling back to built-in default rules): {reason}",
                        effective_path.display()
                    );
                    return Some(ocsf::build_policy_tamper_alert(
                        agent_id.unwrap_or("unregistered"),
                        &effective_path.display().to_string(),
                        &reason,
                    ));
                }
            }
        }

        // Pure unpinned `Static` mode (`trust.root.is_none()` and no pinned signer).
        match read_regular_bounded(effective_path) {
            Ok(Some(bytes)) => {
                if let Ok(text) = String::from_utf8(bytes) {
                    let raw_json = extract_static_policy_json(&text);
                    if let Ok(mut policy) = NetSecPolicy::from_json_strict(&raw_json) {
                        policy.community_id_seed =
                            policy.effective_community_id_seed(self.default_seed);
                        let ver = policy.policy_version;
                        if let Ok(compiled) = self.compile_with_local_exclusions(policy) {
                            self.commit_compiled(ver, Arc::new(compiled), health);
                            health.set_policy_integrity_tampered(false, None);
                            return None;
                        }
                    }
                }
                self.fallback_to_baseline(health);
            }
            Ok(None) | Err(_) => {
                self.sync_baseline_health(health);
            }
        }
        None
    }

    /// Verifies, compiles, atomically persists (`0600`), and hot-swaps a DSSE-signed
    /// `application/vnd.xdr.policy-bundle.v1+json` (`policy_kind = "network_policy"`).
    pub fn apply_dsse_bundle(
        &self,
        trust: &TrustState,
        agent_id: &str,
        env: &DsseEnvelope,
        health: &SensorHealth,
    ) -> Result<u64, String> {
        let _guard = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        let bundle = trust.verify_policy_bundle_with_context(
            env,
            PolicyScopeContext {
                agent_id: normalize_scope_agent_id(agent_id),
                service_name: None,
                group: Some(self.effective_group()),
            },
            POLICY_KIND_NETWORK,
        )?;
        let mut policy = NetSecPolicy::from_json_strict(&bundle.raw_policy)
            .map_err(|e| format!("invalid NetSecPolicy JSON: {e}"))?;
        if policy.policy_version != bundle.policy_version {
            return Err(format!(
                "network policy version mismatch: bundle={} vs NetSecPolicy={}",
                bundle.policy_version, policy.policy_version
            ));
        }
        let current = self.applied_version();
        if policy.policy_version == 0 || policy.policy_version <= current {
            return Err(format!(
                "rejected non-monotonic network policy version {} (current applied version={current})",
                policy.policy_version
            ));
        }
        policy.community_id_seed = policy.effective_community_id_seed(self.default_seed);
        let ver = policy.policy_version;
        let compiled = self
            .compile_with_local_exclusions(policy)
            .map_err(|e| format!("NetSecPolicy compilation failed: {e}"))?;

        // Atomically persist exact DSSE envelope bytes (0600, O_NOFOLLOW, sync_all + rename).
        let doc_json = DsseDoc::from_pb(env).to_json_string()?;
        persist_policy_dsse_atomic(&self.policy_dsse_path, doc_json.as_bytes())
            .map_err(|e| format!("failed persisting network-policy.dsse.json: {e}"))?;

        self.commit_compiled(ver, Arc::new(compiled), health);
        health.set_policy_integrity_tampered(false, None);
        Ok(ver)
    }

    /// Applies an inline `network_policy_json` from an `APPLY_NETWORK_POLICY`
    /// command ONLY in unpinned local/dev mode (`trust.effective_policy_signer().is_none()`
    /// and `trust.root.is_none()`).
    ///
    /// Whenever any signer (`policy_signer` or `command_signer`) or `RootTrust`
    /// anchor is configured, unsigned inline policies are rejected fail-closed
    /// so signed policy updates ALWAYS arrive via `bundle_dsse`, persist atomically
    /// to `network-policy.dsse.json`, and never silently roll back on reboot (`R-L4-C13`).
    pub fn apply_inline_policy(
        &self,
        trust: &TrustState,
        raw_json: &str,
        expected_version: u64,
        health: &SensorHealth,
    ) -> Result<u64, String> {
        let _guard = self.persist_lock.lock().unwrap_or_else(|e| e.into_inner());
        if trust.effective_policy_signer().is_some() || trust.root.is_some() {
            return Err(
                "pinned policy/command signer or RootTrust requires signed bundle_dsse for APPLY_NETWORK_POLICY (unsigned inline policy rejected to guarantee boot-time cryptographic persistence)"
                    .into(),
            );
        }
        let current = self.applied_version();
        if expected_version == 0 || expected_version <= current {
            return Err(format!(
                "rejected non-monotonic inline network policy version {expected_version} (current={current})"
            ));
        }
        let mut policy = NetSecPolicy::from_json_strict(raw_json)
            .map_err(|e| format!("invalid inline NetSecPolicy JSON: {e}"))?;
        if policy.policy_version != expected_version {
            return Err(format!(
                "inline network policy version mismatch: command={} vs NetSecPolicy={}",
                expected_version, policy.policy_version
            ));
        }
        policy.community_id_seed = policy.effective_community_id_seed(self.default_seed);
        let compiled = self
            .compile_with_local_exclusions(policy)
            .map_err(|e| format!("NetSecPolicy compilation failed: {e}"))?;

        self.commit_compiled(expected_version, Arc::new(compiled), health);
        Ok(expected_version)
    }

    fn commit_compiled(
        &self,
        version: u64,
        compiled: Arc<CompiledNetSecPolicy>,
        health: &SensorHealth,
    ) {
        let mode_label = passive_mode_label(compiled.policy.mode);
        let rules_len = compiled.policy.rules.len();
        self.active.store(compiled);
        self.applied_version.store(version, Ordering::Release);
        self.generation.fetch_add(1, Ordering::AcqRel);
        health.set_policy_posture(version, mode_label, rules_len);
    }

    fn fallback_to_baseline(&self, health: &SensorHealth) {
        let baseline = default_baseline_policy(self.default_seed);
        if let Ok(compiled) = self.compile_with_local_exclusions(baseline) {
            let mode_label = passive_mode_label(compiled.policy.mode);
            let rules_len = compiled.policy.rules.len();
            self.active.store(Arc::new(compiled));
            self.applied_version.store(0, Ordering::Release);
            self.generation.fetch_add(1, Ordering::AcqRel);
            health.set_policy_posture(0, mode_label, rules_len);
        }
    }

    fn sync_baseline_health(&self, health: &SensorHealth) {
        let cur = self.active.load();
        health.set_policy_posture(
            self.applied_version(),
            passive_mode_label(cur.policy.mode),
            cur.policy.rules.len(),
        );
    }
}

/// Outcome of dispatching a single incoming DSSE control envelope.
#[derive(Debug)]
pub enum DispatchOutcome {
    /// Failed cryptographic authentication / scope / expiry / epoch check:
    /// MUST NOT persist or return any receipt.
    IgnoredUnauthenticated(String),
    /// Non-OpenC2 top-level DSSE (`policy-bundle` or `trust-rotation`) handled.
    BundleApplied(String),
    /// Duplicate already-seen command ID (idempotently skipped).
    DuplicateSkipped(String),
    /// Persistent receipt reservation or terminal persistence failed (command refused / unpersisted receipt suppressed).
    ReservationFailed(String),
    /// Executed or safety-rejected OpenC2 command yielding a terminal receipt.
    Receipt(Box<CommandResult>),
}

/// Result of authenticating and reserving a DSSE envelope prior to command execution.
#[derive(Debug)]
pub enum PreparedDispatch {
    /// Envelope resolved immediately (unauthenticated drop, bundle applied,
    /// duplicate skipped, or safety-rejected terminal receipt).
    Immediate(DispatchOutcome),
    /// Authenticated, receipt-reserved OpenC2 command ready to execute.
    Ready {
        command: Box<Command>,
        now_unix: i64,
    },
}

/// Shared zero-trust control state & OpenC2 dispatcher for `xdr-ndr-sensor`.
pub struct ControlDispatcher {
    pub agent_id: String,
    pub queue: SpoolQueue,
    pub trust: Arc<Mutex<TrustState>>,
    pub policy_mgr: Arc<PolicyManager>,
    pub forensics: Arc<ForensicsManager>,
    pub health: Arc<SensorHealth>,
}

impl ControlDispatcher {
    pub fn new(
        agent_id: String,
        queue: SpoolQueue,
        trust: Arc<Mutex<TrustState>>,
        policy_mgr: Arc<PolicyManager>,
        forensics: Arc<ForensicsManager>,
        health: Arc<SensorHealth>,
    ) -> Arc<Self> {
        Arc::new(Self {
            agent_id,
            queue,
            trust,
            policy_mgr,
            forensics,
            health,
        })
    }

    /// Processes any incoming DSSE envelope (`openc2-command`, `policy-bundle`,
    /// or `trust-rotation`) with strict zero-trust domain separation.
    pub async fn handle_dsse_envelope(
        self: &Arc<Self>,
        env: &DsseEnvelope,
        now_unix: i64,
    ) -> DispatchOutcome {
        match self.prepare_dsse_envelope(env, now_unix).await {
            PreparedDispatch::Immediate(outcome) => outcome,
            PreparedDispatch::Ready { command, now_unix } => {
                match self.finish_prepared_command(&command, now_unix).await {
                    Some(res) => DispatchOutcome::Receipt(Box::new(res)),
                    None => DispatchOutcome::ReservationFailed(format!(
                        "failed persisting terminal command receipt (command_id={}, agent_id={})",
                        command.id, self.agent_id
                    )),
                }
            }
        }
    }

    /// Authenticates, applies bundles, and reserves command receipts without
    /// running slow I/O commands (allowing control loops to offload
    /// `FETCH_ARTIFACT` onto bounded background tasks, `R-L4-C12`).
    pub async fn prepare_dsse_envelope(
        self: &Arc<Self>,
        env: &DsseEnvelope,
        now_unix: i64,
    ) -> PreparedDispatch {
        match env.payload_type.as_str() {
            PAYLOAD_TYPE_TRUST_ROTATION => match self.apply_trust_rotation(env, now_unix).await {
                Ok(msg) => PreparedDispatch::Immediate(DispatchOutcome::BundleApplied(msg)),
                Err(e) => PreparedDispatch::Immediate(DispatchOutcome::IgnoredUnauthenticated(e)),
            },
            PAYLOAD_TYPE_POLICY_BUNDLE => {
                let trust_snap = self.trust.lock().unwrap_or_else(|e| e.into_inner()).clone();
                match self.policy_mgr.apply_dsse_bundle(
                    &trust_snap,
                    &self.agent_id,
                    env,
                    &self.health,
                ) {
                    Ok(v) => PreparedDispatch::Immediate(DispatchOutcome::BundleApplied(format!(
                        "applied network policy bundle version {v}"
                    ))),
                    Err(e) => {
                        PreparedDispatch::Immediate(DispatchOutcome::IgnoredUnauthenticated(e))
                    }
                }
            }
            PAYLOAD_TYPE_OPENC2_COMMAND => self.prepare_openc2_command(env, now_unix).await,
            other => PreparedDispatch::Immediate(DispatchOutcome::IgnoredUnauthenticated(format!(
                "unsupported DSSE payloadType {other:?}"
            ))),
        }
    }

    /// Executes an already-authenticated & receipt-reserved command and persists
    /// its terminal [`CommandResult`] in `Spool.receipts`. Returns `None` if
    /// durable `finish()` fails so callers never emit an unpersisted receipt.
    pub async fn finish_prepared_command(
        self: &Arc<Self>,
        cmd: &Command,
        now_unix: i64,
    ) -> Option<CommandResult> {
        let result = self.execute_command(cmd, now_unix).await;
        let res_save = result.clone();
        if let Err(e) = self
            .queue
            .access(move |spool| spool.receipts.finish(res_save))
            .await
        {
            eprintln!(
                "xdr-ndr-sensor failed persisting command receipt (command_id={}, agent_id={}), suppressing unpersisted emission: {e}",
                cmd.id, self.agent_id
            );
            return None;
        }
        Some(result)
    }

    async fn prepare_openc2_command(
        self: &Arc<Self>,
        env: &DsseEnvelope,
        now_unix: i64,
    ) -> PreparedDispatch {
        let trust_snap = self.trust.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let opened = match trust_snap.open_openc2_command_detailed(env, &self.agent_id, now_unix) {
            Ok(o) => o,
            Err(OpenCommandError::AuthenticationFailed(reason)) => {
                eprintln!("xdr-ndr-sensor rejected unauthenticated command (no receipt): {reason}");
                return PreparedDispatch::Immediate(DispatchOutcome::IgnoredUnauthenticated(
                    reason,
                ));
            }
            Err(OpenCommandError::SafetyRejected {
                command_id,
                expires_unix,
                reason,
            }) => {
                let agent = self.agent_id.clone();
                let cid = command_id.clone();
                match self
                    .queue
                    .access(move |spool| spool.receipts.reserve(&agent, &cid, expires_unix))
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        return PreparedDispatch::Immediate(DispatchOutcome::DuplicateSkipped(
                            command_id,
                        ));
                    }
                    Err(e) => {
                        eprintln!(
                            "xdr-ndr-sensor failed reserving safety-rejection receipt (command_id={command_id}, agent_id={}): {e}",
                            self.agent_id
                        );
                        return PreparedDispatch::Immediate(DispatchOutcome::ReservationFailed(
                            format!("failed reserving safety-rejection receipt: {e}"),
                        ));
                    }
                }
                let res = CommandResult {
                    agent_id: self.agent_id.clone(),
                    command_id: command_id.clone(),
                    status: Status::Failed as i32,
                    detail: reason,
                    ..Default::default()
                };
                let res_save = res.clone();
                if let Err(e) = self
                    .queue
                    .access(move |spool| spool.receipts.finish(res_save))
                    .await
                {
                    eprintln!(
                        "xdr-ndr-sensor failed persisting safety-rejection receipt (command_id={command_id}, agent_id={}): {e}",
                        self.agent_id
                    );
                    return PreparedDispatch::Immediate(DispatchOutcome::ReservationFailed(
                        format!("failed persisting safety-rejection receipt: {e}"),
                    ));
                }
                return PreparedDispatch::Immediate(DispatchOutcome::Receipt(Box::new(res)));
            }
        };

        let cmd = opened.command;
        let cmd_id = cmd.id.clone();
        let agent = self.agent_id.clone();
        let exp = opened.expires_unix;
        let cid_for_reserve = cmd_id.clone();
        match self
            .queue
            .access(move |spool| spool.receipts.reserve(&agent, &cid_for_reserve, exp))
            .await
        {
            Ok(true) => PreparedDispatch::Ready {
                command: Box::new(cmd),
                now_unix,
            },
            Ok(false) => PreparedDispatch::Immediate(DispatchOutcome::DuplicateSkipped(cmd_id)),
            Err(e) => {
                eprintln!(
                    "xdr-ndr-sensor failed reserving command receipt, refusing execution (command_id={cmd_id}, agent_id={}): {e}",
                    self.agent_id
                );
                PreparedDispatch::Immediate(DispatchOutcome::ReservationFailed(format!(
                    "failed reserving command receipt: {e}"
                )))
            }
        }
    }

    async fn execute_command(&self, cmd: &Command, now_unix: i64) -> CommandResult {
        let mut res = CommandResult {
            agent_id: self.agent_id.clone(),
            command_id: cmd.id.clone(),
            network_capture_backend: self.health.capture_backend(),
            ..Default::default()
        };

        match cmd.kind() {
            CommandKind::ApplyNetworkPolicy => {
                let trust_snap = self.trust.lock().unwrap_or_else(|e| e.into_inner()).clone();
                let outcome = if let Some(bundle) = cmd.dsse_bundle.as_ref() {
                    self.policy_mgr.apply_dsse_bundle(
                        &trust_snap,
                        &self.agent_id,
                        bundle,
                        &self.health,
                    )
                } else {
                    self.policy_mgr.apply_inline_policy(
                        &trust_snap,
                        &cmd.network_policy_json,
                        cmd.network_policy_version,
                        &self.health,
                    )
                };
                match outcome {
                    Ok(ver) => {
                        res.status = Status::Succeeded as i32;
                        res.applied_network_policy_version = ver;
                        res.detail = format!("applied network policy version {ver}");
                    }
                    Err(e) => {
                        res.status = Status::Failed as i32;
                        res.applied_network_policy_version = self.policy_mgr.applied_version();
                        res.detail = e;
                    }
                }
            }
            CommandKind::FetchArtifact => {
                let (status, detail, artifact) = self.forensics.execute_fetch_artifact(cmd).await;
                res.status = status as i32;
                res.detail = detail;
                res.artifact = artifact;
            }
            CommandKind::RotateTrust => {
                if let Some(rot) = cmd.dsse_bundle.as_ref() {
                    match self.apply_trust_rotation(rot, now_unix).await {
                        Ok(detail) => {
                            res.status = Status::Succeeded as i32;
                            res.detail = detail;
                        }
                        Err(e) => {
                            res.status = Status::Failed as i32;
                            res.detail = e;
                        }
                    }
                } else {
                    res.status = Status::Failed as i32;
                    res.detail = "ROTATE_TRUST missing dsse_bundle".into();
                }
            }
            // Strictly passive NDR sensor rejects all host/app/active-enforcement commands with Unsupported.
            other => {
                res.status = Status::Unsupported as i32;
                res.detail =
                    format!("pure passive xdr-ndr-sensor does not support command kind {other:?}");
            }
        }

        res
    }

    async fn apply_trust_rotation(
        &self,
        env: &DsseEnvelope,
        now_unix: i64,
    ) -> Result<String, String> {
        let mut candidate = self.trust.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let summary = candidate.apply_rotation(env, &self.agent_id, now_unix)?;
        let to_save = candidate.clone();
        self.queue
            .access(move |spool| spool.save_trust_state(&to_save))
            .await
            .map_err(|e| format!("failed persisting rotated trust-state.json: {e}"))?;
        *self.trust.lock().unwrap_or_else(|e| e.into_inner()) = candidate;
        self.health
            .set_trust_posture(summary.command_key_epoch, summary.root_version);
        Ok(format!(
            "trust rotation {:?} succeeded (root_version={}, command_key_epoch={})",
            summary.mode, summary.root_version, summary.command_key_epoch
        ))
    }
}

/// Loads persisted `TrustState` from `Spool` and merges any statically pinned
/// `XDR_ROOT_TRUST_JSON` / `XDR_ROOT_TRUST_PATH` offline root anchor (fail-closed).
pub fn load_and_bootstrap_trust_state(queue: &SpoolQueue) -> Result<TrustState, String> {
    let mut state = queue
        .with_spool(|spool| spool.trust_state())
        .map_err(|e| format!("failed loading trust-state.json: {e}"))?;
    let mut changed = false;

    if let Ok(json) = std::env::var(ROOT_TRUST_JSON_ENV)
        && !json.trim().is_empty()
    {
        let before = state.clone();
        state.apply_root_config_json(&json)?;
        changed |= state != before;
    } else if let Ok(path) = std::env::var(ROOT_TRUST_PATH_ENV)
        && !path.trim().is_empty()
    {
        let bytes = read_regular_bounded(Path::new(&path))?
            .ok_or_else(|| format!("RootTrust path {path:?} does not exist"))?;
        let text = String::from_utf8(bytes)
            .map_err(|e| format!("RootTrust file {path:?} is not UTF-8: {e}"))?;
        let before = state.clone();
        state.apply_root_config_json(&text)?;
        changed |= state != before;
    }

    if changed {
        queue
            .with_spool(|spool| spool.save_trust_state(&state))
            .map_err(|e| format!("failed persisting bootstrapped trust-state.json: {e}"))?;
    }
    Ok(state)
}

/// Loads or creates a persistent UUID `agent_id` in `Spool`'s `session` record for `static` mode.
pub fn load_or_create_static_agent_id(queue: &SpoolQueue) -> io::Result<String> {
    if let Some(sess) = queue
        .with_spool(|s| s.session())?
        .filter(|s| xdr_proto::is_canonical_non_nil_uuid(&s.agent_id))
    {
        return Ok(sess.agent_id);
    }
    let agent_id = uuid::Uuid::new_v4().to_string();
    let sess = RegisterResponse {
        agent_id: agent_id.clone(),
        ..Default::default()
    };
    queue.with_spool(|s| s.save_session(&sess))?;
    Ok(agent_id)
}

/// Computes a jittered keepalive duration in `[0.9 * base_secs, 1.1 * base_secs]`
/// (`±10%` jitter to prevent fleet thundering herds).
#[must_use]
pub fn jittered_keepalive_duration(base_secs: u64) -> Duration {
    let base_ms = base_secs.saturating_mul(1_000).max(1_000);
    let max_delta = base_ms / 10;
    let entropy = uuid::Uuid::new_v4().as_u128();
    let span = max_delta.saturating_mul(2).saturating_add(1);
    let offset = (entropy % u128::from(span)) as u64;
    let jittered_ms = base_ms.saturating_sub(max_delta).saturating_add(offset);
    Duration::from_millis(jittered_ms)
}

/// Evaluates whether the sensor has been idle long enough to emit a keepalive
/// `5001` event (`xdr.keepalive = "true"`, `xdr.event_kind = "keepalive"`).
pub fn maybe_emit_keepalive(
    agent_id: &str,
    keepalive_interval_secs: u64,
    threshold_ms: u64,
    now_ms: u64,
    health: &SensorHealth,
    tx: &PrioritySender,
) -> bool {
    let last = health.last_data_event_ms();
    if now_ms.saturating_sub(last) < threshold_ms {
        return false;
    }
    let snap = health.snapshot();
    let ev = ocsf::build_keepalive_event(agent_id, keepalive_interval_secs, &snap);
    enqueue_internal_event(tx, ev, health);
    health.record_keepalive_sent();
    true
}

/// Background keepalive and periodic `5020` self-audit loop.
///
/// Dynamically reads the latest `agent_id` from `ArcSwap<String>` (`R-L4-C12`)
/// and emits `5020` self-audit via `enqueue_internal_event` so periodic
/// self-audits NEVER reset `last_data_event_ms` or starve `5001` keepalive
/// emission (`R-L4-C16`).
pub async fn run_keepalive_and_audit_loop(
    agent_id: Arc<ArcSwap<String>>,
    keepalive_interval_secs: u64,
    self_audit_interval_secs: u64,
    health: Arc<SensorHealth>,
    tx: PrioritySender,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut next_keepalive_ms =
        jittered_keepalive_duration(keepalive_interval_secs).as_millis() as u64;
    let mut last_audit_ms = now_unix_ms();
    let audit_ms = self_audit_interval_secs.max(1).saturating_mul(1_000);
    let poll_step = Duration::from_millis(250.min((keepalive_interval_secs * 1_000) / 4).max(50));

    loop {
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep(poll_step) => {}
            _ = stop.changed() => {
                if *stop.borrow() {
                    break;
                }
            }
        }

        let now = now_unix_ms();
        let current_agent_id = agent_id.load();
        if maybe_emit_keepalive(
            &current_agent_id,
            keepalive_interval_secs,
            next_keepalive_ms,
            now,
            &health,
            &tx,
        ) {
            next_keepalive_ms =
                jittered_keepalive_duration(keepalive_interval_secs).as_millis() as u64;
        }

        if now.saturating_sub(last_audit_ms) >= audit_ms {
            last_audit_ms = now;
            let snap = health.snapshot();
            let ev = ocsf::build_self_audit_event(&current_agent_id, &snap);
            enqueue_internal_event(&tx, ev, &health);
        }
    }
}

/// Shared dependencies passed into remote `grpc` and `https-json` control loops.
///
/// Note: `policy_mgr` owns the validated optional `XDR_GROUP` so control-plane
/// registration `labels["group"]` and local [`PolicyScopeContext`] policy
/// verification always share a single source of truth.
pub struct ControlLoopContext {
    pub endpoint: String,
    pub agent_id: Arc<ArcSwap<String>>,
    pub queue: SpoolQueue,
    pub trust: Arc<Mutex<TrustState>>,
    pub policy_mgr: Arc<PolicyManager>,
    pub forensics: Arc<ForensicsManager>,
    pub health: Arc<SensorHealth>,
    pub keepalive_interval_secs: u64,
}

/// Runs the remote `grpc` control plane (`xdr.agent.v1.AgentService`):
/// `Register` (`PROBE_LAYER_NETWORK = 3`), `ReportHealth`, bidirectional `Commands`,
/// non-blocking background `FETCH_ARTIFACT` execution (`R-L4-C12`), and explicit
/// unary `ReportCommandResult` receipt acknowledgement.
pub async fn run_grpc_control_loop(
    ctx: ControlLoopContext,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let ControlLoopContext {
        endpoint,
        agent_id: shared_agent_id,
        queue,
        trust,
        policy_mgr,
        forensics,
        health,
        keepalive_interval_secs,
    } = ctx;
    let bg_slots = Arc::new(Semaphore::new(MAX_BACKGROUND_COMMAND_TASKS));
    // REV-M10: Hoist `(done_tx, done_rx)` OUTSIDE the reconnect loop so in-flight
    // background command receipts (e.g. slow FETCH_ARTIFACT uploads) are never dropped
    // across gRPC stream reconnects.
    let (done_tx, mut done_rx) = tokio::sync::mpsc::channel::<CommandResult>(64);
    let mut backoff = Duration::from_secs(1);

    while !*stop.borrow() {
        let ch = match xdr_proto::tls::connect(&endpoint)
            .await
            .map_err(|e| e.to_string())
        {
            Ok(c) => c,
            Err(e) => {
                eprintln!("xdr-ndr-sensor gRPC control connect failed ({endpoint}): {e}");
                tokio::select! {
                    _ = tokio::time::sleep(backoff) => {}
                    _ = stop.changed() => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        backoff = Duration::from_secs(1);
        let mut client = AgentServiceClient::new(ch);

        let reg_req = build_register_request_with_group(policy_mgr.explicit_group());
        let reg_resp = match client.register(reg_req).await {
            Ok(r) => r.into_inner(),
            Err(e) => {
                eprintln!("xdr-ndr-sensor gRPC Register failed: {e}");
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                    _ = stop.changed() => {}
                }
                continue;
            }
        };

        let agent_id = reg_resp.agent_id.clone();
        if !xdr_proto::is_canonical_non_nil_uuid(&agent_id) {
            eprintln!(
                "xdr-ndr-sensor gRPC Register returned non-canonical agent_id {:?}; retrying in 5s",
                reg_resp.agent_id
            );
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                _ = stop.changed() => {}
            }
            continue;
        }
        shared_agent_id.store(Arc::new(agent_id.clone()));
        if let Err(e) =
            persist_session_and_bootstrap_bundles(&queue, &trust, &policy_mgr, &health, &reg_resp)
                .await
        {
            eprintln!("xdr-ndr-sensor bootstrap from RegisterResponse warning: {e}");
        }

        let dispatcher = ControlDispatcher::new(
            agent_id.clone(),
            queue.clone(),
            Arc::clone(&trust),
            Arc::clone(&policy_mgr),
            Arc::clone(&forensics),
            Arc::clone(&health),
        );

        // Open bidirectional `Commands` stream.
        let (out_tx, out_rx) = tokio::sync::mpsc::channel::<CommandResult>(64);
        let _ = out_tx
            .send(CommandResult {
                agent_id: agent_id.clone(),
                ..Default::default()
            })
            .await;

        let mut cmd_stream = match client.commands(ReceiverStream::new(out_rx)).await {
            Ok(s) => s.into_inner(),
            Err(e) => {
                eprintln!("xdr-ndr-sensor gRPC Commands stream failed: {e}");
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                    _ = stop.changed() => {}
                }
                continue;
            }
        };

        // Flush any pending persisted command receipts and acknowledge upon explicit server confirmation.
        if let Ok(pending) = queue
            .access({
                let aid = agent_id.clone();
                move |s| s.receipts.pending(&aid)
            })
            .await
        {
            for r in pending {
                report_and_ack_grpc_receipt(&mut client, Some(&out_tx), &queue, &agent_id, r).await;
            }
        }

        let hb_secs = keepalive_interval_secs.clamp(1, 60);
        let mut hb_timer = tokio::time::interval(Duration::from_secs(hb_secs));

        loop {
            tokio::select! {
                _ = stop.changed() => {
                    if *stop.borrow() {
                        let _ = client.report_health(HealthRequest {
                            agent_id: agent_id.clone(),
                            health_json: health.snapshot_json(),
                        }).await;
                        return;
                    }
                }
                _ = hb_timer.tick() => {
                    if let Err(e) = client.report_health(HealthRequest {
                        agent_id: agent_id.clone(),
                        health_json: health.snapshot_json(),
                    }).await {
                        eprintln!("xdr-ndr-sensor ReportHealth error: {e}");
                        break;
                    }
                    // REV-M10: Periodically retry any persisted pending receipts on each
                    // heartbeat tick so transiently failed ReportCommandResult calls converge
                    // without requiring a full stream reconnect.
                    if let Ok(pending) = queue
                        .access({
                            let aid = agent_id.clone();
                            move |s| s.receipts.pending(&aid)
                        })
                        .await
                    {
                        for r in pending {
                            report_and_ack_grpc_receipt(
                                &mut client,
                                Some(&out_tx),
                                &queue,
                                &agent_id,
                                r,
                            )
                            .await;
                        }
                    }
                }
                Some(res) = done_rx.recv() => {
                    let receipt_aid = if res.agent_id.is_empty() {
                        agent_id.clone()
                    } else {
                        res.agent_id.clone()
                    };
                    report_and_ack_grpc_receipt(
                        &mut client,
                        Some(&out_tx),
                        &queue,
                        &receipt_aid,
                        res,
                    )
                    .await;
                }
                msg = cmd_stream.next() => {
                    match msg {
                        Some(Ok(env)) => {
                            if let Some(res) = dispatch_envelope_non_blocking(
                                &dispatcher,
                                &env,
                                now_unix_secs(),
                                &bg_slots,
                                &done_tx,
                            )
                            .await
                            {
                                report_and_ack_grpc_receipt(
                                    &mut client,
                                    Some(&out_tx),
                                    &queue,
                                    &agent_id,
                                    res,
                                )
                                .await;
                            }
                        }
                        Some(Err(e)) => {
                            eprintln!("xdr-ndr-sensor Commands stream error: {e}");
                            break;
                        }
                        None => break,
                    }
                }
            }
        }
    }
}

/// Runs the `https-json` REST control plane (`/v1/xdr/{enroll,poll,receipts}`)
/// with dynamic shared `agent_id` updates and non-blocking background
/// `FETCH_ARTIFACT` execution (`R-L4-C12`).
pub async fn run_https_json_control_loop(
    ctx: ControlLoopContext,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let ControlLoopContext {
        endpoint: base_url,
        agent_id: shared_agent_id,
        queue,
        trust,
        policy_mgr,
        forensics,
        health,
        keepalive_interval_secs,
    } = ctx;
    let client = match HttpClient::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("xdr-ndr-sensor https-json HttpClient init failed: {e}");
            return;
        }
    };
    let base = base_url.trim_end_matches('/').to_string();
    let enroll_url = format!("{base}/v1/xdr/enroll");
    let poll_url = format!("{base}/v1/xdr/poll");
    let receipts_url = format!("{base}/v1/xdr/receipts");

    let mut cached_agent_id = queue
        .access(|s| s.session())
        .await
        .ok()
        .flatten()
        .map(|s| s.agent_id)
        .filter(|id| xdr_proto::is_canonical_non_nil_uuid(id));

    if let Some(ref cached) = cached_agent_id {
        shared_agent_id.store(Arc::new(cached.clone()));
    }

    let mut poll_secs = keepalive_interval_secs.clamp(1, 30);
    // Hoist background command slots and completion channel outside enroll/re-enroll
    // cycles so in-flight FETCH_ARTIFACT uploads and their receipts survive re-enrollment.
    let bg_slots = Arc::new(Semaphore::new(MAX_BACKGROUND_COMMAND_TASKS));
    let (done_tx, mut done_rx) = tokio::sync::mpsc::channel::<CommandResult>(64);
    let mut consecutive_poll_404s: u32 = 0;

    while !*stop.borrow() {
        // 1. Always attempt POST /v1/xdr/enroll on startup (and after /v1/xdr/poll HTTP 404)
        //    so updated labels["group"] (XDR_GROUP) and bootstrap bundles are synchronized
        //    even when a cached Spool::session() UUID already exists on disk.
        let mut agent_id = String::new();
        let mut enrolled_via_fallback = false;

        while agent_id.is_empty() && !*stop.borrow() {
            let req = build_http_enroll_request_with_group(policy_mgr.explicit_group());
            let body = serde_json::to_vec(&req).unwrap_or_default();
            match client
                .post_bytes(
                    &enroll_url,
                    "application/json",
                    body,
                    Duration::from_secs(15),
                )
                .await
            {
                Ok(resp) if (200..300).contains(&resp.status) => {
                    match serde_json::from_slice::<HttpEnrollResponse>(&resp.body) {
                        Ok(parsed) => {
                            if !xdr_proto::is_canonical_non_nil_uuid(&parsed.agent_id) {
                                eprintln!(
                                    "xdr-ndr-sensor /v1/xdr/enroll returned non-canonical agent_id {:?}; retrying in 5s",
                                    parsed.agent_id
                                );
                            } else {
                                agent_id = parsed.agent_id.clone();
                                cached_agent_id = Some(agent_id.clone());
                                shared_agent_id.store(Arc::new(agent_id.clone()));
                                if let Some(p) = parsed.poll_interval_secs {
                                    poll_secs = p.clamp(1, keepalive_interval_secs.max(1));
                                }
                                apply_http_enroll_bootstrap(
                                    &queue,
                                    &trust,
                                    &policy_mgr,
                                    &health,
                                    &parsed,
                                )
                                .await;
                                break;
                            }
                        }
                        Err(e) => {
                            eprintln!("xdr-ndr-sensor /v1/xdr/enroll JSON decode failed: {e}");
                        }
                    }
                }
                Ok(resp) if matches!(resp.status, 404 | 405) => {
                    if let Some(cached) = cached_agent_id
                        .as_deref()
                        .filter(|id| xdr_proto::is_canonical_non_nil_uuid(id))
                    {
                        eprintln!(
                            "xdr-ndr-sensor /v1/xdr/enroll returned HTTP {}; falling back to cached session agent_id {cached}",
                            resp.status
                        );
                        agent_id = cached.to_string();
                        enrolled_via_fallback = true;
                        shared_agent_id.store(Arc::new(agent_id.clone()));
                        break;
                    }
                    eprintln!(
                        "xdr-ndr-sensor /v1/xdr/enroll returned HTTP {} and no valid cached session UUID is available",
                        resp.status
                    );
                }
                Ok(resp) => {
                    eprintln!(
                        "xdr-ndr-sensor /v1/xdr/enroll returned HTTP {}",
                        resp.status
                    );
                }
                Err(e) => {
                    eprintln!("xdr-ndr-sensor /v1/xdr/enroll failed: {e}");
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                _ = stop.changed() => {}
            }
        }

        if agent_id.is_empty() || *stop.borrow() {
            return;
        }

        let dispatcher = ControlDispatcher::new(
            agent_id.clone(),
            queue.clone(),
            Arc::clone(&trust),
            Arc::clone(&policy_mgr),
            Arc::clone(&forensics),
            Arc::clone(&health),
        );

        // 2. Poll + non-blocking command execution + two-phase receipts loop.
        while !*stop.borrow() {
            let poll_req = HttpPollRequest {
                agent_id: agent_id.clone(),
                config_version: 0,
                policy_version: 0,
                signer_key_epoch: health.signer_key_epoch(),
                root_trust_version: health.root_trust_version(),
                health: serde_json::to_value(health.snapshot()).ok(),
                app_policy_version: 0,
                network_policy_version: policy_mgr.applied_version(),
            };
            let body = serde_json::to_vec(&poll_req).unwrap_or_default();
            let mut need_reenroll = false;
            match client
                .post_bytes(&poll_url, "application/json", body, Duration::from_secs(15))
                .await
            {
                Ok(resp) if (200..300).contains(&resp.status) => {
                    consecutive_poll_404s = 0;
                    if let Ok(parsed) = serde_json::from_slice::<HttpPollResponse>(&resp.body) {
                        if let Some(next_s) = parsed.next_poll_secs {
                            poll_secs = next_s.clamp(1, keepalive_interval_secs.max(1));
                        }
                        if let Some(rot_doc) = parsed.trust_rotation_dsse.as_ref() {
                            match rot_doc.to_pb() {
                                Ok(pb_env) => {
                                    let _ = dispatcher
                                        .handle_dsse_envelope(&pb_env, now_unix_secs())
                                        .await;
                                }
                                Err(e) => eprintln!(
                                    "xdr-ndr-sensor warning: invalid trust_rotation_dsse in /poll: {e}"
                                ),
                            }
                        }
                        if let Some(pol_doc) = parsed.network_policy_bundle_dsse.as_ref() {
                            match pol_doc.to_pb() {
                                Ok(pb_env) => {
                                    let _ = dispatcher
                                        .handle_dsse_envelope(&pb_env, now_unix_secs())
                                        .await;
                                }
                                Err(e) => eprintln!(
                                    "xdr-ndr-sensor warning: invalid network_policy_bundle_dsse in /poll: {e}"
                                ),
                            }
                        }
                        for cmd_doc in &parsed.commands {
                            match cmd_doc.to_pb() {
                                Ok(pb_env) => {
                                    let _ = dispatch_envelope_non_blocking(
                                        &dispatcher,
                                        &pb_env,
                                        now_unix_secs(),
                                        &bg_slots,
                                        &done_tx,
                                    )
                                    .await;
                                }
                                Err(e) => eprintln!(
                                    "xdr-ndr-sensor warning: invalid command DSSE in /poll: {e}"
                                ),
                            }
                        }
                    }
                }
                Ok(resp) if resp.status == 404 => {
                    consecutive_poll_404s = consecutive_poll_404s.saturating_add(1);
                    eprintln!(
                        "xdr-ndr-sensor /v1/xdr/poll returned HTTP 404; triggering re-enrollment via /v1/xdr/enroll"
                    );
                    need_reenroll = true;
                }
                Ok(resp) => {
                    eprintln!("xdr-ndr-sensor /v1/xdr/poll returned HTTP {}", resp.status);
                }
                Err(e) => {
                    eprintln!("xdr-ndr-sensor /v1/xdr/poll failed: {e}");
                }
            }

            if need_reenroll {
                // Immediately re-enroll on the first poll 404 after a live enrollment
                // (e.g., xdr-master restart); throttle fallback-only or repeated
                // consecutive 404s so a misconfigured URL cannot cause a tight loop.
                if enrolled_via_fallback || consecutive_poll_404s > 1 {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(poll_secs);
                    while !*stop.borrow() && tokio::time::Instant::now() < deadline {
                        tokio::select! {
                            _ = tokio::time::sleep_until(deadline) => break,
                            _ = stop.changed() => break,
                            Some(_done) = done_rx.recv() => {
                                flush_http_receipts(&client, &receipts_url, &agent_id, &queue).await;
                            }
                        }
                    }
                }
                break;
            }

            // Flush immediately completed receipts via /v1/xdr/receipts.
            flush_http_receipts(&client, &receipts_url, &agent_id, &queue).await;

            // Wait until next poll interval while promptly flushing any background
            // `FETCH_ARTIFACT` completions without blocking shutdown.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(poll_secs);
            loop {
                if *stop.borrow() {
                    break;
                }
                if tokio::time::Instant::now() >= deadline {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => break,
                    _ = stop.changed() => break,
                    Some(_done) = done_rx.recv() => {
                        flush_http_receipts(&client, &receipts_url, &agent_id, &queue).await;
                    }
                }
            }
        }
    }
}

/// Dispatches an incoming DSSE envelope without allowing slow `FETCH_ARTIFACT`
/// uploads to head-of-line block control-plane heartbeats, policy updates, or
/// trust rotations (`R-L4-C12`).
///
/// Returns `Some(CommandResult)` when the command completed synchronously;
/// returns `None` when ignored, deduplicated, bundle-applied, or spawned onto a
/// background task whose result will arrive on `done_tx`.
async fn dispatch_envelope_non_blocking(
    dispatcher: &Arc<ControlDispatcher>,
    env: &DsseEnvelope,
    now_unix: i64,
    bg_slots: &Arc<Semaphore>,
    done_tx: &tokio::sync::mpsc::Sender<CommandResult>,
) -> Option<CommandResult> {
    match dispatcher.prepare_dsse_envelope(env, now_unix).await {
        PreparedDispatch::Immediate(DispatchOutcome::Receipt(res)) => Some(*res),
        PreparedDispatch::Immediate(_) => None,
        PreparedDispatch::Ready { command, now_unix } => {
            if command.kind() == CommandKind::FetchArtifact {
                match Arc::clone(bg_slots).try_acquire_owned() {
                    Ok(permit) => {
                        let d = Arc::clone(dispatcher);
                        let tx = done_tx.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Some(res) = d.finish_prepared_command(&command, now_unix).await {
                                let _ = tx.send(res).await;
                            }
                        });
                        None
                    }
                    Err(_) => {
                        let busy = CommandResult {
                            agent_id: dispatcher.agent_id.clone(),
                            command_id: command.id.clone(),
                            status: Status::Failed as i32,
                            detail: format!(
                                "rejected FETCH_ARTIFACT: background task queue saturated (limit={MAX_BACKGROUND_COMMAND_TASKS})"
                            ),
                            network_capture_backend: dispatcher.health.capture_backend(),
                            ..Default::default()
                        };
                        let save = busy.clone();
                        if let Err(e) = dispatcher
                            .queue
                            .access(move |s| s.receipts.finish(save))
                            .await
                        {
                            eprintln!(
                                "xdr-ndr-sensor warning: failed saving saturated FETCH_ARTIFACT receipt (command_id={}, agent_id={}), suppressing unpersisted emission: {e}",
                                command.id, dispatcher.agent_id
                            );
                            return None;
                        }
                        Some(busy)
                    }
                }
            } else {
                // Fast local command (`APPLY_NETWORK_POLICY`, `ROTATE_TRUST`, `Unsupported`):
                // preserves ordering when a policy update follows a trust rotation while
                // never blocking on slow in-flight `FETCH_ARTIFACT` uploads.
                dispatcher.finish_prepared_command(&command, now_unix).await
            }
        }
    }
}

async fn report_and_ack_grpc_receipt(
    client: &mut AgentServiceClient<tonic::transport::Channel>,
    stream_out_tx: Option<&tokio::sync::mpsc::Sender<CommandResult>>,
    queue: &SpoolQueue,
    agent_id: &str,
    result: CommandResult,
) {
    let cid = result.command_id.clone();
    let sent = tokio::time::timeout(
        Duration::from_secs(15),
        client.report_command_result(result.clone()),
    )
    .await;
    match sent {
        Ok(Ok(ack)) if ack.get_ref().command_id == cid => {
            let aid = agent_id.to_string();
            let cid_ack = cid.clone();
            if let Err(e) = queue
                .access(move |s| s.receipts.acknowledge(&aid, &cid_ack))
                .await
            {
                eprintln!("xdr-ndr-sensor warning: failed acknowledging gRPC receipt {cid}: {e}");
            }
        }
        Ok(Ok(ack)) => {
            eprintln!(
                "xdr-ndr-sensor warning: gRPC ReportCommandResult ack command_id mismatch (expected={cid}, got={}); keeping receipt pending",
                ack.get_ref().command_id
            );
        }
        Ok(Err(status)) if status.code() == tonic::Code::Unimplemented => {
            // Minimal control plane fallback: deliver on bidirectional Commands stream.
            if let Some(tx) = stream_out_tx
                && tx.send(result).await.is_ok()
            {
                let aid = agent_id.to_string();
                let cid_ack = cid.clone();
                if let Err(e) = queue
                    .access(move |s| s.receipts.acknowledge(&aid, &cid_ack))
                    .await
                {
                    eprintln!(
                        "xdr-ndr-sensor warning: failed acknowledging fallback gRPC receipt {cid}: {e}"
                    );
                }
            }
        }
        Ok(Err(status))
            if matches!(
                status.code(),
                tonic::Code::InvalidArgument
                    | tonic::Code::FailedPrecondition
                    | tonic::Code::NotFound
                    | tonic::Code::PermissionDenied
            ) =>
        {
            eprintln!(
                "xdr-ndr-sensor warning: gRPC server permanently rejected receipt {cid} ({:?}: {}); quarantining",
                status.code(),
                status.message()
            );
            let aid = agent_id.to_string();
            let cid_rej = cid.clone();
            if let Err(e) = queue
                .access(move |s| s.receipts.reject(&aid, &cid_rej))
                .await
            {
                eprintln!(
                    "xdr-ndr-sensor warning: failed quarantining rejected receipt {cid}: {e}"
                );
            }
        }
        Ok(Err(status)) => {
            eprintln!(
                "xdr-ndr-sensor warning: gRPC ReportCommandResult failed for {cid} ({status}); will retry on reconnect"
            );
        }
        Err(_) => {
            eprintln!(
                "xdr-ndr-sensor warning: gRPC ReportCommandResult timed out for {cid}; will retry on reconnect"
            );
        }
    }
}

async fn flush_http_receipts(
    client: &HttpClient,
    receipts_url: &str,
    agent_id: &str,
    queue: &SpoolQueue,
) {
    if let Ok(pending) = queue
        .access({
            let aid = agent_id.to_string();
            move |s| s.receipts.pending(&aid)
        })
        .await
        && !pending.is_empty()
    {
        let req = HttpReceiptsRequest {
            agent_id: agent_id.to_string(),
            receipts: pending.iter().map(OpenC2Receipt::from_pb_result).collect(),
        };
        let body = serde_json::to_vec(&req).unwrap_or_default();
        match client
            .post_bytes(
                receipts_url,
                "application/json",
                body,
                Duration::from_secs(15),
            )
            .await
        {
            Ok(resp) if (200..300).contains(&resp.status) => {
                match serde_json::from_slice::<HttpReceiptsResponse>(&resp.body) {
                    Ok(ack) => {
                        for cid in ack.acked_command_ids {
                            let aid = agent_id.to_string();
                            if let Err(e) = queue
                                .access(move |s| s.receipts.acknowledge(&aid, &cid))
                                .await
                            {
                                eprintln!(
                                    "xdr-ndr-sensor warning: failed acknowledging HTTP receipt: {e}"
                                );
                            }
                        }
                        for cid in ack.rejected_command_ids {
                            let aid = agent_id.to_string();
                            if let Err(e) =
                                queue.access(move |s| s.receipts.reject(&aid, &cid)).await
                            {
                                eprintln!(
                                    "xdr-ndr-sensor warning: failed quarantining HTTP receipt: {e}"
                                );
                            }
                        }
                    }
                    Err(e) => eprintln!(
                        "xdr-ndr-sensor warning: failed decoding /v1/xdr/receipts response: {e}"
                    ),
                }
            }
            Ok(resp) => eprintln!(
                "xdr-ndr-sensor warning: /v1/xdr/receipts returned HTTP {}",
                resp.status
            ),
            Err(e) => eprintln!("xdr-ndr-sensor warning: /v1/xdr/receipts failed: {e}"),
        }
    }
}

async fn persist_session_and_bootstrap_bundles(
    queue: &SpoolQueue,
    trust: &Arc<Mutex<TrustState>>,
    policy_mgr: &Arc<PolicyManager>,
    health: &Arc<SensorHealth>,
    reg: &RegisterResponse,
) -> Result<(), String> {
    let reg_save = reg.clone();
    if let Err(e) = queue.access(move |s| s.save_session(&reg_save)).await {
        eprintln!("xdr-ndr-sensor warning: failed persisting gRPC Register session: {e}");
    }

    // Optional pure-TOFU command signer pin (only if no root & no command_signer pinned).
    if !reg.command_signer.is_empty() {
        let mut t = trust.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if t.pin_tofu_command_signer(&reg.command_signer)? {
            let save = t.clone();
            queue
                .access(move |s| s.save_trust_state(&save))
                .await
                .map_err(|e| format!("failed saving TOFU trust state: {e}"))?;
            health.set_trust_posture(t.command_key_epoch(), t.root_version());
            *trust.lock().unwrap_or_else(|e| e.into_inner()) = t;
        }
    }

    if let Some(rot) = reg.trust_rotation_dsse.as_ref() {
        let mut t = trust.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match t.apply_rotation(rot, &reg.agent_id, now_unix_secs()) {
            Ok(summary) => {
                let save = t.clone();
                if let Err(e) = queue.access(move |s| s.save_trust_state(&save)).await {
                    eprintln!(
                        "xdr-ndr-sensor warning: failed persisting bootstrap trust_rotation_dsse from RegisterResponse: {e}"
                    );
                }
                health.set_trust_posture(summary.command_key_epoch, summary.root_version);
                *trust.lock().unwrap_or_else(|e| e.into_inner()) = t;
            }
            Err(e) => {
                eprintln!(
                    "xdr-ndr-sensor warning: bootstrap trust_rotation_dsse from RegisterResponse failed verification: {e}"
                );
            }
        }
    }

    if let Some(pol) = reg.network_policy_bundle_dsse.as_ref() {
        let t = trust.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Err(e) = policy_mgr.apply_dsse_bundle(&t, &reg.agent_id, pol, health) {
            eprintln!(
                "xdr-ndr-sensor warning: bootstrap network_policy_bundle_dsse from RegisterResponse failed verification: {e}"
            );
        }
    }

    Ok(())
}

async fn apply_http_enroll_bootstrap(
    queue: &SpoolQueue,
    trust: &Arc<Mutex<TrustState>>,
    policy_mgr: &Arc<PolicyManager>,
    health: &Arc<SensorHealth>,
    resp: &HttpEnrollResponse,
) {
    let sess = RegisterResponse {
        agent_id: resp.agent_id.clone(),
        ..Default::default()
    };
    if let Err(e) = queue.access(move |s| s.save_session(&sess)).await {
        eprintln!("xdr-ndr-sensor warning: failed persisting /v1/xdr/enroll session: {e}");
    }

    if let Some(hex) = resp.command_signer_hex.as_deref() {
        match xdr_proto::dsse::decode_pubkey32(hex) {
            Ok(pk) => {
                let mut t = trust.lock().unwrap_or_else(|e| e.into_inner()).clone();
                match t.pin_tofu_command_signer(&pk) {
                    Ok(true) => {
                        let save = t.clone();
                        if let Err(e) = queue.access(move |s| s.save_trust_state(&save)).await {
                            eprintln!(
                                "xdr-ndr-sensor warning: failed persisting TOFU trust state from /v1/xdr/enroll: {e}"
                            );
                        }
                        health.set_trust_posture(t.command_key_epoch(), t.root_version());
                        *trust.lock().unwrap_or_else(|e| e.into_inner()) = t;
                    }
                    Ok(false) => {}
                    Err(e) => eprintln!(
                        "xdr-ndr-sensor warning: invalid TOFU command_signer_hex in /v1/xdr/enroll: {e}"
                    ),
                }
            }
            Err(e) => eprintln!(
                "xdr-ndr-sensor warning: failed decoding command_signer_hex in /v1/xdr/enroll: {e}"
            ),
        }
    }

    if let Some(rot_doc) = resp.trust_rotation_dsse.as_ref() {
        match rot_doc.to_pb() {
            Ok(rot) => {
                let mut t = trust.lock().unwrap_or_else(|e| e.into_inner()).clone();
                match t.apply_rotation(&rot, &resp.agent_id, now_unix_secs()) {
                    Ok(summary) => {
                        let save = t.clone();
                        if let Err(e) = queue.access(move |s| s.save_trust_state(&save)).await {
                            eprintln!(
                                "xdr-ndr-sensor warning: failed persisting bootstrap trust_rotation_dsse from /v1/xdr/enroll: {e}"
                            );
                        }
                        health.set_trust_posture(summary.command_key_epoch, summary.root_version);
                        *trust.lock().unwrap_or_else(|e| e.into_inner()) = t;
                    }
                    Err(e) => eprintln!(
                        "xdr-ndr-sensor warning: bootstrap trust_rotation_dsse from /v1/xdr/enroll failed verification: {e}"
                    ),
                }
            }
            Err(e) => eprintln!(
                "xdr-ndr-sensor warning: malformed trust_rotation_dsse in /v1/xdr/enroll: {e}"
            ),
        }
    }

    if let Some(pol_doc) = resp.network_policy_bundle_dsse.as_ref() {
        match pol_doc.to_pb() {
            Ok(pol) => {
                let t = trust.lock().unwrap_or_else(|e| e.into_inner()).clone();
                if let Err(e) = policy_mgr.apply_dsse_bundle(&t, &resp.agent_id, &pol, health) {
                    eprintln!(
                        "xdr-ndr-sensor warning: bootstrap network_policy_bundle_dsse from /v1/xdr/enroll failed verification: {e}"
                    );
                }
            }
            Err(e) => eprintln!(
                "xdr-ndr-sensor warning: malformed network_policy_bundle_dsse in /v1/xdr/enroll: {e}"
            ),
        }
    }
}

fn collect_local_ips() -> Vec<String> {
    if_addrs::get_if_addrs()
        .map(|list| {
            list.into_iter()
                .filter(|iface| !iface.is_loopback())
                .map(|iface| iface.ip().to_string())
                .collect()
        })
        .unwrap_or_default()
}

pub fn build_register_request() -> RegisterRequest {
    build_register_request_with_group(None)
}

/// Builds a gRPC [`RegisterRequest`] for the network sensor, populating
/// `labels["group"]` when an explicit `XDR_GROUP` is provided.
pub fn build_register_request_with_group(group: Option<&str>) -> RegisterRequest {
    let mut req = RegisterRequest {
        hostname: xdr_proto::resolve_effective_hostname(None),
        os: std::env::consts::OS.to_string(),
        ip_addrs: collect_local_ips(),
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        arch: std::env::consts::ARCH.to_string(),
        binary_sha256: String::new(),
        probe_layer: ProbeLayer::Network as i32,
        runtime_kind: "ndr-sensor".to_string(),
        runtime_version: env!("CARGO_PKG_VERSION").to_string(),
        app_name: String::new(),
        labels: Default::default(),
    };
    if let Some(g) = group
        && !g.is_empty()
    {
        req.labels.insert("group".to_string(), g.to_string());
    }
    req
}

pub fn build_http_enroll_request() -> HttpEnrollRequest {
    build_http_enroll_request_with_group(None)
}

/// Builds an HTTPS-JSON [`HttpEnrollRequest`] for the network sensor, populating
/// `labels["group"]` when an explicit `XDR_GROUP` is provided.
pub fn build_http_enroll_request_with_group(group: Option<&str>) -> HttpEnrollRequest {
    let mut labels = BTreeMap::new();
    if let Some(g) = group
        && !g.is_empty()
    {
        labels.insert("group".to_string(), g.to_string());
    }
    HttpEnrollRequest {
        hostname: xdr_proto::resolve_effective_hostname(None),
        os: std::env::consts::OS.to_string(),
        ip_addrs: collect_local_ips(),
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        arch: std::env::consts::ARCH.to_string(),
        binary_sha256: String::new(),
        probe_layer: "network".to_string(),
        runtime_kind: "ndr-sensor".to_string(),
        runtime_version: env!("CARGO_PKG_VERSION").to_string(),
        app_name: String::new(),
        labels,
    }
}

/// Validates config for the active control mode (fail-closed on invalid `group`
/// or missing remote endpoints).
pub fn validate_control_config(cfg: &SensorConfig) -> Result<(), String> {
    if let Some(ref g) = cfg.group {
        parse_group_name(g)?;
    }
    match cfg.control_mode {
        ControlMode::Static => Ok(()),
        ControlMode::Grpc | ControlMode::HttpsJson => {
            if cfg
                .control_endpoint
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                return Err(format!(
                    "control mode {} requires XDR_CONTROL_ENDPOINT or XDR_SERVER",
                    cfg.control_mode.as_str()
                ));
            }
            Ok(())
        }
    }
}

fn read_regular_bounded(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(format!(
                "refusing non-regular or symlink policy file: {}",
                path.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("stat failed on {}: {e}", path.display())),
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("open failed on {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat failed on {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let mut bytes = Vec::new();
    file.take(MAX_POLICY_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read failed on {}: {e}", path.display()))?;
    if bytes.len() > MAX_POLICY_FILE_BYTES {
        return Err(format!(
            "policy file {} exceeds {MAX_POLICY_FILE_BYTES} byte limit",
            path.display()
        ));
    }
    Ok(Some(bytes))
}

fn persist_policy_dsse_atomic(target: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(target)
        && !meta.file_type().is_file()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "refusing to overwrite symlink policy file",
        ));
    }

    let pending = target.with_extension(format!("dsse.tmp.{}", uuid::Uuid::new_v4()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(&pending)?;
    let write_res = (|| {
        f.write_all(bytes)?;
        f.sync_all()
    })();
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&pending);
        return Err(e);
    }
    if let Err(e) = fs::rename(&pending, target) {
        let _ = fs::remove_file(&pending);
        return Err(e);
    }
    #[cfg(unix)]
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir) = fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn extract_static_policy_json(text: &str) -> String {
    if let Ok(doc) = DsseDoc::from_json_str(text)
        && let Ok(pb_env) = doc.to_pb()
        && let Ok(bundle) =
            serde_json::from_slice::<xdr_proto::PolicyBundlePayload>(&pb_env.payload)
    {
        return bundle.raw_policy;
    }
    text.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use ed25519_dalek::SigningKey;
    use xdr_netsec_engine::MAX_BEACON_EXCLUDE_ENDPOINTS;
    use xdr_proto::{PolicyBundlePayload, RoleKey, dsse};

    fn temp_policy_path(tag: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("xdr-ndr-ctrl-{tag}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join("network-policy.dsse.json");
        (dir, path)
    }

    fn make_remote_endpoints(count: usize) -> Vec<String> {
        (0..count)
            .map(|i| {
                let b2 = ((i / 250) % 250) as u8;
                let b3 = ((i % 250) + 1) as u8;
                format!("198.18.{b2}.{b3}:9443")
            })
            .collect()
    }

    fn signed_scoped_policy_bundle(
        key: &SigningKey,
        scope: &str,
        policy: &NetSecPolicy,
    ) -> DsseEnvelope {
        let bundle = PolicyBundlePayload {
            scope: scope.to_string(),
            policy_kind: POLICY_KIND_NETWORK.to_string(),
            policy_version: policy.policy_version,
            key_epoch: 1,
            raw_policy: serde_json::to_string(policy).expect("serialize policy"),
        };
        dsse::sign(
            PAYLOAD_TYPE_POLICY_BUNDLE,
            serde_json::to_vec(&bundle).expect("serialize bundle"),
            key,
        )
    }

    fn signed_policy_bundle(key: &SigningKey, policy: &NetSecPolicy) -> DsseEnvelope {
        signed_scoped_policy_bundle(key, "fleet", policy)
    }

    fn pinned_trust(key: &SigningKey) -> TrustState {
        TrustState {
            policy_signer: Some(RoleKey {
                pubkey: key.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            ..TrustState::default()
        }
    }

    #[test]
    fn policy_manager_rejects_remote_over_cap_before_merging_local_endpoints() {
        let (dir, path) = temp_policy_path("over-cap");
        let key = SigningKey::from_bytes(&[0x31u8; 32]);
        let trust = pinned_trust(&key);
        let health = SensorHealth::new();

        let ctrl_ip = IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1));
        let otlp_ip = IpAddr::V4(Ipv4Addr::new(10, 42, 0, 2));
        let mgr = PolicyManager::new_with_beacon_exclusions(
            path.clone(),
            0,
            vec![(ctrl_ip, 8444), (otlp_ip, 4318)],
        )
        .expect("init policy manager");

        // Malicious signed remote policy exceeding MAX_BEACON_EXCLUDE_ENDPOINTS (1025 > 1024).
        let over_cap = NetSecPolicy {
            policy_version: 2,
            beacon_exclude_endpoints: make_remote_endpoints(MAX_BEACON_EXCLUDE_ENDPOINTS + 1),
            ..NetSecPolicy::default()
        };
        let env = signed_policy_bundle(&key, &over_cap);

        let err = mgr
            .apply_dsse_bundle(&trust, "agent-1", &env, &health)
            .expect_err("1025 remote beacon_exclude_endpoints must be rejected");
        assert!(
            err.contains("beacon_exclude_endpoints") || err.contains("exceeds"),
            "unexpected error: {err}"
        );
        assert_eq!(mgr.applied_version(), 0);
        assert!(
            !path.exists(),
            "rejected over-cap policy must not be persisted"
        );

        // Also verify boot-time cold reload rejects a validly signed 1025-entry file.
        let doc_json = DsseDoc::from_pb(&env).to_json_string().expect("doc json");
        fs::write(&path, doc_json.as_bytes()).expect("write over-cap dsse");
        let alert = mgr.restore_on_boot(&trust, Some("agent-1"), ControlMode::Grpc, None, &health);
        assert!(
            alert.is_some(),
            "boot reload of 1025-entry policy must fail and emit tamper/failure alert"
        );
        assert_eq!(mgr.applied_version(), 0);
        // Baseline fallback still keeps local control/OTLP endpoints and zero hypervision CIDRs.
        let active = mgr.load();
        assert!(active.policy.hypervision_allowlist_cidrs.is_empty());
        assert!(active.is_beacon_endpoint_excluded(ctrl_ip, 8444));
        assert!(active.is_beacon_endpoint_excluded(otlp_ip, 4318));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn policy_manager_merges_local_endpoints_onto_full_1024_remote_policy_without_allowlist_injection()
     {
        let (dir, path) = temp_policy_path("merge-1024");
        let key = SigningKey::from_bytes(&[0x42u8; 32]);
        let trust = pinned_trust(&key);
        let health = SensorHealth::new();

        let ctrl_ip = IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1));
        let otlp_mapped_v6 = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x0a2a, 0x0001));
        let mgr = PolicyManager::new_with_beacon_exclusions(
            path.clone(),
            0,
            vec![
                (ctrl_ip, 8444),
                (otlp_mapped_v6, 4318),
                (ctrl_ip, 0), // invalid port 0 ignored
            ],
        )
        .expect("init policy manager");

        // Baseline has empty hypervision_allowlist_cidrs (no bridge /32 injection)
        // and only the exact sensor-local endpoints excluded.
        let baseline = mgr.load();
        assert!(baseline.policy.hypervision_allowlist_cidrs.is_empty());
        assert!(baseline.is_beacon_endpoint_excluded(ctrl_ip, 8444));
        assert!(baseline.is_beacon_endpoint_excluded(ctrl_ip, 4318));
        assert!(!baseline.is_beacon_endpoint_excluded(ctrl_ip, 6443));
        assert!(!baseline.is_beacon_endpoint_excluded(ctrl_ip, 8443));
        assert!(!baseline.is_beacon_endpoint_excluded(ctrl_ip, 0));

        // Remote signed policy already at the exact 1024 cap must STILL succeed
        // and receive sensor-local endpoints merged post-compile.
        let at_cap = NetSecPolicy {
            policy_version: 5,
            beacon_exclude_endpoints: make_remote_endpoints(MAX_BEACON_EXCLUDE_ENDPOINTS),
            ..NetSecPolicy::default()
        };
        let env = signed_policy_bundle(&key, &at_cap);
        let applied = mgr
            .apply_dsse_bundle(&trust, "agent-1", &env, &health)
            .expect("1024 remote + local merge must succeed");
        assert_eq!(applied, 5);

        let compiled = mgr.load();
        assert!(
            compiled.policy.hypervision_allowlist_cidrs.is_empty(),
            "PolicyManager must NEVER inject interface /32s into hypervision_allowlist_cidrs"
        );
        assert_eq!(
            compiled.beacon_exclude_endpoints.len(),
            MAX_BEACON_EXCLUDE_ENDPOINTS + 2
        );
        assert!(compiled.is_beacon_endpoint_excluded(ctrl_ip, 8444));
        assert!(compiled.is_beacon_endpoint_excluded(ctrl_ip, 4318));
        assert!(
            compiled.is_beacon_endpoint_excluded(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 9443)
        );
        assert!(!compiled.is_beacon_endpoint_excluded(ctrl_ip, 6443));
        assert!(!compiled.is_beacon_endpoint_excluded(ctrl_ip, 8443));

        // Cold boot reload of persisted 1024-entry bundle preserves exact same merged state.
        let mgr_reloaded = PolicyManager::new_with_beacon_exclusions(
            path,
            0,
            vec![(ctrl_ip, 8444), (otlp_mapped_v6, 4318)],
        )
        .expect("reinit policy manager");
        let boot_alert =
            mgr_reloaded.restore_on_boot(&trust, Some("agent-1"), ControlMode::Grpc, None, &health);
        assert!(boot_alert.is_none());
        assert_eq!(mgr_reloaded.applied_version(), 5);
        let reloaded = mgr_reloaded.load();
        assert!(reloaded.policy.hypervision_allowlist_cidrs.is_empty());
        assert_eq!(
            reloaded.beacon_exclude_endpoints.len(),
            MAX_BEACON_EXCLUDE_ENDPOINTS + 2
        );
        assert!(reloaded.is_beacon_endpoint_excluded(ctrl_ip, 8444));
        assert!(reloaded.is_beacon_endpoint_excluded(ctrl_ip, 4318));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn policy_manager_inline_policy_enforces_cap_and_merges_local_endpoints() {
        let (dir, path) = temp_policy_path("inline-cap");
        let trust = TrustState::default();
        let health = SensorHealth::new();
        let ctrl_ip = IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1));
        let mgr = PolicyManager::new_with_beacon_exclusions(path, 0, vec![(ctrl_ip, 8444)])
            .expect("init policy manager");

        let over_cap = NetSecPolicy {
            policy_version: 2,
            beacon_exclude_endpoints: make_remote_endpoints(MAX_BEACON_EXCLUDE_ENDPOINTS + 1),
            ..NetSecPolicy::default()
        };
        let raw_bad = serde_json::to_string(&over_cap).expect("serialize");
        assert!(
            mgr.apply_inline_policy(&trust, &raw_bad, 2, &health)
                .is_err()
        );

        let at_cap = NetSecPolicy {
            policy_version: 2,
            beacon_exclude_endpoints: make_remote_endpoints(MAX_BEACON_EXCLUDE_ENDPOINTS),
            ..NetSecPolicy::default()
        };
        let raw_ok = serde_json::to_string(&at_cap).expect("serialize");
        assert_eq!(
            mgr.apply_inline_policy(&trust, &raw_ok, 2, &health)
                .expect("inline ok"),
            2
        );
        let compiled = mgr.load();
        assert!(compiled.policy.hypervision_allowlist_cidrs.is_empty());
        assert_eq!(
            compiled.beacon_exclude_endpoints.len(),
            MAX_BEACON_EXCLUDE_ENDPOINTS + 1
        );
        assert!(compiled.is_beacon_endpoint_excluded(ctrl_ip, 8444));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn hostname_resolution_is_consistent_across_control_and_resource_meta() {
        let expected = xdr_proto::resolve_effective_hostname(None);
        let reg = build_register_request();
        let enroll = build_http_enroll_request();
        let meta = crate::delivery::build_resource_meta("agent-1", "direct");
        assert_eq!(reg.hostname, expected);
        assert_eq!(enroll.hostname, expected);
        assert_eq!(meta.hostname, expected);
        assert!(meta.extra_attributes.is_empty());
    }

    #[test]
    fn register_and_http_enroll_requests_populate_explicit_group_and_omit_when_unset() {
        let reg_none = build_register_request_with_group(None);
        let enroll_none = build_http_enroll_request_with_group(None);
        assert!(!reg_none.labels.contains_key("group"));
        assert!(!enroll_none.labels.contains_key("group"));

        let reg_some = build_register_request_with_group(Some("dmz-net"));
        let enroll_some = build_http_enroll_request_with_group(Some("dmz-net"));
        assert_eq!(
            reg_some.labels.get("group").map(String::as_str),
            Some("dmz-net")
        );
        assert_eq!(
            enroll_some.labels.get("group").map(String::as_str),
            Some("dmz-net")
        );

        // Operational group key MUST never leak into OTLP ResourceMeta.extra_attributes.
        let meta = crate::delivery::build_resource_meta("agent-1", "direct");
        assert!(
            meta.extra_attributes
                .iter()
                .all(|(k, _)| !k.eq_ignore_ascii_case("group"))
        );
    }

    #[test]
    fn invalid_group_fails_closed_in_policy_manager_and_validate_control_config() {
        let (dir, path) = temp_policy_path("invalid-group");
        for bad in [
            "",
            " ",
            " dmz-net ",
            "fleet",
            "prod*",
            "prod*\n",
            "group:dmz",
            "dmz\u{202E}net",
        ] {
            assert!(
                PolicyManager::new_with_group(path.clone(), 0, Some(bad.to_string())).is_err(),
                "PolicyManager must fail closed on invalid group {bad:?}"
            );
            let mut cfg = SensorConfig::for_data_dir(dir.clone());
            cfg.group = Some(bad.to_string());
            assert!(
                validate_control_config(&cfg).is_err(),
                "validate_control_config must fail closed on invalid group {bad:?}"
            );
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn policy_manager_scoped_verification_enforces_group_agent_service_and_r1_high_04_cold_boot() {
        let (dir, path) = temp_policy_path("scoped-verify");
        let key = SigningKey::from_bytes(&[0x57u8; 32]);
        let trust = pinned_trust(&key);
        let health = SensorHealth::new();
        let agent_id = uuid::Uuid::new_v4().to_string();

        let mgr = PolicyManager::new_with_group(path.clone(), 0, Some("dmz-net".to_string()))
            .expect("init scoped policy manager");
        assert_eq!(mgr.explicit_group(), Some("dmz-net"));
        assert_eq!(mgr.effective_group(), "dmz-net");

        let policy_v = |v: u64| NetSecPolicy {
            policy_version: v,
            ..NetSecPolicy::default()
        };

        // 1. Matching group:<g> succeeds via apply_dsse_bundle and persists.
        let env_group_ok = signed_scoped_policy_bundle(&key, "group:dmz-net", &policy_v(2));
        assert_eq!(
            mgr.apply_dsse_bundle(&trust, &agent_id, &env_group_ok, &health)
                .expect("matching group:dmz-net must succeed"),
            2
        );

        // 2. Cold boot with unregistered agent_id = None (effective "") AND Some("unregistered")
        //    MUST accept persisted matching "group:dmz-net"!
        for unregistered in [None, Some(""), Some("unregistered")] {
            let boot_mgr =
                PolicyManager::new_with_group(path.clone(), 0, Some("dmz-net".to_string()))
                    .expect("init boot policy manager");
            let boot_health = SensorHealth::new();
            let alert = boot_mgr.restore_on_boot(
                &trust,
                unregistered,
                ControlMode::Grpc,
                None,
                &boot_health,
            );
            assert!(
                alert.is_none(),
                "cold boot ({unregistered:?}) must accept persisted matching group:dmz-net"
            );
            assert_eq!(boot_mgr.applied_version(), 2);
            assert!(!boot_health.policy_integrity_tampered());
        }

        // 3. Cold boot with mismatched group ("other" or default None -> "default") MUST reject!
        for wrong_group in [Some("other".to_string()), None] {
            let boot_mgr =
                PolicyManager::new_with_group(path.clone(), 0, wrong_group.clone()).unwrap();
            let boot_health = SensorHealth::new();
            let alert =
                boot_mgr.restore_on_boot(&trust, None, ControlMode::Grpc, None, &boot_health);
            assert!(
                alert.is_some(),
                "cold boot with group={wrong_group:?} must reject group:dmz-net policy"
            );
            assert_eq!(boot_mgr.applied_version(), 0);
            assert!(boot_health.policy_integrity_tampered());
        }

        // 4. Online apply_dsse_bundle rejects mismatched group:other, group:default,
        //    ANY service:* scope, agent:fleet, unknown prefix, and other agent IDs.
        let other_agent = uuid::Uuid::new_v4().to_string();
        for bad_scope in [
            "group:other",
            "group:default",
            "group:*",
            "service:foo",
            "service:crm/espocrm",
            "agent:fleet",
            "servce:foo",
            other_agent.as_str(),
            &format!("agent:{other_agent}"),
        ] {
            let env = signed_scoped_policy_bundle(&key, bad_scope, &policy_v(3));
            assert!(
                mgr.apply_dsse_bundle(&trust, &agent_id, &env, &health)
                    .is_err(),
                "network_policy apply_dsse_bundle must reject scope {bad_scope:?}"
            );
        }
        assert_eq!(mgr.applied_version(), 2);

        // 5. Matching bare <agent_id>, prefixed agent:<agent_id>, and fleet all succeed.
        let env_bare_agent = signed_scoped_policy_bundle(&key, &agent_id, &policy_v(3));
        assert_eq!(
            mgr.apply_dsse_bundle(&trust, &agent_id, &env_bare_agent, &health)
                .expect("bare <agent_id> must succeed"),
            3
        );
        let env_prefixed_agent =
            signed_scoped_policy_bundle(&key, &format!("agent:{agent_id}"), &policy_v(4));
        assert_eq!(
            mgr.apply_dsse_bundle(&trust, &agent_id, &env_prefixed_agent, &health)
                .expect("agent:<agent_id> must succeed"),
            4
        );
        let env_fleet = signed_scoped_policy_bundle(&key, "fleet", &policy_v(5));
        assert_eq!(
            mgr.apply_dsse_bundle(&trust, &agent_id, &env_fleet, &health)
                .expect("fleet must succeed"),
            5
        );

        // 6. R1-HIGH-04: Cold boot when unregistered (agent_id = None -> "") MUST reject
        //    "agent:fleet", "service:foo", "group:other", and agent-scoped bundles,
        //    while still accepting "fleet".
        let write_dsse = |env: &DsseEnvelope| {
            let doc_json = DsseDoc::from_pb(env).to_json_string().expect("doc json");
            fs::write(&path, doc_json.as_bytes()).expect("write dsse");
        };

        for rejected_on_cold_boot in [
            "agent:fleet",
            "service:foo",
            "group:other",
            agent_id.as_str(),
            &format!("agent:{agent_id}"),
        ] {
            write_dsse(&signed_scoped_policy_bundle(
                &key,
                rejected_on_cold_boot,
                &policy_v(6),
            ));
            let boot_mgr =
                PolicyManager::new_with_group(path.clone(), 0, Some("dmz-net".to_string()))
                    .unwrap();
            let boot_health = SensorHealth::new();
            let alert =
                boot_mgr.restore_on_boot(&trust, None, ControlMode::Grpc, None, &boot_health);
            assert!(
                alert.is_some(),
                "unregistered cold boot (agent_id=\"\") must reject scope {rejected_on_cold_boot:?}"
            );
            assert_eq!(boot_mgr.applied_version(), 0);
            assert!(boot_health.policy_integrity_tampered());
        }

        // Unregistered cold boot MUST still accept "fleet".
        write_dsse(&signed_scoped_policy_bundle(&key, "fleet", &policy_v(7)));
        let boot_mgr_fleet =
            PolicyManager::new_with_group(path.clone(), 0, Some("dmz-net".to_string())).unwrap();
        let boot_health_fleet = SensorHealth::new();
        assert!(
            boot_mgr_fleet
                .restore_on_boot(&trust, None, ControlMode::Grpc, None, &boot_health_fleet)
                .is_none(),
            "unregistered cold boot must accept scope \"fleet\""
        );
        assert_eq!(boot_mgr_fleet.applied_version(), 7);

        // Default group (None -> "default") accepts "group:default" and rejects "group:dmz-net".
        let default_mgr = PolicyManager::new(path.clone(), 0).unwrap();
        assert_eq!(default_mgr.explicit_group(), None);
        assert_eq!(default_mgr.effective_group(), "default");
        assert_eq!(
            default_mgr
                .apply_dsse_bundle(
                    &trust,
                    "",
                    &signed_scoped_policy_bundle(&key, "group:default", &policy_v(8)),
                    &SensorHealth::new(),
                )
                .expect("default group must accept group:default"),
            8
        );
        assert!(
            default_mgr
                .apply_dsse_bundle(
                    &trust,
                    &agent_id,
                    &signed_scoped_policy_bundle(&key, "group:dmz-net", &policy_v(9)),
                    &SensorHealth::new(),
                )
                .is_err()
        );

        let _ = fs::remove_dir_all(dir);
    }
}
