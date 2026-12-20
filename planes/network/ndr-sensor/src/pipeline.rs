//! Unified passive packet processing pipeline driving `NetSecWorker`,
//! `PcapRing`, `CarvedVault`, OCSF/OTLP event emission, multi-worker symmetric
//! inner-flow sharding, deterministic offline `.pcap`/`.pcapng` replay, and
//! live daemon execution.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use xdr_netsec_engine::{
    CompiledNetSecPolicy, NetSecPolicy, NetSecWorker, WorkerOutput, WorkerStats,
};
use xdr_proto::pb::AgentEvent;
use xdr_proto::{ControlMode, ResourceMeta, event_to_ocsf_jsonl};
use xdr_spool::PrioritySender;

use crate::capture::pcap::PcapReader;
use crate::capture::{CapturedPacket, PacketPoll, PacketSource, symmetric_inner_flow_shard};
use crate::config::{SensorConfig, default_baseline_policy};
use crate::control::{
    ControlLoopContext, PolicyManager, load_and_bootstrap_trust_state,
    load_or_create_static_agent_id, run_grpc_control_loop, run_https_json_control_loop,
    run_keepalive_and_audit_loop, validate_control_config,
};
use crate::delivery::{
    DataExporter, SpoolQueue, build_resource_meta, collect_to_spool, enqueue_event,
    enqueue_internal_event, run_export_loop,
};
use crate::forensics::{CarvedVault, ForensicsManager, PcapRing, UploadSecurityPolicy};
use crate::health::{SensorHealth, now_unix_ns};
use crate::ocsf;

/// Bounded per-worker packet queue capacity for multi-worker symmetric sharding.
const WORKER_CHANNEL_CAPACITY: usize = 2_048;

/// Summary returned by [`replay_pcap_file`] and [`process_packet_source`].
#[derive(Debug, Clone)]
pub struct ReplaySummary {
    pub packets: u64,
    pub findings: usize,
    pub carved_files: usize,
    pub asset_claims: usize,
    pub worker_stats: WorkerStats,
    pub events: Vec<AgentEvent>,
}

fn record_worker_output_forensics(
    forensics: &ForensicsManager,
    out: &WorkerOutput,
    pkt: Option<&CapturedPacket>,
) {
    if let Some(ref cid) = out.community_id {
        let is_alert_hint = out.findings.iter().any(|f| {
            f.forensic_capture
                && (f.community_id == *cid
                    || out
                        .related_community_ids
                        .iter()
                        .any(|r| r == &f.community_id))
        });
        if let Some(p) = pkt {
            let _ = forensics.pcap_ring.record_packet_with_alert_hint(
                cid,
                p.ts_ns,
                p.link_type,
                &p.data,
                is_alert_hint,
            );
        }
        // R-L4-C18: Merge leading portless fragment Community IDs into the
        // resolved 5-tuple flow index when IP defragmentation completes.
        for related_cid in &out.related_community_ids {
            forensics.pcap_ring.alias_flow_index(related_cid, cid);
        }
    }
    for finding in &out.findings {
        if finding.forensic_capture && !finding.community_id.is_empty() {
            forensics.pcap_ring.mark_alert_flow(&finding.community_id);
        }
    }
    for carved in &out.extracted_files {
        let _ = forensics.carved_vault.store_extracted(carved);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_worker_housekeeping<F>(
    worker_id: usize,
    worker: &mut NetSecWorker,
    cur_gen: &mut u64,
    now_ns: u64,
    snapshot_seq: &mut u64,
    agent_id: &ArcSwap<String>,
    policy_mgr: &PolicyManager,
    forensics: Option<&ForensicsManager>,
    health: &SensorHealth,
    emit: &mut F,
) where
    F: FnMut(AgentEvent),
{
    let latest_gen = policy_mgr.generation();
    if latest_gen != *cur_gen {
        worker.swap_policy(policy_mgr.load());
        *cur_gen = latest_gen;
    }

    let aid = agent_id.load();
    let expired = worker.flush_expired(now_ns);
    if let Some(f) = forensics {
        record_worker_output_forensics(f, &expired, None);
    }
    for ev in ocsf::map_worker_output(&aid, &expired) {
        emit(ev);
    }
    let claims = worker.drain_asset_claims();
    if !claims.is_empty() {
        *snapshot_seq = snapshot_seq.saturating_add(1);
        if let Some(snap_ev) = ocsf::map_asset_claims_snapshot(&aid, *snapshot_seq, &claims) {
            emit(snap_ev);
        }
    }
    health.update_worker_stats(worker_id, worker.stats());
}

fn sum_worker_stats(iter: impl IntoIterator<Item = WorkerStats>) -> WorkerStats {
    let mut sum = WorkerStats::default();
    for w in iter {
        sum.packets_processed = sum.packets_processed.saturating_add(w.packets_processed);
        sum.bytes_processed = sum.bytes_processed.saturating_add(w.bytes_processed);
        sum.malformed_frames = sum.malformed_frames.saturating_add(w.malformed_frames);
        sum.bad_checksum_dropped = sum
            .bad_checksum_dropped
            .saturating_add(w.bad_checksum_dropped);
        sum.tunnel_depth_exceeded = sum
            .tunnel_depth_exceeded
            .saturating_add(w.tunnel_depth_exceeded);
        sum.ip_fragments_reassembled = sum
            .ip_fragments_reassembled
            .saturating_add(w.ip_fragments_reassembled);
        sum.active_sessions = sum.active_sessions.saturating_add(w.active_sessions);
        sum.sessions_evicted = sum.sessions_evicted.saturating_add(w.sessions_evicted);
        sum.flows_shunted = sum.flows_shunted.saturating_add(w.flows_shunted);
        sum.shunted_packets = sum.shunted_packets.saturating_add(w.shunted_packets);
        sum.shunted_bytes = sum.shunted_bytes.saturating_add(w.shunted_bytes);
        sum.tcp_gaps = sum.tcp_gaps.saturating_add(w.tcp_gaps);
        sum.tcp_overlap_evasions = sum
            .tcp_overlap_evasions
            .saturating_add(w.tcp_overlap_evasions);
        sum.paws_rejected = sum.paws_rejected.saturating_add(w.paws_rejected);
        sum.spoofed_rst_dropped = sum
            .spoofed_rst_dropped
            .saturating_add(w.spoofed_rst_dropped);
        sum.fuel_exhausted = sum.fuel_exhausted.saturating_add(w.fuel_exhausted);
        sum.dns_loops_rejected = sum.dns_loops_rejected.saturating_add(w.dns_loops_rejected);
        sum.files_carved = sum.files_carved.saturating_add(w.files_carved);
        sum.findings_emitted = sum.findings_emitted.saturating_add(w.findings_emitted);
    }
    sum
}

/// Processes every packet from `source` on a single `NetSecWorker`, recording raw
/// frames into `forensics.pcap_ring` (including fragmented PCAP aliasing), storing
/// carved files into `forensics.carved_vault`, honoring lock-free `PolicyManager`
/// hot-swaps and quiet-link `PacketPoll::Timeout` housekeeping, and emitting
/// OCSF `AgentEvent`s with dynamically updated `agent_id` via `emit`.
pub fn process_packet_source<S, F>(
    source: &mut S,
    agent_id: &ArcSwap<String>,
    policy_mgr: &PolicyManager,
    forensics: Option<&ForensicsManager>,
    health: &SensorHealth,
    flush_on_eof: bool,
    mut emit: F,
) -> io::Result<WorkerStats>
where
    S: PacketSource + ?Sized,
    F: FnMut(AgentEvent),
{
    health.set_capture_backend(source.backend_name());
    health.init_workers(1);

    let mut cur_gen = policy_mgr.generation();
    let mut worker = NetSecWorker::new(policy_mgr.load());
    let mut snapshot_seq = 0u64;
    let mut last_ts_ns = 0u64;
    let mut pkts_since_housekeep = 0u64;

    loop {
        match source.next_packet()? {
            PacketPoll::Packet(pkt) => {
                // Lock-free hot policy reload check.
                let latest_gen = policy_mgr.generation();
                if latest_gen != cur_gen {
                    worker.swap_policy(policy_mgr.load());
                    cur_gen = latest_gen;
                }

                last_ts_ns = last_ts_ns.max(pkt.ts_ns);
                let out =
                    worker.process_packet_with_meta(pkt.ts_ns, pkt.link_type, &pkt.data, pkt.meta);

                if let Some(f) = forensics {
                    record_worker_output_forensics(f, &out, Some(&pkt));
                }

                let aid = agent_id.load();
                for ev in ocsf::map_worker_output(&aid, &out) {
                    emit(ev);
                }

                pkts_since_housekeep += 1;
                if pkts_since_housekeep >= 256 {
                    pkts_since_housekeep = 0;
                    let delta = source.poll_stats_delta();
                    if delta.packets > 0 || delta.drops > 0 || delta.freeze_q_cnt > 0 {
                        health.add_kernel_stats(delta.packets, delta.drops, delta.freeze_q_cnt);
                    }
                    run_worker_housekeeping(
                        0,
                        &mut worker,
                        &mut cur_gen,
                        last_ts_ns,
                        &mut snapshot_seq,
                        agent_id,
                        policy_mgr,
                        forensics,
                        health,
                        &mut emit,
                    );
                }
            }
            PacketPoll::Timeout => {
                // Quiet-link periodic housekeeping (`R-L4-C16`): poll kernel stats,
                // hot-swap policy, flush expired sessions/carves, and drain assets.
                let delta = source.poll_stats_delta();
                if delta.packets > 0 || delta.drops > 0 || delta.freeze_q_cnt > 0 {
                    health.add_kernel_stats(delta.packets, delta.drops, delta.freeze_q_cnt);
                }
                let wall_ns = u64::try_from(now_unix_ns().max(0)).unwrap_or(0);
                let tick_ns = last_ts_ns.max(wall_ns);
                run_worker_housekeeping(
                    0,
                    &mut worker,
                    &mut cur_gen,
                    tick_ns,
                    &mut snapshot_seq,
                    agent_id,
                    policy_mgr,
                    forensics,
                    health,
                    &mut emit,
                );
            }
            PacketPoll::Eof => break,
        }
    }

    // Drain final kernel drop counters.
    let delta = source.poll_stats_delta();
    if delta.packets > 0 || delta.drops > 0 || delta.freeze_q_cnt > 0 {
        health.add_kernel_stats(delta.packets, delta.drops, delta.freeze_q_cnt);
    }

    if flush_on_eof {
        // Advance virtual clock far past idle/pair timeouts so all pending flows,
        // HTTP PairTimeouts, and active carves finalize cleanly.
        let flush_ts = last_ts_ns.saturating_add(600_000_000_000);
        run_worker_housekeeping(
            0,
            &mut worker,
            &mut cur_gen,
            flush_ts,
            &mut snapshot_seq,
            agent_id,
            policy_mgr,
            forensics,
            health,
            &mut emit,
        );
    }

    let stats = worker.stats();
    health.update_worker_stats(0, stats);
    Ok(stats)
}

enum WorkerMsg {
    Packet(CapturedPacket),
    IdleTick {
        now_ns: u64,
    },
    FlushAndStop {
        flush_on_eof: bool,
        flush_ts_ns: u64,
    },
}

/// Multi-worker deterministic sharded dispatcher (`R-L4-C04`) routing packets
/// from a single capture reader thread across `N` bounded worker channels via
/// [`symmetric_inner_flow_shard`] so all IP fragments and bidirectional plain /
/// tunneled flows (VXLAN/Geneve/GRE/VLAN) always land on the exact same
/// [`NetSecWorker`].
pub struct MultiWorkerDispatcher {
    senders: Vec<SyncSender<WorkerMsg>>,
    handles: Vec<std::thread::JoinHandle<WorkerStats>>,
}

impl MultiWorkerDispatcher {
    /// Spawns `num_workers` dedicated `NetSecWorker` threads wired to bounded
    /// channels, dynamic `agent_id`, lock-free `PolicyManager`, forensics, and
    /// per-worker `SensorHealth` slots.
    pub fn spawn(
        num_workers: usize,
        agent_id: Arc<ArcSwap<String>>,
        policy_mgr: Arc<PolicyManager>,
        forensics: Option<Arc<ForensicsManager>>,
        health: Arc<SensorHealth>,
        emit: Arc<dyn Fn(AgentEvent) + Send + Sync>,
    ) -> io::Result<Self> {
        let count = num_workers.max(1);
        health.init_workers(count);

        let mut senders = Vec::with_capacity(count);
        let mut handles = Vec::with_capacity(count);

        for wid in 0..count {
            let (tx, rx) = mpsc::sync_channel::<WorkerMsg>(WORKER_CHANNEL_CAPACITY);
            let aid = Arc::clone(&agent_id);
            let pm = Arc::clone(&policy_mgr);
            let fm = forensics.clone();
            let h = Arc::clone(&health);
            let emit_fn = Arc::clone(&emit);

            let handle = std::thread::Builder::new()
                .name(format!("ndr-worker-{wid}"))
                .spawn(move || {
                    let mut cur_gen = pm.generation();
                    let mut worker = NetSecWorker::new(pm.load());
                    let mut snapshot_seq = 0u64;
                    let mut last_ts_ns = 0u64;
                    let mut pkts_since_housekeep = 0u64;
                    let mut emit_closure = |ev: AgentEvent| (emit_fn)(ev);

                    while let Ok(msg) = rx.recv() {
                        match msg {
                            WorkerMsg::Packet(pkt) => {
                                let latest_gen = pm.generation();
                                if latest_gen != cur_gen {
                                    worker.swap_policy(pm.load());
                                    cur_gen = latest_gen;
                                }

                                last_ts_ns = last_ts_ns.max(pkt.ts_ns);
                                let out = worker.process_packet_with_meta(
                                    pkt.ts_ns,
                                    pkt.link_type,
                                    &pkt.data,
                                    pkt.meta,
                                );

                                if let Some(ref f) = fm {
                                    record_worker_output_forensics(f, &out, Some(&pkt));
                                }

                                let current_aid = aid.load();
                                for ev in ocsf::map_worker_output(&current_aid, &out) {
                                    emit_closure(ev);
                                }

                                pkts_since_housekeep += 1;
                                if pkts_since_housekeep >= 256 {
                                    pkts_since_housekeep = 0;
                                    run_worker_housekeeping(
                                        wid,
                                        &mut worker,
                                        &mut cur_gen,
                                        last_ts_ns,
                                        &mut snapshot_seq,
                                        &aid,
                                        &pm,
                                        fm.as_deref(),
                                        &h,
                                        &mut emit_closure,
                                    );
                                }
                            }
                            WorkerMsg::IdleTick { now_ns } => {
                                let tick_ns = last_ts_ns.max(now_ns);
                                run_worker_housekeeping(
                                    wid,
                                    &mut worker,
                                    &mut cur_gen,
                                    tick_ns,
                                    &mut snapshot_seq,
                                    &aid,
                                    &pm,
                                    fm.as_deref(),
                                    &h,
                                    &mut emit_closure,
                                );
                            }
                            WorkerMsg::FlushAndStop {
                                flush_on_eof,
                                flush_ts_ns,
                            } => {
                                if flush_on_eof {
                                    let flush_ts =
                                        last_ts_ns.max(flush_ts_ns).saturating_add(600_000_000_000);
                                    run_worker_housekeeping(
                                        wid,
                                        &mut worker,
                                        &mut cur_gen,
                                        flush_ts,
                                        &mut snapshot_seq,
                                        &aid,
                                        &pm,
                                        fm.as_deref(),
                                        &h,
                                        &mut emit_closure,
                                    );
                                }
                                break;
                            }
                        }
                    }

                    let stats = worker.stats();
                    h.update_worker_stats(wid, stats);
                    stats
                })?;

            senders.push(tx);
            handles.push(handle);
        }

        Ok(Self { senders, handles })
    }

    pub fn shard_count(&self) -> usize {
        self.senders.len()
    }

    /// Routes `pkt` to its deterministic symmetric inner-flow worker shard.
    pub fn dispatch(&self, pkt: CapturedPacket) -> Result<usize, CapturedPacket> {
        let shard =
            symmetric_inner_flow_shard(pkt.link_type, &pkt.data, pkt.meta, self.senders.len());
        match self.senders[shard].send(WorkerMsg::Packet(pkt)) {
            Ok(()) => Ok(shard),
            Err(mpsc::SendError(WorkerMsg::Packet(p))) => Err(p),
            Err(_) => unreachable!("only Packet sent here"),
        }
    }

    /// Broadcasts a non-blocking periodic idle housekeeping tick to all workers.
    pub fn broadcast_idle_tick(&self, now_ns: u64) {
        for tx in &self.senders {
            let _ = tx.try_send(WorkerMsg::IdleTick { now_ns });
        }
    }

    /// Gracefully flushes and joins every worker thread, returning exact summed [`WorkerStats`].
    pub fn finish(self, flush_on_eof: bool, flush_ts_ns: u64) -> WorkerStats {
        for tx in &self.senders {
            let _ = tx.send(WorkerMsg::FlushAndStop {
                flush_on_eof,
                flush_ts_ns,
            });
        }
        drop(self.senders);

        let mut results = Vec::with_capacity(self.handles.len());
        for h in self.handles {
            if let Ok(stats) = h.join() {
                results.push(stats);
            }
        }
        sum_worker_stats(results)
    }
}

/// Runs a single capture reader against `source`, dispatching packets across
/// `workers` bounded worker channels via [`MultiWorkerDispatcher`] +
/// [`symmetric_inner_flow_shard`] (`R-L4-C04`).
#[allow(clippy::too_many_arguments)]
pub fn process_packet_source_multi_worker<S>(
    source: &mut S,
    workers: usize,
    agent_id: Arc<ArcSwap<String>>,
    policy_mgr: Arc<PolicyManager>,
    forensics: Option<Arc<ForensicsManager>>,
    health: Arc<SensorHealth>,
    flush_on_eof: bool,
    emit: Arc<dyn Fn(AgentEvent) + Send + Sync>,
) -> io::Result<WorkerStats>
where
    S: PacketSource + ?Sized,
{
    if workers <= 1 {
        let emit_fn = emit;
        return process_packet_source(
            source,
            &agent_id,
            &policy_mgr,
            forensics.as_deref(),
            &health,
            flush_on_eof,
            move |ev| (emit_fn)(ev),
        );
    }

    health.set_capture_backend(source.backend_name());
    let dispatcher = MultiWorkerDispatcher::spawn(
        workers,
        agent_id,
        policy_mgr,
        forensics,
        Arc::clone(&health),
        emit,
    )?;

    let mut last_ts_ns = 0u64;
    let mut pkts_since_stats = 0u64;
    let mut read_err: Option<io::Error> = None;

    loop {
        match source.next_packet() {
            Ok(PacketPoll::Packet(pkt)) => {
                last_ts_ns = last_ts_ns.max(pkt.ts_ns);
                if dispatcher.dispatch(pkt).is_err() {
                    break;
                }
                pkts_since_stats += 1;
                if pkts_since_stats >= 256 {
                    pkts_since_stats = 0;
                    let delta = source.poll_stats_delta();
                    if delta.packets > 0 || delta.drops > 0 || delta.freeze_q_cnt > 0 {
                        health.add_kernel_stats(delta.packets, delta.drops, delta.freeze_q_cnt);
                    }
                }
            }
            Ok(PacketPoll::Timeout) => {
                let delta = source.poll_stats_delta();
                if delta.packets > 0 || delta.drops > 0 || delta.freeze_q_cnt > 0 {
                    health.add_kernel_stats(delta.packets, delta.drops, delta.freeze_q_cnt);
                }
                let wall_ns = u64::try_from(now_unix_ns().max(0)).unwrap_or(0);
                dispatcher.broadcast_idle_tick(last_ts_ns.max(wall_ns));
            }
            Ok(PacketPoll::Eof) => break,
            Err(e) => {
                read_err = Some(e);
                break;
            }
        }
    }

    let delta = source.poll_stats_delta();
    if delta.packets > 0 || delta.drops > 0 || delta.freeze_q_cnt > 0 {
        health.add_kernel_stats(delta.packets, delta.drops, delta.freeze_q_cnt);
    }

    let stats = dispatcher.finish(flush_on_eof, last_ts_ns);
    if let Some(err) = read_err {
        return Err(err);
    }
    Ok(stats)
}

/// Offline replay entrypoint used by `xdr-ndr-sensor replay --pcap ...` and E2E tests.
pub fn replay_pcap_file(
    pcap_path: &Path,
    policy_path: Option<&Path>,
    out_jsonl_path: Option<&Path>,
    community_id_seed: u16,
    forensics: Option<&ForensicsManager>,
) -> Result<ReplaySummary, String> {
    let policy = if let Some(p_path) = policy_path {
        let raw = fs::read_to_string(p_path)
            .map_err(|e| format!("failed reading policy {}: {e}", p_path.display()))?;
        let mut p = NetSecPolicy::from_json_strict(&raw)
            .map_err(|e| format!("invalid NetSecPolicy {}: {e}", p_path.display()))?;
        p.community_id_seed = p.effective_community_id_seed(community_id_seed);
        p
    } else {
        default_baseline_policy(community_id_seed)
    };

    let compiled = CompiledNetSecPolicy::compile(policy)
        .map_err(|e| format!("failed compiling policy: {e}"))?;
    let mut reader = PcapReader::open_path(pcap_path)
        .map_err(|e| format!("failed opening capture {}: {e}", pcap_path.display()))?;

    let health = SensorHealth::new();
    health.set_capture_backend(reader.backend_name());
    let agent_id = format!("replay-{}", uuid::Uuid::new_v4());
    let meta = build_resource_meta(&agent_id, "replay");

    let mut worker = NetSecWorker::new(Arc::new(compiled));
    let mut events = Vec::new();
    let mut findings = 0usize;
    let mut carved_files = 0usize;
    let mut last_ts_ns = 0u64;

    while let Some(pkt) = reader
        .read_next()
        .map_err(|e| format!("failed reading packet from {}: {e}", pcap_path.display()))?
    {
        last_ts_ns = last_ts_ns.max(pkt.ts_ns);
        let out = worker.process_packet_with_meta(pkt.ts_ns, pkt.link_type, &pkt.data, pkt.meta);
        findings += out.findings.len();
        carved_files += out.extracted_files.len();

        if let Some(f) = forensics {
            record_worker_output_forensics(f, &out, Some(&pkt));
        }
        events.extend(ocsf::map_worker_output(&agent_id, &out));
    }

    let expired = worker.flush_expired(last_ts_ns.saturating_add(600_000_000_000));
    findings += expired.findings.len();
    carved_files += expired.extracted_files.len();
    if let Some(f) = forensics {
        record_worker_output_forensics(f, &expired, None);
    }
    events.extend(ocsf::map_worker_output(&agent_id, &expired));

    let claims = worker.drain_asset_claims();
    let asset_claims = claims.len();
    if let Some(snap_ev) = ocsf::map_asset_claims_snapshot(&agent_id, 1, &claims) {
        events.push(snap_ev);
    }

    if let Some(out_path) = out_jsonl_path {
        write_events_jsonl(out_path, &meta, &events)?;
    }

    let stats = worker.stats();
    Ok(ReplaySummary {
        packets: stats.packets_processed,
        findings,
        carved_files,
        asset_claims,
        worker_stats: stats,
        events,
    })
}

fn write_events_jsonl(
    path: &Path,
    meta: &ResourceMeta,
    events: &[AgentEvent],
) -> Result<(), String> {
    if path == Path::new("-") || path == Path::new("stdout") {
        let mut out = io::stdout().lock();
        for ev in events {
            let line = event_to_ocsf_jsonl(meta, ev);
            writeln!(out, "{line}").map_err(|e| format!("stdout write failed: {e}"))?;
        }
        out.flush()
            .map_err(|e| format!("stdout flush failed: {e}"))?;
        return Ok(());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating output dir {}: {e}", parent.display()))?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("failed opening JSONL output {}: {e}", path.display()))?;
    for ev in events {
        let line = event_to_ocsf_jsonl(meta, ev);
        writeln!(f, "{line}").map_err(|e| format!("JSONL write failed: {e}"))?;
    }
    f.flush().map_err(|e| format!("JSONL flush failed: {e}"))?;
    f.sync_data()
        .map_err(|e| format!("JSONL sync failed: {e}"))?;
    Ok(())
}

/// Runs the full passive NDR sensor daemon (three-mode data & control plane,
/// boot-time policy verification, keepalive/self-audit, and optional live
/// `AF_PACKET TPACKET_V3` or `--pcap-loop` capture).
pub async fn run_daemon(cfg: SensorConfig, pcap_loop_path: Option<PathBuf>) -> Result<(), String> {
    validate_control_config(&cfg)?;

    let health = SensorHealth::new();
    health.set_topology(
        cfg.upstream_mode.as_str(),
        cfg.control_mode.as_str(),
        cfg.data_sink.as_str(),
    );

    let queue = SpoolQueue::open(&cfg.spool_dir, cfg.spool_max_bytes, Arc::clone(&health))
        .map_err(|e| format!("failed opening spool {}: {e}", cfg.spool_dir.display()))?;

    let trust_state = load_and_bootstrap_trust_state(&queue)?;
    health.set_trust_posture(trust_state.command_key_epoch(), trust_state.root_version());

    let cached_agent_id = match cfg.control_mode {
        ControlMode::Static => load_or_create_static_agent_id(&queue)
            .map_err(|e| format!("failed initializing static agent_id: {e}"))?,
        ControlMode::Grpc | ControlMode::HttpsJson => queue
            .with_spool(|s| s.session())
            .ok()
            .flatten()
            .map(|s| s.agent_id)
            .unwrap_or_else(|| "unregistered".to_string()),
    };
    let shared_agent_id = Arc::new(ArcSwap::from_pointee(cached_agent_id.clone()));

    let policy_mgr = PolicyManager::new(cfg.policy_dsse_path.clone(), cfg.community_id_seed)?;
    let tamper_alert = policy_mgr.restore_on_boot(
        &trust_state,
        (cached_agent_id != "unregistered").then_some(cached_agent_id.as_str()),
        cfg.control_mode,
        cfg.static_policy_path.as_deref(),
        &health,
    );

    let pcap_ring = PcapRing::open(
        &cfg.pcap_dir,
        cfg.pcap_max_bytes,
        cfg.pcap_per_flow_max_bytes,
    )
    .map_err(|e| format!("failed opening PCAP ring {}: {e}", cfg.pcap_dir.display()))?;
    let carved_vault =
        CarvedVault::open(&cfg.extracted_dir, cfg.extracted_max_bytes).map_err(|e| {
            format!(
                "failed opening carved vault {}: {e}",
                cfg.extracted_dir.display()
            )
        })?;
    let forensics = ForensicsManager::new(
        pcap_ring,
        carved_vault,
        cfg.staging_dir.clone(),
        UploadSecurityPolicy::from_config(cfg.allow_insecure_artifact_http),
    )
    .map_err(|e| format!("failed initializing forensics manager: {e}"))?;

    let (ev_tx, ev_rx) = xdr_spool::priority::channel();
    if let Some(alert) = tamper_alert {
        enqueue_internal_event(&ev_tx, alert, &health);
    }

    let meta = build_resource_meta(&cached_agent_id, cfg.upstream_mode.as_str());
    let exporter = DataExporter::from_config(
        cfg.data_sink,
        meta,
        cfg.otlp_endpoint.as_deref(),
        cfg.jsonl_path.as_deref(),
    )
    .map_err(|e| format!("failed initializing data exporter: {e}"))?
    .with_shared_agent_id(Arc::clone(&shared_agent_id));

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let (export_stop_tx, export_stop_rx) = tokio::sync::watch::channel(false);
    let stop_flag = Arc::new(AtomicBool::new(false));

    let spool_task = tokio::spawn(collect_to_spool(queue.clone(), ev_rx, stop_rx.clone()));
    let export_task = tokio::spawn(run_export_loop(queue.clone(), exporter, export_stop_rx));
    let keepalive_task = tokio::spawn(run_keepalive_and_audit_loop(
        Arc::clone(&shared_agent_id),
        cfg.keepalive_interval_secs,
        cfg.self_audit_interval_secs,
        Arc::clone(&health),
        ev_tx.clone(),
        stop_rx.clone(),
    ));

    let trust_arc = Arc::new(Mutex::new(trust_state));
    let control_task = match cfg.control_mode {
        ControlMode::Grpc => {
            let ctx = ControlLoopContext {
                endpoint: cfg.control_endpoint.clone().expect("validated above"),
                agent_id: Arc::clone(&shared_agent_id),
                queue: queue.clone(),
                trust: Arc::clone(&trust_arc),
                policy_mgr: Arc::clone(&policy_mgr),
                forensics: Arc::clone(&forensics),
                health: Arc::clone(&health),
                keepalive_interval_secs: cfg.keepalive_interval_secs,
            };
            Some(tokio::spawn(run_grpc_control_loop(ctx, stop_rx.clone())))
        }
        ControlMode::HttpsJson => {
            let ctx = ControlLoopContext {
                endpoint: cfg.control_endpoint.clone().expect("validated above"),
                agent_id: Arc::clone(&shared_agent_id),
                queue: queue.clone(),
                trust: Arc::clone(&trust_arc),
                policy_mgr: Arc::clone(&policy_mgr),
                forensics: Arc::clone(&forensics),
                health: Arc::clone(&health),
                keepalive_interval_secs: cfg.keepalive_interval_secs,
            };
            Some(tokio::spawn(run_https_json_control_loop(
                ctx,
                stop_rx.clone(),
            )))
        }
        ControlMode::Static => None,
    };

    // Spawn passive capture reader & worker thread(s).
    let capture_handles = spawn_capture_threads(
        &cfg,
        pcap_loop_path,
        Arc::clone(&shared_agent_id),
        Arc::clone(&policy_mgr),
        Arc::clone(&forensics),
        Arc::clone(&health),
        ev_tx.clone(),
        Arc::clone(&stop_flag),
    )?;

    // Wait for Ctrl-C / shutdown signal.
    let _ = tokio::signal::ctrl_c().await;
    stop_flag.store(true, Ordering::Release);

    // 1. Stop capture readers/workers so no more network events are produced.
    for h in capture_handles {
        let _ = h.join();
    }
    // 2. Signal keepalive, control loops, and spool writer (waking any full-spool backoff).
    let _ = stop_tx.send(true);
    drop(ev_tx);
    let _ = keepalive_task.await;
    if let Some(ct) = control_task {
        let _ = ct.await;
    }
    // 3. Shut down `spool_task` cleanly BEFORE stopping `export_task` (`R-L4-C16`).
    let _ = spool_task.await;
    let _ = export_stop_tx.send(true);
    let _ = export_task.await;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn spawn_capture_threads(
    cfg: &SensorConfig,
    pcap_loop_path: Option<PathBuf>,
    agent_id: Arc<ArcSwap<String>>,
    policy_mgr: Arc<PolicyManager>,
    forensics: Arc<ForensicsManager>,
    health: Arc<SensorHealth>,
    ev_tx: PrioritySender,
    stop: Arc<AtomicBool>,
) -> Result<Vec<std::thread::JoinHandle<()>>, String> {
    let workers = cfg.workers.max(1);

    if let Some(path) = pcap_loop_path {
        health.set_capture_backend("pcap-loop");
        let handle = std::thread::Builder::new()
            .name("ndr-pcap-loop".into())
            .spawn(move || {
                let emit: Arc<dyn Fn(AgentEvent) + Send + Sync> = {
                    let tx = ev_tx.clone();
                    let h = Arc::clone(&health);
                    Arc::new(move |ev| enqueue_event(&tx, ev, &h))
                };
                while !stop.load(Ordering::Relaxed) {
                    match PcapReader::open_path(&path) {
                        Ok(mut reader) => {
                            let _ = process_packet_source_multi_worker(
                                &mut reader,
                                workers,
                                Arc::clone(&agent_id),
                                Arc::clone(&policy_mgr),
                                Some(Arc::clone(&forensics)),
                                Arc::clone(&health),
                                true,
                                Arc::clone(&emit),
                            );
                        }
                        Err(e) => {
                            eprintln!("xdr-ndr-sensor pcap-loop open failed: {e}");
                            std::thread::sleep(Duration::from_secs(2));
                        }
                    }
                    if !stop.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
            })
            .map_err(|e| format!("failed spawning pcap-loop thread: {e}"))?;
        return Ok(vec![handle]);
    }

    if let Some(ref iface) = cfg.iface {
        #[cfg(target_os = "linux")]
        {
            use crate::capture::linux_afpacket::{AfPacketConfig, AfPacketSource};
            // R-L4-C04: NEVER open N > 1 independent `AF_PACKET` sockets with
            // `PACKET_FANOUT_HASH` (kernel hash without defrag splits IP fragments
            // and random-outer-port VXLAN/Geneve/GRE flows across sockets!).
            // Always open ONE `AfPacketSource` (`fanout_group = None`) and fan out
            // in userspace via `MultiWorkerDispatcher` + `symmetric_inner_flow_shard`.
            let mut af_cfg = AfPacketConfig::new(iface.clone());
            af_cfg.promisc = cfg.promisc;
            af_cfg.fanout_mode = cfg.fanout_mode;
            af_cfg.fanout_group = None;

            let mut src = AfPacketSource::open(&af_cfg, Arc::clone(&stop))
                .map_err(|e| format!("failed opening AF_PACKET on {iface:?}: {e}"))?;
            let emit: Arc<dyn Fn(AgentEvent) + Send + Sync> = {
                let tx = ev_tx;
                let h = Arc::clone(&health);
                Arc::new(move |ev| enqueue_event(&tx, ev, &h))
            };
            let handle = std::thread::Builder::new()
                .name("ndr-rx-reader".into())
                .spawn(move || {
                    let _ = process_packet_source_multi_worker(
                        &mut src,
                        workers,
                        agent_id,
                        policy_mgr,
                        Some(forensics),
                        health,
                        false,
                        emit,
                    );
                })
                .map_err(|e| format!("failed spawning AF_PACKET reader thread: {e}"))?;
            return Ok(vec![handle]);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = iface;
            return Err(
                "live AF_PACKET TPACKET_V3 interface capture is only supported on Linux; use `replay --pcap` or `--pcap-loop` on this platform"
                    .into(),
            );
        }
    }

    health.set_capture_backend("idle-standby");
    Ok(Vec::new())
}
