//! Checksummed, length-prefixed, 2-segment rotating Write-Ahead Log (`CausalEdgeStore`)
//! for deterministic causal graph edges.
//!
//! On-disk record framing:
//! ```text
//! [magic: 4 bytes "XDRE"][payload_len: u32 LE][sha256_prefix: 8 bytes][json_payload: N bytes]
//! ```
//! Survives mid-write crashes / truncated tail records on reload by stopping cleanly at
//! the last valid checksummed record while retaining all prior edges.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xdr_proto::dsse::encode_hex;

use crate::conduits::tls_util::ensure_private_dir;

const RECORD_MAGIC: &[u8; 4] = b"XDRE";
const HEADER_LEN: usize = 4 + 4 + 8;
const MAX_RECORD_BYTES: usize = 256 * 1024;
const SEG_A: &str = "edges.wal.0";
const SEG_B: &str = "edges.wal.1";
/// Default global in-memory causal edge cap.
pub const DEFAULT_MAX_IN_MEMORY_EDGES: usize = 65_536;
/// Default per-agent in-memory causal edge cap.
pub const DEFAULT_MAX_EDGES_PER_AGENT: usize = 4_096;
/// Default in-memory causal edge TTL (24 hours).
pub const DEFAULT_EDGE_TTL_NS: i64 = 24 * 3600 * 1_000_000_000;

/// Causal relationship category between two graph entities.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    /// Single-host parent -> child process spawn (`parent_process_guid` -> `process_guid`).
    Spawned,
    /// Cross-host direct network connect (`process:A` -> `process:B`).
    RemoteConnect,
    /// Cross-host post-NAT connect stitched via `xdr.nat_community_id`.
    NatRemoteConnect,
    /// Cross-host login session stitched to remote source (`3002` / `session_uid`).
    RemoteLogin,
    /// Passive NDR sensor corroborated a host network flow on the same `community_id`.
    NdrWitnessedFlow,
    /// Application RASP request stitched via `trace_id`.
    AppRequestHandled,
}

/// Deterministic confidence tier for a stitched causal edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeConfidence {
    /// Unique exact match within calibrated window (`|Δt_cal| <= 15s`).
    Exact,
    /// Ambiguous multi-candidate match (e.g. two competing processes within `<= 1s`); explicitly degraded.
    LateralInferred,
    /// Matched via exact `community_id` fallback window while producer had `timestamp_anomaly`.
    TimestampAnomalyFallback,
}

/// Immutable, idempotently identified causal edge persisted to the rotating WAL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalEdge {
    /// Deterministic SHA-256 hex key deduplicating identical causal edges.
    pub edge_id: String,
    pub kind: EdgeKind,
    pub confidence: EdgeConfidence,
    pub src_entity: String,
    pub dst_entity: String,
    pub src_agent_id: String,
    pub dst_agent_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub community_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_uid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub trace_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ndr_sensor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ndr_evidence: Option<String>,
    pub observed_ts_ns: i64,
    #[serde(default)]
    pub retroactive: bool,
}

impl CausalEdge {
    /// Computes deterministic idempotency SHA-256 key from canonical edge coordinates.
    pub fn compute_id(
        kind: EdgeKind,
        src_entity: &str,
        dst_entity: &str,
        community_id: &str,
        session_uid: &str,
        trace_id: &str,
    ) -> String {
        let mut h = Sha256::new();
        h.update(format!("{kind:?}").as_bytes());
        h.update(b"|");
        h.update(src_entity.as_bytes());
        h.update(b"|");
        h.update(dst_entity.as_bytes());
        h.update(b"|");
        h.update(community_id.as_bytes());
        h.update(b"|");
        h.update(session_uid.as_bytes());
        h.update(b"|");
        h.update(trace_id.as_bytes());
        encode_hex(&h.finalize())
    }
}

struct ScannedSegment {
    seg_idx: u8,
    path: PathBuf,
    mtime: Option<std::time::SystemTime>,
    max_observed_ts_ns: i64,
    valid_bytes: u64,
    had_truncation: bool,
    edges: Vec<CausalEdge>,
}

/// Rotating 2-segment WAL + bounded in-memory indexed `CausalEdgeStore`.
pub struct CausalEdgeStore {
    dir: PathBuf,
    max_segment_bytes: u64,
    max_edges: usize,
    max_edges_per_agent: usize,
    edge_ttl_ns: i64,
    active_seg: u8,
    active_bytes: u64,
    active_file: Option<File>,
    edges: BTreeMap<String, CausalEdge>,
    edges_by_agent: HashMap<String, VecDeque<String>>,
    outgoing: BTreeMap<String, HashSet<String>>,
    incoming: BTreeMap<String, HashSet<String>>,
    by_community_id: BTreeMap<String, HashSet<String>>,
    by_session_uid: BTreeMap<String, HashSet<String>>,
    by_trace_id: BTreeMap<String, HashSet<String>>,
    /// O(1) index: `dst_agent_id -> (src_agent_id -> active remote edge count)`.
    incoming_remote_src_agents: HashMap<String, HashMap<String, usize>>,
    truncated_tail_recoveries: u64,
}

impl CausalEdgeStore {
    /// Opens or initializes the rotating 2-segment WAL in `dir` with default in-memory bounds,
    /// replaying valid records and tolerating truncated/corrupted tail records without failing startup.
    pub fn open(dir: &Path, max_segment_bytes: u64) -> io::Result<Self> {
        Self::open_with_caps(
            dir,
            max_segment_bytes,
            DEFAULT_MAX_IN_MEMORY_EDGES,
            DEFAULT_MAX_EDGES_PER_AGENT,
        )
    }

    /// Opens or initializes the rotating 2-segment WAL with explicit global and per-agent edge caps.
    pub fn open_with_caps(
        dir: &Path,
        max_segment_bytes: u64,
        max_edges: usize,
        max_edges_per_agent: usize,
    ) -> io::Result<Self> {
        ensure_private_dir(dir)?;
        let max_segment_bytes = max_segment_bytes.max(4096);
        let max_edges = max_edges.max(1);
        let max_edges_per_agent = max_edges_per_agent.max(1).min(max_edges);
        let mut store = Self {
            dir: dir.to_path_buf(),
            max_segment_bytes,
            max_edges,
            max_edges_per_agent,
            edge_ttl_ns: DEFAULT_EDGE_TTL_NS,
            active_seg: 0,
            active_bytes: 0,
            active_file: None,
            edges: BTreeMap::new(),
            edges_by_agent: HashMap::new(),
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            by_community_id: BTreeMap::new(),
            by_session_uid: BTreeMap::new(),
            by_trace_id: BTreeMap::new(),
            incoming_remote_src_agents: HashMap::new(),
            truncated_tail_recoveries: 0,
        };

        let p0 = dir.join(SEG_A);
        let p1 = dir.join(SEG_B);
        let mut scanned: Vec<ScannedSegment> = Vec::new();
        for (seg_idx, path) in [(0u8, p0), (1u8, p1)] {
            if let Ok(meta) = fs::metadata(&path) {
                let mtime = meta.modified().ok();
                scanned.push(Self::scan_segment(seg_idx, path, mtime)?);
            }
        }

        // Replay older segment first, then newer segment so active segment is always the newest.
        // REV-L05: Break equal-mtime ties deterministically using max `observed_ts_ns`, then segment order!
        scanned.sort_by(|a, b| {
            let mtime_cmp = match (a.mtime, b.mtime) {
                (Some(ta), Some(tb)) => ta.cmp(&tb),
                _ => std::cmp::Ordering::Equal,
            };
            mtime_cmp
                .then_with(|| a.max_observed_ts_ns.cmp(&b.max_observed_ts_ns))
                .then_with(|| a.seg_idx.cmp(&b.seg_idx))
        });

        for seg in scanned {
            if seg.had_truncation {
                store.truncated_tail_recoveries += 1;
                if let Ok(f) = OpenOptions::new().write(true).open(&seg.path) {
                    let _ = f.set_len(seg.valid_bytes);
                    let _ = f.sync_all();
                }
            }
            for edge in seg.edges {
                store.index_in_memory(edge);
            }
            store.active_seg = seg.seg_idx;
            store.active_bytes = seg.valid_bytes;
        }
        store.ensure_active_file()?;
        Ok(store)
    }

    fn open_segment_append(path: &Path) -> io::Result<File> {
        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(path)
    }

    fn ensure_active_file(&mut self) -> io::Result<&mut File> {
        if self.active_file.is_none() {
            let path = self.segment_path(self.active_seg);
            self.active_file = Some(Self::open_segment_append(&path)?);
        }
        Ok(self.active_file.as_mut().expect("active WAL file open"))
    }

    fn segment_path(&self, seg: u8) -> PathBuf {
        self.dir.join(if seg == 0 { SEG_A } else { SEG_B })
    }

    fn scan_segment(
        seg_idx: u8,
        path: PathBuf,
        mtime: Option<std::time::SystemTime>,
    ) -> io::Result<ScannedSegment> {
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(ScannedSegment {
                    seg_idx,
                    path,
                    mtime,
                    max_observed_ts_ns: i64::MIN,
                    valid_bytes: 0,
                    had_truncation: false,
                    edges: Vec::new(),
                });
            }
            Err(e) => return Err(e),
        };
        let mut raw = Vec::new();
        file.read_to_end(&mut raw)?;

        let mut offset = 0usize;
        let mut had_truncation = false;
        let mut edges = Vec::new();
        let mut max_observed_ts_ns = i64::MIN;

        while offset < raw.len() {
            if raw.len() - offset < HEADER_LEN {
                had_truncation = true;
                break;
            }
            if &raw[offset..offset + 4] != RECORD_MAGIC {
                had_truncation = true;
                break;
            }
            let len = u32::from_le_bytes(raw[offset + 4..offset + 8].try_into().unwrap()) as usize;
            if len == 0 || len > MAX_RECORD_BYTES || raw.len() - offset < HEADER_LEN + len {
                had_truncation = true;
                break;
            }
            let expected_hash = &raw[offset + 8..offset + 16];
            let payload = &raw[offset + HEADER_LEN..offset + HEADER_LEN + len];
            let actual_hash = Sha256::digest(payload);
            if &actual_hash[..8] != expected_hash {
                had_truncation = true;
                break;
            }
            match serde_json::from_slice::<CausalEdge>(payload) {
                Ok(edge) => {
                    max_observed_ts_ns = max_observed_ts_ns.max(edge.observed_ts_ns);
                    edges.push(edge);
                    offset += HEADER_LEN + len;
                }
                Err(_) => {
                    had_truncation = true;
                    break;
                }
            }
        }

        Ok(ScannedSegment {
            seg_idx,
            path,
            mtime,
            max_observed_ts_ns,
            valid_bytes: offset as u64,
            had_truncation,
            edges,
        })
    }

    /// Inserts an edge idempotently. Returns `Ok(true)` if newly added or enriched (e.g. NDR witness added).
    pub fn insert(&mut self, edge: CausalEdge) -> io::Result<bool> {
        if let Some(existing) = self.edges.get(&edge.edge_id) {
            // Allow enriching an existing edge with NDR witness evidence if previously absent.
            let enriches_ndr = existing.ndr_sensor_id.is_none() && edge.ndr_sensor_id.is_some();
            if !enriches_ndr {
                return Ok(false);
            }
        }

        let payload = serde_json::to_vec(&edge)
            .map_err(|e| io::Error::other(format!("failed to serialize causal edge: {e}")))?;
        if payload.len() > MAX_RECORD_BYTES {
            return Err(io::Error::other(
                "causal edge record exceeds MAX_RECORD_BYTES",
            ));
        }
        let rec_size = (HEADER_LEN + payload.len()) as u64;

        // Rotate to the other segment if active segment would exceed max_segment_bytes
        if self.active_bytes.saturating_add(rec_size) > self.max_segment_bytes
            && self.active_bytes > 0
        {
            // REV-L05: Ensure completed segment is durably flushed to disk before rotating.
            if let Some(prev_file) = self.active_file.take() {
                prev_file.sync_data()?;
            }
            self.active_seg = 1 - self.active_seg;
            self.active_bytes = 0;
            let next_path = self.segment_path(self.active_seg);
            let _ = fs::remove_file(&next_path);
        }

        let hash = Sha256::digest(&payload);
        let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
        frame.extend_from_slice(RECORD_MAGIC);
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&hash[..8]);
        frame.extend_from_slice(&payload);
        {
            let file = self.ensure_active_file()?;
            file.write_all(&frame)?;
            file.flush()?;
        }
        self.active_bytes = self.active_bytes.saturating_add(rec_size);

        self.index_in_memory(edge);
        Ok(true)
    }

    fn is_remote_kind(kind: EdgeKind) -> bool {
        matches!(
            kind,
            EdgeKind::RemoteConnect | EdgeKind::NatRemoteConnect | EdgeKind::RemoteLogin
        )
    }

    fn index_in_memory(&mut self, edge: CausalEdge) {
        let id = edge.edge_id.clone();
        if let Some(prev) = self.edges.get_mut(&id) {
            // In-place enrichment (e.g. NDR witness added): keep existing indexes intact.
            *prev = edge;
            return;
        }

        // Enforce per-agent cap, TTL pruning, and global heaviest-producer cap BEFORE inserting!
        self.enforce_in_memory_bounds(&edge.src_agent_id, edge.observed_ts_ns);

        self.outgoing
            .entry(edge.src_entity.clone())
            .or_default()
            .insert(id.clone());
        self.incoming
            .entry(edge.dst_entity.clone())
            .or_default()
            .insert(id.clone());
        if !edge.community_id.is_empty() {
            self.by_community_id
                .entry(edge.community_id.clone())
                .or_default()
                .insert(id.clone());
        }
        if !edge.session_uid.is_empty() {
            self.by_session_uid
                .entry(edge.session_uid.clone())
                .or_default()
                .insert(id.clone());
        }
        if !edge.trace_id.is_empty() {
            self.by_trace_id
                .entry(edge.trace_id.clone())
                .or_default()
                .insert(id.clone());
        }
        if Self::is_remote_kind(edge.kind) {
            *self
                .incoming_remote_src_agents
                .entry(edge.dst_agent_id.clone())
                .or_default()
                .entry(edge.src_agent_id.clone())
                .or_insert(0) += 1;
        }
        self.edges_by_agent
            .entry(edge.src_agent_id.clone())
            .or_default()
            .push_back(id.clone());
        self.edges.insert(id, edge);
    }

    fn enforce_in_memory_bounds(&mut self, incoming_src_agent: &str, now_ts_ns: i64) {
        // 1. Per-agent cap first (noisy host evicts its own oldest edges before touching anyone else)
        while self
            .edges_by_agent
            .get(incoming_src_agent)
            .is_some_and(|q| q.len() >= self.max_edges_per_agent)
        {
            if !self.evict_oldest_for_agent(incoming_src_agent) {
                break;
            }
        }

        // 2. If global cap reached, lazily prune TTL-expired edges first
        if self.edges.len() >= self.max_edges && now_ts_ns > 0 {
            let cutoff = now_ts_ns.saturating_sub(self.edge_ttl_ns);
            let expired: Vec<String> = self
                .edges
                .iter()
                .filter(|(_, e)| e.observed_ts_ns > 0 && e.observed_ts_ns < cutoff)
                .map(|(id, _)| id.clone())
                .collect();
            for eid in expired {
                self.remove_edge(&eid);
            }
            // Clean expired IDs lazily from per-agent queues
            self.edges_by_agent.retain(|_, q| {
                q.retain(|id| self.edges.contains_key(id));
                !q.is_empty()
            });
        }

        // 3. Enforce global cap by evicting from the heaviest producer agent first
        while self.edges.len() >= self.max_edges {
            let heaviest = self
                .edges_by_agent
                .iter()
                .filter(|(_, q)| !q.is_empty())
                .max_by_key(|(_, q)| q.len())
                .map(|(a, _)| a.clone());
            let Some(agent) = heaviest else {
                break;
            };
            if !self.evict_oldest_for_agent(&agent) {
                break;
            }
        }
    }

    fn evict_oldest_for_agent(&mut self, agent_id: &str) -> bool {
        loop {
            let next_id = self
                .edges_by_agent
                .get_mut(agent_id)
                .and_then(VecDeque::pop_front);
            if self
                .edges_by_agent
                .get(agent_id)
                .is_some_and(VecDeque::is_empty)
            {
                self.edges_by_agent.remove(agent_id);
            }
            let Some(eid) = next_id else {
                return false;
            };
            if self.remove_edge(&eid) {
                return true;
            }
        }
    }

    fn remove_edge(&mut self, edge_id: &str) -> bool {
        let Some(edge) = self.edges.remove(edge_id) else {
            return false;
        };
        if let Some(set) = self.outgoing.get_mut(&edge.src_entity) {
            set.remove(edge_id);
            if set.is_empty() {
                self.outgoing.remove(&edge.src_entity);
            }
        }
        if let Some(set) = self.incoming.get_mut(&edge.dst_entity) {
            set.remove(edge_id);
            if set.is_empty() {
                self.incoming.remove(&edge.dst_entity);
            }
        }
        if !edge.community_id.is_empty()
            && let Some(set) = self.by_community_id.get_mut(&edge.community_id)
        {
            set.remove(edge_id);
            if set.is_empty() {
                self.by_community_id.remove(&edge.community_id);
            }
        }
        if !edge.session_uid.is_empty()
            && let Some(set) = self.by_session_uid.get_mut(&edge.session_uid)
        {
            set.remove(edge_id);
            if set.is_empty() {
                self.by_session_uid.remove(&edge.session_uid);
            }
        }
        if !edge.trace_id.is_empty()
            && let Some(set) = self.by_trace_id.get_mut(&edge.trace_id)
        {
            set.remove(edge_id);
            if set.is_empty() {
                self.by_trace_id.remove(&edge.trace_id);
            }
        }
        if Self::is_remote_kind(edge.kind)
            && let Some(src_map) = self.incoming_remote_src_agents.get_mut(&edge.dst_agent_id)
        {
            if let Some(cnt) = src_map.get_mut(&edge.src_agent_id) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    src_map.remove(&edge.src_agent_id);
                }
            }
            if src_map.is_empty() {
                self.incoming_remote_src_agents.remove(&edge.dst_agent_id);
            }
        }
        true
    }

    pub fn len(&self) -> usize {
        self.edges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.edges.is_empty()
    }

    pub fn truncated_tail_recoveries(&self) -> u64 {
        self.truncated_tail_recoveries
    }

    pub fn get(&self, edge_id: &str) -> Option<&CausalEdge> {
        self.edges.get(edge_id)
    }

    pub fn all_edges(&self) -> impl Iterator<Item = &CausalEdge> {
        self.edges.values()
    }

    pub fn outgoing_edges(&self, entity: &str) -> Vec<&CausalEdge> {
        self.outgoing
            .get(entity)
            .into_iter()
            .flat_map(|ids| ids.iter().filter_map(|id| self.edges.get(id)))
            .collect()
    }

    pub fn incoming_edges(&self, entity: &str) -> Vec<&CausalEdge> {
        self.incoming
            .get(entity)
            .into_iter()
            .flat_map(|ids| ids.iter().filter_map(|id| self.edges.get(id)))
            .collect()
    }

    pub fn edges_by_community_id(&self, cid: &str) -> Vec<&CausalEdge> {
        self.by_community_id
            .get(cid)
            .into_iter()
            .flat_map(|ids| ids.iter().filter_map(|id| self.edges.get(id)))
            .collect()
    }

    pub fn edges_by_session_uid(&self, session_uid: &str) -> Vec<&CausalEdge> {
        self.by_session_uid
            .get(session_uid)
            .into_iter()
            .flat_map(|ids| ids.iter().filter_map(|id| self.edges.get(id)))
            .collect()
    }

    pub fn edges_by_trace_id(&self, trace_id: &str) -> Vec<&CausalEdge> {
        self.by_trace_id
            .get(trace_id)
            .into_iter()
            .flat_map(|ids| ids.iter().filter_map(|id| self.edges.get(id)))
            .collect()
    }

    /// O(1) lookup of all distinct `src_agent_id`s with an active remote causal edge into `dst_agent_id`.
    pub fn incoming_remote_src_agents(&self, dst_agent_id: &str) -> impl Iterator<Item = &str> {
        self.incoming_remote_src_agents
            .get(dst_agent_id)
            .into_iter()
            .flat_map(|m| m.keys().map(String::as_str))
    }

    /// Checks whether a remote causal edge links `src_entity` -> `dst_entity` (or matching dst session/host).
    pub fn has_remote_edge(&self, src_entity: &str, dst_entity: &str) -> bool {
        self.outgoing_edges(src_entity).iter().any(|e| {
            matches!(
                e.kind,
                EdgeKind::RemoteConnect | EdgeKind::NatRemoteConnect | EdgeKind::RemoteLogin
            ) && e.dst_entity == dst_entity
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_edge(i: usize) -> CausalEdge {
        let src = format!("process:agent-a:p-{i}");
        let dst = format!("process:agent-b:q-{i}");
        let cid = format!("1:cid-{i:024}=");
        let edge_id = CausalEdge::compute_id(EdgeKind::RemoteLogin, &src, &dst, &cid, "sess-1", "");
        CausalEdge {
            edge_id,
            kind: EdgeKind::RemoteLogin,
            confidence: EdgeConfidence::Exact,
            src_entity: src,
            dst_entity: dst,
            src_agent_id: "agent-a".into(),
            dst_agent_id: "agent-b".into(),
            community_id: cid,
            session_uid: "sess-1".into(),
            trace_id: String::new(),
            ndr_sensor_id: None,
            ndr_evidence: None,
            observed_ts_ns: 1_700_000_000_000_000_000 + i as i64,
            retroactive: false,
        }
    }

    #[test]
    fn rotating_wal_deduplicates_and_survives_truncated_tail() {
        let dir = std::env::temp_dir().join(format!("xdr-wal-{}", uuid::Uuid::new_v4()));
        {
            let mut store = CausalEdgeStore::open(&dir, 4096).unwrap();
            for i in 0..30 {
                assert!(store.insert(sample_edge(i)).unwrap());
                // Duplicate insert is idempotent
                assert!(!store.insert(sample_edge(i)).unwrap());
            }
            assert_eq!(store.len(), 30);

            // Corrupt/truncate tail of active segment
            let seg_path = dir.join(if store.active_seg == 0 { SEG_A } else { SEG_B });
            let mut f = OpenOptions::new().append(true).open(&seg_path).unwrap();
            f.write_all(b"XDRE\xff\x00\x00\x00badtail").unwrap();
            f.sync_all().unwrap();
        }

        // Reopen must recover cleanly without losing valid records in active & previous segments
        let reopened = CausalEdgeStore::open(&dir, 4096).unwrap();
        assert!(
            reopened.len() >= 10,
            "expected recovered edges, got {}",
            reopened.len()
        );
        assert_eq!(reopened.truncated_tail_recoveries(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_edge_caps_heaviest_producer_eviction_and_o1_incoming_index() {
        let dir = std::env::temp_dir().join(format!("xdr-wal-cap-{}", uuid::Uuid::new_v4()));
        let mut store = CausalEdgeStore::open_with_caps(&dir, 64 * 1024, 30, 15).unwrap();

        // Victim inserts 2 edges
        for i in 0..2 {
            let src = format!("process:victim:p-{i}");
            let dst = format!("process:target:q-{i}");
            let eid = CausalEdge::compute_id(EdgeKind::RemoteConnect, &src, &dst, "", "", "");
            store
                .insert(CausalEdge {
                    edge_id: eid,
                    kind: EdgeKind::RemoteConnect,
                    confidence: EdgeConfidence::Exact,
                    src_entity: src,
                    dst_entity: dst,
                    src_agent_id: "victim".into(),
                    dst_agent_id: "target".into(),
                    community_id: String::new(),
                    session_uid: String::new(),
                    trace_id: String::new(),
                    ndr_sensor_id: None,
                    ndr_evidence: None,
                    observed_ts_ns: 1_700_000_000_000_000_000 + i as i64,
                    retroactive: false,
                })
                .unwrap();
        }

        // Noisy attacker floods 100 edges -> capped strictly at per_agent_edge_cap (15), victim preserved!
        for i in 0..100 {
            let src = format!("process:noisy:p-{i}");
            let dst = format!("process:dst-{i}:q");
            let eid = CausalEdge::compute_id(EdgeKind::RemoteConnect, &src, &dst, "", "", "");
            store
                .insert(CausalEdge {
                    edge_id: eid,
                    kind: EdgeKind::RemoteConnect,
                    confidence: EdgeConfidence::Exact,
                    src_entity: src,
                    dst_entity: dst,
                    src_agent_id: "noisy".into(),
                    dst_agent_id: format!("dst-{i}"),
                    community_id: String::new(),
                    session_uid: String::new(),
                    trace_id: String::new(),
                    ndr_sensor_id: None,
                    ndr_evidence: None,
                    observed_ts_ns: 1_700_000_000_000_000_100 + i as i64,
                    retroactive: false,
                })
                .unwrap();
        }

        assert!(store.len() <= 17, "got {}", store.len());
        let incoming: Vec<&str> = store.incoming_remote_src_agents("target").collect();
        assert_eq!(incoming, vec!["victim"]);
        // Evicted dst-0 must no longer appear in incoming_remote_src_agents!
        assert_eq!(store.incoming_remote_src_agents("dst-0").count(), 0);
        assert_eq!(store.incoming_remote_src_agents("dst-99").count(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn equal_mtime_tie_break_selects_segment_with_newer_observed_ts_ns() {
        let dir = std::env::temp_dir().join(format!("xdr-wal-mtime-{}", uuid::Uuid::new_v4()));
        // max_segment_bytes is floored at 4096; insert enough edges to rotate 0 -> 1 -> 0 so:
        //   seg 1 (`edges.wal.1`): older observed_ts_ns
        //   seg 0 (`edges.wal.0`): newer observed_ts_ns (higher max_observed_ts_ns)
        let newest_in_seg0_id = {
            let mut store = CausalEdgeStore::open(&dir, 4096).unwrap();
            let mut i = 0usize;
            // Phase 1: fill seg 0 until it rotates to seg 1
            while store.active_seg == 0 {
                store.insert(sample_edge(i)).unwrap();
                i += 1;
            }
            assert_eq!(store.active_seg, 1);
            // Phase 2: fill seg 1 until it rotates back to seg 0
            while store.active_seg == 1 {
                store.insert(sample_edge(i)).unwrap();
                i += 1;
            }
            assert_eq!(store.active_seg, 0);
            // Phase 3: write a distinctively newer edge into seg 0
            let mut e_newer = sample_edge(i);
            e_newer.observed_ts_ns = 1_700_000_999_000_000_000;
            let id = e_newer.edge_id.clone();
            store.insert(e_newer).unwrap();
            assert_eq!(store.active_seg, 0);
            id
        };

        // Force identical mtime on both segment files (simulating coarse FS timestamp granularity).
        let shared_mtime =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        for name in [SEG_A, SEG_B] {
            let f = OpenOptions::new().write(true).open(dir.join(name)).unwrap();
            f.set_modified(shared_mtime).unwrap();
        }

        // Reopen MUST break the equal-mtime tie using max observed_ts_ns -> active_seg == 0!
        let mut reopened = CausalEdgeStore::open(&dir, 4096).unwrap();
        assert_eq!(
            reopened.active_seg, 0,
            "equal-mtime tie-break must pick seg 0 containing the newer observed_ts_ns"
        );

        // Insert edges until seg 0 rotates once to seg 1 (overwriting older seg 1 while
        // PRESERVING seg 0 and `newest_in_seg0_id`!).
        let mut k = 1000usize;
        let mut last_inserted_id = String::new();
        while reopened.active_seg == 0 {
            let mut e = sample_edge(k);
            e.observed_ts_ns = 1_700_001_500_000_000_000 + k as i64;
            last_inserted_id = e.edge_id.clone();
            reopened.insert(e).unwrap();
            k += 1;
        }
        assert_eq!(reopened.active_seg, 1);
        drop(reopened);

        let final_store = CausalEdgeStore::open(&dir, 4096).unwrap();
        assert!(
            final_store.get(&newest_in_seg0_id).is_some(),
            "newer segment 0 must survive rotation after equal-mtime tie-break"
        );
        assert!(
            final_store.get(&last_inserted_id).is_some(),
            "newly inserted edge in rotated seg 1 must persist"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
