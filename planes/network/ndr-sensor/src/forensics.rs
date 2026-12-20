//! Two-tier forensic PCAP ring (`PcapRing`), SHA-256 deduplicated carved-file
//! vault (`CarvedVault`), root-confined `xdr-safepath` file opening, and
//! anti-SSRF out-of-band presigned `PUT` executor for `FETCH_ARTIFACT`
//! (`NETWORK_PCAP = 5` & `NETWORK_EXTRACTED_FILE = 6`) (`R-L4-04` & `R-L4-07`).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

use xdr_netsec_engine::{ExtractedFile, LinkType};
use xdr_proto::pb::{
    ArtifactReceipt, ArtifactRequest, ArtifactSourceKind, Command, command_result::Status,
};

use crate::capture::pcap::{write_pcap_global_header, write_pcap_packet_record};

/// Default single-artifact cap when `ArtifactRequest.max_bytes == 0` (`100 MiB`).
const DEFAULT_ARTIFACT_MAX_BYTES: u64 = 100 * 1024 * 1024;
/// Hard ceiling on `max_bytes` (`4 GiB`).
const HARD_ARTIFACT_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Maximum concurrent out-of-band `FETCH_ARTIFACT` uploads (`<= 4`).
pub const MAX_CONCURRENT_ARTIFACT_UPLOADS: usize = 4;
/// Streaming I/O buffer chunk (`64 KiB`).
const CHUNK_BYTES: usize = 64 * 1024;
/// Maximum per-flow index entries kept in memory per ring (`262_144` entries).
const MAX_INDEX_ENTRIES: usize = 262_144;
/// Maximum distinct flows tracked in per-flow byte budget map.
const MAX_FLOW_BUDGET_ENTRIES: usize = 65_536;
/// Default upload timeout (`10 minutes`), capped at `30 minutes`.
const DEFAULT_UPLOAD_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_UPLOAD_TIMEOUT: Duration = Duration::from_secs(1800);

/// Custom upload headers forbidden from override (case-insensitive).
const FORBIDDEN_UPLOAD_HEADERS: &[&str] = &[
    "host",
    "authorization",
    "cookie",
    "expect",
    "transfer-encoding",
    "content-length",
    "connection",
    "te",
    "upgrade",
];

/// Strictly validates Corelight `Community ID v1`: `^1:[A-Za-z0-9+/]{27}=$`.
///
/// NOTE: Base64 Community IDs legitimately contain `/`; they MUST ONLY be used
/// as in-memory index keys and NEVER concatenated into filesystem paths.
#[must_use]
pub fn is_valid_community_id_v1(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 30
        && b.starts_with(b"1:")
        && b[2..29]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/')
        && b[29] == b'='
}

/// Strictly validates a 64-character lowercase hexadecimal SHA-256 digest.
#[must_use]
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates that `leaf` is a single safe filename without path separators,
/// traversal (`..`), NUL, or control characters.
fn validate_single_filename(leaf: &str) -> Result<(), String> {
    if leaf.is_empty()
        || leaf == "."
        || leaf == ".."
        || leaf.contains('/')
        || leaf.contains('\\')
        || leaf.contains("..")
        || leaf.chars().any(|c| c == '\0' || c.is_control())
    {
        return Err(format!("invalid single filename {leaf:?}"));
    }
    Ok(())
}

/// Opens a regular file strictly confined directly under `root` (`O_NOFOLLOW`,
/// `O_NONBLOCK`, root-fd anchored zero TOCTOU, verified by `xdr-safepath`).
pub fn open_safe_file_under(root: &Path, leaf: &str) -> Result<(File, Metadata), String> {
    validate_single_filename(leaf)?;

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;

        let root_c = CString::new(root.as_os_str().as_bytes())
            .map_err(|_| "forensic root path contains NUL".to_string())?;
        let dir_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;

        // SAFETY: `root_c` is a valid NUL-terminated C string.
        let dir_raw = unsafe { libc::open(root_c.as_ptr(), dir_flags) };
        if dir_raw < 0 {
            return Err(format!(
                "failed to open forensic root {}: {}",
                root.display(),
                io::Error::last_os_error()
            ));
        }
        // SAFETY: `dir_raw >= 0` is a newly created fd exclusively owned by `OwnedFd`.
        let dir_fd = unsafe { OwnedFd::from_raw_fd(dir_raw) };

        let leaf_c =
            CString::new(leaf.as_bytes()).map_err(|_| "leaf filename contains NUL".to_string())?;

        let fd = open_leaf_under_dir_fd(dir_fd.as_raw_fd(), &leaf_c).map_err(|e| {
            format!(
                "failed to safely open forensic file {}/{}: {e}",
                root.display(),
                leaf
            )
        })?;
        xdr_safepath::clear_nonblock(fd);
        // SAFETY: `fd >= 0` is a newly created independent descriptor owned by `File`.
        let file = unsafe { File::from_raw_fd(fd) };
        let display = root.join(leaf);
        let meta = xdr_safepath::verify_open_regular_fd(&file, &display, false)?;
        Ok((file, meta))
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000): open the reparse point itself
        // rather than silently following NTFS symlinks/junctions so
        // `xdr_safepath::verify_open_regular_fd` observes `FILE_ATTRIBUTE_REPARSE_POINT`
        // and rejects it fail-closed (`R-L4-C17`).
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        const FILE_SHARE_ALL: u32 = 0x0000_0007;

        let full = root.join(leaf);
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_ALL)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&full)
            .map_err(|e| format!("failed to open {}: {e}", full.display()))?;
        let meta = xdr_safepath::verify_open_regular_fd(&file, &full, false)?;
        Ok((file, meta))
    }

    #[cfg(all(not(unix), not(windows)))]
    {
        let full = root.join(leaf);
        let file = OpenOptions::new()
            .read(true)
            .open(&full)
            .map_err(|e| format!("failed to open {}: {e}", full.display()))?;
        let meta = xdr_safepath::verify_open_regular_fd(&file, &full, false)?;
        Ok((file, meta))
    }
}

#[cfg(target_os = "linux")]
fn open_leaf_under_dir_fd(dir_fd: libc::c_int, leaf_c: &std::ffi::CStr) -> io::Result<libc::c_int> {
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_BENEATH: u64 = 0x08;

    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    // SAFETY: `dir_fd` is valid, `leaf_c` is NUL-terminated, and `how` matches `struct open_how`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir_fd,
            leaf_c.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if rc >= 0 {
        return Ok(rc as libc::c_int);
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOSYS) {
        // SAFETY: Fallback to `openat` with `O_NOFOLLOW | O_NONBLOCK` on older kernels.
        let fd = unsafe {
            libc::openat(
                dir_fd,
                leaf_c.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW,
            )
        };
        if fd >= 0 {
            return Ok(fd);
        }
        return Err(io::Error::last_os_error());
    }
    Err(err)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn open_leaf_under_dir_fd(dir_fd: libc::c_int, leaf_c: &std::ffi::CStr) -> io::Result<libc::c_int> {
    // SAFETY: `dir_fd` is valid and `leaf_c` is NUL-terminated; `O_NOFOLLOW | O_NONBLOCK` prevents symlink/FIFO attacks.
    let fd = unsafe {
        libc::openat(
            dir_fd,
            leaf_c.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW,
        )
    };
    if fd >= 0 {
        Ok(fd)
    } else {
        Err(io::Error::last_os_error())
    }
}

fn ensure_private_dir(dir: &Path) -> io::Result<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "forensic directory must not be a symlink",
            ));
        }
        // Tighten permissions if directory already existed with looser mode.
        if meta.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir)?;

    Ok(fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()))
}

fn create_private_file(path: &Path, exclusive: bool) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(!exclusive).create_new(exclusive);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}

// ---------------------------------------------------------------------------
// Two-tier Forensic PCAP Ring (`PcapRing`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct PacketIndexEntry {
    block_id: u64,
    ts_ns: u64,
    record_offset: u64,
    cap_len: u32,
    link_type: LinkType,
}

#[derive(Debug)]
struct BlockHandle {
    block_id: u64,
    filename: String,
    path: PathBuf,
    link_type: LinkType,
    bytes: u64,
    alert_pinned: bool,
    pin_count: Arc<AtomicUsize>,
    deferred_unlink: Arc<AtomicBool>,
}

/// RAII pin guard ensuring a forensic block or carved file is never unlinked
/// while an in-flight `FETCH_ARTIFACT` slice or upload is reading it.
#[derive(Debug)]
pub struct FilePinGuard {
    path: PathBuf,
    pin_count: Arc<AtomicUsize>,
    deferred_unlink: Arc<AtomicBool>,
}

impl FilePinGuard {
    fn acquire(
        path: PathBuf,
        pin_count: Arc<AtomicUsize>,
        deferred_unlink: Arc<AtomicBool>,
    ) -> Self {
        pin_count.fetch_add(1, Ordering::SeqCst);
        Self {
            path,
            pin_count,
            deferred_unlink,
        }
    }
}

impl Drop for FilePinGuard {
    fn drop(&mut self) {
        let prev = self.pin_count.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 && self.deferred_unlink.swap(false, Ordering::SeqCst) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

struct ActiveBlockWriter {
    block_id: u64,
    file: File,
    offset: u64,
}

struct PcapRingInner {
    blocks: BTreeMap<u64, BlockHandle>,
    active: Option<ActiveBlockWriter>,
    next_block_id: u64,
    index: HashMap<String, Vec<PacketIndexEntry>>,
    total_index_entries: usize,
    /// Alert-pinned flow `community_id` keys protected from normal-flow index eviction (`R-L4-C10`).
    alert_pinned_flows: HashSet<String>,
    /// FIFO queue of alert-pinned flow keys in `index` (zero duplicates) for bounded eviction (`REV-H18`).
    alert_flow_order: VecDeque<String>,
    /// FIFO queue of non-alert-pinned flow keys in `index` for deterministic eviction (`R-L4-C10`).
    normal_flow_order: VecDeque<String>,
    flow_bytes: HashMap<String, u64>,
    flow_order: VecDeque<String>,
}

/// Bounded two-tier forensic PCAP ring (`85%` rolling normal tier + `15%`
/// alert-pinned reserve) with monotonic `u64` `block_id`s, per-flow capture
/// caps, and refcount-pinned zero-race eviction (`R-L4-07`).
pub struct PcapRing {
    root: PathBuf,
    max_total_bytes: u64,
    normal_tier_cap: u64,
    alert_tier_cap: u64,
    block_max_bytes: u64,
    per_flow_max_bytes: u64,
    max_index_entries: usize,
    inner: Mutex<PcapRingInner>,
}

impl PcapRing {
    /// Opens or creates a `0700` PCAP ring directory with the given total and per-flow caps.
    pub fn open(
        dir: &Path,
        max_total_bytes: u64,
        per_flow_max_bytes: u64,
    ) -> io::Result<Arc<Self>> {
        let root = ensure_private_dir(dir)?;
        let max_total_bytes = max_total_bytes.max(16 * 1024);
        let normal_tier_cap = (max_total_bytes / 100) * 85 + (max_total_bytes % 100) * 85 / 100;
        let alert_tier_cap = max_total_bytes.saturating_sub(normal_tier_cap).max(4096);
        let block_max_bytes = (max_total_bytes / 16).clamp(4096, 16 * 1024 * 1024);
        let per_flow_max_bytes = per_flow_max_bytes.max(1024);

        // Clean any stale ring blocks from prior process runs so monotonic IDs and in-memory index match disk.
        let mut max_existing_id = 0u64;
        if let Ok(entries) = fs::read_dir(&root) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if let Some(id) = parse_block_id(&name_str) {
                    max_existing_id = max_existing_id.max(id);
                    let _ = fs::remove_file(entry.path());
                }
            }
        }

        Ok(Arc::new(Self {
            root,
            max_total_bytes,
            normal_tier_cap,
            alert_tier_cap,
            block_max_bytes,
            per_flow_max_bytes,
            max_index_entries: MAX_INDEX_ENTRIES,
            inner: Mutex::new(PcapRingInner {
                blocks: BTreeMap::new(),
                active: None,
                next_block_id: max_existing_id.saturating_add(1),
                index: HashMap::new(),
                total_index_entries: 0,
                alert_pinned_flows: HashSet::new(),
                alert_flow_order: VecDeque::new(),
                normal_flow_order: VecDeque::new(),
                flow_bytes: HashMap::new(),
                flow_order: VecDeque::new(),
            }),
        }))
    }

    /// Overrides the per-block rotation size (useful in deterministic tests).
    pub fn with_block_size(
        dir: &Path,
        max_total_bytes: u64,
        per_flow_max_bytes: u64,
        block_max_bytes: u64,
    ) -> io::Result<Arc<Self>> {
        Self::with_limits(
            dir,
            max_total_bytes,
            per_flow_max_bytes,
            block_max_bytes,
            MAX_INDEX_ENTRIES,
        )
    }

    /// Overrides both per-block rotation size and in-memory index entry ceiling
    /// (useful in deterministic tests verifying alert-pinned index survival).
    pub fn with_limits(
        dir: &Path,
        max_total_bytes: u64,
        per_flow_max_bytes: u64,
        block_max_bytes: u64,
        max_index_entries: usize,
    ) -> io::Result<Arc<Self>> {
        let ring = Self::open(dir, max_total_bytes, per_flow_max_bytes)?;
        let normal_tier_cap = ring.normal_tier_cap;
        let alert_tier_cap = ring.alert_tier_cap;
        Ok(Arc::new(Self {
            root: ring.root.clone(),
            max_total_bytes: ring.max_total_bytes,
            normal_tier_cap,
            alert_tier_cap,
            block_max_bytes: block_max_bytes.max(512),
            per_flow_max_bytes: ring.per_flow_max_bytes,
            max_index_entries: max_index_entries.max(8),
            inner: Mutex::new(PcapRingInner {
                blocks: BTreeMap::new(),
                active: None,
                next_block_id: 1,
                index: HashMap::new(),
                total_index_entries: 0,
                alert_pinned_flows: HashSet::new(),
                alert_flow_order: VecDeque::new(),
                normal_flow_order: VecDeque::new(),
                flow_bytes: HashMap::new(),
                flow_order: VecDeque::new(),
            }),
        }))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Records a raw packet into the active PCAP block if the flow is within its
    /// per-flow capture budget (`max_pcap_bytes_per_flow`), rotating and enforcing
    /// two-tier eviction when needed. Returns `Ok(true)` if stored, `Ok(false)` if
    /// skipped due to per-flow cap.
    pub fn record_packet(
        &self,
        community_id: &str,
        ts_ns: u64,
        link_type: LinkType,
        raw: &[u8],
    ) -> io::Result<bool> {
        self.record_packet_with_alert_hint(community_id, ts_ns, link_type, raw, false)
    }

    /// Records a raw packet with an explicit `is_alert_hint` signal from the pipeline
    /// (`REV-H18`). When the in-memory flow index is full (`max_index_entries`), normal
    /// flows are always evicted first; if all remaining indexed flows are alert-pinned
    /// and this packet belongs to an alert flow, the oldest alert flow is evicted from
    /// `alert_flow_order` so `total_index_entries <= max_index_entries` always holds and
    /// newer high-priority alert flows are never silently dropped.
    pub fn record_packet_with_alert_hint(
        &self,
        community_id: &str,
        ts_ns: u64,
        link_type: LinkType,
        raw: &[u8],
        is_alert_hint: bool,
    ) -> io::Result<bool> {
        if raw.is_empty() || raw.len() > crate::capture::pcap::MAX_PACKET_BYTES {
            return Ok(false);
        }
        let rec_bytes = (16 + raw.len()) as u64;
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        // Enforce per-flow PCAP capture budget (prevents elephant stream flush).
        if !community_id.is_empty() {
            let cur = inner.flow_bytes.get(community_id).copied().unwrap_or(0);
            if cur.saturating_add(rec_bytes) > self.per_flow_max_bytes {
                return Ok(false);
            }
            if !inner.flow_bytes.contains_key(community_id) {
                if inner.flow_order.len() >= MAX_FLOW_BUDGET_ENTRIES
                    && let Some(oldest) = inner.flow_order.pop_front()
                {
                    inner.flow_bytes.remove(&oldest);
                }
                inner.flow_order.push_back(community_id.to_string());
            }
            *inner
                .flow_bytes
                .entry(community_id.to_string())
                .or_insert(0) = cur.saturating_add(rec_bytes);
        }

        let need_rotate = match &inner.active {
            None => true,
            Some(act) => {
                let block_link = inner
                    .blocks
                    .get(&act.block_id)
                    .map(|b| b.link_type)
                    .unwrap_or(link_type);
                block_link != link_type
                    || act.offset.saturating_add(rec_bytes) > self.block_max_bytes
            }
        };

        if need_rotate {
            self.rotate_block_locked(&mut inner, link_type)?;
        }

        let (block_id, record_offset) = {
            let act = inner
                .active
                .as_mut()
                .ok_or_else(|| io::Error::other("active block missing after rotation"))?;
            let off = act.offset;
            let written = write_pcap_packet_record(&mut act.file, ts_ns, raw, true)? as u64;
            act.offset = act.offset.saturating_add(written);
            (act.block_id, off)
        };

        if let Some(blk) = inner.blocks.get_mut(&block_id) {
            blk.bytes = blk.bytes.saturating_add(rec_bytes);
        }

        if !community_id.is_empty() {
            let is_alert = is_alert_hint || inner.alert_pinned_flows.contains(community_id);

            // Bound total index memory strictly: evict oldest non-alert-pinned flows first;
            // if only alert flows remain and this packet is for an alert flow, evict the
            // oldest other alert flow from `alert_flow_order` (`REV-H18`).
            while inner.total_index_entries >= self.max_index_entries {
                let mut evicted_any = false;
                while let Some(oldest) = inner.normal_flow_order.pop_front() {
                    if oldest == community_id && is_alert {
                        continue;
                    }
                    if inner.alert_pinned_flows.contains(&oldest) {
                        continue;
                    }
                    if let Some(removed) = inner.index.remove(&oldest) {
                        inner.total_index_entries =
                            inner.total_index_entries.saturating_sub(removed.len());
                        evicted_any = true;
                        break;
                    }
                }
                if evicted_any {
                    continue;
                }
                if !is_alert {
                    break;
                }
                let mut skipped_self = false;
                while let Some(oldest_alert) = inner.alert_flow_order.pop_front() {
                    if oldest_alert == community_id {
                        skipped_self = true;
                        continue;
                    }
                    if !inner.alert_pinned_flows.remove(&oldest_alert) {
                        continue;
                    }
                    if let Some(removed) = inner.index.remove(&oldest_alert) {
                        inner.total_index_entries =
                            inner.total_index_entries.saturating_sub(removed.len());
                        evicted_any = true;
                        break;
                    }
                }
                if skipped_self && inner.alert_pinned_flows.contains(community_id) {
                    inner.alert_flow_order.push_front(community_id.to_string());
                }
                if !evicted_any {
                    break;
                }
            }

            if inner.total_index_entries < self.max_index_entries {
                let is_new_key = !inner.index.contains_key(community_id);
                if is_new_key && !is_alert {
                    inner.normal_flow_order.push_back(community_id.to_string());
                }
                inner
                    .index
                    .entry(community_id.to_string())
                    .or_default()
                    .push(PacketIndexEntry {
                        block_id,
                        ts_ns,
                        record_offset,
                        cap_len: raw.len() as u32,
                        link_type,
                    });
                inner.total_index_entries += 1;

                if is_alert_hint {
                    if inner.alert_pinned_flows.insert(community_id.to_string()) {
                        inner.alert_flow_order.push_back(community_id.to_string());
                    }
                    let mut block_ids: Vec<u64> = inner
                        .index
                        .get(community_id)
                        .map(|entries| entries.iter().map(|e| e.block_id).collect())
                        .unwrap_or_default();
                    block_ids.sort_unstable();
                    block_ids.dedup();
                    for bid in block_ids {
                        if let Some(blk) = inner.blocks.get_mut(&bid) {
                            blk.alert_pinned = true;
                        }
                    }
                }
            }
        }

        self.enforce_budget_locked(&mut inner);
        Ok(true)
    }

    /// Promotes all PCAP blocks actually referenced by `community_id` in `index`
    /// into the 15% alert-pinned forensic tier and protects `community_id` from
    /// normal-flow index eviction (`R-L4-C10`, `REV-H18`).
    ///
    /// Returns immediately without mutating `alert_pinned_flows` or pinning blocks
    /// when `community_id` is not present in `index` (prevents unbounded orphan leaks).
    pub fn mark_alert_flow(&self, community_id: &str) {
        if community_id.is_empty() {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entries) = inner.index.get(community_id) else {
            return;
        };
        let mut block_ids: Vec<u64> = entries.iter().map(|e| e.block_id).collect();
        if inner.alert_pinned_flows.insert(community_id.to_string()) {
            inner.alert_flow_order.push_back(community_id.to_string());
        }
        block_ids.sort_unstable();
        block_ids.dedup();
        for bid in block_ids {
            if let Some(blk) = inner.blocks.get_mut(&bid) {
                blk.alert_pinned = true;
            }
        }
    }

    /// Merges indexed packets recorded under a portless fragment `from_cid`
    /// into the resolved 5-tuple `to_cid` once IP defragmentation completes, so
    /// `FETCH_ARTIFACT(NETWORK_PCAP)` exports all leading fragments as well as
    /// the final fragment (`R-L4-C18`).
    pub fn alias_flow_index(&self, from_cid: &str, to_cid: &str) {
        if from_cid.is_empty() || to_cid.is_empty() || from_cid == to_cid {
            return;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(from_entries) = inner.index.remove(from_cid) else {
            return;
        };
        inner.total_index_entries = inner.total_index_entries.saturating_sub(from_entries.len());

        let from_was_alert = inner.alert_pinned_flows.remove(from_cid);
        if from_was_alert {
            inner.alert_flow_order.retain(|k| k != from_cid);
            if inner.alert_pinned_flows.insert(to_cid.to_string()) {
                inner.alert_flow_order.push_back(to_cid.to_string());
            }
        }
        let to_is_alert = inner.alert_pinned_flows.contains(to_cid);

        let is_new_target = !inner.index.contains_key(to_cid);
        if is_new_target && !to_is_alert {
            inner.normal_flow_order.push_back(to_cid.to_string());
        }

        let mut promoted_blocks = Vec::new();
        let mut added = 0usize;
        {
            let target = inner.index.entry(to_cid.to_string()).or_default();
            for entry in from_entries {
                if !target.iter().any(|existing| {
                    existing.block_id == entry.block_id
                        && existing.record_offset == entry.record_offset
                }) {
                    if to_is_alert {
                        promoted_blocks.push(entry.block_id);
                    }
                    target.push(entry);
                    added += 1;
                }
            }
        }
        inner.total_index_entries = inner.total_index_entries.saturating_add(added);

        for bid in promoted_blocks {
            if let Some(blk) = inner.blocks.get_mut(&bid) {
                blk.alert_pinned = true;
            }
        }
    }

    /// Acquires a pin guard on the block with `block_id` (for testing & forensic inspection).
    pub fn pin_block(&self, block_id: u64) -> Option<FilePinGuard> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let blk = inner.blocks.get(&block_id)?;
        Some(FilePinGuard::acquire(
            blk.path.clone(),
            Arc::clone(&blk.pin_count),
            Arc::clone(&blk.deferred_unlink),
        ))
    }

    /// Returns `(total_blocks, alert_pinned_blocks, total_bytes)` snapshot.
    pub fn stats(&self) -> (usize, usize, u64) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let alert_cnt = inner.blocks.values().filter(|b| b.alert_pinned).count();
        let total_bytes: u64 = inner.blocks.values().map(|b| b.bytes).sum();
        (inner.blocks.len(), alert_cnt, total_bytes)
    }

    /// Returns all currently live monotonic `block_id`s in order.
    pub fn block_ids(&self) -> Vec<u64> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.blocks.keys().copied().collect()
    }

    /// Slices all captured packets matching `community_id` (and optional `[start_ns, end_ns]`)
    /// from pinned ring blocks into a new UUIDv4 temporary file under `staging_dir`.
    pub fn slice_flow_to_staging(
        &self,
        community_id: &str,
        time_window_ns: Option<(u64, u64)>,
        staging_dir: &Path,
        max_bytes: u64,
        compress_gzip: bool,
    ) -> Result<StagedForensicFile, String> {
        if !is_valid_community_id_v1(community_id) {
            return Err(format!(
                "invalid NETWORK_PCAP artifact_id (must match Corelight Community ID v1): {community_id:?}"
            ));
        }

        // Snapshot matching entries and pin every referenced block BEFORE releasing lock.
        let (entries, pinned_blocks): (
            Vec<PacketIndexEntry>,
            HashMap<u64, (String, FilePinGuard)>,
        ) = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(act) = inner.active.as_mut() {
                let _ = act.file.flush();
            }
            let Some(list) = inner.index.get(community_id) else {
                return Err(format!("no captured PCAP packets found for {community_id}"));
            };
            let mut filtered: Vec<PacketIndexEntry> = list
                .iter()
                .filter(|e| match time_window_ns {
                    Some((start, end)) => e.ts_ns >= start && e.ts_ns <= end,
                    None => true,
                })
                .filter(|e| inner.blocks.contains_key(&e.block_id))
                .cloned()
                .collect();
            if filtered.is_empty() {
                return Err(format!(
                    "no retained PCAP packets match {community_id} in ring buffer"
                ));
            }
            filtered.sort_by_key(|e| (e.block_id, e.record_offset));

            let mut pins = HashMap::new();
            for entry in &filtered {
                if !pins.contains_key(&entry.block_id)
                    && let Some(blk) = inner.blocks.get(&entry.block_id)
                {
                    let guard = FilePinGuard::acquire(
                        blk.path.clone(),
                        Arc::clone(&blk.pin_count),
                        Arc::clone(&blk.deferred_unlink),
                    );
                    pins.insert(entry.block_id, (blk.filename.clone(), guard));
                }
            }
            (filtered, pins)
        };

        let link_type = entries
            .first()
            .map(|e| e.link_type)
            .unwrap_or(LinkType::Ethernet);
        let staging_root = ensure_private_dir(staging_dir)
            .map_err(|e| format!("failed to prepare staging directory: {e}"))?;
        let (guard, staged_file) = StagingGuard::create(&staging_root, "pcap")?;
        let staged_path = guard.path.clone();

        let mut sink = StagedHashWriter::new(staged_file, max_bytes, compress_gzip);
        let mut header_buf = Vec::with_capacity(24);
        write_pcap_global_header(&mut header_buf, link_type, true)
            .map_err(|e| format!("failed to encode PCAP header: {e}"))?;
        sink.write_raw(&header_buf)?;

        // Open each pinned block safely via `open_safe_file_under` and stream matching records.
        let mut open_files: HashMap<u64, File> = HashMap::new();
        let mut rec_buf = Vec::new();
        for entry in &entries {
            if entry.link_type != link_type {
                continue;
            }
            let file = if let Some(f) = open_files.get_mut(&entry.block_id) {
                f
            } else {
                let Some((filename, _pin)) = pinned_blocks.get(&entry.block_id) else {
                    continue;
                };
                let (f, _meta) = open_safe_file_under(&self.root, filename)?;
                open_files.entry(entry.block_id).or_insert(f)
            };

            let total_rec_len = 16usize.saturating_add(entry.cap_len as usize);
            rec_buf.resize(total_rec_len, 0);
            file.seek(SeekFrom::Start(entry.record_offset))
                .map_err(|e| format!("seek failed in PCAP block {}: {e}", entry.block_id))?;
            file.read_exact(&mut rec_buf)
                .map_err(|e| format!("read failed in PCAP block {}: {e}", entry.block_id))?;
            sink.write_raw(&rec_buf)?;
        }

        // Release all block pins explicitly after reading completes.
        drop(open_files);
        drop(pinned_blocks);

        let (raw_sha256, raw_bytes, codec) = sink.finish()?;
        let staged_bytes = fs::metadata(&staged_path)
            .map_err(|e| format!("failed to stat staged PCAP: {e}"))?
            .len();

        Ok(StagedForensicFile {
            _guard: guard,
            staged_path,
            raw_sha256,
            raw_bytes,
            staged_bytes,
            codec,
            resolved_origin: format!("network_pcap:{community_id}"),
        })
    }

    fn rotate_block_locked(
        &self,
        inner: &mut PcapRingInner,
        link_type: LinkType,
    ) -> io::Result<()> {
        if let Some(mut old) = inner.active.take() {
            let _ = old.file.flush();
        }
        let block_id = inner.next_block_id;
        inner.next_block_id = inner.next_block_id.saturating_add(1);
        let filename = format!("block-{block_id:020}.pcap");
        let path = self.root.join(&filename);
        let mut file = create_private_file(&path, true)?;
        write_pcap_global_header(&mut file, link_type, true)?;
        file.flush()?;

        inner.blocks.insert(
            block_id,
            BlockHandle {
                block_id,
                filename,
                path,
                link_type,
                bytes: 24,
                alert_pinned: false,
                pin_count: Arc::new(AtomicUsize::new(0)),
                deferred_unlink: Arc::new(AtomicBool::new(false)),
            },
        );
        inner.active = Some(ActiveBlockWriter {
            block_id,
            file,
            offset: 24,
        });
        Ok(())
    }

    fn enforce_budget_locked(&self, inner: &mut PcapRingInner) {
        let active_id = inner.active.as_ref().map(|a| a.block_id);

        // Tier 1: Keep normal (non-alert-pinned) blocks within 85% normal tier cap.
        loop {
            let normal_bytes: u64 = inner
                .blocks
                .values()
                .filter(|b| !b.alert_pinned)
                .map(|b| b.bytes)
                .sum();
            if normal_bytes <= self.normal_tier_cap {
                break;
            }
            let victim = inner
                .blocks
                .values()
                .find(|b| {
                    !b.alert_pinned
                        && Some(b.block_id) != active_id
                        && b.pin_count.load(Ordering::SeqCst) == 0
                })
                .map(|b| b.block_id);
            let Some(bid) = victim else {
                // If all unpinned normal blocks are pinned by active readers, check for a deferrable candidate.
                let defer_victim = inner
                    .blocks
                    .values()
                    .find(|b| !b.alert_pinned && Some(b.block_id) != active_id)
                    .map(|b| b.block_id);
                if let Some(dbid) = defer_victim {
                    evict_block_locked(inner, dbid);
                }
                break;
            };
            evict_block_locked(inner, bid);
        }

        // Tier 2: Keep alert-pinned blocks within 15% alert reserve cap.
        loop {
            let alert_bytes: u64 = inner
                .blocks
                .values()
                .filter(|b| b.alert_pinned)
                .map(|b| b.bytes)
                .sum();
            if alert_bytes <= self.alert_tier_cap {
                break;
            }
            let victim = inner
                .blocks
                .values()
                .find(|b| {
                    b.alert_pinned
                        && Some(b.block_id) != active_id
                        && b.pin_count.load(Ordering::SeqCst) == 0
                })
                .map(|b| b.block_id);
            let Some(bid) = victim else {
                break;
            };
            evict_block_locked(inner, bid);
        }

        // Overall safety ceiling if combined size exceeds max_total_bytes.
        loop {
            let total_bytes: u64 = inner.blocks.values().map(|b| b.bytes).sum();
            if total_bytes <= self.max_total_bytes {
                break;
            }
            // Prefer evicting unpinned normal blocks first; only touch alert blocks if no normal blocks remain.
            let victim = inner
                .blocks
                .values()
                .find(|b| {
                    !b.alert_pinned
                        && Some(b.block_id) != active_id
                        && b.pin_count.load(Ordering::SeqCst) == 0
                })
                .or_else(|| {
                    inner.blocks.values().find(|b| {
                        b.alert_pinned
                            && Some(b.block_id) != active_id
                            && b.pin_count.load(Ordering::SeqCst) == 0
                    })
                })
                .map(|b| b.block_id);
            let Some(bid) = victim else {
                break;
            };
            evict_block_locked(inner, bid);
        }
    }
}

fn evict_block_locked(inner: &mut PcapRingInner, block_id: u64) {
    let Some(blk) = inner.blocks.remove(&block_id) else {
        return;
    };
    // Dekker/SeqCst deferred-unlink handshake (`R-L4-C10`):
    // Mark `deferred_unlink = true` BEFORE checking `pin_count == 0`, and claim
    // sole unlink ownership via `deferred_unlink.swap(false, SeqCst)` so neither
    // concurrent `FilePinGuard::drop` nor eviction can miss or duplicate unlink.
    blk.deferred_unlink.store(true, Ordering::SeqCst);
    if blk.pin_count.load(Ordering::SeqCst) == 0
        && blk.deferred_unlink.swap(false, Ordering::SeqCst)
    {
        let _ = fs::remove_file(&blk.path);
    }

    // Prune index entries belonging to the evicted block.
    let mut removed_entries = 0usize;
    let mut emptied_keys = Vec::new();
    inner.index.retain(|cid, list| {
        let before = list.len();
        list.retain(|e| e.block_id != block_id);
        removed_entries += before - list.len();
        if before > 0 && list.is_empty() {
            emptied_keys.push(cid.clone());
        }
        !list.is_empty()
    });
    let mut removed_alert = false;
    for cid in emptied_keys {
        if inner.alert_pinned_flows.remove(&cid) {
            removed_alert = true;
        }
    }
    if removed_alert {
        inner
            .alert_flow_order
            .retain(|k| inner.alert_pinned_flows.contains(k));
    }
    inner.total_index_entries = inner.total_index_entries.saturating_sub(removed_entries);
}

fn parse_block_id(name: &str) -> Option<u64> {
    let mid = name.strip_prefix("block-")?.strip_suffix(".pcap")?;
    if mid.len() != 20 || !mid.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    mid.parse().ok()
}

// ---------------------------------------------------------------------------
// Safe Carved-File Vault (`CarvedVault`)
// ---------------------------------------------------------------------------

struct CarvedEntry {
    sha256: String,
    path: PathBuf,
    size_bytes: u64,
    last_touch_seq: u64,
    pin_count: Arc<AtomicUsize>,
    deferred_unlink: Arc<AtomicBool>,
}

struct CarvedVaultInner {
    entries: HashMap<String, CarvedEntry>,
    total_bytes: u64,
    touch_seq: u64,
}

/// Bounded SHA-256 deduplicated carved-file vault under `<data_dir>/carved/`
/// (`0700` dir, `0600` files, LRU eviction, pin-protected against eviction races).
pub struct CarvedVault {
    root: PathBuf,
    max_total_bytes: u64,
    inner: Mutex<CarvedVaultInner>,
}

impl CarvedVault {
    pub fn open(dir: &Path, max_total_bytes: u64) -> io::Result<Arc<Self>> {
        let root = ensure_private_dir(dir)?;
        let max_total_bytes = max_total_bytes.max(4096);
        let mut entries = HashMap::new();
        let mut total_bytes = 0u64;
        let mut seq = 0u64;

        if let Ok(rd) = fs::read_dir(&root) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.ends_with(".tmp") {
                    let _ = fs::remove_file(ent.path());
                    continue;
                }
                if !is_valid_sha256_hex(&name) {
                    continue;
                }
                if let Ok(meta) = fs::symlink_metadata(ent.path())
                    && meta.file_type().is_file()
                {
                    seq += 1;
                    let sz = meta.len();
                    total_bytes = total_bytes.saturating_add(sz);
                    entries.insert(
                        name.clone(),
                        CarvedEntry {
                            sha256: name,
                            path: ent.path(),
                            size_bytes: sz,
                            last_touch_seq: seq,
                            pin_count: Arc::new(AtomicUsize::new(0)),
                            deferred_unlink: Arc::new(AtomicBool::new(false)),
                        },
                    );
                }
            }
        }

        let vault = Arc::new(Self {
            root,
            max_total_bytes,
            inner: Mutex::new(CarvedVaultInner {
                entries,
                total_bytes,
                touch_seq: seq,
            }),
        });
        {
            let mut inner = vault.inner.lock().unwrap_or_else(|e| e.into_inner());
            vault.evict_lru_locked(&mut inner);
        }
        Ok(vault)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Persists a carved [`ExtractedFile`] keyed by its lowercase 64-hex `stored_sha256`
    /// (`== sha256` when `!truncated`, SHA-256 of persisted prefix bytes when `truncated == true`,
    /// `R-L4-C17`) so `ArtifactReceipt.sha256` always matches `artifact_id` and `expected_sha256`.
    pub fn store_extracted(&self, file: &ExtractedFile) -> io::Result<bool> {
        let key = if file.stored_sha256.is_empty() {
            file.sha256.as_str()
        } else {
            file.stored_sha256.as_str()
        };
        self.store_bytes(key, &file.bytes)
    }

    /// Persists raw carved bytes keyed by strict lowercase 64-hex SHA-256.
    pub fn store_bytes(&self, sha256: &str, bytes: &[u8]) -> io::Result<bool> {
        if !is_valid_sha256_hex(sha256) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "carved artifact_id must be 64 lowercase hex characters",
            ));
        }
        let size = bytes.len() as u64;
        if size > self.max_total_bytes {
            return Ok(false);
        }

        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.touch_seq = inner.touch_seq.saturating_add(1);
            let seq = inner.touch_seq;
            if let Some(existing) = inner.entries.get_mut(sha256) {
                existing.last_touch_seq = seq;
                return Ok(true);
            }
        }

        // Write atomically with 0600 permissions outside lock.
        let tmp_path = self
            .root
            .join(format!("{}-{}.tmp", sha256, uuid::Uuid::new_v4()));
        let target_path = self.root.join(sha256);
        let mut f = create_private_file(&tmp_path, true)?;
        let write_res = (|| {
            f.write_all(bytes)?;
            f.sync_all()
        })();
        drop(f);
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp_path, &target_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.touch_seq = inner.touch_seq.saturating_add(1);
        let seq = inner.touch_seq;
        if let Some(existing) = inner.entries.get_mut(sha256) {
            existing.last_touch_seq = seq;
            return Ok(true);
        }
        inner.total_bytes = inner.total_bytes.saturating_add(size);
        inner.entries.insert(
            sha256.to_string(),
            CarvedEntry {
                sha256: sha256.to_string(),
                path: target_path,
                size_bytes: size,
                last_touch_seq: seq,
                pin_count: Arc::new(AtomicUsize::new(0)),
                deferred_unlink: Arc::new(AtomicBool::new(false)),
            },
        );
        self.evict_lru_locked(&mut inner);
        Ok(true)
    }

    /// Validates `artifact_id` (`^[0-9a-f]{64}$`), pins the entry against eviction,
    /// opens it safely via `open_safe_file_under`, and stages it into `staging_dir`.
    pub fn stage_carved_file(
        &self,
        artifact_id: &str,
        staging_dir: &Path,
        max_bytes: u64,
        compress_gzip: bool,
    ) -> Result<StagedForensicFile, String> {
        if !is_valid_sha256_hex(artifact_id) {
            return Err(format!(
                "invalid NETWORK_EXTRACTED_FILE artifact_id (must be 64 lowercase hex SHA-256): {artifact_id:?}"
            ));
        }

        let pin_guard = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.touch_seq = inner.touch_seq.saturating_add(1);
            let seq = inner.touch_seq;
            let Some(entry) = inner.entries.get_mut(artifact_id) else {
                return Err(format!("carved artifact {artifact_id} not found in vault"));
            };
            entry.last_touch_seq = seq;
            FilePinGuard::acquire(
                entry.path.clone(),
                Arc::clone(&entry.pin_count),
                Arc::clone(&entry.deferred_unlink),
            )
        };

        let (mut src, meta) = open_safe_file_under(&self.root, artifact_id)?;
        if meta.len() > max_bytes {
            return Err(format!(
                "carved artifact size ({}) exceeds max_bytes ({max_bytes})",
                meta.len()
            ));
        }

        let staging_root = ensure_private_dir(staging_dir)
            .map_err(|e| format!("failed to prepare staging directory: {e}"))?;
        let (guard, staged_file) = StagingGuard::create(&staging_root, "carved")?;
        let staged_path = guard.path.clone();

        let mut sink = StagedHashWriter::new(staged_file, max_bytes, compress_gzip);
        let mut buf = vec![0u8; CHUNK_BYTES];
        loop {
            let n = src
                .read(&mut buf)
                .map_err(|e| format!("failed reading carved file {artifact_id}: {e}"))?;
            if n == 0 {
                break;
            }
            sink.write_raw(&buf[..n])?;
        }
        drop(src);
        drop(pin_guard);

        let (raw_sha256, raw_bytes, codec) = sink.finish()?;
        let staged_bytes = fs::metadata(&staged_path)
            .map_err(|e| format!("failed to stat staged carved file: {e}"))?
            .len();

        Ok(StagedForensicFile {
            _guard: guard,
            staged_path,
            raw_sha256,
            raw_bytes,
            staged_bytes,
            codec,
            resolved_origin: format!("network_extracted_file:{artifact_id}"),
        })
    }

    pub fn stats(&self) -> (usize, u64) {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (inner.entries.len(), inner.total_bytes)
    }

    fn evict_lru_locked(&self, inner: &mut CarvedVaultInner) {
        while inner.total_bytes > self.max_total_bytes {
            let victim_key = inner
                .entries
                .values()
                .filter(|e| e.pin_count.load(Ordering::SeqCst) == 0)
                .min_by_key(|e| e.last_touch_seq)
                .map(|e| e.sha256.clone());
            let Some(key) = victim_key else {
                break;
            };
            if let Some(entry) = inner.entries.remove(&key) {
                inner.total_bytes = inner.total_bytes.saturating_sub(entry.size_bytes);
                entry.deferred_unlink.store(true, Ordering::SeqCst);
                if entry.pin_count.load(Ordering::SeqCst) == 0
                    && entry.deferred_unlink.swap(false, Ordering::SeqCst)
                {
                    let _ = fs::remove_file(&entry.path);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Staging Guard & Pure-Rust `flate2` DEFLATE Gzip Stream Writer
// ---------------------------------------------------------------------------

struct StagingGuard {
    path: PathBuf,
}

impl StagingGuard {
    fn create(dir: &Path, prefix: &str) -> Result<(Self, File), String> {
        let name = format!("{prefix}-{}.part", uuid::Uuid::new_v4());
        let path = dir.join(&name);
        let file = create_private_file(&path, true)
            .map_err(|e| format!("failed creating staging file {}: {e}", path.display()))?;
        Ok((Self { path }, file))
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub struct StagedForensicFile {
    _guard: StagingGuard,
    pub staged_path: PathBuf,
    pub raw_sha256: String,
    pub raw_bytes: u64,
    pub staged_bytes: u64,
    pub codec: &'static str,
    pub resolved_origin: String,
}

enum StagedOutput {
    Raw(File),
    Gzip(GzEncoder<File>),
}

struct StagedHashWriter {
    output: StagedOutput,
    hasher: Sha256,
    raw_bytes: u64,
    max_bytes: u64,
}

impl StagedHashWriter {
    fn new(file: File, max_bytes: u64, compress_gzip: bool) -> Self {
        let output = if compress_gzip {
            StagedOutput::Gzip(GzEncoder::new(file, Compression::default()))
        } else {
            StagedOutput::Raw(file)
        };
        Self {
            output,
            hasher: Sha256::new(),
            raw_bytes: 0,
            max_bytes,
        }
    }

    fn write_raw(&mut self, data: &[u8]) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        let next = self.raw_bytes.saturating_add(data.len() as u64);
        if next > self.max_bytes {
            return Err(format!(
                "artifact exceeds max_bytes ceiling ({} bytes)",
                self.max_bytes
            ));
        }
        self.raw_bytes = next;
        self.hasher.update(data);
        match &mut self.output {
            StagedOutput::Raw(f) => f
                .write_all(data)
                .map_err(|e| format!("staging write failed: {e}")),
            StagedOutput::Gzip(gz) => gz
                .write_all(data)
                .map_err(|e| format!("staging gzip write failed: {e}")),
        }
    }

    fn finish(self) -> Result<(String, u64, &'static str), String> {
        let codec = match self.output {
            StagedOutput::Raw(mut f) => {
                f.flush()
                    .map_err(|e| format!("staging flush failed: {e}"))?;
                "identity"
            }
            StagedOutput::Gzip(gz) => {
                let mut f = gz
                    .finish()
                    .map_err(|e| format!("staging gzip finish failed: {e}"))?;
                f.flush()
                    .map_err(|e| format!("staging flush failed: {e}"))?;
                "gzip"
            }
        };
        let sha256 = encode_hex_lower(&self.hasher.finalize());
        Ok((sha256, self.raw_bytes, codec))
    }
}

// ---------------------------------------------------------------------------
// Anti-SSRF Presigned URL Validation & Out-of-Band Streaming PUT Executor
// ---------------------------------------------------------------------------

/// Policy knobs controlling presigned upload URL validation.
#[derive(Debug, Clone, Copy)]
pub struct UploadSecurityPolicy {
    pub allow_insecure_http: bool,
    pub allow_loopback_for_tests: bool,
}

impl UploadSecurityPolicy {
    pub fn from_config(allow_insecure_http: bool) -> Self {
        Self {
            allow_insecure_http: allow_insecure_http || cfg!(test),
            allow_loopback_for_tests: cfg!(test),
        }
    }

    /// Strict production policy (always requires HTTPS and blocks loopback/link-local/IMDS).
    pub fn strict_production() -> Self {
        Self {
            allow_insecure_http: false,
            allow_loopback_for_tests: false,
        }
    }

    /// Localhost mock server test policy (explicitly opted into by integration tests).
    pub fn local_test_loopback() -> Self {
        Self {
            allow_insecure_http: true,
            allow_loopback_for_tests: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ParsedPutUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub path_and_query: String,
    pub headers: Vec<(String, String)>,
}

/// Checks whether an IP address is blocked by anti-SSRF rules (loopback,
/// link-local, IMDS `169.254.0.0/16` / `100.100.100.200` / `fd00:ec2::254`,
/// unspecified `0.0.0.0/8` / `::`, including IPv4-mapped IPv6 addresses).
#[must_use]
pub fn is_ssrf_blocked_ip(ip: IpAddr, allow_loopback_for_tests: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_ssrf_blocked_v4(v4, allow_loopback_for_tests),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_ssrf_blocked_v4(mapped, allow_loopback_for_tests);
            }
            if v6.is_unspecified() {
                return true;
            }
            if v6.is_loopback() && !allow_loopback_for_tests {
                return true;
            }
            // fe80::/10 link-local
            let seg0 = v6.segments()[0];
            if (seg0 & 0xffc0) == 0xfe80 {
                return true;
            }
            // AWS IPv6 IMDS: fd00:ec2::254
            let aws_imds_v6 = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
            v6 == aws_imds_v6
        }
    }
}

fn is_ssrf_blocked_v4(v4: Ipv4Addr, allow_loopback_for_tests: bool) -> bool {
    let octets = v4.octets();
    // 0.0.0.0/8 unspecified
    if octets[0] == 0 {
        return true;
    }
    // 127.0.0.0/8 loopback
    if octets[0] == 127 && !allow_loopback_for_tests {
        return true;
    }
    // 169.254.0.0/16 link-local & AWS/GCP/Azure IMDS
    if octets[0] == 169 && octets[1] == 254 {
        return true;
    }
    // 100.100.100.200 Alibaba Cloud IMDS
    octets == [100, 100, 100, 200]
}

/// Validates presigned `upload_url` and custom headers under `policy`.
pub fn validate_upload_url(
    raw_url: &str,
    extra_headers: &HashMap<String, String>,
    policy: UploadSecurityPolicy,
) -> Result<ParsedPutUrl, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("upload_url is empty or contains whitespace/control characters".into());
    }
    let uri: http::Uri = trimmed
        .parse()
        .map_err(|e| format!("failed to parse upload_url: {e}"))?;
    let tls = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => {
            if !policy.allow_insecure_http {
                return Err(
                    "upload_url requires https:// (set XDR_ALLOW_INSECURE_ARTIFACT_HTTP=1 only for local debugging)"
                        .into(),
                );
            }
            false
        }
        other => {
            return Err(format!(
                "upload_url only supports https:// or http:// (got {other:?})"
            ));
        }
    };

    let authority = uri
        .authority()
        .ok_or_else(|| "upload_url missing host authority".to_string())?;
    if authority.as_str().contains('@') {
        return Err("upload_url forbids embedded userinfo@ credentials".into());
    }
    let host = authority.host().trim_matches(['[', ']']).to_string();
    if host.is_empty() {
        return Err("upload_url host is empty".into());
    }
    if !policy.allow_loopback_for_tests && host.eq_ignore_ascii_case("localhost") {
        return Err("upload_url host `localhost` blocked by anti-SSRF policy".into());
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && is_ssrf_blocked_ip(ip, policy.allow_loopback_for_tests)
    {
        return Err(format!(
            "upload_url target IP {ip} blocked by anti-SSRF policy"
        ));
    }

    let default_port = if tls { 443 } else { 80 };
    let port = authority.port_u16().unwrap_or(default_port);
    let host_header = match authority.port_u16() {
        Some(p) if p != default_port => format!("{}:{p}", authority.host()),
        _ => authority.host().to_string(),
    };
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    let mut headers = Vec::with_capacity(extra_headers.len());
    for (k, v) in extra_headers {
        let name = k.trim();
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(format!(
                "upload_headers contains invalid header name: {k:?}"
            ));
        }
        if FORBIDDEN_UPLOAD_HEADERS
            .iter()
            .any(|f| name.eq_ignore_ascii_case(f))
        {
            return Err(format!(
                "upload_headers forbids overriding protected header `{name}`"
            ));
        }
        if v.chars().any(char::is_control) {
            return Err(format!(
                "upload_headers[{name}] contains forbidden control/CRLF characters"
            ));
        }
        headers.push((name.to_string(), v.clone()));
    }
    headers.sort_by(|a, b| a.0.cmp(&b.0));

    Ok(ParsedPutUrl {
        tls,
        host,
        port,
        host_header,
        path_and_query,
        headers,
    })
}

/// Shared forensics coordinator holding `PcapRing`, `CarvedVault`, staging dir,
/// upload security policy, and bounded concurrency semaphore (`<= 4`).
pub struct ForensicsManager {
    pub pcap_ring: Arc<PcapRing>,
    pub carved_vault: Arc<CarvedVault>,
    pub staging_dir: PathBuf,
    pub upload_policy: UploadSecurityPolicy,
    upload_semaphore: Arc<Semaphore>,
    total_fetches: AtomicU64,
}

impl ForensicsManager {
    pub fn new(
        pcap_ring: Arc<PcapRing>,
        carved_vault: Arc<CarvedVault>,
        staging_dir: PathBuf,
        upload_policy: UploadSecurityPolicy,
    ) -> io::Result<Arc<Self>> {
        let staging_dir = ensure_private_dir(&staging_dir)?;
        Ok(Arc::new(Self {
            pcap_ring,
            carved_vault,
            staging_dir,
            upload_policy,
            upload_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_ARTIFACT_UPLOADS)),
            total_fetches: AtomicU64::new(0),
        }))
    }

    pub fn total_fetches(&self) -> u64 {
        self.total_fetches.load(Ordering::Relaxed)
    }

    /// Executes a signed `FETCH_ARTIFACT` command strictly for `NETWORK_PCAP (5)`
    /// or `NETWORK_EXTRACTED_FILE (6)`. Returns `(Status, detail, Option<ArtifactReceipt>)`.
    pub async fn execute_fetch_artifact(
        self: &Arc<Self>,
        cmd: &Command,
    ) -> (Status, String, Option<ArtifactReceipt>) {
        let Some(req) = cmd.artifact.as_ref() else {
            return (
                Status::Failed,
                "missing artifact request parameters".into(),
                None,
            );
        };

        let kind = req.source_kind();
        if !matches!(
            kind,
            ArtifactSourceKind::NetworkPcap | ArtifactSourceKind::NetworkExtractedFile
        ) {
            return (
                Status::Unsupported,
                format!(
                    "xdr-ndr-sensor only supports NETWORK_PCAP and NETWORK_EXTRACTED_FILE (got {kind:?})"
                ),
                None,
            );
        }

        let max_bytes = effective_max_bytes(req.max_bytes);
        let expected_sha = match normalize_optional_sha256(&req.expected_sha256) {
            Ok(s) => s,
            Err(e) => return (Status::Failed, e, None),
        };
        let parsed_target = if req.upload_url.trim().is_empty() {
            None
        } else {
            match validate_upload_url(&req.upload_url, &req.upload_headers, self.upload_policy) {
                Ok(u) => Some(u),
                Err(e) => return (Status::Failed, e, None),
            }
        };

        // Bounded concurrency gate (<= 4 simultaneous forensic extractions/uploads).
        let _permit = match self.upload_semaphore.clone().acquire_owned().await {
            Ok(p) => p,
            Err(_) => {
                return (
                    Status::Failed,
                    "forensic upload semaphore closed".into(),
                    None,
                );
            }
        };
        self.total_fetches.fetch_add(1, Ordering::Relaxed);

        let mgr = Arc::clone(self);
        let req_cloned = req.clone();
        let staged = match tokio::task::spawn_blocking(move || {
            stage_network_artifact(&mgr, &req_cloned, max_bytes)
        })
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return (Status::Failed, e, None),
            Err(e) => {
                return (
                    Status::Failed,
                    format!("forensic staging worker failed: {e}"),
                    None,
                );
            }
        };

        // Deduplication or verify-only short-circuit.
        if expected_sha
            .as_deref()
            .is_some_and(|exp| exp == staged.raw_sha256)
            || parsed_target.is_none()
        {
            let detail = if parsed_target.is_none() {
                format!(
                    "verified {} ({} bytes, sha256={})",
                    staged.resolved_origin, staged.raw_bytes, staged.raw_sha256
                )
            } else {
                format!(
                    "deduplicated {} ({} bytes, sha256={})",
                    staged.resolved_origin, staged.raw_bytes, staged.raw_sha256
                )
            };
            let receipt = ArtifactReceipt {
                sha256: staged.raw_sha256.clone(),
                raw_bytes: staged.raw_bytes,
                uploaded_bytes: 0,
                codec: staged.codec.into(),
                http_status: 0,
                resolved_origin: staged.resolved_origin.clone(),
                deduplicated: true,
            };
            return (Status::Succeeded, detail, Some(receipt));
        }

        let target = parsed_target.expect("checked non-none above");
        let timeout = match cmd.timeout_ms {
            0 => DEFAULT_UPLOAD_TIMEOUT,
            ms => Duration::from_millis(u64::from(ms)).min(MAX_UPLOAD_TIMEOUT),
        };
        let upload_res = tokio::time::timeout(
            timeout,
            stream_put(
                &target,
                &staged.staged_path,
                staged.staged_bytes,
                staged.codec,
                self.upload_policy,
            ),
        )
        .await;

        match upload_res {
            Ok(Ok(http_status)) => {
                let receipt = ArtifactReceipt {
                    sha256: staged.raw_sha256.clone(),
                    raw_bytes: staged.raw_bytes,
                    uploaded_bytes: staged.staged_bytes,
                    codec: staged.codec.into(),
                    http_status: u32::from(http_status),
                    resolved_origin: staged.resolved_origin.clone(),
                    deduplicated: false,
                };
                let detail = format!(
                    "uploaded {} (raw={} bytes, sent={} bytes [{}], sha256={}, http={})",
                    staged.resolved_origin,
                    staged.raw_bytes,
                    staged.staged_bytes,
                    staged.codec,
                    staged.raw_sha256,
                    http_status
                );
                (Status::Succeeded, detail, Some(receipt))
            }
            Ok(Err(e)) => (
                Status::Failed,
                format!("presigned PUT upload failed: {e}"),
                None,
            ),
            Err(_) => (
                Status::Failed,
                format!("presigned PUT upload timed out after {timeout:?}"),
                None,
            ),
        }
    }
}

fn stage_network_artifact(
    mgr: &ForensicsManager,
    req: &ArtifactRequest,
    max_bytes: u64,
) -> Result<StagedForensicFile, String> {
    match req.source_kind() {
        ArtifactSourceKind::NetworkPcap => mgr.pcap_ring.slice_flow_to_staging(
            req.artifact_id.trim(),
            None,
            &mgr.staging_dir,
            max_bytes,
            req.compress_gzip,
        ),
        ArtifactSourceKind::NetworkExtractedFile => mgr.carved_vault.stage_carved_file(
            req.artifact_id.trim(),
            &mgr.staging_dir,
            max_bytes,
            req.compress_gzip,
        ),
        other => Err(format!("unsupported artifact source kind: {other:?}")),
    }
}

fn effective_max_bytes(raw: u64) -> u64 {
    match raw {
        0 => DEFAULT_ARTIFACT_MAX_BYTES,
        n => n.min(HARD_ARTIFACT_MAX_BYTES),
    }
}

fn normalize_optional_sha256(raw: &str) -> Result<Option<String>, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(None);
    }
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected_sha256 must be 64 hexadecimal characters".into());
    }
    Ok(Some(s.to_ascii_lowercase()))
}

async fn resolve_and_validate_addr(
    target: &ParsedPutUrl,
    policy: UploadSecurityPolicy,
) -> Result<SocketAddr, String> {
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::lookup_host((target.host.as_str(), target.port)),
    )
    .await
    .map_err(|_| format!("DNS lookup timed out for {}", target.host))?
    .map_err(|e| format!("DNS lookup failed for {}: {e}", target.host))?
    .collect();

    if addrs.is_empty() {
        return Err(format!("DNS returned no addresses for {}", target.host));
    }

    // Fail-closed: reject if ANY resolved IP falls inside SSRF-blocked ranges.
    for addr in &addrs {
        if is_ssrf_blocked_ip(addr.ip(), policy.allow_loopback_for_tests) {
            return Err(format!(
                "resolved address {} for {} blocked by anti-SSRF policy",
                addr.ip(),
                target.host
            ));
        }
    }
    Ok(addrs[0])
}

async fn stream_put(
    target: &ParsedPutUrl,
    staged_path: &Path,
    content_len: u64,
    codec: &str,
    policy: UploadSecurityPolicy,
) -> Result<u16, String> {
    let validated_addr = resolve_and_validate_addr(target, policy).await?;
    let tcp = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::net::TcpStream::connect(validated_addr),
    )
    .await
    .map_err(|_| format!("connect to {validated_addr} timed out"))?
    .map_err(|e| format!("connect to {validated_addr} failed: {e}"))?;

    if target.tls {
        let connector = build_tls_connector()?;
        let server_name = rustls::pki_types::ServerName::try_from(target.host.clone())
            .map_err(|e| format!("invalid TLS SNI host {:?}: {e}", target.host))?;
        let tls_stream =
            tokio::time::timeout(Duration::from_secs(15), connector.connect(server_name, tcp))
                .await
                .map_err(|_| "TLS handshake timed out".to_string())?
                .map_err(|e| format!("TLS handshake failed: {e}"))?;
        send_http1_put(tls_stream, target, staged_path, content_len, codec).await
    } else {
        send_http1_put(tcp, target, staged_path, content_len, codec).await
    }
}

fn build_tls_connector() -> Result<tokio_rustls::TlsConnector, String> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};

    let mut roots = rustls::RootCertStore::empty();
    let ca_path = std::env::var("XDR_ARTIFACT_CA")
        .or_else(|_| std::env::var("XDR_CA"))
        .map_err(|_| {
            "HTTPS artifact upload requires XDR_ARTIFACT_CA or XDR_CA root CA bundle".to_string()
        })?;
    let pem =
        fs::read(&ca_path).map_err(|e| format!("failed reading artifact CA {ca_path}: {e}"))?;
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed parsing artifact CA PEM: {e}"))?;
    if certs.is_empty() {
        return Err(format!("artifact CA bundle {ca_path} contains no certs"));
    }
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| format!("failed adding artifact CA cert: {e}"))?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config failed: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

async fn send_http1_put<S>(
    mut io_stream: S,
    target: &ParsedPutUrl,
    staged_path: &Path,
    content_len: u64,
    codec: &str,
) -> Result<u16, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut req_head = format!(
        "PUT {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\nUser-Agent: xdr-ndr-sensor/{}\r\n",
        target.path_and_query,
        target.host_header,
        content_len,
        env!("CARGO_PKG_VERSION")
    );
    if !target
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        req_head.push_str("Content-Type: application/octet-stream\r\n");
    }
    if codec == "gzip"
        && !target
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-encoding"))
    {
        req_head.push_str("Content-Encoding: gzip\r\n");
    }
    for (k, v) in &target.headers {
        req_head.push_str(&format!("{k}: {v}\r\n"));
    }
    req_head.push_str("\r\n");

    io_stream
        .write_all(req_head.as_bytes())
        .await
        .map_err(|e| format!("failed sending PUT headers: {e}"))?;

    let mut file = tokio::fs::File::open(staged_path)
        .await
        .map_err(|e| format!("failed opening staged artifact: {e}"))?;
    let mut sent = 0u64;
    let mut buf = vec![0u8; CHUNK_BYTES];
    loop {
        let n = file
            .read(&mut buf)
            .await
            .map_err(|e| format!("failed reading staged artifact: {e}"))?;
        if n == 0 {
            break;
        }
        sent = sent.saturating_add(n as u64);
        if sent > content_len {
            return Err("staged artifact grew unexpectedly during upload".into());
        }
        io_stream
            .write_all(&buf[..n])
            .await
            .map_err(|e| format!("failed writing PUT body chunk: {e}"))?;
    }
    if sent != content_len {
        return Err(format!(
            "sent bytes ({sent}) did not match Content-Length ({content_len})"
        ));
    }
    io_stream
        .flush()
        .await
        .map_err(|e| format!("failed flushing PUT upload stream: {e}"))?;

    let mut resp_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    while resp_buf.len() < 16 * 1024 {
        let n = io_stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("failed reading upload HTTP response: {e}"))?;
        if n == 0 {
            break;
        }
        resp_buf.extend_from_slice(&tmp[..n]);
        if resp_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    parse_http_status(&resp_buf)
}

fn parse_http_status(resp: &[u8]) -> Result<u16, String> {
    let text = String::from_utf8_lossy(resp);
    let status_line = text
        .lines()
        .next()
        .ok_or_else(|| "empty HTTP response from object store".to_string())?;
    let mut parts = status_line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        return Err(format!("unrecognized HTTP response line: {status_line}"));
    }
    let code: u16 = parts
        .next()
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| format!("unparseable HTTP status code: {status_line}"))?;
    if (300..400).contains(&code) {
        return Err(format!(
            "refused HTTP {code} redirect response (anti-SSRF / credential leak protection)"
        ));
    }
    if !(200..300).contains(&code) {
        return Err(format!("object store returned non-2xx HTTP {code}"));
    }
    Ok(code)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anti_ssrf_blocks_http_imds_loopback_and_forbidden_headers() {
        let strict = UploadSecurityPolicy::strict_production();
        let empty = HashMap::new();

        // Plain HTTP rejected in strict production mode.
        assert!(validate_upload_url("http://bucket.example.com/a.pcap", &empty, strict).is_err());
        // Loopback, link-local, AWS/Alibaba IMDS, IPv6 IMDS & mapped IPv4 all blocked.
        for bad in [
            "https://127.0.0.1/upload",
            "https://localhost/upload",
            "https://[::1]/upload",
            "https://169.254.169.254/latest/meta-data",
            "https://100.100.100.200/latest/meta-data",
            "https://[fe80::1]/upload",
            "https://[fd00:ec2::254]/latest",
            "https://[::ffff:127.0.0.1]/upload",
            "https://[::ffff:169.254.169.254]/upload",
            "https://user:pass@bucket.example.com/a",
        ] {
            assert!(
                validate_upload_url(bad, &empty, strict).is_err(),
                "must block SSRF URL: {bad}"
            );
        }

        // Valid HTTPS public endpoint passes.
        assert!(
            validate_upload_url(
                "https://s3.example.com/bucket/ev.pcap?sig=1",
                &empty,
                strict
            )
            .is_ok()
        );

        // Forbidden custom headers rejected.
        for hdr in [
            "Host",
            "Authorization",
            "Cookie",
            "Expect",
            "Transfer-Encoding",
            "Content-Length",
        ] {
            let mut h = HashMap::new();
            h.insert(hdr.to_string(), "evil".into());
            assert!(
                validate_upload_url("https://s3.example.com/ev.pcap", &h, strict).is_err(),
                "must forbid header {hdr}"
            );
        }
    }

    #[test]
    fn rev_h18_mark_alert_flow_rejects_orphans_and_saturated_alert_index_evicts_oldest_fifo() {
        let base = std::env::temp_dir().join(format!("xdr-rev-h18-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();

        let index_cap = 16usize;
        let ring = PcapRing::with_limits(
            &base.join("ring"),
            512 * 1024,
            64 * 1024,
            16 * 1024,
            index_cap,
        )
        .unwrap();

        // (a) Calling mark_alert_flow for 10,000 unknown CIDs MUST leave alert_pinned_flows empty
        //     and MUST NOT pin unrelated blocks!
        let normal_cid = xdr_proto::community_id_v1(
            0,
            6,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            12345,
            80,
        );
        ring.record_packet(&normal_cid, 1_000, LinkType::Ethernet, &[0x11u8; 64])
            .unwrap();
        for i in 0u32..10_000 {
            let unknown_cid = format!("1:unknown{i:021}=");
            ring.mark_alert_flow(&unknown_cid);
        }
        {
            let inner = ring.inner.lock().unwrap();
            assert_eq!(
                inner.alert_pinned_flows.len(),
                0,
                "unknown CIDs must never leak into alert_pinned_flows"
            );
            assert_eq!(
                inner.alert_flow_order.len(),
                0,
                "unknown CIDs must never leak into alert_flow_order"
            );
            assert!(
                inner.blocks.values().all(|b| !b.alert_pinned),
                "mark_alert_flow for unknown CID must not pin unrelated active block"
            );
        }

        // (b) Saturate max_index_entries with 16 alert flows, then admit 8 newer alert flows:
        //     newer alert flows MUST be admitted (evicting oldest alert flows FIFO) while
        //     strictly maintaining total_index_entries <= max_index_entries!
        let mut alert_cids = Vec::new();
        for i in 0u16..24 {
            let cid = xdr_proto::community_id_v1(
                0,
                6,
                IpAddr::V4(Ipv4Addr::new(10, 50, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(10, 50, 1, 2)),
                30_000 + i,
                443,
            );
            let mut pkt = vec![0x42u8; 64];
            pkt[0..2].copy_from_slice(&i.to_be_bytes());
            ring.record_packet_with_alert_hint(
                &cid,
                2_000 + u64::from(i),
                LinkType::Ethernet,
                &pkt,
                true,
            )
            .unwrap();
            alert_cids.push(cid);

            let inner = ring.inner.lock().unwrap();
            assert!(
                inner.total_index_entries <= index_cap,
                "total_index_entries ({}) must never exceed max_index_entries ({index_cap})",
                inner.total_index_entries
            );
            assert_eq!(
                inner.alert_pinned_flows.len(),
                inner.alert_flow_order.len(),
                "alert_pinned_flows and alert_flow_order must stay synchronized without duplicates"
            );
        }

        // Oldest 8 alert flows were evicted FIFO; newest 16 alert flows MUST all remain sliceable!
        {
            let inner = ring.inner.lock().unwrap();
            assert_eq!(inner.total_index_entries, index_cap);
            assert_eq!(inner.alert_pinned_flows.len(), index_cap);
            for old in &alert_cids[..8] {
                assert!(
                    !inner.index.contains_key(old) && !inner.alert_pinned_flows.contains(old),
                    "evicted old alert flow must be removed from both index and alert_pinned_flows"
                );
            }
            for newest in &alert_cids[8..] {
                assert!(
                    inner.index.contains_key(newest) && inner.alert_pinned_flows.contains(newest),
                    "newer alert flow must be admitted and retained in index"
                );
            }
        }
        // Verify newest alert flow slices cleanly to staging!
        let newest_cid = alert_cids.last().unwrap();
        let staged = ring
            .slice_flow_to_staging(newest_cid, None, &base.join("staging"), 1024 * 1024, false)
            .expect("newest alert flow must be sliceable");
        assert!(staged.raw_bytes > 24);

        let _ = fs::remove_dir_all(&base);
    }
}
