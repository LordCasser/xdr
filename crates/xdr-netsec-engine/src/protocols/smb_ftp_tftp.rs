//! SMB2, FTP, and TFTP dissectors:
//! - **SMB2** (`R-L4-08`):
//!   - `NextCommand` compound chain traversal (capped at 16 commands/PDU)
//!   - SPNEGO ASN.1 unwrapping for `NTLMSSP` Type-2 `CHALLENGE` ONLY
//!     (explicitly skipping Kerberos 5 tickets and client Type-3 `AUTHENTICATE` bytes)
//!   - `CREATE` `MessageId` -> `FileId` filename correlation
//!   - Bounded `(FileId, Offset)` out-of-order `WRITE` assembly (`<= max_carve_file_bytes`)
//!   - `READ` Request/Response pairing via `MessageId`
//! - **FTP**: server banner asset discovery, `RETR`/`STOR` filename tracking,
//!   and data channel carving.
//! - **TFTP**: `RRQ`/`WRQ` filename tracking and `DATA` block file carving.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;

use crate::carver::{ActiveCarve, CarveBudget, ExtractedFile};
use crate::frame::read_u16_be;
use crate::matcher::ThreatIntelDb;
use crate::protocols::AppProtocol;
use crate::protocols::discovery::{AssetFact, AssetFactSource};
use crate::reassembly::FlowDirection;

const SMB2_MAGIC: &[u8; 4] = b"\xfeSMB";
const SMB2_CMD_NEGOTIATE: u16 = 0x0000;
const SMB2_CMD_SESSION_SETUP: u16 = 0x0001;
const SMB2_CMD_CREATE: u16 = 0x0005;
const SMB2_CMD_CLOSE: u16 = 0x0006;
const SMB2_CMD_READ: u16 = 0x0008;
const SMB2_CMD_WRITE: u16 = 0x0009;
const SMB2_FLAG_SERVER_TO_REDIR: u32 = 0x0000_0001;

const MAX_SMB2_COMPOUND_CMDS: usize = 16;
/// 1 MiB standard Windows SMB2/3 READ/WRITE payload + 64 KiB header headroom (`R-L4-C14`).
const MAX_SMB_STREAM_BUF: usize = 1_114_112;
const MAX_SMB_TRACKED_FILES: usize = 8;
const MAX_SMB_PENDING_OPS: usize = 64;
/// Maximum synthesized zero-fill gap bytes per SMB2 sparse file assembly (`64 KiB`, `REV-H17`).
pub const MAX_SMB_SPARSE_ZERO_FILL: usize = 64 * 1024;

const NTLMSSP_SIGNATURE: &[u8; 8] = b"NTLMSSP\0";
const NTLM_MSG_TYPE_CHALLENGE: u32 = 2;
const NTLMSSP_NEGOTIATE_UNICODE: u32 = 0x0000_0001;
const NTLMSSP_NEGOTIATE_TARGET_INFO: u32 = 0x0080_0000;
const NTLMSSP_NEGOTIATE_VERSION: u32 = 0x0200_0000;

/// DER-encoded Kerberos 5 OID (`1.2.840.113554.1.2.2`), explicitly skipped.
const KERBEROS5_OID_DER: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02,
];

/// Output returned by feeding one SMB2 stream chunk.
#[derive(Debug, Default)]
pub struct Smb2FeedOutcome {
    pub asset_facts: Vec<AssetFact>,
    pub observed_path: Option<String>,
    pub carved_files: Vec<(ExtractedFile, bool)>,
}

/// Bounded FIFO-evicting map for SMB2 `pending_creates`, `file_names`, and `pending_reads` (`R-L4-C14`).
#[derive(Debug)]
struct FifoMap<K, V> {
    map: HashMap<K, V>,
    order: VecDeque<K>,
}

impl<K, V> Default for FifoMap<K, V> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }
}

impl<K: Eq + Hash + Clone, V> FifoMap<K, V> {
    fn insert_bounded(&mut self, key: K, val: V, cap: usize) {
        if !self.map.contains_key(&key) {
            while self.map.len() >= cap {
                let Some(oldest) = self.order.pop_front() else {
                    break;
                };
                if self.map.remove(&oldest).is_some() {
                    break;
                }
            }
            self.order.push_back(key.clone());
            if self.order.len() > cap.saturating_mul(4) {
                self.order.retain(|k| self.map.contains_key(k));
            }
        }
        self.map.insert(key, val);
    }

    fn get(&self, key: &K) -> Option<&V> {
        self.map.get(key)
    }

    fn remove(&mut self, key: &K) -> Option<V> {
        self.map.remove(key)
    }
}

#[derive(Debug)]
struct SmbFileAssembly {
    filename: Option<String>,
    chunks: BTreeMap<u64, Vec<u8>>,
    total_bytes: usize,
}

/// Bidirectional SMB2 session state supporting compound chains, `(FileId, Offset)`
/// out-of-order `WRITE` assembly, and `READ` `MessageId` pairing.
#[derive(Debug, Default)]
pub struct Smb2SessionState {
    c2s_buf: Vec<u8>,
    s2c_buf: Vec<u8>,
    pub last_path: Option<String>,
    pending_creates: FifoMap<u64, String>,
    file_names: FifoMap<[u8; 16], String>,
    pending_reads: FifoMap<u64, ([u8; 16], u64)>,
    assemblies: HashMap<[u8; 16], SmbFileAssembly>,
}

impl Smb2SessionState {
    #[must_use]
    pub fn has_active_carve(&self) -> bool {
        !self.assemblies.is_empty()
    }

    /// Returns total carved chunk bytes currently buffered across open SMB2 file assemblies.
    #[must_use]
    pub fn buffered_carve_bytes(&self) -> usize {
        self.assemblies
            .values()
            .fold(0usize, |acc, a| acc.saturating_add(a.total_bytes))
    }

    pub fn on_gap(&mut self, dir: FlowDirection) {
        match dir {
            FlowDirection::ClientToServer => self.c2s_buf.clear(),
            FlowDirection::ServerToClient => self.s2c_buf.clear(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn feed(
        &mut self,
        dir: FlowDirection,
        chunk: &[u8],
        src_ip: IpAddr,
        src_port: u16,
        community_id: &str,
        ts_ns: u64,
        max_carve_bytes: usize,
        ti: &ThreatIntelDb,
    ) -> Smb2FeedOutcome {
        let mut local_used = self.buffered_carve_bytes();
        let mut budget = CarveBudget::new(&mut local_used, usize::MAX);
        let mut output_budget = usize::MAX;
        self.feed_with_budget(
            dir,
            chunk,
            src_ip,
            src_port,
            community_id,
            ts_ns,
            max_carve_bytes,
            &mut budget,
            &mut output_budget,
            ti,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn feed_with_budget(
        &mut self,
        dir: FlowDirection,
        chunk: &[u8],
        src_ip: IpAddr,
        src_port: u16,
        community_id: &str,
        ts_ns: u64,
        max_carve_bytes: usize,
        budget: &mut CarveBudget<'_>,
        output_budget_remaining: &mut usize,
        ti: &ThreatIntelDb,
    ) -> Smb2FeedOutcome {
        let mut out = Smb2FeedOutcome::default();
        if chunk.is_empty() {
            return out;
        }

        let pdus = {
            let buf = match dir {
                FlowDirection::ClientToServer => &mut self.c2s_buf,
                FlowDirection::ServerToClient => &mut self.s2c_buf,
            };
            extract_smb2_pdus(buf, chunk)
        };

        for pdu in pdus {
            self.process_pdu_chain(
                &pdu,
                src_ip,
                src_port,
                community_id,
                ts_ns,
                max_carve_bytes,
                budget,
                output_budget_remaining,
                ti,
                &mut out,
            );
        }

        out
    }

    /// Finalizes all open `(FileId, Offset)` file assemblies into carved artifacts.
    pub fn finalize_all(
        &mut self,
        community_id: &str,
        max_carve_bytes: usize,
        ti: &ThreatIntelDb,
    ) -> Vec<(ExtractedFile, bool)> {
        let mut local_used = self.buffered_carve_bytes();
        let mut budget = CarveBudget::new(&mut local_used, usize::MAX);
        let mut output_budget = usize::MAX;
        self.finalize_all_with_budget(
            community_id,
            max_carve_bytes,
            &mut budget,
            &mut output_budget,
            ti,
        )
    }

    pub(crate) fn finalize_all_with_budget(
        &mut self,
        community_id: &str,
        max_carve_bytes: usize,
        budget: &mut CarveBudget<'_>,
        output_budget_remaining: &mut usize,
        ti: &ThreatIntelDb,
    ) -> Vec<(ExtractedFile, bool)> {
        let mut out = Vec::new();
        let assemblies = std::mem::take(&mut self.assemblies);
        for (_, asm) in assemblies {
            budget.release(asm.total_bytes);
            if let Some(carved) = finalize_assembly(
                asm,
                community_id,
                max_carve_bytes,
                budget,
                output_budget_remaining,
                ti,
            ) {
                out.push(carved);
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn process_pdu_chain(
        &mut self,
        pdu: &[u8],
        src_ip: IpAddr,
        src_port: u16,
        community_id: &str,
        ts_ns: u64,
        max_carve_bytes: usize,
        budget: &mut CarveBudget<'_>,
        output_budget_remaining: &mut usize,
        ti: &ThreatIntelDb,
        out: &mut Smb2FeedOutcome,
    ) {
        let mut offset = 0usize;
        for _ in 0..MAX_SMB2_COMPOUND_CMDS {
            let Some(rem) = pdu.get(offset..) else {
                break;
            };
            if rem.len() < 64 || rem.get(..4) != Some(SMB2_MAGIC) {
                break;
            }
            let next_cmd = read_u32_le(rem, 20).unwrap_or(0) as usize;
            let cmd_slice = if next_cmd == 0 {
                rem
            } else {
                if next_cmd < 64 || next_cmd > rem.len() {
                    break;
                }
                let Some(s) = rem.get(..next_cmd) else {
                    break;
                };
                s
            };

            self.process_single_command(
                cmd_slice,
                src_ip,
                src_port,
                community_id,
                ts_ns,
                max_carve_bytes,
                budget,
                output_budget_remaining,
                ti,
                out,
            );

            if next_cmd == 0 {
                break;
            }
            offset = offset.saturating_add(next_cmd);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_single_command(
        &mut self,
        msg: &[u8],
        src_ip: IpAddr,
        src_port: u16,
        community_id: &str,
        ts_ns: u64,
        max_carve_bytes: usize,
        budget: &mut CarveBudget<'_>,
        output_budget_remaining: &mut usize,
        ti: &ThreatIntelDb,
        out: &mut Smb2FeedOutcome,
    ) {
        let command = read_u16_le(msg, 12).unwrap_or(u16::MAX);
        let flags = read_u32_le(msg, 16).unwrap_or(0);
        let is_response = (flags & SMB2_FLAG_SERVER_TO_REDIR) != 0;
        let msg_id = read_u64_le(msg, 24).unwrap_or(0);

        match command {
            SMB2_CMD_NEGOTIATE | SMB2_CMD_SESSION_SETUP => {
                // Only inspect server responses (or SPNEGO blobs) for NTLM Type-2 CHALLENGE.
                // Client Type-3 AUTHENTICATE and Kerberos tickets are explicitly ignored!
                if let Some(sec_buf) = extract_smb2_security_buffer(msg, command, is_response)
                    && let Some(fact) =
                        extract_ntlm_type2_via_spnego(sec_buf, src_ip, src_port, ts_ns)
                {
                    out.asset_facts.push(fact);
                }
            }
            SMB2_CMD_CREATE if !is_response => {
                // NameOffset (u16 LE) at 64 + 44 = 108, NameLength (u16 LE) at 64 + 46 = 110.
                if let (Some(name_off), Some(name_len)) =
                    (read_u16_le(msg, 108), read_u16_le(msg, 110))
                {
                    let start = usize::from(name_off);
                    let len = usize::from(name_len);
                    if len > 0
                        && let Some(end) = start.checked_add(len)
                        && let Some(raw_name) = msg.get(start..end)
                        && let Some(path) = decode_utf16le(raw_name)
                    {
                        self.last_path = Some(path.clone());
                        out.observed_path = Some(path.clone());
                        self.pending_creates
                            .insert_bounded(msg_id, path, MAX_SMB_PENDING_OPS);
                    }
                }
            }
            SMB2_CMD_CREATE if is_response => {
                // CREATE Response FileId at header(64) + 64 = 128..144.
                if let Some(fid_slice) = msg.get(128..144)
                    && let Ok(file_id) = <[u8; 16]>::try_from(fid_slice)
                    && let Some(path) = self.pending_creates.remove(&msg_id)
                {
                    self.file_names
                        .insert_bounded(file_id, path, MAX_SMB_PENDING_OPS);
                }
            }
            SMB2_CMD_WRITE if !is_response => {
                // WRITE Request: DataOffset (66..68), Length (68..72), Offset (72..80), FileId (80..96).
                if let (Some(data_off), Some(data_len)) =
                    (read_u16_le(msg, 66), read_u32_le(msg, 68))
                {
                    let file_off = read_u64_le(msg, 72).unwrap_or(0);
                    let file_id = msg
                        .get(80..96)
                        .and_then(|s| <[u8; 16]>::try_from(s).ok())
                        .unwrap_or([0u8; 16]);
                    let start = usize::from(data_off);
                    let len = usize::try_from(data_len).unwrap_or(0);
                    if len > 0
                        && let Some(end) = start.checked_add(len)
                        && let Some(payload) = msg.get(start..end)
                    {
                        self.record_file_chunk(file_id, file_off, payload, max_carve_bytes, budget);
                    }
                }
            }
            SMB2_CMD_READ if !is_response => {
                // READ Request: Offset (72..80), FileId (80..96).
                if let (Some(file_off), Some(fid_slice)) = (read_u64_le(msg, 72), msg.get(80..96))
                    && let Ok(file_id) = <[u8; 16]>::try_from(fid_slice)
                {
                    self.pending_reads.insert_bounded(
                        msg_id,
                        (file_id, file_off),
                        MAX_SMB_PENDING_OPS,
                    );
                }
            }
            SMB2_CMD_READ if is_response => {
                // READ Response: DataOffset (u8 at 66), DataLength (u32 LE at 68..72).
                if let (Some(&data_off), Some(data_len)) = (msg.get(66), read_u32_le(msg, 68)) {
                    let start = usize::from(data_off);
                    let len = usize::try_from(data_len).unwrap_or(0);
                    if len > 0
                        && let Some(end) = start.checked_add(len)
                        && let Some(payload) = msg.get(start..end)
                    {
                        let (file_id, file_off) =
                            self.pending_reads.remove(&msg_id).unwrap_or(([0u8; 16], 0));
                        self.record_file_chunk(file_id, file_off, payload, max_carve_bytes, budget);
                    }
                }
            }
            SMB2_CMD_CLOSE if !is_response => {
                // CLOSE Request: FileId at header(64) + 8 = 72..88.
                if let Some(fid_slice) = msg.get(72..88)
                    && let Ok(file_id) = <[u8; 16]>::try_from(fid_slice)
                {
                    // R-L4-C14: Clean up file_names mapping on CLOSE.
                    let _ = self.file_names.remove(&file_id);
                    if let Some(asm) = self.assemblies.remove(&file_id) {
                        budget.release(asm.total_bytes);
                        if let Some(carved) = finalize_assembly(
                            asm,
                            community_id,
                            max_carve_bytes,
                            budget,
                            output_budget_remaining,
                            ti,
                        ) {
                            out.carved_files.push(carved);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn record_file_chunk(
        &mut self,
        file_id: [u8; 16],
        offset: u64,
        data: &[u8],
        max_carve_bytes: usize,
        budget: &mut CarveBudget<'_>,
    ) {
        if !self.assemblies.contains_key(&file_id) && self.assemblies.len() >= MAX_SMB_TRACKED_FILES
        {
            return;
        }
        let filename = self
            .file_names
            .get(&file_id)
            .cloned()
            .or_else(|| self.last_path.clone());
        let asm = self
            .assemblies
            .entry(file_id)
            .or_insert_with(|| SmbFileAssembly {
                filename,
                chunks: BTreeMap::new(),
                total_bytes: 0,
            });
        // R-L4-C14: Only account bytes & insert when `offset` is a new non-duplicate key!
        if asm.chunks.contains_key(&offset) {
            return;
        }
        let file_avail = max_carve_bytes.saturating_sub(asm.total_bytes);
        let avail = file_avail.min(budget.available());
        if avail == 0 {
            return;
        }
        let take = avail.min(data.len());
        if let Some(slice) = data.get(..take)
            && !slice.is_empty()
        {
            asm.total_bytes = asm.total_bytes.saturating_add(slice.len());
            asm.chunks.insert(offset, slice.to_vec());
            budget.apply_delta(slice.len() as isize);
        }
    }
}

fn finalize_assembly(
    asm: SmbFileAssembly,
    community_id: &str,
    max_carve_bytes: usize,
    budget: &mut CarveBudget<'_>,
    output_budget_remaining: &mut usize,
    ti: &ThreatIntelDb,
) -> Option<(ExtractedFile, bool)> {
    const ZERO_PAD: [u8; 4_096] = [0u8; 4_096];

    if asm.chunks.is_empty() {
        return None;
    }
    let mut carve = ActiveCarve::new(
        AppProtocol::Smb2,
        community_id.to_string(),
        asm.filename,
        max_carve_bytes,
    );
    let mut cursor = 0u64;
    let mut zero_fill_used = 0usize;
    for (off, data) in asm.chunks {
        let end = off.saturating_add(data.len() as u64);
        if end <= cursor {
            continue;
        }
        // REV-H17: Cap synthesized sparse zero-fill gap bytes to MAX_SMB_SPARSE_ZERO_FILL
        // AND enforce both CarveBudget and per-WorkerOutput byte ceilings!
        if off > cursor {
            let gap = off - cursor;
            let rem_file = max_carve_bytes.saturating_sub(carve.total_seen());
            let rem_zero = MAX_SMB_SPARSE_ZERO_FILL.saturating_sub(zero_fill_used);
            let rem_out = output_budget_remaining.saturating_sub(carve.buffered_bytes());
            let rem_mem = budget.available().min(rem_out);
            let cap_fill = rem_file.min(rem_zero).min(rem_mem);
            let mut to_fill = usize::try_from(gap).unwrap_or(usize::MAX).min(cap_fill);
            let filled_u64 = to_fill as u64;
            while to_fill > 0 {
                let step = to_fill.min(ZERO_PAD.len());
                let avail = budget
                    .available()
                    .min(output_budget_remaining.saturating_sub(carve.buffered_bytes()));
                let delta = carve.push_bounded(&ZERO_PAD[..step], avail);
                budget.apply_delta(delta);
                zero_fill_used = zero_fill_used.saturating_add(step);
                to_fill -= step;
            }
            if filled_u64 < gap {
                carve.mark_truncated();
                break;
            }
            cursor = off;
        }
        let slice = if off < cursor {
            let skip = usize::try_from(cursor - off).unwrap_or(data.len());
            data.get(skip..).unwrap_or(&[])
        } else {
            &data
        };
        if !slice.is_empty() {
            let avail = budget
                .available()
                .min(output_budget_remaining.saturating_sub(carve.buffered_bytes()));
            let delta = carve.push_bounded(slice, avail);
            budget.apply_delta(delta);
        }
        cursor = end;
    }
    budget.release(carve.buffered_bytes());
    let finished = carve.finish(ti);
    if let Some((ref file, _)) = finished {
        *output_budget_remaining = output_budget_remaining.saturating_sub(file.bytes.len());
    }
    finished
}

fn extract_smb2_pdus(buf: &mut Vec<u8>, chunk: &[u8]) -> Vec<Vec<u8>> {
    let mut pdus = Vec::new();
    if buf.len().saturating_add(chunk.len()) > MAX_SMB_STREAM_BUF {
        buf.clear();
    }
    buf.extend_from_slice(chunk);

    let mut safety = 0usize;
    while !buf.is_empty() && safety < 32 {
        safety += 1;
        if buf.len() >= 8 && buf.first() == Some(&0x00) && buf.get(4..8) == Some(SMB2_MAGIC) {
            let nb_len = (usize::from(buf.get(1).copied().unwrap_or(0)) << 16)
                | (usize::from(buf.get(2).copied().unwrap_or(0)) << 8)
                | usize::from(buf.get(3).copied().unwrap_or(0));
            let frame_end = 4usize.saturating_add(nb_len);
            if nb_len < 64 || frame_end > MAX_SMB_STREAM_BUF {
                buf.clear();
                break;
            }
            if buf.len() < frame_end {
                break;
            }
            if let Some(msg) = buf.get(4..frame_end) {
                pdus.push(msg.to_vec());
            }
            buf.drain(..frame_end);
            continue;
        }

        if buf.starts_with(SMB2_MAGIC) {
            if buf.len() < 64 {
                break;
            }
            pdus.push(std::mem::take(buf));
            break;
        }

        if let Some(pos) = buf.windows(4).position(|w| w == SMB2_MAGIC) {
            let drain_to = if pos >= 4 && buf.get(pos - 4) == Some(&0x00) {
                pos - 4
            } else {
                pos
            };
            if drain_to > 0 {
                buf.drain(..drain_to);
            } else {
                break;
            }
        } else {
            buf.clear();
            break;
        }
    }
    pdus
}

fn extract_smb2_security_buffer(msg: &[u8], command: u16, is_response: bool) -> Option<&[u8]> {
    // SMB2 SESSION_SETUP Response: SecurityBufferOffset at 64 + 4 = 68, Length at 70.
    // SMB2 NEGOTIATE Response: SecurityBufferOffset at 64 + 56 = 120, Length at 122.
    if is_response && command == SMB2_CMD_SESSION_SETUP && msg.len() >= 72 {
        if let (Some(off), Some(len)) = (read_u16_le(msg, 68), read_u16_le(msg, 70)) {
            let start = usize::from(off);
            let l = usize::from(len);
            if l > 0
                && let Some(end) = start.checked_add(l)
                && let Some(s) = msg.get(start..end)
            {
                return Some(s);
            }
        }
    } else if is_response
        && command == SMB2_CMD_NEGOTIATE
        && msg.len() >= 124
        && let (Some(off), Some(len)) = (read_u16_le(msg, 120), read_u16_le(msg, 122))
    {
        let start = usize::from(off);
        let l = usize::from(len);
        if l > 0
            && let Some(end) = start.checked_add(l)
            && let Some(s) = msg.get(start..end)
        {
            return Some(s);
        }
    }
    // Fallback to SMB2 body slice (still strictly filtered to NTLM Type-2 CHALLENGE only).
    msg.get(64..)
}

/// Unwraps ASN.1 DER/BER SPNEGO wrappers (max depth 8) to locate an inner
/// `NTLMSSP` Type-2 `CHALLENGE` token, explicitly skipping Kerberos 5 OIDs and
/// client NTLM Type-3 `AUTHENTICATE` tokens (`R-L4-08`).
#[must_use]
pub fn extract_ntlm_type2_via_spnego(
    blob: &[u8],
    src_ip: IpAddr,
    src_port: u16,
    ts_ns: u64,
) -> Option<AssetFact> {
    if contains_subslice(blob, KERBEROS5_OID_DER) {
        // Explicit skip: never inspect or store Kerberos tickets!
        return None;
    }
    if let Some(ntlm) = unwrap_spnego_for_ntlm(blob, 0) {
        return extract_ntlm_type2_challenge_fact(ntlm, src_ip, src_port, ts_ns);
    }
    extract_ntlm_type2_challenge_fact(blob, src_ip, src_port, ts_ns)
}

fn unwrap_spnego_for_ntlm(buf: &[u8], depth: u8) -> Option<&[u8]> {
    if depth >= 8 || buf.len() < 2 {
        return None;
    }
    if buf.starts_with(NTLMSSP_SIGNATURE) {
        return Some(buf);
    }

    let mut pos = 0usize;
    let mut elems = 0usize;
    while pos + 2 <= buf.len() && elems < 16 {
        elems += 1;
        let tag = *buf.get(pos)?;
        let (val_start, val_len) = parse_asn1_len(buf, pos + 1)?;
        let val_end = val_start.checked_add(val_len)?;
        let val = buf.get(val_start..val_end)?;
        pos = val_end;

        if tag == 0x04 && val.starts_with(NTLMSSP_SIGNATURE) {
            return Some(val);
        }
        // Constructed tags (bit 0x20 set: SEQUENCE 0x30, Application 0x60, Context 0xa0..0xa3)
        if (tag & 0x20) != 0
            && let Some(found) = unwrap_spnego_for_ntlm(val, depth + 1)
        {
            return Some(found);
        }
    }
    None
}

fn parse_asn1_len(buf: &[u8], len_pos: usize) -> Option<(usize, usize)> {
    let first = *buf.get(len_pos)?;
    if (first & 0x80) == 0 {
        return Some((len_pos + 1, usize::from(first)));
    }
    let num_octets = usize::from(first & 0x7f);
    if num_octets == 0 || num_octets > 4 {
        return None;
    }
    let mut len = 0usize;
    for i in 0..num_octets {
        let b = *buf.get(len_pos + 1 + i)?;
        len = (len << 8) | usize::from(b);
    }
    Some((len_pos + 1 + num_octets, len))
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Extracts ONLY server identity/OS metadata from an `NTLMSSP` Type-2 `CHALLENGE`.
///
/// Strictly rejects Type-1 `NEGOTIATE` and Type-3 `AUTHENTICATE` messages so no
/// client NTLM response hashes or credential material are ever parsed or retained.
#[must_use]
pub fn extract_ntlm_type2_challenge_fact(
    blob: &[u8],
    src_ip: IpAddr,
    src_port: u16,
    ts_ns: u64,
) -> Option<AssetFact> {
    let pos = blob
        .windows(NTLMSSP_SIGNATURE.len())
        .position(|w| w == NTLMSSP_SIGNATURE)?;
    let ntlm = blob.get(pos..)?;
    if ntlm.len() < 32 {
        return None;
    }

    let msg_type = read_u32_le(ntlm, 8)?;
    if msg_type != NTLM_MSG_TYPE_CHALLENGE {
        // Explicitly ignore Type-1 NEGOTIATE and Type-3 AUTHENTICATE!
        return None;
    }

    let target_name_len = usize::from(read_u16_le(ntlm, 12)?);
    let target_name_off = usize::try_from(read_u32_le(ntlm, 16)?).ok()?;
    let neg_flags = read_u32_le(ntlm, 20)?;
    let is_unicode = (neg_flags & NTLMSSP_NEGOTIATE_UNICODE) != 0;

    let mut hostname: Option<String> = None;
    let mut domain: Option<String> = None;
    let mut os_hint: Option<String> = None;

    if target_name_len > 0
        && let Some(end) = target_name_off.checked_add(target_name_len)
        && let Some(raw) = ntlm.get(target_name_off..end)
    {
        let decoded = if is_unicode {
            decode_utf16le(raw)
        } else {
            Some(String::from_utf8_lossy(raw).into_owned())
        };
        if let Some(tn) = decoded
            && !tn.is_empty()
        {
            domain = Some(tn);
        }
    }

    if (neg_flags & NTLMSSP_NEGOTIATE_TARGET_INFO) != 0
        && ntlm.len() >= 48
        && let (Some(ti_len), Some(ti_off)) = (read_u16_le(ntlm, 40), read_u32_le(ntlm, 44))
    {
        let start = usize::try_from(ti_off).unwrap_or(ntlm.len());
        let end = start.saturating_add(usize::from(ti_len));
        if let Some(mut av_slice) = ntlm.get(start..end) {
            let mut nb_computer: Option<String> = None;
            let mut nb_domain: Option<String> = None;
            let mut dns_computer: Option<String> = None;
            let mut dns_domain: Option<String> = None;

            let mut steps = 0usize;
            while av_slice.len() >= 4 && steps < 32 {
                steps += 1;
                let av_id = read_u16_le(av_slice, 0).unwrap_or(0);
                let av_len = usize::from(read_u16_le(av_slice, 2).unwrap_or(0));
                if av_id == 0 {
                    break;
                }
                let Some(val_end) = 4usize.checked_add(av_len) else {
                    break;
                };
                let Some(val_bytes) = av_slice.get(4..val_end) else {
                    break;
                };
                av_slice = av_slice.get(val_end..).unwrap_or(&[]);

                match av_id {
                    1 => nb_computer = decode_utf16le(val_bytes),
                    2 => nb_domain = decode_utf16le(val_bytes),
                    3 => dns_computer = decode_utf16le(val_bytes),
                    4 => dns_domain = decode_utf16le(val_bytes),
                    _ => {}
                }
            }

            if let Some(h) = dns_computer.or(nb_computer) {
                hostname = Some(h);
            }
            if let Some(d) = dns_domain.or(nb_domain) {
                domain = Some(d);
            }
        }
    }

    if (neg_flags & NTLMSSP_NEGOTIATE_VERSION) != 0 && ntlm.len() >= 56 {
        let major = ntlm.get(48).copied().unwrap_or(0);
        let minor = ntlm.get(49).copied().unwrap_or(0);
        let build = read_u16_le(ntlm, 50).unwrap_or(0);
        if major > 0 {
            os_hint = Some(format!("Windows {major}.{minor}.{build}"));
        }
    }

    if hostname.is_none() && domain.is_none() && os_hint.is_none() {
        return None;
    }

    Some(AssetFact {
        ip: src_ip,
        source: AssetFactSource::SmbNtlmChallenge,
        hostname,
        domain,
        os_hint,
        service_banner: Some("SMB2/NTLMSSP".to_string()),
        dhcp_fingerprint: None,
        observed_port: Some(src_port),
        ts_ns,
    })
}

/// Parsed FTP control-channel information.
#[derive(Debug, Default)]
pub struct FtpControlEvent {
    pub banner_fact: Option<AssetFact>,
    pub transfer_filename: Option<String>,
}

/// Parses an FTP control-channel payload (`220` banner, `RETR`/`STOR` filename).
#[must_use]
pub fn parse_ftp_control(
    payload: &[u8],
    src_ip: IpAddr,
    src_port: u16,
    ts_ns: u64,
) -> FtpControlEvent {
    let mut ev = FtpControlEvent::default();
    let text = String::from_utf8_lossy(payload);
    for raw_line in text.lines().take(16) {
        let line = raw_line.trim();
        if (line.starts_with("220 ") || line.starts_with("220-")) && ev.banner_fact.is_none() {
            ev.banner_fact = Some(AssetFact {
                ip: src_ip,
                source: AssetFactSource::FtpBanner,
                hostname: None,
                domain: None,
                os_hint: None,
                service_banner: Some(line.to_string()),
                dhcp_fingerprint: None,
                observed_port: Some(src_port),
                ts_ns,
            });
        }
        if let Some(arg) = line
            .strip_prefix("RETR ")
            .or_else(|| line.strip_prefix("STOR "))
            .or_else(|| line.strip_prefix("retr "))
            .or_else(|| line.strip_prefix("stor "))
        {
            let fname = arg.trim();
            if !fname.is_empty() {
                ev.transfer_filename = Some(fname.to_string());
            }
        }
    }
    ev
}

/// Quick structural check for TFTP (`RRQ`/`WRQ`, or `DATA`/`ACK` on port 69).
#[must_use]
pub fn looks_like_tftp(payload: &[u8], src_port: u16, dst_port: u16) -> bool {
    if payload.len() < 4 {
        return false;
    }
    let opcode = read_u16_be(payload, 0).unwrap_or(0);
    match opcode {
        1 | 2 => {
            let rest = payload.get(2..).unwrap_or(&[]);
            let Some(nul1) = rest.iter().position(|&b| b == 0) else {
                return false;
            };
            if nul1 == 0 {
                return false;
            }
            let after_fname = rest.get(nul1 + 1..).unwrap_or(&[]);
            let Some(nul2) = after_fname.iter().position(|&b| b == 0) else {
                return false;
            };
            let mode = after_fname.get(..nul2).unwrap_or(&[]);
            mode.eq_ignore_ascii_case(b"octet")
                || mode.eq_ignore_ascii_case(b"netascii")
                || mode.eq_ignore_ascii_case(b"mail")
        }
        3 | 4 if src_port == 69 || dst_port == 69 => true,
        _ => false,
    }
}

/// Stateful TFTP session tracker carving `DATA` (opcode 3) blocks.
#[derive(Debug, Default)]
pub struct TftpSessionState {
    pub filename: Option<String>,
    last_block: u16,
    carve: Option<ActiveCarve>,
}

impl TftpSessionState {
    #[must_use]
    pub fn has_active_carve(&self) -> bool {
        self.carve.is_some()
    }

    #[must_use]
    pub fn buffered_carve_bytes(&self) -> usize {
        self.carve.as_ref().map_or(0, ActiveCarve::buffered_bytes)
    }

    pub fn feed(
        &mut self,
        payload: &[u8],
        community_id: &str,
        max_carve_bytes: usize,
        ti: &ThreatIntelDb,
    ) -> Option<(ExtractedFile, bool)> {
        let mut local_used = self.buffered_carve_bytes();
        let mut budget = CarveBudget::new(&mut local_used, usize::MAX);
        self.feed_with_budget(payload, community_id, max_carve_bytes, &mut budget, ti)
    }

    pub(crate) fn feed_with_budget(
        &mut self,
        payload: &[u8],
        community_id: &str,
        max_carve_bytes: usize,
        budget: &mut CarveBudget<'_>,
        ti: &ThreatIntelDb,
    ) -> Option<(ExtractedFile, bool)> {
        let opcode = read_u16_be(payload, 0)?;
        match opcode {
            1 | 2 => {
                let rest = payload.get(2..)?;
                let nul1 = rest.iter().position(|&b| b == 0)?;
                let fname = String::from_utf8_lossy(rest.get(..nul1)?).into_owned();
                if !fname.is_empty() {
                    self.filename = Some(fname);
                }
                self.last_block = 0;
                None
            }
            3 => {
                let block_num = read_u16_be(payload, 2)?;
                let data = payload.get(4..)?;
                if block_num == self.last_block && block_num != 0 {
                    return None;
                }
                self.last_block = block_num;
                let carve = self.carve.get_or_insert_with(|| {
                    ActiveCarve::new(
                        AppProtocol::Tftp,
                        community_id.to_string(),
                        self.filename.clone(),
                        max_carve_bytes,
                    )
                });
                let delta = carve.push_bounded(data, budget.available());
                budget.apply_delta(delta);
                if data.len() < 512 {
                    return self.carve.take().and_then(|c| {
                        budget.release(c.buffered_bytes());
                        c.finish(ti)
                    });
                }
                None
            }
            _ => None,
        }
    }

    pub fn finalize_on_close(&mut self, ti: &ThreatIntelDb) -> Option<(ExtractedFile, bool)> {
        self.carve.take().and_then(|c| c.finish(ti))
    }
}

fn read_u16_le(buf: &[u8], offset: usize) -> Option<u16> {
    let b0 = *buf.get(offset)?;
    let b1 = *buf.get(offset.checked_add(1)?)?;
    Some(u16::from_le_bytes([b0, b1]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let b0 = *buf.get(offset)?;
    let b1 = *buf.get(offset.checked_add(1)?)?;
    let b2 = *buf.get(offset.checked_add(2)?)?;
    let b3 = *buf.get(offset.checked_add(3)?)?;
    Some(u32::from_le_bytes([b0, b1, b2, b3]))
}

fn read_u64_le(buf: &[u8], offset: usize) -> Option<u64> {
    let slice = offset.checked_add(8).and_then(|end| buf.get(offset..end))?;
    <[u8; 8]>::try_from(slice).ok().map(u64::from_le_bytes)
}

fn decode_utf16le(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[b0, b1]| u16::from_le_bytes([b0, b1]))
        .collect();
    let s = String::from_utf16_lossy(&units)
        .trim_matches('\0')
        .to_string();
    if s.is_empty() { None } else { Some(s) }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::carver::FileMagicKind;
    use std::net::Ipv4Addr;

    fn encode_utf16le(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() * 2);
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out
    }

    fn asn1_wrap(tag: u8, inner: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if inner.len() < 128 {
            out.push(inner.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(inner.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(inner);
        out
    }

    pub(crate) fn build_ntlm_type2_challenge_smb2(
        nb_computer: &str,
        dns_domain: &str,
        major: u8,
        minor: u8,
        build: u16,
    ) -> Vec<u8> {
        let mut av_pairs = Vec::new();
        let comp_u16 = encode_utf16le(nb_computer);
        av_pairs.extend_from_slice(&1u16.to_le_bytes());
        av_pairs.extend_from_slice(&(comp_u16.len() as u16).to_le_bytes());
        av_pairs.extend_from_slice(&comp_u16);

        let dom_u16 = encode_utf16le(dns_domain);
        av_pairs.extend_from_slice(&4u16.to_le_bytes());
        av_pairs.extend_from_slice(&(dom_u16.len() as u16).to_le_bytes());
        av_pairs.extend_from_slice(&dom_u16);

        av_pairs.extend_from_slice(&0u16.to_le_bytes());
        av_pairs.extend_from_slice(&0u16.to_le_bytes());

        let mut ntlm = Vec::new();
        ntlm.extend_from_slice(NTLMSSP_SIGNATURE);
        ntlm.extend_from_slice(&NTLM_MSG_TYPE_CHALLENGE.to_le_bytes());
        let target_u16 = encode_utf16le("CORP");
        let target_off = 56u32;
        ntlm.extend_from_slice(&(target_u16.len() as u16).to_le_bytes());
        ntlm.extend_from_slice(&(target_u16.len() as u16).to_le_bytes());
        ntlm.extend_from_slice(&target_off.to_le_bytes());
        let flags =
            NTLMSSP_NEGOTIATE_UNICODE | NTLMSSP_NEGOTIATE_TARGET_INFO | NTLMSSP_NEGOTIATE_VERSION;
        ntlm.extend_from_slice(&flags.to_le_bytes());
        ntlm.extend_from_slice(&[0xaa; 16]);
        let ti_off = target_off + target_u16.len() as u32;
        ntlm.extend_from_slice(&(av_pairs.len() as u16).to_le_bytes());
        ntlm.extend_from_slice(&(av_pairs.len() as u16).to_le_bytes());
        ntlm.extend_from_slice(&ti_off.to_le_bytes());
        ntlm.push(major);
        ntlm.push(minor);
        ntlm.extend_from_slice(&build.to_le_bytes());
        ntlm.extend_from_slice(&[0, 0, 0, 15]);
        ntlm.extend_from_slice(&target_u16);
        ntlm.extend_from_slice(&av_pairs);

        // Wrap in SPNEGO ASN.1 NegTokenResp -> responseToken OCTET STRING!
        let spnego = asn1_wrap(
            0xa1,
            &asn1_wrap(0x30, &asn1_wrap(0xa2, &asn1_wrap(0x04, &ntlm))),
        );

        let mut smb = vec![0u8; 64 + 8];
        smb[0..4].copy_from_slice(SMB2_MAGIC);
        smb[12..14].copy_from_slice(&SMB2_CMD_SESSION_SETUP.to_le_bytes());
        smb[16..20].copy_from_slice(&SMB2_FLAG_SERVER_TO_REDIR.to_le_bytes());
        smb[68..70].copy_from_slice(&72u16.to_le_bytes());
        smb[70..72].copy_from_slice(&(spnego.len() as u16).to_le_bytes());
        smb.extend_from_slice(&spnego);

        let mut framed = Vec::with_capacity(4 + smb.len());
        let len = smb.len() as u32;
        framed.push(0x00);
        framed.push(((len >> 16) & 0xff) as u8);
        framed.push(((len >> 8) & 0xff) as u8);
        framed.push((len & 0xff) as u8);
        framed.extend_from_slice(&smb);
        framed
    }

    pub(crate) fn build_ntlm_type3_authenticate_smb2(secret_nt_hash_marker: &[u8]) -> Vec<u8> {
        let mut ntlm = Vec::new();
        ntlm.extend_from_slice(NTLMSSP_SIGNATURE);
        ntlm.extend_from_slice(&3u32.to_le_bytes());
        ntlm.extend_from_slice(&[0u8; 52]);
        ntlm.extend_from_slice(secret_nt_hash_marker);

        let mut smb = vec![0u8; 64];
        smb[0..4].copy_from_slice(SMB2_MAGIC);
        smb[12..14].copy_from_slice(&SMB2_CMD_SESSION_SETUP.to_le_bytes());
        smb.extend_from_slice(&ntlm);

        let mut framed = Vec::with_capacity(4 + smb.len());
        let len = smb.len() as u32;
        framed.push(0x00);
        framed.push(((len >> 16) & 0xff) as u8);
        framed.push(((len >> 8) & 0xff) as u8);
        framed.push((len & 0xff) as u8);
        framed.extend_from_slice(&smb);
        framed
    }

    #[test]
    fn smb2_spnego_type2_compound_ooo_write_and_read_pairing() {
        let mut st = Smb2SessionState::default();
        let ti = ThreatIntelDb::default();
        let srv_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 20));
        let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 99));

        // 1. SPNEGO-wrapped Type-2 CHALLENGE extracts host/domain/OS; Type-3 ignored.
        let type2 = build_ntlm_type2_challenge_smb2("DC01", "corp.example", 10, 0, 20348);
        let out2 = st.feed(
            FlowDirection::ServerToClient,
            &type2,
            srv_ip,
            445,
            "1:smb",
            1_000,
            1_048_576,
            &ti,
        );
        assert_eq!(out2.asset_facts.len(), 1);
        assert_eq!(out2.asset_facts[0].hostname.as_deref(), Some("DC01"));
        assert_eq!(out2.asset_facts[0].domain.as_deref(), Some("corp.example"));
        assert_eq!(
            out2.asset_facts[0].os_hint.as_deref(),
            Some("Windows 10.0.20348")
        );

        let type3 = build_ntlm_type3_authenticate_smb2(b"SUPER_SECRET_NTLMV2_RESPONSE_HASH");
        let out3 = st.feed(
            FlowDirection::ClientToServer,
            &type3,
            cli_ip,
            51234,
            "1:smb",
            2_000,
            1_048_576,
            &ti,
        );
        assert!(out3.asset_facts.is_empty());

        // 2. Compound SMB2 PDU: WRITE chunk #2 (offset 4) + WRITE chunk #1 (offset 0) + CLOSE!
        let fid: [u8; 16] = [7u8; 16];
        let mk_write = |off: u64, payload: &[u8], has_next: bool| -> Vec<u8> {
            let mut cmd = vec![0u8; 64 + 48];
            cmd[0..4].copy_from_slice(SMB2_MAGIC);
            cmd[12..14].copy_from_slice(&SMB2_CMD_WRITE.to_le_bytes());
            let data_off = cmd.len() as u16;
            cmd[66..68].copy_from_slice(&data_off.to_le_bytes());
            cmd[68..72].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            cmd[72..80].copy_from_slice(&off.to_le_bytes());
            cmd[80..96].copy_from_slice(&fid);
            cmd.extend_from_slice(payload);
            while !cmd.len().is_multiple_of(8) {
                cmd.push(0);
            }
            if has_next {
                let nc = cmd.len() as u32;
                cmd[20..24].copy_from_slice(&nc.to_le_bytes());
            }
            cmd
        };
        let mut close_cmd = vec![0u8; 64 + 24];
        close_cmd[0..4].copy_from_slice(SMB2_MAGIC);
        close_cmd[12..14].copy_from_slice(&SMB2_CMD_CLOSE.to_le_bytes());
        close_cmd[72..88].copy_from_slice(&fid);

        let mut compound = Vec::new();
        compound.extend_from_slice(&mk_write(4, b"BODY_PART2", true));
        compound.extend_from_slice(&mk_write(0, b"\x7fELF", true));
        compound.extend_from_slice(&close_cmd);

        let mut nb = vec![0, 0, (compound.len() >> 8) as u8, compound.len() as u8];
        nb.extend_from_slice(&compound);

        let out_cmp = st.feed(
            FlowDirection::ClientToServer,
            &nb,
            cli_ip,
            51234,
            "1:smb",
            3_000,
            1_048_576,
            &ti,
        );
        assert_eq!(out_cmp.carved_files.len(), 1);
        assert_eq!(out_cmp.carved_files[0].0.kind, Some(FileMagicKind::Elf));
        assert_eq!(out_cmp.carved_files[0].0.bytes, b"\x7fELFBODY_PART2");

        // 3. READ request + READ response paired via MessageId.
        let fid_r: [u8; 16] = [9u8; 16];
        let mut read_req = vec![0u8; 64 + 48];
        read_req[0..4].copy_from_slice(SMB2_MAGIC);
        read_req[12..14].copy_from_slice(&SMB2_CMD_READ.to_le_bytes());
        read_req[24..32].copy_from_slice(&42u64.to_le_bytes()); // MessageId = 42
        read_req[72..80].copy_from_slice(&0u64.to_le_bytes()); // Offset = 0
        read_req[80..96].copy_from_slice(&fid_r);

        let mut read_resp = vec![0u8; 64 + 16];
        read_resp[0..4].copy_from_slice(SMB2_MAGIC);
        read_resp[12..14].copy_from_slice(&SMB2_CMD_READ.to_le_bytes());
        read_resp[16..20].copy_from_slice(&SMB2_FLAG_SERVER_TO_REDIR.to_le_bytes());
        read_resp[24..32].copy_from_slice(&42u64.to_le_bytes());
        read_resp[66] = 80; // DataOffset
        read_resp[68..72].copy_from_slice(&12u32.to_le_bytes());
        read_resp.extend_from_slice(b"#!/bin/sh\nid");

        let _ = st.feed(
            FlowDirection::ClientToServer,
            &read_req,
            cli_ip,
            51234,
            "1:smb",
            4_000,
            1_048_576,
            &ti,
        );
        let _ = st.feed(
            FlowDirection::ServerToClient,
            &read_resp,
            srv_ip,
            445,
            "1:smb",
            4_500,
            1_048_576,
            &ti,
        );
        let finalized = st.finalize_all("1:smb", 1_048_576, &ti);
        assert_eq!(finalized.len(), 1);
        assert_eq!(finalized[0].0.kind, Some(FileMagicKind::Script));
        assert_eq!(finalized[0].0.bytes, b"#!/bin/sh\nid");

        // R-L4-C14: Standard Windows 1 MiB SMB2 WRITE PDU (1_048_576 B) is NOT dropped,
        // duplicate offsets do NOT double-count budget, sparse offset gaps zero-fill cleanly,
        // and CLOSE cleans up file_names.
        let mut st_big = Smb2SessionState::default();
        let fid_big: [u8; 16] = [0x42u8; 16];
        let mut one_mib = vec![b'P'; 1_048_576];
        one_mib[0..4].copy_from_slice(b"\x7fELF");
        let mut write_1m = vec![0u8; 64 + 48];
        write_1m[0..4].copy_from_slice(SMB2_MAGIC);
        write_1m[12..14].copy_from_slice(&SMB2_CMD_WRITE.to_le_bytes());
        let data_off = write_1m.len() as u16;
        write_1m[66..68].copy_from_slice(&data_off.to_le_bytes());
        write_1m[68..72].copy_from_slice(&(one_mib.len() as u32).to_le_bytes());
        write_1m[72..80].copy_from_slice(&0u64.to_le_bytes());
        write_1m[80..96].copy_from_slice(&fid_big);
        write_1m.extend_from_slice(&one_mib);

        let mut nb_1m = Vec::with_capacity(4 + write_1m.len());
        let nb_len = write_1m.len() as u32;
        nb_1m.push(0x00);
        nb_1m.push(((nb_len >> 16) & 0xff) as u8);
        nb_1m.push(((nb_len >> 8) & 0xff) as u8);
        nb_1m.push((nb_len & 0xff) as u8);
        nb_1m.extend_from_slice(&write_1m);

        let mut used = 0usize;
        let mut out_budget = 4 * 1024 * 1024;
        // Feed in 2 TCP segments AND send duplicate WRITE at offset 0.
        {
            let mut budget = CarveBudget::new(&mut used, 4 * 1024 * 1024);
            let _ = st_big.feed_with_budget(
                FlowDirection::ClientToServer,
                &nb_1m[..500_000],
                cli_ip,
                51234,
                "1:smb1m",
                10_000,
                2 * 1024 * 1024,
                &mut budget,
                &mut out_budget,
                &ti,
            );
            let _ = st_big.feed_with_budget(
                FlowDirection::ClientToServer,
                &nb_1m[500_000..],
                cli_ip,
                51234,
                "1:smb1m",
                10_001,
                2 * 1024 * 1024,
                &mut budget,
                &mut out_budget,
                &ti,
            );
        }
        assert_eq!(st_big.buffered_carve_bytes(), 1_048_576);
        assert_eq!(used, 1_048_576);
        // Duplicate WRITE at offset 0 MUST NOT double-count asm.total_bytes or global budget!
        {
            let mut budget = CarveBudget::new(&mut used, 4 * 1024 * 1024);
            let _ = st_big.feed_with_budget(
                FlowDirection::ClientToServer,
                &nb_1m,
                cli_ip,
                51234,
                "1:smb1m",
                10_002,
                2 * 1024 * 1024,
                &mut budget,
                &mut out_budget,
                &ti,
            );
        }
        assert_eq!(st_big.buffered_carve_bytes(), 1_048_576);
        assert_eq!(used, 1_048_576);

        let fin_1m = {
            let mut budget = CarveBudget::new(&mut used, 4 * 1024 * 1024);
            st_big.finalize_all_with_budget(
                "1:smb1m",
                2 * 1024 * 1024,
                &mut budget,
                &mut out_budget,
                &ti,
            )
        };
        assert_eq!(fin_1m.len(), 1);
        assert_eq!(fin_1m[0].0.bytes.len(), 1_048_576);
        assert_eq!(used, 0);

        // Sparse offset gap zero-fill in finalize_assembly (e.g. MZ at 0..4, PE\0\0 at 64..68).
        let mut sparse_asm = SmbFileAssembly {
            filename: Some("sparse.exe".into()),
            chunks: BTreeMap::new(),
            total_bytes: 12,
        };
        sparse_asm.chunks.insert(0, b"MZ\x90\x00".to_vec());
        sparse_asm
            .chunks
            .insert(60, [64u32.to_le_bytes().as_slice(), b"PE\0\0"].concat());
        let mut sparse_used = 0usize;
        let mut sparse_out_budget = 1_048_576;
        let (sparse_file, _) = {
            let mut sparse_budget = CarveBudget::new(&mut sparse_used, 1_048_576);
            finalize_assembly(
                sparse_asm,
                "1:sparse",
                1_048_576,
                &mut sparse_budget,
                &mut sparse_out_budget,
                &ti,
            )
            .expect("sparse PE")
        };
        assert_eq!(sparse_file.kind, Some(FileMagicKind::Pe));
        assert!(!sparse_file.truncated);
        assert_eq!(sparse_file.bytes.len(), 68);
        assert!(sparse_file.bytes[4..60].iter().all(|&b| b == 0));
        assert_eq!(sparse_used, 0);
    }

    #[test]
    fn rev_h17_smb2_sparse_16mib_gap_caps_zero_fill_marks_truncated_and_preserves_budget() {
        let mut st = Smb2SessionState::default();
        let ti = ThreatIntelDb::default();
        let cli_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 99));
        let fid: [u8; 16] = [0x99u8; 16];

        let mk_nb_write = |off: u64, payload: &[u8]| -> Vec<u8> {
            let mut cmd = vec![0u8; 64 + 48];
            cmd[0..4].copy_from_slice(SMB2_MAGIC);
            cmd[12..14].copy_from_slice(&SMB2_CMD_WRITE.to_le_bytes());
            let data_off = cmd.len() as u16;
            cmd[66..68].copy_from_slice(&data_off.to_le_bytes());
            cmd[68..72].copy_from_slice(&(payload.len() as u32).to_le_bytes());
            cmd[72..80].copy_from_slice(&off.to_le_bytes());
            cmd[80..96].copy_from_slice(&fid);
            cmd.extend_from_slice(payload);
            let nb_len = cmd.len() as u32;
            let mut nb = vec![
                0x00,
                ((nb_len >> 16) & 0xff) as u8,
                ((nb_len >> 8) & 0xff) as u8,
                (nb_len & 0xff) as u8,
            ];
            nb.extend_from_slice(&cmd);
            nb
        };

        let w0 = mk_nb_write(0, b"MZ\x90\x00");
        let w_far = mk_nb_write((16 * 1024 * 1024) - 1, b"X");

        let mut used = 0usize;
        let mut out_budget = 16 * 1024 * 1024;
        {
            let mut budget = CarveBudget::new(&mut used, 16 * 1024 * 1024);
            let _ = st.feed_with_budget(
                FlowDirection::ClientToServer,
                &w0,
                cli_ip,
                51234,
                "1:smb-sparse-oom",
                1_000,
                16 * 1024 * 1024,
                &mut budget,
                &mut out_budget,
                &ti,
            );
            let _ = st.feed_with_budget(
                FlowDirection::ClientToServer,
                &w_far,
                cli_ip,
                51234,
                "1:smb-sparse-oom",
                1_001,
                16 * 1024 * 1024,
                &mut budget,
                &mut out_budget,
                &ti,
            );
        }
        assert_eq!(used, 5, "only raw written bytes consume live CarveBudget");
        assert_eq!(st.buffered_carve_bytes(), 5);

        let finalized = {
            let mut budget = CarveBudget::new(&mut used, 16 * 1024 * 1024);
            st.finalize_all_with_budget(
                "1:smb-sparse-oom",
                16 * 1024 * 1024,
                &mut budget,
                &mut out_budget,
                &ti,
            )
        };
        assert_eq!(finalized.len(), 1);
        let (file, _) = &finalized[0];
        assert!(
            file.truncated,
            "sparse gap > MAX_SMB_SPARSE_ZERO_FILL must mark truncated"
        );
        assert!(
            file.bytes.len() <= 4 + MAX_SMB_SPARSE_ZERO_FILL,
            "materialized bytes {} exceeded 4 + MAX_SMB_SPARSE_ZERO_FILL",
            file.bytes.len()
        );
        assert_eq!(
            used, 0,
            "global CarveBudget must return to 0 after finalize_all"
        );
        assert_eq!(st.buffered_carve_bytes(), 0);
        assert_eq!(
            out_budget,
            (16 * 1024 * 1024) - file.bytes.len(),
            "output budget must account for materialized carved file bytes"
        );
    }
}
