//! Stateful HTTP/1.x parser with `PairTimeout` request-response pairing,
//! `HEAD`/`100`/`204`/`304` bodyless framing, HTTP request/response smuggling
//! detection (`builtin.http.smuggling_anomaly`), `Content-Length` & chunked
//! transfer-encoding (with chunk extensions) + bounded streaming `flate2`
//! `gzip`/`deflate` decoding (capped at `max_carve_file_bytes` & 100x ratio),
//! and strictly neutral `xdr_http_header_fp` metadata.

use std::collections::{HashSet, VecDeque};
use std::io::{self, Write};

use flate2::write::{DeflateDecoder, GzDecoder, ZlibDecoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::carver::{ActiveCarve, CarveBudget, ExtractedFile, hex_lower};
use crate::matcher::ThreatIntelDb;
use crate::protocols::AppProtocol;
use crate::reassembly::FlowDirection;

/// Maximum buffered HTTP header block size per direction (`16 KiB`).
const MAX_HTTP_HEADER_BUF: usize = 16_384;
/// Maximum pipelined pending requests retained per TCP session.
const MAX_PENDING_REQUESTS: usize = 16;
/// Target chunk size for streaming decompressed HTTP body inspection (`64 KiB`, `R-L4-C07`).
const MAX_DECODED_INSPECT_CHUNK: usize = 65_536;
/// Sliding overlap retained across consecutive decompressed HTTP chunks so
/// cross-chunk DPI patterns match without dropping body tails (`R-L4-C07`).
const DECODE_OVERLAP_BYTES: usize = 256;
/// Hard anti-gzip-bomb decompression expansion ratio ceiling (`100x`).
const MAX_DECOMPRESSION_RATIO: usize = 100;
/// Maximum HTTP framing loop iterations per `feed` call before carrying remaining
/// bytes safely inside the bounded direction buffer (`R-L4-C07`).
const MAX_HTTP_FEED_ITERATIONS: usize = 512;
/// Maximum recent HTTP messages retained for per-message rule deduplication (`REV-M09`).
const MAX_TRACKED_MSG_DEDUP: usize = 32;

/// Paired or timed-out HTTP/1.x transaction emitted in [`crate::WorkerOutput::http_events`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpTransaction {
    pub community_id: String,
    pub method: Option<String>,
    pub uri: Option<String>,
    pub host: Option<String>,
    pub user_agent: Option<String>,
    pub status: Option<u16>,
    pub content_type: Option<String>,
    pub server_header: Option<String>,
    pub request_bytes: usize,
    pub response_bytes: usize,
    /// Neutral HTTP header metadata fingerprint (non-FoxIO).
    pub xdr_http_header_fp: Option<String>,
    pub timed_out: bool,
    pub request_ts_ns: u64,
    pub response_ts_ns: Option<u64>,
}

/// Output produced by feeding one HTTP stream chunk into [`HttpSessionState`].
#[derive(Debug, Default)]
pub struct HttpFeedOutcome {
    pub transactions: Vec<HttpTransaction>,
    pub carved_files: Vec<(ExtractedFile, bool)>,
    pub decoded_bodies: Vec<Vec<u8>>,
    /// Parallel HTTP message IDs corresponding 1:1 with `decoded_bodies` for per-message
    /// chunk-overlap rule deduplication (`REV-M09`).
    pub(crate) decoded_body_msg_ids: Vec<u64>,
    /// Set when all bytes fed in this call belonged to a single HTTP message (`REV-M09`).
    pub(crate) single_msg_id: Option<u64>,
    pub smuggling_anomalies: Vec<String>,
    pub observed_host: Option<String>,
    pub observed_server_banner: Option<String>,
}

#[derive(Debug, Clone)]
struct PendingHttpRequest {
    method: String,
    is_head: bool,
    uri: String,
    host: Option<String>,
    user_agent: Option<String>,
    xdr_http_header_fp: String,
    request_bytes: usize,
    request_ts_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContentEncoding {
    Identity,
    Gzip,
    Deflate,
}

#[derive(Debug, Default)]
struct BoundedDecompressSink {
    carve: Option<ActiveCarve>,
    collect_inspect: bool,
    ready_inspect_chunks: Vec<Vec<u8>>,
    pending_inspect: Vec<u8>,
    has_new_inspect_bytes: bool,
    compressed_in: usize,
    decompressed_out: usize,
    max_output_bytes: usize,
    global_carve_avail: usize,
    bomb_detected: bool,
    corrupt_stream: bool,
}

impl BoundedDecompressSink {
    fn new(carve: Option<ActiveCarve>, collect_inspect: bool, max_output_bytes: usize) -> Self {
        Self {
            carve,
            collect_inspect,
            ready_inspect_chunks: Vec::new(),
            pending_inspect: Vec::new(),
            has_new_inspect_bytes: false,
            compressed_in: 0,
            decompressed_out: 0,
            max_output_bytes,
            global_carve_avail: usize::MAX,
            bomb_detected: false,
            corrupt_stream: false,
        }
    }

    #[inline]
    fn carve_buffered_bytes(&self) -> usize {
        self.carve.as_ref().map_or(0, ActiveCarve::buffered_bytes)
    }

    /// Extracts all accumulated carve state, decompressed inspect buffers, and
    /// anomaly flags via `std::mem::take` BEFORE dropping or finishing a flate2
    /// decoder so corrupt/truncated trailers never discard rescued data (`R-L4-C07`).
    fn take_state(&mut self) -> Self {
        std::mem::take(self)
    }

    fn note_compressed_input(&mut self, len: usize) {
        self.compressed_in = self.compressed_in.saturating_add(len);
    }

    fn flush_inspect_chunk(&mut self) {
        if !self.has_new_inspect_bytes || self.pending_inspect.is_empty() {
            return;
        }
        let emitted = std::mem::take(&mut self.pending_inspect);
        let ov_start = emitted.len().saturating_sub(DECODE_OVERLAP_BYTES);
        if let Some(tail) = emitted.get(ov_start..) {
            self.pending_inspect.extend_from_slice(tail);
        }
        self.has_new_inspect_bytes = false;
        self.ready_inspect_chunks.push(emitted);
    }

    /// Drains ONLY full 64 KiB boundary chunks already flushed into `ready_inspect_chunks`
    /// without forcing premature tiny per-write flushes (`REV-M09`).
    fn drain_ready_inspect_chunks(&mut self, out: &mut Vec<Vec<u8>>) {
        if !self.collect_inspect {
            return;
        }
        out.append(&mut self.ready_inspect_chunks);
    }

    /// Flushes any pending tail bytes (used ONLY at end-of-segment, decoder halt, or EOF)
    /// and drains all ready chunks (`REV-M09`).
    fn flush_and_drain_inspect_chunks(&mut self, out: &mut Vec<Vec<u8>>) {
        if !self.collect_inspect {
            return;
        }
        self.flush_inspect_chunk();
        out.append(&mut self.ready_inspect_chunks);
    }

    fn push_decoded(&mut self, data: &[u8]) -> bool {
        if self.bomb_detected || data.is_empty() {
            return !self.bomb_detected;
        }
        let next_out = self.decompressed_out.saturating_add(data.len());
        let ratio_cap = self
            .compressed_in
            .max(64)
            .saturating_mul(MAX_DECOMPRESSION_RATIO);
        if next_out > self.max_output_bytes || next_out > ratio_cap {
            self.bomb_detected = true;
            return false;
        }
        self.decompressed_out = next_out;
        if let Some(c) = self.carve.as_mut() {
            let delta = c.push_bounded(data, self.global_carve_avail);
            if delta >= 0 {
                self.global_carve_avail = self.global_carve_avail.saturating_sub(delta as usize);
            } else {
                self.global_carve_avail =
                    self.global_carve_avail.saturating_add(delta.unsigned_abs());
            }
        }
        if self.collect_inspect {
            let mut off = 0usize;
            while off < data.len() {
                let space = MAX_DECODED_INSPECT_CHUNK.saturating_sub(self.pending_inspect.len());
                if space == 0 {
                    self.flush_inspect_chunk();
                    continue;
                }
                let take = space.min(data.len() - off);
                if let Some(slice) = data.get(off..off + take) {
                    self.pending_inspect.extend_from_slice(slice);
                    self.has_new_inspect_bytes = true;
                }
                off += take;
                if self.pending_inspect.len() >= MAX_DECODED_INSPECT_CHUNK {
                    self.flush_inspect_chunk();
                }
            }
        }
        true
    }
}

impl Write for BoundedDecompressSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.push_decoded(buf) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "decompression ratio or byte limit exceeded",
            ));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum BodyDecoder {
    Identity(BoundedDecompressSink),
    Gzip(Box<GzDecoder<BoundedDecompressSink>>),
    DeflatePending(Option<BoundedDecompressSink>),
    Zlib(Box<ZlibDecoder<BoundedDecompressSink>>),
    DeflateRaw(Box<DeflateDecoder<BoundedDecompressSink>>),
    Halted(BoundedDecompressSink),
}

impl std::fmt::Debug for BodyDecoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Identity(_) => f.write_str("BodyDecoder::Identity"),
            Self::Gzip(_) => f.write_str("BodyDecoder::Gzip"),
            Self::DeflatePending(_) => f.write_str("BodyDecoder::DeflatePending"),
            Self::Zlib(_) => f.write_str("BodyDecoder::Zlib"),
            Self::DeflateRaw(_) => f.write_str("BodyDecoder::DeflateRaw"),
            Self::Halted(_) => f.write_str("BodyDecoder::Halted"),
        }
    }
}

impl BodyDecoder {
    fn new(enc: ContentEncoding, carve: Option<ActiveCarve>, max_output_bytes: usize) -> Self {
        let collect_inspect = enc != ContentEncoding::Identity;
        let sink = BoundedDecompressSink::new(carve, collect_inspect, max_output_bytes);
        match enc {
            ContentEncoding::Identity => Self::Identity(sink),
            ContentEncoding::Gzip => Self::Gzip(Box::new(GzDecoder::new(sink))),
            ContentEncoding::Deflate => Self::DeflatePending(Some(sink)),
        }
    }

    fn has_carve(&self) -> bool {
        match self {
            Self::Identity(s) | Self::Halted(s) => s.carve.is_some(),
            Self::Gzip(d) => d.get_ref().carve.is_some(),
            Self::Zlib(d) => d.get_ref().carve.is_some(),
            Self::DeflateRaw(d) => d.get_ref().carve.is_some(),
            Self::DeflatePending(s) => s.as_ref().is_some_and(|x| x.carve.is_some()),
        }
    }

    fn carve_buffered_bytes(&self) -> usize {
        match self {
            Self::Identity(s) | Self::Halted(s) => s.carve_buffered_bytes(),
            Self::Gzip(d) => d.get_ref().carve_buffered_bytes(),
            Self::Zlib(d) => d.get_ref().carve_buffered_bytes(),
            Self::DeflateRaw(d) => d.get_ref().carve_buffered_bytes(),
            Self::DeflatePending(s) => s
                .as_ref()
                .map_or(0, BoundedDecompressSink::carve_buffered_bytes),
        }
    }

    fn feed(&mut self, chunk: &[u8], budget: &mut CarveBudget<'_>, out_decoded: &mut Vec<Vec<u8>>) {
        if chunk.is_empty() {
            return;
        }
        // Choose zlib vs raw deflate from the first 2 bytes of the stream.
        if let Self::DeflatePending(slot) = self
            && let Some(sink) = slot.take()
        {
            let looks_zlib = chunk.len() >= 2 && {
                let b0 = chunk.first().copied().unwrap_or(0);
                let b1 = chunk.get(1).copied().unwrap_or(0);
                (b0 & 0x0f) == 8
                    && (b0 >> 4) <= 7
                    && u16::from_be_bytes([b0, b1]).is_multiple_of(31)
            };
            *self = if looks_zlib {
                Self::Zlib(Box::new(ZlibDecoder::new(sink)))
            } else {
                Self::DeflateRaw(Box::new(DeflateDecoder::new(sink)))
            };
        }

        let before = self.carve_buffered_bytes();
        let avail = budget.available();

        match self {
            Self::Identity(sink) => {
                sink.global_carve_avail = avail;
                sink.note_compressed_input(chunk.len());
                let _ = sink.push_decoded(chunk);
            }
            Self::Gzip(dec) => {
                dec.get_mut().global_carve_avail = avail;
                dec.get_mut().note_compressed_input(chunk.len());
                if dec.write_all(chunk).is_err() {
                    // R-L4-C07: Rescue already-decompressed bytes and ActiveCarve via
                    // std::mem::take BEFORE dropping the failing decoder!
                    let mut rescued = dec.get_mut().take_state();
                    if !rescued.bomb_detected {
                        rescued.corrupt_stream = true;
                    }
                    rescued.flush_and_drain_inspect_chunks(out_decoded);
                    *self = Self::Halted(rescued);
                } else {
                    // REV-M09: Only drain completed 64 KiB boundary chunks during writes.
                    dec.get_mut().drain_ready_inspect_chunks(out_decoded);
                }
            }
            Self::Zlib(dec) => {
                dec.get_mut().global_carve_avail = avail;
                dec.get_mut().note_compressed_input(chunk.len());
                if dec.write_all(chunk).is_err() {
                    let mut rescued = dec.get_mut().take_state();
                    if !rescued.bomb_detected {
                        rescued.corrupt_stream = true;
                    }
                    rescued.flush_and_drain_inspect_chunks(out_decoded);
                    *self = Self::Halted(rescued);
                } else {
                    dec.get_mut().drain_ready_inspect_chunks(out_decoded);
                }
            }
            Self::DeflateRaw(dec) => {
                dec.get_mut().global_carve_avail = avail;
                dec.get_mut().note_compressed_input(chunk.len());
                if dec.write_all(chunk).is_err() {
                    let mut rescued = dec.get_mut().take_state();
                    if !rescued.bomb_detected {
                        rescued.corrupt_stream = true;
                    }
                    rescued.flush_and_drain_inspect_chunks(out_decoded);
                    *self = Self::Halted(rescued);
                } else {
                    dec.get_mut().drain_ready_inspect_chunks(out_decoded);
                }
            }
            Self::DeflatePending(_) | Self::Halted(_) => {}
        }

        let after = self.carve_buffered_bytes();
        budget.apply_delta(after as isize - before as isize);
    }

    /// Flushes any decompressed bytes buffered inside the active decoder ONCE at end-of-segment
    /// so streaming HTTP segments are inspectable without tiny per-write flushes (`REV-M09`).
    fn flush_segment_end(&mut self, budget: &mut CarveBudget<'_>, out_decoded: &mut Vec<Vec<u8>>) {
        let before = self.carve_buffered_bytes();
        let avail = budget.available();
        match self {
            Self::Gzip(dec) => {
                dec.get_mut().global_carve_avail = avail;
                if dec.flush().is_err() {
                    let mut rescued = dec.get_mut().take_state();
                    if !rescued.bomb_detected {
                        rescued.corrupt_stream = true;
                    }
                    rescued.flush_and_drain_inspect_chunks(out_decoded);
                    *self = Self::Halted(rescued);
                } else {
                    dec.get_mut().flush_and_drain_inspect_chunks(out_decoded);
                }
            }
            Self::Zlib(dec) => {
                dec.get_mut().global_carve_avail = avail;
                if dec.flush().is_err() {
                    let mut rescued = dec.get_mut().take_state();
                    if !rescued.bomb_detected {
                        rescued.corrupt_stream = true;
                    }
                    rescued.flush_and_drain_inspect_chunks(out_decoded);
                    *self = Self::Halted(rescued);
                } else {
                    dec.get_mut().flush_and_drain_inspect_chunks(out_decoded);
                }
            }
            Self::DeflateRaw(dec) => {
                dec.get_mut().global_carve_avail = avail;
                if dec.flush().is_err() {
                    let mut rescued = dec.get_mut().take_state();
                    if !rescued.bomb_detected {
                        rescued.corrupt_stream = true;
                    }
                    rescued.flush_and_drain_inspect_chunks(out_decoded);
                    *self = Self::Halted(rescued);
                } else {
                    dec.get_mut().flush_and_drain_inspect_chunks(out_decoded);
                }
            }
            Self::Identity(_) | Self::DeflatePending(_) | Self::Halted(_) => {}
        }
        let after = self.carve_buffered_bytes();
        budget.apply_delta(after as isize - before as isize);
    }

    fn finish(self, budget: &mut CarveBudget<'_>) -> BoundedDecompressSink {
        match self {
            Self::Identity(s) | Self::Halted(s) => s,
            Self::DeflatePending(s) => s.unwrap_or_default(),
            Self::Gzip(mut d) => {
                let before = d.get_ref().carve_buffered_bytes();
                d.get_mut().global_carve_avail = budget.available();
                let try_err = d.try_finish().is_err();
                let _ = d.flush();
                // R-L4-C07: Extract carve & decompressed buffers BEFORE calling finish()!
                let mut rescued = d.get_mut().take_state();
                let fin_err = d.finish().is_err();
                let after = rescued.carve_buffered_bytes();
                budget.apply_delta(after as isize - before as isize);
                if (try_err || fin_err) && !rescued.bomb_detected {
                    rescued.corrupt_stream = true;
                }
                rescued
            }
            Self::Zlib(mut d) => {
                let before = d.get_ref().carve_buffered_bytes();
                d.get_mut().global_carve_avail = budget.available();
                let try_err = d.try_finish().is_err();
                let _ = d.flush();
                let mut rescued = d.get_mut().take_state();
                let fin_err = d.finish().is_err();
                let after = rescued.carve_buffered_bytes();
                budget.apply_delta(after as isize - before as isize);
                if (try_err || fin_err) && !rescued.bomb_detected {
                    rescued.corrupt_stream = true;
                }
                rescued
            }
            Self::DeflateRaw(mut d) => {
                let before = d.get_ref().carve_buffered_bytes();
                d.get_mut().global_carve_avail = budget.available();
                let try_err = d.try_finish().is_err();
                let _ = d.flush();
                let mut rescued = d.get_mut().take_state();
                let fin_err = d.finish().is_err();
                let after = rescued.carve_buffered_bytes();
                budget.apply_delta(after as isize - before as isize);
                if (try_err || fin_err) && !rescued.bomb_detected {
                    rescued.corrupt_stream = true;
                }
                rescued
            }
        }
    }
}

#[derive(Debug)]
enum BodyMode {
    None,
    ContentLength(usize),
    Chunked(ChunkedDecoder),
    UntilClose,
}

#[derive(Debug, Default)]
struct ChunkedDecoder {
    state: ChunkState,
    line_buf: Vec<u8>,
}

#[derive(Debug, Default)]
enum ChunkState {
    #[default]
    SizeLine,
    Data(usize),
    /// Consumes `\r\n` or bare `\n` after a chunk data block (`R-L4-C07`).
    DataCrlf {
        saw_cr: bool,
    },
    /// Consumes RFC 9112 §7.1.2 optional chunk trailer header lines until empty CRLF/LF (`R-L4-C07`).
    Trailers {
        line_len: usize,
        saw_cr: bool,
        total_bytes: usize,
    },
    Done,
}

#[derive(Debug)]
struct ActiveMessage {
    msg_id: u64,
    is_request: bool,
    is_head_request: bool,
    is_informational_1xx: bool,
    method: Option<String>,
    uri: Option<String>,
    host: Option<String>,
    user_agent: Option<String>,
    status: Option<u16>,
    content_type: Option<String>,
    server_header: Option<String>,
    header_fp: Option<String>,
    body_mode: BodyMode,
    body_bytes_seen: usize,
    ts_ns: u64,
    was_encoded: bool,
    decoder: Option<BodyDecoder>,
}

#[derive(Debug, Default)]
struct HttpHalfState {
    header_buf: Vec<u8>,
    active: Option<ActiveMessage>,
}

/// Bidirectional HTTP/1.x session state attached to a TCP session.
#[derive(Debug, Default)]
pub struct HttpSessionState {
    c2s: HttpHalfState,
    s2c: HttpHalfState,
    pending_requests: VecDeque<PendingHttpRequest>,
    next_msg_id: u64,
    fired_rules_by_msg: VecDeque<(u64, HashSet<String>)>,
    pub last_method: Option<String>,
    pub last_uri: Option<String>,
    pub last_host: Option<String>,
    pub last_user_agent: Option<String>,
    pub last_status_str: Option<String>,
}

impl HttpSessionState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn alloc_msg_id(&mut self) -> u64 {
        self.next_msg_id = self.next_msg_id.wrapping_add(1);
        if self.next_msg_id == 0 {
            self.next_msg_id = 1;
        }
        self.next_msg_id
    }

    /// Records `rule_id` as having fired for HTTP message `msg_id`, returning `true`
    /// only on the first firing for this message so chunk overlap never double-fires
    /// the same alert on the same HTTP message (`REV-M09`).
    pub(crate) fn record_rule_fired(&mut self, msg_id: u64, rule_id: &str) -> bool {
        if msg_id == 0 {
            return true;
        }
        if let Some((_, set)) = self
            .fired_rules_by_msg
            .iter_mut()
            .find(|(id, _)| *id == msg_id)
        {
            return set.insert(rule_id.to_string());
        }
        let active_c2s = self.c2s.active.as_ref().map(|m| m.msg_id);
        let active_s2c = self.s2c.active.as_ref().map(|m| m.msg_id);
        while self.fired_rules_by_msg.len() >= MAX_TRACKED_MSG_DEDUP {
            if let Some(idx) = self
                .fired_rules_by_msg
                .iter()
                .position(|(id, _)| Some(*id) != active_c2s && Some(*id) != active_s2c)
            {
                let _ = self.fired_rules_by_msg.remove(idx);
            } else {
                let _ = self.fired_rules_by_msg.pop_front();
            }
        }
        let mut set = HashSet::new();
        set.insert(rule_id.to_string());
        self.fired_rules_by_msg.push_back((msg_id, set));
        true
    }

    #[must_use]
    pub fn has_active_carve(&self) -> bool {
        self.c2s
            .active
            .as_ref()
            .and_then(|m| m.decoder.as_ref())
            .is_some_and(BodyDecoder::has_carve)
            || self
                .s2c
                .active
                .as_ref()
                .and_then(|m| m.decoder.as_ref())
                .is_some_and(BodyDecoder::has_carve)
    }

    /// Returns total carved payload bytes currently held in memory across both directions.
    #[must_use]
    pub fn buffered_carve_bytes(&self) -> usize {
        let c2s_b = self
            .c2s
            .active
            .as_ref()
            .and_then(|m| m.decoder.as_ref())
            .map_or(0, BodyDecoder::carve_buffered_bytes);
        let s2c_b = self
            .s2c
            .active
            .as_ref()
            .and_then(|m| m.decoder.as_ref())
            .map_or(0, BodyDecoder::carve_buffered_bytes);
        c2s_b.saturating_add(s2c_b)
    }

    /// Resets framing on the affected direction when TCP encounters a missing gap,
    /// returning the number of freed in-memory carve bytes (`R-L4-C03`).
    pub fn on_gap(&mut self, dir: FlowDirection) -> usize {
        let half = match dir {
            FlowDirection::ClientToServer => &mut self.c2s,
            FlowDirection::ServerToClient => &mut self.s2c,
        };
        let freed = half
            .active
            .as_ref()
            .and_then(|m| m.decoder.as_ref())
            .map_or(0, BodyDecoder::carve_buffered_bytes);
        half.header_buf.clear();
        half.active = None;
        freed
    }

    /// Feeds contiguous reassembled HTTP bytes for `dir` (unbounded global carve cap).
    #[allow(clippy::too_many_arguments)]
    pub fn feed(
        &mut self,
        dir: FlowDirection,
        data: &[u8],
        community_id: &str,
        ts_ns: u64,
        max_carve_bytes: usize,
        ti: &ThreatIntelDb,
    ) -> HttpFeedOutcome {
        let mut local_used = self.buffered_carve_bytes();
        let mut budget = CarveBudget::new(&mut local_used, usize::MAX);
        self.feed_with_budget(
            dir,
            data,
            community_id,
            ts_ns,
            max_carve_bytes,
            &mut budget,
            ti,
        )
    }

    /// Feeds contiguous reassembled HTTP bytes for `dir` while enforcing `budget` (`R-L4-C03`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn feed_with_budget(
        &mut self,
        dir: FlowDirection,
        data: &[u8],
        community_id: &str,
        ts_ns: u64,
        max_carve_bytes: usize,
        budget: &mut CarveBudget<'_>,
        ti: &ThreatIntelDb,
    ) -> HttpFeedOutcome {
        let mut outcome = HttpFeedOutcome::default();

        // Combine any carried remainder/partial header buffer when no body is active.
        let owned_prefix: Vec<u8>;
        let mut slice: &[u8] = {
            let half = match dir {
                FlowDirection::ClientToServer => &mut self.c2s,
                FlowDirection::ServerToClient => &mut self.s2c,
            };
            if half.active.is_none() && !half.header_buf.is_empty() {
                let mut combined = std::mem::take(&mut half.header_buf);
                combined.extend_from_slice(data);
                owned_prefix = combined;
                &owned_prefix
            } else {
                data
            }
        };

        if slice.is_empty() {
            return outcome;
        }

        let mut iterations = 0usize;
        let mut seen_msg_id: Option<Option<u64>> = None;
        let mut note_msg = |id: u64| match seen_msg_id {
            None => seen_msg_id = Some(Some(id)),
            Some(Some(prev)) if prev == id => {}
            _ => seen_msg_id = Some(None),
        };

        while !slice.is_empty() && iterations < MAX_HTTP_FEED_ITERATIONS {
            iterations += 1;
            let has_active = match dir {
                FlowDirection::ClientToServer => self.c2s.active.is_some(),
                FlowDirection::ServerToClient => self.s2c.active.is_some(),
            };

            if !has_active {
                let Some(hdr_end) = find_header_end(slice) else {
                    let half = match dir {
                        FlowDirection::ClientToServer => &mut self.c2s,
                        FlowDirection::ServerToClient => &mut self.s2c,
                    };
                    if slice.len() <= MAX_HTTP_HEADER_BUF {
                        half.header_buf.extend_from_slice(slice);
                    }
                    slice = &[];
                    break;
                };

                if hdr_end > MAX_HTTP_HEADER_BUF {
                    slice = &[];
                    break;
                }

                let header_bytes = slice.get(..hdr_end).unwrap_or(&[]);
                slice = slice.get(hdr_end..).unwrap_or(&[]);

                let is_request =
                    dir == FlowDirection::ClientToServer && !header_bytes.starts_with(b"HTTP/1.");
                let (fallback_filename, paired_is_head) = if !is_request {
                    match self.pending_requests.front() {
                        Some(r) => (extract_filename_from_uri(&r.uri), r.is_head),
                        None => (None, false),
                    }
                } else {
                    (None, false)
                };

                let msg_id = self.alloc_msg_id();
                let Some((msg, anomalies)) = parse_http_headers(
                    msg_id,
                    header_bytes,
                    is_request,
                    paired_is_head,
                    community_id,
                    ts_ns,
                    max_carve_bytes,
                    fallback_filename,
                ) else {
                    break;
                };
                note_msg(msg.msg_id);
                outcome.smuggling_anomalies.extend(anomalies);

                if let Some(m) = &msg.method {
                    self.last_method = Some(m.clone());
                }
                if let Some(u) = &msg.uri {
                    self.last_uri = Some(u.clone());
                }
                if let Some(h) = &msg.host {
                    self.last_host = Some(h.clone());
                    outcome.observed_host = Some(h.clone());
                }
                if let Some(ua) = &msg.user_agent {
                    self.last_user_agent = Some(ua.clone());
                }
                if let Some(st) = msg.status {
                    self.last_status_str = Some(st.to_string());
                }
                if let Some(srv) = &msg.server_header {
                    outcome.observed_server_banner = Some(srv.clone());
                }

                let immediate_done = matches!(msg.body_mode, BodyMode::None);
                if immediate_done {
                    self.complete_message(msg, community_id, budget, ti, &mut outcome);
                } else {
                    match dir {
                        FlowDirection::ClientToServer => self.c2s.active = Some(msg),
                        FlowDirection::ServerToClient => self.s2c.active = Some(msg),
                    }
                }
            } else {
                let mut msg_decoded = Vec::new();
                let (finished, consumed, active_msg_id) = {
                    let half = match dir {
                        FlowDirection::ClientToServer => &mut self.c2s,
                        FlowDirection::ServerToClient => &mut self.s2c,
                    };
                    if let Some(msg) = half.active.as_mut() {
                        let mid = msg.msg_id;
                        let (fin, cons) = feed_body_bytes(msg, slice, budget, &mut msg_decoded);
                        (fin, cons, Some(mid))
                    } else {
                        (false, slice.len(), None)
                    }
                };
                if let Some(mid) = active_msg_id {
                    note_msg(mid);
                    push_decoded_chunks(&mut outcome, mid, &mut msg_decoded);
                }
                slice = slice.get(consumed..).unwrap_or(&[]);
                if finished {
                    let completed = match dir {
                        FlowDirection::ClientToServer => self.c2s.active.take(),
                        FlowDirection::ServerToClient => self.s2c.active.take(),
                    };
                    if let Some(msg) = completed {
                        self.complete_message(msg, community_id, budget, ti, &mut outcome);
                    }
                } else if consumed == 0 {
                    break;
                }
            }
        }

        // REV-M09: Flush pending decoded bytes ONCE at end-of-segment for any still-active
        // encoded HTTP message (instead of tiny per-write flushes inside feed_body_bytes).
        {
            let mut seg_decoded = Vec::new();
            let active_mid = {
                let half = match dir {
                    FlowDirection::ClientToServer => &mut self.c2s,
                    FlowDirection::ServerToClient => &mut self.s2c,
                };
                if let Some(msg) = half.active.as_mut()
                    && msg.was_encoded
                    && let Some(dec) = msg.decoder.as_mut()
                {
                    dec.flush_segment_end(budget, &mut seg_decoded);
                    Some(msg.msg_id)
                } else {
                    None
                }
            };
            if let Some(mid) = active_mid {
                push_decoded_chunks(&mut outcome, mid, &mut seg_decoded);
            }
        }

        outcome.single_msg_id = seen_msg_id.flatten();

        // R-L4-C07: Never silently drop remaining pipelined tail bytes after hitting
        // MAX_HTTP_FEED_ITERATIONS — carry bounded remainder in header_buf for next feed/close.
        if !slice.is_empty() {
            let half = match dir {
                FlowDirection::ClientToServer => &mut self.c2s,
                FlowDirection::ServerToClient => &mut self.s2c,
            };
            if half.active.is_none() {
                let avail = MAX_HTTP_HEADER_BUF.saturating_sub(half.header_buf.len());
                let take = avail.min(slice.len());
                if let Some(rem) = slice.get(..take) {
                    half.header_buf.extend_from_slice(rem);
                }
            }
        }

        outcome
    }

    /// Emits orphan timed-out requests exceeding `pair_timeout_ns`.
    pub fn flush_pair_timeouts(
        &mut self,
        now_ns: u64,
        pair_timeout_ns: u64,
        community_id: &str,
    ) -> Vec<HttpTransaction> {
        let mut out = Vec::new();
        while let Some(front) = self.pending_requests.front() {
            if now_ns.saturating_sub(front.request_ts_ns) >= pair_timeout_ns {
                if let Some(req) = self.pending_requests.pop_front() {
                    out.push(HttpTransaction {
                        community_id: community_id.to_string(),
                        method: Some(req.method),
                        uri: Some(req.uri),
                        host: req.host,
                        user_agent: req.user_agent,
                        status: None,
                        content_type: None,
                        server_header: None,
                        request_bytes: req.request_bytes,
                        response_bytes: 0,
                        xdr_http_header_fp: Some(req.xdr_http_header_fp),
                        timed_out: true,
                        request_ts_ns: req.request_ts_ns,
                        response_ts_ns: None,
                    });
                }
            } else {
                break;
            }
        }
        out
    }

    /// Test-only helper feeding raw compressed bytes into an active `UntilClose` decoder
    /// without invoking `flush_segment_end`, allowing `lib.rs` tests to deterministically
    /// verify `finalize_live_session_carves` / `finalize_removed_session` `ProtocolView`
    /// population on `FIN` close and eviction (`REV-M09`).
    #[cfg(test)]
    pub(crate) fn feed_active_without_segment_flush_for_test(
        &mut self,
        dir: FlowDirection,
        compressed: &[u8],
    ) {
        let half = match dir {
            FlowDirection::ClientToServer => &mut self.c2s,
            FlowDirection::ServerToClient => &mut self.s2c,
        };
        if let Some(msg) = half.active.as_mut()
            && let Some(dec) = msg.decoder.as_mut()
        {
            let mut local_used = 0usize;
            let mut budget = CarveBudget::new(&mut local_used, usize::MAX);
            let mut sink = Vec::new();
            dec.feed(compressed, &mut budget, &mut sink);
            msg.body_bytes_seen = msg.body_bytes_seen.saturating_add(compressed.len());
        }
    }

    /// Finalizes any close-delimited in-progress response/request on TCP FIN/RST or eviction.
    pub fn finalize_on_close(&mut self, community_id: &str, ti: &ThreatIntelDb) -> HttpFeedOutcome {
        let mut local_used = self.buffered_carve_bytes();
        let mut budget = CarveBudget::new(&mut local_used, usize::MAX);
        self.finalize_on_close_with_budget(community_id, &mut budget, ti)
    }

    pub(crate) fn finalize_on_close_with_budget(
        &mut self,
        community_id: &str,
        budget: &mut CarveBudget<'_>,
        ti: &ThreatIntelDb,
    ) -> HttpFeedOutcome {
        let mut outcome = HttpFeedOutcome::default();
        if let Some(msg) = self.c2s.active.take() {
            self.complete_message(msg, community_id, budget, ti, &mut outcome);
        }
        if let Some(msg) = self.s2c.active.take() {
            self.complete_message(msg, community_id, budget, ti, &mut outcome);
        }
        outcome
    }

    fn complete_message(
        &mut self,
        mut msg: ActiveMessage,
        community_id: &str,
        budget: &mut CarveBudget<'_>,
        ti: &ThreatIntelDb,
        outcome: &mut HttpFeedOutcome,
    ) {
        if let Some(dec) = msg.decoder.take() {
            let mut sink = dec.finish(budget);
            if sink.bomb_detected {
                outcome.smuggling_anomalies.push(
                    "HTTP compressed body exceeded 100x decompression ratio or max_carve_file_bytes"
                        .to_string(),
                );
            }
            if sink.corrupt_stream {
                outcome.smuggling_anomalies.push(
                    "HTTP compressed body had truncated or corrupt gzip/deflate stream or trailer"
                        .to_string(),
                );
            }
            if msg.was_encoded {
                let mut eof_chunks = Vec::new();
                sink.flush_and_drain_inspect_chunks(&mut eof_chunks);
                push_decoded_chunks(outcome, msg.msg_id, &mut eof_chunks);
            }
            if let Some(carve) = sink.carve {
                budget.release(carve.buffered_bytes());
                if let Some(carved) = carve.finish(ti) {
                    outcome.carved_files.push(carved);
                }
            }
        }

        if msg.is_request {
            if self.pending_requests.len() >= MAX_PENDING_REQUESTS {
                let _ = self.pending_requests.pop_front();
            }
            self.pending_requests.push_back(PendingHttpRequest {
                method: msg.method.unwrap_or_default(),
                is_head: msg.is_head_request,
                uri: msg.uri.unwrap_or_default(),
                host: msg.host,
                user_agent: msg.user_agent,
                xdr_http_header_fp: msg.header_fp.unwrap_or_default(),
                request_bytes: msg.body_bytes_seen,
                request_ts_ns: msg.ts_ns,
            });
        } else {
            // R-L4-08: 1xx informational responses (e.g. 100 Continue) do NOT consume
            // the pending request from the pairing queue!
            if msg.is_informational_1xx {
                return;
            }
            let req = self.pending_requests.pop_front();
            let tx = match req {
                Some(r) => HttpTransaction {
                    community_id: community_id.to_string(),
                    method: Some(r.method),
                    uri: Some(r.uri),
                    host: r.host,
                    user_agent: r.user_agent,
                    status: msg.status,
                    content_type: msg.content_type,
                    server_header: msg.server_header,
                    request_bytes: r.request_bytes,
                    response_bytes: msg.body_bytes_seen,
                    xdr_http_header_fp: Some(r.xdr_http_header_fp),
                    timed_out: false,
                    request_ts_ns: r.request_ts_ns,
                    response_ts_ns: Some(msg.ts_ns),
                },
                None => HttpTransaction {
                    community_id: community_id.to_string(),
                    method: None,
                    uri: None,
                    host: None,
                    user_agent: None,
                    status: msg.status,
                    content_type: msg.content_type,
                    server_header: msg.server_header,
                    request_bytes: 0,
                    response_bytes: msg.body_bytes_seen,
                    xdr_http_header_fp: msg.header_fp,
                    timed_out: false,
                    request_ts_ns: msg.ts_ns,
                    response_ts_ns: Some(msg.ts_ns),
                },
            };
            outcome.transactions.push(tx);
        }
    }
}

fn push_decoded_chunks(out: &mut HttpFeedOutcome, msg_id: u64, chunks: &mut Vec<Vec<u8>>) {
    for c in chunks.drain(..) {
        out.decoded_bodies.push(c);
        out.decoded_body_msg_ids.push(msg_id);
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .or_else(|| buf.windows(2).position(|w| w == b"\n\n").map(|p| p + 2))
}

#[allow(clippy::too_many_arguments)]
fn parse_http_headers(
    msg_id: u64,
    header_bytes: &[u8],
    is_request: bool,
    paired_is_head: bool,
    community_id: &str,
    ts_ns: u64,
    max_carve_bytes: usize,
    fallback_filename: Option<String>,
) -> Option<(ActiveMessage, Vec<String>)> {
    let text = String::from_utf8_lossy(header_bytes);
    let mut lines = text.lines();
    let start_line = lines.next()?.trim_end_matches('\r');

    let mut method = None;
    let mut is_head_request = false;
    let mut uri = None;
    let mut status = None;
    let mut version_tag = "11";

    if is_request {
        let mut parts = start_line.split_whitespace();
        let m = parts.next()?;
        let u = parts.next()?;
        let v = parts.next().unwrap_or("HTTP/1.1");
        if v.ends_with("1.0") {
            version_tag = "10";
        }
        is_head_request = m.eq_ignore_ascii_case("HEAD");
        method = Some(m.to_string());
        uri = Some(u.to_string());
    } else {
        let mut parts = start_line.split_whitespace();
        let v = parts.next()?;
        if !v.starts_with("HTTP/1.") {
            return None;
        }
        if v.ends_with("1.0") {
            version_tag = "10";
        }
        let code: u16 = parts.next()?.parse().ok()?;
        status = Some(code);
    }

    let mut host = None;
    let mut user_agent = None;
    let mut content_type = None;
    let mut server_header = None;
    let mut content_lengths: Vec<usize> = Vec::new();
    let mut te_count: usize = 0;
    let mut is_chunked = false;
    let mut encoding = ContentEncoding::Identity;
    let mut disp_filename: Option<String> = None;
    let mut header_names: Vec<String> = Vec::new();
    let mut anomalies: Vec<String> = Vec::new();

    for raw_line in lines {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let n_lower = name.trim().to_ascii_lowercase();
        let v_trim = val.trim();
        header_names.push(n_lower.clone());

        match n_lower.as_str() {
            "host" => host = Some(v_trim.to_string()),
            "user-agent" => user_agent = Some(v_trim.to_string()),
            "content-type" => content_type = Some(v_trim.to_string()),
            "server" => server_header = Some(v_trim.to_string()),
            "content-length" => {
                // Handle comma-separated Content-Length smuggling (e.g. "Content-Length: 5, 10")
                for part in v_trim.split(',') {
                    if let Ok(cl) = part.trim().parse::<usize>() {
                        content_lengths.push(cl);
                    } else {
                        anomalies.push(format!("invalid HTTP Content-Length header `{v_trim}`"));
                    }
                }
            }
            "transfer-encoding" => {
                te_count = te_count.saturating_add(1);
                if v_trim.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                }
            }
            "content-encoding" => {
                let enc_lower = v_trim.to_ascii_lowercase();
                if enc_lower.contains("gzip") {
                    encoding = ContentEncoding::Gzip;
                } else if enc_lower.contains("deflate") {
                    encoding = ContentEncoding::Deflate;
                }
            }
            "content-disposition" => {
                disp_filename = extract_content_disposition_filename(v_trim);
            }
            _ => {}
        }
    }

    // R-L4-08: HTTP request/response smuggling checks (CL+TE, conflicting duplicate CL, duplicate TE).
    if te_count > 0 && !content_lengths.is_empty() {
        anomalies.push(
            "HTTP message carries both Transfer-Encoding and Content-Length (CL.TE / TE.CL smuggling)"
                .to_string(),
        );
    }
    if content_lengths.len() > 1
        && let Some(&first_cl) = content_lengths.first()
        && content_lengths.iter().any(|&cl| cl != first_cl)
    {
        anomalies.push(format!(
            "HTTP message carries conflicting duplicate Content-Length values {content_lengths:?}"
        ));
    }
    if te_count > 1 {
        anomalies.push("HTTP message carries duplicate Transfer-Encoding headers".to_string());
    }

    let content_length = content_lengths.first().copied();

    // Neutral XDR HTTP header fingerprint (non-FoxIO).
    let header_fp = if is_request {
        let joined = header_names.join(",");
        let digest = hex_lower(&Sha256::digest(joined.as_bytes()));
        let prefix = digest.get(..12).unwrap_or("000000000000");
        let m_label = method.as_deref().unwrap_or("UNK").to_ascii_lowercase();
        Some(format!(
            "http{version_tag}_{m_label}_{:02}_{prefix}",
            header_names.len().min(99)
        ))
    } else {
        None
    };

    let code = status.unwrap_or(200);
    let is_informational_1xx = !is_request && (100..200).contains(&code);
    let bodyless_response =
        !is_request && (paired_is_head || is_informational_1xx || code == 204 || code == 304);

    let body_mode = if bodyless_response {
        BodyMode::None
    } else if is_chunked {
        BodyMode::Chunked(ChunkedDecoder::default())
    } else if let Some(cl) = content_length {
        if cl == 0 {
            BodyMode::None
        } else {
            BodyMode::ContentLength(cl)
        }
    } else if !is_request {
        BodyMode::UntilClose
    } else {
        BodyMode::None
    };

    let filename = disp_filename
        .or(fallback_filename)
        .or_else(|| uri.as_deref().and_then(extract_filename_from_uri));

    let decoder = if matches!(body_mode, BodyMode::None) {
        None
    } else {
        let carve = ActiveCarve::new(
            AppProtocol::Http,
            community_id.to_string(),
            filename,
            max_carve_bytes,
        );
        Some(BodyDecoder::new(encoding, Some(carve), max_carve_bytes))
    };

    Some((
        ActiveMessage {
            msg_id,
            is_request,
            is_head_request,
            is_informational_1xx,
            method,
            uri,
            host,
            user_agent,
            status,
            content_type,
            server_header,
            header_fp,
            body_mode,
            body_bytes_seen: 0,
            ts_ns,
            was_encoded: encoding != ContentEncoding::Identity,
            decoder,
        },
        anomalies,
    ))
}

fn feed_body_bytes(
    msg: &mut ActiveMessage,
    slice: &[u8],
    budget: &mut CarveBudget<'_>,
    out_decoded: &mut Vec<Vec<u8>>,
) -> (bool, usize) {
    match &mut msg.body_mode {
        BodyMode::None => (true, 0),
        BodyMode::ContentLength(rem) => {
            let take = (*rem).min(slice.len());
            if let Some(chunk) = slice.get(..take) {
                if let Some(dec) = msg.decoder.as_mut() {
                    dec.feed(chunk, budget, out_decoded);
                }
                msg.body_bytes_seen = msg.body_bytes_seen.saturating_add(chunk.len());
            }
            *rem = rem.saturating_sub(take);
            (*rem == 0, take)
        }
        BodyMode::UntilClose => {
            if let Some(dec) = msg.decoder.as_mut() {
                dec.feed(slice, budget, out_decoded);
            }
            msg.body_bytes_seen = msg.body_bytes_seen.saturating_add(slice.len());
            (false, slice.len())
        }
        BodyMode::Chunked(dec) => {
            let mut pos = 0usize;
            while pos < slice.len() {
                match dec.state {
                    ChunkState::SizeLine => {
                        let b = slice.get(pos).copied().unwrap_or(0);
                        pos += 1;
                        if dec.line_buf.len() < 128 {
                            dec.line_buf.push(b);
                        }
                        if b == b'\n' {
                            let parsed_size = {
                                let line = String::from_utf8_lossy(&dec.line_buf);
                                // Strip chunk extensions (`1a;ext=1\r\n` -> `1a`).
                                let hex_part = line.trim().split(';').next().unwrap_or("").trim();
                                usize::from_str_radix(hex_part, 16)
                            };
                            dec.line_buf.clear();
                            let Ok(size) = parsed_size else {
                                dec.state = ChunkState::Done;
                                return (true, pos);
                            };
                            if size == 0 {
                                // R-L4-C07: Consume RFC 9112 chunk trailers until empty CRLF/LF line.
                                dec.state = ChunkState::Trailers {
                                    line_len: 0,
                                    saw_cr: false,
                                    total_bytes: 0,
                                };
                            } else {
                                dec.state = ChunkState::Data(size);
                            }
                        }
                    }
                    ChunkState::Data(rem) => {
                        let take = rem.min(slice.len() - pos);
                        if let Some(chunk) = slice.get(pos..pos + take) {
                            if let Some(body_dec) = msg.decoder.as_mut() {
                                body_dec.feed(chunk, budget, out_decoded);
                            }
                            msg.body_bytes_seen = msg.body_bytes_seen.saturating_add(chunk.len());
                        }
                        pos += take;
                        if take == rem {
                            dec.state = ChunkState::DataCrlf { saw_cr: false };
                        } else {
                            dec.state = ChunkState::Data(rem - take);
                        }
                    }
                    ChunkState::DataCrlf { saw_cr } => {
                        let b = slice.get(pos).copied().unwrap_or(0);
                        if b == b'\n' {
                            pos += 1;
                            dec.state = ChunkState::SizeLine;
                        } else if b == b'\r' && !saw_cr {
                            pos += 1;
                            dec.state = ChunkState::DataCrlf { saw_cr: true };
                        } else {
                            // Tolerant fallback: do not consume non-CRLF byte belonging to next line.
                            dec.state = ChunkState::SizeLine;
                        }
                    }
                    ChunkState::Trailers {
                        mut line_len,
                        mut saw_cr,
                        mut total_bytes,
                    } => {
                        let b = slice.get(pos).copied().unwrap_or(0);
                        pos += 1;
                        total_bytes = total_bytes.saturating_add(1);
                        if b == b'\n' {
                            if line_len == 0 {
                                dec.state = ChunkState::Done;
                                return (true, pos);
                            }
                            line_len = 0;
                            saw_cr = false;
                        } else if b == b'\r' && !saw_cr {
                            saw_cr = true;
                        } else {
                            if saw_cr {
                                line_len = line_len.saturating_add(1);
                                saw_cr = false;
                            }
                            line_len = line_len.saturating_add(1);
                        }
                        if total_bytes >= MAX_HTTP_HEADER_BUF {
                            dec.state = ChunkState::Done;
                            return (true, pos);
                        }
                        dec.state = ChunkState::Trailers {
                            line_len,
                            saw_cr,
                            total_bytes,
                        };
                    }
                    ChunkState::Done => return (true, pos),
                }
            }
            (false, pos)
        }
    }
}

fn extract_filename_from_uri(uri: &str) -> Option<String> {
    let path = uri.split(['?', '#']).next()?;
    let seg = path.rsplit('/').next()?.trim();
    if seg.is_empty() || seg == "." || seg == ".." {
        None
    } else {
        Some(seg.to_string())
    }
}

fn extract_content_disposition_filename(header_val: &str) -> Option<String> {
    for part in header_val.split(';') {
        let trimmed = part.trim();
        if let Some(rest) = trimmed
            .strip_prefix("filename=")
            .or_else(|| trimmed.strip_prefix("FILENAME="))
        {
            let name = rest.trim().trim_matches('"').trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carver::FileMagicKind;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    #[test]
    fn http_pair_timeout_chunk_extensions_head_smuggling_and_gzip_carving() {
        let mut st = HttpSessionState::new();
        let ti = ThreatIntelDb::default();

        // 1. Orphan request times out after PairTimeout.
        let _ = st.feed(
            FlowDirection::ClientToServer,
            b"GET /orphan HTTP/1.1\r\nHost: slow.example\r\nUser-Agent: test/1\r\n\r\n",
            "1:http1",
            1_000_000_000,
            1_048_576,
            &ti,
        );
        let timed_out = st.flush_pair_timeouts(20_000_000_000, 15_000_000_000, "1:http1");
        assert_eq!(timed_out.len(), 1);
        assert!(timed_out[0].timed_out);
        assert_eq!(timed_out[0].uri.as_deref(), Some("/orphan"));

        // 2. HEAD request + 200 response with non-zero Content-Length MUST stay bodyless
        //    so subsequent pipelined response frames cleanly!
        let _ = st.feed(
            FlowDirection::ClientToServer,
            b"HEAD /check HTTP/1.1\r\nHost: dl.example\r\n\r\nGET /bin/agent.exe HTTP/1.1\r\nHost: dl.example\r\n\r\n",
            "1:http1",
            25_000_000_000,
            1_048_576,
            &ti,
        );
        // Chunked response with chunk extension (`4;ext=foo\r\n`) + gzipped PE!
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"MZ\x90\x00GZIP_PE_BODY").expect("gz write");
        let gz_bytes = gz.finish().expect("gz finish");

        let mut resp_stream = b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n".to_vec();
        resp_stream.extend_from_slice(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n",
        );
        resp_stream.extend_from_slice(format!("{:x};ext=1\r\n", gz_bytes.len()).as_bytes());
        resp_stream.extend_from_slice(&gz_bytes);
        resp_stream.extend_from_slice(b"\r\n0;last=yes\r\n\r\n");

        let out = st.feed(
            FlowDirection::ServerToClient,
            &resp_stream,
            "1:http1",
            25_050_000_000,
            1_048_576,
            &ti,
        );
        assert_eq!(out.transactions.len(), 2);
        assert_eq!(out.transactions[0].method.as_deref(), Some("HEAD"));
        assert_eq!(out.transactions[1].uri.as_deref(), Some("/bin/agent.exe"));
        assert_eq!(out.carved_files.len(), 1);
        assert_eq!(out.carved_files[0].0.kind, Some(FileMagicKind::Pe));
        assert_eq!(out.carved_files[0].0.bytes, b"MZ\x90\x00GZIP_PE_BODY");
        assert_eq!(out.decoded_bodies, vec![b"MZ\x90\x00GZIP_PE_BODY".to_vec()]);

        // 3. Conflicting CL + TE triggers HTTP smuggling anomaly.
        let smuggle = st.feed(
            FlowDirection::ClientToServer,
            b"POST /api HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "1:http1",
            26_000_000_000,
            1_048_576,
            &ti,
        );
        assert!(!smuggle.smuggling_anomalies.is_empty());

        // 4. Gzip decompression bomb (>100x ratio) halted safely without OOM!
        let mut bomb_enc = GzEncoder::new(Vec::new(), Compression::best());
        bomb_enc.write_all(&vec![b'A'; 512 * 1024]).expect("bomb");
        let bomb_gz = bomb_enc.finish().expect("bomb finish");
        assert!(bomb_gz.len() * 100 < 512 * 1024);
        let mut bomb_st = HttpSessionState::new();
        let mut bomb_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            bomb_gz.len()
        )
        .into_bytes();
        bomb_resp.extend_from_slice(&bomb_gz);
        let bomb_out = bomb_st.feed(
            FlowDirection::ServerToClient,
            &bomb_resp,
            "1:bomb",
            30_000_000_000,
            16_777_216,
            &ti,
        );
        assert!(
            !bomb_out.smuggling_anomalies.is_empty(),
            "gzip bomb >100x ratio must be halted and flagged"
        );
    }

    #[test]
    fn http_corrupt_gzip_trailer_70kib_gzip_streaming_and_chunk_trailers() {
        let ti = ThreatIntelDb::default();

        // (a) R-L4-C07: Gzipped PE + exploit with corrupted CRC trailer STILL rescues
        //     decompressed bytes, carves the PE, AND emits smuggling_anomaly!
        let mut pe_and_exploit = b"MZ\x90\x00".to_vec();
        pe_and_exploit.extend_from_slice(&[0u8; 56]);
        pe_and_exploit.extend_from_slice(&64u32.to_le_bytes());
        pe_and_exploit.extend_from_slice(b"PE\0\0EXPLOIT_AFTER_CORRUPT_TRAILER");
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&pe_and_exploit).expect("gz write");
        let mut corrupt_gz = gz.finish().expect("gz finish");
        // Corrupt CRC32/ISIZE trailer bytes at the end.
        let last_idx = corrupt_gz.len() - 1;
        corrupt_gz[last_idx] ^= 0xff;
        corrupt_gz[last_idx - 4] ^= 0xff;

        let mut st_corrupt = HttpSessionState::new();
        let mut resp_corrupt = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            corrupt_gz.len()
        )
        .into_bytes();
        resp_corrupt.extend_from_slice(&corrupt_gz);
        let out_corrupt = st_corrupt.feed(
            FlowDirection::ServerToClient,
            &resp_corrupt,
            "1:corrupt",
            1_000,
            1_048_576,
            &ti,
        );
        assert!(
            !out_corrupt.smuggling_anomalies.is_empty(),
            "corrupt gzip trailer must emit anomaly"
        );
        assert_eq!(out_corrupt.carved_files.len(), 1);
        assert_eq!(out_corrupt.carved_files[0].0.kind, Some(FileMagicKind::Pe));
        let marker = b"EXPLOIT_AFTER_CORRUPT_TRAILER";
        assert!(
            out_corrupt
                .decoded_bodies
                .iter()
                .any(|b| b.windows(marker.len()).any(|w| w == marker)),
            "already-decompressed bytes must not be discarded on corrupt trailer"
        );

        // Also test truncated trailer (drop last 4 bytes of gzip trailer).
        let mut trunc_gz = {
            let mut g = GzEncoder::new(Vec::new(), Compression::default());
            g.write_all(&pe_and_exploit).expect("gz write");
            g.finish().expect("gz finish")
        };
        trunc_gz.truncate(trunc_gz.len() - 4);
        let mut st_trunc = HttpSessionState::new();
        let mut resp_trunc = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            trunc_gz.len()
        )
        .into_bytes();
        resp_trunc.extend_from_slice(&trunc_gz);
        let out_trunc = st_trunc.feed(
            FlowDirection::ServerToClient,
            &resp_trunc,
            "1:trunc",
            2_000,
            1_048_576,
            &ti,
        );
        assert!(
            !out_trunc.smuggling_anomalies.is_empty(),
            "truncated gzip trailer must emit anomaly"
        );
        assert_eq!(out_trunc.carved_files.len(), 1);
        assert!(
            out_trunc
                .decoded_bodies
                .iter()
                .any(|b| b.windows(marker.len()).any(|w| w == marker))
        );

        // (b) R-L4-C07: 70 KiB gzipped padding + exploit past 64 KiB cap streams through decoded_bodies!
        let mut big_plain = Vec::with_capacity(72 * 1024);
        let mut lcg: u32 = 0x1234_5678;
        for _ in 0..(70 * 1024) {
            lcg = lcg.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            big_plain.push(b'a' + ((lcg >> 24) as u8 % 26));
        }
        big_plain.extend_from_slice(b"LATE_70K_EXPLOIT_MARKER");
        let mut big_gz_enc = GzEncoder::new(Vec::new(), Compression::default());
        big_gz_enc.write_all(&big_plain).expect("big gz");
        let big_gz = big_gz_enc.finish().expect("big gz finish");
        let mut st_big = HttpSessionState::new();
        let mut big_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            big_gz.len()
        )
        .into_bytes();
        big_resp.extend_from_slice(&big_gz);
        let out_big = st_big.feed(
            FlowDirection::ServerToClient,
            &big_resp,
            "1:big70k",
            3_000,
            1_048_576,
            &ti,
        );
        assert!(
            out_big
                .decoded_bodies
                .iter()
                .any(|b| b.windows(23).any(|w| w == b"LATE_70K_EXPLOIT_MARKER")),
            "streaming decompressed chunks must inspect past 64 KiB"
        );

        // (c) R-L4-C07: Chunked response with RFC 9112 trailers (`X-Trailer: 1\r\n\r\n`),
        //     single `\n` chunk delimiter, AND >32 pipelined messages parse cleanly!
        let mut st_tr = HttpSessionState::new();
        let _ = st_tr.feed(
            FlowDirection::ClientToServer,
            b"GET /first HTTP/1.1\r\nHost: a\r\n\r\nGET /second HTTP/1.1\r\nHost: a\r\n\r\n",
            "1:trailers",
            4_000,
            1_048_576,
            &ti,
        );
        let piped_resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                           4\nABCD\n0\r\nX-Trailer: 1\r\n\r\n\
                           HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nOK";
        let out_tr = st_tr.feed(
            FlowDirection::ServerToClient,
            piped_resp,
            "1:trailers",
            4_100,
            1_048_576,
            &ti,
        );
        assert_eq!(out_tr.transactions.len(), 2);
        assert_eq!(out_tr.transactions[0].uri.as_deref(), Some("/first"));
        assert_eq!(out_tr.transactions[0].status, Some(200));
        assert_eq!(out_tr.transactions[1].uri.as_deref(), Some("/second"));
        assert_eq!(out_tr.transactions[1].status, Some(201));

        // 40 pipelined GETs in a single chunk must NOT drop requests 33..40!
        let mut st_pipe = HttpSessionState::new();
        let mut reqs = Vec::new();
        for i in 0..40 {
            reqs.extend_from_slice(format!("GET /p/{i} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes());
        }
        let _ = st_pipe.feed(
            FlowDirection::ClientToServer,
            &reqs,
            "1:pipe40",
            5_000,
            1_048_576,
            &ti,
        );
        assert_eq!(st_pipe.last_uri.as_deref(), Some("/p/39"));
    }

    #[test]
    fn rev_m09_body_decoder_flushes_at_64kib_and_segment_end_not_per_tiny_chunk() {
        let ti = ThreatIntelDb::default();
        let plain = b"TINY_CHUNK_STREAM_PAYLOAD_WITHOUT_EXPLOIT_FRAGMENTATION_MULTIPLICATION";
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(plain).expect("gz write");
        let gz_bytes = gz.finish().expect("gz finish");

        // Feed the entire gzipped response in ONE segment split into 1-byte HTTP chunks!
        let mut wire =
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
                .to_vec();
        for &b in &gz_bytes {
            wire.extend_from_slice(b"1\r\n");
            wire.push(b);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");

        let mut st = HttpSessionState::new();
        let out = st.feed(
            FlowDirection::ServerToClient,
            &wire,
            "1:tiny-chunks",
            1_000,
            1_048_576,
            &ti,
        );
        assert_eq!(
            out.decoded_bodies.len(),
            1,
            "tiny 1-byte HTTP chunks in one segment must coalesce into 1 decoded chunk, got {}",
            out.decoded_bodies.len()
        );
        assert_eq!(out.decoded_bodies[0], plain);
        assert_eq!(out.decoded_body_msg_ids.len(), 1);

        // Also test an incomplete chunked stream in one segment: flushes ONCE at end-of-segment.
        let mut partial_wire =
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
                .to_vec();
        for &b in &gz_bytes[..gz_bytes.len() - 4] {
            partial_wire.extend_from_slice(b"1\r\n");
            partial_wire.push(b);
            partial_wire.extend_from_slice(b"\r\n");
        }
        let mut st_part = HttpSessionState::new();
        let out_part = st_part.feed(
            FlowDirection::ServerToClient,
            &partial_wire,
            "1:partial-tiny",
            2_000,
            1_048_576,
            &ti,
        );
        assert_eq!(
            out_part.decoded_bodies.len(),
            1,
            "incomplete segment with many 1-byte HTTP chunks must flush once at end-of-segment"
        );
        assert_eq!(out_part.decoded_body_msg_ids.len(), 1);
    }
}
