//! Dedicated out-of-band forensic artifact upload conduit (`PUT /v1/xdr/artifacts/upload/{token}`
//! and alias `PUT /v1/artifacts/{token}`).
//!
//! Security & resource invariants:
//! 1. Dedicated port + **Server-only TLS (`with_no_client_auth`)** matching probes' presigned PUT client;
//! 2. 256-bit CSPRNG one-time upload tokens stored **ONLY as `SHA-256(token)`** (`TTL <= 15m`);
//! 3. Atomic `Issued -> Consuming` state flip under lock **BEFORE** reading any body bytes
//!    (defeats concurrent double-PUT races: second caller deterministically receives `409 Conflict`);
//! 4. Requires exact `Content-Length <= max_bytes` (rejects `Transfer-Encoding: chunked` with `411`,
//!    oversized with `413`), enforces global disk quota (`507` on exhaustion), streams directly to
//!    `<data_dir>/artifacts/.staging/<server-uuid>.tmp` (`0700` dir, `0600` file, NEVER embedding
//!    the raw token in filenames), with RAII drop cleanup removing partial files on abort/error,
//!    verifies optional `expected_sha256` (`422` on mismatch), and atomically renames to
//!    `<data_dir>/artifacts/<server-uuid>.bin`.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use flate2::write::GzDecoder;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use xdr_proto::dsse::{encode_hex, is_valid_sha256_hex};

use crate::conduits::tls_util::{
    ConduitAcceptor, HTTP_HEADER_READ_TIMEOUT, ensure_private_dir, secure_random_bytes, unix_now_ms,
};
use crate::config::ArtifactConfig;

/// Maximum completed artifact metadata records retained in memory (bounded LRU/FIFO).
pub const MAX_COMPLETED_ARTIFACT_HISTORY: usize = 4_096;
/// Independent per-conduit connection limit for the out-of-band Artifact Upload listener.
const MAX_ARTIFACT_CONNS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenState {
    Issued,
    Consuming,
    Completed,
}

#[derive(Clone, Debug)]
struct TokenEntry {
    state: TokenState,
    expected_agent_id: String,
    max_bytes: u64,
    expected_sha256: Option<String>,
    expires_at_ms: u64,
}

/// Request to mint a one-time presigned artifact upload token (via Admin API or direct call).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IssueTokenRequest {
    pub expected_agent_id: String,
    #[serde(default)]
    pub max_bytes: u64,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub ttl_secs: u64,
}

/// Response returned when issuing a one-time presigned upload token.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IssuedUploadToken {
    pub token: String,
    pub upload_path: String,
    pub expires_at_ms: u64,
    pub max_bytes: u64,
}

/// Stored metadata of a finalized uploaded artifact.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredArtifact {
    pub artifact_id: String,
    pub expected_agent_id: String,
    pub sha256: String,
    pub bytes: u64,
    pub stored_path: PathBuf,
    pub completed_at_ms: u64,
}

struct ArtifactStoreInner {
    /// Keyed strictly by `SHA-256(raw_token)` (64-hex); raw token is NEVER persisted!
    tokens: HashMap<String, TokenEntry>,
    completed: HashMap<String, StoredArtifact>,
    completed_order: VecDeque<String>,
    used_disk_bytes: u64,
    reserved_disk_bytes: u64,
}

/// Thread-safe, disk-quota-enforcing one-time presigned artifact staging store.
pub struct ArtifactStore {
    cfg: ArtifactConfig,
    artifacts_dir: PathBuf,
    staging_dir: PathBuf,
    inner: Mutex<ArtifactStoreInner>,
}

impl ArtifactStore {
    pub fn open(data_dir: &Path, cfg: ArtifactConfig) -> Result<Arc<Self>, String> {
        let artifacts_dir = data_dir.join("artifacts");
        let staging_dir = artifacts_dir.join(".staging");
        ensure_private_dir(&artifacts_dir)
            .map_err(|e| format!("failed to create artifacts dir: {e}"))?;
        ensure_private_dir(&staging_dir)
            .map_err(|e| format!("failed to create artifacts staging dir: {e}"))?;

        // Clean up any leftover crash-orphaned `.tmp` staging files on startup
        if let Ok(entries) = fs::read_dir(&staging_dir) {
            for ent in entries.flatten() {
                let _ = fs::remove_file(ent.path());
            }
        }

        // Measure existing `.bin` artifacts against global disk quota
        let mut used_disk_bytes = 0u64;
        if let Ok(entries) = fs::read_dir(&artifacts_dir) {
            for ent in entries.flatten() {
                if let Ok(meta) = ent.metadata()
                    && meta.is_file()
                {
                    used_disk_bytes = used_disk_bytes.saturating_add(meta.len());
                }
            }
        }

        Ok(Arc::new(Self {
            cfg,
            artifacts_dir,
            staging_dir,
            inner: Mutex::new(ArtifactStoreInner {
                tokens: HashMap::new(),
                completed: HashMap::new(),
                completed_order: VecDeque::new(),
                used_disk_bytes,
                reserved_disk_bytes: 0,
            }),
        }))
    }

    /// Mints a 256-bit CSPRNG one-time upload token (`TTL <= max_token_ttl_secs`, default 15m),
    /// storing ONLY `SHA-256(token)` in memory.
    pub fn issue_token(&self, req: IssueTokenRequest) -> Result<IssuedUploadToken, String> {
        if req.expected_agent_id.trim().is_empty() {
            return Err("expected_agent_id must be non-empty".into());
        }
        if let Some(sha) = &req.expected_sha256
            && !sha.is_empty()
            && !is_valid_sha256_hex(sha)
        {
            return Err("expected_sha256 must be 64 lowercase hex chars".into());
        }
        let max_bytes = if req.max_bytes == 0 {
            self.cfg.default_max_upload_bytes
        } else {
            req.max_bytes
        };
        if max_bytes > self.cfg.global_disk_quota_bytes {
            return Err(format!(
                "requested max_bytes ({max_bytes}) exceeds global_disk_quota_bytes ({})",
                self.cfg.global_disk_quota_bytes
            ));
        }
        let ttl_secs = if req.ttl_secs == 0 {
            self.cfg.max_token_ttl_secs
        } else if req.ttl_secs > self.cfg.max_token_ttl_secs {
            return Err(format!(
                "ttl_secs ({}) exceeds max_token_ttl_secs ({})",
                req.ttl_secs, self.cfg.max_token_ttl_secs
            ));
        } else {
            req.ttl_secs
        };

        let mut raw = [0u8; 32]; // 256-bit CSPRNG token
        secure_random_bytes(&mut raw)?;
        let token = encode_hex(&raw);
        let token_hash = hash_token(&token);
        let now = unix_now_ms();
        let expires_at_ms = now.saturating_add(ttl_secs.saturating_mul(1000));

        let mut inner = self.inner.lock().unwrap();
        // Prune expired unused tokens
        inner
            .tokens
            .retain(|_, e| e.state == TokenState::Consuming || e.expires_at_ms > now);
        inner.tokens.insert(
            token_hash,
            TokenEntry {
                state: TokenState::Issued,
                expected_agent_id: req.expected_agent_id,
                max_bytes,
                expected_sha256: req.expected_sha256.filter(|s| !s.is_empty()),
                expires_at_ms,
            },
        );

        Ok(IssuedUploadToken {
            upload_path: format!("/v1/xdr/artifacts/upload/{token}"),
            token,
            expires_at_ms,
            max_bytes,
        })
    }

    /// Atomically transitions `Issued -> Consuming` and reserves global disk quota BEFORE any body
    /// bytes are read (eliminating concurrent double-PUT races).
    /// Returns `(token_hash, entry, reserved_bytes)`.
    fn begin_consume(
        &self,
        raw_token: &str,
        content_length: u64,
        is_gzip: bool,
    ) -> Result<(String, TokenEntry, u64), (StatusCode, String)> {
        if raw_token.len() != 64 || !is_valid_sha256_hex(raw_token) {
            return Err((StatusCode::NOT_FOUND, "invalid upload token".into()));
        }
        let token_hash = hash_token(raw_token);
        let now = unix_now_ms();
        let mut inner = self.inner.lock().unwrap();
        let Some(entry) = inner.tokens.get(&token_hash).cloned() else {
            return Err((StatusCode::NOT_FOUND, "unknown upload token".into()));
        };
        if entry.expires_at_ms <= now {
            inner.tokens.remove(&token_hash);
            return Err((StatusCode::NOT_FOUND, "expired upload token".into()));
        }
        match entry.state {
            TokenState::Issued => {}
            TokenState::Consuming | TokenState::Completed => {
                return Err((
                    StatusCode::CONFLICT,
                    "upload token already consumed or in progress".into(),
                ));
            }
        }
        // For gzip uploads allow small gzip framing overhead on wire while strictly enforcing
        // `decompressed_bytes <= entry.max_bytes` during streaming decompression.
        let max_wire_bytes = if is_gzip {
            entry.max_bytes.saturating_add(1024)
        } else {
            entry.max_bytes
        };
        if content_length > max_wire_bytes {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "Content-Length ({content_length}) exceeds token max_bytes ({})",
                    entry.max_bytes
                ),
            ));
        }
        let used_and_reserved = inner
            .used_disk_bytes
            .saturating_add(inner.reserved_disk_bytes);
        let available_quota = self
            .cfg
            .global_disk_quota_bytes
            .saturating_sub(used_and_reserved);
        let reserve_bytes = if is_gzip {
            if available_quota == 0 && content_length > 0 {
                return Err((
                    StatusCode::INSUFFICIENT_STORAGE,
                    "artifact global disk quota exceeded".into(),
                ));
            }
            entry.max_bytes.min(available_quota)
        } else {
            if content_length > available_quota {
                return Err((
                    StatusCode::INSUFFICIENT_STORAGE,
                    "artifact global disk quota exceeded".into(),
                ));
            }
            content_length
        };

        // Atomic flip BEFORE reading body!
        if let Some(slot) = inner.tokens.get_mut(&token_hash) {
            slot.state = TokenState::Consuming;
        }
        inner.reserved_disk_bytes = inner.reserved_disk_bytes.saturating_add(reserve_bytes);
        Ok((token_hash, entry, reserve_bytes))
    }

    fn abort_consume(&self, token_hash: &str, reserved_bytes: u64) {
        let mut inner = self.inner.lock().unwrap();
        inner.reserved_disk_bytes = inner.reserved_disk_bytes.saturating_sub(reserved_bytes);
        // Keep token permanently consumed/removed so failed tampered uploads cannot replay the same token!
        inner.tokens.remove(token_hash);
    }

    fn commit_consume(&self, token_hash: &str, reserved_bytes: u64, artifact: StoredArtifact) {
        let mut inner = self.inner.lock().unwrap();
        inner.reserved_disk_bytes = inner.reserved_disk_bytes.saturating_sub(reserved_bytes);
        inner.used_disk_bytes = inner.used_disk_bytes.saturating_add(artifact.bytes);
        if let Some(slot) = inner.tokens.get_mut(token_hash) {
            slot.state = TokenState::Completed;
        }
        let id = artifact.artifact_id.clone();
        inner.completed.insert(id.clone(), artifact);
        inner.completed_order.push_back(id);
        while inner.completed_order.len() > MAX_COMPLETED_ARTIFACT_HISTORY {
            if let Some(old_id) = inner.completed_order.pop_front() {
                inner.completed.remove(&old_id);
            }
        }
    }

    pub fn reserved_disk_bytes(&self) -> u64 {
        self.inner.lock().unwrap().reserved_disk_bytes
    }

    pub fn get_artifact(&self, artifact_id: &str) -> Option<StoredArtifact> {
        self.inner
            .lock()
            .unwrap()
            .completed
            .get(artifact_id)
            .cloned()
    }

    pub fn completed_count(&self) -> usize {
        self.inner.lock().unwrap().completed.len()
    }

    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }

    pub fn artifacts_dir(&self) -> &Path {
        &self.artifacts_dir
    }
}

fn hash_token(raw_token: &str) -> String {
    encode_hex(&Sha256::digest(raw_token.as_bytes()))
}

/// Cancel-safe RAII staging guard: guarantees BOTH `.tmp` file deletion AND `store.abort_consume`
/// (releasing `reserved_disk_bytes` and expiring the token) on any error, timeout, or abrupt future drop!
struct StagingFileGuard {
    path: PathBuf,
    store: Arc<ArtifactStore>,
    token_hash: String,
    reserved_bytes: u64,
    committed: bool,
}

impl StagingFileGuard {
    fn new(
        path: PathBuf,
        store: Arc<ArtifactStore>,
        token_hash: String,
        reserved_bytes: u64,
    ) -> Self {
        Self {
            path,
            store,
            token_hash,
            reserved_bytes,
            committed: false,
        }
    }

    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for StagingFileGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.path);
            self.store
                .abort_consume(&self.token_hash, self.reserved_bytes);
        }
    }
}

/// Starts the dedicated out-of-band Artifact Upload listener (`with_no_client_auth` Server-TLS)
/// with its own isolated connection semaphore and HTTP header timeout.
pub async fn serve_artifact_listener(
    listener: TcpListener,
    acceptor: ConduitAcceptor,
    store: Arc<ArtifactStore>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let conn_sem = Arc::new(Semaphore::new(MAX_ARTIFACT_CONNS));
    loop {
        tokio::select! {
            res = listener.accept() => {
                let Ok((tcp, remote_addr)) = res else {
                    break;
                };
                let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                    drop(tcp);
                    continue;
                };
                let acceptor = acceptor.clone();
                let store = store.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(stream) = acceptor.accept(tcp, remote_addr).await else {
                        return;
                    };
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let store = store.clone();
                        async move { Ok::<_, hyper::Error>(handle_artifact_request(req, store).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(HTTP_HEADER_READ_TIMEOUT)
                        .serve_connection(io, svc)
                        .await;
                });
            }
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UploadContentEncoding {
    Identity,
    Gzip,
}

fn parse_content_encoding(headers: &http::HeaderMap) -> Result<UploadContentEncoding, String> {
    let mut vals = headers.get_all(CONTENT_ENCODING).iter();
    let Some(first) = vals.next() else {
        return Ok(UploadContentEncoding::Identity);
    };
    if vals.next().is_some() {
        return Err("multiple Content-Encoding headers are not supported".into());
    }
    let raw = first
        .to_str()
        .map_err(|_| "non-UTF-8 Content-Encoding header".to_string())?
        .trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("identity") {
        Ok(UploadContentEncoding::Identity)
    } else if raw.eq_ignore_ascii_case("gzip") {
        Ok(UploadContentEncoding::Gzip)
    } else {
        Err(format!(
            "unsupported Content-Encoding {raw:?} (supported: identity, gzip)"
        ))
    }
}

/// Streaming bounded writer that enforces `decompressed_bytes <= max_bytes` and global disk quota
/// while computing `SHA-256` over uncompressed bytes (`REV-H05`).
struct BoundedHashFileWriter {
    file: fs::File,
    hasher: Sha256,
    written: u64,
    max_bytes: u64,
    quota_limit: u64,
    overflow_error: Option<(StatusCode, String)>,
}

impl BoundedHashFileWriter {
    fn new(file: fs::File, max_bytes: u64, quota_limit: u64) -> Self {
        Self {
            file,
            hasher: Sha256::new(),
            written: 0,
            max_bytes,
            quota_limit,
            overflow_error: None,
        }
    }
}

impl Write for BoundedHashFileWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next = self.written.saturating_add(buf.len() as u64);
        if next > self.max_bytes {
            self.overflow_error = Some((
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "decompressed artifact bytes exceeded token max_bytes ({})",
                    self.max_bytes
                ),
            ));
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "decompressed bytes exceeded max_bytes",
            ));
        }
        if next > self.quota_limit {
            self.overflow_error = Some((
                StatusCode::INSUFFICIENT_STORAGE,
                "decompressed artifact bytes exceeded global disk quota".into(),
            ));
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "decompressed bytes exceeded global disk quota",
            ));
        }
        self.file.write_all(buf)?;
        self.hasher.update(buf);
        self.written = next;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// Handles a single `PUT` / `POST` `/v1/xdr/artifacts/upload/{token}` (or `/v1/artifacts/{token}`) request.
async fn handle_artifact_request(
    mut req: Request<Incoming>,
    store: Arc<ArtifactStore>,
) -> Response<Full<Bytes>> {
    if !matches!(*req.method(), Method::PUT | Method::POST) {
        return json_resp(
            StatusCode::METHOD_NOT_ALLOWED,
            r#"{"error":"method not allowed"}"#,
        );
    }

    let path = req.uri().path();
    let token_opt = path
        .strip_prefix("/v1/xdr/artifacts/upload/")
        .or_else(|| path.strip_prefix("/v1/artifacts/"))
        .filter(|t| !t.contains('/'));
    let Some(raw_token) = token_opt else {
        return json_resp(StatusCode::NOT_FOUND, r#"{"error":"not found"}"#);
    };

    // REV-H05: Validate Content-Encoding BEFORE consuming one-time upload token!
    let encoding = match parse_content_encoding(req.headers()) {
        Ok(enc) => enc,
        Err(msg) => {
            return json_resp(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                &serde_json::json!({ "error": msg }).to_string(),
            );
        }
    };
    let is_gzip = encoding == UploadContentEncoding::Gzip;

    // Reject ANY Transfer-Encoding header unconditionally (411 Length Required)
    if req.headers().contains_key(TRANSFER_ENCODING) {
        return json_resp(
            StatusCode::LENGTH_REQUIRED,
            r#"{"error":"Transfer-Encoding header is not permitted; send exact Content-Length"}"#,
        );
    }

    // Require exact Content-Length header
    let content_length = match req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        Some(len) => len,
        None => {
            return json_resp(
                StatusCode::LENGTH_REQUIRED,
                r#"{"error":"missing or invalid Content-Length header"}"#,
            );
        }
    };

    // Atomic Issued -> Consuming state flip + quota reservation BEFORE reading body!
    let (token_hash, entry, reserved_bytes) =
        match store.begin_consume(raw_token, content_length, is_gzip) {
            Ok(ok) => ok,
            Err((status, msg)) => {
                return json_resp(status, &serde_json::json!({ "error": msg }).to_string());
            }
        };

    // Server-generated UUID filename (NEVER embeds the raw upload token!)
    let artifact_id = uuid::Uuid::new_v4().to_string();
    let staging_path = store.staging_dir.join(format!("{artifact_id}.tmp"));
    let final_path = store.artifacts_dir.join(format!("{artifact_id}.bin"));
    // Construct cancel-safe guard IMMEDIATELY after begin_consume so ANY error or dropped future
    // releases reserved_disk_bytes, removes staging .tmp, and cleans up the token!
    let mut guard = StagingFileGuard::new(
        staging_path.clone(),
        store.clone(),
        token_hash.clone(),
        reserved_bytes,
    );

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = match opts.open(&staging_path) {
        Ok(f) => f,
        Err(e) => {
            drop(guard);
            return json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                &serde_json::json!({ "error": format!("staging open failed: {e}") }).to_string(),
            );
        }
    };

    let timeout = Duration::from_secs(store.cfg.upload_timeout_secs.max(1));

    let stream_res: Result<(String, u64), (StatusCode, String)> =
        tokio::time::timeout(timeout, async {
            let mut wire_received = 0u64;
            if is_gzip {
                let mut gz = GzDecoder::new(BoundedHashFileWriter::new(
                    file,
                    entry.max_bytes,
                    reserved_bytes,
                ));
                while let Some(frame_res) = req.body_mut().frame().await {
                    let frame = frame_res
                        .map_err(|e| (StatusCode::BAD_REQUEST, format!("body read error: {e}")))?;
                    if let Some(chunk) = frame.data_ref() {
                        let next_wire = wire_received.saturating_add(chunk.len() as u64);
                        if next_wire > content_length {
                            return Err((
                                StatusCode::PAYLOAD_TOO_LARGE,
                                "uploaded wire bytes exceeded declared Content-Length".into(),
                            ));
                        }
                        if let Err(e) = gz.write_all(chunk) {
                            if let Some(overflow) = gz.get_ref().overflow_error.clone() {
                                return Err(overflow);
                            }
                            return Err((
                                StatusCode::BAD_REQUEST,
                                format!("invalid gzip artifact payload: {e}"),
                            ));
                        }
                        wire_received = next_wire;
                    }
                }
                if wire_received != content_length {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!(
                            "truncated body: received {wire_received} bytes, expected Content-Length {content_length}"
                        ),
                    ));
                }
                if let Err(e) = gz.try_finish() {
                    if let Some(overflow) = gz.get_ref().overflow_error.clone() {
                        return Err(overflow);
                    }
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("truncated or corrupted gzip trailer: {e}"),
                    ));
                }
                let writer = gz.finish().map_err(|e| {
                    (
                        StatusCode::BAD_REQUEST,
                        format!("gzip stream finalization failed: {e}"),
                    )
                })?;
                if let Some(overflow) = writer.overflow_error {
                    return Err(overflow);
                }
                writer.file.sync_all().map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("staging fsync error: {e}"),
                    )
                })?;
                let actual_sha256 = encode_hex(&writer.hasher.finalize());
                let written = writer.written;
                drop(writer.file);
                Ok((actual_sha256, written))
            } else {
                let mut writer = BoundedHashFileWriter::new(file, entry.max_bytes, reserved_bytes);
                while let Some(frame_res) = req.body_mut().frame().await {
                    let frame = frame_res
                        .map_err(|e| (StatusCode::BAD_REQUEST, format!("body read error: {e}")))?;
                    if let Some(chunk) = frame.data_ref() {
                        let next_wire = wire_received.saturating_add(chunk.len() as u64);
                        if next_wire > content_length || next_wire > entry.max_bytes {
                            return Err((
                                StatusCode::PAYLOAD_TOO_LARGE,
                                "uploaded bytes exceeded declared Content-Length or max_bytes"
                                    .into(),
                            ));
                        }
                        if let Err(e) = writer.write_all(chunk) {
                            if let Some(overflow) = writer.overflow_error.take() {
                                return Err(overflow);
                            }
                            return Err((
                                StatusCode::INTERNAL_SERVER_ERROR,
                                format!("staging write error: {e}"),
                            ));
                        }
                        wire_received = next_wire;
                    }
                }
                if wire_received != content_length {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!(
                            "truncated body: received {wire_received} bytes, expected Content-Length {content_length}"
                        ),
                    ));
                }
                writer.file.sync_all().map_err(|e| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("staging fsync error: {e}"),
                    )
                })?;
                let actual_sha256 = encode_hex(&writer.hasher.finalize());
                let written = writer.written;
                drop(writer.file);
                Ok((actual_sha256, written))
            }
        })
        .await
        .map_err(|_| (StatusCode::REQUEST_TIMEOUT, "artifact upload timed out".into()))
        .and_then(|r| r);

    let (actual_sha256, written) = match stream_res {
        Ok(ok) => ok,
        Err((status, msg)) => {
            drop(guard); // Cancel-safe RAII removes .tmp file AND releases quota + token!
            return json_resp(status, &serde_json::json!({ "error": msg }).to_string());
        }
    };

    if let Some(expected) = &entry.expected_sha256
        && *expected != actual_sha256
    {
        drop(guard);
        return json_resp(
            StatusCode::UNPROCESSABLE_ENTITY,
            &serde_json::json!({
                "error": "sha256 mismatch",
                "expected_sha256": expected,
                "actual_sha256": actual_sha256,
            })
            .to_string(),
        );
    }

    if let Err(e) = fs::rename(&staging_path, &final_path) {
        drop(guard);
        return json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            &serde_json::json!({ "error": format!("atomic rename failed: {e}") }).to_string(),
        );
    }
    guard.commit();

    let stored = StoredArtifact {
        artifact_id: artifact_id.clone(),
        expected_agent_id: entry.expected_agent_id,
        sha256: actual_sha256.clone(),
        bytes: written,
        stored_path: final_path,
        completed_at_ms: unix_now_ms(),
    };
    store.commit_consume(&token_hash, reserved_bytes, stored);

    json_resp(
        StatusCode::OK,
        &serde_json::json!({
            "artifact_id": artifact_id,
            "sha256": actual_sha256,
            "bytes": written,
        })
        .to_string(),
    )
}

fn json_resp(status: StatusCode, body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}

/// Convenience helper for building an `http://` or `https://` artifact URL from bind address + path.
pub fn format_artifact_url(addr: SocketAddr, tls: bool, upload_path: &str) -> String {
    let scheme = if tls { "https" } else { "http" };
    format!("{scheme}://{addr}{upload_path}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn cancel_safety_aborted_upload_releases_quota_cleans_staging_and_expires_token() {
        let dir = std::env::temp_dir().join(format!("xdr-art-cancel-{}", uuid::Uuid::new_v4()));
        let cfg = ArtifactConfig {
            global_disk_quota_bytes: 1024,
            default_max_upload_bytes: 1024,
            max_token_ttl_secs: 300,
            upload_timeout_secs: 30,
        };
        let store = ArtifactStore::open(&dir, cfg).unwrap();
        let issued = store
            .issue_token(IssueTokenRequest {
                expected_agent_id: "a1".into(),
                max_bytes: 1024,
                expected_sha256: None,
                ttl_secs: 300,
            })
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let srv = tokio::spawn(serve_artifact_listener(
            listener,
            ConduitAcceptor::plaintext(),
            store.clone(),
            rx,
        ));

        // Open raw TCP connection, send PUT headers claiming Content-Length: 500 + partial body (10 bytes),
        // wait until server reserves 500 bytes, then abruptly drop the socket!
        {
            let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let raw = format!(
                "PUT {} HTTP/1.1\r\nHost: {}\r\nContent-Length: 500\r\n\r\n0123456789",
                issued.upload_path, addr
            );
            tcp.write_all(raw.as_bytes()).await.unwrap();
            tcp.flush().await.unwrap();
            // Poll briefly for reservation to appear before abrupt disconnect
            for _ in 0..30 {
                if store.reserved_disk_bytes() == 500 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            drop(tcp); // Abrupt client disconnect -> cancels/aborts upload!
        }

        // Wait briefly for Drop guard to release reserved_disk_bytes & clean staging
        let mut released = false;
        for _ in 0..50 {
            if store.reserved_disk_bytes() == 0 {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(released, "aborted upload must release reserved_disk_bytes");
        assert!(
            fs::read_dir(store.staging_dir()).unwrap().next().is_none(),
            "aborted upload must remove staging .tmp file"
        );
        // Token must be cleaned/invalidated (reusing returns 404, not stuck Consuming 409!)
        let err = store.begin_consume(&issued.token, 10, false).unwrap_err();
        assert_eq!(err.0, StatusCode::NOT_FOUND);

        let _ = tx.send(true);
        srv.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn gzip_artifact_upload_verifies_uncompressed_sha256_blocks_zip_bomb_and_rejects_unknown_encoding()
     {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, HOST};
        use http_body_util::BodyExt;

        let dir = std::env::temp_dir().join(format!("xdr-art-gzip-{}", uuid::Uuid::new_v4()));
        let cfg = ArtifactConfig {
            global_disk_quota_bytes: 128 * 1024,
            default_max_upload_bytes: 64 * 1024,
            max_token_ttl_secs: 300,
            upload_timeout_secs: 30,
        };
        let store = ArtifactStore::open(&dir, cfg).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let srv = tokio::spawn(serve_artifact_listener(
            listener,
            ConduitAcceptor::plaintext(),
            store.clone(),
            rx,
        ));

        let send_put = |path: String, enc: Option<&'static str>, body: Vec<u8>| async move {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let io = TokioIo::new(tcp);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let mut builder = Request::builder()
                .method(Method::PUT)
                .uri(path)
                .header(HOST, addr.to_string())
                .header(CONTENT_LENGTH, body.len().to_string());
            if let Some(e) = enc {
                builder = builder.header(CONTENT_ENCODING, e);
            }
            let req = builder.body(Full::new(Bytes::from(body))).unwrap();
            let resp = sender.send_request(req).await.unwrap();
            let status = resp.status();
            let bytes = resp.collect().await.unwrap().to_bytes().to_vec();
            (status, bytes)
        };

        // 1. Unknown Content-Encoding (`br`) returns 415 BEFORE consuming one-time token!
        let raw_payload = b"forensic-memory-dump-raw-bytes-0123456789abcdef".repeat(32);
        let raw_sha256 = encode_hex(&Sha256::digest(&raw_payload));
        let tok_ok = store
            .issue_token(IssueTokenRequest {
                expected_agent_id: "agent-gzip".into(),
                max_bytes: 8 * 1024,
                expected_sha256: Some(raw_sha256.clone()),
                ttl_secs: 300,
            })
            .unwrap();

        let (st_415, _) = send_put(tok_ok.upload_path.clone(), Some("br"), b"abc".to_vec()).await;
        assert_eq!(
            st_415,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unknown Content-Encoding must return 415"
        );

        // 2. Same token STILL works with Content-Encoding: gzip; verifies SHA-256 over uncompressed bytes
        //    and persists the uncompressed raw bytes to <uuid>.bin!
        let mut gz_enc = GzEncoder::new(Vec::new(), Compression::default());
        gz_enc.write_all(&raw_payload).unwrap();
        let compressed = gz_enc.finish().unwrap();
        assert!(compressed.len() < raw_payload.len());

        let (st_200, body_200) =
            send_put(tok_ok.upload_path.clone(), Some("gzip"), compressed).await;
        assert_eq!(
            st_200,
            StatusCode::OK,
            "valid gzip artifact upload must succeed: {}",
            String::from_utf8_lossy(&body_200)
        );
        let resp_json: serde_json::Value = serde_json::from_slice(&body_200).unwrap();
        assert_eq!(resp_json["sha256"].as_str(), Some(raw_sha256.as_str()));
        assert_eq!(resp_json["bytes"].as_u64(), Some(raw_payload.len() as u64));
        let stored = store
            .get_artifact(resp_json["artifact_id"].as_str().unwrap())
            .expect("stored artifact record");
        assert_eq!(
            fs::read(&stored.stored_path).unwrap(),
            raw_payload,
            "stored <uuid>.bin must contain uncompressed raw bytes"
        );

        // 3. Gzip zip-bomb (tiny wire body <= max_bytes, decompressed > max_bytes) -> 413 PAYLOAD TOO LARGE,
        //    staging .tmp removed, and reserved_disk_bytes released!
        let tok_bomb = store
            .issue_token(IssueTokenRequest {
                expected_agent_id: "agent-bomb".into(),
                max_bytes: 4096,
                expected_sha256: None,
                ttl_secs: 300,
            })
            .unwrap();
        let mut bomb_enc = GzEncoder::new(Vec::new(), Compression::best());
        bomb_enc.write_all(&vec![0u8; 64 * 1024]).unwrap();
        let bomb_wire = bomb_enc.finish().unwrap();
        assert!(
            bomb_wire.len() < 1024,
            "zip-bomb wire payload should be tiny"
        );

        let (st_413, _) = send_put(tok_bomb.upload_path.clone(), Some("gzip"), bomb_wire).await;
        assert_eq!(
            st_413,
            StatusCode::PAYLOAD_TOO_LARGE,
            "gzip zip-bomb exceeding max_bytes must return 413"
        );
        assert_eq!(
            store.reserved_disk_bytes(),
            0,
            "zip-bomb rejection must release reserved disk quota"
        );
        assert!(
            fs::read_dir(store.staging_dir()).unwrap().next().is_none(),
            "zip-bomb rejection must clean up staging .tmp file"
        );

        let _ = tx.send(true);
        srv.abort();
        let _ = fs::remove_dir_all(&dir);
    }
}
