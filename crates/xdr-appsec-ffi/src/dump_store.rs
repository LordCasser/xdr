//! Bounded in-memory and optional on-disk (`0700`/`0600`) store for runtime class/script dumps
//! (`RUNTIME_CLASS_DUMP`), plus out-of-band presigned HTTP/HTTPS `PUT` uploader.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;

use sha2::{Digest, Sha256};

#[cfg(not(target_arch = "wasm32"))]
use std::fs::{self, OpenOptions};
#[cfg(not(target_arch = "wasm32"))]
use std::io::{ErrorKind, Read, Write};
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;
#[cfg(not(target_arch = "wasm32"))]
use std::time::SystemTime;

#[cfg(feature = "transport")]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(feature = "transport")]
use std::sync::Arc;
#[cfg(feature = "transport")]
use std::time::Duration;

#[cfg(feature = "transport")]
use flate2::{Compression, write::GzEncoder};
#[cfg(feature = "transport")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "transport")]
use xdr_proto::pb;

/// Maximum total resident bytes across all staged runtime class dumps (64 MiB).
pub const MAX_DUMP_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Maximum allowed byte size for a single staged runtime class dump (4 MiB).
pub const MAX_SINGLE_DUMP_BYTES: usize = 4 * 1024 * 1024;

#[cfg(feature = "transport")]
const ALLOW_INSECURE_HTTP_ENV: &str = "XDR_ALLOW_INSECURE_ARTIFACT_HTTP";

#[cfg(feature = "transport")]
const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "upgrade",
    "expect",
    "authorization",
    "cookie",
];

#[cfg(feature = "transport")]
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(60);

/// Single content-addressed runtime bytecode/script dump staged for forensic retrieval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DumpEntry {
    pub dump_id: String,
    pub label: String,
    pub data: Vec<u8>,
    pub disk_path: Option<PathBuf>,
}

/// Content-addressed LRU cache for `RUNTIME_CLASS_DUMP` artifacts.
#[derive(Debug, Default)]
pub struct DumpStore {
    entries: HashMap<String, DumpEntry>,
    lru_order: VecDeque<String>,
    total_bytes: usize,
    dump_dir: Option<PathBuf>,
    tls_ca_cert_pem: Option<String>,
}

impl DumpStore {
    /// Creates a dump store, optionally persisting copies in `dump_dir` (`0700`/`0600`).
    ///
    /// When `dump_dir` already exists on disk (native targets), scans existing regular `*.bin`
    /// files on startup to hydrate byte usage and prunes the oldest files if total size exceeds
    /// [`MAX_DUMP_TOTAL_BYTES`]. Symlinks are never followed.
    pub fn new(dump_dir: Option<PathBuf>) -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        let mut store = Self {
            entries: HashMap::new(),
            lru_order: VecDeque::new(),
            total_bytes: 0,
            dump_dir,
            tls_ca_cert_pem: None,
        };
        #[cfg(not(target_arch = "wasm32"))]
        {
            store.hydrate_existing_disk_dumps();
            store
        }
        #[cfg(target_arch = "wasm32")]
        {
            Self {
                entries: HashMap::new(),
                lru_order: VecDeque::new(),
                total_bytes: 0,
                dump_dir,
                tls_ca_cert_pem: None,
            }
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn hydrate_existing_disk_dumps(&mut self) {
        let Some(dir) = self.dump_dir.clone() else {
            return;
        };
        let Ok(dir_meta) = fs::symlink_metadata(&dir) else {
            return;
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // SAFETY: `geteuid` is thread-safe and has no preconditions.
            let euid = unsafe { libc::geteuid() };
            if dir_meta.uid() != euid {
                return;
            }
        }

        let Ok(rd) = fs::read_dir(&dir) else {
            return;
        };

        struct DiskCandidate {
            modified: SystemTime,
            file_name: String,
            stem: String,
            path: PathBuf,
            size: u64,
        }

        let mut candidates = Vec::new();
        for entry in rd.flatten() {
            let file_name_os = entry.file_name();
            let Some(file_name) = file_name_os.to_str() else {
                continue;
            };
            if file_name.starts_with('.') {
                continue;
            }
            let Some(stem) = file_name.strip_suffix(".bin") else {
                continue;
            };
            if stem.is_empty() {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            candidates.push(DiskCandidate {
                modified,
                file_name: file_name.to_string(),
                stem: stem.to_string(),
                path,
                size: meta.len(),
            });
        }

        // Oldest first; deterministic tie-breaker by filename.
        candidates.sort_by(|a, b| {
            a.modified
                .cmp(&b.modified)
                .then(a.file_name.cmp(&b.file_name))
        });

        let mut disk_total: u64 = candidates
            .iter()
            .fold(0u64, |acc, c| acc.saturating_add(c.size));
        let budget = MAX_DUMP_TOTAL_BYTES as u64;
        let mut start_idx = 0usize;
        while start_idx < candidates.len() && disk_total > budget {
            let victim = &candidates[start_idx];
            let _ = fs::remove_file(&victim.path);
            disk_total = disk_total.saturating_sub(victim.size);
            start_idx += 1;
        }

        for cand in candidates.into_iter().skip(start_idx) {
            if cand.size == 0 {
                let _ = fs::remove_file(&cand.path);
                continue;
            }
            let remaining = MAX_DUMP_TOTAL_BYTES.saturating_sub(self.total_bytes);
            if remaining == 0 {
                let _ = fs::remove_file(&cand.path);
                continue;
            }
            let mut opts = OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let Ok(f) = opts.open(&cand.path) else {
                continue;
            };
            let Ok(fmeta) = f.metadata() else {
                continue;
            };
            if !fmeta.is_file() {
                continue;
            }
            let mut data = Vec::new();
            let limit = remaining.saturating_add(1) as u64;
            if f.take(limit).read_to_end(&mut data).is_err() {
                continue;
            }
            if data.is_empty() || data.len() > remaining {
                let _ = fs::remove_file(&cand.path);
                continue;
            }
            self.total_bytes = self.total_bytes.saturating_add(data.len());
            self.entries.insert(
                cand.stem.clone(),
                DumpEntry {
                    dump_id: cand.stem.clone(),
                    label: String::new(),
                    data,
                    disk_path: Some(cand.path),
                },
            );
            self.lru_order.push_back(cand.stem);
        }
    }

    /// Attaches an optional CA PEM path or inline PEM string used for HTTPS presigned `PUT` uploads.
    pub fn with_tls_ca(mut self, ca_cert_pem: Option<String>) -> Self {
        self.tls_ca_cert_pem = ca_cert_pem.filter(|s| !s.trim().is_empty());
        self
    }

    /// Stages `data` under its lowercase hex SHA-256 `dump_id`, deduplicating identical payloads
    /// and evicting least-recently-used entries to stay within [`MAX_DUMP_TOTAL_BYTES`].
    pub fn stage(&mut self, label: &str, data: &[u8]) -> Result<String, String> {
        if data.is_empty() {
            return Err("运行时类字节码快照不能为空".to_string());
        }
        if data.len() > MAX_SINGLE_DUMP_BYTES {
            return Err(format!(
                "单份运行时类字节码快照大小（{} 字节）超过上限（{} 字节）",
                data.len(),
                MAX_SINGLE_DUMP_BYTES
            ));
        }

        let dump_id = xdr_proto::dsse::encode_hex(&Sha256::digest(data));

        if self.entries.contains_key(&dump_id) {
            self.touch_lru(&dump_id);
            return Ok(dump_id);
        }

        while self.total_bytes.saturating_add(data.len()) > MAX_DUMP_TOTAL_BYTES {
            let Some(evict_id) = self.lru_order.pop_front() else {
                break;
            };
            if let Some(evicted) = self.entries.remove(&evict_id) {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.data.len());
                #[cfg(not(target_arch = "wasm32"))]
                if let Some(path) = evicted.disk_path {
                    let _ = fs::remove_file(path);
                }
            }
        }

        #[cfg(not(target_arch = "wasm32"))]
        let disk_path = if let Some(dir) = &self.dump_dir {
            let path = persist_dump_file(dir, &dump_id, data)?;
            Some(path)
        } else {
            None
        };
        #[cfg(target_arch = "wasm32")]
        let disk_path: Option<PathBuf> = {
            let _ = &self.dump_dir;
            None
        };

        self.total_bytes = self.total_bytes.saturating_add(data.len());
        self.entries.insert(
            dump_id.clone(),
            DumpEntry {
                dump_id: dump_id.clone(),
                label: label.to_string(),
                data: data.to_vec(),
                disk_path,
            },
        );
        self.lru_order.push_back(dump_id.clone());
        Ok(dump_id)
    }

    /// Looks up a staged dump by its 64-char SHA-256 hex ID.
    pub fn get(&self, dump_id: &str) -> Option<&DumpEntry> {
        self.entries.get(dump_id)
    }

    /// Number of currently staged dumps.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no dumps are staged.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Total resident payload bytes across all staged dumps.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Returns the configured optional CA cert path/PEM for HTTPS presigned uploads.
    pub fn tls_ca_cert_pem(&self) -> Option<&str> {
        self.tls_ca_cert_pem.as_deref()
    }

    fn touch_lru(&mut self, dump_id: &str) {
        if let Some(pos) = self.lru_order.iter().position(|id| id == dump_id) {
            self.lru_order.remove(pos);
        }
        self.lru_order.push_back(dump_id.to_string());
    }

    /// Uploads a staged `RUNTIME_CLASS_DUMP` artifact to an out-of-band presigned HTTP/HTTPS `PUT`
    /// URL without following `3xx` redirects, enforcing fixed `Content-Length` and raw SHA-256.
    #[cfg(feature = "transport")]
    pub async fn upload_artifact(
        &self,
        req: &pb::ArtifactRequest,
    ) -> Result<pb::ArtifactReceipt, String> {
        let id = req.artifact_id.trim();
        let entry = self
            .entries
            .get(id)
            .ok_or_else(|| "未找到指定的运行时类字节码快照".to_string())?;
        upload_entry(entry, req, self.tls_ca_cert_pem.as_deref()).await
    }
}

/// Uploads a cloned [`DumpEntry`] without holding any mutex across async network I/O.
#[cfg(feature = "transport")]
pub async fn upload_entry(
    entry: &DumpEntry,
    req: &pb::ArtifactRequest,
    tls_ca_pem: Option<&str>,
) -> Result<pb::ArtifactReceipt, String> {
    let max_bytes = if req.max_bytes == 0 {
        MAX_SINGLE_DUMP_BYTES as u64
    } else {
        req.max_bytes.min(MAX_SINGLE_DUMP_BYTES as u64)
    };
    let raw_bytes = entry.data.len() as u64;
    if raw_bytes > max_bytes {
        return Err(format!(
            "运行时类字节码快照大小（{raw_bytes} 字节）超过允许上限（{max_bytes} 字节）"
        ));
    }

    let expected_sha = normalize_optional_sha256(&req.expected_sha256)?;
    let raw_sha256 = xdr_proto::dsse::encode_hex(&Sha256::digest(&entry.data));
    let codec = if req.compress_gzip {
        "gzip"
    } else {
        "identity"
    };
    let resolved_origin = if entry.label.is_empty() {
        format!("runtime_class_dump:{}", entry.dump_id)
    } else {
        format!("runtime_class_dump:{}:{}", entry.dump_id, entry.label)
    };

    // Short-circuit deduplication when expected_sha256 matches or upload_url is empty.
    if expected_sha
        .as_deref()
        .is_some_and(|exp| exp == raw_sha256.as_str())
        || req.upload_url.trim().is_empty()
    {
        return Ok(pb::ArtifactReceipt {
            sha256: raw_sha256,
            raw_bytes,
            uploaded_bytes: 0,
            codec: codec.to_string(),
            http_status: 0,
            resolved_origin,
            deduplicated: true,
        });
    }

    let policy = UploadSecurityPolicy::from_env();
    let parsed = ParsedPutUrl::parse_with_policy(&req.upload_url, &req.upload_headers, policy)?;

    let body: Vec<u8> = if req.compress_gzip {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut enc, &entry.data)
            .map_err(|e| format!("gzip 压缩运行时类字节码失败：{e}"))?;
        enc.finish()
            .map_err(|e| format!("完成运行时类字节码 gzip 压缩失败：{e}"))?
    } else {
        entry.data.clone()
    };

    let uploaded_bytes = body.len() as u64;
    let status = tokio::time::timeout(
        UPLOAD_TIMEOUT,
        send_put(&parsed, &body, codec, tls_ca_pem, policy),
    )
    .await
    .map_err(|_| format!("对象存储直传超时（{:?}）", UPLOAD_TIMEOUT))??;

    Ok(pb::ArtifactReceipt {
        sha256: raw_sha256,
        raw_bytes,
        uploaded_bytes,
        codec: codec.to_string(),
        http_status: u32::from(status),
        resolved_origin,
        deduplicated: false,
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn persist_dump_file(dir: &Path, dump_id: &str, data: &[u8]) -> Result<PathBuf, String> {
    ensure_dir_0700(dir)?;
    let final_path = dir.join(format!("{dump_id}.bin"));
    write_file_atomic_0600(&final_path, data)?;
    Ok(final_path)
}

/// Ensures `dir` exists as a real non-symlink directory owned by the current effective UID with
/// `0700` permissions on Unix (fail-closed).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn ensure_dir_0700(dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("拒绝使用符号链接目录：{}", dir.display()));
            }
            if !meta.is_dir() {
                return Err(format!("目标路径不是目录：{}", dir.display()));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)
                    .map_err(|err| format!("创建目录 {} 失败：{err}", dir.display()))?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(dir)
                    .map_err(|err| format!("创建目录 {} 失败：{err}", dir.display()))?;
            }
            let created_meta = fs::symlink_metadata(dir)
                .map_err(|err| format!("校验新建目录 {} 元数据失败：{err}", dir.display()))?;
            if created_meta.file_type().is_symlink() || !created_meta.is_dir() {
                return Err(format!(
                    "目录 {} 校验失败（非普通目录或为符号链接）",
                    dir.display()
                ));
            }
        }
        Err(e) => {
            return Err(format!("检查目录 {} 元数据失败：{e}", dir.display()));
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

        let dir_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir)
            .map_err(|e| format!("安全打开目录 {} 失败（拒绝符号链接）：{e}", dir.display()))?;
        let meta = dir_fd
            .metadata()
            .map_err(|e| format!("读取目录 {} fstat 元数据失败：{e}", dir.display()))?;
        if !meta.is_dir() {
            return Err(format!("目标路径 {} 不是目录", dir.display()));
        }
        // SAFETY: `geteuid` is thread-safe and has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(format!(
                "目录 {} 所有者 uid={} 与当前进程 euid={} 不一致",
                dir.display(),
                meta.uid(),
                euid
            ));
        }
        if (meta.mode() & 0o777) != 0o700 {
            dir_fd
                .set_permissions(fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("强制收紧目录 {} 权限为 0700 失败：{e}", dir.display()))?;
            let verified = dir_fd
                .metadata()
                .map_err(|e| format!("复验目录 {} 权限失败：{e}", dir.display()))?;
            if (verified.mode() & 0o777) != 0o700 {
                return Err(format!(
                    "目录 {} 权限收紧未生效（实际 {:04o}，期望 0700）",
                    dir.display(),
                    verified.mode() & 0o777
                ));
            }
        }
    }
    Ok(())
}

/// Atomically writes `data` to `path` using a sibling `0600` (`O_NOFOLLOW`) temporary file,
/// `sync_all()`, atomic `rename`, and parent directory `sync_all()`.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn write_file_atomic_0600(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_dir_0700(parent)?;
    }
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("xdr-file");
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| format!("创建临时文件 {} 失败：{e}", tmp_path.display()))?;
    if let Err(e) = f.write_all(data).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("写入临时文件 {} 失败：{e}", tmp_path.display()));
    }
    drop(f);

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("原子替换文件 {} 失败：{e}", path.display()));
    }

    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(dir_fd) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent)
        {
            let _ = dir_fd.sync_all();
        }
    }
    Ok(())
}

#[cfg(feature = "transport")]
fn normalize_optional_sha256(raw: &str) -> Result<Option<String>, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(None);
    }
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected_sha256 必须是 64 位十六进制 SHA-256 摘要".to_string());
    }
    Ok(Some(s.to_ascii_lowercase()))
}

#[cfg(feature = "transport")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UploadSecurityPolicy {
    allow_insecure_http: bool,
    allow_loopback: bool,
    allow_test_loopback_http: bool,
}

#[cfg(feature = "transport")]
impl UploadSecurityPolicy {
    fn from_env() -> Self {
        let env_insecure = std::env::var(ALLOW_INSECURE_HTTP_ENV).ok().as_deref() == Some("1");
        Self {
            allow_insecure_http: env_insecure,
            allow_loopback: env_insecure || cfg!(test),
            allow_test_loopback_http: cfg!(test),
        }
    }

    #[cfg(test)]
    const fn strict() -> Self {
        Self {
            allow_insecure_http: false,
            allow_loopback: false,
            allow_test_loopback_http: false,
        }
    }
}

#[cfg(feature = "transport")]
fn is_loopback_host(host: &str) -> bool {
    host == "127.0.0.1" || host == "::1" || host.eq_ignore_ascii_case("localhost")
}

#[cfg(feature = "transport")]
struct ParsedPutUrl {
    tls: bool,
    host: String,
    port: u16,
    host_header: String,
    path_and_query: String,
    headers: Vec<(String, String)>,
}

#[cfg(feature = "transport")]
impl ParsedPutUrl {
    fn parse_with_policy(
        raw_url: &str,
        extra_headers: &HashMap<String, String>,
        policy: UploadSecurityPolicy,
    ) -> Result<Self, String> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
            return Err("upload_url 非法或包含控制字符".to_string());
        }
        let uri: http::Uri = trimmed
            .parse()
            .map_err(|e| format!("upload_url 解析失败：{e}"))?;
        let tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            other => {
                return Err(format!(
                    "upload_url 仅支持 https 或 http 协议（收到 {other:?}）"
                ));
            }
        };
        let authority = uri
            .authority()
            .ok_or_else(|| "upload_url 缺少目标主机名".to_string())?;
        if authority.as_str().contains('@') {
            return Err("upload_url 禁止内嵌用户信息（userinfo）".to_string());
        }
        let host = authority.host().trim_matches(['[', ']']).to_string();
        if host.is_empty() {
            return Err("upload_url 主机名为空".to_string());
        }
        let test_loopback_http = policy.allow_test_loopback_http && is_loopback_host(&host);
        if !tls && !policy.allow_insecure_http && !test_loopback_http {
            return Err(format!(
                "拒绝向非加密 http:// 地址上传取证样本（必须使用 https://，除非显式开启 {ALLOW_INSECURE_HTTP_ENV}=1）"
            ));
        }
        if !policy.allow_loopback && host.eq_ignore_ascii_case("localhost") {
            return Err("拒绝连接本机回环上传地址：localhost（防 SSRF）".to_string());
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
                return Err(format!("upload_headers 包含非法请求头名：{k:?}"));
            }
            if FORBIDDEN_HEADERS
                .iter()
                .any(|f| name.eq_ignore_ascii_case(f))
            {
                return Err(format!("upload_headers 禁止覆盖协议关键头：{name}"));
            }
            if v.chars().any(|c| c.is_control()) {
                return Err(format!("upload_headers[{name}] 包含控制字符或换行符"));
            }
            headers.push((name.to_string(), v.clone()));
        }
        headers.sort_by(|a, b| a.0.cmp(&b.0));

        Ok(Self {
            tls,
            host,
            port,
            host_header,
            path_and_query,
            headers,
        })
    }
}

/// Validates a resolved IP address against the anti-SSRF denylist (unwrapping IPv4-mapped IPv6
/// addresses via `to_canonical` before checking loopback, unspecified, link-local/IMDS,
/// Alibaba Cloud IMDS, Azure WireServer, multicast, and broadcast ranges).
#[cfg(feature = "transport")]
fn validate_upload_ip(raw_ip: IpAddr, allow_loopback: bool) -> Result<(), String> {
    let ip = raw_ip.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() {
        return Err(format!(
            "拒绝连接未指定或组播取件上传地址：{raw_ip}（防 SSRF）"
        ));
    }
    if ip.is_loopback() && !allow_loopback {
        return Err(format!("拒绝连接本机回环上传地址：{raw_ip}（防 SSRF）"));
    }
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if octets[0] == 0 || v4.is_broadcast() {
                return Err(format!(
                    "拒绝连接保留或广播 IPv4 上传地址：{raw_ip}（防 SSRF）"
                ));
            }
            if v4.is_link_local()
                || v4 == Ipv4Addr::new(100, 100, 100, 200)
                || v4 == Ipv4Addr::new(168, 63, 129, 16)
            {
                return Err(format!(
                    "拒绝连接链路本地或云元数据（IMDS/WireServer）地址：{raw_ip}（防 SSRF）"
                ));
            }
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_aws_imds_v6 = v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
            if is_link_local || is_aws_imds_v6 {
                return Err(format!(
                    "拒绝连接 IPv6 链路本地或云元数据（IMDS）地址：{raw_ip}（防 SSRF）"
                ));
            }
        }
    }
    Ok(())
}

/// Resolves the upload target hostname once and validates every returned address against the
/// SSRF denylist before pinning TCP connection directly to the validated `SocketAddr` list.
#[cfg(feature = "transport")]
async fn resolve_validated_addrs(
    target: &ParsedPutUrl,
    allow_loopback: bool,
) -> Result<Vec<SocketAddr>, String> {
    let resolved: Vec<SocketAddr> = if let Ok(ip) = target.host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, target.port)]
    } else {
        tokio::time::timeout(
            Duration::from_secs(10),
            tokio::net::lookup_host((target.host.as_str(), target.port)),
        )
        .await
        .map_err(|_| format!("解析对象存储域名 {}:{} 超时", target.host, target.port))?
        .map_err(|e| format!("解析对象存储域名 {}:{} 失败：{e}", target.host, target.port))?
        .collect()
    };
    if resolved.is_empty() {
        return Err(format!(
            "对象存储域名 {}:{} 未解析出任何可用地址",
            target.host, target.port
        ));
    }
    for addr in &resolved {
        validate_upload_ip(addr.ip(), allow_loopback)?;
    }
    Ok(resolved)
}

#[cfg(feature = "transport")]
async fn send_put(
    target: &ParsedPutUrl,
    body: &[u8],
    codec: &str,
    tls_ca_pem: Option<&str>,
    policy: UploadSecurityPolicy,
) -> Result<u16, String> {
    let validated_addrs = resolve_validated_addrs(target, policy.allow_loopback).await?;
    let tcp = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::net::TcpStream::connect(validated_addrs.as_slice()),
    )
    .await
    .map_err(|_| format!("连接对象存储 {}:{} 超时", target.host, target.port))?
    .map_err(|e| format!("连接对象存储 {}:{} 失败：{e}", target.host, target.port))?;

    if target.tls {
        let connector = build_upload_tls_connector(tls_ca_pem)?;
        let server_name = rustls::pki_types::ServerName::try_from(target.host.clone())
            .map_err(|e| format!("TLS 目标主机名无效（{}）：{e}", target.host))?;
        let tls_stream =
            tokio::time::timeout(Duration::from_secs(15), connector.connect(server_name, tcp))
                .await
                .map_err(|_| "对象存储 TLS 握手超时".to_string())?
                .map_err(|e| format!("对象存储 TLS 握手失败：{e}"))?;
        write_http1_put(tls_stream, target, body, codec).await
    } else {
        write_http1_put(tcp, target, body, codec).await
    }
}

#[cfg(feature = "transport")]
fn build_upload_tls_connector(
    ca_override: Option<&str>,
) -> Result<tokio_rustls::TlsConnector, String> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};

    let pem_bytes = if let Some(spec) = ca_override.map(str::trim).filter(|s| !s.is_empty()) {
        if spec.contains("-----BEGIN ") {
            spec.as_bytes().to_vec()
        } else {
            fs::read(spec).map_err(|e| format!("读取对象存储 CA 证书 {spec} 失败：{e}"))?
        }
    } else {
        let ca_path = std::env::var("XDR_ARTIFACT_CA")
            .or_else(|_| std::env::var("XDR_CA"))
            .map_err(|_| {
                "HTTPS 对象存储直传需要配置 tls_ca_cert_pem、XDR_ARTIFACT_CA 或 XDR_CA 信任根证书"
                    .to_string()
            })?;
        fs::read(&ca_path).map_err(|e| format!("读取对象存储 CA 证书 {ca_path} 失败：{e}"))?
    };

    let certs = CertificateDer::pem_slice_iter(&pem_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("解析对象存储 CA 证书 PEM 失败：{e}"))?;
    if certs.is_empty() {
        return Err("对象存储 CA 证书为空".to_string());
    }
    let mut roots = rustls::RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err("无法载入有效的对象存储 CA 信任根".to_string());
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS 协议版本初始化失败：{e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

#[cfg(feature = "transport")]
async fn write_http1_put<S>(
    mut stream: S,
    target: &ParsedPutUrl,
    body: &[u8],
    codec: &str,
) -> Result<u16, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut req_head = format!(
        "PUT {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\nUser-Agent: xdr-rasp/{}\r\n",
        target.path_and_query,
        target.host_header,
        body.len(),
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

    stream
        .write_all(req_head.as_bytes())
        .await
        .map_err(|e| format!("发送 HTTP PUT 请求头失败：{e}"))?;
    stream
        .write_all(body)
        .await
        .map_err(|e| format!("发送 HTTP PUT 请求体失败：{e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("刷新 HTTP PUT 上传流失败：{e}"))?;

    let mut resp_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    while resp_buf.len() < 16 * 1024 {
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("读取对象存储响应失败：{e}"))?;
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

#[cfg(feature = "transport")]
fn parse_http_status(resp: &[u8]) -> Result<u16, String> {
    let text = String::from_utf8_lossy(resp);
    let status_line = text
        .lines()
        .next()
        .ok_or_else(|| "对象存储返回空响应".to_string())?;
    let mut parts = status_line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        return Err(format!("对象存储响应协议无法识别：{status_line}"));
    }
    let code: u16 = parts
        .next()
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| format!("对象存储状态码无法解析：{status_line}"))?;
    if (300..400).contains(&code) {
        return Err(format!(
            "拒绝跟随对象存储 HTTP {code} 重定向响应（防预签名凭据泄露与 SSRF）"
        ));
    }
    if !(200..300).contains(&code) {
        let snippet: String = text
            .split_once("\r\n\r\n")
            .or_else(|| text.split_once("\n\n"))
            .map(|(_, b)| b.trim())
            .unwrap_or("")
            .chars()
            .take(160)
            .collect();
        return Err(format!("对象存储返回非 2xx 状态码 HTTP {code}：{snippet}"));
    }
    Ok(code)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn make_tmp(prefix: &str) -> PathBuf {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "xdr-dump-store-unit-{prefix}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn ensure_dir_0700_rejects_symlinks_and_tightens_permissions() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let base = make_tmp("h02");
        let real_dir = base.join("real");
        fs::create_dir(&real_dir).unwrap();
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o755)).unwrap();

        // Real directory with 0755 is tightened to 0700 fail-closed.
        ensure_dir_0700(&real_dir).unwrap();
        let mode = fs::symlink_metadata(&real_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);

        // Symlink pointing to a valid 0700 directory MUST be refused.
        let link_dir = base.join("link");
        symlink(&real_dir, &link_dir).unwrap();
        let err = ensure_dir_0700(&link_dir).unwrap_err();
        assert!(err.contains("符号链接"), "{err}");

        // Regular file MUST be refused.
        let reg_file = base.join("file.txt");
        fs::write(&reg_file, b"not-a-dir").unwrap();
        let err = ensure_dir_0700(&reg_file).unwrap_err();
        assert!(err.contains("不是目录"), "{err}");

        // Atomic write enforces 0600 permissions.
        let target = real_dir.join("sample.bin");
        write_file_atomic_0600(&target, b"hello").unwrap();
        let fmode = fs::symlink_metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(fmode, 0o600);

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(feature = "transport")]
    #[test]
    fn rev_h06_rejects_ssrf_ips_plaintext_http_and_forbidden_headers() {
        // 1. SSRF denylist covers IMDS, Alibaba metadata, Azure WireServer, loopback,
        // unspecified, link-local, multicast, broadcast, and IPv4-mapped IPv6 unwrapping.
        let blocked_strict = [
            "169.254.169.254",
            "169.254.0.1",
            "100.100.100.200",
            "168.63.129.16",
            "127.0.0.1",
            "127.0.1.1",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fd00:ec2::254",
            "ff02::1",
            "::ffff:169.254.169.254",
            "::ffff:100.100.100.200",
            "::ffff:168.63.129.16",
            "::ffff:127.0.0.1",
        ];
        for raw in blocked_strict {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                validate_upload_ip(ip, false).is_err(),
                "SSRF IP `{raw}` MUST be rejected under strict policy"
            );
        }

        // Even when loopback is explicitly allowed (test/debug mode), cloud IMDS/WireServer,
        // link-local, unspecified, multicast, and broadcast remain strictly blocked.
        assert!(validate_upload_ip("127.0.0.1".parse().unwrap(), true).is_ok());
        assert!(validate_upload_ip("::1".parse().unwrap(), true).is_ok());
        for always_blocked in [
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "fe80::1",
            "ff02::1",
        ] {
            let ip: IpAddr = always_blocked.parse().unwrap();
            assert!(
                validate_upload_ip(ip, true).is_err(),
                "non-loopback SSRF IP `{always_blocked}` MUST remain blocked even when loopback is enabled"
            );
        }

        // Public IPv4/IPv6 destinations pass validation.
        assert!(validate_upload_ip("93.184.216.34".parse().unwrap(), false).is_ok());
        assert!(
            validate_upload_ip("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap(), false)
                .is_ok()
        );

        // 2. Plaintext http:// is rejected by default (including http://example.com even in cfg(test)).
        let empty = HashMap::new();
        assert!(
            ParsedPutUrl::parse_with_policy(
                "http://example.com/bucket/dump",
                &empty,
                UploadSecurityPolicy::strict(),
            )
            .is_err()
        );
        assert!(
            ParsedPutUrl::parse_with_policy(
                "http://example.com/bucket/dump",
                &empty,
                UploadSecurityPolicy {
                    allow_insecure_http: false,
                    allow_loopback: true,
                    allow_test_loopback_http: true,
                },
            )
            .is_err()
        );
        assert!(
            ParsedPutUrl::parse_with_policy(
                "http://127.0.0.1:8080/dump",
                &empty,
                UploadSecurityPolicy::strict(),
            )
            .is_err()
        );
        assert!(
            ParsedPutUrl::parse_with_policy(
                "https://localhost/dump",
                &empty,
                UploadSecurityPolicy::strict(),
            )
            .is_err()
        );
        assert!(
            ParsedPutUrl::parse_with_policy(
                "https://s3.example.com/bucket/dump?X-Amz-Signature=abc",
                &empty,
                UploadSecurityPolicy::strict(),
            )
            .is_ok()
        );

        // 3. Forbidden headers (`expect`, `authorization`, `cookie`, case-insensitive) rejected.
        for bad_header in [
            "expect",
            "Expect",
            "authorization",
            "Authorization",
            "cookie",
            "Cookie",
            "HOST",
        ] {
            let mut hdrs = HashMap::new();
            hdrs.insert(bad_header.to_string(), "value".to_string());
            let err = ParsedPutUrl::parse_with_policy(
                "https://s3.example.com/bucket/dump",
                &hdrs,
                UploadSecurityPolicy::strict(),
            )
            .err()
            .expect("forbidden header must be rejected");
            assert!(
                err.contains("禁止覆盖"),
                "header `{bad_header}` error unexpected: {err}"
            );
        }
    }
}
