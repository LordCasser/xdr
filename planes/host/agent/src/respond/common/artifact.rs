//! 带外预签名流式取件与无文件进程可执行映像提取（FETCH_ARTIFACT）。
//!
//! 架构设计要点（见 openspec/specs/response-and-forensics/design.md）：
//! 1. 绝不通过 gRPC 控制流回传文件字节：控制流只收结构化指令并回传 `ArtifactReceipt`（原文 SHA-256、字节计数、HTTP 状态码）；
//! 2. 双源安全提取：
//!    - `FILE_PATH`：强制走 `crate::safepath::open_regular_strict`（Linux `openat2` 无符号链接穿越 + `O_NONBLOCK` + `fstatfs` 伪文件系统魔数黑名单；Windows 重解析点拦截）；
//!    - `PROCESS_EXECUTABLE`：强制走 `crate::process_identity::open_verified_exe` 校验 `(pid, process_guid, OS 创建时间)`，支持在 `KillProcess` 前提取 `/proc/<pid>/exe` 指向的 `memfd` 无文件载荷或已被删除的运行中 ELF；
//! 3. 恒定内存（~128 KiB）两阶段定长流式上传：
//!    - 对象存储（S3 / MinIO / OBS）的预签名 `PUT` 要求精确的 `Content-Length` 头（拒绝未签名的 chunked 传输）；
//!    - 阶段一在 `0700` 私有暂存目录（`artifact-staging/`）内按 `64 KiB` 分块流式读取原句柄、严格检查 `max_bytes` 上限、计算未压缩原文 `SHA-256`，并按需流式 `gzip` 写入 `0600` 临时文件（`StagingGuard` 确保任何返回或取消路径立即删除临时文件）；
//!    - 若命中 `expected_sha256`（或 `upload_url` 为空），立即短路免传（`deduplicated = true`）；
//!    - 阶段二使用纯 Rust HTTP/1.1 + `tokio_rustls` 发送带精确 `Content-Length` 的 `PUT` 流，严禁 CRLF 头部注入且绝不跟随 `3xx` 重定向（防御预签名凭据泄露与 SSRF）。

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

use super::Outcome;
use crate::pb::{ArtifactReceipt, ArtifactRequest, ArtifactSourceKind, Command};

/// 未显式指定 max_bytes 时的默认单次提取上限：100 MiB（对齐商业 EDR 单文件默认上界）
const DEFAULT_MAX_BYTES: u64 = 100 * 1024 * 1024;
/// 绝对硬上限：4 GiB（防恶意超大参数耗尽磁盘）
const HARD_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// 流式读写块大小：64 KiB
const CHUNK_BYTES: usize = 64 * 1024;
/// 单次取件（含本地流式哈希/暂存 + DNS + TLS/HTTP 上传）默认总超时：120 秒（受 Command.timeout_ms 覆盖，封顶 30 分钟）
const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_FETCH_TIMEOUT: Duration = Duration::from_secs(1800);
/// 全局并发 FETCH_ARTIFACT 硬上限（防止批量取证耗尽磁盘 I/O 与上行带宽）
const MAX_CONCURRENT_ARTIFACT_FETCHES: usize = 4;
/// 显式放行非加密 `http://` 与回环取件目标的环境变量开关（仅限受控测试环境置 `"1"`）
const ALLOW_INSECURE_HTTP_ENV: &str = "XDR_ALLOW_INSECURE_ARTIFACT_HTTP";
/// 禁止由 upload_headers 覆盖的协议关键头（小写比较）
const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "upgrade",
    "expect",
];

fn artifact_semaphore() -> &'static Semaphore {
    static SEM: OnceLock<Semaphore> = OnceLock::new();
    SEM.get_or_init(|| Semaphore::new(MAX_CONCURRENT_ARTIFACT_FETCHES))
}

fn insecure_http_allowed_by_env() -> bool {
    std::env::var(ALLOW_INSECURE_HTTP_ENV).ok().as_deref() == Some("1")
}

struct StagingGuard {
    path: PathBuf,
}

impl StagingGuard {
    fn create(dir: &Path, id: &str) -> Result<(Self, File), String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| format!("创建取件暂存目录失败：{e}"))?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(dir).map_err(|e| format!("创建取件暂存目录失败：{e}"))?;

        let path = dir.join(format!("{}-{}.part", id, uuid::Uuid::new_v4()));
        let mut opts = OpenOptions::new();
        // L2-15：以读写模式独占新建暂存句柄，写完直接 seek(0) 复用同一句柄上传，彻底杜绝按路径重开 TOCTOU
        opts.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts
            .open(&path)
            .map_err(|e| format!("创建取件暂存文件失败：{e}"))?;
        Ok((Self { path }, file))
    }
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

enum PreparedArtifact {
    /// 空 `upload_url` 或命中 `expected_sha256` 内容去重：全程零暂存落盘直接返回摘要元数据
    Deduplicated {
        raw_sha256: String,
        raw_bytes: u64,
        codec: &'static str,
        resolved_origin: String,
    },
    /// 需要网络直传：保持已回绕至偏移 0 的同一打开文件句柄 `staged_file` 与清理守卫
    Staged {
        _guard: StagingGuard,
        staged_file: File,
        raw_sha256: String,
        raw_bytes: u64,
        staged_bytes: u64,
        codec: &'static str,
        resolved_origin: String,
    },
}

pub async fn fetch(cmd: &Command) -> (Outcome, Option<ArtifactReceipt>) {
    let Some(req) = cmd.artifact.as_ref() else {
        return (Outcome::failed("缺少 artifact 取件参数"), None);
    };
    if req.source_kind() == ArtifactSourceKind::RuntimeClassDump {
        return (
            Outcome::unsupported(
                "运行时内存类字节码取件（RUNTIME_CLASS_DUMP）由独立应用层 RASP 运行时承接，主机守护进程不执行该源类别",
            ),
            None,
        );
    }
    if matches!(
        req.source_kind(),
        ArtifactSourceKind::NetworkPcap | ArtifactSourceKind::NetworkExtractedFile
    ) {
        return (
            Outcome::unsupported(
                "网络层取证源（NETWORK_PCAP / NETWORK_EXTRACTED_FILE）由独立 planes/network 探针承接，主机守护进程不执行该源类别",
            ),
            None,
        );
    }
    if req.source_kind() == ArtifactSourceKind::ContainerFile {
        if let Err(e) = crate::safepath::validate_container_path(Path::new(req.path.trim())) {
            return (Outcome::failed(e), None);
        }
        #[cfg(not(target_os = "linux"))]
        return (
            Outcome::unsupported("容器文件系统取件（CONTAINER_FILE）仅支持 Linux 5.6+ 宿主机"),
            None,
        );
    }
    let max_bytes = effective_max_bytes(req.max_bytes);
    let expected_sha = match normalize_optional_sha256(&req.expected_sha256) {
        Ok(s) => s,
        Err(e) => return (Outcome::failed(e), None),
    };
    let parsed_target = if req.upload_url.trim().is_empty() {
        None
    } else {
        match ParsedPutUrl::parse(&req.upload_url, &req.upload_headers) {
            Ok(u) => Some(u),
            Err(e) => return (Outcome::failed(e), None),
        }
    };

    let req_cloned = req.clone();
    let cmd_id = if cmd.id.is_empty() {
        "artifact".to_string()
    } else {
        cmd.id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect()
    };
    let overall_timeout = match cmd.timeout_ms {
        0 => DEFAULT_FETCH_TIMEOUT,
        ms => Duration::from_millis(u64::from(ms)).min(MAX_FETCH_TIMEOUT),
    };
    let needs_upload = parsed_target.is_some();
    let expected_for_stage = expected_sha.clone();

    let timed = tokio::time::timeout(overall_timeout, async move {
        let _permit = artifact_semaphore()
            .acquire()
            .await
            .map_err(|_| "取件并发信号量已关闭".to_string())?;

        let prepared = tokio::task::spawn_blocking(move || {
            stage_artifact(
                &req_cloned,
                max_bytes,
                &cmd_id,
                needs_upload,
                expected_for_stage.as_deref(),
            )
        })
        .await
        .map_err(|e| format!("取件后台任务异常退出：{e}"))??;

        match prepared {
            PreparedArtifact::Deduplicated {
                raw_sha256,
                raw_bytes,
                codec,
                resolved_origin,
            } => {
                let detail = if parsed_target.is_none() {
                    format!(
                        "已完成端侧样本核验 {resolved_origin}（{raw_bytes} 字节，SHA-256 {raw_sha256}）"
                    )
                } else {
                    format!(
                        "样本命中内容去重免传 {resolved_origin}（{raw_bytes} 字节，SHA-256 {raw_sha256}）"
                    )
                };
                let receipt = ArtifactReceipt {
                    sha256: raw_sha256,
                    raw_bytes,
                    uploaded_bytes: 0,
                    codec: codec.into(),
                    http_status: 0,
                    resolved_origin,
                    deduplicated: true,
                };
                Ok::<_, String>((Outcome::ok(detail), Some(receipt)))
            }
            PreparedArtifact::Staged {
                _guard,
                staged_file,
                raw_sha256,
                raw_bytes,
                staged_bytes,
                codec,
                resolved_origin,
            } => {
                let target = parsed_target.as_ref().expect("仅非空 upload_url 会进入 Staged");
                let mut async_file = tokio::fs::File::from_std(staged_file);
                let http_status = stream_put(target, &mut async_file, staged_bytes, codec)
                    .await
                    .map_err(|e| format!("对象存储直传失败：{e}"))?;
                drop(_guard);
                let receipt = ArtifactReceipt {
                    sha256: raw_sha256.clone(),
                    raw_bytes,
                    uploaded_bytes: staged_bytes,
                    codec: codec.into(),
                    http_status: u32::from(http_status),
                    resolved_origin: resolved_origin.clone(),
                    deduplicated: false,
                };
                let outcome = Outcome::ok(format!(
                    "已直传样本 {resolved_origin}（原始 {raw_bytes} 字节 / 传输 {staged_bytes} 字节 [{codec}]，SHA-256 {raw_sha256}，HTTP {http_status}）"
                ));
                Ok((outcome, Some(receipt)))
            }
        }
    })
    .await;

    match timed {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => (Outcome::failed(err), None),
        Err(_) => (
            Outcome::failed(format!(
                "样本提取与直传超过 {:?} 总超时中止",
                overall_timeout
            )),
            None,
        ),
    }
}

fn effective_max_bytes(raw: u64) -> u64 {
    match raw {
        0 => DEFAULT_MAX_BYTES,
        n => n.min(HARD_MAX_BYTES),
    }
}

fn normalize_optional_sha256(raw: &str) -> Result<Option<String>, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Ok(None);
    }
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected_sha256 必须是 64 位十六进制 SHA-256 摘要".into());
    }
    Ok(Some(s.to_ascii_lowercase()))
}

fn staging_root() -> PathBuf {
    #[cfg(test)]
    if std::env::var_os("XDR_STATE_DIR").is_none() {
        return std::env::temp_dir().join(format!("xdr-artifact-staging-{}", std::process::id()));
    }
    crate::delivery::state_root().join("artifact-staging")
}

fn hash_stream_bounded(src: &mut File, max_bytes: u64) -> Result<(String, u64), String> {
    let mut hasher = Sha256::new();
    let mut raw_bytes: u64 = 0;
    let mut buf = vec![0u8; CHUNK_BYTES];
    loop {
        let n = src
            .read(&mut buf)
            .map_err(|e| format!("读取源文件失败：{e}"))?;
        if n == 0 {
            break;
        }
        raw_bytes = raw_bytes.saturating_add(n as u64);
        if raw_bytes > max_bytes {
            return Err(format!(
                "读取过程中源文件增长超过上限（{} 字节），已中止提取",
                max_bytes
            ));
        }
        hasher.update(&buf[..n]);
    }
    let sha: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((sha, raw_bytes))
}

fn stage_artifact(
    req: &ArtifactRequest,
    max_bytes: u64,
    cmd_id: &str,
    needs_upload: bool,
    expected_sha: Option<&str>,
) -> Result<PreparedArtifact, String> {
    let (mut src, meta, resolved_origin) = match req.source_kind() {
        ArtifactSourceKind::FilePath => {
            let p = Path::new(req.path.trim());
            let (f, m) = crate::safepath::open_regular_strict(p)?;
            (f, m, p.display().to_string())
        }
        ArtifactSourceKind::ProcessExecutable => {
            crate::process_identity::open_verified_exe(req.pid, req.process_guid.trim())?
        }
        ArtifactSourceKind::ContainerFile => {
            #[cfg(target_os = "linux")]
            {
                open_container_file(req)?
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err("当前平台不支持 Linux 容器命名空间根取件（仅 Linux 5.6+ 可用）".into());
            }
        }
        ArtifactSourceKind::RuntimeClassDump => {
            return Err(
                "运行时内存类字节码取件（RUNTIME_CLASS_DUMP）由独立应用层 RASP 运行时承接，主机守护进程不执行该源类别"
                    .into(),
            );
        }
        ArtifactSourceKind::NetworkPcap | ArtifactSourceKind::NetworkExtractedFile => {
            return Err(
                "网络层取证源（NETWORK_PCAP / NETWORK_EXTRACTED_FILE）由独立 planes/network 探针承接，主机守护进程不执行该源类别"
                    .into(),
            );
        }
        ArtifactSourceKind::Unspecified => {
            return Err(
                "未指定有效的取件数据源类型（FILE_PATH、PROCESS_EXECUTABLE 或 CONTAINER_FILE）"
                    .into(),
            );
        }
    };

    if meta.len() > max_bytes {
        return Err(format!(
            "目标文件大小（{} 字节）超过允许提取上限（{} 字节）",
            meta.len(),
            max_bytes
        ));
    }

    let codec = if req.compress_gzip {
        "gzip"
    } else {
        "identity"
    };

    // L2-15：空 upload_url 或命中 expected_sha256 去重时直接流式算哈希短路返回，零磁盘暂存写入
    if !needs_upload {
        let (raw_sha256, raw_bytes) = hash_stream_bounded(&mut src, max_bytes)?;
        return Ok(PreparedArtifact::Deduplicated {
            raw_sha256,
            raw_bytes,
            codec,
            resolved_origin,
        });
    }
    if let Some(exp) = expected_sha {
        let (raw_sha256, raw_bytes) = hash_stream_bounded(&mut src, max_bytes)?;
        if raw_sha256 == exp {
            return Ok(PreparedArtifact::Deduplicated {
                raw_sha256,
                raw_bytes,
                codec,
                resolved_origin,
            });
        }
        src.seek(SeekFrom::Start(0))
            .map_err(|e| format!("回绕源文件句柄准备暂存失败：{e}"))?;
    }

    let (guard, staged_file) = StagingGuard::create(&staging_root(), cmd_id)?;
    let mut hasher = Sha256::new();
    let mut raw_bytes: u64 = 0;
    let mut buf = vec![0u8; CHUNK_BYTES];

    let mut staged_file = if req.compress_gzip {
        let mut enc = GzEncoder::new(staged_file, Compression::default());
        loop {
            let n = src
                .read(&mut buf)
                .map_err(|e| format!("读取源文件失败：{e}"))?;
            if n == 0 {
                break;
            }
            raw_bytes = raw_bytes.saturating_add(n as u64);
            if raw_bytes > max_bytes {
                return Err(format!(
                    "读取过程中源文件增长超过上限（{} 字节），已中止提取",
                    max_bytes
                ));
            }
            hasher.update(&buf[..n]);
            enc.write_all(&buf[..n])
                .map_err(|e| format!("写入压缩暂存文件失败：{e}"))?;
        }
        let mut out = enc
            .finish()
            .map_err(|e| format!("完成 gzip 流收尾失败：{e}"))?;
        out.flush().map_err(|e| format!("刷新暂存文件失败：{e}"))?;
        out
    } else {
        let mut out = staged_file;
        loop {
            let n = src
                .read(&mut buf)
                .map_err(|e| format!("读取源文件失败：{e}"))?;
            if n == 0 {
                break;
            }
            raw_bytes = raw_bytes.saturating_add(n as u64);
            if raw_bytes > max_bytes {
                return Err(format!(
                    "读取过程中源文件增长超过上限（{} 字节），已中止提取",
                    max_bytes
                ));
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])
                .map_err(|e| format!("写入暂存文件失败：{e}"))?;
        }
        out.flush().map_err(|e| format!("刷新暂存文件失败：{e}"))?;
        out
    };

    let staged_bytes = staged_file
        .metadata()
        .map_err(|e| format!("核对暂存文件句柄大小失败：{e}"))?
        .len();
    staged_file
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("回绕暂存文件句柄失败：{e}"))?;
    let raw_sha256: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    if expected_sha == Some(raw_sha256.as_str()) {
        return Ok(PreparedArtifact::Deduplicated {
            raw_sha256,
            raw_bytes,
            codec,
            resolved_origin,
        });
    }

    Ok(PreparedArtifact::Staged {
        _guard: guard,
        staged_file,
        raw_sha256,
        raw_bytes,
        staged_bytes,
        codec,
        resolved_origin,
    })
}

#[cfg(any(target_os = "linux", test))]
fn valid_container_id(cid: &str) -> bool {
    (12..=64).contains(&cid.len()) && cid.bytes().all(|b| b.is_ascii_hexdigit())
        || (1..=9).contains(&cid.len()) && cid.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
fn container_id_matches(expected: &str, actual: &str) -> bool {
    if expected.eq_ignore_ascii_case(actual) {
        return true;
    }
    expected.len() >= 12
        && actual.len() >= 12
        && (expected
            .get(..actual.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(actual))
            || actual
                .get(..expected.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(expected)))
}

#[cfg(target_os = "linux")]
fn open_container_file(req: &ArtifactRequest) -> Result<(File, fs::Metadata, String), String> {
    use std::os::unix::fs::MetadataExt;

    let path = Path::new(req.path.trim());
    let cid = req.container_id.trim();

    if req.pid > 0 {
        let _target = crate::process_identity::verified(req.pid, req.process_guid.trim())?;
        if !cid.is_empty() {
            let actual_cid = crate::collector::container_uid(req.pid).ok_or_else(|| {
                format!(
                    "进程 PID={} 未归属于已识别容器，拒绝 CONTAINER_FILE 取件",
                    req.pid
                )
            })?;
            if !crate::collector::container_matches_id(req.pid, cid) {
                return Err(format!(
                    "进程 PID={} 归属容器 {actual_cid} 与请求 container_id={cid} 不匹配",
                    req.pid
                ));
            }
        }
        let mnt_ns_ino = fs::metadata(format!("/proc/{}/ns/mnt", req.pid))
            .map_err(|e| format!("无法读取容器进程 PID={} 挂载命名空间：{e}", req.pid))?
            .ino();
        let opened = crate::safepath::open_in_container_root(req.pid, Some(mnt_ns_ino), path)?;
        // 打开句柄后二次复核 (pid, process_guid, birth)，彻底关闭并发 PID 复用窗口
        crate::process_identity::verified(req.pid, req.process_guid.trim()).map_err(|e| {
            format!("容器取件后复核进程身份失败（疑似进程已退出或发生 PID 复用）：{e}")
        })?;
        return Ok(opened);
    }

    if !cid.is_empty() {
        if !valid_container_id(cid) {
            return Err(format!("容器 ID 格式无效：{cid}"));
        }
        let entries = fs::read_dir("/proc").map_err(|e| format!("无法遍历 /proc：{e}"))?;
        let mut last_err: Option<String> = None;
        for entry in entries.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
                .filter(|&p| p > 1)
            else {
                continue;
            };
            if !crate::collector::container_matches_id(pid, cid) {
                continue;
            }
            let Ok(mnt_ns_meta) = fs::metadata(format!("/proc/{pid}/ns/mnt")) else {
                continue;
            };
            let mnt_ns_ino = mnt_ns_meta.ino();
            match crate::safepath::open_in_container_root(pid, Some(mnt_ns_ino), path) {
                Ok(opened) => {
                    if crate::collector::container_matches_id(pid, cid) {
                        return Ok(opened);
                    }
                    last_err = Some(format!(
                        "容器 {cid} 目标进程 PID={pid} 在取件期间发生身份变化"
                    ));
                }
                Err(e) => {
                    if crate::collector::container_matches_id(pid, cid) {
                        return Err(e);
                    }
                    last_err = Some(e);
                }
            }
        }
        return Err(last_err.unwrap_or_else(|| {
            format!("本机找不到容器 {cid} 的存活进程（容器已停止或不在本宿主机）")
        }));
    }

    Err("CONTAINER_FILE 取件必须提供有效的 (pid + process_guid) 或 container_id".into())
}

struct ParsedPutUrl {
    tls: bool,
    host: String,
    port: u16,
    host_header: String,
    path_and_query: String,
    headers: Vec<(String, String)>,
}

impl ParsedPutUrl {
    fn parse(raw_url: &str, extra_headers: &HashMap<String, String>) -> Result<Self, String> {
        Self::parse_with_policy(raw_url, extra_headers, insecure_http_allowed_by_env())
    }

    fn parse_with_policy(
        raw_url: &str,
        extra_headers: &HashMap<String, String>,
        allow_insecure_http: bool,
    ) -> Result<Self, String> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
            return Err("upload_url 非法或包含控制字符".into());
        }
        let uri: http::Uri = trimmed
            .parse()
            .map_err(|e| format!("upload_url 解析失败：{e}"))?;
        let tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            other => {
                return Err(format!(
                    "upload_url 仅支持 https 或 http 协议（收到 {:?}）",
                    other
                ));
            }
        };
        let authority = uri
            .authority()
            .ok_or_else(|| "upload_url 缺少目标主机名".to_string())?;
        if authority.as_str().contains('@') {
            return Err("upload_url 禁止内嵌用户信息（userinfo）".into());
        }
        let host = authority.host().trim_matches(['[', ']']).to_string();
        if host.is_empty() {
            return Err("upload_url 主机名为空".into());
        }
        let test_loopback_http = cfg!(test) && host == "127.0.0.1";
        if !tls && !allow_insecure_http && !test_loopback_http {
            return Err(format!(
                "拒绝向非加密 http:// 地址上传取证样本（必须使用 https://，除非显式开启 {ALLOW_INSECURE_HTTP_ENV}=1）"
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

/// 严格校验对象存储目标解析出的 IP 地址（防 SSRF 访问本机回环、链路本地、云厂商 IMDS 元数据服务、广播或组播）。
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
            if v4.octets()[0] == 0 || v4.is_broadcast() {
                return Err(format!(
                    "拒绝连接保留或广播 IPv4 上传地址：{raw_ip}（防 SSRF）"
                ));
            }
            if v4.is_link_local() || v4 == Ipv4Addr::new(100, 100, 100, 200) {
                return Err(format!(
                    "拒绝连接链路本地或云元数据（IMDS）地址：{raw_ip}（防 SSRF）"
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
    // 任意一条 DNS 记录命中禁止网段立即整单拒绝，随后直接按已验证 SocketAddr 建连，彻底阻断 DNS Rebinding
    for addr in &resolved {
        validate_upload_ip(addr.ip(), allow_loopback)?;
    }
    Ok(resolved)
}

async fn stream_put(
    target: &ParsedPutUrl,
    staged_file: &mut tokio::fs::File,
    content_len: u64,
    codec: &str,
) -> Result<u16, String> {
    let allow_loopback = cfg!(test) || insecure_http_allowed_by_env();
    let validated_addrs = resolve_validated_addrs(target, allow_loopback).await?;

    let tcp = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::net::TcpStream::connect(validated_addrs.as_slice()),
    )
    .await
    .map_err(|_| format!("连接对象存储 {}:{} 超时", target.host, target.port))?
    .map_err(|e| format!("连接对象存储 {}:{} 失败：{e}", target.host, target.port))?;

    if target.tls {
        let connector = build_tls_connector()?;
        let server_name = rustls::pki_types::ServerName::try_from(target.host.clone())
            .map_err(|e| format!("TLS 目标主机名无效（{}）：{e}", target.host))?;
        let tls_stream =
            tokio::time::timeout(Duration::from_secs(15), connector.connect(server_name, tcp))
                .await
                .map_err(|_| "对象存储 TLS 握手超时".to_string())?
                .map_err(|e| format!("对象存储 TLS 握手失败：{e}"))?;
        send_http1_put(tls_stream, target, staged_file, content_len, codec).await
    } else {
        send_http1_put(tcp, target, staged_file, content_len, codec).await
    }
}

fn resolve_artifact_ca_path(
    artifact_ca: Option<&str>,
    fallback_ca: Option<&str>,
) -> Result<String, String> {
    artifact_ca
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| fallback_ca.map(str::trim).filter(|s| !s.is_empty()))
        .map(ToOwned::to_owned)
        .ok_or_else(|| {
            "HTTPS 对象存储直传需要配置 XDR_ARTIFACT_CA 或 XDR_CA 信任根证书路径".to_string()
        })
}

fn build_tls_connector() -> Result<tokio_rustls::TlsConnector, String> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};

    let mut roots = rustls::RootCertStore::empty();
    let artifact_ca = std::env::var("XDR_ARTIFACT_CA").ok();
    let fallback_ca = std::env::var("XDR_CA").ok();
    let ca_path = resolve_artifact_ca_path(artifact_ca.as_deref(), fallback_ca.as_deref())?;
    let pem =
        fs::read(&ca_path).map_err(|e| format!("读取对象存储 CA 证书 {ca_path} 失败：{e}"))?;
    let certs = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("解析对象存储 CA 证书失败：{e}"))?;
    if certs.is_empty() {
        return Err(format!("对象存储 CA 证书 {ca_path} 为空"));
    }
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| format!("载入对象存储 CA 信任根失败：{e}"))?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS 协议配置失败：{e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
}

async fn send_http1_put<S>(
    mut io_stream: S,
    target: &ParsedPutUrl,
    file: &mut tokio::fs::File,
    content_len: u64,
    codec: &str,
) -> Result<u16, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut req_head = format!(
        "PUT {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nConnection: close\r\nUser-Agent: xdr-agent/{}\r\n",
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
        .map_err(|e| format!("发送 HTTP PUT 请求头失败：{e}"))?;

    let mut sent: u64 = 0;
    let mut buf = vec![0u8; CHUNK_BYTES];
    loop {
        let n = file
            .read(&mut buf)
            .await
            .map_err(|e| format!("读取暂存文件失败：{e}"))?;
        if n == 0 {
            break;
        }
        sent = sent.saturating_add(n as u64);
        if sent > content_len {
            return Err("暂存文件长度在发送期间异常增长，中止上传".into());
        }
        io_stream
            .write_all(&buf[..n])
            .await
            .map_err(|e| format!("发送文件数据块失败：{e}"))?;
    }
    if sent != content_len {
        return Err(format!(
            "实际发送字节数（{sent}）与 Content-Length（{content_len}）不一致"
        ));
    }
    io_stream
        .flush()
        .await
        .map_err(|e| format!("刷新上传流失败：{e}"))?;

    let mut resp_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    while resp_buf.len() < 16 * 1024 {
        let n = io_stream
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
        let body_snippet = text
            .split_once("\r\n\r\n")
            .or_else(|| text.split_once("\n\n"))
            .map(|(_, b)| b.trim())
            .unwrap_or("");
        let snippet: String = body_snippet.chars().take(160).collect();
        return Err(format!("对象存储返回非 2xx 状态码 HTTP {code}：{snippet}"));
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pb::command_result::Status;
    use flate2::read::GzDecoder;
    use tokio::net::TcpListener;

    fn canonical_temp_dir() -> PathBuf {
        let d = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("xdr-artifact-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&d).unwrap();
        fs::canonicalize(&d).unwrap_or(d)
    }

    fn endpoint_uri(scheme: &str, authority: &str, tail: &str) -> String {
        format!("{scheme}://{authority}{tail}")
    }

    async fn mock_presigned_server(
        response_status: &'static str,
    ) -> (String, tokio::sync::oneshot::Receiver<(String, Vec<u8>)>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end = loop {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break None;
                }
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos + 4);
                }
            }
            .expect("应收到完整 HTTP 头");

            let head_str = String::from_utf8_lossy(&raw[..header_end]).into_owned();
            let content_len: usize = head_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap_or(0);
            while raw.len() < header_end + content_len {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
            }
            let body = raw[header_end..header_end + content_len].to_vec();
            let resp = format!(
                "HTTP/1.1 {response_status}\r\nETag: \"mock-etag\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = tx.send((head_str, body));
        });
        let url = endpoint_uri(
            "http",
            &addr.to_string(),
            "/bucket/evidence.bin?X-Amz-Signature=deadbeef",
        );
        (url, rx)
    }

    #[tokio::test]
    async fn uploads_gzip_compressed_file_with_exact_raw_sha256_and_cleans_staging() {
        let root = canonical_temp_dir();
        let sample = root.join("suspect.elf");
        let payload: Vec<u8> = (0..150_000).map(|i| (i % 251) as u8).collect();
        fs::write(&sample, &payload).unwrap();
        let expected_raw_sha: String = Sha256::digest(&payload)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let (url, rx) = mock_presigned_server("200 OK").await;
        let mut headers = HashMap::new();
        headers.insert("x-amz-acl".into(), "private".into());

        let cmd = Command {
            id: uuid::Uuid::new_v4().to_string(),
            artifact: Some(ArtifactRequest {
                source_kind: ArtifactSourceKind::FilePath as i32,
                path: sample.to_string_lossy().into_owned(),
                upload_url: url,
                upload_headers: headers,
                compress_gzip: true,
                ..Default::default()
            }),
            ..Default::default()
        };

        let (outcome, receipt) = fetch(&cmd).await;
        assert_eq!(outcome.status, Status::Succeeded, "{}", outcome.detail);
        let receipt = receipt.expect("应返回结构化取件回执");
        assert_eq!(receipt.sha256, expected_raw_sha);
        assert_eq!(receipt.raw_bytes, payload.len() as u64);
        assert_eq!(receipt.codec, "gzip");
        assert_eq!(receipt.http_status, 200);
        assert!(!receipt.deduplicated);
        assert!(receipt.uploaded_bytes > 0 && receipt.uploaded_bytes < receipt.raw_bytes);

        let (head, uploaded_body) = rx.await.unwrap();
        assert!(head.starts_with("PUT /bucket/evidence.bin?X-Amz-Signature=deadbeef HTTP/1.1"));
        assert!(head.contains("Content-Encoding: gzip"));
        assert!(head.contains("x-amz-acl: private"));

        let mut decompressed = Vec::new();
        GzDecoder::new(uploaded_body.as_slice())
            .read_to_end(&mut decompressed)
            .unwrap();
        assert_eq!(
            decompressed, payload,
            "服务端解压结果必须与原文件逐字节一致"
        );

        if let Ok(entries) = fs::read_dir(staging_root()) {
            assert!(
                !entries
                    .flatten()
                    .any(|e| e.file_name().to_string_lossy().starts_with(&cmd.id)),
                "临时暂存文件必须在完成后立即清除"
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn deduplicates_when_expected_sha256_matches_without_network_upload() {
        let root = canonical_temp_dir();
        let sample = root.join("known.bin");
        let payload = b"known-malware-sample-bytes";
        fs::write(&sample, payload).unwrap();
        let sha: String = Sha256::digest(payload)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        let cmd = Command {
            id: uuid::Uuid::new_v4().to_string(),
            artifact: Some(ArtifactRequest {
                source_kind: ArtifactSourceKind::FilePath as i32,
                path: sample.to_string_lossy().into_owned(),
                upload_url: endpoint_uri("http", "127.0.0.1:1", "/unreachable"),
                expected_sha256: sha.clone(),
                ..Default::default()
            }),
            ..Default::default()
        };

        let (outcome, receipt) = fetch(&cmd).await;
        assert_eq!(outcome.status, Status::Succeeded, "{}", outcome.detail);
        let r = receipt.unwrap();
        assert!(r.deduplicated);
        assert_eq!(r.sha256, sha);
        assert_eq!(r.uploaded_bytes, 0);
        assert_eq!(r.http_status, 0);
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn rejects_oversized_file_redirect_and_header_injection() {
        let root = canonical_temp_dir();
        let big = root.join("big.bin");
        fs::write(&big, vec![0x41u8; 4096]).unwrap();

        let (outcome, _) = fetch(&Command {
            id: uuid::Uuid::new_v4().to_string(),
            artifact: Some(ArtifactRequest {
                source_kind: ArtifactSourceKind::FilePath as i32,
                path: big.to_string_lossy().into_owned(),
                max_bytes: 1024,
                ..Default::default()
            }),
            ..Default::default()
        })
        .await;
        assert_eq!(outcome.status, Status::Failed);
        assert!(outcome.detail.contains("超过"), "{}", outcome.detail);

        let sample_tls = endpoint_uri("https", "storage.internal:8443", "/a");
        let mut bad_headers = HashMap::new();
        bad_headers.insert("X-Test".into(), "ok\r\nX-Injected: evil".into());
        assert!(ParsedPutUrl::parse(&sample_tls, &bad_headers).is_err());

        let mut cl_override = HashMap::new();
        cl_override.insert("Content-Length".into(), "0".into());
        assert!(ParsedPutUrl::parse(&sample_tls, &cl_override).is_err());

        let (url, _rx) = mock_presigned_server("302 Found\r\nLocation: /redirected").await;
        let (outcome, _) = fetch(&Command {
            id: uuid::Uuid::new_v4().to_string(),
            artifact: Some(ArtifactRequest {
                source_kind: ArtifactSourceKind::FilePath as i32,
                path: big.to_string_lossy().into_owned(),
                upload_url: url,
                ..Default::default()
            }),
            ..Default::default()
        })
        .await;
        assert_eq!(outcome.status, Status::Failed);
        assert!(outcome.detail.contains("重定向"), "{}", outcome.detail);

        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn extracts_verified_live_process_executable_and_rejects_fake_guid() {
        let mut child = std::process::Command::new("sleep")
            .arg("10")
            .spawn()
            .unwrap();
        let pid = child.id();
        let guid = uuid::Uuid::new_v4();
        crate::process_identity::record(pid, guid);

        let (bad, _) = fetch(&Command {
            id: uuid::Uuid::new_v4().to_string(),
            artifact: Some(ArtifactRequest {
                source_kind: ArtifactSourceKind::ProcessExecutable as i32,
                pid,
                process_guid: uuid::Uuid::new_v4().to_string(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await;
        assert_eq!(bad.status, Status::Failed);

        let (url, rx) = mock_presigned_server("201 Created").await;
        let (ok, receipt) = fetch(&Command {
            id: uuid::Uuid::new_v4().to_string(),
            artifact: Some(ArtifactRequest {
                source_kind: ArtifactSourceKind::ProcessExecutable as i32,
                pid,
                process_guid: guid.to_string(),
                upload_url: url,
                ..Default::default()
            }),
            ..Default::default()
        })
        .await;
        let _ = child.kill();
        let _ = child.wait();

        assert_eq!(ok.status, Status::Succeeded, "{}", ok.detail);
        let receipt = receipt.unwrap();
        assert_eq!(receipt.http_status, 201);
        assert!(receipt.raw_bytes > 0);
        let (_head, uploaded) = rx.await.unwrap();
        assert_eq!(uploaded.len() as u64, receipt.raw_bytes);
    }

    #[tokio::test]
    async fn container_file_rejects_traversal_and_pseudo_fs_paths() {
        for bad_path in ["../etc/shadow", "/proc/self/environ", "etc/passwd"] {
            let (outcome, receipt) = fetch(&Command {
                id: uuid::Uuid::new_v4().to_string(),
                artifact: Some(ArtifactRequest {
                    source_kind: ArtifactSourceKind::ContainerFile as i32,
                    path: bad_path.to_string(),
                    container_id: "0123456789ab".into(),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await;
            assert_eq!(
                outcome.status,
                Status::Failed,
                "非法容器路径 {bad_path:?} 应返回 Failed，实际：{:?} ({})",
                outcome.status,
                outcome.detail
            );
            assert!(receipt.is_none());
        }
    }

    #[test]
    fn container_id_validation_and_prefix_matching() {
        assert!(valid_container_id("0123456789ab"));
        assert!(valid_container_id(&"a".repeat(64)));
        assert!(valid_container_id("101"));
        assert!(!valid_container_id(""));
        assert!(!valid_container_id("short"));
        assert!(!valid_container_id("../escape"));

        let short = "4f173e0d45b0";
        let full = "4f173e0d45b01234567890abcdef1234567890abcdef1234567890abcdef1234";
        assert!(container_id_matches(short, full));
        assert!(container_id_matches(full, short));
        assert!(container_id_matches("101", "101"));
        assert!(!container_id_matches("101", "1012"));
        assert!(!container_id_matches("4f173e0d45b0", "4f173e0d45b1"));
    }

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn container_file_reports_unsupported_on_non_linux() {
        let (outcome, receipt) = fetch(&Command {
            id: uuid::Uuid::new_v4().to_string(),
            artifact: Some(ArtifactRequest {
                source_kind: ArtifactSourceKind::ContainerFile as i32,
                path: "/app/shell.jsp".into(),
                container_id: "0123456789ab".into(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await;
        assert_eq!(
            outcome.status,
            Status::Unsupported,
            "非 Linux 宿主应对合法 CONTAINER_FILE 返回 Unsupported，实际：{}",
            outcome.detail
        );
        assert!(receipt.is_none());
    }

    #[tokio::test]
    async fn runtime_class_dump_reports_unsupported_on_host_agent() {
        let (outcome, receipt) = fetch(&Command {
            id: uuid::Uuid::new_v4().to_string(),
            artifact: Some(ArtifactRequest {
                source_kind: ArtifactSourceKind::RuntimeClassDump as i32,
                artifact_id: "dump-sha256-test".into(),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await;
        assert_eq!(outcome.status, Status::Unsupported, "{}", outcome.detail);
        assert!(outcome.detail.contains("RUNTIME_CLASS_DUMP"));
        assert!(receipt.is_none());
    }

    #[tokio::test]
    async fn network_artifact_sources_report_unsupported_on_host_agent() {
        for (source_kind, id) in [
            (ArtifactSourceKind::NetworkPcap, "pcap-slice-test"),
            (
                ArtifactSourceKind::NetworkExtractedFile,
                "extracted-file-test",
            ),
        ] {
            let (outcome, receipt) = fetch(&Command {
                id: uuid::Uuid::new_v4().to_string(),
                artifact: Some(ArtifactRequest {
                    source_kind: source_kind as i32,
                    artifact_id: id.into(),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await;
            assert_eq!(outcome.status, Status::Unsupported, "{}", outcome.detail);
            assert!(outcome.detail.contains("NETWORK_PCAP"));
            assert!(receipt.is_none());
        }
    }

    #[tokio::test]
    async fn enforces_https_forbids_expect_header_and_blocks_ssrf_imds_and_loopback() {
        // 1. 非回环 http:// 在未开启 XDR_ALLOW_INSECURE_ARTIFACT_HTTP=1 时必须拒绝
        let plain_http = endpoint_uri("http", "s3.storage.example.com:8080", "/bucket/obj");
        let err_http = ParsedPutUrl::parse_with_policy(&plain_http, &HashMap::new(), false)
            .err()
            .expect("明文 http:// 应被拒绝");
        assert!(err_http.contains("https://"), "{err_http}");
        assert!(
            ParsedPutUrl::parse_with_policy(&plain_http, &HashMap::new(), true).is_ok(),
            "显式允许非加密开关时应可通过解析"
        );

        // 2. Expect 请求头必须被 FORBIDDEN_HEADERS 拦截
        let https_url = endpoint_uri("https", "s3.storage.example.com", "/bucket/obj");
        for forbidden in ["Expect", "expect", "EXPECT", "Host", "Transfer-Encoding"] {
            let mut hdrs = HashMap::new();
            hdrs.insert(forbidden.to_string(), "100-continue".to_string());
            let err = ParsedPutUrl::parse_with_policy(&https_url, &hdrs, false)
                .err()
                .unwrap_or_else(|| panic!("禁止请求头 {forbidden} 必须被拒绝"));
            assert!(err.contains("禁止覆盖协议关键头"), "{err}");
        }

        // 3. 反 SSRF IP 校验：云 IMDS（AWS/GCP/Azure 169.254.169.254、阿里云 100.100.100.200、AWS IPv6 fd00:ec2::254）、
        //    链路本地、未指定、广播、组播及生产模式下的回环地址（含 IPv4-mapped IPv6 变形）一律拦截
        for bad_ip in [
            "169.254.169.254",
            "169.254.0.1",
            "::ffff:169.254.169.254",
            "100.100.100.200",
            "::ffff:100.100.100.200",
            "fe80::1",
            "fd00:ec2::254",
            "0.0.0.0",
            "0.1.2.3",
            "::",
            "255.255.255.255",
            "224.0.0.1",
            "ff02::1",
            "127.0.0.1",
            "127.0.0.53",
            "::1",
            "::ffff:127.0.0.1",
        ] {
            let ip: IpAddr = bad_ip.parse().unwrap();
            assert!(
                validate_upload_ip(ip, false).is_err(),
                "生产模式下危险/内网保留 IP {bad_ip} 必须被反 SSRF 拦截"
            );
        }

        // 即使在测试模式（allow_loopback = true）下，云 IMDS 与链路本地地址仍然严格拦截
        for imds_ip in [
            "169.254.169.254",
            "100.100.100.200",
            "fe80::1",
            "fd00:ec2::254",
        ] {
            let ip: IpAddr = imds_ip.parse().unwrap();
            assert!(
                validate_upload_ip(ip, true).is_err(),
                "即使放行回环测试，IMDS 地址 {imds_ip} 也必须无条件拒绝"
            );
        }

        // 正常对象存储地址放行
        for ok_ip in ["203.0.113.50", "10.20.30.40", "2001:db8::42"] {
            let ip: IpAddr = ok_ip.parse().unwrap();
            assert!(validate_upload_ip(ip, false).is_ok(), "{ok_ip} 应放行");
        }

        // 端到端 fetch 指向 IMDS 地址时在建连前直接拦截失败
        let root = canonical_temp_dir();
        let sample = root.join("imds_probe.bin");
        fs::write(&sample, b"probe").unwrap();
        let (outcome, receipt) = fetch(&Command {
            id: uuid::Uuid::new_v4().to_string(),
            artifact: Some(ArtifactRequest {
                source_kind: ArtifactSourceKind::FilePath as i32,
                path: sample.to_string_lossy().into_owned(),
                upload_url: endpoint_uri("https", "169.254.169.254", "/latest/meta-data/"),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await;
        assert_eq!(outcome.status, Status::Failed);
        assert!(
            outcome.detail.contains("IMDS") || outcome.detail.contains("SSRF"),
            "{}",
            outcome.detail
        );
        assert!(receipt.is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn empty_or_whitespace_artifact_ca_falls_back_to_xdr_ca() {
        assert_eq!(
            resolve_artifact_ca_path(Some(" /etc/xdr/art-ca.pem "), Some("/etc/xdr/ca.pem"))
                .unwrap(),
            "/etc/xdr/art-ca.pem"
        );
        assert_eq!(
            resolve_artifact_ca_path(Some(""), Some("/etc/xdr/ca.pem")).unwrap(),
            "/etc/xdr/ca.pem"
        );
        assert_eq!(
            resolve_artifact_ca_path(Some("   \t\n "), Some(" /etc/xdr/ca.pem ")).unwrap(),
            "/etc/xdr/ca.pem"
        );
        assert_eq!(
            resolve_artifact_ca_path(None, Some("/etc/xdr/ca.pem")).unwrap(),
            "/etc/xdr/ca.pem"
        );
        assert!(resolve_artifact_ca_path(Some("  "), Some("")).is_err());
        assert!(resolve_artifact_ca_path(None, None).is_err());
    }
}
