//! 自动升级：server 分发目录里放的是哪个版本，agent 就收敛到哪个版本。
//!
//! 流程：校验发布清单 DSSE 签名 → 经已认证的 gRPC / HTTPS-JSON 通道下载 → 校验哈希 → 用新二进制跑一次 `version` 自检
//! （架构、glibc 不兼容在这一步就暴露）→ 旧版改名 .prev 留作回滚 → 换上新版 → 退出，
//! 由 systemd / 计划任务拉起新版。任何一步失败都保持旧版继续运行，下次重连再试。

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio_stream::StreamExt;
use xdr_proto::http_client::HttpClient;
use xdr_proto::{ReleaseManifestPayload, TrustState};

use crate::pb;
use crate::pb::agent_service_client::AgentServiceClient;

/// 换上新版后的退出码：非零，让各种守护方式都视为需要重启
pub const EXIT_UPGRADED: i32 = 75;

/// 编译时嵌入的发布公钥（Ed25519，十六进制）：构建时设 `XDR_RELEASE_PUBKEY`。
/// 未委派独立 `release_signer` 时回退此公钥；两者都未配置时严格 fail-closed 拒绝自动升级。
const RELEASE_PUBKEY: Option<&str> = option_env!("XDR_RELEASE_PUBKEY");

/// 自动升级安装包大小上限（256 MiB），防止异常或恶意超大流耗尽内存
const MAX_PACKAGE_BYTES: usize = 256 * 1024 * 1024;

/// 返回当前运行主机的规范发布平台标识（如 `linux-amd64`、`linux-arm64`、`windows-amd64`、`darwin-arm64`）。
pub fn current_platform() -> String {
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "386",
        other => other,
    };
    format!("{os}-{arch}")
}

/// 当前二进制的哈希，进程生命周期内不变，算一次即可。算不出来返回空串，server 就不会要求升级。
pub fn self_sha256() -> &'static str {
    static SHA: OnceLock<String> = OnceLock::new();
    SHA.get_or_init(|| {
        std::env::current_exe()
            .and_then(std::fs::File::open)
            .and_then(sha256_hex)
            .unwrap_or_default()
    })
}

fn sha256_hex(mut r: impl Read) -> std::io::Result<String> {
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match r.read(&mut buf)? {
            0 => break,
            n => h.update(&buf[..n]),
        }
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// 校验发布升级清单 DSSE 并在目标 SHA-256 与当前二进制不同时返回待升级清单。
pub fn needs_upgrade(
    trust: &TrustState,
    manifest_dsse: &pb::DsseEnvelope,
) -> Option<ReleaseManifestPayload> {
    let manifest =
        match trust.verify_release_manifest(manifest_dsse, RELEASE_PUBKEY, &current_platform()) {
            Ok(m) => m,
            Err(err) => {
                eprintln!("拒绝未通过校验的发布升级清单：{err}");
                return None;
            }
        };
    let current = self_sha256();
    if !current.is_empty() && manifest.sha256 == current {
        return None;
    }
    Some(manifest)
}

/// gRPC 控制面升级入口：先校验发布清单 DSSE 签名与平台，再流式下载、校验 SHA-256、10 秒 `version` 自检并原子替换。
/// 返回 `Ok(true)` 表示新版已安装就位需优雅退出重拉，`Ok(false)` 表示当前已是目标版本。
pub async fn apply_grpc(
    client: &mut AgentServiceClient<tonic::transport::Channel>,
    trust: &TrustState,
    manifest_dsse: &pb::DsseEnvelope,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let manifest =
        trust.verify_release_manifest(manifest_dsse, RELEASE_PUBKEY, &current_platform())?;
    let current = self_sha256();
    if !current.is_empty() && manifest.sha256 == current {
        return Ok(false);
    }
    let data = download_grpc(client, &manifest.platform, &manifest.sha256).await?;
    let version = install(&std::env::current_exe()?, &data).await?;
    eprintln!("已安装 {version}，等待事件落盘后退出重新拉起");
    Ok(true)
}

/// HTTPS-JSON 控制面升级入口：先校验发布清单 DSSE 签名与平台，再经有界 HTTP GET 下载、校验 SHA-256、自检并原子替换。
pub async fn apply_http(
    client: &HttpClient,
    trust: &TrustState,
    manifest_dsse: &pb::DsseEnvelope,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    let manifest =
        trust.verify_release_manifest(manifest_dsse, RELEASE_PUBKEY, &current_platform())?;
    let current = self_sha256();
    if !current.is_empty() && manifest.sha256 == current {
        return Ok(false);
    }
    if manifest.download_url.trim().is_empty() {
        return Err("发布清单缺少 HTTPS-JSON 升级下载地址 download_url".into());
    }
    let data = download_http(client, &manifest.download_url, &manifest.sha256).await?;
    let version = install(&std::env::current_exe()?, &data).await?;
    eprintln!("已安装 {version}，等待事件落盘后退出重新拉起");
    Ok(true)
}

async fn download_grpc(
    client: &mut AgentServiceClient<tonic::transport::Channel>,
    platform: &str,
    sha256: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let stream = client
        .download_agent(pb::DownloadRequest {
            platform: platform.into(),
            sha256: sha256.into(),
        })
        .await?
        .into_inner();
    let data = collect_chunks(stream, MAX_PACKAGE_BYTES).await?;
    let got = sha256_hex(data.as_slice())?;
    if got != sha256 {
        return Err(format!("下载的安装包哈希不符：{got}").into());
    }
    Ok(data)
}

async fn download_http(
    client: &HttpClient,
    download_url: &str,
    sha256: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let resp = client
        .get_bytes_bounded(download_url, MAX_PACKAGE_BYTES, Duration::from_secs(120))
        .await?;
    if !(200..300).contains(&resp.status) {
        return Err(format!("下载安装包 HTTP 返回状态码 {}", resp.status).into());
    }
    let got = sha256_hex(resp.body.as_slice())?;
    if got != sha256 {
        return Err(format!("下载的安装包哈希不符：{got}").into());
    }
    Ok(resp.body)
}

async fn collect_chunks<S>(
    mut stream: S,
    max_bytes: usize,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>>
where
    S: tokio_stream::Stream<Item = Result<pb::AgentChunk, tonic::Status>> + Unpin,
{
    let mut data = Vec::new();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk?.data;
        if data.len().saturating_add(bytes.len()) > max_bytes {
            return Err(format!("安装包大小超过上限（{max_bytes} 字节），中止下载").into());
        }
        data.extend_from_slice(&bytes);
    }
    Ok(data)
}

/// 新版先落到 .new 并自检，通过后旧版改名 .prev、新版就位。返回新版自报的版本号。
async fn install(
    exe: &Path,
    data: &[u8],
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let new = with_suffix(exe, ".new");
    write_executable(&new, data)?;
    // 别的线程恰在此时 fork 会短暂继承 .new 的写句柄，exec 报 ETXTBSY（Text file busy）：稍等重试
    let mut busy = 0;
    let check = loop {
        let check = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::process::Command::new(&new)
                .arg("version")
                .kill_on_drop(true)
                .output(),
        )
        .await
        .unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "新版自检超过 10 秒",
            ))
        });
        match &check {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && busy < 5 => {
                busy += 1;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            _ => break check,
        }
    };
    let check = match check {
        Ok(c) if c.status.success() => c,
        Ok(c) => {
            let _ = std::fs::remove_file(&new);
            return Err(format!("新版自检失败：{}", String::from_utf8_lossy(&c.stderr)).into());
        }
        Err(e) => {
            let _ = std::fs::remove_file(&new);
            return Err(format!("新版无法运行：{e}").into());
        }
    };
    replace(exe, &new)?;
    Ok(String::from_utf8_lossy(&check.stdout).trim().to_string())
}

/// 旧版硬链接留作 .prev，新版 rename 原子覆盖 exe：任何时刻断电，exe 要么是旧版要么是新版，不会缺失
#[cfg(unix)]
fn replace(exe: &Path, new: &Path) -> std::io::Result<()> {
    let _fs_guard = crate::policy::acquire_self_defense_fs_read();
    let previous = with_suffix(exe, ".prev");
    match std::fs::remove_file(&previous) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    std::fs::hard_link(exe, &previous)?;
    std::fs::rename(new, exe)?;
    // 目录项落盘，断电后不回退到旧版。新版已就位，落盘失败只记一笔
    let dir = exe.parent().filter(|d| !d.as_os_str().is_empty());
    if let Err(e) = std::fs::File::open(dir.unwrap_or(Path::new("."))).and_then(|d| d.sync_all()) {
        eprintln!("升级后同步程序目录失败：{e}");
    }
    Ok(())
}

/// Windows 上运行中的 exe 不能被覆盖，只能先改名腾位；新版就位失败时改回去
#[cfg(not(unix))]
fn replace(exe: &Path, new: &Path) -> std::io::Result<()> {
    let previous = with_suffix(exe, ".prev");
    std::fs::rename(exe, &previous)?;
    if let Err(error) = std::fs::rename(new, exe) {
        std::fs::rename(&previous, exe).map_err(|rollback| {
            std::io::Error::other(format!("安装失败：{error}；恢复旧程序失败：{rollback}"))
        })?;
        return Err(error);
    }
    Ok(())
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    s.into()
}

fn write_executable(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o755).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(path)?;
    f.write_all(data)?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 自检失败的新版不能换上去，旧版原地不动；自检通过才换，旧版留作 .prev。
    #[cfg(unix)]
    #[tokio::test]
    async fn install_swaps_only_after_self_check() {
        let dir = std::env::temp_dir().join(format!("xdr-upgrade-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("xdr-agent");
        std::fs::write(&exe, "old").unwrap();

        assert!(install(&exe, b"#!/bin/sh\nexit 1\n").await.is_err());
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old");
        assert!(!with_suffix(&exe, ".new").exists(), "自检失败应清掉 .new");
        assert!(install(&exe, b"not an executable").await.is_err());
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old");

        let good = b"#!/bin/sh\necho 9.9.9\n";
        assert_eq!(install(&exe, good).await.unwrap(), "9.9.9");
        assert_eq!(std::fs::read(&exe).unwrap(), good);
        assert_eq!(
            std::fs::read_to_string(with_suffix(&exe, ".prev")).unwrap(),
            "old"
        );
        std::fs::remove_dir_all(dir).ok();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stalled_self_check_keeps_old_executable() {
        let dir =
            std::env::temp_dir().join(format!("xdr-upgrade-timeout-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let exe = dir.join("agent");
        std::fs::write(&exe, "old").unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            install(&exe, b"#!/bin/sh\nexec sleep 60\n"),
        )
        .await
        .unwrap();
        assert!(result.unwrap_err().to_string().contains("10 秒"));
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old");
        assert!(!with_suffix(&exe, ".new").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_replacement_restores_old_executable() {
        let dir = std::env::temp_dir().join(format!("xdr-rollback-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let exe = dir.join("agent");
        std::fs::write(&exe, "old").unwrap();
        assert!(replace(&exe, &dir.join("missing")).is_err());
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// 旧 .prev 被换掉；exe 在整个过程中一直存在，换完是新版
    #[cfg(unix)]
    #[test]
    fn replace_overwrites_stale_previous_and_keeps_exe_present() {
        let dir = std::env::temp_dir().join(format!("xdr-replace-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let exe = dir.join("agent");
        let new = with_suffix(&exe, ".new");
        std::fs::write(&exe, "old").unwrap();
        std::fs::write(with_suffix(&exe, ".prev"), "older").unwrap();
        std::fs::write(&new, "new").unwrap();
        replace(&exe, &new).unwrap();
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "new");
        assert_eq!(
            std::fs::read_to_string(with_suffix(&exe, ".prev")).unwrap(),
            "old"
        );
        assert!(!new.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn hashes_and_suffixes() {
        assert_eq!(
            sha256_hex(&b"abc"[..]).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(self_sha256().len(), 64, "应能算出自身哈希");
        assert_eq!(
            with_suffix(Path::new("/usr/local/bin/xdr-agent"), ".prev"),
            PathBuf::from("/usr/local/bin/xdr-agent.prev")
        );
    }

    #[tokio::test]
    async fn download_aborts_when_package_exceeds_limit() {
        let chunks = vec![
            Ok(pb::AgentChunk { data: vec![1u8; 6] }),
            Ok(pb::AgentChunk { data: vec![2u8; 5] }),
        ];
        let err = collect_chunks(tokio_stream::iter(chunks), 10)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("超过上限"), "{err}");

        let ok_chunks = vec![
            Ok(pb::AgentChunk { data: vec![1u8; 4] }),
            Ok(pb::AgentChunk { data: vec![2u8; 6] }),
        ];
        let got = collect_chunks(tokio_stream::iter(ok_chunks), 10)
            .await
            .unwrap();
        assert_eq!(got.len(), 10);
    }

    #[cfg(unix)]
    #[test]
    fn write_executable_replaces_stale_symlink_without_following() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("xdr-write-exe-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, b"untouched").unwrap();
        let new_path = dir.join("agent.new");
        std::os::unix::fs::symlink(&victim, &new_path).unwrap();

        write_executable(&new_path, b"#!/bin/sh\necho hi\n").unwrap();
        assert_eq!(
            std::fs::read(&victim).unwrap(),
            b"untouched",
            "不得跟随旧符号链接改写目标"
        );
        assert!(
            !std::fs::symlink_metadata(&new_path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::metadata(&new_path).unwrap().permissions().mode() & 0o777,
            0o755
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn release_manifest_rejects_bad_signature_before_http_download_and_verifies_sha256() {
        use http_body_util::Full;
        use hyper::body::Bytes;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use xdr_proto::dsse::SigningKey;
        use xdr_proto::trust::{RoleKey, seal_release_manifest};

        let rel_sk = SigningKey::from_bytes(&[41u8; 32]);
        let wrong_sk = SigningKey::from_bytes(&[42u8; 32]);
        let trust = TrustState {
            release_signer: Some(RoleKey {
                pubkey: rel_sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            ..Default::default()
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let srv_hits = hits.clone();
        let payload_bytes = b"valid-agent-binary-bytes".to_vec();
        let payload_sha = sha256_hex(payload_bytes.as_slice()).unwrap();
        let srv_body = payload_bytes.clone();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                let io = TokioIo::new(tcp);
                let srv_hits = srv_hits.clone();
                let srv_body = srv_body.clone();
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |_req| {
                            srv_hits.fetch_add(1, Ordering::SeqCst);
                            let body = srv_body.clone();
                            async move {
                                Ok::<_, hyper::Error>(
                                    hyper::Response::builder()
                                        .status(200)
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap(),
                                )
                            }
                        }),
                    )
                    .await;
            }
        });

        let http = HttpClient::with_pem_files(None, None, None).unwrap();
        let url = format!("http://{addr}/releases/xdr-agent");

        // 1. 伪造签名在下载前就被拦截（HTTP 请求数必须仍为 0）
        let bad_manifest = seal_release_manifest(
            &ReleaseManifestPayload {
                version: "0.2.0".into(),
                platform: current_platform(),
                sha256: payload_sha.clone(),
                download_url: url.clone(),
                key_epoch: Some(1),
            },
            Some(&wrong_sk),
        )
        .unwrap();
        assert!(apply_http(&http, &trust, &bad_manifest).await.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 0, "签名无效时绝不能发起下载");

        // 2. 平台不匹配同样在下载前拦截
        let wrong_platform = seal_release_manifest(
            &ReleaseManifestPayload {
                version: "0.2.0".into(),
                platform: "plan9-mips".into(),
                sha256: payload_sha.clone(),
                download_url: url.clone(),
                key_epoch: Some(1),
            },
            Some(&rel_sk),
        )
        .unwrap();
        assert!(apply_http(&http, &trust, &wrong_platform).await.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // 3. 合法 HTTP 下载校验 SHA-256 成功与哈希不符拒绝
        let got = download_http(&http, &url, &payload_sha).await.unwrap();
        assert_eq!(got, payload_bytes);
        assert!(download_http(&http, &url, &"0".repeat(64)).await.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        server.await.unwrap();
    }
}
