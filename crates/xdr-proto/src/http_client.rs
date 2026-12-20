//! 纯 Rust HTTP/1.1 + mTLS 客户端（基于 `hyper` + `tokio-rustls` + `http-body-util`）。
//!
//! 复用与 `tls.rs` 完全一致的严格 mTLS 三件套门控（`XDR_CA` / `XDR_CERT` / `XDR_KEY`）：
//! 全部未配置时仅允许明文 `http://`（本机调试）；全部配齐时启用严格双向认证 TLS；
//! 残缺配置（只配其中 1 或 2 项）直接 fail-closed 报错拒绝初始化。
//! 供 `otlp-http`（`POST /v1/logs` Protobuf）与 `https-json` 开放控制面（`/v1/xdr/*` 及安装包下载）共用。

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use http::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub use crate::topology::{CA_ENV, CERT_ENV, KEY_ENV};

/// `post_bytes` 响应体默认最大读取上限（16 MiB），防止异常响应耗尽内存
const DEFAULT_POST_RESPONSE_LIMIT: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

#[derive(Clone)]
pub struct HttpClient {
    tls: Option<Arc<ClientConfig>>,
}

impl HttpClient {
    /// 从环境变量 `XDR_CA` / `XDR_CERT` / `XDR_KEY` 构建客户端（严格三件套校验）。
    pub fn from_env() -> Result<Self, String> {
        let (ca, cert, key) = crate::topology::mtls_paths_from_env();
        Self::with_pem_files(ca.as_deref(), cert.as_deref(), key.as_deref())
    }

    /// 显式指定 PEM 证书三件套构建客户端。
    pub fn with_pem_files(
        ca: Option<&Path>,
        cert: Option<&Path>,
        key: Option<&Path>,
    ) -> Result<Self, String> {
        let ca = crate::topology::normalize_pem_path(ca);
        let cert = crate::topology::normalize_pem_path(cert);
        let key = crate::topology::normalize_pem_path(key);
        match (ca, cert, key) {
            (None, None, None) => Ok(Self { tls: None }),
            (Some(ca), Some(cert), Some(key)) => {
                let ca_pem = std::fs::read(ca)
                    .map_err(|e| format!("读取 CA 证书 {} 失败：{e}", ca.display()))?;
                let cert_pem = std::fs::read(cert)
                    .map_err(|e| format!("读取客户端证书 {} 失败：{e}", cert.display()))?;
                let key_pem = std::fs::read(key)
                    .map_err(|e| format!("读取客户端私钥 {} 失败：{e}", key.display()))?;
                Self::with_pem_bytes(Some(&ca_pem), Some(&cert_pem), Some(&key_pem))
            }
            _ => Err("XDR_CA / XDR_CERT / XDR_KEY 必须同时配置".into()),
        }
    }

    /// 直接从内存 PEM 字节构造 mTLS 客户端（避免将私钥/CA 写入 `/tmp` 临时文件）。
    pub fn with_pem_bytes(
        ca: Option<&[u8]>,
        cert: Option<&[u8]>,
        key: Option<&[u8]>,
    ) -> Result<Self, String> {
        fn norm(b: Option<&[u8]>) -> Option<&[u8]> {
            b.filter(|v| !v.iter().all(|c| c.is_ascii_whitespace()))
        }
        let ca_opt = norm(ca);
        let cert_opt = norm(cert);
        let key_opt = norm(key);
        match (ca_opt, cert_opt, key_opt) {
            (None, None, None) => Ok(Self { tls: None }),
            (Some(ca_pem), Some(cert_pem), Some(key_pem)) => {
                let ca_certs = CertificateDer::pem_slice_iter(ca_pem)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| format!("解析 CA 证书 PEM 失败：{e}"))?;
                if ca_certs.is_empty() {
                    return Err("CA 证书内容不包含任何有效证书".into());
                }
                let mut roots = RootCertStore::empty();
                let (added, _) = roots.add_parsable_certificates(ca_certs);
                if added == 0 {
                    return Err("CA 证书内容无法加载为受信任根证书".into());
                }

                let client_certs = CertificateDer::pem_slice_iter(cert_pem)
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| format!("解析客户端证书 PEM 失败：{e}"))?;
                if client_certs.is_empty() {
                    return Err("客户端证书内容不包含任何有效证书".into());
                }
                let client_key = PrivateKeyDer::from_pem_slice(key_pem)
                    .map_err(|e| format!("解析客户端私钥 PEM 失败：{e}"))?;

                let provider = Arc::new(rustls::crypto::ring::default_provider());
                let mut cfg = ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| format!("初始化 TLS 协议版本失败：{e}"))?
                    .with_root_certificates(roots)
                    .with_client_auth_cert(client_certs, client_key)
                    .map_err(|e| format!("构建 mTLS 客户端凭据失败：{e}"))?;
                cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
                Ok(Self {
                    tls: Some(Arc::new(cfg)),
                })
            }
            _ => Err("XDR_CA / XDR_CERT / XDR_KEY 必须同时配置".into()),
        }
    }

    pub fn is_tls_enabled(&self) -> bool {
        self.tls.is_some()
    }

    /// 发送 `POST` 请求（用于 OTLP/HTTP `application/x-protobuf` 与 `https-json` 控制面 `application/json`）。
    pub async fn post_bytes(
        &self,
        url: &str,
        content_type: &str,
        body: Vec<u8>,
        timeout: Duration,
    ) -> Result<HttpResponse, String> {
        self.send_request(
            Method::POST,
            url,
            Some(content_type),
            body,
            DEFAULT_POST_RESPONSE_LIMIT,
            timeout,
        )
        .await
    }

    /// 发送带严格响应体字节上限的 `GET` 请求（用于 `https-json` 控制面拉取安装包）。
    pub async fn get_bytes_bounded(
        &self,
        url: &str,
        max_bytes: usize,
        timeout: Duration,
    ) -> Result<HttpResponse, String> {
        self.send_request(Method::GET, url, None, Vec::new(), max_bytes, timeout)
            .await
    }

    async fn send_request(
        &self,
        method: Method,
        url: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
        max_response_bytes: usize,
        timeout: Duration,
    ) -> Result<HttpResponse, String> {
        let uri: Uri = url
            .parse()
            .map_err(|e| format!("无效的 HTTP URL {url:?}：{e}"))?;
        if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
            return Err("HTTP URL 禁止包含 userinfo@ 凭据段".into());
        }
        let scheme = uri
            .scheme_str()
            .ok_or_else(|| format!("URL 缺少协议头：{url:?}"))?;
        let use_tls = match scheme {
            "http" => false,
            "https" => true,
            other => return Err(format!("不支持的 URL 协议：{other:?}")),
        };
        if use_tls && self.tls.is_none() {
            return Err("HTTPS 请求需要同时配置 XDR_CA / XDR_CERT / XDR_KEY 证书三件套".into());
        }
        if !use_tls && self.tls.is_some() {
            return Err("已配置 mTLS 证书三件套，禁止降级使用明文 http:// 端点".into());
        }

        let host_raw = uri
            .host()
            .ok_or_else(|| format!("URL 缺少主机名：{url:?}"))?;
        let port = uri.port_u16().unwrap_or(if use_tls { 443 } else { 80 });
        let host_unbracketed = host_raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host_raw);
        let connect_addr = format!("{host_raw}:{port}");
        let host_header = if uri.port_u16().is_some() {
            format!("{host_raw}:{port}")
        } else {
            host_raw.to_string()
        };
        let path_and_query = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");

        let mut req_builder = Request::builder()
            .method(method)
            .uri(path_and_query)
            .header(HOST, host_header)
            .header(CONNECTION, "close");
        if let Some(ct) = content_type {
            req_builder = req_builder.header(CONTENT_TYPE, ct);
        }
        if !body.is_empty() {
            req_builder = req_builder.header(CONTENT_LENGTH, body.len());
        }
        let request = req_builder
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| format!("构造 HTTP 请求失败：{e}"))?;

        let tls_cfg = self.tls.clone();
        let host_for_sni = host_unbracketed.to_string();

        tokio::time::timeout(timeout, async move {
            let tcp = TcpStream::connect(&connect_addr)
                .await
                .map_err(|e| format!("连接 {connect_addr} 失败：{e}"))?;
            let _ = tcp.set_nodelay(true);

            if use_tls {
                let cfg = tls_cfg.expect("已提前检查 TLS 配置存在");
                let server_name = ServerName::try_from(host_for_sni)
                    .map_err(|e| format!("无效的 TLS SNI 主机名：{e}"))?;
                let connector = TlsConnector::from(cfg);
                let tls_stream = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| format!("TLS 握手失败：{e}"))?;
                execute_http1(tls_stream, request, max_response_bytes).await
            } else {
                execute_http1(tcp, request, max_response_bytes).await
            }
        })
        .await
        .map_err(|_| format!("HTTP 请求超时（{:?}）", timeout))?
    }
}

/// RAII 后台连接任务守卫：无论请求正常完成、提前出错还是被外层 `timeout` 取消，
/// 离开作用域时立即中止 `hyper` 连接驱动任务，避免 keep-alive 挂死与任务/FD 泄漏。
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn execute_http1<IO>(
    stream: IO,
    request: Request<Full<Bytes>>,
    max_response_bytes: usize,
) -> Result<HttpResponse, String>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| format!("HTTP/1.1 握手失败：{e}"))?;
    let conn_guard = AbortOnDrop(tokio::spawn(async move {
        let _ = conn.await;
    }));

    let mut resp = sender
        .send_request(request)
        .await
        .map_err(|e| format!("发送 HTTP 请求失败：{e}"))?;
    let status = resp.status().as_u16();

    if let Some(cl) = resp
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
        && cl > max_response_bytes
    {
        return Err(format!(
            "HTTP 响应长度 {cl} 超过允许上限 {max_response_bytes} 字节"
        ));
    }

    let mut out = Vec::new();
    while let Some(frame_res) = resp.body_mut().frame().await {
        let frame = frame_res.map_err(|e| format!("读取 HTTP 响应体失败：{e}"))?;
        if let Some(chunk) = frame.data_ref() {
            if out.len().saturating_add(chunk.len()) > max_response_bytes {
                return Err(format!("HTTP 响应体超过允许上限 {max_response_bytes} 字节"));
            }
            out.extend_from_slice(chunk);
        }
    }
    // 已读取完整响应体后立即释放 resp/sender 并回收连接驱动任务，避免忽略 `Connection: close` 的服务端拖死超时
    drop(resp);
    drop(sender);
    drop(conn_guard);
    Ok(HttpResponse { status, body: out })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::service::service_fn;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn rejects_partial_mtls_and_https_without_mtls() {
        let p = Path::new("/nonexistent/cert.pem");
        for (ca, cert, key) in [
            (Some(p), None, None),
            (None, Some(p), None),
            (None, None, Some(p)),
            (Some(p), Some(p), None),
            (Some(p), None, Some(p)),
            (None, Some(p), Some(p)),
        ] {
            let err = match HttpClient::with_pem_files(ca, cert, key) {
                Ok(_) => panic!("残缺 mTLS 配置必须拒绝"),
                Err(e) => e,
            };
            assert!(err.contains("必须同时配置"), "{err}");
        }
        let plain = HttpClient::with_pem_files(None, None, None).unwrap();
        assert!(!plain.is_tls_enabled());
    }

    #[tokio::test]
    async fn plaintext_post_and_bounded_get_work_and_enforce_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (tcp, _) = listener.accept().await.unwrap();
                let io = TokioIo::new(tcp);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(|req: Request<hyper::body::Incoming>| async move {
                            let path = req.uri().path().to_string();
                            let bytes = req.collect().await.unwrap().to_bytes();
                            let resp_body = if path == "/echo" {
                                bytes
                            } else {
                                Bytes::from(vec![b'X'; 1024])
                            };
                            Ok::<_, hyper::Error>(
                                hyper::Response::builder()
                                    .status(200)
                                    .body(Full::new(resp_body))
                                    .unwrap(),
                            )
                        }),
                    )
                    .await;
            }
        });

        let client = HttpClient::with_pem_files(None, None, None).unwrap();
        // HTTPS 无证书三件套 fail-closed
        assert!(
            client
                .post_bytes(
                    &format!("https://{addr}/echo"),
                    "application/json",
                    b"{}".to_vec(),
                    Duration::from_secs(2)
                )
                .await
                .is_err()
        );

        let r1 = client
            .post_bytes(
                &format!("http://{addr}/echo"),
                "application/x-protobuf",
                b"hello-otlp".to_vec(),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(r1.status, 200);
        assert_eq!(r1.body, b"hello-otlp");

        let r2 = client
            .get_bytes_bounded(&format!("http://{addr}/bin"), 2048, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(r2.status, 200);
        assert_eq!(r2.body.len(), 1024);

        let err = client
            .get_bytes_bounded(&format!("http://{addr}/bin"), 512, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(err.contains("上限"), "{err}");

        server.await.unwrap();
    }

    #[tokio::test]
    async fn mtls_https_round_trip_with_rcgen_certs() {
        let dir = std::env::temp_dir().join(format!("xdr-http-mtls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(vec!["xdr-ca".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_key);

        let srv_key = rcgen::KeyPair::generate().unwrap();
        let srv_params = rcgen::CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

        let cli_key = rcgen::KeyPair::generate().unwrap();
        let cli_params = rcgen::CertificateParams::new(vec!["host:test-agent".into()]).unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();

        let ca_path = dir.join("ca.pem");
        let cert_path = dir.join("client.pem");
        let key_path = dir.join("client.key");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        std::fs::write(&cert_path, cli_cert.pem()).unwrap();
        std::fs::write(&key_path, cli_key.serialize_pem()).unwrap();

        let mut roots = RootCertStore::empty();
        let ca_ders: Vec<_> = CertificateDer::pem_slice_iter(ca_cert.pem().as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
        roots.add_parsable_certificates(ca_ders);
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .unwrap();

        let srv_ders: Vec<_> = CertificateDer::pem_slice_iter(srv_cert.pem().as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
        let srv_priv = PrivateKeyDer::from_pem_slice(srv_key.serialize_pem().as_bytes()).unwrap();
        let srv_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(srv_ders, srv_priv)
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_tls));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls_stream = acceptor.accept(tcp).await.unwrap();
            let io = TokioIo::new(tls_stream);
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    io,
                    service_fn(|req: Request<hyper::body::Incoming>| async move {
                        let bytes = req.collect().await.unwrap().to_bytes();
                        Ok::<_, hyper::Error>(
                            hyper::Response::builder()
                                .status(200)
                                .body(Full::new(bytes))
                                .unwrap(),
                        )
                    }),
                )
                .await;
        });

        let client =
            HttpClient::with_pem_files(Some(&ca_path), Some(&cert_path), Some(&key_path)).unwrap();
        assert!(client.is_tls_enabled());

        // L1-HIGH-01：配置了 mTLS 三件套的客户端禁止降级访问明文 http://
        let downgrade_err = client
            .post_bytes(
                &format!("http://{addr}/v1/logs"),
                "application/x-protobuf",
                b"should-not-send".to_vec(),
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(
            downgrade_err.contains("禁止降级使用明文 http://"),
            "{downgrade_err}"
        );

        let resp = client
            .post_bytes(
                &format!("https://{addr}/v1/logs"),
                "application/x-protobuf",
                b"mtls-ok".to_vec(),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"mtls-ok");

        srv_task.await.unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rejects_userinfo_urls_and_returns_promptly_on_keep_alive_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let plain = HttpClient::with_pem_files(None, None, None).unwrap();
        // L1-LOW-02：拒绝 userinfo@ URL 混淆
        let userinfo_err = plain
            .post_bytes(
                "http://user:pass@127.0.0.1:9/v1/logs",
                "application/json",
                b"{}".to_vec(),
                Duration::from_secs(2),
            )
            .await
            .unwrap_err();
        assert!(userinfo_err.contains("userinfo@"), "{userinfo_err}");
        assert!(
            plain
                .get_bytes_bounded("https://evil@127.0.0.1:9/pkg", 1024, Duration::from_secs(2))
                .await
                .is_err()
        );

        // L1-HIGH-06：服务端返回带 Content-Length 的 200 响应后保持 TCP 连接 30 秒不关，客户端必须在 < 1s 内返回
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = tcp.read(&mut buf).await;
            let _ = tcp
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: keep-alive\r\n\r\nkeep-ok",
                )
                .await;
            let _ = tcp.flush().await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let started = std::time::Instant::now();
        let resp = plain
            .post_bytes(
                &format!("http://{addr}/v1/logs"),
                "application/x-protobuf",
                b"ping".to_vec(),
                Duration::from_secs(10),
            )
            .await
            .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"keep-ok");
        assert!(
            elapsed < Duration::from_secs(1),
            "keep-alive 服务端不得拖慢或挂死响应返回，实际耗时 {elapsed:?}"
        );
        server.abort();
    }
}
