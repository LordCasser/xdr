//! 采集端与 Master 上行 gRPC 连接器的严格 mTLS 接入配置。
//!
//! 三个环境变量（`XDR_CA` / `XDR_CERT` / `XDR_KEY`）都配齐才启用 TLS；
//! 一个都没配则明文（仅适合本机调试）；配了一半属于配置错误，直接失败而不是悄悄降级成明文。

use std::path::Path;
use std::time::Duration;

use http::Uri;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

pub use crate::topology::{CA_ENV, CERT_ENV, KEY_ENV};

fn validate_grpc_uri(server: &str) -> Result<bool, Box<dyn std::error::Error>> {
    let uri: Uri = server
        .parse()
        .map_err(|e| format!("无效的端点 URL {server:?}：{e}"))?;
    if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
        return Err("端点 URL 禁止包含 userinfo@ 凭据段".into());
    }
    let use_tls = match uri.scheme_str() {
        Some("http") => false,
        Some("https") => true,
        Some(other) => return Err(format!("不支持的端点 URL 协议：{other:?}").into()),
        None => return Err(format!("端点 URL 缺少协议头：{server:?}").into()),
    };
    if uri.host().is_none() {
        return Err(format!("端点 URL 缺少主机名：{server:?}").into());
    }
    Ok(use_tls)
}

pub fn endpoint_with_pem_bytes(
    server: &str,
    ca: Option<&[u8]>,
    cert: Option<&[u8]>,
    key: Option<&[u8]>,
) -> Result<Endpoint, Box<dyn std::error::Error>> {
    fn norm(b: Option<&[u8]>) -> Option<&[u8]> {
        b.filter(|v| !v.iter().all(|c| c.is_ascii_whitespace()))
    }

    let use_tls = validate_grpc_uri(server)?;
    let endpoint = Endpoint::from_shared(server.to_string())?
        .connect_timeout(Duration::from_secs(15))
        .http2_keep_alive_interval(Duration::from_secs(60))
        .keep_alive_timeout(Duration::from_secs(20))
        .keep_alive_while_idle(true)
        .tcp_keepalive(Some(Duration::from_secs(60)));

    match (norm(ca), norm(cert), norm(key)) {
        (None, None, None) => {
            if use_tls {
                return Err("HTTPS 端点需要同时配置 XDR_CA / XDR_CERT / XDR_KEY 证书三件套".into());
            }
            Ok(endpoint)
        }
        (Some(ca), Some(cert), Some(key)) => {
            if !use_tls {
                return Err("已配置 mTLS 证书三件套，禁止降级使用明文 http:// 端点".into());
            }
            let tls = ClientTlsConfig::new()
                .ca_certificate(Certificate::from_pem(ca))
                .identity(Identity::from_pem(cert, key));
            Ok(endpoint.tls_config(tls)?)
        }
        _ => Err("XDR_CA / XDR_CERT / XDR_KEY 必须同时配置".into()),
    }
}

pub fn endpoint_with_pem_files(
    server: &str,
    ca: Option<&Path>,
    cert: Option<&Path>,
    key: Option<&Path>,
) -> Result<Endpoint, Box<dyn std::error::Error>> {
    let ca = crate::topology::normalize_pem_path(ca);
    let cert = crate::topology::normalize_pem_path(cert);
    let key = crate::topology::normalize_pem_path(key);

    match (ca, cert, key) {
        (None, None, None) => endpoint_with_pem_bytes(server, None, None, None),
        (Some(ca), Some(cert), Some(key)) => {
            // 先执行 URI fail-closed 校验，避免对非法 URL 做无效磁盘读取
            let use_tls = validate_grpc_uri(server)?;
            if !use_tls {
                return Err("已配置 mTLS 证书三件套，禁止降级使用明文 http:// 端点".into());
            }
            let ca_bytes = std::fs::read(ca)?;
            let cert_bytes = std::fs::read(cert)?;
            let key_bytes = std::fs::read(key)?;
            endpoint_with_pem_bytes(server, Some(&ca_bytes), Some(&cert_bytes), Some(&key_bytes))
        }
        _ => {
            let _ = validate_grpc_uri(server)?;
            Err("XDR_CA / XDR_CERT / XDR_KEY 必须同时配置".into())
        }
    }
}

pub async fn connect(server: &str) -> Result<Channel, Box<dyn std::error::Error>> {
    let (ca, cert, key) = crate::topology::mtls_paths_from_env();

    let endpoint = endpoint_with_pem_files(server, ca.as_deref(), cert.as_deref(), key.as_deref())?;
    Ok(endpoint.connect().await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_all_empty_plaintext_and_rejects_partial_mtls() {
        assert!(endpoint_with_pem_files("http://127.0.0.1:8081", None, None, None).is_ok());

        let p = Path::new("/nonexistent/tls.pem");
        let partials = [
            (Some(p), None, None),
            (None, Some(p), None),
            (None, None, Some(p)),
            (Some(p), Some(p), None),
            (Some(p), None, Some(p)),
            (None, Some(p), Some(p)),
        ];
        for (ca, cert, key) in partials {
            let err = endpoint_with_pem_files("https://127.0.0.1:8081", ca, cert, key)
                .expect_err("残缺 mTLS 配置必须被拒绝");
            assert!(
                err.to_string().contains("必须同时配置"),
                "错误消息应提示三件套必须同时配置：{err}"
            );
        }
    }

    #[test]
    fn builds_mtls_endpoint_with_valid_pem_triple() {
        let dir = std::env::temp_dir().join(format!("xdr-proto-tls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let ca_path = dir.join("ca.crt");
        let cert_path = dir.join("agent.crt");
        let key_path = dir.join("agent.key");
        std::fs::write(&ca_path, cert.pem()).unwrap();
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, key.serialize_pem()).unwrap();

        let res = endpoint_with_pem_files(
            "https://localhost:8081",
            Some(&ca_path),
            Some(&cert_path),
            Some(&key_path),
        );
        assert!(res.is_ok(), "合法 mTLS 三件套应成功构建 Endpoint: {res:?}");

        // L1-HIGH-01：配置了 mTLS 三件套时严禁静默降级至明文 http://
        let downgrade = endpoint_with_pem_files(
            "http://localhost:8081",
            Some(&ca_path),
            Some(&cert_path),
            Some(&key_path),
        )
        .expect_err("配置 mTLS 三件套后必须拒绝 http:// 端点");
        assert!(
            downgrade.to_string().contains("禁止降级使用明文 http://"),
            "{downgrade}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_scheme_mtls_pairing_and_rejects_userinfo_urls() {
        // (None, None, None) + https:// 必须拒绝
        let err = endpoint_with_pem_files("https://127.0.0.1:8081", None, None, None)
            .expect_err("无证书三件套访问 https:// 必须拒绝");
        assert!(err.to_string().contains("HTTPS"), "{err}");

        // 空白路径视同未配置，与 http_client.rs 一致
        assert!(
            endpoint_with_pem_files("http://127.0.0.1:8081", Some(Path::new("  ")), None, None)
                .is_ok()
        );
        assert!(
            endpoint_with_pem_files("https://127.0.0.1:8081", Some(Path::new("  ")), None, None)
                .is_err()
        );

        // 非 http/https 协议拒绝
        assert!(endpoint_with_pem_files("ftp://127.0.0.1:8081", None, None, None).is_err());
        assert!(endpoint_with_pem_files("127.0.0.1:8081", None, None, None).is_err());

        // L1-LOW-02：拒绝 userinfo@ URL 混淆
        let userinfo_err =
            endpoint_with_pem_files("http://user:pass@127.0.0.1:8081", None, None, None)
                .expect_err("含 userinfo@ 的 URL 必须拒绝");
        assert!(
            userinfo_err.to_string().contains("userinfo@"),
            "{userinfo_err}"
        );
        assert!(endpoint_with_pem_files("https://evil@127.0.0.1:8081", None, None, None).is_err());

        // endpoint_with_pem_bytes 具备同等 fail-closed 约束
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let ca_b = cert.pem().into_bytes();
        let cert_b = cert.pem().into_bytes();
        let key_b = key.serialize_pem().into_bytes();
        assert!(
            endpoint_with_pem_bytes(
                "https://localhost:8081",
                Some(&ca_b),
                Some(&cert_b),
                Some(&key_b),
            )
            .is_ok()
        );
        assert!(
            endpoint_with_pem_bytes(
                "http://localhost:8081",
                Some(&ca_b),
                Some(&cert_b),
                Some(&key_b),
            )
            .is_err()
        );
        assert!(
            endpoint_with_pem_bytes(
                "https://user@localhost:8081",
                Some(&ca_b),
                Some(&cert_b),
                Some(&key_b),
            )
            .is_err()
        );
        assert!(endpoint_with_pem_bytes("https://localhost:8081", None, None, None).is_err());
        assert!(
            endpoint_with_pem_bytes("https://localhost:8081", Some(&ca_b), None, None).is_err()
        );
    }
}
