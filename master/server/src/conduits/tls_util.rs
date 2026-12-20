//! Shared TLS/mTLS acceptor, client certificate fingerprint extraction,
//! `tonic::transport::server::Connected` stream adapter, constant-time secret comparison,
//! CSPRNG generation, and atomic durable file persistence utilities.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::RootCertStore;
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::OwnedSemaphorePermit;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tonic::transport::server::Connected;
use xdr_proto::dsse::encode_hex;

use crate::config::{PemSource, TlsIdentityConfig};

/// Maximum allowed duration for a TLS server handshake before aborting slowloris peers.
pub const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum allowed duration for reading HTTP/1.1 request headers before aborting slowloris peers.
pub const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Authenticated network & cryptographic identity attached to every accepted connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerIdentity {
    /// Immutable OS socket peer address (NEVER overwritten by untrusted payload fields).
    pub remote_addr: SocketAddr,
    /// Leaf client certificate SHA-256 hex (64 lowercase hex chars) when mTLS is active.
    pub cert_fp: Option<String>,
    /// `true` iff client cert cryptographically verified against the dedicated `master_peer_ca`.
    pub is_master_peer_ca: bool,
    /// `true` iff client cert cryptographically verified against the disjoint `admin_ca`.
    pub is_admin_ca: bool,
}

impl PeerIdentity {
    pub fn plaintext(remote_addr: SocketAddr) -> Self {
        Self {
            remote_addr,
            cert_fp: None,
            is_master_peer_ca: false,
            is_admin_ca: false,
        }
    }
}

/// Unified TCP / TLS server stream implementing `tonic::transport::server::Connected`.
pub enum PeerStream {
    Plain {
        io: TcpStream,
        identity: PeerIdentity,
        _permit: Option<OwnedSemaphorePermit>,
    },
    Tls {
        io: Box<TlsStream<TcpStream>>,
        identity: PeerIdentity,
        _permit: Option<OwnedSemaphorePermit>,
    },
}

impl PeerStream {
    pub fn identity(&self) -> &PeerIdentity {
        match self {
            Self::Plain { identity, .. } | Self::Tls { identity, .. } => identity,
        }
    }

    /// Attaches an owned per-conduit semaphore permit so connection concurrency slots are
    /// automatically released when the stream closes.
    pub fn with_permit(mut self, permit: OwnedSemaphorePermit) -> Self {
        match &mut self {
            Self::Plain { _permit, .. } | Self::Tls { _permit, .. } => {
                *_permit = Some(permit);
            }
        }
        self
    }
}

impl Connected for PeerStream {
    type ConnectInfo = PeerIdentity;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.identity().clone()
    }
}

impl AsyncRead for PeerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain { io, .. } => Pin::new(io).poll_read(cx, buf),
            Self::Tls { io, .. } => Pin::new(io.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PeerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain { io, .. } => Pin::new(io).poll_write(cx, buf),
            Self::Tls { io, .. } => Pin::new(io.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain { io, .. } => Pin::new(io).poll_flush(cx),
            Self::Tls { io, .. } => Pin::new(io.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain { io, .. } => Pin::new(io).poll_shutdown(cx),
            Self::Tls { io, .. } => Pin::new(io.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Optional TLS acceptor + specialized CA verifiers for distinguishing Probe CA, Master-Peer CA, and Admin CA.
#[derive(Clone)]
pub struct ConduitAcceptor {
    tls: Option<TlsAcceptor>,
    master_peer_verifier: Option<Arc<dyn ClientCertVerifier>>,
    admin_ca_verifier: Option<Arc<dyn ClientCertVerifier>>,
}

impl ConduitAcceptor {
    /// Plaintext acceptor (loopback development / non-TLS tests).
    pub fn plaintext() -> Self {
        Self {
            tls: None,
            master_peer_verifier: None,
            admin_ca_verifier: None,
        }
    }

    /// Server-only TLS acceptor (`with_no_client_auth`) for the dedicated Artifact Upload conduit
    /// or Bearer-token-authenticated Admin API.
    pub fn server_tls_no_client_auth(
        identity: &TlsIdentityConfig,
        alpn: Vec<Vec<u8>>,
    ) -> Result<Self, String> {
        let (certs, key) = load_server_identity(identity)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("failed to initialize TLS protocol versions: {e}"))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| format!("failed to configure server TLS identity: {e}"))?;
        cfg.alpn_protocols = alpn;
        Ok(Self {
            tls: Some(TlsAcceptor::from(Arc::new(cfg))),
            master_peer_verifier: None,
            admin_ca_verifier: None,
        })
    }

    /// Fleet mTLS acceptor accepting client certs signed by `probe_ca` and/or `master_peer_ca`,
    /// while separately tracking whether the leaf cert verified specifically against `master_peer_ca`.
    pub fn fleet_mtls(
        identity: &TlsIdentityConfig,
        probe_ca: Option<&PemSource>,
        master_peer_ca: Option<&PemSource>,
        alpn: Vec<Vec<u8>>,
    ) -> Result<Self, String> {
        let (certs, key) = load_server_identity(identity)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());

        let mut combined_roots = RootCertStore::empty();
        let mut has_any_ca = false;
        if let Some(src) = probe_ca {
            add_ca_to_store(&mut combined_roots, src)?;
            has_any_ca = true;
        }
        let master_peer_verifier = if let Some(src) = master_peer_ca {
            add_ca_to_store(&mut combined_roots, src)?;
            has_any_ca = true;
            let mut mp_roots = RootCertStore::empty();
            add_ca_to_store(&mut mp_roots, src)?;
            let v =
                WebPkiClientVerifier::builder_with_provider(Arc::new(mp_roots), provider.clone())
                    .build()
                    .map_err(|e| format!("failed to build master_peer_ca verifier: {e}"))?;
            Some(v)
        } else {
            None
        };

        let mut cfg = if has_any_ca {
            let verifier = WebPkiClientVerifier::builder_with_provider(
                Arc::new(combined_roots),
                provider.clone(),
            )
            .build()
            .map_err(|e| format!("failed to build fleet mTLS client verifier: {e}"))?;
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("failed to initialize TLS versions: {e}"))?
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .map_err(|e| format!("failed to configure fleet mTLS cert/key: {e}"))?
        } else {
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("failed to initialize TLS versions: {e}"))?
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|e| format!("failed to configure fleet server TLS cert/key: {e}"))?
        };
        cfg.alpn_protocols = alpn;
        Ok(Self {
            tls: Some(TlsAcceptor::from(Arc::new(cfg))),
            master_peer_verifier,
            admin_ca_verifier: None,
        })
    }

    /// Admin conduit acceptor: supports optional disjoint `admin_ca` mTLS (or Server-TLS + Bearer token).
    pub fn admin_tls(
        identity: &TlsIdentityConfig,
        admin_ca: Option<&PemSource>,
        alpn: Vec<Vec<u8>>,
    ) -> Result<Self, String> {
        let (certs, key) = load_server_identity(identity)?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());

        let (mut cfg, admin_ca_verifier) = if let Some(src) = admin_ca {
            let mut roots = RootCertStore::empty();
            add_ca_to_store(&mut roots, src)?;
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                    .build()
                    .map_err(|e| format!("failed to build admin_ca verifier: {e}"))?;
            let cfg = ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("failed to initialize admin TLS versions: {e}"))?
                .with_client_cert_verifier(verifier.clone())
                .with_single_cert(certs, key)
                .map_err(|e| format!("failed to configure admin mTLS cert/key: {e}"))?;
            (cfg, Some(verifier))
        } else {
            let cfg = ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("failed to initialize admin TLS versions: {e}"))?
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|e| format!("failed to configure admin server TLS cert/key: {e}"))?;
            (cfg, None)
        };
        cfg.alpn_protocols = alpn;
        Ok(Self {
            tls: Some(TlsAcceptor::from(Arc::new(cfg))),
            master_peer_verifier: None,
            admin_ca_verifier,
        })
    }

    pub fn is_tls(&self) -> bool {
        self.tls.is_some()
    }

    /// Accepts an incoming TCP stream, performs TLS handshake if configured,
    /// extracts leaf cert SHA-256 fingerprint, and classifies CA membership.
    pub async fn accept(&self, tcp: TcpStream, remote_addr: SocketAddr) -> io::Result<PeerStream> {
        let _ = tcp.set_nodelay(true);
        let Some(acceptor) = &self.tls else {
            return Ok(PeerStream::Plain {
                io: tcp,
                identity: PeerIdentity::plaintext(remote_addr),
                _permit: None,
            });
        };

        let tls_stream = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timed out"))??;
        let (_, server_conn) = tls_stream.get_ref();
        let mut cert_fp = None;
        let mut is_master_peer_ca = false;
        let mut is_admin_ca = false;

        if let Some(certs) = server_conn.peer_certificates()
            && let Some(leaf) = certs.first()
        {
            let digest = Sha256::digest(leaf.as_ref());
            cert_fp = Some(encode_hex(&digest));
            let intermediates = &certs[1..];
            let now = UnixTime::now();
            if let Some(v) = &self.master_peer_verifier {
                is_master_peer_ca = v.verify_client_cert(leaf, intermediates, now).is_ok();
            }
            if let Some(v) = &self.admin_ca_verifier {
                is_admin_ca = v.verify_client_cert(leaf, intermediates, now).is_ok();
            }
        }

        Ok(PeerStream::Tls {
            io: Box::new(tls_stream),
            identity: PeerIdentity {
                remote_addr,
                cert_fp,
                is_master_peer_ca,
                is_admin_ca,
            },
            _permit: None,
        })
    }
}

fn load_server_identity(
    identity: &TlsIdentityConfig,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let cert_bytes = identity.cert.load_bytes()?;
    let key_bytes = identity.key.load_bytes()?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse server certificate PEM: {e}"))?
        .into_iter()
        .map(|c| c.into_owned())
        .collect();
    if certs.is_empty() {
        return Err("server certificate PEM contains no valid certificates".into());
    }
    let key = PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(|e| format!("failed to parse server private key PEM: {e}"))?
        .clone_key();
    Ok((certs, key))
}

fn add_ca_to_store(store: &mut RootCertStore, src: &PemSource) -> Result<(), String> {
    let bytes = src.load_bytes()?;
    let certs = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse CA PEM: {e}"))?;
    let (added, _) = store.add_parsable_certificates(certs);
    if added == 0 {
        return Err("CA PEM yielded zero valid trust anchors".into());
    }
    Ok(())
}

/// Computes lowercase 64-hex SHA-256 fingerprint of the first leaf certificate in a PEM bundle.
pub fn cert_pem_sha256_hex(pem_bytes: &[u8]) -> Result<String, String> {
    let certs = CertificateDer::pem_slice_iter(pem_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse cert PEM: {e}"))?;
    let leaf = certs
        .first()
        .ok_or_else(|| "certificate PEM is empty".to_string())?;
    Ok(encode_hex(&Sha256::digest(leaf.as_ref())))
}

/// Fixed-length constant-time byte slice equality using SHA-256 digests and `black_box`
/// XOR accumulation (eliminates both length early-exit leaks and short-circuit timing channels).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let da = Sha256::digest(a);
    let db = Sha256::digest(b);
    let mut diff = 0u8;
    for (&x, &y) in da.iter().zip(db.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Fills `buf` with cryptographically secure random bytes from the `ring` OS CSPRNG.
pub fn secure_random_bytes(buf: &mut [u8]) -> Result<(), String> {
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(buf)
        .map_err(|_| "OS CSPRNG failed to generate random bytes".to_string())
}

/// Returns current Unix timestamp in milliseconds.
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Returns current Unix timestamp in nanoseconds.
pub fn unix_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

/// Returns current Unix timestamp in seconds.
pub fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Creates a private directory (`0700` on Unix) if it does not exist.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        let meta = fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(io::Error::other(format!(
                "path {} must be a real directory",
                dir.display()
            )));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

/// Atomically persists bytes to `target` via sibling temp file + `0600` + `sync_all` + `rename` + dir `sync_all`.
pub fn write_atomic(target: &Path, content: &[u8]) -> io::Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::other("atomic write target has no parent directory"))?;
    ensure_private_dir(parent)?;
    let tmp_name = format!(
        ".{}.{}.tmp",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state"),
        uuid::Uuid::new_v4()
    );
    let tmp_path = parent.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp_path)?;
    if let Err(e) = file.write_all(content).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    #[cfg(unix)]
    if let Ok(dir_handle) = fs::File::open(parent) {
        let _ = dir_handle.sync_all();
    }
    Ok(())
}

/// Helper to build a `tonic::transport::Endpoint` with optional mTLS PEM bytes (for sub-Masters / northbound).
pub fn build_tonic_endpoint(
    url: &str,
    ca: Option<&PemSource>,
    cert: Option<&PemSource>,
    key: Option<&PemSource>,
) -> Result<tonic::transport::Endpoint, String> {
    use std::time::Duration;
    use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};

    let endpoint = Endpoint::from_shared(url.to_string())
        .map_err(|e| format!("invalid gRPC endpoint {url:?}: {e}"))?
        .connect_timeout(Duration::from_secs(10))
        .http2_keep_alive_interval(Duration::from_secs(60))
        .keep_alive_timeout(Duration::from_secs(20))
        .keep_alive_while_idle(true)
        .tcp_keepalive(Some(Duration::from_secs(60)));

    match (ca, cert, key) {
        (None, None, None) => {
            if url.starts_with("https://") {
                return Err("https:// endpoint requires CA/cert/key mTLS credentials".into());
            }
            Ok(endpoint)
        }
        (Some(ca), Some(cert), Some(key)) => {
            if !url.starts_with("https://") {
                return Err("mTLS credentials configured; refusing plaintext http://".into());
            }
            let tls = ClientTlsConfig::new()
                .ca_certificate(Certificate::from_pem(ca.load_bytes()?))
                .identity(Identity::from_pem(cert.load_bytes()?, key.load_bytes()?));
            endpoint
                .tls_config(tls)
                .map_err(|e| format!("failed to configure gRPC mTLS: {e}"))
        }
        _ => Err(
            "partial mTLS configuration: CA, client cert, and client key must all be set".into(),
        ),
    }
}

/// Helper to build an `xdr_proto::http_client::HttpClient` from optional `PemSource`s.
pub fn build_http_client(
    ca: Option<&PemSource>,
    cert: Option<&PemSource>,
    key: Option<&PemSource>,
) -> Result<xdr_proto::http_client::HttpClient, String> {
    match (ca, cert, key) {
        (None, None, None) => xdr_proto::http_client::HttpClient::with_pem_bytes(None, None, None),
        (Some(ca), Some(cert), Some(key)) => {
            let ca_b = ca.load_bytes()?;
            let cert_b = cert.load_bytes()?;
            let key_b = key.load_bytes()?;
            xdr_proto::http_client::HttpClient::with_pem_bytes(
                Some(&ca_b),
                Some(&cert_b),
                Some(&key_b),
            )
        }
        _ => Err(
            "partial mTLS configuration: CA, client cert, and client key must all be set".into(),
        ),
    }
}

/// Generated PEM certificate authority and helper for issuing ephemeral leaf certs
/// (for local loopback mTLS verification, disjoint CA separation, and multi-tier tests).
pub struct EphemeralCa {
    pub ca_pem: String,
    issuer_params: rcgen::CertificateParams,
    issuer_key: rcgen::KeyPair,
}

impl EphemeralCa {
    pub fn generate(common_name: &str) -> Result<Self, String> {
        let key = rcgen::KeyPair::generate()
            .map_err(|e| format!("failed to generate CA keypair: {e}"))?;
        let mut params = rcgen::CertificateParams::new(vec![common_name.to_string()])
            .map_err(|e| format!("failed to create CA params: {e}"))?;
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let cert = params
            .self_signed(&key)
            .map_err(|e| format!("failed to self-sign CA cert: {e}"))?;
        Ok(Self {
            ca_pem: cert.pem(),
            issuer_params: params,
            issuer_key: key,
        })
    }

    /// Issues a leaf certificate signed by this CA, returning `(cert_pem, key_pem, sha256_fp)`.
    pub fn issue_leaf(&self, sans: &[&str]) -> Result<(String, String, String), String> {
        let leaf_key = rcgen::KeyPair::generate()
            .map_err(|e| format!("failed to generate leaf keypair: {e}"))?;
        let san_vec: Vec<String> = sans.iter().map(|s| (*s).to_string()).collect();
        let leaf_params = rcgen::CertificateParams::new(san_vec)
            .map_err(|e| format!("failed to create leaf params: {e}"))?;
        let issuer = rcgen::Issuer::from_params(&self.issuer_params, &self.issuer_key);
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .map_err(|e| format!("failed to sign leaf cert: {e}"))?;
        let cert_pem = leaf_cert.pem();
        let fp = cert_pem_sha256_hex(cert_pem.as_bytes())?;
        Ok((cert_pem, leaf_key.serialize_pem(), fp))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_compares_fixed_length_digests() {
        assert!(constant_time_eq(
            b"secret-token-value",
            b"secret-token-value"
        ));
        assert!(constant_time_eq(b"", b""));
        assert!(!constant_time_eq(
            b"secret-token-value",
            b"secret-token-valuX"
        ));
        assert!(!constant_time_eq(b"short", b"longer-secret-token-value"));
    }
}
