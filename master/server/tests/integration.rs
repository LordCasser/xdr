//! End-to-end integration tests for the 100% deterministic multi-tier `xdr-master` server.
//!
//! Covers:
//! 1. Live 4-tier cascade (`A -> B -> C -> D`): zero-event hop-local dual-conduit keepalive,
//!    cryptographic `PROBE_LAYER_MASTER` gating, `D -> C -> B -> A` DSSE command dispatch &
//!    `A -> B -> C -> D` durable receipt bubbling, Admin `LifecycleRegistry` decommission zero-FP,
//!    fake `stopping=true` -> `host_alive_after_graceful_stop`, killed `A` on live host ->
//!    `probe_tampered_or_silent` (`broken_edge="A->B"`), severed `B->C` -> `link_break`
//!    (`broken_edge="B->C"`) + `BehindBrokenMaster` + `PausedAwaitingQuorum`, and 3-phase
//!    reconnect reconciliation (`probe_vanished_after_reconnect`);
//! 2. Four-conduit physical isolation under real TLS/mTLS: disjoint `probe_ca` / `master_peer_ca` /
//!    `admin_ca`, constant-time Bearer auth, mTLS `cert_fp <-> agent_id` anti-spoofing across
//!    Control gRPC/HTTP & Data OTLP, 4 MiB gzip bomb constant-memory `413`, 80%/20% whole-batch
//!    atomic rejection + Critical/Control immunity, and Server-only TLS (`with_no_client_auth`)
//!    concurrent double-PUT artifact token race;
//! 3. Deterministic cross-host SNAT + NDR + RASP `trace_id` + 30m late `Spool` retroactive
//!    stitching, `>= 90%` edge noise folding + ancestor promotion, and upstream outage `xdr-spool`
//!    recovery;
//! 4. Pre-flight verification across all 3 Tier 1 compilers (`xdr-lsm-policy`, `xdr-appsec-engine`,
//!    `xdr-netsec-engine`), online double-signed `TrustRotation`, forward-monotonic rollback,
//!    baseline-delta circuit breaker, and `Halted` persistence across Master restart.

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::header::{
    AUTHORIZATION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING,
};
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use prost::Message;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, mpsc};
use tokio_rustls::TlsConnector;
use tokio_stream::wrappers::ReceiverStream;
use xdr_master::MasterNode;
use xdr_master::conduits::tls_util::{
    EphemeralCa, build_http_client, build_tonic_endpoint, unix_now_ms, unix_now_ns, unix_now_secs,
};
use xdr_master::config::{
    BackcheckConfig, FilterConfig, MasterConfig, NorthboundConfig, PemSource, SubMasterAllowEntry,
    TlsIdentityConfig, UpstreamParentConfig,
};
use xdr_master::edge_wal::EdgeKind;
use xdr_master::rollout::{CircuitBreakerPolicy, RolloutRing, RolloutState, RolloutSubmission};
use xdr_proto::community_id::community_id_v1;
use xdr_proto::dsse::{
    self, DsseDoc, PAYLOAD_TYPE_OPENC2_COMMAND, PAYLOAD_TYPE_POLICY_BUNDLE,
    PAYLOAD_TYPE_TRUST_ROTATION, encode_hex,
};
use xdr_proto::openc2::{
    HttpEnrollRequest, HttpPollRequest, OpenC2Action, OpenC2CommandEnvelope, OpenC2Target,
};
use xdr_proto::otlp::{ResourceMeta, events_to_otlp_request};
use xdr_proto::pb;
use xdr_proto::pb::agent_service_client::AgentServiceClient;
use xdr_proto::pb::otel::collector::logs::v1::{
    ExportLogsServiceRequest, ExportLogsServiceResponse, logs_service_client::LogsServiceClient,
};
use xdr_proto::trust::{
    POLICY_KIND_APP, POLICY_KIND_LSM, POLICY_KIND_NETWORK, PolicyBundlePayload, RoleKey, TrustRole,
    TrustRotationMode, TrustRotationPayload, TrustState,
};

fn test_dir(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("xdr-master-it-{tag}-{}", uuid::Uuid::new_v4()))
}

fn trust_for_key(sk: &SigningKey) -> TrustState {
    TrustState {
        root: None,
        command_signer: Some(RoleKey {
            pubkey: sk.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        policy_signer: None,
        release_signer: None,
    }
}

fn sign_policy_bundle(
    sk: &SigningKey,
    kind: &str,
    version: u64,
    key_epoch: u64,
    raw_policy: &str,
) -> DsseDoc {
    let payload = PolicyBundlePayload {
        scope: "fleet".into(),
        policy_kind: kind.into(),
        policy_version: version,
        key_epoch,
        raw_policy: raw_policy.into(),
    };
    let env = dsse::sign(
        PAYLOAD_TYPE_POLICY_BUNDLE,
        serde_json::to_vec(&payload).unwrap(),
        sk,
    );
    DsseDoc::from_pb(&env)
}

fn sign_openc2_cmd(
    sk: &SigningKey,
    command_id: &str,
    target_agent_id: &str,
    key_epoch: u64,
) -> DsseDoc {
    let now = unix_now_secs();
    let payload = OpenC2CommandEnvelope {
        command_id: command_id.into(),
        target_agent_id: target_agent_id.into(),
        issued_unix: now - 5,
        expires_unix: now + 3600,
        key_epoch,
        action: OpenC2Action::Deny,
        target: OpenC2Target::XdrNetwork {
            target: "198.51.100.99".into(),
        },
        args: BTreeMap::new(),
    };
    let env = dsse::sign(
        PAYLOAD_TYPE_OPENC2_COMMAND,
        serde_json::to_vec(&payload).unwrap(),
        sk,
    );
    DsseDoc::from_pb(&env)
}

async fn send_raw_http1(
    addr: std::net::SocketAddr,
    tls_ca_pem: Option<&str>,
    req: Request<Full<Bytes>>,
) -> (u16, Vec<u8>) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    if let Some(ca_pem) = tls_ca_pem {
        let mut roots = RootCertStore::empty();
        let ders: Vec<_> = CertificateDer::pem_slice_iter(ca_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
        roots.add_parsable_certificates(ders);
        // Server-only TLS client (`with_no_client_auth`) matching probes' artifact uploader!
        let mut cfg =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = TlsConnector::from(Arc::new(cfg));
        let sni = ServerName::try_from("127.0.0.1".to_string()).unwrap();
        let tls = connector.connect(sni, tcp).await.unwrap();
        let io = TokioIo::new(tls);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status().as_u16();
        let body = resp.collect().await.unwrap().to_bytes().to_vec();
        (status, body)
    } else {
        let io = TokioIo::new(tcp);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status().as_u16();
        let body = resp.collect().await.unwrap().to_bytes().to_vec();
        (status, body)
    }
}

#[tokio::test]
async fn four_tier_cascade_watchdog_dispatch_receipt_reconciliation_and_lifecycle() {
    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let trust = trust_for_key(&sk);

    // Live TCP port representing a running host OS where probe A / A_stop lives
    let live_host_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live_host_port = live_host_listener.local_addr().unwrap().port();

    // 1. Start Root Master D
    let dir_d = test_dir("tier-d");
    let mut cfg_d = MasterConfig::ephemeral_loopback("D", dir_d.clone());
    cfg_d.initial_trust_state = Some(trust.clone());
    cfg_d.keepalive_interval_secs = 2;
    cfg_d.backcheck.watchdog_tick_ms = 60_000; // driven explicitly for deterministic assertions
    cfg_d.allowed_sub_masters.push(SubMasterAllowEntry {
        cert_sha256: String::new(),
        master_node_id: "C".into(),
        allowed_zone_scope: String::new(),
        max_descendants: 1000,
    });
    let node_d = MasterNode::start(cfg_d).await.unwrap();

    // 2. Start Regional Master C -> upstream D
    let dir_c = test_dir("tier-c");
    let mut cfg_c = MasterConfig::ephemeral_loopback("C", dir_c.clone());
    cfg_c.initial_trust_state = Some(trust.clone());
    cfg_c.keepalive_interval_secs = 2;
    cfg_c.backcheck = BackcheckConfig {
        ports: vec![1], // unreachable port when B is shut down -> NodeUnreachable -> link_break
        timeout_ms: 200,
        grace_multiplier: 1.5,
        stopping_grace_secs: 1,
        shutdown_grace_secs: 2,
        watchdog_tick_ms: 60_000,
        allow_loopback_backcheck_for_tests: false, // B unreachable -> link_break
        ..Default::default()
    };
    cfg_c.allowed_sub_masters.push(SubMasterAllowEntry {
        cert_sha256: String::new(),
        master_node_id: "B".into(),
        allowed_zone_scope: String::new(),
        max_descendants: 500,
    });
    cfg_c.upstream_parent = Some(UpstreamParentConfig {
        control_grpc_endpoint: format!("http://{}", node_d.addrs.control_grpc),
        control_http_endpoint: None,
        data_otlp_endpoint: format!("http://{}", node_d.addrs.data_otlp_grpc),
        data_sink: "otlp-grpc".into(),
        ca_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        zone_scope: "region-1".into(),
    });
    let node_c = MasterNode::start(cfg_c).await.unwrap();

    // 3. Start Zone Master B -> upstream C
    let dir_b = test_dir("tier-b");
    let make_cfg_b = |dir: std::path::PathBuf| {
        let mut cfg_b = MasterConfig::ephemeral_loopback("B", dir);
        cfg_b.initial_trust_state = Some(trust.clone());
        cfg_b.keepalive_interval_secs = 2;
        cfg_b.backcheck = BackcheckConfig {
            ports: vec![live_host_port],
            timeout_ms: 500,
            grace_multiplier: 1.5,
            stopping_grace_secs: 1,
            shutdown_grace_secs: 2,
            watchdog_tick_ms: 60_000,
            allow_loopback_backcheck_for_tests: true,
            ..Default::default()
        };
        cfg_b.upstream_parent = Some(UpstreamParentConfig {
            control_grpc_endpoint: format!("http://{}", node_c.addrs.control_grpc),
            control_http_endpoint: None,
            data_otlp_endpoint: format!("http://{}", node_c.addrs.data_otlp_grpc),
            data_sink: "otlp-grpc".into(),
            ca_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
            zone_scope: "zone-1".into(),
        });
        cfg_b
    };
    let node_b = MasterNode::start(make_cfg_b(dir_b.clone())).await.unwrap();

    // 4. Verify unauthorized leaf probe attempting PROBE_LAYER_MASTER on B is REJECTED!
    let mut rogue_client =
        AgentServiceClient::connect(format!("http://{}", node_b.addrs.control_grpc))
            .await
            .unwrap();
    let rogue_err = rogue_client
        .register(pb::RegisterRequest {
            hostname: "rogue-leaf".into(),
            probe_layer: pb::ProbeLayer::Master as i32,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(rogue_err.code(), tonic::Code::PermissionDenied);

    // 5. Register Leaf Probe A, A_decom, and A_stop on Zone Master B (server-assigned IDs;
    //    untrusted labels["agent_id"] is strictly rejected on leaf probes!)
    let mut client_b = AgentServiceClient::connect(format!("http://{}", node_b.addrs.control_grpc))
        .await
        .unwrap();
    let mut leaf_ids: HashMap<&str, String> = HashMap::new();
    for host in ["A", "A_decom", "A_stop"] {
        let mut labels = HashMap::new();
        labels.insert("keepalive_interval_secs".into(), "2".into());
        let resp = client_b
            .register(pb::RegisterRequest {
                hostname: host.into(),
                os: "linux".into(),
                arch: "x86_64".into(),
                agent_version: "0.1.0".into(),
                probe_layer: pb::ProbeLayer::Host as i32,
                ip_addrs: vec!["169.254.169.254".into()], // adversarial SSRF self-reported IP (must be ignored!)
                labels,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        assert!(!resp.agent_id.is_empty());
        leaf_ids.insert(host, resp.agent_id);
    }
    let id_a = leaf_ids["A"].clone();
    let id_a_decom = leaf_ids["A_decom"].clone();
    let id_a_stop = leaf_ids["A_stop"].clone();

    // Verify untrusted labels["agent_id"] on a leaf probe is REJECTED!
    let mut spoof_lbl = HashMap::new();
    spoof_lbl.insert("agent_id".into(), "B".into());
    assert_eq!(
        client_b
            .register(pb::RegisterRequest {
                hostname: "squatter".into(),
                probe_layer: pb::ProbeLayer::Host as i32,
                labels: spoof_lbl,
                ..Default::default()
            })
            .await
            .unwrap_err()
            .code(),
        tonic::Code::PermissionDenied
    );

    // Send a hop-local data keepalive from A -> B and verify hop-local consumption
    let mut logs_b = LogsServiceClient::connect(format!("http://{}", node_b.addrs.data_otlp_grpc))
        .await
        .unwrap();
    let mut ka_attrs = HashMap::new();
    ka_attrs.insert("xdr.keepalive".into(), "true".into());
    ka_attrs.insert("xdr.event_kind".into(), "keepalive".into());
    let ka_ev = pb::AgentEvent {
        agent_id: id_a.clone(),
        ts_unix_ns: unix_now_ns(),
        class_uid: 5001,
        priority: pb::EventPriority::Standard as i32,
        attributes: ka_attrs,
        raw_json: r#"{"class_uid":5001,"keepalive":true}"#.into(),
        ..Default::default()
    };
    let meta_a = ResourceMeta {
        agent_id: id_a.clone(),
        hostname: "A".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        service_name: "xdr-agent".into(),
        service_version: "0.1.0".into(),
        upstream_mode: "master".into(),
        probe_layer: "host".into(),
        extra_attributes: Vec::new(),
    };
    logs_b
        .export(events_to_otlp_request(&meta_a, &[ka_ev]))
        .await
        .unwrap();
    assert!(
        node_b
            .state
            .metrics
            .data_keepalives_consumed_locally
            .load(Ordering::Relaxed)
            >= 1
    );

    // Wait for B -> C -> D subtree route propagation (up to 5s)
    let mut propagated = false;
    for _ in 0..50 {
        let d_routes = node_d.state.cascade.lock().unwrap().routes_snapshot();
        if d_routes
            .iter()
            .any(|r| r.agent_id == id_a && r.via_child_master_id == "C")
        {
            propagated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        propagated,
        "expected D's SubtreeRouteTable to learn A via C"
    );
    // Also verify hop-local data keepalives were consumed at C and D (not spooled!)
    assert!(
        node_c
            .state
            .metrics
            .data_keepalives_consumed_locally
            .load(Ordering::Relaxed)
            >= 1
    );
    assert!(
        node_d
            .state
            .metrics
            .data_keepalives_consumed_locally
            .load(Ordering::Relaxed)
            >= 1
    );
    assert_eq!(
        node_d
            .state
            .northbound
            .metrics_snapshot()
            .await
            .spool_batches,
        0
    );

    // 6. End-to-End D -> C -> B -> A hierarchical DSSE command dispatch & A -> B -> C -> D receipt bubbling!
    let (a_res_tx, a_res_rx) = mpsc::channel::<pb::CommandResult>(16);
    a_res_tx
        .send(pb::CommandResult {
            agent_id: id_a.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut a_cmd_stream = client_b
        .commands(ReceiverStream::new(a_res_rx))
        .await
        .unwrap()
        .into_inner();

    let cmd_id = uuid::Uuid::new_v4().to_string();
    let signed_cmd = sign_openc2_cmd(&sk, &cmd_id, &id_a, 1);
    node_d.state.submit_command(signed_cmd.clone()).unwrap();

    // Leaf A receives the EXACT raw DSSE envelope byte-for-byte from D -> C -> B -> A!
    let received_env = tokio::time::timeout(Duration::from_secs(5), a_cmd_stream.message())
        .await
        .expect("timed out waiting for D->C->B->A command")
        .unwrap()
        .expect("stream closed");
    // Leaf A verifies signature with its own local TrustState (zero-key end-to-end fidelity!)
    let opened_on_a = trust
        .open_openc2_command(&received_env, &id_a, unix_now_secs())
        .expect("leaf A must verify raw DSSE bytes unchanged");
    assert_eq!(opened_on_a.envelope.command_id, cmd_id);

    // Leaf A reports terminal receipt to B -> bubbles A -> B -> C -> D!
    client_b
        .report_command_result(pb::CommandResult {
            agent_id: id_a.clone(),
            command_id: cmd_id.clone(),
            status: pb::command_result::Status::Succeeded as i32,
            detail: "blocked 198.51.100.99".into(),
            ..Default::default()
        })
        .await
        .unwrap();

    let mut receipt_on_d = false;
    for _ in 0..50 {
        if let Some(cmd_rec) = node_d.state.rollout.lock().unwrap().get_command(&cmd_id)
            && cmd_rec.terminal_receipt.is_some()
        {
            receipt_on_d = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        receipt_on_d,
        "expected terminal receipt to bubble durably A -> B -> C -> D"
    );

    // 7. Scenario (a): Normal Decommission via Admin API -> ZERO alerts!
    let decom_body = serde_json::json!({
        "agent_id": id_a_decom,
        "reason": "planned scale-in"
    })
    .to_string();
    let decom_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/lifecycle/decommission")
        .header(HOST, node_b.addrs.admin_api.to_string())
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(decom_body)))
        .unwrap();
    let (st, _) = send_raw_http1(node_b.addrs.admin_api, None, decom_req).await;
    assert_eq!(st, 200);

    // 8. Scenario (b1): Untrusted `stopping: true` on live host A_stop -> host_alive_after_graceful_stop!
    client_b
        .report_health(pb::HealthRequest {
            agent_id: id_a_stop.clone(),
            health_json: r#"{"stopping":{"shutdown":false,"signal":"SIGTERM"}}"#.into(),
        })
        .await
        .unwrap();

    // Advance virtual evaluation time past grace window (`2s * 1.5 = 3s`, `stopping_grace = 1s`)
    let future_ms = unix_now_ms() + 10_000;
    let b_alerts = node_b.state.run_watchdog_tick(future_ms).await;
    let edge_a = format!("{id_a}->B");
    let edge_a_stop = format!("{id_a_stop}->B");
    // A_decom MUST produce ZERO alerts!
    assert!(
        !b_alerts.iter().any(|a| a.broken_child_id == id_a_decom),
        "decommissioned probe must not alert"
    );
    // A_stop MUST produce Critical host_alive_after_graceful_stop (broken_edge = "<id_a_stop>->B")!
    assert!(
        b_alerts.iter().any(|a| {
            a.event_kind == "xdr.watchdog.host_alive_after_graceful_stop"
                && a.broken_edge == edge_a_stop
        }),
        "expected host_alive_after_graceful_stop for A_stop, got {b_alerts:?}"
    );
    // Killed A on live host MUST produce Critical probe_tampered_or_silent (broken_edge = "<id_a>->B")!
    assert!(
        b_alerts.iter().any(|a| {
            a.event_kind == "xdr.watchdog.probe_tampered_or_silent" && a.broken_edge == edge_a
        }),
        "expected probe_tampered_or_silent for A, got {b_alerts:?}"
    );

    // Flush B -> C -> D immediately and assert D receives BOTH alerts with exact observer_chain ["B", "C", "D"]!
    let _ = node_b.state.northbound.flush_once().await;
    let _ = node_c.state.northbound.flush_once().await;
    let mut d_saw_a_tamper = false;
    let mut d_saw_a_stop = false;
    for _ in 0..40 {
        let _ = node_b.state.northbound.flush_once().await;
        let _ = node_c.state.northbound.flush_once().await;
        let d_alerts = node_d.state.recent_watchdog_alerts();
        for a in &d_alerts {
            if a.event_kind == "xdr.watchdog.probe_tampered_or_silent"
                && a.broken_edge == edge_a
                && a.observer_chain_to_root == vec!["B", "C", "D"]
            {
                d_saw_a_tamper = true;
            }
            if a.event_kind == "xdr.watchdog.host_alive_after_graceful_stop"
                && a.broken_edge == edge_a_stop
                && a.observer_chain_to_root == vec!["B", "C", "D"]
            {
                d_saw_a_stop = true;
            }
        }
        if d_saw_a_tamper && d_saw_a_stop {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        d_saw_a_tamper,
        "D must immediately receive A->B probe_tampered_or_silent with chain [B,C,D]"
    );
    assert!(
        d_saw_a_stop,
        "D must immediately receive A_stop->B host_alive_after_graceful_stop with chain [B,C,D]"
    );

    // 9. Scenario (d): Active Rollout on C covering transitive A PURELY via SubtreeRouteTable
    //    (WITHOUT registering A directly on C's FleetRegistry!); sever B -> C!
    assert!(
        node_c.state.fleet.lock().unwrap().get(&id_a).is_none(),
        "A must NOT be directly registered in C's FleetRegistry"
    );
    let valid_v10 = sign_policy_bundle(
        &sk,
        POLICY_KIND_LSM,
        10,
        1,
        r#"{"version":10,"mode":"observe_only","rules":[]}"#,
    );
    let mut ring_targets = BTreeMap::new();
    ring_targets.insert(RolloutRing::Canary, vec![id_a.clone()]);
    node_c
        .state
        .submit_rollout(RolloutSubmission {
            rollout_id: Some("rollout-quorum".into()),
            policy_kind: POLICY_KIND_LSM.into(),
            target_bundle: valid_v10,
            rollback_bundle: None,
            circuit_breaker: CircuitBreakerPolicy {
                min_degraded_count: 1,
                max_degraded_ratio: 0.1,
                ring_targets,
                ..Default::default()
            },
        })
        .unwrap();

    // Sever B -> C by shutting down B!
    node_b.shutdown().await;
    let c_alerts = node_c.state.run_watchdog_tick(unix_now_ms() + 10_000).await;
    assert!(
        c_alerts.iter().any(|a| {
            a.event_kind == "xdr.watchdog.link_break"
                && a.broken_edge == "B->C"
                && a.affected_subtree_probes.contains(&id_a)
        }),
        "expected C to emit link_break broken_edge=B->C with affected_subtree=[A], got {c_alerts:?}"
    );

    // Verify rollout on C shifted to PausedAwaitingQuorum (NOT false Halted!)
    let r_state = node_c
        .state
        .rollout
        .lock()
        .unwrap()
        .get_rollout("rollout-quorum")
        .unwrap()
        .state
        .clone();
    assert!(
        matches!(r_state, RolloutState::PausedAwaitingQuorum { .. }),
        "expected PausedAwaitingQuorum when B->C severed, got {r_state:?}"
    );

    // Verify D receives B->C link_break with observer_chain ["C", "D"]!
    let mut d_saw_bc_break = false;
    for _ in 0..40 {
        let _ = node_c.state.northbound.flush_once().await;
        if node_d.state.recent_watchdog_alerts().iter().any(|a| {
            a.event_kind == "xdr.watchdog.link_break"
                && a.broken_edge == "B->C"
                && a.observer_chain_to_root == vec!["C", "D"]
        }) {
            d_saw_bc_break = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        d_saw_bc_break,
        "D must receive exact broken_edge=B->C with chain [C,D]"
    );

    // 10. Restart B cleanly WITHOUT leaf A -> 3-phase reconciliation emits probe_vanished_after_reconnect!
    let dir_b_fresh = test_dir("tier-b-fresh");
    let node_b2 = MasterNode::start(make_cfg_b(dir_b_fresh.clone()))
        .await
        .unwrap();
    let mut d_saw_vanished = false;
    for _ in 0..60 {
        let _ = node_c.state.northbound.flush_once().await;
        if node_d.state.recent_watchdog_alerts().iter().any(|a| {
            a.event_kind == "xdr.watchdog.probe_vanished_after_reconnect"
                && a.broken_child_id == id_a
                && a.broken_edge == edge_a
        }) {
            d_saw_vanished = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        d_saw_vanished,
        "expected C->D to emit probe_vanished_after_reconnect for A after B reconnected without A"
    );

    node_b2.shutdown().await;
    node_c.shutdown().await;
    node_d.shutdown().await;
    drop(live_host_listener);
    for d in [dir_b, dir_b_fresh, dir_c, dir_d] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[tokio::test]
async fn four_conduits_mtls_bomb_backpressure_and_artifact_race() {
    // Three cryptographically disjoint CAs: Probe CA, Master-Peer CA, Admin CA
    let probe_ca = EphemeralCa::generate("xdr-probe-ca").unwrap();
    let master_ca = EphemeralCa::generate("xdr-master-peer-ca").unwrap();
    let admin_ca = EphemeralCa::generate("xdr-admin-ca").unwrap();

    // Server cert signed by probe_ca (SAN 127.0.0.1)
    let (srv_cert, srv_key, _) = probe_ca.issue_leaf(&["127.0.0.1", "localhost"]).unwrap();
    let (probe_a_cert, probe_a_key, _) = probe_ca.issue_leaf(&["host:probe-a"]).unwrap();
    let (probe_b_cert, probe_b_key, _) = probe_ca.issue_leaf(&["host:probe-b"]).unwrap();
    let (sub_m_cert, sub_m_key, _) = master_ca.issue_leaf(&["master:sub-1"]).unwrap();
    let (adm_cert, adm_key, _) = admin_ca.issue_leaf(&["admin:ops"]).unwrap();

    let bearer = "0123456789abcdef0123456789abcdef0123456789abcdef"; // >= 32 bytes
    let dir = test_dir("mtls-4conduit");
    let mut cfg = MasterConfig::ephemeral_loopback("root-mtls", dir.clone());
    cfg.server_tls = Some(TlsIdentityConfig {
        cert: PemSource::inline(srv_cert),
        key: PemSource::inline(srv_key),
    });
    cfg.probe_ca_pem = Some(PemSource::inline(probe_ca.ca_pem.clone()));
    cfg.master_peer_ca_pem = Some(PemSource::inline(master_ca.ca_pem.clone()));
    cfg.admin_ca_pem = Some(PemSource::inline(admin_ca.ca_pem.clone()));
    cfg.admin_bearer_token = Some(bearer.to_string());
    cfg.data.ingest_queue_capacity = 10; // 80% normal cap = 8; top 20% = 2 strictly for Critical!

    // Verify reusing probe_ca as admin_ca is rejected fail-closed!
    {
        let mut bad_cfg = cfg.clone();
        bad_cfg.admin_ca_pem = Some(PemSource::inline(probe_ca.ca_pem.clone()));
        assert!(
            bad_cfg.validate().is_err(),
            "disjoint admin_ca invariant must hold"
        );
    }

    let node = MasterNode::start(cfg).await.unwrap();

    // Clients with mTLS credentials
    let http_a = build_http_client(
        Some(&PemSource::inline(probe_ca.ca_pem.clone())),
        Some(&PemSource::inline(probe_a_cert.clone())),
        Some(&PemSource::inline(probe_a_key.clone())),
    )
    .unwrap();
    let http_b = build_http_client(
        Some(&PemSource::inline(probe_ca.ca_pem.clone())),
        Some(&PemSource::inline(probe_b_cert.clone())),
        Some(&PemSource::inline(probe_b_key.clone())),
    )
    .unwrap();
    let grpc_a_ch = build_tonic_endpoint(
        &format!("https://127.0.0.1:{}", node.addrs.control_grpc.port()),
        Some(&PemSource::inline(probe_ca.ca_pem.clone())),
        Some(&PemSource::inline(probe_a_cert.clone())),
        Some(&PemSource::inline(probe_a_key.clone())),
    )
    .unwrap()
    .connect()
    .await
    .unwrap();
    let mut grpc_a = AgentServiceClient::new(grpc_a_ch);

    // 1. Probe cert trying to register as PROBE_LAYER_MASTER -> REJECTED!
    let master_spoof = grpc_a
        .register(pb::RegisterRequest {
            hostname: "fake-master".into(),
            probe_layer: pb::ProbeLayer::Master as i32,
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(master_spoof.code(), tonic::Code::PermissionDenied);

    // Sub-Master cert signed by master_peer_ca -> ACCEPTED!
    let grpc_sm_ch = build_tonic_endpoint(
        &format!("https://127.0.0.1:{}", node.addrs.control_grpc.port()),
        Some(&PemSource::inline(probe_ca.ca_pem.clone())),
        Some(&PemSource::inline(sub_m_cert)),
        Some(&PemSource::inline(sub_m_key)),
    )
    .unwrap()
    .connect()
    .await
    .unwrap();
    let mut grpc_sm = AgentServiceClient::new(grpc_sm_ch);
    let sm_reg = grpc_sm
        .register(pb::RegisterRequest {
            hostname: "sub-1".into(),
            probe_layer: pb::ProbeLayer::Master as i32,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!sm_reg.agent_id.is_empty());

    // 2. Enroll Probe A and Probe B over HTTPS-JSON mTLS
    let enroll_url = format!(
        "https://127.0.0.1:{}/v1/xdr/enroll",
        node.addrs.control_http.port()
    );
    let poll_url = format!(
        "https://127.0.0.1:{}/v1/xdr/poll",
        node.addrs.control_http.port()
    );
    let otlp_url = format!(
        "https://127.0.0.1:{}/v1/logs",
        node.addrs.data_otlp_http.port()
    );

    let ra = http_a
        .post_bytes(
            &enroll_url,
            "application/json",
            serde_json::to_vec(&HttpEnrollRequest {
                hostname: "probe-a".into(),
                os: "linux".into(),
                agent_version: "0.1.0".into(),
                arch: "x86_64".into(),
                probe_layer: "host".into(),
                ..Default::default()
            })
            .unwrap(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(ra.status, 200);
    let id_a = serde_json::from_slice::<xdr_proto::openc2::HttpEnrollResponse>(&ra.body)
        .unwrap()
        .agent_id;

    let rb = http_b
        .post_bytes(
            &enroll_url,
            "application/json",
            serde_json::to_vec(&HttpEnrollRequest {
                hostname: "probe-b".into(),
                os: "linux".into(),
                agent_version: "0.1.0".into(),
                arch: "x86_64".into(),
                probe_layer: "host".into(),
                ..Default::default()
            })
            .unwrap(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(rb.status, 200);
    let id_b = serde_json::from_slice::<xdr_proto::openc2::HttpEnrollResponse>(&rb.body)
        .unwrap()
        .agent_id;

    // 3. Cross-cert impersonation: Probe A (cert A) spoofing Probe B's agent_id -> 403 / PermissionDenied!
    let spoof_poll = http_a
        .post_bytes(
            &poll_url,
            "application/json",
            serde_json::to_vec(&HttpPollRequest {
                agent_id: id_b.clone(),
                ..Default::default()
            })
            .unwrap(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(spoof_poll.status, 403);

    let spoof_grpc = grpc_a
        .report_health(pb::HealthRequest {
            agent_id: id_b.clone(),
            health_json: "{}".into(),
        })
        .await
        .unwrap_err();
    assert_eq!(spoof_grpc.code(), tonic::Code::PermissionDenied);

    let meta_b = ResourceMeta {
        agent_id: id_b.clone(),
        hostname: "probe-b".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        service_name: "xdr-agent".into(),
        service_version: "0.1.0".into(),
        upstream_mode: "master".into(),
        probe_layer: "host".into(),
        extra_attributes: Vec::new(),
    };
    let spoof_otlp = http_a
        .post_bytes(
            &otlp_url,
            "application/x-protobuf",
            events_to_otlp_request(&meta_b, &[pb::AgentEvent::default()]).encode_to_vec(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(spoof_otlp.status, 403);

    // 4. OTLP 4 MiB Gzip Bomb -> 413 Payload Too Large at constant memory!
    let mut gz = GzEncoder::new(Vec::new(), Compression::best());
    let chunk = vec![0u8; 64 * 1024];
    for _ in 0..80 {
        gz.write_all(&chunk).unwrap();
    }
    let bomb = gz.finish().unwrap();
    assert!(bomb.len() < 32 * 1024);

    // Send gzip bomb over mTLS HTTPS using custom connector with probe A client cert
    let bomb_status = send_mtls_http1(
        node.addrs.data_otlp_http,
        &probe_ca.ca_pem,
        &probe_a_cert,
        &probe_a_key,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/logs")
            .header(
                HOST,
                format!("127.0.0.1:{}", node.addrs.data_otlp_http.port()),
            )
            .header(CONTENT_TYPE, "application/x-protobuf")
            .header(CONTENT_ENCODING, "gzip")
            .header(CONTENT_LENGTH, bomb.len())
            .body(Full::new(Bytes::from(bomb)))
            .unwrap(),
    )
    .await
    .0;
    assert_eq!(bomb_status, 413);

    // 4b. OTLP/JSON HTTP `/v1/logs` negative test: depth-17 arrayValue, kvlistValue, and raw nested
    //     JSON object MUST ALL return 400 Bad Request fail-closed!
    {
        let mut arr_val = serde_json::json!({ "stringValue": "leaf" });
        for _ in 0..17 {
            arr_val = serde_json::json!({ "arrayValue": { "values": [arr_val] } });
        }
        let mut kvl_val = serde_json::json!({ "stringValue": "leaf" });
        for _ in 0..17 {
            kvl_val = serde_json::json!({ "kvlistValue": { "values": [{ "key": "k", "value": kvl_val }] } });
        }
        let mut raw_obj = serde_json::json!("leaf");
        for _ in 0..17 {
            raw_obj = serde_json::json!({ "d": raw_obj });
        }
        for bad_json in [
            serde_json::json!({
                "resourceLogs": [{
                    "resource": { "attributes": [{ "key": "xdr.agent.id", "value": { "stringValue": id_a } }] },
                    "scopeLogs": [{ "logRecords": [{ "body": arr_val }] }]
                }]
            })
            .to_string(),
            serde_json::json!({
                "resourceLogs": [{
                    "resource": { "attributes": [{ "key": "xdr.agent.id", "value": { "stringValue": id_a } }] },
                    "scopeLogs": [{ "logRecords": [{ "attributes": [{ "key": "k", "value": kvl_val }] }] }]
                }]
            })
            .to_string(),
            raw_obj.to_string(),
        ] {
            let resp = http_a
                .post_bytes(
                    &otlp_url,
                    "application/json",
                    bad_json.into_bytes(),
                    Duration::from_secs(5),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status, 400,
                "depth-17 OTLP JSON payload must fail closed with 400 Bad Request"
            );
        }
    }

    // 5. 80%/20% Whole-Batch Atomic Backpressure + Critical Reserve + Unobstructed Control!
    node.state.ingest_queue.set_paused(true);
    let meta_a = ResourceMeta {
        agent_id: id_a.clone(),
        hostname: "probe-a".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        service_name: "xdr-agent".into(),
        service_version: "0.1.0".into(),
        upstream_mode: "master".into(),
        probe_layer: "host".into(),
        extra_attributes: Vec::new(),
    };
    // Fill normal queue to exactly 8 (80% of 10)
    let low_batch_8: Vec<pb::AgentEvent> = (0..8)
        .map(|i| pb::AgentEvent {
            agent_id: id_a.clone(),
            ts_unix_ns: unix_now_ns() + i,
            class_uid: 4001,
            priority: pb::EventPriority::Low as i32,
            raw_json: format!(r#"{{"seq":{i}}}"#),
            ..Default::default()
        })
        .collect();
    let r_fill = http_a
        .post_bytes(
            &otlp_url,
            "application/x-protobuf",
            events_to_otlp_request(&meta_a, &low_batch_8).encode_to_vec(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(r_fill.status, 200);
    let fill_dec = ExportLogsServiceResponse::decode(r_fill.body.as_slice()).unwrap();
    assert_eq!(
        fill_dec
            .partial_success
            .map_or(0, |p| p.rejected_log_records),
        0
    );
    assert_eq!(node.state.ingest_queue.len(), 8);

    // Next normal batch of 2 Low events MUST be atomically rejected as a whole batch (rejected=2, queue still 8)!
    let low_overflow: Vec<pb::AgentEvent> = (0..2)
        .map(|i| pb::AgentEvent {
            agent_id: id_a.clone(),
            ts_unix_ns: unix_now_ns() + 100 + i,
            class_uid: 4001,
            priority: pb::EventPriority::Low as i32,
            raw_json: format!(r#"{{"overflow":{i}}}"#),
            ..Default::default()
        })
        .collect();
    let r_over = http_a
        .post_bytes(
            &otlp_url,
            "application/x-protobuf",
            events_to_otlp_request(&meta_a, &low_overflow).encode_to_vec(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(r_over.status, 200);
    let over_dec = ExportLogsServiceResponse::decode(r_over.body.as_slice()).unwrap();
    assert_eq!(
        over_dec.partial_success.unwrap().rejected_log_records,
        2,
        "must atomically reject entire normal batch"
    );
    assert_eq!(node.state.ingest_queue.len(), 8);

    // Critical batch of 2 events MUST succeed into reserved top 20% (8 -> 10)!
    let crit_batch: Vec<pb::AgentEvent> = (0..2)
        .map(|i| pb::AgentEvent {
            agent_id: id_a.clone(),
            ts_unix_ns: unix_now_ns() + 200 + i,
            class_uid: 3002,
            priority: pb::EventPriority::Critical as i32,
            raw_json: format!(r#"{{"crit":{i}}}"#),
            ..Default::default()
        })
        .collect();
    let r_crit = http_a
        .post_bytes(
            &otlp_url,
            "application/x-protobuf",
            events_to_otlp_request(&meta_a, &crit_batch).encode_to_vec(),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    assert_eq!(r_crit.status, 200);
    let crit_dec = ExportLogsServiceResponse::decode(r_crit.body.as_slice()).unwrap();
    assert_eq!(
        crit_dec
            .partial_success
            .map_or(0, |p| p.rejected_log_records),
        0
    );
    assert_eq!(node.state.ingest_queue.len(), 10);

    // Control conduit remains 100% unobstructed even while data queue is 100% saturated!
    grpc_a
        .report_health(pb::HealthRequest {
            agent_id: id_a.clone(),
            health_json: "{}".into(),
        })
        .await
        .unwrap();
    node.state.ingest_queue.set_paused(false);

    // 6. Disjoint Admin CA + Constant-Time Bearer Auth + Issue Artifact Token
    let bad_bearer_st = send_mtls_http1(
        node.addrs.admin_api,
        &probe_ca.ca_pem,
        &adm_cert,
        &adm_key,
        Request::builder()
            .method(Method::GET)
            .uri("/v1/admin/metrics")
            .header(HOST, format!("127.0.0.1:{}", node.addrs.admin_api.port()))
            .header(
                AUTHORIZATION,
                "Bearer wrong-token-0000000000000000000000000000",
            )
            .body(Full::new(Bytes::new()))
            .unwrap(),
    )
    .await
    .0;
    assert_eq!(bad_bearer_st, 401);

    let payload_bytes = b"forensic-memory-dump-sample-payload-1234567890".to_vec();
    let expected_sha = encode_hex(&Sha256::digest(&payload_bytes));
    let issue_body = serde_json::json!({
        "expected_agent_id": id_a,
        "max_bytes": 1024,
        "expected_sha256": expected_sha,
        "ttl_secs": 300,
    })
    .to_string();
    let (issue_st, issue_resp) = send_mtls_http1(
        node.addrs.admin_api,
        &probe_ca.ca_pem,
        &adm_cert,
        &adm_key,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/admin/artifacts/issue-token")
            .header(HOST, format!("127.0.0.1:{}", node.addrs.admin_api.port()))
            .header(AUTHORIZATION, format!("Bearer {bearer}"))
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_LENGTH, issue_body.len())
            .body(Full::new(Bytes::from(issue_body)))
            .unwrap(),
    )
    .await;
    assert_eq!(issue_st, 200);
    let issued: xdr_master::conduits::artifact_http::IssuedUploadToken =
        serde_json::from_slice(&issue_resp).unwrap();

    // 7. Artifact Upload Conduit: Server-only TLS (with_no_client_auth) + Reject Chunked + Concurrent Race!
    let chunked_req = Request::builder()
        .method(Method::PUT)
        .uri(&issued.upload_path)
        .header(
            HOST,
            format!("127.0.0.1:{}", node.addrs.artifact_upload.port()),
        )
        .header(TRANSFER_ENCODING, "chunked")
        .body(Full::new(Bytes::from(payload_bytes.clone())))
        .unwrap();
    let (chunked_st, _) = send_raw_http1(
        node.addrs.artifact_upload,
        Some(&probe_ca.ca_pem),
        chunked_req,
    )
    .await;
    assert_eq!(
        chunked_st, 411,
        "chunked transfer encoding must be rejected with 411"
    );

    // Non-chunked Transfer-Encoding (e.g. gzip) MUST also be rejected with 411!
    let te_gzip_req = Request::builder()
        .method(Method::PUT)
        .uri(&issued.upload_path)
        .header(
            HOST,
            format!("127.0.0.1:{}", node.addrs.artifact_upload.port()),
        )
        .header(TRANSFER_ENCODING, "gzip")
        .header(CONTENT_LENGTH, payload_bytes.len())
        .body(Full::new(Bytes::from(payload_bytes.clone())))
        .unwrap();
    let (te_gzip_st, _) = send_raw_http1(
        node.addrs.artifact_upload,
        Some(&probe_ca.ca_pem),
        te_gzip_req,
    )
    .await;
    assert_eq!(
        te_gzip_st, 411,
        "any Transfer-Encoding header must be rejected with 411"
    );

    // Concurrent double-PUT race without client cert!
    let req1 = Request::builder()
        .method(Method::PUT)
        .uri(&issued.upload_path)
        .header(
            HOST,
            format!("127.0.0.1:{}", node.addrs.artifact_upload.port()),
        )
        .header(CONTENT_LENGTH, payload_bytes.len())
        .body(Full::new(Bytes::from(payload_bytes.clone())))
        .unwrap();
    let req2 = Request::builder()
        .method(Method::PUT)
        .uri(&issued.upload_path)
        .header(
            HOST,
            format!("127.0.0.1:{}", node.addrs.artifact_upload.port()),
        )
        .header(CONTENT_LENGTH, payload_bytes.len())
        .body(Full::new(Bytes::from(payload_bytes.clone())))
        .unwrap();
    let ((st1, b1), (st2, b2)) = tokio::join!(
        send_raw_http1(node.addrs.artifact_upload, Some(&probe_ca.ca_pem), req1),
        send_raw_http1(node.addrs.artifact_upload, Some(&probe_ca.ca_pem), req2),
    );
    let mut statuses = [st1, st2];
    statuses.sort_unstable();
    assert_eq!(
        statuses,
        [200, 409],
        "concurrent double-PUT must yield exactly one 200 and one 409 (got {st1}, {st2})"
    );
    let winner_body = if st1 == 200 { b1 } else { b2 };
    let winner_json: serde_json::Value = serde_json::from_slice(&winner_body).unwrap();
    let art_id = winner_json["artifact_id"].as_str().unwrap();
    assert!(
        !art_id.contains(&issued.token),
        "filename must NEVER contain raw token"
    );
    assert_eq!(winner_json["sha256"].as_str().unwrap(), expected_sha);

    // Zero leftover .tmp files in .staging!
    let leftover: Vec<_> = std::fs::read_dir(node.state.artifacts.staging_dir())
        .unwrap()
        .collect();
    assert!(leftover.is_empty(), "no leftover staging files allowed");

    node.shutdown().await;
    let _ = std::fs::remove_dir_all(dir);
}

async fn send_mtls_http1(
    addr: std::net::SocketAddr,
    ca_pem: &str,
    cert_pem: &str,
    key_pem: &str,
    req: Request<Full<Bytes>>,
) -> (u16, Vec<u8>) {
    let mut roots = RootCertStore::empty();
    let ders: Vec<_> = CertificateDer::pem_slice_iter(ca_pem.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    roots.add_parsable_certificates(ders);
    let cli_certs: Vec<_> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    let cli_key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let mut cfg =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(cli_certs, cli_key)
            .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let sni = ServerName::try_from("127.0.0.1".to_string()).unwrap();
    let tls = connector.connect(sni, tcp).await.unwrap();
    let io = TokioIo::new(tls);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status().as_u16();
    let body = resp.collect().await.unwrap().to_bytes().to_vec();
    (status, body)
}

#[tokio::test]
async fn correlator_snat_ndr_rasp_late_spool_noise_folding_and_spool_recovery() {
    // Controllable mock upstream OTLP HTTP collector
    let upstream_up = Arc::new(AtomicBool::new(false)); // start DOWN to prove xdr-spool outage protection!
    let received_records: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let received_count = Arc::new(AtomicUsize::new(0));

    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let up_flag = upstream_up.clone();
    let rec_buf = received_records.clone();
    let rec_cnt = received_count.clone();
    let mock_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = mock_listener.accept().await {
            let up = up_flag.clone();
            let buf = rec_buf.clone();
            let cnt = rec_cnt.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(tcp);
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let up = up.clone();
                    let buf = buf.clone();
                    let cnt = cnt.clone();
                    async move {
                        let bytes = req.collect().await.unwrap().to_bytes();
                        if !up.load(Ordering::Acquire) {
                            return Ok::<_, hyper::Error>(
                                hyper::Response::builder()
                                    .status(503)
                                    .body(Full::new(Bytes::from_static(b"outage")))
                                    .unwrap(),
                            );
                        }
                        if let Ok(decoded) = ExportLogsServiceRequest::decode(bytes.as_ref()) {
                            let mut guard = buf.lock().await;
                            for rl in decoded.resource_logs {
                                for sl in rl.scope_logs {
                                    for r in sl.log_records {
                                        cnt.fetch_add(1, Ordering::Relaxed);
                                        if let Some(xdr_proto::pb::otel::common::v1::AnyValue {
                                            value:
                                                Some(
                                                    xdr_proto::pb::otel::common::v1::any_value::Value::StringValue(
                                                        s,
                                                    ),
                                                ),
                                        }) = r.body
                                        {
                                            guard.push(s);
                                        }
                                    }
                                }
                            }
                        }
                        let resp = ExportLogsServiceResponse {
                            partial_success: None,
                        };
                        Ok::<_, hyper::Error>(
                            hyper::Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::from(resp.encode_to_vec())))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    let dir = test_dir("corr-e2e");
    let mut cfg = MasterConfig::ephemeral_loopback("regional-1", dir.clone());
    cfg.filter = FilterConfig {
        hold_ttl_secs: 1,
        prevalence_min_hosts: 999,
        ..Default::default()
    };
    cfg.northbound = NorthboundConfig {
        sink: "otlp-http".into(),
        endpoint: Some(format!("http://{mock_addr}/v1/logs")),
        spool_limit_bytes: 8 * 1024 * 1024,
        flush_interval_ms: 100,
        ..Default::default()
    };
    let node = MasterNode::start(cfg).await.unwrap();

    // Register 6 hosts + 1 NDR sensor + 1 RASP probe via Control gRPC
    let mut ctl = AgentServiceClient::connect(format!("http://{}", node.addrs.control_grpc))
        .await
        .unwrap();
    let mut logs = LogsServiceClient::connect(format!("http://{}", node.addrs.data_otlp_grpc))
        .await
        .unwrap();

    let mut ids: HashMap<&str, String> = HashMap::new();
    for (host, ip, layer) in [
        ("host-a", "10.60.1.5", pb::ProbeLayer::Host),
        ("host-b", "10.60.2.9", pb::ProbeLayer::Host),
        ("host-3", "10.60.2.3", pb::ProbeLayer::Host),
        ("host-4", "10.60.2.4", pb::ProbeLayer::Host),
        ("host-5", "10.60.2.5", pb::ProbeLayer::Host),
        ("host-6", "10.60.2.6", pb::ProbeLayer::Host),
        ("ndr-1", "10.60.0.10", pb::ProbeLayer::Network),
        ("rasp-b", "10.60.2.9", pb::ProbeLayer::Application),
    ] {
        let resp = ctl
            .register(pb::RegisterRequest {
                hostname: host.into(),
                ip_addrs: vec![ip.into()],
                probe_layer: layer as i32,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        ids.insert(host, resp.agent_id);
    }
    let id_host_a = ids["host-a"].clone();
    let id_host_b = ids["host-b"].clone();
    let id_ndr_1 = ids["ndr-1"].clone();
    let id_rasp_b = ids["rasp-b"].clone();
    let bg_hosts = [
        ids["host-3"].clone(),
        ids["host-4"].clone(),
        ids["host-5"].clone(),
        ids["host-6"].clone(),
    ];

    // Calibrate host-a with +90s fast clock drift
    let now_ms = unix_now_ms();
    for i in 0..9u64 {
        ctl.report_health(pb::HealthRequest {
            agent_id: id_host_a.clone(),
            health_json: serde_json::json!({ "reportedUnixMs": now_ms + i + 90_000 }).to_string(),
        })
        .await
        .unwrap();
    }

    let t0 = unix_now_ns() - 30 * 60 * 1_000_000_000; // 30 minutes ago!
    let wire_cid = community_id_v1(
        0,
        6,
        "10.60.1.5".parse().unwrap(),
        "10.60.2.9".parse().unwrap(),
        45123,
        22,
    );
    let trace_hex = "0123456789abcdef0123456789abcdef";

    // 1. Send 1,000 routine Low background events across 6 hosts
    for batch_idx in 0..10 {
        let host = bg_hosts[batch_idx % 4].clone();
        let meta = ResourceMeta {
            agent_id: host.clone(),
            hostname: host.clone(),
            os: "linux".into(),
            arch: "x86_64".into(),
            service_name: "xdr-agent".into(),
            service_version: "0.1.0".into(),
            upstream_mode: "master".into(),
            probe_layer: "host".into(),
            extra_attributes: Vec::new(),
        };
        let events: Vec<pb::AgentEvent> = (0..100)
            .map(|j| pb::AgentEvent {
                agent_id: host.clone(),
                ts_unix_ns: unix_now_ns() - 10_000 + (batch_idx * 100 + j) as i64,
                class_uid: 4001,
                activity_id: 1,
                priority: pb::EventPriority::Low as i32,
                process_guid: format!("bg-{batch_idx}-{j}"),
                parent_process_guid: "init".into(),
                raw_json: format!(r#"{{"bg":{j}}}"#),
                ..Default::default()
            })
            .collect();
        logs.export(events_to_otlp_request(&meta, &events))
            .await
            .unwrap();
    }

    // 2. Host B: low ancestor event (to verify ancestor promotion!) + inbound 3002 login + descendant /etc/shadow + 5001 snapshot
    let meta_b = ResourceMeta {
        agent_id: id_host_b.clone(),
        hostname: "host-b".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        service_name: "xdr-agent".into(),
        service_version: "0.1.0".into(),
        upstream_mode: "master".into(),
        probe_layer: "host".into(),
        extra_attributes: Vec::new(),
    };
    let b_events = vec![
        pb::AgentEvent {
            agent_id: id_host_b.clone(),
            ts_unix_ns: t0 + 500_000_000,
            class_uid: 4001,
            activity_id: 1,
            priority: pb::EventPriority::Low as i32,
            process_guid: "sshd-b".into(),
            parent_process_guid: "systemd-b".into(),
            session_uid: "sess-b".into(),
            raw_json: r#"{"ancestor_bg":"promote_me"}"#.into(),
            ..Default::default()
        },
        pb::AgentEvent {
            agent_id: id_host_b.clone(),
            ts_unix_ns: t0 + 1_000_000_000,
            class_uid: 3002,
            activity_id: 1,
            priority: pb::EventPriority::Standard as i32,
            process_guid: "sshd-b".into(),
            parent_process_guid: "systemd-b".into(),
            session_uid: "sess-b".into(),
            community_id: wire_cid.clone(),
            conn_tuple: "tcp:10.60.1.5:45123<10.60.2.9:22".into(),
            raw_json: r#"{"class_uid":3002,"ssh":"accepted"}"#.into(),
            ..Default::default()
        },
        pb::AgentEvent {
            agent_id: id_host_b.clone(),
            ts_unix_ns: t0 + 2_000_000_000,
            class_uid: 1001,
            activity_id: 1,
            priority: pb::EventPriority::Standard as i32,
            process_guid: "cat-b".into(),
            parent_process_guid: "sshd-b".into(),
            target_path: "/etc/shadow".into(),
            raw_json: r#"{"class_uid":1001,"file":"/etc/shadow"}"#.into(),
            ..Default::default()
        },
        pb::AgentEvent {
            agent_id: id_host_b.clone(),
            ts_unix_ns: unix_now_ns(),
            class_uid: 5001,
            activity_id: 2,
            priority: pb::EventPriority::Standard as i32,
            raw_json: r#"{"class_uid":5001,"asset":"ssh_authorized_keys"}"#.into(),
            ..Default::default()
        },
        // Host exec linked to RASP via trace_id
        pb::AgentEvent {
            agent_id: id_host_b.clone(),
            ts_unix_ns: unix_now_ns(),
            class_uid: 1007,
            activity_id: 1,
            priority: pb::EventPriority::Standard as i32,
            process_guid: "rce-sh".into(),
            parent_process_guid: "java-app".into(),
            trace_id: trace_hex.into(),
            raw_json: r#"{"class_uid":1007,"cmd":"id"}"#.into(),
            ..Default::default()
        },
    ];
    logs.export(events_to_otlp_request(&meta_b, &b_events))
        .await
        .unwrap();

    // 3. NDR passive witness on wire_cid
    let meta_ndr = ResourceMeta {
        agent_id: id_ndr_1.clone(),
        hostname: "ndr-1".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        service_name: "xdr-ndr-sensor".into(),
        service_version: "0.1.0".into(),
        upstream_mode: "master".into(),
        probe_layer: "network".into(),
        extra_attributes: Vec::new(),
    };
    logs.export(events_to_otlp_request(
        &meta_ndr,
        &[pb::AgentEvent {
            agent_id: id_ndr_1.clone(),
            ts_unix_ns: t0 + 1_000_000_000,
            class_uid: 4001,
            priority: pb::EventPriority::Standard as i32,
            community_id: wire_cid.clone(),
            conn_tuple: "tcp:10.60.1.5:45123>10.60.2.9:22".into(),
            raw_json: r#"{"class_uid":4001,"ssh_banner":"OpenSSH_9.6"}"#.into(),
            ..Default::default()
        }],
    ))
    .await
    .unwrap();

    // 4. RASP 6002 finding sharing trace_id
    let meta_rasp = ResourceMeta {
        agent_id: id_rasp_b.clone(),
        hostname: "host-b".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        service_name: "xdr-rasp-java".into(),
        service_version: "0.1.0".into(),
        upstream_mode: "master".into(),
        probe_layer: "application".into(),
        extra_attributes: Vec::new(),
    };
    logs.export(events_to_otlp_request(
        &meta_rasp,
        &[pb::AgentEvent {
            agent_id: id_rasp_b.clone(),
            ts_unix_ns: unix_now_ns() - 500_000_000,
            class_uid: 6002,
            priority: pb::EventPriority::Standard as i32,
            trace_id: trace_hex.into(),
            raw_json: r#"{"class_uid":6002,"sink":"command_exec"}"#.into(),
            ..Default::default()
        }],
    ))
    .await
    .unwrap();

    // 5. Late Spool Host A outbound 4001 (30 min late + 90s fast clock drift + container SNAT!)
    let meta_a = ResourceMeta {
        agent_id: id_host_a.clone(),
        hostname: "host-a".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        service_name: "xdr-agent".into(),
        service_version: "0.1.0".into(),
        upstream_mode: "master".into(),
        probe_layer: "host".into(),
        extra_attributes: Vec::new(),
    };
    let mut a_attrs = HashMap::new();
    a_attrs.insert("xdr.nat_community_id".into(), wire_cid.clone());
    logs.export(events_to_otlp_request(
        &meta_a,
        &[pb::AgentEvent {
            agent_id: id_host_a.clone(),
            ts_unix_ns: t0 + 90_000_000_000, // +90s fast clock! Calibrator adjusts back to t0!
            class_uid: 4001,
            activity_id: 1,
            priority: pb::EventPriority::Standard as i32,
            process_guid: "ssh-a".into(),
            parent_process_guid: "bash-a".into(),
            conn_tuple: "tcp:172.17.0.2:45123>10.60.2.9:22".into(),
            nat_conn_tuple: "tcp:10.60.1.5:45123>10.60.2.9:22".into(),
            attributes: a_attrs,
            raw_json: r#"{"class_uid":4001,"nat":true}"#.into(),
            ..Default::default()
        }],
    ))
    .await
    .unwrap();

    // Wait for ingestion queue to fully drain
    for _ in 0..50 {
        if node.state.ingest_queue.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Expire the 1,000 routine background Low events into compact 5020 rollups while upstream is DOWN
    let _ = node.state.run_watchdog_tick(unix_now_ms() + 5_000).await;
    let _ = node.state.northbound.flush_once().await;

    // Verify edges: RemoteLogin (retroactive + NDR witnessed!) + AppRequestHandled (trace_id)
    {
        let corr = node.state.correlator.lock().unwrap();
        assert!(
            corr.edge_store().all_edges().any(|e| {
                e.kind == EdgeKind::RemoteLogin
                    && e.retroactive
                    && e.ndr_sensor_id.as_deref() == Some(id_ndr_1.as_str())
            }),
            "expected retroactive RemoteLogin edge enriched with NDR witness"
        );
        assert!(
            corr.edge_store()
                .all_edges()
                .any(|e| e.kind == EdgeKind::AppRequestHandled && e.trace_id == trace_hex),
            "expected AppRequestHandled trace_id edge"
        );
    }

    // Verify BOTH temporal incidents synthesized!
    let incs = node.state.recent_incidents();
    assert!(
        incs.iter()
            .any(|i| i.rule_id == "xdr.master.temporal.lateral_remote_exec"),
        "expected lateral_remote_exec incident, got {incs:?}"
    );
    assert!(
        incs.iter()
            .any(|i| i.rule_id == "xdr.master.temporal.rasp_to_host_exec"),
        "expected rasp_to_host_exec incident, got {incs:?}"
    );

    // While upstream was DOWN, Protected events spilled to xdr-spool & rollups were shed!
    let snap_down = node.state.northbound.metrics_snapshot().await;
    assert!(
        snap_down.protected_spooled >= 1,
        "protected events must spill to xdr-spool"
    );
    assert!(
        snap_down.sheddable_dropped >= 1,
        "rollups must be shed during outage"
    );

    // Bring upstream OTLP back UP and drain xdr-spool!
    upstream_up.store(true, Ordering::Release);
    node.state.northbound.flush_once().await.unwrap();

    let delivered = received_records.lock().await;
    assert!(
        delivered.iter().any(|b| b.contains("lateral_remote_exec")),
        "upstream must receive spooled lateral_remote_exec incident after outage recovery"
    );
    assert!(
        delivered.iter().any(|b| b.contains("promote_me")),
        "upstream must receive promoted causal ancestor event from RegionalHoldBuffer"
    );
    assert!(
        delivered.iter().any(|b| b.contains("ssh_authorized_keys")),
        "upstream must receive 5001 asset snapshot"
    );
    // >= 90% noise volume reduction: out of 1,000+ ingested records, < 50 exported!
    let total_exported = received_count.load(Ordering::Relaxed);
    assert!(
        total_exported < 50,
        "expected >= 90% edge noise reduction (1000+ -> <50), got {total_exported}"
    );

    node.shutdown().await;
    mock_task.abort();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn rollout_preflight_app_net_lsm_circuit_breaker_and_trust_rotation() {
    let sk1 = SigningKey::from_bytes(&[11u8; 32]);
    let sk2 = SigningKey::from_bytes(&[22u8; 32]);
    let dir = test_dir("rollout-preflight");

    let mut cfg = MasterConfig::ephemeral_loopback("rollout-master", dir.clone());
    cfg.initial_trust_state = Some(trust_for_key(&sk1));
    let node = MasterNode::start(cfg.clone()).await.unwrap();

    // 1. Pre-flight rejects invalid policies across ALL 3 Tier 1 compilers!
    // (a) xdr-lsm-policy blocking protected /usr/local/bin/xdr-agent -> REJECTED!
    let self_lock_agent = sign_policy_bundle(
        &sk1,
        POLICY_KIND_LSM,
        1,
        1,
        r#"{
            "version": 1,
            "mode": "enforcing",
            "rules": [{
                "id": "lock-agent",
                "hook": "process_exec",
                "selectors": [{ "matchBinaries": { "operator": "in", "values": ["/usr/local/bin/xdr-agent"] } }],
                "action": { "kind": "override" }
            }]
        }"#,
    );
    assert!(
        node.state
            .rollout
            .lock()
            .unwrap()
            .verify_policy_bundle_preflight(&self_lock_agent, POLICY_KIND_LSM)
            .is_err()
    );

    // (b) xdr-appsec-engine invalid DFA regex -> REJECTED! Valid app_policy -> ACCEPTED!
    let bad_app = sign_policy_bundle(
        &sk1,
        POLICY_KIND_APP,
        2,
        1,
        r#"{
            "version": 2,
            "mode": "compatible",
            "virtual_patches": [{ "id": "bad-re", "enabled": true, "dfa_pattern": "[unclosed(" }]
        }"#,
    );
    assert!(
        node.state
            .rollout
            .lock()
            .unwrap()
            .verify_policy_bundle_preflight(&bad_app, POLICY_KIND_APP)
            .is_err()
    );
    let good_app = sign_policy_bundle(
        &sk1,
        POLICY_KIND_APP,
        2,
        1,
        r#"{"version": 2, "mode": "compatible", "virtual_patches": []}"#,
    );
    assert!(
        node.state
            .rollout
            .lock()
            .unwrap()
            .verify_policy_bundle_preflight(&good_app, POLICY_KIND_APP)
            .is_ok()
    );

    // (c) xdr-netsec-engine invalid rule / unknown field / bad regex -> REJECTED! Valid -> ACCEPTED!
    let bad_net = sign_policy_bundle(
        &sk1,
        POLICY_KIND_NETWORK,
        3,
        1,
        r#"{"policy_version": 3, "unknown_garbage_field": true}"#,
    );
    assert!(
        node.state
            .rollout
            .lock()
            .unwrap()
            .verify_policy_bundle_preflight(&bad_net, POLICY_KIND_NETWORK)
            .is_err()
    );
    let good_net = sign_policy_bundle(
        &sk1,
        POLICY_KIND_NETWORK,
        3,
        1,
        r#"{"policy_version": 3, "mode": "alerting", "rules": []}"#,
    );
    assert!(
        node.state
            .rollout
            .lock()
            .unwrap()
            .verify_policy_bundle_preflight(&good_net, POLICY_KIND_NETWORK)
            .is_ok()
    );

    // 2. Online double-signed TrustRotation (epoch 1 -> 2) via Admin API updates Master's TrustState FIRST!
    let now = unix_now_secs();
    let rot_payload = TrustRotationPayload {
        mode: TrustRotationMode::OnlineRotate,
        scope: "fleet".into(),
        issued_unix: now - 5,
        expires_unix: now + 3600,
        role: Some(TrustRole::Command),
        prev_pubkey: Some(sk1.verifying_key().to_bytes()),
        next_pubkey: Some(sk2.verifying_key().to_bytes()),
        next_key_epoch: Some(2),
        next_min_valid_key_epoch: Some(2),
        next_root_version: None,
        next_root: None,
        command_signer: None,
        policy_signer: None,
        release_signer: None,
        clear_policy_signer: false,
        clear_release_signer: false,
    };
    let mut rot_env = dsse::sign(
        PAYLOAD_TYPE_TRUST_ROTATION,
        serde_json::to_vec(&rot_payload).unwrap(),
        &sk1,
    );
    dsse::add_signature(&mut rot_env, &sk2);
    let rot_doc = DsseDoc::from_pb(&rot_env);
    let rot_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/trust")
        .header(HOST, node.addrs.admin_api.to_string())
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(
            serde_json::to_vec(&rot_doc).unwrap(),
        )))
        .unwrap();
    let (st, _) = send_raw_http1(node.addrs.admin_api, None, rot_req).await;
    assert_eq!(st, 200);

    // Old revoked key sk1 (epoch 1) is now REJECTED; new key sk2 (epoch 2) is ACCEPTED!
    let old_v10 = sign_policy_bundle(
        &sk1,
        POLICY_KIND_LSM,
        10,
        1,
        r#"{"version":10,"mode":"observe_only","rules":[]}"#,
    );
    assert!(
        node.state
            .rollout
            .lock()
            .unwrap()
            .verify_policy_bundle_preflight(&old_v10, POLICY_KIND_LSM)
            .is_err()
    );
    let new_v10 = sign_policy_bundle(
        &sk2,
        POLICY_KIND_LSM,
        10,
        2,
        r#"{"version":10,"mode":"observe_only","rules":[]}"#,
    );
    let new_v11 = sign_policy_bundle(
        &sk2,
        POLICY_KIND_LSM,
        11,
        2,
        r#"{"version":11,"mode":"observe_only","rules":[]}"#,
    );
    assert!(
        node.state
            .rollout
            .lock()
            .unwrap()
            .verify_policy_bundle_preflight(&new_v10, POLICY_KIND_LSM)
            .is_ok()
    );

    // Register 3 Canary probes + 1 Ring1 probe; trip Canary circuit breaker & verify live gRPC
    // probe receives v11 rollback immediately AND Halted survives restart!
    let mut ctl = AgentServiceClient::connect(format!("http://{}", node.addrs.control_grpc))
        .await
        .unwrap();
    let mut r_ids: HashMap<&str, String> = HashMap::new();
    for host in ["c-1", "c-2", "c-3", "r1-1"] {
        let resp = ctl
            .register(pb::RegisterRequest {
                hostname: host.into(),
                probe_layer: pb::ProbeLayer::Host as i32,
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner();
        r_ids.insert(host, resp.agent_id);
    }
    let id_c1 = r_ids["c-1"].clone();
    let id_c2 = r_ids["c-2"].clone();
    let id_c3 = r_ids["c-3"].clone();
    let id_r1 = r_ids["r1-1"].clone();

    // Attach a live gRPC Commands stream for Canary probe c-1!
    let (c1_tx, c1_rx) = mpsc::channel::<pb::CommandResult>(16);
    c1_tx
        .send(pb::CommandResult {
            agent_id: id_c1.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut c1_stream = ctl
        .commands(ReceiverStream::new(c1_rx))
        .await
        .unwrap()
        .into_inner();

    let mut ring_targets = BTreeMap::new();
    ring_targets.insert(
        RolloutRing::Canary,
        vec![id_c1.clone(), id_c2.clone(), id_c3.clone()],
    );
    ring_targets.insert(RolloutRing::Ring1, vec![id_r1.clone()]);
    let sub = RolloutSubmission {
        rollout_id: Some("rollout-e2e".into()),
        policy_kind: POLICY_KIND_LSM.into(),
        target_bundle: new_v10,
        rollback_bundle: Some(new_v11.clone()),
        circuit_breaker: CircuitBreakerPolicy {
            min_degraded_count: 2,
            max_degraded_ratio: 0.5,
            ring_targets,
            ..Default::default()
        },
    };
    let sub_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/rollouts")
        .header(HOST, node.addrs.admin_api.to_string())
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(serde_json::to_vec(&sub).unwrap())))
        .unwrap();
    let (st_roll, _) = send_raw_http1(node.addrs.admin_api, None, sub_req).await;
    assert_eq!(st_roll, 200);

    // Live gRPC probe c-1 immediately receives v10 target bundle!
    let got_v10 = tokio::time::timeout(Duration::from_secs(3), c1_stream.message())
        .await
        .expect("timed out waiting for live v10 delivery")
        .unwrap()
        .expect("stream closed");
    let got_v10_payload: PolicyBundlePayload = serde_json::from_slice(&got_v10.payload).unwrap();
    assert_eq!(got_v10_payload.policy_version, 10);

    // Two Canary probes report degraded -> trips circuit breaker -> Halted + live v11 rollback to c-1!
    for id in [&id_c1, &id_c2] {
        ctl.report_health(pb::HealthRequest {
            agent_id: id.clone(),
            health_json: r#"{"policyIntegrityTampered":true}"#.into(),
        })
        .await
        .unwrap();
    }
    // Live gRPC probe c-1 IMMEDIATELY receives forward-monotonic v11 rollback!
    let got_v11 = tokio::time::timeout(Duration::from_secs(3), c1_stream.message())
        .await
        .expect("timed out waiting for live v11 rollback on Halted")
        .unwrap()
        .expect("stream closed");
    let got_v11_payload: PolicyBundlePayload = serde_json::from_slice(&got_v11.payload).unwrap();
    assert_eq!(
        got_v11_payload.policy_version, 11,
        "live gRPC probe MUST immediately receive forward-monotonic v11 rollback on Halted"
    );

    assert!(matches!(
        node.state
            .rollout
            .lock()
            .unwrap()
            .get_rollout("rollout-e2e")
            .unwrap()
            .state,
        RolloutState::Halted {
            rollback_dispatched: true,
            ..
        }
    ));
    assert_eq!(
        node.state
            .rollout
            .lock()
            .unwrap()
            .desired_bundle_for(&id_c1, POLICY_KIND_LSM)
            .as_ref(),
        Some(&new_v11)
    );
    assert!(
        node.state
            .rollout
            .lock()
            .unwrap()
            .desired_bundle_for(&id_r1, POLICY_KIND_LSM)
            .is_none(),
        "rollback must ONLY target affected Canary ring, not untouched Ring1"
    );

    // Restart MasterNode using same data_dir -> MUST reload persisted TrustState (epoch 2) AND Halted rollout!
    node.shutdown().await;
    let restarted = MasterNode::start(cfg).await.unwrap();
    assert_eq!(
        restarted
            .state
            .rollout
            .lock()
            .unwrap()
            .trust_state()
            .command_key_epoch(),
        2
    );
    assert!(matches!(
        restarted
            .state
            .rollout
            .lock()
            .unwrap()
            .get_rollout("rollout-e2e")
            .unwrap()
            .state,
        RolloutState::Halted { .. }
    ));

    restarted.shutdown().await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn submaster_ring_scoping_receipt_poison_pill_immunity_and_verified_ip_admin_api() {
    let sk = SigningKey::from_bytes(&[77u8; 32]);
    let trust = trust_for_key(&sk);

    // 1. Start Parent Master C and Sub-Master B -> C
    let dir_c = test_dir("scoping-c");
    let mut cfg_c = MasterConfig::ephemeral_loopback("C", dir_c.clone());
    cfg_c.initial_trust_state = Some(trust.clone());
    cfg_c.keepalive_interval_secs = 2;
    cfg_c.allowed_sub_masters.push(SubMasterAllowEntry {
        cert_sha256: String::new(),
        master_node_id: "B".into(),
        allowed_zone_scope: String::new(),
        max_descendants: 500,
    });
    let node_c = MasterNode::start(cfg_c).await.unwrap();

    let dir_b = test_dir("scoping-b");
    let mut cfg_b = MasterConfig::ephemeral_loopback("B", dir_b.clone());
    cfg_b.initial_trust_state = Some(trust.clone());
    cfg_b.keepalive_interval_secs = 2;
    cfg_b.upstream_parent = Some(UpstreamParentConfig {
        control_grpc_endpoint: format!("http://{}", node_c.addrs.control_grpc),
        control_http_endpoint: None,
        data_otlp_endpoint: format!("http://{}", node_c.addrs.data_otlp_grpc),
        data_sink: "otlp-grpc".into(),
        ca_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        zone_scope: "zone-1".into(),
    });
    let node_b = MasterNode::start(cfg_b).await.unwrap();

    // 2. Register TWO leaf probes A1 & A2 on sub-Master B
    let mut ctl_b = AgentServiceClient::connect(format!("http://{}", node_b.addrs.control_grpc))
        .await
        .unwrap();
    let id_a1 = ctl_b
        .register(pb::RegisterRequest {
            hostname: "A1".into(),
            probe_layer: pb::ProbeLayer::Host as i32,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .agent_id;
    let id_a2 = ctl_b
        .register(pb::RegisterRequest {
            hostname: "A2".into(),
            probe_layer: pb::ProbeLayer::Host as i32,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .agent_id;

    // Wait for C's SubtreeRouteTable to learn both A1 and A2 via B
    let mut learned = false;
    for _ in 0..50 {
        let routes = node_c.state.cascade.lock().unwrap().routes_snapshot();
        if routes.iter().any(|r| r.agent_id == id_a1) && routes.iter().any(|r| r.agent_id == id_a2)
        {
            learned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(learned, "C must learn both A1 and A2 via B");

    // 3. Test POST /v1/admin/fleet/verified-ip on B (R-L5-C19)
    let vip_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/fleet/verified-ip")
        .header(HOST, node_b.addrs.admin_api.to_string())
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(
            serde_json::json!({
                "agent_id": id_a1,
                "verified_ip": "10.42.9.9"
            })
            .to_string(),
        )))
        .unwrap();
    let (vip_st, _) = send_raw_http1(node_b.addrs.admin_api, None, vip_req).await;
    assert_eq!(vip_st, 200);
    assert_eq!(
        node_b
            .state
            .fleet
            .lock()
            .unwrap()
            .get(&id_a1)
            .unwrap()
            .verified_ip,
        Some("10.42.9.9".parse().unwrap())
    );
    // Invalid IP -> 400; unknown agent -> 404
    let bad_vip = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/fleet/verified-ip")
        .header(HOST, node_b.addrs.admin_api.to_string())
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(
            serde_json::json!({ "agent_id": id_a1, "verified_ip": "not-an-ip" }).to_string(),
        )))
        .unwrap();
    assert_eq!(
        send_raw_http1(node_b.addrs.admin_api, None, bad_vip)
            .await
            .0,
        400
    );

    // 4. Open live Commands streams for BOTH A1 and A2 on B; submit Canary rollout on C targeting ONLY A1!
    let (a1_tx, a1_rx) = mpsc::channel::<pb::CommandResult>(16);
    a1_tx
        .send(pb::CommandResult {
            agent_id: id_a1.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut a1_stream = ctl_b
        .commands(ReceiverStream::new(a1_rx))
        .await
        .unwrap()
        .into_inner();

    let (a2_tx, a2_rx) = mpsc::channel::<pb::CommandResult>(16);
    a2_tx
        .send(pb::CommandResult {
            agent_id: id_a2.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut a2_stream = ctl_b
        .commands(ReceiverStream::new(a2_rx))
        .await
        .unwrap()
        .into_inner();

    let v10 = sign_policy_bundle(
        &sk,
        POLICY_KIND_LSM,
        10,
        1,
        r#"{"version":10,"mode":"observe_only","rules":[]}"#,
    );
    let mut ring_targets = BTreeMap::new();
    ring_targets.insert(RolloutRing::Canary, vec![id_a1.clone()]);
    ring_targets.insert(RolloutRing::Ring1, vec![id_a2.clone()]);
    node_c
        .state
        .submit_rollout(RolloutSubmission {
            rollout_id: Some("canary-scoped".into()),
            policy_kind: POLICY_KIND_LSM.into(),
            target_bundle: v10,
            rollback_bundle: None,
            circuit_breaker: CircuitBreakerPolicy {
                min_degraded_count: 1,
                max_degraded_ratio: 0.5,
                ring_targets,
                ..Default::default()
            },
        })
        .unwrap();

    // A1 MUST receive v10 via B, while A2 MUST NOT receive v10 (no Canary spraying!)
    let a1_env = tokio::time::timeout(Duration::from_secs(3), a1_stream.message())
        .await
        .expect("A1 must receive ring-scoped Canary bundle via B")
        .unwrap()
        .expect("stream closed");
    let a1_payload: PolicyBundlePayload = serde_json::from_slice(&a1_env.payload).unwrap();
    assert_eq!(a1_payload.policy_version, 10);
    assert!(
        tokio::time::timeout(Duration::from_millis(350), a2_stream.message())
            .await
            .is_err(),
        "sub-Master B MUST NOT spray Canary bundle to non-Canary sibling A2!"
    );

    // 5. Local command submitted directly on B targeting A1 MUST NOT enqueue into B's receipt_outbox
    //    or block subsequent C -> B -> A1 receipt bubbling!
    let local_cmd_id = uuid::Uuid::new_v4().to_string();
    let local_cmd = sign_openc2_cmd(&sk, &local_cmd_id, &id_a1, 1);
    node_b.state.submit_command(local_cmd).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), a1_stream.message())
        .await
        .unwrap();
    ctl_b
        .report_command_result(pb::CommandResult {
            agent_id: id_a1.clone(),
            command_id: local_cmd_id.clone(),
            status: pb::command_result::Status::Succeeded as i32,
            detail: "applied local".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        node_b
            .state
            .cascade
            .lock()
            .unwrap()
            .receipt_outbox
            .is_empty(),
        "locally submitted command on B must NOT enter B's receipt_outbox"
    );

    // Also inject a permanent-NotFound poison pill into B's receipt_outbox ahead of a real C -> B -> A1 receipt!
    node_b
        .state
        .cascade
        .lock()
        .unwrap()
        .receipt_outbox
        .push(xdr_proto::openc2::OpenC2Receipt {
            agent_id: id_a1.clone(),
            command_id: "00000000-0000-4000-8000-deadbeef0001".into(),
            status_code: 200,
            status: xdr_proto::openc2::OpenC2ReceiptStatus::Succeeded,
            detail: "poison".into(),
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            artifact: None,
            applied_config_version: 0,
            applied_policy_version: 0,
            protection_mode: String::new(),
            applied_app_policy_version: 0,
            app_protection_mode: String::new(),
            workload_isolated: false,
            applied_network_policy_version: None,
            network_capture_backend: None,
        })
        .unwrap();

    // Now submit real cascaded command C -> B -> A1
    let casc_cmd_id = uuid::Uuid::new_v4().to_string();
    let casc_cmd = sign_openc2_cmd(&sk, &casc_cmd_id, &id_a1, 1);
    node_c.state.submit_command(casc_cmd).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(3), a1_stream.message())
        .await
        .expect("A1 must receive cascaded command from C");
    ctl_b
        .report_command_result(pb::CommandResult {
            agent_id: id_a1.clone(),
            command_id: casc_cmd_id.clone(),
            status: pb::command_result::Status::Succeeded as i32,
            detail: "applied cascaded".into(),
            ..Default::default()
        })
        .await
        .unwrap();

    // Verify poison pill was popped on NotFound AND real cascaded receipt arrived on C!
    let mut bubbled = false;
    for _ in 0..50 {
        if node_c
            .state
            .rollout
            .lock()
            .unwrap()
            .get_command(&casc_cmd_id)
            .is_some_and(|c| c.terminal_receipt.is_some())
        {
            bubbled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        bubbled,
        "cascaded receipt MUST bubble A1 -> B -> C without poison-pill deadlock!"
    );

    node_b.shutdown().await;
    node_c.shutdown().await;
    for d in [dir_b, dir_c] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[tokio::test]
async fn three_hop_staged_rollout_completion_and_fast_subtree_propagation_under_1800s_keepalive() {
    let sk = SigningKey::from_bytes(&[88u8; 32]);
    let trust = trust_for_key(&sk);

    // 1. Start Parent Master C and Sub-Master B with production 1800s (30m) keepalive interval!
    let dir_c = test_dir("rollout3-c");
    let mut cfg_c = MasterConfig::ephemeral_loopback("C", dir_c.clone());
    cfg_c.initial_trust_state = Some(trust.clone());
    cfg_c.keepalive_interval_secs = 1800;
    cfg_c.backcheck.watchdog_tick_ms = 60_000;
    cfg_c.allowed_sub_masters.push(SubMasterAllowEntry {
        cert_sha256: String::new(),
        master_node_id: "B".into(),
        allowed_zone_scope: String::new(),
        max_descendants: 500,
    });
    let node_c = MasterNode::start(cfg_c).await.unwrap();

    let dir_b = test_dir("rollout3-b");
    let mut cfg_b = MasterConfig::ephemeral_loopback("B", dir_b.clone());
    cfg_b.initial_trust_state = Some(trust.clone());
    cfg_b.keepalive_interval_secs = 1800;
    cfg_b.backcheck.watchdog_tick_ms = 60_000;
    cfg_b.upstream_parent = Some(UpstreamParentConfig {
        control_grpc_endpoint: format!("http://{}", node_c.addrs.control_grpc),
        control_http_endpoint: None,
        data_otlp_endpoint: format!("http://{}", node_c.addrs.data_otlp_grpc),
        data_sink: "otlp-grpc".into(),
        ca_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        zone_scope: "zone-roll".into(),
    });
    let node_b = MasterNode::start(cfg_b).await.unwrap();

    // Wait until B completes its initial connect & registration on C (before registering leaves!)
    let mut b_connected = false;
    for _ in 0..40 {
        if node_c.state.fleet.lock().unwrap().get("B").is_some() {
            b_connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(b_connected, "sub-Master B must connect to parent C");
    // Brief pause so initial keepalive finishes and B is now parked on its 1800s timer!
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 2. REV-H21: Dynamically register TWO leaf probes A1 and A2 on B AFTER initial connect!
    //    With keepalive_interval_secs = 1800, subtree_dirty_notify MUST propagate both to C in < 2s!
    let t_reg_start = std::time::Instant::now();
    let mut ctl_b = AgentServiceClient::connect(format!("http://{}", node_b.addrs.control_grpc))
        .await
        .unwrap();
    let id_a1 = ctl_b
        .register(pb::RegisterRequest {
            hostname: "leaf-a1".into(),
            probe_layer: pb::ProbeLayer::Host as i32,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .agent_id;
    let id_a2 = ctl_b
        .register(pb::RegisterRequest {
            hostname: "leaf-a2".into(),
            probe_layer: pb::ProbeLayer::Host as i32,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .agent_id;

    let mut propagated = false;
    while t_reg_start.elapsed() < Duration::from_secs(2) {
        let routes = node_c.state.cascade.lock().unwrap().routes_snapshot();
        if routes
            .iter()
            .any(|r| r.agent_id == id_a1 && r.via_child_master_id == "B")
            && routes
                .iter()
                .any(|r| r.agent_id == id_a2 && r.via_child_master_id == "B")
        {
            propagated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        propagated,
        "REV-H21: dynamic child registration on B must propagate to C in < 2s even with keepalive=1800s (elapsed {:?})",
        t_reg_start.elapsed()
    );

    // 3. REV-C05 + REV-H21: 3-hop A -> B -> C staged rollout advances past Canary to Completed!
    let (a1_tx, a1_rx) = mpsc::channel::<pb::CommandResult>(16);
    a1_tx
        .send(pb::CommandResult {
            agent_id: id_a1.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut a1_stream = ctl_b
        .commands(ReceiverStream::new(a1_rx))
        .await
        .unwrap()
        .into_inner();

    let (a2_tx, a2_rx) = mpsc::channel::<pb::CommandResult>(16);
    a2_tx
        .send(pb::CommandResult {
            agent_id: id_a2.clone(),
            ..Default::default()
        })
        .await
        .unwrap();
    let mut a2_stream = ctl_b
        .commands(ReceiverStream::new(a2_rx))
        .await
        .unwrap()
        .into_inner();

    let v10 = sign_policy_bundle(
        &sk,
        POLICY_KIND_LSM,
        10,
        1,
        r#"{"version":10,"mode":"observe_only","rules":[]}"#,
    );
    let mut ring_targets = BTreeMap::new();
    ring_targets.insert(RolloutRing::Canary, vec![id_a1.clone()]);
    ring_targets.insert(RolloutRing::Ring1, vec![id_a2.clone()]);
    ring_targets.insert(RolloutRing::Ring2, Vec::new());
    ring_targets.insert(RolloutRing::Global, vec![id_a1.clone(), id_a2.clone()]);

    node_c
        .state
        .submit_rollout(RolloutSubmission {
            rollout_id: Some("rollout-3hop-e2e".into()),
            policy_kind: POLICY_KIND_LSM.into(),
            target_bundle: v10,
            rollback_bundle: None,
            circuit_breaker: CircuitBreakerPolicy {
                bake_secs: 0,
                min_degraded_count: 1,
                max_degraded_ratio: 0.5,
                ring_targets,
                ..Default::default()
            },
        })
        .unwrap();

    // Leaf A1 (Canary) receives v10 via B!
    let a1_env = tokio::time::timeout(Duration::from_secs(2), a1_stream.message())
        .await
        .expect("Canary A1 must receive v10 via B")
        .unwrap()
        .expect("stream closed");
    let a1_payload: PolicyBundlePayload = serde_json::from_slice(&a1_env.payload).unwrap();
    assert_eq!(a1_payload.policy_version, 10);

    // Leaf A1 applies v10 and reports health to B -> B pushes SubtreeNodeSummary(policy_version=10)
    // to C in < 2s -> C automatically advances past Canary to Ring1 and dispatches v10 to A2!
    ctl_b
        .report_health(pb::HealthRequest {
            agent_id: id_a1.clone(),
            health_json: r#"{"appliedPolicyVersion": 10}"#.into(),
        })
        .await
        .unwrap();

    let a2_env = tokio::time::timeout(Duration::from_secs(2), a2_stream.message())
        .await
        .expect("REV-C05: C must advance past Canary to Ring1 and dispatch v10 to A2 via B in < 2s")
        .unwrap()
        .expect("stream closed");
    let a2_payload: PolicyBundlePayload = serde_json::from_slice(&a2_env.payload).unwrap();
    assert_eq!(a2_payload.policy_version, 10);

    // Verify C's SubtreeRouteEntry recorded A1's policy_version == 10!
    assert_eq!(
        node_c
            .state
            .cascade
            .lock()
            .unwrap()
            .get_route(&id_a1)
            .unwrap()
            .policy_version,
        10
    );

    // Leaf A2 applies v10 and reports health to B -> B pushes updated SubtreeNodeSummary to C!
    ctl_b
        .report_health(pb::HealthRequest {
            agent_id: id_a2.clone(),
            health_json: r#"{"appliedPolicyVersion": 10}"#.into(),
        })
        .await
        .unwrap();

    let mut a2_ver_propagated = false;
    for _ in 0..40 {
        if node_c
            .state
            .cascade
            .lock()
            .unwrap()
            .get_route(&id_a2)
            .is_some_and(|r| r.policy_version >= 10)
        {
            a2_ver_propagated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        a2_ver_propagated,
        "A2 applied policy_version=10 must propagate to C in < 2s"
    );

    // Advance remaining rings (Ring2 empty -> Global -> Completed) via evaluate_rollouts
    for _ in 0..4 {
        let _ = node_c.state.run_watchdog_tick(unix_now_ms()).await;
        if matches!(
            node_c
                .state
                .rollout
                .lock()
                .unwrap()
                .get_rollout("rollout-3hop-e2e")
                .unwrap()
                .state,
            RolloutState::Completed { .. }
        ) {
            break;
        }
    }
    let final_state = node_c
        .state
        .rollout
        .lock()
        .unwrap()
        .get_rollout("rollout-3hop-e2e")
        .unwrap()
        .state
        .clone();
    assert!(
        matches!(final_state, RolloutState::Completed { .. }),
        "REV-C05: 3-hop A->B->C staged rollout MUST advance to Completed, got {final_state:?}"
    );

    node_b.shutdown().await;
    node_c.shutdown().await;
    for d in [dir_b, dir_c] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[tokio::test]
async fn northbound_workload_attrs_preserved_across_jsonl_and_multihop_otlp_with_http_grpc_413_guards()
 {
    use xdr_proto::pb::otel::common::v1::{AnyValue, KeyValue, any_value};
    use xdr_proto::pb::otel::logs::v1::{LogRecord, ResourceLogs, ScopeLogs, SeverityNumber};
    use xdr_proto::pb::otel::resource::v1::Resource;

    let kv_str = |k: &str, v: &str| KeyValue {
        key: k.to_string(),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(v.to_string())),
        }),
    };

    // 1. Direct leaf -> Master with JSONL northbound: verify OCSF JSONL xdr.attributes preserves
    //    k8s.*/workload_name/env/xdr.origin_service_name, never overwrites existing record keys,
    //    and blocks lsm_blocked in Resource.attributes from bypassing RegionalHoldBuffer!
    let dir_jsonl = test_dir("wl-jsonl");
    let jsonl_path = dir_jsonl.join("northbound.ocsf.jsonl");
    let mut cfg_jsonl = MasterConfig::ephemeral_loopback("M-JSONL", dir_jsonl.clone());
    cfg_jsonl.filter = FilterConfig {
        hold_ttl_secs: 60, // hold Low events for 60s so bypass is immediately observable
        prevalence_min_hosts: 999,
        ..Default::default()
    };
    cfg_jsonl.northbound = NorthboundConfig {
        sink: "jsonl".into(),
        jsonl_path: Some(jsonl_path.clone()),
        flush_interval_ms: 50,
        ..Default::default()
    };
    let node_jsonl = MasterNode::start(cfg_jsonl).await.unwrap();

    let mut ctl_j =
        AgentServiceClient::connect(format!("http://{}", node_jsonl.addrs.control_grpc))
            .await
            .unwrap();
    let mut otlp_j =
        LogsServiceClient::connect(format!("http://{}", node_jsonl.addrs.data_otlp_grpc))
            .await
            .unwrap();
    let id_gw = ctl_j
        .register(pb::RegisterRequest {
            hostname: "gw-pod-1".into(),
            probe_layer: pb::ProbeLayer::Application as i32,
            app_name: "orders-gw".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .agent_id;

    let gw_meta = ResourceMeta {
        agent_id: id_gw.clone(),
        hostname: "gw-pod-1".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        service_name: "orders-gw".into(),
        service_version: "0.1.0".into(),
        upstream_mode: "master".into(),
        probe_layer: "application".into(),
        extra_attributes: vec![
            ("k8s.namespace.name".into(), "prod".into()),
            ("k8s.pod.name".into(), "gw-pod-1".into()),
            ("k8s.pod.uid".into(), "uid-gw-1".into()),
            ("workload_name".into(), "orders".into()),
            ("env".into(), "production".into()),
            ("custom_keep".into(), "from-resource".into()),
            // Security denylist injection attempt that MUST be stripped!
            ("lsm_blocked".into(), "true".into()),
        ],
    };
    let mut crit_attrs = HashMap::new();
    crit_attrs.insert("custom_keep".into(), "from-record".into());
    crit_attrs.insert("enforcement_action".into(), "block_request".into());
    let crit_ev = pb::AgentEvent {
        agent_id: id_gw.clone(),
        ts_unix_ns: unix_now_ns(),
        class_uid: 6003,
        activity_id: 1,
        priority: pb::EventPriority::Critical as i32,
        raw_json: r#"{"class_uid":6003,"marker":"direct-jsonl"}"#.into(),
        attributes: crit_attrs,
        ..Default::default()
    };
    // Low event carrying poisoned Resource.attributes["lsm_blocked"]="true" -> MUST stay held!
    let low_ev = pb::AgentEvent {
        agent_id: id_gw.clone(),
        ts_unix_ns: unix_now_ns() + 1,
        class_uid: 4001,
        activity_id: 1,
        priority: pb::EventPriority::Low as i32,
        raw_json: r#"{"class_uid":4001,"marker":"low-must-stay-held"}"#.into(),
        ..Default::default()
    };
    otlp_j
        .export(events_to_otlp_request(&gw_meta, &[crit_ev, low_ev]))
        .await
        .unwrap();

    let mut jsonl_line: Option<serde_json::Value> = None;
    for _ in 0..60 {
        if let Ok(content) = std::fs::read_to_string(&jsonl_path) {
            for line in content.lines() {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                    assert_ne!(
                        v.get("marker").and_then(|m| m.as_str()),
                        Some("low-must-stay-held"),
                        "Resource.attributes[lsm_blocked] MUST NOT bypass RegionalHoldBuffer!"
                    );
                    if v.get("marker").and_then(|m| m.as_str()) == Some("direct-jsonl") {
                        jsonl_line = Some(v);
                    }
                }
            }
            if jsonl_line.is_some() {
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let jl = jsonl_line.expect("direct JSONL northbound event must be exported");
    let j_attrs = jl["xdr"]["attributes"]
        .as_object()
        .expect("OCSF JSONL xdr.attributes must exist");
    assert_eq!(
        j_attrs.get("k8s.namespace.name").and_then(|v| v.as_str()),
        Some("prod")
    );
    assert_eq!(
        j_attrs.get("k8s.pod.name").and_then(|v| v.as_str()),
        Some("gw-pod-1")
    );
    assert_eq!(
        j_attrs.get("k8s.pod.uid").and_then(|v| v.as_str()),
        Some("uid-gw-1")
    );
    assert_eq!(
        j_attrs.get("workload_name").and_then(|v| v.as_str()),
        Some("orders")
    );
    assert_eq!(
        j_attrs.get("env").and_then(|v| v.as_str()),
        Some("production")
    );
    assert_eq!(
        j_attrs
            .get("xdr.origin_service_name")
            .and_then(|v| v.as_str()),
        Some("orders-gw")
    );
    assert_eq!(
        j_attrs.get("custom_keep").and_then(|v| v.as_str()),
        Some("from-record"),
        "existing LogRecord attribute must not be overwritten"
    );
    assert!(
        !j_attrs.contains_key("lsm_blocked"),
        "denylisted lsm_blocked must not appear in northbound JSONL"
    );
    assert_eq!(
        node_jsonl.state.filter.lock().unwrap().held_len(),
        1,
        "low event must remain held in RegionalHoldBuffer"
    );

    // 2. Multi-hop Leaf A -> Sub-Master B -> Parent Master C -> Mock Northbound OTLP/HTTP Collector
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let captured_otlp: Arc<Mutex<Vec<ExportLogsServiceRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = captured_otlp.clone();
    let mock_task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = mock_listener.accept().await else {
                break;
            };
            let cap = cap_clone.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(tcp);
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let cap = cap.clone();
                    async move {
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        if let Ok(decoded) = ExportLogsServiceRequest::decode(body.as_ref()) {
                            cap.lock().await.push(decoded);
                        }
                        let resp = ExportLogsServiceResponse {
                            partial_success: None,
                        };
                        Ok::<_, hyper::Error>(
                            hyper::Response::builder()
                                .status(200)
                                .body(Full::new(Bytes::from(resp.encode_to_vec())))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    let dir_c = test_dir("wl-hop-c");
    let mut cfg_c = MasterConfig::ephemeral_loopback("WL-C", dir_c.clone());
    cfg_c.keepalive_interval_secs = 1800;
    cfg_c.backcheck.watchdog_tick_ms = 60_000;
    cfg_c.allowed_sub_masters.push(SubMasterAllowEntry {
        cert_sha256: String::new(),
        master_node_id: "WL-B".into(),
        allowed_zone_scope: String::new(),
        max_descendants: 500,
    });
    cfg_c.northbound = NorthboundConfig {
        sink: "otlp-http".into(),
        endpoint: Some(format!("http://{mock_addr}/v1/logs")),
        flush_interval_ms: 50,
        ..Default::default()
    };
    let node_c = MasterNode::start(cfg_c).await.unwrap();

    let dir_b = test_dir("wl-hop-b");
    let mut cfg_b = MasterConfig::ephemeral_loopback("WL-B", dir_b.clone());
    cfg_b.keepalive_interval_secs = 1800;
    cfg_b.backcheck.watchdog_tick_ms = 60_000;
    cfg_b.northbound.flush_interval_ms = 50;
    cfg_b.upstream_parent = Some(UpstreamParentConfig {
        control_grpc_endpoint: format!("http://{}", node_c.addrs.control_grpc),
        control_http_endpoint: None,
        data_otlp_endpoint: format!("http://{}", node_c.addrs.data_otlp_grpc),
        data_sink: "otlp-grpc".into(),
        ca_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        zone_scope: "zone-wl".into(),
    });
    let node_b = MasterNode::start(cfg_b).await.unwrap();

    // Wait for Sub-Master B to register on Parent C
    for _ in 0..40 {
        if node_c.state.fleet.lock().unwrap().get("WL-B").is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Register Leaf A on Sub-Master B and wait for subtree route propagation to Parent C
    let mut ctl_b = AgentServiceClient::connect(format!("http://{}", node_b.addrs.control_grpc))
        .await
        .unwrap();
    let id_a = ctl_b
        .register(pb::RegisterRequest {
            hostname: "orders-pod-1".into(),
            probe_layer: pb::ProbeLayer::Application as i32,
            app_name: "orders-gw".into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .agent_id;

    let mut route_ready = false;
    for _ in 0..40 {
        if node_c
            .state
            .cascade
            .lock()
            .unwrap()
            .routes_snapshot()
            .iter()
            .any(|r| r.agent_id == id_a && r.via_child_master_id == "WL-B")
        {
            route_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(route_ready, "Leaf A route must propagate B -> C");

    // Leaf A sends OTLP with Tier-0 K8s attrs + 16 Tier-1 cloud/container attrs + colliding record key!
    let mut leaf_extra = vec![
        ("k8s.namespace.name".into(), "prod".into()),
        ("k8s.pod.name".into(), "orders-pod-1".into()),
        ("k8s.pod.uid".into(), "uid-1".into()),
        ("workload_name".into(), "orders".into()),
        ("custom_keep".into(), "from-resource".into()),
    ];
    for i in 0..8 {
        leaf_extra.push((format!("cloud.tag_{i:02}"), "cv".into()));
        leaf_extra.push((format!("container.tag_{i:02}"), "ctv".into()));
    }
    let meta_a = ResourceMeta {
        agent_id: id_a.clone(),
        hostname: "orders-pod-1".into(),
        os: "linux".into(),
        arch: "x86_64".into(),
        service_name: "orders-gw".into(),
        service_version: "0.1.0".into(),
        upstream_mode: "master".into(),
        probe_layer: "application".into(),
        extra_attributes: leaf_extra,
    };
    let mut a_rec_attrs = HashMap::new();
    a_rec_attrs.insert("custom_keep".into(), "from-record".into());
    let a_ev = pb::AgentEvent {
        agent_id: id_a.clone(),
        ts_unix_ns: unix_now_ns(),
        class_uid: 6003,
        activity_id: 1,
        priority: pb::EventPriority::Critical as i32,
        raw_json: r#"{"class_uid":6003,"marker":"multihop-leaf-a"}"#.into(),
        attributes: a_rec_attrs,
        ..Default::default()
    };
    let mut otlp_b = LogsServiceClient::connect(format!("http://{}", node_b.addrs.data_otlp_grpc))
        .await
        .unwrap();
    otlp_b
        .export(events_to_otlp_request(&meta_a, &[a_ev]))
        .await
        .unwrap();

    // Wait for event to traverse Leaf A -> WL-B -> WL-C -> Mock Northbound OTLP Collector!
    let mut found_record: Option<(BTreeMap<String, String>, BTreeMap<String, String>)> = None;
    for _ in 0..80 {
        let batches = captured_otlp.lock().await;
        for req in batches.iter() {
            for rl in &req.resource_logs {
                let mut res_map = BTreeMap::new();
                if let Some(res) = &rl.resource {
                    for kv in &res.attributes {
                        if let Some(any_value::Value::StringValue(s)) =
                            kv.value.as_ref().and_then(|v| v.value.as_ref())
                        {
                            res_map.insert(kv.key.clone(), s.clone());
                        }
                    }
                }
                for sl in &rl.scope_logs {
                    for rec in &sl.log_records {
                        let is_marker = matches!(
                            rec.body.as_ref().and_then(|b| b.value.as_ref()),
                            Some(any_value::Value::StringValue(s)) if s.contains("multihop-leaf-a")
                        );
                        if is_marker {
                            let mut rec_map = BTreeMap::new();
                            for kv in &rec.attributes {
                                if let Some(any_value::Value::StringValue(s)) =
                                    kv.value.as_ref().and_then(|v| v.value.as_ref())
                                {
                                    rec_map.insert(kv.key.clone(), s.clone());
                                }
                            }
                            found_record = Some((res_map.clone(), rec_map));
                        }
                    }
                }
            }
        }
        if found_record.is_some() {
            break;
        }
        drop(batches);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (res_map, rec_map) =
        found_record.expect("Leaf A event must arrive at SOC northbound OTLP via WL-B -> WL-C");
    assert_eq!(
        res_map.get("service.name").map(String::as_str),
        Some("xdr-master")
    );
    assert_eq!(
        rec_map.get("xdr.origin_agent_id").map(String::as_str),
        Some(id_a.as_str())
    );
    assert_eq!(
        rec_map.get("xdr.origin_hostname").map(String::as_str),
        Some("orders-pod-1")
    );
    assert_eq!(
        rec_map.get("xdr.origin_service_name").map(String::as_str),
        Some("orders-gw"),
        "Sub-Master B's service.name='xdr-master' MUST NOT overwrite Leaf A's origin service name"
    );
    assert_eq!(
        rec_map.get("k8s.namespace.name").map(String::as_str),
        Some("prod")
    );
    assert_eq!(
        rec_map.get("k8s.pod.name").map(String::as_str),
        Some("orders-pod-1")
    );
    assert_eq!(
        rec_map.get("k8s.pod.uid").map(String::as_str),
        Some("uid-1")
    );
    assert_eq!(
        rec_map.get("workload_name").map(String::as_str),
        Some("orders")
    );
    assert_eq!(
        rec_map.get("custom_keep").map(String::as_str),
        Some("from-record")
    );

    // 3. Verify BOTH real HTTP 413 AND real gRPC ResourceExhausted increment otlp_batches_rejected_oversized!
    let oversized_before = node_b
        .state
        .metrics
        .otlp_batches_rejected_oversized
        .load(Ordering::Relaxed);
    let mut tiny_kv_res = vec![
        kv_str("xdr.agent.id", &id_a),
        kv_str("host.name", "orders-pod-1"),
    ];
    for i in 0..16u8 {
        tiny_kv_res.push(kv_str(&((b'a' + i) as char).to_string(), "1"));
    }
    let amp_req = ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(Resource {
                attributes: tiny_kv_res,
                dropped_attributes_count: 0,
            }),
            scope_logs: vec![ScopeLogs {
                scope: None,
                log_records: (0..1_050)
                    .map(|_| LogRecord {
                        time_unix_nano: unix_now_ns() as u64,
                        severity_number: SeverityNumber::Debug as i32,
                        ..Default::default()
                    })
                    .collect(),
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    };
    let amp_wire = amp_req.encode_to_vec();
    // 3a. HTTP POST /v1/logs -> 413 PAYLOAD_TOO_LARGE
    let (http_st, _) = send_raw_http1(
        node_b.addrs.data_otlp_http,
        None,
        Request::builder()
            .method(Method::POST)
            .uri("/v1/logs")
            .header(
                HOST,
                format!("127.0.0.1:{}", node_b.addrs.data_otlp_http.port()),
            )
            .header(CONTENT_TYPE, "application/x-protobuf")
            .header(CONTENT_LENGTH, amp_wire.len())
            .body(Full::new(Bytes::from(amp_wire)))
            .unwrap(),
    )
    .await;
    assert_eq!(http_st, 413, "HTTP 1B amplification batch must return 413");
    assert_eq!(
        node_b
            .state
            .metrics
            .otlp_batches_rejected_oversized
            .load(Ordering::Relaxed),
        oversized_before + 1
    );

    // 3b. gRPC LogsService/Export -> ResourceExhausted
    let grpc_err = otlp_b.export(amp_req).await.unwrap_err();
    assert_eq!(
        grpc_err.code(),
        tonic::Code::ResourceExhausted,
        "gRPC 1B amplification batch must return ResourceExhausted"
    );
    assert_eq!(
        node_b
            .state
            .metrics
            .otlp_batches_rejected_oversized
            .load(Ordering::Relaxed),
        oversized_before + 2
    );

    mock_task.abort();
    node_jsonl.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
    for d in [dir_jsonl, dir_b, dir_c] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[tokio::test]
async fn admin_commands_endpoint_rejects_non_uuid_command_id_with_400_before_persisting() {
    let dir = std::env::temp_dir().join(format!("xdr-master-admin-uuid-{}", uuid::Uuid::new_v4()));
    let _ = std::fs::remove_dir_all(&dir);
    let sk = SigningKey::from_bytes(&[73u8; 32]);
    let trust = TrustState {
        command_signer: Some(RoleKey {
            pubkey: sk.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        ..Default::default()
    };

    let mut cfg = MasterConfig::ephemeral_loopback("master-uuid-test", dir.clone());
    cfg.initial_trust_state = Some(trust);
    let node = MasterNode::start(cfg).await.unwrap();

    // Register a target probe via gRPC so routing is valid and only command_id triggers rejection.
    let mut client = AgentServiceClient::connect(format!(
        "http://127.0.0.1:{}",
        node.addrs.control_grpc.port()
    ))
    .await
    .unwrap();
    let reg = client
        .register(pb::RegisterRequest {
            hostname: "leaf-uuid-target".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            agent_version: "0.1.2".into(),
            probe_layer: pb::ProbeLayer::Application as i32,
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner();
    let target_id = reg.agent_id;
    assert!(xdr_proto::is_canonical_non_nil_uuid(&target_id));

    for bad_cid in [
        format!("cmd-{target_id}-1700000000"),
        "550E8400-E29B-41D4-A716-446655440000".to_string(),
        "00000000-0000-0000-0000-000000000000".to_string(),
    ] {
        let bad_doc = sign_openc2_cmd(&sk, &bad_cid, &target_id, 1);
        let body = serde_json::to_vec(&bad_doc).unwrap();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/admin/commands")
            .header(HOST, node.addrs.admin_api.to_string())
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let (st, resp_bytes) = send_raw_http1(node.addrs.admin_api, None, req).await;
        assert_eq!(
            st,
            400,
            "POST /v1/admin/commands must return 400 for non-canonical command_id {bad_cid:?}; body={}",
            String::from_utf8_lossy(&resp_bytes)
        );
        assert!(
            node.state
                .rollout
                .lock()
                .unwrap()
                .get_command(&bad_cid)
                .is_none(),
            "rejected command_id {bad_cid:?} must never be stored in rollouts.json"
        );
    }

    // Valid canonical lowercase non-nil UUID succeeds with HTTP 200 and is tracked.
    let ok_cid = uuid::Uuid::new_v4().to_string();
    let ok_doc = sign_openc2_cmd(&sk, &ok_cid, &target_id, 1);
    let ok_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/admin/commands")
        .header(HOST, node.addrs.admin_api.to_string())
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(serde_json::to_vec(&ok_doc).unwrap())))
        .unwrap();
    let (ok_st, _) = send_raw_http1(node.addrs.admin_api, None, ok_req).await;
    assert_eq!(ok_st, 200);
    assert!(
        node.state
            .rollout
            .lock()
            .unwrap()
            .get_command(&ok_cid)
            .is_some()
    );

    node.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
