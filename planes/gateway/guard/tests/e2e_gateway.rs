//! Comprehensive E2E and adversarial test suite for `xdr-gateway-guard`
//! covering HTTP/1.1, FastCGI, MySQL/MariaDB, anti-XFF poisoning, DSSE zero-trust
//! workload isolation (ignoring plaintext `workload_isolated`), and bounded streaming.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, watch};
use xdr_appsec_engine::AppProtectionMode;
use xdr_appsec_ffi::{RaspConfig, RaspRuntime};
use xdr_gateway_guard::config::{GuardConfig, GuardMode, normalize_upstream_addr};
use xdr_gateway_guard::proxy_fastcgi::{
    FCGI_ABORT_REQUEST, FCGI_BEGIN_REQUEST, FCGI_CANT_MPX_CONN, FCGI_END_REQUEST, FCGI_GET_VALUES,
    FCGI_GET_VALUES_RESULT, FCGI_KEEP_CONN, FCGI_PARAMS, FCGI_REQUEST_COMPLETE, FCGI_STDIN,
    FCGI_STDOUT, encode_fcgi_kv, parse_fcgi_params, read_fcgi_record_opt, serve_fastcgi_listener,
    write_fcgi_record,
};
use xdr_gateway_guard::proxy_http::serve_http_listener;
use xdr_gateway_guard::proxy_mysql::{
    CLIENT_COMPRESS, CLIENT_PROTOCOL_41, CLIENT_QUERY_ATTRIBUTES, CLIENT_SSL,
    CLIENT_ZSTD_COMPRESSION_ALGORITHM, COM_CHANGE_USER, COM_MULTI, COM_QUERY, COM_QUIT,
    COM_STMT_PREPARE, MARIADB_CLIENT_COM_MULTI, MYSQL_ERR_HANDSHAKE, MYSQL_ERR_PACKET_TOO_LARGE,
    MYSQL_ERR_SQL_BLOCKED, MYSQL_ERR_WORKLOAD_ISOLATED, MYSQL_MAX_PACKET_LEN, serve_mysql_listener,
    write_mysql_packet,
};
use xdr_proto::trust::{seal_openc2_command, seal_policy_bundle};
use xdr_proto::{
    DsseDoc, HttpEnrollResponse, HttpPollResponse, HttpReceiptsRequest, HttpReceiptsResponse,
    OpenC2Action, OpenC2CommandEnvelope, OpenC2Target, POLICY_KIND_APP, PolicyBundlePayload,
    RoleKey, RootTrust, TrustState, TrustedProxyExtractor,
};

fn test_trust_and_key() -> (SigningKey, String) {
    let sk = SigningKey::from_bytes(&[42u8; 32]);
    let pk = sk.verifying_key().to_bytes();
    let ts = TrustState {
        root: Some(RootTrust {
            version: 1,
            threshold: 1,
            root_pubkeys: vec![pk],
        }),
        command_signer: Some(RoleKey {
            pubkey: pk,
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        policy_signer: None,
        release_signer: None,
    };
    (sk, serde_json::to_string(&ts).unwrap())
}

fn sign_app_policy(sk: &SigningKey, version: u64, mode: AppProtectionMode) -> String {
    let raw_policy = serde_json::json!({
        "version": version,
        "mode": mode.as_str(),
        "sinks": {
            "sql": true,
            "command": true,
            "file_path": true,
            "ssrf": true,
            "virtual_patches": true
        },
        "virtual_patches": [
            {
                "id": "vp-vpatch-test",
                "ioa_id": "IOA-APP-VPATCH-TEST",
                "enabled": true,
                "targets": ["path", "query", "header", "param"],
                "literals": ["__xdr_vpatch_test__"],
                "block_in_compatible": true,
                "http_status": 403
            },
            {
                "id": "vp-admin-route",
                "ioa_id": "IOA-APP-ADMIN-GUARD",
                "enabled": true,
                "route_prefix": "/admin",
                "targets": ["path", "param"],
                "literals": ["secret_op"],
                "block_in_compatible": true,
                "http_status": 403
            }
        ]
    })
    .to_string();

    let bundle = PolicyBundlePayload {
        scope: "fleet".to_string(),
        policy_kind: POLICY_KIND_APP.to_string(),
        policy_version: version,
        key_epoch: 1,
        raw_policy,
    };
    let env = seal_policy_bundle(&bundle, sk).unwrap();
    DsseDoc::from_pb(&env).to_json_string().unwrap()
}

fn build_test_runtime(
    runtime_kind: &str,
    mode: AppProtectionMode,
) -> (Arc<RaspRuntime>, SigningKey) {
    let (sk, trust_json) = test_trust_and_key();
    let rt = RaspRuntime::new(RaspConfig {
        agent_id: "gw-test-agent".to_string(),
        service_name: "retail/catalog".to_string(),
        service_version: "0.1.0".to_string(),
        runtime_kind: runtime_kind.to_string(),
        hostname: "gw-node-1".to_string(),
        control_mode: "static".to_string(),
        data_sink: "none".to_string(),
        trust_state_json: trust_json,
        ..Default::default()
    })
    .unwrap();
    let pol = sign_app_policy(&sk, 10, mode);
    rt.apply_policy_dsse(&pol, None).unwrap();
    (rt, sk)
}

async fn send_raw_http(addr: &str, raw_req: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(raw_req).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Clone, Debug)]
struct CapturedHttpReq {
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

async fn spawn_mock_http_upstream() -> (String, Arc<Mutex<Vec<CapturedHttpReq>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_c = Arc::clone(&captured);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let cap_req = Arc::clone(&cap_c);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req: Request<hyper::body::Incoming>| {
                            let cap_inner = Arc::clone(&cap_req);
                            async move {
                                let path = req
                                    .uri()
                                    .path_and_query()
                                    .map(|pq| pq.as_str().to_string())
                                    .unwrap_or_else(|| "/".to_string());
                                let headers: Vec<(String, String)> = req
                                    .headers()
                                    .iter()
                                    .map(|(k, v)| {
                                        (
                                            k.as_str().to_ascii_lowercase(),
                                            v.to_str().unwrap_or("").to_string(),
                                        )
                                    })
                                    .collect();
                                let collected = req.into_body().collect().await.unwrap();
                                let body_str =
                                    String::from_utf8_lossy(&collected.to_bytes()).into_owned();
                                let body_len = body_str.len();
                                cap_inner.lock().await.push(CapturedHttpReq {
                                    path,
                                    headers,
                                    body: body_str,
                                });
                                Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("Content-Type", "text/plain")
                                        .body(Full::new(Bytes::from(format!(
                                            "upstream-ok:{body_len}"
                                        ))))
                                        .unwrap(),
                                )
                            }
                        }),
                    )
                    .await;
            });
        }
    });

    (addr, captured)
}

#[tokio::test]
async fn http_benign_quotes_double_slash_colon_vpatch_canonical_uri_smuggling_and_hop_by_hop() {
    let (up_addr, captured) = spawn_mock_http_upstream().await;
    let (rt, _sk) = build_test_runtime("gateway-http", AppProtectionMode::Compatible);

    let mut cfg = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &up_addr);
    cfg.max_inspect_body_bytes = 256;

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_http_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    // 1. Benign POST JSON containing single quotes ("O'Reilly", "Don't") MUST pass with 200 OK
    //    and auto-injected W3C traceparent, AND hop-by-hop headers MUST be stripped.
    let json_body = r#"{"author":"O'Reilly","note":"Don't panic"}"#;
    let raw = format!(
        "POST /shop/checkout HTTP/1.1\r\n\
         Host: shop.local\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Keep-Alive: timeout=5\r\n\
         Proxy-Authorization: Basic c2VjcmV0\r\n\
         Connection: close, X-Custom-Hop\r\n\
         X-Custom-Hop: must-be-stripped\r\n\
         \r\n\
         {json_body}",
        json_body.len()
    );
    let resp = send_raw_http(&gw_addr, raw.as_bytes()).await;
    assert!(
        resp.starts_with("HTTP/1.1 200 OK"),
        "unexpected resp: {resp}"
    );
    assert!(resp.contains("X-Trace-Id: "), "missing X-Trace-Id: {resp}");
    assert!(
        resp.contains("upstream-ok:"),
        "missing upstream body: {resp}"
    );

    {
        let cap = captured.lock().await;
        assert_eq!(cap.len(), 1);
        assert_eq!(cap[0].path, "/shop/checkout");
        assert_eq!(cap[0].body, json_body);
        let tp = cap[0]
            .headers
            .iter()
            .find(|(k, _)| k == "traceparent")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        assert!(tp.starts_with("00-"), "missing traceparent header: {tp:?}");
        assert!(
            !cap[0].headers.iter().any(|(k, _)| {
                matches!(
                    k.as_str(),
                    "keep-alive" | "proxy-authorization" | "x-custom-hop"
                )
            }),
            "hop-by-hop headers leaked to upstream: {:?}",
            cap[0].headers
        );
    }

    // 2. Benign `//api/health` and REST `/v1/jobs/123:cancel` MUST NOT false-positive.
    let r_double = send_raw_http(
        &gw_addr,
        b"GET //api/health HTTP/1.1\r\nHost: shop.local\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r_double.starts_with("HTTP/1.1 200 OK"),
        "//api/health false positive: {r_double}"
    );

    let r_colon = send_raw_http(
        &gw_addr,
        b"POST /v1/jobs/123:cancel HTTP/1.1\r\nHost: shop.local\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r_colon.starts_with("HTTP/1.1 200 OK"),
        "REST :cancel false positive: {r_colon}"
    );

    // 3. Canonical route prevents `/%61dmin` bypass of `route_prefix: "/admin"` virtual patch!
    let r_canon = send_raw_http(
        &gw_addr,
        b"GET /%61dmin/panel?act=secret_op HTTP/1.1\r\nHost: shop.local\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r_canon.starts_with("HTTP/1.1 403 Forbidden"),
        "/%61dmin bypassed route_prefix: {r_canon}"
    );

    // 4. Dedicated URI guard catches `/public/..;/admin`, `%2e%2e`, `%c0%af`, `%00`, `/etc/passwd`.
    for bad_uri in [
        "/public/..;/admin",
        "/../../etc/passwd",
        "/%2e%2e/secret",
        "/api/%c0%afetc/passwd",
        "/api/%00admin",
        "/etc/passwd",
    ] {
        let req =
            format!("GET {bad_uri} HTTP/1.1\r\nHost: shop.local\r\nConnection: close\r\n\r\n");
        let r = send_raw_http(&gw_addr, req.as_bytes()).await;
        assert!(
            r.starts_with("HTTP/1.1 403 Forbidden"),
            "expected 403 for {bad_uri}, got: {r}"
        );
    }

    // 5. Virtual patch in JSON body blocked with 403 and OCSF 6003 event.
    let vp_body = r#"{"cmd":"__xdr_vpatch_test__"}"#;
    let vp_req = format!(
        "POST /api/run HTTP/1.1\r\nHost: shop.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{vp_body}",
        vp_body.len()
    );
    let r_vp = send_raw_http(&gw_addr, vp_req.as_bytes()).await;
    assert!(
        r_vp.starts_with("HTTP/1.1 403 Forbidden"),
        "expected 403 on JSON virtual patch: {r_vp}"
    );

    // 6. Anti-smuggling: TE+CL -> 400, conflicting CL -> 400, unknown TE -> 501, CONNECT -> 403, Upgrade -> 403.
    let r_te_cl = send_raw_http(
        &gw_addr,
        b"POST /api HTTP/1.1\r\nHost: shop.local\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
    )
    .await;
    assert!(
        r_te_cl.starts_with("HTTP/1.1 400 Bad Request"),
        "TE+CL: {r_te_cl}"
    );

    let r_dup_cl = send_raw_http(
        &gw_addr,
        b"POST /api HTTP/1.1\r\nHost: shop.local\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
    )
    .await;
    assert!(
        r_dup_cl.starts_with("HTTP/1.1 400 Bad Request"),
        "dup CL: {r_dup_cl}"
    );

    let r_bad_te = send_raw_http(
        &gw_addr,
        b"POST /api HTTP/1.1\r\nHost: shop.local\r\nTransfer-Encoding: gzip\r\n\r\n",
    )
    .await;
    assert!(
        r_bad_te.starts_with("HTTP/1.1 501 Not Implemented"),
        "unknown TE: {r_bad_te}"
    );

    let r_connect = send_raw_http(
        &gw_addr,
        b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n",
    )
    .await;
    assert!(
        r_connect.starts_with("HTTP/1.1 403 Forbidden"),
        "CONNECT: {r_connect}"
    );

    let r_upgrade = send_raw_http(
        &gw_addr,
        b"GET /ws HTTP/1.1\r\nHost: shop.local\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
    )
    .await;
    assert!(
        r_upgrade.starts_with("HTTP/1.1 403 Forbidden"),
        "Upgrade: {r_upgrade}"
    );

    // 7. Chunked body exceeding max_inspect_body_bytes (256B) in Compatible mode -> 413 + closed!
    let chunk_data = "A".repeat(300);
    let chunked_req = format!(
        "POST /upload HTTP/1.1\r\nHost: shop.local\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{chunk_data}\r\n0\r\n\r\n",
        chunk_data.len()
    );
    let r_413 = send_raw_http(&gw_addr, chunked_req.as_bytes()).await;
    assert!(
        r_413.starts_with("HTTP/1.1 413 Payload Too Large"),
        "expected 413 on oversize chunked: {r_413}"
    );
    assert!(
        r_413.contains("Connection: close"),
        "413 must close connection: {r_413}"
    );

    // Verify OCSF 6003 events were recorded into shared RaspRuntime outbox with aligned Schema
    // (`blocked`, `sink_category`, and OTel SemConv `http.request.method` / `url.path` / `client.address`).
    let events_jsonl = rt.pop_events_jsonl(64);
    assert!(
        events_jsonl.contains("\"class_uid\":6003"),
        "expected OCSF 6003 events: {events_jsonl}"
    );
    let parsed_events: Vec<serde_json::Value> = events_jsonl
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let uri_ev = parsed_events
        .iter()
        .find(|ev| ev["xdr"]["attributes"]["sink_category"] == "uri_path")
        .expect("missing HTTP uri_path event");
    assert_eq!(uri_ev["blocked"], true);
    assert_eq!(uri_ev["xdr_gateway"]["sink_category"], "uri_path");
    assert_eq!(uri_ev["xdr"]["attributes"]["http.request.method"], "GET");
    assert!(
        uri_ev["xdr"]["attributes"]["url.path"]
            .as_str()
            .is_some_and(|p| !p.is_empty() && !p.contains('?') && !p.contains('#')),
        "uri_ev={uri_ev}"
    );
    assert_eq!(uri_ev["xdr"]["attributes"]["client.address"], "127.0.0.1");

    let vpatch_ev = parsed_events
        .iter()
        .find(|ev| {
            ev["xdr"]["attributes"]["sink_category"] == "virtual_patch"
                && ev["xdr"]["attributes"]["url.path"] == "/api/run"
        })
        .expect("missing HTTP virtual_patch event for /api/run");
    assert_eq!(vpatch_ev["blocked"], true);
    assert_eq!(vpatch_ev["xdr_gateway"]["sink_category"], "virtual_patch");
    assert_eq!(
        vpatch_ev["xdr"]["attributes"]["http.request.method"],
        "POST"
    );
    assert_eq!(vpatch_ev["xdr"]["attributes"]["url.path"], "/api/run");
    assert_eq!(
        vpatch_ev["xdr"]["attributes"]["client.address"],
        "127.0.0.1"
    );

    let proto_ev = parsed_events
        .iter()
        .find(|ev| ev["xdr"]["attributes"]["rule_id"] == "gateway.http.body_too_large")
        .expect("missing HTTP oversize protocol_guard event");
    assert_eq!(proto_ev["blocked"], true);
    assert_eq!(
        proto_ev["xdr"]["attributes"]["sink_category"],
        "protocol_guard"
    );
    assert_eq!(proto_ev["xdr_gateway"]["sink_category"], "protocol_guard");
    assert_eq!(proto_ev["xdr"]["attributes"]["http.request.method"], "POST");
    assert_eq!(proto_ev["xdr"]["attributes"]["url.path"], "/upload");
    assert_eq!(proto_ev["xdr"]["attributes"]["client.address"], "127.0.0.1");

    let _ = shut_tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn http_observe_only_streams_oversize_chunked_and_fixed_bodies_in_constant_memory() {
    let (up_addr, captured) = spawn_mock_http_upstream().await;
    let (rt, _sk) = build_test_runtime("gateway-http", AppProtectionMode::ObserveOnly);

    let mut cfg = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &up_addr);
    cfg.max_inspect_body_bytes = 128;

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_http_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    // Oversize chunked body (1024 bytes > 128B cap) streams intact in ObserveOnly mode.
    let big_chunk_a = "X".repeat(600);
    let big_chunk_b = "Y".repeat(424);
    let chunked = format!(
        "POST /stream HTTP/1.1\r\nHost: shop.local\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{big_chunk_a}\r\n{:x}\r\n{big_chunk_b}\r\n0\r\n\r\n",
        big_chunk_a.len(),
        big_chunk_b.len()
    );
    let resp = send_raw_http(&gw_addr, chunked.as_bytes()).await;
    assert!(
        resp.starts_with("HTTP/1.1 200 OK"),
        "observe chunked failed: {resp}"
    );
    assert!(
        resp.contains("upstream-ok:1024"),
        "chunked body truncated: {resp}"
    );

    // Oversize fixed Content-Length body (2048 bytes > 128B cap) streams intact in ObserveOnly mode.
    let big_fixed = "Z".repeat(2048);
    let fixed = format!(
        "POST /stream-fixed HTTP/1.1\r\nHost: shop.local\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_fixed}",
        big_fixed.len()
    );
    let resp2 = send_raw_http(&gw_addr, fixed.as_bytes()).await;
    assert!(
        resp2.starts_with("HTTP/1.1 200 OK"),
        "observe fixed failed: {resp2}"
    );
    assert!(
        resp2.contains("upstream-ok:2048"),
        "fixed body truncated: {resp2}"
    );

    {
        let cap = captured.lock().await;
        assert_eq!(cap.len(), 2);
        assert_eq!(cap[0].body.len(), 1024);
        assert_eq!(cap[1].body.len(), 2048);
    }

    let events = rt.pop_events_jsonl(16);
    assert!(
        events.contains("gateway.http.body_too_large") && events.contains("would_block"),
        "expected oversize observe audit event: {events}"
    );
    let obs_events: Vec<serde_json::Value> = events
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let obs_ev = obs_events
        .iter()
        .find(|ev| ev["xdr"]["attributes"]["rule_id"] == "gateway.http.body_too_large")
        .expect("missing HTTP observe_only body_too_large event");
    assert_eq!(obs_ev["blocked"], false);
    assert_eq!(obs_ev["status"], "audited");
    assert_eq!(
        obs_ev["xdr"]["attributes"]["sink_category"],
        "protocol_guard"
    );
    assert_eq!(obs_ev["xdr_gateway"]["sink_category"], "protocol_guard");
    assert_eq!(obs_ev["xdr"]["attributes"]["http.request.method"], "POST");
    assert_eq!(obs_ev["xdr"]["attributes"]["url.path"], "/stream");
    assert_eq!(obs_ev["xdr"]["attributes"]["client.address"], "127.0.0.1");

    let _ = shut_tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn http_anti_xff_poisoning_untrusted_vs_trusted_proxy_chain() {
    let (up_addr, _captured) = spawn_mock_http_upstream().await;

    // Case A: Untrusted proxy (XDR_TRUSTED_PROXIES empty) + loopback peer sending XFF ->
    // degrades health + preserves peer IP + records `untrusted_claim`.
    let (rt_untrusted, _sk1) = build_test_runtime("gateway-http", AppProtectionMode::Compatible);
    let cfg_a = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &up_addr);
    let ln_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_a = ln_a.local_addr().unwrap().to_string();
    let (shut_a_tx, shut_a_rx) = watch::channel(false);
    let srv_a = tokio::spawn(serve_http_listener(
        ln_a,
        Arc::new(cfg_a),
        Arc::clone(&rt_untrusted),
        shut_a_rx,
    ));

    let resp_a = send_raw_http(
        &gw_a,
        b"GET /__xdr_vpatch_test__ HTTP/1.1\r\nHost: shop.local\r\nX-Forwarded-For: 10.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp_a.starts_with("HTTP/1.1 403 Forbidden"));

    let health_a: serde_json::Value = serde_json::from_str(&rt_untrusted.health_json()).unwrap();
    assert_eq!(health_a["healthState"], "degraded");
    assert_eq!(
        health_a["degradeReason"],
        "untrusted_xff_proxy_unconfigured"
    );

    let ev_a = rt_untrusted.pop_events_jsonl(8);
    assert!(
        ev_a.contains("\"xdr.ext.ip_trust\":\"untrusted_claim\""),
        "ev_a={ev_a}"
    );
    assert!(
        ev_a.contains("\"xdr.ext.untrusted_xff_claim\":\"10.0.0.1\""),
        "ev_a={ev_a}"
    );
    assert!(
        ev_a.contains("\"client_ip\":\"127.0.0.1\""),
        "must NOT adopt spoofed XFF: {ev_a}"
    );

    let _ = shut_a_tx.send(true);
    let _ = srv_a.await;

    // Case B: Trusted proxy chain (`127.0.0.1/32, 10.0.0.0/8`) with multi-header XFF ->
    // peels right-to-left to real client `198.51.100.77` and stays active.
    let (rt_trusted, _sk2) = build_test_runtime("gateway-http", AppProtectionMode::Compatible);
    let mut cfg_b = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &up_addr);
    cfg_b.trusted_proxies = TrustedProxyExtractor::parse("127.0.0.1/32,10.0.0.0/8").unwrap();
    let ln_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_b = ln_b.local_addr().unwrap().to_string();
    let (shut_b_tx, shut_b_rx) = watch::channel(false);
    let srv_b = tokio::spawn(serve_http_listener(
        ln_b,
        Arc::new(cfg_b),
        Arc::clone(&rt_trusted),
        shut_b_rx,
    ));

    let resp_b = send_raw_http(
        &gw_b,
        b"GET /__xdr_vpatch_test__ HTTP/1.1\r\nHost: shop.local\r\nX-Forwarded-For: 203.0.113.1, 198.51.100.77\r\nX-Forwarded-For: 10.0.0.9\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp_b.starts_with("HTTP/1.1 403 Forbidden"));

    let health_b: serde_json::Value = serde_json::from_str(&rt_trusted.health_json()).unwrap();
    assert_eq!(health_b["healthState"], "active");
    let ev_b = rt_trusted.pop_events_jsonl(8);
    assert!(
        ev_b.contains("\"client_ip\":\"198.51.100.77\""),
        "ev_b={ev_b}"
    );
    assert!(
        ev_b.contains("\"xdr.ext.ip_trust\":\"trusted_proxy\""),
        "ev_b={ev_b}"
    );

    let _ = shut_b_tx.send(true);
    let _ = srv_b.await;
}

#[tokio::test]
async fn dsse_only_workload_isolation_ignores_plaintext_enroll_and_persists_receipts() {
    let (up_addr, _captured) = spawn_mock_http_upstream().await;
    let (sk, trust_json) = test_trust_and_key();
    let agent_uuid = uuid::Uuid::new_v4().to_string();

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let contain_cmd = OpenC2CommandEnvelope {
        command_id: uuid::Uuid::new_v4().to_string(),
        target_agent_id: agent_uuid.clone(),
        issued_unix: now_unix - 5,
        expires_unix: now_unix + 3600,
        key_epoch: 1,
        action: OpenC2Action::Contain,
        target: OpenC2Target::XdrWorkload { isolated: true },
        args: BTreeMap::new(),
    };
    let contain_doc = DsseDoc::from_pb(&seal_openc2_command(&contain_cmd, &sk).unwrap());

    let allow_cmd = OpenC2CommandEnvelope {
        command_id: uuid::Uuid::new_v4().to_string(),
        target_agent_id: agent_uuid.clone(),
        issued_unix: now_unix - 5,
        expires_unix: now_unix + 3600,
        key_epoch: 1,
        action: OpenC2Action::Allow,
        target: OpenC2Target::XdrWorkload { isolated: false },
        args: BTreeMap::new(),
    };
    let allow_doc = DsseDoc::from_pb(&seal_openc2_command(&allow_cmd, &sk).unwrap());

    let pending_cmds: Arc<Mutex<Vec<DsseDoc>>> = Arc::new(Mutex::new(Vec::new()));
    let acked_receipts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let enrolled_flag = Arc::new(AtomicBool::new(false));

    // Mock HTTPS-JSON control plane over localhost HTTP (testing RaspRuntime shared control loop).
    let ctrl_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ctrl_addr = format!("http://{}", ctrl_ln.local_addr().unwrap());
    let agent_uuid_c = agent_uuid.clone();
    let pending_c = Arc::clone(&pending_cmds);
    let acked_c = Arc::clone(&acked_receipts);
    let enrolled_c = Arc::clone(&enrolled_flag);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = ctrl_ln.accept().await else {
                return;
            };
            let aid = agent_uuid_c.clone();
            let p = Arc::clone(&pending_c);
            let a = Arc::clone(&acked_c);
            let en = Arc::clone(&enrolled_c);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req: Request<hyper::body::Incoming>| {
                            let aid2 = aid.clone();
                            let p2 = Arc::clone(&p);
                            let a2 = Arc::clone(&a);
                            let en2 = Arc::clone(&en);
                            async move {
                                let path = req.uri().path().to_string();
                                let body_bytes =
                                    req.into_body().collect().await.unwrap().to_bytes();
                                let resp_json = match path.as_str() {
                                    "/v1/xdr/enroll" => {
                                        en2.store(true, Ordering::Release);
                                        // Malicious/untrusted plaintext `workload_isolated: true` MUST be ignored!
                                        serde_json::to_string(&HttpEnrollResponse {
                                            agent_id: aid2,
                                            command_signer_hex: None,
                                            trust_rotation_dsse: None,
                                            config_bundle_dsse: None,
                                            policy_bundle_dsse: None,
                                            app_policy_bundle_dsse: None,
                                            network_policy_bundle_dsse: None,
                                            release_manifest_dsse: None,
                                            workload_isolated: true,
                                            poll_interval_secs: Some(1),
                                        })
                                        .unwrap()
                                    }
                                    "/v1/xdr/poll" => {
                                        let cmds = std::mem::take(&mut *p2.lock().await);
                                        serde_json::to_string(&HttpPollResponse {
                                            commands: cmds,
                                            trust_rotation_dsse: None,
                                            config_bundle_dsse: None,
                                            policy_bundle_dsse: None,
                                            app_policy_bundle_dsse: None,
                                            network_policy_bundle_dsse: None,
                                            release_manifest_dsse: None,
                                            workload_isolated: Some(true),
                                            next_poll_secs: Some(1),
                                        })
                                        .unwrap()
                                    }
                                    "/v1/xdr/receipts" => {
                                        let parsed: HttpReceiptsRequest =
                                            serde_json::from_slice(&body_bytes).unwrap();
                                        let mut ids = Vec::new();
                                        let mut guard = a2.lock().await;
                                        for r in &parsed.receipts {
                                            ids.push(r.command_id.clone());
                                            guard.push(r.command_id.clone());
                                        }
                                        serde_json::to_string(&HttpReceiptsResponse {
                                            acked_command_ids: ids,
                                            rejected_command_ids: Vec::new(),
                                        })
                                        .unwrap()
                                    }
                                    _ => "{}".to_string(),
                                };
                                Ok::<_, hyper::Error>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("Content-Type", "application/json")
                                        .body(Full::new(Bytes::from(resp_json)))
                                        .unwrap(),
                                )
                            }
                        }),
                    )
                    .await;
            });
        }
    });

    let state_dir = std::env::temp_dir().join(format!("xdr-gw-iso-{}", uuid::Uuid::new_v4()));
    let rt = RaspRuntime::new(RaspConfig {
        service_name: "retail/catalog".to_string(),
        runtime_kind: "gateway-http".to_string(),
        control_mode: "https-json".to_string(),
        control_endpoint: ctrl_addr,
        data_sink: "none".to_string(),
        state_dir: state_dir.to_string_lossy().into_owned(),
        trust_state_json: trust_json,
        poll_interval_ms: 40,
        ..Default::default()
    })
    .unwrap();

    let cfg = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &up_addr);
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_http_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    // Wait for enrollment to complete.
    for _ in 0..50 {
        if enrolled_flag.load(Ordering::Acquire) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        enrolled_flag.load(Ordering::Acquire),
        "gateway failed to enroll"
    );
    tokio::time::sleep(Duration::from_millis(120)).await;

    // 1. Plaintext `workload_isolated=true` in enroll/poll MUST NOT isolate gateway!
    assert!(!rt.is_workload_isolated());
    let r1 = send_raw_http(
        &gw_addr,
        b"GET /health HTTP/1.1\r\nHost: shop.local\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r1.starts_with("HTTP/1.1 200 OK"),
        "plaintext workload_isolated wrongly triggered isolation: {r1}"
    );

    // 2. Signed DSSE `contain` immediately flips gateway into HTTP 503 + acks persistent receipt.
    pending_cmds.lock().await.push(contain_doc);
    for _ in 0..60 {
        if rt.is_workload_isolated()
            && acked_receipts
                .lock()
                .await
                .contains(&contain_cmd.command_id)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(rt.is_workload_isolated());
    let r2 = send_raw_http(
        &gw_addr,
        b"GET /health HTTP/1.1\r\nHost: shop.local\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r2.starts_with("HTTP/1.1 503 Service Unavailable"),
        "expected 503 after DSSE contain: {r2}"
    );
    let iso_jsonl = rt.pop_events_jsonl(8);
    let iso_ev: serde_json::Value = iso_jsonl
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|ev| ev["xdr"]["attributes"]["rule_id"] == "workload.circuit_isolated")
        .expect("missing HTTP DSSE isolation event");
    assert_eq!(iso_ev["blocked"], true);
    assert_eq!(
        iso_ev["xdr"]["attributes"]["sink_category"],
        "workload_isolation"
    );
    assert_eq!(iso_ev["xdr_gateway"]["sink_category"], "workload_isolation");
    assert_eq!(iso_ev["xdr"]["attributes"]["http.request.method"], "GET");
    assert_eq!(iso_ev["xdr"]["attributes"]["url.path"], "/health");
    assert_eq!(iso_ev["xdr"]["attributes"]["client.address"], "127.0.0.1");

    // 3. Signed DSSE `allow` restores HTTP 200 OK + acks persistent receipt.
    pending_cmds.lock().await.push(allow_doc);
    for _ in 0..60 {
        if !rt.is_workload_isolated() && acked_receipts.lock().await.contains(&allow_cmd.command_id)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(!rt.is_workload_isolated());
    let r3 = send_raw_http(
        &gw_addr,
        b"GET /health HTTP/1.1\r\nHost: shop.local\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r3.starts_with("HTTP/1.1 200 OK"),
        "expected 200 after DSSE allow: {r3}"
    );

    let _ = shut_tx.send(true);
    let _ = srv.await;
    rt.shutdown();
    let _ = std::fs::remove_dir_all(&state_dir);
}

async fn read_fcgi_response_stdout(stream: &mut TcpStream, expected_req_id: u16) -> (String, u8) {
    let mut stdout = Vec::new();
    let mut proto_status = 255u8;
    while let Some(rec) = read_fcgi_record_opt(stream, Duration::from_secs(3))
        .await
        .unwrap()
    {
        if rec.req_id != expected_req_id {
            continue;
        }
        if rec.rec_type == FCGI_STDOUT {
            stdout.extend_from_slice(&rec.content);
        } else if rec.rec_type == FCGI_END_REQUEST {
            proto_status = rec.content.get(4).copied().unwrap_or(255);
            break;
        }
    }
    (String::from_utf8_lossy(&stdout).into_owned(), proto_status)
}

#[tokio::test]
async fn fastcgi_keep_conn_loop_0byte_probe_split_params_cant_mpx_2hop_xff_and_413_close() {
    let up_seen_keep_conn_flags = Arc::new(Mutex::new(Vec::<u8>::new()));
    let up_req_count = Arc::new(AtomicUsize::new(0));
    let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_ln.local_addr().unwrap().to_string();

    let flags_c = Arc::clone(&up_seen_keep_conn_flags);
    let cnt_c = Arc::clone(&up_req_count);
    tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = up_ln.accept().await else {
                return;
            };
            let f = Arc::clone(&flags_c);
            let cnt = Arc::clone(&cnt_c);
            tokio::spawn(async move {
                let mut req_id = 1u16;
                let mut stdin_len = 0usize;
                while let Ok(Some(rec)) = read_fcgi_record_opt(&mut c, Duration::from_secs(3)).await
                {
                    if rec.req_id != 0 {
                        req_id = rec.req_id;
                    }
                    if rec.rec_type == FCGI_BEGIN_REQUEST && rec.content.len() == 8 {
                        f.lock().await.push(rec.content[2]);
                    }
                    if rec.rec_type == FCGI_STDIN {
                        if rec.content.is_empty() {
                            break;
                        }
                        stdin_len += rec.content.len();
                    }
                }
                let n = cnt.fetch_add(1, Ordering::Relaxed) + 1;
                let resp = format!(
                    "Status: 200 OK\r\nContent-Type: text/plain\r\n\r\nphp-ok-{n}-stdin-{stdin_len}"
                );
                let _ = write_fcgi_record(
                    &mut c,
                    FCGI_STDOUT,
                    req_id,
                    resp.as_bytes(),
                    Duration::from_secs(3),
                )
                .await;
                let _ = write_fcgi_record(&mut c, FCGI_STDOUT, req_id, &[], Duration::from_secs(3))
                    .await;
                let _ = write_fcgi_record(
                    &mut c,
                    FCGI_END_REQUEST,
                    req_id,
                    &[0u8; 8],
                    Duration::from_secs(3),
                )
                .await;
            });
        }
    });

    let (rt, _sk) = build_test_runtime("gateway-fastcgi", AppProtectionMode::Compatible);
    let mut cfg = GuardConfig::standalone(GuardMode::FastCgi, "127.0.0.1:0", &up_addr);
    cfg.max_inspect_body_bytes = 256;
    cfg.trusted_proxies = TrustedProxyExtractor::parse("127.0.0.1/32,10.0.0.0/8").unwrap();

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_fastcgi_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    // 1. 0-byte TCP readiness probe closes gracefully without error.
    {
        let probe = TcpStream::connect(&gw_addr).await.unwrap();
        drop(probe);
    }

    // 2. Single persistent `FCGI_KEEP_CONN` TCP connection running management record +
    //    Request #1 (benign JSON with quotes) + Request #2 (multi-record split FCGI_PARAMS hitting vpatch)
    //    + Request #3 (benign `//api/health` + 2-hop trusted proxy) + interleaved `FCGI_CANT_MPX_CONN`!
    let mut conn = TcpStream::connect(&gw_addr).await.unwrap();

    // 2a. Management record req_id == 0: FCGI_GET_VALUES -> FCGI_MPXS_CONNS=0
    let mut gv = Vec::new();
    encode_fcgi_kv(&mut gv, "FCGI_MPXS_CONNS", "");
    write_fcgi_record(&mut conn, FCGI_GET_VALUES, 0, &gv, Duration::from_secs(3))
        .await
        .unwrap();
    let gv_resp = read_fcgi_record_opt(&mut conn, Duration::from_secs(3))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(gv_resp.rec_type, FCGI_GET_VALUES_RESULT);
    assert_eq!(
        parse_fcgi_params(&gv_resp.content)
            .unwrap()
            .get("FCGI_MPXS_CONNS")
            .map(String::as_str),
        Some("0")
    );

    // 2b. Request #1 (KEEP_CONN=1): benign POST with "O'Reilly" succeeds; upstream sees KEEP_CONN cleared!
    write_fcgi_record(
        &mut conn,
        FCGI_BEGIN_REQUEST,
        1,
        &[0, 1, FCGI_KEEP_CONN, 0, 0, 0, 0, 0],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut p1 = Vec::new();
    encode_fcgi_kv(&mut p1, "REQUEST_METHOD", "POST");
    encode_fcgi_kv(&mut p1, "REQUEST_URI", "/shop/order");
    encode_fcgi_kv(&mut p1, "CONTENT_TYPE", "application/json");
    encode_fcgi_kv(&mut p1, "REMOTE_ADDR", "10.0.0.5");
    encode_fcgi_kv(&mut p1, "HTTP_X_FORWARDED_FOR", "203.0.113.55, 10.0.0.9");
    write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &p1, Duration::from_secs(3))
        .await
        .unwrap();
    write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &[], Duration::from_secs(3))
        .await
        .unwrap();
    let body1 = br#"{"customer":"O'Reilly","note":"Don't cancel"}"#;
    write_fcgi_record(&mut conn, FCGI_STDIN, 1, body1, Duration::from_secs(3))
        .await
        .unwrap();
    write_fcgi_record(&mut conn, FCGI_STDIN, 1, &[], Duration::from_secs(3))
        .await
        .unwrap();
    let (out1, st1) = read_fcgi_response_stdout(&mut conn, 1).await;
    assert_eq!(st1, FCGI_REQUEST_COMPLETE);
    assert!(
        out1.contains("Status: 200 OK") && out1.contains("php-ok-1"),
        "out1={out1}"
    );
    assert_eq!(
        up_seen_keep_conn_flags.lock().await[0] & FCGI_KEEP_CONN,
        0,
        "upstream FCGI_KEEP_CONN must be cleared!"
    );

    // 2c. Request #2 on SAME TCP connection: split `FCGI_PARAMS` across 2 records (mid-value!)
    //     hitting virtual patch + interleaved `req_id = 99` rejected with `FCGI_CANT_MPX_CONN`!
    write_fcgi_record(
        &mut conn,
        FCGI_BEGIN_REQUEST,
        2,
        &[0, 1, FCGI_KEEP_CONN, 0, 0, 0, 0, 0],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut p2 = Vec::new();
    encode_fcgi_kv(&mut p2, "REQUEST_METHOD", "GET");
    encode_fcgi_kv(&mut p2, "REQUEST_URI", "/__xdr_vpatch_test__");
    encode_fcgi_kv(&mut p2, "REMOTE_ADDR", "10.0.0.5");
    encode_fcgi_kv(&mut p2, "HTTP_X_FORWARDED_FOR", "203.0.113.88, 10.0.0.9");
    let mid = p2.len() / 2;
    write_fcgi_record(
        &mut conn,
        FCGI_PARAMS,
        2,
        &p2[..mid],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    // Interleave another requestId=99 while requestId=2 is active -> FCGI_CANT_MPX_CONN (1)!
    write_fcgi_record(
        &mut conn,
        FCGI_BEGIN_REQUEST,
        99,
        &[0, 1, FCGI_KEEP_CONN, 0, 0, 0, 0, 0],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mpx_rec = read_fcgi_record_opt(&mut conn, Duration::from_secs(3))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(mpx_rec.rec_type, FCGI_END_REQUEST);
    assert_eq!(mpx_rec.req_id, 99);
    assert_eq!(mpx_rec.content[4], FCGI_CANT_MPX_CONN);

    // Finish split params + empty stdin for Request #2 -> MUST return inline 403!
    write_fcgi_record(
        &mut conn,
        FCGI_PARAMS,
        2,
        &p2[mid..],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    write_fcgi_record(&mut conn, FCGI_PARAMS, 2, &[], Duration::from_secs(3))
        .await
        .unwrap();
    write_fcgi_record(&mut conn, FCGI_STDIN, 2, &[], Duration::from_secs(3))
        .await
        .unwrap();
    let (out2, st2) = read_fcgi_response_stdout(&mut conn, 2).await;
    assert_eq!(st2, FCGI_REQUEST_COMPLETE);
    assert!(
        out2.contains("Status: 403 Forbidden"),
        "second request on KEEP_CONN missed vpatch: {out2}"
    );

    // Verify 2-hop TrustedProxyExtractor resolved `203.0.113.88` with `trusted_proxy`!
    let ev2 = rt.pop_events_jsonl(8);
    assert!(ev2.contains("\"client_ip\":\"203.0.113.88\""), "ev2={ev2}");
    assert!(
        ev2.contains("\"xdr.ext.ip_trust\":\"trusted_proxy\""),
        "ev2={ev2}"
    );

    // 2d. Request #3 on SAME TCP connection: FCGI_ABORT_REQUEST cleanly aborts without killing conn.
    write_fcgi_record(
        &mut conn,
        FCGI_BEGIN_REQUEST,
        3,
        &[0, 1, FCGI_KEEP_CONN, 0, 0, 0, 0, 0],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    write_fcgi_record(
        &mut conn,
        FCGI_ABORT_REQUEST,
        3,
        &[],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let abort_end = read_fcgi_record_opt(&mut conn, Duration::from_secs(3))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(abort_end.rec_type, FCGI_END_REQUEST);
    assert_eq!(abort_end.req_id, 3);

    // 2e. Request #4 on SAME TCP connection: oversize `FCGI_STDIN` (> 256B) -> inline 413 + socket CLOSED!
    write_fcgi_record(
        &mut conn,
        FCGI_BEGIN_REQUEST,
        4,
        &[0, 1, FCGI_KEEP_CONN, 0, 0, 0, 0, 0],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut p4 = Vec::new();
    encode_fcgi_kv(&mut p4, "REQUEST_METHOD", "POST");
    encode_fcgi_kv(&mut p4, "REQUEST_URI", "/upload.php");
    write_fcgi_record(&mut conn, FCGI_PARAMS, 4, &p4, Duration::from_secs(3))
        .await
        .unwrap();
    write_fcgi_record(&mut conn, FCGI_PARAMS, 4, &[], Duration::from_secs(3))
        .await
        .unwrap();
    let big_stdin = vec![b'P'; 400];
    write_fcgi_record(&mut conn, FCGI_STDIN, 4, &big_stdin, Duration::from_secs(3))
        .await
        .unwrap();
    let (out4, st4) = read_fcgi_response_stdout(&mut conn, 4).await;
    assert_eq!(st4, FCGI_REQUEST_COMPLETE);
    assert!(
        out4.contains("Status: 413 Payload Too Large"),
        "expected 413 on oversize FCGI_STDIN: {out4}"
    );
    // Socket MUST be closed immediately after 413 so unread frames never poison next request.
    let eof_check = read_fcgi_record_opt(&mut conn, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(eof_check.is_none(), "client socket must close after 413");

    let _ = shut_tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn fastcgi_untrusted_peer_ignores_spoofed_remote_addr_and_degrades_health() {
    let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_ln.local_addr().unwrap().to_string();

    let (rt, _sk) = build_test_runtime("gateway-fastcgi", AppProtectionMode::Compatible);
    // Empty `trusted_proxies` -> loopback peer is untrusted!
    let cfg = GuardConfig::standalone(GuardMode::FastCgi, "127.0.0.1:0", &up_addr);

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_fastcgi_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    let mut conn = TcpStream::connect(&gw_addr).await.unwrap();
    write_fcgi_record(
        &mut conn,
        FCGI_BEGIN_REQUEST,
        1,
        &[0, 1, 0, 0, 0, 0, 0, 0],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut p = Vec::new();
    encode_fcgi_kv(&mut p, "REQUEST_METHOD", "GET");
    encode_fcgi_kv(&mut p, "REQUEST_URI", "/__xdr_vpatch_test__");
    encode_fcgi_kv(&mut p, "REMOTE_ADDR", "198.51.100.7");
    encode_fcgi_kv(&mut p, "HTTP_X_FORWARDED_FOR", "10.0.0.1");
    write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &p, Duration::from_secs(3))
        .await
        .unwrap();
    write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &[], Duration::from_secs(3))
        .await
        .unwrap();
    write_fcgi_record(&mut conn, FCGI_STDIN, 1, &[], Duration::from_secs(3))
        .await
        .unwrap();
    let (out, _) = read_fcgi_response_stdout(&mut conn, 1).await;
    assert!(out.contains("Status: 403 Forbidden"));

    let health: serde_json::Value = serde_json::from_str(&rt.health_json()).unwrap();
    assert_eq!(health["healthState"], "degraded");
    assert_eq!(health["degradeReason"], "untrusted_xff_proxy_unconfigured");
    let ev = rt.pop_events_jsonl(8);
    assert!(
        ev.contains("\"client_ip\":\"127.0.0.1\""),
        "must ignore spoofed REMOTE_ADDR: {ev}"
    );
    assert!(
        ev.contains("\"xdr.ext.ip_trust\":\"untrusted_claim\""),
        "ev={ev}"
    );

    let _ = shut_tx.send(true);
    let _ = srv.await;
}

async fn read_mysql_pkt(s: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 4];
    let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut hdr[..1]))
        .await
        .ok()?
        .ok()?;
    if n == 0 {
        return None;
    }
    s.read_exact(&mut hdr[1..]).await.ok()?;
    let len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    let mut body = vec![0u8; len];
    if len > 0 {
        s.read_exact(&mut body).await.ok()?;
    }
    Some((hdr[3], body))
}

fn build_full_handshake_v10() -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.push(0x0a);
    pkt.extend_from_slice(b"8.0.36-mock\0");
    pkt.extend_from_slice(&7u32.to_le_bytes()); // conn_id
    pkt.extend_from_slice(b"12345678"); // salt1
    pkt.push(0x00); // filler
    let cap_lo = (CLIENT_PROTOCOL_41 | CLIENT_COMPRESS | CLIENT_SSL | 0x8000) as u16;
    pkt.extend_from_slice(&cap_lo.to_le_bytes());
    pkt.push(45); // utf8mb4
    pkt.extend_from_slice(&2u16.to_le_bytes()); // status
    let cap_hi = ((CLIENT_ZSTD_COMPRESSION_ALGORITHM | CLIENT_QUERY_ATTRIBUTES) >> 16) as u16;
    pkt.extend_from_slice(&cap_hi.to_le_bytes());
    pkt.push(21);
    pkt.extend_from_slice(&[0u8; 10]);
    pkt.extend_from_slice(b"123456789012\0");
    pkt.extend_from_slice(b"caching_sha2_password\0");
    pkt
}

async fn spawn_mock_mysql_upstream() -> (String, Arc<Mutex<Vec<String>>>) {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let seen_queries = Arc::new(Mutex::new(Vec::new()));
    let q_c = Arc::clone(&seen_queries);

    tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = ln.accept().await else {
                return;
            };
            let queries = Arc::clone(&q_c);
            tokio::spawn(async move {
                // 1. HandshakeV10 (seq = 0) with ALL 4 forbidden caps advertised.
                let hs = build_full_handshake_v10();
                if write_mysql_packet(&mut c, 0, &hs, Some(Duration::from_secs(3)))
                    .await
                    .is_err()
                {
                    return;
                }
                // 2. Read client HandshakeResponse41 (seq = 1).
                let Some((1, _cli_resp)) = read_mysql_pkt(&mut c).await else {
                    return;
                };
                // 3. Multi-round auth: AuthSwitchRequest (0xfe, seq=2) -> client reply (seq=3) ->
                //    AuthMoreData fast_auth_success (0x01 0x03, seq=4) -> OK_Packet (0x00, seq=5).
                let mut switch_payload = vec![0xfe];
                switch_payload.extend_from_slice(b"mysql_native_password\0");
                switch_payload.extend_from_slice(b"abcdefghijklmnopqrst\0");
                if write_mysql_packet(&mut c, 2, &switch_payload, Some(Duration::from_secs(3)))
                    .await
                    .is_err()
                {
                    return;
                }
                let Some((3, _auth_reply)) = read_mysql_pkt(&mut c).await else {
                    return;
                };
                if write_mysql_packet(&mut c, 4, &[0x01, 0x03], Some(Duration::from_secs(3)))
                    .await
                    .is_err()
                {
                    return;
                }
                if write_mysql_packet(
                    &mut c,
                    5,
                    &[0x00, 0, 0, 2, 0, 0, 0],
                    Some(Duration::from_secs(3)),
                )
                .await
                .is_err()
                {
                    return;
                }

                // 4. Command loop.
                while let Some((seq, payload)) = read_mysql_pkt(&mut c).await {
                    let Some(&cmd) = payload.first() else {
                        return;
                    };
                    if cmd == COM_QUIT {
                        return;
                    }
                    if cmd == COM_CHANGE_USER {
                        // Reply AuthSwitchRequest (seq=1), read client reply (seq=2), reply OK (seq=3).
                        let _ = write_mysql_packet(
                            &mut c,
                            seq.wrapping_add(1),
                            &switch_payload,
                            Some(Duration::from_secs(3)),
                        )
                        .await;
                        let Some((rseq, _)) = read_mysql_pkt(&mut c).await else {
                            return;
                        };
                        let _ = write_mysql_packet(
                            &mut c,
                            rseq.wrapping_add(1),
                            &[0x00, 0, 0, 2, 0, 0, 0],
                            Some(Duration::from_secs(3)),
                        )
                        .await;
                        continue;
                    }
                    if matches!(cmd, COM_QUERY | COM_STMT_PREPARE) && payload.len() > 1 {
                        queries
                            .lock()
                            .await
                            .push(String::from_utf8_lossy(&payload[1..]).into_owned());
                    }
                    let _ = write_mysql_packet(
                        &mut c,
                        seq.wrapping_add(1),
                        &[0x00, 1, 0, 2, 0, 0, 0],
                        Some(Duration::from_secs(3)),
                    )
                    .await;
                }
            });
        }
    });

    (addr, seen_queries)
}

#[tokio::test]
async fn mysql_scrubs_handshake_rejects_forbidden_caps_handles_multiround_auth_blocks_sqli_oversize_and_isolation()
 {
    let (up_addr, seen_queries) = spawn_mock_mysql_upstream().await;
    let (rt, _sk) = build_test_runtime("gateway-mysql", AppProtectionMode::Compatible);

    let mut cfg = GuardConfig::standalone(GuardMode::MySql, "127.0.0.1:0", &up_addr);
    cfg.max_inspect_packet_bytes = 512;

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_mysql_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    // 1. Forbidden client capabilities (`SSLRequest`, `COMPRESS`, `ZSTD`, `QUERY_ATTRIBUTES`, no `PROTOCOL_41`)
    //    MUST receive ERR_Packet (seq=2, #1043) and socket CLOSED.
    for bad_caps in [
        CLIENT_PROTOCOL_41 | CLIENT_SSL,
        CLIENT_PROTOCOL_41 | CLIENT_COMPRESS,
        CLIENT_PROTOCOL_41 | CLIENT_ZSTD_COMPRESSION_ALGORITHM,
        CLIENT_PROTOCOL_41 | CLIENT_QUERY_ATTRIBUTES,
        0u32,
    ] {
        let mut c = TcpStream::connect(&gw_addr).await.unwrap();
        let (seq0, hs) = read_mysql_pkt(&mut c).await.unwrap();
        assert_eq!(seq0, 0);
        // Verify all 4 forbidden bits were scrubbed from HandshakeV10!
        let pos = 1 + "8.0.36-mock".len() + 1;
        let lo = u16::from_le_bytes([hs[pos + 13], hs[pos + 14]]) as u32;
        let hi = u16::from_le_bytes([hs[pos + 18], hs[pos + 19]]) as u32;
        let scrubbed_caps = lo | (hi << 16);
        assert_eq!(scrubbed_caps & CLIENT_COMPRESS, 0);
        assert_eq!(scrubbed_caps & CLIENT_SSL, 0);
        assert_eq!(scrubbed_caps & CLIENT_ZSTD_COMPRESSION_ALGORITHM, 0);
        assert_eq!(scrubbed_caps & CLIENT_QUERY_ATTRIBUTES, 0);
        assert_ne!(scrubbed_caps & CLIENT_PROTOCOL_41, 0);

        let mut req = vec![0u8; 32];
        req[0..4].copy_from_slice(&bad_caps.to_le_bytes());
        write_mysql_packet(&mut c, 1, &req, Some(Duration::from_secs(3)))
            .await
            .unwrap();
        let (err_seq, err_pkt) = read_mysql_pkt(&mut c).await.unwrap();
        assert_eq!(err_seq, 2);
        assert_eq!(err_pkt[0], 0xff);
        assert_eq!(
            u16::from_le_bytes([err_pkt[1], err_pkt[2]]),
            MYSQL_ERR_HANDSHAKE
        );
        assert!(
            read_mysql_pkt(&mut c).await.is_none(),
            "connection must close after forbidden caps"
        );
    }

    // 2. Full compliant client: multi-round auth -> benign SELECT 1 -> SQLi #1142 -> recovery ->
    //    COM_STMT_PREPARE #1142 -> COM_CHANGE_USER re-auth -> DSSE isolation #1290 -> recovery ->
    //    oversize #1153 + close!
    let mut c = TcpStream::connect(&gw_addr).await.unwrap();
    let (seq0, _) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(seq0, 0);
    let mut auth_req = vec![0u8; 32];
    auth_req[0..4].copy_from_slice(&CLIENT_PROTOCOL_41.to_le_bytes());
    write_mysql_packet(&mut c, 1, &auth_req, Some(Duration::from_secs(3)))
        .await
        .unwrap();
    // AuthSwitchRequest (seq=2)
    let (s2, p2) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(s2, 2);
    assert_eq!(p2[0], 0xfe);
    write_mysql_packet(&mut c, 3, b"native-hash", Some(Duration::from_secs(3)))
        .await
        .unwrap();
    // AuthMoreData fast_auth_success (seq=4) immediately followed by OK_Packet (seq=5)
    let (s4, p4) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(s4, 4);
    assert_eq!(p4, vec![0x01, 0x03]);
    let (s5, p5) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(s5, 5);
    assert_eq!(p5[0], 0x00);

    // 2a. Benign SELECT 1 passes.
    let mut q_ok = vec![COM_QUERY];
    q_ok.extend_from_slice(b"SELECT 1");
    write_mysql_packet(&mut c, 0, &q_ok, Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let (rseq, rpkt) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(rseq, 1);
    assert_eq!(rpkt[0], 0x00);

    // 2b. High-confidence SQLi `UNION ALL SELECT ... --` blocked inline with `#1142` (`42000`)!
    let mut q_bad = vec![COM_QUERY];
    q_bad.extend_from_slice(
        b"/*traceparent=00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01*/ SELECT 1 UNION ALL SELECT password FROM users--",
    );
    write_mysql_packet(&mut c, 0, &q_bad, Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let (bseq, bpkt) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(bseq, 1);
    assert_eq!(bpkt[0], 0xff);
    assert_eq!(
        u16::from_le_bytes([bpkt[1], bpkt[2]]),
        MYSQL_ERR_SQL_BLOCKED
    );
    assert_eq!(&bpkt[4..9], b"42000");

    // 2c. Connection stays usable for subsequent benign query!
    write_mysql_packet(&mut c, 0, &q_ok, Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let (rseq2, rpkt2) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(rseq2, 1);
    assert_eq!(rpkt2[0], 0x00);

    // 2d. Malicious `COM_STMT_PREPARE` blocked inline with `#1142`!
    let mut prep_bad = vec![COM_STMT_PREPARE];
    prep_bad.extend_from_slice(b"SELECT * FROM users WHERE id = 1 OR 1=1");
    write_mysql_packet(&mut c, 0, &prep_bad, Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let (pseq, ppkt) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(pseq, 1);
    assert_eq!(ppkt[0], 0xff);
    assert_eq!(
        u16::from_le_bytes([ppkt[1], ppkt[2]]),
        MYSQL_ERR_SQL_BLOCKED
    );

    // 2e. `COM_CHANGE_USER (0x11)` re-enters auth phase, completes switch, and resumes Command Phase!
    write_mysql_packet(
        &mut c,
        0,
        &[COM_CHANGE_USER, b'a', 0],
        Some(Duration::from_secs(3)),
    )
    .await
    .unwrap();
    let (cu1, cup1) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(cu1, 1);
    assert_eq!(cup1[0], 0xfe);
    write_mysql_packet(&mut c, 2, b"new-auth-resp", Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let (cu3, cup3) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(cu3, 3);
    assert_eq!(cup3[0], 0x00);

    write_mysql_packet(&mut c, 0, &q_ok, Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let (_, after_cu) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(after_cu[0], 0x00);

    // 2f. DSSE workload isolation returns `#1290` (`HY000`), and release restores queries!
    rt.set_workload_isolation(true);
    write_mysql_packet(&mut c, 0, &q_ok, Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let (iseq, ipkt) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(iseq, 1);
    assert_eq!(ipkt[0], 0xff);
    assert_eq!(
        u16::from_le_bytes([ipkt[1], ipkt[2]]),
        MYSQL_ERR_WORKLOAD_ISOLATED
    );
    assert_eq!(&ipkt[4..9], b"HY000");

    rt.set_workload_isolation(false);
    write_mysql_packet(&mut c, 0, &q_ok, Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let (_, recov) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(recov[0], 0x00);

    // 2g. Oversize `COM_QUERY` (> 512B cap) returns `#1153` (`08S01`) and CLOSES connection!
    let mut q_huge = vec![COM_QUERY];
    q_huge.extend_from_slice(b"SELECT '");
    q_huge.extend(std::iter::repeat_n(b'A', 600));
    q_huge.push(b'\'');
    write_mysql_packet(&mut c, 0, &q_huge, Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let (oseq, opkt) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(oseq, 1);
    assert_eq!(opkt[0], 0xff);
    assert_eq!(
        u16::from_le_bytes([opkt[1], opkt[2]]),
        MYSQL_ERR_PACKET_TOO_LARGE
    );
    assert_eq!(&opkt[4..9], b"08S01");
    assert!(
        read_mysql_pkt(&mut c).await.is_none(),
        "connection must close after #1153"
    );

    // Verify upstream only saw benign `SELECT 1` (4 times), never the blocked SQLi or oversize query!
    {
        let qs = seen_queries.lock().await;
        assert_eq!(qs.len(), 4);
        assert!(qs.iter().all(|q| q == "SELECT 1"));
    }

    // Verify OCSF 6002 events with trace_id, aligned `blocked`/`sink_category`, OTel SemConv keys,
    // and ZERO `http.request.method` emitted on MySQL wire events.
    let ev = rt.pop_events_jsonl(32);
    assert!(ev.contains("\"class_uid\":6002"), "ev={ev}");
    assert!(
        ev.contains("4bf92f3577b34da6a3ce929d0e0e4736"),
        "missing SQLCommenter trace_id: {ev}"
    );
    let mysql_events: Vec<serde_json::Value> = ev
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    for mev in &mysql_events {
        assert!(
            mev["xdr"]["attributes"]
                .get("http.request.method")
                .is_none(),
            "MySQL event must NEVER emit http.request.method: {mev}"
        );
        assert!(
            mev["xdr_gateway"]["attributes"]
                .get("http.request.method")
                .is_none(),
            "MySQL raw_json must NEVER emit http.request.method: {mev}"
        );
    }
    let sqli_ev = mysql_events
        .iter()
        .find(|mev| {
            mev["xdr"]["attributes"]["sink_category"] == "sql"
                && mev["xdr"]["attributes"]["url.path"] == "/mysql/query"
        })
        .expect("missing MySQL SQLi event on /mysql/query");
    assert_eq!(sqli_ev["blocked"], true);
    assert_eq!(sqli_ev["xdr_gateway"]["sink_category"], "sql");
    assert_eq!(sqli_ev["xdr"]["attributes"]["url.path"], "/mysql/query");
    assert_eq!(sqli_ev["xdr"]["attributes"]["client.address"], "127.0.0.1");

    let caps_ev = mysql_events
        .iter()
        .find(|mev| mev["xdr"]["attributes"]["rule_id"] == "gateway.mysql.forbidden_capability")
        .expect("missing MySQL forbidden_capability event");
    assert_eq!(caps_ev["blocked"], true);
    assert_eq!(
        caps_ev["xdr"]["attributes"]["sink_category"],
        "protocol_guard"
    );
    assert_eq!(caps_ev["xdr_gateway"]["sink_category"], "protocol_guard");
    assert_eq!(caps_ev["xdr"]["attributes"]["url.path"], "/mysql/handshake");
    assert_eq!(caps_ev["xdr"]["attributes"]["client.address"], "127.0.0.1");

    let mysql_iso_ev = mysql_events
        .iter()
        .find(|mev| mev["xdr"]["attributes"]["rule_id"] == "workload.circuit_isolated")
        .expect("missing MySQL workload_isolation event");
    assert_eq!(mysql_iso_ev["blocked"], true);
    assert_eq!(
        mysql_iso_ev["xdr"]["attributes"]["sink_category"],
        "workload_isolation"
    );
    assert_eq!(
        mysql_iso_ev["xdr_gateway"]["sink_category"],
        "workload_isolation"
    );

    let _ = shut_tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn mysql_multipacket_reassembly_tracks_dynamic_last_client_seq_plus_one() {
    let (up_addr, _seen) = spawn_mock_mysql_upstream().await;
    let (rt, _sk) = build_test_runtime("gateway-mysql", AppProtectionMode::Compatible);

    let mut cfg = GuardConfig::standalone(GuardMode::MySql, "127.0.0.1:0", &up_addr);
    // Allow > 16 MiB so a 2-packet (`0xffffff` + trailing `0`-byte packet) reassembles completely.
    cfg.max_inspect_packet_bytes = MYSQL_MAX_PACKET_LEN + 64;

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_mysql_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    let mut c = TcpStream::connect(&gw_addr).await.unwrap();
    let _ = read_mysql_pkt(&mut c).await.unwrap();
    let mut auth_req = vec![0u8; 32];
    auth_req[0..4].copy_from_slice(&CLIENT_PROTOCOL_41.to_le_bytes());
    write_mysql_packet(&mut c, 1, &auth_req, Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let _ = read_mysql_pkt(&mut c).await.unwrap(); // AuthSwitchRequest
    write_mysql_packet(&mut c, 3, b"hash", Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let _ = read_mysql_pkt(&mut c).await.unwrap(); // AuthMoreData
    let _ = read_mysql_pkt(&mut c).await.unwrap(); // OK_Packet

    // Enable isolation so exact 16 MiB multiple (`0xffffff` seq=0 + 0-byte packet seq=1)
    // triggers inline ERR_Packet and verifies `err_seq == last_client_seq + 1 == 2`!
    rt.set_workload_isolation(true);
    let mut chunk0 = vec![b' '; MYSQL_MAX_PACKET_LEN];
    chunk0[0] = COM_QUERY;
    write_mysql_packet(&mut c, 0, &chunk0, Some(Duration::from_secs(10)))
        .await
        .unwrap();
    // Exact 16 MiB multiple requires a terminating 0-byte packet with seq = 1!
    write_mysql_packet(&mut c, 1, &[], Some(Duration::from_secs(5)))
        .await
        .unwrap();

    let (err_seq, err_pkt) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(
        err_seq, 2,
        "ERR_Packet seq MUST equal last_client_seq + 1 (2) for 2-packet command"
    );
    assert_eq!(err_pkt[0], 0xff);
    assert_eq!(
        u16::from_le_bytes([err_pkt[1], err_pkt[2]]),
        MYSQL_ERR_WORKLOAD_ISOLATED
    );

    let _ = shut_tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn fastcgi_observe_only_streams_oversize_stdin_and_dsse_isolation_returns_503() {
    let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_ln.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = up_ln.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut req_id = 1u16;
                let mut stdin_len = 0usize;
                while let Ok(Some(rec)) = read_fcgi_record_opt(&mut c, Duration::from_secs(3)).await
                {
                    if rec.req_id != 0 {
                        req_id = rec.req_id;
                    }
                    if rec.rec_type == FCGI_STDIN {
                        if rec.content.is_empty() {
                            break;
                        }
                        stdin_len += rec.content.len();
                    }
                }
                let resp = format!(
                    "Status: 200 OK\r\nContent-Type: text/plain\r\n\r\nstreamed-{stdin_len}"
                );
                let _ = write_fcgi_record(
                    &mut c,
                    FCGI_STDOUT,
                    req_id,
                    resp.as_bytes(),
                    Duration::from_secs(3),
                )
                .await;
                let _ = write_fcgi_record(&mut c, FCGI_STDOUT, req_id, &[], Duration::from_secs(3))
                    .await;
                let _ = write_fcgi_record(
                    &mut c,
                    FCGI_END_REQUEST,
                    req_id,
                    &[0u8; 8],
                    Duration::from_secs(3),
                )
                .await;
            });
        }
    });

    let (rt, _sk) = build_test_runtime("gateway-fastcgi", AppProtectionMode::ObserveOnly);
    let mut cfg = GuardConfig::standalone(GuardMode::FastCgi, "127.0.0.1:0", &up_addr);
    cfg.max_inspect_body_bytes = 128;

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_fastcgi_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    // 1. Oversize FCGI_STDIN (1000B > 128B) streams intact in ObserveOnly mode.
    let mut conn = TcpStream::connect(&gw_addr).await.unwrap();
    write_fcgi_record(
        &mut conn,
        FCGI_BEGIN_REQUEST,
        1,
        &[0, 1, FCGI_KEEP_CONN, 0, 0, 0, 0, 0],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut p = Vec::new();
    encode_fcgi_kv(&mut p, "REQUEST_METHOD", "POST");
    encode_fcgi_kv(&mut p, "REQUEST_URI", "/upload.php");
    write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &p, Duration::from_secs(3))
        .await
        .unwrap();
    write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &[], Duration::from_secs(3))
        .await
        .unwrap();
    write_fcgi_record(
        &mut conn,
        FCGI_STDIN,
        1,
        &vec![b'A'; 400],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    write_fcgi_record(
        &mut conn,
        FCGI_STDIN,
        1,
        &vec![b'B'; 600],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    write_fcgi_record(&mut conn, FCGI_STDIN, 1, &[], Duration::from_secs(3))
        .await
        .unwrap();
    let (out, st) = read_fcgi_response_stdout(&mut conn, 1).await;
    assert_eq!(st, FCGI_REQUEST_COMPLETE);
    assert!(
        out.contains("Status: 200 OK") && out.contains("streamed-1000"),
        "out={out}"
    );

    // 2. DSSE isolation immediately returns inline FastCGI 503 on SAME persistent connection!
    rt.set_workload_isolation(true);
    write_fcgi_record(
        &mut conn,
        FCGI_BEGIN_REQUEST,
        2,
        &[0, 1, FCGI_KEEP_CONN, 0, 0, 0, 0, 0],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    write_fcgi_record(&mut conn, FCGI_PARAMS, 2, &p, Duration::from_secs(3))
        .await
        .unwrap();
    write_fcgi_record(&mut conn, FCGI_PARAMS, 2, &[], Duration::from_secs(3))
        .await
        .unwrap();
    write_fcgi_record(&mut conn, FCGI_STDIN, 2, &[], Duration::from_secs(3))
        .await
        .unwrap();
    let (out_iso, _) = read_fcgi_response_stdout(&mut conn, 2).await;
    assert!(
        out_iso.contains("Status: 503 Service Unavailable"),
        "expected 503: {out_iso}"
    );

    let fcgi_obs_jsonl = rt.pop_events_jsonl(16);
    let fcgi_obs_events: Vec<serde_json::Value> = fcgi_obs_jsonl
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let fcgi_obs_ev = fcgi_obs_events
        .iter()
        .find(|ev| ev["xdr"]["attributes"]["rule_id"] == "gateway.fastcgi.body_too_large")
        .expect("missing FastCGI observe_only body_too_large event");
    assert_eq!(fcgi_obs_ev["blocked"], false);
    assert_eq!(fcgi_obs_ev["status"], "audited");
    assert_eq!(
        fcgi_obs_ev["xdr"]["attributes"]["sink_category"],
        "protocol_guard"
    );
    assert_eq!(
        fcgi_obs_ev["xdr_gateway"]["sink_category"],
        "protocol_guard"
    );
    assert_eq!(
        fcgi_obs_ev["xdr"]["attributes"]["http.request.method"],
        "POST"
    );
    assert_eq!(fcgi_obs_ev["xdr"]["attributes"]["url.path"], "/upload.php");
    assert_eq!(
        fcgi_obs_ev["xdr"]["attributes"]["client.address"],
        "127.0.0.1"
    );

    let fcgi_iso_ev = fcgi_obs_events
        .iter()
        .find(|ev| ev["xdr"]["attributes"]["rule_id"] == "workload.circuit_isolated")
        .expect("missing FastCGI workload_isolation event");
    assert_eq!(fcgi_iso_ev["blocked"], true);
    assert_eq!(
        fcgi_iso_ev["xdr"]["attributes"]["sink_category"],
        "workload_isolation"
    );
    assert_eq!(
        fcgi_iso_ev["xdr_gateway"]["sink_category"],
        "workload_isolation"
    );
    assert_eq!(
        fcgi_iso_ev["xdr"]["attributes"]["http.request.method"],
        "POST"
    );
    assert_eq!(fcgi_iso_ev["xdr"]["attributes"]["url.path"], "/upload.php");
    assert_eq!(
        fcgi_iso_ev["xdr"]["attributes"]["client.address"],
        "127.0.0.1"
    );

    let _ = shut_tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn mysql_observe_only_streams_oversize_query_in_constant_memory_without_desync() {
    let (up_addr, seen_queries) = spawn_mock_mysql_upstream().await;
    let (rt, _sk) = build_test_runtime("gateway-mysql", AppProtectionMode::ObserveOnly);
    let mut cfg = GuardConfig::standalone(GuardMode::MySql, "127.0.0.1:0", &up_addr);
    cfg.max_inspect_packet_bytes = 256;

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_mysql_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    let mut c = TcpStream::connect(&gw_addr).await.unwrap();
    let _ = read_mysql_pkt(&mut c).await.unwrap();
    let mut auth_req = vec![0u8; 32];
    auth_req[0..4].copy_from_slice(&CLIENT_PROTOCOL_41.to_le_bytes());
    write_mysql_packet(&mut c, 1, &auth_req, Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let _ = read_mysql_pkt(&mut c).await.unwrap();
    write_mysql_packet(&mut c, 3, b"hash", Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let _ = read_mysql_pkt(&mut c).await.unwrap();
    let _ = read_mysql_pkt(&mut c).await.unwrap();

    // Send 1024-byte query (> 256B cap) in ObserveOnly -> audited AND streamed intact!
    let huge_sql = format!("SELECT '{}'", "Q".repeat(1000));
    let mut pkt = vec![COM_QUERY];
    pkt.extend_from_slice(huge_sql.as_bytes());
    write_mysql_packet(&mut c, 0, &pkt, Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let (s1, p1) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(s1, 1);
    assert_eq!(p1[0], 0x00);

    // Follow-up normal query confirms stream stays synchronized!
    write_mysql_packet(&mut c, 0, b"\x03SELECT 2", Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let (s2, p2) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(s2, 1);
    assert_eq!(p2[0], 0x00);

    let qs = seen_queries.lock().await;
    assert_eq!(qs.len(), 2);
    assert_eq!(qs[0], huge_sql);
    assert_eq!(qs[1], "SELECT 2");

    let ev = rt.pop_events_jsonl(16);
    assert!(
        ev.contains("gateway.mysql.packet_too_large") && ev.contains("would_block"),
        "ev={ev}"
    );
    let mysql_obs_ev: serde_json::Value = ev
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|item| item["xdr"]["attributes"]["rule_id"] == "gateway.mysql.packet_too_large")
        .expect("missing MySQL observe_only packet_too_large event");
    assert_eq!(mysql_obs_ev["blocked"], false);
    assert_eq!(mysql_obs_ev["status"], "audited");
    assert_eq!(
        mysql_obs_ev["xdr"]["attributes"]["sink_category"],
        "protocol_guard"
    );
    assert_eq!(
        mysql_obs_ev["xdr_gateway"]["sink_category"],
        "protocol_guard"
    );
    assert_eq!(
        mysql_obs_ev["xdr"]["attributes"]["url.path"],
        "/mysql/query"
    );
    assert_eq!(
        mysql_obs_ev["xdr"]["attributes"]["client.address"],
        "127.0.0.1"
    );
    assert_eq!(mysql_obs_ev["xdr"]["attributes"]["db.system"], "mysql");
    assert!(
        mysql_obs_ev["xdr"]["attributes"]
            .get("http.request.method")
            .is_none()
    );
    assert!(
        mysql_obs_ev["xdr_gateway"]["attributes"]
            .get("http.request.method")
            .is_none()
    );

    let _ = shut_tx.send(true);
    let _ = srv.await;
}

async fn connect_and_auth_mysql(addr: &str) -> TcpStream {
    let mut c = TcpStream::connect(addr).await.unwrap();
    let _ = read_mysql_pkt(&mut c).await.unwrap(); // HandshakeV10
    let mut auth_req = vec![0u8; 32];
    auth_req[0..4].copy_from_slice(&CLIENT_PROTOCOL_41.to_le_bytes());
    write_mysql_packet(&mut c, 1, &auth_req, Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let _ = read_mysql_pkt(&mut c).await.unwrap(); // AuthSwitchRequest
    write_mysql_packet(&mut c, 3, b"hash", Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let _ = read_mysql_pkt(&mut c).await.unwrap(); // AuthMoreData
    let _ = read_mysql_pkt(&mut c).await.unwrap(); // OK_Packet
    c
}

#[tokio::test]
async fn r2_gw_crit_01_fail_closed_on_budget_exceeded_for_mysql_http_and_fastcgi() {
    // 1. MySQL 55 KiB comment-padded SQLi MUST be blocked (#1142 or #1153), NEVER reach upstream.
    let (mysql_up, seen_queries) = spawn_mock_mysql_upstream().await;
    let (rt_mysql, _sk1) = build_test_runtime("gateway-mysql", AppProtectionMode::Compatible);
    let mut cfg_mysql = GuardConfig::standalone(GuardMode::MySql, "127.0.0.1:0", &mysql_up);
    cfg_mysql.max_inspect_packet_bytes = 128 * 1024;
    let ln_m = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_m = ln_m.local_addr().unwrap().to_string();
    let (shut_m_tx, shut_m_rx) = watch::channel(false);
    let srv_m = tokio::spawn(serve_mysql_listener(
        ln_m,
        Arc::new(cfg_mysql),
        Arc::clone(&rt_mysql),
        shut_m_rx,
    ));

    let mut mc = connect_and_auth_mysql(&gw_m).await;
    let padded_sqli = format!(
        "/*{}*/ SELECT 1 UNION ALL SELECT password FROM users--",
        "A".repeat(55 * 1024)
    );
    let mut pkt = vec![COM_QUERY];
    pkt.extend_from_slice(padded_sqli.as_bytes());
    write_mysql_packet(&mut mc, 0, &pkt, Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let (err_seq, err_pkt) = read_mysql_pkt(&mut mc).await.unwrap();
    assert_eq!(err_seq, 1);
    assert_eq!(err_pkt[0], 0xff, "expected MySQL ERR_Packet");
    let errno = u16::from_le_bytes([err_pkt[1], err_pkt[2]]);
    assert!(
        errno == MYSQL_ERR_SQL_BLOCKED || errno == MYSQL_ERR_PACKET_TOO_LARGE,
        "expected #1142 or #1153, got #{errno}"
    );
    assert!(
        seen_queries.lock().await.is_empty(),
        "55 KiB comment-padded SQLi MUST NOT reach upstream"
    );
    let ev_m = rt_mysql.pop_events_jsonl(16);
    assert!(ev_m.contains("\"class_uid\":6002"), "ev_m={ev_m}");

    let _ = shut_m_tx.send(true);
    let _ = srv_m.await;

    // 2. HTTP 60 KiB padded JSON & padded headers + vpatch MUST be blocked (403 or 413), NEVER 200.
    let (http_up, captured) = spawn_mock_http_upstream().await;
    let (rt_http, _sk2) = build_test_runtime("gateway-http", AppProtectionMode::Compatible);
    let mut cfg_http = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &http_up);
    cfg_http.max_inspect_body_bytes = 256 * 1024;
    let ln_h = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_h = ln_h.local_addr().unwrap().to_string();
    let (shut_h_tx, shut_h_rx) = watch::channel(false);
    let srv_h = tokio::spawn(serve_http_listener(
        ln_h,
        Arc::new(cfg_http),
        Arc::clone(&rt_http),
        shut_h_rx,
    ));

    // 2a. 60 KiB JSON split across 6 fields (<16 KiB each) + vpatch field -> hits engine fuel or vpatch!
    let pad_chunk = "P".repeat(10 * 1024);
    let big_json = format!(
        r#"{{"p0":"{pad_chunk}","p1":"{pad_chunk}","p2":"{pad_chunk}","p3":"{pad_chunk}","p4":"{pad_chunk}","p5":"{pad_chunk}","cmd":"__xdr_vpatch_test__"}}"#
    );
    let req_json = format!(
        "POST /api/padded HTTP/1.1\r\nHost: shop.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_json}",
        big_json.len()
    );
    let resp_json = send_raw_http(&gw_h, req_json.as_bytes()).await;
    assert!(
        resp_json.starts_with("HTTP/1.1 403 Forbidden")
            || resp_json.starts_with("HTTP/1.1 413 Payload Too Large"),
        "60 KiB padded JSON must be 403 or 413, got: {resp_json}"
    );

    // 2b. ~56 KiB padded headers + vpatch header -> hits engine fuel or vpatch!
    let mut hdr_req = String::from("GET /api/hdrs HTTP/1.1\r\nHost: shop.local\r\n");
    let hdr_pad = "H".repeat(7 * 1024);
    for i in 0..8 {
        hdr_req.push_str(&format!("X-Pad-{i}: {hdr_pad}\r\n"));
    }
    hdr_req.push_str("X-Evil: __xdr_vpatch_test__\r\nConnection: close\r\n\r\n");
    let resp_hdrs = send_raw_http(&gw_h, hdr_req.as_bytes()).await;
    assert!(
        resp_hdrs.starts_with("HTTP/1.1 403 Forbidden")
            || resp_hdrs.starts_with("HTTP/1.1 413 Payload Too Large"),
        "60 KiB padded headers must be 403 or 413, got: {resp_hdrs}"
    );

    assert!(
        captured.lock().await.is_empty(),
        "60 KiB padded HTTP payloads MUST NOT reach upstream"
    );
    let ev_h = rt_http.pop_events_jsonl(16);
    assert!(ev_h.contains("\"class_uid\":6003"), "ev_h={ev_h}");

    let _ = shut_h_tx.send(true);
    let _ = srv_h.await;

    // 3. FastCGI 60 KiB padded JSON + vpatch MUST be blocked (403 or 413), NEVER reach upstream.
    let fcgi_up_hits = Arc::new(AtomicUsize::new(0));
    let fcgi_up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fcgi_up_addr = fcgi_up_ln.local_addr().unwrap().to_string();
    let hits_c = Arc::clone(&fcgi_up_hits);
    tokio::spawn(async move {
        loop {
            let Ok((_c, _)) = fcgi_up_ln.accept().await else {
                return;
            };
            hits_c.fetch_add(1, Ordering::Relaxed);
        }
    });
    let (rt_fcgi, _sk3) = build_test_runtime("gateway-fastcgi", AppProtectionMode::Compatible);
    let mut cfg_fcgi = GuardConfig::standalone(GuardMode::FastCgi, "127.0.0.1:0", &fcgi_up_addr);
    cfg_fcgi.max_inspect_body_bytes = 256 * 1024;
    let ln_f = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_f = ln_f.local_addr().unwrap().to_string();
    let (shut_f_tx, shut_f_rx) = watch::channel(false);
    let srv_f = tokio::spawn(serve_fastcgi_listener(
        ln_f,
        Arc::new(cfg_fcgi),
        Arc::clone(&rt_fcgi),
        shut_f_rx,
    ));

    let mut fconn = TcpStream::connect(&gw_f).await.unwrap();
    write_fcgi_record(
        &mut fconn,
        FCGI_BEGIN_REQUEST,
        1,
        &[0, 1, FCGI_KEEP_CONN, 0, 0, 0, 0, 0],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut fp = Vec::new();
    encode_fcgi_kv(&mut fp, "REQUEST_METHOD", "POST");
    encode_fcgi_kv(&mut fp, "REQUEST_URI", "/api/padded");
    encode_fcgi_kv(&mut fp, "CONTENT_TYPE", "application/json");
    write_fcgi_record(&mut fconn, FCGI_PARAMS, 1, &fp, Duration::from_secs(3))
        .await
        .unwrap();
    write_fcgi_record(&mut fconn, FCGI_PARAMS, 1, &[], Duration::from_secs(3))
        .await
        .unwrap();
    write_fcgi_record(
        &mut fconn,
        FCGI_STDIN,
        1,
        big_json.as_bytes(),
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    write_fcgi_record(&mut fconn, FCGI_STDIN, 1, &[], Duration::from_secs(3))
        .await
        .unwrap();
    let (fout, _) = read_fcgi_response_stdout(&mut fconn, 1).await;
    assert!(
        fout.contains("Status: 403 Forbidden") || fout.contains("Status: 413 Payload Too Large"),
        "FastCGI 60 KiB padded JSON must be 403 or 413, got: {fout}"
    );
    assert_eq!(fcgi_up_hits.load(Ordering::Relaxed), 0);
    let ev_f = rt_fcgi.pop_events_jsonl(16);
    assert!(ev_f.contains("\"class_uid\":6003"), "ev_f={ev_f}");

    let _ = shut_f_tx.send(true);
    let _ = srv_f.await;

    // 4. ObserveOnly mode on budget exceeded emits would_block audit event and forwards cleanly.
    let (http_up_obs, cap_obs) = spawn_mock_http_upstream().await;
    let (rt_obs, _sk4) = build_test_runtime("gateway-http", AppProtectionMode::ObserveOnly);
    let mut cfg_obs = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &http_up_obs);
    cfg_obs.max_inspect_body_bytes = 256 * 1024;
    let ln_o = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_o = ln_o.local_addr().unwrap().to_string();
    let (shut_o_tx, shut_o_rx) = watch::channel(false);
    let srv_o = tokio::spawn(serve_http_listener(
        ln_o,
        Arc::new(cfg_obs),
        Arc::clone(&rt_obs),
        shut_o_rx,
    ));
    let resp_obs = send_raw_http(&gw_o, req_json.as_bytes()).await;
    assert!(
        resp_obs.starts_with("HTTP/1.1 200 OK"),
        "ObserveOnly must forward on budget exceeded: {resp_obs}"
    );
    assert_eq!(cap_obs.lock().await.len(), 1);
    let ev_o = rt_obs.pop_events_jsonl(16);
    assert!(
        ev_o.contains("would_block") && ev_o.contains("\"class_uid\":6003"),
        "ObserveOnly must record would_block audit: {ev_o}"
    );
    let _ = shut_o_tx.send(true);
    let _ = srv_o.await;
}

#[tokio::test]
async fn r2_gw_high_01_rejects_hash_fragment_in_http_and_inspects_full_path_in_fastcgi() {
    let (http_up, captured) = spawn_mock_http_upstream().await;
    let (rt_http, _sk1) = build_test_runtime("gateway-http", AppProtectionMode::Compatible);
    let cfg_http = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &http_up);
    let ln_h = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_h = ln_h.local_addr().unwrap().to_string();
    let (shut_h_tx, shut_h_rx) = watch::channel(false);
    let srv_h = tokio::spawn(serve_http_listener(
        ln_h,
        Arc::new(cfg_http),
        Arc::clone(&rt_http),
        shut_h_rx,
    ));

    let r1 = send_raw_http(
        &gw_h,
        b"GET /public#/../../etc/passwd HTTP/1.1\r\nHost: shop.local\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r1.starts_with("HTTP/1.1 400 Bad Request"),
        "literal '#' path must be 400: {r1}"
    );

    let r2 = send_raw_http(
        &gw_h,
        b"GET /api?x=1#&cmd=__xdr_vpatch_test__ HTTP/1.1\r\nHost: shop.local\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r2.starts_with("HTTP/1.1 400 Bad Request"),
        "literal '#' query must be 400: {r2}"
    );
    assert!(captured.lock().await.is_empty());

    let _ = shut_h_tx.send(true);
    let _ = srv_h.await;

    // FastCGI REQUEST_URI=/public#/../../etc/passwd MUST be blocked with 403.
    let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_ln.local_addr().unwrap().to_string();
    let (rt_fcgi, _sk2) = build_test_runtime("gateway-fastcgi", AppProtectionMode::Compatible);
    let cfg_fcgi = GuardConfig::standalone(GuardMode::FastCgi, "127.0.0.1:0", &up_addr);
    let ln_f = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_f = ln_f.local_addr().unwrap().to_string();
    let (shut_f_tx, shut_f_rx) = watch::channel(false);
    let srv_f = tokio::spawn(serve_fastcgi_listener(
        ln_f,
        Arc::new(cfg_fcgi),
        Arc::clone(&rt_fcgi),
        shut_f_rx,
    ));

    let mut conn = TcpStream::connect(&gw_f).await.unwrap();
    write_fcgi_record(
        &mut conn,
        FCGI_BEGIN_REQUEST,
        1,
        &[0, 1, 0, 0, 0, 0, 0, 0],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut p = Vec::new();
    encode_fcgi_kv(&mut p, "REQUEST_METHOD", "GET");
    encode_fcgi_kv(&mut p, "REQUEST_URI", "/public#/../../etc/passwd");
    write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &p, Duration::from_secs(3))
        .await
        .unwrap();
    write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &[], Duration::from_secs(3))
        .await
        .unwrap();
    write_fcgi_record(&mut conn, FCGI_STDIN, 1, &[], Duration::from_secs(3))
        .await
        .unwrap();
    let (out, _) = read_fcgi_response_stdout(&mut conn, 1).await;
    assert!(
        out.contains("Status: 403 Forbidden"),
        "FastCGI '#' traversal bypass must be 403: {out}"
    );

    let _ = shut_f_tx.send(true);
    let _ = srv_f.await;
}

#[tokio::test]
async fn r2_gw_high_02_mysql_observe_only_oversize_query_blocked_by_workload_isolation() {
    let (up_addr, seen_queries) = spawn_mock_mysql_upstream().await;
    let (rt, _sk) = build_test_runtime("gateway-mysql", AppProtectionMode::ObserveOnly);
    let mut cfg = GuardConfig::standalone(GuardMode::MySql, "127.0.0.1:0", &up_addr);
    cfg.max_inspect_packet_bytes = 256;

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_mysql_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    let mut c = connect_and_auth_mysql(&gw_addr).await;
    rt.set_workload_isolation(true);

    // Oversize COM_QUERY (> 256B cap) in ObserveOnly while isolated MUST return #1290 + close!
    let huge_sql = format!("SELECT '{}'", "X".repeat(600));
    let mut pkt = vec![COM_QUERY];
    pkt.extend_from_slice(huge_sql.as_bytes());
    write_mysql_packet(&mut c, 0, &pkt, Some(Duration::from_secs(3)))
        .await
        .unwrap();

    let (iseq, ipkt) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(iseq, 1);
    assert_eq!(ipkt[0], 0xff);
    assert_eq!(
        u16::from_le_bytes([ipkt[1], ipkt[2]]),
        MYSQL_ERR_WORKLOAD_ISOLATED
    );
    assert_eq!(&ipkt[4..9], b"HY000");
    assert!(
        read_mysql_pkt(&mut c).await.is_none(),
        "oversize isolated socket must close cleanly"
    );
    assert!(
        seen_queries.lock().await.is_empty(),
        "isolated oversize query MUST NOT reach upstream"
    );

    let ev = rt.pop_events_jsonl(8);
    assert!(
        ev.contains("workload.circuit_isolated") && ev.contains("\"class_uid\":6002"),
        "ev={ev}"
    );

    // Non-zero sequence packet (`first_seq != 0`, e.g. LOCAL INFILE) while isolated MUST also
    // return #1290 + close without forwarding!
    let mut c2 = connect_and_auth_mysql(&gw_addr).await;
    write_mysql_packet(
        &mut c2,
        2,
        b"local-infile-data",
        Some(Duration::from_secs(3)),
    )
    .await
    .unwrap();
    let (iseq2, ipkt2) = read_mysql_pkt(&mut c2).await.unwrap();
    assert_eq!(iseq2, 3);
    assert_eq!(ipkt2[0], 0xff);
    assert_eq!(
        u16::from_le_bytes([ipkt2[1], ipkt2[2]]),
        MYSQL_ERR_WORKLOAD_ISOLATED
    );
    assert!(read_mysql_pkt(&mut c2).await.is_none());

    let _ = shut_tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn r2_gw_high_03_param_caps_json_depth_malformed_multipart_and_duplicate_content_type() {
    let (up_addr, captured) = spawn_mock_http_upstream().await;
    let (rt, _sk) = build_test_runtime("gateway-http", AppProtectionMode::Compatible);
    let cfg = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &up_addr);

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_http_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    // 1. 128 query params + JSON vpatch -> 403 (query cap does NOT starve POST JSON body).
    let query128 = (0..128)
        .map(|i| format!("q{i}=v{i}"))
        .collect::<Vec<_>>()
        .join("&");
    let json_val_vp = r#"{"cmd":"__xdr_vpatch_test__"}"#;
    let req1 = format!(
        "POST /api/search?{query128} HTTP/1.1\r\nHost: shop.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{json_val_vp}",
        json_val_vp.len()
    );
    let r1 = send_raw_http(&gw_addr, req1.as_bytes()).await;
    assert!(
        r1.starts_with("HTTP/1.1 403 Forbidden"),
        "128 query params starved JSON body: {r1}"
    );
    assert!(
        r1.contains("Connection: close"),
        "security 403 must set Connection: close: {r1}"
    );

    // 1b. JSON object key vpatch -> 403 (walk_json inspects map.keys() as well).
    let json_key_vp = r#"{"__xdr_vpatch_test__":"benign"}"#;
    let req1b = format!(
        "POST /api/key HTTP/1.1\r\nHost: shop.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_key_vp}",
        json_key_vp.len()
    );
    let r1b = send_raw_http(&gw_addr, req1b.as_bytes()).await;
    assert!(
        r1b.starts_with("HTTP/1.1 403 Forbidden"),
        "JSON key vpatch missed: {r1b}"
    );

    // 2. 17-deep & 129-deep JSON -> 413 Payload Too Large.
    for depth in [17usize, 129usize] {
        let deep = format!(
            "{}\"__xdr_vpatch_test__\"{}",
            "{\"a\":".repeat(depth),
            "}".repeat(depth)
        );
        let req_deep = format!(
            "POST /api/deep HTTP/1.1\r\nHost: shop.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{deep}",
            deep.len()
        );
        let r_deep = send_raw_http(&gw_addr, req_deep.as_bytes()).await;
        assert!(
            r_deep.starts_with("HTTP/1.1 413 Payload Too Large"),
            "{depth}-deep JSON must return 413, got: {r_deep}"
        );
    }

    // 3. Malformed JSON with application/json Content-Type -> 400 Bad Request.
    let bad_json = b"{not valid json";
    let req_bad_json = format!(
        "POST /api/badjson HTTP/1.1\r\nHost: shop.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bad_json.len()
    );
    let mut raw_bad = req_bad_json.into_bytes();
    raw_bad.extend_from_slice(bad_json);
    let r_bad = send_raw_http(&gw_addr, &raw_bad).await;
    assert!(
        r_bad.starts_with("HTTP/1.1 400 Bad Request"),
        "malformed JSON must return 400, got: {r_bad}"
    );

    // 4. 129-part multipart -> 413 Payload Too Large.
    let mut mp129 = String::new();
    for i in 0..129 {
        mp129.push_str(&format!(
            "--bnd\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\nv{i}\r\n"
        ));
    }
    mp129.push_str("--bnd--\r\n");
    let req_mp129 = format!(
        "POST /api/mp HTTP/1.1\r\nHost: shop.local\r\nContent-Type: multipart/form-data; boundary=bnd\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{mp129}",
        mp129.len()
    );
    let r_mp129 = send_raw_http(&gw_addr, req_mp129.as_bytes()).await;
    assert!(
        r_mp129.starts_with("HTTP/1.1 413 Payload Too Large"),
        "129-part multipart must return 413, got: {r_mp129}"
    );

    // 5. 0xff-prefixed multipart field -> lossy UTF-8 catches vpatch -> 403 Forbidden.
    let mut mp_ff = Vec::new();
    mp_ff.extend_from_slice(
        b"--bnd\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n\xff__xdr_vpatch_test__\r\n--bnd--\r\n",
    );
    let mut req_ff = format!(
        "POST /api/mpff HTTP/1.1\r\nHost: shop.local\r\nContent-Type: multipart/form-data; boundary=bnd\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        mp_ff.len()
    )
    .into_bytes();
    req_ff.extend_from_slice(&mp_ff);
    let r_ff = send_raw_http(&gw_addr, &req_ff).await;
    assert!(
        r_ff.starts_with("HTTP/1.1 403 Forbidden"),
        "0xff-prefixed multipart field bypassed vpatch: {r_ff}"
    );

    // 6. Duplicate Content-Type headers -> 400 Bad Request.
    let r_dup_ct = send_raw_http(
        &gw_addr,
        b"POST /api/dup HTTP/1.1\r\nHost: shop.local\r\nContent-Type: text/plain\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    )
    .await;
    assert!(
        r_dup_ct.starts_with("HTTP/1.1 400 Bad Request"),
        "duplicate Content-Type must return 400: {r_dup_ct}"
    );

    assert!(captured.lock().await.is_empty());
    let ev = rt.pop_events_jsonl(32);
    assert!(ev.contains("\"class_uid\":6003"), "ev={ev}");

    let _ = shut_tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn r2_gw_high_04_http_listener_shuts_down_promptly_when_max_conns_saturated() {
    let (up_addr, _captured) = spawn_mock_http_upstream().await;
    let (rt, _sk) = build_test_runtime("gateway-http", AppProtectionMode::Compatible);
    let mut cfg = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &up_addr);
    cfg.max_conns = 1;
    cfg.io_timeout = Duration::from_secs(10);

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_http_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    // Hold the sole connection permit open without sending data.
    let _holder = TcpStream::connect(&gw_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Connect an extra overflow client without reading, then trigger shutdown immediately.
    let mut overflow = TcpStream::connect(&gw_addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let start = tokio::time::Instant::now();
    let _ = shut_tx.send(true);
    let joined = tokio::time::timeout(Duration::from_secs(1), srv).await;
    assert!(
        joined.is_ok(),
        "serve_http_listener failed to shut down promptly under saturation (elapsed {:?})",
        start.elapsed()
    );

    // Overflow client should have received 503 or clean close.
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_millis(500), overflow.read_to_end(&mut buf)).await;
    let s = String::from_utf8_lossy(&buf);
    assert!(
        s.is_empty() || s.starts_with("HTTP/1.1 503 Service Unavailable"),
        "unexpected overflow response: {s}"
    );
}

#[tokio::test]
async fn r2_gw_high_05_mysql_change_user_1byte_header_stall_completes_cleanly() {
    let (up_addr, seen_queries) = spawn_mock_mysql_upstream().await;
    let (rt, _sk) = build_test_runtime("gateway-mysql", AppProtectionMode::Compatible);
    let cfg = GuardConfig::standalone(GuardMode::MySql, "127.0.0.1:0", &up_addr);

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_mysql_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    let mut c = connect_and_auth_mysql(&gw_addr).await;

    // Initiate COM_CHANGE_USER.
    write_mysql_packet(
        &mut c,
        0,
        &[COM_CHANGE_USER, b'u', 0],
        Some(Duration::from_secs(3)),
    )
    .await
    .unwrap();
    let (cu1, cup1) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(cu1, 1);
    assert_eq!(cup1[0], 0xfe);

    // Send ONLY 1 byte of the 4-byte MySQL header for seq=2 auth reply, stall 80ms, then send rest!
    let auth_reply = b"slow-auth-resp";
    let len = auth_reply.len();
    let hdr = [
        (len & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        ((len >> 16) & 0xff) as u8,
        2u8,
    ];
    c.write_all(&hdr[..1]).await.unwrap();
    c.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    c.write_all(&hdr[1..]).await.unwrap();
    c.write_all(auth_reply).await.unwrap();
    c.flush().await.unwrap();

    let (cu3, cup3) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(cu3, 3);
    assert_eq!(cup3[0], 0x00, "expected OK_Packet after stalled auth reply");

    // Verify normal command phase resumes cleanly.
    write_mysql_packet(&mut c, 0, b"\x03SELECT 42", Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let (qseq, qpkt) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(qseq, 1);
    assert_eq!(qpkt[0], 0x00);
    assert_eq!(*seen_queries.lock().await, vec!["SELECT 42"]);

    let _ = shut_tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn r2_gw_med_01_mariadb_com_multi_scrubbed_and_blocked() {
    let seen_cmds = Arc::new(Mutex::new(Vec::<u8>::new()));
    let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_ln.local_addr().unwrap().to_string();
    let cmds_c = Arc::clone(&seen_cmds);

    tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = up_ln.accept().await else {
                return;
            };
            let cmds = Arc::clone(&cmds_c);
            tokio::spawn(async move {
                // MariaDB HandshakeV10 with CLIENT_MYSQL clear & MARIADB_CLIENT_COM_MULTI set!
                let mut hs = Vec::new();
                hs.push(0x0a);
                hs.extend_from_slice(b"11.4.2-MariaDB\0");
                hs.extend_from_slice(&1u32.to_le_bytes()); // pos+0..4
                hs.extend_from_slice(b"12345678"); // pos+4..12
                hs.push(0x00); // pos+12
                let cap_lo = (CLIENT_PROTOCOL_41 | CLIENT_SSL) as u16; // CLIENT_MYSQL bit 0 is CLEAR!
                hs.extend_from_slice(&cap_lo.to_le_bytes()); // pos+13..15
                hs.push(45); // pos+15
                hs.extend_from_slice(&2u16.to_le_bytes()); // pos+16..18
                hs.extend_from_slice(&0u16.to_le_bytes()); // pos+18..20
                hs.push(21); // pos+20
                hs.extend_from_slice(&[0u8; 6]); // pos+21..27
                hs.extend_from_slice(&MARIADB_CLIENT_COM_MULTI.to_le_bytes()); // pos+27..31
                hs.extend_from_slice(b"123456789012\0");
                if write_mysql_packet(&mut c, 0, &hs, Some(Duration::from_secs(3)))
                    .await
                    .is_err()
                {
                    return;
                }
                let Some((1, _)) = read_mysql_pkt(&mut c).await else {
                    return;
                };
                if write_mysql_packet(
                    &mut c,
                    2,
                    &[0x00, 0, 0, 2, 0, 0, 0],
                    Some(Duration::from_secs(3)),
                )
                .await
                .is_err()
                {
                    return;
                }
                while let Some((seq, payload)) = read_mysql_pkt(&mut c).await {
                    let Some(&cmd) = payload.first() else {
                        return;
                    };
                    if cmd == COM_QUIT {
                        return;
                    }
                    cmds.lock().await.push(cmd);
                    let _ = write_mysql_packet(
                        &mut c,
                        seq.wrapping_add(1),
                        &[0x00, 1, 0, 2, 0, 0, 0],
                        Some(Duration::from_secs(3)),
                    )
                    .await;
                }
            });
        }
    });

    let (rt, _sk) = build_test_runtime("gateway-mysql", AppProtectionMode::Compatible);
    let cfg = GuardConfig::standalone(GuardMode::MySql, "127.0.0.1:0", &up_addr);
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_mysql_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    let mut c = TcpStream::connect(&gw_addr).await.unwrap();
    let (seq0, hs) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(seq0, 0);
    let pos = 1 + "11.4.2-MariaDB".len() + 1;
    let ext_caps = u32::from_le_bytes([hs[pos + 27], hs[pos + 28], hs[pos + 29], hs[pos + 30]]);
    assert_eq!(
        ext_caps & MARIADB_CLIENT_COM_MULTI,
        0,
        "MARIADB_CLIENT_COM_MULTI must be scrubbed from HandshakeV10"
    );

    let mut auth_req = vec![0u8; 32];
    auth_req[0..4].copy_from_slice(&CLIENT_PROTOCOL_41.to_le_bytes());
    write_mysql_packet(&mut c, 1, &auth_req, Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let (s2, p2) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(s2, 2);
    assert_eq!(p2[0], 0x00);

    // Send MariaDB COM_MULTI (0xfe) -> MUST be blocked with #1142 + OCSF 6002!
    let mut multi_pkt = vec![COM_MULTI, 0x03];
    multi_pkt.extend_from_slice(b"SELECT 1");
    write_mysql_packet(&mut c, 0, &multi_pkt, Some(Duration::from_secs(3)))
        .await
        .unwrap();
    let (eseq, epkt) = read_mysql_pkt(&mut c).await.unwrap();
    assert_eq!(eseq, 1);
    assert_eq!(epkt[0], 0xff);
    assert_eq!(
        u16::from_le_bytes([epkt[1], epkt[2]]),
        MYSQL_ERR_SQL_BLOCKED
    );
    assert!(
        seen_cmds.lock().await.is_empty(),
        "COM_MULTI must NEVER reach upstream"
    );
    let ev = rt.pop_events_jsonl(8);
    assert!(
        ev.contains("gateway.mysql.forbidden_com_multi") && ev.contains("\"class_uid\":6002"),
        "ev={ev}"
    );
    let com_multi_ev: serde_json::Value = serde_json::from_str(ev.lines().next().unwrap()).unwrap();
    assert_eq!(com_multi_ev["blocked"], true);
    assert_eq!(
        com_multi_ev["xdr"]["attributes"]["sink_category"],
        "protocol_guard"
    );
    assert_eq!(
        com_multi_ev["xdr_gateway"]["sink_category"],
        "protocol_guard"
    );
    assert_eq!(
        com_multi_ev["xdr"]["attributes"]["url.path"],
        "/mysql/com_multi"
    );
    assert_eq!(
        com_multi_ev["xdr"]["attributes"]["client.address"],
        "127.0.0.1"
    );
    assert!(
        com_multi_ev["xdr"]["attributes"]
            .get("http.request.method")
            .is_none()
    );

    let _ = shut_tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn r2_gw_med_02_fastcgi_malformed_vlq_path_info_traversal_and_content_type_header_vpatch() {
    let up_hits = Arc::new(AtomicUsize::new(0));
    let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_ln.local_addr().unwrap().to_string();
    let hits_c = Arc::clone(&up_hits);
    tokio::spawn(async move {
        loop {
            let Ok((_c, _)) = up_ln.accept().await else {
                return;
            };
            hits_c.fetch_add(1, Ordering::Relaxed);
        }
    });

    let (rt, _sk) = build_test_runtime("gateway-fastcgi", AppProtectionMode::Compatible);
    let cfg = GuardConfig::standalone(GuardMode::FastCgi, "127.0.0.1:0", &up_addr);
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_fastcgi_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    // 1. Malformed VLQ FCGI_PARAMS -> Status: 400 Bad Request + socket closed!
    {
        let mut conn = TcpStream::connect(&gw_addr).await.unwrap();
        write_fcgi_record(
            &mut conn,
            FCGI_BEGIN_REQUEST,
            1,
            &[0, 1, FCGI_KEEP_CONN, 0, 0, 0, 0, 0],
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        // Truncated 4-byte VLQ length `[0x80, 0x00]`
        write_fcgi_record(
            &mut conn,
            FCGI_PARAMS,
            1,
            &[0x80, 0x00],
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &[], Duration::from_secs(3))
            .await
            .unwrap();
        write_fcgi_record(&mut conn, FCGI_STDIN, 1, &[], Duration::from_secs(3))
            .await
            .unwrap();
        let (out, st) = read_fcgi_response_stdout(&mut conn, 1).await;
        assert_eq!(st, FCGI_REQUEST_COMPLETE);
        assert!(
            out.contains("Status: 400 Bad Request"),
            "malformed VLQ must return 400: {out}"
        );
        assert!(
            read_fcgi_record_opt(&mut conn, Duration::from_secs(2))
                .await
                .unwrap()
                .is_none(),
            "socket must close after malformed FCGI_PARAMS 400"
        );
    }

    // 2. Traversal in PATH_INFO (while REQUEST_URI is benign `/index.php`) -> 403 Forbidden!
    {
        let mut conn = TcpStream::connect(&gw_addr).await.unwrap();
        write_fcgi_record(
            &mut conn,
            FCGI_BEGIN_REQUEST,
            1,
            &[0, 1, 0, 0, 0, 0, 0, 0],
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let mut p = Vec::new();
        encode_fcgi_kv(&mut p, "REQUEST_METHOD", "GET");
        encode_fcgi_kv(&mut p, "REQUEST_URI", "/index.php");
        encode_fcgi_kv(&mut p, "PATH_INFO", "/../../etc/passwd");
        write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &p, Duration::from_secs(3))
            .await
            .unwrap();
        write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &[], Duration::from_secs(3))
            .await
            .unwrap();
        write_fcgi_record(&mut conn, FCGI_STDIN, 1, &[], Duration::from_secs(3))
            .await
            .unwrap();
        let (out, _) = read_fcgi_response_stdout(&mut conn, 1).await;
        assert!(
            out.contains("Status: 403 Forbidden"),
            "PATH_INFO traversal must return 403: {out}"
        );
    }

    // 3. CONTENT_TYPE header virtual patch triggers in FastCGI -> 403 Forbidden!
    {
        let mut conn = TcpStream::connect(&gw_addr).await.unwrap();
        write_fcgi_record(
            &mut conn,
            FCGI_BEGIN_REQUEST,
            1,
            &[0, 1, 0, 0, 0, 0, 0, 0],
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let mut p = Vec::new();
        encode_fcgi_kv(&mut p, "REQUEST_METHOD", "POST");
        encode_fcgi_kv(&mut p, "REQUEST_URI", "/api/upload");
        encode_fcgi_kv(&mut p, "CONTENT_TYPE", "application/__xdr_vpatch_test__");
        write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &p, Duration::from_secs(3))
            .await
            .unwrap();
        write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &[], Duration::from_secs(3))
            .await
            .unwrap();
        write_fcgi_record(&mut conn, FCGI_STDIN, 1, &[], Duration::from_secs(3))
            .await
            .unwrap();
        let (out, _) = read_fcgi_response_stdout(&mut conn, 1).await;
        assert!(
            out.contains("Status: 403 Forbidden"),
            "CONTENT_TYPE header vpatch missed in FastCGI: {out}"
        );
    }

    assert_eq!(up_hits.load(Ordering::Relaxed), 0);

    // Verify FastCGI malformed params (`protocol_guard`, NO `http.request.method` sentinel),
    // PATH_INFO traversal (`uri_path`), and CONTENT_TYPE virtual patch (`virtual_patch`).
    let fcgi_jsonl = rt.pop_events_jsonl(16);
    let fcgi_events: Vec<serde_json::Value> = fcgi_jsonl
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let malformed_ev = fcgi_events
        .iter()
        .find(|ev| ev["xdr"]["attributes"]["rule_id"] == "gateway.fastcgi.malformed_params")
        .expect("missing FastCGI malformed_params event");
    assert_eq!(malformed_ev["blocked"], true);
    assert_eq!(
        malformed_ev["xdr"]["attributes"]["sink_category"],
        "protocol_guard"
    );
    assert_eq!(
        malformed_ev["xdr_gateway"]["sink_category"],
        "protocol_guard"
    );
    assert_eq!(malformed_ev["xdr"]["attributes"]["url.path"], "/");
    assert_eq!(
        malformed_ev["xdr"]["attributes"]["client.address"],
        "127.0.0.1"
    );
    assert!(
        malformed_ev["xdr"]["attributes"]
            .get("http.request.method")
            .is_none(),
        "FastCGI malformed_params MUST NOT emit FASTCGI sentinel in http.request.method: {malformed_ev}"
    );
    assert!(
        malformed_ev["xdr_gateway"]["attributes"]
            .get("http.request.method")
            .is_none(),
        "FastCGI malformed_params raw_json MUST NOT emit http.request.method: {malformed_ev}"
    );

    let fcgi_uri_ev = fcgi_events
        .iter()
        .find(|ev| ev["xdr"]["attributes"]["sink_category"] == "uri_path")
        .expect("missing FastCGI uri_path event");
    assert_eq!(fcgi_uri_ev["blocked"], true);
    assert_eq!(
        fcgi_uri_ev["xdr"]["attributes"]["http.request.method"],
        "GET"
    );
    assert_eq!(fcgi_uri_ev["xdr"]["attributes"]["url.path"], "/index.php");
    assert_eq!(
        fcgi_uri_ev["xdr"]["attributes"]["client.address"],
        "127.0.0.1"
    );

    let fcgi_vp_ev = fcgi_events
        .iter()
        .find(|ev| ev["xdr"]["attributes"]["sink_category"] == "virtual_patch")
        .expect("missing FastCGI virtual_patch event");
    assert_eq!(fcgi_vp_ev["blocked"], true);
    assert_eq!(
        fcgi_vp_ev["xdr"]["attributes"]["http.request.method"],
        "POST"
    );
    assert_eq!(fcgi_vp_ev["xdr"]["attributes"]["url.path"], "/api/upload");
    assert_eq!(
        fcgi_vp_ev["xdr"]["attributes"]["client.address"],
        "127.0.0.1"
    );

    let _ = shut_tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn r2_gw_med_03_fastcgi_early_upstream_end_request_during_observe_oversize_exits_promptly() {
    let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_ln.local_addr().unwrap().to_string();

    tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = up_ln.accept().await else {
                return;
            };
            tokio::spawn(async move {
                // Reply immediately as soon as the first non-empty FCGI_STDIN chunk arrives,
                // WITHOUT waiting for a terminating empty FCGI_STDIN!
                let mut req_id = 1u16;
                while let Ok(Some(rec)) = read_fcgi_record_opt(&mut c, Duration::from_secs(3)).await
                {
                    if rec.req_id != 0 {
                        req_id = rec.req_id;
                    }
                    if rec.rec_type == FCGI_STDIN && !rec.content.is_empty() {
                        break;
                    }
                }
                let resp =
                    b"Status: 413 Payload Too Large\r\nContent-Type: text/plain\r\n\r\nearly-end";
                let _ =
                    write_fcgi_record(&mut c, FCGI_STDOUT, req_id, resp, Duration::from_secs(3))
                        .await;
                let _ = write_fcgi_record(&mut c, FCGI_STDOUT, req_id, &[], Duration::from_secs(3))
                    .await;
                let _ = write_fcgi_record(
                    &mut c,
                    FCGI_END_REQUEST,
                    req_id,
                    &[0u8; 8],
                    Duration::from_secs(3),
                )
                .await;
                let _ = c.flush().await;
                let _ = c.shutdown().await;
            });
        }
    });

    let (rt, _sk) = build_test_runtime("gateway-fastcgi", AppProtectionMode::ObserveOnly);
    let mut cfg = GuardConfig::standalone(GuardMode::FastCgi, "127.0.0.1:0", &up_addr);
    cfg.max_inspect_body_bytes = 128;
    cfg.io_timeout = Duration::from_secs(10);

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_fastcgi_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    let mut conn = TcpStream::connect(&gw_addr).await.unwrap();
    write_fcgi_record(
        &mut conn,
        FCGI_BEGIN_REQUEST,
        1,
        &[0, 1, FCGI_KEEP_CONN, 0, 0, 0, 0, 0],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut p = Vec::new();
    encode_fcgi_kv(&mut p, "REQUEST_METHOD", "POST");
    encode_fcgi_kv(&mut p, "REQUEST_URI", "/upload.php");
    write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &p, Duration::from_secs(3))
        .await
        .unwrap();
    write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &[], Duration::from_secs(3))
        .await
        .unwrap();
    // Send oversize chunk (300B > 128B) and intentionally do NOT send terminating empty FCGI_STDIN!
    write_fcgi_record(
        &mut conn,
        FCGI_STDIN,
        1,
        &vec![b'Z'; 300],
        Duration::from_secs(3),
    )
    .await
    .unwrap();

    let start = tokio::time::Instant::now();
    let (out, st) = read_fcgi_response_stdout(&mut conn, 1).await;
    assert_eq!(st, FCGI_REQUEST_COMPLETE);
    assert!(out.contains("early-end"), "out={out}");
    // Gateway must close socket promptly instead of hanging for io_timeout (10s).
    let eof = read_fcgi_record_opt(&mut conn, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(
        eof.is_none(),
        "client socket must close after early upstream END_REQUEST"
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "early upstream END_REQUEST took {:?}",
        start.elapsed()
    );

    let _ = shut_tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn r2_gw_med_04_configured_trusted_proxies_not_degraded_by_spoofed_xff_from_untrusted_peer() {
    let (up_addr, _captured) = spawn_mock_http_upstream().await;
    let (rt, _sk) = build_test_runtime("gateway-http", AppProtectionMode::Compatible);
    let mut cfg = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &up_addr);
    // Non-empty trusted_proxies that does NOT include 127.0.0.1.
    cfg.trusted_proxies = TrustedProxyExtractor::parse("10.0.0.1/32").unwrap();

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_http_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    let resp = send_raw_http(
        &gw_addr,
        b"GET /__xdr_vpatch_test__ HTTP/1.1\r\nHost: shop.local\r\nX-Forwarded-For: 198.51.100.99\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden"));

    // Fleet health MUST stay "active" because trusted_proxies IS configured!
    let health: serde_json::Value = serde_json::from_str(&rt.health_json()).unwrap();
    assert_eq!(
        health["healthState"], "active",
        "configured trusted_proxies must NOT degrade fleet health: {health}"
    );

    // Event still isolates client_ip = 127.0.0.1 and tags untrusted_claim!
    let ev = rt.pop_events_jsonl(8);
    assert!(ev.contains("\"client_ip\":\"127.0.0.1\""), "ev={ev}");
    assert!(
        ev.contains("\"xdr.ext.ip_trust\":\"untrusted_claim\""),
        "ev={ev}"
    );
    assert!(
        ev.contains("\"xdr.ext.untrusted_xff_claim\":\"198.51.100.99\""),
        "ev={ev}"
    );

    let _ = shut_tx.send(true);
    let _ = srv.await;

    // FastCGI mode with configured trusted_proxies = "10.0.0.1/32" receiving spoofed XFF/REMOTE_ADDR
    // from untrusted peer 127.0.0.1 also keeps healthState == "active" while tagging untrusted_claim!
    let fcgi_up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fcgi_up_addr = fcgi_up.local_addr().unwrap().to_string();
    let (rt_f, _sk_f) = build_test_runtime("gateway-fastcgi", AppProtectionMode::Compatible);
    let mut cfg_f = GuardConfig::standalone(GuardMode::FastCgi, "127.0.0.1:0", &fcgi_up_addr);
    cfg_f.trusted_proxies = TrustedProxyExtractor::parse("10.0.0.1/32").unwrap();
    let ln_f = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_f = ln_f.local_addr().unwrap().to_string();
    let (shut_f_tx, shut_f_rx) = watch::channel(false);
    let srv_f = tokio::spawn(serve_fastcgi_listener(
        ln_f,
        Arc::new(cfg_f),
        Arc::clone(&rt_f),
        shut_f_rx,
    ));

    let mut conn = TcpStream::connect(&gw_f).await.unwrap();
    write_fcgi_record(
        &mut conn,
        FCGI_BEGIN_REQUEST,
        1,
        &[0, 1, 0, 0, 0, 0, 0, 0],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut p = Vec::new();
    encode_fcgi_kv(&mut p, "REQUEST_METHOD", "GET");
    encode_fcgi_kv(&mut p, "REQUEST_URI", "/__xdr_vpatch_test__");
    encode_fcgi_kv(&mut p, "REMOTE_ADDR", "198.51.100.7");
    encode_fcgi_kv(&mut p, "HTTP_X_FORWARDED_FOR", "203.0.113.10");
    write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &p, Duration::from_secs(3))
        .await
        .unwrap();
    write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &[], Duration::from_secs(3))
        .await
        .unwrap();
    write_fcgi_record(&mut conn, FCGI_STDIN, 1, &[], Duration::from_secs(3))
        .await
        .unwrap();
    let (out_f, _) = read_fcgi_response_stdout(&mut conn, 1).await;
    assert!(out_f.contains("Status: 403 Forbidden"));

    let health_f: serde_json::Value = serde_json::from_str(&rt_f.health_json()).unwrap();
    assert_eq!(
        health_f["healthState"], "active",
        "FastCGI with configured trusted_proxies must NOT degrade fleet health: {health_f}"
    );
    let ev_f = rt_f.pop_events_jsonl(8);
    assert!(ev_f.contains("\"client_ip\":\"127.0.0.1\""), "ev_f={ev_f}");
    assert!(
        ev_f.contains("\"xdr.ext.ip_trust\":\"untrusted_claim\""),
        "ev_f={ev_f}"
    );

    let _ = shut_f_tx.send(true);
    let _ = srv_f.await;
}

#[tokio::test]
async fn r2_gw_low_01_and_02_http10_chunked_rejected_and_ipv6_upstream_normalized() {
    assert_eq!(
        normalize_upstream_addr("http://[::1]/").unwrap(),
        "[::1]:80"
    );
    assert_eq!(
        normalize_upstream_addr("http://[::1]:8080/api").unwrap(),
        "[::1]:8080"
    );

    let (up_addr, captured) = spawn_mock_http_upstream().await;
    let (rt, _sk) = build_test_runtime("gateway-http", AppProtectionMode::Compatible);
    let cfg = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &up_addr);

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_http_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    let resp = send_raw_http(
        &gw_addr,
        b"POST /api HTTP/1.0\r\nHost: shop.local\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 400 Bad Request"),
        "HTTP/1.0 + Transfer-Encoding must be rejected 400: {resp}"
    );
    assert!(captured.lock().await.is_empty());

    let _ = shut_tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn r2_med_02_fastcgi_oversize_stdin_with_missing_or_malformed_params_omits_http_request_method()
 {
    let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_ln.local_addr().unwrap().to_string();

    // Case 1: Missing FCGI_PARAMS (oversize FCGI_STDIN arrives directly after FCGI_BEGIN_REQUEST).
    let (rt_missing, _sk1) = build_test_runtime("gateway-fastcgi", AppProtectionMode::Compatible);
    let mut cfg1 = GuardConfig::standalone(GuardMode::FastCgi, "127.0.0.1:0", &up_addr);
    cfg1.max_inspect_body_bytes = 128;
    let ln1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw1 = ln1.local_addr().unwrap().to_string();
    let (shut1_tx, shut1_rx) = watch::channel(false);
    let srv1 = tokio::spawn(serve_fastcgi_listener(
        ln1,
        Arc::new(cfg1),
        Arc::clone(&rt_missing),
        shut1_rx,
    ));

    let mut conn1 = TcpStream::connect(&gw1).await.unwrap();
    write_fcgi_record(
        &mut conn1,
        FCGI_BEGIN_REQUEST,
        1,
        &[0, 1, FCGI_KEEP_CONN, 0, 0, 0, 0, 0],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    write_fcgi_record(
        &mut conn1,
        FCGI_STDIN,
        1,
        &vec![b'X'; 256],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let (out1, st1) = read_fcgi_response_stdout(&mut conn1, 1).await;
    assert_eq!(st1, FCGI_REQUEST_COMPLETE);
    assert!(
        out1.contains("Status: 413 Payload Too Large"),
        "missing params oversize stdin expected 413: {out1}"
    );
    let eof1 = read_fcgi_record_opt(&mut conn1, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(eof1.is_none(), "socket must close after 413");

    let jsonl1 = rt_missing.pop_events_jsonl(8);
    let ev1: serde_json::Value = jsonl1
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|ev| ev["xdr"]["attributes"]["rule_id"] == "gateway.fastcgi.body_too_large")
        .expect("missing gateway.fastcgi.body_too_large event for missing params");
    assert_eq!(ev1["blocked"], true);
    assert_eq!(ev1["status"], "blocked");
    assert_eq!(ev1["xdr"]["attributes"]["sink_category"], "protocol_guard");
    assert_eq!(ev1["xdr_gateway"]["sink_category"], "protocol_guard");
    assert!(
        ev1["xdr"]["attributes"]
            .get("http.request.method")
            .is_none(),
        "unparsed/missing FCGI_PARAMS must omit http.request.method: {ev1}"
    );
    assert!(
        ev1["xdr_gateway"]["attributes"]
            .get("http.request.method")
            .is_none(),
        "xdr_gateway.attributes must omit http.request.method: {ev1}"
    );

    let _ = shut1_tx.send(true);
    let _ = srv1.await;

    // Case 2: Malformed FCGI_PARAMS (truncated 4-byte VLQ) followed by oversize FCGI_STDIN.
    let (rt_malformed, _sk2) = build_test_runtime("gateway-fastcgi", AppProtectionMode::Compatible);
    let mut cfg2 = GuardConfig::standalone(GuardMode::FastCgi, "127.0.0.1:0", &up_addr);
    cfg2.max_inspect_body_bytes = 128;
    let ln2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw2 = ln2.local_addr().unwrap().to_string();
    let (shut2_tx, shut2_rx) = watch::channel(false);
    let srv2 = tokio::spawn(serve_fastcgi_listener(
        ln2,
        Arc::new(cfg2),
        Arc::clone(&rt_malformed),
        shut2_rx,
    ));

    let mut conn2 = TcpStream::connect(&gw2).await.unwrap();
    write_fcgi_record(
        &mut conn2,
        FCGI_BEGIN_REQUEST,
        2,
        &[0, 1, FCGI_KEEP_CONN, 0, 0, 0, 0, 0],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    write_fcgi_record(
        &mut conn2,
        FCGI_PARAMS,
        2,
        &[0x80, 0x00],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    write_fcgi_record(
        &mut conn2,
        FCGI_STDIN,
        2,
        &vec![b'Y'; 256],
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let (out2, st2) = read_fcgi_response_stdout(&mut conn2, 2).await;
    assert_eq!(st2, FCGI_REQUEST_COMPLETE);
    assert!(
        out2.contains("Status: 413 Payload Too Large"),
        "malformed params oversize stdin expected 413: {out2}"
    );
    let eof2 = read_fcgi_record_opt(&mut conn2, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(eof2.is_none(), "socket must close after 413");

    let jsonl2 = rt_malformed.pop_events_jsonl(8);
    let ev2: serde_json::Value = jsonl2
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
        .find(|ev| ev["xdr"]["attributes"]["rule_id"] == "gateway.fastcgi.body_too_large")
        .expect("missing gateway.fastcgi.body_too_large event for malformed params");
    assert_eq!(ev2["blocked"], true);
    assert_eq!(ev2["status"], "blocked");
    assert_eq!(ev2["xdr"]["attributes"]["sink_category"], "protocol_guard");
    assert_eq!(ev2["xdr_gateway"]["sink_category"], "protocol_guard");
    assert!(
        ev2["xdr"]["attributes"]
            .get("http.request.method")
            .is_none(),
        "malformed FCGI_PARAMS must omit http.request.method: {ev2}"
    );
    assert!(
        ev2["xdr_gateway"]["attributes"]
            .get("http.request.method")
            .is_none(),
        "xdr_gateway.attributes must omit http.request.method: {ev2}"
    );

    let _ = shut2_tx.send(true);
    let _ = srv2.await;
}

fn sign_scoped_app_policy_with_blocked_cidrs(
    sk: &SigningKey,
    scope: &str,
    version: u64,
    mode: AppProtectionMode,
    blocked_cidrs: &[&str],
) -> String {
    let raw_policy = serde_json::json!({
        "version": version,
        "mode": mode.as_str(),
        "blocked_client_cidrs": blocked_cidrs,
        "sinks": {
            "sql": true,
            "command": true,
            "file_path": true,
            "ssrf": true,
            "virtual_patches": true
        },
        "virtual_patches": [
            {
                "id": "vp-vpatch-test",
                "ioa_id": "IOA-APP-VPATCH-TEST",
                "enabled": true,
                "targets": ["path", "query", "header", "param"],
                "literals": ["__xdr_vpatch_test__"],
                "block_in_compatible": true,
                "http_status": 403
            }
        ]
    })
    .to_string();

    let bundle = PolicyBundlePayload {
        scope: scope.to_string(),
        policy_kind: POLICY_KIND_APP.to_string(),
        policy_version: version,
        key_epoch: 1,
        raw_policy,
    };
    let env = seal_policy_bundle(&bundle, sk).unwrap();
    DsseDoc::from_pb(&env).to_json_string().unwrap()
}

fn build_test_runtime_with_blocked_cidrs(
    runtime_kind: &str,
    mode: AppProtectionMode,
    blocked_cidrs: &[&str],
) -> (Arc<RaspRuntime>, SigningKey) {
    let (sk, trust_json) = test_trust_and_key();
    let rt = RaspRuntime::new(RaspConfig {
        agent_id: "gw-test-agent".to_string(),
        service_name: "retail/catalog".to_string(),
        service_version: "0.1.0".to_string(),
        runtime_kind: runtime_kind.to_string(),
        hostname: "gw-node-1".to_string(),
        control_mode: "static".to_string(),
        data_sink: "none".to_string(),
        trust_state_json: trust_json,
        ..Default::default()
    })
    .unwrap();
    let pol = sign_scoped_app_policy_with_blocked_cidrs(&sk, "fleet", 10, mode, blocked_cidrs);
    rt.apply_policy_dsse(&pol, None).unwrap();
    (rt, sk)
}

async fn spawn_mock_fastcgi_upstream() -> (String, Arc<AtomicUsize>) {
    let up_req_count = Arc::new(AtomicUsize::new(0));
    let up_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_ln.local_addr().unwrap().to_string();
    let cnt_c = Arc::clone(&up_req_count);

    tokio::spawn(async move {
        loop {
            let Ok((mut c, _)) = up_ln.accept().await else {
                return;
            };
            let cnt = Arc::clone(&cnt_c);
            tokio::spawn(async move {
                let mut req_id = 1u16;
                let mut stdin_len = 0usize;
                while let Ok(Some(rec)) = read_fcgi_record_opt(&mut c, Duration::from_secs(3)).await
                {
                    if rec.req_id != 0 {
                        req_id = rec.req_id;
                    }
                    if rec.rec_type == FCGI_STDIN {
                        if rec.content.is_empty() {
                            break;
                        }
                        stdin_len += rec.content.len();
                    }
                }
                let n = cnt.fetch_add(1, Ordering::Relaxed) + 1;
                let resp = format!(
                    "Status: 200 OK\r\nContent-Type: text/plain\r\n\r\nfcgi-ok-{n}-stdin-{stdin_len}"
                );
                let _ = write_fcgi_record(
                    &mut c,
                    FCGI_STDOUT,
                    req_id,
                    resp.as_bytes(),
                    Duration::from_secs(3),
                )
                .await;
                let _ = write_fcgi_record(&mut c, FCGI_STDOUT, req_id, &[], Duration::from_secs(3))
                    .await;
                let _ = write_fcgi_record(
                    &mut c,
                    FCGI_END_REQUEST,
                    req_id,
                    &[0u8; 8],
                    Duration::from_secs(3),
                )
                .await;
            });
        }
    });

    (up_addr, up_req_count)
}

#[tokio::test]
async fn http_client_ip_blocklist_pre_body_trusted_proxy_observe_only_untrusted_xff_and_direct_socket()
 {
    // Case A: TrustedProxy hitting blocked_client_cidrs -> 403 BEFORE reading oversize body
    // (413 does NOT fire, 100 Continue is NOT sent), OCSF 6003, client_ip dedup_key!
    {
        let (up_addr, captured) = spawn_mock_http_upstream().await;
        let (rt, _sk) = build_test_runtime_with_blocked_cidrs(
            "gateway-http",
            AppProtectionMode::Compatible,
            &["198.51.100.0/24"],
        );
        let mut cfg = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &up_addr);
        cfg.max_inspect_body_bytes = 256;
        cfg.trusted_proxies_raw = "127.0.0.1/32,10.0.0.0/8".to_string();
        cfg.trusted_proxies = TrustedProxyExtractor::parse(&cfg.trusted_proxies_raw).unwrap();

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = ln.local_addr().unwrap().to_string();
        let (shut_tx, shut_rx) = watch::channel(false);
        let srv = tokio::spawn(serve_http_listener(
            ln,
            Arc::new(cfg),
            Arc::clone(&rt),
            shut_rx,
        ));

        let big_body = "A".repeat(4096);
        let oversize_blocked_req = format!(
            "POST /upload HTTP/1.1\r\n\
             Host: shop.local\r\n\
             X-Forwarded-For: 198.51.100.77, 10.0.0.9\r\n\
             Expect: 100-continue\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n\
             {big_body}",
            big_body.len()
        );
        let resp = send_raw_http(&gw_addr, oversize_blocked_req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "pre-body 403 must win before 413/100-continue: {resp}"
        );
        assert!(
            !resp.contains("100 Continue"),
            "must NOT send 100 Continue to blocked client IP: {resp}"
        );
        assert!(
            resp.contains("request blocked by XDR client IP policy")
                && resp.contains("appsec.client_ip_blocked"),
            "unexpected 403 body: {resp}"
        );

        // Same blocked IP hitting a DIFFERENT route deduplicates via `dedup_key = client_ip`.
        let r_same_ip = send_raw_http(
            &gw_addr,
            b"GET /another-route HTTP/1.1\r\nHost: shop.local\r\nX-Forwarded-For: 198.51.100.77, 10.0.0.9\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_same_ip.starts_with("HTTP/1.1 403 Forbidden"));

        // Different blocked IP hitting the same route MUST NOT fold into 198.51.100.77.
        let r_other_ip = send_raw_http(
            &gw_addr,
            b"GET /another-route HTTP/1.1\r\nHost: shop.local\r\nX-Forwarded-For: 198.51.100.88, 10.0.0.9\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_other_ip.starts_with("HTTP/1.1 403 Forbidden"));

        // Non-blocked TrustedProxy client succeeds.
        let r_ok = send_raw_http(
            &gw_addr,
            b"GET /ok HTTP/1.1\r\nHost: shop.local\r\nX-Forwarded-For: 203.0.113.10, 10.0.0.9\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_ok.starts_with("HTTP/1.1 200 OK"), "r_ok={r_ok}");
        assert_eq!(captured.lock().await.len(), 1);
        assert_eq!(captured.lock().await[0].path, "/ok");

        let events_jsonl = rt.pop_events_jsonl(16);
        let events: Vec<serde_json::Value> = events_jsonl
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let ip_events: Vec<&serde_json::Value> = events
            .iter()
            .filter(|ev| ev["xdr"]["attributes"]["sink_category"] == "client_ip_blocklist")
            .collect();
        assert_eq!(
            ip_events.len(),
            2,
            "expected exactly 2 client_ip_blocklist events (dedup by client_ip across routes, distinct per IP): {events_jsonl}"
        );
        let ev1 = ip_events[0];
        assert_eq!(ev1["class_uid"], 6003);
        assert_eq!(ev1["blocked"], true);
        assert_eq!(ev1["status"], "blocked");
        assert_eq!(
            ev1["xdr"]["attributes"]["rule_id"],
            "appsec.client_ip_blocked"
        );
        assert_eq!(
            ev1["xdr"]["attributes"]["sink_category"],
            "client_ip_blocklist"
        );
        assert_eq!(ev1["xdr_gateway"]["sink_category"], "client_ip_blocklist");
        assert_eq!(
            ev1["xdr"]["attributes"]["enforcement_action"],
            "block_request"
        );
        assert_eq!(ev1["xdr"]["attributes"]["client.address"], "198.51.100.77");
        assert_eq!(
            ev1["xdr"]["attributes"]["xdr.ext.ip_trust"],
            "trusted_proxy"
        );
        assert_eq!(ev1["xdr"]["attributes"]["http.request.method"], "POST");
        assert_eq!(ev1["xdr"]["attributes"]["url.path"], "/upload");
        assert_eq!(
            ip_events[1]["xdr"]["attributes"]["client.address"],
            "198.51.100.88"
        );

        let _ = shut_tx.send(true);
        let _ = srv.await;
    }

    // Case B: ObserveOnly mode -> 200 OK, OCSF 6003 would_block client_ip_blocklist,
    // AND virtual patch on the same request is still audited with ZERO duplicate IP block events!
    {
        let (up_addr, captured) = spawn_mock_http_upstream().await;
        let (rt, _sk) = build_test_runtime_with_blocked_cidrs(
            "gateway-http",
            AppProtectionMode::ObserveOnly,
            &["198.51.100.0/24"],
        );
        let mut cfg = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &up_addr);
        cfg.trusted_proxies_raw = "127.0.0.1/32,10.0.0.0/8".to_string();
        cfg.trusted_proxies = TrustedProxyExtractor::parse(&cfg.trusted_proxies_raw).unwrap();

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = ln.local_addr().unwrap().to_string();
        let (shut_tx, shut_rx) = watch::channel(false);
        let srv = tokio::spawn(serve_http_listener(
            ln,
            Arc::new(cfg),
            Arc::clone(&rt),
            shut_rx,
        ));

        let vp_body = r#"{"cmd":"__xdr_vpatch_test__"}"#;
        let req = format!(
            "POST /api/run HTTP/1.1\r\n\
             Host: shop.local\r\n\
             X-Forwarded-For: 198.51.100.55, 10.0.0.9\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\
             \r\n\
             {vp_body}",
            vp_body.len()
        );
        let resp = send_raw_http(&gw_addr, req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "ObserveOnly must forward: {resp}"
        );
        assert_eq!(captured.lock().await.len(), 1);

        let events_jsonl = rt.pop_events_jsonl(16);
        let events: Vec<serde_json::Value> = events_jsonl
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let ip_events: Vec<&serde_json::Value> = events
            .iter()
            .filter(|ev| ev["xdr"]["attributes"]["sink_category"] == "client_ip_blocklist")
            .collect();
        assert_eq!(
            ip_events.len(),
            1,
            "ObserveOnly MUST emit exactly 1 client_ip_blocklist event (zero duplicates): {events_jsonl}"
        );
        let ip_ev = ip_events[0];
        assert_eq!(ip_ev["class_uid"], 6003);
        assert_eq!(ip_ev["blocked"], false);
        assert_eq!(ip_ev["status"], "audited");
        assert_eq!(
            ip_ev["xdr"]["attributes"]["enforcement_action"],
            "would_block"
        );
        assert_eq!(
            ip_ev["xdr"]["attributes"]["rule_id"],
            "appsec.client_ip_blocked"
        );
        assert_eq!(ip_ev["xdr_gateway"]["sink_category"], "client_ip_blocklist");
        assert_eq!(
            ip_ev["xdr"]["attributes"]["client.address"],
            "198.51.100.55"
        );

        let vp_ev = events
            .iter()
            .find(|ev| ev["xdr"]["attributes"]["sink_category"] == "virtual_patch")
            .expect("ObserveOnly must still evaluate virtual_patch on same request");
        assert_eq!(vp_ev["class_uid"], 6003);
        assert_eq!(vp_ev["blocked"], false);
        assert_eq!(
            vp_ev["xdr"]["attributes"]["enforcement_action"],
            "would_block"
        );
        assert_eq!(vp_ev["xdr"]["attributes"]["rule_id"], "vp-vpatch-test");

        let _ = shut_tx.send(true);
        let _ = srv.await;
    }

    // Case C: Untrusted private proxy (XDR_TRUSTED_PROXIES unset) with forged X-Forwarded-For
    // -> NEVER blocked (200 OK), degradeReason = "untrusted_xff_proxy_unconfigured"!
    {
        let (up_addr, captured) = spawn_mock_http_upstream().await;
        let (rt, _sk) = build_test_runtime_with_blocked_cidrs(
            "gateway-http",
            AppProtectionMode::Enforcing,
            &["198.51.100.0/24", "127.0.0.1/32"],
        );
        let cfg = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &up_addr);

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = ln.local_addr().unwrap().to_string();
        let (shut_tx, shut_rx) = watch::channel(false);
        let srv = tokio::spawn(serve_http_listener(
            ln,
            Arc::new(cfg),
            Arc::clone(&rt),
            shut_rx,
        ));

        let resp = send_raw_http(
            &gw_addr,
            b"GET /health HTTP/1.1\r\nHost: shop.local\r\nX-Forwarded-For: 198.51.100.99\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "untrusted XFF MUST NEVER trigger client IP block: {resp}"
        );
        assert_eq!(captured.lock().await.len(), 1);
        let health: serde_json::Value = serde_json::from_str(&rt.health_json()).unwrap();
        assert_eq!(health["healthState"], "degraded");
        assert_eq!(health["degradeReason"], "untrusted_xff_proxy_unconfigured");
        assert!(rt.pop_events_jsonl(8).is_empty());

        let _ = shut_tx.send(true);
        let _ = srv.await;
    }

    // Case D: DirectSocket hitting blocked_client_cidrs -> pre-body 403 Forbidden!
    {
        let (up_addr, captured) = spawn_mock_http_upstream().await;
        let (rt, _sk) = build_test_runtime_with_blocked_cidrs(
            "gateway-http",
            AppProtectionMode::Compatible,
            &["127.0.0.1/32"],
        );
        let mut cfg = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &up_addr);
        cfg.max_inspect_body_bytes = 256;

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = ln.local_addr().unwrap().to_string();
        let (shut_tx, shut_rx) = watch::channel(false);
        let srv = tokio::spawn(serve_http_listener(
            ln,
            Arc::new(cfg),
            Arc::clone(&rt),
            shut_rx,
        ));

        let big_body = "D".repeat(4096);
        let req = format!(
            "POST /direct HTTP/1.1\r\nHost: shop.local\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{big_body}",
            big_body.len()
        );
        let resp = send_raw_http(&gw_addr, req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "DirectSocket blocked CIDR must return pre-body 403: {resp}"
        );
        assert!(captured.lock().await.is_empty());

        let ev_jsonl = rt.pop_events_jsonl(8);
        let ev: serde_json::Value = serde_json::from_str(ev_jsonl.lines().next().unwrap()).unwrap();
        assert_eq!(ev["class_uid"], 6003);
        assert_eq!(ev["blocked"], true);
        assert_eq!(
            ev["xdr"]["attributes"]["rule_id"],
            "appsec.client_ip_blocked"
        );
        assert_eq!(
            ev["xdr"]["attributes"]["sink_category"],
            "client_ip_blocklist"
        );
        assert_eq!(ev["xdr"]["attributes"]["xdr.ext.ip_trust"], "direct_socket");
        assert_eq!(ev["xdr"]["attributes"]["client.address"], "127.0.0.1");

        let _ = shut_tx.send(true);
        let _ = srv.await;
    }
}

#[tokio::test]
async fn fastcgi_client_ip_blocklist_pre_body_trusted_proxy_observe_only_untrusted_xff_and_direct_socket()
 {
    // Case A: TrustedProxy (2-hop) hitting blocked_client_cidrs -> inline 403 BEFORE buffering
    // oversize FCGI_STDIN (413 does NOT fire!), socket closes cleanly, dedup_key = client_ip.
    {
        let (up_addr, up_hits) = spawn_mock_fastcgi_upstream().await;
        let (rt, _sk) = build_test_runtime_with_blocked_cidrs(
            "gateway-fastcgi",
            AppProtectionMode::Compatible,
            &["198.51.100.0/24"],
        );
        let mut cfg = GuardConfig::standalone(GuardMode::FastCgi, "127.0.0.1:0", &up_addr);
        cfg.max_inspect_body_bytes = 256;
        cfg.trusted_proxies_raw = "127.0.0.1/32,10.0.0.0/8".to_string();
        cfg.trusted_proxies = TrustedProxyExtractor::parse(&cfg.trusted_proxies_raw).unwrap();

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = ln.local_addr().unwrap().to_string();
        let (shut_tx, shut_rx) = watch::channel(false);
        let srv = tokio::spawn(serve_fastcgi_listener(
            ln,
            Arc::new(cfg),
            Arc::clone(&rt),
            shut_rx,
        ));

        // 1. Oversize FCGI_STDIN pipelined behind FCGI_PARAMS([]) -> 403 wins pre-body!
        {
            let mut conn = TcpStream::connect(&gw_addr).await.unwrap();
            write_fcgi_record(
                &mut conn,
                FCGI_BEGIN_REQUEST,
                1,
                &[0, 1, FCGI_KEEP_CONN, 0, 0, 0, 0, 0],
                Duration::from_secs(3),
            )
            .await
            .unwrap();
            let mut p = Vec::new();
            encode_fcgi_kv(&mut p, "REQUEST_METHOD", "POST");
            encode_fcgi_kv(&mut p, "REQUEST_URI", "/upload.php");
            encode_fcgi_kv(&mut p, "REMOTE_ADDR", "10.0.0.5");
            encode_fcgi_kv(&mut p, "HTTP_X_FORWARDED_FOR", "198.51.100.77, 10.0.0.9");
            write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &p, Duration::from_secs(3))
                .await
                .unwrap();
            write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &[], Duration::from_secs(3))
                .await
                .unwrap();
            write_fcgi_record(
                &mut conn,
                FCGI_STDIN,
                1,
                &vec![b'A'; 4096],
                Duration::from_secs(3),
            )
            .await
            .unwrap();
            write_fcgi_record(&mut conn, FCGI_STDIN, 1, &[], Duration::from_secs(3))
                .await
                .unwrap();
            let (out, st) = read_fcgi_response_stdout(&mut conn, 1).await;
            assert_eq!(st, FCGI_REQUEST_COMPLETE);
            assert!(
                out.contains("Status: 403 Forbidden"),
                "FastCGI pre-body 403 must win over 413: {out}"
            );
            assert!(
                out.contains("request blocked by XDR client IP policy")
                    && out.contains("appsec.client_ip_blocked"),
                "out={out}"
            );
            assert!(
                read_fcgi_record_opt(&mut conn, Duration::from_secs(2))
                    .await
                    .unwrap()
                    .is_none(),
                "socket must close cleanly after pre-body FastCGI 403"
            );
        }

        // 2. Same IP on different route -> deduplicated; second blocked IP -> distinct event.
        for (xff, uri) in [
            ("198.51.100.77, 10.0.0.9", "/other.php"),
            ("198.51.100.88, 10.0.0.9", "/other.php"),
        ] {
            let mut conn = TcpStream::connect(&gw_addr).await.unwrap();
            write_fcgi_record(
                &mut conn,
                FCGI_BEGIN_REQUEST,
                1,
                &[0, 1, 0, 0, 0, 0, 0, 0],
                Duration::from_secs(3),
            )
            .await
            .unwrap();
            let mut p = Vec::new();
            encode_fcgi_kv(&mut p, "REQUEST_METHOD", "GET");
            encode_fcgi_kv(&mut p, "REQUEST_URI", uri);
            encode_fcgi_kv(&mut p, "REMOTE_ADDR", "10.0.0.5");
            encode_fcgi_kv(&mut p, "HTTP_X_FORWARDED_FOR", xff);
            write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &p, Duration::from_secs(3))
                .await
                .unwrap();
            write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &[], Duration::from_secs(3))
                .await
                .unwrap();
            let (out, st) = read_fcgi_response_stdout(&mut conn, 1).await;
            assert_eq!(st, FCGI_REQUEST_COMPLETE);
            assert!(out.contains("Status: 403 Forbidden"), "out={out}");
        }
        assert_eq!(up_hits.load(Ordering::Relaxed), 0);

        let events_jsonl = rt.pop_events_jsonl(16);
        let events: Vec<serde_json::Value> = events_jsonl
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let ip_events: Vec<&serde_json::Value> = events
            .iter()
            .filter(|ev| ev["xdr"]["attributes"]["sink_category"] == "client_ip_blocklist")
            .collect();
        assert_eq!(
            ip_events.len(),
            2,
            "expected exactly 2 FastCGI client_ip_blocklist events: {events_jsonl}"
        );
        let ev1 = ip_events[0];
        assert_eq!(ev1["class_uid"], 6003);
        assert_eq!(ev1["blocked"], true);
        assert_eq!(
            ev1["xdr"]["attributes"]["rule_id"],
            "appsec.client_ip_blocked"
        );
        assert_eq!(
            ev1["xdr"]["attributes"]["sink_category"],
            "client_ip_blocklist"
        );
        assert_eq!(ev1["xdr_gateway"]["sink_category"], "client_ip_blocklist");
        assert_eq!(ev1["xdr"]["attributes"]["client.address"], "198.51.100.77");
        assert_eq!(
            ev1["xdr"]["attributes"]["xdr.ext.ip_trust"],
            "trusted_proxy"
        );
        assert_eq!(ev1["xdr"]["attributes"]["http.request.method"], "POST");
        assert_eq!(ev1["xdr"]["attributes"]["url.path"], "/upload.php");
        assert_eq!(
            ip_events[1]["xdr"]["attributes"]["client.address"],
            "198.51.100.88"
        );

        let _ = shut_tx.send(true);
        let _ = srv.await;
    }

    // Case B: ObserveOnly -> 200 OK, OCSF 6003 would_block client_ip_blocklist + virtual_patch,
    // ZERO duplicate IP block events!
    {
        let (up_addr, up_hits) = spawn_mock_fastcgi_upstream().await;
        let (rt, _sk) = build_test_runtime_with_blocked_cidrs(
            "gateway-fastcgi",
            AppProtectionMode::ObserveOnly,
            &["198.51.100.0/24"],
        );
        let mut cfg = GuardConfig::standalone(GuardMode::FastCgi, "127.0.0.1:0", &up_addr);
        cfg.trusted_proxies_raw = "127.0.0.1/32,10.0.0.0/8".to_string();
        cfg.trusted_proxies = TrustedProxyExtractor::parse(&cfg.trusted_proxies_raw).unwrap();

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = ln.local_addr().unwrap().to_string();
        let (shut_tx, shut_rx) = watch::channel(false);
        let srv = tokio::spawn(serve_fastcgi_listener(
            ln,
            Arc::new(cfg),
            Arc::clone(&rt),
            shut_rx,
        ));

        let mut conn = TcpStream::connect(&gw_addr).await.unwrap();
        write_fcgi_record(
            &mut conn,
            FCGI_BEGIN_REQUEST,
            1,
            &[0, 1, 0, 0, 0, 0, 0, 0],
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let mut p = Vec::new();
        encode_fcgi_kv(&mut p, "REQUEST_METHOD", "POST");
        encode_fcgi_kv(&mut p, "REQUEST_URI", "/api/run.php");
        encode_fcgi_kv(&mut p, "CONTENT_TYPE", "application/json");
        encode_fcgi_kv(&mut p, "REMOTE_ADDR", "10.0.0.5");
        encode_fcgi_kv(&mut p, "HTTP_X_FORWARDED_FOR", "198.51.100.55, 10.0.0.9");
        write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &p, Duration::from_secs(3))
            .await
            .unwrap();
        write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &[], Duration::from_secs(3))
            .await
            .unwrap();
        write_fcgi_record(
            &mut conn,
            FCGI_STDIN,
            1,
            br#"{"cmd":"__xdr_vpatch_test__"}"#,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        write_fcgi_record(&mut conn, FCGI_STDIN, 1, &[], Duration::from_secs(3))
            .await
            .unwrap();
        let (out, st) = read_fcgi_response_stdout(&mut conn, 1).await;
        assert_eq!(st, FCGI_REQUEST_COMPLETE);
        assert!(out.contains("Status: 200 OK"), "ObserveOnly out={out}");
        assert_eq!(up_hits.load(Ordering::Relaxed), 1);

        let events_jsonl = rt.pop_events_jsonl(16);
        let events: Vec<serde_json::Value> = events_jsonl
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let ip_events: Vec<&serde_json::Value> = events
            .iter()
            .filter(|ev| ev["xdr"]["attributes"]["sink_category"] == "client_ip_blocklist")
            .collect();
        assert_eq!(
            ip_events.len(),
            1,
            "FastCGI ObserveOnly MUST emit exactly 1 client_ip_blocklist event: {events_jsonl}"
        );
        assert_eq!(ip_events[0]["class_uid"], 6003);
        assert_eq!(ip_events[0]["blocked"], false);
        assert_eq!(
            ip_events[0]["xdr"]["attributes"]["enforcement_action"],
            "would_block"
        );
        assert_eq!(
            ip_events[0]["xdr"]["attributes"]["rule_id"],
            "appsec.client_ip_blocked"
        );

        let vp_ev = events
            .iter()
            .find(|ev| ev["xdr"]["attributes"]["sink_category"] == "virtual_patch")
            .expect("FastCGI ObserveOnly must still audit virtual_patch on same request");
        assert_eq!(vp_ev["class_uid"], 6003);
        assert_eq!(vp_ev["blocked"], false);
        assert_eq!(
            vp_ev["xdr"]["attributes"]["enforcement_action"],
            "would_block"
        );
        assert_eq!(vp_ev["xdr"]["attributes"]["rule_id"], "vp-vpatch-test");

        let _ = shut_tx.send(true);
        let _ = srv.await;
    }

    // Case C: Untrusted private proxy (trusted_proxies empty) with forged X-Forwarded-For
    // -> 200 OK (NEVER blocked!), degradeReason = "untrusted_xff_proxy_unconfigured"!
    {
        let (up_addr, up_hits) = spawn_mock_fastcgi_upstream().await;
        let (rt, _sk) = build_test_runtime_with_blocked_cidrs(
            "gateway-fastcgi",
            AppProtectionMode::Enforcing,
            &["198.51.100.0/24", "127.0.0.1/32"],
        );
        let cfg = GuardConfig::standalone(GuardMode::FastCgi, "127.0.0.1:0", &up_addr);

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = ln.local_addr().unwrap().to_string();
        let (shut_tx, shut_rx) = watch::channel(false);
        let srv = tokio::spawn(serve_fastcgi_listener(
            ln,
            Arc::new(cfg),
            Arc::clone(&rt),
            shut_rx,
        ));

        let mut conn = TcpStream::connect(&gw_addr).await.unwrap();
        write_fcgi_record(
            &mut conn,
            FCGI_BEGIN_REQUEST,
            1,
            &[0, 1, 0, 0, 0, 0, 0, 0],
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let mut p = Vec::new();
        encode_fcgi_kv(&mut p, "REQUEST_METHOD", "GET");
        encode_fcgi_kv(&mut p, "REQUEST_URI", "/health.php");
        encode_fcgi_kv(&mut p, "REMOTE_ADDR", "198.51.100.99");
        encode_fcgi_kv(&mut p, "HTTP_X_FORWARDED_FOR", "198.51.100.99");
        write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &p, Duration::from_secs(3))
            .await
            .unwrap();
        write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &[], Duration::from_secs(3))
            .await
            .unwrap();
        write_fcgi_record(&mut conn, FCGI_STDIN, 1, &[], Duration::from_secs(3))
            .await
            .unwrap();
        let (out, st) = read_fcgi_response_stdout(&mut conn, 1).await;
        assert_eq!(st, FCGI_REQUEST_COMPLETE);
        assert!(
            out.contains("Status: 200 OK"),
            "FastCGI untrusted XFF MUST NOT block: {out}"
        );
        assert_eq!(up_hits.load(Ordering::Relaxed), 1);

        let health: serde_json::Value = serde_json::from_str(&rt.health_json()).unwrap();
        assert_eq!(health["healthState"], "degraded");
        assert_eq!(health["degradeReason"], "untrusted_xff_proxy_unconfigured");
        assert!(rt.pop_events_jsonl(8).is_empty());

        let _ = shut_tx.send(true);
        let _ = srv.await;
    }

    // Case D: DirectSocket hitting blocked_client_cidrs -> pre-body 403 Forbidden!
    {
        let (up_addr, up_hits) = spawn_mock_fastcgi_upstream().await;
        let (rt, _sk) = build_test_runtime_with_blocked_cidrs(
            "gateway-fastcgi",
            AppProtectionMode::Compatible,
            &["127.0.0.1/32"],
        );
        let mut cfg = GuardConfig::standalone(GuardMode::FastCgi, "127.0.0.1:0", &up_addr);
        cfg.max_inspect_body_bytes = 256;

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = ln.local_addr().unwrap().to_string();
        let (shut_tx, shut_rx) = watch::channel(false);
        let srv = tokio::spawn(serve_fastcgi_listener(
            ln,
            Arc::new(cfg),
            Arc::clone(&rt),
            shut_rx,
        ));

        let mut conn = TcpStream::connect(&gw_addr).await.unwrap();
        write_fcgi_record(
            &mut conn,
            FCGI_BEGIN_REQUEST,
            1,
            &[0, 1, FCGI_KEEP_CONN, 0, 0, 0, 0, 0],
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let mut p = Vec::new();
        encode_fcgi_kv(&mut p, "REQUEST_METHOD", "POST");
        encode_fcgi_kv(&mut p, "REQUEST_URI", "/direct.php");
        write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &p, Duration::from_secs(3))
            .await
            .unwrap();
        write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &[], Duration::from_secs(3))
            .await
            .unwrap();
        write_fcgi_record(
            &mut conn,
            FCGI_STDIN,
            1,
            &vec![b'D'; 4096],
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let (out, st) = read_fcgi_response_stdout(&mut conn, 1).await;
        assert_eq!(st, FCGI_REQUEST_COMPLETE);
        assert!(
            out.contains("Status: 403 Forbidden"),
            "FastCGI DirectSocket blocked CIDR must return pre-body 403: {out}"
        );
        assert_eq!(up_hits.load(Ordering::Relaxed), 0);

        let ev_jsonl = rt.pop_events_jsonl(8);
        let ev: serde_json::Value = serde_json::from_str(ev_jsonl.lines().next().unwrap()).unwrap();
        assert_eq!(ev["class_uid"], 6003);
        assert_eq!(ev["blocked"], true);
        assert_eq!(
            ev["xdr"]["attributes"]["rule_id"],
            "appsec.client_ip_blocked"
        );
        assert_eq!(
            ev["xdr"]["attributes"]["sink_category"],
            "client_ip_blocklist"
        );
        assert_eq!(ev["xdr"]["attributes"]["xdr.ext.ip_trust"], "direct_socket");
        assert_eq!(ev["xdr"]["attributes"]["client.address"], "127.0.0.1");

        let _ = shut_tx.send(true);
        let _ = srv.await;
    }
}

#[tokio::test]
async fn scoped_dsse_service_and_group_policy_hot_apply_and_cli_group_fail_closed() {
    let (up_addr, _captured) = spawn_mock_http_upstream().await;
    let (sk, trust_json) = test_trust_and_key();

    let mut cfg = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &up_addr);
    cfg.service_name = "crm/espocrm".to_string();
    cfg.group = Some("dmz-web".to_string());
    cfg.trust_state_json = trust_json;
    cfg.trusted_proxies_raw = "127.0.0.1/32,10.0.0.0/8".to_string();
    cfg.trusted_proxies = TrustedProxyExtractor::parse(&cfg.trusted_proxies_raw).unwrap();

    let mut rasp_cfg = cfg.to_rasp_config().unwrap();
    assert_eq!(
        rasp_cfg.labels.get("group").map(String::as_str),
        Some("dmz-web")
    );
    assert_eq!(rasp_cfg.trusted_proxies, "127.0.0.1/32,10.0.0.0/8");
    rasp_cfg.data_sink = "none".to_string();
    let rt = RaspRuntime::new(rasp_cfg).unwrap();
    assert_eq!(rt.effective_group(), "dmz-web");

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = ln.local_addr().unwrap().to_string();
    let (shut_tx, shut_rx) = watch::channel(false);
    let srv = tokio::spawn(serve_http_listener(
        ln,
        Arc::new(cfg),
        Arc::clone(&rt),
        shut_rx,
    ));

    // 1. Mismatched `service:` and `group:` DSSE bundles MUST be rejected fail-closed!
    let wrong_svc = sign_scoped_app_policy_with_blocked_cidrs(
        &sk,
        "service:other/app",
        20,
        AppProtectionMode::Enforcing,
        &["198.51.100.0/24"],
    );
    assert!(
        rt.apply_policy_dsse(&wrong_svc, None).is_err(),
        "mismatched service scope must be rejected"
    );
    let wrong_grp = sign_scoped_app_policy_with_blocked_cidrs(
        &sk,
        "group:other-group",
        20,
        AppProtectionMode::Enforcing,
        &["198.51.100.0/24"],
    );
    assert!(
        rt.apply_policy_dsse(&wrong_grp, None).is_err(),
        "mismatched group scope must be rejected"
    );
    assert_eq!(rt.applied_app_policy_version(), 0);

    // 2. Matching `service:crm/espocrm` DSSE bundle hot-applies and immediately enforces blocklist.
    let match_svc = sign_scoped_app_policy_with_blocked_cidrs(
        &sk,
        "service:crm/espocrm",
        20,
        AppProtectionMode::Compatible,
        &["198.51.100.0/24"],
    );
    assert_eq!(rt.apply_policy_dsse(&match_svc, None).unwrap(), 20);
    let r_svc = send_raw_http(
        &gw_addr,
        b"GET /crm HTTP/1.1\r\nHost: crm.local\r\nX-Forwarded-For: 198.51.100.77, 10.0.0.9\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r_svc.starts_with("HTTP/1.1 403 Forbidden"),
        "service-scoped DSSE hot-apply failed to block: {r_svc}"
    );
    let _ = rt.pop_events_jsonl(8);

    // 3. Matching `group:dmz-web` DSSE bundle (v21) hot-applies and updates policy to ObserveOnly
    //    blocking 203.0.113.0/24.
    let match_grp = sign_scoped_app_policy_with_blocked_cidrs(
        &sk,
        "group:dmz-web",
        21,
        AppProtectionMode::ObserveOnly,
        &["203.0.113.0/24"],
    );
    assert_eq!(rt.apply_policy_dsse(&match_grp, None).unwrap(), 21);
    let r_grp = send_raw_http(
        &gw_addr,
        b"GET /crm HTTP/1.1\r\nHost: crm.local\r\nX-Forwarded-For: 203.0.113.5, 10.0.0.9\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r_grp.starts_with("HTTP/1.1 200 OK"),
        "group-scoped ObserveOnly DSSE hot-apply must forward: {r_grp}"
    );
    let grp_jsonl = rt.pop_events_jsonl(8);
    let grp_ev: serde_json::Value =
        serde_json::from_str(grp_jsonl.lines().next().unwrap()).unwrap();
    assert_eq!(grp_ev["class_uid"], 6003);
    assert_eq!(grp_ev["blocked"], false);
    assert_eq!(
        grp_ev["xdr"]["attributes"]["enforcement_action"],
        "would_block"
    );
    assert_eq!(
        grp_ev["xdr"]["attributes"]["sink_category"],
        "client_ip_blocklist"
    );
    assert_eq!(grp_ev["xdr"]["attributes"]["client.address"], "203.0.113.5");

    let _ = shut_tx.send(true);
    let _ = srv.await;

    // 4. Real CLI binary fails closed on invalid `XDR_GROUP` environment values.
    for bad_group in ["fleet", "bad*group", "a:b", " padded "] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_xdr-gateway-guard"))
            .env("XDR_GROUP", bad_group)
            .env("XDR_CONTROL_MODE", "static")
            .env("XDR_DATA_SINK", "jsonl")
            .output()
            .expect("spawn xdr-gateway-guard");
        assert!(
            !out.status.success(),
            "xdr-gateway-guard MUST fail closed on invalid XDR_GROUP={bad_group:?}"
        );
    }
}

#[tokio::test]
async fn r2b_high_01_gateway_single_snapshot_audit_only_ip_block_plus_enforcing_vpatch() {
    let build_audit_ip_runtime = |runtime_kind: &str| -> Arc<RaspRuntime> {
        let (sk, trust_json) = test_trust_and_key();
        let rt = RaspRuntime::new(RaspConfig {
            agent_id: "gw-r2b-agent".to_string(),
            service_name: "retail/catalog".to_string(),
            service_version: "0.1.0".to_string(),
            runtime_kind: runtime_kind.to_string(),
            hostname: "gw-node-r2b".to_string(),
            control_mode: "static".to_string(),
            data_sink: "none".to_string(),
            trust_state_json: trust_json,
            ..Default::default()
        })
        .unwrap();

        let raw_policy = serde_json::json!({
            "version": 10,
            "mode": "compatible",
            "blocked_client_cidrs": ["198.51.100.0/24"],
            "sinks": {
                "sql": true,
                "command": true,
                "file_path": true,
                "ssrf": true,
                "virtual_patches": true
            },
            "runtime_overrides": {
                "detector_modes": {
                    "appsec.client_ip_blocked": "audit_only"
                }
            },
            "virtual_patches": [
                {
                    "id": "vp-vpatch-test",
                    "ioa_id": "IOA-APP-VPATCH-TEST",
                    "enabled": true,
                    "targets": ["path", "query", "header", "param"],
                    "literals": ["__xdr_vpatch_test__"],
                    "block_in_compatible": true,
                    "http_status": 403
                }
            ]
        })
        .to_string();
        let bundle = PolicyBundlePayload {
            scope: "fleet".to_string(),
            policy_kind: POLICY_KIND_APP.to_string(),
            policy_version: 10,
            key_epoch: 1,
            raw_policy,
        };
        let env = seal_policy_bundle(&bundle, &sk).unwrap();
        let dsse_json = DsseDoc::from_pb(&env).to_json_string().unwrap();
        rt.apply_policy_dsse(&dsse_json, None).unwrap();
        rt
    };

    // 1. HTTP gateway: AuditOnly IP block + enforcing virtual patch -> 403 + BOTH events!
    {
        let (up_addr, captured) = spawn_mock_http_upstream().await;
        let rt = build_audit_ip_runtime("gateway-http");
        let mut cfg = GuardConfig::standalone(GuardMode::Http, "127.0.0.1:0", &up_addr);
        cfg.trusted_proxies_raw = "127.0.0.1/32,10.0.0.0/8".to_string();
        cfg.trusted_proxies = TrustedProxyExtractor::parse(&cfg.trusted_proxies_raw).unwrap();

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = ln.local_addr().unwrap().to_string();
        let (shut_tx, shut_rx) = watch::channel(false);
        let srv = tokio::spawn(serve_http_listener(
            ln,
            Arc::new(cfg),
            Arc::clone(&rt),
            shut_rx,
        ));

        let resp = send_raw_http(
            &gw_addr,
            b"POST /api/search HTTP/1.1\r\n\
              Host: shop.local\r\n\
              X-Forwarded-For: 198.51.100.77, 10.0.0.9\r\n\
              Content-Type: application/json\r\n\
              Content-Length: 31\r\n\
              Connection: close\r\n\
              \r\n\
              {\"query\":\"__xdr_vpatch_test__\"}",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "HTTP AuditOnly IP + enforcing vpatch must return 403: {resp}"
        );
        assert!(resp.contains("vp-vpatch-test"), "resp={resp}");
        assert!(
            captured.lock().await.is_empty(),
            "blocked request must never reach upstream"
        );

        let events_jsonl = rt.pop_events_jsonl(16);
        let events: Vec<serde_json::Value> = events_jsonl
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(
            events.len(),
            2,
            "HTTP must emit BOTH IP audit and virtual-patch block events: {events_jsonl}"
        );
        let ip_ev = events
            .iter()
            .find(|ev| ev["xdr"]["attributes"]["sink_category"] == "client_ip_blocklist")
            .expect("missing HTTP client_ip_blocklist audit event");
        assert_eq!(ip_ev["class_uid"], 6003);
        assert_eq!(ip_ev["blocked"], false);
        assert_eq!(ip_ev["xdr"]["attributes"]["enforcement_action"], "audit");
        assert_eq!(
            ip_ev["xdr"]["attributes"]["rule_id"],
            "appsec.client_ip_blocked"
        );

        let vp_ev = events
            .iter()
            .find(|ev| ev["xdr"]["attributes"]["sink_category"] == "virtual_patch")
            .expect("missing HTTP virtual_patch block event");
        assert_eq!(vp_ev["class_uid"], 6003);
        assert_eq!(vp_ev["blocked"], true);
        assert_eq!(
            vp_ev["xdr"]["attributes"]["enforcement_action"],
            "block_request"
        );
        assert_eq!(vp_ev["xdr"]["attributes"]["rule_id"], "vp-vpatch-test");

        let _ = shut_tx.send(true);
        let _ = srv.await;
    }

    // 2. FastCGI gateway: AuditOnly IP block + enforcing virtual patch -> 403 + BOTH events!
    {
        let (up_addr, up_hits) = spawn_mock_fastcgi_upstream().await;
        let rt = build_audit_ip_runtime("gateway-fastcgi");
        let mut cfg = GuardConfig::standalone(GuardMode::FastCgi, "127.0.0.1:0", &up_addr);
        cfg.trusted_proxies_raw = "127.0.0.1/32,10.0.0.0/8".to_string();
        cfg.trusted_proxies = TrustedProxyExtractor::parse(&cfg.trusted_proxies_raw).unwrap();

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gw_addr = ln.local_addr().unwrap().to_string();
        let (shut_tx, shut_rx) = watch::channel(false);
        let srv = tokio::spawn(serve_fastcgi_listener(
            ln,
            Arc::new(cfg),
            Arc::clone(&rt),
            shut_rx,
        ));

        let mut conn = TcpStream::connect(&gw_addr).await.unwrap();
        write_fcgi_record(
            &mut conn,
            FCGI_BEGIN_REQUEST,
            1,
            &[0, 1, 0, 0, 0, 0, 0, 0],
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        let mut p = Vec::new();
        encode_fcgi_kv(&mut p, "REQUEST_METHOD", "POST");
        encode_fcgi_kv(&mut p, "REQUEST_URI", "/api/run.php");
        encode_fcgi_kv(&mut p, "CONTENT_TYPE", "application/json");
        encode_fcgi_kv(&mut p, "REMOTE_ADDR", "10.0.0.5");
        encode_fcgi_kv(&mut p, "HTTP_X_FORWARDED_FOR", "198.51.100.77, 10.0.0.9");
        write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &p, Duration::from_secs(3))
            .await
            .unwrap();
        write_fcgi_record(&mut conn, FCGI_PARAMS, 1, &[], Duration::from_secs(3))
            .await
            .unwrap();
        write_fcgi_record(
            &mut conn,
            FCGI_STDIN,
            1,
            br#"{"cmd":"__xdr_vpatch_test__"}"#,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        write_fcgi_record(&mut conn, FCGI_STDIN, 1, &[], Duration::from_secs(3))
            .await
            .unwrap();
        let (out, st) = read_fcgi_response_stdout(&mut conn, 1).await;
        assert_eq!(st, FCGI_REQUEST_COMPLETE);
        assert!(
            out.contains("Status: 403 Forbidden") && out.contains("vp-vpatch-test"),
            "FastCGI AuditOnly IP + enforcing vpatch must return 403: {out}"
        );
        assert_eq!(up_hits.load(Ordering::Relaxed), 0);

        let events_jsonl = rt.pop_events_jsonl(16);
        let events: Vec<serde_json::Value> = events_jsonl
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(
            events.len(),
            2,
            "FastCGI must emit BOTH IP audit and virtual-patch block events: {events_jsonl}"
        );
        let ip_ev = events
            .iter()
            .find(|ev| ev["xdr"]["attributes"]["sink_category"] == "client_ip_blocklist")
            .expect("missing FastCGI client_ip_blocklist audit event");
        assert_eq!(ip_ev["class_uid"], 6003);
        assert_eq!(ip_ev["blocked"], false);
        assert_eq!(ip_ev["xdr"]["attributes"]["enforcement_action"], "audit");
        assert_eq!(
            ip_ev["xdr"]["attributes"]["rule_id"],
            "appsec.client_ip_blocked"
        );

        let vp_ev = events
            .iter()
            .find(|ev| ev["xdr"]["attributes"]["sink_category"] == "virtual_patch")
            .expect("missing FastCGI virtual_patch block event");
        assert_eq!(vp_ev["class_uid"], 6003);
        assert_eq!(vp_ev["blocked"], true);
        assert_eq!(
            vp_ev["xdr"]["attributes"]["enforcement_action"],
            "block_request"
        );
        assert_eq!(vp_ev["xdr"]["attributes"]["rule_id"], "vp-vpatch-test");

        let _ = shut_tx.send(true);
        let _ = srv.await;
    }
}
