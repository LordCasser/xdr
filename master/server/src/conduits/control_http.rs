//! Southbound Control HTTPS-JSON conduit (`/v1/xdr/{enroll,poll,receipts}`) sharing the exact
//! same `MasterState` authorization & mTLS `cert_fp <-> agent_id` identity gate as `control_grpc.rs`.

use std::sync::Arc;
use std::time::Duration;

use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use xdr_proto::openc2::{
    HttpEnrollRequest, HttpEnrollResponse, HttpPollRequest, HttpPollResponse, HttpReceiptsRequest,
    HttpReceiptsResponse,
};
use xdr_proto::pb;

use crate::conduits::tls_util::{ConduitAcceptor, HTTP_HEADER_READ_TIMEOUT, PeerIdentity};
use crate::fleet::RegistrationInput;
use crate::state::MasterState;

const MAX_CONTROL_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024;
const CONTROL_HTTP_READ_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CONTROL_HTTP_CONNS: usize = 2_048;

/// Serves `/v1/xdr/{enroll,poll,receipts}` over HTTP/1.1 (with Fleet mTLS when configured),
/// bounded by its own independent connection semaphore and HTTP header timeout.
pub async fn serve_control_http(
    listener: TcpListener,
    acceptor: ConduitAcceptor,
    state: Arc<MasterState>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let conn_sem = Arc::new(Semaphore::new(MAX_CONTROL_HTTP_CONNS));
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
                let state = state.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(stream) = acceptor.accept(tcp, remote_addr).await else {
                        return;
                    };
                    let peer = stream.identity().clone();
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let state = state.clone();
                        let peer = peer.clone();
                        async move { Ok::<_, hyper::Error>(handle_control_http(req, peer, state).await) }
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

async fn handle_control_http(
    req: Request<Incoming>,
    peer: PeerIdentity,
    state: Arc<MasterState>,
) -> Response<Full<Bytes>> {
    if req.method() != Method::POST {
        return json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            r#"{"error":"POST required"}"#,
        );
    }
    let path = req.uri().path().to_string();
    let sender_hint = req
        .headers()
        .get("x-xdr-sender-id")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);

    let body = match read_bounded_body(req.into_body(), MAX_CONTROL_HTTP_BODY_BYTES).await {
        Ok(b) => b,
        Err((status, msg)) => {
            return json_response(status, &serde_json::json!({ "error": msg }).to_string());
        }
    };

    match path.as_str() {
        "/v1/xdr/enroll" => {
            let enroll: HttpEnrollRequest = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": format!("invalid enroll JSON: {e}") })
                            .to_string(),
                    );
                }
            };
            let probe_layer = parse_probe_layer_str(&enroll.probe_layer);
            let input = RegistrationInput {
                requested_agent_id: None,
                hostname: enroll.hostname,
                os: enroll.os,
                ip_addrs: enroll.ip_addrs,
                agent_version: enroll.agent_version,
                arch: enroll.arch,
                probe_layer,
                runtime_kind: enroll.runtime_kind,
                app_name: enroll.app_name,
                labels: enroll.labels,
            };
            match state.handle_register(&peer, input) {
                Ok(bundle) => {
                    let resp = HttpEnrollResponse {
                        agent_id: bundle.agent_id,
                        command_signer_hex: None,
                        trust_rotation_dsse: bundle.trust_rotation_dsse,
                        config_bundle_dsse: bundle.config_bundle_dsse,
                        policy_bundle_dsse: bundle.policy_bundle_dsse,
                        release_manifest_dsse: None,
                        app_policy_bundle_dsse: bundle.app_policy_bundle_dsse,
                        network_policy_bundle_dsse: bundle.network_policy_bundle_dsse,
                        workload_isolated: bundle.workload_isolated,
                        poll_interval_secs: Some(state.config.keepalive_interval_secs.min(60)),
                    };
                    json_response(
                        StatusCode::OK,
                        &serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into()),
                    )
                }
                Err(e) => json_response(
                    e.http_status(),
                    &serde_json::json!({ "error": e.message() }).to_string(),
                ),
            }
        }
        "/v1/xdr/poll" => {
            let poll: HttpPollRequest = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": format!("invalid poll JSON: {e}") })
                            .to_string(),
                    );
                }
            };
            // Merge top-level poll version counters into health JSON if not already present
            let mut merged_health = poll
                .health
                .unwrap_or_else(|| serde_json::Value::Object(serde_json::Map::new()));
            if let Some(obj) = merged_health.as_object_mut() {
                obj.entry("config_version")
                    .or_insert_with(|| serde_json::Value::from(poll.config_version));
                obj.entry("policy_version")
                    .or_insert_with(|| serde_json::Value::from(poll.policy_version));
                obj.entry("app_policy_version")
                    .or_insert_with(|| serde_json::Value::from(poll.app_policy_version));
                obj.entry("network_policy_version")
                    .or_insert_with(|| serde_json::Value::from(poll.network_policy_version));
                obj.entry("signer_key_epoch")
                    .or_insert_with(|| serde_json::Value::from(poll.signer_key_epoch));
                obj.entry("root_trust_version")
                    .or_insert_with(|| serde_json::Value::from(poll.root_trust_version));
            }
            match state
                .handle_health_or_poll(&peer, &poll.agent_id, Some(&merged_health), true)
                .await
            {
                Ok(bundle) => {
                    let resp = HttpPollResponse {
                        commands: bundle.commands,
                        trust_rotation_dsse: bundle.trust_rotation_dsse,
                        config_bundle_dsse: bundle.config_bundle_dsse,
                        policy_bundle_dsse: bundle.policy_bundle_dsse,
                        release_manifest_dsse: None,
                        app_policy_bundle_dsse: bundle.app_policy_bundle_dsse,
                        network_policy_bundle_dsse: bundle.network_policy_bundle_dsse,
                        workload_isolated: bundle.workload_isolated.then_some(true),
                        next_poll_secs: Some(state.config.keepalive_interval_secs.min(60)),
                    };
                    json_response(
                        StatusCode::OK,
                        &serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into()),
                    )
                }
                Err(e) => json_response(
                    e.http_status(),
                    &serde_json::json!({ "error": e.message() }).to_string(),
                ),
            }
        }
        "/v1/xdr/receipts" => {
            let req_body: HttpReceiptsRequest = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": format!("invalid receipts JSON: {e}") })
                            .to_string(),
                    );
                }
            };
            // Verify caller matches top-level agent_id when mTLS is enabled
            {
                let fleet = state.fleet.lock().unwrap();
                if let Err(e) = fleet.verify_direct_peer_binding(&peer, &req_body.agent_id) {
                    state
                        .metrics
                        .control_auth_failures
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return json_response(
                        StatusCode::FORBIDDEN,
                        &serde_json::json!({ "error": e }).to_string(),
                    );
                }
            }
            let mut acked = Vec::new();
            let mut rejected = Vec::new();
            for receipt in req_body.receipts {
                let cmd_id = receipt.command_id.clone();
                match state.handle_receipt(
                    &peer,
                    sender_hint.as_deref().or(Some(req_body.agent_id.as_str())),
                    receipt,
                ) {
                    Ok(true) => acked.push(cmd_id),
                    Ok(false) => rejected.push(cmd_id),
                    Err(e) => {
                        return json_response(
                            e.http_status(),
                            &serde_json::json!({ "error": e.message() }).to_string(),
                        );
                    }
                }
            }
            let resp = HttpReceiptsResponse {
                acked_command_ids: acked,
                rejected_command_ids: rejected,
            };
            json_response(
                StatusCode::OK,
                &serde_json::to_string(&resp).unwrap_or_else(|_| "{}".into()),
            )
        }
        _ => json_response(StatusCode::NOT_FOUND, r#"{"error":"not found"}"#),
    }
}

fn parse_probe_layer_str(raw: &str) -> i32 {
    match raw.trim().to_ascii_lowercase().as_str() {
        "host" | "probe_layer_host" | "1" => pb::ProbeLayer::Host as i32,
        "application" | "app" | "rasp" | "probe_layer_application" | "2" => {
            pb::ProbeLayer::Application as i32
        }
        "network" | "ndr" | "probe_layer_network" | "3" => pb::ProbeLayer::Network as i32,
        "cloud" | "probe_layer_cloud" | "4" => pb::ProbeLayer::Cloud as i32,
        "master" | "probe_layer_master" | "5" => pb::ProbeLayer::Master as i32,
        _ => pb::ProbeLayer::Unspecified as i32,
    }
}

pub(crate) async fn read_bounded_body(
    mut body: Incoming,
    max_bytes: usize,
) -> Result<Vec<u8>, (StatusCode, String)> {
    let mut out = Vec::new();
    tokio::time::timeout(CONTROL_HTTP_READ_TIMEOUT, async {
        while let Some(frame_res) = body.frame().await {
            let frame = frame_res
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("body read failed: {e}")))?;
            if let Some(chunk) = frame.data_ref() {
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    return Err((
                        StatusCode::PAYLOAD_TOO_LARGE,
                        format!("body exceeded limit of {max_bytes} bytes"),
                    ));
                }
                out.extend_from_slice(chunk);
            }
        }
        Ok(out)
    })
    .await
    .map_err(|_| (StatusCode::REQUEST_TIMEOUT, "request body timed out".into()))?
}

fn json_response(status: StatusCode, body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}
