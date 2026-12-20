//! Dedicated Management Admin HTTP/HTTPS conduit (defaults to `127.0.0.1`, fail-closed on
//! non-loopback without TLS + auth; constant-time Bearer token and/or disjoint Admin CA).
//!
//! Endpoints:
//! - `POST /v1/admin/rollouts`
//! - `POST /v1/admin/commands`
//! - `POST /v1/admin/trust`
//! - `POST /v1/admin/artifacts/issue-token`
//! - `POST /v1/admin/fleet/verified-ip`
//! - `POST /v1/admin/lifecycle/{decommission,maintenance,clear}`
//! - `GET  /v1/admin/{fleet,rollouts,incidents,watchdog,metrics,routes}`

use std::sync::Arc;

use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use xdr_proto::dsse::DsseDoc;

use crate::conduits::artifact_http::IssueTokenRequest;
use crate::conduits::control_http::read_bounded_body;
use crate::conduits::tls_util::{
    ConduitAcceptor, HTTP_HEADER_READ_TIMEOUT, PeerIdentity, constant_time_eq, unix_now_ms,
};
use crate::config::parse_canonical_ip;
use crate::rollout::RolloutSubmission;
use crate::state::MasterState;

const MAX_ADMIN_BODY_BYTES: usize = 8 * 1024 * 1024;
/// Independent per-conduit connection limit for the Management Admin API listener.
const MAX_ADMIN_CONNS: usize = 128;

#[derive(Deserialize)]
struct VerifiedIpBody {
    agent_id: String,
    #[serde(default)]
    verified_ip: Option<String>,
}

#[derive(Deserialize)]
struct DecommissionBody {
    agent_id: String,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
struct MaintenanceBody {
    agent_id: String,
    #[serde(default)]
    reason: String,
    duration_secs: u64,
}

#[derive(Deserialize)]
struct ClearLifecycleBody {
    agent_id: String,
}

/// Serves the dedicated Management Admin API listener with its own isolated connection
/// semaphore and HTTP header timeout.
pub async fn serve_admin_http(
    listener: TcpListener,
    acceptor: ConduitAcceptor,
    state: Arc<MasterState>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let conn_sem = Arc::new(Semaphore::new(MAX_ADMIN_CONNS));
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
                        async move { Ok::<_, hyper::Error>(handle_admin_request(req, peer, state).await) }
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

async fn handle_admin_request(
    req: Request<Incoming>,
    peer: PeerIdentity,
    state: Arc<MasterState>,
) -> Response<Full<Bytes>> {
    // Enforce configured Admin authentication on EVERY request!
    if let Err((status, msg)) = verify_admin_auth(&req, &peer, &state) {
        return json_resp(status, &serde_json::json!({ "error": msg }).to_string());
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();

    match (method, path.as_str()) {
        (Method::GET, "/v1/admin/fleet") => {
            let probes = state.probe_snapshot();
            json_resp(
                StatusCode::OK,
                &serde_json::to_string(&probes).unwrap_or_else(|_| "[]".into()),
            )
        }
        (Method::GET, "/v1/admin/rollouts") => {
            let rollouts = state.rollout.lock().unwrap().all_rollouts();
            json_resp(
                StatusCode::OK,
                &serde_json::to_string(&rollouts).unwrap_or_else(|_| "[]".into()),
            )
        }
        (Method::GET, "/v1/admin/incidents") => {
            let incidents = state.recent_incidents();
            json_resp(
                StatusCode::OK,
                &serde_json::to_string(&incidents).unwrap_or_else(|_| "[]".into()),
            )
        }
        (Method::GET, "/v1/admin/watchdog") => {
            let alerts = state.recent_watchdog_alerts();
            json_resp(
                StatusCode::OK,
                &serde_json::to_string(&alerts).unwrap_or_else(|_| "[]".into()),
            )
        }
        (Method::GET, "/v1/admin/metrics") => {
            let snap = state.metrics_snapshot().await;
            json_resp(
                StatusCode::OK,
                &serde_json::to_string(&snap).unwrap_or_else(|_| "{}".into()),
            )
        }
        (Method::GET, "/v1/admin/routes") => {
            let routes = state.cascade.lock().unwrap().routes_snapshot();
            json_resp(
                StatusCode::OK,
                &serde_json::to_string(&routes).unwrap_or_else(|_| "[]".into()),
            )
        }
        (Method::POST, "/v1/admin/rollouts") => {
            let body = match read_bounded_body(req.into_body(), MAX_ADMIN_BODY_BYTES).await {
                Ok(b) => b,
                Err((st, msg)) => {
                    return json_resp(st, &serde_json::json!({ "error": msg }).to_string());
                }
            };
            let sub: RolloutSubmission = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": format!("invalid rollout JSON: {e}") })
                            .to_string(),
                    );
                }
            };
            match state.submit_rollout(sub) {
                Ok(rec) => json_resp(
                    StatusCode::OK,
                    &serde_json::to_string(&rec).unwrap_or_else(|_| "{}".into()),
                ),
                Err(e) => json_resp(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": e }).to_string(),
                ),
            }
        }
        (Method::POST, "/v1/admin/commands") => {
            let body = match read_bounded_body(req.into_body(), MAX_ADMIN_BODY_BYTES).await {
                Ok(b) => b,
                Err((st, msg)) => {
                    return json_resp(st, &serde_json::json!({ "error": msg }).to_string());
                }
            };
            let doc: DsseDoc = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": format!("invalid DSSE command JSON: {e}") })
                            .to_string(),
                    );
                }
            };
            match state.submit_command(doc) {
                Ok(dispatched) => json_resp(
                    StatusCode::OK,
                    &serde_json::to_string(&dispatched).unwrap_or_else(|_| "{}".into()),
                ),
                Err(e) => json_resp(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": e }).to_string(),
                ),
            }
        }
        (Method::POST, "/v1/admin/trust") => {
            let body = match read_bounded_body(req.into_body(), MAX_ADMIN_BODY_BYTES).await {
                Ok(b) => b,
                Err((st, msg)) => {
                    return json_resp(st, &serde_json::json!({ "error": msg }).to_string());
                }
            };
            let doc: DsseDoc = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": format!("invalid DSSE trust JSON: {e}") })
                            .to_string(),
                    );
                }
            };
            match state.submit_trust_rotation(doc) {
                Ok(summary) => json_resp(
                    StatusCode::OK,
                    &serde_json::json!({
                        "mode": summary.mode,
                        "root_version": summary.root_version,
                        "command_key_epoch": summary.command_key_epoch,
                    })
                    .to_string(),
                ),
                Err(e) => json_resp(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": e }).to_string(),
                ),
            }
        }
        (Method::POST, "/v1/admin/artifacts/issue-token") => {
            let body = match read_bounded_body(req.into_body(), MAX_ADMIN_BODY_BYTES).await {
                Ok(b) => b,
                Err((st, msg)) => {
                    return json_resp(st, &serde_json::json!({ "error": msg }).to_string());
                }
            };
            let req_body: IssueTokenRequest = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": format!("invalid issue-token JSON: {e}") })
                            .to_string(),
                    );
                }
            };
            match state.artifacts.issue_token(req_body) {
                Ok(issued) => json_resp(
                    StatusCode::OK,
                    &serde_json::to_string(&issued).unwrap_or_else(|_| "{}".into()),
                ),
                Err(e) => json_resp(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": e }).to_string(),
                ),
            }
        }
        (Method::POST, "/v1/admin/fleet/verified-ip") => {
            let body = match read_bounded_body(req.into_body(), MAX_ADMIN_BODY_BYTES).await {
                Ok(b) => b,
                Err((st, msg)) => {
                    return json_resp(st, &serde_json::json!({ "error": msg }).to_string());
                }
            };
            let req_body: VerifiedIpBody = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": format!("invalid verified-ip JSON: {e}") })
                            .to_string(),
                    );
                }
            };
            let parsed_ip = match req_body
                .verified_ip
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => match parse_canonical_ip(raw) {
                    Some(ip) => Some(ip),
                    None => {
                        return json_resp(
                            StatusCode::BAD_REQUEST,
                            &serde_json::json!({ "error": format!("invalid verified_ip {raw:?}") })
                                .to_string(),
                        );
                    }
                },
                None => None,
            };
            match state
                .fleet
                .lock()
                .unwrap()
                .set_verified_ip(&req_body.agent_id, parsed_ip)
            {
                Ok(()) => json_resp(
                    StatusCode::OK,
                    &serde_json::json!({
                        "status": "ok",
                        "agent_id": req_body.agent_id,
                        "verified_ip": parsed_ip.map(|ip| ip.to_string()),
                    })
                    .to_string(),
                ),
                Err(e) => json_resp(
                    StatusCode::NOT_FOUND,
                    &serde_json::json!({ "error": e }).to_string(),
                ),
            }
        }
        (Method::POST, "/v1/admin/lifecycle/decommission") => {
            let body = match read_bounded_body(req.into_body(), MAX_ADMIN_BODY_BYTES).await {
                Ok(b) => b,
                Err((st, msg)) => {
                    return json_resp(st, &serde_json::json!({ "error": msg }).to_string());
                }
            };
            let req_body: DecommissionBody = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": format!("invalid decommission JSON: {e}") })
                            .to_string(),
                    );
                }
            };
            let now = unix_now_ms();
            let res = state.cascade.lock().unwrap().lifecycle.set_decommissioned(
                &req_body.agent_id,
                req_body.reason,
                now,
            );
            match res {
                Ok(()) => json_resp(
                    StatusCode::OK,
                    &serde_json::json!({ "status": "decommissioned", "agent_id": req_body.agent_id })
                        .to_string(),
                ),
                Err(e) => json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &serde_json::json!({ "error": e }).to_string(),
                ),
            }
        }
        (Method::POST, "/v1/admin/lifecycle/maintenance") => {
            let body = match read_bounded_body(req.into_body(), MAX_ADMIN_BODY_BYTES).await {
                Ok(b) => b,
                Err((st, msg)) => {
                    return json_resp(st, &serde_json::json!({ "error": msg }).to_string());
                }
            };
            let req_body: MaintenanceBody = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": format!("invalid maintenance JSON: {e}") })
                            .to_string(),
                    );
                }
            };
            let until_ms =
                unix_now_ms().saturating_add(req_body.duration_secs.saturating_mul(1000));
            let res = state.cascade.lock().unwrap().lifecycle.set_maintenance(
                &req_body.agent_id,
                req_body.reason,
                until_ms,
            );
            match res {
                Ok(()) => json_resp(
                    StatusCode::OK,
                    &serde_json::json!({
                        "status": "maintenance",
                        "agent_id": req_body.agent_id,
                        "until_ms": until_ms,
                    })
                    .to_string(),
                ),
                Err(e) => json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &serde_json::json!({ "error": e }).to_string(),
                ),
            }
        }
        (Method::POST, "/v1/admin/lifecycle/clear") => {
            let body = match read_bounded_body(req.into_body(), MAX_ADMIN_BODY_BYTES).await {
                Ok(b) => b,
                Err((st, msg)) => {
                    return json_resp(st, &serde_json::json!({ "error": msg }).to_string());
                }
            };
            let req_body: ClearLifecycleBody = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": format!("invalid clear JSON: {e}") })
                            .to_string(),
                    );
                }
            };
            let res = state
                .cascade
                .lock()
                .unwrap()
                .lifecycle
                .clear(&req_body.agent_id);
            match res {
                Ok(()) => json_resp(
                    StatusCode::OK,
                    &serde_json::json!({ "status": "active", "agent_id": req_body.agent_id })
                        .to_string(),
                ),
                Err(e) => json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &serde_json::json!({ "error": e }).to_string(),
                ),
            }
        }
        _ => json_resp(StatusCode::NOT_FOUND, r#"{"error":"not found"}"#),
    }
}

fn verify_admin_auth(
    req: &Request<Incoming>,
    peer: &PeerIdentity,
    state: &MasterState,
) -> Result<(), (StatusCode, &'static str)> {
    if state.config.admin_ca_pem.is_some() && !peer.is_admin_ca {
        return Err((
            StatusCode::FORBIDDEN,
            "Admin API requires client certificate signed by disjoint Admin CA",
        ));
    }
    if let Some(expected) = &state.config.admin_bearer_token {
        let provided = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .unwrap_or("");
        if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
            return Err((
                StatusCode::UNAUTHORIZED,
                "invalid or missing Admin Bearer token",
            ));
        }
    }
    Ok(())
}

fn json_resp(status: StatusCode, body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}
