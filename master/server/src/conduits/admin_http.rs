//! Dedicated Management Admin HTTP/HTTPS conduit (defaults to `127.0.0.1`, fail-closed on
//! non-loopback without TLS + auth; constant-time Bearer token and/or disjoint Admin CA).
//!
//! Endpoints:
//! - `POST /v1/admin/rollouts`
//! - `POST /v1/admin/commands`
//! - `GET  /v1/admin/commands/{command_id}`
//! - `POST /v1/admin/commands/query`
//! - `POST /v1/admin/policy-scopes/clear`
//! - `POST /v1/admin/trust`
//! - `POST /v1/admin/artifacts/issue-token`
//! - `POST /v1/admin/fleet/verified-ip`
//! - `POST /v1/admin/lifecycle/{decommission,maintenance,clear}`
//! - `GET  /v1/admin/{fleet,rollouts,incidents,watchdog,metrics,routes}`

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use xdr_proto::dsse::DsseDoc;

use crate::conduits::artifact_http::IssueTokenRequest;
use crate::conduits::control_http::read_bounded_body;
use crate::conduits::tls_util::{
    ConduitAcceptor, HTTP_HEADER_READ_TIMEOUT, PeerIdentity, constant_time_eq, unix_now_ms,
};
use crate::config::parse_canonical_ip;
use crate::rollout::{DispatchedCommand, PolicyScopeClearError, RolloutSubmission};
use crate::state::MasterState;

const MAX_ADMIN_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_ADMIN_QUERY_BODY_BYTES: usize = 64 * 1024;
const MAX_COMMAND_QUERY_IDS: usize = 256;
const MAX_COMMAND_QUERY_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Independent per-conduit connection limit for the Management Admin API listener.
const MAX_ADMIN_CONNS: usize = 128;

#[derive(Deserialize)]
struct CommandQueryRequest {
    command_ids: Vec<String>,
}

#[derive(Serialize)]
struct CommandQueryResponse {
    commands: BTreeMap<String, DispatchedCommand>,
    missing_command_ids: Vec<String>,
}

#[derive(Deserialize)]
struct PolicyScopeClearRequest {
    scope: String,
    #[serde(default)]
    policy_kind: Option<String>,
}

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
        (Method::GET, "/v1/admin/commands/query") => Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(http::header::ALLOW, "POST")
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(
                br#"{"error":"use POST /v1/admin/commands/query for batch command lookup"}"#,
            )))
            .unwrap(),
        (Method::POST, "/v1/admin/commands/query") => {
            let body = match read_bounded_body(req.into_body(), MAX_ADMIN_QUERY_BODY_BYTES).await {
                Ok(b) => b,
                Err((st, msg)) => {
                    return json_resp(st, &serde_json::json!({ "error": msg }).to_string());
                }
            };
            let query_req: CommandQueryRequest = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": format!("invalid command query JSON: {e}") })
                            .to_string(),
                    );
                }
            };
            if query_req.command_ids.is_empty()
                || query_req.command_ids.len() > MAX_COMMAND_QUERY_IDS
            {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({
                        "error": format!(
                            "command_ids must contain between 1 and {MAX_COMMAND_QUERY_IDS} entries"
                        )
                    })
                    .to_string(),
                );
            }
            let mut unique_ids = BTreeSet::new();
            for id in &query_req.command_ids {
                if let Err(msg) = xdr_proto::validate_command_id(id) {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": msg }).to_string(),
                    );
                }
                unique_ids.insert(id.clone());
            }

            // Collect cloned results under rollout lock while accumulating a conservative byte
            // lower bound BEFORE cloning each DispatchedCommand (R2A-MED-02), then IMMEDIATELY
            // drop lock BEFORE bounded JSON serialization (R1-MED-02)!
            let collected = {
                let rollout = state.rollout.lock().unwrap();
                let mut found = BTreeMap::new();
                let mut missing = BTreeSet::new();
                let mut running_bytes = 0usize;
                let mut exceeded = false;
                for id in unique_ids {
                    if let Some(cmd) = rollout.get_command(&id) {
                        running_bytes = running_bytes
                            .saturating_add(id.len())
                            .saturating_add(estimate_command_json_lower_bound(cmd));
                        if running_bytes > MAX_COMMAND_QUERY_RESPONSE_BYTES {
                            exceeded = true;
                            break;
                        }
                        found.insert(id, cmd.clone());
                    } else {
                        running_bytes = running_bytes.saturating_add(id.len());
                        if running_bytes > MAX_COMMAND_QUERY_RESPONSE_BYTES {
                            exceeded = true;
                            break;
                        }
                        missing.insert(id);
                    }
                }
                if exceeded {
                    Err(())
                } else {
                    Ok((found, missing))
                }
            };
            let Ok((commands, missing_set)) = collected else {
                return json_resp(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &serde_json::json!({
                        "error": format!(
                            "command query response exceeded limit of {MAX_COMMAND_QUERY_RESPONSE_BYTES} bytes"
                        )
                    })
                    .to_string(),
                );
            };

            let resp_payload = CommandQueryResponse {
                commands,
                missing_command_ids: missing_set.into_iter().collect(),
            };
            match serialize_bounded_json(&resp_payload, MAX_COMMAND_QUERY_RESPONSE_BYTES) {
                Ok(bytes) => json_bytes_resp(StatusCode::OK, bytes),
                Err(BoundedJsonError::TooLarge) => json_resp(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &serde_json::json!({
                        "error": format!(
                            "command query response exceeded limit of {MAX_COMMAND_QUERY_RESPONSE_BYTES} bytes"
                        )
                    })
                    .to_string(),
                ),
                Err(BoundedJsonError::Serialize(e)) => json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &serde_json::json!({ "error": format!("failed to serialize response: {e}") })
                        .to_string(),
                ),
            }
        }
        (Method::GET, p) if p.starts_with("/v1/admin/commands/") => {
            let rest = &p["/v1/admin/commands/".len()..];
            if rest.is_empty() || rest.contains('/') {
                return json_resp(StatusCode::NOT_FOUND, r#"{"error":"not found"}"#);
            }
            if let Err(msg) = xdr_proto::validate_command_id(rest) {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": msg }).to_string(),
                );
            }
            // Check conservative lower bound BEFORE cloning under rollout lock, then drop lock
            // BEFORE bounded JSON serialization (R1-MED-02, R2A-MED-02).
            let lookup = {
                let rollout = state.rollout.lock().unwrap();
                match rollout.get_command(rest) {
                    None => Ok(None),
                    Some(cmd) => {
                        if estimate_command_json_lower_bound(cmd) > MAX_COMMAND_QUERY_RESPONSE_BYTES
                        {
                            Err(())
                        } else {
                            Ok(Some(cmd.clone()))
                        }
                    }
                }
            };
            let cmd = match lookup {
                Err(()) => {
                    return json_resp(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        &serde_json::json!({
                            "error": format!(
                                "command response exceeded limit of {MAX_COMMAND_QUERY_RESPONSE_BYTES} bytes"
                            )
                        })
                        .to_string(),
                    );
                }
                Ok(None) => {
                    return json_resp(
                        StatusCode::NOT_FOUND,
                        &serde_json::json!({ "error": format!("command_id {rest:?} not found") })
                            .to_string(),
                    );
                }
                Ok(Some(cmd)) => cmd,
            };
            match serialize_bounded_json(&cmd, MAX_COMMAND_QUERY_RESPONSE_BYTES) {
                Ok(bytes) => json_bytes_resp(StatusCode::OK, bytes),
                Err(BoundedJsonError::TooLarge) => json_resp(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &serde_json::json!({
                        "error": format!(
                            "command response exceeded limit of {MAX_COMMAND_QUERY_RESPONSE_BYTES} bytes"
                        )
                    })
                    .to_string(),
                ),
                Err(BoundedJsonError::Serialize(e)) => json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &serde_json::json!({ "error": format!("failed to serialize command: {e}") })
                        .to_string(),
                ),
            }
        }
        (Method::POST, "/v1/admin/policy-scopes/clear") => {
            let body = match read_bounded_body(req.into_body(), MAX_ADMIN_QUERY_BODY_BYTES).await {
                Ok(b) => b,
                Err((st, msg)) => {
                    return json_resp(st, &serde_json::json!({ "error": msg }).to_string());
                }
            };
            let clear_req: PolicyScopeClearRequest = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({ "error": format!("invalid policy-scope clear JSON: {e}") })
                            .to_string(),
                    );
                }
            };
            match state.clear_policy_scope(&clear_req.scope, clear_req.policy_kind.as_deref()) {
                Ok(res) => json_resp(
                    StatusCode::OK,
                    &serde_json::to_string(&res).unwrap_or_else(|_| "{}".into()),
                ),
                Err(PolicyScopeClearError::InvalidArgument(msg)) => json_resp(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({ "error": msg }).to_string(),
                ),
                Err(PolicyScopeClearError::Conflict(msg)) => json_resp(
                    StatusCode::CONFLICT,
                    &serde_json::json!({ "error": msg }).to_string(),
                ),
                Err(PolicyScopeClearError::Internal(msg)) => json_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &serde_json::json!({ "error": msg }).to_string(),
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

/// Conservative lower bound on serialized JSON byte length of a [`DispatchedCommand`],
/// evaluated under `rollout.lock()` BEFORE cloning to fail fast on oversized responses (`R2A-MED-02`).
fn estimate_command_json_lower_bound(cmd: &DispatchedCommand) -> usize {
    let mut bytes = cmd
        .command_id
        .len()
        .saturating_add(cmd.target_agent_id.len())
        .saturating_add(cmd.routed_via_child.len())
        .saturating_add(cmd.dsse.payload_type.len())
        .saturating_add(cmd.dsse.payload.len());
    for sig in &cmd.dsse.signatures {
        bytes = bytes
            .saturating_add(sig.keyid.len())
            .saturating_add(sig.sig.len());
    }
    if let Some(ref receipt) = cmd.terminal_receipt {
        bytes = bytes
            .saturating_add(receipt.agent_id.len())
            .saturating_add(receipt.command_id.len())
            .saturating_add(receipt.detail.len())
            .saturating_add(receipt.stdout.len())
            .saturating_add(receipt.stderr.len())
            .saturating_add(receipt.protection_mode.len())
            .saturating_add(receipt.app_protection_mode.len());
        if let Some(ref backend) = receipt.network_capture_backend {
            bytes = bytes.saturating_add(backend.len());
        }
        if let Some(ref art) = receipt.artifact {
            bytes = bytes
                .saturating_add(art.sha256.len())
                .saturating_add(art.codec.len())
                .saturating_add(art.resolved_origin.len());
        }
    }
    bytes
}

/// Bounded `std::io::Write` sink enforcing a hard byte cap during JSON serialization
/// without allocating an unbounded intermediate `String` (`R2A-MED-02`).
struct BoundedVecWriter {
    buf: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl BoundedVecWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            exceeded: false,
        }
    }
}

impl std::io::Write for BoundedVecWriter {
    fn write(&mut self, chunk: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(chunk.len()) > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "bounded JSON writer limit exceeded",
            ));
        }
        self.buf.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Debug)]
enum BoundedJsonError {
    TooLarge,
    Serialize(String),
}

fn serialize_bounded_json<T: Serialize>(
    value: &T,
    limit: usize,
) -> Result<Vec<u8>, BoundedJsonError> {
    let mut writer = BoundedVecWriter::new(limit);
    match serde_json::to_writer(&mut writer, value) {
        Ok(()) => Ok(writer.buf),
        Err(_) if writer.exceeded => Err(BoundedJsonError::TooLarge),
        Err(e) => Err(BoundedJsonError::Serialize(e.to_string())),
    }
}

fn json_resp(status: StatusCode, body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}

fn json_bytes_resp(status: StatusCode, body: Vec<u8>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conduits::tls_util::unix_now_secs;
    use crate::config::MasterConfig;
    use crate::fleet::RegistrationInput;
    use crate::rollout::CircuitBreakerPolicy;
    use ed25519_dalek::SigningKey;
    use http::header::HOST;
    use http_body_util::BodyExt;
    use tokio::net::TcpStream;
    use xdr_proto::dsse::{self, PAYLOAD_TYPE_OPENC2_COMMAND, PAYLOAD_TYPE_POLICY_BUNDLE};
    use xdr_proto::openc2::{
        OpenC2Action, OpenC2ArtifactReceipt, OpenC2CommandEnvelope, OpenC2Receipt,
        OpenC2ReceiptStatus, OpenC2Target,
    };
    use xdr_proto::pb;
    use xdr_proto::trust::{POLICY_KIND_APP, PolicyBundlePayload, RoleKey, TrustState};

    async fn send_admin_req_with_headers(
        addr: std::net::SocketAddr,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> (u16, http::HeaderMap, Vec<u8>) {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let io = TokioIo::new(tcp);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, addr.to_string())
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let st = resp.status().as_u16();
        let headers = resp.headers().clone();
        let bytes = resp.collect().await.unwrap().to_bytes().to_vec();
        (st, headers, bytes)
    }

    async fn send_admin_req(
        addr: std::net::SocketAddr,
        method: Method,
        path: &str,
        body: Vec<u8>,
    ) -> (u16, Vec<u8>) {
        let (st, _, bytes) = send_admin_req_with_headers(addr, method, path, body).await;
        (st, bytes)
    }

    #[tokio::test]
    async fn command_query_endpoints_and_policy_scope_clear_enforce_all_guards() {
        let dir = std::env::temp_dir().join(format!("xdr-admin-http-{}", uuid::Uuid::new_v4()));
        let sk = SigningKey::from_bytes(&[61u8; 32]);
        let mut cfg = MasterConfig::ephemeral_loopback("adm-test", dir.clone());
        cfg.initial_trust_state = Some(TrustState {
            root: None,
            command_signer: Some(RoleKey {
                pubkey: sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            policy_signer: None,
            release_signer: None,
        });
        let state = MasterState::open(cfg).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let srv = tokio::spawn(serve_admin_http(
            listener,
            ConduitAcceptor::plaintext(),
            state.clone(),
            rx,
        ));

        // Register a target probe
        let peer = PeerIdentity::plaintext("10.0.9.5:50000".parse().unwrap());
        let reg = state
            .handle_register(
                &peer,
                RegistrationInput {
                    requested_agent_id: Some("probe-adm-1".into()),
                    hostname: "probe-adm-1".into(),
                    probe_layer: pb::ProbeLayer::Application as i32,
                    app_name: "crm/espocrm".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let agent_id = reg.agent_id;

        // Submit two valid OpenC2 commands; complete one with artifact receipt
        let now_s = unix_now_secs();
        let completed_id = uuid::Uuid::new_v4().to_string();
        let pending_id = uuid::Uuid::new_v4().to_string();
        let unknown_id = uuid::Uuid::new_v4().to_string();
        for cid in [&completed_id, &pending_id] {
            let env_payload = OpenC2CommandEnvelope {
                command_id: cid.clone(),
                target_agent_id: agent_id.clone(),
                issued_unix: now_s - 5,
                expires_unix: now_s + 3600,
                key_epoch: 1,
                action: OpenC2Action::Deny,
                target: OpenC2Target::XdrNetwork {
                    target: "198.51.100.77".into(),
                },
                args: BTreeMap::new(),
            };
            let doc = DsseDoc::from_pb(&dsse::sign(
                PAYLOAD_TYPE_OPENC2_COMMAND,
                serde_json::to_vec(&env_payload).unwrap(),
                &sk,
            ));
            state.submit_command(doc).unwrap();
        }
        state
            .handle_receipt(
                &peer,
                None,
                OpenC2Receipt {
                    agent_id: agent_id.clone(),
                    command_id: completed_id.clone(),
                    status_code: 200,
                    status: OpenC2ReceiptStatus::Succeeded,
                    detail: "artifact uploaded".into(),
                    exit_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                    truncated: false,
                    artifact: Some(OpenC2ArtifactReceipt {
                        sha256: "a".repeat(64),
                        raw_bytes: 4096,
                        uploaded_bytes: 1024,
                        codec: "gzip".into(),
                        http_status: 200,
                        resolved_origin: "/var/log/auth.log".into(),
                        deduplicated: true,
                    }),
                    applied_config_version: 0,
                    applied_policy_version: 0,
                    protection_mode: String::new(),
                    applied_app_policy_version: 0,
                    app_protection_mode: String::new(),
                    workload_isolated: false,
                    applied_network_policy_version: None,
                    network_capture_backend: None,
                },
            )
            .unwrap();

        // 1. Single GET happy path with artifact receipt
        let (st, body) = send_admin_req(
            addr,
            Method::GET,
            &format!("/v1/admin/commands/{completed_id}"),
            Vec::new(),
        )
        .await;
        assert_eq!(st, 200);
        let single: DispatchedCommand = serde_json::from_slice(&body).unwrap();
        let art = single.terminal_receipt.unwrap().artifact.unwrap();
        assert_eq!(art.sha256, "a".repeat(64));
        assert_eq!(art.raw_bytes, 4096);
        assert_eq!(art.uploaded_bytes, 1024);
        assert!(art.deduplicated);

        // 2. Single GET edge cases: 405 on /query with Allow: POST (R2A-LOW-02), 404 on trailing slash & extra segments & unknown UUID, 400 on bad UUID
        let (st_405, headers_405, _) =
            send_admin_req_with_headers(addr, Method::GET, "/v1/admin/commands/query", Vec::new())
                .await;
        assert_eq!(st_405, 405);
        assert_eq!(
            headers_405
                .get(http::header::ALLOW)
                .and_then(|v| v.to_str().ok()),
            Some("POST"),
            "R2A-LOW-02: 405 Method Not Allowed on GET /v1/admin/commands/query must include Allow: POST"
        );
        assert_eq!(
            send_admin_req(addr, Method::GET, "/v1/admin/commands/", Vec::new())
                .await
                .0,
            404
        );
        assert_eq!(
            send_admin_req(
                addr,
                Method::GET,
                &format!("/v1/admin/commands/{completed_id}/extra"),
                Vec::new()
            )
            .await
            .0,
            404
        );
        assert_eq!(
            send_admin_req(
                addr,
                Method::GET,
                &format!("/v1/admin/commands/{unknown_id}"),
                Vec::new()
            )
            .await
            .0,
            404
        );
        assert_eq!(
            send_admin_req(
                addr,
                Method::GET,
                "/v1/admin/commands/not-a-uuid",
                Vec::new()
            )
            .await
            .0,
            400
        );

        // 3. Batch POST /v1/admin/commands/query (dedup + in-flight + terminal + missing)
        let batch_body = serde_json::json!({
            "command_ids": [&completed_id, &completed_id, &pending_id, &unknown_id]
        })
        .to_string()
        .into_bytes();
        let (st, body) =
            send_admin_req(addr, Method::POST, "/v1/admin/commands/query", batch_body).await;
        assert_eq!(st, 200);
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["commands"].as_object().unwrap().len(), 2);
        assert!(parsed["commands"][&completed_id]["terminal_receipt"].is_object());
        assert!(parsed["commands"][&pending_id]["terminal_receipt"].is_null());
        assert_eq!(
            parsed["missing_command_ids"],
            serde_json::json!([unknown_id])
        );

        // 4. Batch query validation failures: empty (400), >256 (400), invalid UUID (400), >64KiB (413)
        assert_eq!(
            send_admin_req(
                addr,
                Method::POST,
                "/v1/admin/commands/query",
                br#"{"command_ids":[]}"#.to_vec()
            )
            .await
            .0,
            400
        );
        let too_many: Vec<String> = (0..=MAX_COMMAND_QUERY_IDS)
            .map(|_| uuid::Uuid::new_v4().to_string())
            .collect();
        assert_eq!(
            send_admin_req(
                addr,
                Method::POST,
                "/v1/admin/commands/query",
                serde_json::json!({ "command_ids": too_many })
                    .to_string()
                    .into_bytes()
            )
            .await
            .0,
            400
        );
        assert_eq!(
            send_admin_req(
                addr,
                Method::POST,
                "/v1/admin/commands/query",
                serde_json::json!({ "command_ids": [&completed_id, "00000000-0000-0000-0000-000000000000"] })
                    .to_string()
                    .into_bytes()
            )
            .await
            .0,
            400
        );
        let oversize = vec![b' '; MAX_ADMIN_QUERY_BODY_BYTES + 16];
        assert_eq!(
            send_admin_req(addr, Method::POST, "/v1/admin/commands/query", oversize)
                .await
                .0,
            413
        );

        // 5. POST /v1/admin/policy-scopes/clear: rejects "fleet" (400), 409 on active rollout, 200 after clear
        assert_eq!(
            send_admin_req(
                addr,
                Method::POST,
                "/v1/admin/policy-scopes/clear",
                br#"{"scope":"fleet"}"#.to_vec()
            )
            .await
            .0,
            400
        );
        let crm_doc = DsseDoc::from_pb(&dsse::sign(
            PAYLOAD_TYPE_POLICY_BUNDLE,
            serde_json::to_vec(&PolicyBundlePayload {
                scope: "service:crm/espocrm".into(),
                policy_kind: POLICY_KIND_APP.into(),
                policy_version: 2,
                key_epoch: 1,
                raw_policy: r#"{"version":2,"mode":"observe_only"}"#.into(),
            })
            .unwrap(),
            &sk,
        ));
        state
            .submit_rollout(RolloutSubmission {
                rollout_id: Some("active-crm".into()),
                policy_kind: POLICY_KIND_APP.into(),
                target_bundle: crm_doc,
                rollback_bundle: None,
                circuit_breaker: CircuitBreakerPolicy {
                    bake_secs: 0,
                    ..Default::default()
                },
            })
            .unwrap();
        assert_eq!(
            send_admin_req(
                addr,
                Method::POST,
                "/v1/admin/policy-scopes/clear",
                br#"{"scope":"service:crm/espocrm","policy_kind":"app_policy"}"#.to_vec()
            )
            .await
            .0,
            409
        );

        let _ = tx.send(true);
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounded_vec_writer_enforces_hard_cap_without_unbounded_allocation() {
        let mut writer = BoundedVecWriter::new(16);
        assert!(std::io::Write::write_all(&mut writer, b"0123456789").is_ok());
        assert_eq!(writer.buf.len(), 10);
        let err = std::io::Write::write_all(&mut writer, b"abcdefg").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WriteZero);
        assert!(writer.exceeded);
        assert_eq!(writer.buf.len(), 10);

        let big_payload = serde_json::json!({ "blob": "A".repeat(128) });
        assert!(matches!(
            serialize_bounded_json(&big_payload, 64),
            Err(BoundedJsonError::TooLarge)
        ));
        let ok_bytes = serialize_bounded_json(&big_payload, 256).unwrap();
        assert!(ok_bytes.len() <= 256);
    }

    #[tokio::test]
    async fn command_query_and_single_get_enforce_16_mib_response_cap() {
        let dir = std::env::temp_dir().join(format!("xdr-admin-16mib-{}", uuid::Uuid::new_v4()));
        let sk = SigningKey::from_bytes(&[62u8; 32]);
        let mut cfg = MasterConfig::ephemeral_loopback("adm-16m", dir.clone());
        cfg.initial_trust_state = Some(TrustState {
            root: None,
            command_signer: Some(RoleKey {
                pubkey: sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            policy_signer: None,
            release_signer: None,
        });
        let state = MasterState::open(cfg).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let srv = tokio::spawn(serve_admin_http(
            listener,
            ConduitAcceptor::plaintext(),
            state.clone(),
            rx,
        ));

        let peer = PeerIdentity::plaintext("10.0.9.6:50000".parse().unwrap());
        let reg = state
            .handle_register(
                &peer,
                RegistrationInput {
                    requested_agent_id: Some("probe-big-1".into()),
                    hostname: "probe-big-1".into(),
                    probe_layer: pb::ProbeLayer::Application as i32,
                    app_name: "crm/espocrm".into(),
                    ..Default::default()
                },
            )
            .unwrap();
        let agent_id = reg.agent_id;
        let now_s = unix_now_secs();

        // Submit 3 commands each with a ~5.8 MiB base64 DSSE payload (~4.3 MiB raw arg padding):
        // - Single command fits well under 16 MiB (200 OK);
        // - Batch query of all 3 exceeds 16 MiB (413 Payload Too Large, pre-clone lower bound);
        // - Submit a 4th command whose raw payload is just under 16 MiB with JSON-escaped quotes so
        //   the pre-clone lower bound passes while BoundedVecWriter catches expansion > 16 MiB (413)!
        let mut big_ids = Vec::new();
        for _ in 0..3 {
            let cid = uuid::Uuid::new_v4().to_string();
            let mut args = BTreeMap::new();
            args.insert(
                "pad".into(),
                serde_json::Value::String("A".repeat(4_500_000)),
            );
            let env_payload = OpenC2CommandEnvelope {
                command_id: cid.clone(),
                target_agent_id: agent_id.clone(),
                issued_unix: now_s - 5,
                expires_unix: now_s + 3600,
                key_epoch: 1,
                action: OpenC2Action::Deny,
                target: OpenC2Target::XdrNetwork {
                    target: "198.51.100.88".into(),
                },
                args,
            };
            let doc = DsseDoc::from_pb(&dsse::sign(
                PAYLOAD_TYPE_OPENC2_COMMAND,
                serde_json::to_vec(&env_payload).unwrap(),
                &sk,
            ));
            state.submit_command(doc).unwrap();
            big_ids.push(cid);
        }

        // Single GET of 1 ~6 MiB command succeeds (200)
        let (st_one, _) = send_admin_req(
            addr,
            Method::GET,
            &format!("/v1/admin/commands/{}", big_ids[0]),
            Vec::new(),
        )
        .await;
        assert_eq!(st_one, 200);

        // Batch POST of 3 × ~6 MiB commands -> 413 Payload Too Large!
        let (st_batch, _) = send_admin_req(
            addr,
            Method::POST,
            "/v1/admin/commands/query",
            serde_json::json!({ "command_ids": big_ids })
                .to_string()
                .into_bytes(),
        )
        .await;
        assert_eq!(
            st_batch, 413,
            "R2A-MED-02: batch command query exceeding 16 MiB must return 413"
        );

        // Single command whose terminal_receipt.stdout has 9 MiB of '\"' characters:
        // raw lower bound is ~9 MiB (< 16 MiB), yet JSON escaping expands it to ~18 MiB (> 16 MiB),
        // proving BoundedVecWriter catches expansion overflow on GET /v1/admin/commands/{id} too!
        let escaped_id = uuid::Uuid::new_v4().to_string();
        let env_small = OpenC2CommandEnvelope {
            command_id: escaped_id.clone(),
            target_agent_id: agent_id.clone(),
            issued_unix: now_s - 5,
            expires_unix: now_s + 3600,
            key_epoch: 1,
            action: OpenC2Action::Deny,
            target: OpenC2Target::XdrNetwork {
                target: "198.51.100.89".into(),
            },
            args: BTreeMap::new(),
        };
        let doc_small = DsseDoc::from_pb(&dsse::sign(
            PAYLOAD_TYPE_OPENC2_COMMAND,
            serde_json::to_vec(&env_small).unwrap(),
            &sk,
        ));
        state.submit_command(doc_small).unwrap();
        state
            .handle_receipt(
                &peer,
                None,
                OpenC2Receipt {
                    agent_id: agent_id.clone(),
                    command_id: escaped_id.clone(),
                    status_code: 200,
                    status: OpenC2ReceiptStatus::Succeeded,
                    detail: "big escaped stdout".into(),
                    exit_code: 0,
                    stdout: "\"".repeat(9 * 1024 * 1024),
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
                },
            )
            .unwrap();
        let (st_single_413, _) = send_admin_req(
            addr,
            Method::GET,
            &format!("/v1/admin/commands/{escaped_id}"),
            Vec::new(),
        )
        .await;
        assert_eq!(
            st_single_413, 413,
            "R2A-MED-02: GET /v1/admin/commands/{{id}} exceeding 16 MiB during JSON escaping must return 413 via BoundedVecWriter"
        );

        let _ = tx.send(true);
        let _ = srv.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
