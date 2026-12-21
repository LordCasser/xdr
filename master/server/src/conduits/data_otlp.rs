//! Southbound Data OTLP Logs v1 conduit (gRPC `LogsService/Export` + HTTP `POST /v1/logs`).
//!
//! Security & backpressure invariants:
//! 1. `MAX_OTLP_PAYLOAD_BYTES = 4 MiB` enforced on BOTH raw wire body AND streaming `flate2`
//!    gzip decompression (`take(limit + 1)`, constant memory against gzip bombs!);
//! 2. `15s` body read timeout and `AnyValue` recursion depth `<= 16`;
//! 3. Strict mTLS `cert_fp <-> xdr.agent.id` identity binding (rejecting cross-probe spoofing
//!    and unauthorized leaf `xdr.watchdog.*` injection with `403` / `PermissionDenied`);
//! 4. Hop-local interception of `xdr.keepalive == "true"` / `xdr.event_kind == "keepalive"`
//!    (updates `last_data_seen_ms` and is consumed locally — NEVER forwarded northbound or spooled!);
//! 5. Per-`agent_id` token bucket rate limiter and **whole-batch atomic rejection** when the
//!    ingestion queue exceeds `80%` (`rejected_log_records = batch_len`, `0` records enqueued),
//!    reserving the top `20%` exclusively for batches containing `Critical` or `xdr.watchdog.*` records!

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use flate2::read::GzDecoder;
use http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use prost::Message;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request as TonicRequest, Response as TonicResponse, Status};
use xdr_proto::dsse::encode_hex;
use xdr_proto::otlp::{
    CanonicalWorkloadMap, MAX_ORIGIN_SERVICE_NAME_BYTES, MAX_PROMOTED_WORKLOAD_KEY_BYTES,
    MAX_PROMOTED_WORKLOAD_VAL_BYTES, RESERVED_RESOURCE_ATTRS, WORKLOAD_PROMOTION_DENYLIST,
    finalize_promoted_workload_attrs, insert_canonical_workload_attr, is_denylisted_workload_key,
    sanitize_workload_text,
};
use xdr_proto::pb;
use xdr_proto::pb::otel::{
    collector::logs::v1::{
        ExportLogsPartialSuccess, ExportLogsServiceRequest, ExportLogsServiceResponse,
        logs_service_server::{LogsService, LogsServiceServer},
    },
    common::v1::{AnyValue, KeyValue, any_value},
    logs::v1::{LogRecord, SeverityNumber},
};
use xdr_spool::Priority;

use crate::cascade::WatchdogAlert;
use crate::conduits::tls_util::{
    ConduitAcceptor, HTTP_HEADER_READ_TIMEOUT, PeerIdentity, PeerStream, unix_now_ms, unix_now_ns,
};
use crate::config::MAX_OTLP_ANYVALUE_DEPTH;
use crate::correlator::CorrelatedEvent;
use crate::fleet::{MAX_REG_FIELD_LEN, RegistrationInput};
use crate::state::MasterState;

/// Per-conduit connection limit for Southbound Data listeners (independent from Control/Artifact/Admin).
const MAX_DATA_CONNS: usize = 2_048;
/// Maximum lookback for pre-calibrated sub-Master timestamps (24 hours).
const MAX_SUBMASTER_PRECAL_PAST_NS: i64 = 24 * 3600 * 1_000_000_000;
/// Maximum forward tolerance for pre-calibrated sub-Master timestamps (60 seconds).
const MAX_SUBMASTER_PRECAL_FUTURE_NS: i64 = 60 * 1_000_000_000;
/// Maximum raw `Resource.attributes` entries allowed per `ResourceLogs` before returning `413`.
const MAX_RAW_RESOURCE_ATTRS: usize = 256;
/// Maximum total `LogRecord` entries allowed in a single `ExportLogsServiceRequest` before `413`.
const MAX_OTLP_RECORDS_PER_REQUEST: usize = 10_000;
/// Dual-map (`CorrelatedEvent.attributes` + `AgentEvent.attributes`) heap overhead charged per promoted entry.
const PROMOTED_ATTR_ENTRY_OVERHEAD_BYTES: usize = 128;
/// Maximum cumulative promoted attribute bytes (including dual-map overhead and `xdr.origin_service_name`) per batch.
const MAX_BATCH_PROMOTED_ATTR_BYTES: usize = 2 * 1024 * 1024;
/// Maximum encoded protobuf size of a single `AgentEvent` (leaves `1 MiB` headroom below `xdr-spool` 4 MiB frame cap).
const MAX_SINGLE_EVENT_BYTES: usize = 3 * 1024 * 1024;

#[derive(Clone)]
pub struct OtlpGrpcService {
    state: Arc<MasterState>,
}

impl OtlpGrpcService {
    pub fn new(state: Arc<MasterState>) -> Self {
        Self { state }
    }
}

#[tonic::async_trait]
impl LogsService for OtlpGrpcService {
    async fn export(
        &self,
        request: TonicRequest<ExportLogsServiceRequest>,
    ) -> Result<TonicResponse<ExportLogsServiceResponse>, Status> {
        let peer = request
            .extensions()
            .get::<PeerIdentity>()
            .cloned()
            .unwrap_or_else(|| {
                let addr = request
                    .remote_addr()
                    .unwrap_or_else(|| "127.0.0.1:0".parse().unwrap());
                PeerIdentity::plaintext(addr)
            });
        let req = request.into_inner();
        match process_otlp_export(&self.state, &peer, req).await {
            Ok(resp) => Ok(TonicResponse::new(resp)),
            Err((status, msg)) => match status {
                StatusCode::FORBIDDEN => Err(Status::permission_denied(msg)),
                StatusCode::PAYLOAD_TOO_LARGE => Err(Status::resource_exhausted(msg)),
                _ => Err(Status::invalid_argument(msg)),
            },
        }
    }
}

/// Serves Southbound Data OTLP gRPC (`LogsService/Export`) with 4 MiB decode limit
/// and its own isolated connection concurrency semaphore.
pub async fn serve_data_otlp_grpc(
    listener: TcpListener,
    acceptor: ConduitAcceptor,
    state: Arc<MasterState>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let max_bytes = state.config.data.max_otlp_payload_bytes;
    let conn_sem = Arc::new(Semaphore::new(MAX_DATA_CONNS));
    let (conn_tx, conn_rx) = mpsc::channel::<Result<PeerStream, std::io::Error>>(128);
    let mut accept_shutdown = shutdown.clone();
    tokio::spawn(async move {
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
                    let tx = conn_tx.clone();
                    tokio::spawn(async move {
                        if let Ok(stream) = acceptor.accept(tcp, remote_addr).await {
                            let _ = tx.send(Ok(stream.with_permit(permit))).await;
                        }
                    });
                }
                res = accept_shutdown.changed() => {
                    if res.is_err() || *accept_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let svc =
        LogsServiceServer::new(OtlpGrpcService::new(state)).max_decoding_message_size(max_bytes);
    let _ = tonic::transport::Server::builder()
        .tcp_keepalive(Some(Duration::from_secs(60)))
        .add_service(svc)
        .serve_with_incoming_shutdown(ReceiverStream::new(conn_rx), async move {
            while !*shutdown.borrow() {
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;
}

/// Serves Southbound Data OTLP HTTP (`POST /v1/logs`, protobuf & JSON, bounded streaming gzip)
/// with its own isolated connection semaphore and HTTP header read timeout.
pub async fn serve_data_otlp_http(
    listener: TcpListener,
    acceptor: ConduitAcceptor,
    state: Arc<MasterState>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let conn_sem = Arc::new(Semaphore::new(MAX_DATA_CONNS));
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
                        async move { Ok::<_, hyper::Error>(handle_otlp_http(req, peer, state).await) }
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

async fn handle_otlp_http(
    req: Request<Incoming>,
    peer: PeerIdentity,
    state: Arc<MasterState>,
) -> Response<Full<Bytes>> {
    if req.method() != Method::POST || req.uri().path() != "/v1/logs" {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Full::new(Bytes::from_static(b"not found")))
            .unwrap();
    }

    let max_bytes = state.config.data.max_otlp_payload_bytes;
    let timeout = Duration::from_secs(state.config.data.body_read_timeout_secs);
    let is_gzip = req
        .headers()
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.eq_ignore_ascii_case("gzip"));
    let is_json = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.to_ascii_lowercase().contains("application/json"));

    // 1. Bounded raw wire body read (never buffers > 4 MiB!)
    let raw_body = match read_bounded_wire(req.into_body(), max_bytes, timeout).await {
        Ok(b) => b,
        Err((status, msg)) => {
            if status == StatusCode::PAYLOAD_TOO_LARGE {
                state
                    .metrics
                    .otlp_batches_rejected_oversized
                    .fetch_add(1, Ordering::Relaxed);
            }
            return Response::builder()
                .status(status)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(
                    serde_json::json!({ "error": msg }).to_string(),
                )))
                .unwrap();
        }
    };

    // 2. Streaming bounded gzip decompression (constant memory, defeats gzip bombs!)
    let decoded_body = if is_gzip {
        match gunzip_bounded(&raw_body, max_bytes) {
            Ok(b) => b,
            Err(msg) => {
                state
                    .metrics
                    .otlp_batches_rejected_oversized
                    .fetch_add(1, Ordering::Relaxed);
                return Response::builder()
                    .status(StatusCode::PAYLOAD_TOO_LARGE)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(
                        serde_json::json!({ "error": msg }).to_string(),
                    )))
                    .unwrap();
            }
        }
    } else {
        raw_body
    };

    // 3. Parse ExportLogsServiceRequest (Protobuf or OTLP JSON)
    let otlp_req = if is_json {
        match parse_otlp_json(&decoded_body) {
            Ok(r) => r,
            Err(msg) => {
                return Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(
                        serde_json::json!({ "error": msg }).to_string(),
                    )))
                    .unwrap();
            }
        }
    } else {
        match ExportLogsServiceRequest::decode(decoded_body.as_slice()) {
            Ok(r) => r,
            Err(e) => {
                return Response::builder()
                    .status(StatusCode::BAD_REQUEST)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(
                        serde_json::json!({ "error": format!("invalid OTLP protobuf: {e}") })
                            .to_string(),
                    )))
                    .unwrap();
            }
        }
    };

    match process_otlp_export(&state, &peer, otlp_req).await {
        Ok(resp) => {
            if is_json {
                let rejected = resp
                    .partial_success
                    .as_ref()
                    .map_or(0, |p| p.rejected_log_records);
                let err_msg = resp
                    .partial_success
                    .as_ref()
                    .map(|p| p.error_message.as_str())
                    .unwrap_or("");
                let json = serde_json::json!({
                    "partialSuccess": {
                        "rejectedLogRecords": rejected,
                        "errorMessage": err_msg,
                    }
                })
                .to_string();
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(json)))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/x-protobuf")
                    .body(Full::new(Bytes::from(resp.encode_to_vec())))
                    .unwrap()
            }
        }
        Err((status, msg)) => Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(
                serde_json::json!({ "error": msg }).to_string(),
            )))
            .unwrap(),
    }
}

/// Core shared OTLP ingestion routine invoked by BOTH gRPC and HTTP `/v1/logs`.
///
/// Strictly two-phase atomic:
/// - **Pass 1 (Read-Only Validation)**: validates `AnyValue` depth, mTLS bindings, sub-Master
///   authority, watchdog branch ownership, authoritative `probe_layer`, timestamp calibration
///   preview, per-agent normal AND priority/keepalive rate limits, and 80%/20% atomic queue admission
///   (granting top-20% reserve ONLY when ALL enqueued records are Critical/watchdog!).
/// - **Pass 2 (Commit)**: commits `record_data_seen`, `record_healthy_keepalive`, calibrator state,
///   cascaded `WatchdogAlert`s, and northbound notifications ONLY after Pass 1 succeeds!
pub async fn process_otlp_export(
    state: &Arc<MasterState>,
    peer: &PeerIdentity,
    req: ExportLogsServiceRequest,
) -> Result<ExportLogsServiceResponse, (StatusCode, String)> {
    let now_ms = unix_now_ms();
    let arrival_ns = unix_now_ns();

    // Pass 1a: Enforce bounded raw Resource.attributes count, total record count, and AnyValue depth <= 16
    let mut total_records_preview: usize = 0;
    for rl in &req.resource_logs {
        if let Some(res) = &rl.resource {
            if res.attributes.len() > MAX_RAW_RESOURCE_ATTRS {
                state
                    .metrics
                    .otlp_batches_rejected_oversized
                    .fetch_add(1, Ordering::Relaxed);
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "OTLP Resource.attributes count {} exceeds limit {MAX_RAW_RESOURCE_ATTRS}",
                        res.attributes.len()
                    ),
                ));
            }
            for kv in &res.attributes {
                if let Some(v) = &kv.value {
                    check_any_value_depth(v, 0).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
                }
            }
        }
        for sl in &rl.scope_logs {
            total_records_preview = total_records_preview.saturating_add(sl.log_records.len());
            if total_records_preview > MAX_OTLP_RECORDS_PER_REQUEST {
                state
                    .metrics
                    .otlp_batches_rejected_oversized
                    .fetch_add(1, Ordering::Relaxed);
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "OTLP request record count exceeds limit {MAX_OTLP_RECORDS_PER_REQUEST}"
                    ),
                ));
            }
            for rec in &sl.log_records {
                if let Some(body) = &rec.body {
                    check_any_value_depth(body, 0).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
                }
                for kv in &rec.attributes {
                    if let Some(v) = &kv.value {
                        check_any_value_depth(v, 0).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
                    }
                }
            }
        }
    }

    // Pass 1b: Pure read-only auth, normalization & calibration preview under `fleet -> cascade`!
    let mut normalized_batch: Vec<CorrelatedEvent> = Vec::new();
    let mut cascaded_watchdog_alerts: Vec<WatchdogAlert> = Vec::new();
    let mut keepalive_counts: HashMap<String, usize> = HashMap::new();
    let mut watchdog_counts: HashMap<String, usize> = HashMap::new();
    let mut enqueued_counts: HashMap<String, usize> = HashMap::new();
    let mut data_seen_senders: BTreeSet<String> = BTreeSet::new();
    let mut pending_calibrations: Vec<(String, i64, bool)> = Vec::new();
    let mut pending_auto_binds: BTreeMap<String, RegistrationInput> = BTreeMap::new();
    let mut pending_new_slots_for_fp: usize = 0;
    let mut total_records_in_req: usize = 0;
    let mut batch_promoted_attr_bytes: usize = 0;

    {
        // Strict global lock order: fleet -> cascade (read-only during Pass 1!)
        let fleet = state.fleet.lock().unwrap();
        let cas = state.cascade.lock().unwrap();

        for rl in &req.resource_logs {
            let res_attrs = rl
                .resource
                .as_ref()
                .map(|r| r.attributes.as_slice())
                .unwrap_or(&[]);
            if res_attrs.len() > MAX_RAW_RESOURCE_ATTRS {
                state
                    .metrics
                    .otlp_batches_rejected_oversized
                    .fetch_add(1, Ordering::Relaxed);
                return Err((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "OTLP Resource.attributes count {} exceeds limit {MAX_RAW_RESOURCE_ATTRS}",
                        res_attrs.len()
                    ),
                ));
            }
            let resource_agent_id = extract_str_attr(res_attrs, "xdr.agent.id")
                .or_else(|| extract_str_attr(res_attrs, "xdr.agent_id"))
                .or_else(|| extract_str_attr(res_attrs, "host.id"))
                .unwrap_or("")
                .trim()
                .to_string();
            let resource_hostname = extract_str_attr(res_attrs, "host.name")
                .map(xdr_proto::sanitize_hostname)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    let clean_id = xdr_proto::sanitize_hostname(&resource_agent_id);
                    if clean_id.is_empty() {
                        resource_agent_id.clone()
                    } else {
                        clean_id
                    }
                });

            if resource_agent_id.is_empty() {
                state
                    .metrics
                    .otlp_batches_rejected_auth
                    .fetch_add(1, Ordering::Relaxed);
                return Err((
                    StatusCode::FORBIDDEN,
                    "OTLP Resource missing required xdr.agent.id / host.id".into(),
                ));
            }

            let resource_service_name = extract_resource_service_name(res_attrs);
            let fresh_workload_map = canonicalize_resource_workload_attrs(res_attrs);
            let sender_is_submaster = cas.is_registered_submaster(&resource_agent_id);

            // REV-H03: Strict mTLS binding check with clean static-mode / pre-enroll auto-bind
            // for valid `probe_ca_pem` client certs (strictly forbidding `xdr.probe_layer=master`!).
            let (direct_registered_layer, promoted_workload_attrs, fallback_app_name) =
                if let Some(existing_probe) = fleet.get(&resource_agent_id) {
                    if let Err(e) = fleet.verify_direct_peer_binding(peer, &resource_agent_id) {
                        state
                            .metrics
                            .otlp_batches_rejected_auth
                            .fetch_add(1, Ordering::Relaxed);
                        return Err((StatusCode::FORBIDDEN, e));
                    }
                    let l = existing_probe.probe_layer_enum();
                    let layer = if l == pb::ProbeLayer::Unspecified {
                        pb::ProbeLayer::Host
                    } else {
                        l
                    };
                    let (promoted, fb_app) = if !sender_is_submaster {
                        let fb_map = canonicalize_registered_labels(&existing_probe.labels);
                        let fb_app = sanitize_non_empty(
                            &existing_probe.app_name,
                            MAX_ORIGIN_SERVICE_NAME_BYTES,
                        );
                        (
                            finalize_promoted_workload_attrs(&fresh_workload_map, Some(&fb_map)),
                            fb_app,
                        )
                    } else {
                        (
                            finalize_promoted_workload_attrs(&fresh_workload_map, None),
                            None,
                        )
                    };
                    (layer, promoted, fb_app)
                } else if let Some(staged) = pending_auto_binds.get(&resource_agent_id) {
                    let layer = pb::ProbeLayer::try_from(staged.probe_layer)
                        .unwrap_or(pb::ProbeLayer::Host);
                    let fb_map = canonicalize_registered_labels(&staged.labels);
                    let fb_app =
                        sanitize_non_empty(&staged.app_name, MAX_ORIGIN_SERVICE_NAME_BYTES);
                    (
                        layer,
                        finalize_promoted_workload_attrs(&fresh_workload_map, Some(&fb_map)),
                        fb_app,
                    )
                } else {
                    let res_layer_raw = extract_str_attr(res_attrs, "xdr.probe_layer");
                    let auto_layer =
                        parse_resource_probe_layer(res_layer_raw).inspect_err(|_| {
                            state
                                .metrics
                                .otlp_batches_rejected_auth
                                .fetch_add(1, Ordering::Relaxed);
                        })?;
                    let reserved_master_id = resource_agent_id == state.config.master_node_id
                        || state
                            .config
                            .allowed_sub_masters
                            .iter()
                            .any(|e| e.master_node_id == resource_agent_id)
                        || sender_is_submaster;
                    if reserved_master_id {
                        state
                            .metrics
                            .otlp_batches_rejected_auth
                            .fetch_add(1, Ordering::Relaxed);
                        return Err((
                            StatusCode::FORBIDDEN,
                            format!(
                                "OTLP auto-bind forbidden for reserved Master ID {resource_agent_id:?}"
                            ),
                        ));
                    }
                    let promoted = finalize_promoted_workload_attrs(&fresh_workload_map, None);
                    if peer.cert_fp.is_some() {
                        let consumes_new_slot = fleet
                            .validate_otlp_auto_bind(
                                peer,
                                &resource_agent_id,
                                pending_new_slots_for_fp,
                            )
                            .map_err(|e| {
                                state
                                    .metrics
                                    .otlp_batches_rejected_auth
                                    .fetch_add(1, Ordering::Relaxed);
                                (StatusCode::FORBIDDEN, e)
                            })?;
                        if consumes_new_slot {
                            pending_new_slots_for_fp = pending_new_slots_for_fp.saturating_add(1);
                        }
                        let auto_bind_labels: BTreeMap<String, String> =
                            promoted.iter().cloned().collect();
                        let auto_app_name = if auto_layer == pb::ProbeLayer::Application {
                            resource_service_name
                                .as_deref()
                                .filter(|s| !s.eq_ignore_ascii_case("xdr-master"))
                                .unwrap_or("")
                                .to_string()
                        } else {
                            String::new()
                        };
                        pending_auto_binds.insert(
                            resource_agent_id.clone(),
                            RegistrationInput {
                                requested_agent_id: Some(resource_agent_id.clone()),
                                hostname: truncate_utf8(&resource_hostname, MAX_REG_FIELD_LEN),
                                os: truncate_utf8(
                                    extract_str_attr(res_attrs, "os.type").unwrap_or(""),
                                    MAX_REG_FIELD_LEN,
                                ),
                                ip_addrs: Vec::new(),
                                agent_version: truncate_utf8(
                                    extract_str_attr(res_attrs, "service.version").unwrap_or(""),
                                    MAX_REG_FIELD_LEN,
                                ),
                                arch: truncate_utf8(
                                    extract_str_attr(res_attrs, "host.arch").unwrap_or(""),
                                    MAX_REG_FIELD_LEN,
                                ),
                                probe_layer: auto_layer as i32,
                                runtime_kind: truncate_utf8(
                                    extract_str_attr(res_attrs, "telemetry.sdk.language")
                                        .unwrap_or(""),
                                    MAX_REG_FIELD_LEN,
                                ),
                                app_name: auto_app_name,
                                labels: auto_bind_labels,
                            },
                        );
                    }
                    (auto_layer, promoted, None)
                };

            for sl in &rl.scope_logs {
                for rec in &sl.log_records {
                    total_records_in_req = total_records_in_req.saturating_add(1);
                    if total_records_in_req > MAX_OTLP_RECORDS_PER_REQUEST {
                        state
                            .metrics
                            .otlp_batches_rejected_oversized
                            .fetch_add(1, Ordering::Relaxed);
                        return Err((
                            StatusCode::PAYLOAD_TOO_LARGE,
                            format!(
                                "OTLP request record count exceeds limit {MAX_OTLP_RECORDS_PER_REQUEST}"
                            ),
                        ));
                    }
                    let mut attrs = extract_flat_attrs(&rec.attributes);
                    let event_kind = attrs.get("xdr.event_kind").cloned().unwrap_or_default();
                    let is_keepalive = attrs
                        .get("xdr.keepalive")
                        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
                        || event_kind == "keepalive";

                    // 1. Direct-child data keepalive -> stage for hop-local consumption!
                    if is_keepalive {
                        *keepalive_counts
                            .entry(resource_agent_id.clone())
                            .or_insert(0) += 1;
                        continue;
                    }

                    data_seen_senders.insert(resource_agent_id.clone());

                    // 2. Watchdog alert handling (`xdr.watchdog.*`) -> read-only validation!
                    if event_kind.starts_with("xdr.watchdog.") {
                        if !sender_is_submaster {
                            state
                                .metrics
                                .otlp_batches_rejected_auth
                                .fetch_add(1, Ordering::Relaxed);
                            return Err((
                                StatusCode::FORBIDDEN,
                                format!(
                                    "ordinary leaf probe {resource_agent_id:?} is forbidden from injecting {event_kind:?}"
                                ),
                            ));
                        }
                        let ev = log_record_to_agent_event(&resource_agent_id, rec, &attrs);
                        let Some(alert) = WatchdogAlert::from_event(&ev) else {
                            return Err((
                                StatusCode::BAD_REQUEST,
                                "malformed xdr.watchdog.* event".into(),
                            ));
                        };
                        let validated = cas
                            .validate_cascaded_watchdog_alert(&resource_agent_id, alert)
                            .map_err(|e| {
                                state
                                    .metrics
                                    .otlp_batches_rejected_auth
                                    .fetch_add(1, Ordering::Relaxed);
                                (StatusCode::FORBIDDEN, e)
                            })?;
                        *watchdog_counts
                            .entry(resource_agent_id.clone())
                            .or_insert(0) += 1;
                        cascaded_watchdog_alerts.push(validated);
                        continue;
                    }

                    // 3. Determine record's logical origin agent_id (allowing sub-Masters to relay subtree events)
                    let origin_agent_id = attrs
                        .get("xdr.origin_agent_id")
                        .or_else(|| attrs.get("xdr.agent_id"))
                        .cloned()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| resource_agent_id.clone());

                    if origin_agent_id != resource_agent_id
                        && (!sender_is_submaster
                            || !cas.is_authorized_submaster_for_agent(
                                peer,
                                &resource_agent_id,
                                &origin_agent_id,
                            ))
                    {
                        state
                            .metrics
                            .otlp_batches_rejected_auth
                            .fetch_add(1, Ordering::Relaxed);
                        return Err((
                            StatusCode::FORBIDDEN,
                            format!(
                                "sender {resource_agent_id:?} is not authorized to emit events for agent_id {origin_agent_id:?}"
                            ),
                        ));
                    }

                    // 4. Anti-spoofing timestamp calibration:
                    //    - Direct leaf probes MUST NEVER inject xdr.cascade.calibrated_unix_ns or
                    //      xdr.timestamp_anomaly: strip & overwrite with Master calibration!
                    //    - Authenticated sub-Masters may supply pre-calibrated timestamps, STILL
                    //      clamped strictly to [arrival_ns - 24h, arrival_ns + 60s]!
                    let raw_ts_ns = rec.time_unix_nano as i64;
                    let is_spooled = attrs
                        .get("xdr.spooled")
                        .or_else(|| attrs.get("xdr.from_spool"))
                        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                    let (calibrated_ts_ns, timestamp_anomaly) = if sender_is_submaster
                        && let Some(pre_cal) = attrs
                            .get("xdr.cascade.calibrated_unix_ns")
                            .and_then(|s| s.parse::<i64>().ok())
                    {
                        let min_ts = arrival_ns.saturating_sub(MAX_SUBMASTER_PRECAL_PAST_NS);
                        let max_ts = arrival_ns.saturating_add(MAX_SUBMASTER_PRECAL_FUTURE_NS);
                        let out_of_range = pre_cal < min_ts || pre_cal > max_ts;
                        let clamped = pre_cal.clamp(min_ts, max_ts);
                        let anom = out_of_range
                            || attrs
                                .get("xdr.timestamp_anomaly")
                                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                        attrs.insert("xdr.cascade.calibrated_unix_ns".into(), clamped.to_string());
                        if anom {
                            attrs.insert("xdr.timestamp_anomaly".into(), "true".into());
                        } else {
                            attrs.remove("xdr.timestamp_anomaly");
                        }
                        (clamped, anom)
                    } else {
                        // Direct leaf probe (or sub-Master without pre-calibrated header): strip
                        // any untrusted spoofed headers and compute authoritative calibration!
                        attrs.remove("xdr.cascade.calibrated_unix_ns");
                        attrs.remove("xdr.timestamp_anomaly");
                        let cal = fleet.peek_calibrate_event_ts(
                            &origin_agent_id,
                            raw_ts_ns,
                            arrival_ns,
                            is_spooled,
                        );
                        pending_calibrations.push((origin_agent_id.clone(), raw_ts_ns, is_spooled));
                        attrs.insert(
                            "xdr.cascade.calibrated_unix_ns".into(),
                            cal.calibrated_ts_ns.to_string(),
                        );
                        if cal.timestamp_anomaly {
                            attrs.insert("xdr.timestamp_anomaly".into(), "true".into());
                        }
                        (cal.calibrated_ts_ns, cal.timestamp_anomaly)
                    };

                    // 5. Authoritative probe_layer: strictly from FleetRegistry (direct) or
                    //    SubtreeRouteEntry (relayed subtree) — NEVER from untrusted record attributes!
                    let probe_layer = if sender_is_submaster && origin_agent_id != resource_agent_id
                    {
                        cas.route_probe_layer(&origin_agent_id)
                            .filter(|&l| l != pb::ProbeLayer::Unspecified)
                            .unwrap_or(pb::ProbeLayer::Host)
                    } else {
                        direct_registered_layer
                    };
                    attrs.insert(
                        "xdr.probe_layer".into(),
                        probe_layer_label(probe_layer).into(),
                    );

                    // REV-M03 / R2-MED-01: Stamp, sanitize, and preserve `xdr.origin_hostname`
                    // across multi-tier relays so leaf hostnames survive sub-Master northbound hops!
                    let origin_hostname = if sender_is_submaster {
                        attrs
                            .get("xdr.origin_hostname")
                            .map(|raw| xdr_proto::sanitize_hostname(raw))
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| resource_hostname.clone())
                    } else {
                        resource_hostname.clone()
                    };
                    attrs.insert("xdr.origin_hostname".into(), origin_hostname.clone());

                    let mut orig_ev = log_record_to_agent_event(&origin_agent_id, rec, &attrs);
                    orig_ev
                        .attributes
                        .insert("xdr.origin_hostname".into(), origin_hostname.clone());
                    orig_ev.attributes.insert(
                        "xdr.cascade.calibrated_unix_ns".into(),
                        calibrated_ts_ns.to_string(),
                    );
                    if timestamp_anomaly {
                        orig_ev
                            .attributes
                            .insert("xdr.timestamp_anomaly".into(), "true".into());
                    } else {
                        orig_ev.attributes.remove("xdr.timestamp_anomaly");
                    }

                    let priority = priority_from_record(rec, &attrs, orig_ev.class_uid);
                    orig_ev.priority = priority.as_proto() as i32;

                    let nat_community_id = attrs
                        .get("xdr.nat_community_id")
                        .cloned()
                        .unwrap_or_default();
                    let rule_id = attrs
                        .get("rule_id")
                        .or_else(|| attrs.get("xdr.rule_id"))
                        .cloned()
                        .unwrap_or_default();
                    // REV-M01: Read `enforcement_action` and `protection_mode` attributes (alongside
                    // legacy/plane-specific attributes and RASP JSON fallback).
                    let mut action = attrs
                        .get("enforcement_action")
                        .or_else(|| attrs.get("action"))
                        .or_else(|| attrs.get("lsm_action"))
                        .or_else(|| attrs.get("rasp.action"))
                        .cloned()
                        .unwrap_or_default();
                    let mut mode = attrs
                        .get("protection_mode")
                        .or_else(|| attrs.get("mode"))
                        .or_else(|| attrs.get("lsm_mode"))
                        .or_else(|| attrs.get("app_protection_mode"))
                        .cloned()
                        .unwrap_or_default();
                    if (action.is_empty() || mode.is_empty())
                        && probe_layer == pb::ProbeLayer::Application
                        && let Ok(parsed_body) =
                            serde_json::from_str::<serde_json::Value>(&orig_ev.raw_json)
                        && let Some(rasp_obj) = parsed_body.get("xdr_rasp")
                    {
                        if action.is_empty()
                            && let Some(ea) =
                                rasp_obj.get("enforcement_action").and_then(|v| v.as_str())
                        {
                            action = ea.to_string();
                        }
                        if mode.is_empty()
                            && let Some(pm) =
                                rasp_obj.get("protection_mode").and_then(|v| v.as_str())
                        {
                            mode = pm.to_string();
                        }
                    }

                    // 6. Controlled northbound workload attribute promotion & authoritative
                    //    `xdr.origin_service_name` (strictly after keepalive/watchdog/layer/action
                    //    extraction, isolated across sub-Master relays, and budget-capped!).
                    if !sender_is_submaster || origin_agent_id == resource_agent_id {
                        attrs.retain(|k, _| !k.eq_ignore_ascii_case("xdr.origin_service_name"));
                        orig_ev
                            .attributes
                            .retain(|k, _| !k.eq_ignore_ascii_case("xdr.origin_service_name"));
                        let origin_service_name = resource_service_name
                            .as_deref()
                            .or(fallback_app_name.as_deref())
                            .filter(|s| {
                                probe_layer == pb::ProbeLayer::Master
                                    || !s.eq_ignore_ascii_case("xdr-master")
                            });
                        if let Some(svc) = origin_service_name {
                            charge_promoted_attr_bytes(
                                state,
                                &mut batch_promoted_attr_bytes,
                                "xdr.origin_service_name".len(),
                                svc.len(),
                            )?;
                            attrs.insert("xdr.origin_service_name".into(), svc.to_string());
                            orig_ev
                                .attributes
                                .insert("xdr.origin_service_name".into(), svc.to_string());
                        }

                        for (k, v) in &promoted_workload_attrs {
                            let already_present = attrs.contains_key(k)
                                || attrs
                                    .keys()
                                    .any(|existing| existing.eq_ignore_ascii_case(k));
                            if already_present {
                                continue;
                            }
                            charge_promoted_attr_bytes(
                                state,
                                &mut batch_promoted_attr_bytes,
                                k.len(),
                                v.len(),
                            )?;
                            attrs.insert(k.clone(), v.clone());
                            orig_ev.attributes.insert(k.clone(), v.clone());
                        }
                    } else {
                        // Sub-Master relayed descendant: never overwrite from the intermediate
                        // sub-Master's Resource, sanitize & budget-charge `xdr.origin_service_name`,
                        // strip smuggled `RESERVED_RESOURCE_ATTRS` (except authoritative
                        // `xdr.probe_layer`), and sanitize + clamp + budget-charge relayed
                        // descendant workload attributes without truncating legitimate per-event
                        // system/evidence fields.
                        let existing_svc =
                            attrs.get("xdr.origin_service_name").cloned().or_else(|| {
                                attrs
                                    .iter()
                                    .find(|(k, _)| {
                                        k.eq_ignore_ascii_case("xdr.origin_service_name")
                                    })
                                    .map(|(_, v)| v.clone())
                            });
                        attrs.retain(|k, _| !k.eq_ignore_ascii_case("xdr.origin_service_name"));
                        orig_ev
                            .attributes
                            .retain(|k, _| !k.eq_ignore_ascii_case("xdr.origin_service_name"));
                        if let Some(raw_svc) = existing_svc {
                            let cleaned =
                                sanitize_workload_text(&raw_svc, MAX_ORIGIN_SERVICE_NAME_BYTES);
                            if !cleaned.is_empty()
                                && (probe_layer == pb::ProbeLayer::Master
                                    || !cleaned.eq_ignore_ascii_case("xdr-master"))
                            {
                                charge_promoted_attr_bytes(
                                    state,
                                    &mut batch_promoted_attr_bytes,
                                    "xdr.origin_service_name".len(),
                                    cleaned.len(),
                                )?;
                                attrs.insert("xdr.origin_service_name".into(), cleaned.clone());
                                orig_ev
                                    .attributes
                                    .insert("xdr.origin_service_name".into(), cleaned);
                            }
                        }

                        let relayed_entries: Vec<(String, String)> =
                            attrs.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
                        // Case-insensitive deduplication map for retained relayed workload attrs:
                        // `cleaned_k_lower -> (cleaned_k, cleaned_v, is_lowercase, is_raw_clean)`.
                        let mut relayed_workload_winners: BTreeMap<
                            String,
                            (String, String, bool, bool),
                        > = BTreeMap::new();
                        for (raw_k, raw_v) in relayed_entries {
                            let raw_k_lower = raw_k.to_ascii_lowercase();
                            let cleaned_k =
                                sanitize_workload_text(&raw_k, MAX_PROMOTED_WORKLOAD_KEY_BYTES);
                            let cleaned_k_lower = cleaned_k.to_ascii_lowercase();

                            let is_reserved_resource = RESERVED_RESOURCE_ATTRS.iter().any(|r| {
                                r.eq_ignore_ascii_case(&raw_k_lower)
                                    || r.eq_ignore_ascii_case(&cleaned_k_lower)
                            });
                            if is_reserved_resource && raw_k != "xdr.probe_layer" {
                                attrs.remove(&raw_k);
                                orig_ev.attributes.remove(&raw_k);
                                continue;
                            }

                            let has_dirty_key_chars = raw_k
                                .chars()
                                .any(|ch| ch.is_ascii_control() || ch.is_ascii_whitespace());
                            if !has_dirty_key_chars
                                && (raw_k_lower.starts_with("xdr.")
                                    || raw_k_lower.starts_with("ocsf."))
                            {
                                // Reject non-lowercase `xdr.*` / `ocsf.*` spoofs (e.g.
                                // `XDR.ORIGIN_AGENT_ID`, `OCSF.CLASS_UID`, `XDR.ROLLUP`) so they
                                // cannot coexist with canonical lowercase keys.
                                if raw_k != raw_k_lower {
                                    attrs.remove(&raw_k);
                                    orig_ev.attributes.remove(&raw_k);
                                    continue;
                                }
                                if raw_v.chars().any(|ch| ch.is_ascii_control()) {
                                    let stripped: String =
                                        raw_v.chars().filter(|ch| !ch.is_ascii_control()).collect();
                                    attrs.insert(raw_k.clone(), stripped.clone());
                                    orig_ev.attributes.insert(raw_k, stripped);
                                }
                                continue;
                            }

                            if !has_dirty_key_chars
                                && (raw_k_lower.starts_with("rasp.")
                                    || WORKLOAD_PROMOTION_DENYLIST.contains(&raw_k_lower.as_str()))
                            {
                                // Strip ASCII control characters in place without truncating
                                // legitimate per-event `detail` / `evidence` length to 256B.
                                if raw_v.chars().any(|ch| ch.is_ascii_control()) {
                                    let stripped: String =
                                        raw_v.chars().filter(|ch| !ch.is_ascii_control()).collect();
                                    attrs.insert(raw_k.clone(), stripped.clone());
                                    orig_ev.attributes.insert(raw_k, stripped);
                                }
                                continue;
                            }

                            // Remove raw entry first; only deduplicated, sanitized workload winners
                            // are re-inserted below (enforcing case-insensitive uniqueness across
                            // ALL retained workload keys and preferring canonical lowercase keys).
                            attrs.remove(&raw_k);
                            orig_ev.attributes.remove(&raw_k);

                            if cleaned_k.is_empty()
                                || cleaned_k.chars().any(|ch| ch.is_ascii_whitespace())
                                || is_denylisted_workload_key(&cleaned_k_lower)
                            {
                                continue;
                            }

                            let cleaned_v =
                                sanitize_workload_text(&raw_v, MAX_PROMOTED_WORKLOAD_VAL_BYTES);
                            if cleaned_v.is_empty() {
                                continue;
                            }

                            let is_lowercase = cleaned_k == cleaned_k_lower;
                            let is_raw_clean = raw_k == cleaned_k;
                            match relayed_workload_winners.get_mut(&cleaned_k_lower) {
                                None => {
                                    relayed_workload_winners.insert(
                                        cleaned_k_lower,
                                        (cleaned_k, cleaned_v, is_lowercase, is_raw_clean),
                                    );
                                }
                                Some(existing) => {
                                    if (is_lowercase, is_raw_clean) > (existing.2, existing.3) {
                                        *existing =
                                            (cleaned_k, cleaned_v, is_lowercase, is_raw_clean);
                                    }
                                }
                            }
                        }

                        for (_, (k, v, _, _)) in relayed_workload_winners {
                            charge_promoted_attr_bytes(
                                state,
                                &mut batch_promoted_attr_bytes,
                                k.len(),
                                v.len(),
                            )?;
                            attrs.insert(k.clone(), v.clone());
                            orig_ev.attributes.insert(k, v);
                        }
                    }

                    // 7. Single-event encoded size cap (prevents > 3 MiB poison pills in xdr-spool)
                    if orig_ev.encoded_len() > MAX_SINGLE_EVENT_BYTES {
                        state
                            .metrics
                            .otlp_batches_rejected_oversized
                            .fetch_add(1, Ordering::Relaxed);
                        return Err((
                            StatusCode::PAYLOAD_TOO_LARGE,
                            format!(
                                "single OTLP AgentEvent encoded size exceeds limit {MAX_SINGLE_EVENT_BYTES} bytes"
                            ),
                        ));
                    }

                    let event_id = CorrelatedEvent::compute_event_id(
                        &origin_agent_id,
                        raw_ts_ns,
                        orig_ev.class_uid,
                        &orig_ev.process_guid,
                        &orig_ev.community_id,
                        &orig_ev.raw_json,
                    );

                    *enqueued_counts
                        .entry(resource_agent_id.clone())
                        .or_insert(0) += 1;
                    normalized_batch.push(CorrelatedEvent {
                        event_id,
                        agent_id: origin_agent_id,
                        hostname: origin_hostname,
                        probe_layer,
                        class_uid: orig_ev.class_uid,
                        activity_id: orig_ev.activity_id,
                        priority,
                        raw_ts_ns,
                        calibrated_ts_ns,
                        arrival_ts_ns: arrival_ns,
                        timestamp_anomaly,
                        process_guid: orig_ev.process_guid.clone(),
                        parent_process_guid: orig_ev.parent_process_guid.clone(),
                        username: orig_ev.username.clone(),
                        conn_tuple: orig_ev.conn_tuple.clone(),
                        nat_conn_tuple: orig_ev.nat_conn_tuple.clone(),
                        community_id: orig_ev.community_id.clone(),
                        nat_community_id,
                        trace_id: orig_ev.trace_id.clone(),
                        span_id: orig_ev.span_id.clone(),
                        session_uid: orig_ev.session_uid.clone(),
                        target_path: orig_ev.target_path.clone(),
                        rule_id,
                        action,
                        mode,
                        event_kind,
                        raw_json: orig_ev.raw_json.clone(),
                        attributes: attrs,
                        original_event: orig_ev,
                    });
                }
            }
        }
    }

    // Pass 1c: Grant top-20% Critical reserve admission ONLY when ALL enqueued records are Critical/watchdog!
    // (Prevents 1 fake Critical record from smuggling 9,999 Low records into the top-20% reserve!)
    let all_enqueued_critical = !normalized_batch.is_empty()
        && normalized_batch.iter().all(|e| {
            e.priority == Priority::Critical
                || e.class_uid == 2005
                || e.event_kind.starts_with("xdr.watchdog.")
        });

    // Pass 1d: Dedicated per-agent rate limiting (normal bucket AND priority/keepalive bucket!).
    // Zero mutations have occurred yet if rejected!
    let mut priority_costs: HashMap<String, usize> = HashMap::new();
    for (s, c) in &keepalive_counts {
        *priority_costs.entry(s.clone()).or_insert(0) += *c;
    }
    for (s, c) in &watchdog_counts {
        *priority_costs.entry(s.clone()).or_insert(0) += *c;
    }
    if all_enqueued_critical {
        for (s, c) in &enqueued_counts {
            *priority_costs.entry(s.clone()).or_insert(0) += *c;
        }
    }
    if !all_enqueued_critical
        && !enqueued_counts.is_empty()
        && !state.check_batch_rate_limit(&enqueued_counts, false)
    {
        state
            .metrics
            .otlp_batches_rejected_rate_limit
            .fetch_add(1, Ordering::Relaxed);
        return Ok(ExportLogsServiceResponse {
            partial_success: Some(ExportLogsPartialSuccess {
                rejected_log_records: total_records_in_req as i64,
                error_message: "per-agent OTLP rate limit exceeded".into(),
            }),
        });
    }
    if !priority_costs.is_empty() && !state.check_batch_rate_limit(&priority_costs, true) {
        state
            .metrics
            .otlp_batches_rejected_rate_limit
            .fetch_add(1, Ordering::Relaxed);
        return Ok(ExportLogsServiceResponse {
            partial_success: Some(ExportLogsPartialSuccess {
                rejected_log_records: total_records_in_req as i64,
                error_message: "per-agent Critical/keepalive OTLP rate limit exceeded".into(),
            }),
        });
    }

    // Pass 1e: Whole-batch atomic ingestion queue check BEFORE committing any state mutations!
    let batch_len = normalized_batch.len();
    if batch_len > 0
        && let Err(rejected) = state
            .ingest_queue
            .try_enqueue_batch(normalized_batch, all_enqueued_critical)
    {
        state
            .metrics
            .otlp_batches_rejected_backpressure
            .fetch_add(1, Ordering::Relaxed);
        state
            .metrics
            .otlp_records_rejected_backpressure
            .fetch_add(rejected as u64, Ordering::Relaxed);
        return Ok(ExportLogsServiceResponse {
            partial_success: Some(ExportLogsPartialSuccess {
                rejected_log_records: total_records_in_req as i64,
                error_message:
                    "whole-batch atomic backpressure rejection (80% normal queue cap; top 20% reserved exclusively for pure-Critical batches)"
                        .into(),
            }),
        });
    }

    // Pass 2: Atomic Commit! All auth, depth, rate-limit, and queue checks have passed!
    let mut auto_bound_any = false;
    {
        // Strict global lock order: fleet -> cascade
        let mut fleet = state.fleet.lock().unwrap();
        let mut cas = state.cascade.lock().unwrap();
        for (_, reg_input) in pending_auto_binds {
            if fleet.register(peer, reg_input, now_ms).is_ok() {
                auto_bound_any = true;
            }
        }
        for sender in keepalive_counts.keys() {
            fleet.record_data_seen(sender, now_ms);
            cas.record_healthy_keepalive(sender, now_ms);
        }
        for sender in &data_seen_senders {
            fleet.record_data_seen(sender, now_ms);
        }
        for (origin_id, raw_ts_ns, is_spooled) in pending_calibrations {
            fleet.calibrate_event_ts_with_spool(&origin_id, raw_ts_ns, arrival_ns, is_spooled);
        }
        for alert in &cascaded_watchdog_alerts {
            cas.record_validated_watchdog_alert(alert.clone());
        }
    }
    if auto_bound_any {
        state.subtree_dirty_notify.notify_one();
    }

    let total_keepalives: usize = keepalive_counts.values().sum();
    if total_keepalives > 0 {
        state
            .metrics
            .data_keepalives_consumed_locally
            .fetch_add(total_keepalives as u64, Ordering::Relaxed);
    }
    if batch_len > 0 {
        state
            .metrics
            .otlp_records_accepted
            .fetch_add(batch_len as u64, Ordering::Relaxed);
    }
    if !cascaded_watchdog_alerts.is_empty() {
        state
            .metrics
            .watchdog_alerts_forwarded
            .fetch_add(cascaded_watchdog_alerts.len() as u64, Ordering::Relaxed);
        let events: Vec<pb::AgentEvent> = cascaded_watchdog_alerts
            .iter()
            .map(WatchdogAlert::to_agent_event)
            .collect();
        state.northbound.enqueue_protected(events, true).await;
    }

    Ok(ExportLogsServiceResponse {
        partial_success: None,
    })
}

/// Checks `AnyValue` nesting depth `<= MAX_OTLP_ANYVALUE_DEPTH` (16).
pub fn check_any_value_depth(val: &AnyValue, depth: usize) -> Result<(), String> {
    if depth > MAX_OTLP_ANYVALUE_DEPTH {
        return Err(format!(
            "OTLP AnyValue nesting depth exceeds limit {MAX_OTLP_ANYVALUE_DEPTH}"
        ));
    }
    match &val.value {
        Some(any_value::Value::ArrayValue(arr)) => {
            for item in &arr.values {
                check_any_value_depth(item, depth + 1)?;
            }
        }
        Some(any_value::Value::KvlistValue(kvl)) => {
            for kv in &kvl.values {
                if let Some(v) = &kv.value {
                    check_any_value_depth(v, depth + 1)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Streaming bounded raw wire body reader (`<= max_bytes`, `<= timeout`).
async fn read_bounded_wire(
    mut body: Incoming,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>, (StatusCode, String)> {
    let mut out = Vec::new();
    tokio::time::timeout(timeout, async {
        while let Some(frame_res) = body.frame().await {
            let frame = frame_res
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("wire read error: {e}")))?;
            if let Some(chunk) = frame.data_ref() {
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    return Err((
                        StatusCode::PAYLOAD_TOO_LARGE,
                        format!("OTLP wire payload exceeds {max_bytes} bytes"),
                    ));
                }
                out.extend_from_slice(chunk);
            }
        }
        Ok(out)
    })
    .await
    .map_err(|_| {
        (
            StatusCode::REQUEST_TIMEOUT,
            "OTLP body read timed out".into(),
        )
    })?
}

/// Streaming bounded gzip decompression (`<= max_bytes`, constant memory against gzip bombs!).
pub fn gunzip_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let decoder = GzDecoder::new(compressed);
    let mut limited = decoder.take((max_bytes as u64).saturating_add(1));
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = limited
            .read(&mut buf)
            .map_err(|e| format!("invalid gzip payload: {e}"))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(format!(
                "decompressed gzip OTLP payload exceeds hard limit {max_bytes} bytes"
            ));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Validates total `serde_json::Value` container nesting depth `<= MAX_OTLP_ANYVALUE_DEPTH` (16)
/// fail-closed before OTLP/JSON conversion.
pub fn check_json_value_depth(val: &serde_json::Value, depth: usize) -> Result<(), String> {
    if depth > MAX_OTLP_ANYVALUE_DEPTH {
        return Err(format!(
            "OTLP JSON nesting depth exceeds limit {MAX_OTLP_ANYVALUE_DEPTH}"
        ));
    }
    match val {
        serde_json::Value::Array(arr) => {
            for item in arr {
                check_json_value_depth(item, depth + 1)?;
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                check_json_value_depth(v, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Lightweight deterministic OTLP/JSON decoder (`ExportLogsServiceRequest` JSON encoding).
/// Fail-closed: validates total `serde_json::Value` nesting depth `<= 16` AND propagates any
/// `AnyValue` depth/conversion error instead of silently dropping values!
pub fn parse_otlp_json(raw: &[u8]) -> Result<ExportLogsServiceRequest, String> {
    let val: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| format!("invalid OTLP JSON: {e}"))?;
    check_json_value_depth(&val, 0)?;

    let mut resource_logs = Vec::new();
    if let Some(rls) = val.get("resourceLogs").and_then(|v| v.as_array()) {
        for rl in rls {
            let resource = match rl.get("resource") {
                Some(r) => Some(xdr_proto::pb::otel::resource::v1::Resource {
                    attributes: parse_json_kvs(r.get("attributes"))?,
                    dropped_attributes_count: 0,
                }),
                None => None,
            };
            let mut scope_logs = Vec::new();
            if let Some(sls) = rl.get("scopeLogs").and_then(|v| v.as_array()) {
                for sl in sls {
                    let mut log_records = Vec::new();
                    if let Some(recs) = sl.get("logRecords").and_then(|v| v.as_array()) {
                        for r in recs {
                            let time_unix_nano = parse_json_u64(r.get("timeUnixNano"));
                            let observed_time_unix_nano =
                                parse_json_u64(r.get("observedTimeUnixNano"));
                            let severity_number =
                                r.get("severityNumber")
                                    .and_then(|v| v.as_i64())
                                    .unwrap_or(0) as i32;
                            let severity_text = r
                                .get("severityText")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let body = r
                                .get("body")
                                .map(|b| parse_json_any_value(b, 0))
                                .transpose()?;
                            let attributes = parse_json_kvs(r.get("attributes"))?;
                            let trace_id = r
                                .get("traceId")
                                .and_then(|v| v.as_str())
                                .and_then(xdr_proto::dsse::decode_hex)
                                .unwrap_or_default();
                            let span_id = r
                                .get("spanId")
                                .and_then(|v| v.as_str())
                                .and_then(xdr_proto::dsse::decode_hex)
                                .unwrap_or_default();
                            log_records.push(LogRecord {
                                time_unix_nano,
                                observed_time_unix_nano,
                                severity_number,
                                severity_text,
                                body,
                                attributes,
                                dropped_attributes_count: 0,
                                flags: 0,
                                trace_id,
                                span_id,
                                event_name: r
                                    .get("eventName")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string(),
                            });
                        }
                    }
                    scope_logs.push(xdr_proto::pb::otel::logs::v1::ScopeLogs {
                        scope: None,
                        log_records,
                        schema_url: String::new(),
                    });
                }
            }
            resource_logs.push(xdr_proto::pb::otel::logs::v1::ResourceLogs {
                resource,
                scope_logs,
                schema_url: String::new(),
            });
        }
    }
    Ok(ExportLogsServiceRequest { resource_logs })
}

fn parse_json_u64(v: Option<&serde_json::Value>) -> u64 {
    match v {
        Some(serde_json::Value::Number(n)) => n.as_u64().unwrap_or(0),
        Some(serde_json::Value::String(s)) => s.parse::<u64>().unwrap_or(0),
        _ => 0,
    }
}

fn parse_json_kvs(v: Option<&serde_json::Value>) -> Result<Vec<KeyValue>, String> {
    let Some(arr) = v.and_then(|x| x.as_array()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(key) = item.get("key").and_then(|k| k.as_str()) else {
            continue;
        };
        let val = item
            .get("value")
            .map(|vv| parse_json_any_value(vv, 0))
            .transpose()?;
        out.push(KeyValue {
            key: key.to_string(),
            value: val,
        });
    }
    Ok(out)
}

fn parse_json_any_value(v: &serde_json::Value, depth: usize) -> Result<AnyValue, String> {
    if depth > MAX_OTLP_ANYVALUE_DEPTH {
        return Err("OTLP JSON AnyValue nesting exceeds depth 16".into());
    }
    let Some(obj) = v.as_object() else {
        return Ok(AnyValue {
            value: Some(any_value::Value::StringValue(v.to_string())),
        });
    };
    if let Some(s) = obj.get("stringValue").and_then(|x| x.as_str()) {
        return Ok(AnyValue {
            value: Some(any_value::Value::StringValue(s.to_string())),
        });
    }
    if let Some(i) = obj.get("intValue") {
        let n = i
            .as_i64()
            .or_else(|| i.as_str().and_then(|s| s.parse().ok()))
            .unwrap_or(0);
        return Ok(AnyValue {
            value: Some(any_value::Value::IntValue(n)),
        });
    }
    if let Some(b) = obj.get("boolValue").and_then(|x| x.as_bool()) {
        return Ok(AnyValue {
            value: Some(any_value::Value::BoolValue(b)),
        });
    }
    if let Some(f) = obj.get("doubleValue").and_then(|d| {
        d.as_f64()
            .or_else(|| d.as_str().and_then(|s| s.parse::<f64>().ok()))
    }) {
        return Ok(AnyValue {
            value: Some(any_value::Value::DoubleValue(f)),
        });
    }
    if let Some(arr) = obj
        .get("arrayValue")
        .and_then(|a| a.get("values"))
        .and_then(|x| x.as_array())
    {
        let mut vals = Vec::with_capacity(arr.len());
        for item in arr {
            vals.push(parse_json_any_value(item, depth + 1)?);
        }
        return Ok(AnyValue {
            value: Some(any_value::Value::ArrayValue(
                xdr_proto::pb::otel::common::v1::ArrayValue { values: vals },
            )),
        });
    }
    if let Some(kvl) = obj
        .get("kvlistValue")
        .and_then(|a| a.get("values"))
        .and_then(|x| x.as_array())
    {
        let mut vals = Vec::with_capacity(kvl.len());
        for item in kvl {
            let key = item
                .get("key")
                .and_then(|k| k.as_str())
                .unwrap_or("")
                .to_string();
            let val = item
                .get("value")
                .map(|vv| parse_json_any_value(vv, depth + 1))
                .transpose()?;
            vals.push(KeyValue { key, value: val });
        }
        return Ok(AnyValue {
            value: Some(any_value::Value::KvlistValue(
                xdr_proto::pb::otel::common::v1::KeyValueList { values: vals },
            )),
        });
    }
    Ok(AnyValue { value: None })
}

fn extract_str_attr<'a>(attrs: &'a [KeyValue], key: &str) -> Option<&'a str> {
    attrs.iter().find(|kv| kv.key == key).and_then(|kv| {
        match kv.value.as_ref()?.value.as_ref()? {
            any_value::Value::StringValue(s) => Some(s.as_str()),
            _ => None,
        }
    })
}

fn extract_flat_attrs(attrs: &[KeyValue]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for kv in attrs {
        if let Some(v) = kv.value.as_ref().and_then(|a| a.value.as_ref()) {
            let s = match v {
                any_value::Value::StringValue(s) => s.clone(),
                any_value::Value::IntValue(i) => i.to_string(),
                any_value::Value::BoolValue(b) => b.to_string(),
                any_value::Value::DoubleValue(d) => d.to_string(),
                _ => continue,
            };
            out.insert(kv.key.clone(), s);
        }
    }
    out
}

fn log_record_to_agent_event(
    agent_id: &str,
    rec: &LogRecord,
    attrs: &BTreeMap<String, String>,
) -> pb::AgentEvent {
    let raw_json = match rec.body.as_ref().and_then(|b| b.value.as_ref()) {
        Some(any_value::Value::StringValue(s)) => s.clone(),
        _ => "{}".to_string(),
    };
    let parsed_raw = serde_json::from_str::<serde_json::Value>(&raw_json).ok();
    let class_uid = attrs
        .get("ocsf.class_uid")
        .and_then(|s| s.parse::<u32>().ok())
        .or_else(|| {
            parsed_raw
                .as_ref()
                .and_then(|v| v.get("class_uid").and_then(|c| c.as_u64()))
                .map(|c| c as u32)
        })
        .unwrap_or(0);
    let activity_id = attrs
        .get("ocsf.activity_id")
        .and_then(|s| s.parse::<u32>().ok())
        .or_else(|| {
            parsed_raw
                .as_ref()
                .and_then(|v| v.get("activity_id").and_then(|a| a.as_u64()))
                .map(|a| a as u32)
        })
        .unwrap_or(0);
    let trace_id = if !rec.trace_id.is_empty() {
        encode_hex(&rec.trace_id)
    } else {
        attrs.get("xdr.trace_id").cloned().unwrap_or_default()
    };
    let span_id = if !rec.span_id.is_empty() {
        encode_hex(&rec.span_id)
    } else {
        attrs.get("xdr.span_id").cloned().unwrap_or_default()
    };
    let mut pb_attrs: HashMap<String, String> =
        attrs.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    pb_attrs.insert("xdr.origin_agent_id".into(), agent_id.to_string());

    pb::AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns: rec.time_unix_nano as i64,
        class_uid,
        activity_id,
        priority: priority_from_record(rec, attrs, class_uid).as_proto() as i32,
        process_guid: attrs.get("xdr.process_guid").cloned().unwrap_or_default(),
        parent_process_guid: attrs
            .get("xdr.parent_process_guid")
            .cloned()
            .unwrap_or_default(),
        username: attrs.get("xdr.username").cloned().unwrap_or_default(),
        conn_tuple: attrs.get("xdr.conn_tuple").cloned().unwrap_or_default(),
        nat_conn_tuple: attrs.get("xdr.nat_conn_tuple").cloned().unwrap_or_default(),
        community_id: attrs.get("xdr.community_id").cloned().unwrap_or_default(),
        trace_id,
        span_id,
        session_uid: attrs.get("xdr.session_uid").cloned().unwrap_or_default(),
        cgroup_id: attrs
            .get("xdr.cgroup_id")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        target_path: attrs.get("xdr.target_path").cloned().unwrap_or_default(),
        dropped_events: attrs
            .get("xdr.dropped_events")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0),
        raw_json,
        attributes: pb_attrs,
    }
}

fn priority_from_record(
    rec: &LogRecord,
    attrs: &BTreeMap<String, String>,
    class_uid: u32,
) -> Priority {
    if let Some(p) = attrs.get("xdr.priority") {
        match p.to_ascii_lowercase().as_str() {
            "critical" => return Priority::Critical,
            "standard" => return Priority::Standard,
            "low" => return Priority::Low,
            _ => {}
        }
    }
    if class_uid == 2005 || class_uid == 2004 {
        return Priority::Critical;
    }
    if rec.severity_number >= SeverityNumber::Error as i32 {
        Priority::Critical
    } else if rec.severity_number >= SeverityNumber::Info as i32 {
        Priority::Standard
    } else if rec.severity_number == 0 && !rec.severity_text.is_empty() {
        match rec.severity_text.trim().to_ascii_uppercase().as_str() {
            "ERROR" | "FATAL" | "CRITICAL" => Priority::Critical,
            "WARN" | "WARNING" | "INFO" => Priority::Standard,
            _ => Priority::Low,
        }
    } else {
        Priority::Low
    }
}

fn parse_resource_probe_layer(raw: Option<&str>) -> Result<pb::ProbeLayer, (StatusCode, String)> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok(pb::ProbeLayer::Host),
        Some(s) => match s.to_ascii_lowercase().as_str() {
            "host" | "probe_layer_host" | "1" => Ok(pb::ProbeLayer::Host),
            "application" | "app" | "rasp" | "probe_layer_application" | "2" => {
                Ok(pb::ProbeLayer::Application)
            }
            "network" | "ndr" | "probe_layer_network" | "3" => Ok(pb::ProbeLayer::Network),
            "cloud" | "probe_layer_cloud" | "4" => Ok(pb::ProbeLayer::Cloud),
            "master" | "probe_layer_master" | "5" => Err((
                StatusCode::FORBIDDEN,
                "OTLP auto-bind strictly forbids xdr.probe_layer=master".into(),
            )),
            other => Err((
                StatusCode::FORBIDDEN,
                format!("unsupported xdr.probe_layer {other:?} for OTLP auto-bind"),
            )),
        },
    }
}

fn charge_promoted_attr_bytes(
    state: &MasterState,
    batch_bytes: &mut usize,
    key_len: usize,
    val_len: usize,
) -> Result<(), (StatusCode, String)> {
    let charge = key_len
        .saturating_add(val_len)
        .saturating_add(PROMOTED_ATTR_ENTRY_OVERHEAD_BYTES);
    *batch_bytes = batch_bytes.saturating_add(charge);
    if *batch_bytes > MAX_BATCH_PROMOTED_ATTR_BYTES {
        state
            .metrics
            .otlp_batches_rejected_oversized
            .fetch_add(1, Ordering::Relaxed);
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "OTLP batch promoted attribute bytes exceed limit {MAX_BATCH_PROMOTED_ATTR_BYTES}"
            ),
        ));
    }
    Ok(())
}

fn sanitize_non_empty(raw: &str, max_bytes: usize) -> Option<String> {
    let s = sanitize_workload_text(raw, max_bytes);
    (!s.is_empty()).then_some(s)
}

fn extract_resource_service_name(res_attrs: &[KeyValue]) -> Option<String> {
    res_attrs.iter().find_map(|kv| {
        if kv.key != "service.name" {
            return None;
        }
        let any_value::Value::StringValue(raw) = kv.value.as_ref()?.value.as_ref()? else {
            return None;
        };
        sanitize_non_empty(raw, MAX_ORIGIN_SERVICE_NAME_BYTES)
    })
}

fn extract_scalar_any_value(val: Option<&AnyValue>) -> Option<String> {
    match val?.value.as_ref()? {
        any_value::Value::StringValue(s) => Some(s.clone()),
        any_value::Value::IntValue(i) => Some(i.to_string()),
        any_value::Value::BoolValue(b) => Some(b.to_string()),
        any_value::Value::DoubleValue(d) if d.is_finite() => Some(d.to_string()),
        _ => None,
    }
}

fn canonicalize_resource_workload_attrs(res_attrs: &[KeyValue]) -> CanonicalWorkloadMap {
    let mut map = CanonicalWorkloadMap::new();
    for kv in res_attrs {
        if let Some(raw_val) = extract_scalar_any_value(kv.value.as_ref()) {
            insert_canonical_workload_attr(&mut map, &kv.key, &raw_val);
        }
    }
    map
}

fn canonicalize_registered_labels(labels: &BTreeMap<String, String>) -> CanonicalWorkloadMap {
    let mut map = CanonicalWorkloadMap::new();
    for (k, v) in labels {
        insert_canonical_workload_attr(&mut map, k, v);
    }
    map
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn probe_layer_label(layer: pb::ProbeLayer) -> &'static str {
    match layer {
        pb::ProbeLayer::Host | pb::ProbeLayer::Unspecified => "host",
        pb::ProbeLayer::Application => "application",
        pb::ProbeLayer::Network => "network",
        pb::ProbeLayer::Cloud => "cloud",
        pb::ProbeLayer::Master => "master",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MasterConfig;
    use crate::fleet::RegistrationInput;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;
    use xdr_proto::otlp::{
        MAX_PROMOTED_WORKLOAD_ATTRS, MAX_PROMOTED_WORKLOAD_BYTES_PER_RECORD, ResourceMeta,
        events_to_otlp_request,
    };

    #[test]
    fn gunzip_bounded_defeats_gzip_bomb_at_constant_memory() {
        // Compress 6 MiB of zeros (tiny compressed size, huge decompressed size > 4 MiB)
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        let zeros = vec![0u8; 64 * 1024];
        for _ in 0..96 {
            enc.write_all(&zeros).unwrap();
        }
        let bomb = enc.finish().unwrap();
        assert!(bomb.len() < 32 * 1024, "bomb should be tiny on wire");

        let err = gunzip_bounded(&bomb, 4 * 1024 * 1024).unwrap_err();
        assert!(err.contains("exceeds hard limit"), "{err}");
    }

    #[test]
    fn any_value_depth_rejects_nesting_over_16() {
        let mut cur = AnyValue {
            value: Some(any_value::Value::StringValue("leaf".into())),
        };
        for _ in 0..17 {
            cur = AnyValue {
                value: Some(any_value::Value::ArrayValue(
                    xdr_proto::pb::otel::common::v1::ArrayValue { values: vec![cur] },
                )),
            };
        }
        assert!(check_any_value_depth(&cur, 0).is_err());

        // Raw nested JSON object (depth 17), depth-17 arrayValue, and depth-17 kvlistValue MUST all fail closed!
        let mut raw_obj = serde_json::json!("leaf");
        for _ in 0..17 {
            raw_obj = serde_json::json!({ "nested": raw_obj });
        }
        assert!(parse_otlp_json(raw_obj.to_string().as_bytes()).is_err());

        let mut arr_val = serde_json::json!({ "stringValue": "leaf" });
        for _ in 0..17 {
            arr_val = serde_json::json!({ "arrayValue": { "values": [arr_val] } });
        }
        let otlp_arr = serde_json::json!({
            "resourceLogs": [{
                "resource": { "attributes": [{ "key": "xdr.agent.id", "value": { "stringValue": "a1" } }] },
                "scopeLogs": [{ "logRecords": [{ "body": arr_val }] }]
            }]
        });
        assert!(parse_otlp_json(otlp_arr.to_string().as_bytes()).is_err());

        let mut kvl_val = serde_json::json!({ "stringValue": "leaf" });
        for _ in 0..17 {
            kvl_val = serde_json::json!({ "kvlistValue": { "values": [{ "key": "k", "value": kvl_val }] } });
        }
        let otlp_kvl = serde_json::json!({
            "resourceLogs": [{
                "resource": { "attributes": [{ "key": "xdr.agent.id", "value": { "stringValue": "a1" } }] },
                "scopeLogs": [{ "logRecords": [{ "attributes": [{ "key": "a", "value": kvl_val }] }] }]
            }]
        });
        assert!(parse_otlp_json(otlp_kvl.to_string().as_bytes()).is_err());

        // Valid flat OTLP/JSON parses cleanly
        let ok_json = serde_json::json!({
            "resourceLogs": [{
                "resource": { "attributes": [{ "key": "xdr.agent.id", "value": { "stringValue": "a1" } }] },
                "scopeLogs": [{ "logRecords": [{
                    "timeUnixNano": "1700000000000000000",
                    "body": { "stringValue": "{\"class_uid\":4001}" },
                    "attributes": [{ "key": "ocsf.class_uid", "value": { "intValue": 4001 } }]
                }] }]
            }]
        });
        assert!(parse_otlp_json(ok_json.to_string().as_bytes()).is_ok());
    }

    #[tokio::test]
    async fn blocks_leaf_ts_layer_spoof_mixed_critical_smuggling_and_partial_batch_mutations() {
        let dir = std::env::temp_dir().join(format!("xdr-otlp-adv-{}", uuid::Uuid::new_v4()));
        let mut cfg = MasterConfig::ephemeral_loopback("m-otlp", dir.clone());
        cfg.data.ingest_queue_capacity = 10; // 80% normal = 8, top 20% = 2 pure-Critical only
        cfg.data.per_agent_rate_burst = 100;
        let state = MasterState::open(cfg).unwrap();
        state.ingest_queue.set_paused(true);

        let peer_a = PeerIdentity {
            remote_addr: "10.0.0.10:50000".parse().unwrap(),
            cert_fp: Some("a".repeat(64)),
            is_master_peer_ca: false,
            is_admin_ca: false,
        };
        let peer_b = PeerIdentity {
            remote_addr: "10.0.0.11:50000".parse().unwrap(),
            cert_fp: Some("b".repeat(64)),
            is_master_peer_ca: false,
            is_admin_ca: false,
        };
        let id_a = state
            .handle_register(
                &peer_a,
                RegistrationInput {
                    hostname: "leaf-a".into(),
                    probe_layer: pb::ProbeLayer::Host as i32,
                    ..Default::default()
                },
            )
            .unwrap()
            .agent_id;
        let id_b = state
            .handle_register(
                &peer_b,
                RegistrationInput {
                    hostname: "leaf-b".into(),
                    probe_layer: pb::ProbeLayer::Host as i32,
                    ..Default::default()
                },
            )
            .unwrap()
            .agent_id;

        let meta_a = ResourceMeta {
            agent_id: id_a.clone(),
            hostname: "leaf-a".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            service_name: "xdr-agent".into(),
            service_version: "0.1.0".into(),
            upstream_mode: "master".into(),
            probe_layer: "host".into(),
            extra_attributes: Vec::new(),
        };
        let meta_b = ResourceMeta {
            agent_id: id_b.clone(),
            hostname: "leaf-b".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            service_name: "xdr-agent".into(),
            service_version: "0.1.0".into(),
            upstream_mode: "master".into(),
            probe_layer: "host".into(),
            extra_attributes: Vec::new(),
        };

        // 1. Leaf injects xdr.cascade.calibrated_unix_ns = i64::MIN AND spoofs xdr.probe_layer = "network"
        let mut spoof_attrs = HashMap::new();
        spoof_attrs.insert(
            "xdr.cascade.calibrated_unix_ns".into(),
            i64::MIN.to_string(),
        );
        spoof_attrs.insert("xdr.probe_layer".into(), "network".into());
        let spoof_ev = pb::AgentEvent {
            agent_id: id_a.clone(),
            ts_unix_ns: unix_now_ns(),
            class_uid: 4001,
            priority: pb::EventPriority::Low as i32,
            attributes: spoof_attrs,
            raw_json: r#"{"class_uid":4001}"#.into(),
            ..Default::default()
        };
        let r1 = process_otlp_export(
            &state,
            &peer_a,
            events_to_otlp_request(&meta_a, &[spoof_ev]),
        )
        .await
        .unwrap();
        assert!(r1.partial_success.is_none());
        state.ingest_queue.set_paused(false);
        let queued = state.ingest_queue.pop_front().unwrap();
        state.ingest_queue.set_paused(true);
        assert_ne!(
            queued.calibrated_ts_ns,
            i64::MIN,
            "leaf MUST NOT spoof xdr.cascade.calibrated_unix_ns"
        );
        assert_eq!(
            queued.probe_layer,
            pb::ProbeLayer::Host,
            "leaf MUST NOT spoof xdr.probe_layer to Network"
        );

        // 2. Partially-unauthorized multi-ResourceLogs batch (rl[0] valid keepalive for A, rl[1] spoofed for B)
        //    MUST reject atomically with ZERO mutations to A's keepalive counter!
        let ka_before = state
            .metrics
            .data_keepalives_consumed_locally
            .load(Ordering::Relaxed);
        let mut ka_attrs = HashMap::new();
        ka_attrs.insert("xdr.keepalive".into(), "true".into());
        let mut mixed_auth = events_to_otlp_request(
            &meta_a,
            &[pb::AgentEvent {
                agent_id: id_a.clone(),
                ts_unix_ns: unix_now_ns(),
                class_uid: 5001,
                attributes: ka_attrs,
                ..Default::default()
            }],
        );
        let unauth_rl = events_to_otlp_request(&meta_b, &[pb::AgentEvent::default()]);
        mixed_auth.resource_logs.extend(unauth_rl.resource_logs);
        let err = process_otlp_export(&state, &peer_a, mixed_auth)
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
        assert_eq!(
            state
                .metrics
                .data_keepalives_consumed_locally
                .load(Ordering::Relaxed),
            ka_before,
            "rejected multi-ResourceLogs batch must commit ZERO mutations"
        );

        // 3. 1 Critical + 1 Low flood batch MUST NOT be granted top-20% Critical reserve when queue is at 80% (8/10)!
        let fill8: Vec<pb::AgentEvent> = (0..8)
            .map(|i| pb::AgentEvent {
                agent_id: id_a.clone(),
                ts_unix_ns: unix_now_ns() + i,
                class_uid: 4001,
                priority: pb::EventPriority::Low as i32,
                ..Default::default()
            })
            .collect();
        assert!(
            process_otlp_export(&state, &peer_a, events_to_otlp_request(&meta_a, &fill8))
                .await
                .unwrap()
                .partial_success
                .is_none()
        );
        let smuggle = vec![
            pb::AgentEvent {
                agent_id: id_a.clone(),
                ts_unix_ns: unix_now_ns() + 100,
                class_uid: 2005,
                priority: pb::EventPriority::Critical as i32,
                ..Default::default()
            },
            pb::AgentEvent {
                agent_id: id_a.clone(),
                ts_unix_ns: unix_now_ns() + 101,
                class_uid: 4001,
                priority: pb::EventPriority::Low as i32,
                ..Default::default()
            },
        ];
        let r_smug =
            process_otlp_export(&state, &peer_a, events_to_otlp_request(&meta_a, &smuggle))
                .await
                .unwrap();
        assert_eq!(
            r_smug.partial_success.unwrap().rejected_log_records,
            2,
            "1 Critical + Low batch MUST be rejected at 80% cap (cannot smuggle Low into top 20%!)"
        );
        assert_eq!(state.ingest_queue.len(), 8);

        // 4. Dedicated priority/keepalive rate bucket limits untrusted leaf Critical & keepalive floods!
        let dir2 = std::env::temp_dir().join(format!("xdr-otlp-rl-{}", uuid::Uuid::new_v4()));
        let mut cfg2 = MasterConfig::ephemeral_loopback("m-rl", dir2.clone());
        cfg2.data.per_agent_rate_burst = 3;
        cfg2.data.per_agent_rate_per_sec = 1;
        let state2 = MasterState::open(cfg2).unwrap();
        let id_rl = state2
            .handle_register(
                &peer_a,
                RegistrationInput {
                    hostname: "leaf-rl".into(),
                    probe_layer: pb::ProbeLayer::Host as i32,
                    ..Default::default()
                },
            )
            .unwrap()
            .agent_id;
        let meta_rl = ResourceMeta {
            agent_id: id_rl.clone(),
            hostname: "leaf-rl".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            service_name: "xdr-agent".into(),
            service_version: "0.1.0".into(),
            upstream_mode: "master".into(),
            probe_layer: "host".into(),
            extra_attributes: Vec::new(),
        };
        let crit_flood: Vec<pb::AgentEvent> = (0..5)
            .map(|i| pb::AgentEvent {
                agent_id: id_rl.clone(),
                ts_unix_ns: unix_now_ns() + i,
                class_uid: 2005,
                priority: pb::EventPriority::Critical as i32,
                ..Default::default()
            })
            .collect();
        let r_rl = process_otlp_export(
            &state2,
            &peer_a,
            events_to_otlp_request(&meta_rl, &crit_flood),
        )
        .await
        .unwrap();
        assert_eq!(
            r_rl.partial_success.unwrap().rejected_log_records,
            5,
            "untrusted leaf Critical flood must be rate-limited by dedicated priority bucket"
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[tokio::test]
    async fn rasp_go_otlp_json_static_auto_bind_rejects_master_and_preserves_origin_hostname_and_actions()
     {
        let dir = std::env::temp_dir().join(format!("xdr-otlp-h03-{}", uuid::Uuid::new_v4()));
        let mut cfg = MasterConfig::ephemeral_loopback("m-h03", dir.clone());
        cfg.max_agents_per_cert = 2;
        cfg.allowed_sub_masters
            .push(crate::config::SubMasterAllowEntry {
                cert_sha256: "e".repeat(64),
                master_node_id: "sub-b".into(),
                allowed_zone_scope: String::new(),
                max_descendants: 100,
            });
        let state = MasterState::open(cfg).unwrap();
        state.ingest_queue.set_paused(true);

        let probe_peer = PeerIdentity {
            remote_addr: "10.30.0.10:50000".parse().unwrap(),
            cert_fp: Some("c".repeat(64)),
            is_master_peer_ca: false,
            is_admin_ca: false,
        };
        let other_peer = PeerIdentity {
            remote_addr: "10.30.0.11:50000".parse().unwrap(),
            cert_fp: Some("d".repeat(64)),
            is_master_peer_ca: false,
            is_admin_ca: false,
        };

        // 1. Exact rasp-go OTLP/HTTP JSON shape (`planes/app/rasp-go/internal/wasmbridge/transport.go`)
        //    for an UNREGISTERED static-mode probe with valid probe_ca_pem mTLS cert!
        let rasp_go_json = serde_json::json!({
            "resourceLogs": [{
                "resource": {
                    "attributes": [
                        { "key": "xdr.agent.id", "value": { "stringValue": "rasp-go-payments-1" } },
                        { "key": "xdr.probe_layer", "value": { "stringValue": "application" } },
                        { "key": "host.name", "value": { "stringValue": "payments-pod-1" } },
                        { "key": "service.name", "value": { "stringValue": "payments-api" } },
                        { "key": "telemetry.sdk.language", "value": { "stringValue": "go" } }
                    ]
                },
                "scopeLogs": [{
                    "logRecords": [
                        {
                            "timeUnixNano": unix_now_ns().to_string(),
                            "severityText": "ERROR",
                            "body": {
                                "stringValue": r#"{"class_uid":6002,"activity_id":1,"xdr_rasp":{"enforcement_action":"block_request","protection_mode":"compatible"}}"#
                            },
                            "attributes": [
                                { "key": "ocsf.class_uid", "value": { "intValue": 6002 } },
                                { "key": "enforcement_action", "value": { "stringValue": "block_request" } },
                                { "key": "protection_mode", "value": { "stringValue": "compatible" } }
                            ]
                        },
                        {
                            "timeUnixNano": (unix_now_ns() + 1).to_string(),
                            "severityText": "ERROR",
                            "body": {
                                "stringValue": r#"{"class_uid":6002,"activity_id":1}"#
                            },
                            "attributes": [
                                { "key": "ocsf.class_uid", "value": { "intValue": 6002 } },
                                { "key": "enforcement_action", "value": { "stringValue": "circuit_isolated" } }
                            ]
                        }
                    ]
                }]
            }]
        });
        let parsed_req = parse_otlp_json(rasp_go_json.to_string().as_bytes()).unwrap();
        let resp = process_otlp_export(&state, &probe_peer, parsed_req)
            .await
            .expect("static-mode rasp-go OTLP/JSON must auto-bind and succeed");
        assert!(resp.partial_success.is_none());

        // Verify FleetRegistry persisted auto-binding with Application layer + app_name!
        {
            let fleet = state.fleet.lock().unwrap();
            let rec = fleet
                .get("rasp-go-payments-1")
                .expect("auto-bound probe must exist in FleetRegistry");
            assert_eq!(rec.probe_layer_enum(), pb::ProbeLayer::Application);
            assert_eq!(rec.app_name, "payments-api");
            assert_eq!(rec.hostname, "payments-pod-1");
            assert_eq!(rec.cert_fp.as_deref(), Some("c".repeat(64).as_str()));
        }

        // Verify both queued events carry Application layer, xdr.origin_hostname, and REV-M01 actions!
        state.ingest_queue.set_paused(false);
        let ev1 = state.ingest_queue.pop_front().unwrap();
        let ev2 = state.ingest_queue.pop_front().unwrap();
        state.ingest_queue.set_paused(true);
        assert_eq!(ev1.probe_layer, pb::ProbeLayer::Application);
        assert_eq!(ev1.hostname, "payments-pod-1");
        assert_eq!(
            ev1.original_event
                .attributes
                .get("xdr.origin_hostname")
                .map(String::as_str),
            Some("payments-pod-1")
        );
        assert_eq!(ev1.action, "block_request");
        assert_eq!(ev1.mode, "compatible");
        assert_eq!(ev2.action, "circuit_isolated");
        assert!(crate::filter_pipeline::is_never_suppressible(&ev1));
        assert!(crate::filter_pipeline::is_never_suppressible(&ev2));

        // 2. Different cert_fp trying to spoof the auto-bound agent_id -> 403 FORBIDDEN!
        let hijack_req = parse_otlp_json(rasp_go_json.to_string().as_bytes()).unwrap();
        let err_hijack = process_otlp_export(&state, &other_peer, hijack_req)
            .await
            .unwrap_err();
        assert_eq!(err_hijack.0, StatusCode::FORBIDDEN);

        // 3. Unregistered sender claiming xdr.probe_layer="master" -> strictly REJECTED (403)!
        let master_claim_json = serde_json::json!({
            "resourceLogs": [{
                "resource": {
                    "attributes": [
                        { "key": "xdr.agent.id", "value": { "stringValue": "rogue-master-1" } },
                        { "key": "xdr.probe_layer", "value": { "stringValue": "master" } }
                    ]
                },
                "scopeLogs": [{
                    "logRecords": [{
                        "timeUnixNano": unix_now_ns().to_string(),
                        "body": { "stringValue": r#"{"class_uid":4001}"# }
                    }]
                }]
            }]
        });
        let master_req = parse_otlp_json(master_claim_json.to_string().as_bytes()).unwrap();
        let err_master = process_otlp_export(&state, &other_peer, master_req)
            .await
            .unwrap_err();
        assert_eq!(err_master.0, StatusCode::FORBIDDEN);
        assert!(
            state.fleet.lock().unwrap().get("rogue-master-1").is_none(),
            "rejected master auto-bind must leave zero state in FleetRegistry"
        );

        // 4. Per-cert binding limit (max_agents_per_cert = 2) enforced on OTLP auto-bind!
        let make_simple_req = |aid: &str| {
            parse_otlp_json(
                serde_json::json!({
                    "resourceLogs": [{
                        "resource": {
                            "attributes": [
                                { "key": "xdr.agent.id", "value": { "stringValue": aid } },
                                { "key": "xdr.probe_layer", "value": { "stringValue": "host" } }
                            ]
                        },
                        "scopeLogs": [{ "logRecords": [{ "timeUnixNano": unix_now_ns().to_string(), "body": { "stringValue": "{}" } }] }]
                    }]
                })
                .to_string()
                .as_bytes(),
            )
            .unwrap()
        };
        assert!(
            process_otlp_export(&state, &probe_peer, make_simple_req("slot-2"))
                .await
                .is_ok()
        );
        let err_cap = process_otlp_export(&state, &probe_peer, make_simple_req("slot-3-over-cap"))
            .await
            .unwrap_err();
        assert_eq!(err_cap.0, StatusCode::FORBIDDEN);

        // 5. Sub-Master relay preserves leaf's xdr.origin_hostname (does NOT overwrite with sub-Master's host.name)!
        let sm_peer = PeerIdentity {
            remote_addr: "10.30.0.20:50000".parse().unwrap(),
            cert_fp: Some("e".repeat(64)),
            is_master_peer_ca: true,
            is_admin_ca: false,
        };
        let mut sm_labels = BTreeMap::new();
        sm_labels.insert("master_node_id".into(), "sub-b".into());
        state
            .handle_register(
                &sm_peer,
                RegistrationInput {
                    requested_agent_id: Some("sub-b".into()),
                    hostname: "sub-b-host".into(),
                    probe_layer: pb::ProbeLayer::Master as i32,
                    labels: sm_labels,
                    ..Default::default()
                },
            )
            .unwrap();
        {
            let mut fleet = state.fleet.lock().unwrap();
            let mut cas = state.cascade.lock().unwrap();
            cas.update_subtree_report(
                "sub-b",
                sm_peer.cert_fp.as_deref(),
                &["sub-b".into()],
                &[crate::cascade::SubtreeNodeSummary {
                    agent_id: "leaf-behind-b".into(),
                    probe_layer: pb::ProbeLayer::Host as i32,
                    hop_depth: 0,
                    health_state: "healthy".into(),
                    hop_path: vec!["sub-b".into()],
                    ..Default::default()
                }],
                &mut fleet,
                unix_now_ms(),
            )
            .unwrap();
        }
        let mut relay_attrs = HashMap::new();
        relay_attrs.insert("xdr.origin_agent_id".into(), "leaf-behind-b".into());
        relay_attrs.insert("xdr.origin_hostname".into(), "leaf-real-hostname".into());
        let sm_meta = ResourceMeta {
            agent_id: "sub-b".into(),
            hostname: "sub-b-host".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            service_name: "xdr-master".into(),
            service_version: "0.1.0".into(),
            upstream_mode: "master".into(),
            probe_layer: "master".into(),
            extra_attributes: Vec::new(),
        };
        let relay_ev = pb::AgentEvent {
            agent_id: "leaf-behind-b".into(),
            ts_unix_ns: unix_now_ns(),
            class_uid: 2005,
            priority: pb::EventPriority::Critical as i32,
            attributes: relay_attrs,
            raw_json: r#"{"class_uid":2005}"#.into(),
            ..Default::default()
        };
        assert!(
            process_otlp_export(
                &state,
                &sm_peer,
                events_to_otlp_request(&sm_meta, &[relay_ev])
            )
            .await
            .is_ok()
        );
        state.ingest_queue.set_paused(false);
        let mut found_relayed = None;
        while let Some(item) = state.ingest_queue.pop_front() {
            if item.agent_id == "leaf-behind-b" {
                found_relayed = Some(item);
            }
        }
        let relayed = found_relayed.expect("relayed event must be queued");
        assert_eq!(relayed.hostname, "leaf-real-hostname");
        assert_eq!(
            relayed
                .original_event
                .attributes
                .get("xdr.origin_hostname")
                .map(String::as_str),
            Some("leaf-real-hostname")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn kv_str(key: &str, val: &str) -> KeyValue {
        KeyValue {
            key: key.to_string(),
            value: Some(AnyValue {
                value: Some(any_value::Value::StringValue(val.to_string())),
            }),
        }
    }

    fn make_raw_otlp_request(
        resource_attrs: Vec<KeyValue>,
        log_records: Vec<LogRecord>,
    ) -> ExportLogsServiceRequest {
        ExportLogsServiceRequest {
            resource_logs: vec![xdr_proto::pb::otel::logs::v1::ResourceLogs {
                resource: Some(xdr_proto::pb::otel::resource::v1::Resource {
                    attributes: resource_attrs,
                    dropped_attributes_count: 0,
                }),
                scope_logs: vec![xdr_proto::pb::otel::logs::v1::ScopeLogs {
                    scope: None,
                    log_records,
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        }
    }

    #[tokio::test]
    async fn promotes_workload_attrs_with_three_tier_priority_alias_precedence_anyvalue_types_and_non_overwrite()
     {
        let dir = std::env::temp_dir().join(format!("xdr-otlp-wl-{}", uuid::Uuid::new_v4()));
        let mut cfg = MasterConfig::ephemeral_loopback("m-wl", dir.clone());
        cfg.data.per_agent_rate_burst = 500;
        let state = MasterState::open(cfg).unwrap();
        state.ingest_queue.set_paused(true);

        let peer = PeerIdentity {
            remote_addr: "10.40.0.10:50000".parse().unwrap(),
            cert_fp: Some("1".repeat(64)),
            is_master_peer_ca: false,
            is_admin_ca: false,
        };

        // 1. Tier-0 protection against 16 Tier-1 attrs + 100 telemetry.sdk.*/empty attrs,
        //    AnyValue scalar types, within-source canonical-beats-alias & empty-dropped-before-dedup,
        //    and non-overwrite of existing LogRecord.attributes!
        let mut reg_labels = BTreeMap::new();
        reg_labels.insert("k8s.pod.name".into(), "old-reg-pod".into());
        reg_labels.insert("pod_uid".into(), "old-reg-uid".into());
        reg_labels.insert("k8s.cluster.name".into(), "cluster-from-reg".into());
        let id_a = state
            .handle_register(
                &peer,
                RegistrationInput {
                    hostname: "orders-pod-1".into(),
                    probe_layer: pb::ProbeLayer::Application as i32,
                    app_name: "fallback-orders".into(),
                    labels: reg_labels,
                    ..Default::default()
                },
            )
            .unwrap()
            .agent_id;

        let mut res_attrs = vec![
            kv_str("xdr.agent.id", &id_a),
            kv_str("host.name", "orders-pod-1"),
            kv_str("service.name", "  orders-gw\r\n "),
            // Empty value before canonical & alias MUST be dropped before dedup
            kv_str("k8s.namespace.name", "   \x00 "),
            kv_str("namespace", "alias-ns"),
            kv_str("k8s.namespace.name", "prod"),
            // Fresh short alias "pod_name" MUST override stale registered "k8s.pod.name"
            kv_str("pod_name", "fresh-pod-1"),
            // Fresh canonical "k8s.pod.uid" MUST suppress stale registered "pod_uid"
            kv_str("k8s.pod.uid", "fresh-uid-1"),
            kv_str("workload", "orders"),
        ];
        // 100 telemetry.sdk.* + empty attrs that MUST NOT starve Tier 0
        for i in 0..60 {
            res_attrs.push(kv_str(&format!("telemetry.sdk.noise_{i:02}"), "noise"));
        }
        for i in 0..40 {
            res_attrs.push(kv_str(&format!("empty_attr_{i:02}"), "  \t\r\n "));
        }
        // 16 Tier-1 cloud.*/container.*/deployment.*/app.* attrs (MUST NOT evict Tier-0!)
        for i in 0..4 {
            res_attrs.push(kv_str(&format!("cloud.k{i}"), "cv"));
            res_attrs.push(kv_str(&format!("container.k{i}"), "ctv"));
            res_attrs.push(kv_str(&format!("deployment.k{i}"), "dv"));
            res_attrs.push(kv_str(&format!("app.k{i}"), "av"));
        }
        assert!(res_attrs.len() <= MAX_RAW_RESOURCE_ATTRS);

        let rec = LogRecord {
            time_unix_nano: unix_now_ns() as u64,
            severity_number: SeverityNumber::Error as i32,
            body: Some(AnyValue {
                value: Some(any_value::Value::StringValue(
                    r#"{"class_uid":6003}"#.into(),
                )),
            }),
            attributes: vec![
                kv_str("ocsf.class_uid", "6003"),
                // Pre-existing key MUST NOT be overwritten by promoted workload attr!
                kv_str("k8s.pod.name", "record-specific-pod"),
            ],
            ..Default::default()
        };

        process_otlp_export(&state, &peer, make_raw_otlp_request(res_attrs, vec![rec]))
            .await
            .unwrap();

        state.ingest_queue.set_paused(false);
        let ev = state.ingest_queue.pop_front().unwrap();
        state.ingest_queue.set_paused(true);

        assert_eq!(
            ev.attributes
                .get("xdr.origin_service_name")
                .map(String::as_str),
            Some("orders-gw")
        );
        assert_eq!(
            ev.original_event
                .attributes
                .get("xdr.origin_service_name")
                .map(String::as_str),
            Some("orders-gw")
        );
        // All Tier-0 keys preserved despite 16 Tier-1 + 100 noise attrs
        assert_eq!(
            ev.attributes.get("k8s.namespace.name").map(String::as_str),
            Some("prod")
        );
        assert_eq!(
            ev.attributes.get("k8s.pod.uid").map(String::as_str),
            Some("fresh-uid-1")
        );
        assert_eq!(
            ev.attributes.get("workload_name").map(String::as_str),
            Some("orders")
        );
        assert_eq!(
            ev.attributes.get("k8s.cluster.name").map(String::as_str),
            Some("cluster-from-reg")
        );
        // Existing LogRecord attribute MUST NOT be overwritten
        assert_eq!(
            ev.attributes.get("k8s.pod.name").map(String::as_str),
            Some("record-specific-pod")
        );
        // Without colliding record key, fresh alias "pod_name" beats stale registered "k8s.pod.name"
        let rec2 = LogRecord {
            time_unix_nano: (unix_now_ns() + 1) as u64,
            severity_number: SeverityNumber::Error as i32,
            body: Some(AnyValue {
                value: Some(any_value::Value::StringValue(
                    r#"{"class_uid":6003}"#.into(),
                )),
            }),
            ..Default::default()
        };
        let fresh_override_attrs = vec![
            kv_str("xdr.agent.id", &id_a),
            kv_str("host.name", "orders-pod-1"),
            kv_str("pod_name", "fresh-from-alias"),
            kv_str("k8s.pod.uid", "fresh-canon-uid"),
        ];
        process_otlp_export(
            &state,
            &peer,
            make_raw_otlp_request(fresh_override_attrs, vec![rec2]),
        )
        .await
        .unwrap();
        state.ingest_queue.set_paused(false);
        let ev2 = state.ingest_queue.pop_front().unwrap();
        state.ingest_queue.set_paused(true);
        assert_eq!(
            ev2.attributes.get("k8s.pod.name").map(String::as_str),
            Some("fresh-from-alias")
        );
        assert_eq!(
            ev2.attributes.get("k8s.pod.uid").map(String::as_str),
            Some("fresh-canon-uid")
        );
        // No service.name in Resource -> falls back to registered app_name!
        assert_eq!(
            ev2.attributes
                .get("xdr.origin_service_name")
                .map(String::as_str),
            Some("fallback-orders")
        );

        // 2. Fallback registered K8s labels beat 16 fresh Tier-2 custom labels + AnyValue types!
        let mut custom_res = vec![
            kv_str("xdr.agent.id", &id_a),
            kv_str("host.name", "orders-pod-1"),
            KeyValue {
                key: "tier_int".into(),
                value: Some(AnyValue {
                    value: Some(any_value::Value::IntValue(42)),
                }),
            },
            KeyValue {
                key: "tier_bool".into(),
                value: Some(AnyValue {
                    value: Some(any_value::Value::BoolValue(true)),
                }),
            },
            KeyValue {
                key: "tier_dbl_ok".into(),
                value: Some(AnyValue {
                    value: Some(any_value::Value::DoubleValue(1.5)),
                }),
            },
            KeyValue {
                key: "tier_dbl_nan".into(),
                value: Some(AnyValue {
                    value: Some(any_value::Value::DoubleValue(f64::NAN)),
                }),
            },
            KeyValue {
                key: "tier_dbl_inf".into(),
                value: Some(AnyValue {
                    value: Some(any_value::Value::DoubleValue(f64::INFINITY)),
                }),
            },
            KeyValue {
                key: "tier_arr".into(),
                value: Some(AnyValue {
                    value: Some(any_value::Value::ArrayValue(
                        xdr_proto::pb::otel::common::v1::ArrayValue {
                            values: vec![AnyValue {
                                value: Some(any_value::Value::StringValue("x".into())),
                            }],
                        },
                    )),
                }),
            },
            KeyValue {
                key: "tier_kvlist".into(),
                value: Some(AnyValue {
                    value: Some(any_value::Value::KvlistValue(
                        xdr_proto::pb::otel::common::v1::KeyValueList {
                            values: vec![kv_str("nested", "v")],
                        },
                    )),
                }),
            },
            KeyValue {
                key: "tier_bytes".into(),
                value: Some(AnyValue {
                    value: Some(any_value::Value::BytesValue(vec![1, 2, 3])),
                }),
            },
            KeyValue {
                key: "tier_none".into(),
                value: None,
            },
        ];
        for i in 0..16 {
            custom_res.push(kv_str(&format!("zcustom_{i:02}"), "val"));
        }
        process_otlp_export(
            &state,
            &peer,
            make_raw_otlp_request(
                custom_res,
                vec![LogRecord {
                    time_unix_nano: (unix_now_ns() + 2) as u64,
                    severity_number: SeverityNumber::Error as i32,
                    body: Some(AnyValue {
                        value: Some(any_value::Value::StringValue("{}".into())),
                    }),
                    ..Default::default()
                }],
            ),
        )
        .await
        .unwrap();
        state.ingest_queue.set_paused(false);
        let ev3 = state.ingest_queue.pop_front().unwrap();
        state.ingest_queue.set_paused(true);
        // Registered Tier-0 K8s labels beat 16 fresh Tier-2 custom labels!
        assert_eq!(
            ev3.attributes.get("k8s.pod.name").map(String::as_str),
            Some("old-reg-pod")
        );
        assert_eq!(
            ev3.attributes.get("k8s.pod.uid").map(String::as_str),
            Some("old-reg-uid")
        );
        assert_eq!(
            ev3.attributes.get("k8s.cluster.name").map(String::as_str),
            Some("cluster-from-reg")
        );
        // Scalar AnyValues accepted; NaN/Inf/Array/Kvlist/Bytes/None skipped!
        assert_eq!(
            ev3.attributes.get("tier_int").map(String::as_str),
            Some("42")
        );
        assert_eq!(
            ev3.attributes.get("tier_bool").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            ev3.attributes.get("tier_dbl_ok").map(String::as_str),
            Some("1.5")
        );
        assert!(!ev3.attributes.contains_key("tier_dbl_nan"));
        assert!(!ev3.attributes.contains_key("tier_dbl_inf"));
        assert!(!ev3.attributes.contains_key("tier_arr"));
        assert!(!ev3.attributes.contains_key("tier_kvlist"));
        assert!(!ev3.attributes.contains_key("tier_bytes"));
        assert!(!ev3.attributes.contains_key("tier_none"));

        // 3. Two-ResourceLogs same-batch auto-bind fallback for an unregistered mTLS probe!
        let peer_new = PeerIdentity {
            remote_addr: "10.40.0.11:50000".parse().unwrap(),
            cert_fp: Some("2".repeat(64)),
            is_master_peer_ca: false,
            is_admin_ca: false,
        };
        let mut two_rl = make_raw_otlp_request(
            vec![
                kv_str("xdr.agent.id", "auto-probe-2rl"),
                kv_str("xdr.probe_layer", "application"),
                kv_str("host.name", "auto-pod-1"),
                kv_str("service.name", "checkout-gw"),
                kv_str("namespace", "payments"),
                kv_str("workload", "checkout"),
            ],
            vec![LogRecord {
                time_unix_nano: (unix_now_ns() + 10) as u64,
                severity_number: SeverityNumber::Error as i32,
                body: Some(AnyValue {
                    value: Some(any_value::Value::StringValue("{}".into())),
                }),
                ..Default::default()
            }],
        );
        let rl_second = make_raw_otlp_request(
            vec![
                kv_str("xdr.agent.id", "auto-probe-2rl"),
                kv_str("host.name", "auto-pod-1"),
                // Deliberately omits k8s.*/workload/service.name -> MUST inherit from rl[0] staged auto-bind!
            ],
            vec![LogRecord {
                time_unix_nano: (unix_now_ns() + 11) as u64,
                severity_number: SeverityNumber::Error as i32,
                body: Some(AnyValue {
                    value: Some(any_value::Value::StringValue("{}".into())),
                }),
                ..Default::default()
            }],
        );
        two_rl.resource_logs.extend(rl_second.resource_logs);
        process_otlp_export(&state, &peer_new, two_rl)
            .await
            .unwrap();
        state.ingest_queue.set_paused(false);
        let first_ev = state.ingest_queue.pop_front().unwrap();
        let second_ev = state.ingest_queue.pop_front().unwrap();
        state.ingest_queue.set_paused(true);
        for ev_item in [&first_ev, &second_ev] {
            assert_eq!(
                ev_item
                    .attributes
                    .get("k8s.namespace.name")
                    .map(String::as_str),
                Some("payments")
            );
            assert_eq!(
                ev_item.attributes.get("workload_name").map(String::as_str),
                Some("checkout")
            );
            assert_eq!(
                ev_item
                    .attributes
                    .get("xdr.origin_service_name")
                    .map(String::as_str),
                Some("checkout-gw")
            );
        }

        // 4. Verify per-record 2,048B budget cap, UTF-8 boundary key/value truncation,
        //    and empty canonical key before short alias fallback!
        let mut cap_res = vec![
            kv_str("xdr.agent.id", &id_a),
            kv_str("host.name", "orders-pod-1"),
            kv_str("k8s.namespace.name", ""),
            kv_str("namespace", "from-alias-after-empty"),
            // Multibyte UTF-8 key (> 64B) & value (> 256B) truncated safely on char boundaries
            kv_str(&"键".repeat(30), &"值".repeat(100)),
        ];
        for i in 0..10 {
            cap_res.push(kv_str(&format!("cloud.big_{i:02}"), &"v".repeat(250)));
        }
        cap_res.push(kv_str("env", "tiny"));
        let fresh_cap = canonicalize_resource_workload_attrs(&cap_res);
        let finalized_cap = finalize_promoted_workload_attrs(&fresh_cap, None);
        let cap_bytes: usize = finalized_cap.iter().map(|(k, v)| k.len() + v.len()).sum();
        assert!(finalized_cap.len() <= MAX_PROMOTED_WORKLOAD_ATTRS);
        assert!(
            cap_bytes <= MAX_PROMOTED_WORKLOAD_BYTES_PER_RECORD,
            "per-record bytes {cap_bytes} exceeded {MAX_PROMOTED_WORKLOAD_BYTES_PER_RECORD}"
        );
        assert_eq!(
            finalized_cap.first(),
            Some(&(
                "k8s.namespace.name".to_string(),
                "from-alias-after-empty".to_string()
            ))
        );
        assert!(
            finalized_cap
                .iter()
                .all(|(k, v)| k.len() <= MAX_PROMOTED_WORKLOAD_KEY_BYTES
                    && v.len() <= MAX_PROMOTED_WORKLOAD_VAL_BYTES)
        );
        assert!(
            finalized_cap.iter().any(|(k, v)| k == "env" && v == "tiny"),
            "small Tier-2 entry should still fit within remaining 2048B record budget"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn blocks_denylisted_workload_keys_auto_bind_ops_injection_and_forged_origin_service_name()
     {
        let dir = std::env::temp_dir().join(format!("xdr-otlp-sec-{}", uuid::Uuid::new_v4()));
        let mut cfg = MasterConfig::ephemeral_loopback("m-sec", dir.clone());
        cfg.keepalive_interval_secs = 30;
        cfg.allowed_sub_masters
            .push(crate::config::SubMasterAllowEntry {
                cert_sha256: "f".repeat(64),
                master_node_id: "sub-sec".into(),
                allowed_zone_scope: String::new(),
                max_descendants: 100,
            });
        let state = MasterState::open(cfg).unwrap();
        state.ingest_queue.set_paused(true);

        let padded_lsm_blocked = format!("lsm_blocked{}X", " ".repeat(53));
        assert_eq!(padded_lsm_blocked.len(), 65);

        // 1. Security denylist (R1-CRIT-01): rejected from BOTH ProbeRecord.labels AND Resource.attributes,
        //    and NEVER bypasses RegionalHoldBuffer!
        let peer_a = PeerIdentity {
            remote_addr: "10.41.0.10:50000".parse().unwrap(),
            cert_fp: Some("3".repeat(64)),
            is_master_peer_ca: false,
            is_admin_ca: false,
        };
        let mut dirty_reg_labels = BTreeMap::new();
        dirty_reg_labels.insert("lsm_blocked".into(), "true".into());
        dirty_reg_labels.insert("rasp.blocked".into(), "true".into());
        dirty_reg_labels.insert("policy_integrity_tampered".into(), "true".into());
        dirty_reg_labels.insert("policyIntegrityTampered".into(), "true".into());
        dirty_reg_labels.insert("app.protocol".into(), "http".into());
        dirty_reg_labels.insert("direction".into(), "inbound".into());
        dirty_reg_labels.insert("status_id".into(), "1".into());
        dirty_reg_labels.insert("XDR.watchdog.alert_type".into(), "fake".into());
        dirty_reg_labels.insert("OCSF.class_uid".into(), "2005".into());
        dirty_reg_labels.insert(padded_lsm_blocked.clone(), "true".into());
        dirty_reg_labels.insert("env".into(), "staging".into());

        // Dirty 256B app_name with control chars -> MUST sanitize & truncate to <= 128B on fallback!
        let dirty_app_name = format!("  \x00\x07{}\r\n", "a".repeat(240));
        assert!(dirty_app_name.len() <= MAX_REG_FIELD_LEN);
        let id_a = state
            .handle_register(
                &peer_a,
                RegistrationInput {
                    hostname: "leaf-sec".into(),
                    probe_layer: pb::ProbeLayer::Application as i32,
                    app_name: dirty_app_name,
                    labels: dirty_reg_labels,
                    ..Default::default()
                },
            )
            .unwrap()
            .agent_id;

        let poisoned_res_attrs = vec![
            kv_str("xdr.agent.id", &id_a),
            kv_str("host.name", "leaf-sec"),
            kv_str("lsm_blocked", "true"),
            kv_str("rasp.blocked", "true"),
            kv_str("policy_integrity_tampered", "true"),
            kv_str("policyIntegrityTampered", "true"),
            kv_str("app.protocol", "http"),
            kv_str("direction", "inbound"),
            kv_str("status_id", "1"),
            kv_str("XDR.watchdog.alert_type", "fake"),
            kv_str("OCSF.class_uid", "2005"),
            kv_str(&padded_lsm_blocked, "true"),
            kv_str("bad key with space", "nope"),
            kv_str("k8s.namespace.name", "prod"),
        ];
        let low_rec = LogRecord {
            time_unix_nano: unix_now_ns() as u64,
            severity_number: SeverityNumber::Debug as i32,
            body: Some(AnyValue {
                value: Some(any_value::Value::StringValue(
                    r#"{"class_uid":4001}"#.into(),
                )),
            }),
            attributes: vec![
                kv_str("ocsf.class_uid", "4001"),
                kv_str("xdr.priority", "low"),
                // Forged xdr.origin_service_name on direct leaf MUST be stripped & replaced!
                kv_str("xdr.origin_service_name", "forged-svc"),
                kv_str("XDR.Origin_Service_Name", "forged-mixed"),
            ],
            ..Default::default()
        };
        process_otlp_export(
            &state,
            &peer_a,
            make_raw_otlp_request(poisoned_res_attrs, vec![low_rec]),
        )
        .await
        .unwrap();

        state.ingest_queue.set_paused(false);
        let ev = state.ingest_queue.pop_front().unwrap();
        state.ingest_queue.set_paused(true);

        for forbidden in [
            "lsm_blocked",
            "rasp.blocked",
            "policy_integrity_tampered",
            "policyIntegrityTampered",
            "app.protocol",
            "direction",
            "status_id",
            "XDR.watchdog.alert_type",
            "OCSF.class_uid",
            "bad key with space",
            "XDR.Origin_Service_Name",
        ] {
            assert!(
                !ev.attributes.contains_key(forbidden),
                "forbidden key {forbidden:?} leaked into CorrelatedEvent.attributes"
            );
            assert!(
                !ev.original_event.attributes.contains_key(forbidden),
                "forbidden key {forbidden:?} leaked into AgentEvent.attributes"
            );
        }
        assert_eq!(
            ev.attributes.get("k8s.namespace.name").map(String::as_str),
            Some("prod")
        );
        assert_eq!(
            ev.attributes.get("env").map(String::as_str),
            Some("staging")
        );
        // Dirty 256B existing_probe.app_name sanitized & truncated to 128B (replacing forged value!)
        assert_eq!(
            ev.attributes
                .get("xdr.origin_service_name")
                .map(String::as_str),
            Some("a".repeat(128).as_str())
        );
        // MUST NOT bypass RegionalHoldBuffer!
        assert!(!crate::filter_pipeline::is_never_suppressible(&ev));
        {
            // Global lock order: correlator -> filter
            let cor = state.correlator.lock().unwrap();
            let mut fp = state.filter.lock().unwrap();
            let decision = fp.process(
                &ev,
                &mut [],
                &cor,
                crate::filter_pipeline::FilterContext {
                    master_node_id: "m-sec",
                    group: "default",
                    group_size: 1,
                    now_ms: unix_now_ms(),
                },
            );
            assert!(
                decision.protected_events.is_empty(),
                "poisoned Resource/ProbeRecord labels MUST NOT bypass RegionalHoldBuffer"
            );
            assert_eq!(fp.held_len(), 1);
        }

        // 2. Auto-bind isolation (R1-CRIT-02) + direct leaf forging xdr.origin_service_name / "xdr-master" (R1-HIGH-01)
        let peer_auto = PeerIdentity {
            remote_addr: "10.41.0.11:50000".parse().unwrap(),
            cert_fp: Some("4".repeat(64)),
            is_master_peer_ca: false,
            is_admin_ca: false,
        };
        let auto_res = vec![
            kv_str("xdr.agent.id", "auto-isolated-1"),
            kv_str("xdr.probe_layer", "application"),
            kv_str("host.name", "auto-host"),
            // Leaf trying to impersonate Master via service.name="xdr-master" MUST be rejected!
            kv_str("service.name", "xdr-master"),
            // Operational keys that MUST NEVER enter RegistrationInput.labels!
            kv_str("keepalive_interval_secs", "3600"),
            kv_str("group", "prod-db"),
            kv_str("backcheck_port", "9999"),
            kv_str("app_port", "8888"),
            kv_str("master_node_id", "sub-b"),
            kv_str("agent_id", "other"),
            kv_str("zone_scope", "evil-zone"),
            kv_str("k8s.namespace.name", "safe-ns"),
        ];
        let auto_rec = LogRecord {
            time_unix_nano: (unix_now_ns() + 1) as u64,
            severity_number: SeverityNumber::Error as i32,
            body: Some(AnyValue {
                value: Some(any_value::Value::StringValue(
                    r#"{"class_uid":6003}"#.into(),
                )),
            }),
            attributes: vec![kv_str("xdr.origin_service_name", "forged-when-no-svc")],
            ..Default::default()
        };
        process_otlp_export(
            &state,
            &peer_auto,
            make_raw_otlp_request(auto_res, vec![auto_rec]),
        )
        .await
        .unwrap();

        {
            let fleet = state.fleet.lock().unwrap();
            let rec = fleet
                .get("auto-isolated-1")
                .expect("auto-bound probe exists");
            assert_eq!(
                rec.effective_keepalive_secs, 30,
                "auto-bind MUST keep default keepalive_interval_secs"
            );
            assert_eq!(rec.group, "default", "auto-bind MUST keep default group");
            assert_eq!(
                rec.app_name, "",
                "auto-bind MUST reject non-Master service.name='xdr-master'"
            );
            for ops_key in [
                "keepalive_interval_secs",
                "group",
                "backcheck_port",
                "app_port",
                "master_node_id",
                "agent_id",
                "zone_scope",
            ] {
                assert!(
                    !rec.labels.contains_key(ops_key),
                    "operational key {ops_key:?} leaked into auto-bound ProbeRecord.labels"
                );
            }
            assert_eq!(
                rec.labels.get("k8s.namespace.name").map(String::as_str),
                Some("safe-ns")
            );
        }
        state.ingest_queue.set_paused(false);
        let ev_auto = state.ingest_queue.pop_front().unwrap();
        state.ingest_queue.set_paused(true);
        assert!(
            !ev_auto.attributes.contains_key("xdr.origin_service_name"),
            "direct leaf with service.name='xdr-master' and forged record attr MUST NOT emit xdr.origin_service_name"
        );
        assert!(
            !ev_auto
                .original_event
                .attributes
                .contains_key("xdr.origin_service_name")
        );

        // 3. Direct leaf without service.name or app_name forging xdr.origin_service_name -> stripped!
        //    Also test 129B padded "xdr-master" + spaces + "X" rejected after truncation & re-trim!
        let peer_nosvc = PeerIdentity {
            remote_addr: "10.41.0.12:50000".parse().unwrap(),
            cert_fp: Some("5".repeat(64)),
            is_master_peer_ca: false,
            is_admin_ca: false,
        };
        let id_nosvc = state
            .handle_register(
                &peer_nosvc,
                RegistrationInput {
                    hostname: "nosvc-host".into(),
                    probe_layer: pb::ProbeLayer::Host as i32,
                    ..Default::default()
                },
            )
            .unwrap()
            .agent_id;
        let padded_master_svc = format!("xdr-master{}X", " ".repeat(118));
        assert_eq!(padded_master_svc.len(), 129);
        process_otlp_export(
            &state,
            &peer_nosvc,
            make_raw_otlp_request(
                vec![
                    kv_str("xdr.agent.id", &id_nosvc),
                    kv_str("host.name", "nosvc-host"),
                    kv_str("service.name", &padded_master_svc),
                ],
                vec![LogRecord {
                    time_unix_nano: (unix_now_ns() + 2) as u64,
                    severity_number: SeverityNumber::Error as i32,
                    body: Some(AnyValue {
                        value: Some(any_value::Value::StringValue("{}".into())),
                    }),
                    attributes: vec![kv_str("xdr.origin_service_name", "spoofed-service")],
                    ..Default::default()
                }],
            ),
        )
        .await
        .unwrap();
        state.ingest_queue.set_paused(false);
        let ev_nosvc = state.ingest_queue.pop_front().unwrap();
        state.ingest_queue.set_paused(true);
        assert!(!ev_nosvc.attributes.contains_key("xdr.origin_service_name"));
        assert!(
            !ev_nosvc
                .original_event
                .attributes
                .contains_key("xdr.origin_service_name")
        );

        // 4. Sub-Master relay sanitization (whitespace/control-only & non-Master "xdr-master" removed;
        //    sub-Master self-originated "xdr-master" allowed; intermediate Resource NEVER overwrites descendant!)
        let sm_peer = PeerIdentity {
            remote_addr: "10.41.0.20:50000".parse().unwrap(),
            cert_fp: Some("f".repeat(64)),
            is_master_peer_ca: true,
            is_admin_ca: false,
        };
        let mut sm_labels = BTreeMap::new();
        sm_labels.insert("master_node_id".into(), "sub-sec".into());
        state
            .handle_register(
                &sm_peer,
                RegistrationInput {
                    requested_agent_id: Some("sub-sec".into()),
                    hostname: "sub-sec-host".into(),
                    probe_layer: pb::ProbeLayer::Master as i32,
                    labels: sm_labels,
                    ..Default::default()
                },
            )
            .unwrap();
        {
            let mut fleet = state.fleet.lock().unwrap();
            let mut cas = state.cascade.lock().unwrap();
            cas.update_subtree_report(
                "sub-sec",
                sm_peer.cert_fp.as_deref(),
                &["sub-sec".into()],
                &[crate::cascade::SubtreeNodeSummary {
                    agent_id: "desc-leaf-1".into(),
                    probe_layer: pb::ProbeLayer::Application as i32,
                    hop_depth: 0,
                    health_state: "healthy".into(),
                    hop_path: vec!["sub-sec".into()],
                    ..Default::default()
                }],
                &mut fleet,
                unix_now_ms(),
            )
            .unwrap();
        }
        let sm_res = vec![
            kv_str("xdr.agent.id", "sub-sec"),
            kv_str("host.name", "sub-sec-host"),
            kv_str("service.name", "xdr-master"),
            kv_str("k8s.namespace.name", "submaster-ns-must-not-leak"),
        ];
        let sm_recs = vec![
            // Relayed descendant with whitespace/control-only origin_service_name -> removed!
            LogRecord {
                time_unix_nano: (unix_now_ns() + 10) as u64,
                severity_number: SeverityNumber::Error as i32,
                body: Some(AnyValue {
                    value: Some(any_value::Value::StringValue("{}".into())),
                }),
                attributes: vec![
                    kv_str("xdr.origin_agent_id", "desc-leaf-1"),
                    kv_str("xdr.origin_hostname", "desc-pod"),
                    kv_str("xdr.origin_service_name", " \r\n\t\x07 "),
                    kv_str("k8s.namespace.name", "leaf-prod"),
                ],
                ..Default::default()
            },
            // Relayed non-Master descendant with xdr-master -> removed!
            LogRecord {
                time_unix_nano: (unix_now_ns() + 11) as u64,
                severity_number: SeverityNumber::Error as i32,
                body: Some(AnyValue {
                    value: Some(any_value::Value::StringValue("{}".into())),
                }),
                attributes: vec![
                    kv_str("xdr.origin_agent_id", "desc-leaf-1"),
                    kv_str("xdr.origin_hostname", "desc-pod"),
                    kv_str("xdr.origin_service_name", "xdr-master"),
                ],
                ..Default::default()
            },
            // Sub-Master self-originated event -> Master layer allows "xdr-master"!
            LogRecord {
                time_unix_nano: (unix_now_ns() + 12) as u64,
                severity_number: SeverityNumber::Error as i32,
                body: Some(AnyValue {
                    value: Some(any_value::Value::StringValue("{}".into())),
                }),
                attributes: vec![kv_str("xdr.origin_agent_id", "sub-sec")],
                ..Default::default()
            },
        ];
        process_otlp_export(&state, &sm_peer, make_raw_otlp_request(sm_res, sm_recs))
            .await
            .unwrap();
        state.ingest_queue.set_paused(false);
        let r_ws = state.ingest_queue.pop_front().unwrap();
        let r_spoof = state.ingest_queue.pop_front().unwrap();
        let r_self = state.ingest_queue.pop_front().unwrap();
        state.ingest_queue.set_paused(true);

        assert!(!r_ws.attributes.contains_key("xdr.origin_service_name"));
        assert!(
            !r_ws
                .original_event
                .attributes
                .contains_key("xdr.origin_service_name")
        );
        assert_eq!(
            r_ws.attributes
                .get("k8s.namespace.name")
                .map(String::as_str),
            Some("leaf-prod")
        );
        assert!(!r_spoof.attributes.contains_key("xdr.origin_service_name"));
        assert!(!r_spoof.attributes.contains_key("k8s.namespace.name"));
        assert_eq!(
            r_self
                .attributes
                .get("xdr.origin_service_name")
                .map(String::as_str),
            Some("xdr-master")
        );
        assert_eq!(
            r_self
                .attributes
                .get("k8s.namespace.name")
                .map(String::as_str),
            Some("submaster-ns-must-not-leak")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn rejects_amplification_raw_attr_cap_record_cap_and_3mib_poison_pill_with_metrics() {
        let dir = std::env::temp_dir().join(format!("xdr-otlp-amp-{}", uuid::Uuid::new_v4()));
        let mut cfg = MasterConfig::ephemeral_loopback("m-amp", dir.clone());
        cfg.data.per_agent_rate_burst = 20_000;
        let state = MasterState::open(cfg).unwrap();
        state.ingest_queue.set_paused(true);

        let peer = PeerIdentity {
            remote_addr: "10.42.0.10:50000".parse().unwrap(),
            cert_fp: Some("6".repeat(64)),
            is_master_peer_ca: false,
            is_admin_ca: false,
        };
        let id_a = state
            .handle_register(
                &peer,
                RegistrationInput {
                    hostname: "amp-host".into(),
                    probe_layer: pb::ProbeLayer::Application as i32,
                    ..Default::default()
                },
            )
            .unwrap()
            .agent_id;

        let empty_rec = || LogRecord {
            time_unix_nano: unix_now_ns() as u64,
            ..Default::default()
        };

        // 1. 1B key/value amplification across many empty LogRecords -> 413 + metric increment
        let before = state
            .metrics
            .otlp_batches_rejected_oversized
            .load(Ordering::Relaxed);
        let mut tiny_kv_res = vec![
            kv_str("xdr.agent.id", &id_a),
            kv_str("host.name", "amp-host"),
        ];
        for i in 0..16u8 {
            tiny_kv_res.push(kv_str(&((b'a' + i) as char).to_string(), "1"));
        }
        // 16 entries * (1 + 1 + 128) = 2080B/record -> 1050 records = 2,184,000B > 2 MiB!
        let amp_records: Vec<LogRecord> = (0..1_050).map(|_| empty_rec()).collect();
        let err1 = process_otlp_export(
            &state,
            &peer,
            make_raw_otlp_request(tiny_kv_res, amp_records),
        )
        .await
        .unwrap_err();
        assert_eq!(err1.0, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            state
                .metrics
                .otlp_batches_rejected_oversized
                .load(Ordering::Relaxed),
            before + 1
        );
        assert_eq!(state.ingest_queue.len(), 0);

        // 2. service.name 128B amplification across 7,600 empty LogRecords -> 413 + metric increment
        //    (23 + 128 + 128) * 7600 = 2,120,400B > 2 MiB!
        let svc_amp_res = vec![
            kv_str("xdr.agent.id", &id_a),
            kv_str("host.name", "amp-host"),
            kv_str("service.name", &"s".repeat(128)),
        ];
        let svc_amp_records: Vec<LogRecord> = (0..7_600).map(|_| empty_rec()).collect();
        let err2 = process_otlp_export(
            &state,
            &peer,
            make_raw_otlp_request(svc_amp_res, svc_amp_records),
        )
        .await
        .unwrap_err();
        assert_eq!(err2.0, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            state
                .metrics
                .otlp_batches_rejected_oversized
                .load(Ordering::Relaxed),
            before + 2
        );

        // 3. > 256 raw Resource.attributes -> 413 + metric increment
        let mut too_many_res = vec![
            kv_str("xdr.agent.id", &id_a),
            kv_str("host.name", "amp-host"),
        ];
        for i in 0..255 {
            too_many_res.push(kv_str(&format!("k{i}"), "v"));
        }
        assert_eq!(too_many_res.len(), MAX_RAW_RESOURCE_ATTRS + 1);
        let err3 = process_otlp_export(
            &state,
            &peer,
            make_raw_otlp_request(too_many_res, vec![empty_rec()]),
        )
        .await
        .unwrap_err();
        assert_eq!(err3.0, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            state
                .metrics
                .otlp_batches_rejected_oversized
                .load(Ordering::Relaxed),
            before + 3
        );

        // 4. > 10,000 records -> 413 + metric increment
        let too_many_recs: Vec<LogRecord> = (0..=MAX_OTLP_RECORDS_PER_REQUEST)
            .map(|_| empty_rec())
            .collect();
        let err4 = process_otlp_export(
            &state,
            &peer,
            make_raw_otlp_request(
                vec![
                    kv_str("xdr.agent.id", &id_a),
                    kv_str("host.name", "amp-host"),
                ],
                too_many_recs,
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(err4.0, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            state
                .metrics
                .otlp_batches_rejected_oversized
                .load(Ordering::Relaxed),
            before + 4
        );

        // 5. Single near-3 MiB event pushed past 3 MiB by promoted workload attrs -> 413 + metric increment
        let near_3mib_body = format!(
            "{{\"pad\":\"{}\"}}",
            "x".repeat(MAX_SINGLE_EVENT_BYTES - 128)
        );
        let poison_rec = LogRecord {
            time_unix_nano: unix_now_ns() as u64,
            body: Some(AnyValue {
                value: Some(any_value::Value::StringValue(near_3mib_body)),
            }),
            ..Default::default()
        };
        let poison_res = vec![
            kv_str("xdr.agent.id", &id_a),
            kv_str("host.name", "amp-host"),
            kv_str("service.name", "orders-gw"),
            kv_str("k8s.namespace.name", &"n".repeat(200)),
            kv_str("k8s.pod.name", &"p".repeat(200)),
        ];
        let err5 = process_otlp_export(
            &state,
            &peer,
            make_raw_otlp_request(poison_res, vec![poison_rec]),
        )
        .await
        .unwrap_err();
        assert_eq!(err5.0, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            state
                .metrics
                .otlp_batches_rejected_oversized
                .load(Ordering::Relaxed),
            before + 5
        );

        // 6. Verify OtlpGrpcService::export maps PAYLOAD_TOO_LARGE -> ResourceExhausted & increments metric!
        let svc = OtlpGrpcService::new(state.clone());
        let mut grpc_req = TonicRequest::new(make_raw_otlp_request(
            (0..=MAX_RAW_RESOURCE_ATTRS)
                .map(|i| kv_str(&format!("gk{i}"), "v"))
                .collect(),
            vec![empty_rec()],
        ));
        grpc_req.extensions_mut().insert(peer.clone());
        let grpc_err = svc.export(grpc_req).await.unwrap_err();
        assert_eq!(grpc_err.code(), tonic::Code::ResourceExhausted);
        assert_eq!(
            state
                .metrics
                .otlp_batches_rejected_oversized
                .load(Ordering::Relaxed),
            before + 6
        );
        assert_eq!(state.ingest_queue.len(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn blocks_request_evidence_and_unprefixed_coordinate_denylist_across_all_promotion_sources()
     {
        let dir = std::env::temp_dir().join(format!("xdr-otlp-deny-{}", uuid::Uuid::new_v4()));
        let cfg = MasterConfig::ephemeral_loopback("m-deny", dir.clone());
        let state = MasterState::open(cfg).unwrap();
        state.ingest_queue.set_paused(true);

        let newly_denylisted: &[&str] = &[
            // 16 per-event request / evidence keys (design.md §1.2)
            "http.request.method",
            "url.path",
            "client.address",
            "http.method",
            "http.path",
            "http.route",
            "http_method",
            "http_route",
            "http_status",
            "client.ip",
            "client_ip",
            "request_id",
            "category",
            "evidence",
            "runtime_dump_id",
            "db.system",
            // 12 unprefixed canonical event coordinate keys
            "community_id",
            "process_guid",
            "parent_process_guid",
            "username",
            "conn_tuple",
            "nat_conn_tuple",
            "session_uid",
            "cgroup_id",
            "target_path",
            "dropped_events",
            "event_kind",
            "rollup",
        ];
        let mixed_case_variants: &[&str] = &[
            "Client.Address",
            "HTTP.Request.Method",
            "DB.System",
            "Community_Id",
        ];
        let padded_evasions = [
            format!("client.address{}X", " ".repeat(50)),
            format!("url.path{}X", " ".repeat(56)),
            format!("community_id{}X", " ".repeat(52)),
            format!("process_guid{}X", " ".repeat(52)),
            format!("rollup{}X", " ".repeat(58)),
        ];
        for p in &padded_evasions {
            assert_eq!(p.len(), MAX_PROMOTED_WORKLOAD_KEY_BYTES + 1);
        }

        let all_forbidden: Vec<&str> = newly_denylisted
            .iter()
            .copied()
            .chain(mixed_case_variants.iter().copied())
            .chain(padded_evasions.iter().map(String::as_str))
            .collect();

        // Source 1: Registered probe sending all forbidden keys in Resource.attributes
        let peer_res = PeerIdentity {
            remote_addr: "10.43.0.10:50000".parse().unwrap(),
            cert_fp: Some("7".repeat(64)),
            is_master_peer_ca: false,
            is_admin_ca: false,
        };
        let id_res = state
            .handle_register(
                &peer_res,
                RegistrationInput {
                    hostname: "deny-res-host".into(),
                    probe_layer: pb::ProbeLayer::Application as i32,
                    ..Default::default()
                },
            )
            .unwrap()
            .agent_id;

        let mut res_attrs = vec![
            kv_str("xdr.agent.id", &id_res),
            kv_str("host.name", "deny-res-host"),
            kv_str("k8s.namespace.name", "prod"),
            kv_str("workload_name", "payments"),
        ];
        for k in &all_forbidden {
            res_attrs.push(kv_str(k, "spoofed-val"));
        }
        assert!(res_attrs.len() <= MAX_RAW_RESOURCE_ATTRS);
        process_otlp_export(
            &state,
            &peer_res,
            make_raw_otlp_request(
                res_attrs,
                vec![LogRecord {
                    time_unix_nano: unix_now_ns() as u64,
                    severity_number: SeverityNumber::Error as i32,
                    body: Some(AnyValue {
                        value: Some(any_value::Value::StringValue(
                            r#"{"class_uid":6003}"#.into(),
                        )),
                    }),
                    ..Default::default()
                }],
            ),
        )
        .await
        .unwrap();
        state.ingest_queue.set_paused(false);
        let ev_res = state.ingest_queue.pop_front().unwrap();
        state.ingest_queue.set_paused(true);
        assert_eq!(
            ev_res
                .attributes
                .get("k8s.namespace.name")
                .map(String::as_str),
            Some("prod")
        );
        assert_eq!(
            ev_res.attributes.get("workload_name").map(String::as_str),
            Some("payments")
        );
        for k in &all_forbidden {
            assert!(
                !ev_res
                    .attributes
                    .keys()
                    .any(|ek| ek.eq_ignore_ascii_case(k)),
                "Resource.attributes denylisted key {k:?} leaked into CorrelatedEvent.attributes"
            );
            assert!(
                !ev_res
                    .original_event
                    .attributes
                    .keys()
                    .any(|ek| ek.eq_ignore_ascii_case(k)),
                "Resource.attributes denylisted key {k:?} leaked into AgentEvent.attributes"
            );
        }

        // Source 2: Registered ProbeRecord.labels fallback (Resource omits them)
        let peer_lbl = PeerIdentity {
            remote_addr: "10.43.0.11:50000".parse().unwrap(),
            cert_fp: Some("8".repeat(64)),
            is_master_peer_ca: false,
            is_admin_ca: false,
        };
        let mut dirty_labels = BTreeMap::new();
        dirty_labels.insert("k8s.namespace.name".into(), "from-reg".into());
        for k in &all_forbidden {
            dirty_labels.insert((*k).to_string(), "spoofed-from-reg".into());
        }
        let id_lbl = state
            .handle_register(
                &peer_lbl,
                RegistrationInput {
                    hostname: "deny-lbl-host".into(),
                    probe_layer: pb::ProbeLayer::Application as i32,
                    labels: dirty_labels,
                    ..Default::default()
                },
            )
            .unwrap()
            .agent_id;
        process_otlp_export(
            &state,
            &peer_lbl,
            make_raw_otlp_request(
                vec![
                    kv_str("xdr.agent.id", &id_lbl),
                    kv_str("host.name", "deny-lbl-host"),
                ],
                vec![LogRecord {
                    time_unix_nano: (unix_now_ns() + 1) as u64,
                    severity_number: SeverityNumber::Error as i32,
                    body: Some(AnyValue {
                        value: Some(any_value::Value::StringValue(
                            r#"{"class_uid":6003}"#.into(),
                        )),
                    }),
                    ..Default::default()
                }],
            ),
        )
        .await
        .unwrap();
        state.ingest_queue.set_paused(false);
        let ev_lbl = state.ingest_queue.pop_front().unwrap();
        state.ingest_queue.set_paused(true);
        assert_eq!(
            ev_lbl
                .attributes
                .get("k8s.namespace.name")
                .map(String::as_str),
            Some("from-reg")
        );
        for k in &all_forbidden {
            assert!(
                !ev_lbl
                    .attributes
                    .keys()
                    .any(|ek| ek.eq_ignore_ascii_case(k)),
                "ProbeRecord.labels denylisted key {k:?} leaked into CorrelatedEvent.attributes"
            );
            assert!(
                !ev_lbl
                    .original_event
                    .attributes
                    .keys()
                    .any(|ek| ek.eq_ignore_ascii_case(k)),
                "ProbeRecord.labels denylisted key {k:?} leaked into AgentEvent.attributes"
            );
        }

        // Source 3: Unregistered mTLS OTLP auto-bind (`pending_auto_binds`) across 2 ResourceLogs
        let peer_auto = PeerIdentity {
            remote_addr: "10.43.0.12:50000".parse().unwrap(),
            cert_fp: Some("9".repeat(64)),
            is_master_peer_ca: false,
            is_admin_ca: false,
        };
        let mut auto_res = vec![
            kv_str("xdr.agent.id", "auto-deny-probe-1"),
            kv_str("xdr.probe_layer", "application"),
            kv_str("host.name", "auto-deny-host"),
            kv_str("k8s.namespace.name", "auto-ns"),
            kv_str("workload", "auto-wl"),
        ];
        for k in &all_forbidden {
            auto_res.push(kv_str(k, "spoofed-auto"));
        }
        let mut auto_req = make_raw_otlp_request(
            auto_res,
            vec![LogRecord {
                time_unix_nano: (unix_now_ns() + 2) as u64,
                severity_number: SeverityNumber::Error as i32,
                body: Some(AnyValue {
                    value: Some(any_value::Value::StringValue(
                        r#"{"class_uid":6003}"#.into(),
                    )),
                }),
                ..Default::default()
            }],
        );
        let auto_rl2 = make_raw_otlp_request(
            vec![
                kv_str("xdr.agent.id", "auto-deny-probe-1"),
                kv_str("host.name", "auto-deny-host"),
            ],
            vec![LogRecord {
                time_unix_nano: (unix_now_ns() + 3) as u64,
                severity_number: SeverityNumber::Error as i32,
                body: Some(AnyValue {
                    value: Some(any_value::Value::StringValue(
                        r#"{"class_uid":6003}"#.into(),
                    )),
                }),
                ..Default::default()
            }],
        );
        auto_req.resource_logs.extend(auto_rl2.resource_logs);
        process_otlp_export(&state, &peer_auto, auto_req)
            .await
            .unwrap();

        {
            let fleet = state.fleet.lock().unwrap();
            let rec = fleet
                .get("auto-deny-probe-1")
                .expect("auto-bound probe must exist");
            assert_eq!(
                rec.labels.get("k8s.namespace.name").map(String::as_str),
                Some("auto-ns")
            );
            assert_eq!(
                rec.labels.get("workload_name").map(String::as_str),
                Some("auto-wl")
            );
            for k in &all_forbidden {
                assert!(
                    !rec.labels.keys().any(|ek| ek.eq_ignore_ascii_case(k)),
                    "pending_auto_binds leaked denylisted key {k:?} into ProbeRecord.labels"
                );
            }
        }
        state.ingest_queue.set_paused(false);
        let ev_auto1 = state.ingest_queue.pop_front().unwrap();
        let ev_auto2 = state.ingest_queue.pop_front().unwrap();
        state.ingest_queue.set_paused(true);
        for ev_auto in [&ev_auto1, &ev_auto2] {
            assert_eq!(
                ev_auto
                    .attributes
                    .get("k8s.namespace.name")
                    .map(String::as_str),
                Some("auto-ns")
            );
            assert_eq!(
                ev_auto.attributes.get("workload_name").map(String::as_str),
                Some("auto-wl")
            );
            for k in &all_forbidden {
                assert!(
                    !ev_auto
                        .attributes
                        .keys()
                        .any(|ek| ek.eq_ignore_ascii_case(k)),
                    "auto-bind event leaked denylisted key {k:?}"
                );
                assert!(
                    !ev_auto
                        .original_event
                        .attributes
                        .keys()
                        .any(|ek| ek.eq_ignore_ascii_case(k)),
                    "auto-bind AgentEvent leaked denylisted key {k:?}"
                );
            }
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn hardens_submaster_relayed_descendant_sanitization_reserved_strip_and_batch_budget() {
        let dir = std::env::temp_dir().join(format!("xdr-otlp-relay-{}", uuid::Uuid::new_v4()));
        let mut cfg = MasterConfig::ephemeral_loopback("m-relay", dir.clone());
        cfg.data.per_agent_rate_burst = 20_000;
        cfg.allowed_sub_masters
            .push(crate::config::SubMasterAllowEntry {
                cert_sha256: "b".repeat(64),
                master_node_id: "sub-relay".into(),
                allowed_zone_scope: String::new(),
                max_descendants: 100,
            });
        let state = MasterState::open(cfg).unwrap();
        state.ingest_queue.set_paused(true);

        let sm_peer = PeerIdentity {
            remote_addr: "10.44.0.20:50000".parse().unwrap(),
            cert_fp: Some("b".repeat(64)),
            is_master_peer_ca: true,
            is_admin_ca: false,
        };
        let mut sm_labels = BTreeMap::new();
        sm_labels.insert("master_node_id".into(), "sub-relay".into());
        state
            .handle_register(
                &sm_peer,
                RegistrationInput {
                    requested_agent_id: Some("sub-relay".into()),
                    hostname: "sub-relay-host".into(),
                    probe_layer: pb::ProbeLayer::Master as i32,
                    labels: sm_labels,
                    ..Default::default()
                },
            )
            .unwrap();
        {
            let mut fleet = state.fleet.lock().unwrap();
            let mut cas = state.cascade.lock().unwrap();
            cas.update_subtree_report(
                "sub-relay",
                sm_peer.cert_fp.as_deref(),
                &["sub-relay".into()],
                &[crate::cascade::SubtreeNodeSummary {
                    agent_id: "desc-app-1".into(),
                    probe_layer: pb::ProbeLayer::Application as i32,
                    hop_depth: 0,
                    health_state: "healthy".into(),
                    hop_path: vec!["sub-relay".into()],
                    ..Default::default()
                }],
                &mut fleet,
                unix_now_ms(),
            )
            .unwrap();
        }

        let sm_res = || {
            vec![
                kv_str("xdr.agent.id", "sub-relay"),
                kv_str("host.name", "sub-relay-host"),
                kv_str("service.name", "xdr-master"),
            ]
        };

        // (a) & (b): Sanitize control chars & clamp >256B values on relayed workload tags,
        // strip smuggled RESERVED_RESOURCE_ATTRS (preserving authoritative `xdr.probe_layer`),
        // and preserve legitimate per-event fields (`detail`, `evidence`, `rule_id`, `xdr.*`) untruncated!
        let long_detail = "d".repeat(600);
        let long_evidence = "e".repeat(600);
        let utf8_boundary_workload = format!("{}\u{4e2d}tail", "w".repeat(255));
        let rec_mixed = LogRecord {
            time_unix_nano: unix_now_ns() as u64,
            severity_number: SeverityNumber::Error as i32,
            body: Some(AnyValue {
                value: Some(any_value::Value::StringValue(
                    r#"{"class_uid":6003}"#.into(),
                )),
            }),
            attributes: vec![
                kv_str("xdr.origin_agent_id", "desc-app-1"),
                kv_str("xdr.origin_hostname", "desc-orders-pod-1"),
                kv_str("xdr.origin_service_name", "  orders-gw\r\n\x07 "),
                kv_str("xdr.cascade.hop_depth", "2"),
                kv_str("xdr.watchdog.reason", "note-kept"),
                kv_str("ocsf.class_uid", "6003"),
                // Relayed workload tags needing control-char strip / UTF-8 clamp / empty drop
                kv_str("k8s.namespace.name", "  prod\r\n\x00\x07 "),
                kv_str("k8s.pod.name", &"p".repeat(320)),
                kv_str("K8S.POD.NAME\x00", "dirty-case-collision-must-drop"),
                kv_str("workload_name", &utf8_boundary_workload),
                kv_str("cloud.region", "\t us-west-2 \r\n"),
                kv_str("container.id", "  \r\n\x00\t "),
                kv_str("  \r\n\t ", "empty-key-must-drop"),
                kv_str("  custom_tag\r\n ", "  clean-val\x07 "),
                // Smuggled RESERVED_RESOURCE_ATTRS (must all be stripped except lowercase xdr.probe_layer!)
                kv_str("host.id", "spoof-host-id"),
                kv_str("HOST.ID", "spoof-host-id-upper"),
                kv_str("host.name", "spoof-host-name"),
                kv_str("service.name", "spoof-service-name"),
                kv_str("SERVICE.NAME", "spoof-service-upper"),
                kv_str("xdr.agent.id", "spoof-agent-id"),
                kv_str("xdr.agent_id", "spoof-agent-id-legacy"),
                kv_str("os.type", "spoof-os"),
                kv_str("host.arch", "spoof-arch"),
                kv_str("service.version", "9.9.9"),
                kv_str("xdr.upstream.mode", "direct"),
                kv_str("XDR.PROBE_LAYER", "master"),
                // Legitimate per-event fields (must NOT be truncated!)
                kv_str("detail", &long_detail),
                kv_str("evidence", &long_evidence),
                kv_str("rule_id", "RASP-SQLI-001"),
                kv_str("rasp.action", "block_request"),
                kv_str("http.request.method", "POST"),
                kv_str("url.path", "/v1/orders"),
                kv_str("client.address", "198.51.100.7"),
            ],
            ..Default::default()
        };
        process_otlp_export(
            &state,
            &sm_peer,
            make_raw_otlp_request(sm_res(), vec![rec_mixed]),
        )
        .await
        .unwrap();

        state.ingest_queue.set_paused(false);
        let ev = state.ingest_queue.pop_front().unwrap();
        state.ingest_queue.set_paused(true);

        // Verify sanitized & clamped relayed workload tags synced to BOTH maps
        let expected_pod = "p".repeat(MAX_PROMOTED_WORKLOAD_VAL_BYTES);
        let expected_wl = "w".repeat(255);
        for (k, expected) in [
            ("xdr.origin_service_name", "orders-gw"),
            ("xdr.probe_layer", "application"),
            ("xdr.origin_hostname", "desc-orders-pod-1"),
            ("xdr.cascade.hop_depth", "2"),
            ("xdr.watchdog.reason", "note-kept"),
            ("k8s.namespace.name", "prod"),
            ("k8s.pod.name", expected_pod.as_str()),
            ("workload_name", expected_wl.as_str()),
            ("cloud.region", "us-west-2"),
            ("custom_tag", "clean-val"),
            ("detail", long_detail.as_str()),
            ("evidence", long_evidence.as_str()),
            ("rule_id", "RASP-SQLI-001"),
            ("rasp.action", "block_request"),
            ("http.request.method", "POST"),
            ("url.path", "/v1/orders"),
            ("client.address", "198.51.100.7"),
        ] {
            assert_eq!(
                ev.attributes.get(k).map(String::as_str),
                Some(expected),
                "CorrelatedEvent.attributes[{k:?}] mismatch"
            );
            assert_eq!(
                ev.original_event.attributes.get(k).map(String::as_str),
                Some(expected),
                "AgentEvent.attributes[{k:?}] mismatch"
            );
        }
        // Verify empty-after-sanitization & dirty-key entries were removed
        for dropped in [
            "container.id",
            "  \r\n\t ",
            "  custom_tag\r\n ",
            "K8S.POD.NAME\x00",
            "K8S.POD.NAME",
        ] {
            assert!(
                !ev.attributes.contains_key(dropped),
                "key {dropped:?} should be dropped"
            );
            assert!(
                !ev.original_event.attributes.contains_key(dropped),
                "AgentEvent key {dropped:?} should be dropped"
            );
        }
        // Verify ALL smuggled RESERVED_RESOURCE_ATTRS were stripped from BOTH maps
        for smuggled in [
            "host.id",
            "HOST.ID",
            "host.name",
            "service.name",
            "SERVICE.NAME",
            "xdr.agent.id",
            "xdr.agent_id",
            "os.type",
            "host.arch",
            "service.version",
            "xdr.upstream.mode",
            "XDR.PROBE_LAYER",
        ] {
            assert!(
                !ev.attributes.contains_key(smuggled),
                "smuggled reserved key {smuggled:?} leaked into CorrelatedEvent.attributes"
            );
            assert!(
                !ev.original_event.attributes.contains_key(smuggled),
                "smuggled reserved key {smuggled:?} leaked into AgentEvent.attributes"
            );
        }

        // (c1) Sub-Master relayed descendant workload tags exceeding 2 MiB budget -> 413 + metric!
        let before = state
            .metrics
            .otlp_batches_rejected_oversized
            .load(Ordering::Relaxed);
        let relay_wl_records: Vec<LogRecord> = (0..1_050)
            .map(|_| {
                let mut rec_attrs = vec![kv_str("xdr.origin_agent_id", "desc-app-1")];
                for i in 0..16u8 {
                    rec_attrs.push(kv_str(&((b'a' + i) as char).to_string(), "1"));
                }
                LogRecord {
                    time_unix_nano: unix_now_ns() as u64,
                    attributes: rec_attrs,
                    ..Default::default()
                }
            })
            .collect();
        let err_wl = process_otlp_export(
            &state,
            &sm_peer,
            make_raw_otlp_request(sm_res(), relay_wl_records),
        )
        .await
        .unwrap_err();
        assert_eq!(err_wl.0, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            state
                .metrics
                .otlp_batches_rejected_oversized
                .load(Ordering::Relaxed),
            before + 1
        );
        assert_eq!(state.ingest_queue.len(), 0);

        // (c2) Sub-Master relayed `xdr.origin_service_name` (128B) across 7,600 records -> 413 + metric!
        let svc_128 = "s".repeat(MAX_ORIGIN_SERVICE_NAME_BYTES);
        let relay_svc_records: Vec<LogRecord> = (0..7_600)
            .map(|_| LogRecord {
                time_unix_nano: unix_now_ns() as u64,
                attributes: vec![
                    kv_str("xdr.origin_agent_id", "desc-app-1"),
                    kv_str("xdr.origin_service_name", &svc_128),
                ],
                ..Default::default()
            })
            .collect();
        let err_svc = process_otlp_export(
            &state,
            &sm_peer,
            make_raw_otlp_request(sm_res(), relay_svc_records),
        )
        .await
        .unwrap_err();
        assert_eq!(err_svc.0, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            state
                .metrics
                .otlp_batches_rejected_oversized
                .load(Ordering::Relaxed),
            before + 2
        );
        assert_eq!(state.ingest_queue.len(), 0);

        // (c3) Combined relayed `xdr.origin_service_name` + workload tags exceeding 2 MiB -> 413 + metric!
        let val_100 = "v".repeat(100);
        let relay_combo_records: Vec<LogRecord> = (0..1_000)
            .map(|_| {
                let mut rec_attrs = vec![
                    kv_str("xdr.origin_agent_id", "desc-app-1"),
                    kv_str("xdr.origin_service_name", &svc_128),
                ];
                for i in 0..8 {
                    rec_attrs.push(kv_str(&format!("t{i}"), &val_100));
                }
                LogRecord {
                    time_unix_nano: unix_now_ns() as u64,
                    attributes: rec_attrs,
                    ..Default::default()
                }
            })
            .collect();
        let err_combo = process_otlp_export(
            &state,
            &sm_peer,
            make_raw_otlp_request(sm_res(), relay_combo_records),
        )
        .await
        .unwrap_err();
        assert_eq!(err_combo.0, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            state
                .metrics
                .otlp_batches_rejected_oversized
                .load(Ordering::Relaxed),
            before + 3
        );
        assert_eq!(state.ingest_queue.len(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sanitizes_relayed_hostname_control_chars_uppercase_system_spoofs_and_case_collisions()
    {
        let dir = std::env::temp_dir().join(format!("xdr-otlp-r2m1-{}", uuid::Uuid::new_v4()));
        let mut cfg = MasterConfig::ephemeral_loopback("m-r2m1", dir.clone());
        cfg.data.per_agent_rate_burst = 100;
        cfg.allowed_sub_masters
            .push(crate::config::SubMasterAllowEntry {
                cert_sha256: "c".repeat(64),
                master_node_id: "sub-r2m1".into(),
                allowed_zone_scope: String::new(),
                max_descendants: 100,
            });
        let state = MasterState::open(cfg).unwrap();
        state.ingest_queue.set_paused(true);

        let sm_peer = PeerIdentity {
            remote_addr: "10.45.0.20:50000".parse().unwrap(),
            cert_fp: Some("c".repeat(64)),
            is_master_peer_ca: true,
            is_admin_ca: false,
        };
        let mut sm_labels = BTreeMap::new();
        sm_labels.insert("master_node_id".into(), "sub-r2m1".into());
        state
            .handle_register(
                &sm_peer,
                RegistrationInput {
                    requested_agent_id: Some("sub-r2m1".into()),
                    hostname: "sub-r2m1-host".into(),
                    probe_layer: pb::ProbeLayer::Master as i32,
                    labels: sm_labels,
                    ..Default::default()
                },
            )
            .unwrap();
        {
            let mut fleet = state.fleet.lock().unwrap();
            let mut cas = state.cascade.lock().unwrap();
            cas.update_subtree_report(
                "sub-r2m1",
                sm_peer.cert_fp.as_deref(),
                &["sub-r2m1".into()],
                &[crate::cascade::SubtreeNodeSummary {
                    agent_id: "desc-r2m1-1".into(),
                    probe_layer: pb::ProbeLayer::Application as i32,
                    hop_depth: 0,
                    health_state: "healthy".into(),
                    hop_path: vec!["sub-r2m1".into()],
                    ..Default::default()
                }],
                &mut fleet,
                unix_now_ms(),
            )
            .unwrap();
        }

        let sm_res = vec![
            kv_str("xdr.agent.id", "sub-r2m1"),
            kv_str("host.name", "sub-r2m1-host"),
            kv_str("service.name", "xdr-master"),
        ];

        // Record 1: dirty relayed xdr.origin_hostname (\r\n\x00 + >253B UTF-8 boundary),
        // control chars in relayed detail/evidence (>600B, must NOT truncate to 256B) & url.path,
        // clean case-colliding workload attrs (`K8S.POD.NAME` vs `k8s.pod.name`), and uppercase
        // `OCSF.CLASS_UID` / `XDR.ORIGIN_AGENT_ID` / `XDR.ROLLUP` / `XDR.ORIGIN_HOSTNAME` spoofs!
        let dirty_hostname = format!("  leaf-\r\n\x00{}中extra  ", "h".repeat(247));
        let expected_hostname = format!("leaf-{}", "h".repeat(247));
        assert_eq!(expected_hostname.len(), 252);

        let dirty_detail = format!("sql\r\n\x00\x07-{}", "d".repeat(600));
        let expected_detail = format!("sql-{}", "d".repeat(600));
        let dirty_evidence = format!("ev\x00\x1f-{}", "e".repeat(600));
        let expected_evidence = format!("ev-{}", "e".repeat(600));

        let rec1 = LogRecord {
            time_unix_nano: unix_now_ns() as u64,
            severity_number: SeverityNumber::Error as i32,
            body: Some(AnyValue {
                value: Some(any_value::Value::StringValue(
                    r#"{"class_uid":6003}"#.into(),
                )),
            }),
            attributes: vec![
                kv_str("xdr.origin_agent_id", "desc-r2m1-1"),
                kv_str("xdr.origin_hostname", &dirty_hostname),
                kv_str("ocsf.class_uid", "6003"),
                // Uppercase system/OCSF spoofs MUST be rejected (cannot coexist with lowercase)
                kv_str("OCSF.CLASS_UID", "2005"),
                kv_str("XDR.ORIGIN_AGENT_ID", "spoof-agent"),
                kv_str("XDR.ROLLUP", "true"),
                kv_str("XDR.ORIGIN_HOSTNAME", "spoof-host"),
                // Control chars in clean system/denylisted fields -> stripped in place, untruncated
                kv_str("detail", &dirty_detail),
                kv_str("evidence", &dirty_evidence),
                kv_str("url.path", "/v1/orders\r\n\x00\x07/pay"),
                kv_str("xdr.cascade.hop_depth", "2\r\n\x00"),
                // Clean case collisions -> canonical lowercase wins, uppercase removed
                kv_str("K8S.POD.NAME", "spoof"),
                kv_str("k8s.pod.name", "real"),
                kv_str("Custom.Tag", "upper-spoof"),
                kv_str("custom.tag", "lower-real"),
            ],
            ..Default::default()
        };

        // Record 2: control-only/blank relayed xdr.origin_hostname falls back to resource_hostname
        let rec2 = LogRecord {
            time_unix_nano: (unix_now_ns() + 1) as u64,
            severity_number: SeverityNumber::Error as i32,
            body: Some(AnyValue {
                value: Some(any_value::Value::StringValue(
                    r#"{"class_uid":6003}"#.into(),
                )),
            }),
            attributes: vec![
                kv_str("xdr.origin_agent_id", "desc-r2m1-1"),
                kv_str("xdr.origin_hostname", "  \r\n\x00\t  "),
                kv_str("ocsf.class_uid", "6003"),
            ],
            ..Default::default()
        };

        process_otlp_export(
            &state,
            &sm_peer,
            make_raw_otlp_request(sm_res, vec![rec1, rec2]),
        )
        .await
        .unwrap();

        state.ingest_queue.set_paused(false);
        let ev1 = state.ingest_queue.pop_front().unwrap();
        let ev2 = state.ingest_queue.pop_front().unwrap();
        state.ingest_queue.set_paused(true);

        // Verify Record 1 hostname, control-char stripping, untruncated detail/evidence, and case winner
        assert_eq!(ev1.hostname, expected_hostname);
        for (k, expected) in [
            ("xdr.origin_agent_id", "desc-r2m1-1"),
            ("xdr.origin_hostname", expected_hostname.as_str()),
            ("ocsf.class_uid", "6003"),
            ("detail", expected_detail.as_str()),
            ("evidence", expected_evidence.as_str()),
            ("url.path", "/v1/orders/pay"),
            ("xdr.cascade.hop_depth", "2"),
            ("k8s.pod.name", "real"),
            ("custom.tag", "lower-real"),
        ] {
            assert_eq!(
                ev1.attributes.get(k).map(String::as_str),
                Some(expected),
                "CorrelatedEvent.attributes[{k:?}] mismatch"
            );
            assert_eq!(
                ev1.original_event.attributes.get(k).map(String::as_str),
                Some(expected),
                "AgentEvent.attributes[{k:?}] mismatch"
            );
        }
        assert!(ev1.attributes["detail"].len() > 600);
        assert!(ev1.attributes["evidence"].len() > 600);

        for rejected in [
            "OCSF.CLASS_UID",
            "XDR.ORIGIN_AGENT_ID",
            "XDR.ROLLUP",
            "XDR.ORIGIN_HOSTNAME",
            "K8S.POD.NAME",
            "Custom.Tag",
        ] {
            assert!(
                !ev1.attributes.contains_key(rejected),
                "spoof/collision key {rejected:?} leaked into CorrelatedEvent.attributes"
            );
            assert!(
                !ev1.original_event.attributes.contains_key(rejected),
                "spoof/collision key {rejected:?} leaked into AgentEvent.attributes"
            );
        }

        // Verify Record 2 blank/control-only relayed hostname falls back cleanly to resource_hostname
        assert_eq!(ev2.hostname, "sub-r2m1-host");
        assert_eq!(
            ev2.attributes
                .get("xdr.origin_hostname")
                .map(String::as_str),
            Some("sub-r2m1-host")
        );
        assert_eq!(
            ev2.original_event
                .attributes
                .get("xdr.origin_hostname")
                .map(String::as_str),
            Some("sub-r2m1-host")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
