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

    // Pass 1a: Validate AnyValue nesting depth <= 16 across the entire request
    for rl in &req.resource_logs {
        if let Some(res) = &rl.resource {
            for kv in &res.attributes {
                if let Some(v) = &kv.value {
                    check_any_value_depth(v, 0).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
                }
            }
        }
        for sl in &rl.scope_logs {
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
            let resource_agent_id = extract_str_attr(res_attrs, "xdr.agent.id")
                .or_else(|| extract_str_attr(res_attrs, "xdr.agent_id"))
                .or_else(|| extract_str_attr(res_attrs, "host.id"))
                .unwrap_or("")
                .trim()
                .to_string();
            let resource_hostname = extract_str_attr(res_attrs, "host.name")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&resource_agent_id)
                .to_string();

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

            // REV-H03: Strict mTLS binding check with clean static-mode / pre-enroll auto-bind
            // for valid `probe_ca_pem` client certs (strictly forbidding `xdr.probe_layer=master`!).
            let direct_registered_layer = if let Some(existing_probe) =
                fleet.get(&resource_agent_id)
            {
                if let Err(e) = fleet.verify_direct_peer_binding(peer, &resource_agent_id) {
                    state
                        .metrics
                        .otlp_batches_rejected_auth
                        .fetch_add(1, Ordering::Relaxed);
                    return Err((StatusCode::FORBIDDEN, e));
                }
                let l = existing_probe.probe_layer_enum();
                if l == pb::ProbeLayer::Unspecified {
                    pb::ProbeLayer::Host
                } else {
                    l
                }
            } else if let Some(staged) = pending_auto_binds.get(&resource_agent_id) {
                pb::ProbeLayer::try_from(staged.probe_layer).unwrap_or(pb::ProbeLayer::Host)
            } else {
                let res_layer_raw = extract_str_attr(res_attrs, "xdr.probe_layer");
                let auto_layer = parse_resource_probe_layer(res_layer_raw).inspect_err(|_| {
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
                    || cas.is_registered_submaster(&resource_agent_id);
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
                if peer.cert_fp.is_some() {
                    let consumes_new_slot = fleet
                        .validate_otlp_auto_bind(peer, &resource_agent_id, pending_new_slots_for_fp)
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
                    let service_name = extract_str_attr(res_attrs, "service.name").unwrap_or("");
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
                                extract_str_attr(res_attrs, "telemetry.sdk.language").unwrap_or(""),
                                MAX_REG_FIELD_LEN,
                            ),
                            app_name: if auto_layer == pb::ProbeLayer::Application {
                                truncate_utf8(service_name, MAX_REG_FIELD_LEN)
                            } else {
                                String::new()
                            },
                            labels: BTreeMap::new(),
                        },
                    );
                }
                auto_layer
            };

            let sender_is_submaster = cas.is_registered_submaster(&resource_agent_id);

            for sl in &rl.scope_logs {
                for rec in &sl.log_records {
                    total_records_in_req += 1;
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

                    // REV-M03: Stamp and preserve `xdr.origin_hostname` across multi-tier relays
                    // so leaf hostnames survive sub-Master northbound hops!
                    let origin_hostname = if sender_is_submaster {
                        attrs
                            .get("xdr.origin_hostname")
                            .map(String::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToString::to_string)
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
    use xdr_proto::otlp::{ResourceMeta, events_to_otlp_request};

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
}
