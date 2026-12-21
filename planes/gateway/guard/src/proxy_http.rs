//! Strict HTTP/1.1 wire proxy with anti-smuggling framing, hop-by-hop stripping,
//! `TrustedProxyExtractor` anti-XFF verification, wire-incremental bounded body inspection,
//! canonical route matching, dedicated URI traversal guard, and DSSE workload isolation.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use xdr_appsec_engine::{
    AppProtectionMode, ClientIpTrust, OCSF_CLASS_ENTRY_PATCH, RequestContext, VerdictAction,
};
use xdr_appsec_ffi::{GatewaySecurityEvent, RaspRuntime};
use xdr_proto::{ClientIpResult, IpTrust};

use crate::config::GuardConfig;
use crate::trace::{extract_request_params, generate_traceparent, parse_traceparent};
use crate::uri_guard::{canonicalize_route, inspect_http_uri_path};

const MAX_REQUEST_LINE_BYTES: usize = 8 * 1024;
const MAX_HEADER_BLOCK_BYTES: usize = 64 * 1024;
const MAX_HEADER_COUNT: usize = 128;
const MAX_CHUNK_LINE_BYTES: usize = 1024;
const MAX_TRAILER_LINES: usize = 64;
const MAX_TRAILER_BYTES: usize = 16 * 1024;
const STREAM_BUF_BYTES: usize = 16 * 1024;
const MAX_REJECT_TASKS: usize = 32;
const REJECT_WRITE_TIMEOUT: Duration = Duration::from_millis(200);

/// Runs the HTTP/1.1 wire proxy on `cfg.listen_addr` until `shutdown_rx` becomes `true`.
pub async fn run_http_proxy(
    cfg: Arc<GuardConfig>,
    runtime: Arc<RaspRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let listener = TcpListener::bind(&cfg.listen_addr)
        .await
        .map_err(|e| format!("bind HTTP listener {} failed: {e}", cfg.listen_addr))?;
    serve_http_listener(listener, cfg, runtime, shutdown_rx).await
}

/// Serves HTTP/1.1 proxy connections from an already-bound [`TcpListener`].
pub async fn serve_http_listener(
    listener: TcpListener,
    cfg: Arc<GuardConfig>,
    runtime: Arc<RaspRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let sem = Arc::new(Semaphore::new(cfg.max_conns.max(1)));
    let reject_sem = Arc::new(Semaphore::new(MAX_REJECT_TASKS));
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return Ok(());
                }
            }
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("xdr-gateway-guard(http) accept error: {e}");
                        continue;
                    }
                };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    if let Ok(rpermit) = reject_sem.clone().try_acquire_owned() {
                        tokio::spawn(async move {
                            let _rpermit = rpermit;
                            let mut s = stream;
                            let _ = write_simple_json_response(
                                &mut s,
                                503,
                                "Service Unavailable",
                                r#"{"error":"gateway connection limit reached"}"#,
                                &[],
                                true,
                                REJECT_WRITE_TIMEOUT,
                            )
                            .await;
                        });
                    } else {
                        drop(stream);
                    }
                    continue;
                };
                let cfg_c = Arc::clone(&cfg);
                let rt_c = Arc::clone(&runtime);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_http_conn(stream, peer_addr, cfg_c, rt_c).await;
                });
            }
        }
    }
}

#[derive(Debug)]
struct ParsedRequestHead {
    method: String,
    raw_target: String,
    raw_path: String,
    raw_query: String,
    http_version: String,
    headers: Vec<(String, String)>,
    framing: BodyFraming,
    connection_tokens: HashSet<String>,
    client_wants_close: bool,
    expect_continue: bool,
    xff_headers: Vec<String>,
    traceparent: Option<String>,
    content_type: Option<String>,
    request_id: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyFraming {
    None,
    ContentLength(u64),
    Chunked,
}

#[derive(Debug)]
enum BodyRemainder {
    Fixed { remaining: u64 },
    Chunked { current_chunk_left: u64 },
}

enum HeadReadResult {
    Eof,
    Parsed(Box<ParsedRequestHead>),
    Reject {
        status: u16,
        reason: &'static str,
        detail: String,
    },
}

async fn handle_http_conn(
    stream: TcpStream,
    peer_addr: SocketAddr,
    cfg: Arc<GuardConfig>,
    runtime: Arc<RaspRuntime>,
) -> Result<(), String> {
    let _ = stream.set_nodelay(true);
    let (read_half, mut writer) = stream.into_split();
    let mut reader = BufReader::with_capacity(STREAM_BUF_BYTES, read_half);
    let io_timeout = cfg.io_timeout;
    let peer_ip = peer_addr.ip();

    loop {
        let head = match read_request_head(&mut reader, io_timeout).await {
            Ok(HeadReadResult::Eof) => return Ok(()),
            Ok(HeadReadResult::Reject {
                status,
                reason,
                detail,
            }) => {
                let body = serde_json::json!({ "error": detail }).to_string();
                let _ = write_simple_json_response(
                    &mut writer,
                    status,
                    reason,
                    &body,
                    &[],
                    true,
                    io_timeout,
                )
                .await;
                return Ok(());
            }
            Ok(HeadReadResult::Parsed(head)) => head,
            Err(_) => return Ok(()),
        };

        let xff_refs: Vec<&str> = head.xff_headers.iter().map(String::as_str).collect();
        let ip_res = cfg
            .trusted_proxies
            .extract_client_ip_headers(peer_ip, &xff_refs);
        if ip_res.trust == IpTrust::UntrustedClaim && cfg.trusted_proxies.is_empty() {
            runtime.set_degraded_reason("untrusted_xff_proxy_unconfigured");
        }

        let (traceparent_hdr, trace_id, span_id, generated_traceparent) =
            match head.traceparent.as_deref().and_then(parse_traceparent) {
                Some((tid, sid)) => (
                    head.traceparent.clone().unwrap_or_default(),
                    tid,
                    sid,
                    false,
                ),
                None => {
                    let (hdr, tid, sid) = generate_traceparent();
                    (hdr, tid, sid, true)
                }
            };

        let canonical_route = canonicalize_route(&head.raw_path);
        let request_id = head
            .request_id
            .clone()
            .unwrap_or_else(|| format!("gw-http-{}", uuid::Uuid::new_v4()));

        // DSSE-only workload circuit isolation gate (NEVER trusts plaintext enroll fields).
        if runtime.is_workload_isolated() {
            record_http_gateway_event(
                &runtime,
                "workload_isolation",
                "workload.circuit_isolated",
                "circuit_isolated",
                4,
                "workload entrance isolated by DSSE control plane",
                &head.method,
                &head.raw_path,
                &canonical_route,
                &ip_res,
                &trace_id,
                &span_id,
                &request_id,
                None,
            );
            let body = serde_json::json!({
                "error": "service temporarily isolated by XDR security control plane",
                "action": "circuit_isolated",
                "rule_id": "workload.circuit_isolated",
                "ioa_id": "IOA-APP-ISOLATE-001",
            })
            .to_string();
            let extra_hdrs = [
                ("X-Trace-Id", trace_id.as_str()),
                ("X-XDR-RASP-Action", "circuit_isolated"),
                ("X-XDR-RASP-Rule", "workload.circuit_isolated"),
            ];
            let _ = write_simple_json_response(
                &mut writer,
                503,
                "Service Unavailable",
                &body,
                &extra_hdrs,
                true,
                io_timeout,
            )
            .await;
            return Ok(());
        }

        // Capture a single engine snapshot for the entire request so pre-body client IP
        // checks, mode gates, and post-body virtual patches evaluate the exact same policy.
        let engine = runtime.engine_snapshot();
        let mode = engine.policy().mode;

        // Pre-body trusted client IP blocklist gate: runs before `100 Continue`,
        // oversize `Content-Length` rejection (`413`), and body buffering.
        let mapped_trust = map_ip_trust(ip_res.trust);
        let pre_ctx = RequestContext {
            request_id: request_id.clone(),
            trace_id: trace_id.clone(),
            span_id: span_id.clone(),
            client_ip: ip_res.client_ip.to_string(),
            peer_ip: peer_ip.to_string(),
            client_ip_trust: mapped_trust,
            method: head.method.clone(),
            path: head.raw_path.clone(),
            route: canonical_route.clone(),
            query: head.raw_query.clone(),
            user_id: String::new(),
            headers: Vec::new(),
            param_values: Vec::new(),
        };
        let ip_verdict = engine.check_client_ip(&pre_ctx);
        match ip_verdict.action {
            VerdictAction::BlockRequest | VerdictAction::CircuitIsolated => {
                let status = if ip_verdict.http_status == 0 {
                    403
                } else {
                    ip_verdict.http_status
                };
                let sink_category = if ip_verdict.action == VerdictAction::CircuitIsolated {
                    "workload_isolation"
                } else if !ip_verdict.category.is_empty() {
                    ip_verdict.category.as_str()
                } else {
                    "client_ip_blocklist"
                };
                record_http_gateway_event(
                    &runtime,
                    sink_category,
                    &ip_verdict.rule_id,
                    ip_verdict.enforcement_action,
                    4,
                    &ip_verdict.detail,
                    &head.method,
                    &head.raw_path,
                    &canonical_route,
                    &ip_res,
                    &trace_id,
                    &span_id,
                    &request_id,
                    Some((&ip_verdict.ioa_id, &ip_verdict.evidence)),
                );
                let body = serde_json::json!({
                    "error": "request blocked by XDR client IP policy",
                    "action": ip_verdict.enforcement_action,
                    "rule_id": ip_verdict.rule_id,
                    "ioa_id": ip_verdict.ioa_id,
                })
                .to_string();
                let extra_hdrs = [
                    ("X-Trace-Id", trace_id.as_str()),
                    ("X-XDR-RASP-Action", ip_verdict.enforcement_action),
                    ("X-XDR-RASP-Rule", ip_verdict.rule_id.as_str()),
                    ("X-XDR-RASP-IOA", ip_verdict.ioa_id.as_str()),
                ];
                let _ = write_simple_json_response(
                    &mut writer,
                    status,
                    status_reason(status),
                    &body,
                    &extra_hdrs,
                    true,
                    io_timeout,
                )
                .await;
                lingering_close_stream(&mut reader, &mut writer).await;
                return Ok(());
            }
            VerdictAction::AuditWouldBlock => {
                let sink_category = if !ip_verdict.category.is_empty() {
                    ip_verdict.category.as_str()
                } else {
                    "client_ip_blocklist"
                };
                record_http_gateway_event(
                    &runtime,
                    sink_category,
                    &ip_verdict.rule_id,
                    ip_verdict.enforcement_action,
                    3,
                    &ip_verdict.detail,
                    &head.method,
                    &head.raw_path,
                    &canonical_route,
                    &ip_res,
                    &trace_id,
                    &span_id,
                    &request_id,
                    Some((&ip_verdict.ioa_id, &ip_verdict.evidence)),
                );
            }
            VerdictAction::FailOpenBudget => {
                runtime.record_budget_exceeded();
            }
            VerdictAction::Allow => {}
        }

        let max_body = cfg.max_inspect_body_bytes;

        // Pre-check oversize Content-Length before sending `100 Continue` in block modes.
        if let BodyFraming::ContentLength(cl) = head.framing
            && cl > max_body as u64
            && mode != AppProtectionMode::ObserveOnly
        {
            record_http_gateway_event(
                &runtime,
                "protocol_guard",
                "gateway.http.body_too_large",
                "block_request",
                3,
                &format!("HTTP request body length {cl} exceeds max_inspect_body_bytes {max_body}"),
                &head.method,
                &head.raw_path,
                &canonical_route,
                &ip_res,
                &trace_id,
                &span_id,
                &request_id,
                None,
            );
            let body = serde_json::json!({
                "error": "request payload exceeds gateway inspection limit",
                "action": "block_request",
                "rule_id": "gateway.http.body_too_large",
            })
            .to_string();
            let extra_hdrs = [
                ("X-Trace-Id", trace_id.as_str()),
                ("X-XDR-RASP-Action", "block_request"),
                ("X-XDR-RASP-Rule", "gateway.http.body_too_large"),
            ];
            let _ = write_simple_json_response(
                &mut writer,
                413,
                "Payload Too Large",
                &body,
                &extra_hdrs,
                true,
                io_timeout,
            )
            .await;
            return Ok(());
        }

        if head.expect_continue {
            if tokio::time::timeout(
                io_timeout,
                writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n"),
            )
            .await
            .is_err()
            {
                return Ok(());
            }
            let _ = tokio::time::timeout(io_timeout, writer.flush()).await;
        }

        // Wire-incremental body buffering (both Content-Length and chunked).
        let (body_buf, remainder) = match read_request_body_bounded(
            &mut reader,
            head.framing,
            max_body,
            mode,
            io_timeout,
        )
        .await
        {
            Ok(BodyReadOutcome::Complete(buf)) => (buf, None),
            Ok(BodyReadOutcome::ObserveStream { prefix, remainder }) => (prefix, Some(remainder)),
            Ok(BodyReadOutcome::PayloadTooLarge { observed_bytes }) => {
                record_http_gateway_event(
                    &runtime,
                    "protocol_guard",
                    "gateway.http.body_too_large",
                    "block_request",
                    3,
                    &format!(
                        "HTTP chunked body ({observed_bytes} bytes) exceeds max_inspect_body_bytes {max_body}"
                    ),
                    &head.method,
                    &head.raw_path,
                    &canonical_route,
                    &ip_res,
                    &trace_id,
                    &span_id,
                    &request_id,
                    None,
                );
                let body = serde_json::json!({
                    "error": "request payload exceeds gateway inspection limit",
                    "action": "block_request",
                    "rule_id": "gateway.http.body_too_large",
                })
                .to_string();
                let extra_hdrs = [
                    ("X-Trace-Id", trace_id.as_str()),
                    ("X-XDR-RASP-Action", "block_request"),
                    ("X-XDR-RASP-Rule", "gateway.http.body_too_large"),
                ];
                let _ = write_simple_json_response(
                    &mut writer,
                    413,
                    "Payload Too Large",
                    &body,
                    &extra_hdrs,
                    true,
                    io_timeout,
                )
                .await;
                return Ok(());
            }
            Ok(BodyReadOutcome::BadRequest(msg)) => {
                let body = serde_json::json!({ "error": msg }).to_string();
                let _ = write_simple_json_response(
                    &mut writer,
                    400,
                    "Bad Request",
                    &body,
                    &[("X-Trace-Id", trace_id.as_str())],
                    true,
                    io_timeout,
                )
                .await;
                return Ok(());
            }
            Err(_) => return Ok(()),
        };

        if remainder.is_some() {
            record_http_gateway_event(
                &runtime,
                "protocol_guard",
                "gateway.http.body_too_large",
                "would_block",
                2,
                &format!(
                    "HTTP request body exceeds max_inspect_body_bytes {max_body}; auditing prefix and streaming in observe_only mode"
                ),
                &head.method,
                &head.raw_path,
                &canonical_route,
                &ip_res,
                &trace_id,
                &span_id,
                &request_id,
                None,
            );
        }

        // Dedicated HTTP URI path guard (never calls OS FileAccess lexer).
        if let Some(finding) = inspect_http_uri_path(&head.raw_path) {
            if mode != AppProtectionMode::ObserveOnly {
                record_http_gateway_event(
                    &runtime,
                    "uri_path",
                    finding.rule_id,
                    "block_request",
                    4,
                    &finding.detail,
                    &head.method,
                    &head.raw_path,
                    &canonical_route,
                    &ip_res,
                    &trace_id,
                    &span_id,
                    &request_id,
                    Some((finding.ioa_id, &finding.evidence)),
                );
                let body = serde_json::json!({
                    "error": "request blocked by XDR gateway URI guard",
                    "action": "block_request",
                    "rule_id": finding.rule_id,
                    "ioa_id": finding.ioa_id,
                })
                .to_string();
                let extra_hdrs = [
                    ("X-Trace-Id", trace_id.as_str()),
                    ("X-XDR-RASP-Action", "block_request"),
                    ("X-XDR-RASP-Rule", finding.rule_id),
                    ("X-XDR-RASP-IOA", finding.ioa_id),
                ];
                let _ = write_simple_json_response(
                    &mut writer,
                    403,
                    "Forbidden",
                    &body,
                    &extra_hdrs,
                    true,
                    io_timeout,
                )
                .await;
                return Ok(());
            }
            record_http_gateway_event(
                &runtime,
                "uri_path",
                finding.rule_id,
                "would_block",
                3,
                &finding.detail,
                &head.method,
                &head.raw_path,
                &canonical_route,
                &ip_res,
                &trace_id,
                &span_id,
                &request_id,
                Some((finding.ioa_id, &finding.evidence)),
            );
        }

        // Honest entry virtual-patch evaluation (ZERO fake SQL/Shell synthesis).
        let param_report =
            extract_request_params(&head.raw_query, head.content_type.as_deref(), &body_buf);
        let malformed_json = param_report.malformed_json && remainder.is_none();
        if malformed_json || param_report.has_limit_exceeded() {
            let (status, reason, rule_id, detail) = if malformed_json {
                (
                    400u16,
                    "Bad Request",
                    "gateway.http.malformed_json",
                    "malformed JSON request body for application/json Content-Type",
                )
            } else {
                (
                    413u16,
                    "Payload Too Large",
                    "gateway.http.param_limit_exceeded",
                    "HTTP request parameters or JSON/multipart structure exceeded gateway inspection limits",
                )
            };
            if mode != AppProtectionMode::ObserveOnly {
                record_http_gateway_event(
                    &runtime,
                    "protocol_guard",
                    rule_id,
                    "block_request",
                    3,
                    detail,
                    &head.method,
                    &head.raw_path,
                    &canonical_route,
                    &ip_res,
                    &trace_id,
                    &span_id,
                    &request_id,
                    None,
                );
                let body = serde_json::json!({
                    "error": detail,
                    "action": "block_request",
                    "rule_id": rule_id,
                })
                .to_string();
                let extra_hdrs = [
                    ("X-Trace-Id", trace_id.as_str()),
                    ("X-XDR-RASP-Action", "block_request"),
                    ("X-XDR-RASP-Rule", rule_id),
                ];
                let _ = write_simple_json_response(
                    &mut writer,
                    status,
                    reason,
                    &body,
                    &extra_hdrs,
                    true,
                    io_timeout,
                )
                .await;
                return Ok(());
            }
            record_http_gateway_event(
                &runtime,
                "protocol_guard",
                rule_id,
                "would_block",
                2,
                detail,
                &head.method,
                &head.raw_path,
                &canonical_route,
                &ip_res,
                &trace_id,
                &span_id,
                &request_id,
                None,
            );
        }

        let req_ctx = RequestContext {
            request_id: request_id.clone(),
            trace_id: trace_id.clone(),
            span_id: span_id.clone(),
            client_ip: ip_res.client_ip.to_string(),
            peer_ip: peer_ip.to_string(),
            client_ip_trust: mapped_trust,
            method: head.method.clone(),
            path: head.raw_path.clone(),
            route: canonical_route.clone(),
            query: head.raw_query.clone(),
            user_id: String::new(),
            headers: head.headers.clone(),
            param_values: param_report.params,
        };

        let verdict = engine.check_entry_patches(&req_ctx);
        match verdict.action {
            VerdictAction::FailOpenBudget => {
                runtime.record_budget_exceeded();
                if engine.policy().mode != AppProtectionMode::ObserveOnly {
                    record_http_gateway_event(
                        &runtime,
                        "protocol_guard",
                        "gateway.http.budget_exceeded",
                        "block_request",
                        4,
                        &verdict.detail,
                        &head.method,
                        &head.raw_path,
                        &canonical_route,
                        &ip_res,
                        &trace_id,
                        &span_id,
                        &request_id,
                        Some((&verdict.ioa_id, &verdict.evidence)),
                    );
                    let body = serde_json::json!({
                        "error": "request evaluation exceeded gateway fuel budget",
                        "action": "block_request",
                        "rule_id": "gateway.http.budget_exceeded",
                        "ioa_id": verdict.ioa_id,
                    })
                    .to_string();
                    let extra_hdrs = [
                        ("X-Trace-Id", trace_id.as_str()),
                        ("X-XDR-RASP-Action", "block_request"),
                        ("X-XDR-RASP-Rule", "gateway.http.budget_exceeded"),
                        ("X-XDR-RASP-IOA", verdict.ioa_id.as_str()),
                    ];
                    let _ = write_simple_json_response(
                        &mut writer,
                        413,
                        "Payload Too Large",
                        &body,
                        &extra_hdrs,
                        true,
                        io_timeout,
                    )
                    .await;
                    return Ok(());
                }
                record_http_gateway_event(
                    &runtime,
                    "protocol_guard",
                    "gateway.http.budget_exceeded",
                    "would_block",
                    3,
                    &verdict.detail,
                    &head.method,
                    &head.raw_path,
                    &canonical_route,
                    &ip_res,
                    &trace_id,
                    &span_id,
                    &request_id,
                    Some((&verdict.ioa_id, &verdict.evidence)),
                );
            }
            VerdictAction::BlockRequest | VerdictAction::CircuitIsolated => {
                let status = if verdict.http_status == 0 {
                    403
                } else {
                    verdict.http_status
                };
                let sink_category = if verdict.action == VerdictAction::CircuitIsolated {
                    "workload_isolation"
                } else if !verdict.category.is_empty() {
                    verdict.category.as_str()
                } else {
                    "virtual_patch"
                };
                let error_msg = if sink_category == "client_ip_blocklist" {
                    "request blocked by XDR client IP policy"
                } else {
                    "request blocked by XDR gateway virtual patch"
                };
                record_http_gateway_event(
                    &runtime,
                    sink_category,
                    &verdict.rule_id,
                    verdict.enforcement_action,
                    4,
                    &verdict.detail,
                    &head.method,
                    &head.raw_path,
                    &canonical_route,
                    &ip_res,
                    &trace_id,
                    &span_id,
                    &request_id,
                    Some((&verdict.ioa_id, &verdict.evidence)),
                );
                let body = serde_json::json!({
                    "error": error_msg,
                    "action": verdict.enforcement_action,
                    "rule_id": verdict.rule_id,
                    "ioa_id": verdict.ioa_id,
                })
                .to_string();
                let extra_hdrs = [
                    ("X-Trace-Id", trace_id.as_str()),
                    ("X-XDR-RASP-Action", verdict.enforcement_action),
                    ("X-XDR-RASP-Rule", verdict.rule_id.as_str()),
                    ("X-XDR-RASP-IOA", verdict.ioa_id.as_str()),
                ];
                let _ = write_simple_json_response(
                    &mut writer,
                    status,
                    status_reason(status),
                    &body,
                    &extra_hdrs,
                    true,
                    io_timeout,
                )
                .await;
                lingering_close_stream(&mut reader, &mut writer).await;
                return Ok(());
            }
            VerdictAction::AuditWouldBlock => {
                let sink_category = if !verdict.category.is_empty() {
                    verdict.category.as_str()
                } else {
                    "virtual_patch"
                };
                record_http_gateway_event(
                    &runtime,
                    sink_category,
                    &verdict.rule_id,
                    verdict.enforcement_action,
                    3,
                    &verdict.detail,
                    &head.method,
                    &head.raw_path,
                    &canonical_route,
                    &ip_res,
                    &trace_id,
                    &span_id,
                    &request_id,
                    Some((&verdict.ioa_id, &verdict.evidence)),
                );
            }
            VerdictAction::Allow => {}
        }

        // Forward to upstream with hop-by-hop headers stripped.
        let keep_alive = forward_to_upstream(
            &cfg.upstream_addr,
            &head,
            &traceparent_hdr,
            &trace_id,
            generated_traceparent,
            &body_buf,
            remainder,
            &mut reader,
            &mut writer,
            io_timeout,
        )
        .await?;

        if !keep_alive || head.client_wants_close {
            return Ok(());
        }
    }
}

fn map_ip_trust(trust: IpTrust) -> ClientIpTrust {
    match trust {
        IpTrust::DirectSocket => ClientIpTrust::DirectSocket,
        IpTrust::TrustedProxy => ClientIpTrust::TrustedProxy,
        IpTrust::UntrustedClaim => ClientIpTrust::Untrusted,
    }
}

async fn lingering_close_stream<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
) {
    const MAX_DRAIN_BYTES: usize = 64 * 1024;
    const DRAIN_TIMEOUT: Duration = Duration::from_millis(50);

    let _ = tokio::time::timeout(DRAIN_TIMEOUT, writer.shutdown()).await;
    let deadline = tokio::time::Instant::now() + DRAIN_TIMEOUT;
    let mut scratch = [0u8; 4096];
    let mut drained = 0usize;
    while drained < MAX_DRAIN_BYTES {
        let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            break;
        };
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, reader.read(&mut scratch)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => drained = drained.saturating_add(n),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_http_gateway_event(
    runtime: &RaspRuntime,
    sink_category: &str,
    rule_id: &str,
    action: &str,
    severity_id: u8,
    message: &str,
    method: &str,
    raw_path: &str,
    route: &str,
    ip_res: &ClientIpResult,
    trace_id: &str,
    span_id: &str,
    request_id: &str,
    ioa_and_evidence: Option<(&str, &str)>,
) {
    let client_addr = ip_res.client_ip.to_string();
    let stripped_path = raw_path.split(['?', '#']).next().unwrap_or("").trim();
    let url_path = if !stripped_path.is_empty() {
        stripped_path
    } else {
        route.split(['?', '#']).next().unwrap_or("").trim()
    };
    let dedup_key = if sink_category == "client_ip_blocklist" {
        client_addr.clone()
    } else {
        format!("{method}:{route}")
    };
    let mut extra_attrs = vec![
        ("sink_category".to_string(), sink_category.to_string()),
        ("http.method".to_string(), method.to_string()),
        ("http.path".to_string(), raw_path.to_string()),
        ("http.route".to_string(), route.to_string()),
        ("client_ip".to_string(), client_addr.clone()),
        ("client.address".to_string(), client_addr),
        ("trace_id".to_string(), trace_id.to_string()),
        ("span_id".to_string(), span_id.to_string()),
        ("request_id".to_string(), request_id.to_string()),
        (
            "xdr.ext.ip_trust".to_string(),
            ip_res.trust.as_str().to_string(),
        ),
    ];
    let trimmed_method = method.trim();
    if !trimmed_method.is_empty()
        && !trimmed_method.eq_ignore_ascii_case("MYSQL")
        && !trimmed_method.eq_ignore_ascii_case("FASTCGI")
    {
        extra_attrs.push((
            "http.request.method".to_string(),
            trimmed_method.to_string(),
        ));
    }
    if !url_path.is_empty() {
        extra_attrs.push(("url.path".to_string(), url_path.to_string()));
    }
    if let Some(claim) = ip_res.untrusted_xff_claim.as_deref()
        && !claim.is_empty()
    {
        extra_attrs.push(("xdr.ext.untrusted_xff_claim".to_string(), claim.to_string()));
    }
    if let Some((ioa_id, evidence)) = ioa_and_evidence {
        if !ioa_id.is_empty() {
            extra_attrs.push(("ioa_id".to_string(), ioa_id.to_string()));
        }
        if !evidence.is_empty() {
            extra_attrs.push(("evidence".to_string(), evidence.to_string()));
        }
    }
    runtime.record_gateway_event(GatewaySecurityEvent {
        class_uid: OCSF_CLASS_ENTRY_PATCH,
        severity_id,
        activity_name: "gateway_http".to_string(),
        rule_id: rule_id.to_string(),
        action: action.to_string(),
        message: message.to_string(),
        dedup_key,
        extra_attrs,
    });
}

async fn read_request_head<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    io_timeout: Duration,
) -> Result<HeadReadResult, String> {
    let line = match read_crlf_line_bounded(reader, MAX_REQUEST_LINE_BYTES, io_timeout).await? {
        LineRead::Eof => return Ok(HeadReadResult::Eof),
        LineRead::TooLong => {
            return Ok(HeadReadResult::Reject {
                status: 414,
                reason: "URI Too Long",
                detail: "HTTP request line exceeds maximum length".to_string(),
            });
        }
        LineRead::Line(s) => s,
    };

    let mut parts = line.split(' ');
    let Some(method) = parts.next() else {
        return Ok(HeadReadResult::Reject {
            status: 400,
            reason: "Bad Request",
            detail: "missing HTTP method".to_string(),
        });
    };
    let Some(raw_target) = parts.next() else {
        return Ok(HeadReadResult::Reject {
            status: 400,
            reason: "Bad Request",
            detail: "missing HTTP request target".to_string(),
        });
    };
    let Some(version) = parts.next() else {
        return Ok(HeadReadResult::Reject {
            status: 400,
            reason: "Bad Request",
            detail: "missing HTTP version".to_string(),
        });
    };
    if parts.next().is_some()
        || method.is_empty()
        || !is_valid_http_token(method)
        || raw_target.is_empty()
        || raw_target.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Ok(HeadReadResult::Reject {
            status: 400,
            reason: "Bad Request",
            detail: "malformed HTTP request line".to_string(),
        });
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Ok(HeadReadResult::Reject {
            status: 505,
            reason: "HTTP Version Not Supported",
            detail: format!("unsupported HTTP version {version:?}"),
        });
    }
    if method.eq_ignore_ascii_case("CONNECT") {
        return Ok(HeadReadResult::Reject {
            status: 403,
            reason: "Forbidden",
            detail: "HTTP CONNECT tunneling is forbidden by gateway policy".to_string(),
        });
    }

    let (normalized_target, raw_path, raw_query) = match parse_request_target(method, raw_target) {
        Ok(v) => v,
        Err(msg) => {
            return Ok(HeadReadResult::Reject {
                status: 400,
                reason: "Bad Request",
                detail: msg,
            });
        }
    };

    let mut headers = Vec::new();
    let mut header_bytes = 0usize;
    let mut host_count = 0usize;
    let mut content_lengths: Vec<u64> = Vec::new();
    let mut transfer_encodings: Vec<String> = Vec::new();
    let mut upgrade_present = false;
    let mut connection_tokens: HashSet<String> = HashSet::new();
    let mut xff_headers: Vec<String> = Vec::new();
    let mut traceparent: Option<String> = None;
    let mut content_type: Option<String> = None;
    let mut request_id: Option<String> = None;
    let mut expect_continue = false;

    loop {
        let hline = match read_crlf_line_bounded(
            reader,
            MAX_HEADER_BLOCK_BYTES.saturating_sub(header_bytes),
            io_timeout,
        )
        .await?
        {
            LineRead::Eof => {
                return Ok(HeadReadResult::Reject {
                    status: 400,
                    reason: "Bad Request",
                    detail: "unexpected EOF while reading HTTP headers".to_string(),
                });
            }
            LineRead::TooLong => {
                return Ok(HeadReadResult::Reject {
                    status: 431,
                    reason: "Request Header Fields Too Large",
                    detail: "HTTP header block exceeds maximum size".to_string(),
                });
            }
            LineRead::Line(s) => s,
        };
        if hline.is_empty() {
            break;
        }
        header_bytes = header_bytes.saturating_add(hline.len() + 2);
        if header_bytes > MAX_HEADER_BLOCK_BYTES || headers.len() >= MAX_HEADER_COUNT {
            return Ok(HeadReadResult::Reject {
                status: 431,
                reason: "Request Header Fields Too Large",
                detail: "HTTP headers exceed gateway count or size limit".to_string(),
            });
        }
        if hline.starts_with([' ', '\t']) {
            return Ok(HeadReadResult::Reject {
                status: 400,
                reason: "Bad Request",
                detail: "obsolete HTTP header folding is rejected".to_string(),
            });
        }
        let Some((name_raw, val_raw)) = hline.split_once(':') else {
            return Ok(HeadReadResult::Reject {
                status: 400,
                reason: "Bad Request",
                detail: "malformed HTTP header without colon".to_string(),
            });
        };
        if name_raw.is_empty() || !is_valid_http_token(name_raw) {
            return Ok(HeadReadResult::Reject {
                status: 400,
                reason: "Bad Request",
                detail: "invalid HTTP header name".to_string(),
            });
        }
        let val = val_raw.trim();
        if val.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
            return Ok(HeadReadResult::Reject {
                status: 400,
                reason: "Bad Request",
                detail: "control characters forbidden in HTTP header value".to_string(),
            });
        }

        let name_lower = name_raw.to_ascii_lowercase();
        match name_lower.as_str() {
            "host" => host_count += 1,
            "content-length" => {
                for item in val.split(',') {
                    let s = item.trim();
                    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                        return Ok(HeadReadResult::Reject {
                            status: 400,
                            reason: "Bad Request",
                            detail: "invalid Content-Length header".to_string(),
                        });
                    }
                    let Ok(parsed) = s.parse::<u64>() else {
                        return Ok(HeadReadResult::Reject {
                            status: 400,
                            reason: "Bad Request",
                            detail: "Content-Length integer overflow".to_string(),
                        });
                    };
                    content_lengths.push(parsed);
                }
            }
            "transfer-encoding" => {
                for item in val.split(',') {
                    transfer_encodings.push(item.trim().to_ascii_lowercase());
                }
            }
            "upgrade" => {
                upgrade_present = true;
            }
            "connection" => {
                for item in val.split(',') {
                    let tok = item.trim().to_ascii_lowercase();
                    if !tok.is_empty() {
                        if tok == "upgrade" {
                            upgrade_present = true;
                        }
                        connection_tokens.insert(tok);
                    }
                }
            }
            "x-forwarded-for" => {
                xff_headers.push(val.to_string());
            }
            "traceparent" => {
                if traceparent.is_none() {
                    traceparent = Some(val.to_string());
                }
            }
            "content-type" => {
                if content_type.is_some() {
                    return Ok(HeadReadResult::Reject {
                        status: 400,
                        reason: "Bad Request",
                        detail: "duplicate Content-Type headers are rejected".to_string(),
                    });
                }
                content_type = Some(val.to_string());
            }
            "x-request-id" => {
                if request_id.is_none() {
                    request_id = Some(val.to_string());
                }
            }
            "expect" if val.eq_ignore_ascii_case("100-continue") => {
                expect_continue = true;
            }
            _ => {}
        }

        headers.push((name_raw.to_string(), val.to_string()));
    }

    if version == "HTTP/1.1" && host_count != 1 {
        return Ok(HeadReadResult::Reject {
            status: 400,
            reason: "Bad Request",
            detail: "HTTP/1.1 request must contain exactly one Host header".to_string(),
        });
    }
    if upgrade_present {
        return Ok(HeadReadResult::Reject {
            status: 403,
            reason: "Forbidden",
            detail: "HTTP Upgrade / h2c / WebSocket tunneling is rejected by gateway".to_string(),
        });
    }
    if !transfer_encodings.is_empty() && version == "HTTP/1.0" {
        return Ok(HeadReadResult::Reject {
            status: 400,
            reason: "Bad Request",
            detail: "Transfer-Encoding is not allowed in HTTP/1.0 requests".to_string(),
        });
    }
    if !transfer_encodings.is_empty() && !content_lengths.is_empty() {
        return Ok(HeadReadResult::Reject {
            status: 400,
            reason: "Bad Request",
            detail: "ambiguous request containing both Transfer-Encoding and Content-Length"
                .to_string(),
        });
    }
    if content_lengths.len() > 1 {
        let first = content_lengths[0];
        if content_lengths.iter().any(|&v| v != first) {
            return Ok(HeadReadResult::Reject {
                status: 400,
                reason: "Bad Request",
                detail: "conflicting multiple Content-Length headers".to_string(),
            });
        }
    }

    let framing = if !transfer_encodings.is_empty() {
        if transfer_encodings.len() == 1 && transfer_encodings[0] == "chunked" {
            BodyFraming::Chunked
        } else if transfer_encodings.iter().all(|t| t == "chunked") {
            return Ok(HeadReadResult::Reject {
                status: 400,
                reason: "Bad Request",
                detail: "duplicate chunked Transfer-Encoding is rejected".to_string(),
            });
        } else {
            return Ok(HeadReadResult::Reject {
                status: 501,
                reason: "Not Implemented",
                detail: format!("unsupported Transfer-Encoding: {:?}", transfer_encodings),
            });
        }
    } else if let Some(&cl) = content_lengths.first() {
        BodyFraming::ContentLength(cl)
    } else {
        BodyFraming::None
    };

    let client_wants_close = if version == "HTTP/1.0" {
        !connection_tokens.contains("keep-alive")
    } else {
        connection_tokens.contains("close")
    };

    Ok(HeadReadResult::Parsed(Box::new(ParsedRequestHead {
        method: method.to_string(),
        raw_target: normalized_target,
        raw_path,
        raw_query,
        http_version: version.to_string(),
        headers,
        framing,
        connection_tokens,
        client_wants_close,
        expect_continue,
        xff_headers,
        traceparent,
        content_type,
        request_id,
    })))
}

fn parse_request_target(
    method: &str,
    raw_target: &str,
) -> Result<(String, String, String), String> {
    if raw_target.contains('#') {
        return Err("HTTP request target must not contain '#' fragment".to_string());
    }
    if raw_target == "*" {
        if method.eq_ignore_ascii_case("OPTIONS") {
            return Ok(("*".to_string(), "*".to_string(), String::new()));
        }
        return Err("asterisk-form request target is only valid for OPTIONS".to_string());
    }
    let owned_origin: String;
    let origin_form = if raw_target.starts_with('/') {
        raw_target
    } else if let Some(rest) = raw_target.strip_prefix("http://") {
        match rest.find(['/', '?']) {
            Some(idx) if rest.as_bytes()[idx] == b'/' => &rest[idx..],
            Some(idx) => {
                owned_origin = format!("/{}", &rest[idx..]);
                &owned_origin
            }
            None => "/",
        }
    } else {
        return Err(format!("unsupported request target {raw_target:?}"));
    };

    let (path, query) = match origin_form.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (origin_form.to_string(), String::new()),
    };
    Ok((origin_form.to_string(), path, query))
}

enum BodyReadOutcome {
    Complete(Vec<u8>),
    ObserveStream {
        prefix: Vec<u8>,
        remainder: BodyRemainder,
    },
    PayloadTooLarge {
        observed_bytes: u64,
    },
    BadRequest(String),
}

async fn read_request_body_bounded<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    framing: BodyFraming,
    max_body: usize,
    mode: AppProtectionMode,
    io_timeout: Duration,
) -> Result<BodyReadOutcome, String> {
    match framing {
        BodyFraming::None => Ok(BodyReadOutcome::Complete(Vec::new())),
        BodyFraming::ContentLength(0) => Ok(BodyReadOutcome::Complete(Vec::new())),
        BodyFraming::ContentLength(cl) => {
            if cl <= max_body as u64 {
                let mut buf = vec![0u8; cl as usize];
                read_exact_timeout(reader, &mut buf, io_timeout).await?;
                Ok(BodyReadOutcome::Complete(buf))
            } else if mode == AppProtectionMode::ObserveOnly {
                let mut prefix = vec![0u8; max_body];
                read_exact_timeout(reader, &mut prefix, io_timeout).await?;
                Ok(BodyReadOutcome::ObserveStream {
                    prefix,
                    remainder: BodyRemainder::Fixed {
                        remaining: cl - max_body as u64,
                    },
                })
            } else {
                Ok(BodyReadOutcome::PayloadTooLarge { observed_bytes: cl })
            }
        }
        BodyFraming::Chunked => {
            let mut body_buf = Vec::new();
            let mut total: u64 = 0;

            loop {
                let size_line =
                    match read_crlf_line_bounded(reader, MAX_CHUNK_LINE_BYTES, io_timeout).await? {
                        LineRead::Line(s) => s,
                        LineRead::TooLong => {
                            return Ok(BodyReadOutcome::BadRequest(
                                "chunk size line exceeds limit".to_string(),
                            ));
                        }
                        LineRead::Eof => {
                            return Ok(BodyReadOutcome::BadRequest(
                                "unexpected EOF in chunked body".to_string(),
                            ));
                        }
                    };
                let hex_part = size_line.split(';').next().unwrap_or("").trim();
                if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Ok(BodyReadOutcome::BadRequest(
                        "invalid chunk size hex".to_string(),
                    ));
                }
                let Ok(chunk_size) = u64::from_str_radix(hex_part, 16) else {
                    return Ok(BodyReadOutcome::BadRequest(
                        "chunk size overflow".to_string(),
                    ));
                };
                if chunk_size == 0 {
                    if !drain_chunk_trailers(reader, io_timeout).await? {
                        return Ok(BodyReadOutcome::BadRequest(
                            "malformed or oversized chunk trailers".to_string(),
                        ));
                    }
                    return Ok(BodyReadOutcome::Complete(body_buf));
                }

                let next_total = total.saturating_add(chunk_size);
                if next_total > max_body as u64 {
                    if mode != AppProtectionMode::ObserveOnly {
                        return Ok(BodyReadOutcome::PayloadTooLarge {
                            observed_bytes: next_total,
                        });
                    }
                    let room = max_body.saturating_sub(body_buf.len());
                    if room > 0 {
                        let start = body_buf.len();
                        body_buf.resize(start + room, 0);
                        read_exact_timeout(reader, &mut body_buf[start..], io_timeout).await?;
                    }
                    let chunk_left = chunk_size - room as u64;
                    return Ok(BodyReadOutcome::ObserveStream {
                        prefix: body_buf,
                        remainder: BodyRemainder::Chunked {
                            current_chunk_left: chunk_left,
                        },
                    });
                }

                let start = body_buf.len();
                body_buf.resize(start + chunk_size as usize, 0);
                read_exact_timeout(reader, &mut body_buf[start..], io_timeout).await?;
                if !consume_crlf(reader, io_timeout).await? {
                    return Ok(BodyReadOutcome::BadRequest(
                        "missing CRLF after chunk payload".to_string(),
                    ));
                }
                total = next_total;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_to_upstream<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    upstream_addr: &str,
    head: &ParsedRequestHead,
    traceparent_hdr: &str,
    trace_id: &str,
    generated_traceparent: bool,
    body_buf: &[u8],
    remainder: Option<BodyRemainder>,
    client_reader: &mut BufReader<R>,
    client_writer: &mut W,
    io_timeout: Duration,
) -> Result<bool, String> {
    let upstream = match tokio::time::timeout(io_timeout, TcpStream::connect(upstream_addr)).await {
        Ok(Ok(s)) => s,
        _ => {
            let _ = write_simple_json_response(
                client_writer,
                502,
                "Bad Gateway",
                r#"{"error":"upstream unreachable"}"#,
                &[("X-Trace-Id", trace_id)],
                true,
                io_timeout,
            )
            .await;
            return Ok(false);
        }
    };
    let _ = upstream.set_nodelay(true);
    let (up_read, mut up_write) = upstream.into_split();
    let mut up_reader = BufReader::with_capacity(STREAM_BUF_BYTES, up_read);

    // Serialize sanitized upstream request head (RFC 9110 hop-by-hop headers stripped).
    let mut req_head = Vec::with_capacity(1024);
    req_head.extend_from_slice(head.method.as_bytes());
    req_head.push(b' ');
    req_head.extend_from_slice(head.raw_target.as_bytes());
    req_head.extend_from_slice(b" ");
    req_head.extend_from_slice(head.http_version.as_bytes());
    req_head.extend_from_slice(b"\r\n");

    for (name, val) in &head.headers {
        let lower = name.to_ascii_lowercase();
        if is_hop_by_hop(&lower, &head.connection_tokens)
            || lower == "content-length"
            || lower == "expect"
        {
            continue;
        }
        if generated_traceparent && lower == "traceparent" {
            continue;
        }
        req_head.extend_from_slice(name.as_bytes());
        req_head.extend_from_slice(b": ");
        req_head.extend_from_slice(val.as_bytes());
        req_head.extend_from_slice(b"\r\n");
    }
    if generated_traceparent {
        req_head.extend_from_slice(b"Traceparent: ");
        req_head.extend_from_slice(traceparent_hdr.as_bytes());
        req_head.extend_from_slice(b"\r\n");
    }
    req_head.extend_from_slice(b"Connection: close\r\n");

    let mut streamed_observe_remainder = false;
    match remainder {
        None => {
            if !body_buf.is_empty()
                || matches!(
                    head.framing,
                    BodyFraming::ContentLength(_) | BodyFraming::Chunked
                )
            {
                req_head.extend_from_slice(
                    format!("Content-Length: {}\r\n", body_buf.len()).as_bytes(),
                );
            }
            req_head.extend_from_slice(b"\r\n");
            write_all_timeout(&mut up_write, &req_head, io_timeout).await?;
            if !body_buf.is_empty() {
                write_all_timeout(&mut up_write, body_buf, io_timeout).await?;
            }
        }
        Some(BodyRemainder::Fixed { remaining }) => {
            streamed_observe_remainder = true;
            let total = (body_buf.len() as u64).saturating_add(remaining);
            req_head.extend_from_slice(format!("Content-Length: {total}\r\n\r\n").as_bytes());
            write_all_timeout(&mut up_write, &req_head, io_timeout).await?;
            if !body_buf.is_empty() {
                write_all_timeout(&mut up_write, body_buf, io_timeout).await?;
            }
            copy_exact_bounded(client_reader, &mut up_write, remaining, io_timeout).await?;
        }
        Some(BodyRemainder::Chunked { current_chunk_left }) => {
            streamed_observe_remainder = true;
            req_head.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
            write_all_timeout(&mut up_write, &req_head, io_timeout).await?;
            if !body_buf.is_empty() {
                write_chunk(&mut up_write, body_buf, io_timeout).await?;
            }
            stream_remaining_chunks(client_reader, &mut up_write, current_chunk_left, io_timeout)
                .await?;
        }
    }
    let _ = tokio::time::timeout(io_timeout, up_write.flush()).await;

    // Read upstream response head and relay back to client.
    let status_line =
        match read_crlf_line_bounded(&mut up_reader, MAX_REQUEST_LINE_BYTES, io_timeout).await? {
            LineRead::Line(s) => s,
            _ => {
                let _ = write_simple_json_response(
                    client_writer,
                    502,
                    "Bad Gateway",
                    r#"{"error":"invalid upstream HTTP response"}"#,
                    &[("X-Trace-Id", trace_id)],
                    true,
                    io_timeout,
                )
                .await;
                return Ok(false);
            }
        };

    let resp_status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(502);

    let mut resp_headers = Vec::new();
    let mut resp_conn_tokens = HashSet::new();
    let mut resp_content_length: Option<u64> = None;
    let mut resp_chunked = false;
    let mut has_trace_id_hdr = false;
    let mut resp_hdr_bytes = 0usize;

    loop {
        let hline = match read_crlf_line_bounded(
            &mut up_reader,
            MAX_HEADER_BLOCK_BYTES.saturating_sub(resp_hdr_bytes),
            io_timeout,
        )
        .await?
        {
            LineRead::Line(s) => s,
            _ => return Ok(false),
        };
        if hline.is_empty() {
            break;
        }
        resp_hdr_bytes = resp_hdr_bytes.saturating_add(hline.len() + 2);
        if resp_hdr_bytes > MAX_HEADER_BLOCK_BYTES || resp_headers.len() >= MAX_HEADER_COUNT {
            return Ok(false);
        }
        let Some((k, v)) = hline.split_once(':') else {
            continue;
        };
        let kl = k.trim().to_ascii_lowercase();
        let vt = v.trim();
        match kl.as_str() {
            "connection" => {
                for tok in vt.split(',') {
                    let t = tok.trim().to_ascii_lowercase();
                    if !t.is_empty() {
                        resp_conn_tokens.insert(t);
                    }
                }
            }
            "content-length" => {
                if let Ok(n) = vt.parse::<u64>() {
                    resp_content_length = Some(n);
                }
            }
            "transfer-encoding" => {
                if vt.to_ascii_lowercase().contains("chunked") {
                    resp_chunked = true;
                }
            }
            "x-trace-id" => {
                has_trace_id_hdr = true;
            }
            _ => {}
        }
        resp_headers.push((k.trim().to_string(), vt.to_string()));
    }

    let no_resp_body = head.method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&resp_status)
        || resp_status == 204
        || resp_status == 304;

    let can_keep_alive = !head.client_wants_close
        && !streamed_observe_remainder
        && (no_resp_body || (resp_content_length.is_some() && !resp_chunked));

    let mut out_head = Vec::with_capacity(1024);
    out_head.extend_from_slice(status_line.as_bytes());
    out_head.extend_from_slice(b"\r\n");
    for (k, v) in &resp_headers {
        let kl = k.to_ascii_lowercase();
        if kl == "transfer-encoding" && resp_chunked && !no_resp_body {
            out_head.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
            continue;
        }
        if is_hop_by_hop(&kl, &resp_conn_tokens) {
            continue;
        }
        out_head.extend_from_slice(k.as_bytes());
        out_head.extend_from_slice(b": ");
        out_head.extend_from_slice(v.as_bytes());
        out_head.extend_from_slice(b"\r\n");
    }
    if !has_trace_id_hdr {
        out_head.extend_from_slice(b"X-Trace-Id: ");
        out_head.extend_from_slice(trace_id.as_bytes());
        out_head.extend_from_slice(b"\r\n");
    }
    if can_keep_alive {
        out_head.extend_from_slice(b"Connection: keep-alive\r\n\r\n");
    } else {
        out_head.extend_from_slice(b"Connection: close\r\n\r\n");
    }
    write_all_timeout(client_writer, &out_head, io_timeout).await?;

    if !no_resp_body {
        if let Some(cl) = resp_content_length
            && !resp_chunked
        {
            copy_exact_bounded(&mut up_reader, client_writer, cl, io_timeout).await?;
        } else {
            copy_until_eof_bounded(&mut up_reader, client_writer, io_timeout).await?;
        }
    }
    let _ = tokio::time::timeout(io_timeout, client_writer.flush()).await;
    Ok(can_keep_alive)
}

async fn stream_remaining_chunks<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut BufReader<R>,
    writer: &mut W,
    mut current_chunk_left: u64,
    io_timeout: Duration,
) -> Result<(), String> {
    let mut buf = vec![0u8; STREAM_BUF_BYTES];

    // Finish the partially read chunk first.
    while current_chunk_left > 0 {
        let to_read = (current_chunk_left as usize).min(buf.len());
        read_exact_timeout(reader, &mut buf[..to_read], io_timeout).await?;
        write_chunk(writer, &buf[..to_read], io_timeout).await?;
        current_chunk_left -= to_read as u64;
    }
    if !consume_crlf(reader, io_timeout).await? {
        return Err("missing CRLF after streamed chunk".to_string());
    }

    loop {
        let size_line = match read_crlf_line_bounded(reader, MAX_CHUNK_LINE_BYTES, io_timeout)
            .await?
        {
            LineRead::Line(s) => s,
            _ => return Err("unexpected EOF/oversize chunk header during streaming".to_string()),
        };
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid chunk size hex during streaming".to_string());
        }
        let chunk_size = u64::from_str_radix(hex_part, 16)
            .map_err(|_| "invalid chunk size during streaming".to_string())?;
        if chunk_size == 0 {
            if !drain_chunk_trailers(reader, io_timeout).await? {
                return Err("malformed or oversized chunk trailers during streaming".to_string());
            }
            write_all_timeout(writer, b"0\r\n\r\n", io_timeout).await?;
            return Ok(());
        }
        let mut left = chunk_size;
        while left > 0 {
            let to_read = (left as usize).min(buf.len());
            read_exact_timeout(reader, &mut buf[..to_read], io_timeout).await?;
            write_chunk(writer, &buf[..to_read], io_timeout).await?;
            left -= to_read as u64;
        }
        if !consume_crlf(reader, io_timeout).await? {
            return Err("missing CRLF after chunk during streaming".to_string());
        }
    }
}

async fn write_chunk<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    io_timeout: Duration,
) -> Result<(), String> {
    let hdr = format!("{:x}\r\n", data.len());
    write_all_timeout(writer, hdr.as_bytes(), io_timeout).await?;
    write_all_timeout(writer, data, io_timeout).await?;
    write_all_timeout(writer, b"\r\n", io_timeout).await
}

async fn drain_chunk_trailers<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    io_timeout: Duration,
) -> Result<bool, String> {
    let mut total_bytes = 0usize;
    for _ in 0..=MAX_TRAILER_LINES {
        match read_crlf_line_bounded(
            reader,
            MAX_TRAILER_BYTES.saturating_sub(total_bytes),
            io_timeout,
        )
        .await?
        {
            LineRead::Line(s) if s.is_empty() => return Ok(true),
            LineRead::Line(s) => {
                total_bytes = total_bytes.saturating_add(s.len() + 2);
                if total_bytes > MAX_TRAILER_BYTES {
                    return Ok(false);
                }
            }
            LineRead::TooLong | LineRead::Eof => return Ok(false),
        }
    }
    Ok(false)
}

async fn consume_crlf<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    io_timeout: Duration,
) -> Result<bool, String> {
    let mut crlf = [0u8; 2];
    read_exact_timeout(reader, &mut crlf, io_timeout).await?;
    Ok(crlf == *b"\r\n")
}

async fn copy_exact_bounded<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    mut remaining: u64,
    io_timeout: Duration,
) -> Result<(), String> {
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = tokio::time::timeout(io_timeout, reader.read(&mut buf[..to_read]))
            .await
            .map_err(|_| "I/O read timeout".to_string())?
            .map_err(|e| format!("I/O read error: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF while streaming fixed body".to_string());
        }
        write_all_timeout(writer, &buf[..n], io_timeout).await?;
        remaining -= n as u64;
    }
    Ok(())
}

async fn copy_until_eof_bounded<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    io_timeout: Duration,
) -> Result<(), String> {
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    loop {
        let n = tokio::time::timeout(io_timeout, reader.read(&mut buf))
            .await
            .map_err(|_| "I/O read timeout".to_string())?
            .map_err(|e| format!("I/O read error: {e}"))?;
        if n == 0 {
            return Ok(());
        }
        write_all_timeout(writer, &buf[..n], io_timeout).await?;
    }
}

enum LineRead {
    Eof,
    TooLong,
    Line(String),
}

async fn read_crlf_line_bounded<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_bytes: usize,
    io_timeout: Duration,
) -> Result<LineRead, String> {
    let mut out = Vec::new();
    let cap = max_bytes.saturating_add(2);
    loop {
        let chunk = tokio::time::timeout(io_timeout, reader.fill_buf())
            .await
            .map_err(|_| "HTTP header read timeout".to_string())?
            .map_err(|e| format!("HTTP read error: {e}"))?;
        if chunk.is_empty() {
            if out.is_empty() {
                return Ok(LineRead::Eof);
            }
            return Err("unexpected EOF mid-line".to_string());
        }
        if let Some(nl) = chunk.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if out.len().saturating_add(take) > cap {
                return Ok(LineRead::TooLong);
            }
            out.extend_from_slice(&chunk[..take]);
            reader.consume(take);
            break;
        }
        let avail = chunk.len();
        if out.len().saturating_add(avail) > cap {
            return Ok(LineRead::TooLong);
        }
        out.extend_from_slice(chunk);
        reader.consume(avail);
    }

    if out.ends_with(b"\r\n") {
        out.truncate(out.len() - 2);
    } else if out.ends_with(b"\n") {
        out.truncate(out.len() - 1);
    }
    if out.len() > max_bytes {
        return Ok(LineRead::TooLong);
    }
    String::from_utf8(out)
        .map(LineRead::Line)
        .map_err(|_| "non-UTF-8 HTTP header line".to_string())
}

async fn read_exact_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8],
    io_timeout: Duration,
) -> Result<(), String> {
    tokio::time::timeout(io_timeout, reader.read_exact(buf))
        .await
        .map_err(|_| "HTTP body read timeout".to_string())?
        .map(|_| ())
        .map_err(|e| format!("HTTP body read error: {e}"))
}

async fn write_all_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    io_timeout: Duration,
) -> Result<(), String> {
    tokio::time::timeout(io_timeout, writer.write_all(data))
        .await
        .map_err(|_| "HTTP write timeout".to_string())?
        .map_err(|e| format!("HTTP write error: {e}"))
}

async fn write_simple_json_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: u16,
    reason: &str,
    json_body: &str,
    extra_headers: &[(&str, &str)],
    close: bool,
    io_timeout: Duration,
) -> Result<(), String> {
    let mut payload = String::with_capacity(256 + json_body.len());
    payload.push_str(&format!("HTTP/1.1 {status} {reason}\r\n"));
    payload.push_str("Content-Type: application/json; charset=utf-8\r\n");
    payload.push_str(&format!("Content-Length: {}\r\n", json_body.len() + 1));
    for (k, v) in extra_headers {
        payload.push_str(k);
        payload.push_str(": ");
        payload.push_str(v);
        payload.push_str("\r\n");
    }
    if close {
        payload.push_str("Connection: close\r\n");
    } else {
        payload.push_str("Connection: keep-alive\r\n");
    }
    payload.push_str("\r\n");
    payload.push_str(json_body);
    payload.push('\n');
    tokio::time::timeout(io_timeout, async {
        writer
            .write_all(payload.as_bytes())
            .await
            .map_err(|e| format!("write response failed: {e}"))?;
        writer
            .flush()
            .await
            .map_err(|e| format!("flush response failed: {e}"))
    })
    .await
    .map_err(|_| "HTTP response write timeout".to_string())?
}

fn is_hop_by_hop(lower_name: &str, connection_tokens: &HashSet<String>) -> bool {
    if matches!(lower_name, "host" | "traceparent") {
        return false;
    }
    matches!(
        lower_name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    ) || connection_tokens.contains(lower_name)
}

fn is_valid_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn status_reason(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Forbidden",
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use super::*;

    struct StalledWriter;

    impl AsyncWrite for StalledWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    #[tokio::test]
    async fn write_simple_json_response_times_out_promptly_on_stalled_writer() {
        let mut w = StalledWriter;
        let start = tokio::time::Instant::now();
        let res = write_simple_json_response(
            &mut w,
            503,
            "Service Unavailable",
            r#"{"error":"busy"}"#,
            &[],
            true,
            Duration::from_millis(80),
        )
        .await;
        assert!(res.is_err(), "expected timeout error");
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "write_simple_json_response stalled for {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn parse_request_target_rejects_literal_hash_fragment() {
        assert!(parse_request_target("GET", "/public#/../../etc/passwd").is_err());
        assert!(parse_request_target("GET", "/api?x=1#&cmd=__xdr_vpatch_test__").is_err());
        assert!(parse_request_target("GET", "http://example.com/a#b").is_err());
        let (t, p, q) = parse_request_target("GET", "/api/v1?x=1").unwrap();
        assert_eq!(t, "/api/v1?x=1");
        assert_eq!(p, "/api/v1");
        assert_eq!(q, "x=1");
    }
}
