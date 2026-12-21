//! FastCGI 1.0 wire proxy supporting sequential `FCGI_KEEP_CONN` multi-request loops,
//! clean 0-byte readiness probes, multi-record `FCGI_PARAMS` concatenation, upstream
//! `FCGI_KEEP_CONN` clearing (anti-deadlock), `FCGI_CANT_MPX_CONN` rejection, 2-hop
//! `TrustedProxyExtractor`, incremental `FCGI_STDIN` bounds, dedicated URI guard,
//! honest DFA virtual patches (`OCSF 6003`), and DSSE workload isolation.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use xdr_appsec_engine::{
    AppProtectionMode, ClientIpTrust, OCSF_CLASS_ENTRY_PATCH, RequestContext, VerdictAction,
};
use xdr_appsec_ffi::{GatewaySecurityEvent, RaspRuntime};
use xdr_proto::topology::sanitize_xff_claim;
use xdr_proto::{ClientIpResult, IpTrust};

use crate::config::GuardConfig;
use crate::trace::{extract_request_params, generate_traceparent, parse_traceparent};
use crate::uri_guard::{canonicalize_route, inspect_http_uri_path};

pub const FCGI_VERSION_1: u8 = 1;
pub const FCGI_BEGIN_REQUEST: u8 = 1;
pub const FCGI_ABORT_REQUEST: u8 = 2;
pub const FCGI_END_REQUEST: u8 = 3;
pub const FCGI_PARAMS: u8 = 4;
pub const FCGI_STDIN: u8 = 5;
pub const FCGI_STDOUT: u8 = 6;
pub const FCGI_STDERR: u8 = 7;
pub const FCGI_DATA: u8 = 8;
pub const FCGI_GET_VALUES: u8 = 9;
pub const FCGI_GET_VALUES_RESULT: u8 = 10;
pub const FCGI_UNKNOWN_TYPE: u8 = 11;

pub const FCGI_KEEP_CONN: u8 = 0x01;
pub const FCGI_REQUEST_COMPLETE: u8 = 0;
pub const FCGI_CANT_MPX_CONN: u8 = 1;

/// Maximum concatenated `FCGI_PARAMS` buffer size per request (64 KiB).
pub const MAX_FCGI_PARAMS_BYTES: usize = 64 * 1024;
/// Maximum size of a single `FCGI_DATA` stream buffered per request (64 KiB).
const MAX_FCGI_DATA_BYTES: usize = 64 * 1024;
/// Maximum fragmented records accepted while buffering a single request (anti-fragmentation DoS).
const MAX_BUFFERED_RECORDS: usize = 2048;

/// Runs the FastCGI wire proxy on `cfg.listen_addr` until `shutdown_rx` becomes `true`.
pub async fn run_fastcgi_proxy(
    cfg: Arc<GuardConfig>,
    runtime: Arc<RaspRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let listener = TcpListener::bind(&cfg.listen_addr)
        .await
        .map_err(|e| format!("bind FastCGI listener {} failed: {e}", cfg.listen_addr))?;
    serve_fastcgi_listener(listener, cfg, runtime, shutdown_rx).await
}

/// Serves FastCGI proxy connections from an already-bound [`TcpListener`].
pub async fn serve_fastcgi_listener(
    listener: TcpListener,
    cfg: Arc<GuardConfig>,
    runtime: Arc<RaspRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let sem = Arc::new(Semaphore::new(cfg.max_conns.max(1)));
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
                        eprintln!("xdr-gateway-guard(fastcgi) accept error: {e}");
                        continue;
                    }
                };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let cfg_c = Arc::clone(&cfg);
                let rt_c = Arc::clone(&runtime);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_fastcgi_conn(stream, peer_addr, cfg_c, rt_c).await;
                });
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct FcgiRecord {
    pub rec_type: u8,
    pub req_id: u16,
    pub content: Vec<u8>,
}

struct ParsedFcgiHead {
    kv: BTreeMap<String, String>,
    ip_res: ClientIpResult,
    mapped_trust: ClientIpTrust,
    raw_path: String,
    canonical_route: String,
    raw_query: String,
    method: String,
    trace_id: String,
    span_id: String,
    request_id: String,
}

async fn handle_fastcgi_conn(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    cfg: Arc<GuardConfig>,
    runtime: Arc<RaspRuntime>,
) -> Result<(), String> {
    let _ = client.set_nodelay(true);
    let io_timeout = cfg.io_timeout;
    let peer_ip = peer_addr.ip();

    // Sequential multi-request loop supporting `FCGI_KEEP_CONN` and clean 0-byte probes.
    loop {
        let begin_rec = loop {
            let Some(rec) = read_fcgi_record_opt(&mut client, io_timeout).await? else {
                // Clean EOF (including 0-byte TCP readiness probe or idle keep-alive close).
                return Ok(());
            };
            if rec.req_id == 0 {
                handle_management_record(&mut client, &rec, cfg.max_conns, io_timeout).await?;
                continue;
            }
            if rec.rec_type == FCGI_BEGIN_REQUEST {
                break rec;
            }
            if rec.rec_type == FCGI_ABORT_REQUEST {
                write_fcgi_end_request(
                    &mut client,
                    rec.req_id,
                    0,
                    FCGI_REQUEST_COMPLETE,
                    io_timeout,
                )
                .await?;
                continue;
            }
            return Ok(());
        };

        if begin_rec.content.len() != 8 {
            return Ok(());
        }

        let active_req_id = begin_rec.req_id;
        let client_keep_conn = (begin_rec.content[2] & FCGI_KEEP_CONN) != 0;

        // Clear `FCGI_KEEP_CONN` for upstream so PHP-FPM closes cleanly after each request,
        // eliminating upstream keep-alive deadlocks while preserving client `FCGI_KEEP_CONN`.
        let mut upstream_begin_body = begin_rec.content.clone();
        upstream_begin_body[2] &= !FCGI_KEEP_CONN;

        // Capture a single engine snapshot for the entire FastCGI request so pre-body client IP
        // checks, mode gates, and post-body virtual patches evaluate the exact same policy.
        let engine = runtime.engine_snapshot();
        let mode = engine.policy().mode;
        let max_body = cfg.max_inspect_body_bytes;

        let mut params_buf = Vec::new();
        let mut stdin_buf = Vec::new();
        let mut stdin_overflow_tail: Vec<u8> = Vec::new();
        let mut data_buf = Vec::new();
        let mut has_data_stream = false;
        let mut stdin_total = 0usize;
        let mut buffered_records = 0usize;
        let mut params_done = false;
        let mut stdin_done = false;
        let mut oversize_observe = false;
        let mut aborted = false;
        let mut early_responded = false;
        let mut parsed_head: Option<ParsedFcgiHead> = None;

        while !params_done || (!stdin_done && !oversize_observe) {
            let Some(rec) = read_fcgi_record_opt(&mut client, io_timeout).await? else {
                return Ok(());
            };
            buffered_records += 1;
            if buffered_records > MAX_BUFFERED_RECORDS {
                let _ = write_fcgi_inline_response(
                    &mut client,
                    active_req_id,
                    413,
                    "Payload Too Large",
                    "block_request",
                    "gateway.fastcgi.too_many_records",
                    "",
                    "FastCGI request fragmented into too many records",
                    io_timeout,
                )
                .await;
                return Ok(());
            }
            if rec.req_id == 0 {
                handle_management_record(&mut client, &rec, cfg.max_conns, io_timeout).await?;
                continue;
            }
            if rec.req_id != active_req_id {
                if rec.rec_type == FCGI_BEGIN_REQUEST {
                    write_fcgi_end_request(
                        &mut client,
                        rec.req_id,
                        0,
                        FCGI_CANT_MPX_CONN,
                        io_timeout,
                    )
                    .await?;
                }
                continue;
            }

            match rec.rec_type {
                FCGI_ABORT_REQUEST => {
                    write_fcgi_end_request(
                        &mut client,
                        active_req_id,
                        0,
                        FCGI_REQUEST_COMPLETE,
                        io_timeout,
                    )
                    .await?;
                    aborted = true;
                    break;
                }
                FCGI_PARAMS => {
                    if params_done {
                        // Additional FCGI_PARAMS after empty stream terminator: protocol violation.
                        return Ok(());
                    }
                    if rec.content.is_empty() {
                        params_done = true;

                        // Parse FCGI_PARAMS, enforce DSSE workload isolation, and run pre-body
                        // trusted client IP blocklist gate BEFORE reading/buffering FCGI_STDIN.
                        let kv = match parse_fcgi_params(&params_buf) {
                            Ok(kv) => kv,
                            Err(err) => {
                                let ip_res = ClientIpResult {
                                    client_ip: peer_ip,
                                    trust: IpTrust::DirectSocket,
                                    untrusted_xff_claim: None,
                                };
                                let (_, tid, sid) = generate_traceparent();
                                record_fcgi_gateway_event(
                                    &runtime,
                                    "protocol_guard",
                                    "gateway.fastcgi.malformed_params",
                                    "block_request",
                                    3,
                                    &format!("malformed FastCGI FCGI_PARAMS encoding: {err}"),
                                    "FASTCGI",
                                    "/",
                                    "/",
                                    &ip_res,
                                    &tid,
                                    &sid,
                                    &format!("fcgi-{active_req_id}"),
                                    None,
                                );
                                let _ = write_fcgi_inline_response(
                                    &mut client,
                                    active_req_id,
                                    400,
                                    "Bad Request",
                                    "block_request",
                                    "gateway.fastcgi.malformed_params",
                                    "",
                                    "malformed FastCGI FCGI_PARAMS encoding",
                                    io_timeout,
                                )
                                .await;
                                let (mut cli_r, mut cli_w) = client.split();
                                lingering_close_stream(&mut cli_r, &mut cli_w).await;
                                return Ok(());
                            }
                        };
                        let ip_res =
                            resolve_fastcgi_client_ip(&cfg.trusted_proxies, peer_ip, &kv, &runtime);
                        let (raw_path, canonical_route, raw_query) = extract_fcgi_uri(&kv);
                        let method = kv
                            .get("REQUEST_METHOD")
                            .filter(|s| !s.is_empty())
                            .cloned()
                            .unwrap_or_else(|| "GET".to_string());
                        let (trace_id, span_id) = kv
                            .get("HTTP_TRACEPARENT")
                            .and_then(|v| parse_traceparent(v))
                            .unwrap_or_else(|| {
                                let (_, tid, sid) = generate_traceparent();
                                (tid, sid)
                            });
                        let request_id = kv
                            .get("HTTP_X_REQUEST_ID")
                            .filter(|s| !s.is_empty())
                            .cloned()
                            .unwrap_or_else(|| format!("gw-fcgi-{}", uuid::Uuid::new_v4()));

                        // DSSE-only workload isolation gate.
                        if runtime.is_workload_isolated() {
                            record_fcgi_gateway_event(
                                &runtime,
                                "workload_isolation",
                                "workload.circuit_isolated",
                                "circuit_isolated",
                                4,
                                "FastCGI workload isolated by DSSE control plane",
                                &method,
                                &raw_path,
                                &canonical_route,
                                &ip_res,
                                &trace_id,
                                &span_id,
                                &request_id,
                                None,
                            );
                            write_fcgi_inline_response(
                                &mut client,
                                active_req_id,
                                503,
                                "Service Unavailable",
                                "circuit_isolated",
                                "workload.circuit_isolated",
                                "IOA-APP-ISOLATE-001",
                                "service temporarily isolated by XDR security control plane",
                                io_timeout,
                            )
                            .await?;
                            if !stdin_done || !client_keep_conn {
                                let (mut cli_r, mut cli_w) = client.split();
                                lingering_close_stream(&mut cli_r, &mut cli_w).await;
                                return Ok(());
                            }
                            early_responded = true;
                            break;
                        }

                        // Pre-body trusted client IP blocklist gate: runs before buffering
                        // FCGI_STDIN or firing 413 on oversize request bodies.
                        let mapped_trust = map_ip_trust(ip_res.trust);
                        let pre_ctx = RequestContext {
                            request_id: request_id.clone(),
                            trace_id: trace_id.clone(),
                            span_id: span_id.clone(),
                            client_ip: ip_res.client_ip.to_string(),
                            peer_ip: peer_ip.to_string(),
                            client_ip_trust: mapped_trust,
                            method: method.clone(),
                            path: raw_path.clone(),
                            route: canonical_route.clone(),
                            query: raw_query.clone(),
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
                                let sink_category =
                                    if ip_verdict.action == VerdictAction::CircuitIsolated {
                                        "workload_isolation"
                                    } else if !ip_verdict.category.is_empty() {
                                        ip_verdict.category.as_str()
                                    } else {
                                        "client_ip_blocklist"
                                    };
                                record_fcgi_gateway_event(
                                    &runtime,
                                    sink_category,
                                    &ip_verdict.rule_id,
                                    ip_verdict.enforcement_action,
                                    4,
                                    &ip_verdict.detail,
                                    &method,
                                    &raw_path,
                                    &canonical_route,
                                    &ip_res,
                                    &trace_id,
                                    &span_id,
                                    &request_id,
                                    Some((&ip_verdict.ioa_id, &ip_verdict.evidence)),
                                );
                                write_fcgi_inline_response(
                                    &mut client,
                                    active_req_id,
                                    status,
                                    status_text(status),
                                    ip_verdict.enforcement_action,
                                    &ip_verdict.rule_id,
                                    &ip_verdict.ioa_id,
                                    "request blocked by XDR client IP policy",
                                    io_timeout,
                                )
                                .await?;
                                if !stdin_done || !client_keep_conn {
                                    let (mut cli_r, mut cli_w) = client.split();
                                    lingering_close_stream(&mut cli_r, &mut cli_w).await;
                                    return Ok(());
                                }
                                early_responded = true;
                                break;
                            }
                            VerdictAction::AuditWouldBlock => {
                                let sink_category = if !ip_verdict.category.is_empty() {
                                    ip_verdict.category.as_str()
                                } else {
                                    "client_ip_blocklist"
                                };
                                record_fcgi_gateway_event(
                                    &runtime,
                                    sink_category,
                                    &ip_verdict.rule_id,
                                    ip_verdict.enforcement_action,
                                    3,
                                    &ip_verdict.detail,
                                    &method,
                                    &raw_path,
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

                        parsed_head = Some(ParsedFcgiHead {
                            kv,
                            ip_res,
                            mapped_trust,
                            raw_path,
                            canonical_route,
                            raw_query,
                            method,
                            trace_id,
                            span_id,
                            request_id,
                        });
                    } else {
                        if params_buf.len().saturating_add(rec.content.len())
                            > MAX_FCGI_PARAMS_BYTES
                        {
                            let ip_res = ClientIpResult {
                                client_ip: peer_ip,
                                trust: IpTrust::DirectSocket,
                                untrusted_xff_claim: None,
                            };
                            let (_, tid, sid) = generate_traceparent();
                            record_fcgi_gateway_event(
                                &runtime,
                                "protocol_guard",
                                "gateway.fastcgi.params_too_large",
                                "block_request",
                                3,
                                "FastCGI FCGI_PARAMS exceeds 64 KiB cap",
                                "FASTCGI",
                                "/",
                                "/",
                                &ip_res,
                                &tid,
                                &sid,
                                "fcgi-oversize-params",
                                None,
                            );
                            let _ = write_fcgi_inline_response(
                                &mut client,
                                active_req_id,
                                413,
                                "Payload Too Large",
                                "block_request",
                                "gateway.fastcgi.params_too_large",
                                "",
                                "FastCGI params exceed gateway inspection limit",
                                io_timeout,
                            )
                            .await;
                            // Immediately close client TCP socket so residual frames never poison next request.
                            return Ok(());
                        }
                        params_buf.extend_from_slice(&rec.content);
                    }
                }
                FCGI_STDIN => {
                    if oversize_observe || stdin_done {
                        // Additional STDIN arrived before FCGI_PARAMS terminated or after STDIN EOF: protocol violation.
                        return Ok(());
                    }
                    if rec.content.is_empty() {
                        stdin_done = true;
                    } else {
                        stdin_total = stdin_total.saturating_add(rec.content.len());
                        if stdin_total > max_body {
                            if mode != AppProtectionMode::ObserveOnly {
                                if let Some(ref head) = parsed_head {
                                    record_fcgi_gateway_event(
                                        &runtime,
                                        "protocol_guard",
                                        "gateway.fastcgi.body_too_large",
                                        "block_request",
                                        3,
                                        &format!(
                                            "FastCGI FCGI_STDIN ({stdin_total} bytes) exceeds max_inspect_body_bytes {max_body}"
                                        ),
                                        &head.method,
                                        &head.raw_path,
                                        &head.canonical_route,
                                        &head.ip_res,
                                        &head.trace_id,
                                        &head.span_id,
                                        &head.request_id,
                                        None,
                                    );
                                } else {
                                    let kv = parse_fcgi_params(&params_buf).unwrap_or_default();
                                    let ip_res = resolve_fastcgi_client_ip(
                                        &cfg.trusted_proxies,
                                        peer_ip,
                                        &kv,
                                        &runtime,
                                    );
                                    let (raw_path, canonical_route, _) = extract_fcgi_uri(&kv);
                                    let method = kv
                                        .get("REQUEST_METHOD")
                                        .map(|s| s.trim())
                                        .filter(|s| !s.is_empty())
                                        .map(str::to_string)
                                        .unwrap_or_else(|| "FASTCGI".to_string());
                                    let (_, tid, sid) = kv
                                        .get("HTTP_TRACEPARENT")
                                        .and_then(|v| parse_traceparent(v))
                                        .map(|(t, s)| (String::new(), t, s))
                                        .unwrap_or_else(generate_traceparent);
                                    record_fcgi_gateway_event(
                                        &runtime,
                                        "protocol_guard",
                                        "gateway.fastcgi.body_too_large",
                                        "block_request",
                                        3,
                                        &format!(
                                            "FastCGI FCGI_STDIN ({stdin_total} bytes) exceeds max_inspect_body_bytes {max_body}"
                                        ),
                                        &method,
                                        &raw_path,
                                        &canonical_route,
                                        &ip_res,
                                        &tid,
                                        &sid,
                                        &format!("fcgi-{active_req_id}"),
                                        None,
                                    );
                                }
                                let _ = write_fcgi_inline_response(
                                    &mut client,
                                    active_req_id,
                                    413,
                                    "Payload Too Large",
                                    "block_request",
                                    "gateway.fastcgi.body_too_large",
                                    "",
                                    "request payload exceeds gateway inspection limit",
                                    io_timeout,
                                )
                                .await;
                                // Immediately close client TCP socket to prevent frame desync!
                                return Ok(());
                            }
                            let room = max_body.saturating_sub(stdin_buf.len());
                            let take = room.min(rec.content.len());
                            if take > 0 {
                                stdin_buf.extend_from_slice(&rec.content[..take]);
                            }
                            if take < rec.content.len() {
                                stdin_overflow_tail.extend_from_slice(&rec.content[take..]);
                            }
                            oversize_observe = true;
                        } else {
                            stdin_buf.extend_from_slice(&rec.content);
                        }
                    }
                }
                FCGI_DATA => {
                    has_data_stream = true;
                    if data_buf.len().saturating_add(rec.content.len()) > MAX_FCGI_DATA_BYTES {
                        let _ = write_fcgi_inline_response(
                            &mut client,
                            active_req_id,
                            413,
                            "Payload Too Large",
                            "block_request",
                            "gateway.fastcgi.data_too_large",
                            "",
                            "FastCGI FCGI_DATA exceeds limit",
                            io_timeout,
                        )
                        .await;
                        return Ok(());
                    }
                    data_buf.extend_from_slice(&rec.content);
                }
                _ => {
                    // Reject unknown application record types cleanly.
                    return Ok(());
                }
            }
        }

        if aborted || early_responded {
            if client_keep_conn {
                continue;
            }
            return Ok(());
        }

        let Some(ParsedFcgiHead {
            kv,
            ip_res,
            mapped_trust,
            raw_path,
            canonical_route,
            raw_query,
            method,
            trace_id,
            span_id,
            request_id,
        }) = parsed_head
        else {
            return Ok(());
        };

        if oversize_observe {
            record_fcgi_gateway_event(
                &runtime,
                "protocol_guard",
                "gateway.fastcgi.body_too_large",
                "would_block",
                2,
                &format!(
                    "FastCGI FCGI_STDIN exceeds max_inspect_body_bytes {max_body}; auditing prefix and streaming in observe_only mode"
                ),
                &method,
                &raw_path,
                &canonical_route,
                &ip_res,
                &trace_id,
                &span_id,
                &request_id,
                None,
            );
        }

        // Dedicated HTTP URI path guard across REQUEST_URI, DOCUMENT_URI, SCRIPT_NAME, and PATH_INFO.
        let uri_finding = inspect_fcgi_uri_fields(&raw_path, &kv);
        if let Some(finding) = uri_finding {
            if mode != AppProtectionMode::ObserveOnly {
                record_fcgi_gateway_event(
                    &runtime,
                    "uri_path",
                    finding.rule_id,
                    "block_request",
                    4,
                    &finding.detail,
                    &method,
                    &raw_path,
                    &canonical_route,
                    &ip_res,
                    &trace_id,
                    &span_id,
                    &request_id,
                    Some((finding.ioa_id, &finding.evidence)),
                );
                write_fcgi_inline_response(
                    &mut client,
                    active_req_id,
                    403,
                    "Forbidden",
                    "block_request",
                    finding.rule_id,
                    finding.ioa_id,
                    "request blocked by XDR gateway URI guard",
                    io_timeout,
                )
                .await?;
                if !stdin_done || !client_keep_conn {
                    return Ok(());
                }
                continue;
            }
            record_fcgi_gateway_event(
                &runtime,
                "uri_path",
                finding.rule_id,
                "would_block",
                3,
                &finding.detail,
                &method,
                &raw_path,
                &canonical_route,
                &ip_res,
                &trace_id,
                &span_id,
                &request_id,
                Some((finding.ioa_id, &finding.evidence)),
            );
        }

        // Honest entry virtual-patch evaluation (ZERO fake SQL/Shell synthesis!).
        let mut headers = Vec::new();
        for (k, v) in &kv {
            if let Some(rest) = k.strip_prefix("HTTP_") {
                let hname = rest.to_ascii_lowercase().replace('_', "-");
                headers.push((hname, v.clone()));
            }
        }
        if let Some(ct) = kv.get("CONTENT_TYPE").filter(|s| !s.is_empty()) {
            let already_same = headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v == ct);
            if !already_same {
                headers.push(("content-type".to_string(), ct.clone()));
            }
        }

        let param_report = extract_request_params(
            &raw_query,
            kv.get("CONTENT_TYPE").map(String::as_str),
            &stdin_buf,
        );
        let malformed_json = param_report.malformed_json && !oversize_observe;
        if malformed_json || param_report.has_limit_exceeded() {
            let (status, reason, rule_id, detail) = if malformed_json {
                (
                    400u16,
                    "Bad Request",
                    "gateway.fastcgi.malformed_json",
                    "malformed JSON request body for application/json CONTENT_TYPE",
                )
            } else {
                (
                    413u16,
                    "Payload Too Large",
                    "gateway.fastcgi.param_limit_exceeded",
                    "FastCGI request parameters or JSON/multipart structure exceeded gateway inspection limits",
                )
            };
            if mode != AppProtectionMode::ObserveOnly {
                record_fcgi_gateway_event(
                    &runtime,
                    "protocol_guard",
                    rule_id,
                    "block_request",
                    3,
                    detail,
                    &method,
                    &raw_path,
                    &canonical_route,
                    &ip_res,
                    &trace_id,
                    &span_id,
                    &request_id,
                    None,
                );
                let _ = write_fcgi_inline_response(
                    &mut client,
                    active_req_id,
                    status,
                    reason,
                    "block_request",
                    rule_id,
                    "",
                    detail,
                    io_timeout,
                )
                .await;
                return Ok(());
            }
            record_fcgi_gateway_event(
                &runtime,
                "protocol_guard",
                rule_id,
                "would_block",
                2,
                detail,
                &method,
                &raw_path,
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
            method: method.clone(),
            path: raw_path.clone(),
            route: canonical_route.clone(),
            query: raw_query.clone(),
            user_id: String::new(),
            headers,
            param_values: param_report.params,
        };

        let verdict = engine.check_entry_patches(&req_ctx);
        match verdict.action {
            VerdictAction::FailOpenBudget => {
                runtime.record_budget_exceeded();
                if engine.policy().mode != AppProtectionMode::ObserveOnly {
                    record_fcgi_gateway_event(
                        &runtime,
                        "protocol_guard",
                        "gateway.fastcgi.budget_exceeded",
                        "block_request",
                        4,
                        &verdict.detail,
                        &method,
                        &raw_path,
                        &canonical_route,
                        &ip_res,
                        &trace_id,
                        &span_id,
                        &request_id,
                        Some((&verdict.ioa_id, &verdict.evidence)),
                    );
                    let _ = write_fcgi_inline_response(
                        &mut client,
                        active_req_id,
                        413,
                        "Payload Too Large",
                        "block_request",
                        "gateway.fastcgi.budget_exceeded",
                        &verdict.ioa_id,
                        "request evaluation exceeded gateway fuel budget",
                        io_timeout,
                    )
                    .await;
                    return Ok(());
                }
                record_fcgi_gateway_event(
                    &runtime,
                    "protocol_guard",
                    "gateway.fastcgi.budget_exceeded",
                    "would_block",
                    3,
                    &verdict.detail,
                    &method,
                    &raw_path,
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
                record_fcgi_gateway_event(
                    &runtime,
                    sink_category,
                    &verdict.rule_id,
                    verdict.enforcement_action,
                    4,
                    &verdict.detail,
                    &method,
                    &raw_path,
                    &canonical_route,
                    &ip_res,
                    &trace_id,
                    &span_id,
                    &request_id,
                    Some((&verdict.ioa_id, &verdict.evidence)),
                );
                write_fcgi_inline_response(
                    &mut client,
                    active_req_id,
                    status,
                    status_text(status),
                    verdict.enforcement_action,
                    &verdict.rule_id,
                    &verdict.ioa_id,
                    error_msg,
                    io_timeout,
                )
                .await?;
                if !stdin_done || !client_keep_conn {
                    return Ok(());
                }
                continue;
            }
            VerdictAction::AuditWouldBlock => {
                let sink_category = if !verdict.category.is_empty() {
                    verdict.category.as_str()
                } else {
                    "virtual_patch"
                };
                record_fcgi_gateway_event(
                    &runtime,
                    sink_category,
                    &verdict.rule_id,
                    verdict.enforcement_action,
                    3,
                    &verdict.detail,
                    &method,
                    &raw_path,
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

        // Forward single request to upstream with `FCGI_KEEP_CONN` cleared.
        let mut upstream =
            match tokio::time::timeout(io_timeout, TcpStream::connect(&cfg.upstream_addr)).await {
                Ok(Ok(s)) => s,
                _ => {
                    let _ = write_fcgi_inline_response(
                        &mut client,
                        active_req_id,
                        502,
                        "Bad Gateway",
                        "upstream_error",
                        "gateway.fastcgi.upstream_unreachable",
                        "",
                        "FastCGI upstream unreachable",
                        io_timeout,
                    )
                    .await;
                    return Ok(());
                }
            };
        let _ = upstream.set_nodelay(true);

        write_fcgi_record(
            &mut upstream,
            FCGI_BEGIN_REQUEST,
            active_req_id,
            &upstream_begin_body,
            io_timeout,
        )
        .await?;
        if !params_buf.is_empty() {
            write_fcgi_record(
                &mut upstream,
                FCGI_PARAMS,
                active_req_id,
                &params_buf,
                io_timeout,
            )
            .await?;
        }
        write_fcgi_record(&mut upstream, FCGI_PARAMS, active_req_id, &[], io_timeout).await?;
        if !stdin_buf.is_empty() || !stdin_overflow_tail.is_empty() {
            if stdin_overflow_tail.is_empty() {
                write_fcgi_record(
                    &mut upstream,
                    FCGI_STDIN,
                    active_req_id,
                    &stdin_buf,
                    io_timeout,
                )
                .await?;
            } else {
                let mut combined = Vec::with_capacity(stdin_buf.len() + stdin_overflow_tail.len());
                combined.extend_from_slice(&stdin_buf);
                combined.extend_from_slice(&stdin_overflow_tail);
                write_fcgi_record(
                    &mut upstream,
                    FCGI_STDIN,
                    active_req_id,
                    &combined,
                    io_timeout,
                )
                .await?;
            }
        }
        if stdin_done {
            write_fcgi_record(&mut upstream, FCGI_STDIN, active_req_id, &[], io_timeout).await?;
        }
        if has_data_stream {
            if !data_buf.is_empty() {
                write_fcgi_record(
                    &mut upstream,
                    FCGI_DATA,
                    active_req_id,
                    &data_buf,
                    io_timeout,
                )
                .await?;
            }
            write_fcgi_record(&mut upstream, FCGI_DATA, active_req_id, &[], io_timeout).await?;
        }
        let _ = tokio::time::timeout(io_timeout, upstream.flush()).await;

        if stdin_done {
            relay_upstream_fcgi_response(&mut upstream, &mut client, active_req_id, io_timeout)
                .await?;
        } else {
            // `observe_only` oversize body streaming: pump remaining `FCGI_STDIN` records to
            // upstream concurrently with relaying upstream response records back to client.
            // Coordinate with `tokio::select!` so an early upstream `FCGI_END_REQUEST`
            // completes promptly and closes the client socket without hanging or consuming
            // subsequent `FCGI_KEEP_CONN` requests.
            let (mut cli_r, mut cli_w) = client.split();
            let (mut up_r, mut up_w) = upstream.split();
            let stdin_eof_forwarded = AtomicBool::new(false);

            let c2s = async {
                loop {
                    let Some(rec) = read_fcgi_record_opt(&mut cli_r, io_timeout).await? else {
                        return Ok::<bool, String>(false);
                    };
                    if rec.req_id != active_req_id {
                        return Ok::<bool, String>(false);
                    }
                    let done = rec.rec_type == FCGI_STDIN && rec.content.is_empty();
                    let aborted_mid = rec.rec_type == FCGI_ABORT_REQUEST;
                    write_fcgi_record(
                        &mut up_w,
                        rec.rec_type,
                        active_req_id,
                        &rec.content,
                        io_timeout,
                    )
                    .await?;
                    if done {
                        stdin_eof_forwarded.store(true, Ordering::Release);
                        let _ = tokio::time::timeout(io_timeout, up_w.flush()).await;
                        return Ok::<bool, String>(true);
                    }
                    if aborted_mid {
                        let _ = tokio::time::timeout(io_timeout, up_w.flush()).await;
                        return Ok::<bool, String>(false);
                    }
                }
            };

            let s2c =
                relay_upstream_fcgi_response(&mut up_r, &mut cli_w, active_req_id, io_timeout);

            tokio::pin!(c2s);
            tokio::pin!(s2c);

            let can_keep_conn = tokio::select! {
                biased;
                c2s_res = &mut c2s => {
                    // Even if upstream stopped reading STDIN early (e.g. BrokenPipe), still
                    // drain its early FCGI_STDOUT + FCGI_END_REQUEST response back to the client,
                    // then close the client socket when c2s did not end cleanly.
                    let clean_end = c2s_res.unwrap_or(false);
                    s2c.await?;
                    clean_end
                }
                s2c_res = &mut s2c => {
                    s2c_res?;
                    stdin_eof_forwarded.load(Ordering::Acquire)
                }
            };

            if !can_keep_conn {
                return Ok(());
            }
        }

        if !client_keep_conn {
            return Ok(());
        }
    }
}

/// 2-hop `TrustedProxyExtractor` for FastCGI:
/// - ONLY when TCP `peer_ip` matches `trusted_proxies`, parse `FCGI_PARAMS["REMOTE_ADDR"]` and
///   evaluate `extract_client_ip_headers(remote_addr, &[HTTP_X_FORWARDED_FOR])`.
/// - Otherwise ignore `REMOTE_ADDR` & `HTTP_X_FORWARDED_FOR`, keep `client_ip = peer_ip`, and flag
///   `UntrustedClaim` + `runtime.set_degraded_reason(...)` if an internal/loopback peer sent them.
pub fn resolve_fastcgi_client_ip(
    trusted_proxies: &xdr_proto::TrustedProxyExtractor,
    peer_ip: IpAddr,
    params: &BTreeMap<String, String>,
    runtime: &RaspRuntime,
) -> ClientIpResult {
    let xff_opt = params
        .get("HTTP_X_FORWARDED_FOR")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let remote_opt = params
        .get("REMOTE_ADDR")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    let res = if trusted_proxies.is_trusted(peer_ip) {
        let xff_slice: Vec<&str> = xff_opt.into_iter().collect();
        match remote_opt {
            Some(remote_raw) => match remote_raw.parse::<IpAddr>() {
                Ok(remote_ip) => trusted_proxies.extract_client_ip_headers(remote_ip, &xff_slice),
                Err(_) => {
                    let mut claims = vec![remote_raw];
                    if let Some(x) = xff_opt {
                        claims.push(x);
                    }
                    ClientIpResult {
                        client_ip: peer_ip,
                        trust: IpTrust::UntrustedClaim,
                        untrusted_xff_claim: Some(sanitize_xff_claim(&claims)),
                    }
                }
            },
            None => trusted_proxies.extract_client_ip_headers(peer_ip, &xff_slice),
        }
    } else {
        let mut claims: Vec<&str> = Vec::new();
        if let Some(xff) = xff_opt {
            claims.push(xff);
        }
        if let Some(remote_raw) = remote_opt {
            let same_as_peer = remote_raw
                .parse::<IpAddr>()
                .ok()
                .is_some_and(|ip| canonicalize_ip(ip) == canonicalize_ip(peer_ip));
            if !same_as_peer {
                claims.push(remote_raw);
            }
        }
        trusted_proxies.extract_client_ip_headers(peer_ip, &claims)
    };

    if res.trust == IpTrust::UntrustedClaim && trusted_proxies.is_empty() {
        runtime.set_degraded_reason("untrusted_xff_proxy_unconfigured");
    }
    res
}

fn inspect_fcgi_uri_fields(
    raw_path: &str,
    kv: &BTreeMap<String, String>,
) -> Option<crate::uri_guard::UriTraversalFinding> {
    if let Some(finding) = inspect_http_uri_path(raw_path) {
        return Some(finding);
    }
    for key in ["DOCUMENT_URI", "SCRIPT_NAME", "PATH_INFO"] {
        if let Some(val) = kv.get(key).filter(|s| !s.is_empty())
            && let Some(finding) = inspect_http_uri_path(val)
        {
            return Some(finding);
        }
    }
    None
}

fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
    }
}

fn extract_fcgi_uri(kv: &BTreeMap<String, String>) -> (String, String, String) {
    let raw_uri = kv
        .get("REQUEST_URI")
        .filter(|s| !s.is_empty())
        .or_else(|| kv.get("DOCUMENT_URI").filter(|s| !s.is_empty()))
        .or_else(|| kv.get("SCRIPT_NAME").filter(|s| !s.is_empty()))
        .map(String::as_str)
        .unwrap_or("/");
    let (raw_path, uri_query) = match raw_uri.split_once('?') {
        Some((p, q)) => (p, q),
        None => (raw_uri, ""),
    };
    let raw_path = if raw_path.is_empty() { "/" } else { raw_path };
    let query = kv
        .get("QUERY_STRING")
        .filter(|s| !s.is_empty())
        .map(String::as_str)
        .unwrap_or(uri_query);
    let route = canonicalize_route(raw_path);
    (raw_path.to_string(), route, query.to_string())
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
fn record_fcgi_gateway_event(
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
        && !trimmed_method.eq_ignore_ascii_case("FASTCGI")
        && !trimmed_method.eq_ignore_ascii_case("MYSQL")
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
        activity_name: "gateway_fastcgi".to_string(),
        rule_id: rule_id.to_string(),
        action: action.to_string(),
        message: message.to_string(),
        dedup_key,
        extra_attrs,
    });
}

async fn handle_management_record<W: AsyncWrite + Unpin>(
    writer: &mut W,
    rec: &FcgiRecord,
    max_conns: usize,
    io_timeout: Duration,
) -> Result<(), String> {
    if rec.rec_type == FCGI_GET_VALUES {
        let requested = parse_fcgi_params(&rec.content)?;
        let mut resp = Vec::new();
        let max_str = max_conns.to_string();
        for key in requested.keys() {
            match key.as_str() {
                "FCGI_MAX_CONNS" => encode_fcgi_kv(&mut resp, "FCGI_MAX_CONNS", &max_str),
                "FCGI_MAX_REQS" => encode_fcgi_kv(&mut resp, "FCGI_MAX_REQS", &max_str),
                "FCGI_MPXS_CONNS" => encode_fcgi_kv(&mut resp, "FCGI_MPXS_CONNS", "0"),
                _ => {}
            }
        }
        write_fcgi_record(writer, FCGI_GET_VALUES_RESULT, 0, &resp, io_timeout).await?;
        let _ = tokio::time::timeout(io_timeout, writer.flush()).await;
    } else {
        let body = [rec.rec_type, 0, 0, 0, 0, 0, 0, 0];
        write_fcgi_record(writer, FCGI_UNKNOWN_TYPE, 0, &body, io_timeout).await?;
        let _ = tokio::time::timeout(io_timeout, writer.flush()).await;
    }
    Ok(())
}

async fn relay_upstream_fcgi_response<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    upstream: &mut R,
    client: &mut W,
    active_req_id: u16,
    io_timeout: Duration,
) -> Result<(), String> {
    loop {
        let Some(rec) = read_fcgi_record_opt(upstream, io_timeout).await? else {
            return Ok(());
        };
        let is_end = rec.rec_type == FCGI_END_REQUEST && rec.req_id == active_req_id;
        write_fcgi_record(client, rec.rec_type, rec.req_id, &rec.content, io_timeout).await?;
        if is_end {
            let _ = tokio::time::timeout(io_timeout, client.flush()).await;
            return Ok(());
        }
    }
}

/// Reads a single FastCGI 1.0 record, returning `Ok(None)` on clean EOF at record boundary.
pub async fn read_fcgi_record_opt<R: AsyncRead + Unpin>(
    reader: &mut R,
    io_timeout: Duration,
) -> Result<Option<FcgiRecord>, String> {
    let mut hdr = [0u8; 8];
    let first = tokio::time::timeout(io_timeout, reader.read(&mut hdr[..1]))
        .await
        .map_err(|_| "FastCGI header read timeout".to_string())?
        .map_err(|e| format!("FastCGI read error: {e}"))?;
    if first == 0 {
        return Ok(None);
    }
    tokio::time::timeout(io_timeout, reader.read_exact(&mut hdr[1..]))
        .await
        .map_err(|_| "FastCGI header continuation timeout".to_string())?
        .map_err(|e| format!("FastCGI truncated header: {e}"))?;

    if hdr[0] != FCGI_VERSION_1 {
        return Err(format!("unsupported FastCGI version {}", hdr[0]));
    }
    let rec_type = hdr[1];
    let req_id = u16::from_be_bytes([hdr[2], hdr[3]]);
    let content_len = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
    let padding_len = hdr[6] as usize;

    let mut content = vec![0u8; content_len];
    if content_len > 0 {
        tokio::time::timeout(io_timeout, reader.read_exact(&mut content))
            .await
            .map_err(|_| "FastCGI content read timeout".to_string())?
            .map_err(|e| format!("FastCGI content read error: {e}"))?;
    }
    if padding_len > 0 {
        let mut pad = [0u8; 256];
        tokio::time::timeout(io_timeout, reader.read_exact(&mut pad[..padding_len]))
            .await
            .map_err(|_| "FastCGI padding read timeout".to_string())?
            .map_err(|e| format!("FastCGI padding read error: {e}"))?;
    }
    Ok(Some(FcgiRecord {
        rec_type,
        req_id,
        content,
    }))
}

/// Writes a FastCGI 1.0 record (splitting payloads > 65535 bytes into sequential records).
pub async fn write_fcgi_record<W: AsyncWrite + Unpin>(
    writer: &mut W,
    rec_type: u8,
    req_id: u16,
    mut content: &[u8],
    io_timeout: Duration,
) -> Result<(), String> {
    let mut first = true;
    while first || !content.is_empty() {
        first = false;
        let chunk_len = content.len().min(65535);
        let (chunk, rest) = content.split_at(chunk_len);
        let mut hdr = [0u8; 8];
        hdr[0] = FCGI_VERSION_1;
        hdr[1] = rec_type;
        hdr[2..4].copy_from_slice(&req_id.to_be_bytes());
        hdr[4..6].copy_from_slice(&(chunk_len as u16).to_be_bytes());
        tokio::time::timeout(io_timeout, writer.write_all(&hdr))
            .await
            .map_err(|_| "FastCGI write timeout".to_string())?
            .map_err(|e| format!("FastCGI write error: {e}"))?;
        if !chunk.is_empty() {
            tokio::time::timeout(io_timeout, writer.write_all(chunk))
                .await
                .map_err(|_| "FastCGI payload write timeout".to_string())?
                .map_err(|e| format!("FastCGI payload write error: {e}"))?;
        }
        content = rest;
    }
    Ok(())
}

async fn write_fcgi_end_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    req_id: u16,
    app_status: u32,
    protocol_status: u8,
    io_timeout: Duration,
) -> Result<(), String> {
    let mut body = [0u8; 8];
    body[0..4].copy_from_slice(&app_status.to_be_bytes());
    body[4] = protocol_status;
    write_fcgi_record(writer, FCGI_END_REQUEST, req_id, &body, io_timeout).await?;
    let _ = tokio::time::timeout(io_timeout, writer.flush()).await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn write_fcgi_inline_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    req_id: u16,
    status: u16,
    reason: &str,
    action: &str,
    rule_id: &str,
    ioa_id: &str,
    error_msg: &str,
    io_timeout: Duration,
) -> Result<(), String> {
    let req_id = if req_id == 0 { 1 } else { req_id };
    let body = serde_json::json!({
        "error": error_msg,
        "action": action,
        "rule_id": rule_id,
        "ioa_id": ioa_id,
    })
    .to_string();

    let mut payload = String::with_capacity(256 + body.len());
    payload.push_str(&format!("Status: {status} {reason}\r\n"));
    payload.push_str("Content-Type: application/json; charset=utf-8\r\n");
    payload.push_str(&format!("X-XDR-RASP-Action: {action}\r\n"));
    if !rule_id.is_empty() {
        payload.push_str(&format!("X-XDR-RASP-Rule: {rule_id}\r\n"));
    }
    if !ioa_id.is_empty() {
        payload.push_str(&format!("X-XDR-RASP-IOA: {ioa_id}\r\n"));
    }
    payload.push_str("\r\n");
    payload.push_str(&body);
    payload.push('\n');

    write_fcgi_record(writer, FCGI_STDOUT, req_id, payload.as_bytes(), io_timeout).await?;
    write_fcgi_record(writer, FCGI_STDOUT, req_id, &[], io_timeout).await?;
    write_fcgi_end_request(writer, req_id, 0, FCGI_REQUEST_COMPLETE, io_timeout).await
}

/// Parses concatenated FastCGI name-value pairs strictly, rejecting truncated or
/// malformed VLQ lengths and trailing unread bytes.
pub fn parse_fcgi_params(data: &[u8]) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let mut i = 0usize;
    while i < data.len() {
        let Some((name_len, adv1)) = read_fcgi_varlen(&data[i..]) else {
            return Err(format!("truncated FastCGI param name length at offset {i}"));
        };
        i += adv1;
        let Some((val_len, adv2)) = read_fcgi_varlen(&data[i..]) else {
            return Err(format!(
                "truncated FastCGI param value length at offset {i}"
            ));
        };
        i += adv2;
        let Some(end) = i
            .checked_add(name_len)
            .and_then(|mid| mid.checked_add(val_len))
        else {
            return Err(format!("FastCGI param length overflow at offset {i}"));
        };
        if end > data.len() {
            return Err(format!(
                "truncated FastCGI param body at offset {i}: need {end} bytes, have {}",
                data.len()
            ));
        }
        let name = String::from_utf8_lossy(&data[i..i + name_len]).into_owned();
        let val = String::from_utf8_lossy(&data[i + name_len..end]).into_owned();
        i = end;
        out.insert(name, val);
    }
    Ok(out)
}

/// Encodes a single FastCGI name-value pair into `out`.
pub fn encode_fcgi_kv(out: &mut Vec<u8>, name: &str, val: &str) {
    write_fcgi_varlen(out, name.len());
    write_fcgi_varlen(out, val.len());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(val.as_bytes());
}

fn read_fcgi_varlen(b: &[u8]) -> Option<(usize, usize)> {
    let &first = b.first()?;
    if first & 0x80 == 0 {
        Some((first as usize, 1))
    } else if b.len() >= 4 {
        let v = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) & 0x7fff_ffff;
        Some((v as usize, 4))
    } else {
        None
    }
}

fn write_fcgi_varlen(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else {
        let v = (len as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    }
}

fn status_text(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        403 => "Forbidden",
        413 => "Payload Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Forbidden",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_fcgi_params_rejects_malformed_vlq_and_truncated_bodies() {
        let mut valid = Vec::new();
        encode_fcgi_kv(&mut valid, "REQUEST_METHOD", "POST");
        encode_fcgi_kv(&mut valid, "CONTENT_TYPE", "application/json");
        let parsed = parse_fcgi_params(&valid).unwrap();
        assert_eq!(
            parsed.get("REQUEST_METHOD").map(String::as_str),
            Some("POST")
        );
        assert_eq!(
            parsed.get("CONTENT_TYPE").map(String::as_str),
            Some("application/json")
        );

        // Truncated 4-byte VLQ name length
        assert!(parse_fcgi_params(&[0x80, 0x00]).is_err());
        // Missing value length byte
        assert!(parse_fcgi_params(&[0x03]).is_err());
        // Truncated 4-byte VLQ value length
        assert!(parse_fcgi_params(&[0x03, 0x80, 0x00]).is_err());
        // Declared lengths exceed buffer
        assert!(parse_fcgi_params(&[0x03, 0x04, b'a', b'b', b'c', b'1']).is_err());
        // Valid pair followed by trailing malformed byte
        let mut trailing = valid.clone();
        trailing.push(0x80);
        assert!(parse_fcgi_params(&trailing).is_err());
    }
}
