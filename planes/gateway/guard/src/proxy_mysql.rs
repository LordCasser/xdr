//! MySQL / MariaDB wire-protocol proxy with `HandshakeV10` capability scrubbing,
//! strict client `seq = 1` capability enforcement (rejecting `CLIENT_COMPRESS`, `CLIENT_SSL`,
//! `CLIENT_ZSTD_COMPRESSION_ALGORITHM`, `CLIENT_QUERY_ATTRIBUTES`, or missing `CLIENT_PROTOCOL_41`),
//! multi-round auth state machine (including `COM_CHANGE_USER` re-entry), synchronized client
//! writes, bounded multi-packet reassembly (`0xffffff` + dynamic `last_seq + 1`), DSSE workload
//! isolation (`#1290`), and real `SqlDialect::MySql` lexical inspection (`OCSF 6002`, `#1142`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore, watch};
use xdr_appsec_engine::{
    AppProtectionMode, ClientIpTrust, OCSF_CLASS_RASP_DETECTION, RequestContext, SinkPayload,
    SqlDialect, VerdictAction,
};
use xdr_appsec_ffi::{GatewaySecurityEvent, RaspRuntime};

use crate::config::GuardConfig;
use crate::trace::{extract_mysql_traceparent, generate_traceparent};

/// MySQL / MariaDB client capability flags (4-byte LE bitmask).
pub const CLIENT_MYSQL: u32 = 0x0000_0001;
pub const CLIENT_COMPRESS: u32 = 0x0000_0020;
pub const CLIENT_PROTOCOL_41: u32 = 0x0000_0200;
pub const CLIENT_SSL: u32 = 0x0000_0800;
pub const CLIENT_ZSTD_COMPRESSION_ALGORITHM: u32 = 0x0400_0000;
pub const CLIENT_QUERY_ATTRIBUTES: u32 = 0x0800_0000;
/// MariaDB extended capability flag (`1 << 33` = `0x0000_0002` in the 32-bit extended capability
/// word at `pos + 27..pos + 31` when `CLIENT_MYSQL` is clear).
pub const MARIADB_CLIENT_COM_MULTI: u32 = 0x0000_0002;

/// Mask of capabilities that MUST be cleared from server `HandshakeV10` and rejected in client
/// `HandshakeResponse41` / `SSLRequest` so the wire stream can never switch into compressed,
/// opaque TLS, or query-attribute framing blind spots.
pub const FORBIDDEN_CLIENT_CAPS: u32 =
    CLIENT_COMPRESS | CLIENT_SSL | CLIENT_ZSTD_COMPRESSION_ALGORITHM | CLIENT_QUERY_ATTRIBUTES;

pub const COM_QUIT: u8 = 0x01;
pub const COM_INIT_DB: u8 = 0x02;
pub const COM_QUERY: u8 = 0x03;
pub const COM_PING: u8 = 0x0e;
pub const COM_CHANGE_USER: u8 = 0x11;
pub const COM_STMT_PREPARE: u8 = 0x16;
pub const COM_MULTI: u8 = 0xfe;

pub const MYSQL_ERR_HANDSHAKE: u16 = 1043;
pub const MYSQL_ERR_SQL_BLOCKED: u16 = 1142;
pub const MYSQL_ERR_PACKET_TOO_LARGE: u16 = 1153;
pub const MYSQL_ERR_WORKLOAD_ISOLATED: u16 = 1290;

pub const MYSQL_MAX_PACKET_LEN: usize = 0x00ff_ffff;
const MAX_HANDSHAKE_PACKET_BYTES: usize = 1024 * 1024;
const STREAM_BUF_BYTES: usize = 16 * 1024;
const MAX_REJECT_TASKS: usize = 32;
const REJECT_WRITE_TIMEOUT: Duration = Duration::from_millis(200);

/// Runs the MySQL / MariaDB wire proxy on `cfg.listen_addr` until `shutdown_rx` becomes `true`.
pub async fn run_mysql_proxy(
    cfg: Arc<GuardConfig>,
    runtime: Arc<RaspRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let listener = TcpListener::bind(&cfg.listen_addr)
        .await
        .map_err(|e| format!("bind MySQL listener {} failed: {e}", cfg.listen_addr))?;
    serve_mysql_listener(listener, cfg, runtime, shutdown_rx).await
}

/// Serves MySQL / MariaDB proxy connections from an already-bound [`TcpListener`].
pub async fn serve_mysql_listener(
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
                        eprintln!("xdr-gateway-guard(mysql) accept error: {e}");
                        continue;
                    }
                };
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    if let Ok(rpermit) = reject_sem.clone().try_acquire_owned() {
                        tokio::spawn(async move {
                            let _rpermit = rpermit;
                            let mut s = stream;
                            let _ = tokio::time::timeout(
                                REJECT_WRITE_TIMEOUT,
                                write_mysql_err_packet(
                                    &mut s,
                                    0,
                                    1040,
                                    "08004",
                                    "XDR gateway: too many connections",
                                ),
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
                    let _ = handle_mysql_conn(stream, peer_addr, cfg_c, rt_c).await;
                });
            }
        }
    }
}

/// Scrubs forbidden capability bits (`CLIENT_COMPRESS`, `CLIENT_SSL`,
/// `CLIENT_ZSTD_COMPRESSION_ALGORITHM`, `CLIENT_QUERY_ATTRIBUTES`, and MariaDB
/// `MARIADB_CLIENT_COM_MULTI` when `CLIENT_MYSQL` is clear) from a MySQL/MariaDB
/// `HandshakeV10` payload in place.
///
/// Layout (MySQL / MariaDB `Protocol::HandshakeV10`):
/// - `[0]`: `0x0a` protocol version
/// - `[1..nul]`: NUL-terminated server version string
/// - `[pos..pos+4]`: connection_id
/// - `[pos+4..pos+12]`: auth_plugin_data_part_1 (8 bytes)
/// - `[pos+12]`: filler (`0x00`)
/// - `[pos+13..pos+15]`: `cap_lo` (u16 LE) -> clear `0x0020 | 0x0800`
/// - `[pos+15]`: character_set (1 byte)
/// - `[pos+16..pos+18]`: status_flags (2 bytes)
/// - `[pos+18..pos+20]`: `cap_hi` (u16 LE) -> clear `0x0400 | 0x0800`
/// - `[pos+20]`: `auth_plugin_data_len` (1 byte)
/// - `[pos+21..pos+27]`: reserved filler (6 bytes)
/// - `[pos+27..pos+31]`: MariaDB extended capabilities (u32 LE, present when `CLIENT_MYSQL`
///   `0x0001` in `cap_lo` is clear) -> clear `MARIADB_CLIENT_COM_MULTI` (`0x0000_0002`)
pub fn scrub_handshake_v10(payload: &mut [u8]) -> Result<(), String> {
    if payload.first() != Some(&0x0a) {
        return Err(format!(
            "unexpected MySQL handshake protocol byte {:?}",
            payload.first()
        ));
    }
    let Some(rel_nul) = payload[1..].iter().position(|&b| b == 0) else {
        return Err("HandshakeV10 missing NUL-terminated server version".to_string());
    };
    let pos = 1 + rel_nul + 1;
    let mut client_mysql_clear = false;
    if payload.len() >= pos + 15 {
        let mut cap_lo = u16::from_le_bytes([payload[pos + 13], payload[pos + 14]]);
        client_mysql_clear = (cap_lo & (CLIENT_MYSQL as u16)) == 0;
        cap_lo &= !((CLIENT_COMPRESS | CLIENT_SSL) as u16);
        payload[pos + 13..pos + 15].copy_from_slice(&cap_lo.to_le_bytes());
    }
    if payload.len() >= pos + 20 {
        let mut cap_hi = u16::from_le_bytes([payload[pos + 18], payload[pos + 19]]);
        cap_hi &= !(((CLIENT_ZSTD_COMPRESSION_ALGORITHM | CLIENT_QUERY_ATTRIBUTES) >> 16) as u16);
        payload[pos + 18..pos + 20].copy_from_slice(&cap_hi.to_le_bytes());
    }
    if client_mysql_clear && payload.len() >= pos + 31 {
        let mut ext_caps = u32::from_le_bytes([
            payload[pos + 27],
            payload[pos + 28],
            payload[pos + 29],
            payload[pos + 30],
        ]);
        ext_caps &= !MARIADB_CLIENT_COM_MULTI;
        payload[pos + 27..pos + 31].copy_from_slice(&ext_caps.to_le_bytes());
    }
    Ok(())
}

/// Validates the 4-byte LE client capabilities sent in packet `seq = 1`.
pub fn validate_client_capabilities(caps: u32) -> Result<(), &'static str> {
    if (caps & CLIENT_PROTOCOL_41) == 0 {
        return Err("CLIENT_PROTOCOL_41 is required");
    }
    if (caps & CLIENT_SSL) != 0 {
        return Err("CLIENT_SSL / SSLRequest upgrade is forbidden");
    }
    if (caps & CLIENT_COMPRESS) != 0 {
        return Err("CLIENT_COMPRESS is forbidden");
    }
    if (caps & CLIENT_ZSTD_COMPRESSION_ALGORITHM) != 0 {
        return Err("CLIENT_ZSTD_COMPRESSION_ALGORITHM is forbidden");
    }
    if (caps & CLIENT_QUERY_ATTRIBUTES) != 0 {
        return Err("CLIENT_QUERY_ATTRIBUTES is forbidden");
    }
    Ok(())
}

async fn handle_mysql_conn(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    cfg: Arc<GuardConfig>,
    runtime: Arc<RaspRuntime>,
) -> Result<(), String> {
    let _ = client.set_nodelay(true);
    let io_timeout = cfg.io_timeout;
    let client_ip = peer_addr.ip().to_string();

    let mut upstream =
        match tokio::time::timeout(io_timeout, TcpStream::connect(&cfg.upstream_addr)).await {
            Ok(Ok(s)) => s,
            _ => {
                let _ = write_mysql_err_packet(
                    &mut client,
                    0,
                    2003,
                    "HY000",
                    "XDR gateway: upstream database unreachable",
                )
                .await;
                return Ok(());
            }
        };
    let _ = upstream.set_nodelay(true);

    // 1. Server Initial Greeting (`HandshakeV10`, seq = 0) with 4-bit capability scrubbing.
    let Some((srv_seq, mut greeting)) =
        read_mysql_packet_bounded(&mut upstream, MAX_HANDSHAKE_PACKET_BYTES, Some(io_timeout))
            .await?
    else {
        return Ok(());
    };
    if greeting.first() == Some(&0xff) {
        // Server rejected connection immediately with ERR_Packet; relay and close.
        write_mysql_packet(&mut client, srv_seq, &greeting, Some(io_timeout)).await?;
        return Ok(());
    }
    if scrub_handshake_v10(&mut greeting).is_err() {
        let _ = write_mysql_err_packet(
            &mut client,
            0,
            MYSQL_ERR_HANDSHAKE,
            "08S01",
            "XDR gateway: invalid upstream HandshakeV10",
        )
        .await;
        return Ok(());
    }
    write_mysql_packet(&mut client, srv_seq, &greeting, Some(io_timeout)).await?;

    // 2. Client `seq = 1` Enforcement (`HandshakeResponse41` / `SSLRequest`).
    let Some((cli_seq, cli_handshake)) =
        read_mysql_packet_bounded(&mut client, MAX_HANDSHAKE_PACKET_BYTES, Some(io_timeout))
            .await?
    else {
        return Ok(());
    };
    if cli_seq != 1 || cli_handshake.len() < 4 {
        record_mysql_gateway_event(
            &runtime,
            "protocol_guard",
            "gateway.mysql.invalid_handshake",
            "block_request",
            4,
            "client sent invalid HandshakeResponse41 header or sequence number",
            &client_ip,
            "/mysql/handshake",
            None,
            None,
        );
        let _ = write_mysql_err_packet(
            &mut client,
            cli_seq.wrapping_add(1),
            MYSQL_ERR_HANDSHAKE,
            "08S01",
            "XDR gateway: malformed MySQL handshake response",
        )
        .await;
        return Ok(());
    }
    let client_caps = u32::from_le_bytes([
        cli_handshake[0],
        cli_handshake[1],
        cli_handshake[2],
        cli_handshake[3],
    ]);
    if let Err(reason) = validate_client_capabilities(client_caps) {
        let rule_id = if (client_caps & CLIENT_PROTOCOL_41) == 0 {
            "gateway.mysql.protocol_downgrade"
        } else {
            "gateway.mysql.forbidden_capability"
        };
        record_mysql_gateway_event(
            &runtime,
            "protocol_guard",
            rule_id,
            "block_request",
            4,
            &format!("rejected client handshake (caps=0x{client_caps:08x}): {reason}"),
            &client_ip,
            "/mysql/handshake",
            None,
            None,
        );
        let _ = write_mysql_err_packet(
            &mut client,
            2,
            MYSQL_ERR_HANDSHAKE,
            "08S01",
            &format!("XDR gateway rejected handshake: {reason}"),
        )
        .await;
        return Ok(());
    }
    write_mysql_packet(&mut upstream, cli_seq, &cli_handshake, Some(io_timeout)).await?;

    // 3. Full Auth-Phase State Machine (`AuthSwitchRequest` 0xfe / `AuthMoreData` 0x01 until `OK` 0x00 / `ERR` 0xff).
    if !run_initial_auth_phase(&mut client, &mut upstream, io_timeout).await? {
        return Ok(());
    }

    // 4. Command Phase with synchronized `client_writer` and `COM_CHANGE_USER` auth re-entry.
    let (mut cli_r, cli_w_raw) = client.into_split();
    let (up_r, mut up_w) = upstream.into_split();
    let cli_w = Arc::new(Mutex::new(cli_w_raw));

    let in_change_user_auth = Arc::new(AtomicBool::new(false));
    let auth_failed = Arc::new(AtomicBool::new(false));
    let (auth_tx, mut auth_rx) = watch::channel(0u64);

    let s2c_writer = Arc::clone(&cli_w);
    let s2c_in_auth = Arc::clone(&in_change_user_auth);
    let s2c_auth_failed = Arc::clone(&auth_failed);
    let mut s2c_task = tokio::spawn(async move {
        let _ = relay_s2c_packets(up_r, s2c_writer, s2c_in_auth, s2c_auth_failed, auth_tx).await;
    });

    let c2s_fut = run_c2s_command_phase(
        &mut cli_r,
        Arc::clone(&cli_w),
        &mut up_w,
        &cfg,
        &runtime,
        &client_ip,
        Arc::clone(&in_change_user_auth),
        Arc::clone(&auth_failed),
        &mut auth_rx,
    );

    tokio::select! {
        c2s_res = c2s_fut => {
            s2c_task.abort();
            let _ = s2c_task.await;
            c2s_res
        }
        _ = &mut s2c_task => {
            Ok(())
        }
    }
}

async fn run_initial_auth_phase(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    io_timeout: Duration,
) -> Result<bool, String> {
    for _round in 0..32 {
        let Some((srv_seq, srv_payload)) =
            read_mysql_packet_bounded(upstream, MAX_HANDSHAKE_PACKET_BYTES, Some(io_timeout))
                .await?
        else {
            return Ok(false);
        };
        write_mysql_packet(client, srv_seq, &srv_payload, Some(io_timeout)).await?;

        match srv_payload.first().copied() {
            Some(0x00) => return Ok(true),
            Some(0xff) => return Ok(false),
            Some(0x01) if srv_payload.len() == 2 && srv_payload[1] == 0x03 => {
                // MySQL `caching_sha2_password` fast_auth_success: server immediately sends OK_Packet next.
                continue;
            }
            Some(0xfe) | Some(0x01) => {
                let Some((cli_seq, cli_payload)) =
                    read_mysql_packet_bounded(client, MAX_HANDSHAKE_PACKET_BYTES, Some(io_timeout))
                        .await?
                else {
                    return Ok(false);
                };
                write_mysql_packet(upstream, cli_seq, &cli_payload, Some(io_timeout)).await?;
            }
            _ => return Ok(false),
        }
    }
    Ok(false)
}

async fn relay_s2c_packets(
    mut up_r: OwnedReadHalf,
    cli_w: Arc<Mutex<OwnedWriteHalf>>,
    in_change_user_auth: Arc<AtomicBool>,
    auth_failed: Arc<AtomicBool>,
    auth_tx: watch::Sender<u64>,
) -> Result<(), String> {
    let mut auth_gen: u64 = 0;
    let mut stream_buf = vec![0u8; STREAM_BUF_BYTES];

    loop {
        let Some((pkt_len, seq)) = read_mysql_header_opt(&mut up_r, None).await? else {
            return Ok(());
        };
        let hdr = encode_mysql_header(pkt_len, seq);

        let first_byte = if pkt_len <= 64 * 1024 {
            let mut payload = vec![0u8; pkt_len];
            if pkt_len > 0 {
                up_r.read_exact(&mut payload)
                    .await
                    .map_err(|e| format!("S2C read payload failed: {e}"))?;
            }
            let first = payload.first().copied();
            let mut w = cli_w.lock().await;
            w.write_all(&hdr)
                .await
                .map_err(|e| format!("S2C write hdr failed: {e}"))?;
            if !payload.is_empty() {
                w.write_all(&payload)
                    .await
                    .map_err(|e| format!("S2C write payload failed: {e}"))?;
            }
            let _ = w.flush().await;
            first
        } else {
            let mut w = cli_w.lock().await;
            w.write_all(&hdr)
                .await
                .map_err(|e| format!("S2C write large hdr failed: {e}"))?;
            let mut remaining = pkt_len;
            let mut first = None;
            while remaining > 0 {
                let to_read = remaining.min(stream_buf.len());
                up_r.read_exact(&mut stream_buf[..to_read])
                    .await
                    .map_err(|e| format!("S2C stream payload failed: {e}"))?;
                if first.is_none() {
                    first = Some(stream_buf[0]);
                }
                w.write_all(&stream_buf[..to_read])
                    .await
                    .map_err(|e| format!("S2C write stream chunk failed: {e}"))?;
                remaining -= to_read;
            }
            let _ = w.flush().await;
            first
        };

        if in_change_user_auth.load(Ordering::Acquire) {
            match first_byte {
                Some(0x00) => {
                    in_change_user_auth.store(false, Ordering::Release);
                    auth_gen = auth_gen.saturating_add(1);
                    let _ = auth_tx.send(auth_gen);
                }
                Some(0xff) => {
                    auth_failed.store(true, Ordering::Release);
                    in_change_user_auth.store(false, Ordering::Release);
                    auth_gen = auth_gen.saturating_add(1);
                    let _ = auth_tx.send(auth_gen);
                }
                _ => {}
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_c2s_command_phase(
    cli_r: &mut OwnedReadHalf,
    cli_w: Arc<Mutex<OwnedWriteHalf>>,
    up_w: &mut OwnedWriteHalf,
    cfg: &GuardConfig,
    runtime: &RaspRuntime,
    client_ip: &str,
    in_change_user_auth: Arc<AtomicBool>,
    auth_failed: Arc<AtomicBool>,
    auth_rx: &mut watch::Receiver<u64>,
) -> Result<(), String> {
    let io_timeout = cfg.io_timeout;
    let max_packet = cfg.max_inspect_packet_bytes;
    let mut pending_hdr: Option<[u8; 4]> = None;

    loop {
        let (first_len, first_seq) = if let Some(hdr) = pending_hdr.take() {
            let pkt_len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
            (pkt_len, hdr[3])
        } else {
            let Some(h) = read_mysql_header_opt(cli_r, None).await? else {
                return Ok(());
            };
            h
        };

        // Non-zero sequence numbers in command phase (e.g. LOCAL INFILE response) MUST still
        // obey DSSE workload isolation before streaming verbatim.
        if first_seq != 0 {
            if runtime.is_workload_isolated() {
                record_mysql_gateway_event(
                    runtime,
                    "workload_isolation",
                    "workload.circuit_isolated",
                    "circuit_isolated",
                    4,
                    "MySQL workload isolated by DSSE control plane",
                    client_ip,
                    "/mysql/stream",
                    None,
                    None,
                );
                let mut w = cli_w.lock().await;
                let _ = write_mysql_err_packet(
                    &mut *w,
                    first_seq.wrapping_add(1),
                    MYSQL_ERR_WORKLOAD_ISOLATED,
                    "HY000",
                    "XDR gateway: database workload temporarily isolated",
                )
                .await;
                return Ok(());
            }
            stream_single_packet(cli_r, up_w, first_len, first_seq, io_timeout).await?;
            continue;
        }

        // Reassemble logical command across multi-packet (`0xffffff`) continuations within `max_packet`.
        let mode = runtime.protection_mode();
        let mut raw_packets: Vec<(u8, Vec<u8>)> = Vec::new();
        let mut logical_payload: Vec<u8> = Vec::new();
        let mut total_bytes: usize = 0;
        let mut cur_len = first_len;
        let mut cur_seq = first_seq;
        let mut last_client_seq: u8;
        let mut streamed_oversize_observe = false;

        loop {
            last_client_seq = cur_seq;
            if total_bytes.saturating_add(cur_len) > max_packet {
                let err_seq = last_client_seq.wrapping_add(1);
                // Check DSSE workload isolation BEFORE any ObserveOnly oversize streaming branch!
                if runtime.is_workload_isolated() {
                    record_mysql_gateway_event(
                        runtime,
                        "workload_isolation",
                        "workload.circuit_isolated",
                        "circuit_isolated",
                        4,
                        "MySQL workload isolated by DSSE control plane",
                        client_ip,
                        "/mysql/query",
                        None,
                        None,
                    );
                    let mut w = cli_w.lock().await;
                    let _ = write_mysql_err_packet(
                        &mut *w,
                        err_seq,
                        MYSQL_ERR_WORKLOAD_ISOLATED,
                        "HY000",
                        "XDR gateway: database workload temporarily isolated",
                    )
                    .await;
                    return Ok(());
                }
                if mode != AppProtectionMode::ObserveOnly {
                    record_mysql_gateway_event(
                        runtime,
                        "protocol_guard",
                        "gateway.mysql.packet_too_large",
                        "block_request",
                        3,
                        &format!(
                            "MySQL command length {} exceeds max_inspect_packet_bytes {max_packet}",
                            total_bytes.saturating_add(cur_len)
                        ),
                        client_ip,
                        "/mysql/query",
                        None,
                        None,
                    );
                    let mut w = cli_w.lock().await;
                    let _ = write_mysql_err_packet(
                        &mut *w,
                        err_seq,
                        MYSQL_ERR_PACKET_TOO_LARGE,
                        "08S01",
                        "XDR gateway: packet exceeds max_inspect_packet_bytes",
                    )
                    .await;
                    // Close connection immediately so unread remainder never desyncs framing.
                    return Ok(());
                }

                // `observe_only` mode: record audit event and stream remainder in constant memory.
                record_mysql_gateway_event(
                    runtime,
                    "protocol_guard",
                    "gateway.mysql.packet_too_large",
                    "would_block",
                    2,
                    &format!(
                        "MySQL command exceeds max_inspect_packet_bytes {max_packet}; streaming in observe_only mode"
                    ),
                    client_ip,
                    "/mysql/query",
                    None,
                    None,
                );
                for (seq, chunk) in &raw_packets {
                    write_mysql_packet(up_w, *seq, chunk, Some(io_timeout)).await?;
                }
                stream_single_packet(cli_r, up_w, cur_len, cur_seq, io_timeout).await?;
                while cur_len == MYSQL_MAX_PACKET_LEN {
                    let Some((next_len, next_seq)) =
                        read_mysql_header_opt(cli_r, Some(io_timeout)).await?
                    else {
                        return Ok(());
                    };
                    stream_single_packet(cli_r, up_w, next_len, next_seq, io_timeout).await?;
                    cur_len = next_len;
                }
                let _ = up_w.flush().await;
                streamed_oversize_observe = true;
                break;
            }

            let mut chunk = vec![0u8; cur_len];
            if cur_len > 0 {
                tokio::time::timeout(io_timeout, cli_r.read_exact(&mut chunk))
                    .await
                    .map_err(|_| "MySQL packet read timeout".to_string())?
                    .map_err(|e| format!("MySQL packet read error: {e}"))?;
            }
            logical_payload.extend_from_slice(&chunk);
            raw_packets.push((cur_seq, chunk));
            total_bytes = total_bytes.saturating_add(cur_len);

            if cur_len < MYSQL_MAX_PACKET_LEN {
                break;
            }
            let Some((next_len, next_seq)) = read_mysql_header_opt(cli_r, Some(io_timeout)).await?
            else {
                return Ok(());
            };
            cur_len = next_len;
            cur_seq = next_seq;
        }

        if streamed_oversize_observe {
            continue;
        }

        let err_seq = last_client_seq.wrapping_add(1);
        if logical_payload.first() == Some(&COM_QUIT) {
            for (seq, chunk) in &raw_packets {
                write_mysql_packet(up_w, *seq, chunk, Some(io_timeout)).await?;
            }
            let _ = up_w.flush().await;
            return Ok(());
        }

        let cmd_path = logical_payload
            .first()
            .copied()
            .map(mysql_cmd_path)
            .unwrap_or_else(|| "/mysql/empty".to_string());

        // DSSE-only workload circuit isolation gate (`#1290`).
        if runtime.is_workload_isolated() {
            record_mysql_gateway_event(
                runtime,
                "workload_isolation",
                "workload.circuit_isolated",
                "circuit_isolated",
                4,
                "MySQL workload isolated by DSSE control plane",
                client_ip,
                &cmd_path,
                None,
                None,
            );
            let mut w = cli_w.lock().await;
            write_mysql_err_packet(
                &mut *w,
                err_seq,
                MYSQL_ERR_WORKLOAD_ISOLATED,
                "HY000",
                "XDR gateway: database workload temporarily isolated",
            )
            .await?;
            continue;
        }

        let Some(&cmd) = logical_payload.first() else {
            for (seq, chunk) in &raw_packets {
                write_mysql_packet(up_w, *seq, chunk, Some(io_timeout)).await?;
            }
            let _ = up_w.flush().await;
            continue;
        };

        // Block MariaDB `COM_MULTI (0xfe)` opaque multi-command batching in enforcing/compatible modes.
        if cmd == COM_MULTI {
            if mode != AppProtectionMode::ObserveOnly {
                record_mysql_gateway_event(
                    runtime,
                    "protocol_guard",
                    "gateway.mysql.forbidden_com_multi",
                    "block_request",
                    4,
                    "MariaDB COM_MULTI (0xfe) batching command is forbidden by gateway policy",
                    client_ip,
                    &cmd_path,
                    None,
                    None,
                );
                let mut w = cli_w.lock().await;
                write_mysql_err_packet(
                    &mut *w,
                    err_seq,
                    MYSQL_ERR_SQL_BLOCKED,
                    "42000",
                    "XDR gateway blocked forbidden MariaDB COM_MULTI command",
                )
                .await?;
                continue;
            }
            record_mysql_gateway_event(
                runtime,
                "protocol_guard",
                "gateway.mysql.forbidden_com_multi",
                "would_block",
                3,
                "MariaDB COM_MULTI (0xfe) batching command audited in observe_only mode",
                client_ip,
                &cmd_path,
                None,
                None,
            );
        }

        // Real `SqlDialect::MySql` lexical inspection on `COM_QUERY` and `COM_STMT_PREPARE`.
        if matches!(cmd, COM_QUERY | COM_STMT_PREPARE) && logical_payload.len() > 1 {
            let sql_text = String::from_utf8_lossy(&logical_payload[1..])
                .trim()
                .to_string();
            if !sql_text.is_empty() {
                let (trace_id, span_id) =
                    extract_mysql_traceparent(&sql_text).unwrap_or_else(|| {
                        let (_, tid, sid) = generate_traceparent();
                        (tid, sid)
                    });
                let req_ctx = RequestContext {
                    request_id: format!("gw-mysql-{}", uuid::Uuid::new_v4()),
                    trace_id: trace_id.clone(),
                    span_id: span_id.clone(),
                    client_ip: client_ip.to_string(),
                    peer_ip: client_ip.to_string(),
                    client_ip_trust: ClientIpTrust::DirectSocket,
                    method: "MYSQL".to_string(),
                    path: cmd_path.clone(),
                    route: cmd_path.clone(),
                    query: String::new(),
                    user_id: String::new(),
                    headers: Vec::new(),
                    param_values: Vec::new(),
                };
                let sink = SinkPayload::Sql {
                    dialect: SqlDialect::MySql,
                    query: sql_text,
                    parameterized: false,
                };
                let engine = runtime.engine_snapshot();
                let verdict = engine.evaluate_sink(Some(&req_ctx), &sink);
                match verdict.action {
                    VerdictAction::FailOpenBudget => {
                        runtime.record_budget_exceeded();
                        if engine.policy().mode != AppProtectionMode::ObserveOnly {
                            record_mysql_gateway_event(
                                runtime,
                                "protocol_guard",
                                "gateway.mysql.budget_exceeded",
                                "block_request",
                                4,
                                &verdict.detail,
                                client_ip,
                                &cmd_path,
                                Some((&trace_id, &span_id)),
                                Some((&verdict.ioa_id, &verdict.evidence)),
                            );
                            let mut w = cli_w.lock().await;
                            let _ = write_mysql_err_packet(
                                &mut *w,
                                err_seq,
                                MYSQL_ERR_PACKET_TOO_LARGE,
                                "08S01",
                                "XDR gateway: query evaluation exceeded fuel budget",
                            )
                            .await;
                            return Ok(());
                        }
                        record_mysql_gateway_event(
                            runtime,
                            "protocol_guard",
                            "gateway.mysql.budget_exceeded",
                            "would_block",
                            3,
                            &verdict.detail,
                            client_ip,
                            &cmd_path,
                            Some((&trace_id, &span_id)),
                            Some((&verdict.ioa_id, &verdict.evidence)),
                        );
                    }
                    VerdictAction::BlockRequest | VerdictAction::CircuitIsolated => {
                        let tag = if !verdict.ioa_id.is_empty() {
                            verdict.ioa_id.as_str()
                        } else if !verdict.rule_id.is_empty() {
                            verdict.rule_id.as_str()
                        } else {
                            "SQLI"
                        };
                        let sink_category = if verdict.action == VerdictAction::CircuitIsolated {
                            "workload_isolation"
                        } else {
                            "sql"
                        };
                        record_mysql_gateway_event(
                            runtime,
                            sink_category,
                            &verdict.rule_id,
                            verdict.enforcement_action,
                            4,
                            &verdict.detail,
                            client_ip,
                            &cmd_path,
                            Some((&trace_id, &span_id)),
                            Some((&verdict.ioa_id, &verdict.evidence)),
                        );
                        let mut w = cli_w.lock().await;
                        write_mysql_err_packet(
                            &mut *w,
                            err_seq,
                            MYSQL_ERR_SQL_BLOCKED,
                            "42000",
                            &format!("XDR gateway blocked SQL ({tag})"),
                        )
                        .await?;
                        continue;
                    }
                    VerdictAction::AuditWouldBlock => {
                        record_mysql_gateway_event(
                            runtime,
                            "sql",
                            &verdict.rule_id,
                            verdict.enforcement_action,
                            3,
                            &verdict.detail,
                            client_ip,
                            &cmd_path,
                            Some((&trace_id, &span_id)),
                            Some((&verdict.ioa_id, &verdict.evidence)),
                        );
                    }
                    VerdictAction::Allow => {}
                }
            }
        }

        // Re-enter Auth Phase when `COM_CHANGE_USER (0x11)` is sent.
        if cmd == COM_CHANGE_USER {
            let _ = auth_rx.borrow_and_update();
            auth_failed.store(false, Ordering::Release);
            in_change_user_auth.store(true, Ordering::Release);

            for (seq, chunk) in &raw_packets {
                write_mysql_packet(up_w, *seq, chunk, Some(io_timeout)).await?;
            }
            let _ = up_w.flush().await;

            // Relay any follow-up client auth continuation packets (`seq != 0`) via incremental
            // reads into `hdr_buf` (zero peek/yield busy-spinning) until S2C observes `OK_Packet`
            // (`0x00`) or `ERR_Packet` (`0xff`).
            let auth_deadline = tokio::time::Instant::now() + io_timeout;
            let mut hdr_buf = [0u8; 4];
            let mut hdr_filled: usize = 0;

            loop {
                if !in_change_user_auth.load(Ordering::Acquire) {
                    break;
                }
                tokio::select! {
                    biased;
                    changed = auth_rx.changed() => {
                        if changed.is_err() || !in_change_user_auth.load(Ordering::Acquire) {
                            break;
                        }
                    }
                    _ = tokio::time::sleep_until(auth_deadline) => {
                        return Err("COM_CHANGE_USER auth timeout".to_string());
                    }
                    read_res = cli_r.read(&mut hdr_buf[hdr_filled..]) => {
                        let n = read_res.map_err(|e| format!("COM_CHANGE_USER read failed: {e}"))?;
                        if n == 0 {
                            return Ok(());
                        }
                        hdr_filled += n;
                        if hdr_filled < 4 {
                            continue;
                        }
                        let auth_len = (hdr_buf[0] as usize)
                            | ((hdr_buf[1] as usize) << 8)
                            | ((hdr_buf[2] as usize) << 16);
                        let auth_seq = hdr_buf[3];
                        hdr_filled = 0;

                        // A `seq == 0` packet is a new command pipelined after server OK; wait
                        // bounded for S2C to clear the auth flag and hand `hdr_buf` to outer loop.
                        if auth_seq == 0 {
                            while in_change_user_auth.load(Ordering::Acquire) {
                                match tokio::time::timeout_at(auth_deadline, auth_rx.changed()).await {
                                    Ok(Ok(())) => {}
                                    _ => return Ok(()),
                                }
                            }
                            pending_hdr = Some(hdr_buf);
                            break;
                        }

                        if auth_len > MAX_HANDSHAKE_PACKET_BYTES {
                            return Err(format!(
                                "COM_CHANGE_USER auth packet length {auth_len} exceeds limit {MAX_HANDSHAKE_PACKET_BYTES}"
                            ));
                        }
                        let mut auth_payload = vec![0u8; auth_len];
                        if auth_len > 0 {
                            tokio::time::timeout_at(auth_deadline, cli_r.read_exact(&mut auth_payload))
                                .await
                                .map_err(|_| "COM_CHANGE_USER auth payload read timeout".to_string())?
                                .map_err(|e| format!("COM_CHANGE_USER auth payload read error: {e}"))?;
                        }
                        write_mysql_packet(up_w, auth_seq, &auth_payload, Some(io_timeout)).await?;
                        let _ = up_w.flush().await;
                    }
                }
            }
            if auth_failed.load(Ordering::Acquire) {
                return Ok(());
            }
            if hdr_filled > 0 {
                tokio::time::timeout(io_timeout, cli_r.read_exact(&mut hdr_buf[hdr_filled..]))
                    .await
                    .map_err(|_| "MySQL pipelined header continuation timeout".to_string())?
                    .map_err(|e| format!("MySQL pipelined header continuation error: {e}"))?;
                pending_hdr = Some(hdr_buf);
            }
            continue;
        }

        // Forward allowed command verbatim.
        for (seq, chunk) in &raw_packets {
            write_mysql_packet(up_w, *seq, chunk, Some(io_timeout)).await?;
        }
        let _ = up_w.flush().await;
    }
}

#[allow(clippy::too_many_arguments)]
fn record_mysql_gateway_event(
    runtime: &RaspRuntime,
    sink_category: &str,
    rule_id: &str,
    action: &str,
    severity_id: u8,
    message: &str,
    client_ip: &str,
    cmd_path: &str,
    trace_pair: Option<(&str, &str)>,
    ioa_and_evidence: Option<(&str, &str)>,
) {
    let mut extra_attrs = vec![
        ("sink_category".to_string(), sink_category.to_string()),
        ("client_ip".to_string(), client_ip.to_string()),
        ("client.address".to_string(), client_ip.to_string()),
        ("http.route".to_string(), cmd_path.to_string()),
        ("url.path".to_string(), cmd_path.to_string()),
        ("db.system".to_string(), "mysql".to_string()),
        ("xdr.ext.ip_trust".to_string(), "direct_socket".to_string()),
    ];
    if let Some((tid, sid)) = trace_pair {
        if !tid.is_empty() {
            extra_attrs.push(("trace_id".to_string(), tid.to_string()));
        }
        if !sid.is_empty() {
            extra_attrs.push(("span_id".to_string(), sid.to_string()));
        }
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
        class_uid: OCSF_CLASS_RASP_DETECTION,
        severity_id,
        activity_name: "gateway_mysql".to_string(),
        rule_id: rule_id.to_string(),
        action: action.to_string(),
        message: message.to_string(),
        dedup_key: format!("mysql:{cmd_path}"),
        extra_attrs,
    });
}

fn mysql_cmd_path(cmd: u8) -> String {
    match cmd {
        COM_INIT_DB => "/mysql/init_db".to_string(),
        COM_QUERY => "/mysql/query".to_string(),
        COM_PING => "/mysql/ping".to_string(),
        COM_CHANGE_USER => "/mysql/change_user".to_string(),
        COM_STMT_PREPARE => "/mysql/stmt_prepare".to_string(),
        COM_MULTI => "/mysql/com_multi".to_string(),
        other => format!("/mysql/cmd_{other:02x}"),
    }
}

fn encode_mysql_header(len: usize, seq: u8) -> [u8; 4] {
    [
        (len & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        ((len >> 16) & 0xff) as u8,
        seq,
    ]
}

async fn read_mysql_header_opt<R: AsyncRead + Unpin>(
    reader: &mut R,
    timeout: Option<Duration>,
) -> Result<Option<(usize, u8)>, String> {
    let mut hdr = [0u8; 4];
    let first = match timeout {
        Some(t) => tokio::time::timeout(t, reader.read(&mut hdr[..1]))
            .await
            .map_err(|_| "MySQL header read timeout".to_string())?
            .map_err(|e| format!("MySQL header read error: {e}"))?,
        None => reader
            .read(&mut hdr[..1])
            .await
            .map_err(|e| format!("MySQL header read error: {e}"))?,
    };
    if first == 0 {
        return Ok(None);
    }
    match timeout {
        Some(t) => tokio::time::timeout(t, reader.read_exact(&mut hdr[1..]))
            .await
            .map_err(|_| "MySQL header continuation timeout".to_string())?
            .map_err(|e| format!("MySQL header continuation error: {e}"))?,
        None => reader
            .read_exact(&mut hdr[1..])
            .await
            .map_err(|e| format!("MySQL header continuation error: {e}"))?,
    };
    let pkt_len = (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
    Ok(Some((pkt_len, hdr[3])))
}

async fn read_mysql_packet_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
    timeout: Option<Duration>,
) -> Result<Option<(u8, Vec<u8>)>, String> {
    let Some((pkt_len, seq)) = read_mysql_header_opt(reader, timeout).await? else {
        return Ok(None);
    };
    if pkt_len > max_bytes {
        return Err(format!(
            "MySQL packet length {pkt_len} exceeds limit {max_bytes}"
        ));
    }
    let mut payload = vec![0u8; pkt_len];
    if pkt_len > 0 {
        match timeout {
            Some(t) => tokio::time::timeout(t, reader.read_exact(&mut payload))
                .await
                .map_err(|_| "MySQL packet read timeout".to_string())?
                .map_err(|e| format!("MySQL packet read error: {e}"))?,
            None => reader
                .read_exact(&mut payload)
                .await
                .map_err(|e| format!("MySQL packet read error: {e}"))?,
        };
    }
    Ok(Some((seq, payload)))
}

async fn stream_single_packet<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    pkt_len: usize,
    seq: u8,
    io_timeout: Duration,
) -> Result<(), String> {
    let hdr = encode_mysql_header(pkt_len, seq);
    tokio::time::timeout(io_timeout, writer.write_all(&hdr))
        .await
        .map_err(|_| "MySQL stream header write timeout".to_string())?
        .map_err(|e| format!("MySQL stream header write error: {e}"))?;
    let mut buf = vec![0u8; STREAM_BUF_BYTES];
    let mut remaining = pkt_len;
    while remaining > 0 {
        let to_read = remaining.min(buf.len());
        tokio::time::timeout(io_timeout, reader.read_exact(&mut buf[..to_read]))
            .await
            .map_err(|_| "MySQL stream read timeout".to_string())?
            .map_err(|e| format!("MySQL stream read error: {e}"))?;
        tokio::time::timeout(io_timeout, writer.write_all(&buf[..to_read]))
            .await
            .map_err(|_| "MySQL stream write timeout".to_string())?
            .map_err(|e| format!("MySQL stream write error: {e}"))?;
        remaining -= to_read;
    }
    Ok(())
}

/// Writes a single framed MySQL packet.
pub async fn write_mysql_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    seq: u8,
    payload: &[u8],
    timeout: Option<Duration>,
) -> Result<(), String> {
    let hdr = encode_mysql_header(payload.len(), seq);
    match timeout {
        Some(t) => {
            tokio::time::timeout(t, async {
                writer
                    .write_all(&hdr)
                    .await
                    .map_err(|e| format!("MySQL header write error: {e}"))?;
                if !payload.is_empty() {
                    writer
                        .write_all(payload)
                        .await
                        .map_err(|e| format!("MySQL payload write error: {e}"))?;
                }
                writer
                    .flush()
                    .await
                    .map_err(|e| format!("MySQL flush error: {e}"))
            })
            .await
            .map_err(|_| "MySQL write timeout".to_string())??;
        }
        None => {
            writer
                .write_all(&hdr)
                .await
                .map_err(|e| format!("MySQL header write error: {e}"))?;
            if !payload.is_empty() {
                writer
                    .write_all(payload)
                    .await
                    .map_err(|e| format!("MySQL payload write error: {e}"))?;
            }
            let _ = writer.flush().await;
        }
    }
    Ok(())
}

/// Writes a standard MySQL protocol 4.1 `ERR_Packet` (`0xff`, 2B LE errno, `'#'`, 5B SQLSTATE, msg).
pub async fn write_mysql_err_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    seq: u8,
    errno: u16,
    sql_state: &str,
    msg: &str,
) -> Result<(), String> {
    let state = if sql_state.len() == 5 && sql_state.is_ascii() {
        sql_state.as_bytes()
    } else {
        b"HY000"
    };
    let mut msg_end = msg.len().min(256);
    while msg_end > 0 && !msg.is_char_boundary(msg_end) {
        msg_end -= 1;
    }
    let msg_bytes = &msg.as_bytes()[..msg_end];

    let mut payload = Vec::with_capacity(9 + msg_bytes.len());
    payload.push(0xff);
    payload.extend_from_slice(&errno.to_le_bytes());
    payload.push(b'#');
    payload.extend_from_slice(state);
    payload.extend_from_slice(msg_bytes);

    write_mysql_packet(writer, seq, &payload, Some(Duration::from_secs(5))).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_all_four_forbidden_bits_from_handshake_v10() {
        // Construct a full HandshakeV10 with all 4 forbidden bits + CLIENT_PROTOCOL_41 set.
        let mut pkt = Vec::new();
        pkt.push(0x0a); // protocol 10
        pkt.extend_from_slice(b"8.0.36\0");
        pkt.extend_from_slice(&42u32.to_le_bytes()); // conn_id
        pkt.extend_from_slice(b"12345678"); // salt1
        pkt.push(0x00); // filler
        let cap_lo: u16 = 0xffff;
        pkt.extend_from_slice(&cap_lo.to_le_bytes());
        pkt.push(45); // utf8mb4
        pkt.extend_from_slice(&2u16.to_le_bytes()); // status
        let cap_hi: u16 = 0xffff;
        pkt.extend_from_slice(&cap_hi.to_le_bytes());
        pkt.push(21); // auth_plugin_data_len
        pkt.extend_from_slice(&[0u8; 10]); // reserved

        scrub_handshake_v10(&mut pkt).unwrap();

        let pos = 1 + "8.0.36".len() + 1;
        let out_lo = u16::from_le_bytes([pkt[pos + 13], pkt[pos + 14]]);
        let out_hi = u16::from_le_bytes([pkt[pos + 18], pkt[pos + 19]]);
        let full_caps = (out_lo as u32) | ((out_hi as u32) << 16);

        assert_eq!(full_caps & CLIENT_COMPRESS, 0);
        assert_eq!(full_caps & CLIENT_SSL, 0);
        assert_eq!(full_caps & CLIENT_ZSTD_COMPRESSION_ALGORITHM, 0);
        assert_eq!(full_caps & CLIENT_QUERY_ATTRIBUTES, 0);
        assert_ne!(full_caps & CLIENT_PROTOCOL_41, 0);
    }

    #[test]
    fn scrubs_mariadb_com_multi_only_when_client_mysql_is_clear() {
        let build_mariadb_pkt = |cap_lo: u16, ext_caps: u32| {
            let mut pkt = Vec::new();
            pkt.push(0x0a);
            pkt.extend_from_slice(b"11.4.2-MariaDB\0");
            pkt.extend_from_slice(&9u32.to_le_bytes()); // pos+0..4
            pkt.extend_from_slice(b"12345678"); // pos+4..12
            pkt.push(0x00); // pos+12
            pkt.extend_from_slice(&cap_lo.to_le_bytes()); // pos+13..15
            pkt.push(45); // pos+15
            pkt.extend_from_slice(&2u16.to_le_bytes()); // pos+16..18
            pkt.extend_from_slice(&0u16.to_le_bytes()); // pos+18..20
            pkt.push(21); // pos+20
            pkt.extend_from_slice(&[0u8; 6]); // pos+21..27 filler
            pkt.extend_from_slice(&ext_caps.to_le_bytes()); // pos+27..31 MariaDB ext caps
            pkt
        };

        // MariaDB native (CLIENT_MYSQL bit 0 clear): MARIADB_CLIENT_COM_MULTI MUST be scrubbed.
        let mut maria = build_mariadb_pkt(
            CLIENT_PROTOCOL_41 as u16,
            MARIADB_CLIENT_COM_MULTI | 0x0000_0001,
        );
        scrub_handshake_v10(&mut maria).unwrap();
        let pos = 1 + "11.4.2-MariaDB".len() + 1;
        let out_ext = u32::from_le_bytes([
            maria[pos + 27],
            maria[pos + 28],
            maria[pos + 29],
            maria[pos + 30],
        ]);
        assert_eq!(out_ext & MARIADB_CLIENT_COM_MULTI, 0);
        assert_eq!(out_ext & 0x0000_0001, 0x0000_0001);

        // Standard MySQL (CLIENT_MYSQL bit 0 set): reserved bytes at pos+27..31 untouched.
        let mut mysql = build_mariadb_pkt(
            (CLIENT_PROTOCOL_41 | CLIENT_MYSQL) as u16,
            MARIADB_CLIENT_COM_MULTI,
        );
        scrub_handshake_v10(&mut mysql).unwrap();
        let out_mysql = u32::from_le_bytes([
            mysql[pos + 27],
            mysql[pos + 28],
            mysql[pos + 29],
            mysql[pos + 30],
        ]);
        assert_eq!(out_mysql, MARIADB_CLIENT_COM_MULTI);
    }

    #[test]
    fn validates_client_capabilities_strictly() {
        assert!(validate_client_capabilities(CLIENT_PROTOCOL_41).is_ok());
        assert!(validate_client_capabilities(0).is_err());
        assert!(validate_client_capabilities(CLIENT_PROTOCOL_41 | CLIENT_SSL).is_err());
        assert!(validate_client_capabilities(CLIENT_PROTOCOL_41 | CLIENT_COMPRESS).is_err());
        assert!(
            validate_client_capabilities(CLIENT_PROTOCOL_41 | CLIENT_ZSTD_COMPRESSION_ALGORITHM)
                .is_err()
        );
        assert!(
            validate_client_capabilities(CLIENT_PROTOCOL_41 | CLIENT_QUERY_ATTRIBUTES).is_err()
        );
    }
}
