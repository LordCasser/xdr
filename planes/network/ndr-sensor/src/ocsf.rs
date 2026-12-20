//! OCSF + OTLP `AgentEvent` mapper for `xdr-netsec-engine` outputs, passive
//! network asset discovery (`5001`), idle keepalive (`5001`), and sensor health
//! / boot-time policy tamper self-audit (`5020`).

use std::collections::HashMap;

use serde_json::json;
use xdr_netsec_engine::{
    AppProtocol, AssetClaim, DnsTransaction, ExtractedFile, FlowTelemetry, HttpTransaction,
    IntrusionFinding, PassiveMode, WorkerOutput,
};
use xdr_proto::pb::{AgentEvent, EventPriority};

use crate::health::{HealthSnapshot, now_unix_ns};

pub const OCSF_FILE_ACTIVITY: u32 = 1001;
pub const OCSF_DETECTION_FINDING: u32 = 2004;
pub const OCSF_NETWORK_ACTIVITY: u32 = 4001;
pub const OCSF_HTTP_ACTIVITY: u32 = 4002;
pub const OCSF_DNS_ACTIVITY: u32 = 4003;
pub const OCSF_TLS_ACTIVITY: u32 = 4014;
pub const OCSF_INVENTORY_INFO: u32 = 5001;
pub const OCSF_SENSOR_HEALTH: u32 = 5020;

fn ip_proto_name(ip_proto: u8) -> &'static str {
    match ip_proto {
        1 => "icmp",
        6 => "tcp",
        17 => "udp",
        58 => "icmpv6",
        132 => "sctp",
        _ => "ip",
    }
}

fn app_proto_name(proto: AppProtocol) -> &'static str {
    match proto {
        AppProtocol::Unknown => "unknown",
        AppProtocol::Http => "http",
        AppProtocol::Dns => "dns",
        AppProtocol::Tls => "tls",
        AppProtocol::Quic => "quic",
        AppProtocol::Ssh => "ssh",
        AppProtocol::Smb2 => "smb2",
        AppProtocol::Ftp => "ftp",
        AppProtocol::Tftp => "tftp",
        AppProtocol::Dhcp => "dhcp",
        AppProtocol::Mdns => "mdns",
        AppProtocol::Nbns => "nbns",
    }
}

fn passive_mode_str(mode: PassiveMode) -> &'static str {
    match mode {
        PassiveMode::ObserveOnly => "observe_only",
        PassiveMode::Alerting => "alerting",
    }
}

fn ts_to_i64(ts_ns: u64) -> i64 {
    if ts_ns == 0 {
        now_unix_ns()
    } else {
        i64::try_from(ts_ns).unwrap_or(i64::MAX)
    }
}

/// Converts all records in a [`WorkerOutput`] into normalized OCSF [`AgentEvent`]s.
pub fn map_worker_output(agent_id: &str, out: &WorkerOutput) -> Vec<AgentEvent> {
    let mut events = Vec::with_capacity(
        out.findings.len()
            + out.flow_events.len() * 2
            + out.http_events.len()
            + out.dns_events.len()
            + out.extracted_files.len(),
    );

    for finding in &out.findings {
        events.push(map_finding(agent_id, finding));
    }
    for flow in &out.flow_events {
        events.push(map_flow_telemetry(agent_id, flow));
        if flow.tls_ja4.is_some() || flow.tls_sni.is_some() || flow.xdr_tls_server_fp.is_some() {
            events.push(map_tls_activity(agent_id, flow));
        }
    }
    for http in &out.http_events {
        events.push(map_http_transaction(agent_id, http));
    }
    for dns in &out.dns_events {
        events.push(map_dns_transaction(agent_id, dns));
    }
    for carved in &out.extracted_files {
        events.push(map_carved_file(agent_id, carved));
    }

    events
}

/// Maps an [`IntrusionFinding`] to OCSF `2004` (Detection Finding).
///
/// In [`PassiveMode::Alerting`], findings are elevated to [`EventPriority::Critical`]
/// so they qualify for the 15% high-severity `Spool` reserve.
pub fn map_finding(agent_id: &str, finding: &IntrusionFinding) -> AgentEvent {
    let prio = match finding.mode {
        PassiveMode::Alerting => EventPriority::Critical,
        PassiveMode::ObserveOnly => EventPriority::Standard,
    };
    let proto_name = ip_proto_name(finding.ip_proto);
    let conn_tuple = format!(
        "{proto_name}:{}:{}->{}:{}",
        finding.src_ip, finding.src_port, finding.dst_ip, finding.dst_port
    );

    let mut attrs = HashMap::new();
    attrs.insert("xdr.probe_layer".into(), "network".into());
    attrs.insert("rule_id".into(), finding.rule_id.clone());
    attrs.insert("ioa_id".into(), finding.ioa_id.clone());
    attrs.insert(
        "xdr.passive_mode".into(),
        passive_mode_str(finding.mode).into(),
    );
    attrs.insert(
        "xdr.forensic_capture".into(),
        if finding.forensic_capture {
            "true"
        } else {
            "false"
        }
        .into(),
    );
    attrs.insert(
        "xdr.app_protocol".into(),
        app_proto_name(finding.protocol).into(),
    );

    let raw = json!({
        "class_uid": OCSF_DETECTION_FINDING,
        "activity_id": 1,
        "severity_id": finding.severity,
        "message": finding.detail,
        "finding_info": {
            "uid": finding.rule_id,
            "title": finding.title,
            "analytic": {
                "uid": finding.ioa_id,
                "name": "xdr-netsec-engine",
            }
        },
        "src_endpoint": {
            "ip": finding.src_ip.to_string(),
            "port": finding.src_port,
        },
        "dst_endpoint": {
            "ip": finding.dst_ip.to_string(),
            "port": finding.dst_port,
        },
        "connection_info": {
            "protocol_name": proto_name,
            "protocol_num": finding.ip_proto,
            "community_uid": finding.community_id,
        },
        "evidences": [{
            "protocol": app_proto_name(finding.protocol),
            "data": finding.evidence,
            "forensic_capture": finding.forensic_capture,
        }],
    });

    AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns: ts_to_i64(finding.ts_ns),
        class_uid: OCSF_DETECTION_FINDING,
        activity_id: 1,
        priority: prio as i32,
        conn_tuple,
        community_id: finding.community_id.clone(),
        raw_json: raw.to_string(),
        attributes: attrs,
        ..Default::default()
    }
}

/// Maps a [`FlowTelemetry`] summary to OCSF `4001` (Network Activity, `Low` priority).
pub fn map_flow_telemetry(agent_id: &str, flow: &FlowTelemetry) -> AgentEvent {
    let proto_name = ip_proto_name(flow.ip_proto);
    let conn_tuple = format!(
        "{proto_name}:{}:{}->{}:{}",
        flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port
    );

    let mut attrs = HashMap::new();
    attrs.insert("xdr.probe_layer".into(), "network".into());
    attrs.insert(
        "xdr.app_protocol".into(),
        app_proto_name(flow.protocol).into(),
    );
    attrs.insert(
        "xdr.shunted".into(),
        if flow.shunted { "true" } else { "false" }.into(),
    );
    if let Some(ref ja4) = flow.tls_ja4 {
        attrs.insert("xdr.tls.ja4".into(), ja4.clone());
    }
    if let Some(ref sni) = flow.tls_sni {
        attrs.insert("xdr.tls.sni".into(), sni.clone());
    }
    if let Some(ref fp) = flow.xdr_tls_server_fp {
        attrs.insert("xdr.tls.server_fp".into(), fp.clone());
    }
    if let Some(rtt) = flow.xdr_rtt_ms {
        attrs.insert("xdr.rtt_ms".into(), format!("{rtt:.3}"));
    }

    let raw = json!({
        "class_uid": OCSF_NETWORK_ACTIVITY,
        "activity_id": 6,
        "src_endpoint": {
            "ip": flow.src_ip.to_string(),
            "port": flow.src_port,
        },
        "dst_endpoint": {
            "ip": flow.dst_ip.to_string(),
            "port": flow.dst_port,
        },
        "connection_info": {
            "protocol_name": proto_name,
            "protocol_num": flow.ip_proto,
            "community_uid": flow.community_id,
        },
        "app_name": app_proto_name(flow.protocol),
        "traffic": {
            "packets_out": flow.packets_c2s,
            "packets_in": flow.packets_s2c,
            "bytes_out": flow.bytes_c2s,
            "bytes_in": flow.bytes_s2c,
        },
        "shunted": flow.shunted,
        "gap_count": flow.gap_count,
        "xdr_rtt_ms": flow.xdr_rtt_ms,
        "tls": {
            "sni": flow.tls_sni,
            "ja4": flow.tls_ja4,
            "xdr_tls_server_fp": flow.xdr_tls_server_fp,
        },
        "ssh_banner": flow.ssh_banner,
        "tunnel": flow.tunnel,
    });

    AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns: ts_to_i64(flow.last_seen_ns),
        class_uid: OCSF_NETWORK_ACTIVITY,
        activity_id: 6,
        priority: EventPriority::Low as i32,
        conn_tuple,
        community_id: flow.community_id.clone(),
        raw_json: raw.to_string(),
        attributes: attrs,
        ..Default::default()
    }
}

/// Maps TLS / QUIC `JA4` handshake telemetry to OCSF `4014` (`Low` priority).
pub fn map_tls_activity(agent_id: &str, flow: &FlowTelemetry) -> AgentEvent {
    let proto_name = ip_proto_name(flow.ip_proto);
    let conn_tuple = format!(
        "{proto_name}:{}:{}->{}:{}",
        flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port
    );

    let mut attrs = HashMap::new();
    attrs.insert("xdr.probe_layer".into(), "network".into());
    attrs.insert(
        "xdr.app_protocol".into(),
        app_proto_name(flow.protocol).into(),
    );
    if let Some(ref ja4) = flow.tls_ja4 {
        attrs.insert("xdr.tls.ja4".into(), ja4.clone());
    }
    if let Some(ref sni) = flow.tls_sni {
        attrs.insert("xdr.tls.sni".into(), sni.clone());
    }
    if let Some(ref fp) = flow.xdr_tls_server_fp {
        attrs.insert("xdr.tls.server_fp".into(), fp.clone());
    }

    let raw = json!({
        "class_uid": OCSF_TLS_ACTIVITY,
        "activity_id": 1,
        "src_endpoint": {
            "ip": flow.src_ip.to_string(),
            "port": flow.src_port,
        },
        "dst_endpoint": {
            "ip": flow.dst_ip.to_string(),
            "port": flow.dst_port,
        },
        "connection_info": {
            "protocol_name": proto_name,
            "protocol_num": flow.ip_proto,
            "community_uid": flow.community_id,
        },
        "tls": {
            "sni": flow.tls_sni,
            "ja4": flow.tls_ja4,
            "xdr_tls_server_fp": flow.xdr_tls_server_fp,
        },
    });

    AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns: ts_to_i64(flow.last_seen_ns),
        class_uid: OCSF_TLS_ACTIVITY,
        activity_id: 1,
        priority: EventPriority::Low as i32,
        conn_tuple,
        community_id: flow.community_id.clone(),
        raw_json: raw.to_string(),
        attributes: attrs,
        ..Default::default()
    }
}

/// Maps an [`HttpTransaction`] to OCSF `4002` (HTTP Activity, `Low` priority).
pub fn map_http_transaction(agent_id: &str, tx: &HttpTransaction) -> AgentEvent {
    let mut attrs = HashMap::new();
    attrs.insert("xdr.probe_layer".into(), "network".into());
    attrs.insert("xdr.app_protocol".into(), "http".into());
    if let Some(ref fp) = tx.xdr_http_header_fp {
        attrs.insert("xdr.http.header_fp".into(), fp.clone());
    }

    let raw = json!({
        "class_uid": OCSF_HTTP_ACTIVITY,
        "activity_id": 1,
        "connection_info": {
            "community_uid": tx.community_id,
            "protocol_name": "tcp",
        },
        "http_request": {
            "http_method": tx.method,
            "url": { "path": tx.uri, "hostname": tx.host },
            "user_agent": tx.user_agent,
            "length": tx.request_bytes,
        },
        "http_response": {
            "code": tx.status,
            "content_type": tx.content_type,
            "server": tx.server_header,
            "length": tx.response_bytes,
        },
        "xdr_http_header_fp": tx.xdr_http_header_fp,
        "timed_out": tx.timed_out,
    });

    AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns: ts_to_i64(tx.response_ts_ns.unwrap_or(tx.request_ts_ns)),
        class_uid: OCSF_HTTP_ACTIVITY,
        activity_id: 1,
        priority: EventPriority::Low as i32,
        community_id: tx.community_id.clone(),
        target_path: tx.uri.clone().unwrap_or_default(),
        raw_json: raw.to_string(),
        attributes: attrs,
        ..Default::default()
    }
}

/// Maps a [`DnsTransaction`] to OCSF `4003` (DNS Activity, `Low` priority).
pub fn map_dns_transaction(agent_id: &str, dns: &DnsTransaction) -> AgentEvent {
    let mut attrs = HashMap::new();
    attrs.insert("xdr.probe_layer".into(), "network".into());
    attrs.insert("xdr.app_protocol".into(), "dns".into());
    let activity_id = if dns.is_response { 2 } else { 1 };

    let raw = json!({
        "class_uid": OCSF_DNS_ACTIVITY,
        "activity_id": activity_id,
        "connection_info": {
            "community_uid": dns.community_id,
        },
        "query": {
            "hostname": dns.qname,
            "type_id": dns.qtype,
        },
        "rcode_id": dns.rcode,
        "answers": dns.answers,
        "tx_id": dns.tx_id,
        "max_label_entropy": dns.max_label_entropy,
        "max_label_len": dns.max_label_len,
    });

    AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns: ts_to_i64(dns.ts_ns),
        class_uid: OCSF_DNS_ACTIVITY,
        activity_id,
        priority: EventPriority::Low as i32,
        community_id: dns.community_id.clone(),
        target_path: dns.qname.clone(),
        raw_json: raw.to_string(),
        attributes: attrs,
        ..Default::default()
    }
}

/// Maps a carved file artifact notice to OCSF `1001` (`Standard` priority) with
/// `stored_sha256` as `xdr.artifact_id` for `FETCH_ARTIFACT(NETWORK_EXTRACTED_FILE)`
/// (reporting `full_stream_sha256` alongside when truncated, `R-L4-C17`).
pub fn map_carved_file(agent_id: &str, file: &ExtractedFile) -> AgentEvent {
    let artifact_sha = if file.stored_sha256.is_empty() {
        file.sha256.as_str()
    } else {
        file.stored_sha256.as_str()
    };

    let mut attrs = HashMap::new();
    attrs.insert("xdr.probe_layer".into(), "network".into());
    attrs.insert("xdr.event_kind".into(), "network_carved_file".into());
    attrs.insert("xdr.artifact_id".into(), artifact_sha.to_string());
    if file.truncated {
        attrs.insert("xdr.full_stream_sha256".into(), file.sha256.clone());
    }
    attrs.insert(
        "xdr.app_protocol".into(),
        app_proto_name(file.protocol).into(),
    );

    let mut raw = json!({
        "class_uid": OCSF_FILE_ACTIVITY,
        "activity_id": 1,
        "connection_info": {
            "community_uid": file.community_id,
        },
        "file": {
            "name": file.filename,
            "mime_type": file.mime_or_kind,
            "size": file.size_bytes,
            "stored_size": file.bytes.len(),
            "hashes": [{
                "algorithm_id": 3,
                "value": file.sha256,
            }],
        },
        "xdr_artifact_id": artifact_sha,
        "stored_sha256": artifact_sha,
        "truncated": file.truncated,
    });
    if file.truncated {
        raw["full_stream_sha256"] = json!(file.sha256);
    }

    AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns: now_unix_ns(),
        class_uid: OCSF_FILE_ACTIVITY,
        activity_id: 1,
        priority: EventPriority::Standard as i32,
        community_id: file.community_id.clone(),
        target_path: file
            .filename
            .clone()
            .unwrap_or_else(|| artifact_sha.to_string()),
        raw_json: raw.to_string(),
        attributes: attrs,
        ..Default::default()
    }
}

/// Maps drained passive network [`AssetClaim`]s to OCSF `5001` (`Standard` priority)
/// with `xdr.snapshot.kind = "passive_network_assets"`.
pub fn map_asset_claims_snapshot(
    agent_id: &str,
    snapshot_seq: u64,
    claims: &[AssetClaim],
) -> Option<AgentEvent> {
    if claims.is_empty() {
        return None;
    }

    let mut attrs = HashMap::new();
    attrs.insert("xdr.probe_layer".into(), "network".into());
    attrs.insert("xdr.snapshot.kind".into(), "passive_network_assets".into());
    attrs.insert(
        "xdr.snapshot.id".into(),
        format!("{agent_id}-netassets-{snapshot_seq}"),
    );
    attrs.insert("xdr.snapshot.index".into(), "0".into());
    attrs.insert("xdr.snapshot.total".into(), "1".into());

    let raw = json!({
        "class_uid": OCSF_INVENTORY_INFO,
        "activity_id": 2,
        "snapshot_kind": "passive_network_assets",
        "assets": claims,
    });

    Some(AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns: now_unix_ns(),
        class_uid: OCSF_INVENTORY_INFO,
        activity_id: 2,
        priority: EventPriority::Standard as i32,
        raw_json: raw.to_string(),
        attributes: attrs,
        ..Default::default()
    })
}

/// Builds an idle keepalive OCSF `5001` event (`xdr.keepalive = "true"`,
/// `xdr.event_kind = "keepalive"`).
pub fn build_keepalive_event(
    agent_id: &str,
    keepalive_interval_secs: u64,
    health: &HealthSnapshot,
) -> AgentEvent {
    let mut attrs = HashMap::new();
    attrs.insert("xdr.probe_layer".into(), "network".into());
    attrs.insert("xdr.keepalive".into(), "true".into());
    attrs.insert("xdr.event_kind".into(), "keepalive".into());

    let raw = json!({
        "class_uid": OCSF_INVENTORY_INFO,
        "activity_id": 2,
        "keepalive": true,
        "probe_layer": "network",
        "keepalive_interval_secs": keepalive_interval_secs,
        "applied_network_policy_version": health.applied_network_policy_version,
        "capture_backend": health.capture_backend,
        "kernel_rx_drops": health.kernel_rx_drops,
        "engine_packets_processed": health.engine_packets_processed,
    });

    AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns: now_unix_ns(),
        class_uid: OCSF_INVENTORY_INFO,
        activity_id: 2,
        priority: EventPriority::Standard as i32,
        raw_json: raw.to_string(),
        attributes: attrs,
        ..Default::default()
    }
}

/// Builds a periodic sensor self-audit OCSF `5020` event surfacing kernel ring drops and worker counters.
pub fn build_self_audit_event(agent_id: &str, health: &HealthSnapshot) -> AgentEvent {
    let mut attrs = HashMap::new();
    attrs.insert("xdr.probe_layer".into(), "network".into());
    attrs.insert("xdr.event_kind".into(), "sensor_self_audit".into());

    let raw = json!({
        "class_uid": OCSF_SENSOR_HEALTH,
        "activity_id": 1,
        "probe_layer": "network",
        "health": health,
    });

    AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns: now_unix_ns(),
        class_uid: OCSF_SENSOR_HEALTH,
        activity_id: 1,
        priority: EventPriority::Standard as i32,
        raw_json: raw.to_string(),
        attributes: attrs,
        ..Default::default()
    }
}

/// Builds an immediate `Critical` OCSF `5020` alert when boot-time verification
/// of `network-policy.dsse.json` detects tampering or corruption (`R-L4-10`).
pub fn build_policy_tamper_alert(agent_id: &str, policy_path: &str, reason: &str) -> AgentEvent {
    let mut attrs = HashMap::new();
    attrs.insert("xdr.probe_layer".into(), "network".into());
    attrs.insert(
        "xdr.event_kind".into(),
        "xdr.policy.integrity_tampered".into(),
    );
    attrs.insert("rule_id".into(), "xdr.policy.integrity_tampered".into());

    let raw = json!({
        "class_uid": OCSF_SENSOR_HEALTH,
        "activity_id": 1,
        "severity_id": 5,
        "probe_layer": "network",
        "event_kind": "xdr.policy.integrity_tampered",
        "policy_integrity_tampered": true,
        "policy_path": policy_path,
        "reason": reason,
        "fallback_mode": "builtin_default_rules",
    });

    AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns: now_unix_ns(),
        class_uid: OCSF_SENSOR_HEALTH,
        activity_id: 1,
        priority: EventPriority::Critical as i32,
        target_path: policy_path.to_string(),
        raw_json: raw.to_string(),
        attributes: attrs,
        ..Default::default()
    }
}
