//! 标准 CNCF OTLP Logs v1 与 OCSF JSONL 双向/导出映射层。
//!
//! 将本地规范事件 `pb::AgentEvent` 无损映射为：
//! 1. 标准 `opentelemetry.proto.collector.logs.v1.ExportLogsServiceRequest`（兼容 OTel Collector、Vector、ClickHouse 等全部 OTLP 接收端）；
//! 2. 单行标准 OCSF JSONL（适合离线审计、本机 `static` 模式或第三方日志采集器直读）。

use std::collections::{BTreeMap, BTreeSet};

use prost::Message;
use serde_json::{Map, Value};

use crate::dsse;
use crate::pb;
use crate::pb::otel::{
    collector::logs::v1::{ExportLogsServiceRequest, ExportLogsServiceResponse},
    common::v1::{AnyValue, InstrumentationScope, KeyValue, any_value},
    logs::v1::{LogRecord, ResourceLogs, ScopeLogs, SeverityNumber},
    resource::v1::Resource,
};

/// OTLP `LogRecord` 保留的规范顶层属性键集合，禁止被 `ev.attributes` 中的同名键重复追加或覆盖（shadowing）。
const RESERVED_CANONICAL_ATTRS: &[&str] = &[
    "ocsf.class_uid",
    "ocsf.activity_id",
    "xdr.priority",
    "xdr.username",
    "xdr.process_guid",
    "xdr.parent_process_guid",
    "xdr.conn_tuple",
    "xdr.nat_conn_tuple",
    "xdr.community_id",
    "xdr.session_uid",
    "xdr.cgroup_id",
    "xdr.target_path",
    "xdr.dropped_events",
];

/// OTLP `Resource.attributes` 保留的核心身份属性键集合，严禁被 `ResourceMeta.extra_attributes` 覆盖或重复追加。
pub const RESERVED_RESOURCE_ATTRS: &[&str] = &[
    "xdr.agent.id",
    "xdr.agent_id",
    "host.id",
    "host.name",
    "os.type",
    "host.arch",
    "xdr.probe_layer",
    "service.name",
    "service.version",
    "xdr.upstream.mode",
];

/// `ResourceMeta.extra_attributes` 允许的最大扩展属性条目数。
pub const MAX_EXTRA_RESOURCE_ATTRS: usize = 64;
/// 单个扩展属性键最大 UTF-8 字节长度。
pub const MAX_EXTRA_RESOURCE_ATTR_KEY_BYTES: usize = 128;
/// 单个扩展属性值最大 UTF-8 字节长度。
pub const MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES: usize = 512;

fn sanitize_bounded_attr_str(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = raw.chars().filter(|ch| !ch.is_ascii_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].trim().to_string()
}

/// 清洗 `ResourceMeta.extra_attributes`：
/// - 剥离全部 ASCII 控制字符并修剪首尾空白；
/// - 跳过空键与全部核心保留键（[`RESERVED_RESOURCE_ATTRS`]）；
/// - 按键去重（保留首次出现的值）；
/// - 截断至最多 `64` 项，键 `<= 128` 字节、值 `<= 512` 字节（均对齐 UTF-8 字符边界）。
pub fn sanitize_extra_attributes(attrs: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(attrs.len().min(MAX_EXTRA_RESOURCE_ATTRS));
    let mut seen = BTreeSet::new();
    for (raw_k, raw_v) in attrs {
        if out.len() >= MAX_EXTRA_RESOURCE_ATTRS {
            break;
        }
        let key = sanitize_bounded_attr_str(raw_k, MAX_EXTRA_RESOURCE_ATTR_KEY_BYTES);
        if key.is_empty() || RESERVED_RESOURCE_ATTRS.contains(&key.as_str()) {
            continue;
        }
        if !seen.insert(key.clone()) {
            continue;
        }
        let val = sanitize_bounded_attr_str(raw_v, MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES);
        out.push((key, val));
    }
    out
}

/// 探针所属节点与运行实例的 OTLP Resource 元数据
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceMeta {
    pub agent_id: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub service_name: String,
    pub service_version: String,
    pub upstream_mode: String,
    pub probe_layer: String,
    pub extra_attributes: Vec<(String, String)>,
}

/// 将一批本地规范 `AgentEvent` 映射为标准 CNCF OTLP `ExportLogsServiceRequest`。
pub fn events_to_otlp_request(
    meta: &ResourceMeta,
    events: &[pb::AgentEvent],
) -> ExportLogsServiceRequest {
    let service_name = if meta.service_name.is_empty() {
        "xdr-agent"
    } else {
        meta.service_name.as_str()
    };

    let mut resource_attrs = Vec::with_capacity(9);
    push_str_attr(&mut resource_attrs, "service.name", service_name);
    push_non_empty_str(
        &mut resource_attrs,
        "service.version",
        &meta.service_version,
    );
    push_non_empty_str(&mut resource_attrs, "host.name", &meta.hostname);
    push_non_empty_str(&mut resource_attrs, "host.id", &meta.agent_id);
    push_non_empty_str(&mut resource_attrs, "os.type", &meta.os);
    push_non_empty_str(&mut resource_attrs, "host.arch", &meta.arch);
    push_non_empty_str(&mut resource_attrs, "xdr.agent.id", &meta.agent_id);
    push_non_empty_str(
        &mut resource_attrs,
        "xdr.upstream.mode",
        &meta.upstream_mode,
    );
    if let Some(probe_layer) = resolve_probe_layer(meta, events) {
        push_str_attr(&mut resource_attrs, "xdr.probe_layer", probe_layer);
    }
    for (k, v) in sanitize_extra_attributes(&meta.extra_attributes) {
        push_str_attr(&mut resource_attrs, &k, &v);
    }

    let log_records = events
        .iter()
        .map(|ev| event_to_log_record(meta, ev))
        .collect();

    ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(Resource {
                attributes: resource_attrs,
                dropped_attributes_count: 0,
            }),
            scope_logs: vec![ScopeLogs {
                scope: Some(InstrumentationScope {
                    name: "xdr.telemetry".into(),
                    version: meta.service_version.clone(),
                    attributes: Vec::new(),
                    dropped_attributes_count: 0,
                }),
                log_records,
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    }
}

/// 将单条 `AgentEvent` 渲染为单行（无换行符）标准 OCSF JSONL 字符串。
pub fn event_to_ocsf_jsonl(meta: &ResourceMeta, ev: &pb::AgentEvent) -> String {
    let mut root: Map<String, Value> = match serde_json::from_str::<Value>(&ev.raw_json) {
        Ok(Value::Object(map)) => map,
        Ok(other) if !ev.raw_json.trim().is_empty() => {
            let mut m = Map::new();
            m.insert("raw_payload".into(), other);
            m
        }
        _ => Map::new(),
    };

    if ev.class_uid > 0 {
        root.entry("class_uid".to_string())
            .or_insert_with(|| Value::from(ev.class_uid));
    }
    if ev.activity_id > 0 {
        root.entry("activity_id".to_string())
            .or_insert_with(|| Value::from(ev.activity_id));
    }
    if ev.ts_unix_ns > 0 {
        root.entry("time".to_string())
            .or_insert_with(|| Value::from(ev.ts_unix_ns / 1_000_000));
    }

    let fallback_agent_id = if !ev.agent_id.is_empty() {
        ev.agent_id.as_str()
    } else {
        meta.agent_id.as_str()
    };
    let agent_id =
        non_empty_attr(&ev.attributes, "xdr.origin_agent_id").unwrap_or(fallback_agent_id);
    let hostname =
        non_empty_attr(&ev.attributes, "xdr.origin_hostname").unwrap_or(meta.hostname.as_str());

    match root.get_mut("device") {
        Some(Value::Object(device)) => {
            if !agent_id.is_empty() {
                device
                    .entry("uid".to_string())
                    .or_insert_with(|| Value::from(agent_id));
            }
            if !hostname.is_empty() {
                device
                    .entry("hostname".to_string())
                    .or_insert_with(|| Value::from(hostname));
            }
        }
        None => {
            root.insert(
                "device".to_string(),
                serde_json::json!({
                    "uid": agent_id,
                    "hostname": hostname,
                    "os": { "name": meta.os, "cpu_bits": meta.arch },
                }),
            );
        }
        Some(_) => {}
    }

    let mut xdr = Map::new();
    xdr.insert("agent_id".into(), Value::from(agent_id));
    xdr.insert("priority".into(), Value::from(priority_label(ev.priority)));
    if !meta.upstream_mode.is_empty() {
        xdr.insert(
            "upstream_mode".into(),
            Value::from(meta.upstream_mode.as_str()),
        );
    }
    if !ev.process_guid.is_empty() {
        xdr.insert("process_guid".into(), Value::from(ev.process_guid.as_str()));
    }
    if !ev.parent_process_guid.is_empty() {
        xdr.insert(
            "parent_process_guid".into(),
            Value::from(ev.parent_process_guid.as_str()),
        );
    }
    if !ev.username.is_empty() {
        xdr.insert("username".into(), Value::from(ev.username.as_str()));
    }
    if !ev.conn_tuple.is_empty() {
        xdr.insert("conn_tuple".into(), Value::from(ev.conn_tuple.as_str()));
    }
    if !ev.nat_conn_tuple.is_empty() {
        xdr.insert(
            "nat_conn_tuple".into(),
            Value::from(ev.nat_conn_tuple.as_str()),
        );
    }
    if !ev.community_id.is_empty() {
        xdr.insert("community_id".into(), Value::from(ev.community_id.as_str()));
        if let Some(Value::Object(conn_info)) = root.get_mut("connection_info") {
            conn_info
                .entry("community_uid".to_string())
                .or_insert_with(|| Value::from(ev.community_id.as_str()));
        }
    }
    if !ev.trace_id.is_empty() {
        xdr.insert("trace_id".into(), Value::from(ev.trace_id.as_str()));
    }
    if !ev.span_id.is_empty() {
        xdr.insert("span_id".into(), Value::from(ev.span_id.as_str()));
    }
    if !ev.session_uid.is_empty() {
        xdr.insert("session_uid".into(), Value::from(ev.session_uid.as_str()));
    }
    if ev.cgroup_id > 0 {
        xdr.insert("cgroup_id".into(), Value::from(ev.cgroup_id));
    }
    if !ev.target_path.is_empty() {
        xdr.insert("target_path".into(), Value::from(ev.target_path.as_str()));
    }
    if ev.dropped_events > 0 {
        xdr.insert("dropped_events".into(), Value::from(ev.dropped_events));
    }
    if !ev.attributes.is_empty() {
        let sorted: BTreeMap<&str, &str> = ev
            .attributes
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        xdr.insert(
            "attributes".into(),
            serde_json::to_value(sorted).unwrap_or(Value::Null),
        );
    }
    root.insert("xdr".into(), Value::Object(xdr));

    serde_json::to_string(&Value::Object(root)).unwrap_or_else(|_| "{}".to_string())
}

/// 严格校验 OTLP/HTTP `POST /v1/logs` 响应体（fail-closed）：
/// - 去除 ASCII 空白后为空时视为全量接收（`Ok(())`）；
/// - 以 `'{'` 开头时按 JSON 解析并同时检查 `partialSuccess` / `partial_success` 中的
///   `rejectedLogRecords` / `rejected_log_records`（兼容整数与十进制数字串），解析失败、
///   类型/数值非法或拒收数 > 0 时一律返回 `Err`（并携带 `errorMessage` / `error_message`）；
/// - 其余情形按原始字节解码为 Protobuf `ExportLogsServiceResponse`，解码失败或
///   `partial_success.rejected_log_records != 0` 时一律返回 `Err`。
pub fn verify_otlp_http_export_response(body: &[u8]) -> Result<(), String> {
    let trimmed = body.trim_ascii();
    if trimmed.is_empty() {
        return Ok(());
    }
    if trimmed.starts_with(b"{") {
        // ExportLogsServiceResponse.partial_success 的 Protobuf field 1 length-delimited tag
        // 恰好为 0x0a（'\n'）；若该子消息编码长度为 123（0x7b = '{'），去除前导空白后会以 '{' 开头。
        // 因此先确认是否合法 JSON，仅在非 JSON 且原始字节可解码为带 partial_success 的合法
        // Protobuf 响应时转交 Protobuf 校验；其余以 '{' 开头的情形严格按 JSON fail-closed 报错。
        if body.starts_with(b"\n")
            && serde_json::from_slice::<Value>(trimmed).is_err()
            && let Ok(resp) = ExportLogsServiceResponse::decode(body)
            && resp.partial_success.is_some()
        {
            return verify_otlp_protobuf_partial_success(&resp);
        }
        return verify_otlp_json_export_response(trimmed);
    }
    let resp = ExportLogsServiceResponse::decode(body).map_err(|e| {
        format!("OTLP/HTTP 响应体不是合法的 ExportLogsServiceResponse Protobuf：{e}")
    })?;
    verify_otlp_protobuf_partial_success(&resp)
}

fn verify_otlp_json_export_response(trimmed: &[u8]) -> Result<(), String> {
    let parsed: Value = serde_json::from_slice(trimmed)
        .map_err(|e| format!("OTLP/HTTP JSON 响应体解析失败：{e}"))?;
    let Some(obj) = parsed.as_object() else {
        return Err("OTLP/HTTP JSON 响应体必须为对象".into());
    };
    for ps_key in ["partialSuccess", "partial_success"] {
        let Some(ps_val) = obj.get(ps_key) else {
            continue;
        };
        if ps_val.is_null() {
            continue;
        }
        let Some(ps_obj) = ps_val.as_object() else {
            return Err(format!(
                "OTLP/HTTP 响应字段 {ps_key} 必须为 JSON 对象或 null"
            ));
        };
        let err_msg = ["errorMessage", "error_message"]
            .into_iter()
            .filter_map(|k| ps_obj.get(k).and_then(Value::as_str))
            .map(str::trim)
            .find(|s| !s.is_empty());

        for count_key in ["rejectedLogRecords", "rejected_log_records"] {
            let Some(val) = ps_obj.get(count_key) else {
                continue;
            };
            let rejected = parse_otlp_rejected_count(val, ps_key, count_key, err_msg)?;
            if rejected > 0 {
                return Err(format_otlp_partial_success_error(
                    &rejected.to_string(),
                    err_msg,
                ));
            }
        }
    }
    Ok(())
}

fn parse_otlp_rejected_count(
    val: &Value,
    ps_key: &str,
    count_key: &str,
    err_msg: Option<&str>,
) -> Result<u64, String> {
    match val {
        Value::Null => Ok(0),
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| format_otlp_invalid_count(ps_key, count_key, &n.to_string(), err_msg)),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format_otlp_invalid_count(ps_key, count_key, s, err_msg));
            }
            trimmed
                .parse::<u64>()
                .map_err(|_| format_otlp_partial_success_error(trimmed, err_msg))
        }
        other => Err(format_otlp_invalid_count(
            ps_key,
            count_key,
            &other.to_string(),
            err_msg,
        )),
    }
}

fn verify_otlp_protobuf_partial_success(resp: &ExportLogsServiceResponse) -> Result<(), String> {
    if let Some(ps) = &resp.partial_success
        && ps.rejected_log_records != 0
    {
        let trimmed = ps.error_message.trim();
        let err_opt = (!trimmed.is_empty()).then_some(trimmed);
        return Err(format_otlp_partial_success_error(
            &ps.rejected_log_records.to_string(),
            err_opt,
        ));
    }
    Ok(())
}

fn format_otlp_partial_success_error(rejected: &str, err_msg: Option<&str>) -> String {
    match err_msg {
        Some(msg) => format!("OTLP/HTTP 部分失败：拒收 {rejected} 条日志（{msg}）"),
        None => format!("OTLP/HTTP 部分失败：拒收 {rejected} 条日志"),
    }
}

fn format_otlp_invalid_count(
    ps_key: &str,
    count_key: &str,
    raw: &str,
    err_msg: Option<&str>,
) -> String {
    match err_msg {
        Some(msg) => format!("OTLP/HTTP 响应字段 {ps_key}.{count_key} 数值非法 ({raw:?})（{msg}）"),
        None => format!("OTLP/HTTP 响应字段 {ps_key}.{count_key} 数值非法 ({raw:?})"),
    }
}

fn resolve_probe_layer<'a>(
    meta: &'a ResourceMeta,
    events: &'a [pb::AgentEvent],
) -> Option<&'a str> {
    let explicit = meta.probe_layer.trim();
    if !explicit.is_empty() {
        return Some(explicit);
    }
    if let Some(attr) = events
        .iter()
        .find_map(|ev| non_empty_attr(&ev.attributes, "xdr.probe_layer"))
    {
        return Some(attr);
    }
    infer_probe_layer_from_service_name(&meta.service_name)
}

fn infer_probe_layer_from_service_name(service_name: &str) -> Option<&'static str> {
    let trimmed = service_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "xdr-ndr-sensor" || lower.contains("ndr") {
        Some("network")
    } else if lower == "xdr-master" || lower.contains("master") {
        Some("master")
    } else if lower == "xdr-agent" {
        Some("host")
    } else if lower.starts_with("xdr-rasp") || lower.contains("rasp") {
        Some("application")
    } else {
        None
    }
}

fn non_empty_attr<'a>(
    attrs: &'a std::collections::HashMap<String, String>,
    key: &str,
) -> Option<&'a str> {
    attrs
        .get(key)
        .map(String::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

fn event_to_log_record(meta: &ResourceMeta, ev: &pb::AgentEvent) -> LogRecord {
    let ts_ns = u64::try_from(ev.ts_unix_ns).unwrap_or(0);
    let (severity_number, severity_text) = map_severity(ev.priority);
    let trace_id = decode_fixed_hex(&ev.trace_id, 16);
    let span_id = decode_fixed_hex(&ev.span_id, 8);

    let mut attrs = Vec::with_capacity(15 + ev.attributes.len());
    push_int_attr(&mut attrs, "ocsf.class_uid", ev.class_uid as i64);
    push_int_attr(&mut attrs, "ocsf.activity_id", ev.activity_id as i64);
    push_str_attr(&mut attrs, "xdr.priority", priority_label(ev.priority));
    push_non_empty_str(&mut attrs, "xdr.username", &ev.username);
    push_non_empty_str(&mut attrs, "xdr.process_guid", &ev.process_guid);
    push_non_empty_str(
        &mut attrs,
        "xdr.parent_process_guid",
        &ev.parent_process_guid,
    );
    push_non_empty_str(&mut attrs, "xdr.conn_tuple", &ev.conn_tuple);
    push_non_empty_str(&mut attrs, "xdr.nat_conn_tuple", &ev.nat_conn_tuple);
    push_non_empty_str(&mut attrs, "xdr.community_id", &ev.community_id);
    push_non_empty_str(&mut attrs, "xdr.session_uid", &ev.session_uid);
    if ev.cgroup_id > 0 {
        push_int_attr(&mut attrs, "xdr.cgroup_id", ev.cgroup_id as i64);
    }
    push_non_empty_str(&mut attrs, "xdr.target_path", &ev.target_path);
    if ev.dropped_events > 0 {
        push_int_attr(&mut attrs, "xdr.dropped_events", ev.dropped_events as i64);
    }

    // 确定性键序转发扩展属性（含 xdr.snapshot.*、lsm_hook、rule_id、container_uid 等），
    // 并过滤与顶层规范属性同名的键，防止接收端 last-write-wins 导致规范属性被覆盖或伪造
    let sorted_extra: BTreeMap<&str, &str> = ev
        .attributes
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    for (k, v) in sorted_extra {
        if RESERVED_CANONICAL_ATTRS.contains(&k) {
            continue;
        }
        push_str_attr(&mut attrs, k, v);
    }

    let body_json = if ev.raw_json.trim().is_empty() {
        event_to_ocsf_jsonl(meta, ev)
    } else {
        ev.raw_json.clone()
    };

    let event_name = if ev.class_uid > 0 {
        format!("ocsf.{}", ev.class_uid)
    } else {
        String::new()
    };

    LogRecord {
        time_unix_nano: ts_ns,
        observed_time_unix_nano: ts_ns,
        severity_number: severity_number as i32,
        severity_text: severity_text.into(),
        body: Some(AnyValue {
            value: Some(any_value::Value::StringValue(body_json)),
        }),
        attributes: attrs,
        dropped_attributes_count: 0,
        flags: 0,
        trace_id,
        span_id,
        event_name,
    }
}

fn map_severity(priority: i32) -> (SeverityNumber, &'static str) {
    match pb::EventPriority::try_from(priority).unwrap_or(pb::EventPriority::Unspecified) {
        pb::EventPriority::Critical => (SeverityNumber::Error, "ERROR"),
        pb::EventPriority::Standard => (SeverityNumber::Info, "INFO"),
        pb::EventPriority::Low => (SeverityNumber::Debug, "DEBUG"),
        pb::EventPriority::Unspecified => (SeverityNumber::Info, "INFO"),
    }
}

fn priority_label(priority: i32) -> &'static str {
    match pb::EventPriority::try_from(priority).unwrap_or(pb::EventPriority::Unspecified) {
        pb::EventPriority::Critical => "critical",
        pb::EventPriority::Standard => "standard",
        pb::EventPriority::Low => "low",
        pb::EventPriority::Unspecified => "unspecified",
    }
}

fn decode_fixed_hex(raw: &str, expected_bytes: usize) -> Vec<u8> {
    let trimmed = raw.trim();
    if trimmed.len() != expected_bytes * 2 {
        return Vec::new();
    }
    match dsse::decode_hex(trimmed) {
        Some(bytes) if bytes.len() == expected_bytes => bytes,
        _ => Vec::new(),
    }
}

fn push_str_attr(attrs: &mut Vec<KeyValue>, key: &str, value: &str) {
    attrs.push(KeyValue {
        key: key.to_string(),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(value.to_string())),
        }),
    });
}

fn push_non_empty_str(attrs: &mut Vec<KeyValue>, key: &str, value: &str) {
    if !value.is_empty() {
        push_str_attr(attrs, key, value);
    }
}

fn push_int_attr(attrs: &mut Vec<KeyValue>, key: &str, value: i64) {
    attrs.push(KeyValue {
        key: key.to_string(),
        value: Some(AnyValue {
            value: Some(any_value::Value::IntValue(value)),
        }),
    });
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use prost::Message;

    use super::*;

    fn meta() -> ResourceMeta {
        ResourceMeta {
            agent_id: "agent-001".into(),
            hostname: "prod-web-01".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            service_name: "xdr-agent".into(),
            service_version: "0.1.0".into(),
            upstream_mode: "direct".into(),
            probe_layer: String::new(),
            extra_attributes: Vec::new(),
        }
    }

    fn attr_str<'a>(attrs: &'a [KeyValue], key: &str) -> Option<&'a str> {
        attrs.iter().find(|kv| kv.key == key).and_then(|kv| {
            match kv.value.as_ref()?.value.as_ref()? {
                any_value::Value::StringValue(s) => Some(s.as_str()),
                _ => None,
            }
        })
    }

    fn attr_int(attrs: &[KeyValue], key: &str) -> Option<i64> {
        attrs.iter().find(|kv| kv.key == key).and_then(|kv| {
            match kv.value.as_ref()?.value.as_ref()? {
                any_value::Value::IntValue(i) => Some(*i),
                _ => None,
            }
        })
    }

    #[test]
    fn maps_causal_fields_and_snapshot_attributes_to_otlp_and_round_trips_wire_bytes() {
        let mut extra = HashMap::new();
        extra.insert("xdr.snapshot.kind".into(), "ssh_authorized_keys".into());
        extra.insert("xdr.snapshot.id".into(), "snap-1".into());
        extra.insert("xdr.snapshot.index".into(), "0".into());
        extra.insert("xdr.snapshot.total".into(), "1".into());

        let ev = pb::AgentEvent {
            agent_id: "agent-001".into(),
            ts_unix_ns: 1_700_000_000_123_456_789,
            class_uid: 5001,
            activity_id: 2,
            priority: pb::EventPriority::Standard as i32,
            process_guid: "p-1".into(),
            parent_process_guid: "p-0".into(),
            username: "root".into(),
            conn_tuple: "tcp:10.0.0.2:44321>10.0.0.1:443".into(),
            nat_conn_tuple: "tcp:203.0.113.5:55555>10.0.0.1:443".into(),
            trace_id: "0123456789abcdef0123456789abcdef".into(),
            span_id: "0123456789abcdef".into(),
            session_uid: "sess-42".into(),
            cgroup_id: 987654,
            target_path: "/root/.ssh/authorized_keys".into(),
            raw_json: r#"{"class_uid":5001,"activity_id":2,"keys":[]}"#.into(),
            dropped_events: 0,
            attributes: extra,
            community_id: String::new(),
        };

        let req = events_to_otlp_request(&meta(), std::slice::from_ref(&ev));
        // 验证线级编码解码无损
        let wire = req.encode_to_vec();
        let decoded = ExportLogsServiceRequest::decode(wire.as_slice()).unwrap();
        assert_eq!(decoded.resource_logs.len(), 1);

        let rl = &decoded.resource_logs[0];
        let res_attrs = &rl.resource.as_ref().unwrap().attributes;
        assert_eq!(attr_str(res_attrs, "host.name"), Some("prod-web-01"));
        assert_eq!(attr_str(res_attrs, "xdr.upstream.mode"), Some("direct"));

        let rec = &rl.scope_logs[0].log_records[0];
        assert_eq!(rec.time_unix_nano, 1_700_000_000_123_456_789);
        assert_eq!(rec.severity_number, SeverityNumber::Info as i32);
        assert_eq!(rec.trace_id.len(), 16);
        assert_eq!(rec.span_id.len(), 8);
        assert_eq!(attr_int(&rec.attributes, "ocsf.class_uid"), Some(5001));
        assert_eq!(attr_int(&rec.attributes, "ocsf.activity_id"), Some(2));
        assert_eq!(attr_str(&rec.attributes, "xdr.priority"), Some("standard"));
        assert_eq!(
            attr_str(&rec.attributes, "xdr.nat_conn_tuple"),
            Some("tcp:203.0.113.5:55555>10.0.0.1:443")
        );
        assert_eq!(
            attr_str(&rec.attributes, "xdr.session_uid"),
            Some("sess-42")
        );
        assert_eq!(attr_int(&rec.attributes, "xdr.cgroup_id"), Some(987654));
        assert_eq!(
            attr_str(&rec.attributes, "xdr.snapshot.kind"),
            Some("ssh_authorized_keys")
        );

        let line = event_to_ocsf_jsonl(&meta(), &ev);
        assert!(!line.contains('\n'));
        let parsed: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["class_uid"], 5001);
        assert_eq!(parsed["xdr"]["cgroup_id"], 987654);
        assert_eq!(
            parsed["xdr"]["attributes"]["xdr.snapshot.kind"],
            "ssh_authorized_keys"
        );
    }

    #[test]
    fn maps_community_id_to_otlp_and_ocsf_jsonl_without_clobbering_existing() {
        let cid = "1:LQU9qZlK+B5F3KDmev6m5PMibrg=";
        let ev = pb::AgentEvent {
            agent_id: "agent-001".into(),
            ts_unix_ns: 1_700_000_000_000_000_000,
            class_uid: 4001,
            activity_id: 1,
            priority: pb::EventPriority::Low as i32,
            conn_tuple: "tcp:128.232.110.120:34855>66.35.250.204:80".into(),
            community_id: cid.into(),
            raw_json: r#"{"class_uid":4001,"connection_info":{"direction":"outbound","protocol_name":"tcp"}}"#.into(),
            ..Default::default()
        };

        let req = events_to_otlp_request(&meta(), std::slice::from_ref(&ev));
        let rec = &req.resource_logs[0].scope_logs[0].log_records[0];
        assert_eq!(attr_str(&rec.attributes, "xdr.community_id"), Some(cid));

        let line = event_to_ocsf_jsonl(&meta(), &ev);
        let parsed: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["xdr"]["community_id"], cid);
        assert_eq!(parsed["connection_info"]["community_uid"], cid);

        // 若 raw_json 中 connection_info.community_uid 已存在，不覆盖原值
        let pre_populated = pb::AgentEvent {
            raw_json: r#"{"class_uid":4001,"connection_info":{"community_uid":"1:existing"}}"#
                .into(),
            ..ev.clone()
        };
        let parsed_pre: Value =
            serde_json::from_str(&event_to_ocsf_jsonl(&meta(), &pre_populated)).unwrap();
        assert_eq!(parsed_pre["xdr"]["community_id"], cid);
        assert_eq!(parsed_pre["connection_info"]["community_uid"], "1:existing");

        // 若 raw_json 中无 connection_info 对象，仅写入 xdr.community_id，不凭空构造 connection_info
        let no_conn_info = pb::AgentEvent {
            raw_json: r#"{"class_uid":1007}"#.into(),
            ..ev
        };
        let parsed_no_conn: Value =
            serde_json::from_str(&event_to_ocsf_jsonl(&meta(), &no_conn_info)).unwrap();
        assert_eq!(parsed_no_conn["xdr"]["community_id"], cid);
        assert!(parsed_no_conn.get("connection_info").is_none());
    }

    #[test]
    fn ignores_malformed_trace_and_span_ids_without_corrupting_otlp_record() {
        let ev = pb::AgentEvent {
            class_uid: 1007,
            priority: pb::EventPriority::Critical as i32,
            trace_id: "not-valid-hex".into(),
            span_id: "1234".into(),
            raw_json: r#"{"class_uid":1007}"#.into(),
            ..Default::default()
        };
        let req = events_to_otlp_request(&meta(), &[ev]);
        let rec = &req.resource_logs[0].scope_logs[0].log_records[0];
        assert!(rec.trace_id.is_empty());
        assert!(rec.span_id.is_empty());
        assert_eq!(rec.severity_number, SeverityNumber::Error as i32);
    }

    #[test]
    fn prevents_extra_attributes_from_shadowing_canonical_otlp_attributes() {
        let mut extra = HashMap::new();
        extra.insert("ocsf.class_uid".into(), "9999".into());
        extra.insert("ocsf.activity_id".into(), "99".into());
        extra.insert("xdr.priority".into(), "low".into());
        extra.insert("xdr.username".into(), "nobody".into());
        extra.insert("xdr.process_guid".into(), "spoofed-guid".into());
        extra.insert("xdr.community_id".into(), "1:spoofed=".into());
        extra.insert("xdr.cgroup_id".into(), "1".into());
        extra.insert("xdr.target_path".into(), "/dev/null".into());
        extra.insert("lsm_hook".into(), "process_exec".into());

        let ev = pb::AgentEvent {
            class_uid: 1007,
            activity_id: 1,
            priority: pb::EventPriority::Critical as i32,
            username: "root".into(),
            process_guid: "real-guid".into(),
            community_id: "1:LQU9qZlK+B5F3KDmev6m5PMibrg=".into(),
            cgroup_id: 42,
            target_path: "/tmp/evil".into(),
            raw_json: r#"{"class_uid":1007}"#.into(),
            attributes: extra,
            ..Default::default()
        };

        let req = events_to_otlp_request(&meta(), &[ev]);
        let rec = &req.resource_logs[0].scope_logs[0].log_records[0];

        // 任何保留规范属性键最多出现一次且值保持权威字段
        for key in RESERVED_CANONICAL_ATTRS {
            let count = rec.attributes.iter().filter(|kv| kv.key == *key).count();
            assert!(count <= 1, "规范属性 {key} 出现重复 {count} 次");
        }
        assert_eq!(attr_int(&rec.attributes, "ocsf.class_uid"), Some(1007));
        assert_eq!(attr_int(&rec.attributes, "ocsf.activity_id"), Some(1));
        assert_eq!(attr_str(&rec.attributes, "xdr.priority"), Some("critical"));
        assert_eq!(attr_str(&rec.attributes, "xdr.username"), Some("root"));
        assert_eq!(
            attr_str(&rec.attributes, "xdr.process_guid"),
            Some("real-guid")
        );
        assert_eq!(
            attr_str(&rec.attributes, "xdr.community_id"),
            Some("1:LQU9qZlK+B5F3KDmev6m5PMibrg=")
        );
        assert_eq!(attr_int(&rec.attributes, "xdr.cgroup_id"), Some(42));
        assert_eq!(
            attr_str(&rec.attributes, "xdr.target_path"),
            Some("/tmp/evil")
        );
        // 非保留扩展属性仍正常透传
        assert_eq!(attr_str(&rec.attributes, "lsm_hook"), Some("process_exec"));
    }

    #[test]
    fn emits_and_infers_probe_layer_in_otlp_resource_attributes() {
        // 1. meta.probe_layer 显式优先于事件属性与 service_name 推断
        let mut ev_attrs = HashMap::new();
        ev_attrs.insert("xdr.probe_layer".into(), "network".into());
        let ev_with_layer = pb::AgentEvent {
            attributes: ev_attrs,
            ..Default::default()
        };
        let explicit_meta = ResourceMeta {
            service_name: "xdr-agent".into(),
            probe_layer: " cloud ".into(),
            ..Default::default()
        };
        let req = events_to_otlp_request(&explicit_meta, std::slice::from_ref(&ev_with_layer));
        let res_attrs = &req.resource_logs[0].resource.as_ref().unwrap().attributes;
        assert_eq!(attr_str(res_attrs, "xdr.probe_layer"), Some("cloud"));

        // 2. meta.probe_layer 为空时，取批内首条非空 xdr.probe_layer 属性（跳过纯空白）
        let mut blank_attrs = HashMap::new();
        blank_attrs.insert("xdr.probe_layer".into(), "   ".into());
        let ev_blank = pb::AgentEvent {
            attributes: blank_attrs,
            ..Default::default()
        };
        let fallback_ev_meta = ResourceMeta {
            service_name: "xdr-agent".into(),
            ..Default::default()
        };
        let req_ev = events_to_otlp_request(&fallback_ev_meta, &[ev_blank, ev_with_layer]);
        let res_ev_attrs = &req_ev.resource_logs[0]
            .resource
            .as_ref()
            .unwrap()
            .attributes;
        assert_eq!(attr_str(res_ev_attrs, "xdr.probe_layer"), Some("network"));

        // 3. 均无显式值时按 meta.service_name 推断
        for (svc, expected) in [
            ("xdr-ndr-sensor", Some("network")),
            ("edge-ndr-01", Some("network")),
            ("xdr-master", Some("master")),
            ("regional-master", Some("master")),
            ("xdr-agent", Some("host")),
            ("xdr-rasp-java", Some("application")),
            ("python-rasp", Some("application")),
            ("custom-collector", None),
            ("", None),
        ] {
            let m = ResourceMeta {
                service_name: svc.into(),
                ..Default::default()
            };
            let req_svc = events_to_otlp_request(&m, &[]);
            let attrs = &req_svc.resource_logs[0]
                .resource
                .as_ref()
                .unwrap()
                .attributes;
            assert_eq!(
                attr_str(attrs, "xdr.probe_layer"),
                expected,
                "service_name={svc:?}"
            );
        }
    }

    #[test]
    fn event_to_ocsf_jsonl_preserves_origin_agent_id_and_hostname_over_relay_meta() {
        let relay_meta = ResourceMeta {
            agent_id: "master-relay-01".into(),
            hostname: "master-node-01".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            service_name: "xdr-master".into(),
            service_version: "0.1.0".into(),
            upstream_mode: "master".into(),
            probe_layer: "master".into(),
            extra_attributes: Vec::new(),
        };

        let mut attrs = HashMap::new();
        attrs.insert("xdr.origin_agent_id".into(), "leaf-agent-42".into());
        attrs.insert("xdr.origin_hostname".into(), "prod-db-07".into());
        let relayed = pb::AgentEvent {
            agent_id: "master-relay-01".into(),
            class_uid: 1007,
            activity_id: 1,
            raw_json: r#"{"class_uid":1007}"#.into(),
            attributes: attrs,
            ..Default::default()
        };

        let parsed: Value =
            serde_json::from_str(&event_to_ocsf_jsonl(&relay_meta, &relayed)).unwrap();
        assert_eq!(parsed["device"]["uid"], "leaf-agent-42");
        assert_eq!(parsed["device"]["hostname"], "prod-db-07");
        assert_eq!(parsed["xdr"]["agent_id"], "leaf-agent-42");

        // raw_json 中已有局部 device 对象但缺 uid/hostname 时补齐源标识且保留原有字段
        let partial_dev = pb::AgentEvent {
            raw_json: r#"{"class_uid":1007,"device":{"ip":"10.0.0.7"}}"#.into(),
            ..relayed.clone()
        };
        let parsed_partial: Value =
            serde_json::from_str(&event_to_ocsf_jsonl(&relay_meta, &partial_dev)).unwrap();
        assert_eq!(parsed_partial["device"]["ip"], "10.0.0.7");
        assert_eq!(parsed_partial["device"]["uid"], "leaf-agent-42");
        assert_eq!(parsed_partial["device"]["hostname"], "prod-db-07");
        assert_eq!(parsed_partial["xdr"]["agent_id"], "leaf-agent-42");

        // 无 origin 属性或纯空白时回退 meta.agent_id / meta.hostname
        let mut blank_attrs = HashMap::new();
        blank_attrs.insert("xdr.origin_agent_id".into(), "  ".into());
        blank_attrs.insert("xdr.origin_hostname".into(), "".into());
        let no_origin = pb::AgentEvent {
            agent_id: String::new(),
            class_uid: 1007,
            raw_json: r#"{"class_uid":1007}"#.into(),
            attributes: blank_attrs,
            ..Default::default()
        };
        let parsed_fallback: Value =
            serde_json::from_str(&event_to_ocsf_jsonl(&relay_meta, &no_origin)).unwrap();
        assert_eq!(parsed_fallback["device"]["uid"], "master-relay-01");
        assert_eq!(parsed_fallback["device"]["hostname"], "master-node-01");
        assert_eq!(parsed_fallback["xdr"]["agent_id"], "master-relay-01");
    }

    #[test]
    fn verifies_otlp_http_export_response_json_and_protobuf_fail_closed() {
        use crate::pb::otel::collector::logs::v1::ExportLogsPartialSuccess;

        // 空响应或纯空白 -> Ok
        assert!(verify_otlp_http_export_response(b"").is_ok());
        assert!(verify_otlp_http_export_response(b"  \r\n\t ").is_ok());

        // 合法 JSON 无拒收 -> Ok
        assert!(verify_otlp_http_export_response(b"{}").is_ok());
        assert!(verify_otlp_http_export_response(b"  {\"partialSuccess\": null}\n").is_ok());
        assert!(
            verify_otlp_http_export_response(
                br#"{"partialSuccess":{"rejectedLogRecords":0,"errorMessage":"warning only"}}"#
            )
            .is_ok()
        );
        assert!(
            verify_otlp_http_export_response(
                br#"{"partial_success":{"rejected_log_records":"0"}}"#
            )
            .is_ok()
        );

        // JSON camelCase / snake_case（整型与十进制字符串）部分拒收 -> Err 并含 errorMessage
        let err_camel_int = verify_otlp_http_export_response(
            br#"{"partialSuccess":{"rejectedLogRecords":5,"errorMessage":"quota exceeded"}}"#,
        )
        .unwrap_err();
        assert!(err_camel_int.contains('5'), "{err_camel_int}");
        assert!(err_camel_int.contains("quota exceeded"), "{err_camel_int}");

        let err_camel_str = verify_otlp_http_export_response(
            br#"{"partialSuccess":{"rejectedLogRecords":"12","errorMessage":"throttled"}}"#,
        )
        .unwrap_err();
        assert!(err_camel_str.contains("12"), "{err_camel_str}");
        assert!(err_camel_str.contains("throttled"), "{err_camel_str}");

        let err_snake_int = verify_otlp_http_export_response(
            br#"{"partial_success":{"rejected_log_records":3,"error_message":"disk full"}}"#,
        )
        .unwrap_err();
        assert!(err_snake_int.contains('3'), "{err_snake_int}");
        assert!(err_snake_int.contains("disk full"), "{err_snake_int}");

        let err_snake_str = verify_otlp_http_export_response(
            br#"{"partial_success":{"rejected_log_records":"9","error_message":"bad record"}}"#,
        )
        .unwrap_err();
        assert!(err_snake_str.contains('9'), "{err_snake_str}");
        assert!(err_snake_str.contains("bad record"), "{err_snake_str}");

        // JSON 非法/负数/非数字/畸形 JSON 必须 fail-closed
        for bad_json in [
            &br#"{"partialSuccess":{"rejectedLogRecords":-1}}"#[..],
            &br#"{"partialSuccess":{"rejectedLogRecords":"-1"}}"#[..],
            &br#"{"partialSuccess":{"rejectedLogRecords":"abc"}}"#[..],
            &br#"{"partialSuccess":{"rejectedLogRecords":1.5}}"#[..],
            &br#"{"partialSuccess":{"rejectedLogRecords":true}}"#[..],
            &br#"{"partialSuccess":"not-an-object"}"#[..],
            &b"{ malformed json"[..],
            &b"  { \"partialSuccess\": "[..],
        ] {
            assert!(
                verify_otlp_http_export_response(bad_json).is_err(),
                "非法 JSON 必须 fail-closed: {:?}",
                String::from_utf8_lossy(bad_json)
            );
        }

        // Protobuf 合法响应（无 partial_success 或 rejected_log_records == 0，含 0x0a 起始字节与 123 字节长度边界）
        let pb_empty = ExportLogsServiceResponse {
            partial_success: None,
        }
        .encode_to_vec();
        assert!(verify_otlp_http_export_response(&pb_empty).is_ok());

        let pb_zero = ExportLogsServiceResponse {
            partial_success: Some(ExportLogsPartialSuccess {
                rejected_log_records: 0,
                error_message: String::new(),
            }),
        }
        .encode_to_vec();
        assert_eq!(pb_zero[0], 0x0a);
        assert!(verify_otlp_http_export_response(&pb_zero).is_ok());

        // 特殊边界：partial_success 长度恰为 123 (0x7b = '{') 且首字节为 0x0a ('\n')
        let pb_len123_ok = ExportLogsServiceResponse {
            partial_success: Some(ExportLogsPartialSuccess {
                rejected_log_records: 0,
                error_message: "w".repeat(121),
            }),
        }
        .encode_to_vec();
        assert_eq!(&pb_len123_ok[..2], b"\n{");
        assert!(verify_otlp_http_export_response(&pb_len123_ok).is_ok());

        // Protobuf rejected_log_records > 0（含 10 = 0x0a 验证末尾不被误 trim）与 < 0 均报错
        let pb_rej10 = ExportLogsServiceResponse {
            partial_success: Some(ExportLogsPartialSuccess {
                rejected_log_records: 10,
                error_message: "backend overload".into(),
            }),
        }
        .encode_to_vec();
        let err_pb = verify_otlp_http_export_response(&pb_rej10).unwrap_err();
        assert!(err_pb.contains("10"), "{err_pb}");
        assert!(err_pb.contains("backend overload"), "{err_pb}");

        let pb_rej_neg = ExportLogsServiceResponse {
            partial_success: Some(ExportLogsPartialSuccess {
                rejected_log_records: -2,
                error_message: "invalid count".into(),
            }),
        }
        .encode_to_vec();
        assert!(verify_otlp_http_export_response(&pb_rej_neg).is_err());

        // 非 JSON 畸形垃圾字节必须 fail-closed
        for garbage in [
            &b"<html>502 Bad Gateway</html>"[..],
            &b"not-a-protobuf-payload"[..],
            &b"\xff\xff\xff"[..],
            &b"[]"[..],
            &b"null"[..],
        ] {
            assert!(
                verify_otlp_http_export_response(garbage).is_err(),
                "畸形响应体必须 fail-closed: {:?}",
                garbage
            );
        }
    }

    #[test]
    fn sanitizes_and_emits_extra_resource_attributes_without_shadowing_reserved_keys() {
        let mut raw_extra: Vec<(String, String)> = RESERVED_RESOURCE_ATTRS
            .iter()
            .map(|k| ((*k).to_string(), "spoofed".to_string()))
            .collect();
        raw_extra.push(("  \x07\n  ".into(), "empty-key".into()));
        raw_extra.push(("k8s.namespace.name\x00".into(), "  prod\r\n ".into()));
        raw_extra.push(("k8s.namespace.name".into(), "shadow-second".into()));
        raw_extra.push(("k8s.pod.name".into(), "web-01".into()));
        raw_extra.push(("long_key_".to_string() + &"键".repeat(60), "你".repeat(200)));
        for i in 0..80 {
            raw_extra.push((format!("label.{i:03}"), format!("val-{i}")));
        }

        let cleaned = sanitize_extra_attributes(&raw_extra);
        assert_eq!(cleaned.len(), MAX_EXTRA_RESOURCE_ATTRS);
        for (k, v) in &cleaned {
            assert!(!k.is_empty());
            assert!(!RESERVED_RESOURCE_ATTRS.contains(&k.as_str()));
            assert!(k.len() <= MAX_EXTRA_RESOURCE_ATTR_KEY_BYTES);
            assert!(v.len() <= MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES);
            assert!(!k.chars().any(|c| c.is_ascii_control()));
            assert!(!v.chars().any(|c| c.is_ascii_control()));
        }
        assert_eq!(cleaned[0], ("k8s.namespace.name".into(), "prod".into()));
        assert_eq!(cleaned[1], ("k8s.pod.name".into(), "web-01".into()));

        let mut m = meta();
        m.extra_attributes = raw_extra;
        let req = events_to_otlp_request(&m, &[]);
        let wire = req.encode_to_vec();
        let decoded = ExportLogsServiceRequest::decode(wire.as_slice()).unwrap();
        let res_attrs = &decoded.resource_logs[0]
            .resource
            .as_ref()
            .unwrap()
            .attributes;

        // Reserved core identity keys keep authoritative values and appear at most once
        assert_eq!(attr_str(res_attrs, "xdr.agent.id"), Some("agent-001"));
        assert_eq!(attr_str(res_attrs, "host.name"), Some("prod-web-01"));
        assert_eq!(attr_str(res_attrs, "service.name"), Some("xdr-agent"));
        assert_eq!(
            res_attrs.iter().filter(|kv| kv.key == "host.name").count(),
            1
        );
        assert_eq!(
            res_attrs
                .iter()
                .filter(|kv| kv.key == "xdr.agent_id")
                .count(),
            0
        );
        // Valid extra attributes are present
        assert_eq!(attr_str(res_attrs, "k8s.namespace.name"), Some("prod"));
        assert_eq!(attr_str(res_attrs, "k8s.pod.name"), Some("web-01"));
    }
}
