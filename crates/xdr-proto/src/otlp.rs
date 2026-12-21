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
/// 每条事件记录从 `Resource.attributes` / 注册标签受控提升的工作负载属性最大条目数。
pub const MAX_PROMOTED_WORKLOAD_ATTRS: usize = 16;
/// 受控提升工作负载属性键的最大 UTF-8 字节长度。
pub const MAX_PROMOTED_WORKLOAD_KEY_BYTES: usize = 64;
/// 受控提升工作负载属性值的最大 UTF-8 字节长度。
pub const MAX_PROMOTED_WORKLOAD_VAL_BYTES: usize = 256;
/// 单条事件记录受控提升工作负载属性的累计 `key.len() + value.len()` 上限（字节）。
pub const MAX_PROMOTED_WORKLOAD_BYTES_PER_RECORD: usize = 2_048;
/// 源服务名 `xdr.origin_service_name` 最大 UTF-8 字节长度。
pub const MAX_ORIGIN_SERVICE_NAME_BYTES: usize = 128;
/// `direct` 模式单次扫描 `ResourceMeta.extra_attributes` 的最大原始条目数（与 `xdr-master` 的 `256` 原始属性上限对齐，防无界扫描且不被 `64` 项 Resource 上限提前截断 Tier-0 K8s 标签）。
const MAX_DIRECT_RAW_EXTRA_ATTRS: usize = 256;

/// 严禁从 `Resource.attributes` / 注册标签提升至事件记录属性的小写安全黑名单键集合（60 项）。
///
/// 覆盖过滤器/关联器控制键、运维元数据键、单事件请求/取证属性与无前缀规范事件坐标，
/// 由 `crates/xdr-proto` 作为 Tier 1 唯一权威来源供 `direct` 导出与 `xdr-master` 共同复用。
pub const WORKLOAD_PROMOTION_DENYLIST: &[&str] = &[
    "lsm_blocked",
    "lsm_action",
    "lsm_mode",
    "lsm_hook",
    "policy_integrity_tampered",
    "policyintegritytampered",
    "policy_version",
    "app_protection_mode",
    "protection_mode",
    "enforcement_action",
    "rule_id",
    "action",
    "mode",
    "severity_id",
    "activity_name",
    "ioa_id",
    "detail",
    "suppressed_count",
    "sink_category",
    "app.protocol",
    "direction",
    "status_id",
    "trace_id",
    "span_id",
    "runtime_kind",
    "agent_id",
    "master_node_id",
    "zone_scope",
    "group",
    "keepalive_interval_secs",
    "backcheck_port",
    "app_port",
    // 单事件请求/取证属性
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
    // 无前缀规范事件坐标属性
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

/// 按小写规范键索引的工作负载属性映射：`canonical_lower -> (canonical_key, value, is_alias)`。
pub type CanonicalWorkloadMap = BTreeMap<String, (String, String, bool)>;

/// 判断字符是否为工作负载属性键禁止字符：任意 Unicode 空白、C0/C1 控制字符、
/// Unicode 行/段分隔符、零宽/格式控制符、双向控制/隔离符及 BOM。
pub fn is_forbidden_key_char(ch: char) -> bool {
    ch.is_whitespace()
        || ch.is_control()
        || matches!(
            ch,
            '\u{200B}'..='\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
        )
}

/// 剥离全部 Unicode C0/C1 控制字符与 Unicode 行/段分隔符（`\u{2028}` / `\u{2029}`），
/// 同时保留合法 UTF-8 与 CJK 文本。
pub fn strip_control_chars(raw: &str) -> String {
    raw.chars()
        .filter(|&ch| !(ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}')))
        .collect()
}

/// 清洗工作负载属性文本：剥离全部 Unicode C0/C1 控制字符与行/段分隔符、修剪首尾空白、
/// 按 UTF-8 字符边界截断至 `<= max_bytes` 后再次修剪。
pub fn sanitize_bounded_workload_str(raw: &str, max_bytes: usize) -> String {
    let cleaned = strip_control_chars(raw);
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

/// [`sanitize_bounded_workload_str`] 的转发入口，保持既有调用方无缝继承完整 Unicode 控制字符清洗。
pub fn sanitize_workload_text(raw: &str, max_bytes: usize) -> String {
    sanitize_bounded_workload_str(raw, max_bytes)
}

fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
}

/// 判断给定小写属性键是否命中工作负载属性提升安全黑名单。
///
/// 同时拒绝 [`RESERVED_RESOURCE_ATTRS`]、`RESERVED_CANONICAL_ATTRS`（均大小写不敏感）、
/// 保留前缀（`xdr.` / `ocsf.` / `telemetry.sdk.` / `rasp.`）以及 60 项 [`WORKLOAD_PROMOTION_DENYLIST`]。
pub fn is_denylisted_workload_key(key_lower: &str) -> bool {
    RESERVED_RESOURCE_ATTRS
        .iter()
        .any(|r| r.eq_ignore_ascii_case(key_lower))
        || RESERVED_CANONICAL_ATTRS
            .iter()
            .any(|r| r.eq_ignore_ascii_case(key_lower))
        || starts_with_ignore_ascii_case(key_lower, "xdr.")
        || starts_with_ignore_ascii_case(key_lower, "ocsf.")
        || starts_with_ignore_ascii_case(key_lower, "telemetry.sdk.")
        || starts_with_ignore_ascii_case(key_lower, "rasp.")
        || WORKLOAD_PROMOTION_DENYLIST
            .iter()
            .any(|k| k.eq_ignore_ascii_case(key_lower))
}

/// 清洗并规范化工作负载属性键（先截断至 `<= 64` 字节并拒绝 Unicode 空白/控制/零宽/双向禁止字符，
/// 再检查黑名单与 4 项短别名映射）。
///
/// 返回 `Some((canonical_lower, canonical_key, is_alias))`，拒绝非法或黑名单键返回 `None`。
pub fn sanitize_and_canonicalize_workload_key(raw_key: &str) -> Option<(String, String, bool)> {
    let key = sanitize_bounded_workload_str(raw_key, MAX_PROMOTED_WORKLOAD_KEY_BYTES);
    if key.is_empty() || key.chars().any(is_forbidden_key_char) {
        return None;
    }
    let key_lower = key.to_ascii_lowercase();
    if is_denylisted_workload_key(&key_lower) {
        return None;
    }
    let (canonical_key, is_alias) = match key_lower.as_str() {
        "namespace" => ("k8s.namespace.name".to_string(), true),
        "pod_name" => ("k8s.pod.name".to_string(), true),
        "pod_uid" => ("k8s.pod.uid".to_string(), true),
        "workload" => ("workload_name".to_string(), true),
        "k8s.namespace.name" => ("k8s.namespace.name".to_string(), false),
        "k8s.pod.name" => ("k8s.pod.name".to_string(), false),
        "k8s.pod.uid" => ("k8s.pod.uid".to_string(), false),
        "workload_name" => ("workload_name".to_string(), false),
        _ => (key, false),
    };
    let canonical_lower = canonical_key.to_ascii_lowercase();
    Some((canonical_lower, canonical_key, is_alias))
}

/// 清洗并插入单条工作负载属性到 [`CanonicalWorkloadMap`]：
/// - 先清洗值并跳过空值（防止空值遮蔽同源后续有效值或短别名）；
/// - 同一来源内规范键始终优于短别名，同类重复键保留首个有效非空值。
pub fn insert_canonical_workload_attr(
    map: &mut CanonicalWorkloadMap,
    raw_key: &str,
    raw_val: &str,
) {
    let val = sanitize_bounded_workload_str(raw_val, MAX_PROMOTED_WORKLOAD_VAL_BYTES);
    if val.is_empty() {
        return;
    }
    let Some((canonical_lower, canonical_key, is_alias)) =
        sanitize_and_canonicalize_workload_key(raw_key)
    else {
        return;
    };
    match map.get_mut(&canonical_lower) {
        None => {
            map.insert(canonical_lower, (canonical_key, val, is_alias));
        }
        Some(existing) => {
            if existing.2 && !is_alias {
                *existing = (canonical_key, val, false);
            }
        }
    }
}

fn workload_attr_priority_rank(key_lower: &str) -> (u8, u8) {
    match key_lower {
        "k8s.namespace.name" => (0, 0),
        "k8s.pod.name" => (0, 1),
        "k8s.pod.uid" => (0, 2),
        "workload_name" => (0, 3),
        _ if key_lower.starts_with("k8s.") || key_lower.starts_with("workload.") => (0, 4),
        "service.namespace" | "service.instance.id" => (1, 0),
        _ if key_lower.starts_with("deployment.")
            || key_lower.starts_with("container.")
            || key_lower.starts_with("cloud.")
            || key_lower.starts_with("app.") =>
        {
            (1, 0)
        }
        _ => (2, 0),
    }
}

/// 跨源合并并按三档确定性优先级输出最终受控提升工作负载属性列表（`<= 16` 项、`<= 2,048` 字节/记录）：
/// - `fresh`（新鲜 `Resource.attributes`）永远优先于 `fallback`（注册标签回退）；
/// - Tier 0：`k8s.namespace.name`、`k8s.pod.name`、`k8s.pod.uid`、`workload_name`、其余 `k8s.*`/`workload.*`；
/// - Tier 1：`service.namespace`、`service.instance.id`、`deployment.*`、`container.*`、`cloud.*`、`app.*`；
/// - Tier 2：其余自定义业务标签（同档按小写键字典序）。
pub fn finalize_promoted_workload_attrs(
    fresh: &CanonicalWorkloadMap,
    fallback: Option<&CanonicalWorkloadMap>,
) -> Vec<(String, String)> {
    let mut merged: BTreeMap<String, (String, String)> = fresh
        .iter()
        .map(|(k_lower, (k, v, _))| (k_lower.clone(), (k.clone(), v.clone())))
        .collect();
    if let Some(fb) = fallback {
        for (k_lower, (k, v, _)) in fb {
            merged
                .entry(k_lower.clone())
                .or_insert_with(|| (k.clone(), v.clone()));
        }
    }

    let mut ranked: Vec<(String, (String, String))> = merged.into_iter().collect();
    ranked.sort_by(|(a_lower, _), (b_lower, _)| {
        workload_attr_priority_rank(a_lower)
            .cmp(&workload_attr_priority_rank(b_lower))
            .then_with(|| a_lower.cmp(b_lower))
    });

    let mut out = Vec::with_capacity(ranked.len().min(MAX_PROMOTED_WORKLOAD_ATTRS));
    let mut total_bytes = 0usize;
    for (_, (k, v)) in ranked {
        if out.len() >= MAX_PROMOTED_WORKLOAD_ATTRS {
            break;
        }
        let entry_bytes = k.len().saturating_add(v.len());
        if total_bytes.saturating_add(entry_bytes) > MAX_PROMOTED_WORKLOAD_BYTES_PER_RECORD {
            continue;
        }
        total_bytes = total_bytes.saturating_add(entry_bytes);
        out.push((k, v));
    }
    out
}

fn is_keepalive_event(ev: &pb::AgentEvent) -> bool {
    ev.attributes.iter().any(|(k, v)| {
        (k.eq_ignore_ascii_case("xdr.keepalive") && v.trim().eq_ignore_ascii_case("true"))
            || (k.eq_ignore_ascii_case("xdr.event_kind")
                && v.trim().eq_ignore_ascii_case("keepalive"))
    })
}

fn is_master_resource_meta(meta: &ResourceMeta) -> bool {
    meta.probe_layer.trim().eq_ignore_ascii_case("master")
        || (meta.probe_layer.trim().is_empty()
            && infer_probe_layer_from_service_name(&meta.service_name) == Some("master"))
}

fn direct_origin_service_name(meta: &ResourceMeta) -> Option<String> {
    if is_master_resource_meta(meta) {
        return None;
    }
    let cleaned = sanitize_bounded_workload_str(&meta.service_name, MAX_ORIGIN_SERVICE_NAME_BYTES);
    (!cleaned.is_empty() && !cleaned.eq_ignore_ascii_case("xdr-master")).then_some(cleaned)
}

fn merge_direct_resource_attrs(
    meta: &ResourceMeta,
    ev: &pb::AgentEvent,
    out: &mut BTreeMap<String, String>,
) {
    if is_keepalive_event(ev) || is_master_resource_meta(meta) {
        return;
    }
    let mut existing_lower: BTreeSet<String> = ev
        .attributes
        .keys()
        .map(|k| k.to_ascii_lowercase())
        .collect();

    if let Some(svc) = direct_origin_service_name(meta)
        && existing_lower.insert("xdr.origin_service_name".to_string())
    {
        out.insert("xdr.origin_service_name".to_string(), svc);
    }

    let mut workload_map = CanonicalWorkloadMap::new();
    for (k, v) in meta
        .extra_attributes
        .iter()
        .take(MAX_DIRECT_RAW_EXTRA_ATTRS)
    {
        insert_canonical_workload_attr(&mut workload_map, k, v);
    }
    for (k, v) in finalize_promoted_workload_attrs(&workload_map, None) {
        if existing_lower.insert(k.to_ascii_lowercase()) {
            out.insert(k, v);
        }
    }
}

/// 清洗 `ResourceMeta.extra_attributes`：
/// - 剥离全部 Unicode C0/C1 控制字符及行/段分隔符并修剪首尾空白；
/// - 跳过空键、含禁止字符（Unicode 空白/控制/零宽/双向字符）的键、空值与全部核心保留键（[`RESERVED_RESOURCE_ATTRS`]，大小写不敏感）；
/// - 跳过空值后再按小写键去重（保留首次出现的有效非空值）；
/// - 截断至最多 `64` 项，键 `<= 128` 字节、值 `<= 512` 字节（均对齐 UTF-8 字符边界）。
pub fn sanitize_extra_attributes(attrs: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(attrs.len().min(MAX_EXTRA_RESOURCE_ATTRS));
    let mut seen_lower = BTreeSet::new();
    for (raw_k, raw_v) in attrs {
        if out.len() >= MAX_EXTRA_RESOURCE_ATTRS {
            break;
        }
        let key = sanitize_bounded_workload_str(raw_k, MAX_EXTRA_RESOURCE_ATTR_KEY_BYTES);
        if key.is_empty()
            || key.chars().any(is_forbidden_key_char)
            || RESERVED_RESOURCE_ATTRS
                .iter()
                .any(|r| r.eq_ignore_ascii_case(&key))
        {
            continue;
        }
        let val = sanitize_bounded_workload_str(raw_v, MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES);
        if val.is_empty() {
            continue;
        }
        if !seen_lower.insert(key.to_ascii_lowercase()) {
            continue;
        }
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
    let mut merged_attrs: BTreeMap<String, String> = ev
        .attributes
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    merge_direct_resource_attrs(meta, ev, &mut merged_attrs);
    if !merged_attrs.is_empty() {
        xdr.insert(
            "attributes".into(),
            serde_json::to_value(merged_attrs).unwrap_or(Value::Null),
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
    // 并过滤与顶层规范属性同名的键，防止接收端 last-write-wins 导致规范属性被覆盖或伪造；
    // 在 `direct`（或默认空 `upstream_mode`）模式下对非 Master 非保活记录合入工作负载 Resource 扩展属性与
    // `xdr.origin_service_name`，使 `direct` 与 `master` 北向导出在记录级 100% 同构，
    // 同时保持 `upstream_mode == "master"` 南向叶探针 OTLP 精简。
    let mut sorted_extra: BTreeMap<String, String> = ev
        .attributes
        .iter()
        .filter(|(k, _)| {
            !RESERVED_CANONICAL_ATTRS
                .iter()
                .any(|reserved| reserved.eq_ignore_ascii_case(k))
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let upstream_mode = meta.upstream_mode.trim();
    if upstream_mode.is_empty() || upstream_mode.eq_ignore_ascii_case("direct") {
        merge_direct_resource_attrs(meta, ev, &mut sorted_extra);
    }
    for (k, v) in sorted_extra {
        push_str_attr(&mut attrs, &k, &v);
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

    #[test]
    fn direct_otlp_and_jsonl_emit_isomorphic_workload_attrs_without_clobbering_or_polluting_keepalive()
     {
        let direct_meta = ResourceMeta {
            agent_id: "gw-direct-01".into(),
            hostname: "orders-gw-pod-0".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            service_name: "  orders-gw\x07\n ".into(),
            service_version: "0.1.0".into(),
            upstream_mode: "direct".into(),
            probe_layer: "application".into(),
            extra_attributes: vec![
                ("k8s.namespace.name".into(), "prod".into()),
                ("k8s.pod.name".into(), "orders-gw-pod-0".into()),
                ("workload_name".into(), "orders".into()),
                ("custom.keep".into(), "from-resource".into()),
                ("empty.val".into(), "   ".into()),
                ("ocsf.class_uid".into(), "9999".into()),
                (
                    "xdr.origin_service_name".into(),
                    "spoofed-from-extra".into(),
                ),
            ],
        };

        let mut per_event = HashMap::new();
        // Case-insensitive match must preserve the per-event attribute and never overwrite it.
        per_event.insert("CUSTOM.KEEP".into(), "from-event".into());
        per_event.insert("sink_category".into(), "virtual_patch".into());
        let ev = pb::AgentEvent {
            agent_id: "gw-direct-01".into(),
            ts_unix_ns: 1_700_000_000_000_000_000,
            class_uid: 6003,
            activity_id: 1,
            priority: pb::EventPriority::Critical as i32,
            raw_json: r#"{"class_uid":6003,"blocked":true}"#.into(),
            attributes: per_event,
            ..Default::default()
        };

        // 1. Direct OTLP LogRecord.attributes carry workload attrs + xdr.origin_service_name.
        let otlp_req = events_to_otlp_request(&direct_meta, std::slice::from_ref(&ev));
        let rec_attrs = &otlp_req.resource_logs[0].scope_logs[0].log_records[0].attributes;
        assert_eq!(attr_str(rec_attrs, "k8s.namespace.name"), Some("prod"));
        assert_eq!(attr_str(rec_attrs, "k8s.pod.name"), Some("orders-gw-pod-0"));
        assert_eq!(attr_str(rec_attrs, "workload_name"), Some("orders"));
        assert_eq!(
            attr_str(rec_attrs, "xdr.origin_service_name"),
            Some("orders-gw")
        );
        assert_eq!(attr_str(rec_attrs, "CUSTOM.KEEP"), Some("from-event"));
        assert_eq!(attr_str(rec_attrs, "custom.keep"), None);
        assert_eq!(attr_str(rec_attrs, "empty.val"), None);
        assert_eq!(attr_int(rec_attrs, "ocsf.class_uid"), Some(6003));
        assert_eq!(
            rec_attrs
                .iter()
                .filter(|kv| kv.key.eq_ignore_ascii_case("ocsf.class_uid"))
                .count(),
            1
        );

        // 2. Direct JSONL xdr.attributes carry the exact same workload attrs + xdr.origin_service_name.
        let jsonl: Value = serde_json::from_str(&event_to_ocsf_jsonl(&direct_meta, &ev)).unwrap();
        let ja = &jsonl["xdr"]["attributes"];
        assert_eq!(ja["k8s.namespace.name"], "prod");
        assert_eq!(ja["k8s.pod.name"], "orders-gw-pod-0");
        assert_eq!(ja["workload_name"], "orders");
        assert_eq!(ja["xdr.origin_service_name"], "orders-gw");
        assert_eq!(ja["CUSTOM.KEEP"], "from-event");
        assert!(ja.get("custom.keep").is_none());
        assert!(ja.get("empty.val").is_none());
        assert!(ja.get("ocsf.class_uid").is_none());

        // 3. Existing per-event xdr.origin_service_name (even different case) is never overwritten.
        let mut ev_with_svc = ev.clone();
        ev_with_svc
            .attributes
            .insert("XDR.ORIGIN_SERVICE_NAME".into(), "explicit-svc".into());
        let otlp_svc = events_to_otlp_request(&direct_meta, std::slice::from_ref(&ev_with_svc));
        let svc_attrs = &otlp_svc.resource_logs[0].scope_logs[0].log_records[0].attributes;
        assert_eq!(
            attr_str(svc_attrs, "XDR.ORIGIN_SERVICE_NAME"),
            Some("explicit-svc")
        );
        assert_eq!(attr_str(svc_attrs, "xdr.origin_service_name"), None);
        let jsonl_svc: Value =
            serde_json::from_str(&event_to_ocsf_jsonl(&direct_meta, &ev_with_svc)).unwrap();
        assert_eq!(
            jsonl_svc["xdr"]["attributes"]["XDR.ORIGIN_SERVICE_NAME"],
            "explicit-svc"
        );
        assert!(
            jsonl_svc["xdr"]["attributes"]
                .get("xdr.origin_service_name")
                .is_none()
        );

        // 4. Keepalive events (`xdr.keepalive=true` and `xdr.event_kind=keepalive`) stay clean.
        for (k, v) in [("xdr.keepalive", "true"), ("xdr.event_kind", "keepalive")] {
            let mut ka_attrs = HashMap::new();
            ka_attrs.insert(k.into(), v.into());
            let ka = pb::AgentEvent {
                agent_id: "gw-direct-01".into(),
                class_uid: 5001,
                raw_json: r#"{"class_uid":5001,"keepalive":true}"#.into(),
                attributes: ka_attrs,
                ..Default::default()
            };
            let ka_otlp = events_to_otlp_request(&direct_meta, std::slice::from_ref(&ka));
            let ka_rec = &ka_otlp.resource_logs[0].scope_logs[0].log_records[0].attributes;
            assert_eq!(attr_str(ka_rec, "k8s.namespace.name"), None);
            assert_eq!(attr_str(ka_rec, "workload_name"), None);
            assert_eq!(attr_str(ka_rec, "xdr.origin_service_name"), None);

            let ka_jsonl: Value =
                serde_json::from_str(&event_to_ocsf_jsonl(&direct_meta, &ka)).unwrap();
            assert!(
                ka_jsonl["xdr"]["attributes"]
                    .get("k8s.namespace.name")
                    .is_none()
            );
            assert!(ka_jsonl["xdr"]["attributes"].get("workload_name").is_none());
            assert!(
                ka_jsonl["xdr"]["attributes"]
                    .get("xdr.origin_service_name")
                    .is_none()
            );
        }

        // 5. Leaf probe with service_name == "xdr-master" MUST NOT emit xdr.origin_service_name="xdr-master".
        let mut spoof_svc_meta = direct_meta;
        spoof_svc_meta.service_name = "XDR-MASTER".into();
        let spoof_otlp = events_to_otlp_request(&spoof_svc_meta, std::slice::from_ref(&ev));
        let spoof_rec = &spoof_otlp.resource_logs[0].scope_logs[0].log_records[0].attributes;
        assert_eq!(attr_str(spoof_rec, "xdr.origin_service_name"), None);
        assert_eq!(attr_str(spoof_rec, "k8s.namespace.name"), Some("prod"));
    }

    #[test]
    fn master_southbound_leaf_otlp_stays_lean_and_master_northbound_preserves_relayed_origin() {
        // 1. Southbound leaf (`upstream_mode="master"`) carries workload attrs in Resource.attributes ONLY,
        //    NOT duplicated into LogRecord.attributes.
        let leaf_master_meta = ResourceMeta {
            agent_id: "leaf-gw-01".into(),
            hostname: "leaf-pod-1".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            service_name: "orders-gw".into(),
            service_version: "0.1.0".into(),
            upstream_mode: "master".into(),
            probe_layer: "application".into(),
            extra_attributes: vec![
                ("k8s.namespace.name".into(), "prod".into()),
                ("k8s.pod.name".into(), "leaf-pod-1".into()),
                ("workload_name".into(), "orders".into()),
            ],
        };
        let leaf_ev = pb::AgentEvent {
            agent_id: "leaf-gw-01".into(),
            class_uid: 6003,
            raw_json: r#"{"class_uid":6003}"#.into(),
            ..Default::default()
        };
        let sb_req = events_to_otlp_request(&leaf_master_meta, &[leaf_ev]);
        let sb_res = &sb_req.resource_logs[0]
            .resource
            .as_ref()
            .unwrap()
            .attributes;
        assert_eq!(attr_str(sb_res, "k8s.namespace.name"), Some("prod"));
        assert_eq!(attr_str(sb_res, "service.name"), Some("orders-gw"));
        let sb_rec = &sb_req.resource_logs[0].scope_logs[0].log_records[0].attributes;
        assert_eq!(attr_str(sb_rec, "k8s.namespace.name"), None);
        assert_eq!(attr_str(sb_rec, "k8s.pod.name"), None);
        assert_eq!(attr_str(sb_rec, "workload_name"), None);
        assert_eq!(attr_str(sb_rec, "xdr.origin_service_name"), None);

        // 2. Northbound Master (`probe_layer="master"`, `service_name="xdr-master"`) JSONL & OTLP
        //    preserve relayed leaf `xdr.origin_service_name` and NEVER inject `"xdr-master"` or
        //    Master's own `extra_attributes`.
        let master_nb_meta = ResourceMeta {
            agent_id: "master-root-01".into(),
            hostname: "master-host-01".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            service_name: "xdr-master".into(),
            service_version: "0.1.0".into(),
            upstream_mode: "direct".into(),
            probe_layer: "master".into(),
            extra_attributes: vec![("k8s.pod.name".into(), "master-pod-should-not-leak".into())],
        };
        let mut relayed_attrs = HashMap::new();
        relayed_attrs.insert("xdr.origin_agent_id".into(), "leaf-gw-01".into());
        relayed_attrs.insert("xdr.origin_hostname".into(), "leaf-pod-1".into());
        relayed_attrs.insert("xdr.origin_service_name".into(), "orders-gw".into());
        relayed_attrs.insert("k8s.namespace.name".into(), "prod".into());
        let relayed_ev = pb::AgentEvent {
            agent_id: "master-root-01".into(),
            class_uid: 6003,
            raw_json: r#"{"class_uid":6003}"#.into(),
            attributes: relayed_attrs,
            ..Default::default()
        };

        let nb_jsonl: Value =
            serde_json::from_str(&event_to_ocsf_jsonl(&master_nb_meta, &relayed_ev)).unwrap();
        assert_eq!(
            nb_jsonl["xdr"]["attributes"]["xdr.origin_service_name"],
            "orders-gw"
        );
        assert_eq!(nb_jsonl["xdr"]["attributes"]["k8s.namespace.name"], "prod");
        assert!(nb_jsonl["xdr"]["attributes"].get("k8s.pod.name").is_none());

        let nb_otlp = events_to_otlp_request(&master_nb_meta, std::slice::from_ref(&relayed_ev));
        let nb_rec = &nb_otlp.resource_logs[0].scope_logs[0].log_records[0].attributes;
        assert_eq!(
            attr_str(nb_rec, "xdr.origin_service_name"),
            Some("orders-gw")
        );
        assert_eq!(attr_str(nb_rec, "k8s.pod.name"), None);

        // Relayed leaf event with NO xdr.origin_service_name MUST NOT get "xdr-master" injected!
        let bare_relayed = pb::AgentEvent {
            agent_id: "master-root-01".into(),
            class_uid: 4001,
            raw_json: r#"{"class_uid":4001}"#.into(),
            ..Default::default()
        };
        let bare_jsonl: Value =
            serde_json::from_str(&event_to_ocsf_jsonl(&master_nb_meta, &bare_relayed)).unwrap();
        assert!(bare_jsonl["xdr"].get("attributes").is_none());
        let bare_otlp = events_to_otlp_request(&master_nb_meta, &[bare_relayed]);
        let bare_rec = &bare_otlp.resource_logs[0].scope_logs[0].log_records[0].attributes;
        assert_eq!(attr_str(bare_rec, "xdr.origin_service_name"), None);
        assert_eq!(attr_str(bare_rec, "k8s.pod.name"), None);
    }

    #[test]
    fn sanitize_extra_attributes_blocks_mixed_case_reserved_empty_shadowing_and_case_collisions() {
        let raw_extra = vec![
            // Mixed-case RESERVED_RESOURCE_ATTRS must all be rejected
            ("SERVICE.NAME".into(), "spoof-svc".into()),
            ("Host.Name".into(), "spoof-host".into()),
            ("XDR.AGENT.ID".into(), "spoof-agent".into()),
            ("XDR.PROBE_LAYER".into(), "master".into()),
            ("Os.Type".into(), "plan9".into()),
            ("XDR.UPSTREAM.MODE".into(), "direct".into()),
            // Empty / control-only value BEFORE valid value must NOT shadow the valid entry
            ("k8s.namespace.name".into(), "   \x00\r\n\t ".into()),
            ("k8s.namespace.name".into(), "prod".into()),
            // Case-insensitive dedup keeps first non-empty valid value
            ("K8S.POD.NAME".into(), "  \x07 ".into()),
            ("K8S.POD.NAME".into(), "orders-pod-0".into()),
            ("k8s.pod.name".into(), "shadow-lower".into()),
            ("Custom.Tag".into(), "first".into()),
            ("custom.tag".into(), "second".into()),
        ];

        let cleaned = sanitize_extra_attributes(&raw_extra);
        assert_eq!(
            cleaned,
            vec![
                ("k8s.namespace.name".into(), "prod".into()),
                ("K8S.POD.NAME".into(), "orders-pod-0".into()),
                ("Custom.Tag".into(), "first".into()),
            ]
        );
    }

    #[test]
    fn direct_export_enforces_shared_denylist_alias_canonicalization_and_three_tier_caps() {
        assert_eq!(WORKLOAD_PROMOTION_DENYLIST.len(), 60);

        let padded_lsm_blocked = format!("lsm_blocked{}X", " ".repeat(53));
        assert_eq!(
            padded_lsm_blocked.len(),
            MAX_PROMOTED_WORKLOAD_KEY_BYTES + 1
        );
        let padded_client_addr = format!("client.address{}X", " ".repeat(50));
        assert_eq!(
            padded_client_addr.len(),
            MAX_PROMOTED_WORKLOAD_KEY_BYTES + 1
        );

        let mut extra = vec![
            // Forbidden denylist & prefix smuggling attempts (exact, mixed-case, and 64B-padded)
            ("lsm_blocked".into(), "true".into()),
            ("LSM_BLOCKED".into(), "true".into()),
            (padded_lsm_blocked.clone(), "true".into()),
            (padded_client_addr.clone(), "203.0.113.9".into()),
            ("rasp.blocked".into(), "true".into()),
            ("RASP.ACTION".into(), "block_request".into()),
            ("xdr.keepalive".into(), "true".into()),
            ("xdr.rollup".into(), "true".into()),
            ("xdr.origin_agent_id".into(), "spoofed-agent".into()),
            ("xdr.watchdog.alert".into(), "offline".into()),
            ("ocsf.class_uid".into(), "2005".into()),
            ("telemetry.sdk.name".into(), "spoofed-sdk".into()),
            ("http.request.method".into(), "DELETE".into()),
            ("url.path".into(), "/admin".into()),
            ("community_id".into(), "1:spoof=".into()),
            ("keepalive_interval_secs".into(), "1".into()),
            // Short aliases + canonical overrides (canonical must beat alias regardless of order)
            ("namespace".into(), "alias-ns".into()),
            ("k8s.namespace.name".into(), "prod-ns".into()),
            ("pod_name".into(), "orders-pod-1".into()),
            ("pod_uid".into(), "uid-123".into()),
            ("workload".into(), "orders-wl".into()),
            // Tier 1 attributes (must outrank Tier 2 custom tags)
            ("deployment.environment".into(), "prod".into()),
            ("cloud.region".into(), "us-east-1".into()),
            ("service.namespace".into(), "commerce".into()),
        ];
        // Add 20 Tier 2 custom tags (alphabetically before "k8s.*"/"workload_name" to prove 3-tier ranking)
        for i in 0..20 {
            extra.push((format!("aaa_custom_{i:02}"), format!("val-{i:02}")));
        }

        let direct_meta = ResourceMeta {
            agent_id: "gw-direct-sec-01".into(),
            hostname: "orders-pod-1".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            service_name: "orders-gw".into(),
            service_version: "0.1.0".into(),
            upstream_mode: "direct".into(),
            probe_layer: "application".into(),
            extra_attributes: extra,
        };
        let ev = pb::AgentEvent {
            agent_id: "gw-direct-sec-01".into(),
            class_uid: 6003,
            activity_id: 1,
            priority: pb::EventPriority::Critical as i32,
            raw_json: r#"{"class_uid":6003,"blocked":true}"#.into(),
            ..Default::default()
        };

        let otlp_req = events_to_otlp_request(&direct_meta, std::slice::from_ref(&ev));
        let rec_attrs = &otlp_req.resource_logs[0].scope_logs[0].log_records[0].attributes;
        let jsonl: Value = serde_json::from_str(&event_to_ocsf_jsonl(&direct_meta, &ev)).unwrap();
        let ja = jsonl["xdr"]["attributes"].as_object().unwrap();

        // 1. Canonicalized Tier 0 + Tier 1 attributes + xdr.origin_service_name must survive intact
        for (k, expected) in [
            ("xdr.origin_service_name", "orders-gw"),
            ("k8s.namespace.name", "prod-ns"),
            ("k8s.pod.name", "orders-pod-1"),
            ("k8s.pod.uid", "uid-123"),
            ("workload_name", "orders-wl"),
            ("deployment.environment", "prod"),
            ("cloud.region", "us-east-1"),
            ("service.namespace", "commerce"),
        ] {
            assert_eq!(attr_str(rec_attrs, k), Some(expected), "OTLP key {k}");
            assert_eq!(
                ja.get(k).and_then(Value::as_str),
                Some(expected),
                "JSONL key {k}"
            );
        }

        // 2. Zero denylisted / prefixed / alias-duplicate smuggling in BOTH OTLP and JSONL
        for forbidden in [
            "lsm_blocked",
            "LSM_BLOCKED",
            padded_lsm_blocked.as_str(),
            padded_client_addr.as_str(),
            "rasp.blocked",
            "RASP.ACTION",
            "xdr.keepalive",
            "xdr.rollup",
            "xdr.origin_agent_id",
            "xdr.watchdog.alert",
            "telemetry.sdk.name",
            "http.request.method",
            "url.path",
            "community_id",
            "keepalive_interval_secs",
            "namespace",
            "pod_name",
            "pod_uid",
            "workload",
        ] {
            assert_eq!(
                attr_str(rec_attrs, forbidden),
                None,
                "OTLP leaked {forbidden}"
            );
            assert!(!ja.contains_key(forbidden), "JSONL leaked {forbidden}");
        }
        assert_eq!(attr_int(rec_attrs, "ocsf.class_uid"), Some(6003));
        assert!(!ja.contains_key("ocsf.class_uid"));

        // 3. Total promoted workload attrs capped at MAX_PROMOTED_WORKLOAD_ATTRS (16) + 1 origin_service_name
        assert_eq!(ja.len(), MAX_PROMOTED_WORKLOAD_ATTRS + 1);
        // 4 Tier 0 + 3 Tier 1 = 7, leaving exactly 9 slots for Tier 2 (`aaa_custom_00..=08`)
        assert_eq!(
            ja.get("aaa_custom_08").and_then(Value::as_str),
            Some("val-08")
        );
        assert!(!ja.contains_key("aaa_custom_09"));

        // 4. Per-record 2,048B byte cap enforced identically in direct OTLP & JSONL
        let mut big_extra = Vec::new();
        for i in 0..16 {
            big_extra.push((format!("k8s.tag_{i:02}"), "v".repeat(250)));
        }
        let big_meta = ResourceMeta {
            extra_attributes: big_extra,
            ..direct_meta
        };
        let big_jsonl: Value = serde_json::from_str(&event_to_ocsf_jsonl(&big_meta, &ev)).unwrap();
        let big_ja = big_jsonl["xdr"]["attributes"].as_object().unwrap();
        let promoted_bytes: usize = big_ja
            .iter()
            .filter(|(k, _)| k.as_str() != "xdr.origin_service_name")
            .map(|(k, v)| k.len() + v.as_str().unwrap().len())
            .sum();
        assert!(
            promoted_bytes <= MAX_PROMOTED_WORKLOAD_BYTES_PER_RECORD,
            "promoted bytes {promoted_bytes} exceeded {MAX_PROMOTED_WORKLOAD_BYTES_PER_RECORD}"
        );
        assert!(big_ja.len() - 1 < 16);
    }

    #[test]
    fn recognizes_custom_master_service_name_and_empty_upstream_mode_consistently() {
        // 1. Custom Master service name ("regional-master") with empty probe_layer MUST be treated
        //    as Master (never inject "regional-master" or Master's extra_attributes onto leaf events)
        let custom_master_meta = ResourceMeta {
            agent_id: "master-eu-west-1".into(),
            hostname: "master-eu-node-01".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            service_name: "regional-master".into(),
            service_version: "0.1.0".into(),
            upstream_mode: String::new(),
            probe_layer: String::new(),
            extra_attributes: vec![("k8s.pod.name".into(), "master-pod-do-not-leak".into())],
        };
        assert!(is_master_resource_meta(&custom_master_meta));

        let relayed_ev = pb::AgentEvent {
            agent_id: "master-eu-west-1".into(),
            class_uid: 6003,
            raw_json: r#"{"class_uid":6003}"#.into(),
            ..Default::default()
        };
        let m_jsonl: Value =
            serde_json::from_str(&event_to_ocsf_jsonl(&custom_master_meta, &relayed_ev)).unwrap();
        assert!(m_jsonl["xdr"].get("attributes").is_none());
        let m_otlp = events_to_otlp_request(&custom_master_meta, std::slice::from_ref(&relayed_ev));
        let m_rec = &m_otlp.resource_logs[0].scope_logs[0].log_records[0].attributes;
        assert_eq!(attr_str(m_rec, "xdr.origin_service_name"), None);
        assert_eq!(attr_str(m_rec, "k8s.pod.name"), None);

        // 2. Non-Master leaf with empty upstream_mode behaves identically to "direct" in BOTH OTLP & JSONL
        let default_mode_leaf = ResourceMeta {
            agent_id: "leaf-default-01".into(),
            hostname: "leaf-host-01".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            service_name: "checkout-api".into(),
            service_version: "0.1.0".into(),
            upstream_mode: String::new(),
            probe_layer: "application".into(),
            extra_attributes: vec![
                ("namespace".into(), "prod".into()),
                ("workload".into(), "checkout".into()),
            ],
        };
        let leaf_ev = pb::AgentEvent {
            agent_id: "leaf-default-01".into(),
            class_uid: 6003,
            raw_json: r#"{"class_uid":6003}"#.into(),
            ..Default::default()
        };
        let otlp_default =
            events_to_otlp_request(&default_mode_leaf, std::slice::from_ref(&leaf_ev));
        let rec_default = &otlp_default.resource_logs[0].scope_logs[0].log_records[0].attributes;
        assert_eq!(
            attr_str(rec_default, "xdr.origin_service_name"),
            Some("checkout-api")
        );
        assert_eq!(attr_str(rec_default, "k8s.namespace.name"), Some("prod"));
        assert_eq!(attr_str(rec_default, "workload_name"), Some("checkout"));

        let jsonl_default: Value =
            serde_json::from_str(&event_to_ocsf_jsonl(&default_mode_leaf, &leaf_ev)).unwrap();
        assert_eq!(
            jsonl_default["xdr"]["attributes"]["xdr.origin_service_name"],
            "checkout-api"
        );
        assert_eq!(
            jsonl_default["xdr"]["attributes"]["k8s.namespace.name"],
            "prod"
        );
        assert_eq!(
            jsonl_default["xdr"]["attributes"]["workload_name"],
            "checkout"
        );
    }

    #[test]
    fn unicode_hardening_rejects_invisible_bidi_c1_keys_and_preserves_cjk_values() {
        // 1. Forbidden key characters: Unicode whitespace, C0/C1 controls, ZWSP/BiDi/BOM
        for forbidden_ch in [
            ' ', '\t', '\n', '\x00', '\u{0085}', '\u{009B}', '\u{00A0}', '\u{200B}', '\u{200F}',
            '\u{2028}', '\u{2029}', '\u{202A}', '\u{202E}', '\u{2060}', '\u{2066}', '\u{FEFF}',
        ] {
            assert!(
                is_forbidden_key_char(forbidden_ch),
                "expected forbidden char U+{:04X}",
                forbidden_ch as u32
            );
        }
        for allowed_ch in ['a', 'Z', '0', '.', '_', '-', '中', '键'] {
            assert!(
                !is_forbidden_key_char(allowed_ch),
                "expected allowed char {allowed_ch:?}"
            );
        }

        // 2. strip_control_chars & sanitize_bounded_workload_str strip C0+C1+U+2028/U+2029 while keeping UTF-8/CJK
        assert_eq!(
            strip_control_chars("核心\x00\u{0085}\u{009B}\u{2028}\u{2029}支付 01"),
            "核心支付 01"
        );
        assert_eq!(
            sanitize_bounded_workload_str(" \u{0085}\u{009B}核心网关\u{2028}\r\n ", 64),
            "核心网关"
        );
        assert_eq!(
            sanitize_workload_text(" \u{0085}\u{009B}核心网关\u{2028} ", 64),
            "核心网关"
        );

        // 3. is_denylisted_workload_key rejects RESERVED_CANONICAL_ATTRS, RESERVED_RESOURCE_ATTRS,
        //    all 60 WORKLOAD_PROMOTION_DENYLIST entries, and all 4 prefixes (case-insensitive)
        for reserved in RESERVED_CANONICAL_ATTRS
            .iter()
            .chain(RESERVED_RESOURCE_ATTRS.iter())
            .chain(WORKLOAD_PROMOTION_DENYLIST.iter())
        {
            assert!(
                is_denylisted_workload_key(reserved),
                "must denylist {reserved}"
            );
            assert!(
                is_denylisted_workload_key(&reserved.to_ascii_uppercase()),
                "must denylist uppercase {reserved}"
            );
        }
        for prefix_key in [
            "XDR.origin_hostname",
            "OCSF.activity_id",
            "TELEMETRY.SDK.version",
            "RASP.action",
        ] {
            assert!(
                is_denylisted_workload_key(prefix_key),
                "must denylist prefixed key {prefix_key}"
            );
        }

        // 4. Unicode evasion keys rejected across sanitize_and_canonicalize_workload_key,
        //    sanitize_extra_attributes, direct OTLP, and direct JSONL
        let nbsp_padded_lsm = format!("lsm_blocked{}X", "\u{00A0}".repeat(30));
        assert!(nbsp_padded_lsm.len() > MAX_PROMOTED_WORKLOAD_KEY_BYTES);
        let unicode_attack_keys = [
            "bad\u{00A0}key",
            "lsm_blocked\u{00A0}",
            nbsp_padded_lsm.as_str(),
            "lsm_blocked\u{0085}",
            "\u{0085}",
            "lsm_blocked\u{009B}",
            "\u{009B}",
            "bad\u{200B}key",
            "lsm_blocked\u{200B}",
            "host.name\u{200B}",
            "bad\u{202E}key",
            "lsm_blocked\u{202E}",
            "\u{FEFF}lsm_blocked",
            "bad\u{FEFF}key",
            "group",
            "app_port",
            "xdr.origin_hostname",
        ];
        for bad_key in unicode_attack_keys {
            assert_eq!(
                sanitize_and_canonicalize_workload_key(bad_key),
                None,
                "must reject key {bad_key:?}"
            );
        }

        let mut extra: Vec<(String, String)> = unicode_attack_keys
            .iter()
            .map(|k| ((*k).to_string(), "evil".to_string()))
            .collect();
        // C1/control-only empty value BEFORE valid value must NOT shadow the valid entry
        extra.push((
            "k8s.namespace.name".into(),
            " \u{0085}\u{009B}\u{2028}\u{2029} ".into(),
        ));
        extra.push(("k8s.namespace.name".into(), "核心\u{009B}生产".into()));
        extra.push(("app.display".into(), "  支付\u{0085}服务  ".into()));

        // sanitize_extra_attributes must block invisible/whitespace Unicode keys and empty-value shadowing
        let cleaned_extra = sanitize_extra_attributes(&extra);
        assert!(
            !cleaned_extra
                .iter()
                .any(|(k, _)| k.chars().any(is_forbidden_key_char)),
            "sanitize_extra_attributes leaked forbidden char key: {cleaned_extra:?}"
        );
        assert!(
            cleaned_extra
                .iter()
                .any(|(k, v)| k == "k8s.namespace.name" && v == "核心生产"),
            "missing CJK value after C1-empty shadow check: {cleaned_extra:?}"
        );

        let direct_meta = ResourceMeta {
            agent_id: "gw-unicode-01".into(),
            hostname: "orders-pod-1".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            service_name: "orders-gw\u{009B}\u{2028}".into(),
            service_version: "0.1.0".into(),
            upstream_mode: "direct".into(),
            probe_layer: "application".into(),
            extra_attributes: extra,
        };
        let ev = pb::AgentEvent {
            agent_id: "gw-unicode-01".into(),
            class_uid: 6003,
            activity_id: 1,
            priority: pb::EventPriority::Critical as i32,
            raw_json: r#"{"class_uid":6003,"blocked":true}"#.into(),
            ..Default::default()
        };

        let otlp_req = events_to_otlp_request(&direct_meta, std::slice::from_ref(&ev));
        let rec_attrs = &otlp_req.resource_logs[0].scope_logs[0].log_records[0].attributes;
        let jsonl: Value = serde_json::from_str(&event_to_ocsf_jsonl(&direct_meta, &ev)).unwrap();
        let ja = jsonl["xdr"]["attributes"].as_object().unwrap();

        assert_eq!(
            attr_str(rec_attrs, "xdr.origin_service_name"),
            Some("orders-gw")
        );
        assert_eq!(attr_str(rec_attrs, "k8s.namespace.name"), Some("核心生产"));
        assert_eq!(attr_str(rec_attrs, "app.display"), Some("支付服务"));
        assert_eq!(ja["xdr.origin_service_name"], "orders-gw");
        assert_eq!(ja["k8s.namespace.name"], "核心生产");
        assert_eq!(ja["app.display"], "支付服务");

        // Exactly 3 attributes in JSONL (origin_service_name + k8s.namespace.name + app.display);
        // zero Unicode attack keys or denylisted keys leaked.
        assert_eq!(ja.len(), 3, "unexpected leaked attributes in JSONL: {ja:?}");
        for bad_key in unicode_attack_keys {
            assert_eq!(
                attr_str(rec_attrs, bad_key),
                None,
                "OTLP leaked {bad_key:?}"
            );
            assert!(!ja.contains_key(bad_key), "JSONL leaked {bad_key:?}");
        }
    }

    #[test]
    fn direct_export_preserves_tier0_k8s_tags_even_after_70_tier1_cloud_attrs() {
        let mut extra = Vec::with_capacity(74);
        for i in 0..70 {
            extra.push((format!("cloud.tag_{i:02}"), format!("cv-{i:02}")));
        }
        // Placed AFTER index 64 so pre-truncation by sanitize_extra_attributes (64) would lose them!
        extra.push(("k8s.namespace.name".into(), "prod".into()));
        extra.push(("k8s.pod.name".into(), "orders-pod-9".into()));
        extra.push(("k8s.pod.uid".into(), "uid-999".into()));
        extra.push(("workload_name".into(), "orders".into()));

        let direct_meta = ResourceMeta {
            agent_id: "gw-direct-70".into(),
            hostname: "orders-pod-9".into(),
            os: "linux".into(),
            arch: "x86_64".into(),
            service_name: "orders-gw".into(),
            service_version: "0.1.0".into(),
            upstream_mode: "direct".into(),
            probe_layer: "application".into(),
            extra_attributes: extra,
        };
        let ev = pb::AgentEvent {
            agent_id: "gw-direct-70".into(),
            class_uid: 6003,
            activity_id: 1,
            priority: pb::EventPriority::Critical as i32,
            raw_json: r#"{"class_uid":6003,"blocked":true}"#.into(),
            ..Default::default()
        };

        let otlp_req = events_to_otlp_request(&direct_meta, std::slice::from_ref(&ev));
        let rec_attrs = &otlp_req.resource_logs[0].scope_logs[0].log_records[0].attributes;
        let jsonl: Value = serde_json::from_str(&event_to_ocsf_jsonl(&direct_meta, &ev)).unwrap();
        let ja = jsonl["xdr"]["attributes"].as_object().unwrap();

        for (k, expected) in [
            ("xdr.origin_service_name", "orders-gw"),
            ("k8s.namespace.name", "prod"),
            ("k8s.pod.name", "orders-pod-9"),
            ("k8s.pod.uid", "uid-999"),
            ("workload_name", "orders"),
            ("cloud.tag_00", "cv-00"),
            ("cloud.tag_11", "cv-11"),
        ] {
            assert_eq!(attr_str(rec_attrs, k), Some(expected), "OTLP key {k}");
            assert_eq!(
                ja.get(k).and_then(Value::as_str),
                Some(expected),
                "JSONL key {k}"
            );
        }
        assert_eq!(ja.len(), MAX_PROMOTED_WORKLOAD_ATTRS + 1);
        assert_eq!(attr_str(rec_attrs, "cloud.tag_12"), None);
        assert!(!ja.contains_key("cloud.tag_12"));
    }
}
