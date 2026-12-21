//! Unified cross-language RASP runtime: lock-free policy engine, DSSE/TUF-lite policy lifecycle,
//! workload circuit isolation, 60-second burst deduplication, OCSF event outbox, and dump store.

#[cfg(not(target_arch = "wasm32"))]
use std::collections::BTreeSet;
use std::collections::{BTreeMap, HashMap, VecDeque};
#[cfg(not(target_arch = "wasm32"))]
use std::fs::{self, OpenOptions};
#[cfg(not(target_arch = "wasm32"))]
use std::io::{ErrorKind, Read};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use serde::{Deserialize, Serialize};
use xdr_appsec_engine::{
    AppProtectionMode, AppSecPolicy, ClientIpTrust, DecodedFrame, Engine, EvalResult, FrameKind,
    OCSF_CLASS_ENTRY_PATCH, OCSF_CLASS_RASP_DETECTION, RequestContext, SinkKind, VerdictAction,
    VerdictWire, WIRE_MAGIC, decode_frame,
};
use xdr_proto::{
    ControlMode, DEFAULT_GROUP, DsseDoc, IpTrust, MAX_EXTRA_RESOURCE_ATTR_KEY_BYTES,
    MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES, MAX_EXTRA_RESOURCE_ATTRS, POLICY_KIND_APP,
    PolicyScopeContext, RESERVED_RESOURCE_ATTRS, ResourceMeta, TrustRotationSummary, TrustState,
    TrustedProxyExtractor, UpstreamMode, event_to_ocsf_jsonl, parse_group_name, pb,
    resolve_effective_hostname, sanitize_extra_attributes,
};
#[cfg(not(target_arch = "wasm32"))]
use xdr_proto::{RoleKey, RootTrust};

use crate::dump_store::{DumpEntry, DumpStore};

#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(not(target_arch = "wasm32"))]
use crate::dump_store::write_file_atomic_0600;

/// Maximum distinct `(rule_id, route, category)` keys tracked in the 60s burst-dedup ring.
pub const MAX_DEDUP_KEYS: usize = 2048;
/// Maximum queued events retained in the bounded in-process outbox before dropping oldest.
pub const MAX_OUTBOX_EVENTS: usize = 4096;

/// OCSF Inventory Info class UID used for idle keepalive events (`5001`).
pub const OCSF_CLASS_INVENTORY_INFO: u32 = 5001;

/// Host-injected wall-clock timestamp in Unix milliseconds (used by `wasm32` targets where
/// `SystemTime::now()` is unavailable, and via `xdr_wasm_set_now_ms`).
static INJECTED_NOW_MS: AtomicI64 = AtomicI64::new(0);

/// Sets the host-injected wall-clock timestamp in Unix milliseconds (`<= 0` clears it).
pub fn set_injected_now_ms(now_ms: i64) {
    INJECTED_NOW_MS.store(now_ms.max(0), Ordering::Release);
}

/// Returns the host-injected wall-clock timestamp in Unix milliseconds (`0` when unset).
pub fn injected_now_ms() -> i64 {
    INJECTED_NOW_MS.load(Ordering::Acquire)
}

#[cfg(not(target_arch = "wasm32"))]
const DEDUP_WINDOW: Duration = Duration::from_secs(60);

#[cfg(any(target_arch = "wasm32", test))]
const WASM_DEDUP_WINDOW_MS: u64 = 60_000;
#[cfg(any(target_arch = "wasm32", test))]
const WASM_DEDUP_WINDOW_TICKS: u64 = 60_000;

#[cfg(not(target_arch = "wasm32"))]
const MAX_STATE_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Data sink mode for the embedded RASP runtime (`"none"` keeps events in the in-process outbox
/// for explicit `pop_events_jsonl` draining).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RaspDataSink {
    #[default]
    None,
    Jsonl,
    OtlpHttp,
    OtlpGrpc,
}

impl RaspDataSink {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "" | "none" => Ok(Self::None),
            "jsonl" => Ok(Self::Jsonl),
            "otlp-http" => Ok(Self::OtlpHttp),
            "otlp-grpc" => Ok(Self::OtlpGrpc),
            other => Err(format!(
                "data_sink 仅支持 none、jsonl、otlp-http 或 otlp-grpc，收到：{other:?}"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Jsonl => "jsonl",
            Self::OtlpHttp => "otlp-http",
            Self::OtlpGrpc => "otlp-grpc",
        }
    }
}

/// JSON configuration accepted by `RaspRuntime::new` and all FFI/JNI/Node-API/Wasm `init` exports.
///
/// Every field implements `Default` via `#[serde(default)]` so `{}` initializes cleanly with
/// [`AppSecPolicy::default_compatible()`] and zero background threads.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RaspConfig {
    pub agent_id: String,
    pub service_name: String,
    pub service_version: String,
    pub runtime_kind: String,
    pub runtime_version: String,
    pub hostname: String,
    pub upstream_mode: String,
    pub control_mode: String,
    pub control_endpoint: String,
    pub data_sink: String,
    pub otlp_endpoint: String,
    pub jsonl_path: String,
    pub state_dir: String,
    pub static_policy_dsse_path: String,
    pub trust_state_json: String,
    pub initial_policy_json: String,
    pub allow_unsigned_local_policy: bool,
    pub dump_dir: String,
    pub tls_ca_cert_pem: String,
    pub tls_client_cert_pem: String,
    pub tls_client_key_pem: String,
    /// Optional background flush interval in milliseconds (defaults to 250ms when 0).
    pub flush_interval_ms: u64,
    /// Optional control/static poll interval in milliseconds (defaults to 1000ms when 0).
    pub poll_interval_ms: u64,
    /// Optional idle keepalive interval in seconds (`0` reads `XDR_KEEPALIVE_INTERVAL_SECS`,
    /// defaulting to `1800`s and failing closed on invalid values).
    pub keepalive_interval_secs: u64,
    /// Optional comma-separated trusted reverse proxy CIDR/IP list; when empty on non-`wasm32`
    /// targets, falls back to `XDR_TRUSTED_PROXIES` (parsed fail-closed).
    #[serde(default)]
    pub trusted_proxies: String,
    /// Structured workload/deployment labels propagated to control-plane registration and OTLP
    /// `Resource.attributes` (sanitized, max 64 entries, key <= 128B, value <= 512B).
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// Structured security/audit event submitted by the protocol gateway plane (`xdr-gateway-guard`)
/// through the shared 60-second burst deduplication ring and bounded OTLP/JSONL delivery pipeline.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GatewaySecurityEvent {
    pub class_uid: u32,
    pub severity_id: u8,
    pub activity_name: String,
    pub rule_id: String,
    pub action: String,
    pub message: String,
    pub dedup_key: String,
    pub extra_attrs: Vec<(String, String)>,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedSession {
    agent_id: String,
}

fn sanitize_bounded_text(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&ch| !ch.is_control() && !matches!(ch, '\u{2028}' | '\u{2029}'))
        .collect();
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

fn strip_url_query_and_fragment(raw: &str) -> &str {
    raw.split(['?', '#']).next().unwrap_or("").trim()
}

fn is_valid_http_request_method(raw: &str) -> bool {
    let t = raw.trim();
    !t.is_empty() && !t.eq_ignore_ascii_case("MYSQL") && !t.eq_ignore_ascii_case("FASTCGI")
}

fn is_reserved_resource_attr(key: &str) -> bool {
    RESERVED_RESOURCE_ATTRS
        .iter()
        .any(|r| r.eq_ignore_ascii_case(key))
}

fn is_group_label_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("group")
        || sanitize_bounded_text(key, MAX_EXTRA_RESOURCE_ATTR_KEY_BYTES)
            .eq_ignore_ascii_case("group")
}

fn parse_peer_ip(raw: &str) -> Option<IpAddr> {
    let s = raw.trim();
    if s.is_empty() || s.contains('%') {
        return None;
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Ok(sock) = s.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    if let Some(inner) = s.strip_prefix('[').and_then(|rest| rest.strip_suffix(']'))
        && let Ok(v6) = inner.parse::<Ipv6Addr>()
    {
        return Some(IpAddr::V6(v6));
    }
    None
}

fn resolve_trusted_proxies(cfg: &RaspConfig) -> Result<TrustedProxyExtractor, String> {
    if !cfg.trusted_proxies.trim().is_empty() {
        TrustedProxyExtractor::parse(&cfg.trusted_proxies)
    } else {
        #[cfg(not(target_arch = "wasm32"))]
        {
            TrustedProxyExtractor::from_env()
        }
        #[cfg(target_arch = "wasm32")]
        {
            Ok(TrustedProxyExtractor::default())
        }
    }
}

fn sanitize_labels_with_cap(
    raw: &BTreeMap<String, String>,
    max_entries: usize,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        if out.len() >= max_entries {
            break;
        }
        let clean_k = sanitize_bounded_text(k, MAX_EXTRA_RESOURCE_ATTR_KEY_BYTES);
        if clean_k.is_empty() || is_reserved_resource_attr(&clean_k) || out.contains_key(&clean_k) {
            continue;
        }
        let clean_v = sanitize_bounded_text(v, MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES);
        if clean_v.is_empty() {
            continue;
        }
        out.insert(clean_k, clean_v);
    }
    out
}

#[cfg_attr(not(test), allow(dead_code))]
fn sanitize_labels(raw: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    sanitize_labels_with_cap(raw, MAX_EXTRA_RESOURCE_ATTRS)
}

/// Extracts and fail-closed validates the raw case-insensitive `"group"` label BEFORE general label
/// sanitization (rejecting duplicate/conflicting case variants or padded/control-char keys), falls
/// back to `XDR_GROUP` on non-`wasm32` targets when unset, and reserves one slot inside the 64-label
/// registration cap for the canonical `"group"` key when explicitly set.
fn extract_group_and_sanitize_labels(
    raw: &BTreeMap<String, String>,
) -> Result<(Option<String>, BTreeMap<String, String>), String> {
    let mut group_entries = raw.iter().filter(|(k, _)| is_group_label_key(k));
    let from_labels = match (group_entries.next(), group_entries.next()) {
        (None, _) => None,
        (Some(_), Some(_)) => {
            return Err(
                "RaspConfig.labels 存在多个大小写变体或重复的 group 键，拒绝加载".to_string(),
            );
        }
        (Some((raw_k, raw_v)), None) => {
            if !raw_k.eq_ignore_ascii_case("group") {
                return Err(format!(
                    "RaspConfig.labels 中的 group 键包含非法空白或控制字符：{raw_k:?}"
                ));
            }
            if raw_v.is_empty() {
                None
            } else {
                Some(parse_group_name(raw_v)?)
            }
        }
    };

    #[cfg(not(target_arch = "wasm32"))]
    let explicit_group = match from_labels {
        Some(g) => Some(g),
        None => xdr_proto::group_from_env()?,
    };
    #[cfg(target_arch = "wasm32")]
    let explicit_group = from_labels;

    let raw_without_group: BTreeMap<String, String> = raw
        .iter()
        .filter(|(k, _)| !is_group_label_key(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let max_other = if explicit_group.is_some() {
        MAX_EXTRA_RESOURCE_ATTRS.saturating_sub(1)
    } else {
        MAX_EXTRA_RESOURCE_ATTRS
    };
    let mut sanitized = sanitize_labels_with_cap(&raw_without_group, max_other);
    if let Some(ref g) = explicit_group {
        sanitized.insert("group".to_string(), g.clone());
    }
    Ok((explicit_group, sanitized))
}

fn labels_to_resource_extra_attrs(labels: &BTreeMap<String, String>) -> Vec<(String, String)> {
    const CANONICAL_ALIASES: &[(&str, &str)] = &[
        ("k8s.namespace.name", "namespace"),
        ("k8s.pod.name", "pod_name"),
        ("k8s.pod.uid", "pod_uid"),
        ("workload_name", "workload"),
    ];

    let find_ci_non_empty = |target: &str| -> Option<String> {
        labels
            .get(target)
            .map(|v| sanitize_bounded_text(v, MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES))
            .filter(|v| !v.is_empty())
            .or_else(|| {
                labels.iter().find_map(|(k, v)| {
                    let clean_k = sanitize_bounded_text(k, MAX_EXTRA_RESOURCE_ATTR_KEY_BYTES);
                    if clean_k.eq_ignore_ascii_case(target) {
                        let clean_v = sanitize_bounded_text(v, MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES);
                        (!clean_v.is_empty()).then_some(clean_v)
                    } else {
                        None
                    }
                })
            })
    };

    let mut attrs = Vec::with_capacity(labels.len());
    for &(canonical, alias) in CANONICAL_ALIASES {
        if let Some(val) = find_ci_non_empty(canonical).or_else(|| find_ci_non_empty(alias)) {
            attrs.push((canonical.to_string(), val));
        }
    }
    for (k, v) in labels {
        let clean_k = sanitize_bounded_text(k, MAX_EXTRA_RESOURCE_ATTR_KEY_BYTES);
        if clean_k.is_empty()
            || is_reserved_resource_attr(&clean_k)
            || clean_k.eq_ignore_ascii_case("group")
        {
            continue;
        }
        let is_alias = CANONICAL_ALIASES.iter().any(|&(canonical, alias)| {
            clean_k.eq_ignore_ascii_case(canonical) || clean_k.eq_ignore_ascii_case(alias)
        });
        if is_alias {
            continue;
        }
        let clean_v = sanitize_bounded_text(v, MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES);
        if clean_v.is_empty() {
            continue;
        }
        attrs.push((clean_k, clean_v));
    }
    let mut sanitized = sanitize_extra_attributes(&attrs);
    sanitized.retain(|(k, _)| !k.eq_ignore_ascii_case("group"));
    sanitized
}

#[cfg(not(target_arch = "wasm32"))]
fn is_canonical_uuid(id: &str) -> bool {
    xdr_proto::is_canonical_non_nil_uuid(id)
}

impl RaspConfig {
    /// Parses a JSON string into [`RaspConfig`] (empty/whitespace treated as `{}`).
    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        serde_json::from_str(trimmed).map_err(|e| format!("RaspConfig JSON 解析失败：{e}"))
    }

    pub(crate) fn resolved_data_sink(&self) -> Result<RaspDataSink, String> {
        RaspDataSink::parse(&self.data_sink)
    }

    pub(crate) fn resolved_control_mode(&self) -> Result<ControlMode, String> {
        let trimmed = self.control_mode.trim();
        if trimmed.is_empty() {
            Ok(ControlMode::Static)
        } else {
            ControlMode::parse(trimmed)
        }
    }

    pub(crate) fn resolved_upstream_mode(&self) -> Result<UpstreamMode, String> {
        UpstreamMode::from_optional_str(Some(&self.upstream_mode))
    }

    pub(crate) fn validate_tls_triple(&self) -> Result<(), String> {
        let ca = !self.tls_ca_cert_pem.trim().is_empty();
        let cert = !self.tls_client_cert_pem.trim().is_empty();
        let key = !self.tls_client_key_pem.trim().is_empty();
        if (ca || cert || key) && !(ca && cert && key) {
            return Err(
                "tls_ca_cert_pem / tls_client_cert_pem / tls_client_key_pem 必须同时配置"
                    .to_string(),
            );
        }
        Ok(())
    }
}

/// Lock-free active engine wrapper (`ArcSwap` on native `transport` builds, `RwLock` on `wasm32`).
#[cfg(feature = "transport")]
struct ActiveEngine {
    inner: arc_swap::ArcSwap<Engine>,
}

#[cfg(feature = "transport")]
impl ActiveEngine {
    fn new(engine: Engine) -> Self {
        Self {
            inner: arc_swap::ArcSwap::from_pointee(engine),
        }
    }

    #[inline]
    fn load(&self) -> arc_swap::Guard<Arc<Engine>> {
        self.inner.load()
    }

    #[inline]
    fn load_full(&self) -> Arc<Engine> {
        self.inner.load_full()
    }

    fn store(&self, engine: Arc<Engine>) {
        self.inner.store(engine);
    }
}

#[cfg(not(feature = "transport"))]
struct ActiveEngine {
    inner: RwLock<Arc<Engine>>,
}

#[cfg(not(feature = "transport"))]
impl ActiveEngine {
    fn new(engine: Engine) -> Self {
        Self {
            inner: RwLock::new(Arc::new(engine)),
        }
    }

    #[inline]
    fn load(&self) -> Arc<Engine> {
        Arc::clone(&self.inner.read().unwrap_or_else(|e| e.into_inner()))
    }

    #[inline]
    fn load_full(&self) -> Arc<Engine> {
        self.load()
    }

    fn store(&self, engine: Arc<Engine>) {
        *self.inner.write().unwrap_or_else(|e| e.into_inner()) = engine;
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct DedupKey {
    rule_id: String,
    route: String,
    category: String,
}

#[cfg(any(target_arch = "wasm32", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DedupStamp {
    WallMs(u64),
    Tick(u64),
}

#[cfg(any(target_arch = "wasm32", test))]
#[derive(Clone, Copy, Debug)]
struct WallClockDedupState {
    window_start: DedupStamp,
    suppressed: u64,
}

#[cfg(any(target_arch = "wasm32", test))]
#[derive(Debug, Default)]
struct WallClockDedupRing {
    entries: HashMap<DedupKey, WallClockDedupState>,
    order: VecDeque<DedupKey>,
    logical_tick: u64,
}

#[cfg(any(target_arch = "wasm32", test))]
impl WallClockDedupRing {
    fn record_at_ms(
        &mut self,
        rule_id: &str,
        route: &str,
        category: &str,
        now_ms: u64,
    ) -> DedupDecision {
        let key = DedupKey {
            rule_id: rule_id.to_string(),
            route: route.to_string(),
            category: category.to_string(),
        };
        let now_stamp = if now_ms > 0 {
            DedupStamp::WallMs(now_ms)
        } else {
            self.logical_tick = self.logical_tick.saturating_add(1);
            DedupStamp::Tick(self.logical_tick)
        };

        if let Some(state) = self.entries.get_mut(&key) {
            let within_window = match (state.window_start, now_stamp) {
                (DedupStamp::WallMs(start), DedupStamp::WallMs(now)) => {
                    now.saturating_sub(start) < WASM_DEDUP_WINDOW_MS
                }
                (DedupStamp::Tick(start), DedupStamp::Tick(now)) => {
                    now.saturating_sub(start) < WASM_DEDUP_WINDOW_TICKS
                }
                _ => false,
            };
            if within_window {
                state.suppressed = state.suppressed.saturating_add(1);
                return DedupDecision::Suppress;
            }
            let suppressed_prior = state.suppressed;
            state.window_start = now_stamp;
            state.suppressed = 0;
            return DedupDecision::Emit { suppressed_prior };
        }

        while self.entries.len() >= MAX_DEDUP_KEYS {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.entries.insert(
            key.clone(),
            WallClockDedupState {
                window_start: now_stamp,
                suppressed: 0,
            },
        );
        self.order.push_back(key);
        DedupDecision::Emit {
            suppressed_prior: 0,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Copy, Debug)]
struct DedupWindowState {
    window_start: Instant,
    suppressed: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DedupDecision {
    Emit { suppressed_prior: u64 },
    Suppress,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Default)]
struct DedupRing {
    entries: HashMap<DedupKey, DedupWindowState>,
    order: VecDeque<DedupKey>,
}

#[cfg(target_arch = "wasm32")]
#[derive(Debug, Default)]
struct DedupRing {
    inner: WallClockDedupRing,
}

impl DedupRing {
    fn record(&mut self, rule_id: &str, route: &str, category: &str) -> DedupDecision {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let key = DedupKey {
                rule_id: rule_id.to_string(),
                route: route.to_string(),
                category: category.to_string(),
            };
            let now = Instant::now();
            if let Some(state) = self.entries.get_mut(&key) {
                if now.saturating_duration_since(state.window_start) < DEDUP_WINDOW {
                    state.suppressed = state.suppressed.saturating_add(1);
                    return DedupDecision::Suppress;
                }
                let suppressed_prior = state.suppressed;
                state.window_start = now;
                state.suppressed = 0;
                return DedupDecision::Emit { suppressed_prior };
            }

            while self.entries.len() >= MAX_DEDUP_KEYS {
                let Some(oldest) = self.order.pop_front() else {
                    break;
                };
                self.entries.remove(&oldest);
            }
            self.entries.insert(
                key.clone(),
                DedupWindowState {
                    window_start: now,
                    suppressed: 0,
                },
            );
            self.order.push_back(key);
            DedupDecision::Emit {
                suppressed_prior: 0,
            }
        }

        #[cfg(target_arch = "wasm32")]
        {
            self.inner
                .record_at_ms(rule_id, route, category, now_unix_ms())
        }
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    fn rewind_all_by(&mut self, delta: Duration) {
        for state in self.entries.values_mut() {
            if let Some(earlier) = state.window_start.checked_sub(delta) {
                state.window_start = earlier;
            }
        }
    }
}

/// Unified cross-language RASP runtime instance held behind opaque FFI/JNI/N-API/Wasm handles.
pub struct RaspRuntime {
    cfg: RaspConfig,
    agent_id: RwLock<String>,
    service_name: String,
    service_version: String,
    hostname: String,
    upstream_mode: UpstreamMode,
    trusted_proxies: TrustedProxyExtractor,
    effective_group: String,
    extra_resource_attrs: Vec<(String, String)>,
    engine: ActiveEngine,
    applied_app_policy_version: AtomicU64,
    workload_isolated: AtomicBool,
    budget_exceeded_count: AtomicU64,
    decode_error_count: AtomicU64,
    total_evaluations: AtomicU64,
    total_blocks: AtomicU64,
    policy_tampered: AtomicBool,
    dropped_events: AtomicU64,
    last_data_event_ms: AtomicU64,
    degraded_reason: Mutex<Option<String>>,
    trust_state: Mutex<Option<TrustState>>,
    policy_apply_lock: Mutex<()>,
    dedup: Mutex<DedupRing>,
    outbox: Mutex<VecDeque<pb::AgentEvent>>,
    dump_store: Mutex<DumpStore>,
    #[cfg(feature = "transport")]
    receipts: Mutex<Option<xdr_spool::Receipts>>,
    #[cfg(feature = "transport")]
    transport: Mutex<Option<crate::transport::TransportHandle>>,
}

impl RaspRuntime {
    /// Constructs a new [`RaspRuntime`] from JSON configuration bytes (empty defaults to `{}`).
    pub fn from_json_bytes(raw: &[u8]) -> Result<Arc<Self>, String> {
        let text = core::str::from_utf8(raw)
            .map_err(|_| "RaspConfig 不是有效的 UTF-8 文本".to_string())?;
        Self::from_json_str(text)
    }

    /// Constructs a new [`RaspRuntime`] from a JSON configuration string.
    pub fn from_json_str(raw: &str) -> Result<Arc<Self>, String> {
        let cfg = RaspConfig::from_json_str(raw)?;
        Self::new(cfg)
    }

    /// Constructs a new [`RaspRuntime`], performing strict config validation, boot-time persisted
    /// DSSE re-verification (when `state_dir` is set), and optional background transport startup.
    pub fn new(mut cfg: RaspConfig) -> Result<Arc<Self>, String> {
        let _data_sink = cfg.resolved_data_sink()?;
        #[cfg_attr(target_arch = "wasm32", allow(unused_variables))]
        let control_mode = cfg.resolved_control_mode()?;
        let upstream_mode = cfg.resolved_upstream_mode()?;
        cfg.validate_tls_triple()?;
        if cfg.keepalive_interval_secs > 0 {
            xdr_proto::parse_keepalive_interval_secs(&cfg.keepalive_interval_secs.to_string())?;
        }
        let trusted_proxies = resolve_trusted_proxies(&cfg)?;
        let (explicit_group, sanitized_labels) = extract_group_and_sanitize_labels(&cfg.labels)?;
        let effective_group = explicit_group.unwrap_or_else(|| DEFAULT_GROUP.to_string());
        cfg.labels = sanitized_labels;
        let extra_resource_attrs = labels_to_resource_extra_attrs(&cfg.labels);

        #[cfg(feature = "transport")]
        let spawn_transport = crate::transport::should_spawn(&cfg)?;

        #[cfg(not(target_arch = "wasm32"))]
        if !cfg.state_dir.trim().is_empty()
            && matches!(control_mode, ControlMode::Grpc | ControlMode::HttpsJson)
            && !cfg.agent_id.is_empty()
            && !is_canonical_uuid(&cfg.agent_id)
        {
            return Err(
                "启用 state_dir 持久化回执且运行于远程控制模式时，显式配置的 agent_id 必须为标准小写非零 UUID"
                    .to_string(),
            );
        }

        let trust_state = load_initial_trust_state(&cfg)?;

        #[cfg(not(target_arch = "wasm32"))]
        let persisted_agent_id = load_persisted_session_agent_id(&cfg)?;
        #[cfg(target_arch = "wasm32")]
        let persisted_agent_id: Option<String> = None;

        #[cfg(feature = "transport")]
        let mut persist_new_static_agent_id: Option<String> = None;

        let agent_id = if !cfg.agent_id.trim().is_empty() {
            cfg.agent_id.trim().to_string()
        } else if let Some(persisted) = persisted_agent_id {
            persisted
        } else {
            #[cfg(feature = "transport")]
            {
                if !cfg.state_dir.trim().is_empty()
                    && control_mode == ControlMode::Static
                    && spawn_transport
                {
                    let minted = uuid::Uuid::new_v4().to_string();
                    persist_new_static_agent_id = Some(minted.clone());
                    minted
                } else {
                    default_agent_id()
                }
            }
            #[cfg(not(feature = "transport"))]
            {
                default_agent_id()
            }
        };
        let service_name = if !cfg.service_name.trim().is_empty() {
            cfg.service_name.trim().to_string()
        } else {
            "xdr-rasp".to_string()
        };
        let service_version = if !cfg.service_version.trim().is_empty() {
            cfg.service_version.trim().to_string()
        } else {
            env!("CARGO_PKG_VERSION").to_string()
        };
        let hostname_override = (!cfg.hostname.trim().is_empty()).then_some(cfg.hostname.as_str());
        let hostname = resolve_effective_hostname(hostname_override);

        #[cfg(feature = "transport")]
        let receipts = if !cfg.state_dir.trim().is_empty() {
            let state_path = Path::new(cfg.state_dir.trim());
            crate::dump_store::ensure_dir_0700(state_path)?;
            let receipts_dir = state_path.join("receipts");
            let store = xdr_spool::Receipts::open(&receipts_dir)
                .map_err(|e| format!("打开持久化回执目录 {} 失败：{e}", receipts_dir.display()))?;
            Some(store)
        } else {
            None
        };

        let initial_policy =
            if cfg.allow_unsigned_local_policy && !cfg.initial_policy_json.trim().is_empty() {
                AppSecPolicy::from_json_str(&cfg.initial_policy_json)?
            } else {
                AppSecPolicy::default_compatible()
            };
        let engine = Engine::new(initial_policy)?;

        let dump_dir = if !cfg.dump_dir.trim().is_empty() {
            Some(PathBuf::from(cfg.dump_dir.trim()))
        } else {
            None
        };
        let dump_store = DumpStore::new(dump_dir).with_tls_ca(Some(cfg.tls_ca_cert_pem.clone()));

        let rt = Arc::new(Self {
            cfg: cfg.clone(),
            agent_id: RwLock::new(agent_id),
            service_name,
            service_version,
            hostname,
            upstream_mode,
            trusted_proxies,
            effective_group,
            extra_resource_attrs,
            engine: ActiveEngine::new(engine),
            applied_app_policy_version: AtomicU64::new(0),
            workload_isolated: AtomicBool::new(false),
            budget_exceeded_count: AtomicU64::new(0),
            decode_error_count: AtomicU64::new(0),
            total_evaluations: AtomicU64::new(0),
            total_blocks: AtomicU64::new(0),
            policy_tampered: AtomicBool::new(false),
            dropped_events: AtomicU64::new(0),
            last_data_event_ms: AtomicU64::new(now_unix_ms()),
            degraded_reason: Mutex::new(None),
            trust_state: Mutex::new(trust_state),
            policy_apply_lock: Mutex::new(()),
            dedup: Mutex::new(DedupRing::default()),
            outbox: Mutex::new(VecDeque::with_capacity(64)),
            dump_store: Mutex::new(dump_store),
            #[cfg(feature = "transport")]
            receipts: Mutex::new(receipts),
            #[cfg(feature = "transport")]
            transport: Mutex::new(None),
        });

        // Persist newly minted static-mode UUID agent_id to session.json before spawning transport.
        #[cfg(feature = "transport")]
        if let Some(ref minted) = persist_new_static_agent_id {
            rt.persist_session_agent_id(minted)?;
        }

        // Boot-time mandatory DSSE re-verification of persisted `app-policy.dsse.json`.
        #[cfg(not(target_arch = "wasm32"))]
        rt.load_boot_persisted_policy();

        // Optional initial load of static DSSE policy file if present at startup.
        #[cfg(not(target_arch = "wasm32"))]
        let _initial_static_fp = rt.load_boot_static_policy();

        // Spawn lightweight background transport worker ONLY when configured.
        #[cfg(feature = "transport")]
        if spawn_transport {
            let handle =
                crate::transport::spawn(Arc::downgrade(&rt), rt.cfg.clone(), _initial_static_fp)?;
            *rt.transport.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        }

        Ok(rt)
    }

    /// Returns the runtime's immutable initial configuration.
    pub fn config(&self) -> &RaspConfig {
        &self.cfg
    }

    /// Returns the runtime's effective policy group name (explicit `labels["group"]`/`XDR_GROUP`
    /// or [`DEFAULT_GROUP`]).
    pub fn effective_group(&self) -> &str {
        &self.effective_group
    }

    /// Returns the currently active `agent_id`.
    pub fn agent_id(&self) -> String {
        self.agent_id
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Validates, persists (`<state_dir>/session.json` when `state_dir` is set), and commits
    /// `agent_id` in memory. When `state_dir` is configured, requires verbatim canonical lowercase
    /// non-nil UUID and persists `session.json` BEFORE mutating in-memory state to prevent
    /// memory-vs-disk split-brain.
    pub(crate) fn try_set_agent_id(&self, new_id: &str) -> Result<(), String> {
        #[cfg(not(target_arch = "wasm32"))]
        if !self.cfg.state_dir.trim().is_empty() {
            if !is_canonical_uuid(new_id) {
                return Err(format!(
                    "refused non-canonical agent_id {new_id:?} while state_dir is configured"
                ));
            }
            self.persist_session_agent_id(new_id)?;
            *self.agent_id.write().unwrap_or_else(|e| e.into_inner()) = new_id.to_string();
            return Ok(());
        }
        let trimmed = new_id.trim();
        if trimmed.is_empty() {
            return Err("agent_id 不能为空".to_string());
        }
        *self.agent_id.write().unwrap_or_else(|e| e.into_inner()) = trimmed.to_string();
        Ok(())
    }

    /// Updates `agent_id` (e.g. after control-plane enrollment) and atomically persists canonical
    /// UUID identities to `<state_dir>/session.json` when `state_dir` is configured.
    ///
    /// When `state_dir` is configured, non-canonical UUID identities or disk persistence errors
    /// leave in-memory `agent_id` untouched to prevent memory-vs-disk split-brain.
    pub fn set_agent_id(&self, new_id: &str) {
        if let Err(err) = self.try_set_agent_id(new_id) {
            eprintln!("xdr-appsec-ffi failed updating agent_id: {err}");
        }
    }

    /// Sets a sanitized runtime degraded reason reported via `health_json()` (`"healthState":
    /// "degraded"`, `"degradeReason": "<reason>"`). Empty/whitespace-only input clears the reason.
    pub fn set_degraded_reason(&self, reason: impl Into<String>) {
        let clean = sanitize_bounded_text(&reason.into(), MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES);
        let mut guard = self
            .degraded_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard = (!clean.is_empty()).then_some(clean);
    }

    /// Clears any custom runtime degraded reason previously set by [`Self::set_degraded_reason`].
    pub fn clear_degraded_reason(&self) {
        *self
            .degraded_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Returns the currently active custom degraded reason, if set.
    pub fn degraded_reason(&self) -> Option<String> {
        self.degraded_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Returns a lock-free snapshot of the currently active compiled [`Engine`].
    pub fn engine_snapshot(&self) -> Arc<Engine> {
        self.engine.load_full()
    }

    /// Returns a cloned snapshot of the currently active normalized [`AppSecPolicy`].
    pub fn policy_snapshot(&self) -> AppSecPolicy {
        self.engine.load().policy().clone()
    }

    /// Returns the active [`AppProtectionMode`] enum (`ObserveOnly` / `Compatible` / `Enforcing`).
    pub fn protection_mode(&self) -> AppProtectionMode {
        self.engine.load().policy().mode
    }

    /// Increments the fuel-budget fail-open counter (for direct [`Self::engine_snapshot`] callers).
    pub fn record_budget_exceeded(&self) {
        self.budget_exceeded_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a structured gateway security/audit event through the shared 60-second burst
    /// deduplication ring and bounded OTLP/JSONL delivery pipeline.
    pub fn record_gateway_event(&self, event: GatewaySecurityEvent) {
        let rule_id = if event.rule_id.trim().is_empty() {
            "gateway.event"
        } else {
            event.rule_id.trim()
        };
        let activity_name = if event.activity_name.trim().is_empty() {
            "gateway"
        } else {
            event.activity_name.trim()
        };
        let dedup_key = event.dedup_key.trim();

        let action_lower = event.action.trim().to_ascii_lowercase();
        let is_block = matches!(
            action_lower.as_str(),
            "block" | "blocked" | "block_request" | "circuit_isolated" | "deny"
        );
        if is_block {
            self.total_blocks.fetch_add(1, Ordering::Relaxed);
        }

        let dedup_decision = self.dedup.lock().unwrap_or_else(|e| e.into_inner()).record(
            rule_id,
            dedup_key,
            activity_name,
        );
        let suppressed_count = match dedup_decision {
            DedupDecision::Suppress => return,
            DedupDecision::Emit { suppressed_prior } => suppressed_prior,
        };

        let class_uid = if event.class_uid == 0 {
            OCSF_CLASS_ENTRY_PATCH
        } else {
            event.class_uid
        };
        let activity_id = if class_uid == OCSF_CLASS_RASP_DETECTION {
            2
        } else {
            1
        };
        let protection_mode = self.app_protection_mode();
        let priority = if is_block || event.severity_id >= 3 {
            pb::EventPriority::Critical as i32
        } else if event.severity_id >= 2 {
            pb::EventPriority::Standard as i32
        } else {
            pb::EventPriority::Low as i32
        };

        let mut attributes = HashMap::with_capacity(12 + event.extra_attrs.len());
        attributes.insert("rule_id".to_string(), rule_id.to_string());
        attributes.insert("activity_name".to_string(), activity_name.to_string());
        attributes.insert("protection_mode".to_string(), protection_mode.to_string());
        attributes.insert("suppressed_count".to_string(), suppressed_count.to_string());
        attributes.insert("severity_id".to_string(), event.severity_id.to_string());
        if !event.action.trim().is_empty() {
            attributes.insert(
                "enforcement_action".to_string(),
                event.action.trim().to_string(),
            );
        }
        if !event.message.trim().is_empty() {
            attributes.insert("detail".to_string(), event.message.trim().to_string());
        }
        if !self.cfg.runtime_kind.is_empty() {
            attributes.insert("runtime_kind".to_string(), self.cfg.runtime_kind.clone());
        }

        let mut target_path = String::new();
        let mut trace_id = String::new();
        let mut span_id = String::new();
        let mut community_id = String::new();
        let mut extra_json = BTreeMap::new();

        for (raw_k, raw_v) in event.extra_attrs {
            let k = sanitize_bounded_text(&raw_k, MAX_EXTRA_RESOURCE_ATTR_KEY_BYTES);
            if k.is_empty() {
                continue;
            }
            let v = sanitize_bounded_text(&raw_v, MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES);
            if v.is_empty() {
                continue;
            }
            if k == "http.route" && target_path.is_empty() {
                target_path = v.clone();
            } else if (k == "trace_id" || k == "xdr.trace_id") && trace_id.is_empty() {
                trace_id = v.clone();
            } else if (k == "span_id" || k == "xdr.span_id") && span_id.is_empty() {
                span_id = v.clone();
            } else if k == "xdr.community_id" && community_id.is_empty() {
                community_id = v.clone();
            }
            extra_json.insert(k.clone(), v.clone());
            attributes.insert(k, v);
        }

        // Post-loop `sink_category` resolution with deterministic fallback.
        let sink_category = attributes
            .get("sink_category")
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if action_lower == "circuit_isolated" {
                    "workload_isolation".to_string()
                } else {
                    match class_uid {
                        OCSF_CLASS_RASP_DETECTION => "sql".to_string(),
                        OCSF_CLASS_ENTRY_PATCH => "virtual_patch".to_string(),
                        _ => "protocol_guard".to_string(),
                    }
                }
            });
        extra_json.insert("sink_category".to_string(), sink_category.clone());
        attributes.insert("sink_category".to_string(), sink_category.clone());

        // Post-loop OTel Semantic Conventions auto-backfill (mirrored to both `attributes` and `extra_json`).
        let resolved_http_method = attributes
            .get("http.request.method")
            .map(String::as_str)
            .filter(|v| is_valid_http_request_method(v))
            .or_else(|| {
                ["http.method", "http_method"].iter().find_map(|key| {
                    attributes
                        .get(*key)
                        .map(String::as_str)
                        .filter(|v| is_valid_http_request_method(v))
                })
            })
            .map(|v| v.trim().to_string());
        if let Some(method) = resolved_http_method {
            extra_json.insert("http.request.method".to_string(), method.clone());
            attributes.insert("http.request.method".to_string(), method);
        } else {
            extra_json.remove("http.request.method");
            attributes.remove("http.request.method");
        }

        let resolved_url_path = attributes
            .get("url.path")
            .map(|v| strip_url_query_and_fragment(v))
            .filter(|s| !s.is_empty())
            .or_else(|| {
                ["http.path", "http.route", "http_route"]
                    .iter()
                    .find_map(|key| {
                        attributes
                            .get(*key)
                            .map(|v| strip_url_query_and_fragment(v))
                            .filter(|s| !s.is_empty())
                    })
            })
            .map(str::to_string);
        if let Some(url_path) = resolved_url_path {
            extra_json.insert("url.path".to_string(), url_path.clone());
            attributes.insert("url.path".to_string(), url_path);
        } else {
            extra_json.remove("url.path");
            attributes.remove("url.path");
        }

        let resolved_client_addr = attributes
            .get("client.address")
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
            .or_else(|| {
                ["client.ip", "client_ip"].iter().find_map(|key| {
                    attributes
                        .get(*key)
                        .map(|v| v.trim())
                        .filter(|v| !v.is_empty())
                })
            })
            .map(str::to_string);
        if let Some(client_addr) = resolved_client_addr {
            extra_json.insert("client.address".to_string(), client_addr.clone());
            attributes.insert("client.address".to_string(), client_addr);
        } else {
            extra_json.remove("client.address");
            attributes.remove("client.address");
        }

        let status = if is_block { "blocked" } else { "audited" };
        let raw_json = serde_json::json!({
            "class_uid": class_uid,
            "activity_id": activity_id,
            "activity_name": activity_name,
            "severity_id": event.severity_id,
            "status": status,
            "blocked": is_block,
            "message": event.message,
            "finding_info": {
                "uid": rule_id,
                "types": [activity_name],
            },
            "app": {
                "service_name": self.service_name,
                "service_version": self.service_version,
                "runtime_kind": self.cfg.runtime_kind,
                "runtime_version": self.cfg.runtime_version,
            },
            "xdr_gateway": {
                "rule_id": rule_id,
                "action": event.action,
                "protection_mode": protection_mode,
                "sink_category": sink_category,
                "suppressed_count": suppressed_count,
                "attributes": extra_json,
            }
        })
        .to_string();

        let ev = pb::AgentEvent {
            agent_id: self.agent_id(),
            ts_unix_ns: now_unix_ns(),
            class_uid,
            activity_id,
            priority,
            target_path,
            trace_id,
            span_id,
            community_id,
            raw_json,
            dropped_events: self.dropped_events.load(Ordering::Relaxed),
            attributes,
            ..Default::default()
        };
        self.push_event(ev);
    }

    /// Returns the currently applied signed application policy version.
    pub fn applied_app_policy_version(&self) -> u64 {
        self.applied_app_policy_version.load(Ordering::Acquire)
    }

    /// Returns the active [`xdr_appsec_engine::AppProtectionMode`] string (`observe_only` / `compatible` / `enforcing`).
    pub fn app_protection_mode(&self) -> &'static str {
        self.engine.load().policy().mode.as_str()
    }

    /// Returns whether workload circuit isolation (HTTP 503) is currently active.
    pub fn is_workload_isolated(&self) -> bool {
        self.workload_isolated.load(Ordering::Acquire)
    }

    /// Returns whether boot-time or static DSSE policy integrity tampering was detected.
    pub fn is_policy_tampered(&self) -> bool {
        self.policy_tampered.load(Ordering::Acquire)
    }

    /// Returns the cumulative count of malformed TLV frames rejected during `eval_tlv`.
    pub fn decode_error_count(&self) -> u64 {
        self.decode_error_count.load(Ordering::Relaxed)
    }

    /// Atomically enables or disables workload entrance circuit isolation (HTTP 503).
    pub fn set_workload_isolation(&self, isolated: bool) {
        self.workload_isolated.store(isolated, Ordering::Release);
    }

    /// Verifies a CNCF DSSE v1 signed `app_policy` bundle against `trust_override_json` (only
    /// permitted for one-time initial trust bootstrap while `trust_state` is uninitialized) or the
    /// runtime's pinned [`TrustState`], enforces strict monotonic version progression, atomically
    /// swaps the compiled [`Engine`], and persists `app-policy.dsse.json` (`0600`) when `state_dir`
    /// is configured.
    pub fn apply_policy_dsse(
        &self,
        dsse_json: &str,
        trust_override_json: Option<&str>,
    ) -> Result<u64, String> {
        let trimmed_override = trust_override_json.map(str::trim).filter(|s| !s.is_empty());
        if trimmed_override.is_some()
            && self
                .trust_state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_some()
        {
            return Err(
                "trust_override_json forbidden once trust_state is initialized".to_string(),
            );
        }

        let doc = DsseDoc::from_json_str(dsse_json)?;
        let env = doc.to_pb()?;
        let override_trust = match trimmed_override {
            Some(raw) => {
                let ts: TrustState = serde_json::from_str(raw)
                    .map_err(|e| format!("TrustState JSON 解析失败：{e}"))?;
                ts.validate()?;
                Some(ts)
            }
            None => None,
        };
        self.apply_policy_dsse_inner(&env, override_trust, true)
    }

    /// Verifies and applies a protobuf [`pb::DsseEnvelope`] policy bundle using only the runtime's
    /// pinned [`TrustState`].
    pub fn apply_policy_dsse_envelope(
        &self,
        env: &pb::DsseEnvelope,
        persist: bool,
    ) -> Result<u64, String> {
        self.apply_policy_dsse_inner(env, None, persist)
    }

    /// Applies an inline `AppSecPolicy` JSON payload that has ALREADY been authenticated inside a
    /// DSSE-verified OpenC2 command envelope (`ApplyAppPolicy` without separate `dsse_bundle`).
    ///
    /// Rejects unconditionally if an independent `policy_signer` is pinned in `trust_state`.
    #[cfg(feature = "transport")]
    pub(crate) fn apply_authenticated_inline_policy(
        &self,
        policy_json: &str,
        policy_version: u64,
    ) -> Result<u64, String> {
        let _guard = self
            .policy_apply_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self
            .trust_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|ts| ts.policy_signer.is_some())
        {
            return Err(
                "本机已委派独立 policy_signer，APPLY_APP_POLICY 必须附带独立签名的 dsse_bundle"
                    .to_string(),
            );
        }
        let current = self.applied_app_policy_version.load(Ordering::Acquire);
        if policy_version == 0 || policy_version <= current {
            return Err(format!(
                "拒绝应用策略回滚或重复版本：收到版本 {policy_version}，当前已生效版本 {current}"
            ));
        }
        let mut policy = AppSecPolicy::from_json_str(policy_json)?;
        policy.version = policy_version;
        let compiled = Arc::new(Engine::new(policy)?);
        self.engine.store(compiled);
        self.applied_app_policy_version
            .store(policy_version, Ordering::Release);
        self.policy_tampered.store(false, Ordering::Release);
        Ok(policy_version)
    }

    fn apply_policy_dsse_inner(
        &self,
        env: &pb::DsseEnvelope,
        trust_override: Option<TrustState>,
        persist: bool,
    ) -> Result<u64, String> {
        let _guard = self
            .policy_apply_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());

        let effective_trust = {
            let guard = self.trust_state.lock().unwrap_or_else(|e| e.into_inner());
            match (&*guard, &trust_override) {
                (Some(_), Some(_)) => {
                    return Err(
                        "trust_override_json forbidden once trust_state is initialized".to_string(),
                    );
                }
                (None, Some(ts)) => ts.clone(),
                (Some(cur), None) => cur.clone(),
                (None, None) => {
                    return Err("缺少 TrustState，拒绝加载未验签应用策略".to_string());
                }
            }
        };

        let agent_id = self.agent_id();
        let bundle = effective_trust.verify_policy_bundle_with_context(
            env,
            PolicyScopeContext {
                agent_id: &agent_id,
                service_name: Some(&self.service_name),
                group: Some(&self.effective_group),
            },
            POLICY_KIND_APP,
        )?;

        let current = self.applied_app_policy_version.load(Ordering::Acquire);
        if bundle.policy_version == 0 || bundle.policy_version <= current {
            return Err(format!(
                "拒绝应用策略回滚或重复版本：收到版本 {}，当前已生效版本 {current}",
                bundle.policy_version
            ));
        }

        let mut policy = AppSecPolicy::from_json_str(&bundle.raw_policy)?;
        policy.version = bundle.policy_version;
        let compiled = Arc::new(Engine::new(policy)?);

        // Atomically commit initial bootstrap TrustState before publishing engine (re-checking
        // against concurrent TOFU/trust initialization to eliminate TOCTOU races). Persist to
        // disk FIRST and commit in-memory state ONLY on Ok(()).
        if let Some(ts) = trust_override {
            let mut guard = self.trust_state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.is_some() {
                return Err(
                    "trust_override_json forbidden once trust_state is initialized".to_string(),
                );
            }
            #[cfg(not(target_arch = "wasm32"))]
            if persist {
                self.persist_trust_state(&ts)?;
            }
            *guard = Some(ts);
        }

        #[cfg(not(target_arch = "wasm32"))]
        if persist && !self.cfg.state_dir.trim().is_empty() {
            let doc = DsseDoc::from_pb(env);
            let serialized = doc.to_json_string()?;
            let path = PathBuf::from(self.cfg.state_dir.trim()).join("app-policy.dsse.json");
            write_file_atomic_0600(&path, serialized.as_bytes())?;
        }
        #[cfg(target_arch = "wasm32")]
        let _ = persist;

        self.engine.store(compiled);
        self.applied_app_policy_version
            .store(bundle.policy_version, Ordering::Release);
        self.policy_tampered.store(false, Ordering::Release);

        Ok(bundle.policy_version)
    }

    /// Applies a DSSE-signed TUF-lite trust rotation or offline root recovery envelope using the
    /// current system (or Wasm-injected) wall clock.
    pub fn apply_trust_rotation_envelope(
        &self,
        env: &pb::DsseEnvelope,
    ) -> Result<TrustRotationSummary, String> {
        self.apply_trust_rotation_envelope_at(env, now_unix_secs())
    }

    /// Applies a DSSE-signed TUF-lite trust rotation or offline root recovery envelope validated
    /// against an explicit Unix timestamp in seconds (used by Wasm clock-injection exports and
    /// deterministic tests).
    pub fn apply_trust_rotation_envelope_at(
        &self,
        env: &pb::DsseEnvelope,
        now_unix: i64,
    ) -> Result<TrustRotationSummary, String> {
        let agent_id = self.agent_id();
        let mut guard = self.trust_state.lock().unwrap_or_else(|e| e.into_inner());
        let mut candidate = guard
            .as_ref()
            .ok_or_else(|| "本机未初始化 TrustState，无法执行信任轮换".to_string())?
            .clone();
        let summary = candidate.apply_rotation(env, &agent_id, now_unix)?;
        #[cfg(not(target_arch = "wasm32"))]
        self.persist_trust_state(&candidate)?;
        *guard = Some(candidate);
        Ok(summary)
    }

    /// Parses and applies a DSSE JSON trust rotation or offline root recovery envelope validated
    /// against an explicit Unix timestamp in seconds.
    pub fn apply_trust_rotation_dsse_at(
        &self,
        dsse_json: &str,
        now_unix: i64,
    ) -> Result<TrustRotationSummary, String> {
        let doc = DsseDoc::from_json_str(dsse_json)?;
        let env = doc.to_pb()?;
        self.apply_trust_rotation_envelope_at(&env, now_unix)
    }

    /// Pins a TOFU `command_signer` key if neither `RootTrust` nor `command_signer` is set.
    #[cfg(feature = "transport")]
    pub(crate) fn pin_tofu_command_signer_hex(&self, hex_key: &str) -> Result<bool, String> {
        let pk = xdr_proto::dsse::decode_pubkey32(hex_key)?;
        self.pin_tofu_command_signer_bytes(&pk)
    }

    #[cfg(feature = "transport")]
    pub(crate) fn pin_tofu_command_signer_bytes(&self, offered: &[u8]) -> Result<bool, String> {
        let mut guard = self.trust_state.lock().unwrap_or_else(|e| e.into_inner());
        let mut candidate = guard.clone().unwrap_or_default();
        let changed = candidate.pin_tofu_command_signer(offered)?;
        if changed {
            #[cfg(not(target_arch = "wasm32"))]
            self.persist_trust_state(&candidate)?;
            *guard = Some(candidate);
        }
        Ok(changed)
    }

    /// Clones the currently pinned [`TrustState`], if present.
    pub fn trust_state_snapshot(&self) -> Option<TrustState> {
        self.trust_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn resolve_request_client_ip(&self, req: &mut RequestContext) {
        if req.client_ip_trust != ClientIpTrust::Untrusted {
            return;
        }
        let peer_raw = req.peer_ip.trim();
        if peer_raw.is_empty() {
            return;
        }
        let Some(peer_addr) = parse_peer_ip(peer_raw) else {
            req.client_ip.clear();
            req.client_ip_trust = ClientIpTrust::Untrusted;
            return;
        };
        let xff_refs: Vec<&str> = req
            .headers
            .iter()
            .filter_map(|(k, v)| {
                k.eq_ignore_ascii_case("x-forwarded-for")
                    .then_some(v.as_str())
            })
            .collect();
        let ip_res = self
            .trusted_proxies
            .extract_client_ip_headers(peer_addr, &xff_refs);
        req.client_ip = ip_res.client_ip.to_string();
        req.client_ip_trust = match ip_res.trust {
            IpTrust::DirectSocket => ClientIpTrust::DirectSocket,
            IpTrust::TrustedProxy => ClientIpTrust::TrustedProxy,
            IpTrust::UntrustedClaim => ClientIpTrust::Untrusted,
        };
        if ip_res.trust == IpTrust::UntrustedClaim && self.trusted_proxies.is_empty() {
            self.set_degraded_reason("untrusted_xff_proxy_unconfigured");
        }
    }

    /// Evaluates a compact binary TLV frame (`XDRB`) and returns the fixed 64-byte [`VerdictWire`].
    ///
    /// When workload circuit isolation is active, malformed frames can NEVER bypass HTTP 503
    /// isolation; otherwise malformed frames fail open cleanly (`Allow`) while incrementing
    /// `decode_error_count`.
    pub fn eval_tlv(&self, frame_bytes: &[u8]) -> [u8; 64] {
        self.total_evaluations.fetch_add(1, Ordering::Relaxed);
        let isolated = self.workload_isolated.load(Ordering::Acquire);

        let mut decoded = match decode_frame(frame_bytes) {
            Ok(frame) => frame,
            Err(_) => {
                self.decode_error_count.fetch_add(1, Ordering::Relaxed);
                if isolated {
                    let sink_cat = if is_check_entry_header(frame_bytes) {
                        "http_entry"
                    } else {
                        "tlv_decode_error"
                    };
                    let result = EvalResult::circuit_isolated(0);
                    self.total_blocks.fetch_add(1, Ordering::Relaxed);
                    let mode = self.engine.load().policy().mode.as_str();
                    self.maybe_enqueue_event(&result, None, sink_cat, None, mode);
                    return VerdictWire::from_eval_result(&result).to_bytes();
                }
                return VerdictWire::from_eval_result(&EvalResult::allow(
                    OCSF_CLASS_RASP_DETECTION,
                    0,
                ))
                .to_bytes();
            }
        };

        match &mut decoded {
            DecodedFrame::CheckEntry { request, .. } => {
                self.resolve_request_client_ip(request);
            }
            DecodedFrame::EvalLexicalSink {
                request: Some(request),
                ..
            }
            | DecodedFrame::ReportVmDetection {
                request: Some(request),
                ..
            } => {
                self.resolve_request_client_ip(request);
            }
            _ => {}
        }

        let (req_opt, sink_category, vm_runtime, has_active_request) = match &decoded {
            DecodedFrame::CheckEntry { request, .. } => (Some(request), "http_entry", None, true),
            DecodedFrame::EvalLexicalSink { request, sink, .. } => (
                request.as_ref(),
                sink_kind_label(sink.kind()),
                None,
                request.is_some(),
            ),
            DecodedFrame::ReportVmDetection {
                request, report, ..
            } => {
                let cat = if report.category.is_empty() {
                    "vm_runtime_detection"
                } else {
                    report.category.as_str()
                };
                let rt = if report.runtime.is_empty() {
                    None
                } else {
                    Some(report.runtime.as_str())
                };
                (request.as_ref(), cat, rt, request.is_some())
            }
        };

        if isolated && has_active_request {
            let result = EvalResult::circuit_isolated(0);
            self.total_blocks.fetch_add(1, Ordering::Relaxed);
            let mode = self.engine.load().policy().mode.as_str();
            self.maybe_enqueue_event(&result, req_opt, sink_category, vm_runtime, mode);
            return VerdictWire::from_eval_result(&result).to_bytes();
        }

        let engine = self.engine.load();
        let protection_mode = engine.policy().mode.as_str();
        let result = match &decoded {
            DecodedFrame::CheckEntry { request, .. } => {
                let ip_res = engine.check_client_ip(request);
                if ip_res.action.should_block() || ip_res.action == VerdictAction::FailOpenBudget {
                    self.record_eval_telemetry(
                        &ip_res,
                        Some(request),
                        "client_ip_blocklist",
                        None,
                        protection_mode,
                    );
                    return VerdictWire::from_eval_result(&ip_res).to_bytes();
                }
                if ip_res.action == VerdictAction::AuditWouldBlock {
                    self.record_eval_telemetry(
                        &ip_res,
                        Some(request),
                        "client_ip_blocklist",
                        None,
                        protection_mode,
                    );
                    let patch_res = engine.check_entry_patches(request);
                    self.record_eval_telemetry(
                        &patch_res,
                        Some(request),
                        "http_entry",
                        None,
                        protection_mode,
                    );
                    let final_res = if patch_res.action.should_block()
                        || patch_res.action == VerdictAction::FailOpenBudget
                    {
                        patch_res
                    } else {
                        ip_res
                    };
                    return VerdictWire::from_eval_result(&final_res).to_bytes();
                }
                let patch_res = engine.check_entry_patches(request);
                self.record_eval_telemetry(
                    &patch_res,
                    Some(request),
                    "http_entry",
                    None,
                    protection_mode,
                );
                return VerdictWire::from_eval_result(&patch_res).to_bytes();
            }
            DecodedFrame::EvalLexicalSink { request, sink, .. } => {
                engine.evaluate_sink(request.as_ref(), sink)
            }
            DecodedFrame::ReportVmDetection {
                request, report, ..
            } => engine.adjudicate_vm_report(request.as_ref(), report),
        };

        self.record_eval_telemetry(&result, req_opt, sink_category, vm_runtime, protection_mode);
        VerdictWire::from_eval_result(&result).to_bytes()
    }

    fn record_eval_telemetry(
        &self,
        result: &EvalResult,
        req_opt: Option<&RequestContext>,
        sink_category: &str,
        vm_runtime: Option<&str>,
        protection_mode: &str,
    ) {
        match result.action {
            VerdictAction::FailOpenBudget => {
                self.budget_exceeded_count.fetch_add(1, Ordering::Relaxed);
            }
            VerdictAction::BlockRequest | VerdictAction::CircuitIsolated => {
                self.total_blocks.fetch_add(1, Ordering::Relaxed);
                self.maybe_enqueue_event(
                    result,
                    req_opt,
                    sink_category,
                    vm_runtime,
                    protection_mode,
                );
            }
            VerdictAction::AuditWouldBlock => {
                self.maybe_enqueue_event(
                    result,
                    req_opt,
                    sink_category,
                    vm_runtime,
                    protection_mode,
                );
            }
            VerdictAction::Allow => {}
        }
    }

    /// Stages a runtime class/script bytecode dump in the bounded SHA-256 deduplicated store.
    pub fn stage_class_dump(&self, label: &str, data: &[u8]) -> Result<String, String> {
        self.dump_store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stage(label, data)
    }

    /// Retrieves a cloned staged dump entry by its 64-char SHA-256 hex ID.
    pub fn get_class_dump(&self, dump_id: &str) -> Option<DumpEntry> {
        self.dump_store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(dump_id)
            .cloned()
    }

    /// Uploads a staged `RUNTIME_CLASS_DUMP` artifact to an out-of-band presigned `PUT` URL
    /// without holding the dump store mutex across async network I/O.
    #[cfg(feature = "transport")]
    pub async fn upload_class_dump(
        &self,
        req: &pb::ArtifactRequest,
    ) -> Result<pb::ArtifactReceipt, String> {
        let id = req.artifact_id.trim();
        let (entry, tls_ca) = {
            let store = self.dump_store.lock().unwrap_or_else(|e| e.into_inner());
            let entry = store
                .get(id)
                .cloned()
                .ok_or_else(|| "未找到指定的运行时类字节码快照".to_string())?;
            let ca = store.tls_ca_cert_pem().map(str::to_string);
            (entry, ca)
        };
        crate::dump_store::upload_entry(&entry, req, tls_ca.as_deref()).await
    }

    /// Drains up to `max_events` from the in-process outbox and formats them as newline-separated
    /// standard OCSF JSONL.
    pub fn pop_events_jsonl(&self, max_events: usize) -> String {
        if max_events == 0 {
            return String::new();
        }
        let batch = self.drain_events(max_events);
        if batch.is_empty() {
            return String::new();
        }
        let meta = self.resource_meta();
        let mut out = String::new();
        for (idx, ev) in batch.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            out.push_str(&event_to_ocsf_jsonl(&meta, ev));
        }
        out
    }

    /// Drains up to `max_events` raw [`pb::AgentEvent`] entries from the bounded outbox.
    pub fn drain_events(&self, max_events: usize) -> Vec<pb::AgentEvent> {
        let mut outbox = self.outbox.lock().unwrap_or_else(|e| e.into_inner());
        let count = max_events.min(outbox.len());
        outbox.drain(..count).collect()
    }

    /// Re-inserts failed export events at the front of the bounded outbox without exceeding capacity.
    #[cfg(feature = "transport")]
    pub(crate) fn requeue_events_front(&self, events: Vec<pb::AgentEvent>) {
        if events.is_empty() {
            return;
        }
        let mut outbox = self.outbox.lock().unwrap_or_else(|e| e.into_inner());
        for ev in events.into_iter().rev() {
            if outbox.len() >= MAX_OUTBOX_EVENTS {
                outbox.pop_back();
                self.dropped_events.fetch_add(1, Ordering::Relaxed);
            }
            outbox.push_front(ev);
        }
    }

    /// Returns OTLP/OCSF resource metadata describing this embedded RASP probe.
    pub fn resource_meta(&self) -> ResourceMeta {
        ResourceMeta {
            agent_id: self.agent_id(),
            hostname: self.hostname.clone(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            service_name: self.service_name.clone(),
            service_version: self.service_version.clone(),
            upstream_mode: self.upstream_mode.as_str().to_string(),
            probe_layer: "application".to_string(),
            extra_attributes: self.extra_resource_attrs.clone(),
        }
    }

    /// Returns a JSON health snapshot suitable for control-plane heartbeats and local diagnostics.
    pub fn health_json(&self) -> String {
        let budget_exceeded = self.budget_exceeded_count.load(Ordering::Relaxed);
        let decode_errors = self.decode_error_count.load(Ordering::Relaxed);
        let tampered = self.policy_tampered.load(Ordering::Acquire);
        let custom_degraded = self.degraded_reason();

        #[cfg(feature = "transport")]
        let receipts_health = self
            .receipts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(xdr_spool::Receipts::stats);

        #[cfg(feature = "transport")]
        let receipts_corrupted = receipts_health
            .as_ref()
            .is_some_and(|stats| stats.seen_corrupted);
        #[cfg(not(feature = "transport"))]
        let receipts_corrupted = false;

        let health_state =
            if budget_exceeded > 0 || tampered || custom_degraded.is_some() || receipts_corrupted {
                "degraded"
            } else {
                "active"
            };
        let (staged_dumps, staged_dump_bytes) = {
            let store = self.dump_store.lock().unwrap_or_else(|e| e.into_inner());
            (store.len(), store.total_bytes())
        };
        let (signer_key_epoch, root_trust_version) = self
            .trust_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|ts| (ts.command_key_epoch(), ts.root_version()))
            .unwrap_or((0, 0));
        let mut obj = serde_json::json!({
            "probeLayer": "application",
            "serviceName": self.service_name,
            "runtimeKind": self.cfg.runtime_kind,
            "reportedUnixMs": now_unix_ms(),
            "appliedAppPolicyVersion": self.applied_app_policy_version.load(Ordering::Acquire),
            "appProtectionMode": self.app_protection_mode(),
            "signerKeyEpoch": signer_key_epoch,
            "rootTrustVersion": root_trust_version,
            "workloadIsolated": self.workload_isolated.load(Ordering::Acquire),
            "healthState": health_state,
            "budgetExceededCount": budget_exceeded,
            "decodeErrorCount": decode_errors,
            "policyIntegrityTampered": tampered,
            "totalEvaluations": self.total_evaluations.load(Ordering::Relaxed),
            "totalBlocks": self.total_blocks.load(Ordering::Relaxed),
            "stagedDumps": staged_dumps,
            "stagedDumpBytes": staged_dump_bytes,
        });
        if let Some(map) = obj.as_object_mut() {
            if let Some(reason) = custom_degraded {
                map.insert(
                    "degradeReason".to_string(),
                    serde_json::Value::String(reason),
                );
            }
            #[cfg(feature = "transport")]
            if let Some(stats) = receipts_health
                && let Ok(val) = serde_json::to_value(stats)
            {
                map.insert("receipts".to_string(), val);
            }
        }
        obj.to_string()
    }

    #[cfg(feature = "transport")]
    pub(crate) fn has_persistent_receipts(&self) -> bool {
        self.receipts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    #[cfg(feature = "transport")]
    pub(crate) fn reserve_receipt(
        &self,
        agent_id: &str,
        command_id: &str,
        expires_unix: i64,
    ) -> Result<bool, String> {
        let mut guard = self.receipts.lock().unwrap_or_else(|e| e.into_inner());
        let Some(store) = guard.as_mut() else {
            return Err("未启用持久化回执存储".to_string());
        };
        store
            .reserve(agent_id, command_id, expires_unix)
            .map_err(|e| format!("预留持久化回执失败：{e}"))
    }

    #[cfg(feature = "transport")]
    pub(crate) fn finish_receipt(&self, result: pb::CommandResult) -> Result<(), String> {
        let mut guard = self.receipts.lock().unwrap_or_else(|e| e.into_inner());
        let Some(store) = guard.as_mut() else {
            return Err("未启用持久化回执存储".to_string());
        };
        store
            .finish(result)
            .map_err(|e| format!("写入终态持久化回执失败：{e}"))
    }

    #[cfg(feature = "transport")]
    pub(crate) fn pending_receipts(
        &self,
        agent_id: &str,
    ) -> Result<Vec<pb::CommandResult>, String> {
        let mut guard = self.receipts.lock().unwrap_or_else(|e| e.into_inner());
        let Some(store) = guard.as_mut() else {
            return Ok(Vec::new());
        };
        store
            .pending(agent_id)
            .map_err(|e| format!("读取待上报持久化回执失败：{e}"))
    }

    #[cfg(feature = "transport")]
    pub(crate) fn acknowledge_receipt(
        &self,
        agent_id: &str,
        command_id: &str,
    ) -> Result<(), String> {
        let mut guard = self.receipts.lock().unwrap_or_else(|e| e.into_inner());
        let Some(store) = guard.as_mut() else {
            return Ok(());
        };
        store
            .acknowledge(agent_id, command_id)
            .map_err(|e| format!("确认持久化回执失败：{e}"))
    }

    #[cfg(feature = "transport")]
    pub(crate) fn reject_receipt(&self, agent_id: &str, command_id: &str) -> Result<(), String> {
        let mut guard = self.receipts.lock().unwrap_or_else(|e| e.into_inner());
        let Some(store) = guard.as_mut() else {
            return Ok(());
        };
        store
            .reject(agent_id, command_id)
            .map_err(|e| format!("隔离拒收持久化回执失败：{e}"))
    }

    /// Stops the optional background transport worker (if running) and flushes pending events.
    pub fn shutdown(&self) {
        #[cfg(feature = "transport")]
        {
            let handle = self
                .transport
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(h) = handle {
                h.shutdown();
            }
        }
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn rewind_dedup_window_for_test(&self, delta: Duration) {
        self.dedup
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rewind_all_by(delta);
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn persist_trust_state(&self, ts: &TrustState) -> Result<(), String> {
        let dir = self.cfg.state_dir.trim();
        if dir.is_empty() {
            return Ok(());
        }
        let json = serde_json::to_string_pretty(ts)
            .map_err(|e| format!("TrustState JSON 序列化失败：{e}"))?;
        let path = PathBuf::from(dir).join("trust-state.json");
        write_file_atomic_0600(&path, json.as_bytes())
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn persist_session_agent_id(&self, agent_id: &str) -> Result<(), String> {
        let dir = self.cfg.state_dir.trim();
        if dir.is_empty() {
            return Ok(());
        }
        let session = PersistedSession {
            agent_id: agent_id.to_string(),
        };
        let json = serde_json::to_string_pretty(&session)
            .map_err(|e| format!("session.json 序列化失败：{e}"))?;
        let path = PathBuf::from(dir).join("session.json");
        write_file_atomic_0600(&path, json.as_bytes())
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn load_boot_persisted_policy(&self) {
        let dir = self.cfg.state_dir.trim();
        if dir.is_empty() {
            return;
        }
        let raw = match read_state_file_safe(Path::new(dir), "app-policy.dsse.json") {
            Ok(Some(raw)) => raw,
            Ok(None) => return,
            Err(err) => {
                self.policy_tampered.store(true, Ordering::Release);
                self.push_integrity_tamper_event("boot_persisted_app_policy", &err);
                return;
            }
        };
        let res = DsseDoc::from_json_str(&raw)
            .and_then(|doc| doc.to_pb())
            .and_then(|env| self.apply_policy_dsse_inner(&env, None, false));
        if let Err(err) = res {
            self.policy_tampered.store(true, Ordering::Release);
            self.push_integrity_tamper_event("boot_persisted_app_policy", &err);
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn load_boot_static_policy(&self) -> Option<([u8; 32], u64)> {
        let path_str = self.cfg.static_policy_dsse_path.trim();
        if path_str.is_empty() {
            return None;
        }
        let path = PathBuf::from(path_str);
        if !path.exists() {
            return None;
        }
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return None;
        };
        let fp = {
            use sha2::{Digest, Sha256};
            let sha: [u8; 32] = Sha256::digest(raw.as_bytes()).into();
            (sha, raw.len() as u64)
        };
        if raw.trim().is_empty() {
            return Some(fp);
        }
        if let Err(err) = self.apply_policy_dsse(&raw, None)
            && !err.contains("回滚或重复版本")
        {
            self.policy_tampered.store(true, Ordering::Release);
            self.push_integrity_tamper_event("static_app_policy", &err);
        }
        Some(fp)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn push_integrity_tamper_event(&self, source: &str, reason: &str) {
        let mut attributes = HashMap::new();
        attributes.insert(
            "rule_id".to_string(),
            "policy.dsse_integrity_failed".to_string(),
        );
        attributes.insert("ioa_id".to_string(), "IOA-APP-POLICY-TAMPER".to_string());
        attributes.insert(
            "protection_mode".to_string(),
            self.app_protection_mode().to_string(),
        );
        attributes.insert(
            "enforcement_action".to_string(),
            "fallback_default_compatible".to_string(),
        );
        attributes.insert("sink_category".to_string(), source.to_string());
        if !self.cfg.runtime_kind.is_empty() {
            attributes.insert("runtime_kind".to_string(), self.cfg.runtime_kind.clone());
        }
        attributes.insert("detail".to_string(), reason.to_string());

        let raw_json = serde_json::json!({
            "class_uid": OCSF_CLASS_RASP_DETECTION,
            "activity_id": 2,
            "severity_id": 5,
            "status": "audited",
            "blocked": false,
            "message": reason,
            "xdr_rasp": {
                "rule_id": "policy.dsse_integrity_failed",
                "ioa_id": "IOA-APP-POLICY-TAMPER",
                "source": source,
                "protection_mode": self.app_protection_mode(),
                "enforcement_action": "fallback_default_compatible",
            }
        })
        .to_string();

        let ev = pb::AgentEvent {
            agent_id: self.agent_id(),
            ts_unix_ns: now_unix_ns(),
            class_uid: OCSF_CLASS_RASP_DETECTION,
            activity_id: 2,
            priority: pb::EventPriority::Critical as i32,
            raw_json,
            attributes,
            ..Default::default()
        };
        self.push_event(ev);
    }

    fn maybe_enqueue_event(
        &self,
        result: &EvalResult,
        req: Option<&RequestContext>,
        sink_category: &str,
        vm_runtime: Option<&str>,
        protection_mode: &str,
    ) {
        let route = req.map(RequestContext::effective_route).unwrap_or("");
        let dedup_route = if result.category == "client_ip_blocklist" {
            (!result.evidence.is_empty())
                .then_some(result.evidence.as_str())
                .or_else(|| req.map(|r| r.client_ip.trim()).filter(|s| !s.is_empty()))
                .unwrap_or(route)
        } else {
            route
        };
        let dedup_decision = self.dedup.lock().unwrap_or_else(|e| e.into_inner()).record(
            &result.rule_id,
            dedup_route,
            &result.category,
        );

        let suppressed_count = match dedup_decision {
            DedupDecision::Suppress => return,
            DedupDecision::Emit { suppressed_prior } => suppressed_prior,
        };

        let runtime_kind = vm_runtime
            .filter(|s| !s.is_empty())
            .unwrap_or(self.cfg.runtime_kind.as_str());

        let mut attributes = HashMap::with_capacity(16);
        attributes.insert("rule_id".to_string(), result.rule_id.clone());
        attributes.insert("ioa_id".to_string(), result.ioa_id.clone());
        attributes.insert("protection_mode".to_string(), protection_mode.to_string());
        attributes.insert(
            "enforcement_action".to_string(),
            result.enforcement_action.to_string(),
        );
        attributes.insert("sink_category".to_string(), sink_category.to_string());
        attributes.insert("category".to_string(), result.category.clone());
        attributes.insert("http_status".to_string(), result.http_status.to_string());
        attributes.insert("suppressed_count".to_string(), suppressed_count.to_string());
        if !runtime_kind.is_empty() {
            attributes.insert("runtime_kind".to_string(), runtime_kind.to_string());
        }
        if !result.detail.is_empty() {
            attributes.insert("detail".to_string(), result.detail.clone());
        }
        if !result.evidence.is_empty() {
            attributes.insert("evidence".to_string(), result.evidence.clone());
        }
        if let Some(dump_id) = result.dump_id.as_deref().filter(|s| !s.is_empty()) {
            attributes.insert("runtime_dump_id".to_string(), dump_id.to_string());
        }

        let mut trace_id = String::new();
        let mut span_id = String::new();
        let mut username = String::new();
        let mut client_ip = String::new();
        let mut http_method = String::new();
        let mut http_path = String::new();
        let mut request_id = String::new();

        if let Some(r) = req {
            trace_id = r.trace_id.clone();
            span_id = r.span_id.clone();
            username = r.user_id.clone();
            client_ip = r.client_ip.clone();
            http_method = r.method.clone();
            http_path = r.path.clone();
            request_id = r.request_id.clone();
            if !r.client_ip.is_empty() {
                attributes.insert("client_ip".to_string(), r.client_ip.clone());
            }
            if !r.method.is_empty() {
                attributes.insert("http_method".to_string(), r.method.clone());
            }
            if !route.is_empty() {
                attributes.insert("http_route".to_string(), route.to_string());
            }
            if !r.request_id.is_empty() {
                attributes.insert("request_id".to_string(), r.request_id.clone());
            }
            let clean_client_addr =
                sanitize_bounded_text(&r.client_ip, MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES);
            if !clean_client_addr.is_empty() {
                attributes.insert("client.address".to_string(), clean_client_addr);
            }
            let clean_http_method =
                sanitize_bounded_text(&r.method, MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES);
            if is_valid_http_request_method(&clean_http_method) {
                attributes.insert("http.request.method".to_string(), clean_http_method);
            }
            let clean_path = sanitize_bounded_text(
                strip_url_query_and_fragment(&r.path),
                MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES,
            );
            let clean_url_path = if !clean_path.is_empty() {
                clean_path
            } else {
                sanitize_bounded_text(
                    strip_url_query_and_fragment(route),
                    MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES,
                )
            };
            if !clean_url_path.is_empty() {
                attributes.insert("url.path".to_string(), clean_url_path);
            }
        }

        let blocked = result.action.should_block();
        let severity_id = if blocked { 4 } else { 3 };
        let status = if blocked { "blocked" } else { "audited" };
        let activity_id = if result.class_uid == OCSF_CLASS_RASP_DETECTION {
            2
        } else {
            1
        };

        let raw_json = serde_json::json!({
            "class_uid": result.class_uid,
            "activity_id": activity_id,
            "severity_id": severity_id,
            "status": status,
            "blocked": blocked,
            "message": result.detail,
            "finding_info": {
                "uid": result.rule_id,
                "title": result.ioa_id,
                "types": [result.category],
            },
            "http_request": {
                "http_method": http_method,
                "path": http_path,
                "route": route,
                "client_ip": client_ip,
                "request_id": request_id,
            },
            "app": {
                "service_name": self.service_name,
                "service_version": self.service_version,
                "runtime_kind": runtime_kind,
                "runtime_version": self.cfg.runtime_version,
            },
            "xdr_rasp": {
                "rule_id": result.rule_id,
                "ioa_id": result.ioa_id,
                "protection_mode": protection_mode,
                "enforcement_action": result.enforcement_action,
                "sink_category": sink_category,
                "http_status": result.http_status,
                "evidence": result.evidence,
                "runtime_dump_id": result.dump_id,
                "suppressed_count": suppressed_count,
            }
        })
        .to_string();

        let ev = pb::AgentEvent {
            agent_id: self.agent_id(),
            ts_unix_ns: now_unix_ns(),
            class_uid: result.class_uid,
            activity_id,
            priority: pb::EventPriority::Critical as i32,
            username,
            target_path: route.to_string(),
            trace_id,
            span_id,
            raw_json,
            dropped_events: self.dropped_events.load(Ordering::Relaxed),
            attributes,
            ..Default::default()
        };

        self.push_event(ev);
    }

    fn push_event(&self, ev: pb::AgentEvent) {
        self.last_data_event_ms
            .store(now_unix_ms(), Ordering::Release);
        let mut outbox = self.outbox.lock().unwrap_or_else(|e| e.into_inner());
        if outbox.len() >= MAX_OUTBOX_EVENTS {
            outbox.pop_front();
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
        outbox.push_back(ev);
    }

    #[cfg(feature = "transport")]
    pub(crate) fn last_data_event_ms(&self) -> u64 {
        self.last_data_event_ms.load(Ordering::Acquire)
    }

    /// Enqueues a standard OCSF `5001` idle keepalive event (`xdr.keepalive = "true"`,
    /// `xdr.event_kind = "keepalive"`).
    #[cfg(feature = "transport")]
    pub(crate) fn emit_keepalive_event(&self, keepalive_interval_secs: u64) {
        let mut attributes = HashMap::with_capacity(6);
        attributes.insert("xdr.probe_layer".to_string(), "application".to_string());
        attributes.insert("xdr.keepalive".to_string(), "true".to_string());
        attributes.insert("xdr.event_kind".to_string(), "keepalive".to_string());
        if !self.cfg.runtime_kind.is_empty() {
            attributes.insert("runtime_kind".to_string(), self.cfg.runtime_kind.clone());
        }

        let raw_json = serde_json::json!({
            "class_uid": OCSF_CLASS_INVENTORY_INFO,
            "activity_id": 2,
            "keepalive": true,
            "probe_layer": "application",
            "keepalive_interval_secs": keepalive_interval_secs,
            "app": {
                "service_name": self.service_name,
                "service_version": self.service_version,
                "runtime_kind": self.cfg.runtime_kind,
                "runtime_version": self.cfg.runtime_version,
            },
            "applied_app_policy_version": self.applied_app_policy_version.load(Ordering::Acquire),
            "app_protection_mode": self.app_protection_mode(),
            "workload_isolated": self.workload_isolated.load(Ordering::Acquire),
        })
        .to_string();

        let ev = pb::AgentEvent {
            agent_id: self.agent_id(),
            ts_unix_ns: now_unix_ns(),
            class_uid: OCSF_CLASS_INVENTORY_INFO,
            activity_id: 2,
            priority: pb::EventPriority::Standard as i32,
            raw_json,
            dropped_events: self.dropped_events.load(Ordering::Relaxed),
            attributes,
            ..Default::default()
        };
        self.push_event(ev);
    }
}

impl Drop for RaspRuntime {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn is_check_entry_header(frame_bytes: &[u8]) -> bool {
    frame_bytes.len() >= 6
        && &frame_bytes[0..4] == WIRE_MAGIC
        && frame_bytes[5] == FrameKind::CheckEntry.as_u8()
}

#[cfg(not(target_arch = "wasm32"))]
fn roots_equivalent(a: &RootTrust, b: &RootTrust) -> bool {
    if a.version != b.version
        || a.threshold != b.threshold
        || a.root_pubkeys.len() != b.root_pubkeys.len()
    {
        return false;
    }
    let set_a: BTreeSet<[u8; 32]> = a.root_pubkeys.iter().copied().collect();
    let set_b: BTreeSet<[u8; 32]> = b.root_pubkeys.iter().copied().collect();
    set_a == set_b
}

#[cfg(not(target_arch = "wasm32"))]
fn reconcile_role_key(
    role_label: &str,
    cfg_role: Option<RoleKey>,
    persisted_role: Option<RoleKey>,
) -> Result<Option<RoleKey>, String> {
    match (cfg_role, persisted_role) {
        (None, None) => Ok(None),
        (Some(c), None) => Ok(Some(c)),
        (None, Some(p)) => Ok(Some(p)),
        (Some(c), Some(p)) => {
            if p.key_epoch > c.key_epoch {
                if p.min_valid_key_epoch < c.min_valid_key_epoch {
                    return Err(format!(
                        "{role_label} 持久化状态与配置存在冲突撤销水位（persisted epoch={}/min={}, cfg epoch={}/min={}）",
                        p.key_epoch, p.min_valid_key_epoch, c.key_epoch, c.min_valid_key_epoch
                    ));
                }
                Ok(Some(p))
            } else if c.key_epoch > p.key_epoch {
                if c.min_valid_key_epoch < p.min_valid_key_epoch {
                    return Err(format!(
                        "{role_label} 配置与持久化状态存在冲突撤销水位（cfg epoch={}/min={}, persisted epoch={}/min={}）",
                        c.key_epoch, c.min_valid_key_epoch, p.key_epoch, p.min_valid_key_epoch
                    ));
                }
                Ok(Some(c))
            } else {
                if p.pubkey != c.pubkey {
                    return Err(format!(
                        "{role_label} 在相同 key_epoch={} 下存在冲突公钥，拒绝加载",
                        p.key_epoch
                    ));
                }
                Ok(Some(RoleKey {
                    pubkey: p.pubkey,
                    key_epoch: p.key_epoch,
                    min_valid_key_epoch: p.min_valid_key_epoch.max(c.min_valid_key_epoch),
                }))
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn reconcile_trust_states(
    cfg_ts: TrustState,
    persisted: TrustState,
) -> Result<TrustState, String> {
    let p_ver = persisted.root_version();
    let c_ver = cfg_ts.root_version();
    if p_ver > c_ver {
        return Ok(persisted);
    }
    if c_ver > p_ver {
        return Ok(cfg_ts);
    }

    // Equal root_version: reject conflicting RootTrust payloads and reconcile ALL role epochs.
    let root = match (cfg_ts.root, persisted.root) {
        (None, None) => None,
        (Some(c_root), Some(p_root)) => {
            if !roots_equivalent(&c_root, &p_root) {
                return Err(format!(
                    "RootTrust 在相同 root_version={p_ver} 下存在冲突配置（公钥集合或门限不一致），拒绝加载"
                ));
            }
            Some(p_root)
        }
        // Unreachable when validated (root_version() >= 1 iff root.is_some()), fail closed.
        _ => {
            return Err("RootTrust 存在状态不一致，拒绝加载".to_string());
        }
    };

    let merged = TrustState {
        root,
        command_signer: reconcile_role_key(
            "command_signer",
            cfg_ts.command_signer,
            persisted.command_signer,
        )?,
        policy_signer: reconcile_role_key(
            "policy_signer",
            cfg_ts.policy_signer,
            persisted.policy_signer,
        )?,
        release_signer: reconcile_role_key(
            "release_signer",
            cfg_ts.release_signer,
            persisted.release_signer,
        )?,
    };
    merged.validate()?;
    Ok(merged)
}

/// Safely reads a persisted state file (`trust-state.json` / `app-policy.dsse.json`) inside
/// `dir`, refusing symlinks (`O_NOFOLLOW`), non-regular files, and Unix UID mismatches.
#[cfg(not(target_arch = "wasm32"))]
fn read_state_file_safe(dir: &Path, file_name: &str) -> Result<Option<String>, String> {
    let dir_meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("检查状态目录 {} 失败：{e}", dir.display())),
    };
    if dir_meta.file_type().is_symlink() {
        return Err(format!("拒绝使用符号链接状态目录：{}", dir.display()));
    }
    if !dir_meta.is_dir() {
        return Err(format!("状态目录路径不是目录：{}", dir.display()));
    }

    #[cfg(unix)]
    let euid = {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let dir_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(dir)
            .map_err(|e| {
                format!(
                    "安全打开状态目录 {} 失败（拒绝符号链接）：{e}",
                    dir.display()
                )
            })?;
        let dmeta = dir_fd
            .metadata()
            .map_err(|e| format!("读取状态目录 {} 元数据失败：{e}", dir.display()))?;
        if !dmeta.is_dir() {
            return Err(format!("状态目录路径 {} 不是目录", dir.display()));
        }
        // SAFETY: `geteuid` is thread-safe and has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if dmeta.uid() != euid {
            return Err(format!(
                "状态目录 {} 所有者 uid={} 与当前进程 euid={} 不一致",
                dir.display(),
                dmeta.uid(),
                euid
            ));
        }
        euid
    };

    let path = dir.join(file_name);
    let file_lmeta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("检查状态文件 {} 失败：{e}", path.display())),
    };
    if file_lmeta.file_type().is_symlink() {
        return Err(format!("拒绝读取符号链接状态文件：{}", path.display()));
    }
    if !file_lmeta.is_file() {
        return Err(format!("状态文件 {} 不是普通文件", path.display()));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = match opts.open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "安全打开状态文件 {} 失败（拒绝符号链接）：{e}",
                path.display()
            ));
        }
    };
    let fmeta = file
        .metadata()
        .map_err(|e| format!("读取状态文件 {} fstat 元数据失败：{e}", path.display()))?;
    if !fmeta.is_file() {
        return Err(format!("状态文件 {} 不是普通文件", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fmeta.uid() != euid {
            return Err(format!(
                "状态文件 {} 所有者 uid={} 与当前进程 euid={} 不一致",
                path.display(),
                fmeta.uid(),
                euid
            ));
        }
    }

    let mut buf = Vec::new();
    let limit = (MAX_STATE_FILE_BYTES as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("读取状态文件 {} 失败：{e}", path.display()))?;
    if buf.len() > MAX_STATE_FILE_BYTES {
        return Err(format!(
            "状态文件 {} 超过最大允许大小（{} 字节）",
            path.display(),
            MAX_STATE_FILE_BYTES
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|_| format!("状态文件 {} 不是有效的 UTF-8 文本", path.display()))
}

fn load_initial_trust_state(cfg: &RaspConfig) -> Result<Option<TrustState>, String> {
    let mut from_cfg: Option<TrustState> = None;
    if !cfg.trust_state_json.trim().is_empty() {
        let ts: TrustState = serde_json::from_str(cfg.trust_state_json.trim())
            .map_err(|e| format!("trust_state_json 解析失败：{e}"))?;
        ts.validate()?;
        from_cfg = Some(ts);
    }

    #[cfg(not(target_arch = "wasm32"))]
    if !cfg.state_dir.trim().is_empty()
        && let Some(raw) =
            read_state_file_safe(Path::new(cfg.state_dir.trim()), "trust-state.json")?
    {
        let persisted: TrustState =
            serde_json::from_str(&raw).map_err(|e| format!("持久化信任状态 JSON 解析失败：{e}"))?;
        persisted.validate()?;
        return match from_cfg {
            None => Ok(Some(persisted)),
            Some(cfg_ts) => Ok(Some(reconcile_trust_states(cfg_ts, persisted)?)),
        };
    }

    Ok(from_cfg)
}

#[cfg(not(target_arch = "wasm32"))]
fn load_persisted_session_agent_id(cfg: &RaspConfig) -> Result<Option<String>, String> {
    let dir = cfg.state_dir.trim();
    if dir.is_empty() {
        return Ok(None);
    }
    let dir_path = Path::new(dir);
    let Some(raw) = read_state_file_safe(dir_path, "session.json")? else {
        return Ok(None);
    };
    let valid_id = serde_json::from_str::<PersistedSession>(&raw)
        .ok()
        .filter(|parsed| is_canonical_uuid(&parsed.agent_id))
        .map(|parsed| parsed.agent_id);
    if valid_id.is_some() {
        return Ok(valid_id);
    }
    let src = dir_path.join("session.json");
    let quarantine_name = format!("session.json.corrupt.{}", now_unix_ms());
    let dst = dir_path.join(&quarantine_name);
    match fs::rename(&src, &dst) {
        Ok(()) => eprintln!(
            "xdr-appsec-ffi quarantined invalid/non-canonical session.json to {}",
            dst.display()
        ),
        Err(err) => eprintln!(
            "xdr-appsec-ffi warning: invalid/non-canonical session.json detected at {} but quarantine rename failed: {err}",
            src.display()
        ),
    }
    Ok(None)
}

fn default_agent_id() -> String {
    #[cfg(not(target_arch = "wasm32"))]
    {
        format!("xdr-rasp-{}", std::process::id())
    }
    #[cfg(target_arch = "wasm32")]
    {
        "xdr-rasp-wasm".to_string()
    }
}

pub(crate) fn now_unix_secs() -> i64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }
    #[cfg(target_arch = "wasm32")]
    {
        INJECTED_NOW_MS.load(Ordering::Acquire) / 1_000
    }
}

pub(crate) fn now_unix_ms() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }
    #[cfg(target_arch = "wasm32")]
    {
        u64::try_from(INJECTED_NOW_MS.load(Ordering::Acquire)).unwrap_or(0)
    }
}

fn now_unix_ns() -> i64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }
    #[cfg(target_arch = "wasm32")]
    {
        INJECTED_NOW_MS
            .load(Ordering::Acquire)
            .saturating_mul(1_000_000)
    }
}

fn sink_kind_label(kind: SinkKind) -> &'static str {
    match kind {
        SinkKind::Sql => "sql",
        SinkKind::CommandExec => "command_exec",
        SinkKind::FileAccess => "file_access",
        SinkKind::SsrfConnect => "ssrf_connect",
        SinkKind::JvmClassLoad => "jvm_class_load",
        SinkKind::PythonPickle => "python_pickle",
        SinkKind::DeserTarget => "deserialization",
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use xdr_appsec_engine::{SinkPayload, SqlDialect, encode_eval_frame};

    #[test]
    fn dedup_ring_suppresses_within_60s_and_reports_suppressed_count_after_window() {
        let rt = RaspRuntime::from_json_str(r#"{"runtime_kind":"python"}"#).unwrap();

        let req_a = RequestContext {
            request_id: "req-1".into(),
            trace_id: "0123456789abcdef0123456789abcdef".into(),
            span_id: "0123456789abcdef".into(),
            client_ip: "203.0.113.10".into(),
            method: "GET".into(),
            path: "/api/orders".into(),
            route: "/api/orders".into(),
            param_values: vec!["1' OR '1'='1".into()],
            ..Default::default()
        };
        let sink = SinkPayload::Sql {
            dialect: SqlDialect::MySql,
            query: "SELECT * FROM orders WHERE id = '1' OR '1'='1'".into(),
            parameterized: false,
        };
        let frame_a = encode_eval_frame(Some(&req_a), &sink);

        // First hit emits immediately with suppressed_count = 0.
        let v1 = VerdictWire::from_bytes(&rt.eval_tlv(&frame_a)).unwrap();
        assert_eq!(v1.action, VerdictAction::BlockRequest);

        // Next 5 hits within 60s are still blocked, but telemetry is deduplicated.
        for _ in 0..5 {
            let v = VerdictWire::from_bytes(&rt.eval_tlv(&frame_a)).unwrap();
            assert_eq!(v.action, VerdictAction::BlockRequest);
        }

        // Different route emits immediately in parallel.
        let mut req_b = req_a.clone();
        req_b.route = "/api/users".into();
        let frame_b = encode_eval_frame(Some(&req_b), &sink);
        let vb = VerdictWire::from_bytes(&rt.eval_tlv(&frame_b)).unwrap();
        assert_eq!(vb.action, VerdictAction::BlockRequest);

        let first_drain = rt.pop_events_jsonl(100);
        let first_lines: Vec<&str> = first_drain.lines().collect();
        assert_eq!(
            first_lines.len(),
            2,
            "expected 1 event per distinct route, got: {first_drain}"
        );
        let ev0: serde_json::Value = serde_json::from_str(first_lines[0]).unwrap();
        assert_eq!(ev0["xdr"]["attributes"]["suppressed_count"], "0");
        assert_eq!(ev0["xdr"]["attributes"]["http_route"], "/api/orders");

        // Rewind dedup clock past 60 seconds; next hit on route A must emit with suppressed_count = 5.
        rt.rewind_dedup_window_for_test(Duration::from_secs(61));
        let v_after = VerdictWire::from_bytes(&rt.eval_tlv(&frame_a)).unwrap();
        assert_eq!(v_after.action, VerdictAction::BlockRequest);

        let second_drain = rt.pop_events_jsonl(100);
        let second_lines: Vec<&str> = second_drain.lines().collect();
        assert_eq!(second_lines.len(), 1);
        let ev_after: serde_json::Value = serde_json::from_str(second_lines[0]).unwrap();
        assert_eq!(ev_after["xdr"]["attributes"]["suppressed_count"], "5");
        assert_eq!(ev_after["xdr"]["attributes"]["http_route"], "/api/orders");
    }

    #[test]
    fn dedup_ring_caps_distinct_keys_at_max_dedup_keys() {
        let mut ring = DedupRing::default();
        for i in 0..(MAX_DEDUP_KEYS + 256) {
            let decision = ring.record("rule.sqli", &format!("/route/{i}"), "sqli");
            assert_eq!(
                decision,
                DedupDecision::Emit {
                    suppressed_prior: 0
                }
            );
        }
        assert_eq!(ring.entries.len(), MAX_DEDUP_KEYS);
        assert_eq!(ring.order.len(), MAX_DEDUP_KEYS);
    }

    #[test]
    fn rev_h13_wasm_dedup_ring_uses_injected_ms_60s_window_and_falls_back_when_zero() {
        let mut ring = WallClockDedupRing::default();

        // 1. With injected wall-clock timestamps (> 0), dedup enforces a real 60_000 ms window.
        let t0: u64 = 1_700_000_000_000;
        assert_eq!(
            ring.record_at_ms("sql.token_escape", "/api/orders", "sql_injection", t0),
            DedupDecision::Emit {
                suppressed_prior: 0
            }
        );
        assert_eq!(
            ring.record_at_ms(
                "sql.token_escape",
                "/api/orders",
                "sql_injection",
                t0 + 10_000
            ),
            DedupDecision::Suppress
        );
        assert_eq!(
            ring.record_at_ms(
                "sql.token_escape",
                "/api/orders",
                "sql_injection",
                t0 + 59_999
            ),
            DedupDecision::Suppress
        );
        // At exactly +60_000 ms, window expires and emits prior suppressed count (= 2).
        assert_eq!(
            ring.record_at_ms(
                "sql.token_escape",
                "/api/orders",
                "sql_injection",
                t0 + 60_000
            ),
            DedupDecision::Emit {
                suppressed_prior: 2
            }
        );
        // Subsequent hit within new window suppresses again.
        assert_eq!(
            ring.record_at_ms(
                "sql.token_escape",
                "/api/orders",
                "sql_injection",
                t0 + 61_000
            ),
            DedupDecision::Suppress
        );

        // 2. When now_ms == 0, falls back to monotonic tick counter, and seamlessly transitions
        //    once host injects a non-zero wall-clock timestamp via `set_injected_now_ms`.
        let mut fallback_ring = WallClockDedupRing::default();
        assert_eq!(
            fallback_ring.record_at_ms("rule.a", "/r", "cat", 0),
            DedupDecision::Emit {
                suppressed_prior: 0
            }
        );
        assert_eq!(
            fallback_ring.record_at_ms("rule.a", "/r", "cat", 0),
            DedupDecision::Suppress
        );
        set_injected_now_ms(1_750_000_000_000);
        let injected = u64::try_from(injected_now_ms()).unwrap_or(0);
        assert_eq!(injected, 1_750_000_000_000);
        assert_eq!(
            fallback_ring.record_at_ms("rule.a", "/r", "cat", injected),
            DedupDecision::Emit {
                suppressed_prior: 1
            }
        );
        assert_eq!(
            fallback_ring.record_at_ms("rule.a", "/r", "cat", injected + 30_000),
            DedupDecision::Suppress
        );
        assert_eq!(
            fallback_ring.record_at_ms("rule.a", "/r", "cat", injected + 60_000),
            DedupDecision::Emit {
                suppressed_prior: 1
            }
        );
        set_injected_now_ms(0);
    }

    #[test]
    fn rev_h03_m02_resource_meta_probe_layer_and_health_json_trust_clock_fields() {
        use ed25519_dalek::SigningKey;

        let root_pk = SigningKey::from_bytes(&[7u8; 32])
            .verifying_key()
            .to_bytes();
        let cmd_pk = SigningKey::from_bytes(&[9u8; 32])
            .verifying_key()
            .to_bytes();
        let trust = TrustState {
            root: Some(RootTrust {
                version: 3,
                threshold: 1,
                root_pubkeys: vec![root_pk],
            }),
            command_signer: Some(RoleKey {
                pubkey: cmd_pk,
                key_epoch: 5,
                min_valid_key_epoch: 2,
            }),
            policy_signer: None,
            release_signer: None,
        };
        let rt = RaspRuntime::new(RaspConfig {
            agent_id: "rasp-meta-1".into(),
            service_name: "checkout-api".into(),
            runtime_kind: "jvm".into(),
            trust_state_json: serde_json::to_string(&trust).unwrap(),
            ..Default::default()
        })
        .unwrap();

        let meta = rt.resource_meta();
        assert_eq!(meta.probe_layer, "application");

        let health: serde_json::Value = serde_json::from_str(&rt.health_json()).unwrap();
        assert_eq!(health["probeLayer"], "application");
        assert!(health["reportedUnixMs"].as_u64().unwrap_or(0) > 1_600_000_000_000);
        assert_eq!(health["signerKeyEpoch"], 5);
        assert_eq!(health["rootTrustVersion"], 3);
    }

    #[test]
    fn rev_m08_trust_state_persist_failure_rolls_back_in_memory_and_boot_refuses_symlinks() {
        use ed25519_dalek::SigningKey;
        use xdr_proto::{
            DsseDoc, PolicyBundlePayload, TrustRole, TrustRotationMode, TrustRotationPayload,
            trust::{seal_policy_bundle, seal_trust_rotation},
        };

        let seq = std::process::id();
        let base = std::env::temp_dir().join(format!("xdr-runtime-rev-m08-{seq}"));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let root_sk = SigningKey::from_bytes(&[21u8; 32]);
        let cmd1_sk = SigningKey::from_bytes(&[22u8; 32]);
        let cmd2_sk = SigningKey::from_bytes(&[23u8; 32]);
        let trust = TrustState {
            root: Some(RootTrust {
                version: 1,
                threshold: 1,
                root_pubkeys: vec![root_sk.verifying_key().to_bytes()],
            }),
            command_signer: Some(RoleKey {
                pubkey: cmd1_sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            policy_signer: None,
            release_signer: None,
        };

        // 1. Persisting rotation fails when state_dir is replaced by a regular file ->
        //    in-memory trust_state MUST remain unchanged (epoch 1, cmd1_sk)!
        let rot_dir = base.join("rot-state");
        fs::create_dir_all(&rot_dir).unwrap();
        let rt = RaspRuntime::new(RaspConfig {
            agent_id: "rasp-m08-rot".into(),
            state_dir: rot_dir.to_string_lossy().to_string(),
            trust_state_json: serde_json::to_string(&trust).unwrap(),
            ..Default::default()
        })
        .unwrap();

        // Replace state_dir with a regular file so `persist_trust_state` fails deterministically
        // regardless of process UID (works even under root in containers).
        fs::remove_dir_all(&rot_dir).unwrap();
        fs::write(&rot_dir, b"not-a-directory").unwrap();

        let now = now_unix_secs();
        let rot_payload = TrustRotationPayload {
            mode: TrustRotationMode::OnlineRotate,
            scope: "fleet".into(),
            issued_unix: now - 5,
            expires_unix: now + 300,
            role: Some(TrustRole::Command),
            prev_pubkey: Some(cmd1_sk.verifying_key().to_bytes()),
            next_pubkey: Some(cmd2_sk.verifying_key().to_bytes()),
            next_key_epoch: Some(2),
            next_min_valid_key_epoch: Some(2),
            next_root_version: None,
            next_root: None,
            command_signer: None,
            policy_signer: None,
            release_signer: None,
            clear_policy_signer: false,
            clear_release_signer: false,
        };
        let rot_env = seal_trust_rotation(&rot_payload, &[&cmd1_sk, &cmd2_sk]).unwrap();
        assert!(rt.apply_trust_rotation_envelope_at(&rot_env, now).is_err());
        let after = rt.trust_state_snapshot().unwrap();
        assert_eq!(after.command_key_epoch(), 1);
        assert_eq!(
            after.command_signer.unwrap().pubkey,
            cmd1_sk.verifying_key().to_bytes()
        );

        // 2. Bootstrap `trust_override_json` in `apply_policy_dsse` also rolls back on persist failure.
        let boot_dir = base.join("boot-override");
        fs::create_dir_all(&boot_dir).unwrap();
        let rt_boot = RaspRuntime::new(RaspConfig {
            agent_id: "rasp-m08-boot".into(),
            state_dir: boot_dir.to_string_lossy().to_string(),
            ..Default::default()
        })
        .unwrap();
        fs::remove_dir_all(&boot_dir).unwrap();
        fs::write(&boot_dir, b"not-a-directory").unwrap();

        let pol = AppSecPolicy::default_compatible();
        let bundle = PolicyBundlePayload {
            scope: "fleet".into(),
            policy_kind: POLICY_KIND_APP.into(),
            policy_version: 2,
            key_epoch: 1,
            raw_policy: serde_json::to_string(&pol).unwrap(),
        };
        let pol_doc = DsseDoc::from_pb(&seal_policy_bundle(&bundle, &cmd1_sk).unwrap())
            .to_json_string()
            .unwrap();
        assert!(
            rt_boot
                .apply_policy_dsse(&pol_doc, Some(&serde_json::to_string(&trust).unwrap()))
                .is_err()
        );
        assert!(rt_boot.trust_state_snapshot().is_none());
        assert_eq!(rt_boot.applied_app_policy_version(), 0);

        // 3. On Unix, boot-time reads refuse symlinks for both trust-state.json and app-policy.dsse.json.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let real_trust = base.join("real-trust.json");
            fs::write(&real_trust, serde_json::to_string(&trust).unwrap()).unwrap();
            let sym_trust_dir = base.join("sym-trust");
            fs::create_dir_all(&sym_trust_dir).unwrap();
            symlink(&real_trust, sym_trust_dir.join("trust-state.json")).unwrap();
            let err = RaspRuntime::new(RaspConfig {
                agent_id: "rasp-sym-trust".into(),
                state_dir: sym_trust_dir.to_string_lossy().to_string(),
                ..Default::default()
            })
            .err()
            .expect("symlink trust-state.json must be rejected at boot");
            assert!(err.contains("符号链接"), "{err}");

            let real_pol = base.join("real-policy.dsse.json");
            fs::write(&real_pol, &pol_doc).unwrap();
            let sym_pol_dir = base.join("sym-pol");
            fs::create_dir_all(&sym_pol_dir).unwrap();
            symlink(&real_pol, sym_pol_dir.join("app-policy.dsse.json")).unwrap();
            let rt_sym_pol = RaspRuntime::new(RaspConfig {
                agent_id: "rasp-sym-pol".into(),
                state_dir: sym_pol_dir.to_string_lossy().to_string(),
                trust_state_json: serde_json::to_string(&trust).unwrap(),
                ..Default::default()
            })
            .unwrap();
            assert!(rt_sym_pol.is_policy_tampered());
            assert_eq!(rt_sym_pol.applied_app_policy_version(), 0);
            let evs = rt_sym_pol.pop_events_jsonl(10);
            assert!(evs.contains("policy.dsse_integrity_failed"), "{evs}");
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn labels_sanitization_k8s_mapping_gateway_events_degraded_health_and_accessors() {
        let mut labels = BTreeMap::new();
        labels.insert("namespace".into(), "  prod-ns\x07\n ".into());
        labels.insert("pod_name".into(), "gw-pod-01".into());
        labels.insert("pod_uid".into(), "uid-abc-123".into());
        labels.insert("workload".into(), "checkout-gw".into());
        labels.insert("team".into(), "secops".into());
        // Reserved resource key must NOT shadow core identity in ResourceMeta.extra_attributes
        labels.insert("xdr.agent.id".into(), "spoofed-agent".into());
        labels.insert("host.name".into(), "spoofed-host".into());
        // Blank/control-only key is dropped
        labels.insert("  \x00\n ".into(), "ignored".into());

        let rt = RaspRuntime::new(RaspConfig {
            agent_id: "gw-unit-1".into(),
            service_name: "xdr-gateway-guard".into(),
            runtime_kind: "gateway".into(),
            hostname: "  edge-node-01\x07\r\n ".into(),
            labels,
            ..Default::default()
        })
        .unwrap();

        // 1. Consistent sanitized hostname & labels
        let meta = rt.resource_meta();
        assert_eq!(meta.hostname, "edge-node-01");
        assert_eq!(
            rt.config().labels.get("namespace").map(String::as_str),
            Some("prod-ns")
        );
        assert!(!rt.config().labels.contains_key(""));

        let otlp_req = xdr_proto::events_to_otlp_request(&meta, &[]);
        let res_attrs = &otlp_req.resource_logs[0]
            .resource
            .as_ref()
            .unwrap()
            .attributes;
        let find_res = |key: &str| -> Option<&str> {
            res_attrs.iter().find(|kv| kv.key == key).and_then(|kv| {
                match kv.value.as_ref()?.value.as_ref()? {
                    xdr_proto::pb::otel::common::v1::any_value::Value::StringValue(s) => {
                        Some(s.as_str())
                    }
                    _ => None,
                }
            })
        };
        assert_eq!(find_res("xdr.agent.id"), Some("gw-unit-1"));
        assert_eq!(find_res("host.name"), Some("edge-node-01"));
        assert_eq!(find_res("k8s.namespace.name"), Some("prod-ns"));
        assert_eq!(find_res("k8s.pod.name"), Some("gw-pod-01"));
        assert_eq!(find_res("k8s.pod.uid"), Some("uid-abc-123"));
        assert_eq!(find_res("workload_name"), Some("checkout-gw"));
        assert_eq!(find_res("team"), Some("secops"));

        // Explicit canonical key overrides short alias when both are present
        let mut both_labels = BTreeMap::new();
        both_labels.insert("k8s.namespace.name".into(), "canonical-ns".into());
        both_labels.insert("namespace".into(), "alias-ns".into());
        let rt_both = RaspRuntime::new(RaspConfig {
            labels: both_labels,
            ..Default::default()
        })
        .unwrap();
        assert!(
            rt_both
                .resource_meta()
                .extra_attributes
                .contains(&("k8s.namespace.name".into(), "canonical-ns".into()))
        );
        assert!(
            !rt_both
                .resource_meta()
                .extra_attributes
                .iter()
                .any(|(k, _)| k == "namespace")
        );

        // 2. Public engine/policy/mode/isolation accessors
        assert!(!rt.is_workload_isolated());
        assert_eq!(rt.protection_mode(), AppProtectionMode::Compatible);
        assert_eq!(rt.policy_snapshot().mode, AppProtectionMode::Compatible);
        assert_eq!(
            rt.engine_snapshot().policy().mode,
            AppProtectionMode::Compatible
        );

        // 3. Degraded health reason API aligns with master/server fleet.rs
        let h_init: serde_json::Value = serde_json::from_str(&rt.health_json()).unwrap();
        assert_eq!(h_init["healthState"], "active");
        assert!(h_init.get("degradeReason").is_none());

        rt.set_degraded_reason("  L0_untrusted_proxy: missing XDR_TRUSTED_PROXIES\x07\n ");
        assert_eq!(
            rt.degraded_reason().as_deref(),
            Some("L0_untrusted_proxy: missing XDR_TRUSTED_PROXIES")
        );
        let h_deg: serde_json::Value = serde_json::from_str(&rt.health_json()).unwrap();
        assert_eq!(h_deg["healthState"], "degraded");
        assert_eq!(
            h_deg["degradeReason"],
            "L0_untrusted_proxy: missing XDR_TRUSTED_PROXIES"
        );

        rt.clear_degraded_reason();
        assert_eq!(rt.degraded_reason(), None);
        let h_ok: serde_json::Value = serde_json::from_str(&rt.health_json()).unwrap();
        assert_eq!(h_ok["healthState"], "active");
        assert!(h_ok.get("degradeReason").is_none());

        // 4. record_gateway_event shares 60s DedupRing & emits OTLP attributes cleanly
        let gw_ev = GatewaySecurityEvent {
            class_uid: OCSF_CLASS_ENTRY_PATCH,
            severity_id: 4,
            activity_name: "uri_path_traversal".into(),
            rule_id: "gateway.uri.traversal".into(),
            action: "block_request".into(),
            message: "blocked path traversal /../etc/passwd".into(),
            dedup_key: "/etc/passwd".into(),
            extra_attrs: vec![
                ("xdr.ext.ip_trust".into(), "untrusted_claim".into()),
                ("xdr.ext.untrusted_xff_claim".into(), "203.0.113.9".into()),
                ("client.ip".into(), "10.0.0.5".into()),
                ("http.method".into(), "GET".into()),
                ("http.route".into(), "/etc/passwd".into()),
                ("gateway.mode".into(), "http".into()),
            ],
        };
        rt.record_gateway_event(gw_ev.clone());
        rt.record_gateway_event(gw_ev.clone());
        rt.record_gateway_event(gw_ev.clone());

        let first_batch = rt.drain_events(10);
        assert_eq!(first_batch.len(), 1, "burst should dedup within 60s window");
        let otlp_ev = xdr_proto::events_to_otlp_request(&meta, &first_batch);
        let rec_attrs = &otlp_ev.resource_logs[0].scope_logs[0].log_records[0].attributes;
        let find_rec = |key: &str| -> Option<&str> {
            rec_attrs.iter().find(|kv| kv.key == key).and_then(|kv| {
                match kv.value.as_ref()?.value.as_ref()? {
                    xdr_proto::pb::otel::common::v1::any_value::Value::StringValue(s) => {
                        Some(s.as_str())
                    }
                    _ => None,
                }
            })
        };
        assert_eq!(find_rec("xdr.ext.ip_trust"), Some("untrusted_claim"));
        assert_eq!(find_rec("xdr.ext.untrusted_xff_claim"), Some("203.0.113.9"));
        assert_eq!(find_rec("client.ip"), Some("10.0.0.5"));
        assert_eq!(find_rec("http.method"), Some("GET"));
        assert_eq!(find_rec("http.route"), Some("/etc/passwd"));
        assert_eq!(find_rec("gateway.mode"), Some("http"));
        assert_eq!(find_rec("suppressed_count"), Some("0"));

        // Rewind dedup clock past 60s -> next event emits with suppressed_count = 2
        rt.rewind_dedup_window_for_test(Duration::from_secs(61));
        rt.record_gateway_event(gw_ev);
        let second_batch = rt.drain_events(10);
        assert_eq!(second_batch.len(), 1);
        assert_eq!(
            second_batch[0]
                .attributes
                .get("suppressed_count")
                .map(String::as_str),
            Some("2")
        );
    }

    #[test]
    fn session_json_persists_valid_uuid_reloads_on_restart_and_refuses_symlinks() {
        let base =
            std::env::temp_dir().join(format!("xdr-runtime-session-{}", uuid::Uuid::new_v4()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let state_dir = base.join("state");
        let rt1 = RaspRuntime::new(RaspConfig {
            state_dir: state_dir.to_string_lossy().to_string(),
            ..Default::default()
        })
        .unwrap();

        // Non-UUID or whitespace-padded agent_id MUST NOT overwrite/create session.json OR corrupt in-memory agent_id
        let before_id = rt1.agent_id();
        let padded_uuid = format!(" {} ", uuid::Uuid::new_v4());
        rt1.set_agent_id("not-a-uuid");
        rt1.set_agent_id(&padded_uuid);
        assert!(!state_dir.join("session.json").exists());
        assert_eq!(rt1.agent_id(), before_id);

        // Remote control mode + state_dir + explicit non-UUID or whitespace-padded cfg.agent_id fails closed at boot
        for bad_cfg_id in ["gw-non-uuid", padded_uuid.as_str()] {
            let remote_bad = RaspRuntime::new(RaspConfig {
                agent_id: bad_cfg_id.into(),
                state_dir: state_dir.to_string_lossy().to_string(),
                control_mode: "https-json".into(),
                control_endpoint: "http://127.0.0.1:1".into(),
                ..Default::default()
            });
            assert!(
                remote_bad.is_err(),
                "remote control mode with state_dir must reject cfg.agent_id={bad_cfg_id:?}"
            );
        }

        // Active static transport + state_dir + empty cfg.agent_id mints & persists stable UUID v4
        #[cfg(feature = "transport")]
        {
            let static_dir = base.join("static-state");
            let static_jsonl = base.join("static-events.jsonl");
            let static_rt1 = RaspRuntime::new(RaspConfig {
                state_dir: static_dir.to_string_lossy().to_string(),
                control_mode: "static".into(),
                data_sink: "jsonl".into(),
                jsonl_path: static_jsonl.to_string_lossy().to_string(),
                ..Default::default()
            })
            .unwrap();
            let static_id = static_rt1.agent_id();
            assert!(
                xdr_proto::is_canonical_non_nil_uuid(&static_id),
                "active static mode with state_dir must mint canonical UUID, got {static_id:?}"
            );
            assert!(static_dir.join("session.json").exists());
            static_rt1.shutdown();

            let static_rt2 = RaspRuntime::new(RaspConfig {
                state_dir: static_dir.to_string_lossy().to_string(),
                control_mode: "static".into(),
                data_sink: "jsonl".into(),
                jsonl_path: static_jsonl.to_string_lossy().to_string(),
                ..Default::default()
            })
            .unwrap();
            assert_eq!(static_rt2.agent_id(), static_id);
            static_rt2.shutdown();
        }
        #[cfg(not(feature = "transport"))]
        {
            let static_dir = base.join("static-no-transport");
            let static_rt = RaspRuntime::new(RaspConfig {
                state_dir: static_dir.to_string_lossy().to_string(),
                control_mode: "static".into(),
                ..Default::default()
            })
            .unwrap();
            assert!(!static_dir.join("session.json").exists());
            static_rt.shutdown();
        }

        // Canonical UUID IS persisted atomically to session.json
        let enrolled_uuid = uuid::Uuid::new_v4().to_string();
        rt1.set_agent_id(&enrolled_uuid);
        assert!(state_dir.join("session.json").exists());
        rt1.shutdown();

        // Restart with empty cfg.agent_id reloads the persisted UUID!
        let rt2 = RaspRuntime::new(RaspConfig {
            state_dir: state_dir.to_string_lossy().to_string(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(rt2.agent_id(), enrolled_uuid);
        rt2.shutdown();

        // Corrupt/non-UUID session.json is quarantined on boot and falls back cleanly
        fs::write(state_dir.join("session.json"), r#"{"agent_id":"invalid"}"#).unwrap();
        let rt3 = RaspRuntime::new(RaspConfig {
            state_dir: state_dir.to_string_lossy().to_string(),
            ..Default::default()
        })
        .unwrap();
        assert_ne!(rt3.agent_id(), "invalid");
        assert!(
            !state_dir.join("session.json").exists(),
            "invalid session.json must be quarantined away from session.json"
        );
        let quarantined = fs::read_dir(&state_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("session.json.corrupt.")
            });
        assert!(
            quarantined,
            "invalid session.json must be renamed to session.json.corrupt.*"
        );
        rt3.shutdown();

        // Persist-before-mutate invariant: if state_dir becomes unwritable (replaced with regular file),
        // try_set_agent_id MUST fail and leave in-memory agent_id unchanged!
        let fail_dir = base.join("persist-fail-state");
        fs::create_dir_all(&fail_dir).unwrap();
        let rt_fail = RaspRuntime::new(RaspConfig {
            state_dir: fail_dir.to_string_lossy().to_string(),
            ..Default::default()
        })
        .unwrap();
        let orig_fail_id = rt_fail.agent_id();
        fs::remove_dir_all(&fail_dir).unwrap();
        fs::write(&fail_dir, b"not-a-directory").unwrap();
        let next_uuid = uuid::Uuid::new_v4().to_string();
        assert!(rt_fail.try_set_agent_id(&next_uuid).is_err());
        assert_eq!(
            rt_fail.agent_id(),
            orig_fail_id,
            "in-memory agent_id MUST NOT mutate when session.json persistence fails"
        );
        rt_fail.shutdown();

        // Symlink session.json is rejected fail-closed
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let sym_dir = base.join("sym-state");
            fs::create_dir_all(&sym_dir).unwrap();
            let real_file = base.join("real-session.json");
            fs::write(&real_file, format!(r#"{{"agent_id":"{enrolled_uuid}"}}"#)).unwrap();
            symlink(&real_file, sym_dir.join("session.json")).unwrap();
            let err = RaspRuntime::new(RaspConfig {
                state_dir: sym_dir.to_string_lossy().to_string(),
                ..Default::default()
            })
            .err()
            .expect("symlink session.json must fail closed");
            assert!(err.contains("符号链接"), "{err}");
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rasp_maybe_enqueue_event_emits_top_level_blocked_sink_category_and_otel_semconv_attrs() {
        // 1. Blocked SQLi in Compatible mode strips query/fragment from `url.path` and emits OTel keys alongside legacy keys.
        let rt_block = RaspRuntime::from_json_str(r#"{"runtime_kind":"python"}"#).unwrap();
        let req = RequestContext {
            request_id: "req-otel-1".into(),
            trace_id: "0123456789abcdef0123456789abcdef".into(),
            span_id: "0123456789abcdef".into(),
            client_ip: " 203.0.113.42 ".into(),
            method: "POST".into(),
            path: "/api/orders?token=secret#frag".into(),
            route: "/api/orders".into(),
            param_values: vec!["1' OR '1'='1".into()],
            ..Default::default()
        };
        let sink = SinkPayload::Sql {
            dialect: SqlDialect::MySql,
            query: "SELECT * FROM orders WHERE id = '1' OR '1'='1'".into(),
            parameterized: false,
        };
        let verdict =
            VerdictWire::from_bytes(&rt_block.eval_tlv(&encode_eval_frame(Some(&req), &sink)))
                .unwrap();
        assert_eq!(verdict.action, VerdictAction::BlockRequest);

        let batch = rt_block.drain_events(8);
        assert_eq!(batch.len(), 1);
        let ev = &batch[0];
        let raw: serde_json::Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(raw["blocked"], true);
        assert_eq!(raw["status"], "blocked");
        assert_eq!(raw["xdr_rasp"]["sink_category"], "sql");
        assert_eq!(
            ev.attributes.get("sink_category").map(String::as_str),
            Some("sql")
        );
        assert_eq!(
            ev.attributes.get("http.request.method").map(String::as_str),
            Some("POST")
        );
        assert_eq!(
            ev.attributes.get("url.path").map(String::as_str),
            Some("/api/orders")
        );
        assert_eq!(
            ev.attributes.get("client.address").map(String::as_str),
            Some("203.0.113.42")
        );
        // Legacy keys retained for backward compatibility.
        assert_eq!(
            ev.attributes.get("http_method").map(String::as_str),
            Some("POST")
        );
        assert_eq!(
            ev.attributes.get("http_route").map(String::as_str),
            Some("/api/orders")
        );
        assert_eq!(
            ev.attributes.get("client_ip").map(String::as_str),
            Some(" 203.0.113.42 ")
        );

        // 2. Audited SQLi in ObserveOnly mode emits `blocked: false`, falls back to `route` when `path` is query-only,
        //    and suppresses sentinel methods (`MYSQL` / `FASTCGI`) from `http.request.method`.
        let mut observe_pol = AppSecPolicy::default_compatible();
        observe_pol.mode = AppProtectionMode::ObserveOnly;
        let rt_obs = RaspRuntime::new(RaspConfig {
            runtime_kind: "go".into(),
            allow_unsigned_local_policy: true,
            initial_policy_json: serde_json::to_string(&observe_pol).unwrap(),
            ..Default::default()
        })
        .unwrap();
        let req_obs = RequestContext {
            request_id: "req-otel-2".into(),
            client_ip: "198.51.100.7".into(),
            method: "MYSQL".into(),
            path: "?token=secret#frag".into(),
            route: "/db/query?ignored=1#top".into(),
            param_values: vec!["1' OR '1'='1".into()],
            ..Default::default()
        };
        let verdict_obs =
            VerdictWire::from_bytes(&rt_obs.eval_tlv(&encode_eval_frame(Some(&req_obs), &sink)))
                .unwrap();
        assert_eq!(verdict_obs.action, VerdictAction::AuditWouldBlock);

        let obs_batch = rt_obs.drain_events(8);
        assert_eq!(obs_batch.len(), 1);
        let obs_ev = &obs_batch[0];
        let obs_raw: serde_json::Value = serde_json::from_str(&obs_ev.raw_json).unwrap();
        assert_eq!(obs_raw["blocked"], false);
        assert_eq!(obs_raw["status"], "audited");
        assert_eq!(
            obs_ev.attributes.get("sink_category").map(String::as_str),
            Some("sql")
        );
        assert_eq!(
            obs_ev.attributes.get("url.path").map(String::as_str),
            Some("/db/query")
        );
        assert_eq!(
            obs_ev.attributes.get("client.address").map(String::as_str),
            Some("198.51.100.7")
        );
        assert!(!obs_ev.attributes.contains_key("http.request.method"));

        // 3. Policy integrity tamper event emits top-level `blocked: false` and `status: "audited"`.
        rt_block.push_integrity_tamper_event("static_app_policy", "signature mismatch");
        let tamper_batch = rt_block.drain_events(8);
        assert_eq!(tamper_batch.len(), 1);
        let tamper_raw: serde_json::Value =
            serde_json::from_str(&tamper_batch[0].raw_json).unwrap();
        assert_eq!(tamper_raw["blocked"], false);
        assert_eq!(tamper_raw["status"], "audited");
    }

    #[test]
    fn record_gateway_event_aligns_blocked_sink_category_fallbacks_and_otel_backfill() {
        let rt = RaspRuntime::new(RaspConfig {
            agent_id: "gw-schema-test".into(),
            service_name: "xdr-gateway-guard".into(),
            runtime_kind: "gateway-http".into(),
            ..Default::default()
        })
        .unwrap();

        // 1. `"deny"` maps to `blocked: true`; explicit `sink_category` is preserved;
        //    reversed `[("http.route", "/a"), ("http.path", "/a/1?secret=1#x")]` resolves `url.path = "/a/1"`;
        //    explicit empty `("url.path", " ")` falls back cleanly; `extra_json` mirrors `attributes`.
        rt.record_gateway_event(GatewaySecurityEvent {
            class_uid: OCSF_CLASS_ENTRY_PATCH,
            severity_id: 4,
            activity_name: "gateway_http".into(),
            rule_id: "gateway.uri.traversal".into(),
            action: "deny".into(),
            message: "blocked traversal".into(),
            dedup_key: "case-1".into(),
            extra_attrs: vec![
                ("sink_category".into(), "uri_path".into()),
                ("url.path".into(), "   ".into()),
                ("http.route".into(), "/a".into()),
                ("http.path".into(), "/a/1?secret=1#x".into()),
                ("http.method".into(), "GET".into()),
                ("client.address".into(), " ".into()),
                ("client_ip".into(), "198.51.100.20".into()),
            ],
        });

        // 2. Empty `("sink_category", "")` fallbacks:
        //    - 6002 -> "sql"
        //    - 6003 -> "virtual_patch"
        //    - 6001 -> "protocol_guard"
        //    - action == "circuit_isolated" -> "workload_isolation" (takes precedence over class_uid)
        rt.record_gateway_event(GatewaySecurityEvent {
            class_uid: OCSF_CLASS_RASP_DETECTION,
            severity_id: 4,
            activity_name: "gateway_mysql".into(),
            rule_id: "sqli.union".into(),
            action: "block_request".into(),
            message: "sqli".into(),
            dedup_key: "case-2-sql".into(),
            extra_attrs: vec![
                ("sink_category".into(), "".into()),
                ("http.method".into(), "MYSQL".into()),
                ("http.route".into(), "/mysql/query".into()),
                ("client_ip".into(), "10.0.0.12".into()),
            ],
        });
        rt.record_gateway_event(GatewaySecurityEvent {
            class_uid: OCSF_CLASS_ENTRY_PATCH,
            severity_id: 3,
            activity_name: "gateway_http".into(),
            rule_id: "vp.audit".into(),
            action: "would_block".into(),
            message: "audit vpatch".into(),
            dedup_key: "case-3-vpatch".into(),
            extra_attrs: vec![
                ("sink_category".into(), " \x07 ".into()),
                ("url.path".into(), "/v1/items?secret=tok#frag".into()),
                ("http_method".into(), "POST".into()),
                ("client.ip".into(), "10.0.0.13".into()),
            ],
        });
        rt.record_gateway_event(GatewaySecurityEvent {
            class_uid: 6001,
            severity_id: 3,
            activity_name: "gateway_fastcgi".into(),
            rule_id: "gateway.fastcgi.malformed_params".into(),
            action: "block_request".into(),
            message: "malformed".into(),
            dedup_key: "case-4-proto".into(),
            extra_attrs: vec![
                ("http.method".into(), "FASTCGI".into()),
                ("http.request.method".into(), "FASTCGI".into()),
                ("url.path".into(), "?secret=1#x".into()),
                ("http_route".into(), "/".into()),
                ("client_ip".into(), "10.0.0.14".into()),
            ],
        });
        rt.record_gateway_event(GatewaySecurityEvent {
            class_uid: OCSF_CLASS_RASP_DETECTION,
            severity_id: 4,
            activity_name: "gateway_mysql".into(),
            rule_id: "workload.circuit_isolated".into(),
            action: "circuit_isolated".into(),
            message: "isolated".into(),
            dedup_key: "case-5-iso".into(),
            extra_attrs: vec![
                ("sink_category".into(), "".into()),
                ("http.route".into(), "/mysql/query".into()),
                ("client_ip".into(), "10.0.0.15".into()),
            ],
        });
        rt.record_gateway_event(GatewaySecurityEvent {
            class_uid: OCSF_CLASS_RASP_DETECTION,
            severity_id: 3,
            activity_name: "gateway_mysql".into(),
            rule_id: "sqli.observe_minimal".into(),
            action: "would_block".into(),
            message: "audited mysql event without path/method".into(),
            dedup_key: "case-6-minimal-mysql".into(),
            extra_attrs: vec![
                ("client.ip".into(), "10.0.0.16".into()),
                ("db.system".into(), "mysql".into()),
            ],
        });

        let events = rt.drain_events(16);
        assert_eq!(events.len(), 6);

        // Check Case 1: deny + explicit uri_path + reversed http.route/http.path + empty url.path fallback
        let ev1 = &events[0];
        let raw1: serde_json::Value = serde_json::from_str(&ev1.raw_json).unwrap();
        assert_eq!(raw1["blocked"], true);
        assert_eq!(raw1["status"], "blocked");
        assert_eq!(raw1["xdr_gateway"]["sink_category"], "uri_path");
        assert_eq!(
            ev1.attributes.get("sink_category").map(String::as_str),
            Some("uri_path")
        );
        assert_eq!(
            ev1.attributes.get("url.path").map(String::as_str),
            Some("/a/1")
        );
        assert_eq!(
            ev1.attributes
                .get("http.request.method")
                .map(String::as_str),
            Some("GET")
        );
        assert_eq!(
            ev1.attributes.get("client.address").map(String::as_str),
            Some("198.51.100.20")
        );
        assert_eq!(
            raw1["xdr_gateway"]["attributes"]["sink_category"],
            "uri_path"
        );
        assert_eq!(raw1["xdr_gateway"]["attributes"]["url.path"], "/a/1");
        assert_eq!(
            raw1["xdr_gateway"]["attributes"]["http.request.method"],
            "GET"
        );
        assert_eq!(
            raw1["xdr_gateway"]["attributes"]["client.address"],
            "198.51.100.20"
        );

        // Check Case 2: 6002 fallback -> "sql", MYSQL sentinel excluded from http.request.method
        let ev2 = &events[1];
        let raw2: serde_json::Value = serde_json::from_str(&ev2.raw_json).unwrap();
        assert_eq!(raw2["blocked"], true);
        assert_eq!(raw2["xdr_gateway"]["sink_category"], "sql");
        assert_eq!(
            ev2.attributes.get("sink_category").map(String::as_str),
            Some("sql")
        );
        assert_eq!(
            ev2.attributes.get("url.path").map(String::as_str),
            Some("/mysql/query")
        );
        assert_eq!(
            ev2.attributes.get("client.address").map(String::as_str),
            Some("10.0.0.12")
        );
        assert!(!ev2.attributes.contains_key("http.request.method"));
        assert!(
            raw2["xdr_gateway"]["attributes"]
                .get("http.request.method")
                .is_none()
        );
        assert_eq!(raw2["xdr_gateway"]["attributes"]["sink_category"], "sql");

        // Check Case 3: 6003 fallback -> "virtual_patch", audited -> blocked=false, explicit url.path stripped
        let ev3 = &events[2];
        let raw3: serde_json::Value = serde_json::from_str(&ev3.raw_json).unwrap();
        assert_eq!(raw3["blocked"], false);
        assert_eq!(raw3["status"], "audited");
        assert_eq!(raw3["xdr_gateway"]["sink_category"], "virtual_patch");
        assert_eq!(
            ev3.attributes.get("sink_category").map(String::as_str),
            Some("virtual_patch")
        );
        assert_eq!(
            ev3.attributes.get("url.path").map(String::as_str),
            Some("/v1/items")
        );
        assert_eq!(
            ev3.attributes
                .get("http.request.method")
                .map(String::as_str),
            Some("POST")
        );
        assert_eq!(
            ev3.attributes.get("client.address").map(String::as_str),
            Some("10.0.0.13")
        );
        assert_eq!(raw3["xdr_gateway"]["attributes"]["url.path"], "/v1/items");
        assert_eq!(
            raw3["xdr_gateway"]["attributes"]["http.request.method"],
            "POST"
        );
        assert_eq!(
            raw3["xdr_gateway"]["attributes"]["client.address"],
            "10.0.0.13"
        );

        // Check Case 4: 6001 fallback -> "protocol_guard", FASTCGI sentinel excluded, query-only url.path falls back to http_route
        let ev4 = &events[3];
        let raw4: serde_json::Value = serde_json::from_str(&ev4.raw_json).unwrap();
        assert_eq!(raw4["blocked"], true);
        assert_eq!(raw4["xdr_gateway"]["sink_category"], "protocol_guard");
        assert_eq!(
            ev4.attributes.get("sink_category").map(String::as_str),
            Some("protocol_guard")
        );
        assert_eq!(
            ev4.attributes.get("url.path").map(String::as_str),
            Some("/")
        );
        assert_eq!(
            ev4.attributes.get("client.address").map(String::as_str),
            Some("10.0.0.14")
        );
        assert!(!ev4.attributes.contains_key("http.request.method"));
        assert!(
            raw4["xdr_gateway"]["attributes"]
                .get("http.request.method")
                .is_none()
        );
        assert_eq!(raw4["xdr_gateway"]["attributes"]["url.path"], "/");

        // Check Case 5: circuit_isolated fallback -> "workload_isolation" (overrides class_uid 6002)
        let ev5 = &events[4];
        let raw5: serde_json::Value = serde_json::from_str(&ev5.raw_json).unwrap();
        assert_eq!(raw5["blocked"], true);
        assert_eq!(raw5["xdr_gateway"]["sink_category"], "workload_isolation");
        assert_eq!(
            ev5.attributes.get("sink_category").map(String::as_str),
            Some("workload_isolation")
        );
        assert_eq!(
            raw5["xdr_gateway"]["attributes"]["sink_category"],
            "workload_isolation"
        );

        // Check Case 6: only client.ip + db.system supplied -> populates client.address,
        // does NOT fabricate url.path or http.request.method.
        let ev6 = &events[5];
        let raw6: serde_json::Value = serde_json::from_str(&ev6.raw_json).unwrap();
        assert_eq!(raw6["blocked"], false);
        assert_eq!(raw6["status"], "audited");
        assert_eq!(raw6["xdr_gateway"]["sink_category"], "sql");
        assert_eq!(
            ev6.attributes.get("sink_category").map(String::as_str),
            Some("sql")
        );
        assert_eq!(
            ev6.attributes.get("client.address").map(String::as_str),
            Some("10.0.0.16")
        );
        assert_eq!(
            ev6.attributes.get("db.system").map(String::as_str),
            Some("mysql")
        );
        assert_eq!(
            raw6["xdr_gateway"]["attributes"]["client.address"],
            "10.0.0.16"
        );
        assert!(!ev6.attributes.contains_key("url.path"));
        assert!(!ev6.attributes.contains_key("http.request.method"));
        assert!(raw6["xdr_gateway"]["attributes"].get("url.path").is_none());
        assert!(
            raw6["xdr_gateway"]["attributes"]
                .get("http.request.method")
                .is_none()
        );
    }

    #[test]
    fn r2_wl_low_02_blank_canonical_label_does_not_shadow_short_alias_and_ci_alias_resolves() {
        // 1. Blank canonical key must NEVER shadow non-empty short alias, and blank custom keys are dropped.
        let mut raw_blank_canonical = BTreeMap::new();
        raw_blank_canonical.insert("k8s.namespace.name".into(), "   ".into());
        raw_blank_canonical.insert("namespace".into(), "prod".into());
        raw_blank_canonical.insert("empty_custom".into(), "\x07  \n".into());
        raw_blank_canonical.insert("team".into(), "secops".into());

        // Direct call on unsanitized map
        let direct = labels_to_resource_extra_attrs(&raw_blank_canonical);
        assert!(direct.contains(&("k8s.namespace.name".into(), "prod".into())));
        assert!(direct.contains(&("team".into(), "secops".into())));
        assert!(
            !direct
                .iter()
                .any(|(k, _)| k == "namespace" || k == "empty_custom")
        );

        // Via RaspRuntime::new (which runs sanitize_labels first)
        let rt_blank = RaspRuntime::new(RaspConfig {
            labels: raw_blank_canonical,
            ..Default::default()
        })
        .unwrap();
        assert!(!rt_blank.config().labels.contains_key("k8s.namespace.name"));
        assert!(!rt_blank.config().labels.contains_key("empty_custom"));
        assert_eq!(
            rt_blank
                .config()
                .labels
                .get("namespace")
                .map(String::as_str),
            Some("prod")
        );
        let extra = &rt_blank.resource_meta().extra_attributes;
        assert!(extra.contains(&("k8s.namespace.name".into(), "prod".into())));
        assert!(
            !extra
                .iter()
                .any(|(k, _)| k == "namespace" || k == "empty_custom")
        );

        // 2. Case-insensitive uppercase short alias (`NAMESPACE`) resolves cleanly without duplicate key.
        let mut upper_alias = BTreeMap::new();
        upper_alias.insert("NAMESPACE".into(), "staging".into());
        let rt_upper = RaspRuntime::new(RaspConfig {
            labels: upper_alias,
            ..Default::default()
        })
        .unwrap();
        let extra_upper = &rt_upper.resource_meta().extra_attributes;
        assert_eq!(
            extra_upper,
            &vec![("k8s.namespace.name".to_string(), "staging".to_string())]
        );

        // 3. Blank canonical key + uppercase alias (`NAMESPACE`) resolves to alias value cleanly.
        let mut mixed = BTreeMap::new();
        mixed.insert("k8s.namespace.name".into(), "   ".into());
        mixed.insert("NAMESPACE".into(), "prod".into());
        let extra_mixed = labels_to_resource_extra_attrs(&mixed);
        assert_eq!(
            extra_mixed,
            vec![("k8s.namespace.name".to_string(), "prod".to_string())]
        );
    }

    #[test]
    fn r2_low_02_maybe_enqueue_event_sanitizes_and_bounds_otel_attrs_and_rejects_padded_sentinels()
    {
        let rt = RaspRuntime::from_json_str(r#"{"runtime_kind":"python"}"#).unwrap();
        let sink = SinkPayload::Sql {
            dialect: SqlDialect::MySql,
            query: "SELECT * FROM users WHERE id = '1' OR '1'='1'".into(),
            parameterized: false,
        };

        // 1. Control-char-padded "MY\x00SQL" rejected from http.request.method;
        //    control chars stripped & >512B url.path bounded; client.address sanitized.
        let long_path = format!("/api/\x00\x07{}?token=secret#frag", "a".repeat(600));
        let req = RequestContext {
            request_id: "req-r2-low-02-a".into(),
            client_ip: " 203.0.\x00113.55\n ".into(),
            method: "MY\x00SQL".into(),
            path: long_path,
            route: "/api/fallback".into(),
            param_values: vec!["1' OR '1'='1".into()],
            ..Default::default()
        };
        let verdict =
            VerdictWire::from_bytes(&rt.eval_tlv(&encode_eval_frame(Some(&req), &sink))).unwrap();
        assert_eq!(verdict.action, VerdictAction::BlockRequest);

        // 2. Control-char-only path before `?` falls back to sanitized route,
        //    and control-char-padded "FA\x07STCGI" is rejected from http.request.method.
        let req2 = RequestContext {
            request_id: "req-r2-low-02-b".into(),
            client_ip: "198.51.100.8".into(),
            method: "FA\x07STCGI".into(),
            path: "\x00\x07?token=secret#frag".into(),
            route: "/clean/\x07route?q=1#top".into(),
            param_values: vec!["1' OR '1'='1".into()],
            ..Default::default()
        };
        let verdict2 =
            VerdictWire::from_bytes(&rt.eval_tlv(&encode_eval_frame(Some(&req2), &sink))).unwrap();
        assert_eq!(verdict2.action, VerdictAction::BlockRequest);

        let batch = rt.drain_events(8);
        assert_eq!(batch.len(), 2);

        let ev1 = &batch[0];
        assert_eq!(
            ev1.attributes.get("client.address").map(String::as_str),
            Some("203.0.113.55")
        );
        assert!(
            !ev1.attributes.contains_key("http.request.method"),
            "control-char-padded MY\\x00SQL must be rejected: {:?}",
            ev1.attributes.get("http.request.method")
        );
        let url_path = ev1
            .attributes
            .get("url.path")
            .expect("url.path must be present");
        assert!(
            url_path.len() <= MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES,
            "url.path must be bounded to <= 512B, got {}B",
            url_path.len()
        );
        assert_eq!(url_path.len(), MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES);
        assert!(!url_path.chars().any(|ch| ch.is_ascii_control()));
        assert!(!url_path.contains("secret") && !url_path.contains("frag"));
        assert!(url_path.starts_with("/api/aaa"));

        let ev2 = &batch[1];
        assert!(
            !ev2.attributes.contains_key("http.request.method"),
            "control-char-padded FA\\x07STCGI must be rejected"
        );
        assert_eq!(
            ev2.attributes.get("url.path").map(String::as_str),
            Some("/clean/route")
        );
    }

    #[test]
    fn r2_high_02_mixed_case_reserved_keys_stripped_from_labels_and_resource_extra_attrs() {
        let mut raw = BTreeMap::new();
        raw.insert("SERVICE.NAME".into(), "spoofed-service".into());
        raw.insert("Host.Name".into(), "spoofed-host".into());
        raw.insert("XDR.AGENT.ID".into(), "spoofed-agent".into());
        raw.insert("XDR.PROBE_LAYER".into(), "host".into());
        raw.insert(" \x07Xdr.Upstream.Mode\n ".into(), "master".into());
        raw.insert("K8S.NAMESPACE.NAME".into(), "   ".into());
        raw.insert("Namespace".into(), "prod".into());
        raw.insert("team".into(), "secops".into());

        // 1. Direct `sanitize_labels`: drops mixed-case/padded reserved keys and empty values.
        let sanitized = sanitize_labels(&raw);
        assert!(
            !sanitized.keys().any(|k| is_reserved_resource_attr(k)),
            "reserved keys must not survive sanitize_labels: {sanitized:?}"
        );
        assert!(!sanitized.contains_key("K8S.NAMESPACE.NAME"));
        assert_eq!(sanitized.get("Namespace").map(String::as_str), Some("prod"));
        assert_eq!(sanitized.get("team").map(String::as_str), Some("secops"));

        // 2. Direct `labels_to_resource_extra_attrs` (defense-in-depth on unsanitized input):
        //    drops mixed-case reserved keys and resolves mixed-case alias when canonical is blank.
        let direct_extra = labels_to_resource_extra_attrs(&raw);
        assert!(
            !direct_extra
                .iter()
                .any(|(k, _)| is_reserved_resource_attr(k)),
            "reserved keys must not survive labels_to_resource_extra_attrs: {direct_extra:?}"
        );
        assert_eq!(
            direct_extra,
            vec![
                ("k8s.namespace.name".to_string(), "prod".to_string()),
                ("team".to_string(), "secops".to_string()),
            ]
        );

        // 3. End-to-end via `RaspRuntime::new` and OTLP Resource serialization.
        let rt = RaspRuntime::new(RaspConfig {
            agent_id: "real-agent-1".into(),
            service_name: "real-service".into(),
            hostname: "real-host".into(),
            labels: raw,
            ..Default::default()
        })
        .unwrap();
        assert!(
            !rt.config()
                .labels
                .keys()
                .any(|k| is_reserved_resource_attr(k))
        );
        assert_eq!(rt.resource_meta().extra_attributes, direct_extra);

        let otlp = xdr_proto::events_to_otlp_request(&rt.resource_meta(), &[]);
        let res_attrs = &otlp.resource_logs[0].resource.as_ref().unwrap().attributes;
        let matching_ci = |target: &str| -> Vec<(&str, &str)> {
            res_attrs
                .iter()
                .filter(|kv| kv.key.eq_ignore_ascii_case(target))
                .filter_map(|kv| match kv.value.as_ref()?.value.as_ref()? {
                    xdr_proto::pb::otel::common::v1::any_value::Value::StringValue(s) => {
                        Some((kv.key.as_str(), s.as_str()))
                    }
                    _ => None,
                })
                .collect()
        };
        assert_eq!(
            matching_ci("service.name"),
            vec![("service.name", "real-service")]
        );
        assert_eq!(matching_ci("host.name"), vec![("host.name", "real-host")]);
        assert_eq!(
            matching_ci("xdr.agent.id"),
            vec![("xdr.agent.id", "real-agent-1")]
        );
        assert_eq!(
            matching_ci("xdr.probe_layer"),
            vec![("xdr.probe_layer", "application")]
        );
        assert_eq!(
            matching_ci("k8s.namespace.name"),
            vec![("k8s.namespace.name", "prod")]
        );
        assert_eq!(matching_ci("team"), vec![("team", "secops")]);
    }

    #[test]
    fn scoped_dsse_policy_verification_matches_service_and_group_and_rejects_mismatches() {
        use ed25519_dalek::SigningKey;
        use xdr_proto::{DsseDoc, POLICY_KIND_LSM, PolicyBundlePayload, trust::seal_policy_bundle};

        let pol_sk = SigningKey::from_bytes(&[41u8; 32]);
        let trust = TrustState {
            root: None,
            command_signer: None,
            policy_signer: Some(RoleKey {
                pubkey: pol_sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            release_signer: None,
        };
        let trust_json = serde_json::to_string(&trust).unwrap();

        let sign_bundle = |scope: &str, kind: &str, version: u64| -> String {
            let mut pol = AppSecPolicy::default_compatible();
            pol.version = version;
            pol.mode = AppProtectionMode::Enforcing;
            let bundle = PolicyBundlePayload {
                scope: scope.to_string(),
                policy_kind: kind.to_string(),
                policy_version: version,
                key_epoch: 1,
                raw_policy: serde_json::to_string(&pol).unwrap(),
            };
            let env = seal_policy_bundle(&bundle, &pol_sk).unwrap();
            DsseDoc::from_pb(&env).to_json_string().unwrap()
        };

        let mut crm_labels = BTreeMap::new();
        crm_labels.insert("group".into(), "dmz-web".into());
        let rt_crm = RaspRuntime::new(RaspConfig {
            agent_id: "agent-crm-1".into(),
            service_name: "crm/espocrm".into(),
            trust_state_json: trust_json.clone(),
            labels: crm_labels,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(rt_crm.effective_group(), "dmz-web");

        let rt_pay = RaspRuntime::new(RaspConfig {
            agent_id: "agent-pay-1".into(),
            service_name: "payments-api".into(),
            trust_state_json: trust_json,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(rt_pay.effective_group(), DEFAULT_GROUP);

        // 1. `service:crm/espocrm` accepted on matching service, rejected on mismatched service.
        let svc_v2 = sign_bundle("service:crm/espocrm", POLICY_KIND_APP, 2);
        assert_eq!(rt_crm.apply_policy_dsse(&svc_v2, None).unwrap(), 2);
        assert!(rt_pay.apply_policy_dsse(&svc_v2, None).is_err());
        assert_eq!(rt_pay.applied_app_policy_version(), 0);

        // Surviving pod restart with a new agent_id still accepts `service:crm/espocrm`.
        rt_crm.set_agent_id("agent-crm-restarted-2");
        let svc_v3 = sign_bundle("service:crm/espocrm", POLICY_KIND_APP, 3);
        assert_eq!(rt_crm.apply_policy_dsse(&svc_v3, None).unwrap(), 3);

        // 2. `group:dmz-web` accepted on matching group, rejected on default group.
        let grp_dmz_v4 = sign_bundle("group:dmz-web", POLICY_KIND_APP, 4);
        assert_eq!(rt_crm.apply_policy_dsse(&grp_dmz_v4, None).unwrap(), 4);
        assert!(rt_pay.apply_policy_dsse(&grp_dmz_v4, None).is_err());
        assert_eq!(rt_pay.applied_app_policy_version(), 0);

        // 3. `group:default` accepted on default-group runtime, rejected on `dmz-web` runtime.
        let grp_default_v5 = sign_bundle("group:default", POLICY_KIND_APP, 5);
        assert_eq!(rt_pay.apply_policy_dsse(&grp_default_v5, None).unwrap(), 5);
        assert!(rt_crm.apply_policy_dsse(&grp_default_v5, None).is_err());
        assert_eq!(rt_crm.applied_app_policy_version(), 4);

        // 4. Malformed scopes & wrong policy_kind rejected fail-closed.
        for bad_scope in ["servce:crm/espocrm", "agent:fleet", "group:*", ""] {
            let bad = sign_bundle(bad_scope, POLICY_KIND_APP, 10);
            assert!(
                rt_crm.apply_policy_dsse(&bad, None).is_err(),
                "scope={bad_scope:?} must be rejected"
            );
        }
        let wrong_kind = sign_bundle("service:crm/espocrm", POLICY_KIND_LSM, 11);
        assert!(rt_crm.apply_policy_dsse(&wrong_kind, None).is_err());
    }

    #[test]
    fn r1_high_06_raw_group_validation_case_conflict_64_label_cap_and_otlp_exclusion() {
        // 1. Invalid raw `labels["group"]` rejected fail-closed BEFORE `sanitize_labels` strips control chars.
        for bad_val in ["prod\n", "prod\x07", "   ", "fleet", "dmz*", "a:b", " prod"] {
            let mut labels = BTreeMap::new();
            labels.insert("group".into(), bad_val.into());
            let res = RaspRuntime::new(RaspConfig {
                labels,
                ..Default::default()
            });
            assert!(
                res.is_err(),
                "invalid raw group value {bad_val:?} must be rejected before sanitize_labels"
            );
        }

        // Invalid raw `labels["GROUP"]` also rejected before sanitization.
        let mut upper_bad = BTreeMap::new();
        upper_bad.insert("GROUP".into(), "prod\n".into());
        assert!(
            RaspRuntime::new(RaspConfig {
                labels: upper_bad,
                ..Default::default()
            })
            .is_err()
        );

        // Control-char / whitespace padded `"group"` key cannot smuggle past raw validation.
        let mut smuggled_key = BTreeMap::new();
        smuggled_key.insert(" \x07group\n ".into(), "dmz-web".into());
        assert!(
            RaspRuntime::new(RaspConfig {
                labels: smuggled_key,
                ..Default::default()
            })
            .is_err()
        );

        // 2. Duplicate / conflicting case-variant `"group"` keys rejected fail-closed.
        for pair in [
            ("group", "a", "GROUP", "b"),
            ("group", "a", "GROUP", "a"),
            ("group", "", "GROUP", ""),
            ("Group", "prod", "group", "prod"),
        ] {
            let mut conflict = BTreeMap::new();
            conflict.insert(pair.0.into(), pair.1.into());
            conflict.insert(pair.2.into(), pair.3.into());
            assert!(
                RaspRuntime::new(RaspConfig {
                    labels: conflict,
                    ..Default::default()
                })
                .is_err(),
                "duplicate case-variant group keys {pair:?} must fail closed"
            );
        }

        // 3. Empty `labels["group"] = ""` treated as unset (defaults to `"default"` and omitted from labels).
        let mut empty_grp = BTreeMap::new();
        empty_grp.insert("group".into(), "".into());
        empty_grp.insert("team".into(), "secops".into());
        let rt_empty = RaspRuntime::new(RaspConfig {
            labels: empty_grp,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(rt_empty.effective_group(), DEFAULT_GROUP);
        assert!(!rt_empty.config().labels.contains_key("group"));

        // 4. Single valid case-variant `"GROUP"` canonicalizes to `labels["group"]` and never leaks into OTLP.
        let mut upper_ok = BTreeMap::new();
        upper_ok.insert("GROUP".into(), "dmz-web".into());
        upper_ok.insert("team".into(), "secops".into());
        let rt_upper = RaspRuntime::new(RaspConfig {
            labels: upper_ok,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(rt_upper.effective_group(), "dmz-web");
        assert_eq!(
            rt_upper.config().labels.get("group").map(String::as_str),
            Some("dmz-web")
        );
        assert!(!rt_upper.config().labels.contains_key("GROUP"));
        assert!(
            !rt_upper
                .resource_meta()
                .extra_attributes
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("group"))
        );

        // 5. 64 other labels + `"group"` => capped at <= 64 total (63 other + canonical `"group"`),
        //    and `"group"` excluded from OTLP `Resource.attributes`.
        let mut many = BTreeMap::new();
        for i in 0..MAX_EXTRA_RESOURCE_ATTRS {
            many.insert(format!("k_{i:02}"), format!("v_{i:02}"));
        }
        many.insert("group".into(), "edge-prod".into());
        let rt_capped = RaspRuntime::new(RaspConfig {
            labels: many,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(rt_capped.effective_group(), "edge-prod");
        assert_eq!(rt_capped.config().labels.len(), MAX_EXTRA_RESOURCE_ATTRS);
        assert_eq!(
            rt_capped.config().labels.get("group").map(String::as_str),
            Some("edge-prod")
        );
        let extra = &rt_capped.resource_meta().extra_attributes;
        assert_eq!(extra.len(), MAX_EXTRA_RESOURCE_ATTRS - 1);
        assert!(!extra.iter().any(|(k, _)| k.eq_ignore_ascii_case("group")));

        // Direct `labels_to_resource_extra_attrs` also excludes all case-variants of `"group"`.
        let mut raw_direct = BTreeMap::new();
        raw_direct.insert("group".into(), "g1".into());
        raw_direct.insert("GROUP".into(), "g2".into());
        raw_direct.insert(" \x07Group\n ".into(), "g3".into());
        raw_direct.insert("team".into(), "platform".into());
        let direct_attrs = labels_to_resource_extra_attrs(&raw_direct);
        assert_eq!(
            direct_attrs,
            vec![("team".to_string(), "platform".to_string())]
        );

        // 6. Invalid `RaspConfig.trusted_proxies` fails closed at construction.
        for bad_proxy in ["not-a-cidr", "10.0.0.1/33", "fe80::1%eth0", "10.0.0.1,"] {
            let err = RaspRuntime::new(RaspConfig {
                trusted_proxies: bad_proxy.into(),
                ..Default::default()
            });
            assert!(
                err.is_err(),
                "invalid trusted_proxies {bad_proxy:?} must fail closed"
            );
        }
    }

    #[test]
    fn eval_tlv_client_ip_trust_resolution_blocklist_observe_only_and_degraded_health() {
        use xdr_appsec_engine::{
            PatchTarget, VirtualPatchRule, VmDetectionReport, encode_check_entry_frame,
            encode_vm_report_frame,
        };

        let make_policy_json = |mode: AppProtectionMode| -> String {
            let mut pol = AppSecPolicy::default_compatible();
            pol.mode = mode;
            pol.sinks.virtual_patches = false;
            pol.blocked_client_cidrs = vec!["198.51.100.0/24".into()];
            serde_json::to_string(&pol).unwrap()
        };

        let sqli_sink = SinkPayload::Sql {
            dialect: SqlDialect::MySql,
            query: "SELECT * FROM users WHERE id = '1' OR '1'='1'".into(),
            parameterized: false,
        };

        // Case 1: Public peer `192.0.2.1` + forged XFF `198.51.100.7` (no `trusted_proxies`)
        // -> resolved to `(192.0.2.1, DirectSocket)`, NOT blocked, NOT degraded.
        let rt_no_proxy = RaspRuntime::new(RaspConfig {
            runtime_kind: "python".into(),
            allow_unsigned_local_policy: true,
            initial_policy_json: make_policy_json(AppProtectionMode::Compatible),
            ..Default::default()
        })
        .unwrap();

        let pub_req = RequestContext {
            request_id: "req-pub".into(),
            client_ip: "198.51.100.7".into(), // forged pre-populated value must be overwritten!
            peer_ip: "192.0.2.1".into(),
            method: "GET".into(),
            path: "/api/public".into(),
            route: "/api/public".into(),
            headers: vec![("X-Forwarded-For".into(), "198.51.100.7".into())],
            param_values: vec!["1' OR '1'='1".into()],
            ..Default::default()
        };
        let v_pub_entry =
            VerdictWire::from_bytes(&rt_no_proxy.eval_tlv(&encode_check_entry_frame(&pub_req)))
                .unwrap();
        assert_eq!(v_pub_entry.action, VerdictAction::Allow);
        assert_eq!(rt_no_proxy.degraded_reason(), None);
        let h_pub: serde_json::Value = serde_json::from_str(&rt_no_proxy.health_json()).unwrap();
        assert_eq!(h_pub["healthState"], "active");
        assert!(h_pub.get("degradeReason").is_none());

        // On EvalLexicalSink, authoritative resolved client IP (`192.0.2.1`) overwrites forged XFF.
        let v_pub_sqli = VerdictWire::from_bytes(
            &rt_no_proxy.eval_tlv(&encode_eval_frame(Some(&pub_req), &sqli_sink)),
        )
        .unwrap();
        assert_eq!(v_pub_sqli.action, VerdictAction::BlockRequest);
        let pub_events = rt_no_proxy.drain_events(8);
        assert_eq!(pub_events.len(), 1);
        assert_eq!(
            pub_events[0]
                .attributes
                .get("client.address")
                .map(String::as_str),
            Some("192.0.2.1")
        );
        let pub_raw: serde_json::Value = serde_json::from_str(&pub_events[0].raw_json).unwrap();
        assert_eq!(pub_raw["http_request"]["client_ip"], "192.0.2.1");
        assert_eq!(rt_no_proxy.degraded_reason(), None);

        // Case 2: Private peer `10.0.0.5` + forged XFF `198.51.100.7` (no `trusted_proxies`)
        // -> Untrusted, NOT blocked, `degradeReason = "untrusted_xff_proxy_unconfigured"`.
        let priv_req = RequestContext {
            request_id: "req-priv".into(),
            client_ip: "198.51.100.7".into(),
            peer_ip: "10.0.0.5".into(),
            method: "GET".into(),
            path: "/api/private".into(),
            route: "/api/private".into(),
            headers: vec![("x-forwarded-for".into(), "198.51.100.7".into())],
            param_values: vec!["1' OR '1'='1".into()],
            ..Default::default()
        };
        let v_priv_entry =
            VerdictWire::from_bytes(&rt_no_proxy.eval_tlv(&encode_check_entry_frame(&priv_req)))
                .unwrap();
        assert_eq!(v_priv_entry.action, VerdictAction::Allow);
        assert_eq!(
            rt_no_proxy.degraded_reason().as_deref(),
            Some("untrusted_xff_proxy_unconfigured")
        );
        let h_priv: serde_json::Value = serde_json::from_str(&rt_no_proxy.health_json()).unwrap();
        assert_eq!(h_priv["healthState"], "degraded");
        assert_eq!(h_priv["degradeReason"], "untrusted_xff_proxy_unconfigured");

        // On EvalLexicalSink, private unconfigured peer also overwrites forged client_ip with peer IP.
        let v_priv_sqli = VerdictWire::from_bytes(
            &rt_no_proxy.eval_tlv(&encode_eval_frame(Some(&priv_req), &sqli_sink)),
        )
        .unwrap();
        assert_eq!(v_priv_sqli.action, VerdictAction::BlockRequest);
        let priv_events = rt_no_proxy.drain_events(8);
        assert_eq!(priv_events.len(), 1);
        assert_eq!(
            priv_events[0]
                .attributes
                .get("client.address")
                .map(String::as_str),
            Some("10.0.0.5")
        );

        // Case 3: Unparseable `peer_ip` fails closed (clears client_ip, Untrusted, NOT blocked).
        let bad_peer_req = RequestContext {
            request_id: "req-bad-peer".into(),
            client_ip: "198.51.100.7".into(),
            peer_ip: "not-an-ip".into(),
            method: "GET".into(),
            path: "/api/bad-peer".into(),
            route: "/api/bad-peer".into(),
            param_values: vec!["1' OR '1'='1".into()],
            ..Default::default()
        };
        let v_bad_peer = VerdictWire::from_bytes(
            &rt_no_proxy.eval_tlv(&encode_check_entry_frame(&bad_peer_req)),
        )
        .unwrap();
        assert_eq!(v_bad_peer.action, VerdictAction::Allow);
        let v_bad_peer_sqli = VerdictWire::from_bytes(
            &rt_no_proxy.eval_tlv(&encode_eval_frame(Some(&bad_peer_req), &sqli_sink)),
        )
        .unwrap();
        assert_eq!(v_bad_peer_sqli.action, VerdictAction::BlockRequest);
        let bad_peer_ev = rt_no_proxy.drain_events(8);
        assert_eq!(bad_peer_ev.len(), 1);
        assert!(!bad_peer_ev[0].attributes.contains_key("client.address"));

        // Case 4: Configured `trusted_proxies = "192.0.2.0/24,10.0.0.0/8"` +
        // `X-Forwarded-For: 203.0.113.9, 198.51.100.7, 10.0.0.1` -> `(198.51.100.7, TrustedProxy)`
        // -> HTTP 403, OCSF 6003, blocked=true, rule_id="appsec.client_ip_blocked",
        // sink_category="client_ip_blocklist".
        let rt_trusted = RaspRuntime::new(RaspConfig {
            runtime_kind: "go".into(),
            trusted_proxies: "192.0.2.0/24,10.0.0.0/8".into(),
            allow_unsigned_local_policy: true,
            initial_policy_json: make_policy_json(AppProtectionMode::Compatible),
            ..Default::default()
        })
        .unwrap();

        let trusted_req = RequestContext {
            request_id: "req-trusted".into(),
            peer_ip: "10.0.0.5:54321".into(), // SocketAddr ip:port format accepted
            method: "POST".into(),
            path: "/api/checkout?coupon=1".into(),
            route: "/api/checkout".into(),
            headers: vec![(
                "X-Forwarded-For".into(),
                "203.0.113.9, 198.51.100.7, 10.0.0.1".into(),
            )],
            param_values: vec!["1' OR '1'='1".into()],
            ..Default::default()
        };
        let v_block =
            VerdictWire::from_bytes(&rt_trusted.eval_tlv(&encode_check_entry_frame(&trusted_req)))
                .unwrap();
        assert_eq!(v_block.action, VerdictAction::BlockRequest);
        assert_eq!(v_block.http_status, 403);
        assert_eq!(v_block.class_uid, OCSF_CLASS_ENTRY_PATCH);
        assert_eq!(rt_trusted.degraded_reason(), None);

        let block_evs = rt_trusted.drain_events(8);
        assert_eq!(block_evs.len(), 1);
        let ev = &block_evs[0];
        assert_eq!(ev.class_uid, OCSF_CLASS_ENTRY_PATCH);
        assert_eq!(
            ev.attributes.get("rule_id").map(String::as_str),
            Some("appsec.client_ip_blocked")
        );
        assert_eq!(
            ev.attributes.get("ioa_id").map(String::as_str),
            Some("IOA-APP-IPBLOCK-001")
        );
        assert_eq!(
            ev.attributes.get("sink_category").map(String::as_str),
            Some("client_ip_blocklist")
        );
        assert_eq!(
            ev.attributes.get("client.address").map(String::as_str),
            Some("198.51.100.7")
        );
        let raw: serde_json::Value = serde_json::from_str(&ev.raw_json).unwrap();
        assert_eq!(raw["blocked"], true);
        assert_eq!(raw["status"], "blocked");
        assert_eq!(raw["http_request"]["client_ip"], "198.51.100.7");
        assert_eq!(raw["xdr_rasp"]["sink_category"], "client_ip_blocklist");

        // Also verify EvalLexicalSink & ReportVmDetection resolve trusted proxy XFF cleanly.
        let v_sink = VerdictWire::from_bytes(
            &rt_trusted.eval_tlv(&encode_eval_frame(Some(&trusted_req), &sqli_sink)),
        )
        .unwrap();
        assert_eq!(v_sink.action, VerdictAction::BlockRequest);
        let vm_report = VmDetectionReport {
            runtime: "jvm".into(),
            detector_id: "jvm.jndi.lookup".into(),
            category: "jndi_injection".into(),
            summary: "blocked jndi".into(),
            evidence: "ldap://evil/a".into(),
            stack_frames: vec!["com.example.App.handle".into()],
            high_confidence: true,
            dump_id: String::new(),
        };
        let v_vm = VerdictWire::from_bytes(
            &rt_trusted.eval_tlv(&encode_vm_report_frame(Some(&trusted_req), &vm_report)),
        )
        .unwrap();
        assert_eq!(v_vm.action, VerdictAction::BlockRequest);
        let sink_and_vm_evs = rt_trusted.drain_events(8);
        assert_eq!(sink_and_vm_evs.len(), 2);
        for e in &sink_and_vm_evs {
            assert_eq!(
                e.attributes.get("client.address").map(String::as_str),
                Some("198.51.100.7")
            );
        }

        // Case 5: ObserveOnly -> allowed, `would_block`, `blocked = false`, `sink_category = "client_ip_blocklist"`.
        let rt_obs = RaspRuntime::new(RaspConfig {
            runtime_kind: "node".into(),
            trusted_proxies: "192.0.2.0/24,10.0.0.0/8".into(),
            allow_unsigned_local_policy: true,
            initial_policy_json: make_policy_json(AppProtectionMode::ObserveOnly),
            ..Default::default()
        })
        .unwrap();
        let v_obs =
            VerdictWire::from_bytes(&rt_obs.eval_tlv(&encode_check_entry_frame(&trusted_req)))
                .unwrap();
        assert_eq!(v_obs.action, VerdictAction::AuditWouldBlock);
        assert_eq!(v_obs.http_status, 200);
        assert_eq!(v_obs.class_uid, OCSF_CLASS_ENTRY_PATCH);

        let obs_evs = rt_obs.drain_events(8);
        assert_eq!(obs_evs.len(), 1);
        let obs_raw: serde_json::Value = serde_json::from_str(&obs_evs[0].raw_json).unwrap();
        assert_eq!(obs_raw["blocked"], false);
        assert_eq!(obs_raw["status"], "audited");
        assert_eq!(obs_raw["xdr_rasp"]["enforcement_action"], "would_block");
        assert_eq!(obs_raw["xdr_rasp"]["sink_category"], "client_ip_blocklist");
        assert_eq!(
            obs_evs[0]
                .attributes
                .get("sink_category")
                .map(String::as_str),
            Some("client_ip_blocklist")
        );
        assert_eq!(
            obs_evs[0]
                .attributes
                .get("client.address")
                .map(String::as_str),
            Some("198.51.100.7")
        );

        // Case 6: Pre-verified caller (`client_ip_trust != Untrusted`) is preserved verbatim.
        let preverified_req = RequestContext {
            request_id: "req-preverified".into(),
            client_ip: "198.51.100.9".into(),
            peer_ip: "10.0.0.5".into(),
            client_ip_trust: ClientIpTrust::TrustedProxy,
            method: "GET".into(),
            path: "/api/admin".into(),
            route: "/api/admin".into(),
            ..Default::default()
        };
        let v_pre = VerdictWire::from_bytes(
            &rt_no_proxy.eval_tlv(&encode_check_entry_frame(&preverified_req)),
        )
        .unwrap();
        assert_eq!(v_pre.action, VerdictAction::BlockRequest);
        assert_eq!(v_pre.http_status, 403);

        // Case 7: Normal virtual patch hit on `CheckEntry` keeps `sink_category = "http_entry"`.
        let mut vp_pol = AppSecPolicy::default_compatible();
        vp_pol.virtual_patches.push(VirtualPatchRule {
            id: "vp.test".into(),
            ioa_id: "IOA-VP-TEST".into(),
            enabled: true,
            route_prefix: Some("/vp".into()),
            method: None,
            targets: vec![PatchTarget::Path],
            literals: vec!["forbidden".into()],
            dfa_pattern: None,
            block_in_compatible: true,
            http_status: 403,
        });
        let rt_vp = RaspRuntime::new(RaspConfig {
            allow_unsigned_local_policy: true,
            initial_policy_json: serde_json::to_string(&vp_pol).unwrap(),
            ..Default::default()
        })
        .unwrap();
        let vp_req = RequestContext {
            peer_ip: "[2001:db8::1]".into(),
            method: "GET".into(),
            path: "/vp/forbidden".into(),
            route: "/vp/forbidden".into(),
            ..Default::default()
        };
        let v_vp =
            VerdictWire::from_bytes(&rt_vp.eval_tlv(&encode_check_entry_frame(&vp_req))).unwrap();
        assert_eq!(v_vp.action, VerdictAction::BlockRequest);
        let vp_evs = rt_vp.drain_events(8);
        assert_eq!(vp_evs.len(), 1);
        assert_eq!(
            vp_evs[0]
                .attributes
                .get("sink_category")
                .map(String::as_str),
            Some("http_entry")
        );
        assert_eq!(
            vp_evs[0]
                .attributes
                .get("client.address")
                .map(String::as_str),
            Some("2001:db8::1")
        );

        // Case 8: Multi-header XFF in wire order + workload isolation (503) resolves client IP
        // BEFORE workload isolation check & event emission.
        rt_trusted.set_workload_isolation(true);
        let multi_xff_req = RequestContext {
            peer_ip: "[::ffff:10.0.0.5]:443".into(),
            method: "GET".into(),
            path: "/api/isolated".into(),
            route: "/api/isolated".into(),
            headers: vec![
                ("X-Forwarded-For".into(), "203.0.113.9".into()),
                ("x-forwarded-for".into(), "198.51.100.7, 10.0.0.1".into()),
            ],
            ..Default::default()
        };
        let v_iso = VerdictWire::from_bytes(
            &rt_trusted.eval_tlv(&encode_check_entry_frame(&multi_xff_req)),
        )
        .unwrap();
        assert_eq!(v_iso.action, VerdictAction::CircuitIsolated);
        assert_eq!(v_iso.http_status, 503);
        let iso_evs = rt_trusted.drain_events(8);
        assert_eq!(iso_evs.len(), 1);
        assert_eq!(
            iso_evs[0]
                .attributes
                .get("client.address")
                .map(String::as_str),
            Some("198.51.100.7")
        );
    }

    #[test]
    fn r1_med_04_client_ip_blocklist_dedup_isolates_ips_and_collapses_random_urls() {
        use xdr_appsec_engine::encode_check_entry_frame;

        let mut pol = AppSecPolicy::default_compatible();
        pol.blocked_client_cidrs = vec!["198.51.100.0/24".into()];
        let rt = RaspRuntime::new(RaspConfig {
            runtime_kind: "python".into(),
            trusted_proxies: "10.0.0.0/8".into(),
            allow_unsigned_local_policy: true,
            initial_policy_json: serde_json::to_string(&pol).unwrap(),
            ..Default::default()
        })
        .unwrap();

        let make_frame = |attacker_ip: &str, route: &str| {
            encode_check_entry_frame(&RequestContext {
                peer_ip: "10.0.0.1".into(),
                method: "GET".into(),
                path: route.into(),
                route: route.into(),
                headers: vec![("X-Forwarded-For".into(), attacker_ip.into())],
                ..Default::default()
            })
        };

        // Single blocked scanner hitting 10 distinct random URLs collapses onto ONE DedupRing key.
        for i in 0..10 {
            let v = VerdictWire::from_bytes(
                &rt.eval_tlv(&make_frame("198.51.100.7", &format!("/scan/random-{i}"))),
            )
            .unwrap();
            assert_eq!(v.action, VerdictAction::BlockRequest);
            assert_eq!(v.http_status, 403);
        }

        // Distinct blocked attacker IP hitting the exact same route emits immediately (NOT collapsed).
        let v_other =
            VerdictWire::from_bytes(&rt.eval_tlv(&make_frame("198.51.100.8", "/scan/random-0")))
                .unwrap();
        assert_eq!(v_other.action, VerdictAction::BlockRequest);

        let first_batch = rt.drain_events(32);
        assert_eq!(
            first_batch.len(),
            2,
            "expected exactly 1 event per distinct blocked client IP"
        );
        assert_eq!(
            first_batch[0]
                .attributes
                .get("client.address")
                .map(String::as_str),
            Some("198.51.100.7")
        );
        assert_eq!(
            first_batch[0]
                .attributes
                .get("suppressed_count")
                .map(String::as_str),
            Some("0")
        );
        assert_eq!(
            first_batch[1]
                .attributes
                .get("client.address")
                .map(String::as_str),
            Some("198.51.100.8")
        );
        assert_eq!(
            first_batch[1]
                .attributes
                .get("suppressed_count")
                .map(String::as_str),
            Some("0")
        );

        // Rewind dedup clock past 60s -> next hit from 198.51.100.7 reports suppressed_count = 9
        // while keeping the event's actual `http_route` intact.
        rt.rewind_dedup_window_for_test(Duration::from_secs(61));
        let v_after =
            VerdictWire::from_bytes(&rt.eval_tlv(&make_frame("198.51.100.7", "/scan/final")))
                .unwrap();
        assert_eq!(v_after.action, VerdictAction::BlockRequest);

        let second_batch = rt.drain_events(32);
        assert_eq!(second_batch.len(), 1);
        assert_eq!(
            second_batch[0]
                .attributes
                .get("suppressed_count")
                .map(String::as_str),
            Some("9")
        );
        assert_eq!(
            second_batch[0]
                .attributes
                .get("client.address")
                .map(String::as_str),
            Some("198.51.100.7")
        );
        assert_eq!(
            second_batch[0]
                .attributes
                .get("http_route")
                .map(String::as_str),
            Some("/scan/final")
        );
    }

    #[test]
    fn r2b_high_01_eval_tlv_audit_only_ip_block_with_enforcing_vpatch_blocks_and_emits_both() {
        use xdr_appsec_engine::{
            DetectorOverride, PatchTarget, VirtualPatchRule, encode_check_entry_frame,
        };

        let mut pol = AppSecPolicy::default_compatible();
        pol.blocked_client_cidrs = vec!["198.51.100.0/24".into()];
        pol.runtime_overrides.detector_modes = BTreeMap::from([(
            "appsec.client_ip_blocked".to_string(),
            DetectorOverride::AuditOnly,
        )]);
        pol.virtual_patches.push(VirtualPatchRule {
            id: "vp.r2b.block".into(),
            ioa_id: "IOA-APP-VP-R2B".into(),
            enabled: true,
            route_prefix: Some("/api/admin".into()),
            method: None,
            targets: vec![PatchTarget::Query],
            literals: vec!["bad_vpatch_token".into()],
            dfa_pattern: None,
            block_in_compatible: true,
            http_status: 403,
        });

        let rt = RaspRuntime::new(RaspConfig {
            runtime_kind: "python".into(),
            trusted_proxies: "10.0.0.0/8".into(),
            allow_unsigned_local_policy: true,
            initial_policy_json: serde_json::to_string(&pol).unwrap(),
            ..Default::default()
        })
        .unwrap();

        let attack_req = RequestContext {
            request_id: "req-r2b-dual".into(),
            peer_ip: "10.0.0.1".into(),
            method: "GET".into(),
            path: "/api/admin/export".into(),
            route: "/api/admin/export".into(),
            query: "cmd=bad_vpatch_token".into(),
            headers: vec![("X-Forwarded-For".into(), "198.51.100.7".into())],
            ..Default::default()
        };
        let wire =
            VerdictWire::from_bytes(&rt.eval_tlv(&encode_check_entry_frame(&attack_req))).unwrap();
        assert_eq!(wire.action, VerdictAction::BlockRequest);
        assert_eq!(wire.http_status, 403);
        assert_eq!(wire.rule_id_str(), "vp.r2b.block");

        let events = rt.drain_events(8);
        assert_eq!(
            events.len(),
            2,
            "expected BOTH IP audit and virtual-patch block events, got: {events:?}"
        );

        let ip_ev = events
            .iter()
            .find(|e| {
                e.attributes.get("sink_category").map(String::as_str) == Some("client_ip_blocklist")
            })
            .expect("missing client_ip_blocklist audit event");
        assert_eq!(
            ip_ev.attributes.get("rule_id").map(String::as_str),
            Some("appsec.client_ip_blocked")
        );
        assert_eq!(
            ip_ev
                .attributes
                .get("enforcement_action")
                .map(String::as_str),
            Some("audit")
        );
        let ip_raw: serde_json::Value = serde_json::from_str(&ip_ev.raw_json).unwrap();
        assert_eq!(ip_raw["blocked"], false);
        assert_eq!(ip_raw["status"], "audited");

        let vp_ev = events
            .iter()
            .find(|e| e.attributes.get("sink_category").map(String::as_str) == Some("http_entry"))
            .expect("missing http_entry virtual-patch block event");
        assert_eq!(
            vp_ev.attributes.get("rule_id").map(String::as_str),
            Some("vp.r2b.block")
        );
        assert_eq!(
            vp_ev
                .attributes
                .get("enforcement_action")
                .map(String::as_str),
            Some("block_request")
        );
        let vp_raw: serde_json::Value = serde_json::from_str(&vp_ev.raw_json).unwrap();
        assert_eq!(vp_raw["blocked"], true);
        assert_eq!(vp_raw["status"], "blocked");
    }

    #[test]
    fn r2b_med_02_c1_control_and_line_separator_labels_fail_closed_and_never_leak_group() {
        // 1. `RaspConfig.labels` with C1 control `\u{0080}group` + `\u{0080}service.name` fails closed!
        let mut bad_labels = BTreeMap::new();
        bad_labels.insert("\u{0080}group".to_string(), "evil".to_string());
        bad_labels.insert("\u{0080}service.name".to_string(), "spoof".to_string());
        let err = RaspRuntime::new(RaspConfig {
            labels: bad_labels.clone(),
            ..Default::default()
        })
        .err()
        .expect("C1-control-prefixed \\u{0080}group must fail closed");
        assert!(
            err.contains("group"),
            "expected group validation error, got: {err}"
        );

        // Line/paragraph separators `\u{2028}` / `\u{2029}` around `group` also fail closed.
        for sep_key in ["\u{2028}group", "group\u{2029}"] {
            let mut sep_labels = BTreeMap::new();
            sep_labels.insert(sep_key.to_string(), "evil".to_string());
            assert!(
                RaspRuntime::new(RaspConfig {
                    labels: sep_labels,
                    ..Default::default()
                })
                .is_err(),
                "{sep_key:?} must fail closed"
            );
        }

        // 2. Direct `labels_to_resource_extra_attrs` NEVER leaks `"group"` or reserved keys.
        bad_labels.insert("team".to_string(), "sec\u{0085}ops\u{2028}1".to_string());
        let direct = labels_to_resource_extra_attrs(&bad_labels);
        assert!(
            !direct.iter().any(|(k, _)| k.eq_ignore_ascii_case("group")),
            "group must never leak into extra_attributes: {direct:?}"
        );
        assert!(
            !direct
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("service.name")),
            "reserved service.name must never leak into extra_attributes: {direct:?}"
        );
        assert_eq!(direct, vec![("team".to_string(), "secops1".to_string())]);

        // 3. Valid runtime with C1-control spoofed `service.name` drops the spoofed key cleanly.
        let mut spoof_only = BTreeMap::new();
        spoof_only.insert("\u{0080}service.name".to_string(), "spoof".to_string());
        spoof_only.insert("\u{2028}host.name".to_string(), "fake-host".to_string());
        spoof_only.insert("env".to_string(), "prod\u{0090}".to_string());
        let rt = RaspRuntime::new(RaspConfig {
            service_name: "real-svc".into(),
            labels: spoof_only,
            ..Default::default()
        })
        .unwrap();
        let meta = rt.resource_meta();
        assert_eq!(meta.service_name, "real-svc");
        assert_eq!(
            meta.extra_attributes,
            vec![("env".to_string(), "prod".to_string())]
        );
        assert!(!rt.config().labels.contains_key("service.name"));
        assert!(!rt.config().labels.contains_key("\u{0080}service.name"));
    }

    #[test]
    fn r2b_low_02_preverified_mapped_v6_and_v4_share_canonical_dedup_bucket() {
        use xdr_appsec_engine::encode_check_entry_frame;

        let mut pol = AppSecPolicy::default_compatible();
        pol.blocked_client_cidrs = vec!["198.51.100.0/24".into()];
        let rt = RaspRuntime::new(RaspConfig {
            runtime_kind: "java".into(),
            allow_unsigned_local_policy: true,
            initial_policy_json: serde_json::to_string(&pol).unwrap(),
            ..Default::default()
        })
        .unwrap();

        let make_preverified = |client_ip: &str, route: &str| {
            encode_check_entry_frame(&RequestContext {
                client_ip: client_ip.into(),
                peer_ip: "10.0.0.1".into(),
                client_ip_trust: ClientIpTrust::TrustedProxy,
                method: "GET".into(),
                path: route.into(),
                route: route.into(),
                ..Default::default()
            })
        };

        // First hit with pre-verified IPv4-mapped IPv6 emits 1 event.
        let v1 =
            VerdictWire::from_bytes(&rt.eval_tlv(&make_preverified("::ffff:198.51.100.7", "/a")))
                .unwrap();
        assert_eq!(v1.action, VerdictAction::BlockRequest);

        // Second hit with pre-verified plain IPv4 hits the EXACT SAME canonical DedupRing bucket!
        let v2 =
            VerdictWire::from_bytes(&rt.eval_tlv(&make_preverified("198.51.100.7", "/b"))).unwrap();
        assert_eq!(v2.action, VerdictAction::BlockRequest);

        let batch1 = rt.drain_events(8);
        assert_eq!(
            batch1.len(),
            1,
            "pre-verified ::ffff:198.51.100.7 and 198.51.100.7 must collapse into one DedupRing bucket"
        );
        assert_eq!(
            batch1[0].attributes.get("evidence").map(String::as_str),
            Some("198.51.100.7")
        );

        #[cfg(not(target_arch = "wasm32"))]
        {
            rt.rewind_dedup_window_for_test(Duration::from_secs(61));
            let v3 = VerdictWire::from_bytes(&rt.eval_tlv(&make_preverified("198.51.100.7", "/c")))
                .unwrap();
            assert_eq!(v3.action, VerdictAction::BlockRequest);
            let batch2 = rt.drain_events(8);
            assert_eq!(batch2.len(), 1);
            assert_eq!(
                batch2[0]
                    .attributes
                    .get("suppressed_count")
                    .map(String::as_str),
                Some("1")
            );
        }
    }
}
