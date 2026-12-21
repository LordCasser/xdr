# Change: 北向工作负载 `Resource.attributes` 保真与网关/RASP 标准事件 Schema 对齐

## Why

1. **北向工作负载归因保真（`xdr-master`）**：`xdr-gateway-guard` 与 `xdr-appsec-ffi` 将 Kubernetes 工作负载归因标签（`k8s.namespace.name`、`k8s.pod.name`、`k8s.pod.uid`、`workload_name` 及自定义非保留 `RaspConfig.labels`）和 `service.name` 写入南向 OTLP `Resource.attributes`。在 `XDR_UPSTREAM_MODE=master`（及多级级联 `A -> B -> C`）模式下，北向 `events_to_otlp_request` 使用 `xdr-master` 自身的 `ResourceMeta`（`service.name = "xdr-master"`）封装整批事件，导致 SOC 侧丢失 Pod、工作负载与源服务名上下文。
2. **网关与 RASP 事件标准字段对齐（`xdr-appsec-ffi` + `xdr-gateway-guard`）**：`xdr-lsm-policy` 已输出布尔阻断字段（`lsm.blocked`），而 `xdr-appsec-ffi`（`maybe_enqueue_event` / `record_gateway_event`）当前仅输出字符串 `"status": "blocked"|"audited"`，且 `record_gateway_event` 缺少与进程内 RASP 一致的 `sink_category`，同时两处均缺少 OTel Semantic Conventions 标准键（`http.request.method`、`url.path`、`client.address`），导致 SOC 对跨平面告警需写多套字段兼容规则。

## What Changes

- **Tier 1 `direct`/`master` 北向 Schema 100% 同构（`crates/xdr-proto/src/otlp.rs`）**：
  - 在 `event_to_ocsf_jsonl`（面向全部非保活记录）与 `event_to_log_record`（仅 `upstream_mode == "direct"` 且非 Master 非保活记录，避免增大 `master` 南向线宽）中，在不覆盖既有 `ev.attributes` 与 `RESERVED_CANONICAL_ATTRS` 的前提下，增量回填经清洗的 `ResourceMeta.extra_attributes` 与非 Master `xdr.origin_service_name`，确保 `direct`（OTLP / JSONL）与 `master`（OTLP / JSONL）北向交付给 SOC 的记录级 Schema 100% 同构；
- **南向工作负载资源属性受控提升（`master/server/src/conduits/data_otlp.rs`）**：
  - 在单 `ResourceLogs` 原始属性 `<= 256` 项与单请求记录 `<= 10,000` 条硬门控下，对直连叶探针与自发事件（`!sender_is_submaster || origin_agent_id == resource_agent_id`）的 `Resource.attributes` 及已注册/同批 `pending_auto_binds` 回退标签分别执行先截断（`<= 64`B，拒空白）后大小写不敏感的全链路安全黑名单过滤（覆盖 10 项 `RESERVED_RESOURCE_ATTRS`、`xdr.*`/`ocsf.*`/`telemetry.sdk.*`/`rasp.*`、过滤器/关联器/运维/单事件属性键）与 4 项 K8s 短别名规范化，跨源合并后再按三档优先级（Tier 0 核心 `k8s.*`/`workload_name` 优先于 Tier 1 与 Tier 2）裁切至每记录最多 `16` 项 / `<= 2,048`B，在不覆盖 `LogRecord.attributes` 既有同名键的前提下提升至 `AgentEvent.attributes`；
  - 对 `xdr.origin_service_name` 实施与 `xdr.origin_hostname` 对等的权威身份覆写语义（直连/自发记录先清除自报值再由 `Resource.attributes["service.name"]` 或 `ProbeRecord.app_name` 权威写入，非 Master 拒绝 `"xdr-master"`；子 Master 中继子树记录清洗原样透传且绝不用中间 Master `Resource` 覆盖）；
  - 全批提升计费（每项叠加 `128`B 双 Map 堆开销且计入 `xdr.origin_service_name`）超 `2 MiB` 或单事件编码后超 `3 MiB`（防 `xdr-spool` 4 MiB 毒丸）时原子返回 `413` / `ResourceExhausted` 并递增 `otlp_batches_rejected_oversized`；
  - 静态/预注册 OTLP 自动绑定（`pending_auto_binds`）仅将过滤后的合法工作负载标签写入 `RegistrationInput.labels`，绝不注入 `keepalive_interval_secs`、`backcheck_port`、`app_port`、`group`、`agent_id`、`master_node_id`、`zone_scope`。
- **网关与 RASP 事件 Schema 增量增强（`crates/xdr-appsec-ffi/src/runtime.rs` + `planes/gateway/guard/src/proxy_{http,fastcgi,mysql}.rs`）**：
  - 在 `record_gateway_event` 与 `maybe_enqueue_event`（及篡改告警）的 `raw_json` 顶层增量输出布尔 `"blocked"`（与既有 `"status"` 共存，与 `xdr-lsm-policy` 对齐）；
  - 为 `record_gateway_event` 增补 `sink_category`（写入 `attributes["sink_category"]` 与 `raw_json["xdr_gateway"]["sink_category"]`），由 HTTP/FastCGI/MySQL 代理显式传入 `"uri_path"` / `"virtual_patch"` / `"sql"` / `"workload_isolation"` / `"protocol_guard"`（未传入时按 `class_uid` 安全回退）；
  - 在 `maybe_enqueue_event`、`record_gateway_event` 及 HTTP/FastCGI/MySQL 网关事件中增量输出 OTel Semantic Conventions 标准属性 `http.request.method`、`url.path`、`client.address`（与既有属性共存，零破坏性兼容）。
- **契约与文档同步**：更新 `openspec/specs/{master-control-and-correlation, app-runtime-protection, gateway-wire-protection}/{spec,design}.md` 与 `docs/protocol.md`。

## Impact

- Affected specs: `control-and-delivery`、`master-control-and-correlation`、`app-runtime-protection`、`gateway-wire-protection`
- Affected code: `crates/xdr-proto/src/otlp.rs`、`master/server/src/conduits/data_otlp.rs`、`master/server/tests/integration.rs`、`crates/xdr-appsec-ffi/src/runtime.rs`、`planes/gateway/guard/src/proxy_{http,fastcgi,mysql}.rs`、`planes/gateway/guard/tests/e2e_gateway.rs`
- Rebuilt artifacts: `target/release/libxdr_appsec_ffi.dylib`、`target/node-addon/xdr_rasp.node`、`planes/app/rasp-go/internal/wasmbridge/xdr_appsec_ffi.wasm`
- Affected docs: `docs/protocol.md`、`docs/research/08-adversarial-reviews-and-remediations.md`
- Compatibility: 100% 向后兼容，所有新增 JSON 字段与 OTel 属性均为纯增量叠加，不修改任何现有键名或 Protobuf 线格式。
