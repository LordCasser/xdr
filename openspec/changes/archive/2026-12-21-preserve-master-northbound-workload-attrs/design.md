# Design: `xdr-master` 北向工作负载属性保真与网关/RASP 标准事件 Schema 对齐

## 1. `xdr-master` 南向工作负载 `Resource.attributes` 受控保真（`master/server/src/conduits/data_otlp.rs`）

### 1.1 多级级联来源隔离与权威 `xdr.origin_service_name`
- **多跳隔离**：仅当 `!sender_is_submaster || origin_agent_id == resource_agent_id` 时，才从当前 `ResourceLogs.resource.attributes`（以及当 `!sender_is_submaster` 时回退至 `FleetRegistry` 中 `existing_probe.labels` / `existing_probe.app_name` 或同批 `pending_auto_binds` 中 `staged.labels` / `staged.app_name`）提取并提升工作负载标签；当 `sender_is_submaster && origin_agent_id != resource_agent_id`（中继子树记录）时，绝不用当前子 Master 的 `Resource` 覆盖下级工作负载标签。
- **权威 `xdr.origin_service_name`（与 `xdr.origin_hostname` 同级，不可由直连叶探针经 `LogRecord.attributes` 伪造）**：
  - 对直连叶探针与自发记录（`!sender_is_submaster || origin_agent_id == resource_agent_id`）：先从 `attrs`（及 `orig_ev.attributes`）**无条件移除**任何自报 `xdr.origin_service_name`；再从 `rl.resource.attributes`（在 `<= 256` 原始上限内扫描首个键为 `"service.name"` 且清洗后非空的 `StringValue`）解析源服务名（剥离 ASCII 控制字符、修剪并按 UTF-8 字符边界截断至 `<= 128`B），若为空则回退至经同样清洗的 `existing_probe.app_name` / `staged.app_name`；当 `probe_layer != pb::ProbeLayer::Master` 时拒绝 `"xdr-master"`（大小写不敏感）以防叶探针冒充 Master；最终非空时权威覆盖写入 `xdr.origin_service_name`。
  - 对子 Master 中继子树记录（`sender_is_submaster && origin_agent_id != resource_agent_id`）：对入站 `attrs.get("xdr.origin_service_name")` 执行控制字符剥离、修剪与 `<= 128`B 截断；若清洗后为空，或 `probe_layer != pb::ProbeLayer::Master` 且值大小写不敏感等于 `"xdr-master"`，则从 `attrs` 与 `orig_ev.attributes` **移除**该键，否则写回清洗后的值并计入 `batch_promoted_attr_bytes`；同时对中继记录中的其余属性剥离 ASCII 控制字符、剔除非法内嵌的 `RESERVED_RESOURCE_ATTRS`（保留规范 `xdr.origin_*`/`xdr.cascade.*`/`xdr.probe_layer` 等可信控制键）并按非 `xdr.*` 扩展工作负载属性计入 `batch_promoted_attr_bytes`，防止失陷边缘子 Master 借中继绕过清洗或 `2 MiB` 预算门控。

### 1.2 单趟有界提取、先截断后黑名单过滤、跨源规范合并与三档优先级
- **有界原始 `Resource.attributes` 扫描（防 400k 键 CPU DoS）**：每个 `ResourceLogs` 的 `res_attrs.len() > MAX_RAW_RESOURCE_ATTRS (256)` 时立即返回 `StatusCode::PAYLOAD_TOO_LARGE`（递增 `otlp_batches_rejected_oversized`），绝不构造无界中间 `Vec`。
- **确定性 `AnyValue` 值提取**：仅接受 `StringValue`、`IntValue`、`BoolValue` 与有限 `DoubleValue`（跳过 `NaN`/`±inf`、`ArrayValue`、`KvlistValue`、`BytesValue` 与 `None`）；值剥离 ASCII 控制字符、修剪首尾空白并按 UTF-8 字符边界截断至 `<= 256`B；**空值在去重与别名映射前即丢弃**（防止 `("k8s.namespace.name", "")` 遮蔽后续合法值或短别名）。
- **先截断再过滤的统一严格清洗器（同时应用于 `Resource.attributes` 与回退 `existing_probe.labels` / `staged.labels`）**：
  1. 键剥离 ASCII 控制字符、修剪、按 UTF-8 边界截断至 `<= 64`B 并再次修剪；若为空或包含任何 ASCII 空白字符（防截断拼出保留键），直接拒绝；
  2. 计算 `key_lower = key.to_ascii_lowercase()`，命中下列任一条件即**无条件拒绝**：
     - 等于 `xdr_proto::otlp::RESERVED_RESOURCE_ATTRS` 任一项（大小写不敏感）；
     - 具有前缀 `xdr.`、`ocsf.`、`telemetry.sdk.` 或 `rasp.`；
     - 命中扩展安全黑名单（覆盖 `data_otlp`、`filter_pipeline`、`correlator`、`fleet`、`cascade` 与单事件属性全链路敏感键）：
       `lsm_blocked`、`lsm_action`、`lsm_mode`、`lsm_hook`、`policy_integrity_tampered`、`policyintegritytampered`、`policy_version`、`app_protection_mode`、`protection_mode`、`enforcement_action`、`rule_id`、`action`、`mode`、`severity_id`、`activity_name`、`ioa_id`、`detail`、`suppressed_count`、`sink_category`、`app.protocol`、`direction`、`status_id`、`trace_id`、`span_id`、`runtime_kind`、`agent_id`、`master_node_id`、`zone_scope`、`group`、`keepalive_interval_secs`、`backcheck_port`、`app_port`、`http.request.method`、`url.path`、`client.address`、`http.method`、`http.path`、`http.route`、`http_method`、`http_route`、`http_status`、`client.ip`、`client_ip`、`request_id`、`category`、`evidence`、`runtime_dump_id`、`db.system`、`community_id`、`process_guid`、`parent_process_guid`、`username`、`conn_tuple`、`nat_conn_tuple`、`session_uid`、`cgroup_id`、`target_path`、`dropped_events`、`event_kind`、`rollup`；
  3. 对 4 项核心键及短别名统一按 `key_lower` 规范化为小写规范键（`"namespace" | "k8s.namespace.name"` -> `"k8s.namespace.name"`、`"pod_name" | "k8s.pod.name"` -> `"k8s.pod.name"`、`"pod_uid" | "k8s.pod.uid"` -> `"k8s.pod.uid"`、`"workload" | "workload_name"` -> `"workload_name"`），同一来源内规范键优先于短别名（先按 `key_lower` 去重，保留规范键或首个有效非空值）。
- **跨源合并与三档确定性优先级（防 `cloud.*`/`container.*` 挤掉 K8s 核心键）**：
  - 将新鲜 `Resource.attributes` 与回退 `existing_probe.labels` / `staged.labels` 分别按 `key_lower` 规范化为独立映射后，以 `fresh.entry(key_lower).or_insert((k, v))` 合并（保证新鲜 `Resource` 永远胜过过期注册标签，无论别名或大小写变体）；
  - 合并完成后按 `key_lower` 的三档排序再截断至 `<= MAX_PROMOTED_WORKLOAD_ATTRS (16)` 条且单记录累计 `k.len() + v.len() <= MAX_PROMOTED_WORKLOAD_BYTES_PER_RECORD (2,048)`：
    - **Tier 0（核心工作负载归因保证）**：固定顺序 `k8s.namespace.name`、`k8s.pod.name`、`k8s.pod.uid`、`workload_name`，随后按字典序排列其余 `k8s.*` 与 `workload.*`；
    - **Tier 1（标准 OTel 工作负载/基础设施）**：按字典序排列 `service.namespace`、`service.instance.id`、`deployment.*`、`container.*`、`cloud.*`、`app.*`（`app.protocol` 已被黑名单剔除）；
    - **Tier 2（自定义业务标签）**：按字典序排列其余合法标签。

### 1.3 抗堆放大与防 `xdr-spool` 4 MiB 毒丸硬上限
- **单请求记录总数上限**：`MAX_OTLP_RECORDS_PER_REQUEST = 10_000`（Pass 1 累计 `total_records_in_req > 10_000` 立即返回 `StatusCode::PAYLOAD_TOO_LARGE`）。
- **计入双 Map 开销的批提升预算**：每向一条记录实际新增写入任意工作负载属性或 `xdr.origin_service_name`，累计计费 `k.len() + v.len() + PROMOTED_ATTR_ENTRY_OVERHEAD_BYTES (128)`（覆盖 `CorrelatedEvent.attributes` + `orig_ev.attributes` 双 Map 开销）；全批累计超过 `MAX_BATCH_PROMOTED_ATTR_BYTES = 2 * 1024 * 1024`（`2 MiB`）时立即返回 `StatusCode::PAYLOAD_TOO_LARGE`。
- **单事件编码后防毒丸上限**：每条构建完成的 `orig_ev` 校验 `orig_ev.encoded_len() <= MAX_SINGLE_EVENT_BYTES (3 * 1024 * 1024)`，超限返回 `StatusCode::PAYLOAD_TOO_LARGE`。
- **统一度量计数**：`process_otlp_export` 每次返回 `StatusCode::PAYLOAD_TOO_LARGE` 均递增 `state.metrics.otlp_batches_rejected_oversized`，且在 Pass 1 阶段零状态提交。

### 1.4 阶段顺序、不覆盖契约与 OTLP 自动绑定隔离
- 工作负载属性提升通过 `attrs.entry(k).or_insert(v)` 写入 `attrs` 与 `orig_ev.attributes`（绝不覆盖单条 `LogRecord.attributes` 既有同名键），并严格位于 Pass 1b 的 `keepalive`、`watchdog`、`origin_agent_id`、时钟校准、`probe_layer` 与 `action`/`mode`/`rule_id` 提取**之后**。
- `pending_auto_binds` 的 `RegistrationInput.labels` **仅**填充通过全部黑名单、别名规范化与 `<= 16` 条/`64B`/`256B` 约束后的最终工作负载标签；`RegistrationInput.app_name` 保持既有 `auto_layer == pb::ProbeLayer::Application` 门控（仅 `Application` 层级写入经清洗且拒绝非 Master `"xdr-master"` 的 `service.name`，`HOST`/`NETWORK` 层级保持 `""` 以免后续 `Register` 时因 `app_name` 不一致分裂身份）。

### 1.5 Tier 1 `direct`/`master` 北向 Schema 100% 同构（`crates/xdr-proto/src/otlp.rs`）
- 为保障 `AGENTS.md` §1.5 规定的“无论 `direct` 还是 `master` 拓扑，北向交付给 SOC 的事件 Schema 保持 100% 同构”：
  - `event_to_ocsf_jsonl(meta, ev)` 对非 Master 非保活事件在不覆盖既有 `ev.attributes`（大小写不敏感查重）与 `RESERVED_CANONICAL_ATTRS` / `RESERVED_RESOURCE_ATTRS` 的前提下，自动将 `sanitize_extra_attributes(&meta.extra_attributes)` 中非空工作负载属性以及非 Master 来源的 `xdr.origin_service_name`（来自清洗截断至 `<= 128`B 的 `meta.service_name`，拒绝 `"xdr-master"`）写入 `xdr.attributes`，彻底修复 `direct + jsonl` 丢弃 K8s 标签的问题；当 `meta.probe_layer == "master"` 时保持叶探针 `ev.attributes` 原样输出，绝不将 Master 自身 `ResourceMeta` 或 `"xdr-master"` 注入叶事件；
  - `event_to_log_record(meta, ev)` 仅在 `meta.upstream_mode == "direct"` 且非 Master 非保活事件时同步写入上述属性至 `LogRecord.attributes`（`upstream_mode == "master"` 的叶探针南向 OTLP 不在每条 `LogRecord` 重复携带，由 `xdr-master` 单次受控提升，兼顾低线宽与 `direct`/`master` 记录级 100% 同构）。

---

## 2. 网关与 RASP 标准事件 Schema 对齐（`crates/xdr-appsec-ffi` + `planes/gateway/guard`）

1. **顶层布尔 `"blocked"` 对齐**：
   - `RaspRuntime::record_gateway_event` 在 `raw_json` 顶层写入 `"blocked": is_block`（`is_block` 匹配 `"block" | "blocked" | "block_request" | "circuit_isolated" | "deny"`，与 `master/server` `filter_pipeline.rs` 对齐，保留既有 `"status": "blocked"|"audited"`）；
   - `RaspRuntime::maybe_enqueue_event` 在 `raw_json` 顶层写入 `"blocked": result.action.should_block()`（保留既有 `"status"`），`push_integrity_tamper_event` 写入 `"blocked": false`；
   - 与 `crates/xdr-lsm-policy/src/evaluator.rs` 布尔阻断语义（`lsm.blocked`）保持全平面一致。
2. **统一 `sink_category` 分类语义**：
   - `planes/gateway/guard/src/proxy_{http,fastcgi,mysql}.rs` 显式写入 `sink_category`（含 `VerdictAction::CircuitIsolated` 显式标 `"workload_isolation"`）：
     - HTTP / FastCGI：`inspect_http_uri_path` -> `"uri_path"`、`Engine::check_entry` -> `"virtual_patch"`、DSSE 熔断 -> `"workload_isolation"`、协议/帧/超限/燃料预算 -> `"protocol_guard"`；
     - MySQL / MariaDB：`Engine::evaluate_sink(SqlDialect::MySql)` -> `"sql"`、DSSE 熔断 -> `"workload_isolation"`、握手/禁位/`COM_MULTI`/超大包/燃料预算 -> `"protocol_guard"`；
   - `RaspRuntime::record_gateway_event` 在完成全部 `extra_attrs` 清洗后解析 `"sink_category"`（若缺省或清洗后为空，则 `if action_lower == "circuit_isolated" { "workload_isolation" } else { match class_uid { 6002 => "sql", 6003 => "virtual_patch", _ => "protocol_guard" } }`），同步写入 `ev.attributes["sink_category"]`、`raw_json["xdr_gateway"]["sink_category"]` 与 `extra_json`（对齐 `maybe_enqueue_event` 的 `ev.attributes["sink_category"]` 与 `raw_json["xdr_rasp"]["sink_category"]`）。
3. **增量 OTel Semantic Conventions 属性（零破坏性兼容）**：
   - 统一路径剥离函数 `strip_url_query_and_fragment(raw)`（`raw.split(['?', '#']).next().unwrap_or("").trim()`），防止 `?query` 凭据或 `#fragment` 泄漏进 `url.path`；
   - `RaspRuntime::maybe_enqueue_event` 在保留 `client_ip` / `http_method` / `http_route` 的同时，增量输出 `client.address`、`http.request.method`（仅当 `req.method` 非空且非非 HTTP 哨兵值 `"MYSQL"`/`"FASTCGI"`）与 `url.path`（优先剥离后的 `req.path`，为空时回退剥离后的 `route`）；
   - `planes/gateway/guard/src/proxy_{http,fastcgi,mysql}.rs` 保留既有 `http.method` / `http.path` / `http.route` / `client_ip`，并增量输出 `http.request.method`（仅 HTTP 与已解析 HTTP 方法的 FastCGI，跳过 MySQL 与 FastCGI 未解析帧错误哨兵 `"FASTCGI"`）、`url.path`（经 `?`/`#` 剥离的路径或 MySQL 命令路径）与 `client.address`；
   - `RaspRuntime::record_gateway_event` 在完成全部 `extra_attrs` 清洗后再统一执行 OTel SemConv 补全（将缺省或清洗后为空的目标键视作缺失并同步写入 `attributes` 与 `extra_json`）：`http.request.method` <- 非空且非 `"FASTCGI"`/`"MYSQL"` 的 `http.method`/`http_method`，`url.path` <- 经 `?`/`#` 剥离且非空的 `http.path` -> `http.route` -> `http_route`，`client.address` <- 非空的 `client.ip`/`client_ip`。

## 3. 被拒方案对比

| 被拒方案 | 拒绝原因 |
| --- | --- |
| 在 `NorthboundExporter` 中按 `(agent_id, Resource)` 拆分为多个 `ResourceLogs` 导出 | 无法与 `xdr-spool` 统一批帧和 `events_to_otlp_request(&self.meta, events)` 现有契约零成本对齐，且在多级级联 Master 转发场景下每跳都需要维护嵌套 Resource 索引 |
| 直接删除旧 `http_method`/`http.method`/`client_ip`/`status` 字段替换为 OTel 键与 `"blocked"` | 破坏既有四语言 RASP 回归测试、网关测试与下游解析规则；增量共存零破坏且平滑兼容新旧消费者 |
