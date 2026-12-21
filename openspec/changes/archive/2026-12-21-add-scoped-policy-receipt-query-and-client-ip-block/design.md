# Design: 管理面命令回执查询、端到端密码学策略作用域隔离与可信源 IP 阻断

## 1. 架构与安全不变量

1. **零私钥与零外部凭据红线（REQ-XDR-4）**：`xdr-master` 永不持有任何签名私钥、永不内置外部 TIP Pull 连接器或外部 API 凭据；外部 TI 拉取、标签组筛选与三平面策略编译（`NetSecPolicy.threat_intel`、`LsmPolicy.networkSets`、`AppSecPolicy.blocked_client_cidrs`）统一在第三层 SOC `Fleet` 或离线 `xdr-ctl` 完成并封装为标准 `PAYLOAD_TYPE_POLICY_BUNDLE` DSSE 信封下发。
2. **端到端密码学作用域防跨服务降级重放（REQ-XDR-2）**：`PolicyBundlePayload.scope` 由离线/托管 `policy_signer` 密码学签入 DSSE 载荷，探针端按本地认证上下文 `PolicyScopeContext { agent_id, service_name, group }` 执行严格 fail-closed 验签；未注册探针在冷启动传空串 `""`（绝不传 `"fleet"`）避免误命中；`TrustRotationPayload.scope` 严格维持仅接受 `"fleet"` 或精确 `agent_id`（绝不开放 `service:`/`group:`）。
3. **版本单调优先与作用域防分裂（Gate R1 `R1-CRIT-02`）**：因全部端侧探针严格执行 `new_version > applied_version` 单调递增，持久化期望策略解析 MUST 在活跃/熔断回滚 `agent_policy_overrides` 之后，对命中的全部持久化槽位（`agent_bundles`、`service_bundles`、`group_bundles`、`latest_bundles`）按**最高 `policy_version` 优先、同版本下最窄作用域（`agent > service > group > fleet`）决胜**，杜绝更高版本紧急全局策略 `v5` 完成后新扩缩 Pod 静默回落至旧版局部策略 `v2`。
4. **严格 `IpTrust` 门控与 O(log N) 防 Fuel DoS（REQ-XDR-3a + Gate R1 `R1-CRIT-01`/`R1-HIGH-01`）**：`AppSecPolicy.blocked_client_cidrs` 编译期去重合并为有序非重叠 IPv4/IPv6 区间表以 `O(log N)` 二分查找（固定有界燃料 `<= 16`），拒绝 `0.0.0.0/0`、`::/0`、`::ffff:0.0.0.0/96`、prefix `< 96` 的 `::ffff:*` 与 `%zone`；所有四语言 RASP 绑定对 `x-forwarded-for` 实施独立优先级保留（免于一般 64 头 / 1 KiB 截断，超限时保留**最右侧**真实反代跳），确保攻击者无法借头填充或超长伪造前缀驱逐真实 `X-Forwarded-For` 绕过阻断。
5. **JSON 持久化、锁顺序与运营键隔离**：`PersistedRolloutStore` 全部持久化分作用域映射使用嵌套字符串键 `BTreeMap<String, BTreeMap<String, DsseDoc>>`（带 `#[serde(default)]` 平滑升级 `v0.1.2`）并严格以规范裸 `<agent_id>` 作 `agent_bundles` 键；`MasterState` 严格遵守先读 `fleet` 并释放锁、再锁 `rollout` 的无嵌套锁序；`RaspConfig.labels` 在 `sanitize_labels` 之前先提取并严格校验大小写不敏感的 `"group"`（拒绝大小写冲突并预留 64 标签配额中的 1 槽），且 `labels_to_resource_extra_attrs` 大小写不敏感剔除 `"group"`。

## 2. 关键模块设计

### 2.1 Tier 1 `crates/xdr-proto`：统一 `XDR_GROUP` 与 `PolicyScope`
- `src/topology.rs`：导出 `GROUP_ENV = "XDR_GROUP"`、`DEFAULT_GROUP = "default"`、`MAX_SCOPE_TARGET_BYTES = 128`、`parse_scope_target_name`（拒绝空串、首尾空白、超 `128`B、`*`、`:`、保留字 `"fleet"`、ASCII/Unicode 空白与控制/零宽/BiDi 字符，允许服务名包含 `/`）、`parse_group_name` 与非 `wasm32` `group_from_env()`。
- `src/trust.rs`：
  - `PolicyScope::{Fleet, Agent(String), Service(String), Group(String)}` 与规范键 `canonical_agent_id()` / `canonical_scope_string()`；
  - `parse_policy_scope(raw, policy_kind)`：拒绝空串/首尾空白；`"fleet"` -> `Fleet`；含 `:` 仅允许 `agent:`/`service:`/`group:` 且目标值经 `parse_scope_target_name` 校验（其他 `<prefix>:` fail-closed 拒收）；`service:<name>` 仅允许 `policy_kind == Some("app_policy")` 或 `None`（校验端另行确认）；裸 `<id>` 经 `parse_scope_target_name` 校验为 `Agent(id)`；
  - `TrustState::verify_policy_bundle_with_context(env, ctx, expected_kind)` 在 `verify_by_key` 与 `key_epoch` 校验之后匹配 `PolicyScope` 与 `PolicyScopeContext`；保留 `verify_policy_bundle(env, agent_id, expected_kind)` 向后兼容（`service_name: None, group: None`，对 `service:*`/`group:*` fail-closed）。

### 2.2 Tier 1 `crates/xdr-appsec-engine` & `crates/xdr-appsec-ffi`
- `crates/xdr-appsec-engine`：
  - `ClientIpTrust { #[default] Untrusted = 0, DirectSocket = 1, TrustedProxy = 2 }`；
  - `RequestContext` 新增 `#[serde(default)] peer_ip: String` 与 `#[serde(default)] client_ip_trust: ClientIpTrust`，`is_present()` 纳入 `!self.peer_ip.is_empty()`；
  - `wire.rs` 保持 `WIRE_VERSION = 1`，新增可选 TLV `TAG_PEER_IP = 0x0C`（UTF-8）与 `TAG_CLIENT_IP_TRUST = 0x0D`（1 字节，非法值解码报错）；
  - `AppSecPolicy` 新增 `#[serde(default)] blocked_client_cidrs: Vec<String>`（`MAX_BLOCKED_CLIENT_CIDRS = 4_096`），`CompiledAppPolicy::compile` 严格校验（拒 `0.0.0.0/0`、`::/0`、`::ffff:0.0.0.0/96`、prefix `< 96` 的 `::ffff:*`、`%zone`、空/非法项）并预合并为排序 IPv4/IPv6 区间表（同时保留代表 CIDR 文本）；
  - `Engine::check_client_ip(&self, req: &RequestContext) -> EvalResult` 独立于 `sinks.virtual_patches`，仅当 `client_ip_trust ∈ {DirectSocket, TrustedProxy}` 时以 `O(log N)` 二分查找匹配（固定消耗 `<= 16` 燃料），命中后以规范 `client_ip` 作为 `exemption_target`（兼顾 `route_prefix` 与 `target_prefix` 豁免）经 `adjudicate` 输出 `rule_id = "appsec.client_ip_blocked"`、`ioa_id = "IOA-APP-IPBLOCK-001"`、`category = "client_ip_blocklist"`、`http_status = 403`、`OCSF 6003`；`Engine::check_entry` 首先调用 `check_client_ip` 再执行虚拟补丁。
- `crates/xdr-appsec-ffi`：
  - `RaspConfig` 新增 `#[serde(default)] trusted_proxies: String`；`RaspRuntime::new` 先于 `sanitize_labels` 提取并校验大小写不敏感 `"group"`（拒绝冲突并预留 64 标签配额中的 1 槽），构造 `TrustedProxyExtractor`（显式字段优先，其次非 `wasm32` `XDR_TRUSTED_PROXIES`）与 `effective_group`（默认 `"default"`），并在 `labels_to_resource_extra_attrs` 大小写不敏感剔除 `"group"`；
  - `eval_tlv` 对全部携带 `RequestContext` 的帧（`CheckEntry` / `EvalLexicalSink` / `ReportVmDetection`）统一执行 `resolve_request_client_ip`：当 `client_ip_trust == Untrusted && !peer_ip.is_empty()` 时，以 `TrustedProxyExtractor` 权威覆写 `client_ip`（解析失败保持 `Untrusted`），仅在 `IpTrust::UntrustedClaim && trusted_proxies.is_empty()`（即内网/回环反代携带 XFF 且未配反代网段）时设置 `degradeReason = "untrusted_xff_proxy_unconfigured"`；
  - `maybe_enqueue_event` 对 `client_ip_blocklist` 使用 `sink_category = "client_ip_blocklist"` 并以命中 `client_ip` 作 `DedupRing` 去重键（防止单个被封扫描器打爆 10,000 个随机 URL 驱逐去重环，也防止不同被封 IP 互相折叠）。

### 2.3 Tier 2 防护面探针接入
- `planes/gateway/guard`（HTTP/1.1 & FastCGI，明确不适用于 MySQL 模式）：
  - `GuardConfig` 保留原始 `trusted_proxies_raw` 与可选 `XDR_GROUP`（仅显式配置时写入 `RaspConfig.labels["group"]`）；
  - HTTP 与 FastCGI 在隔离门控之后、**读取 256 KiB 请求体与发送 `100 Continue` 之前** 先用头阶段 `canonical_route` + `peer_ip` + `client_ip_trust` 调用 `engine.check_client_ip`（防被封 IP 放大网关内存/CPU），同时在 `BlockRequest` 与 `AuditWouldBlock` 上均传播 `verdict.category`（`"client_ip_blocklist"`）并以 `client_ip` 作去重键。
- `planes/app/rasp-{python,node,go,java}`：
  - 所有四语言绑定在通用头上限（`MAX_HEADERS = 64` / Java `1 KiB` & `128 B`）之外对 `x-forwarded-for` 实施独立有界优先保留（最多 `16` 条 / `4 KiB`，超限时截断左侧、保留最右侧真实反代跳）；
  - `rasp-python`、`rasp-node`、`rasp-go` 中间件移除对原始 `X-Forwarded-For` / `X-Real-Ip` 首跳的盲信，上报 Socket `peer_ip`（`TAG_PEER_IP = 0x0C`），`is_present` 纳入 `peer_ip`；
  - `rasp-python`（`native.py`）、`rasp-node`（`register.mjs`）、`rasp-go`（`Config`/`wasmbridge`，同时修复 `Bridge.Health()` 保留 Wasm `healthState`/`degradeReason` 并优先读取 `XDR_HOSTNAME`）、`rasp-java`（`RequestScope` `peerIp`+`clientIpTrust`、`TlvCodec`、`RaspPremain`；Servlet/Filter 自动织入仍维持显式 `RequestScope.builder()` 模式不在本次范围）统一透传 `XDR_TRUSTED_PROXIES` 与 `XDR_GROUP`。
- `planes/host/agent` & `planes/network/ndr-sensor`：
  - 接入 `xdr_proto::group_from_env()`、`RegisterRequest`/`HttpEnrollRequest` `labels["group"]` 与 `verify_policy_bundle_with_context`（含 `planes/host/agent/src/main.rs` `session_changed()`，未注册时传 `agent_id = ""` 而非 `"fleet"`）；
  - Linux `xdr-agent` `Health.imaExecBlockAvailable: bool`（非 Linux 或未开启 `execblock` 固定 `false`）：先执行零副作用 sysfs 预检（`/sys/kernel/security/lsm` 含 `bpf` 且 `/sys/kernel/security/ima` 存在）；若常驻 `SHARED_ENGINE` 已装载则复用其 `PROBE` map，否则仅临时装载并挂载 `probe_hash` 单程序探测 `/proc/self/exe` 后立即卸载释放，绝不在 `ProtectionMode::Disabled` 主机常驻挂载 22 个内核钩子，亦绝不修改 `ENABLED[0]`。

### 2.4 Tier 3 `master/ctl` & `master/server`
- `master/ctl`：`policy-sign` 新增 `--scope-service <name>` 并启用 `--scope-group <name>`，与 `--scope-agent <id>` 三者互斥并全部走 `parse_policy_scope`；`command-sign` 对嵌入式 `bundle_dsse` 增补 `parse_policy_scope` 与 `target_agent_id` 一致性预检。
- `master/server`：
  - `fleet.rs`：`validate_registration_input` 经 `parse_group_name` 校验 `labels["group"]` 并拒绝 `"fleet"` / `:` / `*` / 空白作为 `requested_agent_id`。
  - `admin_http.rs`：
    - `GET /v1/admin/commands/{command_id}`：严格匹配单段非空路径（`/v1/admin/commands/` 或含多余 `/` 返回 `404`；`GET /v1/admin/commands/query` 返回 `405 Method Not Allowed`），经 `validate_command_id` 返回 `400` / `404` / `200`；
    - `POST /v1/admin/commands/query`：`<= 64 KiB`（`413`），`1..=256` 规范 UUID（`400`），去重查询后**先释放 `rollout.lock()` 再序列化 JSON**（`<= 16 MiB` 防响应放大）；
    - `POST /v1/admin/policy-scopes/clear`：`<= 64 KiB`，拒绝清除 `"fleet"`（`400`），目标作用域存在 `InProgress` / `PausedAwaitingQuorum` / `Halted` 灰度时返回 `409 Conflict`，成功返回 `200 OK { "cleared", "scope", "removed_count", "cleared_version" }` 并经认证级联控制信封 `PAYLOAD_TYPE_MASTER_SCOPE_CLEAR` 向下级子 Master 传播清理。
  - `rollout.rs` & `cascade.rs` & `state.rs`：
    - `PersistedRolloutStore` 新增嵌套字符串键映射 `agent_bundles`（上限 `4,096` 规范 `agent_id`）、`service_bundles`（上限 `1,024`）、`group_bundles`（上限 `1,024`），超限拒绝新增并报错；
    - 提交与完成矩阵：拒绝 `Service(svc)` + `target_group != "*"` 及 `Group(g)` + 冲突 `target_group`；显式 `ring_targets` 逐项核验 `(layer, scope, target_group)`；完成态仅 `Fleet && target_group == "*" && ring_targets.is_empty()` 写 `latest_bundles`，`Service(svc) && ring_targets.is_empty()` 写 `service_bundles[svc]`，`Group(g) && ring_targets.is_empty()`（或 `Fleet && target_group == g && ring_targets.is_empty()`）写 `group_bundles[g]`，`Agent(id)` 或非空 `ring_targets` 写对应规范 `agent_bundles[id]`（全部单调 `new_version >= existing_version` 保护），并仅移除匹配该完成灰度 `target_bundle` 的内存 `agent_policy_overrides`；
    - `desired_bundle_for_probe` 按活跃/熔断 `agent_policy_overrides` -> 命中的持久化槽位中**最高 `policy_version` 优先、同版本窄作用域优先**解析；`build_delivery_bundle` 先读 `fleet` 释锁再锁 `rollout`，若 `agent_id` 不在 `fleet` 内则 fail-closed 返回空策略包；
    - `SubtreeNodeSummary` / `SubtreeRouteEntry` 传播清洗后 `app_name` 与 `group`（`entry_changed` 纳入比对，空历史 `group` 归为 `"default"`）；`verify_policy_bundle_preflight_any_kind` 与 `handle_parent_downstream_envelope` 全面支持 `PolicyScope::{Fleet, Service, Group, Agent}` 持久化、清理覆盖与转发，且子 Master 重连注册时父 Master 自动补发当前持久化作用域策略包实现断线追平。

## 3. 被拒方案与权衡
- **拒绝在 `xdr-master` 内置外部 TIP Pull 连接器或新造 `ti-bundle`**：破坏 Zero-Key 与隔离网域单向防火墙边界。
- **拒绝在四语言 RASP 各自实现 CIDR 解析器**：统一由薄语言包以优先保留传 `TAG_PEER_IP` + `X-Forwarded-For`，在 Tier 1 `xdr-appsec-ffi` 调用单一 `TrustedProxyExtractor`。
- **拒绝无条件优先窄作用域忽略版本号**：在端侧单调版本模型下会导致高版本全局紧急补丁后新扩容 Pod 静默回退至旧版局部策略。
