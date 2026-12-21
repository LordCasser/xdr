# Change: 新增管理面 OpenC2 回执查询、端到端密码学策略作用域隔离与可信客户端源 IP 阻断（REQ-XDR-1..4）

## Why

随着全栈主机、应用 RASP、协议网关、旁路网络探针与零私钥 `xdr-master` 进入生产联调，SOC / SOAR 响应编排、结构化虚拟补丁灰度与按需拉取式威胁情报（TI）同步暴露出 4 项跨控制面架构需求：

1. **OpenC2 命令回执对账缺口（REQ-XDR-1）**：`xdr-master` 已在 `PersistedRolloutStore.dispatched_commands` 原子持久化每条下发指令及其端侧二阶段回执 `terminal_receipt`（含 `FETCH_ARTIFACT` 的 `sha256`、`raw_bytes`、`uploaded_bytes`、`deduplicated`），但管理通路 `admin_http` 仅有 `POST /v1/admin/commands` 投递接口，缺乏只读查询接口支撑 SOAR 快路径回执与异步对账。
2. **分应用/分组/单探针策略作用域隔离与基线污染修复（REQ-XDR-2）**：当前 `RolloutManager` 在任意 Rollout（含单探针 `scope == agent_id` 或 `target_group`/`ring_targets` 子集）进入 `Completed` 时无条件覆盖全局 `latest_bundles[policy_kind]`，会污染未命中该子集的其他探针；同时端侧 `PolicyBundlePayload.scope` 仅支持 `"fleet"` 与单机 `agent_id`，无法在零私钥 `xdr-master` 模型下防跨服务降级重放并兼容 K8s Pod 重建更换 `agent_id`。此外多级级联（`A -> B -> C -> D`）的 `SubtreeRouteEntry` 尚未携带 `app_name` 与 `group`。
3. **应用/网关层可信客户端源 IP 阻断与 Linux `execblock` 能力可视化（REQ-XDR-3）**：位于 K8s Ingress / 反向代理后的主机 `nftables` 只能看到反代内网地址，需要在 `AppSecPolicy` 新增受 `IpTrust` 严格门控的有界可信客户端 IP/CIDR 阻断集合（`blocked_client_cidrs`）；同时源码审计发现 `rasp-python` / `rasp-node` / `rasp-go` 中间件目前盲信 `X-Forwarded-For` 首跳，必须统一收口至 Tier 1 `TrustedProxyExtractor`（`XDR_TRUSTED_PROXIES`）才能安全启用 IP 阻断。主机侧需在 `Health` 快照增补只读 `imaExecBlockAvailable` 探测位，供上层编排事前感知非 IMA 内核并安全降级。
4. **Pull 模式威胁情报职责边界固化（REQ-XDR-4）**：需在规格层明确重申 `xdr-master` 严守 100% Zero-Key、零外部情报源凭据与零跨隔离网域出站依赖边界，外部 TIP 按需拉取与三平面策略编译/DSSE 签名归属第三层 SOC `Fleet`（或离线 `xdr-ctl`）。

## What Changes

- **Tier 1 `crates/xdr-proto`**：
  - 新增跨探针共享分组环境变量 `XDR_GROUP`（`GROUP_ENV`、`DEFAULT_GROUP = "default"`、`parse_scope_target_name`、`parse_group_name`、`group_from_env`），同步纳入 `docs/protocol.md`；
  - 扩展 `PolicyBundlePayload.scope` 密码学解析与验签原语（`PolicyScope::{Fleet, Agent, Service, Group}`、`PolicyScopeContext`、`parse_policy_scope`、`TrustState::verify_policy_bundle_with_context`），对未知 `<prefix>:`、通配符 `*`、非 `app_policy` 的 `service:*` 以及控制/空白/零宽/BiDi 字符一律 fail-closed 拒绝。
- **Tier 1 `crates/xdr-appsec-engine` & `crates/xdr-appsec-ffi`**：
  - `AppSecPolicy` 新增有界 `blocked_client_cidrs: Vec<String>`（`<= 4,096`，支持 IPv4/IPv6 CIDR 与 `::ffff:a.b.c.d` 归一化，编译期 fail-closed）；
  - `RequestContext` 新增默认 `Untrusted` 的 `client_ip_trust: ClientIpTrust` 与 `peer_ip: String`；TLV 保持 `WIRE_VERSION = 1` 并追加向后兼容可选标签 `TAG_PEER_IP = 0x0C` 与 `TAG_CLIENT_IP_TRUST = 0x0D`；
  - `Engine::check_entry` 仅当 `client_ip_trust ∈ {DirectSocket, TrustedProxy}` 时匹配 `blocked_client_cidrs`（命中按 `mode` 裁决返回 `403` / `would_block`，输出 `OCSF 6003`、`rule_id = "appsec.client_ip_blocked"`、`ioa_id = "IOA-APP-IPBLOCK-001"`、`sink_category = "client_ip_blocklist"`）；
  - `RaspRuntime` 集中托管 `TrustedProxyExtractor`（`RaspConfig.trusted_proxies` / `XDR_TRUSTED_PROXIES`）与 `effective_group`（`XDR_GROUP` / `labels["group"]`，绝不泄露至 OTLP `Resource.attributes`），对 TLV `TAG_PEER_IP` + `X-Forwarded-For` 执行统一从右向左剥离并在无配置反代收到未验 XFF 时上报 `L0` 降级提示。
- **Tier 2 各防护面探针**：
  - `planes/gateway/guard`：传入 `TrustedProxyExtractor` 产出的精确 `client_ip_trust` 与 `peer_ip`，完整保留 `sink_category = "client_ip_blocklist"`，并支持 `XDR_GROUP` 透传；
  - `planes/app/rasp-{python,node,go,java}`：移除 `rasp-python`、`rasp-node`、`rasp-go` 中间件对原始 `X-Forwarded-For` 首跳的盲信，统一上报真实 Socket `peer_ip`（`TAG_PEER_IP`），并在 `rasp-go` / `rasp-node` / `rasp-java` 透传 `XDR_TRUSTED_PROXIES` 与 `XDR_GROUP`；
  - `planes/host/agent` & `planes/network/ndr-sensor`：接入共享 `XDR_GROUP` 与 `verify_policy_bundle_with_context` 端到端作用域验签；Linux `xdr-agent` 在 `Health` 快照增补只读 `imaExecBlockAvailable: bool` 探测位（不改变 `ENABLED[0]`）。
- **Tier 3 `master/ctl` & `master/server`**：
  - `xdr-ctl policy-sign` 支持互斥的 `--scope-service <name>`、`--scope-group <name>`、`--scope-agent <id>`（默认 `"fleet"`）与全量编译预检；
  - `xdr-master` Admin API 新增 `GET /v1/admin/commands/{command_id}`、`POST /v1/admin/commands/query`（`<= 64 KiB`、`1..=256` 规范非零 UUID）与 `POST /v1/admin/policy-scopes/clear`；
  - `RolloutManager` 拆分持久化作用域槽位（嵌套字符串键 `agent_bundles` / `service_bundles` / `group_bundles` / 全局 `latest_bundles`），修复子集发布覆盖全局基线缺陷与完成态内存覆写残留，`SubtreeNodeSummary` / `SubtreeRouteEntry` 跨级传播 `app_name` 与 `group` 支撑多级级联选环与子 Master 持久化。

## Impact

- 影响 OpenSpec 能力面：`control-and-delivery`、`master-control-and-correlation`、`app-runtime-protection`、`gateway-wire-protection`、`response-and-forensics`。
- 100% 向后兼容：保持 `proto/xdr/agent/v1`、TLV `WIRE_VERSION = 1`、`rollouts.json` 持久化格式与所有存量 API/CLI 默认行为平滑兼容，目标发布补丁版本 `v0.1.3`。
