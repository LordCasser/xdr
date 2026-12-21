# Tasks: `add-scoped-policy-receipt-query-and-client-ip-block`

## 1. OpenSpec 立项与 Gate R1 对抗审查
- [x] 编写 `proposal.md`、`design.md`、`tasks.md` 及 5 个受影响能力面的增量 `spec.md`
- [x] 运行 `openspec validate --all` 验证规格格式
- [x] 派遣独立只读 Gate R1 对抗审查子代理审阅提案四件套（14/14），合入全部有效修订并复跑 `openspec validate --all`

## 2. Tier 1 共享核心库实施
- [x] `crates/xdr-proto`：实现 `XDR_GROUP` 解析原语（`GROUP_ENV` / `parse_scope_target_name` / `parse_group_name` / `group_from_env`）与 `PolicyScope` / `PolicyScopeContext` / `parse_policy_scope` / `TrustState::verify_policy_bundle_with_context`，补齐 `wasm32` 与 `--no-default-features` 门禁及单测
- [x] `crates/xdr-appsec-engine`：实现 `ClientIpTrust`、`RequestContext.{peer_ip, client_ip_trust}`、TLV `TAG_PEER_IP (0x0C)` / `TAG_CLIENT_IP_TRUST (0x0D)`、`AppSecPolicy.blocked_client_cidrs`（`<= 4,096`、`O(log N)` 排序合并区间、`::ffff:` 归一化）及 `Engine::check_client_ip` / `check_entry_patches` / `check_entry` 严格可信门控与单测
- [x] `crates/xdr-appsec-ffi`：实现 `RaspConfig.trusted_proxies`、`RaspRuntime` 统一 `TrustedProxyExtractor` 与 `effective_group` 校验（隔离 OTLP `"group"` 及 C1 控制字符）、`verify_policy_bundle_with_context` 端到端作用域验签及 `client_ip_blocklist` 去重/分类映射

## 3. Tier 2 防护面探针实施
- [x] `planes/gateway/guard`：接入 `XDR_GROUP`、单请求单 `Engine` 快照头阶段 `check_client_ip` + 体阶段 `check_entry_patches`、`client_ip_blocklist` 事件分类与端到端测试
- [x] `planes/app/rasp-{python,node,go,java}`：移除盲信 `X-Forwarded-For` 首跳逻辑，上报 `TAG_PEER_IP (0x0C)`，统一 XFF 优先保留与 fail-closed 截断哨兵并透传 `XDR_TRUSTED_PROXIES` / `XDR_GROUP`，更新并扩充四语言回归测试
- [x] `planes/host/agent` & `planes/network/ndr-sensor`：接入 `XDR_GROUP`（含 NDR `https-json` 重启/404 自动重注与 `xdr-agent` `session_changed()`）与 `verify_policy_bundle_with_context`；Linux `xdr-agent` 增补零副作用只读 `Health.imaExecBlockAvailable` 探测位与单测

## 4. Tier 3 控制面与文档更新
- [x] `master/ctl`：`policy-sign` 支持互斥 `--scope-service` / `--scope-group` / `--scope-agent`，`command-sign`/`trust-rotate`/`root-recover` 补齐作用域预检并完善集成测试
- [x] `master/server`：实现 `GET /v1/admin/commands/{id}`、`POST /v1/admin/commands/query`（`BoundedVecWriter` `16 MiB`）、`POST /v1/admin/policy-scopes/clear`（持久化单调清理墓碑 `cleared_scopes`）、`PersistedRolloutStore` 嵌套分作用域持久化与最高版本优先解析、`SubtreeNodeSummary`/`SubtreeRouteEntry` fail-closed 传播 `app_name`/`group` 及子 Master 断线追平，补齐单测与集成测试
- [x] 同步更新 `docs/protocol.md` 与 `docs/architecture.md`

## 5. 产物重编、Gate R2 独立审计与 `v0.1.3` 发布
- [x] 隔离重编 `.dylib`、`target/node-addon/xdr_rasp.node`（`--target-dir target/node-napi-build`）与 `planes/app/rasp-go/internal/wasmbridge/xdr_appsec_ffi.wasm` 并跑通全仓与四语言测试
- [x] 派遣全新双路独立只读 Gate R2 对抗审查子代理逐行审计代码与测试（Scope A 11 项 + Scope B 8 项 = 19/19），修复全部发现并补充对抗回归测试
- [x] 晋升 5 份权威 `openspec/specs/*/spec.md`，登记 Round 13 审查台账，归档变更并提交功能变更
- [x] 执行 `docs/release.md` `v0.1.3` 全仓 7 处锁步改版、二次隔离重编 3 产物、`CHANGELOG.md` 更新、全部 8 项提交前门禁 + 二进制 `version` 自检、中性发布提交与不可变附注标签 `v0.1.3`，并通知对端会话
