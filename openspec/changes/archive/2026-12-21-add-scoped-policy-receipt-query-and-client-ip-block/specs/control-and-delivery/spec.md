## ADDED Requirements

### Requirement: 端到端密码学策略作用域绑定（`PolicyBundlePayload.scope`）与统一探针分组标识（`XDR_GROUP`）

系统 SHALL 在 Tier 1 `crates/xdr-proto` 提供唯一权威的策略作用域解析与端到端验签原语（`parse_policy_scope`、`PolicyScope`、`PolicyScopeContext`、`TrustState::verify_policy_bundle_with_context`，兼容 `--no-default-features` 与 `wasm32-unknown-unknown`）以及全仓共享分组环境变量解析函数（`XDR_GROUP` / `GROUP_ENV` / `parse_group_name` / `group_from_env`，缺省为 `"default"`）：
1. **密码学策略作用域语法与 Fail-Closed 校验**：`PolicyBundlePayload.scope` MUST 严格匹配以下四种形态之一，并在 Ed25519 签名与 `key_epoch` 校验通过后由目标探针按本地认证上下文 `PolicyScopeContext { agent_id, service_name, group }` 完成端到端验证（未注册冷启动阶段 `agent_id` MUST 传入空串 `""` 而非 `"fleet"`；`TrustRotationPayload.scope` 严格维持仅接受 `"fleet"` 或精确 `agent_id`）：
   - `"fleet"`：集群全局基线策略，适用于对应 `policy_kind` 的全部探针；
   - `"<agent_id>"` 或 `"agent:<agent_id>"`：单探针精确覆写，仅当目标值与本机非空 `agent_id` 精确一致时通过；
   - `"service:<service_name>"`：应用/协议网关服务级策略，MUST 仅允许 `policy_kind == "app_policy"`（主机 `lsm_policy`/`agent_config` 与网络 `network_policy` 探针 MUST fail-closed 拒绝），仅当本机应用/网关服务名与 `<service_name>` 精确一致时通过，天然兼容容器重建更换 `agent_id` 并防止失陷中间节点跨服务重放降级策略；
   - `"group:<group_name>"`：分组级策略，仅当本机有效分组与 `<group_name>` 精确一致时通过；
   任何空串、含首尾空白、长度超过 `128` 字节、目标值为保留字 `"fleet"`、包含通配符 `*`、ASCII/Unicode 空白或控制/零宽/BiDi 字符、目标段内含额外 `:` 或未识别 `<prefix>:` 的作用域字符串 MUST 一律 fail-closed 拒绝，SHALL NOT 静默降级为裸 `agent_id`；
2. **跨探针统一 `XDR_GROUP` 解析与 OTLP 运营键隔离**：主机探针（`xdr-agent`，含 `session_changed()` 重连对账）、网络传感器（`xdr-ndr-sensor`）、应用运行时（`xdr-appsec-ffi`）与协议网关（`xdr-gateway-guard`）MUST 统一通过 `crates/xdr-proto` 校验 `XDR_GROUP`（及 `RaspConfig.labels` 中大小写不敏感的 `"group"` 键，须在一般清洗与 64 标签截断之前完成原始值校验并拒绝大小写冲突、预留 64 标签配额中的 1 槽），非法配置启动即 fail-closed 报错；显式配置的分组 MUST 经控制面注册 `labels["group"]` 上报至 `xdr-master`，同时 MUST 大小写不敏感地排除出数据面 OTLP `Resource.attributes` 工作负载提升集合，避免控制面运营分组键污染北向工作负载归因属性。

#### Scenario: `service:<name>` 与 `group:<name>` 策略包经端侧验签精准匹配并拒绝跨服务/未知前缀重放

- **WHEN** `policy_signer` 分别签发 `scope="service:crm/espocrm"`（`app_policy`）、`scope="group:dmz-web"`（`lsm_policy`）以及非法 `scope="servce:crm/espocrm"`、`scope="agent:fleet"`、`scope="group:*"` 与 `policy_kind="lsm_policy"` 下带 `scope="service:crm/espocrm"` 的 DSSE 策略包，交由本机上下文为 `service_name="crm/espocrm"`、`service_name="payments-api"` 与 `group="dmz-web"` 的探针校验
- **THEN** `crm/espocrm`（即便 Pod 重建更换了新 `agent_id`）通过 `service:crm/espocrm` 验签而 `payments-api` 拒绝之；`group="dmz-web"` 主机探针通过 `group:dmz-web` 验签而 `"default"` 组主机拒绝之；所有未知前缀、保留字 `agent:fleet`、通配符或非 `app_policy` 的 `service:*` 载荷均在解析阶段 fail-closed 拒绝

#### Scenario: 非法 `XDR_GROUP` 或 `labels["GROUP"]` 启动即拒收且合法分组不泄露至 OTLP 工作负载属性

- **WHEN** 分别配置 `XDR_GROUP="prod*\n"`、`RaspConfig.labels` 同时含 `"group"` 与 `"GROUP"` 冲突键、以及合法 `XDR_GROUP="dmz-web"`（含 64 个其他标签场景）启动应用/网关/主机/网络探针
- **THEN** 非法或冲突分组在启动阶段立即 fail-closed 返回错误；合法 `XDR_GROUP="dmz-web"` 同步写入控制面注册 `labels["group"]`（总标签数不超过 `64`）与本机 `PolicyScopeContext.group`，且不出现在 `RaspRuntime::resource_meta().extra_attributes` 中
