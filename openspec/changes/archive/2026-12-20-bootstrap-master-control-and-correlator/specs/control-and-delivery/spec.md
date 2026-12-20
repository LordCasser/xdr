## ADDED Requirements

### Requirement: 经 Master 中继时的端到端 DSSE 零降级保真、mTLS 身份绑定与分离通道接入

当探针配置 `XDR_UPSTREAM_MODE=master` 并分别指向 `xdr-master` 的独立数据端点（`XDR_OTLP_ENDPOINT`）与控制端点（`XDR_CONTROL_ENDPOINT`）时：
1. `xdr-master` MUST 在启用 mTLS 时校验并绑定客户端证书指纹与 `agent_id`，逐字节原样转发经完整加密预检的 CNCF DSSE v1 `DsseEnvelope` / `DsseDoc` 信封，SHALL NOT 剥离签名、降级验签或向探针注入未签名策略；
2. 应用层运行时（`xdr-appsec-ffi`）在控制通路接收集群作用域 `PAYLOAD_TYPE_POLICY_BUNDLE`（`policy_kind = "app_policy"`）信封时 MUST 与主机探针一致完成端到端验签并单调热切换，使零私钥 `xdr-master` 可跨全层级无私密热推策略；
3. 控制面终端执行结果 MUST 通过原子持久化二阶段回执对账（`ReportCommandResult` / `/v1/xdr/receipts`）明确确认销账。

#### Scenario: 零私钥 `xdr-master` 原样中继离线签名策略包至主机与 RASP 探针并完成二阶段回执对账

- **WHEN** 未加载私钥但载入公钥 `TrustState` 的 `xdr-master` 收到 `xdr-ctl` 离线签发的 `lsm_policy` / `app_policy` / `openc2-command` DSSE 信封并经控制通路派发给通过 mTLS 证书身份绑定的探针
- **THEN** 主机与 RASP 探针均使用本地固定公钥通过原始字节验签并生效，回传回执后 `xdr-master` 原子持久化并返回明确确认（`CommandResultAck` / `acked_command_ids`）

### Requirement: 级联 Master 注册层级（`PROBE_LAYER_MASTER`）与端侧可配置零事件保活周期（`XDR_KEEPALIVE_INTERVAL_SECS`）

系统 SHALL 在 `ProbeLayer` 中支持 `PROBE_LAYER_MASTER = 5` 以承载多级 Master 级联注册，并要求所有端侧探针与级联 Master 统一支持环境变量 `XDR_KEEPALIVE_INTERVAL_SECS`（默认 `1800` 秒 = 30 分钟，合法范围 `1..=86400`，显式配置 `0` 或非法值时启动 MUST fail-closed 报错拒绝）：当数据通路空闲时长达到配置周期（含 `±10%` 抖动）时，探针与中间 Master MUST 主动发送标记 `xdr.keepalive = "true"` 与 `xdr.event_kind = "keepalive"` 的轻量保活记录，确保零安全事件期间双通路看门狗活性持续可测。

#### Scenario: 非法 `XDR_KEEPALIVE_INTERVAL_SECS` 启动即拒绝且合法周期在零事件下定时发送数据保活

- **WHEN** 分别以 `XDR_KEEPALIVE_INTERVAL_SECS=0`（或非数字）以及 `XDR_KEEPALIVE_INTERVAL_SECS=2` 启动探针并在零业务事件期间观察出口
- **THEN** 非法或 `0` 配置在启动期立即 fail-closed 返回错误；合法周期在无业务事件时按周期发出带 `xdr.keepalive=true` 的标准保活记录
