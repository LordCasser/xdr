## ADDED Requirements

### Requirement: 分层探针身份注册（`ProbeLayer`）与运行时标签上报

系统 SHALL 在注册请求与 HTTP 注册 DTO 中支持携带部署层级（`HOST`、`APPLICATION`、`NETWORK`、`CLOUD`）、运行时类别（如 `python`、`golang`、`jvm`、`nodejs`）、运行时版本、应用服务名称及环境键值标签，使开放控制面能够按防护面与语言运行时精确编排策略，同时对未填写上述可选字段的存量主机探针保持 100% 向后兼容。

#### Scenario: 多语言应用探针携带层级与运行时身份完成注册

- **WHEN** Python 与 Java RASP 探针分别携带 `probe_layer=APPLICATION`、`runtime_kind="python"|"jvm"`、`app_name` 与服务标签发起注册
- **THEN** 线协议与 HTTP/gRPC 注册 DTO 完整保留上述身份元数据，存量未设置该字段的主机探针注册行为不受任何影响

### Requirement: 经 CNCF DSSE v1 签名的应用策略独立版本轴热收敛与工作负载熔断（`APPLY_APP_POLICY` / `SET_WORKLOAD_ISOLATION`）

系统 SHALL 支持通过封装在 CNCF DSSE v1 信封（`application/vnd.xdr.policy-bundle.v1+json` 且 `policy_kind="app_policy"`，或 `application/vnd.xdr.openc2-command.v1+json` 承载的 `update/xdr_app_policy`）中的 `CommandKind::APPLY_APP_POLICY` 独立在线下发应用层安全策略：其单调版本号（`app_policy_version`）MUST 与主机配置版本（`config_version`）及主机内核 LSM 策略版本（`policy_version`）完全正交独立且严格防回滚；原生动态库与 `wasm32` 产物 MUST 均经本机信任根完成 Ed25519 验签后方可无锁原子生效，并拒绝任何未签名、签名无效或版本号不大于当前版本的载荷。系统同时 SHALL 支持经 DSSE 签名的 `CommandKind::SET_WORKLOAD_ISOLATION`（OpenC2 `contain/xdr_workload` 与 `allow/xdr_workload`）开启或解除应用入口流量熔断；主机守护进程收到应用专属指令时 MUST 返回明确 `Unsupported`。

#### Scenario: 应用策略经 DSSE 验签热更新并拒绝旧版回滚与未签名载荷

- **WHEN** 应用层运行时先后收到合法签名的 `app_policy_version=5` DSSE 策略包、篡改载荷字节的伪造策略包以及重放的 `app_policy_version=4` 旧版策略包
- **THEN** 版本 `5` 原子热切换生效并记录已应用版本；伪造与旧版回滚载荷均被验签/单调门禁拒绝，既有生效策略不受扰动
