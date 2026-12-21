## MODIFIED Requirements

### Requirement: 分层探针身份注册（`ProbeLayer`）与运行时标签上报

系统 SHALL 在注册请求与 HTTP 注册 DTO 中支持携带部署层级（`HOST`、`APPLICATION`、`NETWORK`、`CLOUD`）、运行时类别（如 `python`、`golang`、`jvm`、`nodejs`、`gateway-http`、`gateway-fastcgi`、`gateway-mysql`）、运行时版本、应用服务名称及环境键值标签，使开放控制面能够按防护面与语言运行时精确编排策略，同时对未填写上述可选字段的存量主机探针保持 100% 向后兼容。其中：
1. `POLICY_KIND_AGENT_CONFIG` 灰度发布与策略下发目标 MUST 仅匹配主机/云原生宿主层级（`HOST`、`CLOUD` 或存量 `UNSPECIFIED`），SHALL NOT 将 `APPLICATION`、`NETWORK` 或 `MASTER` 探针计入主机配置灰度分母；
2. 全仓共享主机名环境变量 `XDR_HOSTNAME` MUST 在 Tier 1 `crates/xdr-proto` 提供唯一带 ASCII 控制字符清洗与 `<= 253` 字节有界截断的解析函数（`resolve_effective_hostname`），由主机、网络、应用/网关与 Master 节点在控制面注册与数据面 OTLP `Resource.attributes["host.name"]` 中统一调用，确保同一探针在控制面与数据面绝不发生主机名身份分裂；
3. 共享反代信任链环境变量 `XDR_TRUSTED_PROXIES` MUST 在 Tier 1 `crates/xdr-proto` 提供唯一纯 Rust 从右向左 CIDR 剥离提取器（`TrustedProxyExtractor`，遵循 RFC 9110 §5.3 跨多条 `X-Forwarded-For` 头处理，支持 `ipv4:port`/`[ipv6]:port` 与 `::ffff:` 归一化，对 `%zone`/空片段/畸形跳 fail-closed，最多扫描 `64` 跳），输出规范化 `IpTrust`（`direct_socket` / `trusted_proxy` / `untrusted_claim` 及 `<= 256`B 清洗后的 `untrusted_xff_claim`）供应用与网关面复用；
4. `ResourceMeta` MUST 支持附加经过保留键保护与体积限额（最多 `64` 项、键 `<= 128`B、值 `<= 512`B）的非核心资源属性（如 `k8s.namespace.name`、`k8s.pod.name`、`k8s.pod.uid`、`workload_name`），确保应用与网关探针的 K8s 工作负载归因标签在 OTLP 导出中完整保留且绝不覆盖核心 `xdr.agent.id`/`xdr.agent_id`/`host.id` 身份键。

#### Scenario: 多语言应用探针携带层级与运行时身份完成注册

- **WHEN** Python 与 Java RASP 探针分别携带 `probe_layer=APPLICATION`、`runtime_kind="python"|"jvm"`、`app_name` 与服务标签发起注册
- **THEN** 线协议与 HTTP/gRPC 注册 DTO 完整保留上述身份元数据，存量未设置该字段的主机探针注册行为不受任何影响

#### Scenario: 多语言应用与网关探针携带统一主机名与 K8s 标签完成注册且不污染主机配置灰度

- **WHEN** `XDR_HOSTNAME="node-zone-a\n"` 配置在主机、NDR、应用/网关与 Master 节点上，应用与网关探针同时携带 `probe_layer=APPLICATION` 与 `k8s.namespace.name`/`k8s.pod.name` 标签注册，且 Master 创建针对 `POLICY_KIND_AGENT_CONFIG` 的分环灰度发布
- **THEN** 全部组件的控制面注册与 OTLP `Resource.attributes["host.name"]` 一致输出清洗后的 `"node-zone-a"`；应用与网关探针的 K8s 标签透传至注册与 OTLP 资源属性（且不覆盖 `xdr.agent.id`）；`POLICY_KIND_AGENT_CONFIG` 仅匹配 `HOST`/`CLOUD` 探针而排除 `APPLICATION`/`NETWORK`/`MASTER`
