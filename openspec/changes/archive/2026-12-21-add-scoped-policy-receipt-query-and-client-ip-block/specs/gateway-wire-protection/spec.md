## MODIFIED Requirements

### Requirement: 独立进程外协议网关防护面与零伪造 Sink 语义边界

系统 SHALL 在 Tier 2 独立防护面 `planes/gateway/guard`（纯 Rust `#![forbid(unsafe_code)]` 二进制 `xdr-gateway-guard`）承载面向遗留或无源码应用的进程外协议代理防护（支持 `http`、`fastcgi` 与 `mysql` 三种运行模式），并与 `planes/app/rasp-*` 进程内 RASP、`planes/host` 及 `planes/network` 保持严格零跨面耦合。网关在 HTTP 与 FastCGI 模式下 MUST 仅基于 `xdr-appsec-engine` 线性有界 DFA 虚拟补丁、受 `IpTrust` 严格门控的 `blocked_client_cidrs`（在读取请求体前于头阶段先行前置判定防体缓冲放大，且仅适用于 HTTP 与 FastCGI 模式、`OCSF 6003`）以及真实请求 URI 路径遍历校验执行判定，SHALL NOT 将未定型的查询/表单/JSON 用户文本拼接进伪造 SQL 或 Shell 命令模板冒充进程内 RASP Sink 判定；真实 SQL 词法判定（`OCSF 6002`）MUST 仅在 `mysql` 线协议模式面对真实 `COM_QUERY` 与 `COM_STMT_PREPARE` 语句时执行。全部网关安全与审计事件 MUST 在 `raw_json` 顶层携带布尔字段 `"blocked"`、在 `attributes` 与 `raw_json.xdr_gateway` 携带规范 `sink_category`（`"uri_path"` / `"virtual_patch"` / `"client_ip_blocklist"` / `"sql"` / `"workload_isolation"` / `"protocol_guard"`，并在 `client_ip_blocklist` 场景下无论阻断还是 `observe_only` 审计均以规范客户端 IP 作突发折叠去重键），并增量输出 OTel Semantic Conventions 标准键 `url.path` 与 `client.address`（其中 HTTP 与具备已解析 HTTP 方法的 FastCGI 事件 MUST 额外输出 `http.request.method`，MySQL 与未解析 FastCGI 帧错误事件不输出非 HTTP 哨兵方法）。

#### Scenario: 含单引号的合法业务文本在 HTTP 网关正常放行而显式虚拟补丁与路径遍历被精准拦截

- **WHEN** `xdr-gateway-guard --mode http` 启用包含路径/参数虚拟补丁的已签名应用策略，先后转发（a）正文含 `"O'Reilly"` 与 `"Don't"` 的合法 POST JSON 请求、（b）命中虚拟补丁特征的 POST JSON / GET 请求，以及（c）包含 `/../../etc/passwd` 的路径遍历请求
- **THEN** 含单引号的合法业务请求无误报返回 `200 OK` 并自动补齐/透传 W3C `traceparent`；命中虚拟补丁与专用 URI 路径遍历校验的恶意请求返回 HTTP `403` 并产出携带顶层 `blocked=true`、规范 `sink_category`（`"virtual_patch"`/`"uri_path"`）及 OTel 标准键（`http.request.method`、`url.path`、`client.address`）的 OCSF `6003` 告警事件（且合法 `//api/health` 与 REST `:cancel` 冒号路径不误报）

#### Scenario: 仅当可信源 IP 命中 `blocked_client_cidrs` 时在读体前阻断而伪造 `X-Forwarded-For` 不触发自封禁

- **WHEN** `xdr-gateway-guard --mode http`（或 `--mode fastcgi`）启用包含 `blocked_client_cidrs = ["198.51.100.0/24"]` 的已签名应用策略，先后收到（a）经 `XDR_TRUSTED_PROXIES` 核验为 `TrustedProxy` 且命中 `198.51.100.0/24` 的带大请求体请求、（b）`observe_only` 下同源可信请求，以及（c）来自未配置反代的内网来源且伪造 `X-Forwarded-For: 198.51.100.99` 的请求
- **THEN** 场景（a）在读取请求体前直接返回 HTTP `403` 并产出携带顶层 `blocked=true`、`rule_id="appsec.client_ip_blocked"`、`sink_category="client_ip_blocklist"` 与 OTel 标准键的 OCSF `6003` 告警事件；场景（b）放行并产出 `sink_category="client_ip_blocklist"`、`blocked=false` 的 `would_block` 审计事件；场景（c）标记为 `Untrusted` 绝不触发客户端 IP 阻断
