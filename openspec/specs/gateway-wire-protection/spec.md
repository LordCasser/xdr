## Purpose

定义 XDR 独立协议网关防护面（`planes/gateway/guard` / `xdr-gateway-guard`）针对无源码或遗留应用的进程外 HTTP/1.1、FastCGI 与 MySQL/MariaDB 线协议边界防护、反代理链投毒源 IP 提取、抗绕过有界协议帧完整性及复用共享零信任 3×3 控制/数据底座的行为契约。

## Requirements

### Requirement: 独立进程外协议网关防护面与零伪造 Sink 语义边界

系统 SHALL 在 Tier 2 独立防护面 `planes/gateway/guard`（纯 Rust `#![forbid(unsafe_code)]` 二进制 `xdr-gateway-guard`）承载面向遗留或无源码应用的进程外协议代理防护（支持 `http`、`fastcgi` 与 `mysql` 三种运行模式），并与 `planes/app/rasp-*` 进程内 RASP、`planes/host` 及 `planes/network` 保持严格零跨面耦合。网关在 HTTP 与 FastCGI 模式下 MUST 单请求捕获单一 `Engine` 快照，仅基于 `xdr-appsec-engine` 线性有界 DFA 虚拟补丁（`check_entry_patches`）、受 `IpTrust` 严格门控的 `blocked_client_cidrs`（在读取请求体前于头阶段先行调用 `check_client_ip` 判定防体缓冲放大，且仅适用于 HTTP 与 FastCGI 模式、`OCSF 6003`）以及真实请求 URI 路径遍历校验执行判定，SHALL NOT 将未定型的查询/表单/JSON 用户文本拼接进伪造 SQL 或 Shell 命令模板冒充进程内 RASP Sink 判定；真实 SQL 词法判定（`OCSF 6002`）MUST 仅在 `mysql` 线协议模式面对真实 `COM_QUERY` 与 `COM_STMT_PREPARE` 语句时执行。全部网关安全与审计事件 MUST 在 `raw_json` 顶层携带布尔字段 `"blocked"`、在 `attributes` 与 `raw_json.xdr_gateway` 携带规范 `sink_category`（`"uri_path"` / `"virtual_patch"` / `"client_ip_blocklist"` / `"sql"` / `"workload_isolation"` / `"protocol_guard"`，并在 `client_ip_blocklist` 场景下无论阻断还是 `observe_only` 审计均以规范客户端 IP 作突发折叠去重键），并增量输出 OTel Semantic Conventions 标准键 `url.path` 与 `client.address`（其中 HTTP 与具备已解析 HTTP 方法的 FastCGI 事件 MUST 额外输出 `http.request.method`，MySQL 与未解析 FastCGI 帧错误事件不输出非 HTTP 哨兵方法）。

#### Scenario: 含单引号的合法业务文本在 HTTP 网关正常放行而显式虚拟补丁与路径遍历被精准拦截

- **WHEN** `xdr-gateway-guard --mode http` 启用包含路径/参数虚拟补丁的已签名应用策略，先后转发（a）正文含 `"O'Reilly"` 与 `"Don't"` 的合法 POST JSON 请求、（b）命中虚拟补丁特征的 POST JSON / GET 请求，以及（c）包含 `/../../etc/passwd` 的路径遍历请求
- **THEN** 含单引号的合法业务请求无误报返回 `200 OK` 并自动补齐/透传 W3C `traceparent`；命中虚拟补丁与专用 URI 路径遍历校验的恶意请求返回 HTTP `403` 并产出携带顶层 `blocked=true`、规范 `sink_category`（`"virtual_patch"`/`"uri_path"`）及 OTel 标准键（`http.request.method`、`url.path`、`client.address`）的 OCSF `6003` 告警事件（且合法 `//api/health` 与 REST `:cancel` 冒号路径不误报）

#### Scenario: 仅当可信源 IP 命中 `blocked_client_cidrs` 时在读体前阻断而伪造 `X-Forwarded-For` 不触发自封禁

- **WHEN** `xdr-gateway-guard --mode http`（或 `--mode fastcgi`）启用包含 `blocked_client_cidrs = ["198.51.100.0/24"]` 的已签名应用策略，先后收到（a）经 `XDR_TRUSTED_PROXIES` 核验为 `TrustedProxy` 且命中 `198.51.100.0/24` 的带大请求体请求、（b）`observe_only` 或 `AuditOnly` + 强阻断虚拟补丁下的同源可信请求，以及（c）来自未配置反代的内网来源且伪造 `X-Forwarded-For: 198.51.100.99` 的请求
- **THEN** 场景（a）在读取请求体前直接返回 HTTP `403` 并产出携带顶层 `blocked=true`、`rule_id="appsec.client_ip_blocked"`、`sink_category="client_ip_blocklist"` 与 OTel 标准键的 OCSF `6003` 告警事件；场景（b）在 `observe_only` 下放行并产出 `sink_category="client_ip_blocklist"`、`blocked=false` 审计事件，在 `AuditOnly` + 强阻断虚拟补丁下双路留痕并返回 `403`；场景（c）标记为 `Untrusted` 绝不触发客户端 IP 阻断

### Requirement: 反代理链投毒核验与 HTTP/FastCGI/MySQL 抗绕过协议帧完整性

`xdr-gateway-guard` MUST 在三类协议代理中强制实施有界资源控制与抗绕过帧完整性校验：
1. **源 IP 可信提取（HTTP / FastCGI）**：MUST 使用 `crates/xdr-proto` 的 `TrustedProxyExtractor` 按 `XDR_TRUSTED_PROXIES` 跨多条 `X-Forwarded-For` 头（RFC 9110 §5.3）从右向左剥离可信反向代理并标注 `ip_trust`（`direct_socket` / `trusted_proxy` / `untrusted_claim`），SHALL NOT 盲信未校验代理链的 `X-Forwarded-For` 首跳；FastCGI 模式下仅当 TCP `peer_ip` 命中 `XDR_TRUSTED_PROXIES` 时才采信 `REMOTE_ADDR` 作为上游跳；仅当 `XDR_TRUSTED_PROXIES` 未配置且位于内网/回环反代之后收到 `X-Forwarded-For`（或伪造 `REMOTE_ADDR`）时 MUST 隔离未验声明并在健康状态经 `degradeReason` 报告 `L0` 降级提示（已配置 `XDR_TRUSTED_PROXIES` 时隔离未验声明并记入事件属性而不永久拉低集群健康度）；
2. **HTTP 规范化、防走私、有界请求体与并发/超时门控**：MUST 拒绝请求目标中的原始 `'#'` 片段、重复 `Content-Type`、`HTTP/1.0` + `Transfer-Encoding`、冲突的 `Transfer-Encoding` + `Content-Length`、`CONNECT` 与 `Upgrade` 隧道升级并剥离 RFC 9110 逐跳头；对请求路径执行规范化（解码与折叠斜杠/点段写入 `route` 防 `/%61dmin`/`..;` 绕过 `route_prefix`）；对 `POST`/`PUT`/`PATCH` 的表单、`application/json`（含键名遍历）及 `multipart/form-data`（限制分段数并按 lossy UTF-8 提取防 `0xff` 逃逸）按独立查询/体配额与线级增量字节执行有界提取（默认上限 `256 KiB`，防 chunked 绕过）并施加并发连接上限与全路径读写超时（含错误回包超时与非阻塞过载拒绝）；在阻断模式下超过检测体上限、结构提取截断/超深、引擎燃料预算耗尽（`FailOpenBudget`）或非法 JSON MUST fail-closed 返回 HTTP `413`/`400`、关闭连接并记录 `OCSF 6003` 审计事件，在 `observe_only` 模式下审计后以恒定内存流式转发；
3. **FastCGI `FCGI_KEEP_CONN` 多请求完整检测与就绪探针兼容**：MUST 完整拼接分片 `FCGI_PARAMS` 并严格校验 VLQ 编码（畸形 `FCGI_PARAMS` 直接 `400` 并关闭连接绝不透传原始字节），同时覆盖 `REQUEST_URI`/`DOCUMENT_URI`/`SCRIPT_NAME`/`PATH_INFO` 路径检查与 `CONTENT_TYPE` 头提取；对单条 TCP 长连接上的全部顺序 FastCGI 请求（`#1..#N`）逐个执行完整帧解析与检测（同时清除发往上游的 `FCGI_KEEP_CONN` 位防死锁、拒绝交错多路复用 `FCGI_CANT_MPX_CONN`），SHALL NOT 在首个请求后退化为裸流转发，且超出 `FCGI_PARAMS`/`FCGI_STDIN` 有界检测上限或引擎燃料耗尽时在阻断模式下直接返回内联 FastCGI `413`/`403` + `FCGI_END_REQUEST` 并关闭连接防残字节失步；同时对 0 字节 TCP 探活连接静默优雅关闭；
4. **MySQL / MariaDB 线协议抗降级与防超大包绕过**：MUST 在服务端 `HandshakeV10` 握手阶段清除 `CLIENT_COMPRESS`、`CLIENT_SSL`、`CLIENT_ZSTD_COMPRESSION_ALGORITHM`、`CLIENT_QUERY_ATTRIBUTES` 以及 MariaDB 扩展位 `MARIADB_CLIENT_COM_MULTI`，并在客户端 `HandshakeResponse41` / `SSLRequest` 强行置位任一禁用位或缺少 `CLIENT_PROTOCOL_41` 时直接返回 MySQL `ERR_Packet` 并关闭连接；等待多轮认证完成（及非忙等 `COM_CHANGE_USER` 重认证）方进入命令阶段；命令阶段拦截 MariaDB `COM_MULTI (0xfe)` 管道逃逸，对多包（`0xffffff`）命令执行有界重组并以同步写与正确动态包序（`last_seq + 1`）回包；在任何命令分支（含 `observe_only` 超大包流式路径）MUST 优先执行 DSSE 工作负载隔离（`#1290`）；在阻断模式下超出 `max_inspect_packet_bytes`（默认 `4 MiB`）或引擎燃料预算耗尽时返回 MySQL `ERR_Packet`（`#1153`）并关闭连接防流失步，拦截高置信度或 `enforcing` 模式恶意 SQL 时返回内联 `#1142` `ERR_Packet` 且保持连接可用于后续合法查询。

#### Scenario: FastCGI 长连接第二请求、超大填充载荷与 MySQL 压缩/超大包逃逸均被拦截

- **WHEN** 攻击者先后尝试（a）在 `XDR_TRUSTED_PROXIES` 未包含其直连来源时伪造 `X-Forwarded-For: 10.0.0.1`、（b）在 FastCGI `FCGI_KEEP_CONN` 复用连接的第二个请求中发送命中虚拟补丁的载荷或超过上限的填充 `FCGI_STDIN`、（c）向 MySQL 代理发送 `CLIENT_SSL` / `CLIENT_COMPRESS` 握手、MariaDB `COM_MULTI (0xfe)` 或超过 `max_inspect_packet_bytes` 的巨型填充 `COM_QUERY`、（d）发送 55 KiB 注释填充的 `SELECT /* ... */ 1 UNION ALL SELECT password FROM users--`
- **THEN** 伪造的 `X-Forwarded-For` 被拒绝采信；FastCGI 复用连接的第二个恶意请求返回 `403` 且超限填充返回 `413` 并关闭连接；MySQL 代理拒绝 `CLIENT_SSL`/`CLIENT_COMPRESS` 握手、`COM_MULTI` 与超大填充包（`#1153` 并关闭连接），注释填充与高置信度 `UNION ALL SELECT ... --` 返回 `#1142` 且后续合法 `SELECT 1` 在同一连接继续成功

### Requirement: 复用共享零信任 3×3 开放控制与数据平面底座

`xdr-gateway-guard` MUST 直接复用 Tier 1 `xdr-appsec-ffi` 与 `xdr-proto` 硬化底座，原样支持 `grpc` / `https-json` / `static` 三控制模式、`otlp-grpc` / `otlp-http` / `jsonl` 三数据出口、`direct` / `master` 双上行拓扑、严格 mTLS 三件套门控、TUF-lite 密钥轮换与 `trust-state.json` 持久化、落盘二阶段幂等回执与 OTLP `partialSuccess` 校验，SHALL NOT 另起炉灶手写降级版控制循环，SHALL NOT 采信未签名的外层 `workload_isolated` 明文改变流量熔断态，且默认配置文件与证书路径 MUST 全部使用品牌中性路径（`/etc/xdr/...`、`/var/lib/xdr/...`）。

#### Scenario: 仅凭 DSSE 签名 `SET_WORKLOAD_ISOLATION` 触发与解除网关 `503`/MySQL `#1290` 熔断

- **WHEN** 网关收到含 `workload_isolated=true` 明文字段但无签名隔离信封的注册响应，随后收到经本机 `command_signer` 有效签名的 DSSE `SET_WORKLOAD_ISOLATION`（`contain` 后 `allow`）指令
- **THEN** 注册响应中的未签名明文 `workload_isolated=true` 被忽略不触发熔断；有效签名 `contain` 立即使 HTTP/FastCGI 返回 `503`、MySQL 返回 `#1290`（含 `observe_only` 超大包路径），随后 `allow` 恢复正常转发并回传持久化幂等回执
