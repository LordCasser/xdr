## Purpose

定义 XDR 应用层多语言进程内运行时防护（`planes/app/rasp-{python,go,java,node}`）及其共享纯 Rust 多方言/字节码判定内核（`crates/xdr-appsec-engine`）与统一跨语言开放协议运行时（`crates/xdr-appsec-ffi`）的行为契约。

## Requirements

### Requirement: 纯 Rust 多方言词法、字节码解析、确定性 Fuel 预算与业务优先 Fail-Open 熔断

系统 SHALL 在零 `unsafe`（`#![forbid(unsafe_code)]`）纯 Rust 判定内核中实现线性时间复杂度的多方言词法分析器、二进制格式扫描器与有界 DFA 虚拟补丁引擎，覆盖：
1. 多方言（`Ansi` / `MySql` / `Postgres` / `Sqlite` / `Mssql`）SQL 词法状态机与请求输入污点边界对齐（区分参数化查询与字符串拼接造成的词元结构破坏，并覆盖 `ORDER BY` / `GROUP BY` 非参数化标识符槽位）；
2. OS Shell 管道/子命令注入与直传 `execve(argv[])` 高危标志位参数注入；
3. 有界双层 URL/UTF-8 解码规范化路径穿越、归档解压穿越（Zip-Slip）与高危系统文件读写；
4. DNS 解析后真实目标 IPv4/IPv6（含 `::ffff:0:0/96` 解包）SSRF 与云元数据地址（`169.254.169.254`、`100.100.100.200`、`fd00:ec2::254`）拦截；
5. 二进制格式静态解剖：JVM `0xCAFEBABE` `.class` 常量池/父类/接口表内存马分析器与 Python `Pickle` 操作码流扫描器；
6. `aho-corasick` 预筛与 `regex-automata` 线性时间有界 DFA 虚拟补丁，SHALL NOT 使用存在指数回溯风险的正则引擎。

单次评估 MUST 受引擎内确定性步数燃料预算（`Fuel`）硬约束（在原生与 `wasm32` 目标上具备一致上界，不依赖高频宿主墙钟系统调用）；当输入超界或燃料耗尽时，引擎 MUST 立即中止求值并放行该次业务请求（Fail-Open），同时递增预算超限指标并在健康快照中将应用防护状态如实报告为 `degraded`。跨语言 FFI / JNI / Node-API / Wasm 边界 MUST 使用 `catch_unwind` 防护，严禁底层异常传播崩溃宿主业务进程。

#### Scenario: 正常参数化查询含 SQL 特征串放行而拼接注入被拦、畸形超长输入触发 Fuel 预算 Fail-Open

- **WHEN** 同一应用实例先后执行（a）将 `' OR 1=1 --` 作为参数化占位符绑定的合法查询、（b）把用户输入直接拼接进 SQL 条件或 `ORDER BY` 子句的注入查询，以及（c）耗尽单次 `Fuel` 步数预算的极端畸形超大载荷
- **THEN** 合法参数化查询正常放行不误报；拼接注入查询被精准拦截并返回请求级拒绝；触发 `Fuel` 上限的极端载荷立即 Fail-Open 放行、不崩溃宿主进程并使健康快照标记 `degraded`

### Requirement: 双向紧凑二进制 TLV 裁决协议与四语言深度 VM 原生语义检测

系统 SHALL 提供零 JSON 分配的双向紧凑二进制 TLV 协议与固定字节裁决结构，同时支持“通用词法/字节码送 Rust 内核判定（`EvalLexicalSink`）”与“各语言 VM 原生检测器确证后交由统一策略裁决与上报（`ReportVmDetection`）”两条路径。四个语言探针 MUST 结合自身运行时对象图、反射继承链、实时调用栈或编译期分析提供原生深度防护：
1. `rasp-java`：支持 `ObjectInputStream` 类继承链与 `StackWalker` 调用栈反序列化 Gadget 链检测、JNDI 远程 codebase 与本地 `BeanFactory`/`ELProcessor` 拦截、SpEL/OGNL/EL 表达式调用栈联动反射阻断、无磁盘 `CodeSource` 动态 `.class` 字节码扫描/转储与运行期 Servlet/Filter/Spring 路由内存马拦截，以及 XML 解析器工厂 XXE 自动加固；
2. `rasp-python`：支持 `Unpickler.find_class` 与操作码流双重 Pickle 防护、`yaml.load` 非安全加载器拦截、请求期污点驱动 `eval`/`exec` 与 Jinja2 SSTI 危险属性链拦截、运行期动态路由内存马检测、XML XXE 防护与 PEP 578 `sys.addaudithook` 兜底；
3. `rasp-node`：同时兼容现代 ESM（`module.register()` 与 `diagnostics_channel`）与 CommonJS，提供 V8 原型链污染双层防护（入站 `__proto__`/`constructor.prototype` 递归扫描 + `Object.prototype` 高危 Gadget 属性哨兵）、请求期 `vm`/动态函数拦截与运行期中间件栈内存马检测；
4. `rasp-go`：保持 100% `CGO_ENABLED=0` 并以 `wazero` 解释器模式（零 `PROT_EXEC` JIT 页，不与主机 `BPF-LSM` `file_mprotect` 冲突）执行同源 `.wasm` 判定内核，提供编译期 `-toolexec` AST 常量证明织入器、`net.Dialer.Control` 建连前真实 IP SSRF 拦截与 `archive/zip`/`tar` Zip-Slip 拦截。

#### Scenario: 四语言原生 VM 专属攻击在运行期内被精准识别并统一按策略档位裁决上报

- **WHEN** Java 进程加载伪装为普通业务名但无磁盘 `CodeSource` 且实现 `Filter` 并调用 `ProcessBuilder` 的动态 `.class` 字节码、Python 进程解析含 `posix.system` 操作码的 Pickle 载荷、Node.js 进程遭受 `Object.prototype.shell` 原型链污染后触发 `child_process`，以及 Go 进程发起解析后指向 `169.254.169.254` 的 HTTP 请求
- **THEN** 四个探针均在不终止宿主工作进程的前提下精准拦截当前违规请求（或按 `observe_only` 放行并标记 `would_block`），并经统一底座产出携带完整上下文与规则标识的 `Critical` 级 OCSF `6002` 安全事件

### Requirement: 请求入口因果绑定、三档防护运行模式与工作负载入口流量熔断

系统 SHALL 在应用请求入口（WSGI/ASGI、`net/http`、Servlet、`node:http`）提取外部源地址、路由、参数与 W3C `traceparent`（`trace_id`/`span_id`）绑定至并发安全的请求上下文（`contextvars` / `context.Context` / 虚拟线程友好容器 / `AsyncLocalStorage`），并在所有语言探针上统一执行三档防护模式（`observe_only`、`compatible`、`enforcing`）与工作负载入口流量熔断（`workload_isolated=true` 时入口直接短路返回 HTTP `503`，同时保持控制与健康通道畅通）。阻断违规请求时 MUST 仅中止当前单次请求（抛出受控安全异常或返回 HTTP `403`），SHALL NOT 影响同一进程内并行的其他正常请求。

#### Scenario: 试运行模式热切强阻断与工作负载熔断且不影响并发正常请求

- **WHEN** 应用探针先在 `observe_only` 下处理恶意请求，再通过合法签名 DSSE 策略包热切换至 `enforcing` 并行处理一条恶意请求与一条正常请求，随后激活 `workload_isolated=true`
- **THEN** `observe_only` 期间放行并产出 `would_block` 事件；`enforcing` 下仅恶意请求被返回 `403`/阻断异常而并发正常请求顺利完成；开启熔断后外部业务请求在入口即返回 `503`

### Requirement: 严格跨面解耦的独立开放协议传输与突发折叠

应用层探针 SHALL 与主机防护面守护进程保持 100% 运行期解耦，SHALL NOT 依赖任何私有宿主机本机 Socket 代理即可独立运行。统一运行时底座 MUST 原生支持标准开放数据出口（`otlp-http`、`otlp-grpc`、`jsonl`）与三模开放控制面（`static`、`https-json`、`grpc`），内置 60 秒 `(rule_or_detector_id, route, sink)` 突发告警折叠去重环（首条命中立即以 `Critical` 优先级上报，窗口内重复命中只累计抑制计数），并在本地持久化策略场景下于冷启动时强制复验原始 DSSE 签名。所产安全事件的 `raw_json` 顶层 MUST 包含与主机内核引擎一致的布尔字段 `"blocked"`（与既有 `"status"` 共存），并在请求上下文可用时于 `LogRecord.attributes` 中保留 `sink_category` 及增量输出经控制字符清洗与长度收界的 OTel Semantic Conventions 标准键（`http.request.method`、`url.path`、`client.address`）。

#### Scenario: 无宿主机代理的独立容器环境直接完成 DSSE 策略加载与 OCSF 事件导出

- **WHEN** 未安装任何主机守护进程的容器内业务服务加载任一语言 RASP 探针，并配置本地已签名的 `static` DSSE 应用策略文件与 `jsonl`/`otlp-http` 出口
- **THEN** 探针启动即验签激活策略（拒绝篡改或未签名策略），命中攻击时按 60s 突发折叠产出带 `trace_id`、`raw_json.blocked` 布尔值、`sink_category` 与 OTel 标准键（`http.request.method`、`url.path`、`client.address`）的标准 OCSF `6002` 事件，全程零跨面宿主依赖

### Requirement: 严格 `IpTrust` 门控的可信客户端源 IP/CIDR 阻断与共享代理信任链收口

系统 SHALL 在 `AppSecPolicy` 中提供有界可信客户端 IP/CIDR 阻断集合（`blocked_client_cidrs`，上限 `4,096` 条，支持规范 IPv4/IPv6 CIDR 与单 IP 并自动归一化 `::ffff:a.b.c.d`，编译期 fail-closed 拒绝超限、空/非法项、`%zone` 以及全网通配 `0.0.0.0/0`、`::/0`、拆分全 IPv4/原生 IPv6 空间、`::ffff:0.0.0.0/96` 或 `prefix < 96` 的 `::ffff:*`，并预合并为排序区间表保证 `O(log N)` 查找与固定有界燃料 `<= 16`），并在 `crates/xdr-appsec-engine` 与 `crates/xdr-appsec-ffi` 强制实施严格 `ClientIpTrust` 门控，杜绝伪造 `X-Forwarded-For` 诱导自封禁 DoS 与头填充驱逐绕过：
1. **默认不可信门控、防 `AuditOnly` 遮蔽虚拟补丁与二进制 TLV 兼容扩展**：`RequestContext` MUST 携带默认值为 `ClientIpTrust::Untrusted` 的 `client_ip_trust` 与 `peer_ip` 字段（`is_present()` 须包含 `peer_ip`）；紧凑二进制 TLV 保持 `WIRE_VERSION = 1` 不变，新增向后兼容可选标签 `TAG_PEER_IP = 0x0C` 与 `TAG_CLIENT_IP_TRUST = 0x0D`。`Engine::check_client_ip`（及 `Engine::check_entry`）MUST 独立于 `sinks.virtual_patches` 开关，且仅当 `client_ip_trust ∈ {DirectSocket, TrustedProxy}` 时才评估 `blocked_client_cidrs`，对 `ClientIpTrust::Untrusted` 一律跳过 IP 阻断；当 IP 阻断被配置为 `AuditOnly`（或 `observe_only`）返回 `AuditWouldBlock` 时，`Engine::check_entry` 与 `RaspRuntime::eval_tlv` MUST 继续评估 `check_entry_patches` 并在虚拟补丁触发强阻断时返回阻断裁决且双路留痕，绝不因 `AuditOnly` 旁路阻断型虚拟补丁；命中后按精确 IP / CIDR / 带边界分隔符前缀（`.`/`:`）支持 `ExemptionRule.target_prefix` 与 `route_prefix` 及 `detector_modes` 细粒度治理，产出 `OCSF 6003` 事件（顶层 `raw_json.blocked = true|false`、`rule_id = "appsec.client_ip_blocked"`、`ioa_id = "IOA-APP-IPBLOCK-001"`、`sink_category = "client_ip_blocklist"`，并以规范客户端 IP 作为 60s 突发折叠去重键防随机 URL 扫描驱逐）；
2. **四语言 RASP 代理信任链统一收口与 `X-Forwarded-For` 优先防驱逐**：`rasp-python`、`rasp-node` 与 `rasp-go` HTTP 中间件 SHALL NOT 盲信原始 `X-Forwarded-For` 或 `X-Real-Ip` 首跳，MUST 上报真实 Socket 对端 IP（经 `TAG_PEER_IP = 0x0C`）与原始请求头至共享 `RaspRuntime`；全部四语言 RASP 绑定（Python / Go / Node / Java）MUST 对 `x-forwarded-for` 实施独立于一般头数量上限（`64`）与 Java `1 KiB`/`128 B` 通用截断的有界优先保留（最多 `16` 条 / `4 KiB`，先剥离尾随 ASCII OWS，超限时按逗号边界截断左侧保留最右侧真实反代跳，绝不切裂单 IP 中间字节：旧头不适配则丢弃、最新头超界则输出不可解析哨兵 `_xdr_xff_truncated_` 强制 fail-closed 至 `UntrustedClaim`）；`RaspRuntime::eval_tlv` MUST 对全部携带请求上下文的操作码（`CheckEntry`、`EvalLexicalSink`、`ReportVmDetection`）统一调用 Tier 1 `xdr_proto::TrustedProxyExtractor`（读取 `RaspConfig.trusted_proxies` 或 `XDR_TRUSTED_PROXIES`）权威覆写 `client_ip` 与 `client_ip_trust`，仅在未配置 `XDR_TRUSTED_PROXIES` 且收到来自内网/回环反代的未验 `X-Forwarded-For`（`IpTrust::UntrustedClaim`）时上报 `degradeReason = "untrusted_xff_proxy_unconfigured"`（`rasp-go` `Bridge.Health()` 须完整透传该降级状态）。

#### Scenario: 可信源 IP 命中 `blocked_client_cidrs` 被精准阻断，伪造 XFF、65 头填充与畸形超长前缀均无法诱导自封禁或绕过

- **WHEN** `AppSecPolicy` 配置 `blocked_client_cidrs = ["198.51.100.0/24"]` 且 `RaspRuntime`（及 Python/Go/Node/Java RASP）分别处理（a）无 `XDR_TRUSTED_PROXIES` 下公网直连 `192.0.2.1` 伪造 `X-Forwarded-For: 198.51.100.7`、（b）无 `XDR_TRUSTED_PROXIES` 下内网反代 `10.0.0.5` 携带 `X-Forwarded-For: 198.51.100.7` 或超长尾空白/畸形前缀、（c）配置 `XDR_TRUSTED_PROXIES="192.0.2.0/24,10.0.0.0/8"` 后收到 65 个填充头之后由反代追加的 `X-Forwarded-For: 203.0.113.9, 198.51.100.7, 10.0.0.1`，以及（d）`observe_only` 或 `AuditOnly` + 强阻断虚拟补丁共存下的相同可信请求
- **THEN** 场景（a）解析为 `(192.0.2.1, DirectSocket)` 忽略伪造 XFF 不触发 `403`；场景（b）判定为 `Untrusted` 绝不触发 `403` 并在健康快照上报 `degradeReason = "untrusted_xff_proxy_unconfigured"`；场景（c）因 `x-forwarded-for` 免于 64 头驱逐，从右向左提取 `198.51.100.7`（`TrustedProxy`）并在 `compatible`/`enforcing` 下返回 HTTP `403` 与 `OCSF 6003`（`blocked=true`、`rule_id="appsec.client_ip_blocked"`、`sink_category="client_ip_blocklist"`）；场景（d）`observe_only` 放行并产出 `would_block` 审计事件，`AuditOnly` IP 阻断绝不绕过同请求上的阻断型虚拟补丁
