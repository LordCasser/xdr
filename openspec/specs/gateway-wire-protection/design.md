# `gateway-wire-protection` 架构设计权威文档

> **权威性声明**：本文档是 `gateway-wire-protection`（独立进程外协议网关防护面 `planes/gateway/guard` / `xdr-gateway-guard`，覆盖 HTTP/1.1、FastCGI 与 MySQL/MariaDB 线协议代理防护）能力面的架构与实现设计唯一权威（HOW）。线级协议字段与环境变量契约以 `proto/**` 和 `docs/protocol.md` 为唯一权威。

## 1. 组件边界与模块拓扑

`planes/gateway/guard` 为 Tier 2 独立 Workspace 成员 crate（`xdr-gateway-guard`，`#![forbid(unsafe_code)]`），仅依赖 Tier 1 共享底座（`xdr-proto`、`xdr-appsec-engine`、`xdr-appsec-ffi`）与标准 Rust 异步网络栈，与 `planes/app/rasp-*`（进程内 RASP）、`planes/host`、`planes/network` 及 `master/` 零运行期耦合：

```text
Ingress / Peer
   │
   ▼
xdr-gateway-guard (planes/gateway/guard, #![forbid(unsafe_code)])
 ├── src/config.rs        # CLI 与 fail-closed XDR_* 环境变量解析 -> RaspRuntime::new (3×3 控制/数据/TUF-lite/持久化回执)
 ├── src/uri_guard.rs     # 专用 HTTP URI 路径遍历校验器 + 两轮解码/去矩阵参数/折斜杠 canonicalize_route
 ├── src/trace.rs         # W3C traceparent 生成/透传 + 独立查询/体配额参数提取（JSON 键+值、lossy UTF-8 multipart、结构截断上报）
 ├── src/proxy_http.rs    # HTTP/1.1 边界代理（防走私、逐跳头剥离、TrustedProxyExtractor、增量 256 KiB 缓冲、诚实虚拟补丁 OCSF 6003）
 ├── src/proxy_fastcgi.rs # FastCGI 代理（FCGI_KEEP_CONN 顺序多请求、清除上游 KEEP_CONN、严格 VLQ PARAMS、2-hop 信任链、413 关连接）
 └── src/proxy_mysql.rs   # MySQL/MariaDB 代理（HandshakeV10 5 位清理、seq=1 强门控、非忙等多轮认证、COM_MULTI 拦截、SqlDialect::MySql OCSF 6002）
```

## 2. 核心架构与安全不变量

1. **零伪造 Sink、规范化 URI 路径防护与标准事件 Schema 对齐**：HTTP 与 FastCGI 绝不把未定型用户输入拼成假 SQL/Shell 命令送检；所有边界参数防护统一由已签名线性 DFA 虚拟补丁（`Engine::check_entry` -> `OCSF 6003`）承担；`uri_guard.rs` 对 URI 执行最多两轮严格 UTF-8 百分号解码检测 `%00`/超长 UTF-8 `%c0%af`/反斜杠/`..`/`..;` 与敏感 OS 路径前缀（绝不误伤 `//api/health` 或 `/v1/jobs/123:cancel`），并将规范化结果写入 `RequestContext.route`、原始路径保留于 `RequestContext.path`（仅按 `'?'` 拆分，HTTP 入口直接以 `400` 拒绝原始 `'#'` 片段防前后端解析错位）。三类代理的全部安全/审计事件统一在 `raw_json` 顶层输出布尔 `"blocked"`（与 `"status"` 共存）、在 `attributes` 与 `raw_json.xdr_gateway` 同步输出规范 `sink_category`（`"uri_path"` / `"virtual_patch"` / `"sql"` / `"workload_isolation"` / `"protocol_guard"`），并增量输出 OTel SemConv 标准键 `url.path`（HTTP/FastCGI 去 `?`/`#` 原始路径，MySQL `/mysql/...` 命令路径）与 `client.address`（仅 HTTP 与已解析 HTTP 方法的 FastCGI 输出 `http.request.method`，MySQL 与未解析 FastCGI 帧错误抑制 `"MYSQL"`/`"FASTCGI"` 哨兵）。
2. **复用共享零信任底座与 DSSE 唯一隔离**：通过 `xdr_appsec_ffi::RaspRuntime::new` 自动承载 `grpc`/`https-json`/`static` × `otlp-grpc`/`otlp-http`/`jsonl` × `direct`/`master`、严格 mTLS 三件套、TUF-lite 轮换与 `trust-state.json`、`xdr-spool::Receipts` 落盘二阶段回执、`<state_dir>/session.json` 持久化 UUID 及 `60s DedupRing`；隔离状态仅由 `runtime.is_workload_isolated()`（DSSE `SET_WORKLOAD_ISOLATION`）驱动，外层明文 `workload_isolated` 一律忽略；默认路径全部中性（`/etc/xdr/...`、`/var/lib/xdr/...`）。
3. **Fail-Closed 燃料/截断门控与抗 DoS 流控**：
   - `xdr-appsec-engine` 在 SQL 注释/字面量内采用粗粒度燃料（每 64B 计 1 燃料）并在 `match_entry_patches` 中优先评估 `Path`/`Query` 再评估 `Header`/`Param`，防止注释或大头填充饿死检测；当仍触及 `VerdictAction::FailOpenBudget` 或参数/multipart/JSON 深度截断时，阻断模式（`compatible`/`enforcing`）MUST fail-closed 返回 `413`/`400`（MySQL `#1153`）、记录安全事件并关闭连接。
   - HTTP/FastCGI/MySQL 全链路施加有界 `Semaphore`（默认 `1024`）与全路径 I/O 超时（含错误回包超时）；过载拒绝移出 `accept()` 主循环交由有界短超时任务池处理，绝不阻塞 `accept()` 与优雅停机；HTTP 安全 `403`/`413`/`503` 强制 `Connection: close`。
4. **反 XFF 投毒与精确 `L0` 降级**：HTTP 与 FastCGI 复用 `xdr_proto::TrustedProxyExtractor`（FastCGI 仅在 TCP `peer_ip` 命中 `XDR_TRUSTED_PROXIES` 时采信 `REMOTE_ADDR`）；仅当 `XDR_TRUSTED_PROXIES` 为空且从内网/回环对端收到伪造 XFF/`REMOTE_ADDR` 时才通过 `runtime.set_degraded_reason("untrusted_xff_proxy_unconfigured")` 上报 `L0` 降级，避免已配置可信代理的集群被单个伪造包拉低健康状态。
5. **FastCGI 与 MySQL 帧完整闭合**：
   - FastCGI 拼接全部分片 `FCGI_PARAMS`（上限 `64 KiB`）并严格校验 VLQ、同时检查 `REQUEST_URI`/`DOCUMENT_URI`/`SCRIPT_NAME`/`PATH_INFO` 并透传 `CONTENT_TYPE`；清除发往上游 PHP-FPM 的 `FCGI_KEEP_CONN` 位消除死锁；拒绝交错 `requestId`（`FCGI_CANT_MPX_CONN`）；`ObserveOnly` 超大流通过 `tokio::select!` 协同早期上游收口，阻断模式 `413` 后立刻关连接防残字节失步。
   - MySQL/MariaDB 清理服务端 `HandshakeV10` 的 `CLIENT_COMPRESS`、`CLIENT_SSL`、`CLIENT_ZSTD_COMPRESSION_ALGORITHM`、`CLIENT_QUERY_ATTRIBUTES` 与 MariaDB `MARIADB_CLIENT_COM_MULTI`（`pos + 27..pos + 31`），并在客户端 `seq = 1` 强门控 `CLIENT_PROTOCOL_41` 与禁用位；多轮认证与 `COM_CHANGE_USER` 使用增量 `hdr_buf` 读取（零 `peek` 忙等）；命令阶段同步写防帧撕裂，优先执行 DSSE `#1290` 隔离（含 `ObserveOnly` 超大流），拦截 `COM_MULTI (0xfe)`，对 `COM_QUERY`/`COM_STMT_PREPARE` 使用真实 `SqlDialect::MySql` 词法检测（阻断返回 `#1142` `ERR_Packet` 且动态序列号 `last_seq + 1`）。

## 3. 被拒方案对比

| 被拒方案 | 拒绝原因 |
| --- | --- |
| 将 Go 版进程外代理留在 `planes/app/rasp-go/cmd/` 并手写降级控制循环 | 混淆进程内 RASP 与进程外网关边界，且与 `xdr-appsec-ffi` 形成双套控制面实现（缺失 gRPC/OTLP-gRPC/JSONL/TUF-lite 与落盘回执）；纯 Rust `planes/gateway/guard` 复用 `xdr-appsec-ffi` 零开销获得全部 3×3 零信任能力 |
| 在 HTTP/FastCGI 网关把含单引号的未定型参数拼入伪造 SQL/Shell 模板送检 | 会把 `"O'Reilly"`/`"Don't"` 等大量合法文本误判为 SQLi；HTTP/FastCGI 边界仅诚实执行虚拟补丁与 URI 路径校验，真实 SQL 词法检测由 `--mode mysql` 或进程内 RASP 承担 |

## 4. 延期演进表（Deferred Evolution）

| 能力项 | 当前上限（Ceiling） | 触发条件（Trigger） | 演进升级方案（Upgrade） |
| --- | --- | --- | --- |
| 后端 TLS 终止与上游 mTLS | 聚焦同 Pod / 本地 Sidecar 明文监听与上游转发，拒绝 MySQL 明文中途 `CLIENT_SSL` 升级 | 需要跨节点外置 Ingress 终止外部 HTTPS 或代理 TLS 加密 MySQL | 复用 `xdr-proto::tls` 引入入站/出站 `rustls` TLS 终止与证书热重载 |
| FastCGI 同连接交错并发多路复用 | 支持 `FCGI_KEEP_CONN` 顺序多请求并拒绝同连接并发交错 `requestId` | 上游 Web 服务器启用 FastCGI 并发多路复用 | 扩展单连接状态机为有界 `HashMap<u16, PendingFcgiReq>`（`<= 16`） |
| 访客身份集成（`OpenTIVec`） | 当前落地 `TrustedProxyExtractor`（`XDR_TRUSTED_PROXIES`、`ip_trust` 与 `L0` 降级） | 需结合浏览器 `EVec128` / `otv_device` 实现跨换 IP 访客实体识别 | 在 `crates/xdr-proto` 落地 `SKU-0` 并在 `xdr-gateway-guard` 透传 |
| 请求体压缩解压检查与 PostgreSQL/Redis 线协议 | HTTP 对 `Content-Encoding` 压缩体按字节边界与头/路由虚拟补丁判定；数据库覆盖 MySQL/MariaDB | 业务强制上行压缩体检查或需无源码保护 PostgreSQL/Redis | 增加有界流式解压与 `proxy_pg.rs`（`SqlDialect::Postgres`） |
