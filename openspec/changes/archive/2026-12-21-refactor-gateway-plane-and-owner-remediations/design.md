# Design: 独立边界/旁路协议网关防护面重构与全仓 Owner 架构红线治理

本设计文档覆盖新增的 `gateway-wire-protection` 能力面以及对 `control-and-delivery`、`kernel-lsm-policy`、`network-intrusion-detection` 的架构纠偏与根因重构。

---

## 1. 架构与核心模块设计

### 1.1 Tier 1 权威共享原语（`crates/xdr-proto` & `crates/xdr-appsec-ffi`）

1. **`resolve_effective_hostname` 与 `sanitize_hostname`（`crates/xdr-proto/src/topology.rs`）**：
   - 在 `crates/xdr-proto/Cargo.toml` 的 `[target.'cfg(not(target_arch = "wasm32"))'.dependencies]` 引入 `gethostname`，提供 `--no-default-features` + `wasm32` 兼容的 `sanitize_hostname` 与 `resolve_effective_hostname`：解析 `XDR_HOSTNAME`（非 `wasm32` 目标），移除全部 ASCII 控制字符、修剪首尾空白并按 UTF-8 字符边界截断至 `<= 253` 字节；为空时回退至清洗后的系统主机名，仍为空则回退 `"localhost"`。
   - 全部 5 个数据/控制组件（`xdr-agent`、`xdr-ndr-sensor`、`xdr-appsec-ffi`、`xdr-gateway-guard`、`xdr-master`）统一调用该函数，彻底消除控制面注册 `hostname` 与 OTLP 数据面 `Resource.attributes["host.name"]` 分裂。
2. **反 `X-Forwarded-For` 投毒提取器 `TrustedProxyExtractor`（`crates/xdr-proto/src/topology.rs`）**：
   - 纯 Rust、零外部依赖、`--no-default-features` + `wasm32` 兼容，提供 fail-closed 解析 `TrustedProxyExtractor::parse(raw)` / `from_env()`（解析逗号分隔 IPv4/IPv6 CIDR 或单 IP，自动将 `::ffff:a.b.c.d` 解包归一化为 IPv4；空/未设置返回空集合，畸形 CIDR 报错拒绝）。
   - 提取算法（`extract_client_ip_headers(peer_ip, xff_headers)`，遵循 RFC 9110 §5.3 跨多条 `X-Forwarded-For` 头按从右向左顺序遍历，单条元素支持 `ipv4`、`ipv4:port`、`ipv6`、`[ipv6]`、`[ipv6]:port` 并拒绝对 `%zone` ID 与空片段放行，最多扫描 `64` 跳）：
     - 若 `peer_ip` 不命中 `trusted_proxies`（含未配置任何可信代理）：拒绝采信 `X-Forwarded-For` 作为主键；当 `peer_ip` 属于内网/回环地址且报文携带非空 `X-Forwarded-For` 时返回 `IpTrust::UntrustedClaim`（保留 `client_ip = peer_ip` 并将去控制字符且截断至 `<= 256` 字节的原始 XFF 记入 `untrusted_xff_claim` 供审计展示）；否则返回 `IpTrust::DirectSocket`。
     - 若 `peer_ip` 命中 `trusted_proxies`：对全部 `X-Forwarded-For` 头按逗号拆分后**从右向左**遍历；遇到可解析 IP 且属于 `trusted_proxies` 则继续向左剥离；遇到首个可解析且不属于 `trusted_proxies` 的 IP 即作为真实源返回 `IpTrust::TrustedProxy`；若在退出可信代理链前遇到畸形非法片段或空项，**fail-closed 立即中止**并回退至上一个已核实跳数。
3. **资源属性、运行时标签与 `xdr-appsec-ffi` 持久化底座加固（`crates/xdr-proto` & `crates/xdr-appsec-ffi`）**：
   - `ResourceMeta` 新增 `pub extra_attributes: Vec<(String, String)>`（保持纯结构体无 `serde` 依赖），序列化至 OTLP `Resource.attributes` 时执行键去重、ASCII 控制字符清洗、体积上限（最多 `64` 项、键 `<= 128`B、值 `<= 512`B），并跳过全部核心保留键（`xdr.agent.id`、`xdr.agent_id`、`host.id`、`host.name`、`os.type`、`host.arch`、`xdr.probe_layer`、`service.name`、`service.version`、`xdr.upstream.mode`），防止标签覆盖探针主体身份。
   - `RaspConfig` 新增 `#[serde(default)] pub labels: BTreeMap<String, String>`（同规格清洗与限额），在 `xdr-appsec-ffi` 传输层原样填入 gRPC `RegisterRequest.labels` / HTTP `HttpEnrollRequest.labels`，并将 K8s/工作负载标准键（`k8s.namespace.name`/`namespace`、`k8s.pod.name`/`pod_name`、`k8s.pod.uid`/`pod_uid`、`workload_name`/`workload`）映射至 `ResourceMeta.extra_attributes`。
   - **Gate R1 加固 `crates/xdr-appsec-ffi`（在 `feature = "transport"` 下保持 `wasm32` 零依赖）**：
     - 接入 `xdr-spool` 持久化 `Receipts`：配置 `state_dir` 时落盘持久化二阶段回执（并在 `<state_dir>/session.json` 原子持久化已注册 UUID `agent_id` 防止重启后产生孤儿 mTLS 绑定；同时支持 gRPC 断连重连后重放未确认回执）；
     - 公开 `RaspRuntime::set_degraded_reason` / `clear_degraded_reason`（在 `health_json()` 输出 `"degradeReason"` 并将 `"healthState"` 置为 `"degraded"`，与 `master/server` `fleet.rs` 1:1 对齐）与 `RaspRuntime::record_gateway_event`（共享 60s `DedupRing` 与有界 outbox，支持附带 `xdr.ext.ip_trust` / `xdr.ext.untrusted_xff_claim`）；
     - 修复 `HttpsJsonControlState::poll()` 在 HTTP `403`/`404` 时重置 `self.enrolled = false` 触发重注册，并在 `build_grpc_endpoint` 内联 PEM 路径强制与文件 PEM 路径一致的 `https://` + 禁 `userinfo@` fail-closed 校验；对 gRPC `report_health` 施加合理节流（避免高频刷屏）。

### 1.2 Tier 2 独立协议网关防护面（`planes/gateway/guard` -> `xdr-gateway-guard`）

`planes/gateway/guard` 为独立 Workspace 成员 crate（`#![forbid(unsafe_code)]`），仅依赖 Tier 1 `xdr-proto`、`xdr-appsec-engine`、`xdr-appsec-ffi` 及标准 Rust 异步网络栈，彻底删除错置在 `planes/app/rasp-go/cmd/xdr-app-guard/` 的 Go 代码（启动配置加载器统一经 `xdr-proto` fail-closed 解析 `XDR_UPSTREAM_MODE` / `XDR_CONTROL_MODE` / `XDR_DATA_SINK` / `XDR_CONTROL_ENDPOINT` / `XDR_OTLP_ENDPOINT` / `XDR_ROOT_TRUST_{JSON,PATH}` / `XDR_CA|CERT|KEY` 后交由 `RaspRuntime::new` 自动启动共享传输线程）：

```text
Ingress / Peer
   │
   ▼
xdr-gateway-guard (planes/gateway/guard, #![forbid(unsafe_code)])
 ├── Shared Control & Data Plane: xdr_appsec_ffi::RaspRuntime (native transport feature)
 │     (3×3 grpc/https-json/static × otlp-grpc/otlp-http/jsonl × direct/master,
 │      strict mTLS triad, TUF-lite rotation + trust-state.json, persistent xdr-spool Receipts,
 │      DSSE-only SET_WORKLOAD_ISOLATION, 60s DedupRing, neutral /etc/xdr/... defaults)
 ├── --mode http    : Bounded Semaphore + Read/Body Timeouts + TrustedProxyExtractor (multi-XFF)
 │                    + Smuggling/Upgrade Rejection + Hop-by-Hop Header Stripping
 │                    + Wire-Incremental Body Buffer (256 KiB; block=>413, observe=>audit+stream)
 │                    + Canonical Route + Honest Entry Virtual Patches (OCSF 6003) & URI Path Guard
 ├── --mode fastcgi : Multi-Request FCGI_KEEP_CONN Loop (0-byte probe safe, FCGI_PARAMS concat,
 │                    clear upstream KEEP_CONN, mid-stream 413=>close, FCGI_CANT_MPX_CONN)
 │                    + 2-Hop TrustedProxyExtractor + Honest Entry Virtual Patches (OCSF 6003)
 └── --mode mysql   : HandshakeV10 Scrubbing (clear CLIENT_COMPRESS/SSL/ZSTD/QUERY_ATTRIBUTES)
                      + Client HandshakeResponse41/SSLRequest Strict Enforcement (close on forbidden)
                      + Auth-Phase Completion + Synchronized Client Writer (err_seq = last_seq+1)
                      + Bounded Multi-Packet Reassembly (>4 MiB block=>#1153+close)
                      + Real SqlDialect::MySql Lexer on COM_QUERY/COM_STMT_PREPARE (OCSF 6002)
```

关键不变量：
1. **零伪造 Sink 与规范化 URI 路径防护**：HTTP 与 FastCGI 模式绝不把未定型的表单/JSON/查询参数拼接到假 SQL 或假 Shell 命令字符串中送检；所有参数级边界防护由 DSSE 下发的线性 DFA 虚拟补丁（`AppSecPolicy.virtual_patches` -> `OCSF 6003`）承担；网关使用**专用 HTTP URI 路径穿越校验器**（最多 2 轮百分号解码，检测 `%00` NUL、非法/超长 UTF-8 `%c0%af`、反斜杠 `\`/`%5c`、`..` / `..;` 段穿越与敏感 OS 路径前缀，**不误伤 `//api/health` 或 REST `:cancel` 冒号路径**，统一产出 `OCSF 6003` 事件），同时将规范化（解码+折叠斜杠与点段）后的路径写入 `RequestContext.route`、原始路径保留于 `RequestContext.path`，彻底阻断 `/%61dmin` / `..;` 对 `route_prefix` 虚拟补丁的绕过。
2. **零信任隔离不变量**：完全复用 `xdr-appsec-ffi::RaspRuntime` 控制循环，外层明文 `workload_isolated` 仅作展示字段绝不触发 `set_workload_isolated()`，只有经本机 `trust-state.json` `command_signer` 验签通过的 DSSE `SET_WORKLOAD_ISOLATION` / OpenC2 `xdr_workload` 信封才可开关 `503` / MySQL `#1290` 熔断。
3. **HTTP 请求走私、分块体与流控边界**：
   - 拒绝同时携带 `Transfer-Encoding` 与 `Content-Length`、多个冲突 `Content-Length`、未知 `Transfer-Encoding`、`CONNECT` 与 `Upgrade`（`h2c`/WebSocket 裸隧道绕过），并在转发前剥离 RFC 9110 逐跳头（`Connection` 及其列举头、`Keep-Alive`、`Proxy-*`、`TE`、`Trailer`、`Transfer-Encoding`、`Upgrade`）；
   - 按线级分块增量统计 `max_inspect_body_bytes`（默认 `256 KiB`，防 chunked 绕过 `Content-Length`）：在 `compatible`/`enforcing` 模式下超限立即返回 `413 Payload Too Large` 并通过 `record_gateway_event` 记 `OCSF 6003` 审计事件；在 `observe_only` 模式下仅缓存首 `256 KiB` 评估、记录超限审计事件后以恒定内存流式转发剩余体（防 1 GiB POST OOM）；`multipart/form-data` 限最多 `128` 个分段。
4. **FastCGI 两跳信任链与长连接防死锁边界**：
   - 仅当 TCP `peer_ip` 命中 `XDR_TRUSTED_PROXIES` 时，才将严格解析的 `FCGI_PARAMS["REMOTE_ADDR"]` 作为上游跳输入 `TrustedProxyExtractor::extract_client_ip_headers(remote_addr, HTTP_X_FORWARDED_FOR)`；否则忽略 `REMOTE_ADDR` 与 `HTTP_X_FORWARDED_FOR` 并在内网/回环对端携带伪造头时标 `UntrustedClaim` + 上报 `L0` 降级健康；
   - 完整拼接跨多个 `FCGI_PARAMS` 帧的参数（上限 `64 KiB`）后再解码 KV；向客户端支持 `FCGI_KEEP_CONN` 顺序多请求循环，同时对发往上游 PHP-FPM 的 `FCGI_BEGIN_REQUEST` 清除 `FCGI_KEEP_CONN` 标志（每次上游单请求读完即收口，彻底消除上游保持连接死锁），拒绝同连接未完成前交错新 `requestId`（返回 `FCGI_CANT_MPX_CONN`）并正确响应 `FCGI_ABORT_REQUEST` 与 `reqId == 0` 管理帧；在 `FCGI_PARAMS`/`FCGI_STDIN` 超限触发 `413` 时返回内联 `413` + `FCGI_END_REQUEST` 后**立即关闭客户端 TCP 连接**防未读残字节污染下个请求。
5. **MySQL 完整握手/认证/同步写状态机**：
   - 精确解析服务端 `HandshakeV10`（含分拆的 `u16 LE capability_flags_1` 与 `u16 LE capability_flags_2`）并**清除 `CLIENT_COMPRESS (0x0020)`、`CLIENT_SSL (0x0800)`、`CLIENT_ZSTD_COMPRESSION_ALGORITHM (0x0400_0000)` 与 `CLIENT_QUERY_ATTRIBUTES (0x0800_0000)`** 后转发给客户端（使默认 `ssl-mode=PREFERRED` 的 MySQL/MariaDB 客户端平稳协商为本地明文而不中断）；
   - 审查客户端首包（`seq = 1`）：强制要求 `CLIENT_PROTOCOL_41 (0x0200)`，若客户端仍置位上述 4 个禁用标志之一（含 32 字节短 `SSLRequest`），直接写 `ERR_Packet`（`seq = 2`）、记审计事件并**关闭连接**（绝不静默篡改导致双端压缩/加密失步）；
   - 等待多轮认证（含 `AuthSwitchRequest`/`caching_sha2_password`）直至服务端返回 `OK_Packet (0x00)` 或 `ERR_Packet (0xff)` 方进入 Command Phase（遇到 `COM_CHANGE_USER = 0x11` 时重新切回认证阶段）；
   - 经受控同步写锁（或顺序状态机）串行化写往客户端的字节流，禁止 C2S 内联 `ERR_Packet` 与 S2C 响应交错撕裂帧；多包命令（`0xffffff` 含整数倍 16 MiB 尾随 0 字节包）按最后客户端包序 `last_seq.wrapping_add(1)` 生成 `ERR_Packet` 序列号；超 `max_inspect_packet_bytes`（默认 `4 MiB`）在阻断模式下返回 `#1153` `ERR_Packet`、记审计事件并**关闭连接**防流失步，在 `observe_only` 模式下记审计事件后恒定内存流式转发。

### 1.3 内核 BPF-LSM `parentInContainer` 1:1 契约与 `bpf_loop` 调用图闭合

1. **零 ABI 漂移且抗双 fork 逃逸的 `parentInContainer` 选择器**：
   - `KernelClause`（`584` 字节）偏移 `32..36` 原为 `net_set_op: u8, path_set_op: u8, _pad0: u16`；将偏移 `34` 分配给 `parent_container_filter: u8`（保留偏移 `35` `_pad0: u8`），C 与 Rust 结构体尺寸与字段偏移保持完全一致。
   - **抗双 fork / 父进程退出绕过（Gate R1 `R1-HIGH-05`）**：在 `lsm/task_alloc` 派生瞬间父进程必定存活且 `parent->nsproxy` 有效，将 `parent_in_container`（及 `has_parent_in_container` 标志）快照存入子任务的 `TASK_PARENT_BIN`（`CLONE_THREAD` 同样复制继承）；`init_scratch_impl` 优先读取该快照，仅对加载前已存在的老进程回退读取实时 `task->real_parent->nsproxy->mnt_ns->ns.inum`；同时在 `planes/host/agent/src/policy/mod.rs` 的 `missing_hooks_degrade_reason` 中，当任一子句使用 `parent_container_filter != FILTER_ANY` 时要求 `task_alloc` 已挂载。
   - `Selector.parent_in_container: Option<bool>` 纳入 `compiler.rs` `validate_selector` 的 `has_proc` 检查（允许纯 `parentInContainer` 选择器）；防自锁门禁严格保持 `in_container == Some(true)` 作为容器范围收窄条件（绝不因 `parent_in_container == Some(false)` 或孤立 `Some(true)` 放宽宿主防自锁）；`evaluator.rs` `SimCall` 新增 `parent_in_container: bool` 与内核 `clause_matches` 1:1 对称求值，彻底删除 `xdr_lsm.bpf.c` 中藏在 `container_filter` 里的隐式 `ACT_STATE_SET` 魔法逻辑。
2. **全挂点 `bpf_loop` 有界循环、Stage-2 精准过滤与双架构三编码 ELF 调用图校验**：
   - **Gate R1 `R1-CRIT-01` 修复**：复用 `struct eval_loop_ctx` 既有 `u16 _pad` 为 `u16 required_action_flags`（常规挂点传 `0`，`lsm_bprm_committed_creds` 传 `ACT_STRICT_ZERO_TOCTOU`），并在 `eval_host_clause_step` 中严格过滤 `if (ectx->required_action_flags && (c->action_flags & ectx->required_action_flags) != ectx->required_action_flags) return 0;` 及 `args_op != STR_OP_NONE`（`required_action_flags & ACT_STRICT_ZERO_TOCTOU` 时），避免非 `strictZeroToctou` 规则在阶段二重复触发或提前短路漏判高危规则；
   - `args_contains_step` 将 `bpf_loop` 步数从固定 `256 * 64` 收紧为 `(limit + 1) * plen`（上限仍为 `256 * 64`）；
   - **Gate R1 `R1-MED-02` 修复**：`planes/host/agent/src/policy/mod.rs` 的 ELF 静态调用图测试覆盖 **`x86` 与 `arm64` 双架构**，并同时解析 `bpf_loop` 回调的三种 LLVM 编码形式：（a）`R_BPF_64_64 <fn_name>` 具名符号重定位、（b）`R_BPF_64_64 .text` 字节偏移（注意与 `R_BPF_64_32` 指令偏移 `(imm + 1) * 8` 的区别）与（c）同节已解析的 `LD_IMM64`（`0x18`，`src_reg = 4` `BPF_PSEUDO_FUNC`），显式断言发现了 `eval_net_clause_step`/`eval_host_clause_step`/`str_cmp_step`/`args_contains_step` 边，杜绝空洞通过。

### 1.4 网络 NDR 精确端点排除与防检测致盲

1. **Tier 1 `xdr-netsec-engine` 保持拓扑无关纯净性与双向 S2C 一致性**：
   - 恢复 `is_excluded_infra_beacon_port` 仅包含传统明文基础设施端口（`53 | 80 | 123 | 161 | 8080`），在 `observe_whisper` 中**统一读取会话的规范化服务端端点 `(server_ip, server_port)`**（而非报文 `src/dst`，既防止客户端伪造 `src_port=8080` 逃逸，又确保已排除端点的 S2C 回包同样被正确静默，解决 Gate R1 `R1-HIGH-03`）；
   - 移除 `is_internal_or_special_ip(src_ip) && is_internal_or_special_ip(dst_ip)` 一刀切内网豁免，恢复对 RFC1918/CGNAT/ULA 内网东西向加密 C2 信标的检测能力；
   - 在 `NetSecPolicy` 新增 `beacon_exclude_endpoints: Vec<String>`（`MAX_BEACON_EXCLUDE_ENDPOINTS = 1024`，严格按 `SocketAddr::from_str` 校验且 `port > 0`，将 `::ffff:a.b.c.d` 归一化为 IPv4，编译为 `HashSet<(IpAddr, u16)>`），并在 `CrossFlowBeaconTracker`（含 UDP `Quic` 统一使用 `cross_flow_beacon_counted` 闩锁）与 `observe_whisper` 均按规范化 `(server_ip, server_port)` 精确匹配。
2. **Tier 2 `xdr-ndr-sensor` 精确自流量过滤**：
   - 统一通过 `http::Uri`（支持缺省端口 `http -> 80` / `https -> 443`、IPv6 `[::1]:8444`、去除 query/fragment）+ 有界 `ToSocketAddrs` DNS 解析，仅从实际配置的 `cfg.control_endpoint` 与 `cfg.otlp_endpoint` 提取精确 `(server_ip, server_port)` 二元组（**绝不将远端 `server_ip` 加入 `local_ips`**）；
   - `SelfTrafficFilter::should_ignore` 要求 `frame.tunnel.outer_src.is_none()`（防外层隧道租户流量冒充宿主机自流量），归一化 `src_ip`/`dst_ip` 后严格匹配 `(local_ips.contains(&src) && endpoints.contains(&(dst, dport))) || (endpoints.contains(&(src, sport)) && local_ips.contains(&dst))`；
   - 移除 `discover_iface_allowlist_cidrs` 对网桥 `/32` 的自动白名单注入；在 `PolicyManager` 中先校验远端已签名策略（不超过 `1024` 上限），再安全去重合并传感器本地精确控制/OTLP 端点至 `CompiledNetSecPolicy`。

---

## 2. 被拒方案表

| 被拒方案 | 拒绝原因 |
| --- | --- |
| 将 Go 版进程外代理 `xdr-app-guard` 继续留在 `planes/app/rasp-go/cmd/` 并逐项修补手写 `control.go` | 违反 `AGENTS.md` §0 进程内 RASP 与进程外网关的职责边界，且与 `xdr-appsec-ffi` 形成双套控制面实现（缺失 gRPC/OTLP-gRPC/JSONL/TUF-lite 持久化/落盘回执）；用纯 Rust `planes/gateway/guard` 直接复用 `xdr-appsec-ffi` 可一步获得 3×3 全能力、零 Wasm 解释开销与跨平台编译 |
| 在 HTTP/FastCGI 网关代理中把含 `'` 的参数拼入 `"SELECT * FROM items WHERE id = " + val` 做 SQL 词法检测 | 未定型用户输入不是 SQL 语句，会把 `O'Reilly`/`Don't` 等大量正常文本误判为 SQLi；HTTP/FastCGI 边界只能诚实执行线性 DFA 虚拟补丁与 URI 路径校验，真实 SQL 词法检测交由 `--mode mysql` 线协议代理或进程内 RASP Sink |
| 在 Tier 1 `xdr-netsec-engine` 硬编码 `:8443`/`:6443`/`:8102` 或屏蔽全部 RFC1918 内网信标来压制测试集群自流量告警 | 直接致盲常见 `:8443` C2、K8s API Server（`:6443`）入侵与内网横向跳板信标；必须通过精确配置的 `(server_ip, server_port)` 二元组解决自流量噪声 |
| 在 `xdr_lsm.bpf.c` 内把 `parent_in_container` 隐式耦合进 `inContainer=true` 的 `ACT_STATE_SET` 分支 | 破坏内核与 `PolicySimulator` 1:1 契约且对 `kubectl exec` 行为不透明；复用 `KernelClause` 已有填充字节暴露显式 `parentInContainer` 字段既零 ABI 变更又完全透明 |

---

## 3. 延期演进表（Ceiling / Trigger / Upgrade）

| 能力项 | 当前上限（Ceiling） | 触发条件（Trigger） | 演进升级方案（Upgrade） |
| --- | --- | --- | --- |
| `xdr-gateway-guard` 后端 TLS 终止与上游 mTLS | 当前聚焦同 Pod / 本地 Sidecar 明文监听与上游转发，MySQL 拒绝明文连接中途 `CLIENT_SSL` 升级 | 需要作为独立外置 Ingress 网关在非同 Pod 跨节点场景下终止外部 HTTPS 或代理 TLS 加密 MySQL | 在 `planes/gateway/guard` 引入 `rustls` 入站/出站 TLS 终止配置项与证书热重载（复用 `xdr-proto::tls`） |
| `xdr-gateway-guard` FastCGI 同连接交错多路复用 | 支持 `FCGI_KEEP_CONN` 顺序多请求，拒绝同连接未完成前穿插不同 `requestId` | 生产上游 Web 服务器开启 FastCGI 并发多路复用（如自定义 Envoy/Caddy 驱动） | 将单连接状态机扩展为有界 `HashMap<u16, PendingFcgiReq>`（上限 `<= 16` 并发请求） |
| `planes/gateway/` 访客身份集成（`OpenTIVec`） | 本次先落 `TrustedProxyExtractor`（`XDR_TRUSTED_PROXIES`、`ip_trust` 与 `L0` 降级） | 需要结合浏览器 `EVec128` / `otv_device` 实现 L4 跨换 IP 访客实体识别 | 在 `crates/xdr-proto` 落地 `SKU-0`（`NormalizeJA4Stable`、`ClientStackProfile`、`EVec64`、`X-XDR-Visitor-Claims` 验签）并在 `xdr-gateway-guard` 透传 |
| `xdr-gateway-guard` 压缩请求体解压检查 | 当前对 HTTP `Content-Encoding` 压缩请求体不自动解压（按外层字节边界与路由/头虚拟补丁判定） | 业务 API 强制客户端上行 `gzip`/`zstd` 压缩 JSON 且需对正文做入口虚拟补丁匹配 | 增加有界流式请求体解压（遵循 `max_inspect_body_bytes` 防压缩炸弹） |
| `xdr-gateway-guard` PostgreSQL / Redis / gRPC 线协议代理 | 当前覆盖 HTTP/1.1、FastCGI 与 MySQL/MariaDB 线协议 | 需保护无法注入 RASP 的闭源 PostgreSQL 或 Redis 业务链路 | 按同构模块在 `planes/gateway/guard/src/` 扩展 `proxy_pg.rs`（`SqlDialect::Postgres`） |
