# AGENTS.md — XDR Monorepo 开发与规格指南

面向所有在本仓库工作的 AI 编码代理与人类开发者。**开始任何修改前先读本文件。**

## 0. 项目定位与四层 Monorepo 架构边界

本仓库是面向纵深防御独立演进的 **XDR Monorepo**（Apache-2.0），采用**四层纵向单向依赖 + 多防护数据面横向对称**结构，解耦组织**跨语言开放协议契约**、**跨面共享核心库**、**端侧各防护面（主机 / 应用 / 协议网关 / 网络 / 云原生）**与**100% 确定性多级控制面 Master 平台**，全仓统一采用与品牌代号解耦的中性命名（`xdr` / `XDR_*`）：

- **四层目录与职责边界**（完整依赖 DAG 见 `docs/architecture.md`）：
  - **Tier 0 `proto/`**：跨语言唯一权威线级协议契约源，包含标准 CNCF OTLP Logs v1 定义（`proto/opentelemetry/proto/{common,resource,logs,collector/logs}/v1/*.proto`）与开放控制面/DSSE 契约（`proto/xdr/agent/v1/agent.proto`，`package xdr.agent.v1`，覆盖 `HOST`/`APPLICATION`/`NETWORK`/`CLOUD`/`MASTER` 五层级、`APPLY_{APP,NETWORK}_POLICY`、`RUNTIME_CLASS_DUMP`/`NETWORK_PCAP`/`NETWORK_EXTRACTED_FILE` 与 `AgentEvent.community_id`），供 Rust / Go / Java / Python / Node.js / C++ / Wasm 全部端侧探针与控制面共同复用。
  - **Tier 1 `crates/`**：跨防护面与控制面共享的 7 个纯 Rust 底座库（零守护进程入口、零桌面 GUI 依赖）：
    - `crates/xdr-proto`：协议编译（内置跨平台 vendored `protoc`，支持 `client` / `server` / `tls` 特性门控及零 `ring`/零 `tokio`/零 `tonic` 的纯 Rust `--no-default-features` 核心，可直接编译至 `wasm32-unknown-unknown`）、OTLP+OCSF 映射（含保留键保护的 `ResourceMeta.extra_attributes`）、OASIS OpenC2 模型与 REST DTO、纯 Rust 自包含 Corelight `Community ID v1`、CNCF DSSE v1（`ed25519-dalek` `verify_strict`）与双层 TUF-lite 信任状态机、三模拓扑解析（`UpstreamMode` / `ControlMode` / `DataSinkKind`）、`XDR_HOSTNAME`（`resolve_effective_hostname` / `sanitize_hostname`）、`XDR_TRUSTED_PROXIES`（`TrustedProxyExtractor` / `IpTrust`）、`XDR_KEEPALIVE_INTERVAL_SECS` / `XDR_COMMUNITY_ID_SEED` 解析以及共享严格 mTLS 的 gRPC/HTTP 客户端（含纯内存 `with_pem_bytes`）。
    - `crates/xdr-spool`：三级优先级双通道（`priority`）、85%/15% 高危预留本地压缩磁盘缓存（`Spool` / `XDRSPLV1`）、防时钟回拨幂等回执簿（`Receipts`）与原子持久化双层零信任状态（`trust-state.json`）。
    - `crates/xdr-safepath`：跨平台防 TOCTOU、防符号链接/重解析点、防 19 类 Linux 伪文件系统/FUSE 与 Windows UNC/设备命名空间及 Linux `openat2(RESOLVE_IN_ROOT)` 容器根安全文件访问底座。
    - `crates/xdr-lsm-policy`：声明式内核 LSM 策略模型（含 `matchArgs`、`parentInContainer`、`memory_exec`、`cred_escalate`、大规模双槽 `LPM_TRIE`/`HASH` 命名集合）、防自锁静态编译器（含 `compile_with_protected_exes`）、C/Rust 对齐 ABI（固定 `584`B `KernelClause`）与 1:1 有状态仿真器（供主机守护进程与 `master/{ctl,server}` 共用，可选 Linux `aya-pod` 特性）。
    - `crates/xdr-appsec-engine`：`#![forbid(unsafe_code)]` 纯 Rust 应用层多方言词法（SQL/Shell/Path/Zip-Slip/Post-DNS SSRF）、二进制静态解剖（JVM `0xCAFEBABE` `.class` / Python Pickle）与线性有界 DFA 虚拟补丁引擎（native + `wasm32-unknown-unknown` 双目标）。
    - `crates/xdr-appsec-ffi`：统一跨语言 RASP 与协议网关共享运行时底座（双向零 JSON 紧凑 TLV `"XDRB"`/`"XDRV"`、`catch_unwind` + `16 MiB` 帧上限、扁平 C-ABI、纯 Rust 零头文件 JNI、Node-API v8 类型标签插件、`wasm32` 产物、`64 MiB` `RUNTIME_CLASS_DUMP` 取证池、持久化 `xdr-spool::Receipts` / `session.json`、`RaspConfig.labels` 透传、`record_gateway_event` / `set_degraded_reason` 与独立 3×3 OTLP/DSSE 传输）。
    - `crates/xdr-netsec-engine`：`#![forbid(unsafe_code)]` 纯 Rust 零拷贝网络入侵检测内核（严格校验和、3 层隧道剥离、`tunnel_domain` 隔离 `IpDefragPool`、抗逃逸 TCP 重组与严格门控早截断、单趟 SIMD `aho-corasick` + 有界 DFA + `Fuel` 字节码、Port-as-Hint L7 解析、全局 `CarveBudget` 文件提取、BSD-3-Clause `JA4` + RFC 9001/9369 QUIC Initial + O(1) LRU *Whisper*/*HyperVision* 加密流量雷达与声明式 `beacon_exclude_endpoints`，native + `wasm32-unknown-unknown` + `linux-musl`）。
  - **Tier 2 `planes/`**：端侧各安全纵深防护数据面（彼此零运行期耦合）：
    - `planes/host/`（主机防护面，已落地）：职责正交拆分为五子模块——`bpf/`（正交双组纯 CO-RE C：`Dual BSD/GPL`、`include/xdr_bpf_common.h` + H1 4.18+ 遥测 `telemetry/xdr_telemetry.bpf.c` + H2 5.17+ 可睡眠 `TASK_STORAGE` + `bpf_loop` 内核防线 `lsm/xdr_lsm.bpf.c`——其中 `LPM_TRIE` `NET_SETS_{A,B}` 严格隔离于非睡眠 `SEC("lsm/socket_*")`，Linux 6.2+ 睡眠挂点访问 `task->group_leader` 经弱符号 `bpf_rcu_read_lock`/`unlock` 保护，彻底免 nightly Rust/`bpf-linker`）、`status-ipc/`（只读本机状态 IPC 库 `xdr-host-status-ipc`）、`tray/`（独立桌面托盘 `xdr-tray`，独占 GUI/DBus 依赖）、`agent/`（纯后台特权守护进程 `xdr-agent`，含 `otlp-grpc`/`otlp-http`/`jsonl` 三数据出口、`grpc`/`https-json`/`static` 三控制模式、纯 Rust Conntrack NAT、两级进程感知网络采样、`Community ID v1` / `xdr.nat_community_id`、Windows `4624/4634/4647 LogonId` 桥接与容器 `openat2` 取件）与 `deploy/`。
    - `planes/app/`（应用层防护面，已落地）：四语言**深度进程内 RASP**（`rasp-python`、`rasp-go` [`CGO_ENABLED=0` + `wazero` 解释器 + `-toolexec` 织入器]、`rasp-java` [OW2 ASM 9.7.1 + 纯 Rust JNI + Loom 并发安全]、`rasp-node` [Node 18–22+ ESM 虚拟模块包装 & CJS + N-API v8 + 双层原型链污染防护]），严格保持四段同构 `context/ + sinks_common/ + detectors_vm/ + bridge/`，与 `planes/host` / `planes/gateway` / `planes/network` 零耦合。**严格边界**：`planes/app/rasp-*` 仅承载进程内真实 Sink / VM 运行时防护；任何进程外 HTTP / FastCGI / 数据库线协议反向代理或边界 WAF / Sidecar 网关 MUST 归属独立能力面 `planes/gateway/`，严禁塞入 `planes/app/rasp-*`，严禁把未定型的 HTTP 查询/表单参数拼接进伪造 SQL/Shell 模板冒充 RASP Sink 判定，严禁绕过共享硬化底座手写控制面循环。
    - `planes/gateway/`（协议网关防护面，已落地）：独立进程外边界/旁路线协议代理 `guard/`（`xdr-gateway-guard`，`#![forbid(unsafe_code)]`），覆盖 HTTP/1.1（规范化路由、防走私与逐跳头剥离、有界增量体检测与 `413` 门控）、FastCGI（`FCGI_KEEP_CONN` 多请求完整检测与两跳代理信任链）与 MySQL/MariaDB 线协议（`HandshakeV10` 剥离 `CLIENT_COMPRESS`/`CLIENT_SSL`/`CLIENT_ZSTD`/`CLIENT_QUERY_ATTRIBUTES`、同步写与有界多包重组、真实 `SqlDialect::MySql` 词法检测），直接复用 `crates/xdr-appsec-ffi` 3×3 零信任运行时与 `crates/xdr-proto` `TrustedProxyExtractor` 反 `X-Forwarded-For` 投毒提取器（含 `L0` 降级健康上报）；HTTP/FastCGI 仅执行诚实的入口线性 DFA 虚拟补丁（`OCSF 6003`）与专用 URI 路径遍历防护，绝不伪造 SQL/Shell 模板，与 `planes/app` / `planes/host` / `planes/network` 零运行期耦合。
    - `planes/network/`（网络层防护面，已落地）：纯只读旁路网络入侵检测传感器 `ndr-sensor`（`xdr-ndr-sensor`，无主动发包/无抗 DoS 丢包，支持 Linux `AF_PACKET TPACKET_V3` 单 RX 环内层对称分流 + 跨平台 `.pcap`/`.pcapng` 离线 `replay`、85%/15% 高危钉扎 `PcapRing` + `CarvedVault` 预签名 `flate2` gzip 取证、`network-policy.dsse.json` 冷启动防篡改与独立三模开放通道）。
    - **后续按需立项扩展的数据面**（遵循零空壳原则，走 OpenSpec `propose` 时创建）：`planes/cloud/`（容器与 Kubernetes 云原生运行时防护）、可选 `OpenTIVec` 访客身份中间件、多轮有状态 AI/MCP 护栏与无侵入 TLS `uprobe`。
  - **Tier 3 `master/`**（与 `planes/` 对称，已落地，**100% 确定性零 AI/LLM**）：
    - `master/ctl/`（`xdr-ctl`）：`#![forbid(unsafe_code)]` 离线零信任密钥仪式（`0600`+`create_new`+防消除清零）、三平面防自锁预检、策略/指令签名、双签轮换与原样字节 `root-recover --cosign` 工具。
    - `master/server/`（`xdr-master`）：`#![forbid(unsafe_code)]` 100% 确定性多级控制汇聚节点，具备四通道物理隔离与持久化 mTLS 身份绑定、零私钥加密预检与前向单调分环健康熔断、全表配额隔离跨机/跨面因果缝合与有界时序检测、确定性误报消减与 `>=90%` `RegionalHoldBuffer` 噪声折损、北向分层 `xdr-spool` 导出，以及多级隔离网域 **`A -> B -> C -> D` 级联看门狗与反 SSRF 分层同域反查（`ActiveBackChecker`）**。
- **正交三模拓扑（`XDR_UPSTREAM_MODE` / `XDR_CONTROL_MODE` / `XDR_DATA_SINK`）**：
  - 数据面支持 **`otlp-grpc`**、**`otlp-http`** 与 **`jsonl`**（OCSF JSONL）三大开放出口；控制面支持 **`grpc`**、**`https-json`** 与 **`static`** 三种模式；上行拓扑支持 **`direct`**（默认）与 **`master`**。无论处于何种远程模式，探针均维持相同的 mTLS 三件套门控与端到端 DSSE + TUF-lite 零信任验签不降级。
- **纯 Rust 零 C 运行时依赖树**：用户态核心签名与协议底座基于纯 Rust `ed25519-dalek`（支持 `wasm32-unknown-unknown`），传输与压缩栈使用 `rustls` + `flate2/miniz_oxide` + vendored `protoc`，确保 Linux / macOS / `x86_64-pc-windows-gnu` / `wasm32-unknown-unknown` 交叉编译不依赖外部 OpenSSL/zlib。

## 1. 权威结构（OpenSpec 唯一规格权威）

| 内容 | 唯一权威路径 | 性质 |
|---|---|---|
| 行为规格 WHAT/WHY（Requirement + Scenario） | `openspec/specs/<capability>/spec.md` | 规格，只经 change 演进 |
| 架构设计 HOW（结构/不变量/关键决策/被拒方案/延期表） | `openspec/specs/<capability>/design.md` | 规格，只经 change 演进 |
| 进行中的立项与演进变更 | `openspec/changes/<change-name>/` | 规格变更四件套 |
| Monorepo 四层架构与多防护面规范 | `docs/architecture.md` | 架构契约文档，与代码同提交更新 |
| 开放数据/控制协议、环境变量与 DSSE/TUF-lite 验签规范 | `proto/**` + `docs/protocol.md` | 实现契约文档，与代码同提交更新 |
| 版本管理、全仓锁步清单与发布门禁规范 | `docs/release.md` + `CHANGELOG.md` | 发布治理文档，每次发版同步更新 |
| 全方向演进深度调研与双门禁对抗审查台账 | `docs/research/**` | 调研与审查记录 |

本仓库当前划分为 **8 个正交权威能力面（capabilities）**：
1. `endpoint-telemetry`：主机单探针统一遥测采集、全局血缘与跨机因果坐标、端侧降噪、静默活性自愈、内核 LSM 事件流汇聚、OCSF 资产快照统一上报（含 SSH 公钥 `5001`）与特权守护进程/非特权托盘只读 IPC 隔离。
2. `control-and-delivery`：CSR 准入、严格 mTLS 通道、正交开放数据面（OTLP/OCSF 精确销账）与三模开放控制面（`grpc` / `https-json` / `static`）、双上行拓扑（`direct` / `master`）、CNCF DSSE v1 + 双层 TUF-lite、OASIS OpenC2 防事故门控、防时钟回拨二阶段幂等回执、离线发布清单原子自升级、三平面独立策略版本轴（`lsm_policy` / `app_policy` / `network_policy`）、`PROBE_LAYER_MASTER` 与 `XDR_KEEPALIVE_INTERVAL_SECS` 零事件双通路保活、统一 `XDR_HOSTNAME` / `XDR_TRUSTED_PROXIES` / `ResourceMeta.extra_attributes` 及三级优先级 85%/15% `Spool`。
3. `response-and-forensics`：防 PID 复用进程处置、主机与容器网络命名空间隔离、防绕过安全路径底座（`safepath`）、`FETCH_ARTIFACT` 带外预签名流式取件（覆盖文件、进程、容器 `openat2`、应用 `RUNTIME_CLASS_DUMP`、网络 `NETWORK_PCAP` / `NETWORK_EXTRACTED_FILE`）、共享内核单实例按内容执行阻断、双重门控 `EXEC` 与受控卸载。
4. `kernel-lsm-policy`：内置单探针 CO-RE `BPF-LSM` 零 TOCTOU 安全挂点（含 `move_mount`/`mmap_file`/`setfsuid`、`group_leader` 多线程污点与全挂点 `bpf_loop`）、声明式多维 Selectors（含 `parentInContainer` 1:1 契约）、双槽零空窗切换、三档防护模式、防自锁编译器与探针内核级自保护。
5. `app-runtime-protection`：纯 Rust 零 `unsafe` 应用检测内核（`xdr-appsec-engine`）、统一零 JSON 双向 TLV 跨语言运行时（`xdr-appsec-ffi`）及四语言深度进程内 RASP（Python / Go `CGO_ENABLED=0` / Java ASM+JNI / Node ESM+CJS+N-API v8）。
6. `network-intrusion-detection`：纯只读旁路网络入侵检测引擎（`xdr-netsec-engine`）与传感器（`xdr-ndr-sensor`），覆盖严格校验和与抗逃逸重组、早截断门禁、单趟 SIMD+DFA+`Fuel` 字节码、Port-as-Hint L7 解析、全局预算文件提取、BSD `JA4` + QUIC v1/v2 Initial + O(1) *Whisper*/*HyperVision*（含精确 `beacon_exclude_endpoints` 与精确自流量端点过滤）与 85%/15% 钉扎 PCAP 取证。
7. `master-control-and-correlation`：100% 确定性零 AI 中间控制汇聚层（`xdr-ctl` + `xdr-master`），覆盖四通道物理隔离与持久化 mTLS 身份绑定、零私钥预检与前向单调分环熔断、全表配额隔离跨机/跨面因果缝合与有界时序、确定性误报消减与 `RegionalHoldBuffer` 提权降噪、北向分层 `xdr-spool` 导出及 `A -> B -> C -> D` 多级级联看门狗与反 SSRF 同域反查。
8. `gateway-wire-protection`：独立进程外协议网关防护面（`planes/gateway/guard` / `xdr-gateway-guard`，`#![forbid(unsafe_code)]`），直接复用 `xdr-appsec-ffi` 3×3 零信任底座与 `TrustedProxyExtractor`（`XDR_TRUSTED_PROXIES` 反 XFF 投毒与 `L0` 降级），提供 HTTP/1.1（规范化路由、防走私、有界增量体 `413`）与 FastCGI（`FCGI_KEEP_CONN` 多请求完整检测与两跳信任链）诚实入口线性 DFA 虚拟补丁与专用 URI 路径遍历防护（零伪造 SQL/Shell），以及 MySQL/MariaDB 线协议抗压缩/TLS 降级、有界多包重组与真实 `SqlDialect::MySql` 词法拦截。

## 1.5 跨层外部攻击实体标识、能力货架化与 XDR ↔ Master ↔ SOC 职责边界

本仓库按 **“不可逆信息湮灭点”** 与 **“时空视野半径”** 严格划定三层职责，避免端侧、区域 `xdr-master` 与上层 SOC 重复建设或产出冲突聚类 ID：

1. **三层职责切分**：
   - **第一层：边缘现场层（可选前端/网关访客身份套件 `OpenTIVec` + `planes/{network,gateway,app,host}`）**——只固化离开现场即永久湮灭的确定性事实：
     - 反 `X-Forwarded-For` 投毒：按 `XDR_TRUSTED_PROXIES` **从右向左**剥离可信反向代理并显式标注 `ip_trust`（`direct_socket` | `trusted_proxy` | `untrusted_claim`），**严禁盲信 `X-Forwarded-For` 首跳**；
     - 现场瞬态锚点：Conntrack `nat_community_id`、SSH 公钥指纹 `ssh_key_fp` 与 `login_session` 进程树染色、TCP SYN 物理栈特征（TTL/Window/MSS/原始 TCP Option 序）、BSD-3-Clause `JA4` -> `NormalizeJA4Stable`（掩码 ALPN、剔除易变 `JA4c`）、套娃嵌套特征向量 `EVec64 ⊂ EVec128`（**严禁生成或解析受 FoxIO License 1.1 限制的 `JA4H`/`JA4T` 字符串**）；
     - 凭据脱敏与无状态主键：敏感 Cookie / Session / Token MUST 在端侧转为带密钥 HMAC 摘要 `DigestRef`（严禁明文会话凭据进入日志流防重放），并由 Tier 1 纯算法底座输出全局确定性无状态原子主键 `xdr.ext.principal_id`。
   - **第二层：区域汇聚层（`master/xdr-master`，100% 确定性零 AI）**——在 `RegionalHoldBuffer` 丢弃 `>=90%` 低优背景流量前，沿 `Community ID` / `trace_id` / `process_guid` 执行**减噪前因果子图抢救**，输出单次连通攻击事件串 `xdr.causal.episode_id` 与入站到出站硬因果桥 `CausalBridge(P_in -> P_out)`，并基于区域全量基线标注 `BusyEgress` / `shared_egress`（保护办公/CGNAT 共享出口不被自动化误封）与 `StrictDrift`（强凭据跨栈盗用）。**严禁在 `xdr-master` 内做跨天/跨网域攻击团伙聚类或模糊向量近邻聚类**，避免多隔离网域 Master 产生脑裂 Cluster ID。
   - **第三层：全局研判层（SOC / SIEM / SOAR / 离线 `otv-train`）**——负责全网跨地域长周期攻击者/战役归并（`actor_cluster_id` / `campaign_id`）、`EVec64/128` `ActiveCosine` 近邻聚类、异构非 XDR 日志（IdP/云审计/CMDB）与外部威胁情报（TI）融合，并通过南向 DSSE 签名 OpenC2 指令与不可变只读 `ModelSnapshot` 闭环处置。无论部署为 `direct` 还是 `master` 拓扑，北向交付给 SOC 的事件 Schema MUST 保持 100% 同构。
2. **6 模块能力货架化（SKU-0..5）与 L4→L0 五档优雅降级**：
   - `SKU-0`（Tier 1 外部实体净室原语库）、`SKU-1`（可选 `OpenTIVec` 网关/浏览器套件）、`SKU-2`（NDR）、`SKU-3`（四语言 RASP）、`SKU-4`（Host Agent）、`SKU-5`（多级 Master）之间**零运行期强绑**，仅通过开放线级契约（HMAC 签名请求头 `X-XDR-Visitor-Claims`、W3C `traceparent`、`Community ID v1`、OTLP `xdr.ext.*`）衔接。
   - 缺失前端 JS（`EVec128` 无损退化为 `EVec64`）、缺失任一端侧防护面（`ClientStackProfile.Compatible` 对缺省字段零冲突退化）、缺失 `xdr-master`（`direct` 模式直用 `principal_id`）或反代未配 `XDR_TRUSTED_PROXIES`（`L0` 隔离未验 XFF、`Health` 如实上报 `degraded` 并硬熔断入站源 IP 自动封禁）时，数据结构零报错分叉，自动化处置半径随证据置信度严格收紧。

## 2. 工程红线

1. **规格先行，代码为事实**：任何外部可观察行为、协议消息、安全边界或降级语义变更 MUST 走 OpenSpec `propose → apply → archive` 流程；`spec.md` 只写 RFC 2119 行为契约（`SHALL` / `MUST` + `WHEN` / `THEN` 场景），内部模块与算法细节写入 `design.md`，线协议字段与环境变量以 `proto/**` 和 `docs/protocol.md` 为唯一权威；现存有效规格与文档禁止反向引用历史归档路径。
2. **严格四层单向依赖与特权/GUI 物理隔离**：严禁 `crates/*` 反向依赖 `planes/*` 或 `master/*`；严禁不同防护面（`planes/host`、`planes/app`、`planes/gateway`、`planes/network`、`planes/cloud`）直接交叉依赖彼此内部代码；严禁根权限后台守护进程（`xdr-agent`、`xdr-ndr-sensor`、`xdr-gateway-guard`、`xdr-master`）链接桌面 GUI 或会话总线库；`master/` 严禁引入任何 AI/LLM 或概率黑盒研判逻辑。
3. **中性命名、许可证纯洁性与零空壳目录**：变量名、环境变量、Crate/二进制、协议包、默认系统路径（统一 `/etc/xdr/...`、`/var/lib/xdr/...`）与测试夹具镜像名（统一 `localhost/xdr/...`）一律使用品牌无关的中性命名（`xdr` / `XDR_*` / `xdr.agent.v1`），严禁将历史临时代号写入任何源码、默认路径、测试数据、文档或提交信息；严禁引入 GPLv2-only、AGPL-3.0 或 FoxIO License 1.1（`JA4S/H/L/X/SSH/T`）受限代码（BPF 内核程序统一采用 `Dual BSD/GPL`，仅净室实现 BSD-3-Clause `JA4`）；不保留废弃兼容别名，也不预先创建没有实际实现的空目录或占位 crate。
4. **控制面零信任铁律**：无论处于 `direct` 还是 `master` 拓扑、走 `grpc` 还是 `https-json` 控制模式，任何改变状态、热更新策略或读取敏感文件的远程载荷 MUST 封装在标准 CNCF DSSE v1 Ed25519 信封内并通过本机 `trust-state.json` 固定角色公钥、四大 `payloadType` 域隔离、目标 `agent_id`、`min_valid_key_epoch` 与有效期校验；外层明文字段（包括 `RegisterResponse` / `HttpEnrollResponse` / `HttpPollResponse` 中的只读展示字段 `workload_isolated`）一律不采信且绝不得直接触发状态变更，`AuthenticationFailed` 绝不回传任何状态回执。
5. **任意命令默认封禁与取证不进控制流**：裸 Shell/PowerShell 执行（`CommandKind::Exec` / OpenC2 `start/xdr_shell_command`）受编译期 `arbitrary-exec` 与运行期 `allowRemoteExec` 双重默认封禁；`FETCH_ARTIFACT` MUST 经 `xdr-safepath` 校验后流式带外直传预签名对象存储 URL。
6. **双门禁独立只读对抗审查铁律（Gate R1 + Gate R2）**：任何 OpenSpec 立项变更 MUST 在以下两个强制门禁派遣**独立只读对抗审查子代理（禁用写工具，绝不自审跳过）**：
   - **Gate R1（提案后、编码前）**：对 OpenSpec 变更四件套开展盲区补盲与对抗性设计审查，合入全部有效修订并通过 `openspec validate --all` 后方可开始编码；
   - **Gate R2（实现后、归档前）**：派遣全新独立只读审查子代理逐行审计落地代码与测试，修复全部确认有效的 `CRITICAL` / `HIGH` / `MEDIUM` 发现并补充对抗回归测试验证通过后，方可晋升规格并归档。
7. **严禁将联调/测试环境局部拓扑硬编码进共享算法引擎（防检测致盲铁律）**：严禁在 Tier 1 纯算法库（`xdr-netsec-engine`、`xdr-appsec-engine`、`xdr-lsm-policy`）中硬编码测试集群/控制面端口（如 `8443`、`6443`、`8102`、`4317`、`4318`、`8444..8446`）或一刀切屏蔽全部 RFC1918 / CGNAT（`100.64.0.0/10`）/ IPv6 ULA 内网东西向加密信标检测，防止常见 `:8443` C2 与内网横向跳板信标永久漏检；端侧自流量过滤（Self-Traffic Filter）MUST 严格收敛于实际配置的 `(server_ip, server_port)` 精确端点二元组，严禁按端口号全局丢弃业务或 K8s API（`:6443`）流量，亦严禁把宿主机/容器网桥网关 `/32` 自动塞入全局检测白名单。
8. **跨层环境变量、代理信任链与控制面底座唯一归属（防多端脑裂与降级手写铁律）**：任何跨探针共享环境变量（如 `XDR_HOSTNAME`、`XDR_TRUSTED_PROXIES`、`XDR_KEEPALIVE_INTERVAL_SECS`）MUST 在 Tier 1 `crates/xdr-proto` 提供唯一带长度与控制字符清洗的解析函数并同步写入 `docs/protocol.md`，确保同一探针在控制面注册与数据面 OTLP `Resource.attributes` 上绝不发生身份分裂；严禁在任何新增组件中绕过共享硬化底座手写降级版控制/数据循环（如缺失 TUF-lite 轮换与 `trust-state.json` 持久化、缺失落盘二阶段幂等回执、忽略 OTLP `partialSuccess`、允许空证书回退非 mTLS，或未校验 `XDR_TRUSTED_PROXIES` 即盲信 `X-Forwarded-For` 首跳）。

## 3. 提交前验证门禁

根 `Cargo.toml` 为虚拟 Workspace（当前包含 **14 个 Rust 成员 crate**），提交前须在仓库根目录通过以下全部门禁（针对特定包特性须显式传入 `-p <pkg>`；隔离构建 Node-API 插件时 MUST 使用 `--target-dir target/node-napi-build` 避免污染 `target/release/`）：

```bash
# 1. 全仓格式与默认安全特性静态检查（覆盖全部 14 个成员 crate）
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 2. 跨层协议底座特性矩阵与 4 路 Wasm 零 C 纯算法目标校验
cargo check -p xdr-proto --no-default-features
cargo check -p xdr-proto --no-default-features --features client
cargo check -p xdr-proto --no-default-features --features server
cargo check -p xdr-proto --no-default-features --target wasm32-unknown-unknown
cargo check -p xdr-appsec-engine --target wasm32-unknown-unknown
cargo check -p xdr-appsec-ffi --no-default-features --target wasm32-unknown-unknown
cargo check -p xdr-netsec-engine --target wasm32-unknown-unknown

# 3. 全 Workspace 单元测试与集成测试（全部 14 个成员 crate）
cargo test --workspace --all-targets

# 4. 主机探针开启 arbitrary-exec 门控特性的静态检查与回归测试
cargo clippy -p xdr-agent --all-targets --features arbitrary-exec -- -D warnings
cargo test -p xdr-agent --all-targets --features arbitrary-exec

# 5. 双架构纯 CO-RE C 内核引擎零警告编译与 ELF 调用图校验（H1 遥测 + H2 LSM，Dual BSD/GPL）
#    注：xdr-agent 的 ELF 静态调用图测试必须同时追踪直接调用（R_BPF_64_32）与 bpf_loop 回调指针（R_BPF_64_64 / BPF_PSEUDO_FUNC），
#    严禁任何 lsm.s/* 可达子程序引用 NET_SETS_{A,B}，严禁任何非睡眠挂点引用 bpf_rcu_read_{lock,unlock}。
clang -target bpfel -D__TARGET_ARCH_x86 -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/telemetry/xdr_telemetry.bpf.c -o /tmp/xdr_telemetry_x86.bpf.o
clang -target bpfel -D__TARGET_ARCH_arm64 -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/telemetry/xdr_telemetry.bpf.c -o /tmp/xdr_telemetry_arm64.bpf.o
clang -target bpfel -D__TARGET_ARCH_x86 -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/lsm/xdr_lsm.bpf.c -o /tmp/xdr_lsm_x86.bpf.o
clang -target bpfel -D__TARGET_ARCH_arm64 -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/lsm/xdr_lsm.bpf.c -o /tmp/xdr_lsm_arm64.bpf.o

# 6. 四语言 RASP 全量回归测试（如变更引擎或 FFI 须先隔离重建 .dylib / .node / .wasm）
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s planes/app/rasp-python/tests
(cd planes/app/rasp-go && CGO_ENABLED=0 go test -count=1 ./... && go test -race -count=1 ./...)
(cd planes/app/rasp-java && mvn test)
node --test planes/app/rasp-node/test/*.test.mjs

# 7. 跨平台静态校验（Windows MinGW 与 Linux Musl 纯库，如环境已装对应工具链）
CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc cargo clippy -p xdr-agent -p xdr-ndr-sensor -p xdr-gateway-guard --target x86_64-pc-windows-gnu -- -D warnings
cargo clippy -p xdr-safepath -p xdr-netsec-engine --target x86_64-unknown-linux-musl -- -D warnings
cargo clippy -p xdr-lsm-policy --features aya-pod --target x86_64-unknown-linux-musl -- -D warnings

# 8. OpenSpec 规格校验、中性命名与无归档反链红线检查
openspec validate --all
! rg -i 'sky''xdr|sky''net' proto/ crates/ planes/ master/ openspec/specs/ openspec/config.yaml docs/ README.md CHANGELOG.md Cargo.toml AGENTS.md
! rg 'openspec/changes/''archive' openspec/specs/ openspec/config.yaml docs/ README.md CHANGELOG.md AGENTS.md
```

## 4. 版本管理与发布铁律

完整发布规范与流水线以 `docs/release.md` 为唯一权威，发版 MUST 遵守以下红线：
1. **五轴正交解耦**：Monorepo 锁步发布版本（`vMAJOR.MINOR.PATCH`）与线级协议包版本（`v1`）、二进制 ABI（TLV `WireVersion` / `KernelClause 584B`）、运行期四平面策略版本轴及 TUF-lite 信任纪元严格解耦，严禁混用。
2. **SemVer 与 Cargo `0.y.z` 对齐**：`0.y.z` 演进期内，新增独立防护面或不兼容变更递增 `MINOR`（`0.(y+1).0`），100% 向后兼容的增量特性、Schema 扩充与安全加固递增 `PATCH`（`0.y.(z+1)`）；`1.0.0+` 后按标准 `MAJOR.MINOR.PATCH` 递增；正式 Tag 严禁残留 `-SNAPSHOT`/`-dev`。
3. **7 处多语言清单 + 嵌入式 Wasm 锁步升级**：发版 MUST 同步更新 `Cargo.toml`（及 `Cargo.lock`）、`planes/app/rasp-python/{pyproject.toml,xdr_rasp/__init__.py}`、`planes/app/rasp-node/package.json`、`planes/app/rasp-java/{pom.xml,rasp-agent/pom.xml,rasp-bootstrap-spy/pom.xml}`，并隔离重编 `.dylib` / `.node` / 入库 `xdr_appsec_ffi.wasm`。
4. **清零门禁与不可变附注 Tag**：发版前 `openspec/changes/` 除 `archive/` 外 MUST 清零、同步更新 `CHANGELOG.md` 并完整通过 §3 全部 8 项门禁与二进制 `version` 自检；使用品牌中性提交 `chore(release): vX.Y.Z` 与附注标签 `git tag -a vX.Y.Z -m "XDR Monorepo vX.Y.Z"`；**已发布的版本 Tag 严格不可变（严禁 `git tag -f` 覆盖或迁移）**；生产分发与在线自升级 MUST 附带离线 `xdr-ctl` 签发的 `release-manifest` CNCF DSSE v1 签名清单。
