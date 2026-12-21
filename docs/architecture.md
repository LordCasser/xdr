# XDR Monorepo 四层分层架构与多防护面规范

本文档定义本 XDR Monorepo 的**四层纵向单向依赖架构**、**横向多防护数据面（主机 / 应用 / 协议网关 / 网络 / 云原生）与 100% 确定性多级控制汇聚面（Master）的对称边界**、**标准开放数据面（OTLP + OCSF）与三模开放控制面（DSSE + TUF-lite + OpenC2）解耦架构**以及直连（`direct`）与多级级联 Master 节点（`master`，支持 `A -> B -> C -> D` 隔离网域级联看门狗）拓扑。全仓统一采用与品牌代号解耦的中性命名（`xdr` / `XDR_*`）。

## 1. 四层纵向骨架与单向依赖 DAG

```text
.
├── Cargo.toml                         # 根虚拟 Cargo Workspace（14 个纯 Rust 成员 crate，零外部 OpenSSL/zlib 依赖）
├── AGENTS.md                          # Monorepo 架构红线（含双门禁独立对抗审查红线 #6）、依赖约束与验证门禁
├── README.md                          # 顶层架构导览与构建测试入口
│
├── proto/                             # [Tier 0 跨语言协议契约层]（Rust / Go / Java / Python / Node / C++ / Wasm）
│   ├── opentelemetry/proto/           # 标准 CNCF OTLP Logs v1 四件套（common / resource / logs / collector/logs）
│   └── xdr/agent/v1/agent.proto       # 开放控制面 gRPC 服务、DSSE 信封、五层级身份、策略/取证扩展与跨机因果规范事件
│
├── crates/                            # [Tier 1 跨面共享核心库层]（7 个纯库，无守护进程与桌面 GUI 副作用）
│   ├── xdr-proto/                     # OTLP+OCSF 映射（含 ResourceMeta.extra_attributes）、OpenC2、Community ID v1、纯 Rust 零 C DSSE/TUF-lite 与密码学 PolicyScope（wasm32）、三模拓扑、XDR_HOSTNAME/XDR_GROUP/XDR_TRUSTED_PROXIES、mTLS gRPC/HTTP
│   ├── xdr-spool/                     # 三级优先级双通道（priority）、85%/15% 本地压缩缓存（Spool）、防回拨幂等回执簿（Receipts）、原子持久化 trust-state.json
│   ├── xdr-safepath/                  # 跨平台防 TOCTOU / 符号链接 / 19 类 Linux 伪文件系统 & FUSE / Windows UNC 与容器 openat2(RESOLVE_IN_ROOT) 安全底座
│   ├── xdr-lsm-policy/                # 声明式 LSM 策略模型（含 parentInContainer）、防自锁编译器（compile_with_protected_exes）、584B ABI 与 1:1 仿真器
│   ├── xdr-appsec-engine/             # #![forbid(unsafe_code)] 纯 Rust 多方言词法、JVM/Pickle 字节码扫描、线性有界 DFA 与 O(log N) 可信源 IP 阻断 blocked_client_cidrs（native + wasm32）
│   ├── xdr-appsec-ffi/                # 统一跨语言 RASP 与协议网关运行时（双向紧凑 TLV 含 TAG_PEER_IP/TAG_CLIENT_IP_TRUST、集中托管 TrustedProxyExtractor、C-ABI / 零头文件 JNI / Node-API v8 / wasm32、持久化 Receipts、labels、独立 OTLP+DSSE）
│   └── xdr-netsec-engine/             # #![forbid(unsafe_code)] 纯 Rust 零拷贝网络入侵检测引擎（含 beacon_exclude_endpoints，native + wasm32 + linux-musl）
│
├── planes/                            # [Tier 2 端侧防护数据面层]（横向正交，零跨面运行期耦合）
│   ├── host/                          # 主机防护面（已落地）
│   │   ├── bpf/                       # 双组纯 CO-RE C（Dual BSD/GPL：H1 4.18+ 遥测 + H2 5.17+ 可睡眠 TASK_STORAGE + 全挂点 bpf_loop BPF-LSM）
│   │   ├── status-ipc/                # 极简只读本机状态 IPC 库（xdr-host-status-ipc）
│   │   ├── tray/                      # 独立非特权桌面状态托盘（xdr-tray，独占 GUI/DBus 依赖）
│   │   ├── agent/                     # 纯后台特权守护进程（xdr-agent，零 GUI 依赖，Conntrack NAT / Community ID v1 / Windows 4624-4647 / 容器取件 / XDR_GROUP / 只读 imaExecBlockAvailable / 防 ABA hostIsolated / VFS PROTECTED_INODES 同步）
│   │   └── deploy/                    # 主机受控卸载脚本（uninstall.sh / uninstall.ps1）
│   ├── app/                           # 应用防护面（已落地：四语言深度进程内 RASP，零主机/网关耦合；统一收口 TrustedProxyExtractor、XFF 优先保留与 XDR_GROUP）
│   │   └── rasp-{python,go,java,node}/# 四段同构骨架（context/ + sinks_common/ + detectors_vm/ + bridge/）
│   ├── gateway/                       # 协议网关防护面（已落地：独立进程外边界/旁路线协议代理，零 RASP/主机耦合）
│   │   └── guard/                     # 纯 Rust #![forbid(unsafe_code)] 守护进程 xdr-gateway-guard（HTTP/1.1、FastCGI 头阶段 blocked_client_cidrs、MySQL 线协议、XDR_GROUP）
│   └── network/                       # 网络防护面（已落地：纯只读旁路网络入侵检测，无内联抗 DoS 丢包）
│       └── ndr-sensor/                # 纯旁路守护进程 xdr-ndr-sensor（单 RX 环多 Worker 对称分流、精确自流量过滤、.pcap/.pcapng、85%/15% 钉扎 PcapRing、XDR_GROUP 作用域验签）
│
├── master/                            # [Tier 3 控制与汇聚面层]（已落地：100% 确定性零 AI/LLM、零私钥零外部 TIP 凭据，#![forbid(unsafe_code)]）
│   ├── ctl/                           # 离线零信任密钥仪式、三平面策略防自锁预检（含 --scope-{service,group,agent} 与 blocked_client_cidrs）与原样字节联署工具（xdr-ctl）
│   └── server/                        # 多级确定性控制汇聚节点（xdr-master：四通道隔离、Admin 回执查询与跨级确认隔离态对账、版本优先分作用域隔离与级联清理、级联看门狗、跨机关联、>=90% 噪声折损）
│
├── docs/                              # 架构规范（architecture.md）、开放协议契约（protocol.md）与演进调研/对抗审查台账（research/）
└── openspec/                          # 全仓唯一规格与架构设计权威（8 大正交权威能力面 specs/）
```

### 内部 Crate 单向依赖 DAG

```mermaid
flowchart TD
    P0["Tier 0: proto/opentelemetry/** + proto/xdr/agent/v1/agent.proto"]

    subgraph T1["Tier 1: crates/ 跨面共享核心库层（7 个纯库）"]
        PROTO["xdr-proto\nOTLP/OCSF · OpenC2 · Community ID v1 · DSSE/PolicyScope(wasm32)\nXDR_HOSTNAME · XDR_GROUP · TrustedProxyExtractor"]
        SPOOL["xdr-spool\n分级队列 · 85%/15% Spool · Receipts · trust-state.json"]
        SAFE["xdr-safepath\n防 TOCTOU · 伪文件系统/FUSE · openat2 容器根"]
        LPOL["xdr-lsm-policy\nLSM 防自锁编译 · 584B ABI · parentInContainer · 仿真器"]
        AENG["xdr-appsec-engine\n纯 Rust 多方言/字节码/DFA · blocked_client_cidrs(wasm32)"]
        AFFI["xdr-appsec-ffi\nTLV(PEER_IP/TRUST) · 集中 TrustedProxyExtractor · C/JNI/N-API/Wasm · OTLP/DSSE"]
        NENG["xdr-netsec-engine\n纯 Rust DPI/重组/JA4/Whisper/HyperVision(wasm32)"]
    end

    subgraph T2["Tier 2: planes/ 端侧各防护面（彼此零运行期耦合）"]
        HOST["planes/host\nxdr-agent(imaExecBlockAvailable) · xdr-tray · CO-RE BPF C"]
        APP["planes/app\nrasp-{python,go,java,node}（进程内 RASP · 统一反 XFF 投毒）"]
        GW["planes/gateway\nxdr-gateway-guard（HTTP/FastCGI/MySQL 进程外协议代理）"]
        NET["planes/network\nxdr-ndr-sensor（纯只读旁路 NDR）"]
    end

    subgraph T3["Tier 3: master/（100% 确定性零 AI/零私钥中间层）"]
        CTL["master/ctl\nxdr-ctl 离线签名(--scope-*)与三平面预检"]
        SRV["master/server\nxdr-master 回执查询 · 分作用域隔离/清理 · 级联看门狗 · 跨机关联"]
    end

    P0 --> PROTO
    PROTO --> SPOOL
    PROTO --> LPOL
    AENG --> AFFI
    PROTO --> AFFI
    SPOOL --> AFFI

    PROTO --> HOST
    SPOOL --> HOST
    SAFE --> HOST
    LPOL --> HOST

    AFFI --> APP

    PROTO --> GW
    AENG --> GW
    AFFI --> GW

    PROTO --> NET
    SPOOL --> NET
    SAFE --> NET
    NENG --> NET

    PROTO --> CTL
    LPOL --> CTL
    AENG --> CTL
    NENG --> CTL

    PROTO --> SRV
    SPOOL --> SRV
    SAFE --> SRV
    LPOL --> SRV
    AENG --> SRV
    NENG --> SRV
```

### 分层依赖红线

1. **禁止自底向上反向依赖**：`Tier 0 (proto/)` 零代码依赖；`Tier 1 (crates/)` 严禁依赖 `planes/*` 或 `master/*`；`Tier 3 (master/)` 仅依赖 `Tier 1 (crates/)`，严禁依赖 `planes/*`。
2. **禁止数据面横向直连代码或运行期私有中继耦合，且严格区分进程内 RASP 与进程外协议网关**：`planes/host`、`planes/app`、`planes/gateway`、`planes/network`、`planes/cloud` 之间不得相互引用内部代码，也不要求彼此通过私有宿主机本机 Socket 代理才能工作；各防护面均直接经标准开放数据面（OTLP / OCSF JSONL）与开放控制面（`static` / `https-json` / `grpc` + DSSE）独立运行，跨面因果仅凭环境坐标（`trace_id`、`span_id`、五元组、`community_id`、`xdr.nat_community_id`、`session_uid`、`cgroup_id`）自然缝合。其中 **`planes/app/rasp-*` 仅承载进程内真实语言 VM / Sink 运行时防护**，而 **`planes/gateway/guard`（`xdr-gateway-guard`）独占进程外边界/旁路线协议代理职责**——在 HTTP/FastCGI 模式仅执行诚实的线性 DFA 虚拟补丁、受 `IpTrust` 严格门控的 `blocked_client_cidrs` 源 IP 阻断（`OCSF 6003`）与专用 URI 路径遍历校验（绝不把未定型的查询/表单/JSON 参数拼入伪造 SQL/Shell 模板），真实 SQL 词法检测（`OCSF 6002`）仅在 MySQL 线协议模式对真实 `COM_QUERY`/`COM_STMT_PREPARE` 执行，且直接复用 Tier 1 `xdr-appsec-ffi` + `xdr-proto` 共享零信任控制/数据底座，严禁另起炉灶手写降级版控制循环。
3. **特权守护进程与桌面 UI 物理隔离**：后台守护进程（`xdr-agent`、`xdr-ndr-sensor`、`xdr-gateway-guard`、`xdr-master`）严禁链接桌面图形界面或会话总线库；桌面状态展示（`xdr-tray`）独立成包，仅通过最小只读 IPC（`xdr-host-status-ipc`）通信。
4. **核心协议与判定引擎零 C 跨目标复用**：`crates/xdr-proto --no-default-features`、`crates/xdr-appsec-engine`、`crates/xdr-appsec-ffi --no-default-features` 与 `crates/xdr-netsec-engine` 零 `ring`/零 `tokio`/零 `tonic`，可直接编译至 `wasm32-unknown-unknown`。

## 2. 横向多防护面与控制面现状及演进蓝图（遵循零空壳原则）

| 层次与路径 | 职责定位 | 已落地形态与技术栈 | 共享底座复用方式 |
| --- | --- | --- | --- |
| [`planes/host/`](../planes/host/README.md) | **主机层防护**（已落地） | `xdr-agent`（Rust 守护进程，支持 `XDR_GROUP` 作用域验签、Linux 只读 `Health.imaExecBlockAvailable` 零副作用探测、防 ABA 非阻塞 `Health.hostIsolated` 及内核/用户态协同 `PROTECTED_INODES` 生命周期同步）、双组纯 CO-RE C（`Dual BSD/GPL`：H1 4.18+ 遥测与 H2 5.17+ 可睡眠 `TASK_STORAGE` + 全挂点 `bpf_loop` BPF-LSM）、`xdr-tray`、`xdr-host-status-ipc`、`deploy` | `crates/xdr-{proto,spool,safepath,lsm-policy}` |
| [`planes/app/`](../planes/app/README.md) | **应用层多语言深度 RASP**（已落地） | 四语言进程内深度 RASP（`rasp-python`、`rasp-go` `CGO_ENABLED=0`+`wazero` 解释器+`-toolexec` 织入器、`rasp-java` OW2 ASM+纯 Rust JNI+Loom 安全、`rasp-node` ESM 虚拟模块包装+CJS+N-API v8），四段同构 `context/ + sinks_common/ + detectors_vm/ + bridge/`；移除中间件对 XFF 首跳的盲信，优先保留 `X-Forwarded-For` 右侧跳并经 `TAG_PEER_IP` 统一收口至共享 `TrustedProxyExtractor` 与 `blocked_client_cidrs` | `crates/xdr-appsec-engine`（native+wasm32）+ `crates/xdr-appsec-ffi`（集中 `TrustedProxyExtractor` + 独立 OTLP/DSSE + `XDR_GROUP`，零主机/网关耦合） |
| `planes/gateway/` | **独立进程外协议网关防护**（已落地） | `planes/gateway/guard`（`xdr-gateway-guard`，纯 Rust `#![forbid(unsafe_code)]`）：支持 HTTP/1.1（规范化路由、防走私与逐跳头剥离、读体前 `blocked_client_cidrs` 前置阻断、有界增量体 `413` 门控）、FastCGI（`FCGI_KEEP_CONN` 多请求完整检测、头阶段 `blocked_client_cidrs`、两跳代理信任链与 `FCGI_CANT_MPX_CONN`）与 MySQL/MariaDB 线协议（`HandshakeV10` 剥离 `CLIENT_COMPRESS`/`CLIENT_SSL`/`CLIENT_ZSTD`/`CLIENT_QUERY_ATTRIBUTES`、同步写与有界多包重组、真实 `SqlDialect::MySql` 词法拦截）；基于 `TrustedProxyExtractor` 实施反 XFF 投毒与 `L0` 降级，支持 `XDR_GROUP`，HTTP/FastCGI 严禁伪造 SQL/Shell | `crates/xdr-{proto,appsec-engine,appsec-ffi}`（直接复用 3×3 零信任控制/数据底座、持久化回执与 DSSE `SET_WORKLOAD_ISOLATION`，零 RASP/主机耦合） |
| [`planes/network/`](../planes/network/README.md) | **纯旁路网络入侵检测 NDR**（已落地） | `xdr-ndr-sensor`（纯只读旁路，零主动发包/零抗 DoS 丢包）：Linux `AF_PACKET TPACKET_V3` 单 RX 环多 Worker 对称分流 + 全平台 `.pcap`/`.pcapng` 离线 `replay`、精确配置端点自流量过滤、85%/15% 高危钉扎 `PcapRing` + `CarvedVault`、BSD-3-Clause `JA4` + RFC 9001/9369 QUIC Initial + O(1) LRU *Whisper*/*HyperVision*（含 `beacon_exclude_endpoints`）与 `XDR_GROUP` 作用域验签 | `crates/xdr-{proto,spool,safepath,netsec-engine}` |
| [`master/`](../master/README.md) | **100% 确定性多级控制与汇聚面**（已落地） | `xdr-ctl`（离线零信任签名与三平面策略预检 CLI，支持互斥 `--scope-{service,group,agent}` 与 `blocked_client_cidrs` 校验）+ `xdr-master`（四通道物理隔离、持久化 mTLS 身份绑定、零私钥加密预检与前向单调分环熔断、Admin 只读回执单查/批量查询及 `/v1/admin/{fleet,routes}` 跨级确认隔离态透出、版本优先分作用域策略隔离持久化与级联清理、子树 `app_name`/`group` 与隔离态跨级路由、全表配额隔离跨机/跨面双向因果缝合、确定性误报消减与 `>=90%` `RegionalHoldBuffer` 噪声折损、北向分层 `xdr-spool` 导出及 `A->B->C->D` 级联看门狗与反 SSRF 同域 `ActiveBackChecker`） | `crates/xdr-{proto,spool,safepath,lsm-policy,appsec-engine,netsec-engine}` |
| `planes/cloud/` 与后续按需扩展 | **后续按需立项扩展**（零空壳原则） | K8s Admission Webhook 与容器微隔离协同、可选 `OpenTIVec` 访客身份套件、网关后端 TLS/PostgreSQL 扩展、多轮有状态 AI/MCP 工具清单钉扎与 CaMeL 能力护栏、无侵入 TLS `uprobe` | 走 OpenSpec `propose` + Gate R1/R2 独立立项 |

## 3. 数据面与控制面正交解耦及多级隔离网域拓扑（`direct` vs `master` `A -> B -> C -> D`）

探针将**数据面导出**（`XDR_DATA_SINK = otlp-grpc | otlp-http | jsonl`，`XDR_OTLP_ENDPOINT`）与**控制面接入**（`XDR_CONTROL_MODE = grpc | https-json | static`，`XDR_CONTROL_ENDPOINT`）独立配置，同时通过 `XDR_UPSTREAM_MODE = direct | master` 声明上行拓扑；在多隔离网域集群下，各级 Master 以 `PROBE_LAYER_MASTER = 5` 逐级注册成树（`A -> B -> C -> D`），防火墙仅需放通相邻层级 Master 间通信，每级执行本地零事件双通路保活消费、反 SSRF 同域 `ActiveBackChecker` 反查与精确 `broken_edge` 断链定位上报：

```mermaid
flowchart LR
    subgraph Zone1["隔离网域 1"]
        A["端侧探针 A\nplanes/{host,app,gateway,network}\n零事件 30m 双通路保活"]
        B["网域 Master B\n四通道隔离 · 同域 ActiveBackChecker\n跨机缝合 · >=90% 噪声折损"]
    end

    subgraph Zone2["区域汇聚域"]
        C["区域 Master C\nSubtreeRouteTable · BehindBrokenMaster\nPausedAwaitingQuorum"]
    end

    subgraph Core["根控制域 / 上游分析平台"]
        D["根 Master D / 上游 OTLP 平台\nD->C->B->A 指令 · A->B->C->D 回执\n精确 broken_edge 断链坐标"]
        CTL["离线 xdr-ctl\n零私钥仪式 · 三平面预检 · --cosign"]
    end

    A <-->|"Control/Data mTLS"| B
    B <-->|"Master-Peer mTLS (仅放通相邻域)"| C
    C <-->|"Master-Peer mTLS"| D
    CTL -. "离线签名 DSSE 提交 Admin API" .-> D
```

### 核心安全不变量

1. **全货架开放标准，零厂商锁定**：数据面全面采用 CNCF OTLP Logs v1 与 OCSF 语义，控制面承载标准 CNCF DSSE v1 与 OASIS OpenC2 安全扩展，支持无 `.proto` 依赖的极简 `https-json` 与免外连 `static` 模式。
2. **端到端 DSSE + TUF-lite 与密码学 `PolicyScope` 零信任不因多级 Master 中继降级**：无论直连还是跨 `A -> B -> C -> D` 多级中继，所有指令、三平面策略包与升级清单均由端侧 `trust-state.json` 固定 Ed25519 公钥按四大 `payloadType` 域隔离验签，且策略包在端侧进一步校验密码学 `PolicyBundlePayload.scope`（`"fleet"` / `"agent:<id>"` / `"service:<name>"` [`app_policy` 专用] / `"group:<name>"`）阻断跨服务降级重放；`xdr-master` 持久化分作用域策略槽位并按最高版本号优先（同版本窄作用域优先）解析，配合 `POST /v1/admin/policy-scopes/clear` 级联清理，全程零私钥仅校验并原样字节转发。
3. **Pull 模式威胁情报 Path A 零私钥边界（`REQ-XDR-4`）**：外部威胁情报平台（TIP）按需拉取、标签组筛选以及面向三平面（`NetSecPolicy.threat_intel`、`LsmPolicy.networkSets`、`AppSecPolicy.blocked_client_cidrs`）的策略编译与 DSSE 签名完全归属第三层 SOC `Fleet` 或离线 `xdr-ctl`；`xdr-master` 严禁持有任何签名私钥、外部 TIP 拉取连接器/凭据或脱离四大 `payloadType` 域隔离的独立 TI 包类型，确保隔离网域单向边界与 Zero-Key 模型不被破坏。
4. **冷启动策略防离线篡改**：主机 `lsm-policy.dsse.json` 与网络 `network-policy.dsse.json` 均以 `0600` 原子持久化，重启早于外连强制复验 DSSE 签名与 `min_valid_key_epoch`，遭篡改时拒绝加载并上报 `policyIntegrityTampered=true`。
5. **带外取证、严格 fail-closed 与双门禁对抗审查**：取证大载荷（`FETCH_ARTIFACT`）恒定经预签名定长 `PUT` 带外直传；非法配置、残缺 mTLS、损坏 `trust-state.json` 或非法 `XDR_KEEPALIVE_INTERVAL_SECS` / `XDR_COMMUNITY_ID_SEED` / `XDR_GROUP` / `XDR_TRUSTED_PROXIES` 均启动 fail-closed 退出；所有演进变更遵循 Gate R1（规格补盲）+ Gate R2（实现对抗审计）双独立只读审查红线（完整审查台账见 [`docs/research/08-adversarial-reviews-and-remediations.md`](research/08-adversarial-reviews-and-remediations.md)）。
