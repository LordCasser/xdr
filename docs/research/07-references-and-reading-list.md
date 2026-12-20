# 权威参考文献、开源标杆源码导读与工程技术资料库

本资料库沉淀本轮调研引用的全部高影响力学术论文（2016–2026 为主，附带少数奠基性经典如 TUF/Ptacek-Newsham）、工业界标杆开源项目源码入口与许可证合规红牌矩阵，以及内核/运行时权威技术文档与协议标准，供团队在撰写 OpenSpec 提案、开展架构评审与编码实现时直接离线溯源查证。

---

## 1. 高影响力学术论文精读索引（按技术域分类）

### 1.1 主机审计、系统防致盲与溯源图（Provenance Graph）

| 论文与作者 | 会议 / 年份 | 核心解决的工程与安全命题 | 对本 XDR Monorepo 的直接启发与落地边界 |
| --- | --- | --- | --- |
| **NodeMerge**: *Template Based Efficient Data Reduction for Big-Data Causality Analysis* (Yutao Tang et al.) | ACM CCS 2018 | 解决应用启动加载大量只读共享库造成的图节点爆炸，用模板压缩合并只读库集合 | 用于端侧 `xdr-agent` 动态库/静态模板加载事件折叠，降低上行 EPS |
| **CPR**: *Causality-Preserving Reduction for System Audit Logs* (Zhang Xu et al.) | ACM CCS 2018 | 提出保持前后向因果可达性严格等价的多重读写边合并算法 | 指导 `planes/host/agent` 在进入 `xdr-spool` 前对同 `(proc, file)` 连续读写做因果等价聚合 |
| **HOLMES**: *Real-Time APT Detection through Correlation of Suspicious Information Flows* (Sadegh M. Milajerdi et al.) | IEEE S&P 2019 | 将底层审计事件流实时映射到 MITRE ATT&CK 高层战术场景图（HSG）并按信息流因果评分 | 确立本仓 Master 侧**战术溯源图（TPG）**的核心方法论：以确定性因果连通性而非单点告警成单 |
| **NoDoze**: *Combatting Threat Alert Fatigue with Automated Provenance Triage* (Wajih Ul Hassan et al.) | NDSS 2019 | 利用历史执行路径频率稀有度自动压制高频良性业务触发的告警疲劳 | 指导 Master 侧在 TPG 之上叠加 14 天宿主机/Pod 路径频率先验降噪 |
| **UNICORN**: *Runtime Provenance-Based Detector for Advanced Persistent Threats* (Xueyuan Han et al.) | NDSS 2020 | 基于 Weisfeiler-Lehman 图草图与演化直方图的整机异常行为建模 | 作为无监督图特征基线参考，但须结合 NDSS'23 拟态研究清醒认识其抗对抗短板 |
| **RapSheet**: *Tactical Provenance Analysis for Endpoint Detection and Response* (Wajih Ul Hassan et al.) | IEEE S&P 2020 | 构造极紧凑的战术溯源图（TPG），在原始审计日志滚动清理后仍保留跨周 APT 因果骨架 | 解决长周期多阶段 APT 关联中的存储成本难题，作为 `master/` 与分析中心核心数据结构 |
| **SEAL**: *Storage-Efficient Causality Analysis on Enterprise Security Logs* (Pengcheng Fei et al.) | USENIX Security 2021 | 提出无损/可控有损的因果图压缩与免解压直接图查询索引 | 为温冷层 Parquet/ClickHouse 溯源存储提供无解压压缩索引思路 |
| **RTAG**: *Enabling Refinable Cross-Host Attack Investigation with Efficient Data Flow Tagging and Tracking* (Yang Ji et al.) | USENIX Security 2018 | 研究跨主机动态污点追踪与惰性按需同步（Lazy Synchronization）机制，避免全网实时全量追踪的高昂开销 | 启发本仓端侧 `RecentConnRing` 惰性按需五元组回捞设计（替代不兼容企业中间件的包内硬染色） |
| **CLARION**: *Sound and Clear Provenance Tracking for Microservice Deployments* (Xutong Chen, Hassaan Irshad, Yan Chen, Ashish Gehani, Vinod Yegneswaran) | USENIX Security 2021 | 系统性解决 Linux 容器 `netns` 隔离与 Netfilter SNAT/DNAT 造成的微服务溯源图断裂，结合 Netfilter 钩子与 `conntrack` 还原跨命名空间因果边 | **直接指导本仓解决容器跨机缝合短板（F11）**：以宿主机 `nf_conntrack` NAT 翻译表补全容器出口 `nat_conn_tuple`，并用 `fexit/inet_csk_accept` 穿透容器入站 |
| **AIRTAG**: *Automated Attack Investigation via Log-based Text-to-Graph Learning* (Hailun Ding et al.) | USENIX Security 2023 | 面向海量异构安全日志的自动攻击调查图构建与证据语义对齐 | 指导证据锚定型 AI 研判的图查询抽象与外部确定性证据校验闭环 |
| **NODROP**: *Auditing Frameworks Need Resource Isolation — A Systematic Study on the Super Producer Threat* (Peng Jiang et al.) | USENIX Security 2023 | 揭示单一恶意高频进程（Super Producer）打爆共享 RingBuf 与 LRU 表致使整机审计失明的系统级漏洞，提出每任务资源隔离 | **直接驱动本仓 `xdr_lsm.bpf.c` 架构改造**：废弃全局 `PROC_STATE` LRU 表，改用 `BPF_MAP_TYPE_TASK_STORAGE` + 每任务事件令牌桶限流 |
| **Mimicry Attacks against PIDS**: *Sometimes, You Aren't What You Do* (Akul Goyal et al.) | NDSS 2023 | 实证通过向恶意进程注入良性噪声边成功逃逸 UNICORN、ProvDetector 等图嵌入检测器 | **核心架构警示**：拒绝用黑盒全图异常嵌入做自动阻断，坚守确定性因果战术图路线 |
| **Adversarial Provenance Evasion**: *Evading Provenance-Based ML Detectors with Adversarial System Actions* (Kunal Mukherjee et al.) | USENIX Security 2023 | 系统量化图 ML 检测器在真实攻击路径加噪与拆分下的鲁棒性失效边界 | 进一步印证纯 ML 溯源检测只适合辅助狩猎排序，不可替代内核确定性约束 |
| **KAIROS**: *Practical Intrusion Detection and Investigation using Whole-system Provenance* (Zijun Cheng et al.) | IEEE S&P 2024 | 基于时序图网络（TGN）的全系统无监督入侵检测与自动摘要子图重构 | 借鉴其按时间窗自动提取紧凑调查摘要子图（Investigation Summary Graph）的交互理念，用于告警后调查阶段 |
| **FLASH**: *A Comprehensive Approach to Intrusion Detection via Provenance Graph Representation Learning* (Mathews Rehman et al.) | IEEE S&P 2024 | 将语义编码（进程/路径文本语义）与图神经网络结合提升实体级检测精度 | 为上游分析中心异步狩猎引擎提供语义+结构联合建模参考 |

### 1.2 eBPF、验证器形式化安全与线速网络数据面

| 论文与作者 | 会议 / 年份 | 核心解决的工程与安全命题 | 对本 XDR Monorepo 的直接启发与落地边界 |
| --- | --- | --- | --- |
| **XDP**: *The eXpress Data Path: Fast Programmable Packet Processing in the Operating System Kernel* (Toke Høiland-Jørgensen et al.) | ACM CoNEXT 2018 | 确立 Linux 网卡驱动接收环先于 `sk_buff` 分配的线速可编程包处理架构 | `planes/network/xdp-guard` 理论基石；清晰界定 Native vs Generic 性能差距与 Ingress 单向边界 |
| **Prevail**: *Simple and Precise Static Analysis of Untrusted Linux Kernel Extensions* (Elazar Gershuni et al.) | ACM PLDI 2019 | 基于区间抽象域的多项式时间 eBPF 静态验证器（后被微软 `eBPF-for-Windows` 采用） | 理解跨平台 eBPF 验证模型差异及循环/指针界限收敛技巧 |
| **Jitterbug**: *Specification and Verification in the Field: Applying Formal Methods to BPF Just-in-Time Compilers in the Linux Kernel* (Luke Nelson et al.) | USENIX OSDI 2020 | 形式化验证 Linux 各架构 BPF JIT 编译器，发现并修复多处隐蔽代码生成漏洞 | 警示跨架构（x86_64/arm64）内核安全程序需在真实内核版本矩阵上做端到端回归测试 |
| **Agni**: *Verifying the Soundness of eBPF Verifier Range Analysis* (Harishankar Vishwanathan et al.) | CAV 2023 | 形式化检验 Linux 内核 eBPF Verifier `tnum`/有符号无符号区间推理，发现多处内核 soundness 缺陷 | 指导 `xdr_lsm.bpf.c` 编写防御性显式位掩码边界代码，不依赖特定版本 Verifier 巧合推导 |
| **Retina**: *Analyzing 100+ GbE Traffic on Commodity Hardware* (Gerry Wan et al., Stanford) | ACM SIGCOMM 2022 / 2024 | 纯 Rust 实现“声明式早期过滤分流 + 按需重组解析”的 100+ GbE 高速网络流量分析架构 | **`planes/network/dpi-sensor` 首选架构范本**：通过 Early Flow Shunting 摆脱加密大象流重组内存与 CPU 瓶颈 |
| **Whisper**: *Realtime Robust Malicious Traffic Detection via Frequency Domain Analysis* (Chuanpu Fu et al.) | USENIX Security 2021 | 用滑动窗口离散傅里叶变换（DFT）将加密流序列投影到频域实现线速、抗填充/抖动检测 | 适合直接以纯 Rust 落地在 `dpi-sensor` Stage 4，应对 TLS 1.3 / ECH 长流隧道与外泄 |
| **HyperVision**: *Detecting Encrypted Malicious Traffic via In-Memory Flow Interaction Graph* (Chuanpu Fu et al.) | NDSS 2023 | 通过内存级流交互图捕获短流加密扫描、分布式 C2 与爆破行为的无监督实时检测 | 与 *Whisper* 互补，解决单流特征不足的低频横向加密扫描与僵尸网络发现 |
| **Ptacek & Newsham**: *Insertion, Evasion, and Denial of Service: Eluding Network Intrusion Detection* (Thomas H. Ptacek & Timothy N. Newsham) | Secure Networks Technical Report, 1998 | 奠基性揭示旁路 NIDS 在 TCP 重叠分片、IP 分片与 TTL 歧义下的逃逸原理 | `dpi-sensor` TCP 重组引擎必须内置重叠异构载荷直接告警机制，绝不盲赌目标 OS 重组语义 |

### 1.3 WebAssembly 安全、AI/MCP 防护与零信任供应链

| 论文与作者 | 会议 / 年份 | 核心解决的工程与安全命题 | 对本 XDR Monorepo 的直接启发与落地边界 |
| --- | --- | --- | --- |
| **Wasm Binary Security**: *Everything Old is New Again: Binary Security of WebAssembly* (Daniel Lehmann, Johannes Kinder, Michael Pradel) | USENIX Security 2020 | 揭示 Wasm 线性内存内部无保护页导致传统 C/C++ 缓冲区溢出可在沙箱内任意覆写状态与数据 | **直接确立 `crates/xdr-appsec-engine` 强制 `#![forbid(unsafe_code)]` 红线**，避免 Wasm 规则引擎自身被畸形流量内部篡改 |
| **Swivel**: *Hardening WebAssembly against Spectre* (Shravan Narayan et al.) | USENIX Security 2021 | 解决多租户 Wasm 沙箱间的微架构推测执行侧信道与线性内存逃逸加固 | 指导多租户网关隔离规则配置与敏感密钥不留存在 Wasm 线性内存内 |
| **Indirect Prompt Injection**: *Not what you've signed up for: Compromising Real-World LLM-Integrated Applications* (Kai Greshake et al.) | ACM AISec / CCSW 2023 | 首次系统揭示外部不可信数据（网页/文档/工具输出）通过间接注入劫持 LLM Agent 控制流 | 说明仅过滤用户输入提示词远远不够，必须在网关/RASP 追踪外部工具输出污染 |
| **CaMeL**: *Defeating Prompt Injections by Design* (Edoardo Debenedetti, Ilia Shumailov, Nicholas Carlini, Florian Tramèr et al.) | arXiv:2503.18813, 2025 | 提出以显式控制流与数据流能力（Capability）隔离从体系结构上根治提示词注入 | **本仓 AI/MCP 护栏的核心理论支柱**：在 `wasm-waf`/RASP 引入外部工具返回数据污点标记与高危 Sink 能力门控 |
| **MCP Tool Poisoning & MCPTox** | 2025–2026 多篇实证基准研究 | 量化 MCP 工具 `description` 投毒（>70% ASR）与会话期 `tools/list` Rug Pull 动态篡改威胁 | 驱动在 `wasm-waf` 实现规范化 `tools/list` Schema SHA-256 钉扎与异常变更硬阻断 |
| **TUF**: *Surviving Compromises of Repositories* (Justin Samuel, Nick Mathewson, Justin Cappos, Roger Dingledine) | ACM CCS 2010 | 通过离线根密钥、职责分离、门限签名与冻结/回滚保护抵御在线密钥失陷 | **直接修正 `harden-signer-rotation-and-boot-verify` 提案**：根治单层轮换私钥泄露导致的 `u64::MAX` 人质锁定攻击 |
| **Uptane**: *Securing Software Updates for Automobiles* (Trishank Karthik Kuppusamy et al.) | USENIX / IEEE Vehicular Security, 2017–2019 | 将 TUF 演进到高危物理终端，强化离线设备与中间代理被完全攻陷后的端到端验证 | 与本仓 `XDR_UPSTREAM_MODE=master` 下“Master 失陷但探针端到端零信任不降级”的安全模型高度同构 |

---

## 2. 核心开源标杆项目源码导读与许可证合规矩阵

本仓全仓采用 **Apache-2.0 许可证** 且坚守 Tier 1 **纯 Rust 零 C 运行时依赖**。以下矩阵不仅指明各标杆项目最值得精读的源码子模块，更明确标出**许可证兼容红牌**与**不可盲目照搬的历史包袱**。

| 开源项目 | 语言栈 | 许可证（对照本仓 Apache-2.0 合规性） | 最值得精读的核心源码路径 / 模块 | 应规避的工程坑或不可照搬部分 |
| --- | --- | --- | --- | --- |
| **Cilium Tetragon** | Go + BPF C | 用户态 Apache-2.0；**BPF C 含 GPLv2（禁止拷贝源码）** | `bpf/process/bpf_generic_lsm_core.c`（Tail Call 拆分大型选择器评估）、`bpf/lib/bpf_d_path`（逆向 `d_parent` 路径重建） | 避免照搬其庞大的 Go 控制面与 K8s 强绑定配置体系，保持本仓无 K8s 单机独立运行能力 |
| **Aqua Tracee** | Go + BPF C (`libbpfgo`) | 用户态 Apache-2.0；**内核态含 GPLv2（禁止拷贝源码）** | `pkg/ebpf/c/`（多内核 CO-RE 兼容适配宏与容器 cgroup 事件富化） | 避免引入 CGO + `libbpf` 外部 C 构建链 |
| **Falco (`falcosecurity/libs`)** | C++ + BPF C | Apache-2.0（BPF 部分 MIT/GPLv2 双许可） | `driver/modern_bpf/`（现代 CO-RE `libpman` 管理、每 CPU RingBuf 丢包监控与动态缓冲尺寸） | 仅做纯异步观测，不具备本仓 BPF-LSM 同步零 TOCTOU 拦截与有状态污点阻断能力 |
| **KubeArmor** | Go + BPF C | Apache-2.0（BPF 部分双许可） | `KubeArmor/BPF/system_monitor.c` & `enforcer/`（LSM 路径匹配与文件阻断降级） | 避免照搬其 AppArmor/SELinux 规则字符串生成层带来的运维碎片化 |
| **Microsoft `ebpf-for-windows`** | C++ / C | MIT | `libs/execution_context/` 与 XDP/sock_addr 挂点实现 | **不可押注其做 Windows 文件/进程阻断与防杀自保护**，仅作网络数据面观察 |
| **Datadog `orchestrion`** | Go | Apache-2.0 | `internal/injector/`（`-toolexec` 编译期 Go AST 自动织入与依赖缓存治理） | 织入规则须做好 Go 版本升级与泛型语法边界回归测试 |
| **Datadog `libddwaf`** | C++ | Apache-2.0 | 规则树结构与微秒级预算控制架构 | C++ 底座不适配本仓零 C 运行时与轻量 `wasm32` 目标 |
| **OWASP Coraza & `coraza-proxy-wasm`** | Go / TinyGo | Apache-2.0 | `coraza-proxy-wasm`（Envoy `proxy-wasm` 生命周期与 Body 截断/放行边界处理） | 勿照搬 TinyGo Wasm GC 模型与海量回溯型 CRS 正则集 |
| **Baidu OpenRASP** | Java / JS / C++ | Apache-2.0 | 各语言 Sink 点上下文词法检测算法思想（如 SQL Token 结构比对） | **切忌重演在探针内嵌 V8/Rhino JS 引擎的历史弯路** |
| **eCapture** | Go + BPF C | Apache-2.0（BPF 部分双许可） | `kern/openssl_kern.c`、`kern/gotls_kern.c`（Go `RET` 指令偏移插桩替代 `uretprobe` 避开扩缩栈崩溃） | 生产严禁全主机无过滤挂所有进程 `uprobe`，须按 PID/Cgroup 精准定向 |
| **Pixie (Stirling)** | C++ + BPF C | Apache-2.0 | `src/stirling/source_connectors/socket_tracer/`（HTTP/2、gRPC、Go ABI 寄存器解析） | C++ 体积与内存消耗过高，仅借鉴协议帧解析与 ABI 识别算法 |
| **Suricata** | C + Rust | **红牌：GPLv2（严禁拷贝代码或链接）** | 仅可参考公开文档中的协议检测思路与多线程队列拓扑 | 绝对禁止引入其源码或静态库，避免触发 GPLv2 传染 |
| **Zeek & Spicy** | C++ | BSD-3-Clause | 标准化网络事件日志模型（`conn`/`dns`/`ssl`/`http`/`smb`） | 单流解析开销偏高，不适配 40–100GbE 轻量 Rust 探针 |
| **Stanford `retina`** | **纯 Rust** | MIT / Apache-2.0 | `core/src/subscription/` & `filter/`（编译期声明式过滤树、先分流后重组、零拷贝流水线） | 避免强绑 DPDK `vfio-pci` 独占网卡，应先提供 `AF_PACKET` v3 / `AF_XDP` 抽象 |
| **FoxIO `ja4`** | Python / 规范 | **混合风险：仅 `JA4` 为 BSD-3-Clause；`JA4S`/`JA4H`/`JA4L`/`JA4X`/`JA4SSH` 为非开源 FoxIO License 1.1** | 仅参考 BSD-3-Clause 的 `JA4` TLS/QUIC ClientHello 指纹规范 | **红牌警告：严禁在本仓实现或拷贝受 FoxIO License 约束的 `JA4+` 扩展组件** |
| **AWS `tough` (TUF-rs)** | **纯 Rust** | Apache-2.0 / MIT | `tough/src/schema/`（TUF 门限签名校验、角色委派、防冻结与防回滚检查） | 本仓仅需极简两层信任模型，直接内化核心原语进 `xdr-proto` 即可，无需引入重型 HTTP 仓库客户端 |
| **OpenTelemetry `otel-arrow`** | Go / **Rust** | Apache-2.0 | `rust/otap-df-engine/` & Arrow 列式字典压缩批处理设计 | 仅部署在 `master/server` 北向出流，勿塞入轻量端侧探针 |
| **Elastic EQL & Sigma Correlation** | 规范 / Go / Python | Apache-2.0 / 公开规范 | EQL `sequence by` 状态机语义与 Sigma 关联规则抽象 | 单主键 `sequence by` 不足以覆盖跨多跳祖先树与跨主机进程边，本仓需在其上扩展 `descendant_of` 与 `via_remote_edge` 因果谓词 |

---

## 3. 工业界权威工程文档、内核专题与安全标准

### 3.1 Linux 内核与 eBPF 权威专题
- **Linux Kernel Documentation (`Documentation/bpf/`)**：BPF-LSM (`prog_lsm.rst`)、Sleepable BPF Programs (`BPF_F_SLEEPABLE` 与 `rcu_read_lock_trace` 并发约束)、`BPF_MAP_TYPE_TASK_STORAGE`、`bpf_ringbuf` 以及 Netfilter `nf_conntrack` / Netlink `NFNLGRP_CONNTRACK` NAT 翻译元组结构。
- **LWN.net 内核机制深度报道**：`openat2(2)` 与 `RESOLVE_IN_ROOT` / `RESOLVE_NO_MAGICLINKS` 安全语义分析；Linux `fs/exec.c` 移除 `bprm->page[]` 转向 VMA 拷贝的历史变更说明；`tcx`（Linux 6.6 新一代 TC BPF Link 链式挂载）与 `XDP_FRAGS` 多分片帧设计。
- **攻防对抗基准参考**：*ebpfkit*（Guillaume Fournier / Sylvain Afchain, Black Hat / DEF CON 2021）、*TripleCross*（Marcos Sanchez, 2022）、*boopkit*（Kris Nóva, 2022）——验证 `lsm/bpf`、`lsm/bpf_map` 与 `lsm/sb_mount` 探针自保护完备性的必读红队案例。

### 3.2 Windows 与 macOS 平台官方规范
- **Microsoft Windows Driver Kit (WDK) 安全开发规范**：File System Minifilter Drivers（StreamContext 与 IRQL 分页 I/O 规范）、Windows Filtering Platform (WFP) Callout Drivers、Early Launch Antimalware (ELAM) 与 Protected Process Light (PPL) `ETW-TI` 接入指南、*PPLFault* 与 BYOVD 安全公告。
- **Apple Developer Documentation — EndpointSecurity Framework (`EndpointSecurity.h`)**：`ES_EVENT_TYPE_AUTH_*` `deadline` 强杀机制、`es_mute_path` / `es_mute_process`、`SystemExtensions` 部署与 MDM Full Disk Access (FDA) 策略配置。

### 3.3 应用层、AI/MCP、协议与数据标准
- **Proxy-Wasm ABI Specification (v0.2.1)**：Envoy / Istio / Higress 线性内存管理与流式 Filter 回调状态机规范。
- **Java Platform JEPs**：JEP 444（Virtual Threads）、JEP 481/487（Scoped Values）、JEP 454（Foreign Function & Memory API）、JEP 491（Synchronize Virtual Threads without Pinning）。
- **Python PEPs**：PEP 578（Runtime Audit Hooks）、PEP 703（Making the Global Interpreter Lock Optional in CPython）。
- **Cloud Security Alliance (CSA) MCP Security Whitepaper & IETF MCP Security Considerations Draft**：MCP 传输层隔离、工具清单完整性签名与最小权限代理架构。
- **RFC 8785 — JSON Canonicalization Scheme (JCS)**：跨语言结构化 JSON 确定性规范化与密码学签名标准。
- **OCSF（Open Cybersecurity Schema Framework, v1.3+）**：主机、应用、网络与云原生安全事件跨厂商统一分类与属性字典标准。
