# 网络防护面（`planes/network`）演进：XDP/TC 线速微隔离、Rust 零拷贝旁路 DPI 与加密流量分析

主机层的 `BPF-LSM`（`socket_connect` / `socket_sendmsg` / `socket_bind`）可以精确把每一次网络连接归因到具体进程和容器，但仅靠主机探针无法构成完整的网络纵深防线。本文从网络层不可替代的盲区切入，系统论证 [`planes/network/`](../architecture.md) 下内联线速组件 `xdp-guard` 与旁路深度传感器 `dpi-sensor` 的技术路线、绕过陷阱、开源协议雷区及无解密加密流量分析算法。

---

## 1. 已有主机 Socket LSM 为何仍必须建设 `planes/network`

主机探针与网络传感器之间不是重复建设，而是观测视角与抗篡改边界的互补：

1. **无探针资产盲区**：企业数据中心与办公网中普遍存在无法安装主机探针的资产——交换机/路由器/防火墙管理口、IP 摄像头与工业 IoT 设备、打印机、存储阵列、闭源商业虚拟设备以及未纳管的影子虚拟机。这些节点恰恰是横向移动与持久化潜伏的高频跳板。
2. **主机失陷致盲后的外部独立见证**：如果攻击者通过内核 0-day 或 Windows BYOVD 彻底压制了失陷终端的本地遥测，唯有物理独立部署在交换机镜像口（SPAN/TAP）或边界网关的 `dpi-sensor` 仍能不受干扰地捕获外联 C2 心跳、内网扫描与数据回传。
3. **Socket 语义之下的 L2/L3 与协议畸形攻击**：ARP/NDP 欺骗、VLAN Hopping、SYN/UDP 反射洪泛、利用 `AF_PACKET` / `SOCK_RAW` 构造的裸包探测以及 ICMP/DNS 隐蔽隧道，发生在主机常规 TCP/UDP Socket 状态机之外或之前，需要在驱动接收环与网线抓包层面直接处理。
4. **跨全网的东西向交互图谱**：单一主机只能看见自己的局部套接字；只有汇聚交换机东西向镜像流量，才能实时构图识别低频分布式内网横向探测（例如每分钟仅探测 1 台主机的慢速扫描）。

---

## 2. 线速内联防护（`planes/network/xdp-guard`）：XDP 与 TC `tcx` 深水区

基于 Høiland-Jørgensen 等人在 **ACM CoNEXT 2018** 提出的 XDP（*The eXpress Data Path*）架构，以及 **Cilium**、**Meta Katran**、**Cloudflare** 在千万级 PPS 生产环境验证过的实践，`planes/network/xdp-guard` 定位为宿主机与边界网关的线速包过滤、端口扫描/DDoS 遏制与流元数据提取底座。

### 2.1 四个必须前置规避的内核与网卡陷阱

1. **Native XDP 静默退化为 Generic (`SKB`) 模式的性能陷阱**：
   XDP 之所以能达到单核 10–24 Mpps 的线速丢包能力，是因为程序在网卡驱动 RX 环收包之后、内核分配庞大的 `struct sk_buff` **之前**执行 `XDP_DROP`。但若目标网卡驱动未实现 `ndo_bpf`（例如某些老旧云厂商半虚拟化驱动或虚拟网桥），使用宽松挂载标志会静默退化到 `XDP_FLAGS_SKB_MODE`（此时内核已经分配了 `sk_buff`，丢包吞吐直接腰斩 70% 以上）。
   - **工程准则**：加载器必须显式上报挂载模式（`native` / `offload` / `generic`）至 `Health` 状态快照，不允许在生产网关静默退化而不告警；在 `generic` 模式下仅用于功能联调与低吞吐主机。
2. **XDP 仅覆盖 Ingress —— Egress 微隔离必须协同 TC eBPF（`tcx`）**：
   XDP 挂载在网卡接收路径（Ingress），**根本不存在 Egress XDP 钩子**。若要实现宿主机或容器对恶意 C2 外联 IP 的线速出向阻断与双向流状态跟踪，必须形成 **“Ingress XDP + Egress TC (`tcx`, Linux 6.6+ 原生 link 挂载 / 5.10–6.5 `cls_bpf` 兼容)”** 协同架构，两侧共享内核 `BPF_MAP_TYPE_LPM_TRIE`（CIDR 规则表）与 `BPF_MAP_TYPE_LRU_HASH`（Conntrack 流表）。
3. **多帧分片（Jumbo Frames / GRO）与 `XDP_FRAGS`**：
   传统 XDP 假定整个报文位于单个内存页（MTU <= ~3500B）内，`data` 到 `data_end` 线性连续。开启 Jumbo Frame（MTU 9000）或部分云主机 GRO 时，未声明 `BPF_F_XDP_HAS_FRAGS` 的 XDP 程序将直接加载失败或丢弃大包。现代实现须在 Linux 5.18+ 上支持 `XDP_FRAGS`（并利用 `bpf_xdp_load_bytes` 读取跨页头字段）。
4. **与宿主机 `nftables`、K8s CNI（Cilium / Calico）多程序共存冲突**：
   同一张网卡默认只能挂一个 XDP 程序，直接 `BPF_LINK_CREATE` 硬挂会顶掉或被 Cilium / Calico eBPF 数据面拒绝！
   - **工程解法**：采用 **`libxdp` 多程序分发器（Dispatcher）规范**（或 Linux 6.6+ TC 的 `tcx` 优先级链），以可组合 `XDP_PASS` 链式顺序挂载：防御性黑名单丢包优先执行，合法业务流量无损透传给下游 CNI 路由与 `nftables`（注意绕过与 Kubernetes NodePort / VXLAN Hairpin 流量相关的源地址校验，防止误杀集群内正常转发流）。

### 2.2 eBPF 有状态 Conntrack 的非对称路由边界

在独立边界或旁挂网关部署 `xdp-guard` 时，常见失误是假设双向流量必然经过同一张网卡，进而对没看到 `SYN-ACK` 的 TCP 流量按“非法状态”直接 `XDP_DROP`。企业网络广泛存在 ECMP 非对称路由，因此 `xdp-guard` 必须将**无状态精确封禁（LPM Trie IP/CIDR + SYN Flood SYN-Cookie 缓解）**与**有状态流表观测/严控模式**解耦：默认仅在单宿主本机边界（出入流量必然经本机网卡）启用严格有状态阻断，在多路径边界网关对非对称流降级为无状态规则 + 旁路行为观测。

---

## 3. 旁路深度流量解析（`planes/network/dpi-sensor`）架构选型

面向交换机 SPAN/TAP 镜像流量或宿主机全流量旁路检测，工业界存在四条典型技术路线，必须结合本仓 **Apache-2.0 许可证红线、纯 Rust 零 C 依赖底座与 10–100GbE 扩展性** 做出清晰取舍。

### 3.1 四条主流路线硬对比

| 路线 | 典型代表 | 许可证与依赖合规性 | 吞吐与内存安全性 | 对本仓的工程评价 |
| --- | --- | --- | --- | --- |
| **路线 1：嵌入/魔改 Suricata** | Suricata（C 底座 + Rust L7 解析器） | **红牌：GPLv2**（静态链接或派生整合会直接污染本仓 Apache-2.0 代码树） | 成熟，社区 ET/Snort 规则丰富；但 C 抓包与流引擎构建链重 | **严禁直接嵌入代码**；仅可作为外部旁路告警源通过标准化接口对接，不可成为仓内 `dpi-sensor` 源码依赖 |
| **路线 2：嵌入/封装 Zeek + Spicy** | Zeek（C++）+ Spicy 解析器编译器 | BSD-3-Clause（合规） | 协议日志质量极高；但单流 C++ 状态机与脚本解释器 CPU 开销大，难以单机扛 40–100GbE | 日志 Schema 设计（`conn.log`、`dns.log`、`ssl.log`、`http.log`）极值得借鉴，但不适合作为轻量统一 Rust 探针底座 |
| **路线 3：DPDK + Stanford `Retina` 范式** | **Retina**（Gerry Wan et al., **ACM SIGCOMM 2022/2024**，纯 Rust） | MIT/Apache-2.0 友好（DPDK 为 BSD-3-Clause） | **突破性架构**：纯 Rust 内存安全 + “先硬件/早期过滤分流、后流重组解析”，单机商用硬件实测跑通 **100+ GbE** | **核心架构蓝本**，唯一工程门槛是 DPDK `vfio-pci` 需要独占整块物理网卡，无法直接在普通业务云主机上无缝旁挂 |
| **路线 4：`AF_XDP` (UMEM 零拷贝) / `AF_PACKET` TPACKET_V3 + 纯 Rust 解析器** | 自研纯 Rust 传感器（`nom`/`winnow` 协议解析 + `Retina` 级联分流思想） | **100% Apache-2.0，零外部 C 运行时依赖** | `AF_PACKET` v3 兼容一切 Linux 虚拟机/云主机（1–10Gbps）；`AF_XDP` 零拷贝在支持驱动下轻松达 20–40Gbps 且**不独占剥离内核协议栈** | **本仓最优默认路线**：通过 Trait 抽象收包层，默认支持 `AF_PACKET` v3 与 `AF_XDP`，预留可选 `--features dpdk` 面向专用百 G 物理探针设备 |

### 3.2 吸收 Stanford `Retina` 核心思想：先分流、后重组（Early Flow Shunting）

传统 DPI（包括未调优的 Suricata/Zeek）在面对数据中心 10–100Gbps 流量时被压垮的根本原因，是**把所有流量（包括占比 80% 以上的视频、对象存储同步、数据库备份大象流）都送进昂贵的 TCP 乱序重组和 L7 状态机**。

Stanford **Retina**（ACM SIGCOMM 2022/2024）证明了用声明式级联过滤解决这一瓶颈的巨大收益。应用到本仓 `planes/network/dpi-sensor`，流处理管道应设计为四级漏斗：

```mermaid
flowchart LR
    RX["收包抽象层\nAF_PACKET v3 / AF_XDP / (可选 DPDK)"]
    L23["Stage 1: 无状态隧道剥离与 L2-L4 解析\nVLAN/QinQ/VXLAN/Geneve + 5-Tuple 哈希分核"]
    SHUNT["Stage 2: Early Flow Shunting（大象流截断）\n流表命中 Shunted 标志 -> 仅更新包数/字节数统计，直接跳过重组"]
    L4["Stage 3: 有界 TCP 流重组与协议识别\n提取首部 N KiB：DNS / HTTP / SMB / SSH / TLS ClientHello / QUIC Initial"]
    L7["Stage 4: 解析与智能特征提取\n纯 Rust L7 解析 + BSD JA4 + Whisper 频域 / HyperVision 流图 -> xdr-spool"]

    RX --> L23 --> SHUNT
    SHUNT -- "未截断新流 / 明文控制协议" --> L4 --> L7
    SHUNT -- "已完成 TLS 握手且超 N KiB 的加密大象流" --> STAT["仅保留低成本包长/时间序列统计\n不分配重组缓存"]
```

- **大象流截断（Shunting）**：对一条 TLS 1.3 加密传输流，一旦完成前几个报文的 `ClientHello` / `ServerHello` 握手解析（拿到 SNI、ALPN、`JA4` 指纹与证书摘要）且累计净荷超过配置阈值（如 16–32 KiB），立即在内核 XDP 侧或用户态流表置位 `SHUNTED` 标志——此后该连接上哪怕继续传输 100 GB 备份数据，DPI 仅以零拷贝方式记录其包长/时间序列供加密流量模型（第 4 节）使用，彻底跳过 TCP 重组与正则引擎。

### 3.3 旁路 DPI 绕过与抗打爆的五个经典深坑

自 Ptacek & Newsham（1998）以来，针对旁路 IDS/DPI 的逃逸手法从未过时，编写 Rust 重组引擎时必须作为内置不变量设计：

1. **TCP 重叠分片（Overlapping Segments）二义性**：攻击者发送两个序列号重叠但内容不同的 TCP 分片（如第一片填无害字符，第二片用相同或偏移 1 字节序列号填攻击载荷），Linux、Windows、BSD 协议栈对“保留旧数据还是覆盖新数据”策略各异。旁路传感器若无法获知目标主机 OS，应直接把**非重传、不同内容载荷的重叠 TCP 分片本身标记为高危异常事件（`TCP_OVERLAP_EVASION`）**，而不是赌一种单一重组策略。
2. **多层封装剥离**：现代云内与数据中心镜像流量普遍带 `802.1Q` / `QinQ` 双层 VLAN、以及 `VXLAN`（UDP 4789）/ `Geneve`（UDP 6081）/ `GRE` 隧道头，解析器必须支持有界递归剥离（最多 3 层，防畸形自套包死循环）并同时记录内外层 IP。
3. **SPAN 单向丢包与乱序缓存 OOM 攻击**：交换机镜像口高负载下天然会丢包，且攻击者可故意发送大量带大序号空洞（Gap）的伪造 TCP 分段试图撑爆重组队列内存。必须给每条流设置硬性乱序缓存上限（如 64 KiB）与全局重组内存池上限，超限即触发强制前推或降级统计，绝不让 OOM Killer 杀死传感器。
4. **IPv4/IPv6 分片重组攻击**：限制单流未重组分片存活时间（如 5 秒）与最大分片数，并对异常微小分片（如首个分片截断 TCP 头的 Tiny Fragment 攻击）直接告警。
5. **纯 Rust 零 Panic 解析红线**：网络数据包是完全不可信的敌对输入，所有 `nom`/`winnow` 协议解析代码禁用 `.unwrap()` / unchecked slice indexing，并接入 `cargo-fuzz`（libFuzzer）对 DNS、TLS、QUIC、HTTP/2、SMB2/3、SSH 解析器做持续百万级语料模糊测试。

---

## 4. 零解密（Zero-MITM）加密流量威胁检测：从 JA3 崩塌到 JA4 / Whisper / HyperVision

在 TLS 1.3、QUIC/HTTP3 与逐步普及的 **ECH（Encrypted Client Hello）** 时代，靠在企业网络部署全局 TLS MITM 中间人解密既面临证书固定（Certificate Pinning，如金融/移动 App、Go/Rust 工具及云 SDK）导致的业务断流，又带来严重的隐私合规与自身成为高价值攻击目标的风险。现代 NDR 必须在**不解密应用载荷**的前提下识别加密 C2、隧道与恶意扫描。

### 4.1 JA3 失效与 FoxIO JA4+ 的重大许可证雷区

1. **为什么 JA3 已经在生产环境失效**：传统 JA3 对 TLS `ClientHello` 中的扩展列表按**出现顺序**拼接求 MD5。自 Chrome 110+ 与现代 Firefox 引入 **TLS 扩展顺序随机化（ClientHello Extension Permutation）** 与 **RFC 8701 GREASE 随机值注入** 后，同一个合法浏览器每次建立连接都会算出不同的 JA3 哈希，彻底摧毁了基于 JA3 的白名单与威胁情报匹配。
2. **FoxIO JA4 的正确原理**：JA4 在提取 `ClientHello` 特征时，主动剔除 GREASE 值、对密码套件列表和扩展列表做**字典序排序后再哈希**，同时保留协议版本、SNI 存在性、密码/扩展数量与首字符 ALPN 形成人类可读的分段指纹（如 `t13d1516h2_8daaf6152771_e5627efa2ab1`），完美免疫扩展乱序并同时原生支持 **QUIC Initial**（通过固定盐值 HKDF 派生密钥解开 QUIC 明文初始帧内的 `ClientHello`）。
3. **CRITICAL —— 本仓必须避开的 FoxIO JA4+ 许可证陷阱**：
   开源调研发现一个极易被团队忽视的法律与合规雷区：FoxIO 仓库中，**仅有核心 `JA4`（TLS ClientHello 指纹规范与参考实现）采用 BSD-3-Clause 开源许可证**；而同属 JA4+ 套件的 **`JA4S`（服务端）、`JA4H`（HTTP）、`JA4L`（时延距离）、`JA4X`（证书）、`JA4SSH`** 等扩展模块均采用专有的 **FoxIO License 1.1**（**并非 OSI 认证开源许可证**，包含商业部署与专利/分发限制条款），与本仓的 **Apache-2.0** 许可证直接冲突！
   - **本仓合规落地策略**：仅采用并净室实现符合 **BSD-3-Clause** 的 **`JA4`**（TLS + QUIC ClientHello 指纹）规范；对于服务端握手特征、HTTP 头部结构、SSH 击键交互节奏与往返时延（RTT）特征，依据公开 RFC 标准与学术界特征工程自行设计中性字段（如 `xdr_tls_server_fp`、`xdr_rtt_ms`），**绝不引入或拷贝任何受 FoxIO 非开源条款约束的 JA4+ 代码与命名算法**。

### 4.2 当 ECH 隐藏 SNI 之后：学术界加密流量检测的两项顶会突破

TLS ECH 会将外层明文 SNI 统一替换为公开外层域名（如 `cloudflare-ech.com`），使传统基于域名黑名单的检测大面积失明。近五年系统安全顶会给出了两条不依赖任何明文载荷、且经过线速吞吐验证的无监督加密流量检测范式，非常适合作为 `planes/network/dpi-sensor` 的 Stage 4 检测器：

1. **单流频域抗扰动检测 —— *Whisper*（Chuanpu Fu et al., USENIX Security 2021）**：
   - **核心直觉**：传统加密流量机器学习依赖统计单流总包长、均值方差，极易被恶意 C2 通过随机填充（Padding）和随机睡眠抖动（Jitter）绕过；且深度神经网络无法在 10Gbps+ 线速下实时推理。*Whisper* 将单条加密流的报文序列（包长、方向、时间间隔编码为有界序列向量）切分后执行轻量 **滑动窗口离散傅里叶变换（DFT）**，把时序特征投影到**频域能量谱**上——良性交互与恶意周期性心跳/数据外泄/暴力爆破在频域中呈现高度稳定的结构差异，对随机噪声填充具备极强鲁棒性，且轻量聚类算法在纯 Rust 单核即可实现线速在线评分。
2. **跨流交互图谱无监督检测 —— *HyperVision*（Chuanpu Fu et al., NDSS 2023）**：
   - **核心直觉**：内网横向慢速端口扫描、分布式密码喷洒、短连接 DoH/DNS 加密隧道以及多节点僵尸网络 C2 的每条单流可能只有 2–4 个包，任何单流分类器（包括 *Whisper*）都因特征不足而失效。*HyperVision* 不做深度包检测，而是在内存中以极低开销构建**流交互图（Flow Interaction Graph）**——将时间窗内的短流与长流按源/目的 IP 连通度、入出度不对称性、流长分布与聚集拓扑抽象为图特征，使用无监督密度聚类实时识别异常通信子图。
   - **工程适配建议**：在 `planes/network/ndr-sensor` 中以“**BSD `JA4` 指纹情报匹配（毫秒级已知威胁告警）+ `Whisper` 频域评分（长连接加密隧道/外泄检测）+ `HyperVision` 滑动时间窗流交互图（短流横向扫描/喷洒/集群 C2 捕获）**”构成三层加密流量纵深雷达，全部纯 Rust 零外部 C/Python 运行时依赖，既无 MITM 断流隐患，也彻底规避黑盒深度模型的高算力与高误报泥潭。

---

## 5. Layer 4 架构决断记录（ADR：纯旁路入侵检测收敛与 `shark + minirehs + omniel` 纯 Rust 净室融合）

经架构评审与范围定稿，Layer 4（`planes/network/`）确立以下不可逆架构决断：

1. **聚焦纯旁路网络入侵检测，剥离内联 `xdp-guard` 与抗 DoS 模块**：
   本仓网络防护面只做**纯只读旁路入侵检测与取证**，不承担 DDoS 清洗或内联网卡丢包；`planes/network/` 彻底收敛为单一纯旁路传感器 `planes/network/ndr-sensor`（`xdr-ndr-sensor`）与 Tier 1 共享纯 Rust 零 `unsafe` DPI/NDR 引擎 `crates/xdr-netsec-engine`（兼容原生与 `wasm32-unknown-unknown`）。
2. **许可证防火墙与净室重写铁律（Apache-2.0 纯净度）**：
   深入审校社区网络分析三件套后，明确许可证边界：`yaklang/shark` 为 **AGPL-3.0**、`yaklang/omniel` 与 `yaklang/minirehs` 均无宽松开源许可（`license: None`）、Suricata 为 **GPLv2**、FoxIO `JA4S/JA4H/JA4L/JA4X/JA4SSH` 为非开源 **FoxIO License 1.1**。本仓**严禁复制或链接任何上述项目源码**，全部能力基于公开协议 RFC、学术论文与架构范式在纯 Rust 下 100% 净室重造；服务端握手与时延特征统一使用中性字段（`xdr_tls_server_fp`、`xdr_http_header_fp`、`xdr_rtt_ms`）。
3. **跨架构融合与零拷贝消除 Go GC 税**：
   在纯 Rust 零拷贝 `FrameView<'pkt>` + 借用 `TPACKET_V3` 环切片上，将四大范式融为一体（消除 Go 侧 `cloneSession` 与 GC 约 52% CPU 开销）：
   - **吸收 `shark` 流解析与逃逸不变量**：`Frame -> Session(dir0/dir1, Budget) -> Message`、`Port-as-Hint` 协议魔数探测、`Gap-Never-Joins` 断洞不强拼、差异载荷重叠 TCP 分片即报 `TCP_OVERLAP_EVASION`、惰性 `ProtocolView<'pkt>`、`PairTimeout` 请求-响应配对及原生快路径 + `Fuel` 有界无环栈字节码 `BinOp` 规则引擎；
   - **吸收 `minirehs` 编译期多模预筛范式**：`CompiledRuleDb` 一次性编译不可变规则库，经单趟 SIMD `aho-corasick` 字面锚点预筛 + 位图门控，仅对命中候选规则执行 256 KiB 有界 `regex-automata` DFA 与字段/字节码验证；
   - **吸收 `omniel` 生产旁路传感器架构**：Shared-nothing 每核 `AF_PACKET TPACKET_V3`（`PACKET_FANOUT_HASH`、纯 RX 零发包）与离线 `.pcap`/`.pcapng` 共享同一 `NetSecWorker`、流式文件提取（`HTTP`/`SMB2`/`FTP`/`TFTP` + PE/ELF/Mach-O/脚本魔数 + SHA-256 去重）、被动 `Fact -> Claim` 资产画像（仅采 NTLM Type-2 `CHALLENGE` 绝不采认证哈希 + DHCP Option 12/55/81 + Banner + mDNS/NBNS -> OCSF `5001`）、多格式威胁情报（`text` / `csv` / `STIX 2.1`）及按 `Community ID v1` 索引的轮转时间块 `PcapStore`（服务 `FETCH_ARTIFACT` 带外预签名 `PUT` 切片取证）；
   - **融合学术界加密流量与跨面坐标底座**：Stanford *Retina* `Early Flow Shunting` 大象流截断、Corelight `Community ID v1`（写入 Host `4001`、`xdr.nat_community_id` 与 Network 全量事件实现零耦合 O(1) 缝合）、BSD-3-Clause `JA4`（TLS 1.0–1.3 + 自研纯 Rust FIPS-197 AES-128/GHASH/HKDF-SHA256 RFC 9001 QUIC v1/v2 Initial `ClientHello` 解包）、*Whisper* 滑动窗口 DFT 频域信标评分与 *HyperVision* 流交互图横向慢扫/喷洒捕获。
