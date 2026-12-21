## Purpose

定义 XDR 网络防护面（`crates/xdr-netsec-engine` 与 `planes/network/ndr-sensor`）纯只读旁路网络入侵检测、抗逃逸流重组、编译期多模与字节码规则引擎、端口作 Hint 的 L7 解析与流式文件提取、零解密加密流量威胁检测及被动资产盘点的行为契约。

## Requirements

### Requirement: 零拷贝有界隧道剥离与抗逃逸 IP 分片重组

系统 SHALL 在纯 Rust 零 `unsafe`（`#![forbid(unsafe_code)]`）解析内核中对 Ethernet II、Raw IP 与 Linux SLL v1/v2 报文执行无 `.unwrap()` 边界安全解码，支持最多 3 层有界递归剥离 `802.1Q`、`802.1ad QinQ`、`VXLAN`（默认端口 `4789`/`8472`）、`Geneve`（`6081`）、`GRE`/`ERSPAN`（IP 47）、`MPLS`、`PPPoE` 与 `IP-in-IP` 封装并保留外层隧道元数据与内层五元组（在流表键与分片键中结合 `tunnel_domain` 隔离重叠 RFC 1918 租户）；超出 3 层深度上限时 MUST 立即安全中止并产出 `TUNNEL_DEPTH_EVASION` 告警。对 IPv4/IPv6 分片报文，系统 MUST 在具备全局字节硬上限（默认 `8 MiB`/Worker）与单组上限（`>= 64` 片、5 秒超时）的分片池内重组：
1. RFC 6946 IPv6 原子分片（`offset == 0 && !more_fragments`）MUST 被正常解包并继续解析后续扩展头（同时产出 `IPV6_ATOMIC_FRAGMENT` 遥测），绝不可静默丢弃；IPv6 分片键 MUST 仅包含 `(tunnel_domain, src, dst, id)`（遵循 RFC 8200 §4.5），重组完成后 MUST 重新走扩展头与隧道剥离流程；
2. 当首个分片截断传输层基本头（`Tiny Fragment`）、IPv6 任意重叠（RFC 5722）或 IPv4 同偏移分片存在冲突载荷、非尾片长度未 8 字节对齐或超过单组分片上限时，系统 MUST 立即产出高危逃逸告警（`TINY_FRAGMENT_EVASION` / `IP_OVERLAP_EVASION` / `IP_DEFRAG_EVASION`）。

#### Scenario: 多层 VXLAN 与 IPv6 原子分片准确解析且极小分片或超深隧道触发逃逸告警

- **WHEN** 旁路引擎依次收到（a）携带 `802.1Q` + `VXLAN` 封装的内层 TCP 报文、（b）带 RFC 6946 原子分片头的合法 IPv6 报文、（c）超过 3 层嵌套的畸形隧道报文，以及（d）首片截断 TCP 20 字节头部的 IPv4 极小分片报文
- **THEN** 合法隧道与 IPv6 原子分片报文均准确还原内层流绝不静默丢弃；超深嵌套在 3 层边界安全中止并报 `TUNNEL_DEPTH_EVASION`；极小分片立即产出 `TINY_FRAGMENT_EVASION` 高危发现

### Requirement: 抗重叠逃逸有界 TCP 重组与严格门控大象流早截断（Early Flow Shunting）

系统 SHALL 维护每 Worker 有界双向流表（两级淘汰优先回收未建连半开流防 SYN 洪泛驱逐活跃会话，并按 `SYN+ACK` 准确识别方向）与乱序字节预算（默认单流 `64 KiB`、全局 `64 MiB`），采用 RFC 1982 无溢出 `unsigned_abs()` 序列差值计算并遵循以下抗逃逸不变量：
1. **Gap-Never-Joins 与保头淘汰**：OOO 队列超预算时 MUST 优先丢弃最高偏移尾部 OOO 分段并产出 `TCP_GAP_OVERFLOW`，SHALL NOT 越过未到达流头跳过 `next_seq` 或清空已接收比对窗口；对端 `ACK` 仅在发送方自身通过初始化/PAWS/TTL/窗口校验后方可推进缺口；独立追踪 `fin_seq` 与 `data_next_seq` 防止 `FIN+PSH` 正常重传错位误报；
2. **差异重叠、严格校验和/TTL/PAWS 与伪造 RST 防护**：对 IPv4/TCP/IPv6-UDP 实施严格校验和验证（`0x0000` 仅按 RFC 768 豁免 IPv4 UDP 或硬件卸载 `csum_not_ready`）、锚定初始基线防 `TTL=255` 棘轮并拒绝全偏移突发低 TTL 诱导包、RFC 7323 PAWS 过期包与 RFC 5961 异常 `RST`（采用延迟拆链窗口，且已早截断流的正常 `RST` 不产生误报），且当新 `SYN` 复用五元组时彻底重置会话状态（含清除 `shunted` 标志）；同一序列区间收到与已确认字节一致的重传静默跳过，载荷字节存在差异则 MUST 立即产出 `TCP_OVERLAP_EVASION`（OCSF `2004`，`Critical`）；
3. **严格大象流早截断门禁**：系统 MUST 仅在双向确认加密握手完成后激活 `Shunted`（`TLS` 双向 `ClientHello` + 非 `NULL`/非 RFC 9150 `0xC0B4`/`0xC0B5`/非 HRR `ServerHello` + 双向 `ApplicationData` 且净荷超 `shunt_after_bytes`、`SSH` 双向非 `none` 加密套件 + 双向 `NEWKEYS`、或 `QUIC` 客户端 Initial + 服务端合法 QUIC Long/Short Header），SHALL NOT 对 `HTTP`、`SMB2/3`、`DNS`、`FTP`、`TFTP`、`DHCP`、`Unknown` 或单向流截断。

#### Scenario: 差异重叠、65 KiB OOO 顶头与 `i32::MIN` 序号包均无绕过且无 Panic，`FIN+PSH` 重传零误报

- **WHEN** 同一 TCP 会话先后收到（a）`seq = next_seq ^ 0x8000_0000` 的极端序号包、（b）`FIN+PSH` 相同载荷重传、（c）超过 64 KiB OOO 预算的高偏移分段后补发流头攻击载荷，以及（d）与前序已确认字节内容不同的重叠 TCP 分段
- **THEN** 极端序号包绝不 Panic 且被窗口守卫拦截；`FIN+PSH` 正常重传零误报；OOO 溢出仅淘汰尾部高偏移分段使流头攻击载荷仍被完整送入 DPI；差异载荷重叠分段立即触发 `builtin.tcp.overlap_evasion`

### Requirement: 单趟预筛多模规则引擎、有界字节码虚拟机与多格式威胁情报匹配

系统 SHALL 将声明式 `NetSecPolicy`（施加规则数量、TI 规模、全局文件提取字节预算与字节切片长度上限验证）一次性编译为不可变 `CompiledRuleDb`：先经单趟 ASCII 大小写不敏感 SIMD `aho-corasick` 字面锚点预筛与规则位图门控过滤候选集，再仅对命中规则执行有界 DFA（上限 `256 KiB`、`regex-automata` 线性时间无回溯）、零堆分配 `ProtocolView` 字段断言及严格向前跳转且受 `Fuel` 步数硬上限约束的栈字节码规则（`BinOp`）。同时 SHALL 支持解析 `text`、`csv` 与 `STIX 2.1` JSON 威胁情报（对域名实施严格标签点边界匹配，且对包含 `AND`/`NOT` 复合谓词的 STIX 模式显式跳过绝不拆出单个良性子 IOC），实现 IPv4/IPv6 CIDR、域名后缀、`JA4` 与文件 `SHA-256` 的实时命中告警。

#### Scenario: 多格式威胁情报与字节码规则实时命中且 STIX 复合 `AND`/`NOT` 不致误报

- **WHEN** 加载包含单 IOC `STIX 2.1`、复合 `[domain-name:value = 'github.com' AND url:value = '...']`、`NOT [...]` 及声明式 DPI/字节码规则的 `NetSecPolicy` 并回放流量
- **THEN** 命中单 IOC 与字节码规则的流产出 `Critical` 级 OCSF `2004` 事件；`AND`/`NOT` 复合模式中的良性域名绝不被误拆为独立恶意域名；超 `Fuel` 字节码安全中止不阻塞采集线程

### Requirement: 端口作 Hint 的 L7 协议识别、流式文件提取与零凭据被动资产画像

系统 SHALL 以报文内容魔数与语法优先识别 L7 协议（端口号仅作辅助 Hint，并对初始 64 字节执行跨分段嗅探缓冲），至少支持 `HTTP/1.x`（RFC 9110 `HEAD`/`100`/`204`/`304` 帧边界、`PairTimeout` 请求-响应配对、冲突 `CL+TE`/重复 `CL` 与畸形压缩尾报 `HTTP_SMUGGLING_ANOMALY`、带扩展块与 RFC 9112 Trailer 的 Chunked、有界流式滑窗 `gzip`/`deflate` 解码）、`DNS`（覆盖 UDP 与 TCP 2B 长度前缀分包，防向后压缩指针环路上限 16 跳与 255B 总长上限，先小写归一化再结合熵值/多标签长度/子域爆发检测 DNS 隧道与 DGA）、`TLS 1.0–1.3`（支持跨多 `0x16` 记录分片 `ClientHello` 重组）、`QUIC v1/v2 Initial`、`SMB2`（NetBIOS 4B 帧、支持 1 MiB PDU、`NextCommand` 复合链、`CREATE`/`WRITE` 按 `(FileId, Offset)` 有界还原与 `READ` `MessageId` 配对）、`FTP`、`TFTP`、`SSH`、`DHCP` 与 `mDNS`/`NBNS`：
1. 对 `HTTP`/`SMB2`/`FTP`/`TFTP` 中传输的可执行文件（PE/ELF/Mach-O）或脚本载荷在全局内存提取预算约束下执行流式提取，分别产出全流 `SHA-256` 与落盘切片 `stored_sha256` 交由取证存储去重暂存；
2. 对 `SMB2` 仅解析 SPNEGO 封装内的服务端 `NTLMSSP` Type-2 `CHALLENGE`（主机名、域名与 OS 版本），结合 `DHCP` Option 12/55/81、服务 Banner 与 `mDNS`/`NBNS` 归并为去重被动资产声明（`AssetClaim`），以标准 OCSF `5001` 事件（`xdr.snapshot.kind = "passive_network_assets"`）上报，且 MUST NOT 提取或持久化客户端 NTLM Type-3 认证哈希或 Kerberos 凭据。

#### Scenario: 非标准端口 HTTP 压缩载荷与 SMB2 乱序写被准确提取且 SMB2 资产发现零凭据落盘

- **WHEN** 流量在非标准端口 `8443` 上承载明文 HTTP Chunked/Gzip 响应下载 PE 载荷，同时 `445` 端口出现包含 SPNEGO `NTLMSSP` Type-2 `CHALLENGE` 与 Type-3 `AUTHENTICATE` 的 SMB2 复合交互
- **THEN** 引擎无视端口识别出 HTTP 并解码还原 PE 文件产出精确原文 `SHA-256`；SMB2 提取域/主机被动资产输出为 OCSF `5001` 且事件中不含任何 Type-3 认证哈希字节

### Requirement: 零解密加密流量入侵雷达（BSD `JA4` / QUIC v1 & v2 Initial / *Whisper* / *HyperVision*）

系统 SHALL 在不实施 TLS MITM 中间人解密的前提下提供三层加密流量威胁识别：
1. 纯 Rust 实现符合 BSD-3-Clause 规范的 **`JA4`** 指纹（剔除 RFC 8701 GREASE、按规范排序密码套件与剔除 `0x0000`/`0x0010` 后的扩展并拼接原序签名算法），覆盖 `TLS 1.0–1.3`（含跨 `0x16` 记录分片握手）与纯 Rust **RFC 9001 QUIC v1 / RFC 9369 QUIC v2 Initial**（含 v2 包类型 `0b01`、`"quicv2 key/iv/hp"` HKDF 标签、合并包遍历、`Retry` Token 重派生及单 DCID 有界多包 `CRYPTO` 重组）；服务端握手特征与时延 MUST 使用中性字段（`xdr_tls_server_fp`、`xdr_rtt_ms`），SHALL NOT 引入受 FoxIO License 1.1 约束的 `JA4S`/`JA4H`/`JA4L`/`JA4X`/`JA4SSH`；
2. 基于 *Whisper* 范式在单流滑动窗口执行纯 Rust DFT 频域评分并辅以跨流 `(src_ip, dst_ip, dst_port)` 有界信标间隔检测（仅在流识别为 `Tls`/`Ssh`/`Quic` 后经单流闩锁计入跨流加密信标以防纯明文 TCP SYN 误报，支持 CIDR 白名单、传统明文基础设施目的端口排除及声明式精确端点排除表 `NetSecPolicy.beacon_exclude_endpoints` [上限 `1024` 项，严格 `SocketAddr` 且 `port > 0`]；单流 `observe_whisper` 与跨流追踪均统一按会话规范化服务端端点 `(server_ip, server_port)` 匹配以兼顾 S2C 回包静默与防伪造 `src_port` 逃逸），SHALL NOT 在 Tier 1 引擎硬编码业务/控制面高危端口（如 `:8443`、`:6443`、`:8102`）或按客户端 `src_port` 豁免检测，亦 SHALL NOT 一刀切屏蔽全部 RFC1918/CGNAT/ULA 内网东西向加密信标；
3. 基于 *HyperVision* 范式在显式容量与 CIDR 白名单约束的滑动时间窗内以 O(1) 均摊 LRU 维护有界流交互图（按连接结束/超时后的失败/极短流结果计权并归一化 `::ffff:` IPv4 映射地址，避免正常已完成连接误报与双栈分裂），识别慢速横向扫描与分布式短流喷洒且免疫伪造源 IP 洪泛 OOM/CPU 耗尽。

#### Scenario: RFC 9001/9369 QUIC Initial 解出 JA4 且频域与交互图分别捕获加密信标与横向慢扫

- **WHEN** 引擎分别处理（a）携带标准初始盐加密 `ClientHello` 的 RFC 9001 QUIC Initial 报文、（b）带轻微时间抖动的周期性加密 C2 流量，以及（c）源主机向多台内网主机连续发起的失败/短连接横向探测流
- **THEN** QUIC Initial 准确还原 `ClientHello` 并算出规范 `q13...` `JA4` 指纹；周期加密流触发 *Whisper* 信标告警；多目标失败/短流探测触发 *HyperVision* 横向扫描告警

#### Scenario: 精确端点排除仅静默指定控制面二元组而保持 `:8443` 与内网东西向加密信标可检

- **WHEN** `NetSecPolicy` 配置 `beacon_exclude_endpoints = ["10.42.0.1:8444"]`，引擎先后观测（a）发往 `10.42.0.1:8444` 的周期 TLS 控制流、（b）发往外部 C2 `198.51.100.77:8443` 的周期 TLS 信标、（c）内网主机间 `10.42.0.9 -> 10.42.0.22:9443` 的周期 TLS 横向信标，以及（d）对外部 `:9000` 的裸明文 TCP SYN 探测
- **THEN** 仅精确匹配 `10.42.0.1:8444` 的流与裸明文 TCP SYN 不触发加密信标告警；外部 `:8443` C2 与内网东西向 `:9443` 加密信标均正常触发 `IOA-NET-ENC-02` 告警

### Requirement: 只读旁路统一采集运行时与零跨面耦合运行

`planes/network/ndr-sensor` SHALL 保持严格只读旁路语义（绝不修改或注入网络包，不提供内联丢包），在 Linux 上通过 `AF_PACKET` `TPACKET_V3` `mmap` RX 环采集镜像流量（提取 `TP_STATUS_VLAN_VALID` / `TP_STATUS_CSUMNOTREADY` 带外元数据，多 Worker 时由单 RX 环经内层五元组/分片对称分流至各 Worker 通道且禁用 `PACKET_FANOUT_FLAG_DEFRAG`，上报 `PACKET_STATISTICS` 丢包统计与多 Worker 汇总指标至 `Health`），并在全平台通过纯 Rust `.pcap`/`.pcapng` 读写器驱动完全相同的 `NetSecWorker` 支持确定性离线 `replay --pcap`。实时抓包自流量过滤（`SelfTrafficFilter`，仅匹配 `frame.tunnel.outer_src.is_none()` 的非隧道直连流量且绝不把远端 `server_ip` 混入本机 `local_ips`）与 `PolicyManager` 自动端点排除（先校验远端策略再安全去重合并传感器本地端点）MUST 严格收敛至传感器实际配置的 `control_endpoint` / `otlp_endpoint` 精确 `(server_ip, server_port)` 二元组，SHALL NOT 按硬编码端口丢弃 K8s API（`:6443`）或业务 `:8443` 流量，亦 SHALL NOT 将监听网桥网关 `/32` 自动塞入全局 `hypervision_allowlist_cidrs`。传感器 MUST 独立通过开放数据出口（`otlp-grpc`/`otlp-http`/`jsonl` + `xdr-spool` 85%/15% 高危预留）与三模开放控制面（`grpc`/`https-json`/`static`，`FETCH_ARTIFACT` 后台并发执行不阻塞心跳/策略通道，且定时 `5020` 自检不饿死 `5001` 空闲保活）运行，SHALL NOT 依赖 `planes/host` 或 `planes/app` 的任何内部代码或本机私有 IPC。

#### Scenario: 离线回放多攻击混合 PCAP 产出全套 OCSF 告警与资产事件且无宿主机代理依赖

- **WHEN** 在未运行任何主机探针的环境下执行 `xdr-ndr-sensor` 回放包含 HTTP 恶意载荷、PE 下载、恶意 `JA4`、TCP 重叠逃逸、DNS 隧道与 SMB2 被动发现的 `.pcap` 文件并导出至 `jsonl` / `Spool`
- **THEN** 传感器稳定输出对应 OCSF `2004`（`Critical`）、`5001`（`Standard`）与 `4001`/`4002`/`4003`（`Low`）事件，所有网络流与告警均携带精确 Corelight `community_id`

#### Scenario: 传感器自流量过滤仅跳过自身配置的控制/OTLP 端点而完整保留 K8s API 与业务流量

- **WHEN** `xdr-ndr-sensor` 配置 `control_endpoint=https://10.42.0.1:8444` 与 `otlp_endpoint=https://10.42.0.1:4318/v1/logs`，同时捕获（a）本机发往 `10.42.0.1:8444` 的自身控制流、（b）发往同机 K8s API `10.42.0.1:6443` 的攻击流，以及（c）发往 `10.42.0.1:8443` 的业务 HTTPS 流
- **THEN** 仅精确匹配 `10.42.0.1:8444` 与 `10.42.0.1:4318` 的传感器自身流被过滤；发往 `:6443` 与 `:8443` 的全部流量均进入完整检测管道，且监听网桥 IP 不被静默塞入 `hypervision_allowlist_cidrs`
