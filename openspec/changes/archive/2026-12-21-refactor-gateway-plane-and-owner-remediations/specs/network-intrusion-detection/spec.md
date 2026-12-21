## MODIFIED Requirements

### Requirement: 零解密加密流量入侵雷达（BSD `JA4` / QUIC v1 & v2 Initial / *Whisper* / *HyperVision*）

系统 SHALL 在不实施 TLS MITM 中间人解密的前提下提供三层加密流量威胁识别：
1. 纯 Rust 实现符合 BSD-3-Clause 规范的 **`JA4`** 指纹（剔除 RFC 8701 GREASE、按规范排序密码套件与剔除 `0x0000`/`0x0010` 后的扩展并拼接原序签名算法），覆盖 `TLS 1.0–1.3`（含跨 `0x16` 记录分片握手）与纯 Rust **RFC 9001 QUIC v1 / RFC 9369 QUIC v2 Initial**（含 v2 包类型 `0b01`、`"quicv2 key/iv/hp"` HKDF 标签、合并包遍历、`Retry` Token 重派生及单 DCID 有界多包 `CRYPTO` 重组）；服务端握手特征与时延 MUST 使用中性字段（`xdr_tls_server_fp`、`xdr_rtt_ms`），SHALL NOT 引入受 FoxIO License 1.1 约束的 `JA4S`/`JA4H`/`JA4L`/`JA4X`/`JA4SSH`；
2. 基于 *Whisper* 范式在单流滑动窗口执行纯 Rust DFT 频域评分并辅以跨流 `(src_ip, dst_ip, dst_port)` 有界信标间隔检测（仅在流识别为 `Tls`/`Ssh`/`Quic` 后经单流闩锁计入跨流加密信标以防纯明文 TCP SYN 误报，支持 CIDR 白名单、传统明文基础设施目的端口排除及声明式精确端点排除表 `NetSecPolicy.beacon_exclude_endpoints` [上限 `1024` 项，严格 `SocketAddr` 且 `port > 0`]；单流 `observe_whisper` 与跨流追踪均统一按会话规范化服务端端点 `(server_ip, server_port)` 匹配以兼顾 S2C 回包静默与防伪造 `src_port` 逃逸），SHALL NOT 在 Tier 1 引擎硬编码业务/控制面高危端口（如 `:8443`、`:6443`、`:8102`）或按客户端 `src_port` 豁免检测，亦 SHALL NOT 一刀切屏蔽全部 RFC1918/CGNAT/ULA 内网东西向加密信标；
3. 基于 *HyperVision* 范式在显式容量与 CIDR 白名单约束的滑动时间窗内以 O(1) 均摊 LRU 维护有界流交互图（按连接结束/超时后的失败/极短流结果计权，避免正常已完成连接误报），识别慢速横向扫描与分布式短流喷洒且免疫伪造源 IP 洪泛 OOM/CPU 耗尽。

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
