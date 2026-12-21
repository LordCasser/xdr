# `network-intrusion-detection` 纯旁路网络入侵检测架构设计权威文档

> **权威性声明**：本文档是 `network-intrusion-detection` 能力面的架构与实现设计唯一权威（HOW）。线级协议字段清单以 `proto/xdr/agent/v1/agent.proto` 和 `docs/protocol.md` 为唯一权威。

## 1. 架构定位与四层组件拓扑

`planes/network/` 严格定位为**纯只读旁路网络入侵检测与取证数据面**（不承担内联抗 DoS 或网卡丢包），彻底解耦于 `planes/host/` 与 `planes/app/`，跨面与跨机关联通过标准 Corelight `Community ID v1` 自然缝合：

```text
Tier 0: proto/xdr/agent/v1/agent.proto
  └── AgentEvent.community_id (=19)、CommandKind::APPLY_NETWORK_POLICY (=22)、
      ArtifactSourceKind::NETWORK_PCAP (=5) & NETWORK_EXTRACTED_FILE (=6)

Tier 1: crates/
  ├── crates/xdr-proto/src/community_id.rs    # #![forbid(unsafe_code)]，自包含 RFC 3174 SHA-1 + Corelight Community ID v1 (TCP/UDP/SCTP/ICMP/ICMPv6)
  └── crates/xdr-netsec-engine/               # #![forbid(unsafe_code)]，纯 Rust 零外部 C 依赖，native + wasm32-unknown-unknown 双目标
        └── src/
              ├── lib.rs                      # NetSecWorker 统一单包入口与事件/发现/文件/资产输出结构
              ├── policy.rs                   # NetSecPolicy（ObserveOnly / Alerting）、全局内存预算、DpiRule、BinOp、text/csv/STIX 2.1 TI 解析
              ├── frame.rs                    # 零拷贝 FrameView<'pkt>、严格校验和、max-3 层隧道剥离、tunnel_domain 隔离 IpDefragPool
              ├── reassembly.rs               # 双向两级 LRU SessionTable、64 KiB/流 & 64 MiB 全局 OOO 预算、早截断、Gap-Never-Joins、TCP_OVERLAP_EVASION
              ├── matcher.rs                  # 编译一次不可变 CompiledRuleDb（aho-corasick 锚点预筛 + 位图门控 + 256 KiB DFA + Fuel 字节码）+ ThreatIntelDb
              ├── carver.rs                   # 全局预算 CarveBudget、HTTP/SMB2/FTP/TFTP 流式文件提取（全流 sha256 + stored_sha256）
              ├── encrypted_radar.rs          # O(1) LRU Whisper 单流 DFT / 跨流信标 + HyperVision 结束态流交互图横向扫描检测
              ├── community_id.rs             # 与 xdr-proto 位级一致的 Corelight Community ID v1
              └── protocols/
                    ├── mod.rs                # ProtocolView & Port-as-Hint 64B 跨分包嗅探分发
                    ├── http.rs               # HTTP/1.x PairTimeout、RFC 9112 Chunked Trailer、流式滑窗 gzip/deflate 与走私检测
                    ├── dns.rs                # UDP/TCP 2B 分包防压缩指针环路 DNS 解析 + 隧道/DGA 检测
                    ├── quic_initial.rs       # 纯 Rust FIPS-197 AES-128 / GHASH / HKDF-SHA256 RFC 9001/9369 QUIC Initial 解包
                    ├── tls_ja4.rs            # 跨 0x16 记录分片 TLS 1.0–1.3 & QUIC ClientHello BSD-3-Clause JA4 + 中性 xdr_tls_server_fp / xdr_rtt_ms
                    ├── smb_ftp_tftp.rs       # SMB2 1 MiB PDU/复合链/乱序写 + NTLM Type-2 CHALLENGE（禁采 Type-3）+ FTP/TFTP 提取
                    └── discovery.rs          # SSH KEXINIT/Banner / DHCP Option 12,55,81 / mDNS / NBNS -> O(1) LRU 被动资产归并

Tier 2: planes/network/
  ├── README.md                               # 网络防护面部署、离线 replay 与 PCAP 取证指南
  └── ndr-sensor/                             # 纯后台守护进程 xdr-ndr-sensor（复用 xdr-proto / xdr-spool / xdr-safepath / xdr-netsec-engine）
        └── src/
              ├── capture/
              │     ├── mod.rs                # 统一 PacketSource / PacketPoll 抽象与 symmetric_inner_flow_shard 对称分流
              │     ├── pcap.rs               # 跨平台纯 Rust .pcap（us/ns, LE/BE）与 .pcapng（SHB/IDB/EPB/SPB）读写器
              │     └── linux_afpacket.rs     # #[cfg(target_os = "linux")] AF_PACKET TPACKET_V3 只读 RX 环（裸指针零别名 UB、绑定前静默、PACKET_STATISTICS）
              ├── forensics.rs                # 两级 85%/15% 高危钉扎 PcapRing（SeqCst 延迟删 + 分片索引合并）+ CarvedVault + 预签名定长 flate2 Gzip PUT
              ├── ocsf.rs                     # 映射 2004 (Critical) / 5001 (Standard) / 1001 / 4001,4002,4003,4014 / 5020 + Corelight community_id
              ├── delivery.rs                 # SpoolQueue（85%/15% Critical 拆分与可取消关闭）+ DataExporter（otlp-grpc / otlp-http / jsonl）
              ├── control.rs                  # ArcSwap 策略热更、DSSE 验签与冷启动复验、非阻塞 FETCH_ARTIFACT 后台执行、gRPC 回执 ACK 与空闲保活
              ├── pipeline.rs                 # 单 RX 环 MultiWorkerDispatcher 调度、在线 daemon 与离线 replay --pcap 管线
              ├── config.rs                   # XDR_* / XDR_NDR_* fail-closed 环境配置（含 try_community_id_seed_from_env）
              ├── health.rs                   # 多 Worker 汇总指标、动态共享 agent_id 与丢包/篡改健康快照
              ├── lib.rs                      # 可测试库根
              └── main.rs                     # daemon / replay --pcap / version CLI
```

## 2. 零拷贝多阶段旁路处理流水线

```mermaid
flowchart LR
    CAP["统一收包层\nLinux AF_PACKET TPACKET_V3 (单 RX 环)\n或 离线 .pcap / .pcapng"]
    SHARD["MultiWorkerDispatcher\n内层五元组 / 分片对称分流"]
    PCAP["两级 PcapRing (85% 常规 / 15% 告警钉扎)\n按 community_id 与分片别名索引"]
    S1["Stage 1: FrameView<'pkt>\n严格校验和 + 最大 3 层隧道剥离\n+ tunnel_domain 隔离 IpDefragPool"]
    S2["Stage 2: SessionTable & Early Flow Shunting\n双向重组 / Gap-Never-Joins / TCP_OVERLAP_EVASION\n双向加密确认后大象流早截断"]
    S3["Stage 3: Port-as-Hint L7 嗅探与提取\nHTTP(流式滑窗解压) / DNS / TLS+QUIC(JA4) / SMB2 / FTP / TFTP\n+ 全局预算流式提取 + Fact->Claim 资产画像"]
    S4["Stage 4: 威胁判定雷达\nCompiledRuleDb (SIMD 预筛+DFA+Fuel 字节码)\n+ TI(CIDR/Domain/JA4/SHA256) + O(1) Whisper & HyperVision"]
    OUT["xdr-spool (85%/15% 高危预留)\nOTLP-gRPC / OTLP-HTTP / OCSF JSONL"]

    CAP --> SHARD --> S1
    CAP -. "原始帧落块与索引" .-> PCAP
    S1 --> S2 --> S3 --> S4 --> OUT
    S2 -- "Shunted 加密流包长/方向/IAT" --> S4
```

## 3. 核心架构与安全不变量

1. **纯只读旁路与零内联干扰**：Linux `AF_PACKET` 仅打开只读 RX 环（`socket(..., 0)` 并在 `bind()` 时绑定 `ETH_P_ALL` 防跨网卡泄漏），使用 `&raw const`/`&raw mut` 访问内核共享 `mmap` 环消除别名 UB，绝不创建 TX 环或注入报文。
2. **敌对输入零 Panic、抗逃逸重组与严格资源封顶**：`crates/xdr-netsec-engine` 启用 `#![forbid(unsafe_code)]`，所有报文切片读取全部走边界检查访问，严禁 `.unwrap()` 且序列号差值一律使用 `unsigned_abs()`；隧道剥离最多 3 层（超 3 层报 `TUNNEL_DEPTH_EVASION`，`FlowKey` 与 `DefragKey` 均按 `tunnel_domain` 隔离）；IP 分片池全局 `8 MiB`/Worker、每组 64 片、支持恰好 8 个 IPv6 扩展头、RFC 6946 原子分片与 RFC 5722 重叠检测；TCP 重组每流 `64 KiB` / 全局 `64 MiB`，流式文件提取受全局 `max_total_carve_bytes`（默认 `64 MiB`）约束且非魔数载荷超过 256B 后停止缓存原始字节；正则 DFA 上限 `256 KiB`，字节码仅向前跳转并受 `Fuel` 步数约束；全部状态追踪器采用 O(1) 均摊世代标记 LRU 免疫伪造 IP CPU/内存耗尽。
3. **抗逃逸 TCP 重组与大象流早截断门禁（Shunt Eligibility Gate）**：
   - OOO 超预算淘汰尾部高偏移分段并报 `TCP_GAP_OVERFLOW`，绝不跳头或清空 `recent_window`；对端 `ACK` 须经发送方自身 PAWS/TTL/窗口校验后方可推进缺口；严格校验和仅按 RFC 768 豁免 IPv4 UDP `0x0000` 或硬件卸载 `csum_not_ready`；初始 TTL 锚定防 `TTL=255` 棘轮并拦截全偏移低 TTL 诱导包；Shunted 流正常 `RST` 不触发伪造 RST 误报，未初始化方向盲 `RST` 须匹配对端窗口 ACK；新 `SYN` 复用五元组彻底重置状态。
   - **大象流早截断门禁**：仅在（a）`TLS` 双向 `ClientHello` + 非 `NULL`/非 RFC 9150 `0xC0B4`/`0xC0B5`/非 HRR `ServerHello` + 双向 `ApplicationData(0x17)` 超阈值、（b）`SSH` 双向非 `none` 加密套件 + 双向 `SSH_MSG_NEWKEYS`、或（c）`QUIC` 客户端 Initial + 服务端合法 QUIC Long/Short Header 时激活 `Shunted`。
4. **L7 协议深度抗逃逸、Apache-2.0 许可证隔离与零凭据隐私红线**：
   - 初始 64 字节跨分包协议嗅探覆盖 2B 分包 TCP DNS / HTTP / SSH / SMB2；TLS 重组跨多 `0x16` 记录分片的 `ClientHello`；QUIC 支持每 DCID `<= 16 KiB` `CRYPTO` 重组、合并包与 RFC 9369 v2；HTTP 支持 RFC 9110 无体响应、RFC 9112 Chunked Trailer、畸形压缩尾保留已解压字节与文件提取并告警、以及流式滑窗 `gzip`/`deflate` 检测；SMB2 支持 1 MiB PDU、复合链、`WRITE` 乱序重组、稀疏洞补零与 SPNEGO Type-2 `CHALLENGE`（零 Type-3 哈希）。
   - STIX 2.1 跳过 `AND`/`NOT` 复合表达式；*HyperVision* 仅在流结束/超时后按失败/短流结果计权并对 `src_ip`/`dst_ip` 执行 `::ffff:` 归一化避免正常连接误报与双栈分裂；*Whisper* 单流与跨流信标（`Tls`/`Ssh`/`Quic` 统一经单流闩锁记录）按会话规范化服务端端点 `(server_ip, server_port)` 应用 CIDR 白名单、传统明文基础设施端口（`53`/`80`/`123`/`161`/`8080`）与声明式精确端点排除表 `NetSecPolicy.beacon_exclude_endpoints`（上限 `1024` 项，严格 `SocketAddr` 且 `port > 0`），绝不硬编码 `:8443`/`:6443`/`:8102` 或一刀切屏蔽 RFC1918/CGNAT/ULA 内网信标；`ndr-sensor` `SelfTrafficFilter` 通过 `http::Uri` + 有界 DNS 解析仅过滤 `frame.tunnel.outer_src.is_none()` 的本机到配置 `(server_ip, server_port)` 精确自流量，绝不把远端 `server_ip` 混入 `local_ips` 或把网桥 `/32` 注入 `hypervision_allowlist_cidrs`，且 `PolicyManager` 严格先校验远端策略再合并本地控制/OTLP 端点。
   - 仅净室实现 BSD-3-Clause `JA4`，服务端特征与 RTT 采用中性名称 `xdr_tls_server_fp`、`xdr_http_header_fp`、`xdr_rtt_ms`。
5. **端到端零信任、对称多 Worker 分流与抗淘汰 `PcapRing` 取证闭环**：
   - 多 Worker 模式由单 RX 环经 `MultiWorkerDispatcher` 按内层 `(tunnel_domain, min_ip, max_ip)` 对称分流至各 Worker 通道（禁用 `PACKET_FANOUT_FLAG_DEFRAG`），`SensorHealth` 按 Worker 槽汇总统计。
   - `PcapRing` 采用单调 64 位 `block_id`、`SeqCst` 引用计数延迟删除、每流封顶、15% 高危告警块与索引保护区及分片 `related_community_ids` 索引合并；`CarvedVault` 以 `stored_sha256` 索引并在截断场景同步附带 `full_stream_sha256`；取件使用 `xdr-safepath` 只读打开、`flate2::write::GzEncoder` 实时压缩、单次 DNS 解析防重绑定与禁 `3xx` 定长预签名 `PUT`，在后台并发执行不阻塞控制通道。
   - `APPLY_NETWORK_POLICY` 经 CNCF DSSE v1（`policy_kind = "network_policy"`）验签后 `ArcSwap` 无锁热更并 `0600` 持久化 `network-policy.dsse.json`；配置信任根或远端模式下冷启动缺失/无法验签/篡改本地策略文件时拒绝加载、保留现场、上报 `policyIntegrityTampered=true` 与 `Critical` `5020` 并回退内置基线规则；定时 `5020` 自检不重置空闲保活计时器。

## 4. 关键架构决策与被拒方案对比

| 被拒方案 | 拒绝原因 |
| --- | --- |
| 在 `planes/network/` 建设内联 `xdp-guard` 执行 DoS 丢包 | 超出纯旁路入侵检测定位，增加网卡驱动兼容与宿主机 CNI/nftables 抢占挂载的运维风险。 |
| 嵌入 Suricata（GPLv2）或复用 `yaklang/shark`（AGPL-3.0）/ `omniel` / `minirehs` 代码 | 违反本仓 Apache-2.0 许可证纯洁性，且 Go GC 与单包高频堆分配在大流量下浪费 50%+ CPU；纯 Rust 零拷贝净室实现在吞吐、安全与合规上全面占优。 |
| 采用 FoxIO `JA4S` / `JA4H` / `JA4X` / `JA4SSH` 扩展模块 | 受非开源 FoxIO License 1.1 约束，与 Apache-2.0 冲突；仅实现 BSD-3-Clause `JA4`，其余特征采用公开 RFC 中性定义。 |
| 多 Worker 模式直接开多个 `AF_PACKET` `PACKET_FANOUT_HASH` 套接字 | 禁用内核 `DEFRAG` 时分片 0（4-tuple）与分片 1+（2-tuple）及隧道随机外层源端口会被拆分到不同 Worker，导致重组失效；改为单 RX 环内层对称分流彻底消除分片/隧道分裂。 |
| 仅靠外部 5-tuple 模糊时间窗关联主机与网络告警 | 容器 SNAT 下宿主机与网线五元组错位；在 `xdr-proto` 统一内置 Corelight `Community ID v1` 并由主机 `netwatch` 同步输出 `xdr.nat_community_id`，可在零跨面耦合前提下 O(1) 精确缝合。 |

## 5. 延期演进表（Deferred Evolution）

| 演进方向 | 当前上限（Ceiling） | 触发条件（Trigger） | 演进路径（Upgrade） |
| --- | --- | --- | --- |
| `AF_XDP` UMEM 零拷贝 / 可选 DPDK 40–100GbE 网卡驱动 | 当前提供跨平台 `.pcap`/`.pcapng` 与 Linux `AF_PACKET TPACKET_V3`（覆盖 1–10GbE 常规镜像口与云主机） | 旁路镜像口持续吞吐超过 10GbE 或 `PACKET_STATISTICS` 出现内核环持续丢包率 `> 0.5%` | 沿 `PacketSource` Trait 增量实现可选 `--features af-xdp` / `--features dpdk` 收包后端，零改动 `xdr-netsec-engine` 核心管线 |
| TLS 证书链 / HTTP2 / Kerberos / RDP 深度解析器扩展 | 首版覆盖 HTTP/1.x、DNS、TLS 1.0–1.3、QUIC v1/v2 Initial、SMB2/NTLM-T2、FTP、TFTP、SSH、DHCP、mDNS/NBNS | 内网东西向检测需要覆盖明文 HTTP/2/gRPC、Kerberos 票据异常（Golden/Silver Ticket）或 RDP 协议级入侵特征 | 在 `crates/xdr-netsec-engine/src/protocols/` 下按同构 `ProtocolView` 增量扩展 |
