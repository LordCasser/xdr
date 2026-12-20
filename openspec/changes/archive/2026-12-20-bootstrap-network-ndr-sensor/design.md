# `network-intrusion-detection` 纯旁路网络入侵检测架构设计权威文档

> **权威性声明**：本文档是 `bootstrap-network-ndr-sensor` 变更及 `network-intrusion-detection` 能力面的架构与实现设计唯一权威（HOW）。线级协议字段清单以 `proto/xdr/agent/v1/agent.proto` 和 `docs/protocol.md` 为唯一权威。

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
              ├── policy.rs                   # NetSecPolicy（ObserveOnly / Alerting）、预算、DpiRule、BinOp、text/csv/STIX 2.1 TI 解析
              ├── frame.rs                    # 零拷贝 FrameView<'pkt>、max-3 层隧道剥离（VLAN/QinQ/VXLAN/Geneve/GRE）、IpDefragPool
              ├── reassembly.rs               # 双向 SessionTable、64 KiB/流 & 64 MiB 全局 OOO 预算、Retina 早截断、Gap-Never-Joins、TCP_OVERLAP_EVASION
              ├── matcher.rs                  # 编译一次不可变 CompiledRuleDb（aho-corasick 锚点预筛 + 位图门控 + 256 KiB DFA + Fuel 字节码）+ ThreatIntelDb
              ├── carver.rs                   # HTTP/SMB2/FTP/TFTP 流式文件提取（PE/ELF/Mach-O/脚本魔数 + 流式 SHA-256 + 字节上限）
              ├── encrypted_radar.rs          # Whisper 滑动窗口 DFT 频域信标评分 + HyperVision 滑动窗口流交互图横向扫描/喷洒检测
              └── protocols/
                    ├── mod.rs                # 协议视图 ProtocolView & Port-as-Hint 魔数嗅探分发
                    ├── http.rs               # HTTP/1.x PairTimeout 请求-响应配对与内容体解析
                    ├── dns.rs                # 防压缩指针环路 DNS 解析 + Shannon 熵/长子域 DNS 隧道与 DGA 检测
                    ├── quic_initial.rs       # 纯 Rust FIPS-197 AES-128 / GHASH / HKDF-SHA256 RFC 9001/9369 QUIC Initial 解包
                    ├── tls_ja4.rs            # TLS 1.0–1.3 & QUIC ClientHello BSD-3-Clause JA4 + 中性 xdr_tls_server_fp / xdr_rtt_ms
                    ├── smb_ftp_tftp.rs       # SMB2 文件流 + NTLM Type-2 CHALLENGE（禁采认证哈希）+ FTP/TFTP 提取
                    └── discovery.rs          # SSH Banner / DHCP Option 12,55,81 / mDNS / NBNS -> Fact-to-Claim 被动资产归并

Tier 2: planes/network/
  ├── README.md                               # 网络防护面部署、离线 replay 与 PCAP 取证指南
  └── ndr-sensor/                             # 纯后台守护进程 xdr-ndr-sensor（复用 xdr-proto / xdr-spool / xdr-safepath / xdr-netsec-engine）
        └── src/
              ├── capture/
              │     ├── mod.rs                # 统一 PacketSource 抽象（线上抓包与离线 replay 共享同一 NetSecWorker）
              │     ├── pcap_io.rs            # 跨平台纯 Rust .pcap（us/ns, LE/BE）与 .pcapng（SHB/IDB/EPB/SPB）读写器
              │     └── af_packet_linux.rs    # #[cfg(target_os = "linux")] AF_PACKET TPACKET_V3 mmap RX 环 + PACKET_FANOUT_HASH + PACKET_STATISTICS
              ├── forensics_store.rs          # 轮转 0600 时间块 PcapStore（按 community_id 切片）+ SHA-256 去重 ExtractedFileStore + 预签名定长 PUT
              ├── ocsf_mapper.rs              # 映射 2004 (Critical) / 5001 (Standard) / 4001,4002,4003 (Low) + Corelight community_id
              ├── runtime.rs                  # ArcSwap 策略热更、DSSE 验签与 network-policy.dsse.json 冷启动复验、三模数据/控制循环
              └── main.rs                     # daemon / replay --pcap / version CLI
```

## 2. 零拷贝多阶段旁路处理流水线

```mermaid
flowchart LR
    CAP["统一收包层\nLinux AF_PACKET TPACKET_V3 (RX-only)\n或 离线 .pcap / .pcapng"]
    PCAP["轮转时间块 PcapStore\n按 community_id 索引偏移"]
    S1["Stage 1: FrameView<'pkt>\n最大 3 层 VLAN/QinQ/VXLAN/Geneve/GRE 剥离\n+ IpDefragPool (TINY_FRAGMENT_EVASION)"]
    S2["Stage 2: SessionTable & Early Flow Shunting\n双向流重组 / Gap-Never-Joins / TCP_OVERLAP_EVASION\n超 32 KiB 加密大象流置 Shunted 跳过重组"]
    S3["Stage 3: Port-as-Hint L7 嗅探与提取\nHTTP(PairTimeout) / DNS / TLS+QUIC(JA4) / SMB2 / FTP / TFTP\n+ 流式文件提取 + Fact->Claim 资产画像"]
    S4["Stage 4: 威胁判定雷达\nCompiledRuleDb (SIMD 预筛+DFA+Fuel 字节码)\n+ TI(CIDR/Domain/JA4/SHA256) + Whisper DFT + HyperVision 图"]
    OUT["xdr-spool (85%/15% 高危预留)\nOTLP-gRPC / OTLP-HTTP / OCSF JSONL"]

    CAP --> S1
    CAP -. "原始帧落块与索引" .-> PCAP
    S1 --> S2 --> S3 --> S4 --> OUT
    S2 -- "Shunted 加密流包长/方向/IAT" --> S4
```

## 3. 核心架构与安全不变量

1. **纯只读旁路与零内联干扰**：Linux `AF_PACKET` 仅打开只读 RX 环，绝不创建 TX 环或调用发送系统调用；不干扰被监测链路连通性，无抗 DoS 丢包逻辑。
2. **敌对输入零 Panic、抗逃逸重组与严格资源封顶**：`crates/xdr-netsec-engine` 启用 `#![forbid(unsafe_code)]`，所有报文切片读取全部走边界检查访问，严禁 `.unwrap()` 且严禁 `i32::MIN.abs()` 溢出（一律使用 `unsigned_abs()`）；隧道剥离最多 3 层（支持 `802.1Q`/`QinQ`/`VXLAN(4789,8472)`/`Geneve`/`GRE`/`ERSPAN`/`MPLS`/`PPPoE`/`IP-in-IP`，超 3 层统一产出 `TUNNEL_DEPTH_EVASION` 告警，并在 `SessionTable` `FlowKey` 中按 `tunnel_domain` 隔离重叠 RFC 1918 租户）；DNS 指针解压缩仅允许严格向后跳转且最多 16 跳（总名长上限 255B）；IP 分片池支持每组最多 64 片、全局字节硬上限 `8 MiB`/Worker、RFC 6946 IPv6 原子分片解包继续解析并报 `IPV6_ATOMIC_FRAGMENT`、IPv6 分片键不含 `ip_proto`、任意 IPv6 重叠报 `IP_OVERLAP_EVASION`、超片数报 `IP_DEFRAG_EVASION` 并在重组后重新执行扩展头与隧道剥离；TCP 重组每流上限 `64 KiB` / 全局 `64 MiB`、正则编译 DFA 上限 `256 KiB`、规则/TI 总数有硬验证上限、字节码规则仅允许严格向前跳转并受 `Fuel` 步数硬上限保护。
3. **抗逃逸 TCP 重组与大象流早截断门禁（Shunt Eligibility Gate）**：
   - OOO 队列超预算时 MUST 淘汰最远尾部高偏移分段并报 `TCP_GAP_OVERFLOW`，**绝不越过未到达流头前移 `next_seq` 或清空 `recent_window`**（防 65 KiB OOO 顶头绕过）；独立追踪 `fin_seq` 与 `data_next_seq` 防止 `FIN+PSH` 正常重传错位误报；执行 L3/L4 校验和验证（仅当 Linux `AF_PACKET` 置 `TP_STATUS_CSUMNOTREADY` 时豁免）、基线 TTL 突降检测、RFC 7323 PAWS 时间戳校验与 RFC 5961 严格窗口内 `RST` 校验 + 延迟拆链（防伪造 `RST` 拆链绕过），新 `SYN` 复用五元组时彻底重置会话状态（含 `shunted = false`），两级淘汰优先清理未建连半开流防 SYN 洪泛驱逐活跃会话。
   - **大象流早截断门禁**：仅允许在以下条件下激活 `Shunted = true`：(a) `TLS` 双向均已观测到合法 `ClientHello` + 非 `NULL` 密码套件 `ServerHello` + 双向 `ApplicationData(0x17)` 且净荷超 `shunt_after_bytes`；(b) `SSH` 双向 Banner + 双向 `SSH_MSG_NEWKEYS` 完成；(c) `QUIC` 完成 Initial/Handshake；**严禁**对 `HTTP`、`SMB2/3`、`DNS`、`FTP`、`TFTP`、`DHCP`、`Unknown` 或单向非对称流激活截断。
4. **L7 协议深度抗逃逸、Apache-2.0 许可证隔离与零凭据隐私红线**：
   - QUIC 支持每 DCID 有界 `CRYPTO` 多包重组（`<= 16 KiB`）、合并包遍历、RFC 9369 QUIC v2（Initial 包类型 `0b01` + `"quicv2 key/iv/hp"` HKDF 标签）与 `Retry` 令牌重派生；HTTP/1.x 支持 RFC 9110 `HEAD`/`100`/`204`/`304` 帧边界、冲突 `CL+TE`/重复 `CL` 报 `HTTP_SMUGGLING_ANOMALY`、带扩展块 Chunked 与有界流式 `gzip`/`deflate`（限 100× 膨胀比防炸弹）解码后再送文件提取与规则引擎；DNS 覆盖 UDP 与 TCP（2B 长度前缀分段），统一先小写归一化再算熵与 TI 匹配（结合多标签总长/子域频次防短标签与十六进制隧道绕过）；SMB2 支持 NetBIOS 4B 帧、`NextCommand` 复合链（上限 16）、`(FileId, Offset)` 有界乱序写重组与 `MessageId` 读配对、SPNEGO ASN.1 剥离提取 Type-2 `CHALLENGE`（严禁提取 Type-3 哈希）。
   - STIX 2.1 解析仅提取单 IOC 与纯 `OR` 表达式，显式跳过含 `AND`/`NOT` 复合表达式防将良性 CDN 域名误判为恶意指标；*HyperVision* 配置 `max_nodes`/`max_edges`/`window_secs`/`allowlist_cidrs` 硬边界并侧重失败/极短流权重；*Whisper* 在单流 DFT 之外补充跨流 `(src_ip, dst_ip, dst_port)` 30 分钟信标间隔跟踪以捕获短连接 HTTPS C2 并过滤恒定微包 Keepalive。
   - 仅净室实现 BSD-3-Clause `JA4`（保留 BSD-3-Clause 署名声明），服务端特征与 RTT 采用中性名称 `xdr_tls_server_fp`、`xdr_http_header_fp`、`xdr_rtt_ms`。
5. **端到端零信任、Linux 多核对称分流与抗淘汰 `PcapStore` 取证闭环**：
   - Linux `AF_PACKET TPACKET_V3` 读取 `TP_STATUS_VLAN_VALID`/`TP_STATUS_CSUMNOTREADY` 带外元数据；多 Worker 模式下采用基于内层五元组/分片三元组的对称分流（无内层分流 BPF 时默认安全单 Worker，严禁开启 `PACKET_FANOUT_FLAG_DEFRAG` 避免内核提前重组致盲分片逃逸检测）。
   - `PcapStore` 采用单调 64 位 `block_id`、读句柄/引用计数 `pin_count` 延迟删除防切片竞态、每流 PCAP 字节封顶及 **15% 高危告警块钉扎保留区**（防攻击后垃圾流量冲刷取证块）；`NETWORK_PCAP` `artifact_id` 严校验 `^1:[A-Za-z0-9+/]{27}=$` 且仅作内存索引键绝不拼入文件路径（临时文件用随机 UUIDv4）；`NETWORK_EXTRACTED_FILE` `artifact_id` 严校验 `^[0-9a-f]{64}$` 并经 `xdr-safepath` 只读打开。
   - `APPLY_NETWORK_POLICY` 复用 CNCF DSSE v1（`policy_kind = "network_policy"`，支持 `grpc` 与 `https-json` `HttpPollResponse.network_policy_bundle_dsse`），要求 `bundle.policy_version == netsec_policy.policy_version > applied_version` 且委派 `policy_signer` 时强制 `bundle_dsse`，冷启动复验篡改时保留原文件供取证、上报 `policyIntegrityTampered=true` 并回退内置默认检测规则。
   - `xdr-ndr-sensor` 环境变量契约：`XDR_NDR_IFACE`、`XDR_NDR_WORKERS`、`XDR_NDR_PROMISC`、`XDR_NDR_FANOUT_GROUP`、`XDR_NDR_PCAP_DIR`、`XDR_NDR_PCAP_MAX_BYTES`、`XDR_NDR_EXTRACTED_DIR`、`XDR_NDR_EXTRACTED_MAX_BYTES`、`XDR_NDR_STATIC_POLICY_PATH`、`XDR_COMMUNITY_ID_SEED`（建议在 SPAN 口关闭网卡 TSO/GRO/LRO 硬件卸载）。

## 4. 关键架构决策与被拒方案对比

| 被拒方案 | 拒绝原因 |
| --- | --- |
| 在 `planes/network/` 建设内联 `xdp-guard` 执行 DoS 丢包 | 超出用户锁定的纯旁路入侵检测定位，增加网卡驱动兼容与与宿主机 CNI/nftables 抢占挂载的运维风险。 |
| 嵌入 Suricata（GPLv2）或复用 `yaklang/shark`（AGPL-3.0）/ `omniel` / `minirehs` 代码 | 违反本仓 Apache-2.0 许可证纯洁性，且 Go GC 与单包高频堆分配在大流量下浪费 50%+ CPU；纯 Rust 零拷贝净室实现在吞吐、安全与合规上全面占优。 |
| 采用 FoxIO `JA4S` / `JA4H` / `JA4X` / `JA4SSH` 扩展模块 | 受非开源 FoxIO License 1.1 约束，与 Apache-2.0 冲突；仅实现 BSD-3-Clause `JA4`，其余特征采用公开 RFC 中性定义。 |
| 仅靠外部 5-tuple 模糊时间窗关联主机与网络告警 | 容器 SNAT 下宿主机与网线五元组错位；在 `xdr-proto` 统一内置 Corelight `Community ID v1` 并由主机 `netwatch` 同步输出 `xdr.nat_community_id`，可在零跨面耦合前提下 O(1) 精确缝合。 |

## 5. 延期演进表（Deferred Evolution）

| 演进方向 | 当前上限（Ceiling） | 演进路径（Upgrade） |
| --- | --- | --- |
| `AF_XDP` UMEM 零拷贝 / 可选 DPDK 40–100GbE 网卡驱动 | 当前提供跨平台 `.pcap`/`.pcapng` 与 Linux `AF_PACKET TPACKET_V3`（覆盖 1–10GbE 常规镜像口与云主机） | 沿 `PacketSource` Trait 增量实现可选 `--features af-xdp` / `--features dpdk` 收包后端，零改动 `xdr-netsec-engine` 核心管线 |
| TLS 证书链 / HTTP2 / Kerberos / RDP 深度解析器扩展 | 首版覆盖 HTTP/1.x、DNS、TLS 1.0–1.3、QUIC v1/v2 Initial、SMB2/NTLM-T2、FTP、TFTP、SSH、DHCP、mDNS/NBNS | 在 `crates/xdr-netsec-engine/src/protocols/` 下按同构 `ProtocolView` 增量扩展 |
