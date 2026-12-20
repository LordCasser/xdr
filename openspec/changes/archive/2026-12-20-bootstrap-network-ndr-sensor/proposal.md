# Change Proposal: 构建纯 Rust 零拷贝纯旁路网络入侵检测引擎与被动 NDR 传感器（`xdr-netsec-engine` + `ndr-sensor`）

## Why

主机层（`planes/host`）与应用层 RASP（`planes/app`）已提供进程/内核级与业务运行时深度防护，但在真实企业网络中仍存在三类不可替代的观测与见证盲区：
1. **无探针资产与影子设备**：交换机、路由器、IoT 设备、打印机、存储阵列及未纳管虚拟机无法部署主机或应用探针，但常被用作横向跳板；
2. **失陷主机致盲后的独立网线见证**：当攻击者通过内核 0-day 或 BYOVD 压制终端本地遥测时，物理部署在交换机 SPAN/TAP 镜像口的只读旁路传感器仍可独立捕获 C2 外联、加密隧道、恶意载荷下载与东西向横向扫描；
3. **协议逃逸与全网东西向交互视图**：TCP 差异重叠分片、极小 IP 分片逃逸、非标准端口伪装、DNS 熵值隐蔽隧道、TLS/QUIC 加密信标与多主机慢速横向扫描只能在网线全量镜像视角下识别。

按“**不承担内联抗 DoS，聚焦纯旁路网络入侵检测与带外取证**”的架构决断，本变更不引入内联 `xdp-guard`，而是在严格遵守 **Apache-2.0 纯 Rust 净室边界**（绝不复制 GPLv2/AGPL-3.0/无许可源码或 FoxIO License 1.1 `JA4S/H/L/X/SSH`）的前提下，在 Tier 0/1/2 落地全自主的纯旁路网络入侵检测引擎与独立传感器，并通过标准 **Corelight `Community ID v1`** 与主机层 `4001`（含容器 SNAT 后 `xdr.nat_community_id`）实现零耦合 O(1) 跨面缝合。

## What Changes

1. **Tier 0/1 开放协议与跨面流关联坐标演进（`proto/xdr/agent/v1/agent.proto` & `crates/xdr-proto`）**：
   - 在 `crates/xdr-proto/src/community_id.rs` 实现 `#![forbid(unsafe_code)]`、零外部新增依赖（自包含 RFC 3174 SHA-1，兼容 `--no-default-features` 与 `wasm32-unknown-unknown`）的 Corelight **`Community ID v1`**（`community_id_v1` 与 `community_id_v1_icmp`）；
   - 增量扩展 `agent.proto`：`AgentEvent.community_id = 19`、`CommandKind::APPLY_NETWORK_POLICY = 22`、`Command` 21–22（`network_policy_json` / `network_policy_version`）、`CommandResult` 16–17（`applied_network_policy_version` / `network_capture_backend`）、`RegisterResponse` 16（`network_policy_bundle_dsse`）、`ArtifactSourceKind::ARTIFACT_SOURCE_KIND_NETWORK_PCAP = 5` 与 `ARTIFACT_SOURCE_KIND_NETWORK_EXTRACTED_FILE = 6`；
   - 扩展 `crates/xdr-proto`：`POLICY_KIND_NETWORK = "network_policy"`、OpenC2 目标 `XdrNetworkPolicy` / `NetworkPcap` / `NetworkExtractedFile`、OTLP `"xdr.community_id"` 与 OCSF `connection_info.community_uid`；
   - 在 `planes/host/agent` 的 `netwatch.rs` 为主机 `4001` 自动填充 `community_id` 及容器 SNAT 后的 `xdr.nat_community_id` 属性，并在响应分发器中为网络专属指令/取件类别补充明确的 `Unsupported` 分支。
2. **构建 Tier 1 纯 Rust 零 `unsafe` 网络入侵检测引擎（`crates/xdr-netsec-engine`）**：
   - 零拷贝 `FrameView<'pkt>`（Ethernet II / Raw IP / Linux SLL v1 & v2）、最多 3 层有界隧道剥离（`802.1Q`/`QinQ`/`VXLAN`/`Geneve`/`GRE`）及有界 `IpDefragPool`（识别 `TINY_FRAGMENT_EVASION`）；
   - 有界双向 TCP 会话重组器（每流 `64 KiB` / 全局 `64 MiB` OOO 预算、Stanford *Retina* `Shunted` 加密大象流早截断、断洞绝不强拼不变量、Ptacek-Newsham 差异载荷重叠分片 `TCP_OVERLAP_EVASION` 告警）；
   - 编译一次不可变多模规则引擎（`aho-corasick` 单趟锚点预筛 + 位图门控 + 256 KiB 有界 `regex-automata` DFA + 惰性 `ProtocolView` 字段断言 + `Fuel` 有界无环栈字节码 `BinOp` + 多格式 `text`/`csv`/`STIX 2.1` 威胁情报库）；
   - 端口仅作 Hint 的 L7 魔数识别与解析（`HTTP/1.x` `PairTimeout` 请求响应配对、`DNS` 防压缩指针死循环 + 熵值/长标签隧道与 DGA 检测、`TLS 1.0–1.3` 与纯 Rust FIPS-197 AES-128/GHASH/HKDF-SHA256 **RFC 9001/9369 QUIC Initial** `ClientHello` 解包 + **BSD-3-Clause `JA4`** 及中性 `xdr_tls_server_fp`/`xdr_rtt_ms`、`SMB2` 文件流与仅取 Type-2 `CHALLENGE` 的被动资产事实、`FTP`/`TFTP`/`SSH`/`DHCP`/`mDNS`/`NBNS` 被动 `Fact -> Claim` 资产合并）；
   - 流式有界文件提取器（`HTTP`/`SMB2`/`FTP`/`TFTP` PE/ELF/Mach-O/脚本魔数 + 流式 SHA-256）与零解密加密流量双雷达（*Whisper* 滑动窗口 DFT 频域信标评分 + *HyperVision* 滑动窗口流交互图慢扫/喷洒检测）。
3. **构建 Tier 2 纯旁路网络入侵检测传感器（`planes/network/ndr-sensor`，二进制 `xdr-ndr-sensor`）**：
   - 跨平台纯 Rust `.pcap`（微秒/纳秒、LE/BE）与 `.pcapng` 读写器，以及 Linux `AF_PACKET` `TPACKET_V3` `PACKET_FANOUT_HASH` 只读 RX 抓包（零发包、上报内核丢包计数至 `Health`），线上抓包与离线 `replay --pcap` 复用同一 `NetSecWorker`；
   - 按 `community_id` 索引的轮转 `0600` 时间块 `PcapStore`（服务 `FETCH_ARTIFACT` `NETWORK_PCAP` 流切片预签名 `PUT`）与 SHA-256 去重 `ExtractedFileStore`（服务 `NETWORK_EXTRACTED_FILE` 预签名 `PUT`）；
   - 独立复用 `xdr-proto`、`xdr-spool`（85%/15% 高危预留）与 `xdr-safepath`，支持三模开放数据出口（`otlp-grpc`/`otlp-http`/`jsonl`）与三模零信任控制面（`grpc`/`https-json`/`static`、`ProbeLayer::Network`、DSSE `APPLY_NETWORK_POLICY` 单调热更与 `network-policy.dsse.json` 冷启动复验），与 `planes/host` / `planes/app` 零运行期耦合。

## Capabilities

- **New Capabilities**:
  - `network-intrusion-detection`: 零拷贝隧道剥离与 IP 防逃逸分片重组、*Retina* 早截断与抗重叠逃逸 TCP 重组、单趟锚点预筛 + 有界 DFA/字节码规则引擎与多格式 TI、端口作 Hint 的 L7 解析与流式文件提取、零解密 `JA4`/QUIC/*Whisper*/*HyperVision* 加密威胁检测、被动 `5001` 资产发现及统一 `AF_PACKET TPACKET_V3`/`.pcap`/`.pcapng` 旁路采集运行时。
- **Modified Capabilities**:
  - `endpoint-telemetry`: 为主机层 `4001`（含容器 SNAT 后 `xdr.nat_community_id`）及网络层事件统一引入 Corelight `Community ID v1` 流标识坐标并映射至 OTLP / OCSF。
  - `control-and-delivery`: 支持经 CNCF DSSE v1 签名的 `APPLY_NETWORK_POLICY = 22`（`policy_kind = "network_policy"`）独立单调版本轴热更与冷启动原始信封复验。
  - `response-and-forensics`: 扩展 `ARTIFACT_SOURCE_KIND_NETWORK_PCAP = 5`（按 `community_id` 切片提取 `.pcap`）与 `ARTIFACT_SOURCE_KIND_NETWORK_EXTRACTED_FILE = 6`（按 `artifact_id` 提取流式还原文件）带外预签名定长 `PUT` 取证闭环。

## Impact

- **协议与共享底座**：`proto/xdr/agent/v1/agent.proto`、`crates/xdr-proto`、新增 `crates/xdr-netsec-engine`、根 `Cargo.toml`。
- **网络防护面**：新增 `planes/network/README.md`、`planes/network/ndr-sensor`。
- **主机防护面**：仅在 `planes/host/agent/src/collector/common/netwatch.rs` 补齐 `community_id` / `xdr.nat_community_id`，并在 `respond/{mod.rs, common/artifact.rs}` 为网络专属枚举返回 `Unsupported`，零跨面运行期耦合。
- **文档与规格**：`docs/protocol.md`、`docs/architecture.md`、`README.md`、`AGENTS.md`、`openspec/specs/`。
- **破坏性变更**：无。全部 Protobuf 与 JSON DTO 均为向后兼容增量字段与枚举值。

## Coupled Surfaces Audit

| 耦合面 | 影响评估与一致性处置 |
| --- | --- |
| **线级协议与存量探针兼容性** | 仅增量追加枚举与字段（`AgentEvent` 19、`ArtifactSourceKind` 5–6、`CommandKind` 22、`Command` 21–22、`CommandResult` 16–17、`RegisterResponse` 16）；`xdr-agent` 对网络专属指令/取件显式返回 `Unsupported`。 |
| **跨面零耦合与 O(1) 关联闭环** | `planes/network/ndr-sensor` 与 `planes/host/agent`、`planes/app/rasp-*` 零代码与 IPC 耦合；主机 `4001` 通过 `xdr-proto::community_id_v1` 同时携带原始 `community_id` 与容器 SNAT 后 `xdr.nat_community_id`，与旁路传感器线侧 `community_id` 天然对齐。 |
| **Apache-2.0 许可证与纯 Rust 零 C 红线** | `crates/xdr-netsec-engine` 与 `crates/xdr-proto/src/community_id.rs` 强制 `#![forbid(unsafe_code)]` 且零新增第三方依赖（兼容 `wasm32-unknown-unknown`）；仅采用 BSD-3-Clause `JA4` 与中性自定义字段，严禁复制 GPLv2 / AGPL-3.0 / FoxIO License 1.1 代码。 |
| **抗打爆内存边界与只读被动安全** | 单包解析零 `.unwrap()` / 越界切片；隧道剥离硬上限 3 层、IP 分片组上限 1,024、TCP OOO 预算 `64 KiB`/流与 `64 MiB` 全局、规则执行受 `Fuel` 与 256 KiB DFA 硬约束；Linux `AF_PACKET` 仅启用 RX 环，绝不修改或发送网络数据包。 |
