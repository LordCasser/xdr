## 1. Tier 0/1 跨面 `Community ID v1` 与开放网络策略/取证协议扩展

- [x] 1.1 在 `crates/xdr-proto/src/community_id.rs` 实现 `#![forbid(unsafe_code)]` 自包含 RFC 3174 SHA-1 与 Corelight `Community ID v1`（TCP/UDP/SCTP/ICMP/ICMPv6），通过官方黄金测试向量并兼容 `--no-default-features` 与 `wasm32-unknown-unknown`。
- [x] 1.2 增量扩展 `proto/xdr/agent/v1/agent.proto` 与 `crates/xdr-proto`（`AgentEvent.community_id = 19`、`APPLY_NETWORK_POLICY = 22`、`POLICY_KIND_NETWORK = "network_policy"`、`NETWORK_PCAP = 5`、`NETWORK_EXTRACTED_FILE = 6`、OpenC2 与 OTLP/OCSF 映射），更新 `planes/host/agent`（`4001` 填充 `community_id` 与 `xdr.nat_community_id`、网络指令返回 `Unsupported`）及 `docs/protocol.md`。

## 2. Tier 1 纯 Rust 零 `unsafe` 网络入侵检测内核（`crates/xdr-netsec-engine`）

- [x] 2.1 实现零拷贝 `FrameView<'pkt>`（Ethernet II / Raw IP / Linux SLL v1 & v2、最多 3 层 `802.1Q`/`QinQ`/`VXLAN`/`Geneve`/`GRE` 隧道剥离与 `IpDefragPool` `TINY_FRAGMENT_EVASION`）及双向有界 `SessionTable`（*Retina* 早截断、`Gap-Never-Joins` 与 `TCP_OVERLAP_EVASION`）。
- [x] 2.2 实现 `CompiledRuleDb`（单趟 `aho-corasick` 预筛 + 位图门控 + 256 KiB 有界 DFA + `Fuel` 无环字节码 `BinOp` + `text`/`csv`/`STIX 2.1` 威胁情报库）、端口作 Hint 的 L7 解析器（`HTTP/1.x`、`DNS` 隧道/DGA、`TLS` + 纯 Rust RFC 9001/9369 QUIC Initial `JA4`、`SMB2`/`FTP`/`TFTP`/被动 `Fact->Claim` 资产发现）、流式文件提取器与 *Whisper*/*HyperVision* 加密流量双雷达。

## 3. Tier 2 纯旁路网络入侵检测传感器（`planes/network/ndr-sensor`）

- [x] 3.1 实现纯 Rust `.pcap`/`.pcapng` 读写器与 Linux `AF_PACKET TPACKET_V3` 只读抓包后端，统一驱动 `NetSecWorker`（支持在线抓包与 `replay --pcap` 离线重放），产出带 `community_id` 的 OCSF `2004`/`5001`/`4001`/`4002`/`4003` 事件。
- [x] 3.2 实现按 `community_id` 索引的轮转 `0600` `PcapStore` 与 SHA-256 去重 `ExtractedFileStore`（服务 `FETCH_ARTIFACT` `NETWORK_PCAP` 与 `NETWORK_EXTRACTED_FILE` 预签名定长 `PUT`）、三模开放数据/控制面运行时（含 DSSE `APPLY_NETWORK_POLICY` 热更与 `network-policy.dsse.json` 冷启动复验）及全链路集成测试。

## 4. 全局文档同步、OpenSpec 归档与全仓多语言门禁

- [x] 4.1 编写 `planes/network/README.md`，更新 `docs/architecture.md`、`README.md`、`AGENTS.md`，归档本变更并通过全仓 Rust / Wasm / CO-RE BPF C / Windows / Linux-musl / 四语言 RASP 与 `openspec validate --all` 全部门禁。
