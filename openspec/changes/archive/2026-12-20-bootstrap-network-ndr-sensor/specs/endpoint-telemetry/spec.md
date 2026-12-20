## ADDED Requirements

### Requirement: 跨防护面统一 Corelight `Community ID v1` 流关联坐标

系统 SHALL 在 `crates/xdr-proto` 与 `crates/xdr-netsec-engine` 中提供语义完全一致、无 `unsafe`、跨平台（含 `wasm32-unknown-unknown`）的 Corelight `Community ID v1` 计算实现（前缀 `1:` + 标准 SHA-1 Base64，支持 TCP/UDP/SCTP 双向对称、完整 ICMPv4/ICMPv6 含 MLD `130<->131` 与 Node Info `139<->140` 对称、无端口协议省略端口字段，并在哈希前将 IPv4-mapped IPv6 `::ffff:a.b.c.d` 规范化为 IPv4，支持通过 `XDR_COMMUNITY_ID_SEED` 配置一致种子默认 `0`），将其作为 `AgentEvent.community_id` 顶层字段映射至 OTLP `LogRecord` 属性 `xdr.community_id` 与 OCSF `connection_info.community_uid`：
1. 主机探针（`planes/host/agent`）产出源地址已知的 `4001` 网络连接事件时 MUST 计算并填充 `community_id`；当存在容器 SNAT 出口映射（`nat_conn_tuple`）时，MUST 额外计算 SNAT 后五元组对应的 `Community ID v1` 写入事件属性 `xdr.nat_community_id`；
2. 网络旁路传感器（`planes/network/ndr-sensor`）产出的全部 `4001`/`4002`/`4003`/`2004` 网络流与入侵告警事件 MUST 携带相同规范的 `community_id`，确保主机（含双栈 `AF_INET6` 套接字）与网络两面在零运行期耦合前提下按 O(1) 键值精确缝合。

#### Scenario: 主机容器 SNAT 与双栈 IPv4-mapped IPv6 出站事件与旁路网络传感器线侧事件共享相同 `Community ID v1`

- **WHEN** 主机容器进程经宿主机 SNAT 从内网地址转换至宿主机出口五元组发起 TCP 连接（或双栈套接字使用 `::ffff:a.b.c.d`），同时旁路网络传感器在镜像口捕获该条原生 IPv4 线侧连接
- **THEN** 主机 `4001` 事件产出规范化的 `community_id` 与宿主机出口 `xdr.nat_community_id`，且与旁路网络传感器算出的 `community_id` 逐字符完全一致
