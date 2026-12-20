# Change Proposal: 构建 100% 确定性大规模集群中间层 `master/`（四通道隔离、分环熔断调度、局部跨机关联与上行日志降噪过滤）

## Why

完成开放协议（Layer 1）、主机防护面（Layer 2）、四语言 RASP 应用防护面（Layer 3）与纯旁路网络入侵检测面（Layer 4）后，各端侧探针均可 `direct` 独立运行并输出标准 OTLP/OCSF 遥测。但在数千至十万级大规模主机与混合探针集群中，直接将海量原始端侧日志灌入上游分析平台或直连管控会迅速暴露四大系统瓶颈：
1. **控制面、数据面、取证大流与管理面相互踩踏**：大流量遥测或 GB 级取证上传与控制心跳共用端口/队列易引发队头阻塞、TLS 客户端认证死锁或越权风险；
2. **缺乏大规模下发调度、零私钥验签与健康熔断保护**：无策略下发前静态防自锁预检、无分环灰度推进与基线差值健康熔断，一条错误规则可能瞬时锁死整片集群；在线控制节点持私钥且被攻破将危及全网；同时单调版本号约束决定了回滚必须依赖预签发的高版本前向安全恢复包；
3. **跨主机容器 SNAT、时钟漂移与跨面攻击链在端侧天然割裂**：单台主机或旁路传感器只见局部视角，亟需区域中间节点在认证身份绑定与防投毒时钟校准下把 Host `4001`（含容器 `xdr.nat_community_id`）、Network `ndr-sensor` 与 App RASP `trace_id` 双向对称缝合为精确跨机进程因果边与多步时序告警；
4. **端侧误报噪声与上行海量日志成本爆炸**：85%–95% 的常规连接/DNS/周期事件与集群普遍存在的低优业务噪声直接上送会拖垮上游存储与研判人力，亟需在中间层完成确定性误报消减与“按探针配额隔离扣留背景噪声、仅在真实告警时按因果图回捞完整子图上送”的智能过滤。

本变更在 Tier 3 `master/` 落地 **100% 确定性、零 AI/大模型耦合、单二进制零必装外部中间件**的中间汇聚与控制调度层（`master/server` `xdr-master` + `master/ctl` `xdr-ctl`），前提依赖 Layer 4 `crates/xdr-netsec-engine` 导出 `NetSecPolicy` 校验与编译接口（严禁对 `network_policy` 做静默空校验）。

## What Changes

1. **离线零信任签名与策略预检工具（`master/ctl`，二进制 `xdr-ctl`）**：
   - 提供 `keygen`（强制 `0600` + `create_new` 防覆盖）、`root-init`、`policy-verify`（直接调用 Tier 1 `xdr-lsm-policy` [校验标准 `xdr-agent` 受保护二进制路径] / `xdr-appsec-engine` / `xdr-netsec-engine` 执行防自锁与语法编译预检）、`policy-sign`、`command-sign`（签发前强制校验 TTL `<= 24h`、非空 `target_agent_id` 与 `OpenC2CommandEnvelope::validate_safety()`）、`trust-rotate`（在线双签轮换）与多持有人分步逐字节联署 `root-recover --cosign`（不重序列化 JSON，破解 `u64::MAX` 锁死）。
2. **四通道物理隔离确定性中间节点（`master/server`，二进制 `xdr-master`）**：
   - **南向控制通路（`conduits/control_{grpc,http}.rs`）**：独立监听承载 gRPC `xdr.agent.v1.AgentService`（收紧 HTTP/2 窗口 `64 KiB` 流 / `128 KiB` 连接）与 HTTPS-JSON `/v1/xdr/{enroll,poll,receipts}`，强制 **mTLS 客户端证书指纹 <-> `agent_id` 身份绑定**（拒绝跨探针伪冒 `agent_id`）；
   - **独立带外取件监听端（`conduits/artifact_http.rs`）**：独立端口与并发池承载 `PUT /v1/xdr/artifacts/upload/{token}`，采用**单向服务端 TLS（不要求客户端证书，兼容探针 `with_no_client_auth`）**，仅凭 256-bit CSPRNG 令牌的 `SHA-256` 原子“先消费后读体”防并发重放，强制精确 `Content-Length`、拒 `chunked`、`0700`/`0600` 临时流盘与全局磁盘配额；
   - **独立运维管理 API（`conduits/admin_http.rs`）**：默认仅绑定 `127.0.0.1`，强制常时间校验 `>= 256-bit` Bearer Token 或独立于探针 CA 的运维 mTLS CA（非回环无认证/无 TLS 启动即 fail-closed）；
   - **南向数据通路（`conduits/data_otlp.rs`）**：独立监听承载标准 CNCF OTLP Logs v1（gRPC `LogsService/Export` 与 HTTP `POST /v1/logs`），强制 `4 MiB` 线级与解压后硬上限（流式防 gzip 炸弹）、`AnyValue` 嵌套 `<= 16`、每探针令牌桶、**整批原子拒收**（`rejected_log_records == batch_len`，杜绝部分接收重试风暴）及 **20% `Critical` 专属摄入预留区**；
   - **集群探针注册簿、健康看门狗与防投毒时钟校准（`fleet.rs`）**：预置回环/链路本地/未指定/网桥地址并自动识别多机共享 IP 为 `non_unique_ip`（规范化 `::ffff:a.b.c.d`、单探针限报 `<= 32` 个 IP 并对长期离线探针过期清理）；缺失 `reportedUnixMs`（如 `RaspRuntime`）时保持 `offset=0` 不误报；对活跃探针以 9 采样中位数 + `±15 min` 钳位校准时钟，并交叉核验实时事件时间防未来时间戳与夹缝偏置投毒；
   - **零私钥加密预检、分环调度与基线差值健康熔断（`rollout.rs`）**：零私钥模式加载只含公钥的 `TrustState` 在入队前执行**完整 `ed25519-dalek` `verify_strict` + 纪元 + 作用域 + 内外层 `policy_version` 一致性 + Tier 1 编译器预检**；灰度熔断采用**基线差值双门限（新增降级绝对数 `>= min_degraded_count` 且比例 `>= max_degraded_ratio`）**，触发后原子持久化 `Halted`（重启不自动恢复扩散），并仅接受预签发的**前向单调高版本恢复包（`rollback_version > target_version`）**恢复已升级的 Ring 0；
   - **每探针配额隔离的局部跨主机/跨面确定性缝合器与因果图约束时序引擎（`correlator.rs` + `temporal.rs`）**：维护双向对称的 `OutboundFlowIndex`（每键有界多候选环，存在 `xdr.nat_community_id` 时仅按线侧后 NAT 索引防 `172.17.0.2` 预 NAT 冲突，模糊平局显式降级）与 `InboundAnchorIndex`（支持 2 小时迟到 `Spool` 反向补缝）、16 跳 `ProcessLineageIndex`、`NdrFlowIndex` 与 `TraceIndex`，结合每探针配额与超配重度生产者优先淘汰；支持按源去重/里程碑节流的 `lateral_spray`、轮转带校验和 `CausalEdgeStore` WAL，以及有界状态机因果时序引擎（`SameProcess`、`DescendantOf(<=16)`、`SameLoginSession`、`ViaRemoteEdge`、`ViaTraceId`）；
   - **端侧误报消减与“按探针隔离扣留背景流、按因果提权上送”上行过滤管道（`filter_pipeline.rs` + `northbound.rs`）**：`FleetPrevalence` 自动抑制严格限定于 `Low` 与显式声明的 `observe_only` 规则并要求跨多时间窗稳定出现（`Critical`、`5001`/`5020` 资产快照、`enforcing`/`compatible` 阻断、协议逃逸、篡改、`lateral_spray`、时序命中永久直通不可抑制）；`RegionalHoldBuffer` 按全局与每探针配额扣留常规 `Low` 遥测，告警触发带环路保护与单次上限（默认 256 条 + 截断计数）的因果子图回捞提权；北向出口区分**受保护层（Incident/Critical/提权子图/5001，上游故障时借 `xdr-spool` 落盘保底）**与**可丢弃层（周期 Rollup，上游拥塞时优先丢弃防 OOM）**。
3. **小幅向后兼容协同扩展（支撑零私钥全量 `app_policy` 热推送与多级 Master 级联看门狗）**：
   - 在 `proto/xdr/agent/v1/agent.proto` 的 `enum ProbeLayer` 增量追加 `PROBE_LAYER_MASTER = 5`，使下级 Master（`B`/`C`）可直接复用同一开放控制/数据双通路向上级 Master（`C`/`D`）注册，隔离网域间仅需放通相邻 Master 通信；
   - 为叶探针（`xdr-agent`、`xdr-ndr-sensor`、`xdr-appsec-ffi`）与各级 `xdr-master` 统一引入可配置零事件定时保活周期（`XDR_KEEPALIVE_INTERVAL_SECS`，默认 `1800s` = 30 分钟），保证哪怕零安全事件也在控制面与数据面定时发存活消息；
   - 在 `master/server` 新增**多级级联看门狗与同域主动反查引擎（`cascade.rs`）**：仅对经运维钉扎 `allowed_sub_masters`（或独立 Master-Peer CA）认证的子 Master 授予 `PROBE_LAYER_MASTER` 权限（杜绝叶探针伪冒与跨网域路由劫持），维护逐跳验签的 `observer_chain_to_root`/`hop_path`（上限 16）与防覆盖 `SubtreeRouteTable` 支撑 `D -> C -> B -> A` 策略/定向指令路由（含 Ring 选择器与先应用 `trust-rotation` 规则）与持久化逐跳 `A -> B -> C -> D` 回执冒泡；下级失联时由直接上级在同网域执行按层级区分的 `ActiveBackChecker`（仅限运维/CMDB 带外 `LifecycleRegistry` 可判定 `NormalDecommission`，自报结构化 `Health.stopping` 须在短暂宽限后强制反查防 `systemctl stop` 逃逸；TCP 主动探测严禁使用不可信自报 `ip_addrs`，仅限不可变认证 `peer_addr` / 运维核验 IP 与网域 CIDR 白名单，并具备大规模交换机断链分层抽样防 62 分钟信号量饿死）；无法恢复时跳过 30 分钟空闲周期立即以 `Critical` 直通上报精确断链坐标（`broken_edge`、`break_hop_from_root`、`affected_subtree_probes`），子 Master 断链将下级记为 `BehindBrokenMaster`（灰度期间转入 `PausedAwaitingQuorum` 防误熔断）并在重连后执行三阶段对账。
   - 在 `crates/xdr-appsec-ffi/src/transport.rs` 补充接收集群作用域 `PAYLOAD_TYPE_POLICY_BUNDLE`（`policy_kind = "app_policy"`）的分支（与主机 `xdr-agent` 保持一致），确保零私钥 `xdr-master` 可直接向在线 RASP 探针热推送离线签名的应用策略包。

## Capabilities

- **New Capabilities**:
  - `master-control-and-correlation`: 100% 确定性中间层 `xdr-master` 与离线零信任工具 `xdr-ctl`，覆盖四通道物理隔离与 mTLS 身份绑定、大规模探针健康监控与前向单调分环熔断、零私钥完整加密预检 DSSE 中继、配额隔离的时钟校准局部跨机/跨面双向因果缝合、有界因果图约束时序检测、确定性误报消减及基于因果提权与北向分层保底的上行海量日志过滤。
- **Modified Capabilities**:
  - `control-and-delivery`: 补充 Master 中继端到端 DSSE 零降级保真、分离控制/数据/取件/管理通道接入、mTLS 证书身份绑定及二阶段回执持久化对账契约。

## Impact

- **控制汇聚面（Tier 3）**：新增 `master/README.md`、`master/ctl`（`xdr-ctl`）、`master/server`（`xdr-master`）、根 `Cargo.toml`。
- **端侧与协议最小协同**：`proto/xdr/agent/v1/agent.proto` 增量追加 `PROBE_LAYER_MASTER = 5`；`crates/xdr-lsm-policy` 增加可选 `compile_with_protected_exes` 供 `xdr-ctl`/`xdr-master` 预检标准 `xdr-agent` 路径；`crates/xdr-appsec-ffi/src/transport.rs` 增加 `PAYLOAD_TYPE_POLICY_BUNDLE`（`app_policy`）直收分支以支持零私钥热推送；叶探针与各级 Master 统一支持可配置 `XDR_KEEPALIVE_INTERVAL_SECS`（默认 `1800s`，`±10%` 抖动）零事件双通路保活。探针继续支持 `direct` 与 `master` 双模式。
- **文档与规格**：`docs/architecture.md`、`README.md`、`AGENTS.md`（同步固化双门禁独立对抗审查红线 #6）、`docs/research/`、`openspec/specs/`。
- **破坏性变更**：无。

## Coupled Surfaces Audit

| 耦合面 | 影响评估与一致性处置 |
| --- | --- |
| **四层单向依赖 DAG** | `master/{ctl,server}` 仅单向依赖 `crates/*`，绝不被 `crates/*` 或 `planes/*` 反向依赖；`crates/xdr-netsec-engine` 必须先行落地并导出 `NetSecPolicy` 校验接口，禁止空校验。 |
| **零信任私钥、身份绑定与前向单调恢复** | 控制/数据通路强制 mTLS 客户端证书指纹绑定 `agent_id`；零私钥 Master 载入公钥 `TrustState` 在入队前完整 `verify_strict`；回滚严格采用预签发 `rollback_version > target_version` 前向恢复包，杜绝被端侧单调门禁拒收。 |
| **TLS 信任域与通道隔离** | 控制面（探针 mTLS）、数据面（OTLP + 20% Critical 预留）、取件上传（无客户端证书服务端 TLS + 256-bit 原子单次令牌）、管理 API（回环 + 独立认证/CA）四路完全隔离，互不阻塞亦无认证死锁。 |
| **反单机洪泛与确定性底线** | 所有内存索引与 `RegionalHoldBuffer` 实施全局 + 每探针双配额及重度生产者优先淘汰；北向队列复用 `xdr-spool` 优先丢弃 Rollup 保全 Incident 与提权子图；零 AI 依赖。 |
