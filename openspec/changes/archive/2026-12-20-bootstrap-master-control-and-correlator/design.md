# `master-control-and-correlation` 架构设计权威文档

> **权威性声明**：本文档是 `bootstrap-master-control-and-correlator` 变更及 Tier 3 `master/`（`master/server` `xdr-master` + `master/ctl` `xdr-ctl`）的架构与实现设计唯一权威（HOW）。`master/` 为 **100% 确定性中间层**，不包含任何 AI/LLM 研判逻辑。

## 1. 组件边界与四通道物理隔离拓扑

```text
Tier 3: master/（与 planes/ 对称，零反向依赖，单二进制纯 Rust，零必装外部数据库/消息队列）
  ├── master/README.md                       # 四通道部署、离线 xdr-ctl 签发、前向恢复包与日志降噪指南
  ├── master/ctl/                            # 二进制 xdr-ctl：离线零信任签名与策略预检 CLI
  │     └── src/main.rs                      # keygen(0600+create_new) / root-init / policy-verify / policy-sign / command-sign / trust-rotate / root-recover --cosign
  └── master/server/                         # 库 + 守护进程 xdr-master
        └── src/
              ├── lib.rs                     # MasterNode 装配与 MasterConfig（强制四通道边界与非回环认证门禁）
              ├── main.rs                    # 启动 Control / Data / Artifact / Admin 四独立监听与看门狗任务
              ├── conduits/
              │     ├── mod.rs               # 端口、HTTP/2 窗口、mTLS 证书指纹提取与认证辅助
              │     ├── control_grpc.rs      # 南向控制 gRPC AgentService（64 KiB/128 KiB 窗口 + mTLS 身份绑定）
              │     ├── control_http.rs      # 南向控制 HTTPS-JSON /v1/xdr/{enroll,poll,receipts}（mTLS 身份绑定）
              │     ├── artifact_http.rs     # 独立带外取件监听 PUT /v1/xdr/artifacts/upload/{token}（无客户端证书服务端 TLS + 原子单次消费 + 配额）
              │     ├── admin_http.rs        # 独立运维管理 API（默认 127.0.0.1 + 常时间 Bearer/独立 Admin CA，与探针 CA 隔离）
              │     └── data_otlp.rs         # 独立南向数据 OTLP Receiver（gRPC + HTTP /v1/logs，4 MiB 解压上限、每探针限流、整批原子拒收、20% Critical 预留）
              ├── fleet.rs                   # 探针注册簿、mTLS 证书绑定、共享/特殊 IP 标记、健康状态机、防投毒时钟校准（含缺省兼容与实时交叉核验）
              ├── cascade.rs                 # 多级 Master 级联看门狗（A->B->C->D）、hop_path 防环、SubtreeRouteTable、ActiveBackChecker 反查与断链定位上报
              ├── rollout.rs                 # Tier 1 编译器预检、公钥 TrustState 完整 DSSE 验签、前向单调恢复包校验、基线差值健康熔断与原子持久化（Halted 重启不恢复）
              ├── correlator.rs              # 每探针配额隔离的双向流索引（OutboundFlowIndex 多候选环 + InboundAnchorIndex）、16 跳血缘、NDR/Trace 缝合、去重横向喷洒与轮转带校验 WAL
              ├── temporal.rs                # 有界因果图约束时序引擎（每规则/实体部分状态上限、SameProcess/DescendantOf/SameLoginSession/ViaRemoteEdge/ViaTraceId、2h 水位线）
              ├── filter_pipeline.rs         # 范围抑制、多窗稳定低优流行度降噪（高危与 5001/5020 硬直通）与每探针配额隔离 RegionalHoldBuffer（带环路保护与 256 条提权封顶）
              └── northbound.rs              # 分层北向 OTLP / JSONL 导出器（受保护层接入 xdr-spool 落盘保底 + 可丢弃 Rollup 优先退让）
```

## 2. 四通道隔离 + 降噪提权数据流

```mermaid
flowchart LR
    subgraph Fleet["大规模探针集群 (planes/{host,app,network})"]
        P_CTL["控制与心跳\ngRPC / HTTPS-JSON (Fleet mTLS)"]
        P_DATA["数据面遥测\nOTLP-gRPC / OTLP-HTTP (Fleet mTLS)"]
        P_ART["带外取证上传\nPUT /v1/xdr/artifacts/upload/{token} (Server TLS, No Client Cert)"]
    end

    subgraph Master["Tier 3: xdr-master（100% 确定性中间层）"]
        CC["Control Conduit\n64KiB/128KiB + Cert->agent_id 绑定\nRing Rollout + 基线差值熔断"]
        DC["Data Conduit\n4MiB 防炸弹 + 每探针限流\n整批原子拒收 + 20% Critical 预留"]
        AC["Artifact Conduit\n256-bit SHA256(token) 原子消费\n0700/0600 配额落盘"]
        ADM["Admin API (127.0.0.1)\n独立认证 / 独立 Admin CA"]
        CORR["配额隔离双向关联 & 有界时序\nPost-NAT Community ID / 5-Tuple / trace_id"]
        FP["确定性降噪 & RegionalHoldBuffer\n每探针配额 + 重度生产者优先淘汰\n5001/5020/Critical 硬直通"]
        NB["Northbound 分层导出\nProtected -> xdr-spool 保底\nRollup -> 拥塞优先丢弃"]
    end

    P_CTL <--> CC
    P_DATA --> DC --> CORR --> FP --> NB
    P_ART --> AC
    ADM -. "离线 xdr-ctl DSSE 提交" .-> CC
```

## 3. 核心架构与安全不变量（已合入 Gate R1 `R-L5-Spec` 全部对抗修订）

1. **四通道物理隔离与 mTLS 身份硬绑定**：
   - 南向控制、南向数据、带外取件上传（不要求客户端证书以匹配探针 `with_no_client_auth`）、管理 API（默认回环 + 独立认证/独立 Admin CA，非回环无 TLS+认证启动 fail-closed）分置独立端口与连接池；
   - mTLS 启用时，控制与数据通路均提取客户端证书 SHA-256 指纹并在 `Register`/`enroll` 时与 `agent_id` 绑定（单证书限制最大绑定数）；任何 `ReportHealth`/`Commands`/`ReportCommandResult`/`poll`/`receipts`/OTLP `ResourceLogs` 若声明的 `agent_id` 不属于当前客户端证书，立即以 `PermissionDenied` / `403` 拒绝。
2. **数据面整批原子背压、防炸弹与 20% Critical 预留**：
   - `data_otlp.rs` 对 gRPC 与 HTTP `/v1/logs` 强制 `4 MiB` 线级及流式解压后硬上限、`15s` 读超时、`AnyValue` 嵌套 `<= 16`；
   - 队列超过 `80%` 水位或单探针令牌桶耗尽时，对普通批次执行**整批原子拒收**（`rejected_log_records == batch_len`，入队 0 条，杜绝探针端整批重试引发重复风暴），保留最后 `20%` 队列专供含 `Critical` 事件批次。
3. **零私钥完整加密预检、前向单调恢复包与基线差值熔断**：
   - 零私钥模式加载只含公钥的 `TrustState`，入队前强制完成 `ed25519-dalek` `verify_strict`、纪元范围、作用域、内外层 `policy_version` 一致性、`validate_safety()` 及 Tier 1 编译器校验（`xdr-lsm-policy` 同步核验标准 `xdr-agent` 路径）；
   - 回滚恢复严格遵循探针单调版本铁律：`rollback_bundle` MUST 满足 `rollback_version > target_version`（预签发高版本安全包），提交 `rollback_version <= target_version` 直接拒绝；
   - 健康熔断仅统计**目标 Ring 内下发后相对基线新增降级/篡改/失联的已认证探针**，须同时满足 `degraded_count >= min_degraded_count` 且 `degraded_ratio >= max_degraded_ratio`；一旦熔断，立即以 `tmp+fsync+rename` 持久化 `Halted` 状态（重启绝不自动恢复推送）并仅对受影响 Ring 下发前向高版本恢复包。
4. **单探针配额隔离与双向迟到因果缝合**：
   - `RegionalHoldBuffer`、`ProcessLineageIndex`、`OutboundFlowIndex`、`InboundAnchorIndex`、`NdrFlowIndex`、`TraceIndex` 均设**全局上限 + 每 `agent_id` 配额**，满载时优先淘汰超配重度生产者，防止单台失陷/噪声明探针驱逐其他受害主机上下文；
   - `OutboundFlowIndex` 每键保留有界多候选环（默认 8 条）；存在 `xdr.nat_community_id` 时跨机索引仅挂后 NAT 线侧键，绝不拿共享网桥/预 NAT `non_unique_ip` 做跨机精确缝合；多候选时间差模糊（`<= 1s`）时显式降级而非臆造高置信度边；维护对称 `InboundAnchorIndex` 使 `2h` 迟到 `Spool` 出站流可反向补缝并重触发 `ViaRemoteEdge`；
   - 时钟校准在缺失 `reportedUnixMs` 时保持 `offset=0` 不误报，对活跃探针实施 9 采样中位数 + `±15 min` 钳位 + 实时事件未来时间戳钳位与偏置分歧告警（`timestampAnomaly`），偏置异常时对精确 `community_id` 开放扩展可疑窗口防静默盲化。
5. **误报抑制底线、环路安全提权与北向 `xdr-spool` 分层保底**：
   - `FleetPrevalence` 仅作用于 `Low` 与显式声明的 `observe_only` 规则，且需跨多时间窗稳定出现于 `>= max(min_hosts, ratio * group_size)` 台独立已认证主机；`Critical`、`5001`/`5020` 快照、`enforcing`/`compatible` 阻断、协议逃逸、`policyIntegrityTampered`、`lateral_spray`（按源里程碑节流）与时序命中硬直通永不自动抑制；
   - `RegionalHoldBuffer` 回捞带 `visited` 环路保护、最大 16 跳深度及单次 `256` 条上限（记录 `promoted_truncated_count`）；
   - 北向导出分**受保护层（Incident/Critical/提权子图/5001，上游不可达时借 `xdr-spool` 落盘并按 `rejected_log_records == 0` 精确销账）**与**可丢弃层（Rollup，拥塞时优先舍弃）**；`CausalEdgeStore` 采用带记录校验和的轮转有界 WAL。
6. **取件上传原子消费与 `xdr-ctl` 离线卫生**：
   - `artifact_http.rs` 使用 256-bit CSPRNG 令牌的 `SHA-256` 查表，在读体前原子切换 `Issued -> Consuming` 防并发双写，强制精确 `Content-Length`、拒 `chunked`、`0700`/`0600` 临时流盘（异常断开 RAII 清理）与全局磁盘配额，落盘名使用服务端 UUID 绝不拼入令牌；
   - `xdr-ctl` 生成私钥强制 `0600` + `create_new`；`root-recover --cosign` 对既有 `DsseDoc` 原样字节追加签名，绝不重序列化 JSON。
7. **多级隔离网域 Master 级联看门狗与同域反查机制（`A -> B -> C -> D`，已合入 Gate R1 `R-L5-Cascade-Spec` 全部对抗修订）**：
   - **密码学层级注册、防环路与防路由劫持**：下级 Master（`B`/`C`）以 `PROBE_LAYER_MASTER = 5` 注册至直接上级 Master（`C`/`D`），且仅当其 mTLS 客户端证书签发自独立 Master-Peer CA 或其 `cert_fp` 列于显式配置的 `allowed_sub_masters` 白名单时方获准扮演 Master（普通探针证书声明 `PROBE_LAYER_MASTER` 一律拒绝）；所有级联消息携带 `hop_path`（上限 `MAX_CASCADE_DEPTH = 16`，发现自身 `master_node_id` 立即拒收防环路）；`SubtreeRouteTable` 按直接子 Master 的已认证 `cert_fp` 绑定其声明的子树节点，拒绝任何子 Master 接管另一活跃子 Master/直连探针名下的 `agent_id`（拒绝并产生 `route_conflict` 高危告警），支撑 `D -> C -> B -> A` 指令下发与 `A -> B -> C -> D` 持久化逐跳回执冒泡。
   - **零事件定时双通路保活与逐跳就地消纳**：所有叶探针与各级 Master 均按可配置 `XDR_KEEPALIVE_INTERVAL_SECS`（默认 `1800s` = 30 分钟，配置非法/`0` fail-closed 拒绝启动，发包叠加 `±10%` 抖动防同步惊群，测试可低至 `1s`）在零安全事件期间定时向直接上级发送控制面心跳（Master 携带紧凑子树存活摘要）与数据面保活事件（`class_uid = 5001`、`xdr.keepalive = "true"`、`xdr.event_kind = "keepalive"`）；上级 Master 收到直属下级数据面保活后**就地更新 `last_data_seen_ms` 并原地消纳**，严禁逐跳原样转发至顶层或写入北向受保护 `xdr-spool`（杜绝 $N$ 倍写放大与离线盘爆满）。
   - **分层感知、防 SSRF 的同域 `ActiveBackChecker`**：直接上级 `P` 发现直属下级 `X` 超出 `keepalive_interval_secs * grace_multiplier` 后严格按以下边界核验：
     1. **仅可信带外状态可免报**：只有经独立 Admin API / CMDB 写入 `LifecycleRegistry` 的 `Decommissioned` 或未过期 `Maintenance` 才直接归档为 `NormalDecommission`；探针自报的 `Health.stopping = true` 属于不可信客户端输入，仅给予短宽限期（默认 30s–60s），超时后**强制执行反查**——若宿主机或被动流量仍活跃则立即上报告警级别为 `Critical` 的 `xdr.watchdog.host_alive_after_graceful_stop`（捕获伪造优雅停机绕过）；
     2. **严格防 SSRF 主动探测**：目标 IP 仅允许取自经 mTLS 认证建立连接时记录的不可变 `peer_addr` 或运维显式核验 IP（严禁采用客户端自报 `RegisterRequest.ip_addrs`），强制落入显式 `backcheck_allowed_cidrs` 白名单并硬排除全量回环/链路本地/IMDS（`127.0.0.0/8`、`::1`、`169.254.0.0/16`、`100.100.100.200`、`fe80::/10`、`fd00:ec2::254`）、广播/组播/共享网桥及当前 Master 自身全部接口 IP，每次反查最多 3 端口、零应用载荷、`timeout <= 2s`、全局并发信号量 `<= 16`；
     3. **被动线侧见证与按层语义区分**：同步查询本域 `OutboundFlowIndex`/`NdrFlowIndex`/`AssetRegistry` 是否存在来自 `X` 可信 IP 的新近线侧流量（防火墙全丢入站探测包时仍 100% 检出致盲）；对 `HOST`/`NETWORK`/`MASTER` 层 `Connected` 或 `ConnectionRefused(RST)` 均证明宿主机存活（`HostAliveProbeSilent`），而对 `APPLICATION`（RASP）层单独宿主机 `RST` 记为 `AppProcessDownHostAlive`（`Medium/High`）而非宿主致盲，仅当目标应用端口 `Connected` 或被动流证实该应用持续处理请求却无 RASP 遥测时方触发 `Critical` `AppAliveRaspTampered`；
     4. **群体断链分层抽样**：短窗口内大批量直属节点同时失联（如交换机/电源故障）时启用分层抽样（上限 `<= 32` 节点）并汇总单条 `xdr.watchdog.mass_disconnect`，防止反查队列阻塞与上游告警风暴。
   - **立即刷新上送、防抖迟滞、精确断链坐标与重连三阶段对账**：所有 `xdr.watchdog.*` 告警绕过 30 分钟空闲计时器与 `RegionalHoldBuffer` 立即沿控制/数据通道上送上级；上级逐跳追加并校验由本级密码学身份认证的 `observer_chain_to_root`，精确标注 `broken_edge`（`A->B` / `B->C` / `C->D`）、`broken_parent_id`、`broken_child_id`、`break_hop_from_leaf`、`backcheck_evidence`、`local_disposition` 与 `affected_subtree_probes`；处于抖动状态的边实施 `2` 次连续恢复确认与指数退避冷却（`flap_cooldown`）防告警震荡；将断链下级子树标为 `BehindBrokenMaster`（压制下游叶节点风暴，并将指向该子树的灰度 Rollout 切入 `PausedAwaitingQuorum` 而非误触健康熔断 `Halted`）；下级 Master 失联后重连进入三阶段对账（`Reconciling` -> 对比失联前后 `SubtreeRouteTable` -> 对消失节点单独补发 `xdr.watchdog.probe_vanished_after_reconnect`）闭环分区期间的静默清场盲区。
