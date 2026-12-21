# `master-control-and-correlation` 架构设计权威文档

> **权威性声明**：本文档是 Tier 3 `master/`（`master/server` `xdr-master` + `master/ctl` `xdr-ctl`）的架构与实现设计唯一权威（HOW）。`master/` 为 **100% 确定性中间层**，不包含任何 AI/LLM 研判逻辑，并全量启用 `#![forbid(unsafe_code)]`。

## 1. 组件边界与四通道物理隔离拓扑

```text
Tier 3: master/（与 planes/ 对称，零反向依赖，单二进制纯 Rust，零必装外部数据库/消息队列）
  ├── master/README.md                       # 四通道部署、离线 xdr-ctl 签发、级联看门狗、前向恢复包与日志降噪指南
  ├── master/ctl/                            # 二进制 xdr-ctl：离线零信任签名与三平面策略预检 CLI
  │     └── src/{lib,cli,io,main}.rs         # keygen(0600+create_new+DSE-safe wipe) / root-init / policy-verify / policy-sign / command-sign / trust-rotate / root-recover --cosign
  └── master/server/                         # 库 + 守护进程 xdr-master
        └── src/
              ├── lib.rs                     # MasterNode 装配与运行生命周期管理
              ├── config.rs                  # MasterConfig（deny_unknown_fields、零私钥扫描、非回环 TLS/mTLS 与 Admin 认证门禁）
              ├── state.rs                   # 全局锁序（fleet->cascade->rollout->correlator->temporal->filter）、原子入队、看门狗与子 Master 上行循环
              ├── main.rs                    # 启动 Control / Data / Artifact / Admin 四独立监听与看门狗任务
              ├── conduits/
              │     ├── mod.rs               # 端口配置与四通道导出
              │     ├── tls_util.rs          # mTLS 证书指纹提取、Master-Peer/Admin CA 校验、Server-only TLS、固定长度 SHA-256 常时间比对与 10s 握手超时
              │     ├── control_grpc.rs      # 南向控制 gRPC AgentService（64 KiB/128 KiB 窗口 + mTLS 身份绑定 + 单调 stream_id）
              │     ├── control_http.rs      # 南向控制 HTTPS-JSON /v1/xdr/{enroll,poll,receipts}（mTLS 身份绑定 + 连接限流）
              │     ├── artifact_http.rs     # 独立带外取件监听 PUT /v1/xdr/artifacts/upload/{token}（无客户端证书服务端 TLS + 原子单次消费 + Content-Encoding: gzip 有界解压原文 SHA-256 校验 + Drop 取消安全配额释放）
              │     ├── admin_http.rs        # 独立运维管理 API（默认 127.0.0.1 + 常时间 Bearer/独立 Admin CA + /v1/admin/fleet/verified-ip）
              │     └── data_otlp.rs         # 独立南向数据 OTLP Receiver（gRPC + HTTP /v1/logs，两阶段原子校验、4 MiB 流式解压、fail-closed 深度<=16、20% 纯 Critical 预留、合法 probe_ca mTLS 叶探针 static 模式自动绑定与 xdr.origin_hostname 保留）
              ├── fleet.rs                   # 探针注册簿、持久化 cert_fp<->agent_id（fleet-bindings.json）、按主机去重共享 IP 标记、非粘滞衰减时钟校准
              ├── cascade.rs                 # 多级 Master 级联看门狗（A->B->C->D）、hop_path 防环、防劫持 SubtreeRouteTable（含四轴策略版本与变更即时通知）、反 SSRF 分层 ActiveBackChecker 与三阶段重连对账
              ├── rollout.rs                 # Tier 1 编译器预检（含内联 OpenC2）、公钥 TrustState 完整 DSSE 验签、前向单调恢复包校验、跨级子树版本收敛、基线差值熔断、实时 gRPC 推送与原子 Halted 持久化
              ├── edge_wal.rs                # 持长句柄带校验和的两段轮转 CausalEdgeStore WAL（轮转 sync_data）+ O(1) 入边索引 + 重度生产者淘汰
              ├── correlator.rs              # 每探针配额隔离的双向流索引（OutboundFlowIndex + InboundAnchorIndex）、16 跳血缘、NDR/Trace 缝合、3002 src_endpoint.ip + status_id==1 去重横向喷洒（全表有界）
              ├── temporal.rs                # 有界因果图约束时序引擎（每 agent_id 预算淘汰、O(1) 跨机入边查表、2h 水位线与 abs_diff 零溢出）
              ├── filter_pipeline.rs         # 硬直通底线、有界多窗低优流行度降噪与精确计数 RegionalHoldBuffer（防环、256 条提权封顶并升为 Critical、跨级 Rollup 分离）
              └── northbound.rs              # 分层北向 OTLP / JSONL 导出器（纯 Critical 拆批入 xdr-spool 15% 预留、xdr-proto 规范 URL 与 fail-closed 销账、JSONL 0600+O_NOFOLLOW+sync_data、缓存 gRPC 通道与 Rollup 优先退让）
```

## 2. 四通道隔离 + 降噪提权数据流

```mermaid
flowchart LR
    subgraph Fleet["大规模探针集群与下级 Master (planes/{host,app,network} + sub-Master)"]
        P_CTL["控制与心跳\ngRPC / HTTPS-JSON (Fleet/Master-Peer mTLS)"]
        P_DATA["数据面遥测\nOTLP-gRPC / OTLP-HTTP (Fleet/Master-Peer mTLS)"]
        P_ART["带外取证上传\nPUT /v1/xdr/artifacts/upload/{token} (Server TLS, No Client Cert)"]
    end

    subgraph Master["Tier 3: xdr-master（100% 确定性中间层）"]
        CC["Control Conduit\n64KiB/128KiB + 持久化 cert_fp->agent_id\nRing Rollout + 基线差值熔断"]
        DC["Data Conduit\n两阶段原子校验 + 4MiB 流式防炸弹\n整批原子拒收 + 20% 纯 Critical 预留"]
        AC["Artifact Conduit\n256-bit SHA256(token) 原子消费\n0700/0600 取消安全配额落盘"]
        ADM["Admin API (127.0.0.1)\n独立认证 / 独立 Admin CA"]
        CAS["Cascade Watchdog\nA->B->C->D 逐跳保活消费\n反 SSRF ActiveBackChecker"]
        CORR["配额隔离双向关联 & 有界时序\nPost-NAT Community ID / 5-Tuple / trace_id"]
        FP["确定性降噪 & RegionalHoldBuffer\n精确每探针配额 + 重度生产者优先淘汰\n5001/阻断/Critical/Watchdog 硬直通"]
        NB["Northbound 分层导出\nProtected -> xdr-spool 保底\nRollup -> 拥塞优先丢弃"]
    end

    P_CTL <--> CC
    CC <--> CAS
    P_DATA --> DC --> CORR --> FP --> NB
    P_ART --> AC
    ADM -. "离线 xdr-ctl DSSE 提交" .-> CC
```

## 3. 核心架构与安全不变量

1. **严格全局锁序与四通道物理隔离**：
   - 全进程强制单一锁获取序 `fleet -> cascade -> rollout -> correlator -> temporal -> filter`，消除并发心跳、看门狗巡检与指令派发间的 AB-BA 死锁；
   - 四条监听通路分置独立端口、独立并发连接信号量、10s TLS 握手超时与 10s HTTP 头读超时；`admin_ca` 与 `probe_ca`、`master_peer_ca` 三者严格互异；非回环控制/数据监听强制要求 TLS + 客户端 CA；mTLS 证书指纹与 `agent_id` 绑定原子持久化于 `fleet-bindings.json` 防重启抢注。
2. **数据面两阶段原子校验、防炸弹与 20% 纯 Critical 预留**：
   - OTLP gRPC 与 HTTP `/v1/logs` 强制 `4 MiB` 线级及流式 `flate2` 解压硬上限、`15s` 读超时、`AnyValue` 与 JSON 嵌套 `<= 16`（fail-closed `400`）；
   - 全部鉴权、深度、限流（含 Critical/保活专用桶）与容量准入先只读完成，全批通过后再提交状态变更；仅**全批均为 Critical/看门狗**的批次可进入最后 `20%` 队列预留；叶探针不可伪造 `xdr.cascade.calibrated_unix_ns` 或覆盖认证注册的 `probe_layer`；
   - **南向工作负载资源属性受控北向保真（与 Tier 1 `xdr-proto::otlp` 同源）**：`data_otlp.rs` 强制单 `ResourceLogs` 原始属性 `<= 256` 项、单请求记录 `<= 10,000` 条、单记录提升 `<= 16` 项 / `<= 2,048`B（单键 `<= 64`B、单值 `<= 256`B）、含 `128`B 双 Map 堆开销的 `2 MiB` 全批提升预算及 `3 MiB` 单事件编码防 `xdr-spool` 毒丸上限（任一超限在 Pass 1 原子返回 `413`/`ResourceExhausted` 并递增 `otlp_batches_rejected_oversized`）；直接复用 `xdr-proto::otlp` 60 键黑名单、Unicode 控制/空白/零宽/BiDi 字符拒绝、4 项 K8s 短别名规范化、新鲜胜过注册回退与三档优先级排序（Tier 0 `k8s.*`/`workload_name` 优先）；权威写入 `xdr.origin_service_name`（拒绝非 Master `"xdr-master"`）；子 Master 中继分支清洗 `xdr.origin_hostname`/`xdr.origin_service_name` 与中继工作负载标签、剔除非小写 `xdr.*`/`ocsf.*` 伪冒并计入批预算；静态/预注册 `pending_auto_binds` 仅写入过滤后的合法工作负载标签。
3. **零私钥完整加密预检、前向单调恢复包与基线差值熔断**：
   - 零私钥模式加载只含公钥的 `TrustState` 并主动扫描拒绝含 `privkey_hex`/`secret_hex`/`seed_hex` 等私钥字段配置；入队及子 Master 中继前均执行完整 `verify_strict`、作用域匹配（`"fleet"` 或精确 `agent_id`）、内外层 `policy_version` 一致性、`validate_safety()` 及 Tier 1 编译器预检（含内联 OpenC2 策略）；
   - 回滚恢复强制 `rollback_version > target_version`；健康熔断仅统计目标环对应层级的新增降级探针，满足双门限后原子持久化 `Halted` 并经 gRPC/轮询实时下发前向恢复包；下游处于 `BehindBrokenMaster` 时穿透查阅 `SubtreeRouteTable` 并切入 `PausedAwaitingQuorum`。
4. **单探针配额隔离与全表有界双向因果缝合**：
   - `RegionalHoldBuffer`、`ProcessLineageIndex`、`OutboundFlowIndex`、`InboundAnchorIndex`、`NdrFlowIndex`、`TraceIndex`、`CausalEdgeStore`、`passive_ip_witnesses`、`spray`、`FleetPrevalenceTracker` 与 `TemporalEngine` 全量实施全局上限 + 每 `agent_id` 配额 + 重度生产者优先淘汰；
   - 所有时间差计算统一使用 `abs_diff` 消除 `i64::MIN` 溢出；双向流缝合均采用 post-NAT 键隔离、`non_unique_ip` 排除与 `<= 1s` 模糊降级；`CausalEdgeStore` 维护持长句柄轮转带校验 WAL 与 O(1) 入边索引。
5. **误报抑制底线、环路安全提权与北向 `xdr-spool` 分层保底**：
   - `lsm_blocked`/`rasp.blocked`/`enforcing`/`compatible` 阻断、`Critical`、`5001`、非 Rollup `5020`、`xdr.watchdog.*`、逃逸与时序告警硬直通永不自动抑制；跨级透传的 `xdr.rollup = "true"` `5020` 直接归入 `sheddable_rollups` 不占受保护盘；
   - 北向溢出 `xdr-spool` 时拆分纯 `Critical` 批进入 15% 高危预留，OTLP/HTTP 对 Protobuf 与 JSON 响应均执行 fail-closed `rejected_log_records == 0` 校验并缓存 `otlp-grpc` 长连接。
6. **取件上传取消安全与 `xdr-ctl` 离线卫生**：
   - `artifact_http.rs` 使用 256-bit CSPRNG 令牌的 `SHA-256` 查表、读体前原子 `Issued -> Consuming`、拒绝任意 `Transfer-Encoding`、UUID 临时文件与 `StagingFileGuard::drop` 取消安全自动释放配额并清理残片；
   - `xdr-ctl` 生成私钥强制 `0600` + `create_new` + 防 DSE 消除清零，`policy-sign` 拒绝不可匹配的 `--scope-group`，`root-recover --cosign` 对既有 `DsseDoc` 原样字节追加签名。
7. **多级隔离网域 Master 级联看门狗与同域反查机制（`A -> B -> C -> D`）**：
   - **密码学层级注册、防环路与防路由劫持**：仅经独立 Master-Peer CA 或钉扎 `allowed_sub_masters`（若钉扎指纹与作用域则同步强制核验）认证的对端获准注册 `PROBE_LAYER_MASTER = 5`，且验证与绑定原子执行绝不留存部分状态；逐跳传播并校验 `hop_path`（`<= 16`）；`SubtreeRouteTable` 拒绝抢占直连探针/子 Master 或 `Connected`/`Broken`/`Reconciling` 分支路由（产出 `route_conflict`）；回执冒泡仅回传父级下发指令并自动弹出永久拒绝项防队头阻塞。
   - **零事件定时双通路保活与逐跳就地消纳**：全层级统一支持 `XDR_KEEPALIVE_INTERVAL_SECS`（默认 `1800s`，`±10%` 抖动），直属下级数据面保活就地消费更新 `last_data_seen_ms` 且绝不透传上游或落盘 `xdr-spool`。
   - **分层感知、防 SSRF 的同域 `ActiveBackChecker`**：仅带外 Admin `LifecycleRegistry`（`Decommissioned`/有效 `Maintenance`）可免报；不可信 `Health.stopping` 宽限期后强制反查（存活报 `HostAliveAfterGracefulStop`，不可达报 `link_break` 并持续保留被动流量监测）；主动 TCP 探测严禁使用客户端自报 IP，仅探测按主机去重的不可变 `peer_addr` 或 `POST /v1/admin/fleet/verified-ip` 核验 IP，硬排除回环/链路本地/`0.0.0.0/8`/IMDS（含 `168.63.129.16`）/网桥/自身接口 IP；`APPLICATION` 层严格区分应用端口与宿主机管理口（`22`/`3389`）防正常应用崩溃误报篡改；群体失联启用分层抽样（`<= 32`）汇总 `mass_disconnect`。
   - **立即直通上报、滞回冷却与重连三阶段对账**：`xdr.watchdog.*` 绕过空闲计时器与 `RegionalHoldBuffer` 立即逐跳直通上送并核验来源分支与 `observer_chain_to_root`，精确标注 `broken_edge`，实施 `2` 次连续恢复滞回冷却，重连进入 `Reconciling` 对比快照补发 `probe_vanished_after_reconnect`；子树拓扑或策略版本变更通过 `subtree_dirty_notify`（100ms 合并）即时推送父级，无需等待 30 分钟心跳周期，且 `SubtreeNodeSummary` / `SubtreeRouteEntry` 同步携带四轴策略版本以支撑跨级分环灰度正常收敛。

## 4. 被拒方案表

| 被拒方案 | 拒绝原因 |
| --- | --- |
| 在 `master/` 内嵌 AI/LLM 研判或概率评分模型 | 违背 `master/` **100% 确定性零 AI** 架构红线；大模型调用引入不可控延迟、算力依赖与提示词投毒/幻觉误处置风险，应由确定性中间层完成跨机因果缝合与 `>=90%` 噪声折损后，交由上游分析平台消费高信噪比因果子图。 |
| 将南向控制、南向 OTLP 数据、带外取证上传与运维 Admin API 复用到同一监听端口 | 缺乏独立并发连接信号量、TLS CA 与超时物理隔离：大体积取证上传或 OTLP 数据洪峰会饿死控制心跳与紧急响应指令，且服务端仅 TLS（无客户端证书）的对象存储预签名 `PUT` 与强制 mTLS 探针通道语义冲突。 |
| 在中继 Master 内保存 Ed25519 在线私钥代签或重签下行策略与指令 | 一旦边缘隔离域 Master 失陷即可批量签发恶意策略/指令接管全网端侧；坚持零私钥纯公钥 `TrustState` 预检 + 原样字节 DSSE 转发 + 离线 `xdr-ctl` 签发与前向单调恢复包，彻底守住端到端零信任边界。 |
| 使用非确定性动态超时、盲信端侧自报 IP 或将不可信 `Health.stopping` 直接免报 | 失陷探针可通过周期切换 `Health.stopping` 重置宽限期永久致盲看门狗，或自报内网/IMDS 地址诱发 Master 发动 SSRF；坚持先于 `stopping` 判定 `control_overdue`/`data_overdue`、仅带外 `LifecycleRegistry` 免报、固定上限退避与不可变 `peer_addr`/`verified-ip` 反查。 |
| 强绑定外部 PostgreSQL / Kafka / Redis 作为 Master 必装运行时依赖 | 显著抬高边缘隔离网域（`A -> B -> C -> D`）单机落地门槛并引入跨组件一致性与运维面；坚持单静态纯 Rust 二进制 + `fleet-bindings.json` + 持长句柄带校验 `CausalEdgeStore` WAL + `xdr-spool` 85%/15% 本地保底。 |

## 5. 延期演进表（Ceiling / Trigger / Upgrade）

| 演进方向 | 当前上限（Ceiling） | 触发条件（Trigger） | 演进路径（Upgrade） |
| --- | --- | --- | --- |
| 水平分片集群化（多实例 Sharded Master） | 单 Master 节点服务隔离网域内数万至十万级探针与固定内存预算表 | 单一隔离网域内探针规模或峰值 OTLP 吞吐持续超出单节点内存/CPU 上限，且单机分环/降噪队列持续触及 `80%` 水位 | 按稳定一致性哈希（以 `agent_id` 与五元组/`community_id` 为键）拆分无状态接入层与有状态分片关联器，保持南向协议与 DSSE 零私钥语义不变 |
| 跨数据中心联邦与无共享多活（Cross-DC Federation） | 多级树状级联（`A -> B -> C -> D`，单亲路由与单向聚合） | 跨区域骨干链路要求任意区域 Master 故障时同域探针自动无缝切换至对等备份 Master | 引入同域主备/联邦 `fleet-bindings` 同步与双活路由租约，在 `SubtreeRouteTable` 扩展显式主备任期号（epoch）防止脑裂抢占 |
| 北向 Apache Arrow（OTAP）列式高压缩导出 | 北向导出采用行式 OTLP Protobuf（`otlp-grpc` / `otlp-http`）与本地 OCSF `jsonl` | 区域汇聚后北向持续上行吞吐达 `100k+ EPS`，需要大幅压缩跨机房带宽并零反序列化写入列式数据湖 | 在 `master/server/src/northbound.rs` 新增可选 OTAP 列式批导出实现，端侧探针协议保持零改动 |
| 对象存储直连分片代理（S3/GCS Multipart Bridge） | `artifact_http.rs` 单次定长 `PUT` 落盘本机受配额约束的 `staging` 目录 | 需在边缘 Master 将 `> 4 GiB` 物理内存镜像或批量 PCAP 无落盘直转上游云对象存储 | 在 `artifact_http.rs` 扩展受控后端对象存储流式 Multipart 转发适配，保留 256-bit 一次性令牌与 `Content-Encoding: gzip` 解压原文 `SHA-256` 校验语义 |
