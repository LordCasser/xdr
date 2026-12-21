## Purpose

定义 XDR Tier 3 纯确定性中间控制与汇聚层（`master/server` `xdr-master` 与 `master/ctl` `xdr-ctl`）的四通道物理隔离与 mTLS 身份绑定、大规模探针健康监控与前向单调分环熔断、零私钥完整加密预检 DSSE 中继、配额隔离的时钟校准局部跨主机/跨面双向因果缝合、有界因果图约束时序检测、确定性误报消减、基于因果提权与北向分层保底的上行海量日志过滤，以及多级隔离网域 Master 级联看门狗与同域反查契约。

## Requirements

### Requirement: 四通道物理隔离、mTLS 证书身份绑定与 OTLP 原子背压防炸弹

`xdr-master` SHALL 将四类信任与流量边界物理隔离至独立监听端口、独立连接信号量与并发池（强制 10s TLS 握手超时与 10s HTTP 头读超时）：
1. **南向控制通路**（gRPC `xdr.agent.v1.AgentService` 64 KiB/128 KiB HTTP/2 窗口 + HTTPS-JSON `/v1/xdr/{enroll,poll,receipts}`）与**南向数据通路**（OTLP gRPC `LogsService/Export` + HTTP `POST /v1/logs`）：启用 mTLS 时 MUST 提取客户端证书 SHA-256 指纹并在 `Register`/`enroll` 时与 `agent_id` 绑定且原子持久化（`fleet-bindings.json` 防重启抢注），拒绝叶探针不可信 `labels["agent_id"]`/`labels["master_node_id"]` 及任何跨探针伪冒 `agent_id` 的请求（返回 `PermissionDenied` / `403`）；非回环控制/数据监听缺少 TLS 与客户端 CA 时启动 MUST fail-closed 退出；
2. **南向数据通路防炸弹与两阶段原子背压**：MUST 强制线级及流式解压后正文上限 `<= 4 MiB`、`AnyValue` 与 JSON 嵌套 `<= 16`（fail-closed 返回 `400`）与每探针令牌桶限流（含 Critical/保活专用桶）；全部鉴权、深度、限流与容量校验 MUST 先行只读完成后再提交状态变更；队列超 `80%` 水位时保留最后 `20%` 专供**全批均为 Critical/看门狗**的批次，对溢出或超限普通批次执行**整批原子拒收**（`rejected_log_records == batch_len`，入队 0 条，杜绝重试重复风暴）且绝不阻塞控制通路；
3. **独立带外取件监听端**（`PUT /v1/xdr/artifacts/upload/{token}`）：独立端口运行**无客户端证书服务端 TLS**（兼容探针 `with_no_client_auth`），令牌采用 256-bit CSPRNG 并仅按 `SHA-256(token)` 查表，在读体前原子置位单次消费防并发竞争，强制精确 `Content-Length`、拒绝任何 `Transfer-Encoding`、`0700`/`0600` UUID 临时流盘（异常断开 RAII 释放配额并清理临时文件）与全局磁盘配额；
4. **独立运维管理 API**：默认仅绑定 `127.0.0.1`，强制固定长度 SHA-256 常时间校验 `>= 256-bit` Bearer Token 或与探针 CA 及 Master-Peer CA 均物理隔离的独立 Admin CA（生产模式缺少认证启动 fail-closed 退出），提供预签名 DSSE 提交、生命周期登记、核验 IP 绑定（`POST /v1/admin/fleet/verified-ip`）与只读查询接口。

#### Scenario: 数据通路过载与 gzip 炸弹、跨证书伪冒及无客户端证书预签名上传全部按边界隔离处置

- **WHEN** 依次执行（a）探针 A 持证书 A 伪冒探针 B 的 `agent_id` 上报心跳与 OTLP、（b）向数据通路发送超 `4 MiB` 的 gzip 压缩炸弹与深度 17 的 OTLP/JSON 并在打满 `80%` 常规队列后发送纯 `Critical` 批次与控制面心跳、（c）并发两次对同一预签名取件令牌发起无客户端证书 `PUT` 上传
- **THEN** 伪冒请求全部返回 `403`/`PermissionDenied`；gzip 炸弹以 `413` 恒定内存拒收、超深 JSON 以 `400` 拒收，常规溢出批次整批原子拒收而纯 `Critical` 批次与控制面心跳畅通无阻；并发取件仅 1 次成功且无残留临时文件或配额泄漏

### Requirement: 集群探针健康状态机、规范化共享 IP 识别与防投毒时钟校准

`xdr-master` SHALL 维护覆盖 `HOST`/`APPLICATION`/`NETWORK`/`CLOUD`/`MASTER` 全层级探针的集群注册簿与健康状态机（`Healthy`、`Degraded`、`Stale`、`Offline`）：预置回环/链路本地/未指定（含 `0.0.0.0/8`）/IMDS（含 `168.63.129.16`）/网桥地址并将出现在 `>= 2` 台不同主机（按证书指纹或主机名去重，使同机共置多面探针不误判为共享 NAT）上的 IP 标记为 `non_unique_ip`（规范化 `::ffff:a.b.c.d` -> IPv4、单探针限报 `<= 32` 个 IP、离线探针 IP 超期清理）。时钟校准 MUST 满足：缺失 `reportedUnixMs`（如 `RaspRuntime`）时保持 `clock_offset_ns=0` 不误报；对上报实时心跳的探针维护 9 采样中位数 + `±15 min` 硬钳位（超限标 `clockSkewExcessive`），同时对实时事件执行未来时间钳位、实时回拨异常识别与逐事件衰减 `timestampAnomaly`（绝不采信叶探针自报的 `xdr.cascade.calibrated_unix_ns` 或 `xdr.probe_layer`），在偏置异常时对精确 `community_id` 开放带标记扩展窗口防静默致盲。此外，`ProbeRecord`（`GET /v1/admin/fleet`）与多级级联 `SubtreeNodeSummary` / `SubtreeRouteEntry`（`GET /v1/admin/routes`）MUST 增量暴露向后兼容的探针确认隔离姿态字段 `isolated`、`workload_isolated`、`host_isolated` 与 `isolation_reported`：经统一按层规范化逻辑严格按已认证 `probe_layer` 门控（仅 `APPLICATION` 允许驱动 `workload_isolated`，仅 `HOST` 允许驱动 `host_isolated`，`MASTER`/`NETWORK`/`CLOUD`/`UNSPECIFIED` 均严格 fail-closed 恒为 `false`，且 `isolated == (workload_isolated || host_isolated)`，同时 `!isolation_reported` 恒规整为全 `false`；同一探针若重注切换 `probe_layer` 须清零既有隔离态与指令水位）；仅当收到探针 `Health` 显式携带的合法 JSON 布尔 `workloadIsolated`/`hostIsolated`（不匹配层级或非布尔字段绝不置位 `isolation_reported`，已确认态跃迁时联动推进单调隔离水位）或经认证验收且状态为 `Succeeded` 的非重复 OpenC2 隔离终态回执（覆盖 `(Contain|Allow, Device)` 与 `(Contain|Allow|Set, XdrWorkload)`，重复终态回执幂等不覆写、`Failed`/`Unsupported` 绝不置位，通过持久化严格单调派发序 `last_dispatch_order` 与有界每探针隔离水位 `last_isolation_cmd_order` 抵御同毫秒突发、NTP 时钟回拨与控制面重启后的迟到旧回执回滚，且在释放 `rollout` 锁后按严格 `fleet -> cascade` 锁序同步更新直连探针或归属下游路由并立即触发多级子树脏通知与 3+ 级无损透传）时更新对应布尔位并置 `isolation_reported = true`，绝不将未执行的下发指令误报为已隔离；控制面重启后新注册探针在收到首条权威心跳或成功回执前保持 `isolation_reported = false` 以便上层系统区分“待对账”与“已确认未隔离”。

#### Scenario: 90 秒正常漂移准确校准、缺失 `reportedUnixMs` 不误报且恶意偏置/伪造属性被拦截

- **WHEN** 主机 B 时钟偏快 90 秒上报心跳、RASP 探针上报不含 `reportedUnixMs` 的健康快照、失陷叶探针伪造 `xdr.cascade.calibrated_unix_ns = i64::MIN` 或伪冒 `xdr.probe_layer = "network"`
- **THEN** 主机 B 准确收敛 `clock_offset_ns ≈ -90s`；RASP 探针保持 `Healthy` 且偏移为 `0`；叶探针伪造属性被忽略/覆盖且 `abs_diff` 计算零 Panic，仍按已认证注册层级进入关联管线

#### Scenario: `GET /v1/admin/fleet` 与多级 `GET /v1/admin/routes` 准确透出探针确认隔离态并拦截跨层伪报、失败与迟到乱序回执

- **WHEN** 依次执行（a）应用探针与主机探针新注册后、在首条心跳前查询 `GET /v1/admin/fleet`；（b）分别下发工作负载隔离指令返回 `Failed` 回执、同毫秒连续派发隔离与解封指令并先送达解封 `Succeeded` 回执（含控制面重启重载与 `Health` 跃迁后再补达迟到旧隔离 `Succeeded` 回执），主机探针上报 `hostIsolated: true` 且网络/子 Master/云探针在 `Health` 或 `SubtreeNodeSummary` 中伪报隔离布尔位；（c）在三层 `Leaf -> Sub-Master B -> Parent Master C` 拓扑中经 `B` 冒泡成功隔离回执与子树摘要并查询 `C` 的 `GET /v1/admin/routes`
- **THEN** 注册后首拍前 `isolation_reported` 为 `false` 且 `isolated` 为 `false`；`Failed` 回执与跨层伪报（含恶意 `SubtreeNodeSummary`）均被严格忽略且不置位 `isolation_reported`；同毫秒、跨重启与 `Health` 跃迁后的迟到旧回执均无法回滚更新隔离态；合法 `Succeeded` 回执与 `Health` 心跳即时反映在 `GET /v1/admin/fleet` 及 `C` 的 `GET /v1/admin/routes` 中，且跨 3 级无损传递

### Requirement: 零私钥完整加密预检、前向单调恢复包与基线差值健康自动熔断

`xdr-master` 与 `xdr-ctl` SHALL 直接复用 Tier 1 编译器（`xdr-lsm-policy` [同步校验标准 `xdr-agent` 路径]、`xdr-appsec-engine`、`xdr-netsec-engine`）及 Tier 1 唯一规范 UUID 与 `PolicyScope` 校验原语，在签发与调度入队前执行防自锁、语法、作用域与指令标识预检（含内联 OpenC2 策略载荷）。零私钥模式下 `xdr-master` MUST 载入只含公钥的 `TrustState`（拒收任何含 `privkey_hex`/`secret_hex`/`seed_hex` 等私钥字段的配置），在入队与子 Master 中继前对每个提交的 `DsseDoc` 执行完整 `ed25519-dalek` `verify_strict`、纪元、作用域（接受 `"fleet"`、`"service:<service_name>"` [`app_policy` 专用]、`"group:<group_name>"` 与单机 `"<agent_id>"` / `"agent:<agent_id>"`，拒绝作用域与 `policy_kind` 或显式 `ring_targets`/`target_group` 冲突的提交）、内外层 `policy_version` 一致性、`OpenC2` 规范小写非零 UUID `command_id` 校验与 `validate_safety()` 校验并逐字节原样中继；对任何 `command_id` 不满足规范小写非零 UUID（如 `"cmd-<agent>-<nanos>"`、大写 UUID 或全零 UUID）的 OpenC2 指令，管理接口 `POST /v1/admin/commands` 与子 Master 中继入口（含转发落盘前内外一致性纵深校验与拒收诊断日志）MUST 在写入 `rollouts.json` 或派发前直接拒收（管理接口返回 HTTP `400`）；对升级前历史 `rollouts.json` 中滞留的非规范 UUID 工作负载隔离指令，`xdr-master` 启动保持平滑兼容但 MUST 停止向重连探针重推该不可执行旧信封、输出明确运维告警并避免将其误报为有效 `workload_isolated = true`。分环灰度调度 MUST 满足：
1. 仅接受满足 `rollback_version > target_version` 且作用域与目标包一致或为 `"fleet"` 的预签发前向单调恢复包（提交 `rollback_version <= target_version` 或跨服务/跨组作用域冲突立即拒绝），且按 `policy_kind` 对应 `ProbeLayer` 及目标作用域筛选目标环成员；
2. 健康熔断按相对下发前基线**新增**降级/篡改/失联的本环已认证探针计数，同时满足 `degraded_count >= min_degraded_count`（`>= 1`）与 `degraded_ratio >= max_degraded_ratio`（`0 < ratio <= 1`）才触发 `Halted`；触发后 MUST 原子落盘 `Halted` 状态（重启绝不自动恢复向下一环扩散），并实时经 gRPC 长连接与轮询队列向受影响环推送前向高版本恢复包。

#### Scenario: 预检拒收自锁策略与旧版回滚包，金丝雀新增异常触发持久化熔断并实时下发前向恢复包

- **WHEN** 先提交自锁 LSM 策略与 `rollback_version=9 <= target_version=10` 灰度请求，再提交经 `xdr-ctl` 离线签名的合法 `v10` 目标包与 `v11` 安全恢复包进入 Ring 0，随后达到双门限的金丝雀探针新增降级并重启 `xdr-master`
- **THEN** 自锁策略与旧版回滚包在提交期直接被拒；金丝雀新增异常后调度器原子落盘 `Halted`（重启后仍保持 `Halted` 不向 Ring 1 扩散）并实时向在线 Ring 0 探针推送 `v11` 前向恢复包

#### Scenario: 预检拒绝作用域与策略类型或恢复包冲突的灰度提交

- **WHEN** 运维端提交 `lsm_policy` 携带 `service:crm/espocrm` 作用域包，或提交 `service:crm/espocrm` 目标包搭配 `service:other` 恢复包
- **THEN** `xdr-master` 在提交预检阶段直接拒绝，不创建灰度记录也不覆盖既有持久化作用域包

#### Scenario: 预检在落盘前拒绝非规范 UUID `command_id` 的 OpenC2 指令

- **WHEN** 运维端向 `xdr-master` 的 `POST /v1/admin/commands` 提交已签名的 OpenC2 DSSE 指令，但其 `command_id` 为 `"cmd-agent-1700000000"`、大写 UUID 或全零 Nil UUID
- **THEN** `xdr-master` 在预检阶段直接返回 HTTP `400 Bad Request`，不将该指令写入 `rollouts.json`，亦不向目标探针或子 Master 派发

### Requirement: 配额隔离的双向跨主机/跨面精确因果缝合与有界因果时序检测

`xdr-master` SHALL 在具备**全局上限 + 每 `agent_id` 配额 + 重度生产者优先淘汰**的滑动索引中执行确定性关联（覆盖 `ProcessLineageIndex`、`OutboundFlowIndex`、`InboundAnchorIndex`、`NdrFlowIndex`、`TraceIndex`、`CausalEdgeStore`、`passive_ip_witnesses`、`spray` 与 `TemporalEngine`，防止单台洪泛探针驱逐受害主机上下文或致 OOM）：
1. **双向对称流缝合与预 NAT 隔离**：同时维护多候选环 `OutboundFlowIndex`（每键最多 8 条且限制单探针占槽）与 `InboundAnchorIndex`（支持 2 小时迟到 `Spool` 反向补缝）；存在 `xdr.nat_community_id` 时跨机键仅使用线侧后 NAT 键，绝不拿共享 `non_unique_ip` 预 NAT 键误拼；校准窗 `|Δt_cal| <= 15s`（`abs_diff` 无溢出）内方向与主机一致且唯一最优匹配时生成一等 `process:<agent_A>:<guid_A> --[remote_login | remote_connect]--> process:<agent_B>:<guid_B>`（挂载同 `community_id` 的 `ndr-sensor` 证据），双向在多候选 `<= 1s` 模糊冲突时均显式降级为 `LateralInferred`；
2. **去重横向喷洒与轮转带校验 WAL**：60 分钟内同一规范源触及 `>= 3` 台不同已认证受害主机合成 `xdr.master.lateral_spray`（排除 `non_unique_ip` 并按里程碑节流防提权风暴）；因果边以 SHA-256 幂等写入持长句柄的轮转有界带校验 WAL 并维护 O(1) 入边索引；
3. **有界因果图约束时序引擎**：支持 `SameProcess`、`DescendantOf(<=16)`、`SameLoginSession`、`ViaRemoteEdge` 与 `ViaTraceId`，按每 `agent_id` 预算与实体桶上限防 $O(N^2)$ 状态爆炸。

#### Scenario: 单机洪泛不驱逐受害者上下文、迟到 30 分钟出站流反向补缝并精准触发跨机因果时序

- **WHEN** 噪声探针 X 灌入大量含唯一 `process_guid` 与随机目标路径的 `Low` 事件期间，受害主机 B 先上报 `3002`/`1007` 而跳板主机 A 因断网于 30 分钟后才补传带 `xdr.nat_community_id` 的 `4001`（含 90 秒时钟漂移），且主机 B 另有无关运维进程巧合执行相同子步骤
- **THEN** 主机 B 的入站锚点、血缘与时序状态未被探针 X 驱逐，主机 A 补传后双向反向缝合生成精确 `RemoteLogin` 进程因果边并触发 `ViaRemoteEdge + DescendantOf` 时序告警，对无关运维进程零误报

### Requirement: 确定性误报消减、环路安全因果提权与北向分层保底导出

`xdr-master` SHALL 在向北向 OTLP / JSONL 导出前执行两级确定性降噪过滤与分层保底（零 AI 依赖）：
1. **安全底线与多窗稳定低优抑制**：`Critical`、资产快照（`5001` 与非 Rollup `5020`）、`lsm_blocked`/`rasp.blocked`/`enforcing`/`compatible` 阻断、协议逃逸、`policyIntegrityTampered`、`lateral_spray`、`xdr.watchdog.*` 与时序告警 MUST 永久直通不可被自动抑制；`FleetPrevalence` 仅对 `Low` 与显式声明的 `observe_only` 规则生效，且须跨多时间窗稳定出现于 `>= max(min_hosts, ratio * group_size)` 台独立已认证主机（桶数量有硬上限）；
2. **配额隔离 `RegionalHoldBuffer` 与环路安全提权**：常规 `Low` 遥测按每探针精确活计数配额扣留于局部缓冲池并周期输出带 `xdr.origin_agent_id` 与 `xdr.rollup = "true"` 的紧凑 Rollup；告警触发时沿祖先链、`community_id`、`trace_id`、`session_uid` 回捞提权完整因果子图（强制 `visited` 防环、最大 16 跳、单次上限 256 条并在事件属性记录 `xdr.promoted_truncated_count`）；
3. **北向分层保底防 OOM**：北向出口将受保护层（`OCSF 2005` Incident、`Critical`、提权子图、`5001`、`xdr.watchdog.*`）与可丢弃层（含跨级透传的 `xdr.rollup = "true"` `5020`）分离；上游不可达时优先丢弃 Rollup 并将受保护层按纯 `Critical` 拆批溢出至本地有界 `xdr-spool`（严格按 Protobuf/JSON 响应 `rejected_log_records == 0` fail-closed 销账），且缓存 `otlp-grpc` 长连接通道，绝不阻塞南向控制与关联；
4. **南向工作负载资源属性受控北向保真（`direct`/`master` 同构）**：接入直连叶探针与自发记录的南向 OTLP 时，`xdr-master` MUST 在单 `ResourceLogs` 原始属性 `<= 256` 项与单请求记录 `<= 10,000` 条硬约束下，复用 Tier 1 `crates/xdr-proto` 共享纯 Rust 清洗与规范化原语，将经先截断（`<= 64`B 且拒 ASCII/Unicode 空白、控制字符、零宽与 BiDi 字符）后大小写不敏感剔除全部 `RESERVED_RESOURCE_ATTRS` / `RESERVED_CANONICAL_ATTRS` / `xdr.*` / `ocsf.*` / `telemetry.sdk.*` / `rasp.*` / 下游过滤器、关联器、请求/证据与控制面运维 60 项敏感键（含 `lsm_blocked`、`policy_integrity_tampered`、`app.protocol`、`direction`、`status_id`、`http.request.method`、`url.path`、`client.address`、`keepalive_interval_secs`、`backcheck_port`、`app_port`、`group`、`agent_id`、`master_node_id`、`zone_scope` 等）、执行 K8s 短别名规范化与跨源合并（新鲜 `Resource` 胜过注册回退 `ProbeRecord.labels`）并按三档优先级（Tier 0 `k8s.namespace.name`/`k8s.pod.name`/`k8s.pod.uid`/`workload_name` 及 `k8s.*`/`workload.*` 优先于 Tier 1 与 Tier 2）截断至每记录最多 `16` 项 / `<= 2,048`B 的工作负载标签提升至 `AgentEvent.attributes`（绝不覆盖 `LogRecord.attributes` 既有同名键），同时权威覆写 `xdr.origin_service_name`（直连叶探针先清除自报值再源自 `Resource.attributes["service.name"]` 或 `ProbeRecord.app_name` 且非 Master 拒绝 `"xdr-master"`）；全批提升计费（每项叠加 `128`B 双 Map 开销且含 `xdr.origin_service_name`）超 `2 MiB` 或单事件编码后超 `3 MiB` 时 MUST 原子返回 `413` / `ResourceExhausted` 并递增 `otlp_batches_rejected_oversized`。多级子 Master 中继子树记录时 MUST 完整透传并清洗下级工作负载标签、`xdr.origin_hostname` 与 `xdr.origin_service_name`（剥离控制字符、拒绝非小写 `xdr.*`/`ocsf.*` 伪冒与大小写冲突、计入 `2 MiB` 批预算）而不以中间 Master 自身 `Resource` 覆盖；静态/预注册 OTLP 自动绑定 MUST 仅将过滤后的合法工作负载标签写入 `FleetRegistry`。

#### Scenario: 滤除 90%+ 背景噪声、免疫循环血缘并在上游中断恢复后零丢失补传高危子图

- **WHEN** 6 台集群探针持续产生 1,000 条常规 `Low` 遥测与 1 条真实多跳攻击链（含循环父进程脏数据测试与 `5001` 快照），且期间上游 OTLP 短暂不可达或返回 JSON `rejectedLogRecords > 0`
- **THEN** 常规噪声被压降 85% 以上仅吐 Rollup 摘要，`5001` 快照与真实攻击链的完整因果子图（纯 `Critical` 批进入 15% 预留）受 `xdr-spool` 保护在上游恢复后完整送达，循环父进程指针在有界步数内安全终止不死循环

#### Scenario: 多级 Master 北向转发完整保留叶探针 K8s 工作负载属性与源服务名且阻断伪冒与放大攻击

- **WHEN** 依次演练：（a）`xdr-gateway-guard` / `xdr-appsec-ffi` 经 `Leaf A -> Sub-Master B -> Parent Master C` 上报携带 `service.name="orders-gw"`、`k8s.namespace.name="prod"`、`k8s.pod.name="orders-pod-1"`、`k8s.pod.uid="uid-1"`、`workload_name="orders"` 与 16 个 `cloud.*`/`container.*` 标签的南向 OTLP；（b）失陷叶探针尝试借 `Resource.attributes` 或 `LogRecord.attributes` 注入 `lsm_blocked="true"`、`rasp.blocked="true"`、`app.protocol="http"`、`XDR.watchdog.alert_type="fake"`、65B 空格填充 `"lsm_blocked...X"`、`keepalive_interval_secs="3600"` 或伪冒 `xdr.origin_service_name="xdr-master"`；（c）攻击者发送 1B 键值放大批次或单事件超 `3 MiB` 毒丸
- **THEN** 北向导出的 OTLP `LogRecord.attributes` 与 OCSF JSONL 完整保留全部 4 项 Tier-0 K8s/workload 键与 `xdr.origin_service_name="orders-gw"`（未被 `Sub-Master B` 覆盖，不覆盖记录内既有同名键）；全部伪冒/运维/过滤器敏感键均被彻底剔除且不绕过 `RegionalHoldBuffer` 或劫持看门狗参数；放大与毒丸批次均原子返回 `413`/`ResourceExhausted` 并递增 `otlp_batches_rejected_oversized`

### Requirement: 离线零信任签名与原始字节联署工具（`xdr-ctl`）

`xdr-ctl` SHALL 提供离线 `keygen`（强制 `0600` 权限与 `create_new` 拒绝静默覆盖、防编译器消除的内存私钥清零）、`root-init`、`policy-verify`（覆盖 `lsm_policy` 含标准 `xdr-agent` 路径保护、`app_policy` 含 `blocked_client_cidrs` 语法、禁止全网 `0.0.0.0/0`/`::/0` 与上限校验、`network_policy`）、`policy-sign`（默认 `"fleet"`，支持互斥的 `--scope-agent <id>`、`--scope-service <service_name>` [仅 `app` 策略] 与 `--scope-group <group_name>`，全部经 Tier 1 `parse_policy_scope` 严格校验）、`command-sign`（当输入未显式指定 `command_id` 时 MUST 默认生成标准小写 UUID v4 而不得附加自定义前缀；当显式指定 `command_id` 时 MUST 经 Tier 1 校验拒绝一切非规范小写非零 UUID，并同步校验 `0 < ttl <= 24h`、非空 `target_agent_id`、嵌入式 `bundle_dsse` 作用域一致性与 `validate_safety()`）、`trust-rotate` 与多持有人分步原始字节联署 `root-recover --cosign`（均经 `parse_scope_target_name` 校验 `--scope-agent`，向既有 `DsseDoc` 原样载荷追加签名，不重序列化 JSON 且拒绝重复签名人），所产信封 MUST 直接通过 `xdr_proto::TrustState` 验签与端侧持久化回执簿预留。

#### Scenario: 两名持有人分步离线 `xdr-ctl root-recover --cosign` 拯救被顶死至 `u64::MAX` 的信任状态

- **WHEN** 持有人 1 离线生成 `root_recover` DSSE 信封，持有人 2 通过 `--cosign` 在原样载荷字节上追加第 2 把不同离线根签名后交由处于 `key_epoch = u64::MAX` 的端侧 `TrustState` 验签
- **THEN** 原始字节零改动通过 2-of-3 门限验签，旧在线密钥被彻底吊销且 `key_epoch` 重置为 `1`

#### Scenario: `xdr-ctl command-sign` 缺省签发规范小写 UUID v4 并前置拒绝非 UUID `command_id`

- **WHEN** 调用 `xdr-ctl command-sign` 传入省略 `command_id` 的合法指令 JSON，再传入显式 `"command_id": "cmd-manual-1"` 或全零 UUID 的指令 JSON
- **THEN** 省略 `command_id` 时自动签发满足规范小写非零 UUID 的信封（可直接通过 `xdr-master` 预检与端侧 `Receipts::reserve`）；显式传入非法 `command_id` 时在签名前直接报错拒绝

#### Scenario: `xdr-ctl policy-sign` 支持互斥 `--scope-service` / `--scope-group` / `--scope-agent` 并拒绝非法组合

- **WHEN** 分别调用 `xdr-ctl policy-sign` 签发 `--kind app --scope-service crm/espocrm`、`--kind lsm --scope-group dmz-web`、同时传入 `--scope-group` 与 `--scope-agent`，以及 `--kind network --scope-service crm/espocrm`
- **THEN** 合法服务与分组作用域签发成功并可通过端侧 `TrustState::verify_policy_bundle_with_context` 验签；互斥参数组合与非 `app` 策略的 `--scope-service` 在签名前直接报错拒绝

### Requirement: 多级隔离网域 Master 级联拓扑与零事件定时双通路看门狗（`A -> B -> C -> D`）

系统 SHALL 支持跨隔离网域的多级 Master 树状级联部署（例如 `叶探针 A -> 网域 Master B -> 区域 Master C -> 根 Master D`，防火墙仅需放通相邻层级 Master 间端口）：
1. **密码学 Master 角色门控、防环路与防劫持子树路由**：父 Master MUST 仅对经专用 Master-Peer CA 或运维钉扎 `allowed_sub_masters`（若钉扎指纹与作用域则即便经 Master-Peer CA 也强制核对）认证的对端授予 `ProbeLayer::PROBE_LAYER_MASTER`（`= 5`）权限，拒绝任何普通叶探针证书声明 `PROBE_LAYER_MASTER`、中继他机 `agent_id` 或发送 `xdr.watchdog.*`，且绝不在注册失败时留存部分覆盖的 `cert_fp` 状态；所有级联事件与指令逐跳传播并核验 `hop_path`（上限 16，发现多跳环路立即拒绝）；`SubtreeRouteTable` 强制后代上限、拒绝夺取任何直连探针/子 Master 或 `Connected`/`Broken`/`Reconciling` 分支名下节点（报 `xdr.watchdog.route_conflict`），支持携带环/目标筛选的 `D -> C -> B -> A` 策略/指令路由（中间 Master 转发前强制重做策略预检）与中间 Master 持久化存储转发的 `A -> B -> C -> D` 回执冒泡（仅向父级冒泡父级下发指令的回执，遇到永久拒绝错误弹出记录防队头阻塞）；
2. **逐跳消费零事件定时双通路保活与跨级时钟传递**：叶探针与各级 Master 均 MUST 支持可配置保活周期 `keepalive_interval_secs`（`XDR_KEEPALIVE_INTERVAL_SECS`，默认 `1800` 秒 = 30 分钟，含 `±10%` 抖动）；上级独立追踪 `last_control_seen_at` 与 `last_data_seen_at` 并按 `min(reported, max_allowed_keepalive_secs)` 防止失陷节点声明超大周期关闭看门狗；数据面保活记录标记 `xdr.keepalive = "true"` 与 `xdr.event_kind = "keepalive"`，由直接上级本地消费并限流，**绝不逐条透传至更上级或占用 `xdr-spool` 受保护区**，由每级 Master 自身按周期上送单条含子树计数的保活；跨级透传事件保留原 `time_unix_nano` 并仅由已认证子 Master 逐跳单次叠加 `xdr.cascade.calibrated_unix_ns`。

#### Scenario: 四层 `A -> B -> C -> D` 拓扑零事件双通路保活、跨级指令回执且拒绝叶探针伪冒与跨区劫持

- **WHEN** 搭建 `A (Probe) -> B -> C -> D` 四层隔离级联拓扑在零安全事件下等待保活周期、从 `D` 下发定向 DSSE 指令给 `A`，同时模拟普通叶证书伪冒 `PROBE_LAYER_MASTER`、兄弟子 Master 试图覆写 `B` 身份与区 1 子 Master 尝试劫持区 2 活跃/重连节点路由
- **THEN** 各级均完成逐跳消费的双通路保活且 `D -> C -> B -> A` 指令与 `A -> B -> C -> D` 持久化回执端到端成功；叶证书与兄弟子 Master 伪冒均被拒绝且不破坏原绑定，跨区路由抢占被拒绝并产出 `xdr.watchdog.route_conflict`

### Requirement: 直接上级同域主动反查（`ActiveBackChecker`）、分级处置与精确断链层级定位

当直接上级 Master `P` 监测到直属下级 `X` 超出 `effective_keepalive * grace_multiplier` 未上送保活时，`P` MUST 在本域先执行反 SSRF、按层区分的确定性反查与本地处置，再视结果决定是否上报：
1. **带外 `LifecycleRegistry` 与自报 `stopping` 防逃逸**：仅当带外运维/CMDB `LifecycleRegistry` 将 `X` 登记为 `Decommissioned` 或未过期的 `Maintenance` 时才归档为 `NormalDecommission` 抑制告警；自报结构化 `Health.stopping` 绝不可直接抑制告警，仅给予短暂宽限期（`shutdown=false` `30s`、`shutdown=true` `60s`）后强制执行 `ActiveBackChecker`——若宿主机或被动流量仍在线则立即报 `Critical` **`HostAliveAfterGracefulStop`**，若不可达则报 `xdr.watchdog.link_break` 并持续保留被动流量监测，防止攻击者借短暂防火墙静默永久关闭看门狗；
2. **反 SSRF 分层同域存活反查**：主动 TCP 探测 MUST 严禁探测不可信自报 `RegisterRequest.ip_addrs`，仅允许探测不可变认证连接 `peer_addr`（按主机去重防同机多探针误判共享 NAT）或运维核验 IP（`POST /v1/admin/fleet/verified-ip`），且受 `backcheck_allowed_cidrs`、全量回环/链路本地/多播/`0.0.0.0/8`/IMDS（含 `::ffff:`/`100.100.100.200`/`168.63.129.16`/`fd00:ec2::254`）及 Master 自身接口 IP 黑名单与并发/冷却约束（`grace_multiplier <= 10.0`）；对 `HOST`/`MASTER`/`NETWORK` 管理口，`Connected`/`RST` 或同域 `ndr-sensor`/兄弟节点被动流量见证均判定为高危 `HostAliveProbeSilent`；对 `APPLICATION`（RASP）仅明确配置的应用端口 `Connected` 或应用被动流量见证才报 `Critical` `AppAliveRaspTampered`，宿主机管理口（`22`/`3389`）连通或 `RST` 仅归为 `AppProcessDownHostAlive`；遭遇大面积同批失联切换有界分层抽样（`<= 32`）并聚合为单条 `xdr.watchdog.mass_disconnect`；
3. **立即直通上报、滞回冷却、灰度 Quorum 保护与重连对账**：所有 `xdr.watchdog.*` 告警 MUST 绕过 `RegionalHoldBuffer` 与 30 分钟保活周期立即以 `Critical` 逐跳直通上送（逐跳核验来源分支归属并追加 `observer_chain_to_root`，精确携带 `broken_edge`、`break_hop_from_root`、`subtree_max_depth`、`backcheck_evidence`、`local_disposition`、`affected_subtree_probes`），内置断链/恢复滞回冷却；子 Master `B -> C` 断链时 `C` 将 `SubtreeRouteTable` 下游标为 `BehindBrokenMaster`（灰度评估穿透查阅 `SubtreeRouteTable`，将受影响探针归入不确定集并在超门限时转 `PausedAwaitingQuorum` 防误熔断）并仅向 `D` 上报唯一 `B -> C` 断链，重连后经 `Reconciling` 核对全量快照并识别 `probe_vanished_after_reconnect`。

#### Scenario: 正常下线零误报、伪造 `stopping`/杀探针触发 `HostAliveAfterGracefulStop`/`HostAliveProbeSilent`、`B -> C` 断链精确定位且不误熔断灰度

- **WHEN** 在 `A -> B -> C -> D` 拓扑中分别演练：（a）经 Admin API 登记 `Decommissioned` 后下线；（b）在存活主机上直接发 `SIGTERM`（自报 `stopping`）或强杀探针 `A` 并保持其端口/旁路流量活跃；（c）探针 `A` 尝试自报内部管理 IP 诱导反查 SSRF；（d）Ring 0 灰度期间切断 `B -> C` 通信并在恢复后校验重连对账
- **THEN** 场景（a）零误报；场景（b）由 `B` 强制反查确认宿主机仍存活并立即直通向 `D` 上报 `HostAliveAfterGracefulStop`/`HostAliveProbeSilent`（`broken_edge = "A -> B"`）；场景（c）`ActiveBackChecker` 拒绝自报非法 IP 仅查认证 `peer_addr`；场景（d）`C` 抑制 `A` 的误报、向 `D` 精准上报 `broken_edge = "B -> C"`、灰度进入 `PausedAwaitingQuorum` 而非误回滚，且重连后完整对账子树状态

### Requirement: 管理通路 OpenC2 命令回执只读查询接口（单条与有界批量）

`xdr-master` 管理 API（`admin_http`）SHALL 在既有 Admin 鉴权保护下暴露两个只读 OpenC2 命令回执查询端点，直接读取持久化 `PersistedRolloutStore.dispatched_commands`（含终态 `terminal_receipt` 及 `FETCH_ARTIFACT` 的 `sha256`、`raw_bytes`、`uploaded_bytes`、`deduplicated`），输出与 `POST /v1/admin/commands` 100% 同构的 `DispatchedCommand` JSON：
1. **`GET /v1/admin/commands/{command_id}`**：严格匹配单段非空路径（`/v1/admin/commands/` 或含多余 `/` 返回 `404 Not Found`；`GET /v1/admin/commands/query` 返回 `405 Method Not Allowed` 且携带 `Allow: POST`），MUST 先通过 Tier 1 `xdr_proto::validate_command_id` 校验路径参数为规范小写非零 UUID（非法返回 `400 Bad Request`），未找到或已超出留存上限被淘汰返回 `404 Not Found`，克隆前保守下界检查及释锁后 `16 MiB` 有界流式序列化超限返回 `413 Payload Too Large`，命中返回 `200 OK` 及完整 `DispatchedCommand` JSON；
2. **`POST /v1/admin/commands/query`**：请求体硬上限 `64 KiB`（超限返回 `413 Payload Too Large`），接受 `{ "command_ids": [...] }`，要求数组非空且长度 `<= 256` 且每个元素均为规范小写非零 UUID（违反任一项返回 `400 Bad Request`）；查询前去重，持 `rollout` 锁克隆前按保守字节下界早停并**在释放 `rollout` 锁后经 `16 MiB` 有界写入器序列化响应体**（超限立即返回 `413 Payload Too Large`），成功返回 `200 OK` 与确定性有序对象 `{ "commands": { "<uuid>": <DispatchedCommand>, ... }, "missing_command_ids": ["<uuid>", ...] }`（缺失列表去重有序）。

#### Scenario: 按单条与批量接口查询在途、终态取证与缺失指令并拦截非法请求与路径边界

- **WHEN** 管理端依次提交合法 OpenC2 指令并完成其中一条的 `FETCH_ARTIFACT` 终态回执回报后，分别调用（a）`GET /v1/admin/commands/{completed_id}`、（b）`GET /v1/admin/commands/not-a-uuid`、`GET /v1/admin/commands/{unknown_uuid}`、`GET /v1/admin/commands/query` 与 `GET /v1/admin/commands/{completed_id}/extra`、（c）`POST /v1/admin/commands/query` 批量查询 `[completed_id, completed_id, pending_id, unknown_uuid]`，以及（d）空列表、超 `256` 项或含非法 UUID 的批量查询
- **THEN** 单条查询命中终态指令返回 `200` 及完整 `terminal_receipt.artifact`（`sha256`/`raw_bytes`/`uploaded_bytes`/`deduplicated`），非法 UUID 返回 `400`，未知 UUID 或多余路径段返回 `404`，`GET /v1/admin/commands/query` 返回 `405`；合法批量查询去重返回 `commands`（含在途 `terminal_receipt: null` 与终态条目）及 `missing_command_ids: [unknown_uuid]`；非法批量请求均返回 `400`（超 `64 KiB` 返回 `413`）

### Requirement: 分服务、分组与单探针策略作用域隔离持久化和多级级联选环

`xdr-master` SHALL 对齐 Tier 1 `PolicyScope` 维护有界隔离的持久化策略槽位（`latest_bundles`、`group_bundles` [上限 `1,024`]、`service_bundles` [上限 `1,024`]、`agent_bundles` [上限 `4,096`，统一以规范裸 `agent_id` 为键] 及单调作用域清理墓碑 `cleared_scopes` [上限 `4,096`]，持久化均采用 `#[serde(default)]` 嵌套字符串键映射并兼容 `v0.1.2` `rollouts.json`），同时在 `FleetRegistry` 注册入口校验 `labels["group"]` 与拒绝 `"fleet"`/`:`/`*` 作为 `requested_agent_id`，确保局部策略下发与单探针灰度绝不污染全局默认策略，并在探针重连、容器重建更换 `agent_id` 与多级 Master 级联场景下保持确定性收敛：
1. **严格提交与完成落盘矩阵及单调保护**：提交阶段 MUST 通过 `xdr_proto::parse_scope_target_name` 校验全部显式 `ring_targets` 成员，拒绝无 `ring_targets` 时的 `PolicyScope::Fleet` 搭配 `target_group != "*"`（要求按 `scope = "group:<target_group>"` 端到端加密签名）、拒绝 `Service(svc)` 搭配 `target_group != "*"`、`Group(g)` 搭配冲突 `target_group` 及显式 `ring_targets` 与 `(layer, scope, target_group)` 冲突的组合；`RolloutState::Completed` 时 MUST 按如下矩阵仅在 `new_version >= existing_version` 时写入对应槽位（并在 `new_version > cleared_max_version` 时移除对应 `cleared_scopes` 墓碑）：
   - `latest_bundles[kind]`：**仅当** `scope == "fleet"` 且 `target_group == "*"` 且 `ring_targets.is_empty()`；
   - `service_bundles[svc][kind]`：**仅当** `scope == Service(svc)` 且 `ring_targets.is_empty()`；
   - `group_bundles[g][kind]`：**仅当** `scope == Group(g)` 且 `ring_targets.is_empty()`；
   - `agent_bundles[canonical_id][kind]`：`scope == Agent(id)` 或任意显式 `ring_targets` 子集完成；
   并仅清理内存 `agent_policy_overrides` 中匹配该完成灰度 `(policy_kind, target_bundle)` 且无其他活跃、暂停或未取代熔断回滚灰度占用的条目；重启恢复 `rollouts.json` 时 MUST 仅对未被更高版本持久化策略包或更新 `InProgress`/`PausedAwaitingQuorum`/`Completed` 灰度取代的 `Halted` 回滚记录恢复回滚内存覆写，严禁回退更新版本的在途或已完成策略；
2. **版本单调优先期望策略解析与级联清理接口**：`Register`/`enroll`/`poll` 构造期望策略时 MUST 先读 `fleet` 释放锁再锁 `rollout`（缺失注册记录 fail-closed 返回空），先核验 `layer_matches_policy_kind`，在活跃/未取代熔断回滚 `agent_policy_overrides` 之后，对命中的持久化槽位（`agent_bundles`、`service_bundles`、`group_bundles`、`latest_bundles`）按**最高 `policy_version` 优先、同版本最窄作用域（`agent > service > group > fleet`）决胜**解析；管理 API MUST 提供 `POST /v1/admin/policy-scopes/clear`（体上限 `64 KiB`，禁止清除 `"fleet"` 返回 `400`，目标作用域存在 `InProgress`、`PausedAwaitingQuorum` 或未被更高版本取代的 `Halted` 回滚灰度——含自动分环涉及该单探针的灰度——时返回 `409 Conflict`，成功返回 `200 OK { "cleared", "scope", "removed_count", "cleared_version" }`，记录持久化单调墓碑 `cleared_scopes` 并经携带 `cleared_max_version` 的级联控制信封向直连子 Master 传播清理；已应用高版本策略的存量探针须由更高前向版本策略包接管）；
3. **多级级联 `app_name`/`group` 路由传播与子 Master 断线追平**：`SubtreeNodeSummary` 与 `SubtreeRouteEntry` MUST 增量携带经 fail-closed 校验（`<= 128`B；非法值直接退化为 `""` 或 `"default"`，绝不剥离非法字符拼出另一分组/服务名）的 `app_name` 与 `group`（历史空 `group` 缺省归为 `"default"`，且纳入变更检测）供上级 Master 按 `service:<name>` 与 `group:<name>` 跨级选环；中间子 Master 预检与转发 `MasterRingDispatchPayload` / `PAYLOAD_TYPE_POLICY_BUNDLE` MUST 按 `PolicyScope::{Fleet, Service, Group, Agent}` 在本地单调持久化、清理版本号低于新包的残留 `agent_policy_overrides`、拒绝 `MasterRingDispatchPayload` 将低版本策略写入高于其版本的既有期望策略之上，并仅向匹配叶探针与下级子 Master 转发；子 Master 重连注册时父 Master MUST **先重放持久化 `cleared_scopes` 清理墓碑、再补发当前未被更高持久化基线取代的活跃作用域策略包**，确保断线期间完成的作用域发布与清理均确定性收敛；
4. **Pull 模式威胁情报 Zero-Key 边界**：`xdr-master` SHALL NOT 内置任何外部威胁情报平台（TIP）拉取连接器、外部情报 API 凭据或独立未纳入四大域隔离的新 DSSE `ti-bundle` 类型；外部 TI 按需拉取与三平面策略编译（`NetSecPolicy.threat_intel` / `LsmPolicy.networkSets` / `AppSecPolicy.blocked_client_cidrs`）及 DSSE 签名 MUST 保持在第三层 SOC `Fleet` 或离线 `xdr-ctl` 中完成。

#### Scenario: 单服务与单探针策略发布完成不污染全局基线，容器重建续接策略且高版本紧急全局策略胜出旧版局部策略

- **WHEN** 集群先完成全局 `"fleet"` `app_policy` `v1` 发布，随后仅针对 `scope="service:crm/espocrm"` 完成 `v2` 发布并对单探针 `agent-a` 完成 `scope="agent-a"` `v3` 发布，重启 `xdr-master` 后接入 `crm/espocrm` 新 Pod（新 UUID `agent-crm-new`）与其他服务 `payments-api`；随后再完成紧急全局 `"fleet"` `v5` 发布并接入另一个新 Pod `agent-crm-v5`
- **THEN** 完成 `v2`/`v3` 后全局 `latest_bundles["app_policy"]` 仍为 `v1`，`agent-a` 获取 `v3`、`agent-crm-new` 自动获得持久化 `service_bundles["crm/espocrm"]`（`v2`）、`payments-api` 获得 `v1`；完成紧急全局 `v5` 后 `agent-crm-v5` 因最高版本号优先原则获得 `v5` 而非回退至旧 `v2`；调用 `POST /v1/admin/policy-scopes/clear` 拒绝清除 `"fleet"`（`400`），成功清理 `service:crm/espocrm` 并级联同步至直连子 Master
