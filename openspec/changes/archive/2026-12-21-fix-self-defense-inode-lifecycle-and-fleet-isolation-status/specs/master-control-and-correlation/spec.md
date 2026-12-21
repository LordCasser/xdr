## MODIFIED Requirements

### Requirement: 集群探针健康状态机、规范化共享 IP 识别与防投毒时钟校准

`xdr-master` SHALL 维护覆盖 `HOST`/`APPLICATION`/`NETWORK`/`CLOUD`/`MASTER` 全层级探针的集群注册簿与健康状态机（`Healthy`、`Degraded`、`Stale`、`Offline`）：预置回环/链路本地/未指定（含 `0.0.0.0/8`）/IMDS（含 `168.63.129.16`）/网桥地址并将出现在 `>= 2` 台不同主机（按证书指纹或主机名去重，使同机共置多面探针不误判为共享 NAT）上的 IP 标记为 `non_unique_ip`（规范化 `::ffff:a.b.c.d` -> IPv4、单探针限报 `<= 32` 个 IP、离线探针 IP 超期清理）。时钟校准 MUST 满足：缺失 `reportedUnixMs`（如 `RaspRuntime`）时保持 `clock_offset_ns=0` 不误报；对上报实时心跳的探针维护 9 采样中位数 + `±15 min` 硬钳位（超限标 `clockSkewExcessive`），同时对实时事件执行未来时间钳位、实时回拨异常识别与逐事件衰减 `timestampAnomaly`（绝不采信叶探针自报的 `xdr.cascade.calibrated_unix_ns` 或 `xdr.probe_layer`），在偏置异常时对精确 `community_id` 开放带标记扩展窗口防静默致盲。此外，`ProbeRecord`（`GET /v1/admin/fleet`）与多级级联 `SubtreeNodeSummary` / `SubtreeRouteEntry`（`GET /v1/admin/routes`）MUST 增量暴露向后兼容的探针确认隔离姿态字段 `isolated`、`workload_isolated`、`host_isolated` 与 `isolation_reported`：经统一按层规范化逻辑严格按已认证 `probe_layer` 门控（仅 `APPLICATION` 允许驱动 `workload_isolated`，仅 `HOST` 允许驱动 `host_isolated`，`MASTER`/`NETWORK`/`CLOUD`/`UNSPECIFIED` 均严格 fail-closed 恒为 `false`，且 `isolated == (workload_isolated || host_isolated)`，同时 `!isolation_reported` 恒规整为全 `false`；同一探针若重注切换 `probe_layer` 须清零既有隔离态与指令时间戳）；仅当收到探针 `Health` 显式携带的合法 JSON 布尔 `workloadIsolated`/`hostIsolated`（不匹配层级或非布尔字段绝不置位 `isolation_reported`）或经认证验收且状态为 `Succeeded` 的非重复 OpenC2 隔离终态回执（覆盖 `(Contain|Allow, Device)` 与 `(Contain|Allow|Set, XdrWorkload)`，重复终态回执幂等不覆写、`Failed`/`Unsupported` 绝不置位，按派发时间戳防迟到旧回执回滚新态，且在释放 `rollout` 锁后按严格 `fleet -> cascade` 锁序同步更新直连探针或归属下游路由并立即触发多级子树脏通知与 3+ 级无损透传）时更新对应布尔位并置 `isolation_reported = true`，绝不将未执行的下发指令误报为已隔离；控制面重启后新注册探针在收到首条权威心跳或成功回执前保持 `isolation_reported = false` 以便上层系统区分“待对账”与“已确认未隔离”。

#### Scenario: 90 秒正常漂移准确校准、缺失 `reportedUnixMs` 不误报且恶意偏置/伪造属性被拦截

- **WHEN** 主机 B 时钟偏快 90 秒上报心跳、RASP 探针上报不含 `reportedUnixMs` 的健康快照、失陷叶探针伪造 `xdr.cascade.calibrated_unix_ns = i64::MIN` 或伪冒 `xdr.probe_layer = "network"`
- **THEN** 主机 B 准确收敛 `clock_offset_ns ≈ -90s`；RASP 探针保持 `Healthy` 且偏移为 `0`；叶探针伪造属性被忽略/覆盖且 `abs_diff` 计算零 Panic，仍按已认证注册层级进入关联管线

#### Scenario: `GET /v1/admin/fleet` 与多级 `GET /v1/admin/routes` 准确透出探针确认隔离态并拦截跨层伪报、失败与迟到乱序回执

- **WHEN** 依次执行（a）应用探针与主机探针新注册后、在首条心跳前查询 `GET /v1/admin/fleet`；（b）分别下发工作负载隔离指令返回 `Failed` 回执、先后派发隔离（`t=1000`）与解封（`t=2000`）指令但先送达解封 `Succeeded` 回执再补达迟到隔离 `Succeeded` 回执，主机探针上报 `hostIsolated: true` 且网络/子 Master/云探针在 `Health` 或 `SubtreeNodeSummary` 中伪报隔离布尔位；（c）在三层 `Leaf -> Sub-Master B -> Parent Master C` 拓扑中经 `B` 冒泡成功隔离回执与子树摘要并查询 `C` 的 `GET /v1/admin/routes`
- **THEN** 注册后首拍前 `isolation_reported` 为 `false` 且 `isolated` 为 `false`；`Failed` 回执与跨层伪报（含恶意 `SubtreeNodeSummary`）均被严格忽略且不置位 `isolation_reported`；迟到旧回执（`t=1000`）无法覆盖更新解封态（`t=2000`）；合法 `Succeeded` 回执与 `Health` 心跳即时反映在 `GET /v1/admin/fleet` 及 `C` 的 `GET /v1/admin/routes` 中，且跨 3 级无损传递
