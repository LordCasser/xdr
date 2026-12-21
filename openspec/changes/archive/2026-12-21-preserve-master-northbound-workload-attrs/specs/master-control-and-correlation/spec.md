## MODIFIED Requirements

### Requirement: 确定性误报消减、环路安全因果提权与北向分层保底导出

`xdr-master` SHALL 在向北向 OTLP / JSONL 导出前执行两级确定性降噪过滤与分层保底（零 AI 依赖）：
1. **安全底线与多窗稳定低优抑制**：`Critical`、资产快照（`5001` 与非 Rollup `5020`）、`lsm_blocked`/`rasp.blocked`/`enforcing`/`compatible` 阻断、协议逃逸、`policyIntegrityTampered`、`lateral_spray`、`xdr.watchdog.*` 与时序告警 MUST 永久直通不可被自动抑制；`FleetPrevalence` 仅对 `Low` 与显式声明的 `observe_only` 规则生效，且须跨多时间窗稳定出现于 `>= max(min_hosts, ratio * group_size)` 台独立已认证主机（桶数量有硬上限）；
2. **配额隔离 `RegionalHoldBuffer` 与环路安全提权**：常规 `Low` 遥测按每探针精确活计数配额扣留于局部缓冲池并周期输出带 `xdr.origin_agent_id` 与 `xdr.rollup = "true"` 的紧凑 Rollup；告警触发时沿祖先链、`community_id`、`trace_id`、`session_uid` 回捞提权完整因果子图（强制 `visited` 防环、最大 16 跳、单次上限 256 条并在事件属性记录 `xdr.promoted_truncated_count`）；
3. **北向分层保底防 OOM**：北向出口将受保护层（`OCSF 2005` Incident、`Critical`、提权子图、`5001`、`xdr.watchdog.*`）与可丢弃层（含跨级透传的 `xdr.rollup = "true"` `5020`）分离；上游不可达时优先丢弃 Rollup 并将受保护层按纯 `Critical` 拆批溢出至本地有界 `xdr-spool`（严格按 Protobuf/JSON 响应 `rejected_log_records == 0` fail-closed 销账），且缓存 `otlp-grpc` 长连接通道，绝不阻塞南向控制与关联；
4. **南向工作负载资源属性受控北向保真（`direct`/`master` 同构）**：接入直连叶探针与自发记录的南向 OTLP 时，`xdr-master` MUST 在单 `ResourceLogs` 原始属性 `<= 256` 项与单请求记录 `<= 10,000` 条硬约束下，将经先截断（`<= 64`B 且拒空白字符）后大小写不敏感剔除全部 `RESERVED_RESOURCE_ATTRS` / `xdr.*` / `ocsf.*` / `telemetry.sdk.*` / `rasp.*` / 下游过滤器与关联器敏感键（含 `lsm_blocked`、`policy_integrity_tampered`、`app.protocol`、`direction`、`status_id` 等）及控制面运维键（`keepalive_interval_secs`、`backcheck_port`、`app_port`、`group`、`agent_id`、`master_node_id`、`zone_scope`）、执行 K8s 短别名规范化与跨源合并（新鲜 `Resource` 胜过注册回退 `ProbeRecord.labels`）并按三档优先级（Tier 0 `k8s.namespace.name`/`k8s.pod.name`/`k8s.pod.uid`/`workload_name` 及 `k8s.*`/`workload.*` 优先于 Tier 1 与 Tier 2）截断至每记录最多 `16` 项 / `<= 2,048`B 的工作负载标签提升至 `AgentEvent.attributes`（绝不覆盖 `LogRecord.attributes` 既有同名键），同时权威覆写 `xdr.origin_service_name`（直连叶探针先清除自报值再源自 `Resource.attributes["service.name"]` 或 `ProbeRecord.app_name` 且非 Master 拒绝 `"xdr-master"`）；全批提升计费（每项叠加 `128`B 双 Map 开销且含 `xdr.origin_service_name`）超 `2 MiB` 或单事件编码后超 `3 MiB` 时 MUST 原子返回 `413` / `ResourceExhausted` 并递增 `otlp_batches_rejected_oversized`。多级子 Master 中继子树记录时 MUST 完整透传并清洗下级工作负载标签与 `xdr.origin_service_name` 而不以中间 Master 自身 `Resource` 覆盖；静态/预注册 OTLP 自动绑定 MUST 仅将过滤后的合法工作负载标签写入 `FleetRegistry`。

#### Scenario: 滤除 90%+ 背景噪声、免疫循环血缘并在上游中断恢复后零丢失补传高危子图

- **WHEN** 6 台集群探针持续产生 1,000 条常规 `Low` 遥测与 1 条真实多跳攻击链（含循环父进程脏数据测试与 `5001` 快照），且期间上游 OTLP 短暂不可达或返回 JSON `rejectedLogRecords > 0`
- **THEN** 常规噪声被压降 85% 以上仅吐 Rollup 摘要，`5001` 快照与真实攻击链的完整因果子图（纯 `Critical` 批进入 15% 预留）受 `xdr-spool` 保护在上游恢复后完整送达，循环父进程指针在有界步数内安全终止不死循环

#### Scenario: 多级 Master 北向转发完整保留叶探针 K8s 工作负载属性与源服务名且阻断伪冒与放大攻击

- **WHEN** 依次演练：（a）`xdr-gateway-guard` / `xdr-appsec-ffi` 经 `Leaf A -> Sub-Master B -> Parent Master C` 上报携带 `service.name="orders-gw"`、`k8s.namespace.name="prod"`、`k8s.pod.name="orders-pod-1"`、`k8s.pod.uid="uid-1"`、`workload_name="orders"` 与 16 个 `cloud.*`/`container.*` 标签的南向 OTLP；（b）失陷叶探针尝试借 `Resource.attributes` 或 `LogRecord.attributes` 注入 `lsm_blocked="true"`、`rasp.blocked="true"`、`app.protocol="http"`、`XDR.watchdog.alert_type="fake"`、65B 空格填充 `"lsm_blocked...X"`、`keepalive_interval_secs="3600"` 或伪冒 `xdr.origin_service_name="xdr-master"`；（c）攻击者发送 1B 键值放大批次或单事件超 `3 MiB` 毒丸
- **THEN** 北向导出的 OTLP `LogRecord.attributes` 与 OCSF JSONL 完整保留全部 4 项 Tier-0 K8s/workload 键与 `xdr.origin_service_name="orders-gw"`（未被 `Sub-Master B` 覆盖，不覆盖记录内既有同名键）；全部伪冒/运维/过滤器敏感键均被彻底剔除且不绕过 `RegionalHoldBuffer` 或劫持看门狗参数；放大与毒丸批次均原子返回 `413`/`ResourceExhausted` 并递增 `otlp_batches_rejected_oversized`
