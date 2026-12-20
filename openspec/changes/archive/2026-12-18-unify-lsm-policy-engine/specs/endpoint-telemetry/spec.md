## MODIFIED Requirements

### Requirement: 单探针模块化采集与统一内核遥测汇聚

系统 SHALL 以单一端点守护进程同时承载跨平台系统遥测采集与 Linux 内核 `BPF-LSM` 策略审计/阻断事件流，不再依赖同机额外部署外部 eBPF 阻断探针。系统 SHALL 保留 `collectProcess` 与 `collectNetwork` 模块化独立开关以支持按主机角色灵活裁剪采集面；所有由内核 `BPF-LSM` 策略引擎触发的实时阻断事件与影子审计（`observe_only`）事件 MUST 通过零拷贝环形缓冲（`RingBuf`）直接汇入高优（`Critical`）事件通道，并在 `AgentEvent` 顶层 `attributes` 中填充 `rule_id`、`lsm_hook`、`enforcement_action` 与 `protection_mode` 元数据。

#### Scenario: 内核 LSM 同步阻断事件以 Critical 优先级实时汇入统一事件流

- **WHEN** 内核 `BPF-LSM` 钩子命中某条阻断或审计规则并写入内核事件环形缓冲
- **THEN** 用户态事件管道将其封装为 `Priority::Critical` 的 `AgentEvent`（携带 `rule_id`、`ioa_id`、`lsm_hook` 与实际处置动作），经同一 mTLS 事件流与高水线预留缓存可靠送达服务端
