## ADDED Requirements

### Requirement: 跨主机与跨防护面因果坐标及标准 OCSF 资产快照统一上报

系统 SHALL 在统一事件模型与数据面出口属性中支持记录跨主机与跨防护面因果缝合坐标（`nat_conn_tuple`、`trace_id`、`span_id`、`session_uid`、`cgroup_id`），并将主机 SSH 授权公钥盘点等资产状态快照统一封装为 OCSF Inventory（`class_uid = 5001`）事件经标准数据面出口上报，同时附带 `xdr.snapshot.kind`、`xdr.snapshot.id`、`xdr.snapshot.index` 与 `xdr.snapshot.total` 替换边界属性；对因超限而被截断的残缺快照 MUST 暂缓上报，防止下游误将尾部正常公钥标记为已删除。

#### Scenario: Linux SSH 公钥盘点快照经标准 OCSF 事件流输出且不含公钥原文

- **WHEN** Linux 主机完成一次未截断的 SSH 授权公钥扫描并产出盘点快照
- **THEN** 系统将其封装为 `class_uid = 5001` 且携带 `xdr.snapshot.kind = "ssh_authorized_keys"` 的标准事件经 `EventSink` 与当前配置的 `DataSink`（`otlp-grpc` / `otlp-http` / `jsonl`）输出，仅包含 SHA-256 指纹与元数据而不含任何公钥原文
