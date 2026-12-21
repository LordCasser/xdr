## MODIFIED Requirements

### Requirement: 标准 OTLP/OCSF 数据面导出与精确销账门控

系统的数据面导出器 SHALL 支持标准 CNCF OTLP/gRPC（`opentelemetry.proto.collector.logs.v1.LogsService/Export`）、OTLP/HTTP（`POST /v1/logs`，`application/x-protobuf`）与本地 OCSF JSONL 三种标准出口，将本地 `Spool` 批次映射为带统一 `Resource` 属性、`trace_id`/`span_id`、OCSF 分类属性与跨主机因果坐标（`xdr.process_guid`、`xdr.conn_tuple`、`xdr.nat_conn_tuple`、`xdr.session_uid`、`xdr.cgroup_id`）的标准记录。为保证 `direct` 与 `master` 拓扑北向交付给 SOC 的事件 Schema 100% 同构，`event_to_ocsf_jsonl`（非保活记录）与 `direct` 模式下的 `event_to_log_record`（非 Master 非保活记录）MUST 在不覆盖既有 `ev.attributes` 与保留规范属性的前提下，同步附带经清洗的 `ResourceMeta.extra_attributes` 与非 Master `xdr.origin_service_name`（同时保持 `upstream_mode=master` 叶探针南向 OTLP 不重复冗余写入）。对于 OTLP 出口，系统 MUST 仅在收到成功响应且 `partial_success.rejected_log_records == 0` 时从本地 `Spool` 销账删除对应批次；对于 `jsonl` 出口，系统 MUST 在写入刷新落盘后再销账。

#### Scenario: OTLP 接收端报告部分记录被拒收时保留本地 Spool 批次不静默丢弃

- **WHEN** 探针经 OTLP/gRPC 或 OTLP/HTTP 推送一个事件批次，接收端返回 `ExportLogsServiceResponse` 且 `partial_success.rejected_log_records > 0`
- **THEN** 导出器返回错误并保留本地 `Spool` 批次等待后续重试，绝不将该批次静默确认删除

#### Scenario: 直连模式 OTLP 与 JSONL 导出与 Master 模式在记录级工作负载属性上 100% 同构

- **WHEN** 配置了 `service_name="orders-gw"` 与 `extra_attributes=[("k8s.namespace.name","prod"),("workload_name","orders")]` 的探针分别在 `direct` 模式下导出 OTLP 与 OCSF JSONL，以及在 `master` 模式下向 `xdr-master` 上报南向 OTLP
- **THEN** `direct` 模式的 OTLP `LogRecord.attributes` 与 OCSF JSONL `xdr.attributes` 均完整携带 `k8s.namespace.name="prod"`、`workload_name="orders"` 与 `xdr.origin_service_name="orders-gw"`（与 `master` 北向导出 100% 同构），而 `master` 模式叶探针发往 `xdr-master` 的南向 `LogRecord.attributes` 保持精简不重复冗余
