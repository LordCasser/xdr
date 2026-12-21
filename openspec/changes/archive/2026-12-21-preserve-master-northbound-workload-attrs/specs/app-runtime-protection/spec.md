## MODIFIED Requirements

### Requirement: 严格跨面解耦的独立开放协议传输与突发折叠

应用层探针 SHALL 与主机防护面守护进程保持 100% 运行期解耦，SHALL NOT 依赖任何私有宿主机本机 Socket 代理即可独立运行。统一运行时底座 MUST 原生支持标准开放数据出口（`otlp-http`、`otlp-grpc`、`jsonl`）与三模开放控制面（`static`、`https-json`、`grpc`），内置 60 秒 `(rule_or_detector_id, route, sink)` 突发告警折叠去重环（首条命中立即以 `Critical` 优先级上报，窗口内重复命中只累计抑制计数），并在本地持久化策略场景下于冷启动时强制复验原始 DSSE 签名。所产安全事件的 `raw_json` 顶层 MUST 包含与主机内核引擎一致的布尔字段 `"blocked"`（与既有 `"status"` 共存），并在请求上下文可用时于 `LogRecord.attributes` 中保留 `sink_category` 及增量输出 OTel Semantic Conventions 标准键（`http.request.method`、`url.path`、`client.address`）。

#### Scenario: 无宿主机代理的独立容器环境直接完成 DSSE 策略加载与 OCSF 事件导出

- **WHEN** 未安装任何主机守护进程的容器内业务服务加载任一语言 RASP 探针，并配置本地已签名的 `static` DSSE 应用策略文件与 `jsonl`/`otlp-http` 出口
- **THEN** 探针启动即验签激活策略（拒绝篡改或未签名策略），命中攻击时按 60s 突发折叠产出带 `trace_id`、`raw_json.blocked` 布尔值、`sink_category` 与 OTel 标准键（`http.request.method`、`url.path`、`client.address`）的标准 OCSF `6002` 事件，全程零跨面宿主依赖
