# `control-and-delivery` 架构设计权威文档

> **权威性声明**：本文档是 `control-and-delivery`（mTLS 准入、CNCF DSSE v1 + 双层 TUF-lite 零信任控制面、标准 OTLP/OCSF 数据面三出口、OpenC2 安全扩展与 `grpc`/`https-json`/`static` 三模控制运行时、免断线热配置与内核策略冷启动复验、三级优先级投递与本地 Spool 水位预留）能力面的架构与实现设计唯一权威（HOW）。线级协议字段定义以 `proto/**` 和 `docs/protocol.md` 为唯一权威。

## 1. 组件边界与模块拓扑

- `proto/opentelemetry/proto/{common,resource,logs,collector/logs}/v1/*.proto` & `proto/xdr/agent/v1/agent.proto`：数据面全面采用标准 CNCF OTLP Logs v1；控制面采用 `xdr.agent.v1.AgentService` 与通用 `DsseEnvelope` 信封，支持 `ProbeLayer` 分层注册元数据、`APPLY_APP_POLICY`（`policy_kind = "app_policy"`）独立版本轴热更新与 `SET_WORKLOAD_ISOLATION` 工作负载入口熔断；内部/缓存 `AgentEvent` 扩展跨主机与跨面因果坐标（`nat_conn_tuple`、`trace_id`、`span_id`、`session_uid`、`cgroup_id`）。
- `crates/xdr-proto/src/{dsse.rs, trust.rs, openc2.rs, otlp.rs, topology.rs}`（`--no-default-features` 零 `ring`/零 `tokio`/零 `tonic`，可直接编译至 `wasm32-unknown-unknown`）：
  - `dsse.rs`：基于纯 Rust `ed25519-dalek`（`verify_strict` 并拒绝 `vk.is_weak()` 小阶弱公钥）实现标准 CNCF DSSE v1 PAE 编码、JSON/Protobuf 无损互转、硬上限防 DoS（`MAX_DSSE_SIGNATURES = 32`、`MAX_DSSE_PAYLOAD_BYTES = 8 MiB`）及四大 `payloadType` 域隔离；
  - `trust.rs`：双层 `TUF-lite` 信任状态机 `TrustState`（可选 $M$-of-$N$ 离线冷恢复根 `RootTrust` [`MAX_ROOT_PUBKEYS = 16`，编译期断言 `2 * MAX_ROOT_PUBKEYS <= MAX_DSSE_SIGNATURES (32)`，确保不交叠新旧双根全量门限联署永不突破 DSSE 签名数硬上限] + 逻辑三角色 `command`/`policy`/`release` 槽位 + `min_valid_key_epoch..=key_epoch` 双端纪元约束 + fail-closed `verify_release_manifest`），支持 `online_rotate`（旧钥先验签 + 新钥 PoP）与 `root_recover`（先验旧根门限、更换 `next_root` 时要求新根集合门限联署、支持 `clear_policy_signer`/`clear_release_signer` 与重置子 `key_epoch` 破解 `u64::MAX` 人质锁）；
  - `openc2.rs`：OASIS OpenC2 安全扩展指令/回执模型（统一支持 `update|set` 配置/策略动作、强校验 `command_id`/`xdr_allow_endpoints`/`OpenC2ArtifactSpec` 与 `NetworkPcap`/`NetworkExtractedFile` 严格 ID 格式）、防 PID 复用与防自锁前置校验，以及 `https-json` 控制面 REST DTO（明确 `RegisterResponse` / `HttpEnrollResponse` / `HttpPollResponse` 外层 `workload_isolated` 仅为只读展示提示字段，任何隔离状态变更均须经 DSSE 签名的 `SET_WORKLOAD_ISOLATION` 信封驱动）；
  - `otlp.rs`：OCSF 事件至标准 OTLP `ExportLogsServiceRequest`（过滤保留规范属性防止 `ev.attributes` 覆盖；通过 `ResourceMeta.probe_layer` 规范输出 `Resource.attributes["xdr.probe_layer"]`，支持显式字段 -> 批内属性 -> `service.name` 推断回退；通过 `ResourceMeta.extra_attributes` + 大小写不敏感且先丢空值的 `sanitize_extra_attributes` 支持经 `RESERVED_RESOURCE_ATTRS`［含 `xdr.agent.id`/`xdr.agent_id`/`host.id`/`host.name` 等 10 项核心键］保护与 `64` 项 / `128`B 键 / `512`B 值限额的非核心工作负载标签透传；作为 Tier 1 单一事实源导出 60 键 `WORKLOAD_PROMOTION_DENYLIST`、Unicode 控制/空白/零宽/BiDi 字符拦截、4 项 K8s 短别名规范化与三档优先级终结器［`<= 16` 项 / `<= 2,048`B］，同时供 `direct` 拓扑 OTLP/JSONL 与 `xdr-master` 南向入站复用，确保 `direct` 与 `master` 北向事件 Schema 100% 同构）、统一纯 Rust `verify_otlp_http_export_response`（fail-closed 校验 JSON 驼峰/蛇形 `rejectedLogRecords`/`rejected_log_records` 与 Protobuf `ExportLogsServiceResponse` 零拒收），以及保留 `xdr.origin_agent_id` / `xdr.origin_hostname` / `xdr.origin_service_name` 溯源身份的 OCSF JSONL 转换器；
  - `topology.rs`：解析 `XDR_UPSTREAM_MODE`、`XDR_DATA_SINK`、`XDR_CONTROL_MODE`、独立数据/控制端点、统一的 mTLS 环境变量路径规范化、全仓唯一 `XDR_HOSTNAME` 清洗解析器（`resolve_effective_hostname` / `sanitize_hostname`，去控制字符且 `<= 253`B，非 `wasm32` 回退 `gethostname` 再回退 `"localhost"`，由主机/网络/应用/网关/Master 全部组件在注册与 OTLP 导出统一调用）、纯 Rust 零依赖反 XFF 投毒提取器 `TrustedProxyExtractor`（`XDR_TRUSTED_PROXIES`，RFC 9110 §5.3 多头从右向左剥离、`::ffff:` 归一化、`%zone`/空片段 fail-closed、`<= 64` 跳、`IpTrust` + `<= 256`B `untrusted_xff_claim`），以及纯 Rust 规范 `normalize_otlp_http_url`（仅在 URI 路径为 `""` 或 `"/"` 时自动补齐 `"/v1/logs"`，原样保留自定义网关路径、查询串与片段；供主机/应用/网络/Master 全端复用），非法值一律启动报错；此外，在 `XDR_CONTROL_MODE=static` + `XDR_UPSTREAM_MODE=master`（或注册前首批 OTLP 上报）下，持合法探针 CA mTLS 证书的非 `MASTER` 叶探针可凭 `Resource.attributes["xdr.probe_layer"]` 在 Master 数据通路首次自动完成 `(agent_id <-> cert_fp, probe_layer)` 绑定。
- `crates/xdr-proto/src/{tls.rs, http_client.rs}`（`client` / `tls` 特性）：复用同一套 `XDR_CA` / `XDR_CERT` / `XDR_KEY` 严格 mTLS 三件套校验（含文件路径 `endpoint_with_pem_files` 与纯内存 `endpoint_with_pem_bytes` 双路径一致的 `https://` + 禁 `userinfo@` fail-closed 校验，双向禁止 `mTLS + http://` 明文降级与 `no-mTLS + https://`，HTTP/1.1 使用 RAII `AbortOnDrop` 防 keep-alive 挂死与连接泄漏），同时驱动 gRPC（`tonic`）与纯 Rust HTTP/1.1 TLS 客户端（`hyper` + `tokio-rustls`，服务 `otlp-http` 与 `https-json` 控制模式）。
- `crates/xdr-appsec-ffi/src/{runtime.rs, transport.rs}`（`feature = "transport"` 引入 `xdr-spool`，`--no-default-features`/`wasm32` 保持零外部运行期依赖）：承载应用与协议网关共用 3×3 零信任运行时，支持 `RaspConfig.labels` 透传至注册与 `ResourceMeta.extra_attributes`、`<state_dir>/session.json` 原子 UUID 持久化、`xdr-spool::Receipts` 落盘二阶段回执与断连重放、`HttpsJsonControlState` `403`/`404` 重注册与 `GrpcControlState` 认证/未找到错误即刻重注册、gRPC `report_health` 节流，以及 `set_degraded_reason`/`clear_degraded_reason`（与 `master/server` `fleet.rs` `degradeReason`/`healthState` 1:1 对齐）与 `record_gateway_event`。
- `crates/xdr-spool/src/{priority.rs, spool.rs, receipts.rs}`：三级优先级双通道 `PriorityReceiver`、`XDRSPLV1` 魔数原子磁盘队列（85% 常规高水位线 + 15% 纯 `Critical` 应急预留、防符号链接 `O_NOFOLLOW` 只读打开、`quarantine/` 严检 `0700` 真目录与 128 文件留存上限）、防时钟回拨 `Receipts`（`receipts/seen` 持久化单调 `max_observed_unix`、容量 `4096` 满载不淘汰未过期记录、损坏时置位 `ReceiptHealth.seen_corrupted` 并纳入内核 `PROTECTED_INODES`），以及原子持久化的 `trust-state.json`（`0600`、防符号链接、纳入内核 `PROTECTED_INODES`）。
- `planes/host/agent/src/runtime/{delivery.rs, enroll.rs, health.rs, upgrade.rs}`：
  - `delivery.rs`：`DataExporter` 统一驱动 `otlp-grpc`、`otlp-http` 与 `jsonl` 三出口（OTLP 严格核验 `rejected_log_records == 0` 后销账），并支持 `grpc` 与 `https-json` 双通道二阶段回执补传；
  - `enroll.rs`：本地私钥生成、CSR 导出、证书配对核验，以及 `upstream_mode` / `control_mode` / `data_sink` / `root_trust` 原子落盘；
  - `health.rs`：上报 `upstreamMode`、`controlMode`、`dataSink`、`signerKeyEpoch`、`rootTrustVersion`、`policyIntegrityTampered` 与策略/采集态势；
  - `upgrade.rs`：先校验 `release-manifest` DSSE 签名，再经 gRPC 流或受限 HTTP `GET` 下载、SHA-256 核验、10 秒 `version` 自检与 `.prev` 原子替换。
- `planes/host/agent/src/main.rs` & `planes/host/agent/src/policy/mod.rs`：分别承接 `static` / `https-json` / `grpc` 三模控制循环、集中式 `dispatch_dsse_envelope` 验签路由，以及原始 `lsm-policy.dsse.json` 原子持久化与冷启动强制 DSSE 签名复验。

## 2. 核心架构与安全不变量

1. **私钥不出机与禁止静默明文回退**：mTLS 私钥仅在本机生成并以 `0600` 落盘；TLS 环境变量残缺、配齐 mTLS 三件套却指向 `http://`、未配 mTLS 却指向 `https://` 或 URL 含 `userinfo@` 时，gRPC 与 HTTP 客户端均立即 fail-closed 拒绝连接。
2. **控制面零信任、fail-closed 升级验签与失陷可恢复**：即使在线控制服务端或 Master 中继完全失陷，无签名私钥仍无法伪造任何下行指令、策略包或升级清单；自动升级在缺失发布公钥（`release_signer` / `XDR_RELEASE_PUBKEY`）时强制 fail-closed 拒绝，绝不跳过验签；三角色校验同时强制 `min_valid_key_epoch <= key_epoch <= signer.key_epoch`；若在线私钥泄露且被顶死至 `u64::MAX`，配置了 $M$-of-$N$ `RootTrust` 的部署可通过 `root_recover` 强制吊销并重置子 `key_epoch`；未通过 DSSE 验签的信封一律静默记日志不回传状态回执。
3. **跨崩溃与时钟跳变的最多执行一次（At-Most-Once）**：任何已验签指令执行前必须先落盘 `receipts/seen`（拒绝 `expires_unix <= 0`，持久化单调 `max_observed_unix`，表满时绝不淘汰尚未过期的活跃条目，与 `trust-state.json`、`lsm-policy.dsse.json` 一并纳入内核 `PROTECTED_INODES`），再写入回执占位；进程中断重启只上报结果未知绝不重跑；二阶段 `Receipt -> ReceiptAck` 确保网络闪断不丢回执。
4. **原始字节 DSSE 策略冷启动复验与零窗口激活**：在线验签通过的 `policy-bundle` DSSE 信封原样落盘为 `lsm-policy.dsse.json`（与 `trust-state.json`、`receipts/seen` 一并纳入内核 `PROTECTED_INODES`）；冷启动 `restore_on_boot` 在外连前完成签名、`min_valid_key_epoch..=key_epoch` 与静态防自锁编译复验，发现离线篡改立即拒绝装载并告警。
5. **高危证据保底与精确销账**：磁盘 `Spool` 在 `[85%, 100%]` 仅接纳纯 `Critical` 批次（混合 `[Low/Standard, Critical]` 批次先返回 `StorageFull` 促发调用方剥离非高危事件）；OTLP 出口仅在 `partial_success.rejected_log_records == 0` 时销账删除，绝不静默丢弃被拒收记录。

## 3. 关键架构决策

- **数据面与控制面彻底正交解耦并拥抱开源标准**：数据面全面采用 CNCF OTLP + OCSF（及本地 JSONL），让使用者零开发即可直连 OTel Collector / Vector / ClickHouse；控制面采用 CNCF DSSE + OASIS OpenC2 安全 Profile，同时提供 `static`、`https-json` 与 `grpc` 三模入口，使 `master/` 成为彻底可选的标准组件。
- **DSSE 签名核采用纯 Rust `ed25519-dalek`（零 C/ASM）与原生 TLS 分离**：避免 `ring` C/ASM 代码阻塞 `wasm32-unknown-unknown` 编译，使同一份 `xdr-proto` 零信任验签与 OCSF/DSSE 模型可直接复用于后续应用网关 Wasm 插件。
- **持久化策略原样存储原始 DSSE 信封且不设 24h 墙钟 TTL**：一次签发可同时用于网络下发与离线数月后的冷启动复验，彻底消除跨语言 JSON 键序规范化漂移与长期断网重启失效问题。

## 4. 被拒方案对比

| 被拒方案 | 拒绝原因 |
| --- | --- |
| 控制面强套 CNCF OpAMP WebSocket | OpAMP 无原生 gRPC 绑定且 `CustomMessage` 缺少二阶段回执确认与端到端零信任状态机，徒增额外 WebSocket 栈仍须自定安全语义；公开极简 `https-json` + `grpc` 承载 `DSSE` + `OpenC2` 更清爽低门槛。 |
| 保留私有 `ReportEvents` RPC 与 `\0` 字节拼接双轨兼容 | 违背零历史包袱红线，会在初始建设期制造双倍维护面与签名规范歧义。 |
| 仅做单层在线私钥轮换而不设离线冷恢复根 | 在线私钥一旦泄露，攻击者可立即以 `key_epoch = u64::MAX` 发动人质锁定攻击永久剥夺防守方控制权。 |

## 5. 延期演进表（Deferred Evolution）

| 演进方向 | 当前上限（Ceiling） | 触发条件（Trigger） | 演进路径（Upgrade） |
| --- | --- | --- | --- |
| Master 北向列式高压缩转发（OTAP） | 端侧至接收端采用行式 OTLP Protobuf 批传输 | 区域 Master 汇聚 100k+ EPS 需进一步压缩跨机房带宽与零反序列化写 ClickHouse/Parquet | 在 `master/` 北向出口实现 `BatchExporter` 的 Apache Arrow（OTAP）列式扩展，不改动端侧探针协议 |
| 硬件 TPM 2.0 单调计数器防镜像快照回滚 | 依赖磁盘 `trust-state.json` `0600` 与 `PROTECTED_INODES` | 高密合规环境需抵御虚拟机整盘快照离线回滚 | 在 `TrustState` 持久化层增加可选 TPM 2.0 NV 单调计数器绑定 |
