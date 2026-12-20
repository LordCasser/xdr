# Technical Design: 全货架开放数据/控制协议与零信任 DSSE/TUF-lite 底座

## 1. 模块边界与纯 Rust 零 C 特性矩阵

- `proto/opentelemetry/proto/{common,resource,logs,collector/logs}/v1/*.proto`：标准 CNCF OTLP Logs v1 线级定义，供 `xdr-proto` 经 vendored `protoc` 编译生成 `opentelemetry.proto.*` 类型与 `LogsService` 客户端/服务端桩。
- `proto/xdr/agent/v1/agent.proto`：移除 `ReportEvents` 与 `ReportSSHKeys`；仅保留控制面 gRPC 服务 `AgentService`（`Register`、`ReportHealth`、`Commands`、`ReportCommandResult`、`DownloadAgent`）、`DsseEnvelope`/`DsseSignature`、内部执行结构及扩展跨机因果字段（`nat_conn_tuple`、`trace_id`、`span_id`、`session_uid`、`cgroup_id`）的 `AgentEvent`。
- `crates/xdr-proto`：
  - `--no-default-features`（零 `ring`、零 `tokio`、零 `tonic`，可直接编译至 `wasm32-unknown-unknown`）：提供 `pb`、`otlp`、`dsse`、`trust`、`openc2`、`topology`；
  - `--features client` / `server` / `tls`：启用 `tonic`、`hyper`、`hyper-util`、`http-body-util`、`rustls`、`tokio-rustls`，复用同一套严格 mTLS 三件套校验（`XDR_CA` / `XDR_CERT` / `XDR_KEY` 残缺即拒绝启动）支撑 gRPC 与纯 Rust HTTP/1.1 TLS 传输（`otlp-http` 与 `https-json` 控制面）。
- `crates/xdr-spool`：
  - 保留 `XDRSPLV1` 85%/15% 高危预留压缩磁盘缓存与防时钟回拨 `Receipts`；
  - 将本地公钥存储升级为原子持久化的 `trust-state.json`（`TrustState`，`0600` 权限、防符号链接、临时文件 `sync_all` + `rename` + 父目录 `sync_all`）。
- `planes/host/agent`：
  - `runtime/delivery.rs`：`DataExporter` 统一适配 `OtlpGrpc`、`OtlpHttp` 与 `Jsonl` 三出口，严格校验 OTLP `partial_success.rejected_log_records == 0` 后方才向 `Spool` 销账；
  - `collector/linux/sshkeys.rs`：将完整（未截断）SSH 公钥盘点快照打包为 `class_uid = 5001` 的 `AgentEvent` 并附带 `xdr.snapshot.*` 元数据经 `EventSink` 统一投递；
  - `policy/mod.rs`：原子落盘原始 `lsm-policy.dsse.json`（与 `trust-state.json` 同列 `PROTECTED_INODES`），冷启动 `restore_on_boot` 在存在固定公钥时强制校验 DSSE 签名与 `min_valid_key_epoch`；
  - `main.rs` & `runtime/{upgrade.rs, health.rs, enroll.rs}`：实现 `static` / `https-json` / `grpc` 三模控制循环、OpenC2 动作分发、在线双签轮换与离线根恢复。

## 2. 核心密码学与协议不变量

1. **DSSE PAE v1 与传输无关性**：`PAE(payload_type, payload) = "DSSEv1 " || len(payload_type) || " " || payload_type || " " || len(payload) || " " || payload`。同一份 Ed25519 签名在 JSON `DsseDoc`、gRPC `pb::DsseEnvelope` 与本地磁盘 `lsm-policy.dsse.json` 间无损转换，绝不重排 JSON 或重新签名。
2. **四大 `payloadType` 严格域隔离**：
   - `application/vnd.xdr.openc2-command.v1+json`（必须绑定单机 `target_agent_id`、`expires_unix <= now + 24h`、`key_epoch`）
   - `application/vnd.xdr.policy-bundle.v1+json`（无 24h 短 TTL，靠单调 `policy_version` + `key_epoch >= min_valid_key_epoch` 防回滚与防撤销重放）
   - `application/vnd.xdr.release-manifest.v1+json`（绑定 `platform`、`version`、`sha256`）
   - `application/vnd.xdr.trust-rotation.v1+json`（区分 `online_rotate` 与 `root_recover`）
3. **破解私钥泄露 `key_epoch = u64::MAX` 人质锁定**：当配置了离线 `RootTrust`（$M$-of-$N$ Ed25519 公钥与单调 `root_version`）时，集齐至少 $M$ 把不同根公钥签名的 `root_recover` 包只要 `next_root_version > root.version`，即可无条件吊销泄露角色密钥并重置 `key_epoch` 与 `min_valid_key_epoch`。
4. **OpenC2 终端防事故硬前置**：`stop/process` 缺失非空 `xdr_process_guid` 或 `pid == 0` 直接拒绝；`contain/device` 缺失非空 `xdr_allow_endpoints` 直接拒绝；`start/xdr_shell_command` 维持编译期 `arbitrary-exec` 与运行期 `allowRemoteExec` 双重默认封禁。
5. **二阶段回执确认不丢失、不重跑**：无论走 `grpc` 还是 `https-json`（`POST /v1/xdr/receipts`），执行前落占位并登记防回拨 `seen` 表；执行后持续补传直至收到明确的 `acked_command_ids`（销账）或 `rejected_command_ids`（移入隔离区）。

## 3. 被拒方案对比

| 被拒方案 | 拒绝原因 |
| --- | --- |
| 控制面强行套用 CNCF OpAMP WebSocket 协议 | OpAMP 无原生 gRPC 绑定且 `CustomMessage` 缺乏二阶段回执确认与零信任状态机，强套既增加额外 WebSocket 栈又无法免除安全契约自定义。采用公开极简 `https-json` + `grpc` 承载标准 `DSSE` + `OpenC2` 更轻量、透明且易被任意语言百行代码自建。 |
| 在 `xdr-proto` 签名核心中继续绑定 `ring` | `ring` 包含 C/汇编实现，阻碍 `crates/xdr-proto --no-default-features` 编译到 `wasm32-unknown-unknown` 供后续 `planes/app/wasm-waf` 复用；迁移至纯 Rust `ed25519-dalek`（无 `getrandom`/`asm`）彻底消除跨目标壁垒。 |
| 保留旧版 `ReportEvents` / `xdr-command-v1\0` 双轨兼容代码 | 违背仓库零历史包袱红线，会在初始建设期即引入双倍维护面与安全审计歧义。 |
