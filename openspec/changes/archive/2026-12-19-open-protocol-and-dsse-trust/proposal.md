# Change Proposal: 全货架开放数据/控制协议与零信任 DSSE/TUF-lite 底座

## Why

按“正交、货架化、零耦合、按需部署”的顶层演进原则，所有防护面探针不得被私有协议锁死在单一控制汇聚节点（`master`）上，而应支持三种自由接入姿势：完全免控制面的本地静态模式（`static`）、直连使用者自研后端或开源可观测基础设施（如 OpenTelemetry Collector / Vector / ClickHouse），以及按需接入本仓可选 `master`。

现有线级实现存在四项结构性瓶颈，需要一次性以零历史包袱方式彻底重构：
1. **数据面依赖私有 gRPC 接口**：现有 `ReportEvents` 与 `ReportSSHKeys` 绑定私有 `.proto` 服务端，使用者无法零开发直连现有 OTLP 生态，也无法纯本地输出标准 OCSF JSONL。
2. **签名层采用私有二进制字节拼接**：现有 `xdr-command-v1\0` 与 `xdr-agent-release-v1\0` 依赖私有字节拼接与含 C/ASM 的 `ring`，第三方难以低成本用多语言标准库签发指令，且 `crates/xdr-proto` 无法零 C 依赖直接编译至 `wasm32-unknown-unknown` 供网关 Wasm 货架复用。
3. **单层 TOFU 缺少密钥失陷恢复与离线策略启动复验**：原待办提案 `harden-signer-rotation-and-boot-verify` 仅考虑单层在线轮换，无法抵御在线私钥泄露后被攻击者抢先置入 `key_epoch = u64::MAX` 的人质锁定攻击，也未以原始字节信封消除跨语言 JSON 规范化验签漂移。
4. **控制面缺少低门槛标准语义与跨机因果字段**：外部使用者自建控制端缺乏零 `.proto` 门槛的 `https-json` 接口与 OpenC2 标准化响应动作字典，`AgentEvent` 亦缺少 `nat_conn_tuple`、`trace_id`、`session_uid`、`cgroup_id` 等跨主机与跨面因果一等路由头。

## What Changes

1. **数据面全面切换为开放标准三出口（`XDR_DATA_SINK = otlp-grpc | otlp-http | jsonl`）**：
   - 引入标准 CNCF `opentelemetry.proto.collector.logs.v1.LogsService/Export`（gRPC 与 HTTP `/v1/logs` Protobuf）承载标准 OCSF 事件，并支持本地 OCSF JSONL 文件/`stdout` 离线出口；
   - 彻底移除私有 `ReportEvents` 与 `ReportSSHKeys` RPC，SSH 公钥盘点改经标准 OCSF Inventory (`5001`) 事件流附带 `xdr.snapshot.*` 替换元数据统一发送；
   - 在内部 `AgentEvent` 与 OTLP `LogRecord.attributes` 上补齐 `nat_conn_tuple`、`trace_id`、`span_id`、`session_uid`、`cgroup_id` 因果路由坐标。
2. **零信任密码学核升级为纯 Rust `CNCF DSSE` + 双层 `TUF-lite`（兼容 `wasm32-unknown-unknown`）**：
   - 以纯 safe Rust `ed25519-dalek`（零 C/ASM）实现标准 DSSE v1（PAE 预认证编码）与四大 `payloadType` 域隔离（`openc2-command`、`policy-bundle`、`release-manifest`、`trust-rotation`）；
   - 建立 `TrustState` 双层信任状态机：支持在线双签轮换（`prev_pubkey` 背书 + `next_pubkey` PoP + 单调 `key_epoch`）、可选 $M$-of-$N$ 离线冷恢复根 `RootTrust`（凭更高 `root_version` 无条件吊销失陷在线密钥并重置子 `key_epoch`，破解 `u64::MAX` 人质锁），以及 `command / policy / release` 逻辑三角色槽位（未独立配置 `policy` 时平滑继承 `command`）；
   - 持久化策略直接将已验签原始 DSSE 信封原子写入 `lsm-policy.dsse.json`（含于 `PROTECTED_INODES`），冷启动 `restore_on_boot` 强制复验签名与 `min_valid_key_epoch`。
3. **控制面开放为三模统一契约（`XDR_CONTROL_MODE = static | https-json | grpc`）并对齐 `OASIS OpenC2` 安全扩展**：
   - `static`：零控制面直读本地静态配置/策略并持续采集导出；
   - `https-json`：3 个极简 REST JSON 端点（`/v1/xdr/enroll`、`/v1/xdr/poll`、`/v1/xdr/receipts`），百行代码即可自建合规控制端；
   - `grpc`：保留长连接双向流 `Commands(stream CommandResult) returns (stream DsseEnvelope)` 与二阶段 `ReportCommandResult` 回执确认；
   - 响应指令统一使用 `OpenC2` 动词/目标模型，并强制内置防 PID 复用（`stop/process` 必带 `xdr_process_guid`）与防隔离自锁（`contain/device` 必带 `xdr_allow_endpoints`）硬校验。

## Capabilities

### New Capabilities

无。

### Modified Capabilities

- `control-and-delivery`：数据面切换至标准 `OTLP (gRPC/HTTP) + OCSF JSONL`；签名层升级为纯 Rust `CNCF DSSE` + 双层 `TUF-lite` 信任状态机与离线策略冷启动复验；控制面扩展为 `static` / `https-json` / `grpc` 三模并承载 `OpenC2` 安全扩展指令与二阶段回执确认。
- `endpoint-telemetry`：移除私有 `ReportSSHKeys` RPC，将 SSH 授权公钥快照统一并入带 `xdr.snapshot.*` 替换属性的 OCSF Inventory 事件流，并扩展跨机/跨面因果路由字段。

## Impact

- 影响模块：`Cargo.toml`、`proto/opentelemetry/proto/**`、`proto/xdr/agent/v1/agent.proto`、`crates/xdr-proto/`、`crates/xdr-spool/`、`planes/host/agent/`、`docs/protocol.md`、`docs/architecture.md`、`README.md`、`AGENTS.md`。
- 本变更完整取代并移除原待办提案 `harden-signer-rotation-and-boot-verify`。
