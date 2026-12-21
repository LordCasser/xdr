# Proposal: 统一跨层 OpenC2 `command_id` 规范 UUID 契约与持久化回执可观测性

## Why

全栈端到端联调中暴露出一项横跨 Tier 1、Tier 2 与 Tier 3 的协议契约不对称缺陷：
1. **Tier 1 协议校验口径与持久化回执/会话口径分裂**：`crates/xdr-spool/src/receipts.rs`（`valid_id`）严格要求 `command_id` 与持久化 `agent_id` 为规范小写非零 UUID（`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`，其中 `command_id` 直接用作 `receipts/<command_id>` 磁盘文件名，而 `docs/protocol.md` §4 此前仅在 JSON 示例中给出 UUID 而未写入强制契约），但 `crates/xdr-proto/src/openc2.rs`（`validate_command_id`）仅校验非空与防路径字符，`crates/xdr-spool/src/spool.rs`（`Spool::session` / `save_session`）则使用宽松 `uuid::Uuid::parse_str`（放行大写、无连字符或全零 Nil UUID）。这导致外部控制面或 `xdr-master` 预检（`verify_openc2_command_preflight`）放行形如 `"cmd-<agent>-<nanos>"` 的非 UUID `command_id` 并持久化进 `rollouts.json`，最终在端侧 `Receipts::reserve` 处失败。
2. **`xdr-ctl` 自身默认生成非法 `command_id`**：`master/ctl/src/lib.rs` 在 JSON 未显式填写 `command_id` 时默认生成 `format!("cmd-{}", Uuid::new_v4())`，使得官方离线签名工具签发的指令同样无法通过全部持久化探针的 `Receipts::reserve` 校验。
3. **非法 `command_id` 误入 `SafetyRejected` 回执落盘路径**：`TrustState::open_openc2_command_detailed` 将 `validate_command_id` 放在 `validate_safety()` 内返回 `SafetyRejected`，导致端侧尝试以非法 `command_id` 作为文件名落盘失败回执；而 `xdr-agent` 的 `record_safety_rejection` 在 `reserve` 失败后仍向控制流发送未持久化回执。
4. **端侧 `Receipts::reserve` 失败静默吞错与持久化 `agent_id` 准入校验口径不齐**：`crates/xdr-appsec-ffi/src/transport.rs` 将 `reserve` 返回 `Ok(false)`（幂等防重放跳过）与 `Err(e)`（身份非法/满盘/IO 错误）合并静默丢弃；`planes/network/ndr-sensor/src/control.rs` 在 `SafetyRejected` 分支将 `Err` 误归类为 `DuplicateSkipped`；同时持久化回执探针（`xdr-agent`、`xdr-ndr-sensor` 与启用 `state_dir` 的 `xdr-appsec-ffi`/`xdr-gateway-guard`）在注册准入时对服务端返回的 `agent_id` 校验松于 `Receipts::valid_id`（放行大写 UUID、全零 UUID 或非 UUID）。

## What Changes

1. **Tier 1 单源规范 UUID 校验原语（`crates/xdr-proto`、`crates/xdr-spool`、`crates/xdr-appsec-ffi`）**：
   - 在 `crates/xdr-proto` 新增零外部依赖、兼容 `--no-default-features` 与 `wasm32-unknown-unknown` 的纯 Rust 校验函数 `is_canonical_non_nil_uuid(id: &str) -> bool` 与 `validate_command_id(id: &str) -> Result<(), String>`，严格限定 36 字节小写非零 `8-4-4-4-12` 十六进制 UUID。
   - 在 `TrustState::open_openc2_command_detailed` 信封头校验阶段（与 `target_agent_id`、时间窗、`key_epoch` 并列）先行校验 `command_id`，非法时返回 `OpenCommandError::AuthenticationFailed`（仅本机审计记录，绝不进入 `SafetyRejected` 持久化回执路径）；`OpenC2CommandEnvelope::validate_safety()` 同步保留该校验，保证离线签发与预检一致拦截。
   - `xdr-spool::Receipts::valid_id`、`Spool::session` / `Spool::save_session` 与 `xdr-appsec-ffi` 内部 `is_canonical_uuid` 统一委派给 `xdr_proto::is_canonical_non_nil_uuid`，彻底消除跨层口径漂移，并在启动时自动隔离旧版非规范 `session` 文件以平滑自愈。
   - `xdr-appsec-ffi` 在 `transport` 特性下（不影响 `--no-default-features` 与 `wasm32`）补齐远程控制模式 `state_dir` 显式非 UUID `agent_id` fail-closed、活跃 `ControlMode::Static` 持久化生成稳定 UUID `session.json`、`set_agent_id` 拒写内存-磁盘分裂身份，以及 `enroll`/`register` 在任何信任/策略写入前先行校验非空规范 UUID `agent_id`。
   - `target_agent_id` 保持通用安全标识符语义（不强制 UUID），以继续支持多级子 Master 的逻辑 `master_node_id` 及无 `state_dir` 的纯内存 RASP；`OpenC2Receipt` 反序列化保持宽松向后兼容。
2. **Tier 3 签发与预检闭环（`master/ctl`、`master/server`）**：
   - 修复 `master/ctl/src/lib.rs` 的 `command_sign`，缺省 `command_id` 改为生成标准小写 `Uuid::new_v4().to_string()`，并在签名前由 `validate_safety()` 拒收显式传入的非 UUID / 大写 / 全零 UUID。
   - `xdr-master` 的 `verify_openc2_command_preflight`（`POST /v1/admin/commands` 与子 Master 中继）自动继承 Tier 1 严格校验，在落盘 `rollouts.json` 前以 `400 Bad Request` 拒绝非 UUID `command_id`；`record_forwarded_command` 增设纵深校验，中继拒收输出诊断日志，且对升级前遗留于 `rollouts.json` 的非 UUID 滞留 `workload_isolation_commands` 显式告警清理并拒绝误报 `workload_isolated = true`。
3. **端侧可观测性与持久化回执 `agent_id` 准入门控（`xdr-appsec-ffi`、`xdr-ndr-sensor`、`xdr-agent`）**：
   - `xdr-appsec-ffi` 在 `AuthenticationFailed` 与 `reserve_receipt`/`finish_receipt`/`pending_receipts`/`acknowledge_receipt`/`reject_receipt` 返回 `Err` 时输出明确诊断日志，严格区分 `Ok(false)` 幂等跳过与 `Err(e)` 预留失败；启用持久化回执（`has_persistent_receipts() == true`）时，在 `enroll`/`register` 的任何信任/策略写入前校验非空规范小写非零 UUID `agent_id`。
   - `xdr-ndr-sensor` 新增 `DispatchOutcome::ReservationFailed(String)`，在 `SafetyRejected` 与正常指令路径严格区分 `DuplicateSkipped` 与 `ReservationFailed`（含 `Receipts::finish` 失败时禁止向外发送未持久化回执）并输出含 `command_id`/`agent_id` 的诊断日志；在静态/gRPC/HTTPS-JSON 准入路径先行校验规范小写非零 UUID `agent_id`（修复空 `agent_id` 导致 HTTPS-JSON 控制循环永久退出的缺陷）。
   - `xdr-agent` 将静态/gRPC/HTTPS-JSON（含 `404`/`405` 缓存回退）`agent_id` 校验收紧为 `is_canonical_non_nil_uuid`，在 `https_json_poll_once` 遇 `dispatch_dsse_envelope == false` 时中止本轮批处理避免重复撞满盘，补齐日志中的 `command_id`/`agent_id`，并修复 `record_safety_rejection` 在 `reserve` 或 `finish` 返回 `Err` 时不再向控制流发送未持久化回执。
4. **协议文档对齐（`docs/protocol.md`）**：明确记录 `command_id` 的规范小写非零 UUID 强制约束、非法 `command_id` 归入 `AuthenticationFailed` 以及持久化回执探针的 `agent_id` UUID 准入门控。

## Capabilities

### Modified Capabilities
- `control-and-delivery`：明确 OpenC2 `command_id` 规范小写非零 UUID 校验与 `AuthenticationFailed` 分类、持久化回执探针的规范 UUID `agent_id` 准入门控，以及 `Receipts::reserve` 失败可观测性（禁止与重复跳过混淆或静默吞错、禁止发送未持久化安全门控回执）。
- `master-control-and-correlation`：明确 `xdr-master` 预检在落盘 `rollouts.json` 前拦截非规范 UUID `command_id`，以及 `xdr-ctl command-sign` 默认生成规范小写 UUID v4 并前置拒绝非法 `command_id`。

## Impact

- **受影响组件**：`crates/xdr-proto`、`crates/xdr-spool`、`crates/xdr-appsec-ffi`、`planes/network/ndr-sensor`、`planes/host/agent`、`master/ctl`、`master/server`、`docs/protocol.md`。
- **线级协议与 ABI 影响**：零 Protobuf 字段变更（维持 `xdr.agent.v1`）、零 FFI TLV/BPF ABI 变更；属于将既定持久化回执与协议文档契约统一前置到 Tier 1 / Tier 3 预检的向后兼容安全加固（按 `docs/release.md` 递增补丁版 `v0.1.2`）。
- **测试夹具影响**：同步将若干单元测试中构造 `OpenC2CommandEnvelope` 的合成字符串（如 `"cmd-1"`）替换为规范小写非零 UUID，并新增跨 Tier 1/2/3 对抗回归测试。

## Coupled Surfaces Audit

| 核查维度 | 审计结论 |
| --- | --- |
| 协议与升级兼容性 | Protobuf `xdr.agent.v1` 与 `OpenC2Receipt` JSON DTO 反序列化完全兼容；`xdr-master` 启动加载既有 `rollouts.json` 不调用 `verify_openc2_command_preflight`，不会因历史记录启动失败；合法小写 UUID 指令 100% 兼容。 |
| 安全签名与零信任边界 | 保持先 Ed25519 `verify_strict` 后解析载荷顺序不变；非法 `command_id` 归入 `AuthenticationFailed` 且绝不落盘或回报未认证/不可追踪回执，杜绝路径穿越与大小写不敏感文件系统（APFS/NTFS）冲突。 |
| 跨平台（Linux / macOS / Windows / Wasm）对称性 | `is_canonical_non_nil_uuid` 为纯 ASCII 字节判定，零 `uuid`/C 依赖，完全兼容 `xdr-proto --no-default-features`、`wasm32-unknown-unknown`、Windows MinGW 与 Linux musl；强制小写 UUID 同步消除 macOS/Windows 文件名大小写碰撞。 |
| 内核 BPF 验证器边界 | 本变更不触碰 `planes/host/bpf/` 与 `xdr-lsm-policy` ABI，零 BPF 复杂度增量。 |
| 许可证纯洁性 | 100% 净室自写纯 Rust 校验逻辑，维持 Apache-2.0，零外部新增依赖。 |
| 离线与降级行为 | `static` 模式与纯内存无 `state_dir` RASP 保持完全可用；非持久化纯内存 RASP 仍允许自定义非 UUID `agent_id`；持久化回执满盘（`StorageFull`）或 IO 异常显式打印诊断并拒绝无占位执行，绝不静默降级或破坏幂等性。 |
