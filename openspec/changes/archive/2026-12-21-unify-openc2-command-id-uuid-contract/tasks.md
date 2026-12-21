# Tasks: 统一跨层 OpenC2 `command_id` 规范 UUID 契约与持久化回执可观测性

## 1. OpenSpec 提案与 Gate R1 审查
- [x] 1.1 编写 `proposal.md`、`design.md`、`tasks.md` 与 `control-and-delivery`、`master-control-and-correlation` Delta 规格并通过 `openspec validate --all`
- [x] 1.2 派遣独立只读对抗审查子代理执行 Gate R1 审查，合入全部有效设计补盲（`R1-H01`..`R1-L01`）并重新通过 `openspec validate --all`

## 2. Tier 1 单源校验与去重（`xdr-proto`、`xdr-spool`、`xdr-appsec-ffi`）
- [x] 2.1 在 `crates/xdr-proto/src/openc2.rs` 与 `lib.rs` 实现并导出零依赖 `is_canonical_non_nil_uuid` 与 `validate_command_id`（兼容 `--no-default-features` 与 `wasm32-unknown-unknown`）
- [x] 2.2 在 `crates/xdr-proto/src/trust.rs` 的 `open_openc2_command_detailed` 信封头阶段前置校验 `command_id` 并映射至 `OpenCommandError::AuthenticationFailed`
- [x] 2.3 在 `crates/xdr-spool/src/{receipts.rs,spool.rs}`（`Receipts::valid_id`、`Spool::session`、`Spool::save_session`）与 `crates/xdr-appsec-ffi/src/runtime.rs` 统一委派 `xdr_proto::is_canonical_non_nil_uuid`
- [x] 2.4 在 `crates/xdr-appsec-ffi/{Cargo.toml,src/runtime.rs,src/transport.rs}` 补齐：`AuthenticationFailed` 及 `reserve_receipt`/`finish_receipt`/`pending_receipts`/`acknowledge_receipt`/`reject_receipt` 诊断日志；`enroll`/`register` 在任何信任/策略写入前校验非空规范 UUID `agent_id`；`set_agent_id` 防内存-磁盘分裂；远程模式 `state_dir` 显式非 UUID fail-closed 与活跃 `ControlMode::Static` 持久化 UUID v4 `session.json`（`transport` 特性 `dep:uuid`）
- [x] 2.5 更新 `xdr-proto`、`xdr-appsec-ffi` 合成单测夹具并新增非 UUID/大写/全零 UUID、旧 session 隔离、持久化准入前置拦截、静默错误消除与等价性回归测试

## 3. Tier 2 端侧探针对齐（`xdr-ndr-sensor`、`xdr-agent`）
- [x] 3.1 在 `planes/network/ndr-sensor/src/{control.rs,pipeline.rs}` 新增 `DispatchOutcome::ReservationFailed(String)`，在 `SafetyRejected` 与正常分支严格分离 `DuplicateSkipped` 与 `ReservationFailed`（含 `finish` 失败禁发未持久化回执）并输出含 `command_id`/`agent_id` 的诊断日志；在静态/gRPC/HTTPS-JSON 准入前置校验规范 UUID `agent_id`（修复空 ID 致 HTTPS-JSON 循环退出）
- [x] 3.2 在 `planes/host/agent/src/main.rs` 将静态/gRPC/HTTPS-JSON（含 `404`/`405` 缓存回退）`agent_id` 校验收紧为 `is_canonical_non_nil_uuid`，修复 `record_safety_rejection` 在 `reserve` 或 `finish` 失败时不发送未持久化回执，在 `https_json_poll_once` 遇 `false` 时中止本轮批处理，补齐 `command_id`/`agent_id` 日志并新增回归测试

## 4. Tier 3 离线签名与 Master 预检对齐（`xdr-ctl`、`xdr-master`）
- [x] 4.1 修复 `master/ctl/src/lib.rs` `command_sign` 默认 `command_id` 为 `Uuid::new_v4().to_string()`，更新 `master/ctl/tests/ctl_integration.rs` 夹具并补齐默认 UUID 生成与非法 `command_id` 拒绝回归测试
- [x] 4.2 在 `master/server/src/{rollout.rs,state.rs}` 与 `master/server/tests/integration.rs` 补齐：`verify_openc2_command_preflight` 与 `POST /v1/admin/commands` 拒绝非 UUID/大写/全零 UUID（返回 `400` 且不写 `rollouts.json`）、`record_forwarded_command` 纵深校验、`handle_parent_downstream_envelope` 拒收日志及历史非 UUID 滞留隔离告警清理测试

## 5. 文档、Gate R2 审计、晋升归档与 `v0.1.2` 发布
- [x] 5.1 更新 `docs/protocol.md` 与 `docs/research/08-adversarial-reviews-and-remediations.md`（Round 12 审查台账）
- [x] 5.2 派遣全新独立只读对抗审查子代理执行 Gate R2 代码与测试审计，修复全部有效发现并补齐回归测试
- [x] 5.3 晋升 Delta 规格至 `openspec/specs/` 并归档变更，确认 `openspec validate --all` 通过且 `openspec/changes/` 清零
- [x] 5.4 按 `docs/release.md` 执行 7 处多语言清单 + 隔离 `.dylib`/`.node`/`.wasm` 重编、更新 `CHANGELOG.md`、完整通过 `AGENTS.md` §3 全部 8 项门禁与 `version` 自检并打不可变附注标签 `v0.1.2`
