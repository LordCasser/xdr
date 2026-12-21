## 1. OpenSpec & Gate R1
- [x] 1.1 完成 `proposal.md`、`design.md`、`tasks.md` 及三份 delta `spec.md` 并通过 `openspec validate --all`
- [x] 1.2 派遣独立只读审查子代理完成 Gate R1，合入全部有效意见（`C1`、`C2`、`H1..H5`、`M1..M2`、`L1`）并复验 `openspec validate --all`

## 2. 内核 BPF-LSM 与 Tier 1 仿真器（`[Bug-1]` & `[Bug-2]`）
- [x] 2.1 在 `planes/host/bpf/include/xdr_bpf_common.h` 添加 `XDR_S_IFMT`、`XDR_S_IFDIR` 与扁平 `u32 __i_nlink;`
- [x] 2.2 在 `planes/host/bpf/lsm/xdr_lsm.bpf.c` 扩容 `PROTECTED_INODES` 至 `1024`，实现带 `bpf_probe_read_kernel` 判错、`-E2BIG` 先删后重试与 `agent_tgid` 零窗口维护及早返优化的 `lsm_inode_unlink` / `lsm_inode_rename`
- [x] 2.3 在 `crates/xdr-lsm-policy/src/evaluator.rs` 于 `MODE_DISABLED` 早返前 1:1 镜像 `agent_tgid` `PROTECTED_INODES` 生命周期、新增 `is_inode_protected` 并补充回归单测

## 3. Host Agent 用户态防 Zombie 锁、全路径对齐与 `Health.hostIsolated`
- [x] 3.1 `planes/host/agent/Cargo.toml` 新增 `[dev-dependencies] aya-obj = "0.2"`；`src/policy/{mod.rs,linux.rs}` 引入 `SELF_DEFENSE_FS_LOCK`（严格 `SELF_DEFENSE_FS_LOCK -> engine_lock` 锁序）、`O_PATH|O_NOFOLLOW` + `kernel_s_dev` 单键登记、提升 `lsm_inode_rename` 为 `required = true`、在 `load_and_attach` 预置 `ACTIVE_CFG[0].agent_tgid`、在 `BANK_SWAP_QUIESCE` 前刷新、增补 `isolation.nft`/`netblock.nft` 与 `256` 回执上限，并新增 `aya-obj` 匿名联合体 `__i_nlink` CO-RE 双架构重定位与并发压测单测
- [x] 3.2 `planes/host/agent/src/respond/{mod.rs,linux/isolate_linux.rs,windows/isolate_windows.rs,common/isolate_unsupported.rs,common/netblock.rs}` 实现 `host_isolation_state() -> Option<bool>`（防 `Unknown` 误清）并加固 `isolation.nft`/`netblock.nft` 为 `O_NOFOLLOW` + 唯一 `create_new` 临时文件 + 持读锁写入
- [x] 3.3 `planes/host/agent/src/runtime/{health.rs,status.rs,delivery.rs}` 与 `src/main.rs` 实现带单调 `generation` 防 ABA 的非阻塞 `Health.hostIsolated`（在 `receipts.finish`/`stream.send` 前刷新）、补齐全路径（含 `run_static_mode`、`record_safety_rejection`、`BlockNetwork`/`UnblockNetwork`、`receipts.pending` 异地隔离）自保护刷新与持读锁保护并补充单测

## 4. `xdr-master` 探针确认隔离态与 3+ 级级联路由透出（`[Enhancement-3]`）
- [x] 4.1 `master/server/src/fleet.rs` 实现统一 `normalize_layer_isolation`，扩展 `ProbeRecord`（含跨层重注清零与 `last_isolation_cmd_dispatched_ms`）与 `ParsedHealthUpdate`（严格 `.as_bool()` 及 `ProbeLayer` 门控）
- [x] 4.2 `master/server/src/rollout.rs` 在 `record_receipt` 增加 `terminal_receipt.is_some()` 幂等防覆写，并在清空 `dsse.payload` 前精确解析 `Device` / `XdrWorkload` `Succeeded` 迁移状态与单调持久化 `last_dispatch_order` / `last_isolation_cmd_order`
- [x] 4.3 `master/server/src/{cascade.rs,state.rs}` 完成 `GET /v1/admin/fleet`、`GET /v1/admin/routes` 透出、`build_subtree_summary` 双循环与 `update_subtree_report_tracked` 清洗+变更检测及 `handle_receipt` 严格 `fleet -> cascade` 锁序直连/下游更新，并补充单元与 3 级集成测试

## 5. 文档、Gate R2 与 `v0.1.4` 锁步发布
- [x] 5.1 更新 `docs/protocol.md` 与 `docs/architecture.md`
- [x] 5.2 派遣全新独立只读审查子代理完成 Gate R2 审计、闭环全部有效发现（10/10）并写入 `docs/research/08-adversarial-reviews-and-remediations.md` Round 14
- [x] 5.3 晋升三份规格、归档变更、提交功能提交、完成 `v0.1.4` 锁步改版与三路 FFI 重编、通过全仓 8 项门禁与 `version` 自检并打不可变附注 Tag `v0.1.4`
