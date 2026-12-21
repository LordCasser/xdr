## Context

1. **VFS Inode 复用竞态根因**：在 Linux `path_openat` 中，`open(O_CREAT | O_WRONLY)` 先在 `lookup_open -> vfs_create` 阶段向底层文件系统（如 ext4）分配新 inode 并链接目录项，再在 `vfs_open -> security_file_open` 阶段执行 `lsm_file_open`。当 `xdr-agent` 对受 `PROTECTED_INODES` 保护的文件执行 `rename(pending, target)` 或 `unlink(target)` 时，旧 inode 在 `vfs_rename`/`vfs_unlink` 完成时立即释放回 ext4 空闲池；若 `PROTECTED_INODES` 仍残留旧 `(s_dev, old_ino)`，同分区任意其他进程（如 `xdr-master` 写入 `.rollouts.json.<uuid>.tmp` 或 `xdr-ndr-sensor` 写入 `spool/pending`）在 `vfs_create` 复用到该 `ino` 后即会在 `lsm_file_open` 收到 `-EPERM` 并遗留 0 字节文件。同时，若用户态 `refresh_protected_inodes` 与并发文件变更未串行化，也可能把已被内核清理的旧 `ino` 重新插回 Map（zombie inode 重入）。
2. **隔离状态双向对账诉求**：`xdr-master` 管理接口 `GET /v1/admin/fleet` 与 `GET /v1/admin/routes` 需如实暴露探针当前已确认的隔离状态，以支持控制面或上层 SOC 在跨重启后完成精确状态对账，同时严禁将未执行的期望指令、乱序过期回执或非法跨层伪报误标为已隔离。

## Goals / Non-Goals

- **Goals**：
  - 在不牺牲 `temp + fsync + rename` 崩溃原子性的前提下，通过内核 VFS 钩子 + 用户态 `SELF_DEFENSE_FS_LOCK` 消除 `PROTECTED_INODES` 陈旧 inode 滞留窗口、并发 zombie inode 重入竞态与替换文件保护空窗；
  - 清除 `inode_keys_for_path` 的 glibc `raw_dev` 伪设备键污染，统一按内核 `super_block.s_dev` 编码并补齐 `isolation.nft`、`netblock.nft` 及 256 上限回执扫描；
  - 在主机 `Health` 快照新增防 ABA / 防未知误清的非阻塞 `"hostIsolated"`，并在 `xdr-master` `GET /v1/admin/fleet` / `GET /v1/admin/routes`（含 3+ 级级联）暴露探针确认的 `isolated` / `workload_isolated` / `host_isolated` / `isolation_reported`。
- **Non-Goals**：
  - 不将 `trust-state.json`、`lsm-policy.dsse.json`、`receipts/seen` 或 `session` 改为原地 `O_TRUNC` 覆写（避免断电损坏零信任状态）；
  - 不更改 `proto/xdr/agent/v1/agent.proto` 线格式、TLV `WIRE_VERSION` 或 `KernelClause` ABI 尺寸。

## Decisions

### 1. 内核零纳秒窗口 `PROTECTED_INODES` 维护（`xdr_bpf_common.h` + `xdr_lsm.bpf.c` + `policy/linux.rs`）
- **扁平 CO-RE `__i_nlink` 声明**：Linux 内核 `struct inode` 将 `i_nlink` 与 `__i_nlink` 置于匿名 `union` 中。`aya-obj` 的 BTF 重定位器（`match_member`）会递归穿透目标 `vmlinux` BTF 中的匿名联合体匹配非空具名字段，但对本地匿名联合体会因 `local_name == ""` 匹配失败。因此 `xdr_bpf_common.h` 中 `struct inode` MUST 以扁平字段声明 `u32 __i_nlink;`（并经 `[dev-dependencies] aya-obj = "0.2"` 新增双架构单测，构造含匿名联合体的模拟 `vmlinux` BTF 验证 `xdr_lsm.bpf.o` 重定位成功）。
- **无窗口同步时机、防错删与防 `-E2BIG` 失保**：
  - `lsm_inode_rename` 在 `planes/host/agent/src/policy/linux.rs` 中提升为 `required = true`（与 `lsm_inode_unlink` 对齐），并在 `load_and_attach()` 装载完成时即初始化 `ACTIVE_CFG[0].agent_tgid = std::process::id()`（避免 `execblock_linux` 先初始化常驻引擎时 `agent_tgid == 0`）；
  - 在 `lsm_inode_unlink` 与 `lsm_inode_rename` 中，MUST 严格保留 `if (previous != 0L) return clamp_lsm_ret(previous);` 在最前（确保前置 LSM 拒绝时不误删表项），随后在 `load_active_cfg(&cfg_snap)` 成功且 **`cfg_snap.agent_tgid != 0 && caller_tgid == cfg_snap.agent_tgid`** 时（**早于 `MODE_DISABLED` 提前返回**）执行同步维护，并在维护完成后直接 `return 0L`（跳过无意义的 16 层路径重建与规则求值）：
    - **所有 `bpf_probe_read_kernel` 强制判错 fail-closed**：读取 `i_ino`、`i_sb`、`s_dev`、`i_mode`、`__i_nlink` 任一返回 `< 0` 立即中止返回，严禁将零值误判为非目录或 `nlink <= 1` 而误删受保护目录/硬链接；
    - **`sync_protected_inode_on_agent_unlink(cfg, caller_tgid, ino)`**：仅当 `ino` 非目录（`(i_mode & XDR_S_IFMT) != XDR_S_IFDIR`）且 `__i_nlink <= 1` 时 `bpf_map_delete_elem(&PROTECTED_INODES, &key)`；
    - **`sync_protected_inode_on_agent_rename(cfg, caller_tgid, old_ino, new_ino)`**：仅当 `new_ino != NULL && new_ino != old_ino` 且 `new_key` 命中 `PROTECTED_INODES` 时操作：（1）优先执行 `bpf_map_update_elem(&PROTECTED_INODES, &old_key, &one, BPF_ANY)` 零空窗接力保护新文件（绝不因父目录受保护而把普通 `Spool` `.batch` 塞入 Map）；（2）若 `update` 因 Map 满（`-E2BIG`）返回 `< 0` 且 `new_ino` 满足 `!is_dir && __i_nlink <= 1`，则先 `delete(&new_key)` 腾出槽位再立即重试 `update(&old_key)`，杜绝替换新文件失保；（3）常规路径下若 `new_ino` 满足 `!is_dir && __i_nlink <= 1` 则 `delete(&new_key)`（自升级 `upgrade.rs` `hard_link(exe, exe.prev)` 后 `old_exe` 具有 `__i_nlink == 2`，被保留至下次升级 `unlink(exe.prev)` 时 `__i_nlink == 1` 再清理）。
  - **`RENAME_EXCHANGE` 不变量**：`xdr-agent` 永不对受保护文件发起 `RENAME_EXCHANGE`；非 Agent 进程发起时仍由 `check_inode_protected` 拦截。
- **容量与 1:1 仿真器对称**：将 `PROTECTED_INODES` `max_entries` 由 `512` 提升至 `1024`。`crates/xdr-lsm-policy/src/evaluator.rs` 在 `SimCall` 新增默认向后兼容字段 `source_inode: Option<ProtectedInode>`、`target_nlink: Option<u32>`（缺省视为 `1`）与 `target_is_dir: bool`，在 `PolicySimulator::evaluate` 中**早于 `MODE_DISABLED` 提前返回**镜像上述 `agent_tgid` 维护语义，并新增 `pub fn is_inode_protected(&self, key: ProtectedInode) -> bool`。

### 2. 用户态防 Zombie Inode 重入锁、全路径对齐与去伪设备键（`planes/host/agent`）
- **严格锁序 `SELF_DEFENSE_FS_LOCK -> engine_lock`（消除并发 Zombie Inode 重入）**：
  - 在 `planes/host/agent/src/policy/` 引入进程级 `SELF_DEFENSE_FS_LOCK: RwLock<()>`：
    - 所有 `xdr-agent` 受保护状态文件变更（`save_session`、`save_trust_state`、`save_bytes_atomic`、`execblock::save`、`isolate::save_state`/`clear_state`、`netblock::save`、`receipts.{reserve,finish,acknowledge,reject,pending}`）在原子替换/删除期间持有 `.read()` 锁（互不阻塞，且不影响普通 `Spool` `.batch` 写盘）；
    - `refresh_protected_inodes`（被 `apply_compiled`、`refresh_inodes_if_loaded`、`refresh_inodes_for_extra`、`refresh_existing_inodes_if_loaded` 调用）先获取 `.write()` 锁再获取 `engine_lock()`，覆盖全部路径元数据采集与 `PROTECTED_INODES` 差量增删，确保任意并发 `rename`/`unlink` 无法插队在 `stat` 与 `map.insert` 之间造成 zombie inode 重入。
  - `inode_keys_for_path` 改用 `open(O_PATH | O_NOFOLLOW)` + `fstat` 防符号链接替换 TOCTOU，并**仅**输出与内核 `super_block.s_dev` 精确一致的 `ProtectedInode { dev: kernel_s_dev, ino }`（移除冗余 glibc `raw_dev` 双写）。
- **全路径刷新、安全临时文件与边界说明**：
  - `collect_protected_paths` 增补 `/etc/xdr/isolation.nft` 与 `/etc/xdr/netblock.nft`，并将 `receipts_dir` 扫描上限由 `64` 提升至 `256`（对齐 `Receipts::MAX_RECORDS`）；
  - `isolate_linux::save_state` 与 `netblock::save` 加固为 `O_NOFOLLOW` + 唯一 UUID `create_new(true)` 临时文件后原子 `rename`；
  - `apply_compiled` 将 `refresh_protected_inodes` 移至 `BANK_SWAP_QUIESCE` 休眠之前执行；
  - 在 `main.rs` 全部 `save_session`、`save_trust_state`、`run_static_mode` 静态会话初始化、`record_safety_rejection`、`receipts.{reserve,finish}`、`IsolateHost`/`UnisolateHost`、`BlockNetwork`/`UnblockNetwork` 后调用全量 `policy_ctl.refresh_self_defense_inodes()`；在 `delivery.rs` `receipts.{acknowledge,reject,pending}`（含异地回执移入隔离区）后调用 `refresh_loaded_self_defense_inodes()`。
  - 说明：`Spool::retire_identity()` 在 `main.rs` 调用后进程立即退出并卸载全部 BPF 句柄，无需额外刷新。

### 3. 主机防 ABA/防误清 `Health.hostIsolated` 与 Master 多级确认隔离态透出
- **主机侧防 ABA、防 `TableState::Unknown` 误清的非阻塞缓存**：
  - `respond::host_isolation_state() -> Option<bool>` 在 Linux 将 `TableState::Present => Some(true)`、`TableState::Absent => Some(false)`、`TableState::Unknown => None`（Windows 引擎打开失败及非支持平台返回 `None`/`Some(false)`），超时或 `None` 时**保留**上次已知 `host_isolated` 状态，绝不因 `nft` 瞬时超时误报为未隔离（若 `IsolateHost`/`UnisolateHost` 刚执行成功而探测返回 `None`，按指令终态 `true`/`false` 兜底）；
  - `Health` 内部维护单调 `generation: u64` 与单飞刷新门控（并与 `status.rs` 共享或同步同一状态源避免双倍 `nft` 子进程）：启动 `restore_isolation` 后及 `IsolateHost`/`UnisolateHost` 完成后（**早于** `receipts.finish` 与 `stream.send(result)`）递增 `generation` 并强制刷新，任何携带旧 `generation` 完成的在途周期探测一律丢弃不覆盖新值；
  - `Health::Snapshot` 输出 `"hostIsolated": bool`，仅在 `health::report` 与 `https-json` 外层循环调用异步 `refresh_host_isolated().await`，绝不在 `snapshot_json()` 或 `https_json_poll_once()` 中同步阻塞。
- **Master 统一规范化器、防乱序回执覆写与 3+ 级级联闭合**：
  - 在 `master/server` 提供统一纯函数 `normalize_layer_isolation(layer: ProbeLayer, workload_isolated: bool, host_isolated: bool, isolation_reported: bool) -> (bool, bool, bool, bool)`：
    - `!isolation_reported` -> `(false, false, false, false)`；
    - `ProbeLayer::Application` -> `(workload_isolated, workload_isolated, false, true)`；
    - `ProbeLayer::Host` -> `(host_isolated, false, host_isolated, true)`；
    - `ProbeLayer::Master | ProbeLayer::Network | ProbeLayer::Cloud | ProbeLayer::Unspecified` -> `(false, false, false, false)`（严格 fail-closed）。
  - `ParsedHealthUpdate` 仅通过 `.as_bool()` 严格解析 `"workloadIsolated"`/`"workload_isolated"` 与 `"hostIsolated"`/`"host_isolated"`；不匹配探针层级的字段或非布尔值一律忽略且**绝不**置 `isolation_reported = true`。
  - `FleetRegistry::register` 在同层重连时保留既有内存 `ProbeRecord` 隔离态（注：`RaspRuntime` 内存隔离态在应用进程重启后归零并由首条心跳立即纠偏）；当 `existing.probe_layer != input.probe_layer` 时强制重置 `(isolated, workload_isolated, host_isolated, isolation_reported)` 为 `false` 且清零 `last_isolation_cmd_dispatched_ms`；Master 重启后新建 `ProbeRecord` 初始 `isolation_reported = false` 直至首条权威心跳或 `Succeeded` 回执到达。
  - `RolloutManager::record_receipt` 先检查 `if cmd.terminal_receipt.is_some()` 幂等短路不覆写既有回执且不重复产生隔离状态迁移；仅当 `receipt.status == OpenC2ReceiptStatus::Succeeded` 时在清空 `cmd.dsse.payload` 前精确解析 5 种合法目标组合：
    - `(Contain, OpenC2Target::Device { .. })` -> `Host(true)`，`(Allow, OpenC2Target::Device { .. })` -> `Host(false)`；
    - `(Contain, OpenC2Target::XdrWorkload { .. })` -> `Workload(true)`，`(Allow, OpenC2Target::XdrWorkload { .. })` -> `Workload(false)`，`(Set, OpenC2Target::XdrWorkload { isolated })` -> `Workload(*isolated)`；
    并附带 `cmd.dispatched_at_ms`。`ProbeRecord` 与 `SubtreeRouteEntry` 均维护 `#[serde(skip)] last_isolation_cmd_dispatched_ms: u64`，忽略 `cmd_dispatched_at_ms < last_isolation_cmd_dispatched_ms` 的迟到旧回执防状态回滚（后续实时 `Health` 心跳始终保持权威）。
  - 锁序与多级传播：`MasterState::handle_receipt` 释放 `rollout` 锁后按严格 `fleet -> cascade` 顺序更新直连 `ProbeRecord` 或归属 `route.via_child_master_id == direct_sender` 的下游 `SubtreeRouteEntry` 并触发 `subtree_dirty_notify`；`handle_health_or_poll` 差值检测、`update_subtree_report_tracked` 变更检测以及 `build_subtree_summary` 的**直连与传递双循环**均完整覆盖并经 `normalize_layer_isolation` 清洗全部 4 个字段，彻底消除 3+ 级丢失与子 Master 跨层伪报。

## Risks / Trade-offs

- **风险**：若内核 `vfs_unlink`/`vfs_rename` 在 `security_inode_*` 放行后因底层磁盘 I/O 错误（`EIO`/`EROFS`）失败，被摘除的 `PROTECTED_INODES` 表项可能短暂缺失。
  - **缓解**：父目录（如 `/var/lib/xdr/agent`、`/etc/xdr`）仍受 `PROTECTED_INODES` 保护阻止外部删除/重命名，且用户态随后在 `SELF_DEFENSE_FS_LOCK` 保护下执行 `refresh_self_defense_inodes()` 兜底同步。
- **风险**：多级级联场景下，子 Master 中继旧版本（不含 `isolation_reported`）摘要时默认反序列化为 `false`。
  - **缓解**：所有新增字段采用 `#[serde(default)]`，保持新旧节点平滑互通。
