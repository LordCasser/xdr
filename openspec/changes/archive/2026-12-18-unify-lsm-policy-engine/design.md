# Technical Design: 单探针统一 CO-RE BPF-LSM 与声明式策略引擎

## 1. Tetragon 核心架构取舍（精炼 20% 黄金内核，摒弃 80% 动态反射包袱）

| Tetragon 机制 | SkyXDR 决策 | 工程依据 |
| --- | --- | --- |
| `BPF_PROG_TYPE_LSM` 内核安全决策点同步返回 `-EPERM` / `bpf_send_signal(SIGKILL)` | **完整吸收并强化** | 在内核对象消费前做访问控制，彻底免疫 `syscall_entry` 用户态内存指针改写（TOCTOU）。 |
| `Selectors`（多 Selector 间 OR，单 Selector 内 `matchBinaries` / `matchParentBinaries` / `matchPaths` / `matchNetwork` / `matchProcess` 间 AND） | **完整吸收** | 贴合安全运营直觉（如“仅禁止容器内由 Web 进程派生的子进程向公网发起连接或读取 `/etc/shadow`”）。 |
| Tetragon v1.8 有状态策略（`UpdateState` + `matchState`）与 `followChildren` 进程树染色 | **完整吸收** | 支持跨系统调用多阶段 IOA 实时阻断（例：阶段 1 异常父子进程执行给进程树打标 `state=1`，阶段 2 该进程树读写敏感凭据或外连立即同步阻断）。 |
| 双缓冲零空窗原子策略热切换（避免卸旧挂新期间出现防护真空） | **完整实现（Dual-Bank Map Flip）** | 解决 Tetragon `--persist-grpc-policies` 重载与 Shirudo `delete+add` 切换空窗痛点。 |
| 任意内核函数 `generic_kprobe` / `uprobe` 动态 BTF 偏移反射与尾调用链生成 | **明确拒绝移植** | 内核私有函数签名随小版本频繁变动，且任意符号覆写极易导致业务或内核崩溃；固定 LSM 语义契约稳定且完全覆盖主机 HIPS 阻断场景。 |

## 2. 内核与用户态共享 ABI 及双槽零空窗切换（`src/policy/abi.rs` <-> `lsm/skyxdr_lsm.bpf.c`）

1. **8 类固定 LSM Hook 编号（`HookPoint`）**：
   - `1 = ProcessExec` (`lsm.s/bprm_check_security`)
   - `2 = FileOpen` (`lsm.s/file_open`)
   - `3 = FileUnlink` (`lsm/inode_unlink`)
   - `4 = FileRename` (`lsm/inode_rename`)
   - `5 = SocketConnect` (`lsm/socket_connect`)
   - `6 = SocketBind` (`lsm/socket_bind`)
   - `7 = Ptrace` (`lsm/ptrace_access_check`)
   - `8 = KernelModuleLoad` (`lsm.s/kernel_read_file`)
2. **双槽（Bank 0 / Bank 1）无锁原子热更新协议**：
   - 内核维护两套对称规则数组：`CLAUSES_A` / `CLAUSES_B`（`BPF_MAP_TYPE_ARRAY`，各 256 项 `KernelClause`）与 `SPANS_A` / `SPANS_B`（各 16 项 `HookSpan { start, count }`），以及单元素全局控制表 `ACTIVE_CFG`（含 `active_bank: 0|1`、`protection_mode: 0|1|2`、`policy_version: u64`、`agent_tgid: u32`、`self_defense_flags: u32`）。
   - 用户态执行 `APPLY_POLICY` 时：先在离线槽 `inactive = 1 - active_bank` 完整写入新编译的 `KernelClause` 与 `HookSpan`，全部校验写入成功后，通过单次原子 `ACTIVE_CFG.set(0, new_cfg)` 翻转 `active_bank`。正在执行中的内核钩子要么读完旧槽、要么读完新槽，绝不存在半成品规则或空策略窗口。
3. **三档防护模式在内核态的精确语义**：
   - `ObserveOnly (0)`：完整跑完选择器匹配与状态机染色，向 `LSM_EVENTS` `RingBuf` 发出 `would_block = 1` 的审计事件，但钩子固定返回 `0` 放行。
   - `Compatible (1)`：对阻断规则同步返回负错误码（默认 `-EPERM`），但将激进的 `Sigkill` 降级为仅拒绝本次系统调用（`-EPERM`），避免误杀多租户共享工作进程。
   - `Enforcing (2)`：完整执行同步错误码拦截、`bpf_send_signal(9)` 进程终止与探针全套自保护（拦截针对 `agent_tgid` 的 `task_kill`/`ptrace` 及针对 `PROTECTED_INODES` 的非自身写入/删除/重命名）。

## 3. 防自锁编译门禁（Anti-Self-Lockout Compiler Guards）

`src/policy/compiler.rs` 在将 `LsmPolicy` 编译下发内核前强制执行三道安全静态检查：
1. **关键系统基线保护**：若一条阻断规则（`Override` / `Sigkill`）作用于 `ProcessExec` 或 `FileOpen(EXEC)`，且既无 `matchParentBinaries`、无 `inContainer=true`、无 `requiredState`，却试图前缀/精确封禁 `/`、`/usr`、`/lib`、`/bin/sh`、`/sbin/init`、`/usr/lib/systemd/systemd`，编译器直接拒绝并报错，杜绝一条误配规则锁死整机。
2. **控制通道免死金牌**：若 `SocketConnect` 阻断规则包含覆盖全网段（`0.0.0.0/0` 或 `::/0`）的无限定阻断，必须声明进程/状态限定条件，且内核层对 `tgid == agent_tgid` 无条件放行一切文件读取与控制面外连，确保管理通道永不自锁。
3. **单 Hook 有界验证器预算**：每个 Hook 展开后的编译子句上限为 `32` 条（全局单槽上限 `256` 条），超限时编译器明确返回容量诊断错误，保证 BPF Verifier 在所有 Linux 5.7+ 内核上 100% 确定性通过。
