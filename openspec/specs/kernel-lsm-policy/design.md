# `kernel-lsm-policy` 架构设计权威文档

> **权威性声明**：本文档是 `kernel-lsm-policy`（内置单探针 CO-RE BPF-LSM 内核策略执行引擎、声明式 Selectors、有状态攻击链染色、双槽零空窗切换与探针内核自保护）能力面的架构与实现设计唯一权威（HOW）。线级协议字段定义以 `proto/xdr/agent/v1/agent.proto` 和 `docs/protocol.md` 为唯一权威。

## 1. 组件边界与模块拓扑

- `planes/host/bpf/include/xdr_bpf_common.h` & `planes/host/bpf/lsm/xdr_lsm.bpf.c`：H2 内核强阻断与自保护 CO-RE C 引擎（**Linux 5.17+ 可睡眠 `TASK_STORAGE` `BPF-LSM`**，与 H1 `4.18+` `xdr_telemetry.bpf.c` 正交分拆编译），通过 `BPF_MAP_TYPE_TASK_STORAGE`（`TASK_STATE`、`TASK_PARENT_BIN`、`TASK_SCRATCH`）与 `lsm/task_alloc` 消除可睡眠挂点抢占串话和 LRU 驱逐；
  - **可睡眠/非睡眠 Map 与 `bpf_loop` Verifier 严格隔离**：将 `NET_SETS_A/B`（`BPF_MAP_TYPE_LPM_TRIE`）与网络 CIDR/端口匹配彻底拆入独立非睡眠评估函数，仅由非睡眠 `SEC("lsm/socket_connect")`、`SEC("lsm/socket_bind")`、`SEC("lsm/socket_sendmsg")` 调用，保证所有可睡眠 `SEC("lsm.s/*")` 子程序调用图零 `LPM_TRIE` 重定位（规避 Linux 5.11–6.12 `check_map_prog_compatibility` 拒载）；`PATH_SETS_A/B` 与 `AUDIT_RATE` 采用预分配（无 `BPF_F_NO_PREALLOC`）且 `PATH_SETS` 查询键全量零填充 + NUL 结尾以兼容 Linux 5.17–6.0 可睡眠挂点；全挂点子句遍历、阶段一/二参数扫描（含覆盖 `MAX_ARG_STRLEN` 与空参数填充的 `256 KiB` 嵌套分块 `extract_committed_args` `bpf_loop` 及 `256` 参数 `stage_exec_args_step`）与紧上界 `(limit + 1) * plen` `args_contains_step` 统一采用 `bpf_loop` 有界回调；
  - **显式 `parentInContainer` 快照与 `bprm_committed_creds` 精准阶段二过滤**：`KernelClause` 偏移 34 复用填充位承载 `parent_container_filter`（总长保持 `584`B 零 ABI 漂移）；`lsm/task_alloc` 在派生瞬间快照 `parent_in_container` 至 `TASK_PARENT_BIN`（`CLONE_THREAD` 继承）防止双 fork 父进程退出绕过，`missing_hooks_degrade_reason` 在策略使用 `parentInContainer` 时要求 `task_alloc` 已挂载；`lsm_bprm_committed_creds` 通过 `eval_loop_ctx.required_action_flags = ACT_STRICT_ZERO_TOCTOU` 与 `args_op != STR_OP_NONE` 过滤非阶段二规则并在未 `SIGKILL` 时对称写回 `TASK_STATE`（经 RCU 同步至 `group_leader`）；
  - **Linux 6.2+ 可睡眠 RCU 读锁安全访问**：声明弱符号 kfunc `bpf_rcu_read_lock` / `bpf_rcu_read_unlock`（`__ksym __weak`），在 6.2+ 可睡眠 `SEC("lsm.s/*")` 路径中仅对 `task->group_leader` 解引用与 `bpf_task_storage_get` 加短暂 RCU 读锁（所有可睡眠 helper 严格位于锁外，非睡眠 `SEC("lsm/*")` 绝不调用）；
  - 完整覆盖 `file_ioctl`（IMA 探针）、`task_alloc`、`bprm_check_security`（放行后更新二进制身份）、`bprm_committed_creds`（双阶零 TOCTOU `matchArgs` `SIGKILL`）、`file_open`、`inode_unlink` / `inode_rename`（16 层逆向 `d_parent` 路径重建与源/目标/父目录四端自保护）、`socket_connect` / `socket_bind` / `socket_sendmsg`（含 `::ffff:0:0/96` IPv4 解包）、`file_mprotect`、`mmap_file`（RWX）、`task_fix_setuid`（`euid`/`suid`/`fsuid`）、`ptrace_access_check`、`task_kill`、`kernel_read_file`（`READING_MODULE == 2`）、`bpf`（按 BTF 参数个数动态选择 `<6.9` `lsm_bpf_protect_3` 或 `6.9+` `lsm_bpf_protect_4`）、`bpf_map`、`sb_mount` 与 `move_mount`；内置双槽规则表（`SPANS_A/B`、`CLAUSES_A/B`）、双槽集合索引（`NET_SETS_A/B` `LPM_TRIE`、`PATH_SETS_A/B` 预分配 `HASH`）、`PROTECTED_INODES`、`PROTECTED_BPF_{MAPS,PROGS,LINKS}` 与 2 MiB `LSM_EVENTS` 零拷贝环形缓冲（含预分配每任务 `AUDIT_RATE` 限流）。
- `crates/xdr-lsm-policy/src/abi.rs`：内核与用户态共享的 `#[repr(C)]` 结构体（`KernelConfig` 32B、`HookSpan` 8B、`ProtectedInode` 16B、`ProcStateEntry` 424B、`NetSetLpmKey` 24B、`PathSetKey` 136B、`KernelClause` 584B、`LsmAuditEvent` 368B），由编译期静态 `size_of`/`align_of`/`offset_of!`、C 端 `_Static_assert` 与自动化 LLVM `clang -target bpfel -Werror` 单测三重锁死（Linux 可选 `aya-pod` 特性实现 `aya::Pod`）。
- `crates/xdr-lsm-policy/src/model.rs`：声明式 `LsmPolicy` 领域模型，支持 `matchArgs`（含 `Contains`/`NotContains` 与 `strictZeroToctou`）、`networkSets`/`pathSets` 命名集合、`memory_exec`/`cred_escalate`/`socket_sendmsg`、`protectBpf`/`protectMounts` 自保护标志与三档防护模式。
- `crates/xdr-lsm-policy/src/compiler.rs`：防自锁静态安全编译器（Agent 与控制面 `master/` 共用），除拦截宽泛系统路径/全网段封禁与负向多值歧义外，内置 merged-`/usr` 与 multiarch 动态链接器/C 运行时库保护探针（`/usr/lib/libc.so.6`、`/usr/lib64/libc.so.6`、`/lib/x86_64-linux-gnu/libc.so.6`、`/usr/lib/x86_64-linux-gnu/libc.so.6`、`/lib/aarch64-linux-gnu/libc.so.6`、`/usr/lib/aarch64-linux-gnu/libc.so.6`、`/lib64/ld-linux-x86-64.so.2`、`/usr/lib64/ld-linux-x86-64.so.2`、`/lib/ld-linux-aarch64.so.1`、`/etc/ld.so.cache` 与 `/usr/sbin/sshd`）、通过 `compile_with_protected_exes` 保护探针自身路径，严格拦截未限定正向上下文/进程/目标对象（如裸 `parentInContainer`、`inContainer=false` 或空 CIDR `matchNetwork`）的宿主机阻断策略，并对 `memory_exec` 与 `cred_escalate` 阻断规则同步强制要求正向作用域收敛（防止误杀合法 JIT 运行时或锁死 `sudo`/`su`/`sshd`/容器运行时）；同时编译双槽 `NetSetLpmKey` / `PathSetKey`（单集合最高 8,192 项）。
- `crates/xdr-lsm-policy/src/evaluator.rs`：与内核 C 逐字节语义对齐的纯 Rust 有状态策略仿真器（`PolicySimulator`，支持双槽集合、`parentInContainer`、`matchArgs`、`evaluate_committed_creds` 阶段二精准过滤与非强杀状态写回、双栈 IPv4-in-IPv6 归一化、放行后身份提交以及与 `lsm_task_alloc` 1:1 对齐的 `followChildren` 状态继承门控）及 `LsmAuditEvent -> AgentEvent`（`Priority::Critical`）转换器。
- `planes/host/agent/src/policy/{linux.rs, mod.rs}`：Linux Aya 单实例常驻挂载器（强制校验内核版本 `>= 5.17` 满足可睡眠 `TASK_STORAGE` 门控、`< 5.17` 如实降级 `unavailable`，双槽规则与双槽 `LpmTrie`/`HashMap` 集合同步刷写、登记自身 `PROTECTED_BPF_{MAPS,PROGS,LINKS}` ID、优雅降级可选新挂点、在 `dispatch_audit_event` 回填 `process_identity::current(ev.pid)` `process_guid`），内置覆盖 `x86` 与 `arm64` 双架构且追踪直接调用与三种 `BPF_PSEUDO_FUNC` 回调编码（具名符号、`.text` 字节偏移、同节 `LD_IMM64`）的静态 ELF 调用图门禁测试，以及面向未来 macOS ESF / Windows Minifilter 的 `KernelBackend` 扩展边界文档。

## 2. 核心架构与安全不变量

1. **只挂零 TOCTOU 的 LSM 安全决策点，绝不在系统调用入口读用户态指针**：所有路径、可执行映像、Inode 设备号与套接字目标地址均从内核已完成拷贝与路径解析的内核结构（`linux_binprm`、`file`、`dentry`、`inode`、`sockaddr`）读取，彻底免疫多线程并发改写用户态内存指针绕过。
2. **全进程唯一常驻 BPF-LSM 实例与零卸载双槽切换**：整个守护进程生命周期内仅挂载一次 `xdr_lsm.bpf.o`，同时服务声明式 `LsmPolicy` 与 `BLOCK_EXECUTION` IMA 摘要阻断；任何在线策略更新只刷写非活跃槽位并单次原子翻转 `ACTIVE_CFG[0].active_bank`，严禁 `detach + attach` 产生微秒级漏防窗口或触碰 x86-64 trampoline 36 程序硬上限。
3. **零抢占竞态与有界 Verifier 收敛**：可睡眠挂点与进程状态全部绑定至 `BPF_MAP_TYPE_TASK_STORAGE`（彻底规避同 CPU 任务抢占导致的 `PERCPU_ARRAY` 串话）；`NET_SETS_{A,B}`（`LPM_TRIE`）严格隔离于非睡眠 `SEC("lsm/socket_*")` 子调用图，可睡眠 `SEC("lsm.s/*")` 仅在 Linux 6.2+ 经弱符号 `bpf_rcu_read_lock`/`bpf_rcu_read_unlock` 短暂保护 `task->group_leader` 读取，且 `PATH_SETS_{A,B}`/`AUDIT_RATE` 采用预分配；每个挂载点最多线性扫描 `MAX_SCAN_PER_HOOK = 32` 条定长子句，逆向 `d_parent` 最多 16 跳，所有下标经位掩码收敛，确保在 Linux 5.17+（至 6.12+）各发行版内核 Verifier 上 100% 确定性通过（`< 5.17` 内核诚实降级上报 `unavailable`）。
4. **防自锁双保险（编译期静态门禁 + 内核态 `agent_tgid` 豁免）**：用户态编译器静态拒绝无上下文收敛的全局系统目录/Shell/全网阻断策略；内核 `evaluate_hook` 对 `pid == cfg.agent_tgid` 无条件豁免业务阻断规则，确保控制信道、自动升级与取证动作永不自锁。
5. **诚实降级不虚报**：在未启用 `CONFIG_BPF_LSM` 的内核或非 Linux 平台上，控制器必须如实将 `protectionMode` 报告为 `unavailable`（且 `lsmKernelAttached = false`），严禁假装 `enforcing` 已生效误导安全运营。

## 3. 关键架构决策

- **对 Cilium Tetragon 做“20% 黄金内核精炼移植，80% 动态反射包袱果断舍弃”**：完整吸纳 Tetragon 最具实战价值的 `BPF_PROG_TYPE_LSM` 同步阻断、多维 `[Selector1 OR Selector2]` 声明式匹配、`followChildren` 进程树继承与 v1.8 `UpdateState`/`matchState` 跨调用有状态阻断；明确拒绝移植任意内核私有函数 `generic_kprobe` 动态 BTF 偏移反射与尾调用代码生成，使内核引擎体积保持在百余 KB 级、跨内核版本零崩溃风险，且用户态保持 100% 纯净 `Apache-2.0` Rust 代码库。
- **双槽静态定长数组（`CLAUSES_A` / `CLAUSES_B`）替代 Map-in-Map 动态替换**：部分旧版或加固内核对 `BPF_MAP_TYPE_ARRAY_OF_MAPS` 配合 `bpf_d_path` sleepable LSM 存在校验限制；采用两套预分配扁平 `BPF_MAP_TYPE_ARRAY` + 单元素 `ACTIVE_CFG` 槽位号原子切换，零动态内存分配、兼容全部 `BPF-LSM` 内核且保留 `PROC_STATE` 已染色血缘不丢失。
- **`task_kill` 自保护精准放行 PID 1 与自身线程**：在 `enforcing` 模式下拦截一切外部进程（包括被入侵的普通 root 进程）向 `xdr-agent` 发送信号，同时放行 `caller_tgid == 1`（`systemd` / `init` 服务管理器）与 Agent 自身，既防攻击者 `kill -9` 卸载探针，又不破坏系统正常关机与受控版本自升级。

## 4. 被拒方案对比

| 被拒方案 | 拒绝原因 |
| --- | --- |
| 同机并行部署 `xdr-agent` + 外部 Cilium Tetragon 双守护进程 | 双进程带来双倍进程树缓存、双套策略下发通道、Go GC 内存常驻开销（常达 150–300 MiB）与运维编排复杂度；单探针内置 CO-RE BPF-LSM 将常驻内存控制在十余 MiB 且共享同一签名控制流与高优 Spool。 |
| 移植 Tetragon 任意内核符号 `generic_kprobe` + 动态 BTF 参数提取 | 内核内部函数非稳定 ABI，跨发行版小版本极易失效，且在 `syscall_entry` 拦截文件路径存在天然用户态指针 TOCTOU 绕过漏洞。 |
| 策略更新时对单张规则 Map 先清空再逐条写入（或卸旧程序挂新程序） | 清空到写完之间的数毫秒窗口内主机处于裸奔态，高频并发调用会直接漏放；Dual-Bank 双槽切换将该空窗严格降为零。 |

## 5. 延期演进表（Deferred Evolution）

| 演进方向 | 当前上限（Ceiling） | 触发条件（Trigger） | 演进路径（Upgrade） |
| --- | --- | --- | --- |
| Windows 内核级同步微隔离与进程/文件实时阻断对标 | Windows 当前通过 `WDAC` 内容阻断 + `WFP` 防火墙封禁 + `4624 LogonId` 会话烙印与用户态响应覆盖 | Windows 服务器要求与 Linux `BPF-LSM` 对等的父子进程状态机同步拦截 | 引入签名 `Minifilter` + `PsSetCreateProcessNotifyRoutineEx` 轻量内核驱动或 eBPF-for-Windows 后端适配 `KernelBackend` |
| macOS 生产级 EndpointSecurity (ESF) 同步阻断 | macOS 当前保留仿真与开发测试路径 | 纳管生产 macOS 终端且具备 Apple ESF Entitlement | 沿 `KernelBackend` 边界接入 `ES_EVENT_TYPE_AUTH_*` 零分配快路径 |
