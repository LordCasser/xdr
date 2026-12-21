## Purpose

定义 XDR 单探针内置 CO-RE BPF-LSM 内核策略执行引擎、声明式选择器（Selectors）与跨系统调用有状态阻断、双槽零空窗原子热切换、三档防护模式以及探针内核级自保护的行为契约。

## Requirements

### Requirement: 固定安全决策挂点的同步零 TOCTOU 内核强制执行

系统 SHALL 在启用 `BPF-LSM` 的 Linux 主机上通过单一内置内核策略引擎提供覆盖进程执行（`bprm_check_security`）、敏感文件打开/删除/重命名（`file_open`、`inode_unlink`、`inode_rename`）、套接字外连与绑定（`socket_connect`、`socket_bind`）、进程调试与信号发送（`ptrace_access_check`、`task_kill`）及内核模块文件读取（`kernel_read_file`）的同步安全访问控制，彻底取代同机外部双 eBPF 阻断探针。所有文件路径与二进制映像判定 MUST 基于内核已解析的内核对象（如 `struct file` / `struct dentry` / `struct inode`）而非用户态系统调用入口原始指针，从根源消除用户态指针并发篡改（TOCTOU）绕过。当主机内核未开启 `BPF-LSM` 时，系统 MUST 自动回退至降级报告态并在健康快照中如实披露，SHALL NOT 崩溃或虚报内核阻断已生效。

#### Scenario: 进程读取受保护凭据文件在内核安全检查点被同步拒绝

- **WHEN** 处于 `enforcing` 或 `compatible` 模式的节点已加载禁止非授权程序读取 `/etc/shadow` 的 `FileOpen` 策略，某非白名单进程发起打开该文件的系统调用
- **THEN** 内核 `file_open` LSM 钩子在返回文件描述符前直接同步返回权限拒绝错误码（如 `-EPERM` 或 `-EACCES`），调用方无法获取句柄，且系统立即生成一条携带规则 ID 与目标路径的 `Critical` 级阻断事件

#### Scenario: 宿主机未启用 BPF-LSM 时如实降级上报

- **WHEN** Agent 启动于未开启 `CONFIG_BPF_LSM` 的旧版 Linux 内核或非 Linux 平台并收到 `enforcing` 策略
- **THEN** Agent 保持遥测采集与用户态响应正常在线，不伪装成 `enforcing` 已激活，而是在回执与健康快照中将 `protectionMode` 报告为 `unavailable`、`lsmKernelAttached=false` 并附带降级原因

### Requirement: 声明式多维选择器（Selectors）与跨调用有状态策略评估

系统 SHALL 支持声明式策略规则模型：每条规则绑定指定 LSM 挂点并包含一组选择器（多个选择器之间为逻辑 `OR`，单个选择器内部各匹配条件为逻辑 `AND`），支持按当前进程二进制路径（精确、前缀、后缀及反向排除，可选开启 `followChildren` 向后代进程传播匹配标签）、父进程二进制路径、目标文件路径与访问掩码（读/写/追加/执行/删除/重命名）、网络目标 IPv4/IPv6 CIDR 与端口协议、进程 UID/当前容器命名空间（`inContainer`）/父进程容器命名空间（`parentInContainer`）/SUID 提权属性以及进程运行时状态变量（`matchState`）进行内核态过滤；命中后支持执行仅上报（`Post`）、同步错误码拒绝（`Override`）、同步拒绝并终止进程（`Sigkill`）以及更新当前进程状态变量（`UpdateState` `Set`/`Delete`）动作。`parentInContainer` MUST 在策略模型、静态编译器、用户态 1:1 `PolicySimulator` 与内核 `xdr_lsm.bpf.c` 之间保持完全对称求值（复用 `KernelClause` 偏移 34 既有填充字节，零 ABI 尺寸变动；内核在 `lsm/task_alloc` 快照父进程容器命名空间状态至 `TASK_PARENT_BIN` 防止双 fork 父进程退出逃逸，且策略启用 `parentInContainer` 时要求 `task_alloc` 挂点就绪否则上报降级），SHALL NOT 在 `inContainer=true` 中隐藏未经声明的隐式父进程命名空间过滤，亦 SHALL NOT 因 `parentInContainer` 放宽宿主机防自锁门禁。

#### Scenario: 跨系统调用多步攻击链有状态实时阻断

- **WHEN** 策略配置规则 1 在容器内 Web 服务进程派生 Shell 子进程（`ProcessExec`）时执行 `Post` 并设置进程状态 `UpdateState(Set=1)`（且开启 `followChildren` 向子孙继承），规则 2 对携带 `matchState(Equal=1)` 的进程发起任意非私网 `SocketConnect` 或敏感凭据 `FileOpen` 执行 `Override(-EPERM)` + `Sigkill`
- **THEN** 正常 Web 服务自身发起网络连接不受影响，但一旦其派生的已染色子进程树尝试发起公网外连或读取凭据，内核当场同步拒绝该系统调用并终止违规进程

#### Scenario: 跨系统调用多步攻击链有状态实时阻断并显式区分容器 PID 1 入口与容器内派生 Shell

- **WHEN** 策略配置规则 1 在容器内派生进程（`ProcessExec`，`inContainer=true` 且显式 `parentInContainer=true`）执行 `/bin/sh` 时执行 `Post` 并设置进程状态 `UpdateState(Set=1)`（开启 `followChildren`），规则 2 对携带 `matchState(Equal=1)` 的进程发起公网 `SocketConnect` 执行 `Override(-EPERM)` + `Sigkill`
- **THEN** 宿主机 `containerd-shim` 拉起的容器 PID 1 `/bin/sh` 入口脚本（`parentInContainer=false`）不会被误染色；但容器内业务进程派生 `/bin/sh` 后被精准染色并在公网外连时当场阻断，且用户态 1:1 `PolicySimulator` 产出与内核完全一致的判定结论

### Requirement: 双槽（Dual-Bank）零防护空窗原子策略热切换

系统在运行期更新内核 LSM 策略时，SHALL NOT 卸载或重新挂载已附着的 BPF-LSM 内核程序，且 SHALL NOT 出现“旧规则已清空、新规则尚未装完”的防护真空窗口。系统 MUST 先将新版本策略完整编译并写入内核非活跃策略槽位（Inactive Bank），待全部子句与索引写入校验成功后，再通过单次原子控制字翻转激活新槽位，并完整保留既有进程的 `PROC_STATE` 运行时染色上下文。

#### Scenario: 高频业务访问期间在线热更新策略无漏放空窗

- **WHEN** 节点正处于 `enforcing` 模式持续拦截违规访问，控制面下发新版本策略新增一条文件保护规则并保留既有阻断规则
- **THEN** 切换全过程中既有阻断规则与已染色进程状态无一微秒失效，新槽位原子翻转后新旧规则同步生效，且 BPF-LSM 挂载句柄保持原实例不重挂

### Requirement: 三档防护运行模式（`observe_only` / `compatible` / `enforcing`）

系统 SHALL 支持与控制面严格对齐的三档防护运行模式：
1. `observe_only`：完整评估所有选择器与状态转移并输出标记 `enforcement_action="would_block"` 的审计事件，但所有阻断动作一律不拦截业务系统调用（固定返回 `0` 放行）；
2. `compatible`：对命中 `Override` 或 `Sigkill` 的违规调用同步返回拒绝错误码阻断该次危险动作，但抑制内核态 `SIGKILL` 强杀以免误终止多租户共享业务宿主进程；
3. `enforcing`：完整执行同步错误码拒绝、命中 `Sigkill` 规则时的内核态进程终止以及探针全套内核自保护。

#### Scenario: 灰度试运行模式只记拟阻断审计不中断业务

- **WHEN** 策略以 `observe_only` 模式发布，某业务进程触发了配置为 `Override` 或 `Sigkill` 的规则
- **THEN** 业务进程的系统调用正常成功返回，同时 Agent 上报携带规则 ID、`protection_mode="observe_only"` 与 `enforcement_action="would_block"` 的 `Critical` 级审计事件供平台核验误报率

### Requirement: 防自锁静态编译门禁与探针内核自保护

策略编译器在将策略装入内核前 MUST 执行防自锁静态安全校验：任何未限定父进程、容器范围、非 root UID 或进程状态却试图全局封禁根路径/核心系统目录（`/`、`/usr`、`/lib`、`/bin/sh`、`/bin/bash`、系统 `init`/`systemd`、Agent 自身可执行文件）执行/读取或全局封禁全部外联网段（`0.0.0.0/0`、`::/0`）的阻断规则 MUST 被编译器直接拒绝；任何在负向操作符（`NotIn` / `NotPrefix` / `NotPostfix` / `negateCidrs`）中传入多个候选值的恒真歧义规则亦 MUST 被编译器拒绝。Agent 自身进程（`agent_tgid`）在内核钩子中 MUST 天然豁免业务阻断规则以确保控制通道与取证动作永不自锁；在 `enforcing` 模式下开启自保护时，内核钩子 MUST 拒绝非 PID 1 / 非自身外部进程向 Agent 发送信号或 `ptrace` 调试，并拒绝非 Agent 进程篡改、删除或重命名受保护的 Agent 二进制、身份证书与持久化策略文件。

#### Scenario: 误下发全局封禁 `/bin/sh` 的宽泛阻断策略被编译器拦截

- **WHEN** 管理员误下发一条无容器、无父进程、无状态限定且对 `/bin/sh` 或 `/usr` 前缀执行 `Override`/`Sigkill` 的策略
- **THEN** 端侧编译器在静态校验阶段直接返回失败回执拒绝装载，当前正在运行的健康策略保持不变

#### Scenario: `enforcing` 模式下攻击者试图强杀 Agent 或删除状态文件被内核拦截

- **WHEN** 节点处于 `enforcing` 且开启探针自保护，主机上某个非授权进程尝试对 `xdr-agent` 执行 `kill -9` / `ptrace` 或 `unlink` 其状态与策略文件
- **THEN** 内核 `task_kill` / `ptrace_access_check` / `inode_unlink` LSM 钩子直接返回 `-EPERM` 拒绝操作并上报防篡改 `Critical` 告警，同时允许 PID 1 服务管理器正常发送停机升级信号

### Requirement: 零抢占竞态 `TASK_STORAGE` 内核状态与防绕过路径/网络/自保护闭合

系统的内置 Linux 5.17+ 可睡眠 `BPF-LSM` 引擎 MUST 使用绑定 `struct task_struct` 的 `BPF_MAP_TYPE_TASK_STORAGE`（配合 `lsm/task_alloc` 克隆继承）承载可睡眠挂点求值暂存区与进程运行时状态，SHALL NOT 在可睡眠 `lsm.s` 钩子中共享每 CPU 数组、引用不兼容的 `LPM_TRIE` 或依赖易受超级生产者驱逐与 PID 复用影响的全局 LRU 进程表，且 `bprm_check_security` MUST 仅在策略放行后更新进程二进制身份；`< 5.17` 内核 MUST 如实降级上报 `unavailable`。引擎 MUST 满足以下 Verifier 稳定性与防绕过闭合要求：
1. 全部挂点（含 `bprm_committed_creds` 阶段二复核）的子句遍历、阶段一/二命令行参数扫描（含覆盖 `MAX_ARG_STRLEN` 与空参数填充的 `256 KiB` 有界分块 `bpf_loop`）与有界字符串/参数匹配 MUST 采用 `bpf_loop` 有界回调并将 `int` LSM 返回值显式收敛至合法 `[-4095, 0]` 区间；其中 `bprm_committed_creds` MUST 通过 `required_action_flags = ACT_STRICT_ZERO_TOCTOU` 与 `args_op != STR_OP_NONE` 过滤非阶段二子句防止重复触发或提前短路、在未强杀时对称写回 `UpdateState`/`followChildren`，且 `args_contains` 循环步数紧耦合于 `(hlen - plen + 1) * plen`；
2. 静态 ELF 调用图门禁测试 MUST 覆盖 `x86` 与 `arm64` 双架构并同时追踪直接子程序调用（`R_BPF_64_32`）与三种 `bpf_loop` 回调指针编码（`R_BPF_64_64` 具名符号、`R_BPF_64_64` `.text` 字节偏移与同节 `LD_IMM64` `BPF_PSEUDO_FUNC`），严格验证 `lsm.s/*` 及其任意可达回调零引用 `NET_SETS_{A,B}`、`lsm/socket_*` 经回调完整保持双槽 `NET_SETS_{A,B}` 访问、非睡眠挂点零引用 `bpf_rcu_read_{lock,unlock}`；
3. `inode_unlink` 与 `inode_rename`（二者均为必选挂点且引擎初始装载即写入 `ACTIVE_CFG[0].agent_tgid`）MUST 执行有界逆向 `dentry->d_parent` 路径重建以与用户态仿真器全路径规则语义对齐，且 `inode_rename` 自保护 MUST 同时校验源 `old_dentry`、目标覆写项 `new_dentry` 与受保护父目录 inode；同时，当 `previous == 0` 且调用者线程组 ID 等于非零 `agent_tgid`（覆盖 `MODE_DISABLED` / `MODE_OBSERVE_ONLY` / `MODE_COMPATIBLE` / `MODE_ENFORCING` 全模式）对受保护文件执行原子 `rename` 覆盖或 `unlink` 删除时，内核钩子 MUST 对所有内核指针读取严格判错（任一读取失败立即 fail-closed 中止），在 VFS 持锁期且早于文件系统释放旧 inode 之前完成零窗口 `PROTECTED_INODES` 同步维护——覆盖已受保护目标文件时 1 对 1 立即将新文件 `old_ino` 写入 `PROTECTED_INODES`（若 Map 满返回 `-E2BIG` 且旧目标可删则先删旧槽位再重试插入新 `old_ino`，绝不因父目录受保护而将普通事件 `Spool` 批次写入），且仅当被覆写或被删除目标为非目录且最后一处硬链接（`__i_nlink <= 1`）时立即删除旧 `(s_dev, ino)`（保留自升级硬链接 `.prev`）；用户态 `PROTECTED_INODES` 刷新 MUST 与受保护文件原子替换/删除通过读写锁串行化杜绝并发 zombie inode 重入，并在写锁内实时枚举最多 `256` 条活跃回执、经 `O_PATH | O_NOFOLLOW` + `fstat` 仅登记与内核 `super_block.s_dev` 精确一致的 `kernel_s_dev`（严禁双写 glibc `raw_dev`，遇 `-E2BIG` 删旧后重试），在 `BANK_SWAP_QUIESCE` 休眠前刷新并覆盖全部 `session`、`trust-state.json`、`lsm-policy.dsse.json`、`exec-block.json`、`isolation.nft`、`netblock.nft` 与 `receipts` 状态变更路径，同时用户态 1:1 `PolicySimulator` MUST 对称仿真上述 `agent_tgid` 生命周期维护与非 Agent `rename` 源/目标双端自保护；
4. 网络微隔离 MUST 覆盖未连接 UDP/QUIC 外发的 `socket_sendmsg` 挂点，将 `LPM_TRIE` 查询严格隔离于非睡眠 `socket_*` 挂点，并自动将双栈 `AF_INET6` 中的 IPv4 映射地址（`::ffff:0:0/96`）解包归一化为 IPv4 进行 CIDR 匹配；
5. 开启内核自保护时，除进程信号与文件 inode 外，MUST 通过 `lsm/bpf`、`lsm/bpf_map`、`lsm/sb_mount` 与 `lsm/move_mount` 拦截非自身进程篡改/卸载探针 BPF 对象及挂载遮蔽受保护配置目录。

#### Scenario: `rename` 试图覆写受保护策略文件或双栈 IPv6 套接字访问封禁 IPv4 网段时被同步拦截

- **WHEN** 节点处于 `enforcing` 模式，非授权进程尝试执行 `rename("/tmp/evil", "/etc/xdr/lsm-policy.dsse.json")` 或通过双栈 `AF_INET6` 套接字连接 `::ffff:198.51.100.10:443`（规则封禁 `198.51.100.0/24`）
- **THEN** `inode_rename` 检测 `new_dentry` 命中 `PROTECTED_INODES` 直接返回 `-EPERM`；网络挂点将 `::ffff:198.51.100.10` 归一化为 IPv4 并命中 CIDR 规则同步拒绝

#### Scenario: `bpf_loop` 重构后全挂点双架构零警告编译且 ELF 调用图门禁验证睡眠与网络映射严格隔离

- **WHEN** 使用 Clang `-Wall -Wextra -Werror` 为 `x86` 与 `arm64` 编译 `xdr_lsm.bpf.c` 并运行 `xdr-agent` ELF 调用图与 `aya` 弱 kfunc 重定位测试
- **THEN** 双架构均零警告编过、栈帧远低于 512B；调用图测试穿透 `bpf_loop` 回调边证实 5 个 `lsm.s/*` 挂点零触达 `NET_SETS_{A,B}` 且 3 个 `lsm/socket_*` 挂点完整覆盖双槽 `NET_SETS_{A,B}`

#### Scenario: Agent 原子替换或删除状态文件后同分区兄弟进程复用旧 Inode 不触发 `-EPERM` 且新文件与硬链接持续受保

- **WHEN** 节点处于 `enforcing` 模式开启自保护，依次执行（a）`agent_tgid` 通过 `rename(pending, session)` 原子替换受保护的 `session` 文件（`__i_nlink = 1`）并由同分区兄弟进程立即以写模式打开复用旧 `ino` 的新临时文件，同时外部进程尝试写打开新 `session` 文件或将受保护文件 `rename` 移走；（b）`agent_tgid` 执行 `unlink(receipts/<id>)` 后兄弟进程复用该 `ino` 写入 `spool/pending`；（c）自升级 `hard_link(exe, exe.prev)` 后 `rename(new, exe)` 覆写 `__i_nlink = 2` 的旧二进制；（d）多线程并发高频 `rename`/`unlink` 与 `refresh_protected_inodes` 交替执行
- **THEN** 场景（a）（b）中同分区兄弟进程复用已释放 `ino` 写入全部成功放行（零 `__self_defense_inode__` `-EPERM`），而外部进程写打开或移走受保护文件立即被 `-EPERM` 拦截；场景（c）中 `__i_nlink = 2` 的旧二进制 inode 与新替换二进制均保持受保护；场景（d）中读写锁串行化与写锁内实时回执枚举杜绝已释放旧 `ino` 重入或活跃回执失保，且 `xdr_lsm.bpf.o` 在双架构下通过含匿名联合体 `struct inode::__i_nlink` 的 `aya-obj` CO-RE 精确偏移重定位验证

### Requirement: 双阶命令行参数匹配（`matchArgs`）、匿名可执行内存与非法提权安全挂点

系统的声明式内核 LSM 选择器 SHALL 支持按有界命令行参数（`matchArgs`）执行精确、前缀、后缀与有界子串包含（`Contains`/`NotContains`）匹配及反向排除：常规规则在 `sys_enter_execve*` 预采至 `TASK_STORAGE` 供 `bprm_check_security` 同步返回 `-EPERM`，配置 `strictZeroToctou=true` 的高危规则在 `bprm_committed_creds` 二次复核已映射新页表 `arg_start..arg_end` 并在发现篡改或命中时强杀进程。引擎同时 SHALL 支持匿名可执行内存变更（`memory_exec` / `lsm/file_mprotect` & `lsm/mmap_file`）与非授权凭证提权（`cred_escalate` / `lsm/task_fix_setuid`）两类纵深挂点；策略编译器 MUST 拒绝未限定正向目标作用域（非核心二进制、父进程、容器、UID 或进程状态）的全局 `memory_exec` 与 `cred_escalate` 阻断规则，以防误杀合法 JIT 运行时或锁死 `sudo`/`su`/`sshd`/容器运行时。

#### Scenario: 拦截无作用域全局 `memory_exec` 策略并放行带作用域的精准内存注入拦截

- **WHEN** 管理员提交无任何进程/容器/状态限定的全局 `memory_exec` 阻断规则，随后提交限定 `inContainer=true` 或特定非 JIT 服务进程的 `memory_exec` 阻断规则
- **THEN** 全局宽泛规则在编译器静态门禁阶段被拒绝；带明确作用域的规则编译通过并在 1:1 仿真器与内核中精准拦截目标进程匿名页 `W->X` 切换

### Requirement: 面向大规模 CIDR 与敏感路径集合的双槽高速索引

系统 SHALL 支持在声明式内核策略中定义命名的 IPv4/IPv6 CIDR 集合（`networkSets`）与精确路径集合（`pathSets`，单个集合支持至少 `4,096` 个条目），并在内核态采用 `BPF_MAP_TYPE_LPM_TRIE` 与 `BPF_MAP_TYPE_HASH` 双槽（Bank A / Bank B）索引执行近似常数开销查找，切换过程与规则子句同代原子翻转，全程零空窗。

#### Scenario: 在线热更新包含数千条恶意外连网段的策略零空窗生效

- **WHEN** 策略定义包含 `2,048` 条恶意 IPv4/IPv6 CIDR 的命名 `networkSets` 并在 `enforcing` 规则中引用该集合
- **THEN** 编译器成功编译为 `NetSetLpmKey` 集合条目，双槽刷写并原子翻转生效，命中集合内任一网段的 `socket_connect` / `socket_sendmsg` 请求均被同步拒绝
