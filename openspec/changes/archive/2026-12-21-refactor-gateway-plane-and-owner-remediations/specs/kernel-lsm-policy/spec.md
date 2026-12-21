## MODIFIED Requirements

### Requirement: 声明式多维选择器（Selectors）与跨调用有状态策略评估

系统 SHALL 支持声明式策略规则模型：每条规则绑定指定 LSM 挂点并包含一组选择器（多个选择器之间为逻辑 `OR`，单个选择器内部各匹配条件为逻辑 `AND`），支持按当前进程二进制路径（精确、前缀、后缀及反向排除，可选开启 `followChildren` 向后代进程传播匹配标签）、父进程二进制路径、目标文件路径与访问掩码（读/写/追加/执行/删除/重命名）、网络目标 IPv4/IPv6 CIDR 与端口协议、进程 UID/当前容器命名空间（`inContainer`）/父进程容器命名空间（`parentInContainer`）/SUID 提权属性以及进程运行时状态变量（`matchState`）进行内核态过滤；命中后支持执行仅上报（`Post`）、同步错误码拒绝（`Override`）、同步拒绝并终止进程（`Sigkill`）以及更新当前进程状态变量（`UpdateState` `Set`/`Delete`）动作。`parentInContainer` MUST 在策略模型、静态编译器、用户态 1:1 `PolicySimulator` 与内核 `xdr_lsm.bpf.c` 之间保持完全对称求值（复用 `KernelClause` 偏移 34 既有填充字节，零 ABI 尺寸变动；内核在 `lsm/task_alloc` 快照父进程容器命名空间状态至 `TASK_PARENT_BIN` 防止双 fork 父进程退出逃逸，且策略启用 `parentInContainer` 时要求 `task_alloc` 挂点就绪否则上报降级），SHALL NOT 在 `inContainer=true` 中隐藏未经声明的隐式父进程命名空间过滤，亦 SHALL NOT 因 `parentInContainer` 放宽宿主机防自锁门禁。

#### Scenario: 跨系统调用多步攻击链有状态实时阻断

- **WHEN** 策略配置规则 1 在容器内 Web 服务进程派生 Shell 子进程（`ProcessExec`）时执行 `Post` 并设置进程状态 `UpdateState(Set=1)`（且开启 `followChildren` 向子孙继承），规则 2 对携带 `matchState(Equal=1)` 的进程发起任意非私网 `SocketConnect` 或敏感凭据 `FileOpen` 执行 `Override(-EPERM)` + `Sigkill`
- **THEN** 正常 Web 服务自身发起网络连接不受影响，但一旦其派生的已染色子进程树尝试发起公网外连或读取凭据，内核当场同步拒绝该系统调用并终止违规进程

#### Scenario: 跨系统调用多步攻击链有状态实时阻断并显式区分容器 PID 1 入口与容器内派生 Shell

- **WHEN** 策略配置规则 1 在容器内派生进程（`ProcessExec`，`inContainer=true` 且显式 `parentInContainer=true`）执行 `/bin/sh` 时执行 `Post` 并设置进程状态 `UpdateState(Set=1)`（开启 `followChildren`），规则 2 对携带 `matchState(Equal=1)` 的进程发起公网 `SocketConnect` 执行 `Override(-EPERM)` + `Sigkill`
- **THEN** 宿主机 `containerd-shim` 拉起的容器 PID 1 `/bin/sh` 入口脚本（`parentInContainer=false`）不会被误染色；但容器内业务进程派生 `/bin/sh` 后被精准染色并在公网外连时当场阻断，且用户态 1:1 `PolicySimulator` 产出与内核完全一致的判定结论

### Requirement: 零抢占竞态 `TASK_STORAGE` 内核状态与防绕过路径/网络/自保护闭合

系统的内置 Linux 5.17+ 可睡眠 `BPF-LSM` 引擎 MUST 使用绑定 `struct task_struct` 的 `BPF_MAP_TYPE_TASK_STORAGE`（配合 `lsm/task_alloc` 克隆继承）承载可睡眠挂点求值暂存区与进程运行时状态，SHALL NOT 在可睡眠 `lsm.s` 钩子中共享每 CPU 数组、引用不兼容的 `LPM_TRIE` 或依赖易受超级生产者驱逐与 PID 复用影响的全局 LRU 进程表，且 `bprm_check_security` MUST 仅在策略放行后更新进程二进制身份；`< 5.17` 内核 MUST 如实降级上报 `unavailable`。引擎 MUST 满足以下 Verifier 稳定性与防绕过闭合要求：
1. 全部挂点（含 `bprm_committed_creds` 阶段二复核）的子句遍历与有界字符串/参数匹配 MUST 采用 `bpf_loop` 有界回调并将 LSM 返回值显式收敛至合法 `[-4095, 0]` 区间；其中 `bprm_committed_creds` MUST 通过 `required_action_flags = ACT_STRICT_ZERO_TOCTOU` 与 `args_op != STR_OP_NONE` 过滤非阶段二子句防止重复触发或提前短路，且 `args_contains` 循环步数紧耦合于 `(hlen - plen + 1) * plen`；
2. 静态 ELF 调用图门禁测试 MUST 覆盖 `x86` 与 `arm64` 双架构并同时追踪直接子程序调用（`R_BPF_64_32`）与三种 `bpf_loop` 回调指针编码（`R_BPF_64_64` 具名符号、`R_BPF_64_64` `.text` 字节偏移与同节 `LD_IMM64` `BPF_PSEUDO_FUNC`），严格验证 `lsm.s/*` 及其任意可达回调零引用 `NET_SETS_{A,B}`、`lsm/socket_*` 经回调完整保持双槽 `NET_SETS_{A,B}` 访问、非睡眠挂点零引用 `bpf_rcu_read_{lock,unlock}`；
3. `inode_unlink` 与 `inode_rename` MUST 执行有界逆向 `dentry->d_parent` 路径重建以与用户态仿真器全路径规则语义对齐，且 `inode_rename` 自保护 MUST 同时校验源 `old_dentry`、目标覆写项 `new_dentry` 与受保护父目录 inode；
4. 网络微隔离 MUST 覆盖未连接 UDP/QUIC 外发的 `socket_sendmsg` 挂点，将 `LPM_TRIE` 查询严格隔离于非睡眠 `socket_*` 挂点，并自动将双栈 `AF_INET6` 中的 IPv4 映射地址（`::ffff:0:0/96`）解包归一化为 IPv4 进行 CIDR 匹配；
5. 开启内核自保护时，除进程信号与文件 inode 外，MUST 通过 `lsm/bpf`、`lsm/bpf_map`、`lsm/sb_mount` 与 `lsm/move_mount` 拦截非自身进程篡改/卸载探针 BPF 对象及挂载遮蔽受保护配置目录。

#### Scenario: `rename` 试图覆写受保护策略文件或双栈 IPv6 套接字访问封禁 IPv4 网段时被同步拦截

- **WHEN** 节点处于 `enforcing` 模式，非授权进程尝试执行 `rename("/tmp/evil", "/etc/xdr/lsm-policy.dsse.json")` 或通过双栈 `AF_INET6` 套接字连接 `::ffff:198.51.100.10:443`（规则封禁 `198.51.100.0/24`）
- **THEN** `inode_rename` 检测 `new_dentry` 命中 `PROTECTED_INODES` 直接返回 `-EPERM`；网络挂点将 `::ffff:198.51.100.10` 归一化为 IPv4 并命中 CIDR 规则同步拒绝

#### Scenario: `bpf_loop` 重构后全挂点双架构零警告编译且 ELF 调用图门禁验证睡眠与网络映射严格隔离

- **WHEN** 使用 Clang `-Wall -Wextra -Werror` 为 `x86` 与 `arm64` 编译 `xdr_lsm.bpf.c` 并运行 `xdr-agent` ELF 调用图与 `aya` 弱 kfunc 重定位测试
- **THEN** 双架构均零警告编过、栈帧远低于 512B；调用图测试穿透 `bpf_loop` 回调边证实 5 个 `lsm.s/*` 挂点零触达 `NET_SETS_{A,B}` 且 3 个 `lsm/socket_*` 挂点完整覆盖双槽 `NET_SETS_{A,B}`
