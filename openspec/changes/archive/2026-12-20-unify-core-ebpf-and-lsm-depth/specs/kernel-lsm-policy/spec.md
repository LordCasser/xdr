## ADDED Requirements

### Requirement: 零抢占竞态 `TASK_STORAGE` 内核状态与防绕过路径/网络/自保护闭合

系统的内置 Linux 5.11+ `BPF-LSM` 引擎 MUST 使用绑定 `struct task_struct` 的 `BPF_MAP_TYPE_TASK_STORAGE`（配合 `lsm/task_alloc` 克隆继承）承载可睡眠挂点求值暂存区与进程运行时状态，SHALL NOT 在可睡眠 `lsm.s` 钩子中共享每 CPU 数组或依赖易受超级生产者驱逐与 PID 复用影响的全局 LRU 进程表，且 `bprm_check_security` MUST 仅在策略放行后更新进程二进制身份。引擎 MUST 满足以下防绕过闭合要求：
1. `inode_unlink` 与 `inode_rename` MUST 执行有界逆向 `dentry->d_parent` 路径重建以与用户态仿真器全路径规则语义对齐，且 `inode_rename` 自保护 MUST 同时校验源 `old_dentry`、目标覆写项 `new_dentry` 与受保护父目录 inode；
2. 网络微隔离 MUST 覆盖未连接 UDP/QUIC 外发的 `socket_sendmsg` 挂点，并自动将双栈 `AF_INET6` 中的 IPv4 映射地址（`::ffff:0:0/96`）解包归一化为 IPv4 进行 CIDR 匹配；
3. 开启内核自保护时，除进程信号与文件 inode 外，MUST 通过 `lsm/bpf`、`lsm/bpf_map` 与 `lsm/sb_mount` 拦截非自身进程篡改/卸载探针 BPF 对象及挂载遮蔽受保护配置目录。

#### Scenario: `rename` 试图覆写受保护策略文件或双栈 IPv6 套接字访问封禁 IPv4 网段时被同步拦截

- **WHEN** 节点处于 `enforcing` 模式，非授权进程尝试执行 `rename("/tmp/evil", "/etc/xdr/lsm-policy.dsse.json")` 或通过双栈 `AF_INET6` 套接字连接 `::ffff:198.51.100.10:443`（规则封禁 `198.51.100.0/24`）
- **THEN** `inode_rename` 检测 `new_dentry` 命中 `PROTECTED_INODES` 直接返回 `-EPERM`；网络挂点将 `::ffff:198.51.100.10` 归一化为 IPv4 并命中 CIDR 规则同步拒绝

### Requirement: 双阶命令行参数匹配（`matchArgs`）、匿名可执行内存与非法提权安全挂点

系统的声明式内核 LSM 选择器 SHALL 支持按有界命令行参数（`matchArgs`）执行精确、前缀、后缀与有界子串包含（`Contains`/`NotContains`）匹配及反向排除：常规规则在 `sys_enter_execve*` 预采至 `TASK_STORAGE` 供 `bprm_check_security` 同步返回 `-EPERM`，配置 `strictZeroToctou=true` 的高危规则在 `bprm_committed_creds` 二次复核已映射新页表 `arg_start..arg_end` 并在发现篡改或命中时强杀进程。引擎同时 SHALL 支持匿名可执行内存变更（`memory_exec` / `lsm/file_mprotect`）与非授权凭证提权（`cred_escalate` / `lsm/task_fix_setuid`）两类纵深挂点；策略编译器 MUST 拒绝未限定目标作用域（二进制、父进程、容器、UID 或进程状态）的全局 `memory_exec` 阻断规则，以防误杀合法 JIT 运行时。

#### Scenario: 拦截无作用域全局 `memory_exec` 策略并放行带作用域的精准内存注入拦截

- **WHEN** 管理员提交无任何进程/容器/状态限定的全局 `memory_exec` 阻断规则，随后提交限定 `inContainer=true` 或特定非 JIT 服务进程的 `memory_exec` 阻断规则
- **THEN** 全局宽泛规则在编译器静态门禁阶段被拒绝；带明确作用域的规则编译通过并在 1:1 仿真器与内核中精准拦截目标进程匿名页 `W->X` 切换

### Requirement: 面向大规模 CIDR 与敏感路径集合的双槽高速索引

系统 SHALL 支持在声明式内核策略中定义命名的 IPv4/IPv6 CIDR 集合（`networkSets`）与精确路径集合（`pathSets`，单个集合支持至少 `4,096` 个条目），并在内核态采用 `BPF_MAP_TYPE_LPM_TRIE` 与 `BPF_MAP_TYPE_HASH` 双槽（Bank A / Bank B）索引执行近似常数开销查找，切换过程与规则子句同代原子翻转，全程零空窗。

#### Scenario: 在线热更新包含数千条恶意外连网段的策略零空窗生效

- **WHEN** 策略定义包含 `2,048` 条恶意 IPv4/IPv6 CIDR 的命名 `networkSets` 并在 `enforcing` 规则中引用该集合
- **THEN** 编译器成功编译为 `NetSetLpmKey` 集合条目，双槽刷写并原子翻转生效，命中集合内任一网段的 `socket_connect` / `socket_sendmsg` 请求均被同步拒绝
