## MODIFIED Requirements

### Requirement: 零抢占竞态 `TASK_STORAGE` 内核状态与防绕过路径/网络/自保护闭合

系统的内置 Linux 5.17+ 可睡眠 `BPF-LSM` 引擎 MUST 使用绑定 `struct task_struct` 的 `BPF_MAP_TYPE_TASK_STORAGE`（配合 `lsm/task_alloc` 克隆继承）承载可睡眠挂点求值暂存区与进程运行时状态，SHALL NOT 在可睡眠 `lsm.s` 钩子中共享每 CPU 数组、引用不兼容的 `LPM_TRIE` 或依赖易受超级生产者驱逐与 PID 复用影响的全局 LRU 进程表，且 `bprm_check_security` MUST 仅在策略放行后更新进程二进制身份；`< 5.17` 内核 MUST 如实降级上报 `unavailable`。引擎 MUST 满足以下 Verifier 稳定性与防绕过闭合要求：
1. 全部挂点（含 `bprm_committed_creds` 阶段二复核）的子句遍历、阶段一/二命令行参数扫描（含覆盖 `MAX_ARG_STRLEN` 与空参数填充的 `256 KiB` 有界分块 `bpf_loop`）与有界字符串/参数匹配 MUST 采用 `bpf_loop` 有界回调并将 `int` LSM 返回值显式收敛至合法 `[-4095, 0]` 区间；其中 `bprm_committed_creds` MUST 通过 `required_action_flags = ACT_STRICT_ZERO_TOCTOU` 与 `args_op != STR_OP_NONE` 过滤非阶段二子句防止重复触发或提前短路、在未强杀时对称写回 `UpdateState`/`followChildren`，且 `args_contains` 循环步数紧耦合于 `(hlen - plen + 1) * plen`；
2. 静态 ELF 调用图门禁测试 MUST 覆盖 `x86` 与 `arm64` 双架构并同时追踪直接子程序调用（`R_BPF_64_32`）与三种 `bpf_loop` 回调指针编码（`R_BPF_64_64` 具名符号、`R_BPF_64_64` `.text` 字节偏移与同节 `LD_IMM64` `BPF_PSEUDO_FUNC`），严格验证 `lsm.s/*` 及其任意可达回调零引用 `NET_SETS_{A,B}`、`lsm/socket_*` 经回调完整保持双槽 `NET_SETS_{A,B}` 访问、非睡眠挂点零引用 `bpf_rcu_read_{lock,unlock}`；
3. `inode_unlink` 与 `inode_rename`（二者均为必选挂点且引擎初始装载即写入 `ACTIVE_CFG[0].agent_tgid`）MUST 执行有界逆向 `dentry->d_parent` 路径重建以与用户态仿真器全路径规则语义对齐，且 `inode_rename` 自保护 MUST 同时校验源 `old_dentry`、目标覆写项 `new_dentry` 与受保护父目录 inode；同时，当 `previous == 0` 且调用者线程组 ID 等于非零 `agent_tgid`（覆盖 `MODE_DISABLED` / `MODE_OBSERVE_ONLY` / `MODE_COMPATIBLE` / `MODE_ENFORCING` 全模式）对受保护文件执行原子 `rename` 覆盖或 `unlink` 删除时，内核钩子 MUST 对所有内核指针读取严格判错（任一读取失败立即 fail-closed 中止），在 VFS 持锁期且早于文件系统释放旧 inode 之前完成零窗口 `PROTECTED_INODES` 同步维护——覆盖已受保护目标文件时 1 对 1 立即将新文件 `old_ino` 写入 `PROTECTED_INODES`（若 Map 满返回 `-E2BIG` 且旧目标可删则先删旧槽位再重试插入新 `old_ino`，绝不因父目录受保护而将普通事件 `Spool` 批次写入），且仅当被覆写或被删除目标为非目录且最后一处硬链接（`__i_nlink <= 1`）时立即删除旧 `(s_dev, ino)`（保留自升级硬链接 `.prev`）；用户态 `PROTECTED_INODES` 刷新 MUST 与受保护文件原子替换/删除通过读写锁串行化杜绝并发 zombie inode 重入，通过 `O_PATH | O_NOFOLLOW` + `fstat` 仅登记与内核 `super_block.s_dev` 精确一致的 `kernel_s_dev`（严禁双写 glibc `raw_dev`），在 `BANK_SWAP_QUIESCE` 休眠前刷新并覆盖全部 `session`、`trust-state.json`、`lsm-policy.dsse.json`、`exec-block.json`、`isolation.nft`、`netblock.nft` 与最多 `256` 条 `receipts` 状态变更路径，同时用户态 1:1 `PolicySimulator` MUST 对称仿真上述 `agent_tgid` 生命周期维护；
4. 网络微隔离 MUST 覆盖未连接 UDP/QUIC 外发的 `socket_sendmsg` 挂点，将 `LPM_TRIE` 查询严格隔离于非睡眠 `socket_*` 挂点，并自动将双栈 `AF_INET6` 中的 IPv4 映射地址（`::ffff:0:0/96`）解包归一化为 IPv4 进行 CIDR 匹配；
5. 开启内核自保护时，除进程信号与文件 inode 外，MUST 通过 `lsm/bpf`、`lsm/bpf_map`、`lsm/sb_mount` 与 `lsm/move_mount` 拦截非自身进程篡改/卸载探针 BPF 对象及挂载遮蔽受保护配置目录。

#### Scenario: `rename` 试图覆写受保护策略文件或双栈 IPv6 套接字访问封禁 IPv4 网段时被同步拦截

- **WHEN** 节点处于 `enforcing` 模式，非授权进程尝试执行 `rename("/tmp/evil", "/etc/xdr/lsm-policy.dsse.json")` 或通过双栈 `AF_INET6` 套接字连接 `::ffff:198.51.100.10:443`（规则封禁 `198.51.100.0/24`）
- **THEN** `inode_rename` 检测 `new_dentry` 命中 `PROTECTED_INODES` 直接返回 `-EPERM`；网络挂点将 `::ffff:198.51.100.10` 归一化为 IPv4 并命中 CIDR 规则同步拒绝

#### Scenario: `bpf_loop` 重构后全挂点双架构零警告编译且 ELF 调用图门禁验证睡眠与网络映射严格隔离

- **WHEN** 使用 Clang `-Wall -Wextra -Werror` 为 `x86` 与 `arm64` 编译 `xdr_lsm.bpf.c` 并运行 `xdr-agent` ELF 调用图与 `aya` 弱 kfunc 重定位测试
- **THEN** 双架构均零警告编过、栈帧远低于 512B；调用图测试穿透 `bpf_loop` 回调边证实 5 个 `lsm.s/*` 挂点零触达 `NET_SETS_{A,B}` 且 3 个 `lsm/socket_*` 挂点完整覆盖双槽 `NET_SETS_{A,B}`

#### Scenario: Agent 原子替换或删除状态文件后同分区兄弟进程复用旧 Inode 不触发 `-EPERM` 且新文件与硬链接持续受保

- **WHEN** 节点处于 `enforcing` 模式开启自保护，依次执行（a）`agent_tgid` 通过 `rename(pending, session)` 原子替换受保护的 `session` 文件（`__i_nlink = 1`）并由同分区兄弟进程立即以写模式打开复用旧 `ino` 的新临时文件，同时外部进程尝试写打开新 `session` 文件；（b）`agent_tgid` 执行 `unlink(receipts/<id>)` 后兄弟进程复用该 `ino` 写入 `spool/pending`；（c）自升级 `hard_link(exe, exe.prev)` 后 `rename(new, exe)` 覆写 `__i_nlink = 2` 的旧二进制；（d）多线程并发高频 `rename`/`unlink` 与 `refresh_protected_inodes` 交替执行
- **THEN** 场景（a）（b）中同分区兄弟进程复用已释放 `ino` 写入全部成功放行（零 `__self_defense_inode__` `-EPERM`），而外部进程写打开新 `session` 立即被 `-EPERM` 拦截；场景（c）中 `__i_nlink = 2` 的旧二进制 inode 与新替换二进制均保持受保护；场景（d）中读写锁串行化杜绝已释放旧 `ino` 被重插回 `PROTECTED_INODES`，且 `xdr_lsm.bpf.o` 在双架构下通过含匿名联合体 `struct inode::__i_nlink` 的 `aya-obj` CO-RE 重定位验证
