# Technical Design: 主机层正交 CO-RE C 双组内核、跨机因果原语与容器安全取件

## 1. 正交双组 CO-RE C 内核拓扑（兼顾 4.18/5.4 老内核与 5.11+ 零竞态 LSM）

将共享 BTF 最小投影结构体（严格匹配内核嵌套定义 `struct ns_common`、`struct sock_common`）提取至 `planes/host/bpf/include/xdr_bpf_common.h`，拆分为两个独立编译、按货架按需挂载的 CO-RE C 对象，避免老内核因不支持 `BPF_MAP_TYPE_TASK_STORAGE` 而在 `Ebpf::load()` 阶段整体拒绝加载遥测程序：

- **H1 遥测组（`planes/host/bpf/telemetry/xdr_telemetry.bpf.c` -> `$OUT_DIR/xdr_telemetry.bpf.o`）**：
  - 零 `BPF-LSM` 依赖、零 `TASK_STORAGE` 依赖（兼容 Linux 4.18/5.4~6.12 BTF 内核）；
  - 单一 2 MiB `BPF_MAP_TYPE_RINGBUF`（`TELEMETRY_EVENTS`）承载 `ExecEvent`、`ExitEvent`、`DupEvent`、`ConnEvent`（含 `cgroup_id`），内置每任务令牌桶防超级生产者打爆缓冲；
  - 新增 `kretprobe/inet_csk_accept` 在服务端工作进程上下文精确读取 `(tgid, cgroup_id, 5-tuple)` 并缓存 `last_peer_origin`，若该工作进程在 5 秒内异常 `execve`，将 `trigger_peer` 随 `ExecEvent` 一并上报覆盖免登录服务 RCE。
- **H2 内核强阻断与自保护组（`planes/host/bpf/lsm/xdr_lsm.bpf.c` -> `$OUT_DIR/xdr_lsm.bpf.o`）**：
  - 面向 Linux 5.11+ `BPF-LSM`，以 `BPF_MAP_TYPE_TASK_STORAGE`（`TASK_STATE` + `TASK_SCRATCH`）与 `SEC("lsm/task_alloc")` 彻底替代 `PERCPU_ARRAY` `EVAL_SCRATCH` 及全局 `LRU_HASH` `PROC_STATE`，并在 `lsm_bprm_check` 仅当 `evaluate_hook()` 返回 `0` 放行后更新二进制身份；
  - `inode_unlink` / `inode_rename` 执行最多 16 层有界逆向 `dentry->d_parent` 路径拼装，同时校验 `old_dentry`、`new_dentry` 与受保护父目录 inode；
  - `sys_enter_execve{,at}` 采集 256B `args` 写入 `TASK_STATE` 供 `bprm_check_security` 同步返回 `-EPERM`，对置位 `ACT_STRICT_ZERO_TOCTOU` 的高危规则在 `lsm.s/bprm_committed_creds`（`exec_mmap` 切换页表后）二次比对 `current->mm->arg_start..arg_end`，发现篡改或命中立即 `bpf_send_signal(9)`；
  - 补齐 `lsm/socket_sendmsg`（含 `::ffff:a.b.c.d` IPv4 归一化）、`lsm/file_mprotect`（匿名/可写 `W->X`）、`lsm/task_fix_setuid`、`lsm/bpf`、`lsm/bpf_map`、`lsm/sb_mount` 与双槽 `NET_SETS_A/B`（`BPF_MAP_TYPE_LPM_TRIE`）及 `PATH_SETS_A/B`（`BPF_MAP_TYPE_HASH`）。

## 2. 跨主机精确因果采集原语与容器安全取件

- **`crates/xdr-lsm-policy`**：扩展 `abi.rs` / `model.rs` / `compiler.rs` / `evaluator.rs` 锁死 `KernelClause`、`NetSetLpmKey`、`PathSetKey` 静态大小与对齐断言；编译器强制拦截未限定目标范围的全局 `file_mprotect` 阻断以防误杀 JIT 运行时；仿真器 1:1 对齐所有新挂点、`matchArgs`、双栈 IPv4-in-IPv6 解包与大规模集合。
- **`planes/host/agent/src/collector/common/netwatch.rs`**：全平台按 `ProcessActor`（优先 `process_guid`，缺失回退 `pid`）去重采样，横向控制端口（`22/23/135/139/445/2375/2376/3389/5985/5986/6443`）每窗口保真前 8 个不同 `sport`，内建 16,384 槽位 `RecentConnRing` 供精确五元组反查，并输出 `AgentEvent.{nat_conn_tuple, session_uid, cgroup_id}`。
- **`planes/host/agent/src/collector/linux/conntrack.rs`**：纯 Rust 订阅 `NETLINK_NETFILTER`（`NFNL_SUBSYS_CTNETLINK`）解析 `IPS_NAT_MASK` 连接的 `CTA_TUPLE_ORIG`/`CTA_TUPLE_REPLY` TLV，维护有界 TTL `NatTable` 补齐容器 SNAT `nat_conn_tuple` 与 DNAT 外部源地址。
- **`planes/host/agent/src/collector/windows/{logon_session.rs, authwatch_win.rs, windows.rs}`**：将 Security `4624`（`LogonType` 3/9/10）的 64 位 `TargetLogonId` LUID 映射至进程令牌 `TokenStatistics.AuthenticationId`，自动为 SMB/WMI/WinRM/RDP 子进程树打上 `login_session` 与 `AgentEvent.session_uid`。
- **`crates/xdr-safepath` & `respond/common/artifact.rs`**：实现 `open_in_container_root`，串联 `SYS_pidfd_open` -> `mnt_ns` 非宿主机核验 -> `O_PATH` `/proc/<pid>/root` -> `SYS_pidfd_send_signal(0)` 存活核验 -> `SYS_openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS)` -> `verify_open_regular_fd`（`S_ISREG` + `fstatfs`）。

## 3. 被拒方案对比

| 被拒方案 | 拒绝原因 |
| --- | --- |
| 将 `BPF_MAP_TYPE_TASK_STORAGE` 与老内核遥测塞进同一个 `.bpf.o` | Linux 4.18/5.4 内核会在 `Ebpf::load()` 创建 Map 阶段整文件报错，导致 H1 遥测无法在老发行版运行；拆分为共享头文件的两个 CO-RE C 对象彻底实现分层基线。 |
| 在主机 VFS/LSM 内核层强行使用无 C 的纯 Rust `aya-ebpf` | `rustc` 尚未稳定支持 `preserve_access_index` CO-RE BTF 字段重定位与受信任 BTF 指针追踪，强用会导致跨内核结构体偏移漂移；网络面 `xdp-guard` 无易变内核私有结构体依赖，留待第 4 层采用纯 Rust `aya-ebpf`。 |
| 依赖内核 `kprobe/nf_nat_setup_info` 作为唯一容器 SNAT 方案 | 裁剪或内联 `nf_nat` 符号的定制内核易挂载失败；用户态纯 Rust `NETLINK_NETFILTER` Conntrack 跨 3.10~6.12 ABI 极稳。 |
