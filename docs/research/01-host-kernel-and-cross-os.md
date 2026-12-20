# 主机防护面（`planes/host`）内核纵深与跨操作系统演进调研

主机层是 XDR 体系中唯一能以确定性内核上下文同时观测**进程身份、VFS 文件操作、内存页属性、凭据跃迁与套接字归属**并执行同步零 TOCTOU 拦截的防护面。本仓已落地双组纯 CO-RE C 内核引擎——强阻断 `BPF-LSM` [`planes/host/bpf/lsm/xdr_lsm.bpf.c`](../../planes/host/bpf/lsm/xdr_lsm.bpf.c) 与 H1 遥测 [`planes/host/bpf/telemetry/xdr_telemetry.bpf.c`](../../planes/host/bpf/telemetry/xdr_telemetry.bpf.c)（由早期调研阶段引用的 Aya Rust 遥测程序迁移而来），并围绕统一内核引擎与 LSM 纵深演进形成本文调研记录。

本文基于对现有 1,246 行 C 内核代码的逐行审校，拆解 Linux BPF-LSM 深水区的并发竞争、绕过路径、Verifier 边界与反致盲设计，横向对比 Tetragon / Tracee / Falco / KubeArmor，再系统评估 Windows 与 macOS 的内核演进路线取舍。

---

## 1. 现存 `xdr_lsm.bpf.c` 代码级隐患与内核重构路径

### 1.1 可睡眠 LSM（`lsm.s`）与 `PERCPU_ARRAY` 暂存区的抢占串话

在当前 [`xdr_lsm.bpf.c`](../../planes/host/bpf/lsm/xdr_lsm.bpf.c) 中，`probe_hash`（L846）、`lsm_bprm_check`（L869）、`lsm_file_open`（L945）以及 `lsm_kernel_read_file` 均声明为可睡眠段 `SEC("lsm.s/...")`，以便调用内核允许睡眠的 `bpf_ima_file_hash()` 或 `bpf_d_path()`。与此同时，为了规避 eBPF 512 字节栈限制，L385–390 定义了单个每 CPU 暂存区 `EVAL_SCRATCH`（`BPF_MAP_TYPE_PERCPU_ARRAY, max_entries = 1`），供 `init_scratch()` 写入 `pid`、`ppid`、`binary_path`、`target_path` 及状态位，随后交由 `evaluate_hook()` 匹配规则。

这一组合在 Linux 内核调度语义下存在隐蔽且严重的数据竞争：
- 传统非睡眠 eBPF 程序运行在 `rcu_read_lock()` + `migrate_disable()`（早期内核甚至 `preempt_disable()`）上下文中，单 CPU 上不会出现两个同类 BPF 钩子交错执行。
- **可睡眠 BPF 程序（`BPF_F_SLEEPABLE` / `SEC("lsm.s/...")`）运行在 `rcu_read_lock_trace()` 下，内核明确允许在可睡眠 Helper（如 `bpf_ima_file_hash` 触发磁盘缺页读取或锁等待）执行期间发生任务抢占切换**。
- 当任务 A 在 CPU 3 上调用 `init_scratch()` 写完 `EVAL_SCRATCH[0]`，进入后续可睡眠操作被抢占，调度器将任务 B 切上 CPU 3 并也触发 `lsm_file_open` / `lsm_bprm_check` 时，任务 B 的 `init_scratch()` 会直接清零并覆写同一块 CPU 3 的 `EVAL_SCRATCH[0]`。任务 A 恢复执行 `evaluate_hook()` 时，拿着任务 B 的路径与 `pid` 做了放行或 `SIGKILL` 裁决。

**工程修复路线**：
1. **Linux 5.11+（本仓 BPF-LSM 已依赖 Linux 5.7+，而 sleepable `bpf_d_path` / `bpf_ima_file_hash` 实际生产基线为 5.11+/5.15+）**：将 `EVAL_SCRATCH` 彻底迁移为 `BPF_MAP_TYPE_TASK_STORAGE`（`BPF_F_NO_PREALLOC`），经 `bpf_task_storage_get(&TASK_SCRATCH, bpf_get_current_task_btf(), NULL, BPF_LOCAL_STORAGE_GET_F_CREATE)` 获取与当前 `struct task_struct` 一对一绑定的独立内存。任务被抢占迁到任意 CPU，其暂存区仍严格隔离。
2. 需留意 `struct eval_scratch` 体积控制：`bpf_task_storage` 走内核 slab/kmalloc 分配（在 6.x 中引入了 `bpf_mem_alloc`），将 `binary_path` / `parent_binary_path` / `target_path` 合理分拆——进程级常驻字段（`binary_path`、`state_val`、`start_boottime`）存在 `TASK_STATE`（`TASK_STORAGE`），单次事件临时 `target_path` 可放在 `TASK_SCRATCH` 或仅在需要提交事件时经 `bpf_ringbuf_reserve()` 直接在 RingBuf 槽位内填充，避免单次 `task_storage` 对象过大导致高频 fork 内存压力。

---

### 1.2 `inode_unlink` / `inode_rename` 的路径语义分裂与自保护覆盖绕过

审校 [`xdr_lsm.bpf.c`](../../planes/host/bpf/lsm/xdr_lsm.bpf.c) L1015–1021 与 L1051–1064 发现两项直接影响生产防护有效性的缺陷：

1. **只取 Basename 导致全路径规则静默失效**：Linux LSM 原型为 `security_inode_unlink(struct inode *dir, struct dentry *dentry)` 与 `security_inode_rename(struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir, struct dentry *new_dentry)`，内核参数中**不包含 `struct path *`（缺少 `struct vfsmount *`）**，因此 eBPF Verifier 的 BTF 白名单拒绝在这些挂点调用 `bpf_d_path()`。现有代码退而读取 `dentry->d_name.name`，往 `sc->target_path` 填入的只是 `"shadow"` 而非 `"/etc/shadow"`。但策略编译器与用户态仿真器 [`crates/xdr-lsm-policy/src/evaluator.rs`](../../crates/xdr-lsm-policy/src/evaluator.rs) 在测试中一直传入完整路径，导致**仿真器全绿、内核中所有 `file_unlink` / `file_rename` 完整路径规则永远不命中**。
2. **`rename()` 覆写受保护文件的自保护漏洞**：L1059–1064 仅读取了 `old_dentry->d_inode`（`ctx[1]`）并查 `PROTECTED_INODES`，完全遗漏了 `new_dentry`（`ctx[3]`）。在 POSIX 语义下，`rename("/tmp/evil", "/etc/xdr/lsm-policy.json")` 会原子替换并销毁目标 `new_dentry` 指向的受保护文件，而此时 `old_dentry` 是攻击者创建的 `/tmp/evil`，不在 `PROTECTED_INODES` 内，从而以一条系统调用直接穿透探针自保护。

**工程修复路线**：
- **自保护即刻修补**：在 `lsm_inode_rename` 同时检查 `old_dentry->d_inode`（`ctx[1]`）与 `new_dentry->d_inode`（`ctx[3]`）；且对 `old_dir`（`ctx[0]`）和 `new_dir`（`ctx[2]`）增加父目录受保护集合校验，防止攻击者通过重命名父目录 `/etc/xdr` -> `/etc/xdr.bak` 整体摘除配置树（挂载遮蔽问题见 1.5 节 `sb_mount`）。
- **无 `vfsmount` 场景的路径还原方案取舍**：
  - **方案 A（有界逆向 `d_parent` 拼装，Tetragon / Tracee / KubeArmor 通用做法）**：从 `dentry` 出发沿 `d->d_parent` 最多向上回溯 16 层（满足 Verifier 有界循环），直到 `d == d->d_parent` 抵达文件系统根，把各层 `d_name` 逆序写入缓冲区末尾再前移对齐。**局限**：遇到挂载点边界时，由于无 `struct vfsmount`，只能还原到当前挂载点内的相对路径（例如独立挂载的 `/var` 分区下还原出 `/lib/xdr/...` 而丢失 `/var` 前缀）。
  - **方案 B（挂载前缀补偿 + 父目录 `(dev, ino)` 哈希辅助索引）**：用户态在策略编译期，将声明式 `matchPaths`（如 `/etc/shadow`、`/var/lib/xdr/*`）除编译为字符串条款外，同时对其所属挂载点相对路径做一次预展开，或把受保护高危目录的 `(sb->s_dev, dir_ino)` 下发进 BPF `HASH` 表做 O(1) 前缀锚定。这样在根分区与独立挂载分区下都能保持内核与仿真器语义完全一致。

---

### 1.3 `PROC_STATE` 三重结构漏洞与 *NODROP* 超级生产者攻击

现有 [`xdr_lsm.bpf.c`](../../planes/host/bpf/lsm/xdr_lsm.bpf.c) 使用 `BPF_MAP_TYPE_LRU_HASH`（`PROC_STATE`，L369–374，key 为 `u32 tgid`，容量 32,768）记录进程二进制路径与有状态攻击链污点（`state_val`、`follow_children`）。它存在四类实测绕过或误杀路径：

1. **Double-Fork 父进程洗白**：`init_scratch()` 通过 `task->real_parent->tgid` 查 `PROC_STATE` 获取 `parent_binary_path`。若被监控的 `nginx` 先 `fork()` 出 `child1`（不调用 `execve`），再由 `child1` `fork()` 出 `child2` 执行 `/bin/sh`，由于 `PROC_STATE` 仅在 `bprm_check_security` 时写入，`child1` 在表中无记录，`child2` 查到的 `parent_binary_path` 为空，直接绕过所有 `matchParentBinaries: ["/usr/sbin/nginx"]` 规则。
2. **被阻断的 `execve` 反向污染进程身份**：`lsm_bprm_check` 在 L924–932 先将 `PROC_STATE[sc->pid]` 改写为待执行的 `sc->binary_path`，直到 L934 才调用 `evaluate_hook()`。如果规则返回 `-EPERM` 拦截了执行，调用方进程实际仍停留在原二进制继续运行，但内核表里它的 `binary_path` 已被篡改为被拒的目标路径。
3. **PID 回绕复用导致无辜进程继承污点**：缺乏 `lsm/task_free` 清理且键中未包含进程启动单调时间戳 `task->start_boottime`，旧受染进程退出后，内核复用同一 PID 给新服务进程，后者立即继承前任的 `state_val` 触发误杀。
4. **超级生产者（Super Producer）LRU 驱逐洗白与 RingBuf 饥饿**：USENIX Security 2023 论文 ***NODROP***（*Auditing Frameworks Need Resource Isolation — A Systematic Study on the Super Producer Threat to System Auditing and Its Mitigation*）系统证实，攻击者只需起少量噪声子进程高速触发 `fork`/`exec`/`open`，即可在秒级耗尽共享事件环形缓冲区（本仓 `LSM_EVENTS` 仅 256 KiB）并把全局固定容量 LRU 表中处于休眠态的真正受染进程挤出淘汰，从而无声擦除其攻击链污点 `state_val`。

**架构重构方案**：
- **进程状态全面迁移 `BPF_MAP_TYPE_TASK_STORAGE`**：生命周期由内核在 `free_task()` 时自动回收，彻底杜绝 PID 复用残留与 LRU 驱逐洗白；挂载 `SEC("lsm/task_alloc")` 在 `fork()`/`clone()` 瞬间把父任务 `TASK_STATE` 中的 `binary_path`、`state_val`（当 `follow_children=1`）及 `(root_tgid, root_start_boottime)` 精确复制到子任务，同时消除 double-fork 洗白；在 `lsm_bprm_check` 中严格等待 `evaluate_hook()` 返回 `0` 放行后再提交新 `binary_path`。
- **落盘 *NODROP* 风格的每任务背压隔离**：在 `TASK_STATE` 内嵌轻量令牌桶（`last_emit_ns`、`burst_tokens`），单进程高频产生审计事件时仅在超限时折叠计数并发送一条聚合丢包告警，防止单一恶意或故障进程打爆 `LSM_EVENTS`（同时将 `LSM_EVENTS` 默认容量提升至 2–4 MiB，按核数自适应配置）从而致盲全机其他进程的高危阻断告警。

---

### 1.4 `bprm_check_security` 提取 `argv` 的内核执行时机陷阱（审校 `unify-core-ebpf-and-lsm-depth`）

活跃提案 `unify-core-ebpf-and-lsm-depth` 计划在 `bprm_check_security` 内读取 `bprm->mm` / `bprm->p` 以支持内核态 `matchArgs` 规则阻断。这在 Linux `fs/exec.c` 的实际执行流中是一个极易踩中的深坑：

```mermaid
sequenceDiagram
    participant U as Userspace (execve)
    participant E as fs/exec.c (bprm_execve)
    participant LSM as security_bprm_check (BPF-LSM)
    participant MM as begin_new_exec / exec_mmap

    U->>E: sys_enter_execve(filename, argv, envp)
    Note over U,E: [竞态窗口] 多线程 CLONE_VM 可并发修改用户态 argv 指针内容
    E->>E: alloc_bprm() 创建临时新 bprm->mm (尚未成为 current->mm)
    E->>E: copy_strings() 将 argv/envp 拷贝进内核物理页数组 bprm->page[]
    E->>LSM: search_binary_handler() -> security_bprm_check(bprm)
    Note over LSM: 关键事实：此时 current->mm 仍是父进程旧地址空间！<br/>bprm->p 指向未映射到 current->mm 的地址，<br/>直接 bpf_probe_read_user(bprm->p) 失败或读到旧进程内存！
    alt 规则返回 -EPERM
        LSM-->>U: 干净阻断，不破坏调用进程
    else 放行
        E->>MM: begin_new_exec() -> exec_mmap(bprm->mm) 切换页表
        MM->>MM: security_bprm_committed_creds(bprm)
        Note over MM: 此时无法返回 -EPERM，仅能 bpf_send_signal(SIGKILL)
    end
```

根据上述内核生命周期，实现 `matchArgs` 存在三条真实技术路线，必须清醒权衡其安全边界与维护成本：

| 路线 | 内核挂载点与读取方式 | TOCTOU 安全性 | 同步阻断语义 | Verifier 与跨内核维护复杂度 |
| --- | --- | --- | --- | --- |
| **路线 A**：`sys_enter_execve{,at}` 预采集 | 在 syscall 入口 `bpf_probe_read_user_str` 读 `argv[0..N]` 存入 `TASK_STORAGE`，`bprm_check_security` 直接复用 | **存在弱点**：共享 `CLONE_VM` 的恶意多线程可在 `sys_enter` 返回后、`copy_strings()` 前竞态篡改用户内存，实现参数偷换 | 支持干净返回 `-EPERM` | 低（Linux 5.10–6.12 全版本稳定，Falco/Tracee 常用） |
| **路线 B**：`bprm_check_security` 直读 `bprm->page[]` | 在 `bprm_check_security` 从 `bprm->vma` / `bprm->mm` 的页表或 `bprm->page[idx]`（早期内核）经内核直接映射读取 `copy_strings()` 落盘后的副本 | **零 TOCTOU**：内核已完成用户态拷贝，攻击线程无法再修改 | 支持干净返回 `-EPERM` | **极高**：Linux 5.8+ 移除了 `bprm->page[]` 静态数组改为匿名临时 `bprm->vma` 页表（`get_user_pages_remote`），eBPF 无法安全遍历未切换 `mm` 的多级页表，且跨架构 `vmemmap` 偏移极易碎裂 |
| **路线 C**：`bprm_committed_creds` 后置读取 | `exec_mmap` 切换完成，新 `current->mm->arg_start..arg_end` 已映射，可睡眠 `bpf_copy_from_user_task()` 零竞态读取真实已生效参数 | **零 TOCTOU**：新地址空间已就位且原 `CLONE_VM` 已在 `begin_new_exec` 解除 | 不可返回 `-EPERM`，只能 `bpf_send_signal(SIGKILL)` 强杀（已产生部分执行上下文切换） | 中（需 Linux 5.18+ `bpf_copy_from_user_task` 或 5.11+ `bpf_probe_read_user`） |

**面向本仓的工程结论（修订 `unify-core-ebpf-and-lsm-depth` 建议）**：
不要在 `bprm_check_security` 中盲目去读 `bprm->p`（必然读错或失效）。推荐采取 **“A + C 分层双校验”**：
- **前置同步拦截（路线 A）**：在 `tp/syscalls/sys_enter_execve{,at}` 采集前 8 个参数（上限 512 字节）写入 `TASK_STORAGE`，供 `bprm_check_security` 做常规命令行匹配并返回 `-EPERM`；同时在策略文档中显式注明“纯 `matchArgs` 在 `bprm_check` 阶段无法防御 `CLONE_VM` 高阶竞态”。
- **高危零 TOCTOU 兜底（路线 C）**：对配置了 `strictZeroToctou: true` 或触发过 `CLONE_VM` 标志的进程，在 `lsm.s/bprm_committed_creds` 二次读取 `current->mm->arg_start..arg_end`，一旦发现与 `sys_enter` 采集快照不一致（参数篡改铁证）或命中阻断条款，立即 `bpf_send_signal(SIGKILL)` 并上报高危反逃逸告警。

---

### 1.5 网络盲区、内存保护冲突、反致盲与 Verifier 演进

1. **网络微隔离与 BTF 结构体修复**：
   - `xdr_lsm.bpf.c` L54–58 的 `struct mnt_namespace` 声明了匿名 `struct { u32 inum; } ns;`，L70 的 `struct sock` 声明了内核 BTF 中并不存在的 `__sk_common_skc_family` 字段。虽然当前 `sock` 结构体字段尚未被直接引用、仅靠 `sock_ptr->type` 推断协议，但一旦扩展到读真实 `skc_family`/`sk_protocol` 或在严格 BTF 校验器下加载，就会直接报错。统一内核工程时应改为从标准内核 BTF 生成的精简 `vmlinux.h`（或精确对齐 `struct ns_common ns` 与 `struct sock_common __sk_common`）。
   - 未连接 UDP 报文（DNS 隧道、WireGuard、QUIC C2）直接调用 `sendto()`/`sendmsg()` 而从不调用 `connect()`，彻底绕过 `lsm/socket_connect`；必须补齐 `SEC("lsm/socket_sendmsg")` 解析 `struct msghdr *msg->msg_name`。
   - Java / Go / Node.js 在 Linux 上默认创建双栈 `AF_INET6` 套接字，访问 `10.0.0.1` 时内核收到的是 `::ffff:10.0.0.1`（前 10 字节 `0x00`，第 11–12 字节 `0xff`）。`populate_sockaddr()` 必须自动将其归一化回 `AF_INET`，否则全仓 IPv4 CIDR 封禁与内网横向移动规则对双栈应用全部形同虚设。
2. **`lsm/file_mprotect` 与 JIT 运行时的跨面冲突**：
   - 拦截匿名内存从可写变为可执行（`W -> X`，即 `PROT_EXEC` 且 `vma->vm_file == NULL`）能有效扼杀内存反射加载 shellcode 与无文件木马，但 JVM HotSpot、Node.js V8、PyPy 以及本仓应用提案中 `rasp-go` 内嵌的 `wazero` JIT 编译器都会合法执行相同的 `mprotect(PROT_READ | PROT_EXEC)`。
   - **必须确立的工程边界**：默认不开启全局无条件 `file_mprotect` 阻断；规则引擎在编译器层强制要求 `file_mprotect` 阻断条款绑定明确作用域（如针对非 JIT 解释器、特定容器 Cgroup 或已染色的异常进程 `state_req`），并为签名校验通过的 JIT 二进制保留可审计豁免白名单。
3. **对抗进攻性 eBPF（*ebpfkit* / *TripleCross* / *boopkit*）的内核级自保护闭合**：
   - 具备 `CAP_BPF` / `CAP_SYS_ADMIN` 的提权攻击者不一定会直接删二进制文件，而会通过 `bpf(BPF_LINK_DETACH)` 摘掉探针挂点、`bpf(BPF_MAP_UPDATE_ELEM)` 直接把 `ACTIVE_CFG` 改成 `MODE_DISABLED`，或者用 `mount --bind /tmp/empty /etc/xdr` 挂载遮蔽配置目录。
   - 需在 `xdr_lsm.bpf.c` 中补齐三道内核自保闸门：(a) `SEC("lsm/bpf")`（拦截非本 `agent_pid` 发起的对已注册受保护 `prog_id`/`map_id` 的写/卸操作，并可按策略审计未授权的 `BPF_PROG_LOAD`）；(b) `SEC("lsm/bpf_map")`（拒绝非本探针进程获取自身核心 Map 的 `FMODE_WRITE` 写权限）；(c) `SEC("lsm/sb_mount")` 与 `lsm/move_mount`（拒绝将任何文件系统挂载覆盖到受保护目录 inode 上）。
4. **eBPF Verifier 形式化研究与跨内核版本（5.10–6.12）维护纪律**：
   - Verifier 本身是复杂的抽象解释器，学术界通过 **Prevail**（PLDI 2019，区间抽象域验证）、**Jitterbug**（OSDI 2020，BPF JIT 正确性验证）与 **Agni**（CAV 2023，发现 Linux Verifier 多处 tnum/区间范围分析 soundness 漏洞）揭示了 Verifier 在不同内核小版本间对边界收敛行为的剧烈变动。
   - 实操中，`xdr_lsm.bpf.c` 应严禁依赖脆弱的编译器优化来“碰巧通过” Verifier：对所有 `len` 变量使用 `asm volatile` 屏障或显式掩码（`len &= (PATH_PATTERN_LEN - 1)`），对 Linux 5.10/5.15 保持 `#pragma unroll` 小界循环、仅在探针检测到内核 >= 5.17 时启用 `bpf_loop()`，并在 CI 中用轻量 QEMU/Virtme-ng 跑通 5.10 LTS、5.15 LTS、6.1 LTS、6.6 LTS、6.12 五档内核加载测试矩阵。

---

## 2. 开源 Linux eBPF 安全引擎横向深度对比

| 维度 | **Cilium Tetragon** | **Aqua Tracee** | **Falco (`modern_ebpf`)** | **KubeArmor** | **本仓 `planes/host/bpf`** |
| --- | --- | --- | --- | --- | --- |
| **核心挂载路线** | `kprobe` + `fentry`/`fexit` + `BPF-LSM`（强项在内核 `override_return` / `SIGKILL` 同步阻断） | `tracepoint` + `kprobe` + 可选 `BPF-LSM`（偏深度行为检测与取证） | `raw_tracepoint` + `fentry`（通过 `libpman` 管理，纯异步观测不做内核同步拦截） | `BPF-LSM` 为主，老内核回落 AppArmor / SELinux 策略生成 | 单探针原生 CO-RE `BPF-LSM` + 统一遥测（零外部 C 依赖） |
| **内核态过滤与执行机制** | `TracingPolicy` 编译为内核通用 selector 状态机，内核态同步决策并直接 `SIGKILL` / `override` | 内核态采集+轻量过滤，大部分签名逻辑在用户态 Go/Rego 评估 | 内核态仅做系统调用事件归一化，全部检测规则在用户态 C++ 引擎执行 | 内核态 LSM 同步返回 `-EPERM`，以进程/文件/能力三元组为主 | 双槽 `Bank A/B` 零空窗热切换 + 静态防自锁编译器 + 1:1 Rust 仿真器 + 有状态跨挂点染色 |
| **路径还原策略** | `d_parent` 逆向遍历拼接 + 挂载点处理（`bpf_d_path` 仅在安全挂点使用） | 逆向遍历 `dentry->d_parent` + 挂载树拼接 | 内核态 `d_path` / 字符串拼接 | 结合 `bpf_d_path` 与 `dentry` 遍历 | 当前 `file_open`/`bprm` 用 `bpf_d_path`，`unlink`/`rename` 存在缺陷（需按 1.2 节补齐逆向拼接） |
| **内存与依赖栈** | Go 控制面 + C BPF（高并发下 Go GC 相对可控，但二进制体积大） | Go + libbpfgo（CGO 依赖 libbpf） | C++ (`libs`) + `libbpf`，静态体积中等、C++ 构建链重 | Go + Cilium `ebpf` 纯 Go 加载器 | 纯 Rust `xdr-agent` + Aya 加载器 + CO-RE C（零 CGO、极低常驻内存） |
| **许可证合规性** | 用户态 Apache-2.0；**BPF C 程序多为 GPLv2**（不可直接拷贝代码进本仓 Apache-2.0 内核文件） | 用户态 Apache-2.0；**BPF 内核态含 GPLv2** | Apache-2.0（`libs` BPF 部分为 MIT/GPLv2 双许可） | Apache-2.0（BPF 部分双许可 GPL/Apache） | 全仓 Apache-2.0（内核声明 `Dual BSD/GPL` 兼容 Linux GPL-only Helper 同时保持自身代码净室合规） |

**核心借鉴提炼**：
- 应深入研究 **Tetragon** 的 `bpf/process/bpf_generic_lsm_core.c` 与 `bpf/lib/bpf_d_path` 思想（尤其是如何拆分大型策略评估为 BPF Tail Call 规避单程序百万指令 Verifier 复杂度上限，以及如何在多挂载点环境下拼接 `dentry` 路径）；
- 应借鉴 **Falco `modern_ebpf`** 的每 CPU/自适应 RingBuf 背压告警指标设计；
- 坚决保留本仓差异化优势：**纯 Rust 编译期防自锁校验 + 1:1 仿真器 + 双槽原子切页 + 跨挂点有状态攻击链染色**（这是 Tetragon/KubeArmor 均未原生统一提供的零误杀灰度闭环能力）。

---

## 3. Windows 主机内核演进路线抉择：传统内核驱动栈 vs `eBPF-for-Windows`

Windows 在企业终端与服务器占据半壁江山。当前 `planes/host/agent/src/collector/windows/` 与 `respond/windows/` 已落地用户态 ETW/WMI/Job Object/WFP 规则基线，但要实现与 Linux `BPF-LSM` 对等的**防篡改、防文件加密（勒索阻断）与进程创建同步拦截**，必须在两条内核路线间做出清醒决断。

### 3.1 路线对比分析

| 对比维度 | 路线 A：Windows 原生安全内核驱动栈（Minifilter + Callbacks + WFP + ETW-TI） | 路线 B：Microsoft `eBPF-for-Windows`（`ebpfcore.sys` + `netebpfext.sys`） |
| --- | --- | --- |
| **文件同步阻断（勒索/敏文）** | **完整成熟**：`FltMgr` 文件系统 Minifilter（`IRP_MJ_CREATE` / `WRITE` / `SET_INFORMATION` 同步拦截与重解析点解析） | **缺失**：当前扩展点主要覆盖网络层（XDP、`bind`、`sock_addr`、`cgroup_sock`），无生产级 VFS 文件读写同步阻断挂点 |
| **进程创建与自保护** | **完整成熟**：`PsSetCreateProcessNotifyRoutineEx`（可同步拒绝进程启动并拿完整命令行）；`ObRegisterCallbacks`（剥离外部进程打开 Agent 的 `PROCESS_TERMINATE`/`VM_WRITE` 句柄权限，实现硬件级防杀） | **缺失**：无等价的内核对象句柄剥离机制，无法防管理员级 `taskkill` / 进程注入致盲 |
| **隐蔽内存注入观测** | **完整成熟**：`ETW Threat-Intelligence (ETW-TI)` 提供跨进程 `VirtualAllocEx` / `WriteProcessMemory` / `CreateRemoteThread` / `NtMapViewOfSection` 遥测 | **不支持** |
| **网络微隔离** | `WFP`（Windows Filtering Platform）ALE 授权层同步放行/阻断，支持进程 PID 与应用路径绑定 | 支持 XDP 与 `sock_addr` 过滤，吞吐表现优异，适合纯网络包过滤场景 |
| **签名、准入与合规门槛** | **极高**：需 Microsoft EV 代码签名证书 + HLK/Attestation 签名；加载 `ObRegisterCallbacks` 需驱动链接 `/INTEGRITYCHECK`；消费 `ETW-TI` 必须通过微软 MVI（Microsoft Virus Initiative）申请 **ELAM + PPL（Protected Process Light - Antimalware）** 签名 | 仍需内核驱动签名（使用微软签名的运行时 + 经 *Prevail* 验证器编译的原生驱动或 JIT，生产落地仍需驱动签名流程） |

### 3.2 Windows 驱动开发的真实深坑与本仓务实路线

若直接投入 Windows 内核驱动开发，有四个高发致命坑必须前置规避：
1. **Minifilter `IRQL` 与分页 I/O 死锁**：在 `IRP_MJ_CREATE` / `IRP_MJ_WRITE` 的 `PostOperation` 回调中，执行环境可能处于 `DISPATCH_LEVEL`（不可分页），或在 `IRP_PAGING_IO` 路径上调用 `FltGetFileNameInformation()` 查询文件名会触发二次 VFS I/O 重入导致整机死锁（BSOD `0x0A` / 系统卡死）。正确做法是在 `PreCreate`（`PASSIVE_LEVEL`）解析并规范化路径后存入 **StreamContext / StreamHandleContext**，后续 `Write`/`Cleanup` 回调只做 O(1) 内存读上下文。
2. **WFP 重注入环路与调用深度溢出**：在 ALE/Transport 层修改或重注入报文时，若未通过 `FwpsQueryPacketInjectionState0` 识别自身注入的包，会立刻形成无限递归重入栈溢出蓝屏。
3. **BYOVD（自带易受攻击驱动）与反篡改**：驱动暴露的 `IOCTL` 设备对象若未用严格 SDDL（仅限 `SYSTEM` + 签名校验的 `xdr-agent` PID/SID）锁定，自身就会沦为攻击者用来强杀其他安全软件的 BYOVD 武器；同时 *PPLFault* 等攻击表明，即便拿到 PPL 保护，仍需防范加载未签名 DLL 与用户态配置篡改。
4. **Rust 内核开发成熟度**：微软官方维护的 `windows-drivers-rs` 正在演进，但目前 WDM/WDF/FltMgr 的高阶宏与静检工具（Static Driver Verifier / CodeQL for Drivers）仍以 **极简 C（遵循 SAL 注解与 WDK 静态分析）** 最稳定可靠。

**本仓 Windows 演进建议**：
- **不将主机层文件/进程防护押注在 `eBPF-for-Windows`**（`eBPF-for-Windows` 仅作为未来 Windows 节点 `planes/network/xdp-guard` 的可选网络加速层保留观察）。
- **分两阶段演进**：阶段一深化当前纯用户态基线（`xdr-agent` 已有的 ETW + WFP 用户态调用 + Job Object），增加 `Protected Service` 加固与防降级心跳；阶段二在 `planes/host/windows-driver/` 下编写一个**极简、无复杂业务逻辑的 C 内核薄驱动**——只负责 `PsSetCreateProcessNotifyRoutineEx`、`ObRegisterCallbacks`（自保护）与 `FltMgr` 关键路径拦截，复用 [`crates/xdr-lsm-policy`](../../crates/xdr-lsm-policy) 的同一套扁平二进制策略 ABI，绝不在 Windows 内核里解析 JSON 或做复杂字符串正则。

---

## 4. macOS 主机演进路线：EndpointSecurity Framework（ESF）深水区

自 macOS 10.15 起 Apple 全面废弃内核扩展（KEXT），现代 macOS 主机安全探针的唯一合规架构是 **System Extension + EndpointSecurity Framework (`libEndpointSecurity`) + NetworkExtension**。

### 4.1 macOS 最大工程杀手：`ES_EVENT_TYPE_AUTH_*` 硬截止时间（Deadline）

与 Linux `BPF-LSM` 在内核同步栈中受 Verifier 强制有界不同，macOS ESF 将 `ES_EVENT_TYPE_AUTH_EXEC`、`ES_EVENT_TYPE_AUTH_OPEN` 等同步阻断事件通过 Mach IPC 投递到用户态守护进程，但每个 `es_message_t` 携带一个内核硬性 **`deadline`（`mach_absolute_time` 时钟滴答，通常仅数秒乃至更短）**：

- **致命后果**：如果用户态安全扩展因互斥锁竞争、内存分配器阻塞、同步查询本地 SQLite/磁盘文件、或同步等待网络响应，未能在 `deadline` 到期前调用 `es_respond_auth_result()`（或 `es_respond_flags_result()`），**XNU 内核会直接向安全扩展发送不可捕获的 `SIGKILL` 强行杀掉探针**；在重启拉起窗口内全机防护完全失明，若连续超时甚至引发系统登录/进程启动雪崩卡顿。
- **递归自观测风暴（Self-Observer Feedback Loop）**：如果安全扩展自身写 Spool 文件（`xdr-spool`）、读策略文件或发日志时触发了自己的 `AUTH_OPEN` / `NOTIFY_WRITE` 回调，会瞬间形成自我放大死锁。

### 4.2 面向本仓的 macOS ESF 架构设计要点

```mermaid
flowchart LR
    XNU["XNU Kernel\nEndpointSecurity Subsystem"]
    MUTE["es_mute_process / es_mute_path\n静默自身 PID、Spool 与高频系统噪音"]
    AUTH["AUTH 专用实时线程\n零分配、无锁读快照\n直接匹配 xdr-lsm-policy 扁平表"]
    RING["有界无锁环形队列\n(满时丢弃并计丢包，绝不反压 AUTH)"]
    NOTIFY["NOTIFY 异步工作线程池\n事件富化、血缘拼装、写入 xdr-spool"]

    XNU --> MUTE
    MUTE -- "ES_EVENT_TYPE_AUTH_*" --> AUTH
    AUTH -- "< 500 us 立即 es_respond_auth_result" --> XNU
    AUTH -. "仅拷贝轻量审计头" .-> RING
    MUTE -- "ES_EVENT_TYPE_NOTIFY_*" --> RING
    RING --> NOTIFY
```

1. **物理隔离 `AUTH` 与 `NOTIFY` 客户端实例**：不要在单个 `es_client_t` 回调线程里同时处理同步裁决和异步日志落盘。建立两个独立 `es_client_t`：
   - **`AUTH` 客户端**：运行在高优先级实时线程，复用 [`crates/xdr-lsm-policy`](../../crates/xdr-lsm-policy) 的原子双槽扁平策略内存结构（Rust `arc-swap` 无锁读），禁止在回调内做任何堆分配、文件 I/O、DNS 解析或跨进程锁等待，同时启用内核结果缓存（`cache = true` 仅用于确定性静态放行规则，避免重复唤醒用户态）。
   - **`NOTIFY` 客户端**：接收 `NOTIFY_EXEC`、`NOTIFY_FORK`、`NOTIFY_EXIT`、`NOTIFY_MMAP` 等高流量审计流，异步消费后送入 [`crates/xdr-spool`](../../crates/xdr-spool)。
2. **启动即注册精确静音表（Muting）**：在订阅事件前立即调用 `es_mute_process` 静音自身与 `xdr-tray` 审计令牌（`audit_token_t`），并利用 macOS 12+ 的 `es_mute_path`（`ES_MUTE_PATH_TYPE_TARGET_PREFIX`）静音 Spotlight/TimeMachine/系统缓存高频只读噪音目录，避免 Mach 队列溢出。
3. **签名、权限与部署前置约束**：生产发布必须具备 Apple 审批的 `com.apple.developer.endpoint-security.client` Entitlement、公证（Notarization）以及企业 MDM 下发的 TCC **Full Disk Access (FDA)** 配置描述文件；纯 Rust 实现可通过薄 C FFI 绑定 `libEndpointSecurity.tbd`（系统动态库，零第三方 C 依赖）无缝复用 `crates/xdr-{proto,spool,safepath,lsm-policy}` 全部底座。
