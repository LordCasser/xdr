# Change Proposal: 主机层正交 CO-RE C 双组内核引擎、LSM 纵深消缺、跨机精准因果采集与容器安全取件

## Why

在确立“正交货架化、零耦合、按需部署”与方案 A（纯 CO-RE C 内核 + 纯 Rust `aya` 加载器）之后，主机防护面（`planes/host` + `crates/xdr-lsm-policy` + `crates/xdr-safepath`）仍有 8 项在深度源码审计中暴露的硬伤（F1–F6、F10–F12）亟待一次性闭环收口：

1. **内核构建割裂与结构性并发/绕过缺陷（F1–F6）**：
   - `planes/host/bpf/ebpf/` 仍绑死 Rust nightly、`bpf-linker` 与 `sock_common` 硬编码偏移（`56`/`72`），且采用分核 `PerfEventArray`；
   - `xdr_lsm.bpf.c` 可睡眠 `SEC("lsm.s/...")` 共用 `PERCPU_ARRAY`（`EVAL_SCRATCH`）存在同核抢占数据串话（F1）；`inode_unlink`/`inode_rename` 仅取 `d_name` 导致全路径规则静默失配且 `inode_rename` 漏检目标 `new_dentry` 覆盖自保护（F2）；`PROC_STATE` 全局 LRU 表存在 double-fork 洗白、PID 复用误杀、高频 fork 驱逐洗白及 `exec` 被拒前误写身份（F3）；网络挂点缺 `socket_sendmsg` 且未解包双栈 `::ffff:a.b.c.d`（F4）；缺少双阶 `matchArgs`、作用域受限的 `file_mprotect`、`task_fix_setuid`、`lsm/bpf`/`sb_mount` 反致盲以及双槽 `LPM_TRIE`/`HASH` 大规模集合索引（F5–F6）。
2. **跨主机精确进程因果链端侧断链（F10–F12）**：
   - Linux `ConnSampler` 硬编码 `pid = 0` 导致良性进程连接 60 秒内压掉攻击进程出站 `4001` 事件，且长驻进程二次横向连接丢失新临时 `sport`（F10）；
   - 容器出站 `inet_sock_set_state` 仅见 SNAT 前容器虚地址，入站软中断报 `pid = 0` 且跳过容器服务归属（F11）；
   - Linux 免登录服务 RCE 缺入站对端染色，Windows 已采 `4624`（含 `TargetLogonId` LUID）却未桥接至进程令牌 `AuthenticationId`（F12）。
3. **容器根安全取件尚未落地**：
   - `ArtifactSourceKind::ContainerFile` 已在协议层就位，但 `xdr-safepath` 尚未提供防僵尸竞态、防宿主机逃逸与防伪文件系统穿越的 `pidfd + mnt_ns + openat2(RESOLVE_IN_ROOT)` 容器取件原语。

## What Changes

1. **正交双程序组 CO-RE C 内核引擎（免 nightly / 免 `bpf-linker`）**：
   - 彻底移除 `planes/host/bpf/ebpf/` 子 crate 与 `aya-build`，提取共享 BTF 头文件 `planes/host/bpf/include/xdr_bpf_common.h`，分别构建：
     - **H1 遥测组（`planes/host/bpf/telemetry/xdr_telemetry.bpf.c`）**：零 `BPF-LSM` 与 `TASK_STORAGE` 依赖，兼容 Linux 4.18/5.4~6.12 BTF 内核，采用 2 MiB 保序 `RingBuf` + 每任务令牌桶，补齐 `kretprobe/inet_csk_accept` 精确容器入站进程归属与免登录 RCE `trigger_peer`；
     - **H2 强阻断与自保护组（`planes/host/bpf/lsm/xdr_lsm.bpf.c`）**：面向 Linux 5.11+ `BPF-LSM`，全面迁移至 `BPF_MAP_TYPE_TASK_STORAGE` + `lsm/task_alloc`，修复 F1–F6 全部并发、路径、自保护与双栈绕过缺陷，新增双阶 `matchArgs`、`file_mprotect`、`task_fix_setuid`、`lsm/bpf`/`lsm/bpf_map`/`lsm/sb_mount` 反致盲与双槽 `LPM_TRIE`/`HASH` 集合。
2. **跨平台策略 ABI 与容器安全取件底座升级（`crates/xdr-lsm-policy` & `crates/xdr-safepath`）**：
   - 扩展 `LsmPolicy` 模型、防自锁编译器（静态拦截无作用域全局 `file_mprotect` 阻断防误杀 JIT）、C/Rust ABI 与 1:1 仿真器；
   - 在 `crates/xdr-safepath` 新增 `open_in_container_root` 并在 `respond/common/artifact.rs` 接入 `ArtifactSourceKind::ContainerFile`。
3. **跨主机精确因果端侧三件套与 Windows 交叉编译清零（`planes/host/agent`）**：
   - 升级 `ConnSampler` 为跨平台按 `(process_guid | pid, dst, dport)` 两级采样 + 横向高危端口前 8 个 `sport` 保真 + 16,384 条定长 `RecentConnRing`；
   - 新增纯 Rust `NETLINK_NETFILTER` Conntrack NAT 监听器（`collector/linux/conntrack.rs`），自动填充容器出口 `nat_conn_tuple` 与入站 DNAT 外部源地址；
   - 新增 Windows `4624 TargetLogonId (LUID) -> TokenStatistics.AuthenticationId` 会话桥接（`collector/windows/logon_session.rs`），并清零 `x86_64-pc-windows-gnu` 交叉编译错误。

## Capabilities

### New Capabilities

无。

### Modified Capabilities

- `endpoint-telemetry`：收敛免 nightly 正交 CO-RE C 遥测组（4.18+ BTF）、容器入站 `inet_csk_accept` 与 `trigger_peer`、纯 Rust Netlink Conntrack SNAT/DNAT、全平台进程感知两级 `ConnSampler` + `RecentConnRing` 及 Windows `4624 LogonId` 会话桥接。
- `kernel-lsm-policy`：升级 5.11+ `TASK_STORAGE` 零竞态引擎、16 层逆向 `d_parent` 路径重建与双端 `inode_rename` 自保护、`socket_sendmsg` 与双栈 IPv4-in-IPv6 归一化、双阶 `matchArgs`、作用域受限 `file_mprotect`、`task_fix_setuid`、`lsm/bpf` & `sb_mount` 自保护及双槽 `LPM_TRIE`/`HASH` 集合索引。
- `response-and-forensics`：新增经 `pidfd + mnt_ns + openat2(RESOLVE_IN_ROOT)` 加固的 `CONTAINER_FILE` 容器内文件带外流式取件。

## Impact

- 移除 `planes/host/bpf/ebpf/`、`Cargo.toml` `exclude` 条目与 `aya-build` 依赖，全仓回归 100% Stable Rust + 标准 `clang -target bpf` 构建链。
- `planes/host/agent` 在 macOS 本机同时通过原生测试、BPF C `-Werror` 编译检查与 Windows `x86_64-pc-windows-gnu` 交叉编译检查。
