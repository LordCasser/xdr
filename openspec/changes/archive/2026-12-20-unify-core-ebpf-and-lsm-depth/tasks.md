## 1. Tier 1 策略 ABI/编译器/仿真器与容器安全取件底座（`crates/`）

- [x] 1.1 扩展 `crates/xdr-lsm-policy` 支持 `socket_sendmsg`、`memory_exec`（含防误杀全局 JIT 静态门禁）、`cred_escalate`、`matchArgs`（含 `Contains`/`NotContains` 与 `strictZeroToctou`）、`lsm/bpf` & `sb_mount` 自保护标志、双槽 `LPM_TRIE`/`HASH` 命名集合与 1:1 仿真器单测。
- [x] 1.2 在 `crates/xdr-safepath` 实现 `open_in_container_root`（`pidfd + mnt_ns + openat2(RESOLVE_IN_ROOT)` + `fstatfs` 伪文件系统校验）及单测。

## 2. Linux 正交双组 CO-RE C 内核引擎与 Netlink Conntrack（`planes/host/bpf/` & `collector/linux/` & `policy/`）

- [x] 2.1 移除 `planes/host/bpf/ebpf/` 与 `aya-build`，编写共享头文件 `xdr_bpf_common.h`、H1 遥测 `xdr_telemetry.bpf.c`（兼容 4.18+ BTF、2 MiB RingBuf、每任务限流、`kretprobe/inet_csk_accept` 与 `trigger_peer`）与 H2 阻断 `xdr_lsm.bpf.c`（5.11+ `TASK_STORAGE`、`task_alloc`、16 层逆向 `d_parent`、双端 `inode_rename` 自保护、双阶 `matchArgs`、`socket_sendmsg` + IPv4-in-IPv6、`file_mprotect`、`task_fix_setuid`、`lsm/bpf`/`sb_mount`、双槽集合）。
- [x] 2.2 更新 `build.rs`、`policy/linux.rs`（双槽集合刷写、新增钩子与 `process_guid` 回填）、`collector/linux/linux.rs`（`AsyncFd<RingBuf>`）与新建纯 Rust `collector/linux/conntrack.rs`（Netlink Conntrack NAT 解析与 `NatTable` 单测）。

## 3. 跨平台网络两级采样、Windows `4624 LogonId` 桥接与容器取件接入

- [x] 3.1 升级 `collector/common/netwatch.rs` 为跨平台 `(process_guid | pid, dst, dport)` 两级采样 + 横向端口前 8 个 `sport` 保真 + 16,384 槽位 `RecentConnRing`，填充 `nat_conn_tuple`/`session_uid`/`cgroup_id`。
- [x] 3.2 新建 `collector/windows/logon_session.rs` 并在 `authwatch_win.rs` / `windows.rs` / `netwatch_win.rs` / `persistwatch.rs` / `isolate_windows.rs` 完成 `4624 TargetLogonId -> Token AuthenticationId` 桥接与 Windows 交叉编译清零；在 `respond/common/artifact.rs` 接入 `CONTAINER_FILE`。

## 4. 集成接线、文档同步与全平台门禁归档

- [x] 4.1 接线 `collector/mod.rs`，更新 `planes/host/README.md`、`docs/architecture.md` 与 `AGENTS.md`，通过双 CO-RE C `-Werror` 编译、Windows `x86_64-pc-windows-gnu` 交叉编译、全量 Clippy/测试与 OpenSpec 归档验收。
