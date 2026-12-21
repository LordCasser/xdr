## Why

在真实 Linux 宿主机（多组件共享同一 ext4 分区）生产联调中发现两类紧密关联的问题与一项控制面对账增强诉求：
1. **BPF-LSM `PROTECTED_INODES` 陈旧 Inode 复用导致同分区进程偶发 `-EPERM`**：`xdr-agent` 将自身状态文件（`session`、`trust-state.json`、`lsm-policy.dsse.json`、`exec-block.json`、`receipts/seen`、`receipts/<command_id>`）的 `(s_dev, ino)` 写入内核 `PROTECTED_INODES`。当 `xdr-agent` 通过 `temp + rename` 或 `unlink` 原子替换/删除上述文件时，部分路径未刷新 `PROTECTED_INODES`，且策略热更新在 `save_bytes_atomic` 之后存在最高 `50ms` 的 `BANK_SWAP_QUIESCE` 休眠窗口，导致刚归还 ext4 分配器的旧 `ino` 滞留于 `PROTECTED_INODES`；同分区上的 `xdr-master`（创建 `.rollouts.json.<uuid>.tmp`）或 `xdr-ndr-sensor`（创建 `spool/pending`）在 `open(O_CREAT | O_WRONLY)` 的 `vfs_create` 阶段复用该 `ino` 建出 0 字节文件后，在 `vfs_open -> lsm_file_open` 命中陈旧表项返回 `-EPERM` 并残留 0 字节临时文件。此外，用户态 `inode_keys_for_path` 除写入内核 `kernel_s_dev` 外还冗余写入 glibc `st_dev`（在内核 `sb->s_dev` 视角映射为 `MKDEV(0, raw_dev)` 匿名超块设备号），既消耗双倍配额又存在与容器匿名挂载碰撞的风险。
2. **主机隔离态与 `xdr-master` 管理通路双向对账缺口**：应用/网关探针已在 `Health` 上报 `"workloadIsolated"`，主机探针已在本地状态 IPC 暴露隔离态，但主机 `Health` 快照尚未上报 `"hostIsolated"`，且 `xdr-master` 的 `GET /v1/admin/fleet`（`ProbeRecord`）与多级级联 `GET /v1/admin/routes`（`SubtreeRouteEntry`）尚未暴露探针实报隔离布尔态，无法在控制面或上层 SOC 重启后直接完成双向隔离状态对账。

## What Changes

- **内核 + 用户态双层零空窗 `PROTECTED_INODES` 生命周期闭环（保留崩溃原子性）**：
  - 在 `planes/host/bpf/include/xdr_bpf_common.h` 的 `struct inode` 中以扁平 CO-RE 字段声明 `u32 __i_nlink;`（兼容 `aya-obj` 穿透内核 `vmlinux` 匿名联合体）并定义 `XDR_S_IFMT` / `XDR_S_IFDIR`；
  - 在 `planes/host/bpf/lsm/xdr_lsm.bpf.c` 将 `PROTECTED_INODES` 容量提升至 `1024`，在 `lsm_inode_unlink` 与 `lsm_inode_rename` 中于 `MODE_DISABLED` 短路前识别 `caller_tgid == cfg_snap.agent_tgid`：原子覆盖已受保护文件时 1 对 1 立即将新文件 `old_ino` 写入 `PROTECTED_INODES`（绝不将普通 `Spool` `.batch` 写入），并在被覆写/删除的目标非目录且 `__i_nlink <= 1` 时立即 `bpf_map_delete_elem` 清除旧 `(s_dev, ino)`（保留自升级硬链接 `.prev`）；
  - 在 Tier 1 `crates/xdr-lsm-policy` `PolicySimulator` 1:1 镜像 `agent_tgid` 的 `rename`/`unlink` 生命周期维护；
  - 在 `planes/host/agent` 移除 `inode_keys_for_path` 的冗余 `raw_dev` 双写（仅保留 `kernel_s_dev`），将 `isolation.nft` 纳入 `collect_protected_paths`，将 `apply_compiled` 的 `refresh_protected_inodes` 前置至 `BANK_SWAP_QUIESCE` 休眠之前，并在全部 `save_session`、`save_trust_state`、`IsolateHost`/`UnisolateHost` 及 `receipts.{reserve,finish,acknowledge,reject}` 路径补齐刷新。
- **主机 `Health.hostIsolated` 与 `xdr-master` 探针确认隔离态透出**：
  - `planes/host/agent` 在 `Health` 快照新增非阻塞缓存的 `"hostIsolated": bool`（启动恢复隔离后、执行 `IsolateHost`/`UnisolateHost` 后立即刷新，并在 `gRPC`/`https-json` 控制循环异步节流单飞刷新，绝不阻塞 Tokio）；
  - `master/server` 在 `ProbeRecord`（`GET /v1/admin/fleet`）与多级级联 `SubtreeNodeSummary` / `SubtreeRouteEntry`（`GET /v1/admin/routes`）新增 `#[serde(default)]` 的 `isolated`、`workload_isolated`、`host_isolated` 与 `isolation_reported` 四个纯增量字段，严格按 `ProbeLayer` 门控并由探针 `Health` 与已确认 `Succeeded` 的 OpenC2 隔离终态回执驱动（绝不轻信未执行的期望指令或 `Master`/`Network` 伪报）。

## Capabilities

### Modified Capabilities
- `kernel-lsm-policy`：明确 `agent_tgid` 在 `inode_rename`/`inode_unlink` 阶段的零空窗 `PROTECTED_INODES` 原子维护（含硬链接保留、防 `.batch` 占满与全模式维护）及用户态仅按内核 `super_block.s_dev` 单一规范键登记与全路径刷新。
- `response-and-forensics`：明确 `ISOLATE_HOST` / `UNISOLATE_HOST` 落盘的 `isolation.nft` 纳入自保护清单且主机 `Health` 快照以非阻塞方式如实上报 `"hostIsolated": bool`。
- `master-control-and-correlation`：明确 `GET /v1/admin/fleet` 与 `GET /v1/admin/routes` 按 `ProbeLayer` 严格暴露探针确认的 `isolated`、`workload_isolated`、`host_isolated` 与 `isolation_reported` 字段。

## Impact

- 100% 向后兼容，不破坏线级协议 `v1`、二进制 TLV `WIRE_VERSION = 1` 或 `KernelClause 584B` ABI，按 `docs/release.md` §2.1 归属补丁版本 `v0.1.4`。
- 受影响组件：`planes/host/bpf/`、`crates/xdr-lsm-policy/`、`planes/host/agent/`、`master/server/`、`docs/{protocol.md,architecture.md}`。
