# Design: 宿主机单探针 Kubernetes CRI 容器归因与 Pod 监听/发行版资产增强

> **权威性声明**：本文档配合 `openspec/specs/endpoint-telemetry/design.md` 交代 K3s/containerd CRI 元数据提取、文件事件归属与 `5001` 托管容器网络命名空间/发行版盘点的设计决策与边界。线级属性与 `5001` 字段格式见 `docs/protocol.md`。

## 1. 结构设计

1. **`Container` 标识模型双字段共存（12 位 `uid` + 64 位 `full_id`）**：
   - 保持 `uid` 为 12 位短 hex ID，使原有 Docker/Podman/LXC 逻辑、测试与历史日志查询零破坏；新增可选 `full_id` 承载 containerd/Docker 完整 64 位容器 ID 以便精确查询 CRI 目录与作为标准 `container.id` 输出。
   - `respond/common/container.rs` 的容器网络隔离定位采用与 `respond/common/artifact.rs` 对称的前缀匹配（`>= 12` 位 hex 前缀一致或精确相等），兼容平台下发 12 位或 64 位目标 ID。
2. **多格式 Kubernetes cgroup 识别与无符号链接有界配置读取**：
   - `container.rs` `identify()` 按优先级覆盖 systemd `.scope`（`cri-containerd-` / `docker-` / `libpod-` / `crio-`）、systemd colon-slice（`*:cri-containerd:<64hex>`）与 `cgroupfs`（`kubepods*/.../pod<pod_uid>/<64hex>`），在缺少 CRI `config.json` 时仍可保留 `pod_uid` fallback。
   - 对 `containerd` 容器，使用 `xdr_safepath::open_regular_leaf_nofollow` + `Read::take(512 * 1024 + 1)` 从 `/run/k3s/containerd/.../k8s.io/<full_id>/config.json` 或 `/run/containerd/...` 提取 `io.kubernetes.cri.*` annotations；若因容器冷启动尚未写盘导致 `k8s_namespace` 缺失，对缓存条目施以 `5s` 短 TTL 避免永久空缓存。
3. **两阶段按 `netns` 分组构建 Pod 清单与免 `setns` 读取**：
   - `hosted::snapshot()` 先枚举 `/proc/[pid]` 收集非宿主机 `netns` 的容器候选并按 `(dev, ino)` 分组，再对每个 `netns` 仅抽取一次 Pod IP（短生命周期 `CLONE_NEWNET` 线程）与 Pod 监听端口（直接有界读取 `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` 并调用 `inventory_linux::parse_proc_net`，读写前后核验 `netns(pid)` 未因 PID 复用变更），消除单趟遍历先命中 `pause` 容器导致业务容器丢失的竞态，同时避免同一 Pod 多次进出网络命名空间。
   - 说明：`inventory_linux::ephemeral_low()` 读取宿主 `/proc/sys/net/ipv4/ip_local_port_range` 过滤非固定 UDP 端口；若极端 Pod 通过 `securityContext.sysctls` 自定义临时端口下界，采用宿主默认范围作保守过滤。
   - 每 Pod 监听上限 `64` 条（按 `(proto, port, addr)` 去重排序，不含易变 `inode`），全局托管容器清单上限 `256` 条，确保 `5001` 资产事件单条稳态远低于 `xdr-spool` 的 `4 MiB` 批上限。
   - 容器发行版通过 `xdr_safepath::open_in_container_root(pid, Some(mnt_ns_ino), ...)` 依次尝试真实普通文件 `/usr/lib/os-release` 与 `/etc/os-release`（规避 Debian/Ubuntu `/etc/os-release` 相对符号链接被 `RESOLVE_NO_SYMLINKS` 拒绝），并清理 ASCII 控制字符。

## 2. 被拒方案

| 被拒方案 | 拒绝原因 |
| --- | --- |
| 在每条 Pod 内继续部署伴生采集器（Sidecar） | 节点 3.6 GiB 内存下多容器 Sidecar 浪费内存且破坏只读业务隔离基线；宿主机 `xdr-agent` 本身可直视全部容器与 `/proc/<pid>/net/*` |
| 直接把 `Container.uid` 改为 64 位字符串 | 会破坏现有 Docker/Podman/LXC 短 ID 契约及 `respond/common/container.rs` 等 12 位 ID 调用方 |
| 使用 `std::fs::read_to_string` 直接读取 CRI `config.json` 与 `/proc/<pid>/net/*` | 无上限读取存在 FIFO 阻塞或超大文件 OOM 风险，必须通过 `O_NOFOLLOW` + `Read::take` 有界防护 |
