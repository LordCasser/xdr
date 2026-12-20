# Change: 宿主机单探针 Kubernetes CRI 容器归因与 Pod 监听/发行版资产增强

## Why

在 Kubernetes（含 K3s）单节点或多节点业务集群上，若在每个业务 Pod 内额外部署伴生采集器，不仅带来额外的内存占用与安全面配置复杂度，也无法自然汇聚同一宿主机上各 Pod 网络命名空间与业务容器的精确归属。宿主机 `xdr-agent` 本身已共享同一内核并能通过 `/proc/<pid>/cgroup` 识别 `cri-containerd` / `containerd` 容器，但此前仅支持 `.scope` cgroup 格式、缺少 Kubernetes `cgroupfs`/`slice` 与 `config.json` 元数据提取，也不支持文件事件 `container` 写入与 OCSF `5001` 清单的 Pod 监听端口/容器发行版上报。

## What Changes

1. **cgroup 识别扩展与 containerd/CRI 运行时元数据提取（`planes/host/agent/src/collector/linux/container.rs` & `collector/common/registry.rs`）**：
   - `Container` 保持 `uid` 为 12 位短 hex ID（保持既有 `ISOLATE_CONTAINER` 与测试兼容），新增可选字段：`full_id`（64 位完整 hex，序列化为 `raw_json.container.id`）、`k8s_namespace`、`pod_name`、`pod_uid`、`container_name`、`container_image` 与 `is_pause_sandbox`（所有从外部读取的字段均剥离控制字符并截断至 `<= 256` 字节）。
   - `identify()` 同时识别 `cri-containerd-<64hex>.scope`、冒号分隔 systemd slice（`...:cri-containerd:<64hex>`）与 Kubernetes `cgroupfs`（`.../kubepods*/.../pod<uid>/<64hex>`，并可回退提取 `pod_uid`）。
   - 对 `containerd` 容器通过 `xdr_safepath::open_regular_leaf_nofollow` + `Read::take(512 * 1024 + 1)` 有界只读 `/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io/<full_id>/config.json` 与 `/run/containerd/io.containerd.runtime.v2.task/k8s.io/<full_id>/config.json`（超出 512 KiB 跳过）；通过 `io.kubernetes.cri.container-type == "sandbox"` 判定 `is_pause_sandbox`；缺失 `name` 时业务容器按 `<ns>/<pod>/<container>`、sandbox 按 `<ns>/<pod>` 组合，未查到 CRI 元数据时使用 5 秒短 TTL 缓存以容忍启动写盘竞态。
2. **文件事件容器归属与 `ISOLATE_CONTAINER` ID 兼容（`fswatch.rs` & `respond/common/container.rs`）**：
   - `fswatch.rs` 在文件事件组装中写入 `raw["container"] = c.to_json()`（优先复用 `ProcessRegistry` 登记的容器，未登记回 fallback `container::of(pid)`）。
   - `respond/common/container.rs` 对 12..=64 位十六进制容器标识支持 `>= 12` 位前缀匹配。
3. **统一事件属性升级（`crates/xdr-spool/src/priority.rs`）**：
   - `enrich_and_classify` 将 `raw_json.container` 中的 `uid`、`id`、`runtime`、`k8s_namespace`、`pod_name`、`pod_uid`、`container_name`、`container_image` 剥离控制字符并有界（`<= 256B`）写入 `AgentEvent.attributes`（保留 `container_uid` 并同步输出 `container.id`、`container.runtime`、`k8s.namespace.name`、`k8s.pod.name`、`k8s.pod.uid`、`k8s.container.name`、`container.image.name`）。
4. **托管容器 Pod 网络命名空间监听与容器发行版安全盘点（`planes/host/agent/src/collector/linux/{hosted.rs,inventory_linux.rs}`）**：
   - 先全量分组扫描非宿主机 `netns`，每 `netns` 仅读取一次 Pod `addrs` 与有界 `listeners[]`（读取前后验证 `netns(pid)` 防 PID 复用，`/proc/<pid>/net/*` 单文件限读 1 MiB，按 `(proto, port, addr)` 去重排序且不含 `inode`，每 Pod 最多 64 条监听防止 `5001` 撑爆 4 MiB Spool 批上限）。
   - 在每 `netns` 内保留全部非 `pause` 业务容器（仅当无业务容器时保留 `pause` 兜底，全局上限 `256`），各自传 `Some(mnt_ns_ino)` 调用 `xdr_safepath::open_in_container_root` 优先读取真实普通文件 `/usr/lib/os-release`、回退 `/etc/os-release`（8 KiB 上限 + UTF-8 有损解码 + 去控制字符截断 128 字符）。
5. **协议文档同步（`docs/protocol.md`）**：
   - 在 §2.1 与 §2.2 增补 `k8s.*`/`container.*` 扩展属性与 `5001` `device.containers[]` 字段说明。

## Capabilities

- **Modified**: `endpoint-telemetry`

## Impact

- 涉及 `crates/xdr-spool/src/priority.rs`、`planes/host/agent/src/{collector/common/registry.rs,collector/linux/{container.rs,hosted.rs,inventory_linux.rs,fswatch.rs},respond/common/container.rs}`、`docs/protocol.md`。

## Coupled Surfaces Audit

| 关联面 | 影响核对 |
| --- | --- |
| 协议兼容性（`proto/**`） | 无改动：复用 `AgentEvent.attributes` 标准 OTel `k8s.*`/`container.*` 语义键与 OCSF `5001` `device.containers[]` 可选字段；`Container.uid` 保持 12 位短 ID 不破坏既有消费者。 |
| 安全签名与信任边界 | 无改动：CRI `config.json` 与 `/proc/<pid>/net/*` 严格使用 `O_NOFOLLOW` / `Read::take` 有界只读；容器 `os-release` 携带 `mnt_ns_ino` + `openat2(RESOLVE_IN_ROOT \| RESOLVE_NO_SYMLINKS \| RESOLVE_NO_MAGICLINKS)` 并剥离控制字符防日志注入。 |
| 跨平台（Linux/Windows/Wasm）对称性 | Linux 专有路径均在 `#[cfg(target_os = "linux")]` 内；`Container` 数据模型与 `xdr-spool` 跨平台保持对称。 |
| 内核 BPF 验证器复杂度边界 | N/A：不改动 `planes/host/bpf/` 内核程序。 |
| 许可证纯洁性 | 无新增第三方依赖，保持 Apache-2.0。 |
| 离线与缺失降级行为 | 非 K8s 环境或配置不可读时平滑省略 `k8s_*` / `os_pretty_name` / `listeners`，不编造名称、不用宿主机 OS 代填容器发行版。 |
