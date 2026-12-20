# `endpoint-telemetry` 架构设计权威文档

> **权威性声明**：本文档是 `endpoint-telemetry`（单探针端点遥测采集、血缘与跨机因果坐标关联、内核 LSM 事件流汇聚、OCSF 资产快照统一上报、类型化事件头与特权守护进程/桌面托盘只读 IPC 隔离）能力面的架构与实现设计唯一权威（HOW）。线级协议字段定义以 `proto/**` 和 `docs/protocol.md` 为唯一权威。

## 1. 组件边界与模块拓扑

- `planes/host/agent/src/collector/mod.rs`：跨平台采集编排总入口，将 36 个子采集模块按 `common/`、`linux/`、`windows/` 物理归整，负责按 `Config` 生成采集代次（`generation`）、构造三级优先级双通道 `EventSink`、通过 `policy::bind_event_outlet` 将常驻内核 `BPF-LSM` `RingBuf` 审计流接入当前 `Critical` 优先级队列，并按平台分派进程、文件、网络、DNS、认证、内核模块与资产清单子采集器。
- `planes/host/agent/src/collector/common/config.rs`：定义策略配置结构，区分启动宽容解析（`Config::parse`，损坏回退安全默认）与在线热配置严格解析（`Config::parse_strict`，语法错误直接拒绝），以及单探针运行画像 `coexistence_mode()`（`unified_single_probe` / `modular_selective`）。
- `planes/host/agent/src/collector/common/{registry.rs, periodic.rs}`：维护绑定 OS 进程创建时间的 `ProcessRegistry` 全局血缘表、短命平凡退出（`< 2s` 且 `exit_code == 0`）抑制，以及 10 分钟窗口周期重复进程折叠与异常子进程/外连触发时的祖先链延迟补发。
- `planes/host/bpf/include/xdr_bpf_common.h` & `planes/host/bpf/telemetry/xdr_telemetry.bpf.c`：H1 遥测组纯 CO-RE C 内核引擎（零 `TASK_STORAGE`、零 `BPF-LSM`，兼容 Linux 4.18/5.4+ BTF 内核），使用单一 2 MiB `BPF_MAP_TYPE_RINGBUF`（`TELEMETRY_EVENTS`）与每任务限流令牌桶承载进程启停/argv/dup/TCP/UDP，并通过 `kretprobe/inet_csk_accept` 在容器/宿主机工作进程上下文精确提取 `pid`、`cgroup_id` 与 5 秒免登录 RCE `trigger_peer`。
- `planes/host/agent/src/collector/{linux/linux.rs, linux/conntrack.rs, linux/netlink.rs, windows/windows.rs, windows/logon_session.rs, common/netwatch.rs, common/poll.rs}`：双平台多级渐进降级采集与跨主机精确因果原语——Linux `AsyncFd<RingBuf>` 零拷贝消费与纯 Rust `NETLINK_NETFILTER` Conntrack SNAT/DNAT 映射（`NatTable`），全平台进程感知两级 `ConnSampler`（横向控制端口前 8 个 `sport` 保真 + 16,384 槽位 `RecentConnRing`），以及 Windows `4624 TargetLogonId -> TokenStatistics.AuthenticationId` 会话烙印桥接。
- `planes/host/agent/src/collector/{linux/fswatch.rs, windows/fswatch_win.rs}`：Linux（`fanotify` FID / `inotify`）与 Windows（`ReadDirectoryChangesW` 可取消重叠 I/O）对称限深递归敏感目录监控（`fileWatchRecursive` + `fileWatchMaxDepth`，硬上限 `16` 层）。
- `planes/host/agent/src/collector/common/liveness.rs`：采集通道静默自检探针与指数退避自动重建监工。
- `crates/xdr-spool/src/priority.rs`：跨防护面共享的事件出口单次扫描分类器，填充 `AgentEvent` 顶层 `activity_id`、`priority`、`target_path`、`attributes`。
- `planes/host/status-ipc/`（`xdr-host-status-ipc`）、`planes/host/agent/src/runtime/status.rs` & `planes/host/tray/`（`xdr-tray`）：将特权后台守护进程与桌面 GUI 托盘物理拆包，双方仅经只读单行 JSON 本机 IPC（Unix Socket / Named Pipe）交换最小状态摘要。

## 2. 核心架构与安全不变量

1. **采集绝不反压阻塞内核或业务线程**：`EventSink::send` 与内核 `LSM_EVENTS` `RingBuf` 投递出口一律执行非阻塞 `try_send`，队列满时按优先级丢弃并原子累加 `Health` 分级丢弃计数，严禁阻塞采集循环或内核环形缓冲消费泵。
2. **血缘因果单调与防 PID 复用**：`process_guid` 绑定 `(agent_id, pid, OS 进程创建时间)`；进程退出后活跃 PID 槽位立即失效；被周期折叠压住的父进程在派生非常规行为前必须先行按原始时间戳补发，保证下游图引擎血缘零断裂。
3. **单探针采集代次切换不影响常驻内核阻断**：当 `APPLY_CONFIG` 热切换采集代次时，`collector::spawn` 仅替换用户态 `PrioritySender` 绑定句柄（`policy::bind_event_outlet`），常驻内核 `BPF-LSM` 程序与 `RingBuf` 消费泵全程不卸载、不断流。
4. **自检脉冲零外泄**：`liveness` 注入的自检文件/进程脉冲必须在采集出口内部按确定性标记拦截销毁，严禁混入上报队列触发误报。

## 3. 关键架构决策

- **单探针统一汇聚遥测与内核 LSM 阻断事件流**：摒弃“外部 Cilium Tetragon 探针 + XDR 遥测探针”双进程伴生方案后，所有内核 `BPF-LSM` 阻断与影子审计事件直接在进程内经 `audit_to_agent_event` 转为 `Priority::Critical` 的 `AgentEvent`，复用同一开放标准数据出口（`otlp-grpc` / `otlp-http` / `jsonl`）与 `15%` 应急磁盘 Spool 预留空间；Linux SSH 授权公钥盘点快照同样作为 `class_uid = 5001` OCSF Inventory 事件附带 `xdr.snapshot.*` 元数据走同一数据流，消除私有 RPC 与跨进程日志拼接延迟。
- **在 `EventSink` 出口集中完成强类型路由头提取**：各子采集器专注产出归一化 OCSF JSON，由 `priority::enrich_and_classify` 在入队前统一提取 `activity_id`、`target_path`、`k8s.*`/`container.*` 与关键属性并定级，保证顶层元数据与 `raw_json` 100% 一致。
- **Linux K3s/CRI 零副作用识别与 `hosted` 双趟 Pod 枚举**：`container.rs` 识别 `.scope`、systemd `:cri-containerd:<64hex>` 及嵌套 `kubepods` cgroupfs 路径，通过 `O_NOFOLLOW` + 512 KiB 有界读取 CRI `config.json` 提取 Pod/容器/镜像标签（缺失时设 5s `CRI_MISSING_TTL` 重试）；`hosted.rs` 按 `netns` 聚合并优先保留非 `pause` 容器，遍历多候选 PID 对 `setns` 前 fstat 校验与有界 `/proc/<pid>/net/*` 监听端口读取均执行 `netns` 复用复核，并通过 Pass 1 锁定的 `mnt_ns_ino` 优先只读打开容器内 `/usr/lib/os-release`（再回退 `/etc/os-release`）。
- **Windows `ReadDirectoryChangesW` 内核递归配合用户态深度裁剪**：开启递归时在 `parse_records` 后通过纯函数 `within_max_depth` 计算相对子目录层数并丢弃超深噪声，在零额外句柄开销下实现与 Linux `inotify` 完全一致的限深语义。

## 4. 被拒方案对比

| 被拒方案 | 拒绝原因 |
| --- | --- |
| 依赖同机外部 Cilium Tetragon 守护进程并维护 `tetragon_companion` 双探针分工 | 双 eBPF 探针带来双倍内核上下文追踪、额外 Go 守护进程百余 MiB 内存开销以及两套独立配置/告警链路；将核心 LSM 钩子与声明式有状态策略引擎直接内置进 `xdr-agent` 实现真正的单探针收敛。 |
| Windows 递归监控为每个子目录单独打开一个 `CreateFileW` 句柄 | Windows 目录句柄会干扰目录重命名与删除，单根句柄 + `bWatchSubtree` + 用户态限深过滤更轻量安全。 |
| 让上游网关反序列化每条 `raw_json` 后再做优先级限流 | 高峰期网关 JSON 解析占 CPU 大头；在端侧入队时直接写入 Protobuf 顶层标量字段，网关可按 Protobuf tag 零 JSON 解析分流。 |

## 5. 延期演进表（Deferred Evolution）

| 演进方向 | 当前上限（Ceiling） | 触发条件（Trigger） | 演进路径（Upgrade） |
| --- | --- | --- | --- |
| macOS 生产级 EndpointSecurity (ESF) 采集与阻断 | macOS 当前走跨平台轮询与用户态策略仿真器供开发测试 | 纳管生产 macOS 办公终端且具备 Apple EndpointSecurity Entitlement | 在 `planes/host/agent/src/collector/` 新增 macOS ESF 模块对接 `ES_EVENT_TYPE_NOTIFY_*` 与 `ES_EVENT_TYPE_AUTH_*` |
| Windows 内核级薄驱动遥测补充 | Windows 当前使用 ETW Kernel-Process/Network + Security 4624 `LogonId` 桥接 | 需内核级零延迟拦截与早期启动阶段遥测覆盖 | 沿 `KernelBackend` 边界接入签名 `Minifilter` + `PsSetCreateProcessNotifyRoutineEx` 后端 |
