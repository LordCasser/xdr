# SkyXDR 独立端点底座立项与核心架构短板补齐

## Why

天网（`skynet`）当前使用的无守护进程内核探针 `shirudo` 与社区版 `Elkeid` 缺少双向低延迟响应通道、按需主机文件提取通道以及跨平台（Linux / Windows）统一基线管控能力；而原 `OpenXDR` 仓库中的 Rust Agent 虽具备扎实的双平台采集、TOFU Ed25519 指令签名、防时钟回拨幂等回执与外科手术式隔离基础，但与原单体服务端耦合，且存在六项影响生产长期演进的关键架构短板：

1. **缺失带外按需取件通道**：无结构化样本拉取与无文件进程（`memfd` / 已删二进制）映像提取能力，且既有文件打开路径（`O_NOFOLLOW` + 父目录 `canonicalize`）在多层中间目录并发符号链接置换下存在窄窗口竞态。
2. **缺乏与同机 Cilium Tetragon 的免重复协同模式**：进程采集硬编码常开，无法在已部署 Tetragon 承担 Linux 内核级实时阻断与高频行为监控的节点上按需退居为“资产/公钥/持久化盘点 + 签名响应 + 带外取件”伴生底座。
3. **策略配置无实时热更新通道**：采集配置只能随断线重连重新注册生效，无法通过长连接按期望版本（Desired-State）平滑热切换。
4. **缺少分级反压与高危事件容量保护**：内存缓冲与本地磁盘缓存（`Spool`）对高低价值事件一视同仁，突发低价值网络/周期汇总噪声打满队列时会连带挤占或阻塞登录认证、反弹 Shell、进程启动等高危核心证据。
5. **任意命令面过宽且 Windows 进程树清理与目录监控不对称**：`CommandKind::Exec` 默认开放裸 `sh -c` / `PowerShell`，Windows 超时清理未绑定 Win32 Job Object 导致后台孙进程泄漏，且 Windows `ReadDirectoryChangesW` 不支持受控子树递归。
6. **线协议高度依赖大段 JSON 字符串**：`AgentEvent` 缺少免反序列化路由所需的强类型优先级、活动类型与目标路径元数据；Linux `BPF-LSM` 按内容阻断在每次增删规则时全量重装内核程序而非原地差量更新 BPF Map。

因此，需要将端点 Agent 独立拆分为 `skyxdr` 仓库按 OpenSpec 规范立项治理，并一次性补齐上述全部短板。

## What Changes

- **独立仓库解耦与品牌重塑**：将原 `OpenXDR/agent`、线协议与内嵌卸载脚本完整剥离至独立 `skyxdr` Rust Workspace（`skyxdr-agent`、`skyxdr-tray`、`skyxdr-agent-ebpf`），统一收敛至 `skyxdr.agent.v1` 协议包与 `SKYXDR_*` 环境变量体系，消除对原服务端目录的外部跨仓引用。
- **新增防绕过安全路径底座（`safepath`）与带外按需取件指令（`FETCH_ARTIFACT`）**：
  - Linux 侧引入 `SYS_openat2`（`RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`）+ `O_NONBLOCK` + `fstat` 普通文件核验 + `fstatfs` 伪文件系统魔数拦截（封堵 `/proc`、`/sys`、`tracefs`、`bpffs`、命名管道与设备节点），并在内核低于 5.6 返回 `ENOSYS` 时逐段 `openat(O_DIRECTORY | O_NOFOLLOW)` 安全回落；Windows 侧引入 `FILE_FLAG_OPEN_REPARSE_POINT` 句柄级重解析点与非磁盘文件拦截；同步加固 `quarantine` 本地文件隔离。
  - 新增 `CommandKind::FETCH_ARTIFACT`，同时支持常规磁盘路径提取（`FILE_PATH`）与经 `(pid, process_guid, birth)` / `pidfd` 严格核验的存活进程可执行映像提取（`PROCESS_EXECUTABLE`，可在 `KillProcess` 前提取 `/proc/<pid>/exe` 指向的 `memfd` 或已删除 ELF 载荷）；支持单遍流式原始 SHA-256 计算、内容去重短路（`expected_sha256`）、有界流式 `gzip` 压缩及纯 Rust HTTP/HTTPS `PUT` 预签名 URL 直传对象存储（S3 / MinIO / OBS），禁止重定向与头部注入，控制面仅回传摘要、字节计数与状态码。
- **新增 Cilium Tetragon 同机伴生协同与 `APPLY_CONFIG` 热配置收敛**：
  - 配置新增 `configVersion`、`collectProcess`、`fileWatchRecursive`、`fileWatchMaxDepth` 与 `allowRemoteExec`；支持在同机运行 Tetragon 时关闭 `collectProcess` 与 `collectNetwork`，在健康快照中显式上报 `appliedConfigVersion` 与 `coexistenceMode`（`standalone` / `tetragon_companion`）。
  - 新增签名控制指令 `CommandKind::APPLY_CONFIG`，支持在不中断 gRPC 指令流与事件补传流的前提下按单调不减的 `config_version` 持久化并热切换采集器代际。
- **落地三级事件优先级反压与高危缓存预留空间（Critical Reserve）**：
  - 定义 `Critical`、`Standard`、`Low` 三级事件优先级；内存出口拆分为高优专用通道与常规通道（常规通道剩余容量低于 25% 时先行丢弃 `Low` 级噪声，消费侧优先排空 `Critical`），本地 `Spool` 预留 15% 磁盘与批次配额专供 `Critical` 事件写入，并在健康快照中按优先级分项输出丢弃计数。
- **收紧 `EXEC` 任意命令双重门控并补齐 Windows 工程对称性**：
  - 新增编译期 `arbitrary-exec` Cargo 特性（**默认关闭**）与运行期 `allowRemoteExec`（默认 `false`）双重门控，默认构建直接拒绝裸 Shell/PowerShell 指令，强制控制面使用结构化响应动词。
  - Windows `exec` 执行器绑定匿名 Win32 Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `TerminateJobObject`），确保超时或丢弃时整棵子孙进程树被原子强杀；Windows `fswatch_win` 支持可配置递归子树监控与最大深度过滤。
- **协议强类型路由字段增强与 Linux `BPF-LSM` 原地差量热更新**：
  - `AgentEvent` 新增 `activity_id`、`priority`、`target_path` 与 `attributes` 强类型信封字段；
  - `execblock_linux` 改为单实例常驻挂载 `BPF-LSM` 程序并对 `DENIED` HashMap 执行原地差量增删，仅在规则集清空时卸载内核程序。

## Capabilities

### New Capabilities

- `endpoint-telemetry` — 跨平台端点基线采集、进程血缘与会话归属、端侧降噪、静默活性自愈、Cilium Tetragon 伴生协同与强类型事件元数据。
- `control-and-delivery` — 主机绑定 CSR 准入、mTLS 通信、TOFU Ed25519 指令签名验签、防时钟回拨持久化幂等回执、离线双签原子自升级、`APPLY_CONFIG` 热配置收敛与三级优先级反压缓存。
- `response-and-forensics` — 防 PID 复用进程终止、宿主机与容器网络隔离、防绕过安全路径底座（`safepath`）、`FETCH_ARTIFACT` 带外预签名流式取件、原地热更新按内容执行阻断、双重门控 `EXEC`（含 Windows Job Object 整树回收）与受控卸载。

### Modified Capabilities

无（本变更为 `skyxdr` 独立仓库首版基线立项）。

## Impact

- 影响范围严格限定于 `/Users/lordcasser/workspace/projects/skyxdr` 独立仓库内，不改动 `OpenXDR`、`shirudo` 或 `skynet` 服务端现有代码。
- 为后续天网 `foundation/fleet` 编写 `skyxdr` 南向 `ProbeDriver` 并与 `tetragon` `ProbeDriver` 组合部署提供完整、自足且经自动化测试验证的端侧契约。

## Coupled Surfaces Audit

- [x] **线协议契约（`proto/agent.proto`）**：统一为 `skyxdr.agent.v1`，新增 `FETCH_ARTIFACT`、`APPLY_CONFIG`、`EventPriority`、强类型路由字段与结构化取件请求/回执，同步记录于 `docs/protocol.md`。
- [x] **密码学与控制面信任边界**：指令签名域升级为 `skyxdr-command-v1\0`，离线安装包签名域升级为 `skyxdr-agent-release-v1\0`，`FETCH_ARTIFACT` 与 `APPLY_CONFIG` 均强制纳入 `SignedCommand` 信封与持久化防重放回执保护。
- [x] **跨平台（Linux / Windows / macOS 构建测验）对称性**：`safepath`、带外取件、分级反压、热配置、`arbitrary-exec` 门控在跨平台测试集上全量可测；Windows Job Object 与递归 `ReadDirectoryChangesW` 通过 `windows-sys` 编译约束对齐。
- [x] **同机 Cilium Tetragon 协同边界**：`collectProcess` 与 `collectNetwork` 可独立热关闭而不影响 `files`、`auth`、`inventory`、`software`、`ssh-keys`、响应执行与按需取件。
- [x] **离线与存储故障降级**：预签名直传失败不影响控制流与事件缓存；缓存高水线仅丢弃中低优事件，保护 `Critical` 证据与既有旧批次。
