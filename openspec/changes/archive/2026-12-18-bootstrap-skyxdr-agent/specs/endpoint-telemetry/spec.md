## Purpose

定义 SkyXDR 跨平台端点底座的遥测采集、全局进程血缘关联、端侧高信噪比预处理、采集通道静默自愈、与同机 Cilium Tetragon 伴生协同以及强类型事件信封元数据的行为契约。

## ADDED Requirements

### Requirement: 跨平台采集渐进降级与全局进程血缘一致性

系统 SHALL 在 Linux 与 Windows 受管主机上提供统一的端点安全遥测采集能力，并为每个被观测到的进程实例分配绑定操作系统进程创建时间的全局唯一标识（`process_guid`），使该进程的启动、退出、文件写入、网络连接、DNS 查询与标准输入输出套接字重定向事件共享一致的血缘标识。在开启进程采集时，Linux 侧 SHALL 按 `eBPF → netlink proc connector → 进程表轮询` 顺序逐级降级而不跳档（容器或非初始 PID 命名空间下 `netlink` MUST 拒绝启动并回落轮询以防产出错误血缘）；Windows 侧 SHALL 优先订阅 `ETW` 并在无权限或会话不可用时回落轮询。

#### Scenario: 子进程与退出事件严格延续启动血缘

- **WHEN** 某已登记进程派生子进程并在运行一段时间后退出（含短命进程退出事件先于启动富化任务到达的情形）
- **THEN** 子进程启动事件的 `parent_process_guid` 等于父进程的 `process_guid`，且父进程退出事件复用启动时的同一 `process_guid` 并携带存活时长；进程退出后对应的活动 PID 映射立即失效，后续复用同一 PID 的新进程获得全新 `process_guid`

#### Scenario: Linux 采集权限受限时逐级降级

- **WHEN** Linux 主机未启用或无法加载 `eBPF` 探针，或运行于非初始 PID 命名空间导致 `netlink` 不可用
- **THEN** 系统先尝试回落 `netlink proc connector`，再次失败后回落轮询采集，并在健康快照中准确报告实际生效采集路径与降级状态，不因单一路径失败导致 Agent 退出

### Requirement: 端侧高信噪比降噪与血缘延迟揭示

系统 SHALL 默认启用周期性重复进程折叠与短命成功退出抑制以消除宿主机常态运维噪声，同时 MUST 保证攻击链血缘零丢失：同一父进程在 10 分钟窗口内重复执行相同归一化命令行达 20 次以上时转为窗口汇总上报，但被折叠进程一旦拉起非周期子进程、发起外连、触发 DNS 解析或发生标准输入输出网络重定向，系统 MUST 按原始发生时间先行补发被压住的启动事件及折叠祖先链；平台签名指令拉起的进程树与父进程未知的进程 MUST NOT 被折叠。存活不足 2 秒且退出码确认为 0 的进程退出事件默认抑制，但非零退出码、信号终止或退出码未知的退出事件 MUST 照常上报。

#### Scenario: 被折叠周期进程突发异常子进程时补发完整祖先链

- **WHEN** 某已被判定为周期行为并处于折叠抑制期的进程突然拉起一条非常规命令或发起外部网络连接
- **THEN** 系统在发出该子进程或网络事件之前，先按原始启动时间补发被压住的父进程启动事件，使下游关联引擎获得不断裂的 `parent_process_guid` 血缘

#### Scenario: 短命失败进程不被平凡退出抑制误吞

- **WHEN** 一个存活仅 50 毫秒的命令以非零退出码（如 `exit 1`）或被信号终止退出
- **THEN** 系统完整上报其启动事件与携带非零/空退出码的终止事件，仅抑制确认为 `exit 0` 且存活小于 2 秒的平凡退出

### Requirement: 同机 Cilium Tetragon 伴生协同与按需裁剪

系统 SHALL 支持通过采集配置独立启停进程采集（`collectProcess`）与网络采集（`collectNetwork`），以便在同机已部署 Cilium Tetragon 承担 Linux 内核级高频进程/网络监控与同步阻断时消除重复内核钩子开销。当 `collectProcess` 置为 `false` 时，系统 MUST 不挂载或立即卸载进程采集器，将健康快照中的 `process` 能力标记为 `disabled` 并将运行协同模式标记为 `tetragon_companion`，同时 MUST 保持敏感文件监控、登录认证监控、资产监听盘点、软件包清单、SSH 授权公钥指纹盘点、签名响应执行与带外按需取件功能正常运作。

#### Scenario: 切入 Tetragon 伴生模式关闭重复进程与网络采集

- **WHEN** 服务端向已部署 Cilium Tetragon 的主机下发 `collectProcess=false` 与 `collectNetwork=false` 配置
- **THEN** Agent 停止本机进程与网络连接采集器，健康快照报告 `coexistenceMode="tetragon_companion"` 且 `process` 与 `network` 状态为 `disabled`，而文件、登录、SSH 公钥盘点及响应指令通道继续保持 `active`

### Requirement: 敏感文件监控双平台对称与受控递归

系统 SHALL 在 Linux（优先 `fanotify` FID 模式附带肇事进程归属，无权限回落 `inotify`）与 Windows（`ReadDirectoryChangesW` 可取消重叠 I/O）上监控敏感配置与持久化目录的创建、修改、删除与重命名，并支持通过配置开关控制子树递归监控（`fileWatchRecursive`）与最大目录递归深度（`fileWatchMaxDepth`，默认 4 层），防止深层目录引发句柄爆炸或遗漏子目录落地载荷。

#### Scenario: Windows 监控目录开启受控深度子树递归

- **WHEN** Windows 文件监控在 `fileWatchRecursive=true` 且 `fileWatchMaxDepth=2` 配置下检测到监控根下第 2 层子目录新增可执行文件，以及第 4 层深层子目录发生临时文件写入
- **THEN** 系统上报第 2 层子目录的文件创建事件，并按深度上限过滤丢弃超出 `fileWatchMaxDepth` 的第 4 层事件

### Requirement: 采集通道静默活性自检与失明自动重建

系统 SHALL 对启用中的核心持续采集通道（进程、网络、文件）记录最近收到原始事件的时刻；当通道静默超过自检阈值时，系统 MUST 注入仅内部可识别的轻量自检动作（该自检动作 MUST 在 Agent 内部拦截丢弃，不得外发污染服务端告警或规则），若连续自检仍未被采集通道观测到，系统 MUST 将该通道状态叠加标记为 `degraded`（附带静默原因与重建计数）并按指数退避自动卸载重建对应采集实例，同时跨重建保留已登记的进程血缘映射。

#### Scenario: 采集会话失明后触发自检降级并自动重建恢复

- **WHEN** 某处于 `active` 的进程或文件采集通道因内核会话被外部停止而持续收不到事件且内部自检探针连续落空
- **THEN** 健康快照将该通道标记为 `degraded` 并写明原因，后台监工线程按退避周期先停旧实例再起新实例；重建后一旦观测到新事件即自动恢复为 `active` 并累计 `recoveries` 计数

### Requirement: 强类型事件路由元数据信封

系统在组装每条上报事件（`AgentEvent`）时，除保留归一化 JSON 载荷外，SHALL 在 Protobuf 信封顶层同步填充强类型的事件优先级（`priority`）、活动类型编号（`activity_id`）、关键目标路径（`target_path`，适用于文件/进程/模块事件）与扩展键值属性，使上游网关与日志管道无需反序列化完整 JSON 即可执行优先级路由、限流与快速索引。

#### Scenario: 事件信封顶层强类型元数据与载荷一致

- **WHEN** Agent 产出一条进程启动事件或敏感文件篡改事件
- **THEN** `AgentEvent` 顶层的 `priority`、`activity_id` 与 `target_path` 字段均被准确赋值且与内部 JSON 语义严格一致
