## Purpose

定义 XDR 单探针跨平台端点底座的遥测采集、全局进程血缘关联、端侧高信噪比预处理、采集通道静默自愈、模块化采集裁剪与内核 `BPF-LSM` 实时阻断/审计事件汇聚以及强类型事件信封元数据的行为契约。

## Requirements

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

### Requirement: 单探针模块化采集与统一内核遥测汇聚

系统 SHALL 以单一端点守护进程同时承载跨平台系统遥测采集与 Linux 内核 `BPF-LSM` 策略审计/阻断事件流，不再依赖同机额外部署外部 eBPF 阻断探针。系统 SHALL 保留 `collectProcess` 与 `collectNetwork` 模块化独立开关以支持按主机角色灵活裁剪采集面（全量采集时健康快照报告 `coexistenceMode="unified_single_probe"`，按需关闭进程遥测时报告 `coexistenceMode="modular_selective"`，且不影响常驻内核 `BPF-LSM` 阻断策略运行）；所有由内核 `BPF-LSM` 策略引擎触发的实时阻断事件与影子审计（`observe_only`）事件 MUST 通过零拷贝环形缓冲（`RingBuf`）直接汇入高优（`Critical`）事件通道，并在 `AgentEvent` 顶层 `attributes` 中填充 `rule_id`、可选 `ioa_id`、`lsm_hook`、`enforcement_action`、`protection_mode` 与 `policy_version` 元数据。

#### Scenario: 内核 LSM 同步阻断事件以 Critical 优先级实时汇入统一事件流

- **WHEN** 内核 `BPF-LSM` 钩子命中某条阻断或审计规则并写入内核事件环形缓冲
- **THEN** 用户态事件管道将其封装为 `Priority::Critical` 的 `AgentEvent`（携带 `rule_id`、`ioa_id`、`lsm_hook` 与实际处置动作），经同一 mTLS 事件流与高水线预留缓存可靠送达服务端

#### Scenario: 高吞吐主机按需裁剪进程遥测时保持其余采集与内核阻断在线

- **WHEN** 服务端向某特定主机下发 `collectProcess=false` 与 `collectNetwork=false` 配置
- **THEN** Agent 停止本机进程与网络连接遥测采集器，健康快照报告 `coexistenceMode="modular_selective"` 且 `process` 与 `network` 遥测状态为 `disabled`，而敏感文件、登录、SSH 公钥盘点、响应指令以及常驻内核 `BPF-LSM` 阻断策略继续保持正常运作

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

- **WHEN** Agent 产出一条进程启动事件、敏感文件篡改事件或内核 `BPF-LSM` 阻断事件
- **THEN** `AgentEvent` 顶层的 `priority`、`activity_id`、`target_path` 与 `attributes` 字段均被准确赋值且与内部 JSON 语义严格一致

### Requirement: 特权守护进程与非特权桌面状态托盘的最小暴露只读 IPC 隔离

主机层特权守护进程（`xdr-agent`）MUST 与运行在普通用户桌面会话中的状态托盘（`xdr-tray`）物理拆分为独立二进制包，特权守护进程 SHALL NOT 链接任何桌面图形界面或桌面会话总线库。双方 MUST 通过最小暴露只读本机 IPC 端点（Unix Domain Socket `/run/xdr-agent.sock` 或 Windows Named Pipe `\\.\pipe\xdr-agent`）通信：服务端在连接建立后 MUST 仅输出单行只读状态 JSON（仅包含版本、最近成功联系控制面时间戳、采集健康总态与主机隔离布尔态，SHALL NOT 暴露告警明细、策略规则或凭据）并立即关闭连接，且 MUST NOT 解析对端输入的任何字节；消费端在反序列化状态 JSON 时 MUST 容忍未来版本新增的未知字段。

#### Scenario: 托盘读取只读状态摘要且兼容未来新增字段

- **WHEN** 非特权桌面托盘或 `xdr-agent status` 连接本机只读状态端点，或收到包含未来新增扩展字段的状态 JSON
- **THEN** 服务端返回单行只读状态摘要并在最紧迫状态优先（未运行 / 主机隔离 > 失联 > 采集降级 > 正常）原则下展示给本机用户
- **AND** 消费端正常解析忽略未知扩展字段且不依赖特权守护进程内任何 GUI 运行时库

### Requirement: 跨主机与跨防护面因果坐标及标准 OCSF 资产快照统一上报

系统 SHALL 在统一事件模型与数据面出口属性中支持记录跨主机与跨防护面因果缝合坐标（`nat_conn_tuple`、`trace_id`、`span_id`、`session_uid`、`cgroup_id`），并将主机 SSH 授权公钥盘点等资产状态快照统一封装为 OCSF Inventory（`class_uid = 5001`）事件经标准数据面出口上报，同时附带 `xdr.snapshot.kind`、`xdr.snapshot.id`、`xdr.snapshot.index` 与 `xdr.snapshot.total` 替换边界属性；对因超限而被截断的残缺快照 MUST 暂缓上报，防止下游误将尾部正常公钥标记为已删除。在 Linux Kubernetes/containerd 环境下，当宿主机 `xdr-agent` 通过受控进程 `/proc/<pid>/cgroup` 识别到容器运行时且可只读访问本地运行时任务配置时，系统 SHALL 有界提取对应的命名空间、Pod 名称、Pod UID、容器名称与镜像引用注入容器事件模型与 `AgentEvent` 出口属性（`k8s.namespace.name`、`k8s.pod.name`、`k8s.pod.uid`、`k8s.container.name`、`container.image.name`、`container.id`、`container.runtime`），并在周期 OCSF `5001` 资产快照的 `device.containers` 清单中优先以非基础设施容器代表所属 Pod 网络命名空间输出其实际监听端口及容器根内防符号链接穿越读取的发行版信息；无法确认容器发行版时 MUST 省略而非以宿主机发行版代填，且所有元数据读取均 MUST 保持非阻塞、有界大小且读失败时不编造名称。

#### Scenario: Linux SSH 公钥盘点快照经标准 OCSF 事件流输出且不含公钥原文

- **WHEN** Linux 主机完成一次未截断的 SSH 授权公钥扫描并产出盘点快照
- **THEN** 系统将其封装为 `class_uid = 5001` 且携带 `xdr.snapshot.kind = "ssh_authorized_keys"` 的标准事件经 `EventSink` 与当前配置的 `DataSink`（`otlp-grpc` / `otlp-http` / `jsonl`）输出，仅包含 SHA-256 指纹与元数据而不含任何公钥原文

#### Scenario: Linux K3s/containerd 容器进程与 OCSF 5001 资产快照携带精确 Pod 归属与隔离监听

- **WHEN** 宿主机 `xdr-agent` 采集到 K3s/containerd 业务容器内进程、文件或网络事件，或在周期资产扫描中枚举出具有独立网络命名空间的业务 Pod
- **THEN** 事件载荷的 `container` 对象与 `AgentEvent.attributes` 均携带提取到的 Kubernetes 命名空间、Pod 名、Pod UID、容器名与镜像引用，且周期 OCSF `5001` 资产清单优先代表业务容器而非 `pause` 容器上报其 Pod 网络命名空间内真实的 TCP/UDP 监听端口及防穿越读取的容器发行版
- **AND** 若运行时任务配置不存在、超出字节上限，或容器内不存在合法 `os-release` 文件，系统平滑降级省略对应可选字段，绝不以宿主机操作系统信息或臆测名称填充容器记录

### Requirement: 免硬编码偏移的正交 CO-RE C 内核遥测与保序环形缓冲汇聚

系统在启用 Linux 内核级 `eBPF` 遥测采集时，MUST 通过零外部头文件依赖的 CO-RE C 程序（基于 `__attribute__((preserve_access_index))` BTF 字段重定位）采集进程启停、命令行、标准输入输出重定向与 TCP/UDP 网络遥测，SHALL NOT 依赖 Rust nightly、`bpf-linker` 或硬编码内核结构体字节偏移。H1 内核遥测编译单元 MUST 与 H2 `BPF-LSM` 阻断编译单元物理解耦，保证在未开启 `BPF-LSM` 或不支持 `TASK_STORAGE` 的 Linux 4.18/5.4+ BTF 内核上仍可独立挂载运行，并将全部遥测写入全局保序 `BPF_MAP_TYPE_RINGBUF`（内置每任务令牌桶限流防超级生产者饿死缓冲区）。

#### Scenario: 异构内核编译配置下 UDP、IPv6 与容器入站连接精确归属

- **WHEN** 探针运行于启用了不同网络内核配置的 Linux BTF 发行版内核上，容器内服务通过 `accept` 接收外部入站 TCP 连接或向双栈/IPv6 目标发送 UDP 数据报
- **THEN** 内核探针通过 CO-RE BTF 重定位提取准确源/目的地址与端口，并通过 `kretprobe/inet_csk_accept` 直接在服务端工作进程上下文捕获精确 `pid` 与 `cgroup_id`，经保序环形缓冲有序上送用户态

### Requirement: 全平台进程感知两级网络采样、宿主机 Conntrack SNAT 还原与跨 OS 会话烙印

系统 SHALL 在跨主机横向移动证据采集上消除端侧断链盲区：
1. **全平台进程感知网络采样与环形回溯**：`ConnSampler` MUST 按发起进程身份（优先 `process_guid`，缺失回退 `pid`）与目标 `(dst_ip, dport)` 维度独立采样（SHALL NOT 跨进程压制不同发起者的横向连接），对高危横向控制端口（如 `22`、`135`、`445`、`2375`、`3389`、`5985`、`5986`、`6443`）在采样窗口内 MUST 保真前多个不同临时源端口 `sport`，同时在内存维护固定容量的 `RecentConnRing` 记录近期原始五元组；
2. **宿主机容器 NAT 透明还原**：Linux 侧 SHALL 通过纯 Rust 订阅标准 `NETLINK_NETFILTER` Conntrack 报文捕获带 `IPS_NAT_MASK` 的 SNAT/DNAT 映射，在容器出站 `4001` 事件上同时携带原始 `conn_tuple` 与宿主机出口 `nat_conn_tuple`；
3. **跨 OS 入口会话烙印对称**：Windows 侧 SHALL 将 Security `4624`（`LogonType` 3/9/10）的 `TargetLogonId`（64 位 LUID）与来源地址端口桥接至新进程访问令牌的 `AuthenticationId`，为 SMB/WMI/WinRM/RDP 子进程树打上 `login_session` 与 `AgentEvent.session_uid`；Linux 侧对免登录网络服务在 `accept` 后短窗口内派生子进程的场景 MUST 附带 `trigger_peer` 触发对端锚点。

#### Scenario: 跳板机良性进程连接目标 22 端口后 60 秒内攻击进程再连同一目标不被采样压掉

- **WHEN** 同一宿主机上进程 A 刚向 `10.66.1.198:22` 建立连接，10 秒后不同 `process_guid` 的进程 B 向同一 `10.66.1.198:22` 发起横向连接（或同一进程 B 使用多个不同临时 `sport` 发起连续连接）
- **THEN** 进程 B 的出站 `4001` 事件与不同临时 `sport` 均被如实上报，且 `RecentConnRing` 记录对应五元组与 `process_guid`

#### Scenario: Windows 4624 远程登录后同会话拉起的子进程自动携带 login_session 与 session_uid

- **WHEN** Windows 采集到 `LogonType=3` 或 `10` 且来源为 `10.66.1.170:51234`、`TargetLogonId=0x14a8b2` 的 `4624` 成功登录，随后令牌 `AuthenticationId=0x14a8b2` 的进程启动
- **THEN** 该进程启动事件顶层 `session_uid` 与 `raw_json.login_session` 准确包含 `10.66.1.170:51234`、登录账号与认证方式
