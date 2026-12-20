## Purpose

定义 SkyXDR 端点底座的外科手术式应急响应处置、防符号链接与伪文件系统绕过的安全路径底座（`safepath`）、带外对象存储预签名按需取件与无文件进程映像提取（`FETCH_ARTIFACT`）、原地热更新按内容执行阻断、双重门控远程命令执行及受控卸载的行为契约。

## ADDED Requirements

### Requirement: 防绕过安全文件打开底座（`safepath`）

系统在执行任何主机文件按需取件、本地文件隔离或哈希提取时，MUST 通过统一安全路径底座验证并打开目标文件句柄：
- 路径 MUST 为不含控制字符与 `..` 穿越段的规范绝对路径，且严禁指向 Agent 自身可执行文件或 Agent 状态与配置目录；
- Unix/Linux 下 MUST 拒绝路径任意中间目录或末尾分量的符号链接穿越与 magic-link 穿越（Linux 5.6+ 通过 `openat2` `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` 内核级强制执行，低版本内核通过逐级 `openat(O_DIRECTORY | O_NOFOLLOW)` 目录句柄步进执行），并以非阻塞（`O_NONBLOCK`）方式打开后对已打开句柄核验 `fstat` 确认为普通文件（拒绝目录、FIFO 命名管道、设备节点与套接字）且核验文件系统类型不在伪文件系统黑名单（`/proc`、`/sys`、`debugfs`、`tracefs`、`securityfs`、`bpffs`、`devtmpfs`）内；
- Windows 下 MUST 携带 `FILE_FLAG_OPEN_REPARSE_POINT` 打开并对句柄校验为普通磁盘文件且不含 `FILE_ATTRIBUTE_REPARSE_POINT` 重解析点属性，防御 NTFS 目录联接（Junction）与符号链接重定向。

#### Scenario: 中间目录被替换为指向敏感文件或伪文件系统的符号链接时当场拦截

- **WHEN** 攻击者将 `/tmp/work/sub` 替换为指向 `/etc` 或 `/proc` 的符号链接，控制面下发提取或隔离 `/tmp/work/sub/passwd` 或 `/proc/kcore`（或命名管道 FIFO）的指令
- **THEN** `safepath` 在打开或句柄校验阶段立即返回拒绝错误且绝不阻塞于 FIFO 管道，不读取或移动符号链接背后的目标文件

### Requirement: 带外对象存储预签名流式取件与无文件进程映像提取（`FETCH_ARTIFACT`）

系统 SHALL 支持经签名认证的 `CommandKind::FETCH_ARTIFACT` 指令，在不占用 gRPC 控制流传输文件正文的前提下完成主机样本与存活进程可执行映像的按需提取：
1. **双源提取支持**：当 `source_kind` 为 `FILE_PATH` 时经 `safepath` 打开磁盘普通文件；当 `source_kind` 为 `PROCESS_EXECUTABLE` 时，系统 MUST 先通过 `(pid, process_guid, 操作系统进程创建时间)`（Linux 配合 `pidfd`）严格验证目标进程身份未被复用，验证通过后方可读取该进程的可执行映像（包括 `/proc/<pid>/exe` 指向的匿名 `memfd` 无文件载荷或磁盘上已被 `unlink` 删除的运行中二进制），并在打开后二次复核进程身份未发生切换。
2. **有界恒定内存流式处理与内容去重**：系统 MUST 按固定分块流式读取目标句柄并严格执行 `max_bytes` 上限检查（超限立即中止并清理临时文件），同步计算原始未压缩文件内容的 `SHA-256` 摘要及可选 `gzip` 流式压缩暂存；若指令提供了 `expected_sha256` 且与实测原始 `SHA-256` 一致（或 `upload_url` 为空仅作端侧哈希核验），系统 MUST 跳过网络上传并返回 `deduplicated=true`。
3. **安全定长预签名 `PUT` 直传**：上传目标 `upload_url` 与附加请求头 MUST 拒绝任何回车换行或控制字符（防 HTTP 头部注入），传输过程携带精确 `Content-Length` 流式发送且 MUST NOT 跟随任何 `3xx` HTTP 重定向（防预签名凭据泄露与 SSRF）；无论上传成功或失败，本机暂存区的临时文件 MUST 在指令结束时立即清除，并在 `CommandResult.artifact` 中回传原始 `SHA-256`、原始字节数、实际上传字节数、编码格式与 HTTP 状态码。

#### Scenario: 流式压缩提取磁盘样本并直传预签名对象存储端点

- **WHEN** 控制面下发启用 `compress_gzip=true` 的合法签名 `FETCH_ARTIFACT`（`FILE_PATH`）指令指向预签名 `PUT` 地址
- **THEN** Agent 流式读取原文件计算原始明文 `SHA-256`，以定长 `PUT` 将 `gzip` 压缩流上传至目标存储端点并清除本机临时暂存文件；回执中的 `sha256` 等于未压缩原文摘要、`codec="gzip"`、`http_status=200` 且服务端解压后与原文件逐字节一致

#### Scenario: 命中 `expected_sha256` 去重短路零带宽返回

- **WHEN** 控制面下发携带已知样本摘要 `expected_sha256` 的 `FETCH_ARTIFACT` 指令，且主机目标文件实测原文 `SHA-256` 与之完全匹配
- **THEN** Agent 不发起任何 HTTP `PUT` 网络请求，直接返回 `Succeeded`、`deduplicated=true` 与核实的 `raw_bytes` 和 `sha256`

#### Scenario: 提取存活进程可执行映像并在 PID 身份不匹配时拒绝

- **WHEN** 控制面针对某已登记存活进程下发 `PROCESS_EXECUTABLE` 取件指令（分别传入匹配的 `process_guid` 与伪造/过期的 `process_guid`）
- **THEN** `process_guid` 与进程创建时间匹配时成功提取该进程当前可执行二进制映像；不匹配时立即拒绝读取并返回身份校验失败

#### Scenario: 超过 `max_bytes` 或目标返回 `3xx` 重定向时安全中止

- **WHEN** 目标文件实际字节数超过指令指定的 `max_bytes`，或预签名目标地址返回 `302 Found` 重定向响应
- **THEN** Agent 立即中止提取或拒绝跟随重定向，彻底删除本机临时暂存文件并返回 `Failed` 回执

### Requirement: 防 PID 复用进程终止与防自锁网络隔离

系统在执行 `KILL_PROCESS` 时 MUST 同时核验目标 `pid`、`process_guid` 与操作系统进程创建时间匹配（Linux 优先经 `pidfd_open` + `pidfd_send_signal` 锁定进程实例）后才发送终止信号，缺 `process_guid` 或创建时间不匹配时 MUST 拒绝误杀。执行 `ISOLATE_HOST` 时 MUST 强制要求非空且语法合法的控制端放行地址列表（`allow_endpoints`），在独立防火墙表/子层（Linux `nftables` `skyxdr_isolation`、Windows `WFP`）中放行回环、已建立连接、必要 IPv6 NDP 及控制面通信地址后丢弃其余流量，并持久化隔离状态以跨主机重启保持；执行 `ISOLATE_CONTAINER` 时 MUST 仅进入具备独立网络命名空间的业务容器实施隔离，对与宿主机共享网络命名空间的容器 MUST 拒绝执行以防误封宿主机。

#### Scenario: 缺少放行地址或进程身份已易主时拒绝危险处置

- **WHEN** 控制面下发 `allow_endpoints` 为空的 `ISOLATE_HOST` 指令，或下发目标 PID 已退出并被新进程复用的 `KILL_PROCESS` 指令
- **THEN** 两类指令均被端侧安全闸门直接拒绝并返回明确失败原因，主机网络与无辜新进程不受影响

### Requirement: 按文件内容执行阻断与 Linux `BPF-LSM` 原地差量热更新

系统 SHALL 支持跨平台按可执行文件内容禁止执行（`BLOCK_EXECUTION` / `UNBLOCK_EXECUTION`，拦截同一内容的所有拷贝与重命名副本）：Linux 侧（开启 `execblock` 特性且内核具备 `BPF-LSM` 与 `IMA` 时）MUST 拒绝拦截系统关键目录以及 Agent 自身与核心系统二进制（如 `sh`、`bash`、`env`、`systemctl`）的同内容副本，并在规则增删时对常驻挂载的 `BPF-LSM` 实例 `DENIED` 哈希表执行原地原子差量更新（全部规则清空时卸载内核程序）；Windows 侧 MUST 通过免驱动 `WDAC` 代码完整性策略免重启刷新生效，拒绝拦截带有效 Authenticode 数字签名的系统或厂商程序，并对路径参数执行 Base64 编码还原以彻底杜绝 PowerShell Unicode 引号注入。

#### Scenario: Windows WDAC 路径含特殊 Unicode 弯引号时免疫脚本注入

- **WHEN** Windows `BLOCK_EXECUTION` 收到包含 Unicode 弯引号（`\u{2019}`）与分号拼接命令字符串的绝对路径
- **THEN** 生成的策略更新脚本全程以纯 Base64 字面量传递并还原路径，绝不将原始引号或拼接内容暴露给 PowerShell 词法解析器

### Requirement: 任意远程命令双重门控与 Windows Job Object 整树回收

系统 MUST 默认关闭裸远程命令执行（`CommandKind::Exec`）：未开启编译期 `arbitrary-exec` 特性时，收到 `EXEC` 指令 MUST 直接返回 `Unsupported`；即使编译期显式开启 `arbitrary-exec`，运行期仍 MUST 校验当前生效配置 `allowRemoteExec=true`（或 `SKYXDR_ALLOW_EXEC=true`）方可放行，且全局并发执行数受信号量硬上限（8 个）约束。单条命令输出按 `64 KiB` 有界截断排空防管道死锁；命令超时时，Linux MUST 按独立进程组号强杀整组进程，Windows MUST 通过绑定了 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的 Win32 Job Object 调用 `TerminateJobObject` 强杀整棵子孙进程树，不遗留后台孤儿进程。

#### Scenario: 默认构建或未开启运行期开关时拒绝裸 `EXEC` 指令

- **WHEN** 向默认构建（无 `arbitrary-exec`）的 Agent 或虽开启特性但 `allowRemoteExec=false` 的 Agent 下发合法签名的 `CommandKind::Exec` 指令
- **THEN** Agent 拒绝启动任何 Shell / PowerShell 子进程，分别返回 `Unsupported` 或门控拒绝 `Failed` 回执

### Requirement: 活跃处置保护下的受控卸载

系统在执行 `UNINSTALL_AGENT` 指令或 `uninstall-check` 自检时，MUST 先核查本机是否仍存在尚未解除的主机隔离、网络封锁、按内容执行拦截或未恢复的隔离文件；任一处置仍在生效中时 MUST 拒绝卸载并列出残留处置项，防止攻击者或误操作借卸载静默撤除安全遏制措施。

#### Scenario: 存在未解除网络封锁或隔离文件时拒绝卸载

- **WHEN** 本机仍有生效中的网络封锁规则或 `isolated-files/` 下存在未恢复的隔离记录，此时收到 `UNINSTALL_AGENT` 指令
- **THEN** Agent 返回 `Failed` 并明确列出仍在生效的处置类别，不安排卸载任务
