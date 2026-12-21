## Purpose

定义 XDR 端点底座的外科手术式应急响应处置、防符号链接与伪文件系统绕过的安全路径底座（`safepath`）、带外对象存储预签名按需取件与无文件进程映像提取（`FETCH_ARTIFACT`）、与统一 `BPF-LSM` 策略引擎共享单实例的按内容执行阻断、双重门控远程命令执行及受控卸载的行为契约。

## Requirements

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
3. **安全定长预签名 `PUT` 直传**：上传目标 `upload_url` 与附加请求头 MUST 拒绝任何回车换行或控制字符（防头部注入），传输过程携带精确 `Content-Length` 流式发送且 MUST NOT 跟随任何 `3xx` 重定向（防预签名凭据泄露与 SSRF）；无论上传成功或失败，本机暂存区的临时文件 MUST 在指令结束时立即清除，并在 `CommandResult.artifact` 中回传原始 `SHA-256`、原始字节数、实际上传字节数、编码格式与状态码。

#### Scenario: 流式压缩提取磁盘样本并直传预签名对象存储端点

- **WHEN** 控制面下发启用 `compress_gzip=true` 的合法签名 `FETCH_ARTIFACT`（`FILE_PATH`）指令指向预签名 `PUT` 地址
- **THEN** Agent 流式读取原文件计算原始明文 `SHA-256`，以定长 `PUT` 将 `gzip` 压缩流上传至目标存储端点并清除本机临时暂存文件；回执中的 `sha256` 等于未压缩原文摘要、`codec="gzip"`、`http_status=200` 且服务端解压后与原文件逐字节一致

#### Scenario: 命中 `expected_sha256` 去重短路零带宽返回

- **WHEN** 控制面下发携带已知样本摘要 `expected_sha256` 的 `FETCH_ARTIFACT` 指令，且主机目标文件实测原文 `SHA-256` 与之完全匹配
- **THEN** Agent 不发起任何网络上传请求，直接返回 `Succeeded`、`deduplicated=true` 与核实的 `raw_bytes` 和 `sha256`

#### Scenario: 提取存活进程可执行映像并在 PID 身份不匹配时拒绝

- **WHEN** 控制面针对某已登记存活进程下发 `PROCESS_EXECUTABLE` 取件指令（分别传入匹配的 `process_guid` 与伪造/过期的 `process_guid`）
- **THEN** `process_guid` 与进程创建时间匹配时成功提取该进程当前可执行二进制映像；不匹配时立即拒绝读取并返回身份校验失败

#### Scenario: 超过 `max_bytes` 或目标返回 `3xx` 重定向时安全中止

- **WHEN** 目标文件实际字节数超过指令指定的 `max_bytes`，或预签名目标地址返回 `302 Found` 重定向响应
- **THEN** Agent 立即中止提取或拒绝跟随重定向，彻底删除本机临时暂存文件并返回 `Failed` 回执

### Requirement: 防 PID 复用进程终止与防自锁网络隔离

系统在执行 `KILL_PROCESS` 时 MUST 同时核验目标 `pid`、`process_guid` 与操作系统进程创建时间匹配（Linux 优先经 `pidfd_open` + `pidfd_send_signal` 锁定进程实例）后才发送终止信号，缺 `process_guid` 或创建时间不匹配时 MUST 拒绝误杀。执行 `ISOLATE_HOST` 时 MUST 强制要求非空且语法合法的控制端放行地址列表（`allow_endpoints`），在独立防火墙表/子层（Linux `nftables` `xdr_isolation`、Windows `WFP`）中放行回环、已建立连接、必要 IPv6 NDP 及控制面通信地址后丢弃其余流量，并通过 `O_NOFOLLOW` + 唯一 `create_new` 临时文件原子持久化隔离状态（Linux `isolation.nft` 与 `netblock.nft` 同步纳入内核 `PROTECTED_INODES` 自保护清单并在 `ISOLATE_HOST`/`UNISOLATE_HOST`/`BLOCK_NETWORK`/`UNBLOCK_NETWORK` 后刷新）以跨主机重启保持；主机 `Health` 快照 MUST 以非阻塞方式增量暴露真实内核/防火墙隔离布尔位 `hostIsolated`（启动恢复隔离后与每次执行 `ISOLATE_HOST`/`UNISOLATE_HOST` 后于终态回执落盘/回传前递增单调代次立即刷新，在控制面心跳/轮询外层循环及本机只读状态 IPC 以有界单飞 `spawn_blocking` 异步周期核对，遭遇过时代次结果一律丢弃防 ABA 覆盖，遭遇瞬时未知/超时状态时保留上次已知隔离态绝不误报为未隔离且不节流后续重试，且绝不在同步快照构造中阻塞异步运行时）；执行 `ISOLATE_CONTAINER` 时 MUST 仅进入具备独立网络命名空间的业务容器实施隔离，对与宿主机共享网络命名空间的容器 MUST 拒绝执行以防误封宿主机。

#### Scenario: 缺少放行地址或进程身份已易主时拒绝危险处置

- **WHEN** 控制面下发 `allow_endpoints` 为空的 `ISOLATE_HOST` 指令，或下发目标 PID 已退出并被新进程复用的 `KILL_PROCESS` 指令
- **THEN** 两类指令均被端侧安全闸门直接拒绝并返回明确失败原因，主机网络与无辜新进程不受影响

#### Scenario: 主机隔离状态经 `Health.hostIsolated` 非阻塞防 ABA 如实上报且 `isolation.nft`/`netblock.nft` 纳入自保护

- **WHEN** 主机探针在启动恢复隔离、执行 `ISOLATE_HOST`/`UNISOLATE_HOST` 与 `BLOCK_NETWORK`/`UNBLOCK_NETWORK`、并发周期探测返回过时代次或瞬时 `Unknown` 错误时生成 `Health` 快照并收集 `PROTECTED_INODES` 清单
- **THEN** `Health` JSON 准确包含布尔字段 `hostIsolated`（不被过时代次探测或瞬时 `Unknown` 误覆写为 `false`，且不阻塞 Tokio 异步线程），`isolation.nft` 与 `netblock.nft` 均通过安全临时文件原子落盘、纳入自保护路径清单并在解除删除后同步清理

### Requirement: 按文件内容摘要执行阻断与统一 LSM 策略引擎协同

系统 SHALL 支持跨平台按可执行文件内容禁止执行（`BLOCK_EXECUTION` / `UNBLOCK_EXECUTION`，拦截同一内容的所有拷贝与重命名副本）：Linux 侧（生产推荐构建启用 `--features ebpf,lsm,execblock` 且保持 `arbitrary-exec` 关闭；内核具备 `BPF-LSM` 与活跃 `IMA` 时）MUST 与统一内核 `BPF-LSM` 策略引擎共享同一单实例常驻挂载句柄（`xdr_lsm.bpf.o`）与内核 IMA 内容摘要阻断表（`DENIED`），拒绝拦截系统关键目录以及 Agent 自身与核心系统二进制（如 `sh`、`bash`、`env`、`systemctl`）的同内容副本，在规则增删时对 `DENIED` 执行原地差量更新，且在应急规则清空时仅置 `ENABLED[0]=0` 而 SHALL NOT 卸载常态 `LsmPolicy` 钩子；当宿主机内核未激活 IMA 度量时，`BLOCK_EXECUTION` MUST 在修改 `ENABLED[0]` 前由只读 `bpf_ima_file_hash` 探测失败并安全返回 `Failed`（不锁死主机、不影响常规 `LsmPolicy`），同时主机 `Health` 快照 MUST 暴露只读布尔能力位 `imaExecBlockAvailable`（非 Linux 与未启用 `execblock` 构建固定为 `false`；启用 `execblock` 时须先执行 `/sys/kernel/security/lsm` 含 `bpf` 与 `/sys/kernel/security/ima` 存在性零副作用预检，若常驻 LSM 引擎未装载则仅临时挂载单探测程序 `probe_hash` 探测后立即卸载释放，绝不在 `ProtectionMode::Disabled` 宿主机常驻挂载 22 个内核钩子，亦绝不改写 `ENABLED[0]`），以便控制面事前感知并在非 IMA 宿主机上优雅回退至 `QuarantineFile` 或 `LsmPolicy` 路径阻断；未编入 `execblock` 特性时 MUST 返回 `Unsupported`。Windows 侧 MUST 通过免驱动 `WDAC` 代码完整性策略免重启刷新生效，拒绝拦截带有效 Authenticode 数字签名的系统或厂商程序，并对路径参数执行 Base64 编码还原以彻底杜绝 PowerShell Unicode 引号注入。

#### Scenario: 常态 LSM 策略与应急样本哈希封禁同时生效

- **WHEN** 节点已激活常态 `LsmPolicy` 限制容器敏感文件访问，同时控制面下发 `BLOCK_EXECUTION` 封禁某落地恶意二进制的内容哈希（随后又下发 `UNBLOCK_EXECUTION` 清空哈希表）
- **THEN** 恶意样本即便复制改名执行仍被内核按 IMA 内容哈希同步拦截，解除封禁后仅关闭 IMA 摘要表开关，常态 `LsmPolicy` 的所有进程、文件与网络规则全程无中断继续生效

#### Scenario: 健康快照如实上报 `imaExecBlockAvailable` 且不改写 `ENABLED[0]` 也不常驻额外内核钩子

- **WHEN** 对比检查开启 `--features ebpf,lsm,execblock` 的主机在支持 IMA 与未开启 IMA 内核（含 `ProtectionMode::Disabled` 模式）以及默认非 `execblock` 构建启动后的 `Health` 快照
- **THEN** `Health` 快照准确上报只读布尔字段 `imaExecBlockAvailable`（非 Linux/无 `execblock` 构建恒为 `false`），探测过程绝不修改内核 `ENABLED[0]` 拦截开关，且在未启用常态 LSM 时不遗留常驻内核挂点

#### Scenario: Windows WDAC 路径含特殊 Unicode 弯引号时免疫脚本注入

- **WHEN** Windows `BLOCK_EXECUTION` 收到包含 Unicode 弯引号（`\u{2019}`）与分号拼接命令字符串的绝对路径
- **THEN** 生成的策略更新脚本全程以纯 Base64 字面量传递并还原路径，绝不将原始引号或拼接内容暴露给 PowerShell 词法解析器

### Requirement: 任意远程命令双重门控与 Windows Job Object 整树回收

系统 MUST 默认关闭裸远程命令执行（`CommandKind::Exec`）：未开启编译期 `arbitrary-exec` 特性时，收到 `EXEC` 指令 MUST 直接返回 `Unsupported`；即使编译期显式开启 `arbitrary-exec`，运行期仍 MUST 校验当前生效配置 `allowRemoteExec=true`（或 `XDR_ALLOW_EXEC=true`）方可放行，且全局并发执行数受信号量硬上限（8 个）约束。单条命令输出按 `64 KiB` 有界截断排空防管道死锁；命令超时时，Linux MUST 按独立进程组号强杀整组进程，Windows MUST 通过绑定了 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的 Win32 Job Object 调用 `TerminateJobObject` 强杀整棵子孙进程树，不遗留后台孤儿进程。

#### Scenario: 默认构建或未开启运行期开关时拒绝裸 `EXEC` 指令

- **WHEN** 向默认构建（无 `arbitrary-exec`）的 Agent 或虽开启特性但 `allowRemoteExec=false` 的 Agent 下发合法签名的 `CommandKind::Exec` 指令
- **THEN** Agent 拒绝启动任何 Shell / PowerShell 子进程，分别返回 `Unsupported` 或门控拒绝 `Failed` 回执

### Requirement: 活跃处置保护下的受控卸载

系统在执行 `UNINSTALL_AGENT` 指令或 `uninstall-check` 自检时，MUST 先核查本机是否仍存在尚未解除的主机隔离、网络封锁、按内容执行拦截或未恢复的隔离文件；任一处置仍在生效中时 MUST 拒绝卸载并列出残留处置项，防止攻击者或误操作借卸载静默撤除安全遏制措施。

#### Scenario: 存在未解除网络封锁或隔离文件时拒绝卸载

- **WHEN** 本机仍有生效中的网络封锁规则或 `isolated-files/` 下存在未恢复的隔离记录，此时收到 `UNINSTALL_AGENT` 指令
- **THEN** Agent 返回 `Failed` 并明确列出仍在生效的处置类别，不安排卸载任务

### Requirement: 容器命名空间根内文件的防逃逸安全取件（`CONTAINER_FILE`）

系统 SHALL 支持 `ArtifactSourceKind::CONTAINER_FILE` 带外流式取件，并在 `xdr-safepath` 中通过 `open_in_container_root` 执行严格容器边界核验：
1. 拒绝控制字符、`..` 路径段与非绝对容器路径；
2. Linux 侧 MUST 先经 `pidfd_open` 锁定目标容器代表进程，核验 `/proc/<pid>/ns/mnt` 与宿主机初始挂载命名空间不同（禁止借容器取件绕过宿主机限制）且与期望命名空间一致，以 `O_PATH | O_DIRECTORY` 打开 `/proc/<pid>/root` 后立即用 `pidfd_send_signal(0)` 复核进程存活未回收，再通过 `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS)` 打开目标文件；
3. 打开后仍 MUST 执行常规文件（`S_ISREG`）与伪文件系统魔数（`fstatfs`）黑名单校验，随后复用带外哈希去重与预签名定长 `PUT` 上传链路。

#### Scenario: 容器取件拒绝宿主机命名空间伪冒、路径穿越与容器内符号链接逃逸

- **WHEN** 传入包含 `..` 的容器路径、指向宿主机自身 PID 的请求，或容器根内指向 `/etc/shadow` 的符号链接
- **THEN** `open_in_container_root` 立即拒绝打开并返回明确错误，不泄露任何宿主机文件或伪文件系统内容

### Requirement: 应用运行时内存类字节码与动态脚本快照带外取证（`RUNTIME_CLASS_DUMP`）

系统 SHALL 支持 `ArtifactSourceKind::ARTIFACT_SOURCE_KIND_RUNTIME_CLASS_DUMP`（通过 `ArtifactRequest.artifact_id` 定位样本）的带外流式取证，由应用层统一运行时底座（`crates/xdr-appsec-ffi`）独立承担暂存与上传，不耦合主机守护进程：
1. 当语言 RASP 探针捕获无文件动态类字节码（如 JVM 动态 `Filter`/`Servlet`/`Controller` 内存马 `.class`）或动态脚本载荷时，运行时 MUST 计算原始 `SHA-256` 摘要按内容去重存入有界 LRU 暂存池（默认总容量上限 `64 MiB`、单样本上限 `4 MiB`，落盘模式强制 `0700`/`0600` 权限），并在高危 OCSF `6002` 事件属性中附带 `runtime_dump_id`；
2. 当控制面下发携带合法 DSSE 签名与目标 `artifact_id` 的 `FETCH_ARTIFACT`（`RUNTIME_CLASS_DUMP`）指令时，运行时 MUST 从暂存池读取该样本，严格遵守 `max_bytes`、`expected_sha256` 去重短路、防 CRLF 注入、禁止 `3xx` 重定向与精确 `Content-Length` 预签名 `PUT` 直传约束，并在 `ArtifactReceipt` 中回传原始 `SHA-256` 与字节计数；未知或已淘汰的 `artifact_id` MUST 返回明确未找到错误；
3. 主机守护进程收到 `RUNTIME_CLASS_DUMP` 请求时 MUST 明确返回 `Unsupported`。

#### Scenario: 捕获动态内存马字节码去重暂存并按 `artifact_id` 带外预签名直传

- **WHEN** JVM RASP 拦截一次无磁盘 `CodeSource` 动态内存马类加载并将 `.class` 字节码暂存获得 `runtime_dump_id`（重复提交相同字节码命中 SHA-256 去重），随后收到对应 `artifact_id` 的 `RUNTIME_CLASS_DUMP` 取件请求
- **THEN** 暂存池仅保留一份内容且总字节数受 `64 MiB` 硬上限约束；取件请求将原始 `.class` 字节码定长直传至预签名对象存储端点并在回执中返回精确原始 `SHA-256`；查询未知 `artifact_id` 时返回明确错误

### Requirement: 旁路网络流 PCAP 切片与流式还原文件的带外预签名取证（`NETWORK_PCAP` / `NETWORK_EXTRACTED_FILE`）

系统 SHALL 扩展 `FETCH_ARTIFACT` 支持两类网络侧带外取证源类别，并由 `planes/network/ndr-sensor` 独立承接（主机守护进程收到时 MUST 返回 `Unsupported`）：
1. **`ARTIFACT_SOURCE_KIND_NETWORK_PCAP`（`artifact_id = <community_id>`）**：`artifact_id` MUST 严格匹配 Corelight `Community ID v1` 格式（`^1:[A-Za-z0-9+/]{27}=$`）且**仅作内存索引查找键，绝不可拼入任何磁盘路径**（暂存文件须用随机 UUIDv4 命名）。`ndr-sensor` 在有界字节配额内轮转保存单调 64 位 `block_id` 的 `0600` 权限时间块 `.pcap` 文件（支持每流 PCAP 封顶、**15% 高危告警块与索引钉扎保留区**、分片流索引别名合并及 `SeqCst` 引用计数 `pin_count` 延迟删除防切片竞态）；收到已签名取件指令时，MUST 仅抽取匹配该 `community_id` 的已刷盘数据包拼装为合法独立 `.pcap` 流，遵循 `max_bytes`、`expected_sha256` 去重短路、防 CRLF 注入、禁 `3xx` 重定向与定长 `Content-Length` 预签名 `PUT` 约束带外上传；
2. **`ARTIFACT_SOURCE_KIND_NETWORK_EXTRACTED_FILE`（`artifact_id = <64 位小写十六进制 sha256>`）**：`artifact_id` MUST 严格匹配 `^[0-9a-f]{64}$`（拒绝 `/`、`\`、`..` 及控制字符）；`ndr-sensor` 将从 `HTTP`/`SMB2`/`FTP`/`TFTP` 流中提取的可疑文件按落盘 `stored_sha256` 去重暂存于有界 `0700`/`0600` 目录（截断文件同步保留 `full_stream_sha256` 供 TI 追溯），并在取件时经 `xdr-safepath` 只读无符号链接打开后经同一安全预签名 `PUT` 通道带外上传并在 `ArtifactReceipt` 返回原始 `SHA-256` 与字节计数。

#### Scenario: 按含斜杠 `community_id` 切片提取单流 PCAP、按 SHA-256 提取还原文件并拒绝路径穿越与 `302` 重定向

- **WHEN** `ndr-sensor` 捕获包含标准 Base64 含 `/` 字符的攻击流 `community_id` 与流式还原 PE 文件后，先后收到针对该 `community_id` 的 `NETWORK_PCAP` 取件指令、针对 PE 哈希的 `NETWORK_EXTRACTED_FILE` 取件指令、包含 `../../trust-state.json` 的恶意 `artifact_id` 请求，以及指向返回 `302` 端点的请求
- **THEN** 合法 `NETWORK_PCAP`（含 `/`）与 `NETWORK_EXTRACTED_FILE` 均安全提取定长直传且原文 `SHA-256` 与回执一致；恶意路径穿越 `artifact_id` 在校验入口即被拒绝；遇到 `302` 重定向立即中止返回 `Failed`
