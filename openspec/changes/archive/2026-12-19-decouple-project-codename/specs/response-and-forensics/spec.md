## MODIFIED Requirements

### Requirement: 防 PID 复用进程终止与防自锁网络隔离

系统在执行 `KILL_PROCESS` 时 MUST 同时核验目标 `pid`、`process_guid` 与操作系统进程创建时间匹配（Linux 优先经 `pidfd_open` + `pidfd_send_signal` 锁定进程实例）后才发送终止信号，缺 `process_guid` 或创建时间不匹配时 MUST 拒绝误杀。执行 `ISOLATE_HOST` 时 MUST 强制要求非空且语法合法的控制端放行地址列表（`allow_endpoints`），在独立防火墙表/子层（Linux `nftables` `xdr_isolation`、Windows `WFP`）中放行回环、已建立连接、必要 IPv6 NDP 及控制面通信地址后丢弃其余流量，并持久化隔离状态以跨主机重启保持；执行 `ISOLATE_CONTAINER` 时 MUST 仅进入具备独立网络命名空间的业务容器实施隔离，对与宿主机共享网络命名空间的容器 MUST 拒绝执行以防误封宿主机。

#### Scenario: 缺少放行地址或进程身份已易主时拒绝危险处置

- **WHEN** 控制面下发 `allow_endpoints` 为空的 `ISOLATE_HOST` 指令，或下发目标 PID 已退出并被新进程复用的 `KILL_PROCESS` 指令
- **THEN** 两类指令均被端侧安全闸门直接拒绝并返回明确失败原因，主机网络与无辜新进程不受影响

### Requirement: 按文件内容摘要执行阻断与统一 LSM 策略引擎协同

系统 SHALL 支持跨平台按可执行文件内容禁止执行（`BLOCK_EXECUTION` / `UNBLOCK_EXECUTION`，拦截同一内容的所有拷贝与重命名副本）：Linux 侧（开启 `execblock` 特性且内核具备 `BPF-LSM` 与 `IMA` 时）MUST 与统一内核 `BPF-LSM` 策略引擎共享同一单实例常驻挂载句柄（`xdr_lsm.bpf.o`）与内核 IMA 内容摘要阻断表（`DENIED`），拒绝拦截系统关键目录以及 Agent 自身与核心系统二进制（如 `sh`、`bash`、`env`、`systemctl`）的同内容副本，在规则增删时对 `DENIED` 执行原地差量更新，且在应急规则清空时仅置 `ENABLED[0]=0` 而 SHALL NOT 卸载常态 `LsmPolicy` 钩子；Windows 侧 MUST 通过免驱动 `WDAC` 代码完整性策略免重启刷新生效，拒绝拦截带有效 Authenticode 数字签名的系统或厂商程序，并对路径参数执行 Base64 编码还原以彻底杜绝 PowerShell Unicode 引号注入。

#### Scenario: 常态 LSM 策略与应急样本哈希封禁同时生效

- **WHEN** 节点已激活常态 `LsmPolicy` 限制容器敏感文件访问，同时控制面下发 `BLOCK_EXECUTION` 封禁某落地恶意二进制的内容哈希（随后又下发 `UNBLOCK_EXECUTION` 清空哈希表）
- **THEN** 恶意样本即便复制改名执行仍被内核按 IMA 内容哈希同步拦截，解除封禁后仅关闭 IMA 摘要表开关，常态 `LsmPolicy` 的所有进程、文件与网络规则全程无中断继续生效

#### Scenario: Windows WDAC 路径含特殊 Unicode 弯引号时免疫脚本注入

- **WHEN** Windows `BLOCK_EXECUTION` 收到包含 Unicode 弯引号（`\u{2019}`）与分号拼接命令字符串的绝对路径
- **THEN** 生成的策略更新脚本全程以纯 Base64 字面量传递并还原路径，绝不将原始引号或拼接内容暴露给 PowerShell 词法解析器

### Requirement: 任意远程命令双重门控与 Windows Job Object 整树回收

系统 MUST 默认关闭裸远程命令执行（`CommandKind::Exec`）：未开启编译期 `arbitrary-exec` 特性时，收到 `EXEC` 指令 MUST 直接返回 `Unsupported`；即使编译期显式开启 `arbitrary-exec`，运行期仍 MUST 校验当前生效配置 `allowRemoteExec=true`（或 `XDR_ALLOW_EXEC=true`）方可放行，且全局并发执行数受信号量硬上限（8 个）约束。单条命令输出按 `64 KiB` 有界截断排空防管道死锁；命令超时时，Linux MUST 按独立进程组号强杀整组进程，Windows MUST 通过绑定了 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的 Win32 Job Object 调用 `TerminateJobObject` 强杀整棵子孙进程树，不遗留后台孤儿进程。

#### Scenario: 默认构建或未开启运行期开关时拒绝裸 `EXEC` 指令

- **WHEN** 向默认构建（无 `arbitrary-exec`）的 Agent 或虽开启特性但 `allowRemoteExec=false` 的 Agent 下发合法签名的 `CommandKind::Exec` 指令
- **THEN** Agent 拒绝启动任何 Shell / PowerShell 子进程，分别返回 `Unsupported` 或门控拒绝 `Failed` 回执
