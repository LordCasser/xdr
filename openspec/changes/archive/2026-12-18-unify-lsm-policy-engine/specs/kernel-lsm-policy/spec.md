## Purpose

定义 SkyXDR 单探针内置 CO-RE BPF-LSM 内核策略执行引擎、声明式选择器（Selectors）与跨系统调用有状态阻断、双槽零空窗原子热切换、三档防护模式以及探针内核级自保护的行为契约。

## ADDED Requirements

### Requirement: 固定安全决策挂点的同步零 TOCTOU 内核强制执行

系统 SHALL 在启用 `BPF-LSM` 的 Linux 主机上通过单一内置内核策略引擎提供覆盖进程执行（`bprm_check_security`）、敏感文件打开/删除/重命名（`file_open`、`inode_unlink`、`inode_rename`）、套接字外连与绑定（`socket_connect`、`socket_bind`）、进程调试与信号发送（`ptrace_access_check`、`task_kill`）及内核模块文件读取（`kernel_read_file`）的同步安全访问控制，彻底取代同机外部双 eBPF 阻断探针。所有文件路径与二进制映像判定 MUST 基于内核已解析的内核对象（如 `struct file` / `struct dentry` / `struct inode`）而非用户态系统调用入口原始指针，从根源消除用户态指针并发篡改（TOCTOU）绕过。当主机内核未开启 `BPF-LSM` 时，系统 MUST 自动回退至纯观测或用户态降级态并在健康快照中如实报告，SHALL NOT 崩溃或虚报内核阻断已生效。

#### Scenario: 进程读取受保护凭据文件在内核安全检查点被同步拒绝

- **WHEN** 处于 `enforcing` 或 `compatible` 模式的节点已加载禁止非授权程序读取 `/etc/shadow` 的 `FileOpen` 策略，某非白名单进程发起打开该文件的系统调用
- **THEN** 内核 `file_open` LSM 钩子在返回文件描述符前直接同步返回权限拒绝错误码（如 `-EPERM` 或 `-EACCES`），调用方无法获取句柄，且系统立即生成一条携带规则 ID 与目标路径的 `Critical` 级阻断事件

#### Scenario: 宿主机未启用 BPF-LSM 时如实降级上报

- **WHEN** Agent 启动于未开启 `CONFIG_BPF_LSM` 的旧版 Linux 内核并收到 `enforcing` 策略
- **THEN** Agent 保持遥测采集与用户态响应正常在线，不伪装成 `enforcing` 已激活，而是在健康快照中将内核 LSM 能力标记为不可用/降级并如实反映有效防护状态

### Requirement: 声明式多维选择器（Selectors）与跨调用有状态策略评估

系统 SHALL 支持声明式策略规则模型：每条规则绑定指定 LSM 挂点并包含一组选择器（多个选择器之间为逻辑 `OR`，单个选择器内部各匹配条件为逻辑 `AND`），支持按当前进程二进制路径（精确、前缀、后缀及反向排除，可选开启 `followChildren` 向后代进程传播匹配标签）、父进程二进制路径、目标文件路径与访问掩码（读/写/追加/执行/删除/重命名）、网络目标 IPv4/IPv6 CIDR 与端口协议、进程 UID/容器命名空间/SUID 提权属性以及进程运行时状态变量（`matchState`）进行内核态过滤；命中后支持执行仅上报（`Post`）、同步错误码拒绝（`Override`）、同步拒绝并终止进程（`Sigkill`）以及更新当前进程状态变量（`UpdateState`）动作。

#### Scenario: 跨系统调用多步攻击链有状态实时阻断

- **WHEN** 策略配置规则 1 在容器内 Web 服务进程派生 Shell 子进程（`ProcessExec`）时执行 `Post` 并设置进程状态 `UpdateState(Set=1)`（且向子进程继承），规则 2 对携带 `matchState(Equal=1)` 的进程发起任意公网 `SocketConnect` 或敏感凭据 `FileOpen` 执行 `Override(-EPERM)` + `Sigkill`
- **THEN** 正常 Web 服务自身发起网络连接不受影响，但一旦其派生的已染色子进程树尝试发起外连或读取凭据，内核当场同步拒绝该系统调用并终止违规进程

### Requirement: 双槽（Dual-Bank）零防护空窗原子策略热切换

系统在运行期更新内核 LSM 策略时，SHALL NOT 卸载或重新挂载已附着的 BPF-LSM 内核程序，且 SHALL NOT 出现“旧规则已清空、新规则尚未装完”的防护真空窗口。系统 MUST 先将新版本策略完整编译并写入内核非活跃策略槽位（Inactive Bank），待全部子句与索引写入校验成功后，再通过单次原子控制字翻转激活新槽位。

#### Scenario: 高频业务访问期间在线热更新策略无漏放空窗

- **WHEN** 节点正处于 `enforcing` 模式持续拦截违规访问，控制面下发新版本策略新增一条文件保护规则并保留既有阻断规则
- **THEN** 切换全过程中既有阻断规则无一微秒失效，新槽位原子翻转后新旧规则同步生效，且 BPF-LSM 挂载句柄保持原实例不重挂

### Requirement: 三档防护运行模式（`observe_only` / `compatible` / `enforcing`）

系统 SHALL 支持与控制面严格对齐的三档防护运行模式：
1. `observe_only`：完整评估所有选择器与状态转移并输出标记 `would_block=true` 的审计事件，但所有阻断动作一律不拦截业务系统调用（固定放行）；
2. `compatible`：对命中 `Override` 或 `Sigkill` 的违规调用同步返回拒绝错误码阻断该次危险动作，但抑制内核态 `SIGKILL` 强杀以免误终止多租户共享业务宿主进程；
3. `enforcing`：完整执行同步错误码拒绝、命中 `Sigkill` 规则时的内核态进程终止以及探针全套内核自保护。

#### Scenario: 灰度试运行模式只记拟阻断审计不中断业务

- **WHEN** 策略以 `observe_only` 模式发布，某业务进程触发了配置为 `Override` 或 `Sigkill` 的规则
- **THEN** 业务进程的系统调用正常成功返回，同时 Agent 上报携带规则 ID、`protection_mode="observe_only"` 与 `would_block=true` 的高优审计事件供平台核验误报率

### Requirement: 防自锁静态编译门禁与探针内核自保护

策略编译器在将策略装入内核前 MUST 执行防自锁静态安全校验：任何未限定父进程、容器范围或进程状态却试图全局封禁根路径/核心系统目录（`/`、`/usr`、`/lib`、`/bin/sh`、系统 `init`）执行或全局封禁全部外联网段的阻断规则 MUST 被编译器直接拒绝。Agent 自身进程（`agent_tgid`）在内核钩子中 MUST 天然豁免业务阻断规则以确保控制通道与取证动作永不自锁；在 `enforcing` 模式下开启自保护时，内核钩子 MUST 拒绝非授权外部进程向 Agent 发送致命信号/`ptrace` 调试，并拒绝非 Agent 进程篡改、删除或重命名受保护的 Agent 二进制、身份证书与持久化策略文件。

#### Scenario: 误下发全局封禁 `/bin/sh` 的宽泛阻断策略被编译器拦截

- **WHEN** 管理员误下发一条无容器、无父进程、无状态限定且对 `/bin/sh` 或 `/usr` 前缀执行 `Override`/`Sigkill` 的策略
- **THEN** 端侧编译器在静态校验阶段直接返回失败回执拒绝装载，当前正在运行的健康策略保持不变

#### Scenario: `enforcing` 模式下攻击者试图强杀 Agent 或删除状态文件被内核拦截

- **WHEN** 节点处于 `enforcing` 且开启探针自保护，主机上某个非授权进程尝试对 `skyxdr-agent` 执行 `kill -9` / `ptrace` 或 `unlink` 其状态与策略文件
- **THEN** 内核 `task_kill` / `ptrace_access_check` / `inode_unlink` LSM 钩子直接返回 `-EPERM` 拒绝操作并上报防篡改高危告警
