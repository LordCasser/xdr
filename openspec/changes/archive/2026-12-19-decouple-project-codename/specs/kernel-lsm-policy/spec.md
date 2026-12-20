## MODIFIED Requirements

### Requirement: 防自锁静态编译门禁与探针内核自保护

策略编译器在将策略装入内核前 MUST 执行防自锁静态安全校验：任何未限定父进程、容器范围、非 root UID 或进程状态却试图全局封禁根路径/核心系统目录（`/`、`/usr`、`/lib`、`/bin/sh`、`/bin/bash`、系统 `init`/`systemd`、Agent 自身可执行文件）执行/读取或全局封禁全部外联网段（`0.0.0.0/0`、`::/0`）的阻断规则 MUST 被编译器直接拒绝；任何在负向操作符（`NotIn` / `NotPrefix` / `NotPostfix` / `negateCidrs`）中传入多个候选值的恒真歧义规则亦 MUST 被编译器拒绝。Agent 自身进程（`agent_tgid`）在内核钩子中 MUST 天然豁免业务阻断规则以确保控制通道与取证动作永不自锁；在 `enforcing` 模式下开启自保护时，内核钩子 MUST 拒绝非 PID 1 / 非自身外部进程向 Agent 发送信号或 `ptrace` 调试，并拒绝非 Agent 进程篡改、删除或重命名受保护的 Agent 二进制、身份证书与持久化策略文件。

#### Scenario: 误下发全局封禁 `/bin/sh` 的宽泛阻断策略被编译器拦截

- **WHEN** 管理员误下发一条无容器、无父进程、无状态限定且对 `/bin/sh` 或 `/usr` 前缀执行 `Override`/`Sigkill` 的策略
- **THEN** 端侧编译器在静态校验阶段直接返回失败回执拒绝装载，当前正在运行的健康策略保持不变

#### Scenario: `enforcing` 模式下攻击者试图强杀 Agent 或删除状态文件被内核拦截

- **WHEN** 节点处于 `enforcing` 且开启探针自保护，主机上某个非授权进程尝试对 `xdr-agent` 执行 `kill -9` / `ptrace` 或 `unlink` 其状态与策略文件
- **THEN** 内核 `task_kill` / `ptrace_access_check` / `inode_unlink` LSM 钩子直接返回 `-EPERM` 拒绝操作并上报防篡改 `Critical` 告警，同时允许 PID 1 服务管理器正常发送停机升级信号
