## Purpose

定义 SkyXDR 端点底座的身份准入、mTLS 控制与数据信道、TOFU Ed25519 签名指令验签、防时钟回拨持久化幂等回执、离线双签原子自升级、免重连热配置收敛及三级优先级反压缓存（`Spool`）的行为契约。

## ADDED Requirements

### Requirement: 私钥不出机的 CSR 准入与严格 mTLS 门控

系统 SHALL 在受管主机本地生成非对称密钥对并仅向外输出证书签名请求（CSR），私钥以 `0600` 权限落盘且永不离开主机；应用准入应答时系统 MUST 校验证书与本机待启用私钥加密匹配且 CA 证书非空后，才以独立身份目录原子切换环境配置（失败时完整保留旧身份）。当配置了任一 TLS 证书环境变量但三件套（`SKYXDR_CA`、`SKYXDR_CERT`、`SKYXDR_KEY`）不齐全时，Agent MUST 直接报错拒绝启动，SHALL NOT 静默降级为明文连接。

#### Scenario: 准入应答证书与本机私钥不匹配时拒绝覆盖旧身份

- **WHEN** 调用 `enroll-apply` 传入与本机 `agent.key.pending` 不匹配的证书或损坏的 JSON/换行注入地址
- **THEN** 命令返回错误并保持原有的 `agent.env` 与既有身份证书原封不动

#### Scenario: mTLS 环境变量配置残缺时拒绝静默明文回退

- **WHEN** 仅设置了 `SKYXDR_CA` 与 `SKYXDR_CERT` 而遗漏 `SKYXDR_KEY`
- **THEN** 连接初始化立即返回明确配置错误，不向服务端发起明文 HTTP/2 连接

### Requirement: TOFU 公钥钉扎与端到端 Ed25519 指令签名验签

系统 SHALL 在首次注册收到服务端 32 字节 Ed25519 指令签名公钥时将其原子固定（TOFU）在本地状态目录中，此后在任何重连或身份退役周期内 MUST 只信任该固定公钥（固定公钥文件损坏或缺失时拒绝执行一切响应指令）。所有下行控制指令 MUST 封装于带 `skyxdr-command-v1\0` 域前缀的 `SignedCommand` 签名信封内，Agent MUST 仅校验并执行信封内部经签名保护的指令载荷（完全忽略外层未签名明文字段），且 MUST 同时校验目标 `agent_id` 与本机一致、本机系统时钟大于 Unix 纪元、指令未过期且剩余有效期不超过 24 小时上限。对任何未通过验签的指令，Agent MUST 仅记录本机审计日志，SHALL NOT 向服务端回传失败回执。

#### Scenario: 外层明文字段被篡改或跨主机重放签名指令

- **WHEN** 中间人篡改外层明文 `Command` 字段、重放签发给其他 `agent_id` 的有效信封、投递已过期或 TTL 超过 24 小时的信封，或在本机时钟异常早于 Unix 纪元时投递指令
- **THEN** Agent 一律拒绝执行且不发送 `CommandResult` 回执；当信封验签合法而外层明文为恶意命令时，Agent 严格只执行已签名信封内部的真实指令

### Requirement: 防时钟回拨的持久化幂等回执与中断不重跑保护

系统在执行任何已验签指令前 MUST 先在 `0700` 权限回执目录中原子持久化执行占位与已见指令防重放表（`seen`，容量上限 `4,096` 条）；若同一 `command_id` 已在回执表或 `seen` 表中存在，系统 MUST 跳过重复执行。即使回执已被服务端确认（ACK）并从磁盘删除，在信封有效期内重放同一 `command_id` 仍 MUST 被 `seen` 表拦截；`seen` 表仅在容量满时淘汰信封过期时间最早的条目，SHALL NOT 依据本机墙钟清理，以防系统时钟快进再回拨后重开重放窗口。若执行期间 Agent 崩溃或被停止重启，重启后未完成占位的指令 MUST 标记为执行被打断且结果未知上报服务端，SHALL NOT 自动重新执行。

#### Scenario: 回执确认删除后发生本机时钟回拨与重放攻击

- **WHEN** 某条合法签名指令执行完毕、回执经服务端 ACK 删除后，本机系统时钟被人为拨前再回拨至有效期内，服务端或攻击者再次投递同一 `command_id` 信封
- **THEN** Agent 即使经过进程重启也能从持久化的 `seen` 表识别该 `command_id` 并拒绝二次执行

### Requirement: 免断线 Desired-State 热配置收敛（`APPLY_CONFIG`）

系统 SHALL 支持通过已签名的 `CommandKind::APPLY_CONFIG` 指令在不断开现有 gRPC 事件流与指令流的前提下实时热更新采集与运行策略配置。Agent MUST 校验下发的 `config_version` 单调不小于当前已生效配置版本号（拒绝旧版本倒退覆盖）且 `config_json` 语法合法；校验通过后原子持久化新配置快照、平滑切换至新一代采集器并在健康快照中上报最新 `appliedConfigVersion`。

#### Scenario: 在线热推送新版本配置立即切换且拒绝旧版本倒退

- **WHEN** 在线 Agent 收到 `config_version=5` 的合法签名 `APPLY_CONFIG` 指令（如关闭进程采集切入 Tetragon 伴生模式），随后又收到一条迟到的 `config_version=4` 指令
- **THEN** `config_version=5` 在不断开控制连接的情况下完成持久化与采集代际热切换，健康快照更新 `appliedConfigVersion=5`；迟到的版本 `4` 被拒绝且不改变当前版本 `5` 的运行配置

### Requirement: 三级事件优先级反压与磁盘 `Spool` 高危预留保护

系统 SHALL 将所有端点事件划分为 `Critical`（高危核心证据：登录认证、反弹 Shell 套接字重定向、内核模块加载、平台指令进程与进程启动）、`Standard`（常规敏感文件/持久化变更、非平凡进程退出与资产软件盘点）和 `Low`（周期折叠汇总与采样网络/DNS 事件）三级优先级，实施内存与磁盘两级差异化反压：
1. 内存出口层 MUST 为 `Critical` 事件提供独立通道并优先排空；常规通道剩余容量低于 25% 水线时 MUST 先行丢弃 `Low` 级事件以保护 `Standard` 事件。
2. 本地磁盘缓存（`Spool`，采用 `SKYXSPL1` 魔数、明文 SHA-256 校验与有界 `gzip` 解压）MUST 预留总字节上限与总批次上限的 **15%** 作为 `Critical` 专属应急区（85% 普通高水线）：当缓存占用达到或超过 85% 水线时，系统 MUST 拒绝落盘 `Low` 与 `Standard` 批次，仅允许 `Critical` 批次继续写入直至 100% 硬上限，且达到硬上限后 MUST 保留既有已落盘旧证据不被覆盖；损坏或不可识别的批次文件 MUST 自动移入 `quarantine/` 隔离目录保留而不阻塞后续正常批次补传。

#### Scenario: 断网积压超过 85% 水线时自动丢弃低优噪声保全高危证据

- **WHEN** 主机断网导致本地磁盘 `Spool` 占用越过 85% 普通高水线（尚未达 100% 硬上限），此时同时涌入高频采样网络流（`Low`）与异常 SSH 登录/进程启动事件（`Critical`）
- **THEN** `Low` 与 `Standard` 批次被拒绝落盘并累加对应优先级丢弃计数，而 `Critical` 批次成功写入 15% 预留空间并在网络恢复后完整补传，且最早落盘的初始入侵批次完整保留

### Requirement: 离线双签验证与自检原子升级

当编译期嵌入了离线发布公钥（`SKYXDR_RELEASE_PUBKEY`）时，自动升级流程在下载前 MUST 使用 `skyxdr-agent-release-v1\0` 域前缀校验服务端下发的安装包发布签名（未签名、跨平台混用或哈希篡改一律拒绝下载）。新二进制落盘为 `.new` 后 MUST 先在 10 秒限时内通过 `version` 子命令可执行自检，自检通过后才将旧版保留为 `.prev` 并原子替换主程序、排空内存事件落盘后以退出码 `75` 退出交由服务管理器拉起；任一步骤失败 MUST 清理 `.new` 并保持旧版继续运行。

#### Scenario: 新版本二进制架构不兼容或挂死时自检拦截回退

- **WHEN** 下载的新版二进制校验哈希匹配但执行 `version` 自检返回非零退出码或超过 10 秒未响应
- **THEN** Agent 终止自检子进程、删除 `.new` 临时文件并保持当前旧版本进程不中断继续运行
