## Purpose

定义 XDR 端点底座的身份准入、严格 mTLS 控制与数据信道、标准 OTLP/OCSF 数据面导出、CNCF DSSE v1 + 双层 TUF-lite（在线双签轮换 + 离线冷根恢复 + 冷启动策略复验）零信任签名、OASIS OpenC2 防事故安全约束与三模开放控制通道（`grpc` / `https-json` / `static`）、防时钟回拨二阶段幂等回执、离线发布清单原子自升级、免断线热配置与内核安全策略单调收敛（`APPLY_CONFIG` / `APPLY_POLICY`）及三级优先级反压缓存（`Spool`）的行为契约。

## Requirements

### Requirement: 私钥不出机的 CSR 准入与严格 mTLS 门控

系统 SHALL 在受管主机本地生成非对称密钥对并仅向外输出证书签名请求（CSR），私钥以 `0600` 权限落盘且永不离开主机；应用准入应答时系统 MUST 校验证书与本机待启用私钥加密匹配且 CA 证书非空后，才以独立身份目录原子切换环境配置（失败时完整保留旧身份）。当配置了任一 TLS 证书环境变量但三件套（`XDR_CA`、`XDR_CERT`、`XDR_KEY`）不齐全时，Agent MUST 直接报错拒绝启动，SHALL NOT 静默降级为明文连接。当三件套已配齐时，gRPC 与 HTTP 客户端 MUST 拒绝明文 `http://` 端点（禁止静默明文降级）；当三件套全部未配置时，MUST 拒绝 `https://` 端点；所有端点 URL MUST 拒绝包含 `userinfo@` 凭据段。

#### Scenario: 准入应答证书与本机私钥不匹配时拒绝覆盖旧身份

- **WHEN** 调用 `enroll-apply` 传入与本机 `agent.key.pending` 不匹配的证书或损坏的 JSON/换行注入地址
- **THEN** 命令返回错误并保持原有的 `agent.env` 与既有身份证书原封不动

#### Scenario: mTLS 环境变量配置残缺或协议与凭据错配时拒绝静默明文回退

- **WHEN** 仅设置了 `XDR_CA` 与 `XDR_CERT` 而遗漏 `XDR_KEY`，或已配齐 mTLS 三件套却访问 `http://` 端点，或未配置 mTLS 三件套却访问 `https://` 端点，或端点 URL 含有 `userinfo@`
- **THEN** 连接初始化立即返回明确配置错误，不向服务端发起明文降级连接

### Requirement: TOFU 公钥钉扎与端到端 Ed25519 指令签名验签

系统 SHALL 采用标准 CNCF DSSE v1（Pre-Authentication Encoding + Ed25519）作为全部控制指令、持久化策略包、发布升级清单与密钥轮换载荷的统一签名信封，并按 `payloadType` 实施严格密码学域隔离（`openc2-command`、`policy-bundle`、`release-manifest`、`trust-rotation`）。所有远程下行响应指令 MUST 封装于 `application/vnd.xdr.openc2-command.v1+json` DSSE 信封内并对齐 OASIS OpenC2 安全扩展模型；Agent MUST 仅校验并执行信封内部经签名保护的指令载荷（完全忽略外层未签名明文字段），且 MUST 在信封头认证门控阶段同时校验：
1. 目标 `target_agent_id` 与本机一致；
2. `command_id` 严格满足 Tier 1 唯一规范小写非零 UUID 格式（36 字节 ASCII `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`，仅含小写 `[0-9a-f]` 与标准连字符且拒绝全零 Nil UUID，避免与持久化回执文件名口径分裂或在大小写不敏感文件系统碰撞）；
3. 本机系统时钟大于 Unix 纪元、指令未过期且剩余有效期不超过 24 小时上限、密钥纪元位于 `[min_valid_key_epoch, key_epoch]` 闭区间内。

上述任一项未通过时，系统 MUST 归类为未认证/格式非法拒收（`AuthenticationFailed`），仅记录本机审计日志，SHALL NOT 进入安全门控失败回执落盘流程，亦 SHALL NOT 向服务端回传任何回执。通过上述信封头认证门控后，Agent MUST 对高危动作执行前置安全校验（`stop/process` 必带非空 `xdr_process_guid` 且 `pid > 0`；`contain/device` 必带非空 `xdr_allow_endpoints`），触发前置安全拦截时返回 `Failed` 回执。

#### Scenario: 外层明文字段被篡改或跨主机重放签名指令

- **WHEN** 中间人篡改外层明文字段、重放签发给其他 `agent_id` 的有效 DSSE 信封、投递已过期或 TTL 超过 24 小时的信封，或在本机时钟异常早于 Unix 纪元时投递指令
- **THEN** Agent 一律拒绝执行且不发送 `CommandResult` 回执；当信封验签合法时，Agent 严格只执行已签名 DSSE 载荷内部的真实 OpenC2 指令

#### Scenario: OpenC2 高危动作缺失防复用或防自锁参数时前置拦截

- **WHEN** 收到已验签且 `command_id` 为规范小写非零 UUID 的 `OpenC2` `stop/process` 但缺失 `xdr_process_guid`（或 `pid == 0`），或收到 `contain/device` 但缺失非空 `xdr_allow_endpoints`
- **THEN** Agent 在执行任何系统动作前直接返回失败回执，拒绝误杀进程或锁死主机控制信道

#### Scenario: 携带非规范 UUID、大写 UUID 或全零 UUID `command_id` 的指令在信封头阶段被直接拒收

- **WHEN** 探针收到即使 Ed25519 签名有效但 `command_id` 为 `"cmd-agent-123"`、大写 UUID `"550E8400-E29B-41D4-A716-446655440000"`、无连字符 UUID 或全零 Nil UUID `"00000000-0000-0000-0000-000000000000"` 的 OpenC2 DSSE 信封
- **THEN** 信封在认证门控阶段直接返回 `AuthenticationFailed` 并记录本机审计日志，不执行指令、不进入 `SafetyRejected` 回执落盘路径且绝不向服务端回传任何 `CommandResult`

### Requirement: 双层 TUF-lite 密钥轮换、离线冷根恢复与持久化策略冷启动 DSSE 复验

系统 SHALL 维护原子持久化于 `trust-state.json`（`0600` 权限且纳入内核 `PROTECTED_INODES`）的双层信任状态 `TrustState`，包含可选的离线冷恢复根 `RootTrust`（$M$-of-$N$ 门限 Ed25519 公钥集合与单调 `root_version`）以及逻辑三角色在线公钥槽位（`command_signer`、`policy_signer`、`release_signer`，未独立配置 `policy_signer` 时自动继承 `command_signer`）：
1. **在线双签轮换（`online_rotate`）**：必须同时验证旧固定私钥背书签名、待启用新私钥持有证明（PoP）签名以及严格单调递增的 `next_key_epoch > current.key_epoch`；
2. **离线冷根失陷恢复（`root_recover`）**：当配置了 `RootTrust` 时，必须验证 `next_root_version > root.version` 且至少 `threshold` 把不同根公钥签名通过；通过后允许无条件吊销泄露在线公钥并重置子 `key_epoch` 与 `min_valid_key_epoch`（即便攻击者已将在线 `key_epoch` 耗尽至 `u64::MAX`）；
3. **持久化策略冷启动复验**：在线验签通过的 `policy-bundle` DSSE 信封 MUST 原样原子落盘为 `lsm-policy.dsse.json`（纳入 `PROTECTED_INODES`）；冷启动 `restore_on_boot` 在本机存在固定策略公钥时 MUST 校验该原始 DSSE 签名及 `key_epoch >= min_valid_key_epoch`，若磁盘策略遭离线篡改或出自已被撤销纪元，MUST 拒绝装载并在健康快照上报完整性告警（`policyIntegrityTampered=true`）。

#### Scenario: 在线私钥失陷并被顶死至 u64::MAX 时通过 2-of-3 离线冷根夺回控制权

- **WHEN** 攻击者利用泄露的在线 `command_signer` 私钥将探针轮换至攻击者公钥且 `key_epoch = u64::MAX`，随后防守方通过 2-of-3 离线根私钥签发 `next_root_version = root_version + 1` 的 `root_recover` DSSE 信封指定全新 `command_signer` 与 `key_epoch = 1`
- **THEN** 探针验证 2 把不同根公钥签名与更高 `root_version` 通过后，原子替换 `TrustState` 清除攻击者公钥并重置 `key_epoch = 1`，此后攻击者私钥签发的所有指令均被拒绝

#### Scenario: 关机期间磁盘策略 DSSE 文件遭离线篡改时冷启动拒绝加载并告警

- **WHEN** 本机已固定策略验签公钥且已持久化合法 `lsm-policy.dsse.json`，攻击者在离线停机期间篡改文件内容将 `enforcing` 改为 `observe_only` 后重启主机
- **THEN** `restore_on_boot` 验签失败，拒绝将该篡改策略装入内核，并在健康快照中上报 `policyIntegrityTampered=true`

### Requirement: 防时钟回拨的持久化幂等回执与中断不重跑保护

系统在执行任何已验签指令前 MUST 先在 `0700` 权限回执目录中原子持久化已见指令防重放表（`receipts/seen`，纳入内核 `PROTECTED_INODES` 自保护集合，容量上限 `4,096` 条，拒绝 `expires_unix <= 0`），再持久化执行占位；若同一 `command_id` 已在回执表或 `seen` 表中存在，系统 MUST 跳过重复执行。回执存储对 `command_id` 与持久化叶探针 `agent_id` 的合法性判定 MUST 复用 Tier 1 唯一权威的规范小写非零 UUID 校验函数：
1. 凡启用磁盘持久化回执存储的叶探针（主机、网络传感器及启用 `state_dir` 的应用/协议网关运行时），其本地会话持久化读写（`Spool::session`/`save_session` 及 `session.json`）、静态会话恢复与远程控制面 `Register`/`enroll`（含 `404`/`405` 缓存回退）准入阶段 MUST 在任何内存身份、信任锚或策略变更**之前**校验 `agent_id` 为非空规范小写非零 UUID，拒绝服务端返回的空串、非 UUID、大写 UUID 或全零 UUID 并记录诊断日志后保持重试（不覆盖既有合法会话，亦不永久退出控制循环）；磁盘上既有非规范 `session` 文件在启动读取时 MUST 被隔离并触发重新准入或生成规范 UUID；
2. 当回执预留（`reserve`）或终态落盘（`finish`）因 `StorageFull`、回执表满或底层 IO 错误返回错误时，所有探针 MUST 拒绝执行对应指令并输出包含 `command_id`、`agent_id` 与错误原因的明确本机诊断日志，SHALL NOT 将预留或落盘错误静默吞掉、SHALL NOT 将其误归类为幂等重复跳过，且在无法完成持久化预留或终态写盘时 SHALL NOT 向控制流发送未持久化回执。

即使回执已被服务端确认（ACK）并从磁盘删除，在信封有效期内重放同一 `command_id` 仍 MUST 被 `seen` 表拦截；`seen` 表 MUST 持久化单调不减的观测时间水位 `max_observed_unix`，表满时仅允许淘汰既不在活跃回执中且 `expires_unix < max_observed_unix` 已被证实过期的条目，若无过期条目可淘汰则 MUST 拒绝预留（`StorageFull`），SHALL NOT 淘汰尚未过期的活跃防重放记录或依据回拨后的本机墙钟清理。启动打开回执目录时若 `seen` 文件未通过 SHA-256 完整性校验，系统 MUST 将其隔离、在 `ReceiptHealth.seen_corrupted` 中上报完整性告警，并将磁盘上既有活跃回执补录进 `seen` 表。若执行期间 Agent 崩溃或被停止重启，重启后未完成占位的指令 MUST 标记为执行被打断且结果未知上报服务端，SHALL NOT 自动重新执行。

#### Scenario: 回执确认删除后发生本机时钟回拨与重放攻击

- **WHEN** 某条合法签名指令执行完毕、回执经服务端 ACK 删除后，本机系统时钟被人为拨前再回拨至有效期内，服务端或攻击者再次投递同一 `command_id` 信封
- **THEN** Agent 即使经过进程重启也能从持久化的 `seen` 表识别该 `command_id` 并拒绝二次执行

#### Scenario: 防重放表满载未过期指令或 `seen` 文件遭篡改时拒绝静默覆盖

- **WHEN** `seen` 表已存满 `4,096` 条尚未过期的活跃防重放记录时收到新指令，或 `receipts/seen` 磁盘文件遭篡改导致 SHA-256 校验失败后重启
- **THEN** 满载时新指令预留返回 `StorageFull`、探针明确记录诊断错误且绝不淘汰活跃未过期记录，亦不将该错误误归类为重复执行跳过；`seen` 文件损坏时隔离坏文件、在 `ReceiptHealth` 中置位 `seen_corrupted = true` 并将未确认回执补录回 `seen` 表

#### Scenario: 启用持久化回执的探针在准入阶段拒绝非规范 UUID `agent_id`

- **WHEN** 启用本地持久化回执目录的主机探针、NDR 传感器或应用/网关运行时在 `Register` 或 `/v1/xdr/enroll` 收到非 UUID（如 `"gw-01"`）、大写 UUID、含首尾空白 UUID 或全零 UUID 作为 `agent_id`
- **THEN** 探针拒绝将该非法身份标记为已准入且不修改本地信任状态或会话，记录诊断日志后重试，避免后续合法指令全部在 `Receipts::reserve` 失败

### Requirement: 免断线 Desired-State 热配置收敛（`APPLY_CONFIG`）

系统 SHALL 支持通过已签名的 `APPLY_CONFIG`（`OpenC2 update/xdr_config`、`set/xdr_config` 或 `policy-bundle` DSSE 信封）在不断开现有事件上报流与控制通道的前提下实时热更新采集与运行策略配置。Agent MUST 校验下发的 `config_version` 单调不小于当前已生效配置版本号（拒绝旧版本倒退覆盖，内联下发时要求 `config_version > 0`；当本机已独立委派 `policy_signer` 时 MUST 拒绝缺少 `bundle_dsse` 的内联配置指令）且 `config_json` 语法合法；校验通过后原子持久化新配置快照、平滑切换至新一代采集器并在健康快照中上报最新 `appliedConfigVersion`。

#### Scenario: 在线热推送新版本配置立即切换且拒绝旧版本倒退

- **WHEN** 在线 Agent 收到 `config_version=5` 的合法签名 `APPLY_CONFIG` 指令（如按需裁剪高吞吐节点进程遥测），随后又收到一条迟到的 `config_version=4` 指令
- **THEN** `config_version=5` 在不断开控制连接的情况下完成持久化与采集代际热切换，健康快照更新 `appliedConfigVersion=5`；迟到的版本 `4` 被拒绝且不改变当前版本 `5` 的运行配置

### Requirement: 已签名内核策略在线热下发、单调防回滚与开机零窗口自恢复（`APPLY_POLICY`）

系统 SHALL 支持通过经 DSSE Ed25519 签名认证的 `APPLY_POLICY`（`OpenC2 update/xdr_policy`、`set/xdr_policy` 或 `policy-bundle` 信封）在线下发声明式内核安全策略。Agent MUST 严格校验 `policy_version` 单调不小于本地已生效策略版本（拒绝旧版本策略回滚覆盖，内联下发时要求 `policy_version > 0`；当本机已独立委派 `policy_signer` 时 MUST 拒绝缺少 `bundle_dsse` 的内联策略指令）并通过防自锁策略编译器校验；校验通过后 MUST 将原始 DSSE 信封以 `0600` 权限原子持久化到本地状态目录（`lsm-policy.dsse.json`）、执行内核双槽零空窗切换，并在 `CommandResult` 与周期性 `Health` 快照中准确上报 `appliedPolicyVersion`、`protectionMode`、`activeLsmRules` 与 `lsmKernelAttached`。Agent 进程启动时 MUST 在建立网络连接之前先行加载并复验激活本地持久化的已签名策略，确保开机与离线期间不存在策略防护空窗。

#### Scenario: 在线推送高版本 LSM 策略立即热生效并拒绝旧版本回滚

- **WHEN** 控制面下发合法签名的 `policy_version=10` `APPLY_POLICY` 指令，随后网络重传或攻击者重放一条 `policy_version=9` 的旧策略指令
- **THEN** 版本 `10` 校验通过后完成原子持久化与无断流热激活，回执与健康快照报告 `appliedPolicyVersion=10`；旧版本 `9` 被立即拒绝且不影响版本 `10` 的运行态

### Requirement: 标准 OTLP/OCSF 数据面导出与精确销账门控

系统的数据面导出器 SHALL 支持标准 CNCF OTLP/gRPC（`opentelemetry.proto.collector.logs.v1.LogsService/Export`）、OTLP/HTTP（`POST /v1/logs`，`application/x-protobuf`）与本地 OCSF JSONL 三种标准出口，将本地 `Spool` 批次映射为带统一 `Resource` 属性、`trace_id`/`span_id`、OCSF 分类属性与跨主机因果坐标（`xdr.process_guid`、`xdr.conn_tuple`、`xdr.nat_conn_tuple`、`xdr.session_uid`、`xdr.cgroup_id`）的标准记录。对于 OTLP 出口，系统 MUST 仅在收到成功响应且 `partial_success.rejected_log_records == 0` 时从本地 `Spool` 销账删除对应批次；对于 `jsonl` 出口，系统 MUST 在写入刷新落盘后再销账。

#### Scenario: OTLP 接收端报告部分记录被拒收时保留本地 Spool 批次不静默丢弃

- **WHEN** 探针经 OTLP/gRPC 或 OTLP/HTTP 推送一个事件批次，接收端返回 `ExportLogsServiceResponse` 且 `partial_success.rejected_log_records > 0`
- **THEN** 导出器返回错误并保留本地 `Spool` 批次等待后续重试，绝不将该批次静默确认删除

### Requirement: 三级事件优先级反压与磁盘 `Spool` 高危预留保护

系统 SHALL 将所有端点事件划分为 `Critical`（高危核心证据：内核 `BPF-LSM` 阻断与审计事件、防篡改自保护告警、登录认证、反弹 Shell 套接字重定向、内核模块加载、平台指令进程与进程启动）、`Standard`（常规敏感文件/持久化变更、非平凡进程退出与资产软件盘点）和 `Low`（周期折叠汇总与采样网络/DNS 事件）三级优先级，实施内存与磁盘两级差异化反压：
1. 内存出口层 MUST 为 `Critical` 事件提供独立通道并优先排空；常规通道剩余容量低于 25% 水线时 MUST 先行丢弃 `Low` 级事件以保护 `Standard` 事件。
2. 本地磁盘缓存（`Spool`，采用 `XDRSPLV1` 魔数、明文 SHA-256 校验与有界 `gzip` 解压）MUST 预留总字节上限与总批次上限的 **15%** 作为 `Critical` 专属应急区（85% 普通高水线）：当缓存占用达到或超过 85% 水线时，系统 MUST 拒绝落盘任何包含非 `Critical` 事件的批次（含 `Low`、`Standard` 及混合 `[Low/Standard, Critical]` 批次），仅允许纯 `Critical` 批次继续写入直至 100% 硬上限，且达到硬上限后 MUST 保留既有已落盘旧证据不被覆盖；损坏或不可识别的批次文件 MUST 自动移入 `0700` 非符号链接 `quarantine/` 隔离目录（带单调序号与留存上限）保留而不阻塞后续正常批次补传。

#### Scenario: 断网积压超过 85% 水线时自动丢弃低优噪声保全高危证据

- **WHEN** 主机断网导致本地磁盘 `Spool` 占用越过 85% 普通高水线（尚未达 100% 硬上限），此时同时涌入高频采样网络流（`Low`）与内核 `BPF-LSM` 实时阻断/异常 SSH 登录事件（`Critical`）
- **THEN** `Low`、`Standard` 及混合 `[Low, Critical]` 批次均被拒绝落盘，剥离后的纯 `Critical` 批次成功写入 15% 预留空间并在网络恢复后完整补传，且最早落盘的初始入侵批次完整保留

### Requirement: 离线双签验证与自检原子升级

自动升级流程 MUST 实行严格 fail-closed 发布验签门控：本机 MUST 存在有效的发布签名公钥（经 `TrustState` 委派的 `release_signer` 或编译期嵌入的 `XDR_RELEASE_PUBKEY`），并在下载安装包前强制校验 `application/vnd.xdr.release-manifest.v1+json` DSSE 信封签名（验证平台名、版本号与 64 位小写十六进制 SHA-256 摘要，未配置发布公钥、未签名、跨平台混用或哈希篡改一律 fail-closed 拒绝下载，SHALL NOT 跳过验签）；当本机固定了动态 `release_signer` 时，发布清单 MUST 携带 `key_epoch` 且满足 `min_valid_key_epoch <= key_epoch <= release_signer.key_epoch`。新二进制落盘为 `.new` 后 MUST 先在 10 秒限时内通过 `version` 子命令可执行自检，自检通过后才将旧版保留为 `.prev` 并原子替换主程序、排空内存事件落盘后以退出码 `75` 退出交由服务管理器拉起；任一步骤失败 MUST 清理 `.new` 并保持旧版继续运行。

#### Scenario: 新版本二进制架构不兼容或挂死时自检拦截回退

- **WHEN** 下载的新版二进制校验哈希匹配但执行 `version` 自检返回非零退出码或超过 10 秒未响应
- **THEN** Agent 终止自检子进程、删除 `.new` 临时文件并保持当前旧版本进程不中断继续运行

#### Scenario: 发布清单 DSSE 签名无效或未配置发布公钥时拒绝下载

- **WHEN** 服务端下发的升级清单 `release-manifest` DSSE 签名与本机配置的发布公钥不匹配、平台名被篡改、动态 `release_signer` 下缺少或越界 `key_epoch`，或本机未配置任何 `release_signer` / `XDR_RELEASE_PUBKEY`
- **THEN** Agent 在下载前直接 fail-closed 拒绝升级并保持当前旧版本继续运行

### Requirement: 探针直连与经 Master 节点管控汇聚的双上行连接模式（`XDR_UPSTREAM_MODE`）

系统 SHALL 将数据面出口与控制面入口解耦配置，允许探针独立选择上行拓扑（`XDR_UPSTREAM_MODE = direct | master`，默认 `direct`）、标准数据面出口（`XDR_DATA_SINK = otlp-grpc | otlp-http | jsonl`）与开放控制面模式（`XDR_CONTROL_MODE = grpc | https-json | static`），并支持分别指定 `XDR_OTLP_ENDPOINT` 与 `XDR_CONTROL_ENDPOINT`（未指定时回退 `XDR_SERVER`）。非法模式配置 MUST 在启动阶段立即报错拒绝运行，SHALL NOT 静默回退。无论运行于 `direct` 还是 `master` 拓扑、亦或采用 `grpc` 还是 `https-json` 控制通道，探针 MUST 始终维持相同的 mTLS 三件套门控与本机固定的 DSSE Ed25519 端到端验签约束；周期性健康快照 MUST 准确上报 `upstreamMode`、`controlMode`、`dataSink`、`signerKeyEpoch` 与 `rootTrustVersion`。

#### Scenario: 准入应答指定 `master` 模式并拒绝非法模式覆盖既有配置

- **WHEN** 调用 `enroll-apply` 传入包含 `"upstream_mode": "master"` 的合法应答，随后再次传入包含 `"upstream_mode": "invalid"` 的应答
- **THEN** 首次调用在 `agent.env` 中原子写入 `XDR_UPSTREAM_MODE=master`，且运行期健康快照上报 `upstreamMode = "master"`
- **AND** 第二次非法模式调用返回明确错误并保持原有 `agent.env` 与身份凭据原封不动

#### Scenario: 未配置 `XDR_UPSTREAM_MODE` 时默认直连且双模式维持端到端签名验签

- **WHEN** 探针在未设置 `XDR_UPSTREAM_MODE` 的环境下启动，或以 `XDR_UPSTREAM_MODE=master` 接入 Master 节点但收到未经本机固定公钥签名的下行 DSSE 指令
- **THEN** 未设置时默认以 `direct` 模式运行并在健康快照上报 `upstreamMode = "direct"`
- **AND** `master` 模式下未经合法 DSSE Ed25519 签名的指令同样被严格拒绝执行且不回传未认证状态回执

#### Scenario: 数据面经标准 OTLP 直连外部接收端且控制面运行于静态或自建 HTTPS JSON 模式

- **WHEN** 探针配置 `XDR_DATA_SINK=otlp-http`（或 `jsonl`）与 `XDR_CONTROL_MODE=static`（或 `https-json`），不连接任何专用 Master 服务
- **THEN** 探针正常加载本地静态配置或向标准 `/v1/xdr/{poll,receipts}` 接口交互，并将全部 OCSF 遥测与快照事件经标准 OTLP `/v1/logs` 或本地 JSONL 稳定输出；非法 `XDR_DATA_SINK` 或 `XDR_CONTROL_MODE` 值导致启动立即失败

### Requirement: 分层探针身份注册（`ProbeLayer`）与运行时标签上报

系统 SHALL 在注册请求与 HTTP 注册 DTO 中支持携带部署层级（`HOST`、`APPLICATION`、`NETWORK`、`CLOUD`）、运行时类别（如 `python`、`golang`、`jvm`、`nodejs`、`gateway-http`、`gateway-fastcgi`、`gateway-mysql`）、运行时版本、应用服务名称及环境键值标签，使开放控制面能够按防护面与语言运行时精确编排策略，同时对未填写上述可选字段的存量主机探针保持 100% 向后兼容。其中：
1. `POLICY_KIND_AGENT_CONFIG` 灰度发布与策略下发目标 MUST 仅匹配主机/云原生宿主层级（`HOST`、`CLOUD` 或存量 `UNSPECIFIED`），SHALL NOT 将 `APPLICATION`、`NETWORK` 或 `MASTER` 探针计入主机配置灰度分母；
2. 全仓共享主机名环境变量 `XDR_HOSTNAME` MUST 在 Tier 1 `crates/xdr-proto` 提供唯一带 ASCII 控制字符清洗与 `<= 253` 字节有界截断的解析函数（`resolve_effective_hostname`），由主机、网络、应用/网关与 Master 节点在控制面注册与数据面 OTLP `Resource.attributes["host.name"]` 中统一调用，确保同一探针在控制面与数据面绝不发生主机名身份分裂；
3. 共享反代信任链环境变量 `XDR_TRUSTED_PROXIES` MUST 在 Tier 1 `crates/xdr-proto` 提供唯一纯 Rust 从右向左 CIDR 剥离提取器（`TrustedProxyExtractor`，遵循 RFC 9110 §5.3 跨多条 `X-Forwarded-For` 头处理，支持 `ipv4:port`/`[ipv6]:port` 与 `::ffff:` 归一化，对 `%zone`/空片段/畸形跳 fail-closed，最多扫描 `64` 跳），输出规范化 `IpTrust`（`direct_socket` / `trusted_proxy` / `untrusted_claim` 及 `<= 256`B 清洗后的 `untrusted_xff_claim`）供应用与网关面复用；
4. `ResourceMeta` MUST 支持附加经过保留键保护与体积限额（最多 `64` 项、键 `<= 128`B、值 `<= 512`B）的非核心资源属性（如 `k8s.namespace.name`、`k8s.pod.name`、`k8s.pod.uid`、`workload_name`），确保应用与网关探针的 K8s 工作负载归因标签在 OTLP 导出中完整保留且绝不覆盖核心 `xdr.agent.id`/`xdr.agent_id`/`host.id` 身份键。

#### Scenario: 多语言应用探针携带层级与运行时身份完成注册

- **WHEN** Python 与 Java RASP 探针分别携带 `probe_layer=APPLICATION`、`runtime_kind="python"|"jvm"`、`app_name` 与服务标签发起注册
- **THEN** 线协议与 HTTP/gRPC 注册 DTO 完整保留上述身份元数据，存量未设置该字段的主机探针注册行为不受任何影响

#### Scenario: 多语言应用与网关探针携带统一主机名与 K8s 标签完成注册且不污染主机配置灰度

- **WHEN** `XDR_HOSTNAME="node-zone-a\n"` 配置在主机、NDR、应用/网关与 Master 节点上，应用与网关探针同时携带 `probe_layer=APPLICATION` 与 `k8s.namespace.name`/`k8s.pod.name` 标签注册，且 Master 创建针对 `POLICY_KIND_AGENT_CONFIG` 的分环灰度发布
- **THEN** 全部组件的控制面注册与 OTLP `Resource.attributes["host.name"]` 一致输出清洗后的 `"node-zone-a"`；应用与网关探针的 K8s 标签透传至注册与 OTLP 资源属性（且不覆盖 `xdr.agent.id`）；`POLICY_KIND_AGENT_CONFIG` 仅匹配 `HOST`/`CLOUD` 探针而排除 `APPLICATION`/`NETWORK`/`MASTER`

### Requirement: 经 CNCF DSSE v1 签名的应用策略独立版本轴热收敛与工作负载熔断（`APPLY_APP_POLICY` / `SET_WORKLOAD_ISOLATION`）

系统 SHALL 支持通过封装在 CNCF DSSE v1 信封（`application/vnd.xdr.policy-bundle.v1+json` 且 `policy_kind="app_policy"`，或 `application/vnd.xdr.openc2-command.v1+json` 承载的 `update/xdr_app_policy`）中的 `CommandKind::APPLY_APP_POLICY` 独立在线下发应用层安全策略：其单调版本号（`app_policy_version`）MUST 与主机配置版本（`config_version`）及主机内核 LSM 策略版本（`policy_version`）完全正交独立且严格防回滚；原生动态库与 `wasm32` 产物 MUST 均经本机信任根完成 Ed25519 验签后方可无锁原子生效，并拒绝任何未签名、签名无效或版本号不大于当前版本的载荷。系统同时 SHALL 支持经 DSSE 签名的 `CommandKind::SET_WORKLOAD_ISOLATION`（OpenC2 `contain/xdr_workload` 与 `allow/xdr_workload`）开启或解除应用入口流量熔断；主机守护进程收到应用专属指令时 MUST 返回明确 `Unsupported`。

#### Scenario: 应用策略经 DSSE 验签热更新并拒绝旧版回滚与未签名载荷

- **WHEN** 应用层运行时先后收到合法签名的 `app_policy_version=5` DSSE 策略包、篡改载荷字节的伪造策略包以及重放的 `app_policy_version=4` 旧版策略包
- **THEN** 版本 `5` 原子热切换生效并记录已应用版本；伪造与旧版回滚载荷均被验签/单调门禁拒绝，既有生效策略不受扰动

### Requirement: 经 CNCF DSSE v1 签名的网络检测策略单调热收敛与冷启动复验（`APPLY_NETWORK_POLICY`）

系统 SHALL 支持通过封装于 CNCF DSSE v1 信封（`application/vnd.xdr.policy-bundle.v1+json` 且 `policy_kind="network_policy"`，或 `application/vnd.xdr.openc2-command.v1+json` 承载的 `update/xdr_network_policy` / `set/xdr_network_policy`）的 `CommandKind::APPLY_NETWORK_POLICY`（兼容 `grpc` 与 `https-json` `HttpPollResponse.network_policy_bundle_dsse`）在线向 `planes/network/ndr-sensor` 下发网络检测规则与威胁情报策略包：
1. 传感器 MUST 校验 DSSE Ed25519 签名、`min_valid_key_epoch <= key_epoch <= signer.key_epoch` 与单调递增的策略版本（要求 `bundle.policy_version == netsec_policy.policy_version > applied_version`，拒绝未签名、篡改或回滚旧版本；当已委派独立 `policy_signer` 或已配置 `root` 信任锚时强制要求 `bundle_dsse`）；
2. 校验通过后 MUST 经 `ArcSwap` 无锁热切换生效，并将原始 `policy-bundle` DSSE 信封以 `0600` 权限原子持久化为 `network-policy.dsse.json`，在冷启动外连前强制复验该文件（遭离线篡改或缺乏可信签名者时保留原文件供取证、拒绝加载被篡改策略、在 `Health` 中上报 `policyIntegrityTampered=true` 与 `Critical` `5020` 告警并回退内置默认检测规则避免失明）；
3. 主机守护进程收到 `APPLY_NETWORK_POLICY` 时 MUST 明确返回 `Unsupported`。

#### Scenario: 网络策略经 DSSE 验签热更新、拒绝回滚并在磁盘篡改时冷启动告警并保持基线检测

- **WHEN** `ndr-sensor` 收到合法签名的 `network_policy_version=3` DSSE 策略包后又收到重放的 `version=2` 策略包；随后停机篡改本地 `network-policy.dsse.json` 并重启
- **THEN** 版本 `3` 无锁热生效，版本 `2` 被单调门禁拒绝；重启复验识别出文件篡改后保留篡改现场、拒绝加载被篡改策略、在 `Health` 快照上报 `policyIntegrityTampered=true` 并以内置默认规则继续监测

### Requirement: 经 Master 中继时的端到端 DSSE 零降级保真、mTLS 身份绑定与分离通道接入

当探针配置 `XDR_UPSTREAM_MODE=master` 并分别指向 `xdr-master` 的独立数据端点（`XDR_OTLP_ENDPOINT`）与控制端点（`XDR_CONTROL_ENDPOINT`）时：
1. `xdr-master` MUST 在启用 mTLS 时校验并持久化绑定客户端证书指纹与 `agent_id`，逐字节原样转发经完整加密预检的 CNCF DSSE v1 `DsseEnvelope` / `DsseDoc` 信封，SHALL NOT 剥离签名、降级验签或向探针注入未签名策略；
2. 应用层运行时（`xdr-appsec-ffi`）在控制通路接收集群作用域 `PAYLOAD_TYPE_POLICY_BUNDLE`（`policy_kind = "app_policy"`）信封时 MUST 与主机探针一致完成端到端验签并单调热切换，使零私钥 `xdr-master` 可跨全层级无私密热推策略；
3. 控制面终端执行结果 MUST 通过原子持久化二阶段回执对账（`ReportCommandResult` / `/v1/xdr/receipts`）明确确认销账。

#### Scenario: 零私钥 `xdr-master` 原样中继离线签名策略包至主机与 RASP 探针并完成二阶段回执对账

- **WHEN** 未加载私钥但载入公钥 `TrustState` 的 `xdr-master` 收到 `xdr-ctl` 离线签发的 `lsm_policy` / `app_policy` / `openc2-command` DSSE 信封并经控制通路派发给通过 mTLS 证书身份绑定的探针
- **THEN** 主机与 RASP 探针均使用本地固定公钥通过原始字节验签并生效，回传回执后 `xdr-master` 原子持久化并返回明确确认（`CommandResultAck` / `acked_command_ids`）

### Requirement: 级联 Master 注册层级（`PROBE_LAYER_MASTER`）与端侧可配置零事件保活周期（`XDR_KEEPALIVE_INTERVAL_SECS`）

系统 SHALL 在 `ProbeLayer` 中支持 `PROBE_LAYER_MASTER = 5` 以承载多级 Master 级联注册，并要求所有端侧探针与级联 Master 统一支持环境变量 `XDR_KEEPALIVE_INTERVAL_SECS`（默认 `1800` 秒 = 30 分钟，合法范围 `1..=86400`，显式配置 `0` 或非法值时启动 MUST fail-closed 报错拒绝）：当数据通路空闲时长达到配置周期（含 `±10%` 抖动）时，探针与中间 Master MUST 主动发送标记 `xdr.keepalive = "true"` 与 `xdr.event_kind = "keepalive"` 的轻量保活记录，确保零安全事件期间双通路看门狗活性持续可测。

#### Scenario: 非法 `XDR_KEEPALIVE_INTERVAL_SECS` 启动即拒绝且合法周期在零事件下定时发送数据保活

- **WHEN** 分别以 `XDR_KEEPALIVE_INTERVAL_SECS=0`（或非数字）以及 `XDR_KEEPALIVE_INTERVAL_SECS=2` 启动探针并在零业务事件期间观察出口
- **THEN** 非法或 `0` 配置在启动期立即 fail-closed 返回错误；合法周期在无业务事件时按周期发出带 `xdr.keepalive=true` 的标准保活记录

### Requirement: 端到端密码学策略作用域绑定（`PolicyBundlePayload.scope`）与统一探针分组标识（`XDR_GROUP`）

系统 SHALL 在 Tier 1 `crates/xdr-proto` 提供唯一权威的策略作用域解析与端到端验签原语（`parse_policy_scope`、`PolicyScope`、`PolicyScopeContext`、`TrustState::verify_policy_bundle_with_context`，兼容 `--no-default-features` 与 `wasm32-unknown-unknown`）以及全仓共享分组环境变量解析函数（`XDR_GROUP` / `GROUP_ENV` / `parse_group_name` / `group_from_env`，缺省为 `"default"`）：
1. **密码学策略作用域语法与 Fail-Closed 校验**：`PolicyBundlePayload.scope` MUST 严格匹配以下四种形态之一，并在 Ed25519 签名与 `key_epoch` 校验通过后由目标探针按本地认证上下文 `PolicyScopeContext { agent_id, service_name, group }` 完成端到端验证（未注册冷启动阶段 `agent_id` MUST 传入空串 `""` 而非 `"fleet"`；`TrustRotationPayload.scope` 严格维持仅接受 `"fleet"` 或精确 `agent_id`）：
   - `"fleet"`：集群全局基线策略，适用于对应 `policy_kind` 的全部探针；
   - `"<agent_id>"` 或 `"agent:<agent_id>"`：单探针精确覆写，仅当目标值与本机非空 `agent_id` 精确一致时通过；
   - `"service:<service_name>"`：应用/协议网关服务级策略，MUST 仅允许 `policy_kind == "app_policy"`（主机 `lsm_policy`/`agent_config` 与网络 `network_policy` 探针 MUST fail-closed 拒绝），仅当本机应用/网关服务名与 `<service_name>` 精确一致时通过，天然兼容容器重建更换 `agent_id` 并防止失陷中间节点跨服务重放降级策略；
   - `"group:<group_name>"`：分组级策略，仅当本机有效分组与 `<group_name>` 精确一致时通过；
   任何空串、含首尾空白、长度超过 `128` 字节、目标值为保留字 `"fleet"`、包含通配符 `*`、ASCII/Unicode 空白或控制/零宽/BiDi 字符、目标段内含额外 `:` 或未识别 `<prefix>:` 的作用域字符串 MUST 一律 fail-closed 拒绝，SHALL NOT 静默降级为裸 `agent_id`；
2. **跨探针统一 `XDR_GROUP` 解析与 OTLP 运营键隔离**：主机探针（`xdr-agent`，含 `session_changed()` 重连对账）、网络传感器（`xdr-ndr-sensor`，含 `https-json` 重启重注同步）、应用运行时（`xdr-appsec-ffi`）与协议网关（`xdr-gateway-guard`）MUST 统一通过 `crates/xdr-proto` 校验 `XDR_GROUP`（及 `RaspConfig.labels` 中大小写不敏感的 `"group"` 键，须在一般清洗与 64 标签截断之前完成原始值校验并拒绝大小写冲突、预留 64 标签配额中的 1 槽），非法配置启动即 fail-closed 报错；显式配置的分组 MUST 经控制面注册 `labels["group"]` 上报至 `xdr-master`，同时 MUST 大小写不敏感地排除出数据面 OTLP `Resource.attributes` 工作负载提升集合，避免控制面运营分组键污染北向工作负载归因属性。

#### Scenario: `service:<name>` 与 `group:<name>` 策略包经端侧验签精准匹配并拒绝跨服务/未知前缀重放

- **WHEN** `policy_signer` 分别签发 `scope="service:crm/espocrm"`（`app_policy`）、`scope="group:dmz-web"`（`lsm_policy`）以及非法 `scope="servce:crm/espocrm"`、`scope="agent:fleet"`、`scope="group:*"` 与 `policy_kind="lsm_policy"` 下带 `scope="service:crm/espocrm"` 的 DSSE 策略包，交由本机上下文为 `service_name="crm/espocrm"`、`service_name="payments-api"` 与 `group="dmz-web"` 的探针校验
- **THEN** `crm/espocrm`（即便 Pod 重建更换了新 `agent_id`）通过 `service:crm/espocrm` 验签而 `payments-api` 拒绝之；`group="dmz-web"` 主机探针通过 `group:dmz-web` 验签而 `"default"` 组主机拒绝之；所有未知前缀、保留字 `agent:fleet`、通配符或非 `app_policy` 的 `service:*` 载荷均在解析阶段 fail-closed 拒绝

#### Scenario: 非法 `XDR_GROUP` 或 `labels["GROUP"]` 启动即拒收且合法分组不泄露至 OTLP 工作负载属性

- **WHEN** 分别配置 `XDR_GROUP="prod*\n"`、`RaspConfig.labels` 同时含 `"group"` 与 `"GROUP"` 冲突键、以及合法 `XDR_GROUP="dmz-web"`（含 64 个其他标签场景）启动应用/网关/主机/网络探针
- **THEN** 非法或冲突分组在启动阶段立即 fail-closed 返回错误；合法 `XDR_GROUP="dmz-web"` 同步写入控制面注册 `labels["group"]`（总标签数不超过 `64`）与本机 `PolicyScopeContext.group`，且不出现在 `RaspRuntime::resource_meta().extra_attributes` 中
