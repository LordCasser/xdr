## MODIFIED Requirements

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

### Requirement: 防时钟回拨的持久化幂等回执与中断不重跑保护

系统在执行任何已验签指令前 MUST 先在 `0700` 权限回执目录中原子持久化已见指令防重放表（`receipts/seen`，纳入内核 `PROTECTED_INODES` 自保护集合，容量上限 `4,096` 条，拒绝 `expires_unix <= 0`），再持久化执行占位；若同一 `command_id` 已在回执表或 `seen` 表中存在，系统 MUST 跳过重复执行。回执存储对 `command_id` 与持久化叶探针 `agent_id` 的合法性判定 MUST 复用 Tier 1 唯一权威的规范小写非零 UUID 校验函数：
1. 凡启用磁盘持久化回执存储的叶探针（主机、网络传感器及启用 `state_dir` 的应用/协议网关运行时），其本地会话持久化读写（`Spool::session`/`save_session` 及 `session.json`）、静态会话恢复与远程控制面 `Register`/`enroll`（含 `404`/`405` 缓存回退）准入阶段 MUST 在任何内存身份、信任锚或策略变更**之前**校验 `agent_id` 为非空规范小写非零 UUID，拒绝服务端返回的空串、非 UUID、大写 UUID 或全零 UUID 并记录诊断日志后保持重试（不覆盖既有合法会话，亦不永久退出控制循环）；磁盘上既有非规范 `session` 文件在启动读取时 MUST 被隔离并触发重新准入或生成规范 UUID；
2. 当回执预留（`reserve`）或安全门控失败回执终态落盘（`finish`）因 `StorageFull`、回执表满或底层 IO 错误返回错误时，所有探针 MUST 拒绝执行对应指令并输出包含 `command_id`、`agent_id` 与错误原因的明确本机诊断日志，SHALL NOT 将预留或落盘错误静默吞掉、SHALL NOT 将其误归类为幂等重复跳过，且安全门控拒绝路径在无法完成持久化预留或终态写盘时 SHALL NOT 向控制流发送未持久化回执。

即使回执已被服务端确认（ACK）并从磁盘删除，在信封有效期内重放同一 `command_id` 仍 MUST 被 `seen` 表拦截；`seen` 表 MUST 持久化单调不减的观测时间水位 `max_observed_unix`，表满时仅允许淘汰既不在活跃回执中且 `expires_unix < max_observed_unix` 已被证实过期的条目，若无过期条目可淘汰则 MUST 拒绝预留（`StorageFull`），SHALL NOT 淘汰尚未过期的活跃防重放记录或依据回拨后的本机墙钟清理。启动打开回执目录时若 `seen` 文件未通过 SHA-256 完整性校验，系统 MUST 将其隔离、在 `ReceiptHealth.seen_corrupted` 中上报完整性告警，并将磁盘上既有活跃回执补录进 `seen` 表。若执行期间 Agent 崩溃或被停止重启，重启后未完成占位的指令 MUST 标记为执行被打断且结果未知上报服务端，SHALL NOT 自动重新执行。

#### Scenario: 回执确认删除后发生本机时钟回拨与重放攻击

- **WHEN** 某条合法签名指令执行完毕、回执经服务端 ACK 删除后，本机系统时钟被人为拨前再回拨至有效期内，服务端或攻击者再次投递同一 `command_id` 信封
- **THEN** Agent 即使经过进程重启也能从持久化的 `seen` 表识别该 `command_id` 并拒绝二次执行

#### Scenario: 防重放表满载未过期指令或 `seen` 文件遭篡改时拒绝静默覆盖

- **WHEN** `seen` 表已存满 `4,096` 条尚未过期的活跃防重放记录时收到新指令，或 `receipts/seen` 磁盘文件遭篡改导致 SHA-256 校验失败后重启
- **THEN** 满载时新指令预留返回 `StorageFull`、探针明确记录诊断错误且绝不淘汰活跃未过期记录，亦不将该错误误归类为重复执行跳过；`seen` 文件损坏时隔离坏文件、在 `ReceiptHealth` 中置位 `seen_corrupted = true` 并将未确认回执补录回 `seen` 表

#### Scenario: 启用持久化回执的探针在准入阶段拒绝非规范 UUID `agent_id`

- **WHEN** 启用本地持久化回执目录的主机探针、NDR 传感器或应用/网关运行时在 `Register` 或 `/v1/xdr/enroll` 收到非 UUID（如 `"gw-01"`）、大写 UUID 或全零 UUID 作为 `agent_id`
- **THEN** 探针拒绝将该非法身份标记为已准入并记录诊断日志后重试，避免后续合法指令全部在 `Receipts::reserve` 失败
