## MODIFIED Requirements

### Requirement: TOFU 公钥钉扎与端到端 Ed25519 指令签名验签

系统 SHALL 采用标准 CNCF DSSE v1（Pre-Authentication Encoding + Ed25519）作为全部控制指令、持久化策略包、发布升级清单与密钥轮换载荷的统一签名信封，并按 `payloadType` 实施严格密码学域隔离（`openc2-command`、`policy-bundle`、`release-manifest`、`trust-rotation`）。所有远程下行响应指令 MUST 封装于 `application/vnd.xdr.openc2-command.v1+json` DSSE 信封内并对齐 OASIS OpenC2 安全扩展模型；Agent MUST 仅校验并执行信封内部经签名保护的指令载荷（完全忽略外层未签名明文字段），且 MUST 同时校验目标 `agent_id` 与本机一致、本机系统时钟大于 Unix 纪元、指令未过期且剩余有效期不超过 24 小时上限，并对高危动作执行前置安全校验（`stop/process` 必带非空 `xdr_process_guid` 且 `pid > 0`；`contain/device` 必带非空 `xdr_allow_endpoints`）。对任何未通过验签的指令，Agent MUST 仅记录本机审计日志，SHALL NOT 向服务端回传失败回执。

#### Scenario: 外层明文字段被篡改或跨主机重放签名指令

- **WHEN** 中间人篡改外层明文字段、重放签发给其他 `agent_id` 的有效 DSSE 信封、投递已过期或 TTL 超过 24 小时的信封，或在本机时钟异常早于 Unix 纪元时投递指令
- **THEN** Agent 一律拒绝执行且不发送 `CommandResult` 回执；当信封验签合法时，Agent 严格只执行已签名 DSSE 载荷内部的真实 OpenC2 指令

#### Scenario: OpenC2 高危动作缺失防复用或防自锁参数时前置拦截

- **WHEN** 收到已验签的 `OpenC2` `stop/process` 但缺失 `xdr_process_guid`（或 `pid == 0`），或收到 `contain/device` 但缺失非空 `xdr_allow_endpoints`
- **THEN** Agent 在执行任何系统动作前直接返回失败回执，拒绝误杀进程或锁死主机控制信道

### Requirement: 离线双签验证与自检原子升级

当本机配置了离线发布公钥（编译期 `XDR_RELEASE_PUBKEY` 或经 `TrustState` 委派的 `release_signer`）时，自动升级流程在下载安装包前 MUST 校验 `application/vnd.xdr.release-manifest.v1+json` DSSE 信封签名（验证平台名、版本号与 64 位十六进制 SHA-256 摘要，未签名、跨平台混用或哈希篡改一律拒绝下载）。新二进制落盘为 `.new` 后 MUST 先在 10 秒限时内通过 `version` 子命令可执行自检，自检通过后才将旧版保留为 `.prev` 并原子替换主程序、排空内存事件落盘后以退出码 `75` 退出交由服务管理器拉起；任一步骤失败 MUST 清理 `.new` 并保持旧版继续运行。

#### Scenario: 新版本二进制架构不兼容或挂死时自检拦截回退

- **WHEN** 下载的新版二进制校验哈希匹配但执行 `version` 自检返回非零退出码或超过 10 秒未响应
- **THEN** Agent 终止自检子进程、删除 `.new` 临时文件并保持当前旧版本进程不中断继续运行

#### Scenario: 发布清单 DSSE 签名无效时拒绝下载

- **WHEN** 服务端下发的升级清单 `release-manifest` DSSE 签名与本机配置的发布公钥不匹配或平台名被篡改
- **THEN** Agent 在下载前直接拒绝升级并保持当前旧版本继续运行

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

## ADDED Requirements

### Requirement: 标准 OTLP/OCSF 数据面导出与精确销账门控

系统的数据面导出器 SHALL 支持标准 CNCF OTLP/gRPC（`opentelemetry.proto.collector.logs.v1.LogsService/Export`）、OTLP/HTTP（`POST /v1/logs`，`application/x-protobuf`）与本地 OCSF JSONL 三种标准出口，将本地 `Spool` 批次映射为带统一 `Resource` 属性、`trace_id`/`span_id`、OCSF 分类属性与跨主机因果坐标（`xdr.process_guid`、`xdr.conn_tuple`、`xdr.nat_conn_tuple`、`xdr.session_uid`、`xdr.cgroup_id`）的标准记录。对于 OTLP 出口，系统 MUST 仅在收到成功响应且 `partial_success.rejected_log_records == 0` 时从本地 `Spool` 销账删除对应批次；对于 `jsonl` 出口，系统 MUST 在写入刷新落盘后再销账。

#### Scenario: OTLP 接收端报告部分记录被拒收时保留本地 Spool 批次不静默丢弃

- **WHEN** 探针经 OTLP/gRPC 或 OTLP/HTTP 推送一个事件批次，接收端返回 `ExportLogsServiceResponse` 且 `partial_success.rejected_log_records > 0`
- **THEN** 导出器返回错误并保留本地 `Spool` 批次等待后续重试，绝不将该批次静默确认删除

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
