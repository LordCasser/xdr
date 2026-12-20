## REMOVED Requirements

### Requirement: 探针直连与经 Master 节点管控汇聚的双上行连接模式（`SKYXDR_UPSTREAM_MODE`）
**Reason**: 临时代号 `SKYXDR` 从环境变量与规格契约中全面剥离，替换为中性命名 `XDR_UPSTREAM_MODE`。
**Migration**: 所有配置与准入应答统一迁移至 `XDR_SERVER` 与 `XDR_UPSTREAM_MODE`。

## ADDED Requirements

### Requirement: 探针直连与经 Master 节点管控汇聚的双上行连接模式（`XDR_UPSTREAM_MODE`）

系统 SHALL 支持探针以 `direct`（直连上游 XDR 平台，默认模式）或 `master`（接入 XDR 探针控制面 Master 节点进行汇聚与管控）两种上行拓扑模式工作，两种模式复用同一 `XDR_SERVER` 端点配置与 `xdr.agent.v1.AgentService` 线级协议。当环境变量 `XDR_UPSTREAM_MODE` 未设置或为空时，探针 MUST 默认进入 `direct` 模式；当其配置为非 `direct`/`master` 的非法值时，探针 MUST 在启动阶段立即报错拒绝运行，SHALL NOT 静默回退。当 `enroll-apply` 收到的准入应答包含 `upstream_mode` 字段时，系统 MUST 严格校验其合法性并在合法时将 `XDR_UPSTREAM_MODE` 原子写入 `agent.env`，非法值 MUST 报错且不覆盖既有身份配置。无论运行于 `direct` 还是 `master` 模式，探针 MUST 始终执行相同的 mTLS 严格三件套门控与本机 TOFU 钉扎的 Ed25519 `SignedCommand` 端到端验签，SHALL NOT 因接入 Master 节点而放宽对未签名或越权指令的拒绝约束。周期性 `Health` 快照 MUST 准确上报当前生效的 `upstreamMode`（`"direct"` 或 `"master"`）。

#### Scenario: 准入应答指定 `master` 模式并拒绝非法模式覆盖既有配置

- **WHEN** 调用 `enroll-apply` 传入包含 `"upstream_mode": "master"` 的合法应答，随后再次传入包含 `"upstream_mode": "invalid"` 的应答
- **THEN** 首次调用在 `agent.env` 中原子写入 `XDR_UPSTREAM_MODE=master`，且运行期健康快照上报 `upstreamMode = "master"`
- **AND** 第二次非法模式调用返回明确错误并保持原有 `agent.env` 与身份凭据原封不动

#### Scenario: 未配置 `XDR_UPSTREAM_MODE` 时默认直连且双模式维持端到端签名验签

- **WHEN** 探针在未设置 `XDR_UPSTREAM_MODE` 的环境下启动，或以 `XDR_UPSTREAM_MODE=master` 接入 Master 节点但收到未经本机 TOFU 钉扎公钥签名的下行指令
- **THEN** 未设置时默认以 `direct` 模式运行并在健康快照上报 `upstreamMode = "direct"`
- **AND** `master` 模式下未经合法 Ed25519 签名的指令同样被严格拒绝执行且不回传未认证状态回执

## MODIFIED Requirements

### Requirement: 私钥不出机的 CSR 准入与严格 mTLS 门控

系统 SHALL 在受管主机本地生成非对称密钥对并仅向外输出证书签名请求（CSR），私钥以 `0600` 权限落盘且永不离开主机；应用准入应答时系统 MUST 校验证书与本机待启用私钥加密匹配且 CA 证书非空后，才以独立身份目录原子切换环境配置（失败时完整保留旧身份）。当配置了任一 TLS 证书环境变量但三件套（`XDR_CA`、`XDR_CERT`、`XDR_KEY`）不齐全时，Agent MUST 直接报错拒绝启动，SHALL NOT 静默降级为明文连接。

#### Scenario: 准入应答证书与本机私钥不匹配时拒绝覆盖旧身份

- **WHEN** 调用 `enroll-apply` 传入与本机 `agent.key.pending` 不匹配的证书或损坏的 JSON/换行注入地址
- **THEN** 命令返回错误并保持原有的 `agent.env` 与既有身份证书原封不动

#### Scenario: mTLS 环境变量配置残缺时拒绝静默明文回退

- **WHEN** 仅设置了 `XDR_CA` 与 `XDR_CERT` 而遗漏 `XDR_KEY`
- **THEN** 连接初始化立即返回明确配置错误，不向服务端发起明文 HTTP/2 连接

### Requirement: TOFU 公钥钉扎与端到端 Ed25519 指令签名验签

系统 SHALL 在首次注册收到服务端 32 字节 Ed25519 指令签名公钥时将其原子固定（TOFU）在本地状态目录中，此后在任何重连或身份退役周期内 MUST 只信任该固定公钥（固定公钥文件损坏或缺失时拒绝执行一切响应指令）。所有下行控制指令 MUST 封装于带 `xdr-command-v1\0` 域前缀的 `SignedCommand` 签名信封内，Agent MUST 仅校验并执行信封内部经签名保护的指令载荷（完全忽略外层未签名明文字段），且 MUST 同时校验目标 `agent_id` 与本机一致、本机系统时钟大于 Unix 纪元、指令未过期且剩余有效期不超过 24 小时上限。对任何未通过验签的指令，Agent MUST 仅记录本机审计日志，SHALL NOT 向服务端回传失败回执。

#### Scenario: 外层明文字段被篡改或跨主机重放签名指令

- **WHEN** 中间人篡改外层明文 `Command` 字段、重放签发给其他 `agent_id` 的有效信封、投递已过期或 TTL 超过 24 小时的信封，或在本机时钟异常早于 Unix 纪元时投递指令
- **THEN** Agent 一律拒绝执行且不发送 `CommandResult` 回执；当信封验签合法而外层明文为恶意命令时，Agent 严格只执行已签名信封内部的真实指令

### Requirement: 三级事件优先级反压与磁盘 `Spool` 高危预留保护

系统 SHALL 将所有端点事件划分为 `Critical`（高危核心证据：内核 `BPF-LSM` 阻断与审计事件、防篡改自保护告警、登录认证、反弹 Shell 套接字重定向、内核模块加载、平台指令进程与进程启动）、`Standard`（常规敏感文件/持久化变更、非平凡进程退出与资产软件盘点）和 `Low`（周期折叠汇总与采样网络/DNS 事件）三级优先级，实施内存与磁盘两级差异化反压：
1. 内存出口层 MUST 为 `Critical` 事件提供独立通道并优先排空；常规通道剩余容量低于 25% 水线时 MUST 先行丢弃 `Low` 级事件以保护 `Standard` 事件。
2. 本地磁盘缓存（`Spool`，采用 `XDRSPLV1` 魔数、明文 SHA-256 校验与有界 `gzip` 解压）MUST 预留总字节上限与总批次上限的 **15%** 作为 `Critical` 专属应急区（85% 普通高水线）：当缓存占用达到或超过 85% 水线时，系统 MUST 拒绝落盘 `Low` 与 `Standard` 批次，仅允许 `Critical` 批次继续写入直至 100% 硬上限，且达到硬上限后 MUST 保留既有已落盘旧证据不被覆盖；损坏或不可识别的批次文件 MUST 自动移入 `quarantine/` 隔离目录保留而不阻塞后续正常批次补传。

#### Scenario: 断网积压超过 85% 水线时自动丢弃低优噪声保全高危证据

- **WHEN** 主机断网导致本地磁盘 `Spool` 占用越过 85% 普通高水线（尚未达 100% 硬上限），此时同时涌入高频采样网络流（`Low`）与内核 `BPF-LSM` 实时阻断/异常 SSH 登录事件（`Critical`）
- **THEN** `Low` 与 `Standard` 批次被拒绝落盘并累加对应优先级丢弃计数，而 `Critical` 批次成功写入 15% 预留空间并在网络恢复后完整补传，且最早落盘的初始入侵批次完整保留

### Requirement: 离线双签验证与自检原子升级

当编译期嵌入了离线发布公钥（`XDR_RELEASE_PUBKEY`）时，自动升级流程在下载前 MUST 使用 `xdr-agent-release-v1\0` 域前缀校验服务端下发的安装包发布签名（未签名、跨平台混用或哈希篡改一律拒绝下载）。新二进制落盘为 `.new` 后 MUST 先在 10 秒限时内通过 `version` 子命令可执行自检，自检通过后才将旧版保留为 `.prev` 并原子替换主程序、排空内存事件落盘后以退出码 `75` 退出交由服务管理器拉起；任一步骤失败 MUST 清理 `.new` 并保持旧版继续运行。

#### Scenario: 新版本二进制架构不兼容或挂死时自检拦截回退

- **WHEN** 下载的新版二进制校验哈希匹配但执行 `version` 自检返回非零退出码或超过 10 秒未响应
- **THEN** Agent 终止自检子进程、删除 `.new` 临时文件并保持当前旧版本进程不中断继续运行
