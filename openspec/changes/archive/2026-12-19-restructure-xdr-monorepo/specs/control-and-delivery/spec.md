## ADDED Requirements

### Requirement: 探针直连与经 Master 节点管控汇聚的双上行连接模式（`SKYXDR_UPSTREAM_MODE`）

系统 SHALL 支持探针以 `direct`（直连上游 XDR 平台，默认模式）或 `master`（接入 SkyXDR 探针控制面 Master 节点进行汇聚与管控）两种上行拓扑模式工作，两种模式复用同一 `SKYXDR_SERVER` 端点配置与 `skyxdr.agent.v1.AgentService` 线级协议。当环境变量 `SKYXDR_UPSTREAM_MODE` 未设置或为空时，探针 MUST 默认进入 `direct` 模式；当其配置为非 `direct`/`master` 的非法值时，探针 MUST 在启动阶段立即报错拒绝运行，SHALL NOT 静默回退。当 `enroll-apply` 收到的准入应答包含 `upstream_mode` 字段时，系统 MUST 严格校验其合法性并在合法时将 `SKYXDR_UPSTREAM_MODE` 原子写入 `agent.env`，非法值 MUST 报错且不覆盖既有身份配置。无论运行于 `direct` 还是 `master` 模式，探针 MUST 始终执行相同的 mTLS 严格三件套门控与本机 TOFU 钉扎的 Ed25519 `SignedCommand` 端到端验签，SHALL NOT 因接入 Master 节点而放宽对未签名或越权指令的拒绝约束。周期性 `Health` 快照 MUST 准确上报当前生效的 `upstreamMode`（`"direct"` 或 `"master"`）。

#### Scenario: 准入应答指定 `master` 模式并拒绝非法模式覆盖既有配置

- **WHEN** 调用 `enroll-apply` 传入包含 `"upstream_mode": "master"` 的合法应答，随后再次传入包含 `"upstream_mode": "invalid"` 的应答
- **THEN** 首次调用在 `agent.env` 中原子写入 `SKYXDR_UPSTREAM_MODE=master`，且运行期健康快照上报 `upstreamMode = "master"`
- **AND** 第二次非法模式调用返回明确错误并保持原有 `agent.env` 与身份凭据原封不动

#### Scenario: 未配置 `SKYXDR_UPSTREAM_MODE` 时默认直连且双模式维持端到端签名验签

- **WHEN** 探针在未设置 `SKYXDR_UPSTREAM_MODE` 的环境下启动，或以 `SKYXDR_UPSTREAM_MODE=master` 接入 Master 节点但收到未经本机 TOFU 钉扎公钥签名的下行指令
- **THEN** 未设置时默认以 `direct` 模式运行并在健康快照上报 `upstreamMode = "direct"`
- **AND** `master` 模式下未经合法 Ed25519 签名的指令同样被严格拒绝执行且不回传未认证状态回执
