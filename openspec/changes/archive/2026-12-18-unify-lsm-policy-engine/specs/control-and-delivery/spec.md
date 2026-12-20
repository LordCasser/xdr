## ADDED Requirements

### Requirement: 已签名内核策略在线热下发、单调防回滚与开机零窗口自恢复（`APPLY_POLICY`）

系统 SHALL 支持通过经 TOFU Ed25519 公钥签名认证的 `CommandKind::APPLY_POLICY` 指令（以及注册响应中的初始策略字段）在线下发声明式内核安全策略。Agent MUST 严格校验 `policy_version` 单调不小于本地已生效策略版本（拒绝旧版本策略回滚覆盖）并通过防自锁策略编译器校验；校验通过后 MUST 以 `0600` 权限原子持久化到本地状态目录、执行内核双槽零空窗切换，并在 `CommandResult` 与周期性 `Health` 快照中准确上报 `appliedPolicyVersion`、`protectionMode` 与 `activeLsmRules`。Agent 进程启动时 MUST 在建立网络连接之前先行加载并激活本地持久化的已签名策略，确保开机与离线期间不存在策略防护空窗。

#### Scenario: 在线推送高版本 LSM 策略立即热生效并拒绝旧版本回滚

- **WHEN** 控制面下发合法签名的 `policy_version=10` `APPLY_POLICY` 指令，随后网络重传或攻击者重放一条 `policy_version=9` 的旧策略指令
- **THEN** 版本 `10` 校验通过后完成原子持久化与无断流热激活，回执与健康快照报告 `appliedPolicyVersion=10`；旧版本 `9` 被立即拒绝且不影响版本 `10` 的运行态
