## MODIFIED Requirements

### Requirement: 按文件内容摘要执行阻断与统一 LSM 策略引擎协同

系统的 `BLOCK_EXECUTION` / `UNBLOCK_EXECUTION` 应急响应指令 SHALL 与统一内核 `BPF-LSM` 策略引擎共享同一内核 IMA 内容摘要阻断表（`DENIED`）与单实例常驻挂载句柄：应急封禁特定恶意样本内容摘要与常态声明式 `LsmPolicy` 规则在同一 `bprm_check_security` 钩子内协同生效（任一命中即阻断），互不覆盖、无需重复挂载两套 LSM 程序。

#### Scenario: 常态 LSM 策略与应急样本哈希封禁同时生效

- **WHEN** 节点已激活常态 `LsmPolicy` 限制容器敏感文件访问，同时控制面下发 `BLOCK_EXECUTION` 封禁某落地恶意二进制的内容哈希
- **THEN** 恶意样本即便复制改名执行仍被内核按 IMA 内容哈希同步拦截，且常态 `LsmPolicy` 的所有进程、文件与网络规则继续无中断生效
