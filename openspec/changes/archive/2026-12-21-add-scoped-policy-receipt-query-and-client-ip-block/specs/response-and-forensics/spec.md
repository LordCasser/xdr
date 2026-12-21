## MODIFIED Requirements

### Requirement: 按文件内容摘要执行阻断与统一 LSM 策略引擎协同

系统 SHALL 支持跨平台按可执行文件内容禁止执行（`BLOCK_EXECUTION` / `UNBLOCK_EXECUTION`，拦截同一内容的所有拷贝与重命名副本）：Linux 侧（生产推荐构建启用 `--features ebpf,lsm,execblock` 且保持 `arbitrary-exec` 关闭；内核具备 `BPF-LSM` 与活跃 `IMA` 时）MUST 与统一内核 `BPF-LSM` 策略引擎共享同一单实例常驻挂载句柄（`xdr_lsm.bpf.o`）与内核 IMA 内容摘要阻断表（`DENIED`），拒绝拦截系统关键目录以及 Agent 自身与核心系统二进制（如 `sh`、`bash`、`env`、`systemctl`）的同内容副本，在规则增删时对 `DENIED` 执行原地差量更新，且在应急规则清空时仅置 `ENABLED[0]=0` 而 SHALL NOT 卸载常态 `LsmPolicy` 钩子；当宿主机内核未激活 IMA 度量时，`BLOCK_EXECUTION` MUST 在修改 `ENABLED[0]` 前由只读 `bpf_ima_file_hash` 探测失败并安全返回 `Failed`（不锁死主机、不影响常规 `LsmPolicy`），同时主机 `Health` 快照 MUST 暴露只读布尔能力位 `imaExecBlockAvailable`（非 Linux 与未启用 `execblock` 构建固定为 `false`；启用 `execblock` 时须先执行 `/sys/kernel/security/lsm` 含 `bpf` 与 `/sys/kernel/security/ima` 存在性零副作用预检，若常驻 LSM 引擎未装载则仅临时挂载单探测程序 `probe_hash` 探测后立即卸载释放，绝不在 `ProtectionMode::Disabled` 宿主机常驻挂载 22 个内核钩子，亦绝不改写 `ENABLED[0]`），以便控制面事前感知并在非 IMA 宿主机上优雅回退至 `QuarantineFile` 或 `LsmPolicy` 路径阻断；未编入 `execblock` 特性时 MUST 返回 `Unsupported`。Windows 侧 MUST 通过免驱动 `WDAC` 代码完整性策略免重启刷新生效，拒绝拦截带有效 Authenticode 数字签名的系统或厂商程序，并对路径参数执行 Base64 编码还原以彻底杜绝 PowerShell Unicode 引号注入。

#### Scenario: 常态 LSM 策略与应急样本哈希封禁同时生效

- **WHEN** 节点已激活常态 `LsmPolicy` 限制容器敏感文件访问，同时控制面下发 `BLOCK_EXECUTION` 封禁某落地恶意二进制的内容哈希（随后又下发 `UNBLOCK_EXECUTION` 清空哈希表）
- **THEN** 恶意样本即便复制改名执行仍被内核按 IMA 内容哈希同步拦截，解除封禁后仅关闭 IMA 摘要表开关，常态 `LsmPolicy` 的所有进程、文件与网络规则全程无中断继续生效

#### Scenario: 健康快照如实上报 `imaExecBlockAvailable` 且不改写 `ENABLED[0]` 也不常驻额外内核钩子

- **WHEN** 对比检查开启 `--features ebpf,lsm,execblock` 的主机在支持 IMA 与未开启 IMA 内核（含 `ProtectionMode::Disabled` 模式）以及默认非 `execblock` 构建启动后的 `Health` 快照
- **THEN** `Health` 快照准确上报只读布尔字段 `imaExecBlockAvailable`（非 Linux/无 `execblock` 构建恒为 `false`），探测过程绝不修改内核 `ENABLED[0]` 拦截开关，且在未启用常态 LSM 时不遗留常驻内核挂点

#### Scenario: Windows WDAC 路径含特殊 Unicode 弯引号时免疫脚本注入

- **WHEN** Windows `BLOCK_EXECUTION` 收到包含 Unicode 弯引号（`\u{2019}`）与分号拼接命令字符串的绝对路径
- **THEN** 生成的策略更新脚本全程以纯 Base64 字面量传递并还原路径，绝不将原始引号或拼接内容暴露给 PowerShell 词法解析器
