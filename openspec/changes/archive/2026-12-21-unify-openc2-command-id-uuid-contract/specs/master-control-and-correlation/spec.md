## MODIFIED Requirements

### Requirement: 零私钥完整加密预检、前向单调恢复包与基线差值健康自动熔断

`xdr-master` 与 `xdr-ctl` SHALL 直接复用 Tier 1 编译器（`xdr-lsm-policy` [同步校验标准 `xdr-agent` 路径]、`xdr-appsec-engine`、`xdr-netsec-engine`）及 Tier 1 唯一规范 UUID 校验原语，在签发与调度入队前执行防自锁、语法与指令标识预检（含内联 OpenC2 策略载荷）。零私钥模式下 `xdr-master` MUST 载入只含公钥的 `TrustState`（拒收任何含 `privkey_hex`/`secret_hex`/`seed_hex` 等私钥字段的配置），在入队与子 Master 中继前对每个提交的 `DsseDoc` 执行完整 `ed25519-dalek` `verify_strict`、纪元、作用域（集群灰度须为 `"fleet"`，单机仅匹配对应 `agent_id`）、内外层 `policy_version` 一致性、`OpenC2` 规范小写非零 UUID `command_id` 校验与 `validate_safety()` 校验并逐字节原样中继；对任何 `command_id` 不满足规范小写非零 UUID（如 `"cmd-<agent>-<nanos>"`、大写 UUID 或全零 UUID）的 OpenC2 指令，管理接口 `POST /v1/admin/commands` 与子 Master 中继入口（含转发落盘前纵深校验与拒收诊断日志）MUST 在写入 `rollouts.json` 或派发前直接拒收（管理接口返回 HTTP `400`）；对升级前历史 `rollouts.json` 中滞留的非规范 UUID 工作负载隔离指令，`xdr-master` 启动保持平滑兼容但 MUST 停止向重连探针重推该不可执行旧信封、输出明确运维告警并避免将其误报为有效 `workload_isolated = true`。分环灰度调度 MUST 满足：
1. 仅接受满足 `rollback_version > target_version` 的预签发前向单调恢复包（提交 `rollback_version <= target_version` 立即拒绝），且按 `policy_kind` 对应 `ProbeLayer` 筛选目标环成员；
2. 健康熔断按相对下发前基线**新增**降级/篡改/失联的本环已认证探针计数，同时满足 `degraded_count >= min_degraded_count`（`>= 1`）与 `degraded_ratio >= max_degraded_ratio`（`0 < ratio <= 1`）才触发 `Halted`；触发后 MUST 原子落盘 `Halted` 状态（重启绝不自动恢复向下一环扩散），并实时经 gRPC 长连接与轮询队列向受影响环推送前向高版本恢复包。

#### Scenario: 预检拒收自锁策略与旧版回滚包，金丝雀新增异常触发持久化熔断并实时下发前向恢复包

- **WHEN** 先提交自锁 LSM 策略与 `rollback_version=9 <= target_version=10` 灰度请求，再提交经 `xdr-ctl` 离线签名的合法 `v10` 目标包与 `v11` 安全恢复包进入 Ring 0，随后达到双门限的金丝雀探针新增降级并重启 `xdr-master`
- **THEN** 自锁策略与旧版回滚包在提交期直接被拒；金丝雀新增异常后调度器原子落盘 `Halted`（重启后仍保持 `Halted` 不向 Ring 1 扩散）并实时向在线 Ring 0 探针推送 `v11` 前向恢复包

#### Scenario: 预检在落盘前拒绝非规范 UUID `command_id` 的 OpenC2 指令

- **WHEN** 运维端向 `xdr-master` 的 `POST /v1/admin/commands` 提交已签名的 OpenC2 DSSE 指令，但其 `command_id` 为 `"cmd-agent-1700000000"`、大写 UUID 或全零 Nil UUID
- **THEN** `xdr-master` 在预检阶段直接返回 HTTP `400 Bad Request`，不将该指令写入 `rollouts.json`，亦不向目标探针或子 Master 派发

### Requirement: 离线零信任签名与原始字节联署工具（`xdr-ctl`）

`xdr-ctl` SHALL 提供离线 `keygen`（强制 `0600` 权限与 `create_new` 拒绝静默覆盖、防编译器消除的内存私钥清零）、`root-init`、`policy-verify`（覆盖 `lsm_policy` 含标准 `xdr-agent` 路径保护、`app_policy`、`network_policy`）、`policy-sign`（作用域仅允许 `"fleet"` 或 `--scope-agent <id>`，拒绝探针不支持的 `--scope-group`）、`command-sign`（当输入未显式指定 `command_id` 时 MUST 默认生成标准小写 UUID v4 而不得附加自定义前缀；当显式指定 `command_id` 时 MUST 经 Tier 1 校验拒绝一切非规范小写非零 UUID，并同步校验 `0 < ttl <= 24h`、非空 `target_agent_id` 与 `validate_safety()`）、`trust-rotate` 与多持有人分步原始字节联署 `root-recover --cosign`（向既有 `DsseDoc` 原样载荷追加签名，不重序列化 JSON 且拒绝重复签名人），所产信封 MUST 直接通过 `xdr_proto::TrustState` 验签与端侧持久化回执簿预留。

#### Scenario: 两名持有人分步离线 `xdr-ctl root-recover --cosign` 拯救被顶死至 `u64::MAX` 的信任状态

- **WHEN** 持有人 1 离线生成 `root_recover` DSSE 信封，持有人 2 通过 `--cosign` 在原样载荷字节上追加第 2 把不同离线根签名后交由处于 `key_epoch = u64::MAX` 的端侧 `TrustState` 验签
- **THEN** 原始字节零改动通过 2-of-3 门限验签，旧在线密钥被彻底吊销且 `key_epoch` 重置为 `1`

#### Scenario: `xdr-ctl command-sign` 缺省签发规范小写 UUID v4 并前置拒绝非 UUID `command_id`

- **WHEN** 调用 `xdr-ctl command-sign` 传入省略 `command_id` 的合法指令 JSON，再传入显式 `"command_id": "cmd-manual-1"` 或全零 UUID 的指令 JSON
- **THEN** 省略 `command_id` 时自动签发满足规范小写非零 UUID 的信封（可直接通过 `xdr-master` 预检与端侧 `Receipts::reserve`）；显式传入非法 `command_id` 时在签名前直接报错拒绝
