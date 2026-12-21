## ADDED Requirements

### Requirement: 管理通路 OpenC2 命令回执只读查询接口（单条与有界批量）

`xdr-master` 管理 API（`admin_http`）SHALL 在既有 Admin 鉴权保护下暴露两个只读 OpenC2 命令回执查询端点，直接读取持久化 `PersistedRolloutStore.dispatched_commands`（含终态 `terminal_receipt` 及 `FETCH_ARTIFACT` 的 `sha256`、`raw_bytes`、`uploaded_bytes`、`deduplicated`），输出与 `POST /v1/admin/commands` 100% 同构的 `DispatchedCommand` JSON：
1. **`GET /v1/admin/commands/{command_id}`**：严格匹配单段非空路径（`/v1/admin/commands/` 或含多余 `/` 返回 `404 Not Found`；`GET /v1/admin/commands/query` 返回 `405 Method Not Allowed` 且携带 `Allow: POST`），MUST 先通过 Tier 1 `xdr_proto::validate_command_id` 校验路径参数为规范小写非零 UUID（非法返回 `400 Bad Request`），未找到或已超出留存上限被淘汰返回 `404 Not Found`，克隆前保守下界检查及释锁后 `16 MiB` 有界流式序列化超限返回 `413 Payload Too Large`，命中返回 `200 OK` 及完整 `DispatchedCommand` JSON；
2. **`POST /v1/admin/commands/query`**：请求体硬上限 `64 KiB`（超限返回 `413 Payload Too Large`），接受 `{ "command_ids": [...] }`，要求数组非空且长度 `<= 256` 且每个元素均为规范小写非零 UUID（违反任一项返回 `400 Bad Request`）；查询前去重，持 `rollout` 锁克隆前按保守字节下界早停并**在释放 `rollout` 锁后经 `16 MiB` 有界写入器序列化响应体**（超限立即返回 `413 Payload Too Large`），成功返回 `200 OK` 与确定性有序对象 `{ "commands": { "<uuid>": <DispatchedCommand>, ... }, "missing_command_ids": ["<uuid>", ...] }`（缺失列表去重有序）。

#### Scenario: 按单条与批量接口查询在途、终态取证与缺失指令并拦截非法请求与路径边界

- **WHEN** 管理端依次提交合法 OpenC2 指令并完成其中一条的 `FETCH_ARTIFACT` 终态回执回报后，分别调用（a）`GET /v1/admin/commands/{completed_id}`、（b）`GET /v1/admin/commands/not-a-uuid`、`GET /v1/admin/commands/{unknown_uuid}`、`GET /v1/admin/commands/query` 与 `GET /v1/admin/commands/{completed_id}/extra`、（c）`POST /v1/admin/commands/query` 批量查询 `[completed_id, completed_id, pending_id, unknown_uuid]`，以及（d）空列表、超 `256` 项或含非法 UUID 的批量查询
- **THEN** 单条查询命中终态指令返回 `200` 及完整 `terminal_receipt.artifact`（`sha256`/`raw_bytes`/`uploaded_bytes`/`deduplicated`），非法 UUID 返回 `400`，未知 UUID 或多余路径段返回 `404`，`GET /v1/admin/commands/query` 返回 `405`；合法批量查询去重返回 `commands`（含在途 `terminal_receipt: null` 与终态条目）及 `missing_command_ids: [unknown_uuid]`；非法批量请求均返回 `400`（超 `64 KiB` 返回 `413`）

### Requirement: 分服务、分组与单探针策略作用域隔离持久化和多级级联选环

`xdr-master` SHALL 对齐 Tier 1 `PolicyScope` 维护有界隔离的持久化策略槽位（`latest_bundles`、`group_bundles` [上限 `1,024`]、`service_bundles` [上限 `1,024`]、`agent_bundles` [上限 `4,096`，统一以规范裸 `agent_id` 为键] 及单调作用域清理墓碑 `cleared_scopes` [上限 `4,096`]，持久化均采用 `#[serde(default)]` 嵌套字符串键映射并兼容 `v0.1.2` `rollouts.json`），同时在 `FleetRegistry` 注册入口校验 `labels["group"]` 与拒绝 `"fleet"`/`:`/`*` 作为 `requested_agent_id`，确保局部策略下发与单探针灰度绝不污染全局默认策略，并在探针重连、容器重建更换 `agent_id` 与多级 Master 级联场景下保持确定性收敛：
1. **严格提交与完成落盘矩阵及单调保护**：提交阶段 MUST 通过 `xdr_proto::parse_scope_target_name` 校验全部显式 `ring_targets` 成员，拒绝无 `ring_targets` 时的 `PolicyScope::Fleet` 搭配 `target_group != "*"`（要求按 `scope = "group:<target_group>"` 端到端加密签名）、拒绝 `Service(svc)` 搭配 `target_group != "*"`、`Group(g)` 搭配冲突 `target_group` 及显式 `ring_targets` 与 `(layer, scope, target_group)` 冲突的组合；`RolloutState::Completed` 时 MUST 按如下矩阵仅在 `new_version >= existing_version` 时写入对应槽位（并在 `new_version > cleared_max_version` 时移除对应 `cleared_scopes` 墓碑）：
   - `latest_bundles[kind]`：**仅当** `scope == "fleet"` 且 `target_group == "*"` 且 `ring_targets.is_empty()`；
   - `service_bundles[svc][kind]`：**仅当** `scope == Service(svc)` 且 `ring_targets.is_empty()`；
   - `group_bundles[g][kind]`：**仅当** `scope == Group(g)` 且 `ring_targets.is_empty()`；
   - `agent_bundles[canonical_id][kind]`：`scope == Agent(id)` 或任意显式 `ring_targets` 子集完成；
   并仅清理内存 `agent_policy_overrides` 中匹配该完成灰度 `(policy_kind, target_bundle)` 且无其他活跃、暂停或未取代熔断回滚灰度占用的条目；重启恢复 `rollouts.json` 时 MUST 仅对未被更高版本持久化策略包或更新 `InProgress`/`PausedAwaitingQuorum`/`Completed` 灰度取代的 `Halted` 回滚记录恢复回滚内存覆写，严禁回退更新版本的在途或已完成策略；
2. **版本单调优先期望策略解析与级联清理接口**：`Register`/`enroll`/`poll` 构造期望策略时 MUST 先读 `fleet` 释放锁再锁 `rollout`（缺失注册记录 fail-closed 返回空），先核验 `layer_matches_policy_kind`，在活跃/未取代熔断回滚 `agent_policy_overrides` 之后，对命中的持久化槽位（`agent_bundles`、`service_bundles`、`group_bundles`、`latest_bundles`）按**最高 `policy_version` 优先、同版本最窄作用域（`agent > service > group > fleet`）决胜**解析；管理 API MUST 提供 `POST /v1/admin/policy-scopes/clear`（体上限 `64 KiB`，禁止清除 `"fleet"` 返回 `400`，目标作用域存在 `InProgress`、`PausedAwaitingQuorum` 或未被更高版本取代的 `Halted` 回滚灰度——含自动分环涉及该单探针的灰度——时返回 `409 Conflict`，成功返回 `200 OK { "cleared", "scope", "removed_count", "cleared_version" }`，记录持久化单调墓碑 `cleared_scopes` 并经携带 `cleared_max_version` 的级联控制信封向直连子 Master 传播清理；已应用高版本策略的存量探针须由更高前向版本策略包接管）；
3. **多级级联 `app_name`/`group` 路由传播与子 Master 断线追平**：`SubtreeNodeSummary` 与 `SubtreeRouteEntry` MUST 增量携带经 fail-closed 校验（`<= 128`B；非法值直接退化为 `""` 或 `"default"`，绝不剥离非法字符拼出另一分组/服务名）的 `app_name` 与 `group`（历史空 `group` 缺省归为 `"default"`，且纳入变更检测）供上级 Master 按 `service:<name>` 与 `group:<name>` 跨级选环；中间子 Master 预检与转发 `MasterRingDispatchPayload` / `PAYLOAD_TYPE_POLICY_BUNDLE` MUST 按 `PolicyScope::{Fleet, Service, Group, Agent}` 在本地单调持久化、清理版本号低于新包的残留 `agent_policy_overrides`、拒绝 `MasterRingDispatchPayload` 将低版本策略写入高于其版本的既有期望策略之上，并仅向匹配叶探针与下级子 Master 转发；子 Master 重连注册时父 Master MUST **先重放持久化 `cleared_scopes` 清理墓碑、再补发当前未被更高持久化基线取代的活跃作用域策略包**，确保断线期间完成的作用域发布与清理均确定性收敛；
4. **Pull 模式威胁情报 Zero-Key 边界**：`xdr-master` SHALL NOT 内置任何外部威胁情报平台（TIP）拉取连接器、外部情报 API 凭据或独立未纳入四大域隔离的新 DSSE `ti-bundle` 类型；外部 TI 按需拉取与三平面策略编译（`NetSecPolicy.threat_intel` / `LsmPolicy.networkSets` / `AppSecPolicy.blocked_client_cidrs`）及 DSSE 签名 MUST 保持在第三层 SOC `Fleet` 或离线 `xdr-ctl` 中完成。

#### Scenario: 单服务与单探针策略发布完成不污染全局基线，容器重建续接策略且高版本紧急全局策略胜出旧版局部策略

- **WHEN** 集群先完成全局 `"fleet"` `app_policy` `v1` 发布，随后仅针对 `scope="service:crm/espocrm"` 完成 `v2` 发布并对单探针 `agent-a` 完成 `scope="agent-a"` `v3` 发布，重启 `xdr-master` 后接入 `crm/espocrm` 新 Pod（新 UUID `agent-crm-new`）与其他服务 `payments-api`；随后再完成紧急全局 `"fleet"` `v5` 发布并接入另一个新 Pod `agent-crm-v5`
- **THEN** 完成 `v2`/`v3` 后全局 `latest_bundles["app_policy"]` 仍为 `v1`，`agent-a` 获取 `v3`、`agent-crm-new` 自动获得持久化 `service_bundles["crm/espocrm"]`（`v2`）、`payments-api` 获得 `v1`；完成紧急全局 `v5` 后 `agent-crm-v5` 因最高版本号优先原则获得 `v5` 而非回退至旧 `v2`；调用 `POST /v1/admin/policy-scopes/clear` 拒绝清除 `"fleet"`（`400`），成功清理 `service:crm/espocrm` 并级联同步至直连子 Master

## MODIFIED Requirements

### Requirement: 零私钥完整加密预检、前向单调恢复包与基线差值健康自动熔断

`xdr-master` 与 `xdr-ctl` SHALL 直接复用 Tier 1 编译器（`xdr-lsm-policy` [同步校验标准 `xdr-agent` 路径]、`xdr-appsec-engine`、`xdr-netsec-engine`）及 Tier 1 唯一规范 UUID 与 `PolicyScope` 校验原语，在签发与调度入队前执行防自锁、语法、作用域与指令标识预检（含内联 OpenC2 策略载荷）。零私钥模式下 `xdr-master` MUST 载入只含公钥的 `TrustState`（拒收任何含 `privkey_hex`/`secret_hex`/`seed_hex` 等私钥字段的配置），在入队与子 Master 中继前对每个提交的 `DsseDoc` 执行完整 `ed25519-dalek` `verify_strict`、纪元、作用域（接受 `"fleet"`、`"service:<service_name>"` [`app_policy` 专用]、`"group:<group_name>"` 与单机 `"<agent_id>"` / `"agent:<agent_id>"`，拒绝作用域与 `policy_kind` 或显式 `ring_targets`/`target_group` 冲突的提交）、内外层 `policy_version` 一致性、`OpenC2` 规范小写非零 UUID `command_id` 校验与 `validate_safety()` 校验并逐字节原样中继；对任何 `command_id` 不满足规范小写非零 UUID（如 `"cmd-<agent>-<nanos>"`、大写 UUID 或全零 UUID）的 OpenC2 指令，管理接口 `POST /v1/admin/commands` 与子 Master 中继入口（含转发落盘前内外一致性纵深校验与拒收诊断日志）MUST 在写入 `rollouts.json` 或派发前直接拒收（管理接口返回 HTTP `400`）；对升级前历史 `rollouts.json` 中滞留的非规范 UUID 工作负载隔离指令，`xdr-master` 启动保持平滑兼容但 MUST 停止向重连探针重推该不可执行旧信封、输出明确运维告警并避免将其误报为有效 `workload_isolated = true`。分环灰度调度 MUST 满足：
1. 仅接受满足 `rollback_version > target_version` 且作用域与目标包一致或为 `"fleet"` 的预签发前向单调恢复包（提交 `rollback_version <= target_version` 或跨服务/跨组作用域冲突立即拒绝），且按 `policy_kind` 对应 `ProbeLayer` 及目标作用域筛选目标环成员；
2. 健康熔断按相对下发前基线**新增**降级/篡改/失联的本环已认证探针计数，同时满足 `degraded_count >= min_degraded_count`（`>= 1`）与 `degraded_ratio >= max_degraded_ratio`（`0 < ratio <= 1`）才触发 `Halted`；触发后 MUST 原子落盘 `Halted` 状态（重启绝不自动恢复向下一环扩散），并实时经 gRPC 长连接与轮询队列向受影响环推送前向高版本恢复包。

#### Scenario: 预检拒收自锁策略与旧版回滚包，金丝雀新增异常触发持久化熔断并实时下发前向恢复包

- **WHEN** 先提交自锁 LSM 策略与 `rollback_version=9 <= target_version=10` 灰度请求，再提交经 `xdr-ctl` 离线签名的合法 `v10` 目标包与 `v11` 安全恢复包进入 Ring 0，随后达到双门限的金丝雀探针新增降级并重启 `xdr-master`
- **THEN** 自锁策略与旧版回滚包在提交期直接被拒；金丝雀新增异常后调度器原子落盘 `Halted`（重启后仍保持 `Halted` 不向 Ring 1 扩散）并实时向在线 Ring 0 探针推送 `v11` 前向恢复包

#### Scenario: 预检拒绝作用域与策略类型或恢复包冲突的灰度提交

- **WHEN** 运维端提交 `lsm_policy` 携带 `service:crm/espocrm` 作用域包，或提交 `service:crm/espocrm` 目标包搭配 `service:other` 恢复包
- **THEN** `xdr-master` 在提交预检阶段直接拒绝，不创建灰度记录也不覆盖既有持久化作用域包

#### Scenario: 预检在落盘前拒绝非规范 UUID `command_id` 的 OpenC2 指令

- **WHEN** 运维端向 `xdr-master` 的 `POST /v1/admin/commands` 提交已签名的 OpenC2 DSSE 指令，但其 `command_id` 为 `"cmd-agent-1700000000"`、大写 UUID 或全零 Nil UUID
- **THEN** `xdr-master` 在预检阶段直接返回 HTTP `400 Bad Request`，不将该指令写入 `rollouts.json`，亦不向目标探针或子 Master 派发

### Requirement: 离线零信任签名与原始字节联署工具（`xdr-ctl`）

`xdr-ctl` SHALL 提供离线 `keygen`（强制 `0600` 权限与 `create_new` 拒绝静默覆盖、防编译器消除的内存私钥清零）、`root-init`、`policy-verify`（覆盖 `lsm_policy` 含标准 `xdr-agent` 路径保护、`app_policy` 含 `blocked_client_cidrs` 语法、禁止全网 `0.0.0.0/0`/`::/0` 与上限校验、`network_policy`）、`policy-sign`（默认 `"fleet"`，支持互斥的 `--scope-agent <id>`、`--scope-service <service_name>` [仅 `app` 策略] 与 `--scope-group <group_name>`，全部经 Tier 1 `parse_policy_scope` 严格校验）、`command-sign`（当输入未显式指定 `command_id` 时 MUST 默认生成标准小写 UUID v4 而不得附加自定义前缀；当显式指定 `command_id` 时 MUST 经 Tier 1 校验拒绝一切非规范小写非零 UUID，并同步校验 `0 < ttl <= 24h`、非空 `target_agent_id`、嵌入式 `bundle_dsse` 作用域一致性与 `validate_safety()`）、`trust-rotate` 与多持有人分步原始字节联署 `root-recover --cosign`（向既有 `DsseDoc` 原样载荷追加签名，不重序列化 JSON 且拒绝重复签名人），所产信封 MUST 直接通过 `xdr_proto::TrustState` 验签与端侧持久化回执簿预留。

#### Scenario: 两名持有人分步离线 `xdr-ctl root-recover --cosign` 拯救被顶死至 `u64::MAX` 的信任状态

- **WHEN** 持有人 1 离线生成 `root_recover` DSSE 信封，持有人 2 通过 `--cosign` 在原样载荷字节上追加第 2 把不同离线根签名后交由处于 `key_epoch = u64::MAX` 的端侧 `TrustState` 验签
- **THEN** 原始字节零改动通过 2-of-3 门限验签，旧在线密钥被彻底吊销且 `key_epoch` 重置为 `1`

#### Scenario: `xdr-ctl command-sign` 缺省签发规范小写 UUID v4 并前置拒绝非 UUID `command_id`

- **WHEN** 调用 `xdr-ctl command-sign` 传入省略 `command_id` 的合法指令 JSON，再传入显式 `"command_id": "cmd-manual-1"` 或全零 UUID 的指令 JSON
- **THEN** 省略 `command_id` 时自动签发满足规范小写非零 UUID 的信封（可直接通过 `xdr-master` 预检与端侧 `Receipts::reserve`）；显式传入非法 `command_id` 时在签名前直接报错拒绝

#### Scenario: `xdr-ctl policy-sign` 支持互斥 `--scope-service` / `--scope-group` / `--scope-agent` 并拒绝非法组合

- **WHEN** 分别调用 `xdr-ctl policy-sign` 签发 `--kind app --scope-service crm/espocrm`、`--kind lsm --scope-group dmz-web`、同时传入 `--scope-group` 与 `--scope-agent`，以及 `--kind network --scope-service crm/espocrm`
- **THEN** 合法服务与分组作用域签发成功并可通过端侧 `TrustState::verify_policy_bundle_with_context` 验签；互斥参数组合与非 `app` 策略的 `--scope-service` 在签名前直接报错拒绝
