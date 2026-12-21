# Design: 统一跨层 OpenC2 `command_id` 规范 UUID 契约与持久化回执可观测性

> 本文档定义 `unify-openc2-command-id-uuid-contract` 变更的架构边界、安全不变量、关键决策、被拒方案与延期演进表；线协议字段与环境变量以 `proto/**` 和 `docs/protocol.md` 为唯一实现文档权威。

## 1. 组件边界与单向依赖

```text
Tier 1: crates/xdr-proto (唯一权威校验源)
  ├── openc2::is_canonical_non_nil_uuid(&str) -> bool     [零外部依赖, --no-default-features & wasm32]
  ├── openc2::validate_command_id(&str) -> Result<(), String>
  ├── OpenC2CommandEnvelope::validate_safety()            [调用 validate_command_id]
  └── TrustState::open_openc2_command_detailed()          [信封头门控阶段校验 command_id -> AuthenticationFailed]
        │
        ├──> Tier 1: crates/xdr-spool (Receipts::valid_id + Spool::session/save_session) [直接委派]
        ├──> Tier 1: crates/xdr-appsec-ffi (runtime + transport)     [直接委派 + 持久化 enroll/static/set_agent_id 守卫 + 全链路回执日志]
        ├──> Tier 2: planes/host/agent                               [enroll/404回退/static UUID 守卫 + reserve/finish禁发未持久化回执 + poll短路]
        ├──> Tier 2: planes/network/ndr-sensor                       [DispatchOutcome::ReservationFailed + enroll/static UUID 守卫 + 防空ID退出]
        └──> Tier 3: master/ctl & master/server                      [默认生成纯 UUID v4 + 预检400 + record_forwarded_command 校验 + 旧滞留隔离清理]
```

严格维持仓库四层单向依赖：不引入任何新外部 crate，不产生跨防护面耦合，不修改 `proto/` 或任何二进制 ABI。

## 2. 核心安全不变量

1. **单源 UUID 判定等价性（INV-1）**：`xdr_proto::is_canonical_non_nil_uuid(id)` 仅接受满足以下全部条件的 ASCII 字符串：
   - 字节长度严格等于 `36`；
   - 字节下标 `8, 13, 18, 23` 严格为 `b'-'`；
   - 其余 `32` 字节严格落在 `b'0'..=b'9' | b'a'..=b'f'`（拒绝大写 `A-F`、无连字符、大括号、`urn:uuid:`、前导/尾随空白与任何非 ASCII/控制字符）；
   - 至少存在 1 个非 `b'0'` 十六进制字节（拒绝全零 Nil UUID `00000000-0000-0000-0000-000000000000`）。
   该规则与 `uuid::Uuid::parse_str(id).is_ok_and(|v| !v.is_nil() && v.to_string() == id)` 逐输入等价，消除大小写不敏感文件系统（macOS APFS / Windows NTFS）上的文件名碰撞与一切路径穿越/保留文件名风险。
2. **验签先于格式、格式先于安全门控（INV-2）**：`TrustState::open_openc2_command_detailed` 严格保持执行顺序：
   1. 本机时钟 `> 0`、`payloadType == PAYLOAD_TYPE_OPENC2_COMMAND`、固定 `command_signer` 校验与 Ed25519 `verify_strict`；
   2. 解析 `OpenC2CommandEnvelope`，校验 `target_agent_id == agent_id`、`validate_command_id(&envelope.command_id)`、`validate_time_window`、`min_valid_key_epoch <= key_epoch <= signer.key_epoch`——任一失败均返回 `OpenCommandError::AuthenticationFailed`；
   3. 执行 `envelope.validate_safety()` 与独立 `policy_signer` 角色分离校验——失败返回 `OpenCommandError::SafetyRejected`。
   由此保证：任何进入 `SafetyRejected` 分支的指令在构造上已必然拥有合法的规范小写非零 UUID `command_id` 与有效 `expires_unix > 0`。
3. **两阶段回执可观测性与原子性（INV-3）**：
   - `Receipts::reserve` 返回 `Ok(false)` 代表已执行/已见过的合法幂等跳过；
   - `Receipts::reserve` 或 `SafetyRejected` 路径下的 `Receipts::finish` 返回 `Err(e)`（如 `StorageFull`、回执表满 `256` 或磁盘 IO 异常）代表无法完成防重放占位或终态持久化：所有端侧探针 MUST 拒绝执行对应指令（或中止未持久化回执上报）、输出包含 `command_id`/`agent_id`/错误原因的本机诊断日志、禁止将其误报为 `DuplicateSkipped`，且 `xdr-agent` `record_safety_rejection` 与 `xdr-ndr-sensor` `prepare_openc2_command` MUST NOT 在 `reserve` 或 `finish` 失败时向控制流发送未持久化回执；`xdr-agent` `https_json_poll_once` 收到 `dispatch_dsse_envelope == false` 时立即中止本轮批循环并尝试补传回执；`xdr-appsec-ffi` 同步对 `finish_receipt`/`pending_receipts`/`acknowledge_receipt`/`reject_receipt` 的失败输出诊断日志。
4. **持久化回执探针 `agent_id` 身份契约（INV-4）**：
   - `xdr-spool` 的 `Spool::session()` 与 `Spool::save_session()` 统一委派 `is_canonical_non_nil_uuid`，启动时将旧版大写/无连字符/全零 `session` 文件隔离以触发干净重注册；
   - 凡启用磁盘持久化 `xdr-spool::Receipts` 的叶探针（`xdr-agent`、`xdr-ndr-sensor` 及 `state_dir` 非空的 `xdr-appsec-ffi`/`xdr-gateway-guard`），其注册/准入（含 `xdr-agent` `404`/`405` 缓存回退）与静态会话恢复阶段 MUST 在任何 `TrustState`/策略/内存身份变更**之前**校验非空 `is_canonical_non_nil_uuid(&agent_id)`，失败时记录诊断并休眠重试（`ndr-sensor` HTTPS-JSON 绝不因空 `agent_id` 退出控制循环）；
   - `xdr-appsec-ffi` 在 `state_dir` 非空时：`set_agent_id` 拒绝非规范 UUID 防止内存-磁盘分裂；远程控制模式（`grpc`/`https-json`）显式传入非 UUID `cfg.agent_id` 时启动 fail-closed；活跃 `ControlMode::Static`（`transport::should_spawn == true`）且未配置/未持久化 `agent_id` 时，借 `transport` 可选 `dep:uuid` 签发并落盘稳定 UUID v4 至 `session.json`（保留 `--no-default-features --target wasm32-unknown-unknown` 零 `uuid` 依赖及无远程控制本地 `state_dir` 场景兼容）；
   - `target_agent_id` 在 `OpenC2CommandEnvelope` 层保持通用非空安全标识符语义，保障多级子 Master（如 `"master-zone-b"`）与无 `state_dir` 纯内存 RASP 的完全兼容。

## 3. 关键架构决策

| 决策点 | 选定方案 | 理由 |
| --- | --- | --- |
| UUID 校验放置位置 | 在 `crates/xdr-proto/src/openc2.rs` 手写 20 行纯字节函数并根导出 | 避免给 `xdr-proto` 引入 `uuid` 依赖，保持 `--no-default-features` 与 `wasm32-unknown-unknown` 零外部依赖纯洁性，且被 `xdr-spool`、`xdr-appsec-ffi`、主机/网络探针与 Master 统一复用 |
| 非法 `command_id` 的错误分类 | 在 `open_openc2_command_detailed` 归入 `AuthenticationFailed`；在 `validate_safety()` 同步保留校验 | `Receipts` 以 `command_id` 作为文件名，`SafetyRejected` 需要落盘失败回执；归入 `AuthenticationFailed` 可避免端侧尝试用非法 `command_id` 写盘，同时 `xdr-ctl` 与 `xdr-master` 预检可借 `validate_safety()` / `open_openc2_command()` 在下发前即以明确错误拒收 |
| `xdr-agent` `run_command` 遇 `reserve` `Err` 的流行为 | 维持返回 `false` 断开重连作为磁盘满/256 待确认回执反压机制；仅修复 `record_safety_rejection` 不发送未持久化回执 | 非法 `command_id` 已被前置在 `AuthenticationFailed` 拦截（返回 `true` 不断流），因此进入 `run_command` 的 `reserve` `Err` 仅可能是 `StorageFull`/磁盘满/IO 异常，保持退避重连可避免服务端持续推流加剧积压 |
| `xdr-ndr-sensor` 枚举演进 | 在 `DispatchOutcome` 新增 `ReservationFailed(String)` | 语义精确分离 `IgnoredUnauthenticated`、`DuplicateSkipped` 与 `ReservationFailed`，既有调用方匹配 `Receipt` 不受破坏 |
| `xdr-master` 历史 `rollouts.json` 兼容与中继防御 | `RolloutManager::open` 保持宽松反序列化不阻断升级启动；对滞留于 `workload_isolation_commands` 的旧非 UUID 指令，在 `is_workload_isolated` 返回 `false` 并在 `requeue_workload_isolation_on_reconnect` 告警清理；同时在 `record_forwarded_command` 增加 `validate_command_id` 纵深校验，并在 `handle_parent_downstream_envelope` 预检失败时打印诊断日志 | 兼顾零停机平滑升级与防「控制台误报已隔离而升级后探针拒收旧指令」的静默安全假象 |

## 4. 被拒方案表

| 被拒方案 | 拒绝原因 |
| --- | --- |
| 放宽 `xdr-spool::Receipts::valid_id` 接受任意安全字符集（如 `"cmd-..."`） | 放宽会引入文件名长度上限膨胀、大小写不敏感文件系统（macOS/Windows）碰撞（`Cmd-1` 与 `cmd-1`）、Windows 保留设备名（`CON`/`NUL`/`PRN`）风险，且违背 `docs/protocol.md` §4 既有 UUID 规范与现有 `seen` 磁盘持久化格式 |
| 将 `target_agent_id` 也强制限定为 UUID | 破坏多级 Master 级联架构（`PROBE_LAYER_MASTER` 使用可读 `master_node_id`，例如 `"master-zone-b"`）以及无 `state_dir` 的纯内存嵌入式 RASP 自定义标识 |
| 将 `OpenC2Receipt` 的 `serde::Deserialize` 也绑定 UUID 校验 | 会破坏向后兼容反序列化及历史审计记录读取；回执权威性由控制面按已派发 `command_id` 精确匹配与 mTLS 证书指纹绑定保证 |
| 在 `crates/xdr-proto` 引入 `uuid` 作为正式非 dev 依赖 | 违背 Tier 1 最小依赖原则且增加 `wasm32` 与 `--no-default-features` 依赖树，纯字节 36 字符判定实现简单、无 panic 且零分配 |

## 5. 延期演进表

| 延期项 | 当前上限（Ceiling） | 触发升级条件（Trigger） | 升级路径（Upgrade） |
| --- | --- | --- | --- |
| 强制校验 RFC 4122/9562 版本位与变体位（如限定 v4/v7） | 当前接受任意规范小写非零 8-4-4-4-12 十六进制 UUID（与 `uuid::Uuid::parse_str` + `!is_nil` + 小写等价） | 若未来引入基于 UUIDv7 时间戳单调排序的分布式去重索引 | 在新版本中按协议演进要求收紧版本半字节校验，保留过渡期兼容开关 |
| `xdr-master` `submit_command` 对重复 `command_id` 的跨重放拒绝表 | 当前 `dispatched_commands` 保留最多 `4,096` 条记录且端侧 `seen` 表提供最终防重放保障 | 若多运维端并发提交导致同 `command_id` 覆盖排查成为常见运维需求 | 在 `RolloutManager::submit_command` 增加 `dispatched_commands.contains_key(&cmd_id)` 冲突拒绝并返回 `409 Conflict` |
