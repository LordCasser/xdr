# Changelog

本项目版本遵循 [Semantic Versioning 2.0.0](https://semver.org/) 及仓库发布规范 [docs/release.md](docs/release.md)（`0.y.z` 演进期内：100% 向后兼容的增量特性、Schema 扩充与安全加固递增 `PATCH`，不兼容变更或新增独立防护面递增 `MINOR`）。

## [0.1.4] - 2026-12-21

### Fixed
- **根治 BPF-LSM `PROTECTED_INODES` 陈旧 Inode 复用导致同分区进程偶发 `-EPERM`**（`planes/host/bpf/`、`crates/xdr-lsm-policy`、`planes/host/agent`）：
  - 在内核 `xdr_bpf_common.h` 新增扁平 CO-RE 字段 `u32 __i_nlink;` 与 `XDR_S_IFMT`/`XDR_S_IFDIR`（经双架构 `aya-obj` 匿名联合体 `4 -> 112` CO-RE 偏移重定位单测实证），将 `PROTECTED_INODES` 容量由 `512` 扩至 `1024`，并将 `lsm_inode_rename` 提升为必选挂点、在 `load_and_attach()` 装载阶段即初始化 `ACTIVE_CFG[0].agent_tgid`。
  - 在 `lsm_inode_unlink` 与 `lsm_inode_rename` 中于 `previous != 0L` 之后、`MODE_DISABLED` 之前识别 `caller_tgid == cfg_snap.agent_tgid`：对全部 `bpf_probe_read_kernel` 严格判错 fail-closed；原子覆盖已受保护文件时 1 对 1 零空窗接力写入新 `old_ino`（遇 `-E2BIG` 且旧目标可删时先删旧槽位再重试，绝不将普通 `Spool` `.batch` 塞入 Map），并在目标非目录且 `__i_nlink <= 1` 时于 VFS 持锁期早于文件系统释放前摘除旧 `(s_dev, ino)`（保留自升级 `hard_link` `.prev` 的 `__i_nlink == 2`）；Tier 1 `PolicySimulator` 同步 1:1 镜像并在非 Agent `rename` 同步校验 `source_inode` 与 `target_inode`。
  - 在用户态 `planes/host/agent` 引入进程级 `SELF_DEFENSE_FS_LOCK`（严格全局锁序 `SELF_DEFENSE_FS_LOCK -> engine_lock()`）串行化受保护状态文件变更与 `refresh_protected_inodes` 彻底消除并发 zombie inode 重入；将动态回执枚举（上限提升至 `256`）移入写锁内实时展开；改用 `O_PATH | O_NOFOLLOW` + `fstat` 且仅登记内核 `kernel_s_dev`（移除污染匿名超块命名空间的 glibc `raw_dev` 双写，遇 `-E2BIG` 先删旧键再重试）；将 `isolation.nft` 与 `netblock.nft` 纳入自保护清单并加固为 `O_NOFOLLOW` + 唯一 `create_new` 原子写入；将刷新前置至 `BANK_SWAP_QUIESCE` 50ms 休眠前，并通过 `spawn_blocking` 异步刷新接口覆盖全部 `save_session`、`save_trust_state`、`run_static_mode`、`record_safety_rejection`、`receipts.{reserve,finish,pending,acknowledge,reject}`、`IsolateHost`/`UnisolateHost`、`BlockNetwork`/`UnblockNetwork` 与 `upgrade::replace` 路径。

### Added
- **主机非阻塞 `Health.hostIsolated` 与 `xdr-master` 管理通路探针确认隔离态透出**（`planes/host/agent`、`master/server`）：
  - 主机探针新增 `respond::host_isolation_state() -> Option<bool>`（Linux `TableState::Unknown` 与 Windows WFP 打开失败返回 `None` 保留上次已知态绝不误清），在 `Health` 快照以单调 `generation` 防 ABA、单飞节流非阻塞方式增量上报 `"hostIsolated": bool`（启动恢复隔离后与 `IsolateHost`/`UnisolateHost` 后于终态回执落盘/回传前立即刷新，`None`/超时后不错误节流重试，并由本机 `status.rs` 只读 IPC 统一复用）。
  - `xdr-master` 在 `ProbeRecord`（`GET /v1/admin/fleet`）与多级级联 `SubtreeNodeSummary` / `SubtreeRouteEntry`（`GET /v1/admin/routes`）新增向后兼容 `#[serde(default)]` 字段 `isolated`、`workload_isolated`、`host_isolated` 与 `isolation_reported`：经统一 `normalize_layer_isolation` 严格按已认证 `probe_layer` 门控（仅 `APPLICATION`/`HOST` 允许置位，`MASTER`/`NETWORK`/`CLOUD`/`UNSPECIFIED` 恒 fail-closed 为 `false`，跨层重注清零）；`RolloutManager::record_receipt` 增加 `terminal_receipt.is_some()` 幂等防覆写、持久化严格单调派发序 `last_dispatch_order` 与有界每探针隔离水位 `last_isolation_cmd_order`（`<= 8,192`），抵御同毫秒突发、NTP 时钟回拨、控制面重启与 `Health`/`SubtreeNodeSummary` 跃迁后的迟到旧回执回滚，并在释放 `rollout` 锁后按 `fleet -> cascade` 锁序同步直连与 3+ 级下游路由。

### Security
- **Round 14 双门禁独立只读对抗审查全量闭环**：完成 Gate R1（10/10）与 Gate R2（10/10，含 Linux 静态编译检查）共 **20 项**发现修复并补齐 `aya-obj` 匿名联合体 CO-RE、并发压测与 3 级级联对抗回归测试。

## [0.1.3] - 2026-12-21

### Added
- **`xdr-master` 管理通路 OpenC2 命令回执只读查询接口**（`master/server`）：在既有 Admin 鉴权保护下新增 `GET /v1/admin/commands/{command_id}`（单段路径校验、`validate_command_id` -> `400`/`404`/`200`，`GET /v1/admin/commands/query` 返回 `405 Method Not Allowed` + `Allow: POST`）与 `POST /v1/admin/commands/query`（请求体上限 `64 KiB` -> `413`、`1..=256` 规范非零 UUID 去重查询、持锁前字节下界预判与释锁后 `BoundedVecWriter` `16 MiB` 硬上限序列化），与 `POST /v1/admin/commands` DTO 100% 同构并完整暴露 `terminal_receipt` 及 `FETCH_ARTIFACT` 摘要回执。
- **端到端密码学策略作用域绑定与分服务/分组/单探针持久化隔离**（`crates/xdr-proto`、`crates/xdr-appsec-ffi`、`planes/{host/agent,network/ndr-sensor,gateway/guard}`、`master/{ctl,server}`）：
  - 在 Tier 1 `crates/xdr-proto` 统一导出跨探针共享分组变量 `XDR_GROUP`（`GROUP_ENV`、`DEFAULT_GROUP = "default"`、`parse_scope_target_name`、`parse_group_name`、`group_from_env`）与 `PolicyScope::{Fleet, Agent, Service, Group}` / `PolicyScopeContext` / `parse_policy_scope` / `TrustState::verify_policy_bundle_with_context`（`service:<name>` 专限 `app_policy`，fail-closed 拒绝未知 `<prefix>:`、保留字 `"fleet"`、`*`、控制/空白/零宽/BiDi 字符）。
  - `xdr-ctl policy-sign` 支持互斥的 `--scope-service <name>`、`--scope-group <name>` 与 `--scope-agent <id>`（`command-sign` / `trust-rotate` / `root-recover` 同步收紧作用域预检）。
  - `xdr-master` `PersistedRolloutStore` 新增 `#[serde(default)]` 嵌套字符串键持久化槽位（`agent_bundles`、`service_bundles`、`group_bundles` 及单调清理墓碑 `cleared_scopes`），严格保护全局 `latest_bundles` 不被局部发布污染，采用**最高 `policy_version` 优先、同版本窄作用域决胜**解析，新增级联传播的 `POST /v1/admin/policy-scopes/clear`（禁清 `"fleet"` `400`、未取代活跃/熔断回滚返回 `409`），并在 `SubtreeNodeSummary` / `SubtreeRouteEntry` 跨多级 Master 级联（`A -> B -> C -> D`）fail-closed 传播 `app_name` 与 `group` 及离线子 Master 重连追平。
- **严格 `IpTrust` 门控的 `AppSecPolicy.blocked_client_cidrs` 与四语言 RASP 代理信任链收口**（`crates/xdr-appsec-engine`、`crates/xdr-appsec-ffi`、`planes/gateway/guard`、`planes/app/rasp-{python,node,go,java}`）：
  - `AppSecPolicy` 新增有界 `blocked_client_cidrs`（`<= 4,096` 条 IPv4/IPv6 CIDR，归一化 `::ffff:a.b.c.d`，编译期拒 `0.0.0.0/0`、`::/0`、拆分全空间与 `%zone`，预合并排序区间表实现 `O(log N)` 查找与 `<= 16` 固定燃料）；TLV 保持 `WIRE_VERSION = 1` 增补可选 `TAG_PEER_IP (0x0C)` 与 `TAG_CLIENT_IP_TRUST (0x0D)`。
  - `Engine::check_client_ip` 与 `Engine::check_entry_patches` 仅在 `ClientIpTrust::{DirectSocket, TrustedProxy}` 时阻断返回 `403`（`OCSF 6003`、`rule_id = "appsec.client_ip_blocked"`、`ioa_id = "IOA-APP-IPBLOCK-001"`、`sink_category = "client_ip_blocklist"`），网关 HTTP/FastCGI 单请求单快照在读体前先行判定防放大。
  - 全量移除 `rasp-python`、`rasp-node`、`rasp-go` 中间件对原始 `X-Forwarded-For` / `X-Real-Ip` 首跳的盲信，四语言统一上报 Socket `peer_ip` 并在 `RaspRuntime` 集中调用 Tier 1 `TrustedProxyExtractor`（兼顾 `X-Forwarded-For` 免 64 头/1 KiB 驱逐优先保留与不可解析哨兵 `_xdr_xff_truncated_` fail-closed 截断）。
- **Linux 主机只读 `Health.imaExecBlockAvailable` 能力探测**（`planes/host/agent`）：启用 `--features ebpf,lsm,execblock` 时经零副作用 sysfs 预检与复用既有句柄或临时单程序 `probe_hash` 探测 `/proc/self/exe`（绝不修改 `ENABLED[0]`、绝不在 `Disabled` 宿主机常驻挂载 22 个内核挂点），非 Linux 与未编入 `execblock` 构建固定返回 `false`。
- **Pull 模式威胁情报 Zero-Key 边界固化**：在规格与架构文档明确 `xdr-master` 严守 100% 零私钥、零外部 TIP 拉取凭据，外部 TI 拉取与三平面 DSSE 编译签名归属第三层 SOC `Fleet` 或离线 `xdr-ctl`。

### Security
- **Round 13 双门禁对抗审查全量闭环**：完成 Gate R1（14/14）与 Gate R2 双路（Scope A 11/11 + Scope B 8/8）共 **33 项**独立只读审查发现修复，覆盖子 Master 补齐防旧覆写复活、历史已取代 `Halted` 灰度防重启倒灌与解除永久 `409` 锁死、离线子 Master 单调清理墓碑补齐、NDR `https-json` 重启/404 自动重注同步 `XDR_GROUP`、`AuditOnly` IP 阻断绝不旁路阻断型虚拟补丁、四语言多头/单头超长 XFF fail-closed 防切裂、C1 控制字符防 `"group"` 泄露 OTLP 与 `ExemptionRule.target_prefix` 精确 IP/CIDR 匹配。

## [0.1.2] - 2026-12-21

### Fixed
- **统一跨层 OpenC2 `command_id` 规范小写非零 UUID 契约**（`crates/xdr-proto`、`crates/xdr-spool`、`crates/xdr-appsec-ffi`、`planes/host/agent`、`planes/network/ndr-sensor`、`master/ctl`、`master/server`）：
  - 在 Tier 1 `crates/xdr-proto` 新增零外部依赖纯 Rust 原语 `is_canonical_non_nil_uuid` 与 `validate_command_id`（完全兼容 `--no-default-features` 与 `wasm32-unknown-unknown`），在 `TrustState::open_openc2_command_detailed` 信封头阶段将非 UUID / 大写 UUID / 全零 Nil UUID / 带空白 `command_id` 直接归类为 `AuthenticationFailed`（仅记录本机审计日志，绝不进入 `SafetyRejected` 持久化回执路径），并在 `OpenC2CommandEnvelope::validate_safety()` 同步拦截。
  - 修复 `xdr-ctl command-sign` 缺省生成 `"cmd-<uuid>"` 前缀导致全端侧 `Receipts::reserve` 失败的缺陷，改为默认签发标准小写 UUID v4 并在签名前拒收显式非法 `command_id`。
  - `xdr-master` `verify_openc2_command_preflight` 与 `POST /v1/admin/commands` 在写入 `rollouts.json` 前以 HTTP `400 Bad Request` 拦截非规范 UUID `command_id`；`record_forwarded_command` 增设内层 DSSE `command_id`/`target_agent_id` 一致性纵深校验并在失败时阻断推送；对升级前历史 `rollouts.json` 中滞留的非 UUID 工作负载隔离信封显式告警清理并拒绝误报 `workload_isolated = true`。
- **修复端侧回执预留/落盘静默吞错与持久化 `agent_id` 准入口径漂移**：
  - `xdr-spool`（`Receipts::valid_id`、`Spool::session`、`Spool::save_session`）与 `xdr-appsec-ffi` 统一委派 `xdr_proto::is_canonical_non_nil_uuid`，启动时自动隔离旧版非规范 `session` / `session.json`；`xdr-appsec-ffi` 新增先写盘后改内存的 `try_set_agent_id`、`transport` 特性下活跃 `ControlMode::Static` 持久化 UUID v4（不影响 `--no-default-features` / `wasm32`），并在 gRPC `Register` 非法身份时启用 5 秒退避冷却。
  - `xdr-ndr-sensor` 新增 `DispatchOutcome::ReservationFailed` 严格分离幂等跳过与预留/落盘失败，修复 `/v1/xdr/enroll` 返回空 `agent_id` 导致 HTTPS-JSON 控制循环永久退出的缺陷；`xdr-agent` 收紧 `404`/`405` 缓存回退与 gRPC 准入 UUID 校验（支持停机信号中断 5 秒退避）并在 `https_json_poll_once` 满盘时及时短路本轮批处理；全端侧在 `Receipts::reserve` 或 `Receipts::finish` 失败时输出含 `command_id`/`agent_id` 的明确诊断并严禁发送未持久化回执。

### Security
- **Round 12 双门禁对抗审查全量闭环**：完成 Gate R1（6/6）与 Gate R2（9/9）独立只读审计，修复跨探针 `agent_id` 首尾空白 `.trim()` 校验分裂、非法准入先写 TOFU/策略副作用、`--no-default-features` 特性测试隔离与 `finish` 失败误发矛盾终态回执等隐患。

## [0.1.1] - 2026-12-21

### Added
- **Tier 1 共享工作负载归因清洗与 `direct`↔`master` 100% 同构**（`crates/xdr-proto`）：抽离统一纯 Rust（`--no-default-features` + `wasm32` 兼容）60 键 `WORKLOAD_PROMOTION_DENYLIST`、4 项系统前缀封禁（`xdr.`/`ocsf.`/`telemetry.sdk.`/`rasp.`）、Unicode 控制/空白/零宽/BiDi 字符拒绝、`<= 64B` 先截断后过滤、4 项 K8s 短别名规范化与三档确定性优先级排序器（`<= 16` 项 / `<= 2,048B`），由 `direct` OTLP/JSONL（含空 `upstream_mode` 默认直连）与 `xdr-master` 共用。
- **`xdr-master` 南向工作负载 `Resource.attributes` 有界北向保真**（`master/server`）：单 `ResourceLogs` `<= 256` 原始属性、单请求 `<= 10,000` 条、含 `128B` 双 Map 堆开销的 `2 MiB` 批预算与 `3 MiB` 单事件防 `xdr-spool` 毒丸上限（Pass 1 原子返回 `413`/`ResourceExhausted` 并递增 `otlp_batches_rejected_oversized`）、权威 `xdr.origin_service_name` 覆写与静态/预注册 OTLP 自动绑定安全标签隔离。
- **网关与 RASP 标准事件 Schema 对齐**（`crates/xdr-appsec-ffi`、`planes/gateway/guard`）：全量安全/审计事件在 `raw_json` 顶层增量输出布尔 `"blocked"`（与 `"status"` 共存），统一 `sink_category`（`"uri_path"` / `"virtual_patch"` / `"sql"` / `"workload_isolation"` / `"protocol_guard"`），并增量输出 OTel Semantic Conventions 标准键（`client.address`、`url.path` 及仅限真实 HTTP/已解析 FastCGI 方法的 `http.request.method`）。
- **版本管理与发布规范**：新增权威规范 [docs/release.md](docs/release.md)、根变更日志 `CHANGELOG.md` 与 `AGENTS.md` §4 发布铁律，全仓 7 处多语言清单（Rust Workspace、Python/Node/Java RASP）锁步对齐 `0.1.1`（移除 Java POM 遗留 `-SNAPSHOT`）并重编嵌入式 `xdr_appsec_ffi.wasm`。

### Security
- **多级子 Master 中继与反伪冒加固**（Round 11 Gate R2）：阻断非 Master 探针伪冒 `xdr.origin_service_name = "xdr-master"`，对子 Master 中继子树记录清洗 `xdr.origin_hostname`、剥离控制字符、拒绝非小写 `xdr.*`/`ocsf.*` 伪冒键、按大小写不敏感去重工作负载键并计入批预算；修复 `sanitize_extra_attributes` 与 `sanitize_labels` 大小写敏感保留键绕过及空规范键遮蔽短别名；修复 FastCGI 超大 `FCGI_STDIN` 伴畸形/缺失 `FCGI_PARAMS` 误填 `http.request.method = "POST"` 与 `maybe_enqueue_event` 控制字符绕过哨兵过滤。

## [0.1.0] - 2026-12-21

### Added
- **四层单向依赖 XDR Monorepo 初始基线**（14 个 Rust Workspace Crate、8 大权威 OpenSpec 能力面，Apache-2.0 / Dual BSD/GPL / BSD-3-Clause `JA4`）：
  - **Tier 0 `proto/`**：CNCF OTLP Logs v1 与 `xdr.agent.v1` 开放控制面/DSSE 协议契约。
  - **Tier 1 `crates/`**：`xdr-proto`（含 `XDR_HOSTNAME` 唯一解析、`TrustedProxyExtractor` 反 XFF 投毒、Corelight `Community ID v1`、纯 Rust Ed25519 DSSE v1 与双层 TUF-lite）、`xdr-spool`（85%/15% 高危预留与防时钟回拨幂等回执）、`xdr-safepath`、`xdr-lsm-policy`（固定 `584B` ABI、显式 `parentInContainer` 与防自锁编译器/1:1 仿真器）、`xdr-appsec-engine`（粗粒度 SQL 燃料计量与线性 DFA 虚拟补丁）、`xdr-appsec-ffi`（统一 C-ABI/JNI/N-API/Wasm 零 JSON TLV 与持久化 3×3 零信任运行时）与 `xdr-netsec-engine`（抗逃逸重组、Port-as-Hint L7、BSD `JA4` / QUIC v1 & v2 / *Whisper* / *HyperVision* 与声明式 `beacon_exclude_endpoints`）。
  - **Tier 2 `planes/`**：主机面 `planes/host/`（双组纯 CO-RE C BPF 遥测 + Linux 5.17+ `TASK_STORAGE` `bpf_loop` BPF-LSM、`xdr-agent`、`xdr-host-status-ipc`、`xdr-tray`）、应用面 `planes/app/`（Python / Go `CGO_ENABLED=0` / Java ASM+JNI / Node ESM+CJS 四语言深度进程内 RASP）、独立协议网关面 `planes/gateway/guard/`（`#![forbid(unsafe_code)]` 纯 Rust HTTP/1.1 + FastCGI + MySQL/MariaDB 线协议代理 `xdr-gateway-guard`）与旁路网络面 `planes/network/ndr-sensor/`（`AF_PACKET TPACKET_V3` / 离线 `.pcap`/`.pcapng` 与精确 `(server_ip, server_port)` 自流量过滤）。
  - **Tier 3 `master/`**：100% 确定性零 AI 多级控制汇聚平台 `xdr-master`（四通道隔离、mTLS 身份绑定、跨机/跨面因果缝合、`RegionalHoldBuffer` 提权降噪与 `A -> B -> C -> D` 级联看门狗/反 SSRF 反查）与离线密钥仪式工具 `xdr-ctl`。
