# Changelog

本项目版本遵循 [Semantic Versioning 2.0.0](https://semver.org/) 及仓库发布规范 [docs/release.md](docs/release.md)（`0.y.z` 演进期内：100% 向后兼容的增量特性、Schema 扩充与安全加固递增 `PATCH`，不兼容变更或新增独立防护面递增 `MINOR`）。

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
