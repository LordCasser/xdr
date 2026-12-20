## 1. 仓库初始化、协议演进与品牌解耦

- [x] 1.1 建立 `skyxdr` 独立仓库骨架（`Cargo.toml`、`ebpf/Cargo.toml`、`build.rs`、`deploy/uninstall.{sh,ps1}`、`AGENTS.md`、`openspec/`），将包名、二进制名、签名域上下文（`skyxdr-command-v1\0`、`skyxdr-agent-release-v1\0`）、缓存魔数（`SKYXSPL1`）、状态路径与 `SKYXDR_*` 环境变量全面解耦收敛，消除一切跨仓外部路径引用。
- [x] 1.2 演进 `proto/agent.proto`（`package skyxdr.agent.v1`）：新增 `EventPriority`、`AgentEvent` 强类型路由元数据（`activity_id`、`priority`、`target_path`、`attributes`）、`CommandKind::FETCH_ARTIFACT`（含 `ArtifactRequest` / `ArtifactReceipt`）与 `CommandKind::APPLY_CONFIG`（含 `config_json` / `config_version`），同步编写 `docs/protocol.md`。

## 2. 防绕过安全路径底座与带外预签名流式取件

- [x] 2.1 实现 `src/safepath.rs`：Linux 接入 `SYS_openat2`（`RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`）与逐段 `openat(O_DIRECTORY | O_NOFOLLOW)` 回落、`O_NONBLOCK` + `fstat` 普通文件校验、`fstatfs` 伪文件系统魔数黑名单（拦截 `/proc`、`/sys`、`tracefs`、`bpffs` 等），以及基于 `process_identity::verified` 的存活进程 `/proc/<pid>/exe` 无文件映像安全提取；Windows 接入 `FILE_FLAG_OPEN_REPARSE_POINT` 与磁盘普通文件句柄核验；同步加固 `src/respond/quarantine.rs`。
- [x] 2.2 实现 `src/respond/artifact.rs`（`CommandKind::FETCH_ARTIFACT`）：支持磁盘路径与存活进程可执行映像双源提取、有界 `max_bytes` 流式读取、原始明文 SHA-256 计算、`expected_sha256` 去重短路、可选有界 `gzip` 流式压缩，以及禁重定向、防 CRLF 注入的纯 Rust HTTP/HTTPS 定长 `PUT` 预签名对象存储直传与临时文件自动销毁；编写本地模拟对象存储端到端单元测试。

## 3. Tetragon 同机伴生协同、热配置收敛与三级优先级反压

- [x] 3.1 升级 `src/collector/config.rs`、`src/collector/mod.rs`、`src/health.rs` 与 `src/main.rs`：新增 `configVersion`、`collectProcess`、`fileWatchRecursive`、`fileWatchMaxDepth`、`allowRemoteExec` 配置项；实现 `CommandKind::APPLY_CONFIG` 免断线期望版本校验、会话落盘与采集器代际热切换；关闭 `collectProcess` 时进入 `tetragon_companion` 模式并在健康快照上报 `appliedConfigVersion` 与 `coexistenceMode`。
- [x] 3.2 实现 `src/priority.rs` 并改造 `EventSink`、`src/delivery.rs` 与 `src/spool.rs`：按 `Critical` / `Standard` / `Low` 自动定级并填充 `AgentEvent` 强类型字段；内存通道拆分高优专用队列与常规队列（低水位主动丢弃 `Low` 级事件、`biased` 优先消费 `Critical`），磁盘 `Spool` 实施 85% 水线保护（预留 15% 容量专供 `Critical` 批次落盘），并在健康快照中输出分优先级丢弃计数。

## 4. 响应面安全加固、Windows 对称性与内核阻断优化

- [x] 4.1 改造 `src/respond/exec.rs` 与 `Cargo.toml`：引入默认关闭的 `arbitrary-exec` 编译特性与运行期 `allowRemoteExec` 双重门控；在 Windows 分支实现匿名 Win32 Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `TerminateJobObject`）超时整树强杀；在 `src/collector/fswatch_win.rs` 支持受控递归子树监控与深度上限过滤。
- [x] 4.2 优化 `src/respond/execblock_linux.rs`：将 Linux `BPF-LSM` 按内容执行拦截升级为常驻单实例挂载并对 `DENIED` HashMap 执行原地差量增删，接入 `safepath` 消除哈希探测阶段的路径符号链接竞态。

## 5. 全量编译、静态检查、测试验证与 OpenSpec 归档

- [x] 5.1 执行 `cargo fmt --all -- --check`、`cargo clippy --all-targets -- -D warnings`、`cargo test --all-targets` 与 `cargo test --all-targets --features arbitrary-exec` 全部通过，补齐 `README.md`，将完成验收的 delta specs 正式合入 `openspec/specs/` 并归档本次立项变更。

## 验证记录（2026-12-18）

- `cargo fmt --all -- --check`：通过（Exit 0）。
- `cargo clippy --all-targets -- -D warnings`：通过（Exit 0，零警告）。
- `cargo clippy --all-targets --features arbitrary-exec -- -D warnings`：通过（Exit 0，零警告）。
- `cargo test --all-targets`（默认安全配置）与 `cargo test --all-targets --features arbitrary-exec`：全量 188 项单元测试（`skyxdr-agent` 185 项 + `skyxdr-tray` 3 项，覆盖 `safepath`、`artifact` 预签名 `PUT` 直传/压缩/去重/禁重定向/存活进程映像提取、`priority` 三级定级与类型化路由头、`spool` 85% 水位线与 15% `Critical` 预留、`APPLY_CONFIG` 热配置与防回滚、`EXEC` 双重门控与超时强杀、`execblock_linux` Map 差量计算、Ed25519 域隔离签名向量）全部通过。
