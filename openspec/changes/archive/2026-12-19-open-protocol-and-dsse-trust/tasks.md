## 1. Tier 0 协议与 Tier 1 开放协议/DSSE 核心库（`proto/` & `crates/`）

- [x] 1.1 引入标准 CNCF OTLP Logs v1 `.proto` 四件套，清理 `proto/xdr/agent/v1/agent.proto` 私有数据面 RPC，新增 `DsseEnvelope` 与 `AgentEvent` 跨机因果字段。
- [x] 1.2 在 `crates/xdr-proto` 实现纯 Rust 零 C（兼容 `wasm32-unknown-unknown`）的 `dsse`、`trust`（TUF-lite 双层轮换与离线根恢复）、`openc2`、`otlp`（OCSF->OTLP 与 JSONL 映射）、`topology`（三出口/三模式解析）及共享 mTLS 的 `http_client`。
- [x] 1.3 升级 `crates/xdr-spool` 原子持久化 `trust-state.json` 并兼容扩展因果路由属性（同步补齐 Windows 目标 `windows-sys` 依赖）。

## 2. 主机探针三模运行时迁移与文档同步（`planes/host/agent/` & `docs/`）

- [x] 2.1 在 `runtime/delivery.rs` 实现 `otlp-grpc`、`otlp-http`、`jsonl` 三出口及 OTLP `partial_success` 严格销账；将 `sshkeys.rs` 迁移为标准 OCSF Inventory (`5001`) 事件流。
- [x] 2.2 在 `policy/mod.rs` 落地原始 `lsm-policy.dsse.json` 持久化（纳入 `PROTECTED_INODES`）与冷启动 `restore_on_boot` 强制密码学复验。
- [x] 2.3 在 `main.rs` 与 `runtime/{upgrade,health,enroll}.rs` 接入 `static` / `https-json` / `grpc` 三模控制运行时、OpenC2 执行分发、密钥轮换/离线根恢复与 DSSE 发布清单升级校验。
- [x] 2.4 补齐全覆盖单测/集成测试并更新 `docs/protocol.md`、`docs/architecture.md`、`README.md` 与 `AGENTS.md`。

## 3. 全量门禁校验与 OpenSpec 归档

- [x] 3.1 通过 `cargo fmt`、`cargo clippy`、`xdr-proto` 特性矩阵 + `wasm32-unknown-unknown` 检查、Windows `xdr-spool` 交叉检查、全量单元测试、`arbitrary-exec` 测试、零旧代号扫描与 `openspec validate --all`，随后同步规格并归档本提案。
