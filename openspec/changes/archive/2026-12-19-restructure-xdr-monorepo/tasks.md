## 1. OpenSpec 立项规范

- [x] 1.1 创建 `openspec/changes/restructure-xdr-monorepo/` 提案、架构设计、增量规格与任务清单。

## 2. 抽离跨层共享协议与传输底座（`crates/skyxdr-proto`）

- [x] 2.1 创建 `crates/skyxdr-proto`（`Cargo.toml`、`build.rs`、`src/lib.rs`、`src/topology.rs`、`src/signing.rs`、`src/tls.rs`），封装 `proto/agent.proto`、`client`/`server`/`tls` 特性门控、Ed25519 信封与发布签名校验/签发、fail-closed mTLS 连接器与 `UpstreamMode`。

## 3. 迁移主机层探针至 `host/agent/` 并构建根虚拟 Cargo Workspace

- [x] 3.1 将 `src/`、`lsm/`、`ebpf/`、`deploy/`、`build.rs` 迁入 `host/agent/`，删除重复的 `tls.rs` 与 `respond/signed.rs`，建立根虚拟 `Cargo.toml` 与 `host/agent/Cargo.toml`，并更新 `.gitignore`。
- [x] 3.2 更新 `host/agent/src/{main.rs, respond/mod.rs, upgrade.rs, enroll.rs, health.rs}` 接入 `skyxdr-proto`、`SKYXDR_UPSTREAM_MODE` 准入校验与健康快照 `upstreamMode` 上报。

## 4. 文档、规格同步、验证门禁与归档

- [x] 4.1 更新 `openspec/config.yaml`、`openspec/specs/*/design.md`、`docs/architecture.md`、`docs/protocol.md`、`AGENTS.md`、根 `README.md` 与 `host/agent/README.md`。
- [x] 4.2 通过全量格式检查、`clippy`、`skyxdr-proto` 特性矩阵编译校验、全 Workspace 单元测试、`arbitrary-exec` 回归测试、BPF-LSM Clang 编译校验与 `openspec validate --all`，并归档本次 OpenSpec 变更。
