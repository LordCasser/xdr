## 1. OpenSpec 立项规范

- [x] 1.1 创建 `openspec/changes/redesign-layered-xdr-monorepo/` 四件套。

## 2. 协议层级升级与跨面共享底座抽离（`proto/` & `crates/`）

- [x] 2.1 将 `proto/agent.proto` 升级为 `proto/xdr/agent/v1/agent.proto` 并更新 `crates/xdr-proto/build.rs`。
- [x] 2.2 抽离 `crates/xdr-spool`、`crates/xdr-safepath` 与 `crates/xdr-lsm-policy` 三个跨面共享纯库 crate。

## 3. 主机防护面五模块拆解与目录归整（`planes/host/`）

- [x] 3.1 建立 `planes/host/{bpf, status-ipc, tray, agent, deploy}`，彻底剥离 `xdr-tray` 独立 crate 与 GUI 依赖，将 `agent/src/` 归整为 `runtime/`、`policy/`、`collector/{common,linux,windows}/`、`respond/{common,linux,windows}/`，更新根 `Cargo.toml` 并移除旧 `host/`。

## 4. 文档、规格、待办提案对齐与全量门禁验证

- [x] 4.1 更新 `docs/architecture.md`、`docs/protocol.md`、`AGENTS.md`、根 `README.md`、`planes/host/README.md`、`openspec/config.yaml`、四域 `openspec/specs/*/design.md` 及 3 份待办 `openspec/changes/*` 路径引用。
- [x] 4.2 通过全量格式、Clippy、特性矩阵与独立 crate 编译、全 Workspace 与 `arbitrary-exec` 单元测试、BPF-LSM Clang 编译、零代号复核与 `openspec validate --all`，并归档本次变更。
