## 1. OpenSpec 立项规范

- [x] 1.1 创建 `openspec/changes/decouple-project-codename/` 提案、设计与增量规格。

## 2. 协议与共享底座去代号（`proto/` & `crates/xdr-proto/`）

- [x] 2.1 重命名 `crates/skyxdr-proto` -> `crates/xdr-proto`、`host/agent/lsm/skyxdr_lsm.bpf.c` -> `host/agent/lsm/xdr_lsm.bpf.c`，更新 `proto/agent.proto`（`xdr.agent.v1`）、根 `Cargo.toml` 与 `crates/xdr-proto`（`XDR_*`、`xdr-command-v1\0`、`xdr-agent-release-v1\0` 及新 Ed25519 黄金向量）。

## 3. 主机层组件去代号（`host/agent/`）

- [x] 3.1 更新 `host/agent/{Cargo.toml, build.rs, ebpf/Cargo.toml, lsm/xdr_lsm.bpf.c, deploy/uninstall.{sh,ps1}}` 与全部 `host/agent/src/**`（`xdr-agent`、`xdr-tray`、`XDR_*`、`XDRSPLV1`、OS 路径/表名/ETW/托盘，并修复 `policy/mod.rs` TLS 环境变量名对齐）。

## 4. 规格、文档同步与全量门禁验证

- [x] 4.1 同步更新 `openspec/config.yaml`、`openspec/specs/*/spec.md`、`openspec/specs/*/design.md`、`docs/`、`AGENTS.md`、`README.md` 与 `host/agent/README.md`，并完成 OpenSpec 校验与归档。
- [x] 4.2 通过全仓零代号残留扫描、`cargo fmt`、`cargo clippy`、`xdr-proto` 特性矩阵、全 Workspace 单测、`arbitrary-exec` 回归测试、BPF-LSM Clang 编译与 `openspec validate --all`。
