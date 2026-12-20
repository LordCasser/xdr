# 全仓去项目代号并收敛至中性 XDR 命名体系

## Why

当前代码库中的环境变量（`SKYXDR_*`）、Crate 与二进制名（`skyxdr-proto` / `skyxdr-agent` / `skyxdr-tray`）、Protobuf 包名（`skyxdr.agent.v1`）、签名域前缀、Spool 魔数（`SKYXSPL1`）及默认系统安装路径与外部平台指代均绑定了临时代号 `SKYXDR` / `skyxdr` / `skynet`。随着 XDR Monorepo 独立演进及后续项目正式定名，任何代号耦合都会在环境变量、代码标识符、线协议与运维部署配置上制造不必要的重命名债务。

## What Changes

1. **环境变量全面脱敏为 `XDR_*`**：`XDR_SERVER`、`XDR_UPSTREAM_MODE`、`XDR_CA`、`XDR_CERT`、`XDR_KEY`、`XDR_ARTIFACT_CA`、`XDR_STATE_DIR`、`XDR_SPOOL_MAX_BYTES`、`XDR_RELEASE_PUBKEY`、`XDR_ALLOW_EXEC`、`XDR_COMMAND_ID` 与测试环境变量 `XDR_TEST_*`，同时将 `host/agent/src/policy/mod.rs` 原本不一致的 `SKYXDR_TLS_*` 同步对齐修复为 `XDR_KEY` / `XDR_CERT` / `XDR_CA`。
2. **Crate、二进制、内核文件与线协议包中性化**：
   - `crates/skyxdr-proto` -> `crates/xdr-proto`（`xdr_proto`）；
   - `skyxdr-agent` / `skyxdr-tray` / `skyxdr-agent-ebpf` (`skyxdr-ebpf`) -> `xdr-agent` / `xdr-tray` / `xdr-agent-ebpf` (`xdr-ebpf`)；
   - `host/agent/lsm/skyxdr_lsm.bpf.c` (`skyxdr_lsm.bpf.o`) -> `host/agent/lsm/xdr_lsm.bpf.c` (`xdr_lsm.bpf.o`)；
   - `proto/agent.proto` 改为 `package xdr.agent.v1;` 与 `option go_package = "xdr/pkg/proto/agent/v1;agentv1";`。
3. **密码学签名域与 Spool 魔数中性化**：
   - 指令签名域前缀 `b"xdr-command-v1\0"`、发布包签名域前缀 `b"xdr-agent-release-v1\0"`，并更新对应 Ed25519 黄金确定性测试向量；
   - 本地 Spool 8 字节魔数更新为 `b"XDRSPLV1"`（严格保持 8 字节等长，保持 `HEADER_V1 = 41` 字节布局不变）。
4. **系统默认路径、防火墙/ETW/计划任务资源及全部现存规格与文档中性化**：Linux `/etc/xdr`、`/var/lib/xdr/agent`、`/run/xdr-agent.sock`、`xdr_isolation` / `xdr_block` / `xdr_container_isolation`；Windows `C:\ProgramData\XDR`、`\\.\pipe\xdr-agent`、`'XDR Block'`、`'XDR Agent'`、`XDR-{Process,Network,DNS}`；同步更新 `AGENTS.md`、`README.md`、`docs/` 与现存 `openspec/specs/`。

## Capabilities

- **Modified Capabilities**:
  - `control-and-delivery`: 将 mTLS、上行模式、签名域前缀、Spool 魔数与发布公钥环境变量全面收敛至 `XDR_*` / `xdr-*` / `XDRSPLV1`。
  - `response-and-forensics`: 将主机隔离防火墙表名、共享 BPF-LSM 实例名与 `EXEC` 环境变量全面收敛至 `xdr_*` / `XDR_ALLOW_EXEC`。
  - `kernel-lsm-policy`: 将探针内核自保护场景中的可执行程序引用更新为 `xdr-agent`。

## Impact

- 线协议包名、Ed25519 签名域、环境变量与系统路径同步切换为中性 `xdr` / `XDR_*` 命名（项目尚处于未发布初始化阶段，遵循零历史包袱原则，不保留旧代号双写别名）。
- 历史只读归档目录 `openspec/changes/archive/` 保持原状不篡改。

## Coupled Surfaces Audit

| 耦合面 | 影响评估与一致性处置 |
| --- | --- |
| **线级协议与密码学边界** | `proto/agent.proto`、`crates/xdr-proto`、`host/agent` 同步切换至 `xdr.agent.v1`、`xdr-command-v1\0` 与 `xdr-agent-release-v1\0`，黄金 Ed25519 确定性测试向量同步验证。 |
| **Spool 二进制格式边界** | `MAGIC` 由 `b"SKYXSPL1"` 更新为等长 8 字节 `b"XDRSPLV1"`，头长 `HEADER_V1` 与压缩/校验语义完全不变。 |
| **安全边界修复** | `host/agent/src/policy/mod.rs` 受保护证书文件路径收集与 `enroll.rs` / `tls.rs` 统一使用 `XDR_KEY` / `XDR_CERT` / `XDR_CA`，消除历史环境变量名偏差。 |
| **跨平台与 BPF 构建对称性** | Linux / Windows 路径、卸载脚本、托盘 IPC 端点与 `host/agent/lsm/xdr_lsm.bpf.c` 编译路径同步更新并经全套单测与 LLVM `clang -target bpfel -Werror` 校验。 |
| **离线降级与双模式行为** | 仅变更命名与环境变量前缀，`direct` / `master` 双上行拓扑、开机零窗口策略恢复与 85%/15% Spool 预留逻辑保持 100% 一致。 |
