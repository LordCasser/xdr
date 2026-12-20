# 重设计 XDR 四层分层 Monorepo 架构（支撑主机层、应用层、网络层、云原生层与控制面）

## Why

前期初步归位将原单包探针迁入 `host/agent/` 并仅抽离了 `crates/xdr-proto`，仓库仍存在四项明显的结构整洁度与分层边界问题，难以平滑承载即将落地的**应用层防护（RASP / Proxy-Wasm / uprobe）**、**网络层防护（XDP / DPI）**、**云原生层**及**控制汇聚面（`master/`）**：

1. **跨面共享能力锁死在主机探针巨石包内**：分级优先级队列、`85%/15%` 高危预留压缩磁盘缓存（`Spool`）、防时钟回拨幂等回执簿（`Receipts`）、防 TOCTOU 安全路径底座（`safepath`）以及声明式 LSM 策略编译仿真引擎仍耦合在 4.3 万行的 `host/agent` 单包内，无法被其他防护面与 `master/` 服务端复用。
2. **特权后台守护进程混入桌面 GUI 依赖**：桌面托盘 `xdr-tray` 寄生在 `host/agent/src/tray/` 内并通过 `#[path = "../status_proto.rs"]` 跨目录引入，迫使根权限守护进程背负 `ksni`、`zbus`、`Win32_UI_Shell`、`Win32_Graphics_Gdi` 等图形与桌面总线依赖。
3. **顶层缺少清晰的纵向分层与横向多防护面归口**：技术目录（`crates/`）与单一业务域（`host/`）平铺混放，且 `proto/agent.proto` 平铺在根目录不利于多防护面（`agent` / `app` / `network` / `master`）多语言协议扩展；`host/agent/src/` 根下 14 个散装文件、`collector/` 36 个跨平台文件与分裂的 `lsm/` + `ebpf/` 目录缺乏清晰子层。
4. **待实施提案路径需与目标四层结构统一对齐**：`openspec/changes/` 中已有的应用层、内核深化与密钥轮换 3 份待办提案需与新架构路径同步，避免后续实施返工。

## What Changes

1. **确立四层纵向单向依赖 + 多防护面横向对称的顶层骨架**：
   - `proto/`（Tier 0）：升级为标准多语言包路径 `proto/xdr/agent/v1/agent.proto`（预留 `proto/xdr/{app,network,master}/v1/` 扩展位）。
   - `crates/`（Tier 1 跨面共享底座 SDK，纯库无守护进程与 GUI 副作用）：在 `crates/xdr-proto` 基础上新增 `crates/xdr-spool`、`crates/xdr-safepath` 与 `crates/xdr-lsm-policy`（供主机探针与未来 `master` 服务端共用）。
   - `planes/`（Tier 2 端侧防护数据面，横向对称承载 `planes/host/` 及后续 `planes/app/`、`planes/network/`、`planes/cloud/`）：将主机防护面拆清为 5 个职责正交子模块——`planes/host/bpf/`（统一内核程序）、`planes/host/status-ipc/`（极简本机只读状态 IPC 库）、`planes/host/tray/`（独立桌面托盘 crate）、`planes/host/agent/`（纯后台零 GUI 依赖守护进程，内部归整为 `runtime/`、`policy/`、`collector/{common,linux,windows}/`、`respond/{common,linux,windows}/`）与 `planes/host/deploy/`。
   - `master/`（Tier 3 控制与汇聚面，与 `planes/` 对称，遵循零空壳原则按需立项创建）。
2. **明确特权守护进程与非特权桌面托盘的只读 IPC 隔离契约**：新增 `endpoint-telemetry` 规格条款，锁死特权守护进程零 GUI/桌面总线依赖与本机只读状态最小信息暴露边界。
3. **全仓文档与 3 份待办 OpenSpec 提案路径对齐**：更新 `docs/architecture.md`、`docs/protocol.md`、`AGENTS.md`、`README.md`、`planes/host/README.md`、`openspec/config.yaml`、四域 `openspec/specs/*/design.md` 及 `openspec/changes/` 下 3 份待办提案路径。

## Capabilities

- **Modified Capabilities**:
  - `endpoint-telemetry`: 新增特权守护进程与非特权桌面状态托盘的最小暴露只读 IPC 隔离行为契约。

## Impact

- 根虚拟 Cargo Workspace 扩展为 7 个单向无环成员 crate（`xdr-proto`、`xdr-spool`、`xdr-safepath`、`xdr-lsm-policy`、`xdr-host-status-ipc`、`xdr-agent`、`xdr-tray`），`planes/host/bpf/ebpf` 保持 `exclude`。
- 所有既有线级协议（`package xdr.agent.v1`）、环境变量（`XDR_*`）、Ed25519 签名域、Spool 格式（`XDRSPLV1`）与 204+ 项单元测试语义 100% 保持不变。

## Coupled Surfaces Audit

| 耦合面 | 影响评估与一致性处置 |
| --- | --- |
| **线级协议兼容性** | `proto/xdr/agent/v1/agent.proto` 仅调整文件路径与 `crates/xdr-proto/build.rs` 入口，包名 `xdr.agent.v1`、RPC 方法与全部字段编号零变更。 |
| **密码学与安全隔离边界** | `xdr-agent` 彻底剥离 `ksni`/`zbus` 及 Windows GUI 依赖，缩小特权进程攻击面；`xdr-safepath` 内置默认受保护状态与配置路径校验，防绕过语义完全等价。 |
| **跨平台（Linux / Windows / macOS）对称性** | `collector/` 与 `respond/` 按 `common/`、`linux/`、`windows/` 物理归整；`xdr-tray`、`xdr-safepath` 与 `xdr-agent` 各自精确声明平台条件依赖与 `windows-sys` features。 |
| **内核 BPF 构建与验证器边界** | 内核源码统一归口 `planes/host/bpf/{lsm,ebpf}`；`planes/host/agent/build.rs` 与 `crates/xdr-lsm-policy/src/abi.rs` 同步更新相对路径，CO-RE C 源码零语义改动。 |
| **离线降级与既有行为** | `xdr-spool` 保持 85%/15% 高危预留与防时钟回拨 `seen` 表；`xdr-lsm-policy` 保持防自锁编译与 1:1 仿真测试；零行为回归。 |
