# XDR 四层分层 Monorepo 架构设计

## 1. 四层纵向分层与单向依赖 DAG

- **Tier 0 契约层（`proto/`）**：跨语言权威 Protobuf 定义，遵循 `proto/xdr/<domain>/v1/*.proto` 标准路径，零语言绑定。
- **Tier 1 跨面共享核心库层（`crates/`）**：纯 Rust 无守护进程、无桌面 GUI 依赖的共享底座库，供所有防护数据面（`planes/*`）与控制面（`master/`）共同复用：
  - `xdr-proto`：线级消息与 gRPC 桩、Ed25519 域隔离签名、fail-closed mTLS、`UpstreamMode`。
  - `xdr-spool`（仅依赖 `xdr-proto` 纯消息特性）：分级双通道 `priority`、`85%/15%` 高危预留磁盘缓存 `spool`、防时钟回拨幂等回执簿 `receipts` 与 `ReceiptHealth`。
  - `xdr-safepath`（零内部依赖）：跨平台防 TOCTOU / 防符号链接与伪文件系统安全文件打开底座。
  - `xdr-lsm-policy`（仅依赖 `xdr-proto` 纯消息特性）：声明式 LSM 策略模型、防自锁编译器、内核 ABI 与 1:1 仿真器（无 `aya`/`tokio` 依赖，Master 可直接复用预校验策略）。
- **Tier 2 端侧防护数据面层（`planes/`）**：按安全纵深防御维度横向正交扩展：
  - `planes/host/`（已落地）：`bpf/` + `status-ipc/` + `tray/` + `agent/`（`runtime/`、`policy/`、`collector/{common,linux,windows}/`、`respond/{common,linux,windows}/`）+ `deploy/`。
  - `planes/app/`（按需立项）：应用层防护（`wasm-waf`、多语言 `rasp-*`、`uprobe`）。
  - `planes/network/`（按需立项）：网络层 NDR / 线速包过滤与旁路 DPI 传感器（`xdp-guard`、`dpi-sensor`）。
  - `planes/cloud/`（按需立项）：容器与 Kubernetes 云原生运行时防护。
- **Tier 3 控制与汇聚面层（`master/`）**：与 `planes/` 对称，按需立项落地统一管控与区域汇聚平台。

## 2. 依赖方向红线

1. 严禁 `crates/*` 反向依赖 `planes/*` 或 `master/*`。
2. 严禁 `planes/<A>` 直接依赖 `planes/<B>` 的内部代码；跨面协同统一经 `proto/` 契约、`crates/*` 底座或受控本地 IPC 协议完成。
3. 严禁后台特权守护进程（如 `planes/host/agent`）链接桌面 GUI 或会话总线库；桌面状态展示组件独立拆包并通过只读最小信息 IPC 协议（如 `planes/host/status-ipc`）通信。
