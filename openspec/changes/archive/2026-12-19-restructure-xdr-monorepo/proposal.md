# SkyXDR XDR Monorepo 分层重组、共享协议底座抽离与双上行拓扑支持

## Why

当前 `skyxdr` 仓库以单包平铺形式承载主机层探针 `skyxdr-agent`，随着 XDR 能力向主机层、应用层（多语言 RASP、API/WAF/Wasm 网关插件、eBPF uprobe 应用层可观测与阻断）、容器/云原生层以及独立的探针控制面 `master` 平台演进，原有布局暴露出三项结构性限制：

1. **缺乏按防护域与控制面解耦的 Monorepo 拓扑**：主机探针代码占据仓库根目录，无法清晰容纳多语言应用层、云原生层与 `master` 控制面节点的协同演进。
2. **线级协议、Ed25519 签名与 mTLS 逻辑耦合在主机探针内部**：`proto/agent.proto` 编译、`SignedCommand` 信封验签、发布包验签以及 fail-closed mTLS 连接器均内嵌于主机探针二进制中，后续 Rust 应用层探针与 `master` 节点无法直接复用同一协议与安全底座。
3. **缺少显式的“直连上报（`direct`）vs 经 Master 节点管控汇聚（`master`）”拓扑声明与健康可观测性**：准入与运行期健康快照尚未区分探针是直连上游 XDR 平台还是接入 `skyxdr` Master 节点，也未将双模式下的端到端 TOFU 签名零信任不变量固化为行为契约。

## What Changes

1. **根虚拟 Cargo Workspace 与按防护域分层布局**：
   - 将根 `Cargo.toml` 升级为虚拟 Workspace（`resolver = "3"`），集中管理 `[workspace.package]` 与 `[workspace.dependencies]`（严格保留纯 Rust 零 C 运行时依赖组合）。
   - 将主机层单探针底座（`src/`、`lsm/`、`ebpf/`、`deploy/`、`build.rs`）整体归位至 `host/agent/`，保留 `skyxdr-agent` 与 `skyxdr-tray` 双二进制及独立 `host/agent/ebpf` 排除项；不提前创建空壳占位目录。
   - 顶层保留跨语言权威线协议源 `proto/agent.proto`、统一架构/协议文档 `docs/` 与 OpenSpec 规格治理 `openspec/`。
2. **抽离跨层共享底座 `crates/skyxdr-proto`**：
   - 统一封装 `proto/agent.proto` 编译（内置跨平台 vendored `protoc_bin`），提供 `client` / `server` / `tls` 特性门控（默认全开；`--no-default-features` 仅产出纯 `prost` 消息与 Ed25519 签名）。
   - 抽离 `skyxdr_proto::signing`（`open` / `seal` 指令信封与 `verify_release` / `sign_release` 发布包签名）、`skyxdr_proto::tls`（strict fail-closed mTLS gRPC 通道构建器）与 `skyxdr_proto::topology`（`UpstreamMode`）。
3. **支持 `direct` 与 `master` 双上行连接拓扑**：
   - 新增 `SKYXDR_UPSTREAM_MODE`（`direct` | `master`，默认 `direct`，非法值 fail-fast 拒绝启动），两种模式复用同一 `SKYXDR_SERVER` 与 `skyxdr.agent.v1.AgentService` 协议，并保持端到端 TOFU Ed25519 签名验签不降级。
   - `host/agent/src/enroll.rs`（`enroll-apply`）支持可选 `upstream_mode` 字段写入 `agent.env`；`host/agent/src/health.rs` 在健康快照 JSON 中新增 `upstreamMode` 字段上报。
4. **同步全仓规格与工程指南**：
   - 更新 `AGENTS.md`（修正遗留的三能力面与 `tetragon_companion` 描述，升级为 Monorepo 四域治理与 Workspace 验证门禁）、`openspec/config.yaml`、`openspec/specs/*/design.md`、`docs/protocol.md`、`README.md`，并新增 `docs/architecture.md` 与 `host/agent/README.md`。

## Capabilities

- **Modified Capabilities**:
  - `control-and-delivery`: 新增探针直连（`direct`）与经 Master 节点管控汇聚（`master`）的双上行连接模式契约，并将跨层共享的协议、签名与 mTLS 边界记录至设计文档。

## Impact

- **开发与构建命令**：根级 `cargo test --workspace --all-targets` 与 `cargo clippy --workspace --all-targets -- -D warnings` 统一校验全仓 Rust 成员；针对主机探针的特性构建使用 `-p skyxdr-agent --features ...`。
- **线级与行为兼容**：`proto/agent.proto` 零字段编号变更、零不兼容改动；原有 `enroll-apply` 未提供 `upstream_mode` 时生成字节级一致的 `agent.env`；默认运行期 `SKYXDR_UPSTREAM_MODE` 未设置时保持 `direct` 行为不变。

## Coupled Surfaces Audit

| 耦合面 | 影响评估与一致性处置 |
| --- | --- |
| **线级协议兼容性** | `proto/agent.proto` 路径、包名 `skyxdr.agent.v1` 及全部消息/字段编号保持 100% 不变；仅在 `HealthRequest.health_json` 中向后兼容追加 `upstreamMode` 字段。 |
| **密码学签名与安全边界** | `skyxdr-command-v1\0` 与 `skyxdr-agent-release-v1\0` 域前缀、TOFU 公钥钉扎及 24 小时最大 TTL 规则原样迁入 `crates/skyxdr-proto`，黄金跨语言签名测试向量完整保留；`master` 模式绝不跳过或弱化端到端签名验签。 |
| **跨平台（Linux / Windows / macOS）对称性** | `crates/skyxdr-proto` 与 `host/agent` 维持全纯 Rust 密码学与压缩栈（`rustls` + `ring` + `flate2/miniz_oxide` + vendored `protoc`），不引入任何外部 C 依赖。 |
| **内核 BPF 验证器复杂度与构建路径** | `host/agent/build.rs` 与 `host/agent/src/policy/abi.rs` 均基于 `CARGO_MANIFEST_DIR` 定位 `lsm/skyxdr_lsm.bpf.c` 与 `ebpf/`，CO-RE C 源码零语义改动且保留自动化 LLVM `clang -target bpfel -Werror` 回归测试。 |
| **离线降级与双模式切换** | `SKYXDR_UPSTREAM_MODE` 非法值在启动期与 `enroll-apply` 阶段即刻拒绝，不破坏已有身份；离线本地 Spool、开机零窗口 LSM 策略恢复及 `seen` 防重放表行为在两种模式下完全一致。 |
