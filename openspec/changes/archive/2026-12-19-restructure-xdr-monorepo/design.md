# SkyXDR Monorepo 重组与双上行拓扑架构设计

## 1. Monorepo 分层目录拓扑

```text
skyxdr/
├── Cargo.toml                 # 根虚拟 Cargo Workspace（resolver = "3"，统一版本与零 C 依赖约束）
├── proto/agent.proto          # 跨语言唯一权威线级协议源（Rust / Go / Java / Python / Node / Wasm）
├── crates/skyxdr-proto/       # 跨层共享 Rust 协议、Ed25519 签名信封、mTLS 连接器与上行拓扑底座
├── host/agent/                # 主机层防护域（skyxdr-agent + skyxdr-tray + lsm/ + ebpf/ + deploy/）
├── docs/                      # 全仓架构规范（architecture.md）与线级协议契约（protocol.md）
└── openspec/                  # 全仓唯一规格与设计真相源（四域能力面）
```

未来随实际立项演进的同级域目录规范（遵循零空壳原则，立项时创建）：
- `app/`：应用层防护（多语言 RASP 探针、API/WAF/Envoy/Nginx Wasm 插件、eBPF uprobe 无侵入应用层监控阻断）。
- `cloud/`：容器与 Kubernetes 云原生工作负载运行时防护。
- `master/`：探针控制面 Master 平台/汇聚管控节点（基于 `skyxdr-proto` 的 `AgentServiceServer` 承接探针接入、策略编排与事件转发）。

## 2. `crates/skyxdr-proto` 边界与 Feature 矩阵

| Feature | 启用内容 | 适用消费方 |
| --- | --- | --- |
| `--no-default-features` | 纯 `prost` 消息类型（`pb`）、`signing`（`open`/`seal`/`verify_release`/`sign_release`）、`topology`（`UpstreamMode`） | 轻量工具、FFI/Wasm 组件、离线验签器 |
| `client` | 生成 `AgentServiceClient`（依赖 `tonic` + `tonic-prost`） | 端侧 Rust 探针、Master 上行转发客户端 |
| `server` | 生成 `AgentService` trait 与 `AgentServiceServer` | `master/` 控制面平台、内存态集成测试 |
| `tls`（依赖 `client`） | 严格 fail-closed mTLS 通道构建器（`tls::connect`、`tls::endpoint_with_pem_files`） | 端侧探针与 Master 上行连接器 |
| `default` | `["client", "server", "tls"]` | Workspace 标准成员（`host/agent`、`master/*`） |

## 3. 双上行拓扑与核心安全不变量

1. **统一协议双模式接入**：探针通过 `SKYXDR_SERVER` 指定上行 gRPC 端点，通过 `SKYXDR_UPSTREAM_MODE`（`direct` | `master`，默认 `direct`）声明接入拓扑并在 `Health` 中上报 `upstreamMode`。
2. **控制面零信任不因 Master 中继而降级**：在 `master` 模式下，Master 节点作为传输汇聚与管控编排面接入探针；无论指令由 Master 持有离线授权密钥签发还是透传上游预签发的 `SignedCommand`，探针端始终只认可本机 TOFU 钉扎的 Ed25519 `command-signer` 公钥，杜绝未授权中继节点伪造指令或削弱内核 LSM 策略。
3. **非破坏性配置与严格失败**：未提供 `SKYXDR_UPSTREAM_MODE` 时默认 `direct`；提供未知值时启动与 `enroll-apply` 立即拒绝，防止静默误配。

## 4. 被拒方案对比

| 被拒方案 | 拒绝原因 |
| --- | --- |
| 预先创建空的 `app/`、`cloud/`、`master/` 占位目录或空 crate | 违反零空壳原则，增加无实际契约支撑的维护负担与构建噪声；改为在架构文档与 `AGENTS.md` 中固化目录边界，待各模块走 OpenSpec 立项时再落地。 |
| 为 `direct` 直连与 `master` 接入设计两套独立 gRPC 服务定义 | 会导致所有端侧探针维护双倍传输、重连与回执状态机；复用单一 `skyxdr.agent.v1.AgentService` 并在端到端密码学信封上保证零信任最简洁可靠。 |
| 将主机专用的 `spool`/`health`/`enroll` 强行提前抽入公共 crate | 当前 `health` 含主机 LSM 指标、`enroll` 绑定 `host:<hostname>` 与 `/etc/skyxdr/agent.env`，强行抽象会引入虚假通用层；等第二个 Rust 端侧组件落地后再按真实复用面抽离。 |
