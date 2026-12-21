# Change: 独立边界/旁路协议网关防护面重构与全仓 Owner 架构红线治理

## Why

在真实 Kubernetes（含 K3s）与遗留闭源应用（PHP-FPM / Nginx / MariaDB）联调过程中暴露出四类高危架构偏移与工程缺口，必须从根源重构而非打局部补丁：

1. **进程外代理错置进进程内 RASP 且存在零信任与误报回归**：将 HTTP / FastCGI / MySQL 进程外反向代理直接塞入 `planes/app/rasp-go/cmd/` 并手写降级版控制循环，引入了四大风险——（a）未验签直接采信外层 `HttpEnrollResponse.workload_isolated` 明文改变安全隔离态；（b）把含单引号的任意 HTTP 表单/查询参数拼接进伪造 SQL 模板导致正常业务输入（如 `O'Reilly` / `Don't`）大规模 `403` 误杀；（c）手写控制循环缺失 TUF-lite 信任轮换持久化、缺失落盘二阶段回执、忽略 OTLP `partialSuccess`、盲信 `X-Forwarded-For` 首跳且存在 FastCGI `FCGI_KEEP_CONN`/64 KiB 截断与 MySQL `CLIENT_COMPRESS`/`CLIENT_SSL`/>4 MiB 直通绕过；（d）生产默认路径与部分测试夹具残留历史临时代号。
2. **Tier 1 纯算法网络引擎被硬编码测试集群端口与内网一刀切豁免致盲**：在 `crates/xdr-netsec-engine` 中硬编码 `8443` / `6443` / `8102` / `4317` / `4318` / `8444..8446` 并屏蔽全部 RFC1918/CGNAT/ULA 内网东西向加密信标，且 `ndr-sensor` 按硬编码端口全网卡丢包并将网桥网关 `/32` 自动加入全局 `hypervision_allowlist_cidrs`，导致 `:8443` 常见 C2、K8s API（`:6443`）攻击与内网横向跳板信标永久漏检。
3. **BPF-LSM `bpf_loop` 演进后内核↔仿真器语义分叉与 ELF 调用图校验失效**：`xdr_lsm.bpf.c` 为满足 Linux 5.17+ Verifier 复杂度将子句/字符串循环迁移至 `bpf_loop`，但 `lsm_bprm_committed_creds` 漏迁、隐藏在 `inContainer` 内的 `parent_in_container` 逻辑未同步至 `xdr-lsm-policy` 仿真器破坏 1:1 契约，且 `xdr-agent` 的 ELF 调用图门禁测试仅解析 `R_BPF_64_32` 直接调用、遗漏 `bpf_loop` 的 `R_BPF_64_64`（`BPF_PSEUDO_FUNC`）回调边导致安全门禁报错且可能漏检 `lsm.s/*` 引用 `NET_SETS_*`。
4. **跨探针环境变量解析分散造成控制面/数据面身份分裂**：`XDR_HOSTNAME` 在 4 个组件复制粘贴且无清洗与长度上限，主机探针 `delivery.rs`/`main.rs` 与 `xdr-appsec-ffi` 未统一调用导致注册与 OTLP `host.name` 脑裂；同时需要落地 `XDR_TRUSTED_PROXIES` 权威纯 Rust 从右向左反代理剥离器以支撑 `AGENTS.md` §1.5 的可信源 IP 提取。

## What Changes

1. **新增第 8 个正交能力面 `gateway-wire-protection`（`planes/gateway/guard` / Crate `xdr-gateway-guard`，纯 Rust `#![forbid(unsafe_code)]`）并彻底移除错置目录 `planes/app/rasp-go/cmd/xdr-app-guard/`**：
   - 将进程外 HTTP / FastCGI / MySQL 协议网关从 `planes/app/rasp-go` 迁出并重构为 Tier 2 独立能力面 `planes/gateway/guard`（Workspace 第 14 个成员 crate），直接复用 Tier 1 `xdr-proto` + `xdr-appsec-engine` + `xdr-appsec-ffi`（完整 3×3 `grpc`/`https-json`/`static` × `otlp-grpc`/`otlp-http`/`jsonl` × `direct`/`master`、严格 mTLS、TUF-lite 轮换持久化、落盘二阶段回执、60s 突发折叠与严格 DSSE 签名 `SET_WORKLOAD_ISOLATION`）。
   - HTTP/FastCGI 模式仅执行诚实的入口线性 DFA 虚拟补丁（`OCSF 6003`）与真实 URI 路径遍历校验（绝不拼假 SQL/Shell），覆盖 `POST`/`PUT`/`PATCH` 有界请求体解析（超限在阻断模式下返回 `413` 防填充绕过）、多请求 `FCGI_KEEP_CONN` 全循环检测、并发与超时上限以及基于 `XDR_TRUSTED_PROXIES` 的从右向左源 IP 核验（未配信任链时诚实降级 `L0` 上报 `degraded`）。
   - MySQL 线协议模式在握手协商中主动剥离 `CLIENT_COMPRESS`/`CLIENT_ZSTD_COMPRESSION_ALGORITHM` 并拒绝 `CLIENT_SSL` 升级（防止连接变黑箱绕过检测），对超过有界上限的超大包在阻断模式下返回 MySQL `ERR_Packet`（`#1153`）而非原文透传，并对真实 `COM_QUERY`/`COM_STMT_PREPARE` 运行 `SqlDialect::MySql` 词法检测（`OCSF 6002`）与 `traceparent` 关联。
2. **Tier 1 权威基础设施统一（`crates/xdr-proto`、`crates/xdr-appsec-ffi`、`crates/xdr-spool`、`master/server`）**：
   - 在 `crates/xdr-proto/src/topology.rs` 沉淀 `--no-default-features` + `wasm32` 兼容的 `sanitize_hostname` / `resolve_effective_hostname`（`XDR_HOSTNAME`）与 `TrustedProxyExtractor` / `IpTrust`（`XDR_TRUSTED_PROXIES`），在 `ResourceMeta` 新增 `extra_attributes` 并在 `RaspConfig` 新增 `labels` 透传至控制面注册与 OTLP 资源属性；主机、NDR、AppSec FFI、Gateway 与 Master 全部统一调用。
   - 保持 `master/server/src/rollout.rs` 将 `POLICY_KIND_AGENT_CONFIG` 灰度分母收窄至 `Host | Cloud | Unspecified`；全仓清零所有历史临时代号默认路径与测试夹具。
3. **内核 LSM 1:1 契约补齐与 BPF 调用图门禁升级（`crates/xdr-lsm-policy`、`planes/host/**`）**：
   - 复用 `KernelClause` 偏移 `34` 填充字节新增显式声明式 `parent_container_filter`（JSON `parentInContainer` / `parent_in_container`，保持 `584` 字节 ABI 零变化），同步落地于 `xdr-lsm-policy` 编译器/1:1 仿真器与 `xdr_lsm.bpf.c`，移除 `inContainer` 内的隐式特殊分支。
   - 将 `lsm_bprm_committed_creds` 迁移至 `bpf_loop`，将 `args_contains_step` 循环上界收紧至 `(limit + 1) * plen`，加固 `PATH_SETS` NUL 终止不变量，并升级 `planes/host/agent/src/policy/mod.rs` 的 ELF 调用图测试同时追踪 `R_BPF_64_32` 直接调用与 `R_BPF_64_64`（`BPF_PSEUDO_FUNC`）`bpf_loop` 回调边。
4. **网络 NDR 精确端点排除与防检测致盲重构（`crates/xdr-netsec-engine`、`planes/network/ndr-sensor`）**：
   - 从 Tier 1 `xdr-netsec-engine` 移除硬编码端口（`8443`/`6443`/`8102`/`4317`/`4318`/`8444..8446`）、`observe_whisper` 对 `src_port` 的排除及一刀切 RFC1918/CGNAT 内网豁免；新增声明式策略字段 `NetSecPolicy.beacon_exclude_endpoints`（精确 `(ip, port)` 二元组），保留 TCP TLS/SSH 分类确认门控（`cross_flow_beacon_counted`）防纯明文 SYN 误报。
   - 重构 `ndr-sensor` `SelfTrafficFilter` 仅过滤实际配置的 `control_endpoint`/`otlp_endpoint` 精确 `(ip, port)` 二元组（移除硬编码端口与网桥 `/32` 注入 `hypervision_allowlist_cidrs`），并将该精确二元组同步注入 `PolicyManager` 的 `beacon_exclude_endpoints`。

## Capabilities

- **Added**: `gateway-wire-protection`
- **Modified**: `control-and-delivery`, `kernel-lsm-policy`, `network-intrusion-detection`

## Impact

- 涉及 `Cargo.toml`、`crates/{xdr-proto,xdr-spool,xdr-lsm-policy,xdr-netsec-engine,xdr-appsec-ffi}`、`planes/host/**`、`planes/network/ndr-sensor/**`、`planes/gateway/guard/**`（新建）、`planes/app/rasp-go/cmd/xdr-app-guard/`（删除）、`master/server/src/{northbound.rs,rollout.rs}`、`AGENTS.md`、`openspec/config.yaml`、`docs/{architecture.md,protocol.md,research/08-adversarial-reviews-and-remediations.md}`。

## Coupled Surfaces Audit

| 关联面 | 影响核对 |
| --- | --- |
| 协议兼容性（`proto/**`） | 零 wire 字段号破坏：`gateway-wire-protection` 复用现有 `PROBE_LAYER_APPLICATION`、`OCSF 6002/6003`、`APPLY_APP_POLICY`、`SET_WORKLOAD_ISOLATION` 与标准 OTLP/HTTPS-JSON/gRPC 通道；`ResourceMeta.extra_attributes` 跳过核心保留键防止覆盖。 |
| C/Rust 内核 ABI（`xdr-lsm-policy` ↔ `xdr_lsm.bpf.c`） | 复用 `KernelClause` 偏移 `34` 字节为 `parent_container_filter`（偏移 `35` 保留 `_pad0: u8`），结构体总长严格保持 `584` 字节、8 字节对齐，旧策略缺省为 `0`（`FILTER_ANY`）100% 向后兼容；`TASK_PARENT_BIN` 同步记录 `parent_in_container` 快照防双 fork 逃逸。 |
| 四层单向依赖与零跨面耦合 | `planes/gateway/guard` 严格位于 Tier 2，仅依赖 Tier 1 库（`xdr-proto`/`xdr-appsec-engine`/`xdr-appsec-ffi`），与 `planes/host`/`planes/app`/`planes/network` 零交叉依赖。 |
| 许可证与中性命名红线 | 全量新增代码 `#![forbid(unsafe_code)]`、Apache-2.0 纯 Rust 依赖树（零 GPL/AGPL/FoxIO 1.1），彻底清除所有历史临时代号与非中性默认路径。 |
| 多语言产物一致性 | 因更新了 `crates/xdr-proto` 与 `crates/xdr-appsec-ffi`，Wave 3 必须按隔离目录重新构建 `.dylib`、`target/node-addon/xdr_rasp.node` 与 `xdr_appsec_ffi.wasm` 并跑通四语言 RASP 全量测试。 |
