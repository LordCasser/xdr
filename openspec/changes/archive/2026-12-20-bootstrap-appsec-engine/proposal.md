# Change Proposal: 构建纯 Rust 多方言/字节码判定内核、统一双向 TLV 开放协议底座与四语言深度进程内 RASP

## Why

完成 Layer 1（开放数据/控制协议与 CNCF DSSE + TUF-lite 零信任底座）与 Layer 2（主机面正交双 CO-RE C 内核引擎、Conntrack NAT、Windows `4624 LogonId` 桥接与容器 `openat2` 取证）后，主机内核层虽不可绕过，但天然盲于 L7 应用运行时语义：内核无法区分参数化 SQL 与字符串拼接注入，无法观测 JVM `ObjectInputStream` 反序列化继承链、SpEL/OGNL 表达式反射调用栈或无磁盘 `CodeSource` 动态内存马，也无法识别 Python `Pickle` 操作码、Jinja2 SSTI 与 Node.js V8 `Object.prototype` 原型链污染；同时在承载高并发协程/虚拟线程的业务进程内，内核级 `SIGKILL` 会误杀所有正常并发请求。

为在 `planes/app/` 落地生产级、**架构干净且零跨面耦合**的多语言进程内 RASP，本变更确立三项核心原则：
1. **严格跨面解耦，零私有 `host/agent` IPC 耦合**：应用层探针绝不侵入 `planes/host/agent` 增设私有 Unix Socket / Named Pipe 中继；每个语言探针直接复用 Layer 1 的开放数据面（`otlp-http` / `otlp-grpc` / `jsonl`）与三模开放控制面（`static` / `https-json` / `grpc` + CNCF DSSE v1 + TUF-lite），可在容器、K8s 与 Serverless 环境中零宿主依赖独立部署，跨面关联仅凭 W3C `trace_id`/`span_id` 与五元组自然拼合。
2. **三层清晰分工，拒绝“削足适履的纯薄胶水”**：
   - **共性语法与二进制解剖下沉纯 Rust 内核（`crates/xdr-appsec-engine`）**：多方言 SQL 词法 + 请求输入污点边界对齐（含 `ORDER BY` 槽位）、Shell 与 `argv[]` 参数注入、双层解码路径穿越与 Zip-Slip、Post-DNS 真实 IP SSRF/IMDS、线性时间有界 DFA 虚拟补丁，以及纯字节流解剖器（JVM `0xCAFEBABE` `.class` 常量池/内存马扫描器与 Python `Pickle` VM 操作码扫描器），统一受 `#![forbid(unsafe_code)]` 与确定性 `Fuel` 步数预算保护；
   - **统一跨语言运行时与零 JSON 紧凑二进制 TLV ABI（`crates/xdr-appsec-ffi`）**：单 Crate 同时产出原生 `cdylib`（导出 7 类扁平 C-ABI + 纯 Rust 零头文件 JNI + 可选特性门控 Node-API v8）与 `--no-default-features` `wasm32-unknown-unknown` 产物（内置 DSSE Ed25519 验签，供 Go `wazero` Interpreter 零 CGO / 零 `PROT_EXEC` 运行），统一承担 `ArcSwap` 策略热切换、工作负载熔断、60s 突发折叠去重、`RUNTIME_CLASS_DUMP` 64 MiB 有界暂存/预签名 `PUT` 直传与开放协议传输；
   - **四语言原生 VM 深度语义探针（`planes/app/rasp-{python,go,java,node}`）**：四个语言货架保持完全同构的四段式工程骨架（`context/` + `sinks_common/` + `detectors_vm/` + `bridge/`），但在 `detectors_vm/` 中深扎各自 VM 原生对象图、反射继承链、实时调用栈与原型链，绝不把语言专属攻击面强行简化为字符串正则。
3. **正交范围纪律**：独立网关 WAF、AI/MCP 会话级护栏与无侵入 TLS `uprobe` 旁路观测归入后续独立立项层演进，本变更不引入半成品 WAF/MCP 策略字段，也不创建空壳目录。

## What Changes

1. **增量演进跨语言线协议（`proto/xdr/agent/v1/agent.proto`）与 `crates/xdr-proto`**：
   - 新增 `ProbeLayer`（`HOST` / `APPLICATION` / `NETWORK` / `CLOUD`）与 `RegisterRequest` 分层运行时元数据（`probe_layer`、`runtime_kind`、`runtime_version`、`app_name`、`labels`）；
   - 新增 `CommandKind::APPLY_APP_POLICY = 20`、`CommandKind::SET_WORKLOAD_ISOLATION = 21` 与 `ArtifactSourceKind::ARTIFACT_SOURCE_KIND_RUNTIME_CLASS_DUMP = 4`（`ArtifactRequest.artifact_id = 11`），并在 `RegisterResponse`、`Command`、`CommandResult` 及 `HttpEnroll*` DTO 中补充对应向后兼容可选字段；
   - 在 `crates/xdr-proto` 新增 `POLICY_KIND_APP = "app_policy"` 及 OpenC2 目标 `XdrAppPolicy` / `XdrWorkload` / `OpenC2ArtifactSourceKind::RuntimeClassDump`。
2. **构建纯 Rust 零 `unsafe` 多方言与字节码应用判定内核（`crates/xdr-appsec-engine`）**：
   - `#![forbid(unsafe_code)]`，同时兼容原生与 `wasm32-unknown-unknown`；
   - 实现声明式 `AppSecPolicy`（三档模式 `observe_only` / `compatible` / `enforcing`、Fuel 预算、Sink 开关、白名单豁免、虚拟补丁与四语言专属策略段）、零 JSON 双向紧凑二进制 TLV 编解码（`EvalLexicalSink` 与 `ReportVmDetection` -> 64 字节 `VerdictWire`）、五大通用与二进制词法分析器（多方言 SQL、Shell/参数、Path/Zip-Slip、Post-DNS SSRF/IMDS、JVM `.class`、Python `Pickle`、多运行时反序列化/JNDI）及 `aho-corasick` + `regex-automata` 有界 DFA 规则引擎。
3. **构建统一跨语言运行时与双产物 ABI 底座（`crates/xdr-appsec-ffi`）**：
   - 同时构建原生动态库（C-ABI + 纯 Rust 零头文件 JNI + 特性门控 `node-napi` Node-API v8）与 `wasm32-unknown-unknown` 引擎模块（内置 DSSE 验签），全部 FFI 边界由 `catch_unwind` 保护；
   - 实现 `ArcSwap` 无锁策略热更、单调 `app_policy_version` 防回滚、工作负载熔断开关、60s 突发折叠环、`RUNTIME_CLASS_DUMP` 64 MiB 有界暂存/预签名 `PUT` 与独立开放协议后台传输器（`otlp-http` / `otlp-grpc` / `jsonl` + `static` / `https-json` / `grpc`）。
4. **落地四门语言深度进程内 RASP 货架（`planes/app/rasp-{python,go,java,node}`）**：
   - `planes/app/rasp-python`：`ctypes` 桥接、`contextvars` WSGI/ASGI、DB-API/subprocess/open/socket 通用钩子，以及 `Unpickler.find_class`+Opcode 扫描、`yaml.load`、请求期 `eval`/`exec`/Jinja2 SSTI、运行期路由内存马、XXE 与 PEP 578 审计钩子；
   - `planes/app/rasp-go`：100% `CGO_ENABLED=0`，`//go:embed` `xdr_appsec_ffi.wasm` 运行于 `wazero` Interpreter（零 `PROT_EXEC` JIT 页），纯 Go O(1) 常量快路径、`net/http`/`database/sql`/`os/exec`/`os.OpenFile` 包装、`net.Dialer.Control` 建连前真实 IP SSRF 拦截、`archive/zip` & `tar` Zip-Slip 拦截与 `cmd/xdr-go-weaver`（`-toolexec` AST 编译期常量证明织入器）；
   - `planes/app/rasp-java`：Maven 多模块（`rasp-bootstrap-spy` + `rasp-agent`，OW2 ASM 9.7.1 兼容 JDK 8–23+ 字节码），纯 Rust JNI 零锁桥接、虚拟线程友好上下文、JDBC/ProcessBuilder/File/Socket 钩子，以及 `ObjectInputStream` 类继承链+`StackWalker` 调用栈反序列化检测、JNDI 远程 codebase 与本地 `BeanFactory`/`ELProcessor` 拦截、SpEL/OGNL 表达式栈帧联动反射拦截、无 `CodeSource` 动态 `.class` 字节码解剖+转储+运行时 Servlet/Filter/Spring 路由内存马拦截与 XML 工厂 XXE 自动加固；
   - `planes/app/rasp-node`：Node 18–22+ ESM（`module.register()` + `diagnostics_channel`）与 CJS 双兼容、`AsyncLocalStorage`、Node-API v8 原生插件、`pg`/`mysql2`/`sqlite`/`child_process`/`fs`/`net.Socket` 钩子，以及 V8 **原型链污染**（入站 `__proto__`/`constructor.prototype` 扫描 + `Object.prototype` 高危 Gadget 属性哨兵）、请求期 `vm`/`Function` 执行拦截与运行期 Express/Koa/Fastify 中间件栈内存马检测。

## Capabilities

- **New Capabilities**:
  - `app-runtime-protection`: 跨运行面多方言/字节码确定性判定引擎、双向紧凑 TLV 裁决协议、确定性 Fuel 预算与 Fail-Open 熔断、三档防护模式与工作负载入口熔断、四语言深度 VM 原生语义检测器及独立开放协议双模安全传输。
- **Modified Capabilities**:
  - `control-and-delivery`: 支持分层探针身份元数据（`ProbeLayer`）注册、经 CNCF DSSE v1 签名的 `APPLY_APP_POLICY` 独立版本轴单调热收敛（`policy_kind="app_policy"`）及 `SET_WORKLOAD_ISOLATION` 应用工作负载熔断指令。
  - `response-and-forensics`: 扩展 `ARTIFACT_SOURCE_KIND_RUNTIME_CLASS_DUMP`（`artifact_id`）应用层运行时动态类字节码/脚本快照有界暂存与带外预签名定长 `PUT` 取证闭环。

## Impact

- **协议与共享底座**：`proto/xdr/agent/v1/agent.proto`、`crates/xdr-proto`、`crates/xdr-appsec-engine`、`crates/xdr-appsec-ffi`、根 `Cargo.toml`。
- **应用防护面**：新增 `planes/app/README.md`、`planes/app/rasp-python`、`planes/app/rasp-go`、`planes/app/rasp-java`、`planes/app/rasp-node`。
- **主机防护面**：仅在 `planes/host/agent/src/respond/{mod.rs, common/artifact.rs}` 为新增应用枚举值补充明确的 `Unsupported` 分支，**零私有 IPC、零运行期耦合**。
- **文档与规格**：`docs/protocol.md`、`docs/architecture.md`、`README.md`、`AGENTS.md`、`openspec/specs/`。
- **破坏性变更**：无。全部 Protobuf 与 JSON DTO 均为向后兼容增量字段与新枚举值。

## Coupled Surfaces Audit

| 耦合面 | 影响评估与一致性处置 |
| --- | --- |
| **线级协议与主机向后兼容性** | 仅增量追加枚举与可选字段（`CommandKind` 20–21、`ArtifactSourceKind` 4、`ArtifactRequest` 11、`RegisterRequest` 7–11、`RegisterResponse` 14–15、`Command` 18–20、`CommandResult` 13–15）；`xdr-agent` 对应用专属指令与 `RUNTIME_CLASS_DUMP` 返回明确 `Unsupported`，不破坏主机端既有行为。 |
| **零信任 DSSE + TUF-lite 密码学边界** | `APPLY_APP_POLICY` 与 `SET_WORKLOAD_ISOLATION` 完全复用 `application/vnd.xdr.openc2-command.v1+json` 与 `application/vnd.xdr.policy-bundle.v1+json`（`policy_kind = "app_policy"`）DSSE v1 Ed25519 验签，原生库与 `wasm32` 产物共享 `crates/xdr-proto` 同一套纯 Rust `ed25519-dalek` 验签状态机，绝不信任未签名策略或回滚旧版本。 |
| **跨面零耦合与防自锁** | `planes/app` 与 `planes/host` 零代码与运行期耦合；`rasp-go` 采用 `wazero` Interpreter 模式（零 `PROT_EXEC` JIT 页），与同机主机面 `BPF-LSM` `file_mprotect` 强制拦截完全无自锁冲突。 |
| **纯 Rust 零 C 工具链与 Workspace 门禁安全** | `crates/xdr-appsec-engine` 强制 `#![forbid(unsafe_code)]` 且原生兼容 `wasm32-unknown-unknown`；`crates/xdr-appsec-ffi` 默认特性（C-ABI + 纯 Rust 零头文件 JNI）无任何外部 C/Python/Node/JDK 链接依赖，`cargo test --workspace` 原生畅通；Node-API v8 导出置于显式 `node-napi` 特性门控下。 |
| **业务可用性与 Fail-Open 红线** | 全部 FFI 边界由 `catch_unwind` 兜底绝不向宿主 VM 传播 Rust Panic；单次词法/字节码/DFA 判定受确定性 `Fuel` 步数硬约束，超预算立即 `FailOpen` 放行并标记健康度 `degraded`；JVM 虚拟线程下热路径零 `synchronized`、零同步磁盘/网络 I/O。 |
