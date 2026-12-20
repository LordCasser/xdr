## 1. Tier 0 协议扩展与 `crates/xdr-proto` 开放控制面演进

- [x] 1.1 扩展 `proto/xdr/agent/v1/agent.proto`（`ProbeLayer`、`RegisterRequest` 运行时元数据、`CommandKind::APPLY_APP_POLICY = 20` / `SET_WORKLOAD_ISOLATION = 21`、`ArtifactSourceKind::RUNTIME_CLASS_DUMP = 4` 及对应增量字段）。
- [x] 1.2 扩展 `crates/xdr-proto` 支持 `POLICY_KIND_APP = "app_policy"`、OpenC2 目标 `XdrAppPolicy` / `XdrWorkload` / `RuntimeClassDump` 及 `HttpEnroll*` DTO，在 `planes/host/agent` 补齐新枚举的 `Unsupported` 分支，更新 `docs/protocol.md`。

## 2. Tier 1 纯 Rust 多方言/字节码安全判定内核（`crates/xdr-appsec-engine`）

- [x] 2.1 创建 `crates/xdr-appsec-engine`（`#![forbid(unsafe_code)]`，原生与 `wasm32-unknown-unknown` 双目标）：实现声明式 `AppSecPolicy`、确定性 `Fuel` 步数预算与零 JSON 双向紧凑二进制 TLV 协议（`EvalLexicalSink` / `ReportVmDetection` / `VerdictWire`）。
- [x] 2.2 实现多方言 SQL（含输入污点边界对齐与 `ORDER BY` 护栏）、Shell & `argv[]` 参数注入、双层解码路径穿越 & Zip-Slip、Post-DNS SSRF/IMDS、JVM `0xCAFEBABE` `.class` 常量池内存马扫描器、Python `Pickle` 操作码扫描器、多运行时反序列化/JNDI 及 `aho-corasick` + `regex-automata` 线性时间 DFA 虚拟补丁与完备单测。

## 3. Tier 1 统一跨语言运行时与双产物 ABI（`crates/xdr-appsec-ffi`）

- [x] 3.1 创建 `crates/xdr-appsec-ffi`（`rlib` + `cdylib`）：实现 `ArcSwap` 无锁策略热更、DSSE 验签与单调版本门禁、工作负载熔断、60s 突发折叠去重、`RUNTIME_CLASS_DUMP` 64 MiB 有界暂存/预签名 `PUT` 与独立开放协议传输（`otlp-http` / `otlp-grpc` / `jsonl` + `static` / `https-json` / `grpc`）。
- [x] 3.2 导出 `catch_unwind` 保护的扁平 C-ABI、纯 Rust 零头文件 JNI、特性门控 `node-napi` Node-API v8 与 `--no-default-features` `wasm32-unknown-unknown` 线性内存接口，完成原生动态库、`.wasm` 与 `.node` 三形态构建验证。

## 4. Tier 2 四语言深度进程内 RASP 货架（`planes/app/rasp-{python,go,java,node}`）

- [x] 4.1 落地 `planes/app/rasp-python`（`ctypes` + `contextvars` WSGI/ASGI + 通用 Sink 钩子 + `Pickle`/YAML/SSTI/`eval`/运行期路由内存马/XXE/PEP 578 原生检测器）并实测通过 `unittest`。
- [x] 4.2 落地 `planes/app/rasp-go`（`CGO_ENABLED=0` + `wazero` Interpreter 内嵌 `.wasm` + O(1) 常量快路径 + `net/http`/`sql`/`exec`/`fs` + `net.Dialer.Control` SSRF + `zip`/`tar` Zip-Slip + `cmd/xdr-go-weaver` `-toolexec` AST 织入器）并实测通过 `CGO_ENABLED=0 go test`。
- [x] 4.3 落地 `planes/app/rasp-java`（Maven `rasp-bootstrap-spy` + `rasp-agent` + OW2 ASM 9.7.1 + 纯 Rust JNI + 虚拟线程安全上下文 + 反序列化继承链/调用栈、JNDI、SpEL/OGNL 栈关联、无文件 `.class` 内存马解剖转储与 XXE 加固）并实测通过 `mvn test`。
- [x] 4.4 落地 `planes/app/rasp-node`（ESM `module.register()` & `diagnostics_channel` + CJS + `AsyncLocalStorage` + Node-API v8 + 通用 Sink 钩子 + V8 原型链污染双哨兵、`vm`/动态函数与运行期中间件栈内存马检测）并实测通过 `node --test`。

## 5. 全局文档同步、OpenSpec 归档与全语言验证门禁

- [x] 5.1 编写 `planes/app/README.md`，同步更新 `docs/architecture.md`、`README.md`、`AGENTS.md` 并通过全仓 Rust / Wasm / BPF C / Windows / Linux-musl / Python / Go / Java / Node.js 与 `openspec validate --all` 全部门禁。
