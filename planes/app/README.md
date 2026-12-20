# XDR 应用防护面（`planes/app/`）— 四语言深度进程内 RASP

本目录承载 XDR 四层架构 Tier 2 的**应用运行时自我保护（RASP）**数据面，与主机防护面（`planes/host/`）及网络防护面（`planes/network/`）**100% 运行期零耦合**，无需挂载任何宿主机私有 Unix Socket 或 Named Pipe 代理，直接复用 Tier 1 开放数据面（`otlp-http` / `otlp-grpc` / `jsonl`）与零信任三模控制面（`static` / `https-json` / `grpc` + CNCF DSSE v1 + TUF-lite）。

## 1. 三层正交架构

```text
crates/xdr-appsec-engine/   (#![forbid(unsafe_code)]，native + wasm32-unknown-unknown)
  ├── 多方言 SQL 词法 + 请求输入污点边界对齐（含 ORDER BY 护栏）
  ├── OS Shell 逃逸 + execve(argv[]) 标志位注入
  ├── 双层解码路径穿越 + Zip-Slip + Post-DNS SSRF / 云 IMDS
  ├── 二进制解剖器：JVM 0xCAFEBABE .class 内存马扫描 + Python Pickle v0–v5 操作码扫描
  └── aho-corasick 预筛 + regex-automata 256 KiB 有界 DFA + 确定性 Fuel Fail-Open

crates/xdr-appsec-ffi/      (rlib + cdylib + wasm32-unknown-unknown)
  ├── 双向零 JSON 紧凑二进制 TLV（"XDRB" v1 -> 固定 64B "XDRV" VerdictWire）
  ├── catch_unwind 保护：扁平 C-ABI + 纯 Rust 零头文件 JNI + 特性门控 node-napi + Wasm
  ├── ArcSwap 策略无锁热更、DSSE 验签、单调版本门禁、HTTP 503 熔断、60s 突发折叠
  └── RUNTIME_CLASS_DUMP 64 MiB 去重暂存 + 预签名定长 PUT + 独立 OTLP/JSONL/DSSE 传输

planes/app/                 (四语言结构同构：context/ + sinks_common/ + detectors_vm/ + bridge/)
  ├── rasp-python/          # ctypes + contextvars WSGI/ASGI + Pickle/YAML/SSTI/eval/路由内存马/XXE/PEP 578
  ├── rasp-go/              # CGO_ENABLED=0 + wazero Interpreter 内嵌 .wasm + -toolexec AST 常量证明织入器
  ├── rasp-java/            # Maven (rasp-bootstrap-spy + rasp-agent) + OW2 ASM 9.7.1 + 纯 Rust JNI + 虚拟线程安全
  └── rasp-node/            # Node 18–22+ ESM (module.register + diagnostics_channel) & CJS + N-API v8 + 双层原型链污染防护
```

## 2. 隔离产物构建命令

为避免启用 `node-napi` 特性覆盖 Python/Java 使用的默认动态库，三类跨语言构建产物严格隔离：

```bash
# 1. 原生 C-ABI + 纯 Rust 零头文件 JNI 动态库（供 rasp-python 与 rasp-java 加载）
cargo build --release -p xdr-appsec-ffi
# -> target/release/libxdr_appsec_ffi.{dylib,so,dll}

# 2. Node-API v8 原生插件（独立 --target-dir，绝不覆盖 target/release）
cargo build --release -p xdr-appsec-ffi --features node-napi --target-dir target/node-napi-build
mkdir -p target/node-addon
cp target/node-napi-build/release/libxdr_appsec_ffi.dylib target/node-addon/xdr_rasp.node

# 3. 零导入纯计算 + DSSE 验签 Wasm 模块（嵌入 Go wazero Interpreter，零 CGO / 零 PROT_EXEC）
cargo build --release -p xdr-appsec-ffi --no-default-features --target wasm32-unknown-unknown
cp target/wasm32-unknown-unknown/release/xdr_appsec_ffi.wasm planes/app/rasp-go/internal/wasmbridge/xdr_appsec_ffi.wasm
```

## 3. 四语言测试与接入速览

| 语言货架 | 桥接形态 | 本地实测命令 | 接入方式 |
| --- | --- | --- | --- |
| `planes/app/rasp-python` | `ctypes` -> `libxdr_appsec_ffi` | `python3 -m unittest discover -s planes/app/rasp-python/tests` | WSGI/ASGI 中间件 + `protect_web_app` + PEP 578 审计钩子 |
| `planes/app/rasp-go` | `CGO_ENABLED=0` + `wazero` Interpreter (`//go:embed` `.wasm`) | `(cd planes/app/rasp-go && CGO_ENABLED=0 go test ./...)` | `rasp.Engine` 中间件/包装器 + `go build -toolexec=xdr-go-weaver` |
| `planes/app/rasp-java` | 纯 Rust 零头文件 JNI + OW2 ASM 9.7.1 | `(cd planes/app/rasp-java && mvn test)` | `-javaagent:rasp-agent.jar`（自动追加 `rasp-bootstrap-spy.jar` 至 Bootstrap ClassLoader） |
| `planes/app/rasp-node` | Node-API v8 (`xdr_rasp.node`) | `node --test planes/app/rasp-node/test/*.test.mjs` | `node --import ./planes/app/rasp-node/src/register.mjs app.mjs` |

## 4. 关键运行不变量

- **跨面因果缝合**：四语言探针在请求入口解析 W3C `traceparent`（`trace_id` / `span_id`）并写入全部 OCSF `6002`/`6003` 事件与属性，可与 `planes/host` 和 `planes/network` 事件按 `trace_id` 及五元组自然关联。
- **业务优先 Fail-Open**：单次检测受确定性 `Fuel` 步数硬约束，所有 FFI 入口均由 `catch_unwind` 防护；触发阻断时仅返回单次请求级拒绝（HTTP `403` 或受控安全异常），绝不杀死共享工作进程或波及并行正常请求。
- **内存马带外取证**：动态捕获的 `.class` 字节码或脚本经 SHA-256 去重存入 `64 MiB` 有界暂存池，并在 `6002` 事件中附带 `runtime_dump_id`，供控制面经 `FETCH_ARTIFACT`（`RUNTIME_CLASS_DUMP`）定长预签名 `PUT` 带外提取。
