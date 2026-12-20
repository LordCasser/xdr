# `app-runtime-protection` 多语言深度 RASP 架构设计权威文档

> **权威性声明**：本文档是 `bootstrap-appsec-engine` 变更及新增 `app-runtime-protection` 能力面的架构与实现设计唯一权威（HOW）。线级协议字段清单以 `proto/xdr/agent/v1/agent.proto` 和 `docs/protocol.md` 为唯一权威。

## 1. 整体三层架构与正交组件边界

本设计针对多语言 RASP 的核心矛盾——**“既要避免在四门语言里重复实现零信任验签、词法引擎与 OTLP 上报，又绝不能把 Java/Python/Node/Go 的 VM 专属攻击面削平为粗糙的字符串匹配”**——确立三层正交分工：

```text
Tier 0: proto/xdr/agent/v1/agent.proto
  └── ProbeLayer、RegisterRequest 分层元数据、APPLY_APP_POLICY (=20)、
      SET_WORKLOAD_ISOLATION (=21)、ARTIFACT_SOURCE_KIND_RUNTIME_CLASS_DUMP (=4)

Tier 1: crates/（100% 纯 Rust 零 C/零语言头文件依赖，Workspace 默认门禁直接全覆盖）
  ├── crates/xdr-appsec-engine/        # rlib，#![forbid(unsafe_code)]，native + wasm32 双目标
  │     └── src/
  │           ├── lib.rs               # Engine 顶层入口（evaluate_sink / adjudicate_vm_report）
  │           ├── policy.rs            # 声明式 AppSecPolicy（三档模式、Fuel、豁免、虚拟补丁、四语言专属段）
  │           ├── fuel.rs              # 确定性步数燃料计量器（消除 Wasm 跨边界时钟调用税）
  │           ├── context.rs           # RequestContext（W3C trace_id/span_id）+ SinkPayload + VmDetectionReport
  │           ├── wire.rs              # 零 JSON 分配的双向紧凑二进制 TLV 帧与 64B VerdictWire 编解码
  │           ├── lexers/
  │           │     ├── sql.rs         # 多方言 SQL 词法器 + 请求输入污点边界对齐 + ORDER BY 标识符护栏
  │           │     ├── shell.rs       # Shell 管道/子命令逃逸 + execve argv[] 高危标志位注入分析
  │           │     ├── path.rs        # 有界双层解码路径穿越 + Zip-Slip 归档根越界 + 敏感文件规则
  │           │     ├── ssrf.rs        # Post-DNS 真实 IPv4/IPv6（含 ::ffff: 解包）与云 IMDS 校验
  │           │     ├── jvm_class.rs   # 0xCAFEBABE JVM .class 常量池/父类/接口/内存马静态解剖器
  │           │     ├── py_pickle.rs   # Python Pickle v0-v5 VM 操作码流线性扫描器
  │           │     └── deser.rs       # 多运行时反序列化高危类层次与 JNDI/BeanFactory 校验
  │           └── rules.rs             # aho-corasick 多模预筛 + regex-automata 有界线性 DFA 虚拟补丁
  │
  └── crates/xdr-appsec-ffi/           # rlib + cdylib：同时产出 native 动态库与 wasm32 (.wasm)
        └── src/
              ├── lib.rs               # crate 入口
              ├── runtime.rs           # ArcSwap 无锁热更、DSSE 策略验签、熔断开关、60s 突发折叠、OCSF 6002/6003 构建
              ├── dump_store.rs        # RUNTIME_CLASS_DUMP 64 MiB SHA-256 去重 LRU 暂存与预签名定长 PUT 直传
              ├── transport.rs         # 独立开放协议后台通道（native 启用）：OTLP-HTTP/gRPC/JSONL + static/https-json/grpc
              └── abi.rs               # catch_unwind 保护的 7 类扁平 C-ABI + 纯 Rust 零头文件 JNI + 特性门控 Node-API v8 + Wasm 导出

Tier 2: planes/app/（四个目录骨架完全同构、VM 原生检测深扎各自运行时的独立语言 RASP 货架）
  ├── planes/app/README.md             # 应用防护面总览、ABI 说明与四语言构建接入指南
  ├── planes/app/rasp-python/          # context/ + sinks_common/ + detectors_vm/ + bridge/ (ctypes)
  ├── planes/app/rasp-go/              # context/ + sinks_common/ + detectors_vm/ + bridge/ (wazero Interpreter + cmd/xdr-go-weaver)
  ├── planes/app/rasp-java/            # rasp-bootstrap-spy + rasp-agent (context/ + sinks_common/ + detectors_vm/ + bridge/ JNI + ASM 9.7.1)
  └── planes/app/rasp-node/            # context/ + sinks_common/ + detectors_vm/ + bridge/ (Node-API v8 + ESM module.register & CJS)
```

## 2. 双向紧凑二进制 TLV 协议（`wire.rs`）

为彻底消除热路径跨边界 JSON 序列化开销并兼容 C-ABI、JNI、Node-API 与 Wasm 线性内存，所有语言桥统一使用紧凑二进制帧（大端长度前缀，无对齐要求）：

- **帧头**：`[magic: 4B ("XDRB")] [version: u8 = 1] [kind: u8 (1 = EvalLexicalSink, 2 = ReportVmDetection, 3 = CheckEntry)] [flags: u16] [tlv_count: u16]`
- **TLV 字段项**：`[tag: u8] [len: u32 (big-endian)] [value: len bytes]`
  - 公共请求字段 Tag：`0x01` `request_id`、`0x02` `trace_id`、`0x03` `span_id`、`0x04` `client_ip`、`0x05` `method`、`0x06` `path`、`0x07` `route`、`0x08` `user_id`、`0x09` `param_value`（可重复多条用于 SQL/Shell/Path 污点边界对齐）、`0x0A` `header_kv`（可重复）。
  - 路径 A（`EvalLexicalSink`）Tag：`0x20` `sink_kind`（1B：`1=Sql, 2=CommandExec, 3=FileAccess, 4=SsrfConnect, 5=JvmClassLoad, 6=PythonPickle, 7=DeserTarget`）、`0x21` `dialect_or_subkind`、`0x22` `sink_flags`（1B：bit0=`parameterized`/`via_shell`/`write`/`has_code_source`）、`0x23` `target_primary`（SQL / 命令 / 路径 / Host / 类名 / JNDI URI）、`0x24` `target_secondary`（argv 项 / resolved_ip / archive_root / 类继承链项，可重复）、`0x25` `port_u16`、`0x26` `raw_bytes`（`.class` 或 `Pickle` 原始字节流）。
  - 路径 B（`ReportVmDetection`）Tag：`0x30` `runtime`（`"jvm"|"python"|"nodejs"|"golang"`）、`0x31` `detector_id`（如 `"jvm.deser.gadget_chain"`、`"nodejs.proto_pollution.gadget"`）、`0x32` `category`、`0x33` `confidence_high`（1B）、`0x34` `summary`、`0x35` `evidence`、`0x36` `stack_frame`（可重复）、`0x37` `dump_id`（可选已暂存 `.class`/脚本取证 ID）。
- **固定 64 字节返回裁决（`VerdictWire`）**：
  `[magic: 4B ("XDRV")] [action: u8 (0=Allow, 1=AuditWouldBlock, 2=BlockRequest, 3=CircuitIsolated, 4=FailOpenBudget)] [http_status: u16 (BE)] [flags: u8] [rule_id: 28B NUL-padded] [ioa_id: 20B NUL-padded] [detail_code: u32 (BE)] [reserved: u32]`。

## 3. 线级协议增量契约（`proto/xdr/agent/v1/agent.proto`）

保持 100% 线级向后兼容，复用 Layer 1 的 CNCF DSSE v1 与 OASIS OpenC2 模型：
- 新增 `ProbeLayer`（`HOST=1`, `APPLICATION=2`, `NETWORK=3`, `CLOUD=4`）与 `RegisterRequest` 增量字段（7–11：`probe_layer`, `runtime_kind`, `runtime_version`, `app_name`, `labels`）；
- 新增 `ArtifactSourceKind::ARTIFACT_SOURCE_KIND_RUNTIME_CLASS_DUMP = 4` 与 `ArtifactRequest.artifact_id = 11`；
- 新增 `CommandKind::APPLY_APP_POLICY = 20`、`CommandKind::SET_WORKLOAD_ISOLATION = 21`；
- `Command` 新增 18–20（`app_policy_json`, `app_policy_version`, `workload_isolated`）；`CommandResult` 新增 13–15（`applied_app_policy_version`, `app_protection_mode`, `workload_isolated`）；`RegisterResponse` 新增 14–15（`app_policy_bundle_dsse`, `workload_isolated`）；
- `crates/xdr-proto` 扩展 `POLICY_KIND_APP = "app_policy"`（封装于 `application/vnd.xdr.policy-bundle.v1+json` DSSE 信封）与 OpenC2 目标 `XdrAppPolicy` / `XdrWorkload` / `RuntimeClassDump`。

## 4. 核心架构与安全不变量

1. **严格跨面正交与零主机依赖**：`planes/app` 不连接 `planes/host/agent` 的任何私有 IPC；`crates/xdr-appsec-ffi` 独立实现 `otlp-http` / `otlp-grpc` / `jsonl` 数据导出、`static` / `https-json` / `grpc` DSSE 控制收敛及 `RUNTIME_CLASS_DUMP` 预签名 `PUT` / `0700` 本地隔离落盘，任何语言探针均可在无宿主机代理的容器、Serverless 与裸机上独立运行。
2. **业务可用性与零 Panic / 零 ReDoS 铁律**：`crates/xdr-appsec-engine` 强制 `#![forbid(unsafe_code)]`，全部词法、字节码解析与有界 DFA 匹配严格在确定性 `Fuel` 步数内终止，超预算立即 `FailOpen` 并置健康态 `degraded`；`crates/xdr-appsec-ffi` 所有导出函数由 `std::panic::catch_unwind` 包裹，严禁 Panic 跨 FFI/JNI/N-API/Wasm 边界导致业务进程崩溃。
3. **跨语言与主机面防自锁**：`planes/app/rasp-go` 使用 `wazero` 的 **Interpreter（解释器）模式**执行内嵌 `xdr_appsec_ffi.wasm`，全程保持 `CGO_ENABLED=0` 且零 `PROT_EXEC` 匿名可执行内存页，与主机面 `BPF-LSM` `file_mprotect` 强制拦截彻底无冲突；`planes/app/rasp-java` 热路径零 `synchronized`、零同步 I/O，兼容 JDK 21–25 虚拟线程防 Carrier Pinning。
4. **双路径精准判定避免误报**：共性语法 Sink 在 `compatible` 模式下结合入口 `RequestContext` 污点边界对齐（参数化 SQL 内含攻击字符串不误报），而零容忍高危 VM 原生检测（如无磁盘 `CodeSource` 动态 Filter/Controller 内存马、JNDI 远程 codebase / `BeanFactory`、高危反序列化 Gadget 链、Pickle 执行操作码、V8 `Object.prototype` 高危属性污染、云元数据 `169.254.169.254` Post-DNS SSRF）在 `compatible` 与 `enforcing` 下直接请求级拦截。

## 5. 关键架构决策与被拒方案对比

| 被拒方案 | 拒绝原因 |
| --- | --- |
| 在 `planes/host/agent` 内建设私有 `app_relay` Unix Socket / Named Pipe 汇聚中继 | 破坏四层货架化与零跨面耦合红线；迫使 K8s/Docker 业务 Pod 修改 YAML 挂载宿主机私有 Socket；重复造轮子（Layer 1 已提供开放 OTLP + DSSE 标准）。 |
| 把四门语言探针做成只传字符串的薄胶水，取消各语言 `detectors_vm/` | 无法覆盖 Java 反序列化继承链+调用栈、JNDI/SpEL、动态内存马、Python `Unpickler`/SSTI/动态路由、Node V8 原型链污染等核心语言运行时攻击面。 |
| 在根 Cargo Workspace 分别引入 `pyo3` + `napi-rs` + C `jni.h` 四个独立 FFI Crate | 污染根 Workspace 链接环境（`libpython` / 未解析 `napi_*` 符号导致 `cargo test --workspace` 失败），四端重复维护策略、去重与上报逻辑；单一 `xdr-appsec-ffi`（扁平 C-ABI + 纯 Rust 零头文件 JNI + 特性门控 Node-API v8 + Wasm）干净彻底。 |
| 在 `rasp-java` 使用老版 ByteBuddy 1.12 或依赖 JVM 内部非公开 API | ByteBuddy 1.12 不支持 JDK 21–23 classfile 65–67；直接基于 OW2 ASM 9.7.1 构建 `ClassFileTransformer` 零反射臃肿且原生兼容 JDK 8–23+。 |
| 在 Layer 3 同步硬塞 `wasm-waf` 与 AI/MCP 护栏 | 网关 WAF 形态与多轮有状态 AI/MCP 能力护栏均与单请求传统 RASP 正交，拆出独立后续层演进保持本层高度纯粹。 |

## 6. 延期演进表（Deferred Evolution）

| 后续独立演进方向 | 当前边界（Ceiling） | 演进路径（Upgrade） |
| --- | --- | --- |
| **独立网关 WAF 货架** | 本层聚焦进程内多语言 RASP，不在网关层部署 `wasm-waf` | 按独立架构方案专项立项设计网关/边界 WAF，按需复用 `crates/xdr-appsec-engine` 与 `crates/xdr-proto` |
| **AI 网关与 MCP 运行时护栏** | 保留 `ProbeLayer` / `policy_kind` 开放扩展点，不预埋未定型的 AI 会话字段 | 独立立项设计跨多轮会话状态、MCP `tools/list` SHA-256 锁定、CaMeL 污点能力门控与人机审批护栏 |
| **无侵入 TLS `uprobe` 旁路观测** | 面向闭源二进制与 C++/Rust 服务的无侵入明文抓取暂未纳入本层 | 独立立项按 PID/Cgroup 定向挂载 OpenSSL/BoringSSL/GoTLS（Go 采用 `RET` 偏移 `uprobe`，严禁 `uretprobe`） |
