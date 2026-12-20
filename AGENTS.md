# AGENTS.md — XDR Monorepo 开发与规格指南

面向所有在本仓库工作的 AI 编码代理与人类开发者。**开始任何修改前先读本文件。**

## 0. 项目定位与四层 Monorepo 架构边界

本仓库是面向纵深防御独立演进的 **XDR Monorepo**（Apache-2.0），采用**四层纵向单向依赖 + 多防护数据面横向对称**结构，解耦组织**跨语言开放协议契约**、**跨面共享核心库**、**端侧各防护面（主机 / 应用 / 网络 / 云原生）**与**100% 确定性多级控制面 Master 平台**，全仓统一采用与品牌代号解耦的中性命名（`xdr` / `XDR_*`）：

- **四层目录与职责边界**（完整依赖 DAG 见 `docs/architecture.md`）：
  - **Tier 0 `proto/`**：跨语言唯一权威线级协议契约源，包含标准 CNCF OTLP Logs v1 定义（`proto/opentelemetry/proto/{common,resource,logs,collector/logs}/v1/*.proto`）与开放控制面/DSSE 契约（`proto/xdr/agent/v1/agent.proto`，`package xdr.agent.v1`，覆盖 `HOST`/`APPLICATION`/`NETWORK`/`CLOUD`/`MASTER` 五层级、`APPLY_{APP,NETWORK}_POLICY`、`RUNTIME_CLASS_DUMP`/`NETWORK_PCAP`/`NETWORK_EXTRACTED_FILE` 与 `AgentEvent.community_id`），供 Rust / Go / Java / Python / Node.js / C++ / Wasm 全部端侧探针与控制面共同复用。
  - **Tier 1 `crates/`**：跨防护面与控制面共享的 7 个纯 Rust 底座库（零守护进程入口、零桌面 GUI 依赖）：
    - `crates/xdr-proto`：协议编译（内置跨平台 vendored `protoc`，支持 `client` / `server` / `tls` 特性门控及零 `ring`/零 `tokio`/零 `tonic` 的纯 Rust `--no-default-features` 核心，可直接编译至 `wasm32-unknown-unknown`）、OTLP+OCSF 映射、OASIS OpenC2 模型与 REST DTO、纯 Rust 自包含 Corelight `Community ID v1`、CNCF DSSE v1（`ed25519-dalek` `verify_strict`）与双层 TUF-lite 信任状态机、三模拓扑解析（`UpstreamMode` / `ControlMode` / `DataSinkKind`）、`XDR_KEEPALIVE_INTERVAL_SECS` / `XDR_COMMUNITY_ID_SEED` 解析以及共享严格 mTLS 的 gRPC/HTTP 客户端（含纯内存 `with_pem_bytes`）。
    - `crates/xdr-spool`：三级优先级双通道（`priority`）、85%/15% 高危预留本地压缩磁盘缓存（`Spool` / `XDRSPLV1`）、防时钟回拨幂等回执簿（`Receipts`）与原子持久化双层零信任状态（`trust-state.json`）。
    - `crates/xdr-safepath`：跨平台防 TOCTOU、防符号链接/重解析点、防 19 类 Linux 伪文件系统/FUSE 与 Windows UNC/设备命名空间及 Linux `openat2(RESOLVE_IN_ROOT)` 容器根安全文件访问底座。
    - `crates/xdr-lsm-policy`：声明式内核 LSM 策略模型（含 `matchArgs`、`memory_exec`、`cred_escalate`、大规模双槽 `LPM_TRIE`/`HASH` 命名集合）、防自锁静态编译器（含 `compile_with_protected_exes`）、C/Rust 对齐 ABI 与 1:1 有状态仿真器（供主机守护进程与 `master/{ctl,server}` 共用，可选 Linux `aya-pod` 特性）。
    - `crates/xdr-appsec-engine`：`#![forbid(unsafe_code)]` 纯 Rust 应用层多方言词法（SQL/Shell/Path/Zip-Slip/Post-DNS SSRF）、二进制静态解剖（JVM `0xCAFEBABE` `.class` / Python Pickle）与线性有界 DFA 虚拟补丁引擎（native + `wasm32-unknown-unknown` 双目标）。
    - `crates/xdr-appsec-ffi`：统一跨语言 RASP 运行时底座（双向零 JSON 紧凑 TLV `"XDRB"`/`"XDRV"`、`catch_unwind` + `16 MiB` 帧上限、扁平 C-ABI、纯 Rust 零头文件 JNI、Node-API v8 类型标签插件、`wasm32` 产物、`64 MiB` `RUNTIME_CLASS_DUMP` 取证池与独立 OTLP/DSSE 传输）。
    - `crates/xdr-netsec-engine`：`#![forbid(unsafe_code)]` 纯 Rust 零拷贝网络入侵检测内核（严格校验和、3 层隧道剥离、`tunnel_domain` 隔离 `IpDefragPool`、抗逃逸 TCP 重组与严格门控早截断、单趟 SIMD `aho-corasick` + 有界 DFA + `Fuel` 字节码、Port-as-Hint L7 解析、全局 `CarveBudget` 文件提取、BSD-3-Clause `JA4` + RFC 9001/9369 QUIC Initial + O(1) LRU *Whisper*/*HyperVision* 加密流量雷达，native + `wasm32-unknown-unknown` + `linux-musl`）。
  - **Tier 2 `planes/`**：端侧各安全纵深防护数据面（彼此零运行期耦合）：
    - `planes/host/`（主机防护面，已落地）：职责正交拆分为五子模块——`bpf/`（正交双组纯 CO-RE C：`Dual BSD/GPL`、`include/xdr_bpf_common.h` + H1 4.18+ 遥测 `telemetry/xdr_telemetry.bpf.c` + H2 5.11+ `TASK_STORAGE` `lsm/xdr_lsm.bpf.c`，彻底免 nightly Rust/`bpf-linker`）、`status-ipc/`（只读本机状态 IPC 库 `xdr-host-status-ipc`）、`tray/`（独立桌面托盘 `xdr-tray`，独占 GUI/DBus 依赖）、`agent/`（纯后台特权守护进程 `xdr-agent`，含 `otlp-grpc`/`otlp-http`/`jsonl` 三数据出口、`grpc`/`https-json`/`static` 三控制模式、纯 Rust Conntrack NAT、两级进程感知网络采样、`Community ID v1` / `xdr.nat_community_id`、Windows `4624/4634/4647 LogonId` 桥接与容器 `openat2` 取件）与 `deploy/`。
    - `planes/app/`（应用层防护面，已落地）：四语言深度进程内 RASP（`rasp-python`、`rasp-go` [`CGO_ENABLED=0` + `wazero` 解释器 + `-toolexec` 织入器]、`rasp-java` [OW2 ASM 9.7.1 + 纯 Rust JNI + Loom 并发安全]、`rasp-node` [Node 18–22+ ESM 虚拟模块包装 & CJS + N-API v8 + 双层原型链污染防护]），四段同构 `context/ + sinks_common/ + detectors_vm/ + bridge/`，与 `planes/host` / `planes/network` 零耦合。
    - `planes/network/`（网络层防护面，已落地）：纯只读旁路网络入侵检测传感器 `ndr-sensor`（`xdr-ndr-sensor`，无主动发包/无抗 DoS 丢包，支持 Linux `AF_PACKET TPACKET_V3` 单 RX 环内层对称分流 + 跨平台 `.pcap`/`.pcapng` 离线 `replay`、85%/15% 高危钉扎 `PcapRing` + `CarvedVault` 预签名 `flate2` gzip 取证、`network-policy.dsse.json` 冷启动防篡改与独立三模开放通道）。
    - **后续按需立项扩展的数据面**（遵循零空壳原则，走 OpenSpec `propose` 时创建）：`planes/cloud/`（容器与 Kubernetes 云原生运行时防护），以及独立边界 WAF、多轮有状态 AI/MCP 护栏与无侵入 TLS `uprobe`。
  - **Tier 3 `master/`**（与 `planes/` 对称，已落地，**100% 确定性零 AI/LLM**）：
    - `master/ctl/`（`xdr-ctl`）：`#![forbid(unsafe_code)]` 离线零信任密钥仪式（`0600`+`create_new`+防消除清零）、三平面防自锁预检、策略/指令签名、双签轮换与原样字节 `root-recover --cosign` 工具。
    - `master/server/`（`xdr-master`）：`#![forbid(unsafe_code)]` 100% 确定性多级控制汇聚节点，具备四通道物理隔离与持久化 mTLS 身份绑定、零私钥加密预检与前向单调分环健康熔断、全表配额隔离跨机/跨面因果缝合与有界时序检测、确定性误报消减与 `>=90%` `RegionalHoldBuffer` 噪声折损、北向分层 `xdr-spool` 导出，以及多级隔离网域 **`A -> B -> C -> D` 级联看门狗与反 SSRF 分层同域反查（`ActiveBackChecker`）**。
- **正交三模拓扑（`XDR_UPSTREAM_MODE` / `XDR_CONTROL_MODE` / `XDR_DATA_SINK`）**：
  - 数据面支持 **`otlp-grpc`**、**`otlp-http`** 与 **`jsonl`**（OCSF JSONL）三大开放出口；控制面支持 **`grpc`**、**`https-json`** 与 **`static`** 三种模式；上行拓扑支持 **`direct`**（默认）与 **`master`**。无论处于何种远程模式，探针均维持相同的 mTLS 三件套门控与端到端 DSSE + TUF-lite 零信任验签不降级。
- **纯 Rust 零 C 运行时依赖树**：用户态核心签名与协议底座基于纯 Rust `ed25519-dalek`（支持 `wasm32-unknown-unknown`），传输与压缩栈使用 `rustls` + `flate2/miniz_oxide` + vendored `protoc`，确保 Linux / macOS / `x86_64-pc-windows-gnu` / `wasm32-unknown-unknown` 交叉编译不依赖外部 OpenSSL/zlib。

## 1. 权威结构（OpenSpec 唯一规格权威）

| 内容 | 唯一权威路径 | 性质 |
|---|---|---|
| 行为规格 WHAT/WHY（Requirement + Scenario） | `openspec/specs/<capability>/spec.md` | 规格，只经 change 演进 |
| 架构设计 HOW（结构/不变量/关键决策/被拒方案/延期表） | `openspec/specs/<capability>/design.md` | 规格，只经 change 演进 |
| 进行中的立项与演进变更 | `openspec/changes/<change-name>/` | 规格变更四件套 |
| Monorepo 四层架构与多防护面规范 | `docs/architecture.md` | 架构契约文档，与代码同提交更新 |
| 开放数据/控制协议、环境变量与 DSSE/TUF-lite 验签规范 | `proto/**` + `docs/protocol.md` | 实现契约文档，与代码同提交更新 |
| 全方向演进深度调研与双门禁对抗审查台账 | `docs/research/**` | 调研与审查记录 |

本仓库当前划分为 **7 个正交权威能力面（capabilities）**：
1. `endpoint-telemetry`：主机单探针统一遥测采集、全局血缘与跨机因果坐标、端侧降噪、静默活性自愈、内核 LSM 事件流汇聚、OCSF 资产快照统一上报（含 SSH 公钥 `5001`）与特权守护进程/非特权托盘只读 IPC 隔离。
2. `control-and-delivery`：CSR 准入、严格 mTLS 通道、正交开放数据面（OTLP/OCSF 精确销账）与三模开放控制面（`grpc` / `https-json` / `static`）、双上行拓扑（`direct` / `master`）、CNCF DSSE v1 + 双层 TUF-lite、OASIS OpenC2 防事故门控、防时钟回拨二阶段幂等回执、离线发布清单原子自升级、三平面独立策略版本轴（`lsm_policy` / `app_policy` / `network_policy`）、`PROBE_LAYER_MASTER` 与 `XDR_KEEPALIVE_INTERVAL_SECS` 零事件双通路保活及三级优先级 85%/15% `Spool`。
3. `response-and-forensics`：防 PID 复用进程处置、主机与容器网络命名空间隔离、防绕过安全路径底座（`safepath`）、`FETCH_ARTIFACT` 带外预签名流式取件（覆盖文件、进程、容器 `openat2`、应用 `RUNTIME_CLASS_DUMP`、网络 `NETWORK_PCAP` / `NETWORK_EXTRACTED_FILE`）、共享内核单实例按内容执行阻断、双重门控 `EXEC` 与受控卸载。
4. `kernel-lsm-policy`：内置单探针 CO-RE `BPF-LSM` 零 TOCTOU 安全挂点（含 `move_mount`/`mmap_file`/`setfsuid` 与 `group_leader` 多线程污点）、声明式多维 Selectors、双槽零空窗切换、三档防护模式、防自锁编译器与探针内核级自保护。
5. `app-runtime-protection`：纯 Rust 零 `unsafe` 应用检测内核（`xdr-appsec-engine`）、统一零 JSON 双向 TLV 跨语言运行时（`xdr-appsec-ffi`）及四语言深度进程内 RASP（Python / Go `CGO_ENABLED=0` / Java ASM+JNI / Node ESM+CJS+N-API v8）。
6. `network-intrusion-detection`：纯只读旁路网络入侵检测引擎（`xdr-netsec-engine`）与传感器（`xdr-ndr-sensor`），覆盖严格校验和与抗逃逸重组、早截断门禁、单趟 SIMD+DFA+`Fuel` 字节码、Port-as-Hint L7 解析、全局预算文件提取、BSD `JA4` + QUIC v1/v2 Initial + O(1) *Whisper*/*HyperVision* 与 85%/15% 钉扎 PCAP 取证。
7. `master-control-and-correlation`：100% 确定性零 AI 中间控制汇聚层（`xdr-ctl` + `xdr-master`），覆盖四通道物理隔离与持久化 mTLS 身份绑定、零私钥预检与前向单调分环熔断、全表配额隔离跨机/跨面因果缝合与有界时序、确定性误报消减与 `RegionalHoldBuffer` 提权降噪、北向分层 `xdr-spool` 导出及 `A -> B -> C -> D` 多级级联看门狗与反 SSRF 同域反查。

## 2. 工程红线

1. **规格先行，代码为事实**：任何外部可观察行为、协议消息、安全边界或降级语义变更 MUST 走 OpenSpec `propose → apply → archive` 流程；`spec.md` 只写 RFC 2119 行为契约（`SHALL` / `MUST` + `WHEN` / `THEN` 场景），内部模块与算法细节写入 `design.md`，线协议字段与环境变量以 `proto/**` 和 `docs/protocol.md` 为唯一权威；现存有效规格与文档禁止反向引用历史归档路径。
2. **严格四层单向依赖与特权/GUI 物理隔离**：严禁 `crates/*` 反向依赖 `planes/*` 或 `master/*`；严禁不同防护面（`planes/host`、`planes/app`、`planes/network`、`planes/cloud`）直接交叉依赖彼此内部代码；严禁根权限后台守护进程（`xdr-agent`、`xdr-ndr-sensor`、`xdr-master`）链接桌面 GUI 或会话总线库；`master/` 严禁引入任何 AI/LLM 或概率黑盒研判逻辑。
3. **中性命名、许可证纯洁性与零空壳目录**：变量名、环境变量、Crate/二进制、协议包与系统路径一律使用品牌无关的中性命名（`xdr` / `XDR_*` / `xdr.agent.v1`），严禁将临时项目代号写入代码标识符、环境变量或线协议；严禁引入 GPLv2-only、AGPL-3.0 或 FoxIO License 1.1（`JA4S/H/L/X/SSH`）受限代码（BPF 内核程序统一采用 `Dual BSD/GPL`，仅净室实现 BSD-3-Clause `JA4`）；不保留废弃兼容别名，也不预先创建没有实际实现的空目录或占位 crate。
4. **控制面零信任铁律**：无论处于 `direct` 还是 `master` 拓扑、走 `grpc` 还是 `https-json` 控制模式，任何改变状态、热更新策略或读取敏感文件的远程载荷 MUST 封装在标准 CNCF DSSE v1 Ed25519 信封内并通过本机 `trust-state.json` 固定角色公钥、四大 `payloadType` 域隔离、目标 `agent_id`、`min_valid_key_epoch` 与有效期校验；外层明文字段一律不采信，`AuthenticationFailed` 绝不回传任何状态回执。
5. **任意命令默认封禁与取证不进控制流**：裸 Shell/PowerShell 执行（`CommandKind::Exec` / OpenC2 `start/xdr_shell_command`）受编译期 `arbitrary-exec` 与运行期 `allowRemoteExec` 双重默认封禁；`FETCH_ARTIFACT` MUST 经 `xdr-safepath` 校验后流式带外直传预签名对象存储 URL。
6. **双门禁独立只读对抗审查铁律（Gate R1 + Gate R2）**：任何 OpenSpec 立项变更 MUST 在以下两个强制门禁派遣**独立只读对抗审查子代理（禁用写工具，绝不自审跳过）**：
   - **Gate R1（提案后、编码前）**：对 OpenSpec 变更四件套开展盲区补盲与对抗性设计审查，合入全部有效修订并通过 `openspec validate --all` 后方可开始编码；
   - **Gate R2（实现后、归档前）**：派遣全新独立只读审查子代理逐行审计落地代码与测试，修复全部确认有效的 `CRITICAL` / `HIGH` / `MEDIUM` 发现并补充对抗回归测试验证通过后，方可晋升规格并归档。

## 3. 提交前验证门禁

根 `Cargo.toml` 为虚拟 Workspace（当前包含 **13 个 Rust 成员 crate**），提交前须在仓库根目录通过以下全部门禁（针对特定包特性须显式传入 `-p <pkg>`；隔离构建 Node-API 插件时 MUST 使用 `--target-dir target/node-napi-build` 避免污染 `target/release/`）：

```bash
# 1. 全仓格式与默认安全特性静态检查（覆盖全部 13 个成员 crate）
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 2. 跨层协议底座特性矩阵与 4 路 Wasm 零 C 纯算法目标校验
cargo check -p xdr-proto --no-default-features
cargo check -p xdr-proto --no-default-features --features client
cargo check -p xdr-proto --no-default-features --features server
cargo check -p xdr-proto --no-default-features --target wasm32-unknown-unknown
cargo check -p xdr-appsec-engine --target wasm32-unknown-unknown
cargo check -p xdr-appsec-ffi --no-default-features --target wasm32-unknown-unknown
cargo check -p xdr-netsec-engine --target wasm32-unknown-unknown

# 3. 全 Workspace 单元测试与集成测试（全部 13 个成员 crate）
cargo test --workspace --all-targets

# 4. 主机探针开启 arbitrary-exec 门控特性的静态检查与回归测试
cargo clippy -p xdr-agent --all-targets --features arbitrary-exec -- -D warnings
cargo test -p xdr-agent --all-targets --features arbitrary-exec

# 5. 双组纯 CO-RE C 内核引擎零警告编译校验（H1 遥测 + H2 LSM，Dual BSD/GPL）
clang -target bpfel -D__TARGET_ARCH_x86 -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/telemetry/xdr_telemetry.bpf.c -o /tmp/xdr_telemetry.bpf.o
clang -target bpfel -D__TARGET_ARCH_x86 -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/lsm/xdr_lsm.bpf.c -o /tmp/xdr_lsm.bpf.o

# 6. 四语言 RASP 全量回归测试（如变更引擎或 FFI 须先隔离重建 .dylib / .node / .wasm）
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s planes/app/rasp-python/tests
(cd planes/app/rasp-go && CGO_ENABLED=0 go test -count=1 ./... && go test -race -count=1 ./...)
(cd planes/app/rasp-java && mvn test)
node --test planes/app/rasp-node/test/*.test.mjs

# 7. 跨平台静态校验（Windows MinGW 与 Linux Musl 纯库，如环境已装对应工具链）
CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc cargo clippy -p xdr-agent -p xdr-ndr-sensor --target x86_64-pc-windows-gnu -- -D warnings
cargo clippy -p xdr-safepath -p xdr-netsec-engine --target x86_64-unknown-linux-musl -- -D warnings
cargo clippy -p xdr-lsm-policy --features aya-pod --target x86_64-unknown-linux-musl -- -D warnings

# 8. OpenSpec 规格校验与中性命名红线检查
openspec validate --all
```
