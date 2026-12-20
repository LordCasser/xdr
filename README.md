# XDR Monorepo

本仓库是面向纵深防御独立演进的 **XDR Monorepo**（Apache-2.0），采用 **四层纵向单向依赖 + 横向多防护数据面 + 100% 确定性多级 Master 控制汇聚层** 架构，并以**全货架开放数据面（CNCF OTLP Logs v1 + OCSF JSONL）**与**零信任开放控制面（CNCF DSSE v1 + 双层 TUF-lite + OASIS OpenC2）**作为统一协议底座，全仓采用与品牌代号解耦的中性命名（`xdr` / `XDR_*` / `xdr.agent.v1`）。

## 四层架构总览（13 个 Rust Workspace Crate + 4 语言 RASP + 双组 CO-RE BPF C）

- **Tier 0 契约层（`proto/`）**：跨语言唯一权威线级协议定义（标准 CNCF OTLP Logs v1 + `proto/xdr/agent/v1/agent.proto`，覆盖 `HOST`/`APPLICATION`/`NETWORK`/`CLOUD`/`MASTER` 五层级、三平面策略版本轴、`RUNTIME_CLASS_DUMP`/`NETWORK_PCAP`/`NETWORK_EXTRACTED_FILE` 与跨面因果坐标 `community_id` / `nat_conn_tuple` / `trace_id` / `session_uid`）。
- **Tier 1 跨面共享核心库层（`crates/`，7 个纯 Rust 底座库）**：
  - [`crates/xdr-proto`](crates/xdr-proto)：OTLP+OCSF 映射、OpenC2 与极简 REST DTO、纯 Rust 自包含 Corelight `Community ID v1`、纯 Rust 零 C 的 CNCF DSSE v1 与双层 TUF-lite 信任引擎（`--no-default-features` 兼容 `wasm32-unknown-unknown`）、三模拓扑解析与共享严格 mTLS gRPC/HTTP 客户端（支持纯内存 `with_pem_bytes`）。
  - [`crates/xdr-spool`](crates/xdr-spool)：三级优先级双内存队列、85%/15% 高危预留本地压缩磁盘缓存（`XDRSPLV1`）、防时钟回拨幂等回执簿（`Receipts`）与原子持久化 `trust-state.json`。
  - [`crates/xdr-safepath`](crates/xdr-safepath)：跨平台防 TOCTOU、防符号链接/重解析点、19 类 Linux 伪文件系统/FUSE 黑名单、Windows UNC/设备命名空间防护及 Linux `openat2(RESOLVE_IN_ROOT)` 容器根安全底座。
  - [`crates/xdr-lsm-policy`](crates/xdr-lsm-policy)：声明式内核 LSM 策略模型、防自锁静态编译器（`compile_with_protected_exes`）、C/Rust 对齐 ABI 与 1:1 有状态仿真器。
  - [`crates/xdr-appsec-engine`](crates/xdr-appsec-engine)：`#![forbid(unsafe_code)]` 纯 Rust 多方言词法（SQL/Shell/Path/Zip-Slip/Post-DNS SSRF）、JVM `.class` / Python Pickle 静态解剖与线性有界 DFA 引擎（native + `wasm32-unknown-unknown`）。
  - [`crates/xdr-appsec-ffi`](crates/xdr-appsec-ffi)：统一跨语言 RASP 运行时（双向零 JSON 紧凑 TLV `"XDRB"`/`"XDRV"`、扁平 C-ABI、纯 Rust 零头文件 JNI、Node-API v8 类型标签插件、`wasm32` 模块与独立 OTLP/DSSE 传输）。
  - [`crates/xdr-netsec-engine`](crates/xdr-netsec-engine)：`#![forbid(unsafe_code)]` 纯 Rust 零拷贝旁路网络入侵检测引擎（严格校验和、3 层隧道剥离、抗逃逸流重组与早截断、单趟 SIMD+DFA+`Fuel` 字节码、Port-as-Hint L7 解析、全局预算文件提取、BSD-3-Clause `JA4` + RFC 9001/9369 QUIC Initial + O(1) LRU *Whisper*/*HyperVision*，native + `wasm32` + `linux-musl`）。
- **Tier 2 端侧防护数据面层（`planes/`，彼此 100% 零运行期耦合）**：
  - [`planes/host/`](planes/host/README.md)：主机防护面——双组纯 CO-RE C 内核引擎（`Dual BSD/GPL`，H1 4.18+ 遥测 + H2 5.11+ `TASK_STORAGE` BPF-LSM）、`xdr-host-status-ipc`、独立桌面托盘 `xdr-tray`、纯后台特权守护进程 `xdr-agent` 与受控卸载脚本。
  - [`planes/app/`](planes/app/README.md)：应用层防护面——四语言深度进程内 RASP（`rasp-python`、`rasp-go` `CGO_ENABLED=0`+`wazero` 解释器+`-toolexec` 织入器、`rasp-java` OW2 ASM 9.7.1+纯 Rust JNI+Loom 安全、`rasp-node` ESM 虚拟模块包装+CJS+N-API v8），四段同构 `context/ + sinks_common/ + detectors_vm/ + bridge/`。
  - [`planes/network/`](planes/network/README.md)：网络层防护面——纯只读旁路网络入侵检测传感器 `xdr-ndr-sensor`（无主动发包/无抗 DoS 丢包，Linux `AF_PACKET TPACKET_V3` 单 RX 环对称多 Worker 分流 + 全平台 `.pcap`/`.pcapng` 离线 `replay`、85%/15% 钉扎 `PcapRing` + `CarvedVault` 预签名 `flate2` gzip 取证）。
- **Tier 3 确定性多级控制与汇聚面层（[`master/`](master/README.md)，100% 零 AI/LLM）**：
  - `master/ctl/`（`xdr-ctl`）：`#![forbid(unsafe_code)]` 离线零信任密钥仪式、三平面防自锁预检、策略/指令签名、双签轮换与原样字节 `root-recover --cosign` 工具。
  - `master/server/`（`xdr-master`）：`#![forbid(unsafe_code)]` 四通道物理隔离、持久化 mTLS 身份绑定、零私钥加密预检与前向单调分环健康熔断、全表配额隔离跨机/跨面双向因果缝合、确定性误报消减与 `>=90%` `RegionalHoldBuffer` 噪声折损、北向分层 `xdr-spool` 导出，以及支持隔离网域 **`A -> B -> C -> D` 的级联看门狗与反 SSRF 同域 `ActiveBackChecker`**。

详细四层架构与依赖 DAG 见 [`docs/architecture.md`](docs/architecture.md)，开放协议与 DSSE/TUF-lite 验签规范见 [`docs/protocol.md`](docs/protocol.md)，全方向演进调研与 8 轮独立对抗审查台账见 [`docs/research/README.md`](docs/research/README.md) 与 [`docs/research/08-adversarial-reviews-and-remediations.md`](docs/research/08-adversarial-reviews-and-remediations.md)。

## 目录结构

```text
.
├── Cargo.toml                         # 根虚拟 Cargo Workspace（13 个 Rust crate）
├── AGENTS.md                          # 四层架构红线（含双门禁对抗审查红线 #6）与验证门禁
├── proto/                             # Tier 0: OTLP Logs v1 + xdr.agent.v1
├── crates/                            # Tier 1: 7 个跨面共享纯 Rust 核心库
│   ├── xdr-proto/
│   ├── xdr-spool/
│   ├── xdr-safepath/
│   ├── xdr-lsm-policy/
│   ├── xdr-appsec-engine/
│   ├── xdr-appsec-ffi/
│   └── xdr-netsec-engine/
├── planes/                            # Tier 2: 端侧各防护数据面（零运行期耦合）
│   ├── host/                          # bpf/ + status-ipc/ + tray/ + agent/ + deploy/
│   ├── app/                           # rasp-python/ + rasp-go/ + rasp-java/ + rasp-node/
│   └── network/                       # ndr-sensor/（纯只读旁路 NDR）
├── master/                            # Tier 3: 100% 确定性多级控制汇聚面
│   ├── ctl/                           # xdr-ctl 离线零信任 CLI
│   └── server/                        # xdr-master 多级级联控制与关联节点
├── docs/                              # architecture.md / protocol.md / research/
└── openspec/                          # 7 大正交权威规格（specs/）与演进记录
```

## 统一构建与验证门禁

```bash
# 1. 全仓 13 个 crate 格式与静态检查
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 2. xdr-proto 特性矩阵与 4 路 Wasm 零 C 纯算法校验
cargo check -p xdr-proto --no-default-features
cargo check -p xdr-proto --no-default-features --features client
cargo check -p xdr-proto --no-default-features --features server
cargo check -p xdr-proto --no-default-features --target wasm32-unknown-unknown
cargo check -p xdr-appsec-engine --target wasm32-unknown-unknown
cargo check -p xdr-appsec-ffi --no-default-features --target wasm32-unknown-unknown
cargo check -p xdr-netsec-engine --target wasm32-unknown-unknown

# 3. 全 Workspace 单元测试与多节点集成测试
cargo test --workspace --all-targets

# 4. 主机探针 arbitrary-exec 特性检查与回归测试
cargo clippy -p xdr-agent --all-targets --features arbitrary-exec -- -D warnings
cargo test -p xdr-agent --all-targets --features arbitrary-exec

# 5. 正交双组 CO-RE C 内核引擎零警告编译校验（Dual BSD/GPL）
clang -target bpfel -D__TARGET_ARCH_x86 -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/telemetry/xdr_telemetry.bpf.c -o /tmp/xdr_telemetry.bpf.o
clang -target bpfel -D__TARGET_ARCH_x86 -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/lsm/xdr_lsm.bpf.c -o /tmp/xdr_lsm.bpf.o

# 6. 四语言 RASP 全量测试（Python / Go CGO_ENABLED=0 & -race / Java Maven / Node ESM+CJS+N-API）
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s planes/app/rasp-python/tests
(cd planes/app/rasp-go && CGO_ENABLED=0 go test -count=1 ./... && go test -race -count=1 ./...)
(cd planes/app/rasp-java && mvn test)
node --test planes/app/rasp-node/test/*.test.mjs

# 7. 跨平台检查（Windows MinGW 与 Linux Musl）与 OpenSpec 全量校验
CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc cargo clippy -p xdr-agent -p xdr-ndr-sensor --target x86_64-pc-windows-gnu -- -D warnings
cargo clippy -p xdr-safepath -p xdr-netsec-engine --target x86_64-unknown-linux-musl -- -D warnings
cargo clippy -p xdr-lsm-policy --features aya-pod --target x86_64-unknown-linux-musl -- -D warnings
openspec validate --all
```
