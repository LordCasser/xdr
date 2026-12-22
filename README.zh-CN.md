<div align="center">

# XDR

**基于开放协议与零信任控制的四层纵深防御安全平台**  
主机 eBPF/BPF-LSM · 四语言进程内 RASP · 协议网关代理 · 纯旁路 NDR · 100% 确定性多级 Master

[![Version](https://img.shields.io/github/v/tag/LordCasser/xdr?label=version&sort=semver&color=0969da)](https://github.com/LordCasser/xdr/tags)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Edition%202024-orange.svg)](Cargo.toml)
[![Open Standards](https://img.shields.io/badge/standards-OTLP%20%7C%20OCSF%20%7C%20DSSE%20%7C%20OpenC2-2ea44f.svg)](docs/protocol.md)

[English](README.md) | **简体中文**

[核心特性](#核心特性) · [架构设计](#架构设计) · [防护面一览](#防护面一览) · [快速上手](#快速上手) · [部署拓扑与配置](#部署拓扑与配置) · [安全模型](#安全模型) · [构建与验证](#构建与验证) · [文档索引](#文档索引)

</div>

---

## 项目简介

**XDR** 是一个基于 Apache-2.0 许可的纵深防御安全平台 Monorepo，完整覆盖 **主机内核（CO-RE eBPF/BPF-LSM）**、**应用运行时（四语言进程内 RASP）**、**线协议边界（HTTP/1.1 · FastCGI · MySQL 网关）**、**旁路网络（NDR）** 与 **100% 确定性多级控制汇聚面（Master）**。

所有防护面均原生采用开放协议——数据面统一输出 **CNCF OTLP Logs v1** 与 **OCSF JSONL**，控制面采用严格 **mTLS + CNCF DSSE v1（Ed25519）+ 双层 TUF-lite + OASIS OpenC2**。各探针既可直连既有可观测平台 / SIEM，也可经 `xdr-master` 在隔离网域内多级级联与边缘降噪，且北向交付给 SOC 的事件 Schema 保持 100% 同构。

## 核心特性

- **各防护面零运行期耦合**：主机探针（`xdr-agent`）、四语言 RASP（`rasp-{python,go,java,node}`）、协议网关（`xdr-gateway-guard`）与旁路 NDR（`xdr-ndr-sensor`）彼此完全解耦，无需挂载宿主机私有 Socket 中继；跨面因果通过 W3C `traceparent`、Corelight `Community ID v1`、`xdr.nat_community_id`、`process_guid` 与 `session_uid` 自然缝合。
- **端到端零信任控制面**：所有策略包、OpenC2 应急指令、信任轮换与自升级清单均封装于 CNCF DSSE v1 Ed25519 信封，严格执行四大 `payloadType` 域隔离、密码学作用域绑定（`fleet` / `service:<name>` / `group:<name>` / 单探针 `agent_id`）、单调版本号门禁与离线 M-of-N 冷根恢复，绝不信任外层未签名明文字段。
- **100% 确定性、零私钥 Master**：`xdr-master` **不含任何 AI/LLM 或概率黑盒研判逻辑**，且**绝不持有任何在线签名私钥**。负责离线签发信封的三平面预检、前向单调灰度与分环熔断、多级隔离网域级联看门狗（`A -> B -> C -> D`）与反 SSRF 同域反查、跨机因果缝合以及 `>= 90%` 边缘噪声折损；长周期跨地域攻击团伙/战役聚类明确交由上层 SOC/SIEM 承担。
- **纯 Rust 零 C 运行时底座**：签名（`ed25519-dalek`）、TLS（`rustls`）、压缩（`flate2/miniz_oxide`）与内置 vendored `protoc` 彻底摆脱外部 OpenSSL/zlib 动态库依赖；核心协议、应用检测与网络检测纯算法库均支持直接编译至 `wasm32-unknown-unknown` 与 `linux-musl`。
- **许可证洁净**：全仓 Rust 与多语言 RASP 均为原创 Apache-2.0，Linux 内核 CO-RE BPF C 程序遵循 `Dual BSD/GPL`，TLS/QUIC 客户端指纹仅净室实现 **BSD-3-Clause `JA4`**（零 GPLv2-only、AGPL-3.0 或 FoxIO License 1.1 受限依赖）。

---

## 架构设计

仓库严格遵循 **四层纵向单向依赖 DAG**（`Tier 0 -> Tier 1 -> Tier 2 / Tier 3`）：Tier 1 共享库严禁反向依赖各防护面或 Master；Tier 2 各防护面横向零耦合；Tier 3 Master 仅依赖 Tier 1 纯库。

```mermaid
flowchart TB
    subgraph T0["Tier 0 · 跨语言线级协议契约层 (proto/)"]
        PROTO_DEF["CNCF OTLP Logs v1 · xdr.agent.v1（DSSE / OpenC2 / 五层级探针）"]
    end

    subgraph T1["Tier 1 · 跨面共享纯 Rust 核心库层 (crates/, 7 个纯库)"]
        XPROTO["xdr-proto<br/>OTLP/OCSF · DSSE · TUF-lite<br/>Community ID v1 · TrustedProxyExtractor"]
        XSPOOL["xdr-spool<br/>三级优先级队列 · 85%/15% 本地缓存<br/>防回拨幂等回执 · trust-state.json"]
        XSAFE["xdr-safepath<br/>防 TOCTOU · 防符号链接<br/>19 类伪文件系统拦截 · openat2"]
        XLSM["xdr-lsm-policy<br/>防自锁编译器<br/>584B 对齐 ABI · 1:1 仿真器"]
        XAPP["xdr-appsec-engine + xdr-appsec-ffi<br/>多方言词法 · 字节码 · 有界 DFA · IP 黑名单<br/>零 JSON TLV · C/JNI/N-API/Wasm · OTLP/DSSE"]
        XNET["xdr-netsec-engine<br/>零拷贝 DPI · 分片/TCP 抗逃逸重组<br/>BSD JA4 · QUIC · Whisper · HyperVision"]
    end

    subgraph T2["Tier 2 · 端侧独立防护数据面 (planes/, 彼此零运行期耦合)"]
        HOST["主机防护面 (planes/host)<br/>xdr-agent · xdr-tray（只读 IPC 隔离）<br/>CO-RE BPF 遥测 (4.18+) 与 LSM (5.17+)"]
        APP["应用防护面 (planes/app)<br/>深度进程内 RASP：<br/>Python · Go (Wasm) · Java (ASM/JNI) · Node (N-API)"]
        GW["协议网关防护面 (planes/gateway)<br/>xdr-gateway-guard（纯 Rust）<br/>HTTP/1.1 · FastCGI · MySQL 线协议代理"]
        NET["网络防护面 (planes/network)<br/>xdr-ndr-sensor（纯只读旁路）<br/>AF_PACKET TPACKET_V3 · .pcap/.pcapng"]
    end

    subgraph T3["Tier 3 · 100% 确定性多级控制与汇聚面 (master/, 零 AI / 零私钥)"]
        MASTER["xdr-master<br/>四通道隔离 · 分环灰度熔断 · 跨机因果缝合<br/>A → B → C → D 级联看门狗 · ≥90% 边缘降噪"]
        CTL["xdr-ctl（离线密钥与签名工具）<br/>密钥仪式 · 三平面防自锁预检 · DSSE 签发 · M-of-N 冷根恢复"]
    end

    SOC["北向 SOC / SIEM / OpenTelemetry Collector<br/>（Direct 与 Master 拓扑下 OTLP / OCSF Schema 100% 同构）"]

    PROTO_DEF --> XPROTO
    XPROTO --> HOST & APP & GW & NET & MASTER & CTL
    XSPOOL --> HOST & APP & GW & NET & MASTER
    XSAFE --> HOST & NET & MASTER
    XLSM --> HOST & MASTER & CTL
    XAPP --> APP & GW & MASTER & CTL
    XNET --> NET & MASTER & CTL

    CTL -.->|"离线签发 DSSE 信封"| MASTER
    HOST & APP & GW & NET -->|"严格 mTLS OTLP / 控制面（或直连）"| MASTER
    MASTER -->|"提权告警 + 折损聚合 (OTLP / OCSF)"| SOC
```

完整 Crate 依赖图、横向边界与 XDR ↔ Master ↔ SOC 三层职责切分详见 [docs/architecture.md](docs/architecture.md)。

---

## 防护面一览

| 防护面 / 层级 | 核心组件 | 目标平台与运行时 | 核心能力 | 详细文档 |
| --- | --- | --- | --- | --- |
| **主机面** (`planes/host`) | `xdr-agent`、`xdr-tray`、`xdr-host-status-ipc`、CO-RE BPF C | Linux（4.18+ 遥测 / 5.17+ BPF-LSM）、Windows、macOS（开发/仿真） | 双组纯 CO-RE C 内核引擎（`Dual BSD/GPL`）、多挂点有状态染色阻断、防自锁编译器与 1:1 仿真器、Conntrack NAT + `Community ID v1`、Windows `4624–4647` 登录血缘、容器 `openat2` 取件、VFS 变更期原子同步自保护 Inode、特权守护进程与非特权托盘物理隔离 | [planes/host/README.md](planes/host/README.md) |
| **应用面** (`planes/app`) | `rasp-python`、`rasp-go`、`rasp-java`、`rasp-node` | Python 3.9–3.14+、Go（`CGO_ENABLED=0`）、OpenJDK 17–23（虚拟线程安全）、Node.js 18–22+（ESM & CJS） | 四段同构进程内 RASP（`context/` + `sinks_common/` + `detectors_vm/` + `bridge/`），基于零 JSON 紧凑二进制 TLV（`XDRB`/`XDRV`）复用共享 Rust 引擎。覆盖多方言 SQLi、Shell/`argv[]`、路径穿越/Zip-Slip、Post-DNS SSRF/IMDS、JVM `.class` 与 Pickle 操作码静态解剖、V8 双层原型链污染防护与 `RUNTIME_CLASS_DUMP` 内存马取证 | [planes/app/README.md](planes/app/README.md) |
| **协议网关面** (`planes/gateway`) | `xdr-gateway-guard` | Linux、macOS、Windows（`#![forbid(unsafe_code)]`） | 独立进程外边界/Sidecar 线协议代理，覆盖 **HTTP/1.1**（防走私、逐跳头剥离、有界 `413` 增量体检测）、**FastCGI**（`FCGI_KEEP_CONN` 多请求完整检测）与 **MySQL/MariaDB**（握手能力位剥离、有界多包重组与真实 `SqlDialect::MySql` 词法检测）。HTTP/FastCGI 严守诚实边界（线性 DFA 虚拟补丁、受 `IpTrust` 门控的 `blocked_client_cidrs` 与专用 URI 路径遍历防护，绝不伪造 SQL/Shell 模板） | [planes/gateway/guard](planes/gateway/guard) |
| **网络面** (`planes/network`) | `xdr-ndr-sensor` | Linux 实时镜像（`AF_PACKET TPACKET_V3`）、跨平台离线（`.pcap` / `.pcapng`） | 纯只读旁路 NDR（零 TX 环、零内联丢包）。支持 3 层隧道剥离与对称分流、抗逃逸分片与 TCP 重组、单趟 SIMD + 有界 DFA + `Fuel` 字节码、Port-as-Hint L7 解析、流式文件提取、BSD `JA4` + QUIC v1/v2 Initial + *Whisper*/*HyperVision* 加密流量雷达、85%/15% 高危钉扎 `PcapRing` 取证 | [planes/network/README.md](planes/network/README.md) |
| **多级控制与签名面** (`master/`) | `xdr-master`、`xdr-ctl` | Linux、macOS、Windows（`#![forbid(unsafe_code)]`） | 四通道物理隔离（控制/数据/取件上传/Admin API）、持久化 mTLS `cert_fp <-> agent_id` 身份绑定、零私钥三平面预检、前向单调分环灰度熔断、`A -> B -> C -> D` 级联看门狗与反 SSRF 同域 `ActiveBackChecker`、跨机因果缝合、`>= 90%` `RegionalHoldBuffer` 噪声折损、离线密钥仪式与原样字节 M-of-N `root-recover` | [master/README.md](master/README.md) |

### 四语言深度进程内 RASP 矩阵

| 模块 | 原生桥接方式 | 接入入口 | 子文档 |
| --- | --- | --- | --- |
| `planes/app/rasp-python` | `ctypes` -> `libxdr_appsec_ffi` | WSGI/ASGI 中间件、`protect_web_app`、PEP 578 审计钩子 | [README](planes/app/rasp-python/README.md) |
| `planes/app/rasp-go` | `CGO_ENABLED=0` + `wazero` 解释器（`//go:embed` `.wasm`，零 `PROT_EXEC`） | `rasp.Engine` 中间件/包装器 + `go build -toolexec=xdr-go-weaver` | [README](planes/app/rasp-go/README.md) |
| `planes/app/rasp-java` | 纯 Rust 零头文件 JNI + OW2 ASM 9.7.1 | `-javaagent:rasp-agent-0.1.4.jar`（自动挂载 Bootstrap Spy） | [README](planes/app/rasp-java/README.md) |
| `planes/app/rasp-node` | Node-API v8（`xdr_rasp.node`） | `node --import ./planes/app/rasp-node/src/register.mjs app.mjs` | [README](planes/app/rasp-node/README.md) |

---

## 快速上手

### 环境要求

- **Rust 工具链**（Edition 2024；`xdr-proto` 内置跨平台 vendored `protoc`，无需安装外部 OpenSSL 或 zlib C 库）。
- **按需可选组件**：
  - Linux CO-RE BPF C 编译：LLVM `clang`
  - 四语言 RASP 测试：Python 3.9+、Go 1.24+、JDK 17+ & Maven、Node.js 18–22+
  - Wasm 目标（Go RASP 与纯算法库校验）：`rustup target add wasm32-unknown-unknown`

### 1. 克隆并构建 Workspace

```bash
git clone https://github.com/LordCasser/xdr.git
cd xdr

# 构建全部 14 个 Rust Workspace Crate
cargo build --workspace

# 校验核心二进制版本输出
cargo run -q -p xdr-agent -- version
cargo run -q -p xdr-ndr-sensor -- version
cargo run -q -p xdr-gateway-guard -- --version
```

### 2. 零外部依赖本地体验

**离线回放 `.pcap`/`.pcapng` 生成标准 OCSF JSONL**

```bash
cargo run -p xdr-ndr-sensor -- replay \
  --pcap /path/to/capture.pcapng \
  --out /tmp/ndr-events.ocsf.jsonl \
  --data-dir /tmp/xdr-ndr
```

**启动协议网关代理（静态模式输出 OCSF JSONL 到标准输出）**

```bash
XDR_CONTROL_MODE=static \
XDR_DATA_SINK=jsonl \
XDR_JSONL_PATH=- \
cargo run -p xdr-gateway-guard -- \
  --mode http \
  --listen 127.0.0.1:8080 \
  --upstream 127.0.0.1:18080 \
  --service demo-api
```

**离线零信任密钥仪式与策略预检（`xdr-ctl`）**

```bash
mkdir -p /tmp/xdr-keys

# 生成离线 Ed25519 角色密钥对（0600 + create_new 防覆写）
cargo run -q -p xdr-ctl -- keygen --role root    --out-priv /tmp/xdr-keys/root1.key --out-pub /tmp/xdr-keys/root1.pub
cargo run -q -p xdr-ctl -- keygen --role command --out-priv /tmp/xdr-keys/cmd.key   --out-pub /tmp/xdr-keys/cmd.pub
cargo run -q -p xdr-ctl -- keygen --role policy  --out-priv /tmp/xdr-keys/pol.key   --out-pub /tmp/xdr-keys/pol.pub
cargo run -q -p xdr-ctl -- keygen --role release --out-priv /tmp/xdr-keys/rel.key   --out-pub /tmp/xdr-keys/rel.pub

# 组装仅含公钥的 TrustState JSON（分发给 xdr-master 与各探针）
cargo run -q -p xdr-ctl -- root-init \
  --threshold 1 \
  --root-pub /tmp/xdr-keys/root1.pub \
  --command-pub /tmp/xdr-keys/cmd.pub \
  --policy-pub /tmp/xdr-keys/pol.pub \
  --release-pub /tmp/xdr-keys/rel.pub \
  --out /tmp/xdr-keys/trust-state.json

# 签发前离线执行三平面编译器与防自锁预检（支持 lsm | app | network）
cargo run -q -p xdr-ctl -- policy-verify --kind lsm --input /path/to/lsm-policy.json
```

**主机探针 CSR 准入流程**

```bash
# 1. 在端侧本地生成 0600 私钥与 CSR（私钥永不离机）
cargo run -p xdr-agent -- enroll-request /tmp/xdr-enroll

# 2. CA 签发主机证书后，原子写入凭据目录与 agent.env
cargo run -p xdr-agent -- enroll-apply /tmp/xdr-enroll
```

---

## 部署拓扑与配置

全仓通过三个正交环境变量彻底解耦**上行拓扑**、**控制面模式**与**数据面出口**：

| 正交维度 | 环境变量 | 可选值 | 默认值 |
| --- | --- | --- | --- |
| **上行拓扑** | `XDR_UPSTREAM_MODE` | `direct` · `master` | `direct` |
| **控制面接入** | `XDR_CONTROL_MODE` | `grpc` · `https-json` · `static` | `grpc` |
| **数据面出口** | `XDR_DATA_SINK` | `otlp-grpc` · `otlp-http` · `jsonl` | `otlp-grpc`（`static` 且无地址时默认 `jsonl`） |

### 核心共享环境变量

| 环境变量 | 作用说明 |
| --- | --- |
| `XDR_SERVER` / `XDR_OTLP_ENDPOINT` / `XDR_CONTROL_ENDPOINT` | 上游服务地址（`otlp-http` 仅在路径为空或 `/` 时自动补齐 `/v1/logs`） |
| `XDR_CA` / `XDR_CERT` / `XDR_KEY` | 严格三件套全有或全无 mTLS 门控；残缺配置启动即 fail-closed 退出 |
| `XDR_ROOT_TRUST_JSON` / `XDR_ROOT_TRUST_PATH` | 可选静态预置 M-of-N 离线冷恢复根锚（`MAX_ROOT_PUBKEYS = 16`） |
| `XDR_HOSTNAME` | 全仓唯一清洗截断主机名（`<= 253`B），确保控制面注册与 OTLP `host.name` 严格一致 |
| `XDR_GROUP` | 密码学策略作用域分组名（`group:<name>`，`1..=128`B；自动排除出 OTLP 工作负载提升集合） |
| `XDR_TRUSTED_PROXIES` | 逗号分隔可信反向代理 CIDR/IP，从右向左剥离 `X-Forwarded-For` 并输出 `IpTrust` |
| `XDR_KEEPALIVE_INTERVAL_SECS` | 零事件双通路保活周期（`1..=86400`，默认 `1800` 秒，含 `±10%` 抖动） |
| `XDR_COMMUNITY_ID_SEED` | 主机、NDR 与 SIEM 共用的 Corelight `Community ID v1` 种子（`0..=65535`，默认 `0`） |

完整线级协议、OTLP/OCSF 字段映射与各防护面专属环境变量请查阅 [docs/protocol.md](docs/protocol.md)。

---

## 安全模型

- **端到端零信任**：控制指令与策略更新绝不单纯依赖传输层认证；所有改变状态的远端载荷均须通过 CNCF DSSE v1（`ed25519-dalek` `verify_strict`）验签，绑定原子持久化的 `trust-state.json` 固定角色公钥、四大 `payloadType` 域隔离、目标 `agent_id`/`PolicyScope`、`min_valid_key_epoch` 与有效期。
- **反 `X-Forwarded-For` 投毒与优雅降级**：Tier 1 `TrustedProxyExtractor` 按 `XDR_TRUSTED_PROXIES` 严格**从右向左**剥离可信代理并标注 `IpTrust`（`direct_socket` | `trusted_proxy` | `untrusted_claim`）；`blocked_client_cidrs` 严禁基于未验证的 XFF 头部触发误封。
- **业务可用 Fail-Open、安全边界 Fail-Closed**：应用与网络检测引擎受确定性 `Fuel` 步数与 `catch_unwind` FFI 防护约束，单请求阻断绝不拖垮宿主业务；密码学验签、策略编译、mTLS 配置与内核自保护挂点一律 fail-closed。
- **任意命令双重默认封禁**：裸 Shell/PowerShell 执行（`CommandKind::Exec` / OpenC2 `start/xdr_shell_command`）同时受编译期特性 `--features arbitrary-exec` 与运行期开关 `allowRemoteExec` / `XDR_ALLOW_EXEC` 双重门控。
- **带外安全取证**：`FETCH_ARTIFACT`（主机文件、进程样本、Linux 容器 `openat2(RESOLVE_IN_ROOT)`、`RUNTIME_CLASS_DUMP`、`NETWORK_PCAP`、`NETWORK_EXTRACTED_FILE`）统一经 `xdr-safepath` 防 TOCTOU/符号链接/19 类伪文件系统校验，定长流式 `PUT` 直传预签名 HTTPS 对象存储，绝不占用控制面通道。
- **双门禁独立对抗审查**：所有 OpenSpec 规格变更均强制经过独立只读对抗审查（Gate R1 设计盲区补盲 + Gate R2 代码逐行审计），累计 14 轮审查与闭环记录见 [docs/research/08-adversarial-reviews-and-remediations.md](docs/research/08-adversarial-reviews-and-remediations.md)。

---

## 目录结构

```text
.
├── Cargo.toml                     # 根虚拟 Cargo Workspace（14 个 Rust Crate，Edition 2024）
├── CHANGELOG.md                   # SemVer 2.0.0 全仓变更日志
├── AGENTS.md                      # 四层架构红线与提交前验证门禁
├── proto/                         # Tier 0: CNCF OTLP Logs v1 + xdr.agent.v1 协议契约
├── crates/                        # Tier 1: 7 个跨面共享纯 Rust 核心库
│   ├── xdr-proto/                 #   OTLP/OCSF、OpenC2、Community ID v1、DSSE/TUF-lite、TrustedProxyExtractor、mTLS
│   ├── xdr-spool/                 #   三级优先级队列、85%/15% 本地磁盘缓存、防回拨幂等回执、trust-state.json
│   ├── xdr-safepath/              #   防 TOCTOU/符号链接/伪文件系统/FUSE/Windows UNC 与容器 openat2
│   ├── xdr-lsm-policy/            #   声明式 LSM 策略模型、防自锁编译器、584B ABI 与 1:1 仿真器
│   ├── xdr-appsec-engine/         #   纯 Rust 多方言词法、JVM/Pickle 字节码解剖、有界 DFA、可信 IP 阻断
│   ├── xdr-appsec-ffi/            #   二进制 TLV（"XDRB"/"XDRV"）、C-ABI/JNI/N-API v8/Wasm 与独立 OTLP/DSSE 运行时
│   └── xdr-netsec-engine/         #   零拷贝 DPI、分片/TCP 重组、L7 解析、文件提取、JA4/QUIC/Whisper/HyperVision
├── planes/                        # Tier 2: 端侧独立防护数据面（彼此零运行期耦合）
│   ├── host/                      #   CO-RE BPF C（遥测 + LSM）、xdr-agent、xdr-tray、status-ipc、卸载脚本
│   ├── app/                       #   四语言进程内 RASP：rasp-python、rasp-go、rasp-java、rasp-node
│   ├── gateway/                   #   进程外线协议代理：guard/（xdr-gateway-guard：HTTP/FastCGI/MySQL）
│   └── network/                   #   纯只读旁路 NDR：ndr-sensor/（xdr-ndr-sensor）
├── master/                        # Tier 3: 100% 确定性零 AI / 零私钥控制汇聚面
│   ├── ctl/                       #   xdr-ctl 离线密钥仪式、策略预检与签名 CLI
│   └── server/                    #   xdr-master 多级级联控制、看门狗、跨机关联与边缘降噪节点
├── docs/                          # architecture.md、protocol.md、release.md 与 research/
└── openspec/                      # 8 大正交权威 OpenSpec 能力面规格（specs/）
```

---

## 构建与验证

### 基础 Rust 检查与全仓测试

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
```

<details>
<summary><strong>完整多目标验证矩阵（Wasm、隔离 RASP 产物、双架构 CO-RE BPF C、跨平台与 OpenSpec）</strong></summary>

```bash
# 1. xdr-proto 特性矩阵与 4 路零 C wasm32 纯算法检查
cargo check -p xdr-proto --no-default-features
cargo check -p xdr-proto --no-default-features --features client
cargo check -p xdr-proto --no-default-features --features server
cargo check -p xdr-proto --no-default-features --target wasm32-unknown-unknown
cargo check -p xdr-appsec-engine --target wasm32-unknown-unknown
cargo check -p xdr-appsec-ffi --no-default-features --target wasm32-unknown-unknown
cargo check -p xdr-netsec-engine --target wasm32-unknown-unknown

# 2. 隔离构建多语言 RASP 动态库 / Node-API v8 插件 / Wasm 模块
cargo build --release -p xdr-appsec-ffi
cargo build --release -p xdr-appsec-ffi --features node-napi --target-dir target/node-napi-build
cargo build --release -p xdr-appsec-ffi --no-default-features --target wasm32-unknown-unknown

# 3. 主机探针 arbitrary-exec 特性门控检查与回归测试
cargo clippy -p xdr-agent --all-targets --features arbitrary-exec -- -D warnings
cargo test -p xdr-agent --all-targets --features arbitrary-exec

# 4. 双架构纯 CO-RE C 内核引擎零警告编译（x86_64 与 arm64，Dual BSD/GPL）
clang -target bpfel -D__TARGET_ARCH_x86   -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/telemetry/xdr_telemetry.bpf.c -o /tmp/xdr_telemetry_x86.bpf.o
clang -target bpfel -D__TARGET_ARCH_arm64 -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/telemetry/xdr_telemetry.bpf.c -o /tmp/xdr_telemetry_arm64.bpf.o
clang -target bpfel -D__TARGET_ARCH_x86   -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/lsm/xdr_lsm.bpf.c -o /tmp/xdr_lsm_x86.bpf.o
clang -target bpfel -D__TARGET_ARCH_arm64 -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/lsm/xdr_lsm.bpf.c -o /tmp/xdr_lsm_arm64.bpf.o

# 5. 四语言 RASP 全量回归测试
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s planes/app/rasp-python/tests
(cd planes/app/rasp-go && CGO_ENABLED=0 go test -count=1 ./... && go test -race -count=1 ./...)
(cd planes/app/rasp-java && mvn test)
node --test planes/app/rasp-node/test/*.test.mjs

# 6. 跨平台检查（Windows MinGW 与 Linux musl）与 OpenSpec 全量校验
CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc cargo clippy -p xdr-agent -p xdr-ndr-sensor -p xdr-gateway-guard --target x86_64-pc-windows-gnu -- -D warnings
cargo clippy -p xdr-safepath -p xdr-netsec-engine --target x86_64-unknown-linux-musl -- -D warnings
cargo clippy -p xdr-lsm-policy --features aya-pod --target x86_64-unknown-linux-musl -- -D warnings
openspec validate --all
```

</details>

---

## 文档索引

| 文档 | 内容范围 |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | 四层依赖 DAG、跨面解耦红线与 XDR ↔ Master ↔ SOC 三层职责切分 |
| [docs/protocol.md](docs/protocol.md) | 开放线级协议（OTLP/OCSF/gRPC/HTTPS-JSON）、DSSE/TUF-lite 验签与全量环境变量参考 |
| [docs/release.md](docs/release.md) | 五轴版本解耦、SemVer 规则、多语言锁步清单与离线 DSSE 发布流水线 |
| [docs/research/README.md](docs/research/README.md) | 全方向架构演进深度调研与 [14 轮独立对抗审查台账](docs/research/08-adversarial-reviews-and-remediations.md) |
| [openspec/specs/](openspec/specs) | 8 大正交权威 OpenSpec 能力规格（`spec.md` + `design.md`） |
| [CHANGELOG.md](CHANGELOG.md) | 版本演进变更日志（`v0.1.0` – `v0.1.4`） |
| [AGENTS.md](AGENTS.md) | 架构红线、双门禁对抗审查流程与提交前验证门禁 |

---

## 版本规范与参与贡献

- **版本管理**：遵循 [Semantic Versioning 2.0.0](https://semver.org/)，Rust Workspace、Python/Node/Java RASP 与嵌入式 Wasm 锁步同版发布（详见 [docs/release.md](docs/release.md)），正式 Git Tag 严格不可变。
- **参与贡献**：所有可观察行为、协议或安全边界变更遵循规格先行流程（`propose -> Gate R1 设计审查 -> apply -> Gate R2 实现审计 -> archive`），提交 PR 前请先阅读 [AGENTS.md](AGENTS.md)。
- **安全漏洞披露**：如发现潜在安全漏洞，请通过 GitHub Security Advisories 或私下渠道负责任披露，避免直接在公开 Issue 中暴露利用细节。

## 许可证

- **Workspace 与多语言 RASP 模块**：[Apache License 2.0](LICENSE)
- **Linux CO-RE BPF C 内核程序**（`planes/host/bpf/`）：按内核 BPF 辅助函数要求采用 **BSD / GPL 双重许可（`Dual BSD/GPL`）**
- **TLS/QUIC 客户端指纹**（`crates/xdr-netsec-engine`）：净室实现的 **BSD-3-Clause `JA4`** 规范
