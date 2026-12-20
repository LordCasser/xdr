# 控制汇聚面（`master/`）、TUF 零信任密钥体系与高吞吐列式遥测管道演进调研

随着本仓引入 `XDR_UPSTREAM_MODE=direct|master` 双上行拓扑，并在 Tier 3 规划独立控制与汇聚面 [`master/`](../architecture.md)，大规模集群管理面临三道绕不过去的硬门槛：**私钥失陷下的零信任恢复能力、十万级并发 mTLS 长连接的连接与内存收敛，以及突破 `raw_json` CPU/带宽天花板的列式遥测管道**。

本文首先对活跃提案 `harden-signer-rotation-and-boot-verify` 进行密码学攻击面审校，再结合 **TUF（ACM CCS 2010）**、**Uptane**、**OCSF** 与 **OpenTelemetry Arrow Protocol（OTAP）** 给出 `master/server` 的系统演进架构。

---

## 1. 审校 `harden-signer-rotation-and-boot-verify`：从线性自背书升级为 TUF 双层零信任

### 1.1 单层线性轮换的致命弱点：Epoch 耗尽与人质锁定攻击

活跃提案 `harden-signer-rotation-and-boot-verify` 规划通过新指令 `ROTATE_COMMAND_SIGNER` 实现全网无停机公钥轮换：由当前在线 `command-signer` 私钥对 `{next_command_signer_pubkey, next_key_epoch}` 签名，探针核验旧签名与单调递增的 `next_key_epoch > current_key_epoch` 后原子切换并持久化。

这套单层自背书机制在**计划内例行轮换**下能正常工作，但在安全界最关心的**在线签名私钥泄露应急场景（Key Compromise Recovery）**中存在灾难性的结构缺陷：
- **Epoch 耗尽 / 人质锁定攻击（Epoch Exhaustion Hostage Attack）**：一旦攻击者从 CI/CD、控制面内存或 KMS 窃取了当前在线 `command-signer` 私钥，攻击者不需要跟防守方赛跑谁能保住旧密钥——攻击者只需抢先向全网探针广播一条用泄露私钥签名的合法 `ROTATE_COMMAND_SIGNER` 指令，将 `next_command_signer_pubkey` 换成攻击者自己的公钥，并把 `next_key_epoch` 直接设为 `u64::MAX`（或远超正常序列的极大值）。
- **后果**：探针核验签名完全合法、单调性满足，立即原子切换并永久落盘！此后即便防守方找回了离线备份或重建了 Master 集群，由于全网探针已不再信任旧公钥且单调 `epoch` 被顶死在 `u64::MAX`，**防守方彻底丧失对全网十万台探针的远程控制权，只能逐台人工登机卸载重装**。

### 1.2 落地极简 TUF / Uptane 双层角色与门限信任体系

2010 年 ACM CCS 经典论文 **TUF（*Surviving Compromises of Repositories*, Samuel et al.）** 及车联网扩展标准 **Uptane** 用严格的角色分离（Separation of Duties）与门限签名（Threshold Signatures）从数学上根除了上述单点失效。面向本仓轻量纯 Rust 实现（可借鉴 AWS 开源的 Apache-2.0/MIT Rust 库 `tough` 思想，在 [`crates/xdr-proto`](../../crates/xdr-proto) 中自研零膨胀精简版），无需照搬完整仓库元数据树，仅需引入两层最小角色集合：

```mermaid
flowchart TD
    ROOT["Level 1: Offline Cold Root（冷恢复根）\nM-of-N 门限 Ed25519（如 2-of-3 硬件密钥 / HSM）\n内置于安装包或准入钉扎，持单调 root_version\n职责：仅在离线安全室签发/吊销在线职能委托，永不触网"]

    CMD["Level 2A: command-signer\n域: xdr-command-v1\\0\n短期有效期 + key_epoch\n签发实时处置与配置指令"]
    POL["Level 2B: policy-signer\n域: xdr-policy-v1\\0\n短期有效期 + policy_epoch\n签发 LSM / AppSec / XDP 策略包"]
    REL["Level 2C: release-signer\n域: xdr-agent-release-v1\\0\n短期有效期\n签发自升级二进制包"]

    ROOT -- "2-of-3 门限签名委派\n可随时无条件吊销并重置子 epoch" --> CMD
    ROOT -- "2-of-3 门限签名委派" --> POL
    ROOT -- "2-of-3 门限签名委派" --> REL
```

**关键密码学不变量（建议纳入 `harden-signer-rotation-and-boot-verify` 修订版）**：
1. **离线冷恢复根（Offline Root）压制一切在线职能密钥**：探针本地持久化一份极小的 `root-trust.json`（包含 $N=3$ 把离线 Ed25519 根公钥、门限 $M=2$ 与单调 `root_version`）。任何在线 `command-signer` 泄露后，安全团队只需在离线环境动用 2 把硬件冷密钥签发 `root_version + 1` 的新委托清单，**直接声明吊销泄露的在线公钥并重置其子 `key_epoch = 1`**。哪怕攻击者此前把子 `key_epoch` 顶到 `u64::MAX`，探针在核验到更高 `root_version` 的合法 2-of-3 根签名后，立即无条件清除攻击者公钥并恢复防守方控制权！
2. **职责隔离与短期有效期（防冻结攻击 Freeze Attack）**：将高频率运行的 `command-signer`、策略发布用的 `policy-signer` 与发版用的 `release-signer` 彻底拆成三把不同密钥，各自附带显式过期时间（如 90 天）与独立域隔离前缀（`xdr-command-v1\0`、`xdr-policy-v1\0`、`xdr-agent-release-v1\0`），防止单个在线面失陷横向穿透到二进制自升级供应链。
3. **防跨语言 JSON 规范化验签脆断（审校缺陷 F7）**：
   `harden-signer-rotation-and-boot-verify` 计划以 `POLICY_BUNDLE_CONTEXT` 对落盘策略包做启动期防篡改验签。**绝不可对“反序列化后再 `serde_json::to_vec` 重序列化”的 JSON 计算 SHA-256 或 Ed25519 签名！** 一旦上游 Master 使用 Go / Python / Java 签发策略，键排序差异、浮点格式化（`1.0` vs `1`）、Unicode 转义（`\u003c` vs `<`）或尾随换行差异都会导致 Rust 探针验签全部失败。
   - **唯一稳健做法**：在线协议与落盘信封中，签名对象固定为**原始未改动 UTF-8 字节流 `policy_raw_bytes`**（在 `SignedPolicyBundle` 中以 `bytes` 字段原文透传，探针先对 `policy_raw_bytes` 校验 Ed25519 签名与防回滚版本号，再落盘原字节并反序列化给 `xdr-lsm-policy` 编译；若未来确需跨语言结构化签名，则严格采用 **RFC 8785 JSON Canonicalization Scheme (JCS)**）。
4. **防断电损坏与防状态回滚落盘原语**：所有密钥状态（`root-trust.json`、`signer-state.json`）与策略信封更新必须严格执行 `write(tmp) -> fsync(tmp) -> atomic rename(tmp, target) -> fsync(parent_dir)` 四步法；在 Linux/Windows 上可进一步探讨对接主机 TPM 2.0 NV 单调计数器作为高密环境的防镜像快照回滚增强选项。

---

## 2. `master/server` 十万级并发连接汇聚与零自锁灰度闭环

当 `master/server` 通过 [`crates/xdr-proto`](../../crates/xdr-proto)（`--features server,tls`）承接 50,000 至 200,000 台主机、应用与网络探针时，直接拿默认参数的 `tonic` + `hyper` + `rustls` 上线会立刻撞上三个经典高并发工程墙。

### 2.1 十万级 mTLS HTTP/2 双向流性能与内存深坑

1. **HTTP/2 每流滑动窗口的内存放大效应**：
   `hyper` / `tonic` 默认配置往往提供 1 MiB 级别的 `initial_stream_window_size` 与 `initial_connection_window_size`。在 100,000 台探针同时保持长连接双向流的场景下，如果连接层和流缓冲区按默认大窗口扩张，光空载连接状态与读缓冲就会吃掉 20–40 GB 内存。
   - **调优红线**：在 `master/server` 的 `tonic::transport::Server` 中显式收紧 `initial_stream_window_size(64 * 1024)`、`initial_connection_window_size(128 * 1024)`、`max_concurrent_streams(4)`，并关闭不必要的 HTTP/2 自适应大窗口膨胀；对 Rust 侧全局分配器接入 `jemalloc`（Linux `tikv-jemallocator`）防止长连接频繁上下线引发系统 glibc `malloc` 内存碎片滞留。
2. **网络闪断后的 TLS 握手与 `PING` 惊群风暴（Thundering Herd）**：
   机房交换机或负载均衡器闪断 10 秒后，十万台探针若在固定周期（如每 3 秒）同步重连，瞬间涌入的十万次 Ed25519/ECDSA mTLS 完整握手会直接把 Master CPU 打到 100% 引发连环超时雪崩。
   - **治理手段**：端侧 `xdr-proto` 重连退避强制引入 **Full Jitter 指数退避**（随机抖动分布）；Master 侧配置 **Token Bucket 连接准入限流**、开启 **TLS 1.3 Session Ticket 复用来降低重连非对称加密开销**，并设置带随机偏移的 `max_connection_age`（如 6 小时 ± 15%）通过优雅 `HTTP/2 GOAWAY` 实现负载均衡器扩容后的连接自动再平衡。
3. **控制信令流与大吞吐遥测流的物理分离**：
   在单条长连接内复用低频高优先级的控制指令（`AgentCommand` / `Health`）与高频大载荷的遥测流，在网络拥塞时极易出现 HTTP/2 连接级队头阻塞（HOL Blocking）——大量低优先级审计事件占满连接发送窗口，导致管理员下发的紧急 `ISOLATE_HOST` 或策略回滚指令卡在队列里。
   - **架构演进**：在 `master/server` 侧将 **Control Plane Stream（高优先级指令与心跳，低内存占用、强保活）** 与 **Telemetry Ingest Endpoint（批次压缩上传、允许背压触发端侧 `xdr-spool` 85%/15% 分级降级）** 解耦至独立 HTTP/2 流或独立连接池/端口，确保控制面在遥测洪峰下依然毫秒级可达。

### 2.2 Master 侧“下发前仿真 + 分环灰度 + 自动熔断回滚”闭环

[`docs/architecture.md`](../architecture.md) 确立了 `master/server` 与 `planes/host` 共享 [`crates/xdr-lsm-policy`](../../crates/xdr-lsm-policy) 的单向依赖结构，这带来一项远超常规 Agent 管理平台的杀手级能力——**发布前零盲飞确定性验证**：

```mermaid
flowchart LR
    EDIT["安全工程师提交声明式策略\n(LSM / AppSec / XDP)"]
    SIM["Master 内置静态编译器 + 1:1 仿真器\n1. 防自锁静态拒绝\n2. 回放过去 24h 生产抽样遥测评估误杀率"]
    SIGN["离线/受控 policy-signer 签发\nSignedPolicyBundle (原文 raw_bytes)"]
    R0["Ring 0: 1% 灰度集群\n强制 observe_only 观察 30min"]
    R1["Ring 1: 5% 灰度集群\n切换 compatible 观察 2h"]
    R2["Ring 2: 100% 全网滚动\n按批次推进至 enforcing"]
    CB["自动熔断看门狗\n监控 Health: lsm_degraded / block_rate_spike /\nappsec_budget_exceeded / 心跳失联率"]

    EDIT --> SIM --> SIGN --> R0 --> R1 --> R2
    R0 -. "指标异常" .-> CB
    R1 -. "指标异常" .-> CB
    R2 -. "指标异常" .-> CB
    CB -- "自动下发上一稳定版本回滚" --> R0
```

- **下发前 1:1 回放预检**：策略在签名前先由 Master 直接调用 `crates/xdr-lsm-policy` 与未来 `crates/xdr-appsec-engine` 进行静态防自锁校验，再在 Master 侧拿目标分组过去 24 小时的抽样进程/文件/请求事件跑一遍 1:1 仿真器，直接算出“如果现在开启 `enforcing`，将拦截哪几个业务进程”，把高危误配置消灭在签发之前。
- **自动熔断防全网雪崩**：全网灰度期间，Master 实时聚合各 Ring 上报的 `Health` 快照——一旦出现探针心跳失联率跃升（例如误杀系统关键进程或网络组件）、`lsm_degraded` 飙升、单机阻断频次突破基线 10 倍，或 Wasm/RASP `budget_exceeded` 率超阈值，立即触发自动回滚至上一稳定策略版本，阻断故障扩散。

---

## 3. 高吞吐遥测传输与存储管道演进：OCSF + OpenTelemetry Arrow（OTAP）

### 3.1 当前 `AgentEvent.raw_json` 在十万级 EPS 下的结构性瓶颈

审视 [`proto/xdr/agent/v1/agent.proto`](../../proto/xdr/agent/v1/agent.proto)，当前 `AgentEvent` 通过强类型路由头（`kind`、`severity`、`host`、`source`）配合非结构化字符串 `string raw_json` 传输事件主体。在单机验证和数千台小规模集群中，这种方式扩展灵活、改动协议成本极低；但当 Master 汇聚节点面临 **100,000 – 1,000,000 EPS（每秒事件数）** 规模时，逐行 `raw_json` 暴露出三重瓶颈：

1. **序列化与反序列化 CPU 墙**：端侧拼装 JSON 字符串，Master 接收后如果要做关联分析（如第 4 篇的战术溯源图）、字段路由或写列式库，必须对每一条事件再做一次完整 UTF-8 JSON 反序列化与哈希表构建，实测往往吞噬掉 Master 40%–60% 的核心 CPU。
2. **高频重复元数据造成的带宽浪费**：同一台主机一秒钟发出的 200 条事件里，`host`、`pod_namespace`、`image_digest`、`binary_path`（如 `/usr/sbin/nginx`）等长字符串被逐条重复编码上百次，即便外层套 gzip/zstd，行式压缩窗口也远不如列式字典编码高效。
3. **跨防护面字段命名漂移**：如果没有统一的行业语义模型约束，主机面叫 `remote_ip`、应用面叫 `client_addr`、网络面叫 `dst_ip`，上游分析引擎与溯源图很快就会淹没在无止境的 ETL 适配胶水代码中。

### 3.2 平滑两级演进：OCSF 语义对齐 + OTAP 列式批传输

无需推倒重来破坏现有的轻量 `xdr.agent.v1` 端侧协议，建议分两段平滑演进：

| 链路区间 | 演进方案 | 核心工程收益与约束 |
| --- | --- | --- |
| **端侧 `planes/*` -> `master/server`** | 保持 `xdr.agent.v1.AgentService` mTLS gRPC 契约稳定；在 `AgentEvent` 内新增**对齐 OCSF v1.3+ 语义的强类型 Protobuf `oneof payload`**（`ProcessActivity`、`FileActivity`、`NetworkActivity`、`HttpActivity`、`LsmDecision`、`McpActivity`），仅将长尾扩展字段保留在可选 `raw_json` 或 `map<string, string>` | 端侧继续保持零重型依赖（无需把体积庞大的 Arrow 编解码库塞进每个轻量探针或 Wasm 模块）；消除 95% 高频核心事件的 JSON 编解码 CPU 开销，并强制四防护面采用统一的 OCSF 实体命名 |
| **`master/server` -> 上游分析中心 / 湖仓** | 采用 **OpenTelemetry Arrow Protocol（OTAP）** 设计范式：Master 在内存中将数十毫秒微批内的同构 OCSF 事件按列装配为 **Apache Arrow `RecordBatch`**，对高频重复字符串列（主机名、镜像、路径、规则 ID）启用 **Dictionary Encoding（字典编码）+ `zstd` 帧压缩**，经 gRPC 流式推送 | 实测（OpenTelemetry Arrow 社区公开基准）相比常规行式 Protobuf/JSON **再降低 2x–5x 跨机房网络带宽**；分析侧与 **ClickHouse / Apache Parquet / DuckDB** 可实现近似零反序列化（Zero-Copy Vectorized Ingest）直接入库与向量化检索 |

**存储分层落地建议（面向开源/自建上游分析中心）**：
- **热层（近 7–14 天战术溯源与告警调查）**：**ClickHouse**（按 `(tenant_id, toStartOfHour(ts), host_id, event_class)` 分区排序，搭配 `BloomFilter` 索引覆盖 `traceparent`、`ja4`、`sha256`、`tgid`，支持毫秒级跨面子图点查）。
- **温冷层（30–365 天合规留存与跨月 APT 狩猎）**：直接由 Master 或流消费节点将 Arrow `RecordBatch` 原生落盘为 **S3 / MinIO 上的 Apache Parquet**（Zstd 压缩，配合分区目录裁剪），调查时通过 **DuckDB / DataFusion** 无集群开销按需即时扫描，将存储成本压缩至传统 Elasticsearch 集群的 1/10 以下。

---

## 4. Layer 5 架构决断记录（ADR：100% 确定性中间控制/调度/过滤层，零 AI 耦合）

经架构定稿，Tier 3 `master/`（`master/server` `xdr-master` + `master/ctl` `xdr-ctl`）明确锁定为**100% 确定性的大规模探针中间管控、调度与日志过滤汇聚层**，不引入任何大模型/AI 研判逻辑：

1. **控制面与数据面双通路物理分离**：南向控制通路（gRPC `AgentService` + HTTPS-JSON `/v1/xdr/{enroll,poll,receipts}` + 预签名取件端，收紧 HTTP/2 流窗口 `64 KiB` / `128 KiB`）与南向数据通路（标准 OTLP gRPC `LogsService/Export` + HTTP `POST /v1/logs`，带精确 `rejected_log_records` 背压门控）独立监听隔离，遥测洪峰绝不阻塞心跳、应急处置与灰度回滚。
2. **零私钥直通（Air-Gapped DSSE Relay）与分环健康熔断调度**：策略下发前直接调用 Tier 1 的 `xdr-lsm-policy`、`xdr-appsec-engine`、`xdr-netsec-engine` 执行静态防自锁预检；默认支持零私钥中继离线 `xdr-ctl` 签发的 DSSE 信封（Master 被攻破也无法伪造全网指令），按 Ring 渐进调度并基于探针 `Health` 失联率/降级率/篡改告警自动触发熔断与回退。
3. **局部跨主机确定性关联与防投毒时钟校准**：维护有界 9 采样中位数 `clock_offset_ns`（硬钳位 `±15 min` 防恶意失陷探针伪造时钟投毒），按 `Community ID v1` / `xdr.nat_community_id` / 五元组精密缝合跨机进程边（`remote_login` / `remote_connect`）、横向喷洒与因果图约束时序序列（`SameProcess`、`DescendantOf`、`SameLoginSession`、`ViaRemoteEdge`、`ViaTraceId`）。
4. **端侧误报消减与“扣留背景流、按因果提权上送”上行过滤**：内置确定性范围抑制规则与集群流行度基线抑制（高危确定性阻断、协议逃逸、篡改与喷洒具备不可自动抑制安全底线）；常规 `Low` 背景遥测在局部 `RegionalHoldBuffer` 内留存并仅向上层输出紧凑周期 Rollup 摘要，一旦命中真实告警/跨机边则自动回捞并完整提权导出其 16 跳祖先进程树与关联网络/DNS/HTTP 子图，将向上层吐出的冗余日志量压降 85%–95%。
5. **多级隔离网域 Master 树与级联看门狗（`A -> B -> C -> D`）**：每台 `xdr-master` 既可作为下级探针/子 Master 的南向服务端，也可通过完全相同的控制/数据双通路注册至上级 Master（`PROBE_LAYER_MASTER = 5`，防火墙仅需放通相邻 Master 间端口，`hop_path` 上限 16 防环路，基于证书绑定的 `SubtreeRouteTable` 支撑 `D -> C -> B -> A` 指令下发与 `A -> B -> C -> D` 回执冒泡）。所有叶探针与各级 Master 均按可配置周期（`XDR_KEEPALIVE_INTERVAL_SECS`，默认 `1800s` = 30 分钟）在零业务事件时也定时上送控制面与数据面保活；下级失联时直接上级在同隔离网域内先执行确定性 `ActiveBackChecker` 反查（生命周期/下线登记表 `LifecycleRegistry` + 严格限域 TCP 存活探测 `Connected`/`RST` + 同域 `ndr-sensor`/兄弟节点被动流量见证）消除正常下线误报，按既定策略先行本级处置，无法恢复再向更上级上报唯一精确断链位置（`broken_edge` 与受影响子树规模），避免中间链路断开引发成千上万条叶节点误报风暴。
