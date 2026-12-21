# XDR Monorepo 全仓独立对抗性审查与闭环修复台账（Gate R1 + Gate R2 + 全仓 6 路复审）

本文档记录本 XDR Monorepo 落地 **“双门禁独立只读对抗审查（Two-Gate Independent Adversarial Review）”** 治理制度以来的全部 14 轮独立审查结果、关键缺陷机理与代码闭环验证事实。

## 1. 双门禁独立只读对抗审查治理方法

为杜绝“设计者自审盲区”和“实现偏离安全边界”，仓库已将该流程永久固化为 [`AGENTS.md`](../../AGENTS.md) **红线 #6**：

1. **Gate R1（立项/规格补盲门禁）**：每份 OpenSpec 变更提案完稿后、正式编码前，必须派遣独立只读审计子代理（`adversarial-reviewer`，禁用写工具）从攻击者与运维故障视角逐条挑刺边界竞态、密码学逃逸、资源耗尽与架构耦合，并合入规格修订通过 `openspec validate --all`。
2. **Gate R2（实现后代码对抗审计门禁）**：全部实现代码与单元测试就绪后、OpenSpec 归档前，必须派遣全新的独立只读审计子代理逐行审计源码与测试覆盖，所有确认有效的 `CRITICAL` / `HIGH` / `MEDIUM` 发现均须落盘修复、补充针对性对抗回归测试并复验通过，方可归档。

## 2. 全仓 14 轮独立对抗审查总览

| 轮次 | 门禁阶段 | 覆盖范围 | 发现分级统计 | 闭环状态 |
| --- | --- | --- | --- | --- |
| **`R-L1`** | 追溯代码审计 | Tier 0/1 `xdr-proto`、`xdr-spool`（DSSE/TUF-lite/OpenC2/OTLP/Spool） | 2C / 6H / 6M / 3L（17 项） | 100% 修复（`xdr-proto` 54/54、`xdr-spool` 31/31） |
| **`R-L2`** | 追溯代码审计 | Tier 1/2 `planes/host/{bpf,agent}`、`xdr-lsm-policy`、`xdr-safepath` | 5C / 11H / 3M / 1L（20 项） | 100% 修复（`xdr-lsm-policy` 26/26、`xdr-safepath` 7/7、`xdr-agent` 197/197 & `arbitrary-exec` 200/200、Clang BPF `x86`/`arm64` `-Werror` 通过） |
| **`R-L3`** | 追溯代码审计 | Tier 1/2 `xdr-appsec-engine`、`xdr-appsec-ffi`、`planes/app/rasp-{python,go,java,node}` | 8C / 13H / 7M / 4L（32 项） | 100% 修复并重建三类隔离产物（`engine` 25/25、`ffi` 24/24、Py 16/16、Go `CGO_ENABLED=0`+`-race`、Java 13/13、Node 19/19） |
| **`R-L4-Spec`** | Gate R1 规格审计 | Layer 4 纯旁路 NDR OpenSpec 提案 | 4C / 7H / 3M / 1L（15 项） | 100% 合入规格与 `xdr-netsec-engine` / `xdr-ndr-sensor` 实现 |
| **`R-L4-Code`** | Gate R2 代码审计 | `community_id.rs`、`xdr-netsec-engine`、`planes/network/ndr-sensor` | 4C / 9H / 5M / 1L（19 项） | 100% 修复并归档（`xdr-netsec-engine` 45/45、`xdr-ndr-sensor` 17/17、Windows MinGW & Linux-musl `AF_PACKET` 零警告） |
| **`R-L5-Spec`** | Gate R1 规格审计 | Layer 5 确定性 `xdr-master` / `xdr-ctl` OpenSpec 提案 | 5C / 7H / 5M（17 项） | 100% 合入规格设计 |
| **`R-L5-Cascade-Spec`** | Gate R1 增量规格审计 | 多级隔离网域 `A->B->C->D` 级联看门狗与 `ActiveBackChecker` 增量规格 | 3C / 5H / 2M（10 项） | 100% 合入规格并在实现中落地 |
| **`R-L5-Code`** | Gate R2 代码审计 | `master/ctl`（`xdr-ctl`）与 `master/server`（`xdr-master`） | 4C / 10H / 5M / 1L（20 项） | 100% 修复并归档（`xdr-ctl` 12/12、`xdr-master` 37 单元 + 5 端到端集成） |
| **`Round 9`** | 全仓 6 路独立深度复审 | 全仓 285 个文件（13 个 Rust Crate、双组 CO-RE BPF C、Python/Go/Java/Node 四语言 RASP、Proto、7 大 OpenSpec 规格与文档） | 5C / 23H / 17M / 7L（52 项） | 52/52 按 Tier 1 权威归属单源根治并补齐跨层端到端回归测试 |
| **`Round 10`** | Owner 架构审查 + Gate R1 规格审计 + Gate R2 双路代码审计 | `refactor-gateway-plane-and-owner-remediations`（新增 Tier 2 `planes/gateway/guard` / `xdr-gateway-guard`、`xdr-proto`、`xdr-appsec-ffi`、`xdr-lsm-policy`、`xdr-netsec-engine`、`planes/host/{bpf,agent}`、`planes/network/ndr-sensor`、`master/server`、8 大权威规格与文档） | Owner 12 项（4C/6H/2M）+ Gate R1 12 项（2C/5H/4M/1L）+ Gate R2 双路 18 项（`GW` 1C/5H/4M/2L + `R2-HNM-01..06` 6 项），合计 42 项 | 42/42 闭环修复并补齐跨层/双架构对抗回归测试 |
| **`Round 11`** | Gate R1 规格审计 + Owner 架构审查 + Gate R2 双路代码审计 | `preserve-master-northbound-workload-attrs`（`crates/xdr-proto/src/{otlp,lib}.rs`、`master/server/src/conduits/data_otlp.rs`、`crates/xdr-appsec-ffi/src/runtime.rs`、`planes/gateway/guard/src/proxy_{http,fastcgi,mysql}.rs`、规范契约与文档） | Gate R1 8 项（2C/3H/2M/1L）+ Owner 架构审查 4 项 + Gate R2 7 项（`R2-HIGH-01..02`、`R2-MED-01..02`、`R2-LOW-01..02`、`R2-WL-LOW-02`，即 2H/2M/3L），合计 19 项 | 19/19 闭环修复并补齐跨平面/多跳/抗放大对抗回归测试 |
| **`Round 12`** | Gate R1 规格审计 + Gate R2 代码审计 | `unify-openc2-command-id-uuid-contract`（`crates/xdr-proto`、`crates/xdr-spool`、`crates/xdr-appsec-ffi`、`planes/network/ndr-sensor`、`planes/host/agent`、`master/{ctl,server}`、`docs/protocol.md` 与跨层 OpenSpec 规格） | Gate R1 6 项（3H/2M/1L）+ Gate R2 9 项（2H/4M/3L），合计 15 项 | 15/15 闭环修复并补齐跨 Tier 1/2/3 与 `--no-default-features` 对抗回归测试 |
| **`Round 13`** | Gate R1 规格审计 + Gate R2 双路代码审计 | `add-scoped-policy-receipt-query-and-client-ip-block`（`crates/{xdr-proto,xdr-appsec-engine,xdr-appsec-ffi}`、`planes/{host/agent,network/ndr-sensor,gateway/guard,app/rasp-*}`、`master/{ctl,server}`、5 份 OpenSpec 权威规格与文档） | Gate R1 14 项（2C/7H/4M/1L）+ Gate R2 双路 19 项（Scope A 1C/3H/5M/2L + Scope B 2H/4M/2L），合计 33 项 | 33/33 闭环修复并补齐跨层/多级级联/四语言 RASP 对抗回归测试 |
| **`Round 14`** | Gate R1 规格审计 + Gate R2 全量与 Linux 静态代码审计 | `fix-self-defense-inode-lifecycle-and-fleet-isolation-status`（`planes/host/bpf/{include,lsm}`、`crates/xdr-lsm-policy`、`planes/host/agent`、`master/server`、3 份 OpenSpec 权威规格与文档） | Gate R1 10 项（2C/5H/2M/1L）+ Gate R2 10 项（0C/3H/3M/4L），合计 20 项 | 20/20 闭环修复并补齐 `aya-obj` 匿名联合体 CO-RE、并发压测与 3 级级联回归测试 |

合计：**14 轮独立对抗审查，捕获并闭环修复 331 项高价值设计盲区与代码漏洞**（前 9 轮 202 项含 40C / 91H / 53M / 18L；第 10 轮 42 项含 Owner 4C/6H/2M、Gate R1 2C/5H/4M/1L、Gate R2 双路 `GW` 1C/5H/4M/2L 与 `R2-HNM-01..06` 6 项；第 11 轮 19 项含 Gate R1 2C/3H/2M/1L、Owner 架构审查 4 项、Gate R2 2H/2M/3L；第 12 轮 15 项含 Gate R1 3H/2M/1L、Gate R2 2H/4M/3L；第 13 轮 33 项含 Gate R1 2C/7H/4M/1L、Gate R2 双路 1C/5H/9M/4L；第 14 轮 20 项含 Gate R1 2C/5H/2M/1L、Gate R2 3H/3M/4L）。

## 3. 各层代表性高危缺陷与根治方案

### Layer 1（`R-L1`：开放协议、DSSE/TUF-lite 与 Spool）
- **根密钥替换单边联署与 `u64::MAX` 纪元门控**：补齐 `root_recover` 更换根集合时新旧两套根门限双重联署、上限 `<= 16` 把根公钥、弱小阶 Ed25519 公钥拒绝、未来纪元拦截与 `release_signer` 固定后的必填 `key_epoch`。
- **OTLP 规范属性遮蔽与 85%/15% 高危预留生效**：禁止 `AgentEvent.attributes` 覆盖规范 `ocsf.*`/`xdr.*` 属性；全端侧 `delivery` 路径在 85% 满载时对混合批次拆出纯 `Critical` 批写入 15% 预留区；新增 `HttpClient::with_pem_bytes` 彻底避免内联 PEM 私钥触碰 `/tmp`。

### Layer 2（`R-L2`：主机 CO-RE BPF-LSM、SafePath 与 Agent）
- **内核 BPF 签名、自保护与校验器栈深**：修正 `lsm_kernel_read_file` Linux 5.9+ 参数位置（`ctx[3]`）与 `READING_MODULE` 过滤；按 BTF 参数个数区分 Linux <6.9（`lsm_bpf_protect_3`）与 6.9+（`lsm_bpf_protect_4`）并登记 `PROTECTED_BPF_{MAPS,PROGS,LINKS}`；补挂 `lsm_move_mount` 与 `lsm_mmap_file`（RWX），扩展 `lsm_task_fix_setuid` 覆盖 `suid`/`fsuid`；`TASK_STATE` 绑定 `group_leader` 消除多线程污点逃逸；对重型辅助函数加 `__noinline` 使最坏调用栈降至 `256B << 512B`；全内核代码统一切换为 Apache-2.0 兼容的 `Dual BSD/GPL`。
- **防自锁编译与 SafePath/取证加固**：防自锁编译器新增 `compile_with_protected_exes`、收紧否定谓词与 `::ffff:0:0/96` CIDR 规范化；`xdr-safepath` 封禁 19 类 Linux 伪文件系统/FUSE 魔数及 Windows UNC/设备命名空间并用 `GetFinalPathNameByHandleW` 核验句柄；`FETCH_ARTIFACT` 强制 HTTPS、禁用 `expect` 头、单次 DNS 解析直连校验后 `SocketAddr` 防 DNS 重绑定、复开句柄 `seek(0)` 防二次路径 TOCTOU；`PROTECTED_INODES` 采用先插后删差量更新并在原子保存 `trust-state.json` 后即时刷新。

### Layer 3（`R-L3`：应用层多语言深度 RASP）
- **FFI/JNI/N-API/Wasm 内存安全与隔离**：Node-API v8 对外部句柄加 `napi_type_tag_object` / `napi_check_object_type_tag` 防 JS 伪造指针；跨 C/JNI/N-API/Wasm 统一 `16 MiB` 帧上限并加 JNI `ExceptionCheck`；JVM 侧改用 Loom 友好 `ReentrantReadWriteLock` 消除并发 `close()` UAF；`eval_tlv` 在畸形帧解码失败时仍执行 HTTP `503` 工作负载熔断。
- **四语言 VM 深层绕过封堵**：
  - `xdr-appsec-engine`：MySQL 条件注释 `/*!...*/` 展开解析、参数化查询高置信度结构回退、Pickle 真值栈 + 全转义解码、JVM 常量池分配炸弹防 OOM、SSRF NAT64/6to4/Teredo/Oracle IMDS 解包与单遍线性 `dense::DFA`。
  - `rasp-python`：Pickle 切白名单优先并禁点号属性链、WSGI 生成器按 `next()` 粒度隔离 `ContextVar`、归档 `O_NOFOLLOW` + 64 MiB 解压炸弹拦截、路由容器代理。
  - `rasp-go`：Go 1.24 `os.OpenRoot` 阻断链式相对符号链接归档逃逸、`wazero` 多槽实例池化、`-toolexec` 织入器覆盖链式调用与块作用域常量遮蔽、`net.Dialer.ControlContext` 绑定每请求上下文。
  - `rasp-java`：移除用户类 `$$Lambda` 名称豁免并校验无 `.class` 资源内存马、默认启用 OW2 ASM 关键 Sink 织入、`ThreadLocal` 替换 `InheritableThreadLocal`、`StackWalker` 深度升至 256 帧。
  - `rasp-node`：Keep-Alive 连接按 `IncomingMessage` `WeakMap` 隔离上下文、`loader-hooks.mjs` 实现真实 ESM 虚拟模块包装、超深/超节点原型链污染改用线性 JSON 键扫描、空 DNS 数组拒放行。

### Layer 4（`R-L4-Spec` + `R-L4-Code`：纯旁路网络入侵检测 NDR）
- **抗 Ptacek-Newsham 与流重组逃逸**：仅按 RFC 768 豁免 IPv4 UDP `0x0000` 校验和（严禁 IPv4/TCP/IPv6-UDP 零校验和绕过）；`advance_by_peer_ack` 严格后置于发送方 PAWS/TTL/窗口核验；初始 TTL 锚定防 `TTL=255` 基线棘轮并拦截全偏移低 TTL 诱导包；Shunted 流正常 `RST` 零误报；QUIC 需服务端合法头、TLS 补齐 RFC 9150 `0xC0B4`/`0xC0B5` 与 HRR 忽略、SSH 检出 `none` 加密套件。
- **L7 解析、资源封顶与传感器工程缺陷**：新增 `64 MiB` 全局 `CarveBudget` 防 HTTP/SMB2 多流 OOM；修复损坏 gzip 尾部丢弃已解压载荷与 64 KiB 截断盲区；重组跨多 `0x16` 记录的 TLS `ClientHello`；全状态追踪器切换 O(1) 世代 LRU 防伪造 IP CPU DoS；*HyperVision* 改为连接结束/超时后按失败/短流计权消除正常连接误报；Linux 多 Worker 切换单 RX 环内层对称分流（消除 `PACKET_FANOUT_HASH` 拆散分片与隧道流）并修复 `linux_afpacket.rs` `&raw const`/`&raw mut` 别名 UB 与 `PcapRing` `SeqCst` 延迟删竞态；后台异步执行 `FETCH_ARTIFACT` 消除控制通道队头阻塞，且 `5020` 自检不再饿死 `5001` 空闲保活。

### Layer 5（`R-L5-Spec` + `R-L5-Cascade-Spec` + `R-L5-Code`：确定性多级 Master 与级联看门狗）
- **并发与认证高危缺陷**：确立全进程唯一锁序 `fleet -> cascade -> rollout -> correlator -> temporal -> filter` 根除 AB-BA 死锁；子 Master 注册校验与 `fleet.register` 原子化并持久化 `fleet-bindings.json` 防重启抢注；叶探针不可伪造 `xdr.cascade.calibrated_unix_ns`（`abs_diff` 消除 `i64::MIN` 溢出）或覆盖认证 `probe_layer`。
- **级联看门狗防逃逸与反 SSRF**：封堵不可信 `Health.stopping` 借短暂静默永久致盲看门狗的绕过（持续保留被动见证监测）；按主机身份去重 `is_shared_peer_ip` 使同机共置多面探针不禁用反查；严格区分 `APPLICATION` 层应用端口与宿主机管理口（`22`/`3389`）；`ActiveBackChecker` 补齐 `0.0.0.0/8` 与 Azure WireServer `168.63.129.16` 封禁并暴露 `POST /v1/admin/fleet/verified-ip`。
- **数据面、关联与北向保底**：OTLP 数据接收重构为两阶段只读校验后提交，OTLP/JSON 深度 `<= 16` fail-closed，20% 队列预留仅接纳纯 Critical/看门狗批次；灰度调度打通在线 gRPC 实时推送 `v11` 前向恢复包与 `SubtreeRouteTable` 穿透 `PausedAwaitingQuorum`；全关联与流行度表有界化并按重度 `agent_id` 淘汰；北向导出拆分纯 `Critical` 批进入 `xdr-spool` 15% 预留、对 OTLP/HTTP JSON 响应 fail-closed 销账、将跨级 `xdr.rollup="true"` `5020` 分流至可丢弃层并实现 `ArtifactStore` 取消安全配额回收。

---

## 4. Round 9：全仓 6 路独立深度复审与单源根治修复台账（`52/52`：`5 CRITICAL / 23 HIGH / 17 MEDIUM / 7 LOW`）

在五层能力全部落地并归档之后，针对全仓 **285 个文件**（13 个 Rust Crate、双组 CO-RE BPF C、四语言 RASP、Proto、7 大 OpenSpec 权威规格与文档）开展了 **6 路独立只读全量交叉审查**（覆盖依赖 DAG/许可证/GUI 隔离、内核 BPF Verifier 与跨平台安全、跨层协议与端到端接缝、四语言 RASP 绕过与可用性、旁路 NDR 资源与抓包可靠性、多级 Master 级联一致性与规格卫生）。全部 **52 项发现（`REV-C01..C05`、`REV-H01..H23`、`REV-M01..M17`、`REV-L01..L07`）** 均按“共享契约在 Tier 1 唯一权威所有者单源修复、不堆砌外围补丁”的原则完成三波次架构级根治。

### 4.1 CRITICAL（5/5）

| 编号 | 权威归属（Canonical Owner） | 根因机理 | 架构级根治方案 |
| --- | --- | --- | --- |
| **`REV-C01`** | `planes/host/bpf/lsm/xdr_lsm.bpf.c`、`planes/host/agent/src/policy/linux.rs` | 可睡眠挂点 `SEC("lsm.s/*")` 调用含 `&NET_SETS_{A,B}`（`BPF_MAP_TYPE_LPM_TRIE`）伪指令的 `__noinline clause_matches()`；Linux 5.11–6.12 Verifier 在死代码消除前拒绝 sleepable 程序引用 `LPM_TRIE`（`-EINVAL`），且 `<6.1` 拒 sleepable 引用 `BPF_F_NO_PREALLOC`、`<5.17` 拒 sleepable 引用 `TASK_STORAGE` | 将 `NET_SETS_{A,B}` 与网络 CIDR/端口匹配彻底拆入独立 `clause_matches_net`/`evaluate_net_hook`，仅由非睡眠 `SEC("lsm/socket_*")` 调用（并加 ELF 重定位单测验证可睡眠调用图零 `NET_SETS_*` 引用）；`PATH_SETS_{A,B}` 与 `AUDIT_RATE` 采用预分配；在 `policy/linux.rs` 强制 `KernelVersion >= 5.17` 门控（`<5.17` 诚实降级 `unavailable`） |
| **`REV-C02`** | `planes/host/bpf/lsm/xdr_lsm.bpf.c` | Linux 6.2–6.12 将 `task_struct::group_leader` 标为 `BTF_TYPE_SAFE_RCU`，在 `prog->sleepable` 且未持 `bpf_rcu_read_lock()` 时解引用得到 `PTR_UNTRUSTED`，传入 `bpf_task_storage_get` 遭 Verifier 拒载 | 声明弱符号 kfunc `bpf_rcu_read_lock` / `bpf_rcu_read_unlock`（`__ksym __weak`），在 6.2+ 可睡眠 `SEC("lsm.s/*")` 路径仅对 `task->group_leader` 读取与 `bpf_task_storage_get` 加短暂 RCU 读锁（所有睡眠 helper 严格位于锁外，非睡眠挂点绝不调用） |
| **`REV-C03`** | `crates/xdr-appsec-engine/src/lexers/jvm_class.rs`、`planes/app/rasp-java/.../MemshellTransformer.java` | 无源 `.class` 扫描器以 `s.contains("java/lang/Runtime")` 误中 OpenJDK `ProxyGenerator` / Spring CGLIB 常量池固定包含的 `java/lang/RuntimeException`，在默认 `compatible` 模式误拦合法动态代理与启动期无执行 Sink 的 CGLIB Web 代理 | 改为严格类内部名/描述符/方法名边界匹配（`s == sym` 或 `L{sym};`，绝不子串误中 `RuntimeException`/`redefineClasses`）；无执行 Sink 的 `codeless_web_component` 按 `high_confidence: req.is_some()` 区分启动期审计与请求期拦截；Java 侧精准豁免 `java/lang/reflect/Proxy` 合法生成栈 |
| **`REV-C04`** | `planes/app/rasp-go/internal/wasmbridge/transport.go`（对齐 `crates/xdr-proto/src/otlp.rs`） | `rasp-go` `postOTLPHTTP` 未向 `Resource.attributes` 写入 `xdr.agent.id` / `host.id` / `xdr.probe_layer`（被 `xdr-master` 100% 返回 `403` 拒收），同时丢失 `severityNumber`、`traceId`/`spanId`、`ocsf.class_uid`、`xdr.priority` 与 `xdr.keepalive` | 在 `postOTLPHTTP` 完整解析 Wasm 产出的 OCSF JSONL 并按 `xdr-proto` 规范写入全部 `Resource` 与 `LogRecord` 因果、优先级、保活与阻断属性 |
| **`REV-C05`** | `master/server/src/{cascade.rs, rollout.rs}` | 多级级联（`A -> B -> C -> D`）中 `SubtreeNodeSummary` 与 `SubtreeRouteEntry` 缺失四轴策略已生效版本号，导致父 Master `evaluate_rollouts` 对健康跨级子树探针只累加分母不累加 `applied_count`，灰度永久卡死在 `Canary` 环 | 在 `SubtreeNodeSummary` / `SubtreeRouteEntry` 扩展 `config_version`、`policy_version`、`app_policy_version`、`network_policy_version`、`signer_key_epoch`、`root_trust_version`，由子 Master 上报并在父级 `evaluate_rollouts` 达标时正常计入 `applied_count` |

### 4.2 HIGH（23/23）

| 编号 | 权威归属（Canonical Owner） | 根因机理 | 架构级根治方案 |
| --- | --- | --- | --- |
| **`REV-H01`** | `crates/xdr-proto/src/trust.rs`、`master/ctl/src/lib.rs` | `MAX_ROOT_PUBKEYS=32` 与 `MAX_DSSE_SIGNATURES=32` 冲突，`>16` 根密钥更换不交叠新根集需 `>32` 签名导致离线根锁死 | 全仓统一收敛 `MAX_ROOT_PUBKEYS = 16`，并在 `trust.rs` 添加编译期静态断言 `2 * MAX_ROOT_PUBKEYS <= MAX_DSSE_SIGNATURES (32)`，`xdr-ctl` 直接复用该常量 |
| **`REV-H02`** | `crates/xdr-proto/src/{topology.rs, otlp.rs}`、`planes/host`、`crates/xdr-appsec-ffi`、`planes/app/rasp-go`、`planes/network/ndr-sensor`、`master/server/src/northbound.rs` | 多处重复拼接 `/v1/logs` 破坏自定义网关路径或查询串；Go RASP `checkOTLPPartialSuccess` 对畸形非空响应 fail-open；Master 北向 JSONL 缺 `0600`+`O_NOFOLLOW`+`sync_data()` | 在 `xdr-proto` 唯一实现纯 Rust `normalize_otlp_http_url`（仅路径 `""`/`"/"` 补 `/v1/logs`，保留自定义路径/查询/片段）与 `verify_otlp_http_export_response`（JSON 驼峰/蛇形 + Protobuf fail-closed），全仓统一复用；同步收紧 Go 校验与 JSONL 落盘耐久语义 |
| **`REV-H03`** | `crates/xdr-proto/src/otlp.rs`、`master/server/src/{conduits/data_otlp.rs, fleet.rs}`、各平面导出器 | `XDR_CONTROL_MODE=static` + `XDR_UPSTREAM_MODE=master` 或注册前首批 OTLP 因未在控制面先注册被数据通路 `403` 拒收或误归为 `Host` 层 | `ResourceMeta` 新增 `probe_layer` 规范输出 `Resource.attributes["xdr.probe_layer"]`；`xdr-master` 数据通路对持合法 `probe_ca_pem` mTLS 证书的非 `MASTER` 首次叶探针自动完成 `(agent_id <-> cert_fp, probe_layer)` 绑定 |
| **`REV-H04`** | `master/server/src/correlator.rs` | 真实主机 OCSF `3002` 登录事件仅含 `src_endpoint.ip` 无 `dst_endpoint`，且 `track_lateral_spray` 强依赖 `dst_endpoint.ip` 又未过滤 `status_id == 1`，导致横向喷洒永远失配 | 新增 `extract_auth_3002_src_ip` 直接提取 `src_endpoint.ip`，并严格校验 `status_id == 1`（及存在时的登录 `activity_id == 1`） |
| **`REV-H05`** | `master/server/src/conduits/artifact_http.rs` | `FETCH_ARTIFACT` 开启 `compress_gzip=true` 时端侧哈希未压缩原文，而 `xdr-master` 对 gzip 压缩流求哈希引发 `422 sha256 mismatch` | `artifact_http.rs` 识别 `Content-Encoding: gzip`（未知编码拒 `415`），以有界流式 `flate2` `GzDecoder`（上限 `<= max_bytes`，防炸弹返回 `413`）解压并对原文字节复核 `SHA-256` |
| **`REV-H06`** | `crates/xdr-appsec-ffi/src/dump_store.rs` | `RUNTIME_CLASS_DUMP` 上传器未禁生产明文 `http://`、缺单次 DNS 解析防 SSRF/DNS 重绑定校验，且漏禁 `Expect`/`Authorization`/`Cookie` 头 | 对齐主机与 NDR 安全红线：强制 `https://`（仅 `XDR_ALLOW_INSECURE_ARTIFACT_HTTP=1` 允许调试明文）、单次 DNS 解析拒绝内网/回环/IMDS（含 `168.63.129.16`）直连校验后 `SocketAddr`、封禁 `Expect`/`Authorization`/`Cookie` |
| **`REV-H07`** | `crates/xdr-safepath/src/lib.rs` | 仅做打开前路径检查，可被容器宿主绑定挂载（`-v /:/host:ro`）或外部硬链接绕过保护目录读取 `agent.key` / `trust-state.json` / `lsm-policy.dsse.json` | 在 `verify_open_regular_fd` 与容器根取件统一实施打开后句柄级身份复核：Linux 查 `/proc/self/fd/<fd>` 宿主挂载命名空间路径，Unix 查 `(dev, ino)`、Windows 查 `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)` 并与 `protected_dirs` 有界遍历（深度 `<=4`、文件 `<=512`）及自身 exe 身份比对 |
| **`REV-H08`** | `crates/xdr-lsm-policy/src/evaluator.rs` | `PolicySimulator::resolve_lineage` 在 `followChildren == false` 时仍向子进程继承父状态，与内核 `lsm_task_alloc` 行为分裂 | 仅当 `pst.follow_children != 0` 时继承 `(state_val, has_state, follow_children)`，恢复仿真器与内核 1:1 语义一致 |
| **`REV-H09`** | `planes/app/rasp-node/src/{loader-hooks.mjs, register.mjs}` | ESM `?xdr_orig=1` 未验证调用方 `context.parentURL`，且 Node 20.16+/22+ `process.getBuiltinModule` 绕过全部模块钩子 | 仅当 `parentURL` 以 `"xdr-rasp:"` 开头才放行 `?xdr_orig=1`（业务显式请求重定向回受护虚拟模块），并同步包装/可逆卸载 `process.getBuiltinModule` |
| **`REV-H10`** | `planes/app/rasp-node/src/context/http_middleware.mjs` | `http.Server.prototype.emit` 仅做同步 `try/catch`，`async (req, res)` 触发异步 RASP 阻断时产生未捕获 Promise 拒绝导致进程崩溃 | 在 `xdrRaspServerEmit` 捕获异步监听函数返回的 Promise rejection，将 `RaspSecurityError` 平稳转为 HTTP `403` `writeBlockedResponse` |
| **`REV-H11`** | `planes/app/rasp-java/.../{MemshellTransformer.java, RaspPremain.java}` | `-javaagent` 下 `ObjectInputStream#resolveClass` 入口处 `osc.forClass()` 恒为 `null`（漏检子类/接口 Gadget），且未织入 `resolveProxyClass` | `DEFAULT_HOOK_PROFILES` 补齐 `resolveProxyClass` 织入派发至 `checkResolveProxyClass`；`resolveClass` 入口在 `osc.forClass() == null` 时以 `Class.forName(name, false, loader)`（不触发 `<clinit>`）完成继承链与接口检查 |
| **`REV-H12`** | `planes/app/rasp-go/{sinks/sql.go, cmd/xdr-go-weaver/weaver.go}` | `-toolexec` 织入器对非 SQL `.Query`/`.Exec`、`goto` 跨变量提升及变参多返回值实参导致编译失败，且漏覆盖 `*ast.LabeledStmt` 与 `if init; cond` | 新增 `GuardSQLAny(ctx any, query any, parameterized bool)` 零误编译；补齐 `LabeledStmt` 及带 `Init` 的 `If`/`Switch` 条件织入；检测含 `goto` 函数避免跨跳转 `:=` 提升并禁止拆解单多返回值 `CallExpr` |
| **`REV-H13`** | `planes/app/rasp-go/internal/wasmbridge/bridge.go`、`crates/xdr-appsec-ffi/src/runtime.rs` | Go `wasmbridge` 未注入 `xdr_wasm_set_now_ms` 导致事件时间恒为 `1970-01-01`，且 `wasm32` `DedupRing` 退化为 60,000 次计数而非 60 秒窗口 | Go 桥在初始化、`evalTLV` 与策略更新时调用 `xdr_wasm_set_now_ms(time.Now().UnixMilli())`；`runtime.rs` 在 `wasm32` 收到非零注入时钟后启用真实 `60_000 ms` 时间窗去重 |
| **`REV-H14`** | `planes/app/rasp-python/xdr_rasp/bridge/native.py` | 禁用无签名策略时仍采信 `initial_policy_json` 的 `allowed_pickle_modules`，而收到合法签名 DSSE `PolicyBundlePayload` 时因未解析 `raw_policy` 反将其清空 | 仅在 `allow_unsigned_local_policy=True` 时读取本地 `initial_policy_json` 白名单；`_extract_allowed_pickle_modules` 兼容 base64 填充/URL-safe 并递归解析 `payload["raw_policy"]` |
| **`REV-H15`** | `planes/app/rasp-python/xdr_rasp/sinks_common/{ssrf.py, filesystem.py}` | `safe_urlopen` 未限制 `file://`/`ftp://`（含 `302` 重定向本地读），且 `safe_extract_zip` 在 `zf.open()` 异常时泄漏输出文件句柄 | 在 `safe_urlopen` 与 `_SafeRedirectHandler.redirect_request` 强制限定 `scheme in ("http", "https")`；使用 `with dst, zf.open(...) as src:` 保证异常时原子关闭句柄 |
| **`REV-H16`** | `crates/xdr-appsec-engine/src/lexers/{path.rs, sql.rs}` | `compatible` 模式下对无污点请求内读取 K8s SA Token/AWS 凭据与带 OTel 注释的参数化 `UNION` SQL 误阻断，且漏解 MariaDB 6 位 `/*!100500*/` / `/*M!*/` 条件注释 | `path.rs` 收敛 `high_conf = tainted \|\| dotdot_count > 0 \|\| write`；`sql.rs` 支持 `/*!` 与 `/*M!`（0..=6 位版本号）条件注释展开，分离普通注释与条件注释标记，参数化 `UNION` 仅在含条件注释逃逸时回退阻断 |
| **`REV-H17`** | `crates/xdr-netsec-engine/src/{protocols/smb_ftp_tftp.rs, lib.rs}` | SMB2 稀疏偏移补零绕过 `CarveBudget`（`WRITE(0)`+`WRITE(16MiB-1)` 仅占 5B 预算却在结算时瞬时分配 `16 MiB` 触发 OOM） | 将 SMB2 稀疏补零硬封顶为 `MAX_SMB_SPARSE_ZERO_FILL = 64 KiB`（超大洞标记截断），并在 `finalize_assembly`/`flush_expired` 强制校验 `CarveBudget` 与单 `WorkerOutput` 物化字节上限 |
| **`REV-H18`** | `planes/network/ndr-sensor/src/{forensics.rs, pipeline.rs}` | `PcapRing::alert_pinned_flows` 在索引满载后仍持续插入孤儿 `community_id` 导致内存泄漏并丢弃新告警流索引 | 新增 `alert_flow_order` FIFO 队列并传入 `is_alert_hint`，满载时优先淘汰最旧常规流、全钉扎时淘汰最旧告警流保持 `total_index_entries <= max_index_entries`，`mark_alert_flow` 仅钉扎当前仍存在于索引中的流与块 |
| **`REV-H19`** | `planes/network/ndr-sensor/src/capture/linux_afpacket.rs` | 监听网卡 Down（`POLLERR`/`ENETDOWN`）时 `poll(2)` 100% CPU 死循环空转，且低速背景流量重置 `last_idle_tick` 饿死 1s 定时清理 | 仅在发出 `PacketPoll::Timeout` 时刷新 `last_idle_tick`；遇到 `POLLERR \| POLLHUP \| POLLNVAL` 且无块可排空时清理 `SO_ERROR` 并有界退避休眠（`10..=250ms`），保证 1s 周期清理稳态触发 |
| **`REV-H20`** | `master/server/src/{fleet.rs, cascade.rs}` | 失陷探针周期切换 `Health.stopping` 不断重置 60s 宽限期，在 `data_overdue` 判定前短路，永久致盲看门狗并绕过防抖冷却 | 将 `control_overdue` 与 `data_overdue` 提前至 `stopping` 短路之前计算；对 `stopping` 候选强制纳入 `flap_states` 冷却；在 `last_data_seen_ms < stopping.observed_at_ms` 时绝不因纯控制心跳清除 `StoppingReport` |
| **`REV-H21`** | `master/server/src/state.rs` | 中间 Master 收到新下级注册后未即时推送 `subtree_nodes` 给父级，需等待 30 分钟心跳周期，期间新节点上报 OTLP/看门狗均被父级 `403` 拒收 | 在 `MasterState` 增加 `subtree_dirty_notify: Arc<Notify>`，在注册、版本/健康变更、子树上报与反查落锤时触发 100ms 合并即时推送 `send_parent_control_keepalive` |
| **`REV-H22`** | `master/server/src/{config.rs, state.rs}` | `MasterConfig::validate()` 漏检 `upstream_parent`/`northbound` 非回环明文与残缺 mTLS；子 Master `AgentServiceClient` 默认 4 MiB 解码上限掐断 `>2.2 MiB` 策略包 | 补齐 `upstream_parent` 与 `northbound` 的非回环 HTTPS+mTLS 全有或全无校验；将子 Master `AgentServiceClient` 解码上限提升至 `16 MiB` 并写入 `ResourceMeta.probe_layer = "master"` |
| **`REV-H23`** | `master/server/src/{northbound.rs, filter_pipeline.rs}` | `NorthboundExporter` 将 `Standard` 级 `app_instance_offline`（`2005`）混入 `crit_all` 致 `xdr-spool` 超 85% 整批拒收并 `break` 中断真 `Critical` 落盘，且提权因果子图未升为 `Critical` | 提权因果子图事件（`xdr.promoted="true"`）同步升为 `Priority::Critical`；`is_critical_protected_event` 严格与 `Priority::Critical` 对齐（`Standard` 级 `app_instance_offline` 走 `std_all`），Spool 溢出按 `<=250` 条与 `<=3 MiB` 双门限分块 |

### 4.3 MEDIUM（17/17）

| 编号 | 权威归属（Canonical Owner） | 根因机理与架构级修复 |
| --- | --- | --- |
| **`REV-M01`** | `master/server/src/{conduits/data_otlp.rs, filter_pipeline.rs}` | 补齐解析主机 LSM / 应用 RASP 实际发出的 `enforcement_action`、`protection_mode` 键名及 `"block_request"` / `"circuit_isolated"` 阻断动作值，确保阻断直通底线全覆盖 |
| **`REV-M02`** | `master/server/src/fleet.rs`、`crates/xdr-appsec-ffi/src/runtime.rs` | Master 健康解析补齐主机 `capabilities.<cap>.state == "degraded"` 与 NDR `policyTamperReason`；RASP `health_json()` 补齐 `reportedUnixMs`、`signerKeyEpoch` 与 `rootTrustVersion` |
| **`REV-M03`** | `crates/xdr-proto/src/otlp.rs`、`master/server/src/{conduits/data_otlp.rs, northbound.rs}` | 多级子 Master 中继透传并保留 `xdr.origin_hostname`（与 `xdr.origin_agent_id`），在 `event_to_ocsf_jsonl` 与上级消费端优先使用原始叶节点主机名 |
| **`REV-M04`** | `crates/xdr-lsm-policy/src/compiler.rs` | 防自锁编译器补齐 merged-`/usr` 与 multiarch 动态链接器/libc 探针路径（`/usr/lib*/libc.so.6`、`/lib/*/libc.so.6`、`ld-linux-*.so.*`、`/etc/ld.so.cache`、`/usr/sbin/sshd`），并对 `cred_escalate` 阻断同步强制正向作用域收敛 |
| **`REV-M05`** | `planes/host/agent/src/respond/{common/netblock.rs, mod.rs}` | `BLOCK_NETWORK` 防自锁覆盖 `XDR_SERVER` / `XDR_CONTROL_ENDPOINT` / `XDR_OTLP_ENDPOINT` 全部端点，并将 DNS 解析与 `nft` 移入 `tokio::task::spawn_blocking`（带超时与进程组 `SIGKILL`）消除异步线程阻塞 |
| **`REV-M06`** | `planes/host/bpf/telemetry/xdr_telemetry.bpf.c` | `handle_udp_sendmsg(ctx, is_v6_entry)` 在 `kp_udpv6_sendmsg` 遇到 `::ffff:` 解包后的 IPv4 目标直接返回 `0`，避免内核随后尾调 `udp_sendmsg` 产生重复 `CONN_UDP_OUT` 事件 |
| **`REV-M07`** | `planes/host/agent/src/respond/common/uninstall.rs`、`planes/host/deploy/uninstall.{sh,ps1}` | 写 `/run/xdr-agent-uninstall.sh` 前先 unlink 再以 `create_new(true)` + `0o700` + `O_NOFOLLOW` + `sync_all()` 安全创建；`uninstall.{sh,ps1}` 与 `ndr-sensor` 共装卸载清单补齐 `lsm-policy.dsse.json*` |
| **`REV-M08`** | `crates/xdr-appsec-ffi/src/{runtime.rs, transport.rs}` | `apply_trust_rotation` 先克隆候选状态并向上传播 `persist_trust_state(&candidate)?` 错误后再提交内存状态（并校验 `state_dir` 文件 `O_NOFOLLOW`/UID）；`transport.rs` 在 `data_sink="none"` 时跳过 `5001` 保活入队，并在 gRPC 心跳循环正确检测 `Ok(Err(Status))` |
| **`REV-M09`** | `crates/xdr-netsec-engine/src/{protocols/http.rs, lib.rs}` | `BodyDecoder` 仅在 `64 KiB` 边界与段尾/EOF 刷出解压块并按消息去重告警规则，单包共享同一 `FuelCounter` 防倍数放大；`UntilClose` 结算时从 `s.l7.http` 补全 `ProtocolView` 头字段 |
| **`REV-M10`** | `planes/network/ndr-sensor/src/control.rs` | 将后台 `FETCH_ARTIFACT` 完成回执通道 `(done_tx, done_rx)` 提升至 gRPC 重连循环外部，并在 `hb_timer.tick()` 主动重传 `receipts.pending(&aid)` 彻底消除飞行中回执滞留磁盘 |
| **`REV-M11`** | `crates/xdr-netsec-engine/src/reassembly.rs` | `ingest_segment` Step 4 交付连续首段后立即调用 `drain_contiguous` 排空已拼合 OOO 队列，消除满预算下跨洞分段误报 `gap_overflow` |
| **`REV-M12`** | `master/ctl/src/lib.rs`、`master/server/src/rollout.rs` | `xdr-ctl command-sign` 对内联或内嵌的 OpenC2 `Xdr*Policy` 载荷强制执行 Tier 1 编译器防自锁与版本号一致性预检；`rollout.rs` 同步拒绝同时携带 `bundle_dsse` 与非空内联 `policy_json` 的歧义载荷 |
| **`REV-M13`** | `master/server/src/{fleet.rs, rollout.rs}` | 封顶 `RegisterRequest` 字符串与标签体积；绑定未变更时跳过 `fleet-bindings.json` 冗余持锁 `fsync`；封顶 `dispatched_commands`（`<= 4,096` 且终态清空大 `dsse` 载荷）与终态 `rollouts`（`<= 256`） |
| **`REV-M14`** | `master/server/src/correlator.rs` | 仅对目标地址 `dst_ip` 的服务端口标记 `is_app_traffic=true`（不再误标同机出站 `:443` 客户端 `src_ip` 导致 RASP 崩溃误报篡改），并为 `stopping_witness_monitors` 增加 24h TTL 与 IP 重分配过期清理 |
| **`REV-M15`** | `openspec/config.yaml` | 全面更新 `openspec/config.yaml` 至当前 4 层、13 Crate、7 权威能力面、纯 CO-RE C（H1 4.18+ / H2 5.17+）、纯旁路 NDR、100% 确定性多级 Master、正交三模 + DSSE/TUF-lite（`MAX_ROOT_PUBKEYS=16`）及 Gate R1/R2 治理架构 |
| **`REV-M16`** | `openspec/specs/*/design.md` | 补齐 `master-control-and-correlation/design.md` 被拒方案表与延期演进表；为 `app-runtime-protection` 与 `network-intrusion-detection` 延期表补全 `触发条件（Trigger）` 列；同步 `control-and-delivery`（`MAX_ROOT_PUBKEYS=16`、规范 OTLP 辅助、static 自动绑定）、`response-and-forensics`（句柄身份复核、gzip 原文 SHA-256）与 `kernel-lsm-policy`（5.17+、`LPM_TRIE` 拆分、6.2+ 弱 RCU、预分配与编译器防自锁） |
| **`REV-M17`** | `docs/research/{README,01,06}.md`、`docs/protocol.md`、`docs/research/08-adversarial-reviews-and-remediations.md` | 修复 `01`/`06` 调研文档中 2 处指向历史 `bpf/ebpf/src/main.rs` 的断链并在 `docs/research/README.md` 声明调研基线状态；在 `docs/protocol.md` 补全共享/主机/RASP/NDR/Master 五大环境变量权威表、全部 20 项 BPF-LSM 挂点与 `Content-Encoding: gzip` 原文哈希契约；在本文档追加 Round 9 52/52 闭环台账 |

### 4.4 LOW（7/7）

| 编号 | 权威归属（Canonical Owner） | 根因机理与架构级修复 |
| --- | --- | --- |
| **`REV-L01`** | `planes/host/status-ipc/src/lib.rs`、`planes/host/agent/src/runtime/status.rs` | `Status` 新增 `static_control: bool` 使 `static` 模式托盘显示绿色 `Level::Ok` 而非失联告警；`status::provision()` 校验 `exe` 禁含单引号/换行并改用 `create_new` + `0o644` + `sync_all` + `rename` 原子写入 `/etc/profile.d` |
| **`REV-L02`** | `planes/host/agent/src/respond/common/artifact.rs` | 过滤空字符串或纯空白的 `XDR_ARTIFACT_CA=""`，正确回退至 `XDR_CA` |
| **`REV-L03`** | `crates/xdr-appsec-ffi/src/abi.rs` | 零头文件 JNI 补齐槽位 `17`（`ExceptionClear`），在 `NewByteArray` / 拷贝 OOM 返回 `null` 前清除挂起异常确保业务线程平稳 Fail-Open |
| **`REV-L04`** | `crates/xdr-netsec-engine/src/{frame.rs, protocols/tls_ja4.rs, lib.rs}` | 支持 IPv6 路由扩展头（`next_hdr == 43`、`segments_left > 0`，含 SRv6 Type 4 与 Type 0/2）提取最终目的地址参与 L4 伪首部校验和；HRR 后遇非握手记录报 `InvalidRecord` 且握手完成时调用 `shrink_to_fit()` 归还峰值缓冲 |
| **`REV-L05`** | `master/server/src/{cascade.rs, edge_wal.rs}` | `cascade.rs` 强制校验 `hop_path` 尾部必等于直属 `child_master_id` 且无重复节点；`edge_wal.rs` 轮转时补 `sync_data()` 并按最大 `observed_ts_ns` 打破同 `mtime` 排序平局 |
| **`REV-L06`** | `proto/xdr/agent/v1/agent.proto`、`crates/xdr-proto/src/openc2.rs`、`master/server/src/rollout.rs`、`docs/protocol.md` | 明确 `RegisterResponse` / `HttpEnrollResponse` / `HttpPollResponse` 外层 `workload_isolated` 仅为只读展示提示，任何隔离状态变更及断线重连恢复均由保留并重推的 DSSE 签名 `SET_WORKLOAD_ISOLATION` 信封闭环驱动 |
| **`REV-L07`** | `planes/host/agent/src/runtime/upgrade.rs`、`planes/host/status-ipc/src/lib.rs`、`.gitignore` | 修正过期注释，并在 `.gitignore` 补齐 `*.so`、`*.dylib`、`*.dll`、`*.o`、`*.class` 防止编译中间产物误入仓库 |

---

## 5. Round 10：独立协议网关防护面重构与全仓 Owner 架构红线治理（`refactor-gateway-plane-and-owner-remediations`，`42/42`）

针对真实 Kubernetes 与遗留闭源应用联调暴露的架构偏移，本轮变更（`refactor-gateway-plane-and-owner-remediations`）先后完成 **Owner 架构对抗审查（12 项）**、**Gate R1 独立只读设计审查（12 项）** 与 **Gate R2 双路独立只读代码审计（18 项）**，全部 **42 项发现**均以 Tier 1 权威归属单源根治并补充针对性对抗回归测试。

### 5.1 Owner 架构对抗审查（`OWN-C01..C04`、`OWN-H01..H06`、`OWN-M01..M02` — 12/12）

| 编号范围 | 权威归属（Canonical Owner） | 缺陷机理与架构级重构方案 |
| --- | --- | --- |
| **`OWN-C01..C02`** | `planes/gateway/guard`（新建）、`crates/xdr-appsec-ffi`（删除 `planes/app/rasp-go/cmd/xdr-app-guard/`） | 彻底移除错置于进程内 RASP 的 Go 反向代理与降级手写控制循环，新建第 14 个纯 Rust `#![forbid(unsafe_code)]` Workspace Crate `xdr-gateway-guard` 作为独立 Tier 2 能力面 `gateway-wire-protection`；直接复用 `xdr-appsec-ffi` 3×3 零信任运行时，彻底杜绝明文 `workload_isolated` 绕过 DSSE 验签，以及在 HTTP/FastCGI 模式拼装伪造 SQL/Shell 模板引发的正常输入（如 `O'Reilly`）误杀 |
| **`OWN-C03..C04`** | `crates/xdr-netsec-engine`、`planes/network/ndr-sensor` | 清除 Tier 1 纯算法网络引擎中硬编码测试集群端口（`8443`/`6443`/`8102`/`4317`/`4318`/`8444..8446`）及 RFC1918/CGNAT/ULA 内网东西向加密信标一刀切屏蔽；新增声明式精确 `(ip, port)` 二元组 `NetSecPolicy.beacon_exclude_endpoints`，并将传感器自流量过滤严格收敛至实际配置的 `(server_ip, server_port)` 精确端点，消除 `:8443` C2 / K8s API（`:6443`）与横向跳板致盲 |
| **`OWN-H01..H06`** | `crates/xdr-proto`、`crates/xdr-lsm-policy`、`planes/host/{bpf,agent}`、`planes/gateway/guard`、`planes/network/ndr-sensor` | 在 `xdr-proto` 沉淀唯一带清洗与长度封顶的 `resolve_effective_hostname`（`XDR_HOSTNAME`）、纯 Rust 从右向左反 XFF 投毒提取器 `TrustedProxyExtractor`（`XDR_TRUSTED_PROXIES`）及保留键保护的 `ResourceMeta.extra_attributes`，消除控制/数据面身份脑裂；在 `xdr-lsm-policy` 与 `xdr_lsm.bpf.c` 复用 `KernelClause` 偏移 34 落地零 ABI 漂移的显式 `parentInContainer` 1:1 契约，补齐 `lsm_bprm_committed_creds` `bpf_loop` 迁移与 `PATH_SETS` NUL 保障；网关落地 FastCGI `FCGI_KEEP_CONN` 多请求与 MySQL 抗压缩/TLS 降级及有界包检查；`ndr-sensor` 移除网桥 `/32` 自动白名单注入 |
| **`OWN-M01..M02`** | `crates/xdr-spool`、`planes/host/agent`、`master/server/src/rollout.rs`、`AGENTS.md`、`docs/` | 统一清零全仓历史代号默认路径与测试夹具；保持 `POLICY_KIND_AGENT_CONFIG` 灰度分母收窄至 `Host \| Cloud \| Unspecified`；同步 `AGENTS.md` 红线 #7/#8 与四层文档权威 |

### 5.2 Gate R1 独立只读规格与设计审查（`R1-CRIT-01..02`、`R1-HIGH-01..05`、`R1-MED-01..04`、`R1-LOW-01` — 12/12）

| 编号范围 | 权威归属（Canonical Owner） | 编码前合入的设计补盲 |
| --- | --- | --- |
| **`R1-CRIT-01..02`** | `planes/host/bpf/lsm/xdr_lsm.bpf.c`、`crates/xdr-appsec-ffi` | 在 `eval_loop_ctx` 复用填充槽位增加 `required_action_flags`，确保 `lsm_bprm_committed_creds` 阶段二仅匹配含 `ACT_STRICT_ZERO_TOCTOU` 且 `args_op != STR_OP_NONE` 的规则避免非严格规则提前短路漏判；`xdr-appsec-ffi`（`feature = "transport"`）接入持久化 `xdr-spool::Receipts` 与 `<state_dir>/session.json` UUID 持久化、修复 `HttpsJsonControlState::poll()` `403`/`404` 重注册，并在内联 PEM 路径强制与文件 PEM 一致的 `https://` + 禁 `userinfo@` fail-closed 门控 |
| **`R1-HIGH-01..05`** | `planes/gateway/guard`、`crates/xdr-netsec-engine`、`planes/host/{bpf,agent}` | 网关 HTTP 补齐防走私（拒绝 `TE+CL`/冲突 `CL`/`CONNECT`/`Upgrade`）、RFC 9110 逐跳头剥离与线级增量有界请求体（阻断态 `413`，观测态恒定内存流式转发）；FastCGI 落地两跳代理信任链、清上游 `FCGI_KEEP_CONN` 防死锁、`FCGI_CANT_MPX_CONN` 与 `413` 即关连接；MySQL 落地 `HandshakeV10` 四标志位剥离、多轮认证收口、同步客户端写序列化与超限 `#1153`+关连接；`observe_whisper` 统一按会话规范 `(server_ip, server_port)` 保持 S2C 一致性；`lsm/task_alloc` 快照 `parent_in_container` 至 `TASK_PARENT_BIN` 抗双 fork / 父退出逃逸 |
| **`R1-MED-01..04`** | `planes/gateway/guard`、`planes/host/agent/src/policy/mod.rs`、`crates/xdr-appsec-ffi`、`planes/network/ndr-sensor` | 网关采用专用 HTTP URI 路径遍历校验器（2 轮解码、拒绝 `%00`/超长 UTF-8/`..;`，不误伤 `//` 与 `:action`）并写入规范化 `route`；升级主机 BPF ELF 静态调用图测试覆盖 `x86`+`arm64` 双架构与三类 `BPF_PSEUDO_FUNC` 回调编码；`RaspRuntime` 公开 `set_degraded_reason` / `record_gateway_event`；`SelfTrafficFilter` 校验 `frame.tunnel.outer_src.is_none()` 防止外层隧道流量伪装宿主机自流量 |
| **`R1-LOW-01`** | `openspec/specs/`、`docs/{architecture,protocol}.md` | 统一中性默认路径与跨文档字段、环境变量权威映射，消除冗余重复与过时描述 |

### 5.3 Gate R2 双路独立只读代码审计（`GW-CRIT-01`、`GW-HIGH-01..05`、`GW-MED-01..04`、`GW-LOW-01..02` + `R2-HNM-01..06` — 18/18）

| 审计路次与编号 | 权威归属（Canonical Owner） | 代码漏洞机理与回归验证闭环 |
| --- | --- | --- |
| **Gateway / FFI / Proto 专项审计（`GW-CRIT-01`、`GW-HIGH-01..05`、`GW-MED-01..04`、`GW-LOW-01..02` — 12 项）** | `planes/gateway/guard`、`crates/xdr-proto`、`crates/xdr-appsec-ffi` | 封堵 HTTP 原始请求行字面 `#` 片段截断 URI 路径校验绕过（`GW-HIGH-01`）、补齐慢写客户端超时保护与观测态超限请求体恒定内存流式转发、加固 FastCGI 跨帧 `FCGI_PARAMS` 拼接/空探针/非可信 `REMOTE_ADDR` 降级健康上报、修复 MySQL 多包重组动态 `last_seq + 1` 序列号与超限流式不失步、完善反 XFF 投毒多头从右向左边界与 `xdr-appsec-ffi` 持久化回执/标签/重注册链路，全部补齐端到端对抗回归测试 |
| **`R2-HNM-01` / `R2-HNM-06`** | `crates/xdr-netsec-engine`、`planes/network/ndr-sensor` | 闭环修复网络精确端点过滤与传感器状态边界细节，并补齐单元测试回归验证 |
| **`R2-HNM-02`（HIGH）** | `planes/host/bpf/lsm/xdr_lsm.bpf.c`、`planes/host/agent/src/policy/mod.rs` | 原 `extract_committed_args` 仅读取单次 512B 块寻找 `argv[0]` NUL 与 `argv[1..]`，攻击者通过 `argv[0]="A"*512` 或 512 个空 `""` 参数即可完全绕过阶段二 `strictZeroToctou` `SIGKILL`；重构为双层有界 `bpf_loop`（`extract_committed_args_chunk_step` + `extract_committed_args_byte_step`，最多 `512 × 512B = 256 KiB` 覆盖 Linux 完整 `MAX_ARG_STRLEN` 128 KiB 及海量空参数填充，零额外大栈），同步将阶段一 `stage_exec_args` 升级为 `bpf_loop`（`stage_exec_args_step`，扫描最多 `256` 个 `argv` 指针并跳过空 `""` 填充）；双架构 `x86`+`arm64` `-Werror` 零警告并通过 ELF 静态调用图隔离校验（严禁引用 `NET_SETS_{A,B}`） |
| **`R2-HNM-03`（MEDIUM）** | `planes/host/bpf/lsm/xdr_lsm.bpf.c`、`crates/xdr-lsm-policy/src/evaluator.rs` | `lsm_bprm_committed_creds` 阶段二命中 `strictZeroToctou` 子句但未触发 `SIGKILL`（如 `ACT_POST` 或 `ObserveOnly`/`Compatible` 下 `Override`）时原先遗漏进程染色状态写回；同步在 BPF 内核侧（经成对 `bpf_rcu_read_lock`/`bpf_rcu_read_unlock` 更新 `task` 与 `group_leader` 的 `TASK_STATE`）及 `PolicySimulator` 补齐 `ACT_STATE_SET`/`ACT_STATE_DELETE`/`ACT_FOLLOW_CHILDREN` 1:1 语义 |
| **`R2-HNM-04`（MEDIUM）** | `README.md` | 同步 `README.md` 至 14 个 Rust Workspace Crate（新增 `planes/gateway/guard` / `xdr-gateway-guard`）、8 大正交权威 OpenSpec 能力面（新增 `gateway-wire-protection`）、Linux `5.17+` 可睡眠 `TASK_STORAGE` BPF-LSM、双架构 `x86`+`arm64` BPF C 编译命令及包含 `-p xdr-gateway-guard` 的 Windows MinGW 交叉校验命令 |
| **`R2-HNM-05`（LOW）** | `master/server/src/{state.rs, northbound.rs}` | 子 Master 上游注册（`run_upstream_submaster_loop` `RegisterRequest.hostname`）与父级数据保活（`send_parent_data_keepalive` `ResourceMeta.hostname`）统一改用 `xdr_proto::resolve_effective_hostname(None)`，与北向 OTLP 导出保持主机名完全一致，同时保留 `labels["master_node_id"]` 与 `agent_id` 为逻辑节点 ID，并补充独立进程环境隔离单元测试验证 `XDR_MASTER_NODE_ID != XDR_HOSTNAME` |

---

## 6. Round 11：`xdr-master` 北向工作负载属性保真与网关/RASP 标准事件 Schema 对齐（`preserve-master-northbound-workload-attrs`，`19/19`）

为解决 `XDR_UPSTREAM_MODE=master`（含多级级联 `A -> B -> C`）下北向 OTLP 批次使用 Master 自身 `ResourceMeta` 导致叶探针 Pod/工作负载标签与 `service.name` 丢失，以及应用层 RASP / 协议网关事件与主机引擎在布尔 `"blocked"`、`sink_category` 与 OTel Semantic Conventions 上的字段割裂问题，本轮变更（`preserve-master-northbound-workload-attrs`）先后完成 **Gate R1 独立只读设计审查（8 项）**、**Owner 架构审查（4 项）** 与 **Gate R2 独立只读代码审计（7 项）**，全部 **19 项发现**均以 Tier 1 权威单源收口并补齐回归测试。

### 6.1 Gate R1 独立只读规格与设计审查（`R1-CRIT-01..02`、`R1-HIGH-01..03`、`R1-MED-01..02`、`R1-LOW-01` — 8/8）

| 编号范围 | 权威归属（Canonical Owner） | 编码前合入 `design.md` / `spec.md` 的设计补盲 |
| --- | --- | --- |
| **`R1-CRIT-01..02`** | `master/server/src/conduits/data_otlp.rs` | 确立直连/自发记录 `xdr.origin_service_name` 权威身份覆写（先无条件清除自报值再由 `Resource.attributes["service.name"]` 或 `ProbeRecord.app_name` 写入，非 `MASTER` 拒绝 `"xdr-master"`）及多级子 Master 中继隔离（绝不用中间 Master `Resource` 覆盖叶工作负载属性）；对单 `ResourceLogs` 原始 `Resource.attributes`（`<= 256` 项）、单请求记录总数（`<= 10,000` 条）、全批提升双 Map 计费（`<= 2 MiB`，每项叠加 `128`B 开销）与单事件编码体积（`<= 3 MiB`，防 `xdr-spool` 4 MiB 毒丸）设原子 Pass 1 `413` 门控 |
| **`R1-HIGH-01..03`** | `master/server/src/conduits/data_otlp.rs`、`crates/xdr-appsec-ffi/src/runtime.rs`、`planes/gateway/guard` | 确立“先截断 `<= 64`B 拒空白，再大小写不敏感匹配黑名单与保留键”的清洗序与 `Resource` 优先于回退注册标签的跨源三档确定性优先级（Tier 0 核心 `k8s.*`/`workload_name` 优先于 Tier 1 与 Tier 2，裁切至 `<= 16` 项 / `<= 2,048`B）；要求静态/预注册 OTLP 自动绑定仅写入过滤后的合法工作负载标签防运维键注入；规范 `record_gateway_event` / `maybe_enqueue_event` 顶层布尔 `"blocked"`、`sink_category` 回退优先级与 `?query`/`#fragment` 剥离 |
| **`R1-MED-01..02`、`R1-LOW-01`** | `master/server/src/conduits/data_otlp.rs`、`crates/xdr-appsec-ffi/src/runtime.rs`、`planes/gateway/guard` | 明确空值在去重与别名映射前即丢弃防空规范键遮蔽短别名；明确提升写回严格后置于 `keepalive`/`watchdog`/`probe_layer`/`action`/`mode`/`rule_id` 解析且不覆盖既有单事件键；明确增量 OTel SemConv（`http.request.method`/`url.path`/`client.address`）与既有遗留键共存并禁止向 `MYSQL`/`FASTCGI` 哨兵输出 `http.request.method` |

### 6.2 Owner 架构审查（4/4）

| 审查捕获项 | 权威归属（Canonical Owner） | 架构级收口方案 |
| --- | --- | --- |
| **16 + 12 项遗漏黑名单键补齐（总计 60 键）** | `crates/xdr-proto/src/otlp.rs`、`master/server/src/conduits/data_otlp.rs` | 在 32 项过滤器/关联器/运维敏感键基础上，一次性补齐 16 项单事件请求/取证键（`http.request.method`、`url.path`、`client.address`、`http.method`、`http.path`、`http.route`、`http_method`、`http_route`、`http_status`、`client.ip`、`client_ip`、`request_id`、`category`、`evidence`、`runtime_dump_id`、`db.system`）与 12 项无前缀规范事件坐标键（`community_id`、`process_guid`、`parent_process_guid`、`username`、`conn_tuple`、`nat_conn_tuple`、`session_uid`、`cgroup_id`、`target_path`、`dropped_events`、`event_kind`、`rollup`），杜绝工作负载标签污染单事件坐标或 HTTP/取证元数据 |
| **子 Master 多跳中继清洗与 `2 MiB` 预算门控** | `master/server/src/conduits/data_otlp.rs` | 对 `sender_is_submaster && origin_agent_id != resource_agent_id` 中继子树记录实施控制字符剥离、剔除非法内嵌 `RESERVED_RESOURCE_ATTRS`、校验并清洗 `xdr.origin_service_name`（非 `MASTER` 拒绝 `"xdr-master"`）与 `xdr.origin_hostname`，且将中继扩展工作负载属性一并计入全批 `2 MiB` 预算防失陷边缘子 Master 借中继放大或绕过清洗 |
| **Tier 1 `direct` / `master` OTLP 与 JSONL 100% 同构** | `crates/xdr-proto/src/otlp.rs` | 在 `event_to_ocsf_jsonl` 与 `event_to_log_record`（`direct` / 默认空 `upstream_mode`）同步合入经统一过滤的工作负载属性与非 Master `xdr.origin_service_name`，确保 `direct`（OTLP / JSONL）与 `master` 北向导出在记录级工作负载归因上 100% 同构，同时保持 `master` 南向线宽精简不冗余 |
| **Option A MySQL OTel SemConv 语义对齐** | `planes/gateway/guard/src/proxy_mysql.rs`、`crates/xdr-appsec-ffi/src/runtime.rs` | 确认 MySQL 协议网关采用 Option A 语义：输出 `db.system = "mysql"`、规范命令路径 `url.path`（如 `/mysql/query`）与 `client.address`，严格省略 `http.request.method`（不向数据库协议事件伪造 HTTP 方法），并与 `record_gateway_event` 哨兵屏蔽保持一致 |

### 6.3 Gate R2 独立只读代码审计（`R2-HIGH-01..02`、`R2-MED-01..02`、`R2-LOW-01..02`、`R2-WL-LOW-02` — 7/7）

| 编号与分级 | 权威归属（Canonical Owner） | 代码漏洞机理与回归验证闭环 |
| --- | --- | --- |
| **`R2-HIGH-01`（HIGH）** | `crates/xdr-proto/src/{otlp,lib}.rs`、`master/server/src/conduits/data_otlp.rs` | 将工作负载文本清洗器（`sanitize_workload_text`）、60 键 `WORKLOAD_PROMOTION_DENYLIST`、`is_denylisted_workload_key`（覆盖大小写不敏感 `RESERVED_RESOURCE_ATTRS` + 4 组前缀 `xdr.`/`ocsf.`/`telemetry.sdk.`/`rasp.`）、先截断 `<= 64`B 拒空白再规范化 4 组 K8s 短别名的 `sanitize_and_canonicalize_workload_key` 及三档优先级定型器 `finalize_promoted_workload_attrs`（`<= 16` 项 / `<= 2,048`B）收口至 Tier 1 纯 Rust 零 C `crates/xdr-proto/src/otlp.rs`（`--no-default-features` + `wasm32` 兼容），由 `merge_direct_resource_attrs`（`direct` OTLP 与 JSONL）与 `master/server/src/conduits/data_otlp.rs` 单源复用，彻底杜绝 `direct` 导出走私 `lsm_blocked`/`rasp.blocked`/`xdr.*`/`ocsf.*` 与双份实现漂移，补齐对抗单元测试 |
| **`R2-HIGH-02`（HIGH）** | `crates/xdr-proto/src/otlp.rs` | 修复 `sanitize_extra_attributes` 在去重前未先清洗并跳过空值（允许 `("k8s.namespace.name", "   \x00 ")` 遮蔽后续合法值）、未对 `RESERVED_RESOURCE_ATTRS` 做大小写不敏感检查（放行 `"SERVICE.NAME"`/`"Host.Name"`/`"XDR.AGENT.ID"`/`"XDR.PROBE_LAYER"`）及未按小写键去重的缺陷，补齐混合大小写保留键、空值前置与大小写冲突回归测试 |
| **`R2-MED-01`（MEDIUM）** | `master/server/src/conduits/data_otlp.rs` | 对子 Master 中继 `xdr.origin_hostname`（及 `resource_hostname`）统一应用 `xdr_proto::sanitize_hostname`（去除控制字符并按 UTF-8 边界截断至 `<= 253`B，清洗后为空回退 `resource_hostname`）；在子 Master 中继子树分支中对合法系统/黑名单键的值就地剥离 ASCII 控制字符而不截断 `detail`/`evidence` 合法长度，拒绝非小写 `xdr.*`/`ocsf.*` 伪造键（`"OCSF.CLASS_UID"`/`"XDR.ORIGIN_AGENT_ID"`/`"XDR.ROLLUP"`）与规范小写键共存，并对全部保留中继工作负载键强制大小写不敏感唯一且优先保留规范小写键（如 `("K8S.POD.NAME", "spoof")` + `("k8s.pod.name", "real")` -> 仅保留 `"k8s.pod.name" = "real"`），补齐对抗回归测试 |
| **`R2-LOW-01`（LOW）** | `crates/xdr-proto/src/otlp.rs` | 将 `is_master_resource_meta` 与 `infer_probe_layer_from_service_name` 对齐以识别空 `probe_layer` 下的自定义 Master 服务名（如 `"regional-master"`），并将 `event_to_log_record` 的空 `upstream_mode` 统一按 `"direct"` 处理（保持 `upstream_mode == "master"` 南向精简的同时与 `event_to_ocsf_jsonl` 完全一致），补齐单元测试 |
| **`R2-WL-LOW-02`（LOW）** | `crates/xdr-appsec-ffi/src/runtime.rs` | 修复 `sanitize_labels` 保留空值导致空白规范键（如 `"k8s.namespace.name": "   "`）在 `labels_to_resource_extra_attrs` 中遮蔽非空短别名（如 `"namespace": "prod"` / `"NAMESPACE": "prod"`）及未做大小写不敏感短别名解析的缺陷；改为在 `sanitize_labels` 丢弃清洗后空值，并在 `labels_to_resource_extra_attrs` 对 4 组 `(canonical, alias)` 实施大小写不敏感非空优先解析与回退空值过滤，补齐单元测试 |
| **`R2-LOW-02`（LOW）** | `crates/xdr-appsec-ffi/src/runtime.rs` | 修复 `maybe_enqueue_event` 写入 OTel SemConv 属性前仅做 `.trim()` 而未剥离控制字符/限制 `<= 512`B 的缺口（允许含 NUL 的 `"MY\x00SQL"` 绕过哨兵检测或注入超长/含控制字节的 `url.path`）；对 `client.address`、`http.request.method`（先清洗再校验 `is_valid_http_request_method`）与剥离 `?`/`#` 后的 `url.path`/回退 `route` 统一应用 `sanitize_bounded_text(..., MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES)`，补齐对抗单元测试 |
| **`R2-MED-02`（MEDIUM）** | `planes/gateway/guard/src/proxy_fastcgi.rs`、`planes/gateway/guard/tests/e2e_gateway.rs` | 修复 FastCGI 超大 `FCGI_STDIN` 阻断路径在 `FCGI_PARAMS` 缺失或畸形时将方法硬编码回退为 `"POST"`、导致 `gateway.fastcgi.body_too_large` 错误输出伪造 `http.request.method = "POST"` 的契约偏离；改为回退 `"FASTCGI"` 哨兵（与 `params_too_large` / `malformed_params` 及 `gateway-wire-protection/spec.md` 一致），补齐缺失与畸形 `FCGI_PARAMS` 超限 E2E 回归测试验证 `blocked: true`、`sink_category: "protocol_guard"` 且省略 `http.request.method` |

---

## 7. 第 12 轮审查（OpenC2 `command_id` 规范 UUID 统一契约与持久化回执可观测性 — `unify-openc2-command-id-uuid-contract`）

### 7.1 联调缺陷发现与 Gate R1 独立只读规格/设计审查（`R1-H01..H03`、`R1-M01..M02`、`R1-L01` — 6/6 合入）

| 编号与分级 | 权威归属（Canonical Owner） | 缺陷机理与设计补盲 |
| --- | --- | --- |
| **联调缺陷（ROOT）** | `crates/xdr-proto`、`crates/xdr-spool`、`crates/xdr-appsec-ffi`、`master/ctl`、`master/server` | `xdr-spool::Receipts::valid_id` 要求规范小写非零 UUID，而 `xdr-proto::openc2::validate_command_id` 仅做路径字符过滤、`xdr-ctl command-sign` 缺省生成 `"cmd-<uuid>"`、`xdr-master` 预检放行非 UUID 写入 `rollouts.json`，且 `xdr-appsec-ffi` 将 `reserve` 失败静默丢弃；重构为 Tier 1 零依赖单源 `is_canonical_non_nil_uuid`（`--no-default-features` + `wasm32` 兼容），并在 `TrustState::open_openc2_command_detailed` 信封头门控将非法 `command_id` 归为 `AuthenticationFailed`（绝不进 `SafetyRejected` 回执落盘） |
| **`R1-H01`（HIGH）** | `crates/xdr-spool/src/spool.rs`、`planes/host/agent/src/main.rs`、`planes/network/ndr-sensor/src/{control,pipeline}.rs` | `Spool::session()` 与 `Spool::save_session()` 仍使用宽松 `uuid::Uuid::parse_str`（放行大写/无连字符/全零 Nil UUID），导致旧版非规范 `session` 文件绕过启动隔离并在 `xdr-agent` `404`/`405` 缓存回退与 `ndr-sensor` `https-json` 循环中永久毒化 `Receipts::reserve`；统一委派 `xdr_proto::is_canonical_non_nil_uuid` 并在调用方补齐纵深过滤 |
| **`R1-H02`（HIGH）** | `crates/xdr-appsec-ffi/{Cargo.toml,src/runtime.rs,src/transport.rs}` | `HttpsJsonControlState::enroll` 与 `GrpcControlState::step` 原先放行空 `agent_id` 且在校验前可能触发 TOFU/策略写盘，`set_agent_id` 会改写内存却跳过 `session.json` 致内存-磁盘分裂，且活跃 `ControlMode::Static` + `state_dir` 网关使用 PID 临时身份在重启后耗尽 `max_agents_per_cert`；改为先验非空规范 UUID 再落信任/状态、`set_agent_id` 拒写分裂身份、远程模式 `state_dir` 非 UUID `cfg.agent_id` 启动 fail-closed，并在 `transport` 特性启用 `dep:uuid` 为活跃 `static` 守护进程签发持久化 UUID v4（零 `wasm32` 依赖增量） |
| **`R1-H03`（HIGH）** | `planes/network/ndr-sensor/src/control.rs`、`planes/host/agent/src/main.rs` | `ndr-sensor` `run_https_json_control_loop` 收到空 `agent_id` 时 `break` 落入 `return` 永久终止控制任务、`run_grpc_control_loop` 未校验 `agent_id` 即写会话与信任；同时 `ndr-sensor` 与 `xdr-agent` 在 `SafetyRejected` `Receipts::finish` 失败时仍向外发送未持久化回执；统一前置校验规范 UUID 并休眠重试，并在 `reserve`/`finish` 失败时抑制未持久化回执发送且新增 `DispatchOutcome::ReservationFailed` |
| **`R1-M01`（MEDIUM）** | `master/server/src/{rollout.rs,state.rs}` | 升级前历史 `rollouts.json` 若滞留非 UUID `workload_isolation_commands`，重连时继续重推且误报 `workload_isolated = true` 而新版探针一律拒收造成静默假隔离；新增 `has_valid_isolation_command_id` 告警清理并置 `false`，补齐 `record_forwarded_command` 纵深校验与 `handle_parent_downstream_envelope` 拒收诊断日志 |
| **`R1-M02`（MEDIUM）** | `planes/host/agent/src/main.rs`、`crates/xdr-appsec-ffi/src/transport.rs` | 补齐 `xdr-agent` `run_command`/`record_safety_rejection` 日志中的 `command_id` 与 `agent_id`，`https_json_poll_once` 遇 `dispatch_dsse_envelope == false` 即中止批循环防满盘撞击；`xdr-appsec-ffi` 对 `finish_receipt`/`pending_receipts`/`acknowledge_receipt`/`reject_receipt` 失败全部输出明确诊断日志 |
| **`R1-L01`（LOW）** | `docs/protocol.md`、`openspec/specs/` | 精准表述 `docs/protocol.md` §4 从示例提升为强制规范，并全量更新跨仓合成测试夹具与对抗回归用例 |

### 7.2 Gate R2 独立只读代码与测试审计（`R2-HIGH-01..02`、`R2-MED-01..04`、`R2-LOW-01..03` — 9/9 闭环）

| 编号与分级 | 权威归属（Canonical Owner） | 代码漏洞机理与回归验证闭环 |
| --- | --- | --- |
| **`R2-HIGH-01`（HIGH）** | `crates/xdr-appsec-ffi/src/runtime.rs` | `session_json_persists_valid_uuid_reloads_on_restart_and_refuses_symlinks` 在 `cargo test -p xdr-appsec-ffi --no-default-features`（关闭 `transport`）下断言 `static` 模式自动生成 `session.json` 会确定性失败；按 `#[cfg(feature = "transport")]` / `#[cfg(not(feature = "transport"))]` 精确分流测试并用 `--no-default-features` 实测通过 |
| **`R2-HIGH-02`（HIGH）** | `planes/network/ndr-sensor/src/control.rs`、`crates/xdr-appsec-ffi/src/transport.rs` | `ndr-sensor` `finish_prepared_command`、饱和 `FETCH_ARTIFACT` 分支及 `xdr-appsec-ffi` `dispatch_dsse_envelope` 正常执行分支在 `Receipts::finish` 返回 `Err` 后仍向外发送未持久化终态回执（导致重启后占位被报成 `INTERRUPTED` 产生矛盾回执）；统一改为 `finish` 失败时抑制回执返回（`finish_prepared_command` 改返回 `Option<CommandResult>`、`handle_dsse_envelope` 映射为 `ReservationFailed`、`xdr-appsec-ffi` 返回 `None`） |
| **`R2-MED-01`（MEDIUM）** | `planes/network/ndr-sensor/src/control.rs`、`crates/xdr-appsec-ffi/src/{runtime,transport}.rs` | `ndr-sensor` 与 `xdr-appsec-ffi` 对持久化 `agent_id` 先 `.trim()` 再校验 UUID，与 `xdr-agent`/`xdr-spool` 拒绝首尾空白的严格口径分裂（若外部控制面返回含空格 `agent_id` 并按原值签发指令，探针篡改 `agent_id` 会导致所有下行指令永久失配）；统一改为对原始 `agent_id` 不经 `.trim()` 直接校验 `is_canonical_non_nil_uuid` 并补齐带空格对抗用例 |
| **`R2-MED-02`（MEDIUM）** | `crates/xdr-appsec-ffi/src/{runtime,transport}.rs` | `load_persisted_session_agent_id` 遇到损坏/非规范 `session.json` 时未重命名隔离；`set_agent_id` 先改内存再写 `session.json` 且吞掉写盘失败，导致 `enroll`/`register` 在写盘失败时仍置 `enrolled=true`；改为启动时隔离重命名为 `session.json.corrupt.<unix_ms>`，并新增先写盘后改内存的 `try_set_agent_id` 接入 `enroll`/`register` |
| **`R2-MED-03`（MEDIUM）** | `master/server/src/{rollout,state}.rs` | `RolloutManager::record_forwarded_command` 未强制核对内层 DSSE 载荷 `command_id`/`target_agent_id` 与外层参数一致，且 `handle_parent_downstream_envelope` 丢弃其 `Result` 并继续调用 `push_live_if_connected`；改为 fail-closed 解码核验内外一致，失败时记录诊断并中止推送 |
| **`R2-MED-04`（MEDIUM）** | `planes/host/agent/src/main.rs`、`planes/network/ndr-sensor/tests/integration_e2e.rs`、`crates/xdr-appsec-ffi/src/{runtime,transport}.rs` | 补齐缺失的真实桩服务端对抗回归测试：覆盖 `xdr-agent` `https_json_enroll`（含 `404` 缓存回退）与 `https_json_poll_once` 满盘短路、`ndr-sensor` HTTPS-JSON/gRPC 双控制循环拒收空/带空格 `agent_id` 不退出且重试自愈、`xdr-appsec-ffi` gRPC `Register` 前置拦截与 `session.json` 隔离/先写盘后改内存测试 |
| **`R2-LOW-01`（LOW）** | `crates/xdr-appsec-ffi/src/transport.rs` | `GrpcControlState` 遇非法 `agent_id` 无退避高频重连，新增 `retry_not_before`（5 秒冷却）与回归测试 |
| **`R2-LOW-02`（LOW）** | `planes/host/agent/src/main.rs` | `xdr-agent` gRPC 遇非法 `agent_id` 的 5 秒退避改为 `tokio::select!` 响应 `&mut stopping` 停机信号 |
| **`R2-LOW-03`（LOW）** | `docs/research/08-adversarial-reviews-and-remediations.md`、`tasks.md` | 同步第 12 轮总览轮次/合计项数与任务勾选清单 |

---

## 8. 第十三轮：`REQ-XDR-1..4` 命令回执查询、密码学策略作用域与可信源 IP 阻断双门禁审查（Round 13：Gate R1 14 项 + Gate R2 双路 19 项 — 33/33 闭环）

为闭环 SOC / SOAR 对账查询（`REQ-XDR-1`）、分服务/分组/单探针零私钥策略隔离（`REQ-XDR-2`）、可信客户端源 IP/CIDR 阻断与 Linux IMA 能力探测（`REQ-XDR-3`）并固化 Pull 模式 TI 零私钥边界（`REQ-XDR-4`），本轮先后完成 **Gate R1 独立只读设计审计（14 项）** 与 **Gate R2 双路独立只读代码审计（Scope A 11 项 + Scope B 8 项 = 19 项）**，全部 **33 项发现**均已闭环修复并补齐回归测试。

### 8.1 Gate R1 独立只读规格与设计审查（14/14）

| 编号与分级 | 权威归属（Canonical Owner） | 编码前合入设计/规格的关键补盲 |
| --- | --- | --- |
| **`R1-CRIT-01`（CRITICAL）** | `planes/app/rasp-{python,node,go,java}` | 四语言 RASP 对 `x-forwarded-for` 实施独立于 `MAX_HEADERS=64` 与 Java `1 KiB`/`128 B` 上限的有界优先保留（`<= 16` 条 / `<= 4 KiB`，保留最右侧真实反代跳），堵死 65 填充头驱逐 `X-Forwarded-For` 绕过 `blocked_client_cidrs` |
| **`R1-CRIT-02`（CRITICAL）** | `master/server/src/{rollout,state}.rs` | 持久化期望策略解析改为**最高 `policy_version` 优先、同版本最窄作用域决胜**，防止紧急高版本全局策略完成后新扩缩 Pod 静默回落旧版局部策略；清理子 Master 残留 `agent_policy_overrides` 并级联传播 `policy-scopes/clear` |
| **`R1-HIGH-01..07`（HIGH × 7）** | `xdr-appsec-engine`、`xdr-appsec-ffi`、`xdr-proto`、`xdr-agent`、`xdr-gateway-guard`、`xdr-master`、`rasp-go` | 预合并排序 IPv4/IPv6 区间实现 `O(log N)` 查找（固定燃料 `<= 16` 防 4,096 CIDR 触发 `MIN_FUEL_BUDGET` 误杀）并禁 `0.0.0.0/0`/`::/0`/`::ffff:0.0.0.0/96`；全操作码（`CheckEntry`/`EvalLexicalSink`/`ReportVmDetection`）统一走 `TrustedProxyExtractor` 且 `is_present()` 纳 `peer_ip`；补齐多级级联选环、子 Master 重连补齐与未注册冷启动传空串 `""`；Linux `imaExecBlockAvailable` 采用 sysfs 预检 + 临时 `probe_hash` 探测避免 `Disabled` 宿主机常驻 22 个内核挂点；`RaspConfig.labels` 先于 `sanitize_labels` 校验大小写冲突并预留 64 槽位；修复 `rasp-go` `Bridge.Health()` 保留 `degradeReason` 及网关读体前先行 IP 拦截防放大 |
| **`R1-MED-01..04`、`R1-LOW-01`（4M + 1L）** | `master/server`、`xdr-agent`、`xdr-appsec-engine`、`xdr-appsec-ffi`、`planes/gateway/guard`、`planes/app/rasp-*` | 细化 `policy-scopes/clear`（禁清 `"fleet"` `400`、活跃冲突 `409`、持久化槽上限）、`commands/query`（释锁序列化、`405`/`404` 路由边界）、`xdr-agent` `session_changed()` 接入 `group` 验签、`client_ip_blocklist` 独立于 `sinks.virtual_patches` 且按 IP 去重，以及全平台环境透传与 MySQL 边界声明 |

### 8.2 Gate R2 双路独立只读代码与测试审计（Scope A 11 项 + Scope B 8 项 — 19/19 闭环）

| 编号与分级 | 权威归属（Canonical Owner） | 代码漏洞机理与对抗回归闭环 |
| --- | --- | --- |
| **`R2A-CRIT-01`（CRITICAL）** | `master/server/src/{rollout,state}.rs` | 子 Master 重连补齐与 `MasterRingDispatchPayload` 无条件写 `agent_policy_overrides` 会令旧版子集策略复活并遮蔽紧急高版本全局 `Fleet` 策略；在补齐阶段过滤已被基线取代的旧 `agent_bundles` 并新增版本门控 `set_agent_policy_override_if_not_superseded` |
| **`R2A-HIGH-01..03`（HIGH × 3）** | `master/server/src/{rollout,state}.rs` | 新增 `is_halted_rollback_active` 防止历史已取代 `Halted` 灰度在重启时回退更新的 `Completed`/`InProgress` 策略并解除永久 `409` 锁死；修正 `rollout_targets_scope` 对自动分环单探针 `clear` 的 `409` 校验；新增持久化单调 `cleared_scopes` 清理墓碑并在子 Master 重连补齐时先重放墓碑再重放策略包，彻底杜绝离线子 Master 复活已清理作用域 |
| **`R2A-MED-01..05`、`R2A-LOW-01..02`（5M + 2L）** | `master/{server,ctl}`、`planes/network/ndr-sensor` | 拒绝无 `ring_targets` 的 `Fleet + target_group != "*"` 强制端到端 `group:<g>` 绑定；`commands/query` 与单条 `GET` 增设持锁前体积下界预判与释锁后 `BoundedVecWriter`（`16 MiB` 硬上限）防 OOM；全量校验 `ring_targets` ID；NDR `https-json` 重启总是重走 `/v1/xdr/enroll` 同步 `XDR_GROUP`（仅 `404`/`405` 回退缓存并在 `/poll` `404` 时自动重注）；`sanitize_subtree_{group,app_name}` 严格 fail-closed 防通配符剥离别名错配；`xdr-ctl` `trust-rotate`/`root-recover` 校验 `--scope-agent` 并为 `405` 补齐 `Allow: POST` |
| **`R2B-HIGH-01..02`（HIGH × 2）** | `xdr-appsec-engine`、`xdr-appsec-ffi`、`planes/gateway/guard`、`planes/app/rasp-{go,java}` | 抽离 `Engine::check_entry_patches` 根治 `AuditOnly` IP 阻断短路阻断型虚拟补丁与网关双快照 TOCTOU（单请求单快照 + 双路遥测）；修复 Go/Java 多头 XFF 截断在 `!allowRawTailFallback` 时切裂 IP 中间字节导致绕过与伪造归因 |
| **`R2B-MED-01..04`、`R2B-LOW-01..02`（4M + 2L）** | `planes/app/rasp-{python,node,go,java}`、`xdr-appsec-engine`、`xdr-appsec-ffi` | 四语言 RASP 单头超长 XFF 先剥离尾随 OWS、拒绝尾逗号截断并输出 `_xdr_xff_truncated_` 哨兵强制 fail-closed 至 `UntrustedClaim`；`sanitize_bounded_text` 剥离全部 Unicode/C1 控制字符并在 `sanitize_extra_attributes` 后二次过滤 `"group"` 防 `\u{0080}group` 泄露 OTLP；补齐拆分原生 IPv6 全空间拦截与 `ExemptionRule.target_prefix` 精确 IP/CIDR/分隔符前缀匹配；修正 Go `Labels{"group":""}` 兜底、合并相邻 CIDR 合成区间标签及 `DedupRing` 规范 IP 桶归一化 |

---

## 9. 第十四轮：BPF-LSM `PROTECTED_INODES` 零空窗生命周期与 Master Fleet/Routes 确认隔离态双门禁审查（Round 14：Gate R1 10 项 + Gate R2 10 项 — 20/20 闭环）

针对生产联调暴露的同 ext4 分区 `PROTECTED_INODES` 陈旧 inode 复用导致兄弟进程（`xdr-master` `.rollouts.json.*.tmp`、`xdr-ndr-sensor` `spool/pending`）偶发 `-EPERM` 问题以及 `GET /v1/admin/fleet` / `GET /v1/admin/routes` 隔离态双向对账增强，本轮先后完成 **Gate R1 独立只读设计审计（10 项：2C/5H/2M/1L）** 与 **Gate R2 独立只读全量及 Linux 静态代码审计（10 项：0C/3H/3M/4L）**，全部 **20 项发现**均已闭环修复并补齐回归测试。

### 9.1 Gate R1 独立只读规格与设计审查（10/10）

| 编号与分级 | 权威归属（Canonical Owner） | 编码前合入设计/规格的关键补盲 |
| --- | --- | --- |
| **`R14-C1`（CRITICAL）** | `planes/host/agent/src/policy/{mod,linux}.rs`、`planes/host/agent/src/{main.rs,respond/,runtime/}` | 引入进程级读写锁 `SELF_DEFENSE_FS_LOCK`（严格全局锁序 `SELF_DEFENSE_FS_LOCK -> engine_lock()`），所有受保护状态文件原子变更持 `.read()`、刷新持 `.write()`，彻底杜绝并发 `refresh_protected_inodes` 将已释放旧 inode 重插回 Map（zombie inode 重入）；`inode_keys_for_path` 改用 `O_PATH \| O_NOFOLLOW` + `fstat` |
| **`R14-C2`（CRITICAL）** | `master/server/src/{fleet,cascade,state}.rs` | 抽离统一纯函数 `normalize_layer_isolation`，在 `update_subtree_report_tracked`（阻断恶意/异常子 Master 跨层伪报并补齐 `entry_changed`）、`build_subtree_summary` 直连与传递双循环（防 3+ 级丢失）以及 `handle_receipt`（释放 `rollout` 锁后按 `fleet -> cascade` 同步更新直连与下游 `cascade.routes`）统一执行 |
| **`R14-H1..H5`（HIGH × 5）** | `planes/host/bpf/lsm/xdr_lsm.bpf.c`、`planes/host/agent`、`master/server` | BPF-LSM 强制检查全部 `bpf_probe_read_kernel` 返回值、`rename` 遇 `-E2BIG` 先删可释放旧键再重试插入新键、提升 `lsm_inode_rename` 为必选挂点并在 `load_and_attach` 预置 `ACTIVE_CFG[0].agent_tgid`、`agent_tgid` 维护后早返 `0L`；Master `record_receipt` 增设 `terminal_receipt.is_some()` 幂等短路、精准匹配 `Device` 与 `XdrWorkload` 并按派发时间戳防迟到回执回滚；主机 `host_isolation_state() -> Option<bool>` 防 `TableState::Unknown` 误清且以单调 `generation` 防 ABA 覆盖、于 `receipts.finish` 前刷新；将 `netblock.nft` 与 `256` 条回执纳入自保护并加固 `.nft` 原子写为 `O_NOFOLLOW + create_new`、补齐 `run_static_mode`/`record_safety_rejection`/`pending` 刷新；`FleetRegistry::register` 跨层变更清零且 `Cloud`/`Unspecified` 严格 fail-closed |
| **`R14-M1..M2`、`R14-L1`（2M + 1L）** | `crates/xdr-lsm-policy`、`planes/host/agent/Cargo.toml`、`design.md`/`tasks.md` | `PolicySimulator::evaluate` 于 `MODE_DISABLED` 早返前镜像 `agent_tgid` 生命周期并暴露 `is_inode_protected`；引入 `[dev-dependencies] aya-obj = "0.2"` 支持跨平台匿名联合体 CO-RE 重定位测试；统一规范路径 `/var/lib/xdr/agent` 与文档表述 |

### 9.2 Gate R2 独立只读代码与 Linux 静态审计（10/10 闭环）

| 编号与分级 | 权威归属（Canonical Owner） | 代码漏洞机理与对抗回归闭环 |
| --- | --- | --- |
| **`R14-R2-HIGH-01`（HIGH）** | `planes/host/agent/src/policy/linux.rs` | Linux 开启 `--features lsm`（不带 `execblock`）时 `refresh_inodes_for_extra` 触发 `-D warnings` `dead_code` 编译错误；补齐 `#[cfg_attr(not(feature = "execblock"), allow(dead_code))]` |
| **`R14-R2-HIGH-02`（HIGH）** | `planes/host/agent/src/policy/{mod,linux}.rs` | 在 `SELF_DEFENSE_FS_LOCK.write()` 之外预先枚举 `receipts_dir` 会被并发 `receipts.reserve` 抢先，导致过时快照经 `existing.difference(&desired_keys)` 误删新活跃回执保护；改为 `live.last_protected_paths` 仅保存稳定基路径，并在持有 `_fs_write` 的 `refresh_protected_inodes` 内通过 `expand_protected_paths_with_live_receipts` 实时枚举最多 256 个活跃回执，补齐回归单测 |
| **`R14-R2-HIGH-03`（HIGH）** | `master/server/src/{rollout,fleet,cascade,state}.rs`、`master/server/tests/integration.rs` | 内存态 `last_isolation_cmd_dispatched_ms` 跨重启清零、同毫秒/NTP 回拨下 `unix_now_ms()` 非严格单调及 `Health`/`SubtreeNodeSummary` 状态跃迁未推进水位会导致迟到旧回执回滚新态；在 `PersistedRolloutStore` 新增持久化单调 `last_dispatch_order` 与有界 `last_isolation_cmd_order`（`<= 8,192`），并在 `Health`/`SubtreeNodeSummary` 确认态跃迁时通过 `advance_order_for_isolation_transition` 联动推进水位与派发地板，移除测试 `sleep(5ms)` 拐杖并补齐同毫秒突发、Master 重启、NTP 回拨与 3 级跃迁回归测试 |
| **`R14-R2-MED-01..03`（MEDIUM × 3）** | `planes/host/agent/src/policy/linux.rs`、`planes/host/agent/src/runtime/health.rs`、`crates/xdr-lsm-policy/src/evaluator.rs` | `refresh_protected_inodes` 遇 `-E2BIG` 改为先删过期旧键再重试插入失败键并记录错误；移除 `HostIsolationInFlightGuard::drop` 无条件刷新 `last_probe`（避免 `Unknown`/超时后错误节流重试 5 秒）并补单测；`PolicySimulator` 非 Agent `HOOK_FILE_RENAME` 同步校验 `source_inode` 与 `target_inode` 对齐内核语义并补单测 |
| **`R14-R2-LOW-01..04`（LOW × 4）** | `planes/host/agent/src/{policy/mod.rs,runtime/{status,delivery,upgrade}.rs,main.rs}` | `mock_vmlinux.c` 调整 `struct inode::__i_nlink` 偏移为全局唯一 `112`（`_Static_assert`）并校验同指令下标 `4 -> 112` 真实重定位；`status.rs::reply` 统一复用 `Health.refresh_host_isolated()`；新增 `spawn_blocking` 异步刷新接口避免阻塞 Tokio 工作线程；`upgrade::replace()` 补持 `SELF_DEFENSE_FS_LOCK.read()` |
