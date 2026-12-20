# XDR Monorepo 技术演进深度调研总纲

> **状态说明**：本目录下 `01`–`06` 专题文档及下表 `F1`–`F12` 为**架构实现前的深度技术调研与缺陷走查基线**，其中确立的核心架构决策与全部前置隐患（包括早期 Aya 遥测向纯 CO-RE C `xdr_telemetry.bpf.c` 迁移、`TASK_STORAGE` BPF-LSM、四语言 RASP、纯旁路 NDR 与确定性多级 Master）均已在四层 Monorepo 中完整落地。关于当前已落地架构边界与多轮独立对抗审计闭环实况，请以 [`docs/architecture.md`](../architecture.md) 与 [`docs/research/08-adversarial-reviews-and-remediations.md`](08-adversarial-reviews-and-remediations.md) 为准。

本目录承载本 XDR Monorepo 在完成四层纵向解耦架构（`proto/` -> `crates/` -> `planes/{host,app,network,cloud}` -> `master/`）之后，面向生产级纵深防御演进的系统性技术调研报告与参考文献资料库。

调研坚持两条硬标准：一是**以仓内现存实现与待办提案为起跳板**，逐行审校当时内核 C 代码（[`planes/host/bpf/lsm/xdr_lsm.bpf.c`](../../planes/host/bpf/lsm/xdr_lsm.bpf.c)）、用户态仿真器（[`crates/xdr-lsm-policy`](../../crates/xdr-lsm-policy)）以及早期提案（`unify-core-ebpf-and-lsm-depth`、`harden-signer-rotation-and-boot-verify`、`bootstrap-appsec-engine`）隐藏的实现陷阱与跨面冲突；二是**跳出当前提案视野**，对照近十年（2016–2026）系统安全与网络顶会论文（IEEE S&P、USENIX Security、NDSS、ACM CCS、OSDI、SIGCOMM、CoNEXT、PLDI、CAV）、工业界标杆开源项目（Tetragon、Tracee、Falco、KubeArmor、Orchestrion、Coraza、eCapture、Pixie、Suricata、Zeek、Retina、JA4+、TUF、OTAP）及内核/运行时机制，明确全仓四层各防护面的技术选型、避坑边界与演进波次。

---

## 1. 专题调研文档索引

| 文档 | 覆盖架构层与核心命题 | 解决的关键工程抉择 |
| --- | --- | --- |
| [`01-host-kernel-and-cross-os.md`](01-host-kernel-and-cross-os.md) | `planes/host/`（Linux CO-RE BPF-LSM、Windows 内核栈、macOS ESF） | 现存 `xdr_lsm.bpf.c` 竞态与绕过修复、`bprm_check_security` 取 `argv` 的三条内核路径博弈、Windows Minifilter vs `eBPF-for-Windows`、macOS ESF `AUTH` 硬超时防死锁架构 |
| [`02-appsec-rasp-wasm-and-ai-mcp.md`](02-appsec-rasp-wasm-and-ai-mcp.md) | `crates/xdr-appsec-*` & `planes/app/`（Proxy-Wasm、四语言 RASP、TLS Uprobe、AI/MCP） | 纯 Rust 词法自动机 vs Coraza/`libddwaf`/OpenRASP、Wasm Fuel 计量与流式 Body 窗口、Go `wazero` JIT 与主机 `file_mprotect` 自锁破解、JDK 21–25 虚拟线程与 ESM 钩子、MCP Rug Pull 与 CaMeL 能力隔离 |
| [`03-network-ndr-xdp-and-dpi.md`](03-network-ndr-xdp-and-dpi.md) | `planes/network/`（`xdp-guard`、`dpi-sensor`、无解密加密流量检测） | Native XDP/TC `tcx` 与 CNI/nftables 共存、Stanford `Retina` 先过滤后重组与 `AF_XDP`/`AF_PACKET` v3 选型、FoxIO JA4+ 许可证陷阱规避、`Whisper` 频域与 `HyperVision` 流交互图落地 |
| [`04-cloud-container-and-cross-plane-lineage.md`](04-cloud-container-and-cross-plane-lineage.md) | `planes/cloud/` & 跨面溯源图（Provenance Graph） | `openat2(RESOLVE_IN_ROOT)` 容器取件竞态与 `overlayfs` inode 漂移、跨四面确定性因果缝合（`traceparent` <-> `TASK_STORAGE`）、对抗 NDSS'23 溯源图拟态攻击的混合战术图架构 |
| [`05-control-plane-master-crypto-and-pipeline.md`](05-control-plane-master-crypto-and-pipeline.md) | `master/` & `crates/xdr-proto`（TUF 密钥演进、十万级汇聚、OTAP 列式管道） | 破解单层轮换私钥泄露下的 `key_epoch = u64::MAX` 人质攻击、TUF 离线根密钥与原始字节验签、`tonic` 十万长连接内存调优与分环灰度熔断、OCSF + Apache Arrow（OTAP）列式演进 |
| [`06-cross-host-causal-chain-and-incident-triage.md`](06-cross-host-causal-chain-and-incident-triage.md) | `planes/host/agent/collector/` & `master/`（跨机进程因果链、容器 NAT、因果时序、AI 研判） | 对标 OpenXDR (v0.5.0) 审校本仓端侧三项断链缺陷（`ConnSampler`、容器 SNAT、Windows `4624` 断桥）、带内染色 vs 带外五元组+Conntrack 双锚点缝合、因果图约束时序自动机与防提示词投毒的证据锚定 AI 研判 |
| [`07-references-and-reading-list.md`](07-references-and-reading-list.md) | 全仓离线知识资料库 | 30 篇 2016–2026 顶会论文精读卡片、18+ 个开源标杆项目源码入口与 Apache-2.0/GPLv2/FoxIO 许可证红牌矩阵、工业界核心工程文档与标准清单 |
| [`08-adversarial-reviews-and-remediations.md`](08-adversarial-reviews-and-remediations.md) | 全仓双门禁独立对抗性审查台账（Gate R1 + Gate R2 + 全仓 6 路复审） | 9 轮独立只读对抗审查（`R-L1`..`R-L5-Code` + Round 9 全仓 6 路深度审计）捕获并闭环修复的 202 项高危设计盲区与代码漏洞汇总 |

---

## 2. 现存代码与三大待办 OpenSpec 提案审校缺陷总表

在进入任何新提案编码或直接对现有 3 个 OpenSpec 提案执行 `apply` 之前，代码与架构走查暴露出 **12 项高优先级实现缺陷或跨面设计冲突**。其中 F1–F4、F10–F12 已实存于当前仓库可编译代码中，F5–F9 潜伏于待办提案设计中，如不先修订提案与底座，后续放开阻断模式或构建跨主机进程因果链将引发并发错乱、策略失效、业务自锁或跨机血缘断裂。

| 编号 | 归属位置 | 缺陷 / 冲突机制 | 实测后果与绕过面 | 必需修订动作（落地前强制收敛） |
| --- | --- | --- | --- | --- |
| **F1** | `planes/host/bpf/lsm/xdr_lsm.bpf.c`（L385–390, L869, L945） | `SEC("lsm.s/...")` 可睡眠 LSM 挂点运行在 `rcu_read_lock_trace()` 上下文，在调用 `bpf_d_path`、`bpf_ima_file_hash` 或缺页时允许任务抢占切换，但钩子函数共用 `BPF_MAP_TYPE_PERCPU_ARRAY`（`EVAL_SCRATCH[0]`）保存求值上下文 | 同 CPU 上两个并发任务交错抢占，任务 B 的 `init_scratch()` 直接覆写任务 A 的 `pid`、`binary_path` 与 `target_path`，导致放行恶意执行或误杀无辜进程 | 将 `EVAL_SCRATCH` 迁移至内核 5.11+ 的 `BPF_MAP_TYPE_TASK_STORAGE`（绑定 `struct task_struct *`），彻底消除同 CPU 抢占串话 |
| **F2** | `planes/host/bpf/lsm/xdr_lsm.bpf.c`（L1015–1021, L1051–1064） | `lsm_inode_unlink` 与 `lsm_inode_rename` 因挂点仅传入 `struct dentry *`（Verifier 禁止调用 `bpf_d_path`），当前仅读取了 `dentry->d_name.name`；同时 `lsm_inode_rename` 自保护只检查 `old_dentry`（`ctx[1]`）的 inode，漏检目标覆盖项 `new_dentry`（`ctx[3]`） | 所有写完整路径（如 `/etc/shadow`）的 `file_unlink`/`file_rename` 规则在内核永远静默失配，与用户态仿真器 `crates/xdr-lsm-policy/src/evaluator.rs` 行为分裂；攻击者可通过 `rename("/tmp/evil", "/etc/xdr/lsm-policy.json")` 直接覆写受保护文件 | 在非 `struct path` 挂点实现有界逆向 `d_parent` 路径重建（配合挂载点根或 `(parent_dev, parent_ino)` 索引），并在 `lsm_inode_rename` 同时校验 `old_dentry` 与 `new_dentry` 的 `PROTECTED_INODES` |
| **F3** | `planes/host/bpf/lsm/xdr_lsm.bpf.c`（L369–374, L924–934） | `PROC_STATE` 采用 `key = u32 tgid`、上限 32,768 的 `BPF_MAP_TYPE_LRU_HASH`；缺 `lsm/task_alloc` 继承与 `lsm/task_free` 清理；且 `lsm_bprm_check` 在 `evaluate_hook()` 返回 `-EPERM` **之前**就覆写了 `PROC_STATE[pid]` | (1) Double-fork（中间进程不 `exec`）洗白 `parent_binary_path` 绕过父进程规则；(2) PID 回绕复用使新进程继承死进程污点被误杀；(3) 高频短进程风暴（*NODROP* Super Producer）将潜伏受染进程从 LRU 挤出洗白；(4) `execve` 被拦后调用者进程身份已被污染为目标二进制 | 废弃 `PROC_STATE` 全局 LRU 表，改用 `BPF_MAP_TYPE_TASK_STORAGE` + `lsm/task_alloc` 克隆继承 + `(tgid, start_boottime)`；仅在 `evaluate_hook()` 放行后更新进程二进制路径 |
| **F4** | `planes/host/bpf/lsm/xdr_lsm.bpf.c`（L54–58, L70, L1086–1150） | 仅挂 `socket_connect`/`socket_bind`；`populate_sockaddr` 未将 `::ffff:a.b.c.d`（IPv4-mapped IPv6）解包还原为 IPv4；CO-RE 手写结构中 `mnt_namespace.ns` 为匿名结构体、且 `struct sock` 声明了不存在的扁平字段 `__sk_common_skc_family` | 未连接 UDP `sendto`/`sendmsg`（DNS 隧道、QUIC C2）完全绕过网络微隔离；JVM/Go/Node 默认双栈 `AF_INET6` 套接字绕过全部 IPv4 CIDR 规则；严格 CO-RE 加载器下可能因 BTF 字段名失配加载失败 | 补挂 `lsm/socket_sendmsg`；在 `populate_sockaddr` 中解包 `::ffff:0:0/96`；切换为标准 `vmlinux.h` 或精确匹配内核 BTF 嵌套定义的 CO-RE 结构体 |
| **F5** | 提案 `unify-core-ebpf-and-lsm-depth`（`matchArgs`） | 提案拟在 `bprm_check_security` 中通过 `bprm->mm` / `bprm->p` 读取命令行参数 `argv` | Linux `fs/exec.c` 中 `security_bprm_check()` 发生在 `begin_new_exec()` / `exec_mmap()` **之前**，此时 `current->mm` 仍是父进程旧地址空间，`bprm->p` 指向尚未映射入当前页表的内核页数组 `bprm->page[]`，直接 `bpf_probe_read_user` 会读错或失败；改在 `sys_enter_execve` 读用户指针则暴露 `CLONE_VM` 多线程 TOCTOU 竞态 | 修订提案明确双阶方案：优先实现基于 `bprm->page[]` 内核直接映射的零 TOCTOU 读取（或清晰标注 `sys_enter_execve` 采集仅用于非阻断审计/需配合高危语义二次校验） |
| **F6** | 提案 `unify-core-ebpf-and-lsm-depth` × `bootstrap-appsec-engine` | 主机提案新增 `lsm/file_mprotect` 拦截 `W -> X` 匿名可执行页，应用提案拟在 `planes/app/rasp-go` 嵌入默认开启 JIT 编译（申请 `PROT_EXEC` 页）的 `wazero` 引擎 | 主机层与自家 Go RASP、以及生产 JVM HotSpot / V8 / PyPy 发生正面自锁冲突，开启 `enforcing` 后直接触发误杀或服务崩溃 | 在两份提案中增加跨面协同契约：`file_mprotect` 规则默认限定 `matchBinaries`（如解释器/高危无 JIT 工具）或要求为已签名 JIT 运行时配置显式豁免集；`rasp-go` 评估无 JIT 路径或纯 Go 快路径短路 |
| **F7** | 提案 `harden-signer-rotation-and-boot-verify` | 采用单层线性自背书轮换（当前私钥签发下一代公钥 + 单调 `next_key_epoch`）；`POLICY_BUNDLE_CONTEXT` 未锁死跨语言字节规范化 | 一旦在线 `command-signer` 私钥泄露，攻击者抢先下发 `next_key_epoch = u64::MAX` 即可发动 **Epoch 耗尽人质攻击** 永久锁死全网探针；不同语言重序列化 JSON 字段序或空白差异会导致策略验签失败 | 参照 TUF 拆出 **离线冷恢复根密钥（Offline Root，$M$-of-$N$ 门限 Ed25519）** 与日常职能密钥分离；`POLICY_BUNDLE_CONTEXT` 改为对随包下发的原始未改动 UTF-8 字节流（`policy_raw_bytes`）直接验签 |
| **F8** | 提案 `bootstrap-appsec-engine`（Proxy-Wasm） | Wasm 沙箱内拟使用墙钟计时器做毫秒级看门狗，且在网关检查完整请求体 | `wasm32-unknown-unknown` 无原生低成本时钟，循环内调宿主时间 ABI 会触发高频跨 VM 开销；全量缓冲 HTTP Body 会直接打断 gRPC 双向流、LLM SSE 流与大文件上传 | 将看门狗改为引擎内纯 Rust **确定性扫描步数/字节燃料（Fuel Metering）**，宿主墙钟仅在阶段边界粗检；Proxy-Wasm 请求体检测采用可配置前缀滑窗（16–64 KiB）+ 流式透传 |
| **F9** | 提案 `bootstrap-appsec-engine`（AI/MCP 防护） | 提案将 AI/MCP 防护主要归入网关词法/正则规则集 | 间接提示词注入（Indirect Prompt Injection）与运行时 **MCP Rug Pull**（服务端授权后动态改写 `tools/list` 工具描述投毒）可稳定绕过静态文本黑名单（MCPTox 基准下攻击成功率超过 70%） | 升级为三层防线：MCP `tools/list` 规范化 Schema SHA-256 清单钉扎 + **CaMeL 范式**（外部工具返回数据污点标记与高危 Sink 能力门控）+ 本地 `stdio` MCP Server 绑定主机 `BPF-LSM` 沙箱 |
| **F10** | `planes/host/agent/src/collector/common/netwatch.rs`（L25–43）& `linux/linux.rs`（L619–666） | Linux 侧 `ConnSampler` 全部调用硬编码 `pid = 0` 的 `should_report(dst, dport)`；即便 Windows 带 `pid`，同一进程 60s 内用新 `sport` 二次连接同一目标端口仍被折叠 | 跳板机上良性进程刚连过受害机 22/445 端口，60s 内攻击进程的出站 `4001` 会被静默压掉；长驻代理/Python 发起二次横向连接丢失 `sport`，导致服务端五元组跨机进程缝合失败 | 全平台改为 `(process_guid, dst_ip, dport)` 采样 + 横向高危控制端口前 $K$ 个 `sport` 保真 + 端侧 15 分钟 `RecentConnRing` 惰性回捞（详见 `06` 篇） |
| **F11** | [`planes/host/bpf/telemetry/xdr_telemetry.bpf.c`](../../planes/host/bpf/telemetry/xdr_telemetry.bpf.c)（历史迁移前为 Aya `ebpf/src/main.rs` L380–455）& `linux/linux.rs`（L619–645） | 出站 `inet_sock_set_state` 仅采到容器 SNAT 前内网地址（`172.17.0.x`），受害机看到宿主机 SNAT 后出口地址；入站握手在 `NET_RX_SOFTIRQ` 上报 `pid = 0`，且 `is_host_addr` 跳过容器入站服务归属 | Docker/K8s 容器跳板横向移动时两端五元组彻底错位；受害容器内服务入站 `4001` 无 `process_guid`，无法建立跨机容器进程硬因果边 | 借鉴 *CLARION*（USENIX'21）：入站改挂进程上下文 `fexit/inet_csk_accept`；宿主机采集 `nf_conntrack` SNAT/DNAT 翻译表并在 `4001` 同时携带 `conn_tuple` 与 `nat_conn_tuple` |
| **F12** | `planes/host/agent/src/collector/linux/sshsession.rs` & `windows/authwatch_win.rs` | Linux `login_session` 仅覆盖 systemd/PAM `sshd`，对免登录网络服务 RCE 与非 systemd 容器无烙印；Windows 已采 `4624`（含 `TargetLogonId` LUID）却未桥接至进程树 `login_session` | Linux WebShell/DB/RPC RCE 与 Windows SMB/PsExec/WMI/WinRM/RDP 横向拉起的子进程树缺乏跳板机源地址烙印 | Windows 补齐 `4624 TargetLogonId (LUID)` <-> 进程令牌 `AuthenticationId` 桥接表；Linux 在 `TASK_STORAGE` 继承工作线程 `last_peer_origin` 覆盖免登录 RCE |

---

## 3. 全仓四层分波次演进路线图

各防护面的演进并非平行堆功能，而是受限于**内核状态原语、零信任密钥恢复底座、跨面因果锚点与协议列式化**四条强依赖链。按依赖拓扑划分为五个波次（Wave 0 ~ Wave 4）：

```mermaid
flowchart LR
    W0["Wave 0: 地基消缺与信任根升级\n1. 修复 xdr_lsm.bpf.c F1-F4\n2. 修订 3 份待办提案\n3. TUF 离线根 + 原始字节验签"]
    W1["Wave 1: 主机纵深统一、跨机网络原语与跨 OS\n1. 统一 CO-RE BPF + TASK_STORAGE + fexit/inet_csk_accept\n2. bprm 零 TOCTOU、lsm/bpf 自保护与 F10-F12 跨机原语\n3. Windows Minifilter/LogonId & macOS ESF"]
    W2["Wave 2: 应用层词法内核与 AI/MCP\n1. crates/xdr-appsec-engine (纯 Rust 无 unsafe)\n2. planes/app/wasm-waf (前缀滑窗 + MCP 钉扎)\n3. Go/Java/Python/Node RASP + TLS uprobe"]
    W3["Wave 3: 网络线速微隔离与加密流量 NDR\n1. planes/network/xdp-guard (XDP + TC tcx)\n2. planes/network/dpi-sensor (AF_XDP + Retina 分流)\n3. BSD JA4 + Whisper 频域 / HyperVision 图"]
    W4["Wave 4: 控制汇聚面、跨机因果时序与 AI 研判\n1. master/server (十万级 mTLS + 灰度熔断 + 跨机五元组缝合)\n2. planes/cloud (K8s Admission + Cgroup 联动)\n3. OCSF + OTAP + 因果时序自动机 + 防投毒证据锚定 AI 研判"]

    W0 --> W1
    W0 --> W2
    W1 --> W2
    W1 --> W3
    W1 --> W4
    W2 --> W4
    W3 --> W4
```

### 各波次的阶段目标与不可妥协的架构边界

- **Wave 0（地基消缺与信任根）**：在写一行新特性代码前，先把 `xdr_lsm.bpf.c` 里的 `EVAL_SCRATCH` 抢占竞争、`PROC_STATE` 三重缺陷、`inode_rename` 自保护缺口与双栈 IPv6 绕过全部清零；同时将 `harden-signer-rotation-and-boot-verify` 升级为 TUF 两级信任模型。没有可恢复的零信任根和无竞态的内核底座，大规模开启主动阻断属于工程自毁。
- **Wave 1（主机纵深、跨机网络原语与跨 OS 底座）**：完成 `planes/host/bpf` 单一 CO-RE 内核引擎合并，引入 `BPF_MAP_TYPE_TASK_STORAGE`、每进程限流（对抗 *NODROP* 超级生产者攻击）与 `lsm/bpf` 防致盲；同步修补 F10–F12（按 `process_guid` 网络采样、*CLARION* 风格 `fexit/inet_csk_accept` 与宿主机 `nf_conntrack` NAT 翻译、Windows `4624 LogonId` 桥接）；确立 Windows 极简签名 Minifilter/Process/WFP 与 macOS ESF 零分配 `AUTH` 快路径路线。
- **Wave 2（应用层多语言深度 RASP）**：以零 `unsafe`、确定性 Fuel 计量的 `crates/xdr-appsec-engine`（多方言 SQL+污点对齐、Shell/Path/Zip-Slip/Post-DNS SSRF、JVM `.class` 常量池解剖与 Python `Pickle` Opcode 扫描）配合单一跨语言底座 `crates/xdr-appsec-ffi`（零 JSON 双向紧凑 TLV ABI + 原生 C-ABI/纯 Rust 零头文件 JNI/特性门控 Node-API v8 + `wasm32` 双产物 + 独立开放协议 OTLP/DSSE 传输，**与 `planes/host` 100% 运行期解耦、零私有本机 IPC**），优先落地四门语言原生 VM 深度 RASP（`planes/app/rasp-{python,go,java,node}`，`context/ + sinks_common/ + detectors_vm/ + bridge/` 四段同构）；独立网关 WAF、跨多轮有状态 AI/MCP 护栏与无侵入 TLS `uprobe` 拆出作为后续独立正交货架另行设计立项。
- **Wave 3（纯旁路网络入侵检测与零解密 NDR — Layer 4 定稿）**：按“不承担抗 DoS，专注入侵检测与取证”的范围决断，剥离内联 `xdp-guard`，将 `planes/network/` 收敛为纯只读旁路 `planes/network/ndr-sensor` 与 Tier 1 零 `unsafe` 引擎 `crates/xdr-netsec-engine`；严守 Apache-2.0 许可证防火墙（零复制 GPLv2 / AGPL-3.0 / 无许可项目 / FoxIO License 1.1 代码），纯 Rust 净室融合 `shark`（`Frame->Session->Message`、端口仅作 Hint、断洞不强拼、TCP 重叠逃逸检测、`PairTimeout` 与 `Fuel` 栈字节码规则）+ `minirehs`（单趟 SIMD 锚点预筛 + 有界 DFA）+ `omniel`（`AF_PACKET TPACKET_V3` 与 `.pcap`/`.pcapng` 统一 Worker、流式文件提取、被动 `Fact->Claim` `5001` 资产画像、多格式 TI、`Community ID` 索引 `PcapStore`）+ Stanford `Retina` 大象流截断 + Corelight `Community ID v1` + BSD `JA4`（TLS + RFC 9001 QUIC Initial）+ `Whisper`/`HyperVision` 加密入侵雷达。
- **Wave 4（确定性中间汇聚控制面、局部跨机因果关联与上行海量日志过滤 — Layer 5 定稿）**：`master/`（`master/server` `xdr-master` + `master/ctl` `xdr-ctl`）坚守 **100% 确定性、零 AI/大模型耦合** 边界，作为大规模探针集群与上游分析平台之间的中间层：物理隔离南向控制通路与南向 OTLP 数据通路，复用 Tier 1 编译器做下发前防自锁预检并支持零私钥 DSSE 中继 + 分环灰度健康熔断；基于防投毒时钟校准与 `Community ID v1` / `xdr.nat_community_id` 缝合局部跨机进程因果边并运行因果图约束时序自动机；通过集群基线流行度消减低优误报，并以 `RegionalHoldBuffer`“扣留背景噪声、告警时按因果提权完整子图”向北向 OTLP 过滤掉 85%–95% 冗余日志。云原生 `planes/cloud/` 与独立边界 WAF/AI 护栏留待后续独立层正交立项。

---

## 4. 全仓跨技术栈的共性工程铁律

调研涵盖内核 C、Rust、Go、Java、Python、Node.js、Wasm 与网络数据面，所有新立项模块必须同时满足四条跨面约束（与 [`AGENTS.md`](../../AGENTS.md) 保持一致）：

1. **许可证隔离与纯 Rust 零 C 依赖底座**：本仓采用 Apache-2.0 协议。任何涉及 GPLv2（Suricata、部分内核态参考代码）或受限专有许可（FoxIO JA4+ 扩展组件）的开源项目**严禁复制或静态链接其源码**，只可学习其公开论文思想或自行净室实现；Tier 1 `crates/` 继续坚守纯 Rust 零 C 运行时依赖（`rustls` + `ring` + `flate2/miniz_oxide` + 纯 Rust 词法/解析器），避免破坏跨平台静态交叉编译。
2. **内核/数据面永远先保活、后拦截**：无论是 Linux `BPF-LSM`、macOS `ESF AUTH`、Proxy-Wasm 网关过滤器还是 XDP 网卡程序，热路径都必须满足有界执行时间（确定性循环上限、Fuel 计量、零同步网络/磁盘 I/O），并具备从 `observe_only` -> `compatible` -> `enforcing` 的逐级验证及异常自动熔断降级（Fail-Open，除显式配置的零信任自保护与已确认高危策略外）。
3. **语义单源化（Single Source of Truth）**：用户态 1:1 仿真器（`xdr-lsm-policy`、`xdr-appsec-engine`）与内核/Wasm 运行时必须共享同一套编译产物与边界语义；凡出现 `lsm_inode_unlink` 仅取 basename 而仿真器匹配全路径这类语义分裂，一律视作阻断级缺陷。
4. **跨面身份与血缘锚点前置设计**：不要等四个防护面全部写完再拼日志关联。从 Wave 1 起，每个面产生的高危事件与上下文都应携带统一的可关联锚点——主机层 `(host_id, cgroup_id, tgid, start_boottime, socket_cookie)`、应用层 `W3C traceparent` / `mcp_session_id`、网络层 `(5-tuple, flow_start_ns, ja4)`——确保 Master 侧无需昂贵模糊搜索即可 O(1) 缝合完整攻击链。
