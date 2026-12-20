# 云原生防护面（`planes/cloud`）与跨面因果溯源图（Provenance Graph）演进调研

当主机、应用、网络三个防护面各自产出事件后，XDR 能否真正超越“把 EDR + WAF + NDR 日志堆进同一个 Elasticsearch”的拼盘形态，取决于两根硬骨头：一是**云原生容器边界的真实隔离与身份映射**（消除短命容器失联、`overlayfs` 漂移与取件竞态），二是**跨四面确定性因果缝合与抗拟态攻击的溯源图架构**。

---

## 1. 容器与 Kubernetes 运行时边界的真实工程陷阱

### 1.1 短命容器元数据丢失与内核 Cgroup v2 锚定

大量容器化攻击（如通过 CronJob、InitContainer 或 `kubectl exec` 触发的一次性恶意载荷）存活时间不足 10–50 毫秒。如果内核事件上报到用户态后，`xdr-agent` 再同步去请求 `containerd` / CRI Unix Socket 或读取 `/proc/<pid>/cgroup`，目标进程往往早已退出消亡，导致告警中只剩一个孤立的宿主机 PID，完全丢掉了 Pod、Namespace、镜像 Digest 与 ServiceAccount 归属。

**工程解法**：
- **内核层强制采集稳定 Cgroup v2 ID**：在 `BPF-LSM` 事件头与 `TASK_STORAGE` 中直接调用 `bpf_get_current_cgroup_id()`（64 位单调唯一内核 inode 编号）与 `mnt_ns` / `net_ns` / `pid_ns` inode 编号。
- **用户态事件驱动预热缓存（零热路径阻塞）**：`xdr-agent` 通过监听 `containerd` / `CRI` 生命周期事件流（或 `inotify` 监控 cgroup v2 `kubepods.slice` 目录创建）+ Kubernetes Node 局部 Informer Watch，在容器创建瞬间将 `cgroup_id -> (pod_uid, namespace, pod_name, image_digest, service_account)` 写入本机内存 LRU 缓存（并向内核 BPF Map 下发该容器所属策略组 ID）。即便容器仅存活 2 毫秒，事件携带的 `cgroup_id` 也能在本地缓存（保留退出后 5 分钟宽限期）中 O(1) 精准富化。

### 1.2 深度审校 `unify-core-ebpf-and-lsm-depth` 中的 `CONTAINER_FILE` 取件边界

活跃提案 `unify-core-ebpf-and-lsm-depth` 拟扩展 [`crates/xdr-safepath`](../../crates/xdr-safepath) 支持通过 `pidfd` + `openat2(RESOLVE_IN_ROOT)` 安全读取容器内文件（`FETCH_ARTIFACT` 的 `CONTAINER_FILE` 变体）。Linux 5.6+ 的 `openat2` 是防符号链接逃逸的利器，但工程落地有三个极易踩中的微妙陷阱：

1. **`pidfd` 并不钉住 `/proc/<pid>/root` 的可访问性**：
   `pidfd_open(pid, 0)` 仅保证后续 `pidfd_send_signal` 不会因 PID 复用打错进程，但它**不会阻止目标进程退出并被父进程收割为僵尸，一旦进程进入僵尸态或退出，`/proc/<pid>/root` 立即返回 `ENOENT` 或 `EACCES`**；更危险的是，如果在打开 `pidfd` 之后、打开 `/proc/<pid>/root` 之前进程瞬间退出且发生极端竞态，不能直接信任字符串路径 `/proc/<pid>/root`。
   - **正确顺序**：先 `pidfd = pidfd_open(target_pid)` -> 打开 `root_fd = open("/proc/<pid>/root", O_PATH | O_DIRECTORY | O_CLOEXEC)` 与 `ns_fd = open("/proc/<pid>/ns/mnt", O_RDONLY | O_CLOEXEC)` -> 立即调用 `pidfd_send_signal(pidfd, 0)` 核验原进程依然存活且 `fstat(ns_fd).st_ino == expected_mnt_ns_ino` -> 仅当核验通过后，才以 `root_fd` 为 `dirfd` 执行 `openat2(root_fd, rel_path, RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS)`。
2. **`RESOLVE_IN_ROOT` 防不住容器内的合法 Bind-Mount 与伪文件系统**：
   `RESOLVE_IN_ROOT` 仅把 `/` 和 `..` 锚定在 `root_fd` 内防止符号链接跳到宿主机根文件系统，但如果容器本身挂载了宿主机 `/proc`、`/sys` 或某个宿主机敏感卷（特权/高危容器常见配置），攻击者在容器内放置指向 `/proc/kcore` 或 `/dev/sda` 的文件仍能穿透 `RESOLVE_IN_ROOT`！因此 `openat2` 返回 `fd` 后，**绝不可跳过 [`xdr-safepath`](../../crates/xdr-safepath) 既有的 `fstat()`（强校验 `S_ISREG` 常规文件）与 `fstatfs()`（严禁 `PROC_SUPER_MAGIC`、`SYSFS_MAGIC`、`DEVTMPFS_MAGIC` 等伪文件系统）双重校验**。
3. **`overlayfs` 上下层虚拟 `(dev, ino)` 漂移问题**：
   容器镜像普遍运行在 `overlayfs` 之上。当容器首次写入一个原本位于只读 `lowerdir` 的文件时，`overlayfs` 会触发 **Copy-Up**，将其复制到 `upperdir`——文件所属底层 `(dev, ino)` 在 Copy-Up 前后可能发生变化，且跨同机多容器共享同一只读镜像层时，不同容器的 `overlayfs` 挂载实例有着不同的虚拟 `s_dev`！
   - **架构启示**：针对容器场景的文件阻断与自保护，纯 `(dev, ino)` 适合宿主机固定卷文件，而面向容器内可执行载荷与敏感二进制的跨容器阻断，必须优先依赖 **内容摘要（`bpf_ima_file_hash` SHA-256）** 或基于 `(cgroup_id, normalized_path)` 的声明式规则。

### 1.3 `planes/cloud/` 与节点级主机防护的协同职责

按四层架构边界，`planes/cloud/` 不重复采集主机系统调用，而是承担**集群控制面与工作负载声明的语义翻译器**：
1. **Kubernetes Admission Webhook + Audit Log 感知**：在 Pod 创建与变更时，审计特权逃逸高危配置（`hostPID`、`hostNetwork`、`hostPath: /`、危险能力 `CAP_SYS_ADMIN` / `CAP_BPF` / `CAP_SYS_PTRACE` / `CAP_DAC_READ_SEARCH`），并与 K8s API Server Audit Log 中异常 `kubectl exec`、Secret 批量列举、恶意 ClusterRoleBinding 绑定实时关联。
2. **Pod 声明式安全基线自动投影为节点 `BPF-LSM` Cgroup 策略**：将镜像构建期或 Admission 阶段确认的只读根文件系统、允许执行的二进制集合与外联出口 Service 列表，经 Master 编译下发为绑定该 Pod `cgroup_id` 的轻量 `xdr-lsm-policy`，在内核态直接锁死典型容器逃逸原语（篡改 `cgroup release_agent`、写入 `/proc/sys/kernel/core_pattern`、非法 `nsenter`/`setns` 切出命名空间、滥用 `userfaultfd` / `io_uring` 触发内核提权）。

---

## 2. 跨四防护面（Network <-> App <-> Host <-> Cloud）确定性因果缝合

传统 SIEM 依赖“同 IP + 前后 5 秒时间窗”做弱模糊关联，在容器 NAT、共享出口网关和每秒数千并发请求的微服务节点上会产生大量张冠李戴的假因果边。跨面缝合必须建立**确定性零模糊的物理/协议锚点**：

```mermaid
flowchart LR
    NET["planes/network\ndpi-sensor / xdp-guard\n锚点: (5-Tuple, flow_start_ns, JA4)"]
    WAF["planes/app/wasm-waf\nEnvoy / Istio 网关\n锚点: W3C traceparent / mcp_session_id\n+ 上下游套接字对"]
    RASP["planes/app/rasp-*\nGo / Java / Py / Node\n锚点: traceparent -> 线程/协程上下文\nSink 前写入轻内核/IPC 关联槽"]
    HOST["planes/host\nBPF-LSM + xdr-agent\n锚点: (cgroup_id, tgid, start_boottime,\nsocket_cookie, trace_tag)"]
    CLOUD["planes/cloud\nK8s Admission / Audit\n锚点: (pod_uid, image_digest, sa_token_id)"]

    NET -- "外层 5-Tuple + 时间精度对齐" --> WAF
    WAF -- "HTTP/gRPC Header: traceparent" --> RASP
    RASP -- "轻量内核任务标记 / 本地 IPC" --> HOST
    CLOUD -- "cgroup_id <-> pod_uid 映射" --> HOST
```

**解决两大最难的缝合断点**：
1. **L7 反向代理（Envoy / Nginx）打断四层五元组**：外部攻击者连接网关的 5-Tuple 与网关转发给后端 Pod 的 5-Tuple 完全不同。缝合锚点为 **`W3C traceparent`（128-bit TraceID + 64-bit SpanID）**：`wasm-waf` 若检测到入站请求未携带合法 `traceparent`，即刻生成并注入上游请求头，同时在告警事件中记录 `(client_5tuple, traceparent)`，完成“网络流 <-> 网关流 <-> 后端微服务”的 O(1) 拼接。
2. **高并发单进程内“到底是哪条 HTTP 请求派生了 `/bin/sh`”**：一个 Java Tomcat 或 Python FastAPI 进程同时有 500 个工作线程/协程在运行，当宿主机 `BPF-LSM` 拦截到该进程执行 `/bin/sh` 时，光靠 PID 根本分不清是哪条请求触发了 RCE。
   - **解法（零侵入内核锚点传递）**：当 RASP 钩子拦截到高危 Sink（或 `uprobe` 在该线程解析到请求头）准备放行观测/阻断前，除了经本机 Unix Socket IPC 上报应用告警外，还可在高危临界调用前通过一次极轻量的专用通知原语（或线程级无锁共享内存映射环，映射到本机 `xdr-agent` / BPF `TASK_STORAGE`）把当前线程的 16 字节 `trace_id` 绑定到当前 Linux `tid`（线程 ID）。Linux 内核 `bprm_check_security` 在发起 `execve` 的正是同一个操作系统线程 `current`（`bpf_get_current_pid_tgid()` 低 32 位为 `tid`），因此主机层可以 100% 精准咬合出引发 RCE 的那一条具体 HTTP/MCP 请求！
3. **跨多台主机的横向进程因果缝合**：当攻击从主机 A（含容器 SNAT 出口）经 SSH / SMB / WMI / WinRM / RDP 或服务 RCE 跨越到主机 B 时，如何避开端侧 `ConnSampler` 误压与容器 SNAT 五元组错位、并在 Master 侧抗时钟漂移建立一等 `process:guid_A -> process:guid_B` 跨机硬因果边，详见专篇 [`06-cross-host-causal-chain-and-incident-triage.md`](06-cross-host-causal-chain-and-incident-triage.md)。

---

## 3. 近十年溯源图（Provenance Graph）顶会演进与 XDR 落地决断（2018–2026）

把进程、文件、套接字、管道与应用请求建模为有向无环（或带时间戳的）信息流溯源图，是过去十年系统安全顶会（IEEE S&P、USENIX Security、NDSS、ACM CCS）最活跃的检测方向。但学术论文的评测环境与真实企业生产落差极大，必须看清过去十年从**图约简 -> 战术规则图 -> 全图 GNN -> 拟态对抗攻破**的完整演进弧线。

### 3.1 近十年代表性系统脉络与得失评估

| 演进阶段 | 代表系统（顶会/年份） | 核心技术突破 | 真实生产落地瓶颈与局限 |
| --- | --- | --- | --- |
| **第一代：依赖爆炸治理与图压缩** | **NodeMerge**（Tang et al., **ACM CCS 2018**）、**CPR**（Xu et al., **ACM CCS 2018**）、**SEAL**（Fei et al., **USENIX Security 2021**） | 解决长生命周期进程（`nginx`、`sshd`、`jvm`）产生百万级重复读写边导致的“依赖爆炸（Dependency Explosion）”：提出因果等价边合并（Causality-Preserving Reduction）与只读模板库节点折叠，将存储压缩 10x–20x 且保持前后向溯源可达性等价 | **纯基础设施层必选技术**，不直接产生检测裁决，需要配合上层检测模型 |
| **第二代：战术知识图与频率稀有度降噪** | **HOLMES**（Milajerdi et al., **IEEE S&P 2019**）、**NoDoze**（Hassan et al., **NDSS 2019**）、**RapSheet**（Hassan et al., **IEEE S&P 2020**） | **HOLMES** 将底层系统调用因果流实时映射到 MITRE ATT&CK 高层战术场景图（HSG）；**NoDoze** 利用历史路径出现频率对告警传播打分，自动压制合法高频业务噪声；**RapSheet** 构建精简的**战术溯源图（Tactical Provenance Graph, TPG）**，即使数周前原始底层审计日志已滚动淘汰，仍能保留跨月 APT 阶段间的骨干因果骨架 | 依赖高质量战术原语规则库（IOA）的持续维护；对完全不触发任何单点战术原语的纯 0-day 静默逻辑滥用可能漏报 |
| **第三代：全图无监督/GNN 异常检测** | **UNICORN**（Han et al., **NDSS 2020**）、**KAIROS**（Cheng et al., **IEEE S&P 2024**）、**FLASH**（Rehman et al., **IEEE S&P 2024**） | **UNICORN** 通过 Weisfeiler-Lehman 图草图增量刻画全机行为演化；**KAIROS** 与 **FLASH** 引入时序图神经网络（TGN）与语义编码，实现无需先验攻击签名的端到端整机入侵检测与自动攻防子图重构 | 存在严重的**概念漂移**（业务发版、运维巡检、CI/CD 变更即引发大规模误报）、极高的图内存与推理算力消耗，以及致命的**对抗拟态脆弱性** |
| **第四代：对抗性反思（破除全图 ML 迷信）** | **Goyal et al.**（**NDSS 2023**, *Sometimes, You Aren't What You Do: Mimicry Attacks against PIDS*）、**Mukherjee et al.**（**USENIX Security 2023**, *Evading Provenance-Based ML Detectors*） | 实证攻破了 UNICORN、ShadeWatcher 等多款代表性溯源图 ML 检测器：攻击者只需在恶意进程周围注入少量良性系统调用噪声边（如读取正常系统库、执行常规目录遍历）或把攻击拆入常见服务进程，就能把全图/节点嵌入向量拉回“良性簇”内部，实现高成功率逃逸 | **给 XDR 架构师敲响的警钟**：绝不可把黑盒全图神经网络直接当作自动阻断或核心单一检测防线！ |

### 3.2 本仓 XDR 的清醒架构决断：三阶混合战术溯源体系

综合上述十年学术证据与工业界实战教训，本仓明确拒绝“在端侧跑全图 GNN”或“用无监督图嵌入自动下发封禁”的不成熟路线，确立面向 **Tier 2（端侧） + Tier 3（Master/分析中心）** 的三阶混合溯源架构：

1. **第一阶 —— 端侧零爆炸预处理（`planes/host` & `crates/xdr-spool`）**：
   - 在内核侧通过 `TASK_STORAGE` 有状态污点（`state_set` / `state_req` / `follow_children`）做确定的实时跨系统调用阻断；
   - 在 `xdr-agent` 用户态采集管线落地 **CPR（Causality-Preserving Reduction）风格轻量边折叠**：同一进程在相同时间窗内对同一文件的连续多次只读/写入操作合并为带 `(first_ts, last_ts, count, bytes)` 的聚合边，对静态只读动态库加载集合（NodeMerge）做摘要压缩，将上行遥测带宽与 Master 图写入压力先砍掉 80%–90%。
2. **第二阶 —— Master/流式侧战术溯源图成单（HOLMES + RapSheet + NoDoze 范式）**：
   - 汇聚四面高置信度原始信号（网络异常扫描/JA4/Whisper、应用 RASP/MCP 违例、主机 BPF-LSM 告警、云控 Audit 异常），仅将命中战术原语（IOA）或处于其 2–3 跳直接因果链上的实体组装为**紧凑战术溯源图（TPG）**。
   - **抗拟态攻击天然免疫性**：战术溯源图的核心判定依据是**跨阶段攻击原语之间的确定性因果连通性**（如 *`外部入站请求 -> RASP 异常/Web 进程派生 Shell -> 读取敏感凭据 -> 非常规外联`*），攻击者无论在中间掺杂多少条读取 `/usr/lib` 的良性噪声边，都无法切断已存在的因果可达路径！
   - 叠加 **NoDoze 风格的历史基线稀有度加权**：结合当前宿主机/Pod 过去 14 天的正常父子进程与外联基线，对常见运维/CI 路径自动降权，将真实告警信噪比拉高两个数量级。
3. **第三阶 —— 调查与狩猎侧按需子图回溯（KAIROS 式时间窗重构）**：
   - 当 TPG 产出高危告警事件后，调查平台基于 ClickHouse/Parquet 列式历史库（见 [`05-control-plane-master-crypto-and-pipeline.md`](05-control-plane-master-crypto-and-pipeline.md)），围绕告警锚点 `(host_id, tgid, start_boottime, traceparent)` 执行前后向时间窗全因果子图展开，交由安全分析师或 AI 调查助手研判——把高算力图遍历限定在极低频的告警调查阶段，而不是烧在全网全量正常流量的在线检测热路径上。
