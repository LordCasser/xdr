# Change Proposal: 移植 Cilium Tetragon 核心 BPF-LSM 与声明式策略引擎，终结双 eBPF 主机探针架构

## Why

第一阶段我们将 `skyxdr-agent` 从 `OpenXDR` 剥离并引入了 `tetragon_companion` 伴生模式，假设同机额外部署一套 Cilium Tetragon DaemonSet 承担 Linux 内核同步阻断。但在真实生产主机防御体系（涵盖裸金属、私有云虚拟机与混合容器节点）中，双 eBPF 主机探针存在三大根本性工程缺陷：

1. **双倍内核血缘维护与运维割裂**：Tetragon（Go + C BPF，约 25 万行代码、强绑定 K8s CRD 心智）与 `skyxdr-agent`（单静态 Rust 二进制）各自在内核维护一套 `fork/exec/exit` 进程树 Map，消耗双倍内核钩子槽位（x86_64 单函数 `fentry/lsm` 共享 36 槽位上限）、双套证书与双路事件管道。
2. **Tetragon 价值遵循二八定律**：Tetragon 80% 的代码复杂度消耗在“任意内核函数 `generic_kprobe` / `uprobe` 动态 BTF 反射与尾调用代码生成”上——这部分极易因内核小版本结构体变更失效且在 `syscall_entry` 存在用户态指针 TOCTOU 竞态；而主机 HIPS/EDR 95% 以上的实战同步阻断需求，实质上完全由 **精选固定 BPF-LSM 安全决策挂点 + Map 驱动的内核态声明式 Selector/Action 状态机引擎**（即 Tetragon `lsmhooks` + `Selectors` + v1.8 `Stateful Policies` 的核心范式）承载。
3. **与天网（Skynet）`Fleet` 阻断模型原生对齐的需要**：天网 `Fleet` 控制面已确立 `enforcing` / `compatible` / `observe_only` 三档防护运行模式与 `hardening` 常态收敛原语（进程/路径/外联网段/特权防护）。由 `skyxdr-agent` 直接内聚 BPF-LSM 声明式策略引擎，可凭单一静态二进制同时交付遥测采集、内核毫秒级同步阻断（`-EPERM` / `SIGKILL`）、探针内核级自保护、主机隔离与带外预签名取件。

## What Changes

1. **彻底移除外部 Cilium Tetragon 伴生假设，确立单探针统一内核架构**：
   - 废弃 `tetragon_companion` 伴生定位，将 `skyxdr-agent` 升级为单一主机层 eBPF 遥测 + BPF-LSM 实时策略执行引擎（运行姿态统一为 `unified_lsm` / `standalone` / `modular_custom`）。
2. **构建净室（Clean-Room）统一 CO-RE BPF-LSM 内核引擎（`lsm/skyxdr_lsm.bpf.c`）**：
   - 覆盖 8 类零 TOCTOU 内核 LSM 安全检查点与 IMA 探测点：`bprm_check_security`（进程执行与 IMA 哈希）、`file_open`（敏感文件读/写/追加拦截）、`inode_unlink` 与 `inode_rename`（防勒索删改与持久化篡改）、`socket_connect` 与 `socket_bind`（进程粒度 IPv4/IPv6 CIDR + 端口微隔离）、`ptrace_access_check` 与 `task_kill`（防凭据转储与探针进程自保护）、`kernel_read_file`（非法内核模块 `.ko` 加载拦截）。
   - 实现内核态 **双槽（Bank A / Bank B）零空窗原子策略切换**、基于 `PROC_STATE` LRU Map 的 **`followChildren` 子孙继承与多步状态机（`UpdateState` / `matchState`）**、探针自身进程与状态/证书文件内核级自保护（`PROTECTED_INODES`），以及 `LSM_EVENTS` `RingBuf` 实时阻断/审计事件上送。
3. **实现纯 Rust 声明式策略编译器、确定性用户态评估器与加载器（`src/policy/`）**：
   - 吸收 Tetragon `TracingPolicy` 的 `[Selector1 OR Selector2]`（内部谓词 AND）选择器模型与 v1.8 有状态策略原语，支持 `ObserveOnly`（影子审计仅记 `would_block`）、`Compatible`（同步拒绝 `-EPERM` 但不强杀业务父进程）、`Enforcing`（`Override` + `Sigkill` + 完整内核自保护）三档模式。
   - 内置**防自锁安全编译器**：拒绝无范围修饰的全局致命阻断（如封禁系统 `init`/默认 Shell 或封禁控制面通信端点），自动注入 `skyxdr-agent` 自身豁免，并将规则编译为固定上界、BPF Verifier 友好的按 Hook 分区扁平子句表。
   - 提供与内核 C 逻辑字节级语义一致的纯 Rust `Evaluator`，支撑跨平台（macOS / Linux / Windows）100% 单元测试覆盖与策略预演。
4. **控制面协议演进（`CommandKind::APPLY_POLICY`）**：
   - `proto/agent.proto` 新增 `APPLY_POLICY = 18`（并在 `RegisterResponse`、`Command`、`CommandResult` 与 `Health` 中承载单调 `policy_version` 与 `protection_mode`），支持开机离线优先恢复本地持久化策略（零启动裸奔窗口）与运行期免重连零空窗热更新。

## Capabilities

- **New Capabilities**:
  - `kernel-lsm-policy`: 统一 BPF-LSM 挂点矩阵、声明式 Selector/Action/Stateful 策略编译、双槽零空窗热切换、三档防护模式与探针内核级自保护。
- **Modified Capabilities**:
  - `endpoint-telemetry`: 移除外部 `tetragon_companion` 依赖，整合 BPF-LSM `RingBuf` 实时阻断/影子审计高优遥测。
  - `control-and-delivery`: 新增已签名 `APPLY_POLICY` 指令、单调策略版本防回滚持久化以及 `protectionMode` / `appliedPolicyVersion` 健康态势上报。
  - `response-and-forensics`: 将单一按哈希执行阻断并入统一内核 LSM 防护底座，保持向后兼容。

## Coupled Surfaces Audit

| 耦合面 | 影响评估与一致性处置 |
| --- | --- |
| **线级协议兼容性** | `proto/agent.proto` 仅以新增枚举值（`APPLY_POLICY = 18`）与新增字段编号（`Command` 15-16、`CommandResult` 11-12、`RegisterResponse` 8-9）向后兼容扩展，不改动任何既有字段编号与线级编码。 |
| **密码学签名与权限边界** | `APPLY_POLICY` 完全纳入 `SignedCommand`（`skyxdr-command-v1\0` TOFU Ed25519 公钥验签 + `receipts` 防时钟回拨幂等簿），未签名策略或低版本回滚策略一律原子拒绝。 |
| **许可证合规边界** | 完全采用净室设计（不拷贝任何 Tetragon Go/GPL 源码）：用户态 `src/policy/` 保持 100% `Apache-2.0` 纯 Rust；内核侧 `lsm/skyxdr_lsm.bpf.c` 为无外部依赖的独立 CO-RE C 程序（遵循 Linux BPF 标准许可证声明）。 |
| **BPF Verifier 复杂度与内核兼容** | 摒弃任意 kprobe 动态 BTF 反射；每个 LSM Hook 仅扫描属于自身的 `HookSpan` 有界窗口（单 Hook 硬上限 32 条编译子句，总表双槽各 256 条），单次触发指令数控制在数千条以内，Linux 5.7+ 开启 `CONFIG_BPF_LSM=y` 即可稳定通过校验；未开启 BPF-LSM 的旧内核自动优雅降级为 `observe_only` 并在健康快照如实报告，绝不崩溃或虚报 `enforcing`。 |
| **跨平台（Linux / Windows / macOS）对称性** | `src/policy/` 策略解析、防自锁编译、单调版本持久化与 `Evaluator` 评估引擎全平台通用；内核 BPF-LSM 执行层按 Linux 条件编译挂载，Windows / 非 LSM 节点准确报告当前激活能力边界。 |
