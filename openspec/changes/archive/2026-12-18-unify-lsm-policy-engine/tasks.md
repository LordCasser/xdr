## 1. OpenSpec 立项规范与四域治理升级

- [x] 1.1 更新 `openspec/config.yaml` 并创建 `openspec/changes/unify-lsm-policy-engine/` 全套提案、架构设计与四域增量规格（`kernel-lsm-policy`、`endpoint-telemetry`、`control-and-delivery`、`response-and-forensics`）。

## 2. 统一 CO-RE BPF-LSM 内核引擎实现与 LLVM BPF 编译校验

- [x] 2.1 编写独立无外部头文件依赖的 CO-RE C 内核引擎 `lsm/skyxdr_lsm.bpf.c`：实现 8 大 LSM 安全钩子 + `file_ioctl` IMA 探测、双槽（Bank A / Bank B）零空窗规则匹配、进程状态染色与 `followChildren` 继承、探针进程与受保护 Inode 自保护，以及 `LSM_EVENTS` `RingBuf` 实时事件输出。
- [x] 2.2 更新 `Cargo.toml`（新增 `lsm` 特性并兼容 `execblock`）与 `build.rs`（编译 `skyxdr_lsm.bpf.c`），并使用 LLVM `clang -target bpfel -O2 -g -Wall -Wextra -Werror` 实测零警告通过及增加自动化 BPF 编译回归单测。

## 3. 纯 Rust 声明式策略编译器、共享 ABI、仿真评估器与 Linux 加载器

- [x] 3.1 实现 `src/policy/abi.rs` 与 `src/policy/model.rs`：定义 C/Rust 字节级对齐 ABI 结构体（附编译期 `size_of` / `align_of` 静态断言）以及支持 `ObserveOnly` / `Compatible` / `Enforcing` 三档模式和 Tetragon 式 Selectors + Stateful 状态机的 `LsmPolicy` 模型。
- [x] 3.2 实现 `src/policy/compiler.rs` 与 `src/policy/evaluator.rs`：完成防自锁静态门禁、路径前缀/后缀与 IPv4/IPv6 CIDR 掩码编译、Hook 分区索引生成，以及与内核语义 1:1 一致的纯 Rust 有状态策略评估器（覆盖多步攻击链染色阻断、子进程继承与三档模式门控单测）。
- [x] 3.3 实现 `src/policy/linux.rs` 与 `src/policy/mod.rs`：Linux 下通过 Aya 常驻加载 `skyxdr_lsm.bpf.o`、原子翻转双槽策略 Map、登记受保护 Inode 并消费 `RingBuf` 事件推入 `Critical` 优先级通道；跨平台实现 `0600` 持久化、开机零窗口自恢复与非 LSM 环境优雅降级。

## 4. 控制协议、主循环与单探针健康态势整合

- [x] 4.1 演进 `proto/agent.proto`：新增 `CommandKind::APPLY_POLICY = 18` 及 `RegisterResponse` / `Command` / `CommandResult` 的策略 JSON、单调 `policy_version` 与 `protection_mode` 字段。
- [x] 4.2 改造 `src/collector/config.rs`、`src/health.rs`、`src/respond/mod.rs` 与 `src/main.rs`：移除 `tetragon_companion` 外部依赖表述，接入开机策略恢复、在线签名 `APPLY_POLICY` 单调防回滚热更新及健康快照 `protectionMode` / `appliedPolicyVersion` / `activeLsmRules` 指标上报。

## 5. 全量验证、文档同步与 OpenSpec 归档

- [x] 5.1 通过 `clang -target bpfel -Werror`、`cargo fmt --all -- --check`、`cargo clippy --all-targets -- -D warnings`（默认与 `arbitrary-exec`）及全量单元测试，更新 `docs/protocol.md` 与 `README.md`，将规范合入 `openspec/specs/` 并归档变更。
