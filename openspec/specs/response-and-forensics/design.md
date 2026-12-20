# `response-and-forensics` 架构设计权威文档

> **权威性声明**：本文档是 `response-and-forensics`（防 TOCTOU 安全路径底座、带外预签名流式取件、双重门控命令执行、主机/网络/容器隔离与共享单实例 BPF-LSM 内容执行阻断）能力面的架构与实现设计唯一权威（HOW）。线级协议字段定义以 `proto/xdr/agent/v1/agent.proto` 和 `docs/protocol.md` 为唯一权威。

## 1. 组件边界与模块拓扑

- `crates/xdr-safepath/src/lib.rs`：跨防护面统一防绕过安全文件打开底座，提供严格全路径无符号链接模式（`open_regular_strict`）、父目录真实路径 + 末尾分量无符号链接模式（`open_regular_leaf_nofollow`）以及容器根约束取件（`open_in_container_root`，Linux 5.6+ 经 `pidfd_open` + `mnt_ns` 非宿主机核验 + `/proc/<pid>/root` `O_PATH` + `pidfd_send_signal(0)` + `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS)` + `S_ISREG`/`fstatfs` 校验）；全部入口在打开句柄后统一执行**打开后句柄级身份复核（Post-Open Handle Identity Verification）**——Linux 核验 `/proc/self/fd/<fd>` 宿主挂载命名空间路径、Unix 核验 `(dev, ino)`、Windows 核验 `(dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow)`（`FileIndex`）并对 `protected_dirs`（默认含 `/etc/xdr`、`/var/lib/xdr/agent`、`$XDR_STATE_DIR` 与自身可执行文件）执行有界不跟随符号链接遍历（深度 `<= 4`、最多 `512` 个普通文件），彻底阻断宿主硬链接与容器绑定挂载（如 `-v /:/host:ro`）绕过保护目录窃取 `agent.key` / `trust-state.json` / `lsm-policy.dsse.json`。
- `planes/host/agent/src/runtime/process_identity.rs`：跨平台 `(pid, process_guid, OS 创建时间)` 三元组防复用身份校验器（Linux 结合 `pidfd_open` 防杀错进程，并提供 `open_verified_exe` 在打开前后双次复核进程创建时间以安全提取 `/proc/<pid>/exe` 无文件 `memfd` 或已删除载荷）。
- `planes/host/agent/src/respond/common/artifact.rs`：`CommandKind::FETCH_ARTIFACT` 带外取件引擎，实现 `64 KiB` 恒定内存流式哈希/压缩、`0700`/`0600` RAII 暂存守卫（`StagingGuard`）、`expected_sha256` 去重短路，以及纯 Rust `tokio-rustls` + 定长 `Content-Length` `PUT` 直传；开启 `compress_gzip = true` 时固定附带 `Content-Encoding: gzip` 并始终对**未压缩原文载荷**计算 `ArtifactReceipt.sha256`（与 `xdr-master` `artifact_http.rs` 有界流式解压后校验原文 `SHA-256` 严格对齐）；对应用层专属的 `RUNTIME_CLASS_DUMP` 及网络层 `NETWORK_PCAP` / `NETWORK_EXTRACTED_FILE` 明确返回 `Unsupported`。
- `crates/xdr-appsec-ffi/src/dump_store.rs`：应用层独立 `RUNTIME_CLASS_DUMP` 64 MiB SHA-256 去重 LRU 暂存池（`0700`/`0600` 落盘）与带外定长预签名 `PUT` 直传（零跨面耦合主机守护进程）。
- `planes/host/agent/src/respond/common/exec.rs`：默认关闭的 `arbitrary-exec` 编译期特性 + 运行期 `allowRemoteExec` 双重门控执行器；Unix 走独立进程组 `SIGKILL`，Windows 走匿名 Win32 Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `TerminateJobObject`）整树强杀。
- `planes/host/agent/src/respond/{linux/isolate_linux.rs, windows/isolate_windows.rs, common/netblock.rs, common/quarantine.rs, common/account.rs, common/container.rs}`：防自锁主机网络隔离（强制非空 `allow_endpoints` 放行控制通道）、单地址阻断、文件备份隔离与账号/容器处置。
- `planes/host/agent/src/respond/linux/execblock_linux.rs` & `planes/host/bpf/lsm/xdr_lsm.bpf.c`：Linux `BPF-LSM` + 内核 IMA 内容摘要阻断器，通过 `policy::linux::with_shared_ebpf` 共享唯一常驻 `xdr_lsm.bpf.o` 内核实例中的 `PROBE` / `DENIED` / `ENABLED` Map。
- `planes/host/agent/src/respond/common/uninstall.rs` & `planes/host/deploy/uninstall.{sh,ps1}`：活跃处置保护下的跨平台受控卸载与防绕过自检。

## 2. 核心架构与安全不变量

1. **取证与隔离绝不跟随恶意符号链接、硬链接或挂死于特殊文件**：Linux 5.6+ 强制 `SYS_openat2`（`RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`），回落路径逐段 `openat(O_DIRECTORY | O_NOFOLLOW)`；一律携带 `O_NONBLOCK` 打开后立即校验 `fstat` `S_ISREG`、`fstatfs` 19 类伪文件系统/FUSE 魔数黑名单以及**打开后句柄级身份复核**（Linux `/proc/self/fd/<fd>` 宿主路径 + Unix `(dev, ino)` + Windows `GetFinalPathNameByHandleW` 与 `FileIndex` 比对 `protected_dirs` 与自身二进制），Windows 强制 `FILE_FLAG_OPEN_REPARSE_POINT` 并拒绝重解析点与 UNC/设备命名空间。
2. **文件字节零进入 gRPC 控制流且压缩直传保持原文 `SHA-256` 一致性**：大体积样本传输必须走预签名对象存储带外直传，严禁阻塞或撑爆 `Commands` 双向控制流；上传器强制 HTTPS（除显式本地调试 `XDR_ALLOW_INSECURE_ARTIFACT_HTTP=1`）、单次 DNS 解析防重绑定、严禁跟随 `3xx` 重定向且严禁覆盖 `Host` / `Content-Length` / `Transfer-Encoding` / `Expect` / `Authorization` / `Cookie` 头；开启 `compress_gzip = true` 时固定发送 `Content-Encoding: gzip` 并以未压缩原文字节计算 `ArtifactReceipt.sha256`，接收端按有界流式解压复核原文摘要。
3. **默认零任意远程命令面（Zero Arbitrary RCE Surface by Default）**：标准发行构建不包含 `arbitrary-exec` 代码路径；特殊排障构建亦必须经已签名配置显式开启 `allowRemoteExec: true` 才允许运行。
4. **主机隔离防自锁铁律**：`ISOLATE_HOST` 若未携带有效控制端放行地址（`allow_endpoints`），必须无条件拒绝执行，防止主机失联成“孤岛”。
5. **应急样本哈希封禁与常态 LSM 策略单实例零干扰协同**：`execblock_linux` 不再独立加载第二套 BPF-LSM 程序，而是直接操作统一 `xdr_lsm.bpf.o` 实例中的 `DENIED` 与 `ENABLED` Map；应急规则清空时仅置 `ENABLED[0] = 0`，绝不卸载常驻 LSM 钩子。

## 3. 关键架构决策

- **在 `lsm_bprm_check` 单一内核钩子内融合 IMA 内容哈希短路与声明式 `LsmPolicy` 评估**：应急响应封禁某个恶意样本的所有改名拷贝（`BLOCK_EXECUTION`）与常态有状态父子进程策略（`APPLY_POLICY`）在内核同一个 `bprm_check_security` 挂载点顺序求值（先查 `ENABLED && DENIED` IMA 摘要，再查双槽 `LsmPolicy` 子句），省去一次内核 BPF trampoline 跳转并消除两套 `Ebpf` 生命周期相互干扰。
- **两阶段本地 `0600` 暂存定长 `PUT` 而非 Chunked 流式直传**：主流云对象存储的标准预签名 `PUT` 要求精确 `Content-Length`；先在端侧 `0700` 暂存区按 `64 KiB` 块流式完成 `max_bytes` 门控、原文 `SHA-256` 计算、`expected_sha256` 去重短路及 `gzip` 压缩，既锁死内存占用又保证零兼容问题。

## 4. 被拒方案对比

| 被拒方案 | 拒绝原因 |
| --- | --- |
| 让 `execblock_linux` 与 `policy::linux` 各自独立挂载一套 `bprm_check_security` 程序 | 同一进程双倍挂载同一个 LSM hook 不仅浪费内核 trampoline 槽位，且任一侧卸载都会带来生命周期耦合风险；合并进单一 `xdr_lsm.bpf.o` 最精简可靠。 |
| 通过 gRPC `Server/Client Streaming` 分块回传取件文件 | 会让数百 MB 恶意样本挤占控制网关内存与长连接带宽；带外对象存储预签名 `PUT` 将带宽直接卸载至对象存储集群。 |
| Windows 超时仅调用 `Child::kill()` 终止顶层 `powershell.exe` | 孙进程不会随父进程退出；绑定 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的 Win32 Job Object 由内核保证整树原子回收。 |

## 5. 延期演进表（Deferred Evolution）

| 演进方向 | 当前上限（Ceiling） | 触发条件（Trigger） | 演进路径（Upgrade） |
| --- | --- | --- | --- |
| 超大取证镜像（> 4 GiB 内存转储）分片断点续传 | 单文件硬上限 `4 GiB`，单次预签名 `PUT` 上传 | 引入全量物理内存或大体积容器镜像取证场景 | 在 `ArtifactRequest` 扩展 Multipart Upload 分片预签名列表与分片 `ETag` 回执 |
