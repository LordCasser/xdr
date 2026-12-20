# Design: SkyXDR 独立端点底座与六大架构短板演进设计

> 本文档完整交代 `skyxdr` 独立立项与演进的核心技术决策、模块拆解、安全不变量与被拒方案；归档时同步拆分沉淀至 `openspec/specs/{endpoint-telemetry,control-and-delivery,response-and-forensics}/design.md`。线协议字段细节与环境变量列表以 `proto/agent.proto` 和 `docs/protocol.md` 为唯一权威。

## 1. 总体架构定位：与 Cilium Tetragon 正交互补

```text
+-------------------------------------------------------------------------------+
|                           受管宿主机 (Linux / Windows)                          |
|                                                                               |
|  +-----------------------------------+   +---------------------------------+  |
|  |   Cilium Tetragon (仅 Linux/K8s)   |   |     SkyXDR Agent (全平台必装)     |  |
|  | - BPF-LSM 多钩子同步实时阻断        |   | - 跨平台资产/公钥/软件/登录/持久化 |  |
|  |   (Override -EPERM / Sigkill)     |   |   (Tetragon 同机时关重复进程采集)  |  |
|  | - TracingPolicy 动态行为策略       |   | - TOFU Ed25519 签名指令与幂等回执 |  |
|  | - K8s Pod/Namespace 内核身份感知   |   | - pidfd 杀进程 / nftables & WFP  |  |
|  +-----------------+-----------------+   |   主机与容器隔离 / 原地 LSM 哈希拦 |  |
|                    |                     | - safepath(openat2) + 预签名 PUT  |  |
|                    |                     |   带外对象存储按需取件与无文件提取 |  |
|                    v                     +--------+---------------+--------+  |
+--------------------|------------------------------|---------------|-----------+
                     |                              | mTLS gRPC     | HTTPS PUT
                     v                              v               v
           天网 Fleet (tetragon)          天网 Fleet / LM     对象存储 (S3/MinIO)
```

核心设计取舍：`skyxdr` **不自研**内核态通用多钩子策略解释器，而是把精力集中在企业级端点底座最关键的控制链零信任、跨平台存活/资产基线、分级可靠投递、外科手术式隔离和防绕过带外取证上。

## 2. 六大演进机制详细设计

### 2.1 防绕过安全路径底座（`src/safepath.rs`）

既有 `O_NOFOLLOW` 只阻止路径最后一个分量为符号链接；若本地攻击者在多级目录中并发将中间子目录替换为指向 `/etc/shadow`、`/proc/kcore` 或命名管道（FIFO）的符号链接，`canonicalize(parent) + open(O_NOFOLLOW)` 之间仍存在竞态窗口。`safepath` 统一收口所有敏感文件读取与隔离打开操作：

1. **Linux 内核级无符号链接解析**：
   - 首选直接调用 `SYS_openat2(AT_FDCWD, path, &open_how, sizeof(open_how))`，设置 `flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW`、`resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`（可选允许跨挂载点开关用于根下合法子卷，但默认严禁任何层级的符号链接与 magic-link 穿越）。
   - 当运行在 `< 5.6` 老内核返回 `ENOSYS` 时，自动回落到从根目录 `/` 开始逐段 `openat(dir_fd, seg, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)` 步进打开，最后一段以 `O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW` 打开，全程基于目录 fd 链消除路径级竞态。
2. **文件类型与伪文件系统魔数双重闸门**：
   - 打开后立即对 `fd` 执行 `fstat`：非 `S_ISREG`（如 FIFO 管道、字符/块设备、Unix 套接字、目录）立即关闭拒绝（配合 `O_NONBLOCK` 确保打开 FIFO 时绝不阻塞工作线程）。
   - 对 `fd` 执行 `fstatfs`：显式拦截 `PROC_SUPER_MAGIC`（`0x9fa0`，防御 128 TiB `/proc/kcore` 虚拟文件耗尽）、`SYSFS_MAGIC`（`0x62656572`）、`DEVTMPFS` / `DEVFS`、`DEBUGFS_MAGIC`（`0x64626720`）、`TRACEFS_MAGIC`（`0x74726163`）、`SECURITYFS_MAGIC`（`0x73636673`）与 `BPF_FS_MAGIC`（`0xcafe4a11`）。
3. **存活进程无文件映像专用通道（`open_verified_process_exe`）**：
   - 仅当 `ArtifactSourceKind == PROCESS_EXECUTABLE` 时启用：先调 `process_identity::verified(pid, process_guid)` 锁定 `pidfd` 并核验进程创建时间匹配，再打开 `/proc/<pid>/exe`（此时明确允许该 magic-link 解析到内核持有的匿名 `memfd` / `tmpfs` 或 `i_nlink == 0` 的已删除普通文件 inode），随后再次复核 `process_identity` 未发生中途易主，再校验证据 `fstat` 为 `S_ISREG`。这使得响应剧本可以在下发 `KILL_PROCESS` 之前完整取回内存无文件木马本体。
4. **Windows 重解析点与句柄类型防护**：
   - 使用 `CreateFileW` 携带 `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` 与 `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN` 打开，调用 `GetFileType` 要求必须为 `FILE_TYPE_DISK`（拒绝命名管道与字符设备），并调用 `GetFileInformationByHandle` 拒绝带 `FILE_ATTRIBUTE_REPARSE_POINT` 或 `FILE_ATTRIBUTE_DIRECTORY` 的目标，防御 NTFS 目录联接（Junction）与符号链接重定向。

### 2.2 带外预签名流式取件（`src/respond/artifact.rs`）

1. **为什么必须走临时有界落盘 + 定长 HTTP `PUT` 而非 `Transfer-Encoding: chunked`**：
   AWS S3、MinIO 与主流云对象存储（OBS/OSS）的 SigV4 预签名 `PUT` URL 要求请求头携带精确的 `Content-Length`（普通预签名 URL 不接受未签名的 `Transfer-Encoding: chunked`，会直接返回 `411 Length Required` 或 `501 NotImplemented`）。同时，若将数百兆样本读入内存计算长度与哈希，会直接打爆端点 Agent 内存预算。
2. **两阶段恒定内存（~128 KiB）流式流水线**：
   - **阶段一（有界快照与摘要计算）**：从 `safepath` 返回的已验证 `File` 句柄按 `64 KiB` 分块流式读取，严格计量累计原始字节数不超过 `max_bytes`（默认 `100 MiB`，硬上限 `4 GiB`，超限立即中止清理——防御读取过程中被并发追加撑爆磁盘）；同步更新原始明文 `SHA-256`，并将原始字节（或流式 `GzEncoder` 压缩字节）写入 `state_root()/artifact-staging/`（权限 `0700`，单文件 `0600` + `O_NOFOLLOW`）下的唯一临时文件。
   - **去重短路（Content Dedup）**：阶段一完成后立即得出精确 `raw_sha256`、`raw_bytes` 与待传文件精确字节数 `uploaded_bytes`。若指令指定了 `expected_sha256` 且与 `raw_sha256` 一致（或 `upload_url` 为空仅做端侧取证校验），立即删除临时文件并直接返回 `deduplicated = true`，省去 100% 对象存储上传带宽。
   - **阶段二（纯 Rust HTTP/HTTPS 定长流式上传）**：校验 `upload_url`（仅允许 `https://` 或显式允许的本机/内网测试 `http://`，拒绝含控制字符/换行的 URL 与自定义 Header 防 CRLF 注入，**绝不跟随 3xx 重定向**防预签名凭据泄露或 SSRF）；使用 `tokio::net::TcpStream` + `tokio_rustls`（支持 `SKYXDR_ARTIFACT_CA` / `SKYXDR_CA` 信任根）发送带精确 `Content-Length` 的 `PUT` 请求并按 `64 KiB` 异步流式推送临时文件内容，任何退出路径由 RAII 守卫确保删除 `artifact-staging` 临时文件。

### 2.3 `APPLY_CONFIG` 免重连热配置与 Tetragon 伴生协同

- `Config` 新增 `config_version: u64`、`collect_process: bool`（默认 `true`）、`file_watch_recursive: bool`（默认 `true`）、`file_watch_max_depth: u8`（默认 `4`）与 `allow_remote_exec: bool`（默认 `false`）。
- 当收到经 `SignedCommand` 验签通过的 `APPLY_CONFIG` 指令时：
  1. 校验 `cmd.config_version`：若小于当前已应用的 `applied_config_version`，拒绝回退并返回明确失败说明；
  2. 校验 `cmd.config_json` 必须为合法 JSON（与启动回退不同，显式下发的损坏配置在 `APPLY_CONFIG` 阶段直接报错拒绝切换，保持当前健康运行配置不断流）；
  3. 持久化更新 `Spool` 中的 `session` 快照与 `config_version`，通过内部 `tokio::sync::watch` / 控制通道通知主循环优雅热切换采集代际（`generation + 1`），全程不断开 gRPC `Commands` 与 `ReportEvents` 连接。
- 当 `collect_process == false` 时，`collector::spawn` 不启动进程采集器（Linux eBPF 进程组 / netlink / poll，Windows Kernel-Process ETW），健康快照将 `process` 标为 `disabled` 并输出 `coexistenceMode = "tetragon_companion"`。

### 2.4 三级事件优先级反压与 `Spool` 高危预留区（`src/priority.rs`）

| 优先级 | 枚举值 | 覆盖事件范围 | 内存通道策略 | 磁盘 `Spool` 策略 |
|---|---|---|---|---|
| `Critical` | `3` | 登录/提权/清日志（`3002`）、反弹 Shell `stdio_socket`、内核模块加载（`1005`）、平台指令进程树、进程启动（`1007/Launch`） | 独立 `critical_tx`（容量 `8192`），消费侧 `biased` 优先排空 | 可使用 100% 缓存配额（直到 `limit` 与 `8192` 批硬顶） |
| `Standard` | `2` | 敏感文件与持久化变更（`1001`、`201002`）、非平凡进程退出、资产与软件清单（`5001`、`5020`） | 共用 `normal_tx`（容量 `16384`），可用至 100% 队列深度 | 超过 `85%` 磁盘字节或 `7000` 批高水线后停止落盘，让位给 `Critical` |
| `Low` | `1` | 周期折叠汇总事件（`periodic`）、采样网络连接与 DNS 查询（`4001`、`4003`） | 共用 `normal_tx`，当队列剩余容量 `< 25%` 时提前主动丢弃 | 超过 `85%` 高水线后停止落盘 |

### 2.5 双重门控 `EXEC`、Windows Job Object 与 Linux `BPF-LSM` 原地更新

- **`EXEC` 双重门控**：默认不启用 `arbitrary-exec` Cargo feature 时，`respond/exec.rs` 不编译任意 Shell 执行路径，收到 `CommandKind::Exec` 恒返回 `Status::Unsupported`；即使显式以 `--features arbitrary-exec` 构建，运行期还必须满足 `Config.allow_remote_exec == true`（或环境变量 `SKYXDR_ALLOW_EXEC=true`），否则拒绝执行。
- **Windows Job Object 进程树强杀**：在 Windows 下创建匿名 Job Object，通过 `SetInformationJobObject` 设置 `JobObjectExtendedLimitInformation` 的 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`，将 `powershell.exe` 进程句柄关联至该 Job；超时或句柄析构时调用 `TerminateJobObject` 并关闭句柄，由 Windows 内核确保整棵派生进程树无一漏网。
- **Linux `BPF-LSM` 原地差量热更新**：`execblock_linux.rs` 在首次启用规则时加载一次 `Ebpf` 实例并保持挂载，后续新增或移除拦截路径时直接对已挂载实例的 `DENIED` `HashMap` 执行 `insert` / `remove` 差量同步，先更新内核 Map 与状态文件，全部解除归零时再卸载 `Ebpf` 实例，消除反复挂载 LSM 钩子的抖动与瞬时窗口。

## 3. 被拒绝的方案

| 被拒方案 | 拒绝理由 |
|---|---|
| 通过 gRPC `Commands` 流或 `ReportEvents` 流直接分块回传百兆取证样本 | 严重挤占控制面网关内存与消息总线带宽，且在大规模并发取证时会造成控制流队头阻塞 |
| 在 `skyxdr` 内部重新开发一套类似 Tetragon `TracingPolicy` 的多钩子内核 DSL | 与 CNCF Cilium Tetragon 高度重复造轮子，维护跨内核版本验证器兼容性成本极高，违背正交分工原则 |
| 磁盘缓存满载时按 FIFO 覆盖删除最老未上传批次 | 断网攻击场景下最早落盘的往往是入侵初始入口与提权第一现场证据，覆盖最老批次会帮攻击者抹除初始痕迹；采用“保留旧证据 + 85% 水线提前丢弃低优噪声保留 15% 高危余量”更安全 |
| 保留默认开启的无限制 `sh -c` / `PowerShell` 远程命令执行 | 一旦服务端在线指令签名密钥泄露，默认开启的任意命令通道即沦为全网自动化供应链投毒武器 |

## 4. 延期项（ceiling / trigger / upgrade）

| 延期项 | ceiling | trigger | upgrade |
|---|---|---|---|
| Windows NTFS 独占锁文件（如运行中 `NTUSER.DAT` / `SAM`）通过 VSS 卷影副本取件 | 当前以 `FILE_SHARE_READ\|WRITE\|DELETE` 共享读打开绝大多数运行中可执行文件与日志，被内核独占锁死的文件返回明确锁定错误 | 实战应急需要远程直接拉取 SYSTEM 独占锁定的注册表 Hive 原件 | 在 `respond/artifact.rs` Windows 分支按需调用 COM VSS 快照读取只读卷影设备路径 |
| Linux `< 5.8` 与 `>= 5.8` 双模 `BPF RingBuf` 自动切换 | 当前 eBPF 采集维持跨 `4.19+`～`7.0` 实机验证稳定的 `PerfEventArray` + 每 CPU 32 页缓冲，同机高频场景由 Tetragon 接管 | 单跑 `skyxdr` 的高密度容器节点在无 Tetragon 时出现 `PerfEventArray` 唤醒 CPU > 1.5% | 在 `ebpf/` 增加 `RingBuf` 变体并在 `linux.rs` 按内核 BTF `BPF_MAP_TYPE_RINGBUF` 探测自动择优加载 |
| macOS Endpoint Security (`ESF`) 采集与响应实现 | 当前 macOS 支持完整构建控制面、缓存、签名、取件核心逻辑并通过单测，进程采集走轮询兜底、网络隔离返回 `Unsupported` | 团队获得 Apple Endpoint Security Entitlement 签名证书并明确办公 Mac 纳管需求 | 新增 `collector/macos_esf.rs` 与 `respond/isolate_macos.rs`（`pfctl`） |
