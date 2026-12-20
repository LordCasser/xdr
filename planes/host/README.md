# XDR 主机防护面（`planes/host`）

`planes/host` 是本 XDR Monorepo 的**主机层防护数据面**（支持 Linux / Windows，兼容 macOS 开发与仿真测试），将特权后台守护进程、内核态 BPF 引擎、非特权桌面状态托盘、只读本机 IPC 协议与受控卸载脚本正交拆分为五个清晰模块：

## 模块分工

- [`agent/`](agent)：纯净后台特权守护进程 **`xdr-agent`**（零 GUI / DBus 依赖），复用 `crates/xdr-{proto,spool,safepath,lsm-policy}`，内部按职责与平台分为：
  - `src/runtime/`：守护进程生命周期（`delivery` 批量流式上报与回执补传、`enroll` CSR 准入、`health` 健康态势、`log` 统一日志、`process_identity` 防复用校验、`status` 本机只读状态服务、`stop` 停机审计、`upgrade` 离线双签自升级）。
  - `src/policy/`：内核策略生命周期控制器与 Linux Aya 双槽常驻加载器（含双槽 `LPM_TRIE`/`HASH` 命名集合刷写、自身 BPF Map ID 自保护登记、`process_guid` 审计回填，并预留面向 macOS ESF / Windows Minifilter 的 `KernelBackend` 扩展边界）。
  - `src/collector/`：跨平台遥测采集层，按 `common/`、`linux/`、`windows/` 物理归整：含跨平台进程感知两级 `ConnSampler`（横向控制端口前 8 个 `sport` 保真 + 16,384 槽位 `RecentConnRing`）、Linux `AsyncFd<RingBuf>` + 纯 Rust `NETLINK_NETFILTER` Conntrack SNAT/DNAT 映射（`conntrack.rs`）与 Windows Security `4624 TargetLogonId -> TokenStatistics.AuthenticationId` 会话烙印桥接（`logon_session.rs`）。
  - `src/respond/`：外科手术式应急响应与带外取证层（含 Linux `openat2(RESOLVE_IN_ROOT)` 容器文件系统 `CONTAINER_FILE` 防逃逸取件），按 `common/`、`linux/`、`windows/` 物理归整。
- [`bpf/`](bpf)：主机内核态纯 CO-RE C 程序统一归口（彻底移除 Rust nightly / `bpf-linker` 依赖），正交拆分为三文件：
  - `include/xdr_bpf_common.h`：共享最小 CO-RE BTF 投影头文件（严格对齐内核嵌套结构与双架构 `pt_regs`）；
  - `telemetry/xdr_telemetry.bpf.c`（**H1 遥测组**）：兼容 Linux 4.18/5.4+ BTF 内核（零 `TASK_STORAGE`、零 `BPF-LSM`），2 MiB `TELEMETRY_EVENTS` `RingBuf` + 每任务限流 + `kretprobe/inet_csk_accept` 精确容器工作进程归属与 5 秒 `trigger_peer`；
  - `lsm/xdr_lsm.bpf.c`（**H2 阻断与自保护组**）：面向 Linux 5.17+ `BPF-LSM`，以 `BPF_MAP_TYPE_TASK_STORAGE` + `lsm/task_alloc` 彻底消除抢占串话与 LRU 驱逐，覆盖 11+ 零 TOCTOU 挂点（含 16 层逆向 `d_parent`、双端 `inode_rename` 自保护、双阶 `matchArgs`、`socket_sendmsg` + IPv4-in-IPv6 解包、`file_mprotect`、`task_fix_setuid`、`lsm/bpf`/`lsm/bpf_map`/`lsm/sb_mount` 与双槽 `NET_SETS_A/B` / `PATH_SETS_A/B`）。
- [`status-ipc/`](status-ipc)：极简只读本机状态协议库 **`xdr-host-status-ipc`**（零输入解析、最小状态暴露、未知字段向前兼容）。
- [`tray/`](tray)：独立非特权桌面状态托盘 **`xdr-tray`**，独占 Linux `ksni`/`zbus` 与 Windows GUI 依赖，与根权限守护进程彻底隔离。
- [`deploy/`](deploy)：内置活跃处置保护校验的受控卸载脚本（`uninstall.sh` / `uninstall.ps1`）。

## 构建与测试（在仓库根目录执行）

```bash
# 默认安全构建（纯后台守护进程 + 独立桌面托盘）
cargo build -p xdr-agent -p xdr-tray --release

# 独立校验双组 CO-RE C 内核引擎（x86_64 与 arm64，零警告门禁）
clang -target bpfel -D__TARGET_ARCH_x86 -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/telemetry/xdr_telemetry.bpf.c -o /tmp/xdr_telemetry.bpf.o
clang -target bpfel -D__TARGET_ARCH_x86 -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/lsm/xdr_lsm.bpf.c -o /tmp/xdr_lsm.bpf.o

# 主机面及关联核心库静态检查与单元测试
cargo clippy -p xdr-agent -p xdr-tray -p xdr-host-status-ipc -p xdr-lsm-policy --all-targets -- -D warnings
cargo test -p xdr-agent -p xdr-tray -p xdr-host-status-ipc -p xdr-lsm-policy --all-targets

# Windows MinGW 交叉静态检查
CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc cargo clippy -p xdr-agent --target x86_64-pc-windows-gnu -- -D warnings

# 显式开启 arbitrary-exec 编译特性的构建与门控回归测试
cargo clippy -p xdr-agent --all-targets --features arbitrary-exec -- -D warnings
cargo test -p xdr-agent --all-targets --features arbitrary-exec

# Linux 开启完整内核 eBPF 遥测采集 + 统一 CO-RE BPF-LSM 实时阻断策略引擎构建
cargo build -p xdr-agent --release --features ebpf,lsm,execblock
```

## 声明式有状态内核 LSM 策略示例（`APPLY_POLICY`）

以下策略示例展示单探针两阶段有状态实时阻断：阶段 1 在容器内 Web 服务派生 Shell 时记录审计并向子孙进程树传播染色状态 `state = 1`；阶段 2 对任何携带 `state == 1` 的染色子孙进程外连非私网 C2 地址执行内核同步拒绝并终止进程：

```json
{
  "version": 10,
  "mode": "enforcing",
  "selfDefense": {
    "protectProcess": true,
    "protectFiles": true
  },
  "rules": [
    {
      "id": "taint-container-webshell",
      "ioaId": "IOA-WEB-TAINT-001",
      "hook": "process_exec",
      "selectors": [
        {
          "matchParentBinaries": {
            "operator": "in",
            "values": ["/usr/sbin/nginx", "/usr/bin/java"]
          },
          "matchBinaries": {
            "operator": "in",
            "values": ["/bin/sh", "/bin/bash"],
            "followChildren": true
          },
          "matchProcess": {
            "inContainer": true
          }
        }
      ],
      "action": {
        "kind": "post",
        "updateState": { "op": "set", "value": 1 }
      }
    },
    {
      "id": "block-tainted-egress",
      "ioaId": "IOA-C2-EGRESS-002",
      "hook": "socket_connect",
      "selectors": [
        {
          "matchNetwork": {
            "cidrs": ["10.0.0.0/8"],
            "negateCidrs": true,
            "ports": [{ "min": 1, "max": 65535 }],
            "protocol": "tcp"
          },
          "matchProcess": {
            "matchState": { "operator": "equal", "value": 1 }
          }
        }
      ],
      "action": {
        "kind": "sigkill",
        "errno": -1
      }
    }
  ]
}
```
