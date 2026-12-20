//! Linux CO-RE C eBPF 遥测采集（H1 Group T，`$OUT_DIR/xdr_telemetry.bpf.o`）：
//! 统一 2 MiB `BPF_MAP_TYPE_RINGBUF`（`TELEMETRY_EVENTS`）承载进程执行/退出、标准输入输出 `dup`、
//! TCP 状态机连接、`kretprobe/inet_csk_accept` 精确服务端工作进程归因与 `trigger_peer`、
//! 以及 CO-RE `udp_sendmsg`/`udpv6_sendmsg` 出站事件，配合纯 Rust Netlink Conntrack 还原容器 SNAT。
//!
//! 失败按 netlink proc connector → 轮询逐级回落，不跳档；网络、Conntrack 与退出码各自独立降级。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aya::maps::{MapData, PerCpuArray, RingBuf};
use tokio::io::unix::AsyncFd;

use super::conntrack::{self, NatTable};
use super::dnswatch::{self, Origin};
use super::inventory::{Owner, Proto};
use super::inventory_linux::Scanner;
use super::netwatch::{self, ConnInfo, ConnSampler, ProcessActor};
use super::{
    ACTIVITY_LAUNCH, ACTIVITY_TERMINATE, EventSink, LoginProbe, ProcessInfo, ProcessRegistry,
    container, emit_process, hash, netlink, poll, resolve_launch_exe, seeded_registry, sshsession,
    stdio_socket_event, stdiosock,
};
use crate::pb::AgentEvent;

/// 与 `planes/host/bpf/telemetry/xdr_telemetry.bpf.c` 的 `TELEM_ARGV_BUF` 一致
const ARGV_BUF: usize = 2048;

const TELEM_KIND_EXEC: u32 = 1;
const TELEM_KIND_EXIT: u32 = 2;
const TELEM_KIND_DUP: u32 = 3;
const TELEM_KIND_CONN: u32 = 4;

const AF_INET: u16 = 2;
const CONN_TCP_OUT: u16 = 0;
const CONN_TCP_IN: u16 = 1;
const CONN_UDP_OUT: u16 = 2;
const CONN_TCP_ACCEPT: u16 = 3;
const DNS_PORT: u16 = 53;

#[repr(C)]
#[derive(Clone, Copy)]
struct TelemHeader {
    kind: u32,
    _pad: u32,
}

// 与 planes/host/bpf/telemetry/xdr_telemetry.bpf.c 的 struct telem_exec_event 逐字节对齐（2400 字节）
#[repr(C)]
#[derive(Clone, Copy)]
struct ExecEvent {
    kind: u32,
    _pad0: u32,
    cgroup_id: u64,
    pid: u32,
    /// fork 时记下的父进程，0 表示没记到
    ppid: u32,
    uid: u32,
    /// argv 用掉的字节（参数以 0 分隔），0 表示内核没抓到命令行
    argv_len: u32,
    argv_truncated: u32,
    /// 5 秒窗口内是否带有 accept 对端烙印
    has_trigger_peer: u16,
    peer_family: u16,
    peer_sport: u16,
    peer_dport: u16,
    _pad1: u32,
    peer_saddr: [u8; 16],
    peer_daddr: [u8; 16],
    comm: [u8; 16],
    filename: [u8; 256],
    argv: [u8; ARGV_BUF],
}

impl ExecEvent {
    /// 内核抓到的命令行，参数之间用空格连起来（与读 /proc/<pid>/cmdline 同一写法，空参数略去）；
    /// 截断的末尾标「…」。没抓到返回 None
    fn cmd_line(&self) -> Option<String> {
        let used = &self.argv[..(self.argv_len as usize).min(ARGV_BUF)];
        let line = used
            .split(|b| *b == 0)
            .filter(|a| !a.is_empty())
            .map(String::from_utf8_lossy)
            .collect::<Vec<_>>()
            .join(" ");
        if line.is_empty() {
            return None;
        }
        Some(if self.argv_truncated != 0 {
            line + " …"
        } else {
            line
        })
    }

    /// 5 秒窗口内最近一次 accept 的远端对端端点（免登录 Web/服务 RCE 溯源）。
    fn trigger_peer(&self) -> Option<serde_json::Value> {
        if self.has_trigger_peer == 0 {
            return None;
        }
        let src = ip_of(self.peer_family, &self.peer_saddr);
        if src.is_unspecified() {
            return None;
        }
        let dst = ip_of(self.peer_family, &self.peer_daddr);
        let mut v = serde_json::json!({
            "protocol": "tcp",
            "src_ip": src.to_string(),
            "src_port": self.peer_sport,
            "dst_port": self.peer_dport,
        });
        if !dst.is_unspecified() {
            v["dst_ip"] = dst.to_string().into();
        }
        Some(v)
    }
}

// 与 struct telem_exit_event 逐字节对齐（24 字节）
#[repr(C)]
#[derive(Clone, Copy)]
struct ExitEvent {
    kind: u32,
    _pad0: u32,
    pid: u32,
    code: i32,
    has_code: u32,
    _pad1: u32,
}

// 与 struct telem_dup_event 逐字节对齐（16 字节）
#[repr(C)]
#[derive(Clone, Copy)]
struct DupEvent {
    kind: u32,
    _pad0: u32,
    pid: u32,
    fd: u32,
}

// 与 struct telem_conn_event 逐字节对齐（64 字节）
#[repr(C)]
#[derive(Clone, Copy)]
struct ConnEvent {
    kind: u32,
    _pad0: u32,
    cgroup_id: u64,
    pid: u32,
    family: u16,
    sport: u16,
    dport: u16,
    conn_kind: u16,
    _pad1: u32,
    saddr: [u8; 16],
    daddr: [u8; 16],
}

const _: () = {
    assert!(size_of::<TelemHeader>() == 8);
    assert!(size_of::<ExecEvent>() == 2400);
    assert!(size_of::<ExitEvent>() == 24);
    assert!(size_of::<DupEvent>() == 16);
    assert!(size_of::<ConnEvent>() == 64);
};

/// 内核侧按 `#[repr(C)]` 原样写进 RingBuf 的事件结构。
///
/// # Safety
/// 实现者必须是 `#[repr(C)]`、只由整数与整数数组组成的类型：任意字节序列都是它的合法值。
unsafe trait Pod: Copy {}

// SAFETY: 全部线协议结构均为 #[repr(C)] 纯标量/字节数组，无指针或非法位模式
unsafe impl Pod for TelemHeader {}
unsafe impl Pod for ExecEvent {}
unsafe impl Pod for ExitEvent {}
unsafe impl Pod for DupEvent {}
unsafe impl Pod for ConnEvent {}

/// 从 RingBuf 记录里取出定长事件。不足一个结构体长的残包返回 None。
fn decode<T: Pod>(b: &[u8]) -> Option<T> {
    if b.len() < size_of::<T>() {
        return None;
    }
    // SAFETY: 已校验 b 至少包含 size_of::<T>() 个已初始化字节；read_unaligned 兼容任意对齐；T: Pod 保证合法值。
    Some(unsafe { std::ptr::read_unaligned(b.as_ptr().cast::<T>()) })
}

type Shared<T> = Arc<Mutex<T>>;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub async fn run(agent_id: String, tx: EventSink, collect_network: bool) {
    // 跨重建保留的状态：进程注册表、连接采样表、监听表、DNS 源端口归属与 Conntrack NAT 表
    let registry: Shared<ProcessRegistry> = Arc::new(Mutex::new(seeded_registry()));
    let owners: Shared<HashMap<u16, (u32, Instant)>> = Default::default();
    let nat_table: Shared<NatTable> = Default::default();
    let conn_state = collect_network.then(|| {
        Arc::new(ConnState {
            registry: registry.clone(),
            tcp_out: Default::default(),
            tcp_in: Default::default(),
            udp_out: Default::default(),
            listeners: Default::default(),
            dns_owners: owners.clone(),
            nat_table: nat_table.clone(),
            accept_attached: std::sync::atomic::AtomicBool::new(false),
        })
    });

    let rt = tokio::runtime::Handle::current();
    let start_fn = {
        let (agent_id, tx, registry, conn_state, rt) = (
            agent_id.clone(),
            tx.clone(),
            registry.clone(),
            conn_state.clone(),
            rt.clone(),
        );
        move || start_telemetry(&agent_id, &tx, &registry, conn_state.as_ref(), &rt)
    };

    let pipeline = match start_fn() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("CO-RE eBPF 遥测不可用（{e}），尝试 netlink proc connector");
            if collect_network {
                tx.capability("network", "ebpf", "unavailable");
                dnswatch::spawn(agent_id.clone(), tx.clone(), None);
            }
            match netlink::spawn(agent_id.clone(), tx.clone()) {
                Ok(()) => eprintln!("采集方式: netlink proc connector（用户态，捕获全部 exec）"),
                Err(e) => {
                    eprintln!("netlink 采集不可用（{e}），回落到轮询采集（会漏短命进程）");
                    super::registry::clear_for(tx.generation);
                    poll::run(agent_id, tx).await;
                }
            }
            return;
        }
    };

    super::registry::publish_for(tx.generation, &registry);

    if collect_network {
        if pipeline.network_active {
            conntrack::spawn(nat_table.clone());
            let mut parts = Vec::new();
            if pipeline.accept_attached {
                parts.push("inet_csk_accept 精确入站");
            }
            if pipeline.udp_attached {
                parts.push("UDP 出站");
            }
            let extra = if parts.is_empty() {
                String::new()
            } else {
                format!("、{}", parts.join("、"))
            };
            eprintln!("网络采集: CO-RE eBPF RingBuf（TCP 出站与入站{extra}，进程感知采样）");
            dnswatch::spawn(
                agent_id.clone(),
                tx.clone(),
                Some(dns_resolver(registry.clone(), owners, tx.clone())),
            );
        } else {
            tx.capability("network", "ebpf", "unavailable");
            eprintln!("网络采集不可用（inet_sock_set_state 挂载失败，进程采集照常运行）");
            dnswatch::spawn(agent_id.clone(), tx.clone(), None);
        }
    }

    let probe = registry.clone();
    super::liveness::spawn(
        tx.clone(),
        &super::liveness::PROCESS,
        move || super::liveness::probe_process(&probe),
        pipeline,
        move || start_fn().map_err(|e| e.to_string()),
    );
}

/// 统一 CO-RE H1 遥测对象实例及其异步 RingBuf 消费任务。
/// drop 时按声明顺序先中止消费任务，再随 `Ebpf` 卸载探针。
struct Pipeline {
    _readers: tokio::task::JoinSet<()>,
    _bpf: aya::Ebpf,
    network_active: bool,
    accept_attached: bool,
    udp_attached: bool,
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Linux 5.11 之前的内核把 eBPF map 计入 RLIMIT_MEMLOCK（默认 64 KiB 不足）。
fn ensure_memlock_rlimit() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        const TARGET: libc::rlim_t = 128 * 1024 * 1024;
        let mut current = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: current 是栈上有效的 rlimit 结构体
        if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut current) } == 0
            && current.rlim_cur >= TARGET
        {
            return;
        }
        let raised = libc::rlimit {
            rlim_cur: TARGET,
            rlim_max: current.rlim_max.max(TARGET),
        };
        // SAFETY: raised 是栈上有效的 rlimit 结构体
        if unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &raised) } != 0 {
            let err = std::io::Error::last_os_error();
            eprintln!("提升 RLIMIT_MEMLOCK 到 128 MiB 失败（{err}），旧内核 eBPF 可能受限");
        }
    });
}

fn load() -> Result<aya::Ebpf, BoxError> {
    ensure_memlock_rlimit();
    Ok(aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/xdr_telemetry.bpf.o"
    )))?)
}

/// 加载统一 H1 CO-RE 遥测对象、挂载进程与可选网络探针，并启动单一 `AsyncFd<RingBuf>` 消费循环。
fn start_telemetry(
    agent_id: &str,
    tx: &EventSink,
    registry: &Shared<ProcessRegistry>,
    conn_state: Option<&Arc<ConnState>>,
    rt: &tokio::runtime::Handle,
) -> Result<Pipeline, BoxError> {
    let _rt = rt.enter();
    let mut readers = tokio::task::JoinSet::new();
    let mut bpf = load()?;

    // 1. 必选进程主干 tracepoint
    attach_tracepoint(&mut bpf, "sched_process_exec", "sched")?;
    attach_tracepoint(&mut bpf, "sched_process_exit", "sched")?;
    attach_exec_context(&mut bpf);

    // 退出码与 stdio dup 各自独立降级
    if let Err(e) = attach_tracepoint(&mut bpf, "sys_enter_exit_group", "syscalls") {
        eprintln!("退出码采集不可用（{e}）");
    }
    let dup_attached = ["sys_exit_dup", "sys_exit_dup2", "sys_exit_dup3"]
        .into_iter()
        .filter(|name| match attach_tracepoint(&mut bpf, name, "syscalls") {
            Ok(()) => true,
            Err(e) => {
                eprintln!("{name} 不可用（{e}）");
                false
            }
        })
        .count();
    if dup_attached == 0 {
        eprintln!("标准输入输出重定向检测不可用");
    }

    // 2. 可选网络探针（与进程共享同一 Ebpf 实例内的 LAST_PEER / TELEMETRY_EVENTS）
    let mut network_active = false;
    let mut accept_attached = false;
    let mut udp_attached = false;
    if let Some(state) = conn_state {
        match attach_tracepoint(&mut bpf, "inet_sock_set_state", "sock") {
            Ok(()) => {
                network_active = true;
                match attach_kprobe(&mut bpf, "krp_inet_csk_accept", "inet_csk_accept") {
                    Ok(()) => accept_attached = true,
                    Err(e) => eprintln!("inet_csk_accept 探针不可用，入站回退监听表归因（{e}）"),
                }
                match attach_kprobe(&mut bpf, "kp_udp_sendmsg", "udp_sendmsg")
                    .and_then(|()| attach_kprobe(&mut bpf, "kp_udpv6_sendmsg", "udpv6_sendmsg"))
                {
                    Ok(()) => {
                        udp_attached = true;
                        match attach_kprobe(&mut bpf, "krp_udp_sendmsg", "udp_sendmsg").and_then(
                            |()| attach_kprobe(&mut bpf, "krp_udpv6_sendmsg", "udpv6_sendmsg"),
                        ) {
                            Ok(()) => {
                                if let Some(raw_map) = bpf.map_mut("UDP_RET_ACTIVE")
                                    && let Ok(mut active) =
                                        aya::maps::Array::<_, u32>::try_from(raw_map)
                                {
                                    let _ = active.set(0, 1u32, 0);
                                }
                            }
                            Err(e) => {
                                unload_kprobe(&mut bpf, "krp_udp_sendmsg");
                                unload_kprobe(&mut bpf, "krp_udpv6_sendmsg");
                                eprintln!("UDP kretprobe 源端口回填不可用，回退入口探针（{e}）");
                            }
                        }
                    }
                    Err(e) => eprintln!("UDP 出站采集不可用（{e}）"),
                }
                state
                    .accept_attached
                    .store(accept_attached, std::sync::atomic::Ordering::Relaxed);
                tx.capability(
                    "network",
                    "ebpf",
                    if udp_attached { "active" } else { "degraded" },
                );
            }
            Err(e) => {
                state
                    .accept_attached
                    .store(false, std::sync::atomic::Ordering::Relaxed);
                eprintln!("TCP 连接 tracepoint 挂载失败（{e}）");
            }
        }
    }

    // 3. 接管统一 2 MiB RingBuf 与 Per-CPU 丢弃计数 Map
    let ring: RingBuf<MapData> = bpf
        .take_map("TELEMETRY_EVENTS")
        .ok_or("TELEMETRY_EVENTS RingBuf map 缺失")?
        .try_into()?;
    let drops: Option<PerCpuArray<MapData, u64>> = bpf
        .take_map("TELEMETRY_DROPS")
        .and_then(|m| PerCpuArray::try_from(m).ok());

    let async_ring = AsyncFd::new(ring)?;
    let graves: Shared<Graves> = Default::default();
    let seen_dup: Shared<stdiosock::Seen> = Default::default();

    let tx_loop = tx.clone();
    let agent_id_loop = agent_id.to_string();
    let registry_loop = registry.clone();
    let conn_state_loop = conn_state.cloned();

    readers.spawn(async move {
        pump_telemetry_ringbuf(
            async_ring,
            drops,
            agent_id_loop,
            tx_loop,
            registry_loop,
            graves,
            seen_dup,
            conn_state_loop,
        )
        .await;
    });

    tx.capability("process", "ebpf", "active");
    Ok(Pipeline {
        _readers: readers,
        _bpf: bpf,
        network_active,
        accept_attached,
        udp_attached,
    })
}

#[allow(clippy::too_many_arguments)]
async fn pump_telemetry_ringbuf(
    mut async_fd: AsyncFd<RingBuf<MapData>>,
    drops: Option<PerCpuArray<MapData, u64>>,
    agent_id: String,
    tx: EventSink,
    registry: Shared<ProcessRegistry>,
    graves: Shared<Graves>,
    seen_dup: Shared<stdiosock::Seen>,
    conn_state: Option<Arc<ConnState>>,
) {
    let mut enrich = tokio::task::JoinSet::new();
    let mut last_drops = 0u64;

    loop {
        if tx.is_closed() {
            return;
        }
        let Ok(mut guard) = async_fd.readable_mut().await else {
            return;
        };

        // 在异步释放 guard 前收集需要异步执行的事件，避免跨越 .await 持有 RingBuf 锁
        let mut pending_execs: Vec<PendingExec> = Vec::new();
        let mut pending_exits: Vec<ExitEvent> = Vec::new();
        let mut ready_events: Vec<AgentEvent> = Vec::new();

        {
            let rb = guard.get_inner_mut();
            while let Some(item) = rb.next() {
                let Some(hdr) = decode::<TelemHeader>(&item) else {
                    continue;
                };
                match hdr.kind {
                    TELEM_KIND_EXEC => {
                        if let Some(ev) = decode::<ExecEvent>(&item) {
                            pending_execs.push(register_exec(&registry, &graves, &ev));
                        }
                    }
                    TELEM_KIND_EXIT => {
                        if let Some(ev) = decode::<ExitEvent>(&item) {
                            pending_exits.push(ev);
                        }
                    }
                    TELEM_KIND_DUP => {
                        if let Some(ev) = decode::<DupEvent>(&item)
                            && let Some(sock) = stdiosock::connected_tcp(ev.pid, ev.fd)
                            && lock(&seen_dup).first(ev.pid, sock.inode)
                            && !stdiosock::inherited_from_sshd(ev.pid, sock.inode)
                        {
                            ready_events.extend(stdio_socket_event(
                                &agent_id,
                                &mut lock(&registry),
                                ev.pid,
                                ev.fd,
                                &sock,
                            ));
                        }
                    }
                    TELEM_KIND_CONN => {
                        if let Some(state) = &conn_state
                            && let Some(ev) = decode::<ConnEvent>(&item)
                            && let Some(event) = to_conn_event(&agent_id, state, &ev)
                        {
                            ready_events.extend(lock(&state.registry).take_outbox());
                            ready_events.push(event);
                        }
                    }
                    _ => {}
                }
            }
            guard.clear_ready();
        }

        drain_drops(&drops, &mut last_drops, &tx);

        for ev in ready_events {
            if !tx.send(ev) {
                return;
            }
        }

        for pending in pending_execs {
            while enrich.try_join_next().is_some() {}
            if enrich.len() >= MAX_ENRICH {
                enrich.join_next().await;
            }
            let (agent_id, registry, tx) = (agent_id.clone(), registry.clone(), tx.clone());
            enrich.spawn(async move {
                for event in finish_exec(&agent_id, &registry, pending).await {
                    if !tx.send(event) {
                        return;
                    }
                }
            });
        }

        for exit_ev in pending_exits {
            for event in to_exit_event_async(&agent_id, &registry, &graves, &exit_ev).await {
                if !tx.send(event) {
                    return;
                }
            }
        }
    }
}

fn drain_drops(drops: &Option<PerCpuArray<MapData, u64>>, last_total: &mut u64, tx: &EventSink) {
    let Some(map) = drops else {
        return;
    };
    let Ok(vals) = map.get(&0, 0) else {
        return;
    };
    let total: u64 = vals.iter().copied().fold(0u64, u64::wrapping_add);
    let delta = total.wrapping_sub(*last_total);
    if delta > 0 {
        *last_total = total;
        tx.lost();
        if delta > 1 {
            tx.dropped
                .fetch_add(delta - 1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// exec 时就在内核里抓命令行与父进程；各自独立降级，挂不上只是回到读 /proc
fn attach_exec_context(bpf: &mut aya::Ebpf) {
    for name in ["sys_enter_execve", "sys_enter_execveat"] {
        if let Err(e) = attach_tracepoint(bpf, name, "syscalls") {
            eprintln!("{name} 不可用，命令行退回读 /proc（{e}）");
        }
    }
    let Some(offset) = tracepoint_field_offset("sched", "sched_process_fork", "child_pid") else {
        eprintln!("读不到 sched_process_fork 的布局，父进程退回读 /proc");
        return;
    };
    let set = (|| -> Result<(), BoxError> {
        let mut layout: aya::maps::Array<_, u32> = bpf
            .map_mut("FORK_LAYOUT")
            .ok_or("FORK_LAYOUT map 缺失")?
            .try_into()?;
        layout.set(0, offset, 0)?;
        attach_tracepoint(bpf, "sched_process_fork", "sched")
    })();
    if let Err(e) = set {
        eprintln!("sched_process_fork 不可用，父进程退回读 /proc（{e}）");
    }
}

/// tracepoint format 里某个字段的偏移（tracefs 新旧两个挂载点都试）
fn tracepoint_field_offset(category: &str, name: &str, field: &str) -> Option<u32> {
    ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"]
        .iter()
        .find_map(|root| {
            std::fs::read_to_string(format!("{root}/events/{category}/{name}/format")).ok()
        })
        .and_then(|format| field_offset(&format, field))
}

/// format 每行形如 `field:pid_t child_pid;\toffset:44;\tsize:4;\tsigned:1;`
fn field_offset(format: &str, field: &str) -> Option<u32> {
    format.lines().find_map(|line| {
        let decl = line.trim().strip_prefix("field:")?.split(';').next()?;
        let name = decl.rsplit([' ', '*']).next()?.split('[').next()?;
        if name != field {
            return None;
        }
        line.split(';')
            .find_map(|part| part.trim().strip_prefix("offset:"))?
            .parse()
            .ok()
    })
}

fn attach_tracepoint(bpf: &mut aya::Ebpf, name: &str, category: &str) -> Result<(), BoxError> {
    let program: &mut aya::programs::TracePoint =
        bpf.program_mut(name).ok_or("eBPF 程序缺失")?.try_into()?;
    program.load()?;
    program.attach(category, name)?;
    Ok(())
}

fn attach_kprobe(bpf: &mut aya::Ebpf, name: &str, function: &str) -> Result<(), BoxError> {
    let program: &mut aya::programs::KProbe =
        bpf.program_mut(name).ok_or("eBPF 程序缺失")?.try_into()?;
    program.load()?;
    program.attach(function, 0)?;
    Ok(())
}

fn unload_kprobe(bpf: &mut aya::Ebpf, name: &str) {
    if let Some(raw) = bpf.program_mut(name)
        && let Ok(prog) = <&mut aya::programs::KProbe>::try_from(raw)
    {
        let _ = prog.unload();
    }
}

/// 连接事件的用户态共享状态：跨重建保留，重建后不在采样窗口内重报
struct ConnState {
    registry: Shared<ProcessRegistry>,
    tcp_out: Mutex<ConnSampler>,
    tcp_in: Mutex<ConnSampler>,
    udp_out: Mutex<ConnSampler>,
    listeners: Mutex<Listeners>,
    /// DNS 查询的源端口 → 发起进程，dnswatch 归属进程用
    dns_owners: Shared<HashMap<u16, (u32, Instant)>>,
    /// Netlink Conntrack 容器 SNAT 映射表
    nat_table: Shared<NatTable>,
    /// `kretprobe/inet_csk_accept` 是否已挂载成功
    accept_attached: std::sync::atomic::AtomicBool,
}

fn to_conn_event(agent_id: &str, state: &ConnState, ev: &ConnEvent) -> Option<AgentEvent> {
    // 活性按原始事件记：回环自检连接与被采样、过滤掉的连接都算
    super::liveness::pulse(super::liveness::Channel::Network);
    let local = ip_of(ev.family, &ev.saddr);
    let remote = ip_of(ev.family, &ev.daddr);
    // DNS 查询不单独成网络事件（dnswatch 会报完整的问答），只记下源端口归哪个进程；
    // 解析器常在本机回环上（systemd-resolved、docker 内置 DNS），所以放在回环过滤之前
    if ev.conn_kind == CONN_UDP_OUT && ev.dport == DNS_PORT {
        let mut owners = lock(&state.dns_owners);
        if owners.len() >= 4096 {
            owners.retain(|_, (_, t)| t.elapsed() < OWNER_TTL);
            if owners.len() >= 4096 {
                owners.clear();
            }
        }
        owners.insert(ev.sport, (ev.pid, Instant::now()));
        return None;
    }
    // 本机自娱自乐的连接没有检测价值；UDP 的组播、广播（mDNS、SSDP 之类）也只是噪声
    if remote.is_loopback() || remote.is_multicast() || remote == IpAddr::from([255, 255, 255, 255])
    {
        return None;
    }
    match ev.conn_kind {
        CONN_TCP_ACCEPT => {
            // kretprobe/inet_csk_accept 已给出精确工作进程 pid 与 cgroup_id，pid != 0 时跳过宿主机监听表回查
            let pid = if ev.pid != 0 {
                ev.pid
            } else if is_host_addr(local) {
                lock(&state.listeners).owner(ev.sport).map_or(0, |o| o.pid)
            } else {
                0
            };
            let guid = (pid != 0)
                .then(|| lock(&state.registry).guid_of(pid))
                .flatten();
            let actor = ProcessActor::from_guid_or_pid(guid, pid);
            if !lock(&state.tcp_in).should_report_conn(actor, ev.dport, remote, ev.sport) {
                return None;
            }
            let mut info = conn_info(
                state,
                pid,
                "tcp",
                remote,
                ev.dport,
                local,
                ev.sport,
                None,
                ev.cgroup_id,
            );
            info.inbound = true;
            info.hostname = None;
            if pid == 0 {
                info.container = container::lxc_by_ip(local);
            }
            Some(netwatch::conn_event(agent_id, &info))
        }
        CONN_TCP_IN => {
            // L2-17：若 kretprobe/inet_csk_accept 已挂载，宿主机与容器本端入站均已由 CONN_TCP_ACCEPT
            // 在 accept 工作进程上下文精确捕获，此处统一抑制 CONN_TCP_IN 防止容器入站重复合成连接事件。
            if state
                .accept_attached
                .load(std::sync::atomic::Ordering::Relaxed)
            {
                return None;
            }
            let pid = if is_host_addr(local) {
                lock(&state.listeners).owner(ev.sport).map_or(0, |o| o.pid)
            } else {
                0
            };
            let guid = (pid != 0)
                .then(|| lock(&state.registry).guid_of(pid))
                .flatten();
            let actor = ProcessActor::from_guid_or_pid(guid, pid);
            if !lock(&state.tcp_in).should_report_conn(actor, ev.dport, remote, ev.sport) {
                return None;
            }
            let mut info = conn_info(
                state,
                pid,
                "tcp",
                remote,
                ev.dport,
                local,
                ev.sport,
                None,
                ev.cgroup_id,
            );
            info.inbound = true;
            info.hostname = None;
            if pid == 0 {
                info.container = container::lxc_by_ip(local);
            }
            Some(netwatch::conn_event(agent_id, &info))
        }
        CONN_UDP_OUT => {
            if lock(&state.listeners).serves_udp(ev.sport) {
                return None;
            }
            let guid = (ev.pid != 0)
                .then(|| lock(&state.registry).guid_of(ev.pid))
                .flatten();
            let actor = ProcessActor::from_guid_or_pid(guid, ev.pid);
            if !lock(&state.udp_out).should_report_conn(actor, ev.sport, remote, ev.dport) {
                return None;
            }
            let local = local
                .is_unspecified()
                .then(|| egress_source(ev.pid, remote))
                .flatten()
                .unwrap_or(local);
            let nat = lock(&state.nat_table).lookup_nat(
                libc::IPPROTO_UDP as u8,
                local,
                ev.sport,
                remote,
                ev.dport,
            );
            let info = conn_info(
                state,
                ev.pid,
                "udp",
                local,
                ev.sport,
                remote,
                ev.dport,
                nat,
                ev.cgroup_id,
            );
            Some(netwatch::conn_event(agent_id, &info))
        }
        CONN_TCP_OUT => {
            let guid = (ev.pid != 0)
                .then(|| lock(&state.registry).guid_of(ev.pid))
                .flatten();
            let actor = ProcessActor::from_guid_or_pid(guid, ev.pid);
            if !lock(&state.tcp_out).should_report_conn(actor, ev.sport, remote, ev.dport) {
                return None;
            }
            let nat = lock(&state.nat_table).lookup_nat(
                libc::IPPROTO_TCP as u8,
                local,
                ev.sport,
                remote,
                ev.dport,
            );
            let info = conn_info(
                state,
                ev.pid,
                "tcp",
                local,
                ev.sport,
                remote,
                ev.dport,
                nat,
                ev.cgroup_id,
            );
            Some(netwatch::conn_event(agent_id, &info))
        }
        _ => None,
    }
}

/// 发起方在前：出站是本机 → 对端，入站是对端 → 本机服务。进程按 pid 查注册表，
/// 没登记的（极少数）连接发生时进程还在，现读 comm 与 cgroup
#[allow(clippy::too_many_arguments)]
fn conn_info(
    state: &ConnState,
    pid: u32,
    proto: &'static str,
    src: IpAddr,
    sport: u16,
    dst: IpAddr,
    dport: u16,
    nat: Option<conntrack::NatMapping>,
    cgroup_id: u64,
) -> ConnInfo {
    let known = (pid != 0)
        .then(|| {
            let mut reg = lock(&state.registry);
            reg.reveal(pid);
            reg.known(pid)
        })
        .flatten();
    let name = known
        .as_ref()
        .map(|k| k.name.clone())
        .filter(|n| !n.is_empty())
        .or_else(|| {
            (pid != 0)
                .then(|| std::fs::read_to_string(format!("/proc/{pid}/comm")).ok())
                .flatten()
                .map(|s| s.trim_end().to_string())
        });
    let container = match &known {
        Some(k) => k.container.clone(),
        None if pid != 0 => container::of(pid),
        None => None,
    };
    let session_uid = known
        .as_ref()
        .and_then(|k| k.login.as_ref())
        .and_then(|l| l.get("uid"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    ConnInfo {
        proto,
        inbound: false,
        pid,
        guid: known.as_ref().map(|k| k.guid),
        exe: known.as_ref().and_then(|k| k.exe.clone()),
        name,
        src,
        sport,
        dst,
        dport,
        nat_src: nat.and_then(|m| m.nat_src),
        nat_dst: nat.and_then(|m| m.nat_dst),
        session_uid,
        cgroup_id,
        container,
        hostname: super::dnsnames::hostname_of(dst),
        command: known.as_ref().and_then(|k| k.command.clone()),
    }
}

/// 发往 remote 的包会用的源地址：在 agent 自己的网络命名空间里对 remote 做一次 UDP connect
fn egress_source(pid: u32, remote: IpAddr) -> Option<IpAddr> {
    let netns = |who: &str| std::fs::read_link(format!("/proc/{who}/ns/net")).ok();
    if pid == 0 || netns(&pid.to_string())? != netns("self")? {
        return None;
    }
    let any: IpAddr = if remote.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let sock = std::net::UdpSocket::bind((any, 0)).ok()?;
    sock.connect((remote, 9)).ok()?;
    let ip = sock.local_addr().ok()?.ip().to_canonical();
    (!ip.is_unspecified()).then_some(ip)
}

/// 地址是不是宿主机自己网络命名空间里的地址（含回环）。每分钟刷新
fn is_host_addr(ip: IpAddr) -> bool {
    static ADDRS: std::sync::OnceLock<Mutex<(Vec<IpAddr>, Option<Instant>)>> =
        std::sync::OnceLock::new();
    let mut addrs = lock(ADDRS.get_or_init(Default::default));
    if addrs
        .1
        .is_none_or(|t| t.elapsed() >= Duration::from_secs(60))
    {
        addrs.0 = if_addrs::get_if_addrs()
            .unwrap_or_default()
            .into_iter()
            .map(|i| i.addr.ip())
            .collect();
        addrs.1 = Some(Instant::now());
    }
    ip.is_loopback() || addrs.0.contains(&ip)
}

/// DNS 查询源端口的归属保留多久
const OWNER_TTL: Duration = Duration::from_secs(10);

/// dnswatch 用：源端口 → 最近从这个端口发 DNS 查询的进程
fn dns_resolver(
    registry: Shared<ProcessRegistry>,
    owners: Shared<HashMap<u16, (u32, Instant)>>,
    tx: EventSink,
) -> dnswatch::Resolver {
    Arc::new(move |port| {
        let (pid, at) = *lock(&owners).get(&port)?;
        if at.elapsed() >= OWNER_TTL {
            return None;
        }
        let (known, released) = {
            let mut reg = lock(&registry);
            reg.reveal(pid);
            (reg.known(pid), reg.take_outbox())
        };
        for ev in released {
            let _ = tx.send(ev);
        }
        Some(match known {
            Some(k) => Origin {
                pid,
                guid: Some(k.guid),
                name: Some(k.name).filter(|n| !n.is_empty()),
                exe: k.exe,
                container: k.container,
                command: k.command,
            },
            None => Origin {
                pid,
                guid: None,
                name: std::fs::read_to_string(format!("/proc/{pid}/comm"))
                    .ok()
                    .map(|s| s.trim_end().to_string()),
                exe: None,
                container: container::of(pid),
                command: None,
            },
        })
    })
}

/// 本机监听端口：TCP 端口 → 服务进程，UDP 服务端口集合
#[derive(Default)]
struct Listeners {
    scanner: Scanner,
    tcp: HashMap<u16, Owner>,
    udp: std::collections::HashSet<u16>,
    scanned: Option<Instant>,
}

impl Listeners {
    fn refresh(&mut self, hit: bool, every: Duration) {
        let fresh = self.scanned.is_some_and(|t| t.elapsed() < every);
        if hit || fresh {
            return;
        }
        let listeners = self.scanner.scan();
        self.udp = listeners
            .iter()
            .filter(|l| l.proto == Proto::Udp)
            .map(|l| l.port)
            .collect();
        self.tcp = listeners
            .into_iter()
            .filter(|l| l.proto == Proto::Tcp)
            .filter_map(|l| Some((l.port, l.owner?)))
            .collect();
        self.scanned = Some(Instant::now());
    }

    fn owner(&mut self, port: u16) -> Option<&Owner> {
        self.refresh(self.tcp.contains_key(&port), Duration::from_secs(1));
        self.tcp.get(&port)
    }

    fn serves_udp(&mut self, port: u16) -> bool {
        self.refresh(false, Duration::from_secs(30));
        self.udp.contains(&port)
    }
}

fn ip_of(family: u16, bytes: &[u8; 16]) -> IpAddr {
    let ip = if family == AF_INET {
        IpAddr::from([bytes[0], bytes[1], bytes[2], bytes[3]])
    } else {
        IpAddr::from(*bytes)
    };
    ip.to_canonical()
}

/// 截断的命令行换成 /proc 里的完整版
fn untruncate(kernel: String, proc_line: Option<String>) -> String {
    let prefix = kernel.trim_end_matches(" …");
    match proc_line {
        Some(full) if full.len() > prefix.len() && full.starts_with(prefix) => full,
        _ => kernel,
    }
}

/// 同时在富化的 exec 事件上限
const MAX_ENRICH: usize = 64;

/// 墓碑的有效期
const GRAVE_TTL: Duration = Duration::from_secs(30);
/// 墓碑上限
const MAX_GRAVES: usize = 1 << 16;

#[derive(Default)]
struct Graves(HashMap<u32, (Option<u32>, Instant)>);

impl Graves {
    fn bury(&mut self, pid: u32, exit_code: Option<u32>) {
        if self.0.len() >= MAX_GRAVES {
            self.0.retain(|_, (_, at)| at.elapsed() < GRAVE_TTL);
            if self.0.len() >= MAX_GRAVES {
                self.0.clear();
            }
        }
        self.0.insert(pid, (exit_code, Instant::now()));
    }

    fn claim(&self, pid: u32) -> Option<Option<u32>> {
        let (exit_code, at) = self.0.get(&pid)?;
        (at.elapsed() < GRAVE_TTL).then_some(*exit_code)
    }
}

fn has_exited(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return true;
    };
    exited_from_stat(&stat)
}

fn exited_from_stat(stat: &str) -> bool {
    const PF_EXITING: u32 = 0x4;
    let Some((_, rest)) = stat.rsplit_once(')') else {
        return true;
    };
    let mut fields = rest.split_whitespace();
    let state = fields.next();
    let flags: u32 = fields.nth(5).and_then(|f| f.parse().ok()).unwrap_or(0);
    matches!(state, Some("Z" | "X" | "x")) || flags & PF_EXITING != 0
}

/// 已先行登记、等待富化的 exec 事件
struct PendingExec {
    pid: u32,
    ppid: Option<u32>,
    name: String,
    exe: String,
    cmd_line: Option<String>,
    username: String,
    cgroup_id: u64,
    trigger_peer: Option<serde_json::Value>,
    launch: Option<super::Launch>,
    exited: Option<Option<u32>>,
}

/// eBPF exec 事件的同步部分：解析事件并在注册表里先行登记
fn register_exec(
    registry: &Shared<ProcessRegistry>,
    graves: &Shared<Graves>,
    ev: &ExecEvent,
) -> PendingExec {
    let name = cstr(&ev.comm).into_owned();
    let exe = cstr(&ev.filename).into_owned();
    let cmd_line = match ev.cmd_line() {
        Some(line) if ev.argv_truncated != 0 => {
            Some(untruncate(line, super::container::cmd_line(ev.pid)))
        }
        line => line.or_else(|| super::container::cmd_line(ev.pid)),
    };
    let ppid = (ev.ppid != 0)
        .then_some(ev.ppid)
        .or_else(|| super::container::ppid(ev.pid));
    let username =
        super::execfacts::username("/etc/passwd", ev.uid).unwrap_or_else(|| ev.uid.to_string());
    let exe = resolve_launch_exe(ev.pid, Some(&exe), &name).unwrap_or(exe);
    let trigger_peer = ev.trigger_peer();
    let mut reg = lock(registry);
    let launch = super::register_launch(
        &mut reg,
        ev.pid,
        ppid,
        &name,
        Some(&exe),
        cmd_line.as_deref(),
    );
    let exited = lock(graves).claim(ev.pid);
    drop(reg);
    let exited = exited.filter(|_| has_exited(ev.pid));
    PendingExec {
        pid: ev.pid,
        ppid,
        name,
        exe,
        cmd_line,
        username,
        cgroup_id: ev.cgroup_id,
        trigger_peer,
        launch,
        exited,
    }
}

/// eBPF exec 事件的异步部分：sshsession 探测和 exe_sha256 在锁外完成
async fn finish_exec(
    agent_id: &str,
    registry: &Shared<ProcessRegistry>,
    p: PendingExec,
) -> Vec<AgentEvent> {
    let allow_fallback = p.launch.as_ref().is_none_or(|l| l.container.is_none());
    let exe_sha256 = hash::proc_exe_sha256_async(p.pid, &p.exe, allow_fallback).await;
    let login = LoginProbe::from_of(sshsession::of_async(p.pid, p.ppid).await);
    let guid = p.launch.as_ref().map(|l| l.guid);
    let mut reg = lock(registry);
    let mut events = emit_process(
        agent_id,
        &mut reg,
        ACTIVITY_LAUNCH,
        ProcessInfo {
            pid: p.pid,
            name: &p.name,
            exe: Some(&p.exe),
            cmd_line: p.cmd_line.as_deref(),
            ppid: p.ppid,
            username: p.username,
            exe_sha256: Some(exe_sha256.clone()),
            login,
            launch: p.launch,
            cgroup_id: p.cgroup_id,
            trigger_peer: p.trigger_peer,
            ..Default::default()
        },
    );
    if let Some(exit_code) = p.exited
        && guid.is_some()
        && reg.guid_of(p.pid) == guid
    {
        events.extend(emit_process(
            agent_id,
            &mut reg,
            ACTIVITY_TERMINATE,
            ProcessInfo {
                pid: p.pid,
                exit_code,
                exe_sha256: Some(exe_sha256),
                cgroup_id: p.cgroup_id,
                ..Default::default()
            },
        ));
    }
    events
}

/// 异步处理 eBPF exit 事件
async fn to_exit_event_async(
    agent_id: &str,
    registry: &Shared<ProcessRegistry>,
    graves: &Shared<Graves>,
    ev: &ExitEvent,
) -> Vec<AgentEvent> {
    let exit_code = (ev.has_code != 0).then_some(ev.code as u32);
    let known_exe = {
        let mut reg = lock(registry);
        match reg.known(ev.pid) {
            Some(k) => k.host_exe(),
            None => {
                lock(graves).bury(ev.pid, exit_code);
                return emit_process(
                    agent_id,
                    &mut reg,
                    ACTIVITY_TERMINATE,
                    ProcessInfo {
                        pid: ev.pid,
                        exit_code,
                        ..Default::default()
                    },
                );
            }
        }
    };
    let exe_sha256 = match known_exe.as_deref() {
        Some(p) => hash::exe_sha256_async(p).await,
        None => None,
    };
    let mut reg = registry.lock().unwrap_or_else(|e| e.into_inner());
    emit_process(
        agent_id,
        &mut reg,
        ACTIVITY_TERMINATE,
        ProcessInfo {
            pid: ev.pid,
            exit_code,
            exe_sha256: Some(exe_sha256),
            ..Default::default()
        },
    )
}

#[cfg(test)]
fn to_agent_event(
    agent_id: &str,
    registry: &mut ProcessRegistry,
    ev: &ExecEvent,
) -> Vec<AgentEvent> {
    let name = cstr(&ev.comm);
    let exe = cstr(&ev.filename);
    let cmd_line = match ev.cmd_line() {
        Some(line) if ev.argv_truncated != 0 => {
            Some(untruncate(line, super::container::cmd_line(ev.pid)))
        }
        line => line.or_else(|| super::container::cmd_line(ev.pid)),
    };
    let ppid = (ev.ppid != 0)
        .then_some(ev.ppid)
        .or_else(|| super::container::ppid(ev.pid));
    let username =
        super::execfacts::username("/etc/passwd", ev.uid).unwrap_or_else(|| ev.uid.to_string());

    emit_process(
        agent_id,
        registry,
        ACTIVITY_LAUNCH,
        ProcessInfo {
            pid: ev.pid,
            name: &name,
            exe: Some(exe.as_ref()),
            cmd_line: cmd_line.as_deref(),
            ppid,
            username,
            cgroup_id: ev.cgroup_id,
            trigger_peer: ev.trigger_peer(),
            ..Default::default()
        },
    )
}

#[cfg(test)]
fn to_exit_event(
    agent_id: &str,
    registry: &mut ProcessRegistry,
    ev: &ExitEvent,
) -> Vec<AgentEvent> {
    emit_process(
        agent_id,
        registry,
        ACTIVITY_TERMINATE,
        ProcessInfo {
            pid: ev.pid,
            exit_code: (ev.has_code != 0).then_some(ev.code as u32),
            ..Default::default()
        },
    )
}

fn cstr(bytes: &[u8]) -> std::borrow::Cow<'_, str> {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::mem::offset_of;

    /// 布局必须与 `planes/host/bpf/telemetry/xdr_telemetry.bpf.c` 逐字节一致
    #[test]
    fn event_layout_matches_kernel_side() {
        assert_eq!(size_of::<TelemHeader>(), 8);

        assert_eq!(size_of::<ExecEvent>(), 2400);
        assert_eq!(offset_of!(ExecEvent, kind), 0);
        assert_eq!(offset_of!(ExecEvent, cgroup_id), 8);
        assert_eq!(offset_of!(ExecEvent, pid), 16);
        assert_eq!(offset_of!(ExecEvent, ppid), 20);
        assert_eq!(offset_of!(ExecEvent, uid), 24);
        assert_eq!(offset_of!(ExecEvent, argv_len), 28);
        assert_eq!(offset_of!(ExecEvent, argv_truncated), 32);
        assert_eq!(offset_of!(ExecEvent, has_trigger_peer), 36);
        assert_eq!(offset_of!(ExecEvent, peer_family), 38);
        assert_eq!(offset_of!(ExecEvent, peer_sport), 40);
        assert_eq!(offset_of!(ExecEvent, peer_dport), 42);
        assert_eq!(offset_of!(ExecEvent, peer_saddr), 48);
        assert_eq!(offset_of!(ExecEvent, peer_daddr), 64);
        assert_eq!(offset_of!(ExecEvent, comm), 80);
        assert_eq!(offset_of!(ExecEvent, filename), 96);
        assert_eq!(offset_of!(ExecEvent, argv), 352);

        assert_eq!(size_of::<ExitEvent>(), 24);
        assert_eq!(offset_of!(ExitEvent, pid), 8);
        assert_eq!(offset_of!(ExitEvent, code), 12);
        assert_eq!(offset_of!(ExitEvent, has_code), 16);

        assert_eq!(size_of::<DupEvent>(), 16);
        assert_eq!(offset_of!(DupEvent, pid), 8);
        assert_eq!(offset_of!(DupEvent, fd), 12);

        assert_eq!(size_of::<ConnEvent>(), 64);
        assert_eq!(offset_of!(ConnEvent, cgroup_id), 8);
        assert_eq!(offset_of!(ConnEvent, pid), 16);
        assert_eq!(offset_of!(ConnEvent, family), 20);
        assert_eq!(offset_of!(ConnEvent, sport), 22);
        assert_eq!(offset_of!(ConnEvent, dport), 24);
        assert_eq!(offset_of!(ConnEvent, conn_kind), 26);
        assert_eq!(offset_of!(ConnEvent, saddr), 32);
        assert_eq!(offset_of!(ConnEvent, daddr), 48);
    }

    #[test]
    fn fork_layout_comes_from_the_format_file() {
        let old = "name: sched_process_fork
format:
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
\tfield:char parent_comm[16];\toffset:8;\tsize:16;\tsigned:1;
\tfield:pid_t parent_pid;\toffset:24;\tsize:4;\tsigned:1;
\tfield:char child_comm[16];\toffset:28;\tsize:16;\tsigned:1;
\tfield:pid_t child_pid;\toffset:44;\tsize:4;\tsigned:1;";
        assert_eq!(field_offset(old, "child_pid"), Some(44));
        let new = "\tfield:__data_loc char[] parent_comm;\toffset:8;\tsize:4;\tsigned:0;
\tfield:pid_t parent_pid;\toffset:12;\tsize:4;\tsigned:1;
\tfield:__data_loc char[] child_comm;\toffset:16;\tsize:4;\tsigned:0;
\tfield:pid_t child_pid;\toffset:20;\tsize:4;\tsigned:1;";
        assert_eq!(field_offset(new, "child_pid"), Some(20));
        assert_eq!(field_offset(new, "child_comm"), Some(16));
        assert_eq!(field_offset(new, "nope"), None);
    }

    #[test]
    fn truncated_cmdline_is_completed_only_from_the_same_program() {
        let cut = "docker run --rm -v a:b …".to_string();
        let full = "docker run --rm -v a:b --env X=1 img sh -c true".to_string();
        assert_eq!(untruncate(cut.clone(), Some(full.clone())), full);
        assert_eq!(untruncate(cut.clone(), None), cut);
        assert_eq!(untruncate(cut.clone(), Some("sleep 30".into())), cut);
        assert_eq!(
            untruncate(cut.clone(), Some("docker run --rm -v a:b".into())),
            cut
        );
    }

    #[test]
    fn kernel_argv_joins_like_proc_cmdline() {
        let mut ev: ExecEvent = decode(&vec![0u8; size_of::<ExecEvent>()]).unwrap();
        assert_eq!(ev.cmd_line(), None);
        let args = b"sh\0-c\0\0curl x | sh\0";
        ev.argv[..args.len()].copy_from_slice(args);
        ev.argv_len = args.len() as u32;
        assert_eq!(ev.cmd_line().as_deref(), Some("sh -c curl x | sh"));
        ev.argv_truncated = 1;
        assert_eq!(ev.cmd_line().as_deref(), Some("sh -c curl x | sh …"));
    }

    fn exit_bytes(pid: u32, code: i32, has_code: u32) -> Vec<u8> {
        let mut b = Vec::with_capacity(size_of::<ExitEvent>());
        b.extend(TELEM_KIND_EXIT.to_ne_bytes());
        b.extend(0u32.to_ne_bytes());
        b.extend(pid.to_ne_bytes());
        b.extend(code.to_ne_bytes());
        b.extend(has_code.to_ne_bytes());
        b.extend(0u32.to_ne_bytes());
        b
    }

    fn conn_bytes(
        pid: u32,
        cgroup_id: u64,
        family: u16,
        ports: [u16; 3],
        saddr: &[u8],
        daddr: &[u8],
    ) -> Vec<u8> {
        let mut b = Vec::with_capacity(size_of::<ConnEvent>());
        b.extend(TELEM_KIND_CONN.to_ne_bytes());
        b.extend(0u32.to_ne_bytes());
        b.extend(cgroup_id.to_ne_bytes());
        b.extend(pid.to_ne_bytes());
        b.extend(family.to_ne_bytes());
        for p in ports {
            b.extend(p.to_ne_bytes());
        }
        b.extend(0u32.to_ne_bytes());
        let mut s = [0u8; 16];
        s[..saddr.len()].copy_from_slice(saddr);
        let mut d = [0u8; 16];
        d[..daddr.len()].copy_from_slice(daddr);
        b.extend(s);
        b.extend(d);
        b
    }

    #[test]
    fn decode_rejects_short_record_and_handles_unaligned_source() {
        let b = exit_bytes(1, 0, 0);
        assert!(decode::<ExitEvent>(&b[..b.len() - 1]).is_none());
        assert!(decode::<ExitEvent>(&[]).is_none());
        assert!(decode::<ConnEvent>(&b).is_none());

        let raw = conn_bytes(
            7,
            4096,
            AF_INET,
            [40000, 443, CONN_TCP_OUT],
            &[10, 0, 0, 1],
            &[1, 1, 1, 1],
        );
        let mut shifted = vec![0u8];
        shifted.extend(&raw);
        let ev = decode::<ConnEvent>(&shifted[1..]).unwrap();
        assert_eq!((ev.kind, ev.pid, ev.cgroup_id), (TELEM_KIND_CONN, 7, 4096));
        assert_eq!(
            (ev.family, ev.sport, ev.dport, ev.conn_kind),
            (AF_INET, 40000, 443, CONN_TCP_OUT)
        );
        assert_eq!(&ev.saddr[..4], &[10, 0, 0, 1]);
        assert_eq!(&ev.daddr[..4], &[1, 1, 1, 1]);
    }

    #[test]
    fn cstr_and_ip_of_behavior() {
        assert_eq!(cstr(b"abc\0def"), "abc");
        assert_eq!(cstr(b"\0abc"), "");
        assert_eq!(cstr(b"0123456789abcdef"), "0123456789abcdef");

        let mut v4 = [0u8; 16];
        v4[..4].copy_from_slice(&[192, 168, 1, 5]);
        v4[4] = 0xff;
        assert_eq!(
            ip_of(AF_INET, &v4),
            "192.168.1.5".parse::<IpAddr>().unwrap()
        );
        let mapped: std::net::Ipv6Addr = "::ffff:8.8.8.8".parse().unwrap();
        assert_eq!(
            ip_of(10, &mapped.octets()),
            "8.8.8.8".parse::<IpAddr>().unwrap()
        );
    }

    fn exec_event(pid: u32) -> ExecEvent {
        let mut comm = [0u8; 16];
        comm[..6].copy_from_slice(b"probe1");
        let mut filename = [0u8; 256];
        let path = b"/nonexistent/xdr/probe1";
        filename[..path.len()].copy_from_slice(path);
        ExecEvent {
            kind: TELEM_KIND_EXEC,
            _pad0: 0,
            cgroup_id: 9999,
            pid,
            ppid: 0,
            // SAFETY: getuid 无前置条件且不会失败
            uid: unsafe { libc::getuid() },
            argv_len: 0,
            argv_truncated: 0,
            has_trigger_peer: 0,
            peer_family: 0,
            peer_sport: 0,
            peer_dport: 0,
            _pad1: 0,
            peer_saddr: [0; 16],
            peer_daddr: [0; 16],
            comm,
            filename,
            argv: [0; ARGV_BUF],
        }
    }

    fn process_json(events: &[AgentEvent]) -> Value {
        let last = events.last().expect("应产出进程事件");
        serde_json::from_str(&last.raw_json).unwrap()
    }

    #[test]
    fn exec_propagates_cgroup_id_and_trigger_peer_into_agent_event() {
        let pid = std::process::id();
        let mut reg = ProcessRegistry::default();
        let mut ev = exec_event(pid);
        ev.cgroup_id = 123456;
        ev.has_trigger_peer = 1;
        ev.peer_family = AF_INET;
        ev.peer_sport = 54321;
        ev.peer_dport = 8080;
        ev.peer_saddr[..4].copy_from_slice(&[198, 51, 100, 9]);
        ev.peer_daddr[..4].copy_from_slice(&[10, 0, 0, 5]);

        let launch = to_agent_event("agent-1", &mut reg, &ev);
        let last = launch.last().unwrap();
        assert_eq!(last.cgroup_id, 123456);
        let v = process_json(&launch);
        assert_eq!(v["trigger_peer"]["src_ip"], "198.51.100.9");
        assert_eq!(v["trigger_peer"]["src_port"], 54321);
        assert_eq!(v["trigger_peer"]["dst_ip"], "10.0.0.5");
        assert_eq!(v["trigger_peer"]["dst_port"], 8080);

        let exit = ExitEvent {
            kind: TELEM_KIND_EXIT,
            _pad0: 0,
            pid,
            code: 3,
            has_code: 1,
            _pad1: 0,
        };
        let v = process_json(&to_exit_event("agent-1", &mut reg, &exit));
        assert_eq!(v["activity_id"], ACTIVITY_TERMINATE);
        assert_eq!(v["process"]["exit_code"], 3);
    }

    #[test]
    fn exit_and_child_exec_during_enrichment_see_registration() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let registry: Shared<ProcessRegistry> = Default::default();
            let graves: Shared<Graves> = Default::default();
            let (parent, child) = (5_000_011, 5_000_012);
            let pending = register_exec(&registry, &graves, &exec_event(parent));
            let guid = lock(&registry).guid_of(parent).unwrap().to_string();
            let mut cev = exec_event(child);
            cev.ppid = parent;
            let child_pending = register_exec(&registry, &graves, &cev);

            let exit = ExitEvent {
                kind: TELEM_KIND_EXIT,
                _pad0: 0,
                pid: parent,
                code: 1,
                has_code: 1,
                _pad1: 0,
            };
            let exit = to_exit_event_async("agent-1", &registry, &graves, &exit).await;
            let exit = exit.last().expect("富化未完成时的退出事件不能被丢");
            assert_eq!(exit.process_guid, guid);

            let launch = finish_exec("agent-1", &registry, pending).await;
            assert_eq!(launch.last().unwrap().process_guid, guid);
            let child_launch = finish_exec("agent-1", &registry, child_pending).await;
            assert_eq!(child_launch.last().unwrap().parent_process_guid, guid);
        });
    }

    #[test]
    fn exit_before_exec_is_replayed_and_not_retained() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let registry: Shared<ProcessRegistry> = Default::default();
            let graves: Shared<Graves> = Default::default();
            let pid = 5_000_021;
            let exit = ExitEvent {
                kind: TELEM_KIND_EXIT,
                _pad0: 0,
                pid,
                code: 7,
                has_code: 1,
                _pad1: 0,
            };
            assert!(
                to_exit_event_async("agent-1", &registry, &graves, &exit)
                    .await
                    .is_empty()
            );
            let pending = register_exec(&registry, &graves, &exec_event(pid));
            let guid = lock(&registry).guid_of(pid).unwrap().to_string();
            let events = finish_exec("agent-1", &registry, pending).await;
            assert_eq!(events.len(), 2);
            assert!(events.iter().all(|e| e.process_guid == guid));
            assert!(lock(&registry).is_exited(pid));
        });
    }

    #[test]
    fn grave_is_ignored_while_the_pid_is_alive() {
        let registry: Shared<ProcessRegistry> = Default::default();
        let graves: Shared<Graves> = Default::default();
        let pid = std::process::id();
        lock(&graves).bury(pid, Some(0));
        let pending = register_exec(&registry, &graves, &exec_event(pid));
        assert!(pending.exited.is_none());
    }

    #[test]
    fn exited_reads_state_and_pf_exiting() {
        let stat = |state: &str, flags: u32| {
            format!("42 (a b) c) {state} 1 42 42 0 -1 {flags} 0 0 0 0 0 0")
        };
        assert!(!exited_from_stat(&stat("S", 0x40_0000)));
        assert!(exited_from_stat(&stat("Z", 0x40_0000)));
        assert!(exited_from_stat(&stat("R", 0x40_0004)));
        assert!(exited_from_stat("garbage"));
    }

    fn conn_state() -> ConnState {
        ConnState {
            registry: Default::default(),
            tcp_out: Default::default(),
            tcp_in: Default::default(),
            udp_out: Default::default(),
            listeners: Default::default(),
            dns_owners: Default::default(),
            nat_table: Default::default(),
            accept_attached: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn conn(kind: u16, local: [u8; 4], sport: u16, remote: [u8; 4], dport: u16) -> ConnEvent {
        decode(&conn_bytes(
            0,
            0,
            AF_INET,
            [sport, dport, kind],
            &local,
            &remote,
        ))
        .unwrap()
    }

    #[test]
    fn dns_query_only_records_source_port_owner() {
        let state = conn_state();
        let mut ev = conn(
            CONN_UDP_OUT,
            [10, 0, 0, 5],
            53001,
            [127, 0, 0, 53],
            DNS_PORT,
        );
        ev.pid = 4321;
        assert!(to_conn_event("agent-1", &state, &ev).is_none());
        assert_eq!(lock(&state.dns_owners).get(&53001).map(|o| o.0), Some(4321));
    }

    #[test]
    fn loopback_multicast_broadcast_are_noise() {
        let state = conn_state();
        for remote in [[127, 0, 0, 1], [224, 0, 0, 251], [255, 255, 255, 255]] {
            let ev = conn(CONN_TCP_OUT, [10, 0, 0, 5], 40000, remote, 443);
            assert!(to_conn_event("agent-1", &state, &ev).is_none());
        }
    }

    #[test]
    fn tcp_out_samples_per_process_actor() {
        let state = conn_state();
        let mut ev1 = conn(CONN_TCP_OUT, [10, 0, 0, 5], 40000, [203, 0, 113, 9], 443);
        ev1.pid = 100;
        ev1.cgroup_id = 777;
        let out1 = to_conn_event("agent-1", &state, &ev1).expect("首次出站应上报");
        assert_eq!(out1.conn_tuple, "tcp:10.0.0.5:40000>203.0.113.9:443");
        assert_eq!(out1.cgroup_id, 777);
        assert!(
            to_conn_event("agent-1", &state, &ev1).is_none(),
            "同进程窗口内重复目标应去重"
        );
        // 另一进程访问同一目标不得被前一个进程压制
        let mut ev2 = ev1;
        ev2.pid = 200;
        assert!(
            to_conn_event("agent-1", &state, &ev2).is_some(),
            "不同进程连接同一目标必须独立上报"
        );
    }

    #[test]
    fn tcp_accept_attributes_worker_pid_and_cgroup_id() {
        let state = conn_state();
        {
            let mut reg = lock(&state.registry);
            reg.seed(4242, "nginx", Some("/usr/sbin/nginx"));
        }
        let mut ev = conn(
            CONN_TCP_ACCEPT,
            [192, 0, 2, 10],
            8080,
            [198, 51, 100, 7],
            51515,
        );
        ev.pid = 4242;
        ev.cgroup_id = 8888;
        let out = to_conn_event("agent-1", &state, &ev).expect("accept 应上报");
        assert_eq!(out.conn_tuple, "tcp:198.51.100.7:51515>192.0.2.10:8080");
        assert_eq!(out.cgroup_id, 8888);
        assert!(!out.process_guid.is_empty());
        let v: Value = serde_json::from_str(&out.raw_json).unwrap();
        assert_eq!(v["connection_info"]["direction"], "inbound");
        assert_eq!(v["process"]["pid"], 4242);
        assert_eq!(v["process"]["name"], "nginx");
    }

    #[test]
    fn udp_out_unspecified_source_and_tcp_in_puts_remote_first() {
        let state = conn_state();
        let mut ev = conn(CONN_UDP_OUT, [0, 0, 0, 0], 41641, [127, 0, 0, 2], 41641);
        ev.pid = std::process::id();
        assert_eq!(
            egress_source(ev.pid, IpAddr::from([127, 0, 0, 2])),
            Some(IpAddr::from([127, 0, 0, 1]))
        );
        ev.pid = u32::MAX;
        ev.daddr[..4].copy_from_slice(&[203, 0, 113, 9]);
        let out = to_conn_event("agent-1", &state, &ev).expect("UDP 出站应上报");
        assert_eq!(out.conn_tuple, "udp::41641>203.0.113.9:41641");

        let ev_in = conn(CONN_TCP_IN, [192, 0, 2, 10], 5432, [198, 51, 100, 7], 51515);
        let out_in = to_conn_event("agent-1", &state, &ev_in).expect("未挂载 accept 时入站应上报");
        assert_eq!(out_in.conn_tuple, "tcp:198.51.100.7:51515>192.0.2.10:5432");

        // L2-17：一旦 accept_attached == true，非宿主机（容器）CONN_TCP_IN 也必须抑制，交由 CONN_TCP_ACCEPT 单独上报
        state
            .accept_attached
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let ev_container_in = conn(CONN_TCP_IN, [172, 17, 0, 2], 80, [198, 51, 100, 7], 51516);
        assert!(
            to_conn_event("agent-1", &state, &ev_container_in).is_none(),
            "accept_attached=true 时容器 CONN_TCP_IN 必须抑制以避免重复上报"
        );
    }
}
