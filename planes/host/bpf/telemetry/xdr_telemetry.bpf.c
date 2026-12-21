// SPDX-License-Identifier: Dual BSD/GPL
// XDR H1 遥测组（Group T）freestanding CO-RE C eBPF 内核引擎。
//
// 设计基线：
// 1. 兼容 Linux 4.18/5.4~6.12 BTF 内核：零 BPF_MAP_TYPE_TASK_STORAGE、零 lsm/* 依赖；
// 2. 统一 2 MiB BPF_MAP_TYPE_RINGBUF（TELEMETRY_EVENTS）按 8 字节公共头顺序承载
//    Exec / Exit / Dup / Conn 四类事件，配合 PERCPU_ARRAY TELEMETRY_DROPS 精确统计内核丢弃；
// 3. 每任务令牌桶（TASK_RATE）仅限流高频 dup 与非 DNS UDP 突发噪声，永不限流 exec / exit / accept；
// 4. kretprobe/inet_csk_accept 在服务端工作进程上下文精确抓取 (tgid, cgroup_id, 5-tuple)
//    并写入 LAST_PEER（5 秒窗口，经 sched_process_fork 继承至子进程），覆盖免登录 Web/服务 RCE。

#if defined(__has_include)
#if __has_include("xdr_bpf_common.h")
#include "xdr_bpf_common.h"
#else
#include "../include/xdr_bpf_common.h"
#endif
#else
#include "../include/xdr_bpf_common.h"
#endif

/* ---- 线协议事件类型与常量（与 collector/linux/linux.rs 逐字节对齐） ---- */

#define TELEM_KIND_EXEC 1u
#define TELEM_KIND_EXIT 2u
#define TELEM_KIND_DUP 3u
#define TELEM_KIND_CONN 4u

#define TELEM_ARGV_HALF 1024u
#define TELEM_ARGV_BUF (TELEM_ARGV_HALF * 2u)
#define TELEM_MAX_ARGS 32u
#define TELEM_COMM_LEN 16u
#define TELEM_FILE_LEN 256u

#define CONN_TCP_OUT 0u
#define CONN_TCP_IN 1u
#define CONN_UDP_OUT 2u
#define CONN_TCP_ACCEPT 3u

#define DNS_PORT 53u
#define UDP_WINDOW_NS 60000000000ULL
#define PEER_WINDOW_NS 5000000000ULL
#define RATE_WINDOW_NS 100000000ULL
#define RATE_BURST_LIMIT 256u

/* tracepoint format 固定字段偏移（与架构无关，Linux 4.18~6.12 稳定） */
#define TP_EXEC_FILENAME_DATA_LOC_OFF 8u
#define TP_EXEC_OLD_PID_OFF 16u
#define TP_EXECVE_ARGV_OFF 24u
#define TP_EXECVEAT_ARGV_OFF 32u
#define TP_SYSCALL_RET_OFF 16u
#define TP_EXIT_GROUP_CODE_OFF 16u

#define TP_SOCK_SKADDR_OFF 8u
#define TP_SOCK_OLDSTATE_OFF 16u
#define TP_SOCK_NEWSTATE_OFF 20u
#define TP_SOCK_SPORT_OFF 24u
#define TP_SOCK_DPORT_OFF 26u
#define TP_SOCK_FAMILY_OFF 28u
#define TP_SOCK_PROTOCOL_OFF 30u
#define TP_SOCK_SADDR_OFF 32u
#define TP_SOCK_DADDR_OFF 36u
#define TP_SOCK_SADDR6_OFF 40u
#define TP_SOCK_DADDR6_OFF 56u

#define TCP_ESTABLISHED 1
#define TCP_SYN_SENT 2
#define TCP_SYN_RECV 3
#define TCP_CLOSE 7

/* ---- 统一 RingBuf 线协议结构（零隐式填充，8 字节对齐） ---- */

struct telem_header {
    u32 kind;
    u32 _pad;
};

struct telem_exec_event {
    u32 kind;
    u32 _pad0;
    u64 cgroup_id;
    u32 pid;
    u32 ppid;
    u32 uid;
    u32 argv_len;
    u32 argv_truncated;
    u16 has_trigger_peer;
    u16 peer_family;
    u16 peer_sport;
    u16 peer_dport;
    u32 _pad1;
    u8 peer_saddr[16];
    u8 peer_daddr[16];
    u8 comm[TELEM_COMM_LEN];
    u8 filename[TELEM_FILE_LEN];
    u8 argv[TELEM_ARGV_BUF];
};

struct telem_exit_event {
    u32 kind;
    u32 _pad0;
    u32 pid;
    s32 code;
    u32 has_code;
    u32 _pad1;
};

struct telem_dup_event {
    u32 kind;
    u32 _pad0;
    u32 pid;
    u32 fd;
};

struct telem_conn_event {
    u32 kind;
    u32 _pad0;
    u64 cgroup_id;
    u32 pid;
    u16 family;
    u16 sport;
    u16 dport;
    u16 conn_kind;
    u32 _pad1;
    u8 saddr[16];
    u8 daddr[16];
};

_Static_assert(sizeof(struct telem_header) == 8, "telem_header size mismatch");
_Static_assert(sizeof(struct telem_exec_event) == 2400, "telem_exec_event size mismatch");
_Static_assert(__builtin_offsetof(struct telem_exec_event, cgroup_id) == 8, "exec cgroup_id");
_Static_assert(__builtin_offsetof(struct telem_exec_event, has_trigger_peer) == 36, "exec peer");
_Static_assert(__builtin_offsetof(struct telem_exec_event, peer_saddr) == 48, "exec peer_saddr");
_Static_assert(__builtin_offsetof(struct telem_exec_event, comm) == 80, "exec comm");
_Static_assert(__builtin_offsetof(struct telem_exec_event, filename) == 96, "exec filename");
_Static_assert(__builtin_offsetof(struct telem_exec_event, argv) == 352, "exec argv");
_Static_assert(sizeof(struct telem_exit_event) == 24, "telem_exit_event size mismatch");
_Static_assert(sizeof(struct telem_dup_event) == 16, "telem_dup_event size mismatch");
_Static_assert(sizeof(struct telem_conn_event) == 64, "telem_conn_event size mismatch");
_Static_assert(__builtin_offsetof(struct telem_conn_event, saddr) == 32, "conn saddr");
_Static_assert(__builtin_offsetof(struct telem_conn_event, daddr) == 48, "conn daddr");

/* ---- 内部状态结构体 ---- */

struct telem_argv {
    u32 len;
    u32 truncated;
    u8 data[TELEM_ARGV_BUF];
};

struct lineage {
    u32 ancestor;
    u32 execed;
};

struct peer_origin {
    u64 ts_ns;
    u16 family;
    u16 sport;
    u16 dport;
    u16 _pad;
    u8 saddr[16];
    u8 daddr[16];
};

struct conn_origin {
    u32 pid;
    u32 _pad;
    u64 cgroup_id;
};

struct udp_key {
    u32 tgid;
    u16 dport;
    u16 family;
    u8 daddr[16];
};

struct udp_pending {
    struct sock *sk;
    u16 family;
    u16 dport;
    u32 _pad;
    u8 daddr[16];
};

struct task_rate_state {
    u64 window_start_ns;
    u32 count;
    u32 _pad;
};

/* ---- 内核 BPF Maps（零 TASK_STORAGE，兼容 4.18/5.4+ BTF 基线） ---- */

/* 统一 2 MiB 遥测环形缓冲 */
struct {
    UINT(type, BPF_MAP_TYPE_RINGBUF);
    UINT(max_entries, 2 * 1024 * 1024);
} TELEMETRY_EVENTS SEC(".maps");

/* Per-CPU 丢弃计数（RingBuf 满或每任务限流丢弃时递增） */
struct {
    UINT(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    UINT(max_entries, 1);
    TYPE(key, u32);
    TYPE(value, u64);
} TELEMETRY_DROPS SEC(".maps");

/* 每任务令牌桶（仅限流 dup 与非 DNS UDP 突发） */
struct {
    UINT(type, BPF_MAP_TYPE_LRU_HASH);
    UINT(max_entries, 16384);
    TYPE(key, u32);
    TYPE(value, struct task_rate_state);
} TASK_RATE SEC(".maps");

/* execve 命令行拼接每 CPU 暂存区 */
struct {
    UINT(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    UINT(max_entries, 1);
    TYPE(key, u32);
    TYPE(value, struct telem_argv);
} ARGV_SCRATCH SEC(".maps");

/* 线程号 -> execve 入口捕获的命令行参数 */
struct {
    UINT(type, BPF_MAP_TYPE_LRU_HASH);
    UINT(max_entries, 8192);
    TYPE(key, u32);
    TYPE(value, struct telem_argv);
} ARGVS SEC(".maps");

/* 子进程号 -> 最近一次 exec 过的祖先进程血缘 */
struct {
    UINT(type, BPF_MAP_TYPE_LRU_HASH);
    UINT(max_entries, 65536);
    TYPE(key, u32);
    TYPE(value, struct lineage);
} PARENTS SEC(".maps");

/* sched_process_fork 中 child_pid 字段偏移（由用户态解析 tracefs format 注入） */
struct {
    UINT(type, BPF_MAP_TYPE_ARRAY);
    UINT(max_entries, 1);
    TYPE(key, u32);
    TYPE(value, u32);
} FORK_LAYOUT SEC(".maps");

/* 进程号 -> sys_enter_exit_group 捕获的退出码 */
struct {
    UINT(type, BPF_MAP_TYPE_LRU_HASH);
    UINT(max_entries, 16384);
    TYPE(key, u32);
    TYPE(value, s32);
} EXIT_CODES SEC(".maps");

/* 进程号 -> 5 秒内最近 accept 的远端对端端点（支撑免登录 Web/服务 RCE 归因） */
struct {
    UINT(type, BPF_MAP_TYPE_LRU_HASH);
    UINT(max_entries, 16384);
    TYPE(key, u32);
    TYPE(value, struct peer_origin);
} LAST_PEER SEC(".maps");

/* socket 指针地址 -> TCP SYN_SENT 发起时的 (pid, cgroup_id) */
struct {
    UINT(type, BPF_MAP_TYPE_LRU_HASH);
    UINT(max_entries, 16384);
    TYPE(key, u64);
    TYPE(value, struct conn_origin);
} CONNECTING SEC(".maps");

/* UDP 出站 60 秒内核去重缓存（DNS 53 端口豁免） */
struct {
    UINT(type, BPF_MAP_TYPE_LRU_HASH);
    UINT(max_entries, 8192);
    TYPE(key, struct udp_key);
    TYPE(value, u64);
} UDP_SEEN SEC(".maps");

/* 未绑定 UDP 套接字（sport == 0）入口至 kretprobe 暂存（兼容 Linux 4.18+，无 TASK_STORAGE 依赖） */
struct {
    UINT(type, BPF_MAP_TYPE_LRU_HASH);
    UINT(max_entries, 8192);
    TYPE(key, u32);
    TYPE(value, struct udp_pending);
} UDP_PENDING SEC(".maps");

/* 标记 kretprobe/udp*_sendmsg 是否已挂载激活（避免老加载器漏报单包未绑定 UDP，同时在已挂载时去重） */
struct {
    UINT(type, BPF_MAP_TYPE_ARRAY);
    UINT(max_entries, 1);
    TYPE(key, u32);
    TYPE(value, u32);
} UDP_RET_ACTIVE SEC(".maps");

/* ---- 内部工具原语 ---- */

ALWAYS_INLINE void record_drop(void)
{
    u32 zero = 0;
    u64 *cnt = bpf_map_lookup_elem(&TELEMETRY_DROPS, &zero);
    if (cnt)
        (*cnt)++;
}

ALWAYS_INLINE int allow_noisy_event(u32 tgid)
{
    u64 now = bpf_ktime_get_ns();
    struct task_rate_state *st = bpf_map_lookup_elem(&TASK_RATE, &tgid);
    if (!st) {
        struct task_rate_state init = {
            .window_start_ns = now,
            .count = 1,
            ._pad = 0,
        };
        bpf_map_update_elem(&TASK_RATE, &tgid, &init, BPF_ANY);
        return 1;
    }
    if (now - st->window_start_ns >= RATE_WINDOW_NS) {
        st->window_start_ns = now;
        st->count = 1;
        return 1;
    }
    if (st->count >= RATE_BURST_LIMIT) {
        record_drop();
        return 0;
    }
    st->count++;
    return 1;
}

ALWAYS_INLINE void zero16(u8 buf[16])
{
    for (u32 i = 0; i < 16; i++)
        buf[i] = 0;
}

ALWAYS_INLINE void copy16(u8 dst[16], const u8 src[16])
{
    for (u32 i = 0; i < 16; i++)
        dst[i] = src[i];
}

ALWAYS_INLINE int ip_nonzero(u16 family, const u8 addr[16])
{
    if (family == XDR_AF_INET)
        return (addr[0] | addr[1] | addr[2] | addr[3]) != 0;
    if (family == XDR_AF_INET6) {
        u8 acc = 0;
        for (u32 i = 0; i < 16; i++)
            acc |= addr[i];
        return acc != 0;
    }
    return 0;
}

/* 当双栈 AF_INET6 连接承载 IPv4-mapped 地址（::ffff:a.b.c.d）时，将对端与本端成对解包为 AF_INET */
ALWAYS_INLINE void unwrap_dualstack_pair(
    u16 *family,
    u8 saddr[16],
    u8 daddr[16],
    const struct sock *sk_fallback)
{
    if (*family != XDR_AF_INET6)
        return;
    int d_mapped = xdr_is_v4_mapped_v6(daddr);
    int s_mapped = xdr_is_v4_mapped_v6(saddr);
    if (!d_mapped && !s_mapped)
        return;

    if (d_mapped) {
        u16 f = XDR_AF_INET6;
        xdr_unwrap_v4_mapped_v6(&f, daddr);
    } else if (sk_fallback) {
        u8 v4d[4] = {0, 0, 0, 0};
        bpf_probe_read_kernel(v4d, 4, &sk_fallback->__sk_common.skc_daddr);
        zero16(daddr);
        daddr[0] = v4d[0];
        daddr[1] = v4d[1];
        daddr[2] = v4d[2];
        daddr[3] = v4d[3];
    }

    if (s_mapped) {
        u16 f = XDR_AF_INET6;
        xdr_unwrap_v4_mapped_v6(&f, saddr);
    } else if (sk_fallback) {
        u8 v4s[4] = {0, 0, 0, 0};
        bpf_probe_read_kernel(v4s, 4, &sk_fallback->__sk_common.skc_rcv_saddr);
        zero16(saddr);
        saddr[0] = v4s[0];
        saddr[1] = v4s[1];
        saddr[2] = v4s[2];
        saddr[3] = v4s[3];
    } else {
        zero16(saddr);
    }
    *family = XDR_AF_INET;
}

/* ---- 1. 进程执行命令行预采集（sys_enter_execve / sys_enter_execveat） ---- */

ALWAYS_INLINE int capture_argv(const void *ctx, u32 argv_offset)
{
    u32 tid = (u32)bpf_get_current_pid_tgid();
    const char *const *argv_ptr = NULL;
    if (bpf_probe_read_kernel(&argv_ptr, sizeof(argv_ptr), (const u8 *)ctx + argv_offset) < 0)
        return 0;
    if (!argv_ptr)
        return 0;

    u32 zero = 0;
    struct telem_argv *a = bpf_map_lookup_elem(&ARGV_SCRATCH, &zero);
    if (!a)
        return 0;

    a->truncated = 0;
    u32 off = 0;

    for (u32 i = 0; i < TELEM_MAX_ARGS; i++) {
        const char *arg = NULL;
        if (bpf_probe_read_user(&arg, sizeof(arg), argv_ptr + i) < 0 || !arg)
            break;
        if (off >= TELEM_ARGV_HALF || i == TELEM_MAX_ARGS - 1) {
            a->truncated = 1;
            break;
        }
        u64 masked_off = (u64)off;
        asm volatile("" : "+r"(masked_off));
        masked_off &= (u64)(TELEM_ARGV_HALF - 1u);
        long n = bpf_probe_read_user_str(&a->data[masked_off], TELEM_ARGV_HALF, arg);
        if (n <= 0)
            break;
        if ((u32)n >= TELEM_ARGV_HALF) {
            a->truncated = 1;
            off += TELEM_ARGV_HALF;
        } else {
            off += (u32)n;
        }
    }

    if (off > TELEM_ARGV_BUF)
        off = TELEM_ARGV_BUF;
    a->len = off;
    bpf_map_update_elem(&ARGVS, &tid, a, BPF_ANY);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int sys_enter_execve(void *ctx)
{
    return capture_argv(ctx, TP_EXECVE_ARGV_OFF);
}

SEC("tracepoint/syscalls/sys_enter_execveat")
int sys_enter_execveat(void *ctx)
{
    return capture_argv(ctx, TP_EXECVEAT_ARGV_OFF);
}

/* ---- 2. 进程血缘与 trigger_peer 继承（sched_process_fork） ---- */

SEC("tracepoint/sched/sched_process_fork")
int sched_process_fork(void *ctx)
{
    u32 zero = 0;
    u32 *child_off_ptr = bpf_map_lookup_elem(&FORK_LAYOUT, &zero);
    if (!child_off_ptr || *child_off_ptr == 0 || *child_off_ptr > 256u)
        return 0;

    u32 child_off = (*child_off_ptr) & 0xffu;
    s32 child_pid = 0;
    if (bpf_probe_read_kernel(&child_pid, sizeof(child_pid), (const u8 *)ctx + child_off) < 0)
        return 0;
    if (child_pid <= 0)
        return 0;

    u32 child = (u32)child_pid;
    u32 parent = (u32)(bpf_get_current_pid_tgid() >> 32);

    u32 ancestor = parent;
    struct lineage *pl = bpf_map_lookup_elem(&PARENTS, &parent);
    if (pl && pl->execed == 0)
        ancestor = pl->ancestor;

    struct lineage child_lin = {
        .ancestor = ancestor,
        .execed = 0,
    };
    bpf_map_update_elem(&PARENTS, &child, &child_lin, BPF_ANY);

    /* 将 5 秒窗口内父进程的 accept 对端端点继承给子进程，覆盖 fork+exec 型 Web/服务 RCE */
    struct peer_origin *p_peer = bpf_map_lookup_elem(&LAST_PEER, &parent);
    if (p_peer) {
        u64 now = bpf_ktime_get_ns();
        if (now - p_peer->ts_ns <= PEER_WINDOW_NS) {
            struct peer_origin copy = *p_peer;
            bpf_map_update_elem(&LAST_PEER, &child, &copy, BPF_ANY);
        }
    }
    return 0;
}

/* ---- 3. 进程执行事件（sched_process_exec，永不限流） ---- */

SEC("tracepoint/sched/sched_process_exec")
int sched_process_exec(void *ctx)
{
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);

    struct telem_exec_event *ev =
        bpf_ringbuf_reserve(&TELEMETRY_EVENTS, sizeof(struct telem_exec_event), 0);
    if (!ev) {
        record_drop();
        return 0;
    }

    ev->kind = TELEM_KIND_EXEC;
    ev->_pad0 = 0;
    ev->cgroup_id = bpf_get_current_cgroup_id();
    ev->pid = tgid;
    ev->ppid = 0;
    ev->uid = (u32)bpf_get_current_uid_gid();
    ev->argv_len = 0;
    ev->argv_truncated = 0;
    ev->has_trigger_peer = 0;
    ev->peer_family = 0;
    ev->peer_sport = 0;
    ev->peer_dport = 0;
    ev->_pad1 = 0;
    zero16(ev->peer_saddr);
    zero16(ev->peer_daddr);
    ev->filename[0] = 0;

    struct lineage *lin = bpf_map_lookup_elem(&PARENTS, &tgid);
    if (lin) {
        ev->ppid = lin->ancestor;
        lin->execed = 1;
    }

    bpf_get_current_comm(ev->comm, sizeof(ev->comm));

    u32 data_loc = 0;
    if (bpf_probe_read_kernel(&data_loc, sizeof(data_loc), (const u8 *)ctx + TP_EXEC_FILENAME_DATA_LOC_OFF) == 0) {
        u32 fname_off = data_loc & 0xfffu;
        bpf_probe_read_kernel_str(ev->filename, TELEM_FILE_LEN, (const u8 *)ctx + fname_off);
    }

    s32 old_pid_s = 0;
    bpf_probe_read_kernel(&old_pid_s, sizeof(old_pid_s), (const u8 *)ctx + TP_EXEC_OLD_PID_OFF);
    u32 old_pid = (old_pid_s > 0) ? (u32)old_pid_s : tgid;
    struct telem_argv *a = bpf_map_lookup_elem(&ARGVS, &old_pid);
    if (a) {
        if (bpf_probe_read_kernel(ev->argv, TELEM_ARGV_BUF, a->data) == 0) {
            ev->argv_len = a->len;
            ev->argv_truncated = a->truncated;
        }
        bpf_map_delete_elem(&ARGVS, &old_pid);
    }

    /* 若当前进程（或其父进程）在 5 秒内 accept 过入站连接，附带 trigger_peer 烙印 */
    struct peer_origin *peer = bpf_map_lookup_elem(&LAST_PEER, &tgid);
    if (peer) {
        u64 now = bpf_ktime_get_ns();
        if (now - peer->ts_ns <= PEER_WINDOW_NS) {
            ev->has_trigger_peer = 1;
            ev->peer_family = peer->family;
            ev->peer_sport = peer->sport;
            ev->peer_dport = peer->dport;
            copy16(ev->peer_saddr, peer->saddr);
            copy16(ev->peer_daddr, peer->daddr);
        }
    }

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

/* ---- 4. 进程退出与退出码（sys_enter_exit_group / sched_process_exit，永不限流） ---- */

SEC("tracepoint/syscalls/sys_enter_exit_group")
int sys_enter_exit_group(void *ctx)
{
    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    s64 code64 = 0;
    if (bpf_probe_read_kernel(&code64, sizeof(code64), (const u8 *)ctx + TP_EXIT_GROUP_CODE_OFF) < 0)
        return 0;
    s32 code = (s32)(code64 & 0xff);
    bpf_map_update_elem(&EXIT_CODES, &tgid, &code, BPF_ANY);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int sched_process_exit(void *ctx)
{
    (void)ctx;
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);
    u32 tid = (u32)pid_tgid;
    if (tid != tgid)
        return 0;

    s32 code = 0;
    u32 has_code = 0;
    s32 *code_ptr = bpf_map_lookup_elem(&EXIT_CODES, &tgid);
    if (code_ptr) {
        code = *code_ptr;
        has_code = 1;
        bpf_map_delete_elem(&EXIT_CODES, &tgid);
    }
    bpf_map_delete_elem(&PARENTS, &tgid);
    bpf_map_delete_elem(&LAST_PEER, &tgid);

    struct telem_exit_event *ev =
        bpf_ringbuf_reserve(&TELEMETRY_EVENTS, sizeof(struct telem_exit_event), 0);
    if (!ev) {
        record_drop();
        return 0;
    }
    ev->kind = TELEM_KIND_EXIT;
    ev->_pad0 = 0;
    ev->pid = tgid;
    ev->code = code;
    ev->has_code = has_code;
    ev->_pad1 = 0;
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

/* ---- 5. 标准输入输出重定向捕获（sys_exit_dup / dup2 / dup3，受每任务令牌桶限流） ---- */

ALWAYS_INLINE int handle_dup_exit(const void *ctx)
{
    s64 ret = -1;
    if (bpf_probe_read_kernel(&ret, sizeof(ret), (const u8 *)ctx + TP_SYSCALL_RET_OFF) < 0)
        return 0;
    if (ret < 0 || ret > 2)
        return 0;

    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    if (!allow_noisy_event(tgid))
        return 0;

    struct telem_dup_event *ev =
        bpf_ringbuf_reserve(&TELEMETRY_EVENTS, sizeof(struct telem_dup_event), 0);
    if (!ev) {
        record_drop();
        return 0;
    }
    ev->kind = TELEM_KIND_DUP;
    ev->_pad0 = 0;
    ev->pid = tgid;
    ev->fd = (u32)ret;
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_dup")
int sys_exit_dup(void *ctx)
{
    return handle_dup_exit(ctx);
}

SEC("tracepoint/syscalls/sys_exit_dup2")
int sys_exit_dup2(void *ctx)
{
    return handle_dup_exit(ctx);
}

SEC("tracepoint/syscalls/sys_exit_dup3")
int sys_exit_dup3(void *ctx)
{
    return handle_dup_exit(ctx);
}

/* ---- 6. TCP 状态机连接捕获（sock:inet_sock_set_state） ---- */

SEC("tracepoint/sock/inet_sock_set_state")
int inet_sock_set_state(void *ctx)
{
    s32 newstate = 0;
    u16 protocol = 0;
    u64 skaddr = 0;

    if (bpf_probe_read_kernel(&newstate, sizeof(newstate), (const u8 *)ctx + TP_SOCK_NEWSTATE_OFF) < 0)
        return 0;
    if (bpf_probe_read_kernel(&protocol, sizeof(protocol), (const u8 *)ctx + TP_SOCK_PROTOCOL_OFF) < 0)
        return 0;
    if (protocol != XDR_IPPROTO_TCP)
        return 0;
    if (bpf_probe_read_kernel(&skaddr, sizeof(skaddr), (const u8 *)ctx + TP_SOCK_SKADDR_OFF) < 0)
        return 0;

    if (newstate == TCP_SYN_SENT) {
        struct conn_origin orig = {
            .pid = (u32)(bpf_get_current_pid_tgid() >> 32),
            ._pad = 0,
            .cgroup_id = bpf_get_current_cgroup_id(),
        };
        bpf_map_update_elem(&CONNECTING, &skaddr, &orig, BPF_ANY);
        return 0;
    }

    if (newstate != TCP_ESTABLISHED && newstate != TCP_CLOSE)
        return 0;

    s32 oldstate = 0;
    if (bpf_probe_read_kernel(&oldstate, sizeof(oldstate), (const u8 *)ctx + TP_SOCK_OLDSTATE_OFF) < 0)
        return 0;

    u32 pid = 0;
    u64 cgroup_id = 0;
    u16 conn_kind = CONN_TCP_OUT;

    if (newstate == TCP_ESTABLISHED && oldstate == TCP_SYN_RECV) {
        conn_kind = CONN_TCP_IN;
    } else {
        struct conn_origin *orig = bpf_map_lookup_elem(&CONNECTING, &skaddr);
        if (!orig)
            return 0;
        pid = orig->pid;
        cgroup_id = orig->cgroup_id;
        bpf_map_delete_elem(&CONNECTING, &skaddr);
        conn_kind = CONN_TCP_OUT;
    }

    u16 family = 0;
    u16 sport = 0;
    u16 dport = 0;
    if (bpf_probe_read_kernel(&family, sizeof(family), (const u8 *)ctx + TP_SOCK_FAMILY_OFF) < 0)
        return 0;
    if (bpf_probe_read_kernel(&sport, sizeof(sport), (const u8 *)ctx + TP_SOCK_SPORT_OFF) < 0)
        return 0;
    if (bpf_probe_read_kernel(&dport, sizeof(dport), (const u8 *)ctx + TP_SOCK_DPORT_OFF) < 0)
        return 0;

    u8 saddr[16];
    u8 daddr[16];
    zero16(saddr);
    zero16(daddr);

    if (family == XDR_AF_INET) {
        bpf_probe_read_kernel(saddr, 4, (const u8 *)ctx + TP_SOCK_SADDR_OFF);
        bpf_probe_read_kernel(daddr, 4, (const u8 *)ctx + TP_SOCK_DADDR_OFF);
    } else if (family == XDR_AF_INET6) {
        bpf_probe_read_kernel(saddr, 16, (const u8 *)ctx + TP_SOCK_SADDR6_OFF);
        bpf_probe_read_kernel(daddr, 16, (const u8 *)ctx + TP_SOCK_DADDR6_OFF);
        unwrap_dualstack_pair(&family, saddr, daddr, NULL);
    } else {
        return 0;
    }

    struct telem_conn_event *ev =
        bpf_ringbuf_reserve(&TELEMETRY_EVENTS, sizeof(struct telem_conn_event), 0);
    if (!ev) {
        record_drop();
        return 0;
    }
    ev->kind = TELEM_KIND_CONN;
    ev->_pad0 = 0;
    ev->cgroup_id = cgroup_id;
    ev->pid = pid;
    ev->family = family;
    ev->sport = sport;
    ev->dport = dport;
    ev->conn_kind = conn_kind;
    ev->_pad1 = 0;
    copy16(ev->saddr, saddr);
    copy16(ev->daddr, daddr);
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

/* ---- 7. 精确服务端入站归因与 RCE 源烙印（kretprobe/inet_csk_accept，永不限流） ---- */

SEC("kretprobe/inet_csk_accept")
int krp_inet_csk_accept(struct pt_regs *ctx)
{
    struct sock *sk = (struct sock *)PT_REGS_RC(ctx);
    if (!sk)
        return 0;

    u16 family = 0;
    u16 sport = 0;
    u16 dport_be = 0;
    if (bpf_probe_read_kernel(&family, sizeof(family), &sk->__sk_common.skc_family) < 0)
        return 0;
    if (family != XDR_AF_INET && family != XDR_AF_INET6)
        return 0;

    bpf_probe_read_kernel(&sport, sizeof(sport), &sk->__sk_common.skc_num);
    bpf_probe_read_kernel(&dport_be, sizeof(dport_be), &sk->__sk_common.skc_dport);
    u16 dport = bpf_ntohs(dport_be);

    u8 saddr[16];
    u8 daddr[16];
    zero16(saddr);
    zero16(daddr);

    if (family == XDR_AF_INET) {
        bpf_probe_read_kernel(saddr, 4, &sk->__sk_common.skc_rcv_saddr);
        bpf_probe_read_kernel(daddr, 4, &sk->__sk_common.skc_daddr);
    } else {
        bpf_probe_read_kernel(saddr, 16, &sk->__sk_common.skc_v6_rcv_saddr);
        bpf_probe_read_kernel(daddr, 16, &sk->__sk_common.skc_v6_daddr);
        unwrap_dualstack_pair(&family, saddr, daddr, sk);
    }

    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    u64 cgroup_id = bpf_get_current_cgroup_id();

    if (ip_nonzero(family, daddr)) {
        struct peer_origin peer = {};
        peer.ts_ns = bpf_ktime_get_ns();
        peer.family = family;
        peer.sport = dport;
        peer.dport = sport;
        copy16(peer.saddr, daddr);
        copy16(peer.daddr, saddr);
        bpf_map_update_elem(&LAST_PEER, &tgid, &peer, BPF_ANY);
    }

    struct telem_conn_event *ev =
        bpf_ringbuf_reserve(&TELEMETRY_EVENTS, sizeof(struct telem_conn_event), 0);
    if (!ev) {
        record_drop();
        return 0;
    }
    ev->kind = TELEM_KIND_CONN;
    ev->_pad0 = 0;
    ev->cgroup_id = cgroup_id;
    ev->pid = tgid;
    ev->family = family;
    ev->sport = sport;
    ev->dport = dport;
    ev->conn_kind = CONN_TCP_ACCEPT;
    ev->_pad1 = 0;
    copy16(ev->saddr, saddr);
    copy16(ev->daddr, daddr);
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

/* ---- 8. UDP 出站捕获（CO-RE kprobe/kretprobe udp_sendmsg & udpv6_sendmsg） ---- */

ALWAYS_INLINE int emit_udp_conn(
    u32 tgid,
    u16 family,
    u16 sport,
    u16 dport,
    const u8 saddr[16],
    const u8 daddr[16])
{
    /* 本机 DNS 服务回包（sport == 53）或无效目标端口跳过 */
    if (dport == 0 || sport == DNS_PORT)
        return 0;

    if (dport != DNS_PORT) {
        /* 未绑定套接字（sport == 0）绝不写入 UDP_SEEN，避免把后续已完成 inet_autobind 的真实源端口静默 60 秒 */
        if (sport != 0) {
            struct udp_key key = {};
            key.tgid = tgid;
            key.dport = dport;
            key.family = family;
            copy16(key.daddr, daddr);

            u64 now = bpf_ktime_get_ns();
            u64 *last = bpf_map_lookup_elem(&UDP_SEEN, &key);
            if (last && (now - *last) < UDP_WINDOW_NS)
                return 0;
            bpf_map_update_elem(&UDP_SEEN, &key, &now, BPF_ANY);
        }

        if (!allow_noisy_event(tgid))
            return 0;
    }

    struct telem_conn_event *ev =
        bpf_ringbuf_reserve(&TELEMETRY_EVENTS, sizeof(struct telem_conn_event), 0);
    if (!ev) {
        record_drop();
        return 0;
    }
    ev->kind = TELEM_KIND_CONN;
    ev->_pad0 = 0;
    ev->cgroup_id = bpf_get_current_cgroup_id();
    ev->pid = tgid;
    ev->family = family;
    ev->sport = sport;
    ev->dport = dport;
    ev->conn_kind = CONN_UDP_OUT;
    ev->_pad1 = 0;
    copy16(ev->saddr, saddr);
    copy16(ev->daddr, daddr);
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

ALWAYS_INLINE int handle_udp_sendmsg(struct pt_regs *ctx, int is_v6_entry)
{
    struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);
    struct msghdr *msg = (struct msghdr *)PT_REGS_PARM2(ctx);
    if (!sk)
        return 0;

    u16 family = 0;
    u16 sport = 0;
    u16 dport_be = 0;
    if (bpf_probe_read_kernel(&family, sizeof(family), &sk->__sk_common.skc_family) < 0)
        return 0;
    if (family != XDR_AF_INET && family != XDR_AF_INET6)
        return 0;

    bpf_probe_read_kernel(&sport, sizeof(sport), &sk->__sk_common.skc_num);
    bpf_probe_read_kernel(&dport_be, sizeof(dport_be), &sk->__sk_common.skc_dport);
    u16 dport = bpf_ntohs(dport_be);

    u8 saddr[16];
    u8 daddr[16];
    zero16(saddr);
    zero16(daddr);

    if (family == XDR_AF_INET) {
        bpf_probe_read_kernel(saddr, 4, &sk->__sk_common.skc_rcv_saddr);
        bpf_probe_read_kernel(daddr, 4, &sk->__sk_common.skc_daddr);
    } else {
        bpf_probe_read_kernel(saddr, 16, &sk->__sk_common.skc_v6_rcv_saddr);
        bpf_probe_read_kernel(daddr, 16, &sk->__sk_common.skc_v6_daddr);
    }

    if (msg) {
        void *msg_name = NULL;
        int msg_namelen = 0;
        bpf_probe_read_kernel(&msg_name, sizeof(msg_name), &msg->msg_name);
        bpf_probe_read_kernel(&msg_namelen, sizeof(msg_namelen), &msg->msg_namelen);
        if (msg_name && msg_namelen >= 4) {
            u16 dst_fam = 0;
            bpf_probe_read_kernel(&dst_fam, sizeof(dst_fam), msg_name);
            if (dst_fam == XDR_AF_INET && msg_namelen >= (int)sizeof(struct sockaddr_in)) {
                struct sockaddr_in sin = {};
                bpf_probe_read_kernel(&sin, sizeof(sin), msg_name);
                dport = bpf_ntohs(sin.sin_port);
                if (family == XDR_AF_INET6) {
                    if (xdr_is_v4_mapped_v6(saddr)) {
                        u16 f = XDR_AF_INET6;
                        xdr_unwrap_v4_mapped_v6(&f, saddr);
                    } else {
                        u8 v4s[4] = {0, 0, 0, 0};
                        bpf_probe_read_kernel(v4s, 4, &sk->__sk_common.skc_rcv_saddr);
                        zero16(saddr);
                        saddr[0] = v4s[0];
                        saddr[1] = v4s[1];
                        saddr[2] = v4s[2];
                        saddr[3] = v4s[3];
                    }
                }
                family = XDR_AF_INET;
                zero16(daddr);
                daddr[0] = sin.sin_addr[0];
                daddr[1] = sin.sin_addr[1];
                daddr[2] = sin.sin_addr[2];
                daddr[3] = sin.sin_addr[3];
            } else if (dst_fam == XDR_AF_INET6 && msg_namelen >= 24) {
                struct sockaddr_in6 sin6 = {};
                bpf_probe_read_kernel(&sin6, 24, msg_name);
                dport = bpf_ntohs(sin6.sin6_port);
                family = XDR_AF_INET6;
                copy16(daddr, sin6.sin6_addr);
            } else {
                return 0;
            }
        }
    }

    unwrap_dualstack_pair(&family, saddr, daddr, sk);

    /* Linux udpv6_sendmsg() 对 IPv4-mapped IPv6（::ffff:a.b.c.d）会尾调用 udp_sendmsg()，
     * 触发 kp_udp_sendmsg；此处直接跳过以避免重复上报 CONN_UDP_OUT 事件。 */
    if (is_v6_entry && family == XDR_AF_INET)
        return 0;

    if (dport == 0 || sport == DNS_PORT)
        return 0;

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid = (u32)(pid_tgid >> 32);

    /* 未绑定套接字（sport == 0）：先暂存目标信息供 kretprobe 在 inet_autobind 后读取真实源端口与源地址 */
    if (sport == 0) {
        u32 tid = (u32)pid_tgid;
        struct udp_pending pend = {
            .sk = sk,
            .family = family,
            .dport = dport,
            ._pad = 0,
        };
        copy16(pend.daddr, daddr);
        bpf_map_update_elem(&UDP_PENDING, &tid, &pend, BPF_ANY);

        u32 zero = 0;
        u32 *ret_active = bpf_map_lookup_elem(&UDP_RET_ACTIVE, &zero);
        if (ret_active && *ret_active != 0)
            return 0;
    }

    return emit_udp_conn(tgid, family, sport, dport, saddr, daddr);
}

ALWAYS_INLINE int handle_udp_sendmsg_ret(struct pt_regs *ctx)
{
    u32 zero = 0;
    u32 *ret_active = bpf_map_lookup_elem(&UDP_RET_ACTIVE, &zero);
    if (ret_active && *ret_active == 0)
        *ret_active = 1u;

    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tid = (u32)pid_tgid;
    struct udp_pending *pend_ptr = bpf_map_lookup_elem(&UDP_PENDING, &tid);
    if (!pend_ptr)
        return 0;

    struct udp_pending pend = *pend_ptr;
    bpf_map_delete_elem(&UDP_PENDING, &tid);

    long rc = (long)PT_REGS_RC(ctx);
    if (rc < 0 || !pend.sk)
        return 0;

    struct sock *sk = pend.sk;
    u16 sk_fam = 0;
    u16 sport = 0;
    bpf_probe_read_kernel(&sk_fam, sizeof(sk_fam), &sk->__sk_common.skc_family);
    bpf_probe_read_kernel(&sport, sizeof(sport), &sk->__sk_common.skc_num);

    u16 family = pend.family;
    u8 saddr[16];
    u8 daddr[16];
    zero16(saddr);
    copy16(daddr, pend.daddr);

    if (family == XDR_AF_INET) {
        if (sk_fam == XDR_AF_INET6) {
            u8 v6s[16];
            zero16(v6s);
            bpf_probe_read_kernel(v6s, 16, &sk->__sk_common.skc_v6_rcv_saddr);
            if (xdr_is_v4_mapped_v6(v6s)) {
                u16 f = XDR_AF_INET6;
                xdr_unwrap_v4_mapped_v6(&f, v6s);
                copy16(saddr, v6s);
            } else {
                bpf_probe_read_kernel(saddr, 4, &sk->__sk_common.skc_rcv_saddr);
            }
        } else {
            bpf_probe_read_kernel(saddr, 4, &sk->__sk_common.skc_rcv_saddr);
        }
    } else if (family == XDR_AF_INET6) {
        bpf_probe_read_kernel(saddr, 16, &sk->__sk_common.skc_v6_rcv_saddr);
        unwrap_dualstack_pair(&family, saddr, daddr, sk);
    } else {
        return 0;
    }

    u32 tgid = (u32)(pid_tgid >> 32);
    return emit_udp_conn(tgid, family, sport, pend.dport, saddr, daddr);
}

SEC("kprobe/udp_sendmsg")
int kp_udp_sendmsg(struct pt_regs *ctx)
{
    return handle_udp_sendmsg(ctx, 0);
}

SEC("kprobe/udpv6_sendmsg")
int kp_udpv6_sendmsg(struct pt_regs *ctx)
{
    return handle_udp_sendmsg(ctx, 1);
}

SEC("kretprobe/udp_sendmsg")
int krp_udp_sendmsg(struct pt_regs *ctx)
{
    return handle_udp_sendmsg_ret(ctx);
}

SEC("kretprobe/udpv6_sendmsg")
int krp_udpv6_sendmsg(struct pt_regs *ctx)
{
    return handle_udp_sendmsg_ret(ctx);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
