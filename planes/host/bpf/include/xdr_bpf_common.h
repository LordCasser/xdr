// SPDX-License-Identifier: Dual BSD/GPL
// XDR 主机防护面共享 freestanding CO-RE BPF 公共头文件。
//
// 零外部 vmlinux.h / libc 依赖，供 H1 遥测组（xdr_telemetry.bpf.c）与 H2 阻断组
// （xdr_lsm.bpf.c）共同复用；仅声明访问所需的最小内核结构投影，由 BTF CO-RE 重定位。

#ifndef XDR_BPF_COMMON_H
#define XDR_BPF_COMMON_H

/* ---- 基础定长标量类型 ---- */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef signed char s8;
typedef signed short s16;
typedef signed int s32;
typedef long long s64;

#ifndef NULL
#define NULL ((void *)0)
#endif

/* ---- 编译器属性与 BTF Map 定义宏 ---- */

#define SEC(name) __attribute__((section(name), used))
#define UINT(name, value) int (*name)[value]
#define TYPE(name, value) value *name
#define ALWAYS_INLINE static __inline __attribute__((always_inline))
#ifndef __noinline
#define __noinline __attribute__((noinline))
#endif
#ifndef __ksym
#define __ksym __attribute__((section(".ksyms")))
#endif
#ifndef __weak
#define __weak __attribute__((weak))
#endif
#define XDR_UNUSED __attribute__((unused))

/* ---- 端序转换原语（同时支持 bpfel 与 bpfeb） ---- */

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
ALWAYS_INLINE u16 bpf_ntohs(u16 x)
{
    return __builtin_bswap16(x);
}
ALWAYS_INLINE u16 bpf_htons(u16 x)
{
    return __builtin_bswap16(x);
}
ALWAYS_INLINE u32 bpf_ntohl(u32 x)
{
    return __builtin_bswap32(x);
}
ALWAYS_INLINE u32 bpf_htonl(u32 x)
{
    return __builtin_bswap32(x);
}
#elif __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
ALWAYS_INLINE u16 bpf_ntohs(u16 x)
{
    return x;
}
ALWAYS_INLINE u16 bpf_htons(u16 x)
{
    return x;
}
ALWAYS_INLINE u32 bpf_ntohl(u32 x)
{
    return x;
}
ALWAYS_INLINE u32 bpf_htonl(u32 x)
{
    return x;
}
#else
#error "Unsupported byte order for BPF target"
#endif

/* ---- BPF Map 类型与标志常量 ---- */

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_LRU_HASH 9
#define BPF_MAP_TYPE_LPM_TRIE 11
#define BPF_MAP_TYPE_RINGBUF 27
#define BPF_MAP_TYPE_TASK_STORAGE 29

#define BPF_ANY 0u
#define BPF_F_NO_PREALLOC 1u
#define BPF_LOCAL_STORAGE_GET_F_CREATE 1u

/* ---- 网络地址族与传输协议常量 ---- */

#define XDR_AF_INET 2u
#define XDR_AF_INET6 10u
#define XDR_SOCK_STREAM 1u
#define XDR_SOCK_DGRAM 2u
#define XDR_IPPROTO_TCP 6u
#define XDR_IPPROTO_UDP 17u

/* ---- CO-RE 最小内核结构投影（preserve_access_index） ---- */

struct qstr {
    const unsigned char *name;
} __attribute__((preserve_access_index));

struct super_block {
    u32 s_dev;
} __attribute__((preserve_access_index));

#define XDR_S_IFMT 0170000u
#define XDR_S_IFDIR 0040000u

struct inode {
    u16 i_mode;
    /* 扁平 CO-RE 字段声明：aya-obj 的 BTF 重定位器会递归穿透目标 vmlinux
     * struct inode 中的匿名 union { const unsigned int i_nlink; unsigned int __i_nlink; }。 */
    u32 __i_nlink;
    u64 i_ino;
    struct super_block *i_sb;
} __attribute__((preserve_access_index));

struct dentry {
    struct dentry *d_parent;
    struct qstr d_name;
    struct inode *d_inode;
} __attribute__((preserve_access_index));

struct path {
    struct dentry *dentry;
} __attribute__((preserve_access_index));

struct file {
    struct path f_path;
    struct inode *f_inode;
    u32 f_flags;
    u32 f_mode;
} __attribute__((preserve_access_index));

struct linux_binprm {
    struct file *file;
    const char *filename;
} __attribute__((preserve_access_index));

struct ns_common {
    unsigned int inum;
} __attribute__((preserve_access_index));

struct mnt_namespace {
    struct ns_common ns;
} __attribute__((preserve_access_index));

struct nsproxy {
    struct mnt_namespace *mnt_ns;
} __attribute__((preserve_access_index));

typedef struct {
    u32 val;
} kuid_t;

struct cred {
    kuid_t uid;
    kuid_t suid;
    kuid_t euid;
    kuid_t fsuid;
} __attribute__((preserve_access_index));

struct mm_struct {
    unsigned long arg_start;
    unsigned long arg_end;
    struct file *exe_file;
} __attribute__((preserve_access_index));

struct task_struct {
    s32 pid;
    s32 tgid;
    u64 start_boottime;
    struct task_struct *real_parent;
    struct task_struct *group_leader;
    struct nsproxy *nsproxy;
    const struct cred *real_cred;
    const struct cred *cred;
    struct mm_struct *mm;
} __attribute__((preserve_access_index));

struct in6_addr {
    union {
        u8 u6_addr8[16];
    } in6_u;
} __attribute__((preserve_access_index));

struct sock_common {
    u32 skc_daddr;
    u32 skc_rcv_saddr;
    u16 skc_dport;
    u16 skc_num;
    u16 skc_family;
    struct in6_addr skc_v6_daddr;
    struct in6_addr skc_v6_rcv_saddr;
} __attribute__((preserve_access_index));

struct sock {
    struct sock_common __sk_common;
    u16 sk_protocol;
} __attribute__((preserve_access_index));

struct socket {
    short type;
    struct sock *sk;
} __attribute__((preserve_access_index));

struct msghdr {
    void *msg_name;
    int msg_namelen;
} __attribute__((preserve_access_index));

struct vm_area_struct {
    struct file *vm_file;
    unsigned long vm_flags;
} __attribute__((preserve_access_index));

/* Linux UAPI union bpf_attr 前 4 字节固定偏移（BPF_*_GET_FD_BY_ID 均位于 offset 0） */
union bpf_attr_min {
    u32 prog_id;
    u32 map_id;
    u32 link_id;
};

struct bpf_map {
    u32 id;
} __attribute__((preserve_access_index));

/* ---- UAPI 套接字地址结构（固定 ABI） ---- */

struct sockaddr {
    u16 sa_family;
};

struct sockaddr_in {
    u16 sin_family;
    u16 sin_port;
    u8 sin_addr[4];
    u8 sin_zero[8];
};

struct sockaddr_in6 {
    u16 sin6_family;
    u16 sin6_port;
    u32 sin6_flowinfo;
    u8 sin6_addr[16];
    u32 sin6_scope_id;
};

/* ---- 架构相关 pt_regs 与参数寄存器提取宏（kprobe / kretprobe 使用） ---- */

#if defined(__TARGET_ARCH_arm64)
struct pt_regs {
    unsigned long regs[31];
    unsigned long sp;
    unsigned long pc;
    unsigned long pstate;
};
#define PT_REGS_PARM1(x) ((x)->regs[0])
#define PT_REGS_PARM2(x) ((x)->regs[1])
#define PT_REGS_PARM3(x) ((x)->regs[2])
#define PT_REGS_RC(x)    ((x)->regs[0])
#else
struct pt_regs {
    unsigned long r15;
    unsigned long r14;
    unsigned long r13;
    unsigned long r12;
    unsigned long rbp;
    unsigned long rbx;
    unsigned long r11;
    unsigned long r10;
    unsigned long r9;
    unsigned long r8;
    unsigned long rax;
    unsigned long rcx;
    unsigned long rdx;
    unsigned long rsi;
    unsigned long rdi;
    unsigned long orig_rax;
    unsigned long rip;
    unsigned long cs;
    unsigned long eflags;
    unsigned long rsp;
    unsigned long ss;
};
#define PT_REGS_PARM1(x) ((x)->rdi)
#define PT_REGS_PARM2(x) ((x)->rsi)
#define PT_REGS_PARM3(x) ((x)->rdx)
#define PT_REGS_RC(x)    ((x)->rax)
#endif

/* ---- BPF Helper 函数指针（严格对应 Linux UAPI enum bpf_func_id） ---- */

static void *(*const bpf_map_lookup_elem)(void *map, const void *key) XDR_UNUSED = (void *)1;
static long (*const bpf_map_update_elem)(void *map, const void *key, const void *value, u64 flags)
    XDR_UNUSED = (void *)2;
static long (*const bpf_map_delete_elem)(void *map, const void *key) XDR_UNUSED = (void *)3;
static u64 (*const bpf_ktime_get_ns)(void) XDR_UNUSED = (void *)5;
static u64 (*const bpf_get_current_pid_tgid)(void) XDR_UNUSED = (void *)14;
static u64 (*const bpf_get_current_uid_gid)(void) XDR_UNUSED = (void *)15;
static long (*const bpf_get_current_comm)(void *buf, u32 size) XDR_UNUSED = (void *)16;
static u64 (*const bpf_get_current_task)(void) XDR_UNUSED = (void *)35;
static u64 (*const bpf_get_current_cgroup_id)(void) XDR_UNUSED = (void *)80;
static long (*const bpf_send_signal)(u32 sig) XDR_UNUSED = (void *)109;
static long (*const bpf_probe_read_user)(void *dst, u32 size, const void *unsafe_ptr) XDR_UNUSED =
    (void *)112;
static long (*const bpf_probe_read_kernel)(void *dst, u32 size, const void *unsafe_ptr) XDR_UNUSED =
    (void *)113;
static long (*const bpf_probe_read_user_str)(void *dst, u32 size, const void *unsafe_ptr)
    XDR_UNUSED = (void *)114;
static long (*const bpf_probe_read_kernel_str)(void *dst, u32 size, const void *unsafe_ptr)
    XDR_UNUSED = (void *)115;
static u64 (*const bpf_ktime_get_boot_ns)(void) XDR_UNUSED = (void *)125;
static long (*const bpf_ringbuf_output)(void *ringbuf, void *data, u64 size, u64 flags) XDR_UNUSED =
    (void *)130;
static void *(*const bpf_ringbuf_reserve)(void *ringbuf, u64 size, u64 flags) XDR_UNUSED =
    (void *)131;
static void (*const bpf_ringbuf_submit)(void *data, u64 flags) XDR_UNUSED = (void *)132;
static void (*const bpf_ringbuf_discard)(void *data, u64 flags) XDR_UNUSED = (void *)133;
static long (*const bpf_d_path)(struct path *path, char *buf, u32 sz) XDR_UNUSED = (void *)147;
static long (*const bpf_copy_from_user)(void *dst, u32 size, const void *user_ptr) XDR_UNUSED =
    (void *)148;
static void *(*const bpf_task_storage_get)(void *map, void *task, void *value, u64 flags)
    XDR_UNUSED = (void *)156;
static long (*const bpf_task_storage_delete)(void *map, void *task) XDR_UNUSED = (void *)157;
static void *(*const bpf_get_current_task_btf)(void) XDR_UNUSED = (void *)158;
static long (*const bpf_loop)(u32 nr_loops, void *callback_fn, void *callback_ctx, u64 flags)
    XDR_UNUSED = (void *)181;
static long (*const bpf_ima_file_hash)(struct file *file, void *dst, u32 size) XDR_UNUSED =
    (void *)193;

/* ---- IPv4-mapped IPv6（::ffff:0:0/96）归一化原语 ---- */

ALWAYS_INLINE int xdr_is_v4_mapped_v6(const u8 addr[16])
{
    for (u32 i = 0; i < 10; i++) {
        if (addr[i] != 0)
            return 0;
    }
    return addr[10] == 0xff && addr[11] == 0xff;
}

ALWAYS_INLINE void xdr_unwrap_v4_mapped_v6(u16 *family, u8 addr[16])
{
    if (*family != XDR_AF_INET6)
        return;
    if (!xdr_is_v4_mapped_v6(addr))
        return;
    addr[0] = addr[12];
    addr[1] = addr[13];
    addr[2] = addr[14];
    addr[3] = addr[15];
    for (u32 i = 4; i < 16; i++)
        addr[i] = 0;
    *family = XDR_AF_INET;
}

#endif /* XDR_BPF_COMMON_H */
