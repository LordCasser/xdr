// SPDX-License-Identifier: Dual BSD/GPL
// XDR H2 强阻断与内核自保护组（Group L，Linux 5.17+ CO-RE BPF-LSM）。
//
// 核心能力：
// 1. 统一承载按文件内容摘要（IMA）应急阻断与声明式多维 Selector + 有状态策略同步阻断；
// 2. 全套零 TOCTOU 业务安全挂点（bprm_check_security / bprm_committed_creds、file_open、
//    inode_unlink、inode_rename、socket_connect、socket_bind、socket_sendmsg、ptrace_access_check、
//    kernel_read_file、file_mprotect、mmap_file、task_fix_setuid）+ 全套探针自保护（task_kill、
//    ptrace、PROTECTED_INODES、lsm/bpf、lsm/bpf_map、lsm/sb_mount、lsm/move_mount）；
// 3. 基于 BPF_MAP_TYPE_TASK_STORAGE（TASK_STATE / TASK_PARENT_BIN / TASK_SCRATCH）+ lsm/task_alloc
//    实现零竞态、多线程共享染色、睡眠安全的每任务状态隔离与放行后身份提交；
// 4. 双槽零空窗切换（SPANS / CLAUSES / NET_SETS LPM_TRIE / PATH_SETS HASH）与 2 MiB RingBuf 审计通道。

#if defined(__has_include)
#if __has_include("xdr_bpf_common.h")
#include "xdr_bpf_common.h"
#else
#include "../include/xdr_bpf_common.h"
#endif
#else
#include "../include/xdr_bpf_common.h"
#endif

/* ---- 共享 ABI 常量（与 crates/xdr-lsm-policy/src/abi.rs 严格对齐） ---- */

#define MAX_CLAUSES_PER_BANK 256u
#define MAX_SCAN_PER_HOOK 32u
#define MAX_HOOK_SLOTS 16u
#define PATH_PATTERN_LEN 128u
#define POSTFIX_MAX_LEN 64u
#define ARGS_PATTERN_LEN 64u
#define ARGS_WINDOW_LEN 256u
#define MAX_NET_SET_ENTRIES 8192u
#define MAX_PATH_SET_ENTRIES 8192u
#define RULE_ID_LEN 32u
#define COMM_LEN 16u

#define HOOK_PROCESS_EXEC 1u
#define HOOK_FILE_OPEN 2u
#define HOOK_FILE_UNLINK 3u
#define HOOK_FILE_RENAME 4u
#define HOOK_SOCKET_CONNECT 5u
#define HOOK_SOCKET_BIND 6u
#define HOOK_PTRACE 7u
#define HOOK_KERNEL_MODULE 8u
#define HOOK_SELF_DEFENSE 9u
#define HOOK_SOCKET_SENDMSG 10u
#define HOOK_MEMORY_EXEC 11u
#define HOOK_CRED_ESCALATE 12u

#define MODE_DISABLED 0u
#define MODE_OBSERVE_ONLY 1u
#define MODE_COMPATIBLE 2u
#define MODE_ENFORCING 3u

#define STR_OP_NONE 0u
#define STR_OP_EXACT 1u
#define STR_OP_NOT_EXACT 2u
#define STR_OP_PREFIX 3u
#define STR_OP_NOT_PREFIX 4u
#define STR_OP_POSTFIX 5u
#define STR_OP_NOT_POSTFIX 6u
#define STR_OP_CONTAINS 7u
#define STR_OP_NOT_CONTAINS 8u

#define SET_OP_NONE 0u
#define SET_OP_IN 1u
#define SET_OP_NOT_IN 2u

#define ACC_READ 1u
#define ACC_WRITE 2u
#define ACC_APPEND 4u
#define ACC_EXEC 8u
#define ACC_UNLINK 16u
#define ACC_RENAME 32u

#define ACT_POST 1u
#define ACT_OVERRIDE 2u
#define ACT_SIGKILL 4u
#define ACT_STATE_SET 8u
#define ACT_STATE_DELETE 16u
#define ACT_FOLLOW_CHILDREN 32u
#define ACT_STRICT_ZERO_TOCTOU 64u
#define ACT_WOULD_BLOCK 0x8000u

#define SD_PROTECT_PROCESS 1u
#define SD_PROTECT_FILES 2u
#define SD_PROTECT_BPF 4u
#define SD_PROTECT_MOUNTS 8u

#define FILTER_ANY 0u
#define FILTER_REQUIRE_TRUE 1u
#define FILTER_REQUIRE_FALSE 2u

#define STATE_OP_NONE 0u
#define STATE_OP_EQUAL 1u
#define STATE_OP_NOT_EQUAL 2u

#define UID_OP_NONE 0u
#define UID_OP_IN_RANGE 1u
#define UID_OP_NOT_IN_RANGE 2u

#define CIDR_OP_NONE 0u
#define CIDR_OP_IN 1u
#define CIDR_OP_NOT_IN 2u

#define AF_INET_VAL 2u
#define AF_INET6_VAL 10u
#define SOCK_STREAM_VAL 1u
#define SOCK_DGRAM_VAL 2u
#define IPPROTO_TCP_VAL 6u
#define IPPROTO_UDP_VAL 17u

#define FMODE_READ_BIT 0x1u
#define FMODE_WRITE_BIT 0x2u
#define FMODE_EXEC_BIT 0x20u
#define O_APPEND_LINUX 0x400u
#define S_ISUID_BIT 04000u
#define S_ISGID_BIT 02000u

#define PROT_WRITE_BIT 0x2u
#define PROT_EXEC_BIT 0x4u
#define VM_WRITE_BIT 0x2u

/* Linux UAPI enum bpf_cmd 常量（按对象 ID 获取句柄的命令） */
#define BPF_CMD_PROG_GET_FD_BY_ID 13
#define BPF_CMD_MAP_GET_FD_BY_ID 14
#define BPF_CMD_LINK_GET_FD_BY_ID 30

/* Linux UAPI enum kernel_read_file_id: READING_MODULE = 2 */
#define READING_MODULE_ID 2u

/* Linux clone(2) CLONE_THREAD 标志位 */
#define CLONE_THREAD 0x00010000UL

#define TP_EXECVE_ARGV_OFF 24u
#define TP_EXECVEAT_ARGV_OFF 32u
#define LSM_ARGS_MAX_SCAN 256u
#define PATH_SCRATCH_LEN 512u
/* 阶段二 mm->arg_start..arg_end 有界扫描上限：512 × 512B = 256 KiB，覆盖完整 MAX_ARG_STRLEN(128 KiB) + 空参数填充 */
#define COMMITTED_ARGS_MAX_CHUNKS 512u

#define AUDIT_RATE_WINDOW_NS 100000000ULL
#define AUDIT_RATE_BURST 128u

#define EPERM_ERR (-1)
#define EACCES_ERR (-13)
#define MAX_LSM_ERRNO (-4095L)
#define SIGKILL_NUM 9u

ALWAYS_INLINE long clamp_lsm_deny(s32 raw_err)
{
    long v = (long)raw_err;
    asm volatile("" : "+r"(v));
    if (v >= 0L || v < MAX_LSM_ERRNO)
        return (long)EPERM_ERR;
    return v;
}

ALWAYS_INLINE long clamp_lsm_ret(long ret)
{
    asm volatile("" : "+r"(ret));
    if (ret >= 0L)
        return 0L;
    if (ret < MAX_LSM_ERRNO)
        return (long)EPERM_ERR;
    return ret;
}

// Linux 6.2+ 睡眠型 lsm.s/* 中访问 BTF_TYPE_SAFE_RCU（如 task->group_leader）所需弱 kfunc；
// Linux 5.17~6.1 无此 kfunc 时由加载器裁剪为静默空分支，非睡眠 lsm/* 挂点永不调用。
extern void bpf_rcu_read_lock(void) __ksym __weak;
extern void bpf_rcu_read_unlock(void) __ksym __weak;

/* ---- 共享 ABI 结构体（零隐式填充，编译期静态断言锁死） ---- */

struct digest {
    u32 algorithm;
    u8 bytes[64];
};

struct probe_result {
    struct digest digest;
    int error;
};

struct kernel_config {
    u32 active_bank;
    u32 protection_mode;
    u64 policy_version;
    u32 agent_tgid;
    u32 self_defense_flags;
    u64 init_mnt_ns;
};

struct hook_span {
    u16 start;
    u16 count;
    u32 _pad;
};

struct protected_inode {
    u64 dev;
    u64 ino;
};

struct proc_state_entry {
    u64 state_val;
    u64 start_boottime;
    u32 has_state;
    u32 follow_children;
    u32 binary_len;
    u32 ppid;
    u32 base_uid;
    u32 args_len;
    u8 binary_path[PATH_PATTERN_LEN];
    u8 args[ARGS_WINDOW_LEN];
};

struct net_set_lpm_key {
    u32 prefixlen;
    u8 set_id_and_family_be[4];
    u8 addr[16];
};

struct path_set_key {
    u32 set_id;
    u32 _pad;
    u8 path[PATH_PATTERN_LEN];
};

struct kernel_clause {
    u32 rule_num;
    u16 hook_id;
    u16 action_flags;
    s32 override_errno;
    u32 access_mask;
    u8 bin_op;
    u8 bin_len;
    u8 parent_bin_op;
    u8 parent_bin_len;
    u8 path_op;
    u8 path_len;
    u8 args_op;
    u8 args_len;
    u8 container_filter;
    u8 suid_filter;
    u8 uid_op;
    u8 state_op;
    u8 net_family;
    u8 net_proto;
    u8 net_cidr_op;
    u8 net_prefix_len;
    u8 net_set_op;
    u8 path_set_op;
    u8 parent_container_filter;
    u8 _pad0;
    u16 net_set_id;
    u16 path_set_id;
    u16 port_min;
    u16 port_max;
    u32 _pad1;
    u32 uid_min;
    u32 uid_max;
    u64 expected_state;
    u64 next_state;
    u8 net_addr[16];
    u8 net_mask[16];
    u8 rule_id[RULE_ID_LEN];
    u8 bin_pat[PATH_PATTERN_LEN];
    u8 parent_bin_pat[PATH_PATTERN_LEN];
    u8 path_pat[PATH_PATTERN_LEN];
    u8 args_pat[ARGS_PATTERN_LEN];
};

struct lsm_audit_event {
    u64 ts_ns;
    u64 policy_version;
    u32 pid;
    u32 ppid;
    u32 uid;
    u16 hook_id;
    u16 action_taken;
    s32 errno_ret;
    u32 access_ops;
    u16 remote_port;
    u8 remote_family;
    u8 in_container;
    u8 remote_addr[16];
    u8 comm[COMM_LEN];
    u8 rule_id[RULE_ID_LEN];
    u8 binary_path[PATH_PATTERN_LEN];
    u8 target_path[PATH_PATTERN_LEN];
};

_Static_assert(sizeof(struct kernel_config) == 32, "kernel_config size mismatch");
_Static_assert(sizeof(struct hook_span) == 8, "hook_span size mismatch");
_Static_assert(sizeof(struct protected_inode) == 16, "protected_inode size mismatch");
_Static_assert(sizeof(struct proc_state_entry) == 424, "proc_state_entry size mismatch");
_Static_assert(__builtin_offsetof(struct proc_state_entry, start_boottime) == 8, "start_boottime");
_Static_assert(__builtin_offsetof(struct proc_state_entry, base_uid) == 32, "base_uid");
_Static_assert(__builtin_offsetof(struct proc_state_entry, args_len) == 36, "args_len");
_Static_assert(__builtin_offsetof(struct proc_state_entry, binary_path) == 40, "binary_path");
_Static_assert(__builtin_offsetof(struct proc_state_entry, args) == 168, "args");
_Static_assert(sizeof(struct net_set_lpm_key) == 24, "net_set_lpm_key size mismatch");
_Static_assert(
    __builtin_offsetof(struct net_set_lpm_key, set_id_and_family_be) == 4,
    "set_id_and_family_be");
_Static_assert(__builtin_offsetof(struct net_set_lpm_key, addr) == 8, "net_set_lpm_key addr");
_Static_assert(sizeof(struct path_set_key) == 136, "path_set_key size mismatch");
_Static_assert(__builtin_offsetof(struct path_set_key, path) == 8, "path_set_key path");
_Static_assert(sizeof(struct kernel_clause) == 584, "kernel_clause size mismatch");
_Static_assert(__builtin_offsetof(struct kernel_clause, args_op) == 22, "clause args_op");
_Static_assert(__builtin_offsetof(struct kernel_clause, net_set_op) == 32, "clause net_set_op");
_Static_assert(
    __builtin_offsetof(struct kernel_clause, parent_container_filter) == 34,
    "clause parent_container_filter");
_Static_assert(__builtin_offsetof(struct kernel_clause, net_set_id) == 36, "clause net_set_id");
_Static_assert(__builtin_offsetof(struct kernel_clause, port_min) == 40, "clause port_min");
_Static_assert(__builtin_offsetof(struct kernel_clause, uid_min) == 48, "clause uid_min");
_Static_assert(__builtin_offsetof(struct kernel_clause, expected_state) == 56, "expected_state");
_Static_assert(__builtin_offsetof(struct kernel_clause, net_addr) == 72, "clause net_addr");
_Static_assert(__builtin_offsetof(struct kernel_clause, rule_id) == 104, "clause rule_id");
_Static_assert(__builtin_offsetof(struct kernel_clause, bin_pat) == 136, "clause bin_pat");
_Static_assert(
    __builtin_offsetof(struct kernel_clause, parent_bin_pat) == 264,
    "clause parent_bin_pat");
_Static_assert(__builtin_offsetof(struct kernel_clause, path_pat) == 392, "clause path_pat");
_Static_assert(__builtin_offsetof(struct kernel_clause, args_pat) == 520, "clause args_pat");
_Static_assert(sizeof(struct lsm_audit_event) == 368, "lsm_audit_event size mismatch");

/* ---- 内部每任务辅助结构体 ---- */

struct parent_bin_entry {
    u32 len;
    u8 parent_in_container;
    u8 has_parent_in_container;
    u16 _pad;
    u8 path[PATH_PATTERN_LEN];
};

struct staged_args {
    u32 len;
    u8 data[ARGS_WINDOW_LEN];
};

struct staged_args_scratch {
    struct staged_args out;
    u8 buf[ARGS_WINDOW_LEN * 2u + 16u];
};

struct audit_rate_state {
    u64 window_start_ns;
    u32 count;
    u32 _pad;
};

/* 存放于 TASK_STORAGE（TASK_SCRATCH），完全睡眠安全且彻底规避 512 字节栈限制 */
struct eval_scratch {
    struct kernel_config cfg_snap;
    u32 pid;
    u32 ppid;
    u32 uid;
    u32 access_ops;
    u8 in_container;
    u8 parent_in_container;
    u8 is_suid;
    u8 remote_family;
    u8 remote_proto;
    u16 remote_port;
    u8 matched_rule;
    u8 state_mutated;
    u32 bin_len;
    u32 parent_bin_len;
    u32 target_len;
    u32 args_len;
    u64 cur_state;
    u32 has_state;
    u32 cur_follow;
    u8 remote_addr[16];
    u8 binary_path[PATH_PATTERN_LEN];
    u8 parent_binary_path[PATH_PATTERN_LEN];
    u8 target_path[PATH_PATTERN_LEN];
    u8 args[ARGS_WINDOW_LEN];
    struct net_set_lpm_key net_set_lookup;
    struct path_set_key path_set_lookup;
    /* 512B 路径与参数读取暂存区（TASK_STORAGE，避免 bpf_d_path 在 128..511B 路径返回 -ENAMETOOLONG） */
    u8 path_scratch[PATH_SCRATCH_LEN];
    /* 16 层逆向 dentry->d_parent 路径拼接暂存区 */
    u8 rev_buf[384];
    u8 seg_buf[64];
};

/* ---- 内核 BPF Maps ---- */

/* 兼容既有按 IMA 内容哈希阻断（execblock_linux.rs 共享） */
struct {
    UINT(type, BPF_MAP_TYPE_HASH);
    UINT(max_entries, 4096);
    TYPE(key, struct digest);
    TYPE(value, u32);
} DENIED SEC(".maps");

struct {
    UINT(type, BPF_MAP_TYPE_ARRAY);
    UINT(max_entries, 1);
    TYPE(key, u32);
    TYPE(value, u32);
} ENABLED SEC(".maps");

struct {
    UINT(type, BPF_MAP_TYPE_HASH);
    UINT(max_entries, 16);
    TYPE(key, u64);
    TYPE(value, struct probe_result);
} PROBE SEC(".maps");

/* 声明式策略全局激活配置与双槽（Bank A / Bank B） */
struct {
    UINT(type, BPF_MAP_TYPE_ARRAY);
    UINT(max_entries, 1);
    TYPE(key, u32);
    TYPE(value, struct kernel_config);
} ACTIVE_CFG SEC(".maps");

struct {
    UINT(type, BPF_MAP_TYPE_ARRAY);
    UINT(max_entries, MAX_HOOK_SLOTS);
    TYPE(key, u32);
    TYPE(value, struct hook_span);
} SPANS_A SEC(".maps");

struct {
    UINT(type, BPF_MAP_TYPE_ARRAY);
    UINT(max_entries, MAX_HOOK_SLOTS);
    TYPE(key, u32);
    TYPE(value, struct hook_span);
} SPANS_B SEC(".maps");

struct {
    UINT(type, BPF_MAP_TYPE_ARRAY);
    UINT(max_entries, MAX_CLAUSES_PER_BANK);
    TYPE(key, u32);
    TYPE(value, struct kernel_clause);
} CLAUSES_A SEC(".maps");

struct {
    UINT(type, BPF_MAP_TYPE_ARRAY);
    UINT(max_entries, MAX_CLAUSES_PER_BANK);
    TYPE(key, u32);
    TYPE(value, struct kernel_clause);
} CLAUSES_B SEC(".maps");

/* 双槽大规模网络 CIDR 集合（LPM_TRIE，必带 BPF_F_NO_PREALLOC） */
struct {
    UINT(type, BPF_MAP_TYPE_LPM_TRIE);
    UINT(max_entries, MAX_NET_SET_ENTRIES);
    UINT(map_flags, BPF_F_NO_PREALLOC);
    TYPE(key, struct net_set_lpm_key);
    TYPE(value, u32);
} NET_SETS_A SEC(".maps");

struct {
    UINT(type, BPF_MAP_TYPE_LPM_TRIE);
    UINT(max_entries, MAX_NET_SET_ENTRIES);
    UINT(map_flags, BPF_F_NO_PREALLOC);
    TYPE(key, struct net_set_lpm_key);
    TYPE(value, u32);
} NET_SETS_B SEC(".maps");

/* 双槽大规模精确路径集合（HASH） */
struct {
    UINT(type, BPF_MAP_TYPE_HASH);
    UINT(max_entries, MAX_PATH_SET_ENTRIES);
    TYPE(key, struct path_set_key);
    TYPE(value, u32);
} PATH_SETS_A SEC(".maps");

struct {
    UINT(type, BPF_MAP_TYPE_HASH);
    UINT(max_entries, MAX_PATH_SET_ENTRIES);
    TYPE(key, struct path_set_key);
    TYPE(value, u32);
} PATH_SETS_B SEC(".maps");

// 每任务本地存储（睡眠型 lsm.s/* 需 Linux 5.17+）：彻底根除 PID 复用与 LRU 驱逐竞态
struct {
    UINT(type, BPF_MAP_TYPE_TASK_STORAGE);
    UINT(map_flags, BPF_F_NO_PREALLOC);
    TYPE(key, int);
    TYPE(value, struct proc_state_entry);
} TASK_STATE SEC(".maps");

/* 每任务父进程二进制路径快照（由 lsm/task_alloc 在可信指针上下文安全写入） */
struct {
    UINT(type, BPF_MAP_TYPE_TASK_STORAGE);
    UINT(map_flags, BPF_F_NO_PREALLOC);
    TYPE(key, int);
    TYPE(value, struct parent_bin_entry);
} TASK_PARENT_BIN SEC(".maps");

/* 每任务睡眠安全评估暂存区（替代 PERCPU_ARRAY，避免睡眠型 LSM 挂点调度覆盖） */
struct {
    UINT(type, BPF_MAP_TYPE_TASK_STORAGE);
    UINT(map_flags, BPF_F_NO_PREALLOC);
    TYPE(key, int);
    TYPE(value, struct eval_scratch);
} TASK_SCRATCH SEC(".maps");

/* 非睡眠 tracepoint（sys_enter_execve/at）向 lsm_bprm_check 桥接 256B 参数窗口（兼容 Linux 5.17~6.12） */
struct {
    UINT(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    UINT(max_entries, 1);
    TYPE(key, u32);
    TYPE(value, struct staged_args_scratch);
} ARGS_STAGE_SCRATCH SEC(".maps");

struct {
    UINT(type, BPF_MAP_TYPE_LRU_HASH);
    UINT(max_entries, 8192);
    TYPE(key, u32);
    TYPE(value, struct staged_args);
} EXEC_ARGS_STAGE SEC(".maps");

/* 探针自保护受保护文件与目录 Inode 清单 */
struct {
    UINT(type, BPF_MAP_TYPE_HASH);
    UINT(max_entries, 1024);
    TYPE(key, struct protected_inode);
    TYPE(value, u32);
} PROTECTED_INODES SEC(".maps");

/* 探针自保护受保护 BPF Map / Link / Prog ID 清单 */
struct {
    UINT(type, BPF_MAP_TYPE_HASH);
    UINT(max_entries, 64);
    TYPE(key, u32);
    TYPE(value, u32);
} PROTECTED_BPF_MAPS SEC(".maps");

struct {
    UINT(type, BPF_MAP_TYPE_HASH);
    UINT(max_entries, 64);
    TYPE(key, u32);
    TYPE(value, u8);
} PROTECTED_BPF_LINKS SEC(".maps");

struct {
    UINT(type, BPF_MAP_TYPE_HASH);
    UINT(max_entries, 64);
    TYPE(key, u32);
    TYPE(value, u8);
} PROTECTED_BPF_PROGS SEC(".maps");

/* 每任务观测审计限流令牌桶（仅限流 observe_only/post 洪峰，绝不丢弃真实阻断/强杀审计） */
struct {
    UINT(type, BPF_MAP_TYPE_LRU_HASH);
    UINT(max_entries, 16384);
    TYPE(key, u32);
    TYPE(value, struct audit_rate_state);
} AUDIT_RATE SEC(".maps");

/* 2 MiB 零拷贝实时阻断与影子审计事件环形缓冲 */
struct {
    UINT(type, BPF_MAP_TYPE_RINGBUF);
    UINT(max_entries, 2 * 1024 * 1024);
} LSM_EVENTS SEC(".maps");

/* ---- 字符串与网络匹配原语 ---- */

#define BPF_MASK_U64(val, mask)               \
    ({                                        \
        u64 __v = (u64)(u32)(val);            \
        asm volatile("" : "+r"(__v));         \
        __v &= (u64)(mask);                   \
        __v;                                  \
    })

ALWAYS_INLINE u32 bounded_strlen(const u8 *buf)
{
    u32 len = 0;
    for (u32 i = 0; i < PATH_PATTERN_LEN; i++) {
        u64 idx = BPF_MASK_U64(i, PATH_PATTERN_LEN - 1u);
        if (buf[idx] == 0)
            break;
        len++;
    }
    return len;
}

struct str_cmp_ctx {
    const u8 *hay;
    const u8 *pat;
    u32 start;
    int mismatch;
};

static long str_cmp_step(u32 i, void *raw_ctx)
{
    struct str_cmp_ctx *ctx = (struct str_cmp_ctx *)raw_ctx;
    if (!ctx || !ctx->hay || !ctx->pat) {
        if (ctx)
            ctx->mismatch = 1;
        return 1;
    }
    u64 hidx = BPF_MASK_U64(ctx->start + i, PATH_PATTERN_LEN - 1u);
    u64 pidx = BPF_MASK_U64(i, PATH_PATTERN_LEN - 1u);
    if (ctx->hay[hidx] != ctx->pat[pidx]) {
        ctx->mismatch = 1;
        return 1;
    }
    return 0;
}

static long args_cmp_step(u32 i, void *raw_ctx)
{
    struct str_cmp_ctx *ctx = (struct str_cmp_ctx *)raw_ctx;
    if (!ctx || !ctx->hay || !ctx->pat) {
        if (ctx)
            ctx->mismatch = 1;
        return 1;
    }
    u64 hidx = BPF_MASK_U64(ctx->start + i, ARGS_WINDOW_LEN - 1u);
    u64 pidx = BPF_MASK_U64(i, ARGS_PATTERN_LEN - 1u);
    if (ctx->hay[hidx] != ctx->pat[pidx]) {
        ctx->mismatch = 1;
        return 1;
    }
    return 0;
}

ALWAYS_INLINE int match_str_raw(
    u8 op,
    const u8 *pat,
    u8 raw_plen,
    const u8 *hay,
    u32 raw_hlen)
{
    u32 plen = raw_plen;
    u32 hlen = raw_hlen;
    if (plen >= PATH_PATTERN_LEN)
        plen = PATH_PATTERN_LEN - 1u;
    if (hlen >= PATH_PATTERN_LEN)
        hlen = PATH_PATTERN_LEN - 1u;

    u32 start = 0;
    if (op == STR_OP_EXACT) {
        if (hlen != plen)
            return 0;
    } else if (op == STR_OP_PREFIX) {
        if (hlen < plen)
            return 0;
    } else if (op == STR_OP_POSTFIX) {
        if (plen > POSTFIX_MAX_LEN)
            plen = POSTFIX_MAX_LEN;
        if (hlen < plen)
            return 0;
        start = hlen - plen;
    } else {
        return 1;
    }

    if (plen == 0)
        return 1;
    struct str_cmp_ctx sctx = {
        .hay = hay,
        .pat = pat,
        .start = start,
        .mismatch = 0,
    };
    bpf_loop(plen, str_cmp_step, &sctx, 0);
    return !sctx.mismatch;
}

static __noinline int match_string(
    u8 op,
    const u8 *pat,
    u8 plen,
    const u8 *hay,
    u32 hlen)
{
    if (op == STR_OP_NONE)
        return 1;
    if (op == STR_OP_NOT_EXACT)
        return !match_str_raw(STR_OP_EXACT, pat, plen, hay, hlen);
    if (op == STR_OP_NOT_PREFIX)
        return !match_str_raw(STR_OP_PREFIX, pat, plen, hay, hlen);
    if (op == STR_OP_NOT_POSTFIX)
        return !match_str_raw(STR_OP_POSTFIX, pat, plen, hay, hlen);
    return match_str_raw(op, pat, plen, hay, hlen);
}

struct args_contains_ctx {
    const u8 *hay;
    const u8 *pat;
    u32 plen;
    u32 limit;
    u32 pos;
    u32 matched_len;
    int matched;
};

static long args_contains_step(u32 step, void *raw_ctx)
{
    (void)step;
    struct args_contains_ctx *ctx = (struct args_contains_ctx *)raw_ctx;
    if (!ctx || !ctx->hay || !ctx->pat)
        return 1;
    if (ctx->pos > ctx->limit)
        return 1;
    u64 hidx = BPF_MASK_U64(ctx->pos + ctx->matched_len, ARGS_WINDOW_LEN - 1u);
    u64 pidx = BPF_MASK_U64(ctx->matched_len, ARGS_PATTERN_LEN - 1u);
    if (ctx->hay[hidx] == ctx->pat[pidx]) {
        ctx->matched_len++;
        if (ctx->matched_len >= ctx->plen) {
            ctx->matched = 1;
            return 1;
        }
        return 0;
    }
    ctx->pos++;
    ctx->matched_len = 0;
    if (ctx->pos > ctx->limit)
        return 1;
    return 0;
}

static __noinline int match_args_raw(
    u8 op,
    const u8 *pat,
    u8 raw_plen,
    const u8 *hay,
    u32 raw_hlen)
{
    u64 plen = raw_plen;
    u64 hlen = raw_hlen;
    if (plen > ARGS_PATTERN_LEN)
        plen = ARGS_PATTERN_LEN;
    if (hlen > ARGS_WINDOW_LEN)
        hlen = ARGS_WINDOW_LEN;
    asm volatile("" : "+r"(plen), "+r"(hlen));
    if (plen > ARGS_PATTERN_LEN || hlen > ARGS_WINDOW_LEN)
        return 0;

    if (op == STR_OP_EXACT || op == STR_OP_PREFIX || op == STR_OP_POSTFIX) {
        u32 start = 0;
        if (op == STR_OP_EXACT) {
            if (hlen != plen)
                return 0;
        } else {
            if (hlen < plen)
                return 0;
            if (op == STR_OP_POSTFIX)
                start = (u32)(hlen - plen);
        }
        if (plen == 0)
            return 1;
        struct str_cmp_ctx actx = {
            .hay = hay,
            .pat = pat,
            .start = start,
            .mismatch = 0,
        };
        bpf_loop((u32)plen, args_cmp_step, &actx, 0);
        return !actx.mismatch;
    }
    if (op == STR_OP_CONTAINS) {
        if (plen == 0 || hlen < plen)
            return 0;
        u32 limit = (u32)(hlen - plen);
        u32 max_steps = (limit + 1u) * (u32)plen;
        if (max_steps > ARGS_WINDOW_LEN * ARGS_PATTERN_LEN)
            max_steps = ARGS_WINDOW_LEN * ARGS_PATTERN_LEN;
        struct args_contains_ctx cctx = {
            .hay = hay,
            .pat = pat,
            .plen = (u32)plen,
            .limit = limit,
            .pos = 0,
            .matched_len = 0,
            .matched = 0,
        };
        bpf_loop(max_steps, args_contains_step, &cctx, 0);
        return cctx.matched;
    }
    return 1;
}

ALWAYS_INLINE int match_args(
    u8 op,
    const u8 *pat,
    u8 plen,
    const u8 *hay,
    u32 hlen)
{
    if (op == STR_OP_NONE)
        return 1;
    if (op == STR_OP_NOT_EXACT)
        return !match_args_raw(STR_OP_EXACT, pat, plen, hay, hlen);
    if (op == STR_OP_NOT_PREFIX)
        return !match_args_raw(STR_OP_PREFIX, pat, plen, hay, hlen);
    if (op == STR_OP_NOT_POSTFIX)
        return !match_args_raw(STR_OP_POSTFIX, pat, plen, hay, hlen);
    if (op == STR_OP_NOT_CONTAINS)
        return !match_args_raw(STR_OP_CONTAINS, pat, plen, hay, hlen);
    return match_args_raw(op, pat, plen, hay, hlen);
}

ALWAYS_INLINE int match_cidr_128(const u8 *ip, const u8 *net_addr, const u8 *net_mask)
{
    for (u32 i = 0; i < 16; i++) {
        if ((ip[i] & net_mask[i]) != (net_addr[i] & net_mask[i]))
            return 0;
    }
    return 1;
}

/* ---- F2: 16 层有界逆向 dentry->d_parent 路径拼接（零内层循环，Verifier 友好） ---- */

static __noinline void reconstruct_dentry_path(struct dentry *dentry, struct eval_scratch *sc)
{
    sc->target_path[0] = 0;
    sc->target_len = 0;
    if (!dentry)
        return;

    u32 pos = 255u;
    sc->rev_buf[255] = 0;
    struct dentry *cur = dentry;

    for (u32 depth = 0; depth < 16u; depth++) {
        if (!cur)
            break;
        struct dentry *parent = NULL;
        bpf_probe_read_kernel(&parent, sizeof(parent), &cur->d_parent);
        if (!parent || parent == cur)
            break;

        const unsigned char *name_ptr = NULL;
        bpf_probe_read_kernel(&name_ptr, sizeof(name_ptr), &cur->d_name.name);
        if (!name_ptr)
            break;

        long slen = bpf_probe_read_kernel_str(sc->seg_buf, 64u, name_ptr);
        if (slen <= 1)
            break;
        u32 clen = (u32)(slen - 1);
        if (clen == 1u && sc->seg_buf[0] == '/')
            break;
        if (clen > 63u)
            clen = 63u;
        if (pos <= 128u + clen)
            break;

        u32 start = pos - clen;
        u32 rel = (start - 128u) & 127u;
        u32 safe_clen = clen & 63u;
        if (safe_clen == 0)
            break;
        bpf_probe_read_kernel(&sc->rev_buf[128u + rel], safe_clen, sc->seg_buf);

        pos = 128u + rel - 1u;
        sc->rev_buf[pos & 255u] = '/';
        if (pos <= 128u)
            break;
        cur = parent;
    }

    if (pos == 255u) {
        const unsigned char *name_ptr = NULL;
        bpf_probe_read_kernel(&name_ptr, sizeof(name_ptr), &dentry->d_name.name);
        if (name_ptr) {
            bpf_probe_read_kernel_str(sc->target_path, PATH_PATTERN_LEN, name_ptr);
            sc->target_len = bounded_strlen(sc->target_path);
            sc->target_path[sc->target_len & (PATH_PATTERN_LEN - 1u)] = 0;
        }
        return;
    }

    u32 out_len = 255u - pos;
    if (out_len >= PATH_PATTERN_LEN)
        out_len = PATH_PATTERN_LEN - 1u;
    u32 safe_pos = pos & 255u;
    bpf_probe_read_kernel(sc->target_path, PATH_PATTERN_LEN - 1u, &sc->rev_buf[safe_pos]);
    sc->target_path[out_len & (PATH_PATTERN_LEN - 1u)] = 0;
    sc->target_len = out_len;
}

ALWAYS_INLINE u32 copy_d_path_to_buf(const u8 *scratch, u8 *dst)
{
    long copied = bpf_probe_read_kernel_str(dst, PATH_PATTERN_LEN, scratch);
    if (copied <= 1) {
        dst[0] = 0;
        return 0;
    }
    u32 len = (u32)(copied - 1);
    if (len >= PATH_PATTERN_LEN)
        len = PATH_PATTERN_LEN - 1u;
    dst[len & (PATH_PATTERN_LEN - 1u)] = 0;
    return len;
}

ALWAYS_INLINE void resolve_task_exe_to_target(struct task_struct *t, struct eval_scratch *sc)
{
    sc->target_path[0] = 0;
    sc->target_len = 0;
    if (!t)
        return;
    struct mm_struct *mm = NULL;
    bpf_probe_read_kernel(&mm, sizeof(mm), &t->mm);
    if (!mm)
        return;
    struct file *exe_file = NULL;
    bpf_probe_read_kernel(&exe_file, sizeof(exe_file), &mm->exe_file);
    if (!exe_file)
        return;
    struct dentry *dentry = NULL;
    bpf_probe_read_kernel(&dentry, sizeof(dentry), &exe_file->f_path.dentry);
    if (!dentry)
        return;
    reconstruct_dentry_path(dentry, sc);
}

/* ---- 每任务上下文初始化（使用 TASK_STORAGE，睡眠安全、多线程共享染色且支持惰性 exe_file 解析） ---- */

/* 单次值快照 ACTIVE_CFG，杜绝钩子执行中途因双槽切换出现 active_bank/protection_mode/policy_version 撕裂 */
ALWAYS_INLINE int load_active_cfg(struct kernel_config *out)
{
    u32 zero = 0;
    const struct kernel_config *ptr = bpf_map_lookup_elem(&ACTIVE_CFG, &zero);
    if (!ptr)
        return 0;
    out->active_bank = *(const volatile u32 *)&ptr->active_bank;
    out->protection_mode = *(const volatile u32 *)&ptr->protection_mode;
    out->policy_version = *(const volatile u64 *)&ptr->policy_version;
    out->agent_tgid = *(const volatile u32 *)&ptr->agent_tgid;
    out->self_defense_flags = *(const volatile u32 *)&ptr->self_defense_flags;
    out->init_mnt_ns = *(const volatile u64 *)&ptr->init_mnt_ns;
    return 1;
}

/* 同线程组（TGID）共享 TASK_STATE：通过 group_leader 统一读写染色状态，fallback 至当前 task */
ALWAYS_INLINE struct task_struct *task_group_leader(struct task_struct *task)
{
    if (!task)
        return NULL;
    struct task_struct *leader = task->group_leader;
    return leader ? leader : task;
}

ALWAYS_INLINE int hook_has_clauses(const struct kernel_config *cfg, u16 hook_id)
{
    u32 hook_key = (u32)hook_id;
    const struct hook_span *span = (cfg->active_bank == 1u)
        ? bpf_map_lookup_elem(&SPANS_B, &hook_key)
        : bpf_map_lookup_elem(&SPANS_A, &hook_key);
    return span && span->count > 0;
}

/* 通过命名 struct ns_common 精确重定位 mnt_namespace->ns.inum 判定任务是否位于容器命名空间 */
ALWAYS_INLINE u8 task_is_in_container(struct task_struct *t, u64 init_mnt_ns)
{
    if (!t || init_mnt_ns == 0)
        return 0;
    struct nsproxy *nsp = NULL;
    bpf_probe_read_kernel(&nsp, sizeof(nsp), &t->nsproxy);
    if (!nsp)
        return 0;
    struct mnt_namespace *mns = NULL;
    bpf_probe_read_kernel(&mns, sizeof(mns), &nsp->mnt_ns);
    if (!mns)
        return 0;
    unsigned int inum = 0;
    bpf_probe_read_kernel(&inum, sizeof(inum), &mns->ns.inum);
    return (inum != 0 && (u64)inum != init_mnt_ns) ? 1u : 0u;
}

ALWAYS_INLINE struct eval_scratch *init_scratch_impl(
    const struct kernel_config *cfg,
    int sleepable)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task)
        return NULL;

    /* TASK_SCRATCH 按每线程（task）隔离，避免同进程多线程并发入钩相互踩踏 */
    struct eval_scratch *sc =
        bpf_task_storage_get(&TASK_SCRATCH, task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (!sc)
        return NULL;

    if (cfg) {
        sc->cfg_snap = *cfg;
    } else {
        sc->cfg_snap.active_bank = 0;
        sc->cfg_snap.protection_mode = MODE_DISABLED;
        sc->cfg_snap.policy_version = 0;
        sc->cfg_snap.agent_tgid = 0;
        sc->cfg_snap.self_defense_flags = 0;
        sc->cfg_snap.init_mnt_ns = 0;
    }

    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    sc->pid = tgid;
    sc->ppid = 0;
    sc->uid = (u32)bpf_get_current_uid_gid();
    sc->access_ops = 0;
    sc->in_container = 0;
    sc->parent_in_container = 0;
    sc->is_suid = 0;
    sc->remote_family = 0;
    sc->remote_proto = 0;
    sc->remote_port = 0;
    sc->matched_rule = 0;
    sc->state_mutated = 0;
    sc->bin_len = 0;
    sc->parent_bin_len = 0;
    sc->target_len = 0;
    sc->args_len = 0;
    sc->cur_state = 0;
    sc->has_state = 0;
    sc->cur_follow = 0;
    sc->binary_path[0] = 0;
    sc->parent_binary_path[0] = 0;
    sc->target_path[0] = 0;
    sc->args[0] = 0;
    for (u32 i = 0; i < 16u; i++)
        sc->remote_addr[i] = 0;

    struct task_struct *parent = NULL;
    bpf_probe_read_kernel(&parent, sizeof(parent), &task->real_parent);
    if (parent) {
        s32 ptgid = 0;
        bpf_probe_read_kernel(&ptgid, sizeof(ptgid), &parent->tgid);
        if (ptgid > 0)
            sc->ppid = (u32)ptgid;
    }

    /* F1 修复：通过命名 struct ns_common 精确重定位 mnt_namespace->ns.inum */
    if (sc->cfg_snap.init_mnt_ns != 0) {
        sc->in_container = task_is_in_container(task, sc->cfg_snap.init_mnt_ns);
    }

    // 睡眠型 lsm.s/* 仅将极短的 group_leader 读取 + TASK_STATE/TASK_PARENT_BIN 访问置于 RCU 读锁内，
    // 严禁在 RCU 读锁内调用任何可睡眠辅助函数或 resolve_task_exe_to_target。
    int need_exe_resolve = 0;
    int has_pbin = 0;
    int has_parent_in_container = 0;
    if (sleepable) {
        if (bpf_rcu_read_lock)
            bpf_rcu_read_lock();
    }
    struct task_struct *leader = task_group_leader(task);
    struct proc_state_entry *st =
        bpf_task_storage_get(&TASK_STATE, leader, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (st) {
        if (st->start_boottime == 0) {
            bpf_probe_read_kernel(
                &st->start_boottime, sizeof(st->start_boottime), &task->start_boottime);
            st->base_uid = sc->uid;
            if (st->ppid == 0)
                st->ppid = sc->ppid;
        }
        if (st->binary_len == 0) {
            need_exe_resolve = 1;
        } else {
            u32 blen = st->binary_len;
            if (blen >= PATH_PATTERN_LEN)
                blen = PATH_PATTERN_LEN - 1u;
            bpf_probe_read_kernel(sc->binary_path, PATH_PATTERN_LEN, st->binary_path);
            sc->binary_path[blen & (PATH_PATTERN_LEN - 1u)] = 0;
            sc->bin_len = blen;
        }
        sc->cur_state = st->state_val;
        sc->has_state = st->has_state;
        sc->cur_follow = st->follow_children;
        if (st->ppid != 0 && sc->ppid == 0)
            sc->ppid = st->ppid;
        if (st->args_len > 0) {
            bpf_probe_read_kernel(sc->args, ARGS_WINDOW_LEN, st->args);
            sc->args_len = st->args_len;
        }
    }

    struct parent_bin_entry *pbin = bpf_task_storage_get(&TASK_PARENT_BIN, task, NULL, 0);
    if (pbin) {
        if (pbin->len > 0) {
            u32 plen = pbin->len;
            if (plen >= PATH_PATTERN_LEN)
                plen = PATH_PATTERN_LEN - 1u;
            bpf_probe_read_kernel(sc->parent_binary_path, PATH_PATTERN_LEN, pbin->path);
            sc->parent_binary_path[plen & (PATH_PATTERN_LEN - 1u)] = 0;
            sc->parent_bin_len = plen;
            has_pbin = 1;
        }
        if (pbin->has_parent_in_container) {
            sc->parent_in_container = pbin->parent_in_container;
            has_parent_in_container = 1;
        }
    }
    if ((!has_pbin || !has_parent_in_container) && leader != task) {
        struct parent_bin_entry *lpbin = bpf_task_storage_get(&TASK_PARENT_BIN, leader, NULL, 0);
        if (lpbin) {
            if (!has_pbin && lpbin->len > 0) {
                u32 plen = lpbin->len;
                if (plen >= PATH_PATTERN_LEN)
                    plen = PATH_PATTERN_LEN - 1u;
                bpf_probe_read_kernel(sc->parent_binary_path, PATH_PATTERN_LEN, lpbin->path);
                sc->parent_binary_path[plen & (PATH_PATTERN_LEN - 1u)] = 0;
                sc->parent_bin_len = plen;
                has_pbin = 1;
            }
            if (!has_parent_in_container && lpbin->has_parent_in_container) {
                sc->parent_in_container = lpbin->parent_in_container;
                has_parent_in_container = 1;
            }
        }
    }
    if (sleepable) {
        if (bpf_rcu_read_unlock)
            bpf_rcu_read_unlock();
    }

    /* 仅当 TASK_PARENT_BIN 尚未记录派生期父容器态快照（BPF 加载前已存在的进程）时，
     * 才回退读取实时 real_parent->nsproxy->mnt_ns->ns.inum，防止双 fork/父退出逃逸 */
    if (!has_parent_in_container && parent && sc->cfg_snap.init_mnt_ns != 0) {
        sc->parent_in_container = task_is_in_container(parent, sc->cfg_snap.init_mnt_ns);
    }

    /* 惰性解析预存常驻守护进程（如 sshd/nginx）的 task->mm->exe_file 并回填缓存（位于 RCU 锁外） */
    if (need_exe_resolve) {
        resolve_task_exe_to_target(task, sc);
        if (sc->target_len > 0) {
            bpf_probe_read_kernel(sc->binary_path, PATH_PATTERN_LEN, sc->target_path);
            sc->bin_len = sc->target_len;
            if (sleepable) {
                if (bpf_rcu_read_lock)
                    bpf_rcu_read_lock();
            }
            struct task_struct *leader2 = task_group_leader(task);
            struct proc_state_entry *st2 = bpf_task_storage_get(
                &TASK_STATE, leader2, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
            if (st2 && st2->binary_len == 0) {
                bpf_probe_read_kernel(st2->binary_path, PATH_PATTERN_LEN, sc->target_path);
                st2->binary_len = sc->target_len;
            }
            if (sleepable) {
                if (bpf_rcu_read_unlock)
                    bpf_rcu_read_unlock();
            }
        }
    }

    if (!has_pbin && parent) {
        /* 父进程为探针挂接前即已存在的守护进程时，惰性解析 parent->mm->exe_file 并缓存（位于 RCU 锁外） */
        resolve_task_exe_to_target(parent, sc);
        if (sc->target_len > 0) {
            bpf_probe_read_kernel(sc->parent_binary_path, PATH_PATTERN_LEN, sc->target_path);
            sc->parent_bin_len = sc->target_len;
            struct parent_bin_entry *dst_pbin = bpf_task_storage_get(
                &TASK_PARENT_BIN, task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
            if (dst_pbin) {
                dst_pbin->len = sc->target_len;
                bpf_probe_read_kernel(dst_pbin->path, PATH_PATTERN_LEN, sc->target_path);
            }
        }
    }

    sc->target_path[0] = 0;
    sc->target_len = 0;
    return sc;
}

ALWAYS_INLINE struct eval_scratch *init_scratch_sleepable(const struct kernel_config *cfg)
{
    return init_scratch_impl(cfg, 1);
}

ALWAYS_INLINE struct eval_scratch *init_scratch_nonsleepable(const struct kernel_config *cfg)
{
    return init_scratch_impl(cfg, 0);
}

/* ---- 审计事件发送与每任务观测限流 ---- */

ALWAYS_INLINE int allow_observe_audit(u32 tgid)
{
    u64 now = bpf_ktime_get_ns();
    struct audit_rate_state *st = bpf_map_lookup_elem(&AUDIT_RATE, &tgid);
    if (!st) {
        struct audit_rate_state init = {
            .window_start_ns = now,
            .count = 1,
            ._pad = 0,
        };
        bpf_map_update_elem(&AUDIT_RATE, &tgid, &init, BPF_ANY);
        return 1;
    }
    if (now - st->window_start_ns >= AUDIT_RATE_WINDOW_NS) {
        st->window_start_ns = now;
        st->count = 1;
        return 1;
    }
    if (st->count >= AUDIT_RATE_BURST)
        return 0;
    st->count++;
    return 1;
}

ALWAYS_INLINE void emit_audit_event(
    const struct kernel_config *cfg,
    const struct eval_scratch *sc,
    u16 hook_id,
    u16 action_taken,
    s32 errno_ret,
    const u8 *rule_id)
{
    /* 绝不限流真实阻断/强杀或自保护审计；仅对 observe_only / post 高频观测洪峰做每任务限流 */
    int is_enforcement =
        ((action_taken & (ACT_OVERRIDE | ACT_SIGKILL)) != 0) &&
        ((action_taken & ACT_WOULD_BLOCK) == 0);
    if (!is_enforcement && hook_id != HOOK_SELF_DEFENSE) {
        if (!allow_observe_audit(sc->pid))
            return;
    }

    struct lsm_audit_event *ev =
        bpf_ringbuf_reserve(&LSM_EVENTS, sizeof(struct lsm_audit_event), 0);
    if (!ev)
        return;

    ev->ts_ns = bpf_ktime_get_ns();
    ev->policy_version = cfg ? cfg->policy_version : 0;
    ev->pid = sc->pid;
    ev->ppid = sc->ppid;
    ev->uid = sc->uid;
    ev->hook_id = hook_id;
    ev->action_taken = action_taken;
    ev->errno_ret = errno_ret;
    ev->access_ops = sc->access_ops;
    ev->remote_port = sc->remote_port;
    ev->remote_family = sc->remote_family;
    ev->in_container = sc->in_container;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    for (u32 i = 0; i < 16u; i++)
        ev->remote_addr[i] = sc->remote_addr[i];
    if (rule_id)
        bpf_probe_read_kernel(ev->rule_id, RULE_ID_LEN, rule_id);
    else
        ev->rule_id[0] = 0;
    bpf_probe_read_kernel(ev->binary_path, PATH_PATTERN_LEN, sc->binary_path);
    bpf_probe_read_kernel(ev->target_path, PATH_PATTERN_LEN, sc->target_path);

    bpf_ringbuf_submit(ev, 0);
}

// ---- 策略子句评估引擎（严禁睡眠型 lsm.s/* 触及 LPM_TRIE NET_SETS_{A,B}，网络匹配仅存在于非睡眠子程序） ----

static __noinline int clause_matches(
    const struct kernel_config *cfg,
    const struct kernel_clause *c,
    struct eval_scratch *sc,
    u16 hook_id)
{
    if (c->access_mask != 0 && (sc->access_ops & c->access_mask) == 0)
        return 0;

    if (c->container_filter == FILTER_REQUIRE_TRUE && !sc->in_container)
        return 0;
    if (c->container_filter == FILTER_REQUIRE_FALSE && sc->in_container)
        return 0;

    if (c->parent_container_filter == FILTER_REQUIRE_TRUE && !sc->parent_in_container)
        return 0;
    if (c->parent_container_filter == FILTER_REQUIRE_FALSE && sc->parent_in_container)
        return 0;

    if (c->suid_filter == FILTER_REQUIRE_TRUE && !sc->is_suid)
        return 0;
    if (c->suid_filter == FILTER_REQUIRE_FALSE && sc->is_suid)
        return 0;

    if (c->uid_op == UID_OP_IN_RANGE) {
        if (sc->uid < c->uid_min || sc->uid > c->uid_max)
            return 0;
    } else if (c->uid_op == UID_OP_NOT_IN_RANGE) {
        if (sc->uid >= c->uid_min && sc->uid <= c->uid_max)
            return 0;
    }

    if (c->state_op == STATE_OP_EQUAL) {
        if (!sc->has_state || sc->cur_state != c->expected_state)
            return 0;
    } else if (c->state_op == STATE_OP_NOT_EQUAL) {
        if (sc->has_state && sc->cur_state == c->expected_state)
            return 0;
    }

    if (!match_string(c->bin_op, c->bin_pat, c->bin_len, sc->binary_path, sc->bin_len))
        return 0;
    if (!match_string(
            c->parent_bin_op,
            c->parent_bin_pat,
            c->parent_bin_len,
            sc->parent_binary_path,
            sc->parent_bin_len))
        return 0;
    if (!match_string(c->path_op, c->path_pat, c->path_len, sc->target_path, sc->target_len))
        return 0;

    if (hook_id == HOOK_PROCESS_EXEC && c->args_op != STR_OP_NONE) {
        if (!match_args(c->args_op, c->args_pat, c->args_len, sc->args, sc->args_len))
            return 0;
    }

    if ((hook_id == HOOK_FILE_OPEN || hook_id == HOOK_FILE_UNLINK ||
         hook_id == HOOK_FILE_RENAME || hook_id == HOOK_PROCESS_EXEC ||
         hook_id == HOOK_KERNEL_MODULE) &&
        c->path_set_op != SET_OP_NONE) {
        sc->path_set_lookup.set_id = (u32)c->path_set_id;
        sc->path_set_lookup._pad = 0;
        __builtin_memset(sc->path_set_lookup.path, 0, PATH_PATTERN_LEN);
        u32 tlen = sc->target_len;
        if (tlen >= PATH_PATTERN_LEN)
            tlen = PATH_PATTERN_LEN - 1u;
        sc->target_path[tlen & (PATH_PATTERN_LEN - 1u)] = 0;
        if (tlen > 0) {
            bpf_probe_read_kernel_str(
                sc->path_set_lookup.path, PATH_PATTERN_LEN, sc->target_path);
            sc->path_set_lookup.path[tlen & (PATH_PATTERN_LEN - 1u)] = 0;
        }
        int in_set = (cfg->active_bank == 1u)
            ? (bpf_map_lookup_elem(&PATH_SETS_B, &sc->path_set_lookup) != NULL)
            : (bpf_map_lookup_elem(&PATH_SETS_A, &sc->path_set_lookup) != NULL);
        if (c->path_set_op == SET_OP_IN && !in_set)
            return 0;
        if (c->path_set_op == SET_OP_NOT_IN && in_set)
            return 0;
    }

    return 1;
}

/* 仅由非睡眠 SEC("lsm/socket_{connect,bind,sendmsg}") 调用，独占 LPM_TRIE NET_SETS_{A,B} 引用 */
static __noinline int clause_matches_net(
    const struct kernel_config *cfg,
    const struct kernel_clause *c,
    struct eval_scratch *sc,
    u16 hook_id)
{
    if (!clause_matches(cfg, c, sc, hook_id))
        return 0;

    if (c->net_proto != 0 && sc->remote_proto != c->net_proto)
        return 0;
    if (c->port_max != 0) {
        if (sc->remote_port < c->port_min || sc->remote_port > c->port_max)
            return 0;
    }
    if (c->net_cidr_op == CIDR_OP_IN) {
        if (c->net_family != 0 && sc->remote_family != c->net_family)
            return 0;
        if (!match_cidr_128(sc->remote_addr, c->net_addr, c->net_mask))
            return 0;
    } else if (c->net_cidr_op == CIDR_OP_NOT_IN) {
        /* 异族地址（如 IPv6 外连命中 IPv4 negateCidrs 白名单）视为不在白名单网段内，防止 IPv6 绕过 */
        if (sc->remote_family == 0)
            return 0;
        if (c->net_family == 0 || sc->remote_family == c->net_family) {
            if (match_cidr_128(sc->remote_addr, c->net_addr, c->net_mask))
                return 0;
        }
    } else if (c->net_family != 0 && sc->remote_family != c->net_family) {
        return 0;
    }
    if (c->net_set_op != SET_OP_NONE) {
        if (sc->remote_family == 0)
            return 0;
        int in_set = 0;
        if (sc->remote_family == AF_INET_VAL || sc->remote_family == AF_INET6_VAL) {
            sc->net_set_lookup.prefixlen =
                (sc->remote_family == AF_INET_VAL) ? 64u : 160u;
            u32 tag = (((u32)c->net_set_id) << 8) | (u32)sc->remote_family;
            sc->net_set_lookup.set_id_and_family_be[0] = (u8)(tag >> 24);
            sc->net_set_lookup.set_id_and_family_be[1] = (u8)(tag >> 16);
            sc->net_set_lookup.set_id_and_family_be[2] = (u8)(tag >> 8);
            sc->net_set_lookup.set_id_and_family_be[3] = (u8)(tag & 0xffu);
            for (u32 i = 0; i < 16u; i++)
                sc->net_set_lookup.addr[i] = sc->remote_addr[i];
            in_set = (cfg->active_bank == 1u)
                ? (bpf_map_lookup_elem(&NET_SETS_B, &sc->net_set_lookup) != NULL)
                : (bpf_map_lookup_elem(&NET_SETS_A, &sc->net_set_lookup) != NULL);
        }
        if (c->net_set_op == SET_OP_IN && !in_set)
            return 0;
        if (c->net_set_op == SET_OP_NOT_IN && in_set)
            return 0;
    }

    return 1;
}

struct eval_loop_ctx {
    const struct kernel_config *cfg;
    struct eval_scratch *sc;
    u32 base;
    u16 hook_id;
    u16 required_action_flags;
    u32 matched_idx;
    int has_match;
};

static long eval_host_clause_step(u32 i, void *raw_ctx)
{
    struct eval_loop_ctx *ectx = (struct eval_loop_ctx *)raw_ctx;
    if (!ectx || !ectx->cfg || !ectx->sc)
        return 1;
    u32 idx = (ectx->base + i) & (MAX_CLAUSES_PER_BANK - 1u);
    const struct kernel_clause *c = (ectx->cfg->active_bank == 1u)
        ? bpf_map_lookup_elem(&CLAUSES_B, &idx)
        : bpf_map_lookup_elem(&CLAUSES_A, &idx);
    if (!c || c->hook_id != ectx->hook_id)
        return 0;
    if (ectx->required_action_flags) {
        if ((c->action_flags & ectx->required_action_flags) != ectx->required_action_flags)
            return 0;
        if ((ectx->required_action_flags & ACT_STRICT_ZERO_TOCTOU) && c->args_op == STR_OP_NONE)
            return 0;
    }
    if (!clause_matches(ectx->cfg, c, ectx->sc, ectx->hook_id))
        return 0;
    ectx->matched_idx = idx;
    ectx->has_match = 1;
    return 1;
}

static long eval_net_clause_step(u32 i, void *raw_ctx)
{
    struct eval_loop_ctx *ectx = (struct eval_loop_ctx *)raw_ctx;
    if (!ectx || !ectx->cfg || !ectx->sc)
        return 1;
    u32 idx = (ectx->base + i) & (MAX_CLAUSES_PER_BANK - 1u);
    const struct kernel_clause *c = (ectx->cfg->active_bank == 1u)
        ? bpf_map_lookup_elem(&CLAUSES_B, &idx)
        : bpf_map_lookup_elem(&CLAUSES_A, &idx);
    if (!c || c->hook_id != ectx->hook_id)
        return 0;
    if (!clause_matches_net(ectx->cfg, c, ectx->sc, ectx->hook_id))
        return 0;
    ectx->matched_idx = idx;
    ectx->has_match = 1;
    return 1;
}

ALWAYS_INLINE long evaluate_hook_impl(
    const struct kernel_config *cfg,
    struct eval_scratch *sc,
    u16 hook_id,
    int is_net,
    int sleepable)
{
    if (!cfg)
        return 0;
    sc->cfg_snap = *cfg;
    const struct kernel_config *cfg_snap = &sc->cfg_snap;

    if (cfg_snap->protection_mode == MODE_DISABLED)
        return 0;
    /* Agent 自身进程永不触发业务规则自锁 */
    if (cfg_snap->agent_tgid != 0 && sc->pid == cfg_snap->agent_tgid)
        return 0;

    u32 hook_key = (u32)hook_id;
    const struct hook_span *span = (cfg_snap->active_bank == 1u)
        ? bpf_map_lookup_elem(&SPANS_B, &hook_key)
        : bpf_map_lookup_elem(&SPANS_A, &hook_key);
    if (!span || span->count == 0)
        return 0;

    u32 count = span->count;
    if (count > MAX_SCAN_PER_HOOK)
        count = MAX_SCAN_PER_HOOK;

    struct eval_loop_ctx ectx = {
        .cfg = cfg_snap,
        .sc = sc,
        .base = span->start,
        .hook_id = hook_id,
        .required_action_flags = 0,
        .matched_idx = 0,
        .has_match = 0,
    };
    if (is_net)
        bpf_loop(count, eval_net_clause_step, &ectx, 0);
    else
        bpf_loop(count, eval_host_clause_step, &ectx, 0);

    if (!ectx.has_match)
        return 0L;

    u32 midx = ectx.matched_idx & (MAX_CLAUSES_PER_BANK - 1u);
    const struct kernel_clause *c = (cfg_snap->active_bank == 1u)
        ? bpf_map_lookup_elem(&CLAUSES_B, &midx)
        : bpf_map_lookup_elem(&CLAUSES_A, &midx);
    if (!c)
        return 0L;

    {
        sc->matched_rule = 1;

        /* 命中规则：先计算新进程状态；非 exec 挂点直接写回线程组共享的 TASK_STATE，exec 挂点由调用方按放行结论提交 */
        if (c->action_flags & (ACT_STATE_SET | ACT_STATE_DELETE | ACT_FOLLOW_CHILDREN)) {
            if (c->action_flags & ACT_STATE_SET) {
                sc->cur_state = c->next_state;
                sc->has_state = 1;
            } else if (c->action_flags & ACT_STATE_DELETE) {
                sc->cur_state = 0;
                sc->has_state = 0;
            }
            if (c->action_flags & ACT_FOLLOW_CHILDREN)
                sc->cur_follow = 1;
            sc->state_mutated = 1;

            if (hook_id != HOOK_PROCESS_EXEC) {
                struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
                if (sleepable) {
                    if (bpf_rcu_read_lock)
                        bpf_rcu_read_lock();
                }
                struct task_struct *leader = task_group_leader(task);
                if (leader) {
                    struct proc_state_entry *st = bpf_task_storage_get(
                        &TASK_STATE, leader, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
                    if (st) {
                        st->state_val = sc->cur_state;
                        st->has_state = sc->has_state;
                        st->follow_children = sc->cur_follow;
                        st->ppid = sc->ppid;
                    }
                }
                if (sleepable) {
                    if (bpf_rcu_read_unlock)
                        bpf_rcu_read_unlock();
                }
            }
        }

        u16 act = c->action_flags;
        long deny_long = clamp_lsm_deny(c->override_errno);
        s32 deny_err = (s32)deny_long;
        int wants_block = (act & (ACT_OVERRIDE | ACT_SIGKILL)) != 0;

        if (!wants_block) {
            if (act & ACT_POST)
                emit_audit_event(cfg_snap, sc, hook_id, ACT_POST, 0, c->rule_id);
            return 0L;
        }

        /* ObserveOnly：记录 would_block 影子审计事件并放行 */
        if (cfg_snap->protection_mode == MODE_OBSERVE_ONLY) {
            emit_audit_event(
                cfg_snap, sc, hook_id, (u16)(act | ACT_WOULD_BLOCK), deny_err, c->rule_id);
            return 0L;
        }

        /* Compatible：同步拒绝本次系统调用，但不发送 SIGKILL 强杀宿主进程 */
        if (cfg_snap->protection_mode == MODE_COMPATIBLE) {
            emit_audit_event(cfg_snap, sc, hook_id, ACT_OVERRIDE, deny_err, c->rule_id);
            return clamp_lsm_ret(deny_long);
        }

        /* Enforcing：完整执行 Override 与可选内核级 SIGKILL */
        if (act & ACT_SIGKILL) {
            bpf_send_signal(SIGKILL_NUM);
            emit_audit_event(
                cfg_snap, sc, hook_id, (u16)(ACT_OVERRIDE | ACT_SIGKILL), deny_err, c->rule_id);
        } else {
            emit_audit_event(cfg_snap, sc, hook_id, ACT_OVERRIDE, deny_err, c->rule_id);
        }
        return clamp_lsm_ret(deny_long);
    }

    return 0L;
}

ALWAYS_INLINE long evaluate_hook_sleepable(
    const struct kernel_config *cfg,
    struct eval_scratch *sc,
    u16 hook_id)
{
    return clamp_lsm_ret(evaluate_hook_impl(cfg, sc, hook_id, 0, 1));
}

ALWAYS_INLINE long evaluate_hook_nonsleepable(
    const struct kernel_config *cfg,
    struct eval_scratch *sc,
    u16 hook_id)
{
    return clamp_lsm_ret(evaluate_hook_impl(cfg, sc, hook_id, 0, 0));
}

ALWAYS_INLINE long evaluate_net_hook(
    const struct kernel_config *cfg,
    struct eval_scratch *sc,
    u16 hook_id)
{
    return clamp_lsm_ret(evaluate_hook_impl(cfg, sc, hook_id, 1, 0));
}

/* ---- 自保护 Inode 命中判定与 Agent VFS 零空窗生命周期维护 ---- */

ALWAYS_INLINE int read_protected_inode_key(struct inode *ino_ptr, struct protected_inode *out_key)
{
    if (!ino_ptr || !out_key)
        return 0;
    u64 ino_num = 0;
    struct super_block *sb = NULL;
    if (bpf_probe_read_kernel(&ino_num, sizeof(ino_num), &ino_ptr->i_ino) < 0)
        return 0;
    if (bpf_probe_read_kernel(&sb, sizeof(sb), &ino_ptr->i_sb) < 0)
        return 0;
    if (!sb || ino_num == 0)
        return 0;
    u32 s_dev = 0;
    if (bpf_probe_read_kernel(&s_dev, sizeof(s_dev), &sb->s_dev) < 0)
        return 0;

    out_key->dev = (u64)s_dev;
    out_key->ino = ino_num;
    return 1;
}

ALWAYS_INLINE int is_inode_in_protected_map(struct inode *ino_ptr)
{
    struct protected_inode key = {};
    if (!read_protected_inode_key(ino_ptr, &key))
        return 0;
    return bpf_map_lookup_elem(&PROTECTED_INODES, &key) != NULL;
}

/* 严格 fail-closed 判定该 inode 是否为非目录且处于最后一处硬链接（__i_nlink <= 1）：
 * 任一 bpf_probe_read_kernel 返回 < 0 立即返回 0，杜绝将读取失败的零值误删目录或硬链接表项。 */
ALWAYS_INLINE int inode_will_be_unlinked_last(struct inode *ino_ptr)
{
    if (!ino_ptr)
        return 0;
    u16 mode = 0;
    u32 nlink = 0;
    if (bpf_probe_read_kernel(&mode, sizeof(mode), &ino_ptr->i_mode) < 0)
        return 0;
    if ((mode & XDR_S_IFMT) == XDR_S_IFDIR)
        return 0;
    if (bpf_probe_read_kernel(&nlink, sizeof(nlink), &ino_ptr->__i_nlink) < 0)
        return 0;
    return nlink <= 1u;
}

/* Agent 自身 unlink 受保护文件时，在 VFS 持锁期且早于文件系统归还 inode 前零窗口摘除旧键。 */
ALWAYS_INLINE void sync_protected_inode_on_agent_unlink(struct inode *ino_ptr)
{
    if (!inode_will_be_unlinked_last(ino_ptr))
        return;
    struct protected_inode key = {};
    if (read_protected_inode_key(ino_ptr, &key))
        bpf_map_delete_elem(&PROTECTED_INODES, &key);
}

/* Agent 自身 rename 原子覆盖受保护文件时：
 * 1. 仅当被覆盖目标 new_ino 已在 PROTECTED_INODES 中时 1 对 1 接力保护新文件 old_ino（绝不塞入普通 Spool .batch）；
 * 2. 优先插入 old_key 保持 0ns 自保护空窗；若因 Map 满（-E2BIG）失败且 new_ino 可安全释放，先删 new_key 腾槽后立即重试；
 * 3. 若 new_ino 非目录且 __i_nlink <= 1（保留自升级 hard_link .prev 的 __i_nlink == 2），立即摘除旧 new_key 防同分区复用误杀。 */
ALWAYS_INLINE void sync_protected_inode_on_agent_rename(struct inode *old_ino, struct inode *new_ino)
{
    if (!new_ino || new_ino == old_ino)
        return;
    struct protected_inode new_key = {};
    if (!read_protected_inode_key(new_ino, &new_key))
        return;
    if (bpf_map_lookup_elem(&PROTECTED_INODES, &new_key) == NULL)
        return;

    int can_delete_old = inode_will_be_unlinked_last(new_ino);
    int deleted_old = 0;
    if (old_ino) {
        struct protected_inode old_key = {};
        if (read_protected_inode_key(old_ino, &old_key)) {
            u32 one = 1u;
            long ins = bpf_map_update_elem(&PROTECTED_INODES, &old_key, &one, BPF_ANY);
            if (ins < 0 && can_delete_old) {
                bpf_map_delete_elem(&PROTECTED_INODES, &new_key);
                deleted_old = 1;
                bpf_map_update_elem(&PROTECTED_INODES, &old_key, &one, BPF_ANY);
            }
        }
    }
    if (can_delete_old && !deleted_old)
        bpf_map_delete_elem(&PROTECTED_INODES, &new_key);
}

ALWAYS_INLINE long check_inode_protected(
    const struct kernel_config *cfg,
    struct eval_scratch *sc,
    struct inode *ino_ptr)
{
    static const u8 SELF_RULE[RULE_ID_LEN] = "__self_defense_inode__";
    if (!cfg || cfg->protection_mode != MODE_ENFORCING)
        return 0L;
    if (!(cfg->self_defense_flags & SD_PROTECT_FILES) || !ino_ptr)
        return 0L;
    if (cfg->agent_tgid != 0 && sc->pid == cfg->agent_tgid)
        return 0L;

    if (is_inode_in_protected_map(ino_ptr)) {
        emit_audit_event(cfg, sc, HOOK_SELF_DEFENSE, ACT_OVERRIDE, EPERM_ERR, SELF_RULE);
        return (long)EPERM_ERR;
    }
    return 0L;
}

/* ---- 1. IMA 哈希探测（兼容 BLOCK_EXECUTION 内容阻断） ---- */

SEC("lsm.s/file_ioctl")
long probe_hash(u64 *ctx)
{
    long previous = (long)(s32)ctx[3];
    if (previous != 0L)
        return clamp_lsm_ret(previous);
    u64 tid = bpf_get_current_pid_tgid();
    struct probe_result *result = bpf_map_lookup_elem(&PROBE, &tid);
    if (!result)
        return 0L;
    struct digest digest = {};
    long algorithm = bpf_ima_file_hash((struct file *)ctx[0], digest.bytes, sizeof(digest.bytes));
    result->error = algorithm < 0 ? (int)algorithm : 0;
    digest.algorithm = algorithm < 0 ? 0 : (u32)algorithm;
    result->digest = digest;
    return 0L;
}

/* ---- 2. 任务派生血缘与染色状态克隆（lsm/task_alloc，支持 CLONE_THREAD 线程组共享） ---- */

SEC("lsm/task_alloc")
long lsm_task_alloc(u64 *ctx)
{
    long previous = (long)(s32)ctx[2];
    if (previous != 0L)
        return clamp_lsm_ret(previous);

    struct task_struct *child = (struct task_struct *)ctx[0];
    unsigned long clone_flags = (unsigned long)ctx[1];
    struct task_struct *parent = (struct task_struct *)bpf_get_current_task_btf();
    if (!child || !parent)
        return 0L;

    int is_thread = (clone_flags & CLONE_THREAD) != 0;
    struct task_struct *parent_leader = task_group_leader(parent);

    struct proc_state_entry *pst = bpf_task_storage_get(&TASK_STATE, parent_leader, NULL, 0);
    if (!pst && parent_leader != parent)
        pst = bpf_task_storage_get(&TASK_STATE, parent, NULL, 0);

    if (pst) {
        struct proc_state_entry *cst =
            bpf_task_storage_get(&TASK_STATE, child, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
        if (cst) {
            u32 parent_tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
            cst->ppid = is_thread ? pst->ppid : parent_tgid;
            cst->base_uid = pst->base_uid;
            cst->binary_len = pst->binary_len;
            bpf_probe_read_kernel(cst->binary_path, PATH_PATTERN_LEN, pst->binary_path);
            if (is_thread || pst->follow_children) {
                cst->state_val = pst->state_val;
                cst->has_state = pst->has_state;
                cst->follow_children = pst->follow_children;
            } else {
                cst->state_val = 0;
                cst->has_state = 0;
                cst->follow_children = 0;
            }
            cst->args_len = 0;
            cst->args[0] = 0;
            bpf_probe_read_kernel(
                &cst->start_boottime, sizeof(cst->start_boottime), &child->start_boottime);
        }
    }

    struct kernel_config cfg_snap = {};
    int has_init_mnt_ns = load_active_cfg(&cfg_snap) && cfg_snap.init_mnt_ns != 0;

    if (is_thread) {
        /* 线程创建：复制父线程所属进程的 TASK_PARENT_BIN，确保 matchParentBinaries 与 parentInContainer 跨线程一致 */
        struct parent_bin_entry *ppbin =
            bpf_task_storage_get(&TASK_PARENT_BIN, parent_leader, NULL, 0);
        if ((!ppbin || (ppbin->len == 0 && !ppbin->has_parent_in_container)) &&
            parent_leader != parent)
            ppbin = bpf_task_storage_get(&TASK_PARENT_BIN, parent, NULL, 0);
        if (ppbin && (ppbin->len > 0 || ppbin->has_parent_in_container)) {
            struct parent_bin_entry *cpbin =
                bpf_task_storage_get(&TASK_PARENT_BIN, child, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
            if (cpbin) {
                cpbin->len = ppbin->len;
                if (ppbin->len > 0)
                    bpf_probe_read_kernel(cpbin->path, PATH_PATTERN_LEN, ppbin->path);
                else
                    cpbin->path[0] = 0;
                cpbin->parent_in_container = ppbin->parent_in_container;
                cpbin->has_parent_in_container = ppbin->has_parent_in_container;
                cpbin->_pad = 0;
            }
        }
    } else {
        /* 进程派生：在父进程存活上下文直接快照父二进制路径与父进程容器态（抗双 fork/父退出逃逸） */
        int has_pbin_path = pst && pst->binary_len > 0;
        if (has_pbin_path || has_init_mnt_ns) {
            struct parent_bin_entry *pbin =
                bpf_task_storage_get(&TASK_PARENT_BIN, child, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
            if (pbin) {
                if (has_pbin_path) {
                    pbin->len = pst->binary_len;
                    bpf_probe_read_kernel(pbin->path, PATH_PATTERN_LEN, pst->binary_path);
                } else {
                    pbin->len = 0;
                    pbin->path[0] = 0;
                }
                if (has_init_mnt_ns) {
                    pbin->parent_in_container = task_is_in_container(parent, cfg_snap.init_mnt_ns);
                    pbin->has_parent_in_container = 1;
                } else {
                    pbin->parent_in_container = 0;
                    pbin->has_parent_in_container = 0;
                }
                pbin->_pad = 0;
            }
        }
    }
    return 0L;
}

/* ---- 3. 双阶 matchArgs 阶段一：execve 入口参数暂存（跳过 argv[0] 与空参数，bpf_loop 覆盖至多 256 个 argv 指针） ---- */

struct stage_args_loop_ctx {
    const char *const *argv_ptr;
    struct staged_args_scratch *scratch;
    u32 off;
};

static long stage_exec_args_step(u32 idx, void *raw_ctx)
{
    struct stage_args_loop_ctx *actx = (struct stage_args_loop_ctx *)raw_ctx;
    if (!actx || !actx->argv_ptr || !actx->scratch)
        return 1;
    if (actx->off >= ARGS_WINDOW_LEN)
        return 1;

    /* 跳过攻击者可控的 argv[0]，依次扫描 argv[1..LSM_ARGS_MAX_SCAN] */
    const char *arg = NULL;
    if (bpf_probe_read_user(&arg, sizeof(arg), actx->argv_ptr + (idx + 1u)) < 0 || !arg)
        return 1;

    u32 off = actx->off;
    u64 safe_off = BPF_MASK_U64(off, ARGS_WINDOW_LEN - 1u);
    if (off > 0) {
        /* 空参数 "" 跳过且不消耗有效载荷位置，不写入多余空格 */
        actx->scratch->buf[safe_off] = ' ';
        long n = bpf_probe_read_user_str(
            &actx->scratch->buf[safe_off + 1u], ARGS_WINDOW_LEN + 1u, arg);
        if (n < 0)
            return 1;
        if (n <= 1)
            return 0;
        u32 chunk = (u32)(n - 1);
        if (chunk > ARGS_WINDOW_LEN)
            chunk = ARGS_WINDOW_LEN;
        off += 1u + chunk;
    } else {
        long n = bpf_probe_read_user_str(&actx->scratch->buf[0], ARGS_WINDOW_LEN + 1u, arg);
        if (n < 0)
            return 1;
        if (n <= 1)
            return 0;
        u32 chunk = (u32)(n - 1);
        if (chunk > ARGS_WINDOW_LEN)
            chunk = ARGS_WINDOW_LEN;
        off += chunk;
    }
    actx->off = off;
    return (off >= ARGS_WINDOW_LEN) ? 1 : 0;
}

ALWAYS_INLINE int stage_exec_args(const void *ctx, u32 argv_offset)
{
    struct kernel_config cfg_snap = {};
    if (!load_active_cfg(&cfg_snap) || cfg_snap.protection_mode == MODE_DISABLED)
        return 0;
    if (!hook_has_clauses(&cfg_snap, HOOK_PROCESS_EXEC))
        return 0;

    const char *const *argv_ptr = NULL;
    if (bpf_probe_read_kernel(&argv_ptr, sizeof(argv_ptr), (const u8 *)ctx + argv_offset) < 0)
        return 0;
    if (!argv_ptr)
        return 0;

    u32 zero = 0;
    struct staged_args_scratch *scratch = bpf_map_lookup_elem(&ARGS_STAGE_SCRATCH, &zero);
    if (!scratch)
        return 0;

    /* 跳过攻击者可控的 argv[0]，先确认 argv[0] 有效以防空 argv 越界读取 */
    const char *arg0 = NULL;
    if (bpf_probe_read_user(&arg0, sizeof(arg0), argv_ptr) < 0 || !arg0) {
        scratch->out.len = 0;
        scratch->out.data[0] = 0;
        u32 tid = (u32)bpf_get_current_pid_tgid();
        bpf_map_update_elem(&EXEC_ARGS_STAGE, &tid, &scratch->out, BPF_ANY);
        return 0;
    }

    struct stage_args_loop_ctx actx = {
        .argv_ptr = argv_ptr,
        .scratch = scratch,
        .off = 0,
    };
    bpf_loop(LSM_ARGS_MAX_SCAN, stage_exec_args_step, &actx, 0);

    u32 off = actx.off;
    if (off > ARGS_WINDOW_LEN)
        off = ARGS_WINDOW_LEN;
    scratch->out.len = off;
    if (off > 0)
        bpf_probe_read_kernel(scratch->out.data, ARGS_WINDOW_LEN, scratch->buf);
    else
        scratch->out.data[0] = 0;

    u32 tid = (u32)bpf_get_current_pid_tgid();
    bpf_map_update_elem(&EXEC_ARGS_STAGE, &tid, &scratch->out, BPF_ANY);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int lsm_enter_execve(void *ctx)
{
    return stage_exec_args(ctx, TP_EXECVE_ARGV_OFF);
}

SEC("tracepoint/syscalls/sys_enter_execveat")
int lsm_enter_execveat(void *ctx)
{
    return stage_exec_args(ctx, TP_EXECVEAT_ARGV_OFF);
}

/* ---- 4. 进程执行安全检查点（bprm_check_security：IMA + 声明式策略 + F3 放行后提交身份） ---- */

ALWAYS_INLINE void commit_proc_exec_state(
    struct task_struct *dst_task,
    const struct eval_scratch *sc,
    struct task_struct *src_task)
{
    struct proc_state_entry *st =
        bpf_task_storage_get(&TASK_STATE, dst_task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (!st)
        return;
    st->ppid = sc->ppid;
    st->base_uid = sc->uid;
    st->state_val = sc->cur_state;
    st->has_state = sc->has_state;
    st->follow_children = sc->cur_follow;
    st->binary_len = sc->bin_len;
    bpf_probe_read_kernel(st->binary_path, PATH_PATTERN_LEN, sc->binary_path);
    st->args_len = sc->args_len;
    bpf_probe_read_kernel(st->args, ARGS_WINDOW_LEN, sc->args);
    bpf_probe_read_kernel(
        &st->start_boottime, sizeof(st->start_boottime), &src_task->start_boottime);
}

SEC("lsm.s/bprm_check_security")
long lsm_bprm_check(u64 *ctx)
{
    long previous = (long)(s32)ctx[1];
    if (previous != 0L)
        return clamp_lsm_ret(previous);

    struct linux_binprm *bprm = (struct linux_binprm *)ctx[0];
    if (!bprm)
        return 0L;

    /* 4.1 应急按文件内容摘要阻断优先执行 */
    u32 zero = 0;
    u32 *ima_enabled = bpf_map_lookup_elem(&ENABLED, &zero);
    if (ima_enabled && *ima_enabled) {
        struct digest digest = {};
        long algorithm = bpf_ima_file_hash(bprm->file, digest.bytes, sizeof(digest.bytes));
        if (algorithm < 0)
            return (long)EACCES_ERR;
        digest.algorithm = (u32)algorithm;
        if (bpf_map_lookup_elem(&DENIED, &digest))
            return (long)EACCES_ERR;
    }

    struct kernel_config cfg_snap = {};
    int has_cfg = load_active_cfg(&cfg_snap);
    struct eval_scratch *sc = init_scratch_sleepable(has_cfg ? &cfg_snap : NULL);
    if (!sc)
        return 0L;

    sc->access_ops = ACC_EXEC;
    sc->bin_len = 0;
    sc->binary_path[0] = 0;

    struct file *f = bprm->file;
    if (f) {
        long n = bpf_d_path(&f->f_path, (char *)sc->path_scratch, PATH_SCRATCH_LEN);
        if (n > 1) {
            sc->bin_len = copy_d_path_to_buf(sc->path_scratch, sc->binary_path);
        } else {
            /* bpf_d_path 失败时回退至内核真实 dentry 路径重建，绝不轻信攻击者可控相对 bprm->filename */
            struct dentry *dentry = NULL;
            bpf_probe_read_kernel(&dentry, sizeof(dentry), &f->f_path.dentry);
            reconstruct_dentry_path(dentry, sc);
            if (sc->target_len > 0) {
                bpf_probe_read_kernel(sc->binary_path, PATH_PATTERN_LEN, sc->target_path);
                sc->bin_len = sc->target_len;
            }
        }
        struct inode *ino = NULL;
        bpf_probe_read_kernel(&ino, sizeof(ino), &f->f_inode);
        if (ino) {
            u16 mode = 0;
            bpf_probe_read_kernel(&mode, sizeof(mode), &ino->i_mode);
            if (mode & (S_ISUID_BIT | S_ISGID_BIT))
                sc->is_suid = 1;
        }
    } else {
        const char *fname = NULL;
        bpf_probe_read_kernel(&fname, sizeof(fname), &bprm->filename);
        if (fname) {
            bpf_probe_read_kernel_str(sc->binary_path, PATH_PATTERN_LEN, fname);
            sc->bin_len = bounded_strlen(sc->binary_path);
        }
    }
    bpf_probe_read_kernel(sc->target_path, PATH_PATTERN_LEN, sc->binary_path);
    sc->target_len = sc->bin_len;
    if (sc->target_len >= PATH_PATTERN_LEN)
        sc->target_len = PATH_PATTERN_LEN - 1u;
    sc->target_path[sc->target_len & (PATH_PATTERN_LEN - 1u)] = 0;

    /* 取走阶段一暂存的命令行参数窗口（存在则覆盖 sc->args） */
    sc->args_len = 0;
    sc->args[0] = 0;
    u32 tid = (u32)bpf_get_current_pid_tgid();
    struct staged_args *sa = bpf_map_lookup_elem(&EXEC_ARGS_STAGE, &tid);
    if (sa) {
        u32 alen = sa->len;
        if (alen > ARGS_WINDOW_LEN)
            alen = ARGS_WINDOW_LEN;
        bpf_probe_read_kernel(sc->args, ARGS_WINDOW_LEN, sa->data);
        sc->args_len = alen;
        bpf_map_delete_elem(&EXEC_ARGS_STAGE, &tid);
    }

    long ret = has_cfg ? evaluate_hook_sleepable(&cfg_snap, sc, HOOK_PROCESS_EXEC) : 0L;

    /* F3 修复：仅当策略评估放行（ret == 0）后才将候选 binary_path 与 base_uid 提交至 TASK_STATE；
     * 若多线程下由非主线程调用 execve，de_thread() 后当前 task 将成为新 group_leader，因此同步写回 task 与 leader。 */
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (task) {
        if (ret == 0L) {
            commit_proc_exec_state(task, sc, task);
            if (bpf_rcu_read_lock)
                bpf_rcu_read_lock();
            struct task_struct *leader = task_group_leader(task);
            if (leader && leader != task)
                commit_proc_exec_state(leader, sc, task);
            if (bpf_rcu_read_unlock)
                bpf_rcu_read_unlock();
        } else if (sc->state_mutated) {
            if (bpf_rcu_read_lock)
                bpf_rcu_read_lock();
            struct task_struct *leader = task_group_leader(task);
            if (leader) {
                struct proc_state_entry *st =
                    bpf_task_storage_get(&TASK_STATE, leader, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
                if (st) {
                    st->state_val = sc->cur_state;
                    st->has_state = sc->has_state;
                    st->follow_children = sc->cur_follow;
                }
            }
            if (bpf_rcu_read_unlock)
                bpf_rcu_read_unlock();
        }
    }

    return clamp_lsm_ret(ret);
}

/* ---- 5. 双阶 matchArgs 阶段二：bprm_committed_creds 零 TOCTOU 复核 ---- */

struct committed_args_ctx {
    struct eval_scratch *sc;
    unsigned long arg_start;
    unsigned long total_len;
    unsigned long offset;
    u32 out_len;
    u8 phase; /* 0 = 寻找 argv[0] 结尾 NUL，1 = 跳过连续空参数 ""，2 = 收集 argv[1..] 窗口 */
    u8 need_space;
    u8 done;
    u8 _pad;
};

struct committed_args_byte_ctx {
    struct eval_scratch *sc;
    u32 chunk_len;
    u32 out_len;
    u8 phase;
    u8 need_space;
    u8 done;
    u8 _pad;
};

static long extract_committed_args_byte_step(u32 i, void *raw_ctx)
{
    struct committed_args_byte_ctx *bctx = (struct committed_args_byte_ctx *)raw_ctx;
    if (!bctx || !bctx->sc || bctx->done || i >= bctx->chunk_len)
        return 1;

    u8 ch = bctx->sc->path_scratch[BPF_MASK_U64(i, PATH_SCRATCH_LEN - 1u)];
    if (bctx->phase == 0u) {
        if (ch == 0)
            bctx->phase = 1u;
        return 0;
    }
    if (bctx->phase == 1u) {
        if (ch == 0)
            return 0;
        bctx->phase = 2u;
    }
    if (ch == 0) {
        if (bctx->out_len > 0)
            bctx->need_space = 1u;
        return 0;
    }
    if (bctx->need_space) {
        if (bctx->out_len >= ARGS_WINDOW_LEN) {
            bctx->done = 1u;
            return 1;
        }
        bctx->sc->args[BPF_MASK_U64(bctx->out_len, ARGS_WINDOW_LEN - 1u)] = ' ';
        bctx->out_len++;
        bctx->need_space = 0u;
    }
    if (bctx->out_len >= ARGS_WINDOW_LEN) {
        bctx->done = 1u;
        return 1;
    }
    bctx->sc->args[BPF_MASK_U64(bctx->out_len, ARGS_WINDOW_LEN - 1u)] = ch;
    bctx->out_len++;
    if (bctx->out_len >= ARGS_WINDOW_LEN) {
        bctx->done = 1u;
        return 1;
    }
    return 0;
}

static long extract_committed_args_chunk_step(u32 chunk_idx, void *raw_ctx)
{
    (void)chunk_idx;
    struct committed_args_ctx *ctx = (struct committed_args_ctx *)raw_ctx;
    if (!ctx || !ctx->sc || ctx->done || ctx->out_len >= ARGS_WINDOW_LEN)
        return 1;
    if (ctx->offset >= ctx->total_len) {
        ctx->done = 1u;
        return 1;
    }

    unsigned long rem = ctx->total_len - ctx->offset;
    u32 chunk_len = (rem > PATH_SCRATCH_LEN) ? PATH_SCRATCH_LEN : (u32)rem;
    asm volatile("" : "+r"(chunk_len));
    if (chunk_len < 1u || chunk_len > PATH_SCRATCH_LEN) {
        ctx->done = 1u;
        return 1;
    }

    /* sleepable lsm.s 使用 bpf_copy_from_user，按 512B 分块读取新映射栈页至 TASK_STORAGE 暂存区 */
    if (bpf_copy_from_user(
            ctx->sc->path_scratch,
            chunk_len,
            (const void *)(ctx->arg_start + ctx->offset)) < 0) {
        ctx->done = 1u;
        return 1;
    }

    struct committed_args_byte_ctx bctx = {
        .sc = ctx->sc,
        .chunk_len = chunk_len,
        .out_len = ctx->out_len,
        .phase = ctx->phase,
        .need_space = ctx->need_space,
        .done = 0,
        ._pad = 0,
    };
    bpf_loop(chunk_len, extract_committed_args_byte_step, &bctx, 0);

    ctx->out_len = bctx.out_len;
    ctx->phase = bctx.phase;
    ctx->need_space = bctx.need_space;
    ctx->done = bctx.done;
    ctx->offset += (unsigned long)chunk_len;
    if (ctx->done || ctx->out_len >= ARGS_WINDOW_LEN || ctx->offset >= ctx->total_len) {
        ctx->done = 1u;
        return 1;
    }
    return 0;
}

static __noinline u32 extract_committed_args(
    unsigned long arg_start,
    unsigned long arg_end,
    struct eval_scratch *sc)
{
    if (arg_start == 0 || arg_end <= arg_start || !sc)
        return 0;

    struct committed_args_ctx cctx = {
        .sc = sc,
        .arg_start = arg_start,
        .total_len = arg_end - arg_start,
        .offset = 0,
        .out_len = 0,
        .phase = 0,
        .need_space = 0,
        .done = 0,
        ._pad = 0,
    };
    bpf_loop(COMMITTED_ARGS_MAX_CHUNKS, extract_committed_args_chunk_step, &cctx, 0);
    if (cctx.out_len > ARGS_WINDOW_LEN)
        return ARGS_WINDOW_LEN;
    return cctx.out_len;
}

SEC("lsm.s/bprm_committed_creds")
long lsm_bprm_committed_creds(u64 *ctx)
{
    struct kernel_config cfg_snap = {};
    if (!load_active_cfg(&cfg_snap) || cfg_snap.protection_mode == MODE_DISABLED)
        return 0L;
    if (!hook_has_clauses(&cfg_snap, HOOK_PROCESS_EXEC))
        return 0L;

    u32 tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    if (cfg_snap.agent_tgid != 0 && tgid == cfg_snap.agent_tgid)
        return 0L;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task)
        return 0L;

    struct mm_struct *mm = NULL;
    bpf_probe_read_kernel(&mm, sizeof(mm), &task->mm);
    if (!mm)
        return 0L;

    unsigned long arg_start = 0;
    unsigned long arg_end = 0;
    bpf_probe_read_kernel(&arg_start, sizeof(arg_start), &mm->arg_start);
    bpf_probe_read_kernel(&arg_end, sizeof(arg_end), &mm->arg_end);
    if (arg_start == 0 || arg_end <= arg_start)
        return 0L;

    struct eval_scratch *sc = init_scratch_sleepable(&cfg_snap);
    if (!sc)
        return 0L;

    sc->access_ops = ACC_EXEC;
    bpf_probe_read_kernel(sc->target_path, PATH_PATTERN_LEN, sc->binary_path);
    sc->target_len = sc->bin_len;
    if (sc->target_len >= PATH_PATTERN_LEN)
        sc->target_len = PATH_PATTERN_LEN - 1u;
    sc->target_path[sc->target_len & (PATH_PATTERN_LEN - 1u)] = 0;

    /* 从 bprm->file->f_inode->i_mode 回填 is_suid，保证 SUID/SGID 选择器在阶段二同样生效 */
    struct linux_binprm *bprm = (struct linux_binprm *)ctx[0];
    if (bprm) {
        struct file *f = NULL;
        bpf_probe_read_kernel(&f, sizeof(f), &bprm->file);
        if (f) {
            struct inode *ino = NULL;
            bpf_probe_read_kernel(&ino, sizeof(ino), &f->f_inode);
            if (ino) {
                u16 mode = 0;
                bpf_probe_read_kernel(&mode, sizeof(mode), &ino->i_mode);
                if (mode & (S_ISUID_BIT | S_ISGID_BIT))
                    sc->is_suid = 1;
            }
        }
    }

    sc->args[0] = 0;
    sc->args_len = extract_committed_args(arg_start, arg_end, sc);

    u32 hook_key = HOOK_PROCESS_EXEC;
    const struct hook_span *span = (sc->cfg_snap.active_bank == 1u)
        ? bpf_map_lookup_elem(&SPANS_B, &hook_key)
        : bpf_map_lookup_elem(&SPANS_A, &hook_key);
    if (!span || span->count == 0)
        return 0L;

    u32 count = span->count;
    if (count > MAX_SCAN_PER_HOOK)
        count = MAX_SCAN_PER_HOOK;

    struct eval_loop_ctx ectx = {
        .cfg = &sc->cfg_snap,
        .sc = sc,
        .base = span->start,
        .hook_id = HOOK_PROCESS_EXEC,
        .required_action_flags = ACT_STRICT_ZERO_TOCTOU,
        .matched_idx = 0,
        .has_match = 0,
    };
    bpf_loop(count, eval_host_clause_step, &ectx, 0);

    if (!ectx.has_match)
        return 0L;

    u32 midx = ectx.matched_idx & (MAX_CLAUSES_PER_BANK - 1u);
    const struct kernel_clause *c = (sc->cfg_snap.active_bank == 1u)
        ? bpf_map_lookup_elem(&CLAUSES_B, &midx)
        : bpf_map_lookup_elem(&CLAUSES_A, &midx);
    if (!c)
        return 0L;

    u16 act = c->action_flags;
    s32 deny_err = (s32)clamp_lsm_deny(c->override_errno);
    int wants_block = (act & (ACT_OVERRIDE | ACT_SIGKILL)) != 0;
    int will_kill = wants_block && (sc->cfg_snap.protection_mode == MODE_ENFORCING);

    /* R2-HNM-03：当阶段二 strictZeroToctou 命中但未触发 SIGKILL（如 Post，或 ObserveOnly/Compatible 下的 Override）时，
     * 对齐阶段一 lsm_bprm_check 语义，将 ACT_STATE_SET / ACT_STATE_DELETE / ACT_FOLLOW_CHILDREN 写回 task 与 group_leader。 */
    if (!will_kill && (act & (ACT_STATE_SET | ACT_STATE_DELETE | ACT_FOLLOW_CHILDREN))) {
        if (act & ACT_STATE_SET) {
            sc->cur_state = c->next_state;
            sc->has_state = 1;
        } else if (act & ACT_STATE_DELETE) {
            sc->cur_state = 0;
            sc->has_state = 0;
        }
        if (act & ACT_FOLLOW_CHILDREN)
            sc->cur_follow = 1;
        sc->state_mutated = 1;

        struct proc_state_entry *tst =
            bpf_task_storage_get(&TASK_STATE, task, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
        if (tst) {
            tst->state_val = sc->cur_state;
            tst->has_state = sc->has_state;
            tst->follow_children = sc->cur_follow;
            tst->args_len = sc->args_len;
            bpf_probe_read_kernel(tst->args, ARGS_WINDOW_LEN, sc->args);
        }
        if (bpf_rcu_read_lock)
            bpf_rcu_read_lock();
        struct task_struct *leader = task_group_leader(task);
        if (leader && leader != task) {
            struct proc_state_entry *lst =
                bpf_task_storage_get(&TASK_STATE, leader, NULL, BPF_LOCAL_STORAGE_GET_F_CREATE);
            if (lst) {
                lst->state_val = sc->cur_state;
                lst->has_state = sc->has_state;
                lst->follow_children = sc->cur_follow;
                lst->args_len = sc->args_len;
                bpf_probe_read_kernel(lst->args, ARGS_WINDOW_LEN, sc->args);
            }
        }
        if (bpf_rcu_read_unlock)
            bpf_rcu_read_unlock();
    }

    if (!wants_block) {
        if (act & ACT_POST) {
            emit_audit_event(
                &sc->cfg_snap,
                sc,
                HOOK_PROCESS_EXEC,
                (u16)(ACT_POST | ACT_STRICT_ZERO_TOCTOU),
                0,
                c->rule_id);
        }
        return 0L;
    }

    if (will_kill) {
        /* 仅 Enforcing 且动作含 Override/Sigkill 时才发 SIGKILL 强杀 */
        bpf_send_signal(SIGKILL_NUM);
        emit_audit_event(
            &sc->cfg_snap,
            sc,
            HOOK_PROCESS_EXEC,
            (u16)(ACT_OVERRIDE | ACT_SIGKILL | ACT_STRICT_ZERO_TOCTOU),
            deny_err,
            c->rule_id);
    } else {
        /* ObserveOnly 或 Compatible：不强杀进程，仅上报 would_block 审计事件 */
        emit_audit_event(
            &sc->cfg_snap,
            sc,
            HOOK_PROCESS_EXEC,
            (u16)(act | ACT_WOULD_BLOCK),
            deny_err,
            c->rule_id);
    }
    return 0L;
}

/* ---- 6. 敏感文件访问安全检查点（file_open） ---- */

SEC("lsm.s/file_open")
long lsm_file_open(u64 *ctx)
{
    long previous = (long)(s32)ctx[1];
    if (previous != 0L)
        return clamp_lsm_ret(previous);

    struct kernel_config cfg_snap = {};
    if (!load_active_cfg(&cfg_snap) || cfg_snap.protection_mode == MODE_DISABLED)
        return 0L;

    struct file *f = (struct file *)ctx[0];
    if (!f)
        return 0L;

    struct eval_scratch *sc = init_scratch_sleepable(&cfg_snap);
    if (!sc)
        return 0L;

    u32 f_mode = 0;
    u32 f_flags = 0;
    bpf_probe_read_kernel(&f_mode, sizeof(f_mode), &f->f_mode);
    bpf_probe_read_kernel(&f_flags, sizeof(f_flags), &f->f_flags);

    u32 ops = 0;
    if (f_mode & FMODE_READ_BIT)
        ops |= ACC_READ;
    if (f_mode & FMODE_WRITE_BIT)
        ops |= ACC_WRITE;
    if (f_mode & FMODE_EXEC_BIT)
        ops |= ACC_EXEC;
    if (f_flags & O_APPEND_LINUX)
        ops |= (ACC_WRITE | ACC_APPEND);
    if (ops == 0)
        ops = ACC_READ;
    sc->access_ops = ops;

    long n = bpf_d_path(&f->f_path, (char *)sc->path_scratch, PATH_SCRATCH_LEN);
    if (n > 1) {
        sc->target_len = copy_d_path_to_buf(sc->path_scratch, sc->target_path);
    } else {
        struct dentry *dentry = NULL;
        bpf_probe_read_kernel(&dentry, sizeof(dentry), &f->f_path.dentry);
        reconstruct_dentry_path(dentry, sc);
    }

    /* 自保护：禁止外部进程打开受保护的 Agent 状态/私钥文件进行写入 */
    if (ops & (ACC_WRITE | ACC_APPEND)) {
        struct inode *ino = NULL;
        bpf_probe_read_kernel(&ino, sizeof(ino), &f->f_inode);
        long sd = check_inode_protected(&cfg_snap, sc, ino);
        if (sd < 0L)
            return clamp_lsm_ret(sd);
    }

    return evaluate_hook_sleepable(&cfg_snap, sc, HOOK_FILE_OPEN);
}

/* ---- 7. 文件删除与重命名检查点（inode_unlink / inode_rename + F2 16 层逆向路径与全端自保护） ---- */

SEC("lsm/inode_unlink")
long lsm_inode_unlink(u64 *ctx)
{
    long previous = (long)(s32)ctx[2];
    if (previous != 0L)
        return clamp_lsm_ret(previous);

    struct kernel_config cfg_snap = {};
    if (!load_active_cfg(&cfg_snap))
        return 0L;

    struct inode *dir = (struct inode *)ctx[0];
    struct dentry *dentry = (struct dentry *)ctx[1];
    if (!dentry)
        return 0L;

    struct inode *ino = NULL;
    if (bpf_probe_read_kernel(&ino, sizeof(ino), &dentry->d_inode) < 0)
        ino = NULL;

    /* 全模式（含 MODE_DISABLED）在 VFS 持锁期维护 Agent 自身的 PROTECTED_INODES 并直接放行 */
    u32 caller_tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    if (cfg_snap.agent_tgid != 0 && caller_tgid == cfg_snap.agent_tgid) {
        sync_protected_inode_on_agent_unlink(ino);
        return 0L;
    }

    if (cfg_snap.protection_mode == MODE_DISABLED)
        return 0L;

    struct eval_scratch *sc = init_scratch_nonsleepable(&cfg_snap);
    if (!sc)
        return 0L;
    sc->access_ops = ACC_UNLINK;

    reconstruct_dentry_path(dentry, sc);

    long sd = check_inode_protected(&cfg_snap, sc, ino);
    if (sd < 0L)
        return clamp_lsm_ret(sd);
    sd = check_inode_protected(&cfg_snap, sc, dir);
    if (sd < 0L)
        return clamp_lsm_ret(sd);

    return evaluate_hook_nonsleepable(&cfg_snap, sc, HOOK_FILE_UNLINK);
}

SEC("lsm/inode_rename")
long lsm_inode_rename(u64 *ctx)
{
    long previous = (long)(s32)ctx[4];
    if (previous != 0L)
        return clamp_lsm_ret(previous);

    struct kernel_config cfg_snap = {};
    if (!load_active_cfg(&cfg_snap))
        return 0L;

    struct inode *old_dir = (struct inode *)ctx[0];
    struct dentry *old_dentry = (struct dentry *)ctx[1];
    struct inode *new_dir = (struct inode *)ctx[2];
    struct dentry *new_dentry = (struct dentry *)ctx[3];
    if (!old_dentry)
        return 0L;

    struct inode *old_ino = NULL;
    if (bpf_probe_read_kernel(&old_ino, sizeof(old_ino), &old_dentry->d_inode) < 0)
        old_ino = NULL;
    struct inode *new_ino = NULL;
    if (new_dentry && bpf_probe_read_kernel(&new_ino, sizeof(new_ino), &new_dentry->d_inode) < 0)
        new_ino = NULL;

    /* 全模式（含 MODE_DISABLED）在 VFS 持锁期接力保护新文件并摘除旧 inode 后直接放行 */
    u32 caller_tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    if (cfg_snap.agent_tgid != 0 && caller_tgid == cfg_snap.agent_tgid) {
        sync_protected_inode_on_agent_rename(old_ino, new_ino);
        return 0L;
    }

    if (cfg_snap.protection_mode == MODE_DISABLED)
        return 0L;

    struct eval_scratch *sc = init_scratch_nonsleepable(&cfg_snap);
    if (!sc)
        return 0L;
    sc->access_ops = ACC_RENAME;

    reconstruct_dentry_path(old_dentry, sc);

    long sd = check_inode_protected(&cfg_snap, sc, old_ino);
    if (sd < 0L)
        return clamp_lsm_ret(sd);
    if (new_dentry) {
        sd = check_inode_protected(&cfg_snap, sc, new_ino);
        if (sd < 0L)
            return clamp_lsm_ret(sd);
    }
    sd = check_inode_protected(&cfg_snap, sc, old_dir);
    if (sd < 0L)
        return clamp_lsm_ret(sd);
    sd = check_inode_protected(&cfg_snap, sc, new_dir);
    if (sd < 0L)
        return clamp_lsm_ret(sd);

    long ret = evaluate_hook_nonsleepable(&cfg_snap, sc, HOOK_FILE_RENAME);
    if (ret < 0L || sc->matched_rule || !new_dentry)
        return clamp_lsm_ret(ret);

    reconstruct_dentry_path(new_dentry, sc);
    return evaluate_hook_nonsleepable(&cfg_snap, sc, HOOK_FILE_RENAME);
}

/* ---- 8. 进程级网络微隔离检查点（socket_connect / socket_bind / F5 socket_sendmsg + IPv4-in-IPv6 解包） ---- */

ALWAYS_INLINE void populate_socket_proto(struct socket *sock_ptr, struct eval_scratch *sc)
{
    if (!sock_ptr)
        return;
    short stype = 0;
    bpf_probe_read_kernel(&stype, sizeof(stype), &sock_ptr->type);
    if (stype == (short)SOCK_STREAM_VAL)
        sc->remote_proto = IPPROTO_TCP_VAL;
    else if (stype == (short)SOCK_DGRAM_VAL)
        sc->remote_proto = IPPROTO_UDP_VAL;
}

ALWAYS_INLINE int populate_sockaddr(
    struct socket *sock_ptr,
    struct sockaddr *addr_ptr,
    int addrlen,
    struct eval_scratch *sc)
{
    if (!addr_ptr || addrlen < 4)
        return 0;

    u16 family = 0;
    bpf_probe_read_kernel(&family, sizeof(family), &addr_ptr->sa_family);
    if (family == AF_INET_VAL && addrlen >= 16) {
        struct sockaddr_in sin = {};
        bpf_probe_read_kernel(&sin, 16, addr_ptr);
        sc->remote_family = AF_INET_VAL;
        sc->remote_port = bpf_ntohs(sin.sin_port);
        for (u32 i = 0; i < 4u; i++)
            sc->remote_addr[i] = sin.sin_addr[i];
        for (u32 i = 4u; i < 16u; i++)
            sc->remote_addr[i] = 0;
    } else if (family == AF_INET6_VAL && addrlen >= 24) {
        struct sockaddr_in6 sin6 = {};
        bpf_probe_read_kernel(&sin6, 24, addr_ptr);
        sc->remote_port = bpf_ntohs(sin6.sin6_port);
        for (u32 i = 0; i < 16u; i++)
            sc->remote_addr[i] = sin6.sin6_addr[i];
        u16 fam = AF_INET6_VAL;
        xdr_unwrap_v4_mapped_v6(&fam, sc->remote_addr);
        sc->remote_family = (u8)fam;
    } else {
        return 0;
    }

    populate_socket_proto(sock_ptr, sc);
    return 1;
}

SEC("lsm/socket_connect")
long lsm_socket_connect(u64 *ctx)
{
    long previous = (long)(s32)ctx[3];
    if (previous != 0L)
        return clamp_lsm_ret(previous);

    struct kernel_config cfg_snap = {};
    if (!load_active_cfg(&cfg_snap) || cfg_snap.protection_mode == MODE_DISABLED)
        return 0L;
    if (!hook_has_clauses(&cfg_snap, HOOK_SOCKET_CONNECT))
        return 0L;

    struct eval_scratch *sc = init_scratch_nonsleepable(&cfg_snap);
    if (!sc)
        return 0L;

    if (!populate_sockaddr((struct socket *)ctx[0], (struct sockaddr *)ctx[1], (int)ctx[2], sc))
        return 0L;

    return evaluate_net_hook(&cfg_snap, sc, HOOK_SOCKET_CONNECT);
}

SEC("lsm/socket_bind")
long lsm_socket_bind(u64 *ctx)
{
    long previous = (long)(s32)ctx[3];
    if (previous != 0L)
        return clamp_lsm_ret(previous);

    struct kernel_config cfg_snap = {};
    if (!load_active_cfg(&cfg_snap) || cfg_snap.protection_mode == MODE_DISABLED)
        return 0L;
    if (!hook_has_clauses(&cfg_snap, HOOK_SOCKET_BIND))
        return 0L;

    struct eval_scratch *sc = init_scratch_nonsleepable(&cfg_snap);
    if (!sc)
        return 0L;

    if (!populate_sockaddr((struct socket *)ctx[0], (struct sockaddr *)ctx[1], (int)ctx[2], sc))
        return 0L;

    return evaluate_net_hook(&cfg_snap, sc, HOOK_SOCKET_BIND);
}

SEC("lsm/socket_sendmsg")
long lsm_socket_sendmsg(u64 *ctx)
{
    long previous = (long)(s32)ctx[3];
    if (previous != 0L)
        return clamp_lsm_ret(previous);

    struct kernel_config cfg_snap = {};
    if (!load_active_cfg(&cfg_snap) || cfg_snap.protection_mode == MODE_DISABLED)
        return 0L;
    /* 热路径零开销快速返回：无 HOOK_SOCKET_SENDMSG 规则时绝不分配或初始化暂存区 */
    if (!hook_has_clauses(&cfg_snap, HOOK_SOCKET_SENDMSG))
        return 0L;

    struct socket *sock = (struct socket *)ctx[0];
    struct msghdr *msg = (struct msghdr *)ctx[1];

    struct eval_scratch *sc = init_scratch_nonsleepable(&cfg_snap);
    if (!sc)
        return 0L;

    int resolved = 0;
    if (msg) {
        void *msg_name = NULL;
        int msg_namelen = 0;
        bpf_probe_read_kernel(&msg_name, sizeof(msg_name), &msg->msg_name);
        bpf_probe_read_kernel(&msg_namelen, sizeof(msg_namelen), &msg->msg_namelen);
        if (msg_name && msg_namelen >= 4) {
            resolved = populate_sockaddr(sock, (struct sockaddr *)msg_name, msg_namelen, sc);
        }
    }

    if (!resolved && sock) {
        struct sock *sk = NULL;
        bpf_probe_read_kernel(&sk, sizeof(sk), &sock->sk);
        if (sk) {
            u16 fam = 0;
            u16 dport_be = 0;
            bpf_probe_read_kernel(&fam, sizeof(fam), &sk->__sk_common.skc_family);
            bpf_probe_read_kernel(&dport_be, sizeof(dport_be), &sk->__sk_common.skc_dport);
            if (fam == AF_INET_VAL) {
                sc->remote_family = AF_INET_VAL;
                sc->remote_port = bpf_ntohs(dport_be);
                bpf_probe_read_kernel(sc->remote_addr, 4u, &sk->__sk_common.skc_daddr);
                for (u32 i = 4u; i < 16u; i++)
                    sc->remote_addr[i] = 0;
                populate_socket_proto(sock, sc);
                resolved = 1;
            } else if (fam == AF_INET6_VAL) {
                sc->remote_port = bpf_ntohs(dport_be);
                bpf_probe_read_kernel(sc->remote_addr, 16u, &sk->__sk_common.skc_v6_daddr);
                xdr_unwrap_v4_mapped_v6(&fam, sc->remote_addr);
                sc->remote_family = (u8)fam;
                populate_socket_proto(sock, sc);
                resolved = 1;
            }
        }
    }

    if (!resolved)
        return 0L;

    return evaluate_net_hook(&cfg_snap, sc, HOOK_SOCKET_SENDMSG);
}

/* ---- 9. F6 匿名/W->X 可执行内存转换防护（file_mprotect + mmap_file -> HOOK_MEMORY_EXEC） ---- */

SEC("lsm/file_mprotect")
long lsm_file_mprotect(u64 *ctx)
{
    long previous = (long)(s32)ctx[3];
    if (previous != 0L)
        return clamp_lsm_ret(previous);

    unsigned long prot = (unsigned long)ctx[2];
    if ((prot & PROT_EXEC_BIT) == 0)
        return 0L;

    struct kernel_config cfg_snap = {};
    if (!load_active_cfg(&cfg_snap) || cfg_snap.protection_mode == MODE_DISABLED)
        return 0L;
    if (!hook_has_clauses(&cfg_snap, HOOK_MEMORY_EXEC))
        return 0L;

    struct vm_area_struct *vma = (struct vm_area_struct *)ctx[0];
    if (!vma)
        return 0L;

    struct file *vm_file = NULL;
    unsigned long vm_flags = 0;
    bpf_probe_read_kernel(&vm_file, sizeof(vm_file), &vma->vm_file);
    bpf_probe_read_kernel(&vm_flags, sizeof(vm_flags), &vma->vm_flags);

    /* 仅拦截匿名内存 PROT_EXEC 或 RWX / W->X 危险内存页转换 */
    if (vm_file != NULL && (prot & PROT_WRITE_BIT) == 0 && (vm_flags & VM_WRITE_BIT) == 0)
        return 0L;

    struct eval_scratch *sc = init_scratch_nonsleepable(&cfg_snap);
    if (!sc)
        return 0L;
    sc->access_ops = ACC_EXEC;

    if (vm_file) {
        struct dentry *dentry = NULL;
        bpf_probe_read_kernel(&dentry, sizeof(dentry), &vm_file->f_path.dentry);
        reconstruct_dentry_path(dentry, sc);
    }

    return evaluate_hook_nonsleepable(&cfg_snap, sc, HOOK_MEMORY_EXEC);
}

SEC("lsm/mmap_file")
long lsm_mmap_file(u64 *ctx)
{
    long previous = (long)(s32)ctx[4];
    if (previous != 0L)
        return clamp_lsm_ret(previous);

    unsigned long prot = (unsigned long)ctx[2];
    if ((prot & PROT_EXEC_BIT) == 0)
        return 0L;

    struct file *f = (struct file *)ctx[0];
    /* 仅拦截匿名可执行映射（file == NULL）或文件映射同时请求 RWX（PROT_WRITE | PROT_EXEC） */
    if (f != NULL && (prot & PROT_WRITE_BIT) == 0)
        return 0L;

    struct kernel_config cfg_snap = {};
    if (!load_active_cfg(&cfg_snap) || cfg_snap.protection_mode == MODE_DISABLED)
        return 0L;
    if (!hook_has_clauses(&cfg_snap, HOOK_MEMORY_EXEC))
        return 0L;

    struct eval_scratch *sc = init_scratch_nonsleepable(&cfg_snap);
    if (!sc)
        return 0L;
    sc->access_ops = ACC_EXEC;

    if (f) {
        struct dentry *dentry = NULL;
        bpf_probe_read_kernel(&dentry, sizeof(dentry), &f->f_path.dentry);
        reconstruct_dentry_path(dentry, sc);
    }

    return evaluate_hook_nonsleepable(&cfg_snap, sc, HOOK_MEMORY_EXEC);
}

/* ---- 10. 非 root 向 root 异常提权拦截（task_fix_setuid -> HOOK_CRED_ESCALATE，覆盖 uid/euid/suid/fsuid） ---- */

SEC("lsm/task_fix_setuid")
long lsm_task_fix_setuid(u64 *ctx)
{
    long previous = (long)(s32)ctx[3];
    if (previous != 0L)
        return clamp_lsm_ret(previous);

    struct kernel_config cfg_snap = {};
    if (!load_active_cfg(&cfg_snap) || cfg_snap.protection_mode == MODE_DISABLED)
        return 0L;
    if (!hook_has_clauses(&cfg_snap, HOOK_CRED_ESCALATE))
        return 0L;

    const struct cred *new_cred = (const struct cred *)ctx[0];
    const struct cred *old_cred = (const struct cred *)ctx[1];
    if (!new_cred || !old_cred)
        return 0L;

    u32 new_uid = 0;
    u32 new_euid = 0;
    u32 new_suid = 0;
    u32 new_fsuid = 0;
    bpf_probe_read_kernel(&new_uid, sizeof(new_uid), &new_cred->uid.val);
    bpf_probe_read_kernel(&new_euid, sizeof(new_euid), &new_cred->euid.val);
    bpf_probe_read_kernel(&new_suid, sizeof(new_suid), &new_cred->suid.val);
    bpf_probe_read_kernel(&new_fsuid, sizeof(new_fsuid), &new_cred->fsuid.val);
    if (new_uid != 0 && new_euid != 0 && new_suid != 0 && new_fsuid != 0)
        return 0L;

    u32 old_uid = 0;
    u32 old_euid = 0;
    u32 old_fsuid = 0;
    bpf_probe_read_kernel(&old_uid, sizeof(old_uid), &old_cred->uid.val);
    bpf_probe_read_kernel(&old_euid, sizeof(old_euid), &old_cred->euid.val);
    bpf_probe_read_kernel(&old_fsuid, sizeof(old_fsuid), &old_cred->fsuid.val);

    u32 base_uid = old_uid;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    struct task_struct *leader = task_group_leader(task);
    if (leader) {
        struct proc_state_entry *st = bpf_task_storage_get(&TASK_STATE, leader, NULL, 0);
        if (st && st->start_boottime != 0)
            base_uid = st->base_uid;
    }

    int escalating =
        ((old_uid != 0 && old_euid != 0) ||
         (base_uid != 0 && (new_uid == 0 || new_euid == 0 || new_suid == 0)) ||
         (new_fsuid == 0 && old_fsuid != 0));
    if (!escalating)
        return 0L;

    struct eval_scratch *sc = init_scratch_nonsleepable(&cfg_snap);
    if (!sc)
        return 0L;
    sc->uid = (old_uid != 0) ? old_uid : ((old_euid != 0) ? old_euid : old_fsuid);

    return evaluate_hook_nonsleepable(&cfg_snap, sc, HOOK_CRED_ESCALATE);
}

/* ---- 11. 凭据窃取防护与探针自保护（ptrace / task_kill / bpf / bpf_map / sb_mount / move_mount） ---- */

SEC("lsm/ptrace_access_check")
long lsm_ptrace_check(u64 *ctx)
{
    static const u8 SELF_PTRACE[RULE_ID_LEN] = "__self_defense_ptrace__";
    long previous = (long)(s32)ctx[2];
    if (previous != 0L)
        return clamp_lsm_ret(previous);

    struct kernel_config cfg_snap = {};
    if (!load_active_cfg(&cfg_snap) || cfg_snap.protection_mode == MODE_DISABLED)
        return 0L;

    struct task_struct *child = (struct task_struct *)ctx[0];
    struct eval_scratch *sc = init_scratch_nonsleepable(&cfg_snap);
    if (!sc)
        return 0L;

    if (child && cfg_snap.agent_tgid != 0 && (cfg_snap.self_defense_flags & SD_PROTECT_PROCESS)) {
        s32 target_tgid = 0;
        bpf_probe_read_kernel(&target_tgid, sizeof(target_tgid), &child->tgid);
        if ((u32)target_tgid == cfg_snap.agent_tgid && sc->pid != cfg_snap.agent_tgid) {
            if (cfg_snap.protection_mode == MODE_ENFORCING) {
                emit_audit_event(
                    &cfg_snap, sc, HOOK_SELF_DEFENSE, ACT_OVERRIDE, EPERM_ERR, SELF_PTRACE);
                return (long)EPERM_ERR;
            }
        }
    }

    return evaluate_hook_nonsleepable(&cfg_snap, sc, HOOK_PTRACE);
}

SEC("lsm/task_kill")
long lsm_task_kill(u64 *ctx)
{
    static const u8 SELF_KILL[RULE_ID_LEN] = "__self_defense_kill__";
    long previous = (long)(s32)ctx[4];
    if (previous != 0L)
        return clamp_lsm_ret(previous);

    struct kernel_config cfg_snap = {};
    if (!load_active_cfg(&cfg_snap) || cfg_snap.protection_mode != MODE_ENFORCING)
        return 0L;
    if (!(cfg_snap.self_defense_flags & SD_PROTECT_PROCESS) || cfg_snap.agent_tgid == 0)
        return 0L;

    struct task_struct *target = (struct task_struct *)ctx[0];
    int sig = (int)ctx[2];
    if (!target || sig == 0)
        return 0L;

    s32 target_tgid = 0;
    bpf_probe_read_kernel(&target_tgid, sizeof(target_tgid), &target->tgid);
    if ((u32)target_tgid != cfg_snap.agent_tgid)
        return 0L;

    u32 caller_tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    /* 允许 PID 1（systemd / init 服务管理器优雅停机升级）与 Agent 自身线程信号 */
    if (caller_tgid <= 1u || caller_tgid == cfg_snap.agent_tgid)
        return 0L;

    struct eval_scratch *sc = init_scratch_nonsleepable(&cfg_snap);
    if (sc)
        emit_audit_event(&cfg_snap, sc, HOOK_SELF_DEFENSE, ACT_OVERRIDE, EPERM_ERR, SELF_KILL);
    return (long)EPERM_ERR;
}

ALWAYS_INLINE long check_bpf_cmd(int cmd, const union bpf_attr_min *attr, long previous)
{
    static const u8 SELF_BPF[RULE_ID_LEN] = "__self_defense_bpf__";
    if (previous != 0L)
        return clamp_lsm_ret(previous);

    struct kernel_config cfg_snap = {};
    if (!load_active_cfg(&cfg_snap) || cfg_snap.protection_mode != MODE_ENFORCING)
        return 0L;
    if (!(cfg_snap.self_defense_flags & SD_PROTECT_BPF) || cfg_snap.agent_tgid == 0)
        return 0L;

    u32 caller_tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    if (caller_tgid == cfg_snap.agent_tgid)
        return 0L;

    if (!attr)
        return 0L;

    int deny = 0;
    if (cmd == BPF_CMD_MAP_GET_FD_BY_ID) {
        u32 map_id = 0;
        bpf_probe_read_kernel(&map_id, sizeof(map_id), &attr->map_id);
        if (map_id != 0 && bpf_map_lookup_elem(&PROTECTED_BPF_MAPS, &map_id))
            deny = 1;
    } else if (cmd == BPF_CMD_PROG_GET_FD_BY_ID) {
        u32 prog_id = 0;
        bpf_probe_read_kernel(&prog_id, sizeof(prog_id), &attr->prog_id);
        if (prog_id != 0 && bpf_map_lookup_elem(&PROTECTED_BPF_PROGS, &prog_id))
            deny = 1;
    } else if (cmd == BPF_CMD_LINK_GET_FD_BY_ID) {
        u32 link_id = 0;
        bpf_probe_read_kernel(&link_id, sizeof(link_id), &attr->link_id);
        if (link_id != 0 && bpf_map_lookup_elem(&PROTECTED_BPF_LINKS, &link_id))
            deny = 1;
    }

    if (deny) {
        struct eval_scratch *sc = init_scratch_nonsleepable(&cfg_snap);
        if (sc)
            emit_audit_event(&cfg_snap, sc, HOOK_SELF_DEFENSE, ACT_OVERRIDE, EPERM_ERR, SELF_BPF);
        return (long)EPERM_ERR;
    }
    return 0L;
}

/* 默认 3 参数入口（Linux < 6.9，兼容既有加载器按 lsm_bpf_protect 名称挂载） */
SEC("lsm/bpf")
long lsm_bpf_protect(u64 *ctx)
{
    return clamp_lsm_ret(
        check_bpf_cmd((int)ctx[0], (const union bpf_attr_min *)ctx[1], (long)(s32)ctx[3]));
}

/* 显式 3 参数入口（Linux < 6.9：cmd, attr, size -> previous = ctx[3]） */
SEC("lsm/bpf")
long lsm_bpf_protect_3(u64 *ctx)
{
    return clamp_lsm_ret(
        check_bpf_cmd((int)ctx[0], (const union bpf_attr_min *)ctx[1], (long)(s32)ctx[3]));
}

/* 显式 4 参数入口（Linux 6.9+：cmd, attr, size, kernel -> previous = ctx[4]） */
SEC("lsm/bpf")
long lsm_bpf_protect_4(u64 *ctx)
{
    return clamp_lsm_ret(
        check_bpf_cmd((int)ctx[0], (const union bpf_attr_min *)ctx[1], (long)(s32)ctx[4]));
}

SEC("lsm/bpf_map")
long lsm_bpf_map_protect(u64 *ctx)
{
    static const u8 SELF_BPF_MAP[RULE_ID_LEN] = "__self_defense_bpf__";
    long previous = (long)(s32)ctx[2];
    if (previous != 0L)
        return clamp_lsm_ret(previous);

    struct kernel_config cfg_snap = {};
    if (!load_active_cfg(&cfg_snap) || cfg_snap.protection_mode != MODE_ENFORCING)
        return 0L;
    if (!(cfg_snap.self_defense_flags & SD_PROTECT_BPF) || cfg_snap.agent_tgid == 0)
        return 0L;

    u32 caller_tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    if (caller_tgid == cfg_snap.agent_tgid)
        return 0L;

    struct bpf_map *map = (struct bpf_map *)ctx[0];
    u32 fmode = (u32)ctx[1];
    if (!map || (fmode & FMODE_WRITE_BIT) == 0)
        return 0L;

    u32 map_id = 0;
    bpf_probe_read_kernel(&map_id, sizeof(map_id), &map->id);
    if (map_id != 0 && bpf_map_lookup_elem(&PROTECTED_BPF_MAPS, &map_id)) {
        struct eval_scratch *sc = init_scratch_nonsleepable(&cfg_snap);
        if (sc)
            emit_audit_event(
                &cfg_snap, sc, HOOK_SELF_DEFENSE, ACT_OVERRIDE, EPERM_ERR, SELF_BPF_MAP);
        return (long)EPERM_ERR;
    }
    return 0L;
}

ALWAYS_INLINE long check_mount_path_protected(const struct path *mnt_path)
{
    static const u8 SELF_MOUNT[RULE_ID_LEN] = "__self_defense_mount__";
    struct kernel_config cfg_snap = {};
    if (!load_active_cfg(&cfg_snap) || cfg_snap.protection_mode != MODE_ENFORCING)
        return 0L;
    if (!(cfg_snap.self_defense_flags & SD_PROTECT_MOUNTS) || cfg_snap.agent_tgid == 0)
        return 0L;

    u32 caller_tgid = (u32)(bpf_get_current_pid_tgid() >> 32);
    if (caller_tgid == cfg_snap.agent_tgid)
        return 0L;

    if (!mnt_path)
        return 0L;

    struct dentry *dentry = NULL;
    bpf_probe_read_kernel(&dentry, sizeof(dentry), &mnt_path->dentry);
    if (!dentry)
        return 0L;

    struct inode *ino = NULL;
    bpf_probe_read_kernel(&ino, sizeof(ino), &dentry->d_inode);
    if (is_inode_in_protected_map(ino)) {
        struct eval_scratch *sc = init_scratch_nonsleepable(&cfg_snap);
        if (sc) {
            reconstruct_dentry_path(dentry, sc);
            emit_audit_event(
                &cfg_snap, sc, HOOK_SELF_DEFENSE, ACT_OVERRIDE, EPERM_ERR, SELF_MOUNT);
        }
        return (long)EPERM_ERR;
    }
    return 0L;
}

SEC("lsm/sb_mount")
long lsm_sb_mount(u64 *ctx)
{
    long previous = (long)(s32)ctx[5];
    if (previous != 0L)
        return clamp_lsm_ret(previous);
    return clamp_lsm_ret(check_mount_path_protected((const struct path *)ctx[1]));
}

SEC("lsm/move_mount")
long lsm_move_mount(u64 *ctx)
{
    long previous = (long)(s32)ctx[2];
    if (previous != 0L)
        return clamp_lsm_ret(previous);
    return clamp_lsm_ret(check_mount_path_protected((const struct path *)ctx[1]));
}

/* ---- 12. 内核模块加载检查点（kernel_read_file，仅拦截 READING_MODULE == 2，3 参数 previous=ctx[3]） ---- */

SEC("lsm.s/kernel_read_file")
long lsm_kernel_read_file(u64 *ctx)
{
    long previous = (long)(s32)ctx[3];
    if (previous != 0L)
        return clamp_lsm_ret(previous);

    unsigned int id = (unsigned int)ctx[1];
    if (id != READING_MODULE_ID)
        return 0L;

    struct kernel_config cfg_snap = {};
    if (!load_active_cfg(&cfg_snap) || cfg_snap.protection_mode == MODE_DISABLED)
        return 0L;
    if (!hook_has_clauses(&cfg_snap, HOOK_KERNEL_MODULE))
        return 0L;

    struct file *f = (struct file *)ctx[0];
    struct eval_scratch *sc = init_scratch_sleepable(&cfg_snap);
    if (!sc)
        return 0L;

    if (f) {
        long n = bpf_d_path(&f->f_path, (char *)sc->path_scratch, PATH_SCRATCH_LEN);
        if (n > 1) {
            sc->target_len = copy_d_path_to_buf(sc->path_scratch, sc->target_path);
        } else {
            struct dentry *dentry = NULL;
            bpf_probe_read_kernel(&dentry, sizeof(dentry), &f->f_path.dentry);
            reconstruct_dentry_path(dentry, sc);
        }
    }

    return evaluate_hook_sleepable(&cfg_snap, sc, HOOK_KERNEL_MODULE);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
