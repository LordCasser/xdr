//! 内核态（`planes/host/bpf/lsm/xdr_lsm.bpf.c`）与用户态共享的 `#[repr(C)]` 二进制 ABI 定义。
//!
//! 所有结构体字段顺序、对齐与总字节长度均通过编译期静态断言锁死，确保用户态策略编译器写入
//! BPF Array/Hash Map 的字节布局及从 `LSM_EVENTS` RingBuf 读取的审计结构与 C 端完全一致。

use std::mem::{align_of, offset_of, size_of};

pub const MAX_CLAUSES_PER_BANK: usize = 256;
pub const MAX_SCAN_PER_HOOK: usize = 32;
pub const MAX_HOOK_SLOTS: usize = 16;
pub const PATH_PATTERN_LEN: usize = 128;
pub const POSTFIX_MAX_LEN: usize = 64;
pub const ARGS_PATTERN_LEN: usize = 64;
pub const ARGS_WINDOW_LEN: usize = 256;
pub const MAX_NET_SET_ENTRIES: usize = 8192;
pub const MAX_PATH_SET_ENTRIES: usize = 8192;
pub const RULE_ID_LEN: usize = 32;
pub const COMM_LEN: usize = 16;

pub const HOOK_PROCESS_EXEC: u16 = 1;
pub const HOOK_FILE_OPEN: u16 = 2;
pub const HOOK_FILE_UNLINK: u16 = 3;
pub const HOOK_FILE_RENAME: u16 = 4;
pub const HOOK_SOCKET_CONNECT: u16 = 5;
pub const HOOK_SOCKET_BIND: u16 = 6;
pub const HOOK_PTRACE: u16 = 7;
pub const HOOK_KERNEL_MODULE: u16 = 8;
pub const HOOK_SELF_DEFENSE: u16 = 9;
pub const HOOK_SOCKET_SENDMSG: u16 = 10;
pub const HOOK_MEMORY_EXEC: u16 = 11;
pub const HOOK_CRED_ESCALATE: u16 = 12;

pub const MODE_DISABLED: u32 = 0;
pub const MODE_OBSERVE_ONLY: u32 = 1;
pub const MODE_COMPATIBLE: u32 = 2;
pub const MODE_ENFORCING: u32 = 3;

pub const STR_OP_NONE: u8 = 0;
pub const STR_OP_EXACT: u8 = 1;
pub const STR_OP_NOT_EXACT: u8 = 2;
pub const STR_OP_PREFIX: u8 = 3;
pub const STR_OP_NOT_PREFIX: u8 = 4;
pub const STR_OP_POSTFIX: u8 = 5;
pub const STR_OP_NOT_POSTFIX: u8 = 6;
pub const STR_OP_CONTAINS: u8 = 7;
pub const STR_OP_NOT_CONTAINS: u8 = 8;

pub const SET_OP_NONE: u8 = 0;
pub const SET_OP_IN: u8 = 1;
pub const SET_OP_NOT_IN: u8 = 2;

pub const ACC_READ: u32 = 1;
pub const ACC_WRITE: u32 = 2;
pub const ACC_APPEND: u32 = 4;
pub const ACC_EXEC: u32 = 8;
pub const ACC_UNLINK: u32 = 16;
pub const ACC_RENAME: u32 = 32;

pub const ACT_POST: u16 = 1;
pub const ACT_OVERRIDE: u16 = 2;
pub const ACT_SIGKILL: u16 = 4;
pub const ACT_STATE_SET: u16 = 8;
pub const ACT_STATE_DELETE: u16 = 16;
pub const ACT_FOLLOW_CHILDREN: u16 = 32;
pub const ACT_STRICT_ZERO_TOCTOU: u16 = 64;
pub const ACT_WOULD_BLOCK: u16 = 0x8000;

pub const SD_PROTECT_PROCESS: u32 = 1;
pub const SD_PROTECT_FILES: u32 = 2;
pub const SD_PROTECT_BPF: u32 = 4;
pub const SD_PROTECT_MOUNTS: u32 = 8;

pub const FILTER_ANY: u8 = 0;
pub const FILTER_REQUIRE_TRUE: u8 = 1;
pub const FILTER_REQUIRE_FALSE: u8 = 2;

pub const STATE_OP_NONE: u8 = 0;
pub const STATE_OP_EQUAL: u8 = 1;
pub const STATE_OP_NOT_EQUAL: u8 = 2;

pub const UID_OP_NONE: u8 = 0;
pub const UID_OP_IN_RANGE: u8 = 1;
pub const UID_OP_NOT_IN_RANGE: u8 = 2;

pub const CIDR_OP_NONE: u8 = 0;
pub const CIDR_OP_IN: u8 = 1;
pub const CIDR_OP_NOT_IN: u8 = 2;

pub const AF_INET_VAL: u8 = 2;
pub const AF_INET6_VAL: u8 = 10;
pub const IPPROTO_TCP_VAL: u8 = 6;
pub const IPPROTO_UDP_VAL: u8 = 17;

pub const DEFAULT_ERRNO_EPERM: i32 = -1;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KernelConfig {
    pub active_bank: u32,
    pub protection_mode: u32,
    pub policy_version: u64,
    pub agent_tgid: u32,
    pub self_defense_flags: u32,
    pub init_mnt_ns: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HookSpan {
    pub start: u16,
    pub count: u16,
    pub _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProtectedInode {
    pub dev: u64,
    pub ino: u64,
}

/// 内核 `BPF_MAP_TYPE_TASK_STORAGE`（`TASK_STATE`）与仿真器共享的每任务运行时状态（424 字节，8 字节对齐，零隐式填充）。
///
/// 字节布局：
/// - `0..8`: `state_val` (`u64`)
/// - `8..16`: `start_boottime` (`u64`)
/// - `16..20`: `has_state` (`u32`)
/// - `20..24`: `follow_children` (`u32`)
/// - `24..28`: `binary_len` (`u32`)
/// - `28..32`: `ppid` (`u32`)
/// - `32..36`: `base_uid` (`u32`)
/// - `36..40`: `args_len` (`u32`)
/// - `40..168`: `binary_path` (`[u8; 128]`)
/// - `168..424`: `args` (`[u8; 256]`)
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProcStateEntry {
    pub state_val: u64,
    pub start_boottime: u64,
    pub has_state: u32,
    pub follow_children: u32,
    pub binary_len: u32,
    pub ppid: u32,
    pub base_uid: u32,
    pub args_len: u32,
    pub binary_path: [u8; PATH_PATTERN_LEN],
    pub args: [u8; ARGS_WINDOW_LEN],
}

impl Default for ProcStateEntry {
    fn default() -> Self {
        Self {
            state_val: 0,
            start_boottime: 0,
            has_state: 0,
            follow_children: 0,
            binary_len: 0,
            ppid: 0,
            base_uid: 0,
            args_len: 0,
            binary_path: [0; PATH_PATTERN_LEN],
            args: [0; ARGS_WINDOW_LEN],
        }
    }
}

/// 大规模双槽网络 CIDR 集合键（`BPF_MAP_TYPE_LPM_TRIE`，24 字节，4 字节对齐，零隐式填充）。
///
/// 字节布局：
/// - `0..4`: `prefixlen` (`u32`，固定为 `32 + cidr_bits`)
/// - `4..8`: `set_id_and_family_be` (`[u8; 4]`，大端 `((set_id as u32) << 8) | (family as u32)`)
/// - `8..24`: `addr` (`[u8; 16]`，IPv4 填前 4 字节后 12 字节清零；IPv6 填 16 字节，主机位已掩码清零)
///
/// Linux `LPM_TRIE` 从 `data[0]`（即 `set_id_and_family_be[0]`）起按 MSB-first 逐位比较，
/// 前 32 位精确锁定 `(set_id, family)`，保证不同集合与 IPv4/IPv6 地址族 100% 隔离。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NetSetLpmKey {
    pub prefixlen: u32,
    pub set_id_and_family_be: [u8; 4],
    pub addr: [u8; 16],
}

impl NetSetLpmKey {
    pub fn new(set_id: u16, family: u8, cidr_bits: u8, mut addr: [u8; 16]) -> Self {
        let max_bits = match family {
            AF_INET_VAL => 32u8,
            AF_INET6_VAL => 128u8,
            _ => 0u8,
        };
        let clamped_bits = cidr_bits.min(max_bits);
        if family == AF_INET_VAL {
            addr[4..].fill(0);
        }
        let full_bytes = (clamped_bits / 8) as usize;
        let rem_bits = clamped_bits % 8;
        if rem_bits > 0 && full_bytes < 16 {
            let mask = 0xFFu8 << (8 - rem_bits);
            addr[full_bytes] &= mask;
            addr[full_bytes + 1..].fill(0);
        } else if full_bytes < 16 {
            addr[full_bytes..].fill(0);
        }
        Self {
            prefixlen: 32 + u32::from(clamped_bits),
            set_id_and_family_be: ((u32::from(set_id) << 8) | u32::from(family)).to_be_bytes(),
            addr,
        }
    }

    pub fn set_id(&self) -> u16 {
        (u32::from_be_bytes(self.set_id_and_family_be) >> 8) as u16
    }

    pub fn family(&self) -> u8 {
        self.set_id_and_family_be[3]
    }

    pub fn cidr_bits(&self) -> u8 {
        self.prefixlen.saturating_sub(32) as u8
    }

    pub fn matches_ip(&self, set_id: u16, family: u8, ip: &[u8; 16]) -> bool {
        if self.set_id() != set_id || self.family() != family {
            return false;
        }
        let max_bits = match family {
            AF_INET_VAL => 32usize,
            AF_INET6_VAL => 128usize,
            _ => return false,
        };
        let bits = (self.cidr_bits() as usize).min(max_bits);
        let full_bytes = bits / 8;
        let rem_bits = bits % 8;
        if self.addr[..full_bytes] != ip[..full_bytes] {
            return false;
        }
        if rem_bits > 0 {
            let mask = 0xFFu8 << (8 - rem_bits);
            if (self.addr[full_bytes] & mask) != (ip[full_bytes] & mask) {
                return false;
            }
        }
        true
    }
}

/// 大规模双槽精确路径集合键（`BPF_MAP_TYPE_HASH`，136 字节，4 字节对齐，零隐式填充）。
///
/// 字节布局：
/// - `0..4`: `set_id` (`u32`)
/// - `4..8`: `_pad` (`u32`，恒为 0)
/// - `8..136`: `path` (`[u8; 128]`，NUL 填充)
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathSetKey {
    pub set_id: u32,
    pub _pad: u32,
    pub path: [u8; PATH_PATTERN_LEN],
}

impl Default for PathSetKey {
    fn default() -> Self {
        Self {
            set_id: 0,
            _pad: 0,
            path: [0; PATH_PATTERN_LEN],
        }
    }
}

impl PathSetKey {
    pub fn new(set_id: u16, path: &str) -> Self {
        let mut buf = [0u8; PATH_PATTERN_LEN];
        let bytes = path.as_bytes();
        let len = bytes.len().min(PATH_PATTERN_LEN - 1);
        buf[..len].copy_from_slice(&bytes[..len]);
        Self {
            set_id: u32::from(set_id),
            _pad: 0,
            path: buf,
        }
    }
}

/// 扁平化定长内核策略子句（584 字节，8 字节对齐，零隐式编译器填充）。
///
/// 精确字节偏移（与 `planes/host/bpf/lsm/xdr_lsm.bpf.c` 1:1 对齐）：
/// - `0..4`: `rule_num` (`u32`)
/// - `4..6`: `hook_id` (`u16`)
/// - `6..8`: `action_flags` (`u16`)
/// - `8..12`: `override_errno` (`i32`)
/// - `12..16`: `access_mask` (`u32`)
/// - `16..24`: `bin_op`, `bin_len`, `parent_bin_op`, `parent_bin_len`, `path_op`, `path_len`, `args_op`, `args_len` (`8 * u8`)
/// - `24..32`: `container_filter`, `suid_filter`, `uid_op`, `state_op`, `net_family`, `net_proto`, `net_cidr_op`, `net_prefix_len` (`8 * u8`)
/// - `32..36`: `net_set_op` (`u8`), `path_set_op` (`u8`), `parent_container_filter` (`u8`), `_pad0` (`u8`)
/// - `36..44`: `net_set_id` (`u16`), `path_set_id` (`u16`), `port_min` (`u16`), `port_max` (`u16`)
/// - `44..48`: `_pad1` (`u32`)
/// - `48..56`: `uid_min` (`u32`), `uid_max` (`u32`)
/// - `56..64`: `expected_state` (`u64`)
/// - `64..72`: `next_state` (`u64`)
/// - `72..88`: `net_addr` (`[u8; 16]`)
/// - `88..104`: `net_mask` (`[u8; 16]`)
/// - `104..136`: `rule_id` (`[u8; 32]`)
/// - `136..264`: `bin_pat` (`[u8; 128]`)
/// - `264..392`: `parent_bin_pat` (`[u8; 128]`)
/// - `392..520`: `path_pat` (`[u8; 128]`)
/// - `520..584`: `args_pat` (`[u8; 64]`)
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KernelClause {
    pub rule_num: u32,
    pub hook_id: u16,
    pub action_flags: u16,
    pub override_errno: i32,
    pub access_mask: u32,
    pub bin_op: u8,
    pub bin_len: u8,
    pub parent_bin_op: u8,
    pub parent_bin_len: u8,
    pub path_op: u8,
    pub path_len: u8,
    pub args_op: u8,
    pub args_len: u8,
    pub container_filter: u8,
    pub suid_filter: u8,
    pub uid_op: u8,
    pub state_op: u8,
    pub net_family: u8,
    pub net_proto: u8,
    pub net_cidr_op: u8,
    pub net_prefix_len: u8,
    pub net_set_op: u8,
    pub path_set_op: u8,
    pub parent_container_filter: u8,
    pub _pad0: u8,
    pub net_set_id: u16,
    pub path_set_id: u16,
    pub port_min: u16,
    pub port_max: u16,
    pub _pad1: u32,
    pub uid_min: u32,
    pub uid_max: u32,
    pub expected_state: u64,
    pub next_state: u64,
    pub net_addr: [u8; 16],
    pub net_mask: [u8; 16],
    pub rule_id: [u8; RULE_ID_LEN],
    pub bin_pat: [u8; PATH_PATTERN_LEN],
    pub parent_bin_pat: [u8; PATH_PATTERN_LEN],
    pub path_pat: [u8; PATH_PATTERN_LEN],
    pub args_pat: [u8; ARGS_PATTERN_LEN],
}

impl Default for KernelClause {
    fn default() -> Self {
        Self {
            rule_num: 0,
            hook_id: 0,
            action_flags: 0,
            override_errno: DEFAULT_ERRNO_EPERM,
            access_mask: 0,
            bin_op: STR_OP_NONE,
            bin_len: 0,
            parent_bin_op: STR_OP_NONE,
            parent_bin_len: 0,
            path_op: STR_OP_NONE,
            path_len: 0,
            args_op: STR_OP_NONE,
            args_len: 0,
            container_filter: FILTER_ANY,
            suid_filter: FILTER_ANY,
            uid_op: UID_OP_NONE,
            state_op: STATE_OP_NONE,
            net_family: 0,
            net_proto: 0,
            net_cidr_op: CIDR_OP_NONE,
            net_prefix_len: 0,
            net_set_op: SET_OP_NONE,
            path_set_op: SET_OP_NONE,
            parent_container_filter: FILTER_ANY,
            _pad0: 0,
            net_set_id: 0,
            path_set_id: 0,
            port_min: 0,
            port_max: 0,
            _pad1: 0,
            uid_min: 0,
            uid_max: 0,
            expected_state: 0,
            next_state: 0,
            net_addr: [0; 16],
            net_mask: [0; 16],
            rule_id: [0; RULE_ID_LEN],
            bin_pat: [0; PATH_PATTERN_LEN],
            parent_bin_pat: [0; PATH_PATTERN_LEN],
            path_pat: [0; PATH_PATTERN_LEN],
            args_pat: [0; ARGS_PATTERN_LEN],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LsmAuditEvent {
    pub ts_ns: u64,
    pub policy_version: u64,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub hook_id: u16,
    pub action_taken: u16,
    pub errno_ret: i32,
    pub access_ops: u32,
    pub remote_port: u16,
    pub remote_family: u8,
    pub in_container: u8,
    pub remote_addr: [u8; 16],
    pub comm: [u8; COMM_LEN],
    pub rule_id: [u8; RULE_ID_LEN],
    pub binary_path: [u8; PATH_PATTERN_LEN],
    pub target_path: [u8; PATH_PATTERN_LEN],
}

// 编译期静态字节对齐与字段偏移断言：严格匹配 lsm/xdr_lsm.bpf.c 的 Clang ABI 测量值
const _: () = {
    assert!(size_of::<KernelConfig>() == 32);
    assert!(align_of::<KernelConfig>() == 8);
    assert!(size_of::<HookSpan>() == 8);
    assert!(align_of::<HookSpan>() == 4);
    assert!(size_of::<ProtectedInode>() == 16);
    assert!(align_of::<ProtectedInode>() == 8);

    assert!(size_of::<ProcStateEntry>() == 424);
    assert!(align_of::<ProcStateEntry>() == 8);
    assert!(offset_of!(ProcStateEntry, start_boottime) == 8);
    assert!(offset_of!(ProcStateEntry, base_uid) == 32);
    assert!(offset_of!(ProcStateEntry, args_len) == 36);
    assert!(offset_of!(ProcStateEntry, binary_path) == 40);
    assert!(offset_of!(ProcStateEntry, args) == 168);

    assert!(size_of::<NetSetLpmKey>() == 24);
    assert!(align_of::<NetSetLpmKey>() == 4);
    assert!(offset_of!(NetSetLpmKey, set_id_and_family_be) == 4);
    assert!(offset_of!(NetSetLpmKey, addr) == 8);

    assert!(size_of::<PathSetKey>() == 136);
    assert!(align_of::<PathSetKey>() == 4);
    assert!(offset_of!(PathSetKey, path) == 8);

    assert!(size_of::<KernelClause>() == 584);
    assert!(align_of::<KernelClause>() == 8);
    assert!(size_of::<KernelClause>().is_multiple_of(8));
    assert!(offset_of!(KernelClause, args_op) == 22);
    assert!(offset_of!(KernelClause, args_len) == 23);
    assert!(offset_of!(KernelClause, net_set_op) == 32);
    assert!(offset_of!(KernelClause, path_set_op) == 33);
    assert!(offset_of!(KernelClause, parent_container_filter) == 34);
    assert!(offset_of!(KernelClause, _pad0) == 35);
    assert!(offset_of!(KernelClause, net_set_id) == 36);
    assert!(offset_of!(KernelClause, path_set_id) == 38);
    assert!(offset_of!(KernelClause, port_min) == 40);
    assert!(offset_of!(KernelClause, port_max) == 42);
    assert!(offset_of!(KernelClause, _pad1) == 44);
    assert!(offset_of!(KernelClause, uid_min) == 48);
    assert!(offset_of!(KernelClause, uid_max) == 52);
    assert!(offset_of!(KernelClause, expected_state) == 56);
    assert!(offset_of!(KernelClause, next_state) == 64);
    assert!(offset_of!(KernelClause, net_addr) == 72);
    assert!(offset_of!(KernelClause, net_mask) == 88);
    assert!(offset_of!(KernelClause, rule_id) == 104);
    assert!(offset_of!(KernelClause, bin_pat) == 136);
    assert!(offset_of!(KernelClause, parent_bin_pat) == 264);
    assert!(offset_of!(KernelClause, path_pat) == 392);
    assert!(offset_of!(KernelClause, args_pat) == 520);

    assert!(size_of::<LsmAuditEvent>() == 368);
    assert!(align_of::<LsmAuditEvent>() == 8);
};

#[cfg(all(target_os = "linux", feature = "aya-pod"))]
mod aya_pod {
    use super::*;
    // SAFETY: 以上结构体全部为 #[repr(C)]、零隐式填充、无指针或引用，任意位模式合法。
    unsafe impl aya::Pod for KernelConfig {}
    unsafe impl aya::Pod for HookSpan {}
    unsafe impl aya::Pod for ProtectedInode {}
    unsafe impl aya::Pod for ProcStateEntry {}
    unsafe impl aya::Pod for NetSetLpmKey {}
    unsafe impl aya::Pod for PathSetKey {}
    unsafe impl aya::Pod for KernelClause {}
}

pub fn c_bytes_to_str(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

pub fn hook_name(hook_id: u16) -> &'static str {
    match hook_id {
        HOOK_PROCESS_EXEC => "bprm_check_security",
        HOOK_FILE_OPEN => "file_open",
        HOOK_FILE_UNLINK => "inode_unlink",
        HOOK_FILE_RENAME => "inode_rename",
        HOOK_SOCKET_CONNECT => "socket_connect",
        HOOK_SOCKET_BIND => "socket_bind",
        HOOK_PTRACE => "ptrace_access_check",
        HOOK_KERNEL_MODULE => "kernel_read_file",
        HOOK_SELF_DEFENSE => "self_defense",
        HOOK_SOCKET_SENDMSG => "socket_sendmsg",
        HOOK_MEMORY_EXEC => "memory_exec",
        HOOK_CRED_ESCALATE => "cred_escalate",
        _ => "unknown_lsm",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::process::Command;

    #[test]
    fn abi_sizes_match_c_kernel_structs() {
        assert_eq!(size_of::<KernelConfig>(), 32);
        assert_eq!(align_of::<KernelConfig>(), 8);
        assert_eq!(size_of::<HookSpan>(), 8);
        assert_eq!(align_of::<HookSpan>(), 4);
        assert_eq!(size_of::<ProtectedInode>(), 16);
        assert_eq!(align_of::<ProtectedInode>(), 8);
        assert_eq!(size_of::<ProcStateEntry>(), 424);
        assert_eq!(align_of::<ProcStateEntry>(), 8);
        assert_eq!(size_of::<NetSetLpmKey>(), 24);
        assert_eq!(align_of::<NetSetLpmKey>(), 4);
        assert_eq!(size_of::<PathSetKey>(), 136);
        assert_eq!(align_of::<PathSetKey>(), 4);
        assert_eq!(size_of::<KernelClause>(), 584);
        assert_eq!(align_of::<KernelClause>(), 8);
        assert_eq!(offset_of!(KernelClause, net_set_op), 32);
        assert_eq!(offset_of!(KernelClause, path_set_op), 33);
        assert_eq!(offset_of!(KernelClause, parent_container_filter), 34);
        assert_eq!(offset_of!(KernelClause, _pad0), 35);
        assert_eq!(offset_of!(KernelClause, net_set_id), 36);
        assert_eq!(size_of::<LsmAuditEvent>(), 368);
        assert_eq!(align_of::<LsmAuditEvent>(), 8);
    }

    #[test]
    fn net_set_lpm_key_isolates_set_id_and_family_and_masks_host_bits() {
        let mut v4_dirty = [0u8; 16];
        v4_dirty[..4].copy_from_slice(&[198, 51, 100, 255]);
        v4_dirty[15] = 0xAA;
        let k4 = NetSetLpmKey::new(7, AF_INET_VAL, 24, v4_dirty);
        assert_eq!(k4.prefixlen, 56);
        assert_eq!(k4.set_id(), 7);
        assert_eq!(k4.family(), AF_INET_VAL);
        assert_eq!(k4.cidr_bits(), 24);
        assert_eq!(&k4.addr[..4], &[198, 51, 100, 0]);
        assert_eq!(&k4.addr[4..], &[0u8; 12]);

        let mut hit = [0u8; 16];
        hit[..4].copy_from_slice(&[198, 51, 100, 42]);
        assert!(k4.matches_ip(7, AF_INET_VAL, &hit));
        assert!(!k4.matches_ip(8, AF_INET_VAL, &hit));
        assert!(!k4.matches_ip(7, AF_INET6_VAL, &hit));
    }

    /// 若当前构建机安装了支持 `bpfel` target 的 LLVM clang（如 Linux CI 或 macOS Homebrew LLVM），
    /// 直接对 `lsm/xdr_lsm.bpf.c` 执行 `-O2 -g -Wall -Wextra -Werror` 实测编译，杜绝内核 C 代码静默腐化。
    #[test]
    fn bpf_lsm_c_compiles_cleanly_with_llvm_clang_when_available() {
        let candidates = [
            std::env::var("BPF_CLANG").ok(),
            Some("/opt/homebrew/opt/llvm/bin/clang".to_string()),
            Some("clang".to_string()),
        ];
        let Some(clang) = candidates.into_iter().flatten().find(|bin| {
            Command::new(bin)
                .arg("-print-targets")
                .output()
                .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("bpfel"))
        }) else {
            return;
        };

        let src =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../planes/host/bpf/lsm/xdr_lsm.bpf.c");
        let out = std::env::temp_dir().join(format!("xdr_lsm_test_{}.bpf.o", uuid::Uuid::new_v4()));
        let res = Command::new(&clang)
            .args([
                "-target", "bpfel", "-O2", "-g", "-Wall", "-Wextra", "-Werror", "-c",
            ])
            .arg(&src)
            .arg("-o")
            .arg(&out)
            .output()
            .expect("调用 LLVM clang 编译 BPF-LSM 程序失败");
        let _ = std::fs::remove_file(&out);
        assert!(
            res.status.success(),
            "xdr_lsm.bpf.c 编译失败:\n{}",
            String::from_utf8_lossy(&res.stderr)
        );
    }
}
