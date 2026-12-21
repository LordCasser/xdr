//! 声明式 `LsmPolicy` 到内核定长线性表（`HookSpan` + `KernelClause`）的静态校验编译器。
//!
//! 编译器承担三项关键安全职责：
//! 1. **防自锁静态门禁（Anti-Self-Lockout）**：拦截任何未加父进程/容器/状态限定的全局根路径、系统 `init`/`systemd`、
//!    基础 Shell（`/bin/sh`、`/bin/bash`）、核心动态库目录或全网段 `0.0.0.0/0` 阻断规则，杜绝误发策略锁死宿主机；
//! 2. **反恒真逻辑校验**：禁止在负向操作符（`NotIn` / `NotPrefix` / `NotPostfix` / `negateCidrs`）中传入多个候选值，
//!    防止笛卡尔积展开成 `OR` 子句后退化为恒真条件；
//! 3. **Verifier 友好定长编码**：将多选择器与正多值条件展开为按 `hook_id` 连续分区的定长 `KernelClause` 数组，
//!    严格把控单 Hook 扫描上限（`MAX_SCAN_PER_HOOK = 32`）与单槽总上限（`MAX_CLAUSES_PER_BANK = 256`）。

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

use super::abi::{
    self, ARGS_PATTERN_LEN, HookSpan, KernelClause, MAX_CLAUSES_PER_BANK, MAX_HOOK_SLOTS,
    MAX_NET_SET_ENTRIES, MAX_PATH_SET_ENTRIES, MAX_SCAN_PER_HOOK, NetSetLpmKey, PATH_PATTERN_LEN,
    POSTFIX_MAX_LEN, PathSetKey, RULE_ID_LEN,
};
use super::model::{
    ActionKind, ArgsPredicate, BinaryPredicate, FileOp, HookPoint, LsmPolicy, NetworkPredicate,
    PathPredicate, PolicyRule, PortRange, ProcessPredicate, ProtectionMode, RuleSelector,
    SelfDefenseConfig, StateMatchOp, StateMutation, StringOp,
};

/// 经静态校验与分区扁平化后的已编译内核策略计划，可直接原子刷入非活跃 BPF Map 槽位或装入用户态仿真器。
#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    pub version: u64,
    pub mode: ProtectionMode,
    pub self_defense: SelfDefenseConfig,
    pub spans: [HookSpan; MAX_HOOK_SLOTS],
    pub clauses: Vec<KernelClause>,
    /// 双槽 `BPF_MAP_TYPE_LPM_TRIE` 网络 CIDR 集合条目（按 `set_id` + 地址族隔离）
    pub net_sets: Vec<NetSetLpmKey>,
    /// 双槽 `BPF_MAP_TYPE_HASH` 精确绝对路径集合条目
    pub path_sets: Vec<PathSetKey>,
    /// `rule_id -> ioa_id` 映射表，供用户态消费 `RingBuf` 审计事件时回填平台 IOA 标识
    pub rule_ioas: BTreeMap<String, String>,
    pub active_rule_count: usize,
}

impl Default for CompiledPolicy {
    fn default() -> Self {
        Self {
            version: 0,
            mode: ProtectionMode::Disabled,
            self_defense: SelfDefenseConfig::default(),
            spans: [HookSpan::default(); MAX_HOOK_SLOTS],
            clauses: Vec::new(),
            net_sets: Vec::new(),
            path_sets: Vec::new(),
            rule_ioas: BTreeMap::new(),
            active_rule_count: 0,
        }
    }
}

struct NetSetMeta {
    id: u16,
    has_global_wildcard: bool,
}

struct PathSetMeta {
    id: u16,
    critical_exec_hit: Option<String>,
    critical_read_hit: Option<String>,
}

struct CompiledSets {
    net_sets: Vec<NetSetLpmKey>,
    path_sets: Vec<PathSetKey>,
    net_meta: BTreeMap<String, NetSetMeta>,
    path_meta: BTreeMap<String, PathSetMeta>,
}

#[derive(Clone, Copy)]
struct ParsedCidr {
    family: u8,
    op: u8,
    prefix_len: u8,
    addr: [u8; 16],
    mask: [u8; 16],
}

impl Default for ParsedCidr {
    fn default() -> Self {
        Self {
            family: 0,
            op: abi::CIDR_OP_NONE,
            prefix_len: 0,
            addr: [0; 16],
            mask: [0; 16],
        }
    }
}

const CRITICAL_SYSTEM_EXES: &[&str] = &[
    "/sbin/init",
    "/lib/systemd/systemd",
    "/usr/lib/systemd/systemd",
    "/usr/bin/systemctl",
    "/bin/systemctl",
    "/bin/sh",
    "/usr/bin/sh",
    "/bin/bash",
    "/usr/bin/bash",
    "/usr/sbin/sshd",
    "/sbin/sshd",
];

const CRITICAL_READ_ROOTS: &[&str] = &["/", "/usr", "/lib", "/lib64", "/bin", "/sbin", "/proc"];

/// 合并 `/usr`、多架构目录及动态链接器/缓存核心探测路径，同时覆盖直接路径规则与命名 `pathSets` 防自锁检查。
const CRITICAL_READ_PROBES: &[&str] = &[
    "/lib/libc.so.6",
    "/lib64/libc.so.6",
    "/usr/lib/libc.so.6",
    "/usr/lib64/libc.so.6",
    "/lib/x86_64-linux-gnu/libc.so.6",
    "/usr/lib/x86_64-linux-gnu/libc.so.6",
    "/lib/aarch64-linux-gnu/libc.so.6",
    "/usr/lib/aarch64-linux-gnu/libc.so.6",
    "/lib64/ld-linux-x86-64.so.2",
    "/usr/lib64/ld-linux-x86-64.so.2",
    "/lib/ld-linux-aarch64.so.1",
    "/etc/ld.so.cache",
];

pub fn compile(policy: &LsmPolicy) -> Result<CompiledPolicy, String> {
    compile_with_protected_exes(policy, &[])
}

/// 静态校验并编译声明式内核 LSM 策略，同时将 `extra_protected_exes`（例如 `xdr-ctl` / `xdr-master`
/// 预检标准部署路径 `"/usr/local/bin/xdr-agent"`、`"/usr/bin/xdr-agent"`）纳入防自锁保护清单。
pub fn compile_with_protected_exes(
    policy: &LsmPolicy,
    extra_protected_exes: &[&str],
) -> Result<CompiledPolicy, String> {
    if policy.mode == ProtectionMode::Disabled {
        return Ok(CompiledPolicy {
            version: policy.version,
            mode: ProtectionMode::Disabled,
            self_defense: policy.self_defense,
            ..CompiledPolicy::default()
        });
    }

    let mut protected_exes: Vec<String> = Vec::with_capacity(extra_protected_exes.len() + 1);
    if let Some(self_exe) = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(&p).ok().or(Some(p)))
        .map(|p| p.to_string_lossy().into_owned())
    {
        protected_exes.push(self_exe);
    }
    for exe in extra_protected_exes {
        let trimmed = exe.trim();
        if !trimmed.is_empty() && !protected_exes.iter().any(|existing| existing == trimmed) {
            protected_exes.push(trimmed.to_string());
        }
    }

    let compiled_sets = compile_named_sets(policy, &protected_exes)?;

    let mut seen_ids = HashSet::with_capacity(policy.rules.len());
    let mut rule_ioas = BTreeMap::new();
    let mut by_hook: BTreeMap<u16, Vec<KernelClause>> = BTreeMap::new();

    for (rule_idx, rule) in policy.rules.iter().enumerate() {
        validate_rule_id(&rule.id)?;
        if !seen_ids.insert(rule.id.as_str()) {
            return Err(format!("策略中存在重复的规则 ID: {:?}", rule.id));
        }
        if let Some(ioa) = &rule.ioa_id
            && !ioa.trim().is_empty()
        {
            rule_ioas.insert(rule.id.clone(), ioa.trim().to_string());
        }

        if rule.selectors.is_empty() {
            return Err(format!(
                "规则 {:?} 未定义任何 selector，拒绝无条件全局匹配",
                rule.id
            ));
        }

        let hook_id = rule.hook.to_abi();
        let expanded = compile_rule(rule_idx as u32, rule, &compiled_sets, &protected_exes)?;
        let bucket = by_hook.entry(hook_id).or_default();
        if bucket.len() + expanded.len() > MAX_SCAN_PER_HOOK {
            return Err(format!(
                "挂载点 {} 的展开子句数超过内核 Verifier 扫描上限 {}（当前累计 {}）",
                abi::hook_name(hook_id),
                MAX_SCAN_PER_HOOK,
                bucket.len() + expanded.len()
            ));
        }
        bucket.extend(expanded);
    }

    let total_clauses: usize = by_hook.values().map(Vec::len).sum();
    if total_clauses > MAX_CLAUSES_PER_BANK {
        return Err(format!(
            "编译后总子句数 {} 超过单槽容量上限 {}",
            total_clauses, MAX_CLAUSES_PER_BANK
        ));
    }

    let mut spans = [HookSpan::default(); MAX_HOOK_SLOTS];
    let mut clauses = Vec::with_capacity(total_clauses);
    for (hook_id, hook_clauses) in by_hook {
        let slot = hook_id as usize;
        if slot >= MAX_HOOK_SLOTS {
            return Err(format!("非法 hook_id: {hook_id}"));
        }
        let start = clauses.len() as u16;
        let count = hook_clauses.len() as u16;
        spans[slot] = HookSpan {
            start,
            count,
            _pad: 0,
        };
        clauses.extend(hook_clauses);
    }

    Ok(CompiledPolicy {
        version: policy.version,
        mode: policy.mode,
        self_defense: policy.self_defense,
        spans,
        clauses,
        net_sets: compiled_sets.net_sets,
        path_sets: compiled_sets.path_sets,
        rule_ioas,
        active_rule_count: policy.rules.len(),
    })
}

fn validate_set_name(kind: &str, name: &str) -> Result<(), String> {
    if name.is_empty() || name.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err(format!("{kind} 集合名称 {:?} 不能为空或包含控制字符", name));
    }
    Ok(())
}

fn compile_named_sets(
    policy: &LsmPolicy,
    protected_exes: &[String],
) -> Result<CompiledSets, String> {
    let mut net_sets = Vec::new();
    let mut net_meta = BTreeMap::new();
    let mut seen_net_keys = HashSet::new();

    for (idx, (name, cidrs)) in policy.network_sets.iter().enumerate() {
        validate_set_name("networkSets", name)?;
        let set_id =
            u16::try_from(idx + 1).map_err(|_| format!("networkSets 数量超出上限 {}", u16::MAX))?;
        if cidrs.is_empty() {
            return Err(format!("networkSets[{:?}] 不能为空列表", name));
        }
        let mut has_global_wildcard = false;
        let ctx = format!("networkSets[{name}]");
        for raw in cidrs {
            let parsed = parse_cidr(&ctx, raw, abi::CIDR_OP_IN)?;
            if parsed.prefix_len == 0 {
                has_global_wildcard = true;
            }
            let key = NetSetLpmKey::new(set_id, parsed.family, parsed.prefix_len, parsed.addr);
            if seen_net_keys.insert(key) {
                if net_sets.len() >= MAX_NET_SET_ENTRIES {
                    return Err(format!(
                        "networkSets 总条目数超过内核 LPM_TRIE 容量上限 {}",
                        MAX_NET_SET_ENTRIES
                    ));
                }
                net_sets.push(key);
            }
        }
        net_meta.insert(
            name.clone(),
            NetSetMeta {
                id: set_id,
                has_global_wildcard,
            },
        );
    }

    let mut path_sets = Vec::new();
    let mut path_meta = BTreeMap::new();
    let mut seen_path_keys = HashSet::new();

    for (idx, (name, paths)) in policy.path_sets.iter().enumerate() {
        validate_set_name("pathSets", name)?;
        let set_id =
            u16::try_from(idx + 1).map_err(|_| format!("pathSets 数量超出上限 {}", u16::MAX))?;
        if paths.is_empty() {
            return Err(format!("pathSets[{:?}] 不能为空列表", name));
        }
        let mut critical_exec_hit = None;
        let mut critical_read_hit = None;
        for raw in paths {
            if raw.is_empty() {
                return Err(format!("pathSets[{:?}] 包含空路径", name));
            }
            if raw.as_bytes().contains(&0) {
                return Err(format!(
                    "pathSets[{:?}] 路径 {:?} 包含非法 NUL 字节",
                    name, raw
                ));
            }
            if !raw.starts_with('/') {
                return Err(format!(
                    "pathSets[{:?}] 路径 {:?} 必须是以 '/' 开头的绝对路径",
                    name, raw
                ));
            }
            if raw.len() >= PATH_PATTERN_LEN {
                return Err(format!(
                    "pathSets[{:?}] 路径 {:?} 长度 {} 超过内核上限 {}",
                    name,
                    raw,
                    raw.len(),
                    PATH_PATTERN_LEN - 1
                ));
            }
            if critical_exec_hit.is_none()
                && (CRITICAL_SYSTEM_EXES.contains(&raw.as_str())
                    || protected_exes.iter().any(|exe| exe == raw))
            {
                critical_exec_hit = Some(raw.clone());
            }
            if critical_read_hit.is_none()
                && (CRITICAL_READ_ROOTS.contains(&raw.as_str())
                    || CRITICAL_READ_PROBES.contains(&raw.as_str()))
            {
                critical_read_hit = Some(raw.clone());
            }

            let key = PathSetKey::new(set_id, raw);
            if seen_path_keys.insert(key) {
                if path_sets.len() >= MAX_PATH_SET_ENTRIES {
                    return Err(format!(
                        "pathSets 总条目数超过内核 HASH 容量上限 {}",
                        MAX_PATH_SET_ENTRIES
                    ));
                }
                path_sets.push(key);
            }
        }
        path_meta.insert(
            name.clone(),
            PathSetMeta {
                id: set_id,
                critical_exec_hit,
                critical_read_hit,
            },
        );
    }

    Ok(CompiledSets {
        net_sets,
        path_sets,
        net_meta,
        path_meta,
    })
}

fn validate_rule_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() >= RULE_ID_LEN {
        return Err(format!(
            "规则 ID {:?} 长度必须在 1..={} 字节之间",
            id,
            RULE_ID_LEN - 1
        ));
    }
    if id.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err(format!("规则 ID {:?} 含非法控制字符或空字节", id));
    }
    Ok(())
}

fn compile_rule(
    rule_num: u32,
    rule: &PolicyRule,
    sets: &CompiledSets,
    protected_exes: &[String],
) -> Result<Vec<KernelClause>, String> {
    let is_blocking = matches!(rule.action.kind, ActionKind::Override | ActionKind::Sigkill);
    let override_errno = normalize_errno(rule.action.errno)?;
    let mut base_action_flags = match rule.action.kind {
        ActionKind::Post => abi::ACT_POST,
        ActionKind::Override => abi::ACT_OVERRIDE,
        ActionKind::Sigkill => abi::ACT_OVERRIDE | abi::ACT_SIGKILL,
    };
    let mut next_state = 0u64;
    if let Some(mutation) = rule.action.update_state {
        match mutation {
            StateMutation::Set(v) => {
                base_action_flags |= abi::ACT_STATE_SET;
                next_state = v;
            }
            StateMutation::Delete => {
                base_action_flags |= abi::ACT_STATE_DELETE;
            }
        }
    }

    let mut rule_id_buf = [0u8; RULE_ID_LEN];
    rule_id_buf[..rule.id.len()].copy_from_slice(rule.id.as_bytes());

    let mut out = Vec::new();
    for (sel_idx, sel) in rule.selectors.iter().enumerate() {
        validate_selector(
            &rule.id,
            sel_idx,
            rule.hook,
            sel,
            is_blocking,
            sets,
            protected_exes,
        )?;

        let bins = expand_string_pred(
            &rule.id,
            "matchBinaries",
            sel.match_binaries
                .as_ref()
                .map(|b| (b.operator, b.values.as_slice())),
        )?;
        let follow_children = sel
            .match_binaries
            .as_ref()
            .is_some_and(|b| b.follow_children);

        let parent_bins = expand_string_pred(
            &rule.id,
            "matchParentBinaries",
            sel.match_parent_binaries
                .as_ref()
                .map(|b| (b.operator, b.values.as_slice())),
        )?;

        let paths = expand_string_pred(
            &rule.id,
            "matchPaths",
            sel.match_paths
                .as_ref()
                .map(|p| (p.operator, p.values.as_slice())),
        )?;
        let access_mask = sel
            .match_paths
            .as_ref()
            .map_or(0u32, |p| encode_access_mask(&p.operations));

        let args_list = expand_args_pred(&rule.id, sel.match_args.as_ref())?;
        let strict_zero_toctou = sel
            .match_args
            .as_ref()
            .is_some_and(|a| a.strict_zero_toctou);

        let (net_set_op, net_set_id) = match &sel.match_network_set {
            None => (abi::SET_OP_NONE, 0u16),
            Some(pred) => {
                let meta = sets.net_meta.get(&pred.set).ok_or_else(|| {
                    format!(
                        "规则 {:?} 引用了未定义的 networkSet {:?}",
                        rule.id, pred.set
                    )
                })?;
                let op = if pred.negate {
                    abi::SET_OP_NOT_IN
                } else {
                    abi::SET_OP_IN
                };
                (op, meta.id)
            }
        };

        let (path_set_op, path_set_id) = match &sel.match_path_set {
            None => (abi::SET_OP_NONE, 0u16),
            Some(pred) => {
                let meta = sets.path_meta.get(&pred.set).ok_or_else(|| {
                    format!("规则 {:?} 引用了未定义的 pathSet {:?}", rule.id, pred.set)
                })?;
                let op = if pred.negate {
                    abi::SET_OP_NOT_IN
                } else {
                    abi::SET_OP_IN
                };
                (op, meta.id)
            }
        };

        let (cidrs, ports, net_proto) = expand_network_pred(&rule.id, sel.match_network.as_ref())?;
        let proc_fields = encode_process_pred(&rule.id, sel.match_process.as_ref())?;

        for &(bin_op, bin_len, bin_pat) in &bins {
            for &(parent_bin_op, parent_bin_len, parent_bin_pat) in &parent_bins {
                for &(path_op, path_len, path_pat) in &paths {
                    for &(args_op, args_len, args_pat) in &args_list {
                        for &cidr in &cidrs {
                            for &(port_min, port_max) in &ports {
                                let mut action_flags = base_action_flags;
                                if follow_children {
                                    action_flags |= abi::ACT_FOLLOW_CHILDREN;
                                }
                                if strict_zero_toctou {
                                    action_flags |= abi::ACT_STRICT_ZERO_TOCTOU;
                                }
                                out.push(KernelClause {
                                    rule_num,
                                    hook_id: rule.hook.to_abi(),
                                    action_flags,
                                    override_errno,
                                    access_mask,
                                    bin_op,
                                    bin_len,
                                    parent_bin_op,
                                    parent_bin_len,
                                    path_op,
                                    path_len,
                                    args_op,
                                    args_len,
                                    container_filter: proc_fields.container_filter,
                                    suid_filter: proc_fields.suid_filter,
                                    uid_op: proc_fields.uid_op,
                                    state_op: proc_fields.state_op,
                                    net_family: cidr.family,
                                    net_proto,
                                    net_cidr_op: cidr.op,
                                    net_prefix_len: cidr.prefix_len,
                                    net_set_op,
                                    path_set_op,
                                    parent_container_filter: proc_fields.parent_container_filter,
                                    _pad0: 0,
                                    net_set_id,
                                    path_set_id,
                                    port_min,
                                    port_max,
                                    _pad1: 0,
                                    uid_min: proc_fields.uid_min,
                                    uid_max: proc_fields.uid_max,
                                    expected_state: proc_fields.expected_state,
                                    next_state,
                                    net_addr: cidr.addr,
                                    net_mask: cidr.mask,
                                    rule_id: rule_id_buf,
                                    bin_pat,
                                    parent_bin_pat,
                                    path_pat,
                                    args_pat,
                                });
                                if out.len() > MAX_SCAN_PER_HOOK {
                                    return Err(format!(
                                        "规则 {:?} 笛卡尔展开子句过多（>{}），请拆分为独立前缀或精简端口段",
                                        rule.id, MAX_SCAN_PER_HOOK
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(out)
}

fn normalize_errno(errno: Option<i32>) -> Result<i32, String> {
    match errno {
        None => Ok(abi::DEFAULT_ERRNO_EPERM),
        Some(0) => Err("阻断错误码 errno 不能为 0".into()),
        Some(v) => {
            let neg = if v > 0 { -v } else { v };
            if neg < -4095 {
                return Err(format!("非法内核错误码 errno: {v}"));
            }
            Ok(neg)
        }
    }
}

fn validate_selector(
    rule_id: &str,
    sel_idx: usize,
    hook: HookPoint,
    sel: &RuleSelector,
    is_blocking: bool,
    sets: &CompiledSets,
    protected_exes: &[String],
) -> Result<(), String> {
    let has_net = sel
        .match_network
        .as_ref()
        .is_some_and(|n| !n.cidrs.is_empty() || !n.ports.is_empty() || n.protocol.is_some());
    let has_proc = sel.match_process.as_ref().is_some_and(|p| {
        p.uid_range.is_some()
            || p.in_container.is_some()
            || p.parent_in_container.is_some()
            || p.suid_or_sgid.is_some()
            || p.match_state.is_some()
    });
    let has_any = sel.match_binaries.is_some()
        || sel.match_parent_binaries.is_some()
        || sel.match_paths.is_some()
        || sel.match_args.is_some()
        || has_net
        || sel.match_network_set.is_some()
        || sel.match_path_set.is_some()
        || has_proc;

    if !has_any {
        return Err(format!(
            "规则 {:?} 的第 {} 个 selector 为空，禁止无条件通配规则",
            rule_id,
            sel_idx + 1
        ));
    }

    if sel.match_args.is_some() && hook != HookPoint::ProcessExec {
        return Err(format!(
            "规则 {:?} 在非进程执行挂载点 {:?} 上配置了 matchArgs（仅 ProcessExec 支持）",
            rule_id, hook
        ));
    }

    if has_net
        && !matches!(
            hook,
            HookPoint::SocketConnect | HookPoint::SocketSendmsg | HookPoint::SocketBind
        )
    {
        return Err(format!(
            "规则 {:?} 在非网络挂载点 {:?} 上配置了 matchNetwork",
            rule_id, hook
        ));
    }

    if let Some(net_set) = &sel.match_network_set {
        if !matches!(
            hook,
            HookPoint::SocketConnect | HookPoint::SocketSendmsg | HookPoint::SocketBind
        ) {
            return Err(format!(
                "规则 {:?} 在非网络挂载点 {:?} 上配置了 matchNetworkSet",
                rule_id, hook
            ));
        }
        if !sets.net_meta.contains_key(&net_set.set) {
            return Err(format!(
                "规则 {:?} 引用了未定义的 networkSet {:?}",
                rule_id, net_set.set
            ));
        }
    }

    if let Some(path_set) = &sel.match_path_set {
        if !matches!(
            hook,
            HookPoint::FileOpen
                | HookPoint::FileUnlink
                | HookPoint::FileRename
                | HookPoint::ProcessExec
                | HookPoint::KernelModuleLoad
        ) {
            return Err(format!(
                "规则 {:?} 在不支持路径集合的挂载点 {:?} 上配置了 matchPathSet",
                rule_id, hook
            ));
        }
        if !sets.path_meta.contains_key(&path_set.set) {
            return Err(format!(
                "规则 {:?} 引用了未定义的 pathSet {:?}",
                rule_id, path_set.set
            ));
        }
    }

    if is_blocking {
        enforce_anti_self_lockout(rule_id, hook, sel, sets, protected_exes)?;
    }

    Ok(())
}

fn is_positive_uid_scope(p: &ProcessPredicate) -> bool {
    p.uid_range
        .is_some_and(|r| if p.negate_uid { r.min == 0 } else { r.min > 0 })
}

fn is_positive_state_scope(p: &ProcessPredicate) -> bool {
    p.match_state
        .is_some_and(|sp| sp.operator == StateMatchOp::Equal)
}

fn is_positive_non_critical_binary_scope(
    rule_id: &str,
    pred: Option<&BinaryPredicate>,
    protected_exes: &[String],
) -> bool {
    pred.is_some_and(|b| {
        !b.operator.is_negative()
            && check_exec_pred_lockout(rule_id, "matchBinaries", b, protected_exes).is_ok()
    })
}

/// 防自锁核心门禁：
/// 1. 仅认可**正向**收敛谓词（非负向 `matchBinaries`/`matchParentBinaries`、`StateMatchOp::Equal`、排除 root 的 `uidRange`、`inContainer=true`），彻底封堵负向谓词绕过；
/// 2. 对 `memory_exec`（`file_mprotect`/`mmap_file`）与 `cred_escalate` 阻断强制要求正向作用域收敛，防止误杀合法 JIT 运行时或锁死 `sudo`/`su`/`sshd`/容器运行时；
/// 3. 对缺少正向收敛的宿主全局阻断规则，拦截封死系统 `init`/`systemd`/`sshd`、基础 Shell、Agent 自身、核心只读库目录/动态链接器、未限定取反集合（`matchPathSet/matchNetworkSet { negate: true }`）或全局/取反外连网段。
fn enforce_anti_self_lockout(
    rule_id: &str,
    hook: HookPoint,
    sel: &RuleSelector,
    sets: &CompiledSets,
    protected_exes: &[String],
) -> Result<(), String> {
    let scoped_by_bin =
        is_positive_non_critical_binary_scope(rule_id, sel.match_binaries.as_ref(), protected_exes);
    let scoped_by_parent = is_positive_non_critical_binary_scope(
        rule_id,
        sel.match_parent_binaries.as_ref(),
        protected_exes,
    );

    if matches!(hook, HookPoint::MemoryExec | HookPoint::CredEscalate) {
        let has_scope = scoped_by_bin
            || scoped_by_parent
            || sel.match_process.as_ref().is_some_and(|p| {
                p.in_container == Some(true)
                    || is_positive_uid_scope(p)
                    || is_positive_state_scope(p)
            });
        if !has_scope {
            return match hook {
                HookPoint::MemoryExec => Err(format!(
                    "防自锁拦截：规则 {:?} 在 memory_exec（file_mprotect）挂点配置了未限定正向作用域的全局阻断，可能误杀 JVM/V8/Python/LuaJIT 等合法 JIT 运行时（须至少限定正向非核心 matchBinaries、正向 matchParentBinaries、inContainer=true、排除 root 的 uidRange 或 Equal matchState 之一）",
                    rule_id
                )),
                HookPoint::CredEscalate => Err(format!(
                    "防自锁拦截：规则 {:?} 在 cred_escalate 挂点配置了未限定正向作用域的全局阻断，可能阻断 sudo/su/sshd 及容器运行时合法凭据切换导致宿主机锁死（须至少限定正向非核心 matchBinaries、正向 matchParentBinaries、inContainer=true、排除 root 的 uidRange 或 Equal matchState 之一）",
                    rule_id
                )),
                _ => unreachable!(),
            };
        }
        return Ok(());
    }

    let narrowed_by_context = scoped_by_parent
        || sel
            .match_args
            .as_ref()
            .is_some_and(|a| !a.operator.is_negative())
        || sel.match_process.as_ref().is_some_and(|p| {
            p.in_container == Some(true)
                || is_positive_state_scope(p)
                || p.suid_or_sgid == Some(true)
                || is_positive_uid_scope(p)
        });

    if narrowed_by_context {
        return Ok(());
    }

    match hook {
        HookPoint::ProcessExec => {
            if !scoped_by_bin
                && sel.match_binaries.is_none()
                && sel.match_paths.is_none()
                && sel.match_path_set.is_none()
            {
                return Err(format!(
                    "防自锁拦截：规则 {:?} 在宿主机全局 ProcessExec 挂点未限定正向作用域或目标二进制/路径集合（须至少限定正向非核心 matchBinaries/matchPaths/matchPathSet、正向 matchParentBinaries、inContainer=true、排除 root 的 uidRange、suidOrSgid=true 或 Equal matchState 之一）",
                    rule_id
                ));
            }
            if let Some(bin) = &sel.match_binaries {
                check_exec_pred_lockout(rule_id, "matchBinaries", bin, protected_exes)?;
            }
            if let Some(path) = &sel.match_paths {
                let as_bin = BinaryPredicate {
                    operator: path.operator,
                    values: path.values.clone(),
                    follow_children: false,
                };
                check_exec_pred_lockout(rule_id, "matchPaths", &as_bin, protected_exes)?;
            }
            if let Some(path_set) = &sel.match_path_set {
                if path_set.negate && !scoped_by_bin {
                    return Err(format!(
                        "防自锁拦截：规则 {:?} 在未限定正向上下文作用域的前提下使用取反 matchPathSet {:?} 阻断宿主机执行",
                        rule_id, path_set.set
                    ));
                }
                if !path_set.negate
                    && let Some(hit) = sets
                        .path_meta
                        .get(&path_set.set)
                        .and_then(|m| m.critical_exec_hit.as_deref())
                {
                    return Err(format!(
                        "防自锁拦截：规则 {:?} 引用的 pathSet {:?} 在宿主机全局范围内会阻断关键系统或 Agent 程序 {:?}",
                        rule_id, path_set.set, hit
                    ));
                }
            }
        }
        HookPoint::FileOpen => {
            let affects_read_or_exec = sel.match_paths.as_ref().is_none_or(|p| {
                p.operations.is_empty()
                    || p.operations
                        .iter()
                        .any(|op| matches!(op, FileOp::Read | FileOp::Exec))
            });
            if !scoped_by_bin {
                if affects_read_or_exec && sel.match_paths.is_none() && sel.match_path_set.is_none()
                {
                    return Err(format!(
                        "防自锁拦截：规则 {:?} 在宿主机全局 FileOpen 挂点未限定正向进程、正向上下文或目标路径/路径集合，会阻断核心系统文件读取/加载",
                        rule_id
                    ));
                }
                if let Some(path_set) = &sel.match_path_set
                    && path_set.negate
                {
                    return Err(format!(
                        "防自锁拦截：规则 {:?} 在未限定正向进程或上下文作用域的前提下使用取反 matchPathSet {:?}",
                        rule_id, path_set.set
                    ));
                }
                if affects_read_or_exec {
                    if let Some(path) = &sel.match_paths {
                        check_file_open_lockout(rule_id, path)?;
                    }
                    if let Some(path_set) = &sel.match_path_set
                        && !path_set.negate
                        && let Some(hit) = sets
                            .path_meta
                            .get(&path_set.set)
                            .and_then(|m| m.critical_read_hit.as_deref())
                    {
                        return Err(format!(
                            "防自锁拦截：规则 {:?} 引用的 pathSet {:?} 在未限定进程的前提下全局阻断核心系统目录 {:?} 的读取/加载",
                            rule_id, path_set.set, hit
                        ));
                    }
                }
            }
        }
        HookPoint::FileUnlink | HookPoint::FileRename | HookPoint::KernelModuleLoad => {
            if !scoped_by_bin
                && let Some(path_set) = &sel.match_path_set
                && path_set.negate
            {
                return Err(format!(
                    "防自锁拦截：规则 {:?} 在未限定正向进程或上下文作用域的前提下使用取反 matchPathSet {:?}",
                    rule_id, path_set.set
                ));
            }
        }
        HookPoint::SocketConnect | HookPoint::SocketSendmsg | HookPoint::SocketBind => {
            let scoped_by_narrow_port = sel.match_network.as_ref().is_some_and(|n| {
                !n.ports.is_empty()
                    && n.ports
                        .iter()
                        .all(|p| p.max > 0 && p.min <= p.max && u32::from(p.max - p.min) < 1024)
            });
            if !scoped_by_bin {
                if !scoped_by_narrow_port
                    && sel
                        .match_network
                        .as_ref()
                        .is_none_or(|n| n.cidrs.is_empty())
                    && sel.match_network_set.is_none()
                {
                    return Err(format!(
                        "防自锁拦截：规则 {:?} 在宿主机全局 {:?} 挂点未限定正向进程、窄端口、正向上下文或非空目标网段/网络集合",
                        rule_id, hook
                    ));
                }
                if let Some(net) = &sel.match_network {
                    if net.negate_cidrs && !net.cidrs.is_empty() {
                        return Err(format!(
                            "防自锁拦截：规则 {:?} 在未限定正向进程或上下文作用域的前提下使用 negateCidrs=true 全局阻断外连网段 {:?}",
                            rule_id, net.cidrs
                        ));
                    }
                    if !net.negate_cidrs && !scoped_by_narrow_port {
                        for cidr in &net.cidrs {
                            let is_wildcard = parse_cidr(rule_id, cidr.trim(), abi::CIDR_OP_IN)
                                .is_ok_and(|c| c.prefix_len == 0);
                            if is_wildcard {
                                return Err(format!(
                                    "防自锁拦截：规则 {:?} 在未限定正向进程或窄端口的前提下全局阻断外连 CIDR {:?}",
                                    rule_id, cidr
                                ));
                            }
                        }
                    }
                }
                if let Some(net_set) = &sel.match_network_set {
                    if net_set.negate {
                        return Err(format!(
                            "防自锁拦截：规则 {:?} 在未限定正向进程或上下文作用域的前提下使用取反 matchNetworkSet {:?}",
                            rule_id, net_set.set
                        ));
                    }
                    if !scoped_by_narrow_port
                        && sets
                            .net_meta
                            .get(&net_set.set)
                            .is_some_and(|m| m.has_global_wildcard)
                    {
                        return Err(format!(
                            "防自锁拦截：规则 {:?} 引用的 networkSet {:?} 包含全网段 0.0.0.0/0 或 ::/0，且未限定正向进程、窄端口或上下文作用域",
                            rule_id, net_set.set
                        ));
                    }
                }
            }
        }
        _ => {}
    }

    Ok(())
}

fn check_exec_pred_lockout(
    rule_id: &str,
    field: &str,
    pred: &BinaryPredicate,
    protected_exes: &[String],
) -> Result<(), String> {
    for critical in CRITICAL_SYSTEM_EXES {
        if string_pred_matches_sample(pred.operator, &pred.values, critical) {
            return Err(format!(
                "防自锁拦截：规则 {:?} 的 {} 在宿主机全局范围内会阻断关键系统程序 {:?}（请限定正向 matchParentBinaries、inContainer 或 Equal matchState）",
                rule_id, field, critical
            ));
        }
    }
    for exe in protected_exes {
        if string_pred_matches_sample(pred.operator, &pred.values, exe) {
            return Err(format!(
                "防自锁拦截：规则 {:?} 的 {} 会命中受保护的 Agent 可执行文件 {:?}",
                rule_id, field, exe
            ));
        }
    }
    Ok(())
}

fn check_file_open_lockout(rule_id: &str, path: &PathPredicate) -> Result<(), String> {
    for root in CRITICAL_READ_ROOTS {
        let probe = if *root == "/" {
            "/lib/libc.so.6".to_string()
        } else {
            format!("{root}/libc.so.6")
        };
        if string_pred_matches_sample(path.operator, &path.values, root)
            || string_pred_matches_sample(path.operator, &path.values, &probe)
        {
            return Err(format!(
                "防自锁拦截：规则 {:?} 在未限定进程的前提下全局阻断核心系统目录 {:?} 的读取/加载",
                rule_id, root
            ));
        }
    }
    for probe in CRITICAL_READ_PROBES {
        if string_pred_matches_sample(path.operator, &path.values, probe) {
            return Err(format!(
                "防自锁拦截：规则 {:?} 在未限定进程的前提下全局阻断核心运行库或动态链接器 {:?} 的读取/加载",
                rule_id, probe
            ));
        }
    }
    Ok(())
}

fn string_pred_matches_sample(op: StringOp, patterns: &[String], sample: &str) -> bool {
    match op {
        StringOp::In => patterns.iter().any(|p| sample == p),
        StringOp::NotIn => patterns.iter().all(|p| sample != p),
        StringOp::Prefix => patterns.iter().any(|p| sample.starts_with(p)),
        StringOp::NotPrefix => patterns.iter().all(|p| !sample.starts_with(p)),
        StringOp::Postfix => patterns.iter().any(|p| sample.ends_with(p)),
        StringOp::NotPostfix => patterns.iter().all(|p| !sample.ends_with(p)),
        StringOp::Contains => patterns.iter().any(|p| sample.contains(p.as_str())),
        StringOp::NotContains => patterns.iter().all(|p| !sample.contains(p.as_str())),
    }
}

type EncodedStringPred = (u8, u8, [u8; PATH_PATTERN_LEN]);
type EncodedArgsPred = (u8, u8, [u8; ARGS_PATTERN_LEN]);
type ExpandedNetPred = (Vec<ParsedCidr>, Vec<(u16, u16)>, u8);

fn expand_string_pred(
    rule_id: &str,
    field: &str,
    pred: Option<(StringOp, &[String])>,
) -> Result<Vec<EncodedStringPred>, String> {
    let Some((op, values)) = pred else {
        return Ok(vec![(abi::STR_OP_NONE, 0, [0u8; PATH_PATTERN_LEN])]);
    };
    if matches!(op, StringOp::Contains | StringOp::NotContains) {
        return Err(format!(
            "规则 {:?} 的 {} 不支持 {:?}（内核态仅 matchArgs 支持有界子串 Contains/NotContains 匹配）",
            rule_id, field, op
        ));
    }
    if values.is_empty() {
        return Err(format!("规则 {:?} 的 {} 候选列表不能为空", rule_id, field));
    }
    if op.is_negative() && values.len() > 1 {
        return Err(format!(
            "规则 {:?} 的 {} 使用了负向操作符 {:?} 且传入 {} 个值；负向单子句仅允许 1 个值以避免展开为恒真 OR",
            rule_id,
            field,
            op,
            values.len()
        ));
    }

    let max_len = if matches!(op, StringOp::Postfix | StringOp::NotPostfix) {
        POSTFIX_MAX_LEN
    } else {
        PATH_PATTERN_LEN - 1
    };

    let mut out = Vec::with_capacity(values.len());
    for val in values {
        if val.is_empty() {
            return Err(format!("规则 {:?} 的 {} 包含空字符串模式", rule_id, field));
        }
        if val.as_bytes().contains(&0) {
            return Err(format!("规则 {:?} 的 {} 包含非法 NUL 字节", rule_id, field));
        }
        if val.len() > max_len {
            return Err(format!(
                "规则 {:?} 的 {} 模式 {:?} 长度 {} 超过内核上限 {}",
                rule_id,
                field,
                val,
                val.len(),
                max_len
            ));
        }
        let mut buf = [0u8; PATH_PATTERN_LEN];
        buf[..val.len()].copy_from_slice(val.as_bytes());
        out.push((op.to_abi(), val.len() as u8, buf));
    }
    Ok(out)
}

fn expand_args_pred(
    rule_id: &str,
    pred: Option<&ArgsPredicate>,
) -> Result<Vec<EncodedArgsPred>, String> {
    let Some(pred) = pred else {
        return Ok(vec![(abi::STR_OP_NONE, 0, [0u8; ARGS_PATTERN_LEN])]);
    };
    if pred.values.is_empty() {
        return Err(format!("规则 {:?} 的 matchArgs 候选列表不能为空", rule_id));
    }
    if pred.operator.is_negative() && pred.values.len() > 1 {
        return Err(format!(
            "规则 {:?} 的 matchArgs 使用了负向操作符 {:?} 且传入 {} 个值；负向单子句仅允许 1 个值以避免展开为恒真 OR",
            rule_id,
            pred.operator,
            pred.values.len()
        ));
    }

    let mut out = Vec::with_capacity(pred.values.len());
    for val in &pred.values {
        if val.is_empty() {
            return Err(format!("规则 {:?} 的 matchArgs 包含空字符串模式", rule_id));
        }
        if val.as_bytes().contains(&0) {
            return Err(format!("规则 {:?} 的 matchArgs 包含非法 NUL 字节", rule_id));
        }
        if val.len() > ARGS_PATTERN_LEN {
            return Err(format!(
                "规则 {:?} 的 matchArgs 模式 {:?} 长度 {} 超过内核上限 {}",
                rule_id,
                val,
                val.len(),
                ARGS_PATTERN_LEN
            ));
        }
        let mut buf = [0u8; ARGS_PATTERN_LEN];
        buf[..val.len()].copy_from_slice(val.as_bytes());
        out.push((pred.operator.to_abi(), val.len() as u8, buf));
    }
    Ok(out)
}

fn encode_access_mask(ops: &[FileOp]) -> u32 {
    let mut mask = 0u32;
    for op in ops {
        mask |= op.to_bit();
    }
    mask
}

fn expand_network_pred(
    rule_id: &str,
    net: Option<&NetworkPredicate>,
) -> Result<ExpandedNetPred, String> {
    let Some(net) = net else {
        return Ok((vec![ParsedCidr::default()], vec![(0, 0)], 0));
    };

    if net.negate_cidrs && net.cidrs.len() > 1 {
        return Err(format!(
            "规则 {:?} 的 matchNetwork 在 negateCidrs=true 时仅允许指定 1 个网段（如单一私网聚合段），以免多子句 OR 退化为恒真",
            rule_id
        ));
    }

    let cidrs = if net.cidrs.is_empty() {
        vec![ParsedCidr::default()]
    } else {
        let op = if net.negate_cidrs {
            abi::CIDR_OP_NOT_IN
        } else {
            abi::CIDR_OP_IN
        };
        let mut list = Vec::with_capacity(net.cidrs.len());
        for raw in &net.cidrs {
            list.push(parse_cidr(rule_id, raw, op)?);
        }
        list
    };

    let ports = if net.ports.is_empty() {
        vec![(0, 0)]
    } else {
        let mut list = Vec::with_capacity(net.ports.len());
        for PortRange { min, max } in &net.ports {
            if *max == 0 || min > max {
                return Err(format!(
                    "规则 {:?} 的端口范围 {}..={} 非法（须满足 0 < max 且 min <= max）",
                    rule_id, min, max
                ));
            }
            list.push((*min, *max));
        }
        list
    };

    let proto = net.protocol.map_or(0u8, |p| p.to_abi());
    Ok((cidrs, ports, proto))
}

fn parse_cidr(rule_id: &str, raw: &str, op: u8) -> Result<ParsedCidr, String> {
    let (ip_part, prefix_part) = raw
        .trim()
        .split_once('/')
        .ok_or_else(|| format!("规则 {:?} 的 CIDR {:?} 缺少 '/prefix'", rule_id, raw))?;
    let ip: IpAddr = ip_part
        .parse()
        .map_err(|e| format!("规则 {:?} 的 CIDR IP {:?} 无效: {e}", rule_id, ip_part))?;
    let prefix: u8 = prefix_part.parse().map_err(|e| {
        format!(
            "规则 {:?} 的 CIDR 前缀 {:?} 无效: {e}",
            rule_id, prefix_part
        )
    })?;

    let mut addr = [0u8; 16];
    let mut mask = [0u8; 16];
    let family = match ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return Err(format!(
                    "规则 {:?} 的 IPv4 CIDR {:?} 前缀超出 32",
                    rule_id, raw
                ));
            }
            addr[..4].copy_from_slice(&v4.octets());
            fill_prefix_mask(&mut mask[..4], prefix);
            abi::AF_INET_VAL
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return Err(format!(
                    "规则 {:?} 的 IPv6 CIDR {:?} 前缀超出 128",
                    rule_id, raw
                ));
            }
            if prefix >= 96
                && let Some(v4) = v6.to_ipv4_mapped()
            {
                let v4_prefix = prefix - 96;
                addr[..4].copy_from_slice(&v4.octets());
                fill_prefix_mask(&mut mask[..4], v4_prefix);
                for i in 0..16 {
                    addr[i] &= mask[i];
                }
                return Ok(ParsedCidr {
                    family: abi::AF_INET_VAL,
                    op,
                    prefix_len: v4_prefix,
                    addr,
                    mask,
                });
            }
            addr.copy_from_slice(&v6.octets());
            fill_prefix_mask(&mut mask, prefix);
            abi::AF_INET6_VAL
        }
    };

    for i in 0..16 {
        addr[i] &= mask[i];
    }

    Ok(ParsedCidr {
        family,
        op,
        prefix_len: prefix,
        addr,
        mask,
    })
}

fn fill_prefix_mask(dst: &mut [u8], prefix_bits: u8) {
    let full_bytes = (prefix_bits / 8) as usize;
    let rem_bits = prefix_bits % 8;
    for b in dst.iter_mut().take(full_bytes) {
        *b = 0xFF;
    }
    if rem_bits > 0 && full_bytes < dst.len() {
        dst[full_bytes] = 0xFFu8 << (8 - rem_bits);
    }
}

struct EncodedProcess {
    container_filter: u8,
    parent_container_filter: u8,
    suid_filter: u8,
    uid_op: u8,
    uid_min: u32,
    uid_max: u32,
    state_op: u8,
    expected_state: u64,
}

fn encode_process_pred(
    rule_id: &str,
    proc_pred: Option<&ProcessPredicate>,
) -> Result<EncodedProcess, String> {
    let Some(p) = proc_pred else {
        return Ok(EncodedProcess {
            container_filter: abi::FILTER_ANY,
            parent_container_filter: abi::FILTER_ANY,
            suid_filter: abi::FILTER_ANY,
            uid_op: abi::UID_OP_NONE,
            uid_min: 0,
            uid_max: 0,
            state_op: abi::STATE_OP_NONE,
            expected_state: 0,
        });
    };

    let container_filter = match p.in_container {
        None => abi::FILTER_ANY,
        Some(true) => abi::FILTER_REQUIRE_TRUE,
        Some(false) => abi::FILTER_REQUIRE_FALSE,
    };
    let parent_container_filter = match p.parent_in_container {
        None => abi::FILTER_ANY,
        Some(true) => abi::FILTER_REQUIRE_TRUE,
        Some(false) => abi::FILTER_REQUIRE_FALSE,
    };
    let suid_filter = match p.suid_or_sgid {
        None => abi::FILTER_ANY,
        Some(true) => abi::FILTER_REQUIRE_TRUE,
        Some(false) => abi::FILTER_REQUIRE_FALSE,
    };
    let (uid_op, uid_min, uid_max) = match p.uid_range {
        None => (abi::UID_OP_NONE, 0, 0),
        Some(r) => {
            if r.min > r.max {
                return Err(format!(
                    "规则 {:?} 的 UID 范围 {}..={} 非法（min > max）",
                    rule_id, r.min, r.max
                ));
            }
            let op = if p.negate_uid {
                abi::UID_OP_NOT_IN_RANGE
            } else {
                abi::UID_OP_IN_RANGE
            };
            (op, r.min, r.max)
        }
    };
    let (state_op, expected_state) = match p.match_state {
        None => (abi::STATE_OP_NONE, 0),
        Some(sp) => {
            let op = match sp.operator {
                StateMatchOp::Equal => abi::STATE_OP_EQUAL,
                StateMatchOp::NotEqual => abi::STATE_OP_NOT_EQUAL,
            };
            (op, sp.value)
        }
    };

    Ok(EncodedProcess {
        container_filter,
        parent_container_filter,
        suid_filter,
        uid_op,
        uid_min,
        uid_max,
        state_op,
        expected_state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NetProto, RuleAction, SetPredicate, StatePredicate, UidRange};

    #[test]
    fn rejects_unconditional_host_shell_or_root_lockout_but_allows_scoped_webshell_block() {
        // 1. 无父进程/容器/状态限定的全局封禁 /bin/sh -> 必须被编译器拦截
        let bad_shell = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            self_defense: SelfDefenseConfig::default(),
            rules: vec![PolicyRule {
                id: "lockout-sh".into(),
                ioa_id: None,
                hook: HookPoint::ProcessExec,
                selectors: vec![RuleSelector {
                    match_binaries: Some(BinaryPredicate {
                        operator: StringOp::In,
                        values: vec!["/bin/sh".into()],
                        follow_children: false,
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        let err = compile(&bad_shell).unwrap_err();
        assert!(err.contains("防自锁拦截"), "unexpected err: {err}");

        // 2. 无进程限定的全局封禁 /usr 读取 -> 必须被拦截
        let bad_usr_read = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            self_defense: SelfDefenseConfig::default(),
            rules: vec![PolicyRule {
                id: "lockout-usr".into(),
                ioa_id: None,
                hook: HookPoint::FileOpen,
                selectors: vec![RuleSelector {
                    match_paths: Some(PathPredicate {
                        operator: StringOp::Prefix,
                        values: vec!["/usr".into()],
                        operations: vec![FileOp::Read],
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        assert!(compile(&bad_usr_read).unwrap_err().contains("防自锁拦截"));

        // 3. 限定父进程为 nginx 的 Webshell 派生 /bin/sh 阻断 -> 允许通过！
        let scoped_webshell = LsmPolicy {
            version: 2,
            mode: ProtectionMode::Enforcing,
            self_defense: SelfDefenseConfig::default(),
            rules: vec![PolicyRule {
                id: "block-nginx-shell".into(),
                ioa_id: Some("IOA-WEB-001".into()),
                hook: HookPoint::ProcessExec,
                selectors: vec![RuleSelector {
                    match_parent_binaries: Some(BinaryPredicate {
                        operator: StringOp::In,
                        values: vec!["/usr/sbin/nginx".into(), "/usr/bin/java".into()],
                        follow_children: false,
                    }),
                    match_binaries: Some(BinaryPredicate {
                        operator: StringOp::In,
                        values: vec!["/bin/sh".into(), "/bin/bash".into()],
                        follow_children: true,
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Sigkill,
                    errno: Some(-1),
                    update_state: Some(StateMutation::Set(1)),
                },
            }],
            ..Default::default()
        };
        let compiled = compile(&scoped_webshell).expect("限定父进程的 Webshell 规则应编译成功");
        assert_eq!(compiled.clauses.len(), 4);
        assert_eq!(
            compiled.spans[abi::HOOK_PROCESS_EXEC as usize],
            HookSpan {
                start: 0,
                count: 4,
                _pad: 0,
            }
        );
        assert_eq!(
            compiled
                .rule_ioas
                .get("block-nginx-shell")
                .map(String::as_str),
            Some("IOA-WEB-001")
        );
    }

    #[test]
    fn rejects_multi_value_negative_predicates_to_prevent_or_tautology() {
        let bad_neg = LsmPolicy {
            version: 1,
            mode: ProtectionMode::ObserveOnly,
            self_defense: SelfDefenseConfig::default(),
            rules: vec![PolicyRule {
                id: "neg-tautology".into(),
                ioa_id: None,
                hook: HookPoint::FileOpen,
                selectors: vec![RuleSelector {
                    match_binaries: Some(BinaryPredicate {
                        operator: StringOp::NotIn,
                        values: vec!["/usr/bin/passwd".into(), "/usr/sbin/sshd".into()],
                        follow_children: false,
                    }),
                    match_paths: Some(PathPredicate {
                        operator: StringOp::In,
                        values: vec!["/etc/shadow".into()],
                        operations: vec![FileOp::Read],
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
        let err = compile(&bad_neg).unwrap_err();
        assert!(err.contains("负向操作符"), "unexpected err: {err}");
    }

    #[test]
    fn encodes_ipv4_and_ipv6_cidr_masks_and_process_predicates() {
        let policy = LsmPolicy {
            version: 7,
            mode: ProtectionMode::Compatible,
            self_defense: SelfDefenseConfig::default(),
            rules: vec![PolicyRule {
                id: "imds-and-v6-guard".into(),
                ioa_id: Some("IOA-CLOUD-IMDS".into()),
                hook: HookPoint::SocketConnect,
                selectors: vec![RuleSelector {
                    match_network: Some(NetworkPredicate {
                        cidrs: vec!["169.254.169.254/32".into(), "fd00:ec2::254/128".into()],
                        negate_cidrs: false,
                        ports: vec![PortRange { min: 80, max: 80 }],
                        protocol: Some(NetProto::Tcp),
                    }),
                    match_process: Some(ProcessPredicate {
                        uid_range: Some(UidRange {
                            min: 1000,
                            max: 65535,
                        }),
                        negate_uid: false,
                        in_container: Some(true),
                        parent_in_container: None,
                        suid_or_sgid: None,
                        match_state: Some(StatePredicate {
                            operator: StateMatchOp::Equal,
                            value: 42,
                        }),
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: Some(13), // 正数应自动规范化为 -13 (-EACCES)
                    update_state: None,
                },
            }],
            ..Default::default()
        };

        let compiled = compile(&policy).expect("CIDR 与进程条件应编译通过");
        assert_eq!(compiled.clauses.len(), 2);
        let c4 = &compiled.clauses[0];
        assert_eq!(c4.net_family, abi::AF_INET_VAL);
        assert_eq!(c4.net_proto, abi::IPPROTO_TCP_VAL);
        assert_eq!(&c4.net_addr[..4], &[169, 254, 169, 254]);
        assert_eq!(&c4.net_mask[..4], &[255, 255, 255, 255]);
        assert_eq!(c4.override_errno, -13);
        assert_eq!(c4.container_filter, abi::FILTER_REQUIRE_TRUE);
        assert_eq!(c4.state_op, abi::STATE_OP_EQUAL);
        assert_eq!(c4.expected_state, 42);

        let c6 = &compiled.clauses[1];
        assert_eq!(c6.net_family, abi::AF_INET6_VAL);
        assert_eq!(c6.net_prefix_len, 128);
        assert_eq!(c6.net_mask, [0xFF; 16]);
    }

    #[test]
    fn enforces_per_hook_scan_cap_and_allows_full_path_unlink_after_dparent_walk() {
        let many_values: Vec<String> = (0..=MAX_SCAN_PER_HOOK)
            .map(|i| format!("/opt/malicious/bin-{i}"))
            .collect();
        let over_cap = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            self_defense: SelfDefenseConfig::default(),
            rules: vec![PolicyRule {
                id: "too-many-clauses".into(),
                ioa_id: None,
                hook: HookPoint::ProcessExec,
                selectors: vec![RuleSelector {
                    match_binaries: Some(BinaryPredicate {
                        operator: StringOp::In,
                        values: many_values,
                        follow_children: false,
                    }),
                    match_process: Some(ProcessPredicate {
                        in_container: Some(true),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        assert!(compile(&over_cap).is_err());

        // F2 逆向 dentry->d_parent 路径重建后，FileUnlink/FileRename 支持绝对全路径与后缀匹配
        let full_path_unlink = LsmPolicy {
            version: 2,
            mode: ProtectionMode::Enforcing,
            self_defense: SelfDefenseConfig::default(),
            rules: vec![
                PolicyRule {
                    id: "guard-preload-unlink".into(),
                    ioa_id: None,
                    hook: HookPoint::FileUnlink,
                    selectors: vec![RuleSelector {
                        match_paths: Some(PathPredicate {
                            operator: StringOp::In,
                            values: vec!["/etc/ld.so.preload".into()],
                            operations: vec![FileOp::Unlink],
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: None,
                        update_state: None,
                    },
                },
                PolicyRule {
                    id: "guard-authorized-keys".into(),
                    ioa_id: None,
                    hook: HookPoint::FileUnlink,
                    selectors: vec![RuleSelector {
                        match_paths: Some(PathPredicate {
                            operator: StringOp::Postfix,
                            values: vec!["authorized_keys".into()],
                            operations: vec![FileOp::Unlink],
                        }),
                        match_process: Some(ProcessPredicate {
                            in_container: Some(true),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: None,
                        update_state: None,
                    },
                },
            ],
            ..Default::default()
        };
        assert!(compile(&full_path_unlink).is_ok());
    }

    #[test]
    fn rejects_duplicate_rule_ids_and_non_network_hook_cidr_predicates() {
        let dup = LsmPolicy {
            version: 1,
            mode: ProtectionMode::ObserveOnly,
            self_defense: SelfDefenseConfig::default(),
            rules: vec![
                PolicyRule {
                    id: "dup-id".into(),
                    ioa_id: None,
                    hook: HookPoint::FileOpen,
                    selectors: vec![RuleSelector {
                        match_paths: Some(PathPredicate {
                            operator: StringOp::In,
                            values: vec!["/etc/shadow".into()],
                            operations: vec![FileOp::Read],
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
                    id: "dup-id".into(),
                    ioa_id: None,
                    hook: HookPoint::FileOpen,
                    selectors: vec![RuleSelector {
                        match_paths: Some(PathPredicate {
                            operator: StringOp::In,
                            values: vec!["/etc/gshadow".into()],
                            operations: vec![FileOp::Read],
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Post,
                        errno: None,
                        update_state: None,
                    },
                },
            ],
            ..Default::default()
        };
        assert!(compile(&dup).unwrap_err().contains("重复的规则 ID"));

        let wrong_hook_net = LsmPolicy {
            version: 1,
            mode: ProtectionMode::ObserveOnly,
            self_defense: SelfDefenseConfig::default(),
            rules: vec![PolicyRule {
                id: "net-on-file".into(),
                ioa_id: None,
                hook: HookPoint::FileOpen,
                selectors: vec![RuleSelector {
                    match_network: Some(NetworkPredicate {
                        cidrs: vec!["10.0.0.0/8".into()],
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
        assert!(
            compile(&wrong_hook_net)
                .unwrap_err()
                .contains("matchNetwork")
        );
    }

    #[test]
    fn enforces_memory_exec_jit_anti_lockout_gate() {
        // 1. 无作用域全局阻断 MemoryExec（即便限定 in_container=false）-> 必须被防自锁拒绝且提示 JIT
        let unscoped = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "global-mprotect-block".into(),
                ioa_id: None,
                hook: HookPoint::MemoryExec,
                selectors: vec![RuleSelector {
                    match_process: Some(ProcessPredicate {
                        in_container: Some(false),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        let err = compile(&unscoped).unwrap_err();
        assert!(err.contains("防自锁拦截"), "unexpected err: {err}");
        assert!(err.contains("JIT"), "error must mention JIT: {err}");

        // 2. 仅审计 Post 的全局 MemoryExec 允许通过
        let audit_only = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "audit-mprotect".into(),
                ioa_id: None,
                hook: HookPoint::MemoryExec,
                selectors: vec![RuleSelector {
                    match_process: Some(ProcessPredicate {
                        in_container: Some(false),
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
        assert!(compile(&audit_only).is_ok());

        // 3. 限定 inContainer=true 或特定非 JIT 二进制的 MemoryExec 阻断 -> 编译通过
        let scoped = LsmPolicy {
            version: 2,
            mode: ProtectionMode::Enforcing,
            rules: vec![
                PolicyRule {
                    id: "container-mprotect".into(),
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
                        errno: None,
                        update_state: None,
                    },
                },
                PolicyRule {
                    id: "nginx-mprotect".into(),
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
            ],
            ..Default::default()
        };
        let compiled = compile(&scoped).expect("带作用域的 MemoryExec 阻断规则应编译通过");
        assert_eq!(compiled.spans[abi::HOOK_MEMORY_EXEC as usize].count, 2);
    }

    #[test]
    fn validates_match_args_and_rejects_contains_on_path_or_binary() {
        // 1. matchArgs 支持 Contains/NotContains 及 strictZeroToctou 标志
        let ok_args = LsmPolicy {
            version: 3,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "block-reverse-shell-args".into(),
                ioa_id: Some("IOA-REVSHELL".into()),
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
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        let compiled = compile(&ok_args).expect("matchArgs 合法规则应编译通过");
        assert_eq!(compiled.clauses.len(), 1);
        let c = &compiled.clauses[0];
        assert_eq!(c.args_op, abi::STR_OP_CONTAINS);
        assert_eq!(c.args_len as usize, "/dev/tcp/".len());
        assert_ne!(c.action_flags & abi::ACT_STRICT_ZERO_TOCTOU, 0);

        // 2. matchArgs 禁止在非 ProcessExec 挂点使用
        let wrong_hook = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "args-on-file".into(),
                ioa_id: None,
                hook: HookPoint::FileOpen,
                selectors: vec![RuleSelector {
                    match_args: Some(ArgsPredicate {
                        operator: StringOp::Contains,
                        values: vec!["--secret".into()],
                        strict_zero_toctou: false,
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
        assert!(compile(&wrong_hook).unwrap_err().contains("matchArgs"));

        // 3. matchArgs 模式长度 > 64 或负向多值 NotContains 均须拒绝
        let too_long = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "args-too-long".into(),
                ioa_id: None,
                hook: HookPoint::ProcessExec,
                selectors: vec![RuleSelector {
                    match_args: Some(ArgsPredicate {
                        operator: StringOp::Contains,
                        values: vec!["a".repeat(ARGS_PATTERN_LEN + 1)],
                        strict_zero_toctou: false,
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
        assert!(compile(&too_long).unwrap_err().contains("超过内核上限"));

        let multi_not_contains = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "args-multi-neg".into(),
                ioa_id: None,
                hook: HookPoint::ProcessExec,
                selectors: vec![RuleSelector {
                    match_args: Some(ArgsPredicate {
                        operator: StringOp::NotContains,
                        values: vec!["a".into(), "b".into()],
                        strict_zero_toctou: false,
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
        assert!(
            compile(&multi_not_contains)
                .unwrap_err()
                .contains("负向操作符")
        );

        // 4. bin / parent_bin / path 禁止使用 Contains / NotContains
        let bad_path_contains = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "path-contains".into(),
                ioa_id: None,
                hook: HookPoint::FileOpen,
                selectors: vec![RuleSelector {
                    match_paths: Some(PathPredicate {
                        operator: StringOp::Contains,
                        values: vec!["shadow".into()],
                        operations: vec![FileOp::Read],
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
        assert!(
            compile(&bad_path_contains)
                .unwrap_err()
                .contains("仅 matchArgs 支持")
        );
    }

    #[test]
    fn compiles_and_validates_named_network_and_path_sets() {
        // 1. 未定义集合引用必须失败
        let undef_ref = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "missing-net-set".into(),
                ioa_id: None,
                hook: HookPoint::SocketSendmsg,
                selectors: vec![RuleSelector {
                    match_network_set: Some(SetPredicate {
                        set: "nonexistent".into(),
                        negate: false,
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        assert!(
            compile(&undef_ref)
                .unwrap_err()
                .contains("未定义的 networkSet")
        );

        // 2. 包含 0.0.0.0/0 的 networkSet 用于未限定作用域阻断 -> 防自锁拒绝
        let mut wildcard_sets = BTreeMap::new();
        wildcard_sets.insert("all-v4".into(), vec!["0.0.0.0/0".into()]);
        let wildcard_block = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            network_sets: wildcard_sets,
            rules: vec![PolicyRule {
                id: "block-all-egress".into(),
                ioa_id: None,
                hook: HookPoint::SocketSendmsg,
                selectors: vec![RuleSelector {
                    match_network_set: Some(SetPredicate {
                        set: "all-v4".into(),
                        negate: false,
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        assert!(compile(&wildcard_block).unwrap_err().contains("防自锁拦截"));

        // 3. 相对路径 pathSet 必须拒绝
        let mut bad_paths = BTreeMap::new();
        bad_paths.insert("rel".into(), vec!["etc/shadow".into()]);
        let bad_path_policy = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            path_sets: bad_paths,
            rules: vec![PolicyRule {
                id: "use-rel".into(),
                ioa_id: None,
                hook: HookPoint::FileOpen,
                selectors: vec![RuleSelector {
                    match_path_set: Some(SetPredicate {
                        set: "rel".into(),
                        negate: false,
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
        assert!(compile(&bad_path_policy).unwrap_err().contains("绝对路径"));

        // 4. 自保护标志包含 protect_bpf + protect_mounts 且新挂点编译正常
        let sd = SelfDefenseConfig::default();
        assert_eq!(
            sd.to_flags(),
            abi::SD_PROTECT_PROCESS
                | abi::SD_PROTECT_FILES
                | abi::SD_PROTECT_BPF
                | abi::SD_PROTECT_MOUNTS
        );
    }

    #[test]
    fn rejects_negative_predicate_and_negated_set_or_cidr_lockout_bypasses() {
        // 1. matchParentBinaries: NotIn 不能绕过 ProcessExec 全局防自锁
        let neg_parent_bypass = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "bypass-neg-parent".into(),
                ioa_id: None,
                hook: HookPoint::ProcessExec,
                selectors: vec![RuleSelector {
                    match_parent_binaries: Some(BinaryPredicate {
                        operator: StringOp::NotIn,
                        values: vec!["/nonexistent".into()],
                        follow_children: false,
                    }),
                    match_binaries: Some(BinaryPredicate {
                        operator: StringOp::In,
                        values: vec!["/bin/sh".into()],
                        follow_children: false,
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        assert!(
            compile(&neg_parent_bypass)
                .unwrap_err()
                .contains("防自锁拦截")
        );

        // 2. matchState: NotEqual 不能绕过 ProcessExec 或 MemoryExec 防自锁
        let not_equal_state_exec = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "bypass-state-ne".into(),
                ioa_id: None,
                hook: HookPoint::ProcessExec,
                selectors: vec![RuleSelector {
                    match_binaries: Some(BinaryPredicate {
                        operator: StringOp::In,
                        values: vec!["/bin/bash".into()],
                        follow_children: false,
                    }),
                    match_process: Some(ProcessPredicate {
                        match_state: Some(StatePredicate {
                            operator: StateMatchOp::NotEqual,
                            value: 999,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Sigkill,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        assert!(
            compile(&not_equal_state_exec)
                .unwrap_err()
                .contains("防自锁拦截")
        );

        let not_equal_state_mem = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "bypass-mem-ne".into(),
                ioa_id: None,
                hook: HookPoint::MemoryExec,
                selectors: vec![RuleSelector {
                    match_process: Some(ProcessPredicate {
                        match_state: Some(StatePredicate {
                            operator: StateMatchOp::NotEqual,
                            value: 999,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        assert!(
            compile(&not_equal_state_mem)
                .unwrap_err()
                .contains("防自锁拦截")
        );

        // 3. matchBinaries: NotIn 与 uidRange: 0..=u32::MAX 不能绕过 MemoryExec 或 FileOpen 防自锁
        let neg_bin_mem = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "bypass-mem-notin".into(),
                ioa_id: None,
                hook: HookPoint::MemoryExec,
                selectors: vec![RuleSelector {
                    match_binaries: Some(BinaryPredicate {
                        operator: StringOp::NotIn,
                        values: vec!["/opt/trusted".into()],
                        follow_children: false,
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Sigkill,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        assert!(compile(&neg_bin_mem).unwrap_err().contains("防自锁拦截"));

        let uid_all_mem = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "bypass-mem-uid-all".into(),
                ioa_id: None,
                hook: HookPoint::MemoryExec,
                selectors: vec![RuleSelector {
                    match_process: Some(ProcessPredicate {
                        uid_range: Some(UidRange {
                            min: 0,
                            max: u32::MAX,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        assert!(compile(&uid_all_mem).unwrap_err().contains("防自锁拦截"));

        let neg_bin_file_open = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "bypass-file-notin".into(),
                ioa_id: None,
                hook: HookPoint::FileOpen,
                selectors: vec![RuleSelector {
                    match_binaries: Some(BinaryPredicate {
                        operator: StringOp::NotIn,
                        values: vec!["/nonexistent".into()],
                        follow_children: false,
                    }),
                    match_paths: Some(PathPredicate {
                        operator: StringOp::Prefix,
                        values: vec!["/usr".into()],
                        operations: vec![FileOp::Read],
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        assert!(
            compile(&neg_bin_file_open)
                .unwrap_err()
                .contains("防自锁拦截")
        );

        // 4. 未限定上下文的 matchPathSet { negate: true } 与 matchNetworkSet { negate: true } 必须被拒绝
        let mut path_sets = BTreeMap::new();
        path_sets.insert("allowed".into(), vec!["/opt/app/ok".into()]);
        let mut net_sets = BTreeMap::new();
        net_sets.insert("corp".into(), vec!["10.0.0.0/8".into()]);

        let neg_path_set = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            path_sets: path_sets.clone(),
            rules: vec![PolicyRule {
                id: "bypass-neg-pathset".into(),
                ioa_id: None,
                hook: HookPoint::FileOpen,
                selectors: vec![RuleSelector {
                    match_path_set: Some(SetPredicate {
                        set: "allowed".into(),
                        negate: true,
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        assert!(compile(&neg_path_set).unwrap_err().contains("防自锁拦截"));

        let neg_path_set_exec = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            path_sets: path_sets.clone(),
            rules: vec![PolicyRule {
                id: "bypass-neg-pathset-exec".into(),
                ioa_id: None,
                hook: HookPoint::ProcessExec,
                selectors: vec![RuleSelector {
                    match_path_set: Some(SetPredicate {
                        set: "allowed".into(),
                        negate: true,
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        assert!(
            compile(&neg_path_set_exec)
                .unwrap_err()
                .contains("防自锁拦截")
        );

        let neg_net_set = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            network_sets: net_sets.clone(),
            rules: vec![PolicyRule {
                id: "bypass-neg-netset".into(),
                ioa_id: None,
                hook: HookPoint::SocketConnect,
                selectors: vec![RuleSelector {
                    match_network_set: Some(SetPredicate {
                        set: "corp".into(),
                        negate: true,
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        assert!(compile(&neg_net_set).unwrap_err().contains("防自锁拦截"));

        // 5. 未限定作用域的 negateCidrs（含 ::1/128 与 127.0.0.1/31）必须全部被拦截
        for cidr in ["::1/128", "127.0.0.1/31", "127.0.0.1/32", "10.0.0.0/8"] {
            let neg_cidr = LsmPolicy {
                version: 1,
                mode: ProtectionMode::Enforcing,
                rules: vec![PolicyRule {
                    id: "bypass-neg-cidr".into(),
                    ioa_id: None,
                    hook: HookPoint::SocketConnect,
                    selectors: vec![RuleSelector {
                        match_network: Some(NetworkPredicate {
                            cidrs: vec![cidr.into()],
                            negate_cidrs: true,
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: None,
                        update_state: None,
                    },
                }],
                ..Default::default()
            };
            assert!(
                compile(&neg_cidr).unwrap_err().contains("防自锁拦截"),
                "unscoped negateCidrs {cidr} must be rejected"
            );
        }

        // 6. 正向上下文收敛（inContainer=true）下的 negatePathSet / negateNetSet 允许通过
        let scoped_neg_sets = LsmPolicy {
            version: 2,
            mode: ProtectionMode::Enforcing,
            path_sets,
            network_sets: net_sets,
            rules: vec![
                PolicyRule {
                    id: "container-neg-pathset".into(),
                    ioa_id: None,
                    hook: HookPoint::FileOpen,
                    selectors: vec![RuleSelector {
                        match_path_set: Some(SetPredicate {
                            set: "allowed".into(),
                            negate: true,
                        }),
                        match_process: Some(ProcessPredicate {
                            in_container: Some(true),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: None,
                        update_state: None,
                    },
                },
                PolicyRule {
                    id: "container-neg-netset".into(),
                    ioa_id: None,
                    hook: HookPoint::SocketConnect,
                    selectors: vec![RuleSelector {
                        match_network_set: Some(SetPredicate {
                            set: "corp".into(),
                            negate: true,
                        }),
                        match_process: Some(ProcessPredicate {
                            in_container: Some(true),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: None,
                        update_state: None,
                    },
                },
            ],
            ..Default::default()
        };
        assert!(compile(&scoped_neg_sets).is_ok());
    }

    #[test]
    fn canonicalizes_ipv4_mapped_ipv6_cidrs_and_enforces_wildcard_lockout() {
        let policy = LsmPolicy {
            version: 3,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "v4-mapped-cidr".into(),
                ioa_id: None,
                hook: HookPoint::SocketConnect,
                selectors: vec![RuleSelector {
                    match_network: Some(NetworkPredicate {
                        cidrs: vec![
                            "::ffff:10.0.0.0/104".into(),
                            "::ffff:198.51.100.7/128".into(),
                        ],
                        negate_cidrs: false,
                        ports: vec![PortRange { min: 443, max: 443 }],
                        protocol: Some(NetProto::Tcp),
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        let compiled = compile(&policy).expect("IPv4-mapped CIDR 应归一化为 IPv4 并编译通过");
        assert_eq!(compiled.clauses.len(), 2);
        assert_eq!(compiled.clauses[0].net_family, abi::AF_INET_VAL);
        assert_eq!(compiled.clauses[0].net_prefix_len, 8);
        assert_eq!(&compiled.clauses[0].net_addr[..4], &[10, 0, 0, 0]);
        assert_eq!(&compiled.clauses[0].net_mask[..4], &[255, 0, 0, 0]);

        assert_eq!(compiled.clauses[1].net_family, abi::AF_INET_VAL);
        assert_eq!(compiled.clauses[1].net_prefix_len, 32);
        assert_eq!(&compiled.clauses[1].net_addr[..4], &[198, 51, 100, 7]);
        assert_eq!(&compiled.clauses[1].net_mask[..4], &[255, 255, 255, 255]);

        // ::ffff:0.0.0.0/96 归一化后等价于 IPv4 0.0.0.0/0 -> 未限定作用域时须被防自锁拒绝！
        let v4_mapped_wildcard = LsmPolicy {
            version: 4,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "v4-mapped-all".into(),
                ioa_id: None,
                hook: HookPoint::SocketConnect,
                selectors: vec![RuleSelector {
                    match_network: Some(NetworkPredicate {
                        cidrs: vec!["::ffff:0.0.0.0/96".into()],
                        negate_cidrs: false,
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        assert!(
            compile(&v4_mapped_wildcard)
                .unwrap_err()
                .contains("防自锁拦截")
        );
    }

    #[test]
    fn compile_with_protected_exes_blocks_rules_targeting_standard_agent_paths() {
        let protected = ["/usr/local/bin/xdr-agent", "/usr/bin/xdr-agent"];

        // 1. matchBinaries 命中 /usr/local/bin/xdr-agent -> compile_with_protected_exes 拒绝
        let kill_agent_bin = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "deny-agent-exec".into(),
                ioa_id: None,
                hook: HookPoint::ProcessExec,
                selectors: vec![RuleSelector {
                    match_binaries: Some(BinaryPredicate {
                        operator: StringOp::In,
                        values: vec!["/usr/local/bin/xdr-agent".into()],
                        follow_children: false,
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Override,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        let err = compile_with_protected_exes(&kill_agent_bin, &protected).unwrap_err();
        assert!(err.contains("防自锁拦截"), "unexpected err: {err}");
        assert!(err.contains("/usr/local/bin/xdr-agent"));

        // 2. pathSets 命中 /usr/bin/xdr-agent -> compile_with_protected_exes 拒绝
        let mut psets = BTreeMap::new();
        psets.insert("blocked_bins".into(), vec!["/usr/bin/xdr-agent".into()]);
        let kill_agent_pathset = LsmPolicy {
            version: 2,
            mode: ProtectionMode::Enforcing,
            path_sets: psets,
            rules: vec![PolicyRule {
                id: "deny-agent-pathset".into(),
                ioa_id: None,
                hook: HookPoint::ProcessExec,
                selectors: vec![RuleSelector {
                    match_path_set: Some(SetPredicate {
                        set: "blocked_bins".into(),
                        negate: false,
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Sigkill,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        let err2 = compile_with_protected_exes(&kill_agent_pathset, &protected).unwrap_err();
        assert!(err2.contains("防自锁拦截"), "unexpected err: {err2}");
        assert!(err2.contains("/usr/bin/xdr-agent"));

        // 3. 普通无关恶意程序仍正常通过
        let ok_policy = LsmPolicy {
            version: 3,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "deny-miner".into(),
                ioa_id: None,
                hook: HookPoint::ProcessExec,
                selectors: vec![RuleSelector {
                    match_binaries: Some(BinaryPredicate {
                        operator: StringOp::In,
                        values: vec!["/tmp/xmrig".into()],
                        follow_children: false,
                    }),
                    ..Default::default()
                }],
                action: RuleAction {
                    kind: ActionKind::Sigkill,
                    errno: None,
                    update_state: None,
                },
            }],
            ..Default::default()
        };
        assert!(compile_with_protected_exes(&ok_policy, &protected).is_ok());
    }

    #[test]
    fn rejects_merged_usr_multiarch_loader_read_lockout_direct_and_via_path_sets() {
        // 1. 直接规则拦截多架构 libc 目录前缀、合并 /usr 运行库与 /etc/ld.so.cache
        let direct_cases = [
            (StringOp::Prefix, "/usr/lib/x86_64-linux-gnu/"),
            (StringOp::Prefix, "/lib/x86_64-linux-gnu/"),
            (StringOp::Prefix, "/usr/lib/aarch64-linux-gnu/"),
            (StringOp::Prefix, "/lib/aarch64-linux-gnu/"),
            (StringOp::Prefix, "/usr/lib64/"),
            (StringOp::In, "/usr/lib/libc.so.6"),
            (StringOp::In, "/usr/lib64/libc.so.6"),
            (StringOp::In, "/lib64/ld-linux-x86-64.so.2"),
            (StringOp::In, "/usr/lib64/ld-linux-x86-64.so.2"),
            (StringOp::In, "/lib/ld-linux-aarch64.so.1"),
            (StringOp::In, "/etc/ld.so.cache"),
        ];
        for (op, value) in direct_cases {
            let policy = LsmPolicy {
                version: 1,
                mode: ProtectionMode::Enforcing,
                rules: vec![PolicyRule {
                    id: "lockout-loader-direct".into(),
                    ioa_id: None,
                    hook: HookPoint::FileOpen,
                    selectors: vec![RuleSelector {
                        match_paths: Some(PathPredicate {
                            operator: op,
                            values: vec![value.into()],
                            operations: vec![FileOp::Read],
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: None,
                        update_state: None,
                    },
                }],
                ..Default::default()
            };
            let err = compile(&policy).expect_err(&format!(
                "direct FileOpen block on {op:?} {value:?} must be rejected"
            ));
            assert!(
                err.contains("防自锁拦截"),
                "unexpected err for {value}: {err}"
            );
        }

        // 2. 命名 pathSets 包含任意核心运行库/动态链接器/ld.so.cache -> 未限定作用域阻断必须被拒绝
        for probe in [
            "/usr/lib/libc.so.6",
            "/usr/lib64/libc.so.6",
            "/lib/x86_64-linux-gnu/libc.so.6",
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "/lib/aarch64-linux-gnu/libc.so.6",
            "/usr/lib/aarch64-linux-gnu/libc.so.6",
            "/lib64/ld-linux-x86-64.so.2",
            "/usr/lib64/ld-linux-x86-64.so.2",
            "/lib/ld-linux-aarch64.so.1",
            "/etc/ld.so.cache",
        ] {
            let mut psets = BTreeMap::new();
            psets.insert("critical_libs".into(), vec![probe.into()]);
            let policy = LsmPolicy {
                version: 2,
                mode: ProtectionMode::Enforcing,
                path_sets: psets,
                rules: vec![PolicyRule {
                    id: "lockout-loader-pathset".into(),
                    ioa_id: None,
                    hook: HookPoint::FileOpen,
                    selectors: vec![RuleSelector {
                        match_path_set: Some(SetPredicate {
                            set: "critical_libs".into(),
                            negate: false,
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: None,
                        update_state: None,
                    },
                }],
                ..Default::default()
            };
            let err = compile(&policy).expect_err(&format!(
                "pathSet containing {probe:?} must be rejected on global FileOpen block"
            ));
            assert!(
                err.contains("防自锁拦截"),
                "unexpected err for {probe}: {err}"
            );
        }
    }

    #[test]
    fn rejects_global_sshd_exec_lockout_direct_and_via_path_sets() {
        for sshd_path in ["/usr/sbin/sshd", "/sbin/sshd"] {
            let direct = LsmPolicy {
                version: 1,
                mode: ProtectionMode::Enforcing,
                rules: vec![PolicyRule {
                    id: "lockout-sshd-direct".into(),
                    ioa_id: None,
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec![sshd_path.into()],
                            follow_children: false,
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: None,
                        update_state: None,
                    },
                }],
                ..Default::default()
            };
            let err = compile(&direct)
                .expect_err(&format!("blocking {sshd_path} globally must be rejected"));
            assert!(err.contains("防自锁拦截"), "unexpected err: {err}");

            let mut psets = BTreeMap::new();
            psets.insert("sshd_set".into(), vec![sshd_path.into()]);
            let via_set = LsmPolicy {
                version: 2,
                mode: ProtectionMode::Enforcing,
                path_sets: psets,
                rules: vec![PolicyRule {
                    id: "lockout-sshd-pathset".into(),
                    ioa_id: None,
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_path_set: Some(SetPredicate {
                            set: "sshd_set".into(),
                            negate: false,
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Sigkill,
                        errno: None,
                        update_state: None,
                    },
                }],
                ..Default::default()
            };
            let err_set = compile(&via_set).expect_err(&format!(
                "pathSet blocking {sshd_path} globally must be rejected"
            ));
            assert!(err_set.contains("防自锁拦截"), "unexpected err: {err_set}");
        }
    }

    #[test]
    fn enforces_cred_escalate_positive_scope_anti_lockout_gate() {
        // 1. 各类未限定正向作用域的 CredEscalate 阻断规则必须全部被拦截（防止锁死 sudo/su/sshd/容器运行时）
        let unscoped_selectors = [
            RuleSelector {
                match_process: Some(ProcessPredicate {
                    in_container: Some(false),
                    ..Default::default()
                }),
                ..Default::default()
            },
            RuleSelector {
                match_process: Some(ProcessPredicate {
                    suid_or_sgid: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            },
            RuleSelector {
                match_binaries: Some(BinaryPredicate {
                    operator: StringOp::NotIn,
                    values: vec!["/usr/bin/sudo".into()],
                    follow_children: false,
                }),
                ..Default::default()
            },
            RuleSelector {
                match_process: Some(ProcessPredicate {
                    uid_range: Some(UidRange {
                        min: 0,
                        max: u32::MAX,
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
            RuleSelector {
                match_process: Some(ProcessPredicate {
                    match_state: Some(StatePredicate {
                        operator: StateMatchOp::NotEqual,
                        value: 1,
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        ];

        for (idx, sel) in unscoped_selectors.into_iter().enumerate() {
            for kind in [ActionKind::Override, ActionKind::Sigkill] {
                let policy = LsmPolicy {
                    version: 1,
                    mode: ProtectionMode::Enforcing,
                    rules: vec![PolicyRule {
                        id: format!("global-cred-esc-{idx}"),
                        ioa_id: None,
                        hook: HookPoint::CredEscalate,
                        selectors: vec![sel.clone()],
                        action: RuleAction {
                            kind,
                            errno: None,
                            update_state: None,
                        },
                    }],
                    ..Default::default()
                };
                let err = compile(&policy).expect_err(&format!(
                    "unscoped CredEscalate selector #{idx} ({kind:?}) must be rejected"
                ));
                assert!(err.contains("防自锁拦截"), "unexpected err: {err}");
                assert!(
                    err.contains("cred_escalate"),
                    "error should mention cred_escalate: {err}"
                );
            }
        }

        // 2. 仅审计 Post 的全局 CredEscalate 允许编译通过
        let audit_only = LsmPolicy {
            version: 2,
            mode: ProtectionMode::Enforcing,
            rules: vec![PolicyRule {
                id: "audit-cred-esc".into(),
                ioa_id: None,
                hook: HookPoint::CredEscalate,
                selectors: vec![RuleSelector {
                    match_process: Some(ProcessPredicate {
                        in_container: Some(false),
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
        assert!(compile(&audit_only).is_ok());

        // 3. 带正向作用域收敛的 CredEscalate 阻断规则（inContainer=true / 正向非核心二进制 / Equal matchState）编译通过
        let scoped = LsmPolicy {
            version: 3,
            mode: ProtectionMode::Enforcing,
            rules: vec![
                PolicyRule {
                    id: "container-cred-esc".into(),
                    ioa_id: None,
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
                        errno: None,
                        update_state: None,
                    },
                },
                PolicyRule {
                    id: "worker-cred-esc".into(),
                    ioa_id: None,
                    hook: HookPoint::CredEscalate,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/opt/app/worker".into()],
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
                    id: "tainted-cred-esc".into(),
                    ioa_id: None,
                    hook: HookPoint::CredEscalate,
                    selectors: vec![RuleSelector {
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
                        errno: None,
                        update_state: None,
                    },
                },
            ],
            ..Default::default()
        };
        let compiled =
            compile(&scoped).expect("带正向作用域收敛的 CredEscalate 阻断规则应编译通过");
        assert_eq!(compiled.spans[abi::HOOK_CRED_ESCALATE as usize].count, 3);
    }

    #[test]
    fn parent_in_container_validates_selector_encodes_abi_and_never_relaxes_host_lockout() {
        // 1. 纯 parentInContainer 选择器（无其他谓词）在非阻断 Post 规则下应被 validate_selector 接受
        let audit_parent_true = LsmPolicy {
            version: 1,
            mode: ProtectionMode::Enforcing,
            rules: vec![
                PolicyRule {
                    id: "audit-parent-in-ctr".into(),
                    ioa_id: None,
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_process: Some(ProcessPredicate {
                            parent_in_container: Some(true),
                            ..Default::default()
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
                    id: "block-ctr-child-sh".into(),
                    ioa_id: None,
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
                },
                PolicyRule {
                    id: "audit-ctr-pid1".into(),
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
                },
            ],
            ..Default::default()
        };
        let compiled = compile(&audit_parent_true).expect(
            "standalone parentInContainer Post & inContainer+parentInContainer block must compile",
        );
        assert_eq!(compiled.clauses.len(), 3);
        assert_eq!(compiled.clauses[0].container_filter, abi::FILTER_ANY);
        assert_eq!(
            compiled.clauses[0].parent_container_filter,
            abi::FILTER_REQUIRE_TRUE
        );
        assert_eq!(
            compiled.clauses[1].container_filter,
            abi::FILTER_REQUIRE_TRUE
        );
        assert_eq!(
            compiled.clauses[1].parent_container_filter,
            abi::FILTER_REQUIRE_TRUE
        );
        assert_eq!(
            compiled.clauses[2].container_filter,
            abi::FILTER_REQUIRE_TRUE
        );
        assert_eq!(
            compiled.clauses[2].parent_container_filter,
            abi::FILTER_REQUIRE_FALSE
        );

        // 2. 孤立 parentInContainer=true 或 parentInContainer=false（缺少 inContainer=true）
        // 绝不得放宽宿主机防自锁门禁（ProcessExec / FileOpen / MemoryExec / CredEscalate）
        for parent_flag in [true, false] {
            let unsafe_host_sh = LsmPolicy {
                version: 2,
                mode: ProtectionMode::Enforcing,
                rules: vec![PolicyRule {
                    id: "unsafe-parent-only-sh".into(),
                    ioa_id: None,
                    hook: HookPoint::ProcessExec,
                    selectors: vec![RuleSelector {
                        match_binaries: Some(BinaryPredicate {
                            operator: StringOp::In,
                            values: vec!["/bin/sh".into()],
                            follow_children: false,
                        }),
                        match_process: Some(ProcessPredicate {
                            parent_in_container: Some(parent_flag),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: None,
                        update_state: None,
                    },
                }],
                ..Default::default()
            };
            let err = compile(&unsafe_host_sh).expect_err(&format!(
                "standalone parentInContainer={parent_flag} must not relax host /bin/sh lockout"
            ));
            assert!(err.contains("防自锁拦截"), "unexpected err: {err}");

            for hook in [HookPoint::MemoryExec, HookPoint::CredEscalate] {
                let unsafe_priv = LsmPolicy {
                    version: 3,
                    mode: ProtectionMode::Enforcing,
                    rules: vec![PolicyRule {
                        id: "unsafe-parent-only-priv".into(),
                        ioa_id: None,
                        hook,
                        selectors: vec![RuleSelector {
                            match_process: Some(ProcessPredicate {
                                parent_in_container: Some(parent_flag),
                                ..Default::default()
                            }),
                            ..Default::default()
                        }],
                        action: RuleAction {
                            kind: ActionKind::Sigkill,
                            errno: None,
                            update_state: None,
                        },
                    }],
                    ..Default::default()
                };
                let err = compile(&unsafe_priv).expect_err(&format!(
                    "standalone parentInContainer={parent_flag} must not relax {hook:?} lockout"
                ));
                assert!(err.contains("防自锁拦截"), "unexpected err: {err}");
            }
        }
    }

    #[test]
    fn rejects_unscoped_blocking_rules_with_bare_process_or_protocol_predicates() {
        let protected = ["/usr/local/bin/xdr-agent"];

        // 1. 仅含宽泛非正向谓词（parentInContainer: false/true、inContainer: false、suidOrSgid: false、
        // uidRange 含 root、matchState: NotEqual）的阻断规则在 ProcessExec / FileOpen / SocketConnect 上必须全部被拒
        let bare_proc_selectors: &[(&str, RuleSelector)] = &[
            (
                "pic-false",
                RuleSelector {
                    match_process: Some(ProcessPredicate {
                        parent_in_container: Some(false),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
            (
                "pic-true",
                RuleSelector {
                    match_process: Some(ProcessPredicate {
                        parent_in_container: Some(true),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
            (
                "ctr-false",
                RuleSelector {
                    match_process: Some(ProcessPredicate {
                        in_container: Some(false),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
            (
                "suid-false",
                RuleSelector {
                    match_process: Some(ProcessPredicate {
                        suid_or_sgid: Some(false),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
            (
                "uid-root",
                RuleSelector {
                    match_process: Some(ProcessPredicate {
                        uid_range: Some(UidRange { min: 0, max: 1000 }),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
            (
                "state-ne",
                RuleSelector {
                    match_process: Some(ProcessPredicate {
                        match_state: Some(StatePredicate {
                            operator: StateMatchOp::NotEqual,
                            value: 1,
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ),
        ];

        for &(label, ref sel) in bare_proc_selectors {
            for hook in [
                HookPoint::ProcessExec,
                HookPoint::FileOpen,
                HookPoint::SocketConnect,
                HookPoint::SocketSendmsg,
                HookPoint::SocketBind,
            ] {
                for kind in [ActionKind::Override, ActionKind::Sigkill] {
                    let policy = LsmPolicy {
                        version: 10,
                        mode: ProtectionMode::Enforcing,
                        rules: vec![PolicyRule {
                            id: format!("bare-{label}"),
                            ioa_id: None,
                            hook,
                            selectors: vec![sel.clone()],
                            action: RuleAction {
                                kind,
                                errno: None,
                                update_state: None,
                            },
                        }],
                        ..Default::default()
                    };
                    let err =
                        compile_with_protected_exes(&policy, &protected).expect_err(&format!(
                            "blocking ({kind:?}) {hook:?} rule with bare {label} must be rejected"
                        ));
                    assert!(err.contains("防自锁拦截"), "unexpected err: {err}");
                }

                // 仅审计 Post 规则仍应允许编译通过
                let audit_policy = LsmPolicy {
                    version: 11,
                    mode: ProtectionMode::Enforcing,
                    rules: vec![PolicyRule {
                        id: format!("audit-bare-{label}"),
                        ioa_id: None,
                        hook,
                        selectors: vec![sel.clone()],
                        action: RuleAction {
                            kind: ActionKind::Post,
                            errno: None,
                            update_state: None,
                        },
                    }],
                    ..Default::default()
                };
                assert!(
                    compile_with_protected_exes(&audit_policy, &protected).is_ok(),
                    "Post audit-only {hook:?} rule with bare {label} must remain allowed"
                );
            }
        }

        // 2. matchNetwork: { protocol: "tcp" }（空 cidrs 与空 ports）在网络挂点阻断必须被拒，Post 仍允许
        let proto_only_sel = RuleSelector {
            match_network: Some(NetworkPredicate {
                protocol: Some(NetProto::Tcp),
                ..Default::default()
            }),
            ..Default::default()
        };
        for hook in [
            HookPoint::SocketConnect,
            HookPoint::SocketSendmsg,
            HookPoint::SocketBind,
        ] {
            for kind in [ActionKind::Override, ActionKind::Sigkill] {
                let policy = LsmPolicy {
                    version: 12,
                    mode: ProtectionMode::Enforcing,
                    rules: vec![PolicyRule {
                        id: "proto-only-block".into(),
                        ioa_id: None,
                        hook,
                        selectors: vec![proto_only_sel.clone()],
                        action: RuleAction {
                            kind,
                            errno: None,
                            update_state: None,
                        },
                    }],
                    ..Default::default()
                };
                let err = compile_with_protected_exes(&policy, &protected).expect_err(&format!(
                    "blocking ({kind:?}) {hook:?} rule with bare protocol=tcp must be rejected"
                ));
                assert!(err.contains("防自锁拦截"), "unexpected err: {err}");
            }

            let audit_proto = LsmPolicy {
                version: 13,
                mode: ProtectionMode::Enforcing,
                rules: vec![PolicyRule {
                    id: "proto-only-audit".into(),
                    ioa_id: None,
                    hook,
                    selectors: vec![proto_only_sel.clone()],
                    action: RuleAction {
                        kind: ActionKind::Post,
                        errno: None,
                        update_state: None,
                    },
                }],
                ..Default::default()
            };
            assert!(
                compile_with_protected_exes(&audit_proto, &protected).is_ok(),
                "Post audit-only {hook:?} rule with protocol=tcp must remain allowed"
            );
        }

        // 3. 容器收敛（inContainer: true）的阻断规则在 ProcessExec / FileOpen / SocketConnect 上仍应允许
        let ctr_sel = RuleSelector {
            match_process: Some(ProcessPredicate {
                in_container: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        };
        for hook in [
            HookPoint::ProcessExec,
            HookPoint::FileOpen,
            HookPoint::SocketConnect,
        ] {
            let ctr_policy = LsmPolicy {
                version: 14,
                mode: ProtectionMode::Enforcing,
                rules: vec![PolicyRule {
                    id: "ctr-scoped-block".into(),
                    ioa_id: None,
                    hook,
                    selectors: vec![ctr_sel.clone()],
                    action: RuleAction {
                        kind: ActionKind::Override,
                        errno: Some(-1),
                        update_state: None,
                    },
                }],
                ..Default::default()
            };
            assert!(
                compile_with_protected_exes(&ctr_policy, &protected).is_ok(),
                "container-scoped inContainer=true blocking rule on {hook:?} must remain allowed"
            );
        }
    }
}
