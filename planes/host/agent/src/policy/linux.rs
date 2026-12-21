//! Linux 内核 CO-RE BPF-LSM 常驻加载器、双槽（Bank A / Bank B）零空窗切换器与 `RingBuf` 异步事件泵。
//!
//! 关键不变量：
//! 1. 整个 `xdr-agent` 进程内只加载并挂载**唯一一个** `xdr_lsm.bpf.o` 实例，同时承载声明式 `LsmPolicy`
//!    全部零 TOCTOU 安全钩子、探针自保护（`task_kill` + `ptrace` + `PROTECTED_INODES` + `lsm/bpf` +
//!    `lsm/bpf_map` + `lsm/sb_mount`）以及 `BLOCK_EXECUTION` 的 IMA 内容哈希阻断，
//!    彻底规避同函数多程序重挂抖动与 x86-64 trampoline 槽位耗尽；
//! 2. 策略热更新严禁 `detach/attach`：先完整刷写非活跃槽位（`CLAUSES` / `SPANS` / `NET_SETS` LPM Trie /
//!    `PATH_SETS` Hash），再单次更新 `ACTIVE_CFG[0]` 原子翻转 `active_bank`；
//! 3. 内核 `LSM_EVENTS` 2 MiB `RingBuf` 通过 Tokio `AsyncFd` 异步零轮询消费，回填进程 GUID 后自动封装为
//!    `Critical` 级 `AgentEvent`。

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use aya::maps::lpm_trie::{Key as LpmKey, LpmTrie};
use aya::maps::ring_buf::RingBuf;
use aya::maps::{Array, HashMap, Map, MapData};
use aya::programs::{Lsm, TracePoint};
use aya::util::KernelVersion;
use aya::{Btf, Ebpf, EbpfLoader};
use tokio::io::unix::AsyncFd;

use crate::pb::AgentEvent;
use crate::priority::PrioritySender;

use super::abi::{
    HookSpan, KernelClause, KernelConfig, LsmAuditEvent, MAX_CLAUSES_PER_BANK, MAX_HOOK_SLOTS,
    NetSetLpmKey, PathSetKey, ProtectedInode,
};
use super::compiler::CompiledPolicy;
use super::evaluator::audit_to_agent_event;
use super::model::ProtectionMode;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// 连续两次双槽策略切换之间的最短静默间隔：确保旧槽位上正在执行的睡眠型 `lsm.s/*` 钩子安全排空后再覆写该槽。
const BANK_SWAP_QUIESCE: Duration = Duration::from_millis(50);

#[derive(Clone, Default)]
struct AuditContext {
    agent_id: String,
    mode: ProtectionMode,
    rule_ioas: BTreeMap<String, String>,
    tx: Option<PrioritySender>,
}

struct LiveEngine {
    bpf: Ebpf,
    active_bank: u32,
    init_mnt_ns: u64,
    protected_map_ids: Vec<u32>,
    protected_prog_ids: Vec<u32>,
    protected_link_ids: Vec<u32>,
    attached_hooks: HashSet<&'static str>,
    last_protected_paths: Vec<PathBuf>,
    last_swap_at: Option<Instant>,
}

static SHARED_ENGINE: OnceLock<Mutex<Option<LiveEngine>>> = OnceLock::new();
static AUDIT_CTX: OnceLock<Arc<RwLock<AuditContext>>> = OnceLock::new();

fn audit_ctx() -> &'static Arc<RwLock<AuditContext>> {
    AUDIT_CTX.get_or_init(|| Arc::new(RwLock::new(AuditContext::default())))
}

fn engine_lock() -> &'static Mutex<Option<LiveEngine>> {
    SHARED_ENGINE.get_or_init(|| Mutex::new(None))
}

/// 绑定或刷新当前活跃采集代次的事件出口与 `agent_id`，供常驻 `RingBuf` 异步消费协程投递 `Critical` 阻断事件。
pub fn bind_event_outlet(agent_id: &str, tx: PrioritySender) {
    if let Ok(mut guard) = audit_ctx().write() {
        guard.agent_id = agent_id.to_string();
        guard.tx = Some(tx);
    }
}

/// 供 `respond::execblock_linux` 复用同一常驻 `xdr_lsm.bpf.o` 内核实例访问 `PROBE` / `DENIED` / `ENABLED` Map。
#[cfg_attr(not(feature = "execblock"), allow(dead_code))]
pub fn with_shared_ebpf<T>(
    f: impl FnOnce(&mut Ebpf) -> Result<T, BoxError>,
) -> Result<T, BoxError> {
    let mut guard = engine_lock().lock().map_err(|_| "内核 LSM 引擎锁已损坏")?;
    if guard.is_none() {
        *guard = Some(load_and_attach()?);
    }
    let live = guard.as_mut().expect("已初始化常驻 BPF-LSM 实例");
    f(&mut live.bpf)
}

/// 若常驻 `xdr_lsm.bpf.o` 内核实例已加载，则在持锁期间执行 `f` 并返回 `Ok(Some(v))`；
/// 若尚未加载则直接返回 `Ok(None)`，**绝不**触发 `load_and_attach()` 挂载常驻内核钩子。
#[cfg_attr(not(feature = "execblock"), allow(dead_code))]
pub fn try_with_existing_ebpf<T>(
    f: impl FnOnce(&mut Ebpf) -> Result<T, BoxError>,
) -> Result<Option<T>, BoxError> {
    let mut guard = engine_lock().lock().map_err(|_| "内核 LSM 引擎锁已损坏")?;
    match guard.as_mut() {
        Some(live) => f(&mut live.bpf).map(Some),
        None => Ok(None),
    }
}

/// 临时加载 `xdr_lsm.bpf.o` 并**仅**挂载 `probe_hash` (`file_ioctl`) 单程序执行只读探测回调 `f`，
/// 返回时自动释放局部 `Ebpf` 实例（同步卸载 `probe_hash` 与全部临时 Map），绝不在 `Disabled` 宿主机遗留任何常驻钩子或 RingBuf 协程。
#[cfg_attr(not(feature = "execblock"), allow(dead_code))]
pub fn with_ephemeral_probe_hash_ebpf<T>(
    f: impl FnOnce(&mut Ebpf) -> Result<T, BoxError>,
) -> Result<T, BoxError> {
    let mut bpf = load_prepared_lsm_ebpf()?;
    let btf = Btf::from_sys_fs()?;
    let raw_prog = bpf
        .program_mut("probe_hash")
        .ok_or("BPF 对象缺少探测程序 probe_hash")?;
    let program: &mut Lsm = raw_prog.try_into()?;
    program.load("file_ioctl", &btf)?;
    let _link = program.attach()?;
    f(&mut bpf)
}

/// 在常驻 `LiveEngine` 已挂载时，按最新路径集合原地差量刷新内核 `PROTECTED_INODES`。
///
/// 严格全局锁序：`SELF_DEFENSE_FS_LOCK (write) -> engine_lock()`。
pub fn refresh_inodes_if_loaded(protected_paths: &[PathBuf]) {
    let _fs_write = super::acquire_self_defense_fs_write();
    let Ok(mut guard) = engine_lock().lock() else {
        return;
    };
    let Some(live) = guard.as_mut() else {
        return;
    };
    live.last_protected_paths = super::retain_stable_protected_paths(protected_paths);
    if let Err(e) = refresh_protected_inodes(&mut live.bpf, &live.last_protected_paths) {
        eprintln!("刷新内核自保护 PROTECTED_INODES 失败：{e}");
    }
}

/// 在常驻 `LiveEngine` 已挂载时，按最近一次登记的路径集合原地差量刷新内核 `PROTECTED_INODES`。
///
/// 严格全局锁序：`SELF_DEFENSE_FS_LOCK (write) -> engine_lock()`。
pub fn refresh_existing_inodes_if_loaded() {
    let _fs_write = super::acquire_self_defense_fs_write();
    let Ok(mut guard) = engine_lock().lock() else {
        return;
    };
    let Some(live) = guard.as_mut() else {
        return;
    };
    if let Err(e) = refresh_protected_inodes(&mut live.bpf, &live.last_protected_paths) {
        eprintln!("刷新内核自保护 PROTECTED_INODES 失败：{e}");
    }
}

/// 在原子更新局部状态文件（如 `exec-block.json`）后合并并刷新内核 `PROTECTED_INODES`。
///
/// 严格全局锁序：`SELF_DEFENSE_FS_LOCK (write) -> engine_lock()`。
#[cfg_attr(not(feature = "execblock"), allow(dead_code))]
pub fn refresh_inodes_for_extra(extra_paths: &[PathBuf]) {
    let _fs_write = super::acquire_self_defense_fs_write();
    let Ok(mut guard) = engine_lock().lock() else {
        return;
    };
    let Some(live) = guard.as_mut() else {
        return;
    };
    for p in super::retain_stable_protected_paths(extra_paths) {
        if !live.last_protected_paths.contains(&p) {
            live.last_protected_paths.push(p);
        }
    }
    if let Err(e) = refresh_protected_inodes(&mut live.bpf, &live.last_protected_paths) {
        eprintln!("刷新内核自保护 PROTECTED_INODES 失败：{e}");
    }
}

/// 将已编译的 `CompiledPolicy` 通过双槽（Bank A / Bank B）零空窗刷入内核，并刷新受保护文件/目录 Inode 与 BPF 对象 ID 清单。
pub fn apply_compiled(
    compiled: &CompiledPolicy,
    protected_paths: &[PathBuf],
) -> Result<(u32, Option<String>), BoxError> {
    // 首次装载无需持有 SELF_DEFENSE_FS_LOCK 写锁，避免阻塞并发受保护文件写盘
    {
        let mut guard = engine_lock().lock().map_err(|_| "内核 LSM 引擎锁已损坏")?;
        if guard.is_none() {
            *guard = Some(load_and_attach()?);
        }
    }

    // 严格锁序 SELF_DEFENSE_FS_LOCK (write) -> engine_lock()：
    // 在 BANK_SWAP_QUIESCE 休眠之前完成 PROTECTED_INODES 刷新并立即释放 FS 写锁，
    // 既杜绝并发 zombie inode 重入，又避免 50ms 静默休眠阻塞并发状态文件写盘。
    let mut guard = {
        let _fs_write = super::acquire_self_defense_fs_write();
        let mut guard = engine_lock().lock().map_err(|_| "内核 LSM 引擎锁已损坏")?;
        if guard.is_none() {
            *guard = Some(load_and_attach()?);
        }
        let live = guard.as_mut().expect("已初始化常驻 BPF-LSM 实例");
        live.last_protected_paths = super::retain_stable_protected_paths(protected_paths);
        refresh_protected_inodes(&mut live.bpf, &live.last_protected_paths)?;
        guard
    };
    let live = guard.as_mut().expect("已初始化常驻 BPF-LSM 实例");

    if let Some(prev) = live.last_swap_at {
        let elapsed = prev.elapsed();
        if elapsed < BANK_SWAP_QUIESCE {
            std::thread::sleep(BANK_SWAP_QUIESCE - elapsed);
        }
    }

    let inactive_bank = if live.active_bank == 0 { 1u32 } else { 0u32 };
    let (spans_name, clauses_name, net_sets_name, path_sets_name) = if inactive_bank == 1 {
        ("SPANS_B", "CLAUSES_B", "NET_SETS_B", "PATH_SETS_B")
    } else {
        ("SPANS_A", "CLAUSES_A", "NET_SETS_A", "PATH_SETS_A")
    };

    // 1. 先完整写入非活跃槽位的子句表、挂载点索引跨度表与大规模 CIDR/路径集合表
    {
        let mut clauses_map = Array::<_, KernelClause>::try_from(
            live.bpf
                .map_mut(clauses_name)
                .ok_or("缺少内核策略子句表 Map")?,
        )?;
        let empty_clause = KernelClause::default();
        for idx in 0..MAX_CLAUSES_PER_BANK {
            let clause = compiled.clauses.get(idx).copied().unwrap_or(empty_clause);
            clauses_map.set(idx as u32, clause, 0)?;
        }
    }
    {
        let mut spans_map = Array::<_, HookSpan>::try_from(
            live.bpf
                .map_mut(spans_name)
                .ok_or("缺少内核挂载点索引表 Map")?,
        )?;
        for idx in 0..MAX_HOOK_SLOTS {
            spans_map.set(idx as u32, compiled.spans[idx], 0)?;
        }
    }
    flush_net_sets(&mut live.bpf, net_sets_name, &compiled.net_sets)?;
    flush_path_sets(&mut live.bpf, path_sets_name, &compiled.path_sets)?;

    // 2. 刷新探针自保护 BPF 对象 ID 集合（PROTECTED_INODES 已在静默休眠前完成锁内刷新）
    refresh_protected_bpf_objects(
        &mut live.bpf,
        &live.protected_map_ids,
        &live.protected_prog_ids,
        &live.protected_link_ids,
    )?;

    // 3. 更新用户态审计富化上下文（rule_id -> ioa_id 与当前模式）
    if let Ok(mut ctx) = audit_ctx().write() {
        ctx.mode = compiled.mode;
        ctx.rule_ioas = compiled.rule_ioas.clone();
    }

    // 4. 单次原子更新 ACTIVE_CFG[0] 翻转活跃槽位，全程零卸载、零防护真空
    let cfg = KernelConfig {
        active_bank: inactive_bank,
        protection_mode: compiled.mode.to_abi(),
        policy_version: compiled.version,
        agent_tgid: std::process::id(),
        self_defense_flags: compiled.self_defense.to_flags(),
        init_mnt_ns: live.init_mnt_ns,
    };
    Array::<_, KernelConfig>::try_from(
        live.bpf
            .map_mut("ACTIVE_CFG")
            .ok_or("缺少内核 ACTIVE_CFG Map")?,
    )?
    .set(0, cfg, 0)?;

    live.active_bank = inactive_bank;
    live.last_swap_at = Some(Instant::now());
    let degrade_reason = super::missing_hooks_degrade_reason(compiled, &live.attached_hooks);
    Ok((inactive_bank, degrade_reason))
}

fn net_set_key_to_lpm(key: &NetSetLpmKey) -> LpmKey<[u8; 20]> {
    let mut data = [0u8; 20];
    data[..4].copy_from_slice(&key.set_id_and_family_be);
    data[4..20].copy_from_slice(&key.addr);
    LpmKey::new(key.prefixlen, data)
}

fn flush_net_sets(bpf: &mut Ebpf, map_name: &str, keys: &[NetSetLpmKey]) -> Result<(), BoxError> {
    let mut trie = LpmTrie::<_, [u8; 20], u32>::try_from(
        bpf.map_mut(map_name)
            .ok_or_else(|| format!("缺少内核网络集合 Map {map_name}"))?,
    )?;
    let existing: Vec<LpmKey<[u8; 20]>> = trie.keys().flatten().collect();
    for k in &existing {
        let _ = trie.remove(k);
    }
    for key in keys {
        let lpm_key = net_set_key_to_lpm(key);
        trie.insert(&lpm_key, 1u32, 0)?;
    }
    Ok(())
}

fn flush_path_sets(bpf: &mut Ebpf, map_name: &str, keys: &[PathSetKey]) -> Result<(), BoxError> {
    let mut map = HashMap::<_, PathSetKey, u32>::try_from(
        bpf.map_mut(map_name)
            .ok_or_else(|| format!("缺少内核路径集合 Map {map_name}"))?,
    )?;
    let existing: Vec<PathSetKey> = map.keys().flatten().collect();
    for k in existing {
        let _ = map.remove(&k);
    }
    for &key in keys {
        map.insert(key, 1u32, 0)?;
    }
    Ok(())
}

fn map_data(map: &Map) -> &MapData {
    match map {
        Map::Array(d)
        | Map::BloomFilter(d)
        | Map::CpuMap(d)
        | Map::DevMap(d)
        | Map::DevMapHash(d)
        | Map::HashMap(d)
        | Map::LpmTrie(d)
        | Map::LruHashMap(d)
        | Map::PerCpuArray(d)
        | Map::PerCpuHashMap(d)
        | Map::PerCpuLruHashMap(d)
        | Map::PerfEventArray(d)
        | Map::ProgramArray(d)
        | Map::Queue(d)
        | Map::RingBuf(d)
        | Map::SockHash(d)
        | Map::SockMap(d)
        | Map::Stack(d)
        | Map::StackTraceMap(d)
        | Map::Unsupported(d)
        | Map::XskMap(d) => d,
    }
}

fn collect_map_ids(bpf: &Ebpf) -> Vec<u32> {
    bpf.maps()
        .filter_map(|(_, map)| map_data(map).info().ok().map(|info| info.id()))
        .filter(|&id| id != 0)
        .collect()
}

fn refresh_protected_bpf_objects(
    bpf: &mut Ebpf,
    map_ids: &[u32],
    prog_ids: &[u32],
    link_ids: &[u32],
) -> Result<(), BoxError> {
    if let Some(raw) = bpf.map_mut("PROTECTED_BPF_MAPS") {
        let mut map = HashMap::<_, u32, u32>::try_from(raw)?;
        for &id in map_ids {
            let _ = map.insert(id, 1u32, 0);
        }
    }
    if let Some(raw) = bpf.map_mut("PROTECTED_BPF_PROGS") {
        let mut map = HashMap::<_, u32, u8>::try_from(raw)?;
        for &id in prog_ids {
            let _ = map.insert(id, 1u8, 0);
        }
    }
    if let Some(raw) = bpf.map_mut("PROTECTED_BPF_LINKS") {
        let mut map = HashMap::<_, u32, u8>::try_from(raw)?;
        for &id in link_ids {
            let _ = map.insert(id, 1u8, 0);
        }
    }
    Ok(())
}

/// 严格按 `/sys/kernel/btf/vmlinux` 中 `bpf_lsm_bpf` 的真实参数个数（兜底按 `KernelVersion >= 6.9`）
/// 选择 3 参数或 4 参数 `lsm/bpf` 自保护程序，杜绝错误元数程序在内核上误挂载。
fn select_bpf_protect_prog_name() -> Option<&'static str> {
    if let Ok(raw_btf) = fs::read("/sys/kernel/btf/vmlinux")
        && let Some(arity) = super::btf_func_param_count(&raw_btf, "bpf_lsm_bpf")
    {
        return match arity {
            4 => Some("lsm_bpf_protect_4"),
            3 => Some("lsm_bpf_protect_3"),
            other => {
                eprintln!(
                    "当前内核 bpf_lsm_bpf 参数个数为 {other}（非预期的 3 或 4），安全跳过 lsm/bpf 挂载"
                );
                None
            }
        };
    }

    match KernelVersion::current() {
        Ok(ver) if ver >= KernelVersion::new(6, 9, 0) => Some("lsm_bpf_protect_4"),
        Ok(_) => Some("lsm_bpf_protect_3"),
        Err(_) => None,
    }
}

fn load_prepared_lsm_ebpf() -> Result<Ebpf, BoxError> {
    let (min_major, min_minor, min_patch) = super::MIN_SLEEPABLE_LSM_KERNEL;
    let min_ver = KernelVersion::new(min_major, min_minor, min_patch);
    match KernelVersion::current() {
        Ok(ver) if ver < min_ver => {
            return Err(format!(
                "当前 Linux 内核版本 {ver} 低于 {min_ver}（睡眠型 lsm.s/* 挂点使用 BPF_MAP_TYPE_TASK_STORAGE 需 Linux 5.17+）"
            )
            .into());
        }
        Ok(_) => {}
        Err(e) => {
            return Err(format!(
                "无法检测宿主机 Linux 内核版本以确认 {min_ver}+ BPF-LSM 基线：{e}"
            )
            .into());
        }
    }

    let active_lsm = fs::read_to_string("/sys/kernel/security/lsm")
        .map_err(|e| format!("无法读取 /sys/kernel/security/lsm: {e}"))?;
    if !super::parse_lsm_list_has_bpf(&active_lsm) {
        return Err("宿主机内核未启用 BPF-LSM（启动参数需包含 lsm=...,bpf）".into());
    }

    // TASK_STATE / TASK_PARENT_BIN / TASK_SCRATCH 使用 BPF_MAP_TYPE_TASK_STORAGE（睡眠型 lsm.s/* 需内核 5.17+），
    // aya 0.13 将其识别为 Map::Unsupported，仅由内核侧通过 bpf_task_storage_get 读写，须开启 allow_unsupported_maps；
    // 同时预重定位 Linux 6.2+ 弱 RCU kfunc（bpf_rcu_read_lock/unlock）并净化 .BTF/.ksyms 供 aya 0.13 加载。
    let raw_elf = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xdr_lsm.bpf.o"));
    let vmlinux_btf = fs::read("/sys/kernel/btf/vmlinux").ok();
    let prepared_elf = super::prepare_lsm_elf_for_aya(raw_elf, vmlinux_btf.as_deref())
        .map_err(|e| format!("预处理 BPF-LSM ELF 弱 kfunc 重定位失败：{e}"))?;
    let bpf = EbpfLoader::new()
        .allow_unsupported_maps()
        .load(&prepared_elf)?;
    Ok(bpf)
}

fn load_and_attach() -> Result<LiveEngine, BoxError> {
    let mut bpf = load_prepared_lsm_ebpf()?;
    let btf = Btf::from_sys_fs()?;

    // 在 take_map("LSM_EVENTS") 前采集全部自有 BPF Map ID
    let protected_map_ids = collect_map_ids(&bpf);
    let init_mnt_ns = read_init_mnt_ns();

    // 在挂载钩子前即写入 ACTIVE_CFG[0].agent_tgid：即使由 execblock_linux 率先初始化共享引擎，
    // inode_unlink / inode_rename 也能在首纳秒起精准识别本进程自操作并维护 PROTECTED_INODES。
    let initial_cfg = KernelConfig {
        active_bank: 0,
        protection_mode: ProtectionMode::Disabled.to_abi(),
        policy_version: 0,
        agent_tgid: std::process::id(),
        self_defense_flags: 0,
        init_mnt_ns,
    };
    Array::<_, KernelConfig>::try_from(
        bpf.map_mut("ACTIVE_CFG").ok_or("缺少内核 ACTIVE_CFG Map")?,
    )?
    .set(0, initial_cfg, 0)?;

    let mut hooks: Vec<(&'static str, &'static str, bool)> = vec![
        ("probe_hash", "file_ioctl", true),
        ("lsm_bprm_check", "bprm_check_security", true),
        ("lsm_file_open", "file_open", true),
        ("lsm_inode_unlink", "inode_unlink", true),
        ("lsm_inode_rename", "inode_rename", true),
        ("lsm_socket_connect", "socket_connect", true),
        ("lsm_socket_bind", "socket_bind", false),
        ("lsm_socket_sendmsg", "socket_sendmsg", false),
        ("lsm_ptrace_check", "ptrace_access_check", false),
        ("lsm_task_kill", "task_kill", true),
        ("lsm_kernel_read_file", "kernel_read_file", false),
        ("lsm_task_alloc", "task_alloc", false),
        ("lsm_bprm_committed_creds", "bprm_committed_creds", false),
        ("lsm_file_mprotect", "file_mprotect", false),
        ("lsm_mmap_file", "mmap_file", false),
        ("lsm_task_fix_setuid", "task_fix_setuid", false),
        ("lsm_bpf_map_protect", "bpf_map", false),
        ("lsm_sb_mount", "sb_mount", false),
        ("lsm_move_mount", "move_mount", false),
    ];
    if let Some(bpf_protect_prog) = select_bpf_protect_prog_name() {
        hooks.push((bpf_protect_prog, "bpf", false));
    }

    let mut attached_hooks: HashSet<&'static str> = HashSet::with_capacity(hooks.len() + 2);
    let mut protected_prog_ids: Vec<u32> = Vec::with_capacity(hooks.len() + 2);

    for (prog_name, hook_name, required) in hooks {
        let Some(raw_prog) = bpf.program_mut(prog_name) else {
            if required {
                return Err(format!("BPF 对象缺少必选程序 {prog_name}").into());
            }
            continue;
        };
        let program: &mut Lsm = raw_prog.try_into()?;
        match program
            .load(hook_name, &btf)
            .and_then(|()| program.attach())
        {
            Ok(_link) => {
                attached_hooks.insert(hook_name);
                if let Ok(info) = program.info()
                    && info.id() != 0
                {
                    protected_prog_ids.push(info.id());
                }
            }
            Err(e) if !required => {
                eprintln!("可选 LSM 钩子 {hook_name} ({prog_name}) 在当前内核不可用，已跳过：{e}");
            }
            Err(e) => {
                return Err(format!("挂载核心 BPF-LSM 钩子 {hook_name} 失败：{e}").into());
            }
        }
    }

    // 双阶 matchArgs 阶段一可选 tracepoint：捕获 execve / execveat 256B 参数窗口
    for &(prog_name, category, tp_name) in &[
        ("lsm_enter_execve", "syscalls", "sys_enter_execve"),
        ("lsm_enter_execveat", "syscalls", "sys_enter_execveat"),
    ] {
        let Some(raw_prog) = bpf.program_mut(prog_name) else {
            continue;
        };
        if let Ok(program) = <&mut TracePoint>::try_from(raw_prog) {
            match program
                .load()
                .and_then(|()| program.attach(category, tp_name))
            {
                Ok(_link) => {
                    attached_hooks.insert(tp_name);
                    if let Ok(info) = program.info()
                        && info.id() != 0
                    {
                        protected_prog_ids.push(info.id());
                    }
                }
                Err(e) => {
                    eprintln!("可选 matchArgs tracepoint {category}/{tp_name} 不可用，已跳过：{e}");
                }
            }
        }
    }

    let prog_set: HashSet<u32> = protected_prog_ids.iter().copied().collect();
    let protected_link_ids: Vec<u32> = aya::programs::loaded_links()
        .flatten()
        .filter(|info| info.id != 0 && prog_set.contains(&info.prog_id))
        .map(|info| info.id)
        .collect();
    refresh_protected_bpf_objects(
        &mut bpf,
        &protected_map_ids,
        &protected_prog_ids,
        &protected_link_ids,
    )?;

    // L2-20：仅当确认存在活跃 Tokio 运行时或成功构建兜底异步消费运行时后才 take_map("LSM_EVENTS")，
    // 绝不在无消费者时将 LSM_EVENTS 从 Ebpf 实例抽走丢弃。
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        if let Some(map) = bpf.take_map("LSM_EVENTS")
            && let Ok(ring) = RingBuf::try_from(map)
        {
            handle.spawn(pump_ringbuf(ring));
        }
    } else if let Ok(fallback_rt) = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        && let Some(map) = bpf.take_map("LSM_EVENTS")
        && let Ok(ring) = RingBuf::try_from(map)
    {
        let _ = std::thread::Builder::new()
            .name("xdr-lsm-events".into())
            .spawn(move || {
                fallback_rt.block_on(pump_ringbuf(ring));
            });
    }

    Ok(LiveEngine {
        bpf,
        active_bank: 0,
        init_mnt_ns,
        protected_map_ids,
        protected_prog_ids,
        protected_link_ids,
        attached_hooks,
        last_protected_paths: Vec::new(),
        last_swap_at: None,
    })
}

async fn pump_ringbuf(ring: RingBuf<MapData>) {
    let Ok(mut async_fd) = AsyncFd::new(ring) else {
        eprintln!("无法将 LSM_EVENTS RingBuf 注册到异步事件循环");
        return;
    };

    loop {
        let Ok(mut guard) = async_fd.readable_mut().await else {
            break;
        };
        let rb = guard.get_inner_mut();
        while let Some(item) = rb.next() {
            if item.len() < std::mem::size_of::<LsmAuditEvent>() {
                continue;
            }
            // SAFETY: LsmAuditEvent 为 #[repr(C)] 纯标量/字节数组结构，采用 read_unaligned 安全读取任意对齐缓冲。
            let ev: LsmAuditEvent =
                unsafe { std::ptr::read_unaligned(item.as_ptr() as *const LsmAuditEvent) };
            dispatch_audit_event(&ev);
        }
        guard.clear_ready();
    }
}

fn dispatch_audit_event(ev: &LsmAuditEvent) {
    let (agent_id, mode, rule_ioas, tx) = match audit_ctx().read() {
        Ok(ctx) => (
            ctx.agent_id.clone(),
            ctx.mode,
            ctx.rule_ioas.clone(),
            ctx.tx.clone(),
        ),
        Err(_) => return,
    };
    let Some(tx) = tx else {
        return;
    };
    if agent_id.is_empty() {
        return;
    }
    let mut event: AgentEvent = audit_to_agent_event(&agent_id, ev, mode, &rule_ioas);
    if event.process_guid.is_empty()
        && let Some(guid) = crate::process_identity::current(ev.pid)
    {
        event.process_guid = guid.to_string();
    }
    let _ = crate::priority::enrich_and_classify(&mut event);
    let _ = tx.critical.try_send(event);
}

fn refresh_protected_inodes(bpf: &mut Ebpf, paths: &[PathBuf]) -> Result<(), BoxError> {
    let mut map = HashMap::<_, ProtectedInode, u32>::try_from(
        bpf.map_mut("PROTECTED_INODES")
            .ok_or("缺少 PROTECTED_INODES Map")?,
    )?;

    // 在 SELF_DEFENSE_FS_LOCK 写锁内即时展开 receipts 目录的活跃回执文件，
    // 确保并发线程陈旧快照绝不覆写或丢失新预留回执，同时自动清理已核销删除的旧回执。
    let expanded_paths = super::expand_protected_paths_with_live_receipts(paths);
    let mut targets: Vec<PathBuf> = Vec::with_capacity(expanded_paths.len() * 3);
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    for p in &expanded_paths {
        if seen_paths.insert(p.clone()) {
            targets.push(p.clone());
        }
        // L2-06：向上递归纳入全部专属祖先目录（直至遇到 SHARED_SYSTEM_DIRS），彻底阻断中间祖先目录被 sb_mount/move_mount/rename 遮蔽
        for anc in super::collect_exclusive_ancestors(p) {
            if seen_paths.insert(anc.clone()) {
                targets.push(anc.clone());
            }
            if let Ok(canon_anc) = fs::canonicalize(&anc)
                && !super::is_shared_system_dir(&canon_anc)
                && seen_paths.insert(canon_anc.clone())
            {
                targets.push(canon_anc);
            }
        }
        if let Ok(canon) = fs::canonicalize(p) {
            if seen_paths.insert(canon.clone()) {
                targets.push(canon.clone());
            }
            for anc in super::collect_exclusive_ancestors(&canon) {
                if seen_paths.insert(anc.clone()) {
                    targets.push(anc);
                }
            }
        }
    }

    if let Ok(cg_text) = fs::read_to_string("/proc/self/cgroup") {
        for cg_path in super::parse_cgroup_self_defense_paths(&cg_text, Path::new("/sys/fs/cgroup"))
        {
            if seen_paths.insert(cg_path.clone()) {
                targets.push(cg_path);
            }
        }
    }

    let mut desired_keys: HashSet<ProtectedInode> = HashSet::with_capacity(targets.len() * 2);
    for p in &targets {
        for key in inode_keys_for_path(p) {
            desired_keys.insert(key);
        }
    }

    // L2-06：差量无空窗更新——先插入全部新增 (dev, ino)，遇满槽（-E2BIG）则暂存待删旧键释槽后重试，
    // 既消除清空 Map 期间的自保护真空，又防止满槽替换丢失新增受保护 Inode。
    let existing: HashSet<ProtectedInode> = map.keys().flatten().collect();
    let mut failed_inserts = Vec::new();
    for &key in desired_keys.difference(&existing) {
        if map.insert(key, 1u32, 0).is_err() {
            failed_inserts.push(key);
        }
    }
    for key in existing.difference(&desired_keys) {
        let _ = map.remove(key);
    }
    for key in failed_inserts {
        if let Err(e) = map.insert(key, 1u32, 0) {
            eprintln!(
                "释放旧槽位后重试写入 PROTECTED_INODES(dev={}, ino={}) 仍失败：{e}",
                key.dev, key.ino
            );
        }
    }
    Ok(())
}

/// 经 `O_PATH | O_NOFOLLOW` + `fstat` 防符号链接替换 TOCTOU，并仅登记与内核 `super_block.s_dev`
/// （`MKDEV(major, minor) = (major << 20) | minor`）精确一致的设备键，消除 glibc `raw_dev` 伪设备键污染。
fn inode_keys_for_path(path: &Path) -> Vec<ProtectedInode> {
    let Ok(file) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(path)
    else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    if !(meta.is_file() || meta.is_dir()) {
        return Vec::new();
    }
    let ino = meta.ino();
    if ino == 0 {
        return Vec::new();
    }
    let (_, _, kernel_s_dev) = super::decode_linux_dev_t(meta.dev());
    vec![ProtectedInode {
        dev: kernel_s_dev,
        ino,
    }]
}

fn read_init_mnt_ns() -> u64 {
    fs::metadata("/proc/1/ns/mnt").map(|m| m.ino()).unwrap_or(0)
}
