//! 统一单探针内核 BPF-LSM 声明式策略引擎（编译器、共享 ABI、有状态仿真器、Linux 双槽加载器与生命周期控制器）。
#![cfg_attr(not(all(target_os = "linux", feature = "lsm")), allow(dead_code))]

#[cfg(all(target_os = "linux", feature = "lsm"))]
pub mod linux;

#[cfg(any(all(target_os = "linux", feature = "lsm"), test))]
pub use xdr_lsm_policy::evaluator;
#[cfg(all(target_os = "linux", feature = "lsm"))]
pub use xdr_lsm_policy::model;
pub use xdr_lsm_policy::{CompiledPolicy, LsmPolicy, ProtectionMode, abi, compiler};

use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use xdr_proto::{
    ControlMode, DsseDoc, PAYLOAD_TYPE_POLICY_BUNDLE, POLICY_KIND_LSM, PolicyBundlePayload,
    PolicyScopeContext, TrustState,
};

use crate::health::Health;
use crate::pb;
use crate::priority::PrioritySender;

/// 本地持久化策略文件大小硬上限（4 MiB）
const MAX_POLICY_FILE_BYTES: usize = 4 * 1024 * 1024;

/// 进程级自保护状态文件读写锁：
/// - 所有受保护状态文件的原子替换/删除（`rename`/`unlink`）持读锁（允许并发写入，不影响普通 Spool 批次）；
/// - `PROTECTED_INODES` 刷新持写锁（覆盖元数据采集与 Map 差量更新），杜绝并发 `rename`/`unlink` 插队导致 zombie inode 重入。
///
/// 严格全局锁序：`SELF_DEFENSE_FS_LOCK -> engine_lock()`（绝不可在持有 `engine_lock()` 时获取本锁）。
static SELF_DEFENSE_FS_LOCK: OnceLock<RwLock<()>> = OnceLock::new();

fn self_defense_fs_lock() -> &'static RwLock<()> {
    SELF_DEFENSE_FS_LOCK.get_or_init(|| RwLock::new(()))
}

/// 获取受保护状态文件原子变更期间的并发读锁（遇到毒锁时平稳恢复，不令守护进程崩溃）。
pub fn acquire_self_defense_fs_read() -> std::sync::RwLockReadGuard<'static, ()> {
    self_defense_fs_lock()
        .read()
        .unwrap_or_else(|e| e.into_inner())
}

/// 获取 `PROTECTED_INODES` 元数据刷新期间的独占写锁（严格先于 `engine_lock()` 获取）。
pub(crate) fn acquire_self_defense_fs_write() -> std::sync::RwLockWriteGuard<'static, ()> {
    self_defense_fs_lock()
        .write()
        .unwrap_or_else(|e| e.into_inner())
}

/// 若内核常驻 BPF-LSM 引擎已装载，则按最近一次登记的受保护路径集合刷新 `PROTECTED_INODES`
/// （非 Linux 或未启用 `lsm` 特性时安全无操作）。
pub fn refresh_loaded_self_defense_inodes() {
    #[cfg(all(target_os = "linux", feature = "lsm"))]
    linux::refresh_existing_inodes_if_loaded();
}

/// 在异步上下文中将 `refresh_loaded_self_defense_inodes()` 下沉至 Tokio 阻塞线程池，
/// 避免写锁竞争、目录重扫与 BPF syscall 阻塞异步运行时工作线程。
pub async fn refresh_loaded_self_defense_inodes_async() {
    let _ = tokio::task::spawn_blocking(refresh_loaded_self_defense_inodes).await;
}

/// 共享系统根目录白名单：向上递归收集受保护文件专属祖先目录时遇到这些公共系统目录即停止，
/// 避免 `inode_unlink` / `inode_rename` / `sb_mount` / `move_mount` 自保护误拦截宿主机正常系统操作。
pub(crate) const SHARED_SYSTEM_DIRS: &[&str] = &[
    "/",
    "/bin",
    "/sbin",
    "/usr",
    "/usr/bin",
    "/usr/sbin",
    "/usr/local",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/etc",
    "/var",
    "/var/lib",
    "/opt",
    "/tmp",
    "/run",
    "/root",
    "/home",
    "/proc",
    "/sys",
    "/sys/fs",
    "/sys/fs/cgroup",
    "/dev",
];

pub(crate) fn is_shared_system_dir(dir: &Path) -> bool {
    let s = dir.to_string_lossy();
    let trimmed = if s.len() > 1 {
        s.trim_end_matches('/')
    } else {
        s.as_ref()
    };
    if trimmed.is_empty() || SHARED_SYSTEM_DIRS.contains(&trimmed) {
        return true;
    }
    // systemd 共享顶层 slice（如 /sys/fs/cgroup/system.slice、user.slice）由多服务共用，不纳入独占目录保护
    dir.extension().is_some_and(|ext| ext == "slice")
}

/// 向上遍历 `path` 的全部专属祖先目录直至遇到 `SHARED_SYSTEM_DIRS`。
pub(crate) fn collect_exclusive_ancestors(path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() || is_shared_system_dir(dir) {
            break;
        }
        out.push(dir.to_path_buf());
        cur = dir.parent();
    }
    out
}

/// 解析 `/proc/self/cgroup` 文本，提取当前守护进程专属 cgroup 目录及其控制文件（`cgroup.kill`、`cgroup.freeze`、`cgroup.procs`）。
pub(crate) fn parse_cgroup_self_defense_paths(
    cgroup_text: &str,
    cgroup_root: &Path,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in cgroup_text.lines() {
        let Some((_, raw_rel)) = line.rsplit_once(':') else {
            continue;
        };
        let rel = raw_rel.trim().trim_start_matches('/');
        if rel.is_empty() || rel == "init.scope" {
            continue;
        }
        let cg_dir = cgroup_root.join(rel);
        if is_shared_system_dir(&cg_dir) || !seen.insert(cg_dir.clone()) {
            continue;
        }
        if cg_dir.exists() {
            out.push(cg_dir.clone());
            for ctrl in ["cgroup.kill", "cgroup.freeze", "cgroup.procs"] {
                let ctrl_path = cg_dir.join(ctrl);
                if ctrl_path.exists() {
                    out.push(ctrl_path);
                }
            }
        }
    }
    out
}

/// 解码 Linux 用户态 `stat.st_dev`（兼容 huge-minor > 255 与高 major 位）并合成内核 `super_block.s_dev`（`MKDEV`）。
pub(crate) fn decode_linux_dev_t(raw_dev: u64) -> (u64, u64, u64) {
    let major = ((raw_dev >> 8) & 0xfff) | ((raw_dev >> 32) & 0xffff_f000);
    let minor = (raw_dev & 0xff) | ((raw_dev >> 12) & 0xffff_ff00);
    let kernel_s_dev = ((major & 0xfff) << 20) | (minor & 0xfffff);
    (major, minor, kernel_s_dev)
}

/// 解析 `/sys/kernel/security/lsm` 文本，按逗号或任意空白分词，精确判断是否已激活 `bpf` LSM 模块。
pub(crate) fn parse_lsm_list_has_bpf(content: &str) -> bool {
    content
        .split(|c: char| c == ',' || c.is_whitespace())
        .any(|tok| tok == "bpf")
}

/// 睡眠型 `lsm.s/*` 挂点使用 `BPF_MAP_TYPE_TASK_STORAGE` 的最低 Linux 内核版本（Linux 5.17）。
pub(crate) const MIN_SLEEPABLE_LSM_KERNEL: (u8, u8, u16) = (5, 17, 0);

/// 校验宿主机 Linux 内核版本是否满足睡眠型 `TASK_STORAGE` BPF-LSM 基线（`>= 5.17.0`）。
#[cfg(test)]
pub(crate) fn check_lsm_kernel_version(major: u8, minor: u8, patch: u16) -> Result<(), String> {
    if (major, minor, patch) < MIN_SLEEPABLE_LSM_KERNEL {
        return Err(format!(
            "当前 Linux 内核版本 {major}.{minor}.{patch} 低于 5.17.0（睡眠型 lsm.s/* 挂点使用 BPF_MAP_TYPE_TASK_STORAGE 需 Linux 5.17+）"
        ));
    }
    Ok(())
}

/// 直接解析原始 BTF（如 `/sys/kernel/btf/vmlinux`），查询指定 `BTF_KIND_FUNC`（如 `"bpf_lsm_bpf"`）的精确参数个数，
/// 确保 Linux < 6.9（3 参数）与 Linux 6.9+（4 参数）严格按真实内核签名匹配，绝不挂载错误元数程序。
pub(crate) fn btf_func_param_count(btf_bytes: &[u8], target_func: &str) -> Option<usize> {
    let matched = find_btf_func(btf_bytes, target_func)?;
    let &(pkind, pvlen) = matched.types.get(matched.proto_id as usize)?;
    (pkind == 13).then_some(usize::from(pvlen))
}

/// 在原始 BTF（如 `/sys/kernel/btf/vmlinux`）中查询指定 `BTF_KIND_FUNC` 的 1-based BTF 类型 ID，
/// 用于为 `aya 0.13` 预重定位弱 kfunc（如 Linux 6.2+ 的 `bpf_rcu_read_lock` / `bpf_rcu_read_unlock`）。
pub(crate) fn btf_func_type_id(btf_bytes: &[u8], target_func: &str) -> Option<u32> {
    Some(find_btf_func(btf_bytes, target_func)?.func_tid)
}

struct BtfFuncMatch {
    func_tid: u32,
    proto_id: u32,
    types: Vec<(u8, u16)>,
}

fn btf_kind_extra_bytes(kind: u8, vlen: u16) -> Option<usize> {
    match kind {
        1 | 14 | 17 => Some(4),
        2 | 7..=12 | 16 | 18 => Some(0),
        3 => Some(12),
        4 | 5 | 15 | 19 => usize::from(vlen).checked_mul(12),
        6 | 13 => usize::from(vlen).checked_mul(8),
        _ => None,
    }
}

fn find_btf_func(btf_bytes: &[u8], target_func: &str) -> Option<BtfFuncMatch> {
    if btf_bytes.len() < 24 {
        return None;
    }
    let le = if u16::from_le_bytes([btf_bytes[0], btf_bytes[1]]) == 0xeb9f {
        true
    } else if u16::from_be_bytes([btf_bytes[0], btf_bytes[1]]) == 0xeb9f {
        false
    } else {
        return None;
    };
    if btf_bytes[2] != 1 {
        return None;
    }
    let read_u32 = |off: usize| -> Option<u32> {
        let slice = btf_bytes.get(off..off.checked_add(4)?)?;
        let arr: [u8; 4] = slice.try_into().ok()?;
        Some(if le {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        })
    };

    let hdr_len = read_u32(4)? as usize;
    if hdr_len < 24 {
        return None;
    }
    let type_off = read_u32(8)? as usize;
    let type_len = read_u32(12)? as usize;
    let str_off = read_u32(16)? as usize;
    let str_len = read_u32(20)? as usize;

    let type_start = hdr_len.checked_add(type_off)?;
    let type_end = type_start.checked_add(type_len)?;
    let str_start = hdr_len.checked_add(str_off)?;
    let str_end = str_start.checked_add(str_len)?;
    let types = btf_bytes.get(type_start..type_end)?;
    let strs = btf_bytes.get(str_start..str_end)?;

    let mut meta: Vec<(u8, u16)> = vec![(0, 0)];
    let mut found: Option<(u32, u32)> = None;
    let mut pos = 0usize;

    while pos < types.len() {
        let hdr = types.get(pos..pos.checked_add(12)?)?;
        let read_local_u32 = |o: usize| -> u32 {
            let arr: [u8; 4] = hdr[o..o + 4].try_into().expect("4 bytes");
            if le {
                u32::from_le_bytes(arr)
            } else {
                u32::from_be_bytes(arr)
            }
        };
        let name_off = read_local_u32(0) as usize;
        let info = read_local_u32(4);
        let size_or_type = read_local_u32(8);
        let kind = ((info >> 24) & 0x1f) as u8;
        let vlen = (info & 0xffff) as u16;
        let tid = meta.len() as u32;

        let Some(extra) = btf_kind_extra_bytes(kind, vlen) else {
            return found.map(|(func_tid, proto_id)| BtfFuncMatch {
                func_tid,
                proto_id,
                types: meta,
            });
        };

        if kind == 12
            && found.is_none()
            && let Some(tail) = strs.get(name_off..)
            && let Some(nul) = tail.iter().position(|&b| b == 0)
            && tail[..nul] == *target_func.as_bytes()
        {
            found = Some((tid, size_or_type));
        }

        meta.push((kind, vlen));
        pos = pos.checked_add(12)?.checked_add(extra)?;
        if pos > types.len() {
            return None;
        }
    }

    found.map(|(func_tid, proto_id)| BtfFuncMatch {
        func_tid,
        proto_id,
        types: meta,
    })
}

/// 在交由 `aya 0.13` 加载 `xdr_lsm.bpf.o` 前，原地完成弱 RCU kfunc（`bpf_rcu_read_lock` / `bpf_rcu_read_unlock`）
/// 的 ELF64 指令重定位与 `.BTF` `.ksyms` 净化：
/// - 若宿主机 `/sys/kernel/btf/vmlinux` 同时导出 `bpf_rcu_read_lock` 与 `bpf_rcu_read_unlock`（Linux 6.2+），
///   将 `if (bpf_rcu_read_*)` 的 `R_BPF_64_64` `ld_imm64` 置为 `1`，并将 `R_BPF_64_32` 调用改写为
///   `BPF_PSEUDO_KFUNC_CALL (src_reg=2, off=0, imm=btf_id)`；
/// - 若宿主机未导出该对 kfunc（Linux 5.17–6.1），将 `ld_imm64` 置为 `0` 并将弱调用改写为安全空操作 `ja +0`；
/// - 同步从可执行节 `.rel*` 中移除已处理的弱 kfunc 重定位，并将 `.BTF` 中 `DATASEC(".ksyms")` 与
///   `BTF_FUNC_EXTERN` 原位等价净化，兼容 `aya-obj 0.2.1` 及内核 `BPF_BTF_LOAD`。
pub(crate) fn prepare_lsm_elf_for_aya(
    elf_bytes: &[u8],
    vmlinux_btf: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    if elf_bytes.len() < 64 || &elf_bytes[..4] != b"\x7fELF" {
        return Err("无效的 ELF 头".into());
    }
    if elf_bytes[4] != 2 {
        return Err(format!(
            "仅支持 ELF64 BPF 对象，收到 class={}",
            elf_bytes[4]
        ));
    }
    let le = match elf_bytes[5] {
        1 => true,
        2 => false,
        other => return Err(format!("未知 ELF 字节序标识：{other}")),
    };

    let read_u16 = |buf: &[u8], off: usize| -> Result<u16, String> {
        let arr: [u8; 2] = buf
            .get(off..off.checked_add(2).ok_or("ELF 偏移溢出")?)
            .ok_or("ELF 越界读取 u16")?
            .try_into()
            .map_err(|_| "ELF 切片长度不匹配")?;
        Ok(if le {
            u16::from_le_bytes(arr)
        } else {
            u16::from_be_bytes(arr)
        })
    };
    let read_u32 = |buf: &[u8], off: usize| -> Result<u32, String> {
        let arr: [u8; 4] = buf
            .get(off..off.checked_add(4).ok_or("ELF 偏移溢出")?)
            .ok_or("ELF 越界读取 u32")?
            .try_into()
            .map_err(|_| "ELF 切片长度不匹配")?;
        Ok(if le {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        })
    };
    let read_u64 = |buf: &[u8], off: usize| -> Result<u64, String> {
        let arr: [u8; 8] = buf
            .get(off..off.checked_add(8).ok_or("ELF 偏移溢出")?)
            .ok_or("ELF 越界读取 u64")?
            .try_into()
            .map_err(|_| "ELF 切片长度不匹配")?;
        Ok(if le {
            u64::from_le_bytes(arr)
        } else {
            u64::from_be_bytes(arr)
        })
    };
    let write_u32 = |buf: &mut [u8], off: usize, val: u32| -> Result<(), String> {
        let dst = buf
            .get_mut(off..off.checked_add(4).ok_or("ELF 偏移溢出")?)
            .ok_or("ELF 越界写入 u32")?;
        dst.copy_from_slice(&if le {
            val.to_le_bytes()
        } else {
            val.to_be_bytes()
        });
        Ok(())
    };
    let write_u64 = |buf: &mut [u8], off: usize, val: u64| -> Result<(), String> {
        let dst = buf
            .get_mut(off..off.checked_add(8).ok_or("ELF 偏移溢出")?)
            .ok_or("ELF 越界写入 u64")?;
        dst.copy_from_slice(&if le {
            val.to_le_bytes()
        } else {
            val.to_be_bytes()
        });
        Ok(())
    };

    let shoff = read_u64(elf_bytes, 40)? as usize;
    let shentsize = read_u16(elf_bytes, 58)? as usize;
    let shnum = read_u16(elf_bytes, 60)? as usize;
    let shstrndx = read_u16(elf_bytes, 62)? as usize;
    if shentsize < 64 || shstrndx >= shnum {
        return Err("ELF 节头表元信息非法".into());
    }

    #[derive(Clone, Copy)]
    struct Shdr {
        hdr_off: usize,
        name_off: usize,
        sh_type: u32,
        sh_flags: u64,
        sh_offset: usize,
        sh_size: usize,
        sh_link: usize,
        sh_info: usize,
        sh_entsize: usize,
    }

    let mut shdrs = Vec::with_capacity(shnum);
    for i in 0..shnum {
        let hdr_off = shoff
            .checked_add(i.checked_mul(shentsize).ok_or("节头表偏移溢出")?)
            .ok_or("节头表偏移溢出")?;
        shdrs.push(Shdr {
            hdr_off,
            name_off: read_u32(elf_bytes, hdr_off)? as usize,
            sh_type: read_u32(elf_bytes, hdr_off + 4)?,
            sh_flags: read_u64(elf_bytes, hdr_off + 8)?,
            sh_offset: read_u64(elf_bytes, hdr_off + 24)? as usize,
            sh_size: read_u64(elf_bytes, hdr_off + 32)? as usize,
            sh_link: read_u32(elf_bytes, hdr_off + 40)? as usize,
            sh_info: read_u32(elf_bytes, hdr_off + 44)? as usize,
            sh_entsize: read_u64(elf_bytes, hdr_off + 56)? as usize,
        });
    }

    let shstr = shdrs[shstrndx];
    let shstr_end = shstr
        .sh_offset
        .checked_add(shstr.sh_size)
        .ok_or("shstrtab 偏移溢出")?;
    let shstr_bytes = elf_bytes
        .get(shstr.sh_offset..shstr_end)
        .ok_or("shstrtab 越界")?;
    fn cstr_at(table: &[u8], off: usize) -> Option<&str> {
        let tail = table.get(off..)?;
        let nul = tail.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&tail[..nul]).ok()
    }

    // 仅当 vmlinux BTF 同时具备锁与解锁 kfunc 时才成对激活，杜绝单边加锁
    let rcu_kfunc_ids = vmlinux_btf.and_then(|btf| {
        let lock_id = btf_func_type_id(btf, "bpf_rcu_read_lock")?;
        let unlock_id = btf_func_type_id(btf, "bpf_rcu_read_unlock")?;
        Some((lock_id, unlock_id))
    });

    let mut out = elf_bytes.to_vec();

    const SHT_REL: u32 = 9;
    const SHF_EXECINSTR: u64 = 0x4;
    const R_BPF_64_64: u32 = 1;
    const R_BPF_64_32: u32 = 10;

    for rel_sh in &shdrs {
        if rel_sh.sh_type != SHT_REL
            || rel_sh.sh_info >= shdrs.len()
            || rel_sh.sh_link >= shdrs.len()
        {
            continue;
        }
        let target_sh = shdrs[rel_sh.sh_info];
        if (target_sh.sh_flags & SHF_EXECINSTR) == 0 {
            continue;
        }
        let symtab_sh = shdrs[rel_sh.sh_link];
        if symtab_sh.sh_link >= shdrs.len() {
            continue;
        }
        let strtab_sh = shdrs[symtab_sh.sh_link];
        let strtab_end = strtab_sh
            .sh_offset
            .checked_add(strtab_sh.sh_size)
            .ok_or("strtab 偏移溢出")?;
        let strtab = elf_bytes
            .get(strtab_sh.sh_offset..strtab_end)
            .ok_or("strtab 越界")?;

        let rel_entsize = if rel_sh.sh_entsize == 0 {
            16
        } else {
            rel_sh.sh_entsize
        };
        let sym_entsize = if symtab_sh.sh_entsize == 0 {
            24
        } else {
            symtab_sh.sh_entsize
        };
        if rel_entsize != 16 || sym_entsize < 24 || rel_sh.sh_size % 16 != 0 {
            continue;
        }

        let mut kept_rels: Vec<[u8; 16]> = Vec::with_capacity(rel_sh.sh_size / 16);
        let mut modified = false;

        for idx in 0..(rel_sh.sh_size / 16) {
            let ent_off = rel_sh
                .sh_offset
                .checked_add(idx * 16)
                .ok_or("REL 条目偏移溢出")?;
            let r_offset = read_u64(&out, ent_off)? as usize;
            let r_info = read_u64(&out, ent_off + 8)?;
            let sym_idx = (r_info >> 32) as usize;
            let r_type = (r_info & 0xffff_ffff) as u32;

            let sym_off = symtab_sh
                .sh_offset
                .checked_add(sym_idx.checked_mul(sym_entsize).ok_or("符号表偏移溢出")?)
                .ok_or("符号表偏移溢出")?;
            let st_name = read_u32(elf_bytes, sym_off)? as usize;
            let st_shndx = read_u16(elf_bytes, sym_off + 6)?;
            let sym_name = cstr_at(strtab, st_name);

            let kfunc_slot = match (st_shndx, sym_name) {
                (0, Some("bpf_rcu_read_lock")) => Some(0usize),
                (0, Some("bpf_rcu_read_unlock")) => Some(1usize),
                _ => None,
            };

            if let Some(slot) = kfunc_slot {
                let insn_off = target_sh
                    .sh_offset
                    .checked_add(r_offset)
                    .ok_or("BPF 指令重定位偏移溢出")?;
                match r_type {
                    R_BPF_64_64 => {
                        if out.get(insn_off).copied() != Some(0x18) {
                            return Err(format!(
                                "弱 kfunc 存在性检查指令码异常（偏移 {r_offset:#x}）"
                            ));
                        }
                        let present = u32::from(rcu_kfunc_ids.is_some());
                        write_u32(&mut out, insn_off + 4, present)?;
                        write_u32(&mut out, insn_off + 12, 0)?;
                        modified = true;
                        continue;
                    }
                    R_BPF_64_32 => {
                        if out.get(insn_off).copied() != Some(0x85) {
                            return Err(format!("弱 kfunc 调用指令码异常（偏移 {r_offset:#x}）"));
                        }
                        if let Some((lock_id, unlock_id)) = rcu_kfunc_ids {
                            let btf_id = if slot == 0 { lock_id } else { unlock_id };
                            // BPF_PSEUDO_KFUNC_CALL = 2 (src_reg=2, dst_reg=0), off=0 (vmlinux BTF)
                            out[insn_off + 1] = if le { 0x20 } else { 0x02 };
                            out[insn_off + 2] = 0;
                            out[insn_off + 3] = 0;
                            write_u32(&mut out, insn_off + 4, btf_id)?;
                        } else {
                            // 宿主机无该 kfunc：改写为 BPF_JMP|BPF_JA +0 空操作，确保 aya 与旧内核 Verifier 均无误报
                            let nop = [0x05u8, 0, 0, 0, 0, 0, 0, 0];
                            let dst = out
                                .get_mut(insn_off..insn_off + 8)
                                .ok_or("BPF kfunc 裁剪越界")?;
                            dst.copy_from_slice(&nop);
                        }
                        modified = true;
                        continue;
                    }
                    other => {
                        return Err(format!("不支持的弱 kfunc 重定位类型 {other}"));
                    }
                }
            }

            let raw: [u8; 16] = out[ent_off..ent_off + 16]
                .try_into()
                .map_err(|_| "复制 REL 条目失败")?;
            kept_rels.push(raw);
        }

        if modified {
            let new_size = kept_rels.len() * 16;
            for (i, raw) in kept_rels.iter().enumerate() {
                let dst_off = rel_sh.sh_offset + i * 16;
                out[dst_off..dst_off + 16].copy_from_slice(raw);
            }
            write_u64(&mut out, rel_sh.hdr_off + 32, new_size as u64)?;
        }
    }

    // 同步原地净化 .BTF 中的 .ksyms DATASEC 与 BTF_FUNC_EXTERN（零字节移位、保持全部 type ID 不变）
    for sh in &shdrs {
        if cstr_at(shstr_bytes, sh.name_off) == Some(".BTF") {
            let btf_end = sh
                .sh_offset
                .checked_add(sh.sh_size)
                .ok_or(".BTF 偏移溢出")?;
            let btf_slice = out.get_mut(sh.sh_offset..btf_end).ok_or(".BTF 切片越界")?;
            sanitize_btf_ksyms_in_place(btf_slice)?;
            break;
        }
    }

    Ok(out)
}

fn sanitize_btf_ksyms_in_place(btf: &mut [u8]) -> Result<(), String> {
    if btf.len() < 24 {
        return Err(".BTF 节过短".into());
    }
    let le = if u16::from_le_bytes([btf[0], btf[1]]) == 0xeb9f {
        true
    } else if u16::from_be_bytes([btf[0], btf[1]]) == 0xeb9f {
        false
    } else {
        return Err(".BTF 魔数无效".into());
    };
    if btf[2] != 1 {
        return Err(format!("不支持的 .BTF 版本：{}", btf[2]));
    }
    let read_u32 = |buf: &[u8], off: usize| -> Result<u32, String> {
        let arr: [u8; 4] = buf
            .get(off..off.checked_add(4).ok_or("BTF 偏移溢出")?)
            .ok_or("BTF 越界读取 u32")?
            .try_into()
            .map_err(|_| "BTF 切片长度不匹配")?;
        Ok(if le {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        })
    };
    let write_u32 = |buf: &mut [u8], off: usize, val: u32| -> Result<(), String> {
        let dst = buf
            .get_mut(off..off.checked_add(4).ok_or("BTF 偏移溢出")?)
            .ok_or("BTF 越界写入 u32")?;
        dst.copy_from_slice(&if le {
            val.to_le_bytes()
        } else {
            val.to_be_bytes()
        });
        Ok(())
    };

    let hdr_len = read_u32(btf, 4)? as usize;
    let type_off = read_u32(btf, 8)? as usize;
    let type_len = read_u32(btf, 12)? as usize;
    let str_off = read_u32(btf, 16)? as usize;
    let str_len = read_u32(btf, 20)? as usize;
    let type_start = hdr_len.checked_add(type_off).ok_or("BTF type 偏移溢出")?;
    let type_end = type_start
        .checked_add(type_len)
        .ok_or("BTF type 长度溢出")?;
    let str_start = hdr_len.checked_add(str_off).ok_or("BTF str 偏移溢出")?;
    let str_end = str_start.checked_add(str_len).ok_or("BTF str 长度溢出")?;
    if type_end > btf.len() || str_end > btf.len() {
        return Err(".BTF 节越界".into());
    }

    let str_bytes = btf[str_start..str_end].to_vec();
    let btf_str = |off: usize| -> Option<&str> {
        let tail = str_bytes.get(off..)?;
        let nul = tail.iter().position(|&b| b == 0)?;
        std::str::from_utf8(&tail[..nul]).ok()
    };

    struct TypeRec {
        off: usize,
        name_off: u32,
        kind: u8,
        vlen: u16,
    }

    let mut recs: Vec<TypeRec> = vec![TypeRec {
        off: 0,
        name_off: 0,
        kind: 0,
        vlen: 0,
    }];
    let mut dummy_int: Option<(u32, u32)> = None;
    let mut pos = type_start;

    while pos < type_end {
        let name_off = read_u32(btf, pos)?;
        let info = read_u32(btf, pos + 4)?;
        let size_or_type = read_u32(btf, pos + 8)?;
        let kind = ((info >> 24) & 0x1f) as u8;
        let vlen = (info & 0xffff) as u16;
        let tid = recs.len() as u32;
        if kind == 1 && size_or_type > 0 && (dummy_int.is_none() || size_or_type == 4) {
            dummy_int = Some((tid, size_or_type));
        }
        let extra = btf_kind_extra_bytes(kind, vlen)
            .ok_or_else(|| format!("未知 .BTF 类型 kind={kind}"))?;
        recs.push(TypeRec {
            off: pos,
            name_off,
            kind,
            vlen,
        });
        pos = pos
            .checked_add(12)
            .and_then(|p| p.checked_add(extra))
            .ok_or("BTF 类型游标溢出")?;
        if pos > type_end {
            return Err(".BTF 类型表截断".into());
        }
    }

    let has_ksyms_or_extern = recs.iter().skip(1).any(|r| {
        (r.kind == 15 && btf_str(r.name_off as usize) == Some(".ksyms"))
            || (r.kind == 12 && r.vlen == 2)
    });
    if !has_ksyms_or_extern {
        return Ok(());
    }

    let (int_tid, int_size) = dummy_int.ok_or(".BTF 缺少基础 INT 类型，无法净化 .ksyms")?;

    for rec in recs.iter().skip(1) {
        if rec.kind == 15 && btf_str(rec.name_off as usize) == Some(".ksyms") {
            // 原位替换为匿名 BTF_KIND_STRUCT（与 BTF_KIND_DATASEC 同为 12 + 12*vlen 字节）
            write_u32(btf, rec.off, 0)?;
            write_u32(btf, rec.off + 4, (4u32 << 24) | u32::from(rec.vlen))?;
            write_u32(btf, rec.off + 8, u32::from(rec.vlen) * int_size)?;
            for j in 0..usize::from(rec.vlen) {
                let ent_off = rec.off + 12 + j * 12;
                let entry_tid = read_u32(btf, ent_off)? as usize;
                let member_name_off = recs
                    .get(entry_tid)
                    .map(|r| r.name_off)
                    .filter(|&o| o != 0)
                    .unwrap_or(recs[int_tid as usize].name_off);
                let bit_offset = (j as u32) * int_size * 8;
                write_u32(btf, ent_off, member_name_off)?;
                write_u32(btf, ent_off + 4, int_tid)?;
                write_u32(btf, ent_off + 8, bit_offset)?;
            }
        } else if rec.kind == 12 && rec.vlen == 2 {
            // BTF_FUNC_EXTERN 原位替换为 BTF_KIND_TYPEDEF（同为 12 字节）
            write_u32(btf, rec.off + 4, 8u32 << 24)?;
            write_u32(btf, rec.off + 8, int_tid)?;
        }
    }

    Ok(())
}

/// 核对已编译策略所需的内核挂载点是否均已挂载成功；若有缺失则返回如实降级说明。
pub(crate) fn missing_hooks_degrade_reason(
    compiled: &CompiledPolicy,
    attached_hooks: &HashSet<&'static str>,
) -> Option<String> {
    if compiled.mode == ProtectionMode::Disabled {
        return None;
    }

    let mut required = BTreeSet::new();
    let check_hook = |req: &mut BTreeSet<&'static str>, name: &'static str| {
        if !attached_hooks.contains(name) {
            req.insert(name);
        }
    };

    for (slot, span) in compiled.spans.iter().enumerate() {
        if span.count == 0 {
            continue;
        }
        match slot as u16 {
            abi::HOOK_PROCESS_EXEC => check_hook(&mut required, "bprm_check_security"),
            abi::HOOK_FILE_OPEN => check_hook(&mut required, "file_open"),
            abi::HOOK_FILE_UNLINK => check_hook(&mut required, "inode_unlink"),
            abi::HOOK_FILE_RENAME => check_hook(&mut required, "inode_rename"),
            abi::HOOK_SOCKET_CONNECT => check_hook(&mut required, "socket_connect"),
            abi::HOOK_SOCKET_BIND => check_hook(&mut required, "socket_bind"),
            abi::HOOK_PTRACE => check_hook(&mut required, "ptrace_access_check"),
            abi::HOOK_KERNEL_MODULE => check_hook(&mut required, "kernel_read_file"),
            abi::HOOK_SOCKET_SENDMSG => check_hook(&mut required, "socket_sendmsg"),
            abi::HOOK_MEMORY_EXEC => {
                check_hook(&mut required, "file_mprotect");
                check_hook(&mut required, "mmap_file");
            }
            abi::HOOK_CRED_ESCALATE => check_hook(&mut required, "task_fix_setuid"),
            _ => {}
        }
    }

    for c in &compiled.clauses {
        if (c.action_flags & abi::ACT_STRICT_ZERO_TOCTOU) != 0 {
            check_hook(&mut required, "bprm_committed_creds");
        } else if c.args_op != abi::STR_OP_NONE {
            check_hook(&mut required, "sys_enter_execve");
        }
        if c.parent_bin_op != abi::STR_OP_NONE
            || c.parent_container_filter != abi::FILTER_ANY
            || c.state_op != abi::STATE_OP_NONE
            || (c.action_flags & (abi::ACT_STATE_SET | abi::ACT_FOLLOW_CHILDREN)) != 0
        {
            check_hook(&mut required, "task_alloc");
        }
    }

    if compiled.mode == ProtectionMode::Enforcing {
        if compiled.self_defense.protect_process {
            check_hook(&mut required, "task_kill");
            check_hook(&mut required, "ptrace_access_check");
        }
        if compiled.self_defense.protect_files {
            check_hook(&mut required, "file_open");
            check_hook(&mut required, "inode_unlink");
            check_hook(&mut required, "inode_rename");
        }
        if compiled.self_defense.protect_bpf {
            check_hook(&mut required, "bpf");
            check_hook(&mut required, "bpf_map");
        }
        if compiled.self_defense.protect_mounts {
            check_hook(&mut required, "sb_mount");
            check_hook(&mut required, "move_mount");
        }
    }

    if required.is_empty() {
        None
    } else {
        let list: Vec<&str> = required.into_iter().collect();
        Some(format!("当前内核缺少策略所需挂载点：{}", list.join(", ")))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelLoadResult {
    /// 已在宿主机内核 BPF-LSM 双槽 Map 中原子激活（若部分可选钩子未挂载导致策略受限则携带 `degrade_reason`）
    Attached {
        active_bank: u32,
        degrade_reason: Option<String>,
    },
    /// 宿主机未开启 `CONFIG_BPF_LSM` 或非 Linux 平台，已如实降级（绝不虚报 `enforcing` 已生效）
    Unavailable { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedPolicySummary {
    pub version: u64,
    pub configured_mode: ProtectionMode,
    /// 实际生效防护态势：内核挂载成功时等于 `configured_mode.as_str()`；
    /// 当配置了非 `Disabled` 策略但宿主机无 BPF-LSM 时如实返回 `"unavailable"`
    pub effective_mode: &'static str,
    pub active_rules: usize,
    pub active_clauses: usize,
    pub kernel_attached: bool,
    pub degrade_reason: Option<String>,
}

/// 平台正交内核强阻断后端契约。
///
/// 策略编译器（`xdr_lsm_policy::compiler`）将平台无关的声明式 `LsmPolicy` 编译为定长
/// `CompiledPolicy` 与受保护路径集合，再经此 trait 分派给各操作系统内核执行引擎：
/// - Linux：CO-RE `BPF-LSM`（`policy::linux`，双槽零空窗切换 + `TASK_STORAGE` + `LPM_TRIE`/`HASH` 集合 + 自保护）；
/// - macOS（后续扩展）：EndpointSecurity Framework（ESF `AUTH_*` 同步授权回调后端）；
/// - Windows（后续扩展）：File System Minifilter + WFP Callout / Process Notify 同步阻断后端；
/// - 单元测试与无内核支持宿主：用户态 1:1 仿真器（`SimulatedKernelBackend`）或如实降级返回 `Unavailable`。
pub trait KernelBackend: Send + Sync {
    fn apply(&self, compiled: &CompiledPolicy, protected_paths: &[PathBuf]) -> KernelLoadResult;

    fn refresh_inodes(&self, protected_paths: &[PathBuf]) {
        let _ = protected_paths;
    }
}

pub struct DefaultKernelBackend;

impl KernelBackend for DefaultKernelBackend {
    fn apply(&self, compiled: &CompiledPolicy, protected_paths: &[PathBuf]) -> KernelLoadResult {
        #[cfg(all(target_os = "linux", feature = "lsm"))]
        {
            match linux::apply_compiled(compiled, protected_paths) {
                Ok((active_bank, degrade_reason)) => KernelLoadResult::Attached {
                    active_bank,
                    degrade_reason,
                },
                Err(e) => KernelLoadResult::Unavailable {
                    reason: e.to_string(),
                },
            }
        }
        #[cfg(not(all(target_os = "linux", feature = "lsm")))]
        {
            let _ = (compiled, protected_paths);
            KernelLoadResult::Unavailable {
                reason: "当前运行平台或构建特性不支持 Linux BPF-LSM".into(),
            }
        }
    }

    fn refresh_inodes(&self, protected_paths: &[PathBuf]) {
        #[cfg(all(target_os = "linux", feature = "lsm"))]
        linux::refresh_inodes_if_loaded(protected_paths);
        #[cfg(not(all(target_os = "linux", feature = "lsm")))]
        let _ = protected_paths;
    }
}

#[derive(Default)]
struct State {
    policy: LsmPolicy,
    kernel_attached: bool,
}

#[derive(Clone)]
pub struct PolicyController {
    state_path: PathBuf,
    trust_state_path: Arc<Mutex<Option<PathBuf>>>,
    state: Arc<Mutex<State>>,
    backend: Arc<dyn KernelBackend>,
}

impl PolicyController {
    pub fn new() -> Self {
        Self::with_path_and_backend(default_policy_path(), Arc::new(DefaultKernelBackend))
    }

    pub fn with_path_and_backend(state_path: PathBuf, backend: Arc<dyn KernelBackend>) -> Self {
        Self {
            state_path,
            trust_state_path: Arc::new(Mutex::new(None)),
            state: Arc::new(Mutex::new(State::default())),
            backend,
        }
    }

    /// 登记当前 Spool 的 `trust-state.json` 绝对路径，使其与 `lsm-policy.dsse.json` 同列内核 `PROTECTED_INODES`。
    pub fn set_trust_state_path(&self, path: PathBuf) {
        *self
            .trust_state_path
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(path);
    }

    /// 原子更新受保护状态文件（如 `trust-state.json`）后立即刷新内核 `PROTECTED_INODES`，
    /// 消除 `rename` 新建 Inode 后的自保护空窗（非 Linux 平台安全无操作）。
    #[allow(dead_code)]
    pub fn refresh_self_defense_inodes(&self) {
        let trust_path = self
            .trust_state_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let protected = collect_protected_paths(&self.state_path, trust_path.as_deref());
        self.backend.refresh_inodes(&protected);
    }

    /// 在异步上下文中将受保护路径采集与内核 `PROTECTED_INODES` 刷新下沉至 Tokio 阻塞线程池，
    /// 避免写锁等待、磁盘元数据遍历与 BPF syscall 阻塞异步运行时工作线程。
    pub async fn refresh_self_defense_inodes_async(&self) {
        let backend = Arc::clone(&self.backend);
        let state_path = self.state_path.clone();
        let trust_path = self
            .trust_state_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let _ = tokio::task::spawn_blocking(move || {
            let protected = collect_protected_paths(&state_path, trust_path.as_deref());
            backend.refresh_inodes(&protected);
        })
        .await;
    }

    pub fn current_version(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .policy
            .version
    }

    /// 开机启动阶段（早于任何外连注册）恢复本地已持久化的内核 LSM 策略：
    /// - 当存在固定策略公钥时，强制复验原始 DSSE 签名与 `min_valid_key_epoch`，遭离线篡改或撤销时拒绝装入内核并置 `policyIntegrityTampered=true`；
    /// - 无固定公钥时，仅在 `ControlMode::Static` 下允许加载本地明文静态策略，远程控制模式拒绝盲载未认证文件。
    pub fn restore_on_boot(
        &self,
        trust: &TrustState,
        agent_id: Option<&str>,
        group: &str,
        control_mode: ControlMode,
        health: &Health,
    ) {
        let static_path = (control_mode == ControlMode::Static)
            .then(|| {
                std::env::var_os(xdr_proto::STATIC_POLICY_PATH_ENV)
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            })
            .flatten();
        self.restore_on_boot_from(
            trust,
            agent_id,
            group,
            control_mode,
            static_path.as_deref(),
            health,
        );
    }

    pub fn restore_on_boot_from(
        &self,
        trust: &TrustState,
        agent_id: Option<&str>,
        group: &str,
        control_mode: ControlMode,
        static_policy_path: Option<&Path>,
        health: &Health,
    ) {
        let path = if control_mode == ControlMode::Static {
            static_policy_path.unwrap_or(&self.state_path)
        } else {
            &self.state_path
        };

        if trust.effective_policy_signer().is_some() {
            match read_regular_bounded(path) {
                Ok(None) => {
                    health.set_policy_integrity_tampered(false, None);
                    health.set_policy_posture(0, "disabled", "disabled", 0, false, None);
                }
                Ok(Some(bytes)) => {
                    let result = (|| -> Result<AppliedPolicySummary, String> {
                        let text = String::from_utf8(bytes)
                            .map_err(|e| format!("持久化 DSSE 策略编码无效：{e}"))?;
                        let doc = DsseDoc::from_json_str(&text)
                            .map_err(|e| format!("持久化策略不是合法 DSSE 信封：{e}"))?;
                        let pb_env = doc.to_pb()?;
                        let bundle = trust.verify_policy_bundle_with_context(
                            &pb_env,
                            PolicyScopeContext {
                                agent_id: agent_id.unwrap_or(""),
                                service_name: None,
                                group: Some(group),
                            },
                            POLICY_KIND_LSM,
                        )?;
                        let policy = parse_and_reconcile_policy(
                            &bundle.raw_policy,
                            bundle.policy_version,
                            false,
                        )?;
                        let compiled = compiler::compile(&policy)?;
                        self.commit_compiled(policy, &compiled, None, health)
                    })();

                    match result {
                        Ok(s) => {
                            health.set_policy_integrity_tampered(false, None);
                            eprintln!(
                                "开机 DSSE 复验并恢复 LSM 策略完成：版本 {}，期望模式 {}，实际模式 {}，规则 {} 条",
                                s.version,
                                s.configured_mode.as_str(),
                                s.effective_mode,
                                s.active_rules
                            );
                        }
                        Err(reason) => {
                            eprintln!(
                                "严重告警：持久化 LSM 策略 {} 冷启动 DSSE 完整性复验失败，拒绝装入内核：{reason}",
                                path.display()
                            );
                            health.set_policy_integrity_tampered(true, Some(reason));
                        }
                    }
                }
                Err(reason) => {
                    eprintln!(
                        "严重告警：读取持久化 LSM 策略 {} 失败，拒绝装入内核：{reason}",
                        path.display()
                    );
                    health.set_policy_integrity_tampered(true, Some(reason));
                }
            }
            return;
        }

        // 未固定任何策略验签公钥时的处理
        match control_mode {
            ControlMode::Static => match read_regular_bounded(path) {
                Ok(None) => {
                    health.set_policy_integrity_tampered(false, None);
                    health.set_policy_posture(0, "disabled", "disabled", 0, false, None);
                }
                Ok(Some(bytes)) => {
                    let text = match String::from_utf8(bytes) {
                        Ok(t) => t,
                        Err(e) => {
                            let msg = format!("静态 LSM 策略编码无效：{e}");
                            eprintln!("{msg}");
                            health.set_policy_posture(
                                0,
                                "unavailable",
                                "disabled",
                                0,
                                false,
                                Some(msg),
                            );
                            return;
                        }
                    };
                    // 静态无固定公钥模式同时兼容明文 LsmPolicy JSON 与未验签包装的 DSSE policy-bundle
                    let raw_policy = extract_static_policy_json(&text);
                    match self.apply_static_plaintext(&raw_policy, health) {
                        Ok(s) => {
                            eprintln!(
                                "静态模式加载本地 LSM 策略完成：版本 {}，期望模式 {}，实际模式 {}，规则 {} 条",
                                s.version,
                                s.configured_mode.as_str(),
                                s.effective_mode,
                                s.active_rules
                            );
                        }
                        Err(reason) => {
                            eprintln!("静态模式加载本地 LSM 策略失败：{reason}");
                            health.set_policy_posture(
                                0,
                                "unavailable",
                                "disabled",
                                0,
                                false,
                                Some(reason),
                            );
                        }
                    }
                }
                Err(reason) => {
                    eprintln!("静态模式读取本地 LSM 策略失败：{reason}");
                    health.set_policy_posture(0, "unavailable", "disabled", 0, false, Some(reason));
                }
            },
            ControlMode::Grpc | ControlMode::HttpsJson => match fs::symlink_metadata(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    health.set_policy_integrity_tampered(false, None);
                    health.set_policy_posture(0, "disabled", "disabled", 0, false, None);
                }
                _ => {
                    let reason =
                        "远程控制模式下本机尚未固定策略验签公钥，拒绝盲目加载未认证本地策略"
                            .to_string();
                    eprintln!("警告：{reason}（{}）", path.display());
                    health.set_policy_posture(0, "unavailable", "disabled", 0, false, Some(reason));
                }
            },
        }
    }

    /// 同步注册或轮询返回的 DSSE `policy-bundle`：验签且版本严格高于本机当前版本（或本机尚未加载）时生效。
    pub fn sync_policy_bundle(
        &self,
        env: &pb::DsseEnvelope,
        trust: &TrustState,
        agent_id: &str,
        group: &str,
        health: &Health,
    ) {
        let bundle = match trust.verify_policy_bundle_with_context(
            env,
            PolicyScopeContext {
                agent_id,
                service_name: None,
                group: Some(group),
            },
            POLICY_KIND_LSM,
        ) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("拒绝未通过 DSSE 验签的基线 LSM 策略包（保留当前健康态）：{e}");
                return;
            }
        };
        let cur = self.current_version();
        if cur > 0 && bundle.policy_version <= cur {
            return;
        }
        if let Err(e) = self.apply_signed_bundle(env, trust, agent_id, group, health) {
            eprintln!("基线 LSM 策略包未生效（保留当前健康态）：{e}");
        }
    }

    /// 校验并应用经 DSSE 签名的 `application/vnd.xdr.policy-bundle.v1+json` 内核策略包：
    /// 1. 经 `TrustState::verify_policy_bundle_with_context` 验证签名、`key_epoch >= min_valid_key_epoch`、`scope` 与 `policy_kind`；
    /// 2. 拦截单调版本号回退并执行防自锁静态编译；
    /// 3. 将原始 `DsseDoc::from_pb(env).to_json_string()` 以 `0600` 原样原子落盘至 `lsm-policy.dsse.json`；
    /// 4. 刷入内核双槽与 `PROTECTED_INODES`，清除 `policyIntegrityTampered` 告警。
    pub fn apply_signed_bundle(
        &self,
        env: &pb::DsseEnvelope,
        trust: &TrustState,
        agent_id: &str,
        group: &str,
        health: &Health,
    ) -> Result<AppliedPolicySummary, String> {
        let bundle = trust.verify_policy_bundle_with_context(
            env,
            PolicyScopeContext {
                agent_id,
                service_name: None,
                group: Some(group),
            },
            POLICY_KIND_LSM,
        )?;
        let parsed = parse_and_reconcile_policy(&bundle.raw_policy, bundle.policy_version, true)?;
        let cur = self.current_version();
        if cur > 0 && parsed.version < cur {
            return Err(format!(
                "拒绝回退 LSM 策略版本：当前生效版本 {cur}，策略包版本 {}",
                parsed.version
            ));
        }

        let compiled = compiler::compile(&parsed)?;
        let verbatim_dsse = DsseDoc::from_pb(env).to_json_string()?;
        let summary =
            self.commit_compiled(parsed, &compiled, Some(verbatim_dsse.as_bytes()), health)?;
        health.set_policy_integrity_tampered(false, None);
        Ok(summary)
    }

    /// 仅限 `ControlMode::Static` 且无固定策略公钥时加载本地明文 `LsmPolicy`（不覆盖磁盘文件）。
    pub fn apply_static_plaintext(
        &self,
        raw_json: &str,
        health: &Health,
    ) -> Result<AppliedPolicySummary, String> {
        let parsed = parse_and_reconcile_policy(raw_json, 0, false)?;
        let compiled = compiler::compile(&parsed)?;
        let summary = self.commit_compiled(parsed, &compiled, None, health)?;
        health.set_policy_integrity_tampered(false, None);
        Ok(summary)
    }

    /// 仅在已验签 `OpenC2 set/xdr_policy` 未附带独立 `bundle_dsse` 且未单独委派 `policy_signer` 时，
    /// 仅在内存中热切换内核策略，绝不向 `lsm-policy.dsse.json` 覆盖写入无签名明文。
    pub fn apply_inline_in_memory(
        &self,
        policy_json: &str,
        policy_version: u64,
        health: &Health,
    ) -> Result<AppliedPolicySummary, String> {
        let parsed = parse_and_reconcile_policy(policy_json, policy_version, true)?;
        let cur = self.current_version();
        if cur > 0 && parsed.version < cur {
            return Err(format!(
                "拒绝回退 LSM 策略版本：当前生效版本 {cur}，指令版本 {}",
                parsed.version
            ));
        }
        let compiled = compiler::compile(&parsed)?;
        self.commit_compiled(parsed, &compiled, None, health)
    }

    fn commit_compiled(
        &self,
        policy: LsmPolicy,
        compiled: &CompiledPolicy,
        persist_raw_bytes: Option<&[u8]>,
        health: &Health,
    ) -> Result<AppliedPolicySummary, String> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.policy.version > 0 && policy.version < guard.policy.version {
            return Err(format!(
                "拒绝回退 LSM 策略版本：当前生效版本 {}，指令版本 {}",
                guard.policy.version, policy.version
            ));
        }

        if let Some(raw_bytes) = persist_raw_bytes {
            save_bytes_atomic(&self.state_path, raw_bytes)?;
        }

        let trust_path = self
            .trust_state_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let protected = collect_protected_paths(&self.state_path, trust_path.as_deref());
        let load_res = self.backend.apply(compiled, &protected);

        let (kernel_attached, effective_mode, degrade_reason) = match load_res {
            KernelLoadResult::Attached {
                degrade_reason: Some(reason),
                ..
            } if policy.mode != ProtectionMode::Disabled => (true, "degraded", Some(reason)),
            KernelLoadResult::Attached { .. } => (true, policy.mode.as_str(), None),
            KernelLoadResult::Unavailable { reason } => {
                let eff = if policy.mode == ProtectionMode::Disabled {
                    "disabled"
                } else {
                    "unavailable"
                };
                (false, eff, Some(reason))
            }
        };

        let summary = AppliedPolicySummary {
            version: policy.version,
            configured_mode: policy.mode,
            effective_mode,
            active_rules: compiled.active_rule_count,
            active_clauses: compiled.clauses.len(),
            kernel_attached,
            degrade_reason: degrade_reason.clone(),
        };

        guard.policy = policy;
        guard.kernel_attached = kernel_attached;

        health.set_policy_posture(
            summary.version,
            summary.effective_mode,
            summary.configured_mode.as_str(),
            summary.active_rules,
            summary.kernel_attached,
            degrade_reason,
        );

        Ok(summary)
    }
}

fn parse_and_reconcile_policy(
    raw_json: &str,
    expected_version: u64,
    require_positive_version: bool,
) -> Result<LsmPolicy, String> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Err("LSM 策略 JSON 载荷不能为空".into());
    }
    let mut parsed: LsmPolicy =
        serde_json::from_str(trimmed).map_err(|e| format!("LSM 策略 JSON 语法无效：{e}"))?;
    if expected_version > 0 {
        if parsed.version > 0 && parsed.version != expected_version {
            return Err(format!(
                "策略版本号不一致：信封版本 {expected_version}，JSON 内部版本 {}",
                parsed.version
            ));
        }
        parsed.version = expected_version;
    }
    if require_positive_version && parsed.version == 0 {
        return Err("在线下发的 LSM 策略必须指定大于 0 的单调版本号".into());
    }
    Ok(parsed)
}

fn extract_static_policy_json(text: &str) -> String {
    if let Ok(doc) = DsseDoc::from_json_str(text)
        && doc.payload_type == PAYLOAD_TYPE_POLICY_BUNDLE
        && let Ok(pb_env) = doc.to_pb()
        && let Ok(bundle) = serde_json::from_slice::<PolicyBundlePayload>(&pb_env.payload)
    {
        return bundle.raw_policy;
    }
    text.to_string()
}

fn read_regular_bounded(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => {
            return Err("本地策略文件不能为符号链接或非普通文件".into());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("读取策略文件元数据失败：{e}")),
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("打开策略文件失败：{e}"))?;
    let mut buf = Vec::new();
    file.take(MAX_POLICY_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("读取策略文件失败：{e}"))?;
    if buf.len() > MAX_POLICY_FILE_BYTES {
        return Err(format!("本地策略文件超过 {MAX_POLICY_FILE_BYTES} 字节上限"));
    }
    Ok(Some(buf))
}

pub fn bind_event_outlet(agent_id: &str, tx: PrioritySender) {
    #[cfg(all(target_os = "linux", feature = "lsm"))]
    linux::bind_event_outlet(agent_id, tx);
    #[cfg(not(all(target_os = "linux", feature = "lsm")))]
    let _ = (agent_id, tx);
}

pub fn default_policy_path() -> PathBuf {
    crate::enroll::default_env_file().with_file_name("lsm-policy.dsse.json")
}

/// 扫描 `receipts` 目录下的活跃回执常规文件（排除 `seen` 与 `quarantine`，上限 256 条）。
/// 在 Linux BPF-LSM 路径中严格于 `SELF_DEFENSE_FS_LOCK.write()` 持锁期间调用，杜绝快照陈旧竞争。
pub(crate) fn expand_receipts_dir(receipts_dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(receipts_dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            if name == "seen" || name == "quarantine" {
                return None;
            }
            entry
                .file_type()
                .is_ok_and(|ft| ft.is_file())
                .then(|| entry.path())
        })
        .take(256)
        .collect()
}

/// 剥离易变个体回执子文件（`receipts/<uuid>`），仅保留稳定的基础受保护路径（保留 `receipts` 目录与 `receipts/seen`），
/// 避免并发线程用过时的锁前快照覆盖 `last_protected_paths` 导致新预留回执被从 `PROTECTED_INODES` 误移除。
pub(crate) fn retain_stable_protected_paths(paths: &[PathBuf]) -> Vec<PathBuf> {
    let receipt_dirs: HashSet<&Path> = paths
        .iter()
        .filter(|p| p.file_name().is_some_and(|n| n == "receipts"))
        .map(PathBuf::as_path)
        .collect();
    paths
        .iter()
        .filter(|p| {
            let is_volatile_receipt = p
                .parent()
                .is_some_and(|parent| receipt_dirs.contains(parent))
                && p.file_name().is_some_and(|n| n != "seen");
            !is_volatile_receipt
        })
        .cloned()
        .collect()
}

/// 基于稳定受保护路径集合即时重扫 `receipts` 目录，产出包含最新活跃回执常规文件的完整路径集合。
/// 在 Linux BPF-LSM 路径中严格于 `SELF_DEFENSE_FS_LOCK.write()` 持锁期间调用。
pub(crate) fn expand_protected_paths_with_live_receipts(paths: &[PathBuf]) -> Vec<PathBuf> {
    let stable = retain_stable_protected_paths(paths);
    let mut expanded = Vec::with_capacity(stable.len() + 32);
    for p in stable {
        let is_receipts_dir = p.file_name().is_some_and(|n| n == "receipts")
            && fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir());
        expanded.push(p.clone());
        if is_receipts_dir {
            expanded.extend(expand_receipts_dir(&p));
        }
    }
    expanded
}

fn collect_stable_protected_paths(
    policy_path: &Path,
    trust_state_path: Option<&Path>,
) -> Vec<PathBuf> {
    let mut paths = Vec::with_capacity(32);
    if let Ok(exe) = std::env::current_exe() {
        if let Ok(canon) = fs::canonicalize(&exe) {
            paths.push(canon);
        }
        paths.push(exe);
    }
    paths.push(policy_path.to_path_buf());
    if let Some(tp) = trust_state_path {
        paths.push(tp.to_path_buf());
        if let Some(data_dir) = tp.parent() {
            paths.push(data_dir.join("session"));
            paths.push(data_dir.join("lock"));
            let receipts_dir = data_dir.join("receipts");
            paths.push(receipts_dir.join("seen"));
            paths.push(receipts_dir);
        }
    }
    let env_file = crate::enroll::default_env_file();
    paths.push(env_file.with_file_name("exec-block.json"));
    paths.push(env_file.with_file_name("isolation.nft"));
    paths.push(env_file.with_file_name("netblock.nft"));
    paths.push(env_file.with_file_name("root-trust.json"));
    paths.push(env_file);
    for var in [
        xdr_proto::KEY_ENV,
        xdr_proto::CERT_ENV,
        xdr_proto::CA_ENV,
        xdr_proto::ROOT_TRUST_PATH_ENV,
    ] {
        if let Ok(val) = std::env::var(var)
            && !val.trim().is_empty()
        {
            paths.push(PathBuf::from(val));
        }
    }
    #[cfg(target_os = "linux")]
    if let Ok(cg_text) = fs::read_to_string("/proc/self/cgroup") {
        paths.extend(parse_cgroup_self_defense_paths(
            &cg_text,
            Path::new("/sys/fs/cgroup"),
        ));
    }
    paths
}

fn collect_protected_paths(policy_path: &Path, trust_state_path: Option<&Path>) -> Vec<PathBuf> {
    let stable = collect_stable_protected_paths(policy_path, trust_state_path);
    expand_protected_paths_with_live_receipts(&stable)
}

fn save_bytes_atomic(path: &Path, encoded: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("LSM 策略持久化目录无效")?;
    fs::create_dir_all(parent).map_err(|e| format!("创建策略目录失败：{e}"))?;
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => {
            return Err("LSM 策略目标路径不能为符号链接或非普通文件".into());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("校验策略目标路径失败：{e}")),
    }

    let _fs_guard = acquire_self_defense_fs_read();
    let temp = path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4()));
    let write_res = (|| -> Result<(), std::io::Error> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = opts.open(&temp)?;
        file.write_all(encoded)?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        if let Ok(dir_fd) = File::open(parent) {
            let _ = dir_fd.sync_all();
        }
        Ok(())
    })();

    let _ = fs::remove_file(&temp);
    write_res.map_err(|e| format!("原子持久化 LSM 策略失败：{e}"))
}

#[cfg(test)]
pub(crate) struct SimulatedKernelBackend {
    pub sim: Mutex<evaluator::PolicySimulator>,
    pub last_protected: Mutex<Vec<PathBuf>>,
    pub refresh_calls: std::sync::atomic::AtomicUsize,
    pub unattached_hooks: HashSet<&'static str>,
}

#[cfg(test)]
impl SimulatedKernelBackend {
    pub fn new(agent_tgid: u32) -> Arc<Self> {
        Self::with_unattached_hooks(agent_tgid, &[])
    }

    pub fn with_unattached_hooks(agent_tgid: u32, unattached: &[&'static str]) -> Arc<Self> {
        Arc::new(Self {
            sim: Mutex::new(evaluator::PolicySimulator::new(agent_tgid)),
            last_protected: Mutex::new(Vec::new()),
            refresh_calls: std::sync::atomic::AtomicUsize::new(0),
            unattached_hooks: unattached.iter().copied().collect(),
        })
    }

    fn attached_set(&self) -> HashSet<&'static str> {
        const ALL_HOOKS: &[&str] = &[
            "file_ioctl",
            "bprm_check_security",
            "file_open",
            "inode_unlink",
            "inode_rename",
            "socket_connect",
            "socket_bind",
            "socket_sendmsg",
            "ptrace_access_check",
            "task_kill",
            "kernel_read_file",
            "task_alloc",
            "bprm_committed_creds",
            "file_mprotect",
            "mmap_file",
            "task_fix_setuid",
            "bpf",
            "bpf_map",
            "sb_mount",
            "move_mount",
            "sys_enter_execve",
            "sys_enter_execveat",
        ];
        ALL_HOOKS
            .iter()
            .copied()
            .filter(|h| !self.unattached_hooks.contains(h))
            .collect()
    }
}

#[cfg(test)]
impl KernelBackend for SimulatedKernelBackend {
    fn apply(&self, compiled: &CompiledPolicy, protected_paths: &[PathBuf]) -> KernelLoadResult {
        *self
            .last_protected
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = protected_paths.to_vec();
        let mut guard = self.sim.lock().unwrap_or_else(|e| e.into_inner());
        guard.swap_policy(compiled);
        let degrade_reason = missing_hooks_degrade_reason(compiled, &self.attached_set());
        KernelLoadResult::Attached {
            active_bank: guard.cfg.active_bank,
            degrade_reason,
        }
    }

    fn refresh_inodes(&self, protected_paths: &[PathBuf]) {
        self.refresh_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self
            .last_protected
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = protected_paths.to_vec();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xdr_proto::dsse::SigningKey;
    use xdr_proto::trust::{RoleKey, seal_policy_bundle};

    fn sample_policy_json(version: u64, mode: &str) -> String {
        format!(
            r#"{{
                "version": {version},
                "mode": "{mode}",
                "selfDefense": {{ "protectProcess": true, "protectFiles": true }},
                "rules": [
                    {{
                        "id": "guard-shadow",
                        "ioaId": "IOA-SHADOW-001",
                        "hook": "file_open",
                        "selectors": [
                            {{
                                "matchBinaries": {{
                                    "operator": "not_in",
                                    "values": ["/usr/sbin/sshd"]
                                }},
                                "matchPaths": {{
                                    "operator": "in",
                                    "values": ["/etc/shadow"],
                                    "operations": ["read"]
                                }}
                            }}
                        ],
                        "action": {{ "kind": "override", "errno": -13 }}
                    }}
                ]
            }}"#
        )
    }

    fn trust_with_signer(sk: &SigningKey, epoch: u64, min_valid: u64) -> TrustState {
        TrustState {
            command_signer: Some(RoleKey {
                pubkey: sk.verifying_key().to_bytes(),
                key_epoch: epoch,
                min_valid_key_epoch: min_valid,
            }),
            ..Default::default()
        }
    }

    fn signed_lsm_bundle(
        sk: &SigningKey,
        scope: &str,
        version: u64,
        key_epoch: u64,
        mode: &str,
    ) -> pb::DsseEnvelope {
        seal_policy_bundle(
            &PolicyBundlePayload {
                scope: scope.into(),
                policy_kind: POLICY_KIND_LSM.into(),
                policy_version: version,
                key_epoch,
                raw_policy: sample_policy_json(version, mode),
            },
            sk,
        )
        .unwrap()
    }

    #[test]
    fn persists_raw_dsse_0600_protects_trust_path_and_verifies_on_cold_boot() {
        let dir = std::env::temp_dir().join(format!("xdr-pol-dsse-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let state_file = dir.join("lsm-policy.dsse.json");
        let trust_file = dir.join("trust-state.json");
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let trust = trust_with_signer(&sk, 1, 1);

        let backend = SimulatedKernelBackend::new(1234);
        let ctl = PolicyController::with_path_and_backend(state_file.clone(), backend.clone());
        ctl.set_trust_state_path(trust_file.clone());
        let health = Health::new();

        // 1. 签名下发 v5 Enforcing 策略
        let env_v5 = signed_lsm_bundle(&sk, "fleet", 5, 1, "enforcing");
        let s5 = ctl
            .apply_signed_bundle(
                &env_v5,
                &trust,
                "agent-1",
                xdr_proto::DEFAULT_GROUP,
                &health,
            )
            .expect("合法 DSSE 策略包应应用成功");
        assert_eq!(s5.version, 5);
        assert_eq!(s5.effective_mode, "enforcing");
        assert!(s5.kernel_attached);
        assert_eq!(s5.active_rules, 1);
        assert!(!health.policy_integrity_tampered());

        // 确认 lsm-policy.dsse.json 与 trust-state.json 均纳入 PROTECTED_INODES
        let protected = backend.last_protected.lock().unwrap().clone();
        assert!(protected.contains(&state_file));
        assert!(protected.contains(&trust_file));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&state_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "持久化 DSSE 策略文件权限必须严格为 0600");
        }

        // 确认磁盘上落盘的是原始 DSSE 信封
        let on_disk = fs::read_to_string(&state_file).unwrap();
        let parsed_doc = DsseDoc::from_json_str(&on_disk).unwrap();
        assert_eq!(parsed_doc.payload_type, PAYLOAD_TYPE_POLICY_BUNDLE);
        assert_eq!(parsed_doc.to_pb().unwrap(), env_v5);

        // 2. 版本回退 (v4 < v5) 必须被拒绝
        let env_v4 = signed_lsm_bundle(&sk, "fleet", 4, 1, "observe_only");
        let err = ctl
            .apply_signed_bundle(
                &env_v4,
                &trust,
                "agent-1",
                xdr_proto::DEFAULT_GROUP,
                &health,
            )
            .unwrap_err();
        assert!(err.contains("拒绝回退 LSM 策略版本"), "{err}");
        assert_eq!(ctl.current_version(), 5);

        // 3. 模拟冷启动：有固定公钥时复验 DSSE 并恢复内核策略
        let backend2 = SimulatedKernelBackend::new(2345);
        let ctl_reboot = PolicyController::with_path_and_backend(state_file.clone(), backend2);
        let health_reboot = Health::new();
        ctl_reboot.restore_on_boot(
            &trust,
            Some("agent-1"),
            xdr_proto::DEFAULT_GROUP,
            ControlMode::Grpc,
            &health_reboot,
        );
        assert_eq!(ctl_reboot.current_version(), 5);
        assert!(!health_reboot.policy_integrity_tampered());
        let snap = health_reboot.snapshot_json();
        assert_eq!(snap["appliedPolicyVersion"], 5);
        assert_eq!(snap["protectionMode"], "enforcing");
        assert_eq!(snap["activeLsmRules"], 1);
        assert_eq!(snap["lsmKernelAttached"], true);
        assert_eq!(snap["policyIntegrityTampered"], false);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn offline_disk_tamper_or_revoked_epoch_is_rejected_on_cold_boot() {
        let dir = std::env::temp_dir().join(format!("xdr-pol-tamper-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let state_file = dir.join("lsm-policy.dsse.json");
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let trust_e1 = trust_with_signer(&sk, 1, 1);

        let ctl = PolicyController::with_path_and_backend(
            state_file.clone(),
            SimulatedKernelBackend::new(100),
        );
        let health = Health::new();
        let env_v5 = signed_lsm_bundle(&sk, "agent-1", 5, 1, "enforcing");
        ctl.apply_signed_bundle(
            &env_v5,
            &trust_e1,
            "agent-1",
            xdr_proto::DEFAULT_GROUP,
            &health,
        )
        .unwrap();

        // 场景 A：离线篡改 DSSE 载荷（将 enforcing 改为 observe_only）
        let mut doc = DsseDoc::from_json_str(&fs::read_to_string(&state_file).unwrap()).unwrap();
        let mut pb_tampered = doc.to_pb().unwrap();
        let tampered_payload = String::from_utf8(pb_tampered.payload)
            .unwrap()
            .replace("enforcing", "observe_only");
        pb_tampered.payload = tampered_payload.into_bytes();
        doc = DsseDoc::from_pb(&pb_tampered);
        fs::write(&state_file, doc.to_json_string().unwrap()).unwrap();

        let ctl_tampered = PolicyController::with_path_and_backend(
            state_file.clone(),
            SimulatedKernelBackend::new(101),
        );
        let health_tampered = Health::new();
        ctl_tampered.restore_on_boot(
            &trust_e1,
            Some("agent-1"),
            xdr_proto::DEFAULT_GROUP,
            ControlMode::Grpc,
            &health_tampered,
        );
        assert_eq!(
            ctl_tampered.current_version(),
            0,
            "遭篡改的持久化策略绝不能装入内核"
        );
        assert!(health_tampered.policy_integrity_tampered());
        let snap = health_tampered.snapshot_json();
        assert_eq!(snap["policyIntegrityTampered"], true);
        assert_eq!(snap["protectionMode"], "unavailable");
        assert_eq!(snap["lsmKernelAttached"], false);

        // 场景 B：将磁盘文件替换为无签名明文策略 JSON
        fs::write(&state_file, sample_policy_json(9, "observe_only")).unwrap();
        let ctl_plain = PolicyController::with_path_and_backend(
            state_file.clone(),
            SimulatedKernelBackend::new(102),
        );
        let health_plain = Health::new();
        ctl_plain.restore_on_boot(
            &trust_e1,
            Some("agent-1"),
            xdr_proto::DEFAULT_GROUP,
            ControlMode::Grpc,
            &health_plain,
        );
        assert_eq!(ctl_plain.current_version(), 0);
        assert!(health_plain.policy_integrity_tampered());

        // 场景 C：恢复合法 v5（key_epoch=1），但离线根恢复已将 min_valid_key_epoch 提升至 2 -> 必须拒绝
        fs::write(
            &state_file,
            DsseDoc::from_pb(&env_v5).to_json_string().unwrap(),
        )
        .unwrap();
        let trust_revoked = trust_with_signer(&sk, 2, 2);
        let ctl_revoked = PolicyController::with_path_and_backend(
            state_file.clone(),
            SimulatedKernelBackend::new(103),
        );
        let health_revoked = Health::new();
        ctl_revoked.restore_on_boot(
            &trust_revoked,
            Some("agent-1"),
            xdr_proto::DEFAULT_GROUP,
            ControlMode::Grpc,
            &health_revoked,
        );
        assert_eq!(
            ctl_revoked.current_version(),
            0,
            "低于 min_valid_key_epoch 的旧纪元持久化策略必须拒绝"
        );
        assert!(health_revoked.policy_integrity_tampered());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn static_mode_loads_unsigned_local_policy_while_remote_modes_refuse_without_pinned_key() {
        let dir = std::env::temp_dir().join(format!("xdr-pol-static-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let static_file = dir.join("local-policy.json");
        let state_file = dir.join("lsm-policy.dsse.json");
        fs::write(&static_file, sample_policy_json(3, "observe_only")).unwrap();
        fs::write(&state_file, sample_policy_json(3, "observe_only")).unwrap();

        let empty_trust = TrustState::default();

        // 1. Static 模式无固定公钥时允许加载本地静态明文策略
        let ctl_static = PolicyController::with_path_and_backend(
            state_file.clone(),
            SimulatedKernelBackend::new(200),
        );
        let h_static = Health::new();
        ctl_static.restore_on_boot_from(
            &empty_trust,
            None,
            xdr_proto::DEFAULT_GROUP,
            ControlMode::Static,
            Some(&static_file),
            &h_static,
        );
        assert_eq!(ctl_static.current_version(), 3);
        assert_eq!(h_static.protection_mode(), "observe_only");
        assert!(!h_static.policy_integrity_tampered());

        // 2. Grpc / HttpsJson 远程模式在无固定公钥时拒绝盲载磁盘未认证策略
        for mode in [ControlMode::Grpc, ControlMode::HttpsJson] {
            let ctl_remote = PolicyController::with_path_and_backend(
                state_file.clone(),
                SimulatedKernelBackend::new(201),
            );
            let h_remote = Health::new();
            ctl_remote.restore_on_boot_from(
                &empty_trust,
                None,
                xdr_proto::DEFAULT_GROUP,
                mode,
                None,
                &h_remote,
            );
            assert_eq!(ctl_remote.current_version(), 0);
            assert_eq!(h_remote.protection_mode(), "unavailable");
        }

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn degrades_honestly_when_host_kernel_lacks_bpf_lsm() {
        let dir = std::env::temp_dir().join(format!("xdr-pol-nolsm-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let state_file = dir.join("lsm-policy.dsse.json");
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let trust = trust_with_signer(&sk, 1, 1);

        struct NoLsmBackend;
        impl KernelBackend for NoLsmBackend {
            fn apply(&self, _: &CompiledPolicy, _: &[PathBuf]) -> KernelLoadResult {
                KernelLoadResult::Unavailable {
                    reason: "内核未启用 CONFIG_BPF_LSM".into(),
                }
            }
        }

        let ctl = PolicyController::with_path_and_backend(state_file, Arc::new(NoLsmBackend));
        let health = Health::new();
        let env_v3 = signed_lsm_bundle(&sk, "fleet", 3, 1, "enforcing");
        let summary = ctl
            .apply_signed_bundle(
                &env_v3,
                &trust,
                "agent-1",
                xdr_proto::DEFAULT_GROUP,
                &health,
            )
            .expect("无 BPF-LSM 宿主机应平滑降级而非崩溃");
        assert!(!summary.kernel_attached);
        assert_eq!(
            summary.effective_mode, "unavailable",
            "绝不能在无 BPF-LSM 的宿主机上虚报 enforcing 已生效"
        );
        let snap = health.snapshot_json();
        assert_eq!(snap["appliedPolicyVersion"], 3);
        assert_eq!(snap["protectionMode"], "unavailable");
        assert_eq!(snap["configuredProtectionMode"], "enforcing");
        assert_eq!(snap["lsmKernelAttached"], false);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sync_policy_bundle_advances_baseline_and_never_downgrades_hot_policy() {
        let dir = std::env::temp_dir().join(format!("xdr-pol-regsync-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let sk = SigningKey::from_bytes(&[3u8; 32]);
        let trust = trust_with_signer(&sk, 1, 1);
        let ctl = PolicyController::with_path_and_backend(
            dir.join("lsm-policy.dsse.json"),
            SimulatedKernelBackend::new(7777),
        );
        let health = Health::new();

        let env_v2 = signed_lsm_bundle(&sk, "fleet", 2, 1, "observe_only");
        ctl.sync_policy_bundle(
            &env_v2,
            &trust,
            "agent-1",
            xdr_proto::DEFAULT_GROUP,
            &health,
        );
        assert_eq!(ctl.current_version(), 2);
        assert_eq!(health.protection_mode(), "observe_only");

        let env_v6 = signed_lsm_bundle(&sk, "fleet", 6, 1, "enforcing");
        ctl.apply_signed_bundle(
            &env_v6,
            &trust,
            "agent-1",
            xdr_proto::DEFAULT_GROUP,
            &health,
        )
        .unwrap();
        assert_eq!(ctl.current_version(), 6);
        assert_eq!(health.protection_mode(), "enforcing");

        let env_v4 = signed_lsm_bundle(&sk, "fleet", 4, 1, "observe_only");
        ctl.sync_policy_bundle(
            &env_v4,
            &trust,
            "agent-1",
            xdr_proto::DEFAULT_GROUP,
            &health,
        );
        assert_eq!(ctl.current_version(), 6);
        assert_eq!(health.protection_mode(), "enforcing");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn parse_lsm_list_has_bpf_matches_exact_token_across_delimiters() {
        assert!(parse_lsm_list_has_bpf(
            "lockdown,capability,yama,apparmor,bpf\n"
        ));
        assert!(parse_lsm_list_has_bpf("bpf"));
        assert!(parse_lsm_list_has_bpf("capability, bpf , selinux\n"));
        assert!(parse_lsm_list_has_bpf("lockdown\tbpf\n"));
        assert!(!parse_lsm_list_has_bpf(
            "lockdown,capability,yama,apparmor\n"
        ));
        assert!(!parse_lsm_list_has_bpf("capability,ebpf,bpf_lsm,mybpf"));
        assert!(!parse_lsm_list_has_bpf(""));
        assert!(!parse_lsm_list_has_bpf("   \n\t  "));
    }

    #[test]
    fn policy_controller_enforces_group_and_unregistered_cold_boot_scopes() {
        let dir = std::env::temp_dir().join(format!("xdr-pol-scope-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let state_file = dir.join("lsm-policy.dsse.json");
        let sk = SigningKey::from_bytes(&[13u8; 32]);
        let trust = trust_with_signer(&sk, 1, 1);

        let ctl = PolicyController::with_path_and_backend(
            state_file.clone(),
            SimulatedKernelBackend::new(3001),
        );
        let health = Health::new();

        // 1. 匹配本机 group:dmz-web 策略包被接受（即便 agent_id 为空串 "" 模拟未注册态）
        let group_v2 = signed_lsm_bundle(&sk, "group:dmz-web", 2, 1, "observe_only");
        let s2 = ctl
            .apply_signed_bundle(&group_v2, &trust, "", "dmz-web", &health)
            .expect("匹配 group:dmz-web 的策略包应通过");
        assert_eq!(s2.version, 2);

        // 2. 不匹配的 group:other 与非法 service:* 均被 fail-closed 拒绝（apply 与 sync 均然）
        let wrong_group_v3 = signed_lsm_bundle(&sk, "group:other", 3, 1, "enforcing");
        assert!(
            ctl.apply_signed_bundle(&wrong_group_v3, &trust, "agent-1", "dmz-web", &health)
                .is_err()
        );
        ctl.sync_policy_bundle(&wrong_group_v3, &trust, "agent-1", "dmz-web", &health);
        assert_eq!(ctl.current_version(), 2);

        let svc_v3 = signed_lsm_bundle(&sk, "service:crm/espocrm", 3, 1, "enforcing");
        assert!(
            ctl.apply_signed_bundle(&svc_v3, &trust, "agent-1", "dmz-web", &health)
                .is_err(),
            "lsm_policy 必须拒绝 service:* 作用域"
        );
        ctl.sync_policy_bundle(&svc_v3, &trust, "agent-1", "dmz-web", &health);
        assert_eq!(ctl.current_version(), 2);

        // 3. 未注册冷启动（agent_id = None -> 传 ""）：
        //    - 匹配 group:dmz-web 的落盘策略正常恢复
        let ctl_unreg_ok = PolicyController::with_path_and_backend(
            state_file.clone(),
            SimulatedKernelBackend::new(3002),
        );
        let h_unreg_ok = Health::new();
        ctl_unreg_ok.restore_on_boot(&trust, None, "dmz-web", ControlMode::Grpc, &h_unreg_ok);
        assert_eq!(ctl_unreg_ok.current_version(), 2);
        assert!(!h_unreg_ok.policy_integrity_tampered());

        //    - 切换至 group:other 后原 group:dmz-web 落盘策略在冷启动必须被拒绝
        let ctl_unreg_other = PolicyController::with_path_and_backend(
            state_file.clone(),
            SimulatedKernelBackend::new(3003),
        );
        let h_unreg_other = Health::new();
        ctl_unreg_other.restore_on_boot(&trust, None, "other", ControlMode::Grpc, &h_unreg_other);
        assert_eq!(ctl_unreg_other.current_version(), 0);
        assert!(h_unreg_other.policy_integrity_tampered());

        //    - 落盘为 fleet 策略包时未注册冷启动正常恢复
        let fleet_v4 = signed_lsm_bundle(&sk, "fleet", 4, 1, "enforcing");
        fs::write(
            &state_file,
            DsseDoc::from_pb(&fleet_v4).to_json_string().unwrap(),
        )
        .unwrap();
        let ctl_unreg_fleet = PolicyController::with_path_and_backend(
            state_file.clone(),
            SimulatedKernelBackend::new(3004),
        );
        let h_unreg_fleet = Health::new();
        ctl_unreg_fleet.restore_on_boot(
            &trust,
            None,
            xdr_proto::DEFAULT_GROUP,
            ControlMode::Grpc,
            &h_unreg_fleet,
        );
        assert_eq!(ctl_unreg_fleet.current_version(), 4);
        assert!(!h_unreg_fleet.policy_integrity_tampered());

        //    - R1-HIGH-04：落盘为单机作用域（agent:<id> 或裸 <id>）时，未注册冷启动（None -> ""）必须 fail-closed 拒绝
        for scoped in ["agent-42", "agent:agent-42"] {
            let agent_only_v5 = signed_lsm_bundle(&sk, scoped, 5, 1, "enforcing");
            fs::write(
                &state_file,
                DsseDoc::from_pb(&agent_only_v5).to_json_string().unwrap(),
            )
            .unwrap();
            let ctl_unreg_agent = PolicyController::with_path_and_backend(
                state_file.clone(),
                SimulatedKernelBackend::new(3005),
            );
            let h_unreg_agent = Health::new();
            ctl_unreg_agent.restore_on_boot(
                &trust,
                None,
                "dmz-web",
                ControlMode::Grpc,
                &h_unreg_agent,
            );
            assert_eq!(
                ctl_unreg_agent.current_version(),
                0,
                "未注册冷启动不得加载 {scoped:?} 策略包"
            );
            assert!(h_unreg_agent.policy_integrity_tampered());
        }

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn decode_linux_dev_t_handles_huge_minor_and_ancestors_walk_to_shared_root() {
        // glibc / Linux huge-minor 编码：major=259 (0x103), minor=66051 (0x10203)
        let major_in: u64 = 259;
        let minor_in: u64 = 0x1_0203;
        let raw_st_dev = (minor_in & 0xff)
            | ((major_in & 0xfff) << 8)
            | ((minor_in & !0xff) << 12)
            | ((major_in & !0xfff) << 32);
        let (maj, min, s_dev) = decode_linux_dev_t(raw_st_dev);
        assert_eq!(maj, major_in);
        assert_eq!(min, minor_in);
        assert_eq!(s_dev, (major_in << 20) | minor_in);

        // 祖先目录递归：/var/lib/xdr-agent/receipts/seen -> 收集 receipts 与 xdr-agent，遇到 /var/lib 停止
        let ancestors = collect_exclusive_ancestors(Path::new("/var/lib/xdr-agent/receipts/seen"));
        assert_eq!(
            ancestors,
            vec![
                PathBuf::from("/var/lib/xdr-agent/receipts"),
                PathBuf::from("/var/lib/xdr-agent"),
            ]
        );

        // cgroup 解析：收集服务专属目录及存在的 cgroup.{kill,freeze,procs}，不跨入 *.slice
        let cg_root = std::env::temp_dir().join(format!("xdr-cg-test-{}", uuid::Uuid::new_v4()));
        let svc_dir = cg_root.join("system.slice/xdr-agent.service");
        fs::create_dir_all(&svc_dir).unwrap();
        fs::write(svc_dir.join("cgroup.kill"), b"").unwrap();
        fs::write(svc_dir.join("cgroup.freeze"), b"0\n").unwrap();
        fs::write(svc_dir.join("cgroup.procs"), b"1234\n").unwrap();
        let cg_paths =
            parse_cgroup_self_defense_paths("0::/system.slice/xdr-agent.service\n", &cg_root);
        assert!(cg_paths.contains(&svc_dir));
        assert!(cg_paths.contains(&svc_dir.join("cgroup.kill")));
        assert!(cg_paths.contains(&svc_dir.join("cgroup.freeze")));
        assert!(cg_paths.contains(&svc_dir.join("cgroup.procs")));
        let cg_ancestors = collect_exclusive_ancestors(&svc_dir.join("cgroup.kill"));
        assert_eq!(cg_ancestors, vec![svc_dir]);
        fs::remove_dir_all(&cg_root).unwrap();
    }

    #[test]
    fn btf_arity_detection_and_missing_hook_honest_degradation() {
        fn build_mock_btf(func_name: &str, param_count: u16) -> Vec<u8> {
            let mut strs = vec![0u8];
            let name_off = strs.len() as u32;
            strs.extend_from_slice(func_name.as_bytes());
            strs.push(0);

            let mut types = Vec::new();
            // Type ID 1: BTF_KIND_FUNC_PROTO (kind = 13), ret = 0 (void), vlen = param_count
            types.extend_from_slice(&0u32.to_le_bytes());
            types.extend_from_slice(&(((13u32) << 24) | u32::from(param_count)).to_le_bytes());
            types.extend_from_slice(&0u32.to_le_bytes());
            for _ in 0..param_count {
                types.extend_from_slice(&0u32.to_le_bytes()); // param name_off
                types.extend_from_slice(&0u32.to_le_bytes()); // param type
            }
            // Type ID 2: BTF_KIND_FUNC (kind = 12) -> type = 1
            types.extend_from_slice(&name_off.to_le_bytes());
            types.extend_from_slice(&((12u32) << 24).to_le_bytes());
            types.extend_from_slice(&1u32.to_le_bytes());

            let mut blob = Vec::new();
            blob.extend_from_slice(&0xeb9fu16.to_le_bytes());
            blob.push(1); // version
            blob.push(0); // flags
            blob.extend_from_slice(&24u32.to_le_bytes()); // hdr_len
            blob.extend_from_slice(&0u32.to_le_bytes()); // type_off
            blob.extend_from_slice(&(types.len() as u32).to_le_bytes()); // type_len
            blob.extend_from_slice(&(types.len() as u32).to_le_bytes()); // str_off
            blob.extend_from_slice(&(strs.len() as u32).to_le_bytes()); // str_len
            blob.extend_from_slice(&types);
            blob.extend_from_slice(&strs);
            blob
        }

        let btf_v68 = build_mock_btf("bpf_lsm_bpf", 3);
        let btf_v69 = build_mock_btf("bpf_lsm_bpf", 4);
        assert_eq!(btf_func_param_count(&btf_v68, "bpf_lsm_bpf"), Some(3));
        assert_eq!(btf_func_param_count(&btf_v69, "bpf_lsm_bpf"), Some(4));
        assert_eq!(btf_func_param_count(&btf_v69, "nonexistent_func"), None);

        // 当策略处于 enforcing（默认启用自保护 protect_bpf / protect_mounts），但内核缺失 move_mount 挂点时如实报告 degraded
        let dir = std::env::temp_dir().join(format!("xdr-pol-degrade-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let sk = SigningKey::from_bytes(&[9u8; 32]);
        let trust = trust_with_signer(&sk, 1, 1);
        let backend = SimulatedKernelBackend::with_unattached_hooks(9000, &["move_mount"]);
        let ctl =
            PolicyController::with_path_and_backend(dir.join("lsm-policy.dsse.json"), backend);
        let health = Health::new();
        let env = signed_lsm_bundle(&sk, "fleet", 1, 1, "enforcing");
        let summary = ctl
            .apply_signed_bundle(&env, &trust, "agent-1", xdr_proto::DEFAULT_GROUP, &health)
            .unwrap();
        assert_eq!(summary.effective_mode, "degraded");
        assert!(
            summary
                .degrade_reason
                .as_deref()
                .is_some_and(|r| r.contains("move_mount")),
            "expected move_mount in degrade_reason, got {:?}",
            summary.degrade_reason
        );
        assert_eq!(health.protection_mode(), "degraded");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn parent_in_container_requires_task_alloc_hook_or_reports_degraded() {
        for (parent_val, expected_filter) in [
            (true, abi::FILTER_REQUIRE_TRUE),
            (false, abi::FILTER_REQUIRE_FALSE),
        ] {
            let policy_json = format!(
                r#"{{
                    "version": 1,
                    "mode": "compatible",
                    "selfDefense": {{ "protectProcess": false, "protectFiles": false, "protectBpf": false, "protectMounts": false }},
                    "rules": [
                        {{
                            "id": "container-child-shell",
                            "ioaId": "IOA-CONT-SHELL-001",
                            "hook": "process_exec",
                            "selectors": [
                                {{
                                    "matchProcess": {{
                                        "inContainer": true,
                                        "parentInContainer": {parent_val}
                                    }},
                                    "matchBinaries": {{ "operator": "in", "values": ["/bin/sh"] }}
                                }}
                            ],
                            "action": {{ "kind": "post" }}
                        }}
                    ]
                }}"#
            );
            let policy: LsmPolicy = serde_json::from_str(&policy_json).unwrap();
            let compiled = compiler::compile(&policy).unwrap();
            assert_eq!(compiled.clauses[0].parent_container_filter, expected_filter);

            let attached_without_task_alloc: HashSet<&'static str> =
                ["bprm_check_security"].into_iter().collect();
            let reason = missing_hooks_degrade_reason(&compiled, &attached_without_task_alloc);
            assert!(
                reason.as_deref().is_some_and(|r| r.contains("task_alloc")),
                "缺少 task_alloc 挂点时 parentInContainer={parent_val} 策略必须上报降级原因，实测：{reason:?}"
            );

            let attached_full: HashSet<&'static str> =
                ["bprm_check_security", "task_alloc"].into_iter().collect();
            assert_eq!(
                missing_hooks_degrade_reason(&compiled, &attached_full),
                None
            );
        }
    }

    #[test]
    fn sleepable_task_storage_requires_linux_5_17_or_newer() {
        assert!(check_lsm_kernel_version(5, 11, 0).is_err());
        assert!(check_lsm_kernel_version(5, 15, 160).is_err());
        assert!(check_lsm_kernel_version(5, 16, 20).is_err());
        assert!(check_lsm_kernel_version(5, 17, 0).is_ok());
        assert!(check_lsm_kernel_version(6, 1, 0).is_ok());
        assert!(check_lsm_kernel_version(6, 12, 0).is_ok());
    }

    struct BpfCallGraph {
        fn_relocs: std::collections::BTreeMap<(String, String), Vec<(String, String)>>,
        fn_calls: std::collections::BTreeMap<(String, String), BTreeSet<String>>,
    }

    impl BpfCallGraph {
        fn collect_reachable(
            &self,
            start_sec: &str,
            start_fn: &str,
        ) -> (BTreeSet<String>, BTreeSet<String>) {
            let mut visited: BTreeSet<(String, String)> = BTreeSet::new();
            let mut stack = vec![(start_sec.to_string(), start_fn.to_string())];
            let mut fns = BTreeSet::new();
            let mut syms = BTreeSet::new();
            while let Some(node) = stack.pop() {
                if !visited.insert(node.clone()) {
                    continue;
                }
                if node.0 == ".text" {
                    fns.insert(node.1.clone());
                }
                if let Some(rels) = self.fn_relocs.get(&node) {
                    for (_, s) in rels {
                        syms.insert(s.clone());
                    }
                }
                if let Some(callees) = self.fn_calls.get(&node) {
                    for c in callees {
                        stack.push((".text".to_string(), c.clone()));
                    }
                }
            }
            (fns, syms)
        }
    }

    fn parse_bpf_call_graph(text: &str) -> BpfCallGraph {
        use std::collections::{BTreeMap, HashMap};

        #[derive(Clone, Copy)]
        enum PendingInsn {
            PseudoCall {
                insn_idx: i64,
                imm_i32: i32,
            },
            LdImm64 {
                insn_idx: i64,
                src_reg: u8,
                imm_u64: u64,
                imm_i32: i32,
            },
        }

        fn parse_text_section_sym(sym: &str) -> Option<u64> {
            if sym == ".text" {
                Some(0)
            } else if let Some(hex) = sym.strip_prefix(".text+0x") {
                u64::from_str_radix(hex, 16).ok()
            } else {
                None
            }
        }

        // Pass 1：收集 .text 中每个子程序的字节偏移 -> 符号名，以及各节全部函数入口
        let mut text_addr_to_fn: HashMap<u64, String> = HashMap::new();
        let mut fn_relocs: BTreeMap<(String, String), Vec<(String, String)>> = BTreeMap::new();
        let mut fn_calls: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();

        let mut sec = String::new();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Disassembly of section ")
                && let Some(name) = rest.strip_suffix(':')
            {
                sec = name.to_string();
                continue;
            }
            if !line.starts_with(' ')
                && !line.starts_with('\t')
                && let Some((hex_addr, rest)) = line.split_once(" <")
                && let Some(fn_name) = rest.strip_suffix(">:")
                && let Ok(addr) = u64::from_str_radix(hex_addr.trim(), 16)
            {
                if sec == ".text" {
                    text_addr_to_fn.insert(addr, fn_name.to_string());
                }
                fn_relocs
                    .entry((sec.clone(), fn_name.to_string()))
                    .or_default();
                fn_calls
                    .entry((sec.clone(), fn_name.to_string()))
                    .or_default();
            }
        }
        let text_fn_names: HashSet<String> = text_addr_to_fn.values().cloned().collect();

        let flush_pending =
            |cur_sec: &str,
             cur_fn: &Option<String>,
             pending: &mut Option<(PendingInsn, bool)>,
             calls: &mut BTreeMap<(String, String), BTreeSet<String>>| {
                let Some((insn, relocated)) = pending.take() else {
                    return;
                };
                if relocated || cur_sec != ".text" {
                    return;
                }
                let Some(fname) = cur_fn else {
                    return;
                };
                match insn {
                    PendingInsn::PseudoCall { insn_idx, imm_i32 } => {
                        let target_off = ((insn_idx + 1 + i64::from(imm_i32)) * 8) as u64;
                        if let Some(callee) = text_addr_to_fn.get(&target_off) {
                            calls
                                .entry((cur_sec.to_string(), fname.clone()))
                                .or_default()
                                .insert(callee.clone());
                        }
                    }
                    // 编码 3：.text 节内已预解析的 LD_IMM64（opcode=0x18，src_reg=4 BPF_PSEUDO_FUNC）
                    PendingInsn::LdImm64 {
                        insn_idx,
                        src_reg: 4,
                        imm_i32,
                        ..
                    } => {
                        let target_off = ((insn_idx + 1 + i64::from(imm_i32)) * 8) as u64;
                        let callee = text_addr_to_fn
                        .get(&target_off)
                        .unwrap_or_else(|| {
                            panic!(
                                "未在 .text 符号表找到 BPF_PSEUDO_FUNC 目标偏移 {target_off:#x}（insn_idx={insn_idx}, imm={imm_i32}）"
                            )
                        })
                        .clone();
                        calls
                            .entry((cur_sec.to_string(), fname.clone()))
                            .or_default()
                            .insert(callee);
                    }
                    PendingInsn::LdImm64 { .. } => {}
                }
            };

        // Pass 2：解析直接子程序调用（R_BPF_64_32 + 节内 PC 相对 call）与全部三种 bpf_loop 回调编码
        // （1）R_BPF_64_64 <fn_name>、（2）R_BPF_64_64 .text 字节偏移、（3）节内 LD_IMM64 src_reg=4 BPF_PSEUDO_FUNC
        let mut cur_sec = String::new();
        let mut cur_fn: Option<String> = None;
        let mut pending: Option<(PendingInsn, bool)> = None;

        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Disassembly of section ")
                && let Some(name) = rest.strip_suffix(':')
            {
                flush_pending(&cur_sec, &cur_fn, &mut pending, &mut fn_calls);
                cur_sec = name.to_string();
                cur_fn = None;
                continue;
            }
            if !line.starts_with(' ')
                && !line.starts_with('\t')
                && let Some((_, rest)) = line.split_once(" <")
                && let Some(fn_name) = rest.strip_suffix(">:")
            {
                flush_pending(&cur_sec, &cur_fn, &mut pending, &mut fn_calls);
                cur_fn = Some(fn_name.to_string());
                continue;
            }
            let Some(ref fname) = cur_fn else {
                continue;
            };
            let trimmed = line.trim();
            if let Some((lhs, rhs)) = trimmed.split_once(':') {
                // 重定位行：0000000000001348:  R_BPF_64_32\t.text / R_BPF_64_64\t.text
                if lhs.len() >= 8 && lhs.bytes().all(|b| b.is_ascii_hexdigit()) {
                    let mut parts = rhs.split_whitespace();
                    if let (Some(rtype), Some(sym)) = (parts.next(), parts.next()) {
                        fn_relocs
                            .entry((cur_sec.clone(), fname.clone()))
                            .or_default()
                            .push((rtype.to_string(), sym.to_string()));
                        match rtype {
                            "R_BPF_64_32" => {
                                if let Some(addend) = parse_text_section_sym(sym) {
                                    if let Some((
                                        PendingInsn::PseudoCall { imm_i32, .. },
                                        relocated,
                                    )) = pending.as_mut()
                                    {
                                        *relocated = true;
                                        let target_off = (((i64::from(*imm_i32) + 1) * 8) as u64)
                                            .wrapping_add(addend);
                                        let callee = text_addr_to_fn
                                            .get(&target_off)
                                            .unwrap_or_else(|| {
                                                panic!(
                                                    "未在 .text 符号表找到 R_BPF_64_32 偏移 {target_off:#x}"
                                                )
                                            })
                                            .clone();
                                        fn_calls
                                            .entry((cur_sec.clone(), fname.clone()))
                                            .or_default()
                                            .insert(callee);
                                    }
                                } else {
                                    if let Some((_, relocated)) = pending.as_mut() {
                                        *relocated = true;
                                    }
                                    if text_fn_names.contains(sym) {
                                        fn_calls
                                            .entry((cur_sec.clone(), fname.clone()))
                                            .or_default()
                                            .insert(sym.to_string());
                                    }
                                }
                            }
                            "R_BPF_64_64" => {
                                if text_fn_names.contains(sym) {
                                    if let Some((_, relocated)) = pending.as_mut() {
                                        *relocated = true;
                                    }
                                    fn_calls
                                        .entry((cur_sec.clone(), fname.clone()))
                                        .or_default()
                                        .insert(sym.to_string());
                                } else if let Some(addend) = parse_text_section_sym(sym) {
                                    let Some((PendingInsn::LdImm64 { imm_u64, .. }, relocated)) =
                                        pending.as_mut()
                                    else {
                                        panic!(
                                            "R_BPF_64_64 {sym} 必须紧跟 LD_IMM64 指令（节 [{cur_sec}] 函数 {fname}）"
                                        );
                                    };
                                    *relocated = true;
                                    let target_off = imm_u64.wrapping_add(addend);
                                    let callee = text_addr_to_fn
                                        .get(&target_off)
                                        .unwrap_or_else(|| {
                                            panic!(
                                                "未在 .text 符号表找到 R_BPF_64_64 字节偏移 {target_off:#x}"
                                            )
                                        })
                                        .clone();
                                    fn_calls
                                        .entry((cur_sec.clone(), fname.clone()))
                                        .or_default()
                                        .insert(callee);
                                } else if let Some((_, relocated)) = pending.as_mut() {
                                    *relocated = true;
                                }
                            }
                            _ => {
                                if let Some((_, relocated)) = pending.as_mut() {
                                    *relocated = true;
                                }
                            }
                        }
                    }
                    continue;
                }
                // 指令行：617:\t85 10 00 00 84 01 00 00\tcall 0x184
                // 或：702:\t18 02 00 00 00 19 00 00 00 00 00 00 00 00 00 00\tr2 = 0x1900 ll
                if let Ok(insn_idx) = lhs.parse::<i64>() {
                    flush_pending(&cur_sec, &cur_fn, &mut pending, &mut fn_calls);
                    let tokens: Vec<&str> = rhs.split_whitespace().collect();
                    if tokens.len() >= 8
                        && tokens[0] == "85"
                        && tokens[1] == "10"
                        && tokens[2] == "00"
                        && tokens[3] == "00"
                        && let (Ok(b0), Ok(b1), Ok(b2), Ok(b3)) = (
                            u8::from_str_radix(tokens[4], 16),
                            u8::from_str_radix(tokens[5], 16),
                            u8::from_str_radix(tokens[6], 16),
                            u8::from_str_radix(tokens[7], 16),
                        )
                    {
                        let imm_i32 = i32::from_le_bytes([b0, b1, b2, b3]);
                        pending = Some((PendingInsn::PseudoCall { insn_idx, imm_i32 }, false));
                    } else if tokens.len() >= 8
                        && tokens[0] == "18"
                        && let (Ok(b1), Ok(b4), Ok(b5), Ok(b6), Ok(b7)) = (
                            u8::from_str_radix(tokens[1], 16),
                            u8::from_str_radix(tokens[4], 16),
                            u8::from_str_radix(tokens[5], 16),
                            u8::from_str_radix(tokens[6], 16),
                            u8::from_str_radix(tokens[7], 16),
                        )
                    {
                        let src_reg = b1 >> 4;
                        let imm_lo = u32::from_le_bytes([b4, b5, b6, b7]);
                        let imm_i32 = i32::from_le_bytes([b4, b5, b6, b7]);
                        let imm_hi = if tokens.len() >= 16
                            && let (Ok(b12), Ok(b13), Ok(b14), Ok(b15)) = (
                                u8::from_str_radix(tokens[12], 16),
                                u8::from_str_radix(tokens[13], 16),
                                u8::from_str_radix(tokens[14], 16),
                                u8::from_str_radix(tokens[15], 16),
                            ) {
                            u32::from_le_bytes([b12, b13, b14, b15])
                        } else {
                            0
                        };
                        let imm_u64 = (u64::from(imm_hi) << 32) | u64::from(imm_lo);
                        pending = Some((
                            PendingInsn::LdImm64 {
                                insn_idx,
                                src_reg,
                                imm_u64,
                                imm_i32,
                            },
                            false,
                        ));
                    }
                    continue;
                }
            }
            flush_pending(&cur_sec, &cur_fn, &mut pending, &mut fn_calls);
        }
        flush_pending(&cur_sec, &cur_fn, &mut pending, &mut fn_calls);

        BpfCallGraph {
            fn_relocs,
            fn_calls,
        }
    }

    #[test]
    fn bpf_call_graph_parser_handles_all_three_pseudo_func_encodings() {
        // 覆盖三种 LLVM BPF_PSEUDO_FUNC 回调编码：
        // 1) R_BPF_64_64 <named_cb>
        // 2) R_BPF_64_64 .text（指令 imm 为 .text 字节偏移 0x20，而非 (imm+1)*8）
        // 3) .text 内已解析 LD_IMM64（opcode=0x18, src_reg=4 BPF_PSEUDO_FUNC, target=(insn_idx+1+imm)*8）
        let synthetic = "\
Disassembly of section .text:

0000000000000000 <named_cb>:
       0:\t18 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00\tr1 = 0x0 ll
\t\t0000000000000000:  R_BPF_64_64\tMAP_ONE
       2:\t95 00 00 00 00 00 00 00\texit

0000000000000020 <text_off_cb>:
       4:\t18 42 00 00 03 00 00 00 00 00 00 00 00 00 00 00\tr2 = 0x3 ll
       6:\t85 00 00 00 b5 00 00 00\tcall 0xb5
       7:\t95 00 00 00 00 00 00 00\texit

0000000000000040 <intra_pseudo_cb>:
       8:\t18 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00\tr1 = 0x0 ll
\t\t0000000000000040:  R_BPF_64_64\tNET_SETS_A
      10:\t95 00 00 00 00 00 00 00\texit

Disassembly of section lsm.s/synthetic_hook:

0000000000000000 <hook_entry>:
       0:\t18 02 00 00 00 00 00 00 00 00 00 00 00 00 00 00\tr2 = 0x0 ll
\t\t0000000000000000:  R_BPF_64_64\tnamed_cb
       2:\t18 02 00 00 20 00 00 00 00 00 00 00 00 00 00 00\tr2 = 0x20 ll
\t\t0000000000000010:  R_BPF_64_64\t.text
       4:\t95 00 00 00 00 00 00 00\texit
";
        let cg = parse_bpf_call_graph(synthetic);
        let (fns, syms) = cg.collect_reachable("lsm.s/synthetic_hook", "hook_entry");
        assert!(fns.contains("named_cb"), "未识别 R_BPF_64_64 具名回调");
        assert!(
            fns.contains("text_off_cb"),
            "未识别 R_BPF_64_64 .text 字节偏移回调"
        );
        assert!(
            fns.contains("intra_pseudo_cb"),
            "未识别节内 LD_IMM64 BPF_PSEUDO_FUNC(src_reg=4) 回调"
        );
        assert!(syms.contains("MAP_ONE"));
        assert!(syms.contains("NET_SETS_A"));
    }

    #[test]
    fn compiled_lsm_bpf_isolates_net_sets_from_sleepable_hooks_and_relocates_rcu_kfuncs() {
        use std::process::Command;

        fn find_bpf_clang() -> Option<String> {
            let mut cands = Vec::new();
            if let Ok(env_clang) = std::env::var("BPF_CLANG")
                && !env_clang.trim().is_empty()
            {
                cands.push(env_clang);
            }
            cands.push("/opt/homebrew/opt/llvm/bin/clang".to_string());
            cands.push("clang".to_string());
            cands
                .into_iter()
                .find(|cand| Command::new(cand).arg("--version").output().is_ok())
        }

        fn find_objdump(clang: &str) -> Option<String> {
            let mut cands = Vec::new();
            if let Some(parent) = Path::new(clang).parent()
                && !parent.as_os_str().is_empty()
            {
                cands.push(parent.join("llvm-objdump").to_string_lossy().into_owned());
            }
            cands.push("/opt/homebrew/opt/llvm/bin/llvm-objdump".to_string());
            cands.push("llvm-objdump".to_string());
            cands
                .into_iter()
                .find(|cand| Command::new(cand).arg("--version").output().is_ok())
        }

        let Some(clang) = find_bpf_clang() else {
            return;
        };
        let Some(objdump) = find_objdump(&clang) else {
            return;
        };

        let bpf_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../bpf");
        let src = bpf_dir.join("lsm/xdr_lsm.bpf.c");
        let include = bpf_dir.join("include");
        let tmp_dir = std::env::temp_dir().join(format!("xdr-lsm-cg-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp_dir).unwrap();

        // 构造模拟 vmlinux BTF，供双架构预重定位验证复用
        fn build_mock_vmlinux_btf(funcs: &[&str]) -> Vec<u8> {
            let mut strs = vec![0u8];
            let mut types = Vec::new();
            // Type ID 1: FUNC_PROTO void(void)
            types.extend_from_slice(&0u32.to_le_bytes());
            types.extend_from_slice(&((13u32) << 24).to_le_bytes());
            types.extend_from_slice(&0u32.to_le_bytes());
            for name in funcs {
                let off = strs.len() as u32;
                strs.extend_from_slice(name.as_bytes());
                strs.push(0);
                types.extend_from_slice(&off.to_le_bytes());
                types.extend_from_slice(&(((12u32) << 24) | 1).to_le_bytes());
                types.extend_from_slice(&1u32.to_le_bytes());
            }
            let mut blob = Vec::new();
            blob.extend_from_slice(&0xeb9fu16.to_le_bytes());
            blob.push(1);
            blob.push(0);
            blob.extend_from_slice(&24u32.to_le_bytes());
            blob.extend_from_slice(&0u32.to_le_bytes());
            blob.extend_from_slice(&(types.len() as u32).to_le_bytes());
            blob.extend_from_slice(&(types.len() as u32).to_le_bytes());
            blob.extend_from_slice(&(strs.len() as u32).to_le_bytes());
            blob.extend_from_slice(&types);
            blob.extend_from_slice(&strs);
            blob
        }

        let vmlinux_62 = build_mock_vmlinux_btf(&["bpf_rcu_read_lock", "bpf_rcu_read_unlock"]);
        assert_eq!(btf_func_type_id(&vmlinux_62, "bpf_rcu_read_lock"), Some(2));
        assert_eq!(
            btf_func_type_id(&vmlinux_62, "bpf_rcu_read_unlock"),
            Some(3)
        );
        let vmlinux_517 = build_mock_vmlinux_btf(&["other_func"]);

        // 构造含真实内核匿名联合体 `struct inode { ... union { const unsigned int i_nlink; unsigned int __i_nlink; }; ... }`
        // 且刻意将 `__i_nlink` 移位至全类型唯一偏移 112 字节（0x70，不与任何其他结构体字段重合）的模拟 vmlinux BTF，
        // 交由 aya-obj 0.2.1 对真实 x86/arm64 `xdr_lsm.bpf.o` 执行全量 CO-RE 重定位验证。
        let mock_vmlinux_src = tmp_dir.join("mock_vmlinux.c");
        let mock_vmlinux_obj = tmp_dir.join("mock_vmlinux.o");
        fs::write(
            &mock_vmlinux_src,
            r#"
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef signed int s32;

struct qstr {
    u64 __pad;
    const unsigned char *name;
};
struct super_block {
    u64 __pad;
    u32 s_dev;
};
struct inode {
    u16 i_mode;
    u16 __pad0;
    u32 __pad_before_nlink[27];
    union {
        const unsigned int i_nlink;
        unsigned int __i_nlink;
    };
    u32 __pad_after_nlink;
    u64 i_ino;
    struct super_block *i_sb;
};
_Static_assert(__builtin_offsetof(struct inode, __i_nlink) == 112, "__i_nlink offset must be 112");
struct dentry {
    u64 __pad;
    struct dentry *d_parent;
    struct qstr d_name;
    struct inode *d_inode;
};
struct path {
    void *mnt;
    struct dentry *dentry;
};
struct file {
    u64 __pad;
    struct path f_path;
    struct inode *f_inode;
    u32 f_flags;
    u32 f_mode;
};
struct linux_binprm {
    u64 __pad;
    struct file *file;
    const char *filename;
};
struct ns_common {
    u64 __pad;
    unsigned int inum;
};
struct mnt_namespace {
    u64 __pad;
    struct ns_common ns;
};
struct nsproxy {
    u64 __pad;
    struct mnt_namespace *mnt_ns;
};
typedef struct {
    u32 val;
} kuid_t;
struct cred {
    u32 __usage;
    kuid_t uid;
    kuid_t suid;
    kuid_t euid;
    kuid_t fsuid;
};
struct mm_struct {
    u64 __pad;
    unsigned long arg_start;
    unsigned long arg_end;
    struct file *exe_file;
};
struct task_struct {
    u64 __pad;
    s32 pid;
    s32 tgid;
    u64 start_boottime;
    struct task_struct *real_parent;
    struct task_struct *group_leader;
    struct nsproxy *nsproxy;
    const struct cred *real_cred;
    const struct cred *cred;
    struct mm_struct *mm;
};
struct in6_addr {
    union {
        u8 u6_addr8[16];
    } in6_u;
};
struct sock_common {
    u64 __pad;
    u32 skc_daddr;
    u32 skc_rcv_saddr;
    u16 skc_dport;
    u16 skc_num;
    u16 skc_family;
    struct in6_addr skc_v6_daddr;
    struct in6_addr skc_v6_rcv_saddr;
};
struct sock {
    struct sock_common __sk_common;
    u16 sk_protocol;
};
struct socket {
    u32 __state;
    short type;
    struct sock *sk;
};
struct msghdr {
    void *msg_name;
    int msg_namelen;
};
struct vm_area_struct {
    u64 __pad;
    struct file *vm_file;
    unsigned long vm_flags;
};
struct bpf_map {
    u64 __pad;
    u32 id;
};

__attribute__((section("raw_tp/mock_vmlinux"), used))
int keep_types(
    struct qstr *a,
    struct super_block *b,
    struct inode *c,
    struct dentry *d,
    struct path *e,
    struct file *f,
    struct linux_binprm *g,
    struct mnt_namespace *h,
    struct nsproxy *i,
    struct cred *j,
    struct mm_struct *k,
    struct task_struct *l,
    struct sock *m,
    struct socket *n,
    struct msghdr *o,
    struct vm_area_struct *p,
    struct bpf_map *q)
{
    return (a && b && c && d && e && f && g && h && i && j && k && l && m && n && o && p && q) ? 1 : 0;
}
"#,
        )
        .unwrap();
        let mock_compile = Command::new(&clang)
            .args(["-target", "bpfel", "-O2", "-g", "-c"])
            .arg(&mock_vmlinux_src)
            .arg("-o")
            .arg(&mock_vmlinux_obj)
            .output()
            .unwrap();
        if !mock_compile.status.success() {
            let stderr = String::from_utf8_lossy(&mock_compile.stderr);
            if stderr.contains("unable to create target") || stderr.contains("unknown target") {
                let _ = fs::remove_dir_all(&tmp_dir);
                return;
            }
            let _ = fs::remove_dir_all(&tmp_dir);
            panic!("编译 mock_vmlinux.c 失败：{stderr}");
        }
        let mock_obj = aya_obj::Object::parse(&fs::read(&mock_vmlinux_obj).unwrap())
            .expect("mock_vmlinux.o 应能被 aya-obj 解析");
        let target_btf = mock_obj.btf.expect("mock_vmlinux.o 必须包含 .BTF 节");
        assert!(
            target_btf
                .id_by_type_name_kind("inode", aya_obj::btf::BtfKind::Struct)
                .is_ok(),
            "模拟 vmlinux BTF 必须包含 struct inode"
        );

        for (arch_name, arch_macro) in [
            ("x86", "-D__TARGET_ARCH_x86"),
            ("arm64", "-D__TARGET_ARCH_arm64"),
        ] {
            let obj_path = tmp_dir.join(format!("xdr_lsm_{arch_name}.bpf.o"));
            let compile = Command::new(&clang)
                .args([
                    "-target", "bpfel", arch_macro, "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                    "-I",
                ])
                .arg(&include)
                .arg("-c")
                .arg(&src)
                .arg("-o")
                .arg(&obj_path)
                .output()
                .unwrap();
            if !compile.status.success() {
                let stderr = String::from_utf8_lossy(&compile.stderr);
                if stderr.contains("unable to create target") || stderr.contains("unknown target") {
                    let _ = fs::remove_dir_all(&tmp_dir);
                    return;
                }
                let _ = fs::remove_dir_all(&tmp_dir);
                panic!("编译 {arch_name} xdr_lsm.bpf.c 失败：{stderr}");
            }

            let dump = Command::new(&objdump)
                .args(["-d", "-r"])
                .arg(&obj_path)
                .output()
                .unwrap();
            assert!(
                dump.status.success(),
                "{arch_name} llvm-objdump 失败：{}",
                String::from_utf8_lossy(&dump.stderr)
            );
            let text = String::from_utf8_lossy(&dump.stdout);
            let cg = parse_bpf_call_graph(&text);

            // 非空洞门禁：确保调用图真实穿透 bpf_loop 回调边发现了全部核心回调子程序
            let mut all_discovered_callees: BTreeSet<String> = BTreeSet::new();
            for callees in cg.fn_calls.values() {
                all_discovered_callees.extend(callees.iter().cloned());
            }
            for required_cb in [
                "eval_net_clause_step",
                "eval_host_clause_step",
                "str_cmp_step",
                "args_contains_step",
                "stage_exec_args_step",
                "extract_committed_args_chunk_step",
                "extract_committed_args_byte_step",
            ] {
                assert!(
                    all_discovered_callees.contains(required_cb),
                    "[{arch_name}] ELF 调用图未穿透 bpf_loop 发现关键回调 {required_cb}（避免空洞通过），已发现：{all_discovered_callees:?}"
                );
            }

            let mut sleepable_count = 0usize;
            let mut net_hook_count = 0usize;
            let mut saw_committed_creds = false;
            let mut exec_stage1_count = 0usize;
            for (s, f) in cg.fn_calls.keys() {
                if s == ".text" {
                    continue;
                }
                let (fns, syms) = cg.collect_reachable(s, f);
                if s.starts_with("lsm.s/") {
                    sleepable_count += 1;
                    assert!(
                        !syms.contains("NET_SETS_A") && !syms.contains("NET_SETS_B"),
                        "[{arch_name}] 睡眠型程序 [{s}] {f} 及其可达回调绝不能引用 LPM_TRIE NET_SETS_{{A,B}}，可达函数：{fns:?}，重定位：{syms:?}"
                    );
                    if s != "lsm.s/file_ioctl" {
                        assert!(
                            syms.contains("bpf_rcu_read_lock")
                                && syms.contains("bpf_rcu_read_unlock"),
                            "[{arch_name}] 睡眠型程序 [{s}] {f} 访问 group_leader 必须受 bpf_rcu_read_lock/unlock 保护"
                        );
                        assert!(
                            fns.contains("eval_host_clause_step"),
                            "[{arch_name}] 睡眠型业务挂点 [{s}] {f} 必须经 bpf_loop 触达 eval_host_clause_step，实测：{fns:?}"
                        );
                    }
                    if s == "lsm.s/bprm_committed_creds" {
                        saw_committed_creds = true;
                        assert!(
                            fns.contains("eval_host_clause_step")
                                && fns.contains("str_cmp_step")
                                && fns.contains("args_contains_step")
                                && fns.contains("extract_committed_args_chunk_step")
                                && fns.contains("extract_committed_args_byte_step"),
                            "[{arch_name}] lsm.s/bprm_committed_creds 必须经 bpf_loop 触达 eval_host_clause_step/str_cmp_step/args_contains_step/extract_committed_args_{{chunk,byte}}_step，实测：{fns:?}"
                        );
                    }
                } else {
                    assert!(
                        !syms.contains("bpf_rcu_read_lock")
                            && !syms.contains("bpf_rcu_read_unlock"),
                        "[{arch_name}] 非睡眠程序 [{s}] {f} 绝不能调用 bpf_rcu_read_lock/unlock，实测：{syms:?}"
                    );
                    if matches!(
                        s.as_str(),
                        "tracepoint/syscalls/sys_enter_execve"
                            | "tracepoint/syscalls/sys_enter_execveat"
                    ) {
                        exec_stage1_count += 1;
                        assert!(
                            fns.contains("stage_exec_args_step"),
                            "[{arch_name}] 阶段一 execve tracepoint [{s}] {f} 必须经 bpf_loop 触达 stage_exec_args_step，实测：{fns:?}"
                        );
                    }
                    if matches!(
                        s.as_str(),
                        "lsm/socket_connect" | "lsm/socket_bind" | "lsm/socket_sendmsg"
                    ) {
                        net_hook_count += 1;
                        assert!(
                            fns.contains("eval_net_clause_step"),
                            "[{arch_name}] 网络挂点 [{s}] {f} 必须经 bpf_loop 触达 eval_net_clause_step，实测：{fns:?}"
                        );
                        assert!(
                            syms.contains("NET_SETS_A") && syms.contains("NET_SETS_B"),
                            "[{arch_name}] 网络挂点 [{s}] {f} 必须经回调保持对双槽 NET_SETS_{{A,B}} 的访问，实测：{syms:?}"
                        );
                    }
                }
            }
            assert!(
                sleepable_count >= 5,
                "[{arch_name}] 应覆盖全部 5 个睡眠型 lsm.s/* 挂点，实测 {sleepable_count}"
            );
            assert!(
                saw_committed_creds,
                "[{arch_name}] 必须覆盖 lsm.s/bprm_committed_creds 挂点"
            );
            assert_eq!(
                exec_stage1_count, 2,
                "[{arch_name}] 应覆盖全部 2 个阶段一 execve/execveat tracepoint 挂点"
            );
            assert_eq!(
                net_hook_count, 3,
                "[{arch_name}] 应覆盖全部 3 个网络 lsm/socket_* 挂点"
            );

            // 同步验证 prepare_lsm_elf_for_aya 在 Linux 6.2+（含 RCU kfunc）与 Linux 5.17-6.1（无 RCU kfunc）的真实重定位与 .BTF 净化
            let raw_elf = fs::read(&obj_path).unwrap();
            let patched_62 = prepare_lsm_elf_for_aya(&raw_elf, Some(&vmlinux_62)).unwrap();
            let p62_path = tmp_dir.join(format!("xdr_lsm_{arch_name}_62.bpf.o"));
            fs::write(&p62_path, &patched_62).unwrap();
            let dump_62 = Command::new(&objdump)
                .args(["-d", "-r"])
                .arg(&p62_path)
                .output()
                .unwrap();
            assert!(dump_62.status.success());
            let text_62 = String::from_utf8_lossy(&dump_62.stdout);
            assert!(
                !text_62.contains("R_BPF_64_32\tbpf_rcu_read_lock")
                    && !text_62.contains("R_BPF_64_64\tbpf_rcu_read_lock")
                    && !text_62.contains("R_BPF_64_32\tbpf_rcu_read_unlock")
                    && !text_62.contains("R_BPF_64_64\tbpf_rcu_read_unlock"),
                "[{arch_name}] 预重定位后可执行节不得残留未解析的 bpf_rcu_read_* 重定位"
            );
            assert!(
                text_62.contains("85 20 00 00 02 00 00 00"),
                "[{arch_name}] Linux 6.2+ 预重定位必须生成 BPF_PSEUDO_KFUNC_CALL(bpf_rcu_read_lock=2)"
            );
            assert!(
                text_62.contains("85 20 00 00 03 00 00 00"),
                "[{arch_name}] Linux 6.2+ 预重定位必须生成 BPF_PSEUDO_KFUNC_CALL(bpf_rcu_read_unlock=3)"
            );

            let patched_517 = prepare_lsm_elf_for_aya(&raw_elf, Some(&vmlinux_517)).unwrap();
            let p517_path = tmp_dir.join(format!("xdr_lsm_{arch_name}_517.bpf.o"));
            fs::write(&p517_path, &patched_517).unwrap();
            let dump_517 = Command::new(&objdump)
                .args(["-d", "-r"])
                .arg(&p517_path)
                .output()
                .unwrap();
            assert!(dump_517.status.success());
            let text_517 = String::from_utf8_lossy(&dump_517.stdout);
            assert!(
                !text_517.contains("R_BPF_64_32\tbpf_rcu_read_lock")
                    && !text_517.contains("85 20 00 00"),
                "[{arch_name}] Linux 5.17-6.1 无 RCU kfunc 时必须裁剪为安全空操作且零残留 kfunc 调用"
            );

            // 使用真实 aya-obj 0.2.1 对净化后的 6.2+ 与 5.17-6.1 ELF 执行完整 BTF CO-RE 重定位，
            // 证实扁平 `struct inode::__i_nlink` 能够穿透目标内核匿名联合体并在同一指令槽位将本地偏移 4 改写至唯一目标偏移 112。
            for (label, elf_buf) in [("6.2+", &patched_62), ("5.17-6.1", &patched_517)] {
                let mut obj = aya_obj::Object::parse(elf_buf).unwrap_or_else(|e| {
                    panic!("[{arch_name}/{label}] aya-obj 解析净化后的 xdr_lsm.bpf.o 失败：{e}")
                });
                let snapshot_insns = |obj: &aya_obj::Object, fn_name: &str| -> Vec<(i16, i32)> {
                    obj.functions
                        .values()
                        .find(|f| f.name == fn_name)
                        .unwrap_or_else(|| panic!("[{arch_name}/{label}] 缺少函数 {fn_name}"))
                        .instructions
                        .iter()
                        .map(|i| (i.off, i.imm))
                        .collect()
                };
                let unlink_before = snapshot_insns(&obj, "lsm_inode_unlink");
                let rename_before = snapshot_insns(&obj, "lsm_inode_rename");

                obj.relocate_btf(&target_btf).unwrap_or_else(|e| {
                    panic!(
                        "[{arch_name}/{label}] aya-obj CO-RE 重定位失败（含匿名联合体 struct inode::__i_nlink）：{e}"
                    )
                });

                let unlink_after = snapshot_insns(&obj, "lsm_inode_unlink");
                let rename_after = snapshot_insns(&obj, "lsm_inode_rename");
                assert_eq!(unlink_before.len(), unlink_after.len());
                assert_eq!(rename_before.len(), rename_after.len());
                assert_ne!(
                    unlink_before, unlink_after,
                    "[{arch_name}/{label}] lsm_inode_unlink 必须真实触发 CO-RE 偏移重定位"
                );
                assert_ne!(
                    rename_before, rename_after,
                    "[{arch_name}/{label}] lsm_inode_rename 必须真实触发 CO-RE 偏移重定位"
                );
                let has_nlink_shift = |before: &[(i16, i32)], after: &[(i16, i32)]| {
                    before
                        .iter()
                        .zip(after.iter())
                        .any(|(&(b_off, b_imm), &(a_off, a_imm))| {
                            (b_off == 4 && a_off == 112) || (b_imm == 4 && a_imm == 112)
                        })
                };
                assert!(
                    has_nlink_shift(&unlink_before, &unlink_after),
                    "[{arch_name}/{label}] lsm_inode_unlink 重定位前后必须在同一指令槽位将 __i_nlink 偏移从 4 改写至 112"
                );
                assert!(
                    has_nlink_shift(&rename_before, &rename_after),
                    "[{arch_name}/{label}] lsm_inode_rename 重定位前后必须在同一指令槽位将 __i_nlink 偏移从 4 改写至 112"
                );
            }
        }

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn collect_protected_paths_covers_nft_files_and_up_to_256_receipts() {
        let dir = std::env::temp_dir().join(format!("xdr-prot-paths-{}", uuid::Uuid::new_v4()));
        let receipts_dir = dir.join("receipts");
        let quarantine_dir = receipts_dir.join("quarantine");
        fs::create_dir_all(&quarantine_dir).unwrap();
        let policy_path = dir.join("lsm-policy.dsse.json");
        let trust_path = dir.join("trust-state.json");
        fs::write(receipts_dir.join("seen"), b"seen").unwrap();
        for i in 0..270u32 {
            fs::write(
                receipts_dir.join(format!("00000000-0000-4000-8000-{i:012}")),
                b"rcpt",
            )
            .unwrap();
        }

        let paths = collect_protected_paths(&policy_path, Some(&trust_path));
        let env_file = crate::enroll::default_env_file();
        assert!(paths.contains(&env_file.with_file_name("isolation.nft")));
        assert!(paths.contains(&env_file.with_file_name("netblock.nft")));
        assert!(paths.contains(&env_file.with_file_name("exec-block.json")));
        assert!(paths.contains(&receipts_dir.join("seen")));
        assert!(!paths.contains(&quarantine_dir));

        let receipt_file_count = paths
            .iter()
            .filter(|p| {
                p.parent() == Some(receipts_dir.as_path())
                    && p.file_name().is_some_and(|n| n != "seen")
            })
            .count();
        assert_eq!(
            receipt_file_count, 256,
            "即使存在 seen 与 quarantine 目录，receipts 扫描上限也必须精确覆盖 256 条回执"
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn stable_base_live_receipt_expansion_picks_up_concurrent_receipts_and_prunes_deleted() {
        let dir = std::env::temp_dir().join(format!("xdr-live-rcpt-{}", uuid::Uuid::new_v4()));
        let receipts_dir = dir.join("receipts");
        let quarantine_dir = receipts_dir.join("quarantine");
        fs::create_dir_all(&quarantine_dir).unwrap();
        let policy_path = dir.join("lsm-policy.dsse.json");
        let trust_path = dir.join("trust-state.json");
        let seen_path = receipts_dir.join("seen");
        let cmd1 = receipts_dir.join("00000000-0000-4000-8000-000000000001");
        let cmd2 = receipts_dir.join("00000000-0000-4000-8000-000000000002");
        let quarantined = quarantine_dir.join("foreign");
        fs::write(&seen_path, b"seen").unwrap();
        fs::write(&cmd1, b"rcpt-1").unwrap();
        fs::write(&quarantined, b"foreign").unwrap();

        // 1. 线程 A 在获取 SELF_DEFENSE_FS_LOCK 写锁之前构造的陈旧快照，仅看到 cmd-1
        let pre_lock_snapshot = collect_protected_paths(&policy_path, Some(&trust_path));
        assert!(pre_lock_snapshot.contains(&cmd1));
        assert!(!pre_lock_snapshot.contains(&cmd2));

        // 2. 并发线程 B 在磁盘新预留回执 cmd-2
        fs::write(&cmd2, b"rcpt-2").unwrap();
        let direct_scan = expand_receipts_dir(&receipts_dir);
        assert!(direct_scan.contains(&cmd1));
        assert!(direct_scan.contains(&cmd2));
        assert!(!direct_scan.contains(&seen_path));
        assert!(!direct_scan.contains(&quarantine_dir));
        assert!(!direct_scan.contains(&quarantined));

        // 3. 线程 A 持写锁入库稳定基路径并即时重扫：绝不丢失并发创建的 cmd-2，且稳定基路径不留瞬态子项
        let stable_base = retain_stable_protected_paths(&pre_lock_snapshot);
        assert!(stable_base.contains(&receipts_dir));
        assert!(stable_base.contains(&seen_path));
        assert!(
            !stable_base.contains(&cmd1),
            "last_protected_paths 仅应保存稳定基路径，不应持久化瞬态 receipts/<uuid> 子项"
        );

        let expanded_after_reserve = expand_protected_paths_with_live_receipts(&stable_base);
        assert!(expanded_after_reserve.contains(&receipts_dir));
        assert!(expanded_after_reserve.contains(&seen_path));
        assert!(expanded_after_reserve.contains(&cmd1));
        assert!(
            expanded_after_reserve.contains(&cmd2),
            "持写锁即时重扫必须拾取锁前快照遗漏的并发新建回执 cmd-2"
        );
        assert!(!expanded_after_reserve.contains(&quarantine_dir));
        assert!(!expanded_after_reserve.contains(&quarantined));

        // 4. 回执 cmd-1 核销删除后，经稳定基路径即时重扫自动清理 cmd-1 并保留 cmd-2
        fs::remove_file(&cmd1).unwrap();
        let expanded_after_ack = expand_protected_paths_with_live_receipts(&stable_base);
        assert!(
            !expanded_after_ack.contains(&cmd1),
            "已删除回执 cmd-1 必须在重扫后自动移除"
        );
        assert!(
            expanded_after_ack.contains(&cmd2),
            "仍在途回执 cmd-2 必须继续受保护"
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn self_defense_fs_lock_prevents_zombie_inode_reinsertion_under_concurrent_churn() {
        use std::os::unix::fs::MetadataExt;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let dir = std::env::temp_dir().join(format!("xdr-fs-lock-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        struct InodeTracker {
            live: HashSet<u64>,
            retired: HashSet<u64>,
        }

        let file_paths: Vec<PathBuf> = (0..4).map(|i| dir.join(format!("state-{i}.dat"))).collect();
        let mut initial_live = HashSet::new();
        for p in &file_paths {
            fs::write(p, b"init").unwrap();
            initial_live.insert(fs::metadata(p).unwrap().ino());
        }

        let tracker = Arc::new(Mutex::new(InodeTracker {
            live: initial_live,
            retired: HashSet::new(),
        }));
        let done = Arc::new(AtomicBool::new(false));
        let snapshots_taken = Arc::new(AtomicUsize::new(0));

        // 启动 4 个并发状态文件写线程：持 SELF_DEFENSE_FS_LOCK 读锁执行高频原子 rename 与 unlink
        let mut writers = Vec::new();
        for (idx, target) in file_paths.iter().cloned().enumerate() {
            let tracker = Arc::clone(&tracker);
            writers.push(std::thread::spawn(move || {
                for iter in 0..80u32 {
                    let _fs_read = acquire_self_defense_fs_read();
                    let old_ino = fs::metadata(&target).ok().map(|m| m.ino());
                    if iter % 5 == 3 && old_ino.is_some() {
                        fs::remove_file(&target).unwrap();
                        let mut tr = tracker.lock().unwrap();
                        if let Some(old) = old_ino {
                            tr.live.remove(&old);
                            tr.retired.insert(old);
                        }
                    } else {
                        let tmp = target.with_extension(format!("tmp.{idx}.{iter}"));
                        fs::write(&tmp, format!("v-{idx}-{iter}")).unwrap();
                        let new_ino = fs::metadata(&tmp).unwrap().ino();
                        fs::rename(&tmp, &target).unwrap();
                        let mut tr = tracker.lock().unwrap();
                        if let Some(old) = old_ino {
                            tr.live.remove(&old);
                            tr.retired.insert(old);
                        }
                        tr.retired.remove(&new_ino);
                        tr.live.insert(new_ino);
                    }
                }
            }));
        }

        // 启动 1 个并发刷新线程：持 SELF_DEFENSE_FS_LOCK 写锁执行全量 stat 快照，验证绝不出现已释放的 zombie inode
        let refresher_tracker = Arc::clone(&tracker);
        let refresher_done = Arc::clone(&done);
        let refresher_paths = file_paths.clone();
        let refresher_count = Arc::clone(&snapshots_taken);
        let refresher = std::thread::spawn(move || {
            while !refresher_done.load(Ordering::Acquire) {
                let _fs_write = acquire_self_defense_fs_write();
                let mut snap = HashSet::new();
                for p in &refresher_paths {
                    if let Ok(meta) = fs::metadata(p) {
                        snap.insert(meta.ino());
                    }
                }
                let tr = refresher_tracker.lock().unwrap();
                assert_eq!(
                    snap, tr.live,
                    "持写锁快照必须与当前存活文件 inode 集合完全一致"
                );
                assert!(
                    snap.is_disjoint(&tr.retired),
                    "持写锁快照绝不能包含已被 rename/unlink 释放的 zombie inode"
                );
                drop(tr);
                refresher_count.fetch_add(1, Ordering::Relaxed);
                std::thread::yield_now();
            }
        });

        for w in writers {
            w.join().unwrap();
        }
        done.store(true, Ordering::Release);
        refresher.join().unwrap();
        assert!(
            snapshots_taken.load(Ordering::Relaxed) > 0,
            "并发压测期间必须实际执行了至少一次写锁快照"
        );

        fs::remove_dir_all(&dir).unwrap();
    }
}
