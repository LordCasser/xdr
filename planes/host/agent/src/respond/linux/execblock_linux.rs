//! Linux 按内容执行拦截（BPF-LSM + IMA，与统一 `crate::policy::linux` 常驻引擎共享单实例）。
//!
//! 架构要点：
//! 1. **共享统一单实例 `xdr_lsm.bpf.o`**：通过 `crate::policy::linux::with_shared_ebpf` 共享唯一常驻
//!    BPF-LSM 实例中的 `PROBE` / `DENIED` / `ENABLED` Map，常态声明式 `LsmPolicy` 与应急样本内容哈希封禁
//!    在同一 `bprm_check_security` 钩子内协同生效，绝不重复挂载或相互卸载；
//! 2. **原地差量 Map 更新**：增删规则仅对 `DENIED` 执行 `insert` / `remove` 差量切换；规则清空时仅置
//!    `ENABLED[0] = 0` 并移除旧摘要，不影响常态 `LsmPolicy` 钩子运行；
//! 3. **防符号链接穿越与伪文件系统阻塞**：IMA 探测句柄统一经由 `crate::safepath::open_regular_strict` 打开。

use super::Outcome;
use aya::{
    Ebpf,
    maps::{Array, HashMap},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::Write,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Digest {
    algorithm: u32,
    bytes: [u8; 64],
}
// SAFETY: C 布局，无填充，全部字段都允许任意位模式。
unsafe impl aya::Pod for Digest {}

#[repr(C)]
#[derive(Clone, Copy)]
struct Probe {
    digest: Digest,
    error: i32,
}
// SAFETY: 与内核 probe_result 同布局，无填充与引用。
unsafe impl aya::Pod for Probe {}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    path: String,
    algorithm: u32,
    bytes: Vec<u8>,
}

impl Rule {
    fn digest(&self) -> Result<Digest, Error> {
        Ok(Digest {
            algorithm: self.algorithm,
            bytes: self
                .bytes
                .as_slice()
                .try_into()
                .map_err(|_| "执行拦截状态中的哈希长度错误")?,
        })
    }
}

struct Manager {
    rules: Vec<Rule>,
    self_digest: Option<Digest>,
}

static MANAGER: OnceLock<Mutex<Option<Manager>>> = OnceLock::new();

fn state_path() -> PathBuf {
    crate::enroll::default_env_file().with_file_name("exec-block.json")
}

fn hash_file(bpf: &mut Ebpf, file: &File) -> Result<Digest, Error> {
    let tid =
        ((std::process::id() as u64) << 32) | unsafe { libc::syscall(libc::SYS_gettid) as u64 };
    let mut map = HashMap::<_, u64, Probe>::try_from(bpf.map_mut("PROBE").ok_or("缺少探测 map")?)?;
    map.insert(
        tid,
        Probe {
            digest: Digest {
                algorithm: 0,
                bytes: [0; 64],
            },
            error: -libc::ENODATA,
        },
        0,
    )?;
    let mut available: libc::c_int = 0;
    // SAFETY: fd 存活，FIONREAD 的输出指向可写 int；结果取 LSM map，文件系统可不实现此 ioctl。
    unsafe {
        libc::ioctl(file.as_raw_fd(), libc::FIONREAD, &mut available);
    }
    let result = map.get(&tid, 0);
    map.remove(&tid)?;
    let result = result?;
    if result.error != 0 {
        return Err(format!("内核 IMA 哈希计算失败：{}", result.error).into());
    }
    Ok(result.digest)
}

fn hash_strict(bpf: &mut Ebpf, path: &Path) -> Result<Digest, Error> {
    let (file, _meta) = crate::safepath::open_regular_strict(path)?;
    hash_file(bpf, &file)
}

fn hash_protected(bpf: &mut Ebpf, path: &Path) -> Result<Option<Digest>, Error> {
    let canonical = match fs::canonicalize(path) {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let (file, _meta) = crate::safepath::open_regular_strict(&canonical)?;
    Ok(Some(hash_file(bpf, &file)?))
}

fn diff_digests(old: &[Rule], new: &[Rule]) -> Result<(Vec<Digest>, Vec<Digest>), Error> {
    let mut old_set = HashSet::with_capacity(old.len());
    for r in old {
        old_set.insert(r.digest()?);
    }
    let mut new_set = HashSet::with_capacity(new.len());
    for r in new {
        new_set.insert(r.digest()?);
    }
    let to_insert: Vec<Digest> = new_set.difference(&old_set).copied().collect();
    let to_remove: Vec<Digest> = old_set.difference(&new_set).copied().collect();
    Ok((to_insert, to_remove))
}

fn ensure_self_digest(bpf: &mut Ebpf, cached: &mut Option<Digest>) -> Result<Digest, Error> {
    if let Some(d) = *cached {
        return Ok(d);
    }
    // xdr-safepath 刻意拦截 current_exe()，此处直接打开 /proc/self/exe 对当前运行二进制执行 IMA 哈希探测
    let self_file = File::open("/proc/self/exe")?;
    let d = hash_file(bpf, &self_file)?;
    *cached = Some(d);
    Ok(d)
}

/// 在共享统一 `Ebpf` 实例上原地差量更新 `DENIED` 与 `ENABLED`；绝不卸载常驻 `xdr_lsm` 钩子。
fn apply_rules_in_place(
    self_digest_cache: &mut Option<Digest>,
    applied_rules: &[Rule],
    desired_rules: &[Rule],
) -> Result<(), Error> {
    if desired_rules.len() > 4096 {
        return Err("执行拦截规则超过 4096 条".into());
    }
    if desired_rules.is_empty() && applied_rules.is_empty() {
        return Ok(());
    }

    let (to_insert, to_remove) = diff_digests(applied_rules, desired_rules)?;

    crate::policy::linux::with_shared_ebpf(|bpf| {
        if desired_rules.is_empty() {
            Array::<_, u32>::try_from(bpf.map_mut("ENABLED").ok_or("缺少启用 map")?)?
                .set(0, 0, 0)?;
            let mut denied =
                HashMap::<_, Digest, u32>::try_from(bpf.map_mut("DENIED").ok_or("缺少拒绝 map")?)?;
            for digest in &to_remove {
                let _ = denied.remove(digest);
            }
            return Ok(());
        }

        let self_digest = ensure_self_digest(bpf, self_digest_cache)?;
        for rule in desired_rules {
            let digest = rule.digest()?;
            if digest.algorithm != self_digest.algorithm {
                return Err("IMA 哈希算法已改变，无法应用异构算法规则".into());
            }
            if digest.bytes == self_digest.bytes {
                return Err("拒绝拦截 agent 自身".into());
            }
        }

        {
            let mut denied =
                HashMap::<_, Digest, u32>::try_from(bpf.map_mut("DENIED").ok_or("缺少拒绝 map")?)?;
            for digest in &to_insert {
                denied.insert(digest, 1, 0)?;
            }
            for digest in &to_remove {
                let _ = denied.remove(digest);
            }
        }
        Array::<_, u32>::try_from(bpf.map_mut("ENABLED").ok_or("缺少启用 map")?)?.set(0, 1, 0)?;
        Ok(())
    })
}

fn read_state(path: &Path) -> Result<Vec<Rule>, Error> {
    match fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

fn save(path: &Path, rules: &[Rule]) -> Result<(), Error> {
    let parent = path.parent().ok_or("状态目录无效")?;
    fs::create_dir_all(parent)?;
    let _fs_guard = crate::policy::acquire_self_defense_fs_read();
    let temp = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| -> Result<(), Error> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(&serde_json::to_vec(rules)?)?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    let _ = fs::remove_file(temp);
    result
}

fn restore_manager() -> Result<Manager, Error> {
    let rules = read_state(&state_path())?;
    let mut self_digest = None;
    apply_rules_in_place(&mut self_digest, &[], &rules)?;
    Ok(Manager { rules, self_digest })
}

pub fn restore() {
    let mut guard = MANAGER
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    match restore_manager() {
        Ok(manager) => *guard = Some(manager),
        Err(e) => eprintln!("执行拦截恢复失败，当前规则未生效：{e}"),
    }
}

/// 零副作用探测宿主机内核是否具备 BPF-LSM + IMA 文件内容摘要能力（不修改 `ENABLED[0]`，不常驻额外钩子）：
/// 1. 优先执行只读 sysfs 预检（`/sys/kernel/security/lsm` 含精确词元 `bpf` 且 `/sys/kernel/security/ima` 存在）；
/// 2. 若常驻 `SHARED_ENGINE` 已装载，直接复用其 `PROBE` Map 探测 `/proc/self/exe`；
/// 3. 否则仅临时加载 `xdr_lsm.bpf.o` 并挂载单程序 `probe_hash` 探测 `/proc/self/exe` 后立即卸载释放。
pub fn probe_ima_available() -> bool {
    let Ok(lsm_list) = fs::read_to_string("/sys/kernel/security/lsm") else {
        return false;
    };
    if !crate::policy::parse_lsm_list_has_bpf(&lsm_list) {
        return false;
    }
    if !Path::new("/sys/kernel/security/ima").exists() {
        return false;
    }

    let Ok(exe_file) = File::open("/proc/self/exe") else {
        return false;
    };

    match crate::policy::linux::try_with_existing_ebpf(|bpf| hash_file(bpf, &exe_file)) {
        Ok(Some(_digest)) => return true,
        Err(_) => return false,
        Ok(None) => {}
    }

    crate::policy::linux::with_ephemeral_probe_hash_ebpf(|bpf| hash_file(bpf, &exe_file)).is_ok()
}

pub fn run(target: &str, block: bool) -> Outcome {
    match update(target, block) {
        Ok(()) => Outcome::ok(if block {
            format!("已按内容禁止执行 {target}（所有相同内容的拷贝）")
        } else {
            format!("已解除 {target} 的执行拦截")
        }),
        Err(e) => Outcome::failed(format!("执行拦截更新失败：{e}")),
    }
}

fn update(target: &str, block: bool) -> Result<(), Error> {
    let path = Path::new(target);
    if !path.is_absolute()
        || target.contains(['\0', '\n', '\r'])
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("文件路径必须是规范绝对路径".into());
    }
    let mut guard = MANAGER
        .get_or_init(|| Mutex::new(None))
        .lock()
        .map_err(|_| "执行拦截锁已损坏")?;
    if guard.is_none() {
        *guard = Some(if block {
            restore_manager()?
        } else {
            Manager {
                rules: read_state(&state_path())?,
                self_digest: None,
            }
        });
    }
    let manager = guard.as_mut().ok_or("执行拦截未初始化")?;
    update_manager(manager, target, block, &state_path())
}

fn update_manager(
    manager: &mut Manager,
    target: &str,
    block: bool,
    state: &Path,
) -> Result<(), Error> {
    let path = Path::new(target);
    let mut desired = manager.rules.clone();
    if block {
        if [
            "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/proc", "/sys", "/dev", "/boot",
        ]
        .iter()
        .any(|p| path.starts_with(p))
        {
            return Err("拒绝拦截系统目录中的文件".into());
        }
        let mut cached_self = manager.self_digest;
        let digest = crate::policy::linux::with_shared_ebpf(|bpf| {
            let self_digest = ensure_self_digest(bpf, &mut cached_self)?;
            let digest = hash_strict(bpf, path)?;
            if digest.bytes == self_digest.bytes {
                return Err("拒绝拦截 agent 自身或其副本".into());
            }
            for protected in [
                PathBuf::from("/bin/sh"),
                PathBuf::from("/bin/bash"),
                PathBuf::from("/usr/bin/env"),
                PathBuf::from("/usr/bin/systemctl"),
            ] {
                if let Some(d) = hash_protected(bpf, &protected)?
                    && d.bytes == digest.bytes
                {
                    return Err("拒绝拦截关键系统程序的副本".into());
                }
            }
            Ok(digest)
        })?;
        manager.self_digest = cached_self;
        if !desired
            .iter()
            .any(|r| r.path == target && r.algorithm == digest.algorithm && r.bytes == digest.bytes)
        {
            desired.push(Rule {
                path: target.into(),
                algorithm: digest.algorithm,
                bytes: digest.bytes.to_vec(),
            });
        }
    } else {
        desired.retain(|r| r.path != target);
    }

    apply_rules_in_place(&mut manager.self_digest, &manager.rules, &desired)?;
    save(state, &desired)?;
    crate::policy::linux::refresh_inodes_for_extra(&[state.to_path_buf()]);
    manager.rules = desired;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_roundtrip_and_corruption() {
        let dir = std::env::temp_dir().join(format!("xdr-execblock-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("state.json");
        assert!(read_state(&path).unwrap().is_empty());
        let rules = vec![Rule {
            path: "/tmp/deleted".into(),
            algorithm: 4,
            bytes: vec![7; 64],
        }];
        save(&path, &rules).unwrap();
        let stored = read_state(&path).unwrap();
        assert_eq!(stored[0].path, rules[0].path);
        assert_eq!(stored[0].digest().unwrap().bytes, [7; 64]);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::write(&path, b"not json").unwrap();
        assert!(read_state(&path).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn malformed_digest_rejected() {
        let rule = Rule {
            path: "/tmp/a".into(),
            algorithm: 4,
            bytes: vec![0; 32],
        };
        assert!(rule.digest().is_err());
    }

    #[test]
    fn diff_digests_keeps_shared_content_and_computes_exact_delta() {
        let r1 = Rule {
            path: "/tmp/a".into(),
            algorithm: 4,
            bytes: vec![1; 64],
        };
        let r1_copy = Rule {
            path: "/tmp/a_copy".into(),
            algorithm: 4,
            bytes: vec![1; 64],
        };
        let r2 = Rule {
            path: "/tmp/b".into(),
            algorithm: 4,
            bytes: vec![2; 64],
        };
        let r3 = Rule {
            path: "/tmp/c".into(),
            algorithm: 4,
            bytes: vec![3; 64],
        };

        let (ins, rem) =
            diff_digests(&[r1.clone(), r1_copy, r2.clone()], &[r1, r3.clone()]).unwrap();
        assert_eq!(ins, vec![r3.digest().unwrap()]);
        assert_eq!(rem, vec![r2.digest().unwrap()]);
    }
}
