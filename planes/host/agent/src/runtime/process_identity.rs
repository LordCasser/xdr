//! 将采集时的 GUID 绑定到操作系统进程创建时间。处置与进程映像取证必须同时匹配，PID 本身不是身份。
use std::collections::HashMap;
use std::fs::{File, Metadata};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use uuid::Uuid;

const MAX_IDENTITIES: usize = 65536;
/// 满表时单次在锁外做存活探测的最老候选批量，避免持有全局锁全表扫描阻塞采集与处置。
const PRUNE_BATCH: usize = 256;
/// 清理已退出进程后若仍达上限，按写入顺序淘汰最老的一小批条目，绝不全量清空存活进程。
const EVICT_BATCH: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry {
    guid: Uuid,
    birth: u64,
    seq: u64,
}

#[derive(Default)]
struct IdentityTable {
    entries: HashMap<u32, Entry>,
    next_seq: u64,
}

impl IdentityTable {
    fn insert_direct(&mut self, pid: u32, guid: Uuid, birth: u64) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries.insert(pid, Entry { guid, birth, seq });
    }

    fn sample_oldest(&self, batch: usize) -> Vec<(u32, u64)> {
        if batch == 0 || self.entries.is_empty() {
            return Vec::new();
        }
        let mut by_age: Vec<(u64, u32, u64)> = self
            .entries
            .iter()
            .map(|(&p, e)| (e.seq, p, e.birth))
            .collect();
        if by_age.len() > batch {
            by_age.select_nth_unstable_by_key(batch, |&(seq, _, _)| seq);
            by_age.truncate(batch);
        }
        by_age.into_iter().map(|(_, p, b)| (p, b)).collect()
    }

    fn apply_prune_and_insert(
        &mut self,
        pid: u32,
        guid: Uuid,
        birth: u64,
        limit: usize,
        dead: &[(u32, u64)],
    ) {
        for &(dead_pid, dead_birth) in dead {
            if self
                .entries
                .get(&dead_pid)
                .is_some_and(|e| e.birth == dead_birth)
            {
                self.entries.remove(&dead_pid);
            }
        }
        self.entries.remove(&pid);
        if self.entries.len() >= limit {
            let target = limit.saturating_sub(EVICT_BATCH.min(limit).max(1));
            let drop_count = self.entries.len().saturating_sub(target);
            let mut by_age: Vec<(u64, u32)> =
                self.entries.iter().map(|(&p, e)| (e.seq, p)).collect();
            if drop_count < by_age.len() {
                by_age.select_nth_unstable_by_key(drop_count, |&(seq, _)| seq);
                by_age.truncate(drop_count);
            }
            for (_, old_pid) in by_age {
                self.entries.remove(&old_pid);
            }
        }
        self.insert_direct(pid, guid, birth);
    }

    fn matches(&self, pid: u32, guid: Uuid, birth: u64) -> bool {
        self.entries
            .get(&pid)
            .is_some_and(|e| e.guid == guid && e.birth == birth)
    }
}

fn identities() -> &'static Mutex<IdentityTable> {
    static IDENTITIES: OnceLock<Mutex<IdentityTable>> = OnceLock::new();
    IDENTITIES.get_or_init(Default::default)
}

fn is_pid_alive(pid: u32, expected_birth: u64) -> bool {
    Target::read_birth(pid).ok() == Some(expected_birth)
}

/// 分批增量清理并记录进程身份：所有内核存活探测 I/O 均在释放全局锁后执行。
fn record_with(
    table: &Mutex<IdentityTable>,
    pid: u32,
    guid: Uuid,
    birth: Option<u64>,
    limit: usize,
    prune_batch: usize,
    mut is_alive: impl FnMut(u32, u64) -> bool,
) {
    let candidates = {
        let mut ids = table.lock().unwrap_or_else(|e| e.into_inner());
        ids.entries.remove(&pid);
        let Some(birth) = birth else {
            return;
        };
        if limit == 0 {
            return;
        }
        if ids.entries.len() < limit {
            ids.insert_direct(pid, guid, birth);
            return;
        }
        ids.sample_oldest(prune_batch)
    };

    let dead: Vec<(u32, u64)> = candidates
        .into_iter()
        .filter(|&(p, b)| !is_alive(p, b))
        .collect();

    let Some(birth) = birth else {
        return;
    };
    let mut ids = table.lock().unwrap_or_else(|e| e.into_inner());
    ids.apply_prune_and_insert(pid, guid, birth, limit, &dead);
}

pub fn record(pid: u32, guid: Uuid) {
    let birth = Target::read_birth(pid).ok();
    record_with(
        identities(),
        pid,
        guid,
        birth,
        MAX_IDENTITIES,
        PRUNE_BATCH,
        is_pid_alive,
    );
}

#[cfg(target_os = "linux")]
pub fn current(pid: u32) -> Option<Uuid> {
    let birth = Target::read_birth(pid).ok()?;
    let ids = identities().lock().unwrap_or_else(|e| e.into_inner());
    ids.entries
        .get(&pid)
        .filter(|e| e.birth == birth)
        .map(|e| e.guid)
}

pub fn verified(pid: u32, guid: &str) -> Result<Target, String> {
    let target = Target::open_terminate(pid)?;
    let expected = Uuid::parse_str(guid).map_err(|_| "缺少合法的进程 GUID".to_string())?;
    let birth = target.birth()?;
    let ids = identities().lock().unwrap_or_else(|e| e.into_inner());
    if !ids.matches(pid, expected, birth) {
        return Err("进程身份不匹配或已过期，拒绝操作进程".into());
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let mut target = target;
        target.verified_birth = Some(birth);
        Ok(target)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    Ok(target)
}

/// 严格验证 `(pid, guid, 操作系统创建时间)` 身份后打开该存活进程的可执行二进制映像句柄。
///
/// Linux 下直接打开 `/proc/<pid>/exe` magic-link（可在 `KillProcess` 前完整提取 `memfd` 无文件木马
/// 或磁盘上已被 `unlink` 删除的运行中 ELF 二进制），打开后二次复核 `birth` 未变化以彻底封死并发 PID 复用窗口。
pub fn open_verified_exe(pid: u32, guid: &str) -> Result<(File, Metadata, String), String> {
    if pid == 0 {
        return Err("未指定有效的进程 PID".into());
    }
    let expected = Uuid::parse_str(guid).map_err(|_| "缺少合法的进程 GUID".to_string())?;
    let target = Target::open_inspect(pid)?;
    let birth = target.birth()?;
    {
        let ids = identities().lock().unwrap_or_else(|e| e.into_inner());
        if !ids.matches(pid, expected, birth) {
            return Err("进程身份不匹配或已过期，拒绝提取进程可执行映像".into());
        }
    }
    let (file, meta, origin) = target.open_executable()?;
    // 打开句柄后二次核对进程创建时间，确保打开动作期间该 PID 未退场并被别的进程复用
    if target.birth()? != birth {
        return Err("进程在提取期间已退出或发生身份切换，中止提取".into());
    }
    Ok((file, meta, origin))
}

#[cfg(target_os = "linux")]
pub struct Target {
    pid: u32,
    fd: Option<std::os::fd::OwnedFd>,
    verified_birth: Option<u64>,
}

#[cfg(target_os = "linux")]
impl Target {
    fn open_inspect(pid: u32) -> Result<Self, String> {
        Self::open_terminate(pid)
    }
    fn open_terminate(pid: u32) -> Result<Self, String> {
        use std::os::fd::FromRawFd;
        // SAFETY: pidfd_open 只接收整数参数（pid 与 flags 0），返回值在下方检查 < 0。
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS) {
            return Err(format!(
                "进程不存在或无法打开 pidfd: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self {
            pid,
            // SAFETY: fd >= 0 是 pidfd_open 刚分配的新描述符，由 OwnedFd 独占负责关闭。
            fd: (fd >= 0).then(|| unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) }),
            verified_birth: None,
        })
    }
    fn read_birth(pid: u32) -> Result<u64, String> {
        let stat =
            std::fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|e| e.to_string())?;
        stat.rsplit_once(')')
            .and_then(|(_, fields)| fields.split_whitespace().nth(19))
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| "无法读取进程创建时间".into())
    }
    fn birth(&self) -> Result<u64, String> {
        Self::read_birth(self.pid)
    }
    fn open_executable(&self) -> Result<(File, Metadata, String), String> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;

        let proc_exe = format!("/proc/{}/exe", self.pid);
        let origin = std::fs::read_link(&proc_exe)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| proc_exe.clone());
        // 注意：此处故意不带 O_NOFOLLOW，因为 /proc/<pid>/exe 是内核 magic-link，
        // 跟随它才能直达底层匿名 memfd 或已删除的运行中二进制 inode。
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&proc_exe)
            .map_err(|e| format!("无法打开进程可执行映像 {proc_exe}: {e}"))?;
        crate::safepath::clear_nonblock(file.as_raw_fd());
        let meta = crate::safepath::verify_open_regular_fd(&file, Path::new(&origin), true)?;
        Ok((file, meta, origin))
    }
    pub fn terminate(&self) -> Result<(), String> {
        use std::os::fd::AsRawFd;
        if let Some(fd) = &self.fd {
            // SAFETY: fd 由 Target 持有；空 info 与 flags 0 为合法参数。
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            if rc >= 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOSYS) {
                return Err(err.to_string());
            }
        }
        if Some(self.birth()?) != self.verified_birth {
            return Err("进程身份已变化，拒绝结束进程".into());
        }
        // SAFETY: PID 来自已验证的目标，且刚重新核对了创建时间。
        if unsafe { libc::kill(self.pid as libc::pid_t, libc::SIGKILL) } < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
pub struct Target {
    pid: u32,
    verified_birth: Option<u64>,
}

#[cfg(target_os = "macos")]
impl Target {
    fn open_inspect(pid: u32) -> Result<Self, String> {
        Self::open_terminate(pid)
    }
    fn open_terminate(pid: u32) -> Result<Self, String> {
        let _ = Self::read_birth(pid)?;
        Ok(Self {
            pid,
            verified_birth: None,
        })
    }
    fn read_birth(pid: u32) -> Result<u64, String> {
        // SAFETY: proc_bsdinfo 为纯 C POD 结构，proc_pidinfo 按精确缓冲区大小填充。
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let ret = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        if ret != size {
            return Err(format!(
                "进程 {pid} 不存在或无法读取 BSD 进程信息: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok((info.pbi_start_tvsec << 20) ^ (info.pbi_start_tvusec & 0xfffff))
    }
    fn birth(&self) -> Result<u64, String> {
        Self::read_birth(self.pid)
    }
    fn open_executable(&self) -> Result<(File, Metadata, String), String> {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: buf 连续可写且长度等于 PROC_PIDPATHINFO_MAXSIZE。
        let ret = unsafe {
            libc::proc_pidpath(
                self.pid as libc::c_int,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
            )
        };
        if ret <= 0 {
            return Err(format!(
                "无法解析进程 {} 可执行路径: {}",
                self.pid,
                std::io::Error::last_os_error()
            ));
        }
        let origin = String::from_utf8_lossy(&buf[..ret as usize]).into_owned();
        let (file, meta) = crate::safepath::open_regular_leaf_nofollow(Path::new(&origin), &[])?;
        Ok((file, meta, origin))
    }
    pub fn terminate(&self) -> Result<(), String> {
        if Some(self.birth()?) != self.verified_birth {
            return Err("进程身份已变化，拒绝结束进程".into());
        }
        // SAFETY: 已在发送信号前核对进程创建时间。
        if unsafe { libc::kill(self.pid as libc::pid_t, libc::SIGKILL) } < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(())
    }
}

#[cfg(windows)]
pub struct Target(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Target {
    fn open_readonly(pid: u32) -> Result<Self, String> {
        Self::open_with_access(
            pid,
            windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION,
        )
    }
    fn open_inspect(pid: u32) -> Result<Self, String> {
        Self::open_readonly(pid)
    }
    fn open_terminate(pid: u32) -> Result<Self, String> {
        use windows_sys::Win32::System::Threading::{
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
        };
        Self::open_with_access(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE)
    }
    fn open_with_access(pid: u32, access: u32) -> Result<Self, String> {
        use windows_sys::Win32::System::Threading::OpenProcess;
        // SAFETY: OpenProcess 只接收整数参数，返回空句柄立即报错。
        let handle = unsafe { OpenProcess(access, 0, pid) };
        if handle.is_null() {
            return Err(format!(
                "进程不存在或无法打开: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self(handle))
    }
    fn read_birth(pid: u32) -> Result<u64, String> {
        Self::open_readonly(pid)?.birth()
    }
    fn birth(&self) -> Result<u64, String> {
        use windows_sys::Win32::{Foundation::FILETIME, System::Threading::GetProcessTimes};
        let (mut created, mut exited, mut kernel, mut user) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        // SAFETY: self.0 是有效的进程句柄，四个出参均为已初始化栈变量。
        if unsafe { GetProcessTimes(self.0, &mut created, &mut exited, &mut kernel, &mut user) }
            == 0
        {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
    }
    fn open_executable(&self) -> Result<(File, Metadata, String), String> {
        use windows_sys::Win32::System::Threading::{
            PROCESS_NAME_WIN32, QueryFullProcessImageNameW,
        };
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        // SAFETY: self.0 为已验证的存活进程句柄，直接从句柄查可执行路径无 PID 复用竞态。
        let ok = unsafe {
            QueryFullProcessImageNameW(self.0, PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len)
        };
        if ok == 0 || len == 0 {
            return Err(format!(
                "无法读取进程可执行路径: {}",
                std::io::Error::last_os_error()
            ));
        }
        let origin = String::from_utf16_lossy(&buf[..len as usize]);
        let (file, meta) = crate::safepath::open_regular_strict(Path::new(&origin))?;
        Ok((file, meta, origin))
    }
    pub fn terminate(&self) -> Result<(), String> {
        // SAFETY: self.0 带 PROCESS_TERMINATE 权限。
        if unsafe { windows_sys::Win32::System::Threading::TerminateProcess(self.0, 1) } == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for Target {
    fn drop(&mut self) {
        // SAFETY: Target 独占句柄，Drop 只执行一次。
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub struct Target;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
impl Target {
    fn open_inspect(_: u32) -> Result<Self, String> {
        Err("当前平台不支持可靠进程身份校验".into())
    }
    fn open_terminate(_: u32) -> Result<Self, String> {
        Err("当前平台不支持可靠进程身份校验".into())
    }
    fn read_birth(_: u32) -> Result<u64, String> {
        Err("不支持进程创建时间".into())
    }
    fn birth(&self) -> Result<u64, String> {
        Err("不支持进程创建时间".into())
    }
    fn open_executable(&self) -> Result<(File, Metadata, String), String> {
        Err("不支持提取进程可执行映像".into())
    }
    pub fn terminate(&self) -> Result<(), String> {
        Err("不支持结束进程".into())
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;

    #[test]
    fn stale_guid_and_birth_are_rejected() {
        let pid = std::process::id();
        let guid = Uuid::new_v4();
        record(pid, guid);
        assert!(verified(pid, &guid.to_string()).is_ok());
        assert!(verified(pid, &Uuid::new_v4().to_string()).is_err());
        assert!(verified(pid, "").is_err());
        identities().lock().unwrap().entries.insert(
            pid,
            Entry {
                guid,
                birth: 0,
                seq: 0,
            },
        );
        assert!(verified(pid, &guid.to_string()).is_err());
    }

    #[test]
    fn open_verified_exe_extracts_live_child_and_rejects_mismatched_guid() {
        let mut child = std::process::Command::new("sleep")
            .arg("10")
            .spawn()
            .unwrap();
        let pid = child.id();
        let guid = Uuid::new_v4();
        record(pid, guid);

        // 错误 GUID 必须拒绝
        assert!(open_verified_exe(pid, &Uuid::new_v4().to_string()).is_err());

        // 正确 (pid, guid, birth) 应成功打开真实二进制句柄
        let (_file, meta, origin) = open_verified_exe(pid, &guid.to_string()).unwrap();
        assert!(meta.len() > 0);
        assert!(origin.contains("sleep"), "origin={origin}");

        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn full_table_prunes_dead_in_batches_outside_lock_and_preserves_alive_entries() {
        let table = Mutex::new(IdentityTable::default());
        let alive_guid = Uuid::new_v4();
        let new_guid = Uuid::new_v4();
        record_with(&table, 100, alive_guid, Some(1000), 10, 4, |p, _| p == 100);
        for p in 101..=109 {
            record_with(
                &table,
                p,
                Uuid::new_v4(),
                Some(1000 + p as u64),
                10,
                4,
                |pid, _| pid == 100,
            );
        }
        assert_eq!(table.lock().unwrap().entries.len(), 10);

        let mut probed = 0usize;
        let reused_guid = Uuid::new_v4();
        record_with(&table, 200, new_guid, Some(2000), 10, 4, |p, _| {
            probed += 1;
            let mut guard = table.try_lock().expect("is_alive 必须在释放全局锁后执行");
            if p == 102 {
                guard.insert_direct(102, reused_guid, 9999);
            }
            p == 100
        });
        assert_eq!(probed, 4);
        {
            let guard = table.lock().unwrap();
            assert!(guard.matches(100, alive_guid, 1000));
            assert!(guard.matches(102, reused_guid, 9999));
            assert!(guard.matches(200, new_guid, 2000));
            assert_eq!(guard.entries.len(), 9);
        }
    }
}
