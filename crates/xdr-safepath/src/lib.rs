//! 防绕过安全文件打开底座（safepath）。
//!
//! 统一收口按需取件（FETCH_ARTIFACT）、本地文件隔离（QUARANTINE_FILE）与执行拦截哈希探测的文件打开操作：
//! 1. 强制规范绝对路径，拒绝控制字符、`..` 穿越段、Agent 自身可执行文件与状态/配置私有目录；
//! 2. 严格无符号链接模式（`open_regular_strict`）：
//!    - Linux 5.6+ 优先调用 `SYS_openat2`（`RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`），内核态一次性拒绝任意层级的符号链接与 magic-link；
//!    - 低版本 Linux（`ENOSYS`）与其他 Unix 回落为从 `/` 起逐段 `openat(O_DIRECTORY | O_NOFOLLOW)` 目录句柄步进，彻底消除 `canonicalize(parent) + open` 的中间目录置换 TOCTOU；
//!    - Windows 携带 `FILE_FLAG_OPEN_REPARSE_POINT` 打开并对句柄校验 `GetFileType == FILE_TYPE_DISK` 且不含 `FILE_ATTRIBUTE_REPARSE_POINT`；
//! 3. 句柄级文件类型与伪文件系统魔数校验（`verify_open_regular_fd`）：
//!    - Unix 全程携带 `O_NONBLOCK` 打开，防止攻击者诱导打开 FIFO 命名管道挂死工作线程；
//!    - 对已打开句柄核验 `fstat` 确认为普通文件（`S_ISREG`），并在 Linux/macOS 下通过 `fstatfs` 拦截 `procfs`（如 128 TiB `/proc/kcore`）、`sysfs`、`debugfs`、`tracefs`、`securityfs`、`bpffs`、`cgroupfs`、`devfs` 等伪文件系统（即使攻击者将其 bind-mount 到普通路径下同样拦截）。

use std::collections::{HashSet, VecDeque};
use std::fs::{self, File, Metadata};
use std::io;
use std::path::{Component, Path, PathBuf};

/// 句柄级受保护文件身份复核的有界目录遍历上限（防止超大或恶意深层目录拖慢打开热路径）。
const PROTECTED_WALK_MAX_DEPTH: usize = 4;
const PROTECTED_WALK_MAX_FILES: usize = 512;

fn default_protected_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::with_capacity(3);
    if let Some(state_env) = std::env::var_os("XDR_STATE_DIR") {
        dirs.push(PathBuf::from(state_env));
    }
    #[cfg(windows)]
    {
        let base = PathBuf::from(
            std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into()),
        )
        .join("XDR");
        dirs.push(base.join("state"));
        dirs.push(base);
    }
    #[cfg(not(windows))]
    {
        dirs.push(PathBuf::from("/var/lib/xdr/agent"));
        dirs.push(PathBuf::from("/etc/xdr"));
    }
    dirs
}

fn merge_protected_dirs(extra_protected: &[PathBuf]) -> Vec<PathBuf> {
    let mut dirs = default_protected_dirs();
    dirs.extend(extra_protected.iter().cloned());
    dirs
}

/// 拒绝 Windows UNC 网络共享（`\\server\share`、`\\?\UNC\...`）与设备/NT 对象命名空间
/// （`\\.\...`、`\\?\GLOBALROOT\...`、`\??\...`），在任意 `canonicalize` 之前阻断 SMB NTLM 凭据外泄与原始设备访问。
pub fn reject_windows_unsafe_namespace(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err("文件路径不能为空或包含控制字符".into());
    }
    let norm = raw.replace('/', "\\");
    if norm.starts_with(r"\??\") || norm == r"\??" {
        return Err("拒绝访问 Windows NT 对象命名空间路径".into());
    }
    if norm.starts_with(r"\\.\") || norm == r"\\." {
        return Err("拒绝访问 Windows 设备命名空间路径".into());
    }
    if let Some(after) = norm.strip_prefix(r"\\?\") {
        let bytes = after.as_bytes();
        let is_local_drive = bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\';
        if !is_local_drive {
            return Err("拒绝访问 Windows UNC 或设备扩展命名空间路径".into());
        }
        if after.split('\\').any(|seg| seg == "..") {
            return Err("文件路径不允许包含 .. 路径段".into());
        }
        return Ok(());
    }
    if norm.starts_with(r"\\") {
        return Err("拒绝访问 Windows UNC 网络共享路径".into());
    }
    Ok(())
}

fn normalize_windows_path_for_compare(raw: &str) -> String {
    let mut s = raw.replace('/', "\\");
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        s = rest.to_string();
    }
    let mut collapsed = String::with_capacity(s.len());
    let mut prev_sep = false;
    for ch in s.chars() {
        if ch == '\\' {
            if !prev_sep {
                collapsed.push('\\');
                prev_sep = true;
            }
        } else {
            collapsed.push(ch.to_ascii_lowercase());
            prev_sep = false;
        }
    }
    while collapsed.len() > 3 && collapsed.ends_with('\\') {
        collapsed.pop();
    }
    collapsed
}

/// 按 Windows ASCII 大小写不敏感与分隔符边界语义，判断 `path` 是否位于 `dir` 目录或其子路径下。
pub fn windows_path_is_under_dir(path: &str, dir: &str) -> bool {
    let p = normalize_windows_path_for_compare(path);
    let d = normalize_windows_path_for_compare(dir);
    if d.is_empty() {
        return false;
    }
    if p == d {
        return true;
    }
    if d.ends_with('\\') {
        p.starts_with(&d)
    } else {
        p.starts_with(&d) && p.as_bytes().get(d.len()) == Some(&b'\\')
    }
}

/// 按 Windows ASCII 大小写不敏感与扩展前缀归一化语义，判断两个本地路径是否指向同一目标路径。
pub fn windows_paths_equal(a: &str, b: &str) -> bool {
    normalize_windows_path_for_compare(a) == normalize_windows_path_for_compare(b)
}

/// 校验路径基本合法性并拒绝触碰 Agent 自身二进制、状态目录与已知伪文件系统前缀。
pub fn check_protected_path(path: &Path, extra_protected: &[PathBuf]) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw.chars().any(|c| c.is_control()) {
        return Err("文件路径不能为空或包含控制字符".into());
    }
    // Windows 必须在任何 fs::canonicalize 之前先行拦截 UNC 与设备命名空间，杜绝触发 SMB 出站认证泄露 NTLM Hash
    #[cfg(windows)]
    reject_windows_unsafe_namespace(&raw)?;

    if !path.is_absolute() {
        return Err("文件路径必须是绝对路径".into());
    }
    if path.components().any(|c| {
        matches!(c, Component::ParentDir) || matches!(c, Component::Normal(s) if s == "..")
    }) {
        return Err("文件路径不允许包含 .. 路径段".into());
    }

    let resolved = path
        .parent()
        .and_then(|parent| {
            let name = path.file_name()?;
            fs::canonicalize(parent).ok().map(|p| p.join(name))
        })
        .unwrap_or_else(|| path.to_path_buf());

    #[cfg(unix)]
    for root in ["/proc", "/sys", "/dev"] {
        if path.starts_with(root) || resolved.starts_with(root) {
            return Err(format!("拒绝访问伪文件系统或设备目录 {root} 下的路径"));
        }
    }

    check_protected_dirs_and_self_exe(path, &resolved, extra_protected)
}

fn check_protected_dirs_and_self_exe(
    path: &Path,
    resolved: &Path,
    extra_protected: &[PathBuf],
) -> Result<(), String> {
    #[cfg(windows)]
    let raw = path.to_string_lossy();

    let mut protected: Vec<PathBuf> = Vec::new();
    for dir in default_protected_dirs() {
        if let Ok(c) = fs::canonicalize(&dir) {
            protected.push(c);
        }
        protected.push(dir);
    }
    for extra in extra_protected {
        protected.push(extra.clone());
        if let Ok(c) = fs::canonicalize(extra) {
            protected.push(c);
        }
    }
    #[cfg(windows)]
    {
        let resolved_str = resolved.to_string_lossy();
        for dir in &protected {
            let dir_str = dir.to_string_lossy();
            if windows_path_is_under_dir(&raw, &dir_str)
                || windows_path_is_under_dir(&resolved_str, &dir_str)
            {
                return Err("拒绝访问或操作 agent 自身的状态与配置目录".into());
            }
        }
    }
    #[cfg(not(windows))]
    for dir in &protected {
        if path.starts_with(dir) || resolved.starts_with(dir) {
            return Err("拒绝访问或操作 agent 自身的状态与配置目录".into());
        }
    }

    if let Ok(exe) = std::env::current_exe()
        && let Ok(exe_canon) = fs::canonicalize(&exe)
    {
        #[cfg(windows)]
        let same = {
            let exe_s = exe.to_string_lossy();
            let exe_c = exe_canon.to_string_lossy();
            let resolved_s = resolved.to_string_lossy();
            windows_paths_equal(&raw, &exe_s)
                || windows_paths_equal(&raw, &exe_c)
                || windows_paths_equal(&resolved_s, &exe_c)
                || fs::canonicalize(path)
                    .is_ok_and(|p| windows_paths_equal(&p.to_string_lossy(), &exe_c))
        };
        #[cfg(not(windows))]
        let same = path == exe
            || resolved == exe_canon
            || fs::canonicalize(path).is_ok_and(|p| p == exe_canon);
        if same {
            return Err("拒绝访问或操作 agent 自身可执行文件".into());
        }
    }
    Ok(())
}

/// 校验容器内目标路径合法性并规范化为无前导 `/` 的相对路径。
///
/// 拒绝空路径、非 UTF-8、控制字符/NUL 字节、非绝对路径、`..` 穿越段、根目录 `/` 及 `/proc`、`/sys`、`/dev` 伪文件系统前缀。
pub fn validate_container_path(path: &Path) -> Result<String, String> {
    let raw = path
        .to_str()
        .ok_or_else(|| "容器文件路径包含无效 UTF-8 字节".to_string())?;
    if raw.is_empty() || raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err("容器文件路径不能为空或包含控制字符/NUL 字节".into());
    }
    if !raw.starts_with('/') {
        return Err("容器文件路径必须是以 '/' 开头的绝对路径".into());
    }

    let mut segments: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                return Err("容器文件路径不允许包含 .. 路径段".into());
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        return Err("容器文件路径不能指向根目录 '/'".into());
    }
    if matches!(segments[0], "proc" | "sys" | "dev") {
        return Err(format!(
            "拒绝访问容器伪文件系统或设备目录 /{} 下的路径",
            segments[0]
        ));
    }

    Ok(segments.join("/"))
}

/// 在目标容器挂载命名空间根内防逃逸安全打开普通文件（仅 Linux 5.6+ 支持 `pidfd + mnt_ns + openat2(RESOLVE_IN_ROOT)`）。
///
/// 全平台均先执行 `validate_container_path` 与 `target_pid > 1` 校验；Linux 侧串联：
/// `pidfd_open` -> `mnt_ns` 非宿主机与预期一致核验 -> `O_PATH` `/proc/<pid>/root` -> `pidfd_send_signal(0)` 存活复核 ->
/// `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS)` -> `verify_open_regular_fd`。
pub fn open_in_container_root(
    target_pid: u32,
    expected_mnt_ns_ino: Option<u64>,
    container_path: &Path,
) -> Result<(File, Metadata, String), String> {
    let rel_path = validate_container_path(container_path)?;
    if target_pid <= 1 {
        return Err(format!(
            "拒绝以非法容器目标 PID={target_pid} 执行容器根取件（禁止 PID 0 或宿主机 PID 1）"
        ));
    }

    #[cfg(target_os = "linux")]
    {
        open_in_container_root_linux(target_pid, expected_mnt_ns_ino, container_path, &rel_path)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (expected_mnt_ns_ino, rel_path);
        Err("当前平台不支持 Linux 容器命名空间根取件（仅 Linux 5.6+ 可用）".into())
    }
}

/// 严格无符号链接模式打开只读普通文件：路径中任意中间目录或末尾文件为符号链接、重解析点、
/// FIFO 管道、设备节点或伪文件系统对象时一律当场拒绝。
pub fn open_regular_strict(path: &Path) -> Result<(File, Metadata), String> {
    check_protected_path(path, &[])?;
    let file = open_strict_os(path).map_err(|e| format!("无法安全打开 {}：{e}", path.display()))?;
    let protected_dirs = default_protected_dirs();
    let meta = verify_open_regular_fd_with_protected(&file, path, false, &protected_dirs)?;
    Ok((file, meta))
}

/// 允许系统固有顶层目录符号链接（如 `/bin -> /usr/bin`），但禁止末尾符号链接、FIFO 阻塞与伪文件系统的只读打开。
/// 供本地文件隔离（`quarantine`）配合父目录身份快照与 `(dev, ino)` 校验使用。
pub fn open_regular_leaf_nofollow(
    path: &Path,
    extra_protected: &[PathBuf],
) -> Result<(File, Metadata), String> {
    check_protected_path(path, extra_protected)?;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("读取文件失败（{}）：{e}", path.display()))?;
    let protected_dirs = merge_protected_dirs(extra_protected);
    let meta = verify_open_regular_fd_with_protected(&file, path, false, &protected_dirs)?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        clear_nonblock(file.as_raw_fd());
    }
    Ok((file, meta))
}

/// 对已打开的文件句柄执行普通文件类型、文件系统魔数与受保护目录/文件身份校验。
/// `allow_anonymous_exec` 仅在提取经身份核验的存活进程 `/proc/<pid>/exe`（可能指向 `memfd`）时置为 `true`。
pub fn verify_open_regular_fd(
    file: &File,
    display_path: &Path,
    allow_anonymous_exec: bool,
) -> Result<Metadata, String> {
    let protected_dirs = default_protected_dirs();
    verify_open_regular_fd_with_protected(file, display_path, allow_anonymous_exec, &protected_dirs)
}

fn verify_open_regular_fd_with_protected(
    file: &File,
    display_path: &Path,
    allow_anonymous_exec: bool,
    protected_dirs: &[PathBuf],
) -> Result<Metadata, String> {
    #[cfg(windows)]
    verify_windows_handle(file, display_path, protected_dirs)?;

    let meta = file
        .metadata()
        .map_err(|e| format!("读取句柄元数据失败（{}）：{e}", display_path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "{} 不是普通文件（拒绝符号链接、目录、管道、套接字与设备节点）",
            display_path.display()
        ));
    }

    #[cfg(unix)]
    verify_unix_statfs(file, display_path, allow_anonymous_exec)?;

    #[cfg(not(unix))]
    let _ = allow_anonymous_exec;

    // 句柄级复核不得指向 agent 自身二进制或受保护目录内文件（防止硬链接与容器 bind-mount 绕过路径检查）
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(exe) = std::env::current_exe()
            && let Ok(exe_meta) = fs::metadata(exe)
            && meta.dev() == exe_meta.dev()
            && meta.ino() == exe_meta.ino()
        {
            return Err("拒绝操作指向 agent 自身二进制的硬链接或句柄".into());
        }

        #[cfg(target_os = "linux")]
        verify_linux_fd_path(file, protected_dirs, allow_anonymous_exec)?;

        if matches_protected_inode_unix(meta.dev(), meta.ino(), protected_dirs) {
            return Err(
                "拒绝访问或操作 agent 自身的状态与配置目录（句柄身份复核命中受保护文件）".into(),
            );
        }
    }

    Ok(meta)
}

#[cfg(target_os = "linux")]
fn verify_linux_fd_path(
    file: &File,
    protected_dirs: &[PathBuf],
    allow_anonymous_exec: bool,
) -> Result<(), String> {
    use std::os::fd::AsRawFd;

    let fd_link = format!("/proc/self/fd/{}", file.as_raw_fd());
    if let Ok(host_fd_path) = fs::read_link(&fd_link)
        && host_fd_path.is_absolute()
    {
        verify_host_fd_path(&host_fd_path, protected_dirs, allow_anonymous_exec)?;
    }
    Ok(())
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn verify_host_fd_path(
    host_fd_path: &Path,
    protected_dirs: &[PathBuf],
    allow_anonymous_exec: bool,
) -> Result<(), String> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let raw_bytes = host_fd_path.as_os_str().as_bytes();
    if allow_anonymous_exec && raw_bytes.starts_with(b"/memfd:") {
        return Ok(());
    }

    let check_candidate = |candidate: &Path| -> Result<(), String> {
        if allow_anonymous_exec {
            let resolved = candidate
                .parent()
                .and_then(|parent| {
                    let name = candidate.file_name()?;
                    fs::canonicalize(parent).ok().map(|p| p.join(name))
                })
                .unwrap_or_else(|| candidate.to_path_buf());
            check_protected_dirs_and_self_exe(candidate, &resolved, protected_dirs)
        } else {
            check_protected_path(candidate, protected_dirs)
        }
    };

    check_candidate(host_fd_path)?;
    if let Some(stripped) = raw_bytes.strip_suffix(b" (deleted)")
        && !stripped.is_empty()
    {
        let stripped_path = Path::new(OsStr::from_bytes(stripped));
        if stripped_path.is_absolute() {
            check_candidate(stripped_path)?;
        }
    }
    Ok(())
}

/// 在 `protected_dirs` 上执行有界（最大深度 4、最多 512 个普通文件）、不跟随符号链接的广度优先遍历，
/// 拦截通过硬链接或容器/宿主机 bind-mount 绕过词法路径校验打开的受保护文件句柄。
#[cfg(unix)]
fn matches_protected_inode_unix(
    target_dev: u64,
    target_ino: u64,
    protected_dirs: &[PathBuf],
) -> bool {
    use std::os::unix::fs::MetadataExt;

    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    let mut visited_dirs: HashSet<(u64, u64)> = HashSet::new();
    let mut checked_files: usize = 0;

    for root in protected_dirs {
        let resolved = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        let Ok(meta) = fs::symlink_metadata(&resolved) else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_file() {
            if meta.dev() == target_dev && meta.ino() == target_ino {
                return true;
            }
            checked_files += 1;
            if checked_files >= PROTECTED_WALK_MAX_FILES {
                return false;
            }
        } else if ft.is_dir() && visited_dirs.insert((meta.dev(), meta.ino())) {
            queue.push_back((resolved, 0));
        }
    }

    while let Some((dir, depth)) = queue.pop_front() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_file() {
                if meta.dev() == target_dev && meta.ino() == target_ino {
                    return true;
                }
                checked_files += 1;
                if checked_files >= PROTECTED_WALK_MAX_FILES {
                    return false;
                }
            } else if ft.is_dir()
                && depth < PROTECTED_WALK_MAX_DEPTH
                && visited_dirs.insert((meta.dev(), meta.ino()))
            {
                queue.push_back((path, depth + 1));
            }
        }
    }

    false
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[cfg(target_os = "linux")]
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
#[cfg(target_os = "linux")]
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
#[cfg(target_os = "linux")]
const RESOLVE_IN_ROOT: u64 = 0x10;

#[cfg(target_os = "linux")]
fn stat_mnt_ns_linux(proc_path: &str) -> Result<(u64, u64), String> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let c_path = CString::new(proc_path)
        .map_err(|_| format!("挂载命名空间路径包含非法 NUL 字节：{proc_path}"))?;
    // SAFETY: c_path 为以 NUL 结尾的有效 C 字符串。
    let raw = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if raw < 0 {
        return Err(format!(
            "无法打开挂载命名空间 {proc_path}：{}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: raw >= 0 为内核新分配独立 fd，交由 OwnedFd RAII 管理自动关闭。
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: libc::stat 为纯 POD 结构，全零初始化安全，fstat 仅写入元数据。
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(format!(
            "无法读取挂载命名空间元数据 {proc_path}：{}",
            io::Error::last_os_error()
        ));
    }
    #[allow(clippy::unnecessary_cast)]
    Ok((st.st_dev as u64, st.st_ino as u64))
}

#[cfg(target_os = "linux")]
fn open_in_container_root_linux(
    target_pid: u32,
    expected_mnt_ns_ino: Option<u64>,
    container_path: &Path,
    rel_path: &str,
) -> Result<(File, Metadata, String), String> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let pid_t = libc::pid_t::try_from(target_pid)
        .map_err(|_| format!("容器目标 PID={target_pid} 超出系统 pid_t 上限"))?;

    // 1. pidfd_open 锁定目标进程，RAII OwnedFd 保证任意错误分支不泄漏描述符
    // SAFETY: pid_t 为正整数进程号，flags=0 符合 SYS_pidfd_open 内核 ABI。
    let pidfd_raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid_t, 0u32) };
    if pidfd_raw < 0 {
        return Err(format!(
            "无法通过 pidfd_open 锁定容器进程 PID={target_pid}：{}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: pidfd_raw >= 0 为新分配独立 fd，由 OwnedFd 独占管理。
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd_raw as libc::c_int) };

    // 2. 核验目标挂载命名空间与宿主机 Agent 不同，且与预期 mnt_ns_ino 一致
    let (host_mnt_dev, host_mnt_ino) = stat_mnt_ns_linux("/proc/self/ns/mnt")?;
    let (target_mnt_dev, target_mnt_ino) =
        stat_mnt_ns_linux(&format!("/proc/{target_pid}/ns/mnt"))?;
    if target_mnt_dev == host_mnt_dev && target_mnt_ino == host_mnt_ino {
        return Err(format!(
            "拒绝容器根取件：PID={target_pid} 与宿主机 Agent 处于同一挂载命名空间（mnt_ns={target_mnt_ino}）"
        ));
    }
    if let Some(exp) = expected_mnt_ns_ino
        && target_mnt_ino != exp
    {
        return Err(format!(
            "拒绝容器根取件：PID={target_pid} 当前挂载命名空间 mnt_ns={target_mnt_ino} 与预期 mnt_ns={exp} 不一致"
        ));
    }

    // 3. 以 O_PATH | O_DIRECTORY | O_CLOEXEC 打开 /proc/{target_pid}/root 作为 chroot 锚点
    let root_c = CString::new(format!("/proc/{target_pid}/root"))
        .map_err(|_| "容器根路径包含非法 NUL 字节".to_string())?;
    // SAFETY: root_c 为有效 C 字符串。
    let root_raw = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_raw < 0 {
        return Err(format!(
            "无法打开容器根目录 /proc/{target_pid}/root：{}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: root_raw >= 0 为新分配独立目录句柄，由 OwnedFd RAII 管理。
    let root_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

    // 4. 在打开 /proc/{target_pid}/root 后复核 pidfd 对应原进程仍存活，消除 PID 复用竞态
    // SAFETY: pidfd 为有效进程描述符，信号 0 仅探测存活，info=NULL、flags=0 符合 ABI。
    let alive_rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            0 as libc::c_int,
            std::ptr::null::<libc::siginfo_t>(),
            0u32,
        )
    };
    if alive_rc != 0 {
        return Err(format!(
            "容器进程 PID={target_pid} 已退出或发生 PID 复用（pidfd 存活复核失败）：{}",
            io::Error::last_os_error()
        ));
    }

    // 5. 经 openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS) 在容器根内安全打开目标
    let c_rel =
        CString::new(rel_path.as_bytes()).map_err(|_| "容器相对路径含非法 NUL 字节".to_string())?;
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW) as u64,
        mode: 0,
        resolve: RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS,
    };
    // SAFETY: root_fd 为有效目录句柄，c_rel 为有效 C 字符串，how 为栈上 #[repr(C)] OpenHow 结构。
    let file_raw = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_fd.as_raw_fd(),
            c_rel.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if file_raw < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOSYS) {
            return Err(
                "内核不支持 openat2（ENOSYS）：容器命名空间根安全取件需要 Linux 5.6+ 内核".into(),
            );
        }
        return Err(format!(
            "无法在容器根（pid={target_pid}, mnt_ns={target_mnt_ino}）内安全打开 {}：{err}",
            container_path.display()
        ));
    }
    let fd = file_raw as libc::c_int;
    clear_nonblock(fd);
    // SAFETY: fd >= 0 为内核新分配独立文件描述符，交由 File 独占管理。
    let file = unsafe { File::from_raw_fd(fd) };

    // 6. 句柄级常规文件（S_ISREG）、伪文件系统魔数（fstatfs）与宿主机受保护目录/Inode 身份二次核验
    let protected_dirs = default_protected_dirs();
    let meta =
        verify_open_regular_fd_with_protected(&file, container_path, false, &protected_dirs)?;
    let origin = format!(
        "container(pid={target_pid},mnt_ns={target_mnt_ino}):{}",
        container_path.display()
    );
    Ok((file, meta, origin))
}

#[cfg(target_os = "linux")]
fn open_strict_os(path: &Path) -> io::Result<File> {
    use std::ffi::CString;
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "路径含非法 NUL 字节"))?;
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW) as u64,
        mode: 0,
        resolve: RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    // SAFETY: c_path 为以 0 结尾的有效 C 字符串，how 为栈上有效的 #[repr(C)] open_how 结构，长度精确传入。
    let rc = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            c_path.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if rc >= 0 {
        // SAFETY: rc >= 0 为内核刚分配的有效独立文件描述符，转交 File 独占关闭所有权。
        let fd = rc as libc::c_int;
        clear_nonblock(fd);
        return Ok(unsafe { File::from_raw_fd(fd) });
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ENOSYS) {
        return open_walk_nofollow_unix(path);
    }
    Err(err)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn open_strict_os(path: &Path) -> io::Result<File> {
    open_walk_nofollow_unix(path)
}

/// 从根目录 `/` 逐段使用 `openat(O_DIRECTORY | O_NOFOLLOW)` 步进打开，兼容 macOS 与 Linux < 5.6。
#[cfg(unix)]
fn open_walk_nofollow_unix(path: &Path) -> io::Result<File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let mut segments = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::CurDir => {}
            Component::Normal(seg) => {
                let c = CString::new(seg.as_bytes()).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "路径段含非法 NUL 字节")
                })?;
                segments.push(c);
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "不支持相对或父目录穿越路径段",
                ));
            }
        }
    }
    if segments.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "根目录不是普通文件",
        ));
    }

    #[cfg(target_os = "linux")]
    let dir_open_flags = libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    #[cfg(not(target_os = "linux"))]
    let dir_open_flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;

    let (last, parents) = segments.split_last().expect("已检查非空");
    let root_c = CString::new("/").unwrap();
    // SAFETY: "/" 为常量合法路径。
    let root_raw = unsafe { libc::open(root_c.as_ptr(), dir_open_flags & !libc::O_NOFOLLOW) };
    let mut dir_fd: Option<OwnedFd> = if root_raw >= 0 {
        // SAFETY: root_raw >= 0 为新打开目录描述符。
        Some(unsafe { OwnedFd::from_raw_fd(root_raw) })
    } else {
        let e = io::Error::last_os_error();
        if !matches!(e.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
            return Err(e);
        }
        None
    };

    let mut prefix = std::path::PathBuf::from("/");
    for seg in parents {
        prefix.push(std::ffi::OsStr::from_bytes(seg.as_bytes()));
        if let Some(ref cur) = dir_fd {
            // SAFETY: cur 有效，seg 为存活 CString，O_DIRECTORY | O_NOFOLLOW 遇到任何符号链接立即由内核拒绝。
            let next = unsafe { libc::openat(cur.as_raw_fd(), seg.as_ptr(), dir_open_flags) };
            if next >= 0 {
                // SAFETY: next >= 0 为新打开目录描述符。
                dir_fd = Some(unsafe { OwnedFd::from_raw_fd(next) });
                continue;
            }
            let e = io::Error::last_os_error();
            if !matches!(e.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
                return Err(e);
            }
            // macOS Seatbelt / 0711 中间祖先禁止打开目录本身：退回逐段 lstat 严验非符号链接并继续向下锚定
            dir_fd = None;
        }

        let p_c = CString::new(prefix.as_os_str().as_bytes()).unwrap();
        // SAFETY: st 全零初始化合法，lstat 绝不跟随符号链接。
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::lstat(p_c.as_ptr(), &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        // SAFETY: p_c 已过 lstat 校验且带 O_NOFOLLOW | O_DIRECTORY 打开。
        let reopened = unsafe { libc::open(p_c.as_ptr(), dir_open_flags) };
        if reopened >= 0 {
            // SAFETY: reopened >= 0 为新打开目录描述符。
            dir_fd = Some(unsafe { OwnedFd::from_raw_fd(reopened) });
        } else {
            let e = io::Error::last_os_error();
            if !matches!(e.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
                return Err(e);
            }
        }
    }

    let dir_fd = dir_fd.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "目标文件所在父目录无打开权限",
        )
    })?;

    // SAFETY: 最后一段以 O_NONBLOCK | O_NOFOLLOW 打开，拒绝末尾符号链接且不阻塞于 FIFO。
    let leaf = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            last.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOFOLLOW,
        )
    };
    if leaf < 0 {
        return Err(io::Error::last_os_error());
    }
    clear_nonblock(leaf);
    // SAFETY: leaf >= 0 为新打开文件描述符。
    Ok(unsafe { File::from_raw_fd(leaf) })
}

/// 打开阶段使用 `O_NONBLOCK` 避免 FIFO 挂死，确认句柄已打开后对普通文件清除非阻塞位以便标准同步 `Read` 读取。
#[cfg(unix)]
pub fn clear_nonblock(fd: libc::c_int) {
    // SAFETY: fcntl F_GETFL/F_SETFL 仅操作调用方刚打开的有效描述符标志位。
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 && (flags & libc::O_NONBLOCK) != 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }
    }
}

/// 判定 Linux `statfs.f_type` 文件系统魔数是否属于禁止读取的伪文件系统或不可信用户态 FUSE/控制挂载。
///
/// 即便 `allow_anonymous_exec == true`（读取经身份核验存活进程 `/proc/<pid>/exe`，底层可能为 `TMPFS_MAGIC` `memfd`），
/// 依然严格拦截全部内核伪文件系统与 FUSE 挂载，仅放行常规磁盘/覆盖文件系统与 `tmpfs`。
pub fn is_forbidden_linux_fs_magic(magic: i64, allow_anonymous_exec: bool) -> bool {
    const PROC_SUPER_MAGIC: i64 = 0x9fa0;
    const SYSFS_MAGIC: i64 = 0x6265_6572;
    const DEBUGFS_MAGIC: i64 = 0x6462_6720;
    const TRACEFS_MAGIC: i64 = 0x7472_6163;
    const SECURITYFS_MAGIC: i64 = 0x7363_6673;
    const BPF_FS_MAGIC: i64 = 0xcafe_4a11;
    const DEVPTS_SUPER_MAGIC: i64 = 0x1cd1;
    const CGROUP_SUPER_MAGIC: i64 = 0x27e0eb;
    const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;
    const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;
    const FUSE_CTL_SUPER_MAGIC: i64 = 0x6573_5543;
    const CONFIGFS_MAGIC: i64 = 0x6265_6570;
    const SELINUX_MAGIC: i64 = 0xf97c_ff8c;
    const EFIVARFS_MAGIC: i64 = 0xde5e_81e4;
    const PSTOREFS_MAGIC: i64 = 0x6165_676c;
    const BINFMTFS_MAGIC: i64 = 0x4249_4e4d;
    const NSFS_MAGIC: i64 = 0x6e73_6673;
    const AUTOFS_SUPER_MAGIC: i64 = 0x0187;
    const MQUEUE_MAGIC: i64 = 0x1980_0202;

    let _ = allow_anonymous_exec;
    matches!(
        magic,
        PROC_SUPER_MAGIC
            | SYSFS_MAGIC
            | DEBUGFS_MAGIC
            | TRACEFS_MAGIC
            | SECURITYFS_MAGIC
            | BPF_FS_MAGIC
            | DEVPTS_SUPER_MAGIC
            | CGROUP_SUPER_MAGIC
            | CGROUP2_SUPER_MAGIC
            | FUSE_SUPER_MAGIC
            | FUSE_CTL_SUPER_MAGIC
            | CONFIGFS_MAGIC
            | SELINUX_MAGIC
            | EFIVARFS_MAGIC
            | PSTOREFS_MAGIC
            | BINFMTFS_MAGIC
            | NSFS_MAGIC
            | AUTOFS_SUPER_MAGIC
            | MQUEUE_MAGIC
    )
}

#[cfg(target_os = "linux")]
fn verify_unix_statfs(
    file: &File,
    display_path: &Path,
    allow_anonymous_exec: bool,
) -> Result<(), String> {
    use std::os::fd::AsRawFd;

    // SAFETY: statfs 仅包含整数与固定数组，全零初始化安全，fstatfs 仅向其写入内核统计信息。
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstatfs(file.as_raw_fd(), &mut st) };
    if rc != 0 {
        return Err(format!(
            "无法核验文件系统类型（{}）：{}",
            display_path.display(),
            io::Error::last_os_error()
        ));
    }
    let magic: i64 = i64::from(st.f_type as u32);
    if is_forbidden_linux_fs_magic(magic, allow_anonymous_exec) {
        return Err(format!(
            "拒绝读取内核伪文件系统或受控挂载对象（{}，magic=0x{:x}）",
            display_path.display(),
            magic
        ));
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
fn verify_unix_statfs(
    file: &File,
    display_path: &Path,
    _allow_anonymous_exec: bool,
) -> Result<(), String> {
    use std::ffi::CStr;
    use std::os::fd::AsRawFd;

    // SAFETY: statfs 为纯 C POD 结构，fstatfs 仅填充该栈变量。
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut st) } != 0 {
        return Err(format!(
            "无法核验文件系统类型（{}）：{}",
            display_path.display(),
            io::Error::last_os_error()
        ));
    }
    // SAFETY: 内核保证 f_fstypename 以 NUL 结尾。
    let fs_name = unsafe { CStr::from_ptr(st.f_fstypename.as_ptr()) }
        .to_string_lossy()
        .to_ascii_lowercase();
    if matches!(fs_name.as_str(), "devfs" | "autofs" | "procfs" | "sysfs") {
        return Err(format!(
            "拒绝读取伪文件系统对象（{}，fs={}）",
            display_path.display(),
            fs_name
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn open_strict_os(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    // 逐级检查所有祖先目录均不得为 NTFS 重解析点（Junction / 目录符号链接）
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.parent().is_none() {
            break;
        }
        let dir_handle = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)?;
        use std::os::windows::fs::MetadataExt;
        if (dir_handle.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(io::Error::other(format!(
                "路径包含重解析点或符号链接目录：{}",
                dir.display()
            )));
        }
        cur = dir.parent();
    }

    fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN)
        .open(path)
}

#[cfg(windows)]
fn get_final_path_name_windows(raw: windows_sys::Win32::Foundation::HANDLE) -> io::Result<String> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, VOLUME_NAME_DOS,
    };

    let flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
    // SAFETY: 传入空指针和 0 长度查询所需 UTF-16 缓冲区大小（含结尾 NUL）。
    let needed = unsafe { GetFinalPathNameByHandleW(raw, std::ptr::null_mut(), 0, flags) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u16; needed as usize + 1];
    // SAFETY: buf 容量充足，raw 为有效文件句柄。
    let written =
        unsafe { GetFinalPathNameByHandleW(raw, buf.as_mut_ptr(), buf.len() as u32, flags) };
    if written == 0 || written as usize >= buf.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(String::from_utf16_lossy(&buf[..written as usize]))
}

#[cfg(windows)]
fn windows_regular_file_id(path: &Path) -> Option<(u32, u32, u32)> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetFileInformationByHandle,
    };

    let file = fs::OpenOptions::new()
        .access_mode(0)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let raw = file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    // SAFETY: `info` 为纯 Win32 POD 结构，`raw` 为 `file` 持有的有效句柄。
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(raw, &mut info) } == 0 {
        return None;
    }
    if (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 {
        return None;
    }
    Some((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}

#[cfg(windows)]
fn matches_protected_file_id_windows(
    target_id: (u32, u32, u32),
    protected_dirs: &[PathBuf],
) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    };

    if target_id == (0, 0, 0) {
        return false;
    }

    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    let mut visited_dirs: HashSet<String> = HashSet::new();
    let mut checked_files: usize = 0;

    for root in protected_dirs {
        let resolved = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        let Ok(meta) = fs::symlink_metadata(&resolved) else {
            continue;
        };
        let attrs = meta.file_attributes();
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            continue;
        }
        if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            let key = normalize_windows_path_for_compare(&resolved.to_string_lossy());
            if visited_dirs.insert(key) {
                queue.push_back((resolved, 0));
            }
        } else if meta.file_type().is_file() {
            if windows_regular_file_id(&resolved) == Some(target_id) {
                return true;
            }
            checked_files += 1;
            if checked_files >= PROTECTED_WALK_MAX_FILES {
                return false;
            }
        }
    }

    while let Some((dir, depth)) = queue.pop_front() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let attrs = meta.file_attributes();
            if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || meta.file_type().is_symlink() {
                continue;
            }
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                if depth < PROTECTED_WALK_MAX_DEPTH {
                    let key = normalize_windows_path_for_compare(&path.to_string_lossy());
                    if visited_dirs.insert(key) {
                        queue.push_back((path, depth + 1));
                    }
                }
            } else if meta.file_type().is_file() {
                if windows_regular_file_id(&path) == Some(target_id) {
                    return true;
                }
                checked_files += 1;
                if checked_files >= PROTECTED_WALK_MAX_FILES {
                    return false;
                }
            }
        }
    }

    false
}

#[cfg(windows)]
fn verify_windows_handle(
    file: &File,
    display_path: &Path,
    protected_dirs: &[PathBuf],
) -> Result<(), String> {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK,
        GetFileInformationByHandle, GetFileType,
    };

    let raw = file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    // SAFETY: raw 为 File 持有的有效句柄。
    let ftype = unsafe { GetFileType(raw) };
    if ftype != FILE_TYPE_DISK {
        return Err(format!(
            "{} 不是磁盘普通文件（拒绝命名管道与字符设备）",
            display_path.display()
        ));
    }
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(raw, &mut info) } == 0 {
        return Err(format!(
            "无法读取文件句柄属性（{}）：{}",
            display_path.display(),
            io::Error::last_os_error()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(format!(
            "{} 是符号链接或 NTFS 重解析点，拒绝访问",
            display_path.display()
        ));
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(format!("{} 是目录而非普通文件", display_path.display()));
    }

    // 1. 句柄级最终路径复核：防止打开窗口内通过重解析点/Junction 重定向至保护目录、UNC 或无关目标
    let final_path = get_final_path_name_windows(raw).map_err(|e| {
        format!(
            "无法获取文件句柄最终路径（{}）：{e}",
            display_path.display()
        )
    })?;
    reject_windows_unsafe_namespace(&final_path)?;

    for dir in protected_dirs {
        let dir_str = dir.to_string_lossy();
        if windows_path_is_under_dir(&final_path, &dir_str) {
            return Err("拒绝访问或操作 agent 自身的状态与配置目录（句柄路径复核失败）".into());
        }
        if let Ok(canon) = fs::canonicalize(dir)
            && windows_path_is_under_dir(&final_path, &canon.to_string_lossy())
        {
            return Err("拒绝访问或操作 agent 自身的状态与配置目录（句柄路径复核失败）".into());
        }
    }

    let target_str = display_path.to_string_lossy();
    if !windows_paths_equal(&final_path, &target_str) {
        return Err(format!(
            "文件句柄最终路径（{final_path}）与请求目标路径（{}）不一致，疑似符号链接或重解析点置换",
            display_path.display()
        ));
    }

    // 2. 句柄级文件索引复核：比对 (dwVolumeSerialNumber, nFileIndexHigh, nFileIndexLow) 阻断指向 Agent 二进制与受保护文件的 NTFS 硬链接
    if let Ok(exe_path) = std::env::current_exe()
        && let Ok(exe_file) = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(&exe_path)
    {
        let exe_raw = exe_file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
        let mut exe_info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(exe_raw, &mut exe_info) } != 0
            && info.dwVolumeSerialNumber == exe_info.dwVolumeSerialNumber
            && info.nFileIndexHigh == exe_info.nFileIndexHigh
            && info.nFileIndexLow == exe_info.nFileIndexLow
        {
            return Err("拒绝操作指向 agent 自身二进制的硬链接或句柄".into());
        }
    }

    let target_id = (
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    );
    if matches_protected_file_id_windows(target_id, protected_dirs) {
        return Err(
            "拒绝访问或操作 agent 自身的状态与配置目录（句柄身份复核命中受保护文件）".into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::io::Read;
    use std::sync::{Mutex, MutexGuard};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    struct StateDirEnvGuard<'a> {
        _lock: MutexGuard<'a, ()>,
        prev: Option<OsString>,
    }

    impl<'a> StateDirEnvGuard<'a> {
        fn set(dir: &Path) -> Self {
            let lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let prev = std::env::var_os("XDR_STATE_DIR");
            // SAFETY: 所有读写 XDR_STATE_DIR 的测试均持有 ENV_LOCK 串行执行，避免并发 getenv/setenv 竞态。
            unsafe {
                std::env::set_var("XDR_STATE_DIR", dir);
            }
            Self { _lock: lock, prev }
        }
    }

    impl Drop for StateDirEnvGuard<'_> {
        fn drop(&mut self) {
            // SAFETY: 仍在 ENV_LOCK 保护下恢复环境变量原值。
            unsafe {
                match &self.prev {
                    Some(v) => std::env::set_var("XDR_STATE_DIR", v),
                    None => std::env::remove_var("XDR_STATE_DIR"),
                }
            }
        }
    }

    fn temp_dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("xdr-safepath-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// 测试根位于 `/var/folders`（macOS 上 `/var -> /private/var`）：规范化测试根本身以便测试受控子路径上的符号链接拦截
    fn canonical_temp_dir() -> PathBuf {
        let d = temp_dir();
        fs::canonicalize(&d).unwrap_or(d)
    }

    #[test]
    fn opens_regular_file_and_reads_exact_bytes() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = canonical_temp_dir();
        let nested = root.join("a").join("b");
        fs::create_dir_all(&nested).unwrap();
        let target = nested.join("sample.bin");
        fs::write(&target, b"hello-xdr").unwrap();

        let (mut f, meta) = open_regular_strict(&target).unwrap();
        assert_eq!(meta.len(), b"hello-xdr".len() as u64);
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"hello-xdr");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_relative_traversal_controls_and_self_binary() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert!(open_regular_strict(Path::new("relative.bin")).is_err());
        assert!(open_regular_strict(Path::new("/tmp/../etc/passwd")).is_err());
        assert!(open_regular_strict(Path::new("/tmp/bad\nname")).is_err());
        if let Ok(exe) = std::env::current_exe()
            && let Ok(canon) = fs::canonicalize(exe)
        {
            assert!(
                open_regular_strict(&canon).is_err(),
                "必须拒绝打开 agent 自身二进制"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn rejects_leaf_symlink_intermediate_dir_symlink_and_fifo_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = canonical_temp_dir();
        let real_dir = root.join("real");
        fs::create_dir_all(&real_dir).unwrap();
        let secret = real_dir.join("secret.txt");
        fs::write(&secret, b"top-secret").unwrap();

        // 1. 末尾文件为符号链接 -> 拒绝
        let leaf_link = root.join("leaf-link.txt");
        symlink(&secret, &leaf_link).unwrap();
        assert!(
            open_regular_strict(&leaf_link).is_err(),
            "末尾符号链接必须被拒绝"
        );

        // 2. 中间目录为符号链接 -> openat2 / open_walk_nofollow 必须在内核步进阶段当场拒绝
        let dir_link = root.join("dir-link");
        symlink(&real_dir, &dir_link).unwrap();
        assert!(
            open_regular_strict(&dir_link.join("secret.txt")).is_err(),
            "中间目录符号链接穿越必须被拒绝"
        );

        // 3. 命名管道 FIFO（无写端）：必须靠 O_NONBLOCK 立即返回并被 fstat 非普通文件拦截，绝不挂起
        let fifo = root.join("trap.fifo");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        let started = std::time::Instant::now();
        assert!(
            open_regular_strict(&fifo).is_err(),
            "FIFO 命名管道必须被拒绝"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "打开无写端 FIFO 绝不能阻塞线程"
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn validates_container_path_and_rejects_traversal_pseudofs_controls_and_invalid_pids() {
        // 1. 合法绝对路径规范化为无前导 '/' 的相对路径
        assert_eq!(
            validate_container_path(Path::new("/app/bin/implant")).unwrap(),
            "app/bin/implant"
        );
        assert_eq!(
            validate_container_path(Path::new("/var/log//svc/./out.log")).unwrap(),
            "var/log/svc/out.log"
        );

        // 2. 拒绝相对路径、空路径与根目录 '/'
        assert!(validate_container_path(Path::new("")).is_err());
        assert!(validate_container_path(Path::new("etc/passwd")).is_err());
        assert!(validate_container_path(Path::new("/")).is_err());
        assert!(validate_container_path(Path::new("/.")).is_err());

        // 3. 拒绝 '..' 路径穿越
        assert!(validate_container_path(Path::new("/etc/../etc/shadow")).is_err());
        assert!(validate_container_path(Path::new("/../etc/passwd")).is_err());
        assert!(validate_container_path(Path::new("/var/log/..")).is_err());

        // 4. 拒绝 /proc、/sys、/dev 伪文件系统（含 //proc 与 /./sys 变形）
        assert!(validate_container_path(Path::new("/proc/kcore")).is_err());
        assert!(validate_container_path(Path::new("/./proc/self/mem")).is_err());
        assert!(validate_container_path(Path::new("/sys/kernel/notes")).is_err());
        assert!(validate_container_path(Path::new("//sys/class/net")).is_err());
        assert!(validate_container_path(Path::new("/dev/kmem")).is_err());

        // 5. 拒绝控制字符与 NUL 字节
        assert!(validate_container_path(Path::new("/tmp/bad\nname")).is_err());
        assert!(validate_container_path(Path::new("/tmp/bad\0name")).is_err());
        assert!(validate_container_path(Path::new("/tmp/bad\tname")).is_err());

        // 6. open_in_container_root 拒绝 PID 0 / PID 1，且路径校验先于平台判断生效
        let err_pid0 = open_in_container_root(0, None, Path::new("/app/sample.bin")).unwrap_err();
        assert!(err_pid0.contains("PID=0"), "unexpected err: {err_pid0}");
        let err_pid1 = open_in_container_root(1, None, Path::new("/app/sample.bin")).unwrap_err();
        assert!(err_pid1.contains("PID=1"), "unexpected err: {err_pid1}");

        let err_trav =
            open_in_container_root(12345, None, Path::new("/etc/../etc/shadow")).unwrap_err();
        assert!(err_trav.contains(".."), "unexpected err: {err_trav}");

        #[cfg(not(target_os = "linux"))]
        {
            let err_plat =
                open_in_container_root(12345, Some(4026532200), Path::new("/app/sample.bin"))
                    .unwrap_err();
            assert!(
                err_plat.contains("Linux"),
                "non-Linux platform error should mention Linux: {err_plat}"
            );
        }
    }

    #[test]
    fn rejects_windows_unc_and_device_namespaces_and_matches_case_insensitively() {
        // 1. 拒绝 UNC 共享与设备/NT 命名空间（含正斜杠变形与大小写变形）
        for bad in [
            r"\\attacker\share\payload.exe",
            "//attacker/share/payload.exe",
            r"\\?\UNC\attacker\share\payload.exe",
            r"\\?\unc\10.0.0.1\c$\file.bin",
            r"\\.\PhysicalDrive0",
            "//./pipe/evil",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\Windows\System32\cmd.exe",
            r"\\?\globalroot\Device\HarddiskVolume1\file",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\file.bin",
            r"\??\C:\Windows\System32\cmd.exe",
            r"\\?\C:\Temp\..\Windows\win.ini",
            r"\\?\C:",
        ] {
            assert!(
                reject_windows_unsafe_namespace(bad).is_err(),
                "must reject unsafe Windows namespace path: {bad}"
            );
        }

        // 2. 合法本地驱动器路径与 \\?\X:\ 扩展本地路径允许通过命名空间检查
        for ok in [
            r"C:\Temp\sample.bin",
            r"D:/work/bin/app.exe",
            r"\\?\C:\Temp\sample.bin",
        ] {
            assert!(
                reject_windows_unsafe_namespace(ok).is_ok(),
                "valid local path should pass namespace check: {ok}"
            );
        }

        // 3. 大小写不敏感且带分隔符边界的受保护目录判定
        assert!(windows_path_is_under_dir(
            r"c:\programdata\xdr\STATE\trust-state.json",
            r"C:\ProgramData\XDR"
        ));
        assert!(windows_path_is_under_dir(
            r"\\?\C:\PROGRAMDATA\XDR\state\agent.key",
            r"C:\ProgramData\XDR\state"
        ));
        assert!(windows_path_is_under_dir(
            "C:/ProgramData/xdr/config.toml",
            r"C:\ProgramData\XDR"
        ));
        assert!(
            !windows_path_is_under_dir(r"C:\ProgramData\XDR2\sample.bin", r"C:\ProgramData\XDR"),
            "同名目录前缀 XDR2 不应误命中 XDR"
        );
        assert!(windows_paths_equal(
            r"\\?\C:\Temp\Sub\File.BIN",
            "c:/temp/sub/file.bin"
        ));
    }

    #[test]
    fn linux_fs_magic_blocks_fuse_and_all_pseudo_fs_even_for_anonymous_exec() {
        let forbidden = [
            ("proc", 0x9fa0),
            ("sysfs", 0x6265_6572),
            ("debugfs", 0x6462_6720),
            ("tracefs", 0x7472_6163),
            ("securityfs", 0x7363_6673),
            ("bpffs", 0xcafe_4a11),
            ("devpts", 0x1cd1),
            ("cgroup", 0x27e0eb),
            ("cgroup2", 0x6367_7270),
            ("fuse", 0x6573_5546),
            ("fuse_ctl", 0x6573_5543),
            ("configfs", 0x6265_6570),
            ("selinuxfs", 0xf97c_ff8c),
            ("efivarfs", 0xde5e_81e4),
            ("pstorefs", 0x6165_676c),
            ("binfmtfs", 0x4249_4e4d),
            ("nsfs", 0x6e73_6673),
            ("autofs", 0x0187),
            ("mqueue", 0x1980_0202),
        ];
        for (name, magic) in forbidden {
            assert!(
                is_forbidden_linux_fs_magic(magic, false),
                "{name} (0x{magic:x}) must be forbidden when allow_anonymous_exec=false"
            );
            assert!(
                is_forbidden_linux_fs_magic(magic, true),
                "{name} (0x{magic:x}) must remain forbidden even when allow_anonymous_exec=true"
            );
        }

        // 常规磁盘文件系统与 tmpfs（含 memfd）放行
        for (name, magic) in [
            ("tmpfs/memfd", 0x0102_1994),
            ("ext4", 0xef53),
            ("xfs", 0x5846_5342),
            ("overlayfs", 0x794c_7630),
        ] {
            assert!(
                !is_forbidden_linux_fs_magic(magic, false),
                "{name} should be allowed"
            );
            assert!(
                !is_forbidden_linux_fs_magic(magic, true),
                "{name} should be allowed for anonymous exec"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_leaf_nofollow_clears_o_nonblock() {
        use std::os::fd::AsRawFd;

        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = canonical_temp_dir();
        let target = root.join("leaf.bin");
        fs::write(&target, b"xdr-leaf").unwrap();

        let (mut f, meta) = open_regular_leaf_nofollow(&target, &[]).unwrap();
        assert_eq!(meta.len(), 8);
        let flags = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0);
        assert_eq!(
            flags & libc::O_NONBLOCK,
            0,
            "open_regular_leaf_nofollow 必须清除 O_NONBLOCK"
        );
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"xdr-leaf");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_hardlink_to_protected_dir_file_but_allows_unrelated_file() {
        let root = canonical_temp_dir();
        let protected_dir = root.join("protected");
        let outside_dir = root.join("outside");
        fs::create_dir_all(&protected_dir).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        let secret = protected_dir.join("agent.key");
        fs::write(&secret, b"ed25519-secret-material").unwrap();

        let outside_link = outside_dir.join("leak.key");
        fs::hard_link(&secret, &outside_link).unwrap();

        let normal = outside_dir.join("normal.txt");
        fs::write(&normal, b"unrelated-public-data").unwrap();

        // 在受保护目录内放置指向外部正常文件的符号链接，确认有界遍历不跟随符号链接而误拦截正常文件
        #[cfg(unix)]
        std::os::unix::fs::symlink(&normal, protected_dir.join("dangling-or-external-link"))
            .unwrap();

        // 1. 通过 XDR_STATE_DIR 将 protected_dir 纳入默认受保护目录：strict 与 leaf_nofollow 均须在句柄级拦截硬链接
        {
            let _env_guard = StateDirEnvGuard::set(&protected_dir);

            let err_strict = open_regular_strict(&outside_link)
                .expect_err("open_regular_strict 必须拒绝指向受保护目录文件的外部硬链接");
            assert!(
                err_strict.contains("拒绝访问或操作 agent 自身的状态与配置目录"),
                "unexpected strict err: {err_strict}"
            );

            let err_leaf = open_regular_leaf_nofollow(&outside_link, &[])
                .expect_err("open_regular_leaf_nofollow 必须拒绝指向受保护目录文件的外部硬链接");
            assert!(
                err_leaf.contains("拒绝访问或操作 agent 自身的状态与配置目录"),
                "unexpected leaf err: {err_leaf}"
            );

            // 外部无关普通文件仍可正常打开并读取原样字节
            let (mut f1, m1) = open_regular_strict(&normal)
                .expect("外部无关普通文件应允许 open_regular_strict 打开");
            assert_eq!(m1.len(), b"unrelated-public-data".len() as u64);
            let mut buf1 = Vec::new();
            f1.read_to_end(&mut buf1).unwrap();
            assert_eq!(buf1, b"unrelated-public-data");

            let (mut f2, m2) = open_regular_leaf_nofollow(&normal, &[])
                .expect("外部无关普通文件应允许 open_regular_leaf_nofollow 打开");
            assert_eq!(m2.len(), b"unrelated-public-data".len() as u64);
            let mut buf2 = Vec::new();
            f2.read_to_end(&mut buf2).unwrap();
            assert_eq!(buf2, b"unrelated-public-data");
        }

        // 2. 不依赖 XDR_STATE_DIR，仅通过 extra_protected 传入目录或单个普通文件路径，leaf_nofollow 同样在句柄级拦截硬链接
        {
            let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let err_extra_dir =
                open_regular_leaf_nofollow(&outside_link, std::slice::from_ref(&protected_dir))
                    .expect_err("extra_protected 目录必须拦截外部硬链接");
            assert!(
                err_extra_dir.contains("拒绝访问或操作 agent 自身的状态与配置目录"),
                "unexpected extra_dir err: {err_extra_dir}"
            );

            let err_extra_file =
                open_regular_leaf_nofollow(&outside_link, std::slice::from_ref(&secret))
                    .expect_err("extra_protected 单个普通文件条目也必须拦截外部硬链接");
            assert!(
                err_extra_file.contains("拒绝访问或操作 agent 自身的状态与配置目录"),
                "unexpected extra_file err: {err_extra_file}"
            );

            let (mut f3, _) =
                open_regular_leaf_nofollow(&normal, std::slice::from_ref(&protected_dir))
                    .expect("受保护目录内的符号链接不得导致外部正常文件误拦截");
            let mut buf3 = Vec::new();
            f3.read_to_end(&mut buf3).unwrap();
            assert_eq!(buf3, b"unrelated-public-data");
        }

        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn verify_host_fd_path_rejects_protected_and_deleted_variants() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = canonical_temp_dir();
        let protected_dir = root.join("state");
        fs::create_dir_all(&protected_dir).unwrap();
        let secret = protected_dir.join("agent.key");
        fs::write(&secret, b"k").unwrap();

        let deleted_secret = PathBuf::from(format!("{} (deleted)", secret.display()));
        let dir_protected = vec![protected_dir.clone()];
        let file_protected = vec![secret.clone()];

        // 1. 常规路径与 (deleted) 后缀均被目录和单文件保护条目拒绝
        assert!(verify_host_fd_path(&secret, &dir_protected, false).is_err());
        assert!(verify_host_fd_path(&deleted_secret, &dir_protected, false).is_err());
        assert!(
            verify_host_fd_path(&deleted_secret, &file_protected, false).is_err(),
            "剥离 (deleted) 后缀后必须命中单文件保护条目"
        );
        assert!(verify_host_fd_path(&deleted_secret, &file_protected, true).is_err());

        // 2. 非匿名模式拦截伪文件系统路径；匿名执行模式放行 /memfd: 匿名载荷与无关路径
        assert!(verify_host_fd_path(Path::new("/proc/self/mem"), &dir_protected, false).is_err());
        assert!(
            verify_host_fd_path(
                Path::new("/memfd:runc_cloned:/proc/self/exe (deleted)"),
                &dir_protected,
                true
            )
            .is_ok()
        );
        assert!(verify_host_fd_path(&root.join("outside.txt"), &dir_protected, false).is_ok());

        fs::remove_dir_all(root).unwrap();
    }
}
