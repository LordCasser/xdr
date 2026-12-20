//! 敏感文件监控（Windows）：ReadDirectoryChangesW，与 Linux fswatch 对称支持可配置限深递归。
//!
//! 默认盯 System32\drivers\etc（hosts 劫持）与 System32\config
//! （SAM/SECURITY hive 所在——hive 被占用读不到内容，但文件变更可见）。
//! 支持按 `fileWatchRecursive` + `fileWatchMaxDepth`（默认递归深度 4，硬上限 16）监控子树，
//! 超过 `max_depth` 的深层路径在解析层直接过滤，兼顾子目录持久化可见性与事件风暴防护。

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, ERROR_NOTIFY_ENUM_DIR, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED,
    FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_ATTRIBUTES,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SECURITY,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING, ReadDirectoryChangesW,
};

use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

use super::EventSink;
use super::liveness::{Stop, Worker};
use crate::pb::AgentEvent;

/// OCSF File System Activity
const CLASS_FILE_ACTIVITY: u32 = 1001;

/// 监控的默认敏感目录清单；不存在的路径静默跳过。
const WATCH_DIRS: &[&str] = &[
    r"C:\Windows\System32\drivers\etc",
    r"C:\Windows\System32\config",
];

/// 事件掩码：建/删/改名 + 内容/属性/安全描述符变更
const NOTIFY_FILTER: u32 = FILE_NOTIFY_CHANGE_FILE_NAME
    | FILE_NOTIFY_CHANGE_LAST_WRITE
    | FILE_NOTIFY_CHANGE_ATTRIBUTES
    | FILE_NOTIFY_CHANGE_SECURITY;

#[derive(Clone, Copy)]
struct WatchPolicy {
    recursive: bool,
    max_depth: u8,
}

/// 判断相对路径是否落在允许的监控深度内。
/// - `recursive == false`：只接受直接位于监控根目录下的条目（不含子目录分隔符）；
/// - `recursive == true`：嵌套子目录层数不得超过 `max_depth`（例如 `a\b\file.dll` 子目录层数为 2）。
fn within_max_depth(rel_name: &str, policy: WatchPolicy) -> bool {
    let trimmed = rel_name.trim_matches(['\\', '/']);
    if trimmed.is_empty() {
        return false;
    }
    let subdir_count = trimmed
        .split(['\\', '/'])
        .filter(|seg| !seg.is_empty())
        .count()
        .saturating_sub(1);
    if !policy.recursive {
        subdir_count == 0
    } else {
        subdir_count <= usize::from(policy.max_depth)
    }
}

/// dirs 为空时用内置清单；非空表示按下发配置覆盖。
/// 返回成功盯上的目录数；一个都盯不上才报错。
pub fn spawn(
    agent_id: String,
    sink: EventSink,
    dirs: &[String],
    recursive: bool,
    max_depth: u8,
) -> io::Result<usize> {
    let targets: Vec<String> = if dirs.is_empty() {
        WATCH_DIRS.iter().map(|s| s.to_string()).collect()
    } else {
        dirs.to_vec()
    };
    let policy = WatchPolicy {
        recursive,
        max_depth: max_depth.clamp(1, crate::collector::config::MAX_RECURSIVE_DEPTH_CAP),
    };
    let (workers, n, canary) = start(&agent_id, &sink, &targets, policy)?;
    match canary {
        // 静默重建：关掉全部目录句柄重新打开。RDCW 只报打开之后的变更，不会把已有文件当新建
        Some(dir) => super::liveness::spawn(
            sink.clone(),
            &super::liveness::FILES,
            move || super::liveness::probe_files(dir),
            workers,
            move || {
                start(&agent_id, &sink, &targets, policy)
                    .map(|(w, _, _)| w)
                    .map_err(|e| e.to_string())
            },
        ),
        None => workers.into_iter().for_each(Worker::detach),
    }
    Ok(n)
}

/// 每个目录一个监控线程。返回线程、盯上的敏感目录数，以及挂上了的自检目录
fn start(
    agent_id: &str,
    sink: &EventSink,
    targets: &[String],
    policy: WatchPolicy,
) -> io::Result<(Vec<Worker>, usize, Option<&'static str>)> {
    let watch = |handle: HANDLE, dir: String, pol: WatchPolicy| {
        let (a, s) = (agent_id.to_string(), sink.clone());
        // HANDLE 是裸指针不实现 Send，按 usize 搬过线程边界再转回
        let handle = handle as usize;
        Worker::spawn(move |stop| watch_loop(handle as HANDLE, &dir, &a, &s, pol, stop))
    };
    let mut workers = Vec::new();
    for dir in targets {
        // 失败目录静默跳过（与 Linux 侧一致）
        if let Some(handle) = open_dir(dir) {
            workers.push(watch(handle, dir.clone(), policy));
        }
    }
    let n = workers.len();
    if n == 0 {
        return Err(io::Error::new(io::ErrorKind::NotFound, "没有可监控的目录"));
    }
    // 自检目录单独一个监控句柄（单层即可），活性检测改写其中的文件确认通道活着
    let canary = super::liveness::canary_dir()
        .and_then(|dir| open_dir(dir).map(|handle| (dir, handle)))
        .map(|(dir, handle)| {
            workers.push(watch(
                handle,
                dir.to_string(),
                WatchPolicy {
                    recursive: false,
                    max_depth: 1,
                },
            ));
            dir
        });
    sink.capability(
        "files",
        if policy.recursive {
            "rdcw-recursive"
        } else {
            "rdcw"
        },
        "active",
    );
    Ok((workers, n, canary))
}

/// 以目录方式打开监控根（FILE_FLAG_BACKUP_SEMANTICS 是开目录句柄的钥匙）。
fn open_dir(dir: &str) -> Option<HANDLE> {
    let path_w: Vec<u16> = dir.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: path_w 是以 0 结尾的 UTF-16 路径，调用期间存活；安全属性与模板句柄传空是 API 允许的用法；
    // 返回值在下面检查空与 INVALID_HANDLE_VALUE。
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            std::ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    Some(handle)
}

struct OwnedHandle(HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: OwnedHandle 只包裹 CreateFileW / CreateEventW 成功返回的句柄（构造前已检查），
        // 不可 Clone，Drop 只执行一次。
        unsafe { CloseHandle(self.0) };
    }
}

fn watch_loop(
    handle: HANDLE,
    dir: &str,
    agent_id: &str,
    sink: &EventSink,
    policy: WatchPolicy,
    stop: &Stop,
) {
    let handle = OwnedHandle(handle);
    // SAFETY: 安全属性与名称传空指针（匿名、默认安全描述符）是 API 允许的用法；空句柄下面已检查。
    let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if event.is_null() {
        eprintln!(
            "文件监控: {dir} 无法创建完成事件：{}",
            io::Error::last_os_error()
        );
        return;
    }
    let event = OwnedHandle(event);
    // Windows 要求通知缓冲区 DWORD 对齐。
    let mut storage = vec![0u32; 16384];
    while !sink.is_closed() && !stop.requested() {
        let returned = match read_changes(
            handle.0,
            event.0,
            &mut storage,
            policy.recursive,
            sink,
            stop,
        ) {
            Ok(Some(n)) => n,
            Ok(None) => return,
            Err(err) if err.raw_os_error() == Some(ERROR_NOTIFY_ENUM_DIR as i32) => {
                eprintln!("文件监控: {dir} 事件溢出，部分变更丢失");
                continue;
            }
            Err(err) => {
                eprintln!("文件监控: {dir} 读取失败：{err}");
                return;
            }
        };
        if returned == 0 {
            eprintln!("文件监控: {dir} 通知缓冲区溢出，部分变更丢失");
            continue;
        }
        // SAFETY: read_changes 返回 Some(n) 时 I/O 已完成，内核不再写 storage，且已校验 n ≤ storage 的字节数。
        let bytes = unsafe { std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), returned) };
        for (action, name) in parse_records(bytes) {
            if !within_max_depth(&name, policy) {
                continue;
            }
            let Some(activity) = rdcw_activity(action) else {
                continue;
            };
            let path = format!("{}\\{}", dir.trim_end_matches('\\'), name);
            if super::liveness::files_pulse(&path) {
                continue;
            }
            if !sink.send(file_event(agent_id, &path, activity)) {
                return;
            }
        }
    }
}

fn read_changes(
    handle: HANDLE,
    event: HANDLE,
    storage: &mut [u32],
    recursive: bool,
    sink: &EventSink,
    stop: &Stop,
) -> io::Result<Option<usize>> {
    let mut overlapped = OVERLAPPED {
        hEvent: event,
        // SAFETY: OVERLAPPED 只含整数、指针与联合体，全零是 API 要求的初值（hEvent 已在上一行显式给出）。
        ..unsafe { std::mem::zeroed() }
    };
    let size = std::mem::size_of_val(storage);
    // SAFETY: handle 是以 FILE_FLAG_OVERLAPPED 打开的目录句柄；storage 是 DWORD 对齐的独占缓冲；
    // 任一返回路径都先等到异步 I/O 完成（或取消后完成）才释放缓冲区与 OVERLAPPED。
    let ok = unsafe {
        ReadDirectoryChangesW(
            handle,
            storage.as_mut_ptr().cast(),
            size as u32,
            i32::from(recursive),
            NOTIFY_FILTER,
            std::ptr::null_mut(),
            &mut overlapped,
            None,
        )
    };
    // SAFETY: GetLastError 无参数，只读本线程的错误码。
    if ok == 0 && unsafe { GetLastError() } != ERROR_IO_PENDING {
        return Err(io::Error::last_os_error());
    }
    let mut returned = 0;
    loop {
        if sink.is_closed() || stop.requested() {
            // SAFETY: 先请求取消，再阻塞等到 I/O 真正结束。
            unsafe {
                CancelIoEx(handle, &overlapped);
                GetOverlappedResult(handle, &overlapped, &mut returned, 1);
            }
            return Ok(None);
        }
        // SAFETY: event 是 watch_loop 持有的有效事件句柄。
        match unsafe { WaitForSingleObject(event, 250) } {
            WAIT_TIMEOUT => continue,
            WAIT_OBJECT_0 => break,
            _ => {
                let err = io::Error::last_os_error();
                // SAFETY: 先取消再阻塞等到 I/O 真正结束。
                unsafe {
                    CancelIoEx(handle, &overlapped);
                    GetOverlappedResult(handle, &overlapped, &mut returned, 1);
                }
                return Err(err);
            }
        }
    }
    // SAFETY: event 已触发表示 I/O 完成，bWait = 0 只取结果。
    if unsafe { GetOverlappedResult(handle, &overlapped, &mut returned, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    if returned as usize > size {
        return Err(io::Error::other("通知数据超过缓冲区"));
    }
    Ok(Some(returned as usize))
}

/// 解析一段 FILE_NOTIFY_INFORMATION 记录链，产出 (Action, 相对文件名)。
fn parse_records(buf: &[u8]) -> Vec<(u32, String)> {
    const HEADER_LEN: usize = 12;
    let mut out = Vec::new();
    let mut off = 0usize;
    loop {
        if off + HEADER_LEN > buf.len() {
            break;
        }
        let next = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
        let action = u32::from_ne_bytes(buf[off + 4..off + 8].try_into().unwrap());
        let name_len = u32::from_ne_bytes(buf[off + 8..off + 12].try_into().unwrap()) as usize;
        if !name_len.is_multiple_of(2) || off + HEADER_LEN + name_len > buf.len() {
            break;
        }
        let chars: Vec<u16> = buf[off + HEADER_LEN..off + HEADER_LEN + name_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_ne_bytes(c))
            .collect();
        out.push((action, String::from_utf16_lossy(&chars)));
        if next == 0 {
            break;
        }
        off += next;
    }
    out
}

/// RDCW Action -> OCSF File Activity：1 Create / 3 Update / 4 Delete。
fn rdcw_activity(action: u32) -> Option<u8> {
    match action {
        FILE_ACTION_ADDED | FILE_ACTION_RENAMED_NEW_NAME => Some(1),
        FILE_ACTION_REMOVED | FILE_ACTION_RENAMED_OLD_NAME => Some(4),
        FILE_ACTION_MODIFIED => Some(3),
        _ => None,
    }
}

/// RDCW 不提供进程上下文，事件只有路径与动作（与 Linux inotify 路径一致）。
fn file_event(agent_id: &str, path: &str, activity: u8) -> AgentEvent {
    let raw = serde_json::json!({
        "activity_id": activity,
        "file": { "path": path },
    });
    AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as i64,
        class_uid: CLASS_FILE_ACTIVITY,
        process_guid: String::new(),
        parent_process_guid: String::new(),
        username: String::new(),
        conn_tuple: String::new(),
        raw_json: raw.to_string(),
        dropped_events: 0,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU64;
    use tokio::sync::mpsc;

    fn test_sink() -> (EventSink, mpsc::Receiver<AgentEvent>) {
        let (tx, rx) = mpsc::channel(16);
        (
            EventSink {
                tx,
                critical_tx: None,
                dropped: Arc::new(AtomicU64::new(0)),
                health: crate::health::Health::new(),
                generation: 0,
            },
            rx,
        )
    }

    fn temp_root(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("xdr_fswatch_win_{tag}_{}", std::process::id()))
    }

    fn build_record(next: u32, action: u32, name: &str) -> Vec<u8> {
        let wide: Vec<u16> = name.encode_utf16().collect();
        let mut b = Vec::new();
        b.extend_from_slice(&next.to_ne_bytes());
        b.extend_from_slice(&action.to_ne_bytes());
        b.extend_from_slice(&((wide.len() * 2) as u32).to_ne_bytes());
        for c in wide {
            b.extend_from_slice(&c.to_ne_bytes());
        }
        while b.len() % 8 != 0 {
            b.push(0);
        }
        b
    }

    #[test]
    fn max_depth_filter_bounds_nested_paths() {
        let flat = WatchPolicy {
            recursive: false,
            max_depth: 4,
        };
        assert!(within_max_depth("hosts", flat));
        assert!(!within_max_depth(r"sub\hosts", flat));

        let deep2 = WatchPolicy {
            recursive: true,
            max_depth: 2,
        };
        assert!(within_max_depth("hosts", deep2));
        assert!(within_max_depth(r"a\hosts", deep2));
        assert!(within_max_depth(r"a\b\hosts", deep2));
        assert!(!within_max_depth(r"a\b\c\hosts", deep2));
    }

    #[test]
    fn parse_records_single_and_chain() {
        let one = build_record(0, FILE_ACTION_ADDED, "evil.exe");
        let recs = parse_records(&one);
        assert_eq!(recs, vec![(FILE_ACTION_ADDED, "evil.exe".to_string())]);

        let mut second = build_record(0, FILE_ACTION_REMOVED, "gone.dll");
        let mut first = build_record(0, FILE_ACTION_MODIFIED, "hosts");
        let next = first.len() as u32;
        first[..4].copy_from_slice(&next.to_ne_bytes());
        first.append(&mut second);
        let recs = parse_records(&first);
        assert_eq!(
            recs,
            vec![
                (FILE_ACTION_MODIFIED, "hosts".to_string()),
                (FILE_ACTION_REMOVED, "gone.dll".to_string()),
            ]
        );
    }

    #[test]
    fn parse_records_drops_garbage() {
        let mut bad = build_record(0, FILE_ACTION_ADDED, "x");
        bad[8] = 0xff;
        bad[9] = 0xff;
        assert!(parse_records(&bad).is_empty());

        let rec = build_record(0, FILE_ACTION_ADDED, "evil.exe");
        assert!(parse_records(&rec[..16]).is_empty());
    }

    #[test]
    fn rdcw_activity_mapping() {
        assert_eq!(rdcw_activity(FILE_ACTION_ADDED), Some(1));
        assert_eq!(rdcw_activity(FILE_ACTION_RENAMED_NEW_NAME), Some(1));
        assert_eq!(rdcw_activity(FILE_ACTION_REMOVED), Some(4));
        assert_eq!(rdcw_activity(FILE_ACTION_RENAMED_OLD_NAME), Some(4));
        assert_eq!(rdcw_activity(FILE_ACTION_MODIFIED), Some(3));
        assert_eq!(rdcw_activity(0), None);
    }

    #[test]
    fn watch_reports_recursive_file_change() {
        let dir = temp_root("basic");
        let _ = std::fs::remove_dir_all(&dir);
        let sub = dir.join("nested");
        std::fs::create_dir_all(&sub).unwrap();
        let dir_s = dir.to_str().unwrap().to_string();

        let (sink, mut rx) = test_sink();
        let handle = open_dir(&dir_s).expect("临时目录应可监控");
        let d = dir_s.clone();
        let raw = handle as usize;
        let (done, finished) = std::sync::mpsc::channel();
        let policy = WatchPolicy {
            recursive: true,
            max_depth: 4,
        };
        let worker = std::thread::spawn(move || {
            watch_loop(
                raw as HANDLE,
                &d,
                "agent-t",
                &sink,
                policy,
                &Stop::default(),
            );
            let _ = done.send(());
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut index = 0;
        let ev = loop {
            std::fs::write(sub.join(format!("evil-{index}.txt")), b"x").unwrap();
            if let Ok(event) = rx.try_recv() {
                break event;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "未收到递归子目录文件事件"
            );
            index += 1;
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert_eq!(ev.class_uid, CLASS_FILE_ACTIVITY);
        let v: serde_json::Value = serde_json::from_str(&ev.raw_json).unwrap();
        let path = v["file"]["path"].as_str().unwrap();
        assert!(std::path::Path::new(path).starts_with(&sub));

        rx.close();
        finished
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("关闭后采集线程应退出");
        worker.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn idle_watch_stops_without_file_changes() {
        let dir = temp_root("idle");
        std::fs::create_dir_all(&dir).unwrap();
        let (sink, mut rx) = test_sink();
        let path = dir.to_str().unwrap().to_owned();
        let raw = open_dir(&path).unwrap() as usize;
        let (done, finished) = std::sync::mpsc::channel();
        let policy = WatchPolicy {
            recursive: true,
            max_depth: 4,
        };
        let worker = std::thread::spawn(move || {
            watch_loop(
                raw as HANDLE,
                &path,
                "agent-t",
                &sink,
                policy,
                &Stop::default(),
            );
            let _ = done.send(());
        });
        assert!(matches!(
            finished.recv_timeout(std::time::Duration::from_millis(100)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        rx.close();
        finished
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("空闲监控必须可以取消");
        worker.join().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_dirs_are_skipped() {
        assert!(open_dir(r"C:\nonexistent\xdr").is_none());
        assert!(
            spawn(
                "agent-t".to_string(),
                test_sink().0,
                &[r"C:\nonexistent\xdr".to_string()],
                true,
                4,
            )
            .is_err()
        );
    }
}
