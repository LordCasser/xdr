//! 远程命令执行器：编译期特性与运行期策略双重默认封锁（Defense-in-Depth）。
//!
//! 架构改进要点：
//! 1. 默认编译产物不包含任意 Shell/PowerShell 执行面（`arbitrary-exec` Cargo feature 默认关闭），
//!    收到 `CommandKind::Exec` 直接返回 `Status::Unsupported`，消除平台侧或密钥失陷时的全网 RCE 风险；
//! 2. 即使显式以 `--features arbitrary-exec` 构建，运行期仍默认关闭，必须由已签名配置显式下发
//!    `allowRemoteExec: true`（或本机环境变量 `XDR_ALLOW_EXEC=true`）才放行；
//! 3. Unix 采用独立进程组整组 `SIGKILL`，Windows 采用 Win32 Job Object
//!    （`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `TerminateJobObject`）整树强杀，彻底消除超时后孤儿后台子进程残留。

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

use super::Outcome;
#[cfg(feature = "arbitrary-exec")]
use super::Output;
use crate::pb::Command;
#[cfg(feature = "arbitrary-exec")]
use crate::pb::command_result::Status;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
/// 单条命令允许的最长执行时间（1 小时），防误传极大 timeout_ms 导致子进程永久挂起
const MAX_TIMEOUT: Duration = Duration::from_secs(3600);
/// stdout / stderr 各自的保留上限。超出部分照样读掉丢弃，否则刷屏的命令会写满管道卡住
const OUTPUT_LIMIT: usize = 64 * 1024;

static ALLOW_REMOTE_EXEC: AtomicBool = AtomicBool::new(false);

/// 由主控在启动与每次 `APPLY_CONFIG` 热更新时同步运行期 `allowRemoteExec` 开关。
pub fn set_allowed(allow: bool) {
    ALLOW_REMOTE_EXEC.store(allow, Ordering::SeqCst);
}

/// 运行期是否允许执行任意远程命令。
#[cfg_attr(not(feature = "arbitrary-exec"), allow(dead_code))]
pub fn is_allowed() -> bool {
    if ALLOW_REMOTE_EXEC.load(Ordering::SeqCst) {
        return true;
    }
    std::env::var("XDR_ALLOW_EXEC").is_ok_and(|v| v.eq_ignore_ascii_case("true") || v.trim() == "1")
}

#[cfg(not(feature = "arbitrary-exec"))]
pub async fn run(_cmd: &Command) -> Outcome {
    let _ = (timeout_of(0), read_capped::<&[u8]>);
    Outcome::unsupported(
        "当前构建未启用 arbitrary-exec 任意命令执行特性；请使用结构化响应与 FETCH_ARTIFACT 取件指令",
    )
}

#[cfg(feature = "arbitrary-exec")]
pub async fn run(cmd: &Command) -> Outcome {
    use std::process::Stdio;

    if !is_allowed() {
        return Outcome::failed("运行期策略未开启 allowRemoteExec，拒绝执行任意远程命令");
    }
    if cmd.cmd.is_empty() {
        return Outcome::failed("未指定命令");
    }
    let timeout = timeout_of(cmd.timeout_ms);

    let mut child = match shell(&cmd.cmd)
        // 采集端按它认出指令拉起的进程树（只认 agent 直接子进程上的这个变量，别的进程自己设没用）
        .env(crate::collector::COMMAND_ENV, &cmd.id)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return Outcome::failed(format!("启动失败: {e}")),
    };

    #[cfg(windows)]
    let job = win_job::bind(&child);

    // spawn 后立刻记下 pid（Unix 下即独立进程组号）：wait() 回收 sh 之后 child.id() 就成了 None，
    // 而 `cmd &` 留下的后台进程还占着输出管道，超时时只能靠进程组或 Windows Job Object 整树杀掉。
    let pgid = child.id();

    let (out, err) = (child.stdout.take(), child.stderr.take());
    let collected = tokio::time::timeout(timeout, async {
        tokio::join!(read_capped(out), read_capped(err), child.wait())
    })
    .await;

    let Ok(((stdout, out_cut), (stderr, err_cut), waited)) = collected else {
        #[cfg(windows)]
        kill_tree(&mut child, pgid, job.as_ref()).await;
        #[cfg(not(windows))]
        kill_tree(&mut child, pgid).await;
        return Outcome::failed(format!("超过 {:?} 未结束，已终止", timeout));
    };
    let code = match waited {
        Ok(status) => status.code().unwrap_or(-1), // 被信号终止没有退出码
        Err(e) => return Outcome::failed(format!("等待进程失败: {e}")),
    };
    Outcome {
        status: Status::Succeeded,
        detail: format!("退出码 {code}"),
        output: Output {
            exit_code: code,
            stdout,
            stderr,
            truncated: out_cut || err_cut,
        },
        artifact: None,
        applied_config_version: 0,
        applied_policy_version: 0,
        protection_mode: String::new(),
    }
}

/// 平台给 0 表示没指定，用默认超时；非零值封顶 MAX_TIMEOUT（1 小时）
fn timeout_of(ms: u32) -> Duration {
    match ms {
        0 => DEFAULT_TIMEOUT,
        ms => Duration::from_millis(ms.into()).min(MAX_TIMEOUT),
    }
}

/// 读完整个流，只保留前 OUTPUT_LIMIT 字节。
async fn read_capped<R: AsyncRead + Unpin>(stream: Option<R>) -> (String, bool) {
    let Some(mut stream) = stream else {
        return (String::new(), false);
    };
    let (mut kept, mut cut, mut buf) = (Vec::new(), false, [0u8; 8192]);
    while let Ok(n @ 1..) = stream.read(&mut buf).await {
        let room = OUTPUT_LIMIT - kept.len();
        kept.extend_from_slice(&buf[..n.min(room)]);
        cut |= n > room;
    }
    (String::from_utf8_lossy(&kept).into_owned(), cut)
}

#[cfg(all(unix, any(feature = "arbitrary-exec", test)))]
fn shell(line: &str) -> tokio::process::Command {
    let mut c = tokio::process::Command::new("sh");
    // 独立进程组，超时时整组杀掉，不留孤儿
    c.arg("-c").arg(line).process_group(0);
    c
}

#[cfg(all(windows, any(feature = "arbitrary-exec", test)))]
fn shell(line: &str) -> tokio::process::Command {
    let mut c = tokio::process::Command::new("powershell.exe");
    // 中文 Windows 控制台默认 GBK，强制 UTF-8 输出，否则回传的是乱码
    let script = format!("[Console]::OutputEncoding=[Text.Encoding]::UTF8; {line}");
    c.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
    c
}

#[cfg(all(windows, feature = "arbitrary-exec"))]
mod win_job {
    use tokio::process::Child;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };

    pub struct JobGuard(HANDLE);

    // SAFETY: Win32 Job Object 句柄是内核对象句柄，跨线程终止与关闭安全。
    unsafe impl Send for JobGuard {}
    unsafe impl Sync for JobGuard {}

    impl JobGuard {
        pub fn terminate(&self) {
            // SAFETY: self.0 为 CreateJobObjectW 创建的有效 Job 句柄。
            unsafe {
                TerminateJobObject(self.0, 1);
            }
        }
    }

    impl Drop for JobGuard {
        fn drop(&mut self) {
            // SAFETY: 独占有效句柄；配置了 KILL_ON_JOB_CLOSE，关闭时内核同步回收残余子进程。
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    pub fn bind(child: &Child) -> Option<JobGuard> {
        let proc_handle = child.raw_handle()? as HANDLE;
        // SAFETY: 匿名默认安全属性创建 Job Object，失败返回空句柄并在下方判空。
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            return None;
        }
        let guard = JobGuard(job);
        // SAFETY: POD 结构体全零初始化有效，仅开启 KILL_ON_JOB_CLOSE 限额标志。
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: info 指针与大小严格匹配 JobObjectExtendedLimitInformation。
        let ok_limit = unsafe {
            SetInformationJobObject(
                guard.0,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok_limit == 0 {
            return None;
        }
        // SAFETY: guard.0 与 proc_handle 均为有效内核句柄。
        let ok_assign = unsafe { AssignProcessToJobObject(guard.0, proc_handle) };
        if ok_assign == 0 {
            return None;
        }
        Some(guard)
    }
}

#[cfg(all(not(windows), feature = "arbitrary-exec"))]
async fn kill_tree(child: &mut tokio::process::Child, pgid: Option<u32>) {
    #[cfg(unix)]
    if let Some(pid) = pgid {
        // SAFETY: kill 只读取参数；负 pid 表示整个进程组
        unsafe { libc::kill(-(pid as i32), libc::SIGKILL) };
    }
    #[cfg(not(unix))]
    let _ = pgid;
    let _ = child.kill().await;
}

#[cfg(all(windows, feature = "arbitrary-exec"))]
async fn kill_tree(
    child: &mut tokio::process::Child,
    _pgid: Option<u32>,
    job: Option<&win_job::JobGuard>,
) {
    if let Some(j) = job {
        j.terminate();
    }
    let _ = child.kill().await;
}

#[cfg(all(test, feature = "arbitrary-exec"))]
pub(crate) fn test_gate_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pb::command_result::Status;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::ReadBuf;

    /// 按固定块大小吐数据、可选在末尾报错的读端，用来覆盖跨块截断与读错误
    struct Chunked {
        data: Vec<u8>,
        pos: usize,
        chunk: usize,
        fail_at_end: bool,
    }

    impl Chunked {
        fn new(data: Vec<u8>, chunk: usize) -> Self {
            Self {
                data,
                pos: 0,
                chunk,
                fail_at_end: false,
            }
        }
    }

    impl AsyncRead for Chunked {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.pos == self.data.len() && self.fail_at_end {
                return Poll::Ready(Err(io::Error::other("管道断了")));
            }
            let n = self
                .chunk
                .min(buf.remaining())
                .min(self.data.len() - self.pos);
            let start = self.pos;
            buf.put_slice(&self.data[start..start + n]);
            self.pos += n;
            Poll::Ready(Ok(()))
        }
    }

    fn exec_cmd(line: &str) -> Command {
        Command {
            id: "cmd-exec-1".to_string(),
            cmd: line.to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn zero_timeout_falls_back_to_default_and_caps_at_max() {
        assert_eq!(timeout_of(0), DEFAULT_TIMEOUT);
        assert_eq!(timeout_of(1), Duration::from_millis(1));
        assert_eq!(timeout_of(1500), Duration::from_millis(1500));
        assert_eq!(timeout_of(3_600_000), MAX_TIMEOUT);
        assert_eq!(timeout_of(3_600_001), MAX_TIMEOUT);
        assert_eq!(timeout_of(u32::MAX), MAX_TIMEOUT);
    }

    #[tokio::test]
    async fn missing_stream_is_empty() {
        let none: Option<&[u8]> = None;
        assert_eq!(read_capped(none).await, (String::new(), false));
    }

    #[tokio::test]
    async fn empty_stream_is_not_truncated() {
        assert_eq!(read_capped(Some(&b""[..])).await, (String::new(), false));
    }

    #[tokio::test]
    async fn exactly_at_limit_is_not_truncated() {
        let data = vec![b'a'; OUTPUT_LIMIT];
        let (kept, cut) = read_capped(Some(&data[..])).await;
        assert_eq!(kept.len(), OUTPUT_LIMIT);
        assert!(!cut);
    }

    #[tokio::test]
    async fn one_byte_over_limit_is_truncated() {
        let data = vec![b'a'; OUTPUT_LIMIT + 1];
        let (kept, cut) = read_capped(Some(&data[..])).await;
        assert_eq!(kept.len(), OUTPUT_LIMIT);
        assert!(cut);
    }

    #[tokio::test]
    async fn limit_falling_inside_a_chunk_keeps_prefix() {
        let data: Vec<u8> = (0..OUTPUT_LIMIT * 2)
            .map(|i| b'a' + (i % 26) as u8)
            .collect();
        let (kept, cut) = read_capped(Some(Chunked::new(data.clone(), 5000))).await;
        assert!(cut);
        assert_eq!(kept.as_bytes(), &data[..OUTPUT_LIMIT]);
    }

    #[tokio::test]
    async fn read_error_keeps_what_was_read() {
        let mut r = Chunked::new(b"partial".to_vec(), 3);
        r.fail_at_end = true;
        assert_eq!(read_capped(Some(r)).await, ("partial".to_string(), false));
    }

    #[tokio::test]
    async fn invalid_utf8_is_replaced() {
        let (kept, cut) = read_capped(Some(&b"ok\xff\xfe"[..])).await;
        assert_eq!(kept, "ok\u{fffd}\u{fffd}");
        assert!(!cut);
    }

    #[tokio::test]
    async fn truncation_may_split_a_multibyte_char() {
        let mut data = vec![b'a'; OUTPUT_LIMIT - 1];
        data.extend_from_slice("中".as_bytes());
        let (kept, cut) = read_capped(Some(&data[..])).await;
        assert!(cut);
        assert!(kept.ends_with('\u{fffd}'));
        assert_eq!(kept.len(), OUTPUT_LIMIT - 1 + '\u{fffd}'.len_utf8());
    }

    #[cfg(unix)]
    #[test]
    fn unix_shell_is_sh_c() {
        let c = shell("echo 'a b' | wc -c");
        let std = c.as_std();
        assert_eq!(std.get_program(), "sh");
        let args: Vec<_> = std.get_args().collect();
        assert_eq!(args, ["-c", "echo 'a b' | wc -c"]);
    }

    #[cfg(windows)]
    #[test]
    fn windows_shell_forces_utf8_powershell() {
        let c = shell("Get-Date");
        let std = c.as_std();
        assert_eq!(std.get_program(), "powershell.exe");
        let args: Vec<_> = std.get_args().collect();
        assert_eq!(
            args,
            [
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-Date",
            ]
        );
    }

    #[cfg(not(feature = "arbitrary-exec"))]
    #[tokio::test]
    async fn default_build_rejects_arbitrary_exec_as_unsupported() {
        set_allowed(true);
        let r = run(&exec_cmd("echo should-not-run")).await;
        set_allowed(false);
        assert_eq!(r.status, Status::Unsupported);
        assert!(r.detail.contains("arbitrary-exec"));
    }

    #[cfg(feature = "arbitrary-exec")]
    #[tokio::test]
    async fn runtime_gate_blocks_when_disabled() {
        let _guard = test_gate_lock().lock().await;
        set_allowed(false);
        let r = run(&exec_cmd("echo blocked")).await;
        assert_eq!(r.status, Status::Failed);
        assert!(r.detail.contains("allowRemoteExec"));
    }

    #[cfg(all(unix, feature = "arbitrary-exec"))]
    #[tokio::test]
    async fn child_sees_command_marker_env_and_stdin_closed() {
        let _guard = test_gate_lock().lock().await;
        set_allowed(true);
        let line = format!("printf %s \"${}\"", crate::collector::COMMAND_ENV);
        let r = run(&exec_cmd(&line)).await;
        assert_eq!(r.status, Status::Succeeded);
        assert_eq!(r.output.stdout, "cmd-exec-1");

        let mut c = exec_cmd("cat; echo done");
        c.timeout_ms = 5000;
        let r2 = run(&c).await;
        set_allowed(false);
        assert_eq!(r2.status, Status::Succeeded);
        assert_eq!(r2.output.stdout, "done\n");
    }

    #[cfg(all(unix, feature = "arbitrary-exec"))]
    #[tokio::test]
    async fn killed_by_signal_and_stderr_truncation() {
        let _guard = test_gate_lock().lock().await;
        set_allowed(true);
        let r = run(&exec_cmd("kill -KILL $$")).await;
        assert_eq!(r.status, Status::Succeeded);
        assert_eq!(r.output.exit_code, -1);
        assert_eq!(r.detail, "退出码 -1");

        let r2 = run(&exec_cmd("head -c 70000 /dev/zero >&2")).await;
        set_allowed(false);
        assert_eq!(r2.output.stdout, "");
        assert_eq!(r2.output.stderr.len(), OUTPUT_LIMIT);
        assert!(r2.output.truncated);
    }

    #[cfg(all(target_os = "linux", feature = "arbitrary-exec"))]
    async fn assert_killed(dir: &std::path::Path, pid_file: &std::path::Path) {
        let pid = std::fs::read_to_string(pid_file).unwrap();
        let stat = format!("/proc/{}/stat", pid.trim());
        let running = || {
            std::fs::read_to_string(&stat)
                .map(|s| {
                    !s.rsplit(')')
                        .next()
                        .unwrap_or("")
                        .trim_start()
                        .starts_with('Z')
                })
                .unwrap_or(false)
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while running() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let alive = running();
        let _ = std::fs::remove_dir_all(dir);
        assert!(!alive, "后台子进程没有随进程组被杀");
    }

    #[cfg(all(target_os = "linux", feature = "arbitrary-exec"))]
    #[tokio::test]
    async fn timeout_kills_background_children_too() {
        let _guard = test_gate_lock().lock().await;
        set_allowed(true);
        let dir = std::env::temp_dir().join(format!("xdr-exec-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("bg.pid");
        let mut c = exec_cmd(&format!(
            "sleep 30 & echo $! > {}; wait",
            pid_file.display()
        ));
        c.timeout_ms = 300;
        let r = run(&c).await;
        set_allowed(false);
        assert_eq!(r.status, Status::Failed);
        assert!(r.detail.contains("已终止"));
        assert_killed(&dir, &pid_file).await;
    }
}
