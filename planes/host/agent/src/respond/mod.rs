//! 响应与取证执行器：接收 server 下发的已签名指令并执行。
//!
//! 铁律：
//! 1. 隔离主机必须放行 server 控制通道，否则解除隔离的指令再也送不进来；
//! 2. 所有指令均须通过 CNCF DSSE v1 Ed25519 固定公钥验签（见 `xdr_proto::dsse` 与 `xdr_proto::trust`）；
//! 3. `Exec` 任意远程命令受编译期 `arbitrary-exec` 特性与运行期 `allowRemoteExec` 双重默认封锁；
//! 4. `FetchArtifact` 走预签名对象存储带外定长流式上传，仅通过指令结果回传 `ArtifactReceipt` 元数据；
//! 5. `ApplyPolicy` 须经由主控会话 `PolicyController` 执行单调版本与防自锁静态编译校验。

use crate::pb::{ArtifactReceipt, Command, CommandKind, CommandResult, command_result::Status};

// 跨平台与通用应急响应器（common/）
#[path = "common/account.rs"]
mod account;
#[path = "common/artifact.rs"]
pub mod artifact;
#[path = "common/container.rs"]
mod container;
#[path = "common/exec.rs"]
pub mod exec;
#[path = "common/execblock.rs"]
mod execblock;
#[path = "common/netblock.rs"]
pub mod netblock;
#[path = "common/process.rs"]
mod process;
#[path = "common/quarantine.rs"]
mod quarantine;
#[path = "common/uninstall.rs"]
pub mod uninstall;

// 平台专属执行器（linux/、windows/）
#[cfg(all(target_os = "linux", feature = "execblock"))]
#[path = "linux/execblock_linux.rs"]
pub(crate) mod execblock_linux;

#[cfg(target_os = "linux")]
#[path = "linux/isolate_linux.rs"]
mod isolate;

#[cfg(target_os = "windows")]
#[path = "windows/isolate_windows.rs"]
mod isolate;

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
#[path = "common/isolate_unsupported.rs"]
mod isolate;

/// 执行结果：成功与否、说明文本、可选命令输出、可选取件回执以及热配置/内核策略生效版本。
pub struct Outcome {
    pub status: Status,
    pub detail: String,
    pub output: Output,
    pub artifact: Option<ArtifactReceipt>,
    pub applied_config_version: u64,
    pub applied_policy_version: u64,
    pub protection_mode: String,
}

#[derive(Default)]
pub struct Output {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

impl Outcome {
    pub(crate) fn ok(detail: impl Into<String>) -> Self {
        Self {
            status: Status::Succeeded,
            detail: detail.into(),
            output: Output::default(),
            artifact: None,
            applied_config_version: 0,
            applied_policy_version: 0,
            protection_mode: String::new(),
        }
    }
    pub(crate) fn failed(detail: impl Into<String>) -> Self {
        Self {
            status: Status::Failed,
            detail: detail.into(),
            output: Output::default(),
            artifact: None,
            applied_config_version: 0,
            applied_policy_version: 0,
            protection_mode: String::new(),
        }
    }
    pub(crate) fn unsupported(detail: impl Into<String>) -> Self {
        Self {
            status: Status::Unsupported,
            detail: detail.into(),
            output: Output::default(),
            artifact: None,
            applied_config_version: 0,
            applied_policy_version: 0,
            protection_mode: String::new(),
        }
    }
}

/// Windows 上的处置动作（防火墙规则、本地账号）走 PowerShell cmdlet：输出不随系统语言变，比解析 netsh 可靠。
/// 调用方负责先校验拼进脚本的参数字符集
#[cfg(target_os = "windows")]
pub(crate) fn powershell(script: &str) -> Result<String, String> {
    let out = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("$ErrorActionPreference='Stop'; {script}"),
        ])
        .output()
        .map_err(|e| format!("无法执行 PowerShell: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// 查询本机主机隔离精确状态：`Some(true)` 已隔离、`Some(false)` 未隔离、`None` 瞬时查询失败或超时（未知）。
pub fn host_isolation_state() -> Option<bool> {
    isolate::active_state()
}

/// 本机当前是否处于主机隔离（查的是内核里的规则本身，不是内存里的记录：agent 重启后照样说得准）
#[cfg_attr(not(test), allow(dead_code))]
pub fn host_isolated() -> bool {
    isolate::active()
}

/// 开机后恢复主机隔离：Linux 的 nft 表重启即丢；Windows 防火墙规则本身持久，无需恢复。agent 启动时调用一次
pub fn restore_isolation() {
    #[cfg(target_os = "linux")]
    if let Some(msg) = isolate::restore() {
        eprintln!("{msg}");
    }
}

pub async fn execute(agent_id: &str, cmd: &Command) -> CommandResult {
    let outcome = match cmd.kind() {
        CommandKind::KillProcess => process::kill(cmd),
        CommandKind::IsolateHost => {
            let c = cmd.clone();
            tokio::task::spawn_blocking(move || isolate::isolate(&c))
                .await
                .unwrap_or_else(|e| Outcome::failed(format!("隔离任务异常退出: {e}")))
        }
        CommandKind::UnisolateHost => {
            let c = cmd.clone();
            tokio::task::spawn_blocking(move || isolate::unisolate(&c))
                .await
                .unwrap_or_else(|e| Outcome::failed(format!("解除隔离任务异常退出: {e}")))
        }
        CommandKind::Exec => exec::run(cmd).await,
        CommandKind::BlockNetwork => {
            let c = cmd.clone();
            tokio::task::spawn_blocking(move || netblock::block(&c))
                .await
                .unwrap_or_else(|e| Outcome::failed(format!("网络封锁任务异常退出: {e}")))
        }
        CommandKind::UnblockNetwork => {
            let c = cmd.clone();
            tokio::task::spawn_blocking(move || netblock::unblock(&c))
                .await
                .unwrap_or_else(|e| Outcome::failed(format!("解除网络封锁任务异常退出: {e}")))
        }
        CommandKind::QuarantineFile => quarantine::quarantine(cmd),
        CommandKind::RestoreFile => quarantine::restore(cmd),
        CommandKind::DisableAccount => account::disable(cmd),
        CommandKind::EnableAccount => account::enable(cmd),
        CommandKind::IsolateContainer => container::isolate(cmd),
        CommandKind::UnisolateContainer => container::unisolate(cmd),
        CommandKind::BlockExecution => execblock::block(cmd),
        CommandKind::UnblockExecution => execblock::unblock(cmd),
        CommandKind::UninstallAgent => {
            let c = cmd.clone();
            tokio::task::spawn_blocking(move || uninstall::uninstall(&c))
                .await
                .unwrap_or_else(|e| Outcome::failed(format!("卸载任务异常退出: {e}")))
        }
        CommandKind::FetchArtifact => {
            let (mut out, receipt) = artifact::fetch(cmd).await;
            out.artifact = receipt;
            out
        }
        CommandKind::ApplyConfig => Outcome::failed("APPLY_CONFIG 须经由主控会话热配置控制器执行"),
        CommandKind::ApplyPolicy => {
            Outcome::failed("APPLY_POLICY 须经由主控会话内核策略控制器执行")
        }
        CommandKind::RotateTrust => Outcome::failed("ROTATE_TRUST 须经由主控会话信任状态机执行"),
        CommandKind::ApplyAppPolicy | CommandKind::SetWorkloadIsolation => Outcome::unsupported(
            "应用层策略与工作负载熔断由独立 planes/app RASP 运行时承接，主机守护进程不执行该指令",
        ),
        CommandKind::ApplyNetworkPolicy => Outcome::unsupported(
            "网络层安全策略由独立 planes/network 探针承接，主机守护进程不执行该指令",
        ),
        CommandKind::Unspecified => Outcome::failed("未指定动作"),
    };

    into_result(agent_id, &cmd.id, outcome)
}

pub(crate) fn into_result(agent_id: &str, command_id: &str, outcome: Outcome) -> CommandResult {
    CommandResult {
        agent_id: agent_id.to_string(),
        command_id: command_id.to_string(),
        status: outcome.status as i32,
        detail: outcome.detail,
        exit_code: outcome.output.exit_code,
        stdout: outcome.output.stdout,
        stderr: outcome.output.stderr,
        truncated: outcome.output.truncated,
        artifact: outcome.artifact,
        applied_config_version: outcome.applied_config_version,
        applied_policy_version: outcome.applied_policy_version,
        protection_mode: outcome.protection_mode,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pb::{
        ArtifactRequest, ArtifactSourceKind, Command, CommandKind, command_result::Status,
    };

    fn cmd(kind: CommandKind) -> Command {
        Command {
            id: "cmd-1".to_string(),
            kind: kind as i32,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn unspecified_action_fails() {
        let r = execute("agent-1", &cmd(CommandKind::Unspecified)).await;
        assert_eq!(r.agent_id, "agent-1");
        assert_eq!(r.command_id, "cmd-1");
        assert_eq!(r.status, Status::Failed as i32);
        assert!(r.detail.contains("未指定动作"));
    }

    #[tokio::test]
    async fn app_layer_commands_return_unsupported_on_host_agent() {
        for kind in [
            CommandKind::ApplyAppPolicy,
            CommandKind::SetWorkloadIsolation,
        ] {
            let r = execute("agent-1", &cmd(kind)).await;
            assert_eq!(r.status, Status::Unsupported as i32, "{}", r.detail);
            assert!(r.detail.contains("planes/app"), "{}", r.detail);
        }
    }

    #[tokio::test]
    async fn network_layer_commands_and_artifacts_return_unsupported_on_host_agent() {
        let r = execute("agent-1", &cmd(CommandKind::ApplyNetworkPolicy)).await;
        assert_eq!(r.status, Status::Unsupported as i32, "{}", r.detail);
        assert!(r.detail.contains("planes/network"), "{}", r.detail);

        for source_kind in [
            ArtifactSourceKind::NetworkPcap,
            ArtifactSourceKind::NetworkExtractedFile,
        ] {
            let mut c = cmd(CommandKind::FetchArtifact);
            c.artifact = Some(ArtifactRequest {
                source_kind: source_kind as i32,
                artifact_id: "net-artifact-001".into(),
                ..Default::default()
            });
            let res = execute("agent-1", &c).await;
            assert_eq!(res.status, Status::Unsupported as i32, "{}", res.detail);
            assert!(res.detail.contains("planes/network"), "{}", res.detail);
            assert!(res.artifact.is_none());
        }
    }

    #[tokio::test]
    async fn kill_without_pid_fails() {
        let r = execute("agent-1", &cmd(CommandKind::KillProcess)).await;
        assert_eq!(r.status, Status::Failed as i32);
        assert!(r.detail.contains("未指定 pid"));
    }

    #[tokio::test]
    async fn kill_missing_pid_fails() {
        let mut c = cmd(CommandKind::KillProcess);
        c.pid = 999_999_999;
        let r = execute("agent-1", &c).await;
        assert_eq!(r.status, Status::Failed as i32);
        assert!(r.detail.contains("不存在"));
    }

    #[tokio::test]
    async fn fetch_artifact_routes_and_populates_receipt_on_dedup() {
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let dir = base.join(format!("xdr-resp-art-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("payload.bin");
        std::fs::write(&file, b"xdr-sample").unwrap();
        let mut c = cmd(CommandKind::FetchArtifact);
        c.artifact = Some(ArtifactRequest {
            source_kind: ArtifactSourceKind::FilePath as i32,
            path: file.to_string_lossy().into_owned(),
            ..Default::default()
        });
        let r = execute("agent-1", &c).await;
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(r.status, Status::Succeeded as i32, "{}", r.detail);
        let receipt = r.artifact.expect("应填充 ArtifactReceipt");
        assert_eq!(receipt.raw_bytes, b"xdr-sample".len() as u64);
        assert!(receipt.deduplicated);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn isolate_without_allowlist_refused() {
        let r = execute("agent-1", &cmd(CommandKind::IsolateHost)).await;
        assert_eq!(r.status, Status::Failed as i32);
        assert!(r.detail.contains("拒绝"));
        assert!(r.detail.contains("放行"));
    }

    fn exec_cmd(line: &str) -> Command {
        let mut c = cmd(CommandKind::Exec);
        c.cmd = line.to_string();
        c
    }

    #[cfg(not(feature = "arbitrary-exec"))]
    #[tokio::test]
    async fn exec_is_unsupported_by_default() {
        let r = execute("agent-1", &exec_cmd("echo blocked")).await;
        assert_eq!(r.status, Status::Unsupported as i32);
    }

    #[cfg(feature = "arbitrary-exec")]
    #[tokio::test]
    async fn exec_without_cmd_fails_when_allowed() {
        let _guard = exec::test_gate_lock().lock().await;
        exec::set_allowed(true);
        let r = execute("agent-1", &exec_cmd("")).await;
        exec::set_allowed(false);
        assert_eq!(r.status, Status::Failed as i32);
        assert!(r.detail.contains("未指定命令"));
    }

    #[cfg(all(unix, feature = "arbitrary-exec"))]
    #[tokio::test]
    async fn exec_captures_output_truncates_and_times_out() {
        let _guard = exec::test_gate_lock().lock().await;
        exec::set_allowed(true);

        let r = execute("agent-1", &exec_cmd("echo out; echo err >&2; exit 3")).await;
        assert_eq!(r.status, Status::Succeeded as i32);
        assert_eq!(r.exit_code, 3);
        assert_eq!(r.stdout, "out\n");
        assert_eq!(r.stderr, "err\n");
        assert!(!r.truncated);

        let r2 = execute("agent-1", &exec_cmd("head -c 200000 /dev/zero")).await;
        assert_eq!(r2.exit_code, 0);
        assert_eq!(r2.stdout.len(), 64 * 1024);
        assert!(r2.truncated);

        let mut c = exec_cmd("sleep 30 & sleep 30");
        c.timeout_ms = 200;
        let started = std::time::Instant::now();
        let r3 = execute("agent-1", &c).await;
        exec::set_allowed(false);
        assert_eq!(r3.status, Status::Failed as i32);
        assert!(r3.detail.contains("已终止"));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }
}
