//! OASIS OpenC2 安全扩展指令/回执模型与极简 HTTPS-JSON 控制面 DTO。
//!
//! 覆盖全部 `CommandKind` 响应与治理动作，内置高危动作防事故硬前置校验：
//! - `stop/process` 必须携带 `pid > 0` 与非空 `xdr_process_guid`（防 PID 复用误杀）；
//! - `contain/device` 必须携带非空 `xdr_allow_endpoints`（防主机隔离锁死控制信道）；
//! - `copy/xdr_artifact` 按源类别强制核验路径/进程/容器定位标识；
//! - `update/xdr_trust` 必须携带 `application/vnd.xdr.trust-rotation.v1+json` DSSE 信封。

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::dsse::{self, DsseDoc};
use crate::pb;

/// OASIS OpenC2 标准动作动词
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OpenC2Action {
    Stop,
    Start,
    Contain,
    Allow,
    Deny,
    Update,
    Set,
    Copy,
    Delete,
    Restore,
}

/// OpenC2 取件源类别（与 `pb::ArtifactSourceKind` 一一对应）
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OpenC2ArtifactSourceKind {
    FilePath,
    ProcessExecutable,
    ContainerFile,
    RuntimeClassDump,
    NetworkPcap,
    NetworkExtractedFile,
}

/// OpenC2 带外预签名取件目标规格
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OpenC2ArtifactSpec {
    pub source_kind: OpenC2ArtifactSourceKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub pid: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub process_guid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub container_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub artifact_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub upload_url: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub upload_headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub max_bytes: u64,
    #[serde(default)]
    pub compress_gzip: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expected_sha256: String,
}

/// OASIS OpenC2 目标定义（外部标签 JSON，如 `{"process":{"pid":123,"xdr_process_guid":"..."}}`）
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OpenC2Target {
    Process {
        pid: u32,
        #[serde(default)]
        xdr_process_guid: String,
    },
    Device {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        xdr_allow_endpoints: Vec<String>,
    },
    XdrShellCommand {
        cmd: String,
        #[serde(default)]
        timeout_ms: u32,
    },
    XdrNetwork {
        target: String,
    },
    File {
        path: String,
    },
    UserAccount {
        account: String,
    },
    XdrContainer {
        container_id: String,
    },
    XdrExecution {
        target: String,
    },
    XdrAgent {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        target: String,
    },
    XdrArtifact(OpenC2ArtifactSpec),
    XdrConfig {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        config_json: String,
        #[serde(default)]
        config_version: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bundle_dsse: Option<DsseDoc>,
    },
    XdrPolicy {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        policy_json: String,
        #[serde(default)]
        policy_version: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bundle_dsse: Option<DsseDoc>,
    },
    XdrTrust {
        rotation_dsse: DsseDoc,
    },
    XdrAppPolicy {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        policy_json: String,
        #[serde(default)]
        policy_version: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bundle_dsse: Option<DsseDoc>,
    },
    XdrWorkload {
        #[serde(default)]
        isolated: bool,
    },
    XdrNetworkPolicy {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        policy_json: String,
        #[serde(default)]
        policy_version: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bundle_dsse: Option<DsseDoc>,
    },
}

/// 封装于 `application/vnd.xdr.openc2-command.v1+json` DSSE 信封内的签名指令载荷
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OpenC2CommandEnvelope {
    pub command_id: String,
    pub target_agent_id: String,
    pub issued_unix: i64,
    pub expires_unix: i64,
    pub key_epoch: u64,
    pub action: OpenC2Action,
    pub target: OpenC2Target,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub args: BTreeMap<String, serde_json::Value>,
}

/// 按需取件允许的最大原始字节硬上限（4 GiB）
const MAX_ARTIFACT_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// 禁止在 `upload_headers` 中伪造或覆盖的 HTTP 帧控/路由请求头（小写匹配）
const FORBIDDEN_UPLOAD_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "te",
    "upgrade",
];

impl OpenC2CommandEnvelope {
    /// 执行 OpenC2 端侧防事故硬前置安全校验（在任何系统动作执行前调用）。
    pub fn validate_safety(&self) -> Result<(), String> {
        validate_command_id(&self.command_id)?;
        match (self.action, &self.target) {
            (
                OpenC2Action::Stop,
                OpenC2Target::Process {
                    pid,
                    xdr_process_guid,
                },
            ) => {
                if *pid == 0 {
                    return Err("OpenC2 stop/process 缺少合法 pid（必须大于 0）".into());
                }
                if xdr_process_guid.trim().is_empty() {
                    return Err(
                        "OpenC2 stop/process 缺少防 PID 复用必需参数 xdr_process_guid".into(),
                    );
                }
                Ok(())
            }
            (
                OpenC2Action::Contain,
                OpenC2Target::Device {
                    xdr_allow_endpoints,
                },
            ) => {
                if xdr_allow_endpoints.is_empty() {
                    return Err(
                        "OpenC2 contain/device 缺少非空防自锁放行地址 xdr_allow_endpoints".into(),
                    );
                }
                validate_allow_endpoints(xdr_allow_endpoints)?;
                Ok(())
            }
            (
                OpenC2Action::Allow,
                OpenC2Target::Device {
                    xdr_allow_endpoints,
                },
            ) => {
                if !xdr_allow_endpoints.is_empty() {
                    validate_allow_endpoints(xdr_allow_endpoints)?;
                }
                Ok(())
            }
            (OpenC2Action::Start, OpenC2Target::XdrShellCommand { cmd, .. }) => {
                if cmd.trim().is_empty() {
                    return Err("OpenC2 start/xdr_shell_command 缺少命令内容".into());
                }
                Ok(())
            }
            (OpenC2Action::Deny | OpenC2Action::Allow, OpenC2Target::XdrNetwork { target }) => {
                require_non_empty(target, "OpenC2 network 目标不能为空")
            }
            (OpenC2Action::Contain | OpenC2Action::Restore, OpenC2Target::File { path }) => {
                require_non_empty(path, "OpenC2 file 路径不能为空")
            }
            (OpenC2Action::Deny | OpenC2Action::Allow, OpenC2Target::UserAccount { account }) => {
                require_non_empty(account, "OpenC2 user_account 账号名不能为空")
            }
            (
                OpenC2Action::Contain | OpenC2Action::Allow,
                OpenC2Target::XdrContainer { container_id },
            ) => require_non_empty(container_id, "OpenC2 xdr_container 容器标识不能为空"),
            (OpenC2Action::Deny | OpenC2Action::Allow, OpenC2Target::XdrExecution { target }) => {
                require_non_empty(target, "OpenC2 xdr_execution 目标不能为空")
            }
            (OpenC2Action::Delete, OpenC2Target::XdrAgent { .. }) => Ok(()),
            (OpenC2Action::Copy, OpenC2Target::XdrArtifact(spec)) => validate_artifact_spec(spec),
            (
                OpenC2Action::Update | OpenC2Action::Set,
                OpenC2Target::XdrConfig {
                    config_json,
                    config_version,
                    bundle_dsse,
                },
            ) => validate_policy_or_config_target(
                "xdr_config",
                config_json,
                *config_version,
                bundle_dsse.as_ref(),
            ),
            (
                OpenC2Action::Update | OpenC2Action::Set,
                OpenC2Target::XdrPolicy {
                    policy_json,
                    policy_version,
                    bundle_dsse,
                },
            ) => validate_policy_or_config_target(
                "xdr_policy",
                policy_json,
                *policy_version,
                bundle_dsse.as_ref(),
            ),
            (OpenC2Action::Update, OpenC2Target::XdrTrust { rotation_dsse }) => {
                if rotation_dsse.payload_type != dsse::PAYLOAD_TYPE_TRUST_ROTATION {
                    return Err(format!(
                        "OpenC2 update/xdr_trust 载荷类型无效：{:?}",
                        rotation_dsse.payload_type
                    ));
                }
                if rotation_dsse.signatures.is_empty() {
                    return Err("OpenC2 update/xdr_trust 缺少签名".into());
                }
                if rotation_dsse.signatures.len() > dsse::MAX_DSSE_SIGNATURES {
                    return Err(format!(
                        "OpenC2 update/xdr_trust 签名数量 {} 超过上限 {}",
                        rotation_dsse.signatures.len(),
                        dsse::MAX_DSSE_SIGNATURES
                    ));
                }
                Ok(())
            }
            (
                OpenC2Action::Update | OpenC2Action::Set,
                OpenC2Target::XdrAppPolicy {
                    policy_json,
                    policy_version,
                    bundle_dsse,
                },
            ) => validate_policy_or_config_target(
                "xdr_app_policy",
                policy_json,
                *policy_version,
                bundle_dsse.as_ref(),
            ),
            (
                OpenC2Action::Contain | OpenC2Action::Allow | OpenC2Action::Set,
                OpenC2Target::XdrWorkload { .. },
            ) => Ok(()),
            (
                OpenC2Action::Update | OpenC2Action::Set,
                OpenC2Target::XdrNetworkPolicy {
                    policy_json,
                    policy_version,
                    bundle_dsse,
                },
            ) => validate_policy_or_config_target(
                "xdr_network_policy",
                policy_json,
                *policy_version,
                bundle_dsse.as_ref(),
            ),
            (action, target) => Err(format!(
                "不支持的 OpenC2 动作与目标组合：{action:?} / {}",
                target.kind_name()
            )),
        }
    }

    /// 无损转换为端侧内部执行使用的 `pb::Command`。
    pub fn to_pb_command(&self) -> Result<pb::Command, String> {
        let mut cmd = pb::Command {
            id: self.command_id.clone(),
            ..Default::default()
        };
        match (self.action, &self.target) {
            (
                OpenC2Action::Stop,
                OpenC2Target::Process {
                    pid,
                    xdr_process_guid,
                },
            ) => {
                cmd.kind = pb::CommandKind::KillProcess as i32;
                cmd.pid = *pid;
                cmd.process_guid = xdr_process_guid.clone();
            }
            (
                OpenC2Action::Contain,
                OpenC2Target::Device {
                    xdr_allow_endpoints,
                },
            ) => {
                cmd.kind = pb::CommandKind::IsolateHost as i32;
                cmd.allow_endpoints = xdr_allow_endpoints.clone();
            }
            (
                OpenC2Action::Allow,
                OpenC2Target::Device {
                    xdr_allow_endpoints,
                },
            ) => {
                cmd.kind = pb::CommandKind::UnisolateHost as i32;
                cmd.allow_endpoints = xdr_allow_endpoints.clone();
            }
            (
                OpenC2Action::Start,
                OpenC2Target::XdrShellCommand {
                    cmd: shell,
                    timeout_ms,
                },
            ) => {
                cmd.kind = pb::CommandKind::Exec as i32;
                cmd.cmd = shell.clone();
                cmd.timeout_ms = *timeout_ms;
            }
            (OpenC2Action::Deny, OpenC2Target::XdrNetwork { target }) => {
                cmd.kind = pb::CommandKind::BlockNetwork as i32;
                cmd.target = target.clone();
            }
            (OpenC2Action::Allow, OpenC2Target::XdrNetwork { target }) => {
                cmd.kind = pb::CommandKind::UnblockNetwork as i32;
                cmd.target = target.clone();
            }
            (OpenC2Action::Contain, OpenC2Target::File { path }) => {
                cmd.kind = pb::CommandKind::QuarantineFile as i32;
                cmd.target = path.clone();
            }
            (OpenC2Action::Restore, OpenC2Target::File { path }) => {
                cmd.kind = pb::CommandKind::RestoreFile as i32;
                cmd.target = path.clone();
            }
            (OpenC2Action::Deny, OpenC2Target::UserAccount { account }) => {
                cmd.kind = pb::CommandKind::DisableAccount as i32;
                cmd.target = account.clone();
            }
            (OpenC2Action::Allow, OpenC2Target::UserAccount { account }) => {
                cmd.kind = pb::CommandKind::EnableAccount as i32;
                cmd.target = account.clone();
            }
            (OpenC2Action::Contain, OpenC2Target::XdrContainer { container_id }) => {
                cmd.kind = pb::CommandKind::IsolateContainer as i32;
                cmd.target = container_id.clone();
            }
            (OpenC2Action::Allow, OpenC2Target::XdrContainer { container_id }) => {
                cmd.kind = pb::CommandKind::UnisolateContainer as i32;
                cmd.target = container_id.clone();
            }
            (OpenC2Action::Deny, OpenC2Target::XdrExecution { target }) => {
                cmd.kind = pb::CommandKind::BlockExecution as i32;
                cmd.target = target.clone();
            }
            (OpenC2Action::Allow, OpenC2Target::XdrExecution { target }) => {
                cmd.kind = pb::CommandKind::UnblockExecution as i32;
                cmd.target = target.clone();
            }
            (OpenC2Action::Delete, OpenC2Target::XdrAgent { target }) => {
                cmd.kind = pb::CommandKind::UninstallAgent as i32;
                cmd.target = target.clone();
            }
            (OpenC2Action::Copy, OpenC2Target::XdrArtifact(spec)) => {
                cmd.kind = pb::CommandKind::FetchArtifact as i32;
                let source_kind = match spec.source_kind {
                    OpenC2ArtifactSourceKind::FilePath => pb::ArtifactSourceKind::FilePath as i32,
                    OpenC2ArtifactSourceKind::ProcessExecutable => {
                        pb::ArtifactSourceKind::ProcessExecutable as i32
                    }
                    OpenC2ArtifactSourceKind::ContainerFile => {
                        pb::ArtifactSourceKind::ContainerFile as i32
                    }
                    OpenC2ArtifactSourceKind::RuntimeClassDump => {
                        pb::ArtifactSourceKind::RuntimeClassDump as i32
                    }
                    OpenC2ArtifactSourceKind::NetworkPcap => {
                        pb::ArtifactSourceKind::NetworkPcap as i32
                    }
                    OpenC2ArtifactSourceKind::NetworkExtractedFile => {
                        pb::ArtifactSourceKind::NetworkExtractedFile as i32
                    }
                };
                cmd.artifact = Some(pb::ArtifactRequest {
                    source_kind,
                    path: spec.path.clone(),
                    pid: spec.pid,
                    process_guid: spec.process_guid.clone(),
                    container_id: spec.container_id.clone(),
                    artifact_id: spec.artifact_id.clone(),
                    upload_url: spec.upload_url.clone(),
                    upload_headers: spec
                        .upload_headers
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect::<HashMap<_, _>>(),
                    max_bytes: spec.max_bytes,
                    compress_gzip: spec.compress_gzip,
                    expected_sha256: spec.expected_sha256.clone(),
                });
            }
            (
                OpenC2Action::Update | OpenC2Action::Set,
                OpenC2Target::XdrConfig {
                    config_json,
                    config_version,
                    bundle_dsse,
                },
            ) => {
                cmd.kind = pb::CommandKind::ApplyConfig as i32;
                cmd.config_json = config_json.clone();
                cmd.config_version = *config_version;
                cmd.dsse_bundle = bundle_dsse.as_ref().map(DsseDoc::to_pb).transpose()?;
            }
            (
                OpenC2Action::Update | OpenC2Action::Set,
                OpenC2Target::XdrPolicy {
                    policy_json,
                    policy_version,
                    bundle_dsse,
                },
            ) => {
                cmd.kind = pb::CommandKind::ApplyPolicy as i32;
                cmd.policy_json = policy_json.clone();
                cmd.policy_version = *policy_version;
                cmd.dsse_bundle = bundle_dsse.as_ref().map(DsseDoc::to_pb).transpose()?;
            }
            (OpenC2Action::Update, OpenC2Target::XdrTrust { rotation_dsse }) => {
                cmd.kind = pb::CommandKind::RotateTrust as i32;
                cmd.dsse_bundle = Some(rotation_dsse.to_pb()?);
            }
            (
                OpenC2Action::Update | OpenC2Action::Set,
                OpenC2Target::XdrAppPolicy {
                    policy_json,
                    policy_version,
                    bundle_dsse,
                },
            ) => {
                cmd.kind = pb::CommandKind::ApplyAppPolicy as i32;
                cmd.app_policy_json = policy_json.clone();
                cmd.app_policy_version = *policy_version;
                cmd.dsse_bundle = bundle_dsse.as_ref().map(DsseDoc::to_pb).transpose()?;
            }
            (OpenC2Action::Contain, OpenC2Target::XdrWorkload { .. }) => {
                cmd.kind = pb::CommandKind::SetWorkloadIsolation as i32;
                cmd.workload_isolated = true;
            }
            (OpenC2Action::Allow, OpenC2Target::XdrWorkload { .. }) => {
                cmd.kind = pb::CommandKind::SetWorkloadIsolation as i32;
                cmd.workload_isolated = false;
            }
            (OpenC2Action::Set, OpenC2Target::XdrWorkload { isolated }) => {
                cmd.kind = pb::CommandKind::SetWorkloadIsolation as i32;
                cmd.workload_isolated = *isolated;
            }
            (
                OpenC2Action::Update | OpenC2Action::Set,
                OpenC2Target::XdrNetworkPolicy {
                    policy_json,
                    policy_version,
                    bundle_dsse,
                },
            ) => {
                cmd.kind = pb::CommandKind::ApplyNetworkPolicy as i32;
                cmd.network_policy_json = policy_json.clone();
                cmd.network_policy_version = *policy_version;
                cmd.dsse_bundle = bundle_dsse.as_ref().map(DsseDoc::to_pb).transpose()?;
            }
            (action, target) => {
                return Err(format!(
                    "不支持的 OpenC2 动作与目标组合：{action:?} / {}",
                    target.kind_name()
                ));
            }
        }
        Ok(cmd)
    }

    /// 从 `pb::Command` 无损构造 OpenC2 指令信封载荷（供控制面签发端与集成测试使用）。
    pub fn from_pb_command(
        cmd: &pb::Command,
        target_agent_id: impl Into<String>,
        issued_unix: i64,
        expires_unix: i64,
        key_epoch: u64,
    ) -> Result<Self, String> {
        let (action, target) = match cmd.kind() {
            pb::CommandKind::KillProcess => (
                OpenC2Action::Stop,
                OpenC2Target::Process {
                    pid: cmd.pid,
                    xdr_process_guid: cmd.process_guid.clone(),
                },
            ),
            pb::CommandKind::IsolateHost => (
                OpenC2Action::Contain,
                OpenC2Target::Device {
                    xdr_allow_endpoints: cmd.allow_endpoints.clone(),
                },
            ),
            pb::CommandKind::UnisolateHost => (
                OpenC2Action::Allow,
                OpenC2Target::Device {
                    xdr_allow_endpoints: cmd.allow_endpoints.clone(),
                },
            ),
            pb::CommandKind::Exec => (
                OpenC2Action::Start,
                OpenC2Target::XdrShellCommand {
                    cmd: cmd.cmd.clone(),
                    timeout_ms: cmd.timeout_ms,
                },
            ),
            pb::CommandKind::BlockNetwork => (
                OpenC2Action::Deny,
                OpenC2Target::XdrNetwork {
                    target: cmd.target.clone(),
                },
            ),
            pb::CommandKind::UnblockNetwork => (
                OpenC2Action::Allow,
                OpenC2Target::XdrNetwork {
                    target: cmd.target.clone(),
                },
            ),
            pb::CommandKind::QuarantineFile => (
                OpenC2Action::Contain,
                OpenC2Target::File {
                    path: cmd.target.clone(),
                },
            ),
            pb::CommandKind::RestoreFile => (
                OpenC2Action::Restore,
                OpenC2Target::File {
                    path: cmd.target.clone(),
                },
            ),
            pb::CommandKind::DisableAccount => (
                OpenC2Action::Deny,
                OpenC2Target::UserAccount {
                    account: cmd.target.clone(),
                },
            ),
            pb::CommandKind::EnableAccount => (
                OpenC2Action::Allow,
                OpenC2Target::UserAccount {
                    account: cmd.target.clone(),
                },
            ),
            pb::CommandKind::IsolateContainer => (
                OpenC2Action::Contain,
                OpenC2Target::XdrContainer {
                    container_id: cmd.target.clone(),
                },
            ),
            pb::CommandKind::UnisolateContainer => (
                OpenC2Action::Allow,
                OpenC2Target::XdrContainer {
                    container_id: cmd.target.clone(),
                },
            ),
            pb::CommandKind::BlockExecution => (
                OpenC2Action::Deny,
                OpenC2Target::XdrExecution {
                    target: cmd.target.clone(),
                },
            ),
            pb::CommandKind::UnblockExecution => (
                OpenC2Action::Allow,
                OpenC2Target::XdrExecution {
                    target: cmd.target.clone(),
                },
            ),
            pb::CommandKind::UninstallAgent => (
                OpenC2Action::Delete,
                OpenC2Target::XdrAgent {
                    target: cmd.target.clone(),
                },
            ),
            pb::CommandKind::FetchArtifact => {
                let req = cmd
                    .artifact
                    .as_ref()
                    .ok_or_else(|| "FetchArtifact 缺少 artifact 参数".to_string())?;
                let source_kind = match req.source_kind() {
                    pb::ArtifactSourceKind::FilePath => OpenC2ArtifactSourceKind::FilePath,
                    pb::ArtifactSourceKind::ProcessExecutable => {
                        OpenC2ArtifactSourceKind::ProcessExecutable
                    }
                    pb::ArtifactSourceKind::ContainerFile => {
                        OpenC2ArtifactSourceKind::ContainerFile
                    }
                    pb::ArtifactSourceKind::RuntimeClassDump => {
                        OpenC2ArtifactSourceKind::RuntimeClassDump
                    }
                    pb::ArtifactSourceKind::NetworkPcap => OpenC2ArtifactSourceKind::NetworkPcap,
                    pb::ArtifactSourceKind::NetworkExtractedFile => {
                        OpenC2ArtifactSourceKind::NetworkExtractedFile
                    }
                    pb::ArtifactSourceKind::Unspecified => {
                        return Err("FetchArtifact 缺少合法 source_kind".into());
                    }
                };
                (
                    OpenC2Action::Copy,
                    OpenC2Target::XdrArtifact(OpenC2ArtifactSpec {
                        source_kind,
                        path: req.path.clone(),
                        pid: req.pid,
                        process_guid: req.process_guid.clone(),
                        container_id: req.container_id.clone(),
                        artifact_id: req.artifact_id.clone(),
                        upload_url: req.upload_url.clone(),
                        upload_headers: req
                            .upload_headers
                            .iter()
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect(),
                        max_bytes: req.max_bytes,
                        compress_gzip: req.compress_gzip,
                        expected_sha256: req.expected_sha256.clone(),
                    }),
                )
            }
            pb::CommandKind::ApplyConfig => (
                OpenC2Action::Set,
                OpenC2Target::XdrConfig {
                    config_json: cmd.config_json.clone(),
                    config_version: cmd.config_version,
                    bundle_dsse: cmd.dsse_bundle.as_ref().map(DsseDoc::from_pb),
                },
            ),
            pb::CommandKind::ApplyPolicy => (
                OpenC2Action::Set,
                OpenC2Target::XdrPolicy {
                    policy_json: cmd.policy_json.clone(),
                    policy_version: cmd.policy_version,
                    bundle_dsse: cmd.dsse_bundle.as_ref().map(DsseDoc::from_pb),
                },
            ),
            pb::CommandKind::RotateTrust => {
                let bundle = cmd
                    .dsse_bundle
                    .as_ref()
                    .ok_or_else(|| "RotateTrust 缺少 dsse_bundle".to_string())?;
                (
                    OpenC2Action::Update,
                    OpenC2Target::XdrTrust {
                        rotation_dsse: DsseDoc::from_pb(bundle),
                    },
                )
            }
            pb::CommandKind::ApplyAppPolicy => (
                OpenC2Action::Update,
                OpenC2Target::XdrAppPolicy {
                    policy_json: cmd.app_policy_json.clone(),
                    policy_version: cmd.app_policy_version,
                    bundle_dsse: cmd.dsse_bundle.as_ref().map(DsseDoc::from_pb),
                },
            ),
            pb::CommandKind::SetWorkloadIsolation => (
                if cmd.workload_isolated {
                    OpenC2Action::Contain
                } else {
                    OpenC2Action::Allow
                },
                OpenC2Target::XdrWorkload {
                    isolated: cmd.workload_isolated,
                },
            ),
            pb::CommandKind::ApplyNetworkPolicy => (
                OpenC2Action::Update,
                OpenC2Target::XdrNetworkPolicy {
                    policy_json: cmd.network_policy_json.clone(),
                    policy_version: cmd.network_policy_version,
                    bundle_dsse: cmd.dsse_bundle.as_ref().map(DsseDoc::from_pb),
                },
            ),
            pb::CommandKind::Unspecified => {
                return Err("无法转换未指定类型（Unspecified）指令".into());
            }
        };

        Ok(Self {
            command_id: cmd.id.clone(),
            target_agent_id: target_agent_id.into(),
            issued_unix,
            expires_unix,
            key_epoch,
            action,
            target,
            args: BTreeMap::new(),
        })
    }
}

impl OpenC2Target {
    fn kind_name(&self) -> &'static str {
        match self {
            Self::Process { .. } => "process",
            Self::Device { .. } => "device",
            Self::XdrShellCommand { .. } => "xdr_shell_command",
            Self::XdrNetwork { .. } => "xdr_network",
            Self::File { .. } => "file",
            Self::UserAccount { .. } => "user_account",
            Self::XdrContainer { .. } => "xdr_container",
            Self::XdrExecution { .. } => "xdr_execution",
            Self::XdrAgent { .. } => "xdr_agent",
            Self::XdrArtifact(_) => "xdr_artifact",
            Self::XdrConfig { .. } => "xdr_config",
            Self::XdrPolicy { .. } => "xdr_policy",
            Self::XdrTrust { .. } => "xdr_trust",
            Self::XdrAppPolicy { .. } => "xdr_app_policy",
            Self::XdrWorkload { .. } => "xdr_workload",
            Self::XdrNetworkPolicy { .. } => "xdr_network_policy",
        }
    }
}

/// OpenC2 执行回执终态枚举
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OpenC2ReceiptStatus {
    Unspecified,
    Succeeded,
    Failed,
    Unsupported,
}

impl OpenC2ReceiptStatus {
    pub fn http_status_code(self) -> u16 {
        match self {
            Self::Unspecified => 102,
            Self::Succeeded => 200,
            Self::Failed => 500,
            Self::Unsupported => 501,
        }
    }
}

/// OpenC2 取件回执结构（与 `pb::ArtifactReceipt` 一一对应）
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OpenC2ArtifactReceipt {
    pub sha256: String,
    pub raw_bytes: u64,
    pub uploaded_bytes: u64,
    pub codec: String,
    pub http_status: u32,
    pub resolved_origin: String,
    pub deduplicated: bool,
}

/// OpenC2 响应执行回执（与 `pb::CommandResult` 无损互转，供 `https-json` `/v1/xdr/receipts` 使用）
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OpenC2Receipt {
    pub agent_id: String,
    pub command_id: String,
    pub status_code: u16,
    pub status: OpenC2ReceiptStatus,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(default)]
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stdout: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stderr: String,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<OpenC2ArtifactReceipt>,
    #[serde(default)]
    pub applied_config_version: u64,
    #[serde(default)]
    pub applied_policy_version: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protection_mode: String,
    #[serde(default)]
    pub applied_app_policy_version: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub app_protection_mode: String,
    #[serde(default)]
    pub workload_isolated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_network_policy_version: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_capture_backend: Option<String>,
}

impl OpenC2Receipt {
    pub fn from_pb_result(res: &pb::CommandResult) -> Self {
        let status = match res.status() {
            pb::command_result::Status::Unspecified => OpenC2ReceiptStatus::Unspecified,
            pb::command_result::Status::Succeeded => OpenC2ReceiptStatus::Succeeded,
            pb::command_result::Status::Failed => OpenC2ReceiptStatus::Failed,
            pb::command_result::Status::Unsupported => OpenC2ReceiptStatus::Unsupported,
        };
        Self {
            agent_id: res.agent_id.clone(),
            command_id: res.command_id.clone(),
            status_code: status.http_status_code(),
            status,
            detail: res.detail.clone(),
            exit_code: res.exit_code,
            stdout: res.stdout.clone(),
            stderr: res.stderr.clone(),
            truncated: res.truncated,
            artifact: res.artifact.as_ref().map(|a| OpenC2ArtifactReceipt {
                sha256: a.sha256.clone(),
                raw_bytes: a.raw_bytes,
                uploaded_bytes: a.uploaded_bytes,
                codec: a.codec.clone(),
                http_status: a.http_status,
                resolved_origin: a.resolved_origin.clone(),
                deduplicated: a.deduplicated,
            }),
            applied_config_version: res.applied_config_version,
            applied_policy_version: res.applied_policy_version,
            protection_mode: res.protection_mode.clone(),
            applied_app_policy_version: res.applied_app_policy_version,
            app_protection_mode: res.app_protection_mode.clone(),
            workload_isolated: res.workload_isolated,
            applied_network_policy_version: (res.applied_network_policy_version > 0)
                .then_some(res.applied_network_policy_version),
            network_capture_backend: (!res.network_capture_backend.is_empty())
                .then(|| res.network_capture_backend.clone()),
        }
    }

    pub fn to_pb_result(&self) -> pb::CommandResult {
        let status = match self.status {
            OpenC2ReceiptStatus::Unspecified => pb::command_result::Status::Unspecified as i32,
            OpenC2ReceiptStatus::Succeeded => pb::command_result::Status::Succeeded as i32,
            OpenC2ReceiptStatus::Failed => pb::command_result::Status::Failed as i32,
            OpenC2ReceiptStatus::Unsupported => pb::command_result::Status::Unsupported as i32,
        };
        pb::CommandResult {
            agent_id: self.agent_id.clone(),
            command_id: self.command_id.clone(),
            status,
            detail: self.detail.clone(),
            exit_code: self.exit_code,
            stdout: self.stdout.clone(),
            stderr: self.stderr.clone(),
            truncated: self.truncated,
            artifact: self.artifact.as_ref().map(|a| pb::ArtifactReceipt {
                sha256: a.sha256.clone(),
                raw_bytes: a.raw_bytes,
                uploaded_bytes: a.uploaded_bytes,
                codec: a.codec.clone(),
                http_status: a.http_status,
                resolved_origin: a.resolved_origin.clone(),
                deduplicated: a.deduplicated,
            }),
            applied_config_version: self.applied_config_version,
            applied_policy_version: self.applied_policy_version,
            protection_mode: self.protection_mode.clone(),
            applied_app_policy_version: self.applied_app_policy_version,
            app_protection_mode: self.app_protection_mode.clone(),
            workload_isolated: self.workload_isolated,
            applied_network_policy_version: self.applied_network_policy_version.unwrap_or(0),
            network_capture_backend: self.network_capture_backend.clone().unwrap_or_default(),
        }
    }
}

// --- 极简 HTTPS-JSON 控制面 REST DTO（/v1/xdr/{enroll,poll,receipts}）---

/// `POST /v1/xdr/enroll` 请求体
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpEnrollRequest {
    pub hostname: String,
    pub os: String,
    #[serde(default)]
    pub ip_addrs: Vec<String>,
    pub agent_version: String,
    pub arch: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub binary_sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub probe_layer: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub runtime_kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub runtime_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub app_name: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

/// `POST /v1/xdr/enroll` 响应体
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpEnrollResponse {
    pub agent_id: String,
    /// 可选 64 位十六进制 Ed25519 指令签名公钥（仅用于未预置 RootTrust 时的首次纯 TOFU 钉扎）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_signer_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_rotation_dsse: Option<DsseDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_bundle_dsse: Option<DsseDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_bundle_dsse: Option<DsseDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_manifest_dsse: Option<DsseDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_policy_bundle_dsse: Option<DsseDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_policy_bundle_dsse: Option<DsseDoc>,
    /// 应用工作负载当前入口熔断状态的只读提示字段（仅作信息展示/态势参考，非控制面变更依据；
    /// 任何控制面隔离状态变更均必须通过 DSSE 签名的 `SET_WORKLOAD_ISOLATION` 指令信封下发）。
    #[serde(default)]
    pub workload_isolated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll_interval_secs: Option<u64>,
}

/// `POST /v1/xdr/poll` 请求体
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpPollRequest {
    pub agent_id: String,
    pub config_version: u64,
    pub policy_version: u64,
    pub signer_key_epoch: u64,
    pub root_trust_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub app_policy_version: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub network_policy_version: u64,
}

/// `POST /v1/xdr/poll` 响应体
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpPollResponse {
    #[serde(default)]
    pub commands: Vec<DsseDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_rotation_dsse: Option<DsseDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_bundle_dsse: Option<DsseDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_bundle_dsse: Option<DsseDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_manifest_dsse: Option<DsseDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_policy_bundle_dsse: Option<DsseDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_policy_bundle_dsse: Option<DsseDoc>,
    /// 应用工作负载当前入口熔断状态的只读提示字段（仅作信息展示/态势参考，非控制面变更依据；
    /// 任何控制面隔离状态变更均必须通过 DSSE 签名的 `SET_WORKLOAD_ISOLATION` 指令信封下发）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_isolated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_poll_secs: Option<u64>,
}

/// `POST /v1/xdr/receipts` 请求体（二阶段持久化回执上报）
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HttpReceiptsRequest {
    pub agent_id: String,
    pub receipts: Vec<OpenC2Receipt>,
}

/// `POST /v1/xdr/receipts` 响应体（明确区分已落库确认与永久拒收，驱动端侧销账或隔离）
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HttpReceiptsResponse {
    #[serde(default)]
    pub acked_command_ids: Vec<String>,
    #[serde(default)]
    pub rejected_command_ids: Vec<String>,
}

fn require_non_empty(s: &str, msg: &'static str) -> Result<(), String> {
    if s.trim().is_empty() {
        Err(msg.into())
    } else {
        Ok(())
    }
}

/// 判定标识符是否为标准小写非零 UUID（`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`）。
///
/// 纯 ASCII 字节实现，零外部依赖（兼容 `--no-default-features` 与 `wasm32-unknown-unknown`），
/// 严格等价于 `uuid::Uuid::parse_str(id).is_ok_and(|v| !v.is_nil() && v.to_string() == id)`：
/// 要求 36 字节、第 `8/13/18/23` 字节为 `'-'`、其余 32 字节全为小写十六进制 `[0-9a-f]` 且至少含一位非 `'0'`。
pub fn is_canonical_non_nil_uuid(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    let mut any_nonzero = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if matches!(b, b'0'..=b'9' | b'a'..=b'f') {
            if b != b'0' {
                any_nonzero = true;
            }
        } else {
            return false;
        }
    }
    any_nonzero
}

/// 校验 OpenC2 `command_id` 必须满足 Tier 1 唯一权威规范小写非零 UUID 格式。
pub fn validate_command_id(id: &str) -> Result<(), String> {
    if !is_canonical_non_nil_uuid(id) {
        return Err(
            "OpenC2 command_id 必须为标准小写非零 UUID（xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx）"
                .into(),
        );
    }
    Ok(())
}

fn validate_allow_endpoints(endpoints: &[String]) -> Result<(), String> {
    for ep in endpoints {
        if ep.is_empty() || ep.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(format!(
                "OpenC2 xdr_allow_endpoints 包含空项、空白或控制字符：{ep:?}"
            ));
        }
    }
    Ok(())
}

fn validate_policy_or_config_target(
    label: &str,
    raw_json: &str,
    version: u64,
    bundle_dsse: Option<&DsseDoc>,
) -> Result<(), String> {
    if let Some(doc) = bundle_dsse {
        if doc.payload_type != dsse::PAYLOAD_TYPE_POLICY_BUNDLE {
            return Err(format!(
                "OpenC2 {label} bundle_dsse 载荷类型无效：{:?}",
                doc.payload_type
            ));
        }
        if doc.signatures.is_empty() {
            return Err(format!("OpenC2 {label} bundle_dsse 缺少签名"));
        }
        if doc.signatures.len() > dsse::MAX_DSSE_SIGNATURES {
            return Err(format!(
                "OpenC2 {label} bundle_dsse 签名数量 {} 超过上限 {}",
                doc.signatures.len(),
                dsse::MAX_DSSE_SIGNATURES
            ));
        }
        return Ok(());
    }
    if raw_json.trim().is_empty() || version == 0 {
        return Err(format!(
            "OpenC2 update/set {label} 必须提供 bundle_dsse 或非空内联 JSON 且版本号 > 0"
        ));
    }
    Ok(())
}

/// 严格校验 Corelight Community ID v1 格式：`1:` + 27 位 Base64 `[A-Za-z0-9+/]` + `=`（共 30 字节）。
fn is_valid_community_id_v1(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 30
        && b.starts_with(b"1:")
        && b[2..29]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/')
        && b[29] == b'='
}

fn validate_artifact_upload_url(url: &str) -> Result<(), String> {
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("OpenC2 xdr_artifact upload_url 禁止包含空白或控制字符（含 CRLF）".into());
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| {
            format!("OpenC2 xdr_artifact upload_url 仅支持 http:// 或 https://：{url:?}")
        })?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err("OpenC2 xdr_artifact upload_url 缺少主机名".into());
    }
    if authority.contains('@') {
        return Err("OpenC2 xdr_artifact upload_url 禁止包含 userinfo@".into());
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .ok_or_else(|| "OpenC2 xdr_artifact upload_url IPv6 主机格式无效".to_string())?;
        &bracketed[..end]
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err("OpenC2 xdr_artifact upload_url 缺少合法主机名".into());
    }
    Ok(())
}

fn validate_artifact_spec(spec: &OpenC2ArtifactSpec) -> Result<(), String> {
    match spec.source_kind {
        OpenC2ArtifactSourceKind::FilePath => {
            require_non_empty(&spec.path, "OpenC2 xdr_artifact file_path 缺少 path")?;
        }
        OpenC2ArtifactSourceKind::ProcessExecutable => {
            if spec.pid == 0 || spec.process_guid.trim().is_empty() {
                return Err(
                    "OpenC2 xdr_artifact process_executable 必须提供 pid (> 0) 与 process_guid"
                        .into(),
                );
            }
        }
        OpenC2ArtifactSourceKind::ContainerFile => {
            if spec.container_id.trim().is_empty() || spec.path.trim().is_empty() {
                return Err(
                    "OpenC2 xdr_artifact container_file 必须提供 container_id 与 path".into(),
                );
            }
        }
        OpenC2ArtifactSourceKind::RuntimeClassDump => {
            require_non_empty(
                &spec.artifact_id,
                "OpenC2 xdr_artifact runtime_class_dump 缺少 artifact_id",
            )?;
        }
        OpenC2ArtifactSourceKind::NetworkPcap => {
            if !is_valid_community_id_v1(&spec.artifact_id) {
                return Err(format!(
                    "OpenC2 xdr_artifact network_pcap artifact_id 必须为严格 Corelight Community ID v1 格式：{:?}",
                    spec.artifact_id
                ));
            }
        }
        OpenC2ArtifactSourceKind::NetworkExtractedFile => {
            if !dsse::is_valid_sha256_hex(&spec.artifact_id) {
                return Err(format!(
                    "OpenC2 xdr_artifact network_extracted_file artifact_id 必须为 64 位小写十六进制 SHA-256：{:?}",
                    spec.artifact_id
                ));
            }
        }
    }

    if spec.max_bytes > MAX_ARTIFACT_BYTES {
        return Err(format!(
            "OpenC2 xdr_artifact max_bytes ({}) 超过 4 GiB 硬上限",
            spec.max_bytes
        ));
    }
    if !spec.upload_url.is_empty() {
        validate_artifact_upload_url(&spec.upload_url)?;
    }
    for (name, value) in &spec.upload_headers {
        if name.is_empty()
            || name
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == ':')
        {
            return Err(format!(
                "OpenC2 xdr_artifact upload_headers 包含非法头名称：{name:?}"
            ));
        }
        if value.chars().any(char::is_control) {
            return Err(format!(
                "OpenC2 xdr_artifact upload_headers 头 {name:?} 的值包含非法控制字符"
            ));
        }
        let lower = name.to_ascii_lowercase();
        if FORBIDDEN_UPLOAD_HEADERS.contains(&lower.as_str()) {
            return Err(format!(
                "OpenC2 xdr_artifact upload_headers 禁止覆盖受限请求头 {name:?}"
            ));
        }
    }
    if !spec.expected_sha256.is_empty() && !dsse::is_valid_sha256_hex(&spec.expected_sha256) {
        return Err(
            "OpenC2 xdr_artifact expected_sha256 格式无效（必须为 64 位小写十六进制）".into(),
        );
    }
    Ok(())
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_dsse(payload_type: &str) -> pb::DsseEnvelope {
        pb::DsseEnvelope {
            payload_type: payload_type.into(),
            payload: b"{\"test\":true}".to_vec(),
            signatures: vec![pb::DsseSignature {
                keyid: "k1".into(),
                sig: vec![0xaa; 64],
            }],
        }
    }

    #[test]
    fn round_trips_every_command_kind_losslessly() {
        let mut headers = HashMap::new();
        headers.insert("x-amz-acl".into(), "private".into());

        let mut cases = vec![
            pb::Command {
                id: "c-kill".into(),
                kind: pb::CommandKind::KillProcess as i32,
                pid: 4242,
                process_guid: "pguid-4242".into(),
                ..Default::default()
            },
            pb::Command {
                id: "c-iso".into(),
                kind: pb::CommandKind::IsolateHost as i32,
                allow_endpoints: vec!["10.0.0.1:8081".into()],
                ..Default::default()
            },
            pb::Command {
                id: "c-uniso".into(),
                kind: pb::CommandKind::UnisolateHost as i32,
                ..Default::default()
            },
            pb::Command {
                id: "c-exec".into(),
                kind: pb::CommandKind::Exec as i32,
                cmd: "uname -a".into(),
                timeout_ms: 5000,
                ..Default::default()
            },
            pb::Command {
                id: "c-bn".into(),
                kind: pb::CommandKind::BlockNetwork as i32,
                target: "198.51.100.7/32".into(),
                ..Default::default()
            },
            pb::Command {
                id: "c-unbn".into(),
                kind: pb::CommandKind::UnblockNetwork as i32,
                target: "198.51.100.7/32".into(),
                ..Default::default()
            },
            pb::Command {
                id: "c-qf".into(),
                kind: pb::CommandKind::QuarantineFile as i32,
                target: "/tmp/mal.bin".into(),
                ..Default::default()
            },
            pb::Command {
                id: "c-rf".into(),
                kind: pb::CommandKind::RestoreFile as i32,
                target: "/tmp/mal.bin".into(),
                ..Default::default()
            },
            pb::Command {
                id: "c-da".into(),
                kind: pb::CommandKind::DisableAccount as i32,
                target: "bob".into(),
                ..Default::default()
            },
            pb::Command {
                id: "c-ea".into(),
                kind: pb::CommandKind::EnableAccount as i32,
                target: "bob".into(),
                ..Default::default()
            },
            pb::Command {
                id: "c-ic".into(),
                kind: pb::CommandKind::IsolateContainer as i32,
                target: "c123456789ab".into(),
                ..Default::default()
            },
            pb::Command {
                id: "c-uic".into(),
                kind: pb::CommandKind::UnisolateContainer as i32,
                target: "c123456789ab".into(),
                ..Default::default()
            },
            pb::Command {
                id: "c-be".into(),
                kind: pb::CommandKind::BlockExecution as i32,
                target: "/tmp/dropper".into(),
                ..Default::default()
            },
            pb::Command {
                id: "c-ube".into(),
                kind: pb::CommandKind::UnblockExecution as i32,
                target: "/tmp/dropper".into(),
                ..Default::default()
            },
            pb::Command {
                id: "c-uninst".into(),
                kind: pb::CommandKind::UninstallAgent as i32,
                ..Default::default()
            },
            pb::Command {
                id: "c-art".into(),
                kind: pb::CommandKind::FetchArtifact as i32,
                artifact: Some(pb::ArtifactRequest {
                    source_kind: pb::ArtifactSourceKind::ContainerFile as i32,
                    path: "/app/shell.so".into(),
                    container_id: "c999".into(),
                    upload_url: "https://s3.example/presigned".into(),
                    upload_headers: headers,
                    max_bytes: 1024,
                    compress_gzip: true,
                    expected_sha256: "a".repeat(64),
                    ..Default::default()
                }),
                ..Default::default()
            },
            pb::Command {
                id: "c-cfg".into(),
                kind: pb::CommandKind::ApplyConfig as i32,
                config_json: r#"{"collectNetwork":true}"#.into(),
                config_version: 5,
                dsse_bundle: Some(dummy_dsse(dsse::PAYLOAD_TYPE_POLICY_BUNDLE)),
                ..Default::default()
            },
            pb::Command {
                id: "c-pol".into(),
                kind: pb::CommandKind::ApplyPolicy as i32,
                policy_json: r#"{"version":7,"mode":"enforcing","rules":[]}"#.into(),
                policy_version: 7,
                dsse_bundle: Some(dummy_dsse(dsse::PAYLOAD_TYPE_POLICY_BUNDLE)),
                ..Default::default()
            },
            pb::Command {
                id: "c-rot".into(),
                kind: pb::CommandKind::RotateTrust as i32,
                dsse_bundle: Some(dummy_dsse(dsse::PAYLOAD_TYPE_TRUST_ROTATION)),
                ..Default::default()
            },
            pb::Command {
                id: "c-app-pol".into(),
                kind: pb::CommandKind::ApplyAppPolicy as i32,
                app_policy_json: r#"{"version":4,"mode":"compatible"}"#.into(),
                app_policy_version: 4,
                dsse_bundle: Some(dummy_dsse(dsse::PAYLOAD_TYPE_POLICY_BUNDLE)),
                ..Default::default()
            },
            pb::Command {
                id: "c-wl-iso".into(),
                kind: pb::CommandKind::SetWorkloadIsolation as i32,
                workload_isolated: true,
                ..Default::default()
            },
            pb::Command {
                id: "c-wl-allow".into(),
                kind: pb::CommandKind::SetWorkloadIsolation as i32,
                workload_isolated: false,
                ..Default::default()
            },
            pb::Command {
                id: "c-art-dump".into(),
                kind: pb::CommandKind::FetchArtifact as i32,
                artifact: Some(pb::ArtifactRequest {
                    source_kind: pb::ArtifactSourceKind::RuntimeClassDump as i32,
                    artifact_id: "dump-sha256-001".into(),
                    upload_url: "https://s3.example/dump".into(),
                    max_bytes: 4 * 1024 * 1024,
                    compress_gzip: false,
                    ..Default::default()
                }),
                ..Default::default()
            },
            pb::Command {
                id: "c-net-pol".into(),
                kind: pb::CommandKind::ApplyNetworkPolicy as i32,
                network_policy_json: r#"{"version":8,"mode":"enforcing"}"#.into(),
                network_policy_version: 8,
                dsse_bundle: Some(dummy_dsse(dsse::PAYLOAD_TYPE_POLICY_BUNDLE)),
                ..Default::default()
            },
            pb::Command {
                id: "c-art-pcap".into(),
                kind: pb::CommandKind::FetchArtifact as i32,
                artifact: Some(pb::ArtifactRequest {
                    source_kind: pb::ArtifactSourceKind::NetworkPcap as i32,
                    artifact_id: "1:3V71V58M3Ksw/yuFALMcW0LAHvc=".into(),
                    upload_url: "https://s3.example/pcap".into(),
                    max_bytes: 16 * 1024 * 1024,
                    compress_gzip: true,
                    ..Default::default()
                }),
                ..Default::default()
            },
            pb::Command {
                id: "c-art-netfile".into(),
                kind: pb::CommandKind::FetchArtifact as i32,
                artifact: Some(pb::ArtifactRequest {
                    source_kind: pb::ArtifactSourceKind::NetworkExtractedFile as i32,
                    artifact_id: "b".repeat(64),
                    upload_url: "https://s3.example/netfile".into(),
                    max_bytes: 8 * 1024 * 1024,
                    compress_gzip: false,
                    ..Default::default()
                }),
                ..Default::default()
            },
        ];

        for (idx, orig) in cases.iter_mut().enumerate() {
            orig.id = format!("00000000-0000-4000-8000-{:012}", idx + 1);
            let oc2 = OpenC2CommandEnvelope::from_pb_command(orig, "agent-1", 100, 200, 1).unwrap();
            oc2.validate_safety().unwrap();
            let json = serde_json::to_string(&oc2).unwrap();
            let decoded: OpenC2CommandEnvelope = serde_json::from_str(&json).unwrap();
            assert_eq!(decoded, oc2);
            let back = decoded.to_pb_command().unwrap();
            assert_eq!(back, *orig);
        }
    }

    #[test]
    fn enforces_safety_gates_on_stop_process_and_contain_device() {
        let missing_guid = OpenC2CommandEnvelope {
            command_id: "00000000-0000-4000-8000-000000000101".into(),
            target_agent_id: "agent-1".into(),
            issued_unix: 10,
            expires_unix: 100,
            key_epoch: 1,
            action: OpenC2Action::Stop,
            target: OpenC2Target::Process {
                pid: 123,
                xdr_process_guid: "  ".into(),
            },
            args: BTreeMap::new(),
        };
        assert!(missing_guid.validate_safety().is_err());

        let zero_pid = OpenC2CommandEnvelope {
            target: OpenC2Target::Process {
                pid: 0,
                xdr_process_guid: "guid-1".into(),
            },
            ..missing_guid.clone()
        };
        assert!(zero_pid.validate_safety().is_err());

        let missing_allow = OpenC2CommandEnvelope {
            action: OpenC2Action::Contain,
            target: OpenC2Target::Device {
                xdr_allow_endpoints: vec![],
            },
            ..missing_guid
        };
        assert!(missing_allow.validate_safety().is_err());
    }

    #[test]
    fn receipt_pb_round_trip() {
        let orig = pb::CommandResult {
            agent_id: "agent-1".into(),
            command_id: "cmd-9".into(),
            status: pb::command_result::Status::Succeeded as i32,
            detail: "ok".into(),
            exit_code: 0,
            stdout: "out".into(),
            stderr: String::new(),
            truncated: false,
            artifact: Some(pb::ArtifactReceipt {
                sha256: "b".repeat(64),
                raw_bytes: 512,
                uploaded_bytes: 256,
                codec: "gzip".into(),
                http_status: 200,
                resolved_origin: "/tmp/f".into(),
                deduplicated: false,
            }),
            applied_config_version: 2,
            applied_policy_version: 3,
            protection_mode: "enforcing".into(),
            applied_app_policy_version: 5,
            app_protection_mode: "compatible".into(),
            workload_isolated: true,
            applied_network_policy_version: 11,
            network_capture_backend: "af_xdp".into(),
        };
        let receipt = OpenC2Receipt::from_pb_result(&orig);
        assert_eq!(receipt.status_code, 200);
        assert_eq!(receipt.applied_network_policy_version, Some(11));
        assert_eq!(receipt.network_capture_backend.as_deref(), Some("af_xdp"));
        let json = serde_json::to_string(&receipt).unwrap();
        let parsed: OpenC2Receipt = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.to_pb_result(), orig);

        // 非网络层回执默认省略网络字段，反序列化后仍无损往返
        let non_net = pb::CommandResult {
            agent_id: "agent-1".into(),
            command_id: "cmd-10".into(),
            status: pb::command_result::Status::Succeeded as i32,
            ..Default::default()
        };
        let non_net_receipt = OpenC2Receipt::from_pb_result(&non_net);
        assert_eq!(non_net_receipt.applied_network_policy_version, None);
        assert_eq!(non_net_receipt.network_capture_backend, None);
        let non_net_json = serde_json::to_string(&non_net_receipt).unwrap();
        assert!(!non_net_json.contains("applied_network_policy_version"));
        assert!(!non_net_json.contains("network_capture_backend"));
        assert_eq!(
            serde_json::from_str::<OpenC2Receipt>(&non_net_json)
                .unwrap()
                .to_pb_result(),
            non_net
        );

        // 向后兼容：缺少新增应用/网络字段的历史回执 JSON 仍能干净反序列化
        let legacy_json = serde_json::json!({
            "agent_id": "agent-1",
            "command_id": "cmd-legacy",
            "status_code": 200,
            "status": "succeeded"
        })
        .to_string();
        let legacy: OpenC2Receipt = serde_json::from_str(&legacy_json).unwrap();
        assert_eq!(legacy.applied_app_policy_version, 0);
        assert!(legacy.app_protection_mode.is_empty());
        assert!(!legacy.workload_isolated);
        assert_eq!(legacy.applied_network_policy_version, None);
        assert_eq!(legacy.network_capture_backend, None);
    }

    #[test]
    fn validates_app_policy_workload_isolation_and_runtime_class_dump() {
        let base = |action: OpenC2Action, target: OpenC2Target| OpenC2CommandEnvelope {
            command_id: "00000000-0000-4000-8000-000000000102".into(),
            target_agent_id: "app-1".into(),
            issued_unix: 100,
            expires_unix: 200,
            key_epoch: 1,
            action,
            target,
            args: BTreeMap::new(),
        };

        // 1. update/xdr_app_policy: 允许仅 bundle_dsse，或非空 policy_json + policy_version > 0
        let with_bundle = base(
            OpenC2Action::Update,
            OpenC2Target::XdrAppPolicy {
                policy_json: String::new(),
                policy_version: 0,
                bundle_dsse: Some(DsseDoc::from_pb(&dummy_dsse(
                    dsse::PAYLOAD_TYPE_POLICY_BUNDLE,
                ))),
            },
        );
        with_bundle.validate_safety().unwrap();
        let pb_bundle = with_bundle.to_pb_command().unwrap();
        assert_eq!(pb_bundle.kind(), pb::CommandKind::ApplyAppPolicy);
        assert!(pb_bundle.dsse_bundle.is_some());

        let with_inline = base(
            OpenC2Action::Update,
            OpenC2Target::XdrAppPolicy {
                policy_json: r#"{"version":3}"#.into(),
                policy_version: 3,
                bundle_dsse: None,
            },
        );
        with_inline.validate_safety().unwrap();
        let pb_inline = with_inline.to_pb_command().unwrap();
        assert_eq!(pb_inline.kind(), pb::CommandKind::ApplyAppPolicy);
        assert_eq!(pb_inline.app_policy_version, 3);
        assert_eq!(pb_inline.app_policy_json, r#"{"version":3}"#);

        // 缺失 bundle_dsse 且 policy_version == 0 或 policy_json 为空均拒绝
        assert!(
            base(
                OpenC2Action::Update,
                OpenC2Target::XdrAppPolicy {
                    policy_json: r#"{"version":0}"#.into(),
                    policy_version: 0,
                    bundle_dsse: None,
                },
            )
            .validate_safety()
            .is_err()
        );
        assert!(
            base(
                OpenC2Action::Update,
                OpenC2Target::XdrAppPolicy {
                    policy_json: "   ".into(),
                    policy_version: 2,
                    bundle_dsse: None,
                },
            )
            .validate_safety()
            .is_err()
        );
        // L1-MED-01：update 与 set 均可用于 xdr_app_policy，非法动词（如 delete）拒绝
        let set_app = base(
            OpenC2Action::Set,
            OpenC2Target::XdrAppPolicy {
                policy_json: r#"{"version":2}"#.into(),
                policy_version: 2,
                bundle_dsse: None,
            },
        );
        set_app.validate_safety().unwrap();
        assert_eq!(
            set_app.to_pb_command().unwrap().kind(),
            pb::CommandKind::ApplyAppPolicy
        );
        assert!(
            base(
                OpenC2Action::Delete,
                OpenC2Target::XdrAppPolicy {
                    policy_json: r#"{"version":2}"#.into(),
                    policy_version: 2,
                    bundle_dsse: None,
                },
            )
            .validate_safety()
            .is_err()
        );

        // 2. contain/allow/set xdr_workload 映射语义
        let contain = base(
            OpenC2Action::Contain,
            OpenC2Target::XdrWorkload { isolated: false },
        );
        contain.validate_safety().unwrap();
        let pb_contain = contain.to_pb_command().unwrap();
        assert_eq!(pb_contain.kind(), pb::CommandKind::SetWorkloadIsolation);
        assert!(pb_contain.workload_isolated);

        let allow = base(
            OpenC2Action::Allow,
            OpenC2Target::XdrWorkload { isolated: true },
        );
        allow.validate_safety().unwrap();
        let pb_allow = allow.to_pb_command().unwrap();
        assert_eq!(pb_allow.kind(), pb::CommandKind::SetWorkloadIsolation);
        assert!(!pb_allow.workload_isolated);

        for flag in [true, false] {
            let set = base(
                OpenC2Action::Set,
                OpenC2Target::XdrWorkload { isolated: flag },
            );
            set.validate_safety().unwrap();
            let pb_set = set.to_pb_command().unwrap();
            assert_eq!(pb_set.kind(), pb::CommandKind::SetWorkloadIsolation);
            assert_eq!(pb_set.workload_isolated, flag);
        }

        // 3. copy/xdr_artifact runtime_class_dump 必须提供非空 artifact_id
        let empty_dump = base(
            OpenC2Action::Copy,
            OpenC2Target::XdrArtifact(OpenC2ArtifactSpec {
                source_kind: OpenC2ArtifactSourceKind::RuntimeClassDump,
                path: String::new(),
                pid: 0,
                process_guid: String::new(),
                container_id: String::new(),
                artifact_id: "   ".into(),
                upload_url: String::new(),
                upload_headers: BTreeMap::new(),
                max_bytes: 0,
                compress_gzip: false,
                expected_sha256: String::new(),
            }),
        );
        assert!(empty_dump.validate_safety().is_err());

        let valid_dump = base(
            OpenC2Action::Copy,
            OpenC2Target::XdrArtifact(OpenC2ArtifactSpec {
                source_kind: OpenC2ArtifactSourceKind::RuntimeClassDump,
                path: String::new(),
                pid: 0,
                process_guid: String::new(),
                container_id: String::new(),
                artifact_id: "dump-abc123".into(),
                upload_url: "https://s3.example/class".into(),
                upload_headers: BTreeMap::new(),
                max_bytes: 1024,
                compress_gzip: true,
                expected_sha256: String::new(),
            }),
        );
        valid_dump.validate_safety().unwrap();
        let pb_dump = valid_dump.to_pb_command().unwrap();
        let art = pb_dump.artifact.as_ref().unwrap();
        assert_eq!(art.source_kind(), pb::ArtifactSourceKind::RuntimeClassDump);
        assert_eq!(art.artifact_id, "dump-abc123");
    }

    #[test]
    fn http_enroll_dtos_round_trip_app_metadata_and_preserve_legacy_compat() {
        let mut labels = BTreeMap::new();
        labels.insert("env".into(), "prod".into());
        labels.insert("namespace".into(), "payments".into());

        let req = HttpEnrollRequest {
            hostname: "pod-pay-01".into(),
            os: "linux".into(),
            ip_addrs: vec!["10.244.0.12".into()],
            agent_version: "0.1.0".into(),
            arch: "x86_64".into(),
            binary_sha256: "a".repeat(64),
            probe_layer: "application".into(),
            runtime_kind: "jvm".into(),
            runtime_version: "21.0.3".into(),
            app_name: "payment-api".into(),
            labels,
        };
        let req_json = serde_json::to_string(&req).unwrap();
        let req_back: HttpEnrollRequest = serde_json::from_str(&req_json).unwrap();
        assert_eq!(req_back, req);

        // 存量未填应用字段的主机 enroll 请求 JSON 向后兼容
        let legacy_req_json = serde_json::json!({
            "hostname": "host-01",
            "os": "linux",
            "ip_addrs": ["10.0.0.5"],
            "agent_version": "0.1.0",
            "arch": "x86_64"
        })
        .to_string();
        let legacy_req: HttpEnrollRequest = serde_json::from_str(&legacy_req_json).unwrap();
        assert!(legacy_req.probe_layer.is_empty());
        assert!(legacy_req.runtime_kind.is_empty());
        assert!(legacy_req.labels.is_empty());

        let resp = HttpEnrollResponse {
            agent_id: "11111111-2222-4333-8444-555555555555".into(),
            app_policy_bundle_dsse: Some(DsseDoc::from_pb(&dummy_dsse(
                dsse::PAYLOAD_TYPE_POLICY_BUNDLE,
            ))),
            network_policy_bundle_dsse: Some(DsseDoc::from_pb(&dummy_dsse(
                dsse::PAYLOAD_TYPE_POLICY_BUNDLE,
            ))),
            workload_isolated: true,
            poll_interval_secs: Some(15),
            ..Default::default()
        };
        let resp_json = serde_json::to_string(&resp).unwrap();
        let resp_back: HttpEnrollResponse = serde_json::from_str(&resp_json).unwrap();
        assert_eq!(resp_back, resp);

        let legacy_resp_json = serde_json::json!({
            "agent_id": "11111111-2222-4333-8444-555555555555"
        })
        .to_string();
        let legacy_resp: HttpEnrollResponse = serde_json::from_str(&legacy_resp_json).unwrap();
        assert!(legacy_resp.app_policy_bundle_dsse.is_none());
        assert!(legacy_resp.network_policy_bundle_dsse.is_none());
        assert!(!legacy_resp.workload_isolated);
    }

    #[test]
    fn validates_network_policy_and_network_artifact_sources() {
        let base = |action: OpenC2Action, target: OpenC2Target| OpenC2CommandEnvelope {
            command_id: "00000000-0000-4000-8000-000000000103".into(),
            target_agent_id: "net-1".into(),
            issued_unix: 100,
            expires_unix: 200,
            key_epoch: 1,
            action,
            target,
            args: BTreeMap::new(),
        };

        // 1. update/set xdr_network_policy：支持仅 bundle_dsse，或非空 policy_json + policy_version > 0
        for action in [OpenC2Action::Update, OpenC2Action::Set] {
            let with_bundle = base(
                action,
                OpenC2Target::XdrNetworkPolicy {
                    policy_json: String::new(),
                    policy_version: 0,
                    bundle_dsse: Some(DsseDoc::from_pb(&dummy_dsse(
                        dsse::PAYLOAD_TYPE_POLICY_BUNDLE,
                    ))),
                },
            );
            with_bundle.validate_safety().unwrap();
            let pb_bundle = with_bundle.to_pb_command().unwrap();
            assert_eq!(pb_bundle.kind(), pb::CommandKind::ApplyNetworkPolicy);
            assert!(pb_bundle.dsse_bundle.is_some());

            let with_inline = base(
                action,
                OpenC2Target::XdrNetworkPolicy {
                    policy_json: r#"{"version":4}"#.into(),
                    policy_version: 4,
                    bundle_dsse: None,
                },
            );
            with_inline.validate_safety().unwrap();
            let pb_inline = with_inline.to_pb_command().unwrap();
            assert_eq!(pb_inline.kind(), pb::CommandKind::ApplyNetworkPolicy);
            assert_eq!(pb_inline.network_policy_version, 4);
            assert_eq!(pb_inline.network_policy_json, r#"{"version":4}"#);
        }

        // 缺失 bundle_dsse 且 policy_version == 0 或 policy_json 为空均拒绝
        assert!(
            base(
                OpenC2Action::Update,
                OpenC2Target::XdrNetworkPolicy {
                    policy_json: r#"{"version":0}"#.into(),
                    policy_version: 0,
                    bundle_dsse: None,
                },
            )
            .validate_safety()
            .is_err()
        );
        assert!(
            base(
                OpenC2Action::Set,
                OpenC2Target::XdrNetworkPolicy {
                    policy_json: "   ".into(),
                    policy_version: 2,
                    bundle_dsse: None,
                },
            )
            .validate_safety()
            .is_err()
        );
        // 错误动词 delete/xdr_network_policy 拒绝
        assert!(
            base(
                OpenC2Action::Delete,
                OpenC2Target::XdrNetworkPolicy {
                    policy_json: r#"{"version":2}"#.into(),
                    policy_version: 2,
                    bundle_dsse: None,
                },
            )
            .validate_safety()
            .is_err()
        );

        // 2. network_pcap（严格 Corelight Community ID v1）与 network_extracted_file（严格 64 位小写 SHA-256）
        let valid_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        for (kind, pb_kind, id) in [
            (
                OpenC2ArtifactSourceKind::NetworkPcap,
                pb::ArtifactSourceKind::NetworkPcap,
                "1:3V71V58M3Ksw/yuFALMcW0LAHvc=",
            ),
            (
                OpenC2ArtifactSourceKind::NetworkExtractedFile,
                pb::ArtifactSourceKind::NetworkExtractedFile,
                valid_sha,
            ),
        ] {
            for bad_id in [
                "  ",
                "../../trust-state.json",
                "../secret",
                "1:too-short=",
                "A".repeat(64).as_str(),
            ] {
                let bad_art = base(
                    OpenC2Action::Copy,
                    OpenC2Target::XdrArtifact(OpenC2ArtifactSpec {
                        source_kind: kind,
                        path: String::new(),
                        pid: 0,
                        process_guid: String::new(),
                        container_id: String::new(),
                        artifact_id: bad_id.into(),
                        upload_url: String::new(),
                        upload_headers: BTreeMap::new(),
                        max_bytes: 0,
                        compress_gzip: false,
                        expected_sha256: String::new(),
                    }),
                );
                assert!(
                    bad_art.validate_safety().is_err(),
                    "{kind:?} 必须拒绝非法 artifact_id {bad_id:?}"
                );
            }

            let valid_art = base(
                OpenC2Action::Copy,
                OpenC2Target::XdrArtifact(OpenC2ArtifactSpec {
                    source_kind: kind,
                    path: String::new(),
                    pid: 0,
                    process_guid: String::new(),
                    container_id: String::new(),
                    artifact_id: id.into(),
                    upload_url: "https://s3.example/net".into(),
                    upload_headers: BTreeMap::new(),
                    max_bytes: 4096,
                    compress_gzip: true,
                    expected_sha256: String::new(),
                }),
            );
            valid_art.validate_safety().unwrap();
            let pb_cmd = valid_art.to_pb_command().unwrap();
            let art = pb_cmd.artifact.as_ref().unwrap();
            assert_eq!(art.source_kind(), pb_kind);
            assert_eq!(art.artifact_id, id);
        }
    }

    #[test]
    fn enforces_uniform_policy_verbs_bundle_dsse_checks_and_l1_med_02_hygiene() {
        let base =
            |command_id: &str, action: OpenC2Action, target: OpenC2Target| OpenC2CommandEnvelope {
                command_id: command_id.into(),
                target_agent_id: "agent-1".into(),
                issued_unix: 100,
                expires_unix: 200,
                key_epoch: 1,
                action,
                target,
                args: BTreeMap::new(),
            };

        // L1-MED-01：update 与 set 在 XdrConfig / XdrPolicy / XdrAppPolicy / XdrNetworkPolicy 上全部对称支持
        let valid_bundle = DsseDoc::from_pb(&dummy_dsse(dsse::PAYLOAD_TYPE_POLICY_BUNDLE));
        for action in [OpenC2Action::Update, OpenC2Action::Set] {
            for target in [
                OpenC2Target::XdrConfig {
                    config_json: r#"{"collectNetwork":true}"#.into(),
                    config_version: 2,
                    bundle_dsse: None,
                },
                OpenC2Target::XdrPolicy {
                    policy_json: r#"{"version":2}"#.into(),
                    policy_version: 2,
                    bundle_dsse: None,
                },
                OpenC2Target::XdrAppPolicy {
                    policy_json: String::new(),
                    policy_version: 0,
                    bundle_dsse: Some(valid_bundle.clone()),
                },
                OpenC2Target::XdrNetworkPolicy {
                    policy_json: String::new(),
                    policy_version: 0,
                    bundle_dsse: Some(valid_bundle.clone()),
                },
            ] {
                let env = base("00000000-0000-4000-8000-000000000201", action, target);
                env.validate_safety().unwrap();
                assert!(env.to_pb_command().is_ok());
            }
        }

        // 内联配置/策略缺少 bundle_dsse 且 version == 0 拒绝
        assert!(
            base(
                "00000000-0000-4000-8000-000000000202",
                OpenC2Action::Set,
                OpenC2Target::XdrConfig {
                    config_json: "{}".into(),
                    config_version: 0,
                    bundle_dsse: None,
                }
            )
            .validate_safety()
            .is_err()
        );
        assert!(
            base(
                "00000000-0000-4000-8000-000000000203",
                OpenC2Action::Update,
                OpenC2Target::XdrPolicy {
                    policy_json: "{}".into(),
                    policy_version: 0,
                    bundle_dsse: None,
                }
            )
            .validate_safety()
            .is_err()
        );

        // bundle_dsse payloadType 错误或无签名拒绝
        let wrong_type_bundle = DsseDoc::from_pb(&dummy_dsse(dsse::PAYLOAD_TYPE_OPENC2_COMMAND));
        assert!(
            base(
                "00000000-0000-4000-8000-000000000204",
                OpenC2Action::Update,
                OpenC2Target::XdrPolicy {
                    policy_json: String::new(),
                    policy_version: 0,
                    bundle_dsse: Some(wrong_type_bundle),
                }
            )
            .validate_safety()
            .is_err()
        );
        let unsigned_bundle = DsseDoc {
            payload_type: dsse::PAYLOAD_TYPE_POLICY_BUNDLE.into(),
            payload: "e30=".into(),
            signatures: vec![],
        };
        assert!(
            base(
                "00000000-0000-4000-8000-000000000205",
                OpenC2Action::Set,
                OpenC2Target::XdrConfig {
                    config_json: String::new(),
                    config_version: 0,
                    bundle_dsse: Some(unsigned_bundle),
                }
            )
            .validate_safety()
            .is_err()
        );

        // L1-MED-02 & 统一规范小写非零 UUID command_id 校验
        for bad_cid in [
            "",
            "../evil",
            "a/b",
            "a\\b",
            "cmd 1",
            "cmd\n1",
            "cmd\0id",
            "cmd-1",
            "cmd-550e8400-e29b-41d4-a716-446655440000",
            "00000000-0000-0000-0000-000000000000",
            "550E8400-E29B-41D4-A716-446655440000",
            "550e8400e29b41d4a716446655440000",
            "{550e8400-e29b-41d4-a716-446655440000}",
            "urn:uuid:550e8400-e29b-41d4-a716-446655440000",
            " 550e8400-e29b-41d4-a716-446655440000",
            "550e8400-e29b-41d4-a716-446655440000 ",
            "550e8400-e29b-41d4-a716-44665544000g",
        ] {
            assert!(
                !is_canonical_non_nil_uuid(bad_cid),
                "must reject {bad_cid:?}"
            );
            assert!(
                base(
                    bad_cid,
                    OpenC2Action::Delete,
                    OpenC2Target::XdrAgent {
                        target: String::new(),
                    },
                )
                .validate_safety()
                .is_err(),
                "非法 command_id 必须被拒绝：{bad_cid:?}"
            );
        }
        assert!(is_canonical_non_nil_uuid(
            "550e8400-e29b-41d4-a716-446655440000"
        ));
        assert!(is_canonical_non_nil_uuid(
            "00000000-0000-0000-0000-000000000001"
        ));

        // L1-MED-02：xdr_allow_endpoints 拒绝空白与控制字符
        for bad_ep in ["10.0.0.1:443\nDROP", "10.0.0.1 443", "10.0.0.1\t:443"] {
            assert!(
                base(
                    "00000000-0000-4000-8000-000000000206",
                    OpenC2Action::Contain,
                    OpenC2Target::Device {
                        xdr_allow_endpoints: vec![bad_ep.into()],
                    },
                )
                .validate_safety()
                .is_err(),
                "含空白/控制字符的 allow_endpoint 必须被拒绝：{bad_ep:?}"
            );
        }

        // L1-MED-02：OpenC2ArtifactSpec 校验 upload_url / upload_headers / expected_sha256 / max_bytes
        let mk_art = |mut f: Box<dyn FnMut(&mut OpenC2ArtifactSpec)>| {
            let mut spec = OpenC2ArtifactSpec {
                source_kind: OpenC2ArtifactSourceKind::FilePath,
                path: "/tmp/sample.bin".into(),
                pid: 0,
                process_guid: String::new(),
                container_id: String::new(),
                artifact_id: String::new(),
                upload_url: "https://s3.example/presigned".into(),
                upload_headers: BTreeMap::new(),
                max_bytes: 1024,
                compress_gzip: false,
                expected_sha256: String::new(),
            };
            f(&mut spec);
            base(
                "00000000-0000-4000-8000-000000000207",
                OpenC2Action::Copy,
                OpenC2Target::XdrArtifact(spec),
            )
        };

        assert!(
            mk_art(Box::new(|s| s.upload_url = "ftp://s3.example/x".into()))
                .validate_safety()
                .is_err()
        );
        assert!(
            mk_art(Box::new(
                |s| s.upload_url = "https://user:pass@s3.example/x".into()
            ))
            .validate_safety()
            .is_err()
        );
        assert!(
            mk_art(Box::new(
                |s| s.upload_url = "https://s3.example/x\r\nX-Inject: 1".into()
            ))
            .validate_safety()
            .is_err()
        );
        assert!(
            mk_art(Box::new(|s| s.max_bytes = MAX_ARTIFACT_BYTES + 1))
                .validate_safety()
                .is_err()
        );
        assert!(
            mk_art(Box::new(|s| s.expected_sha256 = "DEAD".into()))
                .validate_safety()
                .is_err()
        );
        assert!(
            mk_art(Box::new(|s| s.expected_sha256 = "A".repeat(64)))
                .validate_safety()
                .is_err()
        );
        for forbidden in [
            "Host",
            "content-length",
            "Transfer-Encoding",
            "Connection",
            "TE",
            "Upgrade",
        ] {
            let hdr = forbidden.to_string();
            assert!(
                mk_art(Box::new(move |s| {
                    s.upload_headers.insert(hdr.clone(), "evil".into());
                }))
                .validate_safety()
                .is_err(),
                "受限请求头 {forbidden} 必须拒绝"
            );
        }
        assert!(
            mk_art(Box::new(|s| {
                s.upload_headers
                    .insert("x-custom".into(), "ok\r\nInjected: 1".into());
            }))
            .validate_safety()
            .is_err()
        );
        // 空 upload_url（纯哈希校验短路模式）合法
        assert!(
            mk_art(Box::new(|s| s.upload_url.clear()))
                .validate_safety()
                .is_ok()
        );
    }

    #[test]
    fn http_poll_dtos_support_app_network_fields_and_legacy_compat() {
        let req = HttpPollRequest {
            agent_id: "agent-1".into(),
            config_version: 2,
            policy_version: 3,
            signer_key_epoch: 4,
            root_trust_version: 1,
            health: None,
            app_policy_version: 5,
            network_policy_version: 6,
        };
        let req_json = serde_json::to_string(&req).unwrap();
        assert_eq!(
            serde_json::from_str::<HttpPollRequest>(&req_json).unwrap(),
            req
        );

        let legacy_req: HttpPollRequest = serde_json::from_str(
            r#"{"agent_id":"a1","config_version":1,"policy_version":2,"signer_key_epoch":1,"root_trust_version":0}"#,
        )
        .unwrap();
        assert_eq!(legacy_req.app_policy_version, 0);
        assert_eq!(legacy_req.network_policy_version, 0);

        let resp = HttpPollResponse {
            app_policy_bundle_dsse: Some(DsseDoc::from_pb(&dummy_dsse(
                dsse::PAYLOAD_TYPE_POLICY_BUNDLE,
            ))),
            network_policy_bundle_dsse: Some(DsseDoc::from_pb(&dummy_dsse(
                dsse::PAYLOAD_TYPE_POLICY_BUNDLE,
            ))),
            workload_isolated: Some(true),
            next_poll_secs: Some(30),
            ..Default::default()
        };
        let resp_json = serde_json::to_string(&resp).unwrap();
        assert_eq!(
            serde_json::from_str::<HttpPollResponse>(&resp_json).unwrap(),
            resp
        );

        let legacy_resp: HttpPollResponse = serde_json::from_str(r#"{"commands":[]}"#).unwrap();
        assert!(legacy_resp.app_policy_bundle_dsse.is_none());
        assert!(legacy_resp.network_policy_bundle_dsse.is_none());
        assert_eq!(legacy_resp.workload_isolated, None);
    }
}
