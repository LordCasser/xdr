//! 声明式内核 LSM 安全策略领域模型（融合 Cilium Tetragon Selectors/Stateful 模型与控制面三档防护原语）。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::abi;

fn default_true() -> bool {
    true
}

/// 与控制面严格对齐的三档防护运行模式（外加 Disabled 空态）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionMode {
    /// 未启用任何内核 LSM 规则
    #[default]
    Disabled,
    /// 纯观测影子试运行：完整执行选择器匹配与状态转移，上报 `would_block=true` 审计事件但固定放行
    #[serde(alias = "observeOnly")]
    ObserveOnly,
    /// 兼容阻断防护：同步返回负错误码拒绝危险调用，但将 `Sigkill` 降级为仅拒绝调用以免误杀共享宿主进程
    Compatible,
    /// 强阻断防护：完整执行同步错误码拒绝、内核态 `SIGKILL` 进程强杀及探针全套自保护
    Enforcing,
}

impl ProtectionMode {
    pub fn to_abi(self) -> u32 {
        match self {
            Self::Disabled => abi::MODE_DISABLED,
            Self::ObserveOnly => abi::MODE_OBSERVE_ONLY,
            Self::Compatible => abi::MODE_COMPATIBLE,
            Self::Enforcing => abi::MODE_ENFORCING,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::ObserveOnly => "observe_only",
            Self::Compatible => "compatible",
            Self::Enforcing => "enforcing",
        }
    }
}

/// 探针自身内核级自保护配置（在 `Enforcing` 模式下激活内核阻断）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SelfDefenseConfig {
    /// 拦截非 PID 1 / 非自身进程对 `xdr-agent` 的 `task_kill` 与 `ptrace`
    #[serde(default = "default_true", alias = "protect_process")]
    pub protect_process: bool,
    /// 拦截非自身进程对 Agent 二进制、mTLS 私钥证书与状态策略文件的写入、删除和重命名
    #[serde(default = "default_true", alias = "protect_files")]
    pub protect_files: bool,
    /// 拦截非自身进程通过 `lsm/bpf` / `lsm/bpf_map` 篡改或卸载探针 BPF 对象
    #[serde(default = "default_true", alias = "protect_bpf")]
    pub protect_bpf: bool,
    /// 拦截非自身进程通过 `lsm/sb_mount` 挂载遮蔽探针受保护配置与状态目录
    #[serde(default = "default_true", alias = "protect_mounts")]
    pub protect_mounts: bool,
}

impl Default for SelfDefenseConfig {
    fn default() -> Self {
        Self {
            protect_process: true,
            protect_files: true,
            protect_bpf: true,
            protect_mounts: true,
        }
    }
}

impl SelfDefenseConfig {
    pub fn to_flags(self) -> u32 {
        let mut flags = 0u32;
        if self.protect_process {
            flags |= abi::SD_PROTECT_PROCESS;
        }
        if self.protect_files {
            flags |= abi::SD_PROTECT_FILES;
        }
        if self.protect_bpf {
            flags |= abi::SD_PROTECT_BPF;
        }
        if self.protect_mounts {
            flags |= abi::SD_PROTECT_MOUNTS;
        }
        flags
    }
}

/// 受支持的固定非 TOCTOU 内核 LSM 安全决策挂点。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookPoint {
    #[serde(alias = "bprm_check_security", alias = "processExec")]
    ProcessExec,
    #[serde(alias = "file_open", alias = "fileOpen")]
    FileOpen,
    #[serde(alias = "inode_unlink", alias = "fileUnlink")]
    FileUnlink,
    #[serde(alias = "inode_rename", alias = "fileRename")]
    FileRename,
    #[serde(alias = "socket_connect", alias = "socketConnect")]
    SocketConnect,
    #[serde(alias = "socket_bind", alias = "socketBind")]
    SocketBind,
    #[serde(alias = "ptrace_access_check")]
    Ptrace,
    #[serde(alias = "kernel_read_file", alias = "kernelModuleLoad")]
    KernelModuleLoad,
    #[serde(alias = "socket_sendmsg", alias = "socketSendmsg")]
    SocketSendmsg,
    #[serde(alias = "file_mprotect", alias = "memory_exec", alias = "memoryExec")]
    MemoryExec,
    #[serde(
        alias = "task_fix_setuid",
        alias = "cred_escalate",
        alias = "credEscalate"
    )]
    CredEscalate,
}

impl HookPoint {
    pub fn to_abi(self) -> u16 {
        match self {
            Self::ProcessExec => abi::HOOK_PROCESS_EXEC,
            Self::FileOpen => abi::HOOK_FILE_OPEN,
            Self::FileUnlink => abi::HOOK_FILE_UNLINK,
            Self::FileRename => abi::HOOK_FILE_RENAME,
            Self::SocketConnect => abi::HOOK_SOCKET_CONNECT,
            Self::SocketBind => abi::HOOK_SOCKET_BIND,
            Self::Ptrace => abi::HOOK_PTRACE,
            Self::KernelModuleLoad => abi::HOOK_KERNEL_MODULE,
            Self::SocketSendmsg => abi::HOOK_SOCKET_SENDMSG,
            Self::MemoryExec => abi::HOOK_MEMORY_EXEC,
            Self::CredEscalate => abi::HOOK_CRED_ESCALATE,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StringOp {
    #[serde(alias = "In", alias = "Equal", alias = "in", alias = "equal")]
    In,
    #[serde(
        alias = "NotIn",
        alias = "NotEqual",
        alias = "notIn",
        alias = "not_equal"
    )]
    NotIn,
    #[serde(alias = "Prefix")]
    Prefix,
    #[serde(alias = "NotPrefix", alias = "notPrefix")]
    NotPrefix,
    #[serde(alias = "Postfix", alias = "Suffix", alias = "suffix")]
    Postfix,
    #[serde(alias = "NotPostfix", alias = "NotSuffix", alias = "notPostfix")]
    NotPostfix,
    #[serde(alias = "Contains")]
    Contains,
    #[serde(alias = "NotContains", alias = "notContains")]
    NotContains,
}

impl StringOp {
    pub fn to_abi(self) -> u8 {
        match self {
            Self::In => abi::STR_OP_EXACT,
            Self::NotIn => abi::STR_OP_NOT_EXACT,
            Self::Prefix => abi::STR_OP_PREFIX,
            Self::NotPrefix => abi::STR_OP_NOT_PREFIX,
            Self::Postfix => abi::STR_OP_POSTFIX,
            Self::NotPostfix => abi::STR_OP_NOT_POSTFIX,
            Self::Contains => abi::STR_OP_CONTAINS,
            Self::NotContains => abi::STR_OP_NOT_CONTAINS,
        }
    }

    pub fn is_negative(self) -> bool {
        matches!(
            self,
            Self::NotIn | Self::NotPrefix | Self::NotPostfix | Self::NotContains
        )
    }
}

/// 命令行参数匹配谓词（仅 `ProcessExec` 有效，内核态有界窗口 256 字节，模式上限 64 字节）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArgsPredicate {
    pub operator: StringOp,
    pub values: Vec<String>,
    /// 开启后内核将在 `bprm_committed_creds`（页表切换后）对 `mm->arg_start..arg_end` 二次复核，阻断并发 TOCTOU 篡改
    #[serde(default, alias = "strict_zero_toctou")]
    pub strict_zero_toctou: bool,
}

/// 命名集合（`networkSets` / `pathSets`）引用谓词。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetPredicate {
    pub set: String,
    #[serde(default)]
    pub negate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BinaryPredicate {
    pub operator: StringOp,
    pub values: Vec<String>,
    /// 命中该规则时是否向子孙进程传播染色与状态（仅 `ProcessExec` 有效）
    #[serde(default, alias = "follow_children")]
    pub follow_children: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOp {
    Read,
    Write,
    Append,
    Exec,
    Unlink,
    Rename,
}

impl FileOp {
    pub fn to_bit(self) -> u32 {
        match self {
            Self::Read => abi::ACC_READ,
            Self::Write => abi::ACC_WRITE,
            Self::Append => abi::ACC_APPEND,
            Self::Exec => abi::ACC_EXEC,
            Self::Unlink => abi::ACC_UNLINK,
            Self::Rename => abi::ACC_RENAME,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathPredicate {
    pub operator: StringOp,
    pub values: Vec<String>,
    /// 限定触发的访问类型集合；为空表示任意访问均匹配
    #[serde(default)]
    pub operations: Vec<FileOp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetProto {
    Tcp,
    Udp,
}

impl NetProto {
    pub fn to_abi(self) -> u8 {
        match self {
            Self::Tcp => abi::IPPROTO_TCP_VAL,
            Self::Udp => abi::IPPROTO_UDP_VAL,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRange {
    pub min: u16,
    pub max: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NetworkPredicate {
    /// IPv4 或 IPv6 CIDR（如 `"169.254.169.254/32"`、`"10.0.0.0/8"`、`"::/0"`）
    pub cidrs: Vec<String>,
    /// 为 `true` 时表示匹配**不在**上述 CIDR 内的目标地址（如“禁止连出私网之外的公网地址”）
    #[serde(alias = "negate_cidrs")]
    pub negate_cidrs: bool,
    pub ports: Vec<PortRange>,
    pub protocol: Option<NetProto>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UidRange {
    pub min: u32,
    pub max: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateMatchOp {
    #[serde(alias = "Equal")]
    Equal,
    #[serde(alias = "NotEqual", alias = "notEqual")]
    NotEqual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatePredicate {
    pub operator: StateMatchOp,
    pub value: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ProcessPredicate {
    #[serde(alias = "uid_range")]
    pub uid_range: Option<UidRange>,
    #[serde(alias = "negate_uid")]
    pub negate_uid: bool,
    #[serde(alias = "in_container")]
    pub in_container: Option<bool>,
    #[serde(default, rename = "parentInContainer", alias = "parent_in_container")]
    pub parent_in_container: Option<bool>,
    #[serde(alias = "suid_or_sgid")]
    pub suid_or_sgid: Option<bool>,
    #[serde(alias = "match_state")]
    pub match_state: Option<StatePredicate>,
}

/// 单个选择器：内部所有非空条件按逻辑 `AND` 求值；同一条规则的多个 `RuleSelector` 按逻辑 `OR` 求值。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RuleSelector {
    #[serde(alias = "match_binaries")]
    pub match_binaries: Option<BinaryPredicate>,
    #[serde(alias = "match_parent_binaries")]
    pub match_parent_binaries: Option<BinaryPredicate>,
    #[serde(alias = "match_paths")]
    pub match_paths: Option<PathPredicate>,
    #[serde(alias = "match_args")]
    pub match_args: Option<ArgsPredicate>,
    #[serde(alias = "match_network")]
    pub match_network: Option<NetworkPredicate>,
    #[serde(alias = "match_network_set")]
    pub match_network_set: Option<SetPredicate>,
    #[serde(alias = "match_path_set")]
    pub match_path_set: Option<SetPredicate>,
    #[serde(alias = "match_process")]
    pub match_process: Option<ProcessPredicate>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    /// 仅发送审计事件，不阻断系统调用
    #[serde(alias = "Post", alias = "audit", alias = "log")]
    Post,
    /// 同步返回负错误码阻断当前系统调用（默认 `-EPERM`）
    #[serde(alias = "Override", alias = "deny", alias = "block")]
    Override,
    /// 同步返回负错误码阻断系统调用，并向当前违规进程立即发送内核态 `SIGKILL`
    #[serde(alias = "Sigkill", alias = "kill")]
    Sigkill,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", content = "value", rename_all = "snake_case")]
pub enum StateMutation {
    Set(u64),
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleAction {
    pub kind: ActionKind,
    /// 可选自定义负错误码（如 `-1` = `-EPERM`，`-13` = `-EACCES`；正数也会被规范化为负值）
    #[serde(default)]
    pub errno: Option<i32>,
    /// 命中规则时对进程运行时状态变量的修改（支撑 Tetragon v1.8 式多阶段有状态阻断）
    #[serde(default, alias = "update_state")]
    pub update_state: Option<StateMutation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyRule {
    pub id: String,
    #[serde(default, alias = "ioa_id")]
    pub ioa_id: Option<String>,
    pub hook: HookPoint,
    #[serde(default)]
    pub selectors: Vec<RuleSelector>,
    pub action: RuleAction,
}

/// 顶层声明式内核 LSM 安全策略包。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LsmPolicy {
    pub version: u64,
    pub mode: ProtectionMode,
    #[serde(alias = "self_defense")]
    pub self_defense: SelfDefenseConfig,
    /// 命名 IPv4/IPv6 CIDR 集合（供 `matchNetworkSet` 引用，编译为双槽 `LPM_TRIE` 索引）
    #[serde(default, alias = "network_sets")]
    pub network_sets: BTreeMap<String, Vec<String>>,
    /// 命名精确绝对路径集合（供 `matchPathSet` 引用，编译为双槽 `HASH` 索引）
    #[serde(default, alias = "path_sets")]
    pub path_sets: BTreeMap<String, Vec<String>>,
    pub rules: Vec<PolicyRule>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_deserialization_preserves_legacy_defaults_and_supports_new_aliases() {
        // 旧版策略 JSON 省略 selfDefense.protectBpf/protectMounts、networkSets、pathSets、matchArgs
        let legacy_json = r#"{
            "version": 1,
            "mode": "enforcing",
            "selfDefense": { "protectProcess": true, "protectFiles": false },
            "rules": [{
                "id": "r1",
                "hook": "file_open",
                "selectors": [{ "matchPaths": { "operator": "in", "values": ["/etc/shadow"] } }],
                "action": { "kind": "override" }
            }]
        }"#;
        let legacy: LsmPolicy = serde_json::from_str(legacy_json).unwrap();
        assert!(legacy.self_defense.protect_process);
        assert!(!legacy.self_defense.protect_files);
        assert!(legacy.self_defense.protect_bpf);
        assert!(legacy.self_defense.protect_mounts);
        assert!(legacy.network_sets.is_empty());
        assert!(legacy.path_sets.is_empty());

        // 新版策略 JSON：别名 file_mprotect / task_fix_setuid / socket_sendmsg / matchArgs / sets
        let modern_json = r#"{
            "version": 2,
            "mode": "enforcing",
            "networkSets": { "bad": ["198.51.100.0/24"] },
            "pathSets": { "keys": ["/etc/shadow"] },
            "rules": [
                {
                    "id": "m1",
                    "hook": "file_mprotect",
                    "selectors": [{ "matchProcess": { "inContainer": true, "parentInContainer": true } }],
                    "action": { "kind": "sigkill" }
                },
                {
                    "id": "c1",
                    "hook": "task_fix_setuid",
                    "selectors": [{ "matchProcess": { "inContainer": true, "parent_in_container": false } }],
                    "action": { "kind": "override" }
                },
                {
                    "id": "s1",
                    "hook": "socket_sendmsg",
                    "selectors": [{ "matchNetworkSet": { "set": "bad" } }],
                    "action": { "kind": "override" }
                },
                {
                    "id": "a1",
                    "hook": "process_exec",
                    "selectors": [{
                        "matchArgs": {
                            "operator": "NotContains",
                            "values": ["--safe"],
                            "strictZeroToctou": true
                        },
                        "matchPathSet": { "set": "keys", "negate": true }
                    }],
                    "action": { "kind": "post" }
                }
            ]
        }"#;
        let modern: LsmPolicy = serde_json::from_str(modern_json).unwrap();
        assert_eq!(modern.rules[0].hook, HookPoint::MemoryExec);
        assert_eq!(
            modern.rules[0].selectors[0]
                .match_process
                .as_ref()
                .and_then(|p| p.parent_in_container),
            Some(true)
        );
        assert_eq!(modern.rules[1].hook, HookPoint::CredEscalate);
        assert_eq!(
            modern.rules[1].selectors[0]
                .match_process
                .as_ref()
                .and_then(|p| p.parent_in_container),
            Some(false)
        );
        assert_eq!(modern.rules[2].hook, HookPoint::SocketSendmsg);
        let args = modern.rules[3].selectors[0].match_args.as_ref().unwrap();
        assert_eq!(args.operator, StringOp::NotContains);
        assert!(args.operator.is_negative());
        assert!(args.strict_zero_toctou);
        assert!(
            modern.rules[3].selectors[0]
                .match_path_set
                .as_ref()
                .unwrap()
                .negate
        );
    }
}
