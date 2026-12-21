//! 三级事件优先级分类、强类型信封元数据补齐与双通道分级反压出口。
//!
//! 优先级分级（见 openspec/specs/control-and-delivery/design.md）：
//! - `Critical` (3)：登录认证/清日志（3002）、内核模块加载（1005）、反弹 Shell `stdio_socket`、平台指令进程树、进程启动（1007/Launch）；
//!   走独立 `critical_tx` 队列并享有磁盘 `Spool` 最后 15% 专属应急容量；
//! - `Standard` (2)：敏感文件与持久化变更（1001、201002）、非平凡进程退出（1007/Terminate）、资产与软件包清单（5001、5020）；
//! - `Low` (1)：周期折叠汇总（`periodic`）、高频采样网络流与 DNS 查询（4001、4003）；
//!   在常规内存队列剩余容量低于 25% 水线时先行主动丢弃，保护 `Standard` 与 `Critical` 证据。

use serde_json::Value;
use tokio::sync::mpsc;

use xdr_proto::pb::{AgentEvent, EventPriority};

/// 高危核心事件专用内存通道深度
pub const CRITICAL_CHANNEL_CAPACITY: usize = 8 * 1024;
/// 常规与低优事件共用内存通道深度
pub const NORMAL_CHANNEL_CAPACITY: usize = 16 * 1024;
/// 常规通道剩余槽位低于 25%（4096）时，主动丢弃 `Low` 级采样/汇总噪声
pub const LOW_PRIORITY_RESERVE_SLOTS: usize = NORMAL_CHANNEL_CAPACITY / 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Priority {
    Low = 1,
    Standard = 2,
    Critical = 3,
}

impl Priority {
    pub fn as_proto(self) -> EventPriority {
        match self {
            Self::Low => EventPriority::Low,
            Self::Standard => EventPriority::Standard,
            Self::Critical => EventPriority::Critical,
        }
    }

    pub fn from_proto(raw: i32) -> Option<Self> {
        match EventPriority::try_from(raw).ok()? {
            EventPriority::Low => Some(Self::Low),
            EventPriority::Standard => Some(Self::Standard),
            EventPriority::Critical => Some(Self::Critical),
            EventPriority::Unspecified => None,
        }
    }
}

pub struct PriorityReceiver {
    pub critical: mpsc::Receiver<AgentEvent>,
    pub normal: mpsc::Receiver<AgentEvent>,
}

#[derive(Clone)]
pub struct PrioritySender {
    pub critical: mpsc::Sender<AgentEvent>,
    pub normal: mpsc::Sender<AgentEvent>,
}

pub fn channel() -> (PrioritySender, PriorityReceiver) {
    let (critical_tx, critical_rx) = mpsc::channel(CRITICAL_CHANNEL_CAPACITY);
    let (normal_tx, normal_rx) = mpsc::channel(NORMAL_CHANNEL_CAPACITY);
    (
        PrioritySender {
            critical: critical_tx,
            normal: normal_tx,
        },
        PriorityReceiver {
            critical: critical_rx,
            normal: normal_rx,
        },
    )
}

/// 补齐 `AgentEvent` 顶层强类型路由元数据（`activity_id`、`target_path`、`attributes`、`priority`）并返回定级结论。
pub fn enrich_and_classify(event: &mut AgentEvent) -> Priority {
    let parsed: Option<Value> = if event.raw_json.is_empty() {
        None
    } else {
        serde_json::from_str(&event.raw_json).ok()
    };

    if event.activity_id == 0
        && let Some(act) = parsed
            .as_ref()
            .and_then(|v| v.get("activity_id"))
            .and_then(Value::as_u64)
            .and_then(|a| u32::try_from(a).ok())
    {
        event.activity_id = act;
    }

    let mut is_periodic = false;
    let mut is_stdio_socket = false;
    let mut is_platform_cmd = false;
    let mut is_log_cleared = event
        .attributes
        .get("log_cleared")
        .is_some_and(|s| s == "true");
    let mut is_lsm_or_enforcement = event
        .attributes
        .get("lsm_hook")
        .is_some_and(|s| !s.trim().is_empty())
        || event
            .attributes
            .get("enforcement_action")
            .is_some_and(|s| !s.trim().is_empty());

    if let Some(v) = parsed.as_ref() {
        // L1-MED-05：仅 `true` 或对象 `{...}` 视为周期折叠汇总，拒绝将 `false`/`null` 误判降级
        if matches!(
            v.get("periodic"),
            Some(Value::Bool(true) | Value::Object(_))
        ) {
            is_periodic = true;
            event
                .attributes
                .entry("periodic".into())
                .or_insert_with(|| "true".into());
        }
        // L1-MED-05：`stdio_socket` 为 `null` 或 `false` 时不视为反弹 Shell
        if let Some(stdio) = v.get("stdio_socket")
            && !matches!(stdio, Value::Null | Value::Bool(false))
        {
            is_stdio_socket = true;
            event
                .attributes
                .entry("stdio_socket".into())
                .or_insert_with(|| "tcp".into());
        }
        if let Some(cmd_uid) = v
            .get("platform_command")
            .and_then(|c| c.get("uid"))
            .and_then(Value::as_str)
        {
            is_platform_cmd = true;
            event
                .attributes
                .entry("platform_command".into())
                .or_insert_with(|| cmd_uid.to_string());
        }
        if let Some(container_obj) = v.get("container").and_then(Value::as_object) {
            for (json_key, attr_key) in [
                ("uid", "container_uid"),
                ("runtime", "container.runtime"),
                ("k8s_namespace", "k8s.namespace.name"),
                ("pod_name", "k8s.pod.name"),
                ("pod_uid", "k8s.pod.uid"),
                ("container_name", "k8s.container.name"),
                ("container_image", "container.image.name"),
            ] {
                if let Some(clean) = container_obj
                    .get(json_key)
                    .and_then(Value::as_str)
                    .and_then(sanitize_attr_value)
                {
                    upsert_non_empty_attr(&mut event.attributes, attr_key, clean);
                }
            }
            let cid = container_obj
                .get("id")
                .and_then(Value::as_str)
                .and_then(sanitize_attr_value)
                .or_else(|| {
                    container_obj
                        .get("uid")
                        .and_then(Value::as_str)
                        .and_then(sanitize_attr_value)
                });
            if let Some(clean) = cid {
                upsert_non_empty_attr(&mut event.attributes, "container.id", clean);
            }
        }
        if v.get("log_cleared").and_then(Value::as_bool) == Some(true) {
            is_log_cleared = true;
            event
                .attributes
                .entry("log_cleared".into())
                .or_insert_with(|| "true".into());
        }
        if v.get("lsm_hook")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
            || v.get("enforcement_action")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
        {
            is_lsm_or_enforcement = true;
        }

        if event.target_path.is_empty()
            && let Some(path) = extract_target_path(event.class_uid, v)
        {
            event.target_path = path.to_string();
        }
    }

    let prio = match Priority::from_proto(event.priority) {
        Some(explicit) => explicit,
        None => classify(
            event.class_uid,
            event.activity_id,
            is_periodic,
            is_stdio_socket,
            is_platform_cmd,
            is_log_cleared,
            is_lsm_or_enforcement,
        ),
    };
    event.priority = prio.as_proto() as i32;
    prio
}

fn sanitize_attr_value(raw: &str) -> Option<String> {
    const MAX_ATTR_BYTES: usize = 256;
    let mut cleaned = String::with_capacity(raw.len().min(MAX_ATTR_BYTES));
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        if cleaned.len() + ch.len_utf8() > MAX_ATTR_BYTES {
            break;
        }
        cleaned.push(ch);
    }
    let trimmed = cleaned.trim().to_string();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn upsert_non_empty_attr(
    attrs: &mut std::collections::HashMap<String, String>,
    key: &str,
    val: String,
) {
    match attrs.get_mut(key) {
        Some(existing) if !existing.trim().is_empty() => {}
        Some(existing) => *existing = val,
        None => {
            attrs.insert(key.to_string(), val);
        }
    }
}

fn extract_target_path(class_uid: u32, v: &Value) -> Option<&str> {
    match class_uid {
        1007 => v
            .pointer("/process/file/path")
            .and_then(Value::as_str)
            .or_else(|| v.pointer("/process/name").and_then(Value::as_str)),
        1001 | 201002 => v
            .pointer("/file/path")
            .and_then(Value::as_str)
            .or_else(|| v.pointer("/reg_key/path").and_then(Value::as_str)),
        1005 => v
            .pointer("/module/path")
            .and_then(Value::as_str)
            .or_else(|| v.pointer("/module/name").and_then(Value::as_str)),
        4003 => v.pointer("/query/hostname").and_then(Value::as_str),
        _ => None,
    }
}

fn classify(
    class_uid: u32,
    activity_id: u32,
    is_periodic: bool,
    is_stdio_socket: bool,
    is_platform_cmd: bool,
    is_log_cleared: bool,
    is_lsm_or_enforcement: bool,
) -> Priority {
    // 安全日志清空、内核 LSM 挂点与主动防护阻断/审计事件一律提升为 Critical
    if is_log_cleared || is_lsm_or_enforcement {
        return Priority::Critical;
    }
    match class_uid {
        // 认证、账户变更、安全日志被清空、内核模块装卸一律最高优先级
        3002 | 1005 => Priority::Critical,
        // 进程活动：周期折叠汇总降为 Low；反弹 Shell、平台指令树与进程启动定为 Critical；常规退出为 Standard
        1007 => {
            if is_periodic && !is_stdio_socket && !is_platform_cmd {
                Priority::Low
            } else if is_stdio_socket || is_platform_cmd || activity_id == 1 {
                Priority::Critical
            } else {
                Priority::Standard
            }
        }
        // 采样网络流与 DNS 查询定为 Low，突发流量洪峰时先行丢弃以保护主机关键动作
        4001 | 4003 => Priority::Low,
        // 敏感文件、注册表持久化、监听与软件资产清单定为 Standard
        _ => Priority::Standard,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_and_populates_typed_envelope_fields() {
        // 1. 进程启动 -> Critical + 提取路径与 activity_id
        let mut proc_launch = AgentEvent {
            class_uid: 1007,
            raw_json: r#"{"activity_id":1,"process":{"name":"bash","file":{"path":"/bin/bash"}},"container":{"uid":"c123456789ab"}}"#.into(),
            ..Default::default()
        };
        assert_eq!(enrich_and_classify(&mut proc_launch), Priority::Critical);
        assert_eq!(proc_launch.activity_id, 1);
        assert_eq!(proc_launch.target_path, "/bin/bash");
        assert_eq!(proc_launch.priority, EventPriority::Critical as i32);
        assert_eq!(
            proc_launch
                .attributes
                .get("container_uid")
                .map(String::as_str),
            Some("c123456789ab")
        );

        // 1b. K8s container 元数据提升与控制字符清洗 + 空串覆盖
        let mut k8s_ev = AgentEvent {
            class_uid: 1001,
            raw_json: r#"{"activity_id":2,"file":{"path":"/etc/shadow"},"container":{"runtime":"containerd","uid":"4f1c2a3b5d6e","id":"4f1c2a3b5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7a8","k8s_namespace":"edge\u0007","pod_name":"halo-abc","pod_uid":"uid-1","container_name":"halo","container_image":"localhost/xdr/halo:2.20"}}"#.into(),
            attributes: [("k8s.namespace.name".into(), "   ".into())].into_iter().collect(),
            ..Default::default()
        };
        assert_eq!(enrich_and_classify(&mut k8s_ev), Priority::Standard);
        assert_eq!(
            k8s_ev
                .attributes
                .get("k8s.namespace.name")
                .map(String::as_str),
            Some("edge")
        );
        assert_eq!(
            k8s_ev.attributes.get("k8s.pod.name").map(String::as_str),
            Some("halo-abc")
        );
        assert_eq!(
            k8s_ev
                .attributes
                .get("k8s.container.name")
                .map(String::as_str),
            Some("halo")
        );
        assert_eq!(
            k8s_ev.attributes.get("container.id").map(String::as_str),
            Some("4f1c2a3b5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7a8")
        );
        assert_eq!(
            k8s_ev
                .attributes
                .get("container.runtime")
                .map(String::as_str),
            Some("containerd")
        );

        // 2. 周期折叠汇总 -> Low
        let mut periodic = AgentEvent {
            class_uid: 1007,
            raw_json: r#"{"activity_id":99,"periodic":{"count":25},"process":{"name":"ps"}}"#
                .into(),
            ..Default::default()
        };
        assert_eq!(enrich_and_classify(&mut periodic), Priority::Low);
        assert_eq!(
            periodic.attributes.get("periodic").map(String::as_str),
            Some("true")
        );

        // 3. 反弹 Shell stdio_socket（即使 activity_id=99）-> Critical
        let mut revshell = AgentEvent {
            class_uid: 1007,
            raw_json: r#"{"activity_id":99,"stdio_socket":{"fd":0,"protocol":"tcp"},"process":{"file":{"path":"/usr/bin/python3"}}}"#.into(),
            ..Default::default()
        };
        assert_eq!(enrich_and_classify(&mut revshell), Priority::Critical);
        assert_eq!(
            revshell.attributes.get("stdio_socket").map(String::as_str),
            Some("tcp")
        );

        // 4. 敏感文件修改 -> Standard + file.path
        let mut file_mod = AgentEvent {
            class_uid: 1001,
            raw_json: r#"{"activity_id":3,"file":{"path":"/etc/ssh/sshd_config"}}"#.into(),
            ..Default::default()
        };
        assert_eq!(enrich_and_classify(&mut file_mod), Priority::Standard);
        assert_eq!(file_mod.target_path, "/etc/ssh/sshd_config");

        // 5. 网络连接与 DNS -> Low
        let mut dns = AgentEvent {
            class_uid: 4003,
            raw_json: r#"{"activity_id":2,"query":{"hostname":"c2.invalid"}}"#.into(),
            ..Default::default()
        };
        assert_eq!(enrich_and_classify(&mut dns), Priority::Low);
        assert_eq!(dns.target_path, "c2.invalid");

        // 6. SSH 授权公钥盘点快照（class_uid=5001）-> Standard，且原样保留快照属性与跨机因果坐标
        let mut attrs = std::collections::HashMap::new();
        attrs.insert("xdr.snapshot.kind".into(), "ssh_authorized_keys".into());
        attrs.insert("xdr.snapshot.id".into(), "snap-01".into());
        attrs.insert("xdr.snapshot.index".into(), "0".into());
        attrs.insert("xdr.snapshot.total".into(), "1".into());
        let mut ssh_snapshot = AgentEvent {
            class_uid: 5001,
            raw_json: r#"{"activity_id":2,"keys":[{"account":"root","fingerprint":"SHA256:abc"}]}"#
                .into(),
            nat_conn_tuple: "tcp:203.0.113.1:5000>10.0.0.1:22".into(),
            trace_id: "0123456789abcdef0123456789abcdef".into(),
            span_id: "0123456789abcdef".into(),
            session_uid: "sess-ssh-1".into(),
            cgroup_id: 12345,
            attributes: attrs,
            ..Default::default()
        };
        assert_eq!(enrich_and_classify(&mut ssh_snapshot), Priority::Standard);
        assert_eq!(ssh_snapshot.activity_id, 2);
        assert_eq!(ssh_snapshot.priority, EventPriority::Standard as i32);
        assert_eq!(
            ssh_snapshot
                .attributes
                .get("xdr.snapshot.kind")
                .map(String::as_str),
            Some("ssh_authorized_keys")
        );
        assert_eq!(ssh_snapshot.cgroup_id, 12345);
        assert_eq!(ssh_snapshot.session_uid, "sess-ssh-1");
    }

    #[test]
    fn enforces_truthiness_u32_overflow_and_promotes_log_cleared_and_lsm_enforcement() {
        // 1. periodic: false / null 不得将进程启动误判降级为 Low
        for raw in [
            r#"{"activity_id":1,"periodic":false,"process":{"name":"bash"}}"#,
            r#"{"activity_id":1,"periodic":null,"process":{"name":"bash"}}"#,
        ] {
            let mut ev = AgentEvent {
                class_uid: 1007,
                raw_json: raw.into(),
                ..Default::default()
            };
            assert_eq!(enrich_and_classify(&mut ev), Priority::Critical);
            assert!(!ev.attributes.contains_key("periodic"));
        }

        // periodic: true 正常降级为 Low
        let mut periodic_bool = AgentEvent {
            class_uid: 1007,
            raw_json: r#"{"activity_id":1,"periodic":true,"process":{"name":"ps"}}"#.into(),
            ..Default::default()
        };
        assert_eq!(enrich_and_classify(&mut periodic_bool), Priority::Low);
        assert_eq!(
            periodic_bool.attributes.get("periodic").map(String::as_str),
            Some("true")
        );

        // 2. stdio_socket: false / null 不得误判为反弹 Shell 升级为 Critical
        for raw in [
            r#"{"activity_id":2,"stdio_socket":false,"process":{"name":"ls"}}"#,
            r#"{"activity_id":2,"stdio_socket":null,"process":{"name":"ls"}}"#,
        ] {
            let mut ev = AgentEvent {
                class_uid: 1007,
                raw_json: raw.into(),
                ..Default::default()
            };
            assert_eq!(enrich_and_classify(&mut ev), Priority::Standard);
            assert!(!ev.attributes.contains_key("stdio_socket"));
        }

        // 3. activity_id 超出 u32 范围（如 (1 << 32) + 1）不得截断成 1 误判为进程启动
        let mut overflow_act = AgentEvent {
            class_uid: 1007,
            raw_json: r#"{"activity_id":4294967297,"process":{"name":"cat"}}"#.into(),
            ..Default::default()
        };
        assert_eq!(enrich_and_classify(&mut overflow_act), Priority::Standard);
        assert_eq!(overflow_act.activity_id, 0);

        // 4. log_cleared: true 在任意 class_uid 上均提升为 Critical
        let mut log_clr = AgentEvent {
            class_uid: 6003,
            raw_json: r#"{"activity_id":1,"log_cleared":true}"#.into(),
            ..Default::default()
        };
        assert_eq!(enrich_and_classify(&mut log_clr), Priority::Critical);
        assert_eq!(
            log_clr.attributes.get("log_cleared").map(String::as_str),
            Some("true")
        );

        // 5. lsm_hook / enforcement_action 事件（即使 class_uid 为 4001/1001）一律提升为 Critical
        let mut lsm_net = AgentEvent {
            class_uid: 4001,
            raw_json: r#"{"activity_id":1}"#.into(),
            ..Default::default()
        };
        lsm_net
            .attributes
            .insert("lsm_hook".into(), "socket_connect".into());
        assert_eq!(enrich_and_classify(&mut lsm_net), Priority::Critical);

        let mut rasp_block = AgentEvent {
            class_uid: 4001,
            raw_json: r#"{"activity_id":1}"#.into(),
            ..Default::default()
        };
        rasp_block
            .attributes
            .insert("enforcement_action".into(), "block_request".into());
        assert_eq!(enrich_and_classify(&mut rasp_block), Priority::Critical);
    }
}
