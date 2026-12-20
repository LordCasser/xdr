//! Windows Security 4624 `TargetLogonId` (LUID) → 进程令牌 `TokenStatistics.AuthenticationId` 会话桥接表。
//!
//! 解决 Windows 侧横向移动（SMB/WMI/WinRM/RDP，`LogonType` 3/8/9/10）认证事件与后续拉起进程树割裂的问题：
//! - `authwatch_win` 在收到成功的 Security 4624 时登记非系统远程会话 LUID，在收到 4634/4647 注销时及时移除；
//! - `windows` 在进程启动读取令牌 `TokenStatistics.AuthenticationId` 时按 LUID 反查（真 LRU 刷新活跃度），
//!   自动给进程及其派生子进程打上 `login_session` 与 `AgentEvent.session_uid`。
//!
//! 本模块纯内存且不依赖 Win32 API，在所有平台均可编译与单测。

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MAX_SESSIONS: usize = 4_096;
const SESSION_TTL: Duration = Duration::from_secs(24 * 60 * 60);

struct SessionEntry {
    value: Arc<serde_json::Value>,
    inserted_at: Instant,
    seq: u64,
}

#[derive(Default)]
struct LogonSessionTable {
    entries: HashMap<u64, SessionEntry>,
    order: VecDeque<(u64, u64)>,
    next_seq: u64,
}

impl LogonSessionTable {
    fn insert_at(&mut self, luid: u64, value: Arc<serde_json::Value>, now: Instant) {
        if !self.entries.contains_key(&luid) && self.entries.len() >= MAX_SESSIONS {
            self.prune_expired(now);
            while self.entries.len() >= MAX_SESSIONS {
                let Some((old_luid, old_seq)) = self.order.pop_front() else {
                    self.entries.clear();
                    break;
                };
                if self
                    .entries
                    .get(&old_luid)
                    .is_some_and(|e| e.seq == old_seq)
                {
                    self.entries.remove(&old_luid);
                }
            }
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        self.entries.insert(
            luid,
            SessionEntry {
                value,
                inserted_at: now,
                seq,
            },
        );
        self.order.push_back((luid, seq));
        if self.order.len() > MAX_SESSIONS * 2 {
            self.order
                .retain(|&(id, s)| self.entries.get(&id).is_some_and(|e| e.seq == s));
        }
    }

    fn lookup_at(&mut self, luid: u64, now: Instant) -> Option<Arc<serde_json::Value>> {
        let expired = self
            .entries
            .get(&luid)
            .is_some_and(|e| now.saturating_duration_since(e.inserted_at) >= SESSION_TTL);
        if expired {
            self.entries.remove(&luid);
            return None;
        }
        let entry = self.entries.get_mut(&luid)?;
        // L2-18：真 LRU 活跃刷新——每次命中查询都推进 seq 并推入队尾，保护活跃长驻远程会话不被会话抖动 FIFO 挤出
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        entry.seq = seq;
        let value = entry.value.clone();
        self.order.push_back((luid, seq));
        if self.order.len() > MAX_SESSIONS * 2 {
            self.order
                .retain(|&(id, s)| self.entries.get(&id).is_some_and(|e| e.seq == s));
        }
        Some(value)
    }

    fn remove(&mut self, luid: u64) -> bool {
        self.entries.remove(&luid).is_some()
    }

    fn prune_expired(&mut self, now: Instant) {
        self.entries
            .retain(|_, e| now.saturating_duration_since(e.inserted_at) < SESSION_TTL);
        self.order
            .retain(|&(id, s)| self.entries.get(&id).is_some_and(|e| e.seq == s));
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

fn table() -> &'static Mutex<LogonSessionTable> {
    static TABLE: OnceLock<Mutex<LogonSessionTable>> = OnceLock::new();
    TABLE.get_or_init(Default::default)
}

/// 解析 Windows Event XML 中的十六进制 LUID（如 `"0x3e7"` / `"0X00ABC"`），拒绝 `0` 或无 `0x` 前缀。
pub fn parse_luid_hex(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))?;
    if hex.is_empty() {
        return None;
    }
    u64::from_str_radix(hex, 16).ok().filter(|&v| v != 0)
}

/// 将 Win32 `LUID { HighPart: i32, LowPart: u32 }` 无损合成为 64 位 LUID 键。
pub fn luid_from_parts(high_part: i32, low_part: u32) -> u64 {
    ((high_part as u32 as u64) << 32) | (low_part as u64)
}

/// 是否为系统内置会话 LUID（0 / SYSTEM `0x3e7` / LOCAL SERVICE `0x3e5` / NETWORK SERVICE `0x3e4`）。
pub fn is_system_luid(luid: u64) -> bool {
    matches!(luid, 0 | 0x3e7 | 0x3e5 | 0x3e4)
}

/// 构造 4624 远程登录会话 JSON 对象；不符合远程交互/网络登录条件的返回 `None`。
fn build_4624_session(
    luid_hex: &str,
    logon_type: &str,
    user: &str,
    domain: &str,
    src_ip: &str,
    src_port: &str,
    auth_pkg: &str,
) -> Option<(u64, Arc<serde_json::Value>)> {
    let logon_type_num: u32 = match logon_type.trim() {
        "3" => 3,
        "8" => 8,
        "9" => 9,
        "10" => 10,
        _ => return None,
    };
    let luid = parse_luid_hex(luid_hex)?;
    if is_system_luid(luid) {
        return None;
    }
    let ip = src_ip.trim().parse::<IpAddr>().ok()?.to_canonical();
    if ip.is_loopback() || ip.is_unspecified() {
        return None;
    }

    let mut obj = serde_json::json!({
        "uid": format!("0x{luid:x}"),
        "user": user.trim(),
        "src_ip": ip.to_string(),
        "logon_type": logon_type_num,
    });
    let domain = domain.trim();
    if !domain.is_empty() && domain != "-" {
        obj["domain"] = domain.into();
    }
    if let Ok(port) = src_port.trim().parse::<u16>()
        && port != 0
    {
        obj["src_port"] = port.into();
    }
    let auth_pkg = auth_pkg.trim();
    if !auth_pkg.is_empty() && auth_pkg != "-" {
        obj["auth_method"] = auth_pkg.into();
    }
    Some((luid, Arc::new(obj)))
}

/// 记录一条 Security 4624 远程登录会话（收录 `LogonType` 3/8/9/10、非系统 LUID、非回环/非未指定源 IP）。
pub fn record_4624(
    luid_hex: &str,
    logon_type: &str,
    user: &str,
    domain: &str,
    src_ip: &str,
    src_port: &str,
    auth_pkg: &str,
) {
    let Some((luid, value)) = build_4624_session(
        luid_hex, logon_type, user, domain, src_ip, src_port, auth_pkg,
    ) else {
        return;
    };
    table()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert_at(luid, value, Instant::now());
}

/// 在收到 Security 4634 / 4647 注销事件时移除已终结的登录会话 LUID。
#[allow(dead_code)]
pub fn remove(luid_hex: &str) -> bool {
    let Some(luid) = parse_luid_hex(luid_hex) else {
        return false;
    };
    if is_system_luid(luid) {
        return false;
    }
    table()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(luid)
}

/// 提取 Security 4634 / 4647 XML 中的 `TargetLogonId` 并从全局会话表移除（供 `authwatch_win` 与跨平台单测共用）。
#[allow(dead_code)]
pub fn remove_from_logoff_xml(xml: &str) -> bool {
    let extract = |attr: &str| -> Option<&str> {
        let single = format!("Name='{attr}'>");
        let double = format!("Name=\"{attr}\">");
        let pat = if xml.contains(&single) {
            single
        } else {
            double
        };
        let rest = &xml[xml.find(&pat)? + pat.len()..];
        Some(&rest[..rest.find("</Data>")?])
    };
    let Some(raw_luid) = extract("TargetLogonId") else {
        return false;
    };
    remove(raw_luid)
}

/// 按 64 位 LUID 查询未过期的 4624 远程登录会话对象。
pub fn lookup(luid: u64) -> Option<Arc<serde_json::Value>> {
    if is_system_luid(luid) {
        return None;
    }
    table()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .lookup_at(luid, Instant::now())
}

/// 将进程令牌的 `AuthenticationId` 探测结果映射为统一的 `LoginProbe`：
/// - `None`（进程退场或令牌不可读）→ `Gone`（允许沿父进程继承）；
/// - 系统内置 LUID（`0x3e7`/`0x3e5`/`0x3e4`）→ `Resolved(None)`（显式断开远程会话继承）；
/// - 命中 4624 表 → `Resolved(Some(v))`；未命中 → `Unprobed`（回退父进程继承）。
pub fn probe_luid(luid: Option<u64>) -> super::LoginProbe {
    match luid {
        None => super::LoginProbe::Gone,
        Some(id) if is_system_luid(id) => super::LoginProbe::Resolved(None),
        Some(id) => match lookup(id) {
            Some(v) => super::LoginProbe::Resolved(Some(v)),
            None => super::LoginProbe::Unprobed,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_luid_and_rejects_zero_or_invalid() {
        assert_eq!(parse_luid_hex("0x3e7"), Some(0x3e7));
        assert_eq!(parse_luid_hex("0X00ABC"), Some(0xabc));
        assert_eq!(
            parse_luid_hex("  0x123456789abcdef  "),
            Some(0x123456789abcdef)
        );
        assert_eq!(parse_luid_hex("0x0"), None);
        assert_eq!(parse_luid_hex("0X0000"), None);
        assert_eq!(parse_luid_hex("0x"), None);
        assert_eq!(parse_luid_hex("abc"), None);
        assert_eq!(parse_luid_hex(""), None);
        assert_eq!(parse_luid_hex("-"), None);
    }

    #[test]
    fn combines_luid_parts_preserving_all_64_bits() {
        assert_eq!(luid_from_parts(0, 0x3e7), 0x3e7);
        assert_eq!(luid_from_parts(1, 0x0000_abcd), 0x0000_0001_0000_abcd);
        assert_eq!(luid_from_parts(-1, 0xffff_ffff), u64::MAX);
        assert_eq!(luid_from_parts(-1, 1), 0xffff_ffff_0000_0001);
    }

    #[test]
    fn identifies_system_luids() {
        for sys in [0u64, 0x3e7, 0x3e5, 0x3e4] {
            assert!(is_system_luid(sys), "0x{sys:x} 应判为系统 LUID");
        }
        assert!(!is_system_luid(0x3e8));
        assert!(!is_system_luid(0x10_0000));
    }

    #[test]
    fn filters_logon_types_system_luids_and_non_remote_ips() {
        // LogonType 2 (Interactive) 与 5 (Service) 忽略
        assert!(
            build_4624_session(
                "0x1a001", "2", "alice", "CORP", "10.0.0.5", "51000", "Kerberos"
            )
            .is_none()
        );
        assert!(
            build_4624_session(
                "0x1a002",
                "5",
                "svc",
                "CORP",
                "10.0.0.5",
                "51000",
                "Negotiate"
            )
            .is_none()
        );
        // 系统 LUID 忽略
        for sys in ["0x0", "0x3e7", "0x3e5", "0x3e4"] {
            assert!(
                build_4624_session(sys, "3", "alice", "CORP", "10.0.0.5", "51000", "NTLM")
                    .is_none(),
                "{sys} 应被拒绝"
            );
        }
        // 回环 / 未指定 / 空 IP 忽略
        for bad_ip in [
            "",
            "-",
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "::",
            "::ffff:127.0.0.1",
        ] {
            assert!(
                build_4624_session("0x1a003", "10", "alice", "CORP", bad_ip, "51000", "NTLM")
                    .is_none(),
                "IP {bad_ip:?} 应被拒绝"
            );
        }

        // LogonType 3 / 9 / 10 正常收录，含 IPv4-mapped IPv6 规范化与可选字段裁剪
        let (luid3, v3) = build_4624_session(
            "0x001A010",
            "3",
            "alice",
            "CONTOSO",
            "::ffff:10.0.0.7",
            "51234",
            "NTLM",
        )
        .expect("LogonType 3 应收录");
        assert_eq!(luid3, 0x1a010);
        assert_eq!(v3["uid"], "0x1a010");
        assert_eq!(v3["user"], "alice");
        assert_eq!(v3["domain"], "CONTOSO");
        assert_eq!(v3["src_ip"], "10.0.0.7");
        assert_eq!(v3["src_port"], 51234);
        assert_eq!(v3["logon_type"], 3);
        assert_eq!(v3["auth_method"], "NTLM");

        let (luid9, v9) = build_4624_session("0x1a011", "9", "bob", "-", "192.168.1.9", "0", "-")
            .expect("LogonType 9 应收录");
        assert_eq!(luid9, 0x1a011);
        assert_eq!(v9["logon_type"], 9);
        assert!(v9.get("domain").is_none());
        assert!(v9.get("src_port").is_none());
        assert!(v9.get("auth_method").is_none());

        let (_, v8) = build_4624_session(
            "0x1a018",
            "8",
            "iisuser",
            "CORP",
            "10.20.0.15",
            "52345",
            "Advapi",
        )
        .expect("LogonType 8 (NetworkCleartext) 应收录");
        assert_eq!(v8["logon_type"], 8);
        assert_eq!(v8["src_ip"], "10.20.0.15");

        let (_, v10) = build_4624_session("0x1a012", "10", "rdpuser", "", "2001:db8::9", "-", "")
            .expect("LogonType 10 应收录");
        assert_eq!(v10["logon_type"], 10);
        assert_eq!(v10["src_ip"], "2001:db8::9");
    }

    #[test]
    fn global_record_lookup_and_probe_luid_mapping() {
        record_4624(
            "0xbeef1001",
            "10",
            "admin",
            "CORP",
            "10.10.0.8",
            "54321",
            "Kerberos",
        );
        let hit = lookup(0xbeef1001).expect("刚记录的 4624 应可查到");
        assert_eq!(hit["uid"], "0xbeef1001");
        assert_eq!(hit["user"], "admin");
        assert_eq!(hit["src_ip"], "10.10.0.8");
        assert_eq!(hit["src_port"], 54321);
        assert_eq!(hit["logon_type"], 10);
        assert_eq!(hit["auth_method"], "Kerberos");

        assert!(matches!(probe_luid(None), super::super::LoginProbe::Gone));
        assert!(matches!(
            probe_luid(Some(0x3e7)),
            super::super::LoginProbe::Resolved(None)
        ));
        assert!(matches!(
            probe_luid(Some(0x3e5)),
            super::super::LoginProbe::Resolved(None)
        ));
        assert!(matches!(
            probe_luid(Some(0x3e4)),
            super::super::LoginProbe::Resolved(None)
        ));
        match probe_luid(Some(0xbeef1001)) {
            super::super::LoginProbe::Resolved(Some(v)) => assert_eq!(v["uid"], "0xbeef1001"),
            _ => panic!("命中 4624 表应返回 Resolved(Some)"),
        }
        assert!(matches!(
            probe_luid(Some(0xdead9999)),
            super::super::LoginProbe::Unprobed
        ));
    }

    #[test]
    fn table_expires_entries_after_24h_ttl_caps_at_4096_and_retains_active_lru_and_handles_logoff()
    {
        let mut tbl = LogonSessionTable::default();
        let base = Instant::now();
        let v = Arc::new(serde_json::json!({ "uid": "0x1000" }));
        tbl.insert_at(0x1000, v.clone(), base);
        assert!(
            tbl.lookup_at(0x1000, base + Duration::from_secs(3600))
                .is_some()
        );
        assert!(
            tbl.lookup_at(0x1000, base + SESSION_TTL).is_none(),
            "超过 24h TTL 的会话必须过期"
        );

        // 真 LRU 保留验证：先填满 4096 条，查询最早插入的 0x10_0000 刷新其活跃度，
        // 随后灌入 128 条新会话抖动时，0x10_0000 必须存活，而未访问的 0x10_0001 被淘汰。
        let mut cap_tbl = LogonSessionTable::default();
        for i in 0..(MAX_SESSIONS as u64) {
            cap_tbl.insert_at(0x10_0000 + i, v.clone(), base);
        }
        assert!(
            cap_tbl.lookup_at(0x10_0000, base).is_some(),
            "访问最旧会话以刷新其 LRU 顺序"
        );
        for i in (MAX_SESSIONS as u64)..(MAX_SESSIONS as u64 + 128) {
            let luid = 0x10_0000 + i;
            cap_tbl.insert_at(luid, v.clone(), base);
            assert!(
                cap_tbl.len() <= MAX_SESSIONS,
                "会话表容量不得超过 {MAX_SESSIONS}"
            );
        }
        assert_eq!(cap_tbl.len(), MAX_SESSIONS);
        assert!(
            cap_tbl.lookup_at(0x10_0000, base).is_some(),
            "近期活跃访问的会话绝不能被后续会话抖动 FIFO 淘汰"
        );
        assert!(
            cap_tbl.lookup_at(0x10_0001, base).is_none(),
            "最久未访问的冷会话应按 LRU 淘汰"
        );
        assert!(
            cap_tbl
                .lookup_at(0x10_0000 + MAX_SESSIONS as u64 + 127, base)
                .is_some(),
            "最新条目应保留"
        );

        // 4634 / 4647 Logoff 移除验证
        record_4624(
            "0xcafe4634",
            "8",
            "cleartext_user",
            "CORP",
            "10.30.0.9",
            "50123",
            "Advapi",
        );
        assert!(lookup(0xcafe4634).is_some());
        let xml_4634 = "<Event><System><EventID>4634</EventID></System><EventData>\
            <Data Name='TargetUserName'>cleartext_user</Data>\
            <Data Name='TargetLogonId'>0xcafe4634</Data>\
            <Data Name='LogonType'>8</Data></EventData></Event>";
        assert!(remove_from_logoff_xml(xml_4634));
        assert!(lookup(0xcafe4634).is_none(), "4634 注销后应立即移除会话");

        record_4624(
            "0xcafe4647",
            "10",
            "rdp_user",
            "CORP",
            "10.30.0.10",
            "50124",
            "Negotiate",
        );
        assert!(lookup(0xcafe4647).is_some());
        let xml_4647 = "<Event><System><EventID>4647</EventID></System><EventData>\
            <Data Name=\"TargetUserName\">rdp_user</Data>\
            <Data Name=\"TargetLogonId\">0xcafe4647</Data></EventData></Event>";
        assert!(remove_from_logoff_xml(xml_4647));
        assert!(lookup(0xcafe4647).is_none(), "4647 注销后应立即移除会话");
    }
}
