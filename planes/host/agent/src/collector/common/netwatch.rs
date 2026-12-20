//! 网络连接采集的用户态侧：eBPF（TCP 出站 / 入站、UDP 出站）与 Windows ETW 事件的采样与组装。
//!
//! 补的是无 sensor 小部署的网络盲区。全平台按发起进程（`ProcessActor`）与目标 `(dst, dport)` 采样，
//! 防止良性高频进程压制恶意进程的横向连接；高危横向控制端口在 60 秒窗口内保真前 8 个不同 `sport`，
//! 同时内建定长 `RecentConnRing` 供精确五元组 / SNAT 反查。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use uuid::Uuid;

use super::Container;
use crate::pb::AgentEvent;

/// OCSF Network Activity
const CLASS_NETWORK: u32 = 4001;

/// 同一 (发起进程, 对端地址, 目标端口) 的上报间隔
const SAMPLE_WINDOW: Duration = Duration::from_secs(60);

/// 采样表条目上限，超过即清理过期项，防止扫描行为撑爆内存
const MAX_TRACKED: usize = 4096;

/// 高危横向控制端口：同一窗口内保真前 `LATERAL_DISTINCT_SPORTS` 个不同临时源端口
pub const LATERAL_PORTS: &[u16] = &[22, 23, 135, 139, 445, 2375, 2376, 3389, 5985, 5986, 6443];

/// 横向端口单窗口最多保真的不同 `sport` 数量
pub const LATERAL_DISTINCT_SPORTS: usize = 8;

/// 近期连接环形回溯缓冲固定容量
pub const RECENT_CONN_CAPACITY: usize = 16_384;

/// 网络连接归属的进程身份：优先使用防复用的 `process_guid`，缺失时退回非零 `pid`，否则 `Unknown`。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProcessActor {
    Guid(Uuid),
    Pid(u32),
    Unknown,
}

impl ProcessActor {
    pub fn from_guid_or_pid(guid: Option<Uuid>, pid: u32) -> Self {
        if let Some(g) = guid {
            Self::Guid(g)
        } else if pid != 0 {
            Self::Pid(pid)
        } else {
            Self::Unknown
        }
    }
}

struct SamplerBucket {
    started: Instant,
    sports: Vec<u16>,
}

#[derive(Default)]
pub struct ConnSampler {
    /// `(发起进程, 对端地址, 端口) -> 窗口状态`
    seen: HashMap<(ProcessActor, IpAddr, u16), SamplerBucket>,
}

impl ConnSampler {
    /// 跨平台进程感知采样入口：
    /// - 非横向端口：每个 `(actor, dst, dport)` 在 60s 窗口内最多上报一次；
    /// - 横向端口（`LATERAL_PORTS`）：每个 `(actor, dst, dport)` 在 60s 窗口内保真前 `LATERAL_DISTINCT_SPORTS` 个不同 `sport`。
    pub fn should_report_conn(
        &mut self,
        actor: ProcessActor,
        sport: u16,
        dst: IpAddr,
        dport: u16,
    ) -> bool {
        self.should_report_conn_at(actor, sport, dst, dport, Instant::now())
    }

    fn should_report_conn_at(
        &mut self,
        actor: ProcessActor,
        sport: u16,
        dst: IpAddr,
        dport: u16,
        now: Instant,
    ) -> bool {
        let key = (actor, dst, dport);
        let lateral = LATERAL_PORTS.contains(&dport);

        if let Some(bucket) = self.seen.get_mut(&key) {
            if now.saturating_duration_since(bucket.started) >= SAMPLE_WINDOW {
                bucket.started = now;
                bucket.sports.clear();
                if lateral {
                    bucket.sports.push(sport);
                }
                return true;
            }
            if !lateral {
                return false;
            }
            if bucket.sports.contains(&sport) || bucket.sports.len() >= LATERAL_DISTINCT_SPORTS {
                return false;
            }
            bucket.sports.push(sport);
            return true;
        }

        if self.seen.len() >= MAX_TRACKED {
            self.seen
                .retain(|_, b| now.saturating_duration_since(b.started) < SAMPLE_WINDOW);
            if self.seen.len() >= MAX_TRACKED {
                self.seen.clear();
            }
        }
        let sports = if lateral { vec![sport] } else { Vec::new() };
        self.seen.insert(
            key,
            SamplerBucket {
                started: now,
                sports,
            },
        );
        true
    }

    /// 该目标是否值得上报。窗口内重复目标返回 false。
    #[allow(dead_code)]
    pub fn should_report(&mut self, dst: IpAddr, dport: u16) -> bool {
        self.should_report_conn(ProcessActor::Unknown, 0, dst, dport)
    }

    /// 同上，但每个进程各算各的：别的进程连过同一目标不压掉这一个
    #[allow(dead_code)]
    pub fn should_report_for(&mut self, dst: IpAddr, dport: u16, pid: u32) -> bool {
        self.should_report_conn(ProcessActor::from_guid_or_pid(None, pid), 0, dst, dport)
    }
}

pub struct ConnInfo {
    /// tcp / udp
    pub proto: &'static str,
    /// 入站：src 是对端，dst 是本机服务，进程是监听它的服务进程
    pub inbound: bool,
    pub pid: u32,
    pub guid: Option<Uuid>,
    /// 进程名与路径：长驻进程早于 agent 启动，server 回查不到它的启动事件，只能随连接带上
    pub name: Option<String>,
    pub exe: Option<String>,
    pub src: IpAddr,
    pub sport: u16,
    pub dst: IpAddr,
    pub dport: u16,
    /// SNAT 翻译后实际出口 `(ip, port)`（无 SNAT 时为 None）
    pub nat_src: Option<(IpAddr, u16)>,
    /// DNAT 翻译后实际目标 `(ip, port)`（无 DNAT 时为 None）
    pub nat_dst: Option<(IpAddr, u16)>,
    /// 发起进程所属的远程登录会话 ID
    pub session_uid: Option<String>,
    /// 进程所属内核 cgroup v2 ID（非 Linux 或未知时为 0）
    pub cgroup_id: u64,
    pub container: Option<Arc<Container>>,
    /// 目的地址最近一次被解析时的域名（agent 自己看到的 DNS 应答），没见过就不写
    pub hostname: Option<String>,
    /// 发起连接的进程属于哪条平台指令
    pub command: Option<Arc<str>>,
}

/// 近期连接环形缓冲单条记录，支持按原始五元组或 SNAT 后有效五元组反查
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub struct RecentConnEntry {
    pub ts_unix_ns: i64,
    pub proto: &'static str,
    pub inbound: bool,
    pub pid: u32,
    pub process_guid: Option<Uuid>,
    pub src: IpAddr,
    pub sport: u16,
    pub dst: IpAddr,
    pub dport: u16,
    pub nat_src: Option<(IpAddr, u16)>,
    pub nat_dst: Option<(IpAddr, u16)>,
}

/// 固定容量（`RECENT_CONN_CAPACITY = 16_384`）环形近期连接缓冲
pub struct RecentConnRing {
    slots: Vec<RecentConnEntry>,
    next: usize,
}

impl Default for RecentConnRing {
    fn default() -> Self {
        Self::new()
    }
}

impl RecentConnRing {
    pub fn new() -> Self {
        Self {
            slots: Vec::new(),
            next: 0,
        }
    }

    pub fn record(&mut self, entry: RecentConnEntry) {
        if self.slots.len() < RECENT_CONN_CAPACITY {
            self.slots.push(entry);
            self.next = self.slots.len() % RECENT_CONN_CAPACITY;
        } else {
            self.slots[self.next] = entry;
            self.next = (self.next + 1) % RECENT_CONN_CAPACITY;
        }
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// 从最新到最旧扫描匹配有效五元组（支持原始 `src:sport` 或 `nat_src` 命中）且未超出 `max_age_ns` 的连接。
    #[allow(dead_code)]
    #[allow(clippy::too_many_arguments)]
    pub fn find_by_effective_tuple(
        &self,
        proto: &str,
        src: IpAddr,
        sport: u16,
        dst: IpAddr,
        dport: u16,
        max_age_ns: i64,
        now_ns: i64,
    ) -> Option<RecentConnEntry> {
        let len = self.slots.len();
        if len == 0 {
            return None;
        }
        let mut idx = if self.next == 0 {
            len - 1
        } else {
            self.next - 1
        };
        for _ in 0..len {
            let entry = &self.slots[idx];
            if entry.proto == proto
                && ((entry.dst == dst && entry.dport == dport)
                    || entry.nat_dst == Some((dst, dport)))
                && ((entry.src == src && entry.sport == sport)
                    || entry.nat_src == Some((src, sport)))
                && now_ns.saturating_sub(entry.ts_unix_ns) <= max_age_ns
            {
                return Some(entry.clone());
            }
            idx = if idx == 0 { len - 1 } else { idx - 1 };
        }
        None
    }
}

fn recent_ring() -> &'static Mutex<RecentConnRing> {
    static RING: OnceLock<Mutex<RecentConnRing>> = OnceLock::new();
    RING.get_or_init(|| Mutex::new(RecentConnRing::new()))
}

pub fn record_recent_conn(entry: RecentConnEntry) {
    recent_ring()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record(entry);
}

#[allow(dead_code)]
pub fn find_recent_conn(
    proto: &str,
    src: IpAddr,
    sport: u16,
    dst: IpAddr,
    dport: u16,
    max_age_ns: i64,
) -> Option<RecentConnEntry> {
    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64;
    recent_ring()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .find_by_effective_tuple(proto, src, sport, dst, dport, max_age_ns, now_ns)
}

/// 缓存的跨防护面 Corelight `Community ID v1` 种子（由 `XDR_COMMUNITY_ID_SEED` 初始化，默认 `0`）。
fn community_id_seed() -> u16 {
    static SEED: OnceLock<u16> = OnceLock::new();
    *SEED.get_or_init(xdr_proto::community_id_seed_from_env)
}

/// 组装一条连接事件。conn_tuple 与 sensor 同一格式（发起方在前），
/// 横向移动关联（ConnTupleContains）对两路数据一视同仁。
///
/// 源地址未指定（0.0.0.0 / ::，未 connect 的 UDP 套接字且查不到出口地址）表示「不知道」，
/// 不是一台主机：不写 src_endpoint.ip，conn_tuple 的源地址留空（`udp::41641>1.2.3.4:41641`）
pub fn conn_event(agent_id: &str, info: &ConnInfo) -> AgentEvent {
    conn_event_with_seed(agent_id, info, community_id_seed())
}

fn conn_event_with_seed(agent_id: &str, info: &ConnInfo, seed: u16) -> AgentEvent {
    let ts_unix_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64;
    record_recent_conn(RecentConnEntry {
        ts_unix_ns,
        proto: info.proto,
        inbound: info.inbound,
        pid: info.pid,
        process_guid: info.guid,
        src: info.src,
        sport: info.sport,
        dst: info.dst,
        dport: info.dport,
        nat_src: info.nat_src,
        nat_dst: info.nat_dst,
    });
    let direction = if info.inbound { "inbound" } else { "outbound" };
    let proto_num = match info.proto {
        "tcp" => Some(6u8),
        "udp" => Some(17u8),
        _ => None,
    };
    let src = if info.src.is_unspecified() {
        String::new()
    } else {
        info.src.to_string()
    };
    let mut raw = serde_json::json!({
        "activity_id": 1, // OCSF: Open
        "connection_info": { "direction": direction, "protocol_name": info.proto },
        "src_endpoint": { "port": info.sport },
        "dst_endpoint": { "ip": info.dst.to_string(), "port": info.dport },
    });
    if !src.is_empty() {
        raw["src_endpoint"]["ip"] = src.as_str().into();
    }
    let community_id = if !info.src.is_unspecified()
        && let Some(proto_num) = proto_num
    {
        let cid =
            xdr_proto::community_id_v1(seed, proto_num, info.src, info.dst, info.sport, info.dport);
        raw["connection_info"]["community_uid"] = cid.as_str().into();
        cid
    } else {
        String::new()
    };
    let mut attributes = HashMap::new();
    let nat_conn_tuple = if info.nat_src.is_some() || info.nat_dst.is_some() {
        let (eff_src_ip, eff_src_port) = info.nat_src.unwrap_or((info.src, info.sport));
        let (eff_dst_ip, eff_dst_port) = info.nat_dst.unwrap_or((info.dst, info.dport));
        let nat_cid_opt = match proto_num {
            Some(pn) if !eff_src_ip.is_unspecified() && !eff_dst_ip.is_unspecified() => {
                Some(xdr_proto::community_id_v1(
                    seed,
                    pn,
                    eff_src_ip,
                    eff_dst_ip,
                    eff_src_port,
                    eff_dst_port,
                ))
            }
            _ => None,
        };
        if let Some((nat_ip, nat_port)) = info.nat_src {
            let mut nat_ep = serde_json::json!({
                "ip": nat_ip.to_string(),
                "port": nat_port,
            });
            if let Some(ref nat_cid) = nat_cid_opt {
                nat_ep["community_uid"] = nat_cid.as_str().into();
            }
            raw["nat_src_endpoint"] = nat_ep;
        }
        if let Some((nat_dip, nat_dport)) = info.nat_dst {
            let mut nat_dep = serde_json::json!({
                "ip": nat_dip.to_string(),
                "port": nat_dport,
            });
            if let Some(ref nat_cid) = nat_cid_opt {
                nat_dep["community_uid"] = nat_cid.as_str().into();
            }
            raw["nat_dst_endpoint"] = nat_dep;
        }
        if let Some(nat_cid) = nat_cid_opt {
            attributes.insert("xdr.nat_community_id".to_string(), nat_cid);
        }
        let eff_src_str = if eff_src_ip.is_unspecified() {
            String::new()
        } else {
            eff_src_ip.to_string()
        };
        format!(
            "{}:{}:{}>{}:{}",
            info.proto, eff_src_str, eff_src_port, eff_dst_ip, eff_dst_port
        )
    } else {
        String::new()
    };
    // 入站找不到服务进程时 pid 为 0：不写进程，不编一个出来
    if info.pid != 0 {
        raw["process"] =
            serde_json::json!({ "pid": info.pid, "uid": info.guid.map(|g| g.to_string()) });
    }
    if let Some(hostname) = &info.hostname {
        raw["dst_endpoint"]["hostname"] = hostname.as_str().into();
    }
    if let Some(c) = &info.container {
        raw["container"] = c.to_json();
    }
    if let Some(id) = &info.command {
        raw["platform_command"] = serde_json::json!({ "uid": id.as_ref() });
    }
    // 拿不到就不写，不编造
    if let Some(name) = info.name.as_deref().filter(|n| !n.is_empty()) {
        raw["process"]["name"] = name.into();
    }
    if let Some(exe) = &info.exe {
        raw["process"]["file"] = serde_json::json!({ "path": exe });
    }
    AgentEvent {
        agent_id: agent_id.to_string(),
        ts_unix_ns,
        class_uid: CLASS_NETWORK,
        process_guid: info.guid.map(|g| g.to_string()).unwrap_or_default(),
        parent_process_guid: String::new(),
        username: String::new(),
        conn_tuple: format!(
            "{}:{}:{}>{}:{}",
            info.proto, src, info.sport, info.dst, info.dport
        ),
        nat_conn_tuple,
        session_uid: info.session_uid.clone().unwrap_or_default(),
        cgroup_id: info.cgroup_id,
        community_id,
        attributes,
        raw_json: raw.to_string(),
        dropped_events: 0,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn sampler_dedups_within_window() {
        let mut s = ConnSampler::default();
        let dst: IpAddr = "10.0.0.9".parse().unwrap();
        assert!(s.should_report(dst, 443), "首次出现应上报");
        assert!(!s.should_report(dst, 443), "窗口内重复目标应压掉");
        assert!(s.should_report(dst, 8080), "不同端口是不同目标");
        assert!(s.should_report("10.0.0.10".parse().unwrap(), 443));
    }

    #[test]
    fn sampler_separates_distinct_process_actors_on_same_target() {
        let mut s = ConnSampler::default();
        let dst: IpAddr = "10.0.0.22".parse().unwrap();
        let guid_a = ProcessActor::from_guid_or_pid(Some(Uuid::new_v4()), 100);
        let guid_b = ProcessActor::from_guid_or_pid(Some(Uuid::new_v4()), 200);
        assert!(s.should_report_conn(guid_a, 50000, dst, 22));
        assert!(
            s.should_report_conn(guid_b, 50000, dst, 22),
            "不同 process_guid 连接同一横向目标必须各自上报"
        );

        let pid_a = ProcessActor::from_guid_or_pid(None, 1);
        let pid_b = ProcessActor::from_guid_or_pid(None, 2);
        assert!(s.should_report_conn(pid_a, 50001, dst, 22));
        assert!(
            s.should_report_conn(pid_b, 50001, dst, 22),
            "缺失 GUID 时不同 PID 也必须各自上报"
        );
        assert!(s.should_report_for(dst, 443, 11));
        assert!(s.should_report_for(dst, 443, 12));
        assert!(!s.should_report_for(dst, 443, 11));
    }

    #[test]
    fn sampler_preserves_up_to_eight_distinct_sports_on_lateral_ports() {
        let mut s = ConnSampler::default();
        let dst: IpAddr = "10.0.0.33".parse().unwrap();
        let actor = ProcessActor::Guid(Uuid::new_v4());
        let base = Instant::now();

        for dport in [22u16, 445, 3389] {
            for i in 0..LATERAL_DISTINCT_SPORTS {
                let sport = 40000 + i as u16;
                assert!(
                    s.should_report_conn_at(actor, sport, dst, dport, base),
                    "横向端口 {dport} 第 {} 个不同 sport 应上报",
                    i + 1
                );
            }
            assert!(
                !s.should_report_conn_at(actor, 40000, dst, dport, base),
                "窗口内重复 sport 应压制"
            );
            assert!(
                !s.should_report_conn_at(actor, 49999, dst, dport, base),
                "超过 8 个不同 sport 后应压制"
            );
            assert!(
                s.should_report_conn_at(actor, 49999, dst, dport, base + SAMPLE_WINDOW),
                "窗口过期后应重置并重新上报"
            );
        }
    }

    #[test]
    fn sampler_collapses_distinct_sports_on_non_lateral_ports() {
        let mut s = ConnSampler::default();
        let dst: IpAddr = "10.0.0.44".parse().unwrap();
        let actor = ProcessActor::Guid(Uuid::new_v4());
        let base = Instant::now();

        assert!(s.should_report_conn_at(actor, 51001, dst, 443, base));
        assert!(
            !s.should_report_conn_at(actor, 51002, dst, 443, base),
            "非横向端口不同 sport 在窗口内仍只报一次"
        );
        assert!(s.should_report_conn_at(actor, 51002, dst, 443, base + SAMPLE_WINDOW));
    }

    #[test]
    fn sampler_stays_bounded_under_port_scan_storm() {
        let mut s = ConnSampler::default();
        let dst: IpAddr = "10.0.0.9".parse().unwrap();
        for port in 1..=(MAX_TRACKED * 2 + 100) {
            assert!(s.should_report(dst, port as u16));
            assert!(
                s.seen.len() <= MAX_TRACKED,
                "扫描风暴下容量不得超出上限：{}",
                s.seen.len()
            );
        }
    }

    #[test]
    fn conn_event_fields() {
        let guid = Uuid::new_v4();
        let evt = conn_event(
            "agent-1",
            &ConnInfo {
                proto: "tcp",
                inbound: false,
                pid: 42,
                guid: Some(guid),
                name: Some("curl".into()),
                exe: Some("/usr/bin/curl".into()),
                src: "192.168.1.5".parse().unwrap(),
                sport: 51000,
                dst: "1.2.3.4".parse().unwrap(),
                dport: 443,
                nat_src: Some(("203.0.113.9".parse().unwrap(), 61234)),
                nat_dst: None,
                session_uid: Some("0xabc".into()),
                cgroup_id: 987654,
                container: None,
                hostname: Some("github.com".into()),
                command: Some("01a1-cmd".into()),
            },
        );
        assert_eq!(evt.class_uid, CLASS_NETWORK);
        assert_eq!(evt.conn_tuple, "tcp:192.168.1.5:51000>1.2.3.4:443");
        assert_eq!(evt.nat_conn_tuple, "tcp:203.0.113.9:61234>1.2.3.4:443");
        assert_eq!(evt.session_uid, "0xabc");
        assert_eq!(evt.cgroup_id, 987654);
        assert_eq!(evt.process_guid, guid.to_string());
        let v: Value = serde_json::from_str(&evt.raw_json).unwrap();
        assert_eq!(v["dst_endpoint"]["ip"], "1.2.3.4");
        assert_eq!(v["dst_endpoint"]["port"], 443);
        assert_eq!(v["nat_src_endpoint"]["ip"], "203.0.113.9");
        assert_eq!(v["nat_src_endpoint"]["port"], 61234);
        assert_eq!(v["connection_info"]["direction"], "outbound");
        assert_eq!(v["process"]["uid"], guid.to_string());
        assert_eq!(v["process"]["name"], "curl");
        assert_eq!(v["process"]["file"]["path"], "/usr/bin/curl");
        assert_eq!(v["dst_endpoint"]["hostname"], "github.com");
        assert_eq!(v["platform_command"]["uid"], "01a1-cmd");
        assert!(v.get("container").is_none());

        // conn_event 自动写入全局 RecentConnRing，可按原始或 NAT 源端点反查
        let hit = find_recent_conn(
            "tcp",
            "203.0.113.9".parse().unwrap(),
            61234,
            "1.2.3.4".parse().unwrap(),
            443,
            60_000_000_000,
        )
        .expect("应从全局 RecentConnRing 反查到 NAT 连接");
        assert_eq!(hit.process_guid, Some(guid));
    }

    #[test]
    fn recent_conn_ring_matches_original_and_nat_respects_age_and_wraps() {
        let mut ring = RecentConnRing::new();
        assert!(ring.is_empty());

        let orig_src: IpAddr = "172.17.0.2".parse().unwrap();
        let nat_src: IpAddr = "10.0.1.5".parse().unwrap();
        let dst: IpAddr = "10.0.2.8".parse().unwrap();
        let g1 = Uuid::new_v4();
        let g2 = Uuid::new_v4();

        ring.record(RecentConnEntry {
            ts_unix_ns: 1_000,
            proto: "tcp",
            inbound: false,
            pid: 10,
            process_guid: Some(g1),
            src: orig_src,
            sport: 41000,
            dst,
            dport: 22,
            nat_src: Some((nat_src, 52000)),
            nat_dst: None,
        });
        ring.record(RecentConnEntry {
            ts_unix_ns: 2_000,
            proto: "tcp",
            inbound: false,
            pid: 20,
            process_guid: Some(g2),
            src: orig_src,
            sport: 41000,
            dst,
            dport: 22,
            nat_src: Some((nat_src, 52000)),
            nat_dst: None,
        });

        // 从最新到最旧匹配：应命中 g2
        let by_orig = ring
            .find_by_effective_tuple("tcp", orig_src, 41000, dst, 22, 500, 2_400)
            .expect("原始五元组应命中");
        assert_eq!(by_orig.process_guid, Some(g2));

        let by_nat = ring
            .find_by_effective_tuple("tcp", nat_src, 52000, dst, 22, 500, 2_400)
            .expect("NAT 五元组应命中");
        assert_eq!(by_nat.process_guid, Some(g2));

        // 超过 max_age_ns 不命中
        assert!(
            ring.find_by_effective_tuple("tcp", nat_src, 52000, dst, 22, 500, 3_000)
                .is_none()
        );

        // 超过容量 16,384 正常回卷覆盖最旧槽位
        let mut wrapped = RecentConnRing::new();
        for i in 0..(RECENT_CONN_CAPACITY + 25) {
            wrapped.record(RecentConnEntry {
                ts_unix_ns: 10_000 + i as i64,
                proto: "tcp",
                inbound: false,
                pid: i as u32,
                process_guid: None,
                src: orig_src,
                sport: (i % 60_000) as u16,
                dst,
                dport: 22,
                nat_src: None,
                nat_dst: None,
            });
        }
        assert_eq!(wrapped.len(), RECENT_CONN_CAPACITY);
        // 第 0 条（pid=0, sport=0）已被覆盖
        assert!(
            wrapped
                .find_by_effective_tuple("tcp", orig_src, 0, dst, 22, 100_000, 50_000)
                .is_none(),
            "最旧记录回卷后应被覆写"
        );
        // 最新一条（i = RECENT_CONN_CAPACITY + 24）应可命中
        let last_i = RECENT_CONN_CAPACITY + 24;
        let newest = wrapped
            .find_by_effective_tuple(
                "tcp",
                orig_src,
                (last_i % 60_000) as u16,
                dst,
                22,
                100_000,
                50_000,
            )
            .expect("最新记录应命中");
        assert_eq!(newest.pid, last_i as u32);
    }

    /// 入站与 UDP：方向、协议写进事件与 conn_tuple，容器原样带上
    #[test]
    fn conn_event_inbound_udp() {
        let evt = conn_event(
            "agent-1",
            &ConnInfo {
                proto: "udp",
                inbound: true,
                pid: 9,
                guid: None,
                name: Some("named".into()),
                exe: None,
                src: "10.0.0.7".parse().unwrap(),
                sport: 40000,
                dst: "10.0.0.2".parse().unwrap(),
                dport: 53,
                nat_src: None,
                nat_dst: None,
                session_uid: None,
                cgroup_id: 0,
                container: Some(Arc::new(Container {
                    runtime: "lxc",
                    uid: "203".into(),
                    name: Some("dns".into()),
                    ..Default::default()
                })),
                hostname: None,
                command: None,
            },
        );
        assert_eq!(evt.conn_tuple, "udp:10.0.0.7:40000>10.0.0.2:53");
        let v: Value = serde_json::from_str(&evt.raw_json).unwrap();
        assert_eq!(v["connection_info"]["direction"], "inbound");
        assert_eq!(v["connection_info"]["protocol_name"], "udp");
        assert_eq!(v["container"]["runtime"], "lxc");
        assert_eq!(v["container"]["uid"], "203");
        assert_eq!(v["container"]["name"], "dns");
        assert!(v["dst_endpoint"].get("hostname").is_none());

        let orphan = ConnInfo {
            pid: 0,
            name: None,
            container: None,
            ..info_inbound()
        };
        let v: Value = serde_json::from_str(&conn_event("agent-1", &orphan).raw_json).unwrap();
        assert!(v.get("process").is_none(), "找不到服务进程时不写 process");
    }

    /// 未指定的源地址不当真实地址报：省略 src_endpoint.ip，conn_tuple 源地址留空
    #[test]
    fn conn_event_unspecified_source() {
        for (src, dst, tuple) in [
            (
                "0.0.0.0",
                "198.51.100.200",
                "udp::41641>198.51.100.200:41641",
            ),
            ("::", "2001:db8::9", "udp::41641>2001:db8::9:41641"),
        ] {
            let info = ConnInfo {
                proto: "udp",
                inbound: false,
                sport: 41641,
                dport: 41641,
                src: src.parse().unwrap(),
                dst: dst.parse().unwrap(),
                ..info_inbound()
            };
            let evt = conn_event("agent-1", &info);
            assert_eq!(evt.conn_tuple, tuple);
            assert!(evt.community_id.is_empty());
            let v: Value = serde_json::from_str(&evt.raw_json).unwrap();
            assert!(v["src_endpoint"].get("ip").is_none(), "{src}");
            assert!(v["connection_info"].get("community_uid").is_none(), "{src}");
            assert_eq!(v["src_endpoint"]["port"], 41641);
            assert_eq!(v["dst_endpoint"]["ip"], dst);
        }
    }

    #[test]
    fn conn_event_populates_community_id_golden_vector_and_nat_community_id() {
        let evt = conn_event(
            "agent-1",
            &ConnInfo {
                proto: "tcp",
                inbound: false,
                pid: 100,
                guid: None,
                name: Some("curl".into()),
                exe: None,
                src: "128.232.110.120".parse().unwrap(),
                sport: 34855,
                dst: "66.35.250.204".parse().unwrap(),
                dport: 80,
                nat_src: Some(("203.0.113.9".parse().unwrap(), 61234)),
                nat_dst: None,
                session_uid: None,
                cgroup_id: 0,
                container: None,
                hostname: None,
                command: None,
            },
        );
        let expected_cid = "1:LQU9qZlK+B5F3KDmev6m5PMibrg=";
        let expected_nat_cid = xdr_proto::community_id_v1(
            0,
            6,
            "203.0.113.9".parse().unwrap(),
            "66.35.250.204".parse().unwrap(),
            61234,
            80,
        );
        assert_eq!(evt.class_uid, CLASS_NETWORK);
        assert_eq!(evt.community_id, expected_cid);
        assert_eq!(
            evt.attributes
                .get("xdr.nat_community_id")
                .map(String::as_str),
            Some(expected_nat_cid.as_str())
        );

        let v: Value = serde_json::from_str(&evt.raw_json).unwrap();
        assert_eq!(v["connection_info"]["community_uid"], expected_cid);
        assert_eq!(v["nat_src_endpoint"]["community_uid"], expected_nat_cid);

        // 非零 Community ID 种子（R-L4-09）与 DNAT 目标改写测试
        let seeded_evt = conn_event_with_seed(
            "agent-1",
            &ConnInfo {
                proto: "tcp",
                inbound: false,
                pid: 100,
                guid: None,
                name: Some("curl".into()),
                exe: None,
                src: "128.232.110.120".parse().unwrap(),
                sport: 34855,
                dst: "66.35.250.204".parse().unwrap(),
                dport: 80,
                nat_src: None,
                nat_dst: Some(("172.17.0.2".parse().unwrap(), 8080)),
                session_uid: None,
                cgroup_id: 0,
                container: None,
                hostname: None,
                command: None,
            },
            1,
        );
        assert_eq!(seeded_evt.community_id, "1:3V71V58M3Ksw/yuFALMcW0LAHvc=");
        assert_eq!(
            seeded_evt.nat_conn_tuple,
            "tcp:128.232.110.120:34855>172.17.0.2:8080"
        );
        let sv: Value = serde_json::from_str(&seeded_evt.raw_json).unwrap();
        assert_eq!(sv["nat_dst_endpoint"]["ip"], "172.17.0.2");
        assert_eq!(sv["nat_dst_endpoint"]["port"], 8080);
    }

    fn info_inbound() -> ConnInfo {
        ConnInfo {
            proto: "tcp",
            inbound: true,
            pid: 1,
            guid: None,
            name: None,
            exe: None,
            src: "10.0.0.7".parse().unwrap(),
            sport: 40000,
            dst: "10.0.0.2".parse().unwrap(),
            dport: 5432,
            nat_src: None,
            nat_dst: None,
            session_uid: None,
            cgroup_id: 0,
            container: None,
            hostname: None,
            command: None,
        }
    }

    #[test]
    fn conn_event_without_guid() {
        let evt = conn_event(
            "agent-1",
            &ConnInfo {
                proto: "tcp",
                inbound: false,
                pid: 7,
                guid: None,
                name: None,
                exe: None,
                src: "::1".parse().unwrap(),
                sport: 1,
                dst: "2001:db8::1".parse().unwrap(),
                dport: 80,
                nat_src: None,
                nat_dst: None,
                session_uid: None,
                cgroup_id: 0,
                container: None,
                hostname: None,
                command: None,
            },
        );
        assert!(evt.process_guid.is_empty());
        assert!(evt.nat_conn_tuple.is_empty());
        assert!(evt.session_uid.is_empty());
        assert_eq!(evt.cgroup_id, 0);
        let v: Value = serde_json::from_str(&evt.raw_json).unwrap();
        assert!(v["process"]["uid"].is_null());
        assert!(v["process"].get("name").is_none() && v["process"].get("file").is_none());
        assert!(v.get("nat_src_endpoint").is_none());
    }
}
