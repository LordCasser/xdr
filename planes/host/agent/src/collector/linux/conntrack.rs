//! Linux 纯 Rust Netlink Conntrack（`NETLINK_NETFILTER` / `NFNL_SUBSYS_CTNETLINK`）NAT 映射解析器。
//!
//! 订阅内核 `nf_conntrack` 多播组（`NEW` / `UPDATE` / `DESTROY`），解析嵌套 `nlattr` TLV，
//! 为容器出站 SNAT（如 Docker / K8s MASQUERADE）维护有界 TTL `NatTable`，使网络遥测与跨主机关联
//! 可还原宿主机出口 NAT 源端点 `nat_conn_tuple`。无 `CAP_NET_ADMIN` 或内核未加载 `nf_conntrack` 时
//! 优雅非致命降级，不影响主采集链路。
#![cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};

/// Linux UAPI `NETLINK_NETFILTER` 协议号。
#[cfg(target_os = "linux")]
const NETLINK_NETFILTER: libc::c_int = 12;

/// `nfnetlink` 子系统 ID：`NFNL_SUBSYS_CTNETLINK`。
const NFNL_SUBSYS_CTNETLINK: u8 = 1;

/// `ctnetlink` 消息类型。
const IPCTNL_MSG_CT_NEW: u8 = 0;
const IPCTNL_MSG_CT_GET: u8 = 1;
const IPCTNL_MSG_CT_DELETE: u8 = 2;

/// Netlink 头与 nfgenmsg 固定长度。
const NLMSG_HDRLEN: usize = 16;
const NFGENMSG_LEN: usize = 4;
const NLA_HDRLEN: usize = 4;
const NLA_TYPE_MASK: u16 = 0x3FFF;

/// 顶层 `ctattr_type`。
const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_STATUS: u16 = 3;

/// `CTA_TUPLE_*` 内部属性。
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;

/// `CTA_TUPLE_IP` 内部地址属性。
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;

/// `CTA_TUPLE_PROTO` 内部协议与端口属性。
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;

/// `ip_conntrack_status` NAT 标志位（大端 u32）。
const IPS_SRC_NAT: u32 = 0x10;
const IPS_DST_NAT: u32 = 0x20;

/// Netlink 请求与全量转储标志位（`include/uapi/linux/netlink.h`）。
const NLM_F_REQUEST_FLAG: u16 = 0x0001;
const NLM_F_DUMP_FLAG: u16 = 0x0300;

/// NAT 表条目上限与生存期（120 秒）。
pub const MAX_NAT_ENTRIES: usize = 16_384;
pub const NAT_TTL: Duration = Duration::from_secs(120);

/// 单条 Conntrack 流的 NAT 转换结果（同时覆盖纯 SNAT、纯 DNAT 与 SNAT+DNAT）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NatMapping {
    pub nat_src: Option<(IpAddr, u16)>,
    pub nat_dst: Option<(IpAddr, u16)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    proto: u8,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
}

#[derive(Debug, Clone, Copy)]
struct NatEntry {
    mapping: NatMapping,
    updated_at: Instant,
    seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CtTuple {
    proto: u8,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
}

#[derive(Debug, Clone, Copy)]
enum CtEvent {
    Upsert { key: FlowKey, mapping: NatMapping },
    Delete { key: FlowKey },
}

/// 有界容量 + TTL 的容器/服务 NAT（SNAT / DNAT / SNAT+DNAT）映射表。
#[derive(Debug, Default)]
pub struct NatTable {
    entries: HashMap<FlowKey, NatEntry>,
    next_seq: u64,
}

impl NatTable {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 解析一条或多条拼接的 Netlink Conntrack 消息并更新 NAT 表。
    pub fn record_message(&mut self, msg: &[u8]) {
        self.record_message_at(msg, Instant::now());
    }

    /// 使用指定单调时钟解析并更新 NAT 表（便于确定性 TTL 单元测试）。
    pub fn record_message_at(&mut self, msg: &[u8], now: Instant) {
        let events = parse_netlink_messages(msg);
        self.apply_events(&events, now);
    }

    /// 将已在锁外解析好的 Conntrack 事件批量写入表内，缩短互斥锁持有窗口。
    fn apply_events(&mut self, events: &[CtEvent], now: Instant) {
        for &ev in events {
            match ev {
                CtEvent::Upsert { key, mapping } => {
                    self.insert_bounded(key, mapping, now);
                }
                CtEvent::Delete { key } => {
                    self.entries.remove(&key);
                }
            }
        }
    }

    /// 按原始五元组查询对应的完整 NAT 映射（`nat_src` 与 `nat_dst`）。
    pub fn lookup_nat(
        &self,
        proto: u8,
        src: IpAddr,
        sport: u16,
        dst: IpAddr,
        dport: u16,
    ) -> Option<NatMapping> {
        self.lookup_nat_at(proto, src, sport, dst, dport, Instant::now())
    }

    pub fn lookup_nat_at(
        &self,
        proto: u8,
        src: IpAddr,
        sport: u16,
        dst: IpAddr,
        dport: u16,
        now: Instant,
    ) -> Option<NatMapping> {
        let key = FlowKey {
            proto,
            src_ip: src.to_canonical(),
            src_port: sport,
            dst_ip: dst.to_canonical(),
            dst_port: dport,
        };
        let entry = self.entries.get(&key)?;
        (now.saturating_duration_since(entry.updated_at) < NAT_TTL).then_some(entry.mapping)
    }

    /// 按原始五元组查询对应的 SNAT 出口源地址与源端口。
    pub fn lookup_snat(
        &self,
        proto: u8,
        src: IpAddr,
        sport: u16,
        dst: IpAddr,
        dport: u16,
    ) -> Option<(IpAddr, u16)> {
        self.lookup_snat_at(proto, src, sport, dst, dport, Instant::now())
    }

    pub fn lookup_snat_at(
        &self,
        proto: u8,
        src: IpAddr,
        sport: u16,
        dst: IpAddr,
        dport: u16,
        now: Instant,
    ) -> Option<(IpAddr, u16)> {
        self.lookup_nat_at(proto, src, sport, dst, dport, now)?
            .nat_src
    }

    /// 按原始五元组查询对应的 DNAT 后端目标地址与目标端口。
    pub fn lookup_dnat(
        &self,
        proto: u8,
        src: IpAddr,
        sport: u16,
        dst: IpAddr,
        dport: u16,
    ) -> Option<(IpAddr, u16)> {
        self.lookup_dnat_at(proto, src, sport, dst, dport, Instant::now())
    }

    pub fn lookup_dnat_at(
        &self,
        proto: u8,
        src: IpAddr,
        sport: u16,
        dst: IpAddr,
        dport: u16,
        now: Instant,
    ) -> Option<(IpAddr, u16)> {
        self.lookup_nat_at(proto, src, sport, dst, dport, now)?
            .nat_dst
    }

    fn insert_bounded(&mut self, key: FlowKey, mapping: NatMapping, now: Instant) {
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_NAT_ENTRIES {
            self.entries
                .retain(|_, v| now.saturating_duration_since(v.updated_at) < NAT_TTL);
            if self.entries.len() >= MAX_NAT_ENTRIES {
                let drop_count = (MAX_NAT_ENTRIES / 4).max(1);
                let mut by_age: Vec<(u64, FlowKey)> =
                    self.entries.iter().map(|(&k, v)| (v.seq, k)).collect();
                if drop_count < by_age.len() {
                    by_age.select_nth_unstable_by_key(drop_count, |&(seq, _)| seq);
                    by_age.truncate(drop_count);
                }
                for (_, old_key) in by_age {
                    self.entries.remove(&old_key);
                }
            }
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        self.entries.insert(
            key,
            NatEntry {
                mapping,
                updated_at: now,
                seq: self.next_seq,
            },
        );
    }
}

fn align4(n: usize) -> Option<usize> {
    n.checked_add(3).map(|v| v & !3)
}

/// 构造启动阶段的 `IPCTNL_MSG_CT_GET`（`NLM_F_REQUEST | NLM_F_DUMP`，`AF_UNSPEC`）全量转储请求报文（20 字节）。
#[cfg(any(target_os = "linux", test))]
fn build_ct_dump_request(seq: u32) -> [u8; NLMSG_HDRLEN + NFGENMSG_LEN] {
    let mut req = [0u8; NLMSG_HDRLEN + NFGENMSG_LEN];
    let total_len = (NLMSG_HDRLEN + NFGENMSG_LEN) as u32;
    let nlmsg_type = ((NFNL_SUBSYS_CTNETLINK as u16) << 8) | (IPCTNL_MSG_CT_GET as u16);
    let nlmsg_flags = NLM_F_REQUEST_FLAG | NLM_F_DUMP_FLAG;

    req[0..4].copy_from_slice(&total_len.to_ne_bytes());
    req[4..6].copy_from_slice(&nlmsg_type.to_ne_bytes());
    req[6..8].copy_from_slice(&nlmsg_flags.to_ne_bytes());
    req[8..12].copy_from_slice(&seq.to_ne_bytes());
    // nlmsg_pid = 0, nfgen_family = AF_UNSPEC (0), version = NFNETLINK_V0 (0), res_id = 0
    req
}

/// 遍历一个 Netlink 报文缓冲区内的全部 `nlmsghdr`，提取有效的 `ctnetlink` 事件。
fn parse_netlink_messages(buf: &[u8]) -> Vec<CtEvent> {
    let mut out = Vec::new();
    let mut off = 0usize;

    while off
        .checked_add(NLMSG_HDRLEN)
        .is_some_and(|hdr_end| hdr_end <= buf.len())
    {
        let nlmsg_len =
            u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        let Some(msg_end) = off.checked_add(nlmsg_len) else {
            break;
        };
        if nlmsg_len < NLMSG_HDRLEN || msg_end > buf.len() {
            break;
        }
        let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        let subsys = (nlmsg_type >> 8) as u8;
        let msg_type = (nlmsg_type & 0xff) as u8;

        if subsys == NFNL_SUBSYS_CTNETLINK
            && nlmsg_len >= NLMSG_HDRLEN + NFGENMSG_LEN
            && matches!(
                msg_type,
                IPCTNL_MSG_CT_NEW | IPCTNL_MSG_CT_GET | IPCTNL_MSG_CT_DELETE
            )
            && let Some(attr_start) = off.checked_add(NLMSG_HDRLEN + NFGENMSG_LEN)
        {
            let attrs = &buf[attr_start..msg_end];
            if let Some(ev) = parse_conntrack_attrs(msg_type, attrs) {
                out.push(ev);
            }
        }

        let Some(step) = align4(nlmsg_len) else {
            break;
        };
        if step == 0 {
            break;
        }
        let Some(next_off) = off.checked_add(step) else {
            break;
        };
        off = next_off;
    }

    out
}

struct NlaIter<'a> {
    buf: &'a [u8],
    off: usize,
}

impl<'a> NlaIter<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, off: 0 }
    }
}

impl<'a> Iterator for NlaIter<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let hdr_end = self.off.checked_add(NLA_HDRLEN)?;
        if hdr_end > self.buf.len() {
            return None;
        }
        let nla_len = u16::from_ne_bytes([self.buf[self.off], self.buf[self.off + 1]]) as usize;
        let Some(attr_end) = self.off.checked_add(nla_len) else {
            self.off = self.buf.len();
            return None;
        };
        if nla_len < NLA_HDRLEN || attr_end > self.buf.len() {
            self.off = self.buf.len();
            return None;
        }
        let raw_type = u16::from_ne_bytes([self.buf[self.off + 2], self.buf[self.off + 3]]);
        let payload = &self.buf[hdr_end..attr_end];
        self.off = align4(nla_len)
            .and_then(|step| self.off.checked_add(step))
            .unwrap_or(self.buf.len());
        Some((raw_type & NLA_TYPE_MASK, payload))
    }
}

fn parse_conntrack_attrs(msg_type: u8, attrs: &[u8]) -> Option<CtEvent> {
    let mut orig: Option<CtTuple> = None;
    let mut reply: Option<CtTuple> = None;
    let mut status: Option<u32> = None;

    for (ty, payload) in NlaIter::new(attrs) {
        match ty {
            CTA_TUPLE_ORIG => orig = parse_tuple(payload),
            CTA_TUPLE_REPLY => reply = parse_tuple(payload),
            CTA_STATUS if payload.len() >= 4 => {
                status = Some(u32::from_be_bytes([
                    payload[0], payload[1], payload[2], payload[3],
                ]));
            }
            _ => {}
        }
    }

    let orig = orig?;
    let key = FlowKey {
        proto: orig.proto,
        src_ip: orig.src_ip,
        src_port: orig.src_port,
        dst_ip: orig.dst_ip,
        dst_port: orig.dst_port,
    };

    if msg_type == IPCTNL_MSG_CT_DELETE {
        return Some(CtEvent::Delete { key });
    }

    let reply = reply?;
    let src_rewritten = orig.src_ip != reply.dst_ip || orig.src_port != reply.dst_port;
    let dst_rewritten = orig.dst_ip != reply.src_ip || orig.dst_port != reply.src_port;
    let has_snat =
        src_rewritten && status.is_none_or(|st| (st & IPS_SRC_NAT) != 0 || (st & IPS_DST_NAT) == 0);
    let has_dnat =
        dst_rewritten && status.is_none_or(|st| (st & IPS_DST_NAT) != 0 || (st & IPS_SRC_NAT) == 0);

    let nat_src = has_snat.then_some((reply.dst_ip, reply.dst_port));
    let nat_dst = has_dnat.then_some((reply.src_ip, reply.src_port));
    if nat_src.is_none() && nat_dst.is_none() {
        return None;
    }

    Some(CtEvent::Upsert {
        key,
        mapping: NatMapping { nat_src, nat_dst },
    })
}

fn parse_tuple(payload: &[u8]) -> Option<CtTuple> {
    let mut src_ip: Option<IpAddr> = None;
    let mut dst_ip: Option<IpAddr> = None;
    let mut proto: Option<u8> = None;
    let mut src_port: Option<u16> = None;
    let mut dst_port: Option<u16> = None;

    for (ty, sub) in NlaIter::new(payload) {
        match ty {
            CTA_TUPLE_IP => {
                for (ip_ty, ip_bytes) in NlaIter::new(sub) {
                    match ip_ty {
                        CTA_IP_V4_SRC if ip_bytes.len() >= 4 => {
                            src_ip = Some(IpAddr::V4(Ipv4Addr::new(
                                ip_bytes[0],
                                ip_bytes[1],
                                ip_bytes[2],
                                ip_bytes[3],
                            )));
                        }
                        CTA_IP_V4_DST if ip_bytes.len() >= 4 => {
                            dst_ip = Some(IpAddr::V4(Ipv4Addr::new(
                                ip_bytes[0],
                                ip_bytes[1],
                                ip_bytes[2],
                                ip_bytes[3],
                            )));
                        }
                        CTA_IP_V6_SRC if ip_bytes.len() >= 16 => {
                            let arr: [u8; 16] = ip_bytes[..16].try_into().ok()?;
                            src_ip = Some(IpAddr::V6(Ipv6Addr::from(arr)).to_canonical());
                        }
                        CTA_IP_V6_DST if ip_bytes.len() >= 16 => {
                            let arr: [u8; 16] = ip_bytes[..16].try_into().ok()?;
                            dst_ip = Some(IpAddr::V6(Ipv6Addr::from(arr)).to_canonical());
                        }
                        _ => {}
                    }
                }
            }
            CTA_TUPLE_PROTO => {
                for (p_ty, p_bytes) in NlaIter::new(sub) {
                    match p_ty {
                        CTA_PROTO_NUM if !p_bytes.is_empty() => {
                            proto = Some(p_bytes[0]);
                        }
                        CTA_PROTO_SRC_PORT if p_bytes.len() >= 2 => {
                            src_port = Some(u16::from_be_bytes([p_bytes[0], p_bytes[1]]));
                        }
                        CTA_PROTO_DST_PORT if p_bytes.len() >= 2 => {
                            dst_port = Some(u16::from_be_bytes([p_bytes[0], p_bytes[1]]));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    Some(CtTuple {
        proto: proto?,
        src_ip: src_ip?,
        dst_ip: dst_ip?,
        src_port: src_port?,
        dst_port: dst_port?,
    })
}

/// Linux 后台 Netlink Conntrack 监听线程：订阅 `NEW`/`UPDATE`/`DESTROY` 事件更新 `NatTable`。
/// 缺少 `CAP_NET_ADMIN` 或宿主机未加载 `nf_conntrack` 时优雅记录并退出，不阻塞也不报错。
#[cfg(target_os = "linux")]
pub fn spawn(table: Arc<Mutex<NatTable>>) {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const NFNLGRP_CONNTRACK_NEW: u32 = 1;
    const NFNLGRP_CONNTRACK_UPDATE: u32 = 2;
    const NFNLGRP_CONNTRACK_DESTROY: u32 = 3;
    const SOL_NETLINK: libc::c_int = 270;
    const NETLINK_NO_ENOBUFS: libc::c_int = 5;

    // SAFETY: socket 系统调用参数均为合法常量；返回值检查 < 0 后立即封装为 OwnedFd 管理生命周期。
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            NETLINK_NETFILTER,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        eprintln!("Conntrack NAT 监听不可用（socket 失败：{err}），容器 SNAT 还原已优雅降级");
        return;
    }
    // SAFETY: raw_fd >= 0 为刚创建且未共享的文件描述符。
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let groups: u32 = (1u32 << (NFNLGRP_CONNTRACK_NEW - 1))
        | (1u32 << (NFNLGRP_CONNTRACK_UPDATE - 1))
        | (1u32 << (NFNLGRP_CONNTRACK_DESTROY - 1));

    // SAFETY: sockaddr_nl 为纯 C POD 结构，清零后写入标准字段。
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_pid = 0;
    addr.nl_groups = groups;

    // SAFETY: addr 有效且长度精确为 sizeof(sockaddr_nl)。
    let bind_rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if bind_rc < 0 {
        let err = std::io::Error::last_os_error();
        eprintln!(
            "Conntrack NAT 监听不可用（bind 失败：{err}，可能缺少 CAP_NET_ADMIN 或 nf_conntrack），已优雅降级"
        );
        return;
    }

    let rcvbuf: libc::c_int = 1024 * 1024;
    let one: libc::c_int = 1;
    let timeout = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    // SAFETY: 均为标准 setsockopt 标量参数，失败不影响主路径。
    unsafe {
        let _ = libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&rcvbuf as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd.as_raw_fd(),
            SOL_NETLINK,
            NETLINK_NO_ENOBUFS,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&timeout as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let _ = std::thread::Builder::new()
        .name("xdr-conntrack".into())
        .spawn(move || {
            // L2-19：在已订阅多播组后立即发送一次 IPCTNL_MSG_CT_GET (NLM_F_REQUEST | NLM_F_DUMP) 全量转储请求，
            // 将启动前已建立的长驻容器/服务 NAT 连接同步填充进 NatTable。
            let dump_req = build_ct_dump_request(1);
            // SAFETY: kernel_addr 为全零初始化的合法 sockaddr_nl（nl_pid = 0 指向内核）。
            let mut kernel_addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            kernel_addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            unsafe {
                let _ = libc::sendto(
                    fd.as_raw_fd(),
                    dump_req.as_ptr().cast(),
                    dump_req.len(),
                    0,
                    (&kernel_addr as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                );
            }

            let mut buf = vec![0u8; 64 * 1024];
            loop {
                // 当采集代次结束、调用方释放 ConnState 持有的 Arc 后，自动优雅退出不泄漏线程
                if Arc::strong_count(&table) <= 1 {
                    return;
                }
                // SAFETY: buf 连续可写且长度匹配；fd 由当前线程独占的 OwnedFd 持有。
                let n =
                    unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::EAGAIN | libc::EWOULDBLOCK | libc::EINTR | libc::ENOBUFS)
                    ) {
                        continue;
                    }
                    eprintln!("Conntrack NAT 监听退出（recv 错误：{err}）");
                    return;
                }
                if n == 0 {
                    return;
                }
                // L2-19：在 Mutex<NatTable> 锁外完成全部 Netlink/NLA TLV 解析，仅持锁执行微秒级插入/删除
                let events = parse_netlink_messages(&buf[..n as usize]);
                if !events.is_empty() {
                    let now = Instant::now();
                    let mut guard = table.lock().unwrap_or_else(|e| e.into_inner());
                    guard.apply_events(&events, now);
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    const NLA_F_NESTED: u16 = 0x8000;
    const NLA_F_NET_BYTEORDER: u16 = 0x4000;

    fn build_nla(nla_type: u16, payload: &[u8]) -> Vec<u8> {
        let len = (NLA_HDRLEN + payload.len()) as u16;
        let mut out = Vec::with_capacity(align4(len as usize).unwrap());
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&nla_type.to_ne_bytes());
        out.extend_from_slice(payload);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    fn build_tuple_nla(
        outer_type: u16,
        proto: u8,
        src: (IpAddr, u16),
        dst: (IpAddr, u16),
    ) -> Vec<u8> {
        let mut ip_payload = Vec::new();
        match (src.0, dst.0) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                ip_payload.extend(build_nla(CTA_IP_V4_SRC, &s.octets()));
                ip_payload.extend(build_nla(CTA_IP_V4_DST, &d.octets()));
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                ip_payload.extend(build_nla(CTA_IP_V6_SRC, &s.octets()));
                ip_payload.extend(build_nla(CTA_IP_V6_DST, &d.octets()));
            }
            _ => panic!("mismatched IP families in test helper"),
        }
        let mut proto_payload = Vec::new();
        proto_payload.extend(build_nla(CTA_PROTO_NUM, &[proto]));
        proto_payload.extend(build_nla(
            CTA_PROTO_SRC_PORT | NLA_F_NET_BYTEORDER,
            &src.1.to_be_bytes(),
        ));
        proto_payload.extend(build_nla(
            CTA_PROTO_DST_PORT | NLA_F_NET_BYTEORDER,
            &dst.1.to_be_bytes(),
        ));

        let mut tuple_payload = Vec::new();
        tuple_payload.extend(build_nla(CTA_TUPLE_IP | NLA_F_NESTED, &ip_payload));
        tuple_payload.extend(build_nla(CTA_TUPLE_PROTO | NLA_F_NESTED, &proto_payload));
        build_nla(outer_type | NLA_F_NESTED, &tuple_payload)
    }

    fn build_ct_msg(
        msg_type: u8,
        family: u8,
        orig: (u8, IpAddr, u16, IpAddr, u16),
        reply: Option<(u8, IpAddr, u16, IpAddr, u16)>,
        status: Option<u32>,
    ) -> Vec<u8> {
        let mut attrs = Vec::new();
        attrs.extend(build_tuple_nla(
            CTA_TUPLE_ORIG,
            orig.0,
            (orig.1, orig.2),
            (orig.3, orig.4),
        ));
        if let Some(r) = reply {
            attrs.extend(build_tuple_nla(
                CTA_TUPLE_REPLY,
                r.0,
                (r.1, r.2),
                (r.3, r.4),
            ));
        }
        if let Some(st) = status {
            attrs.extend(build_nla(
                CTA_STATUS | NLA_F_NET_BYTEORDER,
                &st.to_be_bytes(),
            ));
        }

        let total_len = (NLMSG_HDRLEN + NFGENMSG_LEN + attrs.len()) as u32;
        let nlmsg_type = ((NFNL_SUBSYS_CTNETLINK as u16) << 8) | (msg_type as u16);

        let mut msg = Vec::with_capacity(align4(total_len as usize).unwrap());
        msg.extend_from_slice(&total_len.to_ne_bytes());
        msg.extend_from_slice(&nlmsg_type.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes()); // flags
        msg.extend_from_slice(&1u32.to_ne_bytes()); // seq
        msg.extend_from_slice(&0u32.to_ne_bytes()); // pid
        // nfgenmsg
        msg.push(family);
        msg.push(0); // NFNETLINK_V0
        msg.extend_from_slice(&0u16.to_be_bytes()); // res_id
        msg.extend_from_slice(&attrs);
        while msg.len() % 4 != 0 {
            msg.push(0);
        }
        msg
    }

    #[test]
    fn parses_docker_ipv4_snat_and_deletes_on_destroy() {
        let mut table = NatTable::default();
        let container_ip: IpAddr = "172.17.0.2".parse().unwrap();
        let remote_ip: IpAddr = "1.2.3.4".parse().unwrap();
        let host_ip: IpAddr = "192.168.1.10".parse().unwrap();

        let new_msg = build_ct_msg(
            IPCTNL_MSG_CT_NEW,
            2,
            (6, container_ip, 45678, remote_ip, 443),
            Some((6, remote_ip, 443, host_ip, 51000)),
            Some(IPS_SRC_NAT),
        );
        table.record_message(&new_msg);
        assert_eq!(table.len(), 1);
        assert_eq!(
            table.lookup_snat(6, container_ip, 45678, remote_ip, 443),
            Some((host_ip, 51000))
        );
        assert_eq!(
            table.lookup_snat(17, container_ip, 45678, remote_ip, 443),
            None,
            "协议不同不能误命中"
        );

        let del_msg = build_ct_msg(
            IPCTNL_MSG_CT_DELETE,
            2,
            (6, container_ip, 45678, remote_ip, 443),
            None,
            None,
        );
        table.record_message(&del_msg);
        assert!(table.is_empty());
        assert_eq!(
            table.lookup_snat(6, container_ip, 45678, remote_ip, 443),
            None
        );
    }

    #[test]
    fn parses_ipv6_snat_dnat_and_snat_plus_dnat_while_ignoring_non_nat() {
        let mut table = NatTable::default();
        let c6: IpAddr = "fd00::2".parse().unwrap();
        let svc6: IpAddr = "2001:db8::9".parse().unwrap();
        let backend6: IpAddr = "fd00::99".parse().unwrap();
        let nat6: IpAddr = "2001:db8:1::10".parse().unwrap();

        // 1. SNAT + DNAT 同时发生（如 K8s Service ClusterIP + 出口 MASQUERADE）
        let msg6 = build_ct_msg(
            IPCTNL_MSG_CT_NEW,
            10,
            (17, c6, 40000, svc6, 8443),
            Some((17, backend6, 9443, nat6, 52000)),
            Some(IPS_SRC_NAT | IPS_DST_NAT),
        );
        table.record_message(&msg6);
        assert_eq!(
            table.lookup_nat(17, c6, 40000, svc6, 8443),
            Some(NatMapping {
                nat_src: Some((nat6, 52000)),
                nat_dst: Some((backend6, 9443)),
            })
        );
        assert_eq!(
            table.lookup_snat(17, c6, 40000, svc6, 8443),
            Some((nat6, 52000))
        );
        assert_eq!(
            table.lookup_dnat(17, c6, 40000, svc6, 8443),
            Some((backend6, 9443))
        );

        // 2. 非 NAT 流（orig.src == reply.dst 且 orig.dst == reply.src）必须忽略
        let host: IpAddr = "10.0.0.5".parse().unwrap();
        let peer: IpAddr = "8.8.8.8".parse().unwrap();
        let non_nat = build_ct_msg(
            IPCTNL_MSG_CT_NEW,
            2,
            (6, host, 33333, peer, 443),
            Some((6, peer, 443, host, 33333)),
            Some(0),
        );
        table.record_message(&non_nat);
        assert_eq!(table.len(), 1);
        assert_eq!(table.lookup_nat(6, host, 33333, peer, 443), None);

        // 3. 纯 DNAT 流（仅 IPS_DST_NAT，目标改写为后端容器 172.17.0.2:80，源地址不变）
        let backend_v4: IpAddr = "172.17.0.2".parse().unwrap();
        let dnat_only = build_ct_msg(
            IPCTNL_MSG_CT_NEW,
            2,
            (6, peer, 50000, host, 8080),
            Some((6, backend_v4, 80, peer, 50000)),
            Some(IPS_DST_NAT),
        );
        table.record_message(&dnat_only);
        assert_eq!(table.len(), 2);
        assert_eq!(table.lookup_snat(6, peer, 50000, host, 8080), None);
        assert_eq!(
            table.lookup_dnat(6, peer, 50000, host, 8080),
            Some((backend_v4, 80))
        );
        assert_eq!(
            table.lookup_nat(6, peer, 50000, host, 8080),
            Some(NatMapping {
                nat_src: None,
                nat_dst: Some((backend_v4, 80)),
            })
        );
    }

    #[test]
    fn enforces_ttl_capacity_bound_and_handles_malformed_buffers() {
        let mut table = NatTable::default();
        let t0 = Instant::now();
        let src: IpAddr = "172.18.0.2".parse().unwrap();
        let dst: IpAddr = "203.0.113.10".parse().unwrap();
        let nat: IpAddr = "198.51.100.1".parse().unwrap();

        let msg = build_ct_msg(
            IPCTNL_MSG_CT_NEW,
            2,
            (6, src, 10000, dst, 443),
            Some((6, dst, 443, nat, 60000)),
            Some(IPS_SRC_NAT),
        );
        table.record_message_at(&msg, t0);
        assert_eq!(
            table.lookup_snat_at(6, src, 10000, dst, 443, t0 + Duration::from_secs(119)),
            Some((nat, 60000))
        );
        assert_eq!(
            table.lookup_snat_at(6, src, 10000, dst, 443, t0 + NAT_TTL),
            None,
            "超过 120 秒 TTL 的 NAT 条目必须失效"
        );

        // 畸形与截断消息不得崩溃或死循环
        for bad in [
            &[][..],
            &[0u8; 4],
            &[0u8; 16],
            &msg[..msg.len() - 5],
            &[0xff; 32],
        ] {
            table.record_message_at(bad, t0);
        }

        // 容量硬上限验证：灌入超量条目后始终不超过 MAX_NAT_ENTRIES
        let mut table_cap = NatTable::default();
        for i in 0..(MAX_NAT_ENTRIES + 512) {
            let key = FlowKey {
                proto: 6,
                src_ip: src,
                src_port: (i & 0xffff) as u16,
                dst_ip: IpAddr::V4(Ipv4Addr::new(
                    203,
                    0,
                    ((i >> 16) & 0xff) as u8,
                    (i & 0xff) as u8,
                )),
                dst_port: 443,
            };
            table_cap.insert_bounded(
                key,
                NatMapping {
                    nat_src: Some((nat, 50000)),
                    nat_dst: None,
                },
                t0,
            );
            assert!(
                table_cap.len() <= MAX_NAT_ENTRIES,
                "NAT 表容量超出上限：{}",
                table_cap.len()
            );
        }
    }

    #[test]
    fn netlink_checked_add_guards_overflow_and_dump_request_header_is_valid() {
        assert_eq!(align4(0), Some(0));
        assert_eq!(align4(1), Some(4));
        assert_eq!(align4(usize::MAX), None);
        assert_eq!(align4(usize::MAX - 2), None);

        // 构造超大 nlmsg_len (u32::MAX) 与超大 nla_len (u16::MAX) 的对抗性缓冲区，不得溢出或死循环
        let mut crafted = vec![0u8; 32];
        crafted[0..4].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert!(parse_netlink_messages(&crafted).is_empty());

        let mut bad_nla = vec![0u8; 28];
        bad_nla[0..4].copy_from_slice(&28u32.to_ne_bytes());
        let nlmsg_type = ((NFNL_SUBSYS_CTNETLINK as u16) << 8) | (IPCTNL_MSG_CT_NEW as u16);
        bad_nla[4..6].copy_from_slice(&nlmsg_type.to_ne_bytes());
        bad_nla[20..22].copy_from_slice(&u16::MAX.to_ne_bytes());
        bad_nla[22..24].copy_from_slice(&CTA_TUPLE_ORIG.to_ne_bytes());
        assert!(parse_netlink_messages(&bad_nla).is_empty());

        let dump = build_ct_dump_request(42);
        assert_eq!(dump.len(), 20);
        assert_eq!(u32::from_ne_bytes(dump[0..4].try_into().unwrap()), 20);
        assert_eq!(
            u16::from_ne_bytes(dump[4..6].try_into().unwrap()),
            ((NFNL_SUBSYS_CTNETLINK as u16) << 8) | (IPCTNL_MSG_CT_GET as u16)
        );
        assert_eq!(
            u16::from_ne_bytes(dump[6..8].try_into().unwrap()),
            NLM_F_REQUEST_FLAG | NLM_F_DUMP_FLAG
        );
        assert_eq!(u32::from_ne_bytes(dump[8..12].try_into().unwrap()), 42);
    }
}
