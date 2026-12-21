//! 本机托管容器的地址、Pod 监听与容器发行版：随 OCSF `5001` 资产清单上报。
//!
//! 关键不变量：
//! 1. 先按网络命名空间 `(dev, ino)` 全量分组，避免单趟 `/proc` 遍历因 `pause` 沙箱容器
//!    PID 更小而掩盖同一 Pod 内的业务容器；
//! 2. 每个 Pod 网络命名空间仅切入一次采集 `addrs`、有界读取 `/proc/{pid}/net/*` 采集去重后的
//!    监听端口（读前后复核 `netns(pid)` 防 PID 复用）；
//! 3. 对每个业务容器携带精确 `mnt_ns` inode 调用 `xdr_safepath::open_in_container_root`
//!    优先读取真实普通文件 `/usr/lib/os-release`（回退 `/etc/os-release`），剥离控制字符，
//!    无法确认时省略 `os_pretty_name`（绝不以宿主机版本代填）。

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use serde_json::{Value, json};

use super::Container;
use super::container;
use super::inventory::Proto;
use super::inventory_linux::{ephemeral_low, parse_proc_net};
use super::osinfo;

/// 单条清单事件最多承载的托管容器数量，防止异常密集主机撑爆 4 MiB Spool 上限
const MAX_CONTAINERS: usize = 256;
/// 单个容器网络命名空间内最多保留的去重监听条目
const MAX_POD_LISTENERS: usize = 64;
/// 单个 `/proc/<pid>/net/*` 文件最大读取字节数（1 MiB）
const MAX_PROC_NET_BYTES: usize = 1024 * 1024;
/// 容器 `os-release` 最大读取字节数（8 KiB）
const MAX_OS_RELEASE_BYTES: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostedListener {
    pub proto: Proto,
    pub addr: IpAddr,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hosted {
    pub runtime: &'static str,
    pub uid: String,
    pub full_id: Option<String>,
    pub name: Option<String>,
    pub k8s_namespace: Option<String>,
    pub pod_name: Option<String>,
    pub pod_uid: Option<String>,
    pub container_name: Option<String>,
    pub container_image: Option<String>,
    pub os_pretty_name: Option<String>,
    pub addrs: Vec<IpAddr>,
    pub listeners: Vec<HostedListener>,
}

struct NetnsCandidate {
    pids: Vec<(u32, String, Option<u64>)>,
    container: Arc<Container>,
}

/// 网络命名空间的身份：设备号 + inode
fn netns(pid: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(format!("/proc/{pid}/ns/net")).ok()?;
    Some((m.dev(), m.ino()))
}

fn mntns_ino(pid: &str) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(format!("/proc/{pid}/ns/mnt")).ok()?;
    Some(m.ino())
}

pub fn snapshot() -> Vec<Hosted> {
    let Some(host) = netns("1") else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };

    // Pass 1: 枚举全部非宿主机 netns 容器候选并按 (netns, container.uid) 去重聚合
    let mut by_netns: BTreeMap<(u64, u64), BTreeMap<String, NetnsCandidate>> = BTreeMap::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name
            .to_str()
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        else {
            continue;
        };
        let Ok(pid_num) = pid_str.parse::<u32>() else {
            continue;
        };
        let Some(ns) = netns(pid_str).filter(|ns| *ns != host) else {
            continue;
        };
        let mnt_ino = mntns_ino(pid_str);
        let Some(c) = container::of(pid_num) else {
            continue;
        };
        if netns(pid_str) != Some(ns) {
            continue;
        }
        let group = by_netns.entry(ns).or_default();
        let cand = group
            .entry(c.uid.clone())
            .or_insert_with(|| NetnsCandidate {
                pids: Vec::new(),
                container: c,
            });
        if cand.pids.len() < 4 {
            cand.pids.push((pid_num, pid_str.to_string(), mnt_ino));
        }
    }

    // Pass 2: 按 netns 提取一次 Pod IP 与监听，优先保留全部非 pause 业务容器
    let mut out = Vec::new();
    let eph_low = ephemeral_low();
    for (ns, members) in by_netns {
        let has_business = members.values().any(|m| !m.container.is_pause_sandbox);
        let selected: Vec<&NetnsCandidate> = members
            .values()
            .filter(|m| !has_business || !m.container.is_pause_sandbox)
            .collect();
        if selected.is_empty() {
            continue;
        }
        let addrs = selected
            .iter()
            .copied()
            .chain(
                members
                    .values()
                    .filter(|m| has_business && m.container.is_pause_sandbox),
            )
            .flat_map(|c| c.pids.iter())
            .find_map(|(_, pid_str, _)| {
                let a = addrs_in(pid_str, ns);
                (!a.is_empty()).then_some(a)
            })
            .unwrap_or_default();
        if addrs.is_empty() {
            continue;
        }
        let listeners = selected
            .iter()
            .copied()
            .chain(
                members
                    .values()
                    .filter(|m| has_business && m.container.is_pause_sandbox),
            )
            .flat_map(|c| c.pids.iter())
            .find_map(|(_, pid_str, _)| listeners_in(pid_str, ns, eph_low))
            .unwrap_or_default();

        for cand in selected {
            let os_pretty_name = if cand.container.is_pause_sandbox {
                None
            } else {
                container_os_display(&cand.pids, ns)
            };
            out.push(Hosted {
                runtime: cand.container.runtime,
                uid: cand.container.uid.clone(),
                full_id: cand.container.full_id.clone(),
                name: cand.container.name.clone(),
                k8s_namespace: cand.container.k8s_namespace.clone(),
                pod_name: cand.container.pod_name.clone(),
                pod_uid: cand.container.pod_uid.clone(),
                container_name: cand.container.container_name.clone(),
                container_image: cand.container.container_image.clone(),
                os_pretty_name,
                addrs: addrs.clone(),
                listeners: listeners.clone(),
            });
            if out.len() >= MAX_CONTAINERS {
                break;
            }
        }
        if out.len() >= MAX_CONTAINERS {
            break;
        }
    }
    out.sort_by(|a, b| a.uid.cmp(&b.uid));
    out
}

/// 在临时线程里切进 pid 的网络命名空间读网卡地址：命名空间按线程生效，线程结束即丢弃，
/// agent 其余线程一直留在宿主机网络里
fn addrs_in(pid: &str, expected_ns: (u64, u64)) -> Vec<IpAddr> {
    use std::os::unix::fs::MetadataExt;
    let Ok(ns) = std::fs::File::open(format!("/proc/{pid}/ns/net")) else {
        return Vec::new();
    };
    let Ok(meta) = ns.metadata() else {
        return Vec::new();
    };
    if (meta.dev(), meta.ino()) != expected_ns {
        return Vec::new();
    }
    std::thread::spawn(move || {
        use std::os::fd::AsRawFd;
        // SAFETY: ns 在调用期间一直打开，fd 有效；CLONE_NEWNET 只切换当前这个临时线程
        if unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) } != 0 {
            return Vec::new();
        }
        let mut addrs: Vec<IpAddr> = if_addrs::get_if_addrs()
            .unwrap_or_default()
            .into_iter()
            .map(|i| i.ip())
            .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
            .collect();
        addrs.sort();
        addrs.dedup();
        addrs
    })
    .join()
    .unwrap_or_default()
}

/// 直接有界读取 `/proc/<pid>/net/{tcp,tcp6,udp,udp6}` 并复核读写前后 `netns(pid)` 未漂移，
/// 无需额外切换线程即可安全采集 Pod 网络命名空间的去重监听端口（不含易变 inode）。
fn listeners_in(pid: &str, expected_ns: (u64, u64), eph_low: u16) -> Option<Vec<HostedListener>> {
    if netns(pid) != Some(expected_ns) {
        return None;
    }
    let mut set = BTreeSet::new();
    for (file, proto) in [
        ("tcp", Proto::Tcp),
        ("tcp6", Proto::Tcp),
        ("udp", Proto::Udp),
        ("udp6", Proto::Udp),
    ] {
        let Some(text) = read_bounded_proc_net(&format!("/proc/{pid}/net/{file}")) else {
            continue;
        };
        for sock in parse_proc_net(&text, proto, eph_low) {
            if sock.port == 0 {
                continue;
            }
            set.insert(HostedListener {
                proto: sock.proto,
                addr: sock.addr,
                port: sock.port,
            });
        }
    }
    // 防 PID 复用竞态：读完再次校验该 PID 仍属于同一网络命名空间
    if netns(pid) != Some(expected_ns) {
        return None;
    }
    Some(set.into_iter().take(MAX_POD_LISTENERS).collect())
}

fn read_bounded_proc_net(path: &str) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::with_capacity(8192);
    if file
        .take((MAX_PROC_NET_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() > MAX_PROC_NET_BYTES
    {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn container_os_display(
    pids: &[(u32, String, Option<u64>)],
    expected_ns: (u64, u64),
) -> Option<String> {
    for (pid_num, pid_str, mnt_opt) in pids {
        if netns(pid_str) != Some(expected_ns) {
            continue;
        }
        let Some(mnt_ino) = (*mnt_opt).or_else(|| mntns_ino(pid_str)) else {
            continue;
        };
        // 优先尝试真实普通文件 `/usr/lib/os-release`（Debian/Ubuntu 的 `/etc/os-release` 多为相对符号链接），
        // 不存在或被符号链接拦截时再尝试 `/etc/os-release`。
        for rel in ["/usr/lib/os-release", "/etc/os-release"] {
            let Ok((file, _, _)) =
                xdr_safepath::open_in_container_root(*pid_num, Some(mnt_ino), Path::new(rel))
            else {
                continue;
            };
            if netns(pid_str) != Some(expected_ns) {
                break;
            }
            let mut buf = Vec::with_capacity(2048);
            if file
                .take((MAX_OS_RELEASE_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .is_err()
                || buf.is_empty()
                || buf.len() > MAX_OS_RELEASE_BYTES
            {
                continue;
            }
            let text = String::from_utf8_lossy(&buf);
            if let Some(display) = osinfo::os_release_display(&text) {
                return Some(display);
            }
        }
    }
    None
}

pub fn to_json(list: &[Hosted]) -> Value {
    use super::registry::sanitize_container_field;

    Value::Array(
        list.iter()
            .map(|h| {
                let mut v = json!({
                    "runtime": h.runtime,
                    "uid": sanitize_container_field(&h.uid).unwrap_or_else(|| h.uid.clone()),
                    "addrs": h.addrs.iter().map(IpAddr::to_string).collect::<Vec<_>>(),
                });
                if let Some(full) = h.full_id.as_deref().and_then(sanitize_container_field) {
                    v["id"] = full.into();
                }
                if let Some(n) = h.name.as_deref().and_then(sanitize_container_field) {
                    v["name"] = n.into();
                }
                if let Some(ns) = h
                    .k8s_namespace
                    .as_deref()
                    .and_then(sanitize_container_field)
                {
                    v["k8s_namespace"] = ns.into();
                }
                if let Some(pod) = h.pod_name.as_deref().and_then(sanitize_container_field) {
                    v["pod_name"] = pod.into();
                }
                if let Some(puid) = h.pod_uid.as_deref().and_then(sanitize_container_field) {
                    v["pod_uid"] = puid.into();
                }
                if let Some(cname) = h
                    .container_name
                    .as_deref()
                    .and_then(sanitize_container_field)
                {
                    v["container_name"] = cname.into();
                }
                if let Some(img) = h
                    .container_image
                    .as_deref()
                    .and_then(sanitize_container_field)
                {
                    v["container_image"] = img.into();
                }
                if let Some(os) = &h.os_pretty_name {
                    v["os_pretty_name"] = os.clone().into();
                }
                if !h.listeners.is_empty() {
                    v["listeners"] = Value::Array(
                        h.listeners
                            .iter()
                            .map(|l| {
                                json!({
                                    "proto": match l.proto {
                                        Proto::Tcp => "tcp",
                                        Proto::Udp => "udp",
                                    },
                                    "addr": l.addr.to_string(),
                                    "port": l.port,
                                })
                            })
                            .collect(),
                    );
                }
                v
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_lists_runtime_uid_name_and_addrs() {
        let v = to_json(&[Hosted {
            runtime: "docker",
            uid: "4f1c2a3b5d6e".into(),
            full_id: Some(
                "4f1c2a3b5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7a8".into(),
            ),
            name: Some("jellyfin".into()),
            k8s_namespace: Some("edge".into()),
            pod_name: Some("halo-5794bbb8d9-vknvv".into()),
            pod_uid: Some("f032b26c-bcd3-45".into()),
            container_name: Some("halo".into()),
            container_image: Some("localhost/xdr/demo:2.20.0".into()),
            os_pretty_name: Some("Ubuntu 22.04.5 LTS".into()),
            addrs: vec!["172.17.1.8".parse().unwrap()],
            listeners: vec![HostedListener {
                proto: Proto::Tcp,
                addr: "10.42.0.40".parse().unwrap(),
                port: 8090,
            }],
        }]);
        assert_eq!(
            v,
            json!([{
                "runtime": "docker",
                "uid": "4f1c2a3b5d6e",
                "id": "4f1c2a3b5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7a8",
                "name": "jellyfin",
                "k8s_namespace": "edge",
                "pod_name": "halo-5794bbb8d9-vknvv",
                "pod_uid": "f032b26c-bcd3-45",
                "container_name": "halo",
                "container_image": "localhost/xdr/demo:2.20.0",
                "os_pretty_name": "Ubuntu 22.04.5 LTS",
                "addrs": ["172.17.1.8"],
                "listeners": [{"proto": "tcp", "addr": "10.42.0.40", "port": 8090}],
            }])
        );
    }

    #[test]
    fn pod_net_parse_dedups_listeners() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 28002A0A:1F9A 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 000\n\
   1: 28002A0A:1F9A 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12346 1 000\n";
        let mut set = BTreeSet::new();
        for s in parse_proc_net(sample, Proto::Tcp, 32768) {
            set.insert(HostedListener {
                proto: s.proto,
                addr: s.addr,
                port: s.port,
            });
        }
        assert_eq!(set.len(), 1);
        let first = set.into_iter().next().unwrap();
        assert_eq!(first.port, 8090);
        assert_eq!(first.addr.to_string(), "10.42.0.40");
    }
}
