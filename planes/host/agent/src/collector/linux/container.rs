//! 进程所在的容器：按 /proc/<pid>/cgroup 识别 docker / podman / containerd / cri-o 容器、
//! Proxmox 的 LXC 容器与 QEMU 虚拟机、systemd-nspawn。
//!
//! 宿主机上的 agent 看得到容器里的全部进程（同一内核），但不知道它们属于谁：
//! 不标出来，容器里的外联与命令都算在宿主机头上。名字读不到就只给 ID，不编造。

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::Container;
use super::registry::sanitize_container_field;

/// cgroup 路径缓存上限：同一容器里的进程共用路径，正常远到不了这个数
const MAX_CACHED: usize = 4096;
/// containerd 容器若冷启动尚未写盘 config.json，允许 5 秒后重试提取 CRI 元数据
const CRI_MISSING_TTL: Duration = Duration::from_secs(5);
/// CRI config.json 最大读取字节上限（512 KiB）
const MAX_CRI_CONFIG_BYTES: usize = 512 * 1024;

#[derive(Clone)]
struct CachedContainer {
    container: Option<Arc<Container>>,
    cached_at: Instant,
}

/// pid 所在的容器；宿主机自己的进程、进程已退场或读不到 cgroup 都返回 None
pub fn of(pid: u32) -> Option<Arc<Container>> {
    let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    let path = cgroup_path(&cgroup)?;
    static CACHE: OnceLock<Mutex<HashMap<String, CachedContainer>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(hit) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(path) {
        let missing_cri = hit
            .container
            .as_ref()
            .is_some_and(|c| c.runtime == "containerd" && c.k8s_namespace.is_none());
        if !missing_cri || hit.cached_at.elapsed() < CRI_MISSING_TTL {
            return hit.container.clone();
        }
    }
    let found = identify_detailed(path).map(build_container);
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    if cache.len() >= MAX_CACHED {
        cache.clear();
    }
    cache.insert(
        path.to_string(),
        CachedContainer {
            container: found.clone(),
            cached_at: Instant::now(),
        },
    );
    found
}

/// Proxmox LXC 容器（按 VMID）。DNS 采集从 veth 接口名认出容器时用
pub fn lxc(vmid: &str) -> Arc<Container> {
    Arc::new(Container {
        runtime: "lxc",
        uid: vmid.to_string(),
        name: name_of("lxc", vmid),
        ..Default::default()
    })
}

/// LXC 容器静态地址 → VMID，与读取时间
type LxcAddresses = (
    HashMap<std::net::IpAddr, String>,
    Option<std::time::Instant>,
);

/// 地址是不是本机某个 Proxmox LXC 容器的静态地址（配置里 netN 的 ip= / ip6=）。
/// 入站连接的目的地址落在容器上时用它认出容器；DHCP 的容器配置里没有地址，认不出
#[cfg_attr(not(feature = "ebpf"), allow(dead_code))]
pub fn lxc_by_ip(ip: std::net::IpAddr) -> Option<Arc<Container>> {
    static MAP: OnceLock<Mutex<LxcAddresses>> = OnceLock::new();
    let mut map = MAP
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if map.1.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
        map.0 = lxc_addresses();
        map.1 = Some(std::time::Instant::now());
    }
    map.0.get(&ip).map(|vmid| lxc(vmid))
}

fn lxc_addresses() -> HashMap<std::net::IpAddr, String> {
    let Ok(dir) = std::fs::read_dir("/etc/pve/lxc") else {
        return HashMap::new();
    };
    let mut out = HashMap::new();
    for entry in dir.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(vmid) = name.strip_suffix(".conf").filter(|id| is_vmid(id)) else {
            continue;
        };
        if let Ok(text) = std::fs::read_to_string(entry.path()) {
            for ip in conf_addresses(&text) {
                out.insert(ip, vmid.to_string());
            }
        }
    }
    out
}

/// netN 行里的 ip=10.66.1.100/24、ip6=fd00::5/64；dhcp / manual / auto 不是地址
fn conf_addresses(text: &str) -> Vec<std::net::IpAddr> {
    text.lines()
        .take_while(|l| !l.starts_with('['))
        .filter(|l| l.starts_with("net"))
        .filter_map(|l| l.split_once(':'))
        .flat_map(|(_, v)| v.split(','))
        .filter_map(|kv| {
            let (k, v) = kv.trim().split_once('=')?;
            matches!(k, "ip" | "ip6").then(|| v.split('/').next()?.parse().ok())?
        })
        .collect()
}

/// cgroup v2 只有一行 0::<路径>；v1 有多行，取第一条带容器特征的
fn cgroup_path(cgroup: &str) -> Option<&str> {
    let paths = cgroup.lines().filter_map(|l| l.splitn(3, ':').nth(2));
    let mut first = None;
    for path in paths {
        if identify(path).is_some() {
            return Some(path);
        }
        first.get_or_insert(path);
    }
    first
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IdentifiedContainer {
    runtime: &'static str,
    uid: String,
    full_id: Option<String>,
    fallback_pod_uid: Option<String>,
}

/// 从 cgroup 路径认出容器运行时与短 ID（供旧调用点及单测直接断言）
#[cfg_attr(not(test), allow(dead_code))]
fn identify(path: &str) -> Option<(&'static str, String)> {
    identify_detailed(path).map(|c| (c.runtime, c.uid))
}

fn identify_detailed(path: &str) -> Option<IdentifiedContainer> {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let is_kubepods = segments.iter().any(|s| s.starts_with("kubepods"));
    let mut fallback_pod_uid: Option<String> = None;
    if is_kubepods {
        for seg in &segments {
            if let Some(raw_pod) = seg.strip_prefix("pod") {
                let candidate = raw_pod.strip_suffix(".slice").unwrap_or(raw_pod);
                if let Some(clean) = sanitize_pod_uid(candidate) {
                    fallback_pod_uid = Some(clean);
                }
            } else if let Some(idx) = seg.find("-pod") {
                let rest = &seg[idx + 4..];
                let candidate = rest.split('.').next().unwrap_or(rest);
                if let Some(clean) = sanitize_pod_uid(candidate) {
                    fallback_pod_uid = Some(clean);
                }
            }
        }
    }

    for (i, seg) in segments.iter().enumerate() {
        let next = segments.get(i + 1).copied();
        let scoped = |prefix: &str| {
            seg.strip_prefix(prefix)
                .and_then(|r| r.strip_suffix(".scope"))
                .filter(|id| is_hex_id(id))
        };
        for (prefix, runtime) in [
            ("docker-", "docker"),
            ("libpod-", "podman"),
            ("cri-containerd-", "containerd"),
            ("crio-", "cri-o"),
        ] {
            if let Some(id) = scoped(prefix) {
                return Some(IdentifiedContainer {
                    runtime,
                    uid: short(id),
                    full_id: Some(id.to_string()),
                    fallback_pod_uid,
                });
            }
        }
        // systemd colon-delimited slice，例如 kubepods-burstable-pod<uid>.slice:cri-containerd:<64hex>
        if let Some((_, id)) = seg.rsplit_once(":cri-containerd:")
            && is_hex_id(id)
        {
            return Some(IdentifiedContainer {
                runtime: "containerd",
                uid: short(id),
                full_id: Some(id.to_string()),
                fallback_pod_uid,
            });
        }
        match (*seg, next) {
            // cgroupfs 驱动：/docker/<id>
            ("docker", Some(id)) if is_hex_id(id) => {
                return Some(IdentifiedContainer {
                    runtime: "docker",
                    uid: short(id),
                    full_id: Some(id.to_string()),
                    fallback_pod_uid: None,
                });
            }
            // Proxmox / LXC 4+：/lxc.payload.<id>/…；老版本：/lxc/<id>/…。lxc.monitor.* 是宿主机侧的监控进程
            ("lxc", Some(id)) if is_vmid(id) => {
                return Some(IdentifiedContainer {
                    runtime: "lxc",
                    uid: id.to_string(),
                    full_id: None,
                    fallback_pod_uid: None,
                });
            }
            ("qemu.slice", Some(scope)) => {
                if let Some(id) = scope.strip_suffix(".scope").filter(|id| is_vmid(id)) {
                    return Some(IdentifiedContainer {
                        runtime: "qemu",
                        uid: id.to_string(),
                        full_id: None,
                        fallback_pod_uid: None,
                    });
                }
            }
            _ => {}
        }
        if let Some(id) = seg.strip_prefix("lxc.payload.") {
            return Some(IdentifiedContainer {
                runtime: "lxc",
                uid: id.to_string(),
                full_id: None,
                fallback_pod_uid: None,
            });
        }
        if let Some(name) = seg
            .strip_prefix("systemd-nspawn@")
            .and_then(|r| r.strip_suffix(".service"))
            .and_then(sanitize_container_field)
        {
            return Some(IdentifiedContainer {
                runtime: "nspawn",
                uid: name,
                full_id: None,
                fallback_pod_uid: None,
            });
        }
    }
    // Kubernetes cgroupfs 驱动：/kubepods/burstable/pod<pod_uid>/<64hex>[/...]
    if is_kubepods && let Some(id) = segments.iter().rev().copied().find(|id| is_hex_id(id)) {
        return Some(IdentifiedContainer {
            runtime: "containerd",
            uid: short(id),
            full_id: Some(id.to_string()),
            fallback_pod_uid,
        });
    }
    None
}

fn sanitize_pod_uid(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 8
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(trimmed.replace('_', "-"))
}

fn is_hex_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_vmid(s: &str) -> bool {
    !s.is_empty() && s.len() <= 9 && s.bytes().all(|b| b.is_ascii_digit())
}

fn short(id: &str) -> String {
    id[..12].to_string()
}

fn build_container(id: IdentifiedContainer) -> Arc<Container> {
    let mut name = name_of(id.runtime, &id.uid);
    let mut k8s_namespace = None;
    let mut pod_name = None;
    let mut pod_uid = id.fallback_pod_uid;
    let mut container_name = None;
    let mut container_image = None;
    let mut is_pause_sandbox = false;

    if id.runtime == "containerd"
        && let Some(full) = &id.full_id
        && let Some(cri) = cri_metadata_for(full)
    {
        k8s_namespace = cri.k8s_namespace;
        pod_name = cri.pod_name;
        if cri.pod_uid.is_some() {
            pod_uid = cri.pod_uid;
        }
        container_name = cri.container_name;
        container_image = cri.container_image;
        is_pause_sandbox = cri.is_pause_sandbox;
        if name.is_none()
            && let (Some(ns), Some(pod)) = (&k8s_namespace, &pod_name)
        {
            let composed = if is_pause_sandbox {
                format!("{ns}/{pod}")
            } else if let Some(cname) = &container_name {
                format!("{ns}/{pod}/{cname}")
            } else {
                format!("{ns}/{pod}")
            };
            name = sanitize_container_field(&composed);
        }
    }

    Arc::new(Container {
        runtime: id.runtime,
        uid: id.uid,
        full_id: id.full_id,
        name,
        healthcheck: false,
        k8s_namespace,
        pod_name,
        pod_uid,
        container_name,
        container_image,
        is_pause_sandbox,
    })
}

#[derive(Default)]
struct CriMetadata {
    k8s_namespace: Option<String>,
    pod_name: Option<String>,
    pod_uid: Option<String>,
    container_name: Option<String>,
    container_image: Option<String>,
    is_pause_sandbox: bool,
}

fn cri_metadata_for(full_id: &str) -> Option<CriMetadata> {
    if !is_hex_id(full_id) {
        return None;
    }
    const ROOTS: &[&str] = &[
        "/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io",
        "/run/containerd/io.containerd.runtime.v2.task/k8s.io",
    ];
    for root in ROOTS {
        let path = Path::new(root).join(full_id).join("config.json");
        if let Some(meta) = read_cri_config_at(&path) {
            return Some(meta);
        }
    }
    None
}

fn read_cri_config_at(path: &Path) -> Option<CriMetadata> {
    let (file, _) = xdr_safepath::open_regular_leaf_nofollow(path, &[]).ok()?;
    let mut buf = Vec::with_capacity(8192);
    if file
        .take((MAX_CRI_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() > MAX_CRI_CONFIG_BYTES
    {
        return None;
    }
    parse_cri_config_bytes(&buf)
}

pub(crate) fn parse_cri_config_bytes(raw: &[u8]) -> Option<CriMetadata> {
    let v: serde_json::Value = serde_json::from_slice(raw).ok()?;
    let ann = v.get("annotations")?.as_object()?;
    let get = |k: &str| {
        ann.get(k)
            .and_then(|val| val.as_str())
            .and_then(sanitize_container_field)
    };
    let container_type = get("io.kubernetes.cri.container-type");
    Some(CriMetadata {
        k8s_namespace: get("io.kubernetes.cri.sandbox-namespace"),
        pod_name: get("io.kubernetes.cri.sandbox-name"),
        pod_uid: get("io.kubernetes.cri.sandbox-uid"),
        container_name: get("io.kubernetes.cri.container-name"),
        container_image: get("io.kubernetes.cri.image-name"),
        is_pause_sandbox: container_type.as_deref() == Some("sandbox"),
    })
}

/// 容器名：docker 读容器配置，Proxmox 读 /etc/pve 下的 LXC / VM 配置
fn name_of(runtime: &str, uid: &str) -> Option<String> {
    match runtime {
        "docker" => docker_name(uid),
        "lxc" => pve_conf_value(&format!("/etc/pve/lxc/{uid}.conf"), "hostname"),
        "qemu" => pve_conf_value(&format!("/etc/pve/qemu-server/{uid}.conf"), "name"),
        _ => None,
    }
}

fn docker_name(short_id: &str) -> Option<String> {
    let v = docker_config(short_id)?;
    let name = v["Name"].as_str()?.trim_start_matches('/');
    (!name.is_empty()).then(|| name.to_string())
}

/// docker 容器配置（数据目录下的 config.v2.json）。agent 自己跑在容器里就读不到
fn docker_config(short_id: &str) -> Option<serde_json::Value> {
    let containers = format!("{}/containers", docker_root());
    let dir = std::fs::read_dir(&containers).ok()?;
    let full = dir
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.starts_with(short_id))?;
    let text = std::fs::read_to_string(format!("{containers}/{full}/config.v2.json")).ok()?;
    serde_json::from_str(&text).ok()
}

/// dockerd 的数据目录：大盘机器常把它挪到数据盘（daemon.json 的 data-root，或启动参数 --data-root / -g），
/// 只看默认目录就拿不到容器名，平台节点也就认不出来。按 daemon.json → dockerd 命令行 → 默认目录取，进程内只取一次
fn docker_root() -> &'static str {
    static ROOT: OnceLock<String> = OnceLock::new();
    ROOT.get_or_init(|| {
        std::fs::read_to_string("/etc/docker/daemon.json")
            .ok()
            .and_then(|t| daemon_json_root(&t))
            .or_else(dockerd_flag_root)
            .unwrap_or_else(|| "/var/lib/docker".to_string())
    })
}

fn daemon_json_root(text: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(text).ok()?;
    ["data-root", "graph"]
        .iter()
        .find_map(|k| v[*k].as_str())
        .map(|s| s.trim_end_matches('/').to_string())
        .filter(|s| s.starts_with('/') && s.len() > 1)
}

fn dockerd_flag_root() -> Option<String> {
    std::fs::read_dir("/proc").ok()?.flatten().find_map(|e| {
        let pid = e.file_name();
        let pid = pid
            .to_str()
            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))?;
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
        if comm.trim() != "dockerd" {
            return None;
        }
        let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        let args: Vec<String> = raw
            .split(|b| *b == 0)
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        flag_root(&args)
    })
}

fn flag_root(args: &[String]) -> Option<String> {
    args.iter().enumerate().find_map(|(i, a)| {
        let value = ["--data-root=", "--graph=", "-g="]
            .iter()
            .find_map(|p| a.strip_prefix(p).map(str::to_string))
            .or_else(|| {
                matches!(a.as_str(), "--data-root" | "--graph" | "-g")
                    .then(|| args.get(i + 1).cloned())
                    .flatten()
            })?;
        let value = value.trim_end_matches('/').to_string();
        (value.starts_with('/') && value.len() > 1).then_some(value)
    })
}

/// 健康检查结果的缓存时长：容器的健康检查创建后就不变，但同一个短 ID 读不到（刚创建、dockerd 还没写盘）
/// 要能再试，到期一律重读，一分钟一个容器一次目录扫描
const HEALTHCHECK_TTL: Duration = Duration::from_secs(60);

/// docker 容器配置的健康检查命令，写成事件里命令行的样子（参数以空格相连）。
/// 没配、配成 NONE、配置读不到都返回 None——认不出就不标，告警照常
pub fn healthcheck(short_id: &str) -> Option<Arc<str>> {
    let cache = healthchecks();
    if let Some((hit, at)) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(short_id)
        && at.elapsed() < HEALTHCHECK_TTL
    {
        return hit.clone();
    }
    let found = docker_config(short_id)
        .and_then(|v| healthcheck_cmd(&v))
        .map(Arc::from);
    let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
    if cache.len() >= MAX_CACHED {
        cache.clear();
    }
    cache.insert(
        short_id.to_string(),
        (found.clone(), std::time::Instant::now()),
    );
    found
}

type HealthcheckCache = HashMap<String, (Option<Arc<str>>, std::time::Instant)>;

fn healthchecks() -> &'static Mutex<HealthcheckCache> {
    static CACHE: OnceLock<Mutex<HealthcheckCache>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

/// 测试用：不读 docker 数据目录，直接给容器配上健康检查
#[cfg(test)]
pub fn set_healthcheck(short_id: &str, cmd: &str) {
    healthchecks().lock().unwrap().insert(
        short_id.to_string(),
        (Some(Arc::from(cmd)), std::time::Instant::now()),
    );
}

/// 按 dockerd 的执行方式还原健康检查的命令行：Test 是 ["CMD", 参数...] 时直接执行这些参数，
/// ["CMD-SHELL", 命令] 时在容器的 Shell（没配是 /bin/sh -c）里执行；["NONE"] 是关掉了。
/// 空参数在事件命令行里不占位，这里同样跳过
fn healthcheck_cmd(config: &serde_json::Value) -> Option<String> {
    let config = &config["Config"];
    let test = config["Healthcheck"]["Test"].as_array()?;
    let test: Vec<&str> = test.iter().map(|v| v.as_str()).collect::<Option<_>>()?;
    let argv: Vec<&str> = match test.split_first()? {
        (&"CMD", args) => args.to_vec(),
        (&"CMD-SHELL", args) => {
            let shell: Vec<&str> = match config["Shell"].as_array() {
                Some(s) if !s.is_empty() => s.iter().map(|v| v.as_str()).collect::<Option<_>>()?,
                _ => vec!["/bin/sh", "-c"],
            };
            shell.into_iter().chain(args.iter().copied()).collect()
        }
        _ => return None,
    };
    let line = argv
        .into_iter()
        .filter(|a| !a.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    (!line.is_empty()).then_some(line)
}

/// Proxmox 配置是 `键: 值` 行；快照段（[snapshot]）之后的同名键属于快照，不算
fn pve_conf_value(path: &str, key: &str) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    conf_value(&text, key)
}

fn conf_value(text: &str, key: &str) -> Option<String> {
    text.lines()
        .take_while(|l| !l.starts_with('['))
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim() == key).then(|| v.trim().to_string())
        })
        .filter(|v| !v.is_empty())
}

/// /proc 里的命令行，参数之间的 NUL 换成空格；读不到或为空（内核线程）返回 None
pub fn cmd_line(pid: u32) -> Option<String> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let line = raw
        .split(|c| *c == 0)
        .filter(|s| !s.is_empty())
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>()
        .join(" ");
    (!line.is_empty()).then_some(line)
}

/// 从 /proc/<pid>/status 读取当前父进程 PID（PPid > 0）。
/// 刚被 runc 拉起的容器进程在中间 fork 退出后会被内核收养到 containerd-shim，重读即可拿到真父进程
pub fn ppid(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("PPid:"))?
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|&p| p > 0)
}

/// 进程启动时间：/proc/<pid>/stat 第 22 列（开机后的时钟滴答）加开机时间。
/// 快照里早于 agent 启动的进程靠它算运行时长
pub fn started(pid: u32) -> Option<SystemTime> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // 进程名在括号里，可能含空格：从最后一个右括号之后开始数列
    let (_, rest) = stat.rsplit_once(')')?;
    let ticks: u64 = rest.split_whitespace().nth(19)?.parse().ok()?;
    let boot = boot_time()?;
    // SAFETY: sysconf 只读系统配置
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let hz = if hz > 0 { hz as u64 } else { 100 };
    Some(boot + Duration::from_millis(ticks * 1000 / hz))
}

fn boot_time() -> Option<SystemTime> {
    static BOOT: OnceLock<Option<SystemTime>> = OnceLock::new();
    *BOOT.get_or_init(|| {
        let stat = std::fs::read_to_string("/proc/stat").ok()?;
        let secs: u64 = stat
            .lines()
            .find_map(|l| l.strip_prefix("btime "))?
            .trim()
            .parse()
            .ok()?;
        Some(UNIX_EPOCH + Duration::from_secs(secs))
    })
}

#[cfg(test)]
mod tests {

    #[test]
    fn docker_data_root_from_daemon_json_and_flags() {
        assert_eq!(
            daemon_json_root(r#"{"data-root": "/data/docker/", "log-driver": "json-file"}"#)
                .as_deref(),
            Some("/data/docker")
        );
        assert_eq!(
            daemon_json_root(r#"{"graph": "/mnt/docker"}"#).as_deref(),
            Some("/mnt/docker")
        );
        assert_eq!(daemon_json_root(r#"{"registry-mirrors": []}"#), None);
        assert_eq!(daemon_json_root("not json"), None);
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            flag_root(&args(&[
                "/usr/bin/dockerd",
                "-H",
                "fd://",
                "--data-root",
                "/data/docker"
            ]))
            .as_deref(),
            Some("/data/docker")
        );
        assert_eq!(
            flag_root(&args(&["dockerd", "--data-root=/srv/d/"])).as_deref(),
            Some("/srv/d")
        );
        assert_eq!(
            flag_root(&args(&["dockerd", "-g", "/var/d"])).as_deref(),
            Some("/var/d")
        );
        assert_eq!(flag_root(&args(&["dockerd", "-H", "fd://"])), None);
        assert_eq!(flag_root(&args(&["dockerd", "--data-root"])), None);
    }

    use super::*;

    const ID: &str = "4f1c2a3b5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7a8";

    #[test]
    fn identifies_runtimes() {
        let cases = [
            (
                format!("/system.slice/docker-{ID}.scope"),
                Some(("docker", "4f1c2a3b5d6e")),
            ),
            (format!("/docker/{ID}"), Some(("docker", "4f1c2a3b5d6e"))),
            (
                format!("/machine.slice/libpod-{ID}.scope/container"),
                Some(("podman", "4f1c2a3b5d6e")),
            ),
            (
                format!("/kubepods.slice/kubepods-burstable.slice/cri-containerd-{ID}.scope"),
                Some(("containerd", "4f1c2a3b5d6e")),
            ),
            (
                format!(
                    "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podf032b26c_bcd3.slice:cri-containerd:{ID}"
                ),
                Some(("containerd", "4f1c2a3b5d6e")),
            ),
            (
                format!("/kubepods/burstable/pod11111111-2222-3333-4444-555555555555/{ID}"),
                Some(("containerd", "4f1c2a3b5d6e")),
            ),
            (
                "/lxc/203/ns/system.slice/nginx.service".to_string(),
                Some(("lxc", "203")),
            ),
            (
                "/lxc.payload.201/init.scope".to_string(),
                Some(("lxc", "201")),
            ),
            ("/qemu.slice/108.scope".to_string(), Some(("qemu", "108"))),
            (
                "/machine.slice/systemd-nspawn@web.service/payload".to_string(),
                Some(("nspawn", "web")),
            ),
            // 宿主机自己的进程、LXC 监控进程都不是容器
            ("/system.slice/sshd.service".to_string(), None),
            ("/lxc.monitor.203".to_string(), None),
            ("/user.slice/user-0.slice/session-3.scope".to_string(), None),
            ("/system.slice/docker-short.scope".to_string(), None),
        ];
        for (path, want) in cases {
            let got = identify(&path);
            assert_eq!(
                got.as_ref().map(|(r, id)| (*r, id.as_str())),
                want,
                "{path}"
            );
        }
    }

    #[test]
    fn v1_picks_container_line() {
        let v1 = format!("12:pids:/user.slice\n11:memory:/docker/{ID}\n0::/\n");
        assert_eq!(cgroup_path(&v1), Some(format!("/docker/{ID}").as_str()));
        assert_eq!(cgroup_path("0::/init.scope\n"), Some("/init.scope"));
    }

    #[test]
    fn lxc_conf_addresses() {
        let conf = "hostname: gw\nnet0: name=eth0,bridge=vmbr0,gw=10.66.1.1,hwaddr=BC:24:11:00:00:01,ip=10.66.1.100/24,type=veth\nnet1: name=eth1,bridge=vmbr1,ip=dhcp,ip6=fd00::5/64\n[snap]\nnet0: name=eth0,ip=10.9.9.9/24\n";
        let got: Vec<String> = conf_addresses(conf)
            .iter()
            .map(|ip| ip.to_string())
            .collect();
        assert_eq!(got, ["10.66.1.100", "fd00::5"]);
    }

    #[test]
    fn healthcheck_forms() {
        let cmd = |v: serde_json::Value| healthcheck_cmd(&v);
        let hc = |test: serde_json::Value| serde_json::json!({ "Config": { "Healthcheck": { "Test": test } } });
        assert_eq!(
            cmd(hc(serde_json::json!([
                "CMD-SHELL",
                "nc -z 127.0.0.1 4822 || exit 1"
            ])))
            .as_deref(),
            Some("/bin/sh -c nc -z 127.0.0.1 4822 || exit 1")
        );
        assert_eq!(
            cmd(hc(serde_json::json!(["CMD", "pg_isready", "-U", "appdb"]))).as_deref(),
            Some("pg_isready -U appdb")
        );
        // 镜像用 SHELL 指令换了 shell，dockerd 用它执行 CMD-SHELL
        let mut bash = hc(serde_json::json!(["CMD-SHELL", "curl -f localhost"]));
        bash["Config"]["Shell"] = serde_json::json!(["/bin/bash", "-o", "pipefail", "-c"]);
        assert_eq!(
            cmd(bash).as_deref(),
            Some("/bin/bash -o pipefail -c curl -f localhost")
        );
        assert_eq!(cmd(hc(serde_json::json!(["NONE"]))), None);
        assert_eq!(cmd(hc(serde_json::json!([]))), None);
        assert_eq!(cmd(hc(serde_json::json!(["CMD"]))), None);
        assert_eq!(cmd(hc(serde_json::json!(["CMD", 1]))), None);
        assert_eq!(cmd(serde_json::json!({ "Config": {} })), None);
        // 读不到配置（数据目录不在默认位置、容器已删）就认不出
        assert_eq!(healthcheck("0123456789ab"), None);
    }

    #[test]
    fn pve_conf() {
        let conf = "arch: amd64\nhostname: termix\nnet0: name=eth0,bridge=vmbr0\n\n[pre-upgrade]\nhostname: old\n";
        assert_eq!(conf_value(conf, "hostname").as_deref(), Some("termix"));
        assert_eq!(
            conf_value("name: win11\n", "name").as_deref(),
            Some("win11")
        );
        assert_eq!(conf_value("[snap]\nhostname: x\n", "hostname"), None);
        assert_eq!(conf_value("hostname:\n", "hostname"), None);
    }

    #[test]
    fn parses_k3s_cri_config_annotations_and_sandbox_flag() {
        let app_cfg = serde_json::json!({
            "annotations": {
                "io.kubernetes.cri.container-type": "container",
                "io.kubernetes.cri.sandbox-namespace": "edge",
                "io.kubernetes.cri.sandbox-name": "halo-5794bbb8d9-vknvv",
                "io.kubernetes.cri.sandbox-uid": "f032b26c-bcd3-45ef-8888-111122223333",
                "io.kubernetes.cri.container-name": "halo",
                "io.kubernetes.cri.image-name": "localhost/xdr/demo:2.20.0\u{0007}\n"
            }
        });
        let meta = parse_cri_config_bytes(app_cfg.to_string().as_bytes()).unwrap();
        assert_eq!(meta.k8s_namespace.as_deref(), Some("edge"));
        assert_eq!(meta.pod_name.as_deref(), Some("halo-5794bbb8d9-vknvv"));
        assert_eq!(meta.container_name.as_deref(), Some("halo"));
        assert_eq!(
            meta.container_image.as_deref(),
            Some("localhost/xdr/demo:2.20.0")
        );
        assert!(!meta.is_pause_sandbox);

        let sandbox_cfg = serde_json::json!({
            "annotations": {
                "io.kubernetes.cri.container-type": "sandbox",
                "io.kubernetes.cri.sandbox-namespace": "edge",
                "io.kubernetes.cri.sandbox-name": "halo-5794bbb8d9-vknvv",
                "io.kubernetes.cri.sandbox-uid": "f032b26c-bcd3-45ef-8888-111122223333"
            }
        });
        let s_meta = parse_cri_config_bytes(sandbox_cfg.to_string().as_bytes()).unwrap();
        assert!(s_meta.is_pause_sandbox);
        assert!(s_meta.container_name.is_none());

        let cgroupfs_id = identify_detailed(&format!(
            "/kubepods/burstable/podf032b26c-bcd3-45ef-8888-111122223333/{ID}"
        ))
        .unwrap();
        assert_eq!(
            cgroupfs_id.fallback_pod_uid.as_deref(),
            Some("f032b26c-bcd3-45ef-8888-111122223333")
        );
        assert_eq!(cgroupfs_id.full_id.as_deref(), Some(ID));

        let cgroupfs_nested = identify_detailed(&format!(
            "/kubepods/burstable/podf032b26c-bcd3-45ef-8888-111122223333/{ID}/init.scope"
        ))
        .unwrap();
        assert_eq!(cgroupfs_nested.full_id.as_deref(), Some(ID));
        assert_eq!(
            cgroupfs_nested.fallback_pod_uid.as_deref(),
            Some("f032b26c-bcd3-45ef-8888-111122223333")
        );

        let non_kubepods =
            identify_detailed(&format!("/app-pod12345678/docker-{ID}.scope")).unwrap();
        assert!(non_kubepods.fallback_pod_uid.is_none());
    }
}
