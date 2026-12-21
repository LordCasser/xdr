//! 指令执行前先落盘防重放表再记录占位，执行后保存结果；只重传回执，绝不恢复执行。
use crate::spool::{
    QUARANTINE, open_regular_readonly, quarantine, quarantine_move, reject_symlink, sync_dir,
    write_atomic,
};
use prost::Message;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use xdr_proto::pb;

const MAX_RECORDS: usize = 256;
const MAX_BYTES: usize = 1024 * 1024;
/// 防重放记录上限与文件名：保留已见过的 command_id，关闭回执 ACK 删除后到信封过期前的重放窗口。
/// 持久化单调不减水位 `max_observed_unix`，表满时仅允许淘汰既不在活跃回执中、且
/// `expires_unix < max_observed_unix` 严格被证实已过期的条目；若无过期条目则拒绝预留（`StorageFull`），
/// 绝不淘汰尚未过期的活跃指令，也不受本机墙钟回拨影响。
const MAX_SEEN: usize = 4096;
const SEEN_FILE: &str = "seen";
const SEEN_PENDING: &str = "seen.pending";
const INTERRUPTED: &str = "执行被 agent 停止或重启打断，结果未知；未重执行，请核实主机状态";

#[derive(Clone, Default, Serialize)]
pub struct ReceiptHealth {
    pub pending: usize,
    pub incomplete: usize,
    #[serde(default)]
    pub seen_corrupted: bool,
}

#[derive(Deserialize)]
struct SeenDiskV2 {
    max_observed_unix: i64,
    entries: BTreeMap<String, i64>,
}

#[derive(Serialize)]
struct SeenDiskV2Ref<'a> {
    max_observed_unix: i64,
    entries: &'a BTreeMap<String, i64>,
}

pub struct Receipts {
    dir: PathBuf,
    records: BTreeMap<String, pb::CommandResult>,
    ready: BTreeSet<String>,
    seen: BTreeMap<String, i64>,
    max_observed_unix: i64,
    seen_corrupted: bool,
}

fn current_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn load_seen(path: &Path) -> Option<(BTreeMap<String, i64>, i64)> {
    let mut bytes = Vec::new();
    open_regular_readonly(path)
        .ok()?
        .take(MAX_BYTES as u64 + 33)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() <= 32
        || bytes.len() > MAX_BYTES + 32
        || Sha256::digest(&bytes[32..])[..] != bytes[..32]
    {
        return None;
    }
    if let Ok(v2) = serde_json::from_slice::<SeenDiskV2>(&bytes[32..]) {
        if v2.max_observed_unix >= 0
            && v2.entries.len() <= MAX_SEEN
            && v2.entries.iter().all(|(k, &v)| valid_id(k) && v > 0)
        {
            return Some((v2.entries, v2.max_observed_unix));
        }
        return None;
    }
    // 兼容旧版直接序列化为 BTreeMap<String, i64> 的 seen 文件
    let map: BTreeMap<String, i64> = serde_json::from_slice(&bytes[32..]).ok()?;
    if map.len() > MAX_SEEN || !map.iter().all(|(k, &v)| valid_id(k) && v > 0) {
        return None;
    }
    Some((map, 0))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::other(message)
}
fn valid_id(id: &str) -> bool {
    xdr_proto::is_canonical_non_nil_uuid(id)
}

/// 读出一条回执；损坏、身份或状态不合法时返回 None
fn load(path: &Path, name: &str) -> Option<pb::CommandResult> {
    if !valid_id(name) {
        return None;
    }
    let mut bytes = Vec::new();
    open_regular_readonly(path)
        .ok()?
        .take(MAX_BYTES as u64 + 33)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() <= 32
        || bytes.len() > MAX_BYTES + 32
        || Sha256::digest(&bytes[32..])[..] != bytes[..32]
    {
        return None;
    }
    let result = pb::CommandResult::decode(&bytes[32..]).ok()?;
    let ok = result.command_id == name
        && valid_id(&result.agent_id)
        && pb::command_result::Status::try_from(result.status).is_ok();
    ok.then_some(result)
}

impl Receipts {
    pub fn open(dir: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(dir).or_else(|e| {
                if e.kind() == io::ErrorKind::AlreadyExists {
                    Ok(())
                } else {
                    Err(e)
                }
            })?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        if fs::symlink_metadata(dir)?.permissions().mode() & 0o077 != 0 {
            return Err(invalid("回执目录权限必须为 0700"));
        }
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Err(invalid("回执目录不是普通目录"));
        }
        let mut store = Self {
            dir: dir.into(),
            records: BTreeMap::new(),
            ready: BTreeSet::new(),
            seen: BTreeMap::new(),
            max_observed_unix: current_unix_secs(),
            seen_corrupted: false,
        };
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == QUARANTINE {
                continue;
            }
            reject_symlink(&entry.path())?;
            if name == "pending" || name == SEEN_PENDING {
                fs::remove_file(entry.path())?;
                continue;
            }
            if name == SEEN_FILE {
                match load_seen(&entry.path()) {
                    Some((map, disk_max)) => {
                        store.seen = map;
                        store.max_observed_unix = store.max_observed_unix.max(disk_max);
                    }
                    None => {
                        store.seen_corrupted = true;
                        quarantine(dir, &entry.path())?;
                    }
                }
                continue;
            }
            // 读不通的回执移进隔离区等人核实，不能让整台 agent 起不来
            match load(&entry.path(), &name) {
                Some(result) if store.records.len() < MAX_RECORDS => {
                    // 上次运行没写下结果的执行：多半被停机或升级打断。照实报成结果未知，绝不重执行
                    store.ready.insert(name.clone());
                    let result = match result.status {
                        0 => pb::CommandResult {
                            detail: INTERRUPTED.into(),
                            ..result
                        },
                        _ => result,
                    };
                    store.records.insert(name, result);
                }
                _ => quarantine(dir, &entry.path())?,
            }
        }
        // L1-HIGH-04：确保磁盘上所有尚未确认的回执记录均出现在 seen 表中，
        // 防止 seen 文件损坏/缺失后 ACK 删除回执引发重放
        let mut seen_dirty = false;
        let sentinel_exp = store.max_observed_unix.max(1).saturating_add(86_400);
        for id in store.records.keys() {
            if !store.seen.contains_key(id) {
                if store.seen.len() >= MAX_SEEN
                    && let Some(evict) = store
                        .seen
                        .iter()
                        .filter(|(k, exp)| {
                            !store.records.contains_key(*k) && **exp < store.max_observed_unix
                        })
                        .min_by_key(|(_, exp)| **exp)
                        .map(|(k, _)| k.clone())
                {
                    store.seen.remove(&evict);
                }
                store.seen.insert(id.clone(), sentinel_exp);
                seen_dirty = true;
            }
        }
        if seen_dirty {
            store.save_seen(&store.seen, store.max_observed_unix)?;
        }
        sync_dir(dir)?;
        Ok(store)
    }

    pub fn seen_corrupted(&self) -> bool {
        self.seen_corrupted
    }

    fn save_seen(&self, seen: &BTreeMap<String, i64>, max_observed_unix: i64) -> io::Result<()> {
        let payload = SeenDiskV2Ref {
            max_observed_unix,
            entries: seen,
        };
        let bytes = serde_json::to_vec(&payload).map_err(|_| invalid("防重放表序列化失败"))?;
        if bytes.len() > MAX_BYTES {
            return Err(invalid("防重放表超过容量上限"));
        }
        let pending = self.dir.join(SEEN_PENDING);
        let target = self.dir.join(SEEN_FILE);
        write_atomic(&pending, &target, |file| {
            file.write_all(&Sha256::digest(&bytes))?;
            file.write_all(&bytes)
        })?;
        sync_dir(&self.dir)
    }

    /// 记下见过的指令并单调推进 `max_observed_unix`。
    /// 表满时仅淘汰既不在活跃回执中、且 `expires_unix < max_observed_unix` 已被证实过期的最早条目；
    /// 若无任何已过期条目可淘汰，返回 `StorageFull` 拒绝覆盖尚未过期的活跃防重放记录。
    fn record_seen(&mut self, command: &str, expires_unix: i64) -> io::Result<()> {
        if expires_unix <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "指令过期时间戳 expires_unix 必须大于 0",
            ));
        }
        let observed = self.max_observed_unix.max(current_unix_secs());
        let mut seen = self.seen.clone();
        if seen.len() >= MAX_SEEN && !seen.contains_key(command) {
            let evictable = seen
                .iter()
                .filter(|(k, exp)| !self.records.contains_key(*k) && **exp < observed)
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone());
            let Some(oldest) = evictable else {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "防重放表已满且无已过期可淘汰条目，拒绝预留新指令",
                ));
            };
            seen.remove(&oldest);
        }
        seen.insert(command.into(), expires_unix);
        self.save_seen(&seen, observed)?;
        self.seen = seen;
        self.max_observed_unix = observed;
        Ok(())
    }

    fn save(&mut self, result: pb::CommandResult) -> io::Result<()> {
        let bytes = result.encode_to_vec();
        if bytes.len() > MAX_BYTES {
            return Err(invalid("回执超过容量上限"));
        }
        let pending = self.dir.join("pending");
        let target = self.dir.join(&result.command_id);
        write_atomic(&pending, &target, |file| {
            file.write_all(&Sha256::digest(&bytes))?;
            file.write_all(&bytes)
        })?;
        let id = result.command_id.clone();
        let terminal = result.status != 0;
        // L1-MED-06：rename 成功后立即同步更新 records 与 ready，避免 sync_dir 失败导致终态回执遗漏上报
        self.records.insert(id.clone(), result);
        if terminal {
            self.ready.insert(id);
        }
        sync_dir(&self.dir)?;
        Ok(())
    }

    pub fn reserve(&mut self, agent: &str, command: &str, expires_unix: i64) -> io::Result<bool> {
        if expires_unix <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "指令过期时间戳 expires_unix 必须大于 0",
            ));
        }
        if !valid_id(agent) || !valid_id(command) {
            return Err(invalid("指令身份无效"));
        }
        if self.records.contains_key(command) || self.seen.contains_key(command) {
            return Ok(false);
        }
        if self.records.len() >= MAX_RECORDS {
            return Err(invalid("回执缓存已满，拒绝执行新指令"));
        }
        // L1-HIGH-04：先持久化防重放表 `seen`，再写入执行占位：
        // 即使两步之间崩溃，重启后 `seen` 已落盘仍可阻止重放（严格最多执行一次）。
        let prev_seen = self.seen.clone();
        self.record_seen(command, expires_unix)?;
        let placeholder = pb::CommandResult {
            agent_id: agent.into(),
            command_id: command.into(),
            detail: "执行尚无持久结果，禁止自动重执行".into(),
            ..Default::default()
        };
        if let Err(err) = self.save(placeholder) {
            // 同步写占位失败且指令尚未开始执行：仅当能安全回滚 seen 落盘时恢复内存，
            // 若回滚写盘也失败则保留 seen 记录维持严格最多执行一次（不回退 max_observed_unix）。
            if self.save_seen(&prev_seen, self.max_observed_unix).is_ok() {
                self.seen = prev_seen;
            }
            return Err(err);
        }
        Ok(true)
    }

    pub fn finish(&mut self, result: pb::CommandResult) -> io::Result<()> {
        let stored = self
            .records
            .get(&result.command_id)
            .ok_or_else(|| invalid("指令未预留回执"))?;
        if stored == &result && stored.status != 0 {
            sync_dir(&self.dir)?;
            self.ready.insert(result.command_id);
            return Ok(());
        }
        if stored.agent_id != result.agent_id
            || stored.status != 0
            || !matches!(
                result.status(),
                pb::command_result::Status::Succeeded
                    | pb::command_result::Status::Failed
                    | pb::command_result::Status::Unsupported
            )
        {
            return Err(invalid("回执身份或终态冲突"));
        }
        self.save(result)
    }

    pub fn stats(&self) -> ReceiptHealth {
        ReceiptHealth {
            pending: self.ready.len(),
            incomplete: self.records.len() - self.ready.len(),
            seen_corrupted: self.seen_corrupted,
        }
    }

    /// 待上报的回执。不属于当前注册身份的（server 重建后换了 agent_id）移进隔离区：
    /// 新身份报不了旧身份的结果，留在队里只会占满名额
    pub fn pending(&mut self, agent: &str) -> io::Result<Vec<pb::CommandResult>> {
        let foreign: Vec<String> = self
            .records
            .values()
            .filter(|r| r.agent_id != agent && self.ready.contains(&r.command_id))
            .map(|r| r.command_id.clone())
            .collect();
        for id in foreign {
            let target = quarantine_move(&self.dir, &self.dir.join(&id))?;
            self.records.remove(&id);
            self.ready.remove(&id);
            sync_dir(&target)?;
            sync_dir(&self.dir)?;
        }
        Ok(self
            .records
            .values()
            .filter(|r| self.ready.contains(&r.command_id))
            .cloned()
            .collect())
    }

    /// server 明确拒收（指令不存在或不属于本机）的回执：再传也不会成功，移进隔离区
    pub fn reject(&mut self, agent: &str, command: &str) -> io::Result<()> {
        match self.records.get(command) {
            Some(r) if r.agent_id == agent && self.ready.contains(command) => {}
            _ => return Err(invalid("回执拒收目标无效")),
        }
        let target = quarantine_move(&self.dir, &self.dir.join(command))?;
        self.records.remove(command);
        self.ready.remove(command);
        sync_dir(&target)?;
        sync_dir(&self.dir)
    }

    pub fn acknowledge(&mut self, agent: &str, command: &str) -> io::Result<()> {
        let record = self
            .records
            .get(command)
            .ok_or_else(|| invalid("回执确认不存在"))?;
        if record.agent_id != agent || !self.ready.contains(command) {
            return Err(invalid("回执确认身份或状态无效"));
        }
        fs::remove_file(self.dir.join(command))?;
        self.records.remove(command);
        self.ready.remove(command);
        // seen 里的防重放记录保留，不随回执删除
        sync_dir(&self.dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now_unix() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    #[test]
    fn full_or_unwritable_queue_refuses_reservation_and_corruption_is_preserved() {
        let dir = std::env::temp_dir().join(format!("receipts-fault-{}", uuid::Uuid::new_v4()));
        let mut store = Receipts::open(&dir).unwrap();
        let agent = uuid::Uuid::new_v4().to_string();
        let command = uuid::Uuid::new_v4().to_string();
        let now = now_unix();
        let exp = now + 3600;
        fs::create_dir(dir.join("pending")).unwrap();
        assert!(store.reserve(&agent, &command, exp).is_err());
        assert!(store.records.is_empty());
        fs::remove_dir(dir.join("pending")).unwrap();
        assert!(store.reserve(&agent, &command, exp).unwrap());
        for _ in 1..MAX_RECORDS {
            assert!(
                store
                    .reserve(&agent, &uuid::Uuid::new_v4().to_string(), exp)
                    .unwrap()
            );
        }
        assert!(
            store
                .reserve(&agent, &uuid::Uuid::new_v4().to_string(), exp)
                .is_err()
        );
        drop(store);
        let store = Receipts::open(&dir).unwrap();
        assert_eq!(store.records.len(), MAX_RECORDS);
        drop(store);
        // 损坏的回执与陌生文件移进隔离区，其余照常恢复
        fs::write(dir.join(&command), b"corrupt").unwrap();
        fs::write(dir.join("stray"), b"?").unwrap();
        let store = Receipts::open(&dir).unwrap();
        assert_eq!(store.records.len(), MAX_RECORDS - 1);
        assert!(!dir.join(&command).exists());
        assert_eq!(fs::read_dir(dir.join(QUARANTINE)).unwrap().count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn restart_preserves_uncertainty_and_terminal_result() {
        let dir = std::env::temp_dir().join(format!("receipts-{}", uuid::Uuid::new_v4()));
        let agent = uuid::Uuid::new_v4().to_string();
        let command = uuid::Uuid::new_v4().to_string();
        let uncertain = uuid::Uuid::new_v4().to_string();
        let now = now_unix();
        let exp = now + 3600;
        let mut store = Receipts::open(&dir).unwrap();
        assert!(store.reserve(&agent, &uncertain, exp).unwrap());
        assert!(store.reserve(&agent, &command, exp).unwrap());
        store
            .finish(pb::CommandResult {
                agent_id: agent.clone(),
                command_id: command.clone(),
                status: 1,
                stdout: "evidence".into(),
                ..Default::default()
            })
            .unwrap();
        drop(store);
        let mut store = Receipts::open(&dir).unwrap();
        // 已占位的指令不重执行
        assert!(!store.reserve(&agent, &uncertain, exp).unwrap());
        assert!(!store.reserve(&agent, &command, exp).unwrap());
        // 被打断的那条照实报成结果未知，和终态结果一起待上报
        let pending = store.pending(&agent).unwrap();
        assert_eq!(pending.len(), 2);
        let interrupted = pending.iter().find(|r| r.command_id == uncertain).unwrap();
        assert_eq!(
            (interrupted.status, interrupted.detail.as_str()),
            (0, INTERRUPTED)
        );
        assert_eq!(
            pending
                .iter()
                .find(|r| r.command_id == command)
                .unwrap()
                .stdout,
            "evidence"
        );
        assert_eq!(store.stats().pending, 2);
        store.acknowledge(&agent, &command).unwrap();
        store.reject(&agent, &uncertain).unwrap();
        assert!(store.pending(&agent).unwrap().is_empty());
        drop(store);
        let mut store = Receipts::open(&dir).unwrap();
        assert!(store.records.is_empty());

        // 换了注册身份：旧身份的回执移进隔离区，不再占名额
        let other = uuid::Uuid::new_v4().to_string();
        assert!(store.reserve(&agent, &other, exp).unwrap());
        drop(store);
        let mut store = Receipts::open(&dir).unwrap();
        assert!(
            store
                .pending(&uuid::Uuid::new_v4().to_string())
                .unwrap()
                .is_empty()
        );
        assert!(store.records.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn acked_command_cannot_be_replayed_before_expiry_even_after_restart() {
        let dir = std::env::temp_dir().join(format!("receipts-replay-{}", uuid::Uuid::new_v4()));
        let agent = uuid::Uuid::new_v4().to_string();
        let command = uuid::Uuid::new_v4().to_string();
        let now = now_unix();
        let exp = now + 3600;

        let mut store = Receipts::open(&dir).unwrap();
        assert!(store.reserve(&agent, &command, exp).unwrap());
        store
            .finish(pb::CommandResult {
                agent_id: agent.clone(),
                command_id: command.clone(),
                status: 1,
                ..Default::default()
            })
            .unwrap();
        store.acknowledge(&agent, &command).unwrap();
        assert!(store.records.is_empty(), "回执文件 ACK 后应已删除");

        // 回执删了但在 expires_unix 内，仍必须挡住重放
        assert!(
            !store.reserve(&agent, &command, exp).unwrap(),
            "ACK 后到过期前不得重放"
        );
        // 进程重启后从磁盘恢复 seen，仍挡住重放
        drop(store);
        let mut store = Receipts::open(&dir).unwrap();
        assert!(
            !store.reserve(&agent, &command, exp).unwrap(),
            "重启后到过期前仍不得重放"
        );

        fs::remove_dir_all(dir).unwrap();
    }

    /// 本机时钟先跳到过期时间之后（这里用一个按墙钟早已过期的 exp 模拟）再回拨：
    /// 打开、上报、确认、拒收都不按墙钟清理，回拨后同一指令仍被挡住
    #[test]
    fn seen_survives_clock_jumps_and_is_bounded_by_capacity() {
        let dir = std::env::temp_dir().join(format!("receipts-clock-{}", uuid::Uuid::new_v4()));
        let agent = uuid::Uuid::new_v4().to_string();
        let command = uuid::Uuid::new_v4().to_string();
        let exp = 1;
        let mut store = Receipts::open(&dir).unwrap();
        assert!(store.reserve(&agent, &command, exp).unwrap());
        store
            .finish(pb::CommandResult {
                agent_id: agent.clone(),
                command_id: command.clone(),
                status: 1,
                ..Default::default()
            })
            .unwrap();
        store.pending(&agent).unwrap();
        store.acknowledge(&agent, &command).unwrap();
        drop(store);
        let mut store = Receipts::open(&dir).unwrap();
        store.pending(&agent).unwrap();
        assert!(!store.reserve(&agent, &command, exp).unwrap());

        // 表满只淘汰过期时间最早的一条
        let later = now_unix() + 3600;
        for i in 0..MAX_SEEN - 1 {
            store.seen.insert(format!("filler-{i}"), later);
        }
        let fresh = uuid::Uuid::new_v4().to_string();
        assert!(store.reserve(&agent, &fresh, later).unwrap());
        assert_eq!(store.seen.len(), MAX_SEEN);
        assert!(!store.seen.contains_key(&command));
        assert!(store.seen.contains_key(&fresh));
        fs::remove_dir_all(dir).unwrap();
    }

    /// 占位写下了、防重放记录没写成：撤掉占位，指令照常没执行，同 ID 之后还能执行，重启后也不报「被打断」
    #[test]
    fn failed_seen_write_rolls_back_reservation() {
        let dir = std::env::temp_dir().join(format!("receipts-rollback-{}", uuid::Uuid::new_v4()));
        let agent = uuid::Uuid::new_v4().to_string();
        let command = uuid::Uuid::new_v4().to_string();
        let exp = now_unix() + 3600;
        let mut store = Receipts::open(&dir).unwrap();
        fs::create_dir(dir.join(SEEN_PENDING)).unwrap();
        assert!(store.reserve(&agent, &command, exp).is_err());
        assert!(store.records.is_empty());
        assert!(store.seen.is_empty());
        assert!(!dir.join(&command).exists(), "磁盘上不能留占位");
        assert_eq!(store.stats().incomplete, 0);

        fs::remove_dir(dir.join(SEEN_PENDING)).unwrap();
        drop(store);
        let mut store = Receipts::open(&dir).unwrap();
        assert!(store.pending(&agent).unwrap().is_empty());
        assert!(store.reserve(&agent, &command, exp).unwrap());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_non_positive_expires_unix_with_invalid_input() {
        let dir = std::env::temp_dir().join(format!("receipts-exp0-{}", uuid::Uuid::new_v4()));
        let mut store = Receipts::open(&dir).unwrap();
        let agent = uuid::Uuid::new_v4().to_string();
        let command = uuid::Uuid::new_v4().to_string();

        for bad in [0i64, -1, i64::MIN] {
            let err = store.reserve(&agent, &command, bad).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            let err2 = store.record_seen(&command, bad).unwrap_err();
            assert_eq!(err2.kind(), io::ErrorKind::InvalidInput);
        }
        assert!(store.records.is_empty());
        assert!(store.seen.is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refuses_to_evict_active_unexpired_commands_when_seen_is_full() {
        let dir = std::env::temp_dir().join(format!("receipts-full-{}", uuid::Uuid::new_v4()));
        let mut store = Receipts::open(&dir).unwrap();
        let agent = uuid::Uuid::new_v4().to_string();
        let active_cmd = uuid::Uuid::new_v4().to_string();
        let future_exp = now_unix() + 7200;

        // 保留一条活跃未过期指令并 ACK 掉（仅留在 seen 中）
        assert!(store.reserve(&agent, &active_cmd, future_exp).unwrap());
        store
            .finish(pb::CommandResult {
                agent_id: agent.clone(),
                command_id: active_cmd.clone(),
                status: 1,
                ..Default::default()
            })
            .unwrap();
        store.acknowledge(&agent, &active_cmd).unwrap();

        // 填满其余 MAX_SEEN - 1 条同样未过期的条目
        for i in 0..MAX_SEEN - 1 {
            store
                .seen
                .insert(format!("active-filler-{i}"), future_exp + 100);
        }
        assert_eq!(store.seen.len(), MAX_SEEN);

        // 所有条目均未过期：新指令必须返回 StorageFull，绝不淘汰 active_cmd
        let incoming = uuid::Uuid::new_v4().to_string();
        let err = store.reserve(&agent, &incoming, future_exp).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::StorageFull);
        assert!(
            store.seen.contains_key(&active_cmd),
            "活跃未过期防重放记录不得被淘汰"
        );
        assert!(!store.reserve(&agent, &active_cmd, future_exp).unwrap());

        // 若存在仍在 records 中未 ACK 的过期条目，同样不得淘汰
        let unacked_expired = uuid::Uuid::new_v4().to_string();
        store.seen.remove("active-filler-0");
        assert!(store.reserve(&agent, &unacked_expired, 1).unwrap());
        assert_eq!(store.seen.len(), MAX_SEEN);
        let err2 = store.reserve(&agent, &incoming, future_exp).unwrap_err();
        assert_eq!(err2.kind(), io::ErrorKind::StorageFull);
        assert!(store.seen.contains_key(&unacked_expired));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn monotonic_max_observed_unix_persists_and_survives_clock_rollback() {
        let dir = std::env::temp_dir().join(format!("receipts-mono-{}", uuid::Uuid::new_v4()));
        let agent = uuid::Uuid::new_v4().to_string();
        let cmd = uuid::Uuid::new_v4().to_string();

        // 模拟进程曾观测到更靠后的时间戳（如时钟回拨前的高水位）
        let future_hwm = now_unix() + 100_000;
        let mut store = Receipts::open(&dir).unwrap();
        store.max_observed_unix = future_hwm;
        assert!(store.reserve(&agent, &cmd, future_hwm + 3600).unwrap());
        assert_eq!(store.max_observed_unix, future_hwm);
        drop(store);

        // 重启后当前墙钟（now_unix）早于磁盘持久化的 future_hwm（模拟时钟回拨），
        // max_observed_unix 必须保持 future_hwm 绝不倒退！
        let reopened = Receipts::open(&dir).unwrap();
        assert_eq!(reopened.max_observed_unix, future_hwm);
        assert!(reopened.seen.contains_key(&cmd));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn flags_corrupted_seen_file_and_reconciles_existing_records() {
        let dir = std::env::temp_dir().join(format!("receipts-corrupt-{}", uuid::Uuid::new_v4()));
        let agent = uuid::Uuid::new_v4().to_string();
        let cmd = uuid::Uuid::new_v4().to_string();
        let exp = now_unix() + 3600;

        let mut store = Receipts::open(&dir).unwrap();
        assert!(!store.seen_corrupted());
        assert!(!store.stats().seen_corrupted);
        assert!(store.reserve(&agent, &cmd, exp).unwrap());
        drop(store);

        // 篡改 seen 文件内容破坏 SHA-256 校验
        fs::write(dir.join(SEEN_FILE), b"tampered-seen-contents").unwrap();
        let mut reopened = Receipts::open(&dir).unwrap();
        assert!(
            reopened.seen_corrupted(),
            "损坏的 seen 必须置位 seen_corrupted"
        );
        assert!(
            reopened.stats().seen_corrupted,
            "ReceiptHealth 必须暴露 seen_corrupted=true"
        );
        // 既有未确认回执记录 cmd 必须已被补录进 seen，即使随后 ACK 删除回执也不能被重放
        assert!(reopened.seen.contains_key(&cmd));
        reopened.acknowledge(&agent, &cmd).unwrap();
        assert!(
            !reopened.reserve(&agent, &cmd, exp).unwrap(),
            "seen 损坏修复后既有记录在 ACK 删除后仍必须防重放"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn valid_id_matches_canonical_non_nil_uuid_reference_bijectively() {
        let reference =
            |id: &str| uuid::Uuid::parse_str(id).is_ok_and(|v| !v.is_nil() && v.to_string() == id);
        let samples = [
            uuid::Uuid::new_v4().to_string(),
            "550e8400-e29b-41d4-a716-446655440000".to_string(),
            "00000000-0000-0000-0000-000000000001".to_string(),
            "00000000-0000-0000-0000-000000000000".to_string(),
            "550E8400-E29B-41D4-A716-446655440000".to_string(),
            "550e8400e29b41d4a716446655440000".to_string(),
            "{550e8400-e29b-41d4-a716-446655440000}".to_string(),
            "urn:uuid:550e8400-e29b-41d4-a716-446655440000".to_string(),
            "cmd-550e8400-e29b-41d4-a716-446655440000".to_string(),
            "../evil".to_string(),
            String::new(),
        ];
        for s in &samples {
            assert_eq!(
                valid_id(s),
                reference(s),
                "xdr_proto::is_canonical_non_nil_uuid must match uuid reference on {s:?}"
            );
        }
    }
}
