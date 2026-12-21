//! 已落盘的批次只有收到完整 ACK 后才能删除；容量不足时拒绝追加，不淘汰旧证据。
//!
//! 批次文件布局（v1，写入时使用）：
//! ```text
//! MAGIC "XDRSPLV1" (8) || codec (1) || sha256(plaintext) (32) || body (N)
//!   codec = 0：body 就是 plaintext
//!   codec = 1：body 是 plaintext 的 gzip
//!   plaintext = StoredBatch::encode_to_vec()，protobuf 编码不变
//! ```
//! 升级前的布局仍然可读（`sha256(plaintext) (32) || plaintext`），老批次照常补传。
//! 摘要按 plaintext 计算而不是 body：损坏检测语义与升级前一致，protobuf 编码也不被替换，
//! ACK 的条数语义因此不受压缩影响。
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use prost::Message;
use sha2::{Digest, Sha256};

use xdr_proto::pb::{AgentEvent, RegisterResponse};
use xdr_proto::trust::TrustState;

/// 单批上限，按 plaintext（`StoredBatch::encode_to_vec()`）计量。
/// 压缩只降低磁盘占用，不放宽单批大小与事件条数的语义。
const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;
const MAX_BATCH_EVENTS: usize = 500;
/// `trust-state.json` 文件大小硬上限（256 KiB）
const MAX_TRUST_STATE_BYTES: usize = 256 * 1024;
/// 隔离目录最多保留的损坏/异常文件数（超出时按时间+序号淘汰最旧文件）
const MAX_QUARANTINE_FILES: usize = 128;
/// 同一毫秒内多次隔离文件的单调序号后缀，防止同名覆盖
static QUARANTINE_SEQ: AtomicU64 = AtomicU64::new(0);
/// 老格式的摘要长度，也是新格式摘要的长度
const HEADER: usize = 32;

/// 新格式魔数。老格式的头 32 字节是 sha256，前 8 字节全撞上魔数的概率是 2^-64；
/// 真撞上也会在后面按 codec 解包或摘要校验时失败并进隔离区，不会被当成数据上传。
const MAGIC: &[u8; 8] = b"XDRSPLV1";
/// 不压缩：body 就是 plaintext
const CODEC_NONE: u8 = 0;
/// gzip：body 是 plaintext 的 gzip 压缩
const CODEC_GZIP: u8 = 1;
/// 新格式头长度：MAGIC(8) || codec(1) || sha256(plaintext)(32)
const HEADER_V1: usize = MAGIC.len() + 1 + HEADER;

#[derive(Clone, PartialEq, Message)]
struct StoredBatch {
    #[prost(message, repeated, tag = "1")]
    events: Vec<AgentEvent>,
}

pub struct Batch {
    pub sequence: u64,
    pub events: Vec<AgentEvent>,
}

pub struct Spool {
    dir: PathBuf,
    pub receipts: crate::receipts::Receipts,
    _lock: File,
    files: BTreeMap<u64, u64>,
    bytes: u64,
    limit: u64,
    next: u64,
}

impl Drop for Spool {
    fn drop(&mut self) {
        // 显式释放锁，避免并发启动子进程在 exec 前短暂持有同一文件描述。
        let _ = self._lock.unlock();
    }
}

impl Spool {
    pub fn open(dir: &Path, limit: u64) -> io::Result<Self> {
        if limit < MAX_BATCH_BYTES as u64 {
            return Err(invalid("缓存容量不能小于单批上限"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
            if fs::symlink_metadata(dir)?.permissions().mode() & 0o077 != 0 {
                return Err(invalid("缓存目录权限必须为 0700"));
            }
        }
        #[cfg(not(unix))]
        fs::create_dir_all(dir)?;
        if !fs::symlink_metadata(dir)?.is_dir() {
            return Err(invalid("缓存目录不能为符号链接"));
        }
        let lock_path = dir.join("lock");
        reject_symlink(&lock_path)?;
        let lock = private_file(&lock_path, false)?;
        lock.try_lock().map_err(io::Error::other)?;
        let mut spool = Self {
            receipts: crate::receipts::Receipts::open(&dir.join("receipts"))?,
            dir: dir.to_owned(),
            _lock: lock,
            files: BTreeMap::new(),
            bytes: 0,
            limit,
            next: 0,
        };
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name == "lock"
                || name == "session"
                || name == "receipts"
                || name == TRUST_STATE_FILE
                || name == QUARANTINE
            {
                continue;
            }
            if name == "pending" || name == "session.pending" || name == TRUST_STATE_PENDING {
                reject_symlink(&entry.path())?;
                fs::remove_file(entry.path())?;
                continue;
            }
            let sequence = name
                .strip_suffix(".batch")
                .filter(|s| s.len() == 20 && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<u64>().ok());
            // 认不出或读不通的文件移进隔离区：证据留着，采集不能因此瘫痪
            let Some(sequence) = sequence else {
                quarantine(dir, &entry.path())?;
                continue;
            };
            let size = entry.metadata()?.len();
            if let Err(err) = read_batch(&entry.path()) {
                if err.kind() != io::ErrorKind::InvalidData {
                    return Err(err);
                }
                quarantine(dir, &entry.path())?;
                continue;
            }
            spool.files.insert(sequence, size);
            spool.bytes = spool
                .bytes
                .checked_add(size)
                .ok_or_else(|| invalid("缓存大小溢出"))?;
            spool.next = spool.next.max(
                sequence
                    .checked_add(1)
                    .ok_or_else(|| invalid("缓存序号耗尽"))?,
            );
        }
        sync_dir(dir)?;
        Ok(spool)
    }

    pub fn session(&self) -> io::Result<Option<RegisterResponse>> {
        let path = self.dir.join("session");
        reject_symlink(&path)?;
        let file = match open_regular_readonly(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let mut bytes = Vec::new();
        file.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;
        let session = (bytes.len() <= 1024 * 1024)
            .then(|| RegisterResponse::decode(bytes.as_slice()).ok())
            .flatten()
            .filter(|s| xdr_proto::is_canonical_non_nil_uuid(&s.agent_id));
        // 注册配置读不通就隔离掉重新注册，不能卡在启动上
        if session.is_none() {
            quarantine(&self.dir, &self.dir.join("session"))?;
        }
        Ok(session)
    }

    /// server 换了注册身份（重装、库重建）：旧身份的批次和注册配置移进隔离区。
    /// 新身份补传不了旧身份的事件，留着只会让补传永远卡住
    pub fn retire_identity(&mut self) -> io::Result<()> {
        for sequence in std::mem::take(&mut self.files).into_keys() {
            quarantine(&self.dir, &self.path(sequence))?;
        }
        self.bytes = 0;
        let session = self.dir.join("session");
        if fs::symlink_metadata(&session).is_ok() {
            quarantine(&self.dir, &session)?;
        }
        Ok(())
    }

    /// 返回 `trust-state.json` 绝对路径，供主机层将其纳入内核 `PROTECTED_INODES` 自保护集合。
    pub fn trust_state_path(&self) -> PathBuf {
        self.dir.join(TRUST_STATE_FILE)
    }

    /// 读取持久化的双层零信任状态 `trust-state.json`。
    /// 文件不存在时返回空 `TrustState::default()`；若文件遭篡改、损坏或为符号链接，必须直接返回错误，
    /// 绝不静默清空或隔离重置（防止攻击者通过破坏本地状态文件重开 TOFU 窗口）。
    pub fn trust_state(&self) -> io::Result<TrustState> {
        let path = self.trust_state_path();
        reject_symlink(&path)?;
        let file = match open_regular_readonly(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(TrustState::default()),
            Err(err) => return Err(err),
        };
        let mut bytes = Vec::new();
        file.take(MAX_TRUST_STATE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_TRUST_STATE_BYTES {
            return Err(invalid("trust-state.json 超过容量上限，拒绝加载"));
        }
        let state: TrustState = serde_json::from_slice(&bytes)
            .map_err(|_| invalid("固定的信任状态 trust-state.json 已损坏"))?;
        state
            .validate()
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
        Ok(state)
    }

    /// 原子持久化双层零信任状态 `trust-state.json`（`0600` 权限、拒绝符号链接、`sync_all` + 原子替换 + 目录 `sync_all`）。
    pub fn save_trust_state(&self, state: &TrustState) -> io::Result<()> {
        state
            .validate()
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
        let bytes = serde_json::to_vec_pretty(state)
            .map_err(|_| invalid("信任状态 trust-state.json 序列化失败"))?;
        if bytes.len() > MAX_TRUST_STATE_BYTES {
            return Err(invalid("信任状态 trust-state.json 超过容量上限"));
        }
        let path = self.trust_state_path();
        reject_symlink(&path)?;
        let pending = self.dir.join(TRUST_STATE_PENDING);
        write_atomic(&pending, &path, |file| file.write_all(&bytes))?;
        sync_dir(&self.dir)
    }

    pub fn save_session(&self, session: &RegisterResponse) -> io::Result<()> {
        if !xdr_proto::is_canonical_non_nil_uuid(&session.agent_id)
            || session.encoded_len() > 1024 * 1024
        {
            return Err(invalid("注册配置无效或过大"));
        }
        let target = self.dir.join("session");
        reject_symlink(&target)?;
        let pending = self.dir.join("session.pending");
        write_atomic(&pending, &target, |file| {
            file.write_all(&session.encode_to_vec())
        })?;
        sync_dir(&self.dir)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn append(&mut self, events: Vec<AgentEvent>) -> io::Result<u64> {
        self.append_with_priority(events, true)
    }

    /// 按优先级落盘：非高危（Standard/Low）或混合批次在磁盘占用超过 85% 或批次数达 7000 时停止写入，
    /// 保留最后 15% 磁盘空间与批次槽位专供纯 `Critical` 高危核心证据使用（L1-HIGH-03）。
    pub fn append_with_priority(
        &mut self,
        events: Vec<AgentEvent>,
        has_critical: bool,
    ) -> io::Result<u64> {
        const NORMAL_WATERMARK_PCT: u64 = 85;
        const NORMAL_MAX_FILES: usize = 7000;
        const HARD_MAX_FILES: usize = 8192;

        if events.is_empty() || events.len() > MAX_BATCH_EVENTS {
            return Err(invalid("批次必须包含 1 到 500 条事件"));
        }
        let all_critical = !events.is_empty()
            && events.iter().all(|e| {
                crate::priority::Priority::from_proto(e.priority)
                    == Some(crate::priority::Priority::Critical)
            });
        let eligible_for_reserve = has_critical && all_critical;

        let batch = StoredBatch { events };
        let reserved = batch
            .encoded_len()
            .checked_add(HEADER_V1)
            .ok_or_else(|| invalid("批次过大"))?;
        if reserved > MAX_BATCH_BYTES {
            return Err(invalid("批次超过 4 MiB"));
        }
        let normal_byte_ceiling = (self.limit / 100) * NORMAL_WATERMARK_PCT
            + (self.limit % 100) * NORMAL_WATERMARK_PCT / 100;
        let byte_ceiling = if eligible_for_reserve {
            self.limit
        } else {
            normal_byte_ceiling
        };
        let file_ceiling = if eligible_for_reserve {
            HARD_MAX_FILES
        } else {
            NORMAL_MAX_FILES
        };
        if self.bytes.saturating_add(reserved as u64) > byte_ceiling
            || self.files.len() >= file_ceiling
        {
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                "缓存已达当前优先级水线上限，旧证据保留",
            ));
        }
        let next = self
            .next
            .checked_add(1)
            .ok_or_else(|| invalid("缓存序号耗尽"))?;
        let payload = batch.encode_to_vec();
        let digest = Sha256::digest(&payload);
        // 压不动（比如单条小事件压不过 gzip 的 18 字节容器开销）就存原文，避免负收益
        let (codec, body) = match gzip(&payload) {
            Some(body) if body.len() < payload.len() => (CODEC_GZIP, body),
            _ => (CODEC_NONE, payload),
        };
        let written = (HEADER_V1 + body.len()) as u64;
        let pending = self.dir.join("pending");
        let sequence = self.next;
        write_atomic(&pending, &self.path(sequence), |file| {
            file.write_all(MAGIC)?;
            file.write_all(&[codec])?;
            file.write_all(&digest)?;
            file.write_all(&body)
        })?;
        // rename 后即计入本进程索引；目录同步失败也不能覆盖已写入的批次。
        // 容量按实际落盘的字节累计（压缩才换来更大的等效容量），索引恢复时用的也是文件长度。
        self.files.insert(sequence, written);
        self.bytes += written;
        self.next = next;
        sync_dir(&self.dir)?;
        Ok(sequence)
    }

    /// 最老的批次。运行中损坏的批次移进隔离区并跳过，否则补传会永远卡在它上面
    pub fn front(&mut self) -> io::Result<Option<Batch>> {
        while let Some((&sequence, &size)) = self.files.first_key_value() {
            match read_batch(&self.path(sequence)) {
                Ok(events) => return Ok(Some(Batch { sequence, events })),
                Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                    // L1-MED-06：先完成 rename 再立即更新内存索引，防止 sync_dir 失败导致内存与磁盘状态脱节
                    let target = quarantine_move(&self.dir, &self.path(sequence))?;
                    self.files.remove(&sequence);
                    self.bytes -= size;
                    sync_dir(&target)?;
                    sync_dir(&self.dir)?;
                }
                Err(err) => return Err(err),
            }
        }
        Ok(None)
    }

    /// 只能确认当前最老批次，且服务端接收条数必须与持久记录一致。
    pub fn acknowledge(&mut self, sequence: u64, received: u64) -> io::Result<()> {
        let batch = self.front()?.ok_or_else(|| invalid("缓存为空，无法确认"))?;
        if batch.sequence != sequence || batch.events.len() as u64 != received {
            return Err(invalid("ACK 与当前批次不匹配"));
        }
        fs::remove_file(self.path(sequence))?;
        self.bytes -= self.files.remove(&sequence).expect("front 已校验");
        sync_dir(&self.dir)
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }
    pub fn batches(&self) -> usize {
        self.files.len()
    }
    fn path(&self, sequence: u64) -> PathBuf {
        self.dir.join(format!("{sequence:020}.batch"))
    }
}

/// 隔离区子目录名。缓存与回执目录各有一个
pub(crate) const QUARANTINE: &str = "quarantine";
/// 双层零信任状态文件（离线根 + 三角色公钥与撤销纪元）。不随注册身份退役：它认的是控制面信任锚，不是本机身份
const TRUST_STATE_FILE: &str = "trust-state.json";
const TRUST_STATE_PENDING: &str = "trust-state.json.pending";

fn ensure_quarantine_dir(target: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        match fs::DirBuilder::new().mode(0o700).create(target) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
        let meta = fs::symlink_metadata(target)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(invalid("隔离目录不能为符号链接或非目录文件"));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(invalid("隔离目录权限必须为 0700"));
        }
    }
    #[cfg(not(unix))]
    {
        match fs::create_dir(target) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
        let meta = fs::symlink_metadata(target)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(invalid("隔离目录不能为符号链接或非目录文件"));
        }
    }
    Ok(())
}

fn prune_quarantine(target: &Path) {
    let Ok(read_dir) = fs::read_dir(target) else {
        return;
    };
    let mut entries: Vec<(String, PathBuf)> = read_dir
        .filter_map(Result::ok)
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .collect();
    if entries.len() <= MAX_QUARANTINE_FILES {
        return;
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let excess = entries.len() - MAX_QUARANTINE_FILES;
    for (_, old_path) in entries.into_iter().take(excess) {
        let _ = fs::remove_file(&old_path);
    }
}

/// 将损坏或认不出的文件移入 `quarantine/` 并按容量上限清理最旧文件（不执行 `sync_dir`，
/// 便于调用方在 `rename` 后立即同步更新内存索引再调用 `sync_dir`）。
pub(crate) fn quarantine_move(dir: &Path, path: &Path) -> io::Result<PathBuf> {
    let target = dir.join(QUARANTINE);
    ensure_quarantine_dir(&target)?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let seq = QUARANTINE_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    eprintln!(
        "缓存文件 {name} 损坏或无法识别，已移入 {}",
        target.display()
    );
    fs::rename(path, target.join(format!("{stamp:016}-{seq:08}-{name}")))?;
    prune_quarantine(&target);
    Ok(target)
}

/// 把损坏或认不出的文件移进隔离区，保留原名加时间戳与单调序号，等人核实
pub(crate) fn quarantine(dir: &Path, path: &Path) -> io::Result<()> {
    let target = quarantine_move(dir, path)?;
    sync_dir(&target)?;
    sync_dir(dir)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) fn reject_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => Err(invalid("缓存文件不是普通文件")),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// 以只读且禁止跟随符号链接（Unix `O_NOFOLLOW`）的方式打开普通文件，防读路径 TOCTOU 符号链接替换。
pub(crate) fn open_regular_readonly(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid("缓存文件不是普通文件"));
    }
    Ok(file)
}

pub(crate) fn private_file(path: &Path, exclusive: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create(!exclusive).create_new(exclusive);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)
}

/// 用 flate2 的纯 Rust 后端（`miniz_oxide`，由 `rust_backend` 特性启用）压成 gzip。
/// 不选 zstd：CI 会把 agent 交叉编译到 `x86_64-pc-windows-gnu`，需要 C 工具链的压缩库
/// 进不了默认构建。`codec` 字节已为将来换算法预留——新增一个 codec 值即可，
/// 读路径按 codec 分派，老文件（codec 0/1）照常读，不需要改格式或迁移数据。
fn gzip(plaintext: &[u8]) -> Option<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(plaintext).ok()?;
    encoder.finish().ok()
}

/// 校验并解出新格式的 plaintext。所有异常都归为 `InvalidData`，由调用方移进隔离区：
/// 不 panic、不丢文件、也不让一个坏批次挡住后面的批次。
fn unpack(bytes: &[u8]) -> io::Result<Vec<u8>> {
    if bytes.len() < HEADER_V1 {
        return Err(invalid("持久批次损坏，保留原文件等待处理"));
    }
    let codec = bytes[MAGIC.len()];
    let digest = &bytes[MAGIC.len() + 1..HEADER_V1];
    let body = &bytes[HEADER_V1..];
    let plaintext = match codec {
        CODEC_NONE => {
            if body.len() > MAX_BATCH_BYTES {
                return Err(invalid("持久批次超过单批上限"));
            }
            body.to_vec()
        }
        CODEC_GZIP => {
            // 有界解压：压缩炸弹最多解出 MAX_BATCH_BYTES + 1 字节就停，
            // 不会因为 body 很小、展开很大而把内存打爆
            let mut plaintext = Vec::new();
            GzDecoder::new(body)
                .take(MAX_BATCH_BYTES as u64 + 1)
                .read_to_end(&mut plaintext)
                .map_err(|_| invalid("持久批次解压失败"))?;
            if plaintext.len() > MAX_BATCH_BYTES {
                return Err(invalid("持久批次解压后超过单批上限"));
            }
            plaintext
        }
        _ => return Err(invalid("持久批次使用了未知压缩编码")),
    };
    if Sha256::digest(&plaintext).as_slice() != digest {
        return Err(invalid("持久批次损坏，保留原文件等待处理"));
    }
    Ok(plaintext)
}

fn read_batch(path: &Path) -> io::Result<Vec<AgentEvent>> {
    reject_symlink(path)?;
    let file = open_regular_readonly(path)?;
    let mut bytes = Vec::new();
    // 上界：新格式头 + 单批上限（body 不会超过 plaintext，见 append），多读 1 字节用来判超限
    file.take((HEADER_V1 + MAX_BATCH_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > HEADER_V1 + MAX_BATCH_BYTES {
        return Err(invalid("持久批次损坏，保留原文件等待处理"));
    }
    let plaintext = if bytes.starts_with(MAGIC) {
        unpack(&bytes)?
    } else {
        // 升级前落盘的老格式：sha256(plaintext) || plaintext，照常校验、照常补传
        if bytes.len() <= HEADER
            || bytes.len() > MAX_BATCH_BYTES
            || Sha256::digest(&bytes[HEADER..])[..] != bytes[..HEADER]
        {
            return Err(invalid("持久批次损坏，保留原文件等待处理"));
        }
        bytes[HEADER..].to_vec()
    };
    let batch =
        StoredBatch::decode(plaintext.as_slice()).map_err(|_| invalid("持久批次解码失败"))?;
    if batch.events.is_empty() || batch.events.len() > MAX_BATCH_EVENTS {
        return Err(invalid("持久批次条数无效"));
    }
    Ok(batch.events)
}

/// 原子落盘：先拒绝符号链接并清理上次异常残留的 pending 文件，再新建、落盘并替换目标；
/// 写入或替换失败时顺手清掉 pending，避免下次卡死在 AlreadyExists。
pub(crate) fn write_atomic(
    pending: &Path,
    target: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    reject_symlink(pending)?;
    reject_symlink(target)?;
    match fs::remove_file(pending) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let mut file = private_file(pending, true)?;
    let result = (|| {
        write(&mut file)?;
        file.sync_all()
    })();
    drop(file);
    if let Err(err) = result {
        let _ = fs::remove_file(pending);
        return Err(err);
    }
    if let Err(err) = replace_file(pending, target) {
        let _ = fs::remove_file(pending);
        return Err(err);
    }
    Ok(())
}

pub(crate) fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(not(windows))]
    fs::rename(from, to)?;
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
        let from: Vec<u16> = from.as_os_str().encode_wide().chain(Some(0)).collect();
        let to: Vec<u16> = to.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: from / to 是以 0 结尾的 UTF-16 缓冲，在调用期间一直存活，MoveFileExW 只读它们；标志为常量。
        if unsafe {
            MoveFileExW(
                from.as_ptr(),
                to.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("xdr-spool-test-{}", uuid::Uuid::new_v4())))
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    /// 双层信任状态原子持久化：重启与退役身份不丢失、权限 0600、损坏或符号链接严格拒载绝不重置
    #[test]
    fn trust_state_persists_atomically_and_rejects_corruption_or_symlink() {
        let dir = Temp::new();
        let mut spool = Spool::open(&dir.0, 64 << 20).unwrap();
        assert_eq!(spool.trust_state_path(), dir.0.join(TRUST_STATE_FILE));
        assert_eq!(spool.trust_state().unwrap(), TrustState::default());

        let sk = xdr_proto::dsse::SigningKey::from_bytes(&[7u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let mut state = TrustState::default();
        assert!(state.pin_tofu_command_signer(&pk).unwrap());
        spool.save_trust_state(&state).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(spool.trust_state_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "trust-state.json 权限必须为 0600");
        }

        // 退役注册身份不清除信任锚
        spool.retire_identity().unwrap();
        drop(spool);

        let spool = Spool::open(&dir.0, 64 << 20).unwrap();
        assert_eq!(spool.trust_state().unwrap(), state);

        // 损坏的 trust-state.json 必须报错，绝不能静默清空重开 TOFU
        fs::write(spool.trust_state_path(), b"{broken").unwrap();
        assert!(spool.trust_state().is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = dir.0.join("outside-trust.json");
            fs::write(&outside, b"{}").unwrap();
            fs::remove_file(spool.trust_state_path()).unwrap();
            symlink(&outside, spool.trust_state_path()).unwrap();
            assert!(spool.trust_state().is_err());
            assert!(spool.save_trust_state(&state).is_err());
            assert_eq!(fs::read(&outside).unwrap(), b"{}");
        }
    }

    fn event() -> AgentEvent {
        AgentEvent {
            agent_id: "agent".into(),
            raw_json: r#"{"process":"test"}"#.into(),
            ..Default::default()
        }
    }

    /// 一条贴近真实分布的进程事件：
    /// - 可重复的内容：JSON 骨架、可执行路径与 cmdline（同一个二进制反复启动）、
    ///   文件哈希（哈希是文件的属性，同一路径的事件共用同一个值）；
    /// - 每条独有的内容：随机进程 GUID、pid、时间戳。
    ///
    /// 压缩比取决于这两部分的比例，下面的报告按这个分布说明
    fn sample(index: usize) -> AgentEvent {
        let (path, cmdline) = match index % 4 {
            0 => (
                "/usr/bin/bash",
                "/usr/bin/bash -c cd /opt/app && ./deploy.sh",
            ),
            1 => ("/usr/sbin/sshd", "sshd: deploy [priv]"),
            2 => (
                "/usr/bin/curl",
                "/usr/bin/curl --connect-timeout 10 -o /tmp/pkg.tar.gz https://mirror.example.com/pkg.tar.gz",
            ),
            _ => (
                "/usr/bin/openssl",
                "/usr/bin/openssl enc -aes-256-cbc -salt -pbkdf2 -iter 600000",
            ),
        };
        AgentEvent {
            agent_id: "agent".into(),
            ts_unix_ns: 1_760_000_000_000_000_000 + index as i64 * 1_000_000,
            class_uid: 1007,
            process_guid: hex(32, index as u64 * 0x9e37_79b9),
            username: if index.is_multiple_of(3) {
                "root"
            } else {
                "deploy"
            }
            .into(),
            conn_tuple: if index.is_multiple_of(2) {
                "tcp:10.20.30.40:51234>198.51.100.7:443".into()
            } else {
                String::new()
            },
            raw_json: format!(
                "{{\"class_uid\":1007,\"process\":{{\"path\":\"{path}\",\"cmd_line\":\"{cmdline}\",\"pid\":{},\"file\":{{\"hashes\":[{{\"algorithm_id\":3,\"value\":\"{}\"}}]}}}},\"actor\":{{\"user\":{{\"name\":\"deploy\"}}}},\"message\":\"process activity\"}}",
                1000 + index,
                hex(64, (index % 4) as u64)
            ),
            parent_process_guid: "00000000-0000-4000-8000-0000000000ff".into(),
            dropped_events: 0,
            ..Default::default()
        }
    }

    /// 确定性伪随机的十六进制串（模拟哈希 / GUID）：真实数据里这段不可压
    fn hex(len: usize, seed: u64) -> String {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push(char::from(b"0123456789abcdef"[(state >> 33) as usize % 16]));
        }
        out
    }

    /// 确定性伪随机可打印 ASCII，模拟压不动的内容（哈希、base64、压缩包片段）
    fn random_ascii(seed: u64, len: usize) -> String {
        let mut state = seed | 1;
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            out.push(char::from(b'!' + (state >> 33) as u8 % 94));
        }
        out
    }

    fn plaintext_of(events: &[AgentEvent]) -> Vec<u8> {
        StoredBatch {
            events: events.to_vec(),
        }
        .encode_to_vec()
    }

    fn batch_file(dir: &Path, sequence: u64) -> PathBuf {
        dir.join(format!("{sequence:020}.batch"))
    }

    /// 手工放文件前先把缓存目录建成 0700（`Spool::open` 会校验目录权限）
    fn create_private_dir(dir: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
        }
        #[cfg(not(unix))]
        fs::create_dir_all(dir).unwrap();
    }

    /// 手工写升级前的老格式批次：sha256(plaintext) || plaintext
    fn write_legacy(dir: &Path, sequence: u64, plaintext: &[u8]) {
        create_private_dir(dir);
        let mut bytes = Sha256::digest(plaintext).to_vec();
        bytes.extend_from_slice(plaintext);
        fs::write(batch_file(dir, sequence), bytes).unwrap();
    }

    /// 手工写新格式批次，codec / digest / body 全由调用方指定，用来构造损坏样本
    fn write_v1(dir: &Path, sequence: u64, codec: u8, digest: &[u8], body: &[u8]) {
        create_private_dir(dir);
        let mut bytes = MAGIC.to_vec();
        bytes.push(codec);
        bytes.extend_from_slice(digest);
        bytes.extend_from_slice(body);
        fs::write(batch_file(dir, sequence), bytes).unwrap();
    }

    #[test]
    fn session_updates_survive_restart() {
        let dir = Temp::new();
        let spool = Spool::open(&dir.0, 8 << 20).unwrap();
        let mut session = RegisterResponse {
            agent_id: uuid::Uuid::new_v4().to_string(),
            config_json: "{}".into(),
            ..Default::default()
        };
        spool.save_session(&session).unwrap();
        session.config_json = r#"{"collectNetwork":false}"#.into();
        spool.save_session(&session).unwrap();
        drop(spool);
        let mut spool = Spool::open(&dir.0, 8 << 20).unwrap();
        assert_eq!(spool.session().unwrap(), Some(session));

        // 换了注册身份：旧批次与注册配置进隔离区
        spool.append(vec![event()]).unwrap();
        spool.retire_identity().unwrap();
        assert_eq!((spool.batches(), spool.bytes()), (0, 0));
        assert_eq!(spool.session().unwrap(), None);
        assert_eq!(fs::read_dir(dir.0.join(QUARANTINE)).unwrap().count(), 2);

        // 注册配置损坏：隔离后当作未注册
        fs::write(dir.0.join("session"), b"\xff\xff").unwrap();
        assert_eq!(spool.session().unwrap(), None);
        assert!(!dir.0.join("session").exists());
    }

    #[test]
    fn restart_replays_until_exact_ack() {
        let dir = Temp::new();
        let mut spool = Spool::open(&dir.0, 8 << 20).unwrap();
        let id = spool.append(vec![event(), event()]).unwrap();
        let second = spool.append(vec![event()]).unwrap();
        assert!(spool.bytes() > 0);
        assert_eq!(spool.batches(), 2);
        assert!(spool.acknowledge(second, 1).is_err());
        assert!(spool.acknowledge(id, 1).is_err());
        drop(spool);
        let mut spool = Spool::open(&dir.0, 8 << 20).unwrap();
        assert_eq!(
            spool.front().unwrap().unwrap().events,
            vec![event(), event()]
        );
        spool.acknowledge(id, 2).unwrap();
        assert_eq!(spool.front().unwrap().unwrap().sequence, second);
        spool.acknowledge(second, 1).unwrap();
        assert_eq!(spool.bytes(), 0);
        assert!(spool.front().unwrap().is_none());
    }

    #[test]
    fn exclusive_owner_and_uncommitted_recovery() {
        let dir = Temp::new();
        let spool = Spool::open(&dir.0, 8 << 20).unwrap();
        assert!(Spool::open(&dir.0, 8 << 20).is_err());
        fs::write(dir.0.join("pending"), b"partial write").unwrap();
        let inherited = spool._lock.try_clone().unwrap();
        drop(spool);
        let spool = Spool::open(&dir.0, 8 << 20).unwrap();
        drop(inherited);
        assert!(Spool::open(&dir.0, 8 << 20).is_err());
        assert_eq!(spool.batches(), 0);
        assert!(!dir.0.join("pending").exists());
    }

    #[test]
    fn corruption_is_not_silently_discarded() {
        let dir = Temp::new();
        let mut spool = Spool::open(&dir.0, 8 << 20).unwrap();
        let id = spool.append(vec![event()]).unwrap();
        let path = spool.path(id);
        let next = spool.append(vec![event()]).unwrap();
        fs::write(&path, b"corrupt").unwrap();
        // 损坏批次移进隔离区，补传接着走下一批
        assert_eq!(spool.front().unwrap().unwrap().sequence, next);
        assert!(!path.exists());
        assert_eq!(fs::read_dir(dir.0.join(QUARANTINE)).unwrap().count(), 1);
        assert!(spool.acknowledge(id, 1).is_err());
        drop(spool);

        // 启动时遇到坏批次与陌生文件同样隔离，不拒绝启动
        fs::write(dir.0.join(format!("{:020}.batch", next + 1)), b"corrupt").unwrap();
        fs::write(dir.0.join("stray"), b"?").unwrap();
        let spool = Spool::open(&dir.0, 8 << 20).unwrap();
        assert_eq!(spool.batches(), 1);
        assert_eq!(fs::read_dir(dir.0.join(QUARANTINE)).unwrap().count(), 3);
    }

    #[test]
    fn full_queue_preserves_old_batches() {
        let dir = Temp::new();
        let mut spool = Spool::open(&dir.0, 4 << 20).unwrap();
        let mut large = event();
        // 用不可压内容表达“一批就占掉大部分容量”：重复的 'x' 压缩后只剩几 KiB，
        // 队列永远撞不到字节上限，测不到这条语义。断言本身未改
        large.raw_json = random_ascii(0x5eed, 3 << 20);
        let id = spool.append(vec![large.clone()]).unwrap();
        assert_eq!(
            spool.append(vec![large.clone()]).unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        assert_eq!(spool.front().unwrap().unwrap().events, vec![large]);
        spool.acknowledge(id, 1).unwrap();
        assert!(spool.append(vec![event()]).is_ok());
        assert!(spool.append(vec![]).is_err());
    }

    #[test]
    fn new_format_round_trip() {
        let dir = Temp::new();
        let events: Vec<_> = (0..40).map(sample).collect();
        let mut spool = Spool::open(&dir.0, 8 << 20).unwrap();
        let sequence = spool.append(events.clone()).unwrap();
        let bytes = fs::read(batch_file(&dir.0, sequence)).unwrap();
        assert!(bytes.starts_with(MAGIC));
        assert_eq!(bytes[MAGIC.len()], CODEC_GZIP);
        drop(spool);

        // 重启后照常取出，事件逐字段相等
        let mut spool = Spool::open(&dir.0, 8 << 20).unwrap();
        let batch = spool.front().unwrap().unwrap();
        assert_eq!(batch.sequence, sequence);
        assert_eq!(batch.events, events);
        spool.acknowledge(sequence, events.len() as u64).unwrap();
        assert_eq!(spool.batches(), 0);
    }

    #[test]
    fn legacy_batch_still_uploads_after_upgrade() {
        let dir = Temp::new();
        let events: Vec<_> = (0..3).map(sample).collect();
        // 升级前落盘的文件：没有 MAGIC，就是 sha256 || payload
        write_legacy(&dir.0, 7, &plaintext_of(&events));

        let mut spool = Spool::open(&dir.0, 8 << 20).unwrap();
        assert_eq!(spool.batches(), 1);
        assert!(!dir.0.join(QUARANTINE).exists());
        let batch = spool.front().unwrap().unwrap();
        assert_eq!((batch.sequence, batch.events), (7, events));
        spool.acknowledge(7, 3).unwrap();
        assert_eq!(spool.batches(), 0);
        assert_eq!(spool.bytes(), 0);
        assert!(!batch_file(&dir.0, 7).exists());
    }

    #[test]
    fn corrupted_new_format_is_quarantined_without_stalling() {
        let dir = Temp::new();
        let mut spool = Spool::open(&dir.0, 8 << 20).unwrap();
        let broken = spool.append(vec![sample(0)]).unwrap();
        let next = spool.append(vec![sample(1)]).unwrap();

        // 改坏 body 最后一个字节（gzip 的 ISIZE 字段）：解压或摘要必然对不上
        let path = batch_file(&dir.0, broken);
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x5a;
        fs::write(&path, &bytes).unwrap();

        // 不 panic，坏批次进隔离区，补传接着走下一批
        let batch = spool.front().unwrap().unwrap();
        assert_eq!(batch.sequence, next);
        assert_eq!(batch.events, vec![sample(1)]);
        assert!(!path.exists());
        assert_eq!(fs::read_dir(dir.0.join(QUARANTINE)).unwrap().count(), 1);
        assert!(spool.acknowledge(broken, 1).is_err());
    }

    #[test]
    fn unknown_codec_is_quarantined() {
        // 启动阶段：认不出 codec 的文件被隔离，不拒绝启动
        let dir = Temp::new();
        let events = vec![sample(2)];
        let plaintext = plaintext_of(&events);
        write_v1(&dir.0, 1, 0x7f, &Sha256::digest(&plaintext), &plaintext);
        let mut spool = Spool::open(&dir.0, 8 << 20).unwrap();
        assert_eq!(spool.batches(), 0);
        assert_eq!(fs::read_dir(dir.0.join(QUARANTINE)).unwrap().count(), 1);

        // 运行中取批：同样隔离，并接着取下一批
        let first = spool.append(events.clone()).unwrap();
        let second = spool.append(events).unwrap();
        let path = batch_file(&dir.0, first);
        let mut bytes = fs::read(&path).unwrap();
        bytes[MAGIC.len()] = 0x7f;
        fs::write(&path, &bytes).unwrap();
        assert_eq!(spool.front().unwrap().unwrap().sequence, second);
        assert_eq!(fs::read_dir(dir.0.join(QUARANTINE)).unwrap().count(), 2);
    }

    #[test]
    fn digest_covers_plaintext_not_compressed_body() {
        let events = vec![sample(3)];
        let plaintext = plaintext_of(&events);
        let body = gzip(&plaintext).unwrap();
        assert!(body.len() < plaintext.len());

        // 正例：摘要按 plaintext 算 → 读得回来
        let dir = Temp::new();
        write_v1(&dir.0, 1, CODEC_GZIP, &Sha256::digest(&plaintext), &body);
        let mut spool = Spool::open(&dir.0, 8 << 20).unwrap();
        assert_eq!(spool.front().unwrap().unwrap().events, events);
        assert!(!dir.0.join(QUARANTINE).exists());

        // 反例：摘要按 body 算（复用旧语义就会这样）→ 隔离，证明摘要不是对 body 的计算
        let dir = Temp::new();
        write_v1(&dir.0, 1, CODEC_GZIP, &Sha256::digest(&body), &body);
        let spool = Spool::open(&dir.0, 8 << 20).unwrap();
        assert_eq!(spool.batches(), 0);
        assert_eq!(fs::read_dir(dir.0.join(QUARANTINE)).unwrap().count(), 1);

        // codec 位 1 → 0：body 还是 gzip 字节，按原文读时摘要对不上 → 隔离
        let dir = Temp::new();
        write_v1(&dir.0, 1, CODEC_NONE, &Sha256::digest(&plaintext), &body);
        let spool = Spool::open(&dir.0, 8 << 20).unwrap();
        assert_eq!(spool.batches(), 0);
        assert_eq!(fs::read_dir(dir.0.join(QUARANTINE)).unwrap().count(), 1);

        // codec 位 0 → 1：body 是原文却按 gzip 解 → 解压失败 → 隔离
        let dir = Temp::new();
        write_v1(
            &dir.0,
            1,
            CODEC_GZIP,
            &Sha256::digest(&plaintext),
            &plaintext,
        );
        let spool = Spool::open(&dir.0, 8 << 20).unwrap();
        assert_eq!(spool.batches(), 0);
        assert_eq!(fs::read_dir(dir.0.join(QUARANTINE)).unwrap().count(), 1);
    }

    #[test]
    fn compression_shrinks_disk_footprint() {
        let dir = Temp::new();
        let mut spool = Spool::open(&dir.0, 256 << 20).unwrap();
        let events: Vec<_> = (0..250).map(sample).collect();
        let mut plaintext_total = 0usize;
        let mut sequences = Vec::new();
        for chunk in events.chunks(128) {
            plaintext_total += plaintext_of(chunk).len();
            sequences.push(spool.append(chunk.to_vec()).unwrap());
        }
        let disk: u64 = sequences
            .iter()
            .map(|sequence| fs::metadata(batch_file(&dir.0, *sequence)).unwrap().len())
            .sum();
        assert_eq!(spool.bytes(), disk);
        assert!(
            (disk as usize) * 3 < plaintext_total,
            "落盘 {disk} 字节应不到 plaintext {plaintext_total} 字节的三分之一"
        );
        for sequence in sequences {
            let bytes = fs::read(batch_file(&dir.0, sequence)).unwrap();
            assert_eq!(bytes[MAGIC.len()], CODEC_GZIP);
        }
    }

    #[test]
    fn incompressible_batch_falls_back_to_raw_codec() {
        let dir = Temp::new();
        let mut spool = Spool::open(&dir.0, 8 << 20).unwrap();
        // 单条高熵事件：gzip 的 18 字节容器开销压不回来，落盘应退化为 codec=0
        let events = vec![AgentEvent {
            agent_id: "agent".into(),
            raw_json: random_ascii(7, 96),
            ..Default::default()
        }];
        let plaintext = plaintext_of(&events);
        assert!(gzip(&plaintext).unwrap().len() >= plaintext.len());

        let sequence = spool.append(events.clone()).unwrap();
        let bytes = fs::read(batch_file(&dir.0, sequence)).unwrap();
        assert_eq!(bytes[MAGIC.len()], CODEC_NONE);
        assert_eq!(&bytes[HEADER_V1..], plaintext.as_slice());
        assert_eq!(spool.front().unwrap().unwrap().events, events);
    }

    #[test]
    fn capacity_counts_disk_bytes_but_prechecks_plaintext() {
        let dir = Temp::new();
        let mut spool = Spool::open(&dir.0, 4 << 20).unwrap();
        let mut sequences = Vec::new();
        for seed in 1..=2 {
            let mut big = event();
            big.priority = xdr_proto::pb::EventPriority::Critical as i32;
            big.raw_json = random_ascii(seed, 2 << 20);
            sequences.push(spool.append(vec![big]).unwrap());
        }
        // 容量按实际落盘字节累计：压缩后的占用决定了 256 MiB 能装多少事件
        let used = spool.bytes();
        assert!((2 << 20) < used && used < (4 << 20), "已占用 {used} 字节");

        // 高度可压的批次实际只占几 KiB（磁盘上放得下），但预检按 plaintext 计量 → 拒绝。
        // 宁可少装一批，也不让 rename 之后才发现超限
        let mut compressible = event();
        compressible.priority = xdr_proto::pb::EventPriority::Critical as i32;
        compressible.raw_json = "x".repeat(3 << 20);
        let compressed = gzip(&plaintext_of(&[compressible.clone()])).unwrap().len() as u64;
        assert!((HEADER_V1 as u64 + compressed) < (16 << 10));
        assert!(used + HEADER_V1 as u64 + compressed < 4 << 20);
        assert_eq!(
            spool.append(vec![compressible]).unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );

        // 旧证据照常可读、可确认
        for sequence in sequences {
            let batch = spool.front().unwrap().unwrap();
            assert_eq!(batch.sequence, sequence);
            spool.acknowledge(sequence, 1).unwrap();
        }
        assert_eq!(spool.bytes(), 0);
        assert!(spool.append(vec![event()]).is_ok());
    }

    /// 前后对比：500 条代表性事件在 128 条/批下的落盘字节与 256 MiB 等效容量。
    /// 用 `cargo test --locked spool -- --nocapture` 查看输出
    #[test]
    fn old_reader_rejects_new_format_instead_of_uploading() {
        // 降级回旧版 agent 时，旧读路径只认 sha256(plaintext) || plaintext。
        // 按旧规则判定新格式文件：摘要必然对不上 → 旧版走 InvalidData 分支把它移进
        // quarantine，保留证据，不会把容器头当成事件上报
        let dir = Temp::new();
        let mut spool = Spool::open(&dir.0, 8 << 20).unwrap();
        let sequence = spool.append(vec![sample(4)]).unwrap();
        let bytes = fs::read(batch_file(&dir.0, sequence)).unwrap();
        assert!(bytes.len() > HEADER);
        assert_ne!(
            Sha256::digest(&bytes[HEADER..]).as_slice(),
            &bytes[..HEADER]
        );
    }

    #[test]
    fn representative_500_events_compression_report() {
        let dir = Temp::new();
        let mut spool = Spool::open(&dir.0, 256 << 20).unwrap();
        let events: Vec<_> = (0..500).map(sample).collect();
        let (mut plaintext_total, mut legacy_total) = (0usize, 0usize);
        let mut sequences = Vec::new();
        for chunk in events.chunks(128) {
            let plaintext = plaintext_of(chunk);
            plaintext_total += plaintext.len();
            legacy_total += plaintext.len() + HEADER;
            sequences.push(spool.append(chunk.to_vec()).unwrap());
        }
        let disk_total: u64 = sequences
            .iter()
            .map(|sequence| fs::metadata(batch_file(&dir.0, *sequence)).unwrap().len())
            .sum();
        assert_eq!(spool.bytes(), disk_total);

        let ratio = legacy_total as f64 / disk_total as f64;
        let saving = 100.0 - disk_total as f64 / legacy_total as f64 * 100.0;
        let capacity = 256.0 * 1024.0 * 1024.0;
        let before = capacity / (legacy_total as f64 / 500.0);
        let after = capacity / (disk_total as f64 / 500.0);
        println!("500 条代表性事件（128 条/批，{} 批）：", sequences.len());
        println!("  plaintext 编码总字节 : {plaintext_total}");
        println!("  升级前落盘总字节     : {legacy_total}（plaintext + 每批 {HEADER} 字节头）");
        println!("  压缩后落盘总字节     : {disk_total}");
        println!("  压缩比（旧/新）      : {ratio:.2}x");
        println!("  磁盘节省             : {saving:.1}%");
        println!(
            "  单事件平均占用       : 旧 {:.0} 字节 → 新 {:.0} 字节",
            legacy_total as f64 / 500.0,
            disk_total as f64 / 500.0
        );
        println!(
            "  256 MiB 等效容量     : 旧 {before:.0} 条 → 新 {after:.0} 条（{:.2}x）",
            after / before
        );
        assert!(ratio > 1.5, "压缩比 {ratio:.2} 太低");
    }

    #[test]
    fn stale_pending_files_do_not_block_writes() {
        let dir = Temp::new();
        let mut spool = Spool::open(&dir.0, 4 << 20).unwrap();

        // 模拟上次瞬时重命名失败后遗留的 pending 文件
        fs::write(dir.0.join("pending"), b"stale-batch").unwrap();
        fs::write(dir.0.join("session.pending"), b"stale-session").unwrap();
        fs::write(dir.0.join(TRUST_STATE_PENDING), b"stale-trust").unwrap();

        let ev = event();
        let seq = spool.append(vec![ev.clone()]).unwrap();
        assert!(!dir.0.join("pending").exists());
        assert_eq!(spool.front().unwrap().unwrap().sequence, seq);

        let session = RegisterResponse {
            agent_id: uuid::Uuid::new_v4().to_string(),
            ..Default::default()
        };
        spool.save_session(&session).unwrap();
        assert!(!dir.0.join("session.pending").exists());
        assert_eq!(spool.session().unwrap().unwrap().agent_id, session.agent_id);

        let sk = xdr_proto::dsse::SigningKey::from_bytes(&[0x42u8; 32]);
        let mut trust = TrustState::default();
        trust
            .pin_tofu_command_signer(&sk.verifying_key().to_bytes())
            .unwrap();
        spool.save_trust_state(&trust).unwrap();
        assert!(!dir.0.join(TRUST_STATE_PENDING).exists());
        assert_eq!(spool.trust_state().unwrap(), trust);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = dir.0.join("outside-target");
            fs::write(&outside, b"keep").unwrap();
            symlink(&outside, dir.0.join("pending")).unwrap();
            assert_eq!(
                spool.append(vec![ev]).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
            assert_eq!(fs::read(&outside).unwrap(), b"keep");
        }
    }

    #[test]
    fn high_watermark_reserves_15_percent_for_critical_batches() {
        use xdr_proto::pb::EventPriority;

        let dir = Temp::new();
        // 10 MiB 总上限：常规高水线为 8.5 MiB
        let mut spool = Spool::open(&dir.0, 10 << 20).unwrap();
        let make_uncompressible = |seed: u64, bytes: usize, prio: EventPriority| {
            let mut ev = event();
            ev.priority = prio as i32;
            ev.raw_json = random_ascii(seed, bytes);
            ev
        };

        // 持续写入常规批次直至触达 85% 高水位线（8.5 MiB）返回 StorageFull
        let mut normal_batches = 0usize;
        for s in 1..=20 {
            match spool.append_with_priority(
                vec![make_uncompressible(s, 1_200_000, EventPriority::Standard)],
                false,
            ) {
                Ok(_) => normal_batches += 1,
                Err(e) => {
                    assert_eq!(e.kind(), io::ErrorKind::StorageFull);
                    break;
                }
            }
        }
        assert!(normal_batches >= 3, "85% 水线前应至少容纳多批常规事件");
        assert!(
            spool.bytes() <= (10 << 20) * 85 / 100,
            "常规批次落盘字节不得越过 85% 水线"
        );
        assert_eq!(
            spool
                .append_with_priority(
                    vec![make_uncompressible(99, 1_200_000, EventPriority::Low)],
                    false
                )
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull,
            "越过 85% 水线后非 Critical 批次必须让位"
        );
        // L1-HIGH-03：混合 [Low, Critical] 批次即使 has_critical=true 也不得占用 15% 专属预留区
        assert_eq!(
            spool
                .append_with_priority(
                    vec![
                        make_uncompressible(98, 600_000, EventPriority::Low),
                        make_uncompressible(97, 600_000, EventPriority::Critical),
                    ],
                    true,
                )
                .unwrap_err()
                .kind(),
            io::ErrorKind::StorageFull,
            "越过 85% 水线后混合 [Low, Critical] 批次必须被拒绝"
        );
        // 纯 Critical 批次可写入预留的 15% 应急空间！
        let crit_seq = spool
            .append_with_priority(
                vec![make_uncompressible(100, 1_200_000, EventPriority::Critical)],
                true,
            )
            .expect("纯 Critical 批次应能写入 15% 预留空间");
        assert!(crit_seq >= normal_batches as u64);
        assert_eq!(
            spool.batches(),
            normal_batches + 1,
            "先前旧批次与新增 Critical 批次均完整保留"
        );
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_rejects_symlink_escape_and_enforces_retention_cap() {
        use std::os::unix::fs::symlink;

        let dir = Temp::new();
        let outside = Temp::new();
        create_private_dir(&dir.0);
        create_private_dir(&outside.0);

        // L1-HIGH-05：将 quarantine 替换为指向外部目录的符号链接时必须 fail-closed 拒绝
        symlink(&outside.0, dir.0.join(QUARANTINE)).unwrap();
        let stray = dir.0.join("stray-file");
        fs::write(&stray, b"evil").unwrap();
        let err = quarantine(&dir.0, &stray).expect_err("quarantine 指向符号链接必须失败");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(stray.exists(), "失败时不得移动文件至外部符号链接目录");
        assert_eq!(fs::read_dir(&outside.0).unwrap().count(), 0);

        // 移除符号链接后验证正常隔离与 128 文件留存上限（L1-LOW-03）
        fs::remove_file(dir.0.join(QUARANTINE)).unwrap();
        for i in 0..(MAX_QUARANTINE_FILES + 12) {
            let p = dir.0.join(format!("bad-{i:03}"));
            fs::write(&p, b"corrupt").unwrap();
            quarantine(&dir.0, &p).unwrap();
        }
        assert_eq!(
            fs::read_dir(dir.0.join(QUARANTINE)).unwrap().count(),
            MAX_QUARANTINE_FILES
        );
    }

    #[test]
    fn zip_bomb_batch_is_bounded_and_quarantined() {
        let dir = Temp::new();
        // 构造解压后 5 MiB（超过 4 MiB 上限）但压缩体仅约 5 KiB 的 gzip 压缩炸弹
        let expanded = vec![0u8; MAX_BATCH_BYTES + 1024 * 1024];
        let compressed = gzip(&expanded).unwrap();
        assert!(compressed.len() < 32 * 1024, "压缩体应远小于 4 MiB");

        write_v1(
            &dir.0,
            1,
            CODEC_GZIP,
            &Sha256::digest(&expanded),
            &compressed,
        );
        let err = read_batch(&batch_file(&dir.0, 1)).expect_err("压缩炸弹必须被拒绝");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let spool = Spool::open(&dir.0, 8 << 20).unwrap();
        assert_eq!(spool.batches(), 0);
        assert_eq!(fs::read_dir(dir.0.join(QUARANTINE)).unwrap().count(), 1);
    }

    #[test]
    fn session_enforces_canonical_non_nil_uuid_and_quarantines_legacy_non_canonical_files() {
        let dir = Temp::new();
        let spool = Spool::open(&dir.0, 8 << 20).unwrap();

        // Reject uppercase, nil, unhyphenated, and prefixed non-UUID agent_id on save_session
        for bad_id in [
            "550E8400-E29B-41D4-A716-446655440000",
            "00000000-0000-0000-0000-000000000000",
            "550e8400e29b41d4a716446655440000",
            "agent-legacy-1",
            "",
        ] {
            let bad = RegisterResponse {
                agent_id: bad_id.into(),
                ..Default::default()
            };
            assert!(
                spool.save_session(&bad).is_err(),
                "save_session must reject non-canonical agent_id {bad_id:?}"
            );
        }

        // Write a raw legacy session file containing an uppercase UUID directly to disk ->
        // Spool::session() MUST return None and quarantine it for clean re-enrollment.
        let legacy = RegisterResponse {
            agent_id: "550E8400-E29B-41D4-A716-446655440000".into(),
            ..Default::default()
        };
        fs::write(dir.0.join("session"), legacy.encode_to_vec()).unwrap();
        assert!(spool.session().unwrap().is_none());
        assert!(!dir.0.join("session").exists());
        assert_eq!(fs::read_dir(dir.0.join(QUARANTINE)).unwrap().count(), 1);

        // Canonical lowercase non-nil UUID persists and reloads cleanly.
        let good_id = uuid::Uuid::new_v4().to_string();
        let good = RegisterResponse {
            agent_id: good_id.clone(),
            ..Default::default()
        };
        spool.save_session(&good).unwrap();
        let loaded = spool.session().unwrap().expect("canonical session reloads");
        assert_eq!(loaded.agent_id, good_id);
    }
}
