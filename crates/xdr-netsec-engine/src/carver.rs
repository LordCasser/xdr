//! In-stream bounded file carver supporting HTTP, SMB2, FTP, and TFTP payloads
//! with magic-byte identification (`PE`, `ELF`, `Mach-O`, `Script`, `Archive`)
//! and streaming `SHA-256` calculation.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::matcher::ThreatIntelDb;
use crate::protocols::AppProtocol;

/// Recognized file magic classification for carved payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileMagicKind {
    Pe,
    Elf,
    MachO,
    Script,
    Archive,
}

impl FileMagicKind {
    #[must_use]
    pub fn mime_str(self) -> &'static str {
        match self {
            Self::Pe => "application/x-dosexec",
            Self::Elf => "application/x-elf",
            Self::MachO => "application/x-mach-binary",
            Self::Script => "text/x-script",
            Self::Archive => "application/zip",
        }
    }
}

/// Maximum prefix bytes buffered before abandoning in-memory buffering for
/// streams with no recognized executable/script/archive magic header (`R-L4-C03`).
pub const NON_MAGIC_CARVE_BUFFER_CUTOFF: usize = 256;

/// Mutable view into a worker's global in-memory carve byte budget (`R-L4-C03`).
#[derive(Debug)]
pub(crate) struct CarveBudget<'a> {
    used: &'a mut usize,
    limit: usize,
}

impl<'a> CarveBudget<'a> {
    #[inline]
    pub(crate) fn new(used: &'a mut usize, limit: usize) -> Self {
        Self { used, limit }
    }

    #[inline]
    pub(crate) fn available(&self) -> usize {
        self.limit.saturating_sub(*self.used)
    }

    #[inline]
    pub(crate) fn apply_delta(&mut self, delta: isize) {
        if delta >= 0 {
            *self.used = self.used.saturating_add(delta as usize);
        } else {
            *self.used = self.used.saturating_sub(delta.unsigned_abs());
        }
    }

    #[inline]
    pub(crate) fn release(&mut self, bytes: usize) {
        *self.used = self.used.saturating_sub(bytes);
    }
}

/// Completed carved file artifact emitted by [`NetSecWorker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedFile {
    pub artifact_id: String,
    /// Full-stream SHA-256 across all observed bytes (used for TI matching).
    pub sha256: String,
    /// SHA-256 of the persisted `bytes` slice (`== sha256` when `!truncated`,
    /// computed over `bytes` when `truncated == true`, `R-L4-C17`).
    #[serde(default)]
    pub stored_sha256: String,
    pub kind: Option<FileMagicKind>,
    pub mime_or_kind: String,
    pub filename: Option<String>,
    pub protocol: AppProtocol,
    pub community_id: String,
    pub size_bytes: usize,
    pub truncated: bool,
    pub bytes: Vec<u8>,
}

/// Identifies executable, script, or archive magic headers in `bytes`.
#[must_use]
pub fn detect_file_magic(bytes: &[u8]) -> Option<FileMagicKind> {
    if bytes.len() < 2 {
        return None;
    }

    // PE / MZ executable (`MZ\x90\x00` or `MZ` + DOS header e_lfanew -> `PE\0\0`).
    if bytes.starts_with(b"MZ\x90\x00") {
        return Some(FileMagicKind::Pe);
    }
    if bytes.starts_with(b"MZ") && bytes.len() >= 64 {
        let off_bytes: [u8; 4] = bytes.get(60..64)?.try_into().ok()?;
        let pe_off = u32::from_le_bytes(off_bytes) as usize;
        if let Some(end) = pe_off.checked_add(4)
            && bytes.get(pe_off..end) == Some(b"PE\0\0")
        {
            return Some(FileMagicKind::Pe);
        }
    }

    if bytes.len() >= 4 {
        if bytes.starts_with(b"\x7fELF") {
            return Some(FileMagicKind::Elf);
        }
        if bytes.starts_with(b"PK\x03\x04") {
            return Some(FileMagicKind::Archive);
        }
        let magic_be = u32::from_be_bytes([
            bytes.first().copied().unwrap_or(0),
            bytes.get(1).copied().unwrap_or(0),
            bytes.get(2).copied().unwrap_or(0),
            bytes.get(3).copied().unwrap_or(0),
        ]);
        if matches!(
            magic_be,
            0xfeed_face | 0xfeed_facf | 0xcefa_edfe | 0xcffa_edfe | 0xcafe_babe | 0xbeba_feca
        ) {
            return Some(FileMagicKind::MachO);
        }
    }

    // Script / webshell magic (`#!`, `<?php`, `<%@`, `<%`), tolerating short leading whitespace.
    let lead_limit = bytes.len().min(16);
    let trimmed = bytes
        .get(..lead_limit)
        .and_then(|lead| lead.iter().position(|b| !b.is_ascii_whitespace()))
        .and_then(|pos| bytes.get(pos..))
        .unwrap_or(bytes);

    if trimmed.starts_with(b"#!")
        || trimmed.starts_with(b"<%@")
        || trimmed.starts_with(b"<%")
        || starts_with_ignore_ascii_case(trimmed, b"<?php")
    {
        return Some(FileMagicKind::Script);
    }

    None
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .get(..needle.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(needle))
}

/// Streaming bounded file carving state for an in-flight transfer.
#[derive(Debug)]
pub struct ActiveCarve {
    hasher: Sha256,
    buf: Vec<u8>,
    kind: Option<FileMagicKind>,
    filename: Option<String>,
    protocol: AppProtocol,
    community_id: String,
    max_bytes: usize,
    total_seen: usize,
    truncated: bool,
    buf_abandoned: bool,
}

impl ActiveCarve {
    #[must_use]
    pub fn new(
        protocol: AppProtocol,
        community_id: String,
        filename: Option<String>,
        max_bytes: usize,
    ) -> Self {
        Self {
            hasher: Sha256::new(),
            buf: Vec::new(),
            kind: None,
            filename,
            protocol,
            community_id,
            max_bytes,
            total_seen: 0,
            truncated: false,
            buf_abandoned: false,
        }
    }

    /// Returns the number of payload bytes currently held in memory by this carve.
    #[inline]
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.buf.len()
    }

    /// Marks this carved artifact as truncated (e.g. when sparse SMB2 zero-fill
    /// exceeds [`crate::MAX_SMB_SPARSE_ZERO_FILL`] or an output byte ceiling).
    #[inline]
    pub(crate) fn mark_truncated(&mut self) {
        self.truncated = true;
    }

    pub fn push(&mut self, chunk: &[u8]) {
        let _ = self.push_bounded(chunk, usize::MAX);
    }

    /// Appends `chunk` into the streaming SHA-256 hasher and (when permitted by
    /// both `max_bytes` and `global_available`) into the in-memory carve buffer.
    ///
    /// Once `total_seen >= NON_MAGIC_CARVE_BUFFER_CUTOFF` (256 bytes) with no
    /// recognized executable/script/archive magic header (`self.kind.is_none()`),
    /// frees the in-memory buffer while continuing streaming SHA-256 hashing (`R-L4-C03`).
    ///
    /// Returns the signed change (`after - before`) in `self.buffered_bytes()`.
    pub fn push_bounded(&mut self, chunk: &[u8], global_available: usize) -> isize {
        if chunk.is_empty() {
            return 0;
        }
        let before = self.buf.len();
        self.hasher.update(chunk);
        self.total_seen = self.total_seen.saturating_add(chunk.len());

        if self.buf_abandoned {
            self.truncated = true;
            return 0;
        }

        let file_rem = self.max_bytes.saturating_sub(self.buf.len());
        let allowed = file_rem.min(global_available);

        if self.kind.is_none() {
            // Probe at most up to the 256-byte magic-detection window before
            // committing large buffers for unknown/plaintext bodies.
            let probe_need = NON_MAGIC_CARVE_BUFFER_CUTOFF.saturating_sub(self.buf.len());
            let probe_take = probe_need.min(allowed).min(chunk.len());
            if probe_take > 0
                && let Some(slice) = chunk.get(..probe_take)
            {
                self.buf.extend_from_slice(slice);
            }
            self.kind = detect_file_magic(&self.buf);

            if self.kind.is_none() {
                if self.total_seen >= NON_MAGIC_CARVE_BUFFER_CUTOFF {
                    self.buf.clear();
                    self.buf.shrink_to_fit();
                    self.buf_abandoned = true;
                    self.truncated = true;
                } else if probe_take < chunk.len() {
                    self.truncated = true;
                }
            } else {
                // Magic detected! Append remaining chunk bytes within budget.
                let rest = chunk.get(probe_take..).unwrap_or(&[]);
                let rem_allowed = allowed.saturating_sub(probe_take);
                let rest_take = rem_allowed.min(rest.len());
                if rest_take > 0
                    && let Some(slice) = rest.get(..rest_take)
                {
                    self.buf.extend_from_slice(slice);
                }
                if probe_take.saturating_add(rest_take) < chunk.len() {
                    self.truncated = true;
                }
            }
        } else if allowed > 0 {
            let take = allowed.min(chunk.len());
            if let Some(slice) = chunk.get(..take) {
                self.buf.extend_from_slice(slice);
            }
            if take < chunk.len() {
                self.truncated = true;
            }
        } else {
            self.truncated = true;
        }

        self.buf.len() as isize - before as isize
    }

    #[must_use]
    pub fn total_seen(&self) -> usize {
        self.total_seen
    }

    #[must_use]
    pub fn detected_kind(&self) -> Option<FileMagicKind> {
        self.kind
    }

    /// Finalizes the carved file, emitting an [`ExtractedFile`] when either
    /// file magic was identified or the file's SHA-256 matches `ti`.
    /// Returns `(ExtractedFile, ti_matched)`.
    #[must_use]
    pub fn finish(mut self, ti: &ThreatIntelDb) -> Option<(ExtractedFile, bool)> {
        if self.total_seen == 0 {
            return None;
        }
        if self.kind.is_none() {
            self.kind = detect_file_magic(&self.buf);
        }
        let digest = self.hasher.finalize();
        let sha256 = hex_lower(&digest);
        let ti_hit = ti.match_sha256(&sha256).is_some();

        if self.kind.is_none() && !ti_hit {
            return None;
        }

        let stored_sha256 = if self.truncated {
            hex_lower(&Sha256::digest(&self.buf))
        } else {
            sha256.clone()
        };

        let mime_or_kind = self
            .kind
            .map(FileMagicKind::mime_str)
            .unwrap_or("application/octet-stream")
            .to_string();
        let prefix = sha256.get(..16).unwrap_or(&sha256);
        let artifact_id = format!("carve-{prefix}");

        Some((
            ExtractedFile {
                artifact_id,
                sha256,
                stored_sha256,
                kind: self.kind,
                mime_or_kind,
                filename: self.filename,
                protocol: self.protocol,
                community_id: self.community_id,
                size_bytes: self.total_seen,
                truncated: self.truncated,
                bytes: self.buf,
            },
            ti_hit,
        ))
    }
}

/// Formats arbitrary bytes as lowercase hexadecimal.
#[must_use]
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::ThreatIntelBundle;

    #[test]
    fn carver_detects_pe_elf_macho_script_archive_and_enforces_max_bytes() {
        let mut pe = vec![0u8; 128];
        pe[0..4].copy_from_slice(b"MZ\x90\x00");
        pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..68].copy_from_slice(b"PE\0\0");

        assert_eq!(detect_file_magic(&pe), Some(FileMagicKind::Pe));
        assert_eq!(
            detect_file_magic(b"\x7fELF\x02\x01"),
            Some(FileMagicKind::Elf)
        );
        assert_eq!(
            detect_file_magic(&[0xcf, 0xfa, 0xed, 0xfe, 0x07]),
            Some(FileMagicKind::MachO)
        );
        assert_eq!(
            detect_file_magic(b"#!/bin/sh\nid\n"),
            Some(FileMagicKind::Script)
        );
        assert_eq!(
            detect_file_magic(b"  <?PHP system($_GET['c']); ?>"),
            Some(FileMagicKind::Script)
        );
        assert_eq!(
            detect_file_magic(b"PK\x03\x04\x14\x00"),
            Some(FileMagicKind::Archive)
        );

        let expected_sha = hex_lower(&Sha256::digest(&pe));
        let ti = ThreatIntelDb::compile(&ThreatIntelBundle {
            sha256: vec![expected_sha.clone()],
            ..ThreatIntelBundle::default()
        })
        .expect("ti");

        let mut carve = ActiveCarve::new(
            AppProtocol::Http,
            "1:abc".into(),
            Some("dropper.exe".into()),
            64,
        );
        carve.push(&pe[..32]);
        carve.push(&pe[32..]);

        let (file, hit) = carve.finish(&ti).expect("carved file");
        assert!(hit);
        assert_eq!(file.sha256, expected_sha);
        assert_eq!(file.stored_sha256, hex_lower(&Sha256::digest(&pe[..64])));
        assert_ne!(file.stored_sha256, file.sha256);
        assert_eq!(file.kind, Some(FileMagicKind::Pe));
        assert_eq!(file.size_bytes, 128);
        assert!(file.truncated);
        assert_eq!(file.bytes.len(), 64);

        // Non-truncated file: stored_sha256 == sha256.
        let mut full_carve = ActiveCarve::new(AppProtocol::Http, "1:full".into(), None, 256);
        full_carve.push(&pe);
        let (full_file, full_hit) = full_carve.finish(&ti).expect("full carved");
        assert!(full_hit);
        assert!(!full_file.truncated);
        assert_eq!(full_file.stored_sha256, full_file.sha256);

        // R-L4-C03: Non-magic stream frees buffer at >= 256B while keeping streaming SHA-256 TI!
        let plain_blob = vec![b'Z'; 2_048];
        let plain_sha = hex_lower(&Sha256::digest(&plain_blob));
        let ti_plain = ThreatIntelDb::compile(&ThreatIntelBundle {
            sha256: vec![plain_sha.clone()],
            ..ThreatIntelBundle::default()
        })
        .expect("ti plain");
        let mut plain_carve = ActiveCarve::new(AppProtocol::Http, "1:plain".into(), None, 65_536);
        let d1 = plain_carve.push_bounded(&plain_blob[..200], 65_536);
        assert_eq!(d1, 200);
        assert_eq!(plain_carve.buffered_bytes(), 200);
        let d2 = plain_carve.push_bounded(&plain_blob[200..], 65_536);
        assert_eq!(d2, -200, "non-magic buffer must be freed and returned");
        assert_eq!(plain_carve.buffered_bytes(), 0);
        let (plain_file, plain_hit) = plain_carve.finish(&ti_plain).expect("TI match still fires");
        assert!(plain_hit);
        assert_eq!(plain_file.sha256, plain_sha);
        assert_eq!(plain_file.stored_sha256, hex_lower(&Sha256::digest(b"")));
        assert!(plain_file.bytes.is_empty());
        assert!(plain_file.truncated);
    }
}
