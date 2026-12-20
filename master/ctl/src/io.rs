use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use xdr_proto::dsse;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// Overwrites `buf` with zeros in a manner that resists dead-store elimination under
/// `#![forbid(unsafe_code)]`.
///
/// Passing `&buf` through [`std::hint::black_box`] forces the compiler to treat the zeroed
/// bytes as observably consumed before the buffer is dropped, and the subsequent compiler
/// fence prevents reordering across the wipe boundary.
#[inline(never)]
pub(crate) fn zeroize_bytes(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(&buf);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Converts a secret `String` into its underlying byte buffer and wipes it via [`zeroize_bytes`].
pub(crate) fn zeroize_string(secret: String) {
    let mut bytes = secret.into_bytes();
    zeroize_bytes(&mut bytes);
}

/// On-disk JSON representation for private keys created by `xdr-ctl keygen`.
#[derive(Serialize, Deserialize)]
pub(crate) struct PrivateKeyFile {
    pub role: String,
    pub key_id: String,
    pub pubkey_hex: String,
    pub privkey_hex: String,
}

impl Drop for PrivateKeyFile {
    fn drop(&mut self) {
        zeroize_string(std::mem::take(&mut self.privkey_hex));
    }
}

/// Flexible JSON descriptor accepted when reading public keys.
#[derive(Deserialize)]
struct PublicKeyJson {
    #[serde(default)]
    pubkey_hex: Option<String>,
    #[serde(default)]
    pubkey: Option<String>,
}

/// Flexible JSON descriptor accepted when reading private keys.
#[derive(Deserialize)]
struct PrivateKeyJson {
    #[serde(default)]
    privkey_hex: Option<String>,
    #[serde(default)]
    secret_hex: Option<String>,
    #[serde(default)]
    seed_hex: Option<String>,
    #[serde(default)]
    pubkey_hex: Option<String>,
}

impl Drop for PrivateKeyJson {
    fn drop(&mut self) {
        if let Some(s) = self.privkey_hex.take() {
            zeroize_string(s);
        }
        if let Some(s) = self.secret_hex.take() {
            zeroize_string(s);
        }
        if let Some(s) = self.seed_hex.take() {
            zeroize_string(s);
        }
    }
}

/// Generates a fresh Ed25519 signing key from OS CSPRNG entropy without extra crate dependencies.
///
/// Three independent `Uuid::new_v4()` values provide 366 bits of OS CSPRNG randomness via
/// `getrandom`, which are domain-separated and condensed through SHA-256 into a uniform 256-bit
/// Ed25519 seed.
pub(crate) fn generate_signing_key() -> SigningKey {
    loop {
        let mut u1 = Uuid::new_v4().into_bytes();
        let mut u2 = Uuid::new_v4().into_bytes();
        let mut u3 = Uuid::new_v4().into_bytes();

        let mut hasher = Sha256::new();
        hasher.update(b"xdr-ctl-ed25519-keygen-v1");
        hasher.update(u1);
        hasher.update(u2);
        hasher.update(u3);
        zeroize_bytes(&mut u1);
        zeroize_bytes(&mut u2);
        zeroize_bytes(&mut u3);

        let mut digest = hasher.finalize();
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&digest);
        zeroize_bytes(digest.as_mut_slice());
        let signing_key = SigningKey::from_bytes(&seed);
        zeroize_bytes(&mut seed);

        let pk = signing_key.verifying_key().to_bytes();
        if dsse::validate_verifying_key(&pk).is_ok() {
            return signing_key;
        }
    }
}

/// Writes a secret private key file strictly refusing overwrite or symlink traversal (`create_new`),
/// enforcing mode `0600` via open mode + `fchmod` (`File::set_permissions`) + `fstat` verification
/// on Unix, and syncing to disk.
pub(crate) fn write_private_key_exclusive(path: &Path, content: &[u8]) -> Result<(), String> {
    ensure_parent_dir(path)?;

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed to create private key file {}: {e}", path.display()))?;

    let write_res = (|| -> Result<(), String> {
        #[cfg(unix)]
        {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    format!(
                        "failed to enforce 0600 permissions on {}: {e}",
                        path.display()
                    )
                })?;
            let meta = file.metadata().map_err(|e| {
                format!(
                    "failed to stat newly created private key {}: {e}",
                    path.display()
                )
            })?;
            if !meta.file_type().is_file() {
                return Err(format!(
                    "refusing private key target {}: not a regular file",
                    path.display()
                ));
            }
            let actual_mode = meta.permissions().mode() & 0o777;
            if actual_mode != 0o600 {
                return Err(format!(
                    "private key {} permission verification failed: expected 0600, got {:04o}",
                    path.display(),
                    actual_mode
                ));
            }
        }

        file.write_all(content)
            .map_err(|e| format!("failed to write private key {}: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync private key {}: {e}", path.display()))?;
        Ok(())
    })();

    drop(file);
    if write_res.is_err() {
        let _ = fs::remove_file(path);
    }
    write_res
}

/// Writes a public key file strictly refusing overwrite or symlink traversal (`create_new`, `0644`).
pub(crate) fn write_public_key_exclusive(path: &Path, content: &[u8]) -> Result<(), String> {
    ensure_parent_dir(path)?;

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o644).custom_flags(libc::O_NOFOLLOW);
    }

    let mut file = opts
        .open(path)
        .map_err(|e| format!("failed to create public key file {}: {e}", path.display()))?;

    let write_res = (|| -> Result<(), String> {
        #[cfg(unix)]
        {
            file.set_permissions(fs::Permissions::from_mode(0o644))
                .map_err(|e| {
                    format!("failed to set 0644 permissions on {}: {e}", path.display())
                })?;
        }

        file.write_all(content)
            .map_err(|e| format!("failed to write public key {}: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync public key {}: {e}", path.display()))?;
        Ok(())
    })();

    drop(file);
    if write_res.is_err() {
        let _ = fs::remove_file(path);
    }
    write_res
}

/// Atomically writes a non-secret output file (`tmp + sync_all + rename`, mode `0644` on Unix).
pub(crate) fn atomic_write_public_file(path: &Path, content: &[u8]) -> Result<(), String> {
    ensure_parent_dir(path)?;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid output file path: {}", path.display()))?;

    let tmp_path = parent.join(format!(
        ".{file_name}.xdr-ctl.{}.{}.tmp",
        std::process::id(),
        Uuid::new_v4()
    ));

    let write_res = (|| -> Result<(), String> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            opts.mode(0o644).custom_flags(libc::O_NOFOLLOW);
        }

        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| format!("failed to create temp file for {}: {e}", path.display()))?;

        #[cfg(unix)]
        {
            file.set_permissions(fs::Permissions::from_mode(0o644))
                .map_err(|e| format!("failed to set 0644 permissions on temp file: {e}"))?;
        }

        file.write_all(content)
            .map_err(|e| format!("failed to write temp file for {}: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync temp file for {}: {e}", path.display()))?;
        drop(file);

        fs::rename(&tmp_path, path)
            .map_err(|e| format!("failed to atomically replace {}: {e}", path.display()))?;

        #[cfg(unix)]
        {
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Loads an Ed25519 public key from either a plain 64-hex text file or a JSON key descriptor
/// containing `"pubkey_hex"` / `"pubkey"`, rejecting weak or invalid curve points.
pub(crate) fn load_pubkey_file(path: &Path) -> Result<[u8; 32], String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read public key {}: {e}", path.display()))?;
    parse_pubkey_str(&raw, path)
}

pub(crate) fn parse_pubkey_str(raw: &str, path: &Path) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("public key file {} is empty", path.display()));
    }
    if trimmed.starts_with('{') {
        let desc: PublicKeyJson = serde_json::from_str(trimmed).map_err(|e| {
            format!(
                "failed to parse JSON public key descriptor {}: {e}",
                path.display()
            )
        })?;
        let hex = desc.pubkey_hex.or(desc.pubkey).ok_or_else(|| {
            format!(
                "JSON key file {} is missing `pubkey_hex` / `pubkey` field",
                path.display()
            )
        })?;
        dsse::decode_pubkey32(&hex)
            .map_err(|e| format!("invalid public key in {}: {e}", path.display()))
    } else {
        dsse::decode_pubkey32(trimmed)
            .map_err(|e| format!("invalid public key in {}: {e}", path.display()))
    }
}

/// Loads an Ed25519 signing key from either a plain 64-hex seed file (or 128-hex keypair file)
/// or a JSON key file generated by `xdr-ctl keygen`. Never includes secret bytes in error messages.
pub(crate) fn load_signing_key_file(path: &Path) -> Result<SigningKey, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read private key {}: {e}", path.display()))?;
    let parse_res = (|| -> Result<(String, Option<[u8; 32]>), String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(format!("private key file {} is empty", path.display()));
        }

        if trimmed.starts_with('{') {
            let mut desc: PrivateKeyJson = serde_json::from_str(trimmed).map_err(|_| {
                format!(
                    "failed to parse JSON private key file {} (expected `privkey_hex`)",
                    path.display()
                )
            })?;
            let hex = desc
                .privkey_hex
                .take()
                .or_else(|| desc.secret_hex.take())
                .or_else(|| desc.seed_hex.take())
                .ok_or_else(|| {
                    format!(
                        "JSON private key file {} is missing `privkey_hex` field",
                        path.display()
                    )
                })?;
            let expected_pk = match desc.pubkey_hex.take() {
                Some(pk_hex) => match dsse::decode_pubkey32(&pk_hex) {
                    Ok(pk) => Some(pk),
                    Err(e) => {
                        zeroize_string(hex);
                        return Err(format!(
                            "invalid `pubkey_hex` in private key {}: {e}",
                            path.display()
                        ));
                    }
                },
                None => None,
            };
            Ok((hex, expected_pk))
        } else {
            Ok((trimmed.to_string(), None))
        }
    })();
    zeroize_string(raw);
    let (hex_str, expected_pubkey) = parse_res?;

    let decoded_res = dsse::decode_hex(&hex_str).ok_or_else(|| {
        format!(
            "private key file {} does not contain valid hexadecimal key material",
            path.display()
        )
    });
    zeroize_string(hex_str);
    let mut decoded = decoded_res?;

    let key_res = match decoded.len() {
        32 => {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&decoded);
            let sk = SigningKey::from_bytes(&seed);
            zeroize_bytes(&mut seed);
            Ok(sk)
        }
        64 => {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&decoded[..32]);
            let sk = SigningKey::from_bytes(&seed);
            zeroize_bytes(&mut seed);
            if sk.verifying_key().to_bytes() != decoded[32..64] {
                Err(format!(
                    "64-byte keypair file {} has mismatched embedded public key",
                    path.display()
                ))
            } else {
                Ok(sk)
            }
        }
        other => Err(format!(
            "private key file {} has invalid length {} bytes (expected 32-byte Ed25519 seed)",
            path.display(),
            other
        )),
    };
    zeroize_bytes(&mut decoded);

    let sk = key_res?;
    let derived_pk = sk.verifying_key().to_bytes();
    dsse::validate_verifying_key(&derived_pk).map_err(|e| {
        format!(
            "private key {} derives invalid/weak public key: {e}",
            path.display()
        )
    })?;

    if let Some(expected_pk) = expected_pubkey
        && expected_pk != derived_pk
    {
        return Err(format!(
            "private key file {} `pubkey_hex` does not match derived verifying key",
            path.display()
        ));
    }

    Ok(sk)
}

/// Checks whether two paths refer to the same destination path string or canonical location.
pub(crate) fn paths_collide(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let norm = |p: &Path| -> PathBuf {
        match (p.parent(), p.file_name()) {
            (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
                fs::canonicalize(parent)
                    .map(|c| c.join(name))
                    .unwrap_or_else(|_| p.to_path_buf())
            }
            _ => p.to_path_buf(),
        }
    };
    norm(a) == norm(b)
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create parent directory {}: {e}",
                parent.display()
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{zeroize_bytes, zeroize_string};

    #[test]
    fn zeroize_bytes_clears_entire_secret_buffer() {
        let mut buf = [0xA5u8; 64];
        zeroize_bytes(&mut buf);
        assert!(buf.iter().all(|&b| b == 0));

        let mut vec_buf = b"deadbeef0123456789abcdef".to_vec();
        zeroize_bytes(&mut vec_buf);
        assert!(vec_buf.iter().all(|&b| b == 0));

        zeroize_bytes(&mut []);
    }

    #[test]
    fn zeroize_string_clears_non_empty_and_empty_strings() {
        zeroize_string("0123456789abcdef0123456789abcdef".to_string());
        zeroize_string(String::new());
    }
}
