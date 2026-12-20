//! Bounded 2-layer URL-decoding path traversal, Zip-Slip, and sensitive file analyzer.

use crate::context::RequestContext;
use crate::fuel::{BudgetExceeded, Fuel};
use crate::lexers::{Finding, truncate_evidence};

/// OS password/privilege databases that no web service or cloud SDK legitimately reads
/// during HTTP request handling.
const OS_CREDENTIAL_DB_PATTERNS: &[&str] = &[
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/windows/system32/config/sam",
    "/config/sam",
];

/// Cloud, runtime, and application secret files that SDKs may legitimately refresh untainted
/// during request handling (audited in `compatible` mode unless tainted, traversed, or written).
const SENSITIVE_PATH_PATTERNS: &[&str] = &[
    "/proc/self/environ",
    "/proc/self/cmdline",
    "/proc/self/maps",
    "/proc/self/fd/",
    "/proc/self/root/",
    "/proc/thread-self/",
    "/var/run/secrets/kubernetes.io/serviceaccount/token",
    "/run/secrets/kubernetes.io/serviceaccount/token",
    "/.ssh/",
    "/.aws/credentials",
    "/.kube/config",
    "/web-inf/web.xml",
    "/web-inf/classes",
    "/windows/win.ini",
    "/win.ini",
    "/boot.ini",
];

const SENSITIVE_TAINTED_ONLY_PATTERNS: &[&str] = &["/etc/passwd", "/etc/hosts", "/etc/group"];

/// Evaluates a filesystem open/read/write or archive extraction sink.
pub(crate) fn analyze(
    raw_path: &str,
    write: bool,
    archive_root: Option<&str>,
    req: Option<&RequestContext>,
    fuel: &mut Fuel,
) -> Result<Option<Finding>, BudgetExceeded> {
    fuel.consume(1)?;
    if raw_path.is_empty() {
        return Ok(None);
    }

    // Bounded 2-layer URL `%XX` decoding with invalid/overlong UTF-8 detection.
    let (decoded, decode_rounds, had_invalid_utf8) = url_decode_bounded(raw_path, 2, fuel)?;

    // 1. NUL byte injection (raw or encoded `%00`).
    if raw_path.as_bytes().contains(&0) || decoded.as_bytes().contains(&0) {
        return Ok(Some(Finding {
            rule_id: "path.nul_byte".to_string(),
            ioa_id: "IOA-APP-PATH-001".to_string(),
            category: "path_traversal".to_string(),
            high_confidence: true,
            detail: "NUL byte detected in filesystem path".to_string(),
            evidence: truncate_evidence(raw_path, 180),
        }));
    }

    // 1b. Invalid / overlong UTF-8 sequences produced during percent-decoding (`%c0%af`, `%e0%80%af`).
    if had_invalid_utf8 {
        return Ok(Some(Finding {
            rule_id: "path.invalid_utf8_encoding".to_string(),
            ioa_id: "IOA-APP-PATH-006".to_string(),
            category: "path_traversal".to_string(),
            high_confidence: true,
            detail: "invalid or overlong UTF-8 byte sequence detected in percent-encoded path"
                .to_string(),
            evidence: truncate_evidence(raw_path, 180),
        }));
    }

    let normalized = normalize_slashes(&decoded, fuel)?;

    // 2. Windows UNC path (`\\server`, `%5c%5c...`), device namespace (`\\.\`, `\\?\`),
    // NT object namespace (`/??/`, `\??\`), or NTFS Alternate Data Stream (`::$DATA` or single `:`).
    let lower_decoded = decoded.to_ascii_lowercase();
    let lower_normalized = normalized.to_ascii_lowercase();
    if raw_path.starts_with(r"\\")
        || decoded.starts_with(r"\\")
        || decoded.starts_with("//")
        || normalized.starts_with("//")
        || normalized.starts_with("/??/")
        || decoded.starts_with(r"\??\")
        || lower_decoded.starts_with("//./")
        || lower_decoded.starts_with("//?/")
        || lower_decoded.contains("::$data")
        || lower_normalized.contains("::$data")
        || has_ntfs_ads(raw_path)
        || has_ntfs_ads(&decoded)
        || has_ntfs_ads(&normalized)
    {
        return Ok(Some(Finding {
            rule_id: "path.windows_unc_or_ads".to_string(),
            ioa_id: "IOA-APP-PATH-002".to_string(),
            category: "path_traversal".to_string(),
            high_confidence: true,
            detail: "Windows UNC, device/NT namespace, or NTFS ADS path detected".to_string(),
            evidence: truncate_evidence(raw_path, 180),
        }));
    }

    let tainted = is_path_tainted(raw_path, &decoded, &normalized, req, fuel)?;

    // 3. Zip-Slip containment check when extracting relative to `archive_root`.
    if let Some(root) = archive_root {
        let norm_root = canonicalize_segments(&normalize_slashes(root, fuel)?, fuel)?;
        let (norm_target, escaped_below_root) =
            resolve_against_root(&norm_root, &normalized, fuel)?;
        if escaped_below_root || !is_within_root(&norm_root, &norm_target) {
            return Ok(Some(Finding {
                rule_id: "path.zip_slip".to_string(),
                ioa_id: "IOA-APP-PATH-003".to_string(),
                category: "path_traversal".to_string(),
                high_confidence: true,
                detail: format!("archive entry escapes extraction root `{root}` (Zip-Slip)"),
                evidence: truncate_evidence(raw_path, 180),
            }));
        }
    }

    // 4. General directory traversal analysis (`..` segments).
    let (canonical, dotdot_count, escaped_below_zero) = analyze_segments(&normalized, fuel)?;
    if dotdot_count > 0 {
        let high_conf =
            tainted || decode_rounds > 0 || escaped_below_zero || dotdot_count >= 2 || write;
        if high_conf {
            return Ok(Some(Finding {
                rule_id: "path.traversal".to_string(),
                ioa_id: "IOA-APP-PATH-004".to_string(),
                category: "path_traversal".to_string(),
                high_confidence: true,
                detail: format!(
                    "directory traversal detected ({dotdot_count} parent-dir segments, {decode_rounds} URL decode rounds)"
                ),
                evidence: truncate_evidence(raw_path, 180),
            }));
        }
    }

    // 5. Sensitive system file access.
    let canonical_lower = canonical.to_ascii_lowercase();

    for &pat in OS_CREDENTIAL_DB_PATTERNS {
        fuel.consume(1)?;
        let rel_pat = pat.trim_start_matches('/');
        if canonical_lower.contains(pat) || canonical_lower.ends_with(rel_pat) {
            let high_conf = tainted || dotdot_count > 0 || write || req.is_some();
            return Ok(Some(Finding {
                rule_id: "path.sensitive_file".to_string(),
                ioa_id: "IOA-APP-PATH-005".to_string(),
                category: "path_traversal".to_string(),
                high_confidence: high_conf,
                detail: format!("OS credential database access target `{pat}` matched"),
                evidence: truncate_evidence(&canonical, 180),
            }));
        }
    }

    for &pat in SENSITIVE_PATH_PATTERNS {
        fuel.consume(1)?;
        let rel_pat = pat.trim_start_matches('/');
        if canonical_lower.contains(pat)
            || canonical_lower.ends_with(rel_pat)
            || (pat.ends_with('/') && canonical_lower.starts_with(rel_pat))
        {
            let high_conf = tainted || dotdot_count > 0 || write;
            return Ok(Some(Finding {
                rule_id: "path.sensitive_file".to_string(),
                ioa_id: "IOA-APP-PATH-005".to_string(),
                category: "path_traversal".to_string(),
                high_confidence: high_conf,
                detail: format!("sensitive file access target `{pat}` matched"),
                evidence: truncate_evidence(&canonical, 180),
            }));
        }
    }

    if let Some(matched_pat) = match_dynamic_sensitive_path(&canonical_lower) {
        let high_conf = tainted || dotdot_count > 0 || write;
        return Ok(Some(Finding {
            rule_id: "path.sensitive_file".to_string(),
            ioa_id: "IOA-APP-PATH-005".to_string(),
            category: "path_traversal".to_string(),
            high_confidence: high_conf,
            detail: format!("sensitive file access target `{matched_pat}` matched"),
            evidence: truncate_evidence(&canonical, 180),
        }));
    }

    if tainted || dotdot_count > 0 || write {
        for &pat in SENSITIVE_TAINTED_ONLY_PATTERNS {
            fuel.consume(1)?;
            if canonical_lower.contains(pat) {
                return Ok(Some(Finding {
                    rule_id: "path.sensitive_file".to_string(),
                    ioa_id: "IOA-APP-PATH-005".to_string(),
                    category: "path_traversal".to_string(),
                    high_confidence: true,
                    detail: format!(
                        "sensitive system file `{pat}` accessed via tainted/traversal path"
                    ),
                    evidence: truncate_evidence(&canonical, 180),
                }));
            }
        }
    }

    Ok(None)
}

fn has_ntfs_ads(path: &str) -> bool {
    let bytes = path.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b':' {
            // Index 1 following an ASCII drive letter (`C:\...` / `C:/...`) is a drive prefix.
            let is_win_drive = idx == 1 && bytes[0].is_ascii_alphabetic();
            if !is_win_drive && idx >= 2 {
                return true;
            }
        }
    }
    false
}

fn match_dynamic_sensitive_path(canonical_lower: &str) -> Option<&'static str> {
    // Dotenv secret files (`/.env`, `/.env.local`, `.env`).
    if canonical_lower == ".env"
        || canonical_lower.starts_with(".env.")
        || canonical_lower.ends_with("/.env")
        || canonical_lower.contains("/.env.")
        || canonical_lower.contains("/.env/")
    {
        return Some("/.env");
    }

    // Dynamic `/proc/<pid>/environ` (and `/proc/<pid>/{cmdline,maps,fd/,root/}`).
    let proc_rest = canonical_lower
        .split_once("/proc/")
        .map(|(_, rest)| rest)
        .or_else(|| canonical_lower.strip_prefix("proc/"));
    if let Some(rest) = proc_rest
        && let Some((pid_seg, after_pid)) = rest.split_once('/')
        && !pid_seg.is_empty()
        && pid_seg.bytes().all(|b| b.is_ascii_digit())
    {
        if after_pid == "environ" || after_pid.starts_with("environ/") {
            return Some("/proc/<pid>/environ");
        }
        if after_pid == "cmdline"
            || after_pid == "maps"
            || after_pid == "fd"
            || after_pid.starts_with("fd/")
            || after_pid == "root"
            || after_pid.starts_with("root/")
        {
            return Some("/proc/<pid>/sensitive");
        }
    }

    None
}

fn url_decode_bounded(
    input: &str,
    max_rounds: usize,
    fuel: &mut Fuel,
) -> Result<(String, usize, bool), BudgetExceeded> {
    let mut current = input.to_string();
    let mut rounds = 0usize;
    let mut had_invalid_utf8 = false;

    for _ in 0..max_rounds {
        let (next, changed, round_invalid) = url_decode_once(&current, fuel)?;
        had_invalid_utf8 |= round_invalid;
        if !changed {
            break;
        }
        current = next;
        rounds += 1;
    }

    Ok((current, rounds, had_invalid_utf8))
}

fn url_decode_once(input: &str, fuel: &mut Fuel) -> Result<(String, bool, bool), BudgetExceeded> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = Vec::with_capacity(len);
    let mut changed = false;
    let mut i = 0usize;

    while i < len {
        fuel.consume(1)?;
        if bytes[i] == b'%'
            && i + 2 < len
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            changed = true;
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }

    let (decoded, invalid_utf8) = match core::str::from_utf8(&out) {
        Ok(s) => (s.to_string(), false),
        Err(_) => (String::from_utf8_lossy(&out).into_owned(), true),
    };

    Ok((decoded, changed, invalid_utf8))
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn normalize_slashes(input: &str, fuel: &mut Fuel) -> Result<String, BudgetExceeded> {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        fuel.consume(1)?;
        if ch == '\\' {
            out.push('/');
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn is_path_tainted(
    raw_path: &str,
    decoded_path: &str,
    normalized_path: &str,
    req: Option<&RequestContext>,
    fuel: &mut Fuel,
) -> Result<bool, BudgetExceeded> {
    let Some(r) = req else {
        return Ok(false);
    };
    for p in &r.param_values {
        fuel.consume(2)?;
        if p.len() < 2 {
            continue;
        }
        if raw_path.contains(p.as_str())
            || decoded_path.contains(p.as_str())
            || normalized_path.contains(p.as_str())
        {
            return Ok(true);
        }
        let (p_dec, _, _) = url_decode_bounded(p, 2, fuel)?;
        let p_norm = normalize_slashes(&p_dec, fuel)?;
        if p_norm.len() >= 2
            && (decoded_path.contains(p_norm.as_str()) || normalized_path.contains(p_norm.as_str()))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn analyze_segments(
    normalized: &str,
    fuel: &mut Fuel,
) -> Result<(String, usize, bool), BudgetExceeded> {
    let is_abs = normalized.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    let mut dotdot_count = 0usize;
    let mut escaped_below_zero = false;

    for seg in normalized.split('/') {
        fuel.consume(1)?;
        match seg {
            "" | "." => {}
            ".." => {
                dotdot_count += 1;
                if stack.pop().is_none() {
                    escaped_below_zero = true;
                }
            }
            other => stack.push(other),
        }
    }

    let mut canonical = String::with_capacity(normalized.len() + 1);
    if is_abs {
        canonical.push('/');
    }
    canonical.push_str(&stack.join("/"));
    Ok((canonical, dotdot_count, escaped_below_zero))
}

fn canonicalize_segments(normalized: &str, fuel: &mut Fuel) -> Result<String, BudgetExceeded> {
    let (canonical, _, _) = analyze_segments(normalized, fuel)?;
    Ok(canonical)
}

fn resolve_against_root(
    norm_root: &str,
    norm_entry: &str,
    fuel: &mut Fuel,
) -> Result<(String, bool), BudgetExceeded> {
    // Reject Windows drive-letter absolute entries like `C:/...` inside an archive.
    let bytes = norm_entry.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Ok((norm_entry.to_string(), true));
    }

    // Unconditionally reject absolute archive entries starting with `/` (even if `archive_root == "/"`).
    if norm_entry.starts_with('/') {
        let (canon, _, _) = analyze_segments(norm_entry, fuel)?;
        return Ok((canon, true));
    }

    let mut stack: Vec<&str> = norm_root.split('/').filter(|s| !s.is_empty()).collect();
    let root_depth = stack.len();
    let mut escaped = false;

    for seg in norm_entry.split('/') {
        fuel.consume(1)?;
        match seg {
            "" | "." => {}
            ".." => {
                if stack.len() <= root_depth {
                    escaped = true;
                }
                stack.pop();
            }
            other => stack.push(other),
        }
    }

    let mut resolved = String::new();
    if norm_root.starts_with('/') {
        resolved.push('/');
    }
    resolved.push_str(&stack.join("/"));
    Ok((resolved, escaped))
}

fn is_within_root(norm_root: &str, norm_target: &str) -> bool {
    let root_trimmed = norm_root.trim_end_matches('/');
    if root_trimmed.is_empty() {
        return norm_target.starts_with('/');
    }
    if norm_target == root_trimmed {
        return true;
    }
    norm_target
        .strip_prefix(root_trimmed)
        .is_some_and(|rest| rest.starts_with('/'))
}
