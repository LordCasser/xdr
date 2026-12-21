//! Dedicated HTTP URI path traversal guard and route canonicalizer.
//!
//! Intentionally decoupled from OS filesystem path checks (`SinkPayload::FileAccess`) so valid
//! HTTP URLs such as `//api/health` or REST `:cancel` paths never false-positive, while encoded
//! traversal (`%2e%2e`, `%252e%252e`, `..;`), NUL bytes (`%00`), overlong/invalid UTF-8
//! (`%c0%af`, `%e0%80%af`), backslashes (`\` / `%5c`), and sensitive OS path prefixes are
//! reliably caught and `route_prefix` virtual patch bypasses (`/%61dmin`, `/public/..;/admin`)
//! are eliminated.

/// Result of inspecting a raw HTTP/FastCGI URI path for path traversal or smuggling primitives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UriTraversalFinding {
    pub rule_id: &'static str,
    pub ioa_id: &'static str,
    pub detail: String,
    pub evidence: String,
}

const SENSITIVE_OS_PATH_PREFIXES: &[&str] = &[
    "/etc/passwd",
    "/etc/shadow",
    "/etc/master.passwd",
    "/proc/self/environ",
    "/proc/self/cmdline",
    "/windows/win.ini",
    "/winnt/win.ini",
];

/// Inspects a raw HTTP or FastCGI URI path (up to 2 rounds of percent-decoding) for traversal,
/// NUL injection, invalid/overlong UTF-8, backslash separators, and sensitive OS path probes.
///
/// Benign URL forms such as `//api/health` and `/v1/jobs/123:cancel` return `None`.
pub fn inspect_http_uri_path(raw_path: &str) -> Option<UriTraversalFinding> {
    let path_only = strip_query(raw_path);
    if path_only.is_empty() {
        return None;
    }

    let mut current = path_only.to_string();
    for round in 0..=2usize {
        if let Some(finding) = inspect_decoded_round(&current, path_only, round) {
            return Some(finding);
        }
        if round == 2 {
            break;
        }
        match percent_decode_strict_utf8(&current) {
            Ok(Some(next)) => current = next,
            Ok(None) => break,
            Err(()) => {
                return Some(UriTraversalFinding {
                    rule_id: "gateway.uri.invalid_utf8",
                    ioa_id: "IOA-APP-PATH-002",
                    detail: format!(
                        "invalid or overlong percent-encoded UTF-8 sequence in URI path (round {})",
                        round + 1
                    ),
                    evidence: truncate_evidence(path_only, 180),
                });
            }
        }
    }

    None
}

/// Canonicalizes a raw HTTP/FastCGI URI path for `RequestContext.route` matching so encoded
/// characters (`/%61dmin`, `/%2561dmin`), matrix parameters (`/admin;v=1`, `/public/..;/admin`),
/// repeated slashes (`//api//health`), and dot segments cannot bypass `route_prefix` rules.
pub fn canonicalize_route(raw_path: &str) -> String {
    let path_only = strip_query(raw_path);
    if path_only.is_empty() {
        return "/".to_string();
    }

    let mut decoded = path_only.to_string();
    for _ in 0..2 {
        match percent_decode_lossy(&decoded) {
            Some(next) => decoded = next,
            None => break,
        }
    }

    let normalized = decoded.replace('\\', "/");
    let mut stack: Vec<&str> = Vec::new();
    for raw_seg in normalized.split('/') {
        let seg = strip_matrix_params(raw_seg);
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop();
        } else {
            stack.push(seg);
        }
    }

    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

fn inspect_decoded_round(
    candidate: &str,
    raw_evidence: &str,
    round: usize,
) -> Option<UriTraversalFinding> {
    if candidate.as_bytes().contains(&0) {
        return Some(UriTraversalFinding {
            rule_id: "gateway.uri.nul_byte",
            ioa_id: "IOA-APP-PATH-001",
            detail: format!("NUL byte detected in URI path (decode round {round})"),
            evidence: truncate_evidence(raw_evidence, 180),
        });
    }

    if candidate.contains('\\') {
        return Some(UriTraversalFinding {
            rule_id: "gateway.uri.backslash",
            ioa_id: "IOA-APP-PATH-001",
            detail: format!("backslash separator detected in URI path (decode round {round})"),
            evidence: truncate_evidence(raw_evidence, 180),
        });
    }

    let mut clean_segments: Vec<String> = Vec::new();
    for raw_seg in candidate.split('/') {
        let seg = strip_matrix_params(raw_seg);
        if seg == ".." {
            return Some(UriTraversalFinding {
                rule_id: "gateway.uri.path_traversal",
                ioa_id: "IOA-APP-PATH-001",
                detail: format!(
                    "parent directory traversal segment detected in URI path (decode round {round})"
                ),
                evidence: truncate_evidence(raw_evidence, 180),
            });
        }
        if !seg.is_empty() && seg != "." {
            clean_segments.push(seg.to_ascii_lowercase());
        }
    }

    let collapsed = if clean_segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", clean_segments.join("/"))
    };

    for &prefix in SENSITIVE_OS_PATH_PREFIXES {
        if matches_path_prefix(&collapsed, prefix) {
            return Some(UriTraversalFinding {
                rule_id: "gateway.uri.sensitive_os_path",
                ioa_id: "IOA-APP-PATH-003",
                detail: format!(
                    "sensitive OS path prefix `{prefix}` probed in URI path (decode round {round})"
                ),
                evidence: truncate_evidence(raw_evidence, 180),
            });
        }
    }

    None
}

fn matches_path_prefix(path: &str, prefix: &str) -> bool {
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}

fn strip_query(raw: &str) -> &str {
    match raw.find('?') {
        Some(end) => &raw[..end],
        None => raw,
    }
}

fn strip_matrix_params(seg: &str) -> &str {
    match seg.find(';') {
        Some(idx) => &seg[..idx],
        None => seg,
    }
}

/// Decodes a single round of `%HH` sequences strictly validating UTF-8.
/// Returns `Ok(None)` when no `%HH` sequence was present, `Ok(Some(decoded))` when valid UTF-8
/// changed, and `Err(())` when percent-decoded bytes form invalid or overlong UTF-8.
fn percent_decode_strict_utf8(input: &str) -> Result<Option<String>, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut changed = false;

    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            changed = true;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }

    if !changed {
        return Ok(None);
    }

    String::from_utf8(out).map(Some).map_err(|_| ())
}

fn percent_decode_lossy(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let mut changed = false;

    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            changed = true;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }

    changed.then(|| String::from_utf8_lossy(&out).into_owned())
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

fn truncate_evidence(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_benign_http_urls_including_double_slash_and_rest_colon() {
        assert_eq!(inspect_http_uri_path("//api/health"), None);
        assert_eq!(inspect_http_uri_path("/v1/jobs/123:cancel"), None);
        assert_eq!(inspect_http_uri_path("/shop/items/O'Reilly"), None);
        assert_eq!(inspect_http_uri_path("/foo/..bar/baz"), None);
        assert_eq!(inspect_http_uri_path("/api/v1/users?next=.."), None);
    }

    #[test]
    fn detects_traversal_matrix_nul_backslash_overlong_utf8_and_os_paths() {
        assert_eq!(
            inspect_http_uri_path("/../../etc/passwd").unwrap().rule_id,
            "gateway.uri.path_traversal"
        );
        assert_eq!(
            inspect_http_uri_path("/%2e%2e/secret").unwrap().rule_id,
            "gateway.uri.path_traversal"
        );
        assert_eq!(
            inspect_http_uri_path("/%252e%252e/secret").unwrap().rule_id,
            "gateway.uri.path_traversal"
        );
        assert_eq!(
            inspect_http_uri_path("/public/..;/admin").unwrap().rule_id,
            "gateway.uri.path_traversal"
        );
        assert_eq!(
            inspect_http_uri_path("/api/%00admin").unwrap().rule_id,
            "gateway.uri.nul_byte"
        );
        assert_eq!(
            inspect_http_uri_path("/api/%2500admin").unwrap().rule_id,
            "gateway.uri.nul_byte"
        );
        assert_eq!(
            inspect_http_uri_path("/api/%c0%afetc/passwd")
                .unwrap()
                .rule_id,
            "gateway.uri.invalid_utf8"
        );
        assert_eq!(
            inspect_http_uri_path("/api/%e0%80%afetc/passwd")
                .unwrap()
                .rule_id,
            "gateway.uri.invalid_utf8"
        );
        assert_eq!(
            inspect_http_uri_path("/api/%25c0%25afetc/passwd")
                .unwrap()
                .rule_id,
            "gateway.uri.invalid_utf8"
        );
        assert_eq!(
            inspect_http_uri_path("/api/%5cadmin").unwrap().rule_id,
            "gateway.uri.backslash"
        );
        assert_eq!(
            inspect_http_uri_path("/etc/passwd").unwrap().rule_id,
            "gateway.uri.sensitive_os_path"
        );
        assert_eq!(
            inspect_http_uri_path("///etc/shadow").unwrap().rule_id,
            "gateway.uri.sensitive_os_path"
        );
        assert_eq!(
            inspect_http_uri_path("/proc/self/environ").unwrap().rule_id,
            "gateway.uri.sensitive_os_path"
        );
        assert_eq!(
            inspect_http_uri_path("/Windows/win.ini").unwrap().rule_id,
            "gateway.uri.sensitive_os_path"
        );
        // Literal '#' MUST NOT truncate path inspection (GW-HIGH-01).
        assert_eq!(
            inspect_http_uri_path("/public#/../../etc/passwd")
                .unwrap()
                .rule_id,
            "gateway.uri.path_traversal"
        );
    }

    #[test]
    fn canonicalizes_encoded_matrix_and_dot_segments_for_route_matching() {
        assert_eq!(canonicalize_route("/%61dmin"), "/admin");
        assert_eq!(canonicalize_route("/%2561dmin/users"), "/admin/users");
        assert_eq!(canonicalize_route("/public/..;/admin"), "/admin");
        assert_eq!(canonicalize_route("/public#/../admin"), "/admin");
        assert_eq!(
            canonicalize_route("/admin;jsessionid=1/panel"),
            "/admin/panel"
        );
        assert_eq!(canonicalize_route("//api///health"), "/api/health");
        assert_eq!(
            canonicalize_route("/v1/jobs/123:cancel?force=true"),
            "/v1/jobs/123:cancel"
        );
    }
}
