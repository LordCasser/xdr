//! W3C `traceparent` helpers and bounded HTTP/FastCGI request parameter extractors.

use std::collections::HashSet;

use serde_json::Value;
use uuid::Uuid;

/// Maximum distinct query parameter values collected per request.
pub const MAX_QUERY_PARAMS: usize = 128;
/// Maximum distinct body parameter values collected per request.
pub const MAX_BODY_PARAMS: usize = 128;
/// Maximum distinct parameter values collected across query + body per request.
pub const MAX_EXTRACTED_PARAMS: usize = MAX_QUERY_PARAMS + MAX_BODY_PARAMS;
/// Maximum `multipart/form-data` parts inspected per request.
pub const MAX_MULTIPART_PARTS: usize = 128;
/// Maximum JSON recursion depth when walking request bodies.
const MAX_JSON_DEPTH: usize = 16;
/// Maximum JSON nodes visited when walking request bodies.
const MAX_JSON_NODES: usize = 1024;
/// Maximum byte length retained for a single extracted parameter value.
const MAX_SINGLE_PARAM_BYTES: usize = 16 * 1024;

/// Structured result of bounded query/body parameter extraction, surfacing truncation
/// or structural/syntax failures so block modes can fail closed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParamExtractionReport {
    pub params: Vec<String>,
    pub query_truncated: bool,
    pub body_truncated: bool,
    pub multipart_truncated: bool,
    pub json_depth_or_nodes_exceeded: bool,
    pub malformed_json: bool,
}

impl ParamExtractionReport {
    /// Returns `true` if any bounded structural or count limit was exceeded during extraction.
    #[inline]
    pub const fn has_limit_exceeded(&self) -> bool {
        self.query_truncated
            || self.body_truncated
            || self.multipart_truncated
            || self.json_depth_or_nodes_exceeded
    }
}

/// Parses a W3C `traceparent` header (`00-<32hex>-<16hex>-<2hex>`) into lowercase `(trace_id, span_id)`.
pub fn parse_traceparent(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let span_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if version.len() != 2
        || trace_id.len() != 32
        || span_id.len() != 16
        || flags.len() != 2
        || version.eq_ignore_ascii_case("ff")
    {
        return None;
    }
    if !is_hex(version) || !is_hex(trace_id) || !is_hex(span_id) || !is_hex(flags) {
        return None;
    }
    if trace_id.bytes().all(|b| b == b'0') || span_id.bytes().all(|b| b == b'0') {
        return None;
    }
    Some((trace_id.to_ascii_lowercase(), span_id.to_ascii_lowercase()))
}

/// Generates a fresh W3C `traceparent` header value along with `(trace_id, span_id)`.
pub fn generate_traceparent() -> (String, String, String) {
    let mut trace_bytes = *Uuid::new_v4().as_bytes();
    if trace_bytes.iter().all(|&b| b == 0) {
        trace_bytes[0] = 1;
    }
    let span_uuid = *Uuid::new_v4().as_bytes();
    let mut span_bytes = [0u8; 8];
    span_bytes.copy_from_slice(&span_uuid[..8]);
    if span_bytes.iter().all(|&b| b == 0) {
        span_bytes[0] = 1;
    }
    let trace_id = hex_lower(&trace_bytes);
    let span_id = hex_lower(&span_bytes);
    let header = format!("00-{trace_id}-{span_id}-01");
    (header, trace_id, span_id)
}

/// Extracts a W3C `traceparent` embedded inside an SQLCommenter comment (`traceparent=...`).
pub fn extract_mysql_traceparent(sql_text: &str) -> Option<(String, String)> {
    let lower = sql_text.to_ascii_lowercase();
    let idx = lower.find("traceparent=")?;
    let rest = &sql_text[idx + "traceparent=".len()..];
    let trimmed = rest.trim_start_matches(['\'', '"']);
    let end = trimmed
        .find([' ', '\t', '\r', '\n', '*', '/', ';', '\'', '"', ','])
        .unwrap_or(trimmed.len());
    parse_traceparent(&trimmed[..end])
}

/// Extracts bounded parameter values from URL query string and request body
/// (`application/x-www-form-urlencoded`, `application/json`, and `multipart/form-data`),
/// using separate caps for query and body so query parameters cannot starve body inspection.
pub fn extract_request_params(
    query: &str,
    content_type: Option<&str>,
    body: &[u8],
) -> ParamExtractionReport {
    let mut query_collector = ParamCollector::new(MAX_QUERY_PARAMS);
    let mut body_collector = ParamCollector::new(MAX_BODY_PARAMS);
    let mut multipart_truncated = false;
    let mut json_depth_or_nodes_exceeded = false;
    let mut malformed_json = false;

    if !query.is_empty() {
        extract_urlencoded(query.as_bytes(), &mut query_collector);
    }

    if !body.is_empty()
        && let Some(ct_raw) = content_type
    {
        let media = ct_raw
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if media == "application/x-www-form-urlencoded" {
            extract_urlencoded(body, &mut body_collector);
        } else if media == "application/json" || media.ends_with("+json") {
            match serde_json::from_slice::<Value>(body) {
                Ok(parsed) => {
                    let mut visited = 0usize;
                    walk_json(
                        &parsed,
                        0,
                        &mut visited,
                        &mut body_collector,
                        &mut json_depth_or_nodes_exceeded,
                    );
                }
                Err(err) => {
                    if err.to_string().contains("recursion limit") {
                        json_depth_or_nodes_exceeded = true;
                    } else {
                        malformed_json = true;
                    }
                }
            }
        } else if media == "multipart/form-data"
            && let Some(boundary) = parse_multipart_boundary(ct_raw)
        {
            extract_multipart(
                body,
                &boundary,
                &mut body_collector,
                &mut multipart_truncated,
            );
        }
    }

    let query_truncated = query_collector.truncated;
    let body_truncated = body_collector.truncated;
    let mut params = query_collector.values;
    let mut seen = query_collector.seen;
    for val in body_collector.values {
        if seen.insert(val.clone()) {
            params.push(val);
        }
    }

    ParamExtractionReport {
        params,
        query_truncated,
        body_truncated,
        multipart_truncated,
        json_depth_or_nodes_exceeded,
        malformed_json,
    }
}

struct ParamCollector {
    cap: usize,
    seen: HashSet<String>,
    values: Vec<String>,
    truncated: bool,
}

impl ParamCollector {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            seen: HashSet::new(),
            values: Vec::new(),
            truncated: false,
        }
    }

    fn push(&mut self, raw: &str) {
        if raw.is_empty() {
            return;
        }
        if raw.len() > MAX_SINGLE_PARAM_BYTES {
            self.truncated = true;
        }
        let val = truncate_utf8(raw, MAX_SINGLE_PARAM_BYTES);
        if val.is_empty() {
            return;
        }
        if self.seen.contains(val) {
            return;
        }
        if self.values.len() >= self.cap {
            self.truncated = true;
            return;
        }
        let owned = val.to_string();
        self.seen.insert(owned.clone());
        self.values.push(owned);
    }
}

fn extract_urlencoded(bytes: &[u8], out: &mut ParamCollector) {
    let mut pairs_seen = 0usize;
    let max_raw_pairs = out.cap.saturating_mul(8);
    for pair in bytes.split(|&b| b == b'&') {
        if pair.is_empty() {
            continue;
        }
        pairs_seen += 1;
        if pairs_seen > max_raw_pairs {
            out.truncated = true;
            break;
        }
        let val_bytes = match pair.iter().position(|&b| b == b'=') {
            Some(eq) => &pair[eq + 1..],
            None => pair,
        };
        let (decoded, val_truncated) = decode_form_component(val_bytes);
        if val_truncated {
            out.truncated = true;
        }
        out.push(&decoded);
    }
}

fn decode_form_component(bytes: &[u8]) -> (String, bool) {
    let mut out = Vec::with_capacity(bytes.len().min(MAX_SINGLE_PARAM_BYTES));
    let mut i = 0usize;
    let mut truncated = false;
    while i < bytes.len() {
        if out.len() >= MAX_SINGLE_PARAM_BYTES {
            truncated = true;
            break;
        }
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    (String::from_utf8_lossy(&out).into_owned(), truncated)
}

fn walk_json(
    v: &Value,
    depth: usize,
    visited: &mut usize,
    out: &mut ParamCollector,
    depth_or_nodes_exceeded: &mut bool,
) {
    if depth > MAX_JSON_DEPTH {
        *depth_or_nodes_exceeded = true;
        return;
    }
    if *visited >= MAX_JSON_NODES {
        *depth_or_nodes_exceeded = true;
        return;
    }
    *visited += 1;
    match v {
        Value::String(s) => out.push(s),
        Value::Number(n) => out.push(&n.to_string()),
        Value::Array(items) => {
            if depth >= MAX_JSON_DEPTH {
                *depth_or_nodes_exceeded = true;
                return;
            }
            for item in items {
                if *visited >= MAX_JSON_NODES {
                    *depth_or_nodes_exceeded = true;
                    break;
                }
                walk_json(item, depth + 1, visited, out, depth_or_nodes_exceeded);
            }
        }
        Value::Object(map) => {
            if depth >= MAX_JSON_DEPTH {
                *depth_or_nodes_exceeded = true;
                return;
            }
            for (key, val) in map {
                if *visited >= MAX_JSON_NODES {
                    *depth_or_nodes_exceeded = true;
                    break;
                }
                out.push(key);
                walk_json(val, depth + 1, visited, out, depth_or_nodes_exceeded);
            }
        }
        Value::Null | Value::Bool(_) => {}
    }
}

fn parse_multipart_boundary(content_type: &str) -> Option<String> {
    for param in content_type.split(';').skip(1) {
        let Some((k, v)) = param.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("boundary") {
            let trimmed = v.trim();
            let unquoted = trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(trimmed);
            if !unquoted.is_empty() && unquoted.len() <= 200 {
                return Some(unquoted.to_string());
            }
        }
    }
    None
}

fn extract_multipart(
    body: &[u8],
    boundary: &str,
    out: &mut ParamCollector,
    multipart_truncated: &mut bool,
) {
    let delim = format!("--{boundary}");
    let delim_bytes = delim.as_bytes();

    let Some(mut pos) = find_subslice(body, delim_bytes) else {
        return;
    };
    pos += delim_bytes.len();

    let mut part_idx = 0usize;
    while pos < body.len() {
        // Final boundary marker `--<boundary>--`
        if body[pos..].starts_with(b"--") {
            break;
        }
        if part_idx >= MAX_MULTIPART_PARTS {
            *multipart_truncated = true;
            break;
        }
        part_idx += 1;

        if body[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if body[pos..].starts_with(b"\n") {
            pos += 1;
        }

        let next_delim_rel = find_subslice(&body[pos..], delim_bytes);
        let part_end = match next_delim_rel {
            Some(rel) => pos + rel,
            None => body.len(),
        };
        let mut part = &body[pos..part_end];
        if let Some(stripped) = part.strip_suffix(b"\r\n") {
            part = stripped;
        } else if let Some(stripped) = part.strip_suffix(b"\n") {
            part = stripped;
        }

        let (hdr_bytes, body_bytes) = if let Some(sep) = find_subslice(part, b"\r\n\r\n") {
            (&part[..sep], &part[sep + 4..])
        } else if let Some(sep) = find_subslice(part, b"\n\n") {
            (&part[..sep], &part[sep + 2..])
        } else {
            (&[][..], part)
        };

        if !hdr_bytes.is_empty() {
            let hdr_str = String::from_utf8_lossy(hdr_bytes);
            for line in hdr_str.lines() {
                if let Some((name, val)) = line.split_once(':')
                    && name.trim().eq_ignore_ascii_case("content-disposition")
                    && let Some(filename) = extract_disposition_filename(val)
                {
                    out.push(&filename);
                }
            }
        }

        if !body_bytes.is_empty() {
            let text = String::from_utf8_lossy(body_bytes);
            out.push(&text);
        }

        match next_delim_rel {
            Some(rel) => pos += rel + delim_bytes.len(),
            None => break,
        }
    }
}

fn extract_disposition_filename(header_val: &str) -> Option<String> {
    for part in header_val.split(';').skip(1) {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("filename") {
            let trimmed = v.trim();
            let unquoted = trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(trimmed);
            if !unquoted.is_empty() {
                return Some(unquoted.to_string());
            }
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn is_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_parses_w3c_traceparent() {
        let (hdr, tid, sid) = generate_traceparent();
        let (pt, ps) = parse_traceparent(&hdr).expect("valid traceparent");
        assert_eq!(pt, tid);
        assert_eq!(ps, sid);
        assert!(
            parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").is_none()
        );
        assert!(
            parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_none()
        );
    }

    #[test]
    fn extracts_urlencoded_json_and_bounded_multipart() {
        let form = extract_request_params(
            "a=O%27Reilly&b=Don%27t",
            Some("application/x-www-form-urlencoded"),
            b"msg=hello+world",
        );
        assert_eq!(form.params, vec!["O'Reilly", "Don't", "hello world"]);
        assert!(!form.has_limit_exceeded());
        assert!(!form.malformed_json);

        let json_report = extract_request_params(
            "",
            Some("application/json; charset=utf-8"),
            br#"{"user":{"name":"O'Reilly","items":["a","b",42]}}"#,
        );
        assert!(!json_report.has_limit_exceeded());
        assert!(!json_report.malformed_json);
        // Both object keys and scalar values are extracted.
        assert!(json_report.params.contains(&"user".to_string()));
        assert!(json_report.params.contains(&"name".to_string()));
        assert!(json_report.params.contains(&"items".to_string()));
        assert!(json_report.params.contains(&"O'Reilly".to_string()));
        assert!(json_report.params.contains(&"a".to_string()));
        assert!(json_report.params.contains(&"b".to_string()));
        assert!(json_report.params.contains(&"42".to_string()));

        let mut mp = String::new();
        for i in 0..150 {
            mp.push_str("--bnd123\r\nContent-Disposition: form-data; name=\"f");
            mp.push_str(&i.to_string());
            mp.push_str("\"\r\n\r\nval-");
            mp.push_str(&i.to_string());
            mp.push_str("\r\n");
        }
        mp.push_str("--bnd123--\r\n");
        let mp_report = extract_request_params(
            "",
            Some("multipart/form-data; boundary=\"bnd123\""),
            mp.as_bytes(),
        );
        assert_eq!(mp_report.params.len(), MAX_MULTIPART_PARTS);
        assert_eq!(mp_report.params[0], "val-0");
        assert_eq!(mp_report.params[127], "val-127");
        assert!(mp_report.multipart_truncated);
    }

    #[test]
    fn enforces_separate_query_body_caps_json_depth_and_lossy_multipart() {
        // 1. 128 query params must NOT starve POST JSON body extraction.
        let query = (0..128)
            .map(|i| format!("q{i}=v{i}"))
            .collect::<Vec<_>>()
            .join("&");
        let rep = extract_request_params(
            &query,
            Some("application/json"),
            br#"{"__xdr_key__":"__xdr_vpatch_test__"}"#,
        );
        assert!(!rep.query_truncated);
        assert!(!rep.body_truncated);
        assert!(!rep.has_limit_exceeded());
        assert!(rep.params.contains(&"__xdr_key__".to_string()));
        assert!(rep.params.contains(&"__xdr_vpatch_test__".to_string()));

        // 2. 17-deep and 129-deep JSON flag `json_depth_or_nodes_exceeded`.
        let deep17 = format!("{}\"leaf\"{}", "{\"a\":".repeat(17), "}".repeat(17));
        let r17 = extract_request_params("", Some("application/json"), deep17.as_bytes());
        assert!(r17.json_depth_or_nodes_exceeded);
        assert!(!r17.malformed_json);

        let deep129 = format!("{}\"leaf\"{}", "{\"a\":".repeat(129), "}".repeat(129));
        let r129 = extract_request_params("", Some("application/json"), deep129.as_bytes());
        assert!(r129.json_depth_or_nodes_exceeded);
        assert!(!r129.malformed_json);

        // 3. Invalid JSON sets `malformed_json`.
        let bad = extract_request_params("", Some("application/json"), b"{invalid json");
        assert!(bad.malformed_json);
        assert!(!bad.json_depth_or_nodes_exceeded);

        // 4. Leading 0xff byte in multipart field body is decoded lossily instead of dropped.
        let mut raw_mp = Vec::new();
        raw_mp.extend_from_slice(
            b"--bnd\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\n\xff__xdr_vpatch_test__\r\n--bnd--\r\n",
        );
        let mp_lossy =
            extract_request_params("", Some("multipart/form-data; boundary=bnd"), &raw_mp);
        assert!(!mp_lossy.has_limit_exceeded());
        assert!(
            mp_lossy
                .params
                .iter()
                .any(|v| v.contains("__xdr_vpatch_test__")),
            "0xff-prefixed multipart value dropped: {:?}",
            mp_lossy.params
        );
    }
}
