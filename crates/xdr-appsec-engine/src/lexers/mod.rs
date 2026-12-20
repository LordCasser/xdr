//! Deterministic linear-time lexers and binary format analyzers.
//!
//! Every scanner strictly meters work via [`crate::fuel::Fuel`] and never uses `unsafe`.

pub(crate) mod deser;
pub(crate) mod jvm_class;
pub(crate) mod path;
pub(crate) mod py_pickle;
pub(crate) mod shell;
pub(crate) mod sql;
pub(crate) mod ssrf;

/// Internal analyzer detection before policy-mode adjudication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Finding {
    pub rule_id: String,
    pub ioa_id: String,
    pub category: String,
    pub high_confidence: bool,
    pub detail: String,
    pub evidence: String,
}

/// Truncates a string to at most `max_bytes` on a valid UTF-8 char boundary.
pub(crate) fn truncate_evidence(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 3);
    out.push_str(&input[..end]);
    out.push_str("...");
    out
}
