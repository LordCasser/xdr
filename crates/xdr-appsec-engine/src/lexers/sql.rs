//! Multi-dialect SQL lexical analyzer with request-input token-boundary alignment
//! and `ORDER BY` / `GROUP BY` identifier guard.

use crate::context::{RequestContext, SqlDialect};
use crate::fuel::{BudgetExceeded, Fuel};
use crate::lexers::{Finding, truncate_evidence};
use crate::policy::AppSecPolicy;

/// Coarse fuel stride (in bytes) when scanning opaque SQL comments, quoted string literals,
/// and whitespace runs so medium-sized literals or comment padding cannot starve the SQL lexer
/// while still guaranteeing strictly bounded linear-time termination.
const COARSE_SCAN_FUEL_STRIDE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenKind {
    Word,
    StringLit,
    Number,
    Comment,
    CondComment,
    Operator,
    Semicolon,
    LParen,
    RParen,
    Comma,
    Placeholder,
    Other,
}

impl TokenKind {
    #[inline]
    fn is_comment(self) -> bool {
        matches!(self, Self::Comment | Self::CondComment)
    }
}

#[derive(Clone, Copy, Debug)]
struct Token {
    kind: TokenKind,
    start: usize,
    end: usize,
}

impl Token {
    fn slice<'a>(&self, query: &'a str) -> &'a str {
        &query[self.start..self.end]
    }
}

/// Evaluates an SQL sink payload across all supported dialects.
pub(crate) fn analyze(
    dialect: SqlDialect,
    query: &str,
    parameterized: bool,
    req: Option<&RequestContext>,
    policy: &AppSecPolicy,
    fuel: &mut Fuel,
) -> Result<Option<Finding>, BudgetExceeded> {
    fuel.consume(1)?;
    if query.is_empty() {
        return Ok(None);
    }

    let params: &[String] = req.map(|r| r.param_values.as_slice()).unwrap_or(&[]);

    // Collect tainted parameter occurrences present literally in `query` (exact for >= 2 chars,
    // plus ASCII case-insensitive for >= 4 chars so uppercased/lowercased params cannot bypass).
    let mut tainted_spans: Vec<(usize, usize, &str)> = Vec::new();
    let mut query_lower: Option<String> = None;
    for p in params {
        fuel.consume(2)?;
        if p.len() < 2 {
            continue;
        }
        let mut search_from = 0usize;
        while search_from < query.len() && tainted_spans.len() < 32 {
            fuel.consume(1)?;
            let Some(rel) = query[search_from..].find(p.as_str()) else {
                break;
            };
            let abs_start = search_from + rel;
            let abs_end = abs_start + p.len();
            if !tainted_spans
                .iter()
                .any(|&(s, e, _)| s == abs_start && e == abs_end)
            {
                tainted_spans.push((abs_start, abs_end, p.as_str()));
            }
            search_from = abs_end;
        }

        if p.len() >= 4 && tainted_spans.len() < 32 {
            if query_lower.is_none() {
                fuel.consume_usize(query.len().min(4096))?;
                query_lower = Some(query.to_ascii_lowercase());
            }
            let q_lower = query_lower.as_deref().unwrap_or("");
            let p_lower = p.to_ascii_lowercase();
            let mut ci_from = 0usize;
            while ci_from < q_lower.len() && tainted_spans.len() < 32 {
                fuel.consume(1)?;
                let Some(rel) = q_lower[ci_from..].find(p_lower.as_str()) else {
                    break;
                };
                let abs_start = ci_from + rel;
                let abs_end = abs_start + p_lower.len();
                if !tainted_spans
                    .iter()
                    .any(|&(s, e, _)| s == abs_start && e == abs_end)
                {
                    tainted_spans.push((abs_start, abs_end, p.as_str()));
                }
                ci_from = abs_end;
            }
        }
    }

    let tokens = tokenize(dialect, query, fuel)?;

    // 1. Input-Token Boundary Alignment & ORDER BY / GROUP BY Identifier Guard.
    for &(span_start, span_end, raw_param) in &tainted_spans {
        fuel.consume(2)?;
        let covered_indices = covered_token_indices(&tokens, span_start, span_end, fuel)?;
        if covered_indices.is_empty() {
            continue;
        }
        let first_idx = covered_indices[0];

        // Check whether this interpolated parameter appears in an ORDER BY / GROUP BY slot.
        if is_in_order_or_group_by_slot(&tokens, query, first_idx, fuel)? {
            if !is_safe_order_by_expr(
                raw_param,
                &policy.sql_policy.allowed_order_by_columns,
                &policy.runtime_overrides.golang.allowed_order_by_columns,
                fuel,
            )? {
                return Ok(Some(Finding {
                    rule_id: "sql.order_by_injection".to_string(),
                    ioa_id: "IOA-APP-SQLI-002".to_string(),
                    category: "sql_injection".to_string(),
                    high_confidence: true,
                    detail: format!(
                        "tainted ORDER BY / GROUP BY expression violates identifier guard ({dialect:?})"
                    ),
                    evidence: truncate_evidence(raw_param, 180),
                }));
            }
            // Safe column identifier in ORDER BY / GROUP BY slot; do not misclassify `col DESC`.
            continue;
        }

        // Token-boundary escape check:
        // - Any tainted span overlapping a SQL Comment token (even a single token) is an escape.
        // - Any tainted span crossing a StringLit boundary into a second token is an escape.
        // - Any tainted span crossing >= 2 semantic tokens with a structural SQL token is an escape.
        let overlaps_comment = covered_indices
            .iter()
            .any(|&idx| tokens[idx].kind.is_comment());
        let crosses_string_lit = covered_indices.len() >= 2
            && covered_indices
                .iter()
                .any(|&idx| tokens[idx].kind == TokenKind::StringLit);

        if overlaps_comment
            || crosses_string_lit
            || (covered_indices.len() >= 2
                && has_structural_sql_token(&tokens, query, &covered_indices))
        {
            return Ok(Some(Finding {
                rule_id: "sql.token_escape".to_string(),
                ioa_id: "IOA-APP-SQLI-001".to_string(),
                category: "sql_injection".to_string(),
                high_confidence: true,
                detail: format!(
                    "request parameter escaped SQL token boundary across {} tokens ({dialect:?})",
                    covered_indices.len()
                ),
                evidence: truncate_evidence(raw_param, 180),
            }));
        }
    }

    // 2. Structural fallback for unambiguous SQLi patterns even without captured param_values
    // (and for hybrid parameterized queries whose SQL template itself contains structural exploits;
    // genuine bound parameter values live outside `query` so parameterized queries stay zero-FP).
    structural_fallback(&tokens, query, dialect, parameterized, fuel)
}

fn tokenize(
    dialect: SqlDialect,
    query: &str,
    fuel: &mut Fuel,
) -> Result<Vec<Token>, BudgetExceeded> {
    let bytes = query.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::with_capacity((len / 4).min(256));
    let mut i = 0usize;
    let mut cond_comment_depth = 0usize;

    while i < len {
        fuel.consume(1)?;
        let b = bytes[i];

        // Skip ASCII whitespace runs with coarse fuel metering.
        if b.is_ascii_whitespace() {
            let mut next_charge = i.saturating_add(COARSE_SCAN_FUEL_STRIDE);
            i += 1;
            while i < len && bytes[i].is_ascii_whitespace() {
                if i >= next_charge {
                    fuel.consume(1)?;
                    next_charge = i.saturating_add(COARSE_SCAN_FUEL_STRIDE);
                }
                i += 1;
            }
            continue;
        }

        // Closing delimiter `*/` of an open MySQL/MariaDB conditional comment (`/*!...*/` or `/*M!...*/`).
        if cond_comment_depth > 0 && b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
            tokens.push(Token {
                kind: TokenKind::CondComment,
                start: i,
                end: i + 2,
            });
            cond_comment_depth -= 1;
            i += 2;
            continue;
        }

        // Line comment: `--` (all dialects) or `#` (MySQL), using coarse fuel (1 per 64 bytes + exit).
        if (b == b'-' && i + 1 < len && bytes[i + 1] == b'-')
            || (dialect == SqlDialect::MySql && b == b'#')
        {
            let start = i;
            i += if b == b'-' { 2 } else { 1 };
            let mut next_charge = i.saturating_add(COARSE_SCAN_FUEL_STRIDE);
            while i < len && bytes[i] != b'\n' {
                if i >= next_charge {
                    fuel.consume(1)?;
                    next_charge = i.saturating_add(COARSE_SCAN_FUEL_STRIDE);
                }
                i += 1;
            }
            fuel.consume(1)?;
            tokens.push(Token {
                kind: TokenKind::Comment,
                start,
                end: i,
            });
            continue;
        }

        // MySQL/MariaDB executable conditional comment:
        // `/*![0-9]{0,6} <LIVE SQL> */` or `/*[Mm]![0-9]{0,6} <LIVE SQL> */`.
        // Tokenize the inner SQL content as live tokens instead of an opaque comment!
        if matches!(dialect, SqlDialect::MySql | SqlDialect::Ansi)
            && b == b'/'
            && i + 2 < len
            && bytes[i + 1] == b'*'
        {
            let cond_prefix_len = if bytes[i + 2] == b'!' {
                Some(3)
            } else if i + 3 < len && matches!(bytes[i + 2], b'M' | b'm') && bytes[i + 3] == b'!' {
                Some(4)
            } else {
                None
            };
            if let Some(prefix_len) = cond_prefix_len {
                let start = i;
                i += prefix_len;
                let mut digits = 0usize;
                while i < len && digits < 6 && bytes[i].is_ascii_digit() {
                    fuel.consume(1)?;
                    i += 1;
                    digits += 1;
                }
                tokens.push(Token {
                    kind: TokenKind::CondComment,
                    start,
                    end: i,
                });
                cond_comment_depth += 1;
                continue;
            }
        }

        // Block comment: `/* ... */` (nested in Postgres), using coarse fuel (1 per 64 bytes + exit).
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            let mut depth = 1usize;
            let mut next_charge = i.saturating_add(COARSE_SCAN_FUEL_STRIDE);
            while i < len && depth > 0 {
                if i >= next_charge {
                    fuel.consume(1)?;
                    next_charge = i.saturating_add(COARSE_SCAN_FUEL_STRIDE);
                }
                if dialect == SqlDialect::Postgres
                    && bytes[i] == b'/'
                    && i + 1 < len
                    && bytes[i + 1] == b'*'
                {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            fuel.consume(1)?;
            tokens.push(Token {
                kind: TokenKind::Comment,
                start,
                end: i,
            });
            continue;
        }

        // Postgres dollar-quoted string: `$$...$$` or `$tag$...$tag$`, using coarse fuel.
        if dialect == SqlDialect::Postgres
            && b == b'$'
            && let Some((tag_end, is_placeholder)) = scan_pg_dollar_tag(bytes, i)
        {
            fuel.consume_usize(tag_end - i)?;
            if is_placeholder {
                tokens.push(Token {
                    kind: TokenKind::Placeholder,
                    start: i,
                    end: tag_end,
                });
                i = tag_end;
                continue;
            }
            let start = i;
            let tag = &bytes[i..tag_end];
            i = tag_end;
            let mut next_charge = i.saturating_add(COARSE_SCAN_FUEL_STRIDE);
            while i < len {
                if i >= next_charge {
                    fuel.consume(1)?;
                    next_charge = i.saturating_add(COARSE_SCAN_FUEL_STRIDE);
                }
                if bytes[i] == b'$' && i + tag.len() <= len && &bytes[i..i + tag.len()] == tag {
                    i += tag.len();
                    break;
                }
                i += 1;
            }
            fuel.consume(1)?;
            tokens.push(Token {
                kind: TokenKind::StringLit,
                start,
                end: i,
            });
            continue;
        }

        // Single-quoted string literal `'...'`, using coarse fuel (1 per 64 bytes + exit).
        if b == b'\'' {
            let start = i;
            let backslash_escape = dialect == SqlDialect::MySql
                || (dialect == SqlDialect::Postgres
                    && start > 0
                    && matches!(bytes[start - 1], b'e' | b'E'));
            i += 1;
            let mut next_charge = i.saturating_add(COARSE_SCAN_FUEL_STRIDE);
            while i < len {
                if i >= next_charge {
                    fuel.consume(1)?;
                    next_charge = i.saturating_add(COARSE_SCAN_FUEL_STRIDE);
                }
                if backslash_escape && bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'\'' {
                    if i + 1 < len && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            fuel.consume(1)?;
            tokens.push(Token {
                kind: TokenKind::StringLit,
                start,
                end: i,
            });
            continue;
        }

        // Double-quoted literal (MySQL) or quoted identifier (ANSI/Postgres/SQLite/MSSQL),
        // using coarse fuel (1 per 64 bytes + exit).
        if b == b'"' {
            let start = i;
            let backslash_escape = dialect == SqlDialect::MySql;
            i += 1;
            let mut next_charge = i.saturating_add(COARSE_SCAN_FUEL_STRIDE);
            while i < len {
                if i >= next_charge {
                    fuel.consume(1)?;
                    next_charge = i.saturating_add(COARSE_SCAN_FUEL_STRIDE);
                }
                if backslash_escape && bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    if i + 1 < len && bytes[i + 1] == b'"' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            fuel.consume(1)?;
            let kind = if dialect == SqlDialect::MySql {
                TokenKind::StringLit
            } else {
                TokenKind::Word
            };
            tokens.push(Token {
                kind,
                start,
                end: i,
            });
            continue;
        }

        // MySQL / SQLite backtick identifier `` `...` ``.
        if b == b'`' && matches!(dialect, SqlDialect::MySql | SqlDialect::Sqlite) {
            let start = i;
            i += 1;
            while i < len {
                fuel.consume(1)?;
                if bytes[i] == b'`' {
                    if i + 1 < len && bytes[i + 1] == b'`' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Word,
                start,
                end: i,
            });
            continue;
        }

        // MSSQL / SQLite bracketed identifier `[...]` (MSSQL escapes literal `]` as `]]`).
        if b == b'[' && matches!(dialect, SqlDialect::Mssql | SqlDialect::Sqlite) {
            let start = i;
            i += 1;
            while i < len {
                fuel.consume(1)?;
                if bytes[i] == b']' {
                    if dialect == SqlDialect::Mssql && i + 1 < len && bytes[i + 1] == b']' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Word,
                start,
                end: i,
            });
            continue;
        }

        // Placeholders: `?`, `%s`, `$1`, `:name`, `@name`.
        if b == b'?' {
            tokens.push(Token {
                kind: TokenKind::Placeholder,
                start: i,
                end: i + 1,
            });
            i += 1;
            continue;
        }
        if b == b'%' && i + 1 < len && bytes[i + 1] == b's' {
            tokens.push(Token {
                kind: TokenKind::Placeholder,
                start: i,
                end: i + 2,
            });
            i += 2;
            continue;
        }
        if (b == b'$' || b == b':' || b == b'@')
            && i + 1 < len
            && (bytes[i + 1].is_ascii_alphanumeric() || bytes[i + 1] == b'_')
        {
            let start = i;
            i += 2;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                fuel.consume(1)?;
                i += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Placeholder,
                start,
                end: i,
            });
            continue;
        }

        // Numeric literal (including hex `0x...` and float).
        if b.is_ascii_digit() {
            let start = i;
            i += 1;
            if b == b'0' && i < len && matches!(bytes[i], b'x' | b'X') {
                i += 1;
                while i < len && bytes[i].is_ascii_hexdigit() {
                    fuel.consume(1)?;
                    i += 1;
                }
            } else {
                while i < len && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                    fuel.consume(1)?;
                    i += 1;
                }
            }
            tokens.push(Token {
                kind: TokenKind::Number,
                start,
                end: i,
            });
            continue;
        }

        // Word (keyword or identifier).
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len
                && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
            {
                fuel.consume(1)?;
                i += 1;
            }
            tokens.push(Token {
                kind: TokenKind::Word,
                start,
                end: i,
            });
            continue;
        }

        // Punctuation and operators.
        match b {
            b';' => {
                tokens.push(Token {
                    kind: TokenKind::Semicolon,
                    start: i,
                    end: i + 1,
                });
                i += 1;
            }
            b'(' => {
                tokens.push(Token {
                    kind: TokenKind::LParen,
                    start: i,
                    end: i + 1,
                });
                i += 1;
            }
            b')' => {
                tokens.push(Token {
                    kind: TokenKind::RParen,
                    start: i,
                    end: i + 1,
                });
                i += 1;
            }
            b',' => {
                tokens.push(Token {
                    kind: TokenKind::Comma,
                    start: i,
                    end: i + 1,
                });
                i += 1;
            }
            b'=' | b'<' | b'>' | b'!' | b'|' | b'&' | b'+' | b'-' | b'*' | b'/' => {
                let start = i;
                i += 1;
                if i < len
                    && matches!(
                        (b, bytes[i]),
                        (b'!', b'=')
                            | (b'<', b'>')
                            | (b'<', b'=')
                            | (b'>', b'=')
                            | (b'|', b'|')
                            | (b'&', b'&')
                    )
                {
                    i += 1;
                }
                tokens.push(Token {
                    kind: TokenKind::Operator,
                    start,
                    end: i,
                });
            }
            _ => {
                tokens.push(Token {
                    kind: TokenKind::Other,
                    start: i,
                    end: i + 1,
                });
                i += 1;
            }
        }
    }

    Ok(tokens)
}

/// Scans a Postgres `$tag$` or `$1` prefix starting at `pos` (`bytes[pos] == b'$'`).
/// Returns `Some((end_pos, is_numeric_placeholder))`.
fn scan_pg_dollar_tag(bytes: &[u8], pos: usize) -> Option<(usize, bool)> {
    let len = bytes.len();
    if pos + 1 >= len {
        return None;
    }
    if bytes[pos + 1] == b'$' {
        return Some((pos + 2, false));
    }
    if bytes[pos + 1].is_ascii_digit() {
        let mut j = pos + 2;
        while j < len && bytes[j].is_ascii_digit() {
            j += 1;
        }
        return Some((j, true));
    }
    if bytes[pos + 1].is_ascii_alphabetic() || bytes[pos + 1] == b'_' {
        let mut j = pos + 2;
        // PostgreSQL `NAMEDATALEN` allows dollar tags up to 64 bytes between `$` delimiters.
        let max_end = (pos + 1 + 64).min(len);
        while j < max_end && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
            j += 1;
        }
        if j < len && bytes[j] == b'$' {
            return Some((j + 1, false));
        }
    }
    None
}

fn covered_token_indices(
    tokens: &[Token],
    span_start: usize,
    span_end: usize,
    fuel: &mut Fuel,
) -> Result<Vec<usize>, BudgetExceeded> {
    let mut out = Vec::new();
    for (idx, tok) in tokens.iter().enumerate() {
        fuel.consume(1)?;
        if tok.end > span_start && tok.start < span_end {
            out.push(idx);
        } else if tok.start >= span_end {
            break;
        }
    }
    Ok(out)
}

fn is_in_order_or_group_by_slot(
    tokens: &[Token],
    query: &str,
    first_idx: usize,
    fuel: &mut Fuel,
) -> Result<bool, BudgetExceeded> {
    // Walk backwards from `first_idx` across simple column-list tokens (`Word`, `.`, `,`, `ASC`, `DESC`)
    // looking for `ORDER BY` or `GROUP BY`.
    let mut idx = first_idx;
    let mut steps = 0usize;
    while idx > 0 && steps < 64 {
        fuel.consume(1)?;
        idx -= 1;
        steps += 1;
        let tok = tokens[idx];
        if tok.kind.is_comment() {
            continue;
        }
        if tok.kind == TokenKind::Word && tok.slice(query).eq_ignore_ascii_case("BY") && idx > 0 {
            let mut prev = idx - 1;
            while prev > 0 && tokens[prev].kind.is_comment() {
                prev -= 1;
            }
            if tokens[prev].kind == TokenKind::Word {
                let w = tokens[prev].slice(query);
                if w.eq_ignore_ascii_case("ORDER") || w.eq_ignore_ascii_case("GROUP") {
                    return Ok(true);
                }
            }
        }
        // Only continue backward through valid ORDER/GROUP BY list elements.
        let ok_continue = match tok.kind {
            TokenKind::Comma => true,
            TokenKind::Other if tok.slice(query) == "." => true,
            TokenKind::Word => {
                let w = tok.slice(query);
                !w.eq_ignore_ascii_case("SELECT")
                    && !w.eq_ignore_ascii_case("FROM")
                    && !w.eq_ignore_ascii_case("WHERE")
                    && !w.eq_ignore_ascii_case("HAVING")
                    && !w.eq_ignore_ascii_case("LIMIT")
                    && !w.eq_ignore_ascii_case("UNION")
            }
            _ => false,
        };
        if !ok_continue {
            break;
        }
    }
    Ok(false)
}

fn is_safe_order_by_expr(
    raw: &str,
    top_allowed_columns: &[String],
    golang_allowed_columns: &[String],
    fuel: &mut Fuel,
) -> Result<bool, BudgetExceeded> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    // Reject any character outside `[A-Za-z0-9_.,\s]`.
    for b in trimmed.bytes() {
        fuel.consume(1)?;
        let ok = b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b',' | b' ' | b'\t');
        if !ok {
            return Ok(false);
        }
    }

    let has_allowlist = !top_allowed_columns.is_empty() || !golang_allowed_columns.is_empty();

    // Validate each comma-separated item: `<ident(.ident)*> [ASC|DESC]`.
    for item in trimmed.split(',') {
        fuel.consume(1)?;
        let parts: Vec<&str> = item.split_whitespace().collect();
        if parts.is_empty() || parts.len() > 2 {
            return Ok(false);
        }
        let col = parts[0];
        if !is_safe_dotted_identifier(col) {
            return Ok(false);
        }
        if let Some(dir) = parts.get(1)
            && !dir.eq_ignore_ascii_case("ASC")
            && !dir.eq_ignore_ascii_case("DESC")
        {
            return Ok(false);
        }
        if has_allowlist
            && !top_allowed_columns
                .iter()
                .chain(golang_allowed_columns.iter())
                .any(|allowed| allowed.eq_ignore_ascii_case(col))
        {
            return Ok(false);
        }
    }

    Ok(true)
}

fn is_safe_dotted_identifier(ident: &str) -> bool {
    if ident.is_empty() {
        return false;
    }
    // Disallow dangerous SQL keywords masquerading as column names.
    if matches_sql_control_keyword(ident) {
        return false;
    }
    for segment in ident.split('.') {
        let bytes = segment.as_bytes();
        if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
            return false;
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return false;
        }
    }
    true
}

fn matches_sql_control_keyword(word: &str) -> bool {
    let upper = word.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "SELECT"
            | "UNION"
            | "DROP"
            | "DELETE"
            | "UPDATE"
            | "INSERT"
            | "EXEC"
            | "EXECUTE"
            | "WAITFOR"
            | "SLEEP"
            | "PG_SLEEP"
            | "BENCHMARK"
            | "EXTRACTVALUE"
            | "UPDATEXML"
            | "CASE"
            | "WHEN"
            | "THEN"
            | "ELSE"
            | "INTO"
            | "OUTFILE"
            | "DUMPFILE"
            | "LOAD_FILE"
            | "HAVING"
            | "OR"
            | "AND"
            | "LIKE"
            | "RLIKE"
            | "REGEXP"
            | "IS"
            | "NOT"
            | "NULL"
            | "XOR"
            | "DIV"
            | "MOD"
            | "BETWEEN"
            | "LIMIT"
            | "OFFSET"
            | "EXISTS"
            | "IN"
            | "TRUE"
            | "FALSE"
            | "FROM"
            | "WHERE"
            | "JOIN"
            | "FOR"
    )
}

fn has_structural_sql_token(tokens: &[Token], query: &str, covered: &[usize]) -> bool {
    for &idx in covered {
        let tok = tokens[idx];
        match tok.kind {
            TokenKind::Comment
            | TokenKind::CondComment
            | TokenKind::Semicolon
            | TokenKind::Operator
            | TokenKind::LParen => {
                return true;
            }
            TokenKind::Word if matches_sql_control_keyword(tok.slice(query)) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// Unambiguous structural SQLi signatures for queries without captured parameter taint
/// (and high-confidence structural exploit checks on hybrid parameterized queries).
fn structural_fallback(
    tokens: &[Token],
    query: &str,
    dialect: SqlDialect,
    parameterized: bool,
    fuel: &mut Fuel,
) -> Result<Option<Finding>, BudgetExceeded> {
    // Filter out comments for sequence matching while distinguishing executable conditional
    // comments (`/*!...*/`, `/*M!...*/`) from ordinary comments (`/*traceparent=...*/`, `--`, `#`).
    let mut seq: Vec<Token> = Vec::with_capacity(tokens.len());
    let mut has_comment = false;
    let mut has_cond_comment = false;
    for &t in tokens {
        fuel.consume(1)?;
        match t.kind {
            TokenKind::Comment => has_comment = true,
            TokenKind::CondComment => has_cond_comment = true,
            _ => seq.push(t),
        }
    }

    let n = seq.len();
    for i in 0..n {
        fuel.consume(1)?;
        let tok = seq[i];

        // 1. Stacked query: `; <dangerous statement verb>`
        if tok.kind == TokenKind::Semicolon && i + 1 < n {
            let next = seq[i + 1];
            if next.kind == TokenKind::Word {
                let w = next.slice(query).to_ascii_uppercase();
                if matches!(
                    w.as_str(),
                    "DROP"
                        | "DELETE"
                        | "UPDATE"
                        | "INSERT"
                        | "ALTER"
                        | "TRUNCATE"
                        | "EXEC"
                        | "EXECUTE"
                        | "XP_CMDSHELL"
                        | "WAITFOR"
                        | "GRANT"
                        | "REVOKE"
                        | "SHUTDOWN"
                        | "ATTACH"
                        | "COPY"
                        | "SELECT"
                        | "CALL"
                        | "CREATE"
                        | "DO"
                        | "SET"
                        | "DECLARE"
                ) {
                    return Ok(Some(Finding {
                        rule_id: "sql.stacked_query".to_string(),
                        ioa_id: "IOA-APP-SQLI-003".to_string(),
                        category: "sql_injection".to_string(),
                        high_confidence: true,
                        detail: format!(
                            "stacked SQL statement detected after semicolon ({dialect:?})"
                        ),
                        evidence: truncate_evidence(query, 180),
                    }));
                }
            }
        }

        if tok.kind != TokenKind::Word {
            continue;
        }
        let w = tok.slice(query).to_ascii_uppercase();

        // 2. UNION [ALL|DISTINCT] [(]* SELECT
        if w == "UNION" && i + 1 < n {
            let mut j = i + 1;
            let mut has_qualifier = false;
            if seq[j].kind == TokenKind::Word
                && (seq[j].slice(query).eq_ignore_ascii_case("ALL")
                    || seq[j].slice(query).eq_ignore_ascii_case("DISTINCT"))
            {
                has_qualifier = true;
                j += 1;
            }
            let had_lparen = j < n && seq[j].kind == TokenKind::LParen;
            while j < n && seq[j].kind == TokenKind::LParen {
                j += 1;
            }
            if j < n
                && seq[j].kind == TokenKind::Word
                && seq[j].slice(query).eq_ignore_ascii_case("SELECT")
            {
                let high_conf = has_qualifier || had_lparen || has_comment || has_cond_comment;
                // On parameterized queries, avoid flagging benign `UNION [ALL] SELECT` templates
                // (including OTel SQLCommenter comments like `/*traceparent=...*/`) unless
                // accompanied by an executable MySQL/MariaDB conditional comment (`/*!...*/` or
                // `/*M!...*/`).
                if !parameterized || has_cond_comment {
                    return Ok(Some(Finding {
                        rule_id: "sql.union_select".to_string(),
                        ioa_id: "IOA-APP-SQLI-004".to_string(),
                        category: "sql_injection".to_string(),
                        high_confidence: high_conf,
                        detail: format!("UNION SELECT injection pattern detected ({dialect:?})"),
                        evidence: truncate_evidence(query, 180),
                    }));
                }
            }
        }

        // 3. INTO OUTFILE / INTO DUMPFILE
        if w == "INTO" && i + 1 < n && seq[i + 1].kind == TokenKind::Word {
            let next = seq[i + 1].slice(query).to_ascii_uppercase();
            if next == "OUTFILE" || next == "DUMPFILE" {
                return Ok(Some(Finding {
                    rule_id: "sql.file_export".to_string(),
                    ioa_id: "IOA-APP-SQLI-005".to_string(),
                    category: "sql_injection".to_string(),
                    high_confidence: true,
                    detail: format!("SQL file export clause INTO {next} detected ({dialect:?})"),
                    evidence: truncate_evidence(query, 180),
                }));
            }
        }

        // 4. Time-blind & file-read/error-based SQL functions
        if matches!(
            w.as_str(),
            "SLEEP" | "PG_SLEEP" | "BENCHMARK" | "LOAD_FILE" | "EXTRACTVALUE" | "UPDATEXML"
        ) && i + 1 < n
            && seq[i + 1].kind == TokenKind::LParen
        {
            return Ok(Some(Finding {
                rule_id: "sql.dangerous_function".to_string(),
                ioa_id: "IOA-APP-SQLI-006".to_string(),
                category: "sql_injection".to_string(),
                high_confidence: true,
                detail: format!("high-risk SQL function {w}() detected ({dialect:?})"),
                evidence: truncate_evidence(query, 180),
            }));
        }

        // 5. MSSQL WAITFOR DELAY / xp_cmdshell
        if w == "WAITFOR"
            && i + 1 < n
            && seq[i + 1].kind == TokenKind::Word
            && seq[i + 1].slice(query).eq_ignore_ascii_case("DELAY")
        {
            return Ok(Some(Finding {
                rule_id: "sql.time_blind".to_string(),
                ioa_id: "IOA-APP-SQLI-006".to_string(),
                category: "sql_injection".to_string(),
                high_confidence: true,
                detail: format!("WAITFOR DELAY time-blind SQLi pattern detected ({dialect:?})"),
                evidence: truncate_evidence(query, 180),
            }));
        }
        if w == "XP_CMDSHELL" {
            return Ok(Some(Finding {
                rule_id: "sql.xp_cmdshell".to_string(),
                ioa_id: "IOA-APP-SQLI-007".to_string(),
                category: "sql_injection".to_string(),
                high_confidence: true,
                detail: "MSSQL xp_cmdshell execution attempt detected".to_string(),
                evidence: truncate_evidence(query, 180),
            }));
        }

        // 6. Generalized boolean tautologies: `OR 1=1`, `OR '1'='1'`, `OR 1<2`, `OR 1!=2`,
        // `OR TRUE`, `OR (1)=(1)`, `OR 1 LIKE 1`, `OR NOT FALSE`, `OR 1 IS NOT NULL`.
        if w == "OR" && is_boolean_tautology(&seq, query, i) {
            return Ok(Some(Finding {
                rule_id: "sql.boolean_tautology".to_string(),
                ioa_id: "IOA-APP-SQLI-008".to_string(),
                category: "sql_injection".to_string(),
                high_confidence: true,
                detail: format!("SQL boolean tautology detected ({dialect:?})"),
                evidence: truncate_evidence(query, 180),
            }));
        }
    }

    Ok(None)
}

/// Unwraps optional surrounding parentheses around a single operand token starting at `pos`.
/// Returns `Some((token, next_pos))` where `next_pos` is the index immediately after any
/// matching closing parentheses consumed for that operand.
fn read_operand_atom(seq: &[Token], mut pos: usize) -> Option<(Token, usize)> {
    let n = seq.len();
    let mut open_parens = 0usize;
    while pos < n && seq[pos].kind == TokenKind::LParen {
        open_parens += 1;
        pos += 1;
    }
    if pos >= n {
        return None;
    }
    let atom = seq[pos];
    pos += 1;
    let mut close_parens = 0usize;
    while pos < n && close_parens < open_parens && seq[pos].kind == TokenKind::RParen {
        close_parens += 1;
        pos += 1;
    }
    Some((atom, pos))
}

fn is_boolean_tautology(seq: &[Token], query: &str, or_idx: usize) -> bool {
    let n = seq.len();
    let Some((lhs, next_pos)) = read_operand_atom(seq, or_idx + 1) else {
        return false;
    };

    // `OR TRUE` / `OR (TRUE)` (without comparing against a non-literal column like `OR TRUE = col`).
    if lhs.kind == TokenKind::Word && lhs.slice(query).eq_ignore_ascii_case("TRUE") {
        if next_pos >= n {
            return true;
        }
        let after = seq[next_pos];
        if after.kind != TokenKind::Operator {
            return true;
        }
        if let Some((rhs, _)) = read_operand_atom(seq, next_pos + 1)
            && rhs.kind == TokenKind::Word
        {
            let op_str = after.slice(query);
            let rhs_str = rhs.slice(query);
            if op_str == "=" && rhs_str.eq_ignore_ascii_case("TRUE") {
                return true;
            }
            if matches!(op_str, "!=" | "<>") && rhs_str.eq_ignore_ascii_case("FALSE") {
                return true;
            }
        }
        return false;
    }

    // `OR NOT FALSE` / `OR (NOT FALSE)`.
    if lhs.kind == TokenKind::Word
        && lhs.slice(query).eq_ignore_ascii_case("NOT")
        && let Some((neg_atom, _)) = read_operand_atom(seq, next_pos)
        && neg_atom.kind == TokenKind::Word
        && neg_atom.slice(query).eq_ignore_ascii_case("FALSE")
    {
        return true;
    }

    // Remaining forms require a literal LHS (`Number` or `StringLit`).
    if !matches!(lhs.kind, TokenKind::Number | TokenKind::StringLit) || next_pos >= n {
        return false;
    }

    let op = seq[next_pos];

    // `OR <literal> IS NOT NULL`.
    if op.kind == TokenKind::Word
        && op.slice(query).eq_ignore_ascii_case("IS")
        && next_pos + 2 < n
        && seq[next_pos + 1].kind == TokenKind::Word
        && seq[next_pos + 1].slice(query).eq_ignore_ascii_case("NOT")
        && seq[next_pos + 2].kind == TokenKind::Word
        && seq[next_pos + 2].slice(query).eq_ignore_ascii_case("NULL")
    {
        return true;
    }

    let Some((rhs, _)) = read_operand_atom(seq, next_pos + 1) else {
        return false;
    };

    let is_like = op.kind == TokenKind::Word
        && (op.slice(query).eq_ignore_ascii_case("LIKE")
            || op.slice(query).eq_ignore_ascii_case("RLIKE")
            || op.slice(query).eq_ignore_ascii_case("REGEXP"));

    if is_like {
        if rhs.kind == TokenKind::StringLit {
            let rhs_unquoted = strip_sql_quotes(rhs.slice(query));
            if rhs_unquoted == "%" {
                return true;
            }
        }
        if lhs.kind == TokenKind::Number && rhs.kind == TokenKind::Number {
            return compare_sql_numbers(lhs.slice(query), rhs.slice(query)) == Some(0);
        }
        if lhs.kind == TokenKind::StringLit && rhs.kind == TokenKind::StringLit {
            return strip_sql_quotes(lhs.slice(query)) == strip_sql_quotes(rhs.slice(query));
        }
        return false;
    }

    if op.kind != TokenKind::Operator {
        return false;
    }

    let cmp = match (lhs.kind, rhs.kind) {
        (TokenKind::Number, TokenKind::Number) => {
            compare_sql_numbers(lhs.slice(query), rhs.slice(query))
        }
        (TokenKind::StringLit, TokenKind::StringLit) => {
            let l = strip_sql_quotes(lhs.slice(query));
            let r = strip_sql_quotes(rhs.slice(query));
            Some(match l.cmp(r) {
                core::cmp::Ordering::Less => -1,
                core::cmp::Ordering::Equal => 0,
                core::cmp::Ordering::Greater => 1,
            })
        }
        _ => None,
    };

    let Some(ord) = cmp else {
        return false;
    };

    match op.slice(query) {
        "=" => ord == 0,
        "!=" | "<>" => ord != 0,
        "<" => ord < 0,
        "<=" => ord <= 0,
        ">" => ord > 0,
        ">=" => ord >= 0,
        _ => false,
    }
}

fn strip_sql_quotes(lit: &str) -> &str {
    if lit.len() >= 2
        && ((lit.starts_with('\'') && lit.ends_with('\''))
            || (lit.starts_with('"') && lit.ends_with('"')))
    {
        &lit[1..lit.len() - 1]
    } else {
        lit
    }
}

fn parse_sql_i128(s: &str) -> Option<i128> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i128::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<i128>().ok()
    }
}

fn compare_sql_numbers(a: &str, b: &str) -> Option<i8> {
    if let (Some(ai), Some(bi)) = (parse_sql_i128(a), parse_sql_i128(b)) {
        return Some(match ai.cmp(&bi) {
            core::cmp::Ordering::Less => -1,
            core::cmp::Ordering::Equal => 0,
            core::cmp::Ordering::Greater => 1,
        });
    }
    if let (Ok(af), Ok(bf)) = (a.parse::<f64>(), b.parse::<f64>())
        && af.is_finite()
        && bf.is_finite()
    {
        return af.partial_cmp(&bf).map(|o| match o {
            core::cmp::Ordering::Less => -1,
            core::cmp::Ordering::Equal => 0,
            core::cmp::Ordering::Greater => 1,
        });
    }
    None
}
