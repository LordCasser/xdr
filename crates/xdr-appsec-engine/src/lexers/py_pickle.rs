//! Deterministic Python Pickle v0–v5 VM opcode linear scanner.
//!
//! Walks all standard Pickle opcodes safely without executing anything, maintaining a
//! true typed VM value stack (`Str` / `Mark` / `Other`) and memo table to faithfully
//! resolve `STACK_GLOBAL` (`0x93`) across `POP`/`POP_MARK`/`DUP`/`MEMOIZE`/`GET` alongside
//! v0 `GLOBAL` (`c`) and `INST` (`i`) opcodes.

use std::collections::BTreeMap;

use crate::fuel::{BudgetExceeded, Fuel};
use crate::lexers::{Finding, truncate_evidence};
use crate::policy::PythonPolicyOverrides;

const MAX_STACK_DEPTH: usize = 4096;
const MAX_MEMO_ENTRIES: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
enum StackItem {
    Str(String),
    Mark,
    Other,
}

/// Scans raw Python Pickle bytes (protocol versions 0 through 5) for dangerous callables.
pub(crate) fn analyze(
    data: &[u8],
    overrides: &PythonPolicyOverrides,
    fuel: &mut Fuel,
) -> Result<Option<Finding>, BudgetExceeded> {
    fuel.consume(2)?;
    if data.is_empty() {
        return Ok(None);
    }

    let len = data.len();
    let mut pos = 0usize;
    let mut stack: Vec<StackItem> = Vec::with_capacity(32);
    let mut memo: BTreeMap<u32, StackItem> = BTreeMap::new();
    let mut next_memo_id: u32 = 0;
    let mut saw_ext_registry = false;

    while pos < len {
        fuel.consume(1)?;
        let op = data[pos];
        pos += 1;

        match op {
            // STOP ('.') terminates the Pickle VM stream.
            b'.' => break,

            // PROTO (0x80): 1-byte protocol version.
            0x80 => {
                if pos >= len {
                    break;
                }
                pos += 1;
            }

            // FRAME (0x95): 8-byte LE frame length prefix; opcodes follow immediately.
            0x95 => {
                if pos + 8 > len {
                    break;
                }
                pos += 8;
            }

            // GLOBAL ('c'): two newline-terminated lines (`module\nname\n`), pushes callable.
            b'c' => {
                let Some((module, next_pos)) = read_line(data, pos, fuel)? else {
                    break;
                };
                let Some((attr, next_pos2)) = read_line(data, next_pos, fuel)? else {
                    break;
                };
                pos = next_pos2;
                push_stack(&mut stack, StackItem::Other);
                if let Some(finding) = check_callable(&module, &attr, "GLOBAL", overrides, fuel)? {
                    return Ok(Some(finding));
                }
            }

            // INST ('i'): two newline-terminated lines (`module\nname\n`), pops to MARK, pushes inst.
            b'i' => {
                let Some((module, next_pos)) = read_line(data, pos, fuel)? else {
                    break;
                };
                let Some((attr, next_pos2)) = read_line(data, next_pos, fuel)? else {
                    break;
                };
                pos = next_pos2;
                pop_to_mark(&mut stack);
                push_stack(&mut stack, StackItem::Other);
                if let Some(finding) = check_callable(&module, &attr, "INST", overrides, fuel)? {
                    return Ok(Some(finding));
                }
            }

            // STACK_GLOBAL (0x93): pops (attr, module) from top of value stack, pushes callable.
            0x93 => {
                let attr_item = stack.pop();
                let mod_item = stack.pop();
                push_stack(&mut stack, StackItem::Other);
                if let (Some(StackItem::Str(module)), Some(StackItem::Str(attr))) =
                    (mod_item, attr_item)
                    && let Some(finding) =
                        check_callable(&module, &attr, "STACK_GLOBAL", overrides, fuel)?
                {
                    return Ok(Some(finding));
                }
            }

            // SHORT_BINUNICODE (0x8c) & SHORT_BINSTRING ('U'): 1-byte length + string bytes.
            0x8c | b'U' => {
                let Some(&slen) = data.get(pos) else {
                    break;
                };
                pos += 1;
                let n = usize::from(slen);
                fuel.consume_usize(n.max(1))?;
                let Some(slice) = data.get(pos..pos.saturating_add(n)) else {
                    break;
                };
                pos += n;
                push_stack(
                    &mut stack,
                    StackItem::Str(String::from_utf8_lossy(slice).into_owned()),
                );
            }

            // BINUNICODE ('X') & BINSTRING ('T'): 4-byte LE length + string bytes.
            b'X' | b'T' => {
                let Some(n) = read_u32_le(data, pos) else {
                    break;
                };
                pos += 4;
                let n_usize = n as usize;
                fuel.consume_usize(n_usize.max(1))?;
                let Some(end) = pos.checked_add(n_usize) else {
                    break;
                };
                let Some(slice) = data.get(pos..end) else {
                    break;
                };
                pos = end;
                push_stack(
                    &mut stack,
                    StackItem::Str(String::from_utf8_lossy(slice).into_owned()),
                );
            }

            // BINUNICODE8 (0x8d): 8-byte LE length + string bytes.
            0x8d => {
                let Some(n) = read_u64_le(data, pos) else {
                    break;
                };
                pos += 8;
                let Ok(n_usize) = usize::try_from(n) else {
                    return Err(crate::fuel::BudgetExceeded);
                };
                fuel.consume_usize(n_usize.max(1))?;
                let Some(end) = pos.checked_add(n_usize) else {
                    break;
                };
                let Some(slice) = data.get(pos..end) else {
                    break;
                };
                pos = end;
                push_stack(
                    &mut stack,
                    StackItem::Str(String::from_utf8_lossy(slice).into_owned()),
                );
            }

            // STRING ('S') & UNICODE ('V'): newline-terminated string literal (protocol 0).
            b'S' | b'V' => {
                let Some((line, next_pos)) = read_line(data, pos, fuel)? else {
                    break;
                };
                pos = next_pos;
                let cleaned = if op == b'S' {
                    unquote_pickle_string(&line)
                } else {
                    decode_pickle_unicode(&line)
                };
                push_stack(&mut stack, StackItem::Str(cleaned));
            }

            // SHORT_BINBYTES ('C') & LONG1 (0x8a): 1-byte length + raw bytes.
            b'C' | 0x8a => {
                let Some(&slen) = data.get(pos) else {
                    break;
                };
                pos += 1;
                let n = usize::from(slen);
                fuel.consume_usize(n.max(1))?;
                if pos.checked_add(n).is_none_or(|e| e > len) {
                    break;
                }
                pos += n;
                push_stack(&mut stack, StackItem::Other);
            }

            // BINBYTES ('B') & LONG4 (0x8b): 4-byte LE length + raw bytes.
            b'B' | 0x8b => {
                let Some(n) = read_u32_le(data, pos) else {
                    break;
                };
                pos += 4;
                let n_usize = n as usize;
                fuel.consume_usize(n_usize.max(1))?;
                let Some(end) = pos.checked_add(n_usize) else {
                    break;
                };
                if end > len {
                    break;
                }
                pos = end;
                push_stack(&mut stack, StackItem::Other);
            }

            // BINBYTES8 (0x8e) & BYTEARRAY8 (0x96): 8-byte LE length + raw bytes.
            0x8e | 0x96 => {
                let Some(n) = read_u64_le(data, pos) else {
                    break;
                };
                pos += 8;
                let Ok(n_usize) = usize::try_from(n) else {
                    return Err(crate::fuel::BudgetExceeded);
                };
                fuel.consume_usize(n_usize.max(1))?;
                let Some(end) = pos.checked_add(n_usize) else {
                    break;
                };
                if end > len {
                    break;
                }
                pos = end;
                push_stack(&mut stack, StackItem::Other);
            }

            // MEMOIZE (0x94): stores top of stack in next sequential memo slot.
            0x94 => {
                let item = stack.last().cloned().unwrap_or(StackItem::Other);
                store_memo(&mut memo, next_memo_id, item);
                next_memo_id = next_memo_id.saturating_add(1);
            }

            // BINPUT ('q'): 1-byte memo index.
            b'q' => {
                let Some(&idx) = data.get(pos) else {
                    break;
                };
                pos += 1;
                let item = stack.last().cloned().unwrap_or(StackItem::Other);
                store_memo(&mut memo, u32::from(idx), item);
            }

            // LONG_BINPUT ('r'): 4-byte LE memo index.
            b'r' => {
                let Some(idx) = read_u32_le(data, pos) else {
                    break;
                };
                pos += 4;
                let item = stack.last().cloned().unwrap_or(StackItem::Other);
                store_memo(&mut memo, idx, item);
            }

            // BINGET ('h'): 1-byte memo lookup.
            b'h' => {
                let Some(&idx) = data.get(pos) else {
                    break;
                };
                pos += 1;
                let item = memo
                    .get(&u32::from(idx))
                    .cloned()
                    .unwrap_or(StackItem::Other);
                push_stack(&mut stack, item);
            }

            // LONG_BINGET ('j'): 4-byte LE memo lookup.
            b'j' => {
                let Some(idx) = read_u32_le(data, pos) else {
                    break;
                };
                pos += 4;
                let item = memo.get(&idx).cloned().unwrap_or(StackItem::Other);
                push_stack(&mut stack, item);
            }

            // PUT ('p') & GET ('g'): text memo index (protocol 0).
            b'p' => {
                let Some((line, next_pos)) = read_line(data, pos, fuel)? else {
                    break;
                };
                pos = next_pos;
                if let Ok(idx) = line.trim().parse::<u32>() {
                    let item = stack.last().cloned().unwrap_or(StackItem::Other);
                    store_memo(&mut memo, idx, item);
                }
            }
            b'g' => {
                let Some((line, next_pos)) = read_line(data, pos, fuel)? else {
                    break;
                };
                pos = next_pos;
                let item = line
                    .trim()
                    .parse::<u32>()
                    .ok()
                    .and_then(|idx| memo.get(&idx).cloned())
                    .unwrap_or(StackItem::Other);
                push_stack(&mut stack, item);
            }

            // EXT1 (0x82), EXT2 (0x83), EXT4 (0x84): copyreg extension registry opcodes.
            0x82 => {
                saw_ext_registry = true;
                if pos >= len {
                    break;
                }
                pos += 1;
                push_stack(&mut stack, StackItem::Other);
            }
            0x83 => {
                saw_ext_registry = true;
                if pos + 2 > len {
                    break;
                }
                pos += 2;
                push_stack(&mut stack, StackItem::Other);
            }
            0x84 => {
                saw_ext_registry = true;
                if pos + 4 > len {
                    break;
                }
                pos += 4;
                push_stack(&mut stack, StackItem::Other);
            }

            // Other 1-byte fixed operand opcodes: BININT1 ('K').
            b'K' => {
                if pos >= len {
                    break;
                }
                pos += 1;
                push_stack(&mut stack, StackItem::Other);
            }

            // Other 2-byte fixed operand opcodes: BININT2 ('M').
            b'M' => {
                if pos + 2 > len {
                    break;
                }
                pos += 2;
                push_stack(&mut stack, StackItem::Other);
            }

            // Other 4-byte fixed operand opcodes: BININT ('J').
            b'J' => {
                if pos + 4 > len {
                    break;
                }
                pos += 4;
                push_stack(&mut stack, StackItem::Other);
            }

            // Other 8-byte fixed operand opcodes: BINFLOAT ('G').
            b'G' => {
                if pos + 8 > len {
                    break;
                }
                pos += 8;
                push_stack(&mut stack, StackItem::Other);
            }

            // Other line-terminated protocol 0 opcodes: FLOAT ('F'), INT ('I'), LONG ('L'), PERSID ('P').
            b'F' | b'I' | b'L' | b'P' => {
                let Some((_, next_pos)) = read_line(data, pos, fuel)? else {
                    break;
                };
                pos = next_pos;
                push_stack(&mut stack, StackItem::Other);
            }

            // MARK ('('): pushes mark sentinel onto stack.
            b'(' => push_stack(&mut stack, StackItem::Mark),

            // POP ('0'): discards top stack item.
            b'0' => {
                stack.pop();
            }

            // POP_MARK ('1'): discards stack items down to and including topmost MARK.
            b'1' => pop_to_mark(&mut stack),

            // DUP ('2'): duplicates top stack item.
            b'2' => {
                if let Some(top) = stack.last().cloned() {
                    push_stack(&mut stack, top);
                }
            }

            // Push-1 scalar / empty-container / buffer opcodes:
            // NONE ('N'), NEWTRUE (0x88), NEWFALSE (0x89), EMPTY_TUPLE (')'),
            // EMPTY_LIST (']'), EMPTY_DICT ('}'), EMPTY_SET (0x8f), NEXT_BUFFER (0x97).
            b'N' | 0x88 | 0x89 | b')' | b']' | b'}' | 0x8f | 0x97 => {
                push_stack(&mut stack, StackItem::Other);
            }

            // Pop-to-MARK and push 1: TUPLE ('t'), LIST ('l'), DICT ('d'), OBJ ('o'), FROZENSET (0x91).
            b't' | b'l' | b'd' | b'o' | 0x91 => {
                pop_to_mark(&mut stack);
                push_stack(&mut stack, StackItem::Other);
            }

            // Pop-to-MARK keeping container below MARK: APPENDS ('e'), SETITEMS ('u'), ADDITEMS (0x90).
            b'e' | b'u' | 0x90 => {
                pop_to_mark(&mut stack);
            }

            // Pop 1 and push 1: TUPLE1 (0x85), BINPERSID ('Q'), READONLY_BUFFER (0x98).
            0x85 | b'Q' | 0x98 => {
                stack.pop();
                push_stack(&mut stack, StackItem::Other);
            }

            // Pop 2 and push 1: TUPLE2 (0x86), REDUCE ('R'), NEWOBJ (0x81).
            0x86 | b'R' | 0x81 => {
                pop_n(&mut stack, 2);
                push_stack(&mut stack, StackItem::Other);
            }

            // Pop 3 and push 1: TUPLE3 (0x87), NEWOBJ_EX (0x92).
            0x87 | 0x92 => {
                pop_n(&mut stack, 3);
                push_stack(&mut stack, StackItem::Other);
            }

            // Pop 1 keeping target container/object: APPEND ('a'), BUILD ('b').
            b'a' | b'b' => {
                stack.pop();
            }

            // Pop 2 keeping target dict: SETITEM ('s').
            b's' => {
                pop_n(&mut stack, 2);
            }

            // Unknown opcode byte: stop parsing safely without panicking.
            _ => break,
        }
    }

    if saw_ext_registry {
        return Ok(Some(Finding {
            rule_id: "python.pickle.ext_registry".to_string(),
            ioa_id: "IOA-APP-PY-002".to_string(),
            category: "python_pickle".to_string(),
            high_confidence: true,
            detail: "Pickle stream references copyreg extension registry (EXT1/2/4)".to_string(),
            evidence: "EXT_REGISTRY".to_string(),
        }));
    }

    Ok(None)
}

fn check_callable(
    module: &str,
    attr: &str,
    opcode: &str,
    overrides: &PythonPolicyOverrides,
    fuel: &mut Fuel,
) -> Result<Option<Finding>, BudgetExceeded> {
    fuel.consume(2)?;
    let mod_trim = module.trim();
    let attr_trim = attr.trim();
    let full = format!("{mod_trim}.{attr_trim}");

    for allowed in &overrides.allowed_pickle_modules {
        fuel.consume(1)?;
        if allowed == &full || (allowed == mod_trim && !attr_trim.contains('.')) {
            return Ok(None);
        }
    }

    if is_dangerous_pickle_target(mod_trim, attr_trim) {
        return Ok(Some(Finding {
            rule_id: "python.pickle.rce_opcode".to_string(),
            ioa_id: "IOA-APP-PY-001".to_string(),
            category: "python_pickle".to_string(),
            high_confidence: true,
            detail: format!("dangerous Pickle {opcode} target `{full}` detected"),
            evidence: truncate_evidence(&full, 180),
        }));
    }

    Ok(None)
}

fn is_dangerous_pickle_target(module: &str, attr: &str) -> bool {
    // Reject dotted attribute traversal (`STACK_GLOBAL` find_class resolves `a.b.c` via
    // recursive `getattr`, enabling arbitrary sandbox escapes through benign modules).
    if attr.contains('.') {
        // Inspect every dot-separated segment as well; any dotted attribute lookup is blocked.
        let _segments_checked = attr.split('.').any(|seg| !seg.is_empty());
        return _segments_checked || attr.contains('.');
    }

    if module == "logging.config" || module.starts_with("logging.config.") {
        return true;
    }

    let root = module.split('.').next().unwrap_or(module);
    match root {
        "os" | "posix" | "nt" => {
            attr == "system"
                || attr == "popen"
                || attr.starts_with("popen")
                || attr.starts_with("exec")
                || attr.starts_with("spawn")
                || matches!(
                    attr,
                    "startfile"
                        | "fork"
                        | "kill"
                        | "remove"
                        | "unlink"
                        | "rmdir"
                        | "chmod"
                        | "environ"
                        | "open"
                        | "write"
                        | "symlink"
                        | "rename"
                        | "replace"
                        | "fdopen"
                        | "putenv"
                )
        }
        "subprocess" | "_posixsubprocess" => true,
        "builtins" | "__builtin__" => matches!(
            attr,
            "eval"
                | "exec"
                | "compile"
                | "__import__"
                | "getattr"
                | "setattr"
                | "delattr"
                | "open"
                | "breakpoint"
                | "type"
                | "vars"
                | "globals"
                | "locals"
        ),
        "operator" => matches!(attr, "attrgetter" | "methodcaller"),
        "importlib" | "commands" | "pty" | "ctypes" | "webbrowser" | "urllib" | "http"
        | "socket" | "shutil" | "sys" | "runpy" | "code" | "marshal" | "pdb" | "bdb" | "timeit"
        | "pkgutil" | "pydoc" | "types" | "io" | "pathlib" | "codecs" | "cProfile" | "cprofile"
        | "profile" | "trace" => true,
        "asyncio" => module.contains("subprocess") || attr.contains("subprocess"),
        _ => false,
    }
}

fn read_line(
    data: &[u8],
    start: usize,
    fuel: &mut Fuel,
) -> Result<Option<(String, usize)>, BudgetExceeded> {
    let mut i = start;
    while i < data.len() {
        fuel.consume(1)?;
        if data[i] == b'\n' {
            let end = if i > start && data[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            let s = String::from_utf8_lossy(&data[start..end]).into_owned();
            return Ok(Some((s, i + 1)));
        }
        i += 1;
    }
    Ok(None)
}

/// Unquotes a Python protocol-0 `STRING` (`S`) literal and decodes `\xHH`, octal `\OOO`,
/// `\uHHHH`, `\UHHHHHHHH`, and standard backslash escape sequences.
fn unquote_pickle_string(s: &str) -> String {
    let trimmed = s.trim();
    let inner = if trimmed.len() >= 2
        && ((trimmed.starts_with('\'') && trimmed.ends_with('\''))
            || (trimmed.starts_with('"') && trimmed.ends_with('"')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };

    let bytes = inner.as_bytes();
    let len = bytes.len();
    let mut out: Vec<u8> = Vec::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        if bytes[i] == b'\\' && i + 1 < len {
            let next = bytes[i + 1];
            match next {
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                }
                b'\'' => {
                    out.push(b'\'');
                    i += 2;
                }
                b'"' => {
                    out.push(b'"');
                    i += 2;
                }
                b'a' => {
                    out.push(0x07);
                    i += 2;
                }
                b'b' => {
                    out.push(0x08);
                    i += 2;
                }
                b'f' => {
                    out.push(0x0c);
                    i += 2;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                }
                b'v' => {
                    out.push(0x0b);
                    i += 2;
                }
                b'x' if i + 3 < len => {
                    if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 2]), hex_val(bytes[i + 3])) {
                        out.push((hi << 4) | lo);
                        i += 4;
                    } else {
                        out.push(b'\\');
                        i += 1;
                    }
                }
                b'u' if i + 5 < len => {
                    if let Some(cp) = parse_hex_u32(&bytes[i + 2..i + 6])
                        && let Some(ch) = char::from_u32(cp)
                    {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        i += 6;
                    } else {
                        out.push(b'\\');
                        i += 1;
                    }
                }
                b'U' if i + 9 < len => {
                    if let Some(cp) = parse_hex_u32(&bytes[i + 2..i + 10])
                        && let Some(ch) = char::from_u32(cp)
                    {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        i += 10;
                    } else {
                        out.push(b'\\');
                        i += 1;
                    }
                }
                b'0'..=b'7' => {
                    let mut val: u16 = u16::from(next - b'0');
                    let mut consumed = 2usize;
                    while consumed < 4 && i + consumed < len {
                        let d = bytes[i + consumed];
                        if (b'0'..=b'7').contains(&d) {
                            val = (val << 3) | u16::from(d - b'0');
                            consumed += 1;
                        } else {
                            break;
                        }
                    }
                    out.push((val & 0xff) as u8);
                    i += consumed;
                }
                _ => {
                    out.push(b'\\');
                    out.push(next);
                    i += 2;
                }
            }
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
}

/// Decodes a Python protocol-0 `UNICODE` (`V`) `raw-unicode-escape` line (`\uHHHH` / `\UHHHHHHHH`).
fn decode_pickle_unicode(s: &str) -> String {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut out: Vec<u8> = Vec::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        if bytes[i] == b'\\' {
            let bs_start = i;
            while i < len && bytes[i] == b'\\' {
                i += 1;
            }
            let bs_count = i - bs_start;
            if bs_count % 2 == 1 && i < len {
                if bytes[i] == b'u'
                    && i + 4 < len
                    && let Some(cp) = parse_hex_u32(&bytes[i + 1..i + 5])
                    && let Some(ch) = char::from_u32(cp)
                {
                    out.extend(core::iter::repeat_n(b'\\', bs_count - 1));
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    i += 5;
                    continue;
                }
                if bytes[i] == b'U'
                    && i + 8 < len
                    && let Some(cp) = parse_hex_u32(&bytes[i + 1..i + 9])
                    && let Some(ch) = char::from_u32(cp)
                {
                    out.extend(core::iter::repeat_n(b'\\', bs_count - 1));
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    i += 9;
                    continue;
                }
            }
            out.extend_from_slice(&bytes[bs_start..i]);
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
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

fn parse_hex_u32(slice: &[u8]) -> Option<u32> {
    let mut acc: u32 = 0;
    for &b in slice {
        let d = hex_val(b)?;
        acc = (acc << 4) | u32::from(d);
    }
    Some(acc)
}

fn push_stack(stack: &mut Vec<StackItem>, item: StackItem) {
    if stack.len() >= MAX_STACK_DEPTH {
        stack.remove(0);
    }
    stack.push(item);
}

fn pop_n(stack: &mut Vec<StackItem>, n: usize) {
    for _ in 0..n {
        if stack.pop().is_none() {
            break;
        }
    }
}

fn pop_to_mark(stack: &mut Vec<StackItem>) {
    while let Some(item) = stack.pop() {
        if matches!(item, StackItem::Mark) {
            break;
        }
    }
}

fn store_memo(memo: &mut BTreeMap<u32, StackItem>, id: u32, val: StackItem) {
    if memo.len() >= MAX_MEMO_ENTRIES && !memo.contains_key(&id) {
        return;
    }
    memo.insert(id, val);
}

fn read_u32_le(data: &[u8], pos: usize) -> Option<u32> {
    let s = data.get(pos..pos + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(data: &[u8], pos: usize) -> Option<u64> {
    let s = data.get(pos..pos + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}
