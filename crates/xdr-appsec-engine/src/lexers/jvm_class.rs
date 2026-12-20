//! Deterministic `0xCAFEBABE` JVM `.class` Constant Pool, superclass, interface,
//! and codeless memory-shell static analyzer.

use crate::context::RequestContext;
use crate::fuel::{BudgetExceeded, Fuel};
use crate::lexers::{Finding, truncate_evidence};
use crate::policy::JvmPolicyOverrides;

const JVM_CLASS_MAGIC: u32 = 0xCAFE_BABE;

const WEB_HIJACK_TYPES: &[&str] = &[
    "javax/servlet/Filter",
    "jakarta/servlet/Filter",
    "javax/servlet/http/HttpFilter",
    "jakarta/servlet/http/HttpFilter",
    "javax/servlet/Servlet",
    "jakarta/servlet/Servlet",
    "javax/servlet/http/HttpServlet",
    "jakarta/servlet/http/HttpServlet",
    "javax/servlet/GenericServlet",
    "jakarta/servlet/GenericServlet",
    "javax/servlet/ServletRequestListener",
    "jakarta/servlet/ServletRequestListener",
    "org/apache/catalina/Valve",
    "org/apache/catalina/valves/ValveBase",
    "org/springframework/web/servlet/HandlerInterceptor",
    "org/springframework/web/servlet/handler/HandlerInterceptorAdapter",
    "org/springframework/web/servlet/mvc/Controller",
    "org/springframework/web/servlet/mvc/AbstractController",
    "org/springframework/web/filter/OncePerRequestFilter",
    "org/springframework/web/filter/GenericFilterBean",
    "org/springframework/web/server/WebFilter",
    "org/springframework/http/server/reactive/HttpHandler",
    "io/netty/channel/ChannelInboundHandlerAdapter",
    "io/netty/channel/SimpleChannelInboundHandler",
    "org/eclipse/jetty/server/handler/AbstractHandler",
    "org/eclipse/jetty/server/Handler",
    "com/sun/net/httpserver/HttpHandler",
    "io/undertow/server/HttpHandler",
    "javax/websocket/Endpoint",
    "jakarta/websocket/Endpoint",
];

const ABSTRACT_TRANSLET_TYPES: &[&str] = &[
    "com/sun/org/apache/xalan/internal/xsltc/runtime/AbstractTranslet",
    "org/apache/xalan/xsltc/runtime/AbstractTranslet",
];

const SPRING_WEB_ANNOTATION_DESCRIPTORS: &[&str] = &[
    "Lorg/springframework/web/bind/annotation/RequestMapping;",
    "Lorg/springframework/web/bind/annotation/RestController;",
    "Lorg/springframework/web/bind/annotation/GetMapping;",
    "Lorg/springframework/web/bind/annotation/PostMapping;",
    "Lorg/springframework/stereotype/Controller;",
];

#[derive(Clone, Copy, Debug)]
enum JvmSinkSymbol {
    /// JVM internal class name (`java/lang/Runtime`) paired with its dotted reflective form
    /// (`java.lang.Runtime`). Matched ONLY on exact internal name, complete JVM type/array/generic
    /// descriptor token (`L<internal>;` / `L<internal><`), or token-bounded dotted class name —
    /// never substring-matching `java/lang/RuntimeException`.
    Class(&'static str, &'static str),
    /// Exact JVM method name (`defineClass`, `getRuntime`), matched ONLY on exact equality.
    Method(&'static str),
}

impl JvmSinkSymbol {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Class(internal, _) => internal,
            Self::Method(name) => name,
        }
    }

    fn matches(self, utf8: &str) -> bool {
        match self {
            Self::Class(internal, dotted) => {
                utf8 == internal
                    || matches_jvm_descriptor_class(utf8, internal)
                    || matches_dotted_class_name(utf8, dotted)
            }
            Self::Method(name) => utf8 == name,
        }
    }
}

const DANGEROUS_SINK_SYMBOLS: &[JvmSinkSymbol] = &[
    JvmSinkSymbol::Class("java/lang/ProcessBuilder", "java.lang.ProcessBuilder"),
    JvmSinkSymbol::Class("java/lang/Runtime", "java.lang.Runtime"),
    JvmSinkSymbol::Class("java/lang/UNIXProcess", "java.lang.UNIXProcess"),
    JvmSinkSymbol::Class("java/lang/ProcessImpl", "java.lang.ProcessImpl"),
    JvmSinkSymbol::Class(
        "javax/script/ScriptEngineManager",
        "javax.script.ScriptEngineManager",
    ),
    JvmSinkSymbol::Class("javax/script/ScriptEngine", "javax.script.ScriptEngine"),
    JvmSinkSymbol::Class("javax/crypto/Cipher", "javax.crypto.Cipher"),
    JvmSinkSymbol::Class("java/lang/ClassLoader", "java.lang.ClassLoader"),
    JvmSinkSymbol::Method("defineClass"),
    JvmSinkSymbol::Method("getRuntime"),
];

const CODELESS_EXEC_SINK_SYMBOLS: &[JvmSinkSymbol] = &[
    JvmSinkSymbol::Class("java/lang/ProcessBuilder", "java.lang.ProcessBuilder"),
    JvmSinkSymbol::Class("java/lang/Runtime", "java.lang.Runtime"),
    JvmSinkSymbol::Class("java/lang/UNIXProcess", "java.lang.UNIXProcess"),
    JvmSinkSymbol::Class("java/lang/ProcessImpl", "java.lang.ProcessImpl"),
    JvmSinkSymbol::Class(
        "javax/script/ScriptEngineManager",
        "javax.script.ScriptEngineManager",
    ),
    JvmSinkSymbol::Class("javax/script/ScriptEngine", "javax.script.ScriptEngine"),
    JvmSinkSymbol::Method("defineClass"),
    JvmSinkSymbol::Method("getRuntime"),
];

#[derive(Clone, Debug)]
enum CpEntry {
    Empty,
    Utf8(String),
    Class(u16),
    Other,
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_u8(&mut self, fuel: &mut Fuel) -> Result<Option<u8>, BudgetExceeded> {
        fuel.consume(1)?;
        let Some(&b) = self.data.get(self.pos) else {
            return Ok(None);
        };
        self.pos += 1;
        Ok(Some(b))
    }

    fn read_u16(&mut self, fuel: &mut Fuel) -> Result<Option<u16>, BudgetExceeded> {
        fuel.consume(1)?;
        let Some(slice) = self.data.get(self.pos..self.pos + 2) else {
            return Ok(None);
        };
        self.pos += 2;
        Ok(Some(u16::from_be_bytes([slice[0], slice[1]])))
    }

    fn read_u32(&mut self, fuel: &mut Fuel) -> Result<Option<u32>, BudgetExceeded> {
        fuel.consume(1)?;
        let Some(slice) = self.data.get(self.pos..self.pos + 4) else {
            return Ok(None);
        };
        self.pos += 4;
        Ok(Some(u32::from_be_bytes([
            slice[0], slice[1], slice[2], slice[3],
        ])))
    }

    fn read_slice(
        &mut self,
        len: usize,
        fuel: &mut Fuel,
    ) -> Result<Option<&'a [u8]>, BudgetExceeded> {
        fuel.consume_usize(len.max(1))?;
        let Some(end) = self.pos.checked_add(len) else {
            return Ok(None);
        };
        let Some(slice) = self.data.get(self.pos..end) else {
            return Ok(None);
        };
        self.pos = end;
        Ok(Some(slice))
    }

    fn skip(&mut self, len: usize, fuel: &mut Fuel) -> Result<bool, BudgetExceeded> {
        fuel.consume(1)?;
        let Some(end) = self.pos.checked_add(len) else {
            return Ok(false);
        };
        if end > self.data.len() {
            return Ok(false);
        }
        self.pos = end;
        Ok(true)
    }
}

/// Inspects a JVM `.class` bytecode buffer for codeless web memory shells and translets.
pub(crate) fn analyze(
    class_name: &str,
    has_code_source: bool,
    bytecode: &[u8],
    req: Option<&RequestContext>,
    overrides: &JvmPolicyOverrides,
    fuel: &mut Fuel,
) -> Result<Option<Finding>, BudgetExceeded> {
    fuel.consume(2)?;

    // Classes loaded from a legitimate on-disk JAR/CodeSource are not codeless memshells.
    if has_code_source || bytecode.len() < 16 {
        return Ok(None);
    }

    if is_class_allowlisted(class_name, &overrides.allow_dynamic_class_prefixes, fuel)? {
        return Ok(None);
    }

    let mut cur = Cursor::new(bytecode);
    let Some(magic) = cur.read_u32(fuel)? else {
        return Ok(None);
    };
    if magic != JVM_CLASS_MAGIC {
        return Ok(None);
    }

    // minor_version, major_version
    let Some(_minor) = cur.read_u16(fuel)? else {
        return Ok(None);
    };
    let Some(_major) = cur.read_u16(fuel)? else {
        return Ok(None);
    };
    let Some(cp_count) = cur.read_u16(fuel)? else {
        return Ok(None);
    };
    let cp_len = usize::from(cp_count);
    if cp_len < 2 {
        return Ok(None);
    }
    // Every valid JVM Constant Pool entry consumes >= 3 bytes (Long/Double consume 9 bytes for
    // 2 slots), so `cp_count - 1` can never exceed the remaining bytecode bytes or `bytecode.len()`.
    // Validate bounds and charge fuel BEFORE allocating to prevent 16B -> 2 MiB allocation bombs.
    let remaining = bytecode.len().saturating_sub(cur.pos);
    if cp_len > bytecode.len() || cp_len.saturating_sub(1) > remaining {
        return Ok(None);
    }
    fuel.consume_usize(cp_len)?;

    let mut cp: Vec<CpEntry> = Vec::with_capacity(cp_len);
    cp.push(CpEntry::Empty);
    let mut idx = 1usize;
    while idx < cp_len {
        fuel.consume(1)?;
        let Some(tag) = cur.read_u8(fuel)? else {
            return Ok(None);
        };
        match tag {
            // CONSTANT_Utf8
            1 => {
                let Some(len) = cur.read_u16(fuel)? else {
                    return Ok(None);
                };
                let Some(raw) = cur.read_slice(usize::from(len), fuel)? else {
                    return Ok(None);
                };
                cp.push(CpEntry::Utf8(String::from_utf8_lossy(raw).into_owned()));
                idx += 1;
            }
            // CONSTANT_Integer | CONSTANT_Float | CONSTANT_Fieldref | CONSTANT_Methodref
            // | CONSTANT_InterfaceMethodref | CONSTANT_NameAndType | CONSTANT_Dynamic | CONSTANT_InvokeDynamic
            3 | 4 | 9 | 10 | 11 | 12 | 17 | 18 => {
                if !cur.skip(4, fuel)? {
                    return Ok(None);
                }
                cp.push(CpEntry::Other);
                idx += 1;
            }
            // CONSTANT_Long | CONSTANT_Double occupy TWO constant pool slots (JVMS §4.4.5).
            5 | 6 => {
                if !cur.skip(8, fuel)? {
                    return Ok(None);
                }
                cp.push(CpEntry::Other);
                if idx + 1 < cp_len {
                    cp.push(CpEntry::Empty);
                }
                idx += 2;
            }
            // CONSTANT_Class
            7 => {
                let Some(name_index) = cur.read_u16(fuel)? else {
                    return Ok(None);
                };
                cp.push(CpEntry::Class(name_index));
                idx += 1;
            }
            // CONSTANT_String | CONSTANT_MethodType | CONSTANT_Module | CONSTANT_Package
            8 | 16 | 19 | 20 => {
                if !cur.skip(2, fuel)? {
                    return Ok(None);
                }
                cp.push(CpEntry::Other);
                idx += 1;
            }
            // CONSTANT_MethodHandle
            15 => {
                if !cur.skip(3, fuel)? {
                    return Ok(None);
                }
                cp.push(CpEntry::Other);
                idx += 1;
            }
            _ => {
                // Unknown/corrupt constant pool tag: safely abort without panicking.
                return Ok(None);
            }
        }
    }

    // access_flags, this_class, super_class, interfaces_count
    let Some(_access_flags) = cur.read_u16(fuel)? else {
        return Ok(None);
    };
    let Some(this_class_idx) = cur.read_u16(fuel)? else {
        return Ok(None);
    };
    let Some(super_class_idx) = cur.read_u16(fuel)? else {
        return Ok(None);
    };
    let Some(iface_count) = cur.read_u16(fuel)? else {
        return Ok(None);
    };

    let this_class_name = resolve_class_name(&cp, this_class_idx)
        .map(str::to_string)
        .unwrap_or_else(|| class_name.replace('.', "/"));

    if is_class_allowlisted(
        &this_class_name,
        &overrides.allow_dynamic_class_prefixes,
        fuel,
    )? {
        return Ok(None);
    }

    let super_class_name = resolve_class_name(&cp, super_class_idx).unwrap_or("");
    let mut iface_names: Vec<&str> = Vec::with_capacity(usize::from(iface_count).min(32));
    for _ in 0..iface_count {
        fuel.consume(1)?;
        let Some(iface_idx) = cur.read_u16(fuel)? else {
            break;
        };
        if let Some(name) = resolve_class_name(&cp, iface_idx) {
            iface_names.push(name);
        }
    }

    // Classify superclass and implemented interfaces.
    let is_translet = ABSTRACT_TRANSLET_TYPES.contains(&super_class_name);
    let mut matched_web_target: Option<&str> = None;

    if WEB_HIJACK_TYPES.contains(&super_class_name) {
        matched_web_target = Some(super_class_name);
    } else {
        for &iface in &iface_names {
            if WEB_HIJACK_TYPES.contains(&iface) {
                matched_web_target = Some(iface);
                break;
            }
        }
    }

    // Scan Constant Pool Utf8 entries for Spring controller annotations & dangerous exec sinks.
    let mut matched_sink: Option<&str> = None;
    let mut matched_exec_sink: Option<&str> = None;
    for entry in &cp {
        fuel.consume(1)?;
        let CpEntry::Utf8(s) = entry else {
            continue;
        };
        if matched_web_target.is_none()
            && SPRING_WEB_ANNOTATION_DESCRIPTORS
                .iter()
                .any(|&ann| s == ann)
        {
            matched_web_target = Some(s.as_str());
        }
        if matched_sink.is_none() {
            for &sym in DANGEROUS_SINK_SYMBOLS {
                if sym.matches(s) {
                    matched_sink = Some(sym.as_str());
                    break;
                }
            }
        }
        if matched_exec_sink.is_none() {
            for &sym in CODELESS_EXEC_SINK_SYMBOLS {
                if sym.matches(s) {
                    matched_exec_sink = Some(sym.as_str());
                    break;
                }
            }
        }
        if matched_web_target.is_some() && matched_sink.is_some() && matched_exec_sink.is_some() {
            break;
        }
    }

    if is_translet {
        return Ok(Some(Finding {
            rule_id: "jvm.memshell.bytecode".to_string(),
            ioa_id: "IOA-APP-JVM-001".to_string(),
            category: "jvm_memshell".to_string(),
            high_confidence: true,
            detail: format!(
                "codeless dynamic class `{this_class_name}` extends `{super_class_name}`"
            ),
            evidence: truncate_evidence(
                &format!("this={this_class_name} super={super_class_name}"),
                180,
            ),
        }));
    }

    if let (Some(web_target), Some(sink)) = (matched_web_target, matched_sink) {
        return Ok(Some(Finding {
            rule_id: "jvm.memshell.bytecode".to_string(),
            ioa_id: "IOA-APP-JVM-001".to_string(),
            category: "jvm_memshell".to_string(),
            high_confidence: true,
            detail: format!(
                "codeless dynamic class `{this_class_name}` targets `{web_target}` and references `{sink}`"
            ),
            evidence: truncate_evidence(
                &format!("this={this_class_name} target={web_target} sink={sink}"),
                180,
            ),
        }));
    }

    if let Some(web_target) = matched_web_target {
        return Ok(Some(Finding {
            rule_id: "jvm.memshell.codeless_web_component".to_string(),
            ioa_id: "IOA-APP-JVM-002".to_string(),
            category: "jvm_memshell".to_string(),
            high_confidence: req.is_some(),
            detail: format!(
                "codeless dynamic class `{this_class_name}` implements/extends web component `{web_target}`"
            ),
            evidence: truncate_evidence(
                &format!("this={this_class_name} target={web_target}"),
                180,
            ),
        }));
    }

    if let Some(exec_sink) = matched_exec_sink {
        return Ok(Some(Finding {
            rule_id: "jvm.memshell.codeless_exec_sink".to_string(),
            ioa_id: "IOA-APP-JVM-003".to_string(),
            category: "jvm_memshell".to_string(),
            high_confidence: true,
            detail: format!(
                "codeless dynamic class `{this_class_name}` references dangerous execution/defineClass sink `{exec_sink}`"
            ),
            evidence: truncate_evidence(&format!("this={this_class_name} sink={exec_sink}"), 180),
        }));
    }

    Ok(None)
}

fn resolve_class_name(cp: &[CpEntry], class_idx: u16) -> Option<&str> {
    if class_idx == 0 {
        return None;
    }
    let CpEntry::Class(name_idx) = cp.get(usize::from(class_idx))? else {
        return None;
    };
    let CpEntry::Utf8(name) = cp.get(usize::from(*name_idx))? else {
        return None;
    };
    Some(name.as_str())
}

/// Matches a complete JVM class descriptor token `L<internal>;` (or generic `L<internal><`)
/// inside field/method descriptors, array descriptors (`[L<internal>;`), and generic signatures
/// without substring-matching longer class names such as `Ljava/lang/RuntimeException;`.
fn matches_jvm_descriptor_class(s: &str, internal: &str) -> bool {
    let bytes = s.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = s[search_from..].find(internal) {
        let start = search_from + rel;
        let end = start + internal.len();
        search_from = end;
        if start == 0 || bytes[start - 1] != b'L' {
            continue;
        }
        if !matches!(bytes.get(end), Some(b';' | b'<')) {
            continue;
        }
        // Walk backwards across any preceding JVM primitive parameter descriptors (`B,C,D,F,I,J,S,Z`)
        // to ensure `L` starts a standalone descriptor type rather than the tail of another class name.
        let mut j = start - 1;
        while j > 0
            && matches!(
                bytes[j - 1],
                b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z'
            )
        {
            j -= 1;
        }
        if j == 0
            || matches!(
                bytes[j - 1],
                b'(' | b')' | b'[' | b';' | b'<' | b'>' | b':' | b'+' | b'-' | b'*' | b'^'
            )
        {
            return true;
        }
    }
    false
}

/// Matches a reflective dotted class name (e.g. `Class.forName("java.lang.Runtime")`) at strict
/// identifier boundaries so `java.lang.RuntimeException` or `com.foo.java.lang.Runtime` never match.
fn matches_dotted_class_name(s: &str, dotted: &str) -> bool {
    let bytes = s.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = s[search_from..].find(dotted) {
        let start = search_from + rel;
        let end = start + dotted.len();
        search_from = end;
        let before_ok = start == 0
            || !matches!(
                bytes[start - 1],
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'$' | b'.' | b'/'
            );
        let after_ok = end == bytes.len()
            || !matches!(
                bytes[end],
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'$'
            );
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

fn is_class_allowlisted(
    class_name: &str,
    prefixes: &[String],
    fuel: &mut Fuel,
) -> Result<bool, BudgetExceeded> {
    if class_name.is_empty() || prefixes.is_empty() {
        return Ok(false);
    }
    let normalized = class_name.trim().replace('.', "/");
    for prefix in prefixes {
        fuel.consume(1)?;
        let p = prefix.trim().replace('.', "/");
        if p.is_empty() {
            continue;
        }
        let matched = if p.ends_with('/') {
            normalized.starts_with(&p)
        } else {
            normalized == p
                || (normalized.starts_with(&p) && normalized.as_bytes().get(p.len()) == Some(&b'/'))
        };
        if matched {
            return Ok(true);
        }
    }
    Ok(false)
}
