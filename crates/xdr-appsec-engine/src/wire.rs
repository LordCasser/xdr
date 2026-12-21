//! Compact zero-JSON binary TLV framing and fixed 64-byte [`VerdictWire`] codec.
//!
//! Shared across C-ABI (`ctypes`), JNI, Node-API, and `wasm32` (`wazero`) bridges.
//! All multi-byte integers are big-endian and unaligned-safe.

use crate::context::{
    ClientIpTrust, EvalResult, RequestContext, SinkKind, SinkPayload, SqlDialect, VerdictAction,
    VmDetectionReport,
};

/// 4-byte magic prefix for inbound TLV request frames.
pub const WIRE_MAGIC: &[u8; 4] = b"XDRB";
/// Current binary TLV frame protocol version.
pub const WIRE_VERSION: u8 = 1;
/// Fixed header length in bytes: `magic(4) + version(1) + kind(1) + flags(2) + tlv_count(2)`.
pub const WIRE_HEADER_LEN: usize = 10;

/// 4-byte magic prefix for fixed-size 64-byte verdict responses.
pub const VERDICT_MAGIC: &[u8; 4] = b"XDRV";
/// Exact encoded byte length of [`VerdictWire`].
pub const VERDICT_WIRE_LEN: usize = 64;

/// Verdict flag bit 0: caller MUST abort the active request.
pub const VERDICT_FLAG_SHOULD_BLOCK: u8 = 0x01;
/// Verdict flag bit 1: caller should emit a security telemetry event.
pub const VERDICT_FLAG_EMIT_EVENT: u8 = 0x02;
/// Verdict flag bit 2: evaluation terminated early due to fuel exhaustion (fail-open).
pub const VERDICT_FLAG_BUDGET_EXCEEDED: u8 = 0x04;

/// Sink flag bit 0 (`parameterized` / `via_shell` / `write` / `has_code_source`).
pub const SINK_FLAG_PRIMARY_BIT: u8 = 0x01;

// --- Request context tags (0x01..=0x0D) ---
pub const TAG_REQUEST_ID: u8 = 0x01;
pub const TAG_TRACE_ID: u8 = 0x02;
pub const TAG_SPAN_ID: u8 = 0x03;
pub const TAG_CLIENT_IP: u8 = 0x04;
pub const TAG_METHOD: u8 = 0x05;
pub const TAG_PATH: u8 = 0x06;
pub const TAG_ROUTE: u8 = 0x07;
pub const TAG_USER_ID: u8 = 0x08;
pub const TAG_PARAM_VALUE: u8 = 0x09;
pub const TAG_HEADER_KV: u8 = 0x0A;
pub const TAG_QUERY: u8 = 0x0B;
pub const TAG_PEER_IP: u8 = 0x0C;
pub const TAG_CLIENT_IP_TRUST: u8 = 0x0D;

// --- Sink evaluation tags (0x20..=0x26) ---
pub const TAG_SINK_KIND: u8 = 0x20;
pub const TAG_DIALECT: u8 = 0x21;
pub const TAG_SINK_FLAGS: u8 = 0x22;
pub const TAG_TARGET_PRIMARY: u8 = 0x23;
pub const TAG_TARGET_SECONDARY: u8 = 0x24;
pub const TAG_PORT_U16: u8 = 0x25;
pub const TAG_RAW_BYTES: u8 = 0x26;

// --- VM detection report tags (0x30..=0x37) ---
pub const TAG_VM_RUNTIME: u8 = 0x30;
pub const TAG_VM_DETECTOR_ID: u8 = 0x31;
pub const TAG_VM_CATEGORY: u8 = 0x32;
pub const TAG_VM_HIGH_CONFIDENCE: u8 = 0x33;
pub const TAG_VM_SUMMARY: u8 = 0x34;
pub const TAG_VM_EVIDENCE: u8 = 0x35;
pub const TAG_VM_STACK_FRAME: u8 = 0x36;
pub const TAG_VM_DUMP_ID: u8 = 0x37;

/// Inbound TLV frame operation discriminator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    EvalLexicalSink = 1,
    ReportVmDetection = 2,
    CheckEntry = 3,
}

impl FrameKind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::EvalLexicalSink),
            2 => Some(Self::ReportVmDetection),
            3 => Some(Self::CheckEntry),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Decoded inbound TLV frame ready for [`crate::Engine`] dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodedFrame {
    EvalLexicalSink {
        request: Option<RequestContext>,
        sink: SinkPayload,
        flags: u16,
    },
    ReportVmDetection {
        request: Option<RequestContext>,
        report: VmDetectionReport,
        flags: u16,
    },
    CheckEntry {
        request: RequestContext,
        flags: u16,
    },
}

/// Fixed 64-byte compact binary verdict returned across FFI/JNI/N-API/Wasm boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerdictWire {
    pub action: VerdictAction,
    pub http_status: u16,
    pub flags: u8,
    pub rule_id: [u8; 28],
    pub ioa_id: [u8; 20],
    pub detail_code: u32,
    pub class_uid: u32,
}

impl VerdictWire {
    /// Builds a 64-byte [`VerdictWire`] from a rich [`EvalResult`].
    pub fn from_eval_result(res: &EvalResult) -> Self {
        let mut flags = 0u8;
        if res.action.should_block() {
            flags |= VERDICT_FLAG_SHOULD_BLOCK;
        }
        if res.action.emit_event() {
            flags |= VERDICT_FLAG_EMIT_EVENT;
        }
        if res.action == VerdictAction::FailOpenBudget {
            flags |= VERDICT_FLAG_BUDGET_EXCEEDED;
        }

        let mut rule_id = [0u8; 28];
        copy_utf8_truncated(&res.rule_id, &mut rule_id);

        let mut ioa_id = [0u8; 20];
        copy_utf8_truncated(&res.ioa_id, &mut ioa_id);

        Self {
            action: res.action,
            http_status: res.http_status,
            flags,
            rule_id,
            ioa_id,
            detail_code: res.fuel_consumed,
            class_uid: res.class_uid,
        }
    }

    /// Serializes into the exact 64-byte wire layout.
    pub fn to_bytes(&self) -> [u8; VERDICT_WIRE_LEN] {
        let mut out = [0u8; VERDICT_WIRE_LEN];
        out[0..4].copy_from_slice(VERDICT_MAGIC);
        out[4] = self.action.as_u8();
        out[5..7].copy_from_slice(&self.http_status.to_be_bytes());
        out[7] = self.flags;
        out[8..36].copy_from_slice(&self.rule_id);
        out[36..56].copy_from_slice(&self.ioa_id);
        out[56..60].copy_from_slice(&self.detail_code.to_be_bytes());
        out[60..64].copy_from_slice(&self.class_uid.to_be_bytes());
        out
    }

    /// Deserializes a 64-byte buffer into [`VerdictWire`].
    pub fn from_bytes(buf: &[u8]) -> Result<Self, String> {
        if buf.len() != VERDICT_WIRE_LEN {
            return Err(format!(
                "invalid verdict wire length: expected {VERDICT_WIRE_LEN}, got {}",
                buf.len()
            ));
        }
        if &buf[0..4] != VERDICT_MAGIC {
            return Err("invalid verdict wire magic".to_string());
        }
        let action = VerdictAction::from_u8(buf[4])
            .ok_or_else(|| format!("unknown verdict action: {}", buf[4]))?;
        let http_status = u16::from_be_bytes([buf[5], buf[6]]);
        let flags = buf[7];
        let mut rule_id = [0u8; 28];
        rule_id.copy_from_slice(&buf[8..36]);
        let mut ioa_id = [0u8; 20];
        ioa_id.copy_from_slice(&buf[36..56]);
        let detail_code = u32::from_be_bytes([buf[56], buf[57], buf[58], buf[59]]);
        let class_uid = u32::from_be_bytes([buf[60], buf[61], buf[62], buf[63]]);

        Ok(Self {
            action,
            http_status,
            flags,
            rule_id,
            ioa_id,
            detail_code,
            class_uid,
        })
    }

    /// Extracts the NUL-trimmed UTF-8 `rule_id`.
    pub fn rule_id_str(&self) -> &str {
        trim_nul_utf8(&self.rule_id)
    }

    /// Extracts the NUL-trimmed UTF-8 `ioa_id`.
    pub fn ioa_id_str(&self) -> &str {
        trim_nul_utf8(&self.ioa_id)
    }
}

fn copy_utf8_truncated(src: &str, dst: &mut [u8]) {
    let bytes = src.as_bytes();
    if bytes.len() <= dst.len() {
        dst[..bytes.len()].copy_from_slice(bytes);
        return;
    }
    let mut end = dst.len();
    while end > 0 && !src.is_char_boundary(end) {
        end -= 1;
    }
    dst[..end].copy_from_slice(&bytes[..end]);
}

fn trim_nul_utf8(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end]).unwrap_or("")
}

struct TlvWriter {
    buf: Vec<u8>,
    count: u16,
}

impl TlvWriter {
    fn new(kind: FrameKind, flags: u16) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(WIRE_MAGIC);
        buf.push(WIRE_VERSION);
        buf.push(kind.as_u8());
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        Self { buf, count: 0 }
    }

    fn push_bytes(&mut self, tag: u8, val: &[u8]) {
        if let (Some(next_count), Ok(len_u32)) =
            (self.count.checked_add(1), u32::try_from(val.len()))
        {
            self.count = next_count;
            self.buf.push(tag);
            self.buf.extend_from_slice(&len_u32.to_be_bytes());
            self.buf.extend_from_slice(val);
        }
    }

    fn push_str_non_empty(&mut self, tag: u8, val: &str) {
        if !val.is_empty() {
            self.push_bytes(tag, val.as_bytes());
        }
    }

    fn push_request(&mut self, req: &RequestContext) {
        self.push_str_non_empty(TAG_REQUEST_ID, &req.request_id);
        self.push_str_non_empty(TAG_TRACE_ID, &req.trace_id);
        self.push_str_non_empty(TAG_SPAN_ID, &req.span_id);
        self.push_str_non_empty(TAG_CLIENT_IP, &req.client_ip);
        self.push_str_non_empty(TAG_PEER_IP, &req.peer_ip);
        if req.client_ip_trust != ClientIpTrust::Untrusted {
            self.push_bytes(TAG_CLIENT_IP_TRUST, &[req.client_ip_trust.as_u8()]);
        }
        self.push_str_non_empty(TAG_METHOD, &req.method);
        self.push_str_non_empty(TAG_PATH, &req.path);
        self.push_str_non_empty(TAG_ROUTE, &req.route);
        self.push_str_non_empty(TAG_USER_ID, &req.user_id);
        self.push_str_non_empty(TAG_QUERY, &req.query);
        for p in &req.param_values {
            self.push_bytes(TAG_PARAM_VALUE, p.as_bytes());
        }
        for (k, v) in &req.headers {
            let mut kv = String::with_capacity(k.len() + 1 + v.len());
            kv.push_str(k);
            kv.push(':');
            kv.push_str(v);
            self.push_bytes(TAG_HEADER_KV, kv.as_bytes());
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.buf[8..10].copy_from_slice(&self.count.to_be_bytes());
        self.buf
    }
}

/// Encodes a Path A (`EvalLexicalSink`) binary TLV frame.
pub fn encode_eval_frame(req: Option<&RequestContext>, sink: &SinkPayload) -> Vec<u8> {
    let mut w = TlvWriter::new(FrameKind::EvalLexicalSink, 0);
    if let Some(r) = req {
        w.push_request(r);
    }

    w.push_bytes(TAG_SINK_KIND, &[sink.kind().as_u8()]);
    match sink {
        SinkPayload::Sql {
            dialect,
            query,
            parameterized,
        } => {
            w.push_bytes(TAG_DIALECT, &[dialect.as_u8()]);
            let flags = if *parameterized {
                SINK_FLAG_PRIMARY_BIT
            } else {
                0
            };
            w.push_bytes(TAG_SINK_FLAGS, &[flags]);
            w.push_bytes(TAG_TARGET_PRIMARY, query.as_bytes());
        }
        SinkPayload::CommandExec {
            program,
            args,
            via_shell,
        } => {
            let flags = if *via_shell { SINK_FLAG_PRIMARY_BIT } else { 0 };
            w.push_bytes(TAG_SINK_FLAGS, &[flags]);
            w.push_bytes(TAG_TARGET_PRIMARY, program.as_bytes());
            for arg in args {
                w.push_bytes(TAG_TARGET_SECONDARY, arg.as_bytes());
            }
        }
        SinkPayload::FileAccess {
            path,
            write,
            archive_root,
        } => {
            let flags = if *write { SINK_FLAG_PRIMARY_BIT } else { 0 };
            w.push_bytes(TAG_SINK_FLAGS, &[flags]);
            w.push_bytes(TAG_TARGET_PRIMARY, path.as_bytes());
            if let Some(root) = archive_root {
                w.push_bytes(TAG_TARGET_SECONDARY, root.as_bytes());
            }
        }
        SinkPayload::SsrfConnect {
            host_or_url,
            resolved_ips,
            port,
        } => {
            w.push_bytes(TAG_TARGET_PRIMARY, host_or_url.as_bytes());
            for ip in resolved_ips {
                w.push_bytes(TAG_TARGET_SECONDARY, ip.as_bytes());
            }
            w.push_bytes(TAG_PORT_U16, &port.to_be_bytes());
        }
        SinkPayload::JvmClassLoad {
            class_name,
            has_code_source,
            bytecode,
        } => {
            let flags = if *has_code_source {
                SINK_FLAG_PRIMARY_BIT
            } else {
                0
            };
            w.push_bytes(TAG_SINK_FLAGS, &[flags]);
            w.push_bytes(TAG_TARGET_PRIMARY, class_name.as_bytes());
            w.push_bytes(TAG_RAW_BYTES, bytecode);
        }
        SinkPayload::PythonPickle { data } => {
            w.push_bytes(TAG_RAW_BYTES, data);
        }
        SinkPayload::DeserTarget {
            runtime,
            type_name,
            hierarchy,
            jndi_uri,
        } => {
            w.push_str_non_empty(TAG_DIALECT, runtime);
            w.push_str_non_empty(TAG_TARGET_PRIMARY, type_name);
            for item in hierarchy {
                w.push_bytes(TAG_TARGET_SECONDARY, item.as_bytes());
            }
            if !jndi_uri.is_empty() {
                if jndi_uri.contains("://") {
                    w.push_bytes(TAG_TARGET_SECONDARY, jndi_uri.as_bytes());
                } else {
                    let tagged = format!("jndi:{jndi_uri}");
                    w.push_bytes(TAG_TARGET_SECONDARY, tagged.as_bytes());
                }
            }
        }
    }

    w.finish()
}

/// Encodes a Path B (`ReportVmDetection`) binary TLV frame.
pub fn encode_vm_report_frame(req: Option<&RequestContext>, report: &VmDetectionReport) -> Vec<u8> {
    let mut w = TlvWriter::new(FrameKind::ReportVmDetection, 0);
    if let Some(r) = req {
        w.push_request(r);
    }
    w.push_str_non_empty(TAG_VM_RUNTIME, &report.runtime);
    w.push_str_non_empty(TAG_VM_DETECTOR_ID, &report.detector_id);
    w.push_str_non_empty(TAG_VM_CATEGORY, &report.category);
    w.push_bytes(TAG_VM_HIGH_CONFIDENCE, &[u8::from(report.high_confidence)]);
    w.push_str_non_empty(TAG_VM_SUMMARY, &report.summary);
    w.push_str_non_empty(TAG_VM_EVIDENCE, &report.evidence);
    for frame in &report.stack_frames {
        w.push_bytes(TAG_VM_STACK_FRAME, frame.as_bytes());
    }
    w.push_str_non_empty(TAG_VM_DUMP_ID, &report.dump_id);
    w.finish()
}

/// Encodes an entry-point (`CheckEntry`) binary TLV frame.
pub fn encode_check_entry_frame(req: &RequestContext) -> Vec<u8> {
    let mut w = TlvWriter::new(FrameKind::CheckEntry, 0);
    w.push_request(req);
    w.finish()
}

/// Decodes a binary TLV frame produced by any language bridge.
pub fn decode_frame(bytes: &[u8]) -> Result<DecodedFrame, String> {
    if bytes.len() < WIRE_HEADER_LEN {
        return Err(format!(
            "tlv frame too short: {} < {WIRE_HEADER_LEN}",
            bytes.len()
        ));
    }
    if &bytes[0..4] != WIRE_MAGIC {
        return Err("invalid tlv frame magic".to_string());
    }
    let version = bytes[4];
    if version != WIRE_VERSION {
        return Err(format!("unsupported tlv frame version: {version}"));
    }
    let kind = FrameKind::from_u8(bytes[5])
        .ok_or_else(|| format!("unknown tlv frame kind: {}", bytes[5]))?;
    let flags = u16::from_be_bytes([bytes[6], bytes[7]]);
    let tlv_count = u16::from_be_bytes([bytes[8], bytes[9]]) as usize;

    let mut req = RequestContext::default();
    let mut sink_kind: Option<SinkKind> = None;
    let mut dialect_bytes: Option<&[u8]> = None;
    let mut sink_flags: u8 = 0;
    let mut target_primary = String::new();
    let mut target_secondary: Vec<String> = Vec::new();
    let mut port: u16 = 0;
    let mut raw_bytes: Vec<u8> = Vec::new();

    let mut vm_report = VmDetectionReport::default();

    let mut cursor = WIRE_HEADER_LEN;
    for idx in 0..tlv_count {
        if cursor + 5 > bytes.len() {
            return Err(format!("truncated tlv header at entry {idx}"));
        }
        let tag = bytes[cursor];
        let len = u32::from_be_bytes([
            bytes[cursor + 1],
            bytes[cursor + 2],
            bytes[cursor + 3],
            bytes[cursor + 4],
        ]) as usize;
        cursor += 5;
        let end = cursor
            .checked_add(len)
            .ok_or_else(|| format!("tlv length overflow at entry {idx}"))?;
        if end > bytes.len() {
            return Err(format!("truncated tlv payload at entry {idx}"));
        }
        let val = &bytes[cursor..end];
        cursor = end;

        match tag {
            TAG_REQUEST_ID => req.request_id = decode_utf8(tag, val)?,
            TAG_TRACE_ID => req.trace_id = decode_utf8(tag, val)?,
            TAG_SPAN_ID => req.span_id = decode_utf8(tag, val)?,
            TAG_CLIENT_IP => req.client_ip = decode_utf8(tag, val)?,
            TAG_METHOD => req.method = decode_utf8(tag, val)?,
            TAG_PATH => req.path = decode_utf8(tag, val)?,
            TAG_ROUTE => req.route = decode_utf8(tag, val)?,
            TAG_USER_ID => req.user_id = decode_utf8(tag, val)?,
            TAG_PARAM_VALUE => req.param_values.push(decode_utf8(tag, val)?),
            TAG_HEADER_KV => {
                let s = decode_utf8(tag, val)?;
                if let Some((k, v)) = s.split_once(':') {
                    req.headers
                        .push((k.trim().to_string(), v.trim_start().to_string()));
                } else {
                    req.headers.push((s, String::new()));
                }
            }
            TAG_QUERY => req.query = decode_utf8(tag, val)?,
            TAG_PEER_IP => req.peer_ip = decode_utf8(tag, val)?,
            TAG_CLIENT_IP_TRUST => {
                if val.len() != 1 {
                    return Err(format!(
                        "TAG_CLIENT_IP_TRUST expected 1 byte, got {}",
                        val.len()
                    ));
                }
                req.client_ip_trust = ClientIpTrust::from_u8(val[0])
                    .ok_or_else(|| format!("unknown client ip trust: {}", val[0]))?;
            }
            TAG_SINK_KIND => {
                if val.len() != 1 {
                    return Err(format!("TAG_SINK_KIND expected 1 byte, got {}", val.len()));
                }
                sink_kind = Some(
                    SinkKind::from_u8(val[0])
                        .ok_or_else(|| format!("unknown sink kind: {}", val[0]))?,
                );
            }
            TAG_DIALECT => {
                dialect_bytes = Some(val);
            }
            TAG_SINK_FLAGS => {
                if val.len() != 1 {
                    return Err(format!("TAG_SINK_FLAGS expected 1 byte, got {}", val.len()));
                }
                sink_flags = val[0];
            }
            TAG_TARGET_PRIMARY => target_primary = decode_utf8(tag, val)?,
            TAG_TARGET_SECONDARY => target_secondary.push(decode_utf8(tag, val)?),
            TAG_PORT_U16 => {
                if val.len() != 2 {
                    return Err(format!("TAG_PORT_U16 expected 2 bytes, got {}", val.len()));
                }
                port = u16::from_be_bytes([val[0], val[1]]);
            }
            TAG_RAW_BYTES => raw_bytes = val.to_vec(),
            TAG_VM_RUNTIME => vm_report.runtime = decode_utf8(tag, val)?,
            TAG_VM_DETECTOR_ID => vm_report.detector_id = decode_utf8(tag, val)?,
            TAG_VM_CATEGORY => vm_report.category = decode_utf8(tag, val)?,
            TAG_VM_HIGH_CONFIDENCE => {
                if val.len() != 1 {
                    return Err(format!(
                        "TAG_VM_HIGH_CONFIDENCE expected 1 byte, got {}",
                        val.len()
                    ));
                }
                vm_report.high_confidence = val[0] != 0;
            }
            TAG_VM_SUMMARY => vm_report.summary = decode_utf8(tag, val)?,
            TAG_VM_EVIDENCE => vm_report.evidence = decode_utf8(tag, val)?,
            TAG_VM_STACK_FRAME => vm_report.stack_frames.push(decode_utf8(tag, val)?),
            TAG_VM_DUMP_ID => vm_report.dump_id = decode_utf8(tag, val)?,
            // Ignore unknown extension tags for forward compatibility.
            _ => {}
        }
    }

    if cursor != bytes.len() {
        return Err(format!(
            "trailing bytes after tlv entries: {} unconsumed",
            bytes.len() - cursor
        ));
    }

    let request_opt = if req.is_present() { Some(req) } else { None };

    match kind {
        FrameKind::CheckEntry => Ok(DecodedFrame::CheckEntry {
            request: request_opt.unwrap_or_default(),
            flags,
        }),
        FrameKind::ReportVmDetection => Ok(DecodedFrame::ReportVmDetection {
            request: request_opt,
            report: vm_report,
            flags,
        }),
        FrameKind::EvalLexicalSink => {
            let sk = sink_kind.ok_or_else(|| "missing TAG_SINK_KIND in eval frame".to_string())?;
            let primary_flag = (sink_flags & SINK_FLAG_PRIMARY_BIT) != 0;
            let sink = match sk {
                SinkKind::Sql => {
                    let dialect = match dialect_bytes {
                        None => SqlDialect::Ansi,
                        Some([b]) => SqlDialect::from_u8(*b)
                            .ok_or_else(|| format!("unknown sql dialect byte: {b}"))?,
                        Some(raw) => {
                            let s = decode_utf8(TAG_DIALECT, raw)?;
                            SqlDialect::parse_str(&s)
                                .ok_or_else(|| format!("unknown sql dialect: {s}"))?
                        }
                    };
                    SinkPayload::Sql {
                        dialect,
                        query: target_primary,
                        parameterized: primary_flag,
                    }
                }
                SinkKind::CommandExec => SinkPayload::CommandExec {
                    program: target_primary,
                    args: target_secondary,
                    via_shell: primary_flag,
                },
                SinkKind::FileAccess => SinkPayload::FileAccess {
                    path: target_primary,
                    write: primary_flag,
                    archive_root: target_secondary.into_iter().next(),
                },
                SinkKind::SsrfConnect => SinkPayload::SsrfConnect {
                    host_or_url: target_primary,
                    resolved_ips: target_secondary,
                    port,
                },
                SinkKind::JvmClassLoad => SinkPayload::JvmClassLoad {
                    class_name: target_primary,
                    has_code_source: primary_flag,
                    bytecode: raw_bytes,
                },
                SinkKind::PythonPickle => SinkPayload::PythonPickle { data: raw_bytes },
                SinkKind::DeserTarget => {
                    let runtime = match dialect_bytes {
                        Some(raw) => decode_utf8(TAG_DIALECT, raw)?,
                        None => String::new(),
                    };
                    let mut type_name = target_primary;
                    let mut jndi_uri = String::new();
                    let mut hierarchy = Vec::new();
                    if type_name.contains("://") {
                        jndi_uri = core::mem::take(&mut type_name);
                    }
                    for item in target_secondary {
                        if let Some(rest) = item.strip_prefix("jndi:") {
                            jndi_uri = rest.to_string();
                        } else if jndi_uri.is_empty() && item.contains("://") {
                            jndi_uri = item;
                        } else {
                            hierarchy.push(item);
                        }
                    }
                    SinkPayload::DeserTarget {
                        runtime,
                        type_name,
                        hierarchy,
                        jndi_uri,
                    }
                }
            };
            Ok(DecodedFrame::EvalLexicalSink {
                request: request_opt,
                sink,
                flags,
            })
        }
    }
}

fn decode_utf8(_tag: u8, bytes: &[u8]) -> Result<String, String> {
    Ok(String::from_utf8_lossy(bytes).into_owned())
}
