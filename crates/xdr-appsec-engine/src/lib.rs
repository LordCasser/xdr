#![forbid(unsafe_code)]
//! Pure-Rust, zero-unsafe, deterministic multi-dialect lexer, binary format scanner,
//! and bounded linear DFA application runtime security engine (`native` + `wasm32`).

pub mod context;
pub mod fuel;
mod lexers;
pub mod policy;
pub mod rules;
pub mod wire;

pub use context::{
    ClientIpTrust, EvalResult, OCSF_CLASS_ENTRY_PATCH, OCSF_CLASS_RASP_DETECTION, RequestContext,
    SinkKind, SinkPayload, SqlDialect, VerdictAction, VmDetectionReport,
};
pub use fuel::{BudgetExceeded, DEFAULT_FUEL_BUDGET, Fuel, MAX_FUEL_BUDGET, MIN_FUEL_BUDGET};
pub use policy::{
    AppProtectionMode, AppSecPolicy, DetectorOverride, ExemptionRule, GolangPolicyOverrides,
    JvmPolicyOverrides, MAX_BLOCKED_CLIENT_CIDRS, NodeJsPolicyOverrides, PatchTarget,
    PythonPolicyOverrides, RuntimePolicyOverrides, SinkToggles, SqlPolicy, SsrfPolicy,
    VirtualPatchRule,
};
pub use rules::{CompiledAppPolicy, MAX_DFA_SIZE_LIMIT, MAX_NFA_SIZE_LIMIT};
pub use wire::{
    DecodedFrame, FrameKind, SINK_FLAG_PRIMARY_BIT, TAG_CLIENT_IP, TAG_CLIENT_IP_TRUST,
    TAG_DIALECT, TAG_HEADER_KV, TAG_METHOD, TAG_PARAM_VALUE, TAG_PATH, TAG_PEER_IP, TAG_PORT_U16,
    TAG_QUERY, TAG_RAW_BYTES, TAG_REQUEST_ID, TAG_ROUTE, TAG_SINK_FLAGS, TAG_SINK_KIND,
    TAG_SPAN_ID, TAG_TARGET_PRIMARY, TAG_TARGET_SECONDARY, TAG_TRACE_ID, TAG_USER_ID,
    TAG_VM_CATEGORY, TAG_VM_DETECTOR_ID, TAG_VM_DUMP_ID, TAG_VM_EVIDENCE, TAG_VM_HIGH_CONFIDENCE,
    TAG_VM_RUNTIME, TAG_VM_STACK_FRAME, TAG_VM_SUMMARY, VERDICT_FLAG_BUDGET_EXCEEDED,
    VERDICT_FLAG_EMIT_EVENT, VERDICT_FLAG_SHOULD_BLOCK, VERDICT_MAGIC, VERDICT_WIRE_LEN,
    VerdictWire, WIRE_HEADER_LEN, WIRE_MAGIC, WIRE_VERSION, decode_frame, encode_check_entry_frame,
    encode_eval_frame, encode_vm_report_frame,
};

use lexers::truncate_evidence;

/// Pure-Rust deterministic RASP decision engine compiled from an [`AppSecPolicy`].
#[derive(Debug)]
pub struct Engine {
    compiled: CompiledAppPolicy,
}

impl Engine {
    /// Compiles an [`AppSecPolicy`] into a ready-to-evaluate [`Engine`].
    pub fn new(policy: AppSecPolicy) -> Result<Self, String> {
        let compiled = CompiledAppPolicy::compile(policy)?;
        Ok(Self { compiled })
    }

    /// Returns the active normalized [`AppSecPolicy`].
    #[inline]
    pub fn policy(&self) -> &AppSecPolicy {
        self.compiled.policy()
    }

    /// Evaluates trusted client source IP/CIDR blocklist (`blocked_client_cidrs`,
    /// `class_uid = 6003`).
    ///
    /// Independent of `policy.sinks.virtual_patches`. Enforces a strict [`ClientIpTrust`] gate:
    /// requests with [`ClientIpTrust::Untrusted`] are never blocked.
    pub fn check_client_ip(&self, req: &RequestContext) -> EvalResult {
        if !req.client_ip_trust.is_trusted() || !self.compiled.has_blocked_client_cidrs() {
            return EvalResult::allow(OCSF_CLASS_ENTRY_PATCH, 0);
        }
        let trimmed = req.client_ip.trim();
        if trimmed.is_empty() {
            return EvalResult::allow(OCSF_CLASS_ENTRY_PATCH, 0);
        }

        let mut fuel = Fuel::new(self.compiled.policy().fuel_budget);
        if fuel.consume(2).is_err() {
            return EvalResult::fail_open_budget(OCSF_CLASS_ENTRY_PATCH, fuel.consumed());
        }

        let Ok(parsed) = trimmed.parse::<core::net::IpAddr>() else {
            return EvalResult::allow(OCSF_CLASS_ENTRY_PATCH, fuel.consumed());
        };
        let canon_ip = match parsed {
            core::net::IpAddr::V4(v4) => core::net::IpAddr::V4(v4),
            core::net::IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(core::net::IpAddr::V4)
                .unwrap_or(core::net::IpAddr::V6(v6)),
        };

        let mut comparisons = 0u32;
        let matched = self
            .compiled
            .match_blocked_client_ip(canon_ip, &mut comparisons);
        if fuel.consume(comparisons).is_err() {
            return EvalResult::fail_open_budget(OCSF_CLASS_ENTRY_PATCH, fuel.consumed());
        }

        let Some(matched_cidr_label) = matched else {
            return EvalResult::allow(OCSF_CLASS_ENTRY_PATCH, fuel.consumed());
        };

        let canon_str = canon_ip.to_string();
        self.compiled.adjudicate(
            "appsec.client_ip_blocked".to_string(),
            "IOA-APP-IPBLOCK-001".to_string(),
            "client_ip_blocklist".to_string(),
            true,
            403,
            format!(
                "trusted client IP `{canon_str}` ({}) matched blocked_client_cidrs `{matched_cidr_label}`",
                req.client_ip_trust.as_str()
            ),
            canon_str.clone(),
            OCSF_CLASS_ENTRY_PATCH,
            None,
            Some(req),
            &canon_str,
            fuel.consumed(),
        )
    }

    /// Evaluates HTTP/RPC request-entry virtual patches (`class_uid = 6003`) without
    /// re-evaluating `blocked_client_cidrs`.
    pub fn check_entry_patches(&self, req: &RequestContext) -> EvalResult {
        let mut fuel = Fuel::new(self.compiled.policy().fuel_budget);
        match self.compiled.match_entry_patches(req, &mut fuel) {
            Err(BudgetExceeded) => {
                EvalResult::fail_open_budget(OCSF_CLASS_ENTRY_PATCH, fuel.consumed())
            }
            Ok(None) => EvalResult::allow(OCSF_CLASS_ENTRY_PATCH, fuel.consumed()),
            Ok(Some(pm)) => self.compiled.adjudicate(
                pm.rule_id,
                pm.ioa_id,
                "virtual_patch".to_string(),
                pm.block_in_compatible,
                pm.http_status,
                pm.detail,
                pm.evidence,
                OCSF_CLASS_ENTRY_PATCH,
                None,
                Some(req),
                req.effective_route(),
                fuel.consumed(),
            ),
        }
    }

    /// Evaluates trusted client IP blocklist and HTTP/RPC request-entry virtual patches
    /// (`class_uid = 6003`).
    pub fn check_entry(&self, req: &RequestContext) -> EvalResult {
        let ip_res = self.check_client_ip(req);
        if ip_res.action.should_block() || ip_res.action == VerdictAction::FailOpenBudget {
            return ip_res;
        }
        let patch_res = self.check_entry_patches(req);
        if ip_res.action == VerdictAction::AuditWouldBlock {
            if patch_res.action.should_block() || patch_res.action == VerdictAction::FailOpenBudget
            {
                return patch_res;
            }
            return ip_res;
        }
        patch_res
    }

    /// Evaluates a Path A lexical or binary sink (`class_uid = 6002`).
    pub fn evaluate_sink(&self, req: Option<&RequestContext>, sink: &SinkPayload) -> EvalResult {
        let policy = self.compiled.policy();
        let mut fuel = Fuel::new(policy.fuel_budget);

        // 1. Built-in lexical / binary scanner for the sink category.
        let scan_result = match sink {
            SinkPayload::Sql {
                dialect,
                query,
                parameterized,
            } if policy.sinks.sql => {
                lexers::sql::analyze(*dialect, query, *parameterized, req, policy, &mut fuel)
            }
            SinkPayload::CommandExec {
                program,
                args,
                via_shell,
            } if policy.sinks.command => {
                lexers::shell::analyze(program, args, *via_shell, req, &mut fuel)
            }
            SinkPayload::FileAccess {
                path,
                write,
                archive_root,
            } if policy.sinks.file_path => {
                lexers::path::analyze(path, *write, archive_root.as_deref(), req, &mut fuel)
            }
            SinkPayload::SsrfConnect {
                host_or_url,
                resolved_ips,
                port,
            } if policy.sinks.ssrf => lexers::ssrf::analyze(
                host_or_url,
                resolved_ips,
                *port,
                &policy.ssrf_policy,
                &mut fuel,
            ),
            SinkPayload::JvmClassLoad {
                class_name,
                has_code_source,
                bytecode,
            } if policy.sinks.jvm_class => lexers::jvm_class::analyze(
                class_name,
                *has_code_source,
                bytecode,
                req,
                &policy.runtime_overrides.jvm,
                &mut fuel,
            ),
            SinkPayload::PythonPickle { data } if policy.sinks.python_pickle => {
                lexers::py_pickle::analyze(data, &policy.runtime_overrides.python, &mut fuel)
            }
            SinkPayload::DeserTarget {
                runtime,
                type_name,
                hierarchy,
                jndi_uri,
            } if policy.sinks.deserialization => lexers::deser::analyze(
                runtime,
                type_name,
                hierarchy,
                jndi_uri,
                &policy.runtime_overrides.jvm,
                &mut fuel,
            ),
            _ => Ok(None),
        };

        match scan_result {
            Err(BudgetExceeded) => {
                return EvalResult::fail_open_budget(OCSF_CLASS_RASP_DETECTION, fuel.consumed());
            }
            Ok(Some(finding)) => {
                return self.compiled.adjudicate(
                    finding.rule_id,
                    finding.ioa_id,
                    finding.category,
                    finding.high_confidence,
                    403,
                    finding.detail,
                    finding.evidence,
                    OCSF_CLASS_RASP_DETECTION,
                    None,
                    req,
                    sink.primary_target(),
                    fuel.consumed(),
                );
            }
            Ok(None) => {}
        }

        // 2. Sink-targeted virtual patches (`PatchTarget::SinkTarget`).
        match self.compiled.match_sink_patches(req, sink, &mut fuel) {
            Err(BudgetExceeded) => {
                EvalResult::fail_open_budget(OCSF_CLASS_RASP_DETECTION, fuel.consumed())
            }
            Ok(None) => EvalResult::allow(OCSF_CLASS_RASP_DETECTION, fuel.consumed()),
            Ok(Some(pm)) => self.compiled.adjudicate(
                pm.rule_id,
                pm.ioa_id,
                "virtual_patch".to_string(),
                pm.block_in_compatible,
                pm.http_status,
                pm.detail,
                pm.evidence,
                OCSF_CLASS_RASP_DETECTION,
                None,
                req,
                sink.primary_target(),
                fuel.consumed(),
            ),
        }
    }

    /// Adjudicates a Path B language-native VM detector report (`class_uid = 6002`).
    pub fn adjudicate_vm_report(
        &self,
        req: Option<&RequestContext>,
        report: &VmDetectionReport,
    ) -> EvalResult {
        let policy = self.compiled.policy();
        let mut fuel = Fuel::new(policy.fuel_budget);

        if !policy.sinks.vm_detectors {
            return EvalResult::allow(OCSF_CLASS_RASP_DETECTION, fuel.consumed());
        }

        if fuel.consume(4).is_err() {
            return EvalResult::fail_open_budget(OCSF_CLASS_RASP_DETECTION, fuel.consumed());
        }

        // Honor Node.js prototype key allowlist ONLY for direct top-level properties on
        // `Object.prototype` (`Object.prototype.<key>` or `$.__proto__.<key>` with no nested path).
        if report.runtime.eq_ignore_ascii_case("nodejs")
            && report.detector_id.contains("proto_pollution")
            && !policy
                .runtime_overrides
                .nodejs
                .allowed_proto_keys
                .is_empty()
            && matches_allowed_top_level_proto_key(
                &report.evidence,
                &policy.runtime_overrides.nodejs.allowed_proto_keys,
            )
        {
            return EvalResult::allow(OCSF_CLASS_RASP_DETECTION, fuel.consumed());
        }

        let rule_id = if report.detector_id.is_empty() {
            format!("{}.vm_detection", report.runtime)
        } else {
            report.detector_id.clone()
        };
        let category = if report.category.is_empty() {
            "vm_runtime_detection".to_string()
        } else {
            report.category.clone()
        };
        let ioa_id = vm_ioa_id(&report.runtime, &category);
        let detail = if report.summary.is_empty() {
            format!("VM detector `{rule_id}` triggered in `{}`", report.runtime)
        } else {
            report.summary.clone()
        };
        let evidence = if report.evidence.is_empty() && !report.stack_frames.is_empty() {
            truncate_evidence(&report.stack_frames.join(" <- "), 180)
        } else {
            truncate_evidence(&report.evidence, 180)
        };
        let dump_id = if report.dump_id.is_empty() {
            None
        } else {
            Some(report.dump_id.clone())
        };

        self.compiled.adjudicate(
            rule_id,
            ioa_id,
            category,
            report.high_confidence,
            403,
            detail,
            evidence,
            OCSF_CLASS_RASP_DETECTION,
            dump_id,
            req,
            &report.evidence,
            fuel.consumed(),
        )
    }

    /// Decodes a compact binary TLV frame and dispatches to the appropriate evaluator.
    pub fn evaluate_wire(&self, frame_bytes: &[u8]) -> Result<EvalResult, String> {
        match decode_frame(frame_bytes)? {
            DecodedFrame::CheckEntry { request, .. } => Ok(self.check_entry(&request)),
            DecodedFrame::EvalLexicalSink { request, sink, .. } => {
                Ok(self.evaluate_sink(request.as_ref(), &sink))
            }
            DecodedFrame::ReportVmDetection {
                request, report, ..
            } => Ok(self.adjudicate_vm_report(request.as_ref(), &report)),
        }
    }
}

fn matches_allowed_top_level_proto_key(evidence: &str, allowed_keys: &[String]) -> bool {
    let ev = evidence.trim();
    let prop = if let Some(rest) = ev.strip_prefix("Object.prototype.") {
        rest
    } else if let Some(rest) = ev.strip_prefix("$.__proto__.") {
        rest
    } else {
        return false;
    };
    if prop.is_empty()
        || prop.contains('.')
        || prop.contains('[')
        || prop.contains('{')
        || prop.contains('"')
        || prop.contains('\'')
        || prop.bytes().any(|b| b.is_ascii_whitespace())
    {
        return false;
    }
    allowed_keys.iter().any(|key| key == prop)
}

fn vm_ioa_id(runtime: &str, category: &str) -> String {
    match runtime.to_ascii_lowercase().as_str() {
        "jvm" | "java" => "IOA-APP-JVM-VM01".to_string(),
        "python" => "IOA-APP-PY-VM01".to_string(),
        "nodejs" | "node" => "IOA-APP-NODE-VM01".to_string(),
        "golang" | "go" => "IOA-APP-GO-VM01".to_string(),
        _ if !category.is_empty() => "IOA-APP-VM-001".to_string(),
        _ => "IOA-APP-VM-000".to_string(),
    }
}
