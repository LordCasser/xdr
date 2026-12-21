//! Compiled linear-time virtual patch rules (`aho-corasick` prefilter +
//! `regex-automata` bounded DFA), exemptions, and mode adjudication.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex_automata::Input;
use regex_automata::dfa::{Automaton, dense};
use regex_automata::nfa::thompson;
use regex_automata::util::syntax;

use crate::context::{EvalResult, RequestContext, SinkPayload, VerdictAction};
use crate::fuel::{BudgetExceeded, Fuel};
use crate::lexers::truncate_evidence;
use crate::policy::{
    AppProtectionMode, AppSecPolicy, DetectorOverride, PatchTarget, VirtualPatchRule,
};

/// Maximum compiled dense DFA memory budget per virtual patch pattern (256 KiB).
pub const MAX_DFA_SIZE_LIMIT: usize = 256 * 1024;
/// Maximum compiled NFA memory budget per virtual patch pattern (256 KiB).
pub const MAX_NFA_SIZE_LIMIT: usize = 256 * 1024;

#[derive(Debug)]
struct CompiledPatch {
    rule: VirtualPatchRule,
    prefilter: Option<AhoCorasick>,
    dfa: Option<dense::DFA<Vec<u32>>>,
}

/// Match result produced by a compiled [`VirtualPatchRule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PatchMatch {
    pub rule_id: String,
    pub ioa_id: String,
    pub block_in_compatible: bool,
    pub http_status: u16,
    pub detail: String,
    pub evidence: String,
}

/// Immutable compiled representation of an [`AppSecPolicy`].
#[derive(Debug)]
pub struct CompiledAppPolicy {
    policy: AppSecPolicy,
    patches: Vec<CompiledPatch>,
}

impl CompiledAppPolicy {
    /// Compiles and validates an [`AppSecPolicy`], rejecting pathological or invalid DFA patterns.
    pub fn compile(mut policy: AppSecPolicy) -> Result<Self, String> {
        policy.normalize();
        let mut patches = Vec::with_capacity(policy.virtual_patches.len());

        for rule in &policy.virtual_patches {
            if !rule.enabled {
                continue;
            }
            if rule.id.trim().is_empty() {
                return Err("virtual patch rule has empty id".to_string());
            }

            let prefilter = if !rule.literals.is_empty() {
                let ac = AhoCorasickBuilder::new()
                    .ascii_case_insensitive(true)
                    .build(&rule.literals)
                    .map_err(|e| {
                        format!(
                            "failed to compile aho-corasick prefilter for rule `{}`: {e}",
                            rule.id
                        )
                    })?;
                Some(ac)
            } else {
                None
            };

            let dfa = if let Some(pat) = rule.dfa_pattern.as_deref() {
                if pat.trim().is_empty() {
                    None
                } else {
                    // Compile and retain a strictly bounded dense DFA so matching is guaranteed
                    // O(n) single-pass without backtracking or silent PikeVM fallback.
                    // `unicode(false)` enables ASCII `\s`/`\w`/`\d`/`(?i:...)` without Unicode tables
                    // (matching `regex-automata` workspace feature set and keeping `wasm32` tiny).
                    let compiled_dfa = dense::DFA::builder()
                        .configure(
                            dense::Config::new()
                                .dfa_size_limit(Some(MAX_DFA_SIZE_LIMIT))
                                .determinize_size_limit(Some(MAX_DFA_SIZE_LIMIT)),
                        )
                        .thompson(thompson::Config::new().nfa_size_limit(Some(MAX_NFA_SIZE_LIMIT)))
                        .syntax(syntax::Config::new().utf8(true).unicode(false))
                        .build(pat)
                        .map_err(|e| {
                            format!(
                                "virtual patch rule `{}` exceeds bounded DFA limit or is invalid: {e}",
                                rule.id
                            )
                        })?;
                    Some(compiled_dfa)
                }
            } else {
                None
            };

            if prefilter.is_none() && dfa.is_none() {
                continue;
            }

            patches.push(CompiledPatch {
                rule: rule.clone(),
                prefilter,
                dfa,
            });
        }

        Ok(Self { policy, patches })
    }

    /// Returns the underlying normalized [`AppSecPolicy`].
    #[inline]
    pub fn policy(&self) -> &AppSecPolicy {
        &self.policy
    }

    /// Evaluates enabled entry-point virtual patches (`Path`, `Query`, `Header`, `Param`).
    ///
    /// Cheap structural targets (`Path`, then `Query`) are evaluated before potentially large
    /// `Header` and `Param` collections so benign header/param padding cannot starve structural
    /// virtual patches, while still preserving deterministic rule priority order.
    pub(crate) fn match_entry_patches(
        &self,
        req: &RequestContext,
        fuel: &mut Fuel,
    ) -> Result<Option<PatchMatch>, BudgetExceeded> {
        if !self.policy.sinks.virtual_patches || self.patches.is_empty() {
            return Ok(None);
        }

        let mut eligible: Vec<usize> = Vec::with_capacity(self.patches.len());
        for (idx, patch) in self.patches.iter().enumerate() {
            fuel.consume(2)?;
            if scope_matches(&patch.rule, Some(req)) {
                eligible.push(idx);
            }
        }
        if eligible.is_empty() {
            return Ok(None);
        }

        // Highest-priority confirmed match found so far: `(position_in_eligible, PatchMatch)`.
        // Once a match is found at `pos`, only strictly earlier rules (`eligible[..pos]`) can
        // take precedence, and any subsequent `BudgetExceeded` returns `best` instead of failing open.
        let mut best: Option<(usize, PatchMatch)> = None;

        // Phase 1: `Path` / `Route` targets across eligible rules.
        if !req.path.is_empty() || !req.route.is_empty() {
            for (pos, &idx) in eligible.iter().enumerate() {
                let patch = &self.patches[idx];
                if !patch.targets_entry(PatchTarget::Path) {
                    continue;
                }
                if !req.path.is_empty() && patch.matches_text(&req.path, fuel)? {
                    best = Some((pos, patch.to_match("path", &req.path)));
                    break;
                }
                if !req.route.is_empty()
                    && req.route != req.path
                    && patch.matches_text(&req.route, fuel)?
                {
                    best = Some((pos, patch.to_match("route", &req.route)));
                    break;
                }
            }
        }
        if let Some((0, m)) = best {
            return Ok(Some(m));
        }

        // Phase 2: `Query` targets across rules strictly higher priority than `best`.
        let query_limit = best.as_ref().map_or(eligible.len(), |(pos, _)| *pos);
        if !req.query.is_empty() && query_limit > 0 {
            for (pos, &idx) in eligible[..query_limit].iter().enumerate() {
                let patch = &self.patches[idx];
                if !patch.targets_entry(PatchTarget::Query) {
                    continue;
                }
                match patch.matches_text(&req.query, fuel) {
                    Ok(true) => {
                        best = Some((pos, patch.to_match("query", &req.query)));
                        break;
                    }
                    Ok(false) => {}
                    Err(BudgetExceeded) => {
                        return match best {
                            Some((_, m)) => Ok(Some(m)),
                            None => Err(BudgetExceeded),
                        };
                    }
                }
            }
        }
        if let Some((0, m)) = best {
            return Ok(Some(m));
        }

        // Phase 3: `Header` and `Param` collections across rules strictly higher priority than `best`.
        let body_limit = best.as_ref().map_or(eligible.len(), |(pos, _)| *pos);
        for &idx in &eligible[..body_limit] {
            let patch = &self.patches[idx];
            let targets: &[PatchTarget] = if patch.rule.targets.is_empty() {
                &[PatchTarget::Header, PatchTarget::Param]
            } else {
                &patch.rule.targets
            };

            for &target in targets {
                match target {
                    PatchTarget::Header => {
                        for (k, v) in &req.headers {
                            let combined = format!("{k}: {v}");
                            match patch.matches_text(&combined, fuel) {
                                Ok(true) => return Ok(Some(patch.to_match("header", &combined))),
                                Ok(false) => {}
                                Err(BudgetExceeded) => {
                                    return match best {
                                        Some((_, m)) => Ok(Some(m)),
                                        None => Err(BudgetExceeded),
                                    };
                                }
                            }
                        }
                    }
                    PatchTarget::Param => {
                        for p in &req.param_values {
                            if p.is_empty() {
                                continue;
                            }
                            match patch.matches_text(p, fuel) {
                                Ok(true) => return Ok(Some(patch.to_match("param", p))),
                                Ok(false) => {}
                                Err(BudgetExceeded) => {
                                    return match best {
                                        Some((_, m)) => Ok(Some(m)),
                                        None => Err(BudgetExceeded),
                                    };
                                }
                            }
                        }
                    }
                    PatchTarget::Path | PatchTarget::Query | PatchTarget::SinkTarget => {}
                }
            }
        }

        Ok(best.map(|(_, m)| m))
    }

    /// Evaluates enabled sink-target virtual patches (`PatchTarget::SinkTarget`).
    pub(crate) fn match_sink_patches(
        &self,
        req: Option<&RequestContext>,
        sink: &SinkPayload,
        fuel: &mut Fuel,
    ) -> Result<Option<PatchMatch>, BudgetExceeded> {
        if !self.policy.sinks.virtual_patches || self.patches.is_empty() {
            return Ok(None);
        }

        let primary = sink.primary_target();
        for patch in &self.patches {
            fuel.consume(2)?;
            if !patch.rule.targets.contains(&PatchTarget::SinkTarget) {
                continue;
            }
            if !scope_matches(&patch.rule, req) {
                continue;
            }
            if !primary.is_empty() && patch.matches_text(primary, fuel)? {
                return Ok(Some(patch.to_match("sink_target", primary)));
            }
            if let SinkPayload::CommandExec { args, .. } = sink {
                for arg in args {
                    if !arg.is_empty() && patch.matches_text(arg, fuel)? {
                        return Ok(Some(patch.to_match("sink_target", arg)));
                    }
                }
            }
        }

        Ok(None)
    }

    /// Checks whether a matched rule or detector is covered by any configured exemption.
    pub(crate) fn is_exempt(
        &self,
        rule_or_detector_id: &str,
        req: Option<&RequestContext>,
        target: &str,
    ) -> bool {
        let route = req.map(RequestContext::effective_route).unwrap_or("");
        for ex in &self.policy.exemptions {
            if ex.rule_or_detector_id.is_none()
                && ex.route_prefix.is_none()
                && ex.target_prefix.is_none()
            {
                continue;
            }
            if let Some(id) = ex.rule_or_detector_id.as_deref()
                && id != rule_or_detector_id
            {
                continue;
            }
            if let Some(rp) = ex.route_prefix.as_deref()
                && !matches_route_prefix(route, rp)
            {
                continue;
            }
            if let Some(tp) = ex.target_prefix.as_deref()
                && !target.starts_with(tp)
            {
                continue;
            }
            return true;
        }
        false
    }

    /// Applies mode semantics, exemptions, and per-detector overrides to produce a final [`EvalResult`].
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn adjudicate(
        &self,
        rule_id: String,
        ioa_id: String,
        category: String,
        high_confidence: bool,
        block_http_status: u16,
        detail: String,
        evidence: String,
        class_uid: u32,
        dump_id: Option<String>,
        req: Option<&RequestContext>,
        exemption_target: &str,
        fuel_consumed: u32,
    ) -> EvalResult {
        if self.is_exempt(&rule_id, req, exemption_target) {
            return EvalResult::allow(class_uid, fuel_consumed);
        }

        let detector_override = self
            .policy
            .runtime_overrides
            .detector_modes
            .get(&rule_id)
            .copied();
        if detector_override == Some(DetectorOverride::Disabled) {
            return EvalResult::allow(class_uid, fuel_consumed);
        }

        let effective_status = if block_http_status == 0 {
            403
        } else {
            block_http_status
        };

        let (action, http_status, enforcement_action) = match self.policy.mode {
            AppProtectionMode::ObserveOnly => (VerdictAction::AuditWouldBlock, 200, "would_block"),
            AppProtectionMode::Compatible => match detector_override {
                Some(DetectorOverride::AuditOnly) => (VerdictAction::AuditWouldBlock, 200, "audit"),
                Some(DetectorOverride::Enforce) => (
                    VerdictAction::BlockRequest,
                    effective_status,
                    "block_request",
                ),
                Some(DetectorOverride::Disabled) => unreachable!(),
                None => {
                    if high_confidence {
                        (
                            VerdictAction::BlockRequest,
                            effective_status,
                            "block_request",
                        )
                    } else {
                        (VerdictAction::AuditWouldBlock, 200, "would_block")
                    }
                }
            },
            AppProtectionMode::Enforcing => match detector_override {
                Some(DetectorOverride::AuditOnly) => (VerdictAction::AuditWouldBlock, 200, "audit"),
                Some(DetectorOverride::Enforce) | None => (
                    VerdictAction::BlockRequest,
                    effective_status,
                    "block_request",
                ),
                Some(DetectorOverride::Disabled) => unreachable!(),
            },
        };

        EvalResult {
            action,
            http_status,
            rule_id,
            ioa_id,
            category,
            enforcement_action,
            detail,
            evidence,
            fuel_consumed,
            class_uid,
            dump_id,
        }
    }
}

impl CompiledPatch {
    #[inline]
    fn targets_entry(&self, target: PatchTarget) -> bool {
        self.rule.targets.is_empty() || self.rule.targets.contains(&target)
    }

    fn matches_text(&self, text: &str, fuel: &mut Fuel) -> Result<bool, BudgetExceeded> {
        fuel.consume_usize(text.len().max(1))?;

        if let Some(ac) = &self.prefilter {
            if !ac.is_match(text) {
                return Ok(false);
            }
            if self.dfa.is_none() {
                return Ok(true);
            }
        }

        if let Some(dfa) = &self.dfa {
            fuel.consume_usize(text.len().max(1))?;
            return Ok(dfa
                .try_search_fwd(&Input::new(text).earliest(true))
                .ok()
                .flatten()
                .is_some());
        }

        Ok(false)
    }

    fn to_match(&self, target_kind: &str, matched_text: &str) -> PatchMatch {
        let ioa = if self.rule.ioa_id.is_empty() {
            "IOA-APP-VPATCH-001".to_string()
        } else {
            self.rule.ioa_id.clone()
        };
        PatchMatch {
            rule_id: self.rule.id.clone(),
            ioa_id: ioa,
            block_in_compatible: self.rule.block_in_compatible,
            http_status: self.rule.http_status,
            detail: format!(
                "virtual patch `{}` matched on `{target_kind}`",
                self.rule.id
            ),
            evidence: truncate_evidence(matched_text, 180),
        }
    }
}

fn matches_route_prefix(route: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return false;
    }
    if prefix == "/" {
        return route.starts_with('/');
    }
    if prefix.ends_with('/') {
        route.starts_with(prefix)
    } else {
        route == prefix
            || (route.starts_with(prefix)
                && matches!(route.as_bytes().get(prefix.len()), Some(b'/' | b'?' | b'#')))
    }
}

fn scope_matches(rule: &VirtualPatchRule, req: Option<&RequestContext>) -> bool {
    if let Some(prefix) = rule.route_prefix.as_deref() {
        let Some(r) = req else {
            return false;
        };
        let route = r.effective_route();
        if !matches_route_prefix(route, prefix) && !matches_route_prefix(&r.path, prefix) {
            return false;
        }
    }
    if let Some(method) = rule.method.as_deref() {
        let Some(r) = req else {
            return false;
        };
        if !r.method.eq_ignore_ascii_case(method) {
            return false;
        }
    }
    true
}
