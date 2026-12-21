//! Compiled linear-time virtual patch rules (`aho-corasick` prefilter +
//! `regex-automata` bounded DFA), sorted CIDR blocklists, exemptions, and mode adjudication.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex_automata::Input;
use regex_automata::dfa::{Automaton, dense};
use regex_automata::nfa::thompson;
use regex_automata::util::syntax;

use crate::context::{EvalResult, RequestContext, SinkPayload, VerdictAction};
use crate::fuel::{BudgetExceeded, Fuel};
use crate::lexers::truncate_evidence;
use crate::policy::{
    AppProtectionMode, AppSecPolicy, DetectorOverride, MAX_BLOCKED_CLIENT_CIDRS, PatchTarget,
    VirtualPatchRule,
};

/// Maximum compiled dense DFA memory budget per virtual patch pattern (256 KiB).
pub const MAX_DFA_SIZE_LIMIT: usize = 256 * 1024;
/// Maximum compiled NFA memory budget per virtual patch pattern (256 KiB).
pub const MAX_NFA_SIZE_LIMIT: usize = 256 * 1024;

/// Start of the RFC 4291 IPv4-mapped IPv6 block (`::ffff:0.0.0.0/96`).
const IPV4_MAPPED_START: u128 = 0x0000_ffff_0000_0000;
/// End of the RFC 4291 IPv4-mapped IPv6 block (`::ffff:255.255.255.255`).
const IPV4_MAPPED_END: u128 = 0x0000_ffff_ffff_ffff;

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

type BlockedIntervals<T> = Vec<(T, T, String)>;

/// Immutable compiled representation of an [`AppSecPolicy`].
#[derive(Debug)]
pub struct CompiledAppPolicy {
    policy: AppSecPolicy,
    patches: Vec<CompiledPatch>,
    blocked_v4: BlockedIntervals<u32>,
    blocked_v6: BlockedIntervals<u128>,
}

impl CompiledAppPolicy {
    /// Compiles and validates an [`AppSecPolicy`], rejecting pathological or invalid DFA patterns
    /// and invalid or catch-all `blocked_client_cidrs` entries.
    pub fn compile(mut policy: AppSecPolicy) -> Result<Self, String> {
        policy.normalize();
        let (blocked_v4, blocked_v6) = compile_blocked_client_cidrs(&policy.blocked_client_cidrs)?;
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

        Ok(Self {
            policy,
            patches,
            blocked_v4,
            blocked_v6,
        })
    }

    /// Returns the underlying normalized [`AppSecPolicy`].
    #[inline]
    pub fn policy(&self) -> &AppSecPolicy {
        &self.policy
    }

    /// Returns `true` when at least one blocked IPv4 or IPv6 CIDR interval is compiled.
    #[inline]
    pub(crate) fn has_blocked_client_cidrs(&self) -> bool {
        !self.blocked_v4.is_empty() || !self.blocked_v6.is_empty()
    }

    /// Performs an `O(log N)` lookup against the merged sorted IPv4/IPv6 blocklist intervals.
    ///
    /// Expects `ip` to already be canonicalized (IPv4-mapped IPv6 unwrapped to `IpAddr::V4`).
    pub(crate) fn match_blocked_client_ip(
        &self,
        ip: IpAddr,
        comparisons: &mut u32,
    ) -> Option<&str> {
        match ip {
            IpAddr::V4(v4) => {
                let needle = u32::from(v4);
                let idx = self.blocked_v4.partition_point(|(start, _, _)| {
                    *comparisons = comparisons.saturating_add(1);
                    *start <= needle
                });
                if idx > 0 && needle <= self.blocked_v4[idx - 1].1 {
                    Some(self.blocked_v4[idx - 1].2.as_str())
                } else {
                    None
                }
            }
            IpAddr::V6(v6) => {
                let needle = u128::from(v6);
                let idx = self.blocked_v6.partition_point(|(start, _, _)| {
                    *comparisons = comparisons.saturating_add(1);
                    *start <= needle
                });
                if idx > 0 && needle <= self.blocked_v6[idx - 1].1 {
                    Some(self.blocked_v6[idx - 1].2.as_str())
                } else {
                    None
                }
            }
        }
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
        let canon_target_ip = if rule_or_detector_id == "appsec.client_ip_blocked" {
            target.parse::<IpAddr>().ok().map(canonicalize_ip)
        } else {
            None
        };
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
            if let Some(tp) = ex.target_prefix.as_deref() {
                let matched = if let Some(canon_ip) = canon_target_ip {
                    matches_client_ip_target_prefix(target, canon_ip, tp)
                } else {
                    target.starts_with(tp)
                };
                if !matched {
                    continue;
                }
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

enum ParsedBlockedCidr {
    V4(u32, u32),
    V6(u128, u128),
}

fn compile_blocked_client_cidrs(
    entries: &[String],
) -> Result<(BlockedIntervals<u32>, BlockedIntervals<u128>), String> {
    if entries.len() > MAX_BLOCKED_CLIENT_CIDRS {
        return Err(format!(
            "blocked_client_cidrs contains {} entries, exceeding maximum of {MAX_BLOCKED_CLIENT_CIDRS}",
            entries.len()
        ));
    }

    let mut raw_v4 = Vec::new();
    let mut raw_v6 = Vec::new();

    for entry in entries {
        match parse_blocked_client_cidr(entry)? {
            ParsedBlockedCidr::V4(start, end) => raw_v4.push((start, end, entry.clone())),
            ParsedBlockedCidr::V6(start, end) => raw_v6.push((start, end, entry.clone())),
        }
    }

    let merged_v4 = merge_intervals_u32(raw_v4);
    let merged_v6 = merge_intervals_u128(raw_v6);

    if merged_v4
        .iter()
        .any(|(start, end, _)| *start == 0 && *end == u32::MAX)
    {
        return Err(
            "blocked_client_cidrs covers the entire IPv4 space (0.0.0.0/0 equivalent); rejected fail-closed"
                .to_string(),
        );
    }
    let covers_all_v6 = merged_v6
        .iter()
        .any(|(start, end, _)| *start == 0 && *end == u128::MAX);
    let covers_native_v6_below_mapped = merged_v6
        .iter()
        .any(|(start, end, _)| *start == 0 && *end >= IPV4_MAPPED_START - 1);
    let covers_native_v6_above_mapped = merged_v6
        .iter()
        .any(|(start, end, _)| *start <= IPV4_MAPPED_END + 1 && *end == u128::MAX);
    if covers_all_v6 || (covers_native_v6_below_mapped && covers_native_v6_above_mapped) {
        return Err(
            "blocked_client_cidrs covers the entire native IPv6 space (::/0 equivalent); rejected fail-closed"
                .to_string(),
        );
    }

    Ok((merged_v4, merged_v6))
}

#[inline]
fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
    }
}

fn matches_client_ip_target_prefix(target: &str, canon_target: IpAddr, tp: &str) -> bool {
    if let Ok(tp_ip) = tp.parse::<IpAddr>() {
        return canonicalize_ip(tp_ip) == canon_target;
    }
    if tp.contains('/') {
        return matches_client_ip_cidr(canon_target, tp);
    }
    if tp.ends_with('.') || tp.ends_with(':') {
        let canon_str = canon_target.to_string();
        return target.starts_with(tp) || canon_str.starts_with(tp);
    }
    false
}

fn matches_client_ip_cidr(canon_target: IpAddr, raw_cidr: &str) -> bool {
    if raw_cidr != raw_cidr.trim()
        || raw_cidr.chars().any(char::is_whitespace)
        || raw_cidr.contains('%')
    {
        return false;
    }
    let Some((ip_s, pfx_s)) = raw_cidr.split_once('/') else {
        return false;
    };
    if pfx_s.is_empty() || !pfx_s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(prefix) = pfx_s.parse::<u8>() else {
        return false;
    };
    let Ok(cidr_ip) = ip_s.parse::<IpAddr>() else {
        return false;
    };

    match cidr_ip {
        IpAddr::V4(v4) => {
            if prefix > 32 {
                return false;
            }
            let IpAddr::V4(target_v4) = canon_target else {
                return false;
            };
            let (start, end) = if prefix == 0 {
                (0u32, u32::MAX)
            } else {
                ipv4_cidr_range(u32::from(v4), prefix)
            };
            let needle = u32::from(target_v4);
            needle >= start && needle <= end
        }
        IpAddr::V6(v6) => {
            if prefix > 128 {
                return false;
            }
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                if prefix < 96 {
                    return false;
                }
                let IpAddr::V4(target_v4) = canon_target else {
                    return false;
                };
                let v4_prefix = prefix - 96;
                let (start, end) = if v4_prefix == 0 {
                    (0u32, u32::MAX)
                } else {
                    ipv4_cidr_range(u32::from(mapped_v4), v4_prefix)
                };
                let needle = u32::from(target_v4);
                return needle >= start && needle <= end;
            }
            let IpAddr::V6(target_v6) = canon_target else {
                return false;
            };
            let (start, end) = if prefix == 0 {
                (0u128, u128::MAX)
            } else {
                let mask = if prefix == 128 {
                    u128::MAX
                } else {
                    u128::MAX << (128 - u32::from(prefix))
                };
                let s = u128::from(v6) & mask;
                (s, s | !mask)
            };
            let needle = u128::from(target_v6);
            needle >= start && needle <= end
        }
    }
}

fn parse_blocked_client_cidr(raw: &str) -> Result<ParsedBlockedCidr, String> {
    if raw.is_empty() {
        return Err("blocked_client_cidrs contains empty entry".to_string());
    }
    if raw != raw.trim() || raw.chars().any(char::is_whitespace) {
        return Err(format!(
            "blocked_client_cidrs entry `{raw}` must not contain whitespace"
        ));
    }
    if raw.contains('%') {
        return Err(format!(
            "blocked_client_cidrs entry `{raw}` must not contain IPv6 zone ID `%`"
        ));
    }

    let (ip_part, prefix_opt) = match raw.split_once('/') {
        Some((ip_s, pfx_s)) => {
            if pfx_s.is_empty() || !pfx_s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!(
                    "blocked_client_cidrs entry `{raw}` has invalid CIDR prefix"
                ));
            }
            let pfx: u8 = pfx_s.parse().map_err(|_| {
                format!("blocked_client_cidrs entry `{raw}` has out-of-range CIDR prefix")
            })?;
            (ip_s, Some(pfx))
        }
        None => (raw, None),
    };

    let ip: IpAddr = ip_part
        .parse()
        .map_err(|_| format!("blocked_client_cidrs entry `{raw}` contains invalid IP address"))?;

    match ip {
        IpAddr::V4(v4) => {
            let prefix = prefix_opt.unwrap_or(32);
            if prefix == 0 || prefix > 32 {
                return Err(format!(
                    "blocked_client_cidrs IPv4 entry `{raw}` prefix must be in 1..=32"
                ));
            }
            let (start, end) = ipv4_cidr_range(u32::from(v4), prefix);
            Ok(ParsedBlockedCidr::V4(start, end))
        }
        IpAddr::V6(v6) => {
            let prefix = prefix_opt.unwrap_or(128);
            if prefix == 0 || prefix > 128 {
                return Err(format!(
                    "blocked_client_cidrs IPv6 entry `{raw}` prefix must be in 1..=128"
                ));
            }
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                if prefix <= 96 {
                    return Err(format!(
                        "blocked_client_cidrs IPv4-mapped IPv6 entry `{raw}` must have prefix in 97..=128"
                    ));
                }
                let v4_prefix = prefix - 96;
                let (start, end) = ipv4_cidr_range(u32::from(mapped_v4), v4_prefix);
                return Ok(ParsedBlockedCidr::V4(start, end));
            }

            let mask = if prefix == 128 {
                u128::MAX
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            let start = u128::from(v6) & mask;
            let end = start | !mask;
            if start <= IPV4_MAPPED_START && end >= IPV4_MAPPED_END {
                return Err(format!(
                    "blocked_client_cidrs IPv6 entry `{raw}` covers the entire IPv4-mapped space `::ffff:0.0.0.0/96`; rejected fail-closed"
                ));
            }
            Ok(ParsedBlockedCidr::V6(start, end))
        }
    }
}

#[inline]
fn ipv4_cidr_range(ip: u32, prefix: u8) -> (u32, u32) {
    let mask = if prefix == 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - u32::from(prefix))
    };
    let start = ip & mask;
    let end = start | !mask;
    (start, end)
}

fn merge_intervals_u32(mut raw: BlockedIntervals<u32>) -> BlockedIntervals<u32> {
    raw.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    let mut merged: BlockedIntervals<u32> = Vec::with_capacity(raw.len());
    for (start, end, label) in raw {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            if end > last.1 {
                last.1 = end;
                last.2 = format!("{}-{}", Ipv4Addr::from(last.0), Ipv4Addr::from(end));
            }
            continue;
        }
        merged.push((start, end, label));
    }
    merged
}

fn merge_intervals_u128(mut raw: BlockedIntervals<u128>) -> BlockedIntervals<u128> {
    raw.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    let mut merged: BlockedIntervals<u128> = Vec::with_capacity(raw.len());
    for (start, end, label) in raw {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            if end > last.1 {
                last.1 = end;
                last.2 = format!("{}-{}", Ipv6Addr::from(last.0), Ipv6Addr::from(end));
            }
            continue;
        }
        merged.push((start, end, label));
    }
    merged
}
