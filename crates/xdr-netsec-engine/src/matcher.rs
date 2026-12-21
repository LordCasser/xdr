//! `minirehs`-style compile-once multi-pattern prefilter (`aho-corasick`),
//! bitmask-gated bounded linear DFA (`regex-automata`, max 256 KiB),
//! `Fuel`-bounded acyclic stack bytecode VM (`BinOp`), and `ThreatIntelDb`.

use std::collections::HashSet;
use std::net::IpAddr;

use aho_corasick::AhoCorasick;
use regex_automata::meta::{Builder as RegexBuilder, Config as RegexConfig, Regex};

use crate::community_id::canonicalize_ip;
use crate::policy::{
    BinOp, DpiRule, FieldPredicate, NetSecPolicy, PolicyError, ThreatIntelBundle,
    contains_ignore_ascii_case, normalize_domain, parse_beacon_exclude_endpoint, parse_ipv4_cidr,
    parse_ipv6_cidr,
};
use crate::protocols::{AppProtocol, ProtocolView};

/// Hard memory limit (`256 KiB`) for each rule's compiled linear-time automaton.
pub const MAX_RULE_DFA_BYTES: usize = 256 * 1024;
/// Maximum operand stack depth inside the bytecode VM.
const MAX_VM_STACK_DEPTH: usize = 64;

/// Deterministic execution step budget guarding rule evaluation against CPU DoS.
#[derive(Debug, Clone, Copy)]
pub struct FuelCounter {
    remaining: u32,
    consumed: u32,
}

impl FuelCounter {
    #[must_use]
    pub fn new(limit: u32) -> Self {
        Self {
            remaining: limit,
            consumed: 0,
        }
    }

    #[inline]
    pub fn consume(&mut self, cost: u32) -> bool {
        if self.remaining < cost {
            self.consumed = self.consumed.saturating_add(self.remaining);
            self.remaining = 0;
            return false;
        }
        self.remaining -= cost;
        self.consumed = self.consumed.saturating_add(cost);
        true
    }

    #[inline]
    #[must_use]
    pub fn consumed(&self) -> u32 {
        self.consumed
    }

    #[inline]
    #[must_use]
    pub fn exhausted(&self) -> bool {
        self.remaining == 0
    }
}

/// Outcome of executing a rule's acyclic [`BinOp`] bytecode program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BytecodeOutcome {
    Match,
    NoMatch,
    FuelExhausted,
}

/// Executes a validated acyclic stack bytecode program against `payload` under `fuel`.
#[must_use]
pub fn execute_bytecode(payload: &[u8], ops: &[BinOp], fuel: &mut FuelCounter) -> BytecodeOutcome {
    let mut stack: Vec<u64> = Vec::with_capacity(8);
    let mut pc: usize = 0;

    while let Some(op) = ops.get(pc) {
        if !fuel.consume(1) {
            return BytecodeOutcome::FuelExhausted;
        }
        match op {
            BinOp::ReadU8(offset) => {
                let Some(&b) = payload.get(*offset) else {
                    return BytecodeOutcome::NoMatch;
                };
                if stack.len() >= MAX_VM_STACK_DEPTH {
                    return BytecodeOutcome::NoMatch;
                }
                stack.push(u64::from(b));
                pc += 1;
            }
            BinOp::ReadU16Be(offset) => {
                let Some(slice) = offset
                    .checked_add(2)
                    .and_then(|end| payload.get(*offset..end))
                else {
                    return BytecodeOutcome::NoMatch;
                };
                let b0 = slice.first().copied().unwrap_or(0);
                let b1 = slice.get(1).copied().unwrap_or(0);
                if stack.len() >= MAX_VM_STACK_DEPTH {
                    return BytecodeOutcome::NoMatch;
                }
                stack.push(u64::from(u16::from_be_bytes([b0, b1])));
                pc += 1;
            }
            BinOp::ReadU32Be(offset) => {
                let Some(slice) = offset
                    .checked_add(4)
                    .and_then(|end| payload.get(*offset..end))
                else {
                    return BytecodeOutcome::NoMatch;
                };
                let b0 = slice.first().copied().unwrap_or(0);
                let b1 = slice.get(1).copied().unwrap_or(0);
                let b2 = slice.get(2).copied().unwrap_or(0);
                let b3 = slice.get(3).copied().unwrap_or(0);
                if stack.len() >= MAX_VM_STACK_DEPTH {
                    return BytecodeOutcome::NoMatch;
                }
                stack.push(u64::from(u32::from_be_bytes([b0, b1, b2, b3])));
                pc += 1;
            }
            BinOp::PushU64(v) => {
                if stack.len() >= MAX_VM_STACK_DEPTH {
                    return BytecodeOutcome::NoMatch;
                }
                stack.push(*v);
                pc += 1;
            }
            BinOp::BitAnd => {
                let (Some(rhs), Some(lhs)) = (stack.pop(), stack.pop()) else {
                    return BytecodeOutcome::NoMatch;
                };
                stack.push(lhs & rhs);
                pc += 1;
            }
            BinOp::Eq => {
                let (Some(rhs), Some(lhs)) = (stack.pop(), stack.pop()) else {
                    return BytecodeOutcome::NoMatch;
                };
                stack.push(u64::from(lhs == rhs));
                pc += 1;
            }
            BinOp::Gt => {
                let (Some(rhs), Some(lhs)) = (stack.pop(), stack.pop()) else {
                    return BytecodeOutcome::NoMatch;
                };
                stack.push(u64::from(lhs > rhs));
                pc += 1;
            }
            BinOp::Lt => {
                let (Some(rhs), Some(lhs)) = (stack.pop(), stack.pop()) else {
                    return BytecodeOutcome::NoMatch;
                };
                stack.push(u64::from(lhs < rhs));
                pc += 1;
            }
            BinOp::SliceEq { offset, bytes } => {
                let byte_cost = u32::try_from(bytes.len() / 8).unwrap_or(u32::MAX);
                if byte_cost > 0 && !fuel.consume(byte_cost) {
                    return BytecodeOutcome::FuelExhausted;
                }
                let matched = offset
                    .checked_add(bytes.len())
                    .and_then(|end| payload.get(*offset..end))
                    .is_some_and(|s| s == bytes.as_slice());
                if stack.len() >= MAX_VM_STACK_DEPTH {
                    return BytecodeOutcome::NoMatch;
                }
                stack.push(u64::from(matched));
                pc += 1;
            }
            BinOp::JumpRelForward(delta) => {
                if *delta == 0 {
                    return BytecodeOutcome::NoMatch;
                }
                pc = pc.saturating_add(*delta);
            }
            BinOp::JumpIfZeroForward(delta) => {
                if *delta == 0 {
                    return BytecodeOutcome::NoMatch;
                }
                let cond = stack.pop().unwrap_or(0);
                if cond == 0 {
                    pc = pc.saturating_add(*delta);
                } else {
                    pc += 1;
                }
            }
            BinOp::JumpIfNonZeroForward(delta) => {
                if *delta == 0 {
                    return BytecodeOutcome::NoMatch;
                }
                let cond = stack.pop().unwrap_or(0);
                if cond != 0 {
                    pc = pc.saturating_add(*delta);
                } else {
                    pc += 1;
                }
            }
            BinOp::ReturnMatch => return BytecodeOutcome::Match,
            BinOp::ReturnNoMatch => return BytecodeOutcome::NoMatch,
        }
    }

    if stack.last().copied().unwrap_or(0) != 0 {
        BytecodeOutcome::Match
    } else {
        BytecodeOutcome::NoMatch
    }
}

/// Match record returned by [`CompiledRuleDb::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMatch {
    pub rule_id: String,
    pub title: String,
    pub ioa_id: String,
    pub severity: u8,
    pub detail: String,
}

/// Evaluation summary for one payload inspection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleEvalOutcome {
    pub matches: Vec<RuleMatch>,
    pub fuel_exhausted: bool,
    pub fuel_consumed: u32,
}

#[derive(Debug)]
struct CompiledRule {
    id: String,
    title: String,
    ioa_id: String,
    severity: u8,
    protocol: Option<AppProtocol>,
    anchors: Vec<Vec<u8>>,
    regex: Option<Regex>,
    field_predicates: Vec<FieldPredicate>,
    bytecode: Vec<BinOp>,
}

/// Immutable compile-once multi-pattern prefilter, bounded DFA, and bytecode rule DB.
#[derive(Debug)]
pub struct CompiledRuleDb {
    prefilter: Option<AhoCorasick>,
    anchor_to_rules: Vec<Vec<usize>>,
    always_eval_rules: Vec<usize>,
    rules: Vec<CompiledRule>,
}

impl CompiledRuleDb {
    /// Compiles all [`DpiRule`] entries in `policy` once into an immutable engine.
    pub fn compile(policy: &NetSecPolicy) -> Result<Self, PolicyError> {
        let mut compiled_rules = Vec::with_capacity(policy.rules.len());
        let mut unique_anchors: Vec<Vec<u8>> = Vec::new();
        let mut anchor_index: std::collections::HashMap<Vec<u8>, usize> =
            std::collections::HashMap::new();
        let mut anchor_to_rules: Vec<Vec<usize>> = Vec::new();
        let mut always_eval_rules: Vec<usize> = Vec::new();

        for (rule_idx, rule) in policy.rules.iter().enumerate() {
            let compiled = compile_single_rule(rule)?;
            if compiled.anchors.is_empty() {
                always_eval_rules.push(rule_idx);
            } else {
                for anchor in &compiled.anchors {
                    let pat_id = if let Some(&existing) = anchor_index.get(anchor) {
                        existing
                    } else {
                        let id = unique_anchors.len();
                        unique_anchors.push(anchor.clone());
                        anchor_index.insert(anchor.clone(), id);
                        anchor_to_rules.push(Vec::new());
                        id
                    };
                    if let Some(list) = anchor_to_rules.get_mut(pat_id)
                        && !list.contains(&rule_idx)
                    {
                        list.push(rule_idx);
                    }
                }
            }
            compiled_rules.push(compiled);
        }

        let prefilter = if unique_anchors.is_empty() {
            None
        } else {
            let ac = AhoCorasick::builder()
                .ascii_case_insensitive(true)
                .build(&unique_anchors)
                .map_err(|e| PolicyError::new(format!("aho-corasick compile failed: {e}")))?;
            Some(ac)
        };

        Ok(Self {
            prefilter,
            anchor_to_rules,
            always_eval_rules,
            rules: compiled_rules,
        })
    }

    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Evaluates `payload` and structured `view` against compiled rules under `fuel_budget`.
    #[must_use]
    pub fn evaluate(
        &self,
        payload: &[u8],
        view: &ProtocolView<'_>,
        fuel_budget: u32,
    ) -> RuleEvalOutcome {
        let mut fuel = FuelCounter::new(fuel_budget);
        self.evaluate_with_fuel(payload, view, &mut fuel)
    }

    /// Evaluates `payload` and structured `view` against compiled rules drawing from
    /// a caller-owned shared [`FuelCounter`] (`REV-M09` — prevents budget multiplication
    /// across raw + decoded HTTP body chunks within one packet).
    #[must_use]
    pub fn evaluate_with_fuel(
        &self,
        payload: &[u8],
        view: &ProtocolView<'_>,
        fuel: &mut FuelCounter,
    ) -> RuleEvalOutcome {
        let mut out = RuleEvalOutcome::default();
        if self.rules.is_empty() {
            return out;
        }
        if fuel.exhausted() {
            out.fuel_exhausted = true;
            return out;
        }

        let start_consumed = fuel.consumed();
        let mask_words = self.rules.len().div_ceil(64);
        let mut candidate_mask = vec![0u64; mask_words];

        // Mark anchorless rules as candidates (filtered further by protocol & predicates).
        for &ridx in &self.always_eval_rules {
            set_bit(&mut candidate_mask, ridx);
        }

        // Single-pass SIMD Aho-Corasick prefilter over payload bytes.
        if let Some(ac) = &self.prefilter
            && !payload.is_empty()
        {
            let scan_cost = u32::try_from((payload.len() / 128).max(1)).unwrap_or(u32::MAX);
            if !fuel.consume(scan_cost) {
                out.fuel_exhausted = true;
                out.fuel_consumed = fuel.consumed().saturating_sub(start_consumed);
                return out;
            }
            for mat in ac.find_overlapping_iter(payload) {
                let pat_id = mat.pattern().as_usize();
                if let Some(rule_ids) = self.anchor_to_rules.get(pat_id) {
                    for &ridx in rule_ids {
                        set_bit(&mut candidate_mask, ridx);
                    }
                }
            }
        }

        // Evaluate only rules whose bit is set in candidate_mask.
        for (word_idx, &word) in candidate_mask.iter().enumerate() {
            let mut bits = word;
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                let rule_idx = word_idx * 64 + tz;
                let Some(rule) = self.rules.get(rule_idx) else {
                    continue;
                };
                match eval_candidate_rule(rule, payload, view, fuel) {
                    BytecodeOutcome::Match => {
                        out.matches.push(RuleMatch {
                            rule_id: rule.id.clone(),
                            title: rule.title.clone(),
                            ioa_id: if rule.ioa_id.is_empty() {
                                "IOA-NET-DPI-01".to_string()
                            } else {
                                rule.ioa_id.clone()
                            },
                            severity: rule.severity,
                            detail: format!("DPI rule `{}` ({}) matched", rule.id, rule.title),
                        });
                    }
                    BytecodeOutcome::NoMatch => {}
                    BytecodeOutcome::FuelExhausted => {
                        out.fuel_exhausted = true;
                        out.fuel_consumed = fuel.consumed().saturating_sub(start_consumed);
                        return out;
                    }
                }
            }
        }

        out.fuel_consumed = fuel.consumed().saturating_sub(start_consumed);
        out
    }
}

fn compile_single_rule(rule: &DpiRule) -> Result<CompiledRule, PolicyError> {
    let regex = if let Some(pattern) = &rule.regex {
        let re = RegexBuilder::new()
            .configure(
                RegexConfig::new()
                    .dfa_size_limit(Some(MAX_RULE_DFA_BYTES))
                    .nfa_size_limit(Some(MAX_RULE_DFA_BYTES)),
            )
            .build(pattern)
            .map_err(|e| {
                PolicyError::new(format!(
                    "rule `{}` regex failed bounded DFA compilation: {e}",
                    rule.id
                ))
            })?;
        Some(re)
    } else {
        None
    };

    Ok(CompiledRule {
        id: rule.id.clone(),
        title: rule.title.clone(),
        ioa_id: rule.ioa_id.clone(),
        severity: rule.severity,
        protocol: rule.protocol,
        anchors: rule.anchors.iter().map(|a| a.as_bytes().to_vec()).collect(),
        regex,
        field_predicates: rule.field_predicates.clone(),
        bytecode: rule.bytecode.clone(),
    })
}

fn eval_candidate_rule(
    rule: &CompiledRule,
    payload: &[u8],
    view: &ProtocolView<'_>,
    fuel: &mut FuelCounter,
) -> BytecodeOutcome {
    if let Some(req_proto) = rule.protocol
        && view.protocol != req_proto
    {
        return BytecodeOutcome::NoMatch;
    }

    // If a rule specifies multiple literal anchors, all anchors must exist in payload
    // (using zero-allocation ASCII case-insensitive matching consistent with AC prefilter).
    if rule.anchors.len() > 1 {
        for anchor in &rule.anchors {
            if !fuel.consume(1) {
                return BytecodeOutcome::FuelExhausted;
            }
            if !contains_ignore_ascii_case(payload, anchor) {
                return BytecodeOutcome::NoMatch;
            }
        }
    }

    // Structured ProtocolView predicates.
    for pred in &rule.field_predicates {
        if !fuel.consume(2) {
            return BytecodeOutcome::FuelExhausted;
        }
        let Some(actual) = view.get(&pred.field) else {
            return BytecodeOutcome::NoMatch;
        };
        if !pred.op.matches(actual, &pred.value) {
            return BytecodeOutcome::NoMatch;
        }
    }

    // Bounded linear-time regex.
    if let Some(re) = &rule.regex {
        let cost = u32::try_from((payload.len() / 64).max(1)).unwrap_or(u32::MAX);
        if !fuel.consume(cost) {
            return BytecodeOutcome::FuelExhausted;
        }
        if !re.is_match(payload) {
            return BytecodeOutcome::NoMatch;
        }
    }

    // Acyclic Fuel-bounded stack bytecode VM.
    if !rule.bytecode.is_empty() {
        return execute_bytecode(payload, &rule.bytecode, fuel);
    }

    BytecodeOutcome::Match
}

fn set_bit(words: &mut [u64], idx: usize) {
    let word = idx / 64;
    let bit = idx % 64;
    if let Some(slot) = words.get_mut(word) {
        *slot |= 1u64 << bit;
    }
}

/// Compiled Threat Intelligence lookup database (CIDR, domain suffix, JA4, SHA-256).
#[derive(Debug, Default)]
pub struct ThreatIntelDb {
    ipv4_cidrs: Vec<(u32, u32, String)>,
    ipv6_cidrs: Vec<(u128, u128, String)>,
    domains: HashSet<String>,
    ja4: HashSet<String>,
    sha256: HashSet<String>,
}

impl ThreatIntelDb {
    /// Compiles a validated [`ThreatIntelBundle`] into fast lookup structures.
    pub fn compile(bundle: &ThreatIntelBundle) -> Result<Self, PolicyError> {
        let mut ipv4_cidrs = Vec::with_capacity(bundle.ipv4_cidrs.len());
        for raw in &bundle.ipv4_cidrs {
            let (net, mask) = parse_ipv4_cidr(raw)?;
            ipv4_cidrs.push((net, mask, raw.clone()));
        }

        let mut ipv6_cidrs = Vec::with_capacity(bundle.ipv6_cidrs.len());
        for raw in &bundle.ipv6_cidrs {
            let (net, mask) = parse_ipv6_cidr(raw)?;
            ipv6_cidrs.push((net, mask, raw.clone()));
        }

        let domains: HashSet<String> = bundle
            .domains
            .iter()
            .map(|d| normalize_domain(d))
            .filter(|d| !d.is_empty())
            .collect();

        let ja4: HashSet<String> = bundle
            .ja4
            .iter()
            .map(|f| f.trim().to_string())
            .filter(|f| !f.is_empty())
            .collect();

        let sha256: HashSet<String> = bundle
            .sha256
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();

        Ok(Self {
            ipv4_cidrs,
            ipv6_cidrs,
            domains,
            ja4,
            sha256,
        })
    }

    /// Matches an IPv4 or IPv6 address against configured CIDR prefixes.
    #[must_use]
    pub fn match_ip(&self, ip: IpAddr) -> Option<&str> {
        match ip {
            IpAddr::V4(v4) => {
                let raw = u32::from(v4);
                for (net, mask, label) in &self.ipv4_cidrs {
                    if (raw & *mask) == *net {
                        return Some(label.as_str());
                    }
                }
                None
            }
            IpAddr::V6(v6) => {
                let raw = u128::from(v6);
                for (net, mask, label) in &self.ipv6_cidrs {
                    if (raw & *mask) == *net {
                        return Some(label.as_str());
                    }
                }
                None
            }
        }
    }

    /// Matches a domain or strict dot-boundary subdomain suffix
    /// (`qname == d || qname.ends_with(".{d}")`).
    #[must_use]
    pub fn match_domain(&self, raw_domain: &str) -> Option<&str> {
        if self.domains.is_empty() {
            return None;
        }
        let norm = normalize_domain(raw_domain);
        if norm.is_empty() {
            return None;
        }
        let mut candidate = norm.as_str();
        loop {
            if let Some(hit) = self.domains.get(candidate) {
                return Some(hit.as_str());
            }
            let Some((_, rest)) = candidate.split_once('.') else {
                break;
            };
            candidate = rest;
        }
        None
    }

    /// Matches an exact BSD `JA4` fingerprint string.
    #[must_use]
    pub fn match_ja4(&self, fp: &str) -> Option<&str> {
        self.ja4.get(fp).map(String::as_str)
    }

    /// Matches a lowercase hexadecimal SHA-256 digest.
    #[must_use]
    pub fn match_sha256(&self, hash: &str) -> Option<&str> {
        let lower = hash.to_ascii_lowercase();
        self.sha256.get(&lower).map(String::as_str)
    }
}

/// Compiled CIDR allowlist used by *HyperVision* (`hypervision_allowlist_cidrs`).
#[derive(Debug, Default)]
pub struct CidrAllowlist {
    ipv4: Vec<(u32, u32)>,
    ipv6: Vec<(u128, u128)>,
}

impl CidrAllowlist {
    pub fn compile(cidrs: &[String]) -> Result<Self, PolicyError> {
        let mut ipv4 = Vec::new();
        let mut ipv6 = Vec::new();
        for raw in cidrs {
            if let Ok(v4) = parse_ipv4_cidr(raw) {
                ipv4.push(v4);
            } else if let Ok(v6) = parse_ipv6_cidr(raw) {
                ipv6.push(v6);
            } else {
                return Err(PolicyError::new(format!("invalid allowlist CIDR `{raw}`")));
            }
        }
        Ok(Self { ipv4, ipv6 })
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let raw = u32::from(v4);
                self.ipv4.iter().any(|&(net, mask)| (raw & mask) == net)
            }
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    let raw = u32::from(mapped);
                    return self.ipv4.iter().any(|&(net, mask)| (raw & mask) == net);
                }
                let raw = u128::from(v6);
                self.ipv6.iter().any(|&(net, mask)| (raw & mask) == net)
            }
        }
    }
}

/// Immutable compiled policy bundle shared via `Arc<CompiledNetSecPolicy>` across workers.
#[derive(Debug)]
pub struct CompiledNetSecPolicy {
    pub policy: NetSecPolicy,
    pub rule_db: CompiledRuleDb,
    pub threat_intel: ThreatIntelDb,
    pub hypervision_allowlist: CidrAllowlist,
    /// Canonicalized exact `(server_ip, server_port)` endpoints excluded from encrypted
    /// beacon alerting (`IOA-NET-ENC-01` / `IOA-NET-ENC-02`).
    pub beacon_exclude_endpoints: HashSet<(IpAddr, u16)>,
}

impl CompiledNetSecPolicy {
    /// Validates and compiles a [`NetSecPolicy`] once for hot-swapping across workers.
    pub fn compile(policy: NetSecPolicy) -> Result<Self, PolicyError> {
        policy.validate()?;
        let rule_db = CompiledRuleDb::compile(&policy)?;
        let threat_intel = ThreatIntelDb::compile(&policy.threat_intel)?;
        let hypervision_allowlist = CidrAllowlist::compile(&policy.hypervision_allowlist_cidrs)?;
        let mut beacon_exclude_endpoints =
            HashSet::with_capacity(policy.beacon_exclude_endpoints.len());
        for ep in &policy.beacon_exclude_endpoints {
            beacon_exclude_endpoints.insert(parse_beacon_exclude_endpoint(ep)?);
        }
        Ok(Self {
            policy,
            rule_db,
            threat_intel,
            hypervision_allowlist,
            beacon_exclude_endpoints,
        })
    }

    /// Returns `true` if `(ip, port)` matches an exact excluded beacon endpoint,
    /// normalizing IPv4-mapped IPv6 (`::ffff:a.b.c.d`) addresses to IPv4 first.
    #[must_use]
    pub fn is_beacon_endpoint_excluded(&self, ip: IpAddr, port: u16) -> bool {
        self.beacon_exclude_endpoints
            .contains(&(canonicalize_ip(ip), port))
    }

    /// Inserts a local runtime `(ip, port)` exclusion (e.g., sensor control/OTLP
    /// endpoints) after remote policy validation without altering the remote policy cap.
    pub fn add_beacon_exclude_endpoint(&mut self, ip: IpAddr, port: u16) {
        if port > 0 {
            self.beacon_exclude_endpoints
                .insert((canonicalize_ip(ip), port));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{FieldMatchOp, parse_ti_stix21_json};
    use std::net::Ipv4Addr;

    #[test]
    fn compiled_rule_anchor_dfa_predicate_and_fuel_bytecode() {
        let mut policy = NetSecPolicy::default();
        policy.rules.push(DpiRule {
            id: "dpi.http.shell".into(),
            title: "Suspicious HTTP command shell URI".into(),
            ioa_id: "IOA-NET-HTTP-01".into(),
            severity: 5,
            protocol: Some(AppProtocol::Http),
            anchors: vec!["/cgi-bin/".into()],
            regex: Some(r"/cgi-bin/[a-z0-9_]+\.sh\?cmd=".into()),
            field_predicates: vec![FieldPredicate {
                field: "http.method".into(),
                op: FieldMatchOp::Equals,
                value: "GET".into(),
            }],
            bytecode: vec![],
        });
        policy.rules.push(DpiRule {
            id: "dpi.bin.magic".into(),
            title: "Binary C2 framing magic".into(),
            ioa_id: "IOA-NET-BIN-01".into(),
            severity: 4,
            protocol: None,
            anchors: vec![],
            regex: None,
            field_predicates: vec![],
            bytecode: vec![
                BinOp::ReadU16Be(0),
                BinOp::PushU64(0xdead),
                BinOp::Eq,
                BinOp::JumpIfZeroForward(4),
                BinOp::ReadU8(2),
                BinOp::PushU64(0x0f),
                BinOp::BitAnd,
                BinOp::PushU64(0x05),
                BinOp::Eq,
                BinOp::JumpIfZeroForward(2),
                BinOp::ReturnMatch,
                BinOp::ReturnNoMatch,
            ],
        });

        let compiled = CompiledNetSecPolicy::compile(policy).expect("compile policy");

        let mut view = ProtocolView::new(AppProtocol::Http);
        view.http_method = Some("GET");
        let http_payload = b"GET /cgi-bin/run1.sh?cmd=id HTTP/1.1\r\nHost: srv\r\n\r\n";
        let out = compiled.rule_db.evaluate(http_payload, &view, 50_000);
        assert!(!out.fuel_exhausted);
        assert_eq!(out.matches.len(), 1);
        assert_eq!(out.matches[0].rule_id, "dpi.http.shell");

        // Binary bytecode rule matches 0xdead with low nibble 0x05 at byte 2.
        let bin_view = ProtocolView::new(AppProtocol::Unknown);
        let out_bin = compiled
            .rule_db
            .evaluate(&[0xde, 0xad, 0xf5, 0x00], &bin_view, 50_000);
        assert_eq!(out_bin.matches.len(), 1);
        assert_eq!(out_bin.matches[0].rule_id, "dpi.bin.magic");

        // Tight Fuel budget causes graceful fail-open termination.
        let out_fuel = compiled
            .rule_db
            .evaluate(&[0xde, 0xad, 0xf5, 0x00], &bin_view, 3);
        assert!(out_fuel.fuel_exhausted);
        assert!(out_fuel.matches.is_empty());
    }

    #[test]
    fn threat_intel_db_matches_cidr_suffix_ja4_and_sha256() {
        let stix = r#"{
            "type": "bundle",
            "objects": [
                {"type": "indicator", "pattern": "[ipv4-addr:value = '198.51.100.0/24']"},
                {"type": "indicator", "pattern": "[domain-name:value = 'evil.example']"},
                {"type": "indicator", "pattern": "[x-xdr-ja4:value = 'q13d0304h3_111111111111_222222222222']"},
                {"type": "indicator", "pattern": "[file:hashes.'SHA-256' = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef']"}
            ]
        }"#;
        let bundle = parse_ti_stix21_json(stix).expect("parse stix");
        let db = ThreatIntelDb::compile(&bundle).expect("compile TI");

        assert_eq!(
            db.match_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
            Some("198.51.100.0/24")
        );
        assert_eq!(
            db.match_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 101, 1))),
            None
        );
        assert_eq!(
            db.match_domain("beacon.sub.evil.example."),
            Some("evil.example")
        );
        assert_eq!(db.match_domain("notevil.example"), None);
        assert!(
            db.match_ja4("q13d0304h3_111111111111_222222222222")
                .is_some()
        );
        assert!(
            db.match_sha256("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")
                .is_some()
        );
    }

    #[test]
    fn compiled_policy_beacon_exclude_endpoints_normalizes_and_validates() {
        use crate::policy::MAX_BEACON_EXCLUDE_ENDPOINTS;
        use std::net::Ipv6Addr;

        let policy = NetSecPolicy {
            beacon_exclude_endpoints: vec![
                "10.42.0.1:8444".to_string(),
                "[::1]:8445".to_string(),
                "[::ffff:10.42.0.2]:8446".to_string(),
            ],
            ..NetSecPolicy::default()
        };
        let mut compiled = CompiledNetSecPolicy::compile(policy).expect("compile");

        assert!(
            compiled.is_beacon_endpoint_excluded(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1)), 8444)
        );
        assert!(compiled.is_beacon_endpoint_excluded(
            IpAddr::V6(Ipv4Addr::new(10, 42, 0, 1).to_ipv6_mapped()),
            8444
        ));
        assert!(
            !compiled.is_beacon_endpoint_excluded(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 1)), 8443)
        );
        assert!(compiled.is_beacon_endpoint_excluded(IpAddr::V6(Ipv6Addr::LOCALHOST), 8445));
        assert!(
            compiled.is_beacon_endpoint_excluded(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 2)), 8446)
        );

        // Runtime sensor merge helper canonicalizes IPv4-mapped IPv6 and ignores port 0.
        compiled.add_beacon_exclude_endpoint(
            IpAddr::V6(Ipv4Addr::new(10, 42, 0, 3).to_ipv6_mapped()),
            4317,
        );
        compiled.add_beacon_exclude_endpoint(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 3)), 0);
        assert!(
            compiled.is_beacon_endpoint_excluded(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 3)), 4317)
        );
        assert!(!compiled.is_beacon_endpoint_excluded(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 3)), 0));

        // Compile rejects > MAX_BEACON_EXCLUDE_ENDPOINTS, port 0, and malformed strings.
        let over_cap = NetSecPolicy {
            beacon_exclude_endpoints: (0..=MAX_BEACON_EXCLUDE_ENDPOINTS)
                .map(|i| format!("10.43.{}.{}:8444", i / 256, i % 256))
                .collect(),
            ..NetSecPolicy::default()
        };
        assert!(CompiledNetSecPolicy::compile(over_cap).is_err());

        for bad in ["10.42.0.1:0", "not-an-ip:8444", "10.42.0.1"] {
            let p = NetSecPolicy {
                beacon_exclude_endpoints: vec![bad.to_string()],
                ..NetSecPolicy::default()
            };
            assert!(CompiledNetSecPolicy::compile(p).is_err());
        }
    }
}
