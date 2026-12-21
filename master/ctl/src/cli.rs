use std::path::PathBuf;

use serde::Serialize;

use crate::{
    CommandSignRequest, DEFAULT_ROOT_RECOVERY_TTL_SECS, DEFAULT_ROTATE_TTL_SECS, KeyRole,
    KeygenRequest, PolicyKind, PolicySignRequest, PolicyVerifyRequest, RootCosignRequest,
    RootInitRequest, RootRecoverRequest, TrustRotateRequest, command_sign, keygen,
    parse_trust_role, policy_sign, policy_verify, root_cosign, root_init, root_recover,
    trust_rotate,
};

/// Returns top-level usage text for `xdr-ctl`.
pub fn usage() -> &'static str {
    concat!(
        "xdr-ctl — Offline zero-trust signing, TUF-lite key ceremony, and policy pre-flight CLI\n\n",
        "USAGE:\n",
        "  xdr-ctl <subcommand> [options]\n\n",
        "SUBCOMMANDS:\n",
        "  keygen        Generate a fresh Ed25519 keypair (0600 + create_new)\n",
        "  root-init     Build canonical TrustState JSON from validated public keys\n",
        "  policy-verify Run Tier 1 compiler & anti-self-lockout verification (lsm|app|network)\n",
        "  policy-sign   Verify and sign a CNCF DSSE v1 PolicyBundle envelope\n",
        "  command-sign  Safety-check and sign a CNCF DSSE v1 OpenC2 command envelope\n",
        "  trust-rotate  Sign a dual-signed online role key rotation DSSE envelope\n",
        "  root-recover  Create or air-gapped --cosign an M-of-N offline root recovery envelope\n",
    )
}

/// Parses CLI arguments (excluding argv[0]), executes the subcommand, and returns pretty JSON
/// output (or help text for `--help` / `-h`).
pub fn run_cli(args: &[String]) -> Result<String, String> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err(format!("missing subcommand\n\n{}", usage()));
    };

    if matches!(cmd.as_str(), "-h" | "--help" | "help") {
        return Ok(usage().to_string());
    }

    match cmd.as_str() {
        "keygen" => run_keygen(rest),
        "root-init" => run_root_init(rest),
        "policy-verify" => run_policy_verify(rest),
        "policy-sign" => run_policy_sign(rest),
        "command-sign" => run_command_sign(rest),
        "trust-rotate" => run_trust_rotate(rest),
        "root-recover" => run_root_recover(rest),
        other => Err(format!("unknown subcommand {other:?}\n\n{}", usage())),
    }
}

struct ArgCursor<'a> {
    args: &'a [String],
    idx: usize,
}

impl<'a> ArgCursor<'a> {
    fn new(args: &'a [String]) -> Self {
        Self { args, idx: 0 }
    }

    /// Reads the next flag token, splitting `--flag=value` into `("--flag", Some("value"))`.
    fn next_flag(&mut self) -> Option<(&'a str, Option<&'a str>)> {
        let raw = self.args.get(self.idx)?;
        self.idx += 1;
        if let Some((flag, inline_val)) = raw.split_once('=')
            && flag.starts_with("--")
        {
            Some((flag, Some(inline_val)))
        } else {
            Some((raw.as_str(), None))
        }
    }

    fn take_value(&mut self, flag: &str, inline: Option<&'a str>) -> Result<&'a str, String> {
        if let Some(val) = inline {
            return Ok(val);
        }
        let val = self
            .args
            .get(self.idx)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        self.idx += 1;
        Ok(val.as_str())
    }

    fn reject_inline(flag: &str, inline: Option<&str>) -> Result<(), String> {
        if inline.is_some() {
            return Err(format!("flag {flag} does not accept a value"));
        }
        Ok(())
    }
}

fn set_once<T>(slot: &mut Option<T>, flag: &str, value: T) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate flag {flag}"));
    }
    *slot = Some(value);
    Ok(())
}

fn parse_u32(flag: &str, raw: &str) -> Result<u32, String> {
    raw.parse::<u32>()
        .map_err(|_| format!("invalid integer for {flag}: {raw:?}"))
}

fn parse_u64(flag: &str, raw: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("invalid integer for {flag}: {raw:?}"))
}

fn parse_i64(flag: &str, raw: &str) -> Result<i64, String> {
    raw.parse::<i64>()
        .map_err(|_| format!("invalid integer for {flag}: {raw:?}"))
}

fn to_pretty_json<T: Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_string_pretty(value).map_err(|e| format!("failed to format JSON output: {e}"))
}

fn run_keygen(args: &[String]) -> Result<String, String> {
    let mut role: Option<KeyRole> = None;
    let mut out_priv: Option<PathBuf> = None;
    let mut out_pub: Option<PathBuf> = None;

    let mut cur = ArgCursor::new(args);
    while let Some((flag, inline)) = cur.next_flag() {
        match flag {
            "-h" | "--help" => {
                return Ok(
                    "USAGE: xdr-ctl keygen --role <root|command|policy|release> --out-priv <path> --out-pub <path>"
                        .to_string(),
                );
            }
            "--role" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut role, flag, KeyRole::parse(v)?)?;
            }
            "--out-priv" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut out_priv, flag, PathBuf::from(v))?;
            }
            "--out-pub" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut out_pub, flag, PathBuf::from(v))?;
            }
            other => return Err(format!("unknown option for keygen: {other:?}")),
        }
    }

    let req = KeygenRequest {
        role: role
            .ok_or_else(|| "keygen requires --role <root|command|policy|release>".to_string())?,
        out_priv: out_priv.ok_or_else(|| "keygen requires --out-priv <path>".to_string())?,
        out_pub: out_pub.ok_or_else(|| "keygen requires --out-pub <path>".to_string())?,
    };
    to_pretty_json(&keygen(&req)?)
}

fn run_root_init(args: &[String]) -> Result<String, String> {
    let mut threshold: Option<u32> = None;
    let mut root_pubs: Vec<PathBuf> = Vec::new();
    let mut command_pub: Option<PathBuf> = None;
    let mut policy_pub: Option<PathBuf> = None;
    let mut release_pub: Option<PathBuf> = None;
    let mut epoch: Option<u64> = None;
    let mut min_valid_epoch: Option<u64> = None;
    let mut root_version: Option<u64> = None;
    let mut out: Option<PathBuf> = None;

    let mut cur = ArgCursor::new(args);
    while let Some((flag, inline)) = cur.next_flag() {
        match flag {
            "-h" | "--help" => {
                return Ok(
                    "USAGE: xdr-ctl root-init --threshold <m> --root-pub <file>... --command-pub <file> --policy-pub <file> --release-pub <file> [--epoch <n>] [--min-valid-epoch <n>] [--root-version <n>] --out <trust-state.json>"
                        .to_string(),
                );
            }
            "--threshold" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut threshold, flag, parse_u32(flag, v)?)?;
            }
            "--root-pub" => {
                let v = cur.take_value(flag, inline)?;
                root_pubs.push(PathBuf::from(v));
            }
            "--command-pub" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut command_pub, flag, PathBuf::from(v))?;
            }
            "--policy-pub" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut policy_pub, flag, PathBuf::from(v))?;
            }
            "--release-pub" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut release_pub, flag, PathBuf::from(v))?;
            }
            "--epoch" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut epoch, flag, parse_u64(flag, v)?)?;
            }
            "--min-valid-epoch" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut min_valid_epoch, flag, parse_u64(flag, v)?)?;
            }
            "--root-version" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut root_version, flag, parse_u64(flag, v)?)?;
            }
            "--out" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut out, flag, PathBuf::from(v))?;
            }
            other => return Err(format!("unknown option for root-init: {other:?}")),
        }
    }

    let req = RootInitRequest {
        threshold: threshold.ok_or_else(|| "root-init requires --threshold <m>".to_string())?,
        root_pubs,
        command_pub: command_pub
            .ok_or_else(|| "root-init requires --command-pub <file>".to_string())?,
        policy_pub: policy_pub
            .ok_or_else(|| "root-init requires --policy-pub <file>".to_string())?,
        release_pub: release_pub
            .ok_or_else(|| "root-init requires --release-pub <file>".to_string())?,
        epoch: epoch.unwrap_or(1),
        min_valid_epoch,
        root_version: root_version.unwrap_or(1),
        out: out.ok_or_else(|| "root-init requires --out <trust-state.json>".to_string())?,
    };
    to_pretty_json(&root_init(&req)?)
}

fn run_policy_verify(args: &[String]) -> Result<String, String> {
    let mut kind: Option<PolicyKind> = None;
    let mut input: Option<PathBuf> = None;
    let mut protected_exes: Vec<String> = Vec::new();

    let mut cur = ArgCursor::new(args);
    while let Some((flag, inline)) = cur.next_flag() {
        match flag {
            "-h" | "--help" => {
                return Ok(
                    "USAGE: xdr-ctl policy-verify --kind <lsm|app|network> --input <policy.json> [--protected-exe <path>...]"
                        .to_string(),
                );
            }
            "--kind" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut kind, flag, PolicyKind::parse(v)?)?;
            }
            "--input" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut input, flag, PathBuf::from(v))?;
            }
            "--protected-exe" => {
                let v = cur.take_value(flag, inline)?;
                protected_exes.push(v.to_string());
            }
            other => return Err(format!("unknown option for policy-verify: {other:?}")),
        }
    }

    let req = PolicyVerifyRequest {
        kind: kind.ok_or_else(|| "policy-verify requires --kind <lsm|app|network>".to_string())?,
        input: input.ok_or_else(|| "policy-verify requires --input <policy.json>".to_string())?,
        protected_exes,
    };
    to_pretty_json(&policy_verify(&req)?)
}

fn run_policy_sign(args: &[String]) -> Result<String, String> {
    let mut kind: Option<PolicyKind> = None;
    let mut input: Option<PathBuf> = None;
    let mut version: Option<u64> = None;
    let mut epoch: Option<u64> = None;
    let mut key: Option<PathBuf> = None;
    let mut scope_service: Option<String> = None;
    let mut scope_group: Option<String> = None;
    let mut scope_agent: Option<String> = None;
    let mut protected_exes: Vec<String> = Vec::new();
    let mut out: Option<PathBuf> = None;

    let mut cur = ArgCursor::new(args);
    while let Some((flag, inline)) = cur.next_flag() {
        match flag {
            "-h" | "--help" => {
                return Ok(
                    "USAGE: xdr-ctl policy-sign --kind <lsm|app|network> --input <policy.json> --version <u64> --epoch <u64> --key <priv> [--scope-service <service_name> | --scope-group <group_name> | --scope-agent <id>] [--protected-exe <path>...] --out <bundle.dsse.json>\n\nScope defaults to \"fleet\". --scope-service (--kind app only), --scope-group, and --scope-agent are mutually exclusive."
                        .to_string(),
                );
            }
            "--kind" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut kind, flag, PolicyKind::parse(v)?)?;
            }
            "--input" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut input, flag, PathBuf::from(v))?;
            }
            "--version" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut version, flag, parse_u64(flag, v)?)?;
            }
            "--epoch" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut epoch, flag, parse_u64(flag, v)?)?;
            }
            "--key" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut key, flag, PathBuf::from(v))?;
            }
            "--scope-service" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut scope_service, flag, v.to_string())?;
            }
            "--scope-group" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut scope_group, flag, v.to_string())?;
            }
            "--scope-agent" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut scope_agent, flag, v.to_string())?;
            }
            "--protected-exe" => {
                let v = cur.take_value(flag, inline)?;
                protected_exes.push(v.to_string());
            }
            "--out" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut out, flag, PathBuf::from(v))?;
            }
            other => return Err(format!("unknown option for policy-sign: {other:?}")),
        }
    }

    let req = PolicySignRequest {
        kind: kind.ok_or_else(|| "policy-sign requires --kind <lsm|app|network>".to_string())?,
        input: input.ok_or_else(|| "policy-sign requires --input <policy.json>".to_string())?,
        version: version.ok_or_else(|| "policy-sign requires --version <u64>".to_string())?,
        epoch: epoch.ok_or_else(|| "policy-sign requires --epoch <u64>".to_string())?,
        key: key.ok_or_else(|| "policy-sign requires --key <priv>".to_string())?,
        scope_service,
        scope_group,
        scope_agent,
        protected_exes,
        out: out.ok_or_else(|| "policy-sign requires --out <bundle.dsse.json>".to_string())?,
    };
    to_pretty_json(&policy_sign(&req)?)
}

fn run_command_sign(args: &[String]) -> Result<String, String> {
    let mut input: Option<PathBuf> = None;
    let mut epoch: Option<u64> = None;
    let mut ttl_secs: Option<u64> = None;
    let mut key: Option<PathBuf> = None;
    let mut agent_id: Option<String> = None;
    let mut now_ms: Option<i64> = None;
    let mut allow_long_ttl = false;
    let mut out: Option<PathBuf> = None;

    let mut cur = ArgCursor::new(args);
    while let Some((flag, inline)) = cur.next_flag() {
        match flag {
            "-h" | "--help" => {
                return Ok(
                    "USAGE: xdr-ctl command-sign --input <openc2.json> --epoch <u64> --ttl-secs <u64> --key <priv> [--agent-id <id>] [--now-ms <i64>] [--allow-long-ttl] --out <cmd.dsse.json>"
                        .to_string(),
                );
            }
            "--input" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut input, flag, PathBuf::from(v))?;
            }
            "--epoch" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut epoch, flag, parse_u64(flag, v)?)?;
            }
            "--ttl-secs" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut ttl_secs, flag, parse_u64(flag, v)?)?;
            }
            "--key" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut key, flag, PathBuf::from(v))?;
            }
            "--agent-id" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut agent_id, flag, v.to_string())?;
            }
            "--now-ms" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut now_ms, flag, parse_i64(flag, v)?)?;
            }
            "--allow-long-ttl" => {
                ArgCursor::reject_inline(flag, inline)?;
                allow_long_ttl = true;
            }
            "--out" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut out, flag, PathBuf::from(v))?;
            }
            other => return Err(format!("unknown option for command-sign: {other:?}")),
        }
    }

    let req = CommandSignRequest {
        input: input.ok_or_else(|| "command-sign requires --input <openc2.json>".to_string())?,
        epoch: epoch.ok_or_else(|| "command-sign requires --epoch <u64>".to_string())?,
        ttl_secs: ttl_secs.ok_or_else(|| "command-sign requires --ttl-secs <u64>".to_string())?,
        key: key.ok_or_else(|| "command-sign requires --key <priv>".to_string())?,
        agent_id,
        now_ms,
        allow_long_ttl,
        out: out.ok_or_else(|| "command-sign requires --out <cmd.dsse.json>".to_string())?,
    };
    to_pretty_json(&command_sign(&req)?)
}

fn run_trust_rotate(args: &[String]) -> Result<String, String> {
    let mut role = None;
    let mut new_pub: Option<PathBuf> = None;
    let mut new_epoch: Option<u64> = None;
    let mut min_valid_epoch: Option<u64> = None;
    let mut old_key: Option<PathBuf> = None;
    let mut new_key: Option<PathBuf> = None;
    let mut root_key: Option<PathBuf> = None;
    let mut scope_agent: Option<String> = None;
    let mut ttl_secs: Option<u64> = None;
    let mut now_ms: Option<i64> = None;
    let mut out: Option<PathBuf> = None;

    let mut cur = ArgCursor::new(args);
    while let Some((flag, inline)) = cur.next_flag() {
        match flag {
            "-h" | "--help" => {
                return Ok(
                    "USAGE: xdr-ctl trust-rotate --role <command|policy|release> --new-pub <file> --new-epoch <u64> --min-valid-epoch <u64> --old-key <priv> --new-key <priv> [--root-key <priv>] [--scope-agent <id>] [--ttl-secs <u64>] [--now-ms <i64>] --out <rot.dsse.json>"
                        .to_string(),
                );
            }
            "--role" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut role, flag, parse_trust_role(v)?)?;
            }
            "--new-pub" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut new_pub, flag, PathBuf::from(v))?;
            }
            "--new-epoch" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut new_epoch, flag, parse_u64(flag, v)?)?;
            }
            "--min-valid-epoch" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut min_valid_epoch, flag, parse_u64(flag, v)?)?;
            }
            "--old-key" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut old_key, flag, PathBuf::from(v))?;
            }
            "--new-key" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut new_key, flag, PathBuf::from(v))?;
            }
            "--root-key" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut root_key, flag, PathBuf::from(v))?;
            }
            "--scope-agent" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut scope_agent, flag, v.to_string())?;
            }
            "--ttl-secs" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut ttl_secs, flag, parse_u64(flag, v)?)?;
            }
            "--now-ms" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut now_ms, flag, parse_i64(flag, v)?)?;
            }
            "--out" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut out, flag, PathBuf::from(v))?;
            }
            other => return Err(format!("unknown option for trust-rotate: {other:?}")),
        }
    }

    let req = TrustRotateRequest {
        role: role
            .ok_or_else(|| "trust-rotate requires --role <command|policy|release>".to_string())?,
        new_pub: new_pub.ok_or_else(|| "trust-rotate requires --new-pub <file>".to_string())?,
        new_epoch: new_epoch
            .ok_or_else(|| "trust-rotate requires --new-epoch <u64>".to_string())?,
        min_valid_epoch: min_valid_epoch
            .ok_or_else(|| "trust-rotate requires --min-valid-epoch <u64>".to_string())?,
        old_key,
        new_key: new_key.ok_or_else(|| "trust-rotate requires --new-key <priv>".to_string())?,
        root_key,
        scope_agent,
        ttl_secs: ttl_secs.unwrap_or(DEFAULT_ROTATE_TTL_SECS),
        now_ms,
        out: out.ok_or_else(|| "trust-rotate requires --out <rot.dsse.json>".to_string())?,
    };
    to_pretty_json(&trust_rotate(&req)?)
}

fn run_root_recover(args: &[String]) -> Result<String, String> {
    let mut new_root_version: Option<u64> = None;
    let mut threshold: Option<u32> = None;
    let mut new_root_pubs: Vec<PathBuf> = Vec::new();
    let mut new_command_pub: Option<PathBuf> = None;
    let mut new_policy_pub: Option<PathBuf> = None;
    let mut new_release_pub: Option<PathBuf> = None;
    let mut clear_policy_signer = false;
    let mut clear_release_signer = false;
    let mut new_epoch: Option<u64> = None;
    let mut min_valid_epoch: Option<u64> = None;
    let mut key: Option<PathBuf> = None;
    let mut scope_agent: Option<String> = None;
    let mut ttl_secs: Option<u64> = None;
    let mut now_ms: Option<i64> = None;
    let mut cosign: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;

    let mut cur = ArgCursor::new(args);
    while let Some((flag, inline)) = cur.next_flag() {
        match flag {
            "-h" | "--help" => {
                return Ok(
                    "USAGE:\n  Create: xdr-ctl root-recover --new-root-version <u64> [--threshold <m> --new-root-pub <file>...] [--new-command-pub <file>] [--new-policy-pub <file>] [--new-release-pub <file>] [--clear-policy-signer] [--clear-release-signer] [--new-epoch <u64>] --min-valid-epoch <u64> --key <priv> [--scope-agent <id>] [--ttl-secs <u64>] [--now-ms <i64>] --out <rec.dsse.json>\n  Cosign: xdr-ctl root-recover --cosign <existing.dsse.json> --key <priv> --out <rec.dsse.json>"
                        .to_string(),
                );
            }
            "--new-root-version" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut new_root_version, flag, parse_u64(flag, v)?)?;
            }
            "--threshold" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut threshold, flag, parse_u32(flag, v)?)?;
            }
            "--new-root-pub" => {
                let v = cur.take_value(flag, inline)?;
                new_root_pubs.push(PathBuf::from(v));
            }
            "--new-command-pub" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut new_command_pub, flag, PathBuf::from(v))?;
            }
            "--new-policy-pub" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut new_policy_pub, flag, PathBuf::from(v))?;
            }
            "--new-release-pub" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut new_release_pub, flag, PathBuf::from(v))?;
            }
            "--clear-policy-signer" => {
                ArgCursor::reject_inline(flag, inline)?;
                clear_policy_signer = true;
            }
            "--clear-release-signer" => {
                ArgCursor::reject_inline(flag, inline)?;
                clear_release_signer = true;
            }
            "--new-epoch" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut new_epoch, flag, parse_u64(flag, v)?)?;
            }
            "--min-valid-epoch" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut min_valid_epoch, flag, parse_u64(flag, v)?)?;
            }
            "--key" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut key, flag, PathBuf::from(v))?;
            }
            "--scope-agent" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut scope_agent, flag, v.to_string())?;
            }
            "--ttl-secs" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut ttl_secs, flag, parse_u64(flag, v)?)?;
            }
            "--now-ms" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut now_ms, flag, parse_i64(flag, v)?)?;
            }
            "--cosign" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut cosign, flag, PathBuf::from(v))?;
            }
            "--out" => {
                let v = cur.take_value(flag, inline)?;
                set_once(&mut out, flag, PathBuf::from(v))?;
            }
            other => return Err(format!("unknown option for root-recover: {other:?}")),
        }
    }

    let key = key.ok_or_else(|| "root-recover requires --key <priv>".to_string())?;
    let out = out.ok_or_else(|| "root-recover requires --out <rec.dsse.json>".to_string())?;

    if let Some(existing) = cosign {
        let has_payload_flags = new_root_version.is_some()
            || threshold.is_some()
            || !new_root_pubs.is_empty()
            || new_command_pub.is_some()
            || new_policy_pub.is_some()
            || new_release_pub.is_some()
            || clear_policy_signer
            || clear_release_signer
            || new_epoch.is_some()
            || min_valid_epoch.is_some()
            || scope_agent.is_some()
            || ttl_secs.is_some()
            || now_ms.is_some();
        if has_payload_flags {
            return Err(
                "--cosign appends a signature to an existing verbatim payload and cannot be combined with payload creation flags"
                    .into(),
            );
        }

        let req = RootCosignRequest { existing, key, out };
        return to_pretty_json(&root_cosign(&req)?);
    }

    let req = RootRecoverRequest {
        new_root_version: new_root_version
            .ok_or_else(|| "root-recover requires --new-root-version <u64>".to_string())?,
        threshold,
        new_root_pubs,
        new_command_pub,
        new_policy_pub,
        new_release_pub,
        clear_policy_signer,
        clear_release_signer,
        new_epoch,
        min_valid_epoch: min_valid_epoch
            .ok_or_else(|| "root-recover requires --min-valid-epoch <u64>".to_string())?,
        key,
        scope_agent,
        ttl_secs: ttl_secs.unwrap_or(DEFAULT_ROOT_RECOVERY_TTL_SECS),
        now_ms,
        out,
    };
    to_pretty_json(&root_recover(&req)?)
}
