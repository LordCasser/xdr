#![forbid(unsafe_code)]
//! Offline zero-trust signing, TUF-lite key ceremony, and multi-plane policy pre-flight
//! verification library backing the `xdr-ctl` CLI.

mod cli;
mod io;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use xdr_appsec_engine::{AppSecPolicy, CompiledAppPolicy};
use xdr_lsm_policy::{LsmPolicy, compiler as lsm_compiler};
use xdr_netsec_engine::{CompiledNetSecPolicy, NetSecPolicy};
use xdr_proto::dsse::{
    self, DsseDoc, DsseSigDoc, MAX_DSSE_PAYLOAD_BYTES, MAX_DSSE_SIGNATURES,
    PAYLOAD_TYPE_OPENC2_COMMAND, PAYLOAD_TYPE_POLICY_BUNDLE, PAYLOAD_TYPE_TRUST_ROTATION,
};
use xdr_proto::openc2::{OpenC2Action, OpenC2CommandEnvelope, OpenC2Target};
use xdr_proto::trust::{
    MAX_ROOT_PUBKEYS, MAX_ROOT_RECOVERY_TTL_SECS, MAX_TTL_SECS, POLICY_KIND_AGENT_CONFIG,
    POLICY_KIND_APP, POLICY_KIND_LSM, POLICY_KIND_NETWORK, PolicyBundlePayload, PolicyScope,
    RoleKey, RoleKeyUpdate, RootTrust, TrustRole, TrustRotationMode, TrustRotationPayload,
    TrustState, parse_policy_scope, seal_openc2_command, seal_policy_bundle, seal_trust_rotation,
};

pub use cli::{run_cli, usage};

/// Standard host-agent executable paths always protected during `lsm` policy verification.
pub const DEFAULT_PROTECTED_EXES: &[&str] = &[
    "/usr/local/bin/xdr-agent",
    "/usr/bin/xdr-agent",
    "/opt/xdr/bin/xdr-agent",
];

/// Maximum number of offline root public keys allowed by `xdr-ctl root-init` and `root-recover`,
/// derived directly from the single authoritative `xdr_proto::trust::MAX_ROOT_PUBKEYS`.
pub const MAX_CTL_ROOT_PUBKEYS: usize = MAX_ROOT_PUBKEYS;

/// Default TTL for online `trust-rotate` envelopes (1 hour).
pub const DEFAULT_ROTATE_TTL_SECS: u64 = 3_600;

/// Default TTL for offline multi-custodian `root-recover` envelopes (3 days; max 7 days).
pub const DEFAULT_ROOT_RECOVERY_TTL_SECS: u64 = 3 * 24 * 3_600;

/// Logical key role accepted by `xdr-ctl keygen`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyRole {
    Root,
    Command,
    Policy,
    Release,
}

impl KeyRole {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "root" => Ok(Self::Root),
            "command" => Ok(Self::Command),
            "policy" => Ok(Self::Policy),
            "release" => Ok(Self::Release),
            other => Err(format!(
                "invalid --role {other:?} (expected one of: root, command, policy, release)"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Command => "command",
            Self::Policy => "policy",
            Self::Release => "release",
        }
    }
}

/// Protection-plane policy kind accepted by `policy-verify` and `policy-sign`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyKind {
    Lsm,
    App,
    Network,
}

impl PolicyKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "lsm" => Ok(Self::Lsm),
            "app" => Ok(Self::App),
            "network" => Ok(Self::Network),
            other => Err(format!(
                "invalid --kind {other:?} (expected one of: lsm, app, network)"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lsm => "lsm",
            Self::App => "app",
            Self::Network => "network",
        }
    }

    /// Canonical `PolicyBundlePayload.policy_kind` constant from `xdr-proto`.
    pub const fn policy_kind_const(self) -> &'static str {
        match self {
            Self::Lsm => POLICY_KIND_LSM,
            Self::App => POLICY_KIND_APP,
            Self::Network => POLICY_KIND_NETWORK,
        }
    }
}

pub fn parse_trust_role(raw: &str) -> Result<TrustRole, String> {
    match raw {
        "command" => Ok(TrustRole::Command),
        "policy" => Ok(TrustRole::Policy),
        "release" => Ok(TrustRole::Release),
        other => Err(format!(
            "invalid --role {other:?} (expected one of: command, policy, release)"
        )),
    }
}

fn trust_role_str(role: TrustRole) -> &'static str {
    match role {
        TrustRole::Command => "command",
        TrustRole::Policy => "policy",
        TrustRole::Release => "release",
    }
}

#[derive(Clone, Debug)]
pub struct KeygenRequest {
    pub role: KeyRole,
    pub out_priv: PathBuf,
    pub out_pub: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeygenResult {
    pub role: String,
    pub key_id: String,
    pub pubkey_hex: String,
    pub out_priv: String,
    pub out_pub: String,
}

#[derive(Clone, Debug)]
pub struct RootInitRequest {
    pub threshold: u32,
    pub root_pubs: Vec<PathBuf>,
    pub command_pub: PathBuf,
    pub policy_pub: PathBuf,
    pub release_pub: PathBuf,
    pub epoch: u64,
    pub min_valid_epoch: Option<u64>,
    pub root_version: u64,
    pub out: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootInitResult {
    pub root_version: u64,
    pub threshold: u32,
    pub root_count: usize,
    pub epoch: u64,
    pub min_valid_epoch: u64,
    pub out: String,
}

#[derive(Clone, Debug)]
pub struct PolicyVerifyRequest {
    pub kind: PolicyKind,
    pub input: PathBuf,
    pub protected_exes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVerifyResult {
    pub kind: String,
    pub policy_kind: String,
    pub policy_version: u64,
    pub rule_count: usize,
    pub verified: bool,
}

#[derive(Clone, Debug)]
pub struct PolicySignRequest {
    pub kind: PolicyKind,
    pub input: PathBuf,
    pub version: u64,
    pub epoch: u64,
    pub key: PathBuf,
    /// Optional service scope (`service:<name>`, valid for `--kind app` / `app_policy` only).
    /// Mutually exclusive with `scope_group` and `scope_agent`; leaving all three `None`
    /// defaults to `"fleet"`.
    pub scope_service: Option<String>,
    /// Optional group scope (`group:<name>`). Mutually exclusive with `scope_service` and
    /// `scope_agent`; leaving all three `None` defaults to `"fleet"`.
    pub scope_group: Option<String>,
    /// Optional exact agent scope (`<agent_id>`). Mutually exclusive with `scope_service` and
    /// `scope_group`; leaving all three `None` defaults to `"fleet"`.
    pub scope_agent: Option<String>,
    pub protected_exes: Vec<String>,
    pub out: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySignResult {
    pub kind: String,
    pub policy_kind: String,
    pub policy_version: u64,
    pub key_epoch: u64,
    pub scope: String,
    pub payload_type: String,
    pub key_id: String,
    pub out: String,
}

#[derive(Clone, Debug)]
pub struct CommandSignRequest {
    pub input: PathBuf,
    pub epoch: u64,
    pub ttl_secs: u64,
    pub key: PathBuf,
    pub agent_id: Option<String>,
    pub now_ms: Option<i64>,
    pub allow_long_ttl: bool,
    pub out: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSignResult {
    pub command_id: String,
    pub target_agent_id: String,
    pub key_epoch: u64,
    pub issued_unix: i64,
    pub expires_unix: i64,
    pub payload_type: String,
    pub key_id: String,
    pub out: String,
}

#[derive(Clone, Debug)]
pub struct TrustRotateRequest {
    pub role: TrustRole,
    pub new_pub: PathBuf,
    pub new_epoch: u64,
    pub min_valid_epoch: u64,
    pub old_key: Option<PathBuf>,
    pub new_key: PathBuf,
    pub root_key: Option<PathBuf>,
    pub scope_agent: Option<String>,
    pub ttl_secs: u64,
    pub now_ms: Option<i64>,
    pub out: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRotateResult {
    pub mode: String,
    pub role: String,
    pub scope: String,
    pub next_key_epoch: u64,
    pub next_min_valid_key_epoch: u64,
    pub issued_unix: i64,
    pub expires_unix: i64,
    pub payload_type: String,
    pub signature_count: usize,
    pub out: String,
}

#[derive(Clone, Debug)]
pub struct RootRecoverRequest {
    pub new_root_version: u64,
    pub threshold: Option<u32>,
    pub new_root_pubs: Vec<PathBuf>,
    pub new_command_pub: Option<PathBuf>,
    pub new_policy_pub: Option<PathBuf>,
    pub new_release_pub: Option<PathBuf>,
    pub clear_policy_signer: bool,
    pub clear_release_signer: bool,
    pub new_epoch: Option<u64>,
    pub min_valid_epoch: u64,
    pub key: PathBuf,
    pub scope_agent: Option<String>,
    pub ttl_secs: u64,
    pub now_ms: Option<i64>,
    pub out: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootRecoverResult {
    pub mode: String,
    pub next_root_version: u64,
    pub scope: String,
    pub issued_unix: i64,
    pub expires_unix: i64,
    pub payload_type: String,
    pub key_id: String,
    pub signature_count: usize,
    pub out: String,
}

#[derive(Clone, Debug)]
pub struct RootCosignRequest {
    pub existing: PathBuf,
    pub key: PathBuf,
    pub out: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootCosignResult {
    pub mode: String,
    pub payload_type: String,
    pub key_id: String,
    pub signature_count: usize,
    pub out: String,
}

struct VerifiedPolicy {
    summary: PolicyVerifyResult,
    canonical_json: String,
}

/// Generates a fresh Ed25519 keypair from OS CSPRNG, enforcing `0600` + `create_new` on the
/// private key file and never emitting private key material to stdout or stderr.
pub fn keygen(req: &KeygenRequest) -> Result<KeygenResult, String> {
    if io::paths_collide(&req.out_priv, &req.out_pub) {
        return Err("--out-priv and --out-pub must refer to distinct file paths".into());
    }

    let signing_key = io::generate_signing_key();
    let pk_bytes = signing_key.verifying_key().to_bytes();
    let kid = dsse::key_id(&pk_bytes);
    let pubkey_hex = dsse::encode_hex(&pk_bytes);

    let mut seed = signing_key.to_bytes();
    let privkey_hex = dsse::encode_hex(&seed);
    io::zeroize_bytes(&mut seed);

    let priv_doc = io::PrivateKeyFile {
        role: req.role.as_str().to_string(),
        key_id: kid.clone(),
        pubkey_hex: pubkey_hex.clone(),
        privkey_hex,
    };
    // Pre-allocate above the ~280-byte pretty JSON size so `priv_bytes` never reallocates
    // and leaves an unzeroed heap copy behind.
    let mut priv_bytes = Vec::with_capacity(512);
    let serialize_res = serde_json::to_writer_pretty(&mut priv_bytes, &priv_doc)
        .map_err(|_| "failed to serialize private key file".to_string());
    drop(priv_doc);
    if let Err(err) = serialize_res {
        io::zeroize_bytes(&mut priv_bytes);
        return Err(err);
    }
    priv_bytes.push(b'\n');

    let write_priv_res = io::write_private_key_exclusive(&req.out_priv, &priv_bytes);
    io::zeroize_bytes(&mut priv_bytes);
    write_priv_res?;

    let pub_content = format!("{pubkey_hex}\n");
    if let Err(err) = io::write_public_key_exclusive(&req.out_pub, pub_content.as_bytes()) {
        let _ = fs::remove_file(&req.out_priv);
        return Err(err);
    }

    Ok(KeygenResult {
        role: req.role.as_str().to_string(),
        key_id: kid,
        pubkey_hex,
        out_priv: req.out_priv.display().to_string(),
        out_pub: req.out_pub.display().to_string(),
    })
}

/// Initializes a canonical `xdr_proto::trust::TrustState` JSON file from validated Ed25519
/// public keys and writes it atomically (`tmp + sync_all + rename`, `0644`).
pub fn root_init(req: &RootInitRequest) -> Result<RootInitResult, String> {
    if req.root_version < 1 {
        return Err("--root-version must be >= 1".into());
    }
    if req.epoch < 1 {
        return Err("--epoch must be >= 1".into());
    }
    let min_valid_epoch = req.min_valid_epoch.unwrap_or(req.epoch);
    if min_valid_epoch < 1 || min_valid_epoch > req.epoch {
        return Err(format!(
            "--min-valid-epoch ({min_valid_epoch}) must be within 1..={}",
            req.epoch
        ));
    }

    let root_pubkeys = load_distinct_root_pubkeys(&req.root_pubs, req.threshold)?;
    let command_pub = io::load_pubkey_file(&req.command_pub)?;
    let policy_pub = io::load_pubkey_file(&req.policy_pub)?;
    let release_pub = io::load_pubkey_file(&req.release_pub)?;

    let state = TrustState {
        root: Some(RootTrust {
            version: req.root_version,
            threshold: req.threshold,
            root_pubkeys: root_pubkeys.clone(),
        }),
        command_signer: Some(RoleKey {
            pubkey: command_pub,
            key_epoch: req.epoch,
            min_valid_key_epoch: min_valid_epoch,
        }),
        policy_signer: Some(RoleKey {
            pubkey: policy_pub,
            key_epoch: req.epoch,
            min_valid_key_epoch: min_valid_epoch,
        }),
        release_signer: Some(RoleKey {
            pubkey: release_pub,
            key_epoch: req.epoch,
            min_valid_key_epoch: min_valid_epoch,
        }),
    };
    state.validate()?;

    let mut json = serde_json::to_vec_pretty(&state)
        .map_err(|e| format!("failed to serialize TrustState JSON: {e}"))?;
    json.push(b'\n');
    io::atomic_write_public_file(&req.out, &json)?;

    Ok(RootInitResult {
        root_version: req.root_version,
        threshold: req.threshold,
        root_count: root_pubkeys.len(),
        epoch: req.epoch,
        min_valid_epoch,
        out: req.out.display().to_string(),
    })
}

/// Runs Tier 1 pre-flight syntax, anti-self-lockout, and bounded-automaton compilation checks
/// for `lsm`, `app`, or `network` policies.
pub fn policy_verify(req: &PolicyVerifyRequest) -> Result<PolicyVerifyResult, String> {
    verify_policy_internal(req.kind, &req.input, &req.protected_exes).map(|v| v.summary)
}

/// Verifies a policy with the matching Tier 1 compiler, enforces inner/outer version equality,
/// wraps it into `PolicyBundlePayload`, signs a CNCF DSSE v1 envelope, and writes it atomically.
pub fn policy_sign(req: &PolicySignRequest) -> Result<PolicySignResult, String> {
    if req.version < 1 {
        return Err("--version must be >= 1".into());
    }
    if req.epoch < 1 {
        return Err("--epoch must be >= 1".into());
    }
    let scope = resolve_policy_scope(
        req.kind,
        req.scope_service.as_deref(),
        req.scope_group.as_deref(),
        req.scope_agent.as_deref(),
    )?;

    let verified = verify_policy_internal(req.kind, &req.input, &req.protected_exes)?;
    if verified.summary.policy_version != req.version {
        return Err(format!(
            "inner policy version ({}) does not match outer --version ({}); refusing to sign drifted policy",
            verified.summary.policy_version, req.version
        ));
    }

    let signing_key = io::load_signing_key_file(&req.key)?;
    let kid = dsse::key_id(&signing_key.verifying_key().to_bytes());

    let bundle = PolicyBundlePayload {
        scope: scope.clone(),
        policy_kind: req.kind.policy_kind_const().to_string(),
        policy_version: req.version,
        key_epoch: req.epoch,
        raw_policy: verified.canonical_json,
    };

    let pb_env = seal_policy_bundle(&bundle, &signing_key)?;
    if pb_env.payload.len() > MAX_DSSE_PAYLOAD_BYTES {
        return Err(format!(
            "policy bundle payload size {} exceeds DSSE limit {MAX_DSSE_PAYLOAD_BYTES}",
            pb_env.payload.len()
        ));
    }

    let doc = DsseDoc::from_pb(&pb_env);
    write_dsse_doc(&req.out, &doc)?;

    Ok(PolicySignResult {
        kind: req.kind.as_str().to_string(),
        policy_kind: req.kind.policy_kind_const().to_string(),
        policy_version: req.version,
        key_epoch: req.epoch,
        scope,
        payload_type: PAYLOAD_TYPE_POLICY_BUNDLE.to_string(),
        key_id: kid,
        out: req.out.display().to_string(),
    })
}

/// Validates an OpenC2 command JSON (safety gate + TTL bounds + non-empty `target_agent_id`)
/// and signs it as a `PAYLOAD_TYPE_OPENC2_COMMAND` CNCF DSSE v1 envelope.
pub fn command_sign(req: &CommandSignRequest) -> Result<CommandSignResult, String> {
    if req.epoch < 1 {
        return Err("--epoch must be >= 1".into());
    }
    if req.ttl_secs == 0 {
        return Err("--ttl-secs must be > 0".into());
    }
    if !req.allow_long_ttl && req.ttl_secs > MAX_TTL_SECS as u64 {
        return Err(format!(
            "--ttl-secs ({}) exceeds maximum allowed {} seconds (24h); pass --allow-long-ttl to override explicitly",
            req.ttl_secs, MAX_TTL_SECS
        ));
    }

    let issued_unix = resolve_now_unix(req.now_ms)?;
    let ttl_i64 = i64::try_from(req.ttl_secs)
        .map_err(|_| format!("--ttl-secs ({}) overflows i64", req.ttl_secs))?;
    let expires_unix = issued_unix
        .checked_add(ttl_i64)
        .ok_or_else(|| "issued_unix + ttl_secs overflowed i64".to_string())?;

    let raw = read_bounded_utf8(&req.input, MAX_DSSE_PAYLOAD_BYTES)?;
    let input: CommandInput = serde_json::from_str(&raw).map_err(|e| {
        format!(
            "failed to parse OpenC2 command JSON {}: {e}",
            req.input.display()
        )
    })?;

    let target_agent_id = match (&req.agent_id, input.target_agent_id) {
        (Some(cli_id), _) => validate_non_empty_identifier("--agent-id", cli_id)?,
        (None, Some(json_id)) => validate_non_empty_identifier("target_agent_id", &json_id)?,
        (None, None) => {
            return Err(
                "OpenC2 command requires a non-empty target_agent_id (set in JSON or pass --agent-id)"
                    .into(),
            );
        }
    };

    let command_id = match input.command_id {
        Some(id) => id,
        None => Uuid::new_v4().to_string(),
    };

    let envelope = OpenC2CommandEnvelope {
        command_id: command_id.clone(),
        target_agent_id: target_agent_id.clone(),
        issued_unix,
        expires_unix,
        key_epoch: req.epoch,
        action: input.action,
        target: input.target,
        args: input.args,
    };

    envelope
        .validate_safety()
        .map_err(|e| format!("OpenC2 safety validation failed: {e}"))?;
    envelope
        .to_pb_command()
        .map_err(|e| format!("OpenC2 command conversion failed: {e}"))?;
    preflight_verify_openc2_policy_target(&envelope.target, &envelope.target_agent_id)?;

    let signing_key = io::load_signing_key_file(&req.key)?;
    let kid = dsse::key_id(&signing_key.verifying_key().to_bytes());
    let pb_env = seal_openc2_command(&envelope, &signing_key)?;
    if pb_env.payload.len() > MAX_DSSE_PAYLOAD_BYTES {
        return Err(format!(
            "OpenC2 command payload size {} exceeds DSSE limit {MAX_DSSE_PAYLOAD_BYTES}",
            pb_env.payload.len()
        ));
    }

    let doc = DsseDoc::from_pb(&pb_env);
    write_dsse_doc(&req.out, &doc)?;

    Ok(CommandSignResult {
        command_id,
        target_agent_id,
        key_epoch: req.epoch,
        issued_unix,
        expires_unix,
        payload_type: PAYLOAD_TYPE_OPENC2_COMMAND.to_string(),
        key_id: kid,
        out: req.out.display().to_string(),
    })
}

/// Builds a dual-signed `online_rotate` `TrustRotationPayload` DSSE envelope signed by both
/// `--old-key` (or `--root-key`) and `--new-key` (Proof of Possession).
pub fn trust_rotate(req: &TrustRotateRequest) -> Result<TrustRotateResult, String> {
    if req.new_epoch < 1 {
        return Err("--new-epoch must be >= 1".into());
    }
    if req.min_valid_epoch < 1 || req.min_valid_epoch > req.new_epoch {
        return Err(format!(
            "--min-valid-epoch ({}) must be within 1..={}",
            req.min_valid_epoch, req.new_epoch
        ));
    }
    if req.ttl_secs == 0 || req.ttl_secs > MAX_TTL_SECS as u64 {
        return Err(format!(
            "--ttl-secs ({}) must be within 1..={} seconds (24h)",
            req.ttl_secs, MAX_TTL_SECS
        ));
    }

    let issued_unix = resolve_now_unix(req.now_ms)?;
    let ttl_i64 = i64::try_from(req.ttl_secs)
        .map_err(|_| format!("--ttl-secs ({}) overflows i64", req.ttl_secs))?;
    let expires_unix = issued_unix
        .checked_add(ttl_i64)
        .ok_or_else(|| "issued_unix + ttl_secs overflowed i64".to_string())?;

    let scope = match &req.scope_agent {
        Some(agent) => xdr_proto::parse_scope_target_name("--scope-agent", agent)?,
        None => "fleet".to_string(),
    };

    let new_pub = io::load_pubkey_file(&req.new_pub)?;
    let new_sk = io::load_signing_key_file(&req.new_key)?;
    if new_sk.verifying_key().to_bytes() != new_pub {
        return Err("--new-pub does not match the verifying key derived from --new-key".into());
    }

    let old_sk = req
        .old_key
        .as_deref()
        .map(io::load_signing_key_file)
        .transpose()?;
    let root_sk = req
        .root_key
        .as_deref()
        .map(io::load_signing_key_file)
        .transpose()?;

    let endorser_sk = old_sk
        .as_ref()
        .or(root_sk.as_ref())
        .ok_or_else(|| "trust-rotate requires --old-key (or --root-key)".to_string())?;
    let prev_pubkey = endorser_sk.verifying_key().to_bytes();

    let payload = TrustRotationPayload {
        mode: TrustRotationMode::OnlineRotate,
        scope: scope.clone(),
        issued_unix,
        expires_unix,
        role: Some(req.role),
        prev_pubkey: Some(prev_pubkey),
        next_pubkey: Some(new_pub),
        next_key_epoch: Some(req.new_epoch),
        next_min_valid_key_epoch: Some(req.min_valid_epoch),
        next_root_version: None,
        next_root: None,
        command_signer: None,
        policy_signer: None,
        release_signer: None,
        clear_policy_signer: false,
        clear_release_signer: false,
    };

    // Collect distinct signers in deterministic order: endorsing key, new PoP key, optional extra root key.
    let mut signers: Vec<&SigningKey> = Vec::with_capacity(3);
    let mut seen_pks: BTreeSet<[u8; 32]> = BTreeSet::new();
    for sk in [Some(endorser_sk), Some(&new_sk), root_sk.as_ref()]
        .into_iter()
        .flatten()
    {
        if seen_pks.insert(sk.verifying_key().to_bytes()) {
            signers.push(sk);
        }
    }

    let pb_env = seal_trust_rotation(&payload, &signers)?;
    let sig_count = pb_env.signatures.len();
    let doc = DsseDoc::from_pb(&pb_env);
    write_dsse_doc(&req.out, &doc)?;

    Ok(TrustRotateResult {
        mode: "online_rotate".to_string(),
        role: trust_role_str(req.role).to_string(),
        scope,
        next_key_epoch: req.new_epoch,
        next_min_valid_key_epoch: req.min_valid_epoch,
        issued_unix,
        expires_unix,
        payload_type: PAYLOAD_TYPE_TRUST_ROTATION.to_string(),
        signature_count: sig_count,
        out: req.out.display().to_string(),
    })
}

/// Initiates an offline `root_recover` DSSE envelope signed by the first custodian's key.
/// Additional custodians MUST append their signatures via [`root_cosign`] (`--cosign`) so the
/// signed raw payload bytes remain 100% byte-identical across air-gapped hops.
pub fn root_recover(req: &RootRecoverRequest) -> Result<RootRecoverResult, String> {
    if req.new_root_version < 1 {
        return Err("--new-root-version must be >= 1".into());
    }
    if req.min_valid_epoch < 1 {
        return Err("--min-valid-epoch must be >= 1".into());
    }
    let new_epoch = req.new_epoch.unwrap_or(req.min_valid_epoch);
    if new_epoch < req.min_valid_epoch {
        return Err(format!(
            "--new-epoch ({new_epoch}) must be >= --min-valid-epoch ({})",
            req.min_valid_epoch
        ));
    }
    if req.ttl_secs == 0 || req.ttl_secs > MAX_ROOT_RECOVERY_TTL_SECS as u64 {
        return Err(format!(
            "--ttl-secs ({}) must be within 1..={} seconds (7d)",
            req.ttl_secs, MAX_ROOT_RECOVERY_TTL_SECS
        ));
    }
    if req.clear_policy_signer && req.new_policy_pub.is_some() {
        return Err("--clear-policy-signer and --new-policy-pub are mutually exclusive".into());
    }
    if req.clear_release_signer && req.new_release_pub.is_some() {
        return Err("--clear-release-signer and --new-release-pub are mutually exclusive".into());
    }

    let next_root = match (req.threshold, req.new_root_pubs.is_empty()) {
        (Some(threshold), false) => {
            let root_pubkeys = load_distinct_root_pubkeys(&req.new_root_pubs, threshold)?;
            let nr = RootTrust {
                version: req.new_root_version,
                threshold,
                root_pubkeys,
            };
            nr.validate()?;
            Some(nr)
        }
        (None, true) => None,
        (Some(_), true) => {
            return Err("--threshold requires at least one --new-root-pub".into());
        }
        (None, false) => {
            return Err("--new-root-pub requires --threshold <m>".into());
        }
    };

    let command_signer = req
        .new_command_pub
        .as_deref()
        .map(|p| {
            let pubkey = io::load_pubkey_file(p)?;
            Ok::<_, String>(RoleKeyUpdate {
                pubkey,
                key_epoch: new_epoch,
                min_valid_key_epoch: req.min_valid_epoch,
            })
        })
        .transpose()?;
    let policy_signer = req
        .new_policy_pub
        .as_deref()
        .map(|p| {
            let pubkey = io::load_pubkey_file(p)?;
            Ok::<_, String>(RoleKeyUpdate {
                pubkey,
                key_epoch: new_epoch,
                min_valid_key_epoch: req.min_valid_epoch,
            })
        })
        .transpose()?;
    let release_signer = req
        .new_release_pub
        .as_deref()
        .map(|p| {
            let pubkey = io::load_pubkey_file(p)?;
            Ok::<_, String>(RoleKeyUpdate {
                pubkey,
                key_epoch: new_epoch,
                min_valid_key_epoch: req.min_valid_epoch,
            })
        })
        .transpose()?;

    let issued_unix = resolve_now_unix(req.now_ms)?;
    let ttl_i64 = i64::try_from(req.ttl_secs)
        .map_err(|_| format!("--ttl-secs ({}) overflows i64", req.ttl_secs))?;
    let expires_unix = issued_unix
        .checked_add(ttl_i64)
        .ok_or_else(|| "issued_unix + ttl_secs overflowed i64".to_string())?;

    let scope = match &req.scope_agent {
        Some(agent) => xdr_proto::parse_scope_target_name("--scope-agent", agent)?,
        None => "fleet".to_string(),
    };

    let payload = TrustRotationPayload {
        mode: TrustRotationMode::RootRecover,
        scope: scope.clone(),
        issued_unix,
        expires_unix,
        role: None,
        prev_pubkey: None,
        next_pubkey: None,
        next_key_epoch: None,
        next_min_valid_key_epoch: None,
        next_root_version: Some(req.new_root_version),
        next_root,
        command_signer,
        policy_signer,
        release_signer,
        clear_policy_signer: req.clear_policy_signer,
        clear_release_signer: req.clear_release_signer,
    };

    let signing_key = io::load_signing_key_file(&req.key)?;
    let kid = dsse::key_id(&signing_key.verifying_key().to_bytes());
    let pb_env = seal_trust_rotation(&payload, &[&signing_key])?;
    let sig_count = pb_env.signatures.len();
    let doc = DsseDoc::from_pb(&pb_env);
    write_dsse_doc(&req.out, &doc)?;

    Ok(RootRecoverResult {
        mode: "root_recover".to_string(),
        next_root_version: req.new_root_version,
        scope,
        issued_unix,
        expires_unix,
        payload_type: PAYLOAD_TYPE_TRUST_ROTATION.to_string(),
        key_id: kid,
        signature_count: sig_count,
        out: req.out.display().to_string(),
    })
}

/// Appends an air-gapped co-signature to an existing `root_recover` `DsseDoc` WITHOUT modifying
/// or re-serializing its `payload` base64 string or decoded JSON bytes (`R-L5-Spec` M-05).
pub fn root_cosign(req: &RootCosignRequest) -> Result<RootCosignResult, String> {
    let raw = read_bounded_utf8(&req.existing, MAX_DSSE_PAYLOAD_BYTES * 2)?;
    let mut doc = DsseDoc::from_json_str(&raw)?;

    if doc.payload_type != PAYLOAD_TYPE_TRUST_ROTATION {
        return Err(format!(
            "refusing --cosign: expected payloadType {:?}, got {:?}",
            PAYLOAD_TYPE_TRUST_ROTATION, doc.payload_type
        ));
    }

    if doc.signatures.len() >= MAX_DSSE_SIGNATURES {
        return Err(format!(
            "DSSE envelope already has {} signatures (max {MAX_DSSE_SIGNATURES})",
            doc.signatures.len()
        ));
    }

    let pb_env = doc.to_pb()?;

    // Read-only validation that the envelope holds a `root_recover` payload; never re-serialized.
    let parsed: TrustRotationPayload = serde_json::from_slice(&pb_env.payload)
        .map_err(|e| format!("failed to parse TrustRotationPayload in --cosign envelope: {e}"))?;
    if parsed.mode != TrustRotationMode::RootRecover {
        return Err(format!(
            "refusing --cosign: expected mode `root_recover`, got `{:?}`",
            parsed.mode
        ));
    }

    let signing_key = io::load_signing_key_file(&req.key)?;
    let pk = signing_key.verifying_key().to_bytes();
    let kid = dsse::key_id(&pk);

    if doc.signatures.iter().any(|s| s.keyid == kid) {
        return Err(format!(
            "duplicate signer: key_id {kid} is already present in envelope signatures"
        ));
    }
    if !pb_env.signatures.is_empty() && dsse::verify_by_key(&pb_env, &pk).is_ok() {
        return Err(format!(
            "duplicate signer: key_id {kid} already has a valid signature on this envelope"
        ));
    }

    let pre_auth = dsse::pae(&doc.payload_type, &pb_env.payload);
    let sig = signing_key.sign(&pre_auth);
    doc.signatures.push(DsseSigDoc {
        keyid: kid.clone(),
        sig: STANDARD.encode(sig.to_bytes()),
    });

    let sig_count = doc.signatures.len();
    write_dsse_doc(&req.out, &doc)?;

    Ok(RootCosignResult {
        mode: "cosign".to_string(),
        payload_type: doc.payload_type,
        key_id: kid,
        signature_count: sig_count,
        out: req.out.display().to_string(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandInput {
    #[serde(default)]
    command_id: Option<String>,
    #[serde(default)]
    target_agent_id: Option<String>,
    action: OpenC2Action,
    target: OpenC2Target,
    #[serde(default)]
    args: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    #[allow(dead_code)]
    issued_unix: Option<i64>,
    #[serde(default)]
    #[allow(dead_code)]
    expires_unix: Option<i64>,
    #[serde(default)]
    #[allow(dead_code)]
    key_epoch: Option<u64>,
}

fn verify_policy_internal(
    kind: PolicyKind,
    input: &Path,
    extra_protected_exes: &[String],
) -> Result<VerifiedPolicy, String> {
    if kind != PolicyKind::Lsm && !extra_protected_exes.is_empty() {
        return Err("--protected-exe is only supported for --kind lsm".into());
    }

    let raw = read_bounded_utf8(input, MAX_DSSE_PAYLOAD_BYTES)?;
    let source_label = input.display().to_string();
    verify_policy_str(kind, &raw, extra_protected_exes, &source_label)
}

fn verify_policy_str(
    kind: PolicyKind,
    raw: &str,
    extra_protected_exes: &[String],
    source_label: &str,
) -> Result<VerifiedPolicy, String> {
    match kind {
        PolicyKind::Lsm => {
            let policy: LsmPolicy = serde_json::from_str(raw)
                .map_err(|e| format!("failed to parse LSM policy JSON {source_label}: {e}"))?;
            let mut protected: Vec<&str> =
                Vec::with_capacity(DEFAULT_PROTECTED_EXES.len() + extra_protected_exes.len());
            protected.extend_from_slice(DEFAULT_PROTECTED_EXES);
            for exe in extra_protected_exes {
                let trimmed = exe.trim();
                if trimmed.is_empty() {
                    return Err("--protected-exe must not be empty".into());
                }
                if !protected.contains(&trimmed) {
                    protected.push(trimmed);
                }
            }
            let compiled = lsm_compiler::compile_with_protected_exes(&policy, &protected)
                .map_err(|e| format!("LSM policy verification failed: {e}"))?;
            let canonical_json = serde_json::to_string(&policy)
                .map_err(|e| format!("failed to canonicalize LSM policy JSON: {e}"))?;
            Ok(VerifiedPolicy {
                summary: PolicyVerifyResult {
                    kind: kind.as_str().to_string(),
                    policy_kind: kind.policy_kind_const().to_string(),
                    policy_version: compiled.version,
                    rule_count: compiled.active_rule_count,
                    verified: true,
                },
                canonical_json,
            })
        }
        PolicyKind::App => {
            let policy = AppSecPolicy::from_json_str(raw)
                .map_err(|e| format!("failed to parse AppSec policy JSON {source_label}: {e}"))?;
            let compiled = CompiledAppPolicy::compile(policy)
                .map_err(|e| format!("AppSec policy verification failed: {e}"))?;
            let normalized = compiled.policy();
            let canonical_json = serde_json::to_string(normalized)
                .map_err(|e| format!("failed to canonicalize AppSec policy JSON: {e}"))?;
            Ok(VerifiedPolicy {
                summary: PolicyVerifyResult {
                    kind: kind.as_str().to_string(),
                    policy_kind: kind.policy_kind_const().to_string(),
                    policy_version: normalized.version,
                    rule_count: normalized.virtual_patches.len(),
                    verified: true,
                },
                canonical_json,
            })
        }
        PolicyKind::Network => {
            let policy = NetSecPolicy::from_json_strict(raw).map_err(|e| {
                format!("failed to parse/validate NetSec policy JSON {source_label}: {e}")
            })?;
            let compiled = CompiledNetSecPolicy::compile(policy)
                .map_err(|e| format!("NetSec policy compilation failed: {e}"))?;
            let canonical_json = serde_json::to_string(&compiled.policy)
                .map_err(|e| format!("failed to canonicalize NetSec policy JSON: {e}"))?;
            Ok(VerifiedPolicy {
                summary: PolicyVerifyResult {
                    kind: kind.as_str().to_string(),
                    policy_kind: kind.policy_kind_const().to_string(),
                    policy_version: compiled.policy.policy_version,
                    rule_count: compiled.rule_db.rule_count(),
                    verified: true,
                },
                canonical_json,
            })
        }
    }
}

/// Runs Tier 1 compiler, inner/outer version equality, and embedded bundle scope pre-flight checks
/// whenever `command-sign` signs an OpenC2 command carrying an inline or embedded policy/config
/// target (`REV-M12`, `R1-HIGH-04`).
fn preflight_verify_openc2_policy_target(
    target: &OpenC2Target,
    target_agent_id: &str,
) -> Result<(), String> {
    match target {
        OpenC2Target::XdrPolicy {
            policy_json,
            policy_version,
            bundle_dsse,
        } => preflight_policy_or_bundle(
            PolicyKind::Lsm,
            policy_json,
            *policy_version,
            bundle_dsse.as_ref(),
            target_agent_id,
        ),
        OpenC2Target::XdrAppPolicy {
            policy_json,
            policy_version,
            bundle_dsse,
        } => preflight_policy_or_bundle(
            PolicyKind::App,
            policy_json,
            *policy_version,
            bundle_dsse.as_ref(),
            target_agent_id,
        ),
        OpenC2Target::XdrNetworkPolicy {
            policy_json,
            policy_version,
            bundle_dsse,
        } => preflight_policy_or_bundle(
            PolicyKind::Network,
            policy_json,
            *policy_version,
            bundle_dsse.as_ref(),
            target_agent_id,
        ),
        OpenC2Target::XdrConfig {
            config_json,
            config_version,
            bundle_dsse,
        } => preflight_config_or_bundle(
            config_json,
            *config_version,
            bundle_dsse.as_ref(),
            target_agent_id,
        ),
        _ => Ok(()),
    }
}

fn preflight_verify_embedded_bundle_scope(
    scope: &str,
    expected_policy_kind: &str,
    target_agent_id: &str,
    label: &str,
) -> Result<(), String> {
    let parsed_scope = parse_policy_scope(scope, Some(expected_policy_kind))
        .map_err(|e| format!("invalid embedded {label} bundle_dsse scope {scope:?}: {e}"))?;
    if let PolicyScope::Agent(id) = parsed_scope
        && id != target_agent_id
    {
        return Err(format!(
            "embedded {label} bundle_dsse targets agent {id:?}, which does not match OpenC2 target_agent_id {target_agent_id:?}"
        ));
    }
    Ok(())
}

fn preflight_policy_or_bundle(
    kind: PolicyKind,
    inline_json: &str,
    outer_version: u64,
    bundle_dsse: Option<&DsseDoc>,
    target_agent_id: &str,
) -> Result<(), String> {
    if let Some(doc) = bundle_dsse {
        let pb_env = doc
            .to_pb()
            .map_err(|e| format!("invalid embedded {} bundle_dsse: {e}", kind.as_str()))?;
        let payload: PolicyBundlePayload =
            serde_json::from_slice(&pb_env.payload).map_err(|e| {
                format!(
                    "invalid embedded {} PolicyBundlePayload: {e}",
                    kind.as_str()
                )
            })?;
        if payload.policy_kind != kind.policy_kind_const() {
            return Err(format!(
                "embedded bundle_dsse policy_kind mismatch: expected {:?}, got {:?}",
                kind.policy_kind_const(),
                payload.policy_kind
            ));
        }
        preflight_verify_embedded_bundle_scope(
            &payload.scope,
            kind.policy_kind_const(),
            target_agent_id,
            kind.as_str(),
        )?;
        if payload.policy_version == 0 {
            return Err(format!(
                "embedded {} bundle_dsse policy_version must be >= 1",
                kind.as_str()
            ));
        }
        let verified = verify_policy_str(
            kind,
            &payload.raw_policy,
            &[],
            "embedded OpenC2 bundle_dsse",
        )?;
        if verified.summary.policy_version != payload.policy_version {
            return Err(format!(
                "embedded {} policy inner version ({}) does not match bundle_dsse policy_version ({})",
                kind.as_str(),
                verified.summary.policy_version,
                payload.policy_version
            ));
        }
        if outer_version > 0 && outer_version != payload.policy_version {
            return Err(format!(
                "OpenC2 {} outer policy_version ({outer_version}) does not match embedded bundle_dsse policy_version ({})",
                kind.as_str(),
                payload.policy_version
            ));
        }
        if !inline_json.trim().is_empty() && inline_json != payload.raw_policy {
            return Err(format!(
                "OpenC2 {} supplies non-empty policy_json that conflicts with embedded bundle_dsse payload",
                kind.as_str()
            ));
        }
        return Ok(());
    }

    if outer_version == 0 {
        return Err(format!(
            "inline OpenC2 {} target requires policy_version >= 1",
            kind.as_str()
        ));
    }
    let verified = verify_policy_str(kind, inline_json, &[], "inline OpenC2 target")?;
    if verified.summary.policy_version != outer_version {
        return Err(format!(
            "inline OpenC2 {} inner policy version ({}) does not match outer policy_version ({outer_version})",
            kind.as_str(),
            verified.summary.policy_version
        ));
    }
    Ok(())
}

fn preflight_config_or_bundle(
    config_json: &str,
    config_version: u64,
    bundle_dsse: Option<&DsseDoc>,
    target_agent_id: &str,
) -> Result<(), String> {
    let check_config_obj = |raw: &str, expected_ver: u64, label: &str| -> Result<(), String> {
        let val: serde_json::Value =
            serde_json::from_str(raw).map_err(|e| format!("invalid {label} JSON: {e}"))?;
        if !val.is_object() {
            return Err(format!("{label} must be a JSON object"));
        }
        if let Some(inner_v) = val
            .get("version")
            .or_else(|| val.get("config_version"))
            .and_then(|v| v.as_u64())
            && inner_v != expected_ver
        {
            return Err(format!(
                "{label} inner version ({inner_v}) does not match outer config_version ({expected_ver})"
            ));
        }
        Ok(())
    };

    if let Some(doc) = bundle_dsse {
        let pb_env = doc
            .to_pb()
            .map_err(|e| format!("invalid embedded agent_config bundle_dsse: {e}"))?;
        let payload: PolicyBundlePayload = serde_json::from_slice(&pb_env.payload)
            .map_err(|e| format!("invalid embedded agent_config PolicyBundlePayload: {e}"))?;
        if payload.policy_kind != POLICY_KIND_AGENT_CONFIG {
            return Err(format!(
                "embedded bundle_dsse policy_kind mismatch: expected {:?}, got {:?}",
                POLICY_KIND_AGENT_CONFIG, payload.policy_kind
            ));
        }
        preflight_verify_embedded_bundle_scope(
            &payload.scope,
            POLICY_KIND_AGENT_CONFIG,
            target_agent_id,
            POLICY_KIND_AGENT_CONFIG,
        )?;
        if payload.policy_version == 0 {
            return Err("embedded agent_config bundle_dsse policy_version must be >= 1".into());
        }
        check_config_obj(
            &payload.raw_policy,
            payload.policy_version,
            "embedded agent_config",
        )?;
        if config_version > 0 && config_version != payload.policy_version {
            return Err(format!(
                "OpenC2 agent_config outer config_version ({config_version}) does not match embedded bundle_dsse policy_version ({})",
                payload.policy_version
            ));
        }
        if !config_json.trim().is_empty() && config_json != payload.raw_policy {
            return Err(
                "OpenC2 xdr_config supplies non-empty config_json that conflicts with embedded bundle_dsse payload"
                    .into(),
            );
        }
        return Ok(());
    }

    if config_version == 0 {
        return Err("inline OpenC2 xdr_config target requires config_version >= 1".into());
    }
    check_config_obj(config_json, config_version, "inline OpenC2 xdr_config")
}

fn load_distinct_root_pubkeys(paths: &[PathBuf], threshold: u32) -> Result<Vec<[u8; 32]>, String> {
    if paths.is_empty() {
        return Err("at least one root public key must be provided".into());
    }
    if paths.len() > MAX_CTL_ROOT_PUBKEYS {
        return Err(format!(
            "root public key count {} exceeds maximum {MAX_CTL_ROOT_PUBKEYS}",
            paths.len()
        ));
    }

    let mut keys = Vec::with_capacity(paths.len());
    let mut seen = BTreeSet::new();
    for path in paths {
        let pk = io::load_pubkey_file(path)?;
        if !seen.insert(pk) {
            return Err(format!(
                "duplicate root public key detected in {}",
                path.display()
            ));
        }
        keys.push(pk);
    }

    if threshold < 1 || (threshold as usize) > keys.len() {
        return Err(format!(
            "--threshold ({threshold}) must satisfy 1 <= threshold <= {} (unique root keys)",
            keys.len()
        ));
    }
    Ok(keys)
}

fn resolve_policy_scope(
    kind: PolicyKind,
    scope_service: Option<&str>,
    scope_group: Option<&str>,
    scope_agent: Option<&str>,
) -> Result<String, String> {
    let provided = usize::from(scope_service.is_some())
        + usize::from(scope_group.is_some())
        + usize::from(scope_agent.is_some());
    if provided > 1 {
        return Err(
            "--scope-service, --scope-group, and --scope-agent are mutually exclusive".into(),
        );
    }
    match (scope_service, scope_group, scope_agent) {
        (None, None, None) => Ok("fleet".to_string()),
        (Some(svc), None, None) => {
            if kind != PolicyKind::App {
                return Err("--scope-service is only supported for --kind app (app_policy)".into());
            }
            let svc = xdr_proto::parse_scope_target_name("--scope-service", svc)?;
            let full = format!("service:{svc}");
            parse_policy_scope(&full, Some(kind.policy_kind_const()))?;
            Ok(full)
        }
        (None, Some(grp), None) => {
            let grp = xdr_proto::parse_scope_target_name("--scope-group", grp)?;
            let full = format!("group:{grp}");
            parse_policy_scope(&full, Some(kind.policy_kind_const()))?;
            Ok(full)
        }
        (None, None, Some(agent)) => {
            let agent = xdr_proto::parse_scope_target_name("--scope-agent", agent)?;
            parse_policy_scope(&agent, Some(kind.policy_kind_const()))?;
            Ok(agent)
        }
        _ => unreachable!("provided > 1 already returned Err"),
    }
}

fn validate_non_empty_identifier(label: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(format!("{label} must not contain control characters"));
    }
    Ok(trimmed.to_string())
}

fn resolve_now_unix(now_ms: Option<i64>) -> Result<i64, String> {
    let ms = match now_ms {
        Some(v) => v,
        None => {
            let dur = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| "system wall clock is before Unix epoch".to_string())?;
            i64::try_from(dur.as_millis())
                .map_err(|_| "system wall clock overflows i64 milliseconds".to_string())?
        }
    };
    if ms < 1_000 {
        return Err(format!(
            "invalid timestamp --now-ms ({ms}): must be >= 1000 (>= 1 Unix second)"
        ));
    }
    Ok(ms / 1_000)
}

fn read_bounded_utf8(path: &Path, max_bytes: usize) -> Result<String, String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("failed to inspect input file {}: {e}", path.display()))?;
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "input file {} ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
            path.display(),
            meta.len()
        ));
    }
    fs::read_to_string(path)
        .map_err(|e| format!("failed to read input file {}: {e}", path.display()))
}

fn write_dsse_doc(path: &Path, doc: &DsseDoc) -> Result<(), String> {
    let mut json = serde_json::to_vec_pretty(doc)
        .map_err(|e| format!("failed to serialize DSSE JSON: {e}"))?;
    json.push(b'\n');
    io::atomic_write_public_file(path, &json)
}
