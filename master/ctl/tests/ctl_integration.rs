use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer, SigningKey};
use uuid::Uuid;
use xdr_appsec_engine::{AppSecPolicy, CompiledAppPolicy, MAX_BLOCKED_CLIENT_CIDRS};
use xdr_ctl::{
    CommandSignRequest, KeyRole, KeygenRequest, PolicyKind, PolicySignRequest, PolicyVerifyRequest,
    RootCosignRequest, RootInitRequest, RootRecoverRequest, TrustRotateRequest, command_sign,
    keygen, policy_sign, policy_verify, root_cosign, root_init, root_recover, run_cli,
    trust_rotate,
};
use xdr_lsm_policy::{LsmPolicy, compiler as lsm_compiler};
use xdr_netsec_engine::{CompiledNetSecPolicy, NetSecPolicy};
use xdr_proto::dsse::{
    self, DsseDoc, DsseSigDoc, PAYLOAD_TYPE_OPENC2_COMMAND, PAYLOAD_TYPE_POLICY_BUNDLE,
    PAYLOAD_TYPE_TRUST_ROTATION,
};
use xdr_proto::trust::{
    POLICY_KIND_AGENT_CONFIG, POLICY_KIND_APP, POLICY_KIND_LSM, POLICY_KIND_NETWORK,
    PolicyBundlePayload, PolicyScopeContext, TrustRole, TrustRotationMode, TrustRotationPayload,
    TrustState, seal_policy_bundle, seal_trust_rotation,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("xdr-ctl-test-{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn gen_key(dir: &TestDir, role: KeyRole, stem: &str) -> (PathBuf, PathBuf, String) {
    let priv_path = dir.join(&format!("{stem}.priv.json"));
    let pub_path = dir.join(&format!("{stem}.pub"));
    let res = keygen(&KeygenRequest {
        role,
        out_priv: priv_path.clone(),
        out_pub: pub_path.clone(),
    })
    .expect("keygen");
    (priv_path, pub_path, res.pubkey_hex)
}

fn load_trust_state(path: &Path) -> TrustState {
    let raw = fs::read_to_string(path).expect("read trust-state.json");
    let st: TrustState = serde_json::from_str(&raw).expect("parse TrustState");
    st.validate().expect("validate TrustState");
    st
}

fn load_dsse_doc(path: &Path) -> DsseDoc {
    let raw = fs::read_to_string(path).expect("read dsse doc");
    DsseDoc::from_json_str(&raw).expect("parse DsseDoc")
}

#[test]
fn keygen_enforces_0600_refuses_overwrite_and_symlinks_and_never_prints_secret() {
    let dir = TestDir::new("keygen");
    let priv_path = dir.join("cmd.priv.json");
    let pub_path = dir.join("cmd.pub");

    // Invoke real CLI binary to also verify stdout/stderr contain zero secret material.
    let bin = env!("CARGO_BIN_EXE_xdr-ctl");
    let output = Command::new(bin)
        .args([
            "keygen",
            "--role",
            "command",
            "--out-priv",
            priv_path.to_str().unwrap(),
            "--out-pub",
            pub_path.to_str().unwrap(),
        ])
        .output()
        .expect("run xdr-ctl keygen");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    let summary: serde_json::Value = serde_json::from_str(&stdout).expect("json summary");
    assert_eq!(summary["role"], "command");
    assert_eq!(summary["pubkey_hex"].as_str().unwrap().len(), 64);
    assert_eq!(summary["key_id"].as_str().unwrap().len(), 64);
    assert!(summary.get("privkey_hex").is_none());

    // Private key file contains valid secret hex, and that secret hex NEVER appeared on stdout/stderr.
    let priv_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&priv_path).unwrap()).unwrap();
    let priv_hex = priv_json["privkey_hex"].as_str().unwrap();
    assert_eq!(priv_hex.len(), 64);
    assert!(!stdout.contains(priv_hex));
    assert!(!stderr.contains(priv_hex));

    // Verify Unix mode 0600 on private key and 0644 on public key.
    #[cfg(unix)]
    {
        let priv_mode = fs::metadata(&priv_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(priv_mode, 0o600, "private key must be 0600");
        let pub_mode = fs::metadata(&pub_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(pub_mode, 0o644, "public key must be 0644");
    }

    // Overwriting existing private key MUST fail (create_new).
    let retry = keygen(&KeygenRequest {
        role: KeyRole::Command,
        out_priv: priv_path.clone(),
        out_pub: dir.join("cmd2.pub"),
    });
    assert!(
        retry.is_err(),
        "keygen must refuse overwriting existing privkey"
    );
    assert!(!dir.join("cmd2.pub").exists());

    // Dangling symlink at --out-priv MUST be refused.
    #[cfg(unix)]
    {
        let target = dir.join("nonexistent-target.priv");
        let link = dir.join("dangling-link.priv");
        std::os::unix::fs::symlink(&target, &link).expect("create dangling symlink");
        let sym_res = keygen(&KeygenRequest {
            role: KeyRole::Root,
            out_priv: link,
            out_pub: dir.join("sym.pub"),
        });
        assert!(sym_res.is_err(), "keygen must refuse symlink destination");
        assert!(!target.exists(), "symlink target must never be created");
    }
}

#[test]
fn root_init_validates_quorum_weak_keys_duplicates_and_emits_loadable_trust_state() {
    let dir = TestDir::new("root-init");
    let (_, r1_pub, r1_hex) = gen_key(&dir, KeyRole::Root, "r1");
    let (_, r2_pub, _) = gen_key(&dir, KeyRole::Root, "r2");
    let (_, r3_pub, _) = gen_key(&dir, KeyRole::Root, "r3");
    let (_, cmd_pub, _) = gen_key(&dir, KeyRole::Command, "cmd");
    let (pol_priv, _, _) = gen_key(&dir, KeyRole::Policy, "pol");
    let (_, rel_pub, _) = gen_key(&dir, KeyRole::Release, "rel");

    // Verify JSON key descriptor file with `pubkey_hex` is also accepted seamlessly.
    let pol_json_pub = dir.join("pol.pub.json");
    let pol_priv_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&pol_priv).unwrap()).unwrap();
    fs::write(
        &pol_json_pub,
        serde_json::json!({ "pubkey_hex": pol_priv_val["pubkey_hex"] }).to_string(),
    )
    .unwrap();

    let trust_out = dir.join("trust-state.json");
    let res = root_init(&RootInitRequest {
        threshold: 2,
        root_pubs: vec![r1_pub.clone(), r2_pub.clone(), r3_pub.clone()],
        command_pub: cmd_pub.clone(),
        policy_pub: pol_json_pub.clone(),
        release_pub: rel_pub.clone(),
        epoch: 1,
        min_valid_epoch: None,
        root_version: 1,
        out: trust_out.clone(),
    })
    .expect("root-init");
    assert_eq!(res.threshold, 2);
    assert_eq!(res.root_count, 3);
    assert_eq!(res.root_version, 1);

    let st = load_trust_state(&trust_out);
    assert_eq!(st.root_version(), 1);
    assert_eq!(st.root.as_ref().unwrap().threshold, 2);
    assert_eq!(st.root.as_ref().unwrap().root_pubkeys.len(), 3);
    assert_eq!(
        dsse::encode_hex(&st.root.as_ref().unwrap().root_pubkeys[0]),
        r1_hex
    );
    assert!(st.command_signer.is_some());
    assert!(st.policy_signer.is_some());
    assert!(st.release_signer.is_some());

    #[cfg(unix)]
    {
        let mode = fs::metadata(&trust_out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }

    // Reject duplicate root keys.
    assert!(
        root_init(&RootInitRequest {
            threshold: 2,
            root_pubs: vec![r1_pub.clone(), r1_pub.clone()],
            command_pub: cmd_pub.clone(),
            policy_pub: pol_json_pub.clone(),
            release_pub: rel_pub.clone(),
            epoch: 1,
            min_valid_epoch: None,
            root_version: 1,
            out: dir.join("dup.json"),
        })
        .is_err()
    );

    // Reject threshold > root count and threshold == 0.
    for bad_threshold in [0u32, 4u32] {
        assert!(
            root_init(&RootInitRequest {
                threshold: bad_threshold,
                root_pubs: vec![r1_pub.clone(), r2_pub.clone(), r3_pub.clone()],
                command_pub: cmd_pub.clone(),
                policy_pub: pol_json_pub.clone(),
                release_pub: rel_pub.clone(),
                epoch: 1,
                min_valid_epoch: None,
                root_version: 1,
                out: dir.join("bad-thresh.json"),
            })
            .is_err()
        );
    }

    // Reject weak / small-order Ed25519 public key (all-zero order-4 point).
    let weak_pub = dir.join("weak.pub");
    fs::write(&weak_pub, format!("{}\n", "00".repeat(32))).unwrap();
    assert!(
        root_init(&RootInitRequest {
            threshold: 1,
            root_pubs: vec![weak_pub],
            command_pub: cmd_pub.clone(),
            policy_pub: pol_json_pub.clone(),
            release_pub: rel_pub.clone(),
            epoch: 1,
            min_valid_epoch: None,
            root_version: 1,
            out: dir.join("weak-out.json"),
        })
        .is_err()
    );

    // Reject > 16 root public keys.
    let mut seventeen_roots = Vec::new();
    for i in 0..17 {
        let (_, p, _) = gen_key(&dir, KeyRole::Root, &format!("extra-r-{i}"));
        seventeen_roots.push(p);
    }
    assert!(
        root_init(&RootInitRequest {
            threshold: 1,
            root_pubs: seventeen_roots,
            command_pub: cmd_pub,
            policy_pub: pol_json_pub,
            release_pub: rel_pub,
            epoch: 1,
            min_valid_epoch: None,
            root_version: 1,
            out: dir.join("too-many-roots.json"),
        })
        .is_err()
    );
}

#[test]
fn policy_verify_and_sign_cover_all_three_planes_and_reject_unsafe_or_drifted_policies() {
    let dir = TestDir::new("policies");
    let (_, r1_pub, _) = gen_key(&dir, KeyRole::Root, "r1");
    let (_, cmd_pub, _) = gen_key(&dir, KeyRole::Command, "cmd");
    let (pol_priv, pol_pub, _) = gen_key(&dir, KeyRole::Policy, "pol");
    let (_, rel_pub, _) = gen_key(&dir, KeyRole::Release, "rel");

    let trust_path = dir.join("trust-state.json");
    root_init(&RootInitRequest {
        threshold: 1,
        root_pubs: vec![r1_pub],
        command_pub: cmd_pub,
        policy_pub: pol_pub,
        release_pub: rel_pub,
        epoch: 1,
        min_valid_epoch: None,
        root_version: 1,
        out: trust_path.clone(),
    })
    .unwrap();
    let trust = load_trust_state(&trust_path);

    // --- 1. LSM valid policy ---
    let valid_lsm_path = dir.join("lsm-valid.json");
    fs::write(
        &valid_lsm_path,
        r#"{
            "version": 10,
            "mode": "enforcing",
            "rules": [{
                "id": "block-shadow-read-in-container",
                "hook": "file_open",
                "selectors": [{
                    "matchPaths": { "operator": "in", "values": ["/etc/shadow"], "operations": ["read"] },
                    "matchProcess": { "inContainer": true }
                }],
                "action": { "kind": "override" }
            }]
        }"#,
    )
    .unwrap();

    let v_lsm = policy_verify(&PolicyVerifyRequest {
        kind: PolicyKind::Lsm,
        input: valid_lsm_path.clone(),
        protected_exes: vec![],
    })
    .expect("valid lsm policy must verify");
    assert_eq!(v_lsm.policy_kind, POLICY_KIND_LSM);
    assert_eq!(v_lsm.policy_version, 10);

    // Outer/inner version mismatch MUST be rejected.
    assert!(
        policy_sign(&PolicySignRequest {
            kind: PolicyKind::Lsm,
            input: valid_lsm_path.clone(),
            version: 11,
            epoch: 1,
            key: pol_priv.clone(),
            scope_service: None,
            scope_group: None,
            scope_agent: None,
            protected_exes: vec![],
            out: dir.join("lsm-mismatch.dsse.json"),
        })
        .is_err()
    );

    let lsm_dsse_path = dir.join("lsm.dsse.json");
    policy_sign(&PolicySignRequest {
        kind: PolicyKind::Lsm,
        input: valid_lsm_path,
        version: 10,
        epoch: 1,
        key: pol_priv.clone(),
        scope_service: None,
        scope_group: None,
        scope_agent: None,
        protected_exes: vec![],
        out: lsm_dsse_path.clone(),
    })
    .expect("sign valid lsm policy");

    let lsm_doc = load_dsse_doc(&lsm_dsse_path);
    assert_eq!(lsm_doc.payload_type, PAYLOAD_TYPE_POLICY_BUNDLE);
    let opened_lsm = trust
        .verify_policy_bundle(&lsm_doc.to_pb().unwrap(), "agent-1", POLICY_KIND_LSM)
        .expect("TrustState verifies signed LSM bundle");
    assert_eq!(opened_lsm.policy_version, 10);
    assert_eq!(opened_lsm.scope, "fleet");
    let reparsed_lsm: LsmPolicy = serde_json::from_str(&opened_lsm.raw_policy).unwrap();
    lsm_compiler::compile_with_protected_exes(&reparsed_lsm, xdr_ctl::DEFAULT_PROTECTED_EXES)
        .unwrap();

    // --- 1b. LSM self-locking policies MUST be rejected by BOTH policy-verify and policy-sign ---
    // Blocking standard host-agent binary `/usr/local/bin/xdr-agent`.
    let self_lock_agent = dir.join("lsm-lock-agent.json");
    fs::write(
        &self_lock_agent,
        r#"{
            "version": 1,
            "mode": "enforcing",
            "rules": [{
                "id": "lock-agent",
                "hook": "process_exec",
                "selectors": [{
                    "matchBinaries": { "operator": "in", "values": ["/usr/local/bin/xdr-agent"] }
                }],
                "action": { "kind": "override" }
            }]
        }"#,
    )
    .unwrap();
    assert!(
        policy_verify(&PolicyVerifyRequest {
            kind: PolicyKind::Lsm,
            input: self_lock_agent.clone(),
            protected_exes: vec![],
        })
        .is_err(),
        "blocking /usr/local/bin/xdr-agent must be rejected"
    );
    assert!(
        policy_sign(&PolicySignRequest {
            kind: PolicyKind::Lsm,
            input: self_lock_agent,
            version: 1,
            epoch: 1,
            key: pol_priv.clone(),
            scope_service: None,
            scope_group: None,
            scope_agent: None,
            protected_exes: vec![],
            out: dir.join("should-not-exist-lsm.dsse.json"),
        })
        .is_err()
    );
    assert!(!dir.join("should-not-exist-lsm.dsse.json").exists());

    // Blocking custom `--protected-exe` path.
    let self_lock_custom = dir.join("lsm-lock-custom.json");
    fs::write(
        &self_lock_custom,
        r#"{
            "version": 1,
            "mode": "enforcing",
            "rules": [{
                "id": "lock-custom-agent",
                "hook": "process_exec",
                "selectors": [{
                    "matchBinaries": { "operator": "in", "values": ["/srv/custom/xdr-agent"] }
                }],
                "action": { "kind": "override" }
            }]
        }"#,
    )
    .unwrap();
    assert!(
        policy_verify(&PolicyVerifyRequest {
            kind: PolicyKind::Lsm,
            input: self_lock_custom,
            protected_exes: vec!["/srv/custom/xdr-agent".to_string()],
        })
        .is_err()
    );

    // Unscoped global root read deny.
    let unscoped_deny = dir.join("lsm-unscoped-deny.json");
    fs::write(
        &unscoped_deny,
        r#"{
            "version": 1,
            "mode": "enforcing",
            "rules": [{
                "id": "deny-everything",
                "hook": "file_open",
                "selectors": [{
                    "matchPaths": { "operator": "prefix", "values": ["/"] }
                }],
                "action": { "kind": "override" }
            }]
        }"#,
    )
    .unwrap();
    assert!(
        policy_verify(&PolicyVerifyRequest {
            kind: PolicyKind::Lsm,
            input: unscoped_deny,
            protected_exes: vec![],
        })
        .is_err()
    );

    // --- 2. AppSec valid policy + regex bomb rejection ---
    let valid_app_path = dir.join("app-valid.json");
    fs::write(
        &valid_app_path,
        r#"{
            "version": 4,
            "mode": "compatible",
            "virtual_patches": [{
                "id": "vp-log4shell",
                "ioa_id": "IOA-APP-VP-01",
                "enabled": true,
                "targets": ["header", "query"],
                "literals": ["${jndi:"],
                "dfa_pattern": "\\$\\{jndi:(ldap|rmi|dns)://",
                "block_in_compatible": true,
                "http_status": 403
            }]
        }"#,
    )
    .unwrap();

    let app_dsse_path = dir.join("app.dsse.json");
    policy_sign(&PolicySignRequest {
        kind: PolicyKind::App,
        input: valid_app_path,
        version: 4,
        epoch: 1,
        key: pol_priv.clone(),
        scope_service: None,
        scope_group: None,
        scope_agent: Some("rasp-node-7".to_string()),
        protected_exes: vec![],
        out: app_dsse_path.clone(),
    })
    .expect("sign valid app policy");

    let app_pb = load_dsse_doc(&app_dsse_path).to_pb().unwrap();
    let opened_app = trust
        .verify_policy_bundle(&app_pb, "rasp-node-7", POLICY_KIND_APP)
        .expect("TrustState verifies signed app policy for matching agent");
    assert_eq!(opened_app.policy_version, 4);
    assert!(
        trust
            .verify_policy_bundle(&app_pb, "other-agent", POLICY_KIND_APP)
            .is_err(),
        "agent-scoped bundle must fail for different agent"
    );
    let reparsed_app = AppSecPolicy::from_json_str(&opened_app.raw_policy).unwrap();
    CompiledAppPolicy::compile(reparsed_app).unwrap();

    // AppSec regex DFA bomb MUST be rejected!
    let app_bomb_path = dir.join("app-bomb.json");
    fs::write(
        &app_bomb_path,
        r#"{
            "version": 1,
            "mode": "compatible",
            "virtual_patches": [{
                "id": "vp-dfa-bomb",
                "enabled": true,
                "targets": ["query"],
                "dfa_pattern": "[01]*1[01]{22}"
            }]
        }"#,
    )
    .unwrap();
    assert!(
        policy_verify(&PolicyVerifyRequest {
            kind: PolicyKind::App,
            input: app_bomb_path.clone(),
            protected_exes: vec![],
        })
        .is_err(),
        "DFA-exploding regex must be rejected"
    );
    assert!(
        policy_sign(&PolicySignRequest {
            kind: PolicyKind::App,
            input: app_bomb_path,
            version: 1,
            epoch: 1,
            key: pol_priv.clone(),
            scope_service: None,
            scope_group: None,
            scope_agent: None,
            protected_exes: vec![],
            out: dir.join("bomb.dsse.json"),
        })
        .is_err()
    );

    // --- 3. NetSec valid policy + invalid policy rejection ---
    let valid_net_path = dir.join("net-valid.json");
    fs::write(
        &valid_net_path,
        r#"{
            "policy_version": 7,
            "mode": "alerting",
            "hypervision_allowlist_cidrs": ["10.0.0.0/8"],
            "rules": [{
                "id": "dpi.http.shell",
                "title": "Suspicious CGI shell",
                "ioa_id": "IOA-NET-HTTP-01",
                "severity": 5,
                "protocol": "http",
                "anchors": ["/cgi-bin/"],
                "regex": "/cgi-bin/[a-z0-9_]+\\.sh",
                "field_predicates": [],
                "bytecode": []
            }]
        }"#,
    )
    .unwrap();

    let net_dsse_path = dir.join("net.dsse.json");
    policy_sign(&PolicySignRequest {
        kind: PolicyKind::Network,
        input: valid_net_path,
        version: 7,
        epoch: 1,
        key: pol_priv.clone(),
        scope_service: None,
        scope_group: None,
        scope_agent: None,
        protected_exes: vec![],
        out: net_dsse_path.clone(),
    })
    .expect("sign valid netsec policy");

    let net_pb = load_dsse_doc(&net_dsse_path).to_pb().unwrap();
    let opened_net = trust
        .verify_policy_bundle(&net_pb, "ndr-sensor-1", POLICY_KIND_NETWORK)
        .expect("TrustState verifies signed network policy");
    assert_eq!(opened_net.policy_version, 7);
    assert_eq!(opened_net.scope, "fleet");
    let reparsed_net = NetSecPolicy::from_json_strict(&opened_net.raw_policy).unwrap();
    CompiledNetSecPolicy::compile(reparsed_net).unwrap();

    // Invalid NetSec policy (unknown field / invalid budget / invalid CIDR).
    let bad_net_path = dir.join("net-invalid.json");
    fs::write(
        &bad_net_path,
        r#"{
            "policy_version": 1,
            "max_sessions": 0
        }"#,
    )
    .unwrap();
    assert!(
        policy_verify(&PolicyVerifyRequest {
            kind: PolicyKind::Network,
            input: bad_net_path,
            protected_exes: vec![],
        })
        .is_err()
    );

    let bad_net_unknown = dir.join("net-unknown.json");
    fs::write(
        &bad_net_unknown,
        r#"{ "policy_version": 1, "not_a_real_field": true }"#,
    )
    .unwrap();
    assert!(
        policy_verify(&PolicyVerifyRequest {
            kind: PolicyKind::Network,
            input: bad_net_unknown,
            protected_exes: vec![],
        })
        .is_err()
    );
}

#[test]
fn command_sign_enforces_ttl_and_safety_and_verifies_with_trust_state() {
    let dir = TestDir::new("command-sign");
    let (_, r1_pub, _) = gen_key(&dir, KeyRole::Root, "r1");
    let (cmd_priv, cmd_pub, _) = gen_key(&dir, KeyRole::Command, "cmd");
    let (_, pol_pub, _) = gen_key(&dir, KeyRole::Policy, "pol");
    let (_, rel_pub, _) = gen_key(&dir, KeyRole::Release, "rel");

    let trust_path = dir.join("trust-state.json");
    root_init(&RootInitRequest {
        threshold: 1,
        root_pubs: vec![r1_pub],
        command_pub: cmd_pub,
        policy_pub: pol_pub,
        release_pub: rel_pub,
        epoch: 1,
        min_valid_epoch: None,
        root_version: 1,
        out: trust_path.clone(),
    })
    .unwrap();
    let trust = load_trust_state(&trust_path);

    let now_unix = 1_700_000_000i64;
    let now_ms = now_unix * 1_000;

    // Safe OpenC2 command template (omitting issued_unix/expires_unix/key_epoch/target_agent_id).
    let kill_cmd_id = "00000000-0000-4000-8000-000000000601";
    let safe_cmd_path = dir.join("kill-proc.json");
    fs::write(
        &safe_cmd_path,
        format!(
            r#"{{
            "command_id": "{kill_cmd_id}",
            "action": "stop",
            "target": {{
                "process": {{
                    "pid": 4242,
                    "xdr_process_guid": "host1-boot1-4242-999"
                }}
            }}
        }}"#
        ),
    )
    .unwrap();

    // Missing target_agent_id (not in JSON and no --agent-id) MUST fail.
    assert!(
        command_sign(&CommandSignRequest {
            input: safe_cmd_path.clone(),
            epoch: 1,
            ttl_secs: 600,
            key: cmd_priv.clone(),
            agent_id: None,
            now_ms: Some(now_ms),
            allow_long_ttl: false,
            out: dir.join("no-agent.dsse.json"),
        })
        .is_err()
    );

    // ttl_secs > 86_400 without --allow-long-ttl MUST fail.
    assert!(
        command_sign(&CommandSignRequest {
            input: safe_cmd_path.clone(),
            epoch: 1,
            ttl_secs: 86_401,
            key: cmd_priv.clone(),
            agent_id: Some("agent-1".to_string()),
            now_ms: Some(now_ms),
            allow_long_ttl: false,
            out: dir.join("long-ttl.dsse.json"),
        })
        .is_err()
    );

    // ttl_secs == 0 MUST fail even with --allow-long-ttl.
    assert!(
        command_sign(&CommandSignRequest {
            input: safe_cmd_path.clone(),
            epoch: 1,
            ttl_secs: 0,
            key: cmd_priv.clone(),
            agent_id: Some("agent-1".to_string()),
            now_ms: Some(now_ms),
            allow_long_ttl: true,
            out: dir.join("zero-ttl.dsse.json"),
        })
        .is_err()
    );

    // Valid command signs cleanly and opens via TrustState::open_openc2_command.
    let cmd_out = dir.join("kill-proc.dsse.json");
    let res = command_sign(&CommandSignRequest {
        input: safe_cmd_path.clone(),
        epoch: 1,
        ttl_secs: 3_600,
        key: cmd_priv.clone(),
        agent_id: Some("agent-1".to_string()),
        now_ms: Some(now_ms),
        allow_long_ttl: false,
        out: cmd_out.clone(),
    })
    .expect("sign valid command");
    assert_eq!(res.command_id, kill_cmd_id);
    assert_eq!(res.target_agent_id, "agent-1");
    assert_eq!(res.issued_unix, now_unix);
    assert_eq!(res.expires_unix, now_unix + 3_600);

    let cmd_doc = load_dsse_doc(&cmd_out);
    assert_eq!(cmd_doc.payload_type, PAYLOAD_TYPE_OPENC2_COMMAND);
    let opened = trust
        .open_openc2_command(&cmd_doc.to_pb().unwrap(), "agent-1", now_unix + 10)
        .expect("TrustState opens signed OpenC2 command");
    assert_eq!(opened.command.id, kill_cmd_id);
    assert_eq!(opened.command.pid, 4242);
    assert_eq!(opened.command.process_guid, "host1-boot1-4242-999");

    // Omitting `command_id` MUST mint a canonical lowercase non-nil UUID v4 (no "cmd-" prefix).
    let auto_id_in = dir.join("auto-id.json");
    fs::write(
        &auto_id_in,
        r#"{
            "action": "contain",
            "target": { "xdr_workload": { "isolated": true } }
        }"#,
    )
    .unwrap();
    let auto_id_out = dir.join("auto-id.dsse.json");
    let auto_res = command_sign(&CommandSignRequest {
        input: auto_id_in,
        epoch: 1,
        ttl_secs: 600,
        key: cmd_priv.clone(),
        agent_id: Some("agent-1".to_string()),
        now_ms: Some(now_ms),
        allow_long_ttl: false,
        out: auto_id_out.clone(),
    })
    .expect("omitted command_id must default to canonical UUID v4");
    assert!(
        xdr_proto::is_canonical_non_nil_uuid(&auto_res.command_id),
        "default command_id must be canonical lowercase non-nil UUID, got {:?}",
        auto_res.command_id
    );
    let auto_opened = trust
        .open_openc2_command(
            &load_dsse_doc(&auto_id_out).to_pb().unwrap(),
            "agent-1",
            now_unix + 10,
        )
        .expect("auto-minted command_id must verify through TrustState");
    assert_eq!(auto_opened.command.id, auto_res.command_id);

    // Explicit non-UUID, prefixed, uppercase, or nil UUID `command_id` MUST be rejected BEFORE signing.
    for bad_cid in [
        "cmd-manual-1",
        "cmd-550e8400-e29b-41d4-a716-446655440000",
        "550E8400-E29B-41D4-A716-446655440000",
        "00000000-0000-0000-0000-000000000000",
    ] {
        let bad_cid_in = dir.join("bad-cid.json");
        fs::write(
            &bad_cid_in,
            serde_json::json!({
                "command_id": bad_cid,
                "target_agent_id": "agent-1",
                "action": "contain",
                "target": { "xdr_workload": { "isolated": true } }
            })
            .to_string(),
        )
        .unwrap();
        assert!(
            command_sign(&CommandSignRequest {
                input: bad_cid_in,
                epoch: 1,
                ttl_secs: 600,
                key: cmd_priv.clone(),
                agent_id: None,
                now_ms: Some(now_ms),
                allow_long_ttl: false,
                out: dir.join("bad-cid.dsse.json"),
            })
            .is_err(),
            "command_sign must reject invalid command_id {bad_cid:?}"
        );
    }

    // Wrong target agent is rejected by TrustState.
    assert!(
        trust
            .open_openc2_command(&cmd_doc.to_pb().unwrap(), "agent-2", now_unix + 10)
            .is_err()
    );

    // Unsafe OpenC2 commands MUST be refused BEFORE signing:
    // (a) stop/process missing xdr_process_guid
    let unsafe_kill = dir.join("unsafe-kill.json");
    fs::write(
        &unsafe_kill,
        r#"{
            "command_id": "00000000-0000-4000-8000-000000000602",
            "target_agent_id": "agent-1",
            "action": "stop",
            "target": { "process": { "pid": 4242 } }
        }"#,
    )
    .unwrap();
    assert!(
        command_sign(&CommandSignRequest {
            input: unsafe_kill,
            epoch: 1,
            ttl_secs: 600,
            key: cmd_priv.clone(),
            agent_id: None,
            now_ms: Some(now_ms),
            allow_long_ttl: false,
            out: dir.join("unsafe-kill.dsse.json"),
        })
        .is_err()
    );

    // (b) contain/device missing xdr_allow_endpoints
    let unsafe_isolate = dir.join("unsafe-isolate.json");
    fs::write(
        &unsafe_isolate,
        r#"{
            "command_id": "00000000-0000-4000-8000-000000000603",
            "target_agent_id": "agent-1",
            "action": "contain",
            "target": { "device": { "xdr_allow_endpoints": [] } }
        }"#,
    )
    .unwrap();
    assert!(
        command_sign(&CommandSignRequest {
            input: unsafe_isolate,
            epoch: 1,
            ttl_secs: 600,
            key: cmd_priv.clone(),
            agent_id: None,
            now_ms: Some(now_ms),
            allow_long_ttl: false,
            out: dir.join("unsafe-isolate.dsse.json"),
        })
        .is_err()
    );

    // With --allow-long-ttl, signing succeeds (for explicit override/negative-test vector generation).
    let long_out = dir.join("allowed-long.dsse.json");
    let long_res = command_sign(&CommandSignRequest {
        input: safe_cmd_path,
        epoch: 1,
        ttl_secs: 100_000,
        key: cmd_priv,
        agent_id: Some("agent-1".to_string()),
        now_ms: Some(now_ms),
        allow_long_ttl: true,
        out: long_out,
    })
    .expect("--allow-long-ttl allows signing TTL > 24h");
    assert_eq!(long_res.expires_unix - long_res.issued_unix, 100_000);
}

#[test]
fn trust_rotate_dual_signed_bundle_applies_cleanly_to_trust_state() {
    let dir = TestDir::new("trust-rotate");
    let (_, r1_pub, _) = gen_key(&dir, KeyRole::Root, "r1");
    let (cmd_old_priv, cmd_old_pub, _) = gen_key(&dir, KeyRole::Command, "cmd-old");
    let (cmd_new_priv, cmd_new_pub, _) = gen_key(&dir, KeyRole::Command, "cmd-new");
    let (pol_old_priv, pol_old_pub, _) = gen_key(&dir, KeyRole::Policy, "pol-old");
    let (pol_new_priv, pol_new_pub, _) = gen_key(&dir, KeyRole::Policy, "pol-new");
    let (_, rel_pub, _) = gen_key(&dir, KeyRole::Release, "rel");

    let trust_path = dir.join("trust-state.json");
    root_init(&RootInitRequest {
        threshold: 1,
        root_pubs: vec![r1_pub],
        command_pub: cmd_old_pub,
        policy_pub: pol_old_pub,
        release_pub: rel_pub,
        epoch: 1,
        min_valid_epoch: None,
        root_version: 1,
        out: trust_path.clone(),
    })
    .unwrap();
    let mut trust = load_trust_state(&trust_path);

    let now_unix = 1_700_000_000i64;
    let now_ms = now_unix * 1_000;

    // Mismatched --new-pub and --new-key MUST be rejected.
    assert!(
        trust_rotate(&TrustRotateRequest {
            role: TrustRole::Command,
            new_pub: pol_new_pub.clone(),
            new_epoch: 2,
            min_valid_epoch: 2,
            old_key: Some(cmd_old_priv.clone()),
            new_key: cmd_new_priv.clone(),
            root_key: None,
            scope_agent: None,
            ttl_secs: 3_600,
            now_ms: Some(now_ms),
            out: dir.join("bad-rot.dsse.json"),
        })
        .is_err()
    );

    // Rotate command role from epoch 1 -> epoch 2.
    let cmd_rot_out = dir.join("rot-cmd.dsse.json");
    let rot_res = trust_rotate(&TrustRotateRequest {
        role: TrustRole::Command,
        new_pub: cmd_new_pub,
        new_epoch: 2,
        min_valid_epoch: 2,
        old_key: Some(cmd_old_priv),
        new_key: cmd_new_priv,
        root_key: None,
        scope_agent: None,
        ttl_secs: 3_600,
        now_ms: Some(now_ms),
        out: cmd_rot_out.clone(),
    })
    .expect("trust-rotate command");
    assert_eq!(rot_res.signature_count, 2);

    let rot_pb = load_dsse_doc(&cmd_rot_out).to_pb().unwrap();
    let summary = trust
        .apply_rotation(&rot_pb, "agent-1", now_unix + 5)
        .expect("TrustState applies command rotation");
    assert_eq!(summary.mode, TrustRotationMode::OnlineRotate);
    assert_eq!(summary.command_key_epoch, 2);

    // Rotate policy role from epoch 1 -> epoch 2 and verify old policy epoch is revoked.
    let pol_rot_out = dir.join("rot-pol.dsse.json");
    trust_rotate(&TrustRotateRequest {
        role: TrustRole::Policy,
        new_pub: pol_new_pub,
        new_epoch: 2,
        min_valid_epoch: 2,
        old_key: Some(pol_old_priv),
        new_key: pol_new_priv.clone(),
        root_key: None,
        scope_agent: None,
        ttl_secs: 3_600,
        now_ms: Some(now_ms),
        out: pol_rot_out.clone(),
    })
    .expect("trust-rotate policy");

    let pol_rot_pb = load_dsse_doc(&pol_rot_out).to_pb().unwrap();
    trust
        .apply_rotation(&pol_rot_pb, "agent-1", now_unix + 5)
        .expect("TrustState applies policy rotation");
    assert_eq!(trust.policy_signer.as_ref().unwrap().key_epoch, 2);
    assert_eq!(trust.policy_signer.as_ref().unwrap().min_valid_key_epoch, 2);

    // Verify new policy key at epoch 2 works.
    let net_path = dir.join("net.json");
    fs::write(&net_path, r#"{ "policy_version": 2, "mode": "alerting" }"#).unwrap();
    let net_dsse = dir.join("net-v2.dsse.json");
    policy_sign(&PolicySignRequest {
        kind: PolicyKind::Network,
        input: net_path,
        version: 2,
        epoch: 2,
        key: pol_new_priv,
        scope_service: None,
        scope_group: None,
        scope_agent: None,
        protected_exes: vec![],
        out: net_dsse.clone(),
    })
    .unwrap();
    trust
        .verify_policy_bundle(
            &load_dsse_doc(&net_dsse).to_pb().unwrap(),
            "agent-1",
            POLICY_KIND_NETWORK,
        )
        .expect("rotated policy signer verifies epoch-2 bundle");
}

#[test]
fn root_recover_and_cosign_defeat_u64_max_hostage_and_support_root_set_replacement() {
    let dir = TestDir::new("root-recover");
    let (r1_priv, r1_pub, _) = gen_key(&dir, KeyRole::Root, "old-r1");
    let (r2_priv, r2_pub, _) = gen_key(&dir, KeyRole::Root, "old-r2");
    let (_, r3_pub, _) = gen_key(&dir, KeyRole::Root, "old-r3");
    let (cmd_orig_priv, cmd_orig_pub, _) = gen_key(&dir, KeyRole::Command, "cmd-orig");
    let (cmd_attacker_priv, cmd_attacker_pub, _) = gen_key(&dir, KeyRole::Command, "cmd-attacker");
    let (cmd_fresh_priv, cmd_fresh_pub, _) = gen_key(&dir, KeyRole::Command, "cmd-fresh");
    let (_, pol_pub, _) = gen_key(&dir, KeyRole::Policy, "pol");
    let (_, rel_pub, _) = gen_key(&dir, KeyRole::Release, "rel");

    let trust_path = dir.join("trust-state.json");
    root_init(&RootInitRequest {
        threshold: 2,
        root_pubs: vec![r1_pub, r2_pub, r3_pub],
        command_pub: cmd_orig_pub,
        policy_pub: pol_pub,
        release_pub: rel_pub,
        epoch: 1,
        min_valid_epoch: None,
        root_version: 1,
        out: trust_path.clone(),
    })
    .unwrap();
    let mut trust = load_trust_state(&trust_path);

    let now_unix = 1_700_000_000i64;
    let now_ms = now_unix * 1_000;

    // 1. Simulate attacker compromising online command key and locking key_epoch = u64::MAX.
    let hijack_out = dir.join("hijack.dsse.json");
    trust_rotate(&TrustRotateRequest {
        role: TrustRole::Command,
        new_pub: cmd_attacker_pub,
        new_epoch: u64::MAX,
        min_valid_epoch: u64::MAX,
        old_key: Some(cmd_orig_priv),
        new_key: cmd_attacker_priv,
        root_key: None,
        scope_agent: None,
        ttl_secs: 3_600,
        now_ms: Some(now_ms),
        out: hijack_out.clone(),
    })
    .unwrap();
    trust
        .apply_rotation(
            &load_dsse_doc(&hijack_out).to_pb().unwrap(),
            "agent-1",
            now_unix,
        )
        .unwrap();
    assert_eq!(trust.command_key_epoch(), u64::MAX);

    // 2. Replace BOTH the hijacked command key AND the 2-of-3 offline root set (requiring
    //    2-of-3 old roots + 2-of-3 new roots chained via `--cosign` per R-L1 L1-MED-03).
    let (nr1_priv, nr1_pub, _) = gen_key(&dir, KeyRole::Root, "new-r1");
    let (nr2_priv, nr2_pub, _) = gen_key(&dir, KeyRole::Root, "new-r2");
    let (_, nr3_pub, _) = gen_key(&dir, KeyRole::Root, "new-r3");

    let step1_path = dir.join("rec-step1.dsse.json");
    root_recover(&RootRecoverRequest {
        new_root_version: 2,
        threshold: Some(2),
        new_root_pubs: vec![nr1_pub, nr2_pub, nr3_pub],
        new_command_pub: Some(cmd_fresh_pub),
        new_policy_pub: None,
        new_release_pub: None,
        clear_policy_signer: false,
        clear_release_signer: false,
        new_epoch: None,
        min_valid_epoch: 1,
        key: r1_priv.clone(),
        scope_agent: None,
        ttl_secs: 3 * 24 * 3_600,
        now_ms: Some(now_ms),
        out: step1_path.clone(),
    })
    .expect("custodian 1 creates recovery envelope");

    let doc1 = load_dsse_doc(&step1_path);
    assert_eq!(doc1.payload_type, PAYLOAD_TYPE_TRUST_ROTATION);
    assert_eq!(doc1.signatures.len(), 1);
    assert!(
        trust
            .apply_rotation(&doc1.to_pb().unwrap(), "agent-1", now_unix)
            .is_err(),
        "1-of-3 old root signature must not pass"
    );

    // Duplicate co-sign by r1 MUST be rejected.
    assert!(
        root_cosign(&RootCosignRequest {
            existing: step1_path.clone(),
            key: r1_priv,
            out: dir.join("dup-cosign.dsse.json"),
        })
        .is_err(),
        "duplicate signer must be rejected"
    );

    // Custodian 2 (old-r2) co-signs.
    let step2_path = dir.join("rec-step2.dsse.json");
    root_cosign(&RootCosignRequest {
        existing: step1_path,
        key: r2_priv,
        out: step2_path.clone(),
    })
    .expect("old-r2 cosign");
    let doc2 = load_dsse_doc(&step2_path);
    assert_eq!(
        doc2.payload, doc1.payload,
        "payload base64 must stay verbatim"
    );
    assert_eq!(doc2.signatures.len(), 2);
    // Still fails because next_root replacement requires 2-of-3 new root co-signatures!
    assert!(
        trust
            .apply_rotation(&doc2.to_pb().unwrap(), "agent-1", now_unix)
            .is_err(),
        "missing next_root quorum co-signatures must fail"
    );

    // New Root Custodian 1 co-signs.
    let step3_path = dir.join("rec-step3.dsse.json");
    root_cosign(&RootCosignRequest {
        existing: step2_path,
        key: nr1_priv,
        out: step3_path.clone(),
    })
    .expect("new-r1 cosign");
    let doc3 = load_dsse_doc(&step3_path);
    assert_eq!(
        doc3.payload, doc1.payload,
        "payload base64 must stay verbatim"
    );
    assert_eq!(doc3.signatures.len(), 3);
    assert!(
        trust
            .apply_rotation(&doc3.to_pb().unwrap(), "agent-1", now_unix)
            .is_err()
    );

    // New Root Custodian 2 co-signs (also verify in-place `--out == --cosign` atomic replacement!).
    let step4_path = dir.join("rec-step4.dsse.json");
    fs::copy(&step3_path, &step4_path).unwrap();
    root_cosign(&RootCosignRequest {
        existing: step4_path.clone(),
        key: nr2_priv,
        out: step4_path.clone(),
    })
    .expect("new-r2 in-place cosign");

    let doc4 = load_dsse_doc(&step4_path);
    assert_eq!(
        doc4.payload, doc1.payload,
        "payload base64 must stay verbatim"
    );
    assert_eq!(doc4.signatures.len(), 4);

    // Apply recovery to hijacked TrustState!
    let summary = trust
        .apply_rotation(&doc4.to_pb().unwrap(), "agent-1", now_unix + 60)
        .expect("TrustState accepts 4-signature root recovery");
    assert_eq!(summary.mode, TrustRotationMode::RootRecover);
    assert_eq!(summary.root_version, 2);
    assert_eq!(trust.root_version(), 2);
    assert_eq!(trust.command_key_epoch(), 1);
    assert_eq!(
        trust.command_signer.as_ref().unwrap().min_valid_key_epoch,
        1
    );

    // Confirm recovered fresh command key works immediately at epoch = 1!
    let cmd_in = dir.join("post-recover-cmd.json");
    fs::write(
        &cmd_in,
        r#"{
            "command_id": "00000000-0000-4000-8000-000000000604",
            "target_agent_id": "agent-1",
            "action": "delete",
            "target": { "xdr_agent": { "target": "agent-1" } }
        }"#,
    )
    .unwrap();
    let cmd_out = dir.join("post-recover-cmd.dsse.json");
    command_sign(&CommandSignRequest {
        input: cmd_in,
        epoch: 1,
        ttl_secs: 600,
        key: cmd_fresh_priv,
        agent_id: None,
        now_ms: Some(now_ms),
        allow_long_ttl: false,
        out: cmd_out.clone(),
    })
    .unwrap();
    trust
        .open_openc2_command(
            &load_dsse_doc(&cmd_out).to_pb().unwrap(),
            "agent-1",
            now_unix + 10,
        )
        .expect("fresh command key at epoch 1 passes after root recovery");
}

#[test]
fn cosign_preserves_verbatim_non_canonical_json_bytes_and_rejects_wrong_envelopes() {
    let dir = TestDir::new("cosign-verbatim");
    let r1 = SigningKey::from_bytes(&[11u8; 32]);
    let (r2_priv, r2_pub, _) = gen_key(&dir, KeyRole::Root, "r2");
    let (_, r3_pub, _) = gen_key(&dir, KeyRole::Root, "r3");
    let (_, fresh_cmd_pub, fresh_cmd_hex) = gen_key(&dir, KeyRole::Command, "fresh-cmd");

    let r1_pk = r1.verifying_key().to_bytes();
    let r2_pk = dsse::decode_pubkey32(&fs::read_to_string(&r2_pub).unwrap()).unwrap();
    let r3_pk = dsse::decode_pubkey32(&fs::read_to_string(&r3_pub).unwrap()).unwrap();

    let mut trust = TrustState {
        root: Some(xdr_proto::RootTrust {
            version: 1,
            threshold: 2,
            root_pubkeys: vec![r1_pk, r2_pk, r3_pk],
        }),
        command_signer: Some(xdr_proto::RoleKey {
            pubkey: dsse::decode_pubkey32(&fs::read_to_string(&fresh_cmd_pub).unwrap()).unwrap(),
            key_epoch: u64::MAX,
            min_valid_key_epoch: u64::MAX,
        }),
        policy_signer: None,
        release_signer: None,
    };

    let now_unix = 1_700_000_000i64;
    // Deliberately non-canonical whitespace, unusual field order, and extra spacing inside JSON.
    let non_canonical_payload = format!(
        "{{\n  \"expires_unix\"  :  {},   \"mode\" : \"root_recover\" ,\n  \"scope\":\"fleet\",  \"issued_unix\": {},\n  \"next_root_version\": 2,\n  \"command_signer\": {{ \"min_valid_key_epoch\": 1, \"key_epoch\": 1, \"pubkey\": \"{}\" }}\n}}",
        now_unix + 86_400,
        now_unix,
        fresh_cmd_hex
    );
    let raw_bytes = non_canonical_payload.as_bytes();
    let sig1 = r1.sign(&dsse::pae(PAYLOAD_TYPE_TRUST_ROTATION, raw_bytes));
    let original_b64 = STANDARD.encode(raw_bytes);

    // Intentionally leave keyid empty on sig1 to verify cryptographic duplicate detection too.
    let existing_doc = DsseDoc {
        payload_type: PAYLOAD_TYPE_TRUST_ROTATION.to_string(),
        payload: original_b64.clone(),
        signatures: vec![DsseSigDoc {
            keyid: String::new(),
            sig: STANDARD.encode(sig1.to_bytes()),
        }],
    };
    let existing_path = dir.join("non-canonical.dsse.json");
    fs::write(
        &existing_path,
        serde_json::to_string_pretty(&existing_doc).unwrap(),
    )
    .unwrap();

    // Co-sign with r1 raw seed file (testing raw 64-hex private key file support AND crypto dup check).
    let r1_raw_priv = dir.join("r1-raw.hex");
    fs::write(&r1_raw_priv, dsse::encode_hex(&r1.to_bytes())).unwrap();
    assert!(
        root_cosign(&RootCosignRequest {
            existing: existing_path.clone(),
            key: r1_raw_priv,
            out: dir.join("dup-r1.dsse.json"),
        })
        .is_err(),
        "crypto duplicate check must catch empty-keyid signer reuse"
    );

    // Co-sign with r2 via CLI `--cosign` flag.
    let out_path = dir.join("cosigned.dsse.json");
    let cli_args: Vec<String> = [
        "root-recover",
        "--cosign",
        existing_path.to_str().unwrap(),
        "--key",
        r2_priv.to_str().unwrap(),
        "--out",
        out_path.to_str().unwrap(),
    ]
    .into_iter()
    .map(String::from)
    .collect();
    run_cli(&cli_args).expect("CLI root-recover --cosign");

    let cosigned = load_dsse_doc(&out_path);
    // CRITICAL M-05 assertion: Base64 payload string and decoded raw bytes are 100% byte-identical!
    assert_eq!(cosigned.payload, original_b64);
    assert_eq!(cosigned.to_pb().unwrap().payload, raw_bytes);
    assert_eq!(cosigned.signatures.len(), 2);

    trust
        .apply_rotation(&cosigned.to_pb().unwrap(), "agent-1", now_unix + 10)
        .expect("verbatim non-canonical cosigned recovery passes TrustState");
    assert_eq!(trust.root_version(), 2);
    assert_eq!(trust.command_key_epoch(), 1);

    // Reject `--cosign` combined with creation flags.
    let bad_cli_args: Vec<String> = [
        "root-recover",
        "--cosign",
        existing_path.to_str().unwrap(),
        "--new-root-version",
        "3",
        "--key",
        r2_priv.to_str().unwrap(),
        "--out",
        dir.join("bad-mix.dsse.json").to_str().unwrap(),
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert!(run_cli(&bad_cli_args).is_err());

    // Reject `--cosign` on an `online_rotate` envelope.
    let rot_payload = TrustRotationPayload {
        mode: TrustRotationMode::OnlineRotate,
        scope: "fleet".into(),
        issued_unix: now_unix,
        expires_unix: now_unix + 3_600,
        role: Some(TrustRole::Command),
        prev_pubkey: Some(r1_pk),
        next_pubkey: Some(r2_pk),
        next_key_epoch: Some(2),
        next_min_valid_key_epoch: Some(2),
        next_root_version: None,
        next_root: None,
        command_signer: None,
        policy_signer: None,
        release_signer: None,
        clear_policy_signer: false,
        clear_release_signer: false,
    };
    let online_doc = DsseDoc::from_pb(&seal_trust_rotation(&rot_payload, &[&r1]).unwrap());
    let online_path = dir.join("online-rot.dsse.json");
    fs::write(&online_path, online_doc.to_json_string().unwrap()).unwrap();
    assert!(
        root_cosign(&RootCosignRequest {
            existing: online_path,
            key: r2_priv.clone(),
            out: dir.join("bad-online.dsse.json"),
        })
        .is_err()
    );

    // Reject `--cosign` on a policy bundle envelope (wrong payloadType).
    let wrong_type_doc = DsseDoc {
        payload_type: PAYLOAD_TYPE_POLICY_BUNDLE.to_string(),
        payload: STANDARD.encode(b"{}"),
        signatures: vec![],
    };
    let wrong_type_path = dir.join("wrong-type.dsse.json");
    fs::write(&wrong_type_path, wrong_type_doc.to_json_string().unwrap()).unwrap();
    assert!(
        root_cosign(&RootCosignRequest {
            existing: wrong_type_path,
            key: r2_priv,
            out: dir.join("bad-type.dsse.json"),
        })
        .is_err()
    );
}

#[test]
fn cli_flag_equals_syntax_and_error_exit_codes() {
    let dir = TestDir::new("cli-bin");
    let bin = env!("CARGO_BIN_EXE_xdr-ctl");

    // Unknown subcommand exits non-zero.
    let bad = Command::new(bin).arg("no-such-cmd").output().unwrap();
    assert!(!bad.status.success());

    // `--help` exits zero.
    let help = Command::new(bin).arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("root-recover"));

    // `--flag=value` syntax works end-to-end.
    let priv_path = dir.join("rel.priv.json");
    let pub_path = dir.join("rel.pub");
    let ok = Command::new(bin)
        .args([
            "keygen",
            "--role=release",
            &format!("--out-priv={}", priv_path.display()),
            &format!("--out-pub={}", pub_path.display()),
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
}

#[test]
fn end_to_end_binary_cli_ceremony_exercises_all_seven_subcommands() {
    let dir = TestDir::new("full-cli");
    let bin = env!("CARGO_BIN_EXE_xdr-ctl");

    let run_bin = |args: &[&str]| -> serde_json::Value {
        let out = Command::new(bin)
            .args(args)
            .output()
            .expect("spawn xdr-ctl");
        assert!(
            out.status.success(),
            "xdr-ctl {:?} failed:\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        serde_json::from_slice(&out.stdout).expect("stdout must be valid JSON")
    };

    let p = |name: &str| dir.join(name).to_string_lossy().into_owned();

    // 1. keygen (2 roots + command + new command + policy + release)
    run_bin(&[
        "keygen",
        "--role",
        "root",
        "--out-priv",
        &p("r1.priv"),
        "--out-pub",
        &p("r1.pub"),
    ]);
    run_bin(&[
        "keygen",
        "--role",
        "root",
        "--out-priv",
        &p("r2.priv"),
        "--out-pub",
        &p("r2.pub"),
    ]);
    run_bin(&[
        "keygen",
        "--role",
        "command",
        "--out-priv",
        &p("c1.priv"),
        "--out-pub",
        &p("c1.pub"),
    ]);
    run_bin(&[
        "keygen",
        "--role",
        "command",
        "--out-priv",
        &p("c2.priv"),
        "--out-pub",
        &p("c2.pub"),
    ]);
    run_bin(&[
        "keygen",
        "--role",
        "command",
        "--out-priv",
        &p("c3.priv"),
        "--out-pub",
        &p("c3.pub"),
    ]);
    run_bin(&[
        "keygen",
        "--role",
        "policy",
        "--out-priv",
        &p("p1.priv"),
        "--out-pub",
        &p("p1.pub"),
    ]);
    run_bin(&[
        "keygen",
        "--role",
        "release",
        "--out-priv",
        &p("rel.priv"),
        "--out-pub",
        &p("rel.pub"),
    ]);

    // 2. root-init
    let init_out = run_bin(&[
        "root-init",
        "--threshold",
        "2",
        "--root-pub",
        &p("r1.pub"),
        "--root-pub",
        &p("r2.pub"),
        "--command-pub",
        &p("c1.pub"),
        "--policy-pub",
        &p("p1.pub"),
        "--release-pub",
        &p("rel.pub"),
        "--epoch",
        "1",
        "--root-version",
        "1",
        "--out",
        &p("trust-state.json"),
    ]);
    assert_eq!(init_out["threshold"], 2);
    let mut trust = load_trust_state(&dir.join("trust-state.json"));

    // 3. policy-verify + 4. policy-sign
    fs::write(
        dir.join("lsm.json"),
        r#"{
            "version": 3,
            "mode": "compatible",
            "rules": [{
                "id": "audit-tmp-exec",
                "hook": "process_exec",
                "selectors": [{ "matchPaths": { "operator": "prefix", "values": ["/tmp/"] } }],
                "action": { "kind": "post" }
            }]
        }"#,
    )
    .unwrap();
    let v = run_bin(&["policy-verify", "--kind", "lsm", "--input", &p("lsm.json")]);
    assert_eq!(v["verified"], true);
    assert_eq!(v["policy_version"], 3);

    run_bin(&[
        "policy-sign",
        "--kind",
        "lsm",
        "--input",
        &p("lsm.json"),
        "--version",
        "3",
        "--epoch",
        "1",
        "--key",
        &p("p1.priv"),
        "--out",
        &p("lsm.dsse.json"),
    ]);
    trust
        .verify_policy_bundle(
            &load_dsse_doc(&dir.join("lsm.dsse.json")).to_pb().unwrap(),
            "agent-cli",
            POLICY_KIND_LSM,
        )
        .unwrap();

    // 5. command-sign
    let now_unix = 1_700_000_000i64;
    let now_ms_str = (now_unix * 1_000).to_string();
    fs::write(
        dir.join("cmd.json"),
        r#"{
            "command_id": "00000000-0000-4000-8000-000000000605",
            "action": "contain",
            "target": { "device": { "xdr_allow_endpoints": ["10.0.0.1:443"] } }
        }"#,
    )
    .unwrap();
    run_bin(&[
        "command-sign",
        "--input",
        &p("cmd.json"),
        "--epoch",
        "1",
        "--ttl-secs",
        "900",
        "--agent-id",
        "agent-cli",
        "--now-ms",
        &now_ms_str,
        "--key",
        &p("c1.priv"),
        "--out",
        &p("cmd.dsse.json"),
    ]);
    trust
        .open_openc2_command(
            &load_dsse_doc(&dir.join("cmd.dsse.json")).to_pb().unwrap(),
            "agent-cli",
            now_unix + 5,
        )
        .unwrap();

    // 6. trust-rotate
    run_bin(&[
        "trust-rotate",
        "--role",
        "command",
        "--new-pub",
        &p("c2.pub"),
        "--new-epoch",
        "2",
        "--min-valid-epoch",
        "2",
        "--old-key",
        &p("c1.priv"),
        "--new-key",
        &p("c2.priv"),
        "--ttl-secs",
        "1800",
        "--now-ms",
        &now_ms_str,
        "--out",
        &p("rot.dsse.json"),
    ]);
    trust
        .apply_rotation(
            &load_dsse_doc(&dir.join("rot.dsse.json")).to_pb().unwrap(),
            "agent-cli",
            now_unix + 5,
        )
        .unwrap();
    assert_eq!(trust.command_key_epoch(), 2);

    // 7. root-recover + --cosign
    run_bin(&[
        "root-recover",
        "--new-root-version",
        "2",
        "--new-command-pub",
        &p("c3.pub"),
        "--min-valid-epoch",
        "1",
        "--key",
        &p("r1.priv"),
        "--now-ms",
        &now_ms_str,
        "--out",
        &p("rec1.dsse.json"),
    ]);
    run_bin(&[
        "root-recover",
        "--cosign",
        &p("rec1.dsse.json"),
        "--key",
        &p("r2.priv"),
        "--out",
        &p("rec2.dsse.json"),
    ]);

    let rec1 = load_dsse_doc(&dir.join("rec1.dsse.json"));
    let rec2 = load_dsse_doc(&dir.join("rec2.dsse.json"));
    assert_eq!(rec1.payload, rec2.payload);
    trust
        .apply_rotation(&rec2.to_pb().unwrap(), "agent-cli", now_unix + 10)
        .unwrap();
    assert_eq!(trust.root_version(), 2);
    assert_eq!(trust.command_key_epoch(), 1);
}

#[test]
fn policy_sign_supports_scoped_service_group_agent_and_enforces_exclusivity_and_validation() {
    let dir = TestDir::new("policy-scope-matrix");
    let (_, r1_pub, _) = gen_key(&dir, KeyRole::Root, "r1");
    let (_, cmd_pub, _) = gen_key(&dir, KeyRole::Command, "cmd");
    let (pol_priv, pol_pub, _) = gen_key(&dir, KeyRole::Policy, "pol");
    let (_, rel_pub, _) = gen_key(&dir, KeyRole::Release, "rel");

    let trust_path = dir.join("trust-state.json");
    root_init(&RootInitRequest {
        threshold: 1,
        root_pubs: vec![r1_pub],
        command_pub: cmd_pub,
        policy_pub: pol_pub,
        release_pub: rel_pub,
        epoch: 1,
        min_valid_epoch: None,
        root_version: 1,
        out: trust_path.clone(),
    })
    .unwrap();
    let trust = load_trust_state(&trust_path);

    let net_policy_path = dir.join("net-scope.json");
    fs::write(
        &net_policy_path,
        r#"{ "policy_version": 5, "mode": "alerting" }"#,
    )
    .unwrap();

    let lsm_policy_path = dir.join("lsm-scope.json");
    fs::write(
        &lsm_policy_path,
        r#"{ "version": 5, "mode": "observe_only", "rules": [] }"#,
    )
    .unwrap();

    let app_policy_path = dir.join("app-scope.json");
    fs::write(
        &app_policy_path,
        r#"{ "version": 5, "mode": "compatible", "virtual_patches": [] }"#,
    )
    .unwrap();

    // 1. CLI help advertises all three mutually exclusive scope options and default "fleet".
    let help = run_cli(&["policy-sign".to_string(), "--help".to_string()])
        .expect("policy-sign --help must succeed");
    assert!(
        help.contains("\"fleet\"")
            && help.contains("--scope-service")
            && help.contains("--scope-group")
            && help.contains("--scope-agent")
            && help.contains("mutually exclusive"),
        "unexpected policy-sign --help text: {help}"
    );

    // 2. `--scope-group dmz-web` signs `scope = "group:dmz-web"` and verifies ONLY for `group = Some("dmz-web")`.
    let grp_out = dir.join("lsm-group.dsse.json");
    let grp_cli_out = run_cli(&[
        "policy-sign".to_string(),
        "--kind".to_string(),
        "lsm".to_string(),
        "--input".to_string(),
        lsm_policy_path.to_string_lossy().into_owned(),
        "--version".to_string(),
        "5".to_string(),
        "--epoch".to_string(),
        "1".to_string(),
        "--key".to_string(),
        pol_priv.to_string_lossy().into_owned(),
        "--scope-group".to_string(),
        "dmz-web".to_string(),
        "--out".to_string(),
        grp_out.to_string_lossy().into_owned(),
    ])
    .expect("--scope-group dmz-web must succeed");
    let grp_summary: serde_json::Value = serde_json::from_str(&grp_cli_out).unwrap();
    assert_eq!(grp_summary["scope"], "group:dmz-web");

    let grp_pb = load_dsse_doc(&grp_out).to_pb().unwrap();
    let verified_grp = trust
        .verify_policy_bundle_with_context(
            &grp_pb,
            PolicyScopeContext {
                agent_id: "host-dmz-1",
                service_name: None,
                group: Some("dmz-web"),
            },
            POLICY_KIND_LSM,
        )
        .expect("group:dmz-web bundle must verify for matching group");
    assert_eq!(verified_grp.scope, "group:dmz-web");
    assert_eq!(verified_grp.policy_version, 5);

    for bad_group in [Some("default"), Some("other"), None] {
        assert!(
            trust
                .verify_policy_bundle_with_context(
                    &grp_pb,
                    PolicyScopeContext {
                        agent_id: "host-dmz-1",
                        service_name: None,
                        group: bad_group,
                    },
                    POLICY_KIND_LSM,
                )
                .is_err(),
            "group:dmz-web bundle must be rejected for group={bad_group:?}"
        );
    }
    assert!(
        trust
            .verify_policy_bundle(&grp_pb, "host-dmz-1", POLICY_KIND_LSM)
            .is_err(),
        "legacy verify_policy_bundle (group=None) must fail closed on group:dmz-web"
    );

    // Real binary invocation with `--scope-group=dmz-web` on network policy.
    let bin = env!("CARGO_BIN_EXE_xdr-ctl");
    let bin_grp_out = dir.join("net-group-bin.dsse.json");
    let bin_grp = Command::new(bin)
        .args([
            "policy-sign",
            "--kind",
            "network",
            "--input",
            net_policy_path.to_str().unwrap(),
            "--version",
            "5",
            "--epoch",
            "1",
            "--key",
            pol_priv.to_str().unwrap(),
            "--scope-group=dmz-web",
            "--out",
            bin_grp_out.to_str().unwrap(),
        ])
        .output()
        .expect("run xdr-ctl policy-sign --scope-group=dmz-web");
    assert!(
        bin_grp.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&bin_grp.stderr)
    );
    let bin_grp_pb = load_dsse_doc(&bin_grp_out).to_pb().unwrap();
    trust
        .verify_policy_bundle_with_context(
            &bin_grp_pb,
            PolicyScopeContext {
                agent_id: "ndr-dmz-1",
                service_name: None,
                group: Some("dmz-web"),
            },
            POLICY_KIND_NETWORK,
        )
        .expect("network group:dmz-web bundle must verify for matching group");

    // 3. `--kind app --scope-service crm/espocrm` signs `scope = "service:crm/espocrm"` and verifies
    //    ONLY for `service_name = Some("crm/espocrm")` (surviving agent_id rotation).
    let svc_out = dir.join("app-service.dsse.json");
    let svc_cli_out = run_cli(&[
        "policy-sign".to_string(),
        "--kind".to_string(),
        "app".to_string(),
        "--input".to_string(),
        app_policy_path.to_string_lossy().into_owned(),
        "--version".to_string(),
        "5".to_string(),
        "--epoch".to_string(),
        "1".to_string(),
        "--key".to_string(),
        pol_priv.to_string_lossy().into_owned(),
        "--scope-service".to_string(),
        "crm/espocrm".to_string(),
        "--out".to_string(),
        svc_out.to_string_lossy().into_owned(),
    ])
    .expect("--kind app --scope-service crm/espocrm must succeed");
    let svc_summary: serde_json::Value = serde_json::from_str(&svc_cli_out).unwrap();
    assert_eq!(svc_summary["scope"], "service:crm/espocrm");

    let svc_pb = load_dsse_doc(&svc_out).to_pb().unwrap();
    for agent_id in ["agent-crm-pod-1", "agent-crm-pod-2", ""] {
        let verified_svc = trust
            .verify_policy_bundle_with_context(
                &svc_pb,
                PolicyScopeContext {
                    agent_id,
                    service_name: Some("crm/espocrm"),
                    group: Some("default"),
                },
                POLICY_KIND_APP,
            )
            .expect("service:crm/espocrm bundle must verify for matching service_name");
        assert_eq!(verified_svc.scope, "service:crm/espocrm");
        assert_eq!(verified_svc.policy_version, 5);
    }
    for bad_svc in [Some("payments-api"), Some("crm/other"), None] {
        assert!(
            trust
                .verify_policy_bundle_with_context(
                    &svc_pb,
                    PolicyScopeContext {
                        agent_id: "agent-payments-1",
                        service_name: bad_svc,
                        group: Some("default"),
                    },
                    POLICY_KIND_APP,
                )
                .is_err(),
            "service:crm/espocrm bundle must be rejected for service_name={bad_svc:?}"
        );
    }
    assert!(
        trust
            .verify_policy_bundle(&svc_pb, "agent-crm-pod-1", POLICY_KIND_APP)
            .is_err(),
        "legacy verify_policy_bundle (service_name=None) must fail closed on service:crm/espocrm"
    );

    // 4. Mutual exclusion (`--scope-group` + `--scope-agent`, `--scope-service` + `--scope-group`,
    //    `--scope-service` + `--scope-agent`, and all three) MUST be rejected before writing output.
    for (idx, (svc, grp, agt)) in [
        (None, Some("dmz-web"), Some("agent-1")),
        (Some("crm/espocrm"), Some("dmz-web"), None),
        (Some("crm/espocrm"), None, Some("agent-1")),
        (Some("crm/espocrm"), Some("dmz-web"), Some("agent-1")),
    ]
    .into_iter()
    .enumerate()
    {
        let out_path = dir.join(&format!("mutex-api-{idx}.dsse.json"));
        let err = policy_sign(&PolicySignRequest {
            kind: PolicyKind::App,
            input: app_policy_path.clone(),
            version: 5,
            epoch: 1,
            key: pol_priv.clone(),
            scope_service: svc.map(String::from),
            scope_group: grp.map(String::from),
            scope_agent: agt.map(String::from),
            protected_exes: vec![],
            out: out_path.clone(),
        })
        .expect_err("mutually exclusive scope options must be rejected");
        assert!(
            err.contains("mutually exclusive"),
            "unexpected mutual exclusion error: {err}"
        );
        assert!(!out_path.exists());
    }

    for (idx, extra_flags) in [
        vec!["--scope-group", "dmz-web", "--scope-agent", "agent-1"],
        vec!["--scope-service", "crm/espocrm", "--scope-group", "dmz-web"],
        vec!["--scope-service", "crm/espocrm", "--scope-agent", "agent-1"],
    ]
    .into_iter()
    .enumerate()
    {
        let out_path = dir.join(&format!("mutex-cli-{idx}.dsse.json"));
        let mut args = vec![
            "policy-sign".to_string(),
            "--kind".to_string(),
            "app".to_string(),
            "--input".to_string(),
            app_policy_path.to_string_lossy().into_owned(),
            "--version".to_string(),
            "5".to_string(),
            "--epoch".to_string(),
            "1".to_string(),
            "--key".to_string(),
            pol_priv.to_string_lossy().into_owned(),
            "--out".to_string(),
            out_path.to_string_lossy().into_owned(),
        ];
        args.extend(extra_flags.into_iter().map(String::from));
        let err = run_cli(&args).expect_err("CLI mutually exclusive scope flags must fail");
        assert!(
            err.contains("mutually exclusive"),
            "unexpected error: {err}"
        );
        assert!(!out_path.exists());
    }

    // 5. `--scope-service` on non-`app` policies (`network` and `lsm`) MUST be rejected.
    for (kind, kind_str, policy_path) in [
        (PolicyKind::Network, "network", &net_policy_path),
        (PolicyKind::Lsm, "lsm", &lsm_policy_path),
    ] {
        let out_api = dir.join(&format!("bad-svc-kind-api-{kind_str}.dsse.json"));
        let err_api = policy_sign(&PolicySignRequest {
            kind,
            input: policy_path.clone(),
            version: 5,
            epoch: 1,
            key: pol_priv.clone(),
            scope_service: Some("crm/espocrm".to_string()),
            scope_group: None,
            scope_agent: None,
            protected_exes: vec![],
            out: out_api.clone(),
        })
        .expect_err("--scope-service on non-app policy must fail");
        assert!(
            err_api.contains("--scope-service") && err_api.contains("app"),
            "unexpected error for kind={kind_str}: {err_api}"
        );
        assert!(!out_api.exists());

        let out_cli = dir.join(&format!("bad-svc-kind-cli-{kind_str}.dsse.json"));
        let err_cli = run_cli(&[
            "policy-sign".to_string(),
            "--kind".to_string(),
            kind_str.to_string(),
            "--input".to_string(),
            policy_path.to_string_lossy().into_owned(),
            "--version".to_string(),
            "5".to_string(),
            "--epoch".to_string(),
            "1".to_string(),
            "--key".to_string(),
            pol_priv.to_string_lossy().into_owned(),
            "--scope-service".to_string(),
            "crm/espocrm".to_string(),
            "--out".to_string(),
            out_cli.to_string_lossy().into_owned(),
        ])
        .expect_err("CLI --scope-service on non-app policy must fail");
        assert!(
            err_cli.contains("--scope-service"),
            "unexpected error: {err_cli}"
        );
        assert!(!out_cli.exists());
    }

    // 6. Invalid scope target names (reserved "fleet", colon prefixes, wildcards, whitespace/control)
    //    MUST fail closed (`R1-HIGH-04`).
    for (idx, (flag, bad_val)) in [
        ("--scope-agent", "fleet"),
        ("--scope-agent", "service:foo"),
        ("--scope-agent", "agent:foo"),
        ("--scope-agent", "*"),
        ("--scope-agent", " agent-1"),
        ("--scope-agent", "agent-1\n"),
        ("--scope-group", "*"),
        ("--scope-group", "fleet"),
        ("--scope-group", "group:dmz-web"),
        ("--scope-service", "fleet"),
        ("--scope-service", "*"),
        ("--scope-service", "service:crm/espocrm"),
    ]
    .into_iter()
    .enumerate()
    {
        let out_path = dir.join(&format!("bad-scope-target-{idx}.dsse.json"));
        assert!(
            run_cli(&[
                "policy-sign".to_string(),
                "--kind".to_string(),
                "app".to_string(),
                "--input".to_string(),
                app_policy_path.to_string_lossy().into_owned(),
                "--version".to_string(),
                "5".to_string(),
                "--epoch".to_string(),
                "1".to_string(),
                "--key".to_string(),
                pol_priv.to_string_lossy().into_owned(),
                flag.to_string(),
                bad_val.to_string(),
                "--out".to_string(),
                out_path.to_string_lossy().into_owned(),
            ])
            .is_err(),
            "{flag} {bad_val:?} must be rejected"
        );
        assert!(!out_path.exists());
    }

    // 7. Default `"fleet"` scope signs cleanly and verifies on every probe via TrustState.
    let fleet_out = dir.join("fleet.dsse.json");
    let fleet_cli_out = run_cli(&[
        "policy-sign".to_string(),
        "--kind".to_string(),
        "network".to_string(),
        "--input".to_string(),
        net_policy_path.to_string_lossy().into_owned(),
        "--version".to_string(),
        "5".to_string(),
        "--epoch".to_string(),
        "1".to_string(),
        "--key".to_string(),
        pol_priv.to_string_lossy().into_owned(),
        "--out".to_string(),
        fleet_out.to_string_lossy().into_owned(),
    ])
    .expect("default fleet scope must succeed");
    let fleet_summary: serde_json::Value = serde_json::from_str(&fleet_cli_out).unwrap();
    assert_eq!(fleet_summary["scope"], "fleet");

    let fleet_pb = load_dsse_doc(&fleet_out).to_pb().unwrap();
    for agent_id in ["agent-alpha", "agent-beta"] {
        let verified = trust
            .verify_policy_bundle(&fleet_pb, agent_id, POLICY_KIND_NETWORK)
            .expect("default fleet bundle must pass TrustState::verify_policy_bundle");
        assert_eq!(verified.scope, "fleet");
        assert_eq!(verified.policy_version, 5);
    }

    // 8. `--scope-agent <exact_agent_id>` signs cleanly and verifies ONLY for that exact probe.
    let agent_out = dir.join("agent-exact.dsse.json");
    let agent_cli_out = run_cli(&[
        "policy-sign".to_string(),
        "--kind".to_string(),
        "network".to_string(),
        "--input".to_string(),
        net_policy_path.to_string_lossy().into_owned(),
        "--version".to_string(),
        "5".to_string(),
        "--epoch".to_string(),
        "1".to_string(),
        "--key".to_string(),
        pol_priv.to_string_lossy().into_owned(),
        "--scope-agent".to_string(),
        "agent-exact-42".to_string(),
        "--out".to_string(),
        agent_out.to_string_lossy().into_owned(),
    ])
    .expect("--scope-agent must succeed");
    let agent_summary: serde_json::Value = serde_json::from_str(&agent_cli_out).unwrap();
    assert_eq!(agent_summary["scope"], "agent-exact-42");

    let agent_pb = load_dsse_doc(&agent_out).to_pb().unwrap();
    let verified_exact = trust
        .verify_policy_bundle(&agent_pb, "agent-exact-42", POLICY_KIND_NETWORK)
        .expect("exact --scope-agent bundle must pass TrustState::verify_policy_bundle");
    assert_eq!(verified_exact.scope, "agent-exact-42");
    assert!(
        trust
            .verify_policy_bundle(&agent_pb, "agent-other", POLICY_KIND_NETWORK)
            .is_err(),
        "exact --scope-agent bundle must be rejected by non-matching probes"
    );
}

#[test]
fn policy_verify_app_validates_blocked_client_cidrs_bounds_and_rejects_catch_all() {
    let dir = TestDir::new("app-blocked-cidrs");

    // 1. Valid IPv4 and IPv6 blocked_client_cidrs pass policy-verify --kind app.
    let valid_path = dir.join("app-cidrs-valid.json");
    fs::write(
        &valid_path,
        r#"{
            "version": 12,
            "mode": "compatible",
            "blocked_client_cidrs": [
                "203.0.113.10/32",
                "198.51.100.0/24",
                "2001:db8:abcd::/48"
            ],
            "virtual_patches": []
        }"#,
    )
    .unwrap();
    let res = policy_verify(&PolicyVerifyRequest {
        kind: PolicyKind::App,
        input: valid_path.clone(),
        protected_exes: vec![],
    })
    .expect("valid blocked_client_cidrs must pass policy-verify");
    assert!(res.verified);
    assert_eq!(res.policy_version, 12);

    // 2. Catch-all CIDR entries (`0.0.0.0/0`, `::/0`, `::ffff:0.0.0.0/96`) MUST be rejected.
    for (idx, bad_cidr) in ["0.0.0.0/0", "::/0", "::ffff:0.0.0.0/96"]
        .into_iter()
        .enumerate()
    {
        let bad_path = dir.join(&format!("app-bad-cidr-{idx}.json"));
        fs::write(
            &bad_path,
            serde_json::json!({
                "version": 13,
                "mode": "compatible",
                "blocked_client_cidrs": [bad_cidr],
                "virtual_patches": []
            })
            .to_string(),
        )
        .unwrap();
        assert!(
            policy_verify(&PolicyVerifyRequest {
                kind: PolicyKind::App,
                input: bad_path.clone(),
                protected_exes: vec![],
            })
            .is_err(),
            "policy-verify must reject catch-all blocked_client_cidrs entry {bad_cidr:?}"
        );
        assert!(
            run_cli(&[
                "policy-verify".to_string(),
                "--kind".to_string(),
                "app".to_string(),
                "--input".to_string(),
                bad_path.to_string_lossy().into_owned(),
            ])
            .is_err(),
            "CLI policy-verify must reject {bad_cidr:?}"
        );
    }

    // 3. Exactly MAX_BLOCKED_CLIENT_CIDRS (4096) passes; MAX_BLOCKED_CLIENT_CIDRS + 1 (4097) MUST fail.
    let make_cidrs = |count: usize| -> Vec<String> {
        (0..count)
            .map(|i| {
                format!(
                    "10.{}.{}.{}/32",
                    (i >> 16) & 0xff,
                    (i >> 8) & 0xff,
                    i & 0xff
                )
            })
            .collect()
    };

    let at_limit_path = dir.join("app-cidrs-4096.json");
    fs::write(
        &at_limit_path,
        serde_json::json!({
            "version": 14,
            "mode": "compatible",
            "blocked_client_cidrs": make_cidrs(MAX_BLOCKED_CLIENT_CIDRS),
            "virtual_patches": []
        })
        .to_string(),
    )
    .unwrap();
    policy_verify(&PolicyVerifyRequest {
        kind: PolicyKind::App,
        input: at_limit_path,
        protected_exes: vec![],
    })
    .expect("4096 blocked_client_cidrs entries must pass policy-verify");

    let over_limit_path = dir.join("app-cidrs-4097.json");
    fs::write(
        &over_limit_path,
        serde_json::json!({
            "version": 15,
            "mode": "compatible",
            "blocked_client_cidrs": make_cidrs(MAX_BLOCKED_CLIENT_CIDRS + 1),
            "virtual_patches": []
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        policy_verify(&PolicyVerifyRequest {
            kind: PolicyKind::App,
            input: over_limit_path,
            protected_exes: vec![],
        })
        .is_err(),
        "policy-verify must reject > 4096 blocked_client_cidrs entries"
    );
}

#[test]
fn command_sign_preflight_checks_inline_policies_across_all_three_planes_and_reuses_root_cap() {
    // REV-H01: Verify single source of truth for MAX_ROOT_PUBKEYS
    assert_eq!(
        xdr_ctl::MAX_CTL_ROOT_PUBKEYS,
        xdr_proto::trust::MAX_ROOT_PUBKEYS
    );

    let dir = TestDir::new("cmd-inline-preflight");
    let (_, r1_pub, _) = gen_key(&dir, KeyRole::Root, "r1");
    let (cmd_priv, cmd_pub, _) = gen_key(&dir, KeyRole::Command, "cmd");
    let (pol_priv, pol_pub, _) = gen_key(&dir, KeyRole::Policy, "pol");
    let (_, rel_pub, _) = gen_key(&dir, KeyRole::Release, "rel");

    let trust_path = dir.join("trust-state.json");
    root_init(&RootInitRequest {
        threshold: 1,
        root_pubs: vec![r1_pub],
        command_pub: cmd_pub,
        policy_pub: pol_pub,
        release_pub: rel_pub,
        epoch: 1,
        min_valid_epoch: None,
        root_version: 1,
        out: trust_path.clone(),
    })
    .unwrap();
    let trust_delegated = load_trust_state(&trust_path);
    let mut trust_inline_only = trust_delegated.clone();
    trust_inline_only.policy_signer = None;
    let now_unix = 1_700_000_000i64;
    let now_ms = now_unix * 1_000;

    // 1. Self-locking inline XdrPolicy (/bin/bash override) MUST fail command_sign pre-flight!
    let bad_lsm_cmd = dir.join("bad-inline-lsm.json");
    fs::write(
        &bad_lsm_cmd,
        serde_json::json!({
            "command_id": "00000000-0000-4000-8000-000000000606",
            "target_agent_id": "agent-1",
            "action": "update",
            "target": {
                "xdr_policy": {
                    "policy_version": 5,
                    "policy_json": r#"{
                        "version": 5,
                        "mode": "enforcing",
                        "rules": [{
                            "id": "lockout",
                            "hook": "process_exec",
                            "selectors": [{ "matchBinaries": { "operator": "in", "values": ["/bin/bash"] } }],
                            "action": { "kind": "override" }
                        }]
                    }"#
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        command_sign(&CommandSignRequest {
            input: bad_lsm_cmd,
            epoch: 1,
            ttl_secs: 600,
            key: cmd_priv.clone(),
            agent_id: None,
            now_ms: Some(now_ms),
            allow_long_ttl: false,
            out: dir.join("bad-lsm.dsse.json"),
        })
        .is_err(),
        "self-locking inline XdrPolicy must fail command_sign pre-flight"
    );

    // 2. Inline XdrPolicy with inner/outer version drift MUST fail pre-flight!
    let drift_lsm_cmd = dir.join("drift-inline-lsm.json");
    fs::write(
        &drift_lsm_cmd,
        serde_json::json!({
            "command_id": "00000000-0000-4000-8000-000000000607",
            "target_agent_id": "agent-1",
            "action": "update",
            "target": {
                "xdr_policy": {
                    "policy_version": 6,
                    "policy_json": r#"{"version": 5, "mode": "observe_only", "rules": []}"#
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        command_sign(&CommandSignRequest {
            input: drift_lsm_cmd,
            epoch: 1,
            ttl_secs: 600,
            key: cmd_priv.clone(),
            agent_id: None,
            now_ms: Some(now_ms),
            allow_long_ttl: false,
            out: dir.join("drift-lsm.dsse.json"),
        })
        .is_err(),
        "inner/outer version mismatch on inline XdrPolicy must fail pre-flight"
    );

    // 3. Inline XdrAppPolicy with DFA regex bomb MUST fail pre-flight!
    let bad_app_cmd = dir.join("bad-inline-app.json");
    fs::write(
        &bad_app_cmd,
        serde_json::json!({
            "command_id": "00000000-0000-4000-8000-000000000608",
            "target_agent_id": "rasp-1",
            "action": "update",
            "target": {
                "xdr_app_policy": {
                    "policy_version": 2,
                    "policy_json": r#"{
                        "version": 2,
                        "mode": "compatible",
                        "virtual_patches": [{
                            "id": "vp-bomb",
                            "enabled": true,
                            "targets": ["query"],
                            "dfa_pattern": "[01]*1[01]{22}"
                        }]
                    }"#
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        command_sign(&CommandSignRequest {
            input: bad_app_cmd,
            epoch: 1,
            ttl_secs: 600,
            key: cmd_priv.clone(),
            agent_id: None,
            now_ms: Some(now_ms),
            allow_long_ttl: false,
            out: dir.join("bad-app.dsse.json"),
        })
        .is_err(),
        "DFA-exploding inline XdrAppPolicy must fail command_sign pre-flight"
    );

    // 4. Inline XdrNetworkPolicy with unknown field MUST fail pre-flight!
    let bad_net_cmd = dir.join("bad-inline-net.json");
    fs::write(
        &bad_net_cmd,
        serde_json::json!({
            "command_id": "00000000-0000-4000-8000-000000000609",
            "target_agent_id": "ndr-1",
            "action": "update",
            "target": {
                "xdr_network_policy": {
                    "policy_version": 3,
                    "policy_json": r#"{"policy_version": 3, "not_a_real_field": true}"#
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        command_sign(&CommandSignRequest {
            input: bad_net_cmd,
            epoch: 1,
            ttl_secs: 600,
            key: cmd_priv.clone(),
            agent_id: None,
            now_ms: Some(now_ms),
            allow_long_ttl: false,
            out: dir.join("bad-net.dsse.json"),
        })
        .is_err(),
        "invalid inline XdrNetworkPolicy must fail command_sign pre-flight"
    );

    // 5. Conflicting non-empty inline policy_json alongside bundle_dsse MUST fail pre-flight!
    let valid_lsm_file = dir.join("lsm-v7.json");
    fs::write(
        &valid_lsm_file,
        r#"{"version": 7, "mode": "observe_only", "rules": []}"#,
    )
    .unwrap();
    let lsm_bundle_path = dir.join("lsm-v7.dsse.json");
    policy_sign(&PolicySignRequest {
        kind: PolicyKind::Lsm,
        input: valid_lsm_file,
        version: 7,
        epoch: 1,
        key: pol_priv,
        scope_service: None,
        scope_group: None,
        scope_agent: None,
        protected_exes: vec![],
        out: lsm_bundle_path.clone(),
    })
    .unwrap();
    let signed_bundle = load_dsse_doc(&lsm_bundle_path);
    let conflict_cmd = dir.join("conflict-bundle-cmd.json");
    fs::write(
        &conflict_cmd,
        serde_json::json!({
            "command_id": "00000000-0000-4000-8000-000000000610",
            "target_agent_id": "agent-1",
            "action": "update",
            "target": {
                "xdr_policy": {
                    "policy_version": 7,
                    "policy_json": r#"{"version": 7, "mode": "enforcing", "rules": []}"#,
                    "bundle_dsse": signed_bundle
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        command_sign(&CommandSignRequest {
            input: conflict_cmd,
            epoch: 1,
            ttl_secs: 600,
            key: cmd_priv.clone(),
            agent_id: None,
            now_ms: Some(now_ms),
            allow_long_ttl: false,
            out: dir.join("conflict.dsse.json"),
        })
        .is_err(),
        "conflicting inline policy_json alongside bundle_dsse must fail pre-flight"
    );

    // 6. Valid inline XdrPolicy, XdrAppPolicy, and XdrNetworkPolicy all sign & verify cleanly!
    for (idx, (name, target_id, target_val)) in [
        (
            "ok-lsm",
            "host-1",
            serde_json::json!({
                "xdr_policy": {
                    "policy_version": 8,
                    "policy_json": r#"{"version": 8, "mode": "observe_only", "rules": []}"#
                }
            }),
        ),
        (
            "ok-app",
            "rasp-1",
            serde_json::json!({
                "xdr_app_policy": {
                    "policy_version": 4,
                    "policy_json": r#"{"version": 4, "mode": "compatible", "virtual_patches": []}"#
                }
            }),
        ),
        (
            "ok-net",
            "ndr-1",
            serde_json::json!({
                "xdr_network_policy": {
                    "policy_version": 9,
                    "policy_json": r#"{"policy_version": 9, "mode": "alerting", "rules": []}"#
                }
            }),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let in_path = dir.join(&format!("{name}.json"));
        let out_path = dir.join(&format!("{name}.dsse.json"));
        fs::write(
            &in_path,
            serde_json::json!({
                "command_id": format!("00000000-0000-4000-8000-{:012}", 611 + idx),
                "target_agent_id": target_id,
                "action": "update",
                "target": target_val,
            })
            .to_string(),
        )
        .unwrap();
        command_sign(&CommandSignRequest {
            input: in_path,
            epoch: 1,
            ttl_secs: 600,
            key: cmd_priv.clone(),
            agent_id: None,
            now_ms: Some(now_ms),
            allow_long_ttl: false,
            out: out_path.clone(),
        })
        .unwrap_or_else(|e| panic!("valid inline policy command {name} must sign: {e}"));
        let doc = load_dsse_doc(&out_path);
        trust_inline_only
            .open_openc2_command(&doc.to_pb().unwrap(), target_id, now_unix + 10)
            .unwrap_or_else(|e| panic!("signed inline policy command {name} must verify: {e}"));
    }

    // 7. Command carrying matching signed `bundle_dsse` (empty inline JSON) signs & verifies under
    //    delegated `policy_signer` TrustState!
    let delegated_cmd_in = dir.join("delegated-bundle-cmd.json");
    let delegated_cmd_out = dir.join("delegated-bundle-cmd.dsse.json");
    fs::write(
        &delegated_cmd_in,
        serde_json::json!({
            "command_id": "00000000-0000-4000-8000-000000000620",
            "target_agent_id": "agent-1",
            "action": "update",
            "target": {
                "xdr_policy": {
                    "policy_version": 7,
                    "policy_json": "",
                    "bundle_dsse": signed_bundle
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    command_sign(&CommandSignRequest {
        input: delegated_cmd_in,
        epoch: 1,
        ttl_secs: 600,
        key: cmd_priv,
        agent_id: None,
        now_ms: Some(now_ms),
        allow_long_ttl: false,
        out: delegated_cmd_out.clone(),
    })
    .expect("valid delegated bundle_dsse command must sign");
    let del_doc = load_dsse_doc(&delegated_cmd_out);
    trust_delegated
        .open_openc2_command(&del_doc.to_pb().unwrap(), "agent-1", now_unix + 10)
        .expect("delegated bundle_dsse command must verify under delegated TrustState");
}

#[test]
fn command_sign_preflight_validates_embedded_bundle_scope_and_target_agent_match() {
    let dir = TestDir::new("cmd-embedded-scope-preflight");
    let (_, r1_pub, _) = gen_key(&dir, KeyRole::Root, "r1");
    let (cmd_priv, cmd_pub, _) = gen_key(&dir, KeyRole::Command, "cmd");
    let (_, rel_pub, _) = gen_key(&dir, KeyRole::Release, "rel");

    let pol_sk = SigningKey::from_bytes(&[42u8; 32]);
    let pol_pub = dir.join("pol.pub");
    fs::write(
        &pol_pub,
        dsse::encode_hex(&pol_sk.verifying_key().to_bytes()),
    )
    .unwrap();

    let trust_path = dir.join("trust-state.json");
    root_init(&RootInitRequest {
        threshold: 1,
        root_pubs: vec![r1_pub],
        command_pub: cmd_pub,
        policy_pub: pol_pub,
        release_pub: rel_pub,
        epoch: 1,
        min_valid_epoch: None,
        root_version: 1,
        out: trust_path.clone(),
    })
    .unwrap();
    let trust = load_trust_state(&trust_path);

    let now_unix = 1_700_000_000i64;
    let now_ms = now_unix * 1_000;

    let seal_raw_bundle = |scope: &str, policy_kind: &str, raw_policy: &str| -> DsseDoc {
        let payload = PolicyBundlePayload {
            scope: scope.to_string(),
            policy_kind: policy_kind.to_string(),
            policy_version: 3,
            key_epoch: 1,
            raw_policy: raw_policy.to_string(),
        };
        DsseDoc::from_pb(&seal_policy_bundle(&payload, &pol_sk).unwrap())
    };

    let lsm_json = r#"{"version":3,"mode":"observe_only","rules":[]}"#;
    let app_json = r#"{"version":3,"mode":"compatible","virtual_patches":[]}"#;
    let net_json = r#"{"policy_version":3,"mode":"alerting","rules":[]}"#;
    let cfg_json = r#"{"version":3,"sample_rate":1}"#;

    let make_target = |target_key: &str, version_key: &str, json_key: &str, doc: DsseDoc| {
        serde_json::json!({
            target_key: {
                version_key: 3,
                json_key: "",
                "bundle_dsse": doc
            }
        })
    };

    // 1. Reject invalid scopes (unknown prefix, wildcard, reserved agent:fleet, empty) and
    //    `service:*` on non-`app_policy` targets.
    let bad_cases = [
        (
            "lsm-unknown-prefix",
            make_target(
                "xdr_policy",
                "policy_version",
                "policy_json",
                seal_raw_bundle("servce:crm/espocrm", POLICY_KIND_LSM, lsm_json),
            ),
        ),
        (
            "lsm-wildcard-group",
            make_target(
                "xdr_policy",
                "policy_version",
                "policy_json",
                seal_raw_bundle("group:*", POLICY_KIND_LSM, lsm_json),
            ),
        ),
        (
            "lsm-agent-fleet",
            make_target(
                "xdr_policy",
                "policy_version",
                "policy_json",
                seal_raw_bundle("agent:fleet", POLICY_KIND_LSM, lsm_json),
            ),
        ),
        (
            "app-empty-scope",
            make_target(
                "xdr_app_policy",
                "policy_version",
                "policy_json",
                seal_raw_bundle("", POLICY_KIND_APP, app_json),
            ),
        ),
        (
            "lsm-service-scope",
            make_target(
                "xdr_policy",
                "policy_version",
                "policy_json",
                seal_raw_bundle("service:crm/espocrm", POLICY_KIND_LSM, lsm_json),
            ),
        ),
        (
            "net-service-scope",
            make_target(
                "xdr_network_policy",
                "policy_version",
                "policy_json",
                seal_raw_bundle("service:crm/espocrm", POLICY_KIND_NETWORK, net_json),
            ),
        ),
        (
            "cfg-service-scope",
            make_target(
                "xdr_config",
                "config_version",
                "config_json",
                seal_raw_bundle("service:crm/espocrm", POLICY_KIND_AGENT_CONFIG, cfg_json),
            ),
        ),
        (
            "cfg-unknown-prefix",
            make_target(
                "xdr_config",
                "config_version",
                "config_json",
                seal_raw_bundle("tenant:acme", POLICY_KIND_AGENT_CONFIG, cfg_json),
            ),
        ),
        // 2. Reject mismatched Agent(other_id) (bare and prefixed) on policy and config targets.
        (
            "lsm-agent-mismatch-bare",
            make_target(
                "xdr_policy",
                "policy_version",
                "policy_json",
                seal_raw_bundle("agent-other", POLICY_KIND_LSM, lsm_json),
            ),
        ),
        (
            "app-agent-mismatch-prefixed",
            make_target(
                "xdr_app_policy",
                "policy_version",
                "policy_json",
                seal_raw_bundle("agent:agent-other", POLICY_KIND_APP, app_json),
            ),
        ),
        (
            "cfg-agent-mismatch",
            make_target(
                "xdr_config",
                "config_version",
                "config_json",
                seal_raw_bundle("agent-other", POLICY_KIND_AGENT_CONFIG, cfg_json),
            ),
        ),
    ];

    for (idx, (label, target_val)) in bad_cases.into_iter().enumerate() {
        let in_path = dir.join(&format!("bad-cmd-{label}.json"));
        let out_path = dir.join(&format!("bad-cmd-{label}.dsse.json"));
        fs::write(
            &in_path,
            serde_json::json!({
                "command_id": format!("00000000-0000-4000-8000-{:012}", 700 + idx),
                "target_agent_id": "agent-1",
                "action": "update",
                "target": target_val,
            })
            .to_string(),
        )
        .unwrap();
        assert!(
            command_sign(&CommandSignRequest {
                input: in_path,
                epoch: 1,
                ttl_secs: 600,
                key: cmd_priv.clone(),
                agent_id: None,
                now_ms: Some(now_ms),
                allow_long_ttl: false,
                out: out_path.clone(),
            })
            .is_err(),
            "command_sign must reject embedded bundle_dsse case {label}"
        );
        assert!(!out_path.exists());
    }

    // 3. Accept matching Agent("agent-1"), prefixed "agent:agent-1", Group, Service (app), and Fleet.
    let good_cases = [
        (
            "lsm-matching-bare-agent",
            make_target(
                "xdr_policy",
                "policy_version",
                "policy_json",
                seal_raw_bundle("agent-1", POLICY_KIND_LSM, lsm_json),
            ),
        ),
        (
            "lsm-matching-prefixed-agent",
            make_target(
                "xdr_policy",
                "policy_version",
                "policy_json",
                seal_raw_bundle("agent:agent-1", POLICY_KIND_LSM, lsm_json),
            ),
        ),
        (
            "app-service-scope",
            make_target(
                "xdr_app_policy",
                "policy_version",
                "policy_json",
                seal_raw_bundle("service:crm/espocrm", POLICY_KIND_APP, app_json),
            ),
        ),
        (
            "net-group-scope",
            make_target(
                "xdr_network_policy",
                "policy_version",
                "policy_json",
                seal_raw_bundle("group:dmz-web", POLICY_KIND_NETWORK, net_json),
            ),
        ),
        (
            "cfg-matching-agent",
            make_target(
                "xdr_config",
                "config_version",
                "config_json",
                seal_raw_bundle("agent-1", POLICY_KIND_AGENT_CONFIG, cfg_json),
            ),
        ),
    ];

    for (idx, (label, target_val)) in good_cases.into_iter().enumerate() {
        let in_path = dir.join(&format!("ok-cmd-{label}.json"));
        let out_path = dir.join(&format!("ok-cmd-{label}.dsse.json"));
        fs::write(
            &in_path,
            serde_json::json!({
                "command_id": format!("00000000-0000-4000-8000-{:012}", 800 + idx),
                "target_agent_id": "agent-1",
                "action": "update",
                "target": target_val,
            })
            .to_string(),
        )
        .unwrap();
        command_sign(&CommandSignRequest {
            input: in_path,
            epoch: 1,
            ttl_secs: 600,
            key: cmd_priv.clone(),
            agent_id: None,
            now_ms: Some(now_ms),
            allow_long_ttl: false,
            out: out_path.clone(),
        })
        .unwrap_or_else(|e| {
            panic!("command_sign must accept valid embedded bundle case {label}: {e}")
        });
        let doc = load_dsse_doc(&out_path);
        trust
            .open_openc2_command(&doc.to_pb().unwrap(), "agent-1", now_unix + 10)
            .unwrap_or_else(|e| panic!("TrustState must open signed command case {label}: {e}"));
    }
}

#[test]
fn trust_rotate_and_root_recover_reject_invalid_scope_agent_values() {
    let dir = TestDir::new("rotation-scope-agent-validation");
    let (r1_priv, r1_pub, _) = gen_key(&dir, KeyRole::Root, "r1");
    let (cmd_old_priv, cmd_old_pub, _) = gen_key(&dir, KeyRole::Command, "cmd-old");
    let (cmd_new_priv, cmd_new_pub, _) = gen_key(&dir, KeyRole::Command, "cmd-new");
    let (_, cmd_fresh_pub, _) = gen_key(&dir, KeyRole::Command, "cmd-fresh");
    let (_, pol_pub, _) = gen_key(&dir, KeyRole::Policy, "pol");
    let (_, rel_pub, _) = gen_key(&dir, KeyRole::Release, "rel");

    let trust_path = dir.join("trust-state.json");
    root_init(&RootInitRequest {
        threshold: 1,
        root_pubs: vec![r1_pub],
        command_pub: cmd_old_pub,
        policy_pub: pol_pub,
        release_pub: rel_pub,
        epoch: 1,
        min_valid_epoch: None,
        root_version: 1,
        out: trust_path.clone(),
    })
    .unwrap();

    let now_unix = 1_700_000_000i64;
    let now_ms = now_unix * 1_000;

    let bad_scopes = [
        "agent:foo",
        "service:bar",
        "group:dmz",
        "fleet",
        "*",
        "",
        " agent-1 ",
        "agent\x07bad",
        "agent\u{202E}bad",
    ];

    for (idx, bad) in bad_scopes.iter().enumerate() {
        let rot_out = dir.join(&format!("bad-rot-{idx}.dsse.json"));
        assert!(
            trust_rotate(&TrustRotateRequest {
                role: TrustRole::Command,
                new_pub: cmd_new_pub.clone(),
                new_epoch: 2,
                min_valid_epoch: 2,
                old_key: Some(cmd_old_priv.clone()),
                new_key: cmd_new_priv.clone(),
                root_key: None,
                scope_agent: Some((*bad).to_string()),
                ttl_secs: 3_600,
                now_ms: Some(now_ms),
                out: rot_out.clone(),
            })
            .is_err(),
            "trust_rotate must reject invalid --scope-agent {bad:?}"
        );
        assert!(
            !rot_out.exists(),
            "rejected trust_rotate must not write output file for {bad:?}"
        );

        let rec_out = dir.join(&format!("bad-rec-{idx}.dsse.json"));
        assert!(
            root_recover(&RootRecoverRequest {
                new_root_version: 2,
                threshold: None,
                new_root_pubs: vec![],
                new_command_pub: Some(cmd_fresh_pub.clone()),
                new_policy_pub: None,
                new_release_pub: None,
                clear_policy_signer: false,
                clear_release_signer: false,
                new_epoch: Some(1),
                min_valid_epoch: 1,
                key: r1_priv.clone(),
                scope_agent: Some((*bad).to_string()),
                ttl_secs: 3_600,
                now_ms: Some(now_ms),
                out: rec_out.clone(),
            })
            .is_err(),
            "root_recover must reject invalid --scope-agent {bad:?}"
        );
        assert!(
            !rec_out.exists(),
            "rejected root_recover must not write output file for {bad:?}"
        );
    }

    // Verify CLI path also rejects prefixed/reserved/wildcard --scope-agent values.
    for (idx, bad) in ["agent:foo", "service:bar", "fleet", "*"]
        .iter()
        .enumerate()
    {
        let rot_cli_out = dir.join(&format!("bad-rot-cli-{idx}.dsse.json"));
        let rot_args: Vec<String> = [
            "trust-rotate",
            "--role",
            "command",
            "--new-pub",
            cmd_new_pub.to_str().unwrap(),
            "--new-epoch",
            "2",
            "--min-valid-epoch",
            "2",
            "--old-key",
            cmd_old_priv.to_str().unwrap(),
            "--new-key",
            cmd_new_priv.to_str().unwrap(),
            "--scope-agent",
            bad,
            "--now-ms",
            &now_ms.to_string(),
            "--out",
            rot_cli_out.to_str().unwrap(),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert!(
            run_cli(&rot_args).is_err(),
            "CLI trust-rotate must reject --scope-agent {bad:?}"
        );
        assert!(!rot_cli_out.exists());

        let rec_cli_out = dir.join(&format!("bad-rec-cli-{idx}.dsse.json"));
        let rec_args: Vec<String> = [
            "root-recover",
            "--new-root-version",
            "2",
            "--new-command-pub",
            cmd_fresh_pub.to_str().unwrap(),
            "--min-valid-epoch",
            "1",
            "--key",
            r1_priv.to_str().unwrap(),
            "--scope-agent",
            bad,
            "--now-ms",
            &now_ms.to_string(),
            "--out",
            rec_cli_out.to_str().unwrap(),
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert!(
            run_cli(&rec_args).is_err(),
            "CLI root-recover must reject --scope-agent {bad:?}"
        );
        assert!(!rec_cli_out.exists());
    }

    // Positive control: a valid bare agent ID succeeds and matches TrustState::apply_rotation.
    let valid_agent = "550e8400-e29b-41d4-a716-446655440000";
    let ok_rot_out = dir.join("ok-scoped-rot.dsse.json");
    let rot_res = trust_rotate(&TrustRotateRequest {
        role: TrustRole::Command,
        new_pub: cmd_new_pub,
        new_epoch: 2,
        min_valid_epoch: 2,
        old_key: Some(cmd_old_priv),
        new_key: cmd_new_priv,
        root_key: None,
        scope_agent: Some(valid_agent.to_string()),
        ttl_secs: 3_600,
        now_ms: Some(now_ms),
        out: ok_rot_out.clone(),
    })
    .expect("valid bare --scope-agent must succeed for trust_rotate");
    assert_eq!(rot_res.scope, valid_agent);

    let rot_pb = load_dsse_doc(&ok_rot_out).to_pb().unwrap();
    let mut trust_other = load_trust_state(&trust_path);
    assert!(
        trust_other
            .apply_rotation(&rot_pb, "other-agent", now_unix + 5)
            .is_err(),
        "agent-scoped rotation must be rejected by non-matching agent"
    );
    let mut trust_target = load_trust_state(&trust_path);
    trust_target
        .apply_rotation(&rot_pb, valid_agent, now_unix + 5)
        .expect("agent-scoped rotation must apply to matching agent");

    let ok_rec_out = dir.join("ok-scoped-rec.dsse.json");
    let rec_res = root_recover(&RootRecoverRequest {
        new_root_version: 2,
        threshold: None,
        new_root_pubs: vec![],
        new_command_pub: Some(cmd_fresh_pub),
        new_policy_pub: None,
        new_release_pub: None,
        clear_policy_signer: false,
        clear_release_signer: false,
        new_epoch: Some(1),
        min_valid_epoch: 1,
        key: r1_priv,
        scope_agent: Some(valid_agent.to_string()),
        ttl_secs: 3_600,
        now_ms: Some(now_ms),
        out: ok_rec_out.clone(),
    })
    .expect("valid bare --scope-agent must succeed for root_recover");
    assert_eq!(rec_res.scope, valid_agent);

    let rec_pb = load_dsse_doc(&ok_rec_out).to_pb().unwrap();
    assert!(
        trust_other
            .apply_rotation(&rec_pb, "other-agent", now_unix + 5)
            .is_err(),
        "agent-scoped root recovery must be rejected by non-matching agent"
    );
    trust_target
        .apply_rotation(&rec_pb, valid_agent, now_unix + 5)
        .expect("agent-scoped root recovery must apply to matching agent");
}
