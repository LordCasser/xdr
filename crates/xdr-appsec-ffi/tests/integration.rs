use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use xdr_appsec_engine::{
    AppProtectionMode, AppSecPolicy, FrameKind, OCSF_CLASS_ENTRY_PATCH, OCSF_CLASS_RASP_DETECTION,
    RequestContext, SinkPayload, SqlDialect, VERDICT_FLAG_BUDGET_EXCEEDED, VERDICT_FLAG_EMIT_EVENT,
    VERDICT_FLAG_SHOULD_BLOCK, VERDICT_WIRE_LEN, VerdictAction, VerdictWire, WIRE_MAGIC,
    WIRE_VERSION, encode_check_entry_frame, encode_eval_frame,
};
use xdr_appsec_ffi::abi;
use xdr_appsec_ffi::{
    DumpStore, MAX_DUMP_TOTAL_BYTES, MAX_FFI_FRAME_BYTES, MAX_SINGLE_DUMP_BYTES, RaspConfig,
    RaspRuntime,
};
use xdr_proto::{
    DsseDoc, POLICY_KIND_APP, PolicyBundlePayload, RoleKey, RootTrust, TrustRole,
    TrustRotationMode, TrustRotationPayload, TrustState,
    trust::{seal_policy_bundle, seal_trust_rotation},
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_test_dir(prefix: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "xdr-appsec-ffi-{prefix}-{}-{seq}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_trust_and_key(seed: u8) -> (SigningKey, TrustState, String) {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let pk = sk.verifying_key().to_bytes();
    let trust = TrustState {
        root: None,
        command_signer: Some(RoleKey {
            pubkey: pk,
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        policy_signer: None,
        release_signer: None,
    };
    let trust_json = serde_json::to_string(&trust).unwrap();
    (sk, trust, trust_json)
}

fn make_signed_app_policy_dsse(
    sk: &SigningKey,
    scope: &str,
    version: u64,
    mode: AppProtectionMode,
) -> String {
    let mut pol = AppSecPolicy::default_compatible();
    pol.version = version;
    pol.mode = mode;
    let raw_policy = serde_json::to_string(&pol).unwrap();
    let bundle = PolicyBundlePayload {
        scope: scope.to_string(),
        policy_kind: POLICY_KIND_APP.to_string(),
        policy_version: version,
        key_epoch: 1,
        raw_policy,
    };
    let env = seal_policy_bundle(&bundle, sk).unwrap();
    DsseDoc::from_pb(&env).to_json_string().unwrap()
}

fn sqli_frame(route: &str) -> Vec<u8> {
    let req = RequestContext {
        request_id: "req-sqli-1".into(),
        trace_id: "0123456789abcdef0123456789abcdef".into(),
        span_id: "0123456789abcdef".into(),
        client_ip: "198.51.100.42".into(),
        method: "POST".into(),
        path: route.into(),
        route: route.into(),
        param_values: vec!["admin' OR '1'='1".into()],
        ..Default::default()
    };
    let sink = SinkPayload::Sql {
        dialect: SqlDialect::MySql,
        query: "SELECT * FROM users WHERE name = 'admin' OR '1'='1'".into(),
        parameterized: false,
    };
    encode_eval_frame(Some(&req), &sink)
}

// ============================================================================
// 1. Flat C-ABI + Wasm Memory Helper End-to-End Test
// ============================================================================

#[test]
fn c_abi_end_to_end_eval_isolation_dump_events_and_health() {
    assert_eq!(abi::xdr_rasp_abi_version(), 1);

    // Wasm linear-memory alloc/free round-trip
    let buf = abi::xdr_wasm_alloc(128);
    assert!(!buf.is_null());
    unsafe {
        std::ptr::write_bytes(buf, 0xAB, 128);
        abi::xdr_wasm_free(buf, 128);
    }

    // Init with `{}` initializes cleanly with compatible mode and zero background threads
    let cfg = br#"{"runtime_kind":"python","service_name":"checkout-svc"}"#;
    let handle = unsafe { abi::xdr_rasp_init(cfg.as_ptr(), cfg.len()) };
    assert!(!handle.is_null());

    // Malformed TLV frame must fail-open without panicking
    let bad_frame = b"NOT_XDRB";
    let mut verdict_buf = [0u8; VERDICT_WIRE_LEN];
    let rc = unsafe {
        abi::xdr_rasp_eval_tlv(
            handle,
            bad_frame.as_ptr(),
            bad_frame.len(),
            verdict_buf.as_mut_ptr(),
        )
    };
    assert_eq!(rc, 0);
    let vw_bad = VerdictWire::from_bytes(&verdict_buf).unwrap();
    assert_eq!(vw_bad.action, VerdictAction::Allow);
    assert_eq!(vw_bad.flags & VERDICT_FLAG_SHOULD_BLOCK, 0);

    // SQLi frame must block with 403 and enqueue a 6002 OCSF event
    let frame = sqli_frame("/api/login");
    let rc = unsafe {
        abi::xdr_rasp_eval_tlv(
            handle,
            frame.as_ptr(),
            frame.len(),
            verdict_buf.as_mut_ptr(),
        )
    };
    assert_eq!(rc, 0);
    let vw = VerdictWire::from_bytes(&verdict_buf).unwrap();
    assert_eq!(vw.action, VerdictAction::BlockRequest);
    assert_eq!(vw.http_status, 403);
    assert_eq!(vw.class_uid, OCSF_CLASS_RASP_DETECTION);
    assert_ne!(vw.flags & VERDICT_FLAG_SHOULD_BLOCK, 0);
    assert_ne!(vw.flags & VERDICT_FLAG_EMIT_EVENT, 0);

    // Enable workload isolation -> CheckEntry returns CircuitIsolated (503) + 6003 event
    assert_eq!(
        unsafe { abi::xdr_rasp_set_workload_isolation(handle, 1) },
        0
    );
    let entry_frame = encode_check_entry_frame(&RequestContext {
        method: "GET".into(),
        path: "/api/health".into(),
        route: "/api/health".into(),
        ..Default::default()
    });
    let rc = unsafe {
        abi::xdr_rasp_eval_tlv(
            handle,
            entry_frame.as_ptr(),
            entry_frame.len(),
            verdict_buf.as_mut_ptr(),
        )
    };
    assert_eq!(rc, 0);
    let vw_iso = VerdictWire::from_bytes(&verdict_buf).unwrap();
    assert_eq!(vw_iso.action, VerdictAction::CircuitIsolated);
    assert_eq!(vw_iso.http_status, 503);
    assert_eq!(vw_iso.class_uid, OCSF_CLASS_ENTRY_PATCH);
    assert_ne!(vw_iso.flags & VERDICT_FLAG_SHOULD_BLOCK, 0);

    // Stage class dump -> 64-byte lowercase hex SHA-256
    let label = b"com.evil.MemShell";
    let payload = b"\xCA\xFE\xBA\xBE\x00\x00\x00\x34dummy-class";
    let mut id_buf = [0u8; 64];
    let n = unsafe {
        abi::xdr_rasp_stage_class_dump(
            handle,
            label.as_ptr(),
            label.len(),
            payload.as_ptr(),
            payload.len(),
            id_buf.as_mut_ptr(),
            id_buf.len(),
        )
    };
    assert_eq!(n, 64);
    let dump_id = std::str::from_utf8(&id_buf).unwrap();
    let expected_id = xdr_proto::dsse::encode_hex(&Sha256::digest(payload));
    assert_eq!(dump_id, expected_id);

    // Pop JSONL events via C-ABI + verify LAST_LEN fallback
    let mut out_len: usize = 0;
    let ptr = unsafe { abi::xdr_rasp_pop_events_jsonl(handle, 16, &mut out_len) };
    assert!(!ptr.is_null());
    assert!(out_len > 0);
    assert_eq!(abi::xdr_rasp_last_len(), out_len);
    let jsonl = unsafe { std::str::from_utf8(std::slice::from_raw_parts(ptr, out_len)) }
        .unwrap()
        .to_string();
    unsafe { abi::xdr_rasp_free_buf(ptr, out_len) };

    let lines: Vec<&str> = jsonl.lines().collect();
    assert_eq!(lines.len(), 2, "expected 6002 + 6003 events: {jsonl}");
    let ev1: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    let ev2: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(ev1["class_uid"], OCSF_CLASS_RASP_DETECTION);
    assert_eq!(ev1["xdr"]["trace_id"], "0123456789abcdef0123456789abcdef");
    assert_eq!(ev1["xdr"]["attributes"]["runtime_kind"], "python");
    assert_eq!(ev2["class_uid"], OCSF_CLASS_ENTRY_PATCH);
    assert_eq!(
        ev2["xdr"]["attributes"]["enforcement_action"],
        "circuit_isolated"
    );

    // Health JSON via null out_len (Wasm-style LAST_LEN discovery)
    let h_ptr = unsafe { abi::xdr_rasp_health_json(handle, std::ptr::null_mut()) };
    let h_len = abi::xdr_rasp_last_len();
    assert!(!h_ptr.is_null() && h_len > 0);
    let health_str = unsafe { std::str::from_utf8(std::slice::from_raw_parts(h_ptr, h_len)) }
        .unwrap()
        .to_string();
    unsafe { abi::xdr_rasp_free_buf(h_ptr, h_len) };

    let health: serde_json::Value = serde_json::from_str(&health_str).unwrap();
    assert_eq!(health["appliedAppPolicyVersion"], 0);
    assert_eq!(health["appProtectionMode"], "compatible");
    assert_eq!(health["workloadIsolated"], true);
    assert_eq!(health["healthState"], "active");
    assert_eq!(health["decodeErrorCount"], 1);
    assert_eq!(health["policyIntegrityTampered"], false);
    assert_eq!(health["totalEvaluations"], 3);
    assert_eq!(health["totalBlocks"], 2);
    assert_eq!(health["stagedDumps"], 1);
    assert_eq!(health["stagedDumpBytes"], payload.len());

    unsafe { abi::xdr_rasp_shutdown(handle) };
}

// ============================================================================
// 2. Pure-Rust Zero-Header JNI VTable Dispatch End-to-End Test
// ============================================================================

#[test]
fn jni_zero_header_vtable_end_to_end() {
    use abi::jni::{
        JByteArray, JNI_SLOT_EXCEPTION_CHECK, JNI_SLOT_GET_ARRAY_LENGTH,
        JNI_SLOT_GET_BYTE_ARRAY_REGION, JNI_SLOT_NEW_BYTE_ARRAY, JNI_SLOT_SET_BYTE_ARRAY_REGION,
        JSize, JniEnv,
    };
    use std::ffi::c_void;

    unsafe extern "system" fn mock_exception_check(_env: JniEnv) -> u8 {
        0
    }
    unsafe extern "system" fn mock_get_len(_env: JniEnv, arr: JByteArray) -> JSize {
        let v = unsafe { &*(arr as *const Vec<u8>) };
        v.len() as JSize
    }
    unsafe extern "system" fn mock_new_arr(_env: JniEnv, len: JSize) -> JByteArray {
        Box::into_raw(Box::new(vec![0u8; len as usize])) as JByteArray
    }
    unsafe extern "system" fn mock_get_region(
        _env: JniEnv,
        arr: JByteArray,
        start: JSize,
        len: JSize,
        out: *mut i8,
    ) {
        let v = unsafe { &*(arr as *const Vec<u8>) };
        let s = start as usize;
        let l = len as usize;
        unsafe { std::ptr::copy_nonoverlapping(v[s..s + l].as_ptr(), out as *mut u8, l) };
    }
    unsafe extern "system" fn mock_set_region(
        _env: JniEnv,
        arr: JByteArray,
        start: JSize,
        len: JSize,
        src: *const i8,
    ) {
        let v = unsafe { &mut *(arr as *mut Vec<u8>) };
        let s = start as usize;
        let l = len as usize;
        unsafe { std::ptr::copy_nonoverlapping(src as *const u8, v[s..s + l].as_mut_ptr(), l) };
    }

    let mut vtable = [std::ptr::null::<c_void>(); 232];
    vtable[JNI_SLOT_GET_ARRAY_LENGTH] = mock_get_len as *const c_void;
    vtable[JNI_SLOT_NEW_BYTE_ARRAY] = mock_new_arr as *const c_void;
    vtable[JNI_SLOT_GET_BYTE_ARRAY_REGION] = mock_get_region as *const c_void;
    vtable[JNI_SLOT_SET_BYTE_ARRAY_REGION] = mock_set_region as *const c_void;
    vtable[JNI_SLOT_EXCEPTION_CHECK] = mock_exception_check as *const c_void;

    let mut vtable_ptr = vtable.as_ptr();
    let env: JniEnv = (&mut vtable_ptr as *mut *const *const c_void) as JniEnv;
    let cls = std::ptr::null_mut();

    assert_eq!(
        abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_abiVersion(env, cls),
        1
    );

    let cfg_vec = br#"{"runtime_kind":"jvm","service_name":"orders-java"}"#.to_vec();
    let handle = unsafe {
        abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_init(
            env,
            cls,
            (&cfg_vec as *const Vec<u8>) as JByteArray,
        )
    };
    assert_ne!(handle, 0);

    // Apply signed policy via JNI
    let (sk, _, trust_json) = make_trust_and_key(11);
    let dsse_json = make_signed_app_policy_dsse(&sk, "fleet", 3, AppProtectionMode::Enforcing);
    let dsse_vec = dsse_json.into_bytes();
    let trust_vec = trust_json.into_bytes();
    let rc = unsafe {
        abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_applyPolicyDsse(
            env,
            cls,
            handle,
            (&dsse_vec as *const Vec<u8>) as JByteArray,
            (&trust_vec as *const Vec<u8>) as JByteArray,
        )
    };
    assert_eq!(rc, 0);

    // Evaluate SQLi frame via JNI
    let frame = sqli_frame("/jni/search");
    let verdict_arr = unsafe {
        abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_evalTlv(
            env,
            cls,
            handle,
            (&frame as *const Vec<u8>) as JByteArray,
        )
    };
    assert!(!verdict_arr.is_null());
    let verdict_box = unsafe { Box::from_raw(verdict_arr as *mut Vec<u8>) };
    let vw = VerdictWire::from_bytes(&verdict_box).unwrap();
    assert_eq!(vw.action, VerdictAction::BlockRequest);
    assert_eq!(vw.http_status, 403);

    // Stage class dump via JNI
    let label = b"org.evil.InjectedFilter".to_vec();
    let data = b"bytecode-payload-jvm".to_vec();
    let dump_arr = unsafe {
        abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_stageClassDump(
            env,
            cls,
            handle,
            (&label as *const Vec<u8>) as JByteArray,
            (&data as *const Vec<u8>) as JByteArray,
        )
    };
    let dump_box = unsafe { Box::from_raw(dump_arr as *mut Vec<u8>) };
    assert_eq!(dump_box.len(), 64);

    // Health JSON via JNI
    let health_arr =
        unsafe { abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_healthJson(env, cls, handle) };
    let health_box = unsafe { Box::from_raw(health_arr as *mut Vec<u8>) };
    let health: serde_json::Value = serde_json::from_slice(&health_box).unwrap();
    assert_eq!(health["appliedAppPolicyVersion"], 3);
    assert_eq!(health["appProtectionMode"], "enforcing");
    assert_eq!(health["stagedDumps"], 1);

    // Pop events via JNI
    let ev_arr = unsafe {
        abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_popEventsJsonl(env, cls, handle, 10)
    };
    let ev_box = unsafe { Box::from_raw(ev_arr as *mut Vec<u8>) };
    assert!(!ev_box.is_empty());

    // Set isolation and shut down via JNI
    assert_eq!(
        unsafe {
            abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_setWorkloadIsolation(env, cls, handle, 1)
        },
        0
    );
    unsafe { abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_shutdown(env, cls, handle) };
}

// ============================================================================
// 3. DSSE Ed25519 Signature Acceptance, Tamper Rejection & Monotonic Rollback
// ============================================================================

#[test]
fn dsse_policy_verification_rejects_missing_trust_tamper_and_rollback() {
    let (sk, _, trust_json) = make_trust_and_key(21);
    let (wrong_sk, _, _) = make_trust_and_key(99);

    // Runtime without TrustState MUST reject applying DSSE policy
    let rt_no_trust = RaspRuntime::from_json_str("{}").unwrap();
    let v1_dsse = make_signed_app_policy_dsse(&sk, "fleet", 1, AppProtectionMode::Enforcing);
    let err = rt_no_trust.apply_policy_dsse(&v1_dsse, None).unwrap_err();
    assert!(err.contains("TrustState"), "{err}");

    // Runtime with TrustState accepts valid v2
    let rt = RaspRuntime::new(RaspConfig {
        agent_id: "app-node-1".into(),
        trust_state_json: trust_json.clone(),
        ..Default::default()
    })
    .unwrap();

    let v2_dsse = make_signed_app_policy_dsse(&sk, "app-node-1", 2, AppProtectionMode::Enforcing);
    assert_eq!(rt.apply_policy_dsse(&v2_dsse, None).unwrap(), 2);
    assert_eq!(rt.applied_app_policy_version(), 2);
    assert_eq!(rt.app_protection_mode(), "enforcing");

    // Reject monotonic rollback (v1 < v2) and replay (v2 == v2)
    assert!(rt.apply_policy_dsse(&v1_dsse, None).is_err());
    assert!(rt.apply_policy_dsse(&v2_dsse, None).is_err());

    // Reject wrong signing key on v3
    let bad_key_v3 =
        make_signed_app_policy_dsse(&wrong_sk, "fleet", 3, AppProtectionMode::ObserveOnly);
    assert!(rt.apply_policy_dsse(&bad_key_v3, None).is_err());

    // Reject wrong scope on v3
    let bad_scope_v3 =
        make_signed_app_policy_dsse(&sk, "other-agent-9", 3, AppProtectionMode::ObserveOnly);
    assert!(rt.apply_policy_dsse(&bad_scope_v3, None).is_err());

    // Reject tampered payload byte on v3
    let v3_dsse = make_signed_app_policy_dsse(&sk, "fleet", 3, AppProtectionMode::ObserveOnly);
    let mut doc = DsseDoc::from_json_str(&v3_dsse).unwrap();
    let mut env = doc.to_pb().unwrap();
    env.payload[0] ^= 0x01;
    doc = DsseDoc::from_pb(&env);
    assert!(
        rt.apply_policy_dsse(&doc.to_json_string().unwrap(), None)
            .is_err()
    );

    // Valid v3 succeeds and switches mode to observe_only
    assert_eq!(rt.apply_policy_dsse(&v3_dsse, None).unwrap(), 3);
    assert_eq!(rt.app_protection_mode(), "observe_only");
}

// ============================================================================
// 4. Boot-Time Persisted `app-policy.dsse.json` Verification & Tamper Detection
// ============================================================================

#[test]
fn boot_time_persisted_policy_reverification_and_tamper_detection() {
    let dir = temp_test_dir("boot-tamper");
    let (sk, _, trust_json) = make_trust_and_key(33);

    // Step 1: Boot runtime 1, apply signed v4 (enforcing), verify file persisted on disk
    let cfg = RaspConfig {
        agent_id: "app-boot-1".into(),
        state_dir: dir.to_string_lossy().to_string(),
        trust_state_json: trust_json.clone(),
        ..Default::default()
    };
    let rt1 = RaspRuntime::new(cfg.clone()).unwrap();
    let v4_dsse = make_signed_app_policy_dsse(&sk, "fleet", 4, AppProtectionMode::Enforcing);
    assert_eq!(rt1.apply_policy_dsse(&v4_dsse, None).unwrap(), 4);
    let persisted_path = dir.join("app-policy.dsse.json");
    assert!(persisted_path.exists());
    rt1.shutdown();

    // Step 2: Reboot runtime 2 from same state_dir -> automatically re-verifies & restores v4
    let rt2 = RaspRuntime::new(cfg.clone()).unwrap();
    assert_eq!(rt2.applied_app_policy_version(), 4);
    assert_eq!(rt2.app_protection_mode(), "enforcing");
    assert!(!rt2.is_policy_tampered());
    let h2: serde_json::Value = serde_json::from_str(&rt2.health_json()).unwrap();
    assert_eq!(h2["healthState"], "active");
    assert_eq!(h2["policyIntegrityTampered"], false);
    rt2.shutdown();

    // Step 3: Tamper `app-policy.dsse.json` on disk (swap payload to unsigned observe_only)
    let raw = fs::read_to_string(&persisted_path).unwrap();
    let mut doc = DsseDoc::from_json_str(&raw).unwrap();
    let mut env = doc.to_pb().unwrap();
    env.payload.push(b' ');
    doc = DsseDoc::from_pb(&env);
    fs::write(&persisted_path, doc.to_json_string().unwrap()).unwrap();

    // Step 4: Reboot runtime 3 -> MUST reject tampered file, fall back to compatible, mark degraded
    let rt3 = RaspRuntime::new(cfg).unwrap();
    assert_eq!(rt3.applied_app_policy_version(), 0);
    assert_eq!(rt3.app_protection_mode(), "compatible");
    assert!(rt3.is_policy_tampered());
    let h3: serde_json::Value = serde_json::from_str(&rt3.health_json()).unwrap();
    assert_eq!(h3["healthState"], "degraded");
    assert_eq!(h3["policyIntegrityTampered"], true);
    let events = rt3.pop_events_jsonl(10);
    assert!(
        events.contains("policy.dsse_integrity_failed"),
        "expected integrity tamper alert event: {events}"
    );
    rt3.shutdown();

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 5. Unsigned Local Dev Policy Gate + Fuel Exhaustion Degraded Health
// ============================================================================

#[test]
fn unsigned_local_policy_gate_and_fuel_budget_degraded_health() {
    let mut observe_pol = AppSecPolicy::default_compatible();
    observe_pol.mode = AppProtectionMode::ObserveOnly;
    let observe_json = serde_json::to_string(&observe_pol).unwrap();

    // Default `allow_unsigned_local_policy = false` ignores `initial_policy_json`
    let rt_ignored = RaspRuntime::new(RaspConfig {
        initial_policy_json: observe_json.clone(),
        allow_unsigned_local_policy: false,
        ..Default::default()
    })
    .unwrap();
    assert_eq!(rt_ignored.app_protection_mode(), "compatible");

    // With `allow_unsigned_local_policy = true`, local policy applies (with tight fuel budget)
    let mut tiny_fuel = AppSecPolicy::default_compatible();
    tiny_fuel.fuel_budget = 64; // MIN_FUEL_BUDGET
    let rt_fuel = RaspRuntime::new(RaspConfig {
        initial_policy_json: serde_json::to_string(&tiny_fuel).unwrap(),
        allow_unsigned_local_policy: true,
        ..Default::default()
    })
    .unwrap();

    // Long SQL query exceeds 64 fuel units -> FailOpenBudget increments budgetExceededCount
    let huge_query = format!(
        "SELECT {} FROM t",
        (0..200)
            .map(|i| format!("c{i}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let frame = encode_eval_frame(
        None,
        &SinkPayload::Sql {
            dialect: SqlDialect::Ansi,
            query: huge_query,
            parameterized: false,
        },
    );
    let vw = VerdictWire::from_bytes(&rt_fuel.eval_tlv(&frame)).unwrap();
    assert_eq!(vw.action, VerdictAction::FailOpenBudget);
    assert_ne!(vw.flags & VERDICT_FLAG_BUDGET_EXCEEDED, 0);
    assert_eq!(vw.flags & VERDICT_FLAG_SHOULD_BLOCK, 0);

    let health: serde_json::Value = serde_json::from_str(&rt_fuel.health_json()).unwrap();
    assert_eq!(health["budgetExceededCount"], 1);
    assert_eq!(health["healthState"], "degraded");
}

// ============================================================================
// 6. DumpStore SHA-256 Dedup, 64 MiB LRU Eviction & Disk Staging
// ============================================================================

#[test]
fn dump_store_deduplicates_and_evicts_lru_above_64_mib() {
    let dir = temp_test_dir("dump-lru");
    let mut store = DumpStore::new(Some(dir.clone()));

    // Empty and >4 MiB rejected
    assert!(store.stage("empty", &[]).is_err());
    assert!(
        store
            .stage("oversized", &vec![0x55; MAX_SINGLE_DUMP_BYTES + 1])
            .is_err()
    );

    // Stage 16 x 4 MiB = exact 64 MiB capacity
    let mut ids = Vec::new();
    for i in 0u8..16 {
        let mut blob = vec![i; MAX_SINGLE_DUMP_BYTES];
        blob[0] = i;
        blob[1] = 0xEE;
        let id = store.stage(&format!("class-{i}"), &blob).unwrap();
        assert_eq!(id.len(), 64);
        assert!(dir.join(format!("{id}.bin")).exists());
        ids.push((id, blob));
    }
    assert_eq!(store.len(), 16);
    assert_eq!(store.total_bytes(), MAX_DUMP_TOTAL_BYTES);

    // Re-staging entry #0 deduplicates (no memory increase) AND refreshes its LRU position!
    let dup_id = store.stage("class-0-again", &ids[0].1).unwrap();
    assert_eq!(dup_id, ids[0].0);
    assert_eq!(store.len(), 16);
    assert_eq!(store.total_bytes(), MAX_DUMP_TOTAL_BYTES);

    // Staging entry #16 (4 MiB) must evict #1 (now oldest!), NOT #0!
    let blob16 = vec![0x99u8; MAX_SINGLE_DUMP_BYTES];
    let id16 = store.stage("class-16", &blob16).unwrap();
    assert_eq!(store.len(), 16);
    assert_eq!(store.total_bytes(), MAX_DUMP_TOTAL_BYTES);
    assert!(
        store.get(&ids[0].0).is_some(),
        "#0 should survive via LRU refresh"
    );
    assert!(
        store.get(&ids[1].0).is_none(),
        "#1 should be evicted as oldest"
    );
    assert!(!dir.join(format!("{}.bin", ids[1].0)).exists());
    assert!(store.get(&id16).is_some());

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 7–10. Transport Integration Tests (Hyper Mock Servers + Static Hot-Reload)
// ============================================================================

#[cfg(feature = "transport")]
mod transport_tests {
    use super::*;

    use std::collections::{BTreeMap, HashMap};
    use std::io::Read;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use flate2::read::GzDecoder;
    use http_body_util::{BodyExt, Full};
    use hyper::body::{Bytes, Incoming};
    use hyper::service::service_fn;
    use hyper::{Request, Response};
    use hyper_util::rt::TokioIo;
    use prost::Message;
    use tokio::net::TcpListener;
    use xdr_proto::pb::otel::collector::logs::v1::ExportLogsServiceRequest;
    use xdr_proto::{
        HttpEnrollRequest, HttpEnrollResponse, HttpPollRequest, HttpPollResponse,
        HttpReceiptsRequest, HttpReceiptsResponse, OpenC2Action, OpenC2ArtifactSourceKind,
        OpenC2ArtifactSpec, OpenC2CommandEnvelope, OpenC2Receipt, OpenC2Target, pb,
        trust::seal_openc2_command,
    };

    static ARTIFACT_HTTP_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct InsecureArtifactHttpEnvGuard {
        prev: Option<std::ffi::OsString>,
    }

    impl InsecureArtifactHttpEnvGuard {
        fn set(val: Option<&str>) -> Self {
            let prev = std::env::var_os("XDR_ALLOW_INSECURE_ARTIFACT_HTTP");
            // SAFETY: Protected by `ARTIFACT_HTTP_ENV_LOCK` across all artifact-upload tests in
            // this integration test binary.
            unsafe {
                match val {
                    Some(v) => std::env::set_var("XDR_ALLOW_INSECURE_ARTIFACT_HTTP", v),
                    None => std::env::remove_var("XDR_ALLOW_INSECURE_ARTIFACT_HTTP"),
                }
            }
            Self { prev }
        }
    }

    impl Drop for InsecureArtifactHttpEnvGuard {
        fn drop(&mut self) {
            // SAFETY: Protected by `ARTIFACT_HTTP_ENV_LOCK`.
            unsafe {
                match self.prev.as_deref() {
                    Some(v) => std::env::set_var("XDR_ALLOW_INSECURE_ARTIFACT_HTTP", v),
                    None => std::env::remove_var("XDR_ALLOW_INSECURE_ARTIFACT_HTTP"),
                }
            }
        }
    }

    #[tokio::test]
    async fn dump_store_presigned_put_raw_gzip_dedup_header_guards_and_redirect_rejection() {
        let _env_lock = ARTIFACT_HTTP_ENV_LOCK.lock().await;
        let _env_guard = InsecureArtifactHttpEnvGuard::set(Some("1"));

        #[derive(Clone, Default)]
        struct CapturedPut {
            path: String,
            headers: HashMap<String, String>,
            body: Vec<u8>,
        }

        let captured: Arc<Mutex<Vec<CapturedPut>>> = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let cap_srv = Arc::clone(&captured);
        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let cap_conn = Arc::clone(&cap_srv);
                tokio::spawn(async move {
                    let io = TokioIo::new(tcp);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: Request<Incoming>| {
                                let cap_req = Arc::clone(&cap_conn);
                                async move {
                                    let path = req.uri().path().to_string();
                                    let headers: HashMap<String, String> = req
                                        .headers()
                                        .iter()
                                        .map(|(k, v)| {
                                            (
                                                k.as_str().to_ascii_lowercase(),
                                                v.to_str().unwrap_or("").to_string(),
                                            )
                                        })
                                        .collect();
                                    let body = req.collect().await.unwrap().to_bytes().to_vec();
                                    cap_req.lock().unwrap().push(CapturedPut {
                                        path: path.clone(),
                                        headers,
                                        body,
                                    });
                                    if path == "/redirect" {
                                        Ok::<_, hyper::Error>(
                                            Response::builder()
                                                .status(302)
                                                .header("Location", "http://169.254.169.254/latest")
                                                .body(Full::new(Bytes::new()))
                                                .unwrap(),
                                        )
                                    } else {
                                        Ok::<_, hyper::Error>(
                                            Response::builder()
                                                .status(200)
                                                .body(Full::new(Bytes::from_static(b"ok")))
                                                .unwrap(),
                                        )
                                    }
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let mut store = DumpStore::new(None);
        let raw_payload = b"CAFEBABE-RUNTIME-CLASS-BYTECODE-".repeat(128);
        let expected_raw_sha = xdr_proto::dsse::encode_hex(&Sha256::digest(&raw_payload));
        let dump_id = store.stage("com.acme.DynamicShell", &raw_payload).unwrap();
        assert_eq!(dump_id, expected_raw_sha);

        // Missing dump returns explicit error
        let missing_err = store
            .upload_artifact(&pb::ArtifactRequest {
                source_kind: pb::ArtifactSourceKind::RuntimeClassDump as i32,
                artifact_id: "0".repeat(64),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(missing_err.contains("未找到"), "{missing_err}");

        // 1. Identity raw PUT with custom signed header
        let mut custom_headers = HashMap::new();
        custom_headers.insert("x-amz-meta-case".into(), "inc-42".into());
        let r_raw = store
            .upload_artifact(&pb::ArtifactRequest {
                source_kind: pb::ArtifactSourceKind::RuntimeClassDump as i32,
                artifact_id: dump_id.clone(),
                upload_url: format!("http://{addr}/raw-put?sig=abc"),
                upload_headers: custom_headers,
                max_bytes: 0,
                compress_gzip: false,
                expected_sha256: String::new(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(r_raw.sha256, expected_raw_sha);
        assert_eq!(r_raw.raw_bytes, raw_payload.len() as u64);
        assert_eq!(r_raw.uploaded_bytes, raw_payload.len() as u64);
        assert_eq!(r_raw.codec, "identity");
        assert_eq!(r_raw.http_status, 200);
        assert!(!r_raw.deduplicated);

        // 2. Gzip PUT: raw sha256 preserved, uploaded body decompresses to exact original bytes
        let r_gz = store
            .upload_artifact(&pb::ArtifactRequest {
                source_kind: pb::ArtifactSourceKind::RuntimeClassDump as i32,
                artifact_id: dump_id.clone(),
                upload_url: format!("http://{addr}/gz-put"),
                compress_gzip: true,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(r_gz.sha256, expected_raw_sha);
        assert_eq!(r_gz.raw_bytes, raw_payload.len() as u64);
        assert!(r_gz.uploaded_bytes < r_gz.raw_bytes);
        assert_eq!(r_gz.codec, "gzip");
        assert_eq!(r_gz.http_status, 200);
        assert!(!r_gz.deduplicated);

        // 3. Deduplication short-circuit when expected_sha256 matches
        let before_count = captured.lock().unwrap().len();
        let r_dedup = store
            .upload_artifact(&pb::ArtifactRequest {
                source_kind: pb::ArtifactSourceKind::RuntimeClassDump as i32,
                artifact_id: dump_id.clone(),
                upload_url: format!("http://{addr}/should-not-hit"),
                expected_sha256: expected_raw_sha.to_ascii_uppercase(),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(r_dedup.deduplicated);
        assert_eq!(r_dedup.uploaded_bytes, 0);
        assert_eq!(r_dedup.http_status, 0);
        assert_eq!(captured.lock().unwrap().len(), before_count);

        // 4. 3xx redirect response MUST be rejected
        let redirect_err = store
            .upload_artifact(&pb::ArtifactRequest {
                source_kind: pb::ArtifactSourceKind::RuntimeClassDump as i32,
                artifact_id: dump_id.clone(),
                upload_url: format!("http://{addr}/redirect"),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(redirect_err.contains("重定向"), "{redirect_err}");

        // 5. Reject CRLF injection and forbidden headers before connecting
        let crlf_err = store
            .upload_artifact(&pb::ArtifactRequest {
                source_kind: pb::ArtifactSourceKind::RuntimeClassDump as i32,
                artifact_id: dump_id.clone(),
                upload_url: format!("http://{addr}/ok\r\nX-Evil: 1"),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(crlf_err.contains("控制字符"), "{crlf_err}");

        let mut bad_hdrs = HashMap::new();
        bad_hdrs.insert("Host".into(), "evil.example".into());
        let forbidden_err = store
            .upload_artifact(&pb::ArtifactRequest {
                source_kind: pb::ArtifactSourceKind::RuntimeClassDump as i32,
                artifact_id: dump_id,
                upload_url: format!("http://{addr}/ok"),
                upload_headers: bad_hdrs,
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(forbidden_err.contains("禁止覆盖"), "{forbidden_err}");

        // Verify captured raw & gzip bodies on mock server
        let caps = captured.lock().unwrap().clone();
        assert_eq!(caps[0].path, "/raw-put");
        assert_eq!(caps[0].body, raw_payload);
        assert_eq!(
            caps[0].headers.get("x-amz-meta-case").map(String::as_str),
            Some("inc-42")
        );
        assert_eq!(caps[1].path, "/gz-put");
        assert_eq!(
            caps[1].headers.get("content-encoding").map(String::as_str),
            Some("gzip")
        );
        let mut decoder = GzDecoder::new(caps[1].body.as_slice());
        let mut gunzipped = Vec::new();
        decoder.read_to_end(&mut gunzipped).unwrap();
        assert_eq!(gunzipped, raw_payload);

        server.abort();
    }

    #[test]
    fn jsonl_sink_writes_ocsf_lines_via_background_worker() {
        let dir = temp_test_dir("jsonl-sink");
        let jsonl_path = dir.join("rasp-events.jsonl");

        let rt = RaspRuntime::new(RaspConfig {
            agent_id: "rasp-jsonl-1".into(),
            service_name: "billing-api".into(),
            runtime_kind: "nodejs".into(),
            data_sink: "jsonl".into(),
            jsonl_path: jsonl_path.to_string_lossy().to_string(),
            flush_interval_ms: 40,
            ..Default::default()
        })
        .unwrap();

        let vw = VerdictWire::from_bytes(&rt.eval_tlv(&sqli_frame("/api/pay"))).unwrap();
        assert_eq!(vw.action, VerdictAction::BlockRequest);

        // Wait up to 3s for background flush (and shutdown flushes any remaining)
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !jsonl_path.exists() {
            std::thread::sleep(Duration::from_millis(25));
        }
        rt.shutdown();

        let content = fs::read_to_string(&jsonl_path).unwrap();
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 1, "expected 1 JSONL line: {content}");
        let parsed: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(parsed["class_uid"], OCSF_CLASS_RASP_DETECTION);
        assert_eq!(parsed["xdr"]["agent_id"], "rasp-jsonl-1");
        assert_eq!(parsed["xdr"]["attributes"]["runtime_kind"], "nodejs");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn otlp_http_sink_posts_protobuf_logs_to_local_hyper_mock() {
        let received: Arc<Mutex<Vec<ExportLogsServiceRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let rec_srv = Arc::clone(&received);
        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let rec_conn = Arc::clone(&rec_srv);
                tokio::spawn(async move {
                    let io = TokioIo::new(tcp);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: Request<Incoming>| {
                                let rec_req = Arc::clone(&rec_conn);
                                async move {
                                    assert_eq!(req.uri().path(), "/v1/logs");
                                    assert_eq!(
                                        req.headers()
                                            .get("content-type")
                                            .and_then(|v| v.to_str().ok()),
                                        Some("application/x-protobuf")
                                    );
                                    let bytes = req.collect().await.unwrap().to_bytes();
                                    let decoded =
                                        ExportLogsServiceRequest::decode(bytes.as_ref()).unwrap();
                                    rec_req.lock().unwrap().push(decoded);
                                    Ok::<_, hyper::Error>(
                                        Response::builder()
                                            .status(200)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap(),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let rt = RaspRuntime::new(RaspConfig {
            agent_id: "rasp-otlp-1".into(),
            service_name: "auth-service".into(),
            runtime_kind: "golang".into(),
            data_sink: "otlp-http".into(),
            otlp_endpoint: format!("http://{addr}"),
            flush_interval_ms: 40,
            ..Default::default()
        })
        .unwrap();

        let vw = VerdictWire::from_bytes(&rt.eval_tlv(&sqli_frame("/api/auth"))).unwrap();
        assert_eq!(vw.action, VerdictAction::BlockRequest);

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && received.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        tokio::task::spawn_blocking(move || rt.shutdown())
            .await
            .unwrap();

        let reqs = received.lock().unwrap().clone();
        assert!(!reqs.is_empty(), "expected at least 1 OTLP/HTTP export");
        let rl = &reqs[0].resource_logs[0];
        let res_attrs = &rl.resource.as_ref().unwrap().attributes;
        assert!(
            res_attrs.iter().any(|kv| {
                kv.key == "xdr.probe_layer"
                    && matches!(
                        kv.value.as_ref().and_then(|v| v.value.as_ref()),
                        Some(xdr_proto::pb::otel::common::v1::any_value::Value::StringValue(s)) if s == "application"
                    )
            }),
            "OTLP Resource must carry xdr.probe_layer=application"
        );
        let log_rec = &rl.scope_logs[0].log_records[0];
        assert_eq!(log_rec.trace_id.len(), 16);
        assert_eq!(log_rec.span_id.len(), 8);
        assert!(log_rec.attributes.iter().any(|kv| kv.key == "rule_id"));
        assert!(log_rec.attributes.iter().any(|kv| kv.key == "ioa_id"));

        server.abort();
    }

    #[test]
    fn static_dsse_policy_file_hot_reloads_on_update() {
        let dir = temp_test_dir("static-reload");
        let policy_path = dir.join("static-policy.dsse.json");
        let (sk, _, trust_json) = make_trust_and_key(55);

        let v1 = make_signed_app_policy_dsse(&sk, "fleet", 1, AppProtectionMode::ObserveOnly);
        fs::write(&policy_path, &v1).unwrap();

        let rt = RaspRuntime::new(RaspConfig {
            agent_id: "rasp-static-1".into(),
            control_mode: "static".into(),
            static_policy_dsse_path: policy_path.to_string_lossy().to_string(),
            trust_state_json: trust_json,
            poll_interval_ms: 35,
            ..Default::default()
        })
        .unwrap();

        assert_eq!(rt.applied_app_policy_version(), 1);
        assert_eq!(rt.app_protection_mode(), "observe_only");

        // Hot-update static DSSE file to v2 (enforcing)
        let v2 = make_signed_app_policy_dsse(&sk, "fleet", 2, AppProtectionMode::Enforcing);
        fs::write(&policy_path, &v2).unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && rt.applied_app_policy_version() < 2 {
            std::thread::sleep(Duration::from_millis(25));
        }

        assert_eq!(rt.applied_app_policy_version(), 2);
        assert_eq!(rt.app_protection_mode(), "enforcing");

        rt.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn https_json_control_plane_enroll_poll_dsse_commands_and_two_phase_receipts() {
        let _env_lock = ARTIFACT_HTTP_ENV_LOCK.lock().await;
        let _env_guard = InsecureArtifactHttpEnvGuard::set(Some("1"));

        let (sk, _, trust_json) = make_trust_and_key(77);
        let (attacker_sk, _, _) = make_trust_and_key(88);

        let enrolled_reqs: Arc<Mutex<Vec<HttpEnrollRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let receipts_recv: Arc<Mutex<Vec<OpenC2Receipt>>> = Arc::new(Mutex::new(Vec::new()));
        let uploaded_dumps: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let dump_payload = b"dynamic-class-dump-via-https-json".to_vec();
        let dump_sha = xdr_proto::dsse::encode_hex(&Sha256::digest(&dump_payload));

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let v5_dsse_str =
            make_signed_app_policy_dsse(&sk, "rasp-ctrl-1", 5, AppProtectionMode::Enforcing);
        let v5_doc = DsseDoc::from_json_str(&v5_dsse_str).unwrap();

        // 1. Unauthenticated (wrong signer) command -> MUST be silently dropped, ZERO receipt!
        let bad_cmd_id = "00000000-0000-4000-8000-000000000501";
        let pol_cmd_id = "00000000-0000-4000-8000-000000000502";
        let iso_cmd_id = "00000000-0000-4000-8000-000000000503";
        let dump_cmd_id = "00000000-0000-4000-8000-000000000504";

        let bad_cmd = OpenC2CommandEnvelope {
            command_id: bad_cmd_id.into(),
            target_agent_id: "rasp-ctrl-1".into(),
            issued_unix: now - 5,
            expires_unix: now + 300,
            key_epoch: 1,
            action: OpenC2Action::Contain,
            target: OpenC2Target::XdrWorkload { isolated: true },
            args: BTreeMap::new(),
        };
        let bad_doc = DsseDoc::from_pb(&seal_openc2_command(&bad_cmd, &attacker_sk).unwrap());

        // 2. Valid APPLY_APP_POLICY v5
        let pol_cmd = OpenC2CommandEnvelope {
            command_id: pol_cmd_id.into(),
            target_agent_id: "rasp-ctrl-1".into(),
            issued_unix: now - 5,
            expires_unix: now + 300,
            key_epoch: 1,
            action: OpenC2Action::Update,
            target: OpenC2Target::XdrAppPolicy {
                policy_json: String::new(),
                policy_version: 5,
                bundle_dsse: Some(v5_doc),
            },
            args: BTreeMap::new(),
        };
        let pol_doc = DsseDoc::from_pb(&seal_openc2_command(&pol_cmd, &sk).unwrap());

        // 3. Valid SET_WORKLOAD_ISOLATION true
        let iso_cmd = OpenC2CommandEnvelope {
            command_id: iso_cmd_id.into(),
            target_agent_id: "rasp-ctrl-1".into(),
            issued_unix: now - 5,
            expires_unix: now + 300,
            key_epoch: 1,
            action: OpenC2Action::Contain,
            target: OpenC2Target::XdrWorkload { isolated: true },
            args: BTreeMap::new(),
        };
        let iso_doc = DsseDoc::from_pb(&seal_openc2_command(&iso_cmd, &sk).unwrap());

        // 4. Valid FETCH_ARTIFACT (RUNTIME_CLASS_DUMP) uploading to /s3/dump
        let dump_cmd = OpenC2CommandEnvelope {
            command_id: dump_cmd_id.into(),
            target_agent_id: "rasp-ctrl-1".into(),
            issued_unix: now - 5,
            expires_unix: now + 300,
            key_epoch: 1,
            action: OpenC2Action::Copy,
            target: OpenC2Target::XdrArtifact(OpenC2ArtifactSpec {
                source_kind: OpenC2ArtifactSourceKind::RuntimeClassDump,
                path: String::new(),
                pid: 0,
                process_guid: String::new(),
                container_id: String::new(),
                artifact_id: dump_sha.clone(),
                upload_url: format!("http://{addr}/s3/dump"),
                upload_headers: BTreeMap::new(),
                max_bytes: 0,
                compress_gzip: false,
                expected_sha256: String::new(),
            }),
            args: BTreeMap::new(),
        };
        let dump_doc = DsseDoc::from_pb(&seal_openc2_command(&dump_cmd, &sk).unwrap());

        let dump_staged = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let poll_delivered = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let commands_once = Arc::new(vec![bad_doc, pol_doc, iso_doc, dump_doc]);

        let enrolled_srv = Arc::clone(&enrolled_reqs);
        let receipts_srv = Arc::clone(&receipts_recv);
        let dumps_srv = Arc::clone(&uploaded_dumps);
        let staged_srv = Arc::clone(&dump_staged);
        let delivered_srv = Arc::clone(&poll_delivered);
        let cmds_srv = Arc::clone(&commands_once);

        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let e_c = Arc::clone(&enrolled_srv);
                let r_c = Arc::clone(&receipts_srv);
                let d_c = Arc::clone(&dumps_srv);
                let s_c = Arc::clone(&staged_srv);
                let del_c = Arc::clone(&delivered_srv);
                let c_c = Arc::clone(&cmds_srv);
                tokio::spawn(async move {
                    let io = TokioIo::new(tcp);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: Request<Incoming>| {
                                let e_r = Arc::clone(&e_c);
                                let r_r = Arc::clone(&r_c);
                                let d_r = Arc::clone(&d_c);
                                let s_r = Arc::clone(&s_c);
                                let del_r = Arc::clone(&del_c);
                                let c_r = Arc::clone(&c_c);
                                async move {
                                    let path = req.uri().path().to_string();
                                    let body = req.collect().await.unwrap().to_bytes();
                                    match path.as_str() {
                                        "/v1/xdr/enroll" => {
                                            let parsed: HttpEnrollRequest =
                                                serde_json::from_slice(&body).unwrap();
                                            e_r.lock().unwrap().push(parsed);
                                            let resp = HttpEnrollResponse {
                                                agent_id: "rasp-ctrl-1".into(),
                                                ..Default::default()
                                            };
                                            Ok::<_, hyper::Error>(
                                                Response::builder()
                                                    .status(200)
                                                    .body(Full::new(Bytes::from(
                                                        serde_json::to_vec(&resp).unwrap(),
                                                    )))
                                                    .unwrap(),
                                            )
                                        }
                                        "/v1/xdr/poll" => {
                                            let _parsed: HttpPollRequest =
                                                serde_json::from_slice(&body).unwrap();
                                            let send_cmds = s_r.load(Ordering::Acquire)
                                                && !del_r.swap(true, Ordering::AcqRel);
                                            let resp = HttpPollResponse {
                                                commands: if send_cmds {
                                                    (*c_r).clone()
                                                } else {
                                                    Vec::new()
                                                },
                                                trust_rotation_dsse: None,
                                                config_bundle_dsse: None,
                                                policy_bundle_dsse: None,
                                                release_manifest_dsse: None,
                                                app_policy_bundle_dsse: None,
                                                network_policy_bundle_dsse: None,
                                                workload_isolated: None,
                                                next_poll_secs: None,
                                            };
                                            Ok::<_, hyper::Error>(
                                                Response::builder()
                                                    .status(200)
                                                    .body(Full::new(Bytes::from(
                                                        serde_json::to_vec(&resp).unwrap(),
                                                    )))
                                                    .unwrap(),
                                            )
                                        }
                                        "/v1/xdr/receipts" => {
                                            let parsed: HttpReceiptsRequest =
                                                serde_json::from_slice(&body).unwrap();
                                            let acked: Vec<String> = parsed
                                                .receipts
                                                .iter()
                                                .map(|r| r.command_id.clone())
                                                .collect();
                                            r_r.lock().unwrap().extend(parsed.receipts);
                                            let resp = HttpReceiptsResponse {
                                                acked_command_ids: acked,
                                                rejected_command_ids: Vec::new(),
                                            };
                                            Ok::<_, hyper::Error>(
                                                Response::builder()
                                                    .status(200)
                                                    .body(Full::new(Bytes::from(
                                                        serde_json::to_vec(&resp).unwrap(),
                                                    )))
                                                    .unwrap(),
                                            )
                                        }
                                        "/s3/dump" => {
                                            d_r.lock().unwrap().push(body.to_vec());
                                            Ok::<_, hyper::Error>(
                                                Response::builder()
                                                    .status(200)
                                                    .body(Full::new(Bytes::new()))
                                                    .unwrap(),
                                            )
                                        }
                                        _ => Ok::<_, hyper::Error>(
                                            Response::builder()
                                                .status(404)
                                                .body(Full::new(Bytes::new()))
                                                .unwrap(),
                                        ),
                                    }
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let rt = RaspRuntime::new(RaspConfig {
            agent_id: "rasp-ctrl-1".into(),
            service_name: "payments-api".into(),
            runtime_kind: "jvm".into(),
            runtime_version: "21.0.3".into(),
            control_mode: "https-json".into(),
            control_endpoint: format!("http://{addr}"),
            trust_state_json: trust_json,
            poll_interval_ms: 40,
            ..Default::default()
        })
        .unwrap();

        // Stage the class dump before releasing the poll command batch
        assert_eq!(
            rt.stage_class_dump("com.evil.Shell", &dump_payload)
                .unwrap(),
            dump_sha
        );
        dump_staged.store(true, Ordering::Release);

        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline && receipts_recv.lock().unwrap().len() < 3 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        assert_eq!(rt.applied_app_policy_version(), 5);
        assert_eq!(rt.app_protection_mode(), "enforcing");
        assert!(rt.is_workload_isolated());

        let enrolls = enrolled_reqs.lock().unwrap().clone();
        assert!(!enrolls.is_empty());
        assert_eq!(enrolls[0].probe_layer, "application");
        assert_eq!(enrolls[0].runtime_kind, "jvm");
        assert_eq!(enrolls[0].runtime_version, "21.0.3");
        assert_eq!(enrolls[0].app_name, "payments-api");

        let receipts = receipts_recv.lock().unwrap().clone();
        assert_eq!(
            receipts.len(),
            3,
            "forged command MUST NOT produce a receipt; got: {receipts:?}"
        );
        assert!(!receipts.iter().any(|r| r.command_id == bad_cmd_id));
        assert!(
            receipts
                .iter()
                .any(|r| r.command_id == pol_cmd_id && r.applied_app_policy_version == 5)
        );
        assert!(
            receipts
                .iter()
                .any(|r| r.command_id == iso_cmd_id && r.workload_isolated)
        );
        let dump_receipt = receipts
            .iter()
            .find(|r| r.command_id == dump_cmd_id)
            .expect("dump receipt missing");
        let art = dump_receipt.artifact.as_ref().unwrap();
        assert_eq!(art.sha256, dump_sha);
        assert_eq!(art.http_status, 200);
        assert_eq!(uploaded_dumps.lock().unwrap().as_slice(), &[dump_payload]);

        tokio::task::spawn_blocking(move || rt.shutdown())
            .await
            .unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn rev_h06_dump_store_production_rejects_http_ssrf_and_forbidden_headers() {
        let _env_lock = ARTIFACT_HTTP_ENV_LOCK.lock().await;
        let _env_guard = InsecureArtifactHttpEnvGuard::set(None);

        let mut store = DumpStore::new(None);
        let dump_id = store.stage("com.acme.Test", b"CAFEBABE-PAYLOAD").unwrap();

        // Plaintext http:// rejected by default (both external and loopback in non-unit builds).
        for url in [
            "http://example.com/bucket/dump",
            "http://127.0.0.1:8080/dump",
            "http://[::1]:8080/dump",
            "http://localhost:8080/dump",
        ] {
            let err = store
                .upload_artifact(&pb::ArtifactRequest {
                    source_kind: pb::ArtifactSourceKind::RuntimeClassDump as i32,
                    artifact_id: dump_id.clone(),
                    upload_url: url.to_string(),
                    ..Default::default()
                })
                .await
                .unwrap_err();
            assert!(
                err.contains("https://"),
                "plaintext URL `{url}` must fail scheme check: {err}"
            );
        }

        // SSRF IP targets rejected before connecting even over https://.
        for ssrf_url in [
            "https://169.254.169.254/latest/meta-data/",
            "https://100.100.100.200/latest/meta-data/",
            "https://168.63.129.16/machine",
            "https://[fd00:ec2::254]/latest/meta-data/",
            "https://[::ffff:169.254.169.254]/meta",
            "https://127.0.0.1:8443/internal",
            "https://localhost:8443/internal",
        ] {
            let err = store
                .upload_artifact(&pb::ArtifactRequest {
                    source_kind: pb::ArtifactSourceKind::RuntimeClassDump as i32,
                    artifact_id: dump_id.clone(),
                    upload_url: ssrf_url.to_string(),
                    ..Default::default()
                })
                .await
                .unwrap_err();
            assert!(
                err.contains("SSRF"),
                "SSRF URL `{ssrf_url}` must fail SSRF check: {err}"
            );
        }

        // Forbidden headers (`expect`, `authorization`, `cookie`) rejected case-insensitively.
        for hdr in ["Expect", "Authorization", "cookie"] {
            let mut upload_headers = HashMap::new();
            upload_headers.insert(hdr.to_string(), "v".to_string());
            let err = store
                .upload_artifact(&pb::ArtifactRequest {
                    source_kind: pb::ArtifactSourceKind::RuntimeClassDump as i32,
                    artifact_id: dump_id.clone(),
                    upload_url: "https://s3.example.com/bucket/dump".to_string(),
                    upload_headers,
                    ..Default::default()
                })
                .await
                .unwrap_err();
            assert!(
                err.contains("禁止覆盖"),
                "forbidden header `{hdr}` must be rejected: {err}"
            );
        }
    }

    #[tokio::test]
    async fn rev_h02_m08_otlp_custom_path_partial_success_and_no_orphan_keepalive() {
        let paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let paths_srv = Arc::clone(&paths);
        let attempts_srv = Arc::clone(&attempts);
        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let p_c = Arc::clone(&paths_srv);
                let a_c = Arc::clone(&attempts_srv);
                tokio::spawn(async move {
                    let io = TokioIo::new(tcp);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: Request<Incoming>| {
                                let p_r = Arc::clone(&p_c);
                                let a_r = Arc::clone(&a_c);
                                async move {
                                    p_r.lock().unwrap().push(req.uri().path().to_string());
                                    let _ = req.collect().await;
                                    let n = a_r.fetch_add(1, Ordering::AcqRel);
                                    if n == 0 {
                                        // First response returns OTLP/HTTP JSON partialSuccess > 0 ->
                                        // must be treated as failed & retried!
                                        Ok::<_, hyper::Error>(
                                            Response::builder()
                                                .status(200)
                                                .body(Full::new(Bytes::from_static(
                                                    br#"{"partialSuccess":{"rejectedLogRecords":1,"errorMessage":"quota"}}"#,
                                                )))
                                                .unwrap(),
                                        )
                                    } else {
                                        Ok::<_, hyper::Error>(
                                            Response::builder()
                                                .status(200)
                                                .body(Full::new(Bytes::from_static(b"{}")))
                                                .unwrap(),
                                        )
                                    }
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let rt = RaspRuntime::new(RaspConfig {
            agent_id: "rasp-h02-custom".into(),
            service_name: "gateway-svc".into(),
            data_sink: "otlp-http".into(),
            otlp_endpoint: format!("http://{addr}/ingest/otlp"),
            flush_interval_ms: 40,
            ..Default::default()
        })
        .unwrap();

        let vw = VerdictWire::from_bytes(&rt.eval_tlv(&sqli_frame("/api/custom"))).unwrap();
        assert_eq!(vw.action, VerdictAction::BlockRequest);

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && attempts.load(Ordering::Acquire) < 2 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        tokio::task::spawn_blocking(move || rt.shutdown())
            .await
            .unwrap();
        server.abort();

        let seen = paths.lock().unwrap().clone();
        assert!(
            seen.len() >= 2,
            "partialSuccess JSON response must trigger requeue + retry, saw {seen:?}"
        );
        assert!(
            seen.iter().all(|p| p == "/ingest/otlp"),
            "custom OTLP/HTTP gateway path MUST be preserved verbatim, saw {seen:?}"
        );

        // REV-M08: When `data_sink == "none"` (no exporter) with static watcher active,
        // background worker MUST NOT enqueue orphan keepalive events into the in-process outbox.
        let dir = temp_test_dir("m08-no-orphan-ka");
        let pol_path = dir.join("static.dsse.json");
        fs::write(&pol_path, "").unwrap();
        let rt_no_exp = RaspRuntime::new(RaspConfig {
            agent_id: "rasp-no-exp".into(),
            data_sink: "none".into(),
            control_mode: "static".into(),
            static_policy_dsse_path: pol_path.to_string_lossy().to_string(),
            flush_interval_ms: 25,
            keepalive_interval_secs: 1,
            ..Default::default()
        })
        .unwrap();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert!(
            rt_no_exp.pop_events_jsonl(10).is_empty(),
            "orphan keepalive MUST NOT be enqueued when data_sink == none"
        );
        tokio::task::spawn_blocking(move || rt_no_exp.shutdown())
            .await
            .unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn m07_c05_https_json_rejects_unsigned_inline_policy_accepts_signed_app_policy_bundle_and_emits_5001_keepalive()
     {
        let cmd_sk = SigningKey::from_bytes(&[121u8; 32]);
        let pol_sk = SigningKey::from_bytes(&[122u8; 32]);
        let trust = TrustState {
            root: None,
            command_signer: Some(RoleKey {
                pubkey: cmd_sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            policy_signer: Some(RoleKey {
                pubkey: pol_sk.verifying_key().to_bytes(),
                key_epoch: 1,
                min_valid_key_epoch: 1,
            }),
            release_signer: None,
        };
        let trust_json = serde_json::to_string(&trust).unwrap();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let mut inline_pol = AppSecPolicy::default_compatible();
        inline_pol.version = 2;
        inline_pol.mode = AppProtectionMode::ObserveOnly;
        let inline_pol_json = serde_json::to_string(&inline_pol).unwrap();

        // Unsigned inline ApplyAppPolicy (no dsse_bundle) while policy_signer is pinned -> MUST fail!
        let inline_cmd_id = "00000000-0000-4000-8000-000000000505";
        let inline_cmd = OpenC2CommandEnvelope {
            command_id: inline_cmd_id.into(),
            target_agent_id: "rasp-c05-e2e".into(),
            issued_unix: now - 5,
            expires_unix: now + 300,
            key_epoch: 1,
            action: OpenC2Action::Update,
            target: OpenC2Target::XdrAppPolicy {
                policy_json: inline_pol_json,
                policy_version: 2,
                bundle_dsse: None,
            },
            args: BTreeMap::new(),
        };
        let inline_cmd_doc = DsseDoc::from_pb(&seal_openc2_command(&inline_cmd, &cmd_sk).unwrap());

        // Fleet-scoped signed app_policy bundle (v4 enforcing) signed by pinned policy_signer -> MUST apply!
        let fleet_bundle_str =
            make_signed_app_policy_dsse(&pol_sk, "fleet", 4, AppProtectionMode::Enforcing);
        let fleet_bundle_doc = DsseDoc::from_json_str(&fleet_bundle_str).unwrap();

        let seen_polls: Arc<Mutex<Vec<HttpPollRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let receipts_recv: Arc<Mutex<Vec<OpenC2Receipt>>> = Arc::new(Mutex::new(Vec::new()));
        let poll_count = Arc::new(AtomicU64::new(0));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let polls_srv = Arc::clone(&seen_polls);
        let receipts_srv = Arc::clone(&receipts_recv);
        let count_srv = Arc::clone(&poll_count);
        let inline_doc_srv = Arc::new(inline_cmd_doc);
        let fleet_doc_srv = Arc::new(fleet_bundle_doc);

        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let p_c = Arc::clone(&polls_srv);
                let r_c = Arc::clone(&receipts_srv);
                let cnt_c = Arc::clone(&count_srv);
                let inl_c = Arc::clone(&inline_doc_srv);
                let flt_c = Arc::clone(&fleet_doc_srv);
                tokio::spawn(async move {
                    let io = TokioIo::new(tcp);
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: Request<Incoming>| {
                                let p_r = Arc::clone(&p_c);
                                let r_r = Arc::clone(&r_c);
                                let cnt_r = Arc::clone(&cnt_c);
                                let inl_r = Arc::clone(&inl_c);
                                let flt_r = Arc::clone(&flt_c);
                                async move {
                                    let path = req.uri().path().to_string();
                                    let body = req.collect().await.unwrap().to_bytes();
                                    match path.as_str() {
                                        "/v1/xdr/enroll" => {
                                            let resp = HttpEnrollResponse {
                                                agent_id: "rasp-c05-e2e".into(),
                                                ..Default::default()
                                            };
                                            Ok::<_, hyper::Error>(
                                                Response::builder()
                                                    .status(200)
                                                    .body(Full::new(Bytes::from(
                                                        serde_json::to_vec(&resp).unwrap(),
                                                    )))
                                                    .unwrap(),
                                            )
                                        }
                                        "/v1/xdr/poll" => {
                                            let parsed: HttpPollRequest =
                                                serde_json::from_slice(&body).unwrap();
                                            p_r.lock().unwrap().push(parsed);
                                            let n = cnt_r.fetch_add(1, Ordering::AcqRel);
                                            let resp = if n == 0 {
                                                // First poll delivers ONLY the unsigned inline command
                                                HttpPollResponse {
                                                    commands: vec![(*inl_r).clone()],
                                                    trust_rotation_dsse: None,
                                                    config_bundle_dsse: None,
                                                    policy_bundle_dsse: None,
                                                    release_manifest_dsse: None,
                                                    app_policy_bundle_dsse: None,
                                                    network_policy_bundle_dsse: None,
                                                    workload_isolated: None,
                                                    next_poll_secs: None,
                                                }
                                            } else if n == 1 {
                                                // Second poll delivers fleet-scoped signed app_policy_bundle_dsse
                                                HttpPollResponse {
                                                    commands: Vec::new(),
                                                    trust_rotation_dsse: None,
                                                    config_bundle_dsse: None,
                                                    policy_bundle_dsse: None,
                                                    release_manifest_dsse: None,
                                                    app_policy_bundle_dsse: Some((*flt_r).clone()),
                                                    network_policy_bundle_dsse: None,
                                                    workload_isolated: None,
                                                    next_poll_secs: None,
                                                }
                                            } else {
                                                HttpPollResponse::default()
                                            };
                                            Ok::<_, hyper::Error>(
                                                Response::builder()
                                                    .status(200)
                                                    .body(Full::new(Bytes::from(
                                                        serde_json::to_vec(&resp).unwrap(),
                                                    )))
                                                    .unwrap(),
                                            )
                                        }
                                        "/v1/xdr/receipts" => {
                                            let parsed: HttpReceiptsRequest =
                                                serde_json::from_slice(&body).unwrap();
                                            let acked: Vec<String> = parsed
                                                .receipts
                                                .iter()
                                                .map(|r| r.command_id.clone())
                                                .collect();
                                            r_r.lock().unwrap().extend(parsed.receipts);
                                            let resp = HttpReceiptsResponse {
                                                acked_command_ids: acked,
                                                rejected_command_ids: Vec::new(),
                                            };
                                            Ok::<_, hyper::Error>(
                                                Response::builder()
                                                    .status(200)
                                                    .body(Full::new(Bytes::from(
                                                        serde_json::to_vec(&resp).unwrap(),
                                                    )))
                                                    .unwrap(),
                                            )
                                        }
                                        _ => Ok::<_, hyper::Error>(
                                            Response::builder()
                                                .status(404)
                                                .body(Full::new(Bytes::new()))
                                                .unwrap(),
                                        ),
                                    }
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let dir = temp_test_dir("c05-keepalive");
        let jsonl_path = dir.join("keepalive.ocsf.jsonl");

        let rt = RaspRuntime::new(RaspConfig {
            agent_id: "rasp-c05-e2e".into(),
            service_name: "catalog-api".into(),
            runtime_kind: "python".into(),
            control_mode: "https-json".into(),
            control_endpoint: format!("http://{addr}"),
            data_sink: "jsonl".into(),
            jsonl_path: jsonl_path.to_string_lossy().to_string(),
            trust_state_json: trust_json,
            flush_interval_ms: 50,
            poll_interval_ms: 40,
            keepalive_interval_secs: 1,
            ..Default::default()
        })
        .unwrap();

        // Wait for both polls + receipt + idle 5001 keepalive event (<= 4s).
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            let have_receipt = !receipts_recv.lock().unwrap().is_empty();
            let have_policy = rt.applied_app_policy_version() == 4;
            let have_keepalive = fs::read_to_string(&jsonl_path)
                .map(|s| s.contains(r#""xdr.keepalive":"true""#))
                .unwrap_or(false);
            if have_receipt && have_policy && have_keepalive {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        // Verify unsigned inline ApplyAppPolicy was rejected with Failed receipt.
        let receipts = receipts_recv.lock().unwrap().clone();
        let inline_rcpt = receipts
            .iter()
            .find(|r| r.command_id == inline_cmd_id)
            .expect("expected Failed receipt for unsigned inline ApplyAppPolicy");
        assert_eq!(
            inline_rcpt.status,
            xdr_proto::OpenC2ReceiptStatus::Failed,
            "inline ApplyAppPolicy MUST fail when policy_signer is pinned"
        );
        assert!(
            inline_rcpt.detail.contains("policy_signer"),
            "{}",
            inline_rcpt.detail
        );

        // Verify fleet-scoped signed app_policy_bundle_dsse applied cleanly.
        assert_eq!(rt.applied_app_policy_version(), 4);
        assert_eq!(rt.app_protection_mode(), "enforcing");

        // Verify HttpPollRequest carries app_policy_version and application health metadata.
        let polls = seen_polls.lock().unwrap().clone();
        assert!(polls.len() >= 2);
        let h0 = polls[0].health.as_ref().unwrap();
        assert_eq!(h0["probeLayer"], "application");
        assert_eq!(h0["serviceName"], "catalog-api");
        assert_eq!(h0["runtimeKind"], "python");

        // Verify idle OCSF 5001 keepalive event emitted to JSONL sink.
        let content = fs::read_to_string(&jsonl_path).unwrap();
        let ka_line = content
            .lines()
            .find(|l| l.contains(r#""xdr.keepalive":"true""#))
            .expect("expected idle 5001 keepalive event in JSONL output");
        let ka_val: serde_json::Value = serde_json::from_str(ka_line).unwrap();
        assert_eq!(ka_val["class_uid"], 5001);
        assert_eq!(ka_val["xdr"]["attributes"]["xdr.keepalive"], "true");
        assert_eq!(ka_val["xdr"]["attributes"]["xdr.event_kind"], "keepalive");
        assert_eq!(
            ka_val["xdr"]["attributes"]["xdr.probe_layer"],
            "application"
        );

        tokio::task::spawn_blocking(move || rt.shutdown())
            .await
            .unwrap();
        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }
}

// ============================================================================
// 11. Security Remediation Regression Tests (C-02, C-03, H-01, H-02, M-02, M-07)
// ============================================================================

#[test]
fn c02_rejects_trust_override_after_init_and_conflicting_equal_version_root_trust() {
    let (sk1, _, trust1_json) = make_trust_and_key(41);
    let (sk2, _, trust2_json) = make_trust_and_key(42);
    let (pol_sk_v1, _, _) = make_trust_and_key(43);
    let (pol_sk_v3, _, _) = make_trust_and_key(44);
    let (rel_sk_v2, _, _) = make_trust_and_key(45);

    // 1. Runtime initialized with trust_state_json MUST forbid any non-empty trust_override_json.
    let rt = RaspRuntime::new(RaspConfig {
        agent_id: "rasp-c02-1".into(),
        trust_state_json: trust1_json.clone(),
        ..Default::default()
    })
    .unwrap();
    let v2_forged = make_signed_app_policy_dsse(&sk2, "fleet", 2, AppProtectionMode::ObserveOnly);
    let err = rt
        .apply_policy_dsse(&v2_forged, Some(&trust2_json))
        .unwrap_err();
    assert_eq!(
        err, "trust_override_json forbidden once trust_state is initialized",
        "unexpected error: {err}"
    );
    // Even passing the SAME trust_json as override is forbidden once initialized.
    let v2_legit = make_signed_app_policy_dsse(&sk1, "fleet", 2, AppProtectionMode::Enforcing);
    let err_same = rt
        .apply_policy_dsse(&v2_legit, Some(&trust1_json))
        .unwrap_err();
    assert_eq!(
        err_same,
        "trust_override_json forbidden once trust_state is initialized"
    );
    // Passing None succeeds using pinned trust_state.
    assert_eq!(rt.apply_policy_dsse(&v2_legit, None).unwrap(), 2);

    // 2. One-time bootstrap via apply_policy_dsse works once when uninitialized, then locks out overrides.
    let rt_boot = RaspRuntime::from_json_str("{}").unwrap();
    let v1_boot = make_signed_app_policy_dsse(&sk1, "fleet", 1, AppProtectionMode::Enforcing);
    assert_eq!(
        rt_boot
            .apply_policy_dsse(&v1_boot, Some(&trust1_json))
            .unwrap(),
        1
    );
    let err_second = rt_boot
        .apply_policy_dsse(&v2_forged, Some(&trust2_json))
        .unwrap_err();
    assert_eq!(
        err_second,
        "trust_override_json forbidden once trust_state is initialized"
    );

    // 3. load_initial_trust_state MUST reject conflicting RootTrust at equal root_version.
    let dir_conflict = temp_test_dir("c02-root-conflict");
    let root_a = RootTrust {
        version: 2,
        threshold: 1,
        root_pubkeys: vec![sk1.verifying_key().to_bytes()],
    };
    let root_b = RootTrust {
        version: 2,
        threshold: 1,
        root_pubkeys: vec![sk2.verifying_key().to_bytes()],
    };
    let persisted_conflict = TrustState {
        root: Some(root_a.clone()),
        command_signer: Some(RoleKey {
            pubkey: sk1.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        policy_signer: None,
        release_signer: None,
    };
    let cfg_conflict = TrustState {
        root: Some(root_b),
        command_signer: Some(RoleKey {
            pubkey: sk1.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        policy_signer: None,
        release_signer: None,
    };
    fs::write(
        dir_conflict.join("trust-state.json"),
        serde_json::to_string(&persisted_conflict).unwrap(),
    )
    .unwrap();
    let err_conflict = match RaspRuntime::new(RaspConfig {
        state_dir: dir_conflict.to_string_lossy().to_string(),
        trust_state_json: serde_json::to_string(&cfg_conflict).unwrap(),
        ..Default::default()
    }) {
        Ok(_) => panic!("conflicting RootTrust at equal root_version must fail closed"),
        Err(e) => e,
    };
    assert!(err_conflict.contains("RootTrust"), "{err_conflict}");
    let _ = fs::remove_dir_all(&dir_conflict);

    // 4. load_initial_trust_state reconciles ALL role epochs (command, policy, release) without downgrading!
    let dir_roles = temp_test_dir("c02-role-reconcile");
    let persisted_roles = TrustState {
        root: Some(root_a.clone()),
        command_signer: Some(RoleKey {
            pubkey: sk1.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        policy_signer: Some(RoleKey {
            pubkey: pol_sk_v3.verifying_key().to_bytes(),
            key_epoch: 3,
            min_valid_key_epoch: 2,
        }),
        release_signer: Some(RoleKey {
            pubkey: rel_sk_v2.verifying_key().to_bytes(),
            key_epoch: 2,
            min_valid_key_epoch: 1,
        }),
    };
    let cfg_roles = TrustState {
        root: Some(root_a),
        command_signer: Some(RoleKey {
            pubkey: sk2.verifying_key().to_bytes(),
            key_epoch: 2,
            min_valid_key_epoch: 1,
        }),
        policy_signer: Some(RoleKey {
            pubkey: pol_sk_v1.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        release_signer: Some(RoleKey {
            pubkey: sk1.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
    };
    fs::write(
        dir_roles.join("trust-state.json"),
        serde_json::to_string(&persisted_roles).unwrap(),
    )
    .unwrap();
    let rt_merged = RaspRuntime::new(RaspConfig {
        state_dir: dir_roles.to_string_lossy().to_string(),
        trust_state_json: serde_json::to_string(&cfg_roles).unwrap(),
        ..Default::default()
    })
    .unwrap();
    let snap = rt_merged.trust_state_snapshot().unwrap();
    assert_eq!(snap.command_signer.as_ref().unwrap().key_epoch, 2);
    assert_eq!(
        snap.policy_signer.as_ref().unwrap().key_epoch,
        3,
        "persisted policy_signer epoch 3 MUST NOT be downgraded to cfg epoch 1"
    );
    assert_eq!(
        snap.release_signer.as_ref().unwrap().key_epoch,
        2,
        "persisted release_signer epoch 2 MUST NOT be downgraded to cfg epoch 1"
    );
    let _ = fs::remove_dir_all(&dir_roles);
}

#[test]
fn c03_workload_isolation_503_enforced_on_malformed_tlv_body_and_tracks_decode_error_count() {
    let rt = RaspRuntime::from_json_str(r#"{"runtime_kind":"python"}"#).unwrap();

    // Build a malformed CheckEntry frame: valid 10-byte XDRB header claiming 5 TLVs, truncated body.
    let mut bad_entry = Vec::new();
    bad_entry.extend_from_slice(WIRE_MAGIC);
    bad_entry.push(WIRE_VERSION);
    bad_entry.push(FrameKind::CheckEntry.as_u8());
    bad_entry.extend_from_slice(&0u16.to_be_bytes());
    bad_entry.extend_from_slice(&5u16.to_be_bytes());
    bad_entry.extend_from_slice(&[0x05, 0x00, 0x00, 0x00, 0xFF]); // truncated TLV value

    // When NOT isolated: malformed frame fails open (Allow) and increments decodeErrorCount.
    let vw_open = VerdictWire::from_bytes(&rt.eval_tlv(&bad_entry)).unwrap();
    assert_eq!(vw_open.action, VerdictAction::Allow);
    assert_eq!(rt.decode_error_count(), 1);

    // Enable workload isolation -> malformed CheckEntry body AND arbitrary garbage MUST return 503!
    rt.set_workload_isolation(true);
    let vw_iso_entry = VerdictWire::from_bytes(&rt.eval_tlv(&bad_entry)).unwrap();
    assert_eq!(vw_iso_entry.action, VerdictAction::CircuitIsolated);
    assert_eq!(vw_iso_entry.http_status, 503);
    assert_ne!(vw_iso_entry.flags & VERDICT_FLAG_SHOULD_BLOCK, 0);
    assert_eq!(rt.decode_error_count(), 2);

    let vw_iso_garbage = VerdictWire::from_bytes(&rt.eval_tlv(b"GARBAGE")).unwrap();
    assert_eq!(vw_iso_garbage.action, VerdictAction::CircuitIsolated);
    assert_eq!(vw_iso_garbage.http_status, 503);
    assert_eq!(rt.decode_error_count(), 3);

    let health: serde_json::Value = serde_json::from_str(&rt.health_json()).unwrap();
    assert_eq!(health["decodeErrorCount"], 3);
    assert_eq!(health["workloadIsolated"], true);
}

#[test]
fn h01_rejects_oversized_ffi_frames_wasm_alloc_and_jni_pending_exceptions() {
    use abi::jni::{
        JByteArray, JNI_SLOT_EXCEPTION_CHECK, JNI_SLOT_GET_ARRAY_LENGTH,
        JNI_SLOT_GET_BYTE_ARRAY_REGION, JNI_SLOT_NEW_BYTE_ARRAY, JNI_SLOT_SET_BYTE_ARRAY_REGION,
        JSize, JniEnv,
    };
    use std::ffi::c_void;
    use std::sync::atomic::AtomicBool;

    // 1. xdr_wasm_alloc rejects > 16 MiB ceiling (MAX_FFI_FRAME_BYTES).
    assert!(abi::xdr_wasm_alloc(MAX_FFI_FRAME_BYTES + 1).is_null());

    // 2. C-ABI slice_from_ffi rejects lengths > 16 MiB before dereferencing memory.
    let dummy_byte: u8 = 0;
    let oversized_handle =
        unsafe { abi::xdr_rasp_init(&dummy_byte as *const u8, MAX_FFI_FRAME_BYTES + 1) };
    assert!(oversized_handle.is_null());

    let handle = unsafe { abi::xdr_rasp_init(std::ptr::null(), 0) };
    assert!(!handle.is_null());
    let mut verdict = [0u8; VERDICT_WIRE_LEN];
    let rc_oversized = unsafe {
        abi::xdr_rasp_eval_tlv(
            handle,
            &dummy_byte as *const u8,
            MAX_FFI_FRAME_BYTES + 1,
            verdict.as_mut_ptr(),
        )
    };
    assert_eq!(rc_oversized, -1);
    unsafe { abi::xdr_rasp_shutdown(handle) };

    // 3. JNI rejects > 16 MiB arrays and aborts safely when JVM ExceptionCheck returns true.
    static PENDING_EXC: AtomicBool = AtomicBool::new(false);
    static THROW_ON_GET_REGION: AtomicBool = AtomicBool::new(false);
    static REPORT_OVERSIZED_LEN: AtomicBool = AtomicBool::new(false);

    unsafe extern "system" fn mock_exc_check(_env: JniEnv) -> u8 {
        u8::from(PENDING_EXC.load(Ordering::Acquire))
    }
    unsafe extern "system" fn mock_get_len(_env: JniEnv, arr: JByteArray) -> JSize {
        if REPORT_OVERSIZED_LEN.load(Ordering::Acquire) {
            return (MAX_FFI_FRAME_BYTES + 1) as JSize;
        }
        let v = unsafe { &*(arr as *const Vec<u8>) };
        v.len() as JSize
    }
    unsafe extern "system" fn mock_new_arr(_env: JniEnv, len: JSize) -> JByteArray {
        Box::into_raw(Box::new(vec![0u8; len as usize])) as JByteArray
    }
    unsafe extern "system" fn mock_get_region(
        _env: JniEnv,
        arr: JByteArray,
        start: JSize,
        len: JSize,
        out: *mut i8,
    ) {
        if THROW_ON_GET_REGION.load(Ordering::Acquire) {
            PENDING_EXC.store(true, Ordering::Release);
            return;
        }
        let v = unsafe { &*(arr as *const Vec<u8>) };
        let s = start as usize;
        let l = len as usize;
        unsafe { std::ptr::copy_nonoverlapping(v[s..s + l].as_ptr(), out as *mut u8, l) };
    }
    unsafe extern "system" fn mock_set_region(
        _env: JniEnv,
        arr: JByteArray,
        start: JSize,
        len: JSize,
        src: *const i8,
    ) {
        let v = unsafe { &mut *(arr as *mut Vec<u8>) };
        let s = start as usize;
        let l = len as usize;
        unsafe { std::ptr::copy_nonoverlapping(src as *const u8, v[s..s + l].as_mut_ptr(), l) };
    }

    let mut vtable = [std::ptr::null::<c_void>(); 232];
    vtable[JNI_SLOT_GET_ARRAY_LENGTH] = mock_get_len as *const c_void;
    vtable[JNI_SLOT_NEW_BYTE_ARRAY] = mock_new_arr as *const c_void;
    vtable[JNI_SLOT_GET_BYTE_ARRAY_REGION] = mock_get_region as *const c_void;
    vtable[JNI_SLOT_SET_BYTE_ARRAY_REGION] = mock_set_region as *const c_void;
    vtable[JNI_SLOT_EXCEPTION_CHECK] = mock_exc_check as *const c_void;

    let mut vtable_ptr = vtable.as_ptr();
    let env: JniEnv = (&mut vtable_ptr as *mut *const *const c_void) as JniEnv;
    let cls = std::ptr::null_mut();

    PENDING_EXC.store(false, Ordering::Release);
    THROW_ON_GET_REGION.store(false, Ordering::Release);
    REPORT_OVERSIZED_LEN.store(false, Ordering::Release);

    let j_handle = unsafe {
        abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_init(env, cls, std::ptr::null_mut())
    };
    assert_ne!(j_handle, 0);

    // Oversized JNI byte[] (> 16 MiB) must be rejected without allocation.
    let small = vec![1u8; 4];
    REPORT_OVERSIZED_LEN.store(true, Ordering::Release);
    let oversized_res = unsafe {
        abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_evalTlv(
            env,
            cls,
            j_handle,
            (&small as *const Vec<u8>) as JByteArray,
        )
    };
    assert!(oversized_res.is_null());
    REPORT_OVERSIZED_LEN.store(false, Ordering::Release);

    // Pending JVM exception raised during GetByteArrayRegion MUST abort evalTlv cleanly.
    THROW_ON_GET_REGION.store(true, Ordering::Release);
    let exc_res = unsafe {
        abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_evalTlv(
            env,
            cls,
            j_handle,
            (&small as *const Vec<u8>) as JByteArray,
        )
    };
    assert!(exc_res.is_null());

    // Subsequent JNI call while exception is still pending MUST abort immediately.
    let still_exc =
        unsafe { abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_healthJson(env, cls, j_handle) };
    assert!(still_exc.is_null());

    PENDING_EXC.store(false, Ordering::Release);
    THROW_ON_GET_REGION.store(false, Ordering::Release);
    unsafe { abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_shutdown(env, cls, j_handle) };
}

#[cfg(unix)]
#[test]
fn h02_dump_store_refuses_symlink_directory() {
    use std::os::unix::fs::symlink;

    let base = temp_test_dir("h02-symlink");
    let real_dir = base.join("real");
    fs::create_dir(&real_dir).unwrap();
    let link_dir = base.join("symlink");
    symlink(&real_dir, &link_dir).unwrap();

    let mut store = DumpStore::new(Some(link_dir));
    let err = store.stage("com.evil.Link", b"bytecode").unwrap_err();
    assert!(err.contains("符号链接"), "{err}");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn m02_dump_store_hydrates_existing_bins_and_prunes_oldest_above_budget() {
    let dir = temp_test_dir("m02-hydrate-prune");

    // Pre-populate 18 x 4 MiB = 72 MiB (> 64 MiB budget) of `.bin` files on disk with ordered names.
    // Sorting uses `(mtime, file_name)`, so `dump_00.bin` and `dump_01.bin` are strictly oldest.
    let chunk = vec![0x42u8; MAX_SINGLE_DUMP_BYTES];
    for i in 0..18u8 {
        let p = dir.join(format!("dump_{i:02}.bin"));
        fs::write(&p, &chunk).unwrap();
        // Ensure monotonic mtime progression on fast filesystems.
        if i < 2 {
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
    }

    let store = DumpStore::new(Some(dir.clone()));
    assert_eq!(store.total_bytes(), MAX_DUMP_TOTAL_BYTES);
    assert_eq!(store.len(), 16);
    assert!(
        !dir.join("dump_00.bin").exists(),
        "oldest dump_00.bin must be pruned on startup"
    );
    assert!(
        !dir.join("dump_01.bin").exists(),
        "second-oldest dump_01.bin must be pruned on startup"
    );
    assert!(dir.join("dump_17.bin").exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn m07_wasm_clock_injection_validates_trust_rotation_expiry() {
    let old_sk = SigningKey::from_bytes(&[61u8; 32]);
    let new_sk = SigningKey::from_bytes(&[62u8; 32]);
    let trust = TrustState {
        root: None,
        command_signer: Some(RoleKey {
            pubkey: old_sk.verifying_key().to_bytes(),
            key_epoch: 1,
            min_valid_key_epoch: 1,
        }),
        policy_signer: None,
        release_signer: None,
    };
    let cfg = serde_json::json!({
        "agent_id": "wasm-node-1",
        "trust_state_json": serde_json::to_string(&trust).unwrap(),
    })
    .to_string();

    let handle = unsafe { abi::xdr_rasp_init(cfg.as_ptr(), cfg.len()) };
    assert!(!handle.is_null());

    let issued: i64 = 1_750_000_000;
    let rot = TrustRotationPayload {
        mode: TrustRotationMode::OnlineRotate,
        scope: "fleet".into(),
        issued_unix: issued,
        expires_unix: issued + 3600,
        role: Some(TrustRole::Command),
        prev_pubkey: Some(old_sk.verifying_key().to_bytes()),
        next_pubkey: Some(new_sk.verifying_key().to_bytes()),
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
    let rot_env = seal_trust_rotation(&rot, &[&old_sk, &new_sk]).unwrap();
    let rot_json = DsseDoc::from_pb(&rot_env).to_json_string().unwrap();

    // 1. Unclocked (0) or negative timestamp MUST be rejected (-2).
    abi::xdr_wasm_set_now_ms(0);
    let rc_zero = unsafe {
        abi::xdr_wasm_apply_trust_rotation_at(handle, rot_json.as_ptr(), rot_json.len(), 0)
    };
    assert_eq!(rc_zero, -2);
    let rc_neg = unsafe {
        abi::xdr_wasm_apply_trust_rotation_at(handle, rot_json.as_ptr(), rot_json.len(), -5000)
    };
    assert_eq!(rc_neg, -2);

    // 2. Expired wall-clock timestamp MUST be rejected (-2).
    let expired_ms = (issued + 7200) * 1_000;
    let rc_expired = unsafe {
        abi::xdr_wasm_apply_trust_rotation_at(handle, rot_json.as_ptr(), rot_json.len(), expired_ms)
    };
    assert_eq!(rc_expired, -2);

    // 3. Valid injected clock via `xdr_wasm_set_now_ms` + `now_ms = 0` MUST succeed (0)!
    let valid_ms = (issued + 60) * 1_000;
    abi::xdr_wasm_set_now_ms(valid_ms);
    let rc_ok = unsafe {
        abi::xdr_wasm_apply_trust_rotation_at(handle, rot_json.as_ptr(), rot_json.len(), 0)
    };
    assert_eq!(rc_ok, 0);

    // Clean up injected clock and verify rotated key now signs valid policies.
    abi::xdr_wasm_set_now_ms(0);
    let mut pol = AppSecPolicy::default_compatible();
    pol.version = 1;
    pol.mode = AppProtectionMode::Enforcing;
    let bundle = PolicyBundlePayload {
        scope: "fleet".into(),
        policy_kind: POLICY_KIND_APP.into(),
        policy_version: 1,
        key_epoch: 2,
        raw_policy: serde_json::to_string(&pol).unwrap(),
    };
    let pol_json = DsseDoc::from_pb(&seal_policy_bundle(&bundle, &new_sk).unwrap())
        .to_json_string()
        .unwrap();
    let rc_pol = unsafe {
        abi::xdr_rasp_apply_policy_dsse(
            handle,
            pol_json.as_ptr(),
            pol_json.len(),
            std::ptr::null(),
            0,
        )
    };
    assert_eq!(rc_pol, 0);

    unsafe { abi::xdr_rasp_shutdown(handle) };
}

#[test]
fn rev_l03_jni_exception_clear_clears_newly_raised_exceptions_and_preserves_preexisting() {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use xdr_appsec_ffi::abi::jni::{
        JByteArray, JNI_SLOT_EXCEPTION_CHECK, JNI_SLOT_EXCEPTION_CLEAR, JNI_SLOT_GET_ARRAY_LENGTH,
        JNI_SLOT_GET_BYTE_ARRAY_REGION, JNI_SLOT_NEW_BYTE_ARRAY, JNI_SLOT_SET_BYTE_ARRAY_REGION,
        JSize, JniEnv,
    };

    static PENDING_EXC: AtomicBool = AtomicBool::new(false);
    static CLEAR_CALLS: AtomicUsize = AtomicUsize::new(0);
    static THROW_ON_GET_REGION: AtomicBool = AtomicBool::new(false);
    static THROW_ON_NEW_ARR: AtomicBool = AtomicBool::new(false);
    static THROW_ON_SET_REGION: AtomicBool = AtomicBool::new(false);

    unsafe extern "system" fn mock_exc_check(_env: JniEnv) -> u8 {
        u8::from(PENDING_EXC.load(Ordering::Acquire))
    }
    unsafe extern "system" fn mock_exc_clear(_env: JniEnv) {
        CLEAR_CALLS.fetch_add(1, Ordering::AcqRel);
        PENDING_EXC.store(false, Ordering::Release);
    }
    unsafe extern "system" fn mock_get_len(_env: JniEnv, arr: JByteArray) -> JSize {
        let v = unsafe { &*(arr as *const Vec<u8>) };
        v.len() as JSize
    }
    unsafe extern "system" fn mock_new_arr(_env: JniEnv, len: JSize) -> JByteArray {
        if THROW_ON_NEW_ARR.load(Ordering::Acquire) {
            PENDING_EXC.store(true, Ordering::Release);
            return std::ptr::null_mut();
        }
        Box::into_raw(Box::new(vec![0u8; len as usize])) as JByteArray
    }
    unsafe extern "system" fn mock_get_region(
        _env: JniEnv,
        arr: JByteArray,
        start: JSize,
        len: JSize,
        out: *mut i8,
    ) {
        if THROW_ON_GET_REGION.load(Ordering::Acquire) {
            PENDING_EXC.store(true, Ordering::Release);
            return;
        }
        let v = unsafe { &*(arr as *const Vec<u8>) };
        let s = start as usize;
        let l = len as usize;
        unsafe { std::ptr::copy_nonoverlapping(v[s..s + l].as_ptr(), out as *mut u8, l) };
    }
    unsafe extern "system" fn mock_set_region(
        _env: JniEnv,
        arr: JByteArray,
        start: JSize,
        len: JSize,
        src: *const i8,
    ) {
        if THROW_ON_SET_REGION.load(Ordering::Acquire) {
            PENDING_EXC.store(true, Ordering::Release);
            return;
        }
        let v = unsafe { &mut *(arr as *mut Vec<u8>) };
        let s = start as usize;
        let l = len as usize;
        unsafe { std::ptr::copy_nonoverlapping(src as *const u8, v[s..s + l].as_mut_ptr(), l) };
    }

    let mut vtable = [std::ptr::null::<c_void>(); 232];
    vtable[JNI_SLOT_EXCEPTION_CLEAR] = mock_exc_clear as *const c_void;
    vtable[JNI_SLOT_GET_ARRAY_LENGTH] = mock_get_len as *const c_void;
    vtable[JNI_SLOT_NEW_BYTE_ARRAY] = mock_new_arr as *const c_void;
    vtable[JNI_SLOT_GET_BYTE_ARRAY_REGION] = mock_get_region as *const c_void;
    vtable[JNI_SLOT_SET_BYTE_ARRAY_REGION] = mock_set_region as *const c_void;
    vtable[JNI_SLOT_EXCEPTION_CHECK] = mock_exc_check as *const c_void;

    let mut vtable_ptr = vtable.as_ptr();
    let env: JniEnv = (&mut vtable_ptr as *mut *const *const c_void) as JniEnv;
    let cls = std::ptr::null_mut();

    PENDING_EXC.store(false, Ordering::Release);
    CLEAR_CALLS.store(0, Ordering::Release);
    THROW_ON_GET_REGION.store(false, Ordering::Release);
    THROW_ON_NEW_ARR.store(false, Ordering::Release);
    THROW_ON_SET_REGION.store(false, Ordering::Release);

    let j_handle = unsafe {
        abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_init(env, cls, std::ptr::null_mut())
    };
    assert_ne!(j_handle, 0);

    // 1. Pre-existing pending exception on entry MUST NOT be cleared.
    PENDING_EXC.store(true, Ordering::Release);
    let pre =
        unsafe { abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_healthJson(env, cls, j_handle) };
    assert!(pre.is_null());
    assert!(PENDING_EXC.load(Ordering::Acquire));
    assert_eq!(CLEAR_CALLS.load(Ordering::Acquire), 0);
    PENDING_EXC.store(false, Ordering::Release);

    // 2. Newly raised exception in GetByteArrayRegion MUST be cleared via slot 17.
    let small = vec![1u8; 4];
    THROW_ON_GET_REGION.store(true, Ordering::Release);
    let res_get = unsafe {
        abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_evalTlv(
            env,
            cls,
            j_handle,
            (&small as *const Vec<u8>) as JByteArray,
        )
    };
    assert!(res_get.is_null());
    assert!(
        !PENDING_EXC.load(Ordering::Acquire),
        "GetByteArrayRegion failure must leave no pending JVM exception"
    );
    assert_eq!(CLEAR_CALLS.load(Ordering::Acquire), 1);
    THROW_ON_GET_REGION.store(false, Ordering::Release);

    // 3. Newly raised exception in NewByteArray (e.g. OOM) MUST be cleared via slot 17.
    THROW_ON_NEW_ARR.store(true, Ordering::Release);
    let res_new =
        unsafe { abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_healthJson(env, cls, j_handle) };
    assert!(res_new.is_null());
    assert!(
        !PENDING_EXC.load(Ordering::Acquire),
        "NewByteArray failure must leave no pending JVM exception"
    );
    assert_eq!(CLEAR_CALLS.load(Ordering::Acquire), 2);
    THROW_ON_NEW_ARR.store(false, Ordering::Release);

    // 4. Newly raised exception in SetByteArrayRegion MUST be cleared via slot 17.
    THROW_ON_SET_REGION.store(true, Ordering::Release);
    let res_set =
        unsafe { abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_healthJson(env, cls, j_handle) };
    assert!(res_set.is_null());
    assert!(
        !PENDING_EXC.load(Ordering::Acquire),
        "SetByteArrayRegion failure must leave no pending JVM exception"
    );
    assert_eq!(CLEAR_CALLS.load(Ordering::Acquire), 3);
    THROW_ON_SET_REGION.store(false, Ordering::Release);

    // 5. Subsequent clean call succeeds with valid JSON bytes (reclaim mock Box<Vec<u8>>).
    let ok_arr =
        unsafe { abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_healthJson(env, cls, j_handle) };
    assert!(!ok_arr.is_null());
    let ok_vec = unsafe { Box::from_raw(ok_arr as *mut Vec<u8>) };
    let health: serde_json::Value = serde_json::from_slice(&ok_vec).unwrap();
    assert_eq!(health["probeLayer"], "application");
    assert!(health["reportedUnixMs"].as_u64().unwrap_or(0) > 0);
    assert_eq!(health["signerKeyEpoch"], 0);
    assert_eq!(health["rootTrustVersion"], 0);

    unsafe { abi::jni::Java_io_xdr_rasp_bridge_NativeBridge_shutdown(env, cls, j_handle) };
}
