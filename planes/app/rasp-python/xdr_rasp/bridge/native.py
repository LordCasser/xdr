"""`ctypes` C-ABI binding to `libxdr_appsec_ffi` and thread-safe `RaspAgent` wrapper."""

from __future__ import annotations

import base64
import ctypes
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Optional, Sequence

from xdr_rasp.bridge.tlv import (
    VERDICT_WIRE_LEN,
    SqlDialect,
    Verdict,
    decode_verdict,
    encode_check_entry,
    encode_command_sink,
    encode_deser_target_sink,
    encode_file_access_sink,
    encode_python_pickle_sink,
    encode_sql_sink,
    encode_ssrf_sink,
    encode_vm_report,
)
from xdr_rasp.context.scope import RequestContext, current_request

EXPECTED_ABI_VERSION = 1

_LIB_LOCK = threading.Lock()
_LIB_CACHE: dict[str, ctypes.CDLL] = {}

_DEFAULT_AGENT_LOCK = threading.Lock()
_DEFAULT_AGENT: Optional["RaspAgent"] = None


class RaspError(Exception):
    """Base exception for XDR Python RASP bridge and lifecycle failures."""


class RaspSecurityBlocked(RaspError):
    """Raised when the RASP engine blocks the active request."""

    def __init__(self, verdict: Verdict, message: Optional[str] = None) -> None:
        self.verdict = verdict
        self.rule_id = verdict.rule_id
        self.ioa_id = verdict.ioa_id
        self.http_status = verdict.http_status or 403
        detail = (
            message
            or f"XDR RASP blocked request: rule={verdict.rule_id or 'unknown'} "
            f"ioa={verdict.ioa_id or 'unknown'} status={self.http_status}"
        )
        super().__init__(detail)


class RaspCircuitIsolated(RaspSecurityBlocked):
    """Raised when workload entrance circuit isolation (HTTP 503) is active."""

    def __init__(self, verdict: Verdict, message: Optional[str] = None) -> None:
        detail = (
            message
            or f"XDR RASP workload circuit isolated: rule={verdict.rule_id or 'workload.circuit_isolated'} "
            f"status={verdict.http_status or 503}"
        )
        super().__init__(verdict, message=detail)
        self.http_status = verdict.http_status or 503


def _platform_lib_names() -> tuple[str, ...]:
    if sys.platform == "darwin":
        return ("libxdr_appsec_ffi.dylib",)
    if sys.platform in ("win32", "cygwin"):
        return ("xdr_appsec_ffi.dll", "libxdr_appsec_ffi.dll")
    return ("libxdr_appsec_ffi.so",)


def discover_library_path(explicit_path: Optional[str | os.PathLike[str]] = None) -> Path:
    """Locates `libxdr_appsec_ffi.{dylib,so,dll}` via explicit path, env var, or repo relative search."""
    if explicit_path is not None:
        candidate = Path(explicit_path)
        if candidate.is_file():
            return candidate
        raise FileNotFoundError(f"XDR RASP shared library not found at {candidate}")

    env_path = os.environ.get("XDR_RASP_LIB_PATH", "").strip()
    if env_path:
        candidate = Path(env_path)
        if candidate.is_file():
            return candidate
        raise FileNotFoundError(
            f"XDR_RASP_LIB_PATH points to missing library: {candidate}"
        )

    names = _platform_lib_names()
    here = Path(__file__).resolve()
    search_roots: list[Path] = [here.parent]

    # Walk ancestors up to workspace root (covers `planes/app/rasp-python` -> `target/{release,debug}`).
    for parent in list(here.parents)[:7]:
        search_roots.append(parent)
    cwd = Path.cwd()
    if cwd not in search_roots:
        search_roots.append(cwd)

    checked: list[Path] = []
    # Check bundled alongside native.py first, then target/release, then target/debug.
    for name in names:
        bundled = here.parent / name
        checked.append(bundled)
        if bundled.is_file():
            return bundled

    for profile in ("release", "debug"):
        for root in search_roots:
            for name in names:
                cand = root / "target" / profile / name
                checked.append(cand)
                if cand.is_file():
                    return cand

    searched_str = ", ".join(str(p) for p in checked[:10])
    raise FileNotFoundError(
        f"Unable to locate libxdr_appsec_ffi shared library; set XDR_RASP_LIB_PATH. Checked: {searched_str}"
    )


def _configure_cdll(lib: ctypes.CDLL) -> ctypes.CDLL:
    """Configures exact C-ABI argtypes and restypes matching `crates/xdr-appsec-ffi/src/abi.rs`."""
    lib.xdr_rasp_abi_version.argtypes = []
    lib.xdr_rasp_abi_version.restype = ctypes.c_uint32

    lib.xdr_rasp_init.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.xdr_rasp_init.restype = ctypes.c_void_p

    lib.xdr_rasp_apply_policy_dsse.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
    ]
    lib.xdr_rasp_apply_policy_dsse.restype = ctypes.c_int32

    lib.xdr_rasp_set_workload_isolation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint8,
    ]
    lib.xdr_rasp_set_workload_isolation.restype = ctypes.c_int32

    lib.xdr_rasp_eval_tlv.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
    ]
    lib.xdr_rasp_eval_tlv.restype = ctypes.c_int32

    lib.xdr_rasp_stage_class_dump.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
    ]
    lib.xdr_rasp_stage_class_dump.restype = ctypes.c_int32

    lib.xdr_rasp_pop_events_jsonl.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.xdr_rasp_pop_events_jsonl.restype = ctypes.c_void_p

    lib.xdr_rasp_health_json.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.xdr_rasp_health_json.restype = ctypes.c_void_p

    lib.xdr_rasp_free_buf.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    lib.xdr_rasp_free_buf.restype = None

    lib.xdr_rasp_shutdown.argtypes = [ctypes.c_void_p]
    lib.xdr_rasp_shutdown.restype = None

    return lib


def load_native_library(
    explicit_path: Optional[str | os.PathLike[str]] = None,
) -> ctypes.CDLL:
    """Loads and caches the configured `libxdr_appsec_ffi` `CDLL`."""
    resolved = str(discover_library_path(explicit_path))
    with _LIB_LOCK:
        cached = _LIB_CACHE.get(resolved)
        if cached is not None:
            return cached
        lib = _configure_cdll(ctypes.CDLL(resolved))
        _LIB_CACHE[resolved] = lib
        return lib


def get_default_agent() -> Optional["RaspAgent"]:
    """Returns the process-wide default `RaspAgent`, if configured."""
    with _DEFAULT_AGENT_LOCK:
        return _DEFAULT_AGENT


def set_default_agent(agent: Optional["RaspAgent"]) -> None:
    """Sets or clears the process-wide default `RaspAgent`."""
    global _DEFAULT_AGENT
    with _DEFAULT_AGENT_LOCK:
        _DEFAULT_AGENT = agent


def resolve_agent(agent: Optional["RaspAgent"] = None) -> Optional["RaspAgent"]:
    """Returns `agent` if provided, otherwise falls back to the process-wide default agent."""
    return agent if agent is not None else get_default_agent()


def _extract_allowed_pickle_modules(policy_obj: Any) -> frozenset[str]:
    """Extracts `runtime_overrides.python.allowed_pickle_modules` from a policy dict or bundle."""
    if not isinstance(policy_obj, dict):
        return frozenset()
    overrides = policy_obj.get("runtime_overrides")
    if not isinstance(overrides, dict):
        for nested_key in ("raw_policy", "policy"):
            nested = policy_obj.get(nested_key)
            if isinstance(nested, (str, bytes, bytearray)):
                try:
                    nested = json.loads(nested)
                except (ValueError, TypeError):
                    nested = None
            if isinstance(nested, dict):
                return _extract_allowed_pickle_modules(nested)
    if not isinstance(overrides, dict):
        return frozenset()
    py_overrides = overrides.get("python")
    if not isinstance(py_overrides, dict):
        return frozenset()
    raw_mods = py_overrides.get("allowed_pickle_modules")
    if not isinstance(raw_mods, list):
        return frozenset()
    return frozenset(
        str(item).strip()
        for item in raw_mods
        if isinstance(item, str) and item.strip()
    )


def _decode_base64_flex(raw_b64: str) -> bytes:
    """Decodes standard or URL-safe base64 with optional missing '=' padding."""
    cleaned = "".join(raw_b64.split())
    if not cleaned:
        raise ValueError("empty base64 payload")
    normalized = cleaned.replace("-", "+").replace("_", "/")
    pad = (-len(normalized)) % 4
    if pad == 3:
        raise ValueError("invalid base64 length")
    if pad:
        normalized += "=" * pad
    return base64.b64decode(normalized, validate=True)


def _extract_allowed_pickle_modules_from_policy_json(
    raw_json: Any,
) -> frozenset[str]:
    if not raw_json or not isinstance(raw_json, (str, bytes, bytearray)):
        return frozenset()
    try:
        parsed = json.loads(raw_json)
    except (ValueError, TypeError):
        return frozenset()
    return _extract_allowed_pickle_modules(parsed)


def _extract_allowed_pickle_modules_from_dsse(
    dsse_bytes: bytes,
) -> Optional[frozenset[str]]:
    try:
        envelope = json.loads(dsse_bytes)
        if not isinstance(envelope, dict):
            return None
        payload_b64 = envelope.get("payload")
        if not isinstance(payload_b64, str) or not payload_b64:
            return None
        payload_raw = _decode_base64_flex(payload_b64)
        payload = json.loads(payload_raw)
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    return _extract_allowed_pickle_modules(payload)


class RaspAgent:
    """Thread-safe & Python 3.13t free-threaded safe handle to `libxdr_appsec_ffi`."""

    def __init__(
        self,
        config: Optional[dict[str, Any]] = None,
        *,
        lib_path: Optional[str | os.PathLike[str]] = None,
    ) -> None:
        self._lib = load_native_library(lib_path)
        self._shutdown_fn = self._lib.xdr_rasp_shutdown

        abi = int(self._lib.xdr_rasp_abi_version())
        if abi != EXPECTED_ABI_VERSION:
            raise RaspError(
                f"unsupported libxdr_appsec_ffi ABI version: expected {EXPECTED_ABI_VERSION}, got {abi}"
            )

        merged_cfg: dict[str, Any] = {
            "runtime_kind": "python",
            "runtime_version": (
                f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
            ),
        }
        if config:
            merged_cfg.update(config)

        if not merged_cfg.get("trusted_proxies"):
            env_trusted_proxies = os.environ.get("XDR_TRUSTED_PROXIES", "")
            if env_trusted_proxies.strip():
                merged_cfg["trusted_proxies"] = env_trusted_proxies.strip()

        env_group = os.environ.get("XDR_GROUP", "")
        if env_group:
            raw_labels = merged_cfg.get("labels")
            if raw_labels is None:
                merged_cfg["labels"] = {"group": env_group}
            elif isinstance(raw_labels, dict):
                has_group = any(
                    isinstance(k, str) and k.lower() == "group"
                    for k in raw_labels
                )
                if not has_group:
                    labels_copy = dict(raw_labels)
                    labels_copy["group"] = env_group
                    merged_cfg["labels"] = labels_copy

        cfg_bytes = json.dumps(merged_cfg, separators=(",", ":")).encode("utf-8")
        handle = self._lib.xdr_rasp_init(cfg_bytes, len(cfg_bytes))
        if not handle:
            raise RaspError("xdr_rasp_init returned null handle (invalid RaspConfig)")

        self._handle: Optional[int] = int(handle)
        self._state_lock = threading.Lock()
        self._drained_cond = threading.Condition(self._state_lock)
        self._in_flight = 0
        self._closing = False
        self._closed = False
        self._allowed_pickle_modules: frozenset[str] = (
            _extract_allowed_pickle_modules_from_policy_json(
                merged_cfg.get("initial_policy_json")
            )
            if bool(merged_cfg.get("allow_unsigned_local_policy"))
            else frozenset()
        )

    def abi_version(self) -> int:
        """Returns the native library ABI version."""
        return int(self._lib.xdr_rasp_abi_version())

    @property
    def allowed_pickle_modules(self) -> frozenset[str]:
        """Returns policy-configured `runtime_overrides.python.allowed_pickle_modules`."""
        with self._state_lock:
            return self._allowed_pickle_modules

    @property
    def is_closed(self) -> bool:
        with self._state_lock:
            return self._closed or self._closing

    def _borrow_handle(self) -> Optional[int]:
        with self._state_lock:
            if self._closing or self._closed or self._handle is None:
                return None
            self._in_flight += 1
            return self._handle

    def _release_handle(self) -> None:
        with self._state_lock:
            self._in_flight -= 1
            if self._in_flight == 0 and self._closing:
                self._drained_cond.notify_all()

    def apply_policy_dsse(
        self,
        dsse_json: str | bytes,
        trust_state_json: Optional[str | bytes] = None,
    ) -> None:
        """Verifies and hot-applies a CNCF DSSE v1 signed `app_policy` bundle."""
        handle = self._borrow_handle()
        if handle is None:
            raise RaspError("RaspAgent is already shut down")
        try:
            dsse_bytes = (
                dsse_json.encode("utf-8") if isinstance(dsse_json, str) else bytes(dsse_json)
            )
            if trust_state_json is None:
                trust_ptr: Optional[bytes] = None
                trust_len = 0
            else:
                trust_bytes = (
                    trust_state_json.encode("utf-8")
                    if isinstance(trust_state_json, str)
                    else bytes(trust_state_json)
                )
                trust_ptr = trust_bytes if trust_bytes else None
                trust_len = len(trust_bytes)

            rc = int(
                self._lib.xdr_rasp_apply_policy_dsse(
                    handle,
                    dsse_bytes,
                    len(dsse_bytes),
                    trust_ptr,
                    trust_len,
                )
            )
            if rc != 0:
                raise RaspError(
                    f"xdr_rasp_apply_policy_dsse rejected policy bundle (rc={rc})"
                )
            updated_mods = _extract_allowed_pickle_modules_from_dsse(dsse_bytes)
            if updated_mods is not None:
                with self._state_lock:
                    self._allowed_pickle_modules = updated_mods
        finally:
            self._release_handle()

    def set_workload_isolation(self, isolated: bool) -> None:
        """Enables or disables HTTP 503 workload circuit isolation."""
        handle = self._borrow_handle()
        if handle is None:
            raise RaspError("RaspAgent is already shut down")
        try:
            rc = int(
                self._lib.xdr_rasp_set_workload_isolation(
                    handle,
                    1 if isolated else 0,
                )
            )
            if rc != 0:
                raise RaspError(f"xdr_rasp_set_workload_isolation failed (rc={rc})")
        finally:
            self._release_handle()

    def eval_tlv(self, frame: bytes) -> Verdict:
        """Evaluates an inbound binary TLV frame (`XDRB`) and returns its 64-byte `Verdict`.

        Fails open (`Verdict.allow()`) if the handle is closed or FFI returns an error.
        """
        handle = self._borrow_handle()
        if handle is None:
            return Verdict.allow()
        try:
            out_buf = (ctypes.c_uint8 * VERDICT_WIRE_LEN)()
            rc = int(
                self._lib.xdr_rasp_eval_tlv(
                    handle,
                    frame,
                    len(frame),
                    ctypes.byref(out_buf),
                )
            )
            if rc != 0:
                return Verdict.allow()
            return decode_verdict(bytes(out_buf))
        finally:
            self._release_handle()

    @staticmethod
    def enforce(verdict: Verdict) -> Verdict:
        """Raises `RaspCircuitIsolated` or `RaspSecurityBlocked` when `verdict.should_block`."""
        if verdict.is_circuit_isolated:
            raise RaspCircuitIsolated(verdict)
        if verdict.should_block:
            raise RaspSecurityBlocked(verdict)
        return verdict

    def _maybe_enforce(self, verdict: Verdict, raise_on_block: bool) -> Verdict:
        if raise_on_block:
            return self.enforce(verdict)
        return verdict

    def check_entry(
        self,
        req: Optional[RequestContext] = None,
        *,
        raise_on_block: bool = True,
    ) -> Verdict:
        """Evaluates HTTP/RPC request entry virtual patches and workload circuit isolation."""
        active_req = req if req is not None else current_request()
        if active_req is None:
            active_req = RequestContext()
        verdict = self.eval_tlv(encode_check_entry(active_req))
        return self._maybe_enforce(verdict, raise_on_block)

    def eval_sql(
        self,
        query: str,
        dialect: SqlDialect = SqlDialect.ANSI,
        parameterized: bool = False,
        req: Optional[RequestContext] = None,
        *,
        raise_on_block: bool = True,
    ) -> Verdict:
        """Evaluates an SQL sink query on Path A."""
        active_req = req if req is not None else current_request()
        frame = encode_sql_sink(active_req, query, dialect=dialect, parameterized=parameterized)
        verdict = self.eval_tlv(frame)
        return self._maybe_enforce(verdict, raise_on_block)

    def eval_command(
        self,
        program: str,
        args: Sequence[str] = (),
        via_shell: bool = False,
        req: Optional[RequestContext] = None,
        *,
        raise_on_block: bool = True,
    ) -> Verdict:
        """Evaluates an OS command / argv[] sink on Path A."""
        active_req = req if req is not None else current_request()
        frame = encode_command_sink(active_req, program, args=args, via_shell=via_shell)
        verdict = self.eval_tlv(frame)
        return self._maybe_enforce(verdict, raise_on_block)

    def eval_file_access(
        self,
        path: str,
        write: bool = False,
        archive_root: Optional[str] = None,
        req: Optional[RequestContext] = None,
        *,
        raise_on_block: bool = True,
    ) -> Verdict:
        """Evaluates a filesystem access or archive extraction sink on Path A."""
        active_req = req if req is not None else current_request()
        frame = encode_file_access_sink(
            active_req,
            path,
            write=write,
            archive_root=archive_root,
        )
        verdict = self.eval_tlv(frame)
        return self._maybe_enforce(verdict, raise_on_block)

    def eval_ssrf(
        self,
        host_or_url: str,
        resolved_ips: Sequence[str],
        port: int,
        req: Optional[RequestContext] = None,
        *,
        raise_on_block: bool = True,
    ) -> Verdict:
        """Evaluates a post-DNS SSRF connection target on Path A."""
        active_req = req if req is not None else current_request()
        frame = encode_ssrf_sink(active_req, host_or_url, resolved_ips, port)
        verdict = self.eval_tlv(frame)
        return self._maybe_enforce(verdict, raise_on_block)

    def eval_pickle(
        self,
        data: bytes,
        req: Optional[RequestContext] = None,
        *,
        raise_on_block: bool = True,
    ) -> Verdict:
        """Scans raw Python Pickle v0–v5 opcode bytes on Path A."""
        active_req = req if req is not None else current_request()
        frame = encode_python_pickle_sink(active_req, data)
        verdict = self.eval_tlv(frame)
        return self._maybe_enforce(verdict, raise_on_block)

    def eval_deser_target(
        self,
        type_name: str,
        hierarchy: Sequence[str] = (),
        *,
        runtime: str = "python",
        jndi_uri: str = "",
        req: Optional[RequestContext] = None,
        raise_on_block: bool = True,
    ) -> Verdict:
        """Evaluates a deserialization target type on Path A."""
        active_req = req if req is not None else current_request()
        frame = encode_deser_target_sink(
            active_req,
            runtime=runtime,
            type_name=type_name,
            hierarchy=hierarchy,
            jndi_uri=jndi_uri,
        )
        verdict = self.eval_tlv(frame)
        return self._maybe_enforce(verdict, raise_on_block)

    def report_vm_detection(
        self,
        *,
        detector_id: str,
        category: str,
        high_confidence: bool = True,
        summary: str = "",
        evidence: str = "",
        stack_frames: Sequence[str] = (),
        dump_id: str = "",
        runtime: str = "python",
        req: Optional[RequestContext] = None,
        raise_on_block: bool = True,
    ) -> Verdict:
        """Submits a Python VM native detector finding on Path B (`ReportVmDetection`)."""
        active_req = req if req is not None else current_request()
        frame = encode_vm_report(
            active_req,
            runtime=runtime,
            detector_id=detector_id,
            category=category,
            high_confidence=high_confidence,
            summary=summary,
            evidence=evidence,
            stack_frames=stack_frames,
            dump_id=dump_id,
        )
        verdict = self.eval_tlv(frame)
        return self._maybe_enforce(verdict, raise_on_block)

    def stage_class_dump(self, label: str, data: bytes) -> str:
        """Stages a runtime script/code forensic dump and returns its 64-char SHA-256 hex ID."""
        handle = self._borrow_handle()
        if handle is None:
            raise RaspError("RaspAgent is already shut down")
        try:
            label_bytes = label.encode("utf-8", errors="replace")
            raw_data = bytes(data)
            out_id = (ctypes.c_uint8 * 64)()
            rc = int(
                self._lib.xdr_rasp_stage_class_dump(
                    handle,
                    label_bytes,
                    len(label_bytes),
                    raw_data,
                    len(raw_data),
                    ctypes.byref(out_id),
                    64,
                )
            )
            if rc != 64:
                raise RaspError(f"xdr_rasp_stage_class_dump failed (rc={rc})")
            return bytes(out_id).decode("ascii")
        finally:
            self._release_handle()

    def pop_events_jsonl(self, max_events: int = 256) -> str:
        """Drains up to `max_events` OCSF JSONL events from the native outbox."""
        handle = self._borrow_handle()
        if handle is None:
            return ""
        try:
            out_len = ctypes.c_size_t(0)
            ptr = self._lib.xdr_rasp_pop_events_jsonl(
                handle,
                max(0, int(max_events)),
                ctypes.byref(out_len),
            )
            if not ptr:
                return ""
            length = int(out_len.value)
            try:
                if length == 0:
                    return ""
                return ctypes.string_at(ptr, length).decode("utf-8", errors="replace")
            finally:
                self._lib.xdr_rasp_free_buf(ptr, length)
        finally:
            self._release_handle()

    def pop_events(self, max_events: int = 256) -> list[dict[str, Any]]:
        """Drains up to `max_events` OCSF events and parses each JSONL line."""
        raw = self.pop_events_jsonl(max_events=max_events)
        if not raw:
            return []
        return [json.loads(line) for line in raw.splitlines() if line.strip()]

    def health_json(self) -> str:
        """Returns the raw JSON health snapshot from `libxdr_appsec_ffi`."""
        handle = self._borrow_handle()
        if handle is None:
            return "{}"
        try:
            out_len = ctypes.c_size_t(0)
            ptr = self._lib.xdr_rasp_health_json(handle, ctypes.byref(out_len))
            if not ptr:
                return "{}"
            length = int(out_len.value)
            try:
                if length == 0:
                    return "{}"
                return ctypes.string_at(ptr, length).decode("utf-8", errors="replace")
            finally:
                self._lib.xdr_rasp_free_buf(ptr, length)
        finally:
            self._release_handle()

    def health(self) -> dict[str, Any]:
        """Returns the parsed JSON health snapshot."""
        return json.loads(self.health_json())

    def shutdown(self) -> None:
        """Drains in-flight FFI calls and releases the native `RaspHandle` cleanly."""
        with self._state_lock:
            if self._closed or self._handle is None:
                self._closed = True
                return
            self._closing = True
            while self._in_flight > 0:
                self._drained_cond.wait()
            handle = self._handle
            self._handle = None
            self._closed = True

        if handle is not None and self._shutdown_fn is not None:
            self._shutdown_fn(handle)

    def __enter__(self) -> "RaspAgent":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.shutdown()

    def __del__(self) -> None:
        try:
            self.shutdown()
        except Exception:
            pass
