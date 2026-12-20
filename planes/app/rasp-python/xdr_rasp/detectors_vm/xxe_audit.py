"""XML XXE external entity guard and PEP 578 `sys.addaudithook` request-scoped fallback."""

from __future__ import annotations

import os
import re
import shlex
import sys
import threading
import traceback
import xml.etree.ElementTree as ET
from contextvars import ContextVar
from typing import Any, Optional

from xdr_rasp.bridge.native import RaspAgent, resolve_agent
from xdr_rasp.bridge.tlv import Verdict
from xdr_rasp.context.scope import RequestContext, current_request
from xdr_rasp.detectors_vm.pickle_yaml import is_dangerous_pickle_class

# Bounded linear regular expressions (zero catastrophic backtracking).
_XML_ENTITY_RE = re.compile(r"<!\s*ENTITY\b", re.IGNORECASE)
_XML_ANY_DOCTYPE_RE = re.compile(r"<!\s*DOCTYPE\b", re.IGNORECASE)
_XML_DOCTYPE_EXTERNAL_RE = re.compile(
    r"\b(?:SYSTEM|PUBLIC)\b|<!\s*ENTITY\b",
    re.IGNORECASE,
)

_ASCII_WS_BYTES = frozenset({0x09, 0x0A, 0x0D, 0x20})
_MAX_XML_SNIFF_BYTES = 64

_OWN_LIB_BASENAMES = frozenset(
    {
        "libxdr_appsec_ffi.dylib",
        "libxdr_appsec_ffi.so",
        "xdr_appsec_ffi.dll",
        "libxdr_appsec_ffi.dll",
    }
)

_WATCHED_AUDIT_EVENTS = frozenset(
    {
        "os.system",
        "os.exec",
        "os.posix_spawn",
        "os.spawn",
        "subprocess.Popen",
        "ctypes.dlopen",
        "pickle.find_class",
    }
)

_AUDIT_LOCK = threading.Lock()
_AUDIT_REGISTERED = False
_AUDIT_AGENT: Optional[RaspAgent] = None
_IN_AUDIT_HOOK: ContextVar[bool] = ContextVar("xdr_rasp_in_audit_hook", default=False)


def _capture_stack(limit: int = 8) -> list[str]:
    frames = traceback.extract_stack(limit=limit + 3)[:-2]
    return [f"{f.filename}:{f.lineno}:{f.name}" for f in frames[-limit:]]


def _looks_utf32_be(raw: bytes) -> bool:
    limit = min(len(raw), _MAX_XML_SNIFF_BYTES)
    i = 0
    while i + 4 <= limit and raw[i : i + 3] == b"\x00\x00\x00" and raw[i + 3] in _ASCII_WS_BYTES:
        i += 4
    return i + 4 <= len(raw) and raw[i : i + 4] == b"\x00\x00\x00<"


def _looks_utf32_le(raw: bytes) -> bool:
    limit = min(len(raw), _MAX_XML_SNIFF_BYTES)
    i = 0
    while i + 4 <= limit and raw[i + 1 : i + 4] == b"\x00\x00\x00" and raw[i] in _ASCII_WS_BYTES:
        i += 4
    return i + 4 <= len(raw) and raw[i : i + 4] == b"<\x00\x00\x00"


def _looks_utf16_be(raw: bytes) -> bool:
    limit = min(len(raw), _MAX_XML_SNIFF_BYTES)
    i = 0
    while i + 2 <= limit and raw[i] == 0 and raw[i + 1] in _ASCII_WS_BYTES:
        i += 2
    return (
        i + 4 <= len(raw)
        and raw[i] == 0
        and raw[i + 1] == ord("<")
        and raw[i + 2] == 0
        and raw[i + 3] != 0
    )


def _looks_utf16_le(raw: bytes) -> bool:
    limit = min(len(raw), _MAX_XML_SNIFF_BYTES)
    i = 0
    while i + 2 <= limit and raw[i + 1] == 0 and raw[i] in _ASCII_WS_BYTES:
        i += 2
    return (
        i + 4 <= len(raw)
        and raw[i] == ord("<")
        and raw[i + 1] == 0
        and raw[i + 2] != 0
        and raw[i + 3] == 0
    )


def _decode_xml_text(xml_payload: str | bytes | bytearray) -> str:
    """Decodes XML payload bytes honoring BOMs and BOM-less UTF-16/UTF-32 per XML 1.0 Appendix F."""
    if isinstance(xml_payload, str):
        return xml_payload
    raw = bytes(xml_payload)
    if not raw:
        return ""
    # Check 4-byte UTF-32 BOMs BEFORE 2-byte UTF-16 BOMs (`\xff\xfe\x00\x00` vs `\xff\xfe`).
    if raw.startswith(b"\x00\x00\xfe\xff"):
        return raw[4:].decode("utf-32-be", errors="replace")
    if raw.startswith(b"\xff\xfe\x00\x00"):
        return raw[4:].decode("utf-32-le", errors="replace")
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="replace")
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace")

    # BOM-less UTF-32 before UTF-16 per XML 1.0 Appendix F.
    if _looks_utf32_be(raw):
        return raw.decode("utf-32-be", errors="replace")
    if _looks_utf32_le(raw):
        return raw.decode("utf-32-le", errors="replace")
    if _looks_utf16_be(raw):
        return raw.decode("utf-16-be", errors="replace")
    if _looks_utf16_le(raw):
        return raw.decode("utf-16-le", errors="replace")

    return raw.decode("utf-8", errors="replace")


def _find_doctype_end(text: str, start: int) -> int:
    """Linearly locates the closing `>` of a `<!DOCTYPE ...>` declaration respecting quotes and `[...]`."""
    n = len(text)
    i = start
    in_quote: Optional[str] = None
    bracket_depth = 0
    while i < n:
        ch = text[i]
        if in_quote is not None:
            if ch == in_quote:
                in_quote = None
        else:
            if ch in ("'", '"'):
                in_quote = ch
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                if bracket_depth > 0:
                    bracket_depth -= 1
            elif ch == ">" and bracket_depth == 0:
                return i
        i += 1
    return n


def _scan_xml_xxe(text: str, *, block_dtd: bool) -> Optional[tuple[int, str]]:
    """Linear O(n) scan for `<!ENTITY` and external `<!DOCTYPE` (`SYSTEM`/`PUBLIC`) regardless of padding."""
    entity_match = _XML_ENTITY_RE.search(text)
    if entity_match is not None:
        return (entity_match.start(), "XML <!ENTITY> declaration detected")

    pos = 0
    n = len(text)
    while pos < n:
        dt_match = _XML_ANY_DOCTYPE_RE.search(text, pos)
        if dt_match is None:
            break
        if block_dtd:
            return (dt_match.start(), "XML <!DOCTYPE> declaration blocked by policy")

        end_pos = _find_doctype_end(text, dt_match.end())
        doctype_body = text[dt_match.end() : end_pos]
        kw_match = _XML_DOCTYPE_EXTERNAL_RE.search(doctype_body)
        if kw_match is not None:
            matched_kw = kw_match.group(0).lstrip()
            if matched_kw.startswith("<!"):
                return (dt_match.start(), "XML <!ENTITY> declaration detected")
            return (dt_match.start(), "XML external DOCTYPE (SYSTEM/PUBLIC) detected")

        pos = end_pos + 1

    return None


def check_xml_payload(
    xml_text: str | bytes | bytearray,
    *,
    agent: Optional[RaspAgent] = None,
    req: Optional[RequestContext] = None,
    block_dtd: bool = False,
) -> Verdict:
    """Blocks XML External Entity (XXE) declarations (`<!ENTITY`, `SYSTEM`, `PUBLIC`)."""
    text = _decode_xml_text(xml_text)
    if not text:
        return Verdict.allow()

    finding = _scan_xml_xxe(text, block_dtd=block_dtd)
    if finding is None:
        return Verdict.allow()

    start, reason = finding
    active_agent = resolve_agent(agent)
    if active_agent is None:
        return Verdict.allow()

    snippet = text[max(0, start) : max(0, start) + 180].replace("\n", " ")
    active_req = req if req is not None else current_request()
    return active_agent.report_vm_detection(
        detector_id="python.xxe.external_entity",
        category="xxe",
        high_confidence=True,
        summary=reason,
        evidence=snippet,
        stack_frames=_capture_stack(),
        req=active_req,
        raise_on_block=True,
    )


def safe_xml_fromstring(
    xml_text: str | bytes | bytearray,
    *,
    agent: Optional[RaspAgent] = None,
    req: Optional[RequestContext] = None,
    block_dtd: bool = False,
) -> ET.Element:
    """Protected drop-in replacement for `xml.etree.ElementTree.fromstring`."""
    check_xml_payload(xml_text, agent=agent, req=req, block_dtd=block_dtd)
    return ET.fromstring(xml_text)


def _safe_fsdecode(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, (str, bytes, os.PathLike)):
        return os.fsdecode(val)
    return str(val)


def _split_cmd_string(cmd: str) -> list[str]:
    if not cmd or not cmd.strip():
        return []
    try:
        return shlex.split(cmd)
    except ValueError:
        return cmd.split()


def _eval_exec_audit(
    agent: RaspAgent,
    req: RequestContext,
    path_raw: Any,
    argv_raw: Any,
) -> None:
    if isinstance(argv_raw, (list, tuple)):
        str_args = [_safe_fsdecode(a) for a in argv_raw]
    elif isinstance(argv_raw, (str, bytes, os.PathLike)):
        str_args = _split_cmd_string(_safe_fsdecode(argv_raw))
    else:
        str_args = []

    if isinstance(path_raw, (str, bytes, os.PathLike)):
        program = os.fsdecode(path_raw)
    elif str_args:
        program = str_args[0]
    else:
        program = _safe_fsdecode(path_raw)

    cmd_args = str_args[1:] if len(str_args) > 1 else []
    agent.eval_command(
        program,
        cmd_args,
        via_shell=False,
        req=req,
        raise_on_block=True,
    )


def _audit_dispatcher(event: str, args: tuple[Any, ...]) -> None:
    if event not in _WATCHED_AUDIT_EVENTS:
        return

    if _IN_AUDIT_HOOK.get():
        return

    req = current_request()
    if req is None:
        return

    agent = _AUDIT_AGENT
    if agent is None or agent.is_closed:
        return

    token = _IN_AUDIT_HOOK.set(True)
    try:
        if event == "os.system":
            if not args:
                return
            cmd = _safe_fsdecode(args[0])
            agent.eval_command(cmd, via_shell=True, req=req, raise_on_block=True)
        elif event in ("os.exec", "os.posix_spawn"):
            if not args:
                return
            argv_raw = args[1] if len(args) > 1 else ()
            _eval_exec_audit(agent, req, args[0], argv_raw)
        elif event == "os.spawn":
            if not args:
                return
            # CPython `os.spawn(mode, path, args, env)` passes integer mode first.
            if len(args) >= 3 and isinstance(args[0], int):
                path_raw, argv_raw = args[1], args[2]
            else:
                path_raw = args[0]
                argv_raw = args[1] if len(args) > 1 else ()
            _eval_exec_audit(agent, req, path_raw, argv_raw)
        elif event == "subprocess.Popen":
            if len(args) < 2:
                return
            executable, raw_args = args[0], args[1]
            if isinstance(raw_args, (list, tuple)):
                str_args = [_safe_fsdecode(a) for a in raw_args]
                program = (
                    _safe_fsdecode(executable)
                    if executable is not None
                    else (str_args[0] if str_args else "")
                )
                cmd_args = str_args[1:] if len(str_args) > 1 else []
                agent.eval_command(
                    program,
                    cmd_args,
                    via_shell=False,
                    req=req,
                    raise_on_block=True,
                )
            elif isinstance(raw_args, (str, bytes, os.PathLike)):
                raw_str = _safe_fsdecode(raw_args)
                tokens = _split_cmd_string(raw_str)
                if executable is not None:
                    exec_str = _safe_fsdecode(executable)
                    agent.eval_command(
                        exec_str,
                        tokens,
                        via_shell=False,
                        req=req,
                        raise_on_block=True,
                    )
                    if raw_str:
                        agent.eval_command(
                            raw_str,
                            (),
                            via_shell=True,
                            req=req,
                            raise_on_block=True,
                        )
                else:
                    if raw_str:
                        agent.eval_command(
                            raw_str,
                            (),
                            via_shell=True,
                            req=req,
                            raise_on_block=True,
                        )
                    if tokens:
                        agent.eval_command(
                            tokens[0],
                            tokens[1:],
                            via_shell=False,
                            req=req,
                            raise_on_block=True,
                        )
            elif executable is not None:
                agent.eval_command(
                    _safe_fsdecode(executable),
                    (),
                    via_shell=False,
                    req=req,
                    raise_on_block=True,
                )
        elif event == "ctypes.dlopen":
            raw_name = args[0] if args else None
            lib_name = _safe_fsdecode(raw_name) if raw_name is not None else ""
            if lib_name and os.path.basename(lib_name) in _OWN_LIB_BASENAMES:
                return
            display = lib_name or "<process>"
            agent.report_vm_detection(
                detector_id="python.ctypes.dlopen",
                category="code_injection",
                high_confidence=True,
                summary=(
                    f"PEP 578 audit caught dynamic native library load `ctypes.dlopen({display})`"
                ),
                evidence=display[:180],
                stack_frames=_capture_stack(),
                req=req,
                raise_on_block=True,
            )
        elif event == "pickle.find_class":
            if len(args) < 2:
                return
            module_name = str(args[0])
            global_name = str(args[1])
            if is_dangerous_pickle_class(
                module_name,
                global_name,
                allowed_modules=agent.allowed_pickle_modules,
            ):
                agent.report_vm_detection(
                    detector_id="python.pickle.find_class",
                    category="python_pickle",
                    high_confidence=True,
                    summary=f"PEP 578 audit caught dangerous pickle.find_class `{module_name}.{global_name}`",
                    evidence=f"{module_name}.{global_name}",
                    stack_frames=_capture_stack(),
                    req=req,
                    raise_on_block=True,
                )
    finally:
        _IN_AUDIT_HOOK.reset(token)


def install_audit_hook(agent: RaspAgent) -> None:
    """Installs (once) and binds the PEP 578 `sys.addaudithook` dispatcher to `agent`.

    Monitors `os.system`, `os.exec`, `os.posix_spawn`, `os.spawn`, `subprocess.Popen`,
    `ctypes.dlopen`, and `pickle.find_class` during active requests.
    """
    global _AUDIT_REGISTERED, _AUDIT_AGENT
    with _AUDIT_LOCK:
        _AUDIT_AGENT = agent
        if not _AUDIT_REGISTERED:
            sys.addaudithook(_audit_dispatcher)
            _AUDIT_REGISTERED = True


def uninstall_audit_hook() -> None:
    """Detaches the active `RaspAgent` from the PEP 578 audit dispatcher."""
    global _AUDIT_AGENT
    with _AUDIT_LOCK:
        _AUDIT_AGENT = None


class AuditHookGuard:
    """Context manager temporarily binding the PEP 578 audit hook to `agent`."""

    def __init__(self, agent: RaspAgent) -> None:
        self._agent = agent
        self._previous: Optional[RaspAgent] = None

    def __enter__(self) -> RaspAgent:
        global _AUDIT_AGENT
        with _AUDIT_LOCK:
            self._previous = _AUDIT_AGENT
        install_audit_hook(self._agent)
        return self._agent

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        global _AUDIT_AGENT
        with _AUDIT_LOCK:
            _AUDIT_AGENT = self._previous
