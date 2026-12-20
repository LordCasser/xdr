"""Request-scoped tainted `eval`/`exec`/`compile` and Jinja2 SSTI dunder-escape detectors."""

from __future__ import annotations

import ast
import builtins
import re
import traceback
import types
from typing import Any, Optional

from xdr_rasp.bridge.native import RaspAgent, resolve_agent
from xdr_rasp.bridge.tlv import Verdict
from xdr_rasp.context.scope import RequestContext, current_request

HIGH_RISK_SSTI_DUNDERS = (
    "__subclasses__",
    "__mro__",
    "__globals__",
    "__builtins__",
    "__base__",
    "__bases__",
    "__import__",
    "__code__",
    "__closure__",
    "__getattribute__",
    "__reduce__",
    "__reduce_ex__",
)

_SECONDARY_SSTI_DUNDERS = (
    "__init__",
    "__dict__",
    "__class__",
)

_MAX_AST_NODES = 4096
_MAX_CODE_OBJECTS = 256

# Decodes hex (`\x5f`), Unicode (`\u005f`, `\U0000005f`), and octal (`\137`) escapes linearly.
_ESCAPE_RE = re.compile(
    r"\\x([0-9a-fA-F]{2})"
    r"|\\u([0-9a-fA-F]{4})"
    r"|\\U([0-9a-fA-F]{8})"
    r"|\\([0-7]{1,3})"
)
# Folds adjacent quoted string concatenations via Jinja `~`, Python `+`, or whitespace.
_STR_CONCAT_RE = re.compile(r"""['"]\s*(?:~|\+)\s*['"]""")
_JINJA_ATTR_CALL_RE = re.compile(r"\|\s*attr\s*\(", re.IGNORECASE)
_SAFE_STATIC_ATTR_ARG_RE = re.compile(r"""^\s*(['"])([A-Za-z][A-Za-z0-9_]*)\1\s*$""")


def _capture_stack(limit: int = 8) -> list[str]:
    frames = traceback.extract_stack(limit=limit + 3)[:-2]
    return [f"{f.filename}:{f.lineno}:{f.name}" for f in frames[-limit:]]


def _decode_escapes(text: str) -> str:
    """Decodes printable ASCII hex (`\\x5f`), Unicode (`\\u005f`/`\\U0000005f`), and octal (`\\137`) escapes."""
    if "\\" not in text:
        return text

    def _repl(match: re.Match[str]) -> str:
        if match.group(1) is not None:
            val = int(match.group(1), 16)
        elif match.group(2) is not None:
            val = int(match.group(2), 16)
        elif match.group(3) is not None:
            val = int(match.group(3), 16)
        else:
            val = int(match.group(4), 8)
        return chr(val) if 0x20 <= val <= 0x7E else match.group(0)

    return _ESCAPE_RE.sub(_repl, text)


def _fold_string_concat(text: str) -> str:
    """Folds quoted string literal concatenations using Jinja `~` or Python `+`."""
    if "~" not in text and "+" not in text:
        return text
    cur = text
    for _ in range(4):
        nxt = _STR_CONCAT_RE.sub("", cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _find_matching_paren(text: str, open_idx: int) -> int:
    """Returns the index of the closing `)` matching `text[open_idx] == '('`, or `len(text)`."""
    depth = 1
    i = open_idx + 1
    n = len(text)
    in_quote: Optional[str] = None
    while i < n and depth > 0:
        ch = text[i]
        if in_quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
        else:
            if ch in ("'", '"'):
                in_quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return n


def _detect_suspicious_jinja_attr(normalized: str) -> Optional[str]:
    """Detects dunder or dynamic `|attr(...)` filter invocations in Jinja2 expressions."""
    for match in _JINJA_ATTR_CALL_RE.finditer(normalized):
        open_idx = match.end() - 1
        close_idx = _find_matching_paren(normalized, open_idx)
        inner = normalized[open_idx + 1 : close_idx].strip()
        if not inner:
            return "|attr()"
        # Allow only plain quoted non-dunder public identifiers like `|attr('title')`.
        safe_match = _SAFE_STATIC_ATTR_ARG_RE.match(inner)
        if safe_match is not None and "__" not in safe_match.group(2):
            continue
        return normalized[match.start() : min(close_idx + 1, match.start() + 80)]
    return None


def detect_ssti_dunder_escape(expr: str) -> Optional[str]:
    """Inspects a template or dynamic expression for Jinja2/Python SSTI dunder escape chains.

    Decodes hex/octal/Unicode escapes, folds Jinja `~` and Python `+` string concatenations,
    and flags both high-risk dunders and dynamic/dunder `|attr(...)` filter calls.
    """
    if not expr:
        return None
    normalized = _decode_escapes(expr)
    normalized = _fold_string_concat(normalized)
    if "\\" in normalized:
        normalized = _decode_escapes(normalized)

    for dunder in HIGH_RISK_SSTI_DUNDERS:
        if dunder in normalized:
            return dunder

    if "__class__" in normalized:
        for secondary in ("__init__", "__dict__", "mro", "base", "subclasses"):
            if secondary in normalized:
                return f"__class__+{secondary}"

    attr_hit = _detect_suspicious_jinja_attr(normalized)
    if attr_hit is not None:
        return attr_hit

    return None


def _extract_ast_text(node: ast.AST) -> str:
    """Recursively extracts identifiers, attributes, constants, and unparsed code from `ast.AST`."""
    parts: list[str] = []
    try:
        unparsed = ast.unparse(node)
        if unparsed:
            parts.append(unparsed)
    except Exception:
        pass

    count = 0
    for child in ast.walk(node):
        count += 1
        if count > _MAX_AST_NODES:
            break
        if isinstance(child, ast.Name):
            parts.append(child.id)
        elif isinstance(child, ast.Attribute):
            parts.append(child.attr)
        elif isinstance(child, ast.Constant):
            if isinstance(child.value, str) and child.value:
                parts.append(child.value)
            elif isinstance(child.value, (bytes, bytearray)) and child.value:
                parts.append(child.value.decode("utf-8", errors="replace"))
        elif isinstance(child, ast.Import):
            for alias in child.names:
                parts.append(alias.name)
        elif isinstance(child, ast.ImportFrom):
            if child.module:
                parts.append(child.module)
            for alias in child.names:
                parts.append(alias.name)
        elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            parts.append(child.name)
    return " ".join(parts)


def _extract_code_text(root_code: types.CodeType) -> str:
    """Recursively extracts names and constants across nested `types.CodeType.co_consts`."""
    parts: list[str] = []
    stack: list[types.CodeType] = [root_code]
    seen: set[int] = set()

    while stack and len(seen) < _MAX_CODE_OBJECTS:
        co = stack.pop()
        co_id = id(co)
        if co_id in seen:
            continue
        seen.add(co_id)

        parts.extend(co.co_names)
        parts.extend(co.co_varnames)
        parts.extend(co.co_freevars)
        parts.extend(co.co_cellvars)

        const_stack: list[Any] = list(co.co_consts)
        const_steps = 0
        while const_stack and const_steps < _MAX_AST_NODES:
            const_steps += 1
            item = const_stack.pop()
            if isinstance(item, str) and item:
                parts.append(item)
            elif isinstance(item, (bytes, bytearray)) and item:
                parts.append(item.decode("utf-8", errors="replace"))
            elif isinstance(item, types.CodeType):
                if id(item) not in seen:
                    stack.append(item)
            elif isinstance(item, (tuple, frozenset)):
                const_stack.extend(item)

    return " ".join(parts)


def _source_to_text(source: Any) -> str:
    if isinstance(source, str):
        return source
    if isinstance(source, (bytes, bytearray)):
        return source.decode("utf-8", errors="replace")
    if isinstance(source, ast.AST):
        return _extract_ast_text(source)
    if isinstance(source, types.CodeType):
        return _extract_code_text(source)
    return ""


def _is_source_tainted(source_text: str, req: RequestContext) -> Optional[str]:
    for param in req.param_values:
        if len(param) < 2:
            continue
        if param in source_text or (len(source_text) >= 2 and source_text in param):
            return param
    return None


def check_template_expr(
    expr: str,
    *,
    agent: Optional[RaspAgent] = None,
    req: Optional[RequestContext] = None,
    require_request: bool = False,
) -> Verdict:
    """Checks a template expression (e.g. Jinja2) for SSTI dunder-chain escapes."""
    active_agent = resolve_agent(agent)
    if active_agent is None:
        return Verdict.allow()

    active_req = req if req is not None else current_request()
    if require_request and active_req is None:
        return Verdict.allow()

    matched = detect_ssti_dunder_escape(expr)
    if matched is None:
        return Verdict.allow()

    return active_agent.report_vm_detection(
        detector_id="python.ssti.dunder_escape",
        category="ssti",
        high_confidence=True,
        summary=f"SSTI dunder escape chain `{matched}` detected in template expression",
        evidence=expr[:180],
        stack_frames=_capture_stack(),
        req=active_req,
        raise_on_block=True,
    )


def check_dynamic_code(
    source: Any,
    *,
    operation: str = "eval",
    agent: Optional[RaspAgent] = None,
    req: Optional[RequestContext] = None,
) -> Verdict:
    """Checks `eval`/`exec`/`compile` source during an active `RequestScope`.

    Startup and background non-request code execution is allowed cleanly with zero FP.
    """
    active_req = req if req is not None else current_request()
    if active_req is None:
        return Verdict.allow()

    active_agent = resolve_agent(agent)
    if active_agent is None:
        return Verdict.allow()

    source_text = _source_to_text(source)
    if not source_text:
        return Verdict.allow()

    ssti_match = detect_ssti_dunder_escape(source_text)
    if ssti_match is not None:
        return active_agent.report_vm_detection(
            detector_id="python.ssti.dunder_escape",
            category="ssti",
            high_confidence=True,
            summary=f"SSTI dunder escape `{ssti_match}` inside `{operation}()`",
            evidence=source_text[:180],
            stack_frames=_capture_stack(),
            req=active_req,
            raise_on_block=True,
        )

    tainted_param = _is_source_tainted(source_text, active_req)
    if tainted_param is not None:
        return active_agent.report_vm_detection(
            detector_id="python.dynamic_code.tainted_eval",
            category="code_injection",
            high_confidence=True,
            summary=f"request-tainted dynamic code passed to `{operation}()`",
            evidence=source_text[:180],
            stack_frames=_capture_stack(),
            req=active_req,
            raise_on_block=True,
        )

    return Verdict.allow()


def safe_eval(
    source: Any,
    globals_dict: Optional[dict[str, Any]] = None,
    locals_dict: Any = None,
    *,
    agent: Optional[RaspAgent] = None,
    req: Optional[RequestContext] = None,
) -> Any:
    """Protected wrapper around `builtins.eval`."""
    check_dynamic_code(source, operation="eval", agent=agent, req=req)
    if globals_dict is None and locals_dict is None:
        return builtins.eval(source)
    if locals_dict is None:
        return builtins.eval(source, globals_dict)
    return builtins.eval(source, globals_dict, locals_dict)


def safe_exec(
    source: Any,
    globals_dict: Optional[dict[str, Any]] = None,
    locals_dict: Any = None,
    *,
    agent: Optional[RaspAgent] = None,
    req: Optional[RequestContext] = None,
) -> None:
    """Protected wrapper around `builtins.exec`."""
    check_dynamic_code(source, operation="exec", agent=agent, req=req)
    if globals_dict is None and locals_dict is None:
        builtins.exec(source)
    elif locals_dict is None:
        builtins.exec(source, globals_dict)
    else:
        builtins.exec(source, globals_dict, locals_dict)


def safe_compile(
    source: Any,
    filename: str | bytes,
    mode: str,
    *args: Any,
    agent: Optional[RaspAgent] = None,
    req: Optional[RequestContext] = None,
    **kwargs: Any,
) -> Any:
    """Protected wrapper around `builtins.compile`."""
    check_dynamic_code(source, operation="compile", agent=agent, req=req)
    return builtins.compile(source, filename, mode, *args, **kwargs)
