"""Concurrency-safe request context propagation (`contextvars`) and W3C traceparent parsing."""

from __future__ import annotations

import json
import urllib.parse
from collections import deque
from contextvars import ContextVar, Token
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

MAX_PARAM_VALUES = 256
MAX_PARAM_VALUE_LEN = 8192
MAX_JSON_DEPTH = 8
MAX_HEADERS = 64
MAX_XFF_HEADERS = 16
MAX_XFF_TOTAL_BYTES = 4096
XFF_TRUNCATED_SENTINEL = "_xdr_xff_truncated_"
_XFF_TRUNCATED_SENTINEL_BYTES = XFF_TRUNCATED_SENTINEL.encode("ascii")
_XFF_TRUNCATED_FALLBACK_BYTES = b"_"

CLIENT_IP_TRUST_UNTRUSTED = 0
CLIENT_IP_TRUST_DIRECT_SOCKET = 1
CLIENT_IP_TRUST_TRUSTED_PROXY = 2

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")

_CURRENT_REQUEST: ContextVar[Optional["RequestContext"]] = ContextVar(
    "xdr_rasp_current_request",
    default=None,
)


def _is_hex(value: str) -> bool:
    return bool(value) and all(ch in _HEX_DIGITS for ch in value)


def parse_traceparent(header_value: str) -> tuple[str, str]:
    """Parses a W3C Trace Context `traceparent` header (`00-<32hex>-<16hex>-<flags>`).

    Returns `(trace_id, span_id)` normalized to lowercase hex, or `("", "")` if invalid.
    """
    raw = header_value.strip()
    if not raw:
        return ("", "")

    parts = raw.split("-")
    if len(parts) < 4:
        return ("", "")

    version, trace_id, span_id, flags = parts[0], parts[1], parts[2], parts[3]
    if len(version) != 2 or not _is_hex(version) or version.lower() == "ff":
        return ("", "")
    if version == "00" and len(parts) != 4:
        return ("", "")
    if len(trace_id) != 32 or not _is_hex(trace_id) or trace_id == "0" * 32:
        return ("", "")
    if len(span_id) != 16 or not _is_hex(span_id) or span_id == "0" * 16:
        return ("", "")
    if len(flags) != 2 or not _is_hex(flags):
        return ("", "")

    return (trace_id.lower(), span_id.lower())


def _trim_right_ascii_ows(raw: bytes) -> bytes:
    """Trims trailing ASCII OWS (`' '`, `'\\t'`) from UTF-8 bytes."""
    return raw.rstrip(b" \t")


def _truncate_xff_bytes(
    trimmed_right: bytes,
    max_bytes: int,
    *,
    allow_raw_tail_fallback: bool,
) -> bytes:
    if max_bytes <= 0 or not trimmed_right:
        return b""
    if len(trimmed_right) <= max_bytes:
        return trimmed_right

    best_start = -1
    # Trailing comma leaves an empty rightmost hop; fail closed rather than stripping it.
    if trimmed_right[-1] != 0x2C:  # b','
        n = len(trimmed_right)
        first_non_space = n
        for i in range(n - 1, -1, -1):
            b = trimmed_right[i]
            if b == 0x2C:  # b','
                if first_non_space < n and (n - first_non_space) <= max_bytes:
                    best_start = first_non_space
            elif b not in (0x20, 0x09):
                first_non_space = i
                if (n - first_non_space) > max_bytes:
                    break

    if best_start >= 0:
        return trimmed_right[best_start:]

    if not allow_raw_tail_fallback:
        return b""

    return (
        _XFF_TRUNCATED_SENTINEL_BYTES
        if max_bytes >= len(_XFF_TRUNCATED_SENTINEL_BYTES)
        else _XFF_TRUNCATED_FALLBACK_BYTES
    )


def _truncate_xff_rightmost_utf8(
    value: str,
    max_bytes: int,
    *,
    allow_raw_tail_fallback: bool,
) -> str:
    """Truncates a single `X-Forwarded-For` value from the LEFT on a comma boundary
    so rightmost trusted reverse-proxy hops fit within `max_bytes` UTF-8 bytes.

    Fail-closed behavior:
    - Trims trailing ASCII OWS (`' '`, `'\\t'`) first.
    - Never strips a trailing comma or slices mid-hop/mid-IP.
    - When no valid comma-delimited suffix fits: drops older headers (`""`) if
      `not allow_raw_tail_fallback`, or emits `XFF_TRUNCATED_SENTINEL` (or `"_"`
      when `max_bytes < 19`) for the rightmost header so `TrustedProxyExtractor`
      fails closed to `IpTrust::UntrustedClaim`.
    """
    if max_bytes <= 0:
        return ""
    trimmed_right = _trim_right_ascii_ows(value.encode("utf-8", errors="replace"))
    out = _truncate_xff_bytes(
        trimmed_right,
        max_bytes,
        allow_raw_tail_fallback=allow_raw_tail_fallback,
    )
    return out.decode("utf-8", errors="replace")


def retain_request_headers(
    raw_headers: Iterable[tuple[str, str]],
) -> list[tuple[str, str]]:
    """Caps non-XFF headers at `MAX_HEADERS` while preserving `x-forwarded-for`
    headers cap-exempt (up to `MAX_XFF_HEADERS` rightmost headers and
    `MAX_XFF_TOTAL_BYTES` total UTF-8 bytes, truncating from the left on comma
    boundaries to retain rightmost reverse-proxy hops).
    """
    non_xff: list[tuple[int, str, str]] = []
    xff_candidates: deque[tuple[int, str, str]] = deque(maxlen=MAX_XFF_HEADERS)

    for idx, (name, value) in enumerate(raw_headers):
        if name.lower() == "x-forwarded-for":
            xff_candidates.append((idx, name, value))
        elif len(non_xff) < MAX_HEADERS:
            non_xff.append((idx, name, value))

    if not xff_candidates:
        return [(name, value) for _, name, value in non_xff]

    kept_xff_rev: list[tuple[int, str, str]] = []
    remaining = MAX_XFF_TOTAL_BYTES
    has_non_empty_retained = False
    for idx, name, value in reversed(xff_candidates):
        if remaining <= 0:
            break
        trimmed_right = _trim_right_ascii_ows(value.encode("utf-8", errors="replace"))
        if not trimmed_right:
            kept_xff_rev.append((idx, name, ""))
            continue
        if len(trimmed_right) <= remaining:
            kept_xff_rev.append(
                (idx, name, trimmed_right.decode("utf-8", errors="replace"))
            )
            remaining -= len(trimmed_right)
            has_non_empty_retained = True
        else:
            truncated = _truncate_xff_bytes(
                trimmed_right,
                remaining,
                allow_raw_tail_fallback=not has_non_empty_retained,
            )
            if truncated:
                kept_xff_rev.append(
                    (idx, name, truncated.decode("utf-8", errors="replace"))
                )
            break

    kept_xff_rev.reverse()
    combined = non_xff + kept_xff_rev
    combined.sort(key=lambda item: item[0])
    return [(name, value) for _, name, value in combined]


@dataclass
class RequestContext:
    """Active HTTP/RPC request context propagated across sync/async boundaries."""

    request_id: str = ""
    trace_id: str = ""
    span_id: str = ""
    client_ip: str = ""
    peer_ip: str = ""
    client_ip_trust: int = CLIENT_IP_TRUST_UNTRUSTED
    method: str = ""
    path: str = ""
    route: str = ""
    query: str = ""
    user_id: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)
    param_values: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.headers:
            self.headers = retain_request_headers(self.headers)

    def is_present(self) -> bool:
        """Returns True if any request metadata or parameter value is populated."""
        return bool(
            self.request_id
            or self.trace_id
            or self.span_id
            or self.client_ip
            or self.peer_ip
            or self.method
            or self.path
            or self.route
            or self.query
            or self.user_id
            or self.headers
            or self.param_values
        )

    def effective_route(self) -> str:
        """Returns normalized route when available, falling back to raw path."""
        return self.route if self.route else self.path

    def add_param_value(self, value: str) -> None:
        """Appends a bounded, deduplicated request parameter value for taint alignment."""
        if not value or len(self.param_values) >= MAX_PARAM_VALUES:
            return
        bounded = value[:MAX_PARAM_VALUE_LEN]
        if bounded not in self.param_values:
            self.param_values.append(bounded)


def extract_query_params(query_string: str) -> list[str]:
    """Extracts decoded parameter values from a URL query or form-urlencoded string."""
    if not query_string:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for _, val in urllib.parse.parse_qsl(query_string, keep_blank_values=False):
        if not val:
            continue
        bounded = val[:MAX_PARAM_VALUE_LEN]
        if bounded not in seen:
            seen.add(bounded)
            out.append(bounded)
            if len(out) >= MAX_PARAM_VALUES:
                break
    return out


def _extract_truncated_json_strings(
    text: str,
    out: list[str],
    seen: set[str],
) -> None:
    """Linear O(n) fallback extracting JSON keys and string values from truncated JSON prefixes."""
    n = len(text)
    i = 0
    while i < n and len(out) < MAX_PARAM_VALUES:
        start = text.find('"', i)
        if start == -1:
            break
        j = start + 1
        closed = False
        while j < n:
            ch = text[j]
            if ch == "\\":
                j += 2
                continue
            if ch == '"':
                closed = True
                break
            j += 1

        if closed:
            raw_lit = text[start : j + 1]
            try:
                decoded = json.loads(raw_lit)
            except (ValueError, TypeError):
                decoded = text[start + 1 : j]
            if isinstance(decoded, str) and decoded:
                bounded = decoded[:MAX_PARAM_VALUE_LEN]
                if bounded not in seen:
                    seen.add(bounded)
                    out.append(bounded)
            i = j + 1
        else:
            tail = text[start + 1 : min(n, start + 1 + MAX_PARAM_VALUE_LEN)]
            if tail and tail not in seen:
                seen.add(tail)
                out.append(tail)
            break


def extract_json_params(payload: bytes | str) -> list[str]:
    """Extracts JSON object keys and scalar string values safely within depth bounds.

    Falls back to a linear string-literal scan when a bounded request body prefix is truncated.
    """
    if not payload:
        return []
    out: list[str] = []
    seen: set[str] = set()
    try:
        parsed = json.loads(payload)
    except (ValueError, TypeError):
        text = (
            payload.decode("utf-8", errors="replace")
            if isinstance(payload, (bytes, bytearray))
            else str(payload)
        )
        _extract_truncated_json_strings(text, out, seen)
        return out

    _walk_json_values(parsed, out, seen, depth=0)
    return out


def _walk_json_values(
    obj: Any,
    out: list[str],
    seen: set[str],
    depth: int,
) -> None:
    if depth > MAX_JSON_DEPTH or len(out) >= MAX_PARAM_VALUES:
        return
    if isinstance(obj, str):
        if obj:
            bounded = obj[:MAX_PARAM_VALUE_LEN]
            if bounded not in seen:
                seen.add(bounded)
                out.append(bounded)
    elif isinstance(obj, dict):
        for key, val in obj.items():
            if isinstance(key, str) and key:
                bounded_key = key[:MAX_PARAM_VALUE_LEN]
                if bounded_key not in seen:
                    seen.add(bounded_key)
                    out.append(bounded_key)
                    if len(out) >= MAX_PARAM_VALUES:
                        return
            _walk_json_values(val, out, seen, depth + 1)
            if len(out) >= MAX_PARAM_VALUES:
                return
    elif isinstance(obj, list):
        for item in obj:
            _walk_json_values(item, out, seen, depth + 1)
            if len(out) >= MAX_PARAM_VALUES:
                return


def current_request() -> Optional[RequestContext]:
    """Returns the currently active `RequestContext` in this thread/async task, or `None`."""
    return _CURRENT_REQUEST.get()


class RequestScope:
    """Sync & async context manager binding a `RequestContext` into `contextvars`."""

    __slots__ = ("_context", "_token")

    def __init__(self, context: RequestContext) -> None:
        self._context = context
        self._token: Optional[Token[Optional[RequestContext]]] = None

    @property
    def context(self) -> RequestContext:
        return self._context

    def __enter__(self) -> RequestContext:
        self._token = _CURRENT_REQUEST.set(self._context)
        return self._context

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if self._token is not None:
            _CURRENT_REQUEST.reset(self._token)
            self._token = None

    async def __aenter__(self) -> RequestContext:
        return self.__enter__()

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.__exit__(exc_type, exc_val, exc_tb)
