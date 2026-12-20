"""WSGI (PEP 3333) and ASGI 3.0 middlewares for `xdr_rasp`.

Extracts client IP, W3C `traceparent` (`trace_id`/`span_id`), route, headers, and bounded
query/form/JSON parameter values into a `contextvars`-backed `RequestScope`, enforces
workload circuit isolation (HTTP 503) and request-level blocking (HTTP 403) without
disrupting concurrent healthy requests.
"""

from __future__ import annotations

import io
import json
import uuid
from typing import Any, Awaitable, Callable, Iterable, Iterator, Optional

from xdr_rasp.bridge.native import (
    RaspAgent,
    RaspCircuitIsolated,
    RaspSecurityBlocked,
    resolve_agent,
)
from xdr_rasp.context.scope import (
    MAX_HEADERS,
    RequestContext,
    RequestScope,
    extract_json_params,
    extract_query_params,
    parse_traceparent,
)

DEFAULT_MAX_BODY_BYTES = 256 * 1024
_BODY_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _status_line(code: int) -> str:
    reasons = {
        400: "Bad Request",
        403: "Forbidden",
        429: "Too Many Requests",
        500: "Internal Server Error",
        503: "Service Unavailable",
    }
    return f"{code} {reasons.get(code, 'Blocked')}"


def _blocked_body(exc: RaspSecurityBlocked) -> bytes:
    error_kind = (
        "workload_isolated"
        if isinstance(exc, RaspCircuitIsolated)
        else "request_blocked"
    )
    payload = {
        "error": error_kind,
        "rule_id": exc.rule_id,
        "ioa_id": exc.ioa_id,
        "status": exc.http_status,
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def _extract_body_params(content_type: str, body: bytes, ctx: RequestContext) -> None:
    if not body:
        return
    media_type = content_type.split(";", 1)[0].strip().lower()
    if media_type == "application/x-www-form-urlencoded":
        decoded = body.decode("utf-8", errors="replace")
        for val in extract_query_params(decoded):
            ctx.add_param_value(val)
    elif media_type == "application/json" or media_type.endswith("+json"):
        for val in extract_json_params(body):
            ctx.add_param_value(val)


class _ChainedBinaryStream:
    """Replays a buffered prefix before delegating reads to the underlying WSGI stream."""

    def __init__(self, prefix: bytes, tail: Any) -> None:
        self._prefix = io.BytesIO(prefix)
        self._tail = tail

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            return self._prefix.read() + self._tail.read()
        first = self._prefix.read(size)
        if len(first) >= size:
            return first
        return first + self._tail.read(size - len(first))

    def readline(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            line = self._prefix.readline()
            if line.endswith(b"\n"):
                return line
            return line + self._tail.readline()
        line = self._prefix.readline(size)
        if len(line) >= size or line.endswith(b"\n"):
            return line
        return line + self._tail.readline(size - len(line))

    def __iter__(self) -> Iterator[bytes]:
        while True:
            line = self.readline()
            if not line:
                break
            yield line


def _build_wsgi_context(
    environ: dict[str, Any],
    max_body_bytes: int,
) -> RequestContext:
    method = str(environ.get("REQUEST_METHOD", "GET")).upper()
    path = str(environ.get("PATH_INFO", "/"))
    script_name = str(environ.get("SCRIPT_NAME", ""))
    route = f"{script_name}{path}" if script_name else path
    query = str(environ.get("QUERY_STRING", ""))

    headers: list[tuple[str, str]] = []
    traceparent = ""
    forwarded_for = ""
    request_id = ""
    user_id = ""

    for key, raw_val in environ.items():
        if not isinstance(raw_val, str):
            continue
        if key.startswith("HTTP_"):
            name = key[5:].replace("_", "-").lower()
            if len(headers) < MAX_HEADERS:
                headers.append((name, raw_val))
            if name == "traceparent":
                traceparent = raw_val
            elif name == "x-forwarded-for":
                forwarded_for = raw_val
            elif name == "x-request-id":
                request_id = raw_val
            elif name == "x-user-id":
                user_id = raw_val

    content_type = str(environ.get("CONTENT_TYPE", ""))
    if content_type and len(headers) < MAX_HEADERS:
        headers.append(("content-type", content_type))

    client_ip = ""
    if forwarded_for:
        client_ip = forwarded_for.split(",", 1)[0].strip()
    if not client_ip:
        client_ip = str(environ.get("REMOTE_ADDR", "")).strip()

    trace_id, span_id = parse_traceparent(traceparent)
    if not request_id:
        request_id = uuid.uuid4().hex

    ctx = RequestContext(
        request_id=request_id,
        trace_id=trace_id,
        span_id=span_id,
        client_ip=client_ip,
        method=method,
        path=path,
        route=route,
        query=query,
        user_id=user_id,
        headers=headers,
    )

    for val in extract_query_params(query):
        ctx.add_param_value(val)

    media_type = content_type.split(";", 1)[0].strip().lower()
    if (
        max_body_bytes > 0
        and method in _BODY_METHODS
        and (
            media_type in ("application/x-www-form-urlencoded", "application/json")
            or media_type.endswith("+json")
        )
    ):
        wsgi_input = environ.get("wsgi.input")
        if wsgi_input is not None:
            raw_len = str(environ.get("CONTENT_LENGTH", "")).strip()
            content_len: Optional[int] = None
            if raw_len:
                try:
                    parsed_len = int(raw_len)
                    if parsed_len >= 0:
                        content_len = parsed_len
                except ValueError:
                    content_len = None

            if content_len is not None:
                if content_len <= max_body_bytes:
                    body = wsgi_input.read(content_len) if content_len > 0 else b""
                    environ["wsgi.input"] = io.BytesIO(body)
                    _extract_body_params(content_type, body, ctx)
                else:
                    # Extract parameters from the bounded prefix even on oversized bodies
                    # while replaying the full stream cleanly to the downstream WSGI app.
                    prefix = wsgi_input.read(max_body_bytes)
                    environ["wsgi.input"] = _ChainedBinaryStream(prefix, wsgi_input)
                    _extract_body_params(content_type, prefix, ctx)
            else:
                chunk = wsgi_input.read(max_body_bytes + 1)
                if len(chunk) <= max_body_bytes:
                    environ["wsgi.input"] = io.BytesIO(chunk)
                    _extract_body_params(content_type, chunk, ctx)
                else:
                    environ["wsgi.input"] = _ChainedBinaryStream(chunk, wsgi_input)
                    _extract_body_params(content_type, chunk[:max_body_bytes], ctx)

    return ctx


class WSGIRaspMiddleware:
    """PEP 3333 WSGI middleware binding `RequestScope` and enforcing RASP verdicts."""

    def __init__(
        self,
        app: Callable[[dict[str, Any], Callable[..., Any]], Iterable[bytes]],
        agent: Optional[RaspAgent] = None,
        *,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    ) -> None:
        self._app = app
        self._agent = agent
        self._max_body_bytes = max(0, int(max_body_bytes))

    def __call__(
        self,
        environ: dict[str, Any],
        start_response: Callable[..., Any],
    ) -> Iterable[bytes]:
        active_agent = resolve_agent(self._agent)
        ctx = _build_wsgi_context(environ, self._max_body_bytes)

        if active_agent is None:
            with RequestScope(ctx):
                return self._app(environ, start_response)

        with RequestScope(ctx):
            try:
                active_agent.check_entry(ctx, raise_on_block=True)
            except RaspSecurityBlocked as exc:
                return self._send_blocked(start_response, exc)

            captured_status: list[Any] = []
            writer_ref: list[Callable[[bytes], Any]] = []
            headers_sent = False

            def buffered_start_response(
                status: str,
                response_headers: list[tuple[str, str]],
                exc_info: Any = None,
            ) -> Callable[[bytes], Any]:
                nonlocal headers_sent
                if exc_info is not None and headers_sent:
                    start_response(status, response_headers, exc_info)
                captured_status.clear()
                captured_status.extend((status, response_headers, exc_info))

                def write_cb(data: bytes) -> Any:
                    nonlocal headers_sent
                    if not headers_sent:
                        headers_sent = True
                        writer = start_response(status, response_headers, exc_info)
                        if callable(writer):
                            writer_ref.append(writer)
                    if writer_ref:
                        return writer_ref[0](data)
                    return None

                return write_cb

            try:
                app_iter = self._app(environ, buffered_start_response)
            except RaspSecurityBlocked as exc:
                if not headers_sent:
                    return self._send_blocked(start_response, exc)
                raise

        return self._stream_response(
            ctx,
            app_iter,
            captured_status,
            headers_sent,
            start_response,
        )

    def _stream_response(
        self,
        ctx: RequestContext,
        app_iter: Iterable[bytes],
        captured_status: list[Any],
        initial_headers_sent: bool,
        start_response: Callable[..., Any],
    ) -> Iterator[bytes]:
        headers_sent = initial_headers_sent
        it = iter(app_iter)
        try:
            while True:
                try:
                    with RequestScope(ctx):
                        chunk = next(it)
                except StopIteration:
                    break
                if not headers_sent and captured_status:
                    headers_sent = True
                    start_response(*captured_status)
                yield chunk
            if not headers_sent and captured_status:
                headers_sent = True
                start_response(*captured_status)
        except RaspSecurityBlocked as exc:
            if not headers_sent:
                headers_sent = True
                for part in self._send_blocked(start_response, exc):
                    yield part
            else:
                raise
        finally:
            close_iter = getattr(it, "close", None)
            close_app = getattr(app_iter, "close", None)
            with RequestScope(ctx):
                try:
                    if callable(close_iter):
                        close_iter()
                finally:
                    if it is not app_iter and callable(close_app):
                        close_app()

    @staticmethod
    def _send_blocked(
        start_response: Callable[..., Any],
        exc: RaspSecurityBlocked,
    ) -> list[bytes]:
        body = _blocked_body(exc)
        status = _status_line(exc.http_status)
        headers = [
            ("Content-Type", "application/json; charset=utf-8"),
            ("Content-Length", str(len(body))),
            ("X-XDR-RASP-Action", "isolated" if isinstance(exc, RaspCircuitIsolated) else "blocked"),
        ]
        start_response(status, headers)
        return [body]


class ASGIRaspMiddleware:
    """ASGI 3.0 middleware binding `RequestScope` and enforcing RASP verdicts."""

    def __init__(
        self,
        app: Callable[
            [dict[str, Any], Callable[[], Awaitable[dict[str, Any]]], Callable[[dict[str, Any]], Awaitable[None]]],
            Awaitable[None],
        ],
        agent: Optional[RaspAgent] = None,
        *,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    ) -> None:
        self._app = app
        self._agent = agent
        self._max_body_bytes = max(0, int(max_body_bytes))

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        active_agent = resolve_agent(self._agent)
        ctx, content_type = self._build_asgi_context(scope)

        replay_receive = receive
        media_type = content_type.split(";", 1)[0].strip().lower()
        if (
            ctx.method in _BODY_METHODS
            and (
                media_type in ("application/x-www-form-urlencoded", "application/json")
                or media_type.endswith("+json")
            )
            and self._max_body_bytes > 0
        ):
            buffered_messages: list[dict[str, Any]] = []
            body_chunks: list[bytes] = []
            collected_bytes = 0
            truncated = False

            while True:
                msg = await receive()
                buffered_messages.append(msg)
                if msg.get("type") != "http.request":
                    break
                chunk = msg.get("body", b"")
                if chunk:
                    remaining = self._max_body_bytes - collected_bytes
                    if remaining > 0:
                        if len(chunk) <= remaining:
                            body_chunks.append(chunk)
                            collected_bytes += len(chunk)
                        else:
                            body_chunks.append(chunk[:remaining])
                            collected_bytes += remaining
                            truncated = True
                    else:
                        truncated = True
                if not msg.get("more_body", False) or truncated:
                    break

            if body_chunks:
                _extract_body_params(
                    content_type,
                    b"".join(body_chunks)[: self._max_body_bytes],
                    ctx,
                )

            msg_index = 0

            async def _replay() -> dict[str, Any]:
                nonlocal msg_index
                if msg_index < len(buffered_messages):
                    item = buffered_messages[msg_index]
                    msg_index += 1
                    return item
                return await receive()

            replay_receive = _replay

        if active_agent is None:
            async with RequestScope(ctx):
                await self._app(scope, replay_receive, send)
            return

        response_started = False

        async def wrapped_send(message: dict[str, Any]) -> None:
            nonlocal response_started
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        async with RequestScope(ctx):
            try:
                active_agent.check_entry(ctx, raise_on_block=True)
                await self._app(scope, replay_receive, wrapped_send)
            except RaspSecurityBlocked as exc:
                if not response_started:
                    await self._send_blocked(send, exc)
                else:
                    raise

    @staticmethod
    def _build_asgi_context(scope: dict[str, Any]) -> tuple[RequestContext, str]:
        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        root_path = str(scope.get("root_path", ""))
        route = f"{root_path}{path}" if root_path else path

        raw_qs = scope.get("query_string", b"")
        if isinstance(raw_qs, (bytes, bytearray)):
            query = raw_qs.decode("latin-1")
        else:
            query = str(raw_qs)

        headers: list[tuple[str, str]] = []
        traceparent = ""
        forwarded_for = ""
        request_id = ""
        user_id = ""
        content_type = ""

        for raw_key, raw_val in scope.get("headers", ()):
            name = (
                raw_key.decode("latin-1").lower()
                if isinstance(raw_key, (bytes, bytearray))
                else str(raw_key).lower()
            )
            val = (
                raw_val.decode("latin-1")
                if isinstance(raw_val, (bytes, bytearray))
                else str(raw_val)
            )
            if len(headers) < MAX_HEADERS:
                headers.append((name, val))
            if name == "traceparent":
                traceparent = val
            elif name == "x-forwarded-for":
                forwarded_for = val
            elif name == "x-request-id":
                request_id = val
            elif name == "x-user-id":
                user_id = val
            elif name == "content-type":
                content_type = val

        client_ip = ""
        if forwarded_for:
            client_ip = forwarded_for.split(",", 1)[0].strip()
        if not client_ip:
            client = scope.get("client")
            if isinstance(client, (tuple, list)) and client:
                client_ip = str(client[0])

        trace_id, span_id = parse_traceparent(traceparent)
        if not request_id:
            request_id = uuid.uuid4().hex

        ctx = RequestContext(
            request_id=request_id,
            trace_id=trace_id,
            span_id=span_id,
            client_ip=client_ip,
            method=method,
            path=path,
            route=route,
            query=query,
            user_id=user_id,
            headers=headers,
        )
        for val in extract_query_params(query):
            ctx.add_param_value(val)

        return ctx, content_type

    @staticmethod
    async def _send_blocked(
        send: Callable[[dict[str, Any]], Awaitable[None]],
        exc: RaspSecurityBlocked,
    ) -> None:
        body = _blocked_body(exc)
        action_header = (
            b"isolated" if isinstance(exc, RaspCircuitIsolated) else b"blocked"
        )
        await send(
            {
                "type": "http.response.start",
                "status": exc.http_status,
                "headers": [
                    (b"content-type", b"application/json; charset=utf-8"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"x-xdr-rasp-action", action_header),
                ],
            }
        )
        await send(
            {
                "type": "http.response.body",
                "body": body,
                "more_body": False,
            }
        )
