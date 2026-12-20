"""Request context propagation and WSGI/ASGI middlewares."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from xdr_rasp.context.scope import (
    RequestContext,
    RequestScope,
    current_request,
    extract_json_params,
    extract_query_params,
    parse_traceparent,
)

if TYPE_CHECKING:
    from xdr_rasp.context.middleware import (
        DEFAULT_MAX_BODY_BYTES,
        ASGIRaspMiddleware,
        WSGIRaspMiddleware,
    )

_LAZY_MIDDLEWARE_EXPORTS = frozenset(
    {"ASGIRaspMiddleware", "DEFAULT_MAX_BODY_BYTES", "WSGIRaspMiddleware"}
)


def __getattr__(name: str) -> Any:
    if name in _LAZY_MIDDLEWARE_EXPORTS:
        from xdr_rasp.context import middleware

        return getattr(middleware, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "ASGIRaspMiddleware",
    "DEFAULT_MAX_BODY_BYTES",
    "RequestContext",
    "RequestScope",
    "WSGIRaspMiddleware",
    "current_request",
    "extract_json_params",
    "extract_query_params",
    "parse_traceparent",
]
