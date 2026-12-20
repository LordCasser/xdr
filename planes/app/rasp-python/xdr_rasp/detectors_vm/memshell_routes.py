"""Runtime web framework dynamic route/hook memshell detector (Flask, FastAPI, Starlette)."""

from __future__ import annotations

from collections import defaultdict
import functools
import inspect
import traceback
from typing import Any, Callable, Iterable, Optional

from xdr_rasp.bridge.native import RaspAgent, resolve_agent
from xdr_rasp.context.scope import current_request

DEFAULT_PROTECTED_METHODS = (
    "add_url_rule",
    "before_request",
    "after_request",
    "before_app_request",
    "register_blueprint",
    "add_api_route",
    "add_route",
    "add_websocket_route",
    "add_middleware",
    "include_router",
)


def _capture_stack(limit: int = 8) -> list[str]:
    frames = traceback.extract_stack(limit=limit + 3)[:-2]
    return [f"{f.filename}:{f.lineno}:{f.name}" for f in frames[-limit:]]


def _extract_route_and_handler(
    method_name: str,
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> tuple[str, Any]:
    route_desc = ""
    handler: Any = None

    for key in ("rule", "path", "url_prefix"):
        val = kwargs.get(key)
        if isinstance(val, str) and val:
            route_desc = val
            break

    if not route_desc:
        for arg in args:
            if isinstance(arg, str) and arg:
                route_desc = arg
                break

    for key in ("view_func", "endpoint", "func", "f"):
        val = kwargs.get(key)
        if callable(val):
            handler = val
            break

    if handler is None:
        for arg in args:
            if callable(arg):
                handler = arg
                break

    if not route_desc:
        route_desc = method_name

    return (route_desc, handler)


def _extract_callable_from_obj(obj: Any) -> Any:
    if obj is None:
        return None
    if callable(obj):
        return obj
    for attr in ("endpoint", "view_func", "app", "func", "handler"):
        cand = getattr(obj, attr, None)
        if callable(cand):
            return cand
    if isinstance(obj, (list, tuple)):
        for item in obj:
            found = _extract_callable_from_obj(item)
            if found is not None:
                return found
    elif isinstance(obj, dict):
        for val in obj.values():
            found = _extract_callable_from_obj(val)
            if found is not None:
                return found
    return None


def _extract_forensic_bytes(handler: Any, args: tuple[Any, ...], kwargs: dict[str, Any]) -> bytes:
    if handler is not None:
        try:
            src = inspect.getsource(handler)
            if src:
                return src.encode("utf-8", errors="replace")
        except (OSError, TypeError):
            pass

        code_obj = getattr(handler, "__code__", None)
        if code_obj is not None and getattr(code_obj, "co_code", None):
            header = (
                f"qualname={getattr(handler, '__qualname__', repr(handler))}\n"
                f"filename={getattr(code_obj, 'co_filename', '')}\n"
                f"names={getattr(code_obj, 'co_names', ())}\n"
            ).encode("utf-8", errors="replace")
            return header + b"\n---BYTECODE---\n" + bytes(code_obj.co_code)

    for key in ("source", "code"):
        val = kwargs.get(key)
        if isinstance(val, str) and val:
            return val.encode("utf-8", errors="replace")
        if isinstance(val, (bytes, bytearray)) and val:
            return bytes(val)

    for arg in args:
        if isinstance(arg, (bytes, bytearray)) and arg:
            return bytes(arg)

    return b""


def _guard_container_mutation(
    agent: Optional[RaspAgent],
    container_name: str,
    op_name: str,
    detail: str,
    candidate_obj: Any = None,
) -> None:
    req = current_request()
    if req is None:
        # Startup / module-import route & hook registration.
        return

    active_agent = resolve_agent(agent)
    if active_agent is None:
        return

    handler = _extract_callable_from_obj(candidate_obj)
    handler_name = getattr(handler, "__qualname__", "") or getattr(
        handler, "__name__", ""
    )
    evidence = f"{container_name}.{op_name}({detail}"
    if handler_name:
        evidence += f", handler={handler_name}"
    evidence += ")"

    dump_id = ""
    forensic_bytes = _extract_forensic_bytes(handler, (), {})
    if forensic_bytes:
        label = f"python-memshell-{container_name}-{op_name}".replace("/", "_")
        try:
            dump_id = active_agent.stage_class_dump(label, forensic_bytes)
        except Exception:
            dump_id = ""

    active_agent.report_vm_detection(
        detector_id="python.memshell.dynamic_route",
        category="memshell",
        high_confidence=True,
        summary=(
            f"direct mutation `{container_name}.{op_name}` invoked during active HTTP request"
        ),
        evidence=evidence[:180],
        stack_frames=_capture_stack(),
        dump_id=dump_id,
        req=req,
        raise_on_block=True,
    )


class _ProtectedRouteList(list):
    """Request-scoped `list` proxy blocking mid-request direct mutations (`routes`, hook lists)."""

    def __init__(
        self,
        items: Iterable[Any],
        *,
        container_name: str,
        agent: Optional[RaspAgent],
    ) -> None:
        super().__init__(items)
        self._xdr_container = container_name
        self._xdr_agent = agent

    def append(self, value: Any) -> None:
        _guard_container_mutation(
            self._xdr_agent,
            self._xdr_container,
            "append",
            repr(getattr(value, "path", value))[:64],
            candidate_obj=value,
        )
        super().append(value)

    def extend(self, values: Iterable[Any]) -> None:
        materialized = list(values)
        _guard_container_mutation(
            self._xdr_agent,
            self._xdr_container,
            "extend",
            f"len={len(materialized)}",
            candidate_obj=materialized,
        )
        super().extend(materialized)

    def insert(self, index: Any, value: Any) -> None:
        _guard_container_mutation(
            self._xdr_agent,
            self._xdr_container,
            "insert",
            f"idx={index}",
            candidate_obj=value,
        )
        super().insert(index, value)

    def __setitem__(self, index: Any, value: Any) -> None:
        _guard_container_mutation(
            self._xdr_agent,
            self._xdr_container,
            "__setitem__",
            f"idx={index}",
            candidate_obj=value,
        )
        super().__setitem__(index, value)

    def __delitem__(self, index: Any) -> None:
        _guard_container_mutation(
            self._xdr_agent,
            self._xdr_container,
            "__delitem__",
            f"idx={index}",
        )
        super().__delitem__(index)

    def pop(self, index: Any = -1) -> Any:
        _guard_container_mutation(
            self._xdr_agent,
            self._xdr_container,
            "pop",
            f"idx={index}",
        )
        return super().pop(index)

    def remove(self, value: Any) -> None:
        _guard_container_mutation(
            self._xdr_agent,
            self._xdr_container,
            "remove",
            repr(value)[:64],
            candidate_obj=value,
        )
        super().remove(value)

    def clear(self) -> None:
        _guard_container_mutation(
            self._xdr_agent,
            self._xdr_container,
            "clear",
            "",
        )
        super().clear()

    def __iadd__(self, values: Iterable[Any]) -> "_ProtectedRouteList":
        materialized = list(values)
        _guard_container_mutation(
            self._xdr_agent,
            self._xdr_container,
            "__iadd__",
            f"len={len(materialized)}",
            candidate_obj=materialized,
        )
        return super().__iadd__(materialized)

    def __imul__(self, count: Any) -> "_ProtectedRouteList":
        _guard_container_mutation(
            self._xdr_agent,
            self._xdr_container,
            "__imul__",
            f"n={count}",
        )
        return super().__imul__(count)


class _ProtectedRouteDict(dict):
    """Request-scoped `dict` proxy blocking mid-request direct mutations (`view_functions`)."""

    def __init__(
        self,
        mapping: dict[Any, Any],
        *,
        container_name: str,
        agent: Optional[RaspAgent],
    ) -> None:
        super().__init__(mapping)
        self._xdr_container = container_name
        self._xdr_agent = agent

    def _transform_value(self, key: Any, value: Any) -> Any:
        return value

    def __setitem__(self, key: Any, value: Any) -> None:
        _guard_container_mutation(
            self._xdr_agent,
            self._xdr_container,
            "__setitem__",
            repr(key)[:64],
            candidate_obj=value,
        )
        super().__setitem__(key, self._transform_value(key, value))

    def __delitem__(self, key: Any) -> None:
        _guard_container_mutation(
            self._xdr_agent,
            self._xdr_container,
            "__delitem__",
            repr(key)[:64],
        )
        super().__delitem__(key)

    def pop(self, *args: Any) -> Any:
        key_desc = repr(args[0])[:64] if args else ""
        _guard_container_mutation(
            self._xdr_agent,
            self._xdr_container,
            "pop",
            key_desc,
        )
        return super().pop(*args)

    def popitem(self) -> tuple[Any, Any]:
        _guard_container_mutation(
            self._xdr_agent,
            self._xdr_container,
            "popitem",
            "",
        )
        return super().popitem()

    def clear(self) -> None:
        _guard_container_mutation(
            self._xdr_agent,
            self._xdr_container,
            "clear",
            "",
        )
        super().clear()

    def update(self, *args: Any, **kwargs: Any) -> None:
        staged = dict(*args, **kwargs)
        _guard_container_mutation(
            self._xdr_agent,
            self._xdr_container,
            "update",
            f"keys={list(staged.keys())[:4]!r}",
            candidate_obj=staged,
        )
        for key, value in staged.items():
            super().__setitem__(key, self._transform_value(key, value))

    def setdefault(self, key: Any, default: Any = None) -> Any:
        if key not in self:
            _guard_container_mutation(
                self._xdr_agent,
                self._xdr_container,
                "setdefault",
                repr(key)[:64],
                candidate_obj=default,
            )
            transformed = self._transform_value(key, default)
            super().__setitem__(key, transformed)
            return transformed
        return super().__getitem__(key)

    def __ior__(self, other: Any) -> "_ProtectedRouteDict":
        staged = dict(other)
        _guard_container_mutation(
            self._xdr_agent,
            self._xdr_container,
            "__ior__",
            f"keys={list(staged.keys())[:4]!r}",
            candidate_obj=staged,
        )
        for key, value in staged.items():
            super().__setitem__(key, self._transform_value(key, value))
        return self


class _ProtectedHookMapping(_ProtectedRouteDict):
    """Request-scoped proxy for Flask `before_request_funcs` / `after_request_funcs`.

    Wraps every inner hook list in `_ProtectedRouteList` and preserves `defaultdict(list)`
    lookup semantics while blocking both outer dict and inner list mutations mid-request.
    """

    def __init__(
        self,
        mapping: dict[Any, Any],
        *,
        container_name: str,
        agent: Optional[RaspAgent],
        is_defaultdict: bool = False,
    ) -> None:
        self._xdr_is_defaultdict = is_defaultdict
        self._xdr_container = container_name
        self._xdr_agent = agent
        wrapped_initial = {
            k: self._wrap_hook_list(k, v) for k, v in mapping.items()
        }
        super().__init__(
            wrapped_initial,
            container_name=container_name,
            agent=agent,
        )

    def _wrap_hook_list(self, key: Any, value: Any) -> Any:
        if isinstance(value, _ProtectedRouteList):
            return value
        if isinstance(value, list):
            return _ProtectedRouteList(
                value,
                container_name=f"{self._xdr_container}[{key!r}]",
                agent=self._xdr_agent,
            )
        return value

    def _transform_value(self, key: Any, value: Any) -> Any:
        return self._wrap_hook_list(key, value)

    def __missing__(self, key: Any) -> Any:
        if not self._xdr_is_defaultdict:
            raise KeyError(key)
        hook_list = _ProtectedRouteList(
            (),
            container_name=f"{self._xdr_container}[{key!r}]",
            agent=self._xdr_agent,
        )
        if current_request() is None:
            super().__setitem__(key, hook_list)
        return hook_list


def _is_writable_attr(target: Any, attr_name: str) -> bool:
    descriptor = getattr(type(target), attr_name, None)
    if isinstance(descriptor, property) and descriptor.fset is None:
        return False
    return hasattr(target, attr_name)


def _protect_route_containers(target: Any, agent: Optional[RaspAgent]) -> None:
    if _is_writable_attr(target, "view_functions"):
        vf = getattr(target, "view_functions", None)
        if isinstance(vf, dict) and not isinstance(vf, _ProtectedRouteDict):
            setattr(
                target,
                "view_functions",
                _ProtectedRouteDict(vf, container_name="view_functions", agent=agent),
            )

    for hook_attr in ("before_request_funcs", "after_request_funcs"):
        if _is_writable_attr(target, hook_attr):
            hf = getattr(target, hook_attr, None)
            if isinstance(hf, dict) and not isinstance(hf, _ProtectedHookMapping):
                setattr(
                    target,
                    hook_attr,
                    _ProtectedHookMapping(
                        hf,
                        container_name=hook_attr,
                        agent=agent,
                        is_defaultdict=isinstance(hf, defaultdict),
                    ),
                )

    if _is_writable_attr(target, "routes"):
        routes = getattr(target, "routes", None)
        if isinstance(routes, list) and not isinstance(routes, _ProtectedRouteList):
            setattr(
                target,
                "routes",
                _ProtectedRouteList(routes, container_name="routes", agent=agent),
            )


def _wrap_target_methods(
    target: Any,
    methods: Iterable[str],
    agent: Optional[RaspAgent],
) -> None:
    for method_name in methods:
        orig = getattr(target, method_name, None)
        if orig is None or not callable(orig):
            continue
        if getattr(orig, "_xdr_rasp_protected", False):
            continue

        def _make_wrapper(
            orig_fn: Callable[..., Any],
            m_name: str,
        ) -> Callable[..., Any]:
            @functools.wraps(orig_fn)
            def _wrapped(*args: Any, **kwargs: Any) -> Any:
                req = current_request()
                if req is None:
                    # Normal startup / module-import route registration.
                    return orig_fn(*args, **kwargs)

                active_agent = resolve_agent(agent)
                if active_agent is None:
                    return orig_fn(*args, **kwargs)

                route_desc, handler = _extract_route_and_handler(m_name, args, kwargs)
                handler_name = getattr(handler, "__qualname__", "") or getattr(
                    handler, "__name__", ""
                )
                evidence = f"{m_name}({route_desc}"
                if handler_name:
                    evidence += f", handler={handler_name}"
                evidence += ")"

                dump_id = ""
                forensic_bytes = _extract_forensic_bytes(handler, args, kwargs)
                if forensic_bytes:
                    label = f"python-memshell-{m_name}-{route_desc}".replace("/", "_")
                    try:
                        dump_id = active_agent.stage_class_dump(label, forensic_bytes)
                    except Exception:
                        dump_id = ""

                active_agent.report_vm_detection(
                    detector_id="python.memshell.dynamic_route",
                    category="memshell",
                    high_confidence=True,
                    summary=(
                        f"dynamic route/hook registration `{m_name}` invoked during active HTTP request"
                    ),
                    evidence=evidence[:180],
                    stack_frames=_capture_stack(),
                    dump_id=dump_id,
                    req=req,
                    raise_on_block=True,
                )
                return orig_fn(*args, **kwargs)

            setattr(_wrapped, "_xdr_rasp_protected", True)
            return _wrapped

        setattr(target, method_name, _make_wrapper(orig, method_name))


def protect_web_app(
    app: Any,
    *,
    agent: Optional[RaspAgent] = None,
    methods: Optional[Iterable[str]] = None,
) -> Any:
    """Wraps Flask/FastAPI/Starlette route & hook registration methods and containers.

    Startup mutations (outside any active `RequestScope`) pass straight through;
    mid-request dynamic registration or direct mutation of `view_functions`,
    `before_request_funcs`, `after_request_funcs`, and `router.routes` is blocked
    and staged via `stage_class_dump` when code is present.
    """
    target_methods = tuple(methods) if methods is not None else DEFAULT_PROTECTED_METHODS
    _wrap_target_methods(app, target_methods, agent)
    _protect_route_containers(app, agent)

    router = getattr(app, "router", None)
    if router is not None and router is not app:
        _wrap_target_methods(router, target_methods, agent)
        _protect_route_containers(router, agent)

    return app
