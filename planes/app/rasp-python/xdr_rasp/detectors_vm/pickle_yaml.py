"""Python VM native deserialization detectors: Pickle (`py_pickle.rs` + `SafeUnpickler.find_class`) & YAML."""

from __future__ import annotations

import io
import pickle
import traceback
from collections.abc import Collection
from typing import Any, IO, Optional

from xdr_rasp.bridge.native import RaspAgent, RaspSecurityBlocked, resolve_agent
from xdr_rasp.bridge.tlv import Verdict, VerdictAction
from xdr_rasp.context.scope import RequestContext, current_request

SAFE_YAML_LOADERS = frozenset({"SafeLoader", "CSafeLoader"})

_UNSAFE_YAML_BASES = frozenset(
    {
        "UnsafeLoader",
        "CUnsafeLoader",
        "FullLoader",
        "CFullLoader",
        "Loader",
        "CLoader",
        "UnsafeConstructor",
        "FullConstructor",
        "Constructor",
    }
)

_SAFE_BUILTIN_TYPES = frozenset(
    {
        "bool",
        "bytearray",
        "bytes",
        "complex",
        "dict",
        "float",
        "frozenset",
        "int",
        "list",
        "object",
        "range",
        "set",
        "slice",
        "str",
        "tuple",
    }
)

# Allowlist-first safe `(module, name)` targets for Pickle deserialization.
# Excludes `builtins.type`/`vars`/`globals`/`locals`/`eval`/`exec`/`getattr`/`open`,
# `os.*`, `_posixsubprocess`, `pkgutil`, `pydoc`, `types`, `io`, `pathlib`, `codecs`,
# `cProfile`, `profile`, `trace`, `logging.config`, and all other non-allowlisted stdlib gadgets.
SAFE_PICKLE_ALLOWLIST: dict[str, frozenset[str]] = {
    "builtins": _SAFE_BUILTIN_TYPES,
    "__builtin__": _SAFE_BUILTIN_TYPES,
    "collections": frozenset({"OrderedDict", "defaultdict", "deque", "Counter"}),
    "datetime": frozenset({"datetime", "date", "time", "timedelta", "timezone"}),
    "decimal": frozenset({"Decimal"}),
    "uuid": frozenset({"UUID"}),
    "fractions": frozenset({"Fraction"}),
    "_codecs": frozenset({"encode"}),
    "copyreg": frozenset({"_reconstructor"}),
    "copy_reg": frozenset({"_reconstructor"}),
}


def _capture_stack(limit: int = 8) -> list[str]:
    frames = traceback.extract_stack(limit=limit + 3)[:-2]
    return [f"{f.filename}:{f.lineno}:{f.name}" for f in frames[-limit:]]


def is_dangerous_pickle_class(
    module: str,
    name: str,
    allowed_modules: Optional[Collection[str]] = None,
) -> bool:
    """Returns True unless `(module, name)` is permitted by allowlist-first Pickle rules.

    Unconditionally rejects dotted attribute names (`'.' in name`), dunder attribute names
    (`__...__`), malformed module paths, and all targets outside `SAFE_PICKLE_ALLOWLIST`
    and explicit/policy `allowed_modules`.
    """
    if not isinstance(module, str) or not isinstance(name, str):
        return True
    mod_clean = module.strip()
    name_clean = name.strip()
    if not mod_clean or not name_clean:
        return True
    if "\x00" in mod_clean or "\x00" in name_clean:
        return True
    # ALWAYS reject dotted `name` attributes (defeats `collections` + `sys.modules`,
    # `builtins` + `dict.__subclasses__`, `os` + `path.os.system`, etc.).
    if "." in name_clean:
        return True
    # Reject module-level dunders (`__builtins__`, `__loader__`, `__spec__`, etc.).
    if name_clean.startswith("__") and name_clean.endswith("__"):
        return True
    if (
        mod_clean.startswith(".")
        or mod_clean.endswith(".")
        or ".." in mod_clean
        or any(ch.isspace() for ch in mod_clean)
        or any(ch.isspace() for ch in name_clean)
    ):
        return True

    safe_names = SAFE_PICKLE_ALLOWLIST.get(mod_clean)
    if safe_names is not None and name_clean in safe_names:
        return False

    if allowed_modules:
        full = f"{mod_clean}.{name_clean}"
        if mod_clean in allowed_modules or full in allowed_modules:
            return False

    return True


def _merge_allowed_modules(
    explicit: Optional[Collection[str]],
    agent: Optional[RaspAgent],
) -> Optional[set[str]]:
    policy_mods = agent.allowed_pickle_modules if agent is not None else frozenset()
    if not explicit and not policy_mods:
        return None
    merged: set[str] = set()
    if explicit:
        merged.update(explicit)
    if policy_mods:
        merged.update(policy_mods)
    return merged


class SafeUnpickler(pickle.Unpickler):
    """Hardened `pickle.Unpickler` overriding `find_class` with allowlist-first protection."""

    def __init__(
        self,
        file: IO[bytes],
        *,
        agent: Optional[RaspAgent] = None,
        allowed_modules: Optional[Collection[str]] = None,
        req: Optional[RequestContext] = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(file, **kwargs)
        self._agent = agent
        self._allowed_modules = set(allowed_modules) if allowed_modules else None
        self._req = req

    def find_class(self, module: str, name: str) -> Any:
        active_agent = resolve_agent(self._agent)
        effective_allowed = _merge_allowed_modules(self._allowed_modules, active_agent)
        if is_dangerous_pickle_class(module, name, effective_allowed):
            if active_agent is not None:
                active_req = self._req if self._req is not None else current_request()
                active_agent.report_vm_detection(
                    detector_id="python.pickle.find_class",
                    category="python_pickle",
                    high_confidence=True,
                    summary=f"dangerous Pickle find_class target `{module}.{name}`",
                    evidence=f"{module}.{name}",
                    stack_frames=_capture_stack(),
                    req=active_req,
                    raise_on_block=True,
                )
            else:
                raise RaspSecurityBlocked(
                    Verdict(
                        action=VerdictAction.BLOCK_REQUEST,
                        http_status=403,
                        flags=1,
                        rule_id="python.pickle.find_class",
                        ioa_id="IOA-APP-PY-VM01",
                        detail_code=0,
                        class_uid=6002,
                    ),
                    message=f"XDR RASP blocked dangerous Pickle find_class target `{module}.{name}`",
                )
        return super().find_class(module, name)


def safe_loads(
    data: bytes | bytearray | memoryview,
    *,
    agent: Optional[RaspAgent] = None,
    scan_raw_bytes: bool = True,
    allowed_modules: Optional[Collection[str]] = None,
    req: Optional[RequestContext] = None,
    **kwargs: Any,
) -> Any:
    """Deserializes Pickle bytes with dual-layer protection:

    1. Raw Pickle v0–v5 opcode stream scan in Rust (`SinkKind.PYTHON_PICKLE` / `py_pickle.rs`).
    2. Runtime `SafeUnpickler.find_class` hook reporting `python.pickle.find_class`.
    """
    raw = bytes(data)
    active_agent = resolve_agent(agent)
    active_req = req if req is not None else current_request()

    if scan_raw_bytes and active_agent is not None:
        active_agent.eval_pickle(raw, req=active_req, raise_on_block=True)

    unpickler = SafeUnpickler(
        io.BytesIO(raw),
        agent=active_agent,
        allowed_modules=allowed_modules,
        req=active_req,
        **kwargs,
    )
    return unpickler.load()


def safe_load(
    file_obj: IO[bytes],
    *,
    agent: Optional[RaspAgent] = None,
    scan_raw_bytes: bool = True,
    allowed_modules: Optional[Collection[str]] = None,
    req: Optional[RequestContext] = None,
    **kwargs: Any,
) -> Any:
    """Protected drop-in replacement for `pickle.load`."""
    if scan_raw_bytes:
        raw = file_obj.read()
        return safe_loads(
            raw,
            agent=agent,
            scan_raw_bytes=True,
            allowed_modules=allowed_modules,
            req=req,
            **kwargs,
        )
    unpickler = SafeUnpickler(
        file_obj,
        agent=resolve_agent(agent),
        allowed_modules=allowed_modules,
        req=req,
        **kwargs,
    )
    return unpickler.load()


def _is_authentic_safe_yaml_loader(loader_name: Any) -> tuple[bool, str]:
    if loader_name is None:
        return (False, "None")
    if isinstance(loader_name, type):
        cls_name = loader_name.__name__
        cls_mod = getattr(loader_name, "__module__", "") or ""
        qual = f"{cls_mod}.{cls_name}" if cls_mod else cls_name
        mod_ok = cls_mod == "yaml" or cls_mod.startswith("yaml.")
        if cls_name not in SAFE_YAML_LOADERS or not mod_ok:
            return (False, qual)
        for base in loader_name.__mro__:
            if base.__name__ in _UNSAFE_YAML_BASES:
                return (False, qual)
        return (True, qual)
    if isinstance(loader_name, str):
        raw = loader_name.strip()
        if not raw:
            return (False, "None")
        if raw in SAFE_YAML_LOADERS:
            return (True, raw)
        if "." in raw:
            mod_part, cls_part = raw.rsplit(".", 1)
            if cls_part in SAFE_YAML_LOADERS and (
                mod_part == "yaml" or mod_part.startswith("yaml.")
            ):
                return (True, raw)
        return (False, raw)
    cls = type(loader_name)
    return (False, f"{cls.__module__}.{cls.__name__}")


def _report_unsafe_yaml(
    resolved_name: str,
    payload: str | bytes,
    *,
    summary: str,
    agent: Optional[RaspAgent],
    req: Optional[RequestContext],
) -> Verdict:
    active_agent = resolve_agent(agent)
    if active_agent is None:
        return Verdict.allow()

    payload_text = (
        payload.decode("utf-8", errors="replace")
        if isinstance(payload, (bytes, bytearray))
        else str(payload)
    )
    snippet = payload_text[:120].replace("\n", " ")
    evidence = (
        f"loader={resolved_name} payload={snippet}"
        if snippet
        else f"loader={resolved_name}"
    )

    active_req = req if req is not None else current_request()
    return active_agent.report_vm_detection(
        detector_id="python.yaml.unsafe_loader",
        category="deserialization",
        high_confidence=True,
        summary=summary,
        evidence=evidence,
        stack_frames=_capture_stack(),
        req=active_req,
        raise_on_block=True,
    )


def check_yaml_load(
    loader_name: str | type | None,
    payload: str | bytes = "",
    *,
    agent: Optional[RaspAgent] = None,
    req: Optional[RequestContext] = None,
) -> Verdict:
    """Reports `python.yaml.unsafe_loader` whenever YAML loader is not authentic PyYAML SafeLoader/CSafeLoader."""
    is_safe, resolved_name = _is_authentic_safe_yaml_loader(loader_name)
    if is_safe:
        return Verdict.allow()

    return _report_unsafe_yaml(
        resolved_name,
        payload,
        summary=(
            f"unsafe YAML loader `{resolved_name}` invoked (expected yaml.SafeLoader/yaml.CSafeLoader)"
        ),
        agent=agent,
        req=req,
    )


def check_yaml_unsafe_load(
    payload: str | bytes = "",
    *,
    agent: Optional[RaspAgent] = None,
    req: Optional[RequestContext] = None,
) -> Verdict:
    """Unconditionally flags `yaml.unsafe_load` / `yaml.unsafe_load_all` invocations."""
    return _report_unsafe_yaml(
        "yaml.unsafe_load",
        payload,
        summary="unsafe YAML entrypoint `yaml.unsafe_load` invoked (expected yaml.safe_load)",
        agent=agent,
        req=req,
    )


def safe_yaml_load(
    stream: str | bytes | IO[Any],
    Loader: Any = None,
    *,
    yaml_module: Any,
    agent: Optional[RaspAgent] = None,
    req: Optional[RequestContext] = None,
) -> Any:
    """Guarded wrapper around `yaml.load(stream, Loader=...)`."""
    preview: str | bytes = stream if isinstance(stream, (str, bytes)) else ""
    check_yaml_load(Loader, preview, agent=agent, req=req)
    return yaml_module.load(stream, Loader=Loader)


def safe_yaml_load_all(
    stream: str | bytes | IO[Any],
    Loader: Any = None,
    *,
    yaml_module: Any,
    agent: Optional[RaspAgent] = None,
    req: Optional[RequestContext] = None,
) -> Any:
    """Guarded wrapper around `yaml.load_all(stream, Loader=...)`."""
    preview: str | bytes = stream if isinstance(stream, (str, bytes)) else ""
    check_yaml_load(Loader, preview, agent=agent, req=req)
    return yaml_module.load_all(stream, Loader=Loader)
