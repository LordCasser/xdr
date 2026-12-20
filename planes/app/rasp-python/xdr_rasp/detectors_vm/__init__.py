"""Python VM native security detectors (Pickle/YAML, SSTI/eval, dynamic route memshell, XXE/PEP 578)."""

from xdr_rasp.detectors_vm.memshell_routes import (
    DEFAULT_PROTECTED_METHODS,
    protect_web_app,
)
from xdr_rasp.detectors_vm.pickle_yaml import (
    SAFE_PICKLE_ALLOWLIST,
    SAFE_YAML_LOADERS,
    SafeUnpickler,
    check_yaml_load,
    check_yaml_unsafe_load,
    is_dangerous_pickle_class,
    safe_load,
    safe_loads,
    safe_yaml_load,
    safe_yaml_load_all,
)
from xdr_rasp.detectors_vm.ssti_eval import (
    HIGH_RISK_SSTI_DUNDERS,
    check_dynamic_code,
    check_template_expr,
    detect_ssti_dunder_escape,
    safe_compile,
    safe_eval,
    safe_exec,
)
from xdr_rasp.detectors_vm.xxe_audit import (
    AuditHookGuard,
    check_xml_payload,
    install_audit_hook,
    safe_xml_fromstring,
    uninstall_audit_hook,
)

__all__ = [
    "AuditHookGuard",
    "DEFAULT_PROTECTED_METHODS",
    "HIGH_RISK_SSTI_DUNDERS",
    "SAFE_PICKLE_ALLOWLIST",
    "SAFE_YAML_LOADERS",
    "SafeUnpickler",
    "check_dynamic_code",
    "check_template_expr",
    "check_xml_payload",
    "check_yaml_load",
    "check_yaml_unsafe_load",
    "detect_ssti_dunder_escape",
    "install_audit_hook",
    "is_dangerous_pickle_class",
    "protect_web_app",
    "safe_compile",
    "safe_eval",
    "safe_exec",
    "safe_load",
    "safe_loads",
    "safe_xml_fromstring",
    "safe_yaml_load",
    "safe_yaml_load_all",
    "uninstall_audit_hook",
]
