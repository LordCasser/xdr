"""Cross-language common sink wrappers (SQL, OS Command, Filesystem/Zip-Slip, Post-DNS SSRF)."""

from xdr_rasp.sinks_common.command import (
    check_command,
    safe_check_output,
    safe_popen,
    safe_run,
    safe_system,
)
from xdr_rasp.sinks_common.filesystem import (
    DEFAULT_MAX_ARCHIVE_BYTES,
    DEFAULT_MAX_ARCHIVE_ENTRIES,
    check_file_access,
    safe_extract_tar,
    safe_extract_zip,
    safe_open,
)
from xdr_rasp.sinks_common.sql import (
    ProtectedConnection,
    ProtectedCursor,
    check_sql,
    detect_dialect,
    wrap_connection,
)
from xdr_rasp.sinks_common.ssrf import (
    check_ssrf,
    safe_create_connection,
    safe_urlopen,
)

__all__ = [
    "DEFAULT_MAX_ARCHIVE_BYTES",
    "DEFAULT_MAX_ARCHIVE_ENTRIES",
    "ProtectedConnection",
    "ProtectedCursor",
    "check_command",
    "check_file_access",
    "check_sql",
    "check_ssrf",
    "detect_dialect",
    "safe_check_output",
    "safe_create_connection",
    "safe_extract_tar",
    "safe_extract_zip",
    "safe_open",
    "safe_popen",
    "safe_run",
    "safe_system",
    "safe_urlopen",
    "wrap_connection",
]
