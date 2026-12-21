"""Zero-JSON binary TLV request encoder (`XDRB` v1) and 64-byte `VerdictWire` (`XDRV`) decoder.

Matches `crates/xdr-appsec-engine/src/wire.rs` and `context.rs` byte-for-byte.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum
from typing import TYPE_CHECKING, Optional, Sequence

if TYPE_CHECKING:
    from xdr_rasp.context.scope import RequestContext

from xdr_rasp.context.scope import retain_request_headers

WIRE_MAGIC = b"XDRB"
WIRE_VERSION = 1
WIRE_HEADER_LEN = 10

VERDICT_MAGIC = b"XDRV"
VERDICT_WIRE_LEN = 64

VERDICT_FLAG_SHOULD_BLOCK = 0x01
VERDICT_FLAG_EMIT_EVENT = 0x02
VERDICT_FLAG_BUDGET_EXCEEDED = 0x04

SINK_FLAG_PRIMARY_BIT = 0x01

# Request context tags (0x01..=0x0D)
TAG_REQUEST_ID = 0x01
TAG_TRACE_ID = 0x02
TAG_SPAN_ID = 0x03
TAG_CLIENT_IP = 0x04
TAG_METHOD = 0x05
TAG_PATH = 0x06
TAG_ROUTE = 0x07
TAG_USER_ID = 0x08
TAG_PARAM_VALUE = 0x09
TAG_HEADER_KV = 0x0A
TAG_QUERY = 0x0B
TAG_PEER_IP = 0x0C
TAG_CLIENT_IP_TRUST = 0x0D

# Sink evaluation tags (0x20..=0x26)
TAG_SINK_KIND = 0x20
TAG_DIALECT = 0x21
TAG_SINK_FLAGS = 0x22
TAG_TARGET_PRIMARY = 0x23
TAG_TARGET_SECONDARY = 0x24
TAG_PORT_U16 = 0x25
TAG_RAW_BYTES = 0x26

# VM detection report tags (0x30..=0x37)
TAG_VM_RUNTIME = 0x30
TAG_VM_DETECTOR_ID = 0x31
TAG_VM_CATEGORY = 0x32
TAG_VM_HIGH_CONFIDENCE = 0x33
TAG_VM_SUMMARY = 0x34
TAG_VM_EVIDENCE = 0x35
TAG_VM_STACK_FRAME = 0x36
TAG_VM_DUMP_ID = 0x37

_HEADER_STRUCT = struct.Struct(">4sBBHH")
_TLV_ENTRY_STRUCT = struct.Struct(">BI")
_VERDICT_PREFIX_STRUCT = struct.Struct(">4sBHB")
_VERDICT_SUFFIX_STRUCT = struct.Struct(">II")
_U16_STRUCT = struct.Struct(">H")


class FrameKind(IntEnum):
    """Inbound TLV frame operation discriminator."""

    EVAL_LEXICAL_SINK = 1
    REPORT_VM_DETECTION = 2
    CHECK_ENTRY = 3


class SinkKind(IntEnum):
    """Sink category discriminator matching `xdr_appsec_engine::SinkKind`."""

    SQL = 1
    COMMAND_EXEC = 2
    FILE_ACCESS = 3
    SSRF_CONNECT = 4
    JVM_CLASS_LOAD = 5
    PYTHON_PICKLE = 6
    DESER_TARGET = 7


class SqlDialect(IntEnum):
    """Supported SQL dialects matching `xdr_appsec_engine::SqlDialect`."""

    ANSI = 0
    MYSQL = 1
    POSTGRES = 2
    SQLITE = 3
    MSSQL = 4

    @classmethod
    def parse(cls, raw: str) -> "SqlDialect":
        norm = raw.strip().lower()
        if not norm:
            return cls.ANSI
        base = norm.split("+", 1)[0].strip()
        for candidate in (norm, base):
            if candidate in ("ansi", "standard", "sql"):
                return cls.ANSI
            if candidate in (
                "mysql",
                "mariadb",
                "pymysql",
                "mysqldb",
                "aiomysql",
                "mysqlconnector",
            ):
                return cls.MYSQL
            if candidate in (
                "postgres",
                "postgresql",
                "pg",
                "psycopg",
                "psycopg2",
                "psycopg3",
                "asyncpg",
                "pg8000",
                "aiopg",
            ):
                return cls.POSTGRES
            if candidate in ("sqlite", "sqlite3", "aiosqlite", "pysqlite", "apsw"):
                return cls.SQLITE
            if candidate in ("mssql", "sqlserver", "tsql", "t-sql", "pymssql", "pyodbc"):
                return cls.MSSQL
        return cls.ANSI


class VerdictAction(IntEnum):
    """Final enforcement action matching `xdr_appsec_engine::VerdictAction`."""

    ALLOW = 0
    AUDIT_WOULD_BLOCK = 1
    BLOCK_REQUEST = 2
    CIRCUIT_ISOLATED = 3
    FAIL_OPEN_BUDGET = 4


@dataclass(frozen=True)
class Verdict:
    """Decoded 64-byte compact binary verdict returned by `xdr_rasp_eval_tlv`."""

    action: VerdictAction
    http_status: int
    flags: int
    rule_id: str
    ioa_id: str
    detail_code: int
    class_uid: int

    @property
    def should_block(self) -> bool:
        return bool(self.flags & VERDICT_FLAG_SHOULD_BLOCK) or self.action in (
            VerdictAction.BLOCK_REQUEST,
            VerdictAction.CIRCUIT_ISOLATED,
        )

    @property
    def emit_event(self) -> bool:
        return bool(self.flags & VERDICT_FLAG_EMIT_EVENT)

    @property
    def budget_exceeded(self) -> bool:
        return (
            bool(self.flags & VERDICT_FLAG_BUDGET_EXCEEDED)
            or self.action == VerdictAction.FAIL_OPEN_BUDGET
        )

    @property
    def is_circuit_isolated(self) -> bool:
        return self.action == VerdictAction.CIRCUIT_ISOLATED

    @classmethod
    def allow(cls, class_uid: int = 6002) -> "Verdict":
        return cls(
            action=VerdictAction.ALLOW,
            http_status=200,
            flags=0,
            rule_id="",
            ioa_id="",
            detail_code=0,
            class_uid=class_uid,
        )


def _trim_nul_utf8(raw: bytes) -> str:
    nul = raw.find(b"\x00")
    if nul != -1:
        raw = raw[:nul]
    return raw.decode("utf-8", errors="replace")


def decode_verdict(buf: bytes | bytearray | memoryview) -> Verdict:
    """Decodes an exact 64-byte `VerdictWire` (`XDRV`) buffer."""
    raw = bytes(buf)
    if len(raw) != VERDICT_WIRE_LEN:
        raise ValueError(
            f"invalid verdict wire length: expected {VERDICT_WIRE_LEN}, got {len(raw)}"
        )
    magic, action_byte, http_status, flags = _VERDICT_PREFIX_STRUCT.unpack_from(raw, 0)
    if magic != VERDICT_MAGIC:
        raise ValueError(f"invalid verdict wire magic: {magic!r}")
    try:
        action = VerdictAction(action_byte)
    except ValueError as exc:
        raise ValueError(f"unknown verdict action: {action_byte}") from exc

    rule_id = _trim_nul_utf8(raw[8:36])
    ioa_id = _trim_nul_utf8(raw[36:56])
    detail_code, class_uid = _VERDICT_SUFFIX_STRUCT.unpack_from(raw, 56)
    return Verdict(
        action=action,
        http_status=http_status,
        flags=flags,
        rule_id=rule_id,
        ioa_id=ioa_id,
        detail_code=detail_code,
        class_uid=class_uid,
    )


class TlvBuilder:
    """Incremental zero-JSON binary TLV frame encoder."""

    __slots__ = ("_buf", "_count")

    def __init__(self, kind: FrameKind, flags: int = 0) -> None:
        self._buf = bytearray(WIRE_HEADER_LEN)
        _HEADER_STRUCT.pack_into(
            self._buf,
            0,
            WIRE_MAGIC,
            WIRE_VERSION,
            int(kind),
            flags & 0xFFFF,
            0,
        )
        self._count = 0

    def push_bytes(self, tag: int, val: bytes) -> None:
        if self._count >= 0xFFFF or len(val) > 0xFFFFFFFF:
            return
        self._count += 1
        self._buf.extend(_TLV_ENTRY_STRUCT.pack(tag & 0xFF, len(val)))
        self._buf.extend(val)

    def push_str(self, tag: int, val: str) -> None:
        self.push_bytes(tag, val.encode("utf-8", errors="replace"))

    def push_str_non_empty(self, tag: int, val: str) -> None:
        if val:
            self.push_str(tag, val)

    def push_request(self, req: Optional[RequestContext]) -> None:
        if req is None or not req.is_present():
            return
        self.push_str_non_empty(TAG_REQUEST_ID, req.request_id)
        self.push_str_non_empty(TAG_TRACE_ID, req.trace_id)
        self.push_str_non_empty(TAG_SPAN_ID, req.span_id)
        self.push_str_non_empty(TAG_CLIENT_IP, req.client_ip)
        self.push_str_non_empty(TAG_PEER_IP, req.peer_ip)
        if req.client_ip_trust != 0:
            self.push_bytes(
                TAG_CLIENT_IP_TRUST,
                bytes((int(req.client_ip_trust) & 0xFF,)),
            )
        self.push_str_non_empty(TAG_METHOD, req.method)
        self.push_str_non_empty(TAG_PATH, req.path)
        self.push_str_non_empty(TAG_ROUTE, req.route)
        self.push_str_non_empty(TAG_USER_ID, req.user_id)
        self.push_str_non_empty(TAG_QUERY, req.query)
        for param in req.param_values:
            self.push_str(TAG_PARAM_VALUE, param)
        for key, value in retain_request_headers(req.headers):
            self.push_str(TAG_HEADER_KV, f"{key}:{value}")

    def finish(self) -> bytes:
        _U16_STRUCT.pack_into(self._buf, 8, self._count)
        return bytes(self._buf)


def encode_check_entry(req: RequestContext) -> bytes:
    """Encodes a `CheckEntry` frame."""
    builder = TlvBuilder(FrameKind.CHECK_ENTRY)
    builder.push_request(req)
    return builder.finish()


def encode_sql_sink(
    req: Optional[RequestContext],
    query: str,
    dialect: SqlDialect = SqlDialect.ANSI,
    parameterized: bool = False,
) -> bytes:
    """Encodes an `EvalLexicalSink(Sql)` frame."""
    builder = TlvBuilder(FrameKind.EVAL_LEXICAL_SINK)
    builder.push_request(req)
    builder.push_bytes(TAG_SINK_KIND, bytes((int(SinkKind.SQL),)))
    builder.push_bytes(TAG_DIALECT, bytes((int(dialect),)))
    flags = SINK_FLAG_PRIMARY_BIT if parameterized else 0
    builder.push_bytes(TAG_SINK_FLAGS, bytes((flags,)))
    builder.push_str(TAG_TARGET_PRIMARY, query)
    return builder.finish()


def encode_command_sink(
    req: Optional[RequestContext],
    program: str,
    args: Sequence[str] = (),
    via_shell: bool = False,
) -> bytes:
    """Encodes an `EvalLexicalSink(CommandExec)` frame."""
    builder = TlvBuilder(FrameKind.EVAL_LEXICAL_SINK)
    builder.push_request(req)
    builder.push_bytes(TAG_SINK_KIND, bytes((int(SinkKind.COMMAND_EXEC),)))
    flags = SINK_FLAG_PRIMARY_BIT if via_shell else 0
    builder.push_bytes(TAG_SINK_FLAGS, bytes((flags,)))
    builder.push_str(TAG_TARGET_PRIMARY, program)
    for arg in args:
        builder.push_str(TAG_TARGET_SECONDARY, arg)
    return builder.finish()


def encode_file_access_sink(
    req: Optional[RequestContext],
    path: str,
    write: bool = False,
    archive_root: Optional[str] = None,
) -> bytes:
    """Encodes an `EvalLexicalSink(FileAccess)` frame."""
    builder = TlvBuilder(FrameKind.EVAL_LEXICAL_SINK)
    builder.push_request(req)
    builder.push_bytes(TAG_SINK_KIND, bytes((int(SinkKind.FILE_ACCESS),)))
    flags = SINK_FLAG_PRIMARY_BIT if write else 0
    builder.push_bytes(TAG_SINK_FLAGS, bytes((flags,)))
    builder.push_str(TAG_TARGET_PRIMARY, path)
    if archive_root is not None:
        builder.push_str(TAG_TARGET_SECONDARY, archive_root)
    return builder.finish()


def encode_ssrf_sink(
    req: Optional[RequestContext],
    host_or_url: str,
    resolved_ips: Sequence[str],
    port: int,
) -> bytes:
    """Encodes an `EvalLexicalSink(SsrfConnect)` frame."""
    builder = TlvBuilder(FrameKind.EVAL_LEXICAL_SINK)
    builder.push_request(req)
    builder.push_bytes(TAG_SINK_KIND, bytes((int(SinkKind.SSRF_CONNECT),)))
    builder.push_str(TAG_TARGET_PRIMARY, host_or_url)
    for ip_str in resolved_ips:
        builder.push_str(TAG_TARGET_SECONDARY, ip_str)
    builder.push_bytes(TAG_PORT_U16, _U16_STRUCT.pack(port & 0xFFFF))
    return builder.finish()


def encode_python_pickle_sink(
    req: Optional[RequestContext],
    data: bytes,
) -> bytes:
    """Encodes an `EvalLexicalSink(PythonPickle)` frame."""
    builder = TlvBuilder(FrameKind.EVAL_LEXICAL_SINK)
    builder.push_request(req)
    builder.push_bytes(TAG_SINK_KIND, bytes((int(SinkKind.PYTHON_PICKLE),)))
    builder.push_bytes(TAG_RAW_BYTES, data)
    return builder.finish()


def encode_deser_target_sink(
    req: Optional[RequestContext],
    runtime: str,
    type_name: str,
    hierarchy: Sequence[str] = (),
    jndi_uri: str = "",
) -> bytes:
    """Encodes an `EvalLexicalSink(DeserTarget)` frame."""
    builder = TlvBuilder(FrameKind.EVAL_LEXICAL_SINK)
    builder.push_request(req)
    builder.push_bytes(TAG_SINK_KIND, bytes((int(SinkKind.DESER_TARGET),)))
    builder.push_str_non_empty(TAG_DIALECT, runtime)
    builder.push_str_non_empty(TAG_TARGET_PRIMARY, type_name)
    for item in hierarchy:
        builder.push_str(TAG_TARGET_SECONDARY, item)
    if jndi_uri:
        tagged = jndi_uri if "://" in jndi_uri else f"jndi:{jndi_uri}"
        builder.push_str(TAG_TARGET_SECONDARY, tagged)
    return builder.finish()


def encode_vm_report(
    req: Optional[RequestContext],
    *,
    runtime: str = "python",
    detector_id: str,
    category: str,
    high_confidence: bool = True,
    summary: str = "",
    evidence: str = "",
    stack_frames: Sequence[str] = (),
    dump_id: str = "",
) -> bytes:
    """Encodes a Path B `ReportVmDetection` frame."""
    builder = TlvBuilder(FrameKind.REPORT_VM_DETECTION)
    builder.push_request(req)
    builder.push_str_non_empty(TAG_VM_RUNTIME, runtime)
    builder.push_str_non_empty(TAG_VM_DETECTOR_ID, detector_id)
    builder.push_str_non_empty(TAG_VM_CATEGORY, category)
    builder.push_bytes(
        TAG_VM_HIGH_CONFIDENCE,
        b"\x01" if high_confidence else b"\x00",
    )
    builder.push_str_non_empty(TAG_VM_SUMMARY, summary)
    builder.push_str_non_empty(TAG_VM_EVIDENCE, evidence)
    for frame in stack_frames:
        builder.push_str(TAG_VM_STACK_FRAME, frame)
    builder.push_str_non_empty(TAG_VM_DUMP_ID, dump_id)
    return builder.finish()
