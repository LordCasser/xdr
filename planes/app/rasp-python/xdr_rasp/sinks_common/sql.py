"""PEP 249 DB-API 2.0 SQL sink protection with parameterized fast-path and multi-dialect support."""

from __future__ import annotations

import re
from collections.abc import Sized
from typing import Any, Optional

from xdr_rasp.bridge.native import RaspAgent, resolve_agent
from xdr_rasp.bridge.tlv import SqlDialect, Verdict
from xdr_rasp.context.scope import RequestContext, current_request

_MAX_FAST_PASS_SQL_LEN = 4096

# Matches benign parameterized static SQL templates (no comments, no stacked semicolons,
# contains at least one standard DB-API placeholder).
_PLACEHOLDER_RE = re.compile(r"\?|%s|%\([A-Za-z_][A-Za-z0-9_]*\)s|:[A-Za-z_][A-Za-z0-9_]*|\$\d+|@[A-Za-z_][A-Za-z0-9_]*")
_LEADING_SAFE_VERB_RE = re.compile(r"^\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH)\b", re.IGNORECASE)
_SUSPICIOUS_STATIC_RE = re.compile(
    r";|--|/\*|\*/|#"
    r"|\b(?:UNION|INTO\s+(?:OUTFILE|DUMPFILE)|OUTFILE|DUMPFILE"
    r"|SLEEP|PG_SLEEP|BENCHMARK|WAITFOR|LOAD_FILE|XP_CMDSHELL"
    r"|EXTRACTVALUE|UPDATEXML)\b",
    re.IGNORECASE,
)


def _detect_dialect_inner(conn_or_dialect: Any, depth: int) -> SqlDialect:
    if isinstance(conn_or_dialect, SqlDialect):
        return conn_or_dialect
    if isinstance(conn_or_dialect, str):
        return SqlDialect.parse(conn_or_dialect)
    if conn_or_dialect is None:
        return SqlDialect.ANSI

    dialect_attr = getattr(conn_or_dialect, "dialect", None)
    if isinstance(dialect_attr, SqlDialect):
        return dialect_attr
    if isinstance(dialect_attr, str):
        parsed = SqlDialect.parse(dialect_attr)
        if parsed != SqlDialect.ANSI:
            return parsed
    dialect_name = getattr(dialect_attr, "name", None)
    if isinstance(dialect_name, str):
        parsed = SqlDialect.parse(dialect_name)
        if parsed != SqlDialect.ANSI:
            return parsed

    cls = type(conn_or_dialect)
    mod = getattr(cls, "__module__", "").lower()
    name = getattr(cls, "__name__", "").lower()
    qualname = getattr(cls, "__qualname__", "").lower()
    combined = f"{mod}.{qualname}.{name}"
    if any(tok in combined for tok in ("sqlite", "apsw")):
        return SqlDialect.SQLITE
    if any(tok in combined for tok in ("psycopg", "postgres", "asyncpg", "pg8000", "aiopg")):
        return SqlDialect.POSTGRES
    if any(tok in combined for tok in ("mysql", "mariadb", "pymysql", "aiomysql")):
        return SqlDialect.MYSQL
    if any(tok in combined for tok in ("mssql", "pymssql", "pyodbc", "tds", "sqlserver", "tsql")):
        return SqlDialect.MSSQL

    if depth < 3:
        for attr in ("connection", "driver_connection", "raw_connection", "_conn", "_cursor"):
            inner = getattr(conn_or_dialect, attr, None)
            if inner is not None and inner is not conn_or_dialect:
                inferred = _detect_dialect_inner(inner, depth + 1)
                if inferred != SqlDialect.ANSI:
                    return inferred

    return SqlDialect.ANSI


def detect_dialect(conn_or_dialect: Any) -> SqlDialect:
    """Infers `SqlDialect` from an enum, string, or DB-API 2.0 connection/cursor object."""
    return _detect_dialect_inner(conn_or_dialect, depth=0)


def _is_non_empty_params(parameters: Any) -> bool:
    if parameters is None:
        return False
    if isinstance(parameters, Sized):
        return len(parameters) > 0
    return True


def _can_fast_pass_parameterized(sql: str, req: Optional[RequestContext]) -> bool:
    """Returns True when a parameterized query is a clean static template with zero tainted text."""
    if not sql or len(sql) > _MAX_FAST_PASS_SQL_LEN:
        return False
    if req is not None:
        for param in req.param_values:
            if len(param) >= 2 and param in sql:
                return False
    if not _LEADING_SAFE_VERB_RE.search(sql):
        return False
    if _SUSPICIOUS_STATIC_RE.search(sql):
        return False
    return _PLACEHOLDER_RE.search(sql) is not None


def check_sql(
    sql: str,
    *,
    dialect: SqlDialect | str = SqlDialect.ANSI,
    parameterized: bool = False,
    agent: Optional[RaspAgent] = None,
    req: Optional[RequestContext] = None,
    allow_fast_path: bool = True,
) -> Verdict:
    """Evaluates an SQL query using the parameterized fast-path or Rust lexical SQL analyzer."""
    active_agent = resolve_agent(agent)
    if active_agent is None:
        return Verdict.allow()

    active_req = req if req is not None else current_request()
    resolved_dialect = detect_dialect(dialect)
    has_suspicious_syntax = _SUSPICIOUS_STATIC_RE.search(sql) is not None

    if (
        allow_fast_path
        and parameterized
        and not has_suspicious_syntax
        and _can_fast_pass_parameterized(sql, active_req)
    ):
        return Verdict.allow()

    # Suspicious SQL syntax inside the template itself (stacked `;`, comments, UNION,
    # INTO OUTFILE/DUMPFILE, SLEEP/PG_SLEEP/BENCHMARK/WAITFOR) MUST run full structural
    # SQL analysis in the native engine even when bound parameters are also supplied.
    effective_parameterized = parameterized and not has_suspicious_syntax
    return active_agent.eval_sql(
        sql,
        dialect=resolved_dialect,
        parameterized=effective_parameterized,
        req=active_req,
        raise_on_block=True,
    )


class ProtectedCursor:
    """DB-API 2.0 cursor proxy enforcing SQL injection and `ORDER BY` protection."""

    def __init__(
        self,
        cursor: Any,
        *,
        agent: Optional[RaspAgent] = None,
        dialect: Optional[SqlDialect | str] = None,
    ) -> None:
        self._cursor = cursor
        self._agent = agent
        self._dialect = (
            detect_dialect(dialect)
            if dialect is not None
            else detect_dialect(cursor)
        )
        self.fast_path_hits = 0

    @property
    def raw_cursor(self) -> Any:
        return self._cursor

    @property
    def dialect(self) -> SqlDialect:
        return self._dialect

    def _inspect(self, sql: str, parameterized: bool) -> None:
        active_agent = resolve_agent(self._agent)
        if active_agent is None:
            return
        req = current_request()
        has_suspicious_syntax = _SUSPICIOUS_STATIC_RE.search(sql) is not None
        if (
            parameterized
            and not has_suspicious_syntax
            and _can_fast_pass_parameterized(sql, req)
        ):
            self.fast_path_hits += 1
            return
        effective_parameterized = parameterized and not has_suspicious_syntax
        active_agent.eval_sql(
            sql,
            dialect=self._dialect,
            parameterized=effective_parameterized,
            req=req,
            raise_on_block=True,
        )

    def execute(self, operation: str, parameters: Any = None) -> Any:
        parameterized = _is_non_empty_params(parameters)
        self._inspect(operation, parameterized=parameterized)
        if parameters is None:
            return self._cursor.execute(operation)
        return self._cursor.execute(operation, parameters)

    def executemany(self, operation: str, seq_of_parameters: Any) -> Any:
        parameterized = _is_non_empty_params(seq_of_parameters)
        self._inspect(operation, parameterized=parameterized)
        return self._cursor.executemany(operation, seq_of_parameters)

    def executescript(self, sql_script: str) -> Any:
        self._inspect(sql_script, parameterized=False)
        return self._cursor.executescript(sql_script)

    def fetchone(self) -> Any:
        return self._cursor.fetchone()

    def fetchmany(self, size: Optional[int] = None) -> Any:
        if size is None:
            return self._cursor.fetchmany()
        return self._cursor.fetchmany(size)

    def fetchall(self) -> Any:
        return self._cursor.fetchall()

    def close(self) -> Any:
        return self._cursor.close()

    def __iter__(self) -> Any:
        return iter(self._cursor)

    def __next__(self) -> Any:
        return next(self._cursor)

    def __enter__(self) -> "ProtectedCursor":
        if hasattr(self._cursor, "__enter__"):
            self._cursor.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
        if hasattr(self._cursor, "__exit__"):
            return self._cursor.__exit__(exc_type, exc_val, exc_tb)
        self.close()
        return False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._cursor, name)


class ProtectedConnection:
    """DB-API 2.0 connection proxy returning `ProtectedCursor` instances."""

    def __init__(
        self,
        connection: Any,
        *,
        agent: Optional[RaspAgent] = None,
        dialect: Optional[SqlDialect | str] = None,
    ) -> None:
        self._conn = connection
        self._agent = agent
        self._dialect = (
            detect_dialect(dialect)
            if dialect is not None
            else detect_dialect(connection)
        )

    @property
    def raw_connection(self) -> Any:
        return self._conn

    @property
    def dialect(self) -> SqlDialect:
        return self._dialect

    def cursor(self, *args: Any, **kwargs: Any) -> ProtectedCursor:
        raw_cur = self._conn.cursor(*args, **kwargs)
        return ProtectedCursor(raw_cur, agent=self._agent, dialect=self._dialect)

    def execute(self, operation: str, parameters: Any = None) -> ProtectedCursor:
        cur = self.cursor()
        cur.execute(operation, parameters)
        return cur

    def executemany(self, operation: str, seq_of_parameters: Any) -> ProtectedCursor:
        cur = self.cursor()
        cur.executemany(operation, seq_of_parameters)
        return cur

    def executescript(self, sql_script: str) -> ProtectedCursor:
        cur = self.cursor()
        cur.executescript(sql_script)
        return cur

    def commit(self) -> Any:
        return self._conn.commit()

    def rollback(self) -> Any:
        return self._conn.rollback()

    def close(self) -> Any:
        return self._conn.close()

    def __enter__(self) -> "ProtectedConnection":
        if hasattr(self._conn, "__enter__"):
            self._conn.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
        if hasattr(self._conn, "__exit__"):
            return self._conn.__exit__(exc_type, exc_val, exc_tb)
        self.close()
        return False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)


def wrap_connection(
    connection: Any,
    *,
    agent: Optional[RaspAgent] = None,
    dialect: Optional[SqlDialect | str] = None,
) -> ProtectedConnection:
    """Wraps a DB-API 2.0 connection (`sqlite3`, `psycopg`, `pymysql`, `pymssql`, etc.)."""
    return ProtectedConnection(connection, agent=agent, dialect=dialect)
