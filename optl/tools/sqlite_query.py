import re
import sqlite3
import time

from ..contract import ToolError
from ..paths import PathDenied, is_reserved_rel, rel_to_workspace, resolve_in_workspace, strict_int

TOOL_NAME = "sqlite.query"
VERSION = "0.1.1"
DEFAULT_MAX_ROWS = 1000
MAX_ROWS_CAP = 10000
MAX_CELL_CHARS = 4096
DEFAULT_TIMEOUT_MS = 10000
_FIRST_WORD = re.compile(r"^\s*(select|with)\b", re.IGNORECASE)
# Allow scalar REPLACE(...) function calls while blocking REPLACE INTO / OR REPLACE and mutating keywords
_FORBIDDEN = re.compile(
    r"\b(insert|update|delete|drop|alter|attach|detach|pragma|create|vacuum|reindex|begin|commit|rollback|replace\s+into|or\s+replace)\b",
    re.IGNORECASE,
)
_ALLOWED_AUTH_CODES = {
    sqlite3.SQLITE_SELECT,
    sqlite3.SQLITE_READ,
    sqlite3.SQLITE_FUNCTION,
    getattr(sqlite3, "SQLITE_RECURSIVE", 33),
}
_FORBIDDEN_FUNCTIONS = {"load_extension", "writefile", "edit", "fts3_tokenizer"}


def _cell(v):
    if isinstance(v, bytes):
        return v.hex()
    if isinstance(v, str) and len(v) > MAX_CELL_CHARS:
        return v[:MAX_CELL_CHARS]
    return v


def _validate_sql(sql: str) -> str:
    if not isinstance(sql, str) or not sql.strip():
        raise ToolError("INVALID_INPUT", "sql is required")
    body = sql.strip().rstrip(";").strip()
    if ";" in body:
        raise ToolError("SQL_NOT_READ_ONLY", "multiple statements are not allowed")
    if not _FIRST_WORD.match(body):
        raise ToolError("SQL_NOT_READ_ONLY", "only SELECT / WITH statements are allowed")
    if _FORBIDDEN.search(body):
        raise ToolError("SQL_NOT_READ_ONLY", "statement contains a forbidden keyword")
    return body


def _read_only_authorizer(action, arg1, arg2, dbname, source):
    if action not in _ALLOWED_AUTH_CODES:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION and arg2 and str(arg2).lower() in _FORBIDDEN_FUNCTIONS:
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def run(input_data):
    if not isinstance(input_data, dict):
        raise ToolError("INVALID_INPUT", "input must be an object")
    db_path = input_data.get("db_path")
    if not isinstance(db_path, str) or not db_path:
        raise ToolError("INVALID_INPUT", "db_path is required")
    sql = _validate_sql(input_data.get("sql"))
    params = input_data.get("params", [])
    if params is None:
        params = []
    if not isinstance(params, list):
        raise ToolError("INVALID_INPUT", "params must be a list")
    try:
        max_rows = strict_int(input_data.get("max_rows", DEFAULT_MAX_ROWS), "max_rows")
    except ValueError:
        raise ToolError("INVALID_INPUT", "max_rows must be an integer")
    max_rows = max(1, min(max_rows, MAX_ROWS_CAP))
    try:
        resolved = resolve_in_workspace(db_path)
    except PathDenied as e:
        raise ToolError("PATH_DENIED", str(e))
    rel = rel_to_workspace(resolved)
    if is_reserved_rel(rel):
        raise ToolError("RESERVED_PATH", f"cannot query database inside reserved namespace: {rel}")
    if not resolved.exists() or not resolved.is_file():
        raise ToolError("DB_NOT_FOUND", f"no such database: {db_path}")
    uri = resolved.as_uri() + "?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=1.0)
    except sqlite3.Error as e:
        raise ToolError("SQL_ERROR", f"cannot open database: {e}")
    deadline = time.monotonic() + (DEFAULT_TIMEOUT_MS / 1000.0)
    timed_out = False

    def _progress():
        nonlocal timed_out
        if time.monotonic() >= deadline:
            timed_out = True
            return 1
        return 0

    try:
        conn.row_factory = sqlite3.Row
        conn.set_authorizer(_read_only_authorizer)
        conn.set_progress_handler(_progress, 5000)
        try:
            cur = conn.execute(sql, params)
            columns = [d[0] for d in cur.description] if cur.description else []
            fetched = cur.fetchmany(max_rows + 1)
        except sqlite3.OperationalError as e:
            if timed_out or "interrupted" in str(e).lower():
                raise ToolError("TIMEOUT", "query exceeded time limit")
            if "not authorized" in str(e).lower():
                raise ToolError("SQL_NOT_READ_ONLY", str(e))
            raise ToolError("SQL_ERROR", str(e))
        except sqlite3.Error as e:
            if "not authorized" in str(e).lower():
                raise ToolError("SQL_NOT_READ_ONLY", str(e))
            raise ToolError("SQL_ERROR", str(e))
    finally:
        conn.close()
    truncated = len(fetched) > max_rows
    rows = [{c: _cell(row[c]) for c in columns} for row in fetched[:max_rows]]
    return {"columns": columns, "rows": rows, "row_count": len(rows), "truncated": truncated}, truncated
