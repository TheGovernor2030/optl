import os
import time

from ..contract import ToolError
from ..paths import PathDenied, is_reserved_rel, rel_to_workspace, resolve_in_workspace, strict_int, workspace_root

TOOL_NAME = "local.search"
VERSION = "0.1.1"
IGNORED_DIRS = {".git", ".venv", "node_modules", "__pycache__", ".audit", ".tmp"}
DEFAULT_TIMEOUT_MS = 5000
SNIFF_BYTES = 8192


def _deadline_expired(deadline: float) -> bool:
    return time.monotonic() >= deadline


def _is_binary(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            return b"\x00" in f.read(SNIFF_BYTES)
    except OSError:
        return True


def _iter_files(root, deadline):
    if root.is_file():
        yield str(root)
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        if _deadline_expired(deadline):
            raise ToolError("TIMEOUT", "search exceeded time limit")
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        for name in sorted(filenames):
            if _deadline_expired(deadline):
                raise ToolError("TIMEOUT", "search exceeded time limit")
            yield os.path.join(dirpath, name)


def run(input_data):
    if not isinstance(input_data, dict):
        raise ToolError("INVALID_INPUT", "input must be an object")
    query = input_data.get("query")
    if not isinstance(query, str) or not query:
        raise ToolError("INVALID_QUERY", "query is required")
    root_rel = input_data.get("root", ".")
    if not isinstance(root_rel, str) or not root_rel:
        raise ToolError("INVALID_INPUT", "root must be a non-empty string")
    try:
        max_results = strict_int(input_data.get("max_results", 50), "max_results")
        max_file_bytes = strict_int(input_data.get("max_file_bytes", 1048576), "max_file_bytes")
    except ValueError:
        raise ToolError("INVALID_INPUT", "max_results/max_file_bytes must be integers")
    if max_results < 1:
        raise ToolError("INVALID_INPUT", "max_results must be >= 1")
    max_results = min(max_results, 500)
    if max_file_bytes < 1:
        raise ToolError("INVALID_INPUT", "max_file_bytes must be >= 1")
    case_sensitive = bool(input_data.get("case_sensitive", False))
    try:
        root = resolve_in_workspace(root_rel)
    except PathDenied as e:
        raise ToolError("PATH_DENIED", str(e))
    rel_root = rel_to_workspace(root)
    if is_reserved_rel(rel_root):
        raise ToolError("RESERVED_PATH", f"cannot search reserved namespace: {rel_root}")
    if not root.exists():
        raise ToolError("NOT_FOUND", f"no such root: {root_rel}")
    needle = query if case_sensitive else query.lower()
    ws_root = workspace_root()
    deadline = time.monotonic() + DEFAULT_TIMEOUT_MS / 1000.0
    results = []
    files_scanned = 0
    truncated = False
    for fpath in _iter_files(root, deadline):
        if len(results) >= max_results:
            truncated = True
            break
        fpath = os.path.abspath(fpath)
        if os.path.islink(fpath):
            continue
        try:
            resolved = os.path.realpath(fpath)
            common = os.path.commonpath([resolved, str(ws_root)])
        except (OSError, ValueError):
            continue
        if common != str(ws_root):
            continue
        try:
            if os.path.getsize(fpath) > max_file_bytes:
                continue
        except OSError:
            continue
        if _is_binary(fpath):
            continue
        files_scanned += 1
        try:
            with open(fpath, "r", encoding="utf-8", errors="strict") as f:
                for line_no, line in enumerate(f, start=1):
                    hay = line if case_sensitive else line.lower()
                    if needle in hay:
                        results.append({
                            "path": os.path.relpath(fpath, ws_root).replace(os.sep, "/"),
                            "line_no": line_no,
                            "line": line.rstrip("\n"),
                        })
                        if len(results) >= max_results:
                            truncated = True
                            break
        except (OSError, UnicodeDecodeError):
            continue
        if _deadline_expired(deadline):
            raise ToolError("TIMEOUT", "search exceeded time limit")
    return {"results": results, "files_scanned": files_scanned, "truncated": truncated}, truncated
