import os
import re
from pathlib import Path


class PathDenied(Exception):
    pass


_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


def workspace_root() -> Path:
    return Path(os.environ.get("OPTL_WORKSPACE", "/workspace")).resolve()


def is_reserved_rel(rel: str) -> bool:
    return rel == ".audit" or rel.startswith(".audit/")


def is_safe_identifier(val: str) -> bool:
    return isinstance(val, str) and bool(_SAFE_ID_RE.fullmatch(val))


def strict_int(val, name: str = "value") -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{name} must be an integer")
    return val


def strict_number(val, name: str = "value") -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{name} must be a number")
    return float(val)


def resolve_in_workspace(p: str, *, forbid_symlinks: bool = False) -> Path:
    if not isinstance(p, str) or not p or "\x00" in p:
        raise PathDenied("empty or invalid path")
    root = workspace_root()
    candidate = Path(p) if os.path.isabs(p) else (root / p)
    try:
        resolved = candidate.resolve(strict=False)
    except OSError as e:
        raise PathDenied(f"cannot resolve path: {e}")
    try:
        resolved.relative_to(root)
    except ValueError:
        raise PathDenied(f"path escapes workspace root: {p}")
    if forbid_symlinks:
        # Walk both the lexical path from root and the resolved path to ensure no symlink is traversed
        if candidate.is_symlink():
            raise PathDenied(f"symlink traversal denied: {p}")
        try:
            lex_parts = Path(os.path.normpath(str(candidate))).relative_to(root).parts
        except ValueError:
            lex_parts = ()
        cur = root
        for part in lex_parts:
            cur = cur / part
            if cur.is_symlink():
                raise PathDenied(f"symlink traversal denied: {p}")
        cur = root
        for part in resolved.relative_to(root).parts:
            cur = cur / part
            if cur.is_symlink():
                raise PathDenied(f"symlink traversal denied: {p}")
    return resolved


def rel_to_workspace(resolved: Path) -> str:
    return resolved.relative_to(workspace_root()).as_posix()
