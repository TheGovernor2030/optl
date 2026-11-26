import os
import shutil
from pathlib import Path

from .paths import PathDenied, is_safe_identifier


def backups_root() -> Path:
    root = Path(os.environ.get("OPTL_WORKSPACE", "/workspace")).resolve()
    d = root / ".audit" / "backups"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _safe_backup_dest(plan_id: str, rel_path: str) -> Path:
    if not is_safe_identifier(plan_id):
        raise PathDenied(f"invalid plan_id: {plan_id!r}")
    if not isinstance(rel_path, str) or not rel_path or rel_path.startswith("/") or ".." in Path(rel_path).parts:
        raise PathDenied(f"invalid backup relative path: {rel_path!r}")
    plan_root = (backups_root() / plan_id).resolve()
    dest = (plan_root / rel_path).resolve()
    try:
        dest.relative_to(plan_root)
    except ValueError:
        raise PathDenied(f"backup path escapes plan root: {rel_path}")
    return dest


def backup_existing(plan_id: str, rel_path: str, abs_path: Path) -> str | None:
    if not abs_path.exists():
        return None
    dest = _safe_backup_dest(plan_id, rel_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(abs_path, dest)
    return f".audit/backups/{plan_id}/{rel_path}"


def restore(plan_id: str, rel_path: str, abs_path: Path) -> None:
    src = _safe_backup_dest(plan_id, rel_path)
    if not src.exists():
        raise FileNotFoundError(f"no backup for {rel_path} under plan {plan_id}")
    abs_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, abs_path)
