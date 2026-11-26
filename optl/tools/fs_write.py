import hashlib
import os
import time

from ..contract import ToolError
from ..paths import resolve_in_workspace, rel_to_workspace, PathDenied, workspace_root
from .. import approvals, backups
from ..diffutil import preview_diff

TOOL_NAME = "fs.write"
VERSION = "0.2.0"
DEFAULT_MAX_BYTES = 200000
MAX_BYTES_CAP = 10_000_000
PLAN_TTL_SECONDS = 900
VALID_MODES = {"create", "overwrite", "create_or_overwrite"}


def _is_reserved(rel: str) -> bool:
    return rel == ".audit" or rel.startswith(".audit/")


def _plan_id(rel: str, action: str, new_sha: str, old_sha: str | None) -> str:
    h = hashlib.sha256()
    for part in (TOOL_NAME, VERSION, rel, action, new_sha, old_sha or ""):
        h.update(part.encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()[:32]


def _read_existing(resolved) -> str | None:
    if not resolved.exists():
        return None
    if resolved.is_dir():
        raise ToolError("IS_DIRECTORY", "target is a directory")
    try:
        size = resolved.stat().st_size
    except OSError as e:
        raise ToolError("IO_ERROR", str(e))
    if size > MAX_BYTES_CAP:
        raise ToolError("EXISTING_TOO_LARGE", f"existing file exceeds {MAX_BYTES_CAP} bytes")
    try:
        raw = resolved.read_bytes()
    except OSError as e:
        raise ToolError("IO_ERROR", str(e))
    if b"\x00" in raw[:8192]:
        raise ToolError("BINARY_FILE", "target appears to be binary")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ToolError("INVALID_UTF8", "target is not valid UTF-8")


def _write_atomic(resolved, encoded: bytes):
    resolved.parent.mkdir(parents=True, exist_ok=True)
    tmp = resolved.parent / (resolved.name + ".optl-tmp")
    try:
        tmp.write_bytes(encoded)
        os.replace(tmp, resolved)
    except OSError as e:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
        raise ToolError("IO_ERROR", str(e))


def run(input_data):
    if not isinstance(input_data, dict):
        raise ToolError("INVALID_INPUT", "input must be an object")
    path = input_data.get("path")
    if not isinstance(path, str) or not path:
        raise ToolError("INVALID_INPUT", "path is required")
    content = input_data.get("content")
    if not isinstance(content, str):
        raise ToolError("INVALID_INPUT", "content must be a string")
    mode = input_data.get("mode", "create_or_overwrite")
    if mode not in VALID_MODES:
        raise ToolError("INVALID_INPUT", f"mode must be one of {sorted(VALID_MODES)}")
    max_bytes = input_data.get("max_bytes", DEFAULT_MAX_BYTES)
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        raise ToolError("INVALID_INPUT", "max_bytes must be a positive integer")
    max_bytes = min(max_bytes, MAX_BYTES_CAP)
    encoded = content.encode("utf-8")
    if len(encoded) > max_bytes:
        raise ToolError("TOO_LARGE", f"content exceeds max_bytes ({len(encoded)} > {max_bytes})")
    if b"\x00" in encoded:
        raise ToolError("BINARY_CONTENT", "content contains NUL byte")
    try:
        resolved = resolve_in_workspace(path)
    except PathDenied as e:
        raise ToolError("PATH_DENIED", str(e))
    rel = rel_to_workspace(resolved)
    if _is_reserved(rel):
        raise ToolError("RESERVED_PATH", f"cannot write into reserved namespace: {rel}")
    if resolved == workspace_root():
        raise ToolError("IS_DIRECTORY", "cannot write to workspace root")
    existing = _read_existing(resolved)
    existed = existing is not None
    if mode == "create" and existed:
        raise ToolError("ALREADY_EXISTS", f"file already exists: {rel}")
    if mode == "overwrite" and not existed:
        raise ToolError("NOT_FOUND", f"file does not exist: {rel}")
    new_sha = hashlib.sha256(encoded).hexdigest()
    old_sha = hashlib.sha256(existing.encode("utf-8")).hexdigest() if existed else None
    dry_run = input_data.get("dry_run", True)
    commit = bool(input_data.get("commit", False))
    supplied_plan = input_data.get("plan_id")
    if existed and existing == content and not commit:
        return {"plan_id": None, "target": rel, "action": "noop", "bytes": len(encoded), "sha256": new_sha, "diff": "", "existing_sha256": old_sha, "existing_bytes": len(encoded), "expires_ts": None}, False
    action = "overwrite" if existed else "create"
    plan_id = _plan_id(rel, action, new_sha, old_sha)
    diff = preview_diff(existing if existed else "", content, rel)
    if dry_run and not commit:
        now = time.time()
        rec = {"plan_id": plan_id, "tool": TOOL_NAME, "version": VERSION, "target": rel, "action": action, "new_sha256": new_sha, "old_sha256": old_sha, "bytes": len(encoded), "created_ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), "expires_ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + PLAN_TTL_SECONDS)), "expires_epoch": now + PLAN_TTL_SECONDS, "approved_ts": None, "consumed_ts": None}
        approvals.create(plan_id, rec)
        return {"plan_id": plan_id, "target": rel, "action": action, "bytes": len(encoded), "sha256": new_sha, "diff": diff, "existing_sha256": old_sha, "existing_bytes": len(existing.encode("utf-8")) if existed else None, "expires_ts": rec["expires_ts"]}, False
    if not commit:
        raise ToolError("INVALID_INPUT", "dry_run=false without commit=true is ambiguous")
    if not isinstance(supplied_plan, str) or not supplied_plan:
        raise ToolError("PLAN_REQUIRED", "commit requires plan_id from a prior dry-run")
    prior = approvals.load(supplied_plan)
    if prior is not None and prior.get("consumed_ts"):
        raise ToolError("PLAN_CONSUMED", "plan already consumed")
    if supplied_plan != plan_id:
        raise ToolError("PLAN_MISMATCH", "plan_id does not match recomputed plan")
    rec = approvals.load(supplied_plan)
    if rec is None:
        raise ToolError("PLAN_NOT_FOUND", f"no plan record for {supplied_plan}")
    if rec.get("consumed_ts"):
        raise ToolError("PLAN_CONSUMED", "plan already consumed")
    if time.time() > rec.get("expires_epoch", 0):
        raise ToolError("PLAN_EXPIRED", "plan has expired; re-run dry-run")
    if rec.get("new_sha256") != new_sha or rec.get("target") != rel or rec.get("action") != action:
        raise ToolError("PLAN_MISMATCH", "plan record does not match current request")
    auto = os.environ.get("OPTL_AUTO_APPROVE") == "1"
    if not rec.get("approved_ts") and not auto:
        raise ToolError("NOT_APPROVED", "plan must be approved before commit")
    backup_rel = backups.backup_existing(plan_id, rel, resolved)
    _write_atomic(resolved, encoded)
    approvals.mark_consumed(plan_id)
    return {"committed": True, "plan_id": plan_id, "target": rel, "action": action, "bytes": len(encoded), "sha256": new_sha, "backup": backup_rel}, False
