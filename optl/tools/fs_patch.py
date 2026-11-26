import hashlib
import os
import time

from ..contract import ToolError
from ..paths import resolve_in_workspace, rel_to_workspace, PathDenied
from .. import approvals, backups
from ..diffutil import preview_diff

TOOL_NAME = "fs.patch"
VERSION = "0.2.0"
DEFAULT_MAX_BYTES = 200000
MAX_BYTES_CAP = 10_000_000
PLAN_TTL_SECONDS = 900


def _is_reserved(rel: str) -> bool:
    return rel == ".audit" or rel.startswith(".audit/")


def _plan_id(rel: str, new_sha: str, old_sha: str) -> str:
    h = hashlib.sha256()
    for part in (TOOL_NAME, VERSION, rel, "overwrite", new_sha, old_sha):
        h.update(part.encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()[:32]


def _apply_edits(content: str, edits) -> str:
    result = content
    for i, e in enumerate(edits):
        if not isinstance(e, dict):
            raise ToolError("INVALID_INPUT", f"edit {i} must be an object")
        old, new = e.get("old"), e.get("new")
        if not isinstance(old, str) or not isinstance(new, str):
            raise ToolError("INVALID_INPUT", f"edit {i} needs string 'old' and 'new'")
        if old == "":
            raise ToolError("INVALID_INPUT", f"edit {i} 'old' must be non-empty")
        count = e.get("count", 1)
        if not isinstance(count, int) or isinstance(count, bool) or count < 1:
            raise ToolError("INVALID_INPUT", f"edit {i} count must be a positive int")
        actual = result.count(old)
        if actual != count:
            raise ToolError("EDIT_MISMATCH", f"edit {i}: expected {count} match(es), found {actual}")
        result = result.replace(old, new, count)
    return result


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
    edits = input_data.get("edits")
    if not isinstance(edits, list) or not edits:
        raise ToolError("INVALID_INPUT", "edits must be a non-empty list")
    expected_sha = input_data.get("expected_sha256")
    if expected_sha is not None and not isinstance(expected_sha, str):
        raise ToolError("INVALID_INPUT", "expected_sha256 must be a string or null")
    max_bytes = input_data.get("max_bytes", DEFAULT_MAX_BYTES)
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        raise ToolError("INVALID_INPUT", "max_bytes must be a positive integer")
    max_bytes = min(max_bytes, MAX_BYTES_CAP)
    try:
        resolved = resolve_in_workspace(path)
    except PathDenied as e:
        raise ToolError("PATH_DENIED", str(e))
    rel = rel_to_workspace(resolved)
    if _is_reserved(rel):
        raise ToolError("RESERVED_PATH", f"cannot patch into reserved namespace: {rel}")
    if not resolved.exists():
        raise ToolError("NOT_FOUND", f"file does not exist: {rel}")
    if resolved.is_dir():
        raise ToolError("IS_DIRECTORY", "target is a directory")
    try:
        size = resolved.stat().st_size
        if size > MAX_BYTES_CAP:
            raise ToolError("EXISTING_TOO_LARGE", f"existing file exceeds {MAX_BYTES_CAP} bytes")
        raw = resolved.read_bytes()
    except ToolError:
        raise
    except OSError as e:
        raise ToolError("IO_ERROR", str(e))
    if b"\x00" in raw[:8192]:
        raise ToolError("BINARY_FILE", "target appears to be binary")
    try:
        existing = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ToolError("INVALID_UTF8", "target is not valid UTF-8")
    old_sha = hashlib.sha256(raw).hexdigest()
    if expected_sha is not None and expected_sha != old_sha:
        raise ToolError("BASE_MISMATCH", "expected_sha256 does not match current file")
    new_content = _apply_edits(existing, edits)
    if new_content == existing:
        return {"plan_id": None, "target": rel, "action": "noop", "bytes": len(raw), "sha256": old_sha, "diff": "", "existing_sha256": old_sha, "existing_bytes": len(raw), "expires_ts": None}, False
    encoded = new_content.encode("utf-8")
    if len(encoded) > max_bytes:
        raise ToolError("TOO_LARGE", f"patched content exceeds max_bytes ({len(encoded)} > {max_bytes})")
    if b"\x00" in encoded:
        raise ToolError("BINARY_CONTENT", "patched content contains NUL byte")
    new_sha = hashlib.sha256(encoded).hexdigest()
    plan_id = _plan_id(rel, new_sha, old_sha)
    diff = preview_diff(existing, new_content, rel)
    dry_run = input_data.get("dry_run", True)
    commit = bool(input_data.get("commit", False))
    supplied_plan = input_data.get("plan_id")
    if dry_run and not commit:
        now = time.time()
        rec = {"plan_id": plan_id, "tool": TOOL_NAME, "version": VERSION, "target": rel, "action": "overwrite", "new_sha256": new_sha, "old_sha256": old_sha, "bytes": len(encoded), "created_ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), "expires_ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + PLAN_TTL_SECONDS)), "expires_epoch": now + PLAN_TTL_SECONDS, "approved_ts": None, "consumed_ts": None}
        approvals.create(plan_id, rec)
        return {"plan_id": plan_id, "target": rel, "action": "overwrite", "bytes": len(encoded), "sha256": new_sha, "diff": diff, "existing_sha256": old_sha, "existing_bytes": len(raw), "expires_ts": rec["expires_ts"]}, False
    if not commit:
        raise ToolError("INVALID_INPUT", "dry_run=false without commit=true is ambiguous")
    if not isinstance(supplied_plan, str) or not supplied_plan:
        raise ToolError("PLAN_REQUIRED", "commit requires plan_id from a prior dry-run")
    if supplied_plan != plan_id:
        raise ToolError("PLAN_MISMATCH", "plan_id does not match recomputed plan")
    rec = approvals.load(supplied_plan)
    if rec is None:
        raise ToolError("PLAN_NOT_FOUND", f"no plan record for {supplied_plan}")
    if rec.get("consumed_ts"):
        raise ToolError("PLAN_CONSUMED", "plan already consumed")
    if time.time() > rec.get("expires_epoch", 0):
        raise ToolError("PLAN_EXPIRED", "plan has expired; re-run dry-run")
    if rec.get("new_sha256") != new_sha or rec.get("target") != rel:
        raise ToolError("PLAN_MISMATCH", "plan record does not match current request")
    if not rec.get("approved_ts") and os.environ.get("OPTL_AUTO_APPROVE") != "1":
        raise ToolError("NOT_APPROVED", "plan must be approved before commit")
    backup_rel = backups.backup_existing(plan_id, rel, resolved)
    _write_atomic(resolved, encoded)
    approvals.mark_consumed(plan_id)
    return {"committed": True, "plan_id": plan_id, "target": rel, "action": "overwrite", "bytes": len(encoded), "sha256": new_sha, "backup": backup_rel}, False
