import json
import os
import time
from pathlib import Path

from .paths import is_safe_identifier


def approvals_dir() -> Path:
    root = Path(os.environ.get("OPTL_WORKSPACE", "/workspace")).resolve()
    d = root / ".audit" / "approvals"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _path(plan_id: str) -> Path:
    if not is_safe_identifier(plan_id):
        raise ValueError(f"invalid plan_id: {plan_id!r}")
    return approvals_dir() / f"{plan_id}.json"


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def create(plan_id: str, record: dict) -> None:
    p = _path(plan_id)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(record, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)


def save(plan_id: str, record: dict) -> None:
    create(plan_id, record)


def load(plan_id: str) -> dict | None:
    if not is_safe_identifier(plan_id):
        return None
    p = _path(plan_id)
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def mark_approved(plan_id: str) -> None:
    rec = load(plan_id)
    if rec is None:
        raise KeyError(plan_id)
    if rec.get("consumed_ts"):
        raise ValueError("plan already consumed")
    rec["approved_ts"] = _now_iso()
    save(plan_id, rec)


def mark_consumed(plan_id: str) -> None:
    rec = load(plan_id)
    if rec is None:
        return
    rec["consumed_ts"] = _now_iso()
    save(plan_id, rec)
