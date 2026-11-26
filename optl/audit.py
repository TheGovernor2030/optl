import json
import os
import time
from pathlib import Path


def audit_log_path() -> Path:
    root = Path(os.environ.get("OPTL_WORKSPACE", "/workspace"))
    d = root / ".audit"
    d.mkdir(parents=True, exist_ok=True)
    return d / "tools.jsonl"


def _sha(obj) -> str:
    import hashlib
    enc = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(enc.encode("utf-8")).hexdigest()


def record(tool, version, input_obj, result) -> None:
    plan_id = input_obj.get("plan_id") if isinstance(input_obj, dict) else None
    if not plan_id and result.get("ok") and isinstance(result.get("data"), dict):
        plan_id = result["data"].get("plan_id")
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tool": tool, "version": version, "plan_id": plan_id, "input_sha256": _sha(input_obj), "ok": result["ok"], "error_code": result["error"]["code"] if not result["ok"] else None, "duration_ms": result["meta"]["duration_ms"], "output_sha256": _sha(result.get("data") if result["ok"] else result.get("error"))}
    with open(audit_log_path(), "a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")
