import hashlib
import json
import time

from .audit import record
from .paths import PathDenied


class ToolError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


ALLOWED_SIDE_EFFECTS = {"none", "read", "write", "execute", "destructive"}
ALLOWED_NETWORK = {"none", "loopback"}
REQUIRED_MANIFEST_KEYS = {"name", "version", "description", "side_effects", "permissions", "input_schema", "output_schema", "limits"}


def _encode(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def sha256_of(obj) -> str:
    return hashlib.sha256(_encode(obj).encode("utf-8")).hexdigest()


def ok(data, tool, version, duration_ms, truncated=False):
    return {"ok": True, "data": data, "meta": {"tool": tool, "version": version, "duration_ms": duration_ms, "truncated": bool(truncated)}}


def err(code, message, tool, version, duration_ms):
    return {"ok": False, "error": {"code": code, "message": message}, "meta": {"tool": tool, "version": version, "duration_ms": duration_ms}}


def validate_manifest(m) -> None:
    if not isinstance(m, dict):
        raise ValueError("manifest must be an object")
    missing = REQUIRED_MANIFEST_KEYS - set(m)
    if missing:
        raise ValueError(f"manifest missing keys: {sorted(missing)}")
    if m["side_effects"] not in ALLOWED_SIDE_EFFECTS:
        raise ValueError(f"invalid side_effects: {m['side_effects']}")
    net = m["permissions"].get("network")
    if net not in ALLOWED_NETWORK:
        raise ValueError(f"network must be one of {sorted(ALLOWED_NETWORK)}, got {net!r}")
    sp = m["permissions"].get("subprocess")
    if sp not in (True, False):
        raise ValueError("subprocess permission must be boolean")
    if sp is True and m["side_effects"] != "execute":
        raise ValueError("subprocess: true requires side_effects: execute")
    if net == "loopback" and not (m["name"].startswith("tap.") or m["name"] == "exec.python"):
        raise ValueError("loopback network is reserved for tap.* and exec.python")


def run_tool(tool, version, fn, input_data, *, audit=True):
    t0 = time.monotonic()
    try:
        data, truncated = fn(input_data)
        duration = int((time.monotonic() - t0) * 1000)
        result = ok(data, tool, version, duration, truncated)
    except ToolError as e:
        duration = int((time.monotonic() - t0) * 1000)
        result = err(e.code, e.message, tool, version, duration)
    except PathDenied as e:
        duration = int((time.monotonic() - t0) * 1000)
        result = err("PATH_DENIED", str(e), tool, version, duration)
    except Exception as e:
        duration = int((time.monotonic() - t0) * 1000)
        result = err("INTERNAL_ERROR", f"{type(e).__name__}: {e}", tool, version, duration)
    if audit:
        try:
            record(tool, version, input_data, result)
        except Exception:
            pass
    return result


def call(name: str, input_data, *, audit=True):
    module = TOOLS.get(name)
    if module is None:
        return err("UNKNOWN_TOOL", f"no such tool: {name}", name, "0", 0)
    return run_tool(module.TOOL_NAME, module.VERSION, module.run, input_data if input_data is not None else {}, audit=audit)


def approve(plan_id: str) -> dict:
    from . import approvals
    rec = approvals.load(plan_id)
    if rec is None:
        raise KeyError(f"no plan record for {plan_id}")
    if rec.get("consumed_ts"):
        raise ValueError("plan already consumed")
    approvals.mark_approved(plan_id)
    return approvals.load(plan_id)


from .tools import (fs_read, local_search, sqlite_query, fs_write, fs_patch, exec_python,
                    tether_spill, tether_slice, tether_pack, tether_unpack, tether_vitals,
                    tap_scan, tap_wait, tap_mock_set, tap_mock_get, tap_mock_clear,
                    tap_capture_list)

TOOLS = {m.TOOL_NAME: m for m in (
    fs_read, local_search, sqlite_query, fs_write, fs_patch, exec_python,
    tether_spill, tether_slice, tether_pack, tether_unpack, tether_vitals,
    tap_scan, tap_wait, tap_mock_set, tap_mock_get, tap_mock_clear, tap_capture_list,
)}
