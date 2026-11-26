import json
import sys

import pytest

from optl import call, approve


def _run(ws, code, **kwargs):
    r1 = call("exec.python", {"code": code, **kwargs})
    assert r1["ok"], r1
    plan_id = r1["data"]["plan_id"]
    approve(plan_id)
    return call("exec.python", {"code": code, **kwargs, "commit": True, "plan_id": plan_id})


def test_simple_print(ws):
    r = _run(ws, 'print("hello")')
    assert r["ok"] and r["data"]["exit_code"] == 0
    assert r["data"]["stdout"] == "hello\n"
    assert r["data"]["timed_out"] is False
    assert r["data"]["signal"] is None


def test_exit_code(ws):
    assert _run(ws, "raise SystemExit(3)")["data"]["exit_code"] == 3


def test_stderr_and_traceback(ws):
    r = _run(ws, 'import sys; sys.stderr.write("boom\\n")')
    assert "boom" in r["data"]["stderr"]
    r = _run(ws, "1/0")
    assert r["data"]["exit_code"] != 0 and "ZeroDivisionError" in r["data"]["stderr"]


def test_stdin_passthrough(ws):
    r = _run(ws, "import sys; print(sys.stdin.read().upper())", stdin="abc")
    assert r["data"]["stdout"] == "ABC\n"


def test_network_and_subprocess_blocked(ws):
    r = _run(ws, 'import socket; s = socket.socket(); s.connect(("1.1.1.1", 80))')
    assert r["data"]["exit_code"] != 0 and "network disabled" in r["data"]["stderr"]
    r = _run(ws, "import subprocess; subprocess.run(['true'])")
    assert r["data"]["exit_code"] != 0 and "subprocess disabled" in r["data"]["stderr"]
    r = _run(ws, "import os; os.system('true')")
    assert r["data"]["exit_code"] != 0 and "subprocess disabled" in r["data"]["stderr"]


def test_loopback_allowed_when_opted_in(ws):
    r = _run(ws, 'import socket; s = socket.socket(); s.connect(("127.0.0.1", 9))', allow_loopback=True)
    assert r["ok"]
    assert "network disabled" not in r["data"]["stderr"]


def test_timeout(ws):
    r = _run(ws, "while True: pass", timeout_ms=200)
    assert r["ok"] and r["data"]["timed_out"] is True


def test_output_truncated(ws):
    r = _run(ws, 'print("x" * 1000000)', max_output_bytes=1000)
    assert r["data"]["truncated"] is True and len(r["data"]["stdout"]) <= 1000


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS ignores RLIMIT_AS: the memory cap is not enforced there (documented)")
def test_memory_limit(ws):
    r = _run(ws, '"x" * (1024 * 1024 * 1024)', memory_mb=256, timeout_ms=3000)
    assert r["ok"] and r["data"]["exit_code"] != 0


def test_sandbox_dir_isolated(ws):
    r = _run(ws, 'open("art.txt", "w").write("hi")\nprint(open("art.txt").read())')
    assert r["data"]["stdout"] == "hi\n"
    sandbox_rel = r["data"]["sandbox_dir"]
    assert (ws / sandbox_rel / "art.txt").exists()
    assert not (ws / "art.txt").exists()


def test_dry_run_does_not_execute(ws):
    r = call("exec.python", {"code": 'open("side-effect.txt", "w").write("x")'})
    assert r["ok"] and not any(ws.rglob("side-effect.txt"))


def test_commit_without_approval(ws, monkeypatch):
    monkeypatch.delenv("OPTL_AUTO_APPROVE", raising=False)
    r1 = call("exec.python", {"code": "print(1)"})
    r2 = call("exec.python", {"code": "print(1)", "commit": True, "plan_id": r1["data"]["plan_id"]})
    assert not r2["ok"] and r2["error"]["code"] == "NOT_APPROVED"


def test_commit_twice(ws, auto_approve):
    r1 = call("exec.python", {"code": "print(1)"})
    pid = r1["data"]["plan_id"]
    assert call("exec.python", {"code": "print(1)", "commit": True, "plan_id": pid})["ok"]
    r3 = call("exec.python", {"code": "print(1)", "commit": True, "plan_id": pid})
    assert not r3["ok"] and r3["error"]["code"] == "PLAN_CONSUMED"


def test_plan_mismatch_code_and_limits(ws, auto_approve):
    r1 = call("exec.python", {"code": "print(1)", "timeout_ms": 1000})
    pid = r1["data"]["plan_id"]
    r2 = call("exec.python", {"code": "print(2)", "timeout_ms": 1000, "commit": True, "plan_id": pid})
    assert not r2["ok"] and r2["error"]["code"] == "PLAN_MISMATCH"
    r3 = call("exec.python", {"code": "print(1)", "timeout_ms": 2000, "commit": True, "plan_id": pid})
    assert not r3["ok"] and r3["error"]["code"] == "PLAN_MISMATCH"


def test_expired_plan_rejected(ws, auto_approve):
    r1 = call("exec.python", {"code": "print(1)"})
    pid = r1["data"]["plan_id"]
    p = ws / ".audit" / "approvals" / f"{pid}.json"
    rec = json.loads(p.read_text()); rec["expires_epoch"] = 0; p.write_text(json.dumps(rec))
    r2 = call("exec.python", {"code": "print(1)", "commit": True, "plan_id": pid})
    assert not r2["ok"] and r2["error"]["code"] == "PLAN_EXPIRED"


def test_audit_has_plan_id(ws):
    r = _run(ws, "print(1)")
    lines = [json.loads(l) for l in (ws / ".audit" / "tools.jsonl").read_text().splitlines()]
    assert any(rec.get("plan_id") == r["data"]["plan_id"] for rec in lines)


def test_invalid_and_large_code(ws):
    r = call("exec.python", {"code": ""})
    assert not r["ok"] and r["error"]["code"] == "INVALID_INPUT"
    r = call("exec.python", {"code": "x = 1\n" * 200_000})
    assert not r["ok"] and r["error"]["code"] == "TOO_LARGE"
