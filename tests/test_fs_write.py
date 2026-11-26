import json

from optl import call, approve


def test_dry_run_creates_plan(ws):
    r = call("fs.write", {"path": "a.txt", "content": "hello\n"})
    assert r["ok"]
    assert r["data"]["action"] == "create"
    assert r["data"]["plan_id"] and r["data"]["diff"]
    assert not (ws / "a.txt").exists()
    plan_file = ws / ".audit" / "approvals" / f"{r['data']['plan_id']}.json"
    assert plan_file.exists()
    assert json.loads(plan_file.read_text())["target"] == "a.txt"


def test_commit_without_plan_rejected(ws, auto_approve):
    r = call("fs.write", {"path": "a.txt", "content": "x", "commit": True})
    assert not r["ok"] and r["error"]["code"] == "PLAN_REQUIRED"


def test_commit_without_approval_rejected(ws, monkeypatch):
    monkeypatch.delenv("OPTL_AUTO_APPROVE", raising=False)
    r1 = call("fs.write", {"path": "a.txt", "content": "x"})
    r2 = call("fs.write", {"path": "a.txt", "content": "x", "commit": True, "plan_id": r1["data"]["plan_id"]})
    assert not r2["ok"] and r2["error"]["code"] == "NOT_APPROVED"


def test_commit_after_approve_succeeds(ws, monkeypatch):
    monkeypatch.delenv("OPTL_AUTO_APPROVE", raising=False)
    r1 = call("fs.write", {"path": "a.txt", "content": "hello\n"})
    approve(r1["data"]["plan_id"])
    r2 = call("fs.write", {"path": "a.txt", "content": "hello\n", "commit": True, "plan_id": r1["data"]["plan_id"]})
    assert r2["ok"] and (ws / "a.txt").read_text() == "hello\n"


def test_commit_twice_rejected(ws, auto_approve):
    r1 = call("fs.write", {"path": "a.txt", "content": "x"})
    pid = r1["data"]["plan_id"]
    assert call("fs.write", {"path": "a.txt", "content": "x", "commit": True, "plan_id": pid})["ok"]
    r3 = call("fs.write", {"path": "a.txt", "content": "x", "commit": True, "plan_id": pid})
    assert not r3["ok"] and r3["error"]["code"] == "PLAN_CONSUMED"


def test_external_change_is_plan_mismatch(ws, auto_approve):
    (ws / "a.txt").write_text("orig\n")
    r1 = call("fs.write", {"path": "a.txt", "content": "new\n"})
    (ws / "a.txt").write_text("changed\n")
    r2 = call("fs.write", {"path": "a.txt", "content": "new\n", "commit": True, "plan_id": r1["data"]["plan_id"]})
    assert not r2["ok"] and r2["error"]["code"] == "PLAN_MISMATCH"


def test_expired_plan_rejected(ws, auto_approve):
    r1 = call("fs.write", {"path": "a.txt", "content": "x"})
    p = ws / ".audit" / "approvals" / f"{r1['data']['plan_id']}.json"
    rec = json.loads(p.read_text()); rec["expires_epoch"] = 0; p.write_text(json.dumps(rec))
    r2 = call("fs.write", {"path": "a.txt", "content": "x", "commit": True, "plan_id": r1["data"]["plan_id"]})
    assert not r2["ok"] and r2["error"]["code"] == "PLAN_EXPIRED"


def test_overwrite_creates_backup(ws, auto_approve):
    (ws / "a.txt").write_text("old\n")
    r1 = call("fs.write", {"path": "a.txt", "content": "new\n"})
    r2 = call("fs.write", {"path": "a.txt", "content": "new\n", "commit": True, "plan_id": r1["data"]["plan_id"]})
    assert r2["ok"] and (ws / r2["data"]["backup"]).read_text() == "old\n"


def test_guards(ws):
    (ws / "a.txt").write_bytes(b"same\n")  # bytes: write_text would store "\r\n" on Windows
    assert call("fs.write", {"path": "a.txt", "content": "y", "mode": "create"})["error"]["code"] == "ALREADY_EXISTS"
    assert call("fs.write", {"path": "nope", "content": "y", "mode": "overwrite"})["error"]["code"] == "NOT_FOUND"
    assert call("fs.write", {"path": ".audit/x", "content": "x"})["error"]["code"] == "RESERVED_PATH"
    assert call("fs.write", {"path": "a", "content": "x\x00y"})["error"]["code"] == "BINARY_CONTENT"
    assert call("fs.write", {"path": "a", "content": "x" * 10, "max_bytes": 2})["error"]["code"] == "TOO_LARGE"
    assert call("fs.write", {"path": "a.txt", "content": "same\n"})["data"]["action"] == "noop"
