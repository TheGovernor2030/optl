import json

from optl import call


def test_basic_patch(ws, auto_approve):
    (ws / "a.txt").write_text("hello world\n")
    edits = [{"old": "world", "new": "there"}]
    r1 = call("fs.patch", {"path": "a.txt", "edits": edits})
    r2 = call("fs.patch", {"path": "a.txt", "edits": edits, "commit": True, "plan_id": r1["data"]["plan_id"]})
    assert r1["ok"] and r1["data"]["diff"] and r2["ok"]
    assert (ws / "a.txt").read_text() == "hello there\n"


def test_multiple_edits(ws, auto_approve):
    (ws / "a.txt").write_text("a b a\n")
    edits = [{"old": "a", "new": "x", "count": 2}, {"old": "b", "new": "y"}]
    r = call("fs.patch", {"path": "a.txt", "edits": edits})
    assert call("fs.patch", {"path": "a.txt", "edits": edits, "commit": True, "plan_id": r["data"]["plan_id"]})["ok"]
    assert (ws / "a.txt").read_text() == "x y x\n"


def test_patch_guards(ws):
    (ws / "a.txt").write_text("one two\n")
    assert call("fs.patch", {"path": "a.txt", "edits": [{"old": "zzz", "new": "x"}]})["error"]["code"] == "EDIT_MISMATCH"
    assert call("fs.patch", {"path": "a.txt", "edits": [{"old": "", "new": "x"}]})["error"]["code"] == "INVALID_INPUT"
    assert call("fs.patch", {"path": "a.txt", "edits": [{"old": "one", "new": "yo"}], "expected_sha256": "0" * 64})["error"]["code"] == "BASE_MISMATCH"
    assert call("fs.patch", {"path": "nope", "edits": [{"old": "x", "new": "y"}]})["error"]["code"] == "NOT_FOUND"
    assert call("fs.patch", {"path": "../x", "edits": [{"old": "a", "new": "b"}]})["error"]["code"] == "PATH_DENIED"
    assert call("fs.patch", {"path": ".audit/x", "edits": [{"old": "a", "new": "b"}]})["error"]["code"] == "RESERVED_PATH"


def test_patch_noop(ws):
    (ws / "a.txt").write_text("hi\n")
    r = call("fs.patch", {"path": "a.txt", "edits": [{"old": "hi", "new": "hi"}]})
    assert r["ok"] and r["data"]["action"] == "noop" and r["data"]["plan_id"] is None
