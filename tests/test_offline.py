import socket

import pytest

from optl import call


@pytest.fixture
def no_network(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)


def test_tools_run_with_socket_blocked(ws, no_network):
    (ws / "a.txt").write_text("hit\n")
    import sqlite3
    conn = sqlite3.connect(ws / "t.db")
    conn.execute("CREATE TABLE t (a INTEGER)")
    conn.execute("INSERT INTO t VALUES (1)")
    conn.commit()
    conn.close()
    r1 = call("fs.read", {"path": "a.txt"})
    r2 = call("local.search", {"query": "hit"})
    r3 = call("sqlite.query", {"db_path": "t.db", "sql": "SELECT a FROM t"})
    assert r1["ok"] and r2["ok"] and r3["ok"]


def test_write_and_patch_with_socket_blocked(ws, no_network, monkeypatch):
    monkeypatch.setenv("OPTL_AUTO_APPROVE", "1")
    r1 = call("fs.write", {"path": "b.txt", "content": "new\n"})
    assert r1["ok"]
    r2 = call("fs.write", {"path": "b.txt", "content": "new\n", "commit": True, "plan_id": r1["data"]["plan_id"]})
    assert r2["ok"]
    edits = [{"old": "new", "new": "patched"}]
    r3 = call("fs.patch", {"path": "b.txt", "edits": edits})
    r4 = call("fs.patch", {"path": "b.txt", "edits": edits, "commit": True, "plan_id": r3["data"]["plan_id"]})
    assert r3["ok"] and r4["ok"]
    assert (ws / "b.txt").read_text() == "patched\n"


def test_exec_with_socket_blocked(ws, no_network, monkeypatch):
    monkeypatch.setenv("OPTL_AUTO_APPROVE", "1")
    r1 = call("exec.python", {"code": "print(1+1)"})
    assert r1["ok"]
    r2 = call("exec.python", {"code": "print(1+1)", "commit": True, "plan_id": r1["data"]["plan_id"]})
    assert r2["ok"]
    assert r2["data"]["stdout"] == "2\n"


def test_all_non_tap_tools_declare_network_none():
    import json
    from pathlib import Path
    repo = Path(__file__).resolve().parent.parent
    for p in (repo / "manifests").glob("*.json"):
        m = json.loads(p.read_text())
        net = m["permissions"]["network"]
        if net == "loopback":
            assert m["name"].startswith("tap.") or m["name"] == "exec.python"


def test_exec_egress_blocked_when_opted_in(ws, monkeypatch):
    monkeypatch.setenv("OPTL_AUTO_APPROVE", "1")
    code = 'import socket\ns = socket.socket()\ns.connect(("1.1.1.1", 80))\n'
    r1 = call("exec.python", {"code": code, "allow_loopback": True})
    r2 = call("exec.python", {"code": code, "allow_loopback": True, "commit": True, "plan_id": r1["data"]["plan_id"]})
    assert r2["ok"] and r2["data"]["exit_code"] != 0
    assert "egress blocked" in r2["data"]["stderr"]
