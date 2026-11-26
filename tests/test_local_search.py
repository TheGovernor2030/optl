import time

from optl import call
from optl.tools.local_search import _deadline_expired


def test_finds_literal_matches(ws):
    (ws / "a.txt").write_text("alpha\nbeta\nALPHA again\n")
    r = call("local.search", {"query": "alpha"})
    assert r["ok"]
    lines = [(x["path"], x["line_no"]) for x in r["data"]["results"]]
    assert ("a.txt", 1) in lines
    assert ("a.txt", 3) in lines


def test_case_sensitive(ws):
    (ws / "a.txt").write_text("alpha\nALPHA\n")
    r = call("local.search", {"query": "alpha", "case_sensitive": True})
    assert [x["line_no"] for x in r["data"]["results"]] == [1]


def test_max_results(ws):
    (ws / "a.txt").write_text("\n".join(["hit"] * 10))
    r = call("local.search", {"query": "hit", "max_results": 3})
    assert len(r["data"]["results"]) == 3
    assert r["data"]["truncated"] is True


def test_ignores_default_dirs(ws):
    (ws / "keep.txt").write_text("hit\n")
    for d in (".git", "__pycache__", ".audit"):
        (ws / d).mkdir()
        (ws / d / "no.txt").write_text("hit\n")
    r = call("local.search", {"query": "hit"})
    paths = {x["path"] for x in r["data"]["results"]}
    assert paths == {"keep.txt"}


def test_skips_binary_and_oversize(ws):
    (ws / "bin.dat").write_bytes(b"hit\x00")
    (ws / "big.txt").write_text("hit\n" * 5000)
    (ws / "ok.txt").write_text("hit\n")
    r = call("local.search", {"query": "hit", "max_file_bytes": 100})
    paths = {x["path"] for x in r["data"]["results"]}
    assert "bin.dat" not in paths
    assert "big.txt" not in paths
    assert "ok.txt" in paths


def test_root_escape_denied(ws):
    r = call("local.search", {"query": "x", "root": "../"})
    assert not r["ok"]
    assert r["error"]["code"] == "PATH_DENIED"


def test_missing_root(ws):
    r = call("local.search", {"query": "x", "root": "nope"})
    assert not r["ok"]
    assert r["error"]["code"] == "NOT_FOUND"


def test_deadline_helper():
    assert _deadline_expired(time.monotonic() - 1) is True
    assert _deadline_expired(time.monotonic() + 5) is False
