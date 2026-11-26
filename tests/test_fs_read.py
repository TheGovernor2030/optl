import os

import pytest

from optl import call


def test_reads_text(ws):
    (ws / "a.txt").write_text("hello world")
    r = call("fs.read", {"path": "a.txt"})
    assert r["ok"]
    assert r["data"]["content"] == "hello world"
    assert r["data"]["bytes_read"] == 11
    assert r["data"]["truncated"] is False
    assert len(r["data"]["sha256"]) == 64


def test_truncates(ws):
    (ws / "a.txt").write_text("abcdef")
    r = call("fs.read", {"path": "a.txt", "max_bytes": 3})
    assert r["ok"]
    assert r["data"]["content"] == "abc"
    assert r["data"]["bytes_read"] == 3
    assert r["data"]["truncated"] is True


def test_dotdot_escape_denied(ws):
    r = call("fs.read", {"path": "../etc/passwd"})
    assert not r["ok"]
    assert r["error"]["code"] == "PATH_DENIED"


def test_absolute_escape_denied(ws):
    r = call("fs.read", {"path": "/etc/passwd"})
    assert not r["ok"]
    assert r["error"]["code"] == "PATH_DENIED"


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="no symlinks")
def test_symlink_escape_denied(ws):
    target = ws.parent / "outside.txt"
    target.write_text("secret")
    os.symlink(target, ws / "link")
    r = call("fs.read", {"path": "link"})
    assert not r["ok"]
    assert r["error"]["code"] == "PATH_DENIED"


def test_directory_rejected(ws):
    (ws / "d").mkdir()
    r = call("fs.read", {"path": "d"})
    assert not r["ok"]
    assert r["error"]["code"] == "IS_DIRECTORY"


def test_binary_rejected(ws):
    (ws / "b.bin").write_bytes(b"\x00\x01\x02")
    r = call("fs.read", {"path": "b.bin"})
    assert not r["ok"]
    assert r["error"]["code"] == "BINARY_FILE"


def test_invalid_utf8_rejected(ws):
    (ws / "u.txt").write_bytes(b"\xff\xfe")
    r = call("fs.read", {"path": "u.txt"})
    assert not r["ok"]
    assert r["error"]["code"] == "INVALID_UTF8"


def test_missing_returns_not_found(ws):
    r = call("fs.read", {"path": "nope.txt"})
    assert not r["ok"]
    assert r["error"]["code"] == "NOT_FOUND"
