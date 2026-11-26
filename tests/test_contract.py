import json
from pathlib import Path

import pytest

from optl import TOOLS, call, validate_manifest

REPO = Path(__file__).resolve().parent.parent


def test_registry_paths_exist():
    reg = json.loads((REPO / "registry.json").read_text())
    assert reg["runtime"]["network"] == "loopback-scoped"
    for rel in reg["tools"]:
        assert (REPO / rel).exists(), rel


@pytest.mark.parametrize("manifest_name", ["fs.read.json", "local.search.json", "sqlite.query.json", "fs.write.json", "fs.patch.json", "exec.python.json", "tether.spill.json", "tether.slice.json", "tether.pack.json", "tether.unpack.json", "tether.vitals.json", "tap.scan.json", "tap.wait.json", "tap.mock_set.json", "tap.mock_get.json", "tap.mock_clear.json", "tap.capture_list.json"])
def test_manifest_validates(manifest_name):
    m = json.loads((REPO / "manifests" / manifest_name).read_text())
    validate_manifest(m)
    assert m["name"] in TOOLS


def test_success_envelope(ws):
    (ws / "a.txt").write_text("hello")
    r = call("fs.read", {"path": "a.txt"})
    assert r["ok"] is True
    assert set(r["meta"]) >= {"tool", "version", "duration_ms", "truncated"}
    assert r["data"]["content"] == "hello"


def test_error_envelope(ws):
    r = call("fs.read", {"path": "nope.txt"})
    assert r["ok"] is False
    assert r["error"]["code"] == "NOT_FOUND"
    assert r["meta"]["tool"] == "fs.read"


def test_unknown_tool():
    r = call("nope.nope", {})
    assert r["ok"] is False
    assert r["error"]["code"] == "UNKNOWN_TOOL"


def test_audit_written(ws):
    (ws / "a.txt").write_text("x")
    call("fs.read", {"path": "a.txt"})
    call("fs.read", {"path": "missing.txt"})
    log = ws / ".audit" / "tools.jsonl"
    assert log.exists()
    lines = [json.loads(l) for l in log.read_text().splitlines()]
    assert len(lines) == 2
    assert lines[0]["ok"] is True
    assert lines[1]["ok"] is False
    assert lines[1]["error_code"] == "NOT_FOUND"
