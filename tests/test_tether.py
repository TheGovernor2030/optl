import os

from optl import call


def test_spill_returns_head_tail(ws):
    r = call("tether.spill", {"stream_name": "build", "content": "\n".join(f"line {i}" for i in range(100))})
    assert r["ok"]
    d = r["data"]
    assert d["total_lines"] == 100 and d["omitted_lines"] == 60
    assert "OMITTED" in d["context_safe_view"] and "line 0" in d["context_safe_view"] and "line 99" in d["context_safe_view"]
    assert (ws / ".audit" / "tether" / "streams" / f"{d['stream_id']}.log").exists()


def test_spill_short_content_no_marker(ws):
    r = call("tether.spill", {"stream_name": "x", "content": "a\nb\nc"})
    assert r["ok"] and r["data"]["omitted_lines"] == 0 and "OMITTED" not in r["data"]["context_safe_view"]


def test_slice_roundtrip_and_guards(ws):
    r1 = call("tether.spill", {"stream_name": "n", "content": "\n".join(str(i) for i in range(50))})
    r2 = call("tether.slice", {"stream_id": r1["data"]["stream_id"], "start_line": 10, "end_line": 12})
    assert r2["ok"] and r2["data"]["content"] == "9\n10\n11"
    assert call("tether.slice", {"stream_id": "nope_xyz", "start_line": 1, "end_line": 5})["error"]["code"] == "STREAM_NOT_FOUND"
    assert call("tether.slice", {"stream_id": "../../etc/passwd", "start_line": 1, "end_line": 5})["error"]["code"] == "INVALID_INPUT"
    assert call("tether.slice", {"stream_id": r1["data"]["stream_id"], "start_line": 1, "end_line": 6000})["error"]["code"] == "TOO_LARGE"


def test_pack_inline_and_roundtrip(ws):
    (ws / "src").mkdir(); (ws / "src" / "a.py").write_text("hello\n"); (ws / "b.py").write_text("print(2)\n")
    r = call("tether.pack", {"paths": ["src/a.py", "b.py"]})
    assert r["ok"] and "payload_b64_gzip" not in r["data"]
    assert (ws / ".audit" / "tether" / "bundles" / r["data"]["bundle_id"] / "bundle.json.gz").exists()
    (ws / "src" / "a.py").unlink()
    assert call("tether.unpack", {"bundle_id": r["data"]["bundle_id"], "target_dir": "."})["ok"]
    assert (ws / "src" / "a.py").read_text() == "hello\n"
    ri = call("tether.pack", {"paths": ["b.py"], "inline": True})
    assert ri["ok"] and "payload_b64_gzip" in ri["data"]


def test_pack_guards(ws):
    assert call("tether.pack", {"paths": ["../etc/passwd"]})["error"]["code"] == "PATH_DENIED"
    (ws / "big.txt").write_text(os.urandom(100_000).hex())
    assert call("tether.pack", {"paths": ["big.txt"], "inline": True})["error"]["code"] == "TOO_LARGE"


def test_vitals(ws):
    r = call("tether.vitals", {})
    assert r["ok"] and isinstance(r["data"]["pid"], int) and "cpu_count" in r["data"]
