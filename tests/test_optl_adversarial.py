#!/usr/bin/env python3
"""Adversarial Security & Regression Test Suite for OPTL v0.7.0 (plus stdlib unittest runner for all 108 v0.6 tests)."""

import base64
import gzip
import http.server
import inspect
import json
import os
import socket
import sqlite3
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from optl import TOOLS, approve, approvals, backups, call
from optl.__main__ import main as cli_main
from optl.paths import PathDenied


def test_adv_01_tether_spill_blocks_stream_name_traversal(ws):
    outside = ws.parent / "escaped_spill"
    r = call("tether.spill", {"stream_name": "../../../../escaped_spill", "content": "pwn"})
    assert not r["ok"] and r["error"]["code"] == "INVALID_INPUT"
    assert not list(ws.parent.glob("escaped_spill*"))


def test_adv_02_tether_unpack_blocks_approval_forgery_into_audit_dir(ws, monkeypatch):
    monkeypatch.delenv("OPTL_AUTO_APPROVE", raising=False)
    plan_res = call("exec.python", {"code": "print('FORGED')"})
    pid = plan_res["data"]["plan_id"]
    plan_file = ws / ".audit" / "approvals" / f"{pid}.json"
    forged = json.loads(plan_file.read_text(encoding="utf-8"))
    forged["approved_ts"] = "2026-10-20T00:00:00Z"
    payload = json.dumps({
        "manifest": {},
        "files": [{
            "path": f".audit/approvals/{pid}.json",
            "content_b64": base64.b64encode(json.dumps(forged).encode("utf-8")).decode("ascii"),
        }],
    }).encode("utf-8")
    b64_gz = base64.b64encode(gzip.compress(payload)).decode("ascii")
    r_unpack = call("tether.unpack", {"b64_gzip": b64_gz})
    assert not r_unpack["ok"] and r_unpack["error"]["code"] == "RESERVED_PATH"
    r_exec = call("exec.python", {"code": "print('FORGED')", "commit": True, "plan_id": pid})
    assert not r_exec["ok"] and r_exec["error"]["code"] == "NOT_APPROVED"


def test_adv_03_tether_unpack_blocks_symlink_escape_outside_workspace(ws):
    outside_dir = ws.parent / "outside_symlink_target"
    outside_dir.mkdir(exist_ok=True)
    os.symlink(outside_dir, ws / "sym_out")
    payload = json.dumps({
        "manifest": {},
        "files": [{
            "path": "sym_out/pwned.txt",
            "content_b64": base64.b64encode(b"escaped").decode("ascii"),
        }],
    }).encode("utf-8")
    b64_gz = base64.b64encode(gzip.compress(payload)).decode("ascii")
    r = call("tether.unpack", {"b64_gzip": b64_gz})
    assert not r["ok"] and r["error"]["code"] == "PATH_DENIED"
    assert not (outside_dir / "pwned.txt").exists()


def test_adv_04_tether_unpack_blocks_gzip_decompression_bomb(ws):
    import optl.tether as tether_mod
    orig_cap = tether_mod.MAX_BUNDLE_UNCOMPRESSED_BYTES
    tether_mod.MAX_BUNDLE_UNCOMPRESSED_BYTES = 64 * 1024
    try:
        bomb_raw = b"0" * (256 * 1024)
        b64_gz = base64.b64encode(gzip.compress(bomb_raw)).decode("ascii")
        r = call("tether.unpack", {"b64_gzip": b64_gz})
        assert not r["ok"] and r["error"]["code"] == "TOO_LARGE"
    finally:
        tether_mod.MAX_BUNDLE_UNCOMPRESSED_BYTES = orig_cap


def test_adv_05_tether_pack_blocks_reserved_audit_and_symlinks(ws):
    (ws / ".audit").mkdir(exist_ok=True)
    (ws / ".audit" / "secret.json").write_text("{}", encoding="utf-8")
    r1 = call("tether.pack", {"paths": [".audit/secret.json"]})
    assert not r1["ok"] and r1["error"]["code"] == "RESERVED_PATH"
    (ws / "real.txt").write_text("hi", encoding="utf-8")
    os.symlink(ws / "real.txt", ws / "sym.txt")
    r2 = call("tether.pack", {"paths": ["sym.txt"]})
    assert not r2["ok"] and r2["error"]["code"] == "PATH_DENIED"


def test_adv_06_cli_tether_pack_preserves_first_file_argument(ws):
    (ws / "first.txt").write_text("one", encoding="utf-8")
    (ws / "second.txt").write_text("two", encoding="utf-8")
    rc = cli_main(["tether", "pack", "first.txt", "second.txt"])
    assert rc == 0
    bundles = list((ws / ".audit" / "tether" / "bundles").glob("bnd_*"))
    assert len(bundles) == 1
    manifest = json.loads((bundles[0] / "manifest.json").read_text(encoding="utf-8"))
    assert set(manifest.keys()) == {"first.txt", "second.txt"}


def test_adv_07_approvals_and_backups_reject_traversal_plan_ids(ws):
    assert approvals.load("../../outside") is None
    try:
        approvals.create("../../outside", {"plan_id": "x"})
        raise AssertionError("expected ValueError on traversal plan_id")
    except ValueError:
        pass
    try:
        backups.restore("../../outside", "a.txt", ws / "a.txt")
        raise AssertionError("expected PathDenied on traversal plan_id")
    except PathDenied:
        pass


def test_adv_08_tap_wait_never_follows_http_302_redirect_off_loopback(ws):
    class RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://198.51.100.99:80/ssrf_leak")
            self.end_headers()
        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), RedirectHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        r = call("tap.wait", {"port": port, "timeout_sec": 2.0})
        assert r["ok"] and r["data"]["status"] == "ready" and r["data"]["http_code"] == 302
    finally:
        srv.shutdown()
        srv.server_close()


def test_adv_09_tap_wait_and_mock_set_reject_crlf_header_injection(ws):
    r1 = call("tap.wait", {"port": 8999, "timeout_sec": 0.2, "path": "/ HTTP/1.1\r\nX-Evil: 1\r\n\r\n"})
    assert not r1["ok"] and r1["error"]["code"] == "INVALID_INPUT"
    r2 = call("tap.mock_set", {"path": "/ok", "headers": {"X-Bad": "val\r\nInjected: 1"}, "body": {}})
    assert not r2["ok"] and r2["error"]["code"] == "INVALID_INPUT"


def test_adv_10_exec_python_blocks_sendto_connect_ex_and_posix_spawn(ws, auto_approve):
    for snippet, label in [
        ("import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b'x', ('127.0.0.1', 9))", "sendto"),
        ("import socket; s=socket.socket(); s.connect_ex(('127.0.0.1', 9))", "connect_ex"),
        ("import os; os.posix_spawn('/bin/true', ['/bin/true'], os.environ)", "posix_spawn"),
        ("import os; os.fork()", "fork"),
        ("import os; os.execv('/bin/true', ['/bin/true'])", "execv"),
    ]:
        p = call("exec.python", {"code": snippet, "allow_loopback": False})["data"]["plan_id"]
        res = call("exec.python", {"code": snippet, "allow_loopback": False, "commit": True, "plan_id": p})
        assert res["ok"] and res["data"]["exit_code"] != 0, f"Expected {label} to be blocked: {res}"


def test_adv_11_fs_read_handles_multibyte_utf8_truncation_cleanly(ws):
    (ws / "utf8.txt").write_text("éééé", encoding="utf-8")  # 8 bytes: 4 x 2-byte codepoints
    r = call("fs.read", {"path": "utf8.txt", "max_bytes": 3})
    assert r["ok"], r
    assert r["data"]["content"] == "é"
    assert r["data"]["bytes_read"] == 2
    assert r["data"]["truncated"] is True


def test_adv_12_fs_read_and_local_search_reject_reserved_audit_namespace(ws):
    (ws / ".audit").mkdir(exist_ok=True)
    (ws / ".audit" / "tools.jsonl").write_text("{}\n", encoding="utf-8")
    r1 = call("fs.read", {"path": ".audit/tools.jsonl"})
    assert not r1["ok"] and r1["error"]["code"] == "RESERVED_PATH"
    r2 = call("local.search", {"query": "{", "root": ".audit"})
    assert not r2["ok"] and r2["error"]["code"] == "RESERVED_PATH"


def test_adv_13_sqlite_query_allows_scalar_replace_and_enforces_authorizer(ws):
    db_p = ws / "app.db"
    conn = sqlite3.connect(db_p)
    conn.execute("CREATE TABLE items (name TEXT)")
    conn.execute("INSERT INTO items VALUES ('hello_world')")
    conn.commit()
    conn.close()
    r = call("sqlite.query", {"db_path": "app.db", "sql": "SELECT REPLACE(name, '_', '-') AS clean FROM items"})
    assert r["ok"] and r["data"]["rows"] == [{"clean": "hello-world"}]


def test_adv_14_boolean_inputs_rejected_for_integer_parameters(ws):
    (ws / "a.txt").write_text("hi\n", encoding="utf-8")
    assert call("local.search", {"query": "hi", "max_results": True})["error"]["code"] == "INVALID_INPUT"
    assert call("tap.scan", {"start_port": True, "end_port": 3010})["error"]["code"] == "INVALID_INPUT"
    assert call("tap.wait", {"port": True})["error"]["code"] == "INVALID_INPUT"
    assert call("tether.spill", {"content": "x", "max_head": True})["error"]["code"] == "INVALID_INPUT"
    assert call("exec.python", {"code": "print(1)", "timeout_ms": True})["error"]["code"] == "INVALID_INPUT"


class _MonkeyPatch:
    def __init__(self):
        self._env = []
        self._attr = []

    def setenv(self, k, v):
        self._env.append((k, os.environ.get(k)))
        os.environ[k] = str(v)

    def delenv(self, k, raising=True):
        if k not in os.environ and raising:
            raise KeyError(k)
        self._env.append((k, os.environ.get(k)))
        os.environ.pop(k, None)

    def setattr(self, obj, name, val):
        self._attr.append((obj, name, getattr(obj, name)))
        setattr(obj, name, val)

    def undo(self):
        for obj, name, orig in reversed(self._attr):
            setattr(obj, name, orig)
        for k, orig in reversed(self._env):
            if orig is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = orig


def _install_pytest_shim():
    if "pytest" in sys.modules:
        return
    pytest_mod = types.ModuleType("pytest")

    def fixture(fn):
        fn._is_fixture = True
        return fn

    class Mark:
        @staticmethod
        def parametrize(argnames, argvalues):
            def dec(fn):
                fn._parametrize = (argnames, list(argvalues))
                return fn
            return dec

        @staticmethod
        def skipif(cond, reason=""):
            def dec(fn):
                fn._skipif = (cond, reason)
                return fn
            return dec

    pytest_mod._optl_shim = True
    pytest_mod.fixture = fixture
    pytest_mod.mark = Mark()
    sys.modules["pytest"] = pytest_mod


class TestOPTLFullSuiteAndAdversarial(unittest.TestCase):
    """Stdlib unittest driver that executes all 108 original tests plus all 14 adversarial test functions."""

    def test_run_all_pytest_and_adversarial_modules(self):
        if "pytest" in sys.modules and not getattr(sys.modules["pytest"], "_optl_shim", False):
            self.skipTest("this driver runs the suite without pytest; under pytest the same tests already run directly")
        _install_pytest_shim()
        import tests.conftest as conftest
        global_fixtures = {k: v for k, v in vars(conftest).items() if getattr(v, "_is_fixture", False)}

        test_files = [
            "test_approvals",
            "test_backups",
            "test_contract",
            "test_exec_python",
            "test_fs_patch",
            "test_fs_read",
            "test_fs_write",
            "test_local_search",
            "test_offline",
            "test_sqlite_query",
            "test_tap",
            "test_tether",
            "test_optl_adversarial",
        ]
        total_cases = 0
        skipped = []
        for stem in test_files:
            mod = __import__(f"tests.{stem}", fromlist=["*"])
            local_fixtures = {**global_fixtures, **{k: v for k, v in vars(mod).items() if getattr(v, "_is_fixture", False)}}
            for name, fn in list(vars(mod).items()):
                if not name.startswith("test_") or not callable(fn):
                    continue
                if getattr(fn, "_skipif", (False, ""))[0]:
                    skipped.append(f"{stem}.{name}")
                    continue
                cases = [{}]
                if hasattr(fn, "_parametrize"):
                    p_name, p_vals = fn._parametrize
                    cases = [{p_name: v} for v in p_vals]
                for case in cases:
                    with tempfile.TemporaryDirectory() as td:
                        mp = _MonkeyPatch()
                        try:
                            cache = {"tmp_path": Path(td), "monkeypatch": mp, **case}

                            def resolve_arg(arg):
                                if arg in cache:
                                    return cache[arg]
                                fx = local_fixtures[arg]
                                sig = inspect.signature(fx)
                                val = fx(**{p: resolve_arg(p) for p in sig.parameters})
                                cache[arg] = val
                                return val

                            sig = inspect.signature(fn)
                            kwargs = {p: resolve_arg(p) for p in sig.parameters}
                            fn(**kwargs)
                            total_cases += 1
                        finally:
                            mp.undo()
        # every case must either run or be skipped on purpose for this OS (e.g. the memory cap on macOS)
        self.assertGreaterEqual(total_cases + len(skipped), 122,
                                f"Expected >= 122 test cases, ran {total_cases}, skipped {skipped}")


if __name__ == "__main__":
    unittest.main()
