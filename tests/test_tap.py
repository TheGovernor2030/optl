import socket
import threading

from optl import call


def _free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


def test_scan_finds_listener(ws):
    port = _free_port(); srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(("127.0.0.1", port)); srv.listen(1)
    try:
        r = call("tap.scan", {"start_port": port, "end_port": port})
        assert r["ok"] and port in r["data"]["ports"]
    finally: srv.close()


def test_scan_range_cap(ws):
    r = call("tap.scan", {"start_port": 1, "end_port": 60000})
    assert not r["ok"] and r["error"]["code"] == "TOO_LARGE"


def test_wait_times_out(ws):
    r = call("tap.wait", {"port": _free_port(), "timeout_sec": 0.5})
    assert r["ok"] and r["data"]["status"] == "timeout"


def test_wait_ready(ws):
    from http.server import BaseHTTPRequestHandler, HTTPServer
    class H(BaseHTTPRequestHandler):
        def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
        def log_message(self, *a): pass
    port = _free_port(); srv = HTTPServer(("127.0.0.1", port), H); t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
    try:
        r = call("tap.wait", {"port": port, "timeout_sec": 3.0})
        assert r["ok"] and r["data"]["status"] == "ready"
    finally: srv.shutdown(); srv.server_close()


def test_mock_set_get_clear(ws):
    assert call("tap.mock_set", {"path": "/v1/charges", "body": {"id": "ch_123"}, "status": 200})["ok"]
    r = call("tap.mock_get", {"path": "/v1/charges"})
    assert r["ok"] and r["data"]["rule"]["body"] == {"id": "ch_123"}
    assert call("tap.mock_clear", {})["ok"]
    r = call("tap.mock_get", {"path": "/v1/charges"})
    assert not r["ok"] and r["error"]["code"] == "NOT_FOUND"


def test_mock_and_capture_guards(ws):
    r = call("tap.mock_set", {"path": "no-leading-slash", "body": {}})
    assert not r["ok"] and r["error"]["code"] == "INVALID_INPUT"
    r = call("tap.capture_list", {})
    assert r["ok"] and r["data"]["total"] == 0
