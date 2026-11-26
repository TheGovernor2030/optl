"""Standalone loopback mock HTTP server; not an OPTL request/response tool."""
import argparse
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

MAX_BODY_BYTES = 1_000_000


def _tap_dir():
    from .paths import workspace_root
    d = workspace_root() / ".audit" / "tap"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _read_mocks():
    try:
        return json.loads((_tap_dir() / "mocks.json").read_text(encoding="utf-8"))
    except Exception:
        return {}


def _append_captured(entry):
    with open(_tap_dir() / "captured.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")


class Handler(BaseHTTPRequestHandler):
    def _body(self):
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return b"", None
        try:
            n = int(raw_len)
        except ValueError:
            return None, (400, "Invalid Content-Length")
        if n < 0:
            return None, (400, "Negative Content-Length")
        if n > MAX_BODY_BYTES:
            return None, (413, "Payload Too Large")
        return self.rfile.read(n), None

    def _handle(self):
        try:
            body, err_resp = self._body()
            if err_resp is not None:
                code, msg = err_resp
                self.send_response(code)
                self.end_headers()
                self.wfile.write(msg.encode("utf-8"))
                return
            _append_captured({
                "ts": time.time(),
                "method": self.command,
                "path": self.path,
                "headers": dict(self.headers),
                "body": body.decode("utf-8", errors="replace"),
            })
            rule = _read_mocks().get(self.path) or {
                "status": 200,
                "headers": {"Content-Type": "application/json"},
                "body": {"message": "default", "path": self.path},
            }
            self.send_response(rule.get("status", 200))
            for k, v in rule.get("headers", {}).items():
                if "\r" not in str(k) and "\n" not in str(k) and "\r" not in str(v) and "\n" not in str(v):
                    self.send_header(str(k), str(v))
            self.end_headers()
            b = rule.get("body", {})
            self.wfile.write(json.dumps(b).encode("utf-8") if not isinstance(b, str) else b.encode("utf-8"))
        except (BrokenPipeError, ConnectionResetError):
            pass

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _handle

    def log_message(self, *a):
        pass


def main(argv=None):
    p = argparse.ArgumentParser(prog="optl-tap-server")
    p.add_argument("--port", type=int, default=8999)
    a = p.parse_args(argv)
    if os.environ.get("OPTL_EGRESS_BLOCK") == "1":
        print("refusing to start with OPTL_EGRESS_BLOCK=1", file=sys.stderr)
        return 1
    srv = HTTPServer(("127.0.0.1", a.port), Handler)
    print(f"optl-tap-server on 127.0.0.1:{a.port}", file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
