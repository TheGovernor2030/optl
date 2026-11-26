import http.client
import json
import os
import socket
import time
from pathlib import Path

from .contract import ToolError
from .paths import strict_int, strict_number, workspace_root

MAX_SCAN_PORTS = 200
DEFAULT_SCAN_TIMEOUT = 0.01
_LOOPBACK_HEX_V4 = {"0100007F", "00000000"}
_LOOPBACK_HEX_V6 = {
    "00000000000000000000000001000000",
    "00000000000000000000000000000000",
    "0000000000000000FFFF00000100007F",
}


def _tap_dir():
    d = workspace_root() / ".audit" / "tap"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _mocks_path():
    return _tap_dir() / "mocks.json"


def _captured_path():
    return _tap_dir() / "captured.jsonl"


def _read_mocks():
    p = _mocks_path()
    if not p.exists():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _write_mocks(m):
    p = _mocks_path()
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(m, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)


def _proc_net_listeners():
    out = set()
    for fname, allowed_ips in (
        ("/proc/net/tcp", _LOOPBACK_HEX_V4),
        ("/proc/net/tcp6", _LOOPBACK_HEX_V6),
    ):
        try:
            lines = Path(fname).read_text().splitlines()[1:]
        except Exception:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 4 or parts[3] != "0A":
                continue
            try:
                ip_hex, port_hex = parts[1].split(":")
                if ip_hex.upper() in allowed_ips:
                    out.add(int(port_hex, 16))
            except Exception:
                pass
    return out


def _socket_scan(start, end, timeout):
    out = set()
    for port in range(start, end + 1):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                out.add(port)
        finally:
            s.close()
    return out


def scan(d):
    if not isinstance(d, dict):
        raise ToolError("INVALID_INPUT", "input must be an object")
    try:
        start = strict_int(d.get("start_port", 3000), "start_port")
        end = strict_int(d.get("end_port", 9000), "end_port")
    except ValueError:
        raise ToolError("INVALID_INPUT", "ports must be integers")
    if start < 1 or end > 65535 or start > end:
        raise ToolError("INVALID_INPUT", "invalid port range")
    if end - start + 1 > MAX_SCAN_PORTS:
        raise ToolError("TOO_LARGE", f"range exceeds {MAX_SCAN_PORTS} ports")
    fast = {p for p in _proc_net_listeners() if start <= p <= end}
    if fast:
        return {"ports": sorted(fast), "source": "proc"}, False
    return {"ports": sorted(_socket_scan(start, end, DEFAULT_SCAN_TIMEOUT)), "source": "connect"}, False


def wait(d):
    if not isinstance(d, dict):
        raise ToolError("INVALID_INPUT", "input must be an object")
    try:
        port = strict_int(d.get("port"), "port")
        timeout = strict_number(d.get("timeout_sec", 10.0), "timeout_sec")
    except ValueError:
        raise ToolError("INVALID_INPUT", "port/timeout_sec must be numeric")
    if not 1 <= port <= 65535:
        raise ToolError("INVALID_INPUT", "port out of range")
    timeout = max(0.1, min(timeout, 60.0))
    path = d.get("path", "/") or "/"
    if not isinstance(path, str) or not path.startswith("/"):
        raise ToolError("INVALID_INPUT", "path must start with /")
    if any(ord(c) <= 32 or ord(c) == 127 for c in path):
        raise ToolError("INVALID_INPUT", "path contains invalid control or whitespace characters")
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        conn = None
        try:
            # Use HTTPConnection directly on 127.0.0.1 so HTTP 3xx redirects are NEVER followed off-loopback
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1.0)
            conn.request("GET", path, headers={"User-Agent": "OPTL-tap", "Connection": "close"})
            resp = conn.getresponse()
            resp.read(1024)
            return {
                "status": "ready",
                "port": port,
                "http_code": resp.status,
                "ready_in_sec": round(time.monotonic() - t0, 3),
            }, False
        except (OSError, http.client.HTTPException, ConnectionRefusedError, socket.timeout):
            time.sleep(0.1)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    return {"status": "timeout", "port": port, "waited_sec": timeout}, False


def mock_set(d):
    if not isinstance(d, dict):
        raise ToolError("INVALID_INPUT", "input must be an object")
    path = d.get("path")
    if not isinstance(path, str) or not path.startswith("/") or any(ord(c) <= 32 or ord(c) == 127 for c in path):
        raise ToolError("INVALID_INPUT", "path must start with / and contain no control/whitespace characters")
    try:
        status = strict_int(d.get("status", 200), "status")
    except ValueError:
        raise ToolError("INVALID_INPUT", "status must be an integer")
    if not 100 <= status <= 599:
        raise ToolError("INVALID_INPUT", "status out of range")
    headers = d.get("headers") or {"Content-Type": "application/json"}
    if not isinstance(headers, dict):
        raise ToolError("INVALID_INPUT", "headers must be an object")
    for k, v in headers.items():
        if not isinstance(k, str) or not isinstance(v, str) or "\r" in k or "\n" in k or "\r" in v or "\n" in v:
            raise ToolError("INVALID_INPUT", "header keys and values must be single-line strings")
    m = _read_mocks()
    m[path] = {"status": status, "headers": headers, "body": d.get("body", {})}
    _write_mocks(m)
    return {"path": path, "status": status, "total_mocks": len(m)}, False


def mock_get(d):
    if not isinstance(d, dict):
        raise ToolError("INVALID_INPUT", "input must be an object")
    path = d.get("path")
    if not isinstance(path, str) or not path:
        raise ToolError("INVALID_INPUT", "path required")
    m = _read_mocks()
    if path not in m:
        raise ToolError("NOT_FOUND", f"no mock for {path}")
    return {"path": path, "rule": m[path]}, False


def mock_clear(d):
    _write_mocks({})
    try:
        _captured_path().unlink()
    except FileNotFoundError:
        pass
    return {"cleared": True}, False


def capture_list(d):
    if not isinstance(d, dict):
        raise ToolError("INVALID_INPUT", "input must be an object")
    try:
        limit = strict_int(d.get("limit", 5), "limit")
    except ValueError:
        raise ToolError("INVALID_INPUT", "limit must be an integer")
    limit = max(1, min(limit, 200))
    p = _captured_path()
    if not p.exists():
        return {"entries": [], "total": 0}, False
    lines = p.read_text(encoding="utf-8").splitlines()
    entries = []
    for line in lines[-limit:]:
        try:
            entries.append(json.loads(line))
        except Exception:
            pass
    return {"entries": entries, "total": len(lines)}, False
