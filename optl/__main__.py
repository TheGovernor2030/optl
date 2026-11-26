import argparse
import json
import sys

from . import TOOLS, approve, call
from . import approvals, backups
from .paths import PathDenied, resolve_in_workspace


def _print_plan(rec):
    print(f"plan_id:  {rec['plan_id']}")
    print(f"tool:     {rec['tool']} {rec['version']}")
    print(f"target:   {rec['target']}")
    print(f"action:   {rec['action']}")
    print(f"bytes:    {rec['bytes']}")
    print(f"new_sha:  {rec['new_sha256']}")
    print(f"old_sha:  {rec.get('old_sha256') or '-'}")
    print(f"created:  {rec['created_ts']}")
    print(f"expires:  {rec['expires_ts']}")
    print(f"approved: {rec.get('approved_ts') or '-'}")
    print(f"consumed: {rec.get('consumed_ts') or '-'}")


def cmd_list(_a):
    for name in sorted(TOOLS):
        print(f"{name}\t{TOOLS[name].VERSION}")
    return 0


def cmd_show(a):
    rec = approvals.load(a.plan_id)
    if rec is None:
        print(f"no plan {a.plan_id}", file=sys.stderr)
        return 1
    _print_plan(rec)
    return 0


def cmd_approve(a):
    rec = approvals.load(a.plan_id)
    if rec is None:
        print(f"no plan {a.plan_id}", file=sys.stderr)
        return 1
    _print_plan(rec)
    if sys.stdin.isatty():
        ans = input("Approve this plan? type 'yes' to confirm: ").strip()
        if ans != "yes":
            print("not approved", file=sys.stderr)
            return 1
    elif not a.force:
        print("stdin is not a TTY; pass --force to approve non-interactively", file=sys.stderr)
        return 1
    try:
        approve(a.plan_id)
    except (KeyError, ValueError) as e:
        print(str(e), file=sys.stderr)
        return 1
    print("approved")
    return 0


def cmd_restore(a):
    rec = approvals.load(a.plan_id)
    if rec is None:
        print(f"no plan {a.plan_id}", file=sys.stderr)
        return 1
    try:
        target = resolve_in_workspace(rec["target"])
        backups.restore(a.plan_id, rec["target"], target)
    except (PathDenied, FileNotFoundError) as e:
        print(f"restore failed: {e}", file=sys.stderr)
        return 1
    print(f"restored {rec['target']} from plan {a.plan_id}")
    return 0


def _tool_json(result):
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


def _tether_cli(a):
    try:
        if a.action == "spill":
            name = a.args[0] if a.args and a.args[0] != "-" else "stream"
            if len(a.args) < 2 or a.args[1] == "-":
                content = sys.stdin.read()
            else:
                src = resolve_in_workspace(a.args[1])
                content = src.read_text(encoding="utf-8", errors="replace")
            return _tool_json(call("tether.spill", {"stream_name": name, "content": content}))
        if a.action == "slice":
            return _tool_json(call("tether.slice", {"stream_id": a.args[0], "start_line": int(a.args[1]), "end_line": int(a.args[2])}))
        if a.action == "vitals":
            return _tool_json(call("tether.vitals", {}))
        if a.action == "pack":
            inline = False
            pack_args = list(a.args)
            if "--inline" in pack_args:
                inline = True
                pack_args.remove("--inline")
            return _tool_json(call("tether.pack", {"paths": pack_args, "inline": inline}))
        if a.action == "unpack":
            target = a.args[1] if len(a.args) > 1 else "."
            key = "b64_gzip" if a.args and a.args[0].startswith("H4sI") else "bundle_id"
            return _tool_json(call("tether.unpack", {key: a.args[0], "target_dir": target}))
    except (IndexError, ValueError, OSError, PathDenied):
        print("usage error; see help", file=sys.stderr)
        return 2
    return 2


def _tap_cli(a):
    try:
        if a.action == "scan":
            return _tool_json(call("tap.scan", {"start_port": int(a.args[0]) if a.args else 3000, "end_port": int(a.args[1]) if len(a.args) > 1 else 9000}))
        if a.action == "wait":
            return _tool_json(call("tap.wait", {"port": int(a.args[0]), "timeout_sec": float(a.args[1]) if len(a.args) > 1 else 10.0, "path": a.args[2] if len(a.args) > 2 else "/"}))
        if a.action == "mock":
            path = a.args[0]
            try:
                body = json.loads(a.args[1])
            except Exception:
                body = a.args[1]
            return _tool_json(call("tap.mock_set", {"path": path, "body": body, "status": int(a.args[2]) if len(a.args) > 2 else 200}))
        if a.action == "mock-get":
            return _tool_json(call("tap.mock_get", {"path": a.args[0]}))
        if a.action in ("mock-clear", "reset"):
            return _tool_json(call("tap.mock_clear", {}))
        if a.action == "captured":
            return _tool_json(call("tap.capture_list", {"limit": int(a.args[0]) if a.args else 5}))
        if a.action == "serve":
            import subprocess
            port = int(a.args[0]) if a.args else 8999
            print(f"[optl] starting tap server on 127.0.0.1:{port}...", file=sys.stderr)
            return subprocess.call([sys.executable, "-m", "optl.tap_server", "--port", str(port)])
    except (IndexError, ValueError):
        print("usage error; see help", file=sys.stderr)
        return 2
    return 2


def main(argv=None):
    p = argparse.ArgumentParser(prog="optl")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("call", help="call a tool with a JSON input")
    c.add_argument("tool", choices=sorted(TOOLS))
    c.add_argument("input", nargs="?", default="{}")
    sub.add_parser("list", help="list registered tools")
    s = sub.add_parser("show", help="show an approval plan")
    s.add_argument("plan_id")
    ap = sub.add_parser("approve", help="approve an approval plan")
    ap.add_argument("plan_id")
    ap.add_argument("--force", action="store_true", help="approve without a TTY prompt")
    r = sub.add_parser("restore", help="restore a file from a plan's backup")
    r.add_argument("plan_id")
    th = sub.add_parser("tether", help="Tether stream and bundle operations")
    th.add_argument("action", choices=["spill", "slice", "vitals", "pack", "unpack"])
    th.add_argument("args", nargs=argparse.REMAINDER)
    tp = sub.add_parser("tap", help="Tap loopback and mock operations")
    tp.add_argument("action", choices=["scan", "wait", "mock", "mock-get", "mock-clear", "captured", "reset", "serve"])
    tp.add_argument("args", nargs=argparse.REMAINDER)
    a = p.parse_args(argv)
    if a.cmd == "list":
        return cmd_list(a)
    if a.cmd == "show":
        return cmd_show(a)
    if a.cmd == "approve":
        return cmd_approve(a)
    if a.cmd == "restore":
        return cmd_restore(a)
    if a.cmd == "tether":
        return _tether_cli(a)
    if a.cmd == "tap":
        return _tap_cli(a)
    try:
        data = json.loads(a.input)
    except json.JSONDecodeError as e:
        print(json.dumps({"ok": False, "error": {"code": "INVALID_INPUT", "message": str(e)}}))
        return 2
    print(json.dumps(call(a.tool, data), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
