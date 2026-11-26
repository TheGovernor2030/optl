---
name: optl-adversarial-hardening
description: Harden local offline tool layers against path traversal, approval forgery, symlink escapes, decompression bombs, loopback redirect SSRF, and Python sandbox bypasses.
---

# OPTL Adversarial Hardening Skill

1. **Protect Reserved Control-Plane Namespaces (`.audit/`):** Enforce `is_reserved_rel(rel)` across all read, write, patch, search, SQLite, pack, and unpack tools so unapproved tools (like `tether.unpack`) cannot forge `.audit/approvals/<plan_id>.json` records or tamper with `.audit/tools.jsonl`.
2. **Enforce Strict Identifier & Lexical Symlink Guards:** Validate all `plan_id`, `stream_name`, `stream_id`, and `bundle_id` strings with `^[A-Za-z0-9_-]{1,128}$`. Walk both lexical and resolved path components to block symlink escapes during bundle pack/unpack.
3. **Bound Decompression & Input Types:** Use incremental `zlib.decompressobj` with `max_length` to block gzip bombs, and reject Python `bool` values (`isinstance(v, bool)`) when validating integer and numeric parameters.
4. **Prevent Loopback Redirect Egress:** Use `http.client.HTTPConnection("127.0.0.1", port)` rather than `urllib.request.urlopen` in loopback readiness probes so HTTP `301/302` responses never redirect off-loopback.
5. **Harden Best-Effort Subprocess Preludes:** Block `socket.connect_ex`, `socket.sendto`, `socket.sendmsg`, `socket.bind`, `os.fork`, `os.forkpty`, `os.exec*`, `os.posix_spawn*`, `pty.spawn`, and `_posixsubprocess.fork_exec` inside subprocess runners.
