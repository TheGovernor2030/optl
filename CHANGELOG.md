# Changelog

## 0.7.2 (2026-12-20)
- **License change.** From this version on, OPTL is licensed under the ARIA Intelligence Labs Source-Available License 1.0 (see `LICENSE`), and its documentation under CC BY 4.0 (see `LICENSE-DOCS`). Versions up to and including 0.7.1 were released under the Apache License 2.0, and copies taken under those terms keep them. No code changes.

## 0.7.1 (2026-11-24)
- **Windows support for `exec.python`.** Limits now come from a Windows Job Object: memory cap, CPU-time cap, a single process (no children), and kill-on-close. The child starts suspended and runs only once it is inside the job.
- The timeout now stops the whole sandbox on Windows (it used to crash, because `os.killpg` doesn't exist there).
- The network guard now loads on Windows (the sandbox environment was missing `SYSTEMROOT`, so sockets failed for the wrong reason and the guard never installed).
- Sandbox output uses `\n` line endings on every OS.
- Known gap: macOS ignores `RLIMIT_AS`, so `memory_mb` is not enforced on macOS (its test is skipped there). Timeout and CPU limits still apply.
- `pip install` support (`pyproject.toml`), an `optl` command, CI on Windows, macOS and Linux.
- `tools/make_manifest.py` rebuilds `SHA256SUMS` and `MANIFEST.json`.

## 0.7.0 (2026-10-20)
- Adversarial security review: 10 findings fixed (3 critical: approval-gate forgery, symlink workspace escape, path traversal), with 14 regression tests. See `docs/ADVERSARIAL_REVIEW.md`.

## 0.6.0
- Tether (pack, unpack, slice, spill, vitals) and Tap (loopback HTTP mock, capture, scan, wait).

## 0.1 to 0.3
- Read tools; plan-based writes with approval and backups; sandboxed Python.
