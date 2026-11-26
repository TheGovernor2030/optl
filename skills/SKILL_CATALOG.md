# Local Skill Catalog — OPTL Offline Tool Layer v0.7.0

| Skill Name | Path | Correlated Source | Summary |
|---|---|---|---|
| `tether-context-control` | `skills/tether-context-control/SKILL.md` | `optl/tether.py` | Spill, slice, pack, unpack, and inspect bounded workspace data through Tether. |
| `tap-loopback-mock` | `skills/tap-loopback-mock/SKILL.md` | `optl/tap.py`, `optl/tap_server.py` | Discover local services and test loopback HTTP workflows with bounded Tap mocks and zero egress. |
| `exec-python-best-effort` | `skills/exec-python-best-effort/SKILL.md` | `optl/tools/exec_python.py` | Execute approved Python snippets with bounded subprocess resources and explicit loopback opt-in. |
| `optl-adversarial-hardening` | `skills/optl-adversarial-hardening/SKILL.md` | `optl/paths.py`, `optl/tether.py`, `optl/tap.py`, `optl/tools/exec_python.py` | Defense-in-depth guards against approval forgery, symlink escape, gzip bombs, redirect SSRF, and prelude bypasses. |
