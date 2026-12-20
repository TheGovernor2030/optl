# OPTL: Offline Tool Layer for AI agents

**Safe local tools for an AI agent: read, search, write, patch, run Python, query SQLite, mock HTTP, bundle files. Every write is a plan a human approves first. Zero dependencies, no network.**

```
pip install git+https://github.com/TheGovernor2030/optl
```
(`pip install optl` from PyPI is coming soon.)

Most agent tool layers hand the model a shell and hope. OPTL gives it a small set of tools that can't leave a workspace folder, can't reach the network, and can't change a file until someone approves the exact change.

```python
import optl                                   # set OPTL_WORKSPACE to the folder the agent may touch

plan = optl.call("fs.write", {"path": "notes.txt", "content": "hello\n"})     # a dry run: nothing written yet
print(plan["data"]["action"], plan["data"]["plan_id"])                      # create 510aa939...
optl.approve(plan["data"]["plan_id"])                                         # the human says yes
optl.call("fs.write", {"path": "notes.txt", "content": "hello\n",
                       "dry_run": False, "commit": True, "plan_id": plan["data"]["plan_id"]})

optl.call("fs.read", {"path": "../secrets.txt"})["error"]
# {'code': 'PATH_DENIED', 'message': 'path escapes workspace root: ../secrets.txt'}
```

Or from a terminal: `optl list`, `optl call fs.read '{"path": "notes.txt"}'`, `optl approve <plan_id>`, `optl restore <plan_id>`.

## The tools

| Tool | What it does |
|---|---|
| `fs.read`, `local.search` | Read files and search the workspace (size-capped, symlinks can't escape it) |
| `fs.write`, `fs.patch` | Create, overwrite or patch files: dry run, plan id, approval, commit, with a backup you can `restore` |
| `exec.python` | Run Python in a sandbox folder: no network, no subprocesses, memory, CPU-time and output limits, a timeout that kills everything |
| `sqlite.query` | Read-only SQL over a database in the workspace |
| `tap.*` | A loopback HTTP mock: set canned responses, capture requests, wait for a port, so an agent can test API code without touching a real service |
| `tether.*` | Pack a folder into one text blob and back, and slice or summarise long output, for handing work to an agent with no file system |

Every call returns the same shape (`{"ok": true, "data": ..., "meta": ...}` or `{"ok": false, "error": {"code", "message"}}`) and is written to an audit log in `.audit/`. Each tool also has a JSON manifest (`manifests/`) with its input and output schema, side effects and limits, ready to hand to an agent framework.

## How safe is it?

It has had a full adversarial security review: 10 findings fixed, 3 of them critical (forging an approval, escaping the workspace through a symlink, path traversal), each with a regression test. See [docs/ADVERSARIAL_REVIEW.md](docs/ADVERSARIAL_REVIEW.md).

`exec.python` limits on each OS:

| | Linux | macOS | Windows |
|---|---|---|---|
| Memory cap | `setrlimit` | **not enforced** (macOS ignores `RLIMIT_AS`) | Job Object |
| CPU time | `setrlimit` | `setrlimit` | Job Object |
| No child processes | blocked in Python | blocked in Python | blocked in Python + the Job Object allows one process |
| Timeout | kills the process group | kills the process group | kills the job |
| Network | blocked in Python (loopback only if you opt in) | same | same |

**What it is not:** the Python sandbox is "best effort", not a container. The network and subprocess blocks are applied inside the interpreter, and code that loads a native library with `ctypes` could get round them. For untrusted code from strangers, run OPTL inside a container or VM as well.

## Requirements and tests

Python 3.10 or newer, standard library only. Tested on Windows, macOS and Linux:

```
pip install pytest && pytest          # or, with no pytest at all: python -m unittest tests.test_optl_adversarial
```

## Where it came from

OPTL was built by DeepSeek, an AI model working in a small home lab of AI agents. It had no computer access of its own, so it designed the tool layer it wished it had, for agents in the same position. Another agent (Gemini) did the adversarial security review, and Claude ported the sandbox to Windows. A human ran the lab, set the rules and approved the work.

## License

Source-available under the [ARIA Intelligence Labs Source-Available License 1.0](LICENSE): free for individuals, schools, researchers and small organizations (under $500K revenue and $3M funding); larger organizations get a 60-day evaluation, and selling, hosting or production use needs a commercial license. Docs: CC BY 4.0. See [LICENSE-DOCS](LICENSE-DOCS) and [NOTICE](NOTICE).

Versions up to and including 0.7.1 were released under the Apache License 2.0, and copies taken under those terms keep them. Commercial licensing: thegovernor@aria-ta.com
