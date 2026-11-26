import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

try:
    import resource
    _HAS_RLIMIT = True
except ImportError:
    resource = None
    _HAS_RLIMIT = False

_WINDOWS = os.name == "nt"
if _WINDOWS:
    from .. import _winjob

from .. import approvals
from ..contract import ToolError
from ..paths import strict_int, workspace_root

TOOL_NAME = "exec.python"
VERSION = "0.3.2"
DEFAULT_TIMEOUT_MS = 5000
MAX_TIMEOUT_MS = 60000
DEFAULT_MAX_OUTPUT_BYTES = 100_000
DEFAULT_MEMORY_MB = 256
MAX_MEMORY_MB = 2048
MAX_CODE_BYTES = 500_000
MAX_STDIN_BYTES = 500_000
PLAN_TTL_SECONDS = 900

PRELUDE_TEMPLATE = '''\
import sys
import runpy as _runpy

# same output on every OS: "\\n" line endings (Windows text mode would write "\\r\\n")
for _st in (sys.stdout, sys.stderr):
    try:
        _st.reconfigure(newline="\\n")
    except Exception:
        pass

ALLOW_LOOPBACK = {allow_loopback}
_LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost", "::ffff:127.0.0.1")

def _deny(*a, **k):
    raise OSError("network disabled in sandbox")

def _deny_proc(*a, **k):
    raise RuntimeError("subprocess disabled in sandbox")

def _check_addr(address):
    if not ALLOW_LOOPBACK:
        raise OSError("network disabled in sandbox")
    if not isinstance(address, tuple) or not address:
        raise OSError("network disabled in sandbox (egress blocked)")
    host = address[0]
    if isinstance(host, bytes):
        try:
            host = host.decode("ascii")
        except Exception:
            raise OSError("network disabled in sandbox (egress blocked)")
    if not isinstance(host, str) or host.lower() not in _LOOPBACK_HOSTS:
        raise OSError("network disabled in sandbox (egress blocked)")

try:
    import socket as _s
    _orig_connect = _s.socket.connect
    _orig_connect_ex = _s.socket.connect_ex
    _orig_sendto = _s.socket.sendto
    _orig_bind = _s.socket.bind
    _orig_create = _s.create_connection

    def _guarded_connect(self, address):
        _check_addr(address)
        return _orig_connect(self, address)

    def _guarded_connect_ex(self, address):
        _check_addr(address)
        return _orig_connect_ex(self, address)

    def _guarded_sendto(self, data, *args):
        address = args[-1] if args else None
        _check_addr(address)
        return _orig_sendto(self, data, *args)

    def _guarded_bind(self, address):
        _check_addr(address)
        return _orig_bind(self, address)

    def _guarded_create(address, *a, **k):
        _check_addr(address)
        return _orig_create(address, *a, **k)

    _s.socket.connect = _guarded_connect
    _s.socket.connect_ex = _guarded_connect_ex
    _s.socket.sendto = _guarded_sendto
    _s.socket.sendmsg = _deny
    _s.socket.bind = _guarded_bind
    _s.create_connection = _guarded_create
    _s.getaddrinfo = _deny
    _s.gethostbyname = _deny
    _s.gethostbyname_ex = _deny
except Exception:
    pass

try:
    import subprocess as _sp
    _sp.Popen = _deny_proc
    _sp.run = _deny_proc
    _sp.call = _deny_proc
    _sp.check_output = _deny_proc
    _sp.check_call = _deny_proc
except Exception:
    pass

try:
    import _posixsubprocess as _psp
    _psp.fork_exec = _deny_proc
except Exception:
    pass

try:
    import pty as _pty
    _pty.spawn = _deny_proc
    _pty.fork = _deny_proc
except Exception:
    pass

try:
    import os as _os
    _os.system = _deny_proc
    _os.popen = _deny_proc
    for _n in (
        "fork", "forkpty",
        "execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
        "posix_spawn", "posix_spawnp",
        "spawnv", "spawnl", "spawnve", "spawnle", "spawnvp", "spawnlp", "spawnvpe", "spawnlpe",
    ):
        if hasattr(_os, _n):
            setattr(_os, _n, _deny_proc)
except Exception:
    pass

_runpy.run_path("user.py", run_name="__main__")
'''


def _sandbox_root() -> Path:
    p = workspace_root() / ".audit" / "sandbox"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _plan_id(code: str, stdin: str, limits: dict) -> str:
    h = hashlib.sha256()
    for part in (TOOL_NAME, VERSION, code, stdin, json.dumps(limits, sort_keys=True)):
        h.update(part.encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()[:32]


def _make_preexec(cpu_sec, mem_bytes, fsize_bytes, nofile):
    def _apply():
        if not _HAS_RLIMIT:
            return
        for rl, val in (
            (resource.RLIMIT_CPU, (cpu_sec, cpu_sec)),
            (resource.RLIMIT_AS, (mem_bytes, mem_bytes)),
            (resource.RLIMIT_FSIZE, (fsize_bytes, fsize_bytes)),
            (resource.RLIMIT_NOFILE, (nofile, nofile)),
        ):
            try:
                resource.setrlimit(rl, val)
            except (ValueError, OSError):
                pass
    return _apply


def _kill_tree(proc, job=None):
    """Stop the sandboxed process and anything it started."""
    if job is not None:
        job.kill()
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (AttributeError, ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except (ProcessLookupError, OSError):
            pass


def _read_capped(path: Path, cap: int):
    try:
        raw = path.read_bytes()
    except OSError:
        return "", False
    truncated = len(raw) > cap
    return raw[:cap].decode("utf-8", errors="replace"), truncated


def _execute(code, stdin, timeout_ms, max_output_bytes, memory_mb, sandbox_dir, allow_loopback=False):
    sandbox_dir.mkdir(parents=True, exist_ok=True)
    (sandbox_dir / "user.py").write_text(code, encoding="utf-8")
    (sandbox_dir / "runner.py").write_text(PRELUDE_TEMPLATE.format(allow_loopback=allow_loopback), encoding="utf-8")
    tmp_dir = sandbox_dir / "tmp"
    tmp_dir.mkdir(exist_ok=True)
    stdout_p = sandbox_dir / "stdout.txt"
    stderr_p = sandbox_dir / "stderr.txt"
    env = {
        "PATH": "/usr/bin:/bin",
        "PYTHONHASHSEED": "0",
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "HOME": str(sandbox_dir),
        "TMPDIR": str(tmp_dir),
    }
    if _WINDOWS:
        # Windows can't start its socket layer (or much else) without these; without them the network guard below
        # never installs and connections fail for the wrong reason. They hold only the Windows folder path.
        for k in ("SYSTEMROOT", "WINDIR"):
            if os.environ.get(k):
                env[k] = os.environ[k]
        env["TEMP"] = env["TMP"] = str(tmp_dir)
        env["USERPROFILE"] = str(sandbox_dir)
    cpu_sec = max(1, (timeout_ms + 999) // 1000 + 1)
    mem_bytes = memory_mb * 1024 * 1024
    fsize_bytes = max(1_000_000, max_output_bytes * 2)
    preexec = _make_preexec(cpu_sec, mem_bytes, fsize_bytes, 64)
    t0 = time.monotonic()
    timed_out = False
    stdin_bytes = stdin.encode("utf-8") if stdin else b""
    job = None
    try:
        with open(stdout_p, "wb") as fo, open(stderr_p, "wb") as fe:
            if _WINDOWS:
                # limits come from a Job Object; the child starts suspended so it never runs outside the job
                job = _winjob.Job(mem_bytes, cpu_sec)
                proc = subprocess.Popen(
                    [sys.executable, "-I", "-B", "runner.py"],
                    cwd=str(sandbox_dir), stdin=subprocess.PIPE, stdout=fo, stderr=fe, env=env,
                    creationflags=_winjob.CREATE_SUSPENDED | _winjob.CREATE_NEW_PROCESS_GROUP,
                )
                try:
                    job.adopt(proc)
                except OSError as e:
                    proc.kill()
                    proc.wait()
                    raise ToolError("SANDBOX_UNAVAILABLE", f"could not apply Windows resource limits: {e}")
            else:
                proc = subprocess.Popen(
                    [sys.executable, "-I", "-B", "runner.py"],
                    cwd=str(sandbox_dir), stdin=subprocess.PIPE, stdout=fo, stderr=fe, env=env,
                    preexec_fn=preexec if _HAS_RLIMIT else None,
                    start_new_session=True,
                )
            try:
                proc.communicate(input=stdin_bytes, timeout=timeout_ms / 1000.0)
            except subprocess.TimeoutExpired:
                timed_out = True
                _kill_tree(proc, job)
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
    except FileNotFoundError:
        raise ToolError("PYTHON_NOT_FOUND", "python interpreter not available")
    finally:
        if job is not None:
            job.close()
    duration_ms = int((time.monotonic() - t0) * 1000)
    exit_code = proc.returncode
    signal_num = None
    if exit_code is not None and exit_code < 0:
        signal_num = -exit_code
        exit_code = 128 + signal_num
    stdout, so_trunc = _read_capped(stdout_p, max_output_bytes)
    stderr, se_trunc = _read_capped(stderr_p, max_output_bytes)
    return {
        "exit_code": exit_code if exit_code is not None else -1,
        "signal": signal_num,
        "stdout": stdout,
        "stderr": stderr,
        "duration_ms": duration_ms,
        "timed_out": timed_out,
        "truncated": so_trunc or se_trunc,
    }


def run(input_data):
    if not isinstance(input_data, dict):
        raise ToolError("INVALID_INPUT", "input must be an object")
    code = input_data.get("code")
    if not isinstance(code, str) or not code:
        raise ToolError("INVALID_INPUT", "code must be a non-empty string")
    if len(code.encode("utf-8")) > MAX_CODE_BYTES:
        raise ToolError("TOO_LARGE", f"code exceeds {MAX_CODE_BYTES} bytes")
    stdin = input_data.get("stdin", "")
    if stdin is None:
        stdin = ""
    if not isinstance(stdin, str):
        raise ToolError("INVALID_INPUT", "stdin must be a string")
    if len(stdin.encode("utf-8")) > MAX_STDIN_BYTES:
        raise ToolError("TOO_LARGE", f"stdin exceeds {MAX_STDIN_BYTES} bytes")
    try:
        timeout_ms = strict_int(input_data.get("timeout_ms", DEFAULT_TIMEOUT_MS), "timeout_ms")
        max_output_bytes = strict_int(input_data.get("max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES), "max_output_bytes")
        memory_mb = strict_int(input_data.get("memory_mb", DEFAULT_MEMORY_MB), "memory_mb")
    except ValueError:
        raise ToolError("INVALID_INPUT", "timeout_ms, max_output_bytes, and memory_mb must be integers")
    timeout_ms = max(1, min(timeout_ms, MAX_TIMEOUT_MS))
    max_output_bytes = max(1, min(max_output_bytes, 10_000_000))
    memory_mb = max(16, min(memory_mb, MAX_MEMORY_MB))
    allow_loopback = bool(input_data.get("allow_loopback", False))
    limits = {
        "timeout_ms": timeout_ms,
        "max_output_bytes": max_output_bytes,
        "memory_mb": memory_mb,
        "allow_loopback": allow_loopback,
    }
    plan_id = _plan_id(code, stdin, limits)
    dry_run = input_data.get("dry_run", True)
    commit = bool(input_data.get("commit", False))
    supplied_plan = input_data.get("plan_id")
    if dry_run and not commit:
        now = time.time()
        rec = {
            "plan_id": plan_id,
            "tool": TOOL_NAME,
            "version": VERSION,
            "target": "sandbox",
            "action": "execute",
            "new_sha256": hashlib.sha256(code.encode("utf-8")).hexdigest(),
            "old_sha256": None,
            "bytes": len(code.encode("utf-8")),
            "limits": limits,
            "stdin_sha256": hashlib.sha256(stdin.encode("utf-8")).hexdigest() if stdin else None,
            "created_ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "expires_ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + PLAN_TTL_SECONDS)),
            "expires_epoch": now + PLAN_TTL_SECONDS,
            "approved_ts": None,
            "consumed_ts": None,
        }
        approvals.create(plan_id, rec)
        return {
            "plan_id": plan_id,
            "target": "sandbox",
            "action": "execute",
            "code": code,
            "limits": limits,
            "expires_ts": rec["expires_ts"],
        }, False
    if not commit:
        raise ToolError("INVALID_INPUT", "dry_run=false without commit=true is ambiguous")
    if not isinstance(supplied_plan, str) or not supplied_plan:
        raise ToolError("PLAN_REQUIRED", "commit requires plan_id from a prior dry-run")
    if supplied_plan != plan_id:
        raise ToolError("PLAN_MISMATCH", "plan_id does not match recomputed plan")
    rec = approvals.load(supplied_plan)
    if rec is None:
        raise ToolError("PLAN_NOT_FOUND", f"no plan record for {supplied_plan}")
    if rec.get("consumed_ts"):
        raise ToolError("PLAN_CONSUMED", "plan already consumed")
    if time.time() > rec.get("expires_epoch", 0):
        raise ToolError("PLAN_EXPIRED", "plan has expired; re-run dry-run")
    if rec.get("limits") != limits:
        raise ToolError("PLAN_MISMATCH", "plan limits do not match current request")
    if not rec.get("approved_ts") and os.environ.get("OPTL_AUTO_APPROVE") != "1":
        raise ToolError("NOT_APPROVED", "plan must be approved before commit")
    sandbox_dir = _sandbox_root() / plan_id
    result = _execute(code, stdin, timeout_ms, max_output_bytes, memory_mb, sandbox_dir, allow_loopback=allow_loopback)
    approvals.mark_consumed(plan_id)
    result.update({
        "sandbox_dir": sandbox_dir.relative_to(workspace_root()).as_posix(),
        "plan_id": plan_id,
        "committed": True,
    })
    return result, False
