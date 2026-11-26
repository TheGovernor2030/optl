"""Windows resource limits for exec.python, via a Job Object (the Windows counterpart of setrlimit + a process group).

The child starts suspended, is put in the job, then resumed, so it never runs a single instruction outside its limits:
- ProcessMemoryLimit         : the memory cap (RLIMIT_AS on POSIX)
- PerProcessUserTimeLimit    : the CPU-time cap (RLIMIT_CPU)
- ActiveProcessLimit = 1     : no child processes at all (defence in depth behind the prelude's subprocess block)
- KILL_ON_JOB_CLOSE          : closing the job kills everything in it, so a timeout or a crash of OPTL itself can't
                               leave a runaway process behind

Only imported on Windows. Stdlib ctypes, no dependencies.
"""
import ctypes
from ctypes import wintypes

CREATE_SUSPENDED = 0x00000004
CREATE_NEW_PROCESS_GROUP = 0x00000200

_JobObjectExtendedLimitInformation = 9
_LIMIT_PROCESS_TIME = 0x00000002
_LIMIT_ACTIVE_PROCESS = 0x00000008
_LIMIT_PROCESS_MEMORY = 0x00000100
_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000


class _BASIC(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _IO(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint64) for n in ("ReadOps", "WriteOps", "OtherOps", "ReadBytes", "WriteBytes", "OtherBytes")]


class _EXTENDED(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BASIC),
        ("IoInfo", _IO),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.CreateJobObjectW.restype = wintypes.HANDLE
_k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
_k32.SetInformationJobObject.restype = wintypes.BOOL
_k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
_k32.AssignProcessToJobObject.restype = wintypes.BOOL
_k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
_k32.TerminateJobObject.restype = wintypes.BOOL
_k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
_k32.CloseHandle.restype = wintypes.BOOL
_k32.CloseHandle.argtypes = [wintypes.HANDLE]
_nt = ctypes.WinDLL("ntdll")
_nt.NtResumeProcess.restype = ctypes.c_long
_nt.NtResumeProcess.argtypes = [wintypes.HANDLE]


def _check(ok, what):
    if not ok:
        raise OSError(ctypes.get_last_error(), f"{what} failed")


class Job:
    """A job holding one sandboxed process. Use: job = Job(mem_bytes, cpu_sec); job.adopt(proc); ...; job.close()"""

    def __init__(self, mem_bytes: int, cpu_sec: int):
        self.handle = _k32.CreateJobObjectW(None, None)
        _check(self.handle, "CreateJobObjectW")
        info = _EXTENDED()
        b = info.BasicLimitInformation
        b.LimitFlags = (_LIMIT_PROCESS_MEMORY | _LIMIT_PROCESS_TIME | _LIMIT_ACTIVE_PROCESS
                        | _LIMIT_KILL_ON_JOB_CLOSE | _LIMIT_DIE_ON_UNHANDLED_EXCEPTION)
        b.PerProcessUserTimeLimit = int(cpu_sec) * 10_000_000  # 100 ns units
        b.ActiveProcessLimit = 1
        info.ProcessMemoryLimit = int(mem_bytes)
        try:
            _check(_k32.SetInformationJobObject(self.handle, _JobObjectExtendedLimitInformation,
                                                ctypes.byref(info), ctypes.sizeof(info)), "SetInformationJobObject")
        except OSError:
            self.close()
            raise

    def adopt(self, proc):
        """Put a process started with CREATE_SUSPENDED into the job, then let it run."""
        h = wintypes.HANDLE(int(proc._handle))
        _check(_k32.AssignProcessToJobObject(self.handle, h), "AssignProcessToJobObject")
        if _nt.NtResumeProcess(h) != 0:
            raise OSError("NtResumeProcess failed")

    def kill(self, code: int = 1):
        if self.handle:
            _k32.TerminateJobObject(self.handle, code)

    def close(self):
        if self.handle:
            _k32.CloseHandle(self.handle)  # KILL_ON_JOB_CLOSE: anything still inside dies here
            self.handle = None
