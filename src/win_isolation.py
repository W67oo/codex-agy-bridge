"""Windows OS isolation primitives: No-Breakaway Job Object + Restricted Low-IL Token."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import subprocess
import threading
import time
from pathlib import Path

advapi32 = ctypes.WinDLL('advapi32', use_last_error=True)
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)

TOKEN_ALL_ACCESS = 0xF01FF
SecurityImpersonation = 2
TokenPrimary = 1
TokenIntegrityLevel = 25
SE_GROUP_INTEGRITY = 0x00000020
DISABLE_MAX_PRIVILEGE = 0x1

JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
# ONLY KILL_ON_JOB_CLOSE (0x2000). Explicitly NO BREAKAWAY_OK (0x800) or SILENT_BREAKAWAY_OK (0x1000).
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

CREATE_SUSPENDED = 0x00000004
CREATE_NO_WINDOW = 0x08000000
CREATE_UNICODE_ENVIRONMENT = 0x00000400
STARTF_USESTDHANDLES = 0x00000100
WAIT_OBJECT_0 = 0x00000000
INFINITE = 0xFFFFFFFF

ADMIN_GROUP_SID = 'S-1-5-32-544'  # BUILTIN\Administrators
LOW_INTEGRITY_SID = 'S-1-16-4096'  # Mandatory Label\Low Mandatory Level


class SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [('Sid', ctypes.c_void_p), ('Attributes', wintypes.DWORD)]


class TOKEN_MANDATORY_LABEL(ctypes.Structure):
    _fields_ = [('Label', SID_AND_ATTRIBUTES)]


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ('nLength', wintypes.DWORD),
        ('lpSecurityDescriptor', ctypes.c_void_p),
        ('bInheritHandle', wintypes.BOOL),
    ]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ('cb', wintypes.DWORD),
        ('lpReserved', wintypes.LPWSTR),
        ('lpDesktop', wintypes.LPWSTR),
        ('lpTitle', wintypes.LPWSTR),
        ('dwX', wintypes.DWORD),
        ('dwY', wintypes.DWORD),
        ('dwXSize', wintypes.DWORD),
        ('dwYSize', wintypes.DWORD),
        ('dwXCountChars', wintypes.DWORD),
        ('dwYCountChars', wintypes.DWORD),
        ('dwFillAttribute', wintypes.DWORD),
        ('dwFlags', wintypes.DWORD),
        ('wShowWindow', wintypes.WORD),
        ('cbReserved2', wintypes.WORD),
        ('lpReserved2', ctypes.POINTER(wintypes.BYTE)),
        ('hStdInput', wintypes.HANDLE),
        ('hStdOutput', wintypes.HANDLE),
        ('hStdError', wintypes.HANDLE),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ('hProcess', wintypes.HANDLE),
        ('hThread', wintypes.HANDLE),
        ('dwProcessId', wintypes.DWORD),
        ('dwThreadId', wintypes.DWORD),
    ]


# Win32 function prototypes
advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
advapi32.CreateRestrictedToken.argtypes = [
    wintypes.HANDLE, wintypes.DWORD,
    wintypes.DWORD, ctypes.POINTER(SID_AND_ATTRIBUTES),
    wintypes.DWORD, ctypes.c_void_p,
    wintypes.DWORD, ctypes.c_void_p,
    ctypes.POINTER(wintypes.HANDLE),
]
advapi32.DuplicateTokenEx.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p,
    ctypes.c_int, ctypes.c_int, ctypes.POINTER(wintypes.HANDLE),
]
advapi32.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
advapi32.GetLengthSid.argtypes = [ctypes.c_void_p]
advapi32.GetLengthSid.restype = wintypes.DWORD
advapi32.SetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
advapi32.CreateProcessAsUserW.argtypes = [
    wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
    wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
    ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION),
]

kernel32.CreateProcessW.argtypes = [
    wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
    wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
    ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION),
]
kernel32.GetCurrentProcess.restype = wintypes.HANDLE
kernel32.CreateJobObjectW.restype = wintypes.HANDLE
kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
kernel32.CreatePipe.argtypes = [
    ctypes.POINTER(wintypes.HANDLE), ctypes.POINTER(wintypes.HANDLE),
    ctypes.POINTER(SECURITY_ATTRIBUTES), wintypes.DWORD,
]
kernel32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
kernel32.ReadFile.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
]
kernel32.WriteFile.argtypes = [
    wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p,
]
kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.LocalFree.argtypes = [ctypes.c_void_p]


class WindowsJob:
    """Windows Job Object enforcing KILL_ON_JOB_CLOSE with BREAKAWAY explicitly disabled."""

    def __init__(self) -> None:
        assert ctypes.sizeof(ctypes.c_void_p) == 8, 'Windows x64 required'
        h = kernel32.CreateJobObjectW(None, None)
        if not h:
            raise ctypes.WinError(ctypes.get_last_error())
        self.handle = wintypes.HANDLE(h)
        # x64 JOBOBJECT_EXTENDED_LIMIT_INFORMATION is 144 bytes; BasicLimitInformation.LimitFlags is at offset 16.
        buf = ctypes.create_string_buffer(144)
        wintypes.DWORD.from_buffer(buf, 16).value = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not kernel32.SetInformationJobObject(
            self.handle, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS, ctypes.byref(buf), ctypes.sizeof(buf)
        ):
            err = ctypes.get_last_error()
            kernel32.CloseHandle(self.handle)
            self.handle = wintypes.HANDLE(0)
            raise ctypes.WinError(err)

    def assign_handle(self, proc_handle: int | wintypes.HANDLE) -> None:
        h = proc_handle if isinstance(proc_handle, wintypes.HANDLE) else wintypes.HANDLE(proc_handle)
        if not kernel32.AssignProcessToJobObject(self.handle, h):
            raise ctypes.WinError(ctypes.get_last_error())

    def terminate(self, exit_code: int = 124) -> None:
        if self.handle and self.handle.value:
            kernel32.TerminateJobObject(self.handle, exit_code)

    def close(self) -> None:
        if self.handle and self.handle.value:
            kernel32.CloseHandle(self.handle)
            self.handle = wintypes.HANDLE(0)

    def __enter__(self) -> 'WindowsJob':
        return self

    def __exit__(self, *exc) -> None:
        try:
            self.terminate(124)
        finally:
            self.close()


def create_restricted_low_il_token() -> wintypes.HANDLE:
    """Create a primary token with DISABLE_MAX_PRIVILEGE, BUILTIN\\Administrators disabled, and Low IL (S-1-16-4096)."""
    h_tok = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_ALL_ACCESS, ctypes.byref(h_tok)):
        raise ctypes.WinError(ctypes.get_last_error())

    admin_sid = ctypes.c_void_p()
    low_sid = ctypes.c_void_p()
    h_restricted = wintypes.HANDLE()
    h_primary = wintypes.HANDLE()
    try:
        if not advapi32.ConvertStringSidToSidW(ADMIN_GROUP_SID, ctypes.byref(admin_sid)):
            raise ctypes.WinError(ctypes.get_last_error())
        deny_sids = (SID_AND_ATTRIBUTES * 1)()
        deny_sids[0].Sid = admin_sid
        deny_sids[0].Attributes = 0
        if not advapi32.CreateRestrictedToken(
            h_tok,
            DISABLE_MAX_PRIVILEGE,
            1,
            deny_sids,
            0,
            None,
            0,
            None,
            ctypes.byref(h_restricted),
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        if not advapi32.DuplicateTokenEx(
            h_restricted, TOKEN_ALL_ACCESS, None, SecurityImpersonation, TokenPrimary, ctypes.byref(h_primary)
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        if not advapi32.ConvertStringSidToSidW(LOW_INTEGRITY_SID, ctypes.byref(low_sid)):
            raise ctypes.WinError(ctypes.get_last_error())

        sid_len = int(advapi32.GetLengthSid(low_sid))
        if sid_len <= 0:
            raise ctypes.WinError(ctypes.get_last_error())
        header_len = ctypes.sizeof(TOKEN_MANDATORY_LABEL)
        total_len = header_len + sid_len
        tml_buf = ctypes.create_string_buffer(total_len)
        sid_dst = ctypes.addressof(tml_buf) + header_len
        ctypes.memmove(sid_dst, low_sid, sid_len)
        tml = TOKEN_MANDATORY_LABEL.from_buffer(tml_buf)
        tml.Label.Sid = sid_dst
        tml.Label.Attributes = SE_GROUP_INTEGRITY
        if not advapi32.SetTokenInformation(
            h_primary, TokenIntegrityLevel, ctypes.byref(tml_buf), total_len
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        out = h_primary
        h_primary = wintypes.HANDLE(0)
        return out
    finally:
        if h_primary and h_primary.value:
            kernel32.CloseHandle(h_primary)
        if h_restricted and h_restricted.value:
            kernel32.CloseHandle(h_restricted)
        if h_tok and h_tok.value:
            kernel32.CloseHandle(h_tok)
        if admin_sid and admin_sid.value:
            kernel32.LocalFree(admin_sid)
        if low_sid and low_sid.value:
            kernel32.LocalFree(low_sid)


def _spawn_in_job(
    argv: list[str],
    *,
    cwd: Path,
    env_dict: dict[str, str],
    stdin_bytes: bytes = b'',
    timeout_sec: float = 60.0,
    token: wintypes.HANDLE | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[int, bytes, bytes, bool]:
    """Spawn argv suspended, assign to a No-Breakaway WindowsJob, resume, and enforce timeout + tree kill."""
    sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), None, True)
    in_r, in_w = wintypes.HANDLE(), wintypes.HANDLE()
    out_r, out_w = wintypes.HANDLE(), wintypes.HANDLE()
    err_r, err_w = wintypes.HANDLE(), wintypes.HANDLE()
    kernel32.CreatePipe(ctypes.byref(in_r), ctypes.byref(in_w), ctypes.byref(sa), 0)
    kernel32.CreatePipe(ctypes.byref(out_r), ctypes.byref(out_w), ctypes.byref(sa), 0)
    kernel32.CreatePipe(ctypes.byref(err_r), ctypes.byref(err_w), ctypes.byref(sa), 0)
    kernel32.SetHandleInformation(in_w, 1, 0)
    kernel32.SetHandleInformation(out_r, 1, 0)
    kernel32.SetHandleInformation(err_r, 1, 0)

    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    si.dwFlags = STARTF_USESTDHANDLES
    si.hStdInput = in_r
    si.hStdOutput = out_w
    si.hStdError = err_w
    pi = PROCESS_INFORMATION()

    cmdline = subprocess.list2cmdline(argv)
    raw_env = '\0'.join(f'{k}={v}' for k, v in env_dict.items()) + '\0\0'
    env_block = ctypes.create_unicode_buffer(raw_env)
    flags = CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT

    with WindowsJob() as job:
        if token is not None:
            ok = advapi32.CreateProcessAsUserW(
                token, None, ctypes.create_unicode_buffer(cmdline), None, None, True,
                flags, env_block, str(cwd), ctypes.byref(si), ctypes.byref(pi),
            )
        else:
            ok = kernel32.CreateProcessW(
                None, ctypes.create_unicode_buffer(cmdline), None, None, True,
                flags, env_block, str(cwd), ctypes.byref(si), ctypes.byref(pi),
            )
        kernel32.CloseHandle(in_r)
        kernel32.CloseHandle(out_w)
        kernel32.CloseHandle(err_w)
        if not ok:
            err = ctypes.get_last_error()
            for h in (in_w, out_r, err_r):
                kernel32.CloseHandle(h)
            raise ctypes.WinError(err)

        try:
            job.assign_handle(pi.hProcess)
            kernel32.ResumeThread(pi.hThread)

            def feed_stdin():
                try:
                    mv = memoryview(stdin_bytes)
                    off = 0
                    while off < len(mv):
                        chunk = bytes(mv[off:off + 32768])
                        written = wintypes.DWORD()
                        if not kernel32.WriteFile(in_w, chunk, len(chunk), ctypes.byref(written), None):
                            break
                        off += written.value
                finally:
                    kernel32.CloseHandle(in_w)

            out_chunks: list[bytes] = []
            err_chunks: list[bytes] = []

            def drain(h, chunks):
                buf = ctypes.create_string_buffer(8192)
                n = wintypes.DWORD()
                try:
                    while kernel32.ReadFile(h, buf, 8192, ctypes.byref(n), None) and n.value > 0:
                        chunks.append(buf.raw[:n.value])
                finally:
                    kernel32.CloseHandle(h)

            t_in = threading.Thread(target=feed_stdin, daemon=True)
            t_out = threading.Thread(target=drain, args=(out_r, out_chunks), daemon=True)
            t_err = threading.Thread(target=drain, args=(err_r, err_chunks), daemon=True)
            t_in.start()
            t_out.start()
            t_err.start()

            deadline = time.monotonic() + max(1.0, float(timeout_sec))
            timed_out = False
            cancelled = False
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    break
                rem_ms = int((deadline - time.monotonic()) * 1000)
                if rem_ms <= 0:
                    timed_out = True
                    break
                wait_rc = kernel32.WaitForSingleObject(pi.hProcess, min(250, rem_ms))
                if wait_rc == WAIT_OBJECT_0:
                    break

            ec = wintypes.DWORD()
            if timed_out or cancelled:
                job.terminate(124)
                kernel32.WaitForSingleObject(pi.hProcess, 5000)
                ec.value = 124
            else:
                kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(ec))
                # Kill any lingering child processes still in the job
                job.terminate(0)
                kernel32.WaitForSingleObject(pi.hProcess, 3000)

            t_in.join(timeout=2)
            t_out.join(timeout=3)
            t_err.join(timeout=3)
            return int(ec.value), b''.join(out_chunks), b''.join(err_chunks), (timed_out or cancelled)
        finally:
            kernel32.CloseHandle(pi.hProcess)
            kernel32.CloseHandle(pi.hThread)


def run_restricted_low_il(
    argv: list[str],
    *,
    cwd: Path,
    env_dict: dict[str, str],
    stdin_bytes: bytes = b'',
    timeout_sec: float = 60.0,
    cancel_event: threading.Event | None = None,
) -> tuple[int, bytes, bytes, bool]:
    """Run argv under Restricted Low-IL token (DISABLE_MAX_PRIVILEGE + disabled Administrators SID) + No-Breakaway Job."""
    tok = create_restricted_low_il_token()
    try:
        return _spawn_in_job(
            argv, cwd=cwd, env_dict=env_dict, stdin_bytes=stdin_bytes,
            timeout_sec=timeout_sec, token=tok, cancel_event=cancel_event,
        )
    finally:
        kernel32.CloseHandle(tok)


def run_in_job(
    argv: list[str],
    *,
    cwd: Path,
    env_dict: dict[str, str],
    stdin_bytes: bytes = b'',
    timeout_sec: float = 60.0,
    cancel_event: threading.Event | None = None,
) -> tuple[int, bytes, bytes, bool]:
    """Run argv under current token inside a No-Breakaway WindowsJob (assigned while suspended)."""
    return _spawn_in_job(
        argv, cwd=cwd, env_dict=env_dict, stdin_bytes=stdin_bytes,
        timeout_sec=timeout_sec, token=None, cancel_event=cancel_event,
    )
