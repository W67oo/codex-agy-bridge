"""Read-only in-sandbox execution wrapper (runs AFTER Windows sandbox privilege drop).

Establishes a nested No-Breakaway Windows Job Object (KILL_ON_JOB_CLOSE), re-checks
reparse points, and executes a single validated project action (read_file, write_file,
list_dir, or exec via argv without shell).
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import time
import sys

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000

RESERVED_WIN_NAMES = {
    'CON', 'PRN', 'AUX', 'NUL',
    *(f'COM{i}' for i in range(1, 10)),
    *(f'LPT{i}' for i in range(1, 10)),
}
SENSITIVE_DIR_NAMES = {'.codex', '.gemini', '.agents', '.ssh', '.aws', '.gnupg', '.kube', '.bridge_tmp'}

kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
kernel32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
kernel32.GetFileAttributesW.restype = wintypes.DWORD
kernel32.CreateJobObjectW.restype = wintypes.HANDLE
kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel32.GetCurrentProcess.restype = wintypes.HANDLE
kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
kernel32.ResumeThread.restype = wintypes.DWORD
kernel32.CreatePipe.argtypes = [ctypes.POINTER(wintypes.HANDLE), ctypes.POINTER(wintypes.HANDLE), ctypes.c_void_p, wintypes.DWORD]
kernel32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
kernel32.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]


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


kernel32.CreateProcessW.argtypes = [
    wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
    wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
    ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION),
]


def create_no_breakaway_job() -> wintypes.HANDLE:
    assert ctypes.sizeof(ctypes.c_void_p) == 8
    h = kernel32.CreateJobObjectW(None, None)
    if not h:
        raise ctypes.WinError(ctypes.get_last_error())
    job = wintypes.HANDLE(h)
    buf = ctypes.create_string_buffer(144)
    # ONLY KILL_ON_JOB_CLOSE (no BREAKAWAY_OK / SILENT_BREAKAWAY_OK)
    wintypes.DWORD.from_buffer(buf, 16).value = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not kernel32.SetInformationJobObject(
        job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS, ctypes.byref(buf), ctypes.sizeof(buf)
    ):
        err = ctypes.get_last_error()
        kernel32.CloseHandle(job)
        raise ctypes.WinError(err)
    return job


def establish_nested_job() -> wintypes.HANDLE:
    job = create_no_breakaway_job()
    if not kernel32.AssignProcessToJobObject(job, kernel32.GetCurrentProcess()):
        err = ctypes.get_last_error()
        kernel32.CloseHandle(job)
        raise ctypes.WinError(err)
    return job


def _require_offline():
    # The OS enforces the policy. Only an explicit Winsock denial (10013) is a valid health check.
    probes = [(socket.AF_INET, '127.0.0.1', False), (socket.AF_INET, '192.0.2.1', False)]
    if socket.has_ipv6:
        probes.append((socket.AF_INET6, '::1', True))
    for family, host, allow_no_proto in probes:
        try:
            with socket.socket(family, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.25)
                probe.connect((host, 443))
        except OSError as exc:
            winerr = getattr(exc, 'winerror', None)
            if winerr == 10013:
                continue
            if allow_no_proto and winerr in (10043, 10047):  # WSAEPROTONOSUPPORT / WSAEAFNOSUPPORT
                continue
        raise PermissionError('Offline sandbox not confirmed; command blocked')


def _exec_in_child_job(argv: list[str], cwd: Path, timeout_sec: float) -> tuple[int, bytes, bytes, bool]:
    """Spawn argv suspended, assign to a dedicated nested No-Breakaway Job, and TerminateJobObject on exit/timeout."""
    import threading

    exec_job = create_no_breakaway_job()
    sa = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), None, True)
    out_r, out_w = wintypes.HANDLE(), wintypes.HANDLE()
    err_r, err_w = wintypes.HANDLE(), wintypes.HANDLE()
    kernel32.CreatePipe(ctypes.byref(out_r), ctypes.byref(out_w), ctypes.byref(sa), 0)
    kernel32.CreatePipe(ctypes.byref(err_r), ctypes.byref(err_w), ctypes.byref(sa), 0)
    kernel32.SetHandleInformation(out_r, 1, 0)
    kernel32.SetHandleInformation(err_r, 1, 0)

    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(STARTUPINFOW)
    si.dwFlags = 0x00000100  # STARTF_USESTDHANDLES
    si.hStdInput = wintypes.HANDLE(0)
    si.hStdOutput = out_w
    si.hStdError = err_w
    pi = PROCESS_INFORMATION()

    cmdline = subprocess.list2cmdline(argv)
    # CREATE_SUSPENDED (0x4) | CREATE_NO_WINDOW (0x08000000)
    ok = kernel32.CreateProcessW(
        None, ctypes.create_unicode_buffer(cmdline), None, None, True,
        0x08000004, None, str(cwd), ctypes.byref(si), ctypes.byref(pi),
    )
    kernel32.CloseHandle(out_w)
    kernel32.CloseHandle(err_w)
    if not ok:
        err = ctypes.get_last_error()
        kernel32.CloseHandle(out_r)
        kernel32.CloseHandle(err_r)
        kernel32.CloseHandle(exec_job)
        raise ctypes.WinError(err)

    out_owned = True
    err_owned = True
    job_terminated = False
    try:
        if not kernel32.AssignProcessToJobObject(exec_job, pi.hProcess):
            err = ctypes.get_last_error()
            kernel32.TerminateProcess(pi.hProcess, 1)
            raise ctypes.WinError(err)
        _require_offline()
        if kernel32.ResumeThread(pi.hThread) == 0xFFFFFFFF:
            raise ctypes.WinError(ctypes.get_last_error())

        out_chunks: list[bytes] = []
        err_chunks: list[bytes] = []

        def drain(h, chunks, cap):
            buf = ctypes.create_string_buffer(4096)
            n = wintypes.DWORD()
            total = 0
            try:
                while kernel32.ReadFile(h, buf, 4096, ctypes.byref(n), None) and n.value > 0:
                    if total < cap:
                        chunks.append(buf.raw[:min(n.value, cap - total)])
                        total += n.value
            finally:
                kernel32.CloseHandle(h)

        t_out = threading.Thread(target=drain, args=(out_r, out_chunks, 32768), daemon=True)
        t_err = threading.Thread(target=drain, args=(err_r, err_chunks, 16384), daemon=True)
        out_owned = False
        t_out.start()
        err_owned = False
        t_err.start()

        deadline = time.monotonic() + timeout_sec
        while True:
            ms = max(1, min(1000, int((deadline - time.monotonic()) * 1000)))
            status = kernel32.WaitForSingleObject(pi.hProcess, ms)
            if status == 0:
                timed_out = False
                break
            if status != 258:
                raise ctypes.WinError(ctypes.get_last_error())
            if time.monotonic() >= deadline:
                timed_out = True
                break
            _require_offline()
        ec = wintypes.DWORD(124)
        if not timed_out and not kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(ec)):
            raise ctypes.WinError(ctypes.get_last_error())
        kernel32.TerminateJobObject(exec_job, 124 if timed_out else 0)
        job_terminated = True
        kernel32.WaitForSingleObject(pi.hProcess, 3000)

        t_out.join(timeout=2)
        t_err.join(timeout=2)
        return int(ec.value), b''.join(out_chunks), b''.join(err_chunks), timed_out
    finally:
        if not job_terminated:
            kernel32.TerminateJobObject(exec_job, 124)
            kernel32.WaitForSingleObject(pi.hProcess, 3000)
        if out_owned:
            kernel32.CloseHandle(out_r)
        if err_owned:
            kernel32.CloseHandle(err_r)
        kernel32.CloseHandle(pi.hProcess)
        kernel32.CloseHandle(pi.hThread)
        kernel32.CloseHandle(exec_job)


def safe_subpath(root: Path, rel: str, *, created=None) -> Path:
    if not isinstance(rel, str):
        raise ValueError('path must be string')
    s = rel.strip()
    if not s or s in ('.', './', '.\\'):
        return root
    if '\x00' in s or ':' in s or s.startswith(('/', '\\')):
        raise ValueError('absolute path or ADS rejected')
    parts = [p for p in re.split(r'[\\/]+', s) if p]
    if not parts:
        return root
    for seg in parts:
        if seg in ('.', '..'):
            raise ValueError('traversal rejected')
        if seg.split('.')[0].upper() in RESERVED_WIN_NAMES:
            raise ValueError(f'reserved name rejected: {seg}')
        if seg.lower() in SENSITIVE_DIR_NAMES:
            raise ValueError(f'protected subdir rejected: {seg}')
    cur = root
    for idx, seg in enumerate(parts):
        cur = cur / seg
        is_last = idx == len(parts) - 1
        attrs = kernel32.GetFileAttributesW(str(cur))
        if attrs == INVALID_FILE_ATTRIBUTES:
            if created is None or ctypes.get_last_error() not in (2, 3):
                raise FileNotFoundError(f'not found: {rel}')
            if is_last:
                break
            cur.mkdir()
            created.append(cur)
            attrs = kernel32.GetFileAttributesW(str(cur))
            if attrs == INVALID_FILE_ATTRIBUTES:
                raise PermissionError('new directory unavailable')
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
            raise PermissionError('reparse point rejected')
    norm_cur = Path(os.path.normcase(str(cur)))
    norm_root = Path(os.path.normcase(str(root)))
    try:
        norm_cur.relative_to(norm_root)
    except ValueError as exc:
        raise PermissionError('path escaped project root') from exc
    return cur


def handle_action(root: Path, req: dict) -> dict:
    op = req.get('op')
    if op == 'read_file':
        target = safe_subpath(root, str(req.get('path', '')))
        if not target.is_file():
            raise ValueError('target is not a regular file')
        max_bytes = max(1, min(int(req.get('max_bytes', 65536)), 262144))
        with target.open('rb') as stream:
            raw = stream.read(max_bytes + 1)
        truncated = len(raw) > max_bytes
        return {
            'ok': True,
            'op': op,
            'content': raw[:max_bytes].decode('utf-8', errors='replace'),
            'bytes': len(raw),
            'truncated': truncated,
        }
    if op == 'write_file':
        rel = str(req.get('path', ''))
        content = req.get('content')
        if not isinstance(content, str):
            raise ValueError('content must be a string')
        encoded = content.encode('utf-8')
        if len(encoded) > 262144:
            raise ValueError('content exceeds 256 KiB limit')
        created = []
        try:
            target = safe_subpath(root, rel, created=created)
            if target.exists():
                if target.stat().st_nlink != 1:
                    raise PermissionError('hard link rejected')
                target.write_bytes(encoded)
            else:
                with target.open('xb') as stream:
                    created.append(target)
                    stream.write(encoded)
        finally:
            if created:
                _deliver(root, created, req['_operator_sid'])
        return {'ok': True, 'op': op, 'bytes_written': len(encoded)}
    if op == 'list_dir':
        target = safe_subpath(root, str(req.get('path', '.')))
        if not target.is_dir():
            raise ValueError('target is not a directory')
        max_entries = max(1, min(int(req.get('max_entries', 200)), 500))
        entries = []
        for item in sorted(target.iterdir(), key=lambda p: p.name.lower()):
            if item.name.lower() == '.bridge_tmp':
                continue
            attrs = kernel32.GetFileAttributesW(str(item))
            kind = 'reparse' if (attrs != INVALID_FILE_ATTRIBUTES and (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) else ('dir' if item.is_dir() else 'file')
            entries.append({'name': item.name, 'kind': kind})
            if len(entries) >= max_entries:
                break
        return {'ok': True, 'op': op, 'entries': entries}
    if op == 'exec':
        argv = req.get('argv')
        if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and '\x00' not in x for x in argv):
            raise ValueError('argv must be a non-empty list of strings')
        subdir = safe_subpath(root, str(req.get('subdir', '.')))
        if not subdir.is_dir():
            raise ValueError('subdir is not a directory')
        timeout_sec = max(1.0, min(float(req.get('timeout_sec', 30)), 120.0))
        exit_code, out_b, err_b, timed_out = _exec_in_child_job(argv, subdir, timeout_sec)
        return {
            'ok': (exit_code == 0 and not timed_out),
            'op': op,
            'exit_code': exit_code,
            'timed_out': timed_out,
            'stdout': out_b.decode('utf-8', errors='replace'),
            'stderr': err_b.decode('utf-8', errors='replace'),
        }
    raise ValueError(f'unsupported op: {op}')


def _artifacts(root: Path):
    # Run exclusively as the confined worker. Never follow junctions or grant on hard links.
    pending = [root]
    while pending:
        parent = pending.pop()
        for path in parent.iterdir():
            if path.name.lower() in SENSITIVE_DIR_NAMES:
                continue
            st = path.lstat()
            if st.st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT:
                continue
            if path.is_dir():
                pending.append(path)
            elif not path.is_file() or st.st_nlink != 1:
                continue
            yield path, (st.st_dev, st.st_ino, st.st_birthtime_ns)


def _deliver(root: Path, created, sid: str):
    if not re.fullmatch(r'S-1-5-21-(?:\d+-){3}\d+', sid):
        raise ValueError('Missing operator identity')
    for path in created:
        safe_subpath(root, str(path.relative_to(root)))
        if path.is_file() and path.stat().st_nlink != 1:
            raise PermissionError('hard link rejected')
        result = subprocess.run(
            [str(Path(os.environ['SystemRoot']) / 'System32/icacls.exe'),
             str(path), '/grant', '*' + sid + ':R', '/L'],
            capture_output=True, timeout=10,
        )
        if result.returncode:
            raise PermissionError('Cannot grant operator read access to new output')


def main() -> int:
    job = establish_nested_job()
    try:
        root = Path.cwd().resolve(strict=True)
        raw = sys.stdin.read()
        req = json.loads(raw)
        if not isinstance(req, dict):
            raise ValueError('request must be a JSON object')
        if req.get('op') == 'exec':
            before = {key for _, key in _artifacts(root)}
            res = handle_action(root, req)
            new = (path for path, key in _artifacts(root) if key not in before)
            _deliver(root, new, req['_operator_sid'])
        else:
            res = handle_action(root, req)
        sys.stdout.write(json.dumps(res, ensure_ascii=False) + '\n')
        sys.stdout.flush()
        return 0
    except Exception as exc:
        sys.stdout.write(json.dumps({
            'ok': False,
            'error_type': type(exc).__name__,
            'error': str(exc)[:300],
        }, ensure_ascii=False) + '\n')
        sys.stdout.flush()
        return 0
    finally:
        # Closing the nested job triggers KILL_ON_JOB_CLOSE on any surviving descendants
        kernel32.CloseHandle(job)


if __name__ == '__main__':
    raise SystemExit(main())
