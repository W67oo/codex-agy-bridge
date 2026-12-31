"""Resident background task daemon for codex-agy-bridge.

Design:
- Runs detached from any chat/CLI frontend (`CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS | CREATE_NO_WINDOW`).
- Single instance per `control_dir` enforced via a Windows named Mutex (`Local\\CodexAgyBridgeDaemon-<hash>`).
  OS kernel automatically releases the mutex if the daemon crashes, eliminating stale lockfiles.
- Recovers any tasks left in `running`/`cancelling` by a dead previous daemon into `needs_check`
  (never auto-reruns potentially side-effecting work).
- Schedules up to `max_workers` (default 2) concurrent tasks whose `effective_cwd` paths do not overlap.
- Monitors `tasks.sqlite` every 200ms for cancellation/revocation requests and immediately sets
  per-task `cancel_event`, triggering No-Breakaway Job Object tree termination.
"""
from __future__ import annotations

import argparse
from concurrent.futures import Future, ThreadPoolExecutor
import ctypes
from ctypes import wintypes
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import uuid

_SRC_DIR = str(Path(__file__).resolve().parent)
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from security import SecurityError, canonicalize_local_dir
from task_store import TaskStore, sanitize_error_summary

kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
kernel32.CreateMutexW.restype = wintypes.HANDLE
kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]

ERROR_ALREADY_EXISTS = 183
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
STILL_ACTIVE = 259
CREATE_NEW_PROCESS_GROUP = 0x00000200
DETACHED_PROCESS = 0x00000008
CREATE_NO_WINDOW = 0x08000000
CREATE_BREAKAWAY_FROM_JOB = 0x01000000


def is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    h = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not h:
        return False
    try:
        ec = wintypes.DWORD()
        if not kernel32.GetExitCodeProcess(h, ctypes.byref(ec)):
            return False
        return ec.value == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(h)


def _mutex_name_for(control_dir: Path) -> str:
    digest = hashlib.sha256(os.path.normcase(str(control_dir.resolve())).encode('utf-8')).hexdigest()[:16]
    return f'Local\\CodexAgyBridgeDaemon-{digest}'


def is_daemon_healthy(store: TaskStore, *, max_stale_sec: float = 6.0) -> dict | None:
    st = store.get_daemon_state()
    if not st:
        return None
    if st.get('stop_requested'):
        return None
    if (time.time() - float(st.get('heartbeat_at') or 0)) > max_stale_sec:
        return None
    if not is_pid_alive(int(st.get('pid') or 0)):
        return None
    return st


def ensure_daemon_running(
    control_dir: Path,
    *,
    max_workers: int = 2,
    startup_timeout_sec: float = 6.0,
) -> dict:
    """Ensure a detached resident daemon is running for `control_dir`; spawn if absent."""
    store = TaskStore(control_dir / 'tasks.sqlite')
    healthy = is_daemon_healthy(store)
    if healthy is not None:
        return healthy

    daemon_script = Path(__file__).resolve()
    base_cmd = [
        sys.executable, '-I', '-B', '-X', 'utf8',
        str(daemon_script),
        '--control-dir', str(control_dir),
        '--max-workers', str(max(1, min(int(max_workers), 4))),
    ]
    env = dict(os.environ)
    env['PYTHONUTF8'] = '1'
    base_flags = CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS | CREATE_NO_WINDOW
    try:
        subprocess.Popen(
            [*base_cmd, '--detached-flag', '1'],
            cwd=str(control_dir),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=base_flags | CREATE_BREAKAWAY_FROM_JOB,
            close_fds=True,
        )
    except OSError as exc:
        if getattr(exc, 'winerror', None) != 5:
            raise
        # Host placed this process inside a no-breakaway Job Object; launch in-job honestly marked detached=0.
        subprocess.Popen(
            [*base_cmd, '--detached-flag', '0'],
            cwd=str(control_dir),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=base_flags,
            close_fds=True,
        )

    deadline = time.monotonic() + startup_timeout_sec
    while time.monotonic() < deadline:
        healthy = is_daemon_healthy(store)
        if healthy is not None:
            return healthy
        time.sleep(0.15)
    raise RuntimeError('Bridge background daemon failed to start within timeout')


def _default_execute_task(
    task: dict,
    *,
    control_dir: Path,
    store: TaskStore,
    cancel_event: threading.Event,
) -> tuple[str, str]:
    """Run a single queued task via BridgeRuntime with full OS isolation and revocation checks."""
    from bridge import BridgeRuntime

    rt = BridgeRuntime(
        target=task['target'],
        authorized_root_raw=task['authorized_root'],
        control_dir_raw=str(control_dir),
        agy_model=task.get('agy_model') or '',
    )
    return rt.execute_sync(
        prompt=task['prompt'],
        effective_cwd=Path(task['effective_cwd']),
        session_id=task.get('session_id') or '',
        timeout_sec=int(task.get('timeout_sec') or 600),
        cancel_event=cancel_event,
        on_progress=lambda ev, detail: store.record_progress(task['task_id'], ev, detail),
        check_revoked=lambda: store.is_cancel_requested(task['task_id']),
    )


class BridgeDaemon:
    def __init__(
        self,
        *,
        control_dir: Path,
        max_workers: int = 2,
        poll_interval_sec: float = 0.2,
        idle_exit_sec: float = 0.0,
        detached_from_job: bool = True,
        executor_fn=None,
    ) -> None:
        self.control_dir = control_dir
        self.max_workers = max(1, min(int(max_workers), 4))
        self.poll_interval_sec = max(0.05, float(poll_interval_sec))
        self.idle_exit_sec = max(0.0, float(idle_exit_sec))
        self.detached_from_job = bool(detached_from_job)
        self.store = TaskStore(self.control_dir / 'tasks.sqlite')
        self.daemon_id = f'dmn-{uuid.uuid4().hex[:10]}'
        self.pid = os.getpid()
        self.started_at = time.time()
        self._executor_fn = executor_fn or _default_execute_task
        self._mutex = wintypes.HANDLE(0)
        self._active: dict[str, tuple[Future, threading.Event]] = {}
        self._lock = threading.Lock()
        self._stop_local = threading.Event()

    def acquire_singleton(self) -> bool:
        name = _mutex_name_for(self.control_dir)
        h = kernel32.CreateMutexW(None, True, name)
        if not h:
            raise ctypes.WinError(ctypes.get_last_error())
        if ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
            kernel32.CloseHandle(h)
            return False
        self._mutex = wintypes.HANDLE(h)
        return True

    def release_singleton(self) -> None:
        if self._mutex and self._mutex.value:
            kernel32.CloseHandle(self._mutex)
            self._mutex = wintypes.HANDLE(0)

    def _retry_db_write(self, fn) -> None:
        delay = 0.1
        for attempt in range(5):
            try:
                fn()
                return
            except Exception as exc:
                if attempt == 4:
                    sys.stderr.write(f'Daemon final-state write failed after retries: {sanitize_error_summary(str(exc))}\n')
                    return
                time.sleep(delay)
                delay = min(1.6, delay * 2)

    def _run_one(self, task: dict, cancel_event: threading.Event) -> None:
        tid = task['task_id']
        try:
            answer, sid = self._executor_fn(
                task,
                control_dir=self.control_dir,
                store=self.store,
                cancel_event=cancel_event,
            )
            if cancel_event.is_set() or self.store.is_cancel_requested(tid):
                self._retry_db_write(
                    lambda: self.store.fail_task(tid, error_summary='Task cancelled by commander/user.', cancelled=True)
                )
            else:
                self._retry_db_write(
                    lambda: self.store.complete_task(tid, result_text=answer, result_session_id=sid)
                )
        except BaseException as exc:
            is_cancel = cancel_event.is_set() or self.store.is_cancel_requested(tid)
            err_msg = sanitize_error_summary(str(exc) or type(exc).__name__)
            self._retry_db_write(
                lambda: self.store.fail_task(tid, error_summary=err_msg, cancelled=is_cancel)
            )

    def run_forever(self) -> int:
        if not self.acquire_singleton():
            return 0
        try:
            self.store.recover_orphaned_tasks(active_daemon_id=self.daemon_id)
            self.store.upsert_daemon_heartbeat(
                daemon_id=self.daemon_id,
                pid=self.pid,
                started_at=self.started_at,
                max_workers=self.max_workers,
                detached_from_job=self.detached_from_job,
            )
            last_busy = time.monotonic()
            last_hb = 0.0
            last_reap = 0.0
            with ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix='bridge-w') as pool:
                while not self._stop_local.is_set():
                    try:
                        now_m = time.monotonic()
                        if now_m - last_hb >= 1.0:
                            stop_req = self.store.upsert_daemon_heartbeat(
                                daemon_id=self.daemon_id,
                                pid=self.pid,
                                started_at=self.started_at,
                                max_workers=self.max_workers,
                                detached_from_job=self.detached_from_job,
                            )
                            last_hb = now_m
                            if stop_req:
                                break

                        # Reap completed futures and check cancellation flags for active tasks
                        done_ids: list[str] = []
                        for tid, (fut, cev) in list(self._active.items()):
                            if fut.done():
                                done_ids.append(tid)
                            elif not cev.is_set() and self.store.is_cancel_requested(tid):
                                cev.set()
                        for tid in done_ids:
                            self._active.pop(tid, None)

                        # Periodically reap any DB running rows owned by this daemon but missing from _active
                        if now_m - last_reap >= 2.0 or done_ids:
                            self.store.reap_stale_self_tasks(
                                daemon_id=self.daemon_id,
                                active_task_ids=set(self._active.keys()),
                            )
                            last_reap = now_m

                        # Claim new runnable tasks up to max_workers
                        while len(self._active) < self.max_workers:
                            task = self.store.claim_next_runnable(
                                daemon_id=self.daemon_id,
                                max_workers=self.max_workers,
                            )
                            if task is None:
                                break
                            cev = threading.Event()
                            fut = pool.submit(self._run_one, task, cev)
                            self._active[task['task_id']] = (fut, cev)

                        if self._active:
                            last_busy = time.monotonic()
                        elif self.idle_exit_sec > 0 and (time.monotonic() - last_busy) >= self.idle_exit_sec:
                            break
                    except Exception as exc:
                        sys.stderr.write(f'Daemon loop error (continuing): {sanitize_error_summary(str(exc))}\n')
                        time.sleep(0.5)

                    time.sleep(self.poll_interval_sec)

                # Graceful drain: wait briefly for active tasks (and honor cancel flags during drain)
                for tid, (fut, cev) in list(self._active.items()):
                    if self.store.is_cancel_requested(tid):
                        cev.set()
                    try:
                        fut.result(timeout=15.0)
                    except Exception:
                        cev.set()
            return 0
        finally:
            self.release_singleton()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Resident background daemon for codex-agy-bridge')
    parser.add_argument('--control-dir', required=True)
    parser.add_argument('--max-workers', type=int, default=2)
    parser.add_argument('--idle-exit-sec', type=float, default=0.0)
    parser.add_argument('--detached-flag', type=int, default=1)
    args = parser.parse_args(argv)

    install_dir = Path(__file__).resolve().parent
    try:
        control_dir = canonicalize_local_dir(args.control_dir, forbidden_overlap=[install_dir])
    except SecurityError as exc:
        sys.stderr.write(f'FAIL CLOSED: {exc}\n')
        return 2

    daemon = BridgeDaemon(
        control_dir=control_dir,
        max_workers=args.max_workers,
        idle_exit_sec=args.idle_exit_sec,
        detached_from_job=bool(args.detached_flag),
    )
    return daemon.run_forever()


if __name__ == '__main__':
    raise SystemExit(main())
