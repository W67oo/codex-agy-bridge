"""Host-side Windows sandbox runner: executes project actions exclusively via Codex native sandbox + nested Job Object."""
from __future__ import annotations

import csv
import json
import os
import re
import subprocess
import shutil
import sys
import threading
import uuid
from pathlib import Path

from security import (
    SecurityError,
    assert_no_reparse_segments,
    is_reparse_point,
    resolve_pinned_binary,
    safe_rmtree,
    sanitize_worker_env,
)
from win_isolation import run_in_job

JOB_WRAPPER = Path(__file__).resolve().with_name('job_wrapper.py')
SANDBOX_POLICY = 'permissions.bridge.filesystem={":root"="read",":workspace_roots"="write"}'


class SandboxExecutionError(RuntimeError):
    """Raised when sandbox setup or execution fails (never falls back to unsandboxed execution)."""


def _principal_sid() -> str:
    result = subprocess.check_output(
        [str(Path(os.environ['SystemRoot']) / 'System32/whoami.exe'), '/user', '/fo', 'csv', '/nh'],
        timeout=10,
    ).decode('ascii', errors='replace')
    sid = next(csv.reader([result.strip()]))[-1]
    if not re.fullmatch(r'S-1-5-21-(?:\d+-){3}\d+', sid):
        raise SandboxExecutionError('Cannot determine operator SID')
    return sid


def run_sandboxed_action(
    *,
    effective_cwd: Path,
    control_dir: Path,
    action: dict,
    timeout_sec: float = 45.0,
    cancel_event: threading.Event | None = None,
) -> dict:
    """Run a single validated project action inside Windows restricted-token sandbox + nested Job Object.

    - Host launches `codex.exe sandbox` from `control_dir` (outside project).
    - Sandbox assigns a unique per-root capability SID for `effective_cwd` only, with network disabled.
    - Inner `job_wrapper.py` establishes a nested No-Breakaway Job Object after privilege drop.
    - Never falls back to unsandboxed execution.
    """
    if not JOB_WRAPPER.is_file():
        raise SandboxExecutionError('job_wrapper.py missing')
    assert_no_reparse_segments(effective_cwd)
    assert_no_reparse_segments(control_dir)

    codex_exe, _ = resolve_pinned_binary('codex')

    # Per-task isolated temp inside the authorized project (prevents writing to shared system TEMP)
    tmp_parent = effective_cwd / '.bridge_tmp'
    if tmp_parent.exists() and is_reparse_point(tmp_parent):
        raise SecurityError('.bridge_tmp is a reparse point')
    tmp_parent.mkdir(exist_ok=True)
    task_temp = tmp_parent / f't-{uuid.uuid4().hex[:12]}'
    task_temp.mkdir(exist_ok=False)

    env = sanitize_worker_env(task_temp, include_user_profile=False)
    action_timeout = max(1.0, min(float(action.get('timeout_sec', timeout_sec)), timeout_sec))
    payload = dict(action)
    payload.pop('_operator_sid', None)
    if payload.get('op') in ('write_file', 'exec'):
        payload['_operator_sid'] = _principal_sid()
    if payload.get('op') == 'exec':
        payload['timeout_sec'] = action_timeout

    cmd = [
        str(codex_exe),
        'sandbox',
        '-c', SANDBOX_POLICY, '-c', 'permissions.bridge.network.enabled=false',
        '--sandbox-state-disable-network',
        '-P', 'bridge',
        '-C', str(effective_cwd),
        '--',
        sys.executable, '-I', '-B', str(JOB_WRAPPER),
    ]

    try:
        exit_code, out_b, err_b, timed_out = run_in_job(
            cmd,
            cwd=control_dir,  # Host launcher runs strictly outside the project
            env_dict=env,
            stdin_bytes=(json.dumps(payload, ensure_ascii=False) + '\n').encode('utf-8'),
            timeout_sec=action_timeout + 15.0,
            cancel_event=cancel_event,
        )
        if timed_out:
            return {
                'ok': False,
                'op': payload.get('op'),
                'timed_out': True,
                'error': 'Sandboxed action timed out and process tree was terminated.',
            }
        text = out_b.decode('utf-8', errors='replace').strip()
        # Parse last valid JSON object line from job_wrapper
        parsed = None
        for line in reversed(text.splitlines()):
            line = line.strip()
            if line.startswith('{') and line.endswith('}'):
                try:
                    parsed = json.loads(line)
                    break
                except ValueError:
                    continue
        if not isinstance(parsed, dict):
            raise SandboxExecutionError(f'Sandbox runner returned invalid output (exit {exit_code})')
        return parsed
    finally:
        safe_rmtree(task_temp)
        try:
            if tmp_parent.is_dir() and not is_reparse_point(tmp_parent) and not any(tmp_parent.iterdir()):
                tmp_parent.rmdir()
        except OSError:
            pass
