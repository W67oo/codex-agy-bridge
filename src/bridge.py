"""Hardened Phase-0 isolated MCP stdio bridge (ask_agy / ask_codex).

Security guarantees:
- Fail-closed explicit operator-supplied `--authorized-root` and `--control-dir` (no cwd fallback).
- Every request intersects `authorized_root` with host MCP `roots` (fails closed if roots advertised
  and lookup fails or returns empty) and rejects reparse points, UNC/device paths, ADS, 8.3 aliases,
  and system/profile/bridge/CLI directories.
- Standalone CLI binaries are SHA-256 pinned (fail closed on mismatch).
- Both AGY CLI and Codex CLI run under a Windows Restricted Low Integrity Level token
  (DISABLE_MAX_PRIVILEGE + BUILTIN\\Administrators SID disabled + S-1-16-4096 Low IL) inside a
  No-Breakaway Job Object, preventing kernel-level writes to any Medium/High-IL path or registry.
  - AGY additionally sets `--no-server --disable-slash-commands` and denies all 6 AGY permission
    categories (`allow: []`).
  - Codex additionally sets `--ephemeral --sandbox read-only --no-subagents --no-read-memories
    --ignore-user-config --ignore-rules --web-search disabled` and disables built-in execution/UI
    tools (`shell_tool`, `unified_exec`, `browser_use*`, `computer_use`, `apps`, `view_image`,
    `sleep_tool`, `daemon_auto_start`, `code_mode_host`).
  - Boundary note: Low IL enforces OS-level NO_WRITE_UP (write isolation); read and network
    restrictions on the model process rely on CLI tool lockdown above, while all project actions
    run exclusively through `bridge_action` inside `codex.exe sandbox -P bridge` (per-root
    capability SID, network disabled, nested No-Breakaway Job Object).
- Sessions are issued and verified by a Medium-IL SQLite store in `control_dir` (unwritable by
  Low-IL/sandboxed workers); both AGY and Codex use server-side bound session replay so unknown,
  legacy, cross-root, or narrowed-root resumes are rejected.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager, nullcontext

import tempfile
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid

_INSTALL_DIR = str(Path(__file__).resolve().parent)
if _INSTALL_DIR not in sys.path:
    sys.path.insert(0, _INSTALL_DIR)

import anyio
from mcp.server.fastmcp import Context, FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import ClientCapabilities, RootsCapability

from daemon import ensure_daemon_running
from sandbox_runner import SandboxExecutionError, run_sandboxed_action, _principal_sid
from security import (
    SecurityError,
    assert_no_reparse_segments,
    canonicalize_local_dir,
    intersect_roots,
    is_within,
    resolve_pinned_binary,
    safe_rmtree,
    sanitize_worker_env,
)
from session_store import SessionStore
from task_store import (
    TERMINAL_STATES,
    TaskConflictError,
    TaskNotFoundError,
    TaskStore,
    sanitize_error_summary,
)
from win_isolation import run_restricted_low_il

CHILD_ENV = 'CODEX_AGY_BRIDGE_CHILD'
WORKER_LOCK_ENV = 'BRIDGE_NESTED_WORKER'
MAX_ACTION_STEPS = 12

AGY_DENY_ALL_SETTINGS = json.dumps({
    'permissions': {
        'allow': [],
        'deny': [
            'command(*)',
            'write_file(*)',
            'read_file(*)',
            'mcp(*)',
            'read_url(*)',
            'execute_url(*)',
        ],
    }
})

ACTION_PROTOCOL_PREAMBLE = (
    'You are executing a delegated task through a hardened bridge. '
    'Your own built-in file, shell, network, and MCP tools are disabled by policy and OS isolation. '
    'If the task requires reading/writing project files or running commands inside the authorized '
    'project directory, reply with ONLY a single JSON object (no surrounding prose) of the form:\n'
    '  {"bridge_action": {"op": "list_dir", "path": "."}}\n'
    '  {"bridge_action": {"op": "read_file", "path": "relative/path.txt"}}\n'
    '  {"bridge_action": {"op": "write_file", "path": "relative/path.txt", "content": "..."}}\n'
    '  {"bridge_action": {"op": "exec", "argv": ["python", "-m", "pytest"], "subdir": ".", "timeout_sec": 30}}\n'
    'The bridge will execute the action inside the project sandbox and return the JSON result to you. '
    'When you are finished (or if no project tools are needed), reply with your final plain-text answer '
    '(do NOT wrap your final answer in bridge_action JSON). Reverse delegation is disabled.\n\n'
)


def is_nested_worker() -> bool:
    return bool(os.environ.get(CHILD_ENV) or os.environ.get(WORKER_LOCK_ENV))


def _set_low_integrity(path: Path) -> None:
    label = '(OI)(CI)L' if path.is_dir() else 'L'
    subprocess.run([str(Path(os.environ['SystemRoot']) / 'System32/icacls.exe'),
                    str(path), '/setintegritylevel', label],
                   check=True, capture_output=True, timeout=15)





@contextmanager
def _codex_home(control: Path):
    assert_no_reparse_segments(control)
    source = Path.home() / '.codex/auth.json'
    assert_no_reparse_segments(source)
    home = Path(tempfile.mkdtemp(prefix='cx-', dir=control))
    auth = home / 'auth.json'
    try:
        subprocess.run([str(Path(os.environ['SystemRoot']) / 'System32/icacls.exe'), str(home),
                        '/inheritance:r', '/grant:r', '*' + _principal_sid() + ':(OI)(CI)F'],
                       check=True, capture_output=True, timeout=15)
        for sub in ('tmp', '.tmp', '.sandbox', 'skills', 'state'):
            (home / sub).mkdir()
            _set_low_integrity(home / sub)
        cache = source.with_name('models_cache.json')
        if cache.is_file():
            assert_no_reparse_segments(cache)
            shutil.copyfile(cache, home / cache.name)
        else:
            (home / cache.name).write_text('null', encoding='ascii')
        (home / 'installation_id').write_text(str(uuid.uuid4()), encoding='ascii')
        _set_low_integrity(home / 'installation_id')
        _set_low_integrity(home / cache.name)
        # Windows deletes this private file when the last handle closes, even on process exit.
        flags = os.O_BINARY | os.O_TEMPORARY | os.O_CREAT | os.O_EXCL | os.O_WRONLY
        with os.fdopen(os.open(auth, flags, 0o600), 'wb') as f:
            with source.open('rb') as login:
                shutil.copyfileobj(login, f)
            f.flush()
            yield home
    finally:
        if auth.exists():
            raise ToolError('Private login cleanup failed')
        safe_rmtree(home)


def parse_bridge_action(text: str) -> dict | None:
    """Extract a structured `bridge_action` JSON object if the model requested a sandboxed action."""
    s = text.strip()
    if not s:
        return None
    candidates = [s]
    m = re.fullmatch(r'```(?:json)?\s*(\{.*\})\s*```', s, flags=re.DOTALL)
    if m:
        candidates.insert(0, m.group(1).strip())
    for cand in candidates:
        if not (cand.startswith('{') and cand.endswith('}')):
            continue
        try:
            obj = json.loads(cand)
        except ValueError:
            continue
        if isinstance(obj, dict) and isinstance(obj.get('bridge_action'), dict):
            act = obj['bridge_action']
            if act.get('op') in ('read_file', 'write_file', 'list_dir', 'exec'):
                return act
    return None


def _build_replay_prompt(history: list[dict], new_prompt: str) -> str:
    if not history:
        return ACTION_PROTOCOL_PREAMBLE + 'Task:\n' + new_prompt
    lines = [ACTION_PROTOCOL_PREAMBLE, 'Prior turns in this bound session (for continuity):']
    for item in history:
        role = 'Commander' if item['role'] == 'user' else 'Worker'
        lines.append(f'[{role}]\n{item["content"]}')
    lines.append(f'[Commander (current turn)]\n{new_prompt}')
    return '\n\n'.join(lines)


class BridgeRuntime:
    def __init__(
        self,
        *,
        target: str,
        authorized_root_raw: str,
        control_dir_raw: str,
        agy_model: str = '',
    ) -> None:
        if target not in ('agy', 'codex'):
            raise SecurityError('Target must be agy or codex')
        self.target = target
        self.peer_actor = 'codex' if target == 'agy' else 'agy'
        self.agy_model = agy_model.strip()
        self.install_dir = Path(__file__).resolve().parent

        # Validate control_dir first (must be an existing local dir with no reparse points, outside system roots)
        self.control_dir = canonicalize_local_dir(
            control_dir_raw,
            forbidden_overlap=[self.install_dir],
        )
        # Validate authorized_root (must NOT overlap install_dir or control_dir)
        self.authorized_root = canonicalize_local_dir(
            authorized_root_raw,
            forbidden_overlap=[self.install_dir, self.control_dir],
        )
        self.forbidden_overlap = [self.install_dir, self.control_dir]
        self.store = SessionStore(self.control_dir / 'sessions.sqlite')
        self.task_store = TaskStore(self.control_dir / 'tasks.sqlite')
        # Verify pinned binaries at startup (fail closed immediately)
        self.cli_path, self.cli_sha256 = resolve_pinned_binary(self.target)
        resolve_pinned_binary('codex')  # Required for Windows OS sandbox runner

    async def _resolve_effective_roots(self, ctx: Context | None) -> list[Path]:
        # Re-check authorized_root integrity before every call
        assert_no_reparse_segments(self.authorized_root)
        if ctx is None:
            return [self.authorized_root]
        has_roots_cap = False
        try:
            has_roots_cap = bool(
                ctx.session.check_client_capability(ClientCapabilities(roots=RootsCapability()))
            )
        except Exception:
            has_roots_cap = False
        if not has_roots_cap:
            return [self.authorized_root]
        try:
            res = await ctx.session.list_roots()
        except Exception as exc:
            raise SecurityError('Host advertised MCP roots capability but list_roots failed') from exc
        uris = [str(r.uri) for r in (getattr(res, 'roots', None) or [])]
        return intersect_roots(
            self.authorized_root,
            uris,
            forbidden_overlap=self.forbidden_overlap,
        )

    def _select_cwd(self, requested_cwd: str, effective_roots: list[Path], bound_cwd: str | None) -> Path:
        if bound_cwd is not None:
            resolved_bound = canonicalize_local_dir(bound_cwd, forbidden_overlap=self.forbidden_overlap)
            if not any(is_within(resolved_bound, r) for r in effective_roots):
                raise SecurityError('Bound session cwd is outside current narrowed MCP roots')
            if requested_cwd.strip():
                req_path = canonicalize_local_dir(requested_cwd, forbidden_overlap=self.forbidden_overlap)
                if os.path.normcase(str(req_path)) != os.path.normcase(str(resolved_bound)):
                    raise SecurityError('Cannot switch cwd when resuming a bound session')
            return resolved_bound

        if requested_cwd.strip():
            req_path = canonicalize_local_dir(requested_cwd, forbidden_overlap=self.forbidden_overlap)
            if not any(is_within(req_path, r) for r in effective_roots):
                raise SecurityError('Requested cwd is outside authorized project root / MCP roots intersection')
            return req_path

        if len(effective_roots) == 1:
            return effective_roots[0]
        raise SecurityError('Ambiguous working directory across multiple narrowed roots; specify cwd explicitly')

    def _run_turn(self, *, message: str, worker_cwd: Path, low_tmp: Path,
                  timeout_sec: float, cancel_event: threading.Event | None = None) -> tuple[str, str]:
        env = sanitize_worker_env(low_tmp, include_user_profile=True)
        if self.target == 'agy':
            cmd = [
                str(self.cli_path),
                '--no-server',
                '--disable-slash-commands',
                '--settings', AGY_DENY_ALL_SETTINGS,
                '--print-timeout', f'{max(10, int(timeout_sec))}s',
                '--input-format', 'stream-json',
                '--output-format', 'stream-json',
            ]
            if self.agy_model:
                cmd.extend(['--model', self.agy_model])
            data = (json.dumps({'event': 'user', 'message': {'role': 'user', 'text': message, 'content': message}}) + '\n').encode('utf-8')
        else:
            cmd = [
                str(self.cli_path), 'exec', '--enable', 'respect_system_proxy',
                '--color', 'never',
                '--ephemeral',
                '--sandbox', 'read-only',
                '--no-subagents',
                '--no-read-memories',
                '--ignore-user-config',
                '--ignore-rules',
                '--web-search', 'disabled',
                '--skip-git-repo-check',
                '--disable', 'shell_tool',
                '--disable', 'unified_exec',
                '--disable', 'browser_use',
                '--disable', 'browser_use_external',
                '--disable', 'browser_use_full_cdp_access',
                '--disable', 'computer_use',
                '--disable', 'apps',
                '--disable', 'view_image',
                '--disable', 'sleep_tool',
                '--disable', 'daemon_auto_start',
                '--disable', 'code_mode_host',
                '-c', 'approval_policy="never"',
                '-c', 'features.multi_agent=false',
                '-C', str(worker_cwd),
                '--json',
                '-',
            ]
            data = (message + '\n').encode('utf-8')

        with (_codex_home(self.control_dir) if self.target == 'codex' else nullcontext()) as home:
            if home is not None:
                env['CODEX_HOME'] = str(home)
                env['CODEX_SQLITE_HOME'] = str(home / 'state')
                cmd[2:2] = ['-c', 'log_dir=' + json.dumps(str(home / 'state'))]
            ec, out, _, timed_out = run_restricted_low_il(
                cmd, cwd=worker_cwd, env_dict=env, stdin_bytes=data,
                timeout_sec=timeout_sec + 15.0, cancel_event=cancel_event,
            )
        if timed_out:
            raise ToolError(f'{self.target} timed out after {int(timeout_sec)} seconds.')
        return self._parse_turn(ec, out)

    def _parse_turn(self, ec: int, out: bytes) -> tuple[str, str]:
        answer = sid = ''
        ok = False
        err_msg = ''
        for line in out.splitlines():
            try:
                ev = json.loads(line)
            except (ValueError, UnicodeError):
                continue
            if not isinstance(ev, dict):
                continue
            if self.target == 'agy':
                res = ev.get('result')
                if ev.get('event') == 'result' and isinstance(res, dict):
                    sid = str(res.get('conversation_id') or '')
                    ok = res.get('status') == 'SUCCESS'
                    answer = str(res.get('response') or '')
                    if not ok:
                        raw_e = res.get('error') or res.get('message') or res.get('status') or ''
                        if isinstance(raw_e, dict):
                            raw_e = raw_e.get('message') or json.dumps(raw_e, ensure_ascii=False)
                        err_msg = str(raw_e)
                continue
            kind = ev.get('type')
            if kind == 'thread.started' and isinstance(ev.get('thread_id'), str):
                sid = ev['thread_id']
            elif kind == 'item.completed':
                item = ev.get('item')
                if isinstance(item, dict) and item.get('type') == 'agent_message':
                    answer = str(item.get('text') or '')
            elif kind == 'turn.completed':
                ok = True
            elif kind == 'turn.failed':
                err_obj = ev.get('error')
                if isinstance(err_obj, dict) and err_obj.get('message'):
                    err_msg = str(err_obj['message'])
                elif isinstance(err_obj, str):
                    err_msg = err_obj
            elif kind == 'error':
                msg = str(ev.get('message') or '')
                if msg and not msg.startswith('Reconnecting...'):
                    err_msg = msg
        if ec != 0 or not ok or not answer.strip():
            clean_err = sanitize_error_summary(err_msg)
            suffix = f': {clean_err}' if clean_err else ''
            raise ToolError(f'{self.target} CLI did not return a valid answer (exit {ec}){suffix}.')
        return answer.strip(), sid

    def execute_sync(
        self,
        *,
        prompt: str,
        effective_cwd: Path,
        session_id: str = '',
        timeout_sec: int = 600,
        cancel_event: threading.Event | None = None,
        on_progress=None,
        check_revoked=None,
    ) -> tuple[str, str]:
        """Run a validated task synchronously with OS isolation, returning `(final_answer, bridge_session_id)`."""
        timeout = max(30, min(int(timeout_sec), 1800))
        deadline = time.monotonic() + timeout
        self.cli_path, self.cli_sha256 = resolve_pinned_binary(self.target)
        resolve_pinned_binary('codex')

        bound_session = None
        if session_id.strip():
            bound_session = self.store.validate_resume(
                bridge_session_id=session_id.strip(),
                target=self.target,
                authorized_root=self.authorized_root,
                cli_sha256=self.cli_sha256,
            )
            bound_cwd = canonicalize_local_dir(bound_session['cwd'], forbidden_overlap=self.forbidden_overlap)
            if os.path.normcase(str(bound_cwd)) != os.path.normcase(str(effective_cwd)):
                raise SecurityError('Bound session cwd mismatch')

        effective_cwd = canonicalize_local_dir(str(effective_cwd), forbidden_overlap=self.forbidden_overlap)
        if not is_within(effective_cwd, self.authorized_root):
            raise SecurityError('Effective cwd escaped authorized root')

        runs_dir = self.control_dir / 'runs'
        runs_dir.mkdir(exist_ok=True)
        run_tag = uuid.uuid4().hex[:12]
        worker_cwd = runs_dir / f'w-{run_tag}'
        worker_cwd.mkdir(exist_ok=False)
        disp_tmp = runs_dir / f'tmp-{run_tag}'
        disp_tmp.mkdir(exist_ok=False)
        _set_low_integrity(disp_tmp)

        history = self.store.get_turns(bound_session['bridge_session_id']) if bound_session else []
        native_sid = bound_session['native_session_id'] if bound_session else ''
        loop_transcript = list(history)
        current_input = _build_replay_prompt(history, prompt.strip())

        final_answer = ''
        cev = cancel_event if cancel_event is not None else threading.Event()
        try:
            for step in range(MAX_ACTION_STEPS + 1):
                if cev.is_set() or (check_revoked and check_revoked()):
                    cev.set()
                    raise ToolError('Task cancelled/revoked before model turn.')
                remaining = deadline - time.monotonic()
                if remaining < 5:
                    raise ToolError(f'{self.target} timed out before completing the task.')
                reply, native_sid = self._run_turn(
                    message=current_input,
                    worker_cwd=worker_cwd,
                    low_tmp=disp_tmp,
                    timeout_sec=remaining,
                    cancel_event=cev,
                )

                # Post-turn integrity check: worker_cwd (Medium IL) MUST remain completely empty
                if any(worker_cwd.iterdir()):
                    raise ToolError('Integrity violation: worker scratch directory was modified.')

                action = parse_bridge_action(reply)
                if action is None:
                    final_answer = reply
                    break
                if step >= MAX_ACTION_STEPS:
                    raise ToolError('Exceeded maximum sandboxed action steps per request.')
                if cev.is_set() or (check_revoked and check_revoked()):
                    cev.set()
                    raise ToolError('Task cancelled/revoked before sandbox action.')

                if on_progress:
                    on_progress('sandbox_action_start', {'step': step + 1, 'op': action.get('op')})
                try:
                    assert_no_reparse_segments(self.authorized_root)
                    assert_no_reparse_segments(effective_cwd)
                    action_res = run_sandboxed_action(
                        effective_cwd=effective_cwd,
                        control_dir=self.control_dir,
                        action=action,
                        timeout_sec=min(45.0, max(5.0, deadline - time.monotonic() - 5.0)),
                        cancel_event=cev,
                    )
                except (SecurityError, SandboxExecutionError) as exc:
                    action_res = {'ok': False, 'error': str(exc)}
                if on_progress:
                    on_progress('sandbox_action_done', {'step': step + 1, 'op': action.get('op'), 'ok': bool(action_res.get('ok'))})

                loop_transcript.append({'role': 'assistant', 'content': reply})
                obs = 'Sandbox action result:\n' + json.dumps(action_res, ensure_ascii=False)
                loop_transcript.append({'role': 'user', 'content': obs})
                current_input = _build_replay_prompt(
                    loop_transcript,
                    'Continue the original task using the sandbox action result above. '
                    'Emit another bridge_action JSON if needed, or reply with your final plain-text answer.',
                )
        finally:
            safe_rmtree(worker_cwd)
            safe_rmtree(disp_tmp)

        if cev.is_set() or (check_revoked and check_revoked()):
            raise ToolError('Task cancelled/revoked before finalizing result.')

        if bound_session:
            bridge_sid = bound_session['bridge_session_id']
        else:
            bridge_sid = self.store.create_session(
                target=self.target,
                native_session_id=native_sid or f'bridge-{uuid.uuid4().hex[:12]}',
                authorized_root=self.authorized_root,
                cwd=effective_cwd,
                cli_sha256=self.cli_sha256,
            )
        self.store.append_turn(bridge_sid, 'user', prompt.strip())
        self.store.append_turn(bridge_sid, 'assistant', final_answer)
        return final_answer, bridge_sid

    async def handle_request(
        self,
        *,
        prompt: str,
        cwd: str = '',
        session_id: str = '',
        timeout_sec: int = 600,
        wait_sec: int = 60,
        idempotency_key: str = '',
        ctx: Context | None = None,
    ) -> str:
        if is_nested_worker():
            raise ToolError('Nested requests disabled: worker cannot command back.')
        if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > 48000:
            raise ToolError('Send 1 to 48000 characters.')
        timeout = max(30, min(int(timeout_sec), 1800))
        wait_budget = max(0, min(int(wait_sec), timeout))

        try:
            # Re-verify pinned binaries and full authorization boundary BEFORE queueing
            self.cli_path, self.cli_sha256 = resolve_pinned_binary(self.target)
            resolve_pinned_binary('codex')
            effective_roots = await self._resolve_effective_roots(ctx)

            bound_session = None
            if session_id.strip():
                bound_session = self.store.validate_resume(
                    bridge_session_id=session_id.strip(),
                    target=self.target,
                    authorized_root=self.authorized_root,
                    cli_sha256=self.cli_sha256,
                )
            effective_cwd = self._select_cwd(
                cwd,
                effective_roots,
                bound_session['cwd'] if bound_session else None,
            )
            task, created = self.task_store.submit_task(
                target=self.target,
                commander=self.peer_actor,
                authorized_root=self.authorized_root,
                effective_cwd=effective_cwd,
                prompt=prompt.strip(),
                session_id=session_id.strip(),
                timeout_sec=timeout,
                agy_model=self.agy_model,
                idempotency_key=idempotency_key,
            )
        except (SecurityError, TaskConflictError) as exc:
            raise ToolError(f'Authorization boundary rejected request: {exc}') from None

        tid = task['task_id']
        try:
            await anyio.to_thread.run_sync(lambda: ensure_daemon_running(self.control_dir))
        except Exception as exc:
            raise ToolError(f'Failed to start resident bridge daemon (task {tid}): {exc}') from None

        # Smart hybrid wait: short tasks return directly; long tasks return task_id without stopping daemon
        if wait_budget > 0 and task['status'] not in TERMINAL_STATES:
            wait_deadline = time.monotonic() + wait_budget
            while time.monotonic() < wait_deadline:
                task = self.task_store.get_task(tid)
                if task['status'] in TERMINAL_STATES:
                    break
                await anyio.sleep(0.25)

        if task['status'] == 'completed':
            out = task['result_text'].strip()
            rsid = task['result_session_id']
            if rsid:
                out = f'{out}\n\n[session_id: {rsid}]'
            return f'{out}\n[task_id: {tid}]'
        if task['status'] in ('failed', 'cancelled', 'needs_check'):
            err = task['error_summary'] or f'task ended with status {task["status"]}'
            raise ToolError(f'{self.target} task {tid} {task["status"]}: {err}')

        events = self.task_store.get_events(tid)
        last_ev = events[-1]['event_type'] if events else 'queued'
        dmn_st = self.task_store.get_daemon_state() or {}
        detached = bool(dmn_st.get('detached_from_job', 1))
        survival_note = (
            'Task continues running in the independent background daemon even if this chat disconnects.'
            if detached else
            'Note: Daemon was launched inside a host-managed Job Object; to survive chat disconnect, pre-start once via `cli.py daemon start`.'
        )
        return (
            f'[task_pending] task_id={tid} status={task["status"]} '
            f'commander={task["commander"]}(v{task["commander_version"]}) '
            f'created_new={created} detached={detached} events={len(events)} last_event={last_ev}\n'
            f'{survival_note} '
            f'Use task_status(task_id="{tid}") or the local CLI to inspect progress, cancel, or hand over.'
        )


def build_server(runtime: BridgeRuntime) -> FastMCP:
    app = FastMCP('ask-' + runtime.target)
    if not is_nested_worker():
        target_label = 'Antigravity (AGY CLI)' if runtime.target == 'agy' else 'OpenAI Codex CLI'

        async def ask_tool(
            prompt: str,
            cwd: str = '',
            session_id: str = '',
            timeout_sec: int = 600,
            wait_sec: int = 60,
            idempotency_key: str = '',
            ctx: Context = None,  # type: ignore[assignment]
        ) -> str:
            return await runtime.handle_request(
                prompt=prompt,
                cwd=cwd,
                session_id=session_id,
                timeout_sec=timeout_sec,
                wait_sec=wait_sec,
                idempotency_key=idempotency_key,
                ctx=ctx,
            )

        async def task_status(task_id: str, after_event: int = 0) -> str:
            if is_nested_worker():
                raise ToolError('Nested requests disabled.')
            try:
                task = runtime.task_store.get_task(task_id, authorized_root=runtime.authorized_root)
                events = runtime.task_store.get_events(
                    task_id, after_seq=after_event, authorized_root=runtime.authorized_root
                )
            except TaskNotFoundError as exc:
                raise ToolError(str(exc)) from None
            return json.dumps({
                'task_id': task['task_id'],
                'status': task['status'],
                'target': task['target'],
                'commander': task['commander'],
                'commander_version': task['commander_version'],
                'session_id': task['result_session_id'] or task['session_id'],
                'error_summary': task['error_summary'],
                'result_text': task['result_text'],
                'events': events,
            }, ensure_ascii=False)

        async def task_list(status: str = '', limit: int = 20) -> str:
            if is_nested_worker():
                raise ToolError('Nested requests disabled.')
            rows = runtime.task_store.list_tasks(
                status=status, limit=limit, authorized_root=runtime.authorized_root
            )
            summary = [
                {
                    'task_id': r['task_id'],
                    'status': r['status'],
                    'target': r['target'],
                    'commander': r['commander'],
                    'commander_version': r['commander_version'],
                    'updated_at': r['updated_at'],
                    'error_summary': r['error_summary'],
                }
                for r in rows
            ]
            return json.dumps({'tasks': summary}, ensure_ascii=False)

        async def task_cancel(task_id: str, expected_version: int = 0) -> str:
            if is_nested_worker():
                raise ToolError('Nested requests disabled.')
            try:
                ev = expected_version if int(expected_version) > 0 else None
                task = runtime.task_store.request_cancel(
                    task_id,
                    actor=runtime.peer_actor,
                    expected_version=ev,
                    force=False,
                    authorized_root=runtime.authorized_root,
                )
            except (TaskNotFoundError, TaskConflictError, SecurityError) as exc:
                raise ToolError(str(exc)) from None
            return json.dumps({
                'task_id': task['task_id'],
                'status': task['status'],
                'commander': task['commander'],
                'commander_version': task['commander_version'],
            }, ensure_ascii=False)

        async def task_handover(task_id: str, new_commander: str, expected_version: int) -> str:
            if is_nested_worker():
                raise ToolError('Nested requests disabled.')
            try:
                task = runtime.task_store.handover(
                    task_id,
                    actor=runtime.peer_actor,
                    new_commander=new_commander,
                    expected_version=int(expected_version),
                    force=False,
                    authorized_root=runtime.authorized_root,
                )
            except (TaskNotFoundError, TaskConflictError, SecurityError) as exc:
                raise ToolError(str(exc)) from None
            return json.dumps({
                'task_id': task['task_id'],
                'status': task['status'],
                'commander': task['commander'],
                'commander_version': task['commander_version'],
            }, ensure_ascii=False)

        app.add_tool(
            ask_tool,
            name='ask_' + runtime.target,
            description=(
                f'Delegate a task to {target_label} within the operator-authorized project root via '
                'the resident background daemon (hybrid mode: short tasks return directly within `wait_sec`, '
                'longer tasks return `[task_pending]` with `task_id` and keep running in the background). '
                'Model execution is OS-isolated (Restricted Low-IL / read-only) and all project actions run '
                'inside the offline Windows per-root sandbox. Pass optional `cwd`, `session_id`, `timeout_sec`, '
                '`wait_sec` (default 60; 0 for immediate async), and `idempotency_key`.'
            ),
        )
        if (runtime.control_dir / 'desktop-sessions.json').is_file():
            from desktop_sessions import register
            register(app, runtime)
        app.add_tool(task_status, name='task_status', description='Inspect real task status, result, error, and incremental events.')
        app.add_tool(task_list, name='task_list', description='List recent bridge tasks across clients.')
        app.add_tool(task_cancel, name='task_cancel', description='Revoke and cancel a task owned by the current commander.')
        app.add_tool(task_handover, name='task_handover', description='Atomically transfer task commander ownership using optimistic commander_version.')
    return app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Hardened Codex/AGY MCP stdio bridge')
    parser.add_argument('target', choices=('agy', 'codex'))
    parser.add_argument('--authorized-root', default=os.environ.get('BRIDGE_AUTHORIZED_ROOT', ''))
    parser.add_argument('--control-dir', default=os.environ.get('BRIDGE_CONTROL_DIR', ''))
    parser.add_argument('--agy-model', default=os.environ.get('BRIDGE_AGY_MODEL', ''))
    args = parser.parse_args(argv)

    if not args.authorized_root.strip() or not args.control_dir.strip():
        sys.stderr.write('FAIL CLOSED: --authorized-root and --control-dir are mandatory.\n')
        return 2

    try:
        runtime = BridgeRuntime(
            target=args.target,
            authorized_root_raw=args.authorized_root,
            control_dir_raw=args.control_dir,
            agy_model=args.agy_model,
        )
    except SecurityError as exc:
        sys.stderr.write(f'FAIL CLOSED: {exc}\n')
        return 2

    server = build_server(runtime)
    server.run(transport='stdio')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
