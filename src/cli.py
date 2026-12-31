"""Unified local terminal CLI for codex-agy-bridge (shares SQLite TaskStore & Daemon with MCP)."""
from __future__ import annotations

import argparse
import datetime
import json
import os
from pathlib import Path
import sys
import time

_SRC_DIR = str(Path(__file__).resolve().parent)
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from daemon import (
    CREATE_BREAKAWAY_FROM_JOB,
    CREATE_NEW_PROCESS_GROUP,
    CREATE_NO_WINDOW,
    DETACHED_PROCESS,
    ensure_daemon_running,
    is_daemon_healthy,
    is_pid_alive,
)
import subprocess
from security import SecurityError, canonicalize_local_dir, is_within
from task_store import TERMINAL_STATES, TaskConflictError, TaskNotFoundError, TaskStore

DEFAULT_CONTROL_DIR = Path(os.environ.get('LOCALAPPDATA', '')) / 'CodexAgyBridgeControl'


def _fmt_ts(ts: float | None) -> str:
    if not ts:
        return '-'
    return datetime.datetime.fromtimestamp(float(ts)).strftime('%Y-%m-%d %H:%M:%S')


def _emit(data, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return
    if isinstance(data, str):
        print(data)
    else:
        print(json.dumps(data, ensure_ascii=False, indent=2))


def _resolve_control_dir(raw: str) -> Path:
    p = Path(raw).expanduser()
    p.mkdir(parents=True, exist_ok=True)
    return canonicalize_local_dir(str(p), forbidden_overlap=[Path(__file__).resolve().parent])


def cmd_daemon(args, control_dir: Path, store: TaskStore) -> int:
    if args.daemon_cmd == 'start':
        st = ensure_daemon_running(control_dir, max_workers=args.max_workers)
        if args.json:
            _emit({'ok': True, 'daemon': st}, as_json=True)
        else:
            print(f"Daemon running: id={st['daemon_id']} pid={st['pid']} max_workers={st['max_workers']}")
        return 0
    if args.daemon_cmd == 'status':
        st = is_daemon_healthy(store)
        raw = store.get_daemon_state()
        payload = {'running': st is not None, 'daemon': st or raw}
        if args.json:
            _emit(payload, as_json=True)
        else:
            if st:
                print(f"RUNNING id={st['daemon_id']} pid={st['pid']} heartbeat={_fmt_ts(st['heartbeat_at'])}")
            else:
                print('STOPPED')
        return 0
    if args.daemon_cmd == 'stop':
        raw = store.get_daemon_state()
        if not raw or not is_pid_alive(int(raw.get('pid') or 0)):
            _emit({'ok': True, 'stopped': True, 'note': 'already stopped'} if args.json else 'Daemon already stopped.', as_json=args.json)
            return 0
        store.request_daemon_stop()
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if not is_pid_alive(int(raw['pid'])):
                break
            time.sleep(0.2)
        alive = is_pid_alive(int(raw['pid']))
        payload = {'ok': not alive, 'stopped': not alive, 'pid': raw['pid']}
        if args.json:
            _emit(payload, as_json=True)
        else:
            print('Daemon stopped.' if not alive else f"Daemon pid={raw['pid']} still draining; re-check status.")
        return 0 if not alive else 1
    return 2


def cmd_list(args, store: TaskStore) -> int:
    rows = store.list_tasks(status=args.status, limit=args.limit)
    if args.json:
        _emit({'tasks': rows}, as_json=True)
        return 0
    if not rows:
        print('No tasks found.')
        return 0
    print(f"{'TASK_ID':<18} {'STATUS':<12} {'TARGET':<7} {'CMD(v)':<10} {'UPDATED':<19} SUMMARY")
    for r in rows:
        cmd_v = f"{r['commander']}(v{r['commander_version']})"
        summary = (r['error_summary'] or r['result_text'] or r['prompt']).replace('\n', ' ')[:50]
        print(f"{r['task_id']:<18} {r['status']:<12} {r['target']:<7} {cmd_v:<10} {_fmt_ts(r['updated_at']):<19} {summary}")
    return 0


def cmd_status(args, store: TaskStore) -> int:
    task = store.get_task(args.task_id)
    events = store.get_events(args.task_id, after_seq=args.after_event)
    payload = {'task': task, 'events': events}
    if args.json:
        _emit(payload, as_json=True)
        return 0
    print(f"Task      : {task['task_id']}  ({task['status']})")
    print(f"Target    : {task['target']}   Commander: {task['commander']} (v{task['commander_version']})")
    print(f"CWD       : {task['effective_cwd']}")
    print(f"Session   : {task['result_session_id'] or task['session_id'] or '-'}")
    print(f"Created   : {_fmt_ts(task['created_at'])}   Updated: {_fmt_ts(task['updated_at'])}")
    if task['error_summary']:
        print(f"Error     : {task['error_summary']}")
    if task['result_text']:
        print('--- Result ---')
        print(task['result_text'])
    if events:
        print('--- Events ---')
        for ev in events:
            print(f"  #{ev['seq']} [{_fmt_ts(ev['created_at'])}] {ev['event_type']} by {ev['actor']} (v{ev['commander_version']}) {json.dumps(ev['detail'], ensure_ascii=False)}")
    return 0


def cmd_cancel(args, store: TaskStore) -> int:
    # Local user terminal has supreme override when --force is set (default True for user CLI unless --expected-version specified)
    force = args.force or (args.expected_version is None)
    task = store.request_cancel(
        args.task_id,
        actor='user',
        expected_version=args.expected_version,
        force=force,
    )
    if args.wait > 0 and task['status'] not in TERMINAL_STATES:
        deadline = time.monotonic() + args.wait
        while time.monotonic() < deadline:
            task = store.get_task(args.task_id)
            if task['status'] in TERMINAL_STATES:
                break
            time.sleep(0.2)
    if args.json:
        _emit({'ok': True, 'task': task}, as_json=True)
    else:
        print(f"Task {task['task_id']} -> {task['status']} (commander={task['commander']} v{task['commander_version']})")
    return 0


def cmd_handover(args, store: TaskStore) -> int:
    force = args.force or (args.expected_version is None)
    task = store.handover(
        args.task_id,
        actor='user',
        new_commander=args.to,
        expected_version=args.expected_version,
        force=force,
    )
    if args.json:
        _emit({'ok': True, 'task': task}, as_json=True)
    else:
        print(f"Task {task['task_id']} handed over -> commander={task['commander']} (v{task['commander_version']})")
    return 0


def cmd_submit(args, control_dir: Path, store: TaskStore) -> int:
    install_dir = Path(__file__).resolve().parent
    auth_root = canonicalize_local_dir(args.authorized_root, forbidden_overlap=[install_dir, control_dir])
    cwd = canonicalize_local_dir(args.cwd or str(auth_root), forbidden_overlap=[install_dir, control_dir])
    if not is_within(cwd, auth_root):
        raise SecurityError('cwd is outside authorized_root')

    task, created = store.submit_task(
        target=args.target,
        commander='user',
        authorized_root=auth_root,
        effective_cwd=cwd,
        prompt=args.prompt,
        session_id=args.session_id,
        timeout_sec=args.timeout_sec,
        agy_model=args.agy_model,
        idempotency_key=args.idempotency_key,
    )
    ensure_daemon_running(control_dir)

    if args.wait > 0 and task['status'] not in TERMINAL_STATES:
        deadline = time.monotonic() + args.wait
        while time.monotonic() < deadline:
            task = store.get_task(task['task_id'])
            if task['status'] in TERMINAL_STATES:
                break
            time.sleep(0.25)

    payload = {'created': created, 'task': task}
    if args.json:
        _emit(payload, as_json=True)
    else:
        print(f"Task {task['task_id']} ({'new' if created else 'existing'}) status={task['status']}")
        if task['status'] == 'completed':
            print(task['result_text'])
            if task['result_session_id']:
                print(f"\n[session_id: {task['result_session_id']}]")
        elif task['error_summary']:
            print(f"Error: {task['error_summary']}")
    return 0 if task['status'] in ('queued', 'running', 'completed') else 1


def _detect_authorized_root() -> str:
    env_val = os.environ.get('BRIDGE_AUTHORIZED_ROOT', '').strip()
    if env_val:
        return env_val
    mcp_cfg = Path.home() / '.gemini' / 'config' / 'mcp_config.json'
    if mcp_cfg.is_file():
        try:
            args = json.loads(mcp_cfg.read_text('utf-8')).get('mcpServers', {}).get('codex_bridge', {}).get('args', [])
            if '--authorized-root' in args:
                idx = args.index('--authorized-root')
                if idx + 1 < len(args) and str(args[idx + 1]).strip():
                    return str(args[idx + 1]).strip()
        except Exception:
            pass
    return ''


def cmd_gui(args, control_dir: Path) -> int:
    gui_script = Path(__file__).resolve().with_name('gui.py')
    pyw = Path(sys.executable).with_name('pythonw.exe')
    exe = str(pyw) if pyw.is_file() else sys.executable
    auth_root = args.authorized_root.strip() or _detect_authorized_root()
    if not auth_root:
        raise SecurityError('Missing --authorized-root (or BRIDGE_AUTHORIZED_ROOT env / deployed MCP config).')
    cmd = [
        exe, '-I', '-B', '-X', 'utf8', str(gui_script),
        '--control-dir', str(control_dir),
        '--authorized-root', auth_root,
    ]
    flags = CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS
    try:
        proc = subprocess.Popen(cmd, cwd=str(control_dir), creationflags=flags | CREATE_BREAKAWAY_FROM_JOB, close_fds=True)
    except OSError:
        proc = subprocess.Popen(cmd, cwd=str(control_dir), creationflags=flags, close_fds=True)
    if args.json:
        _emit({'ok': True, 'pid': proc.pid}, as_json=True)
    else:
        print(f'GUI launched (pid={proc.pid})')
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Codex-AGY Bridge unified task CLI')
    parser.add_argument('--control-dir', default=os.environ.get('BRIDGE_CONTROL_DIR', str(DEFAULT_CONTROL_DIR)))
    parser.add_argument('--json', action='store_true', help='Machine-readable JSON output')
    sub = parser.add_subparsers(dest='cmd', required=True)

    p_d = sub.add_parser('daemon', help='Manage resident background daemon')
    p_d.add_argument('daemon_cmd', choices=('start', 'status', 'stop'))
    p_d.add_argument('--max-workers', type=int, default=2)

    p_l = sub.add_parser('list', help='List tasks')
    p_l.add_argument('--status', default='')
    p_l.add_argument('--limit', type=int, default=20)

    p_s = sub.add_parser('status', help='Inspect task status and events')
    p_s.add_argument('task_id')
    p_s.add_argument('--after-event', type=int, default=0)

    p_log = sub.add_parser('logs', help='Alias for status --after-event')
    p_log.add_argument('task_id')
    p_log.add_argument('--after-event', type=int, default=0)

    p_c = sub.add_parser('cancel', help='Cancel/revoke a task')
    p_c.add_argument('task_id')
    p_c.add_argument('--expected-version', type=int, default=None)
    p_c.add_argument('--force', action='store_true')
    p_c.add_argument('--wait', type=float, default=5.0)

    p_h = sub.add_parser('handover', help='Transfer task commander')
    p_h.add_argument('task_id')
    p_h.add_argument('--to', required=True, choices=('agy', 'codex', 'user'))
    p_h.add_argument('--expected-version', type=int, default=None)
    p_h.add_argument('--force', action='store_true')

    p_sub = sub.add_parser('submit', help='Submit a task to the background daemon')
    p_sub.add_argument('--target', required=True, choices=('agy', 'codex'))
    p_sub.add_argument('--authorized-root', required=True)
    p_sub.add_argument('--cwd', default='')
    p_sub.add_argument('--prompt', required=True)
    p_sub.add_argument('--session-id', default='')
    p_sub.add_argument('--timeout-sec', type=int, default=600)
    p_sub.add_argument('--agy-model', default='')
    p_sub.add_argument('--idempotency-key', default='')
    p_sub.add_argument('--wait', type=float, default=60.0)

    p_gui = sub.add_parser('gui', help='Launch native desktop GUI console')
    p_gui.add_argument('--authorized-root', default='')

    args = parser.parse_args(argv)
    try:
        control_dir = _resolve_control_dir(args.control_dir)
        store = TaskStore(control_dir / 'tasks.sqlite')
        if args.cmd == 'daemon':
            return cmd_daemon(args, control_dir, store)
        if args.cmd == 'list':
            return cmd_list(args, store)
        if args.cmd in ('status', 'logs'):
            return cmd_status(args, store)
        if args.cmd == 'cancel':
            return cmd_cancel(args, store)
        if args.cmd == 'handover':
            return cmd_handover(args, store)
        if args.cmd == 'submit':
            return cmd_submit(args, control_dir, store)
        if args.cmd == 'gui':
            return cmd_gui(args, control_dir)
        return 2
    except (SecurityError, TaskConflictError, TaskNotFoundError, RuntimeError) as exc:
        if args.json:
            _emit({'ok': False, 'error': str(exc)}, as_json=True)
        else:
            sys.stderr.write(f'ERROR: {exc}\n')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
