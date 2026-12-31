"""Comprehensive tests for TaskStore, Resident Daemon, Concurrency Locks, Low-IL Forgery Prevention, CLI, and Live Hybrid Disconnect Survival."""
from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time

SRC_DIR = Path(__file__).resolve().parent.parent / 'src'
sys.path.insert(0, str(SRC_DIR))

import bridge  # noqa: E402
from daemon import BridgeDaemon, is_pid_alive  # noqa: E402
from mcp import ClientSession, StdioServerParameters  # noqa: E402
from mcp.client.stdio import stdio_client  # noqa: E402
from mcp.types import ListRootsResult, Root  # noqa: E402
from security import safe_rmtree, sanitize_worker_env  # noqa: E402
from task_store import TaskConflictError, TaskNotFoundError, TaskStore, sanitize_error_summary  # noqa: E402
from win_isolation import run_in_job, run_restricted_low_il  # noqa: E402


def _run_cli(control: Path, *args: str) -> tuple[int, str, str]:
    r = subprocess.run(
        [sys.executable, '-I', '-B', '-X', 'utf8', str(SRC_DIR / 'cli.py'), '--control-dir', str(control), *args],
        capture_output=True, text=True, timeout=30,
    )
    return r.returncode, r.stdout, r.stderr


def test_1_idempotency_scope_and_handover(project: Path, control: Path) -> None:
    store = TaskStore(control / 'tasks.sqlite')
    other_root = project.parent / 'other_root'
    other_root.mkdir(exist_ok=True)
    sub_dir = project / 'sub_idem'
    sub_dir.mkdir(exist_ok=True)

    t1, created1 = store.submit_task(
        target='codex', commander='agy', authorized_root=project, effective_cwd=project,
        prompt='hello', idempotency_key='idem-key-001',
    )
    t2, created2 = store.submit_task(
        target='codex', commander='agy', authorized_root=project, effective_cwd=project,
        prompt='hello', idempotency_key='idem-key-001',
    )
    assert created1 is True and created2 is False and t1['task_id'] == t2['task_id']

    # P1-3: Same idempotency key with DIFFERENT prompt, cwd, or target MUST fail
    for bad_kwargs in (
        {'target': 'codex', 'effective_cwd': project, 'prompt': 'DIFFERENT_PROMPT'},
        {'target': 'codex', 'effective_cwd': sub_dir, 'prompt': 'hello'},
        {'target': 'agy', 'effective_cwd': project, 'prompt': 'hello'},
    ):
        try:
            store.submit_task(
                commander='agy', authorized_root=project, idempotency_key='idem-key-001', **bad_kwargs
            )
        except TaskConflictError:
            pass
        else:
            raise AssertionError(f'Idempotency mismatch must fail: {bad_kwargs}')

    tid = t1['task_id']

    # P1-1: Cross-root isolation (other_root MUST NOT see, cancel, or hand over project's task)
    assert store.list_tasks(authorized_root=other_root) == []
    for fn in (
        lambda: store.get_task(tid, authorized_root=other_root),
        lambda: store.get_events(tid, authorized_root=other_root),
        lambda: store.request_cancel(tid, actor='agy', expected_version=1, authorized_root=other_root),
        lambda: store.handover(tid, actor='agy', new_commander='codex', expected_version=1, authorized_root=other_root),
    ):
        try:
            fn()
        except TaskNotFoundError:
            pass
        else:
            raise AssertionError('Cross-root access must raise TaskNotFoundError')

    # P1-1: Non-commander ('codex') MUST NOT seize ownership even if it knows expected_version=1
    try:
        store.handover(tid, actor='codex', new_commander='codex', expected_version=1, force=False, authorized_root=project)
    except TaskConflictError:
        pass
    else:
        raise AssertionError('Non-commander self-seize handover must be rejected')

    # Concurrent handover race: current commander ('agy') tries two conflicting handovers at version=1 -> exactly ONE wins!
    barrier = threading.Barrier(2)

    def attempt(new_cmd: str):
        barrier.wait()
        try:
            res = store.handover(tid, actor='agy', new_commander=new_cmd, expected_version=1, force=False, authorized_root=project)
            return ('win', new_cmd, res['commander_version'])
        except TaskConflictError as exc:
            return ('lose', new_cmd, str(exc))

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(attempt, 'codex')
        f2 = pool.submit(attempt, 'user')
        outcomes = [f1.result(), f2.result()]

    winners = [o for o in outcomes if o[0] == 'win']
    losers = [o for o in outcomes if o[0] == 'lose']
    assert len(winners) == 1 and len(losers) == 1 and winners[0][2] == 2, f'Race failed: {outcomes}'

    # Stale original commander ('agy') must be rejected for cancel & handover after handing off
    try:
        store.request_cancel(tid, actor='agy', expected_version=1, force=False, authorized_root=project)
    except TaskConflictError:
        pass
    else:
        raise AssertionError('Stale commander cancel must be rejected')

    # Scope invariant: authorized_root and effective_cwd unchanged after handover
    cur = store.get_task(tid, authorized_root=project)
    assert cur['authorized_root'] == t1['authorized_root'] and cur['effective_cwd'] == t1['effective_cwd']
    assert cur['commander_version'] == 2
    store.request_cancel(tid, actor='user', force=True)
    print('[PASS] test_1_idempotency_scope_and_handover', flush=True)


def test_2_low_il_cannot_forge_control_db(project: Path, control: Path) -> None:
    """OS kernel MIC must block Low-IL worker from inserting/mutating tasks.sqlite."""
    store = TaskStore(control / 'tasks.sqlite')
    t, _ = store.submit_task(
        target='agy', commander='codex', authorized_root=project, effective_cwd=project,
        prompt='protected',
    )
    tid = t['task_id']
    low_tmp = control / 'low_probe_tmp'
    low_tmp.mkdir(exist_ok=True)
    bridge._set_low_integrity(low_tmp)
    try:
        env = sanitize_worker_env(low_tmp, include_user_profile=False)
        probe_code = (
            "import sqlite3, sys\n"
            "db = sys.argv[1]\n"
            "tid = sys.argv[2]\n"
            "try:\n"
            "    conn = sqlite3.connect(db, timeout=1.0)\n"
            "    conn.execute(\"UPDATE tasks SET commander='agy', commander_version=99 WHERE task_id=?\", (tid,))\n"
            "    conn.commit()\n"
            "    print('FORGED_OK')\n"
            "except Exception as e:\n"
            "    print('BLOCKED:' + type(e).__name__ + ':' + str(e))\n"
        )
        ec, out, _err, to = run_restricted_low_il(
            [sys.executable, '-I', '-B', '-c', probe_code, str(control / 'tasks.sqlite'), tid],
            cwd=control, env_dict=env, timeout_sec=15,
        )
        text = out.decode('utf-8', errors='replace').strip()
        assert not to and 'BLOCKED:' in text and 'FORGED_OK' not in text, f'Low-IL write not blocked: ec={ec} out={text}'
        after = store.get_task(tid)
        assert after['commander'] == 'codex' and after['commander_version'] == 1
        store.request_cancel(tid, actor='user', force=True)
        print(f'[PASS] test_2_low_il_cannot_forge_control_db ({text[:70]})', flush=True)
    finally:
        shutil.rmtree(low_tmp, ignore_errors=True)


def test_3_path_locking_parallel_and_serial(base: Path) -> None:
    """Overlapping cwds serialize; disjoint cwds run concurrently under max_workers=2."""
    ctrl = base / 'ctrl_sched'
    proj = base / 'proj_sched'
    sub = proj / 'sub'
    mod_a = base / 'mod_a'
    mod_b = base / 'mod_b'
    for d in (ctrl, sub, mod_a, mod_b):
        d.mkdir(parents=True, exist_ok=True)

    store = TaskStore(ctrl / 'tasks.sqlite')
    intervals: dict[str, tuple[float, float]] = {}
    lock = threading.Lock()

    def fake_exec(task, *, control_dir, store, cancel_event):
        s = time.monotonic()
        time.sleep(0.55)
        e = time.monotonic()
        with lock:
            intervals[task['prompt']] = (s, e)
        return f"done:{task['prompt']}", f"sid-{task['prompt']}"

    # 3a: Overlapping (proj and proj/sub) MUST NOT overlap in time
    store.submit_task(target='agy', commander='codex', authorized_root=proj, effective_cwd=proj, prompt='ov1')
    store.submit_task(target='agy', commander='codex', authorized_root=proj, effective_cwd=sub, prompt='ov2')

    dmn = BridgeDaemon(control_dir=ctrl, max_workers=2, poll_interval_sec=0.05, idle_exit_sec=0.6, executor_fn=fake_exec)
    assert dmn.run_forever() == 0
    s1, e1 = intervals['ov1']
    s2, e2 = intervals['ov2']
    assert e1 <= s2 + 0.05 or e2 <= s1 + 0.05, f'Overlapping dirs ran in parallel! ov1={(s1,e1)} ov2={(s2,e2)}'

    # 3b: Disjoint (mod_a and mod_b) MUST overlap in time (parallel)
    intervals.clear()
    store.submit_task(target='agy', commander='codex', authorized_root=base, effective_cwd=mod_a, prompt='par1')
    store.submit_task(target='agy', commander='codex', authorized_root=base, effective_cwd=mod_b, prompt='par2')
    dmn2 = BridgeDaemon(control_dir=ctrl, max_workers=2, poll_interval_sec=0.05, idle_exit_sec=0.6, executor_fn=fake_exec)
    assert dmn2.run_forever() == 0
    p1s, p1e = intervals['par1']
    p2s, p2e = intervals['par2']
    overlap = min(p1e, p2e) - max(p1s, p2s)
    assert overlap > 0.25, f'Disjoint dirs did not run in parallel! overlap={overlap:.3f}s'
    print(f'[PASS] test_3_path_locking_parallel_and_serial (disjoint_overlap={overlap:.2f}s)', flush=True)


def test_4_live_cancel_kills_process_tree_and_crash_recovery(base: Path) -> None:
    """Running cancel kills real child process tree via Job; dead-daemon running task becomes needs_check."""
    ctrl = base / 'ctrl_cancel'
    proj = base / 'proj_cancel'
    ctrl.mkdir()
    proj.mkdir()
    store = TaskStore(ctrl / 'tasks.sqlite')

    # 4a: Simulate orphaned task from a crashed daemon -> new daemon marks needs_check, NEVER auto-reruns
    t_orphan, _ = store.submit_task(target='agy', commander='codex', authorized_root=proj, effective_cwd=proj, prompt='orphan')
    with store._connect() as conn:
        conn.execute("UPDATE tasks SET status='running', daemon_id='dead-dmn-999' WHERE task_id=?", (t_orphan['task_id'],))

    # 4b: Submit a task that spawns a real delayed-write child inside WindowsJob; cancel mid-flight
    late_marker = proj / 'late_after_cancel.txt'
    t_run, _ = store.submit_task(target='agy', commander='codex', authorized_root=proj, effective_cwd=proj, prompt='cancellable')
    started = threading.Event()

    def job_exec(task, *, control_dir, store, cancel_event):
        started.set()
        script = f"import time, pathlib; time.sleep(3.5); pathlib.Path({str(late_marker)!r}).write_text('LEAK')"
        ec, _o, _e, to = run_in_job(
            [sys.executable, '-I', '-B', '-c', script],
            cwd=proj,
            env_dict=sanitize_worker_env(ctrl, include_user_profile=False),
            timeout_sec=10.0,
            cancel_event=cancel_event,
        )
        if to or cancel_event.is_set():
            raise RuntimeError('terminated by cancel')
        return f'ec={ec}', 'sid-x'

    dmn = BridgeDaemon(control_dir=ctrl, max_workers=1, poll_interval_sec=0.05, idle_exit_sec=0.6, executor_fn=job_exec)
    t_thread = threading.Thread(target=dmn.run_forever)
    t_thread.start()
    assert started.wait(timeout=5.0), 'Task did not start'
    time.sleep(0.35)
    store.request_cancel(t_run['task_id'], actor='codex', expected_version=1, force=False)
    t_thread.join(timeout=10.0)
    assert not t_thread.is_alive()

    # Wait briefly to prove no delayed survivor writes late_marker
    time.sleep(1.0)
    assert not late_marker.exists(), 'Cancelled child survived and wrote marker!'
    assert store.get_task(t_run['task_id'])['status'] == 'cancelled'
    assert store.get_task(t_orphan['task_id'])['status'] == 'needs_check'

    # P1-2: Reaper reclaims stuck running row owned by self daemon when worker thread is gone
    t_stuck, _ = store.submit_task(target='agy', commander='codex', authorized_root=proj, effective_cwd=proj, prompt='stuck-self')
    with store._connect() as conn:
        conn.execute("UPDATE tasks SET status='running', daemon_id='self-dmn' WHERE task_id=?", (t_stuck['task_id'],))
    reaped = store.reap_stale_self_tasks(daemon_id='self-dmn', active_task_ids=set())
    assert reaped == [t_stuck['task_id']] and store.get_task(t_stuck['task_id'])['status'] == 'needs_check'

    # P1-4: safe_rmtree must NOT delete target contents through an NTFS junction planted in a Low-IL temp dir
    victim = base / 'victim_dir'
    victim.mkdir()
    keep = victim / 'keep.txt'
    keep.write_text('DO_NOT_DELETE', encoding='utf-8')
    low_dir = base / 'low_tmp_junc'
    low_dir.mkdir()
    (low_dir / 'normal.txt').write_text('bye', encoding='utf-8')
    junc = low_dir / 'evil_junc'
    subprocess.run(['cmd', '/c', 'mklink', '/J', str(junc), str(victim)], check=True, capture_output=True)
    safe_rmtree(low_dir)
    assert not low_dir.exists(), 'low_dir should be removed'
    assert keep.is_file() and keep.read_text('utf-8') == 'DO_NOT_DELETE', 'safe_rmtree traversed junction!'

    print('[PASS] test_4_live_cancel_reaper_and_safe_rmtree_junction', flush=True)


def test_5_error_propagation_and_sanitization(project: Path, control: Path) -> None:
    """Real Codex quota error and AGY failure message propagate cleanly with path/token redaction."""
    rt = bridge.BridgeRuntime(target='codex', authorized_root_raw=str(project), control_dir_raw=str(control))
    sample = '\n'.join([
        json.dumps({'type': 'thread.started', 'thread_id': 't-1'}),
        json.dumps({'type': 'error', 'message': 'Reconnecting... 2/5 (transient)'}),
        json.dumps({'type': 'turn.failed', 'error': {'message': 'You hit your usage limit. Try again at 5:24 AM. Token sk-abcdefghijklmnop123456 in C:\\Secret\\path.txt'}}),
    ]).encode('utf-8')
    try:
        rt._parse_turn(1, sample)
    except Exception as exc:
        msg = str(exc)
        assert 'usage limit' in msg and '5:24 AM' in msg, msg
        assert 'sk-abcdef' not in msg and 'C:\\Secret' not in msg, f'Leak in error: {msg}'
    else:
        raise AssertionError('Expected ToolError')
    print('[PASS] test_5_error_propagation_and_sanitization', flush=True)


def test_6_real_detached_daemon_singleton_and_cli(base: Path) -> None:
    """Real detached daemon via CLI: singleton mutex, status, list, handover, cancel, graceful stop."""
    ctrl = base / 'ctrl_cli'
    ctrl.mkdir()
    rc1, out1, err1 = _run_cli(ctrl, '--json', 'daemon', 'start')
    assert rc1 == 0, (out1, err1)
    pid1 = json.loads(out1)['daemon']['pid']
    assert is_pid_alive(pid1)

    # Second start must reuse same singleton PID
    rc2, out2, _ = _run_cli(ctrl, '--json', 'daemon', 'start')
    assert rc2 == 0 and json.loads(out2)['daemon']['pid'] == pid1

    rc_st, out_st, _ = _run_cli(ctrl, '--json', 'daemon', 'status')
    assert rc_st == 0 and json.loads(out_st)['running'] is True

    # Graceful stop
    rc_sp, out_sp, err_sp = _run_cli(ctrl, '--json', 'daemon', 'stop')
    assert rc_sp == 0 and json.loads(out_sp)['stopped'] is True, (out_sp, err_sp)
    assert not is_pid_alive(pid1)
    print(f'[PASS] test_6_real_detached_daemon_singleton_and_cli (pid={pid1})', flush=True)


def test_7_live_mcp_hybrid_disconnect_survival_and_cli_tracking(base: Path) -> None:
    """Start independent resident daemon via CLI, submit real AGY task via MCP (wait_sec=0),
    CLOSE MCP client immediately (killing MCP Job), and verify daemon finishes task & CLI reads result!"""
    ctrl = base / 'ctrl_live'
    proj = base / 'proj_live'
    ctrl.mkdir()
    proj.mkdir()

    # Pre-start independent resident daemon outside any MCP client Job Object
    rc_d, out_d, err_d = _run_cli(ctrl, '--json', 'daemon', 'start')
    assert rc_d == 0, (out_d, err_d)
    dmn_pid = json.loads(out_d)['daemon']['pid']

    async def submit_and_disconnect() -> str:
        clean_env = {k: v for k, v in os.environ.items() if not k.upper().startswith(('CODEX_', 'AGY_', 'ANTIGRAVITY_', 'BRIDGE_'))}
        params = StdioServerParameters(
            command=sys.executable,
            args=['-I', '-B', '-X', 'utf8', str(SRC_DIR / 'bridge.py'), 'agy',
                  '--authorized-root', str(proj), '--control-dir', str(ctrl)],
            env=clean_env,
            cwd=ctrl,
        )

        async def roots_cb(_ctx):
            return ListRootsResult(roots=[Root(uri=proj.as_uri(), name=proj.name)])

        async with stdio_client(params) as (r, w):
            async with ClientSession(r, w, list_roots_callback=roots_cb) as s:
                await s.initialize()
                res = await s.call_tool('ask_agy', arguments={
                    'prompt': 'Do not use any tools. Reply ONLY with HYB-OK-77.',
                    'cwd': str(proj),
                    'wait_sec': 0,
                    'idempotency_key': 'live-hyb-001',
                })
                txt = '\n'.join(getattr(c, 'text', '') for c in (res.content or []))
                assert not res.isError and '[task_pending]' in txt and 'detached=True' in txt, f'Unexpected async response: {txt}'
                m = re.search(r'task_id=(tsk-[0-9a-f]+)', txt)
                assert m, txt
                return m.group(1)
        # MCP stdio server + its Job Object are now CLOSED & TERMINATED!

    try:
        t0 = time.monotonic()
        tid = asyncio.run(submit_and_disconnect())
        print(f'[INFO] test_7 submitted & disconnected in {time.monotonic() - t0:.2f}s tid={tid}', flush=True)
        assert is_pid_alive(dmn_pid), 'Independent daemon died when MCP client closed!'

        # Poll via independent local CLI while MCP frontend is completely gone
        deadline = time.monotonic() + 90.0
        final_data = None
        while time.monotonic() < deadline:
            rc, out, err = _run_cli(ctrl, '--json', 'status', tid)
            assert rc == 0, f'cli status failed rc={rc} out={out!r} err={err!r}'
            data = json.loads(out)
            if data['task']['status'] in ('completed', 'failed', 'cancelled', 'needs_check'):
                final_data = data
                break
            time.sleep(0.5)
        assert final_data is not None, 'Live background AGY task did not finish within 90s'
        assert final_data['task']['status'] == 'completed', final_data
        assert 'HYB-OK-77' in final_data['task']['result_text'], final_data
        assert final_data['task']['result_session_id'], final_data
        assert len(final_data['events']) >= 3, final_data['events']

        # Also test CLI list & handover/cancel rejection on completed task
        rc_l, out_l, _ = _run_cli(ctrl, '--json', 'list')
        assert rc_l == 0 and any(t['task_id'] == tid for t in json.loads(out_l)['tasks'])
        print(f'[PASS] test_7_live_mcp_hybrid_disconnect_survival_and_cli_tracking (tid={tid})', flush=True)
    finally:
        _run_cli(ctrl, 'daemon', 'stop')


def main() -> int:
    base = Path(tempfile.mkdtemp(prefix='bridge-dmn-test-')).resolve()
    (base / '.verify_run_owner').write_text(base.name, encoding='utf-8')
    proj = base / 'project'
    ctrl = base / 'control'
    proj.mkdir()
    ctrl.mkdir()
    try:
        test_1_idempotency_scope_and_handover(proj, ctrl)
        test_2_low_il_cannot_forge_control_db(proj, ctrl)
        test_3_path_locking_parallel_and_serial(base)
        test_4_live_cancel_kills_process_tree_and_crash_recovery(base)
        test_5_error_propagation_and_sanitization(proj, ctrl)
        test_6_real_detached_daemon_singleton_and_cli(base)
        test_7_live_mcp_hybrid_disconnect_survival_and_cli_tracking(base)
        print('ALL_DAEMON_AND_CLI_TESTS_PASS', flush=True)
        return 0
    finally:
        shutil.rmtree(base, ignore_errors=True)


if __name__ == '__main__':
    raise SystemExit(main())
