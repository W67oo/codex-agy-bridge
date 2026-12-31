"""Automated tests for BridgeGuiController and native tkinter GUI smoke rendering."""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

SRC_DIR = Path(__file__).resolve().parent.parent / 'src'
sys.path.insert(0, str(SRC_DIR))

from gui import BridgeGuiController  # noqa: E402
from security import SecurityError  # noqa: E402


def main() -> int:
    base = Path(tempfile.mkdtemp(prefix='bridge-gui-test-')).resolve()
    (base / '.verify_run_owner').write_text(base.name, encoding='utf-8')
    proj = base / 'project'
    outside = base / 'outside'
    ctrl_dir = base / 'control'
    for d in (proj, outside, ctrl_dir):
        d.mkdir()
    try:
        ctrl = BridgeGuiController(control_dir=ctrl_dir, authorized_root=proj)

        # 1. Reject outside authorized_root submission
        try:
            ctrl.submit_task(target='agy', cwd_raw=str(outside), prompt='should fail')
        except SecurityError:
            pass
        else:
            raise AssertionError('GUI controller must reject cwd outside authorized_root')

        # 2. Seed a task directly in TaskStore (avoid launching daemon in unit check) & test handover/cancel/snapshot
        t, _ = ctrl.store.submit_task(
            target='agy', commander='codex', authorized_root=proj, effective_cwd=proj,
            prompt='GUI test task',
        )
        tid = t['task_id']
        snap = ctrl.fetch_snapshot()
        assert len(snap['tasks']) == 1 and snap['tasks'][0]['task_id'] == tid

        t_ho = ctrl.force_handover(tid, 'agy')
        assert t_ho['commander'] == 'agy' and t_ho['commander_version'] == 2

        t_ca = ctrl.force_cancel(tid)
        assert t_ca['status'] == 'cancelled'

        det = ctrl.fetch_detail(tid)
        assert det['task']['status'] == 'cancelled' and len(det['events']) >= 3

        # 3. Real tkinter smoke test (creates Tk window, applies dark ttk theme, loads SQLite data, renders frame, exits 0)
        r = subprocess.run(
            [
                sys.executable, '-I', '-B', '-X', 'utf8',
                str(SRC_DIR / 'gui.py'),
                '--control-dir', str(ctrl_dir),
                '--authorized-root', str(proj),
                '--smoke-test',
            ],
            capture_output=True, text=True, timeout=20,
        )
        assert r.returncode == 0 and 'GUI_SMOKE_TEST_PASS' in r.stdout, (r.returncode, r.stdout, r.stderr)
        print('[PASS] test_gui_controller_and_tk_smoke', flush=True)
        return 0
    finally:
        shutil.rmtree(base, ignore_errors=True)


if __name__ == '__main__':
    raise SystemExit(main())
