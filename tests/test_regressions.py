"""Regression suite for codex-agy-bridge/src (includes P2 hardening fixes & full isolation edges)."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import unittest.mock as mock

SRC_DIR = Path(__file__).resolve().parent.parent / 'src'
sys.path.insert(0, str(SRC_DIR))

import job_wrapper as job  # noqa: E402
import sandbox_runner as runner  # noqa: E402


def _make_winerr(code: int) -> OSError:
    exc = OSError(code, f'mock winerror {code}')
    exc.winerror = code  # type: ignore[attr-defined]
    return exc


def test_p2_ipv6_offline_probe() -> None:
    """P2-OFFLINE-PROBE-IPV6: IPv6 absent (10047/10043) allowed if IPv4 blocked 10013; non-10013 still blocks."""

    class FakeSock:
        def __init__(self, family, _type, _proto=0):
            self.family = family

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def settimeout(self, _t):
            pass

        def connect(self, _addr):
            if self.family == socket.AF_INET:
                raise _make_winerr(10013)
            raise _make_winerr(10047)  # WSAEAFNOSUPPORT (no IPv6 stack)

    with mock.patch.object(job.socket, 'socket', FakeSock):
        job._require_offline()  # Must pass when IPv4=10013 and IPv6=WSAEAFNOSUPPORT

    class FakeSockBadV6(FakeSock):
        def connect(self, _addr):
            if self.family == socket.AF_INET:
                raise _make_winerr(10013)
            raise _make_winerr(10061)  # WSAECONNREFUSED (not firewall blocked!)

    with mock.patch.object(job.socket, 'socket', FakeSockBadV6):
        try:
            job._require_offline()
        except PermissionError:
            pass
        else:
            raise AssertionError('Non-10013 IPv6 error (10061) must still fail closed!')

    class FakeSockBadV4(FakeSock):
        def connect(self, _addr):
            raise _make_winerr(10047)  # IPv4 must NEVER skip on 10047

    with mock.patch.object(job.socket, 'socket', FakeSockBadV4):
        try:
            job._require_offline()
        except PermissionError:
            pass
        else:
            raise AssertionError('IPv4 10047 must fail closed!')

    print('[PASS] p2_ipv6_offline_probe')


def test_p2_write_partial_dir_delivered(project: Path, control: Path) -> None:
    """P2-WRITE-PARTIAL-DIR: If write_file creates intermediate dirs then fails, host can still read created dirs."""
    # Case 1: In-process unit check where file open raises after safe_subpath creates nested dirs
    local_root = project / 'unit_partial'
    local_root.mkdir()
    delivered: list[Path] = []
    real_open = Path.open

    def fail_xb(self, mode='r', *args, **kwargs):
        if mode == 'xb':
            raise OSError('simulated disk write failure')
        return real_open(self, mode, *args, **kwargs)

    with mock.patch.object(Path, 'open', fail_xb), mock.patch.object(
        job, '_deliver', side_effect=lambda r, items, sid: delivered.extend(items)
    ):
        try:
            job.handle_action(local_root, {
                'op': 'write_file',
                'path': 'deep/mid/file.txt',
                'content': 'abc',
                '_operator_sid': 'S-1-5-21-1-2-3-500',
            })
        except OSError as exc:
            assert 'simulated disk write failure' in str(exc)
        else:
            raise AssertionError('Expected simulated write failure')

    rel_delivered = [str(p.relative_to(local_root)).replace('\\', '/') for p in delivered]
    assert rel_delivered == ['deep', 'deep/mid'], f'Expected created dirs delivered, got {rel_delivered}'

    # Case 2: Real sandbox check where intermediate dirs are created and leaf hits an existing dir/conflict
    # Create a junction/symlink? No, create a real directory inside sandbox then fail writing over a nested dir:
    # Actually create 'sbx_partial/a/b' by passing a path whose parent is created, then fails on reserved/conflict
    # Wait: safe_subpath validates all segments up front, so simulate real sandbox conflict by first creating
    # a nested directory via exec, OR create 'sbx_dir/sub' via write_file where leaf is empty? No, test real host read
    # after a genuine write_file failure: create a real dir 'sbx_dir/sub/clash' via sandbox exec, then write_file to it
    r1 = runner.run_sandboxed_action(
        effective_cwd=project, control_dir=control,
        action={'op': 'write_file', 'path': 'sbx_ok/nested/a.txt', 'content': 'hello'},
    )
    assert r1['ok'] and (project / 'sbx_ok' / 'nested' / 'a.txt').read_text() == 'hello', r1
    # Now try overwriting the existing directory 'sbx_ok/nested' as a file -> must fail cleanly
    r2 = runner.run_sandboxed_action(
        effective_cwd=project, control_dir=control,
        action={'op': 'write_file', 'path': 'sbx_ok/nested', 'content': 'bad'},
    )
    assert not r2['ok'], r2
    assert list((project / 'sbx_ok' / 'nested').iterdir()), 'Host must still read dir after failed write'
    print('[PASS] p2_write_partial_dir_delivered')


def test_p2_exec_early_abort_and_edges(project: Path, control: Path) -> None:
    """P2-JOB-WAIT-AFTER-TERM + isolation06 edge checks."""
    # Unconfined process must fail closed before resuming child, leaving zero marker and cleanly terminating job
    try:
        job._exec_in_child_job(
            [sys.executable, '-I', '-B', '-c', 'open("unsafe", "w").close()'],
            project,
            4.0,
        )
    except PermissionError as err:
        assert 'Offline sandbox' in str(err), err
    else:
        raise AssertionError('Unconfined _exec_in_child_job must raise PermissionError')
    assert not (project / 'unsafe').exists()

    # Invalid paths produce no partial directories
    for bad in ('bad/../x', 'bad/.aws/file', 'bad/file:ext', '/bad/x', 'bad/CON'):
        res = runner.run_sandboxed_action(
            effective_cwd=project, control_dir=control,
            action={'op': 'write_file', 'path': bad, 'content': 'fail'},
        )
        assert not res['ok'], (bad, res)
        assert not (project / 'bad').exists()

    # Nested write, overwrite, bounded read
    for payload in ('hello', 'world'):
        w = runner.run_sandboxed_action(
            effective_cwd=project, control_dir=control,
            action={'op': 'write_file', 'path': 'nested/a/file.txt', 'content': payload},
        )
        assert w['ok'] and (project / 'nested/a/file.txt').read_text() == payload, w
        r = runner.run_sandboxed_action(
            effective_cwd=project, control_dir=control,
            action={'op': 'read_file', 'path': 'nested/a/file.txt', 'max_bytes': 3},
        )
        assert r['ok'] and r['content'] == payload[:3] and r['truncated'] is True, r

    # Longer command (>2s) exercises periodic _require_offline() polling
    ex = runner.run_sandboxed_action(
        effective_cwd=project, control_dir=control,
        action={
            'op': 'exec',
            'argv': [sys.executable, '-I', '-B', '-c', 'import time, pathlib; time.sleep(2.2); pathlib.Path("output").write_text("ok")'],
        },
    )
    assert ex['ok'] and (project / 'output').read_text() == 'ok', ex
    assert not (project / '.bridge_tmp').exists()
    print('[PASS] p2_exec_early_abort_and_edges')


def main() -> int:
    base = Path(tempfile.mkdtemp(prefix='bridge-reg-')).resolve()
    (base / '.verify_run_owner').write_text(base.name, encoding='utf-8')
    project = base / 'project'
    control = base / 'control'
    project.mkdir()
    control.mkdir()
    try:
        test_p2_ipv6_offline_probe()
        test_p2_write_partial_dir_delivered(project, control)
        test_p2_exec_early_abort_and_edges(project, control)
        print('ALL_REGRESSIONS_PASS')
        return 0
    finally:
        shutil.rmtree(base, ignore_errors=True)


if __name__ == '__main__':
    raise SystemExit(main())
