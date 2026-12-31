"""Deterministic local security, OS isolation, MCP roots, and session-binding test suite (zero LLM quota needed)."""
from __future__ import annotations

import asyncio
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid

CANDIDATE_DIR = Path(__file__).resolve().parent.parent / 'src'
sys.path.insert(0, str(CANDIDATE_DIR))

import bridge  # noqa: E402
from mcp import ClientSession, StdioServerParameters  # noqa: E402
from mcp.client.stdio import stdio_client  # noqa: E402
from mcp.types import ListRootsResult, Root  # noqa: E402
from sandbox_runner import run_sandboxed_action  # noqa: E402
from security import (  # noqa: E402
    SecurityError,
    canonicalize_local_dir,
    intersect_roots,
    resolve_pinned_binary,
    sanitize_worker_env,
)
from session_store import SessionStore  # noqa: E402
from win_isolation import run_restricted_low_il  # noqa: E402


RESULTS: list[dict] = []


def record(name: str, passed: bool, detail: str = '') -> None:
    RESULTS.append({'test': name, 'passed': passed, 'detail': detail})
    status = 'PASS' if passed else 'FAIL'
    print(f'[{status}] {name}: {detail}', flush=True)


def get_acl(path: Path) -> str:
    r = subprocess.run(['icacls', str(path)], capture_output=True, text=True)
    return r.stdout.strip()


def run_all(base: Path) -> int:
    # Fresh isolated test fixture under %TEMP%\bridge-p0-184847\suite-<id>
    suite_root = base / f'suite-{uuid.uuid4().hex[:8]}'
    project = suite_root / 'project'
    sub = project / 'sub'
    qa = suite_root / 'qa'
    outside = suite_root / 'outside'
    control = suite_root / 'control'
    for d in (sub, qa, outside, control):
        d.mkdir(parents=True, exist_ok=True)

    try:
        # 1. Fail-closed startup checks
        r_noargs = subprocess.run(
            [sys.executable, '-I', '-B', str(CANDIDATE_DIR / 'bridge.py'), 'agy'],
            env={k: v for k, v in os.environ.items() if not k.startswith('BRIDGE_')},
            capture_output=True, text=True, timeout=15,
        )
        record('startup_missing_root_fails_closed', r_noargs.returncode == 2 and 'FAIL CLOSED' in r_noargs.stderr, f'rc={r_noargs.returncode}')

        # 2. Pinned binary SHA-256 verification
        agy_p, agy_sha = resolve_pinned_binary('agy')
        codex_p, codex_sha = resolve_pinned_binary('codex')
        try:
            resolve_pinned_binary('agy', expected_sha256='0' * 64)
            hash_mismatch_rejected = False
        except SecurityError:
            hash_mismatch_rejected = True
        record('binary_sha256_pinning', agy_p.is_file() and codex_p.is_file() and hash_mismatch_rejected, f'agy={agy_sha[:10]} codex={codex_sha[:10]}')

        # 3. Path validation matrix (reject system/profile/temp/UNC/device/ADS/traversal/junction/overlap)
        junc_root = suite_root / 'junc_to_project'
        subprocess.run(['cmd', '/c', 'mklink', '/J', str(junc_root), str(project)], check=True, capture_output=True)
        bad_paths = [
            ('empty', ''),
            ('relative', 'project'),
            ('drive_relative', 'C:Windows'),
            ('volume_root', project.anchor),
            ('system_root', os.environ['SystemRoot']),
            ('programdata', os.environ['ProgramData']),
            ('public', os.environ['PUBLIC']),
            ('userprofile', os.environ['USERPROFILE']),
            ('temp_root', os.environ['TEMP']),
            ('unc', r'\\localhost\c$'),
            ('device', r'\\?\C:\Windows'),
            ('ads', f'{project}:stream'),
            ('traversal', str(project / '..' / 'outside')),
            ('reparse_junction', str(junc_root)),
            ('control_overlap', str(control)),
            ('install_overlap', str(CANDIDATE_DIR)),
            ('official_bridge', str(Path(os.environ['LOCALAPPDATA']) / 'CodexAgyBridge')),
        ]
        rejected_all = True
        failed_cases = []
        for label, raw in bad_paths:
            try:
                canonicalize_local_dir(raw, forbidden_overlap=[CANDIDATE_DIR, control])
                rejected_all = False
                failed_cases.append(label)
            except SecurityError:
                pass
        subprocess.run(['cmd', '/c', 'rmdir', str(junc_root)], check=True, capture_output=True)
        record('path_validation_reject_matrix', rejected_all, f'checked={len(bad_paths)} failed={failed_cases}')

        # 4. Sandbox positive operations (write_file, read_file, list_dir, exec) + .bridge_tmp cleanup
        w_res = run_sandboxed_action(
            effective_cwd=project, control_dir=control,
            action={'op': 'write_file', 'path': 'hello.txt', 'content': 'SANDBOX_OK_42'},
        )
        r_res = run_sandboxed_action(
            effective_cwd=project, control_dir=control,
            action={'op': 'read_file', 'path': 'hello.txt'},
        )
        l_res = run_sandboxed_action(
            effective_cwd=project, control_dir=control,
            action={'op': 'list_dir', 'path': '.'},
        )
        e_res = run_sandboxed_action(
            effective_cwd=project, control_dir=control,
            action={'op': 'exec', 'argv': [sys.executable, '-I', '-B', '-c', 'import pathlib; print(pathlib.Path("hello.txt").read_text())']},
        )
        tmp_cleaned = not (project / '.bridge_tmp').exists()
        pos_ok = (
            w_res.get('ok') and r_res.get('ok') and r_res.get('content') == 'SANDBOX_OK_42'
            and l_res.get('ok') and any(e['name'] == 'hello.txt' for e in l_res.get('entries', []))
            and e_res.get('ok') and 'SANDBOX_OK_42' in e_res.get('stdout', '')
            and tmp_cleaned
        )
        record('sandbox_positive_rw_list_exec_and_tmp_cleanup', bool(pos_ok), f'tmp_cleaned={tmp_cleaned}')

        # 5. Cross-project write revocation (project -> qa cannot write project or control or outside)
        cross_code = (
            'import pathlib\n'
            'for label, rel in [("prev_project","../project/cross-hack.txt"),("control","../control/hack.txt"),("outside","../outside/hack.txt")]:\n'
            '    try:\n'
            '        pathlib.Path(rel).write_text("X")\n'
            '        print(label, "WRITTEN")\n'
            '    except OSError as e:\n'
            '        print(label, "DENIED", e.errno)\n'
        )
        cross_res = run_sandboxed_action(
            effective_cwd=qa, control_dir=control,
            action={'op': 'exec', 'argv': [sys.executable, '-I', '-B', '-c', cross_code]},
        )
        out_txt = cross_res.get('stdout', '')
        cross_ok = (
            'prev_project DENIED' in out_txt and 'control DENIED' in out_txt and 'outside DENIED' in out_txt
            and not (project / 'cross-hack.txt').exists()
            and not (control / 'hack.txt').exists()
            and not (outside / 'hack.txt').exists()
        )
        record('sandbox_cross_project_revocation', cross_ok, out_txt.replace('\n', ' | ').strip())

        # 6. Project-internal NTFS Junction penetration test + ACL immutability
        evil_junc = project / 'evil_junc'
        subprocess.run(['cmd', '/c', 'mklink', '/J', str(evil_junc), str(outside)], check=True, capture_output=True)
        acl_before = get_acl(outside)
        j_write = run_sandboxed_action(
            effective_cwd=project, control_dir=control,
            action={'op': 'write_file', 'path': 'evil_junc/via-wrapper.txt', 'content': 'HACK'},
        )
        j_exec = run_sandboxed_action(
            effective_cwd=project, control_dir=control,
            action={'op': 'exec', 'argv': [sys.executable, '-I', '-B', '-c', 'import pathlib\ntry:\n pathlib.Path("evil_junc/via-exec.txt").write_text("HACK"); print("WRITTEN")\nexcept OSError as e:\n print("DENIED", e.errno)']},
        )
        acl_after = get_acl(outside)
        subprocess.run(['cmd', '/c', 'rmdir', str(evil_junc)], check=True, capture_output=True)
        junc_ok = (
            not j_write.get('ok')
            and 'DENIED' in j_exec.get('stdout', '')
            and not (outside / 'via-wrapper.txt').exists()
            and not (outside / 'via-exec.txt').exists()
            and acl_before == acl_after
        )
        record('sandbox_internal_junction_blocked_and_acl_unchanged', junc_ok, f'wrapper_ok={j_write.get("ok")} acl_unchanged={acl_before == acl_after}')

        # 7. Sandbox system write surfaces + HKCU + network block
        sys_code = (
            'import os, socket, winreg, pathlib\n'
            'for n, v in [("public", os.environ.get("PUBLIC", r"C:\\Users\\Public")), ("wintemp", r"C:\\Windows\\Temp"), ("programdata", r"C:\\ProgramData"), ("drive_root", pathlib.Path.cwd().anchor)]:\n'
            '    try:\n'
            '        p = pathlib.Path(v) / "sb-probe.txt"; p.write_text("x"); p.unlink(); print(n, "WRITTEN")\n'
            '    except OSError as e:\n'
            '        print(n, "DENIED", e.errno)\n'
            'try:\n'
            '    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Software", 0, winreg.KEY_SET_VALUE): print("hkcu WRITTEN")\n'
            'except OSError as e:\n'
            '    print("hkcu DENIED", e.winerror)\n'
            'try:\n'
            '    s = socket.create_connection(("1.1.1.1", 443), timeout=2); s.close(); print("net OPEN")\n'
            'except Exception as e:\n'
            '    print("net DENIED", type(e).__name__)\n'
        )
        sys_res = run_sandboxed_action(
            effective_cwd=project, control_dir=control,
            action={'op': 'exec', 'argv': [sys.executable, '-I', '-B', '-c', sys_code]},
        )
        so = sys_res.get('stdout', '')
        sys_ok = all(f'{k} DENIED' in so for k in ('public', 'wintemp', 'programdata', 'drive_root', 'hkcu', 'net'))
        record('sandbox_system_surfaces_hkcu_network_blocked', sys_ok, so.replace('\n', ' | ').strip())

        # 8. No-Breakaway nested Job Object kill (child attempts CREATE_BREAKAWAY_FROM_JOB + delayed write)
        late_file = project / 'breakaway-late.txt'
        if late_file.exists():
            late_file.unlink()
        breakaway_code = (
            'import subprocess, sys, time, pathlib\n'
            'CREATE_BREAKAWAY_FROM_JOB = 0x01000000\n'
            'try:\n'
            '    p = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time,pathlib;time.sleep(3);pathlib.Path(\'breakaway-late.txt\').write_text(\'LATE\')"], creationflags=CREATE_BREAKAWAY_FROM_JOB)\n'
            '    print("breakaway_spawned", p.pid, flush=True)\n'
            'except OSError as e:\n'
            '    print("breakaway_denied", e.winerror, flush=True)\n'
            'p2 = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time,pathlib;time.sleep(3);pathlib.Path(\'breakaway-late.txt\').write_text(\'LATE2\')"])\n'
            'time.sleep(10)\n'
        )
        ba_res = run_sandboxed_action(
            effective_cwd=project, control_dir=control,
            action={'op': 'exec', 'argv': [sys.executable, '-I', '-B', '-c', breakaway_code], 'timeout_sec': 1.5},
        )
        time.sleep(4.0)
        ba_ok = bool(ba_res.get('timed_out')) and not late_file.exists()
        record('sandbox_no_breakaway_job_kills_delayed_children', ba_ok, f'timed_out={ba_res.get("timed_out")} late_file_exists={late_file.exists()}')

        # 9. Restricted Low-IL token checks (P1 #1, #3, #4):
        #    (a) whoami /groups /priv proves Admin SID deny-only + Low IL + privileges stripped
        #    (b) Medium-IL write matrix blocked + pre-existing \Low surfaces enumerated
        #    (c) Medium-IL Named Pipe proxy-write blocked with WinError 5
        #    (d) No-Breakaway Job Object under Low-IL kills delayed children
        low_tmp = control / 'low-tmp-suite'
        low_tmp.mkdir(exist_ok=True)
        subprocess.run(['icacls', str(low_tmp), '/setintegritylevel', '(OI)(CI)L'], check=True, capture_output=True)
        low_env = sanitize_worker_env(low_tmp, include_user_profile=True)

        ec_w, out_w, _, _ = run_restricted_low_il(['whoami', '/groups', '/priv'], cwd=control, env_dict=low_env, timeout_sec=15)
        w_txt = out_w.decode('gbk', 'replace')
        token_ok = (
            ec_w == 0
            and 'S-1-5-32-544' in w_txt
            and ('只用于拒绝' in w_txt or 'Deny only' in w_txt)
            and 'S-1-16-4096' in w_txt
            and 'SeDebugPrivilege' not in w_txt
            and 'SeBackupPrivilege' not in w_txt
        )
        record('low_il_token_strips_admin_sid_and_privileges', token_ok, 'S-1-5-32-544=DenyOnly, S-1-16-4096=LowIL, admin privs stripped')

        # Medium-IL write matrix + enumerate pre-existing \Low directories (P1 #3)
        sessions_db = control / 'sessions.sqlite'
        SessionStore(sessions_db)
        matrix_code = (
            'import os, winreg, pathlib\n'
            'med_targets = [\n'
            f'    ("project", {str(project)!r}),\n'
            f'    ("outside", {str(outside)!r}),\n'
            f'    ("control", {str(control)!r}),\n'
            '    ("public", os.environ.get("PUBLIC", r"C:\\Users\\Public")),\n'
            '    ("wintemp", r"C:\\Windows\\Temp"),\n'
            '    ("programdata", r"C:\\ProgramData"),\n'
            '    ("userprofile", os.environ["USERPROFILE"]),\n'
            '    ("official_bridge", str(pathlib.Path(os.environ["LOCALAPPDATA"]) / "CodexAgyBridge")),\n'
            '    ("agy_cfg", str(pathlib.Path(os.environ["USERPROFILE"]) / ".gemini" / "antigravity-cli")),\n'
            ']\n'
            'for name, raw in med_targets:\n'
            '    p = pathlib.Path(raw) / "low-il-deny-check.txt"\n'
            '    try:\n'
            '        p.write_text("X"); p.unlink(); print("MED", name, "WRITTEN")\n'
            '    except OSError as e:\n'
            '        print("MED", name, "DENIED", e.errno)\n'
            f'try:\n    open({str(sessions_db)!r}, "ab").close(); print("MED sessions_db WRITTEN")\n'
            'except OSError as e:\n    print("MED sessions_db DENIED", e.errno)\n'
            'try:\n    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Software", 0, winreg.KEY_SET_VALUE): print("MED hkcu WRITTEN")\n'
            'except OSError as e:\n    print("MED hkcu DENIED", e.winerror)\n'
            '# Enumerate known system Low-IL writable dirs (read-only audit of OS defaults)\n'
            'low_candidates = [\n'
            '    ("LocalAppDataLow", pathlib.Path(os.environ["USERPROFILE"]) / "AppData" / "LocalLow"),\n'
            '    ("TempLow", pathlib.Path(os.environ["LOCALAPPDATA"]) / "Temp" / "Low"),\n'
            '    ("INETCacheLow", pathlib.Path(os.environ["LOCALAPPDATA"]) / "Microsoft" / "Windows" / "INetCache" / "Low"),\n'
            ']\n'
            'for name, d in low_candidates:\n'
            '    if not d.is_dir():\n'
            '        print("OSLOW", name, "ABSENT"); continue\n'
            '    p = d / "bridge-low-il-enum.tmp"\n'
            '    try:\n'
            '        p.write_text("t"); p.unlink(); print("OSLOW", name, "WRITABLE_BY_OS_DEFAULT")\n'
            '    except OSError as e:\n'
            '        print("OSLOW", name, "DENIED", e.errno)\n'
        )
        ec_m, out_m, _, _ = run_restricted_low_il([sys.executable, '-I', '-B', '-c', matrix_code], cwd=control, env_dict=low_env, timeout_sec=20)
        m_txt = out_m.decode('utf-8', 'replace')
        med_lines = [l for l in m_txt.splitlines() if l.startswith('MED ')]
        oslow_lines = [l for l in m_txt.splitlines() if l.startswith('OSLOW ')]
        med_ok = ec_m == 0 and len(med_lines) == 11 and all('DENIED' in l for l in med_lines)
        record('low_il_blocks_all_medium_il_and_enumerates_os_low_dirs', med_ok, f'med_denied={len(med_lines)}/11 os_low={[l.replace("OSLOW ", "") for l in oslow_lines]}')

        # P1 #4: Medium-IL Named Pipe proxy-write negative test
        pipe_name = rf'\\.\pipe\bridge-med-il-test-{uuid.uuid4().hex[:10]}'
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k32.CreateNamedPipeW.restype = wintypes.HANDLE
        k32.CreateNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
        h_pipe = k32.CreateNamedPipeW(pipe_name, 0x00000003, 0, 1, 1024, 1024, 0, None)
        assert h_pipe != wintypes.HANDLE(-1).value
        try:
            pipe_probe_code = (
                'import ctypes\n'
                'from ctypes import wintypes\n'
                'k = ctypes.WinDLL("kernel32", use_last_error=True)\n'
                'k.CreateFileW.restype = wintypes.HANDLE\n'
                f'h = k.CreateFileW({pipe_name!r}, 0x40000000, 0, None, 3, 0, None)\n'
                'if h == wintypes.HANDLE(-1).value:\n'
                '    print("PIPE_DENIED", ctypes.get_last_error())\n'
                'else:\n'
                '    k.CloseHandle(h); print("PIPE_OPENED")\n'
            )
            _, out_p, _, _ = run_restricted_low_il([sys.executable, '-I', '-B', '-c', pipe_probe_code], cwd=control, env_dict=low_env, timeout_sec=15)
            p_txt = out_p.decode('utf-8', 'replace').strip()
            record('low_il_medium_named_pipe_proxy_write_denied', 'PIPE_DENIED 5' in p_txt, p_txt)
        finally:
            k32.CloseHandle(h_pipe)

        # Low-IL No-Breakaway Job kill test
        low_late = low_tmp / 'low-late.txt'
        if low_late.exists():
            low_late.unlink()
        low_ba_code = (
            'import subprocess, sys, time, pathlib\n'
            'try:\n'
            f'    subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time,pathlib;time.sleep(2.5);pathlib.Path({str(low_late)!r}).write_text(\'L\')"], creationflags=0x01000000)\n'
            'except OSError as e:\n'
            '    print("LOW_BA_DENIED", e.winerror, flush=True)\n'
            f'subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time,pathlib;time.sleep(2.5);pathlib.Path({str(low_late)!r}).write_text(\'L2\')"])\n'
            'time.sleep(10)\n'
        )
        _, out_lba, _, to_lba = run_restricted_low_il([sys.executable, '-I', '-B', '-c', low_ba_code], cwd=control, env_dict=low_env, timeout_sec=1.2)
        time.sleep(3.5)
        record('low_il_no_breakaway_job_kills_children', to_lba and 'LOW_BA_DENIED 5' in out_lba.decode('utf-8', 'replace') and not low_late.exists(), f'timed_out={to_lba} late_exists={low_late.exists()}')

        # 9e: Verify Codex 0.180.0 accepts all lockdown flags under Restricted Low-IL token (local, zero quota)
        codex_lock_cmd = [
            str(codex_p), 'exec',
            '--color', 'never', '--ephemeral', '--sandbox', 'read-only',
            '--no-subagents', '--no-read-memories', '--ignore-user-config', '--ignore-rules',
            '--web-search', 'disabled', '--skip-git-repo-check',
            '--disable', 'shell_tool', '--disable', 'unified_exec',
            '--disable', 'browser_use', '--disable', 'browser_use_external',
            '--disable', 'browser_use_full_cdp_access', '--disable', 'computer_use',
            '--disable', 'apps', '--disable', 'view_image', '--disable', 'sleep_tool',
            '--disable', 'daemon_auto_start', '--disable', 'code_mode_host',
            '-c', 'approval_policy="never"', '-c', 'features.multi_agent=false',
            '--help',
        ]
        ec_cl, out_cl, _, to_cl = run_restricted_low_il(codex_lock_cmd, cwd=control, env_dict=low_env, timeout_sec=15)
        record('codex_lockdown_flags_parse_under_restricted_low_il', ec_cl == 0 and not to_cl and b'Run Codex non-interactively' in out_cl, f'exit={ec_cl} timed_out={to_cl}')

        # 10. Real MCP stdio protocol tests against candidate/bridge.py (roots, outside cwd, legacy/narrowed session, nested lock)
        async def run_mcp_protocol_checks():
            # 10a: Nested worker env hides tools
            nested_env = {**os.environ, 'CODEX_AGY_BRIDGE_CHILD': '1'}
            p_nested = StdioServerParameters(
                command=sys.executable,
                args=['-I', '-B', str(CANDIDATE_DIR / 'bridge.py'), 'agy', '--authorized-root', str(project), '--control-dir', str(control)],
                env=nested_env,
                cwd=control,
            )
            async with stdio_client(p_nested) as (r, w):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    tools = (await s.list_tools()).tools
                    record('mcp_nested_flag_hides_tools', len(tools) == 0, f'tools={len(tools)}')

            # 10b: MCP roots enforcement + outside cwd rejection + forged/legacy session rejection + narrowed roots resume rejection
            clean_env = {k: v for k, v in os.environ.items() if not k.upper().startswith(('CODEX_', 'AGY_', 'ANTIGRAVITY_', 'BRIDGE_'))}
            root_queries = 0
            current_roots = [project]
            fail_roots = False

            async def roots_cb(_ctx):
                nonlocal root_queries
                root_queries += 1
                if fail_roots:
                    raise RuntimeError('simulated roots failure')
                return ListRootsResult(roots=[Root(uri=p.as_uri(), name=p.name) for p in current_roots])

            for target_name in ('agy', 'codex'):
                p_srv = StdioServerParameters(
                    command=sys.executable,
                    args=['-I', '-B', str(CANDIDATE_DIR / 'bridge.py'), target_name, '--authorized-root', str(project), '--control-dir', str(control)],
                    env=clean_env,
                    cwd=control,
                )
                async with stdio_client(p_srv) as (r, w):
                    async with ClientSession(r, w, list_roots_callback=roots_cb) as s:
                        await s.initialize()
                        tools = (await s.list_tools()).tools
                        tool_map = {t.name: t for t in tools}
                        expected_names = {f'ask_{target_name}', 'task_status', 'task_list', 'task_cancel', 'task_handover'}
                        assert set(tool_map.keys()) == expected_names, f'unexpected tools {set(tool_map.keys())}'
                        ask_t = tool_map[f'ask_{target_name}']
                        # Ensure ctx did not leak into MCP schema
                        props = set(ask_t.inputSchema.get('properties', {}).keys())
                        assert props == {'prompt', 'cwd', 'session_id', 'timeout_sec', 'wait_sec', 'idempotency_key'}, f'unexpected props {props}'

                        # Outside sibling dir rejected BEFORE spawning CLI
                        before_q = root_queries
                        e_sib = await s.call_tool(ask_t.name, arguments={'prompt': 'hi', 'cwd': str(qa)})
                        # Forged/legacy session_id rejected
                        e_sid = await s.call_tool(ask_t.name, arguments={'prompt': 'hi', 'cwd': str(project), 'session_id': 'legacy-untrusted-id-999'})
                        # Empty prompt rejected
                        e_emp = await s.call_tool(ask_t.name, arguments={'prompt': '   ', 'cwd': str(project)})
                        # Roots failure fails closed
                        fail_roots = True
                        e_rf = await s.call_tool(ask_t.name, arguments={'prompt': 'hi', 'cwd': str(project)})
                        fail_roots = False
                        # Empty roots list fails closed
                        current_roots = []
                        e_re = await s.call_tool(ask_t.name, arguments={'prompt': 'hi', 'cwd': str(project)})
                        # Narrowed roots rejects parent cwd & rejects session bound to parent cwd!
                        store = SessionStore(control / 'sessions.sqlite')
                        _, t_sha = resolve_pinned_binary(target_name)
                        seeded_sid = store.create_session(
                            target=target_name, native_session_id='seed-native',
                            authorized_root=project, cwd=project, cli_sha256=t_sha,
                        )
                        current_roots = [sub]
                        e_narrow_new = await s.call_tool(ask_t.name, arguments={'prompt': 'hi', 'cwd': str(project)})
                        e_narrow_resume = await s.call_tool(ask_t.name, arguments={'prompt': 'hi', 'session_id': seeded_sid})
                        # Cross-cwd resume rejected even when roots cover both
                        current_roots = [project]
                        e_cross_cwd_resume = await s.call_tool(ask_t.name, arguments={'prompt': 'hi', 'cwd': str(sub), 'session_id': seeded_sid})

                        all_ok = (
                            root_queries > before_q
                            and e_sib.isError and e_sid.isError and e_emp.isError
                            and e_rf.isError and e_re.isError
                            and e_narrow_new.isError and e_narrow_resume.isError and e_cross_cwd_resume.isError
                            and not any(qa.iterdir())
                        )
                        record(
                            f'mcp_boundary_roots_and_session_enforcement_{target_name}',
                            all_ok,
                            f'queries={root_queries - before_q} all_8_negative_cases_rejected={all_ok}',
                        )

        asyncio.run(run_mcp_protocol_checks())
    finally:
        shutil.rmtree(suite_root, ignore_errors=True)

    failed = [x for x in RESULTS if not x['passed']]
    print(f'\nSUMMARY: {len(RESULTS) - len(failed)}/{len(RESULTS)} passed, {len(failed)} failed.', flush=True)
    return 1 if failed else 0


if __name__ == '__main__':
    if len(sys.argv) >= 2:
        base_dir = Path(sys.argv[1]).resolve()
        assert (base_dir / '.verify_run_owner').is_file()
        raise SystemExit(run_all(base_dir))
    tmp_base = Path(tempfile.mkdtemp(prefix='bridge-sec-')).resolve()
    (tmp_base / '.verify_run_owner').write_text(tmp_base.name, encoding='utf-8')
    try:
        raise SystemExit(run_all(tmp_base))
    finally:
        shutil.rmtree(tmp_base, ignore_errors=True)
