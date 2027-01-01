"""Safe backup, deploy, and rollback helper for codex-agy-bridge."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys

ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = ROOT / 'src'
MODULES = (
    'bridge.py',
    'desktop_sessions.py',
    'cli.py',
    'daemon.py',
    'gui.py',
    'job_wrapper.py',
    'sandbox_runner.py',
    'security.py',
    'session_store.py',
    'task_store.py',
    'win_isolation.py',
)

INSTALL_DIR = Path(os.environ['LOCALAPPDATA']) / 'CodexAgyBridge'
CONTROL_DIR = Path(os.environ['LOCALAPPDATA']) / 'CodexAgyBridgeControl'
AGY_MCP_CFG = Path.home() / '.gemini' / 'config' / 'mcp_config.json'
CODEX_CFG = Path.home() / '.codex' / 'config.toml'


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest().upper()


def _new_args(target: str, authorized_root: str, install_dir: Path, control_dir: Path) -> list[str]:
    return [
        '-I', '-B', '-X', 'utf8',
        str(install_dir / 'bridge.py'),
        target,
        '--authorized-root', authorized_root,
        '--control-dir', str(control_dir),
    ]


def _update_agy_mcp_config(
    authorized_root: str,
    *,
    install_dir: Path,
    control_dir: Path,
    python_exe: str,
    dry_run: bool,
) -> str:
    new_args = _new_args('codex', authorized_root, install_dir, control_dir)
    if AGY_MCP_CFG.is_file():
        data = json.loads(AGY_MCP_CFG.read_text('utf-8'))
        action = 'updated'
    else:
        data = {}
        action = 'created'
    srv = data.setdefault('mcpServers', {}).setdefault('codex_bridge', {})
    old_args = srv.get('args')
    if not srv.get('command'):
        srv['command'] = python_exe
    srv['args'] = new_args
    out = json.dumps(data, ensure_ascii=False, indent=2) + '\n'
    if not dry_run:
        AGY_MCP_CFG.parent.mkdir(parents=True, exist_ok=True)
        AGY_MCP_CFG.write_text(out, encoding='utf-8')
    return f'AGY mcp_config.json ({action}) args: {old_args} -> {new_args}'


def _update_codex_config(
    authorized_root: str,
    *,
    install_dir: Path,
    control_dir: Path,
    python_exe: str,
    dry_run: bool,
) -> str:
    new_args = _new_args('agy', authorized_root, install_dir, control_dir)
    toml_args = 'args = [' + ', '.join(json.dumps(x) for x in new_args) + ']'
    toml_cmd = f'command = {json.dumps(python_exe)}'
    if CODEX_CFG.is_file():
        text = CODEX_CFG.read_text('utf-8')
        pattern = re.compile(
            r'(\[mcp_servers\.agy_bridge\][^\[]*?)(^args\s*=\s*\[[^\n]*\])',
            flags=re.MULTILINE | re.DOTALL,
        )
        m = pattern.search(text)
        if m:
            old_line = m.group(2)
            updated = text[:m.start(2)] + toml_args + text[m.end(2):]
            action = 'updated'
        elif '[mcp_servers.agy_bridge]' in text:
            raise RuntimeError(
                'Found [mcp_servers.agy_bridge] in Codex config.toml but could not locate its args line'
            )
        else:
            sep = '\n\n' if text and not text.endswith('\n\n') else ''
            if text and not text.endswith('\n'):
                sep = '\n\n'
            updated = f'{text}{sep}[mcp_servers.agy_bridge]\n{toml_cmd}\n{toml_args}\n'
            old_line = None
            action = 'appended'
    else:
        updated = f'[mcp_servers.agy_bridge]\n{toml_cmd}\n{toml_args}\n'
        old_line = None
        action = 'created'
    if not dry_run:
        CODEX_CFG.parent.mkdir(parents=True, exist_ok=True)
        CODEX_CFG.write_text(updated, encoding='utf-8')
    return f'Codex config.toml ({action}) args: {old_line} -> {toml_args}'


def backup_current(
    install_dir: Path = INSTALL_DIR,
    *,
    host: str = 'all',
    skip_config: bool = False,
) -> Path | None:
    targets = [install_dir / name for name in MODULES]
    if not skip_config:
        if host in ('all', 'agy'):
            targets.append(AGY_MCP_CFG)
        if host in ('all', 'codex'):
            targets.append(CODEX_CFG)
    existing = [src for src in targets if src.is_file()]
    if not existing:
        return None
    ts = datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
    bdir = install_dir / f'backup-deploy-{ts}'
    suffix = 2
    while bdir.exists():
        bdir = install_dir / f'backup-deploy-{ts}-{suffix}'
        suffix += 1
    bdir.mkdir(parents=True, exist_ok=False)
    manifest: list[dict] = []
    for src in existing:
        dst = bdir / src.name
        shutil.copy2(src, dst)
        orig_sha = sha256_file(src)
        bak_sha = sha256_file(dst)
        if orig_sha != bak_sha:
            raise RuntimeError(f'Backup hash mismatch for {src}')
        manifest.append({
            'name': src.name,
            'path': str(src),
            'bytes': src.stat().st_size,
            'sha256': orig_sha,
        })
    (bdir / 'manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
    return bdir


def do_apply(
    authorized_root: str,
    *,
    dry_run: bool,
    install_dir: Path = INSTALL_DIR,
    control_dir: Path = CONTROL_DIR,
    python_exe: str | None = None,
    host: str = 'all',
    skip_config: bool = False,
) -> int:
    sys.path.insert(0, str(SRC_DIR))
    from security import canonicalize_local_dir

    py_exe = python_exe or sys.executable
    if dry_run:
        canon_install = install_dir.resolve()
        canon_ctrl = control_dir.resolve()
        canon_root = canonicalize_local_dir(authorized_root, forbidden_overlap=[canon_install, canon_ctrl])
    else:
        from security import assert_no_reparse_segments

        install_dir.mkdir(parents=True, exist_ok=True)
        control_dir.mkdir(parents=True, exist_ok=True)
        canon_install = install_dir.resolve()
        assert_no_reparse_segments(canon_install)
        canon_ctrl = canonicalize_local_dir(str(control_dir), forbidden_overlap=[canon_install])
        canon_root = canonicalize_local_dir(authorized_root, forbidden_overlap=[canon_install, canon_ctrl])

    print(f'Mode: {"DRY-RUN" if dry_run else "APPLY"}')
    print(f'Install dir : {canon_install}')
    print(f'Control dir : {canon_ctrl}')
    print(f'Auth root   : {canon_root}')
    print(f'Python      : {py_exe}')

    if not dry_run:
        bdir = backup_current(canon_install, host=host, skip_config=skip_config)
        if bdir:
            print(f'Backup saved: {bdir}')
        else:
            print('Backup saved: none (fresh install)')
        for name in MODULES:
            src = SRC_DIR / name
            dst = canon_install / name
            shutil.copy2(src, dst)
            assert sha256_file(src) == sha256_file(dst), f'Hash mismatch after copy: {name}'
            print(f'Deployed {name} ({sha256_file(dst)[:12]})')
    else:
        for name in MODULES:
            src = SRC_DIR / name
            print(f'Would deploy {name} ({sha256_file(src)[:12]})')

    if skip_config:
        print('Skipped host MCP config updates (--skip-config).')
        return 0

    if host in ('all', 'agy'):
        print(_update_agy_mcp_config(
            str(canon_root),
            install_dir=canon_install,
            control_dir=canon_ctrl,
            python_exe=py_exe,
            dry_run=dry_run,
        ))
    if host in ('all', 'codex'):
        print(_update_codex_config(
            str(canon_root),
            install_dir=canon_install,
            control_dir=canon_ctrl,
            python_exe=py_exe,
            dry_run=dry_run,
        ))
    return 0


def do_rollback(backup_dir: str) -> int:
    bdir = Path(backup_dir).resolve()
    manifest = json.loads((bdir / 'manifest.json').read_text('utf-8'))
    present_names = {entry['name'] for entry in manifest}
    inferred_install_dir = bdir.parent
    for entry in manifest:
        src = bdir / entry['name']
        dst = Path(entry['path'])
        assert sha256_file(src) == entry['sha256'], f'Corrupted backup file: {src}'
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        assert sha256_file(dst) == entry['sha256'], f'Restore hash mismatch: {dst}'
        print(f'Restored {dst} ({entry["sha256"][:12]})')
    for name in MODULES:
        if name not in present_names:
            extra = inferred_install_dir / name
            if extra.is_file():
                extra.unlink()
                print(f'Removed newly added module {extra}')
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description='Deploy or rollback codex-agy-bridge')
    sub = parser.add_subparsers(dest='cmd', required=True)
    p_app = sub.add_parser('apply')
    p_app.add_argument('--authorized-root', required=True)
    p_app.add_argument('--install-dir', default=str(INSTALL_DIR))
    p_app.add_argument('--control-dir', default=str(CONTROL_DIR))
    p_app.add_argument('--python', dest='python_exe', default=None)
    p_app.add_argument('--host', choices=('all', 'agy', 'codex'), default='all')
    p_app.add_argument('--skip-config', action='store_true')
    p_app.add_argument('--dry-run', action='store_true')
    p_rb = sub.add_parser('rollback')
    p_rb.add_argument('backup_dir')
    args = parser.parse_args()
    if args.cmd == 'apply':
        return do_apply(
            args.authorized_root,
            dry_run=args.dry_run,
            install_dir=Path(args.install_dir),
            control_dir=Path(args.control_dir),
            python_exe=args.python_exe,
            host=args.host,
            skip_config=args.skip_config,
        )
    return do_rollback(args.backup_dir)


if __name__ == '__main__':
    raise SystemExit(main())
