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


def _new_args(target: str, authorized_root: str) -> list[str]:
    return [
        '-I', '-B', '-X', 'utf8',
        str(INSTALL_DIR / 'bridge.py'),
        target,
        '--authorized-root', authorized_root,
        '--control-dir', str(CONTROL_DIR),
    ]


def _update_agy_mcp_config(authorized_root: str, *, dry_run: bool) -> str:
    data = json.loads(AGY_MCP_CFG.read_text('utf-8'))
    srv = data.setdefault('mcpServers', {}).setdefault('codex_bridge', {})
    new_args = _new_args('codex', authorized_root)
    old_args = srv.get('args')
    srv['args'] = new_args
    out = json.dumps(data, ensure_ascii=False, indent=2) + '\n'
    if not dry_run:
        AGY_MCP_CFG.write_text(out, encoding='utf-8')
    return f'AGY mcp_config.json args: {old_args} -> {new_args}'


def _update_codex_config(authorized_root: str, *, dry_run: bool) -> str:
    text = CODEX_CFG.read_text('utf-8')
    new_args = _new_args('agy', authorized_root)
    toml_args = 'args = [' + ', '.join(json.dumps(x) for x in new_args) + ']'
    pattern = re.compile(
        r'(\[mcp_servers\.agy_bridge\][^\[]*?)(^args\s*=\s*\[[^\n]*\])',
        flags=re.MULTILINE | re.DOTALL,
    )
    m = pattern.search(text)
    if not m:
        raise RuntimeError('Could not locate [mcp_servers.agy_bridge] args line in Codex config.toml')
    old_line = m.group(2)
    updated = text[:m.start(2)] + toml_args + text[m.end(2):]
    if not dry_run:
        CODEX_CFG.write_text(updated, encoding='utf-8')
    return f'Codex config.toml args: {old_line} -> {toml_args}'


def backup_current() -> Path:
    ts = datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
    bdir = INSTALL_DIR / f'backup-deploy-{ts}'
    bdir.mkdir(parents=True, exist_ok=False)
    manifest: list[dict] = []
    targets = [INSTALL_DIR / name for name in MODULES] + [AGY_MCP_CFG, CODEX_CFG]
    for src in targets:
        if not src.is_file():
            continue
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


def do_apply(authorized_root: str, *, dry_run: bool) -> int:
    sys.path.insert(0, str(SRC_DIR))
    from security import canonicalize_local_dir

    if dry_run:
        canon_ctrl = CONTROL_DIR.resolve()
        canon_root = canonicalize_local_dir(authorized_root, forbidden_overlap=[INSTALL_DIR, canon_ctrl])
    else:
        CONTROL_DIR.mkdir(parents=True, exist_ok=True)
        canon_ctrl = canonicalize_local_dir(str(CONTROL_DIR), forbidden_overlap=[INSTALL_DIR])
        canon_root = canonicalize_local_dir(authorized_root, forbidden_overlap=[INSTALL_DIR, canon_ctrl])

    print(f'Mode: {"DRY-RUN" if dry_run else "APPLY"}')
    print(f'Install dir : {INSTALL_DIR}')
    print(f'Control dir : {canon_ctrl}')
    print(f'Auth root   : {canon_root}')

    if not dry_run:
        bdir = backup_current()
        print(f'Backup saved: {bdir}')
        for name in MODULES:
            src = SRC_DIR / name
            dst = INSTALL_DIR / name
            shutil.copy2(src, dst)
            assert sha256_file(src) == sha256_file(dst), f'Hash mismatch after copy: {name}'
            print(f'Deployed {name} ({sha256_file(dst)[:12]})')
    else:
        for name in MODULES:
            src = SRC_DIR / name
            print(f'Would deploy {name} ({sha256_file(src)[:12]})')

    print(_update_agy_mcp_config(str(canon_root), dry_run=dry_run))
    print(_update_codex_config(str(canon_root), dry_run=dry_run))
    return 0


def do_rollback(backup_dir: str) -> int:
    bdir = Path(backup_dir).resolve()
    manifest = json.loads((bdir / 'manifest.json').read_text('utf-8'))
    present_names = {entry['name'] for entry in manifest}
    for entry in manifest:
        src = bdir / entry['name']
        dst = Path(entry['path'])
        assert sha256_file(src) == entry['sha256'], f'Corrupted backup file: {src}'
        shutil.copy2(src, dst)
        assert sha256_file(dst) == entry['sha256'], f'Restore hash mismatch: {dst}'
        print(f'Restored {dst} ({entry["sha256"][:12]})')
    for name in MODULES:
        if name not in present_names:
            extra = INSTALL_DIR / name
            if extra.is_file():
                extra.unlink()
                print(f'Removed newly added module {extra}')
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description='Deploy or rollback codex-agy-bridge')
    sub = parser.add_subparsers(dest='cmd', required=True)
    p_app = sub.add_parser('apply')
    p_app.add_argument('--authorized-root', required=True)
    p_app.add_argument('--dry-run', action='store_true')
    p_rb = sub.add_parser('rollback')
    p_rb.add_argument('backup_dir')
    args = parser.parse_args()
    if args.cmd == 'apply':
        return do_apply(args.authorized_root, dry_run=args.dry_run)
    return do_rollback(args.backup_dir)


if __name__ == '__main__':
    raise SystemExit(main())
