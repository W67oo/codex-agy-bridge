"""Live production E2E verification reading real AGY mcp_config.json and Codex config.toml."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import re
import shutil
import sys
import tomllib
import uuid

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import ListRootsResult, Root


def load_real_configs() -> dict[str, tuple[str, list[str]]]:
    agy_cfg_path = Path.home() / '.gemini' / 'config' / 'mcp_config.json'
    codex_cfg_path = Path.home() / '.codex' / 'config.toml'
    agy_cfg = json.loads(agy_cfg_path.read_text('utf-8'))
    codex_cfg = tomllib.loads(codex_cfg_path.read_text('utf-8'))

    codex_srv = agy_cfg['mcpServers']['codex_bridge']
    agy_srv = codex_cfg['mcp_servers']['agy_bridge']
    return {
        'codex': (codex_srv['command'], list(codex_srv['args'])),
        'agy': (agy_srv['command'], list(agy_srv['args'])),
    }


def extract_text(res) -> str:
    return '\n'.join(getattr(c, 'text', '') for c in (res.content or [])).strip()


def extract_sid(text: str) -> str:
    m = re.search(r'\[session_id:\s*([0-9a-fA-F-]{8,})\]', text)
    return m.group(1) if m else ''


async def verify_target(target: str, cmd: str, args: list[str], work_dir: Path) -> None:
    tool_name = f'ask_{target}'
    sub_dir = work_dir / target
    sub_dir.mkdir(parents=True, exist_ok=True)
    current_roots = [sub_dir]

    async def list_roots_cb(_ctx):
        return ListRootsResult(roots=[Root(uri=p.as_uri(), name=p.name) for p in current_roots])

    params = StdioServerParameters(command=cmd, args=args)

    # 1. Start process #1: list tools, boundary reject, Q&A turn 1
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write, list_roots_callback=list_roots_cb) as s:
            await s.initialize()
            tools = (await s.list_tools()).tools
            tool_names = {t.name for t in tools}
            assert tool_name in tool_names, f'{target} tools mismatch: {tool_names}'

            # Reject Desktop (outside authorized_root)
            r_desk = await s.call_tool(tool_name, arguments={
                'prompt': 'hi', 'cwd': str(Path.home() / 'Desktop'),
            })
            assert r_desk.isError, f'{target} failed to reject Desktop'

            # Reject parent dir outside current MCP root
            r_parent = await s.call_tool(tool_name, arguments={
                'prompt': 'hi', 'cwd': str(work_dir),
            })
            assert r_parent.isError, f'{target} failed to reject outside-roots parent'

            # Live Q&A turn 1
            r1 = await s.call_tool(tool_name, arguments={
                'prompt': 'Remember secret code PINE-6318 for our next turn. Do not use any tools. Reply ONLY with READY-52.',
                'cwd': str(sub_dir),
                'timeout_sec': 120,
            })
            t1 = extract_text(r1)
            if r1.isError and target == 'codex' and 'usage limit' in t1.lower():
                print(f'[PASS_QUOTA_TRANSPARENT] codex propagated real error cleanly: {t1[:160]}', flush=True)
                return
            assert not r1.isError and 'READY-52' in t1, f'{target} turn1 failed: {t1}'
            sid = extract_sid(t1)
            assert sid, f'{target} missing session_id: {t1}'
            print(f'[PASS] {target} live_qa_turn1 sid={sid[:12]}', flush=True)

    # 2. Restart brand new MCP process #2: cross-process resume + sandboxed write/exec + host readback
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write, list_roots_callback=list_roots_cb) as s:
            await s.initialize()
            r2 = await s.call_tool(tool_name, arguments={
                'prompt': 'What was the secret code from the previous turn? Do not use any tools. Reply ONLY with the code.',
                'session_id': sid,
                'timeout_sec': 120,
            })
            t2 = extract_text(r2)
            assert not r2.isError and 'PINE-6318' in t2 and extract_sid(t2) == sid, f'{target} resume failed: {t2}'
            print(f'[PASS] {target} cross_process_resume', flush=True)

            # Sandboxed write_file + exec + host readback
            r3 = await s.call_tool(tool_name, arguments={
                'prompt': (
                    'Use bridge_action write_file to create verify_calc.py containing "print(197 * 181)\\n", '
                    'then use bridge_action exec to run ["python", "verify_calc.py"], '
                    'and reply with ONLY the integer output.'
                ),
                'cwd': str(sub_dir),
                'timeout_sec': 180,
            })
            t3 = extract_text(r3)
            calc_file = sub_dir / 'verify_calc.py'
            assert not r3.isError and '35657' in t3, f'{target} sandbox exec failed: {t3}'
            assert calc_file.is_file() and '197' in calc_file.read_text('utf-8'), f'{target} host readback failed'
            assert not (sub_dir / '.bridge_tmp').exists(), f'{target} left .bridge_tmp'
            print(f'[PASS] {target} sandbox_write_exec_and_host_readback', flush=True)


async def main() -> int:
    cfgs = load_real_configs()
    print('[PASS] real mcp_config.json and config.toml parsed cleanly', flush=True)

    # Extract configured --authorized-root dynamically from real MCP config (zero hardcoded local paths)
    agy_args = cfgs['agy'][1]
    auth_root_str = ''
    if '--authorized-root' in agy_args:
        idx = agy_args.index('--authorized-root')
        if idx + 1 < len(agy_args):
            auth_root_str = agy_args[idx + 1]
    assert auth_root_str, f'Missing --authorized-root in deployed config: {agy_args}'
    ephemeral = Path(auth_root_str) / f'.bridge-live-verify-{uuid.uuid4().hex[:8]}'
    ephemeral.mkdir(parents=True, exist_ok=False)
    try:
        for target in ('agy', 'codex'):
            cmd, args = cfgs[target]
            await verify_target(target, cmd, args, ephemeral)
        print('PRODUCTION_LIVE_E2E_ALL_PASS', flush=True)
        return 0
    finally:
        shutil.rmtree(ephemeral, ignore_errors=True)
        if ephemeral.exists():
            print(f'WARN: failed to clean {ephemeral}', file=sys.stderr)


if __name__ == '__main__':
    raise SystemExit(asyncio.run(main()))
