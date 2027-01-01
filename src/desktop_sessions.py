"""Opt-in native conversations. AGY desktop RPC and Codex CLI resume by authorized ID."""
from __future__ import annotations

import asyncio
import ctypes
import anyio
import http.client
import json
import os
from pathlib import Path
import subprocess
import time
from uuid import UUID

from mcp.server.fastmcp import Context
from mcp.server.fastmcp.exceptions import ToolError
from security import (assert_no_reparse_segments, canonicalize_local_dir,
                      file_sha256, is_within, parse_file_uri, resolve_pinned_binary)

AGY_SHA256 = '4983d9bda866057ad119e6635f268eeb1f0a6fa26d7155a703d3ca7b58152674'
IDLE = 'CASCADE_RUN_STATUS_IDLE'


def require(ok, message):
    if not ok:
        raise ToolError(message)


def bindings(runtime, roots):
    path = runtime.control_dir / 'desktop-sessions.json'
    assert_no_reparse_segments(path)
    entries = json.loads(path.read_text(encoding='utf-8-sig'))[runtime.target]
    result = {}
    for sid, raw in entries.items():
        require(str(UUID(sid)) == sid, 'Invalid desktop ID')
        folder = canonicalize_local_dir(raw, forbidden_overlap=runtime.forbidden_overlap)
        if any(is_within(folder, root) for root in roots):
            result[sid] = folder
    return result


def verify_peer(conn, pid):
    # Check the accepted socket (not just the listener) before sending any credentials.
    local, remote = conn.sock.getsockname(), conn.sock.getpeername()
    exe = Path(os.environ['SystemRoot']) / 'System32' / 'netstat.exe'
    rows = subprocess.check_output([str(exe), '-ano', '-p', 'tcp'], timeout=6,
                                   creationflags=subprocess.CREATE_NO_WINDOW).splitlines()
    pair = [('%s:%d' % addr).encode() for addr in (remote, local)]
    require(any(row.split()[1:3] == pair and row.split()[-1] == str(pid).encode()
                for row in rows), 'Desktop socket owner mismatch')
    k = ctypes.WinDLL('kernel32')
    k.OpenProcess.restype = ctypes.c_void_p
    handle = ctypes.c_void_p(k.OpenProcess(0x1000, False, pid))
    require(handle.value, 'Cannot verify desktop process')
    try:
        buf = ctypes.create_unicode_buffer(32768)
        n = ctypes.c_ulong(len(buf))
        require(k.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(n)), 'Unknown peer')
        expected = Path(os.environ['LOCALAPPDATA']) / 'Programs/antigravity/resources/bin/language_server.exe'
        require(Path(buf.value) == expected, 'Unexpected desktop executable')
        assert_no_reparse_segments(expected)
        require(file_sha256(expected).lower() == AGY_SHA256, 'Unverified AGY version')
    finally:
        k.CloseHandle(handle)


class Agy:
    def __init__(self):
        folder = Path.home() / '.gemini/antigravity/daemon'
        assert_no_reparse_segments(folder)
        path = max(folder.glob('hub_*.json'), key=lambda p: p.stat().st_mtime_ns)
        assert_no_reparse_segments(path)
        self.info = json.loads(path.read_bytes())
        require(self.info['subclientType'] == 'hub', 'Desktop hub unavailable')
        self.conn = http.client.HTTPConnection('127.0.0.1', int(self.info['httpPort']), timeout=12)
        self.conn.auto_open = False

    def rpc(self, method, **params):
        if self.conn.sock is None:
            self.conn.connect()
            verify_peer(self.conn, int(self.info['pid']))
        self.conn.request('POST', '/exa.language_server_pb.LanguageServerService/' + method,
                          json.dumps(params).encode(), {
                              'Content-Type': 'application/json', 'Connect-Protocol-Version': '1',
                              'X-Codeium-Csrf-Token': self.info['csrfToken']})
        response = self.conn.getresponse()
        require(response.status == 200, 'AGY desktop rejected ' + method)
        return json.loads(response.read(16_777_216))

    def summary(self, sid, folder):
        data = self.rpc('GetAllCascadeTrajectories')['trajectorySummaries'].get(sid)
        require(data, 'Conversation not loaded in AGY desktop')
        workspaces = data.get('workspaces', [])
        require(len(workspaces) == 1 and
                Path(parse_file_uri(workspaces[0]['workspaceFolderAbsoluteUri'])) == folder,
                'AGY workspace mismatch')
        return data

    def send(self, sid, folder, prompt, mark):
        try:
            config = self.rpc('GetUserStatus')['userStatus']['cascadeModelConfigData']
            model = config['defaultOverrideModelConfig']['modelOrAlias']
            before = self.summary(sid, folder)
            require(before.get('status') == IDLE, 'AGY session busy')
            offset = int(before.get('stepCount', 0))
            mark()
            self.rpc('SendUserCascadeMessage', cascadeId=sid, items=[{'text': prompt}],
                     cascadeConfig={'plannerConfig': {
                         'requestedModel': model,
                         'conversational': {'plannerMode': 'CONVERSATIONAL_PLANNER_MODE_DEFAULT',
                                            'agenticMode': False},
                         'toolConfig': {'runCommand': {'autoCommandConfig': {
                             'autoExecutionPolicy': 'CASCADE_COMMANDS_AUTO_EXECUTION_OFF'}}}}})
            end = time.monotonic() + 90
            while time.monotonic() < end:
                time.sleep(1)
                after = self.summary(sid, folder)
                if after.get('status') != IDLE or int(after.get('stepCount', 0)) <= offset:
                    continue
                steps = self.rpc('GetCascadeTrajectorySteps', cascadeId=sid)['steps'][offset:]
                users = [s['userInput'] for s in steps if 'userInput' in s]
                require(len(users) == 1 and users[0].get('items') == [{'text': prompt}],
                        'AGY turn correlation failed')
                require(not any('errorMessage' in s for s in steps), 'AGY turn failed')
                final = steps[-1]
                answer = final.get('plannerResponse', {}).get('response')
                require(final.get('status') == 'CORTEX_STEP_STATUS_DONE' and answer,
                        'No completed AGY reply')
                return answer
            raise ToolError('AGY timeout')
        finally:
            self.conn.close()


def checked_tip(thread, sid, folder):
    require(thread['id'] == sid and Path(thread['cwd']) == folder
            and thread['source'] == 'vscode', 'Codex thread mismatch')
    require(thread['status']['type'] in ('idle', 'notLoaded'), 'Codex session busy')
    turns = thread.get('turns', [])
    # A separate reader can report an active desktop turn as interrupted.
    require(turns and turns[-1]['status'] == 'completed',
            'Last Codex turn not confirmed complete')
    return turns[-1]


async def read_codex(binary, sid, folder):
    proc = await asyncio.create_subprocess_exec(
        str(binary), 'app-server', '--stdio', cwd=folder, stdin=-1, stdout=-1,
        stderr=-3, limit=16_777_216, creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        async with asyncio.timeout(18):
            for seq, method, params in [
                (1, 'initialize', {'clientInfo': {'name': 'desktop_bridge', 'version': '1'}}),
                (0, 'initialized', {}),
                (2, 'thread/read', {'threadId': sid, 'includeTurns': True}),
            ]:
                msg = {'method': method, 'params': params}
                if seq:
                    msg['id'] = seq
                proc.stdin.write(json.dumps(msg).encode() + b'\n')
                await proc.stdin.drain()
                while seq:
                    line = await proc.stdout.readline()
                    require(line, 'Codex history reader disconnected')
                    reply = json.loads(line)
                    if reply.get('id') == seq and 'method' not in reply:
                        require('result' in reply, 'Codex history unavailable')
                        break
            return checked_tip(reply['result']['thread'], sid, folder)
    finally:
        if proc.returncode is None:
            proc.kill()
        await proc.communicate()


class WriterBusy(ToolError):
    """The native store refused resume before the CLI started a turn."""


def resume_answer(data, sid):
    ids, answers, completed = [], [], 0
    for line in data.splitlines():
        event = json.loads(line)
        kind = event.get('type')
        if kind == 'thread.started':
            ids.append(event.get('thread_id'))
        if kind == 'item.completed' and event['item']['type'] == 'agent_message':
            answers.append(event['item']['text'])
        if kind == 'turn.completed':
            completed += 1
        require(kind != 'turn.failed', 'Codex turn failed')
    require(ids == [sid] and completed == 1 and answers and answers[-1].strip(),
            'Unconfirmed Codex resume')
    return answers[-1].strip()


async def codex(sid, folder, prompt, mark):
    binary, _ = resolve_pinned_binary('codex')
    before = await read_codex(binary, sid, folder)
    # Use the operator's native history, never the ephemeral CLI worker's home.
    cmd = [str(binary), 'exec', '--sandbox', 'read-only', '--disable', 'multi_agent',
           '--ignore-user-config', '--web-search', 'disabled', '--color', 'never']
    for feature in ('shell_tool', 'unified_exec', 'apps', 'computer_use', 'browser_use',
                    'browser_use_external', 'code_mode_host', 'view_image'):
        cmd.extend(['--disable', feature])
    cmd.extend(['resume', '--json', '--skip-git-repo-check', sid, '-'])
    mark()
    proc = await asyncio.create_subprocess_exec(
        *cmd, cwd=folder, stdin=-1, stdout=-1, stderr=-1,
        creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        async with asyncio.timeout(145):
            data, diagnostic = await proc.communicate(prompt.encode('utf-8'))
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
    if proc.returncode:
        # Never relay raw CLI diagnostics, which can contain private data.
        conflict = f'thread {sid} already has an active writer'.encode()
        if conflict in diagnostic and b'thread/resume failed' in diagnostic and not data.strip():
            raise WriterBusy('Codex still owns this conversation. No message was sent.')
        reason = 'CLI exit ' + str(proc.returncode)
        for phrase in (b'require a fresh', b'unexpected argument', b'not found',
                       b'not supported', b'unknown feature', b'failed to load'):
            if phrase in diagnostic.lower():
                reason += ' (' + phrase.decode() + ')'
                break
        raise ToolError(reason)
    answer = resume_answer(data, sid)
    after = await read_codex(binary, sid, folder)
    require(before['id'] != after['id'], 'No new Codex turn')
    inputs = [x['text'] for item in after['items'] if item['type'] == 'userMessage'
              for x in item['content'] if x['type'] == 'text']
    replies = [i['text'].strip() for i in after['items'] if i['type'] == 'agentMessage']
    require(inputs == [prompt] and replies and replies[-1] == answer,
            'Codex history did not confirm the requested exchange')
    return answer


async def deliver(runtime, roots, sid, prompt):
    require(prompt.strip() and len(prompt) <= 16000 and not prompt.lstrip().startswith('/'),
            'Plain text message required')
    path = runtime.control_dir / 'desktop-call.pending'
    try:
        handle = path.open('x', encoding='utf-8')
    except FileExistsError:
        raise ToolError('Desktop call active or awaiting manual reconciliation') from None
    pending = False

    def mark():
        nonlocal pending
        pending = True
        handle.write(json.dumps({'target': runtime.target, 'session': sid, 'time': time.time()}))
        handle.flush()
        os.fsync(handle.fileno())

    try:
        folder = bindings(runtime, roots).get(sid)
        require(folder, 'Desktop session not authorized')
        if runtime.target == 'agy':
            answer = await anyio.to_thread.run_sync(Agy().send, sid, folder, prompt, mark)
        else:
            answer = await codex(sid, folder, prompt, mark)
        pending = False
        return answer
    except WriterBusy:
        pending = False
        raise
    except Exception as exc:
        if pending:
            detail = str(exc) if isinstance(exc, ToolError) else type(exc).__name__
            raise ToolError(f'Delivery unconfirmed ({detail}). Inspect the target and reconcile desktop-call.pending before retrying.') from None
        if isinstance(exc, ToolError):
            raise
        raise ToolError('Desktop configuration or connection unavailable') from None
    finally:
        handle.close()
        if not pending:
            path.unlink()


def register(app, runtime):
    async def desktop_sessions(ctx: Context) -> str:
        roots = await runtime._resolve_effective_roots(ctx)
        return json.dumps(list(bindings(runtime, roots)))

    async def ask_gui(session_id: str, prompt: str, ctx: Context) -> str:
        roots = await runtime._resolve_effective_roots(ctx)
        return await deliver(runtime, roots, session_id, prompt)

    app.add_tool(desktop_sessions, name='desktop_sessions',
                 description='List explicitly authorized desktop IDs for this workspace.')
    app.add_tool(ask_gui, name='ask_' + runtime.target + '_gui',
                 description='Send one message to an authorized native conversation. '
                             'Codex uses CLI resume. Leave the target idle until the reply. '
                             'No automatic retry.')
