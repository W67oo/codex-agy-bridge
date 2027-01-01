"""Offline refusals. No desktop IDs, daemon, credentials, or event loop required."""
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import desktop_sessions as ds


class DesktopPolicy(unittest.TestCase):
    def test_resume_requires_matching_completed_turn(self):
        sid = str(uuid4())
        events = [{'type': 'thread.started', 'thread_id': sid},
                  {'type': 'item.completed', 'item': {'type': 'agent_message', 'text': 'OK'}},
                  {'type': 'turn.completed'}]
        raw = b'\n'.join(json.dumps(e).encode() for e in events)
        self.assertEqual(ds.resume_answer(raw, sid), 'OK')
        for data, target in [(raw, str(uuid4())), (raw.rsplit(b'\n', 1)[0], sid),
                             (raw + b'\n{"type":"turn.failed"}', sid),
                             (raw + b'\n' + raw, sid)]:
            with self.assertRaises(ds.ToolError):
                ds.resume_answer(data, target)

    def test_reject_uncertain_desktop_state(self):
        sid = str(uuid4())
        t = dict(id=sid, cwd=str(Path.cwd()), source='vscode',
                 status={'type': 'notLoaded'}, turns=[{'id': 'a', 'status': 'completed'}])
        self.assertEqual(ds.checked_tip(t, sid, Path.cwd())['id'], 'a')
        for changes in [dict(id=str(uuid4())), dict(cwd=str(Path.cwd().parent)),
                        dict(status={'type': 'active'}), dict(source='cli'), dict(turns=[]),
                        dict(turns=[{'status': 'interrupted'}]), dict(turns=[{'status': 'inProgress'}])]:
            with self.assertRaises(ds.ToolError):
                ds.checked_tip(t | changes, sid, Path.cwd())

    def test_fail_closed(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            root = Path(tmp)
            control = root / 'control'
            control.mkdir()
            project = root / 'project'
            project.mkdir()
            cfg = control / 'desktop-sessions.json'
            lock = control / 'desktop-call.pending'
            sid = str(uuid4())
            for target in ['agy', 'codex']:
                runtime = SimpleNamespace(control_dir=control, target=target,
                                          forbidden_overlap=[control])
                cfg.write_text(json.dumps({target: {sid: str(project)}}))
                self.assertEqual(ds.bindings(runtime, [root]), {sid: project})
                self.assertEqual(ds.bindings(runtime, [control]), {})
                with patch.object(ds, 'Agy') as agy, patch.object(ds, 'codex') as codex:
                    for key, msg, reason in [(str(uuid4()), 'hello', 'not authorized'),
                                             (sid, '  ', 'Plain text'),
                                             (sid, '/offline', 'Plain text')]:
                        with self.assertRaisesRegex(ds.ToolError, reason):
                            ds.deliver(runtime, [root], key, msg).send(None)
                        self.assertFalse(lock.exists())
                    lock.write_bytes(b'in progress')
                    with self.assertRaisesRegex(ds.ToolError, 'active'):
                        ds.deliver(runtime, [root], sid, 'hello').send(None)
                    self.assertEqual(lock.read_bytes(), b'in progress')
                    lock.unlink()
                    agy.assert_not_called()
                    codex.assert_not_called()


if __name__ == '__main__':
    unittest.main()
