"""Medium-IL server-owned SQLite session store (unwritable by Low-IL or sandboxed workers)."""
from __future__ import annotations

import os
from pathlib import Path
import sqlite3
import time
import uuid

from security import POLICY_VERSION, SecurityError


class SessionStore:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('PRAGMA foreign_keys=ON')
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                '''
                CREATE TABLE IF NOT EXISTS sessions (
                    bridge_session_id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    native_session_id TEXT NOT NULL,
                    authorized_root TEXT NOT NULL,
                    cwd TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    cli_sha256 TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS turns (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    bridge_session_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    FOREIGN KEY (bridge_session_id) REFERENCES sessions(bridge_session_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_turns_sid ON turns(bridge_session_id, id);
                '''
            )

    def create_session(
        self,
        *,
        target: str,
        native_session_id: str,
        authorized_root: Path,
        cwd: Path,
        cli_sha256: str,
    ) -> str:
        sid = uuid.uuid4().hex
        now = time.time()
        with self._connect() as conn:
            conn.execute(
                '''
                INSERT INTO sessions (
                    bridge_session_id, target, native_session_id,
                    authorized_root, cwd, policy_version, cli_sha256,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''',
                (
                    sid,
                    target,
                    native_session_id,
                    os.path.normcase(str(authorized_root)),
                    os.path.normcase(str(cwd)),
                    POLICY_VERSION,
                    cli_sha256.lower(),
                    now,
                    now,
                ),
            )
        return sid

    def validate_resume(
        self,
        *,
        bridge_session_id: str,
        target: str,
        authorized_root: Path,
        cli_sha256: str,
    ) -> dict:
        sid = bridge_session_id.strip()
        if not sid:
            raise SecurityError('Empty session_id rejected')
        with self._connect() as conn:
            row = conn.execute(
                'SELECT * FROM sessions WHERE bridge_session_id = ?', (sid,)
            ).fetchone()
        if row is None:
            raise SecurityError('Unknown or legacy session_id rejected (fail closed; no silent restart)')
        if row['target'] != target:
            raise SecurityError('session_id target mismatch rejected')
        if row['policy_version'] != POLICY_VERSION:
            raise SecurityError('session_id policy version mismatch rejected')
        if row['cli_sha256'] != cli_sha256.lower():
            raise SecurityError('session_id CLI binary version mismatch rejected')
        if row['authorized_root'] != os.path.normcase(str(authorized_root)):
            raise SecurityError('session_id authorized root mismatch rejected')
        return dict(row)

    def append_turn(self, bridge_session_id: str, role: str, content: str) -> None:
        now = time.time()
        clipped = content[:16000]
        with self._connect() as conn:
            conn.execute(
                'INSERT INTO turns (bridge_session_id, role, content, created_at) VALUES (?, ?, ?, ?)',
                (bridge_session_id, role, clipped, now),
            )
            conn.execute(
                'UPDATE sessions SET updated_at = ? WHERE bridge_session_id = ?',
                (now, bridge_session_id),
            )

    def get_turns(self, bridge_session_id: str, *, max_chars: int = 24000) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                'SELECT role, content FROM turns WHERE bridge_session_id = ? ORDER BY id ASC',
                (bridge_session_id,),
            ).fetchall()
        turns = [{'role': r['role'], 'content': r['content']} for r in rows]
        # Keep most recent turns within max_chars budget
        selected: list[dict] = []
        total = 0
        for item in reversed(turns):
            sz = len(item['content']) + 32
            if selected and total + sz > max_chars:
                break
            selected.append(item)
            total += sz
        selected.reverse()
        return selected
