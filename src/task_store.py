"""Medium-IL SQLite task, event, commander-version, and path-lock store.

Security & consistency invariants:
- Stored inside Medium-IL `control_dir/tasks.sqlite` (WAL). Low-IL model workers and sandboxed
  processes are blocked at OS kernel MIC / ACL level from writing control records.
- Every state mutation and corresponding event row commit inside ONE SQLite transaction.
- Idempotency key is UNIQUE: duplicate submissions return the original task without re-dispatch.
- Commander handovers and revocations use optimistic locking (`commander_version`); concurrent
  takeover attempts allow at most one winner, and stale commander writes are rejected.
- Overlapping working directories (equal or ancestor/descendant) serialize via active path locks;
  disjoint directories may run in parallel up to the daemon's concurrency cap.
- On daemon crash recovery, lingering `running`/`cancelling` tasks transition to `needs_check`
  instead of silently re-running potentially side-effecting commands.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import time
import uuid

from security import SecurityError, is_within

VALID_ACTORS = ('agy', 'codex', 'user')
VALID_TARGETS = ('agy', 'codex')
TERMINAL_STATES = ('completed', 'failed', 'cancelled', 'needs_check')
ACTIVE_STATES = ('queued', 'running', 'cancelling')


class TaskConflictError(RuntimeError):
    """Raised on stale commander_version, unauthorized actor, or invalid state transition."""


class TaskNotFoundError(KeyError):
    """Raised when a task_id does not exist."""


def sanitize_error_summary(raw: str, max_len: int = 280) -> str:
    """Strip local paths, tokens, and control chars before storing or returning error summaries."""
    if not raw:
        return ''
    s = re.sub(r'[\r\n\t]+', ' ', str(raw)).strip()
    # Mask common bearer/API tokens
    s = re.sub(r'(?i)(bearer\s+)[A-Za-z0-9._\-]+', r'\1[REDACTED]', s)
    s = re.sub(r'sk-[A-Za-z0-9_\-]{12,}', '[REDACTED_KEY]', s)
    # Mask absolute Windows drive paths to avoid leaking host layout
    s = re.sub(r'(?i)[A-Z]:\\[^\s"\'<>|]+', '[PATH]', s)
    s = re.sub(r'\s{2,}', ' ', s)
    if len(s) > max_len:
        s = s[: max_len - 3] + '...'
    return s


def _compute_request_hash(
    *,
    target: str,
    commander: str,
    norm_root: str,
    norm_cwd: str,
    prompt: str,
    session_id: str,
    timeout_sec: int,
    agy_model: str,
) -> str:
    payload = json.dumps(
        [target, commander, norm_root, norm_cwd, prompt, session_id, int(timeout_sec), agy_model],
        ensure_ascii=False,
        separators=(',', ':'),
    ).encode('utf-8')
    return hashlib.sha256(payload).hexdigest()


def _norm_root_opt(authorized_root: Path | str | None) -> str | None:
    if authorized_root is None:
        return None
    return os.path.normcase(str(authorized_root))
def _paths_overlap(a: str, b: str) -> bool:
    pa = Path(os.path.normcase(a))
    pb = Path(os.path.normcase(b))
    return is_within(pa, pb) or is_within(pb, pa)


class TaskStore:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('PRAGMA synchronous=NORMAL')
        conn.execute('PRAGMA foreign_keys=ON')
        conn.execute('PRAGMA busy_timeout=10000')
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                '''
                CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    request_hash TEXT NOT NULL DEFAULT '',
                    target TEXT NOT NULL,
                    commander TEXT NOT NULL,
                    commander_version INTEGER NOT NULL DEFAULT 1,
                    authorized_root TEXT NOT NULL,
                    effective_cwd TEXT NOT NULL,
                    prompt TEXT NOT NULL,
                    session_id TEXT NOT NULL DEFAULT '',
                    result_session_id TEXT NOT NULL DEFAULT '',
                    timeout_sec INTEGER NOT NULL DEFAULT 600,
                    agy_model TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    cancel_requested INTEGER NOT NULL DEFAULT 0,
                    worker_pid INTEGER NOT NULL DEFAULT 0,
                    daemon_id TEXT NOT NULL DEFAULT '',
                    result_text TEXT NOT NULL DEFAULT '',
                    error_summary TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    started_at REAL,
                    finished_at REAL
                );
                CREATE INDEX IF NOT EXISTS idx_tasks_status_created ON tasks(status, created_at);

                CREATE TABLE IF NOT EXISTS task_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    commander_version INTEGER NOT NULL,
                    detail_json TEXT NOT NULL DEFAULT '{}',
                    created_at REAL NOT NULL,
                    FOREIGN KEY (task_id) REFERENCES tasks(task_id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_events_task_seq ON task_events(task_id, seq);

                CREATE TABLE IF NOT EXISTS daemon_state (
                    slot INTEGER PRIMARY KEY CHECK (slot = 1),
                    daemon_id TEXT NOT NULL,
                    pid INTEGER NOT NULL,
                    started_at REAL NOT NULL,
                    heartbeat_at REAL NOT NULL,
                    max_workers INTEGER NOT NULL DEFAULT 2,
                    stop_requested INTEGER NOT NULL DEFAULT 0,
                    detached_from_job INTEGER NOT NULL DEFAULT 1
                );
                '''
            )
            cols = {r['name'] for r in conn.execute('PRAGMA table_info(daemon_state)').fetchall()}
            if 'detached_from_job' not in cols:
                conn.execute('ALTER TABLE daemon_state ADD COLUMN detached_from_job INTEGER NOT NULL DEFAULT 1')
            tcols = {r['name'] for r in conn.execute('PRAGMA table_info(tasks)').fetchall()}
            if 'request_hash' not in tcols:
                conn.execute("ALTER TABLE tasks ADD COLUMN request_hash TEXT NOT NULL DEFAULT ''")

    def _append_event(
        self,
        conn: sqlite3.Connection,
        *,
        task_id: str,
        event_type: str,
        actor: str,
        commander_version: int,
        detail: dict | None = None,
        now: float | None = None,
    ) -> int:
        ts = now if now is not None else time.time()
        payload = json.dumps(detail or {}, ensure_ascii=False)
        cur = conn.execute(
            '''
            INSERT INTO task_events (task_id, event_type, actor, commander_version, detail_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ''',
            (task_id, event_type, actor, commander_version, payload, ts),
        )
        return int(cur.lastrowid or 0)

    def submit_task(
        self,
        *,
        target: str,
        commander: str,
        authorized_root: Path,
        effective_cwd: Path,
        prompt: str,
        session_id: str = '',
        timeout_sec: int = 600,
        agy_model: str = '',
        idempotency_key: str = '',
    ) -> tuple[dict, bool]:
        """Atomically create a queued task or return the existing task for the same idempotency_key.

        Returns `(task_dict, created_new)`.
        """
        if target not in VALID_TARGETS:
            raise SecurityError(f'Unsupported target: {target}')
        if commander not in VALID_ACTORS:
            raise SecurityError(f'Unsupported commander: {commander}')
        idem = idempotency_key.strip() or f'auto-{uuid.uuid4().hex}'
        norm_root = os.path.normcase(str(authorized_root))
        norm_cwd = os.path.normcase(str(effective_cwd))
        sid_clean = session_id.strip()
        model_clean = agy_model.strip()
        req_hash = _compute_request_hash(
            target=target,
            commander=commander,
            norm_root=norm_root,
            norm_cwd=norm_cwd,
            prompt=prompt,
            session_id=sid_clean,
            timeout_sec=int(timeout_sec),
            agy_model=model_clean,
        )
        now = time.time()
        tid = f'tsk-{uuid.uuid4().hex[:12]}'

        with self._connect() as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                existing = conn.execute(
                    'SELECT * FROM tasks WHERE idempotency_key = ?', (idem,)
                ).fetchone()
                if existing is not None:
                    existing_hash = existing['request_hash'] or _compute_request_hash(
                        target=existing['target'],
                        commander=existing['commander'],
                        norm_root=existing['authorized_root'],
                        norm_cwd=existing['effective_cwd'],
                        prompt=existing['prompt'],
                        session_id=existing['session_id'],
                        timeout_sec=int(existing['timeout_sec']),
                        agy_model=existing['agy_model'],
                    )
                    if existing_hash != req_hash:
                        raise TaskConflictError(
                            'idempotency_key already bound to a different request payload'
                        )
                    conn.execute('COMMIT')
                    return dict(existing), False

                conn.execute(
                    '''
                    INSERT INTO tasks (
                        task_id, idempotency_key, request_hash, target, commander, commander_version,
                        authorized_root, effective_cwd, prompt, session_id, timeout_sec,
                        agy_model, status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, 'queued', ?, ?)
                    ''',
                    (
                        tid, idem, req_hash, target, commander, norm_root, norm_cwd,
                        prompt, sid_clean, int(timeout_sec),
                        model_clean, now, now,
                    ),
                )
                self._append_event(
                    conn,
                    task_id=tid,
                    event_type='submitted',
                    actor=commander,
                    commander_version=1,
                    detail={'target': target, 'has_session': bool(session_id.strip())},
                    now=now,
                )
                row = conn.execute('SELECT * FROM tasks WHERE task_id = ?', (tid,)).fetchone()
                conn.execute('COMMIT')
                return dict(row), True
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def get_task(self, task_id: str, *, authorized_root: Path | str | None = None) -> dict:
        root_f = _norm_root_opt(authorized_root)
        with self._connect() as conn:
            if root_f is not None:
                row = conn.execute(
                    'SELECT * FROM tasks WHERE task_id = ? AND authorized_root = ?',
                    (task_id.strip(), root_f),
                ).fetchone()
            else:
                row = conn.execute('SELECT * FROM tasks WHERE task_id = ?', (task_id.strip(),)).fetchone()
        if row is None:
            raise TaskNotFoundError(f'Task not found: {task_id}')
        return dict(row)

    def list_tasks(
        self,
        *,
        status: str = '',
        limit: int = 20,
        authorized_root: Path | str | None = None,
    ) -> list[dict]:
        lim = max(1, min(int(limit), 100))
        root_f = _norm_root_opt(authorized_root)
        clauses: list[str] = []
        params: list = []
        if status.strip():
            clauses.append('status = ?')
            params.append(status.strip())
        if root_f is not None:
            clauses.append('authorized_root = ?')
            params.append(root_f)
        where = ('WHERE ' + ' AND '.join(clauses)) if clauses else ''
        params.append(lim)
        with self._connect() as conn:
            rows = conn.execute(
                f'SELECT * FROM tasks {where} ORDER BY created_at DESC LIMIT ?',
                tuple(params),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_events(
        self,
        task_id: str,
        *,
        after_seq: int = 0,
        limit: int = 100,
        authorized_root: Path | str | None = None,
    ) -> list[dict]:
        # Enforce root scope if requested
        if authorized_root is not None:
            self.get_task(task_id, authorized_root=authorized_root)
        lim = max(1, min(int(limit), 500))
        with self._connect() as conn:
            rows = conn.execute(
                '''
                SELECT seq, task_id, event_type, actor, commander_version, detail_json, created_at
                FROM task_events
                WHERE task_id = ? AND seq > ?
                ORDER BY seq ASC
                LIMIT ?
                ''',
                (task_id.strip(), int(after_seq), lim),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                d['detail'] = json.loads(d.pop('detail_json'))
            except ValueError:
                d['detail'] = {}
            out.append(d)
        return out

    def claim_next_runnable(self, *, daemon_id: str, max_workers: int = 2) -> dict | None:
        """Atomically pick the oldest queued task whose cwd does not overlap any currently running task."""
        now = time.time()
        with self._connect() as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                running = conn.execute(
                    "SELECT task_id, effective_cwd FROM tasks WHERE status IN ('running', 'cancelling')"
                ).fetchall()
                if len(running) >= max_workers:
                    conn.execute('COMMIT')
                    return None
                busy_cwds = [r['effective_cwd'] for r in running]

                queued = conn.execute(
                    "SELECT * FROM tasks WHERE status = 'queued' ORDER BY created_at ASC"
                ).fetchall()
                chosen = None
                for cand in queued:
                    if cand['cancel_requested']:
                        # Cancel immediately without ever launching worker
                        conn.execute(
                            '''
                            UPDATE tasks
                            SET status = 'cancelled', updated_at = ?, finished_at = ?
                            WHERE task_id = ?
                            ''',
                            (now, now, cand['task_id']),
                        )
                        self._append_event(
                            conn,
                            task_id=cand['task_id'],
                            event_type='cancelled',
                            actor='daemon',
                            commander_version=cand['commander_version'],
                            detail={'reason': 'cancelled_before_start'},
                            now=now,
                        )
                        continue
                    if any(_paths_overlap(cand['effective_cwd'], b) for b in busy_cwds):
                        continue
                    chosen = cand
                    break

                if chosen is None:
                    conn.execute('COMMIT')
                    return None

                conn.execute(
                    '''
                    UPDATE tasks
                    SET status = 'running', daemon_id = ?, started_at = ?, updated_at = ?
                    WHERE task_id = ? AND status = 'queued'
                    ''',
                    (daemon_id, now, now, chosen['task_id']),
                )
                self._append_event(
                    conn,
                    task_id=chosen['task_id'],
                    event_type='started',
                    actor='daemon',
                    commander_version=chosen['commander_version'],
                    detail={'daemon_id': daemon_id},
                    now=now,
                )
                updated = conn.execute(
                    'SELECT * FROM tasks WHERE task_id = ?', (chosen['task_id'],)
                ).fetchone()
                conn.execute('COMMIT')
                return dict(updated)
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def record_progress(self, task_id: str, event_type: str, detail: dict | None = None) -> None:
        now = time.time()
        with self._connect() as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                row = conn.execute(
                    'SELECT commander_version FROM tasks WHERE task_id = ?', (task_id,)
                ).fetchone()
                if row is None:
                    conn.execute('COMMIT')
                    return
                conn.execute('UPDATE tasks SET updated_at = ? WHERE task_id = ?', (now, task_id))
                self._append_event(
                    conn,
                    task_id=task_id,
                    event_type=event_type,
                    actor='daemon',
                    commander_version=row['commander_version'],
                    detail=detail,
                    now=now,
                )
                conn.execute('COMMIT')
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def is_cancel_requested(self, task_id: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                'SELECT status, cancel_requested FROM tasks WHERE task_id = ?', (task_id,)
            ).fetchone()
        if row is None:
            return True
        return bool(row['cancel_requested'] or row['status'] in ('cancelling', 'cancelled'))

    def complete_task(self, task_id: str, *, result_text: str, result_session_id: str) -> dict:
        now = time.time()
        with self._connect() as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                row = conn.execute('SELECT * FROM tasks WHERE task_id = ?', (task_id,)).fetchone()
                if row is None:
                    raise TaskNotFoundError(task_id)
                if row['cancel_requested'] or row['status'] in ('cancelling', 'cancelled'):
                    # Cancellation won: do NOT mark completed
                    conn.execute(
                        '''
                        UPDATE tasks SET status = 'cancelled', updated_at = ?, finished_at = ?
                        WHERE task_id = ?
                        ''',
                        (now, now, task_id),
                    )
                    self._append_event(
                        conn,
                        task_id=task_id,
                        event_type='cancelled',
                        actor='daemon',
                        commander_version=row['commander_version'],
                        detail={'note': 'discarded_after_cancel_request'},
                        now=now,
                    )
                else:
                    conn.execute(
                        '''
                        UPDATE tasks
                        SET status = 'completed', result_text = ?, result_session_id = ?,
                            error_summary = '', updated_at = ?, finished_at = ?
                        WHERE task_id = ?
                        ''',
                        (result_text, result_session_id, now, now, task_id),
                    )
                    self._append_event(
                        conn,
                        task_id=task_id,
                        event_type='completed',
                        actor='daemon',
                        commander_version=row['commander_version'],
                        detail={'session_id': result_session_id, 'result_chars': len(result_text)},
                        now=now,
                    )
                out = dict(conn.execute('SELECT * FROM tasks WHERE task_id = ?', (task_id,)).fetchone())
                conn.execute('COMMIT')
                return out
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def fail_task(self, task_id: str, *, error_summary: str, cancelled: bool = False) -> dict:
        now = time.time()
        clean_err = sanitize_error_summary(error_summary)
        with self._connect() as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                row = conn.execute('SELECT * FROM tasks WHERE task_id = ?', (task_id,)).fetchone()
                if row is None:
                    raise TaskNotFoundError(task_id)
                final_status = 'cancelled' if (cancelled or row['cancel_requested'] or row['status'] == 'cancelling') else 'failed'
                conn.execute(
                    '''
                    UPDATE tasks
                    SET status = ?, error_summary = ?, updated_at = ?, finished_at = ?
                    WHERE task_id = ?
                    ''',
                    (final_status, clean_err, now, now, task_id),
                )
                self._append_event(
                    conn,
                    task_id=task_id,
                    event_type=final_status,
                    actor='daemon',
                    commander_version=row['commander_version'],
                    detail={'error': clean_err},
                    now=now,
                )
                out = dict(conn.execute('SELECT * FROM tasks WHERE task_id = ?', (task_id,)).fetchone())
                conn.execute('COMMIT')
                return out
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def request_cancel(
        self,
        task_id: str,
        *,
        actor: str,
        expected_version: int | None = None,
        force: bool = False,
        authorized_root: Path | str | None = None,
    ) -> dict:
        """Request cancellation & immediate revocation. User with force=True always overrides."""
        if actor not in VALID_ACTORS:
            raise SecurityError(f'Invalid actor: {actor}')
        if force and actor != 'user':
            raise TaskConflictError('Only local user can force cancel')
        root_f = _norm_root_opt(authorized_root)
        now = time.time()
        with self._connect() as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                if root_f is not None:
                    row = conn.execute(
                        'SELECT * FROM tasks WHERE task_id = ? AND authorized_root = ?',
                        (task_id.strip(), root_f),
                    ).fetchone()
                else:
                    row = conn.execute('SELECT * FROM tasks WHERE task_id = ?', (task_id.strip(),)).fetchone()
                if row is None:
                    raise TaskNotFoundError(f'Task not found: {task_id}')
                if not force:
                    if row['commander'] != actor:
                        raise TaskConflictError(
                            f'Actor "{actor}" is not current commander "{row["commander"]}"'
                        )
                    if expected_version is not None and int(expected_version) != int(row['commander_version']):
                        raise TaskConflictError(
                            f'Stale commander_version {expected_version}; current is {row["commander_version"]}'
                        )
                if row['status'] in TERMINAL_STATES:
                    conn.execute('COMMIT')
                    return dict(row)

                new_status = 'cancelled' if row['status'] == 'queued' else 'cancelling'
                finished_at = now if new_status == 'cancelled' else row['finished_at']
                conn.execute(
                    '''
                    UPDATE tasks
                    SET status = ?, cancel_requested = 1, updated_at = ?, finished_at = ?
                    WHERE task_id = ?
                    ''',
                    (new_status, now, finished_at, row['task_id']),
                )
                self._append_event(
                    conn,
                    task_id=row['task_id'],
                    event_type='cancel_requested' if new_status == 'cancelling' else 'cancelled',
                    actor=actor,
                    commander_version=row['commander_version'],
                    detail={'force': force},
                    now=now,
                )
                out = dict(conn.execute('SELECT * FROM tasks WHERE task_id = ?', (row['task_id'],)).fetchone())
                conn.execute('COMMIT')
                return out
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def handover(
        self,
        task_id: str,
        *,
        actor: str,
        new_commander: str,
        expected_version: int | None = None,
        force: bool = False,
        authorized_root: Path | str | None = None,
    ) -> dict:
        """Atomically transfer commander ownership and bump commander_version.

        Authorization rule:
        - Local `user` with `force=True` may always transfer ownership.
        - Otherwise ONLY the current `commander` (matching exact `expected_version`) may hand over
          the task. Non-commanders cannot unilaterally seize ownership by reading commander_version.
        """
        if actor not in VALID_ACTORS or new_commander not in VALID_ACTORS:
            raise SecurityError('Invalid actor or new_commander')
        if force and actor != 'user':
            raise TaskConflictError('Only local user can force handover')
        root_f = _norm_root_opt(authorized_root)
        now = time.time()
        with self._connect() as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                if root_f is not None:
                    row = conn.execute(
                        'SELECT * FROM tasks WHERE task_id = ? AND authorized_root = ?',
                        (task_id.strip(), root_f),
                    ).fetchone()
                else:
                    row = conn.execute('SELECT * FROM tasks WHERE task_id = ?', (task_id.strip(),)).fetchone()
                if row is None:
                    raise TaskNotFoundError(f'Task not found: {task_id}')
                if row['status'] in TERMINAL_STATES:
                    raise TaskConflictError(f'Cannot handover terminal task ({row["status"]})')

                cur_ver = int(row['commander_version'])
                if not force:
                    if expected_version is None:
                        raise TaskConflictError('expected_version is required for non-force handover')
                    if int(expected_version) != cur_ver:
                        raise TaskConflictError(
                            f'Stale commander_version {expected_version}; current is {cur_ver}'
                        )
                    if actor != row['commander']:
                        raise TaskConflictError(
                            f'Only current commander "{row["commander"]}" or local user may hand over task'
                        )

                next_ver = cur_ver + 1
                cur = conn.execute(
                    '''
                    UPDATE tasks
                    SET commander = ?, commander_version = ?, updated_at = ?
                    WHERE task_id = ? AND commander_version = ?
                    ''',
                    (new_commander, next_ver, now, row['task_id'], cur_ver),
                )
                if cur.rowcount != 1:
                    raise TaskConflictError('Concurrent handover conflict')
                self._append_event(
                    conn,
                    task_id=row['task_id'],
                    event_type='handover',
                    actor=actor,
                    commander_version=next_ver,
                    detail={'from': row['commander'], 'to': new_commander, 'force': force},
                    now=now,
                )
                out = dict(conn.execute('SELECT * FROM tasks WHERE task_id = ?', (row['task_id'],)).fetchone())
                conn.execute('COMMIT')
                return out
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def reap_stale_self_tasks(self, *, daemon_id: str, active_task_ids: set[str]) -> list[str]:
        """Mark tasks owned by THIS daemon that are no longer tracked in memory as needs_check."""
        now = time.time()
        reaped: list[str] = []
        with self._connect() as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                rows = conn.execute(
                    "SELECT * FROM tasks WHERE status IN ('running', 'cancelling') AND daemon_id = ?",
                    (daemon_id,),
                ).fetchall()
                for row in rows:
                    if row['task_id'] in active_task_ids:
                        continue
                    conn.execute(
                        '''
                        UPDATE tasks
                        SET status = 'needs_check',
                            error_summary = 'Worker thread exited without recording final state; inspect workspace.',
                            updated_at = ?, finished_at = ?
                        WHERE task_id = ?
                        ''',
                        (now, now, row['task_id']),
                    )
                    self._append_event(
                        conn,
                        task_id=row['task_id'],
                        event_type='needs_check',
                        actor='daemon',
                        commander_version=row['commander_version'],
                        detail={'reason': 'reaped_missing_worker_thread', 'daemon_id': daemon_id},
                        now=now,
                    )
                    reaped.append(row['task_id'])
                conn.execute('COMMIT')
            except BaseException:
                conn.execute('ROLLBACK')
                raise
        return reaped

    def recover_orphaned_tasks(self, *, active_daemon_id: str) -> list[str]:
        """Mark tasks stuck in running/cancelling from a dead daemon as needs_check (never auto-rerun)."""
        now = time.time()
        recovered: list[str] = []
        with self._connect() as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                rows = conn.execute(
                    "SELECT * FROM tasks WHERE status IN ('running', 'cancelling') AND daemon_id != ?",
                    (active_daemon_id,),
                ).fetchall()
                for row in rows:
                    conn.execute(
                        '''
                        UPDATE tasks
                        SET status = 'needs_check',
                            error_summary = 'Previous daemon exited before task finished; inspect workspace before retrying.',
                            updated_at = ?, finished_at = ?
                        WHERE task_id = ?
                        ''',
                        (now, now, row['task_id']),
                    )
                    self._append_event(
                        conn,
                        task_id=row['task_id'],
                        event_type='needs_check',
                        actor='daemon',
                        commander_version=row['commander_version'],
                        detail={'previous_daemon_id': row['daemon_id'], 'new_daemon_id': active_daemon_id},
                        now=now,
                    )
                    recovered.append(row['task_id'])
                conn.execute('COMMIT')
            except BaseException:
                conn.execute('ROLLBACK')
                raise
        return recovered

    def upsert_daemon_heartbeat(
        self,
        *,
        daemon_id: str,
        pid: int,
        started_at: float,
        max_workers: int,
        detached_from_job: bool = True,
    ) -> bool:
        """Update daemon heartbeat; returns True if stop_requested flag is set."""
        now = time.time()
        det = 1 if detached_from_job else 0
        with self._connect() as conn:
            conn.execute('BEGIN IMMEDIATE')
            try:
                cur = conn.execute('SELECT daemon_id, stop_requested FROM daemon_state WHERE slot = 1').fetchone()
                stop_req = bool(cur and cur['daemon_id'] == daemon_id and cur['stop_requested'])
                if cur is None or cur['daemon_id'] != daemon_id:
                    conn.execute(
                        '''
                        INSERT OR REPLACE INTO daemon_state
                            (slot, daemon_id, pid, started_at, heartbeat_at, max_workers, stop_requested, detached_from_job)
                        VALUES (1, ?, ?, ?, ?, ?, 0, ?)
                        ''',
                        (daemon_id, int(pid), started_at, now, int(max_workers), det),
                    )
                    stop_req = False
                else:
                    conn.execute(
                        'UPDATE daemon_state SET pid = ?, heartbeat_at = ?, max_workers = ?, detached_from_job = ? WHERE slot = 1',
                        (int(pid), now, int(max_workers), det),
                    )
                conn.execute('COMMIT')
                return stop_req
            except BaseException:
                conn.execute('ROLLBACK')
                raise

    def request_daemon_stop(self) -> None:
        with self._connect() as conn:
            conn.execute('UPDATE daemon_state SET stop_requested = 1 WHERE slot = 1')

    def get_daemon_state(self) -> dict | None:
        with self._connect() as conn:
            row = conn.execute('SELECT * FROM daemon_state WHERE slot = 1').fetchone()
        return dict(row) if row is not None else None
