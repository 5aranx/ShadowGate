"""DB-backed queue with atomic, exactly-once claim via UPDATE ... RETURNING."""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from shadowgate.server.db import locked


class CompletionOutcome(StrEnum):
    ACCEPTED = "accepted"
    DUPLICATE = "duplicate"
    NOT_FOUND = "not_found"
    CONFLICT = "conflict"


@dataclass
class ClaimedJob:
    id: str
    action: str
    params: dict[str, Any]


class SqlQueue:
    """Synchronous SQLite queue for correctness tests; the async wrapper is a
    thin coroutine around the same pattern. Atomicity comes from a single
    UPDATE constrained to status='queued'. A connection shared with other components
    must be passed together with the lock that guards it."""

    def __init__(
        self,
        path: str,
        conn: sqlite3.Connection | None = None,
        lock: threading.RLock | None = None,
    ) -> None:
        self.path = path
        self._lock = lock or threading.RLock()
        if conn is not None:
            self._conn = conn
        else:
            self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._setup()

    @locked
    def _setup(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS qjobs(
                id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                action TEXT NOT NULL,
                params TEXT NOT NULL DEFAULT '{}',
                status TEXT NOT NULL DEFAULT 'queued'
            );
            CREATE INDEX IF NOT EXISTS idx_qjobs_status ON qjobs(status);
            """
        )
        self._conn.commit()

    @locked
    def enqueue(self, job_id: str, agent_id: str, action: str, params: dict[str, Any]) -> None:
        self._conn.execute(
            "INSERT INTO qjobs(id,agent_id,action,params,status) VALUES(?,?,?,?,'queued')",
            (job_id, agent_id, action, json.dumps(params)),
        )
        self._conn.commit()

    @locked
    def claim_next(self, agent_id: str) -> ClaimedJob | None:
        cur = self._conn.execute(
            """
            UPDATE qjobs SET status='running'
            WHERE id = (SELECT id FROM qjobs WHERE status='queued'
                        AND agent_id=? ORDER BY rowid LIMIT 1)
            RETURNING id, action, params
            """,
            (agent_id,),
        )
        row = cur.fetchone()
        self._conn.commit()
        if row is None:
            return None
        return ClaimedJob(id=row[0], action=row[1], params=json.loads(row[2]))

    @locked
    def complete(
        self, job_id: str, *, agent_id: str, success: bool, data: dict[str, Any]
    ) -> CompletionOutcome:
        status = "done" if success else "failed"
        updated = self._conn.execute(
            "UPDATE qjobs SET status=? WHERE id=? AND agent_id=? AND status='running'",
            (status, job_id, agent_id),
        ).rowcount
        self._conn.commit()
        if updated:
            return CompletionOutcome.ACCEPTED
        row = self._conn.execute(
            "SELECT status FROM qjobs WHERE id=? AND agent_id=?", (job_id, agent_id)
        ).fetchone()
        if row is None:
            return CompletionOutcome.NOT_FOUND
        if row[0] == status:
            return CompletionOutcome.DUPLICATE
        return CompletionOutcome.CONFLICT

    @locked
    def stats(self) -> dict[str, int]:
        rows = self._conn.execute("SELECT status, COUNT(*) FROM qjobs GROUP BY status").fetchall()
        return {status: count for status, count in rows}
