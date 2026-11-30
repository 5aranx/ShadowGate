"""Single sqlite store (WAL) for agents, enrollment tokens, and job state.

All writes go through one module so enrollment-token burn and job claim share
transactional semantics with the audit hash chain.
"""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any

from shadowgate.server.audit import AuditLog
from shadowgate.server.db import Transaction, locked
from shadowgate.server.queue import SqlQueue


class EnrollOutcome(StrEnum):
    ENROLLED = "enrolled"
    INVALID_TOKEN = "invalid_token"
    CONFLICT = "conflict"


class Store:
    def __init__(self, path: str, audit: AuditLog | None = None) -> None:
        self.path = path
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path, check_same_thread=False)
        # Lock and unit of work for self._conn, shared with the queue and run engine.
        self._lock = Transaction(self._conn)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._setup()
        self.queue = SqlQueue(path, conn=self._conn, lock=self._lock)
        self.audit: AuditLog = audit or AuditLog(str(Path(path).parent / "audit.log"))
        self.audit.attach(self._lock)
        from shadowgate.server.runs import RunEngine

        self.engine = RunEngine(self._conn, self.queue, self.audit, lock=self._lock)

    @locked
    def _setup(self) -> None:
        with closing(self._conn.cursor()) as cur:
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS agents(
                    id TEXT PRIMARY KEY,
                    tags TEXT NOT NULL DEFAULT '',
                    enrolled_at TEXT NOT NULL,
                    secret_hash TEXT
                );
                CREATE TABLE IF NOT EXISTS enroll_tokens(
                    token TEXT PRIMARY KEY,
                    minted_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    burned_at TEXT,
                    agent_id TEXT
                );
                """
            )
            if "secret_hash" not in {row[1] for row in cur.execute("PRAGMA table_info(agents)")}:
                cur.execute("ALTER TABLE agents ADD COLUMN secret_hash TEXT")
            cur.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_agents_secret_hash "
                        "ON agents(secret_hash)")
        self._conn.commit()

    @locked
    def mint_token(self, ttl_minutes: int = 30, agent_id: str | None = None) -> str:
        token = secrets.token_urlsafe(24)
        minted = datetime.now(UTC)
        expires = minted + timedelta(minutes=ttl_minutes)
        self._conn.execute(
            "INSERT INTO enroll_tokens(token,minted_at,expires_at,agent_id) VALUES(?,?,?,?)",
            (token, minted.isoformat(), expires.isoformat(), agent_id),
        )
        return token

    def enroll_agent(
        self, agent_id: str, token: str, tags: str
    ) -> tuple[EnrollOutcome, str | None]:
        with closing(sqlite3.connect(self.path, timeout=5)) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            now = datetime.now(UTC).isoformat()
            invitation = conn.execute(
                "UPDATE enroll_tokens SET burned_at=? WHERE token=? AND burned_at IS NULL "
                "AND expires_at>? AND (agent_id IS NULL OR agent_id=?) RETURNING agent_id",
                (now, token, now, agent_id),
            ).fetchone()
            if invitation is None:
                conn.rollback()
                return EnrollOutcome.INVALID_TOKEN, None
            bound = invitation[0] is not None
            secret = secrets.token_urlsafe(32)
            digest = hashlib.sha256(secret.encode()).hexdigest()
            inserted = conn.execute(
                "INSERT INTO agents(id,tags,enrolled_at,secret_hash) VALUES(?,?,?,?) "
                "ON CONFLICT(id) DO NOTHING", (agent_id, tags, now, digest),
            ).rowcount
            if not inserted:
                row = conn.execute(
                    "UPDATE agents SET secret_hash=? WHERE id=? AND secret_hash IS NULL AND ? "
                    "RETURNING tags", (digest, agent_id, bound),
                ).fetchone()
                if row is None:
                    conn.rollback()
                    return EnrollOutcome.CONFLICT, None
                tags = row[0]
            # Inside the transaction: if the audit write fails, the enrollment and the
            # token burn roll back, so no credential exists that nobody received.
            self.audit.append("agent_enrolled", actor=agent_id, target="server",
                              detail={"tags": tags, "bound": bound, "reclaimed": not inserted})
        return EnrollOutcome.ENROLLED, secret

    def transaction(self) -> Transaction:
        """One atomic unit of work over the store, queue and run engine."""
        return self._lock

    @locked
    def authenticate_agent(self, token: str) -> str | None:
        digest = hashlib.sha256(token.encode()).hexdigest()
        row = self._conn.execute("SELECT id FROM agents WHERE secret_hash=?", (digest,)).fetchone()
        return str(row[0]) if row else None

    @locked
    def list_agents(self) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT id,tags,enrolled_at FROM agents").fetchall()
        return [{"id": r[0], "tags": r[1], "enrolled_at": r[2]} for r in rows]

    @locked
    def enrollment_count(self) -> int:
        return int(self._conn.execute("SELECT COUNT(*) FROM agents").fetchone()[0])
