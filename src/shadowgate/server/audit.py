"""Append-only hash-chained audit log.

Each entry embeds the SHA-256 of the previous entry's canonical serialized
form. verify_chain walks the log and fails on any mutation, reorder, or
deletion.

Appends are serialized per file: reading the head and writing the new entry happen under
one lock, so concurrent writers cannot both chain onto the same predecessor. The lock is
per process; run a single server process per audit file.

When attached to the store's :class:`~shadowgate.server.db.Transaction`, entries appended
inside a transaction are held back and written just before it commits (and dropped if
it rolls back), so the log never records a change the database undid.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from shadowgate.server.db import Transaction

GENESIS = "0" * 64

_FILE_LOCKS: dict[Path, threading.Lock] = {}
_FILE_LOCKS_GUARD = threading.Lock()


def _lock_for(path: Path) -> threading.Lock:
    with _FILE_LOCKS_GUARD:
        return _FILE_LOCKS.setdefault(path.resolve(), threading.Lock())


def _canonical(entry: dict[str, Any]) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()


def _digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self.path.touch()
        self._append_lock = _lock_for(self.path)
        self._tx: Transaction | None = None
        self._pending: list[dict[str, Any]] = []

    def attach(self, tx: Transaction) -> None:
        """Defer appends made inside ``tx`` until it commits."""
        self._tx = tx

    def _last_hash(self) -> str:
        last = GENESIS
        for line in self.path.read_text().splitlines():
            if line.strip():
                with contextlib.suppress(json.JSONDecodeError, KeyError):
                    last = json.loads(line)["hash"]
        return last

    def append(
        self, event: str, actor: str, target: str, detail: dict[str, Any] | None = None
    ) -> None:
        record: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(),
            "event": event,
            "actor": actor,
            "target": target,
            "detail": detail or {},
        }
        if self._tx is not None and self._tx.active:
            if not self._pending:
                self._tx.defer(self._flush, self._pending.clear)
            self._pending.append(record)
            return
        self._write([record])

    def _flush(self) -> None:
        records, self._pending = self._pending, []
        self._write(records)

    def _write(self, records: list[dict[str, Any]]) -> None:
        with self._append_lock:
            prev = self._last_hash()
            lines = []
            for record in records:
                entry = {**record, "prev": prev}
                entry["hash"] = prev = _digest(_canonical(entry))
                lines.append(json.dumps(entry) + "\n")
            with self.path.open("a") as f:
                f.write("".join(lines))

    def entries(self) -> list[dict[str, Any]]:
        with self._append_lock:  # never observe a half-written line
            text = self.path.read_text()
        out: list[dict[str, Any]] = []
        for line in text.splitlines():
            if line.strip():
                out.append(json.loads(line))
        return out

    def verify_chain(self) -> bool:
        prev = GENESIS
        for entry in self.entries():
            if entry.get("prev") != prev:
                return False
            expected = _digest(_canonical({k: v for k, v in entry.items() if k != "hash"}))
            if expected != entry.get("hash"):
                return False
            prev = entry["hash"]
        return True
