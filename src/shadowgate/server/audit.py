"""Append-only hash-chained audit log with a head anchor.

Each entry embeds the SHA-256 of the previous entry's canonical serialized form, so
editing, reordering or deleting an entry in the middle breaks the chain.

Deleting the newest entries keeps the remaining chain valid, so the head is anchored
separately: after every write, ``<log>.head`` records the entry count and the last hash.
:meth:`AuditLog.verify` reports a log that is shorter than its anchor, or disagrees with
it, as truncated. The anchor defends against tampering with the log alone; someone who
can rewrite both files consistently is not detected (ship the head hash off the host for
that).

Appends are O(1): the head (hash, entry count, file size) is cached per file and reloaded
only when the file size shows that something else wrote to it. Reading the head and
writing new entries happen under one lock per file, so concurrent writers cannot fork the
chain. The lock and cache are per process; run a single server process per audit file.

When attached to the store's :class:`~shadowgate.server.db.Transaction`, entries appended
inside a transaction are held back and written just before it commits (and dropped if
it rolls back), so the log never records a change the database undid.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from shadowgate.server.db import Transaction

GENESIS = "0" * 64
ANCHOR_MISMATCH = "audit_anchor_mismatch"


@dataclass
class _FileState:
    """Per-file lock and cached head, shared by every AuditLog on that file."""

    lock: threading.Lock = field(default_factory=threading.Lock)
    size: int = -1  # -1: not loaded
    count: int = 0
    head: str = GENESIS


_STATES: dict[Path, _FileState] = {}
_STATES_GUARD = threading.Lock()


def _state_for(path: Path) -> _FileState:
    with _STATES_GUARD:
        return _STATES.setdefault(path.resolve(), _FileState())


def _canonical(entry: dict[str, Any]) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()


def _digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


@dataclass
class Verification:
    ok: bool
    entries: int  # entries in the log
    verified: int  # leading entries whose chain checks out
    anchored: int | None  # entry count recorded in the anchor (None: no anchor)
    error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "entries": self.entries, "verified": self.verified,
                "anchored": self.anchored, "error": self.error}


class AuditLog:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.anchor_path = self.path.with_name(self.path.name + ".head")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self.path.touch()
        self._state = _state_for(self.path)
        self._tx: Transaction | None = None
        self._pending: list[dict[str, Any]] = []
        with self._state.lock:
            if not self.anchor_path.exists():
                # first use, or a log from before anchoring: trust what is there now
                self._load()
                self._write_anchor()

    def attach(self, tx: Transaction) -> None:
        """Defer appends made inside ``tx`` until it commits."""
        self._tx = tx

    # --- writing ----------------------------------------------------------------------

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

    def _load(self) -> list[str | None]:
        """Recompute the cached head from the file (caller holds the lock).

        Returns each entry's hash (None for a corrupt line)."""
        data = self.path.read_bytes()
        hashes: list[str | None] = []
        head = GENESIS
        for line in data.splitlines():
            if not line.strip():
                continue
            value: str | None = None
            # a corrupt line keeps the previous head; verify() reports it
            with contextlib.suppress(ValueError, KeyError, TypeError):
                value = head = str(json.loads(line)["hash"])
            hashes.append(value)
        self._state.size, self._state.count, self._state.head = len(data), len(hashes), head
        return hashes

    def _read_anchor(self) -> tuple[int, str] | None:
        try:
            anchor = json.loads(self.anchor_path.read_text())
            return int(anchor["count"]), str(anchor["head"])
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def _anchor_mismatch(self, hashes: list[str | None]) -> dict[str, Any] | None:
        """Describe how the reloaded log disagrees with its anchor, if it does."""
        anchor = self._read_anchor()
        if anchor is None:
            return {"reason": "anchor missing or unreadable", "found_entries": len(hashes)}
        count, head = anchor
        if len(hashes) < count:
            return {"reason": "entries removed", "anchored_entries": count,
                    "found_entries": len(hashes)}
        if count and hashes[count - 1] != head:
            return {"reason": "log rewritten", "anchored_entries": count,
                    "found_entries": len(hashes)}
        return None

    def _write(self, records: list[dict[str, Any]]) -> None:
        state = self._state
        with state.lock:
            if state.size != self.path.stat().st_size:
                # first write in this process, or the file changed behind our back
                mismatch = self._anchor_mismatch(self._load())
                if mismatch is not None:
                    # keep the evidence: preserve the old anchor and record the event
                    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
                    with contextlib.suppress(FileNotFoundError):
                        os.replace(self.anchor_path,
                                   self.anchor_path.with_name(f"{self.anchor_path.name}.{stamp}"))
                    records = [{"ts": datetime.now(UTC).isoformat(),
                                "event": ANCHOR_MISMATCH, "actor": "audit", "target": "audit",
                                "detail": mismatch}, *records]
            prev, lines = state.head, []
            for record in records:
                entry = {**record, "prev": prev}
                entry["hash"] = prev = _digest(_canonical(entry))
                lines.append(json.dumps(entry) + "\n")
            payload = "".join(lines).encode()
            with self.path.open("ab") as f:
                f.write(payload)
            state.size += len(payload)
            state.count += len(records)
            state.head = prev
            self._write_anchor()

    def _write_anchor(self) -> None:
        tmp = self.anchor_path.with_name(self.anchor_path.name + ".tmp")
        tmp.write_text(json.dumps({"count": self._state.count, "head": self._state.head}))
        os.replace(tmp, self.anchor_path)

    # --- reading ----------------------------------------------------------------------

    def _read(self) -> tuple[bytes, str | None]:
        with self._state.lock:  # never observe a half-written line or a stale anchor
            data = self.path.read_bytes()
            try:
                anchor = self.anchor_path.read_text()
            except FileNotFoundError:
                anchor = None
        return data, anchor

    def entries(self) -> list[dict[str, Any]]:
        data, _ = self._read()
        out: list[dict[str, Any]] = []
        for line in data.splitlines():
            if line.strip():
                try:
                    out.append(json.loads(line))
                except ValueError:
                    out.append({"corrupt": line.decode(errors="replace")})
        return out

    def verify(self) -> Verification:
        data, anchor_text = self._read()
        lines = [line for line in data.splitlines() if line.strip()]
        prev, verified, error = GENESIS, 0, None
        mismatch_at: int | None = None
        hashes: list[str] = []
        for number, line in enumerate(lines, start=1):
            try:
                entry = json.loads(line)
                body = {k: v for k, v in entry.items() if k != "hash"}
                valid = entry.get("prev") == prev and _digest(_canonical(body)) == entry["hash"]
            except (ValueError, KeyError, TypeError, AttributeError):
                valid = False
            if not valid:
                error = f"entry {number} is altered, reordered, or out of sequence"
                break
            prev = entry["hash"]
            hashes.append(prev)
            verified = number
            if entry.get("event") == ANCHOR_MISMATCH and mismatch_at is None:
                mismatch_at = number

        anchored: int | None = None
        try:
            anchor = json.loads(anchor_text) if anchor_text is not None else None
            if anchor is not None:
                anchored = int(anchor["count"])
                anchor_head = str(anchor["head"])
        except (ValueError, KeyError, TypeError):
            error = error or f"anchor {self.anchor_path.name} is unreadable"
            anchor = None
        if anchor is None and anchor_text is None:
            error = error or f"anchor {self.anchor_path.name} is missing"
        elif anchor is not None and error is None:
            assert anchored is not None
            if len(lines) < anchored:
                error = (f"log has {len(lines)} entries but the anchor records {anchored}: "
                         "the newest entries were removed")
            elif anchored and hashes[anchored - 1] != anchor_head:
                error = f"entry {anchored} does not match the anchor: the log was rewritten"
        if error is None and mismatch_at is not None:
            error = (f"entry {mismatch_at} records that the log was truncated or rewritten "
                     "before it; the old anchor was kept beside the log")
        return Verification(ok=error is None, entries=len(lines), verified=verified,
                            anchored=anchored, error=error)

    def verify_chain(self) -> bool:
        return self.verify().ok
