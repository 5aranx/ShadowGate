"""Serialized, transactional access to the shared sqlite3 connection.

``Store``, ``SqlQueue`` and ``RunEngine`` share one connection that FastAPI uses from its
threadpool. They also share one :class:`Transaction`, a re-entrant lock that doubles as
a unit of work:

* entering it takes the lock, so only one thread uses the connection at a time;
* the outermost exit commits, and any exception rolls back everything done since the
  outermost entry, including work done by nested calls;
* nested entries join the outer unit instead of committing on their own;
* work outside the database (the audit file) can join too, with :meth:`Transaction.defer`:
  it runs just before the commit, and a failure there rolls the database back.

Methods decorated with :func:`locked` run inside it, so a whole request (for example,
claim a job and write its audit entry) can be made atomic by wrapping it in
``with store.transaction():``. Helpers never call ``commit()`` themselves.
"""

from __future__ import annotations

import functools
import sqlite3
import threading
from collections.abc import Callable
from contextlib import AbstractContextManager
from types import TracebackType
from typing import Any, Concatenate, Protocol

__all__ = ["Transaction", "locked"]


class Transaction:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._lock = threading.RLock()
        self._depth = 0
        self._failed = False
        self._owner: int | None = None
        self._hooks: list[tuple[Callable[[], None], Callable[[], None]]] = []

    @property
    def active(self) -> bool:
        """True when the calling thread is inside this transaction."""
        return self._depth > 0 and self._owner == threading.get_ident()

    def defer(self, before_commit: Callable[[], None], on_rollback: Callable[[], None]) -> None:
        """Run ``before_commit`` just before the outermost commit, or ``on_rollback``
        instead if the unit fails. Only valid while :attr:`active`."""
        if not self.active:
            raise RuntimeError("defer() outside the transaction")
        self._hooks.append((before_commit, on_rollback))

    def __enter__(self) -> sqlite3.Connection:
        self._lock.acquire()
        self._depth += 1
        self._owner = threading.get_ident()
        return self._conn

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        try:
            if exc_type is not None:
                self._failed = True
            self._depth -= 1
            if self._depth:
                return
            self._owner = None
            failed, self._failed = self._failed, False
            hooks, self._hooks = self._hooks, []
            if not failed:
                try:
                    for before_commit, _ in hooks:
                        before_commit()
                except BaseException:
                    self._rollback(hooks)
                    raise
                self._conn.commit()
                return
            self._rollback(hooks)
            if exc_type is None:
                # an inner unit failed and its exception was swallowed: never commit half
                raise RuntimeError("transaction rolled back: a nested operation failed")
        finally:
            self._lock.release()

    def _rollback(self, hooks: list[tuple[Callable[[], None], Callable[[], None]]]) -> None:
        self._conn.rollback()
        for _, on_rollback in hooks:
            on_rollback()


class _HasLock(Protocol):
    @property
    def _lock(self) -> AbstractContextManager[Any]: ...


def locked[S: _HasLock, **P, R](
    method: Callable[Concatenate[S, P], R],
) -> Callable[Concatenate[S, P], R]:
    """Run ``method`` inside ``self._lock`` (a :class:`Transaction`)."""

    def wrapper(self: S, /, *args: P.args, **kwargs: P.kwargs) -> R:
        with self._lock:
            return method(self, *args, **kwargs)

    functools.update_wrapper(wrapper, method)
    return wrapper
