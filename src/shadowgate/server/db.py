"""Serialized access to the shared sqlite3 connection.

``Store``, ``SqlQueue`` and ``RunEngine`` share one connection that FastAPI uses from its
threadpool. A sqlite3 connection is not safe for concurrent use, so every method that
touches it holds the same re-entrant lock: whole operations (including nested engine
calls) run one at a time, and no thread sees another thread's half-finished statement.
"""

from __future__ import annotations

import functools
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import Any, Concatenate, Protocol

__all__ = ["locked"]


class _HasLock(Protocol):
    @property
    def _lock(self) -> AbstractContextManager[Any]: ...


def locked[S: _HasLock, **P, R](
    method: Callable[Concatenate[S, P], R],
) -> Callable[Concatenate[S, P], R]:
    """Run ``method`` while holding ``self._lock``."""

    def wrapper(self: S, /, *args: P.args, **kwargs: P.kwargs) -> R:
        with self._lock:
            return method(self, *args, **kwargs)

    functools.update_wrapper(wrapper, method)
    return wrapper
