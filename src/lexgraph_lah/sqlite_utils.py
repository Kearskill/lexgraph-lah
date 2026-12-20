"""Shared SQLite WAL connection, per-path lock registry, and BEGIN IMMEDIATE transaction helpers."""

from __future__ import annotations

import random
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

_REGISTRY_LOCK = threading.Lock()
_SQLITE_PATH_LOCKS: dict[str, threading.RLock] = {}
_ACTIVE_TX_LOCK = threading.Lock()
_ACTIVE_TX_CONNS: set[int] = set()


def get_sqlite_path_lock(db_path: str | Path) -> threading.RLock:
    """Return a process-wide reentrant lock keyed by resolved SQLite path (fresh for `:memory:`)."""
    raw = str(db_path)
    if raw == ":memory:":
        return threading.RLock()
    resolved = str(Path(raw).resolve())
    with _REGISTRY_LOCK:
        lock = _SQLITE_PATH_LOCKS.get(resolved)
        if lock is None:
            lock = threading.RLock()
            _SQLITE_PATH_LOCKS[resolved] = lock
        return lock


def is_sqlite_lock_error(exc: BaseException) -> bool:
    """Return True when `exc` is a transient SQLite lock or busy contention error."""
    if not isinstance(exc, sqlite3.OperationalError):
        return False
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def connect_sqlite_wal(
    db_path: str | Path,
    *,
    timeout: float = 30.0,
) -> tuple[sqlite3.Connection, threading.RLock]:
    """Open a SQLite connection configured with explicit manual transactions, busy_timeout, and WAL."""
    raw = str(db_path)
    if raw != ":memory:":
        Path(raw).parent.mkdir(parents=True, exist_ok=True)
    lock = get_sqlite_path_lock(raw)
    conn = sqlite3.connect(
        raw,
        timeout=timeout,
        check_same_thread=False,
        isolation_level=None,
    )
    with lock:
        conn.execute(f"PRAGMA busy_timeout={int(max(1.0, timeout) * 1000)};")
        if raw != ":memory:":
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA temp_store=MEMORY;")
    return conn, lock


@contextmanager
def sqlite_write_tx(
    conn: sqlite3.Connection,
    lock: threading.RLock,
    *,
    max_retries: int = 12,
) -> Iterator[None]:
    """
    Serialize SQLite writes inside a process lock + `BEGIN IMMEDIATE` transaction
    with bounded exponential jittered retry on transient lock/busy errors.
    Re-entrant calls on the same connection under the held `RLock` join the outer tx.
    """
    conn_key = id(conn)
    with lock:
        with _ACTIVE_TX_LOCK:
            already_active = conn_key in _ACTIVE_TX_CONNS
        if already_active:
            yield
            return

        for attempt in range(max_retries + 1):
            try:
                conn.execute("BEGIN IMMEDIATE")
                break
            except sqlite3.OperationalError as exc:
                if not is_sqlite_lock_error(exc) or attempt >= max_retries:
                    raise
                delay = min(0.1, 0.002 * (2 ** min(attempt, 6))) + random.uniform(
                    0.0, 0.005
                )
                time.sleep(delay)

        with _ACTIVE_TX_LOCK:
            _ACTIVE_TX_CONNS.add(conn_key)
        try:
            yield
            conn.execute("COMMIT")
        except BaseException:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            with _ACTIVE_TX_LOCK:
                _ACTIVE_TX_CONNS.discard(conn_key)
