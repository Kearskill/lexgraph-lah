"""Unified SQLite WAL + PostgreSQL DB-API adapter for persistence backends."""

from __future__ import annotations

import importlib
import sqlite3
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, ClassVar, Literal

from lexgraph_lah.sqlite_utils import connect_sqlite_wal, sqlite_write_tx
from lexgraph_lah.storage.ddl import ddl_for


class SQLAdapter:
    """Dialect-agnostic relational adapter supporting SQLite WAL and PostgreSQL."""

    def __init__(
        self,
        dialect: Literal["sqlite", "postgres"],
        *,
        db_path: str | Path = ":memory:",
        dsn: str = "",
        connection_factory: Callable[[], Any] | None = None,
        row_factory: bool = False,
    ) -> None:
        self.dialect = dialect
        self.db_path = str(db_path)
        self.dsn = dsn
        self._connection_factory = connection_factory
        self._sqlite_conn: sqlite3.Connection | None = None
        self._pg_conn: Any = None
        self._ready = False
        if dialect == "sqlite":
            self._sqlite_conn, self._lock = connect_sqlite_wal(self.db_path)
            if row_factory:
                self._sqlite_conn.row_factory = sqlite3.Row
        else:
            self._lock = threading.RLock()

    @property
    def is_postgres(self) -> bool:
        return self.dialect == "postgres"

    @property
    def lock(self) -> threading.RLock:
        return self._lock

    @property
    def conn(self) -> Any:
        if self.dialect == "sqlite":
            return self._sqlite_conn
        if self._pg_conn is None:
            if self._connection_factory is not None:
                self._pg_conn = self._connection_factory()
            else:
                self._pg_conn = importlib.import_module("psycopg").connect(self.dsn)
        return self._pg_conn

    def translate(self, sql: str) -> str:
        return sql.replace("?", "%s") if self.is_postgres else sql

    @contextmanager
    def tx(self) -> Iterator[None]:
        if self.dialect == "sqlite":
            assert self._sqlite_conn is not None
            with sqlite_write_tx(self._sqlite_conn, self._lock):
                yield
            return
        with self._lock:
            conn = self.conn
            try:
                yield
                conn.commit()
            except Exception:
                if hasattr(conn, "rollback"):
                    conn.rollback()
                raise

    def _run(
        self,
        sql: str,
        params: tuple[Any, ...] = (),
        *,
        mode: Literal["exec", "one", "all", "dicts"] = "exec",
    ) -> Any:
        q = self.translate(sql)
        with self._lock:
            if self.dialect == "sqlite":
                assert self._sqlite_conn is not None
                cur = self._sqlite_conn.execute(q, params)
                if mode == "one":
                    return cur.fetchone()
                if mode == "all":
                    return cur.fetchall()
                if mode == "dicts":
                    return [dict(r) for r in cur.fetchall()]
                return int(cur.rowcount or 0)

            conn = self.conn
            cur = conn.cursor()
            try:
                cur.execute(q, params)
                if mode == "one":
                    return cur.fetchone() if hasattr(cur, "fetchone") else None
                if mode == "all":
                    return cur.fetchall() if hasattr(cur, "fetchall") else []
                if mode == "dicts":
                    rows = cur.fetchall() if hasattr(cur, "fetchall") else []
                    if not rows:
                        return []
                    if isinstance(rows[0], dict):
                        return [dict(r) for r in rows]
                    cols = [
                        str(c[0]) for c in (getattr(cur, "description", None) or ())
                    ]
                    return [dict(zip(cols, r, strict=False)) for r in rows]
                return int(getattr(cur, "rowcount", 0) or 0)
            finally:
                if hasattr(cur, "close"):
                    cur.close()

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        return int(self._run(sql, params, mode="exec"))

    def fetchone(self, sql: str, params: tuple[Any, ...] = ()) -> Any:
        with self._lock:
            return self._run(sql, params, mode="one")

    def fetchall(self, sql: str, params: tuple[Any, ...] = ()) -> list[Any]:
        with self._lock:
            return list(self._run(sql, params, mode="all"))

    def fetch_dicts(
        self, sql: str, params: tuple[Any, ...] = ()
    ) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._run(sql, params, mode="dicts"))

    def ensure_schema(
        self,
        ddl_keys: tuple[str, ...],
        *,
        extra_columns: dict[str, tuple[tuple[str, str], ...]] | None = None,
    ) -> None:
        with self.tx():
            deferred_indexes: list[str] = []
            for key in ddl_keys:
                for stmt in ddl_for(key, self.dialect):
                    upper = stmt.lstrip().upper()
                    if upper.startswith("ALTER"):
                        continue
                    if upper.startswith(("CREATE INDEX", "CREATE UNIQUE INDEX")):
                        deferred_indexes.append(stmt)
                    else:
                        self.execute(stmt)
            if extra_columns:
                for table, cols in extra_columns.items():
                    if self.dialect == "sqlite":
                        existing = {
                            str(r[1])
                            for r in self._run(
                                f"PRAGMA table_info({table})", mode="all"
                            )
                        }
                        for col, col_def in cols:
                            if col not in existing:
                                self.execute(
                                    f"ALTER TABLE {table} ADD COLUMN {col} {col_def}"
                                )
                    else:
                        col_csv = ", ".join(c for c, _ in cols)
                        try:
                            self.execute(f"SELECT {col_csv} FROM {table} LIMIT 0")
                        except Exception:  # noqa: BLE001
                            if hasattr(self.conn, "rollback"):
                                self.conn.rollback()
                            for col, col_def in cols:
                                self.execute(
                                    f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {col} {col_def}"
                                )
            for idx_stmt in deferred_indexes:
                self.execute(idx_stmt)

    def upsert(
        self,
        table: str,
        cols: tuple[str, ...],
        conflict_cols: tuple[str, ...],
        vals: tuple[Any, ...],
        *,
        update_cols: tuple[str, ...] | None = None,
    ) -> int:
        upd = (
            update_cols
            if update_cols is not None
            else tuple(c for c in cols if c not in conflict_cols)
        )
        ph = ", ".join("?" for _ in cols)
        col_sql = ", ".join(cols)
        conf_sql = ", ".join(conflict_cols)
        set_sql = ", ".join(f"{c} = EXCLUDED.{c}" for c in upd)
        return self.execute(
            f"INSERT INTO {table} ({col_sql}) VALUES ({ph}) "
            f"ON CONFLICT ({conf_sql}) DO UPDATE SET {set_sql}",
            vals,
        )

    def delete_where(
        self, table: str, where: str = "", params: tuple[Any, ...] = ()
    ) -> int:
        suffix = f" WHERE {where}" if where else ""
        with self.tx():
            return self.execute(f"DELETE FROM {table}{suffix}", params)

    def ensure_ready(
        self,
        ddl_keys: tuple[str, ...],
        *,
        extra_columns: dict[str, tuple[tuple[str, str], ...]] | None = None,
    ) -> None:
        if not self._ready:
            self.ensure_schema(ddl_keys, extra_columns=extra_columns)
            self._ready = True

    def close(self) -> None:
        with self._lock:
            if self._sqlite_conn is not None:
                self._sqlite_conn.close()
                self._sqlite_conn = None
            if self._pg_conn is not None and hasattr(self._pg_conn, "close"):
                self._pg_conn.close()
                self._pg_conn = None


class SQLModelBackend:
    """Shared lazy-init SQLite/Postgres helper base for tenant-scoped JSON model stores."""

    _sql: SQLAdapter
    _ddl_keys: ClassVar[tuple[str, ...]] = ()
    _extra_columns: ClassVar[dict[str, tuple[tuple[str, str], ...]] | None] = None

    def _init_adapter(self, adapter: SQLAdapter) -> None:
        self._sql = adapter
        self._lock = adapter.lock
        self._conn = adapter._sqlite_conn if not adapter.is_postgres else None
        if not adapter.is_postgres and self._ddl_keys:
            adapter.ensure_ready(self._ddl_keys, extra_columns=self._extra_columns)

    def _ensure_ready(self) -> None:
        if self._ddl_keys:
            self._sql.ensure_ready(self._ddl_keys, extra_columns=self._extra_columns)

    def _get_conn(self) -> Any:
        self._ensure_ready()
        return self._sql.conn

    def close(self) -> None:
        self._sql.close()
