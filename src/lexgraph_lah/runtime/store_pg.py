"""PostgreSQL tenant-isolated obligation ledger backend with CAS."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from lexgraph_lah.runtime.store_sql import _SQLObligationBackend
from lexgraph_lah.storage.sql import SQLAdapter


class PostgresObligationBackend(_SQLObligationBackend):
    """PostgreSQL obligation ledger backend with CAS optimistic concurrency."""

    def __init__(
        self, dsn: str, *, connection_factory: Callable[[], Any] | None = None
    ) -> None:
        self._dsn, self._factory = dsn, connection_factory
        self._init_adapter(
            SQLAdapter("postgres", dsn=dsn, connection_factory=connection_factory)
        )
        self._ensure_ready()
