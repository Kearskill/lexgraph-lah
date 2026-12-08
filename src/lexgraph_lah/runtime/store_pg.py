"""PostgreSQL tenant-isolated obligation ledger backend with CAS."""

from __future__ import annotations

import importlib
from collections.abc import Callable
from typing import Any

from lexgraph_lah.runtime.models import (
    ConcurrencyConflictError,
    ObligationLedgerRecord,
    TransitionReceipt,
)
from lexgraph_lah.runtime.store_sql import CREATE_EVENTS_SQL, CREATE_LEDGERS_SQL


class PostgresObligationBackend:
    """PostgreSQL obligation ledger backend with CAS optimistic concurrency."""

    def __init__(
        self,
        dsn: str,
        *,
        connection_factory: Callable[[], Any] | None = None,
    ) -> None:
        self._dsn = dsn
        self._factory = connection_factory
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(CREATE_LEDGERS_SQL)
            cur.execute(CREATE_EVENTS_SQL)
            conn.commit()

    def _connect(self) -> Any:
        if self._factory is not None:
            return self._factory()
        psycopg = importlib.import_module("psycopg")
        return psycopg.connect(self._dsn)

    def create(self, record: ObligationLedgerRecord) -> ObligationLedgerRecord:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO obligation_ledgers (
                    tenant_id, ledger_id, version, state_hash, chain_tip_hash, updated_at, payload_json
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT(tenant_id, ledger_id) DO UPDATE SET
                    version = excluded.version,
                    state_hash = excluded.state_hash,
                    chain_tip_hash = excluded.chain_tip_hash,
                    updated_at = excluded.updated_at,
                    payload_json = excluded.payload_json
                """,
                (
                    record.tenant_id,
                    record.ledger_id,
                    record.version,
                    record.state_hash,
                    record.chain_tip_hash,
                    record.updated_at.isoformat(),
                    record.model_dump_json(),
                ),
            )
            conn.commit()
        return record

    def get(self, ledger_id: str, *, tenant_id: str) -> ObligationLedgerRecord | None:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT payload_json FROM obligation_ledgers WHERE tenant_id = %s AND ledger_id = %s",
                (tenant_id, ledger_id),
            )
            row = cur.fetchone()
        return ObligationLedgerRecord.model_validate_json(str(row[0])) if row else None

    def append_transition(
        self,
        record: ObligationLedgerRecord,
        receipt: TransitionReceipt,
        *,
        expected_version: int,
    ) -> ObligationLedgerRecord:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE obligation_ledgers
                SET version = %s, state_hash = %s, chain_tip_hash = %s, updated_at = %s, payload_json = %s
                WHERE tenant_id = %s AND ledger_id = %s AND version = %s
                """,
                (
                    record.version,
                    record.state_hash,
                    record.chain_tip_hash,
                    record.updated_at.isoformat(),
                    record.model_dump_json(),
                    record.tenant_id,
                    record.ledger_id,
                    expected_version,
                ),
            )
            if cur.rowcount != 1:
                conn.rollback()
                raise ConcurrencyConflictError(
                    f"CAS conflict for ledger '{record.ledger_id}' expected_version={expected_version}."
                )
            cur.execute(
                """
                INSERT INTO obligation_events (
                    tenant_id, ledger_id, seq, event_id, chain_hash, recorded_at, receipt_json
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    record.tenant_id,
                    record.ledger_id,
                    receipt.seq,
                    receipt.event_id,
                    receipt.chain_hash,
                    receipt.occurred_at.isoformat(),
                    receipt.model_dump_json(),
                ),
            )
            conn.commit()
        return record

    def list_tenant(self, *, tenant_id: str) -> list[ObligationLedgerRecord]:
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT payload_json FROM obligation_ledgers WHERE tenant_id = %s ORDER BY updated_at DESC",
                (tenant_id,),
            )
            rows = cur.fetchall()
        return [ObligationLedgerRecord.model_validate_json(str(r[0])) for r in rows]
