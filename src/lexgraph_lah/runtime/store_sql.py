"""SQLite WAL tenant-isolated backend with CAS optimistic concurrency."""

from __future__ import annotations

from pathlib import Path

from lexgraph_lah.runtime.models import (
    ConcurrencyConflictError,
    ObligationLedgerRecord,
    TransitionReceipt,
)
from lexgraph_lah.sqlite_utils import connect_sqlite_wal, sqlite_write_tx

CREATE_LEDGERS_SQL = """
CREATE TABLE IF NOT EXISTS obligation_ledgers (
    tenant_id TEXT NOT NULL,
    ledger_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    state_hash TEXT NOT NULL,
    chain_tip_hash TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    PRIMARY KEY (tenant_id, ledger_id)
)
"""

CREATE_EVENTS_SQL = """
CREATE TABLE IF NOT EXISTS obligation_events (
    tenant_id TEXT NOT NULL,
    ledger_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    event_id TEXT NOT NULL,
    chain_hash TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    receipt_json TEXT NOT NULL,
    PRIMARY KEY (tenant_id, ledger_id, seq)
)
"""


class SQLiteObligationBackend:
    """SQLite WAL-mode obligation ledger & append-only event backend with CAS."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn, self._lock = connect_sqlite_wal(self._db_path)
        with sqlite_write_tx(self._conn, self._lock):
            self._conn.execute(CREATE_LEDGERS_SQL)
            self._conn.execute(CREATE_EVENTS_SQL)

    def create(self, record: ObligationLedgerRecord) -> ObligationLedgerRecord:
        with sqlite_write_tx(self._conn, self._lock):
            self._conn.execute(
                "DELETE FROM obligation_events WHERE tenant_id = ? AND ledger_id = ?",
                (record.tenant_id, record.ledger_id),
            )
            self._conn.execute(
                """
                INSERT INTO obligation_ledgers (
                    tenant_id, ledger_id, version, state_hash, chain_tip_hash, updated_at, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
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
        return record

    def get(self, ledger_id: str, *, tenant_id: str) -> ObligationLedgerRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM obligation_ledgers WHERE tenant_id = ? AND ledger_id = ?",
                (tenant_id, ledger_id),
            ).fetchone()
        return ObligationLedgerRecord.model_validate_json(str(row[0])) if row else None

    def append_transition(
        self,
        record: ObligationLedgerRecord,
        receipt: TransitionReceipt,
        *,
        expected_version: int,
    ) -> ObligationLedgerRecord:
        with sqlite_write_tx(self._conn, self._lock):
            cur = self._conn.execute(
                """
                UPDATE obligation_ledgers
                SET version = ?, state_hash = ?, chain_tip_hash = ?, updated_at = ?, payload_json = ?
                WHERE tenant_id = ? AND ledger_id = ? AND version = ?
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
                raise ConcurrencyConflictError(
                    f"CAS conflict for ledger '{record.ledger_id}' expected_version={expected_version}."
                )
            self._conn.execute(
                """
                INSERT INTO obligation_events (
                    tenant_id, ledger_id, seq, event_id, chain_hash, recorded_at, receipt_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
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
        return record

    def list_tenant(self, *, tenant_id: str) -> list[ObligationLedgerRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM obligation_ledgers WHERE tenant_id = ? ORDER BY updated_at DESC",
                (tenant_id,),
            ).fetchall()
        return [ObligationLedgerRecord.model_validate_json(str(r[0])) for r in rows]
