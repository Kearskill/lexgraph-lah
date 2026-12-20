"""SQLite WAL and shared SQL tenant-isolated obligation ledger backend with CAS."""

from __future__ import annotations

from pathlib import Path

from lexgraph_lah.runtime.models import (
    ConcurrencyConflictError,
    ObligationLedgerRecord,
    TransitionReceipt,
)
from lexgraph_lah.storage.ddl import ddl_for
from lexgraph_lah.storage.sql import SQLAdapter, SQLModelBackend

CREATE_LEDGERS_SQL, CREATE_EVENTS_SQL, _ = ddl_for("obligation_ledgers", "sqlite")
_LEDGER_COLS = (
    "tenant_id",
    "ledger_id",
    "version",
    "state_hash",
    "chain_tip_hash",
    "updated_at",
    "payload_json",
)
_EVENT_COLS = (
    "tenant_id",
    "ledger_id",
    "seq",
    "event_id",
    "chain_hash",
    "recorded_at",
    "receipt_json",
)


def _ledger_vals(r: ObligationLedgerRecord) -> tuple[object, ...]:
    return (
        r.tenant_id,
        r.ledger_id,
        r.version,
        r.state_hash,
        r.chain_tip_hash,
        r.updated_at.isoformat(),
        r.model_dump_json(),
    )


def _event_vals(r: ObligationLedgerRecord, rc: TransitionReceipt) -> tuple[object, ...]:
    return (
        r.tenant_id,
        r.ledger_id,
        rc.seq,
        rc.event_id,
        rc.chain_hash,
        rc.occurred_at.isoformat(),
        rc.model_dump_json(),
    )


class _SQLObligationBackend(SQLModelBackend):
    """Shared SQL obligation ledger backend with optimistic CAS."""

    _ddl_keys = ("obligation_ledgers",)

    def create(self, record: ObligationLedgerRecord) -> ObligationLedgerRecord:
        self._ensure_ready()
        with self._sql.tx():
            if self._sql.dialect == "sqlite":
                self._sql.delete_where(
                    "obligation_events",
                    "tenant_id = ? AND ledger_id = ?",
                    (record.tenant_id, record.ledger_id),
                )
            self._sql.upsert(
                "obligation_ledgers",
                _LEDGER_COLS,
                ("tenant_id", "ledger_id"),
                _ledger_vals(record),
            )
        return record

    def get(self, ledger_id: str, *, tenant_id: str) -> ObligationLedgerRecord | None:
        self._ensure_ready()
        row = self._sql.fetchone(
            "SELECT payload_json FROM obligation_ledgers WHERE tenant_id = ? AND ledger_id = ?",
            (tenant_id, ledger_id),
        )
        return ObligationLedgerRecord.model_validate_json(str(row[0])) if row else None

    def append_transition(
        self,
        record: ObligationLedgerRecord,
        receipt: TransitionReceipt,
        *,
        expected_version: int,
    ) -> ObligationLedgerRecord:
        self._ensure_ready()
        with self._sql.tx():
            rc = self._sql.execute(
                "UPDATE obligation_ledgers SET version = ?, state_hash = ?, chain_tip_hash = ?, "
                "updated_at = ?, payload_json = ? WHERE tenant_id = ? AND ledger_id = ? AND version = ?",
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
            if rc != 1:
                raise ConcurrencyConflictError(
                    f"CAS conflict for ledger '{record.ledger_id}' expected_version={expected_version}."
                )
            self._sql.execute(
                f"INSERT INTO obligation_events ({', '.join(_EVENT_COLS)}) VALUES (?, ?, ?, ?, ?, ?, ?)",
                _event_vals(record, receipt),
            )
        return record

    def list_tenant(self, *, tenant_id: str) -> list[ObligationLedgerRecord]:
        self._ensure_ready()
        rows = self._sql.fetchall(
            "SELECT payload_json FROM obligation_ledgers WHERE tenant_id = ? ORDER BY updated_at DESC",
            (tenant_id,),
        )
        return [ObligationLedgerRecord.model_validate_json(str(r[0])) for r in rows]


class SQLiteObligationBackend(_SQLObligationBackend):
    """SQLite WAL-mode obligation ledger & append-only event backend with CAS."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._init_adapter(SQLAdapter("sqlite", db_path=self._db_path))
        self._ensure_ready()
