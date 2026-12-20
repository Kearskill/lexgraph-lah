"""Tenant-isolated multi-backend ObligationStore with CAS transitions."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol

from lexgraph_lah.config import settings
from lexgraph_lah.runtime.automaton import apply_obligation_event
from lexgraph_lah.runtime.models import (
    ConcurrencyConflictError,
    ObligationEvent,
    ObligationLedgerRecord,
    TransitionReceipt,
)
from lexgraph_lah.runtime.store_pg import PostgresObligationBackend
from lexgraph_lah.runtime.store_sql import SQLiteObligationBackend
from lexgraph_lah.security.attestation_ledger import AttestationSigner


class ObligationStoreBackend(Protocol):
    def create(self, record: ObligationLedgerRecord) -> ObligationLedgerRecord: ...
    def get(
        self, ledger_id: str, *, tenant_id: str
    ) -> ObligationLedgerRecord | None: ...
    def append_transition(
        self,
        record: ObligationLedgerRecord,
        receipt: TransitionReceipt,
        *,
        expected_version: int,
    ) -> ObligationLedgerRecord: ...
    def list_tenant(self, *, tenant_id: str) -> list[ObligationLedgerRecord]: ...


class InMemoryObligationBackend(SQLiteObligationBackend):
    """In-memory SQLite-backed obligation store with tenant isolation and CAS."""

    def __init__(self) -> None:
        super().__init__(db_path=":memory:")


class ObligationStore:
    """High-level tenant-scoped obligation ledger & CAS automaton coordinator."""

    def __init__(
        self,
        *,
        backend: ObligationStoreBackend | None = None,
        backend_kind: str | None = None,
        db_path: str | Path | None = None,
        postgres_dsn: str | None = None,
    ) -> None:
        if backend is not None:
            self.backend = backend
        else:
            kind = (backend_kind or settings.obligation_store_backend).strip().lower()
            dsn = (postgres_dsn or settings.obligation_postgres_dsn).strip()
            self.backend = (
                PostgresObligationBackend(dsn)
                if kind == "postgres" and dsn
                else (
                    SQLiteObligationBackend(db_path or settings.obligation_db_path)
                    if kind == "sqlite"
                    else InMemoryObligationBackend()
                )
            )

    def save_ledger(self, record: ObligationLedgerRecord) -> ObligationLedgerRecord:
        return self.backend.create(record)

    def get_ledger(
        self, ledger_id: str, *, tenant_id: str
    ) -> ObligationLedgerRecord | None:
        return self.backend.get(ledger_id, tenant_id=tenant_id)

    def list_ledgers(self, *, tenant_id: str) -> list[ObligationLedgerRecord]:
        return self.backend.list_tenant(tenant_id=tenant_id)

    def apply_and_persist_event(
        self,
        ledger_id: str,
        event: ObligationEvent,
        *,
        tenant_id: str,
        expected_version: int | None = None,
        signer: AttestationSigner | None = None,
    ) -> tuple[ObligationLedgerRecord, TransitionReceipt]:
        cur = self.backend.get(ledger_id, tenant_id=tenant_id)
        if cur is None:
            raise KeyError(
                f"Obligation ledger '{ledger_id}' not found for tenant '{tenant_id}'."
            )
        tv = cur.version if expected_version is None else expected_version
        if cur.version != tv:
            raise ConcurrencyConflictError(
                f"CAS conflict: current version {cur.version} != expected {tv}."
            )
        upd, rc = apply_obligation_event(cur, event, signer=signer)
        return self.backend.append_transition(upd, rc, expected_version=tv), rc


default_obligation_store = ObligationStore()
