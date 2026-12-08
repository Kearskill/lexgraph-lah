"""Tenant-isolated multi-backend ObligationStore with CAS transitions."""

from __future__ import annotations

import threading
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
    """Persistence protocol across memory | sqlite | postgres backends."""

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


class InMemoryObligationBackend:
    """Thread-safe in-memory obligation store with tenant isolation and CAS."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._ledgers: dict[tuple[str, str], ObligationLedgerRecord] = {}

    def create(self, record: ObligationLedgerRecord) -> ObligationLedgerRecord:
        with self._lock:
            self._ledgers[(record.tenant_id, record.ledger_id)] = record
        return record

    def get(self, ledger_id: str, *, tenant_id: str) -> ObligationLedgerRecord | None:
        with self._lock:
            return self._ledgers.get((tenant_id, ledger_id))

    def append_transition(
        self,
        record: ObligationLedgerRecord,
        receipt: TransitionReceipt,
        *,
        expected_version: int,
    ) -> ObligationLedgerRecord:
        key = (record.tenant_id, record.ledger_id)
        with self._lock:
            current = self._ledgers.get(key)
            if current is None or current.version != expected_version:
                raise ConcurrencyConflictError(
                    f"CAS conflict for ledger '{record.ledger_id}' expected_version={expected_version}."
                )
            self._ledgers[key] = record
        return record

    def list_tenant(self, *, tenant_id: str) -> list[ObligationLedgerRecord]:
        with self._lock:
            items = [v for (tid, _), v in self._ledgers.items() if tid == tenant_id]
        return sorted(items, key=lambda r: (r.updated_at, r.ledger_id), reverse=True)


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
            if kind == "postgres" and dsn:
                self.backend = PostgresObligationBackend(dsn)
            elif kind == "sqlite":
                self.backend = SQLiteObligationBackend(
                    db_path or settings.obligation_db_path
                )
            else:
                self.backend = InMemoryObligationBackend()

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
        current = self.backend.get(ledger_id, tenant_id=tenant_id)
        if current is None:
            raise KeyError(
                f"Obligation ledger '{ledger_id}' not found for tenant '{tenant_id}'."
            )
        target_ver = current.version if expected_version is None else expected_version
        if current.version != target_ver:
            raise ConcurrencyConflictError(
                f"CAS conflict: current version {current.version} != expected {target_ver}."
            )
        updated, receipt = apply_obligation_event(current, event, signer=signer)
        persisted = self.backend.append_transition(
            updated, receipt, expected_version=target_ver
        )
        return persisted, receipt


default_obligation_store = ObligationStore()
