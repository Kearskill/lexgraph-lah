"""Tenant-isolated persistence store (`memory` | `sqlite` | `postgres`) for Deal-Room packets."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar, Protocol

from lexgraph_lah.config import settings
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.storage.sql import SQLAdapter, SQLModelBackend

_SUMMARY_COLS = (
    "packet_id, tenant_id, audit_session_id, as_of_date, overall_risk, is_coherent, "
    "document_count, conflict_count, round_number, previous_packet_id, updated_at"
)
_UPSERT_COLS = (
    "tenant_id",
    "packet_id",
    "audit_session_id",
    "as_of_date",
    "overall_risk",
    "is_coherent",
    "document_count",
    "conflict_count",
    "round_number",
    "previous_packet_id",
    "updated_at",
    "payload_json",
)


class DealRoomStoreBackend(Protocol):
    """Persistence contract for tenant-isolated Deal-Room packet reports."""

    def upsert(self, record: _d.DealRoomPacketRecord) -> _d.DealRoomPacketRecord: ...
    def get(
        self, packet_id: str, *, tenant_id: str
    ) -> _d.DealRoomPacketRecord | None: ...
    def list_paginated(
        self, *, tenant_id: str, limit: int = 20, offset: int = 0
    ) -> tuple[list[_d.DealRoomPacketSummary], int]: ...
    def delete_tenant(self, *, tenant_id: str) -> int: ...
    def clear(self) -> None: ...


def _to_summary(rec: _d.DealRoomPacketRecord) -> _d.DealRoomPacketSummary:
    return _d.DealRoomPacketSummary(
        packet_id=rec.packet_id,
        tenant_id=rec.tenant_id,
        audit_session_id=rec.audit_session_id,
        as_of_date=rec.as_of_date,
        overall_risk=rec.overall_risk,
        is_coherent=rec.is_coherent,
        document_count=rec.document_count,
        conflict_count=rec.conflict_count,
        round_number=rec.round_number,
        previous_packet_id=rec.previous_packet_id,
        updated_at=rec.updated_at,
    )


class _SQLDealRoomBackend(SQLModelBackend):
    _ddl_keys = ("deal_room_packets",)
    _extra_columns: ClassVar[dict[str, tuple[tuple[str, str], ...]] | None] = {
        "deal_room_packets": (
            ("round_number", "INTEGER NOT NULL DEFAULT 1"),
            ("previous_packet_id", "TEXT"),
        )
    }

    def upsert(self, record: _d.DealRoomPacketRecord) -> _d.DealRoomPacketRecord:
        self._ensure_ready()
        coherent: Any = (
            record.is_coherent
            if self._sql.is_postgres
            else (1 if record.is_coherent else 0)
        )
        with self._sql.tx():
            self._sql.upsert(
                "deal_room_packets",
                _UPSERT_COLS,
                ("tenant_id", "packet_id"),
                (
                    record.tenant_id,
                    record.packet_id,
                    record.audit_session_id,
                    record.as_of_date.isoformat(),
                    record.overall_risk.value,
                    coherent,
                    record.document_count,
                    record.conflict_count,
                    record.round_number,
                    record.previous_packet_id,
                    record.updated_at,
                    record.model_dump_json(),
                ),
            )
        return record

    def get(self, packet_id: str, *, tenant_id: str) -> _d.DealRoomPacketRecord | None:
        self._ensure_ready()
        row = self._sql.fetchone(
            "SELECT payload_json FROM deal_room_packets WHERE tenant_id = ? AND packet_id = ? LIMIT 1",
            (tenant_id, packet_id),
        )
        return (
            _d.DealRoomPacketRecord.model_validate_json(str(row[0]))
            if row is not None
            else None
        )

    def list_paginated(
        self, *, tenant_id: str, limit: int = 20, offset: int = 0
    ) -> tuple[list[_d.DealRoomPacketSummary], int]:
        self._ensure_ready()
        with self._sql.lock:
            cnt = self._sql.fetchone(
                "SELECT count(*) FROM deal_room_packets WHERE tenant_id = ?",
                (tenant_id,),
            )
            rows = self._sql.fetchall(
                f"SELECT {_SUMMARY_COLS} FROM deal_room_packets WHERE tenant_id = ? "
                "ORDER BY updated_at DESC, packet_id DESC LIMIT ? OFFSET ?",
                (tenant_id, limit, offset),
            )
        items = [
            _d.DealRoomPacketSummary(
                packet_id=str(r[0]),
                tenant_id=str(r[1]),
                audit_session_id=str(r[2]),
                as_of_date=r[3],
                overall_risk=r[4],
                is_coherent=bool(r[5]),
                document_count=int(r[6]),
                conflict_count=int(r[7]),
                round_number=int(r[8]) if r[8] is not None else 1,
                previous_packet_id=str(r[9]) if r[9] is not None else None,
                updated_at=str(r[10]),
            )
            for r in rows
        ]
        return items, int(cnt[0]) if cnt else 0

    def delete_tenant(self, *, tenant_id: str) -> int:
        self._ensure_ready()
        return self._sql.delete_where(
            "deal_room_packets", "tenant_id = ?", (tenant_id,)
        )

    def clear(self) -> None:
        self._ensure_ready()
        self._sql.delete_where("deal_room_packets")


class SQLiteDealRoomBackend(_SQLDealRoomBackend):
    """SQLite WAL-mode Deal-Room store strictly partitioned by `tenant_id`."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._init_adapter(SQLAdapter("sqlite", db_path=self._db_path))


class InMemoryDealRoomBackend(SQLiteDealRoomBackend):
    """In-memory SQLite-backed Deal-Room store partitioned strictly by `tenant_id`."""

    def __init__(self) -> None:
        super().__init__(db_path=":memory:")


class PostgresDealRoomBackend(_SQLDealRoomBackend):
    """PostgreSQL Deal-Room persistence backend with injectable `connection_factory`."""

    def __init__(
        self, dsn: str, *, connection_factory: Callable[[], Any] | None = None
    ) -> None:
        self._dsn = dsn
        self._connection_factory = connection_factory
        self._init_adapter(
            SQLAdapter("postgres", dsn=dsn, connection_factory=connection_factory)
        )


def _sanitize_docs_for_storage(
    req: _d.DealRoomVerifyRequest, report: _d.DealRoomCoherenceReport
) -> list[_d.DealRoomDocumentInput]:
    role_by_id = {d.doc_id: d.detected_role for d in report.documents}
    return [
        _d.DealRoomDocumentInput(
            doc_id=doc.doc_id,
            title=doc.title or doc.doc_id,
            doc_role=role_by_id.get(doc.doc_id, doc.doc_role or "UNKNOWN"),
            filename=doc.filename,
            table_rows=[],
            raw_text=None,
        )
        for doc in req.documents
    ]


class DealRoomStore:
    """Tenant-isolated persistence facade for Deal-Room packets & coherence reports."""

    def __init__(self, backend: DealRoomStoreBackend | None = None) -> None:
        self._backend: DealRoomStoreBackend = backend or _build_default_backend()

    def save_packet(
        self,
        *,
        tenant_id: str,
        request: _d.DealRoomVerifyRequest,
        report: _d.DealRoomCoherenceReport,
        round_number: int | None = None,
        previous_packet_id: str | None = None,
        clause_snapshots: list[dict[str, Any]] | None = None,
    ) -> _d.DealRoomPacketRecord:
        now_iso = datetime.now(UTC).isoformat()
        existing = self._backend.get(report.packet_id, tenant_id=tenant_id)
        eff_prev = (
            previous_packet_id
            if previous_packet_id is not None
            else request.previous_packet_id
        )
        eff_round = (
            round_number
            if round_number is not None
            else (request.round_number if request.round_number is not None else 1)
        )
        return self._backend.upsert(
            _d.DealRoomPacketRecord(
                packet_id=report.packet_id,
                tenant_id=tenant_id,
                audit_session_id=report.audit_session_id,
                as_of_date=report.as_of_date,
                territorial_scope=report.territorial_scope,
                regimes_evaluated=list(report.regimes_evaluated),
                created_at=existing.created_at if existing is not None else now_iso,
                updated_at=now_iso,
                document_count=len(report.documents),
                conflict_count=len(report.conflicts),
                overall_risk=report.overall_risk,
                is_coherent=report.is_coherent,
                round_number=eff_round,
                previous_packet_id=eff_prev,
                documents=_sanitize_docs_for_storage(request, report),
                clause_snapshots=list(clause_snapshots or []),
                report=report,
            )
        )

    def get_packet(
        self, packet_id: str, *, tenant_id: str = "default-tenant"
    ) -> _d.DealRoomPacketRecord | None:
        return self._backend.get(packet_id, tenant_id=tenant_id)

    def get_packet_history(
        self,
        packet_id: str,
        *,
        tenant_id: str = "default-tenant",
        max_depth: int = 25,
    ) -> list[_d.DealRoomPacketSummary]:
        """Returns tenant-scoped round lineage oldest-to-newest with cycle protection."""
        chain: list[_d.DealRoomPacketSummary] = []
        visited: set[str] = set()
        cur_id: str | None = packet_id
        while cur_id and cur_id not in visited and len(chain) < max_depth:
            visited.add(cur_id)
            rec = self._backend.get(cur_id, tenant_id=tenant_id)
            if rec is None:
                break
            chain.append(_to_summary(rec))
            cur_id = rec.previous_packet_id
        chain.reverse()
        return chain

    def list_packets(
        self, *, tenant_id: str = "default-tenant", limit: int = 20, offset: int = 0
    ) -> _d.DealRoomPacketListResponse:
        items, total = self._backend.list_paginated(
            tenant_id=tenant_id, limit=limit, offset=offset
        )
        return _d.DealRoomPacketListResponse(
            tenant_id=tenant_id, total=total, limit=limit, offset=offset, items=items
        )

    def delete_tenant(self, *, tenant_id: str) -> int:
        return self._backend.delete_tenant(tenant_id=tenant_id)

    def clear(self) -> None:
        self._backend.clear()


def _build_default_backend() -> DealRoomStoreBackend:
    mode = str(settings.deal_room_store_backend).strip().lower()
    if mode == "postgres" and settings.deal_room_postgres_dsn.strip():
        return PostgresDealRoomBackend(settings.deal_room_postgres_dsn.strip())
    if mode == "sqlite":
        return SQLiteDealRoomBackend(settings.deal_room_db_path or ":memory:")
    return InMemoryDealRoomBackend()


default_deal_room_store = DealRoomStore()
