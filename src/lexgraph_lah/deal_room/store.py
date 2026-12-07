"""
Tenant-Isolated Persistence Store (`memory` | `sqlite` | `postgres`) for Deal-Room Packets.

Persists `DealRoomPacketRecord` (scrubbed `DealRoomDocumentInput` metadata without
unredacted PII + signed `DealRoomCoherenceReport`) partitioned strictly by `tenant_id`.
Raw Malaysian PII remains encrypted separately inside `EncryptedPIISessionStore`.
"""

from __future__ import annotations

import importlib
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from lexgraph_lah.config import settings
from lexgraph_lah.schemas.domain import (
    DealRoomCoherenceReport,
    DealRoomDocumentInput,
    DealRoomPacketListResponse,
    DealRoomPacketRecord,
    DealRoomPacketSummary,
    DealRoomVerifyRequest,
)
from lexgraph_lah.sqlite_utils import connect_sqlite_wal, sqlite_write_tx


class DealRoomStoreBackend(Protocol):
    """Persistence contract for tenant-isolated Deal-Room packet reports."""

    def upsert(self, record: DealRoomPacketRecord) -> DealRoomPacketRecord: ...

    def get(self, packet_id: str, *, tenant_id: str) -> DealRoomPacketRecord | None: ...

    def list_paginated(
        self, *, tenant_id: str, limit: int = 20, offset: int = 0
    ) -> tuple[list[DealRoomPacketSummary], int]: ...

    def delete_tenant(self, *, tenant_id: str) -> int: ...

    def clear(self) -> None: ...


def _to_summary(rec: DealRoomPacketRecord) -> DealRoomPacketSummary:
    return DealRoomPacketSummary(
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


class InMemoryDealRoomBackend:
    """Thread-safe in-memory Deal-Room store partitioned strictly by `tenant_id`."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._records: dict[str, dict[str, DealRoomPacketRecord]] = {}

    def upsert(self, record: DealRoomPacketRecord) -> DealRoomPacketRecord:
        with self._lock:
            bucket = self._records.setdefault(record.tenant_id, {})
            bucket[record.packet_id] = record
        return record

    def get(self, packet_id: str, *, tenant_id: str) -> DealRoomPacketRecord | None:
        with self._lock:
            return self._records.get(tenant_id, {}).get(packet_id)

    def list_paginated(
        self, *, tenant_id: str, limit: int = 20, offset: int = 0
    ) -> tuple[list[DealRoomPacketSummary], int]:
        with self._lock:
            items = list(self._records.get(tenant_id, {}).values())
        ordered = sorted(items, key=lambda r: (r.updated_at, r.packet_id), reverse=True)
        total = len(ordered)
        sliced = ordered[offset : offset + limit]
        return [_to_summary(r) for r in sliced], total

    def delete_tenant(self, *, tenant_id: str) -> int:
        with self._lock:
            removed = self._records.pop(tenant_id, {})
        return len(removed)

    def clear(self) -> None:
        with self._lock:
            self._records.clear()


class SQLiteDealRoomBackend:
    """SQLite WAL-mode Deal-Room store strictly partitioned by `tenant_id`."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._conn, self._lock = connect_sqlite_wal(self._db_path)
        with sqlite_write_tx(self._conn, self._lock):
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS deal_room_packets (
                    tenant_id TEXT NOT NULL,
                    packet_id TEXT NOT NULL,
                    audit_session_id TEXT NOT NULL,
                    as_of_date TEXT NOT NULL,
                    overall_risk TEXT NOT NULL,
                    is_coherent INTEGER NOT NULL,
                    document_count INTEGER NOT NULL,
                    conflict_count INTEGER NOT NULL,
                    round_number INTEGER NOT NULL DEFAULT 1,
                    previous_packet_id TEXT,
                    updated_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, packet_id)
                )
                """
            )
            cols = {
                str(r[1])
                for r in self._conn.execute(
                    "PRAGMA table_info(deal_room_packets)"
                ).fetchall()
            }
            if "round_number" not in cols:
                self._conn.execute(
                    "ALTER TABLE deal_room_packets ADD COLUMN round_number INTEGER NOT NULL DEFAULT 1"
                )
            if "previous_packet_id" not in cols:
                self._conn.execute(
                    "ALTER TABLE deal_room_packets ADD COLUMN previous_packet_id TEXT"
                )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_deal_room_tenant_updated
                ON deal_room_packets (tenant_id, updated_at)
                """
            )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_deal_room_tenant_prev
                ON deal_room_packets (tenant_id, previous_packet_id)
                """
            )

    def upsert(self, record: DealRoomPacketRecord) -> DealRoomPacketRecord:
        payload_json = record.model_dump_json()
        with sqlite_write_tx(self._conn, self._lock):
            self._conn.execute(
                """
                INSERT INTO deal_room_packets (
                    tenant_id, packet_id, audit_session_id, as_of_date,
                    overall_risk, is_coherent, document_count, conflict_count,
                    round_number, previous_packet_id, updated_at, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, packet_id) DO UPDATE SET
                    audit_session_id = excluded.audit_session_id,
                    as_of_date = excluded.as_of_date,
                    overall_risk = excluded.overall_risk,
                    is_coherent = excluded.is_coherent,
                    document_count = excluded.document_count,
                    conflict_count = excluded.conflict_count,
                    round_number = excluded.round_number,
                    previous_packet_id = excluded.previous_packet_id,
                    updated_at = excluded.updated_at,
                    payload_json = excluded.payload_json
                """,
                (
                    record.tenant_id,
                    record.packet_id,
                    record.audit_session_id,
                    record.as_of_date.isoformat(),
                    record.overall_risk.value,
                    1 if record.is_coherent else 0,
                    record.document_count,
                    record.conflict_count,
                    record.round_number,
                    record.previous_packet_id,
                    record.updated_at,
                    payload_json,
                ),
            )
        return record

    def get(self, packet_id: str, *, tenant_id: str) -> DealRoomPacketRecord | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT payload_json
                FROM deal_room_packets
                WHERE tenant_id = ? AND packet_id = ?
                LIMIT 1
                """,
                (tenant_id, packet_id),
            ).fetchone()
        if row is None:
            return None
        return DealRoomPacketRecord.model_validate_json(str(row[0]))

    def list_paginated(
        self, *, tenant_id: str, limit: int = 20, offset: int = 0
    ) -> tuple[list[DealRoomPacketSummary], int]:
        with self._lock:
            cnt_row = self._conn.execute(
                "SELECT count(*) FROM deal_room_packets WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            total = int(cnt_row[0]) if cnt_row else 0
            rows = self._conn.execute(
                """
                SELECT packet_id, tenant_id, audit_session_id, as_of_date,
                       overall_risk, is_coherent, document_count, conflict_count,
                       round_number, previous_packet_id, updated_at
                FROM deal_room_packets
                WHERE tenant_id = ?
                ORDER BY updated_at DESC, packet_id DESC
                LIMIT ? OFFSET ?
                """,
                (tenant_id, limit, offset),
            ).fetchall()
        items = [
            DealRoomPacketSummary(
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
        return items, total

    def delete_tenant(self, *, tenant_id: str) -> int:
        with sqlite_write_tx(self._conn, self._lock):
            cur = self._conn.execute(
                "DELETE FROM deal_room_packets WHERE tenant_id = ?",
                (tenant_id,),
            )
            return int(cur.rowcount or 0)

    def clear(self) -> None:
        with sqlite_write_tx(self._conn, self._lock):
            self._conn.execute("DELETE FROM deal_room_packets")

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class PostgresDealRoomBackend:
    """PostgreSQL Deal-Room persistence backend with injectable DB-API `connection_factory`."""

    def __init__(
        self,
        dsn: str,
        *,
        connection_factory: Callable[[], Any] | None = None,
    ) -> None:
        self._dsn = dsn
        self._connection_factory = connection_factory
        self._lock = threading.RLock()
        self._conn: Any = None
        self._schema_ready = False

    def _get_conn(self) -> Any:
        if self._conn is None:
            if self._connection_factory is not None:
                self._conn = self._connection_factory()
            else:
                psycopg = importlib.import_module("psycopg")
                self._conn = psycopg.connect(self._dsn)
        if not self._schema_ready:
            cur = self._conn.cursor()
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS deal_room_packets (
                    tenant_id TEXT NOT NULL,
                    packet_id TEXT NOT NULL,
                    audit_session_id TEXT NOT NULL,
                    as_of_date TEXT NOT NULL,
                    overall_risk TEXT NOT NULL,
                    is_coherent BOOLEAN NOT NULL,
                    document_count INTEGER NOT NULL,
                    conflict_count INTEGER NOT NULL,
                    round_number INTEGER NOT NULL DEFAULT 1,
                    previous_packet_id TEXT,
                    updated_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, packet_id)
                )
                """
            )
            self._conn.commit()
            try:
                cur.execute(
                    "SELECT round_number, previous_packet_id FROM deal_room_packets LIMIT 0"
                )
            except Exception:  # noqa: BLE001 — migrate pre-v1.3 Postgres tables missing new columns
                if hasattr(self._conn, "rollback"):
                    self._conn.rollback()
                cur = self._conn.cursor()
                cur.execute(
                    "ALTER TABLE deal_room_packets ADD COLUMN IF NOT EXISTS round_number INTEGER NOT NULL DEFAULT 1"
                )
                cur.execute(
                    "ALTER TABLE deal_room_packets ADD COLUMN IF NOT EXISTS previous_packet_id TEXT"
                )
                self._conn.commit()
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_deal_room_tenant_updated ON deal_room_packets (tenant_id, updated_at)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_deal_room_tenant_prev ON deal_room_packets (tenant_id, previous_packet_id)"
            )
            self._conn.commit()
            self._schema_ready = True
        return self._conn

    def upsert(self, record: DealRoomPacketRecord) -> DealRoomPacketRecord:
        payload_json = record.model_dump_json()
        with self._lock:
            conn = self._get_conn()
            cur = conn.cursor()
            cur.execute(
                """
                INSERT INTO deal_room_packets (
                    tenant_id, packet_id, audit_session_id, as_of_date,
                    overall_risk, is_coherent, document_count, conflict_count,
                    round_number, previous_packet_id, updated_at, payload_json
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (tenant_id, packet_id) DO UPDATE SET
                    audit_session_id = EXCLUDED.audit_session_id,
                    as_of_date = EXCLUDED.as_of_date,
                    overall_risk = EXCLUDED.overall_risk,
                    is_coherent = EXCLUDED.is_coherent,
                    document_count = EXCLUDED.document_count,
                    conflict_count = EXCLUDED.conflict_count,
                    round_number = EXCLUDED.round_number,
                    previous_packet_id = EXCLUDED.previous_packet_id,
                    updated_at = EXCLUDED.updated_at,
                    payload_json = EXCLUDED.payload_json
                """,
                (
                    record.tenant_id,
                    record.packet_id,
                    record.audit_session_id,
                    record.as_of_date.isoformat(),
                    record.overall_risk.value,
                    record.is_coherent,
                    record.document_count,
                    record.conflict_count,
                    record.round_number,
                    record.previous_packet_id,
                    record.updated_at,
                    payload_json,
                ),
            )
            conn.commit()
        return record

    def get(self, packet_id: str, *, tenant_id: str) -> DealRoomPacketRecord | None:
        with self._lock:
            conn = self._get_conn()
            cur = conn.cursor()
            cur.execute(
                """
                SELECT payload_json
                FROM deal_room_packets
                WHERE tenant_id = %s AND packet_id = %s
                LIMIT 1
                """,
                (tenant_id, packet_id),
            )
            row = cur.fetchone()
        if row is None:
            return None
        return DealRoomPacketRecord.model_validate_json(str(row[0]))

    def list_paginated(
        self, *, tenant_id: str, limit: int = 20, offset: int = 0
    ) -> tuple[list[DealRoomPacketSummary], int]:
        with self._lock:
            conn = self._get_conn()
            cur = conn.cursor()
            cur.execute(
                "SELECT count(*) FROM deal_room_packets WHERE tenant_id = %s",
                (tenant_id,),
            )
            cnt_row = cur.fetchone()
            total = int(cnt_row[0]) if cnt_row else 0
            cur.execute(
                """
                SELECT packet_id, tenant_id, audit_session_id, as_of_date,
                       overall_risk, is_coherent, document_count, conflict_count,
                       round_number, previous_packet_id, updated_at
                FROM deal_room_packets
                WHERE tenant_id = %s
                ORDER BY updated_at DESC, packet_id DESC
                LIMIT %s OFFSET %s
                """,
                (tenant_id, limit, offset),
            )
            rows = cur.fetchall()
        items = [
            DealRoomPacketSummary(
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
        return items, total

    def delete_tenant(self, *, tenant_id: str) -> int:
        with self._lock:
            conn = self._get_conn()
            cur = conn.cursor()
            cur.execute(
                "DELETE FROM deal_room_packets WHERE tenant_id = %s",
                (tenant_id,),
            )
            count = int(getattr(cur, "rowcount", 0) or 0)
            conn.commit()
        return count

    def clear(self) -> None:
        with self._lock:
            conn = self._get_conn()
            cur = conn.cursor()
            cur.execute("DELETE FROM deal_room_packets")
            conn.commit()


def _sanitize_docs_for_storage(
    req: DealRoomVerifyRequest,
    report: DealRoomCoherenceReport,
) -> list[DealRoomDocumentInput]:
    """Stores metadata + role mappings without caching large raw base64/PII blobs."""
    role_by_id = {d.doc_id: d.detected_role for d in report.documents}
    sanitized: list[DealRoomDocumentInput] = []
    for doc in req.documents:
        sanitized.append(
            DealRoomDocumentInput(
                doc_id=doc.doc_id,
                title=doc.title or doc.doc_id,
                doc_role=role_by_id.get(doc.doc_id, doc.doc_role or "UNKNOWN"),
                filename=doc.filename,
                table_rows=[],
                raw_text=None,
            )
        )
    return sanitized


class DealRoomStore:
    """Tenant-isolated persistence facade for Deal-Room packets & coherence reports."""

    def __init__(self, backend: DealRoomStoreBackend | None = None) -> None:
        self._backend: DealRoomStoreBackend = backend or _build_default_backend()

    def save_packet(
        self,
        *,
        tenant_id: str,
        request: DealRoomVerifyRequest,
        report: DealRoomCoherenceReport,
        round_number: int | None = None,
        previous_packet_id: str | None = None,
        clause_snapshots: list[dict[str, Any]] | None = None,
    ) -> DealRoomPacketRecord:
        now_iso = datetime.now(UTC).isoformat()
        existing = self._backend.get(report.packet_id, tenant_id=tenant_id)
        created_at = existing.created_at if existing is not None else now_iso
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
        rec = DealRoomPacketRecord(
            packet_id=report.packet_id,
            tenant_id=tenant_id,
            audit_session_id=report.audit_session_id,
            as_of_date=report.as_of_date,
            territorial_scope=report.territorial_scope,
            regimes_evaluated=list(report.regimes_evaluated),
            created_at=created_at,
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
        return self._backend.upsert(rec)

    def get_packet(
        self, packet_id: str, *, tenant_id: str = "default-tenant"
    ) -> DealRoomPacketRecord | None:
        return self._backend.get(packet_id, tenant_id=tenant_id)

    def get_packet_history(
        self,
        packet_id: str,
        *,
        tenant_id: str = "default-tenant",
        max_depth: int = 25,
    ) -> list[DealRoomPacketSummary]:
        """Returns tenant-scoped round lineage oldest-to-newest with cycle protection."""
        chain: list[DealRoomPacketSummary] = []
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
        self,
        *,
        tenant_id: str = "default-tenant",
        limit: int = 20,
        offset: int = 0,
    ) -> DealRoomPacketListResponse:
        items, total = self._backend.list_paginated(
            tenant_id=tenant_id, limit=limit, offset=offset
        )
        return DealRoomPacketListResponse(
            tenant_id=tenant_id,
            total=total,
            limit=limit,
            offset=offset,
            items=items,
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
