"""Safe multi-round packet, directory, `.zip`, and `.docx` archive loader."""

from __future__ import annotations

import base64
import io
import zipfile
from datetime import date
from pathlib import Path
from types import SimpleNamespace
from typing import cast

from lexgraph_lah.deal_room.conflict_solver import verify_deal_room_coherence
from lexgraph_lah.deal_room.ingestor import (
    extract_deal_room_docs_from_zip,
    ingest_deal_room_packet,
)
from lexgraph_lah.deal_room.models import (
    AnalyzedDealDoc,
    DealRoomDocRole,
    DealRoomDocumentInput,
    DealRoomPacketRecord,
    DealRoomVerifyRequest,
)
from lexgraph_lah.deal_room.precedence_dag import build_precedence_dag
from lexgraph_lah.deal_room.round_diff_models import PersistedClauseSnapshot
from lexgraph_lah.deal_room.round_diff_snapshots import (
    RoundPacketView,
    build_clause_snapshots,
    view_from_snapshots,
)
from lexgraph_lah.graph.temporal_store import TemporalGraphStore
from lexgraph_lah.middleware.pii_scrubber import EncryptedPIISessionStore
from lexgraph_lah.schemas.domain import TerritorialScope
from lexgraph_lah.security.attestation_ledger import AttestationLedger
from lexgraph_lah.security.doc_firewall import validate_zip_archive_safety

RoundSource = (
    DealRoomVerifyRequest
    | DealRoomPacketRecord
    | list[DealRoomDocumentInput]
    | bytes
    | Path
)


def _doc_from_bytes(name: str, label: str, raw: bytes) -> DealRoomDocumentInput:
    suf = Path(name).suffix.lower()
    stem = Path(name).stem or label
    if suf == ".docx":
        validate_zip_archive_safety(raw)
        b64 = base64.b64encode(raw).decode("ascii")
        return DealRoomDocumentInput(
            doc_id=stem, title=name, filename=name, docx_base64=b64
        )
    if suf == ".pdf":
        b64 = base64.b64encode(raw).decode("ascii")
        return DealRoomDocumentInput(
            doc_id=stem, title=name, filename=name, pdf_base64=b64
        )
    return DealRoomDocumentInput(
        doc_id=stem,
        title=name,
        filename=name,
        raw_text=raw.decode("utf-8", errors="replace"),
    )


def _docs_from_path(
    path: Path,
    label: str,
    role_overrides: dict[str, DealRoomDocRole] | None,
) -> list[DealRoomDocumentInput]:
    if path.is_file():
        data = path.read_bytes()
        if path.suffix.lower() == ".zip":
            return extract_deal_room_docs_from_zip(data, role_overrides=role_overrides)
        return [_doc_from_bytes(path.name, label, data)]
    if path.is_dir():
        exts = {".docx", ".pdf", ".txt"}
        files = sorted(
            p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in exts
        )
        docs = [_doc_from_bytes(f.name, label, f.read_bytes()) for f in files]
        if not docs:
            raise ValueError(f"No .docx/.pdf/.txt files found in {path}")
        return docs
    raise ValueError(f"Round path not found: {path}")


def load_round_input(
    source: RoundSource,
    *,
    packet_label: str,
    as_of_date: date,
    territory: TerritorialScope,
    regimes: list[str] | None,
    tenant_id: str,
    session_id: str,
    store: TemporalGraphStore,
    pii_store: EncryptedPIISessionStore,
    role_overrides: dict[str, DealRoomDocRole] | None = None,
) -> RoundPacketView:
    """Safely loads a round packet, directory, `.zip`, or `.docx` under shared PII vault."""
    if isinstance(source, DealRoomPacketRecord):
        has_payload = any(
            d.raw_text or d.docx_base64 or d.pdf_base64 for d in source.documents
        )
        if not has_payload:
            if not source.clause_snapshots:
                raise ValueError(
                    f"Packet {source.packet_id} has no stored clause snapshots for diffing"
                )
            return view_from_snapshots(source)
        docs, pid = source.documents, source.packet_id
    elif isinstance(source, DealRoomVerifyRequest):
        docs, pid = source.documents, source.packet_id
    elif isinstance(source, bytes):
        validate_zip_archive_safety(source)
        with zipfile.ZipFile(io.BytesIO(source), "r") as zf:
            is_docx = "word/document.xml" in zf.namelist()
        if is_docx:
            docs = [_doc_from_bytes(f"{packet_label}.docx", packet_label, source)]
        else:
            docs = extract_deal_room_docs_from_zip(
                source, role_overrides=role_overrides
            )
        pid = packet_label
    elif isinstance(source, Path):
        docs, pid = _docs_from_path(source, packet_label, role_overrides), packet_label
    else:
        docs, pid = list(source), packet_label

    if not docs:
        raise ValueError(f"No documents found in {packet_label}")
    if len(docs) >= 2:
        vreq = DealRoomVerifyRequest(
            packet_id=pid,
            documents=docs,
            as_of_date=as_of_date,
            regimes=regimes,
            territorial_scope=territory,
            audit_session_id=session_id,
        )
        analyzed: list[AnalyzedDealDoc] = []
        rep = verify_deal_room_coherence(
            vreq,
            tenant_id=tenant_id,
            store=store,
            ledger=AttestationLedger(db_path=":memory:"),
            pii_store=pii_store,
            record_telemetry=False,
            out_analyzed=analyzed,
        )
        dag = build_precedence_dag(analyzed)
        snaps = [
            PersistedClauseSnapshot.model_validate(s)
            for s in build_clause_snapshots(analyzed)
        ]
        return RoundPacketView(
            packet_id=pid,
            analyzed_docs=analyzed,
            snapshots=snaps,
            dag=dag,
            coherence_report=rep,
            security_findings=list(rep.security_findings),
            pii_summary=rep.pii_scrub_summary,
        )

    shim = cast(
        DealRoomVerifyRequest,
        SimpleNamespace(
            packet_id=pid, documents=docs, as_of_date=as_of_date, regimes=regimes
        ),
    )
    analyzed_one, sec_findings, pii_sum = ingest_deal_room_packet(
        shim, tenant_id=tenant_id, session_id=session_id, pii_store=pii_store
    )
    snaps = [
        PersistedClauseSnapshot.model_validate(s)
        for s in build_clause_snapshots(analyzed_one)
    ]
    return RoundPacketView(
        packet_id=pid,
        analyzed_docs=analyzed_one,
        snapshots=snaps,
        dag=None,
        coherence_report=None,
        security_findings=sec_findings,
        pii_summary=pii_sum,
    )
