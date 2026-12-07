"""FastAPI helpers for Multi-Round Deal-Room Diff (`diff-rounds` & parent linking)."""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException, Request
from pydantic import ValidationError

from lexgraph_lah.api.round_diff_multipart import load_multipart_rounds
from lexgraph_lah.api.signoff_routes import (
    handle_compile_signoff_memo,
    handle_packet_history,
)
from lexgraph_lah.deal_room.models import (
    DealRoomDocumentInput,
    DealRoomVerifyRequest,
)
from lexgraph_lah.deal_room.round_diff import DealRoomRoundDiffSolver
from lexgraph_lah.deal_room.round_diff_io import RoundSource
from lexgraph_lah.deal_room.round_diff_models import (
    DealRoomRoundDiffReport,
    DealRoomRoundDiffRequest,
)
from lexgraph_lah.deal_room.store import DealRoomStore
from lexgraph_lah.graph.temporal_store import TemporalGraphStore
from lexgraph_lah.middleware.pii_scrubber import EncryptedPIISessionStore
from lexgraph_lah.security.attestation_ledger import AttestationLedger
from lexgraph_lah.security.doc_firewall import ZipBombError

__all__ = [
    "handle_compile_signoff_memo",
    "handle_diff_rounds",
    "handle_packet_history",
    "resolve_parent_round",
]


def resolve_parent_round(
    *,
    previous_packet_id: str | None,
    round_number: int | None,
    req_model: DealRoomVerifyRequest,
    tenant_id: str,
    deal_store: DealRoomStore,
) -> tuple[int, str | None]:
    """Resolves parent round linkage strictly within `tenant_id` (`404` if missing)."""
    prev_id = (previous_packet_id or req_model.previous_packet_id or "").strip() or None
    if not prev_id:
        return max(1, int(round_number or 1)), None
    parent = deal_store.get_packet(prev_id, tenant_id=tenant_id)
    if parent is None:
        raise HTTPException(
            status_code=404,
            detail=f"Previous packet '{prev_id}' not found for tenant '{tenant_id}'.",
        )
    if not req_model.audit_session_id:
        req_model.audit_session_id = parent.audit_session_id
    return max(int(round_number or 1), parent.round_number + 1), parent.packet_id


async def handle_diff_rounds(
    request: Request,
    *,
    tenant_id: str,
    temporal_store: TemporalGraphStore,
    ledger: AttestationLedger,
    pii_store: EncryptedPIISessionStore,
    deal_store: DealRoomStore,
    playbook_store: Any,
) -> DealRoomRoundDiffReport:
    """Handles multipart `.zip`/`.docx` or JSON `POST /api/v1/deal-room/diff-rounds`."""
    content_type = request.headers.get("content-type", "").lower()
    solver = DealRoomRoundDiffSolver(
        store=temporal_store,
        ledger=ledger,
        pii_store=pii_store,
        playbook_store=playbook_store,
    )
    if "multipart/form-data" in content_type:
        try:
            (
                b_src,
                i_src,
                b_lbl,
                i_lbl,
                d,
                terr,
                regs,
                sid,
                roles,
            ) = await load_multipart_rounds(request, content_type)
            return solver.diff(
                b_src,
                i_src,
                as_of_date=d,
                territory=terr,
                regimes=regs,
                tenant_id=tenant_id,
                audit_session_id=sid,
                baseline_label=b_lbl,
                incoming_label=i_lbl,
                role_overrides=roles,
            )
        except (ZipBombError, ValidationError, ValueError, TypeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    try:
        req_m = DealRoomRoundDiffRequest.model_validate_json(await request.body())
    except (ValidationError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    def _pick(
        docs: list[DealRoomDocumentInput] | None, pid: str | None, fallback: str
    ) -> tuple[RoundSource, str, str | None]:
        if docs:
            return docs, pid or fallback, None
        if pid:
            rec = deal_store.get_packet(pid, tenant_id=tenant_id)
            if rec is None:
                raise HTTPException(
                    status_code=404,
                    detail=f"Deal-Room packet '{pid}' not found for tenant '{tenant_id}'.",
                )
            return rec, rec.packet_id, rec.audit_session_id
        raise HTTPException(
            status_code=422,
            detail="Each round requires either documents or a persisted packet_id.",
        )

    b_src2, b_lbl2, b_sid = _pick(
        req_m.baseline_documents, req_m.baseline_packet_id, "ROUND-1"
    )
    i_src2, i_lbl2, _ = _pick(
        req_m.incoming_documents, req_m.incoming_packet_id, "ROUND-2"
    )
    try:
        return solver.diff(
            b_src2,
            i_src2,
            as_of_date=req_m.as_of_date,
            territory=req_m.territorial_scope,
            regimes=req_m.regimes,
            tenant_id=tenant_id,
            audit_session_id=req_m.audit_session_id or b_sid,
            baseline_label=b_lbl2,
            incoming_label=i_lbl2,
        )
    except (ZipBombError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
