"""FastAPI helpers for `/api/v1/deal-room/{packet_id}/history` and `/compile-signoff-memo`."""

from __future__ import annotations

from typing import Any, Literal, cast

from fastapi import HTTPException
from fastapi.responses import Response

from lexgraph_lah.deal_room.round_diff_models import SignOffMemoPayload
from lexgraph_lah.deal_room.store import DealRoomStore
from lexgraph_lah.drafting.signoff_memo import compile_signoff_memo
from lexgraph_lah.graph.temporal_store import TemporalGraphStore
from lexgraph_lah.middleware.pii_scrubber import EncryptedPIISessionStore
from lexgraph_lah.security.attestation_ledger import AttestationLedger
from lexgraph_lah.security.doc_firewall import ZipBombError


def handle_packet_history(
    packet_id: str, *, tenant_id: str, deal_store: DealRoomStore
) -> dict[str, Any]:
    """Returns chronological multi-round packet history strictly scoped to `tenant_id`."""
    chain = deal_store.get_packet_history(packet_id, tenant_id=tenant_id)
    if not chain:
        raise HTTPException(
            status_code=404,
            detail=f"Deal-Room packet '{packet_id}' not found for tenant '{tenant_id}'.",
        )
    return {
        "packet_id": packet_id,
        "round_count": len(chain),
        "rounds": [r.model_dump(mode="json") for r in chain],
    }


def handle_compile_signoff_memo(
    packet_id: str,
    *,
    tenant_id: str,
    output_format: str,
    rehydrate_pii: bool,
    baseline_packet_id: str | None,
    temporal_store: TemporalGraphStore,
    ledger: AttestationLedger,
    pii_store: EncryptedPIISessionStore,
    deal_store: DealRoomStore,
    playbook_store: Any,
) -> SignOffMemoPayload | Response:
    """Compiles deterministic Closing Sign-Off Memo as JSON, `.docx`, or `.lexpack.zip`."""
    fmt = output_format.strip().lower()
    if fmt not in {"json", "docx", "lexpack"}:
        raise HTTPException(
            status_code=422, detail=f"Unsupported format '{output_format}'."
        )
    rec = deal_store.get_packet(packet_id, tenant_id=tenant_id)
    if rec is None:
        raise HTTPException(
            status_code=404,
            detail=f"Deal-Room packet '{packet_id}' not found for tenant '{tenant_id}'.",
        )
    base_rec = None
    if baseline_packet_id:
        base_rec = deal_store.get_packet(baseline_packet_id, tenant_id=tenant_id)
        if base_rec is None:
            raise HTTPException(
                status_code=404,
                detail=f"Baseline packet '{baseline_packet_id}' not found for tenant '{tenant_id}'.",
            )
    elif rec.previous_packet_id:
        base_rec = deal_store.get_packet(rec.previous_packet_id, tenant_id=tenant_id)

    try:
        payload, raw = compile_signoff_memo(
            rec,
            tenant_id=tenant_id,
            output_format=cast(Literal["json", "docx", "lexpack"], fmt),
            rehydrate_pii=rehydrate_pii,
            baseline_record=base_rec,
            pii_store=pii_store,
            ledger=ledger,
            store=temporal_store,
            playbook_store=playbook_store,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (ZipBombError, ValueError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if fmt == "json":
        return payload
    is_zip = fmt == "lexpack"
    ext = "lexpack.zip" if is_zip else "signoff-memo.docx"
    mime = (
        "application/zip"
        if is_zip
        else "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    )
    return Response(
        content=raw,
        media_type=mime,
        headers={
            "Content-Disposition": f'attachment; filename="{packet_id}-{ext}"',
            "X-LexGraph-Manifest-ID": payload.manifest_id,
            "X-LexGraph-Output-SHA256": payload.output_sha256,
            "X-LexGraph-Packet-ID": packet_id,
            "X-LexGraph-SignOff-Blocked": str(
                payload.signoff_matrix.is_hard_blocked
            ).lower(),
            "X-LexGraph-Pii-Rehydrated": str(payload.pii_rehydrated).lower(),
        },
    )
