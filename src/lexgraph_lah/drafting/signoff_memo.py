"""Zero-token Deal-Room Closing Sign-Off Memo & Concession Matrix compiler."""

from __future__ import annotations

import hashlib
from typing import Any, Literal

from lexgraph_lah.attestation.bundle import build_lexpack_bundle
from lexgraph_lah.deal_room.models import DealRoomPacketRecord
from lexgraph_lah.deal_room.round_diff import DealRoomRoundDiffSolver
from lexgraph_lah.deal_room.round_diff_models import SignOffMemoPayload
from lexgraph_lah.drafting.signoff_memo_builder import render_signoff_memo_docx
from lexgraph_lah.drafting.signoff_memo_helpers import (
    apply_memo_rehydration,
    build_exec_summaries,
    load_tenant_pii_map,
    record_memo_attestation,
)
from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    default_pii_session_store,
)
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    default_attestation_ledger,
)
from lexgraph_lah.telemetry.tracer import measure_latency_ms


def compile_signoff_memo(
    record: DealRoomPacketRecord,
    *,
    tenant_id: str,
    output_format: Literal["json", "docx", "lexpack"] = "json",
    rehydrate_pii: bool = False,
    baseline_record: DealRoomPacketRecord | None = None,
    pii_store: EncryptedPIISessionStore | None = None,
    ledger: AttestationLedger | None = None,
    store: TemporalGraphStore | None = None,
    playbook_store: Any = None,
) -> tuple[SignOffMemoPayload, bytes]:
    """Compiles bilingual EN/BM Sign-Off Gate memo as JSON, `.docx`, or `.lexpack.zip`."""
    if record.tenant_id != tenant_id:
        raise PermissionError("Cross-tenant access to deal-room packet is denied.")
    if baseline_record is not None and baseline_record.tenant_id != tenant_id:
        raise PermissionError("Cross-tenant access to baseline packet is denied.")

    gs = store or get_default_temporal_store()
    att_ledger = ledger or default_attestation_ledger
    pii_st = pii_store or default_pii_session_store
    sess_id = record.audit_session_id or record.packet_id
    baseline_src = baseline_record if baseline_record is not None else record

    with measure_latency_ms() as elapsed:
        diff_rep = DealRoomRoundDiffSolver(
            store=gs,
            ledger=att_ledger,
            pii_store=pii_st,
            playbook_store=playbook_store,
        ).diff(
            baseline_src,
            record,
            as_of_date=record.as_of_date,
            territory=record.territorial_scope,
            regimes=record.regimes_evaluated,
            tenant_id=tenant_id,
            audit_session_id=sess_id,
            baseline_label=(
                baseline_record.packet_id if baseline_record else record.packet_id
            ),
            incoming_label=record.packet_id,
            record_telemetry=False,
        )
        deltas = diff_rep.clause_deltas if baseline_record is not None else []
        pii_map = (
            load_tenant_pii_map(
                tenant_id=tenant_id,
                session_ids=(record.audit_session_id, record.packet_id),
                pii_store=pii_st,
            )
            if rehydrate_pii
            else {}
        )
        summary_en, summary_bm = build_exec_summaries(
            record=record,
            diff_rep=diff_rep,
            baseline_id=baseline_record.packet_id if baseline_record else None,
        )
        if pii_map:
            summary_en = apply_memo_rehydration(summary_en, pii_map)
            summary_bm = apply_memo_rehydration(summary_bm, pii_map)

        manifest, att_rec = record_memo_attestation(
            record=record,
            diff_rep=diff_rep,
            att_ledger=att_ledger,
            latency_ms=elapsed[0],
            tenant_id=tenant_id,
            output_format=output_format,
        )
        docx_bytes, fw_info = render_signoff_memo_docx(
            record=record,
            matrix=diff_rep.signoff_matrix,
            margins=diff_rep.concession_margins,
            evasions=diff_rep.evasion_witnesses,
            deltas=deltas,
            summary_en=summary_en,
            summary_bm=summary_bm,
            att_record=att_rec,
            pii_map=pii_map,
        )

    payload = SignOffMemoPayload(
        packet_id=record.packet_id,
        baseline_packet_id=baseline_record.packet_id if baseline_record else None,
        round_number=record.round_number,
        as_of_date=record.as_of_date,
        territorial_scope=record.territorial_scope,
        regimes_evaluated=record.regimes_evaluated,
        signoff_matrix=diff_rep.signoff_matrix,
        concession_margins=diff_rep.concession_margins,
        evasion_witnesses=diff_rep.evasion_witnesses,
        convergence_score=diff_rep.convergence_score,
        bilingual_executive_summary_en=summary_en,
        bilingual_executive_summary_bm=summary_bm,
        pii_rehydrated=bool(pii_map),
        manifest_id=manifest.manifest_id,
        attestation_record=att_rec,
        output_sha256=str(fw_info["sha256"]),
    )
    json_bytes = payload.model_dump_json(indent=2).encode("utf-8")
    if output_format == "docx":
        return payload, docx_bytes
    if output_format == "lexpack":
        lexpack = build_lexpack_bundle(
            manifest.manifest_id,
            ledger=att_ledger,
            store=gs,
            docx_bytes=docx_bytes,
            tenant_id=tenant_id,
            extra_files={
                "signoff_memo.json": json_bytes,
                "signoff_memo.docx": docx_bytes,
            },
        )
        payload.output_sha256 = hashlib.sha256(lexpack).hexdigest()
        return payload, lexpack
    payload.output_sha256 = hashlib.sha256(json_bytes).hexdigest()
    return payload, payload.model_dump_json(indent=2).encode("utf-8")
