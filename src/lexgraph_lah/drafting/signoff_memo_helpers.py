"""PII vault, executive summary, and Ed25519 attestation helpers for Sign-Off Memo."""

from __future__ import annotations

import time
import uuid

from lexgraph_lah.deal_room.models import DealRoomPacketRecord
from lexgraph_lah.deal_room.round_diff_models import DealRoomRoundDiffReport
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    default_pii_session_store,
)
from lexgraph_lah.schemas.domain import (
    AttestationLedgerRecord,
    ComplianceAttestationManifest,
)
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    compute_manifest_sha256,
)
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary
from lexgraph_lah.telemetry.tracer import ComplianceSpanRecord, telemetry_registry


def load_tenant_pii_map(
    *,
    tenant_id: str,
    session_ids: tuple[str | None, ...],
    pii_store: EncryptedPIISessionStore | None,
) -> dict[str, str]:
    """Loads reverse placeholder->value map scoped to `(tenant_id, session_id)`."""
    store = pii_store or default_pii_session_store
    merged: dict[str, str] = {}
    for sid in session_ids:
        if not sid:
            continue
        mapping = store.load_session(tenant_id=tenant_id, audit_session_id=sid)
        if mapping:
            merged.update(mapping)
    return merged


def apply_memo_rehydration(text: str, mapping: dict[str, str]) -> str:
    if not text or not mapping:
        return text
    out = text
    for placeholder, raw_value in sorted(
        mapping.items(), key=lambda kv: len(kv[0]), reverse=True
    ):
        if placeholder in out:
            out = out.replace(placeholder, raw_value)
    return out


def build_exec_summaries(
    *,
    record: DealRoomPacketRecord,
    diff_rep: DealRoomRoundDiffReport,
    baseline_id: str | None,
) -> tuple[str, str]:
    cmp_en = (
        f"comparing Baseline {baseline_id} vs Incoming {record.packet_id}"
        if baseline_id
        else f"for Packet {record.packet_id} (Round {record.round_number})"
    )
    cmp_bm = (
        f"membandingkan Asas {baseline_id} lwn Masuk {record.packet_id}"
        if baseline_id
        else f"bagi Paket {record.packet_id} (Pusingan {record.round_number})"
    )
    m = diff_rep.signoff_matrix
    en = (
        f"Zero-token deterministic Closing Sign-Off Gate {cmp_en} as of "
        f"{record.as_of_date.isoformat()}. Convergence Score: "
        f"{diff_rep.convergence_score:.2f}. Cross-Document Evasions: "
        f"{len(diff_rep.evasion_witnesses)}. Numeric Margins: "
        f"{len(diff_rep.concession_margins)}. {m.summary_en}"
    )
    bm = (
        f"Gerbang Kelulusan Penutupan deterministik sifar-token {cmp_bm} setakat "
        f"{record.as_of_date.isoformat()}. Skor Penumpuan: "
        f"{diff_rep.convergence_score:.2f}. Pengelakan Silang Dokumen: "
        f"{len(diff_rep.evasion_witnesses)}. Margin Konsesi: "
        f"{len(diff_rep.concession_margins)}. {m.summary_bm}"
    )
    return en, bm


def record_memo_attestation(
    *,
    record: DealRoomPacketRecord,
    diff_rep: DealRoomRoundDiffReport,
    att_ledger: AttestationLedger,
    latency_ms: float,
    tenant_id: str,
    output_format: str,
) -> tuple[ComplianceAttestationManifest, AttestationLedgerRecord]:
    trace_id = f"memo-{uuid.uuid4().hex[:12]}"
    telemetry = compute_telemetry_summary(
        prompt_tokens=0,
        completion_tokens=0,
        latency_ms=latency_ms,
        retry_count=0,
        is_verified_grounded=True,
        trace_id=trace_id,
    )
    manifest = ComplianceAttestationManifest(
        document_id=f"signoff-memo-{record.packet_id}",
        input_doc_sha256=diff_rep.attestation_manifest.input_doc_sha256,
        graph_state_hash=diff_rep.attestation_manifest.graph_state_hash,
        as_of_date=record.as_of_date,
        regimes=record.regimes_evaluated,
        territorial_scope=record.territorial_scope.value,
        is_verified_grounded=True,
        retry_count=0,
        estimated_cost_usd=0.0,
        estimated_cost_myr=0.0,
        total_tokens=0,
        model_used=None,
        trace_id=trace_id,
        citation_span_ids=diff_rep.attestation_manifest.citation_span_ids,
    )
    manifest.manifest_sha256 = compute_manifest_sha256(manifest)
    att_rec = att_ledger.record(manifest, telemetry=telemetry)
    telemetry_registry.record_span(
        ComplianceSpanRecord(
            span_id=trace_id,
            document_id=manifest.document_id,
            reference_date=record.as_of_date.isoformat(),
            active_statute_count=len(record.regimes_evaluated),
            tenant_id=tenant_id,
            extra_attributes={
                "signoff.format": output_format,
                "signoff.blocked": diff_rep.signoff_matrix.is_hard_blocked,
            },
            telemetry=telemetry,
            timestamp_epoch=time.time(),
        )
    )
    return manifest, att_rec
