"""Attestation & final report serializer for DealRoomRoundDiffSolver."""

from __future__ import annotations

import hashlib
import time
import uuid
from datetime import date

from lexgraph_lah.deal_room.round_diff_models import (
    ClauseRoundDelta,
    ConcessionMargin,
    DealRoomRoundDiffReport,
    EvasionWitness,
    SignOffMatrix,
)
from lexgraph_lah.deal_room.round_diff_snapshots import RoundPacketView
from lexgraph_lah.schemas.domain import (
    DEFAULT_LEGAL_DISCLAIMER,
    ClauseAudit,
    ComplianceAttestationManifest,
    CompositeDeonticEnvelope,
    DealRoomConflict,
    PIIScrubSummary,
    TerritorialScope,
)
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    compute_manifest_sha256,
)
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary
from lexgraph_lah.telemetry.tracer import ComplianceSpanRecord, telemetry_registry


def score_round_convergence(
    deltas: list[ClauseRoundDelta],
    total_base_breaches: int,
    incoming_conflict_count: int,
) -> tuple[dict[str, int], float]:
    """Computes delta classification counts and deterministic [0..1] convergence score."""
    keys = (
        "CONVERGED_COMPLIANT",
        "DIRECT_DEONTIC_REGRESSION",
        "CROSS_DOCUMENT_EVASION",
        "PLAYBOOK_CONCESSION_WITHIN_FLOOR",
        "STALLED_UNRESOLVED",
    )
    counts = {k: sum(1 for d in deltas if d.classification == k) for k in keys}
    num = counts["CONVERGED_COMPLIANT"] - 0.5 * (
        counts["DIRECT_DEONTIC_REGRESSION"] + counts["CROSS_DOCUMENT_EVASION"]
    )
    den = max(
        1,
        counts["CONVERGED_COMPLIANT"]
        + counts["STALLED_UNRESOLVED"]
        + counts["DIRECT_DEONTIC_REGRESSION"]
        + counts["CROSS_DOCUMENT_EVASION"],
    )
    clean = (
        total_base_breaches == 0
        and counts["DIRECT_DEONTIC_REGRESSION"] == 0
        and counts["CROSS_DOCUMENT_EVASION"] == 0
        and incoming_conflict_count == 0
    )
    return counts, (1.0 if clean else round(max(0.0, min(1.0, num / den)), 4))


def finalize_round_diff_report(
    *,
    base_v: RoundPacketView,
    inc_v: RoundPacketView,
    eff_date: date,
    territory: TerritorialScope,
    eff_regimes: list[str],
    sess_id: str,
    tenant_id: str,
    env: CompositeDeonticEnvelope,
    elapsed_ms: float,
    deltas: list[ClauseRoundDelta],
    witnesses: list[EvasionWitness],
    advisories: list[ClauseAudit],
    signoff: SignOffMatrix,
    margins: list[ConcessionMargin],
    inc_conflicts: list[DealRoomConflict],
    counts: dict[str, int],
    conv_score: float,
    att_ledger: AttestationLedger,
    record_telemetry: bool,
) -> DealRoomRoundDiffReport:
    """Signs Ed25519 attestation, records OTel span, and constructs DealRoomRoundDiffReport."""
    trace_id = f"rdiff-{uuid.uuid4().hex[:12]}"
    telemetry = compute_telemetry_summary(
        prompt_tokens=0,
        completion_tokens=0,
        latency_ms=elapsed_ms,
        retry_count=0,
        is_verified_grounded=True,
        trace_id=trace_id,
        cache_hit=False,
    )
    doc_sha = hashlib.sha256(
        "|".join(s.ast_fingerprint for s in inc_v.snapshots).encode("utf-8")
    ).hexdigest()
    spans = sorted({sid for ew in witnesses for sid in ew.source_span_ids})
    manifest = ComplianceAttestationManifest(
        document_id=f"{base_v.packet_id}_VS_{inc_v.packet_id}",
        input_doc_sha256=doc_sha,
        graph_state_hash=env.envelope_hash,
        as_of_date=eff_date,
        regimes=eff_regimes,
        territorial_scope=territory.value,
        is_verified_grounded=True,
        retry_count=0,
        estimated_cost_usd=0.0,
        estimated_cost_myr=0.0,
        total_tokens=0,
        model_used=None,
        trace_id=trace_id,
        citation_span_ids=spans,
    )
    manifest.manifest_sha256 = compute_manifest_sha256(manifest)
    att_rec = att_ledger.record(manifest, telemetry=telemetry)
    if record_telemetry:
        telemetry_registry.record_span(
            ComplianceSpanRecord(
                span_id=trace_id,
                document_id=manifest.document_id,
                reference_date=eff_date.isoformat(),
                active_statute_count=len(env.active_node_ids),
                tenant_id=tenant_id,
                extra_attributes={
                    "round_diff.deltas": len(deltas),
                    "round_diff.evasions": len(witnesses),
                },
                telemetry=telemetry,
                timestamp_epoch=time.time(),
            )
        )
    all_sec = list(base_v.security_findings) + list(inc_v.security_findings)
    pii_sum = PIIScrubSummary(
        original_length=base_v.pii_summary.original_length
        + inc_v.pii_summary.original_length,
        masked_text="",
        redaction_count=base_v.pii_summary.redaction_count
        + inc_v.pii_summary.redaction_count,
        placeholders={
            **base_v.pii_summary.placeholders,
            **inc_v.pii_summary.placeholders,
        },
        entity_counts=inc_v.pii_summary.entity_counts,
        scrub_latency_ms=round(
            base_v.pii_summary.scrub_latency_ms + inc_v.pii_summary.scrub_latency_ms, 4
        ),
    )
    base_cf = len(base_v.coherence_report.conflicts) if base_v.coherence_report else 0
    return DealRoomRoundDiffReport(
        baseline_packet_id=base_v.packet_id,
        incoming_packet_id=inc_v.packet_id,
        as_of_date=eff_date,
        territorial_scope=territory,
        regimes_evaluated=eff_regimes,
        audit_session_id=sess_id,
        convergence_score=conv_score,
        summary_counts=counts,
        clause_deltas=deltas,
        evasion_witnesses=witnesses,
        advisories=advisories,
        signoff_matrix=signoff,
        concession_margins=margins,
        baseline_conflict_count=base_cf,
        incoming_conflict_count=len(inc_conflicts),
        pii_token_consistency_verified=True,
        pii_scrub_summary=pii_sum,
        security_findings=all_sec,
        manifest_id=manifest.manifest_id,
        attestation_manifest=manifest,
        attestation_record=att_rec,
        telemetry=telemetry,
        disclaimer=DEFAULT_LEGAL_DISCLAIMER,
    )
