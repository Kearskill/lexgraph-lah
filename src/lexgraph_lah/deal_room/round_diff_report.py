"""Attestation & final report serializer for DealRoomRoundDiffSolver."""

from __future__ import annotations

from datetime import date

from lexgraph_lah.core import rules as _rl
from lexgraph_lah.deal_room.round_diff_models import (
    ClauseRoundDelta,
    ConcessionMargin,
    DealRoomRoundDiffReport,
    EvasionWitness,
    SignOffMatrix,
)
from lexgraph_lah.deal_room.round_diff_snapshots import RoundPacketView
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.security.attestation_ledger import AttestationLedger

_KEYS = (
    "CONVERGED_COMPLIANT",
    "DIRECT_DEONTIC_REGRESSION",
    "CROSS_DOCUMENT_EVASION",
    "PLAYBOOK_CONCESSION_WITHIN_FLOOR",
    "STALLED_UNRESOLVED",
)


def score_round_convergence(
    deltas: list[ClauseRoundDelta],
    total_base_breaches: int,
    incoming_conflict_count: int,
) -> tuple[dict[str, int], float]:
    """Computes delta classification counts and deterministic [0..1] convergence score."""
    c = {k: sum(1 for d in deltas if d.classification == k) for k in _KEYS}
    num = c["CONVERGED_COMPLIANT"] - 0.5 * (
        c["DIRECT_DEONTIC_REGRESSION"] + c["CROSS_DOCUMENT_EVASION"]
    )
    den = max(
        1,
        c["CONVERGED_COMPLIANT"]
        + c["STALLED_UNRESOLVED"]
        + c["DIRECT_DEONTIC_REGRESSION"]
        + c["CROSS_DOCUMENT_EVASION"],
    )
    clean = (
        total_base_breaches == 0
        and c["DIRECT_DEONTIC_REGRESSION"] == 0
        and c["CROSS_DOCUMENT_EVASION"] == 0
        and incoming_conflict_count == 0
    )
    return c, (1.0 if clean else round(max(0.0, min(1.0, num / den)), 4))


def finalize_round_diff_report(
    *,
    base_v: RoundPacketView,
    inc_v: RoundPacketView,
    eff_date: date,
    territory: _d.TerritorialScope,
    eff_regimes: list[str],
    sess_id: str,
    tenant_id: str,
    env: _d.CompositeDeonticEnvelope,
    elapsed_ms: float,
    deltas: list[ClauseRoundDelta],
    witnesses: list[EvasionWitness],
    advisories: list[_d.ClauseAudit],
    signoff: SignOffMatrix,
    margins: list[ConcessionMargin],
    inc_conflicts: list[_d.DealRoomConflict],
    counts: dict[str, int],
    conv_score: float,
    att_ledger: AttestationLedger,
    record_telemetry: bool,
) -> DealRoomRoundDiffReport:
    """Signs Ed25519 attestation, records OTel span, and constructs DealRoomRoundDiffReport."""
    doc_sha = _rl.sha256_hex("|".join(s.ast_fingerprint for s in inc_v.snapshots))
    spans = sorted({sid for ew in witnesses for sid in ew.source_span_ids})
    manifest, telemetry, att_rec = _rl.record_zero_token_attestation(
        ledger=att_ledger,
        store=None,  # type: ignore[arg-type]
        document_id=f"{base_v.packet_id}_VS_{inc_v.packet_id}",
        input_doc_sha256=doc_sha,
        graph_state_hash=env.envelope_hash,
        as_of_date=eff_date,
        regimes=eff_regimes,
        territorial_scope=territory.value,
        latency_ms=elapsed_ms,
        citation_span_ids=spans,
        tenant_id=tenant_id,
        trace_prefix="rdiff",
        active_statute_count=len(env.active_node_ids),
        extra_attributes={
            "round_diff.deltas": len(deltas),
            "round_diff.evasions": len(witnesses),
        },
        record_span=record_telemetry,
    )
    bp, ip = base_v.pii_summary, inc_v.pii_summary
    pii_sum = _d.PIIScrubSummary(
        original_length=bp.original_length + ip.original_length,
        masked_text="",
        redaction_count=bp.redaction_count + ip.redaction_count,
        placeholders={**bp.placeholders, **ip.placeholders},
        entity_counts=ip.entity_counts,
        scrub_latency_ms=round(bp.scrub_latency_ms + ip.scrub_latency_ms, 4),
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
        security_findings=list(base_v.security_findings)
        + list(inc_v.security_findings),
        manifest_id=manifest.manifest_id,
        attestation_manifest=manifest,
        attestation_record=att_rec,
        telemetry=telemetry,
        disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
    )
