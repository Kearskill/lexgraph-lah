"""Per-clause breach & advisory extractor for DealRoomRoundDiffSolver."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date

from lexgraph_lah.compliance.bo_metrics import span_ids_for_nodes
from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.deal_room.round_diff_models import PersistedClauseSnapshot
from lexgraph_lah.graph.temporal_store import TemporalGraphStore
from lexgraph_lah.schemas.domain import (
    ClauseAudit,
    CompositeDeonticEnvelope,
    ContractASTGraph,
    ContractClauseNode,
    RiskSeverity,
    SourceSpan,
)


@dataclass(frozen=True)
class ClauseBreach:
    breach_key: str
    severity: RiskSeverity
    statutory_node_ids: list[str]
    source_span_ids: list[str]
    rationale: str
    redline_en: str
    redline_bm: str
    modality: str = "OBLIGATION"


def _mini_ast(snap: PersistedClauseSnapshot) -> ContractASTGraph:
    sp = SourceSpan(
        span_id=f"SNAP-{snap.doc_id}-{snap.clause_id}",
        doc_id=snap.doc_id,
        act_number=snap.doc_id,
        section_id=snap.clause_id,
        canonical_citation=f"{snap.doc_id} {snap.clause_id}",
        start_char=0,
        end_char=max(1, len(snap.scrubbed_text)),
        text=snap.scrubbed_text or "[EMPTY]",
    )
    cn = ContractClauseNode(
        clause_id=snap.clause_id,
        heading=snap.heading,
        section_type=snap.section_type,  # type: ignore[arg-type]
        text=snap.scrubbed_text,
        source_span=sp,
        extracted_metrics=dict(snap.extracted_metrics),
        table_rows=[list(r) for r in snap.table_rows],
    )
    return ContractASTGraph(
        document_id=snap.doc_id,
        raw_sha256=snap.ast_fingerprint,
        scrubbed_text=snap.scrubbed_text,
        clauses=[cn],
    )


def _br(
    key: str,
    sev: RiskSeverity,
    nid: str,
    store: TemporalGraphStore,
    rat: str,
    en: str,
    bm: str,
    mod: str = "OBLIGATION",
) -> ClauseBreach:
    return ClauseBreach(
        key, sev, [nid], span_ids_for_nodes(store, [nid]), rat, en, bm, mod
    )


def extract_snapshot_breaches(
    snap: PersistedClauseSnapshot,
    *,
    envelope: CompositeDeonticEnvelope,
    as_of_date: date,
    store: TemporalGraphStore,
    regimes: list[str],
) -> tuple[dict[str, ClauseBreach], list[ClauseAudit]]:
    """Extracts mandatory active breaches & non-blocking advisories for one clause."""
    breaches: dict[str, ClauseBreach] = {}
    advisories: list[ClauseAudit] = []
    m, bounds = snap.extracted_metrics, envelope.resolved_bounds
    nb, rb = bounds.get("incident_notice_max_hours"), bounds.get("full_report_max_days")
    ab, lb = (
        bounds.get("regulator_audit_access"),
        bounds.get("processor_direct_liability"),
    )

    nh = m.get("incident_notice_max_hours")
    if (
        nb
        and isinstance(nh, (int, float))
        and isinstance(nb.strictest_value, (int, float))
        and float(nh) > float(nb.strictest_value)
    ):
        sev = (
            RiskSeverity.HIGH
            if float(nb.strictest_value) > 6.0
            else RiskSeverity.CRITICAL
        )
        breaches["SLA:INCIDENT_NOTICE_MAX_HOURS"] = _br(
            "SLA:INCIDENT_NOTICE_MAX_HOURS",
            sev,
            nb.dominating_node_id,
            store,
            f"Notice {float(nh):g}h > {nb.dominating_citation} {float(nb.strictest_value):g}h.",
            f"Notify within {float(nb.strictest_value):g} hours per {nb.dominating_citation}.",
            f"Maklumkan dalam tempoh {float(nb.strictest_value):g} jam mengikut {nb.dominating_citation}.",
        )
    rd = m.get("full_report_max_days")
    if (
        rb
        and isinstance(rd, (int, float))
        and isinstance(rb.strictest_value, (int, float))
        and float(rd) > float(rb.strictest_value)
    ):
        breaches["SLA:FULL_REPORT_MAX_DAYS"] = _br(
            "SLA:FULL_REPORT_MAX_DAYS",
            RiskSeverity.HIGH,
            rb.dominating_node_id,
            store,
            f"Report {float(rd):g}d > {rb.dominating_citation} {float(rb.strictest_value):g}d.",
            f"Submit full report within {float(rb.strictest_value):g} days.",
            f"Hantar laporan penuh dalam tempoh {float(rb.strictest_value):g} hari.",
        )
    if ab and m.get("regulator_audit_access") is False:
        breaches["BNM:REGULATOR_AUDIT_EXCLUSION"] = _br(
            "BNM:REGULATOR_AUDIT_EXCLUSION",
            RiskSeverity.CRITICAL,
            ab.dominating_node_id,
            store,
            f"Restricts regulator audit ({ab.dominating_citation}).",
            "Regulators retain unrestricted audit access under BNM RMiT.",
            "Pengawal selia mengekalkan akses audit tanpa sekatan di bawah BNM RMiT.",
            "PROHIBITION",
        )
    if lb and (
        m.get("processor_direct_liability") is not None
        or (
            "ACT_709" in regimes
            and snap.liability_cap_myr is not None
            and snap.liability_cap_myr < 1_000_000.0
        )
    ):
        breaches["PDPA:PROCESSOR_LIABILITY_WAIVER"] = _br(
            "PDPA:PROCESSOR_LIABILITY_WAIVER",
            RiskSeverity.CRITICAL,
            lb.dominating_node_id,
            store,
            f"Waives or caps Processor liability ({lb.dominating_citation}).",
            "Data Processor bears direct statutory liability under PDPA s. 9.",
            "Pemproses Data menanggung liabiliti berkanun langsung di bawah Akta 709 s. 9.",
            "PROHIBITION",
        )

    for fa in evaluate_fiscal_aige_clauses(
        ast_graph=_mini_ast(snap),
        envelope=envelope,
        as_of_date=as_of_date,
        store=store,
        active_statute_ids=set(envelope.active_node_ids),
        doc_role=snap.doc_role,
    ):
        if fa.is_pre_commencement_advisory or fa.is_voluntary_guideline:
            advisories.append(fa)
            continue
        bkey = (
            "STATUTE:" + re.sub(r"[^A-Z0-9]+", "_", fa.category.upper()).strip("_")[:64]
        )
        breaches[bkey] = ClauseBreach(
            bkey,
            fa.severity,
            list(fa.violated_statute_ids),
            list(fa.source_span_ids),
            fa.rationale,
            fa.recommended_redline,
            fa.recommended_redline,
            fa.deontic_modality or "OBLIGATION",
        )
    return breaches, advisories
