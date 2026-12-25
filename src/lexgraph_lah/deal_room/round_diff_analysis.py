"""Per-clause breach & advisory extractor for DealRoomRoundDiffSolver."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import date

from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.core.rules import SEVERITY_RANK, span_ids_for
from lexgraph_lah.deal_room.round_diff_models import PersistedClauseSnapshot
from lexgraph_lah.graph.temporal_store import TemporalGraphStore
from lexgraph_lah.schemas import domain as _d


@dataclass(frozen=True)
class ClauseBreach:
    breach_key: str
    severity: _d.RiskSeverity
    statutory_node_ids: list[str]
    source_span_ids: list[str]
    rationale: str
    redline_en: str
    redline_bm: str
    modality: str = "OBLIGATION"


def as_one(breaches: Mapping[str, ClauseBreach]) -> ClauseBreach:
    """Joins the breaches of one clause: the gravest leads and none is left out."""
    found = sorted(breaches.values(), key=lambda b: -SEVERITY_RANK[b.severity])

    def distinct(items: Iterable[str]) -> list[str]:
        return list(dict.fromkeys(i for i in items if i))

    return ClauseBreach(
        breach_key=found[0].breach_key,
        severity=found[0].severity,
        statutory_node_ids=distinct(i for b in found for i in b.statutory_node_ids),
        source_span_ids=distinct(i for b in found for i in b.source_span_ids),
        rationale=" ".join(distinct(b.rationale for b in found)),
        redline_en=" ".join(distinct(b.redline_en for b in found)),
        redline_bm=" ".join(distinct(b.redline_bm for b in found)),
        modality=found[0].modality,
    )


def _mini_ast(snap: PersistedClauseSnapshot) -> _d.ContractASTGraph:
    sp = _d.SourceSpan(
        span_id=f"SNAP-{snap.doc_id}-{snap.clause_id}",
        doc_id=snap.doc_id,
        act_number=snap.doc_id,
        section_id=snap.clause_id,
        canonical_citation=f"{snap.doc_id} {snap.clause_id}",
        start_char=0,
        end_char=max(1, len(snap.scrubbed_text)),
        text=snap.scrubbed_text or "[EMPTY]",
    )
    cn = _d.ContractClauseNode(
        clause_id=snap.clause_id,
        heading=snap.heading,
        section_type=snap.section_type,  # type: ignore[arg-type]
        text=snap.scrubbed_text,
        source_span=sp,
        extracted_metrics=dict(snap.extracted_metrics),
        table_rows=[list(r) for r in snap.table_rows],
    )
    return _d.ContractASTGraph(
        document_id=snap.doc_id,
        raw_sha256=snap.ast_fingerprint,
        scrubbed_text=snap.scrubbed_text,
        clauses=[cn],
    )


def _br(
    key: str,
    sev: _d.RiskSeverity,
    nid: str,
    store: TemporalGraphStore,
    rat: str,
    en: str,
    bm: str,
    mod: str = "OBLIGATION",
) -> ClauseBreach:
    return ClauseBreach(key, sev, [nid], span_ids_for(store, [nid]), rat, en, bm, mod)


def extract_snapshot_breaches(
    snap: PersistedClauseSnapshot,
    *,
    envelope: _d.CompositeDeonticEnvelope,
    as_of_date: date,
    store: TemporalGraphStore,
) -> tuple[dict[str, ClauseBreach], list[_d.ClauseAudit]]:
    """Extracts mandatory active breaches & non-blocking advisories for one clause."""
    breaches: dict[str, ClauseBreach] = {}
    advisories: list[_d.ClauseAudit] = []
    m, bounds = snap.extracted_metrics, envelope.bounds_in_force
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
            _d.RiskSeverity.HIGH
            if float(nb.strictest_value) > 6.0
            else _d.RiskSeverity.CRITICAL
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
            _d.RiskSeverity.HIGH,
            rb.dominating_node_id,
            store,
            f"Report {float(rd):g}d > {rb.dominating_citation} {float(rb.strictest_value):g}d.",
            f"Submit full report within {float(rb.strictest_value):g} days.",
            f"Hantar laporan penuh dalam tempoh {float(rb.strictest_value):g} hari.",
        )
    if ab and m.get("regulator_audit_access") is False:
        breaches["BNM:REGULATOR_AUDIT_EXCLUSION"] = _br(
            "BNM:REGULATOR_AUDIT_EXCLUSION",
            _d.RiskSeverity.CRITICAL,
            ab.dominating_node_id,
            store,
            f"Restricts regulator audit ({ab.dominating_citation}).",
            f"The regulator keeps its right of access and audit ({ab.dominating_citation}).",
            f"Pengawal selia mengekalkan hak akses dan auditnya ({ab.dominating_citation}).",
            "PROHIBITION",
        )
    if lb and m.get("processor_direct_liability") is not None:
        breaches["PDPA:PROCESSOR_LIABILITY_WAIVER"] = _br(
            "PDPA:PROCESSOR_LIABILITY_WAIVER",
            _d.RiskSeverity.CRITICAL,
            lb.dominating_node_id,
            store,
            f"Waives the processor's liability ({lb.dominating_citation}).",
            "The data processor bears its own statutory liability under Act 709 s. 5(1A).",
            "Pemproses data menanggung liabiliti berkanunnya sendiri di bawah Akta 709 s. 5(1A).",
            "PROHIBITION",
        )

    for fa in evaluate_fiscal_aige_clauses(
        ast_graph=_mini_ast(snap),
        envelope=envelope,
        as_of_date=as_of_date,
        store=store,
        doc_role=snap.doc_role,
    ):
        if fa.is_pre_commencement_advisory or fa.is_voluntary_guideline:
            advisories.append(fa)
            continue
        bkey = (
            "STATUTE:" + re.sub(r"[^A-Z0-9]+", "_", fa.category.upper()).strip("_")[:64]
        )
        english, _, malay = fa.recommended_redline.partition(" | BM: ")
        breaches[bkey] = ClauseBreach(
            bkey,
            fa.severity,
            list(fa.violated_statute_ids),
            list(fa.source_span_ids),
            fa.rationale,
            english,
            malay or english,
            fa.deontic_modality or "OBLIGATION",
        )
    return breaches, advisories
