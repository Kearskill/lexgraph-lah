"""Helper factories for Multi-Round Deal-Room clause delta classification."""

from __future__ import annotations

from typing import Any

from lexgraph_lah.deal_room.round_diff_analysis import (
    ClauseBreach,
    extract_snapshot_breaches,
)
from lexgraph_lah.deal_room.round_diff_models import (
    ClauseRoundDelta,
    PersistedClauseSnapshot,
    RoundDeltaClassification,
)
from lexgraph_lah.deal_room.round_diff_snapshots import RoundPacketView
from lexgraph_lah.graph.temporal_store import TemporalGraphStore
from lexgraph_lah.schemas.domain import (
    ClauseAudit,
    CompositeDeonticEnvelope,
    RiskSeverity,
    TerritorialScope,
)


def scan_round_view(
    view: RoundPacketView,
    env: CompositeDeonticEnvelope,
    eff_date: Any,
    gs: TemporalGraphStore,
    regs: list[str],
) -> tuple[
    dict[tuple[str, str], dict[str, ClauseBreach]],
    dict[str, list[tuple[PersistedClauseSnapshot, ClauseBreach]]],
    list[ClauseAudit],
]:
    """Scans all clause snapshots in a round view into breach/advisory indexes."""
    by_dc: dict[tuple[str, str], dict[str, ClauseBreach]] = {}
    by_key: dict[str, list[tuple[PersistedClauseSnapshot, ClauseBreach]]] = {}
    advs: list[ClauseAudit] = []
    for s in view.snapshots:
        brs, adv = extract_snapshot_breaches(
            s, envelope=env, as_of_date=eff_date, store=gs, regimes=regs
        )
        by_dc[(s.doc_id, s.clause_id)] = brs
        advs.extend(adv)
        for bk, br in brs.items():
            by_key.setdefault(bk, []).append((s, br))
    return by_dc, by_key, advs


def within_floor_concession(
    bs: PersistedClauseSnapshot,
    inc_s: PersistedClauseSnapshot,
    pb: Any,
    tid: str,
    regs: list[str],
    sc: TerritorialScope,
) -> float | None:
    """Checks if incoming clause reflects a fallback concession within statutory floor."""
    for mk in ("incident_notice_max_hours", "ebos_lodgement_max_days"):
        bv, iv = bs.extracted_metrics.get(mk), inc_s.extracted_metrics.get(mk)
        if (
            isinstance(bv, (int, float))
            and isinstance(iv, (int, float))
            and float(iv) > float(bv)
        ):
            return round(float(iv) - float(bv), 2)
    if pb is not None and hasattr(pb, "match_clause"):
        rule = pb.match_clause(
            tenant_id=tid,
            clause_text=inc_s.scrubbed_text,
            regimes=regs,
            territorial_scope=sc,
        )
        if (
            rule is not None
            and inc_s.scrubbed_text.strip() != rule.tier_1_preferred.strip()
        ):
            return 0.0
    return None


def mk_delta(
    did: str,
    cls: RoundDeltaClassification,
    sev: RiskSeverity,
    ref: PersistedClauseSnapshot,
    summary: str,
    bs: PersistedClauseSnapshot | None = None,
    inc_s: PersistedClauseSnapshot | None = None,
    bks: list[str] | None = None,
    nids: list[str] | None = None,
    mod: str = "OBLIGATION",
    hr: float | None = None,
    wid: str | None = None,
    en: str = "",
    bm: str = "",
) -> ClauseRoundDelta:
    """Builds a normalized ClauseRoundDelta instance."""
    return ClauseRoundDelta(
        delta_id=did,
        classification=cls,
        severity=sev,
        doc_id=ref.doc_id,
        doc_role=ref.doc_role,
        clause_id=ref.clause_id,
        heading=ref.heading,
        baseline_fingerprint=bs.ast_fingerprint if bs else None,
        incoming_fingerprint=inc_s.ast_fingerprint if inc_s else None,
        breach_keys=bks or [],
        statutory_node_ids=nids or [],
        deontic_modality=mod,
        summary=summary,
        baseline_excerpt=(bs.scrubbed_text[:180] if bs else ""),
        incoming_excerpt=(inc_s.scrubbed_text[:180] if inc_s else ""),
        concession_headroom=hr,
        evasion_witness_id=wid,
        remediation_en=en,
        remediation_bm=bm,
    )
