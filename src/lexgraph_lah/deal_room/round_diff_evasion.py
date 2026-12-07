"""Alignment & cross-document evasion witness detector for DealRoomRoundDiffSolver."""

from __future__ import annotations

import re
from typing import Any

from lexgraph_lah.deal_room.round_diff_analysis import ClauseBreach
from lexgraph_lah.deal_room.round_diff_models import (
    EvasionKind,
    EvasionWitness,
    PersistedClauseSnapshot,
)
from lexgraph_lah.deal_room.round_diff_snapshots import RoundPacketView
from lexgraph_lah.schemas.domain import DealRoomConflictType

_WS_RE = re.compile(r"\s+")
_CF_TO_EVASION: dict[DealRoomConflictType, EvasionKind] = {
    "PRECEDENCE_INVERSION": "SIDE_LETTER_OVERRIDE",
    "SPLIT_CONSIDERATION_FISCAL_TRAP": "SPLIT_CONSIDERATION",
    "DEFINED_TERM_DRIFT": "DEFINED_TERM_DRIFT",
    "CROSS_CONTRACT_FLOWDOWN_GAP": "FLOWDOWN_EVASION",
    "TERRITORIAL_JURISDICTION_SPLIT": "TERRITORIAL_SPLIT",
}


def align_round_snapshots(
    base_view: RoundPacketView, inc_view: RoundPacketView
) -> list[tuple[PersistedClauseSnapshot | None, PersistedClauseSnapshot | None]]:
    """Deterministically aligns Round t-1 and Round t clause snapshots."""
    base_list, inc_list = base_view.snapshots, inc_view.snapshots
    used_b: set[int] = set()
    used_i: set[int] = set()
    pairs: list[
        tuple[PersistedClauseSnapshot | None, PersistedClauseSnapshot | None]
    ] = []
    b_fp: dict[tuple[str, str], list[int]] = {}
    b_dc: dict[tuple[str, str], list[int]] = {}
    b_rh: dict[tuple[str, str], list[int]] = {}
    b_doc: dict[str, list[int]] = {}

    def _norm(h: str) -> str:
        return _WS_RE.sub(" ", re.sub(r"[^a-z0-9 ]+", " ", h.lower())).strip()

    for idx, bs in enumerate(base_list):
        b_fp.setdefault((bs.doc_id, bs.ast_fingerprint), []).append(idx)
        b_dc.setdefault((bs.doc_id, bs.clause_id), []).append(idx)
        b_rh.setdefault((bs.doc_role, _norm(bs.heading)), []).append(idx)
        b_doc.setdefault(bs.doc_id, []).append(idx)

    def _pop(idx_map: dict[Any, list[int]], key: Any) -> int | None:
        for idx in idx_map.get(key, []):
            if idx not in used_b:
                used_b.add(idx)
                return idx
        return None

    for ii, inc_s in enumerate(inc_list):
        match_i = _pop(b_fp, (inc_s.doc_id, inc_s.ast_fingerprint))
        if match_i is None:
            match_i = _pop(b_dc, (inc_s.doc_id, inc_s.clause_id))
        if match_i is None:
            match_i = _pop(b_rh, (inc_s.doc_role, _norm(inc_s.heading)))
        if match_i is None and len(b_doc.get(inc_s.doc_id, [])) == 1:
            match_i = _pop(b_doc, inc_s.doc_id)
        if match_i is not None:
            used_i.add(ii)
            pairs.append((base_list[match_i], inc_s))
    pairs.extend((None, inc_s) for ii, inc_s in enumerate(inc_list) if ii not in used_i)
    pairs.extend((bs, None) for idx, bs in enumerate(base_list) if idx not in used_b)
    return pairs


def detect_evasion_witnesses(
    base_v: RoundPacketView,
    inc_v: RoundPacketView,
    b_breach: dict[tuple[str, str], dict[str, ClauseBreach]],
    i_breach: dict[tuple[str, str], dict[str, ClauseBreach]],
    inc_by_bkey: dict[str, list[tuple[PersistedClauseSnapshot, ClauseBreach]]],
) -> tuple[list[EvasionWitness], dict[tuple[str, str], EvasionWitness]]:
    """Detects cross-document breach relocation, side-letter overrides, and new conflicts."""
    witnesses: list[EvasionWitness] = []
    w_by_dc: dict[tuple[str, str], EvasionWitness] = {}
    if inc_v.dag is None:
        return witnesses, w_by_dc

    for bs in base_v.snapshots:
        for bk in b_breach.get((bs.doc_id, bs.clause_id), {}):
            if bk in i_breach.get((bs.doc_id, bs.clause_id), {}):
                continue
            for es, ebr in inc_by_bkey.get(bk, []):
                if es.doc_id == bs.doc_id:
                    continue
                steps = inc_v.dag.find_witness_chain(
                    es.doc_id,
                    bs.doc_id,
                    source_clause_ref=es.clause_id,
                    target_clause_ref=bs.clause_id,
                )
                ew = EvasionWitness(
                    witness_id=f"EVW-{len(witnesses) + 1:03d}",
                    evasion_kind="CLAUSE_RELOCATION",
                    breach_key=bk,
                    remediated_doc_id=bs.doc_id,
                    remediated_clause_id=bs.clause_id,
                    evading_doc_id=es.doc_id,
                    evading_clause_id=es.clause_id,
                    precedence_path=[st.doc_id for st in steps]
                    or [es.doc_id, bs.doc_id],
                    minimal_unsat_core_doc_ids=sorted({bs.doc_id, es.doc_id}),
                    statutory_node_ids=list(ebr.statutory_node_ids),
                    source_span_ids=list(ebr.source_span_ids),
                    explanation=f"Breach {bk} removed from {bs.doc_id}/{bs.clause_id} but relocated to {es.doc_id}/{es.clause_id}.",
                )
                witnesses.append(ew)
                w_by_dc[(bs.doc_id, bs.clause_id)] = ew
                w_by_dc[(es.doc_id, es.clause_id)] = ew

    for doc_id, eff in inc_v.dag.effective_terms.items():
        if not eff.amended_by_doc_ids or doc_id not in inc_v.dag.docs_by_id:
            continue
        raw_d = inc_v.dag.docs_by_id[doc_id]
        beff = base_v.dag.effective_terms.get(doc_id) if base_v.dag else None
        same_b = bool(
            beff
            and set(beff.amended_by_doc_ids) == set(eff.amended_by_doc_ids)
            and beff.notice_hours == eff.notice_hours
        )
        if (
            same_b
            or raw_d.notice_hours is None
            or eff.notice_hours is None
            or eff.notice_hours <= raw_d.notice_hours
        ):
            continue
        amid = eff.amended_by_doc_ids[0]
        if (doc_id, "SEC-1") in w_by_dc or any(
            e.evading_doc_id == amid and e.remediated_doc_id == doc_id
            for e in witnesses
        ):
            continue
        ew = EvasionWitness(
            witness_id=f"EVW-{len(witnesses) + 1:03d}",
            evasion_kind="SIDE_LETTER_OVERRIDE",
            breach_key="SLA:INCIDENT_NOTICE_MAX_HOURS",
            remediated_doc_id=doc_id,
            remediated_clause_id="SEC-1",
            evading_doc_id=amid,
            evading_clause_id="SEC-1",
            precedence_path=[amid, doc_id],
            minimal_unsat_core_doc_ids=sorted({doc_id, amid}),
            explanation=f"{amid} overrides {doc_id} notice window from {raw_d.notice_hours:g}h to {eff.notice_hours:g}h.",
        )
        witnesses.append(ew)
        w_by_dc.setdefault((doc_id, "SEC-1"), ew)
        w_by_dc.setdefault((amid, "SEC-1"), ew)

    base_cf = {
        (c.conflict_type, c.source_doc_id, c.target_doc_id)
        for c in (base_v.coherence_report.conflicts if base_v.coherence_report else [])
    }
    for cf in inc_v.coherence_report.conflicts if inc_v.coherence_report else []:
        if (cf.conflict_type, cf.source_doc_id, cf.target_doc_id) in base_cf:
            continue
        mus = list(
            cf.witness.minimal_unsat_core_doc_ids
            if cf.witness
            else [cf.source_doc_id, cf.target_doc_id]
        )
        ew = EvasionWitness(
            witness_id=f"EVW-{len(witnesses) + 1:03d}",
            evasion_kind=_CF_TO_EVASION[cf.conflict_type],
            breach_key=cf.conflict_type,
            remediated_doc_id=cf.target_doc_id,
            remediated_clause_id=cf.target_clause_ref or "SEC-1.0",
            evading_doc_id=cf.source_doc_id,
            evading_clause_id=cf.source_clause_ref or "SEC-1.0",
            precedence_path=list(cf.document_chain),
            minimal_unsat_core_doc_ids=mus,
            statutory_node_ids=list(cf.statutory_node_ids),
            source_span_ids=list(cf.source_span_ids),
            explanation=cf.description,
        )
        witnesses.append(ew)
        w_by_dc.setdefault((cf.source_doc_id, cf.source_clause_ref or "SEC-1.0"), ew)
    return witnesses, w_by_dc
