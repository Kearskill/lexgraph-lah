"""Clause-level delta classifier for Multi-Round Deal-Room Diff."""

from __future__ import annotations

from typing import Any

from lexgraph_lah.deal_room.round_diff_analysis import ClauseBreach
from lexgraph_lah.deal_room.round_diff_delta_helpers import (
    mk_delta,
    within_floor_concession,
)
from lexgraph_lah.deal_room.round_diff_evasion import align_round_snapshots
from lexgraph_lah.deal_room.round_diff_models import (
    ClauseRoundDelta,
    EvasionWitness,
    PersistedClauseSnapshot,
    RoundDeltaClassification,
)
from lexgraph_lah.deal_room.round_diff_snapshots import RoundPacketView
from lexgraph_lah.schemas.domain import RiskSeverity, TerritorialScope


def _pair_delta(
    did: str,
    bs: PersistedClauseSnapshot,
    inc_s: PersistedClauseSnapshot,
    bb: dict[str, ClauseBreach],
    ib: dict[str, ClauseBreach],
    ew: EvasionWitness | None,
    pb: Any,
    tid: str,
    regs: list[str],
    sc: TerritorialScope,
) -> ClauseRoundDelta | None:
    same = bs.ast_fingerprint == inc_s.ast_fingerprint
    if same and not ib:
        return None
    if ew is not None:
        bks = sorted(set(bb) | set(ib) | {ew.breach_key})
        return mk_delta(
            did,
            "CROSS_DOCUMENT_EVASION",
            RiskSeverity.CRITICAL,
            inc_s,
            ew.explanation,
            bs,
            inc_s,
            bks,
            list(ew.statutory_node_ids),
            wid=ew.witness_id,
        )
    if same and ib:
        br0 = next(iter(ib.values()))
        return mk_delta(
            did,
            "STALLED_UNRESOLVED",
            br0.severity,
            inc_s,
            f"Unresolved: {br0.rationale}",
            bs,
            inc_s,
            sorted(ib),
            list(br0.statutory_node_ids),
            br0.modality,
            en=br0.redline_en,
            bm=br0.redline_bm,
        )
    if bb and not ib:
        br0 = next(iter(bb.values()))
        return mk_delta(
            did,
            "CONVERGED_COMPLIANT",
            RiskSeverity.LOW,
            inc_s,
            f"Remediated {', '.join(sorted(bb))}.",
            bs,
            inc_s,
            sorted(bb),
            list(br0.statutory_node_ids),
        )
    if ib:
        br0 = next(iter(ib.values()))
        cls: RoundDeltaClassification = (
            "DIRECT_DEONTIC_REGRESSION"
            if (set(ib) - set(bb) or not same)
            else "STALLED_UNRESOLVED"
        )
        return mk_delta(
            did,
            cls,
            br0.severity,
            inc_s,
            br0.rationale,
            bs,
            inc_s,
            sorted(ib),
            list(br0.statutory_node_ids),
            br0.modality,
            en=br0.redline_en,
            bm=br0.redline_bm,
        )
    if (conc := within_floor_concession(bs, inc_s, pb, tid, regs, sc)) is not None:
        return mk_delta(
            did,
            "PLAYBOOK_CONCESSION_WITHIN_FLOOR",
            RiskSeverity.MEDIUM,
            inc_s,
            "Fallback concession within statutory floor.",
            bs,
            inc_s,
            hr=conc,
        )
    return None


def build_clause_deltas(
    base_v: RoundPacketView,
    inc_v: RoundPacketView,
    b_breach: dict[tuple[str, str], dict[str, ClauseBreach]],
    i_breach: dict[tuple[str, str], dict[str, ClauseBreach]],
    w_by_dc: dict[tuple[str, str], EvasionWitness],
    *,
    playbook: Any,
    tenant_id: str,
    regimes: list[str],
    territory: TerritorialScope,
) -> list[ClauseRoundDelta]:
    """Classifies aligned clause pairs across rounds into convergence/evasion deltas."""
    deltas: list[ClauseRoundDelta] = []
    for idx, (bs, inc_s) in enumerate(align_round_snapshots(base_v, inc_v), start=1):
        did = f"RDLT-{idx:03d}"
        if bs is not None and inc_s is not None:
            ew = w_by_dc.get((inc_s.doc_id, inc_s.clause_id)) or w_by_dc.get(
                (bs.doc_id, bs.clause_id)
            )
            item = _pair_delta(
                did,
                bs,
                inc_s,
                b_breach.get((bs.doc_id, bs.clause_id), {}),
                i_breach.get((inc_s.doc_id, inc_s.clause_id), {}),
                ew,
                playbook,
                tenant_id,
                regimes,
                territory,
            )
            if item is not None:
                deltas.append(item)
        elif inc_s is not None:
            ib = i_breach.get((inc_s.doc_id, inc_s.clause_id), {})
            ew_i = w_by_dc.get((inc_s.doc_id, inc_s.clause_id))
            if ew_i is not None or ib:
                br0: ClauseBreach | None = next(iter(ib.values())) if ib else None
                cls2: RoundDeltaClassification = (
                    "CROSS_DOCUMENT_EVASION" if ew_i else "DIRECT_DEONTIC_REGRESSION"
                )
                nids = (
                    list(br0.statutory_node_ids)
                    if br0
                    else (list(ew_i.statutory_node_ids) if ew_i else [])
                )
                bks = sorted(ib) or ([ew_i.breach_key] if ew_i else [])
                deltas.append(
                    mk_delta(
                        did,
                        cls2,
                        br0.severity if br0 else RiskSeverity.CRITICAL,
                        inc_s,
                        ew_i.explanation if ew_i else (br0.rationale if br0 else ""),
                        None,
                        inc_s,
                        bks,
                        nids,
                        br0.modality if br0 else "OBLIGATION",
                        wid=ew_i.witness_id if ew_i else None,
                        en=br0.redline_en if br0 else "",
                        bm=br0.redline_bm if br0 else "",
                    )
                )
        elif (
            bs is not None
            and (ew_d := w_by_dc.get((bs.doc_id, bs.clause_id))) is not None
        ):
            deltas.append(
                mk_delta(
                    did,
                    "CROSS_DOCUMENT_EVASION",
                    RiskSeverity.CRITICAL,
                    bs,
                    ew_d.explanation,
                    bs,
                    None,
                    [ew_d.breach_key],
                    list(ew_d.statutory_node_ids),
                    wid=ew_d.witness_id,
                )
            )
    return deltas
