"""Deterministic Sign-Off Authority Gate Resolver."""

from __future__ import annotations

import re
from typing import Any

from lexgraph_lah.deal_room.concession_margins import (
    compute_clause_concession_headroom,
    compute_concession_margins,
)
from lexgraph_lah.deal_room.round_diff_models import (
    ClauseRoundDelta,
    ConcessionMargin,
    EvasionWitness,
    SignOffAuthority,
    SignOffAuthorityRequirement,
    SignOffMatrix,
)
from lexgraph_lah.schemas.domain import ClauseAudit, DealRoomConflict

_AUTHORITY_ORDER: tuple[SignOffAuthority, ...] = (
    "HARD_BLOCK_STATUTORY_FLOOR",
    "DPO_ACT_709",
    "CISO_ACT_854",
    "BNM_RMIT_RISK",
    "COMPANY_SECRETARY_ACT_777",
    "GENERAL_COUNSEL_PLAYBOOK_EXCEPTION",
    "AUTO_APPROVE",
)
_VOL_MODS = frozenset({"PRE_COMMENCEMENT_ADVISORY", "VOLUNTARY_GUIDELINE"})
_HARD_CLS = frozenset(
    {"DIRECT_DEONTIC_REGRESSION", "CROSS_DOCUMENT_EVASION", "STALLED_UNRESOLVED"}
)
_AUTH_SPECS: tuple[tuple[str, SignOffAuthority], ...] = (
    (r"\b(?:ACT[\s_-]*709|AKTA[\s_-]*709|PDPA|DPA)\b", "DPO_ACT_709"),
    (
        r"\b(?:ACT[\s_-]*854|AKTA[\s_-]*854|NACSA|CYBER-2026|CYBERCRIMES)\b",
        "CISO_ACT_854",
    ),
    (r"\b(?:BNM|RMIT|ACT[\s_-]*758|AKTA[\s_-]*758|BYOK)\b", "BNM_RMIT_RISK"),
    (r"\b(?:ACT[\s_-]*777|AKTA[\s_-]*777|EBOS|NOMINEE)\b", "COMPANY_SECRETARY_ACT_777"),
    (
        r"\b(?:ACT|AKTA)[\s_-]*(?:694|712|599|877|378|53|872|882)\b",
        "GENERAL_COUNSEL_PLAYBOOK_EXCEPTION",
    ),
)
_AUTH_PATTERNS = tuple((re.compile(p), auth) for p, auth in _AUTH_SPECS)


class SignOffMatrixResolver:
    """Deterministic sign-off authority resolver separating statutory floors from advisories."""

    def resolve(
        self,
        *,
        deltas: list[ClauseRoundDelta],
        evasion_witnesses: list[EvasionWitness],
        advisories: list[ClauseAudit],
        concession_margins: list[ConcessionMargin],
        incoming_conflicts: list[DealRoomConflict],
    ) -> SignOffMatrix:
        reasons: dict[SignOffAuthority, list[str]] = {}
        nodes: dict[SignOffAuthority, set[str]] = {}

        def _add(
            auth: SignOffAuthority, msg: str, nids: list[str] | None = None
        ) -> None:
            reasons.setdefault(auth, []).append(msg)
            nodes.setdefault(auth, set()).update(nids or [])

        for d in deltas:
            blob = " ".join(d.breach_keys + d.statutory_node_ids + [d.summary]).upper()
            mandatory = d.deontic_modality not in _VOL_MODS
            if d.classification in _HARD_CLS and mandatory:
                _add(
                    "HARD_BLOCK_STATUTORY_FLOOR",
                    f"{d.doc_id}/{d.clause_id}: {d.classification}",
                    d.statutory_node_ids,
                )
            if d.classification == "PLAYBOOK_CONCESSION_WITHIN_FLOOR":
                _add(
                    "GENERAL_COUNSEL_PLAYBOOK_EXCEPTION",
                    f"{d.doc_id}/{d.clause_id}: concession within floor",
                    d.statutory_node_ids,
                )
            if mandatory and d.classification != "CONVERGED_COMPLIANT":
                for pat, auth in _AUTH_PATTERNS:
                    if pat.search(blob):
                        _add(auth, d.summary, d.statutory_node_ids)

        for ew in evasion_witnesses:
            _add(
                "HARD_BLOCK_STATUTORY_FLOOR",
                f"{ew.evasion_kind}: {ew.evading_doc_id}",
                ew.statutory_node_ids,
            )
        for cf in incoming_conflicts:
            _add(
                "HARD_BLOCK_STATUTORY_FLOOR",
                f"{cf.conflict_type}: {cf.source_doc_id}->{cf.target_doc_id}",
                cf.statutory_node_ids,
            )
            cb = " ".join(cf.statutory_node_ids + [cf.description]).upper()
            if "709" in cb or "PDPA" in cb or "DEFINED_TERM" in cf.conflict_type:
                _add("DPO_ACT_709", cf.description, cf.statutory_node_ids)
            if re.search(r"\b(?:BNM|RMIT)\b", cb):
                _add("BNM_RMIT_RISK", cf.description, cf.statutory_node_ids)
        for m in concession_margins:
            if m.status == "BREACHED_FLOOR":
                _add(
                    "HARD_BLOCK_STATUTORY_FLOOR",
                    f"{m.metric_key} breached floor ({m.current_value} vs {m.statutory_floor})",
                )
            elif (
                m.regime_id == "ACT_709"
                and m.metric_key == "incident_notice_max_hours"
                and m.headroom_pct <= 25.0
            ):
                _add(
                    "DPO_ACT_709",
                    f"Tight PDPA notice margin ({m.concession_headroom:+g}h)",
                )
            elif m.regime_id == "BNM_RMIT" and m.concession_headroom <= 0.25:
                _add(
                    "BNM_RMIT_RISK",
                    f"Tight BNM RMiT margin ({m.concession_headroom:+g}{m.unit})",
                )
            elif (
                m.regime_id == "ACT_777_BO"
                and m.metric_key == "ebos_lodgement_max_days"
                and m.concession_headroom <= 3.0
            ):
                _add(
                    "COMPANY_SECRETARY_ACT_777",
                    f"Tight SSM e-BOS margin ({m.concession_headroom:+g}d)",
                )
        for adv in advisories:
            _add(
                "GENERAL_COUNSEL_PLAYBOOK_EXCEPTION",
                f"Advisory ({adv.deontic_modality}): {adv.category}",
                adv.violated_statute_ids,
            )

        ordered = [a for a in _AUTHORITY_ORDER if a in reasons]
        if not ordered:
            req0 = SignOffAuthorityRequirement(
                authority="AUTO_APPROVE",
                status="APPROVED",
                reasons=["Zero breaches, regressions, or evasions."],
            )
            return SignOffMatrix(
                required_authorities=["AUTO_APPROVE"],
                requirements=[req0],
                is_hard_blocked=False,
                can_execute=True,
                auto_approved=True,
                summary_en="AUTO_APPROVE: Packet satisfies all Malaysian statutory floors.",
                summary_bm="LULUS AUTOMATIK: Paket memenuhi had berkanun Malaysia.",
            )

        reqs = [
            SignOffAuthorityRequirement(
                authority=a,
                status="BLOCKED" if a == "HARD_BLOCK_STATUTORY_FLOOR" else "REQUIRED",
                reasons=reasons[a],
                statutory_node_ids=sorted(nodes.get(a, set())),
            )
            for a in ordered
        ]
        blk = "HARD_BLOCK_STATUTORY_FLOOR" in ordered
        auth_s = ", ".join(ordered)
        en = (
            "EXECUTION BLOCKED: Mandatory floor breached. " if blk else "CONDITIONAL: "
        ) + f"Sign-offs: {auth_s}."
        bm = (
            "PELAKSANAAN DISEKAT: Had mandatori dilanggar. " if blk else "BERSYARAT: "
        ) + f"Kelulusan: {auth_s}."
        return SignOffMatrix(
            required_authorities=ordered,
            requirements=reqs,
            is_hard_blocked=blk,
            can_execute=not blk,
            auto_approved=False,
            summary_en=en,
            summary_bm=bm,
        )


def resolve_signoff_matrix(**kwargs: Any) -> SignOffMatrix:
    return SignOffMatrixResolver().resolve(**kwargs)


__all__ = [
    "SignOffMatrixResolver",
    "compute_clause_concession_headroom",
    "compute_concession_margins",
    "resolve_signoff_matrix",
]
