"""Zero-token deterministic evaluator for Companies Act 2016 [Act 777] Div. 8A."""

from __future__ import annotations

from datetime import date
from typing import TYPE_CHECKING, Any

from lexgraph_lah.compliance.bo_metrics import (
    compute_ebos_deadline_s54,
    extract_bo_metrics,
    span_ids_for_nodes,
)
from lexgraph_lah.schemas.domain import ClauseAudit, ContractASTGraph, RiskSeverity

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore


def _finding(
    store: TemporalGraphStore,
    cid: str,
    cat: str,
    quote: str,
    sev: RiskSeverity,
    rat: str,
    red: str,
    v_ids: list[str],
    mod: str,
    hr: dict[str, Any] | None = None,
) -> ClauseAudit:
    return ClauseAudit(
        clause_id=cid,
        category=cat,
        exact_quote=quote,
        severity=sev,
        rationale=rat,
        recommended_redline=red,
        violated_statute_ids=v_ids,
        source_span_ids=span_ids_for_nodes(store, v_ids),
        deontic_modality=mod,  # type: ignore[arg-type]
        concession_headroom=hr,
    )


def evaluate_bo_clauses(
    *,
    ast_graph: ContractASTGraph,
    as_of_date: date,
    regimes: set[str],
    store: TemporalGraphStore,
    doc_role: str | None = None,
) -> list[ClauseAudit]:
    """Evaluates `ContractASTGraph` against Act 777 Div. 8A (Act A1701) at 0 tokens."""
    if "ACT_777_BO" not in regimes or as_of_date < date(2024, 4, 1):
        return []
    findings: list[ClauseAudit] = []
    fired: set[str] = set()
    has_warr = any(
        c.extracted_metrics.get("bo_disclosure_warranty_present")
        for c in ast_graph.clauses
    )
    has_ctx = doc_role == "CORPORATE_GUARANTEE" or any(
        bool(c.extracted_metrics.get("bo_relevant_instrument"))
        or (
            isinstance(
                (p := c.extracted_metrics.get("bo_shareholding_max_pct")), (int, float)
            )
            and float(p) >= 20.0
        )
        for c in ast_graph.clauses
    )

    for c in ast_graph.clauses:
        m = c.extracted_metrics
        if m.get("bo_nominee_shield") and "BO-60A-NOMINEE" not in fired:
            v_ids = ["ACT-777-SEC-60A-V1"] + (
                ["SSM-BO-GUIDELINES-2025-V1"] if as_of_date >= date(2025, 1, 10) else []
            )
            findings.append(
                _finding(
                    store,
                    c.clause_id,
                    "Act 777 s. 60A Beneficial Owner Nominee Shield Prohibition",
                    c.text,
                    RiskSeverity.CRITICAL,
                    "Corporate nominee arrangement obscures >=20% ultimate natural-person beneficial owner under Act 777 s. 60A.",
                    "Each party shall disclose every natural person owning or controlling >= 20% shares or voting rights under Act 777 s. 60A; corporate nominee shields are prohibited.",
                    v_ids,
                    "PROHIBITION",
                )
            )
            fired.add("BO-60A-NOMINEE")

        ebos_d = m.get("ebos_lodgement_max_days")
        if (
            isinstance(ebos_d, (int, float))
            and float(ebos_d) > 14.0
            and "BO-60B-EBOS" not in fired
        ):
            v_ids = (
                ["ACT-777-SEC-60B-1-V1"]
                + (
                    ["SSM-PD-7-2021-REV2026-V1"]
                    if as_of_date >= date(2026, 8, 5)
                    else []
                )
                + ["ACT-388-SEC-54-V1"]
            )
            hr = round(14.0 - float(ebos_d), 2)
            hr_d = {
                "metric_key": "ebos_lodgement_max_days",
                "current": float(ebos_d),
                "floor": 14.0,
                "headroom": hr,
                "unit": "days",
                "label": f"e-BOS {hr:+g}d vs 14d floor",
            }
            findings.append(
                _finding(
                    store,
                    c.clause_id,
                    "Act 777 s. 60B SSM e-BOS 14-Day Lodgement Breach",
                    c.text,
                    RiskSeverity.HIGH,
                    f"Permits {float(ebos_d):g}-day SSM e-BOS lodgement exceeding mandatory 14-day s. 60B ceiling (Act 388 s. 54 rollover).",
                    "BO register updates and SSM e-BOS lodgements shall complete within 14 days (Act 777 s. 60B & PD 7/2021) subject to Act 388 s. 54 rollover.",
                    v_ids,
                    "OBLIGATION",
                    hr_d,
                )
            )
            fired.add("BO-60B-EBOS")

        ret_y = m.get("bo_retention_min_years")
        if (
            isinstance(ret_y, (int, float))
            and float(ret_y) < 7.0
            and "BO-60B-RET" not in fired
        ):
            hr = round(float(ret_y) - 7.0, 2)
            hr_d = {
                "metric_key": "bo_retention_min_years",
                "current": float(ret_y),
                "floor": 7.0,
                "headroom": hr,
                "unit": "years",
                "label": f"BO Ret {hr:+g}y vs 7y floor",
            }
            findings.append(
                _finding(
                    store,
                    c.clause_id,
                    "Act 777 s. 60B(5)-(6) 7-Year BO Retention Floor Breach",
                    c.text,
                    RiskSeverity.HIGH,
                    f"Caps post-cessation BO retention at {float(ret_y):g} years below 7-year statutory floor (RM20,000 + RM500/day).",
                    "Beneficial owner records shall be retained for at least 7 years post-cessation (Act 777 s. 60B(5)).",
                    ["ACT-777-SEC-60B-5-V1"],
                    "OBLIGATION",
                    hr_d,
                )
            )
            fired.add("BO-60B-RET")

        if (
            m.get("bo_disclosure_excluded")
            or m.get("bo_unilateral_exemption_claim")
            or (has_ctx and not has_warr and c == ast_graph.clauses[0])
        ) and "BO-60CD-WARR" not in fired:
            v_ids = ["ACT-777-SEC-60C-V1", "ACT-777-SEC-60D-V1"] + (
                ["ACT-777-SEC-60E-V1"] if m.get("bo_unilateral_exemption_claim") else []
            )
            findings.append(
                _finding(
                    store,
                    c.clause_id,
                    "Act 777 ss. 60C-60E Missing Beneficial Ownership Disclosure Covenant",
                    c.text,
                    RiskSeverity.HIGH,
                    "Omits or disclaims s. 60C bilateral notice & s. 60D 14-day self-notification warranties (RM50,000 ceiling; s. 60E requires Ministerial order).",
                    "Counterparty warrants compliance with Act 777 ss. 60C-60D bilateral disclosure notices and 14-day BO change notifications.",
                    v_ids,
                    "OBLIGATION",
                )
            )
            fired.add("BO-60CD-WARR")
    return findings


__all__ = ["compute_ebos_deadline_s54", "evaluate_bo_clauses", "extract_bo_metrics"]
