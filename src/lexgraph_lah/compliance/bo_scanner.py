"""Zero-token deterministic evaluator for Companies Act 2016 [Act 777] Div. 8A."""

from __future__ import annotations

from datetime import date
from typing import TYPE_CHECKING, Any

from lexgraph_lah.compliance.bo_metrics import (
    compute_ebos_deadline_s54,
    extract_bo_metrics,
    span_ids_for_nodes,
)
from lexgraph_lah.compliance.clause_edits import addition, edits_where
from lexgraph_lah.schemas.domain import ClauseAudit, ContractASTGraph, RiskSeverity

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore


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

    def _emit(
        key: str,
        c: Any,
        cat: str,
        sev: RiskSeverity,
        rat: str,
        red: str,
        v_ids: list[str],
        mod: str,
        hr: dict[str, Any] | None = None,
        *,
        metric: str = "",
    ) -> None:
        if key in fired:
            return
        fired.add(key)
        findings.append(
            ClauseAudit(
                clause_id=c.clause_id,
                category=cat,
                exact_quote=c.text,
                severity=sev,
                rationale=rat,
                recommended_redline=red,
                edits=edits_where(
                    c.text, lambda s: metric in extract_bo_metrics(s), red, cat
                )
                if metric
                else [addition(c.text, red, cat)],
                violated_statute_ids=v_ids,
                source_span_ids=span_ids_for_nodes(store, v_ids),
                deontic_modality=mod,  # type: ignore[arg-type]
                concession_headroom=hr,
            )
        )

    for c in ast_graph.clauses:
        m = c.extracted_metrics
        if m.get("bo_nominee_shield"):
            _emit(
                "BO-60A-NOMINEE",
                c,
                "Act 777 s. 60A Beneficial Owner Nominee Shield Prohibition",
                RiskSeverity.CRITICAL,
                "Corporate nominee arrangement obscures >=20% ultimate natural-person beneficial owner under Act 777 s. 60A.",
                "Each party shall disclose every natural person owning or controlling >= 20% shares or voting rights under Act 777 s. 60A; corporate nominee shields are prohibited.",
                ["ACT-777-SEC-60A-V1"]
                + (
                    ["SSM-BO-GUIDELINES-2025-V1"]
                    if as_of_date >= date(2025, 1, 10)
                    else []
                ),
                "PROHIBITION",
                metric="bo_nominee_shield",
            )
        ebos_d = m.get("ebos_lodgement_max_days")
        if isinstance(ebos_d, (int, float)) and float(ebos_d) > 14.0:
            hr = round(14.0 - float(ebos_d), 2)
            _emit(
                "BO-60B-EBOS",
                c,
                "Act 777 s. 60B SSM e-BOS 14-Day Lodgement Breach",
                RiskSeverity.HIGH,
                f"Permits {float(ebos_d):g}-day SSM e-BOS lodgement exceeding mandatory 14-day s. 60B ceiling (Act 388 s. 54 rollover).",
                "BO register updates and SSM e-BOS lodgements shall complete within 14 days (Act 777 s. 60B & PD 7/2021) subject to Act 388 s. 54 rollover.",
                ["ACT-777-SEC-60B-1-V1"]
                + (
                    ["SSM-PD-7-2021-REV2026-V1"]
                    if as_of_date >= date(2026, 8, 5)
                    else []
                )
                + ["ACT-388-SEC-54-V1"],
                "OBLIGATION",
                {
                    "metric_key": "ebos_lodgement_max_days",
                    "current": float(ebos_d),
                    "floor": 14.0,
                    "headroom": hr,
                    "unit": "days",
                    "label": f"e-BOS {hr:+g}d vs 14d floor",
                },
                metric="ebos_lodgement_max_days",
            )
        ret_y = m.get("bo_retention_min_years")
        if isinstance(ret_y, (int, float)) and float(ret_y) < 7.0:
            hr = round(float(ret_y) - 7.0, 2)
            _emit(
                "BO-60B-RET",
                c,
                "Act 777 s. 60B(5)-(6) 7-Year BO Retention Floor Breach",
                RiskSeverity.HIGH,
                f"Caps post-cessation BO retention at {float(ret_y):g} years below 7-year statutory floor (RM20,000 + RM500/day).",
                "Beneficial owner records shall be retained for at least 7 years post-cessation (Act 777 s. 60B(5)).",
                ["ACT-777-SEC-60B-5-V1"],
                "OBLIGATION",
                {
                    "metric_key": "bo_retention_min_years",
                    "current": float(ret_y),
                    "floor": 7.0,
                    "headroom": hr,
                    "unit": "years",
                    "label": f"BO Ret {hr:+g}y vs 7y floor",
                },
                metric="bo_retention_min_years",
            )
        if (
            m.get("bo_disclosure_excluded")
            or m.get("bo_unilateral_exemption_claim")
            or (has_ctx and not has_warr and c == ast_graph.clauses[0])
        ):
            _emit(
                "BO-60CD-WARR",
                c,
                "Act 777 ss. 60C-60E Missing Beneficial Ownership Disclosure Covenant",
                RiskSeverity.HIGH,
                "Omits or disclaims s. 60C bilateral notice & s. 60D 14-day self-notification warranties (RM50,000 ceiling; s. 60E requires Ministerial order).",
                "Counterparty warrants compliance with Act 777 ss. 60C-60D bilateral disclosure notices and 14-day BO change notifications.",
                ["ACT-777-SEC-60C-V1", "ACT-777-SEC-60D-V1"]
                + (
                    ["ACT-777-SEC-60E-V1"]
                    if m.get("bo_unilateral_exemption_claim")
                    else []
                ),
                "OBLIGATION",
                metric=next(
                    (
                        k
                        for k in (
                            "bo_disclosure_excluded",
                            "bo_unilateral_exemption_claim",
                        )
                        if m.get(k)
                    ),
                    "",
                ),
            )
    return findings


__all__ = ["compute_ebos_deadline_s54", "evaluate_bo_clauses", "extract_bo_metrics"]
