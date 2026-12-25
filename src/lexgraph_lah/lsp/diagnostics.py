"""Checks a contract as it is typed: LSP Diagnostics, Symbols and MYR exposure."""

from __future__ import annotations

import re
from datetime import date
from decimal import Decimal
from typing import Any

from lexgraph_lah.compliance.clause_scan import scan_clauses
from lexgraph_lah.compliance.sectors import laws_to_check
from lexgraph_lah.core.clock import today
from lexgraph_lah.exposure.models import (
    ExposureCalculationRequest,
    QuantitativeExposureReport,
)
from lexgraph_lah.exposure.solver import solve_quantitative_exposure
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.text_canonicalizer import in_language_of
from lexgraph_lah.lsp.outline import extract_symbols
from lexgraph_lah.lsp.protocol import char_span_to_lsp_range
from lexgraph_lah.middleware.pii_scrubber import scrub_malaysian_pii
from lexgraph_lah.schemas.domain import RiskSeverity, TerritorialScope

_ERROR, _WARNING, _HINT = 1, 2, 3
_SEVERITY = {
    RiskSeverity.CRITICAL: _ERROR,
    RiskSeverity.HIGH: _ERROR,
    RiskSeverity.MEDIUM: _WARNING,
}
_PREVALENCE = (
    "Act 388 s. 63: Authoritative BM text prevails over English translation where "
    "enacted in BM."
)
_CAP_SENTENCE_RE = re.compile(
    r"[^.;\n]*\b(?:cap(?:ped)?|limited\s+to|shall\s+not\s+exceed|maximum\s+liability"
    r"|aggregate\s+liability|tidak\s+(?:boleh\s+)?melebihi|had\s+liabiliti|dihadkan)\b"
    r"(?:[^.;\n]|\.(?=\d))*",
    re.IGNORECASE,
)
_CAP_WORDING = (
    "Aggregate liability shall be capped at RM 2,000,000; carve-out: nothing shall limit "
    "regulatory fines, data breach, or banking secrecy indemnities. | BM: Had liabiliti "
    "adalah RM 2,000,000; pengecualian: dikecualikan dan tidak terhad bagi denda berkanun, "
    "pelanggaran data, serta kerahsiaan perbankan."
)


def _spans(node_ids: list[str]) -> list[str]:
    """The source passages of these provisions in the legal corpus."""
    nodes = get_default_temporal_store().nodes
    return [
        s.span_id for n in node_ids if (node := nodes.get(n)) for s in node.source_spans
    ]


def analyze_document(
    uri: str,
    text: str,
    *,
    as_of_date: date | None = None,
    regimes: list[str] | None = None,
    territorial_scope: TerritorialScope = TerritorialScope.ALL_MALAYSIA,
    tcv_myr: Decimal = Decimal("500000.00"),
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], QuantitativeExposureReport]:
    """Finds the problems in a contract text, its outline and its exposure in MYR.

    Without `regimes`, a contract is checked against all laws that fit what it says.
    """
    eff_date = as_of_date or today()
    exposure = solve_quantitative_exposure(
        ExposureCalculationRequest(
            document_id=uri,
            raw_text=text,
            as_of_date=eff_date,
            territorial_scope=territorial_scope,
            regimes=laws_to_check(text, regimes),
            total_contract_value_myr=tcv_myr,
        )
    )
    diags: list[dict[str, Any]] = []

    def _add(
        span: tuple[int, int],
        *,
        code: str,
        severity: int,
        message: str,
        regime: str,
        node_ids: list[str],
        wording: str,
        edits: list[tuple[int, int, str]],
    ) -> None:
        data: dict[str, Any] = {
            "regime": regime,
            "statute_ids": node_ids,
            "span_ids": _spans(node_ids),
            "replacement_en_bm": wording,
            "exposure_gap_myr": str(exposure.unhedged_exposure_gap_myr),
            "prevalence_note": _PREVALENCE,
        }
        if edits:
            data["fix"] = [
                {
                    "range": char_span_to_lsp_range(text, start, end),
                    "newText": new_text,
                }
                for start, end, new_text in edits
            ]
        diags.append(
            {
                "range": char_span_to_lsp_range(text, *span),
                "severity": severity,
                "code": code,
                "source": "lexgraph-lah",
                "message": message,
                "data": data,
            }
        )

    for found in scan_clauses(
        text, regimes=regimes, as_of=eff_date, scope=territorial_scope
    ):
        law = get_default_temporal_store().nodes[found.node_ids[0]].regime_code
        _add(
            (found.start, found.end),
            code=f"LEX-{found.code}",
            severity=_SEVERITY.get(found.severity, _HINT),
            message=found.message,
            regime=law,
            node_ids=found.node_ids,
            wording=found.wording,
            edits=found.edits,
        )

    # Having no cap at all is not a cap that fails to hold.
    broken_caps = [
        w
        for w in exposure.cap_illusion_witnesses
        if w.illusion_type != "UNCAPPED_CONTRACTUAL_EXPOSURE"
    ]
    if broken_caps and (cap := _CAP_SENTENCE_RE.search(text)):
        w = broken_caps[0]
        _add(
            cap.span(),
            code="LEX-CAP-ILLUSION",
            severity=_WARNING,
            message=scrub_malaysian_pii(
                f"Cap Illusion ({w.illusion_type}): {w.proof_summary_en}"
            ).masked_text,
            regime=w.regime_code,
            node_ids=[],
            wording=_CAP_WORDING,
            edits=[(*cap.span(), in_language_of(cap[0], _CAP_WORDING))],
        )

    return diags, extract_symbols(text), exposure
