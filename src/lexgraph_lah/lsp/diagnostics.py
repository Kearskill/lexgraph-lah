"""Sub-15ms incremental contract AST, deontic, and MYR exposure LSP analyzer."""

from __future__ import annotations

import re
from datetime import date
from decimal import Decimal
from typing import Any

from lexgraph_lah.exposure.models import (
    ExposureCalculationRequest,
    QuantitativeExposureReport,
)
from lexgraph_lah.exposure.solver import solve_quantitative_exposure
from lexgraph_lah.graph.deontic_solver import ALL_SUPPORTED_REGIMES
from lexgraph_lah.lsp.protocol import char_span_to_lsp_range
from lexgraph_lah.lsp.rules import LSP_RULES, extract_symbols
from lexgraph_lah.middleware.pii_scrubber import scrub_malaysian_pii
from lexgraph_lah.schemas.domain import TerritorialScope


def analyze_document(
    uri: str,
    text: str,
    *,
    as_of_date: date | None = None,
    regimes: list[str] | None = None,
    territorial_scope: TerritorialScope = TerritorialScope.ALL_MALAYSIA,
    tcv_myr: Decimal = Decimal("500000.00"),
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], QuantitativeExposureReport]:
    """Analyzes contract text in <15ms emitting LSP Diagnostics, Symbols & MYR exposure."""
    eff_date = as_of_date or date(2026, 9, 15)
    eff_regimes = regimes or list(ALL_SUPPORTED_REGIMES)
    exposure = solve_quantitative_exposure(
        ExposureCalculationRequest(
            document_id=uri,
            raw_text=text,
            as_of_date=eff_date,
            territorial_scope=territorial_scope,
            regimes=eff_regimes,
            total_contract_value_myr=tcv_myr,
        )
    )
    diags: list[dict[str, Any]] = []
    for rule in LSP_RULES:
        for m in rule["pattern"].finditer(text):
            rng = char_span_to_lsp_range(text, m.start(), m.end())
            diags.append(
                {
                    "range": rng,
                    "severity": rule["severity"],
                    "code": rule["code"],
                    "source": "lexgraph-lah",
                    "message": scrub_malaysian_pii(rule["message"]).masked_text,
                    "data": {
                        "regime": rule["regime"],
                        "statute_ids": rule["statute_ids"],
                        "span_ids": rule["span_ids"],
                        "replacement_en_bm": rule["replacement"],
                        "exposure_gap_myr": str(exposure.unhedged_exposure_gap_myr),
                        "prevalence_note": (
                            "Act 388 s. 63: Authoritative BM text prevails over English "
                            "translation where enacted in BM."
                        ),
                    },
                }
            )

    if exposure.cap_illusion_witnesses:
        w0 = exposure.cap_illusion_witnesses[0]
        cap_m = re.search(
            r"[^.\n]*(?:cap(?:ped)?|shall\s+not\s+exceed|tidak\s+melebihi)[^.\n]*",
            text,
            re.IGNORECASE,
        )
        start_c, end_c = (
            (cap_m.start(), cap_m.end()) if cap_m else (0, min(len(text), 40))
        )
        diags.append(
            {
                "range": char_span_to_lsp_range(text, start_c, end_c),
                "severity": 2,
                "code": "LEX-CAP-ILLUSION",
                "source": "lexgraph-lah",
                "message": scrub_malaysian_pii(
                    f"Cap Illusion ({w0.illusion_type}): {w0.proof_summary_en}"
                ).masked_text,
                "data": {
                    "regime": w0.regime_code,
                    "statute_ids": [],
                    "span_ids": [],
                    "replacement_en_bm": (
                        "Aggregate liability shall be capped at RM 2,000,000; carve-out: nothing shall limit "
                        "regulatory fines, data breach, or banking secrecy indemnities. | BM: Had liabiliti "
                        "adalah RM 2,000,000; pengecualian: dikecualikan dan tidak terhad bagi denda berkanun, "
                        "pelanggaran data, serta kerahsiaan perbankan."
                    ),
                    "exposure_gap_myr": str(exposure.unhedged_exposure_gap_myr),
                    "prevalence_note": "Act 388 s. 63: Authoritative BM text prevails.",
                },
            }
        )

    return diags, extract_symbols(text), exposure
