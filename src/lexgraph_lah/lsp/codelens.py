"""LSP 3.17 textDocument/codeLens provider for Malaysian contracts."""

from __future__ import annotations

import re
from typing import Any

from lexgraph_lah.exposure.models import QuantitativeExposureReport
from lexgraph_lah.lsp.protocol import char_span_to_lsp_range
from lexgraph_lah.schemas.domain import TerritorialScope

_CLAUSE_RE = re.compile(
    r"^(?:(?:Clause|Section|Klausa|Seksyen)\s+\d+(?:\.\d+)*|Schedule\s+[A-Za-z0-9]+|Jadual\s+[A-Za-z0-9]+)[^\n]*",
    re.MULTILINE | re.IGNORECASE,
)


def parse_lsp_scope(raw: Any) -> TerritorialScope:
    val = str(raw or "").strip().lower()
    for sc in TerritorialScope:
        if val in {sc.value.lower(), sc.name.lower()}:
            return sc
    return TerritorialScope.ALL_MALAYSIA


def build_code_lenses(
    uri: str,
    text: str,
    diagnostics: list[dict[str, Any]],
    exposure: QuantitativeExposureReport,
) -> list[dict[str, Any]]:
    """Builds document-top and per-clause summary CodeLens items ($0.00 USD)."""
    _ = uri
    stamp = exposure.stamp_duty_assessment
    breaches = sum(1 for d in diagnostics if int(d.get("severity", 4)) <= 2)
    strictest = (
        "45m"
        if any("BNM" in r.regime_code for r in exposure.regime_penalties)
        else (
            "6h"
            if any(r.regime_code == "ACT_854" for r in exposure.regime_penalties)
            else "72h"
        )
    )
    top_title = (
        f"Act 378 Stamp Duty: RM {stamp.total_payable_myr} | "
        f"Statutory Ceiling: RM {exposure.statutory_fine_ceiling_myr} | "
        f"Strictest SLA: {strictest} | Breaches: {breaches}"
    )
    lenses: list[dict[str, Any]] = [
        {
            "range": {
                "start": {"line": 0, "character": 0},
                "end": {"line": 0, "character": 0},
            },
            "command": {"title": top_title, "command": ""},
        }
    ]
    for m in _CLAUSE_RE.finditer(text):
        rng = char_span_to_lsp_range(text, m.start(), m.end())
        ln = int(rng["start"]["line"])
        if ln == 0:
            continue
        local = [
            d
            for d in diagnostics
            if int(d["range"]["start"]["line"]) <= ln <= int(d["range"]["end"]["line"])
        ]
        label = (
            f"lexgraph-lah: {len(local)} finding(s)"
            if local
            else "lexgraph-lah: compliant"
        )
        lenses.append({"range": rng, "command": {"title": label, "command": ""}})
    return lenses
