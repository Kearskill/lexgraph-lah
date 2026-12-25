"""LSP 3.17 textDocument/codeLens provider for Malaysian contracts."""

from __future__ import annotations

from typing import Any

from lexgraph_lah.exposure.models import QuantitativeExposureReport
from lexgraph_lah.graph.deontic_solver import UnknownLawError, named_regimes
from lexgraph_lah.ingestion.clause_split import split_clauses
from lexgraph_lah.lsp.protocol import char_span_to_lsp_range
from lexgraph_lah.schemas.domain import TerritorialScope

# "No issues found" above each of 200 clauses would hide the clauses with issues.
_MANY_CLAUSES = 40


def parse_lsp_scope(raw: Any) -> TerritorialScope:
    val = str(raw or "").strip().lower()
    for sc in TerritorialScope:
        if val in {sc.value.lower(), sc.name.lower()}:
            return sc
    return TerritorialScope.ALL_MALAYSIA


def parse_lsp_laws(raw: list[Any]) -> list[str] | None:
    """The laws set in the editor, or None (all that fit) when one of them is unknown."""
    try:
        return named_regimes([str(name) for name in raw])
    except UnknownLawError:
        return None


def build_code_lenses(
    uri: str,
    text: str,
    diagnostics: list[dict[str, Any]],
    exposure: QuantitativeExposureReport,
    *,
    notice_limit_hours: float | None = None,
) -> list[dict[str, Any]]:
    """Builds a summary for the whole document and one for each clause ($0.00 USD).

    In a long contract only the clauses with findings get one.

    `notice_limit_hours` is the strictest legal limit for reporting an incident.
    """
    _ = uri
    stamp = exposure.stamp_duty_assessment
    limit = f"{notice_limit_hours:g}h" if notice_limit_hours else "none in force"
    issues = sum(1 for d in diagnostics if int(d.get("severity", 4)) <= 2)
    top_title = (
        f"Act 378 Stamp Duty: RM {stamp.total_payable_myr} on RM {stamp.principal_value_myr} | "
        f"Statutory Ceiling: RM {exposure.statutory_fine_ceiling_myr} | "
        f"Incident notice limit: {limit} | Issues: {issues}"
    )
    top = {"line": 0, "character": 0}
    lenses: list[dict[str, Any]] = [
        {
            "range": {"start": top, "end": top},
            "command": {"title": top_title, "command": ""},
        }
    ]
    clauses = split_clauses(text)
    for clause in clauses:
        rng = char_span_to_lsp_range(text, clause.start, clause.end)
        first, last = rng["start"]["line"], rng["end"]["line"]
        found = sum(
            1 for d in diagnostics if first <= int(d["range"]["start"]["line"]) <= last
        )
        if not found and len(clauses) > _MANY_CLAUSES:
            continue
        title = f"{found} finding(s)" if found else "no issues found"
        lenses.append(
            {
                "range": {"start": rng["start"], "end": rng["start"]},
                "command": {"title": f"lexgraph-lah: {title}", "command": ""},
            }
        )
    return lenses
