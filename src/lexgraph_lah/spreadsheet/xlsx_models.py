"""Pydantic output models and grid serializer for .xlsx schedule auditing."""

from __future__ import annotations

from datetime import date

from pydantic import BaseModel, Field

from lexgraph_lah.exposure.models import QuantitativeExposureReport
from lexgraph_lah.schemas.domain import (
    ContractASTGraph,
    DocumentSecurityFinding,
    PIIScrubSummary,
)
from lexgraph_lah.spreadsheet.formula_eval import EvaluatedWorkbook
from lexgraph_lah.spreadsheet.xlsx_coords import index_to_col_letters


class XlsxScheduleFinding(BaseModel):
    """Single deterministic statutory schedule trap discovered in an .xlsx workbook."""

    rule_id: str
    regime: str
    severity: str
    sheet: str
    row: int
    summary: str


class XlsxAuditReport(BaseModel):
    """Full pre-AST firewall, formula-evaluated schedule, PII scrub, and exposure report."""

    document_id: str
    as_of_date: date
    audit_session_id: str
    firewall_passed: bool
    security_findings: list[DocumentSecurityFinding] = Field(default_factory=list)
    schedule_findings: list[XlsxScheduleFinding] = Field(default_factory=list)
    evaluated_sheets: dict[str, list[list[str]]] = Field(default_factory=dict)
    ast_graph: ContractASTGraph
    pii_scrub: PIIScrubSummary
    exposure_report: QuantitativeExposureReport


def extract_table_rows(
    sheet_name: str, eval_wb: EvaluatedWorkbook, max_row: int, max_col: int
) -> list[list[str]]:
    rows: list[list[str]] = []
    for r in range(1, max_row + 1):
        row_vals = [
            ""
            if (v := eval_wb.values.get((sheet_name, f"{index_to_col_letters(c)}{r}")))
            is None
            else str(v)
            for c in range(1, max_col + 1)
        ]
        if any(x.strip() for x in row_vals):
            rows.append(row_vals)
    return rows
