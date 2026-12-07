"""OpenXML .xlsx firewall, Decimal formula DAG engine, trap scanner & compiler."""

from __future__ import annotations

from lexgraph_lah.spreadsheet.formula_eval import (
    EvaluatedWorkbook,
    evaluate_workbook_formulas,
)
from lexgraph_lah.spreadsheet.xlsx_compiler import (
    XlsxCompileMetadata,
    compile_remediated_xlsx,
)
from lexgraph_lah.spreadsheet.xlsx_firewall import inspect_xlsx_security
from lexgraph_lah.spreadsheet.xlsx_firewall_rules import XlsxFirewallResult
from lexgraph_lah.spreadsheet.xlsx_parser import (
    ParsedCell,
    ParsedSheet,
    ParsedWorkbook,
    parse_xlsx_workbook,
)
from lexgraph_lah.spreadsheet.xlsx_scanner import (
    XlsxAuditReport,
    XlsxScheduleFinding,
    scan_xlsx_schedule,
)
from lexgraph_lah.spreadsheet.xlsx_xml_helpers import CellSpec, assemble_xlsx_bytes

__all__ = [
    "CellSpec",
    "EvaluatedWorkbook",
    "ParsedCell",
    "ParsedSheet",
    "ParsedWorkbook",
    "XlsxAuditReport",
    "XlsxCompileMetadata",
    "XlsxFirewallResult",
    "XlsxScheduleFinding",
    "assemble_xlsx_bytes",
    "compile_remediated_xlsx",
    "evaluate_workbook_formulas",
    "inspect_xlsx_security",
    "parse_xlsx_workbook",
    "scan_xlsx_schedule",
]
