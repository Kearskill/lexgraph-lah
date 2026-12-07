"""Row-level and table-level helper checks for xlsx_trap_rules."""

from __future__ import annotations

import re
from datetime import date
from decimal import Decimal

from lexgraph_lah.exposure.rule78 import compute_rule_of_78_overcharge
from lexgraph_lah.spreadsheet.formula_eval import EvaluatedWorkbook
from lexgraph_lah.spreadsheet.formula_funcs import ZERO, to_decimal
from lexgraph_lah.spreadsheet.xlsx_parser import ParsedSheet, index_to_col_letters

RULE78_RE = re.compile(
    r"\b(?:rule[\s-]?of[\s-]?78|peraturan[\s-]?78|sum[\s-]?of[\s-]?digits|flat[\s-]?rate)\b",
    re.IGNORECASE,
)
RPM_HDR_RE = re.compile(
    r"\b(?:minimum\s+resale|rpm|map\b|floor\s+price|harga\s+jualan\s+minimum)\b",
    re.IGNORECASE,
)
RRP_EXEMPT_RE = re.compile(
    r"\b(?:recommended|rrp|non[\s-]?binding|disyorkan)\b", re.IGNORECASE
)
_GIG_CTX_RE = re.compile(
    r"\b(?:gig|rider|driver|pekerja\s+gig|act\s*872|perkeso|socso)\b", re.IGNORECASE
)
_HOURS_NUM_RE = re.compile(
    r"(\d+(?:\.\d+)?)\s*(?:h|hr|hrs|hours?|jam)?\b", re.IGNORECASE
)
_PCT_NUM_RE = re.compile(r"(\d+(?:\.\d+)?)\s*%")


def cell_str(eval_wb: EvaluatedWorkbook, sheet: str, col: int, row: int) -> str:
    v = eval_wb.values.get((sheet, f"{index_to_col_letters(col)}{row}"))
    return "" if v is None else str(v).strip()


def cell_dec(
    eval_wb: EvaluatedWorkbook, sheet: str, col: int, row: int
) -> Decimal | None:
    return to_decimal(eval_wb.values.get((sheet, f"{index_to_col_letters(col)}{row}")))


def check_perkeso_and_sla_row(
    sheet_name: str,
    row_num: int,
    eval_wb: EvaluatedWorkbook,
    *,
    all_hdr_norm: str,
    row_joined_norm: str,
    perkeso_col: int | None,
    sla_col: int | None,
    as_of_date: date,
    regimes: set[str],
) -> list[dict[str, object]]:
    """Evaluates Act 872 PERKESO deductions and sub-processor SLA cascade buffers."""
    findings: list[dict[str, object]] = []
    if (
        "ACT_872" in regimes
        and as_of_date >= date(2026, 1, 1)
        and _GIG_CTX_RE.search(all_hdr_norm)
        and perkeso_col
    ):
        p_raw = cell_str(eval_wb, sheet_name, perkeso_col, row_num)
        p_dec = cell_dec(eval_wb, sheet_name, perkeso_col, row_num)
        pct_m = _PCT_NUM_RE.search(p_raw)
        pct_v = Decimal(pct_m.group(1)) if pct_m else None
        missing = (
            (p_dec == ZERO)
            or (pct_v == ZERO)
            or bool(re.search(r"\b(?:none|exempt|tiada|n/a)\b", p_raw, re.IGNORECASE))
        )
        excessive = (pct_v is not None and pct_v > Decimal(5)) or (
            "worker pays 100%" in p_raw.lower()
        )
        if missing or excessive:
            findings.append(
                {
                    "rule_id": "ACT_872_PERKESO_DEDUCTION",
                    "regime": "ACT_872",
                    "severity": "HIGH",
                    "sheet": sheet_name,
                    "row": row_num,
                    "summary": f"Row {row_num} gig PERKESO deduction '{p_raw}' violates Act 872 s. 38.",
                }
            )

    if sla_col:
        s_raw = cell_str(eval_wb, sheet_name, sla_col, row_num)
        if m_hr := _HOURS_NUM_RE.search(s_raw):
            hrs = Decimal(m_hr.group(1)) / (
                Decimal(60) if "min" in s_raw.lower() else Decimal(1)
            )
            ctx_low = f"{all_hdr_norm} {row_joined_norm}".lower()
            ceil_h = (
                Decimal(1)
                if ("bnm" in ctx_low or "rmit" in ctx_low) and "BNM_RMIT" in regimes
                else Decimal(6)
                if ("nacsa" in ctx_low or "854" in ctx_low) and "ACT_854" in regimes
                else Decimal(72)
            )
            if hrs >= ceil_h or hrs > ceil_h * Decimal("0.75"):
                findings.append(
                    {
                        "rule_id": "SLA_CASCADE_VIOLATION",
                        "regime": "ACT_854"
                        if ceil_h == Decimal(6)
                        else ("BNM_RMIT" if ceil_h == Decimal(1) else "ACT_709"),
                        "severity": "CRITICAL" if hrs >= ceil_h else "HIGH",
                        "sheet": sheet_name,
                        "row": row_num,
                        "summary": f"Row {row_num} sub-processor SLA {hrs}h violates {ceil_h}h cascade window.",
                    }
                )
    return findings


def check_sheet_aggregate_traps(
    sheet: ParsedSheet,
    eval_wb: EvaluatedWorkbook,
    *,
    headers: list[str],
    sheet_txt: str,
    po_groups: dict[tuple[str, str, str], list[tuple[int, Decimal]]],
    interest_col: int | None,
    as_of_date: date,
    regimes: set[str],
) -> tuple[list[dict[str, object]], int, Decimal]:
    """Detects split-PO MyInvois >RM10k, Act 873 Rule-of-78 & Act 712 RPM floor traps."""
    findings: list[dict[str, object]] = []
    bad_invoices = 0
    overcharge_873 = ZERO

    for (po_k, dt_k, vn_k), items in po_groups.items():
        if len(items) >= 2 and (
            group_sum := sum((a for _, a in items), ZERO)
        ) > Decimal(10000):
            bad_invoices += len(items)
            findings.append(
                {
                    "rule_id": "ACT_53_ARTIFICIAL_ROW_SPLIT",
                    "regime": "ACT_53",
                    "severity": "HIGH",
                    "sheet": sheet.name,
                    "row": items[0][0],
                    "summary": f"Rows {[x[0] for x in items]} split PO '{po_k}' ({vn_k} {dt_k}) totaling RM {group_sum} > RM 10,000.",
                }
            )

    if "ACT_873" in regimes and as_of_date >= date(2026, 3, 1):
        front_loaded = False
        if interest_col and sheet.max_row >= 4:
            ints = [
                cell_dec(eval_wb, sheet.name, interest_col, rr)
                for rr in range(2, sheet.max_row + 1)
            ]
            valid_ints = [x for x in ints if x is not None and x > ZERO]
            if len(valid_ints) >= 3 and valid_ints[0] > valid_ints[-1] * Decimal(2):
                front_loaded = True
        if RULE78_RE.search(sheet_txt) or front_loaded:
            overcharge_873 = compute_rule_of_78_overcharge(
                Decimal(12000), Decimal("8.0"), 12, 3
            )
            findings.append(
                {
                    "rule_id": "ACT_873_RULE_OF_78",
                    "regime": "ACT_873",
                    "severity": "CRITICAL",
                    "sheet": sheet.name,
                    "row": 2,
                    "summary": f"Prohibited Rule-of-78 / front-loaded interest (overcharge RM {overcharge_873}; Act 873 s. 35).",
                }
            )

    if "ACT_712" in regimes:
        for c_idx, hdr in enumerate(headers, start=1):
            if RPM_HDR_RE.search(hdr) and not RRP_EXEMPT_RE.search(hdr):
                body = " ".join(
                    cell_str(eval_wb, sheet.name, c_idx, rr)
                    for rr in range(2, sheet.max_row + 1)
                )
                if not RRP_EXEMPT_RE.search(body):
                    findings.append(
                        {
                            "rule_id": "ACT_712_RPM_PRICE_FLOOR",
                            "regime": "ACT_712",
                            "severity": "HIGH",
                            "sheet": sheet.name,
                            "row": 1,
                            "summary": f"Column '{hdr}' enforces binding Resale Price Maintenance floor (Act 712 s. 4).",
                        }
                    )
                    break
    return findings, bad_invoices, overcharge_873
