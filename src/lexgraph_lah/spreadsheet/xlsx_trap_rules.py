"""Statutory schedule trap detectors for evaluated OpenXML .xlsx workbooks."""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import date
from decimal import Decimal

from lexgraph_lah.exposure.fx import quantize_myr
from lexgraph_lah.spreadsheet.formula_eval import EvaluatedWorkbook
from lexgraph_lah.spreadsheet.formula_funcs import ZERO
from lexgraph_lah.spreadsheet.xlsx_parser import ParsedSheet
from lexgraph_lah.spreadsheet.xlsx_trap_sheet_checks import (
    cell_dec,
    cell_str,
    check_perkeso_and_sla_row,
    check_sheet_aggregate_traps,
)

_CONSOL_RE = re.compile(
    r"\b(?:consolidated|disatukan|self[\s-]?billed\s+consolidated)\b", re.IGNORECASE
)
_INDIV_RE = re.compile(
    r"\b(?:individual[\s_]myinvois|individual\s+einvoice|individu)\b", re.IGNORECASE
)


def _find_col(headers: list[str], *keywords: str) -> int | None:
    for idx, h in enumerate(headers, start=1):
        low = h.lower()
        if any(k in low for k in keywords):
            return idx
    return None


def detect_sheet_traps(
    sheet: ParsedSheet,
    eval_wb: EvaluatedWorkbook,
    *,
    as_of_date: date,
    regimes: set[str],
) -> tuple[list[dict[str, object]], int, Decimal]:
    """Scans one evaluated worksheet for all 6 Malaysian statutory schedule traps."""
    findings: list[dict[str, object]] = []
    bad_invoice_count = 0
    if sheet.max_row < 2:
        return findings, bad_invoice_count, ZERO

    headers = [cell_str(eval_wb, sheet.name, c, 1) for c in range(1, sheet.max_col + 1)]
    all_hdr_norm = (
        " ".join(headers).replace("_", " ").lower()
        + " "
        + sheet.name.replace("_", " ").lower()
    )
    amt_col = _find_col(headers, "amount", "nilai", "jumlah", "total", "rm", "value")
    mode_col = _find_col(
        headers, "einvoice", "billing", "type", "mode", "status", "jenis"
    )
    po_col = _find_col(headers, "po", "order", "ref")
    date_col = _find_col(headers, "date", "tarikh")
    vendor_col = _find_col(headers, "vendor", "supplier", "pembekal")
    perkeso_col = _find_col(headers, "perkeso", "socso")
    sla_col = _find_col(
        headers, "sla", "notice", "notis", "notification", "hours", "jam"
    )
    interest_col = _find_col(headers, "interest", "faedah", "profit")

    sheet_txt = " ".join(
        cell_str(eval_wb, sheet.name, c, r)
        for r in range(1, sheet.max_row + 1)
        for c in range(1, sheet.max_col + 1)
    )
    sheet_has_consol = bool(_CONSOL_RE.search(sheet_txt)) and not _INDIV_RE.search(
        sheet_txt
    )
    po_groups: dict[tuple[str, str, str], list[tuple[int, Decimal]]] = defaultdict(list)

    for r in range(2, sheet.max_row + 1):
        row_strs = [
            cell_str(eval_wb, sheet.name, c, r) for c in range(1, sheet.max_col + 1)
        ]
        if not any(row_strs) or re.match(
            r"^(?:total|jumlah|summary)\b", row_strs[0].lower()
        ):
            continue
        row_joined = " | ".join(row_strs)

        amt = cell_dec(eval_wb, sheet.name, amt_col, r) if amt_col else None
        mode_s = cell_str(eval_wb, sheet.name, mode_col, r) if mode_col else ""
        is_consol = (
            bool(_CONSOL_RE.search(mode_s or row_joined)) or sheet_has_consol
        ) and not _INDIV_RE.search(mode_s or row_joined)

        if (
            "ACT_53" in regimes
            and as_of_date >= date(2026, 1, 1)
            and amt is not None
            and amt > Decimal(10000)
            and is_consol
        ):
            bad_invoice_count += 1
            findings.append(
                {
                    "rule_id": "ACT_53_CONSOLIDATED_OVER_10K",
                    "regime": "ACT_53",
                    "severity": "HIGH",
                    "sheet": sheet.name,
                    "row": r,
                    "summary": f"Row {r} evaluated amount RM {quantize_myr(amt)} > RM 10,000 under consolidated MyInvois.",
                }
            )
        elif (
            "ACT_53" in regimes
            and as_of_date >= date(2026, 1, 1)
            and amt is not None
            and Decimal(0) < amt <= Decimal(10000)
            and po_col
            and vendor_col
        ):
            po_v = cell_str(eval_wb, sheet.name, po_col, r).lower()
            dt_v = (
                cell_str(eval_wb, sheet.name, date_col, r).lower() if date_col else ""
            )
            vn_v = cell_str(eval_wb, sheet.name, vendor_col, r).lower()
            if po_v and vn_v and not _INDIV_RE.search(mode_s):
                po_groups[(po_v, dt_v, vn_v)].append((r, amt))

        findings.extend(
            check_perkeso_and_sla_row(
                sheet.name,
                r,
                eval_wb,
                all_hdr_norm=all_hdr_norm,
                row_joined_norm=row_joined.replace("_", " "),
                perkeso_col=perkeso_col,
                sla_col=sla_col,
                as_of_date=as_of_date,
                regimes=regimes,
            )
        )

    agg_findings, agg_inv, ov_873 = check_sheet_aggregate_traps(
        sheet,
        eval_wb,
        headers=headers,
        sheet_txt=sheet_txt,
        po_groups=po_groups,
        interest_col=interest_col,
        as_of_date=as_of_date,
        regimes=regimes,
    )
    findings.extend(agg_findings)
    return findings, bad_invoice_count + agg_inv, ov_873
