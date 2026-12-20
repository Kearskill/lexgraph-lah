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
_TOT_RE = re.compile(r"^(?:total|jumlah|summary)\b")


def _find_col(headers: list[str], *kws: str) -> int | None:
    return next(
        (i for i, h in enumerate(headers, 1) if any(k in h.lower() for k in kws)), None
    )


def detect_sheet_traps(
    sheet: ParsedSheet,
    eval_wb: EvaluatedWorkbook,
    *,
    as_of_date: date,
    regimes: set[str],
) -> tuple[list[dict[str, object]], int, Decimal]:
    """Scans one evaluated worksheet for all 6 Malaysian statutory schedule traps."""
    findings, bad_inv = list[dict[str, object]](), 0
    if sheet.max_row < 2:
        return findings, bad_inv, ZERO
    hdrs = [cell_str(eval_wb, sheet.name, c, 1) for c in range(1, sheet.max_col + 1)]
    hdr_n = f"{' '.join(hdrs)} {sheet.name}".replace("_", " ").lower()
    ac = _find_col(hdrs, "amount", "nilai", "jumlah", "total", "rm", "value")
    mc = _find_col(hdrs, "einvoice", "billing", "type", "mode", "status", "jenis")
    pc = _find_col(hdrs, "po", "order", "ref")
    dc = _find_col(hdrs, "date", "tarikh")
    vc = _find_col(hdrs, "vendor", "supplier", "pembekal")
    pkc = _find_col(hdrs, "perkeso", "socso")
    sc = _find_col(hdrs, "sla", "notice", "notis", "notification", "hours", "jam")
    ic = _find_col(hdrs, "interest", "faedah", "profit")
    stxt = " ".join(
        cell_str(eval_wb, sheet.name, c, r)
        for r in range(1, sheet.max_row + 1)
        for c in range(1, sheet.max_col + 1)
    )
    s_consol = bool(_CONSOL_RE.search(stxt)) and not _INDIV_RE.search(stxt)
    po_grp: dict[tuple[str, str, str], list[tuple[int, Decimal]]] = defaultdict(list)
    a53 = "ACT_53" in regimes and as_of_date >= date(2026, 1, 1)
    for r in range(2, sheet.max_row + 1):
        rs = [cell_str(eval_wb, sheet.name, c, r) for c in range(1, sheet.max_col + 1)]
        if not any(rs) or _TOT_RE.match(rs[0].lower()):
            continue
        rj = " | ".join(rs)
        amt = cell_dec(eval_wb, sheet.name, ac, r) if ac else None
        ms = cell_str(eval_wb, sheet.name, mc, r) if mc else ""
        src_s = ms or rj
        if a53 and amt is not None:
            if (
                amt > Decimal(10000)
                and (bool(_CONSOL_RE.search(src_s)) or s_consol)
                and not _INDIV_RE.search(src_s)
            ):
                bad_inv += 1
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
                Decimal(0) < amt <= Decimal(10000)
                and pc
                and vc
                and not _INDIV_RE.search(ms)
            ):
                pv, vn = (
                    cell_str(eval_wb, sheet.name, pc, r).lower(),
                    cell_str(eval_wb, sheet.name, vc, r).lower(),
                )
                if pv and vn:
                    po_grp[
                        (
                            pv,
                            cell_str(eval_wb, sheet.name, dc, r).lower() if dc else "",
                            vn,
                        )
                    ].append((r, amt))
        findings.extend(
            check_perkeso_and_sla_row(
                sheet.name,
                r,
                eval_wb,
                all_hdr_norm=hdr_n,
                row_joined_norm=rj.replace("_", " "),
                perkeso_col=pkc,
                sla_col=sc,
                as_of_date=as_of_date,
                regimes=regimes,
            )
        )
    af, ai, ov = check_sheet_aggregate_traps(
        sheet,
        eval_wb,
        headers=hdrs,
        sheet_txt=stxt,
        po_groups=po_grp,
        interest_col=ic,
        as_of_date=as_of_date,
        regimes=regimes,
    )
    return findings + af, bad_inv + ai, ov
