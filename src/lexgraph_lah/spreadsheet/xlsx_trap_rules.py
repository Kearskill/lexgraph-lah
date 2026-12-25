"""Checks one worksheet against the statutory rules that schedules tend to break."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator
from datetime import date
from decimal import Decimal

from lexgraph_lah.spreadsheet.xlsx_columns import (
    Layout,
    SheetView,
    plain_words,
    read_layout,
)
from lexgraph_lah.spreadsheet.xlsx_credit_check import check_credit_terms
from lexgraph_lah.spreadsheet.xlsx_models import XlsxScheduleFinding
from lexgraph_lah.spreadsheet.xlsx_trap_sheet_checks import (
    Deadlines,
    check_incident_windows,
    check_price_floors,
    check_social_security,
)

SINGLE_SALE_LIMIT = Decimal(10000)
INDIVIDUAL_EINVOICE_FROM = date(2026, 1, 1)
_EINVOICE_NODE = "ACT-53-MYINVOIS-10K-V1"

_JOINT = r"(?:consolidated|disatukan|gabungan)"
_BILL = r"(?:e?-? ?invoi(?:c\w*|s)|bill\w*|bil)"
# The word alone in a cell, or next to "invoice": "consolidated accounts" is not billing.
_CONSOLIDATED_RE = re.compile(
    rf"^\W*(?:self[- ]?billed )?{_JOINT}\W*$|\b{_JOINT}\b.{{0,40}}\b{_BILL}\b|\b{_BILL}\b.{{0,40}}\b{_JOINT}\b"
)
_INDIVIDUAL_RE = re.compile(
    r"\bindividual(?: my ?invois| e?-? ?invoic\w*)?\b|\b(?:invois )?individu\b"
)
_TOTAL_RE = re.compile(r"^(?:grand |sub-?)?(?:total|jumlah)\b|^(?:summary|ringkasan)\b")


def _billed_as(cells: list[str], title: str) -> str:
    """'consolidated', 'individual' or '' for one line of the schedule."""
    words = [plain_words(c) for c in cells if c]
    if any(_INDIVIDUAL_RE.search(w) for w in words):
        return "individual"
    joint = any(_CONSOLIDATED_RE.search(w) for w in (*words, plain_words(title)))
    return "consolidated" if joint else ""


def _rm(amount: Decimal) -> str:
    return f"RM {amount:,.2f}"


def _lines(view: SheetView, layout: Layout) -> Iterator[tuple[int, list[str]]]:
    """The rows of the table that are neither empty nor a total."""
    for row in range(layout.header_row + 1, view.sheet.max_row + 1):
        cells = view.row(row)
        first = next((c for c in cells if c), "")
        if first and not _TOTAL_RE.match(plain_words(first)):
            yield row, cells


def check_consolidated_einvoices(
    view: SheetView, layout: Layout, as_of_date: date
) -> tuple[list[XlsxScheduleFinding], int]:
    """Finds sales above RM 10,000 billed in a consolidated e-invoice; also counts them."""
    amount_col = layout.columns.get("amount")
    if amount_col is None or as_of_date < INDIVIDUAL_EINVOICE_FROM:
        return [], 0

    def finding(
        rule: str, row: int, summary: str, action: str, severity: str = "HIGH"
    ) -> XlsxScheduleFinding:
        return XlsxScheduleFinding(
            rule_id=rule,
            regime="ACT_53",
            severity=severity,
            sheet=view.sheet.name,
            row=row,
            summary=summary,
            action=action,
            statute_ids=[_EINVOICE_NODE],
        )

    found: list[XlsxScheduleFinding] = []
    same_sale: dict[tuple[str, ...], list[tuple[int, Decimal]]] = defaultdict(list)
    key_cols = [layout.columns.get(r) for r in ("po", "party", "date")]
    for row, cells in _lines(view, layout):
        amount = view.amount(amount_col, row)
        if amount is None or _billed_as(cells, layout.title) != "consolidated":
            continue
        if amount > SINGLE_SALE_LIMIT:
            found.append(
                finding(
                    "ACT_53_CONSOLIDATED_OVER_10K",
                    row,
                    f"Row {row}: {_rm(amount)} is billed in a consolidated e-invoice, but a sale above RM 10,000 needs its own e-invoice since 1 January 2026.",
                    f"Issue an individual e-invoice for {_rm(amount)}. A supplier with a yearly turnover of up to RM 5 million may still consolidate it until 31 December 2027.",
                )
            )
        elif amount > 0:
            key = tuple(view.text(c, row).lower() if c else "" for c in key_cols)
            if key[0] and key[1]:
                same_sale[key].append((row, amount))
    for parts in same_sale.values():
        total = sum((a for _, a in parts), Decimal(0))
        if total > SINGLE_SALE_LIMIT:
            rows = ", ".join(str(r) for r, _ in parts)
            found.append(
                finding(
                    "ACT_53_ARTIFICIAL_ROW_SPLIT",
                    parts[0][0],
                    f"Rows {rows} have the same order number, party and date and come to {_rm(total)}, each billed in a consolidated e-invoice.",
                    f"Check whether this is one sale. If so, issue one individual e-invoice for {_rm(total)}.",
                    "MEDIUM",
                )
            )
    return found, len(found)


def detect_sheet_traps(
    view: SheetView, *, as_of_date: date, regimes: set[str], deadlines: Deadlines
) -> tuple[list[XlsxScheduleFinding], int]:
    """Runs every check on one sheet; also counts sales that lack their own e-invoice."""
    if view.sheet.max_row < 2:
        return [], 0
    layout = read_layout(view)
    found: list[XlsxScheduleFinding] = []
    missing = 0
    if "ACT_53" in regimes:
        found, missing = check_consolidated_einvoices(view, layout, as_of_date)
    lines = list(_lines(view, layout))
    if "ACT_872" in regimes:
        found.extend(check_social_security(view, layout, lines, as_of_date))
    found.extend(check_incident_windows(view, layout, lines, deadlines))
    if "ACT_873" in regimes:
        found.extend(check_credit_terms(view, layout, lines, as_of_date))
    if "ACT_712" in regimes:
        found.extend(check_price_floors(view, layout, lines))
    return found, missing
