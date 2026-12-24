"""Finds interest charged by the Rule of 78 or at a flat rate in a schedule (EN and BM)."""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import date
from decimal import Decimal

from lexgraph_lah.spreadsheet.xlsx_columns import Layout, SheetView, plain_words
from lexgraph_lah.spreadsheet.xlsx_models import XlsxScheduleFinding

RULE_OF_78_BAN_FROM = date(2026, 6, 1)

_RULE_78_RE = re.compile(
    r"\b(?:rule|peraturan|kaedah)[\s-]*(?:of[\s-]*)?(?:the[\s-]*)?78\b"
    r"|\bsum[\s-]*of[\s-]*(?:the[\s-]*)?digits\b"
)
_FLAT_RATE_RE = re.compile(r"\bflat[\s-]*(?:rate|add-?on)\b|\bkadar (?:sama )?rata\b")
_BY_MONTH_RE = re.compile(
    r"\b(?:months?|bulan(?:an)?|instal(?:l)?ments?|ansuran|period|tempoh|payment|bayaran"
    r"|due|date|tarikh|no)\b"
)
_LOWEST_MONTHLY_RATE = 1 + 0.01 / 12  # credit below 1% a year is hardly offered
_CREDIT_RE = re.compile(
    r"\b(?:interest|faedah|profit rate|kadar keuntungan|loan|pinjaman|financing|pembiayaan"
    r"|hire[\s-]?purchase|sewa[\s-]?beli|instal(?:l)?ments?|ansuran|credit|kredit|bnpl)\b"
)


def _is_sum_of_digits(charges: list[Decimal]) -> bool:
    """True for monthly charges that fall to zero in equal steps.

    On a reducing balance the steps grow. A loan so small or short that both methods
    round to the same figures is not reported.
    """
    if len(charges) < 3:
        return False
    left = range(len(charges), 0, -1)  # instalments still to be paid
    paid = [float(c) for c in charges]
    equal_steps = _share_out(sum(paid), [float(n) for n in left])
    reducing = _share_out(sum(paid), [1 - _LOWEST_MONTHLY_RATE**-n for n in left])
    whole_ringgit = all(c == c.to_integral_value() for c in charges)
    rounding = 1.5 if whole_ringgit else 0.015
    return _gap(paid, equal_steps) <= rounding < _gap(reducing, equal_steps) / 2


def _share_out(total: float, weights: list[float]) -> list[float]:
    return [total * w / sum(weights) for w in weights]


def _gap(a: list[float], b: list[float]) -> float:
    return max(abs(x - y) for x, y in zip(a, b, strict=True))


def check_credit_terms(
    view: SheetView,
    layout: Layout,
    lines: Sequence[tuple[int, list[str]]],
    as_of_date: date,
) -> list[XlsxScheduleFinding]:
    """Interest by the Rule of 78 or at a flat rate, named or visible in the figures."""
    if as_of_date < RULE_OF_78_BAN_FROM:
        return []
    about = plain_words(" ".join([layout.title, *layout.headers]))
    named = [layout.header_row] if _RULE_78_RE.search(about) else []
    for row, cells in lines:
        words = plain_words(" ".join(cells))
        flat_credit = _FLAT_RATE_RE.search(words) and _CREDIT_RE.search(
            f"{about} {words}"
        )
        if _RULE_78_RE.search(words) or flat_credit:
            named.append(row)
    charges: list[Decimal] = []
    col = layout.columns.get("interest")
    if col and _BY_MONTH_RE.search(about):
        charges = [a for row, _ in lines if (a := view.amount(col, row)) is not None]
    if not named and not _is_sum_of_digits(charges):
        return []
    how = "is named here" if named else "shows in the falling interest amounts"
    return [
        XlsxScheduleFinding(
            rule_id="ACT_873_RULE_OF_78",
            regime="ACT_873",
            severity="CRITICAL",
            sheet=view.sheet.name,
            row=named[0] if named else lines[0][0],
            summary=f"Interest by the Rule of 78 or at a flat rate {how}.",
            action="Calculate interest on the reducing balance and state the effective rate.",
            statute_ids=["ACT-873-SEC-35-V1"],
        )
    ]
