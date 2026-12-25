"""Schedule checks for social security, incident deadlines and price floors."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from datetime import date

from lexgraph_lah.compliance.clause_checks import hours_text
from lexgraph_lah.spreadsheet.xlsx_columns import Layout, SheetView, plain_words
from lexgraph_lah.spreadsheet.xlsx_models import XlsxScheduleFinding

Lines = Sequence[tuple[int, list[str]]]  # row number and cells
Deadlines = Mapping[str, tuple[float, str]]  # regime -> hours to report, node id

GIG_ACT_FROM = date(2026, 3, 31)

_GIG_RE = re.compile(
    r"\b(?:gig|riders?|drivers?|[ep]-hailing|couriers?|freelancers?|penghantar|pemandu)\b"
)
_NOTHING_RE = re.compile(r"^(?:0(?:\.0+)?\s*%?|nil|none|no|exempt|tiada|n/?a|-+)$")
_ADVICE_ONLY_RE = re.compile(
    r"\b(?:recommended|suggested|rrp|non[\s-]?binding|disyorkan|cadangan)\b"
)
_PERIOD_RE = re.compile(
    r"(?P<num>\d+(?:\.\d+)?)\s*(?P<unit>min(?:ute|it)?s?|h(?:ou)?rs?|h|jam"
    r"|(?:business |working |calendar )?days?|d|hari)?\b"
)
_UNIT_RE = re.compile(
    r"\b(?:(?P<h>h(?:ou)?rs?|h|jam)|(?P<d>days?|hari)|(?P<m>min(?:ute|it)?s?))\b"
)
# A schedule that names no regulator is held to the rule for personal data.
_REGULATORS = (
    ("BNM_RMIT", re.compile(r"\b(?:bnm|rmit|bank negara)\b")),
    ("ACT_854", re.compile(r"\b(?:nacsa|ncii|a(?:ct|kta) 854)\b")),
    ("ACT_709", re.compile("")),
)


def _hours(text: str, header: str) -> float | None:
    """The deadline in a cell such as '4h', '3 hari', or '4' below 'Notice (hours)'."""
    if not (m := _PERIOD_RE.search(text.lower())):
        return None
    unit = m.group("unit") or ""
    if not unit:
        if not (named := _UNIT_RE.search(header)):
            return None
        unit = named.group()
    number = float(m.group("num"))
    if unit.startswith("m"):
        return number / 60
    return number if unit.startswith(("h", "j")) and unit != "hari" else number * 24


def _finding(
    view: SheetView,
    row: int,
    rule: str,
    regime: str,
    summary: str,
    action: str,
    node: str,
    severity: str = "HIGH",
) -> XlsxScheduleFinding:
    return XlsxScheduleFinding(
        rule_id=rule,
        regime=regime,
        severity=severity,
        sheet=view.sheet.name,
        row=row,
        summary=summary,
        action=action,
        statute_ids=[node],
    )


def check_social_security(
    view: SheetView, layout: Layout, lines: Lines, as_of_date: date
) -> list[XlsxScheduleFinding]:
    """Gig-worker payments for which no PERKESO contribution is deducted."""
    col = layout.columns.get("social_security")
    if col is None or as_of_date < GIG_ACT_FROM:
        return []
    sheet_words = plain_words(" ".join([layout.title, *layout.headers]))
    return [
        _finding(
            view,
            row,
            "ACT_872_PERKESO_DEDUCTION",
            "ACT_872",
            f"Row {row}: no PERKESO contribution is deducted for a gig worker.",
            "Deduct and pay the PERKESO contribution, or note why this worker is not covered.",
            "ACT-872-SEC-83-V1",
        )
        for row, cells in lines
        if _NOTHING_RE.match(cells[col - 1].lower())
        and _GIG_RE.search(f"{sheet_words} {plain_words(' '.join(cells))}")
    ]


def check_incident_windows(
    view: SheetView, layout: Layout, lines: Lines, deadlines: Deadlines
) -> list[XlsxScheduleFinding]:
    """Vendors allowed to report an incident later than the client must report it."""
    if (col := layout.columns.get("incident_notice")) is None:
        return []
    header = plain_words(layout.headers[col - 1])
    found: list[XlsxScheduleFinding] = []
    for row, cells in lines:
        if (hours := _hours(cells[col - 1], header)) is None:
            continue
        words = f"{header} {plain_words(' '.join(cells))}"
        named = [r for r, pattern in _REGULATORS if pattern.search(words)]
        if (regime := next((r for r in named if r in deadlines), None)) is None:
            continue
        limit, node = deadlines[regime]
        if hours <= limit * 0.75:
            continue
        found.append(
            _finding(
                view,
                row,
                "SLA_CASCADE_VIOLATION",
                regime,
                f"Row {row}: the vendor may take {hours_text(hours)} to report an incident that must reach the regulator within {hours_text(limit)}.",
                f"Agree on at most {hours_text(limit * 0.75)}.",
                node,
                "CRITICAL" if hours >= limit else "HIGH",
            )
        )
    return found


def check_price_floors(
    view: SheetView, layout: Layout, lines: Lines
) -> list[XlsxScheduleFinding]:
    """Columns that tell a reseller the lowest price it may charge."""
    if (col := layout.columns.get("price_floor")) is None:
        return []
    header = layout.headers[col - 1]
    if _ADVICE_ONLY_RE.search(
        plain_words(" ".join([header, *(cells[col - 1] for _, cells in lines)]))
    ):
        return []
    return [
        _finding(
            view,
            layout.header_row,
            "ACT_712_RPM_PRICE_FLOOR",
            "ACT_712",
            f"Column '{header}' sets a minimum resale price.",
            "Use a recommended price that the reseller is free not to follow.",
            "ACT-712-SEC-4-1-V2",
        )
    ]
