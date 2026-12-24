"""Finds the header row of a schedule and what each of its columns holds (EN and BM)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal

from lexgraph_lah.spreadsheet.formula_eval import EvaluatedWorkbook
from lexgraph_lah.spreadsheet.formula_funcs import to_decimal
from lexgraph_lah.spreadsheet.xlsx_coords import index_to_col_letters
from lexgraph_lah.spreadsheet.xlsx_numbers import DAYS_BEFORE_1904, Figure, shown_as
from lexgraph_lah.spreadsheet.xlsx_parser import ParsedSheet

# A title, a date and a few blank lines often stand above the table.
_HEADER_SEARCH_ROWS = 15
_MONEY = r"\b(?:rm|myr|ringgit)\b"
_SUM = r"\b(?:amount|amaun|total|jumlah|nilai|value)\b"
# Best match first: "Total (RM)" is what a line comes to, "Price (RM)" may not be.
_AMOUNT_RES = tuple(
    re.compile(p)
    for p in (
        rf"\b(?:total|jumlah)\b.*{_MONEY}|{_MONEY}.*\b(?:total|jumlah)\b",
        rf"{_SUM}.*{_MONEY}|{_MONEY}.*{_SUM}",
        _SUM,
        _MONEY,
        r"\b(?:price|fees?|harga|yuran|bayaran)\b",
    )
)
_NOT_AN_AMOUNT_RE = re.compile(
    r"\b(?:unit|seunit|per|each|rate|kadar|qty|quantity|kuantiti|hours?|jam|days?|hari"
    r"|percent(?:age)?|peratus|limit|cap|had|interest|faedah|profit|perkeso|socso"
    r"|resale|floor|minimum|deductions?|potongan)\b|%|^(?:tax|sst|cukai|discount|diskaun)\b"
)
_INCIDENT = r"\b(?:incident|breach|insiden|pelanggaran|kebocoran)\b"
_NOTICE = r"\b(?:sla|notice|notification|notify|report(?:ing)?|escalation|notis|pemberitahuan|laporan|hours?|jam)\b"
_REGULATOR = r"\b(?:bnm|rmit|bank negara|nacsa|ncii|act 854|akta 854|pdpa|pdpd|jpdp|act 709|akta 709)\b"
_ROLE_RES = {
    "po": re.compile(r"\b(?:po|purchase order|order|pesanan|ref(?:erence)?|rujukan)\b"),
    "date": re.compile(r"\b(?:date|dated|tarikh)\b"),
    "party": re.compile(
        r"\b(?:vendor|supplier|pembekal|customer|buyer|client|pelanggan|pembeli)\b"
    ),
    "social_security": re.compile(
        r"\b(?:perkeso|socso|social security|keselamatan sosial)\b"
    ),
    "interest": re.compile(r"\b(?:interest|faedah|profit|finance charges?)\b"),
    "price_floor": re.compile(
        r"\b(?:minimum|floor) (?:resale|retail|selling|advertised)(?: price)?\b"
        r"|\b(?:resale|retail|selling) price (?:floor|minimum)\b|\bfloor price\b|\bprice floor\b"
        r"|\bresale price maintenance\b|\bharga (?:jualan(?: semula)? )?minimum\b"
        r"|\b(?:rpm|map) (?:price|rm|myr)\b"
    ),
    # An "SLA" is about incidents when it says so or names the regulator to be told.
    "incident_notice": re.compile(
        rf"{_INCIDENT}.*{_NOTICE}|{_NOTICE}.*{_INCIDENT}|{_REGULATOR}.*{_NOTICE}|{_NOTICE}.*{_REGULATOR}"
    ),
}
_MONEY_TEXT_RE = re.compile(
    r"^(?:rm|myr)?\s*(\d[\d,]*(?:\.\d+)?)\s*(?:rm|myr)?$", re.IGNORECASE
)


def plain_words(text: str) -> str:
    """'Amount_RM' and 'AmountRM' both read as 'amount rm'."""
    text = text.replace("_", " ").replace("RMiT", "RMIT")
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", text)
    return " ".join(spaced.split()).lower()


@dataclass(frozen=True, slots=True)
class SheetView:
    """The calculated values of one sheet, by column and row number from 1."""

    sheet: ParsedSheet
    workbook: EvaluatedWorkbook

    def value(self, col: int, row: int) -> Decimal | str | bool | None:
        ref = f"{index_to_col_letters(col)}{row}"
        return self.workbook.values.get((self.sheet.name, ref))

    def shown(self, col: int, row: int) -> Figure | str:
        """A cell as its reader sees it: a figure with its format, or text."""
        value = self.value(col, row)
        if not isinstance(value, Decimal):
            return "" if value is None else str(value)
        cell = self.sheet.cells[f"{index_to_col_letters(col)}{row}"]
        if self.workbook.workbook.from_1904 and cell.kind in {"date", "datetime"}:
            value += DAYS_BEFORE_1904
        return Figure(value, cell.kind)

    def text(self, col: int, row: int) -> str:
        cell = self.shown(col, row)
        return shown_as(*cell) if isinstance(cell, Figure) else cell.strip()

    def row(self, row: int) -> list[str]:
        return [self.text(col, row) for col in range(1, self.sheet.max_col + 1)]

    def amount(self, col: int, row: int) -> Decimal | None:
        """The number in a cell, also when it was typed as 'RM 12,000.00'."""
        number = to_decimal(self.value(col, row))
        if number is None and (m := _MONEY_TEXT_RE.match(self.text(col, row))):
            number = to_decimal(m.group(1))
        return number


@dataclass(frozen=True, slots=True)
class Layout:
    """Where the table of a sheet starts and which column holds what."""

    header_row: int
    headers: list[str]
    columns: dict[str, int]
    title: str  # the sheet name and whatever stands above the table


def _columns(headers: list[str]) -> dict[str, int]:
    names = [plain_words(h) for h in headers]
    found: dict[str, int] = {}
    for role, pattern in _ROLE_RES.items():
        for col, name in enumerate(names, start=1):
            if pattern.search(name):
                found.setdefault(role, col)
    taken = {found[r] for r in ("interest", "price_floor") if r in found}
    for pattern in _AMOUNT_RES:
        for col, name in enumerate(names, start=1):
            if (
                col not in taken
                and pattern.search(name)
                and not _NOT_AN_AMOUNT_RE.search(name)
            ):
                found.setdefault("amount", col)
    return found


def read_layout(view: SheetView) -> Layout:
    """Takes the row that names the most columns we know as the header row."""
    best_row, best = 1, _columns(view.row(1))
    for row in range(2, min(view.sheet.max_row, _HEADER_SEARCH_ROWS) + 1):
        cells = view.row(row)
        if any(to_decimal(c) is not None for c in cells):
            continue  # figures: a line of the table, not its header
        if len(columns := _columns(cells)) > len(best):
            best_row, best = row, columns
    above = [c for r in range(1, best_row) for c in view.row(r) if c]
    return Layout(
        header_row=best_row,
        headers=view.row(best_row),
        columns=best,
        title=" ".join([view.sheet.name, *above]),
    )
