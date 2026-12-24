"""What a number in a cell stands for: a date, a time, a percentage or a plain figure."""

from __future__ import annotations

import re
import zipfile
from datetime import date, datetime, timedelta
from decimal import Decimal
from typing import Literal, NamedTuple

from lxml import etree

from lexgraph_lah.spreadsheet.xlsx_firewall_rules import MAIN_NS, parse_safe_xml

NumberKind = Literal["", "date", "datetime", "time", "percent"]

# Excel counts days from here; workbooks made with the 1904 setting start later.
_EPOCH = datetime(1899, 12, 30)
DAYS_BEFORE_1904 = 1462
_LAST_DAY = Decimal((date(9999, 12, 31) - _EPOCH.date()).days)
_BUILT_IN: dict[int, NumberKind] = {
    9: "percent",
    10: "percent",
    22: "datetime",
    **dict.fromkeys([*range(14, 18), *range(27, 37), *range(50, 59)], "date"),
    **dict.fromkeys([18, 19, 20, 21, 45, 46, 47], "time"),
}
_LITERAL_RE = re.compile(r'"[^"]*"|\\.|\[(?!h+\]|m+\]|s+\])[^\]]*\]')


class Figure(NamedTuple):
    """A number to write into a cell, shown the way its source showed it."""

    value: Decimal
    kind: NumberKind


def _kind_of_format(code: str) -> NumberKind:
    code = _LITERAL_RE.sub("", code.lower())
    if "%" in code:
        return "percent"
    if re.search(r"[dy]", code):
        return "datetime" if "h" in code else "date"
    return "time" if re.search(r"[hs]", code) else ""


def read_number_kinds(zf: zipfile.ZipFile, names: set[str]) -> dict[int, NumberKind]:
    """Maps the cell styles of a workbook that show dates, times or percentages."""
    if "xl/styles.xml" not in names:
        return {}
    root = parse_safe_xml(zf.read("xl/styles.xml"), "xl/styles.xml")
    kinds = dict(_BUILT_IN)
    for fmt in root.iter(f"{{{MAIN_NS}}}numFmt"):
        if (fid := fmt.get("numFmtId") or "").isdigit():
            kinds[int(fid)] = _kind_of_format(fmt.get("formatCode") or "")
    styles: dict[int, NumberKind] = {}
    for idx, xf in enumerate(root.findall(f"{{{MAIN_NS}}}cellXfs/{{{MAIN_NS}}}xf")):
        fid = xf.get("numFmtId") or ""
        if fid.isdigit() and (kind := kinds.get(int(fid), "")):
            styles[idx] = kind
    return styles


def counts_from_1904(workbook_xml: etree._Element) -> bool:
    props = workbook_xml.find(f"{{{MAIN_NS}}}workbookPr")
    return props is not None and props.get("date1904") in {"1", "true"}


def shown_as(value: Decimal, kind: NumberKind) -> str:
    """The text a reader sees: 46113 with a date format is '2026-04-01'."""
    if kind == "percent":
        return f"{(value * 100).normalize():f}%"
    if not kind or not 0 <= value <= _LAST_DAY:
        return str(value)
    moment = _EPOCH + timedelta(seconds=round(float(value) * 86400))
    if kind == "time":
        minutes = round(float(value) * 1440)
        return f"{minutes // 60}:{minutes % 60:02d}"
    return moment.strftime("%Y-%m-%d" if kind == "date" else "%Y-%m-%d %H:%M")
