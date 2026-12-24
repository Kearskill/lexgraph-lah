"""Safe OpenXML .xlsx workbook loader respecting pre-AST firewall quarantine."""

from __future__ import annotations

import io
import zipfile
from dataclasses import dataclass, field
from decimal import Context, Decimal, InvalidOperation

from lexgraph_lah.spreadsheet.xlsx_coords import (
    col_letters_to_index,
    expand_range_ref,
    index_to_col_letters,
    parse_cell_ref,
)
from lexgraph_lah.spreadsheet.xlsx_firewall import (
    _resolve_sheet_targets,
    inspect_xlsx_security,
)
from lexgraph_lah.spreadsheet.xlsx_firewall_rules import (
    MAIN_NS,
    XlsxFirewallResult,
    parse_safe_xml,
)
from lexgraph_lah.spreadsheet.xlsx_numbers import (
    NumberKind,
    counts_from_1904,
    read_number_kinds,
)

# Excel shows and compares 15 digits; the file may hold 73.56999999999999 for 73.57.
_EXCEL_PRECISION = Context(prec=15, traps=[InvalidOperation])


@dataclass(slots=True)
class ParsedCell:
    """Visible spreadsheet cell parsed after firewall quarantine checks."""

    ref: str
    col: int
    row: int
    raw_value: Decimal | str | bool | None = None
    formula: str | None = None
    cached_value: Decimal | str | bool | None = None
    kind: NumberKind = ""


@dataclass(slots=True)
class ParsedSheet:
    """Single visible worksheet containing row-indexed and coordinate-indexed cells."""

    name: str
    cells: dict[str, ParsedCell] = field(default_factory=dict)
    max_row: int = 0
    max_col: int = 0


@dataclass(slots=True)
class ParsedWorkbook:
    """Collection of visible parsed sheets plus pre-AST firewall diagnostics."""

    sheets: dict[str, ParsedSheet] = field(default_factory=dict)
    sheet_order: list[str] = field(default_factory=list)
    firewall: XlsxFirewallResult | None = None
    from_1904: bool = False


def _coerce_scalar(raw: str | None, ctype: str) -> Decimal | str | bool | None:
    if raw is None:
        return None
    if ctype == "b":
        return raw.strip() in {"1", "true", "TRUE"}
    if ctype in {"s", "inlineStr", "str", "e"}:
        return raw
    txt = raw.strip()
    if not txt:
        return None
    try:
        dec = _EXCEL_PRECISION.create_decimal(txt)
        return dec if dec.is_finite() else raw
    except InvalidOperation:
        return raw


def parse_xlsx_workbook(
    xlsx_bytes: bytes, *, firewall: XlsxFirewallResult | None = None
) -> ParsedWorkbook:
    """Parses visible worksheets/cells strictly excluding firewall-quarantined targets."""
    fw = firewall or inspect_xlsx_security(xlsx_bytes)
    wb = ParsedWorkbook(firewall=fw)
    if any(f.category == "ZIP_BOMB_OR_MALFORMED_ARCHIVE" for f in fw.findings):
        return wb

    with zipfile.ZipFile(io.BytesIO(xlsx_bytes), "r") as zf:
        names = set(zf.namelist())
        kinds = read_number_kinds(zf, names)
        wb.from_1904 = counts_from_1904(
            parse_safe_xml(zf.read("xl/workbook.xml"), "xl/workbook.xml")
        )
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in names:
            ss_root = parse_safe_xml(
                zf.read("xl/sharedStrings.xml"), "xl/sharedStrings.xml"
            )
            for si in ss_root.findall(f"{{{MAIN_NS}}}si"):
                shared_strings.append(
                    "".join(t.text or "" for t in si.iter(f"{{{MAIN_NS}}}t"))
                )

        for sheet_name, state, target in _resolve_sheet_targets(zf, names):
            if (
                sheet_name in fw.hidden_sheets
                or state.lower() in {"hidden", "veryhidden"}
                or target not in names
            ):
                continue
            sroot = parse_safe_xml(zf.read(target), target)
            sheet = ParsedSheet(name=sheet_name)
            h_rows = fw.hidden_rows.get(sheet_name, set())
            h_cols = fw.hidden_cols.get(sheet_name, set())
            b_cells = fw.blocked_cells.get(sheet_name, set())

            prev_r = 0
            for row_el in sroot.findall(f".//{{{MAIN_NS}}}row"):
                r_raw = row_el.get("r")
                cur_r = int(r_raw) if (r_raw and r_raw.isdigit()) else prev_r + 1
                prev_r = cur_r
                if cur_r in h_rows:
                    continue
                for c_el in row_el.findall(f"{{{MAIN_NS}}}c"):
                    ref = (c_el.get("r") or "").upper()
                    if not ref or ref in b_cells:
                        continue
                    try:
                        col_i, row_i = parse_cell_ref(ref)
                    except ValueError:
                        continue
                    if row_i in h_rows or col_i in h_cols:
                        continue
                    ctype, style = c_el.get("t", ""), c_el.get("s", "")
                    f_el = c_el.find(f"{{{MAIN_NS}}}f")
                    v_el = c_el.find(f"{{{MAIN_NS}}}v")
                    is_el = c_el.find(f"{{{MAIN_NS}}}is")
                    formula = (
                        (f_el.text or "").strip()
                        if f_el is not None and f_el.text
                        else None
                    )
                    raw_scalar: Decimal | str | bool | None = None
                    if (
                        ctype == "s"
                        and v_el is not None
                        and (v_el.text or "").isdigit()
                    ):
                        idx = int(v_el.text or "0")
                        raw_scalar = (
                            shared_strings[idx] if idx < len(shared_strings) else ""
                        )
                    elif ctype == "inlineStr" and is_el is not None:
                        raw_scalar = "".join(
                            t.text or "" for t in is_el.iter(f"{{{MAIN_NS}}}t")
                        )
                    elif v_el is not None:
                        raw_scalar = _coerce_scalar(v_el.text, ctype)
                    sheet.cells[ref] = ParsedCell(
                        ref=ref,
                        col=col_i,
                        row=row_i,
                        raw_value=None if formula else raw_scalar,
                        formula=formula,
                        cached_value=raw_scalar if formula else None,
                        kind=kinds.get(int(style), "") if style.isdigit() else "",
                    )
                    sheet.max_row = max(sheet.max_row, row_i)
                    sheet.max_col = max(sheet.max_col, col_i)

            wb.sheets[sheet_name] = sheet
            wb.sheet_order.append(sheet_name)
    return wb


__all__ = [
    "ParsedCell",
    "ParsedSheet",
    "ParsedWorkbook",
    "col_letters_to_index",
    "expand_range_ref",
    "index_to_col_letters",
    "parse_cell_ref",
    "parse_xlsx_workbook",
]
