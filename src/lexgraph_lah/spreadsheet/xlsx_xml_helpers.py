"""Minimal lxml OpenXML .xlsx package synthesis primitives (no openpyxl/xlsxwriter)."""

from __future__ import annotations

import io
import zipfile
from decimal import Decimal
from typing import Any, cast

from lxml import etree

from lexgraph_lah.spreadsheet.xlsx_coords import index_to_col_letters
from lexgraph_lah.spreadsheet.xlsx_numbers import Figure, NumberKind

MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"

CellSpec = str | int | float | Decimal | Figure | tuple[str, str]
# Cell styles by position, with the built-in Excel format that shows each kind.
_STYLES: dict[NumberKind, int] = {
    "": 0,
    "date": 14,
    "datetime": 22,
    "time": 20,
    "percent": 10,
}
_MAX_WIDTH = 60
_WRAPPED = str(len(_STYLES))  # the style after them breaks long text into lines
_STYLES_XML = "".join(
    [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        f'<styleSheet xmlns="{MAIN_NS}"><fonts count="1"><font><sz val="11"/>',
        '<color rgb="FF0F172A"/><name val="Calibri"/></font></fonts>',
        '<fills count="2"><fill><patternFill patternType="none"/></fill>',
        '<fill><patternFill patternType="gray125"/></fill></fills>',
        '<borders count="1"><border/></borders>',
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0"/></cellStyleXfs>',
        f'<cellXfs count="{len(_STYLES) + 1}">',
        *(
            f'<xf numFmtId="{fmt}" fontId="0" fillId="0" applyNumberFormat="1"/>'
            for fmt in _STYLES.values()
        ),
        '<xf numFmtId="0" fontId="0" fillId="0" applyAlignment="1">',
        '<alignment vertical="top" wrapText="1"/></xf></cellXfs><cellStyles count="1">',
        '<cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>',
    ]
)


def _xml_bytes(elem: etree._Element) -> bytes:
    return etree.tostring(elem, xml_declaration=True, encoding="UTF-8", standalone=True)


def _ns_el(tag: str, nsmap: dict[str | None, str]) -> etree._Element:
    return etree.Element(tag, nsmap=cast(Any, nsmap))


def _shown(val: CellSpec) -> str:
    return str(
        val[0] if isinstance(val, Figure) else val[1] if isinstance(val, tuple) else val
    )


def _column_widths(rows: list[list[CellSpec]]) -> list[int]:
    """Wide enough for the longest text of each column, within reason."""
    longest = [0] * max((len(row) for row in rows), default=0)
    for row in rows:
        for col, val in enumerate(row):
            longest[col] = max(longest[col], len(_shown(val)))
    return [min(max(size + 2, 10), _MAX_WIDTH) for size in longest]


def build_sheet_xml(rows: list[list[CellSpec]]) -> bytes:
    """Serializes rows of scalars, figures or `(formula, cached_val)` tuples into worksheet XML."""
    ws = _ns_el(f"{{{MAIN_NS}}}worksheet", {None: MAIN_NS})
    if widths := _column_widths(rows):
        cols = etree.SubElement(ws, f"{{{MAIN_NS}}}cols")
        for number, width in enumerate(widths, start=1):
            attrs = {"min": number, "max": number, "width": width, "customWidth": 1}
            etree.SubElement(
                cols, f"{{{MAIN_NS}}}col", {k: str(v) for k, v in attrs.items()}
            )
    sd = etree.SubElement(ws, f"{{{MAIN_NS}}}sheetData")
    for r_idx, row in enumerate(rows, start=1):
        row_el = etree.SubElement(sd, f"{{{MAIN_NS}}}row", r=str(r_idx))
        for c_idx, val in enumerate(row, start=1):
            coord = f"{index_to_col_letters(c_idx)}{r_idx}"
            c_el = etree.SubElement(row_el, f"{{{MAIN_NS}}}c", r=coord)
            is_formula = isinstance(val, tuple) and str(val[0]).startswith("=")
            if isinstance(val, Figure):
                c_el.set("s", str(list(_STYLES).index(val.kind)))
            elif is_formula:
                etree.SubElement(c_el, f"{{{MAIN_NS}}}f").text = str(val[0])[1:]  # type: ignore[index]
            elif not isinstance(val, (int, float, Decimal)) or isinstance(val, bool):
                text = "" if val is None else str(val)
                c_el.set("t", "inlineStr")
                if len(text) > _MAX_WIDTH:
                    c_el.set("s", _WRAPPED)
                is_el = etree.SubElement(c_el, f"{{{MAIN_NS}}}is")
                etree.SubElement(is_el, f"{{{MAIN_NS}}}t").text = text
                continue
            etree.SubElement(c_el, f"{{{MAIN_NS}}}v").text = _shown(val)
    return _xml_bytes(ws)


def assemble_xlsx_bytes(sheets: list[tuple[str, list[list[CellSpec]]]]) -> bytes:
    """Assembles a valid multi-sheet OpenXML `.xlsx` ZIP archive via lxml."""
    ct = _ns_el(f"{{{CT_NS}}}Types", {None: CT_NS})
    etree.SubElement(
        ct,
        f"{{{CT_NS}}}Default",
        Extension="rels",
        ContentType="application/vnd.openxmlformats-package.relationships+xml",
    )
    etree.SubElement(
        ct, f"{{{CT_NS}}}Default", Extension="xml", ContentType="application/xml"
    )
    etree.SubElement(
        ct,
        f"{{{CT_NS}}}Override",
        PartName="/xl/workbook.xml",
        ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
    )
    etree.SubElement(
        ct,
        f"{{{CT_NS}}}Override",
        PartName="/xl/styles.xml",
        ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml",
    )

    rels = _ns_el(f"{{{PKG_REL_NS}}}Relationships", {None: PKG_REL_NS})
    etree.SubElement(
        rels,
        f"{{{PKG_REL_NS}}}Relationship",
        Id="rId1",
        Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument",
        Target="xl/workbook.xml",
    )

    wb = _ns_el(f"{{{MAIN_NS}}}workbook", {None: MAIN_NS, "r": REL_NS})
    sh_list = etree.SubElement(wb, f"{{{MAIN_NS}}}sheets")
    wb_rels = _ns_el(f"{{{PKG_REL_NS}}}Relationships", {None: PKG_REL_NS})

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for idx, (name, rows) in enumerate(sheets, start=1):
            part = f"/xl/worksheets/sheet{idx}.xml"
            etree.SubElement(
                ct,
                f"{{{CT_NS}}}Override",
                PartName=part,
                ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml",
            )
            rid = f"rId{idx}"
            sh_el = etree.SubElement(
                sh_list, f"{{{MAIN_NS}}}sheet", name=name[:31], sheetId=str(idx)
            )
            sh_el.set(f"{{{REL_NS}}}id", rid)
            etree.SubElement(
                wb_rels,
                f"{{{PKG_REL_NS}}}Relationship",
                Id=rid,
                Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet",
                Target=f"worksheets/sheet{idx}.xml",
            )
            zf.writestr(f"xl/worksheets/sheet{idx}.xml", build_sheet_xml(rows))
        etree.SubElement(
            wb_rels,
            f"{{{PKG_REL_NS}}}Relationship",
            Id=f"rId{len(sheets) + 1}",
            Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles",
            Target="styles.xml",
        )
        zf.writestr("[Content_Types].xml", _xml_bytes(ct))
        zf.writestr("_rels/.rels", _xml_bytes(rels))
        zf.writestr("xl/workbook.xml", _xml_bytes(wb))
        zf.writestr("xl/_rels/workbook.xml.rels", _xml_bytes(wb_rels))
        zf.writestr("xl/styles.xml", _STYLES_XML)
    return buf.getvalue()
