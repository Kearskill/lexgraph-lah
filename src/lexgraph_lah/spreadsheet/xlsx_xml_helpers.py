"""Minimal lxml OpenXML .xlsx package synthesis primitives (no openpyxl/xlsxwriter)."""

from __future__ import annotations

import io
import zipfile
from decimal import Decimal
from typing import Any, cast

from lxml import etree

from lexgraph_lah.spreadsheet.xlsx_parser import index_to_col_letters

MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"

CellSpec = str | int | float | Decimal | tuple[str, str]


def _xml_bytes(elem: etree._Element) -> bytes:
    return etree.tostring(elem, xml_declaration=True, encoding="UTF-8", standalone=True)


def _ns_el(tag: str, nsmap: dict[str | None, str]) -> etree._Element:
    return etree.Element(tag, nsmap=cast(Any, nsmap))


def build_sheet_xml(rows: list[list[CellSpec]]) -> bytes:
    """Serializes rows of scalars or `(formula, cached_val)` tuples into worksheet XML."""
    ws = _ns_el(f"{{{MAIN_NS}}}worksheet", {None: MAIN_NS})
    sd = etree.SubElement(ws, f"{{{MAIN_NS}}}sheetData")
    for r_idx, row in enumerate(rows, start=1):
        row_el = etree.SubElement(sd, f"{{{MAIN_NS}}}row", r=str(r_idx))
        for c_idx, val in enumerate(row, start=1):
            coord = f"{index_to_col_letters(c_idx)}{r_idx}"
            if isinstance(val, tuple) and len(val) == 2 and val[0].startswith("="):
                c_el = etree.SubElement(row_el, f"{{{MAIN_NS}}}c", r=coord)
                f_el = etree.SubElement(c_el, f"{{{MAIN_NS}}}f")
                f_el.text = val[0][1:]
                v_el = etree.SubElement(c_el, f"{{{MAIN_NS}}}v")
                v_el.text = str(val[1])
            elif isinstance(val, (int, float, Decimal)) and not isinstance(val, bool):
                c_el = etree.SubElement(row_el, f"{{{MAIN_NS}}}c", r=coord)
                v_el = etree.SubElement(c_el, f"{{{MAIN_NS}}}v")
                v_el.text = str(val)
            else:
                c_el = etree.SubElement(
                    row_el, f"{{{MAIN_NS}}}c", r=coord, t="inlineStr"
                )
                is_el = etree.SubElement(c_el, f"{{{MAIN_NS}}}is")
                t_el = etree.SubElement(is_el, f"{{{MAIN_NS}}}t")
                t_el.text = str(val) if val is not None else ""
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

    styles = _ns_el(f"{{{MAIN_NS}}}styleSheet", {None: MAIN_NS})
    fonts = etree.SubElement(styles, f"{{{MAIN_NS}}}fonts", count="1")
    font = etree.SubElement(fonts, f"{{{MAIN_NS}}}font")
    etree.SubElement(font, f"{{{MAIN_NS}}}sz", val="11")
    etree.SubElement(font, f"{{{MAIN_NS}}}color", rgb="FF0F172A")
    xfs = etree.SubElement(styles, f"{{{MAIN_NS}}}cellXfs", count="1")
    etree.SubElement(xfs, f"{{{MAIN_NS}}}xf", fontId="0")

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
        zf.writestr("xl/styles.xml", _xml_bytes(styles))
    return buf.getvalue()
