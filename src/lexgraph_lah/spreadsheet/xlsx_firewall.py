"""Zero-token adversarial OpenXML .xlsx pre-AST firewall entry point."""

from __future__ import annotations

import io
import posixpath
import zipfile

from lexgraph_lah.schemas.domain import RiskSeverity
from lexgraph_lah.security.doc_firewall import ZipBombError, validate_zip_archive_safety
from lexgraph_lah.spreadsheet.xlsx_firewall_rules import (
    MAIN_NS,
    REL_NS,
    XlsxFirewallResult,
    add_xlsx_finding,
    parse_safe_xml,
)
from lexgraph_lah.spreadsheet.xlsx_sheet_guard import inspect_sheet_xml
from lexgraph_lah.spreadsheet.xlsx_styles_strings import (
    extract_hidden_style_ids,
    scan_shared_strings_and_comments,
)

_PKG_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"


def _resolve_sheet_targets(
    zf: zipfile.ZipFile, names: set[str]
) -> list[tuple[str, str, str]]:
    wb_root = parse_safe_xml(zf.read("xl/workbook.xml"), "xl/workbook.xml")
    rid_to_target: dict[str, str] = {}
    if "xl/_rels/workbook.xml.rels" in names:
        rels_root = parse_safe_xml(
            zf.read("xl/_rels/workbook.xml.rels"), "xl/_rels/workbook.xml.rels"
        )
        for rel in rels_root.findall(f"{{{_PKG_REL_NS}}}Relationship"):
            rid = rel.get("Id", "")
            tgt = rel.get("Target", "").lstrip("/")
            if tgt and not tgt.startswith("xl/"):
                tgt = f"xl/{tgt}"
            tgt = posixpath.normpath(tgt) if tgt else ""
            if rid and tgt:
                rid_to_target[rid] = tgt
    out: list[tuple[str, str, str]] = []
    sheets_el = wb_root.find(f"{{{MAIN_NS}}}sheets")
    if sheets_el is None:
        return out
    for idx, sh in enumerate(sheets_el.findall(f"{{{MAIN_NS}}}sheet"), start=1):
        name = sh.get("name") or f"Sheet{idx}"
        state = (sh.get("state") or "visible").strip()
        rid = sh.get(f"{{{REL_NS}}}id") or ""
        target = rid_to_target.get(rid, f"xl/worksheets/sheet{idx}.xml")
        out.append((name, state, target))
    return out


def inspect_xlsx_security(xlsx_bytes: bytes) -> XlsxFirewallResult:
    """Validates ZIP safety, XML ceilings, hidden sheets/rows/cols/styles, links, macros, DDE & IPI."""
    res = XlsxFirewallResult(sanitized_text="")
    try:
        validate_zip_archive_safety(xlsx_bytes)
    except ZipBombError as exc:
        add_xlsx_finding(
            res.findings,
            res.quarantined,
            category="ZIP_BOMB_OR_MALFORMED_ARCHIVE",
            severity=RiskSeverity.CRITICAL,
            location="archive.xlsx",
            excerpt="[Quarantined .xlsx ZIP bomb / traversal archive]",
            rationale=str(exc),
        )
        return res

    try:
        zf = zipfile.ZipFile(io.BytesIO(xlsx_bytes), "r")
    except zipfile.BadZipFile as exc:
        raise ValueError("Invalid .xlsx archive") from exc

    with zf:
        names = sorted(zf.namelist())
        name_set = set(names)
        if "xl/workbook.xml" not in name_set:
            raise ValueError("Invalid .xlsx archive: missing xl/workbook.xml")

        for pname in names:
            low = pname.lower()
            if "vbaproject" in low or low.endswith(".bin"):
                add_xlsx_finding(
                    res.findings,
                    res.quarantined,
                    category="MACRO_OR_EMBEDDED",
                    severity=RiskSeverity.CRITICAL,
                    location=pname,
                    excerpt=f"[Quarantined macro/binary: {pname}]",
                    rationale="Embedded VBA macro payload detected inside .xlsx workbook.",
                )
            elif low.startswith("xl/externallinks/"):
                add_xlsx_finding(
                    res.findings,
                    res.quarantined,
                    category="EXTERNAL_WORKBOOK_LINK",
                    severity=RiskSeverity.HIGH,
                    location=pname,
                    excerpt=f"[Quarantined external workbook link: {pname}]",
                    rationale="External workbook link quarantined to block remote data exfiltration.",
                )

        hidden_styles, style_reasons = extract_hidden_style_ids(zf, name_set)
        res.hidden_style_ids = hidden_styles
        shared_strings, bad_ss_idx = scan_shared_strings_and_comments(
            zf, names, res.findings, res.quarantined
        )

        all_lines: list[str] = []
        for sheet_name, state, target in _resolve_sheet_targets(zf, name_set):
            if state.lower() in {"hidden", "veryhidden"}:
                res.hidden_sheets.add(sheet_name)
                add_xlsx_finding(
                    res.findings,
                    res.quarantined,
                    category="HIDDEN_XLSX_SHEET",
                    severity=RiskSeverity.CRITICAL,
                    location=f"xl/workbook.xml:{sheet_name}",
                    excerpt=f"Sheet '{sheet_name}' state='{state}'",
                    rationale=f"Spreadsheet tab '{sheet_name}' is marked {state} and quarantined.",
                )
                continue
            if target not in name_set:
                continue
            sroot = parse_safe_xml(zf.read(target), target)
            all_lines.append(f"Schedule {sheet_name}:")
            all_lines.extend(
                inspect_sheet_xml(
                    sheet_name,
                    target,
                    sroot,
                    shared_strings=shared_strings,
                    bad_ss_idx=bad_ss_idx,
                    hidden_style_ids=hidden_styles,
                    style_reasons=style_reasons,
                    findings=res.findings,
                    quarantined=res.quarantined,
                    res=res,
                )
            )
        res.sanitized_text = "\n".join(ln for ln in all_lines if ln.strip())
    return res
