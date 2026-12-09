"""Inspects .xlsx styles.xml, sharedStrings.xml, comments, and threadedComments."""

from __future__ import annotations

import zipfile

from lexgraph_lah.schemas.domain import DocumentSecurityFinding, RiskSeverity
from lexgraph_lah.security.doc_firewall import (
    _filter_visible_line_for_ipi,
    _is_near_white_hex,
)
from lexgraph_lah.spreadsheet.xlsx_firewall_rules import (
    MAIN_NS,
    add_xlsx_finding,
    detect_formula_injection,
    parse_safe_xml,
)


def extract_hidden_style_ids(
    zf: zipfile.ZipFile, names: set[str]
) -> tuple[set[int], dict[int, str]]:
    """Parses `xl/styles.xml` and flags near-white or micro/zero-size font style IDs."""
    if "xl/styles.xml" not in names:
        return set(), {}
    root = parse_safe_xml(zf.read("xl/styles.xml"), "xl/styles.xml")
    bad_fonts: dict[int, str] = {}
    fonts_el = root.find(f"{{{MAIN_NS}}}fonts")
    if fonts_el is not None:
        for idx, font in enumerate(fonts_el.findall(f"{{{MAIN_NS}}}font")):
            sz_el = font.find(f"{{{MAIN_NS}}}sz")
            if sz_el is not None:
                try:
                    if float(sz_el.get("val", "11")) <= 1.0:
                        bad_fonts[idx] = "HIDDEN_FONT_SIZE"
                except ValueError:
                    pass
            col_el = font.find(f"{{{MAIN_NS}}}color")
            if col_el is not None:
                rgb = (col_el.get("rgb") or "").strip().upper()
                hex6 = rgb[-6:] if len(rgb) == 8 else rgb
                if (len(rgb) == 8 and rgb.startswith("00")) or _is_near_white_hex(hex6):
                    bad_fonts[idx] = "NEAR_WHITE_TEXT"

    hidden_styles: set[int] = set()
    reasons: dict[int, str] = {}
    xfs_el = root.find(f"{{{MAIN_NS}}}cellXfs")
    if xfs_el is not None:
        for s_idx, xf in enumerate(xfs_el.findall(f"{{{MAIN_NS}}}xf")):
            try:
                fid = int(xf.get("fontId", "-1"))
            except ValueError:
                continue
            if fid in bad_fonts:
                hidden_styles.add(s_idx)
                reasons[s_idx] = bad_fonts[fid]
    return hidden_styles, reasons


def scan_shared_strings_and_comments(
    zf: zipfile.ZipFile,
    names: list[str],
    findings: list[DocumentSecurityFinding],
    quarantined: list[str],
) -> tuple[list[str], set[int]]:
    """Inspects `xl/sharedStrings.xml`, comments, and threadedComments for IPI/DDE."""
    strings: list[str] = []
    bad_idx: set[int] = set()
    if "xl/sharedStrings.xml" in names:
        ss_root = parse_safe_xml(
            zf.read("xl/sharedStrings.xml"), "xl/sharedStrings.xml"
        )
        for idx, si in enumerate(ss_root.findall(f"{{{MAIN_NS}}}si")):
            raw = "".join(t.text or "" for t in si.iter(f"{{{MAIN_NS}}}t"))
            strings.append(raw)
            if inj := detect_formula_injection(raw):
                add_xlsx_finding(
                    findings,
                    quarantined,
                    category="FORMULA_INJECTION",
                    severity=RiskSeverity.CRITICAL,
                    location=f"xl/sharedStrings.xml:si[{idx}]",
                    excerpt=raw,
                    rationale=inj,
                )
                bad_idx.add(idx)
            before = len(findings)
            _filter_visible_line_for_ipi(
                raw,
                source_format="xlsx",
                location=f"xl/sharedStrings.xml:si[{idx}]",
                findings=findings,
                quarantined=quarantined,
            )
            if len(findings) > before:
                bad_idx.add(idx)

    for pname in names:
        low = pname.lower()
        if low.startswith(("xl/comments", "xl/threadedcomments/")) and low.endswith(
            ".xml"
        ):
            croot = parse_safe_xml(zf.read(pname), pname)
            for c_idx, elem in enumerate(croot.iter()):
                tag = elem.tag.rsplit("}", 1)[-1].lower()
                if tag in {"text", "threadedcomment"}:
                    txt = "".join(str(x) for x in elem.itertext()).strip()
                elif elem.text and elem.text.strip():
                    txt = elem.text.strip()
                else:
                    continue
                if not txt:
                    continue
                if inj := detect_formula_injection(txt):
                    add_xlsx_finding(
                        findings,
                        quarantined,
                        category="FORMULA_INJECTION",
                        severity=RiskSeverity.CRITICAL,
                        location=f"{pname}:node[{c_idx}]",
                        excerpt=txt,
                        rationale=inj,
                    )
                _filter_visible_line_for_ipi(
                    txt,
                    source_format="xlsx",
                    location=f"{pname}:node[{c_idx}]",
                    findings=findings,
                    quarantined=quarantined,
                )
    return strings, bad_idx
