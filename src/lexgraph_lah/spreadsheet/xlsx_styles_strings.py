"""Inspects .xlsx styles.xml, sharedStrings.xml, comments, and threadedComments."""

from __future__ import annotations

import zipfile

from lxml import etree

from lexgraph_lah.schemas.domain import DocumentSecurityFinding, RiskSeverity
from lexgraph_lah.security.doc_firewall import _filter_visible_line_for_ipi
from lexgraph_lah.security.word_visibility import blends_in
from lexgraph_lah.spreadsheet.xlsx_firewall_rules import (
    MAIN_NS,
    add_xlsx_finding,
    detect_formula_injection,
    parse_safe_xml,
)

_NS = f"{{{MAIN_NS}}}"
_WHITE = "FFFFFF"


def _colour(el: etree._Element | None) -> str | None:
    """A colour as RRGGBB, or None when it comes from a theme we do not read."""
    if el is None:
        return None
    rgb = (el.get("rgb") or "").strip().upper()
    if len(rgb) in {6, 8}:
        return rgb[-6:]  # Excel ignores the transparency byte in front
    white = el.get("indexed") in {"1", "9"} or (
        el.get("theme") == "0" and float(el.get("tint") or 0) == 0
    )
    return _WHITE if white else None


def _is_tiny(font: etree._Element) -> bool:
    size = font.find(f"{_NS}sz")
    try:
        return size is not None and float(size.get("val", "11")) <= 1.0
    except ValueError:
        return False


def _background(fill: etree._Element | None) -> str | None:
    """The colour behind the text; None when it is some colour we cannot tell."""
    if fill is None:
        return _WHITE
    pattern = fill.find(f"{_NS}patternFill")
    if pattern is None:
        return None
    if pattern.get("patternType", "none") != "solid":
        return _WHITE
    return _colour(pattern.find(f"{_NS}fgColor"))


def extract_hidden_style_ids(
    zf: zipfile.ZipFile, names: set[str]
) -> tuple[set[int], dict[int, str]]:
    """Finds the cell styles nobody can read: tiny text, or text in its background's colour."""
    if "xl/styles.xml" not in names:
        return set(), {}
    root = parse_safe_xml(zf.read("xl/styles.xml"), "xl/styles.xml")
    fonts = root.findall(f"{_NS}fonts/{_NS}font")
    fills = root.findall(f"{_NS}fills/{_NS}fill")

    def pick(items: list[etree._Element], idx: str | None) -> etree._Element | None:
        number = int(idx) if (idx or "").isdigit() else -1  # type: ignore[arg-type]
        return items[number] if 0 <= number < len(items) else None

    reasons: dict[int, str] = {}
    for s_idx, xf in enumerate(root.findall(f"{_NS}cellXfs/{_NS}xf")):
        if (font := pick(fonts, xf.get("fontId"))) is None:
            continue
        behind = _background(pick(fills, xf.get("fillId")))
        if blends_in(_colour(font.find(f"{_NS}color")), behind):
            reasons[s_idx] = "NEAR_WHITE_TEXT"
        elif _is_tiny(font):
            reasons[s_idx] = "HIDDEN_FONT_SIZE"
    return set(reasons), reasons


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
