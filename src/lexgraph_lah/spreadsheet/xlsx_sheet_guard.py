"""Worksheet-level hidden row/col, font-style, formula-injection & IPI guard."""

from __future__ import annotations

from lxml import etree

from lexgraph_lah.schemas.domain import DocumentSecurityFinding, RiskSeverity
from lexgraph_lah.security.doc_firewall import _filter_visible_line_for_ipi
from lexgraph_lah.spreadsheet.xlsx_coords import parse_cell_ref
from lexgraph_lah.spreadsheet.xlsx_firewall_rules import (
    MAIN_NS,
    XlsxFirewallResult,
    add_xlsx_finding,
    detect_formula_injection,
)


def _col_range_hidden(col_el: etree._Element) -> range:
    try:
        cmin = int(col_el.get("min", "0"))
        cmax = min(int(col_el.get("max", str(cmin))), 16384)
    except ValueError:
        return range(0)
    is_hid = col_el.get("hidden") in {"1", "true"}
    try:
        zero_w = (
            col_el.get("width") is not None and float(col_el.get("width", "1")) <= 0.0
        )
    except ValueError:
        zero_w = False
    return range(cmin, cmax + 1) if (is_hid or zero_w) and cmin >= 1 else range(0)


def _row_is_hidden(row_el: etree._Element, default_idx: int) -> tuple[bool, int | None]:
    try:
        r_attr = row_el.get("r")
        r_idx = int(r_attr) if r_attr else default_idx
    except ValueError:
        return False, None
    is_hid = row_el.get("hidden") in {"1", "true"}
    try:
        zero_ht = row_el.get("ht") is not None and float(row_el.get("ht", "1")) <= 0.0
    except ValueError:
        zero_ht = False
    return (is_hid or zero_ht), r_idx


def inspect_sheet_xml(
    sheet_name: str,
    target: str,
    sroot: etree._Element,
    *,
    shared_strings: list[str],
    bad_ss_idx: set[int],
    hidden_style_ids: set[int],
    style_reasons: dict[int, str],
    findings: list[DocumentSecurityFinding],
    quarantined: list[str],
    res: XlsxFirewallResult,
) -> list[str]:
    """Quarantines hidden rows/cols, bad cell styles, DDE formulas & IPI in one sheet."""
    visible_lines: list[str] = []
    h_cols = res.hidden_cols.setdefault(sheet_name, set())
    h_rows = res.hidden_rows.setdefault(sheet_name, set())
    b_cells = res.blocked_cells.setdefault(sheet_name, set())

    for col_el in sroot.findall(f".//{{{MAIN_NS}}}col"):
        cr = _col_range_hidden(col_el)
        if cr:
            h_cols.update(cr)
            add_xlsx_finding(
                findings,
                quarantined,
                category="HIDDEN_XLSX_ROW_COL",
                severity=RiskSeverity.HIGH,
                location=f"{target}:cols[{cr.start}-{cr.stop - 1}]",
                excerpt=f"Hidden/zero-width columns in '{sheet_name}'",
                rationale="Hidden or zero-width column detected and quarantined.",
            )

    prev_row = 0
    for row_el in sroot.findall(f".//{{{MAIN_NS}}}row"):
        is_hid_row, r_idx = _row_is_hidden(row_el, prev_row + 1)
        if r_idx is not None:
            prev_row = r_idx
        if is_hid_row and r_idx:
            h_rows.add(r_idx)
            add_xlsx_finding(
                findings,
                quarantined,
                category="HIDDEN_XLSX_ROW_COL",
                severity=RiskSeverity.HIGH,
                location=f"{target}:row[{r_idx}]",
                excerpt=f"Hidden/zero-height row {r_idx} in '{sheet_name}'",
                rationale="Hidden or zero-height row detected and quarantined.",
            )
            continue

        row_vals: list[str] = []
        for c_el in row_el.findall(f"{{{MAIN_NS}}}c"):
            ref = (c_el.get("r") or "").upper()
            style_id = (
                int(c_el.get("s", "-1")) if (c_el.get("s") or "").isdigit() else -1
            )
            ctype = c_el.get("t", "")
            if ref and h_cols:
                try:
                    col_idx, _ = parse_cell_ref(ref)
                    if col_idx in h_cols:
                        b_cells.add(ref)
                        continue
                except ValueError:
                    pass
            f_el = c_el.find(f"{{{MAIN_NS}}}f")
            v_el = c_el.find(f"{{{MAIN_NS}}}v")
            is_el = c_el.find(f"{{{MAIN_NS}}}is")

            raw_val = ""
            if ctype == "s" and v_el is not None and (v_el.text or "").isdigit():
                s_idx = int(v_el.text or "0")
                if s_idx in bad_ss_idx:
                    b_cells.add(ref)
                    continue
                raw_val = shared_strings[s_idx] if s_idx < len(shared_strings) else ""
            elif ctype == "inlineStr" and is_el is not None:
                raw_val = "".join(t.text or "" for t in is_el.iter(f"{{{MAIN_NS}}}t"))
            elif v_el is not None and v_el.text:
                raw_val = v_el.text

            f_txt = (f_el.text or "").strip() if f_el is not None and f_el.text else ""
            if f_txt:
                norm_f = (
                    f_txt if f_txt.startswith(("=", "+", "-", "@")) else f"={f_txt}"
                )
                if inj := detect_formula_injection(norm_f):
                    add_xlsx_finding(
                        findings,
                        quarantined,
                        category="FORMULA_INJECTION",
                        severity=RiskSeverity.CRITICAL,
                        location=f"{target}:{ref}",
                        excerpt=f_txt,
                        rationale=inj,
                    )
                    b_cells.add(ref)
                    continue

            if inj := detect_formula_injection(raw_val):
                add_xlsx_finding(
                    findings,
                    quarantined,
                    category="FORMULA_INJECTION",
                    severity=RiskSeverity.CRITICAL,
                    location=f"{target}:{ref}",
                    excerpt=raw_val,
                    rationale=inj,
                )
                b_cells.add(ref)
                continue

            if style_id in hidden_style_ids and raw_val.strip():
                cat = style_reasons.get(style_id, "HIDDEN_FONT_SIZE")
                add_xlsx_finding(
                    findings,
                    quarantined,
                    category=cat,
                    severity=RiskSeverity.HIGH,
                    location=f"{target}:{ref}",
                    excerpt=raw_val,
                    rationale=f"Hidden/near-white or micro-font cell text quarantined ({cat}).",
                )
                b_cells.add(ref)
                continue

            if raw_val:
                cleaned = _filter_visible_line_for_ipi(
                    raw_val,
                    source_format="xlsx",
                    location=f"{target}:{ref}",
                    findings=findings,
                    quarantined=quarantined,
                )
                if cleaned:
                    row_vals.append(cleaned)
        if row_vals:
            visible_lines.append(" | ".join(row_vals))
    return visible_lines
