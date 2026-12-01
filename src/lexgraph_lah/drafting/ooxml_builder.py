"""
Deterministic Zero-Token OOXML (.docx) Synthesis & Validation Engine (`lxml.etree`).

Constructs well-formed OOXML packages from scratch with:
  - `[Content_Types].xml`
  - `_rels/.rels` & `word/_rels/document.xml.rels` (zero external hyperlinks/macros)
  - `docProps/core.xml`
  - `word/styles.xml` (Light Legal Paper palette: #0F4C81 headings, #0F172A body, tabular mono)
  - `word/numbering.xml` (multi-level legal clause numbering: 1., 1.1, (a))
  - `word/header1.xml` & `word/footer1.xml`
  - `word/document.xml` (clauses, side-by-side EN/BM `<w:tbl>` schedules, Ed25519 attestation block)
"""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from typing import Any, cast

from lxml import etree

from lexgraph_lah.security.doc_firewall import scan_document_security

_W_URI = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_R_URI = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_XML_URI = "http://www.w3.org/XML/1998/namespace"
_REL_URI = "http://schemas.openxmlformats.org/package/2006/relationships"
_CT_URI = "http://schemas.openxmlformats.org/package/2006/content-types"
_CP_URI = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
_DC_URI = "http://purl.org/dc/elements/1.1/"

_W = f"{{{_W_URI}}}"
_R = f"{{{_R_URI}}}"
_XML = f"{{{_XML_URI}}}"

_FIXED_ZIP_DT = (2026, 1, 1, 0, 0, 0)
_ILLEGAL_XML_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")

REQUIRED_OOXML_PARTS: tuple[str, ...] = (
    "[Content_Types].xml",
    "_rels/.rels",
    "docProps/core.xml",
    "word/_rels/document.xml.rels",
    "word/document.xml",
    "word/styles.xml",
    "word/numbering.xml",
    "word/header1.xml",
    "word/footer1.xml",
)


def xml_safe(text: str) -> str:
    """Strips illegal XML 1.0 control characters while preserving legal punctuation."""
    cleaned = _ILLEGAL_XML_RE.sub(" ", text or "")
    return cleaned.replace("\r\n", "\n").replace("\r", "\n")


def _w_el(tag: str, **attrib: str) -> etree._Element:
    elem = etree.Element(f"{_W}{tag}")
    for k, v in attrib.items():
        if k.startswith("r_"):
            elem.set(f"{_R}{k[2:]}", v)
        elif k.startswith("xml_"):
            elem.set(f"{_XML}{k[4:]}", v)
        else:
            elem.set(f"{_W}{k}", v)
    return elem


def _w_sub(parent: etree._Element, tag: str, **attrib: str) -> etree._Element:
    elem = etree.SubElement(parent, f"{_W}{tag}")
    for k, v in attrib.items():
        if k.startswith("r_"):
            elem.set(f"{_R}{k[2:]}", v)
        elif k.startswith("xml_"):
            elem.set(f"{_XML}{k[4:]}", v)
        else:
            elem.set(f"{_W}{k}", v)
    return elem


def _append_run(
    para: etree._Element,
    text: str,
    *,
    bold: bool = False,
    italic: bool = False,
    color_hex: str = "0F172A",
    size_half_pt: int = 20,
    font_name: str = "Calibri",
) -> None:
    """Appends a formatted text run (`size_half_pt >= 18`, dark ink `color_hex`)."""
    safe_sz = max(18, size_half_pt)
    run = _w_sub(para, "r")
    rpr = _w_sub(run, "rPr")
    _w_sub(rpr, "rFonts", ascii=font_name, hAnsi=font_name, cs=font_name)
    if bold:
        _w_sub(rpr, "b")
    if italic:
        _w_sub(rpr, "i")
    _w_sub(rpr, "color", val=color_hex)
    _w_sub(rpr, "sz", val=str(safe_sz))
    _w_sub(rpr, "szCs", val=str(safe_sz))
    t = _w_sub(run, "t", xml_space="preserve")
    t.text = xml_safe(text)


class OOXMLDocumentBuilder:
    """Programmatic OOXML `.docx` assembler using `lxml.etree`."""

    def __init__(
        self,
        *,
        title: str,
        header_text: str,
        footer_text: str,
        author: str = "lexgraph-lah Deterministic Drafting Engine",
    ) -> None:
        self.title = xml_safe(title)
        self.header_text = xml_safe(header_text)
        self.footer_text = xml_safe(footer_text)
        self.author = xml_safe(author)

        nsmap = {"w": _W_URI, "r": _R_URI}
        self._doc = etree.Element(f"{_W}document", nsmap=nsmap)
        self._body = etree.SubElement(self._doc, f"{_W}body")

    def add_title(self, title: str, subtitle: str | None = None) -> None:
        p = _w_sub(self._body, "p")
        ppr = _w_sub(p, "pPr")
        _w_sub(ppr, "pStyle", val="LexTitle")
        _w_sub(ppr, "spacing", before="0", after="120")
        _append_run(p, title, bold=True, color_hex="0F4C81", size_half_pt=30)
        if subtitle:
            ps = _w_sub(self._body, "p")
            ppr_s = _w_sub(ps, "pPr")
            _w_sub(ppr_s, "spacing", before="0", after="160")
            pbdr = _w_sub(ppr_s, "pBdr")
            _w_sub(pbdr, "bottom", val="single", sz="6", space="4", color="CBD5E1")
            _append_run(ps, subtitle, italic=True, color_hex="334155", size_half_pt=20)

    def add_heading(self, text: str, *, level: int = 1) -> None:
        p = _w_sub(self._body, "p")
        ppr = _w_sub(p, "pPr")
        style_id = "Heading1" if level <= 1 else "Heading2"
        _w_sub(ppr, "pStyle", val=style_id)
        _w_sub(ppr, "keepNext")
        _w_sub(ppr, "spacing", before="200" if level <= 1 else "140", after="80")
        _append_run(
            p,
            text,
            bold=True,
            color_hex="0F4C81" if level <= 1 else "1E293B",
            size_half_pt=24 if level <= 1 else 22,
        )

    def add_paragraph(
        self,
        text: str,
        *,
        bold_prefix: str | None = None,
        mono: bool = False,
        color_hex: str = "0F172A",
    ) -> None:
        p = _w_sub(self._body, "p")
        ppr = _w_sub(p, "pPr")
        _w_sub(ppr, "pStyle", val="MonoMeta" if mono else "Normal")
        _w_sub(ppr, "spacing", before="40", after="90", line="260", lineRule="auto")
        font = "Consolas" if mono else "Calibri"
        sz = 18 if mono else 20
        if bold_prefix:
            _append_run(
                p,
                bold_prefix,
                bold=True,
                color_hex="0F4C81",
                size_half_pt=sz,
                font_name=font,
            )
        _append_run(p, text, color_hex=color_hex, size_half_pt=sz, font_name=font)

    def add_numbered_clause(
        self,
        heading: str,
        body_en: str,
        body_bm: str | None = None,
        *,
        level: int = 0,
    ) -> None:
        p = _w_sub(self._body, "p")
        ppr = _w_sub(p, "pPr")
        _w_sub(ppr, "pStyle", val="ClauseItem")
        num_pr = _w_sub(ppr, "numPr")
        _w_sub(num_pr, "ilvl", val=str(max(0, min(2, level))))
        _w_sub(num_pr, "numId", val="1")
        _w_sub(ppr, "spacing", before="120", after="60", line="260", lineRule="auto")
        _append_run(p, f"{heading}: ", bold=True, color_hex="0F4C81", size_half_pt=21)
        _append_run(p, body_en, color_hex="0F172A", size_half_pt=20)
        if body_bm:
            p_bm = _w_sub(self._body, "p")
            ppr_bm = _w_sub(p_bm, "pPr")
            _w_sub(ppr_bm, "ind", left="540")
            _w_sub(
                ppr_bm, "spacing", before="20", after="90", line="250", lineRule="auto"
            )
            _append_run(
                p_bm,
                "[Bahasa Melayu]: ",
                bold=True,
                italic=True,
                color_hex="1E40AF",
                size_half_pt=19,
            )
            _append_run(p_bm, body_bm, color_hex="334155", size_half_pt=19)

    def add_table(
        self,
        headers: list[str],
        rows: list[list[str]],
        *,
        col_widths_dxa: list[int] | None = None,
        mono_columns: set[int] | None = None,
    ) -> None:
        if not headers:
            return
        n_cols = len(headers)
        widths = col_widths_dxa or [max(1400, 9360 // n_cols) for _ in range(n_cols)]
        mono_cols = mono_columns or set()

        tbl = _w_sub(self._body, "tbl")
        tbl_pr = _w_sub(tbl, "tblPr")
        _w_sub(tbl_pr, "tblW", w=str(sum(widths)), type="dxa")
        _w_sub(tbl_pr, "tblLayout", type="fixed")
        borders = _w_sub(tbl_pr, "tblBorders")
        for bname in ("top", "left", "bottom", "right", "insideH", "insideV"):
            _w_sub(borders, bname, val="single", sz="4", space="0", color="CBD5E1")
        cell_mar = _w_sub(tbl_pr, "tblCellMar")
        for side, wval in (
            ("top", "80"),
            ("bottom", "80"),
            ("left", "110"),
            ("right", "110"),
        ):
            _w_sub(cell_mar, side, w=wval, type="dxa")

        grid = _w_sub(tbl, "tblGrid")
        for w_val in widths:
            _w_sub(grid, "gridCol", w=str(w_val))

        # Header row (Light Legal Paper tint fill #EEF4FA with #0F4C81 dark ink)
        hdr_tr = _w_sub(tbl, "tr")
        hdr_trpr = _w_sub(hdr_tr, "trPr")
        _w_sub(hdr_trpr, "tblHeader")
        _w_sub(hdr_trpr, "cantSplit")
        for idx, h_text in enumerate(headers):
            tc = _w_sub(hdr_tr, "tc")
            tcpr = _w_sub(tc, "tcPr")
            _w_sub(tcpr, "tcW", w=str(widths[idx]), type="dxa")
            _w_sub(tcpr, "shd", val="clear", color="auto", fill="EEF4FA")
            p = _w_sub(tc, "p")
            _w_sub(_w_sub(p, "pPr"), "spacing", before="20", after="20")
            _append_run(p, h_text, bold=True, color_hex="0F4C81", size_half_pt=19)

        for r_idx, row in enumerate(rows):
            tr = _w_sub(tbl, "tr")
            _w_sub(_w_sub(tr, "trPr"), "cantSplit")
            fill_hex = "FFFFFF" if r_idx % 2 == 0 else "F8FAFC"
            for c_idx in range(n_cols):
                val = row[c_idx] if c_idx < len(row) else ""
                tc = _w_sub(tr, "tc")
                tcpr = _w_sub(tc, "tcPr")
                _w_sub(tcpr, "tcW", w=str(widths[c_idx]), type="dxa")
                _w_sub(tcpr, "shd", val="clear", color="auto", fill=fill_hex)
                p = _w_sub(tc, "p")
                _w_sub(_w_sub(p, "pPr"), "spacing", before="20", after="20")
                use_mono = c_idx in mono_cols
                _append_run(
                    p,
                    val,
                    color_hex="0F172A",
                    size_half_pt=18,
                    font_name="Consolas" if use_mono else "Calibri",
                )

    def add_attestation_block(
        self,
        *,
        manifest_id: str,
        signature_b64: str,
        signing_key_id: str,
        payload_sha256: str,
        regimes: list[str],
        as_of_date: str,
    ) -> None:
        self.add_heading(
            "Cryptographic Attestation & Provenance Block (Ed25519)", level=2
        )
        self.add_table(
            ["Verification Field", "Deterministic Cryptographic Value"],
            [
                ["Attestation Manifest ID", manifest_id],
                ["Signing Algorithm & Key", f"Ed25519 ({signing_key_id})"],
                ["Signature (Base64)", signature_b64],
                ["Packet / Corpus SHA-256", payload_sha256],
                ["As-Of Date / Regimes", f"{as_of_date} | {', '.join(regimes)}"],
                ["LLM Token Telemetry", "0 tokens ($0.00 USD / RM 0.0000)"],
            ],
            col_widths_dxa=[2800, 6560],
            mono_columns={1},
        )

    def build_bytes(self) -> bytes:
        sect = _w_sub(self._body, "sectPr")
        _w_sub(sect, "headerReference", type="default", r_id="rId3")
        _w_sub(sect, "footerReference", type="default", r_id="rId4")
        _w_sub(sect, "pgSz", w="11906", h="16838")  # A4 portrait
        _w_sub(
            sect,
            "pgMar",
            top="1134",
            right="1134",
            bottom="1134",
            left="1134",
            header="567",
            footer="567",
            gutter="0",
        )

        parts: dict[str, bytes] = {
            "[Content_Types].xml": self._render_content_types(),
            "_rels/.rels": self._render_root_rels(),
            "docProps/core.xml": self._render_core_props(),
            "word/_rels/document.xml.rels": self._render_doc_rels(),
            "word/styles.xml": self._render_styles(),
            "word/numbering.xml": self._render_numbering(),
            "word/header1.xml": self._render_header(),
            "word/footer1.xml": self._render_footer(),
            "word/document.xml": etree.tostring(
                self._doc, encoding="utf-8", xml_declaration=True
            ),
        }

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, payload in parts.items():
                zi = zipfile.ZipInfo(filename=name, date_time=_FIXED_ZIP_DT)
                zi.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(zi, payload)
        return buf.getvalue()

    def _render_content_types(self) -> bytes:
        root = etree.Element("Types", nsmap=cast(Any, {None: _CT_URI}))
        for ext, ctype in (
            ("rels", "application/vnd.openxmlformats-package.relationships+xml"),
            ("xml", "application/xml"),
        ):
            d = etree.SubElement(root, "Default")
            d.set("Extension", ext)
            d.set("ContentType", ctype)
        overrides = (
            (
                "/word/document.xml",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
            ),
            (
                "/word/styles.xml",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml",
            ),
            (
                "/word/numbering.xml",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml",
            ),
            (
                "/word/header1.xml",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml",
            ),
            (
                "/word/footer1.xml",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml",
            ),
            (
                "/docProps/core.xml",
                "application/vnd.openxmlformats-package.core-properties+xml",
            ),
        )
        for pname, ctype in overrides:
            ov = etree.SubElement(root, "Override")
            ov.set("PartName", pname)
            ov.set("ContentType", ctype)
        return etree.tostring(root, encoding="utf-8", xml_declaration=True)

    def _render_root_rels(self) -> bytes:
        root = etree.Element("Relationships", nsmap=cast(Any, {None: _REL_URI}))
        for rid, rtype, target in (
            (
                "rId1",
                "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument",
                "word/document.xml",
            ),
            (
                "rId2",
                "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties",
                "docProps/core.xml",
            ),
        ):
            rel = etree.SubElement(root, "Relationship")
            rel.set("Id", rid)
            rel.set("Type", rtype)
            rel.set("Target", target)
        return etree.tostring(root, encoding="utf-8", xml_declaration=True)

    def _render_core_props(self) -> bytes:
        root = etree.Element(
            f"{{{_CP_URI}}}coreProperties", nsmap={"cp": _CP_URI, "dc": _DC_URI}
        )
        t_el = etree.SubElement(root, f"{{{_DC_URI}}}title")
        t_el.text = self.title
        c_el = etree.SubElement(root, f"{{{_DC_URI}}}creator")
        c_el.text = self.author
        return etree.tostring(root, encoding="utf-8", xml_declaration=True)

    def _render_doc_rels(self) -> bytes:
        root = etree.Element("Relationships", nsmap=cast(Any, {None: _REL_URI}))
        rels = (
            (
                "rId1",
                "http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles",
                "styles.xml",
            ),
            (
                "rId2",
                "http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering",
                "numbering.xml",
            ),
            (
                "rId3",
                "http://schemas.openxmlformats.org/officeDocument/2006/relationships/header",
                "header1.xml",
            ),
            (
                "rId4",
                "http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer",
                "footer1.xml",
            ),
        )
        for rid, rtype, target in rels:
            rel = etree.SubElement(root, "Relationship")
            rel.set("Id", rid)
            rel.set("Type", rtype)
            rel.set("Target", target)
        return etree.tostring(root, encoding="utf-8", xml_declaration=True)

    def _render_styles(self) -> bytes:
        root = etree.Element(f"{_W}styles", nsmap={"w": _W_URI})
        specs = (
            ("Normal", "Normal", "Calibri", 20, False, "0F172A"),
            ("LexTitle", "LexTitle", "Calibri", 30, True, "0F4C81"),
            ("Heading1", "Heading 1", "Calibri", 24, True, "0F4C81"),
            ("Heading2", "Heading 2", "Calibri", 22, True, "1E293B"),
            ("ClauseItem", "Clause Item", "Calibri", 20, False, "0F172A"),
            ("MonoMeta", "Mono Meta", "Consolas", 18, False, "1E293B"),
        )
        for style_id, name, font, sz, is_bold, color_hex in specs:
            st = _w_sub(root, "style", type="paragraph", styleId=style_id)
            if style_id == "Normal":
                st.set(f"{_W}default", "1")
            _w_sub(st, "name", val=name)
            rpr = _w_sub(st, "rPr")
            _w_sub(rpr, "rFonts", ascii=font, hAnsi=font, cs=font)
            if is_bold:
                _w_sub(rpr, "b")
            _w_sub(rpr, "color", val=color_hex)
            _w_sub(rpr, "sz", val=str(sz))
            _w_sub(rpr, "szCs", val=str(sz))
        return etree.tostring(root, encoding="utf-8", xml_declaration=True)

    def _render_numbering(self) -> bytes:
        root = etree.Element(f"{_W}numbering", nsmap={"w": _W_URI})
        ab = _w_sub(root, "abstractNum", abstractNumId="0")
        _w_sub(ab, "multiLevelType", val="multilevel")
        levels = (
            ("0", "decimal", "%1.", "360"),
            ("1", "decimal", "%1.%2.", "720"),
            ("2", "lowerLetter", "(%3)", "1080"),
        )
        for ilvl, num_fmt, lvl_text, indent in levels:
            lv = _w_sub(ab, "lvl", ilvl=ilvl)
            _w_sub(lv, "start", val="1")
            _w_sub(lv, "numFmt", val=num_fmt)
            _w_sub(lv, "lvlText", val=lvl_text)
            ppr = _w_sub(lv, "pPr")
            _w_sub(ppr, "ind", left=indent, hanging="360")
        num = _w_sub(root, "num", numId="1")
        _w_sub(num, "abstractNumId", val="0")
        return etree.tostring(root, encoding="utf-8", xml_declaration=True)

    def _render_header(self) -> bytes:
        root = etree.Element(f"{_W}hdr", nsmap={"w": _W_URI})
        p = _w_sub(root, "p")
        ppr = _w_sub(p, "pPr")
        pbdr = _w_sub(ppr, "pBdr")
        _w_sub(pbdr, "bottom", val="single", sz="4", space="3", color="CBD5E1")
        _append_run(p, self.header_text, bold=True, color_hex="0F4C81", size_half_pt=18)
        return etree.tostring(root, encoding="utf-8", xml_declaration=True)

    def _render_footer(self) -> bytes:
        root = etree.Element(f"{_W}ftr", nsmap={"w": _W_URI})
        p = _w_sub(root, "p")
        ppr = _w_sub(p, "pPr")
        pbdr = _w_sub(ppr, "pBdr")
        _w_sub(pbdr, "top", val="single", sz="4", space="3", color="CBD5E1")
        _append_run(p, self.footer_text, color_hex="334155", size_half_pt=18)
        return etree.tostring(root, encoding="utf-8", xml_declaration=True)


def validate_ooxml_package(
    docx_bytes: bytes,
    *,
    filename: str = "generated.docx",
) -> dict[str, Any]:
    """
    Verifies OOXML zip integrity, XML well-formedness across every XML/RELS member,
    internal relationship target resolution, and clean `doc_firewall.py` re-ingestion.
    """
    with zipfile.ZipFile(io.BytesIO(docx_bytes), "r") as zf:
        names = set(zf.namelist())
        missing = [part for part in REQUIRED_OOXML_PARTS if part not in names]
        if missing:
            raise ValueError(
                f"Generated OOXML archive missing required parts: {missing}"
            )

        for member in sorted(names):
            if member.endswith((".xml", ".rels")):
                etree.fromstring(zf.read(member))

        doc_rels = etree.fromstring(zf.read("word/_rels/document.xml.rels"))
        for rel in doc_rels:
            target = rel.get("Target") or ""
            target_mode = (rel.get("TargetMode") or "").lower()
            if target_mode == "external" or target.startswith(("http://", "https://")):
                raise ValueError(
                    f"External relationship disallowed in OOXML output: {target}"
                )
            resolved = target if target.startswith("word/") else f"word/{target}"
            if resolved not in names:
                raise ValueError(f"Dangling OOXML relationship target: {resolved}")

    fw = scan_document_security(
        document_id=filename,
        file_bytes=docx_bytes,
        filename=filename,
    )
    if not fw.passed or fw.blocked_injection_count > 0:
        cats = [f"{f.category}:{f.rationale}" for f in fw.findings]
        raise ValueError(f"Generated OOXML failed doc_firewall security check: {cats}")

    return {
        "valid_ooxml": True,
        "parts_verified": len(names),
        "firewall_passed": fw.passed,
        "firewall_findings": fw.blocked_injection_count,
        "sha256": hashlib.sha256(docx_bytes).hexdigest(),
    }
