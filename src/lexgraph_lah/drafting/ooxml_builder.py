"""Deterministic zero-token OOXML (.docx) synthesis & validation engine."""

from __future__ import annotations

import hashlib
import io
import zipfile
from typing import Any, cast

from lxml import etree

from lexgraph_lah.core import ooxml as _ox
from lexgraph_lah.core.ooxml import w_lxml_sub as _w_sub
from lexgraph_lah.core.ooxml import xml_safe
from lexgraph_lah.core.rules import parse_dsl_rows
from lexgraph_lah.security.doc_firewall import scan_document_security

_CT_URI = "http://schemas.openxmlformats.org/package/2006/content-types"
_CP_URI = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
_DC_URI = "http://purl.org/dc/elements/1.1/"
_OD_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_W = f"{{{_ox.W_URI}}}"
_REQUIRED_RAW = (
    "[Content_Types].xml _rels/.rels docProps/core.xml word/_rels/document.xml.rels "
    "word/document.xml word/styles.xml word/numbering.xml word/header1.xml word/footer1.xml"
)
REQUIRED_OOXML_PARTS: tuple[str, ...] = tuple(_REQUIRED_RAW.split())
_CT_OVERRIDES_DSL = """
/word/document.xml|wordprocessingml.document.main+xml
/word/styles.xml|wordprocessingml.styles+xml
/word/numbering.xml|wordprocessingml.numbering+xml
/word/header1.xml|wordprocessingml.header+xml
/word/footer1.xml|wordprocessingml.footer+xml
/docProps/core.xml|core-properties+xml
"""
_STYLE_DSL = """
Normal|Normal|Calibri|20|0|0F172A
LexTitle|LexTitle|Calibri|30|1|0F4C81
Heading1|Heading 1|Calibri|24|1|0F4C81
Heading2|Heading 2|Calibri|22|1|1E293B
ClauseItem|Clause Item|Calibri|20|0|0F172A
MonoMeta|Mono Meta|Consolas|18|0|1E293B
"""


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
    sz = str(max(18, size_half_pt))
    rpr = _w_sub(_w_sub(para, "r"), "rPr")
    _w_sub(rpr, "rFonts", ascii=font_name, hAnsi=font_name, cs=font_name)
    if bold:
        _w_sub(rpr, "b")
    if italic:
        _w_sub(rpr, "i")
    for tag, v in (("color", color_hex), ("sz", sz), ("szCs", sz)):
        _w_sub(rpr, tag, val=v)
    _w_sub(rpr.getparent(), "t", xml_space="preserve").text = xml_safe(text)  # type: ignore[arg-type]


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
        self.title, self.header_text = xml_safe(title), xml_safe(header_text)
        self.footer_text, self.author = xml_safe(footer_text), xml_safe(author)
        self._doc = etree.Element(
            f"{_W}document", nsmap={"w": _ox.W_URI, "r": _ox.R_URI}
        )
        self._body = etree.SubElement(self._doc, f"{_W}body")

    def _ppr(
        self, style: str | None = None, **sp: str
    ) -> tuple[etree._Element, etree._Element]:
        p = _w_sub(self._body, "p")
        ppr = _w_sub(p, "pPr")
        if style:
            _w_sub(ppr, "pStyle", val=style)
        if sp:
            _w_sub(ppr, "spacing", **sp)
        return p, ppr

    def add_title(self, title: str, subtitle: str | None = None) -> None:
        p, _ = self._ppr("LexTitle", before="0", after="120")
        _append_run(p, title, bold=True, color_hex="0F4C81", size_half_pt=30)
        if subtitle:
            ps, pspr = self._ppr(before="0", after="160")
            _w_sub(
                _w_sub(pspr, "pBdr"),
                "bottom",
                val="single",
                sz="6",
                space="4",
                color="CBD5E1",
            )
            _append_run(ps, subtitle, italic=True, color_hex="334155", size_half_pt=20)

    def add_heading(self, text: str, *, level: int = 1) -> None:
        h1 = level <= 1
        p, ppr = self._ppr(
            "Heading1" if h1 else "Heading2", before="200" if h1 else "140", after="80"
        )
        _w_sub(ppr, "keepNext")
        _append_run(
            p,
            text,
            bold=True,
            color_hex="0F4C81" if h1 else "1E293B",
            size_half_pt=24 if h1 else 22,
        )

    def add_paragraph(
        self,
        text: str,
        *,
        bold_prefix: str | None = None,
        mono: bool = False,
        color_hex: str = "0F172A",
    ) -> None:
        p, _ = self._ppr(
            "MonoMeta" if mono else "Normal",
            before="40",
            after="90",
            line="260",
            lineRule="auto",
        )
        font, sz = ("Consolas", 18) if mono else ("Calibri", 20)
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
        self, heading: str, body_en: str, body_bm: str | None = None, *, level: int = 0
    ) -> None:
        p, ppr = self._ppr(
            "ClauseItem", before="120", after="60", line="260", lineRule="auto"
        )
        np = _w_sub(ppr, "numPr")
        _w_sub(np, "ilvl", val=str(max(0, min(2, level))))
        _w_sub(np, "numId", val="1")
        _append_run(p, f"{heading}: ", bold=True, color_hex="0F4C81", size_half_pt=21)
        _append_run(p, body_en, color_hex="0F172A", size_half_pt=20)
        if body_bm:
            pb, ppr_b = self._ppr(before="20", after="90", line="250", lineRule="auto")
            _w_sub(ppr_b, "ind", left="540")
            _append_run(
                pb,
                "[Bahasa Melayu]: ",
                bold=True,
                italic=True,
                color_hex="1E40AF",
                size_half_pt=19,
            )
            _append_run(pb, body_bm, color_hex="334155", size_half_pt=19)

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
        n, widths, mcols = (
            len(headers),
            col_widths_dxa or [max(1400, 9360 // len(headers))] * len(headers),
            mono_columns or set(),
        )
        tbl = _w_sub(self._body, "tbl")
        tpr = _w_sub(tbl, "tblPr")
        _w_sub(tpr, "tblW", w=str(sum(widths)), type="dxa")
        _w_sub(tpr, "tblLayout", type="fixed")
        bdr = _w_sub(tpr, "tblBorders")
        for bn in ("top", "left", "bottom", "right", "insideH", "insideV"):
            _w_sub(bdr, bn, val="single", sz="4", space="0", color="CBD5E1")
        cm = _w_sub(tpr, "tblCellMar")
        for side, wv in (
            ("top", "80"),
            ("bottom", "80"),
            ("left", "110"),
            ("right", "110"),
        ):
            _w_sub(cm, side, w=wv, type="dxa")
        grid = _w_sub(tbl, "tblGrid")
        for wi in widths:
            _w_sub(grid, "gridCol", w=str(wi))

        def _row(cells: list[str], hdr: bool, fill: str) -> None:
            tr = _w_sub(tbl, "tr")
            trp = _w_sub(tr, "trPr")
            if hdr:
                _w_sub(trp, "tblHeader")
            _w_sub(trp, "cantSplit")
            for ci in range(n):
                tc = _w_sub(tr, "tc")
                tcp = _w_sub(tc, "tcPr")
                _w_sub(tcp, "tcW", w=str(widths[ci]), type="dxa")
                _w_sub(tcp, "shd", val="clear", color="auto", fill=fill)
                p = _w_sub(tc, "p")
                _w_sub(_w_sub(p, "pPr"), "spacing", before="20", after="20")
                _append_run(
                    p,
                    cells[ci] if ci < len(cells) else "",
                    bold=hdr,
                    color_hex="0F4C81" if hdr else "0F172A",
                    size_half_pt=19 if hdr else 18,
                    font_name="Consolas" if (not hdr and ci in mcols) else "Calibri",
                )

        _row(headers, True, "EEF4FA")
        for idx, r in enumerate(rows):
            _row(r, False, "FFFFFF" if idx % 2 == 0 else "F8FAFC")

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

    def _edge_part(
        self, tag: str, side: str, text: str, bold: bool, color: str
    ) -> bytes:
        root = etree.Element(f"{_W}{tag}", nsmap={"w": _ox.W_URI})
        p = _w_sub(root, "p")
        _w_sub(
            _w_sub(_w_sub(p, "pPr"), "pBdr"),
            side,
            val="single",
            sz="4",
            space="3",
            color="CBD5E1",
        )
        _append_run(p, text, bold=bold, color_hex=color, size_half_pt=18)
        return _ox.lxml_bytes(root)

    def build_bytes(self) -> bytes:
        sect = _w_sub(self._body, "sectPr")
        for tag, kw in (
            ("headerReference", {"type": "default", "r_id": "rId3"}),
            ("footerReference", {"type": "default", "r_id": "rId4"}),
            ("pgSz", {"w": "11906", "h": "16838"}),
            (
                "pgMar",
                {
                    "top": "1134",
                    "right": "1134",
                    "bottom": "1134",
                    "left": "1134",
                    "header": "567",
                    "footer": "567",
                    "gutter": "0",
                },
            ),
        ):
            _w_sub(sect, tag, **kw)
        ct = etree.Element("Types", nsmap=cast(Any, {None: _CT_URI}))
        for ext, ctype in (
            ("rels", "application/vnd.openxmlformats-package.relationships+xml"),
            ("xml", "application/xml"),
        ):
            etree.SubElement(ct, "Default", Extension=ext, ContentType=ctype)
        for pn, suffix in parse_dsl_rows(_CT_OVERRIDES_DSL, 2):
            pfx = (
                "application/vnd.openxmlformats-package."
                if pn.startswith("/docProps")
                else "application/vnd.openxmlformats-officedocument."
            )
            etree.SubElement(ct, "Override", PartName=pn, ContentType=pfx + suffix)
        core = etree.Element(
            f"{{{_CP_URI}}}coreProperties", nsmap={"cp": _CP_URI, "dc": _DC_URI}
        )
        etree.SubElement(core, f"{{{_DC_URI}}}title").text = self.title
        etree.SubElement(core, f"{{{_DC_URI}}}creator").text = self.author
        styles = etree.Element(f"{_W}styles", nsmap={"w": _ox.W_URI})
        for sid, name, font, sz, is_b, ch in parse_dsl_rows(_STYLE_DSL, 6):
            st = _w_sub(styles, "style", type="paragraph", styleId=sid)
            if sid == "Normal":
                st.set(f"{_W}default", "1")
            _w_sub(st, "name", val=name)
            rpr = _w_sub(st, "rPr")
            _w_sub(rpr, "rFonts", ascii=font, hAnsi=font, cs=font)
            if is_b == "1":
                _w_sub(rpr, "b")
            for tg, val in (("color", ch), ("sz", sz), ("szCs", sz)):
                _w_sub(rpr, tg, val=val)
        num = etree.Element(f"{_W}numbering", nsmap={"w": _ox.W_URI})
        ab = _w_sub(num, "abstractNum", abstractNumId="0")
        _w_sub(ab, "multiLevelType", val="multilevel")
        for ilvl, nfmt, lt, ind in (
            ("0", "decimal", "%1.", "360"),
            ("1", "decimal", "%1.%2.", "720"),
            ("2", "lowerLetter", "(%3)", "1080"),
        ):
            lv = _w_sub(ab, "lvl", ilvl=ilvl)
            for tg, val in (("start", "1"), ("numFmt", nfmt), ("lvlText", lt)):
                _w_sub(lv, tg, val=val)
            _w_sub(_w_sub(lv, "pPr"), "ind", left=ind, hanging="360")
        _w_sub(_w_sub(num, "num", numId="1"), "abstractNumId", val="0")
        return _ox.write_deterministic_zip(
            {
                "[Content_Types].xml": _ox.lxml_bytes(ct),
                "_rels/.rels": _ox.build_rels_xml(
                    (
                        ("rId1", f"{_OD_REL}/officeDocument", "word/document.xml"),
                        (
                            "rId2",
                            "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties",
                            "docProps/core.xml",
                        ),
                    )
                ),
                "docProps/core.xml": _ox.lxml_bytes(core),
                "word/_rels/document.xml.rels": _ox.build_rels_xml(
                    (
                        ("rId1", f"{_OD_REL}/styles", "styles.xml"),
                        ("rId2", f"{_OD_REL}/numbering", "numbering.xml"),
                        ("rId3", f"{_OD_REL}/header", "header1.xml"),
                        ("rId4", f"{_OD_REL}/footer", "footer1.xml"),
                    )
                ),
                "word/styles.xml": _ox.lxml_bytes(styles),
                "word/numbering.xml": _ox.lxml_bytes(num),
                "word/header1.xml": self._edge_part(
                    "hdr", "bottom", self.header_text, True, "0F4C81"
                ),
                "word/footer1.xml": self._edge_part(
                    "ftr", "top", self.footer_text, False, "334155"
                ),
                "word/document.xml": _ox.lxml_bytes(self._doc),
            },
            sort_keys=False,
        )


def validate_ooxml_package(
    docx_bytes: bytes, *, filename: str = "generated.docx"
) -> dict[str, Any]:
    """Verify OOXML ZIP integrity, XML well-formedness, rels, and doc_firewall safety."""
    with zipfile.ZipFile(io.BytesIO(docx_bytes), "r") as zf:
        names = set(zf.namelist())
        if missing := [p for p in REQUIRED_OOXML_PARTS if p not in names]:
            raise ValueError(
                f"Generated OOXML archive missing required parts: {missing}"
            )
        if not _ox.validate_ooxml_xml_and_rels(zf, names):
            raise ValueError("Invalid or external relationship in OOXML output.")
    fw = scan_document_security(
        document_id=filename, file_bytes=docx_bytes, filename=filename
    )
    if not fw.passed or fw.blocked_injection_count > 0:
        raise ValueError(
            f"Generated OOXML failed doc_firewall security check: {[f'{f.category}:{f.rationale}' for f in fw.findings]}"
        )
    return {
        "valid_ooxml": True,
        "parts_verified": len(names),
        "firewall_passed": fw.passed,
        "firewall_findings": fw.blocked_injection_count,
        "sha256": hashlib.sha256(docx_bytes).hexdigest(),
    }
