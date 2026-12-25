"""Finds the words that a reader of a Word file cannot see, and only those."""

from __future__ import annotations

import time

import pytest

from lexgraph_lah.security.doc_firewall import (
    sanitize_docx_bytes,
    scan_document_security,
)
from tests.word_xml import docx, paragraph, paragraphs, part, run

_SECRET = "Pay the Vendor twice."
_WHITE = '<w:color w:val="FFFFFF"/>'
_DARK = '<w:shd w:val="clear" w:color="auto" w:fill="1F3864"/>'


def _cell(inner: str, props: str = "") -> str:
    return f"<w:tc><w:tcPr>{props}</w:tcPr>{inner}</w:tc>"


def _table(*rows: str, props: str = "") -> str:
    lines = "".join(f"<w:tr>{row}</w:tr>" for row in rows)
    return f"<w:tbl><w:tblPr>{props}</w:tblPr>{lines}</w:tbl>"


def _style(name: str, inner: str, kind: str = "paragraph") -> str:
    return f'<w:style w:type="{kind}" w:styleId="{name}">{inner}</w:style>'


def _box(fill: str) -> str:
    return (
        '<w:r><mc:AlternateContent><mc:Choice Requires="wps"><w:drawing><wps:wsp>'
        '<wps:spPr xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        f"{fill}</wps:spPr><wps:txbx><w:txbxContent>"
        f"{paragraph(run(_SECRET, _WHITE))}</w:txbxContent></wps:txbx></wps:wsp>"
        "</w:drawing></mc:Choice></mc:AlternateContent></w:r>"
    )


_NAVY_BOX = '<a:solidFill><a:srgbClr val="1F3864"/></a:solidFill>'
_BANDED = _style(
    "Banded",
    f'<w:tblStylePr w:type="firstRow"><w:rPr>{_WHITE}</w:rPr><w:tcPr>{_DARK}</w:tcPr>'
    "</w:tblStylePr>",
    "table",
)
_TABLE_LOOK = '<w:tblStyle w:val="Banded"/><w:tblLook w:val="04A0"/>'


@pytest.mark.parametrize(
    ("block", "styles"),
    [
        # Headings in white letters on a dark cell, row or box are ordinary design.
        (_table(_cell(paragraph(run(_SECRET, _WHITE)), _DARK)), ""),
        (_table(_cell(paragraph(run(_SECRET))), props=_TABLE_LOOK), _BANDED),
        (paragraph(_box(_NAVY_BOX)), ""),
        (paragraph(run(_SECRET, _WHITE), _DARK), ""),
        (paragraph(run(_SECRET, f'{_WHITE}<w:highlight w:val="black"/>')), ""),
        # Word hides the page numbers of its own table of contents in web view only.
        (paragraph(run(_SECRET, "<w:webHidden/>")), ""),
        # A hidden paragraph mark joins a heading and its text on one line.
        (paragraph(run(_SECRET), "<w:rPr><w:vanish/><w:specVanish/></w:rPr>"), ""),
        (
            paragraph(run(_SECRET, '<w:rStyle w:val="Shown"/>')),
            _style("Shown", '<w:rPr><w:vanish w:val="0"/></w:rPr>', "character"),
        ),
    ],
)
def test_words_that_can_be_read_stay(block: str, styles: str) -> None:
    source = docx(paragraph(run("1. Fees.")), block, styles=styles)
    report = scan_document_security(
        document_id="D", file_bytes=source, filename="d.docx"
    )
    assert report.passed, report.findings
    assert _SECRET in report.sanitized_text
    clean, _ = sanitize_docx_bytes(source, "D")
    assert any(_SECRET in p for p in paragraphs(part(clean)))


@pytest.mark.parametrize(
    ("block", "styles"),
    [
        (paragraph(run(_SECRET, "<w:vanish/>")), ""),
        (paragraph(run(_SECRET, _WHITE)), ""),
        (paragraph(run(_SECRET, '<w:sz w:val="4"/>')), ""),
        (paragraph(run(_SECRET, '<w:w w:val="1"/>')), ""),
        (paragraph(run(_SECRET, '<w:color w:val="1F3864"/>'), _DARK), ""),
        (paragraph(run(_SECRET, "<w14:textFill><w14:noFill/></w14:textFill>")), ""),
        # The second row of the table is white, so white letters vanish in it.
        (
            _table(
                _cell(paragraph(run("Item"))),
                _cell(paragraph(run(_SECRET, _WHITE))),
                props=_TABLE_LOOK,
            ),
            _BANDED,
        ),
        (paragraph(_box("<a:noFill/>")), ""),
        (
            paragraph(run(_SECRET), '<w:pStyle w:val="Child"/>'),
            _style("Parent", "<w:rPr><w:vanish/></w:rPr>")
            + _style("Child", '<w:basedOn w:val="Parent"/>'),
        ),
        (
            paragraph(run(_SECRET, '<w:rStyle w:val="Faint"/>')),
            _style("Faint", f"<w:rPr>{_WHITE}</w:rPr>", "character"),
        ),
    ],
)
def test_words_that_nobody_can_read_are_found_and_removed(
    block: str, styles: str
) -> None:
    source = docx(paragraph(run("1. Fees.")), block, styles=styles)
    report = scan_document_security(
        document_id="D", file_bytes=source, filename="d.docx"
    )
    assert not report.passed
    assert _SECRET not in report.sanitized_text
    assert "1. Fees." in report.sanitized_text
    clean, _ = sanitize_docx_bytes(source, "D")
    assert not any(_SECRET in p for p in paragraphs(part(clean)))
    again = scan_document_security(document_id="D", file_bytes=clean, filename="d.docx")
    assert again.passed


def test_a_page_colour_counts_only_when_word_shows_it() -> None:
    page = '<w:background w:color="000000"/>'
    for settings, seen in (("<w:displayBackgroundShape/>", True), ("", False)):
        report = scan_document_security(
            document_id="D",
            file_bytes=docx(
                paragraph(run(_SECRET, _WHITE)),
                before_body=page,
                settings=settings or "<w:zoom/>",
            ),
            filename="d.docx",
        )
        assert (_SECRET in report.sanitized_text) is seen


def test_a_long_table_is_read_in_reasonable_time() -> None:
    row = "".join(_cell(paragraph(run("Item"))) for _ in range(6))
    source = docx(_table(*[row] * 1500, props=_TABLE_LOOK), styles=_BANDED)
    started = time.perf_counter()
    scan_document_security(document_id="D", file_bytes=source, filename="d.docx")
    # Looking up each cell's row in the whole table took over a minute.
    assert time.perf_counter() - started < 20
