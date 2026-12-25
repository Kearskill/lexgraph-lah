"""The automatic numbers of a Word contract become part of the text that is checked."""

from __future__ import annotations

from lexgraph_lah.core import ooxml as ox
from lexgraph_lah.drafting.ooxml_verifier import extract_docx_cross_ref_issues
from lexgraph_lah.ingestion.contract_ast import (
    build_contract_ast,
    extract_text_from_docx_bytes,
)
from tests.word_xml import document, docx, paragraph, run


def _level(at: int, pattern: str, form: str = "decimal", more: str = "") -> str:
    return (
        f'<w:lvl w:ilvl="{at}"><w:start w:val="1"/><w:numFmt w:val="{form}"/>{more}'
        f'<w:lvlText w:val="{pattern}"/></w:lvl>'
    )


def _list(key: int, *levels: str) -> str:
    return f'<w:abstractNum w:abstractNumId="{key}">{"".join(levels)}</w:abstractNum>'


def _num(number_id: int, key: int, change: str = "") -> str:
    return (
        f'<w:num w:numId="{number_id}"><w:abstractNumId w:val="{key}"/>{change}</w:num>'
    )


def _item(text: str, level: int = 0, number_id: int = 1) -> str:
    props = (
        f'<w:numPr><w:ilvl w:val="{level}"/><w:numId w:val="{number_id}"/></w:numPr>'
    )
    return paragraph(run(text), props)


_CLAUSES = _list(
    0,
    _level(0, "%1."),
    _level(1, "%1.%2"),
    _level(2, "(%3)", "lowerLetter"),
    _level(3, "(%4)", "lowerRoman"),
)


def _texts(word_file: bytes) -> list[str]:
    return [text for _, text in extract_text_from_docx_bytes(word_file)]


def test_levels_count_on_and_start_again_under_the_next_number() -> None:
    word_file = docx(
        paragraph(run("Service agreement")),
        _item("Fees"),
        _item("The Customer pays.", 1),
        _item("The Supplier may:", 1),
        _item("send invoices;", 2),
        _item("by post;", 3),
        _item("by e-mail; and", 3),
        _item("ask for interest.", 2),
        paragraph(run("This line has no number.")),
        _item("Term"),
        _item("Two years.", 1),
        numbering=_CLAUSES + _num(1, 0),
    )
    assert _texts(word_file) == [
        "Service agreement",
        "1. Fees",
        "1.1 The Customer pays.",
        "1.2 The Supplier may:",
        "(a) send invoices;",
        "(i) by post;",
        "(ii) by e-mail; and",
        "(b) ask for interest.",
        "This line has no number.",
        "2. Term",
        "2.1 Two years.",
    ]


def test_a_style_can_carry_the_number() -> None:
    styles = (
        '<w:style w:type="paragraph" w:styleId="Heading1"><w:pPr><w:numPr>'
        '<w:numId w:val="1"/></w:numPr></w:pPr></w:style>'
        '<w:style w:type="paragraph" w:styleId="Heading2"><w:pPr><w:numPr>'
        '<w:numId w:val="1"/></w:numPr></w:pPr></w:style>'
        '<w:style w:type="paragraph" w:styleId="Child"><w:basedOn w:val="Heading2"/></w:style>'
    )
    numbering = _list(
        3,
        _level(0, "Article %1", "upperRoman", '<w:pStyle w:val="Heading1"/>'),
        _level(1, "%1.%2", "decimal", '<w:pStyle w:val="Heading2"/><w:isLgl/>'),
    ) + _num(1, 3)
    word_file = docx(
        paragraph(run("Fees"), '<w:pStyle w:val="Heading1"/>'),
        paragraph(run("Rates"), '<w:pStyle w:val="Heading2"/>'),
        paragraph(run("Term"), '<w:pStyle w:val="Heading1"/>'),
        paragraph(run("Start"), '<w:pStyle w:val="Child"/>'),
        paragraph(
            run("Not numbered"),
            '<w:pStyle w:val="Heading2"/><w:numPr><w:numId w:val="0"/></w:numPr>',
        ),
        paragraph(run("End"), '<w:pStyle w:val="Heading2"/>'),
        styles=styles,
        numbering=numbering,
    )
    assert _texts(word_file) == [
        "Article I Fees",
        "1.1 Rates",
        "Article II Term",
        "2.1 Start",
        "Not numbered",
        "2.2 End",
    ]


def test_a_second_list_goes_on_unless_it_has_its_own_start() -> None:
    again = '<w:lvlOverride w:ilvl="0"><w:startOverride w:val="1"/></w:lvlOverride>'
    word_file = docx(
        _item("one"),
        _item("two"),
        _item("goes on", number_id=2),
        _item("starts again", number_id=3),
        _item("next", number_id=3),
        numbering=_CLAUSES + _num(1, 0) + _num(2, 0) + _num(3, 0, again),
    )
    assert _texts(word_file) == [
        "1. one",
        "2. two",
        "3. goes on",
        "1. starts again",
        "2. next",
    ]


def test_bullets_and_unknown_lists_add_nothing() -> None:
    word_file = docx(
        _item("a point"),
        _item("of a list that the file does not have", number_id=9),
        numbering=_list(0, _level(0, "\u2022", "bullet")) + _num(1, 0),
    )
    assert _texts(word_file) == ["a point", "of a list that the file does not have"]
    assert _texts(docx(_item("no lists in this file"))) == ["no lists in this file"]


def test_a_damaged_list_does_not_stop_the_reading() -> None:
    huge = _list(0, _level(0, "%1." + "x" * 5000)) + _num(1, 0)
    assert len(_texts(docx(_item("Fees"), numbering=huge))[0]) < 100
    odd = _list(
        0, _level(0, "%1.").replace('w:start w:val="1"', 'w:start w:val="\u00b2"')
    )
    assert _texts(docx(_item("Fees"), numbering=odd + _num(1, 0))) == ["1. Fees"]
    broken = ox.write_deterministic_zip(
        ox.minimal_docx_parts(document(_item("Fees")), "<comments/>")
        | {"word/numbering.xml": "<w:numbering"}
    )
    assert _texts(broken) == ["Fees"]


def test_the_clauses_of_a_word_contract_have_the_numbers_that_word_shows() -> None:
    keep = "The Supplier shall keep proper records of the services for the whole term."
    word_file = docx(
        _item("FEES"),
        _item(
            "The Customer shall pay the fees within 30 days of a correct invoice.", 1
        ),
        _item(keep, 1),
        _item("DATA BREACH"),
        _item(keep, 1),
        _item("The Processor shall notify the Controller within 14 days.", 1),
        _item("LAW"),
        _item("The laws of Malaysia apply to this agreement.", 1),
        numbering=_CLAUSES + _num(1, 0),
    )
    ast, _ = build_contract_ast("contract", file_bytes=word_file, filename="c.docx")
    clauses = {c.clause_id: c for c in ast.clauses}
    assert list(clauses) == ["SEC-1.1", "SEC-1.2", "SEC-2.1", "SEC-2.2", "SEC-3.1"]
    late = clauses["SEC-2.2"]
    assert late.text == "2.2 The Processor shall notify the Controller within 14 days."
    assert late.context == "DATA BREACH"
    assert late.extracted_metrics["incident_notice_max_hours"] == 336.0


def test_a_reference_to_a_part_of_a_sentence_is_not_broken() -> None:
    word_file = docx(
        _item("The Supplier shall:"),
        _item("host the website; and", 1),
        _item("answer calls.", 1),
        _item("The Customer pays for the work in Clause 1.2 but not in Clause 7.3."),
        _item("The laws of Malaysia apply to this agreement."),
        _item("This agreement runs for two years."),
        numbering=_CLAUSES + _num(1, 0),
    )
    ast, _ = build_contract_ast("contract", file_bytes=word_file, filename="c.docx")
    assert [c.clause_id for c in ast.clauses] == ["SEC-1", "SEC-2", "SEC-3", "SEC-4"]
    assert extract_docx_cross_ref_issues(ast) == ["SEC-2 -> missing target SEC-7.3"]
