"""Tracked changes in a Word paragraph mark only the words that change."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from lxml import etree

from lexgraph_lah.core.ooxml_edit import (
    ParagraphEditor,
    RevisionIds,
    align,
    find_copy,
    paragraph_text,
    plain_moves,
)
from tests.word_xml import (
    W,
    added,
    deleted,
    document,
    field,
    paragraph,
    paragraphs,
    run,
)

_W = f"{{{W}}}"
_Do = Callable[[ParagraphEditor], object]


def _edited(inner: str, do: _Do, props: str = "") -> tuple[etree._Element, list[str]]:
    """Edits the first of two paragraphs; returns the document and how it reads."""
    xml = document(paragraph(inner, props), paragraph(run("Next.")))
    root = etree.fromstring(xml.encode())
    first = next(root.iter(f"{_W}p"))
    ids = RevisionIds(root)
    do(ParagraphEditor(first, author="Us", date="2026-12-25", new_id=ids.next))
    used = [e.get(f"{_W}id") for e in root.iter(f"{_W}ins", f"{_W}del")]
    assert len(used) == len(set(used)), "every change needs a number of its own"
    return root, paragraphs(root)


def _swap(old: str, new: str) -> _Do:
    def _do(editor: ParagraphEditor) -> None:
        start = editor.text.index(old)
        editor.change(start, start + len(old), new)

    return _do


@pytest.mark.parametrize(
    ("inner", "old", "new", "reads"),
    [
        (
            run("Notify within 10 days of it."),
            "10 days",
            "24 hours",
            "Notify within [-10 days-][+24 hours+] of it.",
        ),
        # A sentence goes with one of the two spaces around it.
        (run("One. Two. Three."), "Two.", "", "One.[- Two.-] Three."),
        (run("Two. Three."), "Two.", "", "[-Two. -]Three."),
        # Their insertion is split, so that they still see what they wrote.
        (
            run("A ") + added(run("one two three")) + run(" B"),
            "two",
            "2",
            "A [+one [-two-]+][+2+][+ three+] B",
        ),
        (
            run("Within ") + deleted("24 hours") + added(run("10 days")) + run("."),
            "10 days",
            "24 hours",
            "Within [-24 hours-][+[-10 days-]+][+24 hours+].",
        ),
        # A cross-reference goes as a whole, with its hidden parts.
        (
            run("Under clause ") + field("REF _R1", "4.2") + run(", yes. Rest."),
            "Under clause 4.2, yes.",
            "No.",
            "[-Under clause 4.2, yes.-][+No.+] Rest.",
        ),
    ],
)
def test_only_the_words_that_change_are_marked(
    inner: str, old: str, new: str, reads: str
) -> None:
    root, (first, _) = _edited(inner, _swap(old, new))
    assert first == reads
    assert not list(root.iterfind(f".//{_W}del//{_W}t"))
    assert not list(root.iterfind(f".//{_W}del//{_W}instrText"))


def test_a_struck_field_leaves_no_loose_parts() -> None:
    root, _ = _edited(
        run("See ") + field("REF _R1", "4.2") + run("."), _swap("See 4.2.", "Look.")
    )
    parts = list(root.iter(f"{_W}fldChar"))
    assert len(parts) == 3
    for char in parts:
        assert any(a.tag == f"{_W}del" for a in char.iterancestors())


def test_formatting_comments_pictures_and_links_stay() -> None:
    root, (first, _) = _edited(
        run("One ")
        + run("bad", "<w:b/>")
        + '<w:commentRangeStart w:id="1"/>'
        + run(" words")
        + '<w:commentRangeEnd w:id="1"/><w:r><w:commentReference w:id="1"/></w:r>'
        + '<w:r><w:t xml:space="preserve"> here </w:t><w:drawing/><w:t>now.</w:t></w:r>'
        + f'<w:hyperlink w:anchor="x">{run("Policy")}</w:hyperlink>',
        _swap("bad words here now.", "good words."),
    )
    assert paragraph_text(next(root.iter(f"{_W}p"))) == "One good words.Policy"
    assert "{1}" in first and "{/1}" in first
    (picture,) = root.iter(f"{_W}drawing")
    assert not any(a.tag == f"{_W}del" for a in picture.iterancestors())
    (new,) = root.iterfind(f".//{_W}ins/{_W}r/{_W}rPr")
    assert [e.tag for e in new] == [f"{_W}b"]
    assert root.find(f".//{_W}hyperlink") is not None


def test_a_change_can_be_undone_restored_and_accepted() -> None:
    theirs = run("The Vendor ") + deleted("shall") + added(run("may")) + run(" pay.")
    _, (first, _) = _edited(theirs, ParagraphEditor.reverse)
    assert first == "The Vendor [-shall-][+shall+][+[-may-]+] pay."
    _, (first, _) = _edited(theirs, ParagraphEditor.accept)
    assert first == "The Vendor may pay."

    gone = '<w:rPr><w:del w:id="77" w:author="Vendor"/></w:rPr>'
    _, texts = _edited(deleted("5.1 Old clause."), ParagraphEditor.accept, gone)
    assert texts == ["Next."], "an accepted deletion leaves no empty paragraph"
    # A deleted paragraph cannot take new words, so they come back in a new one.
    root, texts = _edited(deleted("5.1 Old clause."), ParagraphEditor.restore, gone)
    assert texts == ["[-5.1 Old clause.-]", "[+5.1 Old clause.+]", "Next."]
    marks = [p.find(f"{_W}pPr/{_W}rPr/{_W}ins") for p in root.iter(f"{_W}p")]
    assert [m is not None for m in marks] == [False, True, False]


def test_a_new_paragraph_has_no_number_and_a_removed_one_leaves_no_line() -> None:
    listed = '<w:pStyle w:val="List"/><w:numPr><w:numId w:val="3"/></w:numPr>'
    root, texts = _edited(
        run("(c) pay; and", "<w:i/>"),
        lambda e: e.change(len(e.text), len(e.text), "\nA new sentence."),
        listed,
    )
    assert texts == ["(c) pay; and", "[+A new sentence.+]", "Next."]
    new = list(root.iter(f"{_W}p"))[1]
    number = new.find(f"{_W}pPr/{_W}numPr/{_W}numId")
    assert number is not None and number.get(f"{_W}val") == "0"
    assert new.find(f".//{_W}ins/{_W}r/{_W}rPr/{_W}i") is not None

    root, texts = _edited(run("All of it."), ParagraphEditor.remove)
    assert texts == ["[-All of it.-]", "Next."]
    assert root.find(f".//{_W}pPr/{_W}rPr/{_W}del") is not None


def test_a_rewrite_marks_what_differs() -> None:
    old = "The Vendor shall notify the Customer of an incident within 10 days of it."
    new = "The Vendor shall notify the Customer of an incident within 1 day of it."
    _, (first, _) = _edited(run(f"5.1 {old}"), lambda e: e.rewrite(new, 4))
    assert first == f"5.1 {old.replace('10 days', '[-10 days-][+1 day+]')}"
    _, (first, _) = _edited(run(old), lambda e: e.rewrite("Nobody is ever told."))
    assert first == f"[-{old[:-1]}-][+Nobody is ever told+]."


def test_moves_become_a_deletion_and_an_insertion() -> None:
    xml = document(
        paragraph(
            '<w:moveFromRangeStart w:id="1" w:name="m"/><w:moveFrom w:id="2">'
            f'{run("Moved.")}</w:moveFrom><w:moveFromRangeEnd w:id="1"/>'
            f'<w:moveTo w:id="3">{run("Moved.")}</w:moveTo>'
        )
    )
    root = etree.fromstring(xml.encode())
    plain_moves(root)
    assert paragraphs(root) == ["[-Moved.-][+Moved.+]"]
    assert not list(root.iter(f"{_W}moveFromRangeStart", f"{_W}moveFromRangeEnd"))


def test_a_masked_copy_is_matched_with_the_text() -> None:
    masked = "Call [PHONE_MY_01] or\n [MYKAD_01], now  ok"
    text = "Call 012-345 6789 or 900101-14-5678, now ok"
    values = {"[MYKAD_01]": "900101-14-5678"}
    where = align(masked, text, values)
    assert where is not None
    token = masked.index("[MYKAD_01]")
    assert text[slice(*where.span(token, token + 10))] == "900101-14-5678"
    assert align(masked, text.replace("now", "later"), values) is None

    known = values | {"[PHONE_MY_01]": "012-345 6789"}
    found = find_copy(masked, f"Before.  {text} After.", known)
    assert found is not None and found[:2] == (9, 9 + len(text))
    assert find_copy(masked, "Something else.", known) is None
