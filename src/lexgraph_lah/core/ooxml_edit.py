"""Tracked changes inside one Word paragraph.

Only the words that have to change are marked. The rest of the paragraph stays as it is:
its formatting, links, cross-references, comments and the other side's pending changes.
"""

from __future__ import annotations

import copy
import difflib
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from typing import Any, NamedTuple, cast

from lxml import etree

from lexgraph_lah.core import ooxml as _ox

_W = f"{{{_ox.W_URI}}}"
_MC = "{http://schemas.openxmlformats.org/markup-compatibility/2006}"


def _tags(names: str) -> frozenset[str]:
    return frozenset(f"{_W}{name}" for name in names.split())


_RUN, _RPR, _PPR = f"{_W}r", f"{_W}rPr", f"{_W}pPr"
_WORDS = _tags("t delText")
_BLANKS = _tags("tab br cr ptab")
_ADDED = _tags("ins moveTo")
_GONE = _tags("del moveFrom")
_OBJECTS = _tags("drawing pict object") | {f"{_MC}AlternateContent"}
# Hold no words of the paragraph itself; the text in a text box has paragraphs of its own.
NO_WORDS = (
    _tags("rPr pPr rPrChange pPrChange sectPrChange proofErr bookmarkStart bookmarkEnd")
    | _OBJECTS
)
# Stay when the words around them go: pictures, and the marks that hold a comment.
_KEPT = _OBJECTS | _tags("commentReference")
_BOOKMARKS = _tags("bookmarkStart bookmarkEnd")
_MARKERS = _BOOKMARKS | _tags("commentRangeStart commentRangeEnd")
_NOT_COPIED = _tags("rPrChange vanish webHidden specVanish")
_LINK_LOOK = _tags("rStyle color u")
_IN_DELETION = {"t": "delText", "instrText": "delInstrText"}
_IN_INSERTION = {v: k for k, v in _IN_DELETION.items()}
_TOKEN_RE = re.compile(r"(\[[A-Z][A-Z_]*_\d{2,}\]|<[A-Z][A-Z_]*_\d+>)")
_PART_RE = re.compile(r"\w+\s*|[^\w\s]\s*|\s+")
# Texts that have less than this in common are replaced as a whole.
_ALIKE = 0.5
# Changes with fewer unchanged words than this between them are shown as one.
_MIN_KEPT_WORDS = 3
_MOST_COMPARISONS = 4_000_000
_LARGEST_ID = 2**30


class _Leaf(NamedTuple):
    """A piece of the paragraph's text: the element and run it is in, and its position."""

    node: etree._Element
    run: etree._Element
    start: int
    text: str

    @property
    def end(self) -> int:
        return self.start + len(self.text)


def _leaf_text(node: etree._Element) -> str:
    if node.tag in _WORDS:
        return node.text or ""
    if node.tag in _BLANKS:
        return " "
    return "-" if node.tag == f"{_W}noBreakHyphen" else ""


def _leaves(top: etree._Element, *, before: bool = False) -> list[_Leaf]:
    """The text of a paragraph with its pending changes accepted, or as it was `before` them."""
    out: list[_Leaf] = []
    skipped = NO_WORDS | (_ADDED if before else _GONE)

    def _walk(node: etree._Element, run: etree._Element | None) -> None:
        for child in node:
            if child.tag in skipped:
                continue
            if run is not None and (text := _leaf_text(child)):
                out.append(_Leaf(child, run, out[-1].end if out else 0, text))
            else:
                _walk(child, child if child.tag == _RUN else run)

    _walk(top, top if top.tag == _RUN else None)
    return out


def paragraph_text(paragraph: etree._Element, *, before: bool = False) -> str:
    """The words of a paragraph after the pending changes, or as they were `before` them."""
    return "".join(leaf.text for leaf in _leaves(paragraph, before=before))


def body_paragraphs(
    container: etree._Element, *, beside: str = ""
) -> list[tuple[etree._Element, str]]:
    """Every paragraph in reading order, with the text of the other cells of its table row."""
    out: list[tuple[etree._Element, str]] = []
    for child in container:
        if child.tag == f"{_W}p":
            out.append((child, beside))
            for box in _text_boxes(child):
                out.extend(body_paragraphs(box))
        elif child.tag == f"{_W}tbl":
            for row in child.findall(f"{_W}tr"):
                cells = row.findall(f"{_W}tc")
                texts = [
                    " ".join(paragraph_text(p) for p in c.iter(f"{_W}p")).strip()
                    for c in cells
                ]
                for i, cell in enumerate(cells):
                    others = (t for j, t in enumerate(texts) if j != i)
                    around = " | ".join(t for t in (beside, *others) if t)
                    out.extend(body_paragraphs(cell, beside=around))
        elif child.tag in _tags("sdt sdtContent customXml"):
            content = child.find(f"{_W}sdtContent")
            out.extend(
                body_paragraphs(child if content is None else content, beside=beside)
            )
    return out


def _text_boxes(paragraph: etree._Element) -> Iterator[etree._Element]:
    """The text boxes of a paragraph, without those inside another one."""
    for box in paragraph.iter(f"{_W}txbxContent"):
        above = [a.tag for a in _above(box, paragraph)]
        # Word keeps a second copy of each text box for old versions.
        if f"{_MC}Fallback" not in above and f"{_W}txbxContent" not in above:
            yield box


def _above(node: etree._Element, top: etree._Element) -> list[etree._Element]:
    """The elements that hold a node, up to but without `top`."""
    out: list[etree._Element] = []
    for el in node.iterancestors():
        if el is top:
            break
        out.append(el)
    return out


class Alignment:
    """Where the characters of a masked copy of a text are in the text itself."""

    def __init__(self, spans: list[tuple[int, int]]) -> None:
        self._spans = spans

    def span(self, start: int, end: int) -> tuple[int, int]:
        """The stretch of the text that a stretch of the copy stands for."""
        if start < end:
            return self._spans[start][0], self._spans[end - 1][1]
        at = self._spans[min(start, len(self._spans)) - 1][1] if start else 0
        return at, at


def _squeeze(text: str, plain: Callable[[str], str] = str) -> tuple[str, list[int]]:
    """The text with single spaces only, and where each of its characters was."""
    chars, places = list[str](), list[int]()
    for i, char in enumerate(text):
        for part in char if char.isascii() else plain(char):
            blank = part.isspace()
            if blank and (not chars or chars[-1] == " "):
                continue
            chars.append(" " if blank else part)
            places.append(i)
    if chars and chars[-1] == " ":
        chars.pop()
        places.pop()
    return "".join(chars), places


def align(
    masked: str,
    text: str,
    values: Mapping[str, str],
    plain: Callable[[str], str] = str,
) -> Alignment | None:
    """Matches a copy of a text in which personal data is masked with the text itself.

    `values` gives what the masks stand for, as far as it is known, and `plain` what
    the copy may have in the place of an unusual character. Returns None when the two
    are different texts.
    """
    flat, places = _squeeze(text, plain)
    copied, copied_places = _squeeze(masked, plain)
    spans: list[tuple[int, int]] = []
    pieces, at = _TOKEN_RE.split(copied), 0
    for i, piece in enumerate(pieces):
        if i % 2 == 0:
            if not flat.startswith(piece, at):
                return None
            spans += [(places[at + n], places[at + n] + 1) for n in range(len(piece))]
            at += len(piece)
            continue
        value = _squeeze(values.get(piece, ""), plain)[0]
        if value and flat.startswith(value, at):
            end = at + len(value)
        elif following := pieces[i + 1]:
            end = flat.find(following, at + 1)
        else:
            end = len(flat) if i + 2 == len(pieces) else -1
        if end <= at:
            return None
        spans += [(places[at], places[end - 1] + 1)] * len(piece)
        at = end
    if at != len(flat):
        return None
    # Back to the copy as it was, with its white space.
    out, n = list[tuple[int, int]](), 0
    for i in range(len(masked)):
        while n + 1 < len(copied_places) and copied_places[n + 1] <= i:
            n += 1
        out.append(spans[n] if spans else (0, 0))
    return Alignment(out)


def find_copy(
    masked: str, text: str, values: Mapping[str, str], near: int = 0
) -> tuple[int, int, Alignment] | None:
    """Where a passage of which we have a masked copy stands in a longer text.

    Returns its start, its end and where its characters are, counted from its start.
    """
    said = _TOKEN_RE.sub(lambda m: values.get(m[0], m[0]), masked)
    if not (words := said.split()):
        return None
    pattern = re.compile(r"\s+".join(map(re.escape, words)))
    if not (m := pattern.search(text, near) or pattern.search(text)):
        return None
    where = align(masked, m[0], values)
    return (m.start(), m.end(), where) if where else None


def text_changes(old: str, new: str) -> list[tuple[int, int, str]]:
    """The stretches of `old` that differ from `new`, whole words at a time."""
    olds, news = _PART_RE.findall(old), _PART_RE.findall(new)
    same = list[tuple[int, int, int]]()
    if len(olds) * len(news) <= _MOST_COMPARISONS:
        matcher = difflib.SequenceMatcher(None, olds, news, autojunk=False)
        alike = matcher.ratio() >= _ALIKE
        for a, b, size in matcher.get_matching_blocks()[:-1]:
            at_start = a == b == 0
            at_end = (a + size, b + size) == (len(olds), len(news))
            words = sum(part[0].isalnum() for part in olds[a : a + size])
            if at_start or at_end or (alike and words >= _MIN_KEPT_WORDS):
                same.append((a, b, size))
    changes: list[tuple[int, int, str]] = []
    from_a = from_b = 0
    for a, b, size in [*same, (len(olds), len(news), 0)]:
        if a > from_a or b > from_b:
            start = len("".join(olds[:from_a]))
            words = "".join(news[from_b:b])
            gone = "".join(olds[from_a:a])
            blank = len(words) - len(words.rstrip())
            if (
                blank
                and words.strip()
                and gone.strip()
                and gone.endswith(words[-blank:])
            ):
                gone, words = gone[:-blank], words[:-blank]
            changes.append((start, start + len(gone), words))
        from_a, from_b = a + size, b + size
    return changes


def plain_moves(root: etree._Element) -> None:
    """Turns tracked moves into a deletion and an insertion, which is what they come to."""
    for el in list(root.iter(*_tags("moveFrom moveTo"))):
        gone = el.tag == f"{_W}moveFrom"
        el.tag = f"{_W}del" if gone else f"{_W}ins"
        if gone:
            _rename(el, _IN_DELETION)
    ranges = "moveFromRangeStart moveFromRangeEnd moveToRangeStart moveToRangeEnd"
    for el in list(root.iter(*_tags(ranges))):
        if (parent := el.getparent()) is not None:
            parent.remove(el)


def _rename(top: etree._Element, names: Mapping[str, str]) -> None:
    for old, new in names.items():
        for node in list(top.iter(f"{_W}{old}")):
            node.tag = f"{_W}{new}"


class RevisionIds:
    """Hands out numbers for tracked changes that the document does not use yet."""

    def __init__(self, root: etree._Element) -> None:
        ids = (el.get(f"{_W}id") or "" for el in root.iter(etree.Element))
        self._used = {int(v) for v in ids if v.isascii() and v.isdigit()}
        self._last = max((n for n in self._used if n < _LARGEST_ID), default=0)

    def next(self) -> str:
        self._last += 1
        while self._last in self._used:
            self._last += 1
        return str(self._last)


class ParagraphEditor:
    """Changes the words of one paragraph with tracked changes by one author.

    Positions count the characters of `text`. Make several changes from the last to the
    first, so that the earlier positions stay right.
    """

    def __init__(
        self,
        paragraph: etree._Element,
        *,
        author: str,
        date: str,
        new_id: Callable[[], str],
    ) -> None:
        self.p = paragraph
        self._author, self._date, self._new_id = author, date, new_id
        self._touched: list[etree._Element] = []

    @property
    def text(self) -> str:
        """The words of the paragraph with every pending change accepted."""
        return paragraph_text(self.p)

    def marked(self, kind: str) -> bool:
        """True when this editor has marked an insertion ("ins") or a deletion ("del")."""
        return any(el.tag == f"{_W}{kind}" for el in self._touched)

    def change(self, start: int, end: int, new_text: str) -> None:
        """Puts `new_text` in the place of the words from `start` to `end`."""
        text = self.text
        if start == end and not new_text:
            return
        if new_text.startswith("\n") and start == end == len(text):
            added = self._typed(new_text[1:], self._like([], end))
            self._paragraph_below(numbered=False).append(added)
            self._touched.append(added)
            return
        if not new_text:  # one of the two spaces around the words goes too
            if text[start - 1 : start].isspace() and text[end : end + 1] in ("", " "):
                start -= 1
            elif not text[:start].strip() and text[end : end + 1].isspace():
                end += 1
        for node in list(self.p.iter(f"{_W}proofErr")):
            _lift_out(node)
        self._open_simple_fields()
        self._split(end)
        self._split(start)
        runs = self._runs(start, end)
        like = self._like(runs, start)
        marks = self._strike(self._with_fields(runs))
        if new_text:
            added = self._typed(new_text, like)
            if marks:
                self._put_after(marks[-1], added)
            else:
                self._put_at(start, added)
            if like is not None and _in_link(like) and not _in_link(added):
                for node in [n for n in added.iter(*_LINK_LOOK)]:
                    _lift_out(node)
            marks.append(added)
        self._touched += marks

    def rewrite(self, new_text: str, start: int = 0, end: int | None = None) -> None:
        """Makes a stretch of the text read as `new_text`, and marks only what differs."""
        old = self.text[start:end]
        for first, last, words in reversed(text_changes(old, new_text)):
            self.change(start + first, start + last, words)

    def remove(self) -> None:
        """Marks the whole paragraph as deleted, so that no empty line is left of it."""
        self.change(0, len(self.text), "")
        if (props := self.p.find(_PPR)) is None:
            props = etree.Element(_PPR)
            self.p.insert(0, props)
        self._mark_in(props).insert(0, self._change("del"))

    def reverse(self) -> None:
        """Undoes the other side's pending changes with tracked changes of our own."""
        theirs = [el for el in self._pending() if el.get(f"{_W}author") != self._author]
        for el in theirs:
            if el.tag in _ADDED:
                runs = list(dict.fromkeys(leaf.run for leaf in _leaves(el)))
                self._touched += self._strike(self._with_fields(runs))
        whole = self._mark_of(_ADDED)
        if whole is not None and not self.text.strip():
            whole.addnext(self._change("del"))
        self._restore([el for el in theirs if el.tag in _GONE])

    def restore(self) -> None:
        """Puts back the words that are marked as deleted, with their formatting."""
        self._restore([el for el in self._pending() if el.tag in _GONE])

    def _restore(self, gone: list[etree._Element]) -> None:
        if gone and self._mark_of(_GONE) is not None and not self.text.strip():
            self._start_paragraph()
            for el in gone:
                if copies := _copies(el):
                    self._touched.append(self._change("ins"))
                    self._touched[-1].extend(copies)
                    self.p.append(self._touched[-1])
            return
        for el in gone:
            if copies := _copies(el):
                self._touched.append(self._change("ins"))
                self._touched[-1].extend(copies)
                self._put_after(el, self._touched[-1])

    def _start_paragraph(self) -> None:
        """Goes on in a new paragraph, as a deleted one cannot take new words."""
        self.p, self._touched = self._paragraph_below(), []

    def _paragraph_below(self, *, numbered: bool = True) -> etree._Element:
        """An empty paragraph after this one that looks like it, marked as added."""
        new = etree.Element(f"{_W}p")
        old = self.p.find(_PPR)
        props = etree.Element(_PPR) if old is None else copy.deepcopy(old)
        for name in ("sectPr", "pPrChange"):
            for node in props.findall(f"{_W}{name}"):
                props.remove(node)
        if not numbered:
            _take_number_off(props)
        mark = self._mark_in(props)
        for node in [c for c in mark if c.tag in _ADDED | _GONE | _NOT_COPIED]:
            mark.remove(node)
        mark.insert(0, self._change("ins"))
        new.append(props)
        self.p.addnext(new)
        return new

    @staticmethod
    def _mark_in(props: etree._Element) -> etree._Element:
        """The properties of the paragraph mark, which are made if there are none."""
        if (mark := props.find(_RPR)) is None:
            mark = etree.Element(_RPR)
            after = [c for c in props if c.tag in _tags("sectPr pPrChange")]
            props.insert(props.index(after[0]) if after else len(props), mark)
        return mark

    def accept(self) -> bool:
        """Takes over the pending changes. Returns False when that removes the paragraph."""
        for el in self._pending():
            if el.tag in _GONE:
                for node in list(el.iter(*_MARKERS, f"{_W}commentReference")):
                    top = node if node.tag in _MARKERS else node.getparent()
                    if top is not None:
                        el.addprevious(top)
                _lift_out(el)
            else:
                for child in list(el):
                    el.addprevious(child)
                _lift_out(el)
        if (added := self._mark_of(_ADDED)) is not None:
            _lift_out(added)
        if (gone := self._mark_of(_GONE)) is None or self.text.strip():
            return True
        _lift_out(gone)
        following = self.p.getnext()
        if (
            following is None
            or following.tag != f"{_W}p"
            or self.p.find(f"{_PPR}/{_W}sectPr") is not None
            or any(node.tag in _OBJECTS for node in self.p.iter())
        ):
            return True
        # Comments and open bookmarks go on in the next paragraph.
        bookmarks = [c.get(f"{_W}id") for c in self.p if c.tag in _BOOKMARKS]
        at = 0 if following.find(_PPR) is None else 1
        for child in list(self.p):
            closed = bookmarks.count(child.get(f"{_W}id")) == 2
            if child.tag != _PPR and not (child.tag in _BOOKMARKS and closed):
                following.insert(at, child)
                at += 1
        _lift_out(self.p)
        return False

    def comment(self, number: int, start: int = 0, end: int | None = None) -> None:
        """Attaches a comment to our changes, or else to the words from `start` to `end`."""
        spots = [el for el in self._touched if self.p in el.iterancestors()]
        if not spots:
            end = len(self.text) if end is None else end
            self._split(end)
            self._split(start)
            spots = list(self._runs(start, end))
        tops = [self._top(s) for s in spots]
        first = _ox.w_lxml_el("commentRangeStart", id=str(number))
        last = _ox.w_lxml_el("commentRangeEnd", id=str(number))
        order = {el: i for i, el in enumerate(self.p)}
        if tops:
            min(tops, key=order.__getitem__).addprevious(first)
            max(tops, key=order.__getitem__).addnext(last)
        else:
            self.p.extend([first, last])
        ref = _ox.w_lxml_el("r")
        ref.append(_ox.w_lxml_el("commentReference", id=str(number)))
        last.addnext(ref)

    # How the runs are taken apart and put together.

    def _pending(self) -> list[etree._Element]:
        """The pending insertions and deletions in the text, without those inside another."""
        out: list[etree._Element] = []

        def _walk(node: etree._Element) -> None:
            for child in node:
                if child.tag in _ADDED | _GONE:
                    out.append(child)
                elif child.tag not in NO_WORDS:
                    _walk(child)

        _walk(self.p)
        # A deletion inside an insertion goes first, so that the rest is simply kept.
        inner = [
            e for el in out if el.tag in _ADDED for e in el.iter(*_GONE) if e is not el
        ]
        return inner + out

    def _mark_of(self, kinds: frozenset[str]) -> etree._Element | None:
        """The mark that says that the paragraph itself was added or deleted."""
        props = self.p.find(f"{_PPR}/{_RPR}")
        marks = [] if props is None else [c for c in props if c.tag in kinds]
        return marks[0] if marks else None

    def _change(self, kind: str) -> etree._Element:
        return _ox.w_lxml_el(
            kind, id=self._new_id(), author=self._author, date=self._date
        )

    def _top(self, node: etree._Element) -> etree._Element:
        while (parent := node.getparent()) is not None and parent is not self.p:
            node = parent
        return node

    def _runs(self, start: int, end: int) -> list[etree._Element]:
        """The runs that hold the text from `start` to `end`, once it is split there."""
        inside = (x.run for x in _leaves(self.p) if x.start >= start and x.end <= end)
        return list(dict.fromkeys(inside))

    def _split(self, at: int) -> None:
        """Makes sure that a run ends where the text reaches `at`."""
        for leaf in _leaves(self.p):
            if leaf.start == at and at:
                first = leaf.node
            elif leaf.start < at < leaf.end:
                first = copy.deepcopy(leaf.node)
                first.text, leaf.node.text = (
                    leaf.text[at - leaf.start :],
                    leaf.text[: at - leaf.start],
                )
                for node in (first, leaf.node):
                    node.set(_ox.XML_SPACE, "preserve")
                leaf.node.addnext(first)
            else:
                continue
            if any(c.tag != _RPR for c in first.itersiblings(preceding=True)):
                rest = _same_run(leaf.run)
                rest.extend([first, *first.itersiblings()])
                leaf.run.addnext(rest)
            return

    def _strike(self, runs: Iterable[etree._Element]) -> list[etree._Element]:
        """Marks runs as deleted, and returns the marks."""
        marks: list[etree._Element] = []
        for whole in list(runs):
            for run in _without_objects(whole):
                if not marks or run.getprevious() is not marks[-1]:
                    marks.append(self._change("del"))
                    run.addprevious(marks[-1])
                marks[-1].append(run)
                _rename(run, _IN_DELETION)
        return marks

    def _like(self, runs: list[etree._Element], at: int) -> etree._Element | None:
        """The run whose formatting new words take: the first replaced, or the one before."""
        said = [r for r in runs if paragraph_text(r).strip()] or runs
        if not said:
            leaves = _leaves(self.p)
            before = [x.run for x in leaves if x.end <= at and x.text.strip()]
            said = before[-1:] or [x.run for x in leaves[:1]]
        plain = [r for r in said if not _in_link(r)]
        return (plain or said or [None])[0]  # type: ignore[list-item]

    def _typed(self, text: str, like: etree._Element | None) -> etree._Element:
        """A tracked insertion of `text` that looks like another run."""
        run = etree.Element(_RUN)
        if like is not None and (props := like.find(_RPR)) is not None:
            props = copy.deepcopy(props)
            for node in [c for c in props if c.tag in _NOT_COPIED]:
                props.remove(node)
            run.append(props)
        add_words(run, _ox.xml_safe(text))
        added = self._change("ins")
        added.append(run)
        return added

    def _put_at(self, at: int, new: etree._Element) -> None:
        """Places an element between two characters of the text."""
        leaves = _leaves(self.p)
        if before := [x for x in leaves if x.end <= at]:
            self._put_after(self._after_field(before[-1].run), new)
        elif leaves:
            self._top(leaves[0].run).addprevious(new)
        else:
            self.p.append(new)

    def _put_after(self, spot: etree._Element, new: etree._Element) -> None:
        """Places an element after another, outside the other side's pending changes."""
        parent = spot.getparent()
        while parent is not None and parent is not self.p:
            rest = [s for s in spot.itersiblings() if _leaves(_around(s))]
            if rest and parent.tag in _ADDED:
                second = _empty_copy(parent)
                second.set(f"{_W}id", self._new_id())
                second.extend(list(spot.itersiblings()))
                parent.addnext(second)
            elif rest:
                break  # in the middle of a link: the new words belong to it
            spot, parent = parent, parent.getparent()
        spot.addnext(new)

    # Fields: cross-references, dates, page numbers.

    def _fields(self) -> Iterator[list[etree._Element]]:
        """The runs of each complete field, from its first to its last."""
        runs = [
            r
            for r in self.p.iter(_RUN)
            if not any(a.tag in _OBJECTS | _GONE for a in _above(r, self.p))
        ]
        open_at: list[int] = []
        for i, run in enumerate(runs):
            for char in run.iter(f"{_W}fldChar"):
                kind = char.get(f"{_W}fldCharType")
                if kind == "begin":
                    open_at.append(i)
                elif kind == "end" and open_at:
                    yield runs[open_at.pop() : i + 1]

    def _with_fields(self, runs: list[etree._Element]) -> list[etree._Element]:
        """Adds the hidden parts of the fields whose whole result is among `runs`."""
        if not runs:
            return runs
        order = {r: i for i, r in enumerate(self.p.iter(_RUN))}
        wanted, shown = set(runs), {x.run for x in _leaves(self.p)}
        first, last = order[runs[0]], order[runs[-1]]
        for field in self._fields():
            result = [r for r in field if r in shown]
            if (
                wanted.issuperset(result)
                if result
                else first < order[field[0]] and order[field[-1]] < last
            ):
                wanted.update(field)
        return sorted(wanted, key=order.__getitem__)

    def _after_field(self, run: etree._Element) -> etree._Element:
        """The end of the field whose result a run closes, or the run itself."""
        shown = {x.run for x in _leaves(self.p)}
        for field in self._fields():
            if run in field and not any(
                r in shown for r in field[field.index(run) + 1 :]
            ):
                run = field[-1]
        return run

    def _open_simple_fields(self) -> None:
        """Writes `fldSimple` fields out in full, as only those can be marked as deleted."""
        for field in list(self.p.iter(f"{_W}fldSimple")):
            runs = [_ox.w_lxml_el("r") for _ in range(4)]
            code = _ox.w_lxml_sub(runs[1], "instrText", xml_space="preserve")
            code.text = field.get(f"{_W}instr") or ""
            for run, kind in ((0, "begin"), (2, "separate"), (3, "end")):
                _ox.w_lxml_sub(runs[run], "fldChar", fldCharType=kind)
            result = [c for c in field if c.tag != f"{_W}fldData"]
            for node in [*runs[:3], *result, runs[3]]:
                field.addprevious(node)
            _lift_out(field)


def add_words(run: etree._Element, text: str) -> None:
    """Writes a text into a run, with its tabs and line breaks."""
    for part in re.split(r"([\n\t])", text):
        if part in ("\n", "\t"):
            run.append(_ox.w_lxml_el("br" if part == "\n" else "tab"))
        elif part:
            run.append(_ox.w_lxml_el("t", xml_space="preserve"))
            run[-1].text = part


def _lift_out(node: etree._Element) -> None:
    if (parent := node.getparent()) is not None:
        parent.remove(node)


def _around(node: etree._Element) -> etree._Element:
    """A stand-in parent, so that the text of a single element can be read."""
    top = etree.Element("around")
    top.append(copy.deepcopy(node))
    return top


def _in_link(run: etree._Element) -> bool:
    return any(a.tag == f"{_W}hyperlink" for a in run.iterancestors())


def _take_number_off(props: etree._Element) -> None:
    """Takes a paragraph out of its numbered list, also when its style numbers it."""
    number = props.find(f"{_W}numPr")
    if number is None:
        if props.find(f"{_W}pStyle") is None:
            return
        number = etree.Element(f"{_W}numPr")
        before = _tags("pStyle keepNext keepLines pageBreakBefore framePr widowControl")
        props.insert(sum(c.tag in before for c in props), number)
    for node in list(number):
        number.remove(node)
    number.append(_ox.w_lxml_el("numId", val="0"))


def _empty_copy(element: etree._Element) -> etree._Element:
    return etree.Element(element.tag, cast(Any, dict(element.items())))


def _same_run(run: etree._Element) -> etree._Element:
    """An empty run with the same formatting."""
    new = _empty_copy(run)
    if (props := run.find(_RPR)) is not None:
        new.append(copy.deepcopy(props))
    return new


def _without_objects(run: etree._Element) -> list[etree._Element]:
    """Moves pictures and comment marks out of a run; returns the runs with the rest."""
    parts = [run]
    while (kept := next((c for c in parts[-1] if c.tag in _KEPT), None)) is not None:
        own, rest = _same_run(run), _same_run(run)
        rest.extend(list(kept.itersiblings()))
        own.append(kept)
        parts[-1].addnext(own)
        own.addnext(rest)
        parts.append(rest)
    for part in [p for p in parts if all(c.tag == _RPR for c in p)]:
        parts.remove(part)
        _lift_out(part)
    return parts


def _copies(gone: etree._Element) -> list[etree._Element]:
    """The deleted words as new runs. Fields come back as plain text."""
    out: list[etree._Element] = []
    for run in gone.iter(_RUN):
        new = _same_run(run)
        for change in list(new.iter(f"{_W}rPrChange")):
            _lift_out(change)
        for child in run:
            if _leaf_text(child):
                new.append(copy.deepcopy(child))
        _rename(new, _IN_INSERTION)
        if any(c.tag != _RPR for c in new):
            out.append(new)
    return out


__all__ = [
    "NO_WORDS",
    "Alignment",
    "ParagraphEditor",
    "RevisionIds",
    "add_words",
    "align",
    "body_paragraphs",
    "find_copy",
    "paragraph_text",
    "plain_moves",
    "text_changes",
]
