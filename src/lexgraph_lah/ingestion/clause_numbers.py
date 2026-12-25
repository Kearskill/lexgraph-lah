"""Finds the numbers that start clauses at the beginning of a line (EN and BM).

A line that starts with "4.", "4.1", "Section 4.1" or "Article IV" may start a clause, but also an
item of a list, a line of a table of contents, a date or an address. Such numbers count as clauses
only in rows that count on from one another, as 4, 4.1, 4.2, 5 do.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from collections.abc import Set as AbstractSet
from typing import NamedTuple

_WORDS = frozenset(
    {"section", "clause", "article", "klausa", "seksyen", "artikel", "perkara", "fasal"}
)
_MARK_RE = re.compile(
    r"^[ \t\u00a0\ufeff]*(?:"
    r"(?P<word>[A-Z][A-Za-z]{4,6})[ \t\u00a0]+(?P<word_no>\d{1,3}(?:\.\d{1,3})*|[IVXL]{1,7})(?![\w(]|\.\d)"
    r"|(?P<dotted>\d{1,3}(?:\.\d{1,3})+)(?:\.?(?=\s)|\.?(?=[A-Z(]))"
    r"|(?P<plain>\d{1,2})(?:(?P<sep>[.)])\s{0,8}|[ \t]+)(?=[A-Z\"“‘'\[(])"
    r"|(?P<roman>[IVX]{1,6})\.[ \t]+(?=[A-Z])"
    r")",
    re.MULTILINE,
)
_SCHEDULE_RE = re.compile(
    r"^[ \t\u00a0]*(?P<word>Schedule|Exhibit|Annex|Annexure|Appendix|Attachment|Jadual|Lampiran)[ \t]+"
    r"[\"“']?(?P<label>\d{1,2}[A-Z]?|[A-Z](?:-?\d{1,2})?|[IVX]{1,5})\b(?![.-]\d)[\"”']?(?P<rest>[^\n]{0,81})$",
    re.MULTILINE | re.IGNORECASE,
)
# Text taken from a PDF often has a whole page in one line: "... of the fees. 5.2 Late payment. If ...".
_INLINE_RE = re.compile(
    r"(?<=[ \t\u00a0])(?:(?P<word>Section|SECTION|Article|ARTICLE|Clause|CLAUSE)[ \t\u00a0]+(?P<word_no>\d{1,3}(?:\.\d{1,3})*)"
    r"|(?P<dotted>\d{1,3}(?:\.\d{1,3})+)|(?P<plain>\d{1,2})(?=\.))\.?(?=\s+[A-Z\"“‘\[(])"
)
_SENTENCE_END_RE = re.compile(r"[.;:!?)\"”\]]\s*$")
# "... under Clause / 5.1 above": the line goes on with a reference.
_GOES_ON_RE = re.compile(
    r"\b(?:clauses?|sections?|articles?|paragraphs?|klausa|seksyen|perkara|fasal|perenggan|under|in|to|of|see"
    r"|and|or|with|by|than|the|this|from|at|for|no|dan|atau|dalam|kepada|bawah|di|dengan|oleh|RM|USD|US\$|\$)\s*$",
    re.IGNORECASE,
)
# "...; and / 5.2 keep ...": an item of a list, which stays in its clause.
_ITEM_RE = re.compile(r"[;,]\s*(?:(?:and|or|and/or|dan|atau)\s*)?$", re.IGNORECASE)
_OPENS_LIST_RE = re.compile(r":\s*$")
_AGREE_RE = re.compile(
    r"\b(?:as\s+follows|agree[sd]?|agree\s+that|witnesseth|berikut|bersetuju(?:\s+bahawa)?)\s*:\s*$",
    re.IGNORECASE,
)
_NOT_A_TITLE_RE = re.compile(
    r"(?:Jan|Feb|Mac|Mar|Apr|May|Mei|Jun|Jul|Julai|Aug|Ogos|Sep|Sept|Oct|Okt|Nov|Dec|Dis)[a-z]*\b(?:\s|,|\.)"
    r"|(?:Jalan|Jln|Lorong|Persiaran|Lebuh|Lebuhraya|Taman|Kampung|Kg)\b"
    r"|[^\n]{0,40}\b(?:Street|St|Road|Rd|Avenue|Ave|Lane|Drive|Boulevard|Blvd|Floor|Suite|Way|Parkway)\b\.?,?\s*",
    re.IGNORECASE,
)
_MEASURE_RE = re.compile(
    r"\s*(?:%|per\s?cent|peratus|million|billion|juta|hours?|days?|months?|years?|hari|bulan|tahun|x)\b|\s*%",
    re.IGNORECASE,
)
_LIST_STYLES = frozenset({"plain", "paren", "roman"})
_ROMAN = {"I": 1, "V": 5, "X": 10, "L": 50}
_MAX_TITLE = 80
_MAX_GOING = 12  # lists within lists, and parts that start again at 1


class Mark(NamedTuple):
    """A number at the start of a line that may start a clause."""

    start: int
    end: int  # where the words after the number start
    number: tuple[int, ...]
    label: str  # the number as the contract writes it, e.g. "1.01"
    style: str  # "section", "dotted", "plain", "paren", "roman" ... or "schedule"
    listed: bool = False  # an item of a list ("...; and"), not a clause
    inline: bool = False  # in the middle of a line


class _Row:
    """Numbers that count on from one another."""

    def __init__(self, mark: Mark, size: int) -> None:
        self.marks, self.styles = [mark], {len(mark.number): mark.style}
        self.sizes, self.opens_list, self.resumed = [size], mark.listed, False

    def gap(self, mark: Mark) -> int | None:
        """How many numbers are missing before `mark`, or None if it does not go on from here."""
        if self.styles.get(len(mark.number), mark.style) != mark.style:
            return None
        return _gap(self.marks[-1].number, mark.number)

    def add(self, mark: Mark, size: int) -> None:
        self.styles.setdefault(len(mark.number), mark.style)
        self.marks.append(mark)
        self.sizes.append(size)

    @property
    def usual_size(self) -> int:
        """The middle one: the last item of a list is followed by the rest of the clause."""
        return sorted(self.sizes)[(len(self.sizes) - 1) // 2]

    @property
    def is_list(self) -> bool:
        return self.opens_list or 2 * sum(m.listed for m in self.marks) >= len(
            self.marks
        )


def _roman(numeral: str) -> int:
    values = [_ROMAN[c] for c in numeral]
    return sum(-v if v < max(values[i:]) else v for i, v in enumerate(values))


def _gap(last: tuple[int, ...], number: tuple[int, ...]) -> int | None:
    if number <= last:
        return None
    same = 0
    while same < min(len(last), len(number)) and last[same] == number[same]:
        same += 1
    before = last[same] if same < len(last) else 0
    return number[same] - before - 1 + sum(max(0, n - 1) for n in number[same + 1 :])


def _number(label: str) -> tuple[int, ...]:
    number = tuple(int(n) for n in label.split("."))
    # "4.0 FEES" is clause 4, followed by 4.1.
    return number[:-1] if len(number) > 1 and number[-1] == 0 else number


def find_marks(text: str) -> list[Mark]:
    """The numbers at line starts that may start a clause, and the headings of schedules."""
    marks: list[Mark] = []
    for m in _MARK_RE.finditer(text):
        before = text[max(0, m.start() - 60) : m.start()]
        line_end = text.find("\n", m.end())
        line = text[m.end() : line_end if line_end != -1 else len(text)]
        listed = bool(_ITEM_RE.search(before))
        if not listed and _GOES_ON_RE.search(before):
            continue
        if word := m["word"]:
            style, label = word.lower(), m["word_no"]
            rest = line.lstrip(" \t\u00a0.:-–—")
            if style not in _WORDS or line[:1] in {",", ")", ";"} or rest[:1].islower():
                continue
            if not label[0].isdigit():
                label = str(_roman(label))
        elif label := m["dotted"]:
            style = "dotted"
            if _MEASURE_RE.match(line):
                continue
        elif label := m["plain"]:
            style = "paren" if m["sep"] == ")" else "plain"
            if not m["sep"] and (
                len(line) > _MAX_TITLE
                or line.rstrip()[-1:] in {",", ";"}
                or _NOT_A_TITLE_RE.match(line)
            ):
                continue
        else:
            style, label = "roman", str(_roman(m["roman"]))
        start = m.start() + len(m[0]) - len(m[0].lstrip())
        opens = (
            style in _LIST_STYLES
            and _OPENS_LIST_RE.search(before)
            and not _AGREE_RE.search(before)
        )
        number = _number(label)
        marks.append(Mark(start, m.end(), number, label, style, listed or bool(opens)))
    return sorted(
        [*marks, *_inline_marks(text, {m.start for m in marks}), *_schedules(text)]
    )


def _inline_marks(text: str, known: set[int]) -> list[Mark]:
    marks: list[Mark] = []
    for m in _INLINE_RE.finditer(text):
        before = text[max(0, m.start() - 40) : m.start()]
        if (
            m.start() in known
            or not before.strip(" \t\u00a0")
            or before.rstrip(" \t\u00a0")[-1:] in {"\n", ","}
            or _GOES_ON_RE.search(before)
            or (not m["dotted"] and not _SENTENCE_END_RE.search(before))
        ):
            continue
        label = m["word_no"] or m["dotted"] or m["plain"]
        style = m["word"].lower() if m["word"] else "dotted" if m["dotted"] else "plain"
        marks.append(
            Mark(
                m.start(),
                m.end(),
                _number(label),
                label,
                style,
                bool(_ITEM_RE.search(before)),
                True,
            )
        )
    return marks


def _schedules(text: str) -> list[Mark]:
    """Headings such as "SCHEDULE 1" or "Exhibit A - Fees" on a line of their own."""
    found = [
        m
        for m in _SCHEDULE_RE.finditer(text)
        if m["word"][0].isupper()
        and not _GOES_ON_RE.search(text[max(0, m.start() - 60) : m.start()])
        and not re.match(r"\s*(?:[,;)]|\.?\s*[a-z])", m["rest"])
        and not re.search(r"(?:\.{3,}|…|\s)\s*\d{1,3}\s*$", m["rest"])
    ]
    # The last line with a name counts: earlier ones are in a list of schedules or are page headers.
    last = {f"{m['word']}-{m['label']}".upper(): m for m in found}
    return [
        Mark(m.start("word"), m.end("label"), (), name, "schedule")
        for name, m in last.items()
    ]


def clause_marks(text: str) -> list[Mark]:
    """The marks that start clauses: rows of numbers that count on, and schedules."""
    marks = find_marks(text)
    ends = [*(m.start for m in marks[1:]), len(text)]
    sizes = [end - mark.start for mark, end in zip(marks, ends, strict=False)]
    rows: list[_Row] = []
    going: list[_Row] = []  # rows that may go on, the innermost last
    for i, (mark, size) in enumerate(zip(marks, sizes, strict=True)):
        ahead = [m for m in marks[i + 1 : i + 5] if m.style != "schedule"]
        if mark.style == "schedule":
            if not ahead or set(ahead[0].number) == {1}:
                going.clear()  # numbering starts again
            continue
        confirmed = any(_gap(mark.number, m.number) == 0 for m in ahead[:3])
        most = 5 if confirmed else 3 if len(mark.number) > 1 else 0
        if mark.inline:
            most = 0
            if any(m.number == mark.number and not m.inline for m in ahead):
                continue  # the clause itself comes at the start of a line
        fits = sorted(
            (
                (gap, -depth)
                for depth, row in enumerate(going)
                if (gap := row.gap(mark)) is not None and gap <= most
            )
        )
        if fits:
            depth = -fits[0][1]
            if len(fits) > 1 and fits[1][0] == fits[0][0]:
                depth = _which(going, -fits[0][1], -fits[1][1], mark, ahead)
            for row in going[depth + 1 :]:
                row.resumed = True
            del going[depth + 1 :]
            going[depth].add(mark, size)
        elif (
            going
            and going[-1].marks[-1].listed
            and going[-1].marks[-1].number == mark.number
        ):
            going[-1].marks[-1] = (
                mark  # the first one was a reference: "Sections 4.1, / 4.2 and"
            )
        elif confirmed or (not mark.inline and (not going or set(mark.number) == {1})):
            rows.append(_Row(mark, size))
            going.append(rows[-1])
            del going[:-_MAX_GOING]
    kept = [m for m in marks if m.style == "schedule"]
    later: set[tuple[int, ...]] = set()
    for row in reversed(rows):
        if _is_clauses(row, later):
            kept.extend(m for m in row.marks if not m.listed)
        later.update(m.number for m in row.marks)
    return sorted(kept)


def _which(
    going: Sequence[_Row], inner: int, outer: int, mark: Mark, ahead: Sequence[Mark]
) -> int:
    """Whether "4." goes on from the list 1, 2, 3 in a clause or from that clause 3."""
    row, around = going[inner], going[outer]
    if mark.listed or any(
        m.number == mark.number and m.style == mark.style for m in ahead
    ):
        return inner
    size = row.usual_size
    return outer if row.is_list or size < min(300, around.usual_size / 2) else inner


def _is_clauses(row: _Row, later: AbstractSet[tuple[int, ...]]) -> bool:
    """Whether a row of numbers is a row of clauses, not a list or a table of contents.

    `later` holds the numbers that come after the row.
    """
    if len(row.marks) < 2:
        return False
    only_top = set(row.styles) == {1} and row.styles[1] in _LIST_STYLES
    if only_top and (row.is_list or (row.resumed and row.usual_size < 600)):
        return False
    if row.usual_size < 90 and len(row.marks) > 3:
        return sum(m.number in later for m in row.marks) < 0.7 * len(row.marks)
    return True


__all__ = ["Mark", "clause_marks", "find_marks"]
