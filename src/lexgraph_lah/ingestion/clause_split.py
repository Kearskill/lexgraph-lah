"""Splits a contract into its numbered clauses (EN and BM)."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import NamedTuple

from lexgraph_lah.ingestion.clause_numbers import Mark, clause_marks

# Headings that always start a clause, whatever stands before and after them.
_BOUNDARY_RE = re.compile(
    r"(?:^|(?<=\s)|(?<=\.\s))(?P<header>"
    r"(?:SEC-\d+(?:\.\d+)*)"
    r"|(?:(?:Clause|Section|Seksyen|Klausa)\s+\d+(?:\.\d+)*(?:\([a-zA-Z0-9]+\))?(?:\s+[^:\n]{0,60})?:)"
    r"|(?:^(?:Schedule|Jadual|Appendix|Lampiran)\s+[A-Za-z0-9]+(?:\s+[^:\n|]{0,50})?(?::|\s*\||\s+[-—]))"
    r"|(?:^\d+(?:\.\d+)+\s+[A-Z][A-Za-z0-9\s\-/&]+:))",
    re.IGNORECASE | re.MULTILINE,
)
# "Notwithstanding Clause 4: ..." refers to a clause; it does not start one.
_REFERENCE_RE = re.compile(
    r"\b(?:notwithstanding|subject\s+to|under|in|to|of|see|pursuant\s+to|dalam|kepada|bawah)\s+$",
    re.IGNORECASE,
)
_NUMBER_RE = re.compile(
    r"(?:SEC-|Clause\s+|Section\s+|Klausa\s+|Seksyen\s+)(\d+(?:\.\d+)*)|^(\d+(?:\.\d+)+)",
    re.IGNORECASE,
)
_NAME_RE = re.compile(
    r"\s*(Clause|Section|Article|Klausa|Seksyen|Perkara|Fasal|Schedule|Jadual|Appendix|Lampiran"
    r"|Annex|Annexure|Attachment|Exhibit)\s+([A-Z]\b|[IVX]+\b|\d+[A-Z]?(?:\.\d+[A-Z]?)*)",
    re.IGNORECASE,
)
_SCHEDULE_NAME_RE = re.compile(
    r"(Schedule|Jadual|Appendix|Lampiran)\s+([A-Za-z0-9]+)", re.IGNORECASE
)
_MIN_PREAMBLE_CHARS = 10
# A short text or a short clause headed "Clause 5:" stays whole, whatever numbers are in it.
_SHORT = 400
_SHORT_CLAUSE = 2000
# A longer clause is cut at its headings and paragraphs.
_LONG = 6000
_PIECE = 2500
_MAX_TITLE, _MAX_LEAD_IN = 80, 160
_LINE_BREAK_RE = re.compile(r"\n\s*")
_SAYS_RE = re.compile(
    r"\b(?:shall|must|will|may|is|are|has|have|not|be|agrees?|hendaklah|mesti(?:lah)?|tidak|boleh|adalah|akan)\b",
    re.IGNORECASE,
)
_TITLE_END_RE = re.compile(r"[.:]\s|[.:]$|\s[-–—]\s")
# "(b) ..." or "and ..." belongs to the lines before it.
_GOES_ON_RE = re.compile(r"\(?[a-z0-9]{1,4}[.)]\s|[a-z]")
_HEADING_LINE_RE = re.compile(r"^[ \t]*(?P<line>[A-Z][^\n]{2,79})$", re.MULTILINE)


class ClauseSpan(NamedTuple):
    """One clause of a contract: its ID, where its text starts and ends, and what it belongs to.

    `context` is the heading or lead-in of the clause it is part of ("Data breach" for 9.1), which
    may be needed to understand it.
    """

    clause_id: str
    start: int
    end: int
    context: str = ""


class _Start(NamedTuple):
    start: int
    clause_id: str
    mark: Mark | None  # its number, if it stands in a row of numbers
    written: bool = False  # a heading of `_BOUNDARY_RE`


def _trimmed(text: str, start: int, end: int) -> tuple[int, int]:
    body = text[start:end]
    return start + len(body) - len(body.lstrip()), start + len(body.rstrip())


def _written(text: str) -> list[_Start]:
    """The headings that always start a clause, such as "Clause 5:" or "Schedule 1 -"."""
    headings = [
        m
        for m in _BOUNDARY_RE.finditer(text)
        if not _REFERENCE_RE.search(text[max(0, m.start() - 25) : m.start()])
    ]
    found: list[_Start] = []
    for i, m in enumerate(headings, 1):
        number = _NUMBER_RE.search(m["header"].strip())
        clause_id = f"SEC-{number[1] or number[2]}" if number else f"SEC-{i}.0"
        found.append(_Start(m.start(), clause_id, None, True))
    return found


def _with_numbers(text: str, written: list[_Start]) -> list[_Start]:
    """`written` and the numbers that start clauses without such a heading ("5.1 Fees ...")."""
    marks = _without_items(text, clause_marks(text))
    if len(text) < _SHORT and len(marks) < 4:
        return written
    if len(marks) >= max(4, 3 * len(written)):
        # Here a "Section 3.5: ..." in the middle of a line is a reference.
        starts = {m.start for m in marks}
        written = [
            w
            for w in written
            if w.start in starts
            or text[max(0, w.start - 80) : w.start].rstrip(" \t\u00a0")[-1:]
            in {"", "\n"}
        ]
    found, ends = list(written), [*(w.start for w in written[1:]), len(text)]
    at = 0
    for mark in marks:
        while at < len(written) and written[at].start <= mark.start:
            at += 1
        if at:
            heading, end = written[at - 1], ends[at - 1]
            if heading.start == mark.start:
                found[at - 1] = heading._replace(mark=mark)
                continue
            in_figures = text[heading.start].isdigit()  # "3.2 Fees:", not "Clause 3:"
            if end - heading.start < _SHORT_CLAUSE and not (
                mark.style == "schedule"
                or ((in_figures or mark.style != "plain") and _after(heading, mark))
            ):
                continue
        name = mark.label if mark.style == "schedule" else f"SEC-{mark.label}"
        found.append(_Start(mark.start, name, mark))
    if len(found) > len(written):  # "SEC-2.0" would pass for clause 2
        found[: len(written)] = [
            w._replace(clause_id=f"{m[1]}-{m[2]}".upper())
            if (m := _SCHEDULE_NAME_RE.match(text, w.start))
            else w
            for w in found[: len(written)]
        ]
    return sorted(found, key=lambda s: s.start)


def _without_items(text: str, marks: list[Mark]) -> list[Mark]:
    """Leaves out the parts of one sentence: "5. The Supplier shall: 5.1 ... 5.2 ..." is one clause."""
    kept: list[Mark] = []
    ends = [*(m.start for m in marks[1:]), len(text)]
    inside: tuple[int, ...] = ()
    for i, mark in enumerate(marks):
        if inside and _is_part(mark.number, inside):
            continue
        kept.append(mark)
        inside, limit, last = (), mark.start + _SHORT_CLAUSE, i + 1
        words = text[mark.end : ends[i]].rstrip()
        if words.endswith(":") and _SAYS_RE.search(words[-_SHORT:]):
            while (
                last < len(marks)
                and marks[last].start < limit
                and _is_part(marks[last].number, mark.number)
            ):
                last += 1
            inside = mark.number if ends[last - 1] < limit else ()
    return kept


def _is_part(number: tuple[int, ...], of: tuple[int, ...]) -> bool:
    return len(number) > len(of) and number[: len(of)] == of


def _after(heading: _Start, mark: Mark) -> bool:
    """Whether `mark` is the number of a later clause, not of a part of the clause `heading`."""
    try:
        number = tuple(int(n) for n in heading.clause_id[4:].split("."))
    except ValueError:
        return False
    return mark.number > number and mark.number[: len(number)] != number


def _lead_in(words: str) -> str:
    """The heading or lead-in of a clause for its sub-clauses, "" if it is a sentence of its own."""
    whole = " ".join(words[:_SHORT].split())
    if whole.endswith(":") and len(whole) <= _MAX_LEAD_IN and len(words) < _SHORT:
        return whole.rstrip(" :")
    first_line = words[:_SHORT].strip().partition("\n")[0]
    for heading in (whole, first_line):  # a heading may have two lines
        title = _TITLE_END_RE.split(heading.lstrip(" .:-–—"), maxsplit=1)[0].strip()
        if title and len(title) <= _MAX_TITLE and not _SAYS_RE.search(title):
            return title
    return ""


def _title(mark: Mark, words: str) -> str:
    """What the clause or schedule with this number is headed."""
    if mark.style != "schedule":
        return _lead_in(words)
    line, _, below = words.partition("\n")
    return _lead_in(line) or (_lead_in(below) if len(below) <= _MAX_LEAD_IN else "")


def _cut(text: str, start: int, end: int) -> Iterator[tuple[int, int]]:
    """Cuts a long clause at headings, else between paragraphs."""
    if end - start <= _LONG:
        yield start, end
        return
    headings = {
        m.start()
        for m in _HEADING_LINE_RE.finditer(text, start + 1, end)
        if m["line"].rstrip()[-1:] not in {".", ",", ";", ":"}
        and (m["line"].isupper() or m["line"].istitle())
    }
    first = start
    for line in (m.end() for m in _LINE_BREAK_RE.finditer(text, start, end)):
        size = line - first
        if (
            size >= _LONG
            or (size >= _PIECE and not _GOES_ON_RE.match(text, line))
            or (size >= _PIECE / 5 and line in headings)
        ):
            yield _trimmed(text, first, line)
            first = line
    yield _trimmed(text, first, end)


def _in_order(
    text: str, starts: list[_Start]
) -> Iterator[tuple[str, int, int, str, str]]:
    """The ID, start, end, context and title of each clause.

    A bare heading goes with its first sub-clause.
    """
    titles: dict[tuple[int, ...], str] = {}
    begin: int | None = None
    numbered = False  # a list of schedules may stand before clause 1
    for here, after in zip(starts, [*starts[1:], None], strict=False):
        begin = here.start if begin is None else begin
        end = after.start if after else len(text)
        context = title = ""
        if here.mark:
            number, words = here.mark.number, text[here.mark.end : end]
            titles = {
                n: t for n, t in titles.items() if n != number and n == number[: len(n)]
            }
            context = " - ".join(t for t in titles.values() if t)
            numbered = numbered or bool(number)
            titles[number] = title = _title(here.mark, words) if numbered else ""
            if (
                number
                and after
                and after.mark
                and not (here.written or after.written)
                and _is_part(after.mark.number, number)
                and len(words) < _SHORT
                and len(" ".join(words.split())) <= len(title) + 2
            ):
                continue
        else:
            titles = {}
        yield here.clause_id, begin, end, context, title
        begin = None


def split_clauses(text: str) -> list[ClauseSpan]:
    """Splits a contract at its clause headings and numbers. A short text without them is one clause."""
    starts = _with_numbers(text, _written(text))
    before = _trimmed(text, 0, starts[0].start if starts else len(text))
    clauses = list(_in_order(text, starts))
    if not starts and before[1] > before[0]:
        clauses.append(("SEC-1.0", *before, "", ""))
    elif before[1] - before[0] > _MIN_PREAMBLE_CHARS:
        clauses.insert(0, ("SEC-0.0", *before, "", ""))
    spans: list[ClauseSpan] = []
    seen: dict[str, int] = {}
    for clause_id, start, end, context, title in clauses:
        seen[clause_id] = nth = seen.get(clause_id, 0) + 1
        name = clause_id if nth == 1 else f"{clause_id}-{nth}"
        first, *later = _cut(text, *_trimmed(text, start, end))
        spans.append(ClauseSpan(name, *first, context))
        headed = " - ".join(t for t in (context, title) if t)
        spans.extend(
            ClauseSpan(f"{name}-p{n}", *part, headed)
            for n, part in enumerate(later, 2)
            if part[1] > part[0]
        )
    return spans


def clause_name(clause_id: str, text: str = "", *, malay: bool = False) -> str:
    """What the contract itself calls a clause ("Section 5.1", "Jadual 2"), for use in its wording."""
    number = clause_id.removeprefix("SEC-").partition("-")[0]
    is_clause = clause_id.startswith("SEC-")
    # "Article 5 Fees" stands before 5.1 when it is the heading of the whole clause 5.
    is_part = is_clause and "." in number and not number.endswith(".0")
    if (m := _NAME_RE.match(text)) and not (is_part and "." not in m[2]):
        return f"{m[1].capitalize()} {m[2].upper()}"
    if is_clause:
        return f"{'Klausa' if malay else 'Clause'} {number}"
    return clause_id


__all__ = ["ClauseSpan", "clause_name", "split_clauses"]
