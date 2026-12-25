"""The smallest changes that put a clause right: which words go, and what replaces them.

A clause often holds several sentences, and usually only one of them is a problem. The
compliance check, the counter-draft, the exported Word file, the Word pane and the code
editor all change that sentence (or just its deadline) and leave the rest alone.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Iterable, Mapping

from lexgraph_lah.compliance.clause_checks import ClauseIssue
from lexgraph_lah.core.ooxml_edit import align, find_copy
from lexgraph_lah.ingestion.clause_facts import find_period, read_clause
from lexgraph_lah.ingestion.clause_patterns import (
    ABBREVIATION_RE,
    FIRST_ITEM_RE,
    LIST_ITEM_RE,
)
from lexgraph_lah.ingestion.text_canonicalizer import is_malay
from lexgraph_lah.schemas.domain import (
    ClauseAudit,
    ClauseEdit,
    ContractASTGraph,
    TextPlace,
)
from lexgraph_lah.security.doc_firewall import plain_character

_HEADER_RE = re.compile(
    r"(?:(?:Clause|Section|Klausa|Seksyen|SEC)[\s-]+\d+[A-Z]?(?:\.\d+[A-Z]?)*[^:\n]{0,60}:"
    r"|(?:\d+[A-Z]?(?:\.\d+[A-Z]?)+[.)]?|\d+[.)]?|\d+[A-Z][.)])(?=\s+(?-i:[A-Z“\"(])))\s+",
    re.IGNORECASE,
)
_WORD_RE = re.compile(r"\w+")
_BREAK_RE = re.compile(r"(?<=[.;!?])\s+|\s*\n\s*")
_LAST_WORD_JOINS_RE = re.compile(r"\b(?:and|or|dan|atau)$", re.IGNORECASE)
# The end of a paragraph that is one item of a list.
_MORE_ITEMS_RE = re.compile(r"[;,:](?:\s*(?:and|or|dan|atau))?$", re.IGNORECASE)
_JOINING_WORD_RE = re.compile(r"\s*(?:(?:and|or|dan|atau)\s*)?$", re.IGNORECASE)
_GIVEN_IN_HOURS_UP_TO = 72.0
# How many sentences together may cause a finding.
_MOST_SENTENCES = 3
_NO_CHANGE = "no redline required"


def body_start(clause: str) -> int:
    """Where the text of a clause starts, after its number and title."""
    return m.end() if (m := _HEADER_RE.match(clause)) else 0


def sentence_spans(text: str) -> list[tuple[int, int]]:
    """The sentences of a clause, as positions; its number and title are left out."""
    spans: list[tuple[int, int]] = []
    start = body_start(text)
    for m in _BREAK_RE.finditer(text, start):
        if "\n" not in m[0] and ABBREVIATION_RE.search(text[start : m.start()]):
            continue
        if text[start : m.start()].strip():
            spans.append((start, m.start()))
        start = m.end()
    if not _JOINING_WORD_RE.match(text, start):  # "; and" is no sentence
        spans.append((start, len(text.rstrip())))
    return spans


def sentence_at(text: str, start: int, end: int) -> tuple[int, int]:
    """The sentence, or the run of sentences, that holds a stretch of text."""
    after = max(end, start + 1)
    held = [s for s in sentence_spans(text) if s[0] < after and s[1] > start]
    return (held[0][0], held[-1][1]) if held else (start, end)


def locate(quote: str, text: str, start: int, end: int) -> tuple[int, int, bool]:
    """Finds a quoted sentence in a clause, and says whether all of it stands there.

    An item of a list is quoted after the words that introduce the list, so the end
    of the quote is what counts.
    """
    said = [unicodedata.normalize("NFKC", w).lower() for w in _WORD_RE.findall(quote)]
    words = list(_WORD_RE.finditer(text, start, end))
    there = [unicodedata.normalize("NFKC", m[0]).lower() for m in words]
    most = last = 0
    for i, word in enumerate(there):
        if not said or word != said[-1]:
            continue
        n = 1
        while n <= min(i, len(said) - 1) and there[i - n] == said[-1 - n]:
            n += 1
        if n > most:
            most, last = n, i
    if not most:
        return start, end, False
    first, stop = words[last - most + 1].start(), words[last].end()
    while stop < end and text[stop] in ").;”\"'":
        stop += 1
    while first > start and text[first - 1] in "(“\"'":
        first -= 1
    return first, stop, most == len(said)


def place(
    issue: ClauseIssue, clause: str, *, context: str = ""
) -> tuple[int, int, bool]:
    """Where in a clause a problem is, and whether the whole sentence stands there.

    `context` says what the clause is about when it does not: the other cells of its
    table row, for example.
    """
    facts = read_clause(f"{context}: {clause}" if context else clause)
    said = {str(metric): fact for metric, fact in facts.items()}
    after = len(clause.rstrip())
    if issue.metric not in said:
        return after, after, False
    first, spans = body_start(clause), sentence_spans(clause)
    start, end, whole = locate(said[issue.metric].quote, clause, first, after)
    if whole or len(spans) == 1 or (start, end) != (first, after):
        return start, end, whole
    # Its last word is written another way in the clause, so ask each sentence.
    alone = (s for s in spans if issue.metric in read_clause(clause[slice(*s)]))
    return (*next(alone, (after, after)), True)


def period_wording(hours: float, *, malay: bool) -> str:
    """ "24 hours" for short periods and "30 days" for longer ones."""
    if hours > _GIVEN_IN_HOURS_UP_TO:
        return f"{hours / 24:g} {'hari' if malay else 'days'}"
    return f"{hours:g} {'jam' if malay else 'hour' if hours == 1 else 'hours'}"


def new_period(
    issue: ClauseIssue, clause: str, start: int, end: int
) -> ClauseEdit | None:
    """Puts another period in a sentence that gives too long a one."""
    if not issue.periods:
        return None
    hours, instead = issue.periods
    if not (found := find_period(clause[start:end], hours)):
        return None
    return ClauseEdit(
        start=start + found[0],
        end=start + found[1],
        new_text=period_wording(instead, malay=is_malay(clause)),
        fixes={issue.metric: issue.redline_for(clause)},
    )


def _item_of(clause: str, start: int, end: int) -> tuple[int, int] | None:
    """The words of a list item, without its marker and the `;` or `; and` after it."""
    if m := LIST_ITEM_RE.match(clause[start:end]):
        first = start + m.end()
    elif LIST_ITEM_RE.match(clause[end:].lstrip()) and (
        intro := FIRST_ITEM_RE.search(clause, start, end)
    ):
        first = intro.end()  # the words before it introduce the other items too
    else:
        return None
    item = clause[first:end].rstrip()
    if joins := _LAST_WORD_JOINS_RE.search(item, max(0, len(item) - 5)):
        item = item[: joins.start()]
    while item and (item[-1].isspace() or item[-1] in ".;,"):
        item = item.rstrip().rstrip(".;,")
    return first, first + len(item)


def take_out(clause: str, start: int, end: int) -> ClauseEdit:
    """Removes a sentence. A list item is marked as not used, so that the numbering stays."""
    if item := _item_of(clause, start, end):
        not_used = "[tidak digunakan]" if is_malay(clause) else "[not used]"
        return ClauseEdit(start=item[0], end=item[1], new_text=not_used)
    return ClauseEdit(start=start, end=end, new_text="")


def addition(clause: str, wording: str, problem: str) -> ClauseEdit:
    """Adds a sentence after a clause; below it when the clause ends with a list."""
    end = len(clause.rstrip())
    last_line = clause[clause.rfind("\n", 0, end) + 1 : end]
    listed = _MORE_ITEMS_RE.search(last_line) or (
        "\n" in clause[:end] and LIST_ITEM_RE.match(last_line)
    )
    return ClauseEdit(
        start=end,
        end=end,
        new_text=("\n" if listed else " ") + wording.strip(),
        fixes={problem: wording.strip()},
    )


def rewrite(
    clause: str, start: int, end: int, wording: str, problem: str
) -> list[ClauseEdit]:
    """Puts other wording in the place of a sentence.

    For one of several items of a list the wording goes after the clause.
    """
    wording, alone = wording.strip(), sentence_spans(clause) == [(start, end)]
    if item := _item_of(clause, start, end):
        if not alone:
            return [take_out(clause, start, end), addition(clause, wording, problem)]
        start, end = item
    elif clause[start:end].endswith(";"):
        end -= 1
    if clause[end : end + 1] in {".", ";", ","}:
        wording = wording.rstrip(".")  # the mark in the clause stays
    return [
        ClauseEdit(start=start, end=end, new_text=wording, fixes={problem: wording})
    ]


def instead(quote: str, wording: str, problem: str) -> list[ClauseEdit]:
    """Puts other wording in the place of a whole clause, which keeps its number and title."""
    start = 0 if body_start(wording) else body_start(quote)
    return [
        ClauseEdit(
            start=start,
            end=len(quote.rstrip()),
            new_text=wording.strip(),
            fixes={problem: wording.strip()},
        )
    ]


def changes_nothing(wording: str) -> bool:
    """True when a finding suggests no wording at all."""
    return not wording.strip() or wording.strip().lower().startswith(_NO_CHANGE)


def edits_of(finding: ClauseAudit) -> list[ClauseEdit]:
    """What a finding changes in its quotation. Nothing when it only gives advice."""
    if finding.edits is not None:
        return finding.edits
    wording = finding.recommended_redline.strip()
    if changes_nothing(wording) or wording == finding.exact_quote.strip():
        return []
    return instead(finding.exact_quote, wording, finding.category)


def edits_for(
    issues: Iterable[ClauseIssue], clause: str, *, context: str = ""
) -> list[ClauseEdit]:
    """The changes that put right all the problems found in one clause."""
    edits: list[ClauseEdit] = []
    deadlines: list[tuple[tuple[int, int], ClauseEdit, ClauseIssue]] = []
    rewritten: set[tuple[int, int]] = set()

    def _rewrite(issue: ClauseIssue, sentence: tuple[int, int]) -> None:
        edits.extend(
            rewrite(clause, *sentence, issue.redline_for(clause), issue.metric)
        )

    for issue in issues:
        start, end, whole = place(issue, clause, context=context)
        if start == end:
            edits.append(addition(clause, issue.redline_for(clause), issue.metric))
            continue
        sentence = (start, end) if whole else sentence_at(clause, start, end)
        if edit := new_period(issue, clause, start, end):
            deadlines.append((sentence, edit, issue))
            continue
        rewritten.add(sentence)
        _rewrite(issue, sentence)
        edits.extend(_said_again(issue.metric, clause, sentence))
    for sentence, edit, issue in deadlines:
        if sentence in rewritten:  # the period goes with the rest of the sentence
            _rewrite(issue, sentence)
        else:
            edits.append(edit)
    return merge(clause, edits)


def _said_again(metric: str, clause: str, placed: tuple[int, int]) -> list[ClauseEdit]:
    """Takes out the other sentences that say the same thing."""
    return [
        take_out(clause, start, end)
        for start, end in sentence_spans(clause)
        if (end <= placed[0] or start >= placed[1])
        and (facts := {str(k): v for k, v in read_clause(clause[start:end]).items()})
        and metric in facts
        and isinstance(facts[metric].value, (str, bool))
        and facts[metric].value
    ]


def edits_where(
    clause: str, causes: Callable[[str], bool], wording: str, problem: str
) -> list[ClauseEdit]:
    """Replaces the sentences of a clause that cause a finding.

    `causes` says whether a text causes it. When no sentence does on its own, the
    wording goes after the clause.
    """
    spans = sentence_spans(clause)
    if guilty := [s for s in spans if causes(clause[slice(*s)])]:
        first, *others = guilty
        return merge(
            clause,
            [
                *rewrite(clause, *first, wording, problem),
                *(take_out(clause, *s) for s in others),
            ],
        )
    for size in range(2, min(len(spans), _MOST_SENTENCES) + 1):
        for some in zip(*(spans[i:] for i in range(size)), strict=False):
            start, end = some[0][0], some[-1][1]
            if causes(clause[start:end]):
                return rewrite(clause, start, end, wording, problem)
    return [addition(clause, wording, problem)]


def merge(clause: str, edits: Iterable[ClauseEdit]) -> list[ClauseEdit]:
    """Puts changes in order. Those that touch the same words become one."""
    out: list[ClauseEdit] = []
    for edit in sorted(edits, key=lambda e: (e.start, e.end)):
        if out and out[-1].start == out[-1].end == edit.start == edit.end:
            out[-1] = _one(out[-1:] + [edit], edit.start, edit.end)
            continue
        same = [edit]
        while out and edit.start < out[-1].end:
            same.insert(0, out.pop())
            held = [sentence_at(clause, e.start, e.end) for e in same]
            edit = _one(same, min(s for s, _ in held), max(e for _, e in held))
            same = [edit]
        out.append(edit)
    return out


def _one(edits: list[ClauseEdit], start: int, end: int) -> ClauseEdit:
    """One change that does the work of several in the same place."""
    if len({(e.start, e.end, e.new_text) for e in edits}) == 1:
        start, end, text = edits[0].start, edits[0].end, edits[0].new_text
    else:
        wordings = [w for e in edits for w in e.fixes.values()]
        text = " ".join(dict.fromkeys(wordings)) or edits[-1].new_text.strip()
        if start == end:
            text = edits[0].new_text[:1] + text
    return ClauseEdit(
        start=start,
        end=end,
        new_text=text,
        fixes={k: v for e in edits for k, v in e.fixes.items()},
    )


def in_other_words(
    clause: str, edits: Iterable[ClauseEdit], wording: Callable[[str], str | None]
) -> list[ClauseEdit]:
    """The same changes with other wording for some problems, such as a house position."""
    out: list[ClauseEdit] = []
    for edit in edits:
        other = {k: text for k in edit.fixes if (text := wording(k))}
        if not other:
            out.append(edit)
            continue
        start, end = edit.start, edit.end
        if start != end:
            start, end = sentence_at(clause, start, end)
        words = " ".join(dict.fromkeys((edit.fixes | other).values()))
        lead = edit.new_text[:1] if start == end else ""
        out.append(
            ClauseEdit(
                start=start, end=end, new_text=lead + words, fixes=edit.fixes | other
            )
        )
    return merge(clause, out)


def share(clause: str, found: list[list[ClauseEdit]]) -> list[list[ClauseEdit]]:
    """Gives findings that change the same words the same change, so that none undoes another."""
    joined = [
        e for e in merge(clause, [e for some in found for e in some]) if e.start < e.end
    ]
    return [
        [e for e in joined if any(o.start < e.end and e.start < o.end for o in some)]
        + [e for e in some if e.start == e.end]
        for some in found
    ]


def places_in(
    source: str,
    findings: Iterable[ClauseAudit],
    checked: ContractASTGraph | None,
    values: Mapping[str, str],
) -> list[TextPlace | None]:
    """Where findings and their changes stand in the text that was sent for checking.

    The findings quote the text as it was `checked`, with personal data masked. `values`
    gives what the masks stand for. A quotation that could be in two places has none.
    """
    text = checked.scrubbed_text if checked else ""
    starts = {c.clause_id: c.start_char for c in checked.clauses} if checked else {}
    whole = align(text, source, values, plain_character) if text else None

    def _place(finding: ClauseAudit) -> TextPlace | None:
        quote = finding.exact_quote.rstrip()
        near = starts.get(finding.clause_id)
        in_copy = whole is not None and near is not None
        if in_copy:
            spot = find_copy(quote, text, {}, near or 0)
        else:
            spot = find_copy(quote, source, values)
            again = find_copy(quote, source, values, spot[1]) if spot else None
            if spot and again and again[0] != spot[0]:
                return None
        if spot is None:
            return None
        begin, _, where = spot

        def _span(start: int, end: int) -> tuple[int, int]:
            first, last = (begin + at for at in where.span(start, end))
            return whole.span(first, last) if whole and in_copy else (first, last)

        edits = list[ClauseEdit]()
        for edit in edits_of(finding):
            start, end = _span(min(edit.start, len(quote)), min(edit.end, len(quote)))
            edits.append(edit.model_copy(update={"start": start, "end": end}))
        start, end = _span(0, len(quote))
        return TextPlace(start=start, end=end, edits=edits)

    return [_place(finding) for finding in findings]


def apply(clause: str, edits: Iterable[ClauseEdit]) -> str:
    """The clause as it reads after the changes."""
    for edit in sorted(edits, key=lambda e: (e.start, e.end), reverse=True):
        clause = clause[: edit.start] + edit.new_text + clause[edit.end :]
    return clause


__all__ = [
    "addition",
    "apply",
    "body_start",
    "changes_nothing",
    "edits_for",
    "edits_of",
    "edits_where",
    "in_other_words",
    "instead",
    "locate",
    "merge",
    "new_period",
    "period_wording",
    "place",
    "places_in",
    "rewrite",
    "sentence_at",
    "sentence_spans",
    "share",
    "take_out",
]
