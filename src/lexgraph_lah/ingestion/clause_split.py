"""Splits a contract into its numbered clauses (EN and BM)."""

from __future__ import annotations

import re
from typing import NamedTuple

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
    r"\s*(Clause|Section|Klausa|Seksyen|Schedule|Jadual|Appendix|Lampiran|Annex|Annexure|Exhibit)"
    r"\s+([A-Z]\b|\d+[A-Z]?(?:\.\d+[A-Z]?)*)",
    re.IGNORECASE,
)
_MIN_PREAMBLE_CHARS = 10


class ClauseSpan(NamedTuple):
    """One clause of a contract: its ID and where its text starts and ends."""

    clause_id: str
    start: int
    end: int


def _trimmed(text: str, start: int, end: int) -> tuple[int, int]:
    body = text[start:end]
    return start + len(body) - len(body.lstrip()), start + len(body.rstrip())


def split_clauses(text: str) -> list[ClauseSpan]:
    """Splits a contract at its clause headings. A text without headings is one clause."""
    headings = [
        m
        for m in _BOUNDARY_RE.finditer(text)
        if not _REFERENCE_RE.search(text[max(0, m.start() - 25) : m.start()])
    ]
    if not headings:
        start, end = _trimmed(text, 0, len(text))
        return [ClauseSpan("SEC-1.0", start, end)] if end > start else []
    spans: list[ClauseSpan] = []
    start, end = _trimmed(text, 0, headings[0].start())
    if end - start > _MIN_PREAMBLE_CHARS:
        spans.append(ClauseSpan("SEC-0.0", start, end))
    seen: dict[str, int] = {}
    for i, m in enumerate(headings, 1):
        following = headings[i].start() if i < len(headings) else len(text)
        start, end = _trimmed(text, m.start(), following)
        number = _NUMBER_RE.search(m["header"].strip())
        clause_id = f"SEC-{number[1] or number[2]}" if number else f"SEC-{i}.0"
        seen[clause_id] = nth = seen.get(clause_id, 0) + 1
        spans.append(
            ClauseSpan(clause_id if nth == 1 else f"{clause_id}-{nth}", start, end)
        )
    return spans


def clause_name(clause_id: str, text: str = "", *, malay: bool = False) -> str:
    """What the contract itself calls a clause ("Section 5.1", "Jadual 2"), for use in its wording."""
    if m := _NAME_RE.match(text):
        return f"{m[1].capitalize()} {m[2].upper()}"
    if clause_id.startswith("SEC-"):
        number = clause_id.removeprefix("SEC-").partition("-")[0]
        return f"{'Klausa' if malay else 'Clause'} {number}"
    return clause_id


__all__ = ["ClauseSpan", "clause_name", "split_clauses"]
