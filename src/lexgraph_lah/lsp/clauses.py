"""Data-protection and incident checks for the editor, from the shared clause reader."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from datetime import date
from typing import NamedTuple

from lexgraph_lah.compliance.clause_checks import (
    ClauseIssue,
    clause_issues,
    notice_target,
)
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.clause_facts import find_period, read_clause
from lexgraph_lah.ingestion.clause_split import split_clauses
from lexgraph_lah.ingestion.text_canonicalizer import is_malay
from lexgraph_lah.schemas import domain as _d

PDPA_72H = 72.0
_CODES = {
    "incident_notice_refused": "LEX-PDPA-72H",
    "full_report_max_days": "LEX-INCIDENT-REPORT",
    "subject_notice_max_days": "LEX-PDPA-TELL-AFFECTED",
    "subject_notice_refused": "LEX-PDPA-TELL-AFFECTED",
    "processor_direct_liability": "LEX-PDPA-LIABILITY",
    "personal_data_unencrypted": "LEX-PDPA-ENCRYPTION",
    "personal_data_disclosed_without_consent": "LEX-PDPA-CONSENT",
    "personal_data_kept_indefinitely": "LEX-PDPA-RETENTION",
    "personal_data_sent_abroad_unprotected": "LEX-PDPA-TRANSFER",
    "dpo_refused": "LEX-PDPA-DPO",
    "regulator_audit_access": "LEX-REGULATOR-AUDIT",
}
# Rules for one sector count only in a contract that mentions the sector.
_SECTORS = {
    "BNM_RMIT": r"\b(?:bnm|bank\s+negara|rmit|licensed\s+bank|financial\s+institution|bank\s+berlesen|institusi\s+kewangan)\b",
    "ACT_758": r"\b(?:bnm|bank\s+negara|licensed\s+bank|financial\s+institution|act\s+758|bank\s+berlesen|institusi\s+kewangan|akta\s+758)\b",
    "ACT_854": r"\b(?:nacsa|ncii|act\s+854|cyber\s+security\s+act|akta\s+854|akta\s+keselamatan\s+siber)\b",
}
_SECTOR_RES = {code: re.compile(p, re.IGNORECASE) for code, p in _SECTORS.items()}
_HEADER_RE = re.compile(
    r"(?:(?:Clause|Section|Klausa|Seksyen)\s+\d+(?:\.\d+)*[^:\n]{0,60}:|\d+(?:\.\d+)*[.)]?)\s+",
    re.IGNORECASE,
)
_WORD_RE = re.compile(r"\w+")


class Finding(NamedTuple):
    """A problem in the text: what to underline, and the edit that puts it right."""

    code: str
    start: int
    end: int
    issue: ClauseIssue
    edit: tuple[int, int, str] | None


def relevant_regimes(text: str) -> list[str]:
    """The PDPA, which binds everybody, and the rules of the sectors the text names."""
    return ["ACT_709", *(c for c, rx in _SECTOR_RES.items() if rx.search(text))]


def _envelope(
    regimes: list[str], as_of: date, scope: _d.TerritorialScope
) -> _d.CompositeDeonticEnvelope:
    return DeonticEnvelopeResolver(get_default_temporal_store()).resolve(
        regimes=regimes, as_of_date=as_of, territorial_scope=scope
    )


def notice_limit_hours(
    regimes: list[str], as_of: date, scope: _d.TerritorialScope
) -> float | None:
    """The strictest statutory limit for reporting an incident, if one is in force."""
    env = _envelope(regimes, as_of, scope)
    return notice_target(env, env.active_node_ids).limit_hours


def _locate(quote: str, text: str, start: int, end: int) -> tuple[int, int, bool]:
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


def _edit(
    issue: ClauseIssue, clause: str, text: str, start: int, end: int, *, whole: bool
) -> tuple[int, int, str] | None:
    """The smallest edit that puts a sentence right: a new period, or a new sentence."""
    if issue.periods:
        hours, instead = issue.periods
        if found := find_period(text[start:end], hours):
            malay = is_malay(clause)
            period = (
                f"{instead / 24:g} {'hari' if malay else 'days'}"
                if instead > PDPA_72H
                else f"{instead:g} {'jam' if malay else 'hours'}"
            )
            return start + found[0], start + found[1], period
    # A full sentence cannot stand in for one item of a list.
    return (start, end, issue.redline_for(clause)) if whole else None


def check_clauses(
    text: str, *, regimes: list[str], as_of: date, scope: _d.TerritorialScope
) -> Iterator[Finding]:
    """Checks each clause of a contract against the law in force on `as_of`."""
    env = _envelope(regimes, as_of, scope)
    store = get_default_temporal_store()
    for _, first, last in split_clauses(text):
        clause = text[first:last]
        if not (facts := read_clause(clause)):
            continue
        metrics = {str(name): fact.value for name, fact in facts.items()}
        quotes = {str(name): fact.quote for name, fact in facts.items()}
        for issue in clause_issues(metrics, env, as_of, store):
            start, end, whole = _locate(quotes[issue.metric], text, first, last)
            if start == first and (header := _HEADER_RE.match(text, start, end)):
                start = header.end()
            edit = _edit(issue, clause, text, start, end, whole=whole)
            code = _CODES.get(issue.metric) or (
                "LEX-PDPA-72H"
                if issue.periods and issue.periods[0] > PDPA_72H
                else "LEX-SLA-CASCADE"
            )
            if issue.periods and edit:
                start, end = edit[:2]  # underline the period itself
            yield Finding(code, start, end, issue, edit)


__all__ = ["Finding", "check_clauses", "notice_limit_hours", "relevant_regimes"]
