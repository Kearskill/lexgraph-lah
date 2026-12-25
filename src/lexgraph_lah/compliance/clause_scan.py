"""Checks a whole contract text against the law on one date and says where each problem is.

It applies the rules of every other check: `clause_checks` for data and incidents, and
`clause_rules` for the business laws. The editor and the comparison of two dates use it.
"""

from __future__ import annotations

from collections.abc import Collection, Iterator, Sequence
from datetime import date
from typing import NamedTuple

from lexgraph_lah.compliance.clause_checks import clause_issues, notice_target
from lexgraph_lah.compliance.clause_edits import (
    ClauseEdit,
    edits_for,
    new_period,
    place,
)
from lexgraph_lah.compliance.fiscal_aige_scanner import ClauseText, business_breaches
from lexgraph_lah.compliance.sectors import laws_to_check
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)
from lexgraph_lah.ingestion.business_facts import business_facts, contract_topics
from lexgraph_lah.ingestion.clause_context import in_context, topics_with
from lexgraph_lah.ingestion.clause_facts import clause_metrics
from lexgraph_lah.ingestion.clause_split import ClauseSpan, split_clauses
from lexgraph_lah.schemas import domain as _d

PDPA_72H = 72.0
_CODES = {
    "incident_notice_refused": "PDPA-72H",
    "full_report_max_days": "INCIDENT-REPORT",
    "subject_notice_max_days": "PDPA-TELL-AFFECTED",
    "subject_notice_refused": "PDPA-TELL-AFFECTED",
    "processor_direct_liability": "PDPA-LIABILITY",
    "personal_data_unencrypted": "PDPA-ENCRYPTION",
    "personal_data_disclosed_without_consent": "PDPA-CONSENT",
    "personal_data_kept_indefinitely": "PDPA-RETENTION",
    "personal_data_sent_abroad_unprotected": "PDPA-TRANSFER",
    "dpo_refused": "PDPA-DPO",
    "regulator_audit_access": "REGULATOR-AUDIT",
}
DATA_CODES = frozenset({*_CODES.values(), "SLA-CASCADE"})


class ClauseFinding(NamedTuple):
    """A problem in a contract text, with its place and the edits that put it right."""

    code: str  # names the rule, such as "PDPA-72H" or "ACT873-LICENCE"
    clause: tuple[int, int]  # where the clause stands in the text
    start: int  # the words at fault
    end: int
    severity: _d.RiskSeverity
    message: str
    plain: str  # the same for a layperson
    node_ids: list[str]
    wording: str  # "<English> | BM: <Malay>", or in the language of the clause
    edits: list[tuple[int, int, str]]
    pending: bool = False  # rests on a law that is published but has not started


def _moved(edits: list[ClauseEdit], by: int) -> list[tuple[int, int, str]]:
    return [(by + e.start, by + e.end, e.new_text) for e in edits]


def _envelope(
    laws: list[str],
    as_of: date,
    scope: _d.TerritorialScope,
    store: TemporalGraphStore,
) -> _d.CompositeDeonticEnvelope:
    return DeonticEnvelopeResolver(store).resolve(
        regimes=laws, as_of_date=as_of, territorial_scope=scope
    )


def notice_limit_hours(
    laws: list[str], as_of: date, scope: _d.TerritorialScope
) -> float | None:
    """The strictest statutory limit for reporting an incident, if one is in force."""
    env = _envelope(laws, as_of, scope, get_default_temporal_store())
    return notice_target(env, env.active_node_ids).limit_hours


def scan_clauses(
    text: str,
    *,
    regimes: list[str] | None,
    as_of: date,
    scope: _d.TerritorialScope,
    store: TemporalGraphStore | None = None,
) -> Iterator[ClauseFinding]:
    """Finds what the clauses of a contract breach under the law in force on `as_of`.

    Without `regimes`, against every law that fits what the text talks about.
    """
    store = store or get_default_temporal_store()
    clauses = [c for c in split_clauses(text) if c.end > c.start]
    laws = laws_to_check(text, regimes)
    yield from _business(text, clauses, laws, as_of, store)
    env = _envelope(laws, as_of, scope, store)
    for _, first, last, context in clauses:
        clause = text[first:last]
        if not (metrics := clause_metrics(in_context(clause, context))):
            continue
        for issue in clause_issues(metrics, env, as_of, store):
            start, end, _ = place(issue, clause, context=context)
            if period := new_period(issue, clause, start, end):
                start, end = period.start, period.end  # the period itself is at fault
            code = _CODES.get(issue.metric) or (
                "PDPA-72H"
                if issue.periods and issue.periods[0] > PDPA_72H
                else "SLA-CASCADE"
            )
            yield ClauseFinding(
                code,
                (first, last),
                first + start,
                first + end,
                issue.severity,
                issue.texts[0],
                issue.texts[1],
                issue.node_ids,
                " | BM: ".join(issue.redlines),
                _moved(edits_for([issue], clause, context=context), first),
            )


def _business(
    text: str,
    clauses: Sequence[ClauseSpan],
    laws: Collection[str],
    as_of: date,
    store: TemporalGraphStore,
) -> Iterator[ClauseFinding]:
    """Checks the clauses against the tax, work, credit, competition and company laws."""
    topics = contract_topics(text)
    said = [
        ClauseText(
            c.clause_id,
            clause,
            business_facts(clause, topics=topics_with(topics, c.context)),
        )
        for c in clauses
        if (clause := text[c.start : c.end])
    ]
    places = {c.clause_id: (c.start, c.end) for c in clauses}
    for rule_id, found in business_breaches(said, laws, as_of, store):
        first, last = places[found.clause_id]
        edits = found.edits or []
        changed = next((e for e in edits if e.end > e.start), None)
        yield ClauseFinding(
            rule_id,
            (first, last),
            first + changed.start if changed else first,
            first + changed.end if changed else last,
            found.severity,
            found.rationale,
            found.rationale,
            found.violated_statute_ids,
            found.recommended_redline,
            _moved(edits, first),
            found.is_pre_commencement_advisory,
        )


__all__ = ["DATA_CODES", "ClauseFinding", "notice_limit_hours", "scan_clauses"]
