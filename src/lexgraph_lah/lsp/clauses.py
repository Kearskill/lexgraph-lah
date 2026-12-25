"""Data-protection and incident checks for the editor, from the shared clause reader."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import date
from typing import NamedTuple

from lexgraph_lah.compliance.clause_checks import (
    ClauseIssue,
    clause_issues,
    notice_target,
)
from lexgraph_lah.compliance.clause_edits import edits_for, new_period, place
from lexgraph_lah.compliance.sectors import applicable_regimes
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.clause_facts import clause_metrics
from lexgraph_lah.ingestion.clause_split import split_clauses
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


class Finding(NamedTuple):
    """A problem in the text: what to underline, and the edits that put it right."""

    code: str
    start: int
    end: int
    issue: ClauseIssue
    edits: list[tuple[int, int, str]]


def relevant_regimes(text: str) -> list[str]:
    """The PDPA, which binds everybody, and the rules of the sectors the text names."""
    return applicable_regimes(text, ("ACT_709", "BNM_RMIT", "ACT_758", "ACT_854"))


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


def check_clauses(
    text: str, *, regimes: list[str], as_of: date, scope: _d.TerritorialScope
) -> Iterator[Finding]:
    """Checks each clause of a contract against the law in force on `as_of`."""
    env = _envelope(regimes, as_of, scope)
    store = get_default_temporal_store()
    for _, first, last in split_clauses(text):
        clause = text[first:last]
        if not (metrics := clause_metrics(clause)):
            continue
        for issue in clause_issues(metrics, env, as_of, store):
            start, end, _ = place(issue, clause)
            if period := new_period(issue, clause, start, end):
                start, end = period.start, period.end  # underline the period itself
            code = _CODES.get(issue.metric) or (
                "LEX-PDPA-72H"
                if issue.periods and issue.periods[0] > PDPA_72H
                else "LEX-SLA-CASCADE"
            )
            yield Finding(
                code,
                first + start,
                first + end,
                issue,
                [
                    (first + e.start, first + e.end, e.new_text)
                    for e in edits_for([issue], clause)
                ],
            )


__all__ = ["Finding", "check_clauses", "notice_limit_hours", "relevant_regimes"]
