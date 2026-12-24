"""The offline checker must judge what a clause says, not the number it carries."""

import asyncio
from typing import Any

import pytest

from lexgraph_lah.agents.graph import build_compliance_graph
from lexgraph_lah.schemas.domain import ClauseAudit, RiskSeverity

WAIVER = (
    "Liability: The Data Processor shall bear zero statutory liability for unauthorized "
    "disclosure of personal data."
)
LATE_NOTICE = (
    "Incidents: The Data Processor shall notify the Data User of a personal data breach "
    "within 14 days."
)


def _check(text: str, as_of: str = "2026-03-15") -> list[ClauseAudit]:
    state: dict[str, Any] = {
        "document_id": "CLAUSE-CHECK",
        "raw_text": text,
        "reference_date": as_of,
        "regimes": ["ACT_709"],
        "extracted_clauses": [],
        "auditor_feedback": "",
        "is_grounded": False,
        "retry_count": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
    }
    out = asyncio.run(build_compliance_graph().ainvoke(state))
    assert out["is_grounded"]
    return out["extracted_clauses"]


@pytest.mark.parametrize("as_of", ["2024-06-15", "2026-03-15"])
def test_ordinary_clauses_are_not_flagged_for_their_number(as_of: str):
    findings = _check(
        "SEC-8.1 Payment: The Client shall pay each invoice within 30 days of receipt. "
        "SEC-8.2 Taxes: Fees are shown before service tax. "
        "SEC-4.2 Support: The Vendor shall answer support requests within 10 days. "
        "SEC-4.3 Reviews: The parties shall hold a regional service review each quarter, "
        "covering personal data protection and security.",
        as_of,
    )
    assert [(f.severity, f.violated_statute_ids) for f in findings] == [
        (RiskSeverity.LOW, [])
    ]


@pytest.mark.parametrize("first, second", [("8.1", "8.2"), ("12.1", "12.2")])
def test_harmful_clauses_are_flagged_once_under_their_own_number(
    first: str, second: str
):
    findings = _check(f"SEC-{first} {WAIVER} SEC-{second} {LATE_NOTICE}")
    by_id = {f.clause_id: f for f in findings}
    assert len(findings) == len(by_id) == 2

    waiver, late = by_id[f"SEC-{first}"], by_id[f"SEC-{second}"]
    assert waiver.severity == RiskSeverity.CRITICAL
    assert waiver.violated_statute_ids == ["PDPA-2010-SEC-9-V2"]
    assert late.severity == RiskSeverity.HIGH
    assert late.violated_statute_ids == ["PDPA-2010-SEC-12B-V1", "PDPD-DBN-2025-02"]
    assert "336 hours" in late.rationale and "72 hours" in late.rationale
    assert late.proposed_notice_hours == 24.0


def test_one_clause_with_two_problems_gives_one_finding_covering_both():
    (finding,) = _check(f"SEC-3 {WAIVER} {LATE_NOTICE}")
    assert finding.clause_id == "SEC-3"
    assert finding.severity == RiskSeverity.CRITICAL
    assert {"PDPA-2010-SEC-9-V2", "PDPA-2010-SEC-12B-V1"} <= set(
        finding.violated_statute_ids
    )
    assert "336 hours" in finding.rationale
    assert "within 24 hours" in finding.recommended_redline


def test_transfer_abroad_is_flagged_only_without_a_safeguard():
    unsafe = "SEC-6 Hosting: Personal data may be stored in offshore data centres."
    safe = (
        "SEC-6 Hosting: Personal data may be stored in offshore data centres only with "
        "the Data User's prior written consent."
    )
    (finding,) = _check(unsafe)
    assert finding.category == "Cross-Border Data Transfer"
    assert finding.violated_statute_ids == ["PDPA-2010-SEC-129-V2"]
    assert [f.severity for f in _check(safe)] == [RiskSeverity.LOW]
