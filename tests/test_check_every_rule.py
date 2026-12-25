"""The main contract check reports what the rules find, whatever the search makes of it."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from lexgraph_lah.agents.graph import build_compliance_graph
from tests.test_business_rules import _BY_ID, _EXAMPLES, _MALAY

_CHECK = build_compliance_graph()


def _check(text: str, *regimes: str, language: str = "bilingual") -> dict[str, Any]:
    state = {
        "document_id": "DOC",
        "raw_text": text,
        "reference_date": "2027-06-01",
        "regimes": list(regimes),
        "language": language,
        "extracted_clauses": [],
        "auditor_feedback": "",
        "is_grounded": False,
        "retry_count": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
    }
    return asyncio.run(_CHECK.ainvoke(state))


@pytest.mark.parametrize("row", _EXAMPLES + _MALAY)
def test_a_clause_that_breaks_a_rule_is_never_passed_over(row: str) -> None:
    """The check used to stop when its search did not recognise the subject."""
    rule_id, bad, fine = row.split(" | ")
    rule = _BY_ID[rule_id]
    result = _check(f"Clause 7: {bad}", rule.law)
    assert not result["is_abstained"]
    assert result["is_grounded"], result["auditor_feedback"]
    assert rule.title in {c.category for c in result["extracted_clauses"]}
    result = _check(f"Clause 7: {fine}", rule.law)
    assert rule.title not in {c.category for c in result["extracted_clauses"]}


def test_a_text_on_something_else_is_not_checked() -> None:
    result = _check(
        "Fry the anchovies and serve them with rice and cucumber.", "ACT_709"
    )
    assert result["is_abstained"]
    assert result["abstention_reason"].startswith("ABSTAINED: Nothing was checked.")
    assert result["extracted_clauses"] == []


def test_a_clean_result_names_the_laws_that_were_checked() -> None:
    clause = "Clause 7: The Buyer shall pay the stamp duty on this Agreement."
    (english,) = _check(clause, "ACT_378", language="en")["extracted_clauses"]
    assert english.rationale == (
        "No conflict was found in 1 clause(s) checked against Act 378."
    )
    (malay,) = _check(clause, "ACT_378", language="bm")["extracted_clauses"]
    assert "Akta 378" in malay.rationale and "No conflict" not in malay.rationale
    assert english.source_span_ids == []  # nothing about personal data was checked
