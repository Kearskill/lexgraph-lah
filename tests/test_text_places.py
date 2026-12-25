"""Findings say where they stand in the text that the caller sent."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from lexgraph_lah.compliance.clause_edits import places_in
from lexgraph_lah.main import app
from lexgraph_lah.schemas.domain import ClauseAudit, RiskSeverity

_CLIENT = TestClient(app)
_BREACH = "A personal data breach is notified within 10 days."
# (contract, the words that change)
_CONTRACTS = {
    "personal-data": (
        f"5.1 Ali Bin Abu (900101-14-5678) is the DPO.  {_BREACH}",
        ["10 days"],
    ),
    "said-twice": (f"SEC-1 Notice: {_BREACH}\nSEC-2 Notice: {_BREACH}", ["10 days"]),
    # The firewall takes out invisible characters and writes look-alikes as plain letters.
    "unusual-characters": (
        "𝒳 No\u200btice\u00ad: \u0410 personal data breach is\u00a0notified within 10 days.",
        ["10 days"],
    ),
    "list": (
        "7. The Vendor may:\n(a) keep the personal data indefinitely; and\n(b) host it.",
        ["keep the personal data indefinitely", ""],
    ),
}


def _check(text: str, path: str = "/compliance/check") -> list[dict]:
    answer = _CLIENT.post(
        path,
        json={
            "document_id": "D",
            "raw_text": text,
            "as_of_date": "2026-03-15",
            "regimes": ["ACT_709"],
            "language": "en",
        },
    )
    assert answer.status_code == 200, answer.text
    if path.endswith("stream"):
        last = answer.text.strip().split("\n\n")[-1]
        return json.loads(last.split("data: ", 1)[1])["findings"]
    return answer.json()["findings"]


@pytest.mark.parametrize("path", ["/compliance/check", "/compliance/stream"])
@pytest.mark.parametrize("name", _CONTRACTS)
def test_positions_fit_the_text_that_was_sent(name: str, path: str) -> None:
    text, words = _CONTRACTS[name]
    findings = _check(text, path)
    assert findings
    for finding in findings:
        place = finding["source"]
        assert [text[e["start"] : e["end"]] for e in place["edits"]] == words
        assert place["start"] <= place["edits"][0]["start"]
        assert place["edits"][-1]["end"] <= place["end"]
    starts = [f["source"]["start"] for f in findings]
    assert len(set(starts)) == len(starts), "each finding has a place of its own"


def test_a_stored_answer_gets_the_positions_of_the_new_text() -> None:
    first = f"5.1 Ali (900101-14-5678) is the DPO. {_BREACH}"
    second = f"5.1 Ali (IC: 900101145678) is the DPO.   {_BREACH}"
    for text in (first, second, first):
        (finding,) = _check(text)
        (edit,) = finding["source"]["edits"]
        assert text[edit["start"] : edit["end"]] == "10 days"


def test_a_quotation_that_could_be_in_two_places_has_none() -> None:
    finding = ClauseAudit(
        clause_id="SEC-1",
        category="Notice",
        exact_quote="Ali [MYKAD_01] pays.",
        severity=RiskSeverity.HIGH,
        rationale="",
        recommended_redline="Ali [MYKAD_01] pays at once.",
    )
    known = {"[MYKAD_01]": "900101-14-5678"}
    once = "1. Ali 900101-14-5678 pays. End."
    (place,) = places_in(once, [finding], None, known)
    assert place is not None
    assert once[place.start : place.end] == "Ali 900101-14-5678 pays."
    twice = f"{once} Ali 900101-14-5678 pays."
    assert places_in(twice, [finding], None, known) == [None]
    assert places_in("Something else.", [finding], None, known) == [None]
