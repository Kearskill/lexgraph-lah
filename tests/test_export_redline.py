"""The exported Word file is the contract itself, with the suggestions as tracked changes."""

from __future__ import annotations

import re
from typing import Any

import pytest
from fastapi.testclient import TestClient

from lexgraph_lah.core.ooxml_edit import body_paragraphs, paragraph_text
from lexgraph_lah.ingestion.ooxml_redliner import compile_track_changes_docx
from lexgraph_lah.main import app
from lexgraph_lah.schemas.domain import ClauseAudit, ClauseEdit, RiskSeverity
from tests.word_xml import W, notes, paragraphs, part

_CONTRACT = """MASTER SERVICES AGREEMENT

1. Services
The Vendor (IC 900101-14-5678) provides hosting.

SEC-5.1 Personal data breach: The Vendor shall notify the Customer of any personal data \
breach within 10 days of discovering it. The Vendor shall keep a register.
SEC-5.2 Retention: The Vendor may:
(a) keep the personal data indefinitely;
(b) host the data; and
(c) sell the personal data to third parties without consent.

SEC-9 Liability: Invoices are payable in 30 days."""


def _export(text: str) -> bytes:
    answer = TestClient(app).post(
        "/compliance/export-docx",
        json={
            "document_id": "contract.txt",
            "raw_text": text,
            "as_of_date": "2026-03-15",
            "regimes": ["ACT_709"],
            "language": "en",
        },
    )
    assert answer.status_code == 200, answer.text
    return answer.content


def _finding(**values: Any) -> ClauseAudit:
    return ClauseAudit(
        **{
            "clause_id": "SEC-1",
            "category": "Fees",
            "exact_quote": "Fees are RM 5.",
            "severity": RiskSeverity.HIGH,
            "rationale": "Too low.",
            "cited_node_ids": [],
            "recommended_redline": "Fees are RM 50.",
            **values,
        }
    )


def _before(docx_bytes: bytes) -> list[str]:
    """The document's text as it was before the tracked changes."""
    body = next(part(docx_bytes).iter(f"{{{W}}}body"))
    return [paragraph_text(p, before=True) for p, _ in body_paragraphs(body)]


def test_only_the_words_with_a_problem_are_marked() -> None:
    out = _export(_CONTRACT)
    texts = [re.sub(r"\{/?\d+\}", "", t) for t in paragraphs(part(out))]
    assert texts[:3] == [
        "MASTER SERVICES AGREEMENT",
        "1. Services",
        "The Vendor (IC 900101-14-5678) provides hosting.",
    ]
    assert texts[3] == (
        "SEC-5.1 Personal data breach: The Vendor shall notify the Customer of any"
        " personal data breach within [-10 days-][+24 hours+] of discovering it. The"
        " Vendor shall keep a register."
    )
    assert texts[4:8] == [
        "SEC-5.2 Retention: The Vendor may:",
        "(a) [-keep the personal data indefinitely-][+[not used]+];",
        "(b) host the data; and",
        "(c) [-sell the personal data to third parties without consent-][+[not used]+].",
    ]
    assert texts[8].startswith("[+Personal data shall not be sold")
    assert texts[9:] == ["SEC-9 Liability: Invoices are payable in 30 days."]
    # Whoever rejects the changes has the contract as it was.
    lines = [line for line in _CONTRACT.splitlines() if line]
    assert [t for t in _before(out) if t] == lines


def test_comments_are_plain_and_cite_the_law() -> None:
    said = notes(_export(_CONTRACT))
    assert "Findings: 1 critical, 1 high" in said[0]
    assert "not legal advice" in said[0]
    assert said[1].startswith("High risk: Data Breach Notification (SEC-5.1)\n")
    assert "Basis: Act 709 s. 12B" in said[1]
    # The change is shown in the text, so the comment does not repeat it.
    assert not any("Suggestion" in note for note in said.values())
    assert not any(re.search(r"PDPA-2010-SEC|\[[A-Z]+_\d+\]", n) for n in said.values())


def test_a_contract_without_problems_is_left_as_it_is() -> None:
    clause = "1. Fees: The Customer (IC 900101-14-5678) pays RM 100 a month."
    out = _export(clause)
    assert _before(out) == [clause]
    assert paragraphs(part(out)) == [f"{{0}}{clause}{{/0}}"]
    assert "Findings: none" in notes(out)[0]


def test_malay_contracts_get_malay_wording() -> None:
    out = _export(
        "Klausa 5: Vendor hendaklah memaklumkan pelanggaran data peribadi dalam tempoh"
        " 14 hari."
    )
    (text,) = paragraphs(part(out))
    assert "[-14 hari-][+24 jam+]" in text


@pytest.mark.parametrize(
    ("values", "shown", "said"),
    [
        (
            {"edits": [ClauseEdit(start=9, end=13, new_text="RM 50")]},
            "1. {0}Fees are RM [-5-][+50+].{/0} Law of Malaysia.",
            None,
        ),
        # Without exact changes the suggestion replaces the quotation.
        (
            {"edits": None},
            "1. {0}Fees are RM [-5-][+50+].{/0} Law of Malaysia.",
            None,
        ),
        # Advice changes nothing and stands in the comment.
        (
            {"edits": [], "recommended_redline": "Ask for more."},
            "1. {0}Fees are RM 5.{/0} Law of Malaysia.",
            "Ask for more.",
        ),
        # A quotation that is not in the contract is never written into it.
        (
            {"edits": None, "exact_quote": "Something else entirely."},
            "{0}1. Fees are RM 5. Law of Malaysia.{/0}",
            "Something else entirely.",
        ),
    ],
    ids=["exact", "whole-quotation", "advice", "quotation-not-found"],
)
def test_what_a_finding_changes(
    values: dict[str, Any], shown: str, said: str | None
) -> None:
    text = "1. Fees are RM 5. Law of Malaysia."
    out = compile_track_changes_docx("D", text, [_finding(**values)])
    assert paragraphs(part(out)) == [shown]
    (note,) = notes(out).values()
    assert "Too low." in note
    assert said is None or said in note


def test_word_accepts_awkward_characters() -> None:
    text = "1. Fees \x0b& <costs>\x01 are\tRM 5.\n\n\n2. “Law” — é 𝒳"
    out = compile_track_changes_docx("D", text, [_finding(exact_quote="RM 5")])
    first, *_, last = paragraphs(part(out))
    assert "& <costs>" in first and last == "2. “Law” — é 𝒳"
