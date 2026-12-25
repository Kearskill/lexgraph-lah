"""A problem in a clause is put right with the smallest change that does it."""

from __future__ import annotations

from datetime import date

import pytest

from lexgraph_lah.compliance.clause_checks import ClauseIssue, clause_issues
from lexgraph_lah.compliance.clause_edits import (
    addition,
    apply,
    body_start,
    edits_for,
    edits_where,
    in_other_words,
    merge,
    sentence_spans,
    share,
)
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.clause_facts import clause_metrics
from lexgraph_lah.schemas.domain import ClauseEdit
from tests.clause_examples import HARMFUL

_DAY = date(2026, 3, 15)
_STORE = get_default_temporal_store()
_ENVELOPE = DeonticEnvelopeResolver(_STORE).resolve(
    regimes=["ACT_709"], as_of_date=_DAY, territorial_scope="All Malaysia"
)
_KEPT = (
    "Personal data shall be kept only as long as its purpose requires and shall then be"
    " destroyed or permanently deleted"
)
_REGISTER = "The Vendor shall keep a register of breaches."


def _issues(clause: str) -> list[ClauseIssue]:
    return clause_issues(clause_metrics(clause), _ENVELOPE, _DAY, _STORE)


def _put_right(clause: str) -> str:
    found = _issues(clause)
    assert found, "the clause must have a problem to begin with"
    return apply(clause, edits_for(found, clause))


@pytest.mark.parametrize(
    ("clause", "after"),
    [
        (
            (
                "5.1 Personal data breaches are reported within 10 calendar days of discovery."
                f" {_REGISTER}"
            ),
            (
                "5.1 Personal data breaches are reported within 24 hours of discovery."
                f" {_REGISTER}"
            ),
        ),
        (
            "1A. A personal data breach is notified within ten (10) business days.",
            "1A. A personal data breach is notified within 24 hours.",
        ),
        (
            "notify the Customer of any personal data breach within 10 days;",
            "notify the Customer of any personal data breach within 24 hours;",
        ),
        (
            (
                "Klausa 5: Vendor hendaklah memaklumkan pelanggaran data peribadi dalam tempoh"
                " 14 hari. Bayaran dibuat dalam tempoh 30 hari."
            ),
            (
                "Klausa 5: Vendor hendaklah memaklumkan pelanggaran data peribadi dalam tempoh"
                " 24 jam. Bayaran dibuat dalam tempoh 30 hari."
            ),
        ),
        (
            f"7. The Vendor may keep the personal data indefinitely. {_REGISTER}",
            f"7. {_KEPT}. {_REGISTER}",
        ),
        (
            (
                "7. The Vendor may: (a) host the data; (b) keep the personal data"
                " indefinitely; and (c) use subcontractors."
            ),
            (
                "7. The Vendor may: (a) host the data; (b) [not used]; and (c) use"
                f" subcontractors. {_KEPT}."
            ),
        ),
        (
            "7. The Vendor may:\n(a) keep the personal data indefinitely; and\n(b) host it.",
            f"7. The Vendor may:\n(a) [not used]; and\n(b) host it.\n{_KEPT}.",
        ),
        ("(b) keep the personal data indefinitely; and", f"(b) {_KEPT}; and"),
        ("(b) keep the personal data indefinitely.", f"(b) {_KEPT}."),
    ],
    ids=[
        "late-period",
        "number-with-letter",
        "list-item-with-period",
        "malay",
        "one-sentence",
        "item-in-a-line",
        "item-in-a-list",
        "item-alone",
        "last-item-alone",
    ],
)
def test_only_the_problem_changes(clause: str, after: str) -> None:
    assert _put_right(clause) == after


def test_two_problems_in_one_sentence_are_both_dealt_with() -> None:
    first, last = "5.1 The Vendor is a data processor.", _REGISTER
    clause = (
        f"{first} The Vendor shall notify any personal data breach within 10 days and"
        f" bears no liability under the PDPA. {last}"
    )
    after = _put_right(clause)
    assert after.startswith(first) and after.endswith(last)
    assert "24 hours" in after and "Section 9" in after
    assert "no liability under the PDPA" not in after


@pytest.mark.parametrize("clause", [c for group in HARMFUL.values() for c in group])
def test_every_harmful_example_is_put_right(clause: str) -> None:
    after = _put_right(clause)
    assert not _issues(after), after


def test_house_wording_replaces_only_what_it_deals_with() -> None:
    clause = (
        "5.1 Breaches of personal data are reported within 10 days."
        " Personal data need not be encrypted. Fees are RM 5."
    )
    edits = edits_for(_issues(clause), clause)
    house = "We are told of a personal data breach within 12 hours."
    ours = in_other_words(
        clause,
        edits,
        lambda problem: house if problem == "incident_notice_max_hours" else None,
    )
    after = apply(clause, ours)
    assert after.startswith(f"5.1 {house} Personal data shall be encrypted")
    assert after.endswith(" Fees are RM 5.")


def test_sentences_and_clause_numbers() -> None:
    clause = "12.3 Fees. No. 4 of Act A1727 applies, e.g. to Sdn. Bhd. companies; and"
    assert [clause[a:b] for a, b in sentence_spans(clause)] == [
        "Fees.",
        "No. 4 of Act A1727 applies, e.g. to Sdn. Bhd. companies;",
    ]
    for numbered in (
        "5 ",
        "5. ",
        "5) ",
        "5.1 ",
        "5A. ",
        "5.1A ",
        "5A.2 ",
        "Clause 5A: ",
    ):
        assert body_start(f"{numbered}The Vendor pays.") == len(numbered)
    for sentence in ("24 hours are enough.", "3D Printing is allowed.", "The 5 days."):
        assert body_start(sentence) == 0


def test_an_addition_goes_after_the_clause_or_below_its_list() -> None:
    for clause, lead in (
        ("1. Fees are RM 5.", " "),
        ("1. Fees:\n(a) one; and\n(b) two.", "\n"),
        ("(a) fees are paid; and", "\n"),
    ):
        edit = addition(f"{clause} ", "More words.", "p")
        assert (edit.start, edit.end) == (len(clause), len(clause))
        assert edit.new_text == f"{lead}More words."


def test_changes_to_the_same_words_become_one() -> None:
    clause = "1. One is here. Two is here."
    first = ClauseEdit(start=3, end=15, new_text="A.", fixes={"a": "A."})
    second = ClauseEdit(start=7, end=9, new_text="B.", fixes={"b": "B."})
    apart = ClauseEdit(start=16, end=19, new_text="Three", fixes={"c": "Three"})
    (one, other) = merge(clause, [apart, second, first])
    assert (one.new_text, one.fixes) == ("A. B.", {"a": "A.", "b": "B."})
    assert other == apart
    assert apply(clause, [one, other]) == "1. A. B. Three is here."
    # Findings that touch the same words all carry the joint change.
    assert share(clause, [[first], [second], [apart]]) == [[one], [one], [apart]]


def test_a_rule_that_needs_two_sentences_replaces_both() -> None:
    clause = "1. The sun is red. The moon is blue. Fees are RM 5."

    def causes(text: str) -> bool:
        return "red" in text and "blue" in text

    assert (
        apply(clause, edits_where(clause, causes, "All is well.", "colours"))
        == "1. All is well. Fees are RM 5."
    )
    # A gap is filled with words after the clause.
    assert (
        apply(clause, edits_where(clause, lambda _: False, "All is well.", "colours"))
        == f"{clause} All is well."
    )
