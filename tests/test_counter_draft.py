"""Our answer to a counterparty's Word file changes only what has to change."""

from __future__ import annotations

from datetime import date
from typing import Any

import pytest

from lexgraph_lah.hitl.precedent_playbook import (
    InMemoryPlaybookBackend,
    PrecedentPlaybookStore,
)
from lexgraph_lah.negotiation.counter_docx_compiler import compile_counter_redline_docx
from lexgraph_lah.negotiation.docx_redline_critic import (
    analyze_counterparty_docx_redlines,
)
from lexgraph_lah.schemas.domain import (
    ClauseDispositionOverride,
    CounterRedlineCompileResult,
    PlaybookPromoteRequest,
)
from tests.word_xml import (
    added,
    deleted,
    docx,
    notes,
    paragraph,
    paragraphs,
    part,
    run,
)

_DAY = date(2026, 3, 15)
_BREACH = "The Vendor shall notify the Customer of any personal data breach within "
_REGISTER = " The Vendor shall keep a register of breaches."
_LATE = paragraph(
    run("5.1 ", "<w:b/>")
    + run(_BREACH)
    + deleted("24 hours")
    + added(run("10 days"))
    + run(f" of discovering it.{_REGISTER}")
)


def _answer(
    source: bytes, **options: Any
) -> tuple[list[str], dict[int, str], CounterRedlineCompileResult]:
    out, result = compile_counter_redline_docx(
        document_id="D",
        docx_bytes=source,
        filename="d.docx",
        as_of_date=_DAY,
        regimes=["ACT_709"],
        timestamp_iso="2026-03-15T00:00:00Z",
        counsel_author="Us",
        **options,
    )
    return paragraphs(part(out)), notes(out), result


def test_only_the_late_period_is_replaced() -> None:
    texts, said, result = _answer(docx(paragraph(run("1. Fees are RM 5.")), _LATE))
    assert texts == [
        "1. Fees are RM 5.",
        f"5.1 {_BREACH}[-24 hours-]{{1}}[+[-10 days-]+][+24 hours+]{{/1}} of"
        + f" discovering it.{_REGISTER}",
    ]
    assert said[1].startswith(
        "Not agreed as drafted. We propose the wording shown here."
    )
    assert "Act 709 s. 12B" in said[1]
    assert result.post_remediation_verified
    (action,) = result.clause_actions
    assert (action.clause_id, action.emitted_ins, action.comment_id) == (
        "SEC-5.1",
        True,
        "1",
    )


def test_word_specific_markup_survives() -> None:
    """Word refuses a file whose `mc:Ignorable` names a prefix that is not declared."""
    out, _ = compile_counter_redline_docx(docx_bytes=docx(_LATE), as_of_date=_DAY)
    root = part(out)
    ignorable = root.get(
        "{http://schemas.openxmlformats.org/markup-compatibility/2006}Ignorable"
    )
    assert ignorable is not None and ignorable in root.nsmap


def test_a_protective_clause_that_was_taken_out_comes_back() -> None:
    removed = paragraph(
        deleted(f"5.1 {_BREACH}24 hours of discovering it."),
        '<w:rPr><w:del w:id="77" w:author="Vendor"/></w:rPr>',
    )
    harmless = paragraph(
        deleted("8. Notices are sent by post."),
        '<w:rPr><w:del w:id="78" w:author="Vendor"/></w:rPr>',
    )
    texts, said, _ = _answer(
        docx(paragraph(run("1. Fees.")), removed, harmless, paragraph(run("9. Law.")))
    )
    clause = f"5.1 {_BREACH}24 hours of discovering it."
    assert texts == [
        "1. Fees.",
        f"[-{clause}-]",
        f"{{1}}[+{clause}+]{{/1}}",
        "9. Law.",
    ]
    assert "duty to report" in said[1]


@pytest.mark.parametrize("anchored", [True, False])
def test_a_comment_is_answered_with_a_comment(anchored: bool) -> None:
    clause = run("6. Liability is limited to the fees.")
    marks = '{}<w:commentRangeEnd w:id="5"/><w:r><w:commentReference w:id="5"/></w:r>'
    held = f'<w:commentRangeStart w:id="5"/>{marks.format(clause)}'
    texts, said, _ = _answer(
        docx(
            paragraph(run("1. Fees.")),
            paragraph(held if anchored else clause),
            comments={5: "Vendor is exempt from the PDPA and need not notify anyone."},
        )
    )
    assert not any("[+" in t or "[-" in t for t in texts)
    (number,) = set(said) - {5}
    assert said[number].startswith("Not agreed.")
    assert f"{{{number}}}" in texts[1 if anchored else 0]


def test_the_other_side_learns_nothing_of_our_own_policy() -> None:
    playbook = PrecedentPlaybookStore(backend=InMemoryPlaybookBackend())
    playbook.promote_rule(
        tenant_id="t",
        request=PlaybookPromoteRequest(
            original_clause_text=f"{_BREACH}10 days.",
            tier_1_preferred=f"{_BREACH}12 hours and give a written report.",
            regimes=["ACT_709"],
            as_of_date=_DAY,
            rationale="Never accept more than 24 hours.",
        ),
        actor_id="a",
        actor_role="auditor",
    )
    texts, said, result = _answer(
        docx(_LATE),
        tenant_id="t",
        playbook_store=playbook,
        preferred_playbook_tier="TIER_1_PREFERRED",
    )
    (action,) = result.clause_actions
    assert action.counter_text_source == "TENANT_PLAYBOOK"
    # The house wording replaces the sentence with the problem, not the whole clause.
    assert "12 hours and give a written report" in texts[0]
    assert texts[0].endswith(_REGISTER)
    for note in said.values():
        for secret in ("playbook", "tier", "PDPA-2010", "Never accept", "PBR-"):
            assert secret.lower() not in note.lower()


def test_counsel_can_put_their_own_words() -> None:
    _, said, _ = _answer(
        docx(_LATE),
        dispositions={"SEC-5.1": "REJECT_REVERT_BASELINE"},
    )
    assert said[1].startswith("Not agreed. We have put back the earlier wording.")
    texts, said, _ = _answer(
        docx(_LATE),
        dispositions={
            "SEC-5.1": ClauseDispositionOverride(
                clause_id="SEC-5.1",
                disposition="COUNTER_PROPOSE_FALLBACK",
                custom_text=f"5.1 {_BREACH}36 hours of discovering it.{_REGISTER}",
                custom_comment="As discussed on the phone.",
            )
        },
    )
    assert "[+36 hours+]" in texts[0]
    assert list(said.values()) == ["As discussed on the phone."]


def test_text_versions_are_compared_clause_by_clause() -> None:
    old = ["1. Fees.", f"2. {_BREACH}24 hours.", "3. Law of Malaysia."]
    new = [old[0], "1A. The Vendor takes out insurance.", *old[1:]]
    diff = analyze_counterparty_docx_redlines(
        baseline_text="\n".join(old),
        proposed_text="\n".join(new),
        as_of_date=_DAY,
        regimes=["ACT_709"],
    )
    changed = [d.clause_id for d in diff.clause_deltas if d.revisions]
    assert changed == ["SEC-1A"], "a new clause does not make the later ones look new"

    diff = analyze_counterparty_docx_redlines(
        baseline_text="\n".join(old),
        proposed_text="\n".join([old[0], old[2]]),
        as_of_date=_DAY,
        regimes=["ACT_709"],
    )
    (lost,) = [d for d in diff.clause_deltas if d.revisions]
    assert (lost.clause_id, lost.classification) == ("SEC-2", "DEONTIC_REGRESSION")
