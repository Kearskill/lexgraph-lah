"""A tenant's saved wording: when it may be saved, and where it may be used."""

import asyncio
from collections.abc import Iterator
from datetime import date
from typing import Any

import pytest

from lexgraph_lah.agents.graph import build_compliance_graph
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.hitl.precedent_playbook import (
    InMemoryPlaybookBackend,
    PrecedentPlaybookStore,
    StatutoryFloorViolationError,
    infer_clause_archetype,
    validate_against_statutory_floor,
)
from lexgraph_lah.schemas.domain import (
    ClauseAudit,
    CompositeDeonticEnvelope,
    PlaybookPromoteRequest,
    TerritorialScope,
)
from lexgraph_lah.security.attestation_ledger import AttestationLedger
from tests.clause_examples import HARMFUL, ORDINARY

AS_OF = date(2026, 3, 15)
LATE_NOTICE = "Clause 4: The Processor shall notify the Controller of a personal data breach within 14 days."
SALE = "Clause 5: The Company may sell customers' personal data to marketing brokers."
HOUSE_24H = "The Processor shall tell the Controller about any data breach within 24 hours, by telephone and e-mail."
HOUSE_48H = (
    "The Processor shall tell the Controller about any data breach within 48 hours."
)


def _envelope(*regimes: str) -> CompositeDeonticEnvelope:
    return DeonticEnvelopeResolver(get_default_temporal_store()).resolve(
        regimes=list(regimes),
        as_of_date=AS_OF,
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
    )


@pytest.fixture
def playbook(monkeypatch: pytest.MonkeyPatch) -> Iterator[PrecedentPlaybookStore]:
    store = PrecedentPlaybookStore(
        backend=InMemoryPlaybookBackend(),
        attestation_ledger=AttestationLedger(":memory:"),
    )
    monkeypatch.setattr(
        "lexgraph_lah.agents.graph.default_precedent_playbook_store", store
    )
    yield store


def _save(playbook: PrecedentPlaybookStore, clause: str, tier_1: str, **kw: Any) -> str:
    rule = playbook.promote_rule(
        tenant_id="acme",
        request=PlaybookPromoteRequest(
            original_clause_text=clause,
            tier_1_preferred=tier_1,
            regimes=["ACT_709"],
            as_of_date=AS_OF,
            **kw,
        ),
        actor_role="admin",
    )
    return rule.rule_id


def _check(text: str, *regimes: str) -> list[ClauseAudit]:
    state = {
        "document_id": "DOC",
        "raw_text": text,
        "reference_date": AS_OF.isoformat(),
        "regimes": list(regimes or ("ACT_709",)),
        "tenant_id": "acme",
        "extracted_clauses": [],
        "auditor_feedback": "",
        "is_grounded": False,
        "retry_count": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
    }
    out = asyncio.run(build_compliance_graph().ainvoke(state))
    assert out["is_grounded"], out["auditor_feedback"]
    return out["extracted_clauses"]


def test_only_positions_that_break_the_law_are_refused():
    envelope = _envelope("ACT_709")

    def refused(text: str) -> bool:
        kind = infer_clause_archetype(text)
        return not validate_against_statutory_floor(
            text, clause_archetype=kind, envelope=envelope
        )[0]

    assert [t for t in ORDINARY if refused(t)] == []
    # A missing data protection officer or transfer safeguard is advice, not a floor.
    advice = {"dpo_refused", "personal_data_sent_abroad_unprotected"}
    assert [
        t
        for problem, clauses in HARMFUL.items()
        if problem not in advice
        for t in clauses
        if not refused(t)
    ] == []


def test_a_refusal_names_the_limit_and_the_law():
    ok, error = validate_against_statutory_floor(
        LATE_NOTICE,
        clause_archetype="pdpa_breach_notification",
        envelope=_envelope("ACT_709"),
    )
    assert not ok and isinstance(error, StatutoryFloorViolationError)
    assert (error.proposed_value, error.statutory_floor_value) == (336.0, 72.0)
    assert "336 hours" in error.message and "72 hours" in error.message


@pytest.mark.parametrize(
    "clause, kind",
    [
        ("The Tenant is permitted to sublet the premises.", "general_commercial_clause"),
        ("The Supplier shall notify the Customer of scheduled maintenance.", "general_commercial_clause"),
        ("A party in breach of contract shall pay damages.", "general_commercial_clause"),
        (LATE_NOTICE, "pdpa_breach_notification"),
        (SALE, "personal_data_disclosure"),
        ("Vendor shall report any leak of personal data, such as names and TINs, within 7 days.", "pdpa_breach_notification"),
        ("The Buyer shall not be required to provide its TIN for e-invoicing.", "fiscal_myinvois_and_stamp_duty"),
        ("Vendor shall report cyber incidents to NACSA within 6 hours.", "ncii_cyber_incident_notice"),
        ("Vendor shall report cyber incidents under BNM RMiT within 1 hour.", "bnm_rmit_incident_and_outsourcing"),
    ],
)  # fmt: skip
def test_clauses_are_classified_by_what_they_say(clause: str, kind: str):
    assert infer_clause_archetype(clause) == kind


def test_a_saved_position_replaces_the_standard_wording(
    playbook: PrecedentPlaybookStore,
):
    rule_id = _save(playbook, LATE_NOTICE, HOUSE_24H)
    (finding,) = _check(LATE_NOTICE.replace("14 days", "10 days"))
    assert finding.recommended_redline == HOUSE_24H
    assert finding.playbook_rule_id == rule_id
    assert finding.playbook_tier_applied == "TIER_1_PREFERRED"


def test_a_position_on_breach_notices_is_not_used_for_other_clauses(
    playbook: PrecedentPlaybookStore,
):
    _save(playbook, LATE_NOTICE, HOUSE_24H)
    (finding,) = _check(SALE)
    assert finding.playbook_rule_id is None
    assert "24 hours" not in finding.recommended_redline


def test_a_clause_with_two_problems_keeps_the_wording_for_the_other_one(
    playbook: PrecedentPlaybookStore,
):
    _save(playbook, LATE_NOTICE, HOUSE_24H)
    (finding,) = _check(f"{LATE_NOTICE} {SALE.partition(': ')[2]}")
    assert HOUSE_24H in finding.recommended_redline
    assert "shall not be sold" in finding.recommended_redline


def test_a_position_looser_than_the_law_is_not_used(playbook: PrecedentPlaybookStore):
    _save(playbook, LATE_NOTICE, HOUSE_24H, tier_2_fallback=HOUSE_48H)
    (finding,) = _check(LATE_NOTICE)
    assert finding.recommended_redline == HOUSE_48H

    # Bank Negara's limit is 1 hour, so neither 48 nor 24 hours will do.
    (finding,) = _check(LATE_NOTICE, "ACT_709", "BNM_RMIT")
    assert finding.playbook_rule_id is None
    assert "within 1 hour" in finding.recommended_redline


def test_a_position_saved_for_an_unsorted_clause_is_used_only_for_that_clause(
    playbook: PrecedentPlaybookStore,
):
    late_payment = "Payment is due within 30 days of the invoice."
    rule_id = _save(playbook, late_payment, "Payment is due within 14 days.")
    same = playbook.match_clause(
        tenant_id="acme", clause_text=late_payment, regimes=["ACT_709"]
    )
    assert same is not None and same.rule_id == rule_id
    assert not playbook.match_clause(
        tenant_id="acme", clause_text="Each party bears its own costs."
    )


def test_a_position_settles_the_problem_it_was_saved_for(
    playbook: PrecedentPlaybookStore,
):
    """A stamping clause is not replaced by the house wording for wage exemptions."""
    unstamped = "Clause 7: This Agreement need not be stamped."
    late = "Clause 8: The Tenant shall pay the stamp duty within 60 days of signing."
    house = "The Tenant shall pay the stamp duty and have this Agreement stamped within 14 days of signing."
    rule = playbook.promote_rule(
        tenant_id="acme",
        request=PlaybookPromoteRequest(
            original_clause_text=late,
            tier_1_preferred=house,
            regimes=["ACT_378"],
            as_of_date=AS_OF,
        ),
        actor_role="admin",
    )
    assert rule.settles == ["ACT378-LATE"]
    (finding,) = _check(late.replace("60", "90"), "ACT_378")
    assert finding.recommended_redline == house
    (finding,) = _check(unstamped, "ACT_378")
    assert finding.playbook_rule_id is None
