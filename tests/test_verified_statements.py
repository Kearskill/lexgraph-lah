"""A signed statement says "verified" only if everything it cites is in the legal corpus."""

from __future__ import annotations

import pytest

from lexgraph_lah.core.rules import citations_known
from lexgraph_lah.hitl.review_store import HITLReviewLedger
from lexgraph_lah.schemas.domain import HITLReviewRequest
from lexgraph_lah.security.attestation_ledger import AttestationLedger


@pytest.mark.parametrize(
    ("cited", "known"),
    [
        (["ACT-136-SEC-75-V1", "SPAN-ACT-388-SEC-54-V1"], True),
        ([], True),
        (["ACT-136-SEC-75-V1", "ACT-999-SEC-1-V1"], False),
        (["SPAN-MADE-UP"], False),
    ],
)
def test_only_provisions_in_the_corpus_are_known(cited: list[str], known: bool) -> None:
    assert citations_known(cited) is known


@pytest.mark.parametrize(
    ("node_id", "verified"),
    [("ACT-136-SEC-75-V1", True), ("ACT-999-SEC-1-V1", False)],
)
def test_a_review_that_cites_an_invented_law_is_not_signed_as_verified(
    node_id: str, verified: bool
) -> None:
    ledger = AttestationLedger()
    reviews = HITLReviewLedger()
    record = reviews.record_review(
        HITLReviewRequest(
            document_id="DOC-1",
            clause_id="SEC-1",
            decision="ACCEPT_REDLINE",
            original_clause_text="The deposit is forfeited in full.",
            rationale="Agreed.",
            statutory_node_ids=[node_id],
        ),
        ledger=ledger,
    )
    signed = ledger.get(record.attestation_manifest_id)
    assert signed is not None
    assert signed.is_verified_grounded is verified
