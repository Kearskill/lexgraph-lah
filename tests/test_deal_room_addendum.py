"""The generated addendum changes only what the conflicts call for, and settles them."""

from datetime import date

import pytest

from lexgraph_lah.deal_room.conflict_solver import (
    get_fintech_5doc_deal_room_packet,
    verify_deal_room_coherence,
)
from lexgraph_lah.deal_room.store import DealRoomStore
from lexgraph_lah.drafting.omnibus_addendum import compile_omnibus_addendum
from lexgraph_lah.ingestion.contract_ast import extract_contract_paragraphs
from lexgraph_lah.schemas.domain import (
    DealRoomCoherenceReport,
    DealRoomDocRole,
    DealRoomDocumentInput,
    DealRoomVerifyRequest,
)

MSA: DealRoomDocRole = "MSA"
DPA: DealRoomDocRole = "DPA"
SOW: DealRoomDocRole = "SOW_PRICING"
SUB: DealRoomDocRole = "SUBPROCESSOR_FLOWDOWN"


def _request(
    *documents: tuple[DealRoomDocRole, str], regimes: tuple[str, ...] = ("ACT_709",)
) -> DealRoomVerifyRequest:
    return DealRoomVerifyRequest(
        packet_id="PKT-ADDENDUM",
        as_of_date=date(2026, 9, 15),
        regimes=list(regimes),
        documents=[
            DealRoomDocumentInput(doc_id=f"{role}-1", doc_role=role, raw_text=text)
            for role, text in documents
        ],
    )


def _verify(request: DealRoomVerifyRequest) -> DealRoomCoherenceReport:
    return verify_deal_room_coherence(request, record_telemetry=False)


def _addendum(request: DealRoomVerifyRequest) -> tuple[str, bool]:
    """The addendum's text, and whether it settles every conflict when read back."""
    record = DealRoomStore().save_packet(
        tenant_id="t", request=request, report=_verify(request)
    )
    docx, meta = compile_omnibus_addendum(record, tenant_id="t")
    text = extract_contract_paragraphs(file_bytes=docx, filename="a.docx")[2]
    read_back = meta["roundtrip_diagnostics"]["residual_diagnostics"]
    settled = read_back["post_is_coherent"] and not read_back["residual_conflicts"]
    return text, settled


def _kinds(report: DealRoomCoherenceReport) -> set[str]:
    return {c.conflict_type for c in report.conflicts}


LATE_AND_FIRST = (
    MSA,
    (
        "Clause 1 Order of Precedence: This MSA shall prevail over the DPA. "
        "Clause 9 Notice: Vendor shall report a personal data breach within 14 days."
    ),
)
PROMPT = (
    DPA,
    "Section 5 Notice: Processor shall report data breaches within 24 hours.",
)
SPLIT = (
    SOW,
    (
        "Fees are billed in a monthly consolidated e-invoice, split into Tranche A RM 6,000 "
        "and Tranche B RM 6,500 for one project."
    ),
)


def test_an_addendum_for_one_conflict_leaves_other_terms_alone() -> None:
    request = _request(LATE_AND_FIRST, PROMPT)
    assert _kinds(_verify(request)) == {"PRECEDENCE_INVERSION"}
    text, settled = _addendum(request)
    assert "the data processing agreement and the SLA schedule prevail" in text
    assert "The laws of Malaysia govern" not in text
    assert "exclusions in the definitions" not in text
    # The packet was checked against Act 709 only.
    assert "e-invoice" not in text
    assert "Bank Negara Malaysia" not in text
    assert settled


@pytest.mark.parametrize("laws", [("ACT_709",), ("ACT_709", "BNM_RMIT", "ACT_854")])
def test_the_schedule_lists_the_laws_that_were_checked(laws: tuple[str, ...]) -> None:
    text, _ = _addendum(_request(LATE_AND_FIRST, PROMPT, regimes=laws))
    assert ("within 2 hours of confirming" in text) is ("BNM_RMIT" in laws)
    assert ("NACSA" in text) is ("ACT_854" in laws)
    assert "within 72 hours" in text


def test_an_addendum_is_never_the_source_of_the_billing_conflict() -> None:
    request = _request(LATE_AND_FIRST, PROMPT, SPLIT, regimes=("ACT_709", "ACT_53"))
    assert "SPLIT_CONSIDERATION_FISCAL_TRAP" in _kinds(_verify(request))
    text, settled = _addendum(request)
    assert settled
    # The addendum itself speaks of consolidated e-invoices.
    assert "consolidated" in text


def test_the_sample_packet_is_settled_by_its_addendum() -> None:
    request = get_fintech_5doc_deal_room_packet()
    assert len(_kinds(_verify(request))) == 5
    _, settled = _addendum(request)
    assert settled


def test_a_sub_processor_gap_names_only_what_is_missing() -> None:
    late = (
        SUB,
        "Clause 4: Sub-Processor shall report security incidents within 10 days.",
    )
    (gap,) = [
        c
        for c in _verify(_request(PROMPT, late)).conflicts
        if c.conflict_type == "CROSS_CONTRACT_FLOWDOWN_GAP"
    ]
    advice = gap.remediation_en
    assert "report incidents within" in advice
    assert "encryption keys" not in advice
    assert "Bank Negara" not in advice
    assert "Act 864" not in advice

    prompt = (
        SUB,
        "Clause 4: Sub-Processor shall report security incidents within 4 hours.",
    )
    assert not _verify(_request(PROMPT, prompt)).conflicts


@pytest.mark.parametrize("cap", ["RM 50,000", "RM 999,999"])
def test_a_low_liability_cap_alone_is_no_conflict(cap: str) -> None:
    capped = (MSA, f"Clause 12: The Vendor's aggregate liability is capped at {cap}.")
    assert not _verify(_request(capped, PROMPT)).conflicts
