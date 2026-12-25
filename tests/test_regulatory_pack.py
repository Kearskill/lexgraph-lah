"""The incident pack states only real deadlines and leaves unknown facts blank."""

from datetime import date
from typing import Any

import pytest

from lexgraph_lah.compliance.regulatory_pack import compile_regulatory_pack
from lexgraph_lah.schemas.domain import (
    PartyRole,
    RegulatoryArtifactSection,
    RegulatoryPackRequest,
)
from lexgraph_lah.security.attestation_ledger import AttestationLedger

FOUND = "2026-03-14T10:00:00+08:00"  # a Saturday


def _pack(**fields: Any) -> dict[str, RegulatoryArtifactSection]:
    request = RegulatoryPackRequest(**{"discovery_timestamp": FOUND, **fields})
    pack, _ = compile_regulatory_pack(request, ledger=AttestationLedger(":memory:"))
    return {
        section.artifact_id: section
        for section in (
            *pack.pdpd_pack,
            *pack.nacsa_bnm_pack,
            *pack.closing_tax_stamp_sheet,
        )
    }


PDPA_ITEMS = {
    "PDPD-72H-COMMISSIONER-NOTICE",
    "PDPD-7D-DATA-SUBJECT-NOTICE",
    "PDPD-2Y-BREACH-REGISTER",
}
NACSA_ITEMS = {"NACSA-6H-INITIAL-ALERT", "NACSA-14D-SUPPLEMENTARY-INFORMATION"}


@pytest.mark.parametrize(
    ("role", "expected"),
    [
        ("DATA_USER_CONTROLLER", PDPA_ITEMS),
        ("NCII_ENTITY", PDPA_ITEMS | NACSA_ITEMS),
        (
            "BNM_FINANCIAL_INSTITUTION",
            PDPA_ITEMS | NACSA_ITEMS | {"BNM-2H-CYBER-INCIDENT-NOTICE"},
        ),
    ],
)
def test_only_notices_that_bind_the_role_are_drafted(
    role: PartyRole, expected: set[str]
) -> None:
    items = set(_pack(party_role=role))
    assert {i for i in items if not i.startswith("ACT")} == expected


def test_deadlines_run_from_discovery() -> None:
    items = _pack(party_role="BNM_FINANCIAL_INSTITUTION")
    due = {key: item.deadline_myt for key, item in items.items()}
    assert due["BNM-2H-CYBER-INCIDENT-NOTICE"] == "2026-03-14T12:00:00+08:00"
    assert due["NACSA-6H-INITIAL-ALERT"] == "2026-03-14T16:00:00+08:00"
    assert due["PDPD-72H-COMMISSIONER-NOTICE"] == "2026-03-17T10:00:00+08:00"
    # Seven and fourteen days end on a Saturday, which counts as any other day.
    assert due["PDPD-7D-DATA-SUBJECT-NOTICE"] == "2026-03-21T10:00:00+08:00"
    assert due["NACSA-14D-SUPPLEMENTARY-INFORMATION"] == "2026-03-28T10:00:00+08:00"


def test_a_deadline_on_a_sunday_moves_to_monday() -> None:
    notice = _pack(discovery_timestamp="2026-03-15T10:00:00+08:00")[
        "PDPD-7D-DATA-SUBJECT-NOTICE"
    ]
    assert notice.deadline_myt == "2026-03-23T10:00:00+08:00"


def test_no_breach_notice_is_due_before_the_duty_began() -> None:
    assert not PDPA_ITEMS & set(_pack(discovery_timestamp="2025-05-31T10:00:00+08:00"))
    assert set(_pack(discovery_timestamp="2025-06-01T10:00:00+08:00")) >= PDPA_ITEMS


def test_unknown_facts_stay_marked_blanks() -> None:
    notice = _pack()["PDPD-72H-COMMISSIONER-NOTICE"]
    assert "[name of the organisation]" in notice.body_en
    assert "[nama organisasi]" in notice.body_bm
    assert "[what happened]" in notice.body_en

    named = _pack(
        organization_name="Kedai Maju Sdn Bhd", incident_summary="A laptop was stolen."
    )["PDPD-72H-COMMISSIONER-NOTICE"]
    assert "Kedai Maju Sdn Bhd" in named.body_en
    assert "A laptop was stolen." in named.body_bm
    assert "[name of the organisation]" not in named.body_en


def test_a_register_entry_kept_from_a_leap_day_ends_on_a_real_date() -> None:
    entry = _pack(discovery_timestamp="2028-02-29T10:00:00+08:00")[
        "PDPD-2Y-BREACH-REGISTER"
    ]
    assert entry.structured_fields["retention_until"] == "2030-03-01"


@pytest.mark.parametrize(
    ("found", "signed", "value", "own_invoice", "exempt_below"),
    [
        ("2025-11-03", date(2025, 11, 1), 25_000, False, 500_000),
        ("2026-03-14", date(2025, 11, 1), 25_000, True, 1_000_000),
        ("2026-03-14", date(2026, 3, 15), 10_000, False, 1_000_000),
        # Signed after the incident, when a new threshold applies.
        ("2026-08-31", date(2026, 9, 1), 25_000, True, 3_000_000),
    ],
)
def test_the_e_invoice_checklist_follows_the_rules_of_the_day(
    found: str, signed: date, value: float, own_invoice: bool, exempt_below: int
) -> None:
    checklist = _pack(
        discovery_timestamp=f"{found}T10:00:00+08:00",
        execution_date=signed,
        transaction_value_myr=value,
    )["ACT53-MYINVOIS-CHECKLIST"]
    fields = checklist.structured_fields
    assert fields["individual_einvoice_required"] is own_invoice
    assert fields["exempt_below_turnover_myr"] == exempt_below


def test_nothing_is_said_about_an_agreement_that_was_not_mentioned() -> None:
    assert not [item for item in _pack() if item.startswith("ACT")]
