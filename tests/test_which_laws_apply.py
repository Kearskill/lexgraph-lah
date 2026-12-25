"""Sector rules count only where the contract concerns the sector."""

from datetime import date

import pytest

from lexgraph_lah.compliance.clause_checks import clause_issues, notice_target
from lexgraph_lah.compliance.sectors import applicable_regimes, laws_to_check
from lexgraph_lah.graph.deontic_solver import (
    ALL_SUPPORTED_REGIMES,
    DeonticEnvelopeResolver,
)
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.business_facts import business_facts
from lexgraph_lah.ingestion.clause_facts import clause_metrics, read_clause
from lexgraph_lah.schemas.domain import CompositeDeonticEnvelope, TerritorialScope

SECTOR_LAWS = ("BNM_RMIT", "ACT_758", "ACT_854", "ACT_864", "ACT_599")


AS_OF = date(2026, 3, 15)


def _envelope(*regimes: str) -> CompositeDeonticEnvelope:
    return DeonticEnvelopeResolver(get_default_temporal_store()).resolve(
        regimes=list(regimes),
        as_of_date=AS_OF,
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
    )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Vendor hosts the core banking system of the Bank.", {"BNM_RMIT", "ACT_758"}),
        ("Clause 4: The Provider follows BNM RMiT.", {"BNM_RMIT", "ACT_758"}),
        (
            "Vendor mengendalikan sistem perbankan teras bank berlesen.",
            {"BNM_RMIT", "ACT_758"},
        ),
        ("Vendor reports to NACSA as an NCII entity.", {"ACT_854"}),
        ("Akta Keselamatan Siber 2024 terpakai.", {"ACT_854"}),
        ("Records shared under the Data Sharing Act.", {"ACT_864"}),
        # A bank is mentioned, but the contract does not concern banking.
        ("Supplier shall provide a bank guarantee from a licensed bank.", set()),
        (
            "A Business Day is a day on which licensed banks are open for business.",
            set(),
        ),
        ("Interest accrues at the base rate published by Bank Negara Malaysia.", set()),
        ("Vendor builds a mobile game for the Client.", set()),
        # Consumer law: contracts with consumers, not every contract that says "you".
        ("The Consumer may cancel within 7 days.", {"ACT_599"}),
        ("Pengguna boleh membatalkan pesanan.", {"ACT_599"}),
        ("We may change your monthly fee at any time.", {"ACT_599"}),
        ("You shall resell the Products as our distributor.", set()),
        ("We license the Software to you and your employees.", set()),
        ("Fees follow the consumer price index.", set()),
        ("The Supplier makes consumer electronics for the Buyer.", set()),
        ("Access is permitted during working hours.", set()),
    ],
)
def test_sector_laws_follow_the_subject_of_the_contract(
    text: str, expected: set[str]
) -> None:
    assert set(applicable_regimes(text, SECTOR_LAWS)) == expected


def test_named_laws_are_always_checked_and_general_laws_need_no_mention() -> None:
    game = "Vendor builds a mobile game for the Client."
    assert laws_to_check(game, ["BNM RMiT"]) == ["BNM_RMIT"]
    chosen = laws_to_check(game, None)
    assert chosen == laws_to_check(game, ["", " "])
    assert set(ALL_SUPPORTED_REGIMES) - set(chosen) == set(SECTOR_LAWS)


@pytest.mark.parametrize(
    ("clause", "without_notice"),
    [
        ("Vendor may sub-contract any of the Services without prior approval.", True),
        ("Provider may engage sub-contractors at its sole discretion.", True),
        ("The Supplier may appoint sub-processors without notifying the Bank.", True),
        (
            "Vendor boleh mensubkontrakkan perkhidmatan tanpa kelulusan pelanggan.",
            True,
        ),
        (
            "Vendor shall not sub-contract any part of the Services without prior written approval of the Bank.",
            False,
        ),
        (
            "Vendor may sub-contract without the Bank's consent, but shall give the Bank thirty days' notice before it engages a sub-contractor.",
            False,
        ),
        ("Vendor cannot appoint a sub-processor without notice to the Bank.", False),
        (
            "Vendor tidak boleh melantik subkontraktor tanpa kelulusan bertulis Bank.",
            False,
        ),
        (
            "The Vendor may terminate without notice. Sub-contractors are bound by this clause.",
            False,
        ),
        ("Vendor remains liable for its sub-contractors.", False),
    ],
)
def test_bringing_in_sub_contractors_without_notice(
    clause: str, without_notice: bool
) -> None:
    facts = business_facts(clause)
    assert facts.get("bnm_subcontractor_unrestricted", False) is without_notice


@pytest.mark.parametrize(
    ("regimes", "limit"),
    [
        (("ACT_709",), 72),
        (("ACT_709", "ACT_854"), 6),
        (("ACT_709", "ACT_854", "BNM_RMIT"), 2),
    ],
)
def test_the_shortest_notice_limit_of_the_laws_that_apply_counts(
    regimes: tuple[str, ...], limit: float
) -> None:
    env = _envelope(*regimes)
    notice = notice_target(env, set(env.active_node_ids))
    assert notice.limit_hours == limit
    assert notice.hours < limit
    assert notice.regime == regimes[-1]
    node = get_default_temporal_store().nodes[notice.node_id]
    assert node.regime_code == regimes[-1]


def _issues(clause: str, *regimes: str) -> dict[str, str]:
    found = clause_issues(
        clause_metrics(clause),
        _envelope(*regimes),
        AS_OF,
        get_default_temporal_store(),
    )
    return {i.metric: " ".join(i.texts) for i in found}


def test_a_bank_s_vendor_must_compensate_it_for_breaches_it_causes() -> None:
    clause = "The Vendor bears no liability for any security breach it causes."
    bank = _issues(clause, "ACT_709", "BNM_RMIT")["processor_direct_liability"]
    assert "compensate" in bank
    assert "pampasan" in bank
    other = _issues(clause, "ACT_709")
    assert "compensate" not in other.get("processor_direct_liability", "")


@pytest.mark.parametrize(
    ("clause", "hours"),
    [
        (
            "Vendor reports a security incident within 14 days and waives the Client's audit rights.",
            336.0,
        ),
        ("Vendor shall report any personal data or NCII breach within 10 days.", 240.0),
        ("The breach notification period is extended to 21 days.", 504.0),
        (
            "Tempoh pemberitahuan pelanggaran data dilanjutkan kepada 21 hari.",
            504.0,
        ),
    ],
)
def test_a_notice_period_is_read_beside_other_terms(clause: str, hours: float) -> None:
    assert clause_metrics(clause)["incident_notice_max_hours"] == hours


@pytest.mark.parametrize(
    "clause",
    [
        "The term of this Agreement is extended to 90 days.",
        "The cure period for a material breach is extended to 30 days.",
        "Payment terms are extended to 45 days. Security incidents are reported promptly.",
    ],
)
def test_other_periods_are_not_notice_periods(clause: str) -> None:
    assert "incident_notice_max_hours" not in read_clause(clause)
