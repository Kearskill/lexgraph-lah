"""The law that applies on a date: before, on and after the day a rule starts."""

from __future__ import annotations

from datetime import date
from decimal import Decimal

import pytest

from lexgraph_lah.compliance.clause_scan import ClauseFinding, scan_clauses
from lexgraph_lah.compliance.limits import einvoice_exemption
from lexgraph_lah.exposure.stamp_duty import calculate_stamp_duty
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.clause_facts import clause_metrics
from lexgraph_lah.myinvois.ubl_helpers import dec
from lexgraph_lah.schemas.domain import CompositeDeonticEnvelope, TerritorialScope

LATE_NOTICE = (
    "Vendor shall notify the Personal Data Protection Commissioner of any personal data"
    " breach within 10 days."
)
CONTRACT = (
    "1. Fees: The Customer pays RM500 a month.\n"
    "2. Stamping: The parties agree that this Agreement need not be stamped. Each party"
    " keeps one copy.\n"
    f"3. Breach: {LATE_NOTICE}\n"
)


def _envelope(regime: str, as_of: date) -> CompositeDeonticEnvelope:
    return DeonticEnvelopeResolver(get_default_temporal_store()).resolve(
        regimes=[regime], as_of_date=as_of
    )


def _scan(text: str, *regimes: str, as_of: date) -> list[ClauseFinding]:
    return list(
        scan_clauses(
            text,
            regimes=list(regimes) or None,
            as_of=as_of,
            scope=TerritorialScope.ALL_MALAYSIA,
        )
    )


def test_a_limit_that_has_not_started_binds_nobody() -> None:
    metric = "gov_procurement_transfer_without_approval_prohibited"
    envelope = _envelope("ACT_882", date(2026, 12, 25))
    assert metric in envelope.resolved_bounds  # shown as a notice
    assert metric not in envelope.bounds_in_force


def test_the_breach_notice_duty_starts_on_1_june_2025() -> None:
    """Act A1727 was published in October 2024."""
    for day in (date(2024, 12, 1), date(2025, 5, 31)):
        (finding,) = _scan(LATE_NOTICE, "ACT_709", as_of=day)
        assert (
            "No statutory breach-notification deadline was in force" in finding.message
        )
    (finding,) = _scan(LATE_NOTICE, "ACT_709", as_of=date(2025, 6, 1))
    assert finding.code == "PDPA-72H"
    assert "must notify the Commissioner within 72 hours" in finding.message


def test_a_scan_names_the_rule_the_place_and_the_edit() -> None:
    found = _scan(CONTRACT, as_of=date(2026, 12, 25))
    assert {f.code for f in found} == {"ACT378-UNSTAMPED", "PDPA-72H"}
    fixed = CONTRACT
    for finding in sorted(found, key=lambda f: -f.start):
        assert finding.clause[0] <= finding.start < finding.end <= finding.clause[1]
        for start, end, new in sorted(finding.edits, reverse=True):
            fixed = fixed[:start] + new + fixed[end:]
    assert "The Customer pays RM500 a month." in fixed
    assert "Each party keeps one copy." in fixed
    assert _scan(fixed, as_of=date(2026, 12, 25)) == []


def test_a_published_law_without_a_start_date_gives_a_notice() -> None:
    clause = (
        "The Contractor may assign this government contract without the approval of the"
        " Ministry."
    )
    (finding,) = _scan(clause, "ACT_882", as_of=date(2026, 12, 25))
    assert finding.pending
    assert "has no start date yet" in finding.message


@pytest.mark.parametrize(
    ("day", "limit"),
    [
        (date(2024, 7, 31), None),
        (date(2024, 8, 1), 150_000),
        (date(2025, 6, 5), 500_000),
        (date(2025, 12, 7), 1_000_000),
        (date(2026, 8, 31), 1_000_000),
        (date(2026, 9, 1), 3_000_000),
    ],
)
def test_the_einvoice_exemption_follows_the_date(day: date, limit: int | None) -> None:
    exemption = einvoice_exemption(day)
    assert (exemption and exemption.amount) == limit


def _duty(instrument: str, value: int, signed: date, **more: object) -> Decimal:
    return calculate_stamp_duty(
        instrument_type=instrument,  # type: ignore[arg-type]
        principal_value_myr=Decimal(value),
        as_of_date=signed,
        **more,  # type: ignore[arg-type]
    ).base_duty_myr


def test_stamp_duty_follows_the_day_of_signing() -> None:
    home = "foreign_residential_transfer"
    assert _duty(home, 1_000_000, date(2025, 12, 31)) == 40_000  # 4%
    assert _duty(home, 1_000_000, date(2026, 1, 1)) == 80_000  # 8%
    # A service agreement costs RM1 for each RM1,000, and at least RM10.
    assert _duty("service_agreement", 1_000_000, date(2026, 6, 1)) == 1_000
    assert _duty("service_agreement", 500, date(2026, 6, 1)) == 10


def test_the_late_penalty_is_waived_for_old_agreements_until_the_end_of_2026() -> None:
    def penalty(signed: date, stamped: date) -> Decimal:
        return calculate_stamp_duty(
            instrument_type="service_agreement",
            principal_value_myr=Decimal(1_000_000),
            as_of_date=stamped,
            execution_date=signed,
            stamping_date=stamped,
        ).late_penalty_s47a_myr

    assert penalty(date(2025, 3, 1), date(2026, 12, 31)) == 0
    assert penalty(date(2025, 3, 1), date(2027, 1, 1)) == 200  # 20% of RM1,000
    assert penalty(date(2026, 1, 2), date(2026, 12, 31)) == 200


def test_a_labuan_exemption_is_mentioned_and_not_assumed() -> None:
    assessment = calculate_stamp_duty(
        instrument_type="service_agreement",
        principal_value_myr=Decimal(1_000_000),
        as_of_date=date(2026, 6, 1),
        territorial_scope=TerritorialScope.LABUAN,
    )
    assert assessment.base_duty_myr == 1_000
    assert any("Labuan" in note for note in assessment.notes)


def test_amounts_in_an_einvoice_are_read_or_refused() -> None:
    assert dec("15,000.00") == Decimal(15_000)
    assert dec(" 42 ") == 42
    assert dec(None) == dec("") == 0
    for unreadable in ("RM 15", "fifteen", "NaN", "Infinity", {"value": 3}):
        with pytest.raises(ValueError, match="where an amount belongs"):
            dec(unreadable)


@pytest.mark.parametrize(
    ("clause", "hours"),
    [
        (
            (
                "Vendor shall issue a validated e-invoice each month and shall report any"
                " personal data breach to the Commissioner within 96 hours."
            ),
            96,
        ),
        (
            (
                "Vendor restores the backup within 4 hours and notifies the Commissioner of a"
                " personal data breach within 5 days."
            ),
            120,
        ),
    ],
)
def test_a_breach_deadline_is_read_next_to_other_deadlines(
    clause: str, hours: float
) -> None:
    assert clause_metrics(clause)["incident_notice_max_hours"] == hours


@pytest.mark.parametrize(
    "clause",
    [
        "Vendor keeps a record of every personal data breach for two years.",
        "Vendor pays each e-invoice within 45 days and reports data breaches at once.",
        "Backups of the incident log are taken within 24 hours.",
    ],
)
def test_other_periods_are_no_breach_deadline(clause: str) -> None:
    assert "incident_notice_max_hours" not in clause_metrics(clause)
    assert "full_report_max_days" not in clause_metrics(clause)
