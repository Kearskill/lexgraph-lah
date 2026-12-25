"""The other side's terms come from their text. What had to be assumed is listed."""

from __future__ import annotations

from decimal import Decimal

import pytest

from lexgraph_lah.cli.v21_commands import run_pareto_cli
from lexgraph_lah.pareto import ParetoSynthesisRequest, synthesize_pareto_frontier
from lexgraph_lah.pareto.proposal import (
    incident_notice_minutes,
    read_counterparty_proposal,
)

HALF_A_MILLION = Decimal("500000.00")


@pytest.mark.parametrize(
    ("text", "minutes"),
    [
        ("The Vendor shall notify the Client of any data breach within 2 hours.", 120),
        ("The Vendor shall report any security incident within 3 days.", 4320),
        ("The Vendor shall report any data breach within 90 days.", 43_200),
        ("Notification of termination requires 60 days.", None),
        ("The Vendor shall report its sales within 5 days.", None),
        ("", None),
    ],
)
def test_the_notice_time_is_the_one_for_incidents(
    text: str, minutes: int | None
) -> None:
    assert incident_notice_minutes(text) == minutes


@pytest.mark.parametrize(
    ("rate", "bps"),
    [
        ("LAD RM 10,000 per day", 200),
        ("LAD RM 2,500 per day", 50),
        ("LAD RM 1,000 per day", 20),
        ("LAD RM 7,000 per week", 20),
        ("LAD RM 90,000 per day", 1000),
    ],
)
def test_the_daily_rate_is_the_one_in_the_text(rate: str, bps: int) -> None:
    text = f"Cap RM 100,000. {rate} capped at 10%."
    terms, assumed = read_counterparty_proposal(text, HALF_A_MILLION)
    assert terms.lad_daily_rate_bps == bps
    assert terms.liability_cap_myr == Decimal("100000.00")
    assert not any("cap" in line or "delay" in line for line in assumed)


def test_a_limit_above_the_whole_value_is_no_error() -> None:
    text = "LAD of RM 500 per day capped at 150% of the contract value."
    terms, _ = read_counterparty_proposal(text, HALF_A_MILLION)
    assert terms.lad_cap_pct_tcv == Decimal("100.00")


def test_without_a_value_there_is_no_rate_to_work_out() -> None:
    terms, assumed = read_counterparty_proposal("LAD RM 500 per day.", Decimal(0))
    assert terms.lad_daily_rate_bps == 30
    assert terms.liability_cap_myr == Decimal("50000.00")
    assert any("daily rate" in line for line in assumed)


def test_the_report_lists_what_it_assumed() -> None:
    text = "The Vendor shall report any data breach within 24 hours."
    without = synthesize_pareto_frontier(ParetoSynthesisRequest(raw_text=text))
    assert without.assumptions[0] == "No contract value given: RM1,000,000.00 assumed."
    assert not any("incident" in line for line in without.assumptions)
    given = ParetoSynthesisRequest(
        raw_text=text, total_contract_value_myr=HALF_A_MILLION
    )
    listed = synthesize_pareto_frontier(given).assumptions
    assert not any("contract value given" in line for line in listed)
    assert any("RM125,000.00" in line for line in listed)  # a quarter of the value


def test_the_command_line_shows_what_it_assumed(
    capsys: pytest.CaptureFixture[str],
) -> None:
    for style in ("table", "markdown"):
        run_pareto_cli(["--format", style])
        assert "No contract value given" in capsys.readouterr().out
