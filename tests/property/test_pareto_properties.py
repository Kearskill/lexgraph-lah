"""Hypothesis property tests for Z3 Pareto negotiation synthesizer."""

from __future__ import annotations

from datetime import date
from decimal import Decimal

from hypothesis import given, settings
from hypothesis import strategies as st

from lexgraph_lah.pareto import (
    NegotiationIssueBounds,
    ParetoSynthesisRequest,
    synthesize_pareto_frontier,
)
from lexgraph_lah.pareto.constraints import derive_statutory_floors
from lexgraph_lah.schemas.domain import TerritorialScope


@settings(max_examples=12, deadline=None)
@given(
    tcv=st.integers(min_value=50_000, max_value=2_000_000),
    cp_cap=st.integers(min_value=10_000, max_value=500_000),
    cp_notice=st.integers(min_value=15, max_value=2880),
    regimes=st.sampled_from(
        [
            ["ACT_709"],
            ["ACT_709", "ACT_854"],
            ["ACT_709", "ACT_854", "BNM_RMIT"],
        ]
    ),
)
def test_pareto_always_feasible_and_compliant_when_unlocked(
    tcv: int, cp_cap: int, cp_notice: int, regimes: list[str]
) -> None:
    req = ParetoSynthesisRequest(
        document_id="PROP-PARETO",
        as_of_date=date(2026, 9, 15),
        regimes=regimes,
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        total_contract_value_myr=Decimal(tcv),
        counterparty_proposal=NegotiationIssueBounds(
            liability_cap_myr=Decimal(cp_cap),
            supercap_multiplier=Decimal("1.00"),
            vendor_incident_notice_minutes=cp_notice,
        ),
    )
    rep = synthesize_pareto_frontier(req)
    assert rep.status == "FEASIBLE"
    floors = derive_statutory_floors(
        regimes=regimes,
        as_of_date=date(2026, 9, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        total_contract_value_myr=Decimal(tcv),
    )
    assert len(rep.packages) == 3
    for pkg in rep.packages:
        assert isinstance(pkg.effective_supercap_myr, Decimal)
        assert pkg.effective_supercap_myr * 100 >= floors.min_supercap_cents
        assert pkg.terms.vendor_incident_notice_minutes <= floors.max_notice_minutes
        assert pkg.terms.lad_daily_rate_bps <= 50
        assert pkg.terms.lad_cap_pct_tcv <= Decimal("15.00")
