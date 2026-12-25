"""The other side's opening position: what their text says, and what had to be assumed."""

from __future__ import annotations

from decimal import Decimal

from lexgraph_lah.exposure.cap_parser import parse_liability_cap
from lexgraph_lah.exposure.fx import DEFAULT_FX_RATES_TO_MYR, quantize_myr
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.pareto.models import NegotiationIssueBounds

# Used when the request gives no contract value. The report then says so.
REFERENCE_CONTRACT_VALUE_MYR = Decimal("1000000.00")
_THIRTY_DAYS_IN_MINUTES = 43_200


def incident_notice_minutes(raw_text: str) -> int | None:
    """The shortest time limit for reporting an incident that the text states."""
    if not raw_text.strip():
        return None
    hours = [
        float(clause.extracted_metrics["incident_notice_max_hours"])
        for clause in build_contract_ast("PROPOSAL", raw_text)[0].clauses
        if "incident_notice_max_hours" in clause.extracted_metrics
    ]
    if not hours:
        return None
    return min(_THIRTY_DAYS_IN_MINUTES, max(1, round(min(hours) * 60)))


def read_counterparty_proposal(
    raw_text: str, tcv_myr: Decimal
) -> tuple[NegotiationIssueBounds, list[str]]:
    """The terms that the text states, typical ones for the rest, and a list of those."""
    parsed = parse_liability_cap(
        raw_text, rates=DEFAULT_FX_RATES_TO_MYR, total_contract_value_myr=tcv_myr
    )
    assumed: list[str] = []
    cap = parsed.resolved_myr
    if cap is None:
        cap = max(Decimal("50000.00"), quantize_myr(tcv_myr * Decimal("0.25")))
        assumed.append(f"No liability cap found in the text: RM{cap:,.2f} assumed.")
    notice = incident_notice_minutes(raw_text)
    if notice is None:
        notice = 1440
        assumed.append("No time limit for incident notices found: 24 hours assumed.")
    if parsed.lad_rate_myr and tcv_myr > 0:
        daily = parsed.lad_rate_myr / (7 if parsed.lad_period == "weekly" else 1)
        lad_bps = min(1000, round(daily * 10_000 / tcv_myr))
    else:
        lad_bps = 30
        assumed.append("No daily rate for delay found: 0.30% of the value assumed.")
    lad_pct = parsed.lad_cap_pct
    if lad_pct is None:
        lad_pct = Decimal("15.00")
        assumed.append("No limit on damages for delay found: 15% assumed.")
    assumed.append(
        "Audit notice (30 days) and keeping data after the end (180 days) are "
        "typical positions, not read from the text."
    )
    terms = NegotiationIssueBounds(
        liability_cap_myr=quantize_myr(cap),
        supercap_multiplier=Decimal("1.00"),
        vendor_incident_notice_minutes=notice,
        lad_daily_rate_bps=lad_bps,
        lad_cap_pct_tcv=min(Decimal("100.00"), quantize_myr(lad_pct)),
        audit_notice_days=30,
        data_retention_post_termination_days=180,
    )
    return terms, assumed
