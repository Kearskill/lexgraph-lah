"""Deterministic point-in-time statutory penalty lattice across Malaysian regimes."""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from typing import Literal

from lexgraph_lah.config import settings
from lexgraph_lah.exposure.fx import quantize_myr
from lexgraph_lah.exposure.models import RegimePenaltyEntry
from lexgraph_lah.exposure.rule78 import compute_rule_of_78_overcharge
from lexgraph_lah.graph.deontic_solver import normalize_regimes

ZERO = Decimal("0.00")

_FIXED_ACTIVE_CEILINGS: dict[str, tuple[date, Decimal, str, str]] = {
    "ACT_854": (
        date(2024, 8, 26),
        Decimal("500000.00"),
        "Cyber Security Act 2024 [Act 854] s. 22 & s. 23",
        "SPAN-ACT-854-SEC-22-V1",
    ),
    "ACT_866": (
        date(2026, 1, 1),
        Decimal("10000000.00"),
        "Online Safety Act 2025 [Act 866] s. 42",
        "SPAN-ACT-866-SEC-15-V1",
    ),
    "ACT_758": (
        date(2013, 6, 30),
        Decimal("10000000.00"),
        "Financial Services Act 2013 [Act 758] s. 133(4)",
        "SPAN-ACT-758-SEC-133-4-V1",
    ),
}


def _cybercrimes_commencement_date() -> date:
    try:
        return date.fromisoformat(
            settings.cybercrimes_bill_2026_commencement_date.strip()
        )
    except ValueError:
        return date(2027, 3, 1)


def _eval_single_regime(
    regime: str,
    *,
    as_of_date: date,
    non_compliant_invoice_count: int,
    invoice_penalty_mode: Literal["min", "max"],
    worldwide_turnover_myr: Decimal | None,
    act_873_overcharge_myr: Decimal | None,
) -> RegimePenaltyEntry | None:
    if spec := _FIXED_ACTIVE_CEILINGS.get(regime):
        start_d, amt, cite, sid = spec
        active = as_of_date >= start_d
        return RegimePenaltyEntry(
            regime_code=regime,
            statute_citation=cite,
            modality="ACTIVE_STATUTE",
            active_fine_ceiling_myr=amt if active else ZERO,
            computation_note=f"Active RM {amt} ceiling"
            if active
            else f"Pre-commencement (< {start_d})",
            span_ids=[sid],
        )
    if regime == "ACT_709":
        active = as_of_date >= date(2013, 11, 15)
        post_a1727 = as_of_date >= date(2025, 4, 1)
        fine = (
            ZERO
            if not active
            else (Decimal("1000000.00") if post_a1727 else Decimal("300000.00"))
        )
        return RegimePenaltyEntry(
            regime_code="ACT_709",
            statute_citation="Personal Data Protection Act 2010 [Act 709] s. 9 / Act A1727",
            modality="ACTIVE_STATUTE",
            active_fine_ceiling_myr=fine,
            computation_note="Pre-commencement (< 2013-11-15)"
            if not active
            else (
                "RM 1M ceiling under A1727 (eff. 2025-04-01)"
                if post_a1727
                else "Pre-A1727 RM 300k ceiling"
            ),
            span_ids=["SPAN-PDPA-SEC9-V2" if post_a1727 else "SPAN-PDPA-SEC9-V1"],
        )
    if regime == "ACT_712":
        active = as_of_date >= date(2012, 1, 1)
        turn = quantize_myr(max(ZERO, worldwide_turnover_myr or ZERO))
        fine = quantize_myr(turn * Decimal("0.10")) if active and turn > ZERO else ZERO
        return RegimePenaltyEntry(
            regime_code="ACT_712",
            statute_citation="Competition Act 2010 [Act 712] s. 40(4)",
            modality="ACTIVE_STATUTE",
            active_fine_ceiling_myr=fine,
            computation_note=f"10% of worldwide turnover RM {turn}"
            if turn > ZERO
            else "10% worldwide turnover (unquantified)",
            span_ids=["SPAN-ACT-712-SEC-40-V1"],
        )
    if regime == "ACT_53":
        active = as_of_date >= date(2026, 1, 1)
        unit = (
            Decimal("20000.00") if invoice_penalty_mode == "max" else Decimal("200.00")
        )
        count = max(0, non_compliant_invoice_count)
        return RegimePenaltyEntry(
            regime_code="ACT_53",
            statute_citation="Income Tax Act 1967 [Act 53] s. 82C & s. 120(1)(d)",
            modality="ACTIVE_STATUTE",
            active_fine_ceiling_myr=quantize_myr(unit * Decimal(count))
            if active
            else ZERO,
            multiplier_applied=count,
            computation_note=f"{count} >RM10k consolidated invoice(s) x RM {unit}",
            span_ids=["SPAN-ACT-53-SEC-120-1D-V1"],
        )
    if regime == "ACT_873":
        active = as_of_date >= date(2026, 3, 1)
        delta = (
            quantize_myr(max(ZERO, act_873_overcharge_myr or ZERO)) if active else ZERO
        )
        return RegimePenaltyEntry(
            regime_code="ACT_873",
            statute_citation="Consumer Credit Act 2025 [Act 873] s. 35",
            modality="ACTIVE_STATUTE",
            active_fine_ceiling_myr=delta,
            computation_note="Rule-of-78 vs actuarial APR overcharge delta",
            span_ids=["SPAN-ACT-873-SEC-35-V1"],
        )
    if regime in {"ACT_882", "CYBERCRIMES_BILL_2026"}:
        cutover = (
            date(2027, 1, 1)
            if regime == "ACT_882"
            else _cybercrimes_commencement_date()
        )
        pending = as_of_date < cutover
        cite = (
            "Government Procurement Act 2026 [Act 882] s. 28 & s. 45"
            if regime == "ACT_882"
            else "Cybercrimes Bill 2026 Clause 61"
        )
        return RegimePenaltyEntry(
            regime_code=regime,
            statute_citation=cite,
            modality="PRE_COMMENCEMENT_ADVISORY" if pending else "ACTIVE_STATUTE",
            active_fine_ceiling_myr=ZERO if pending else Decimal("1000000.00"),
            advisory_fine_ceiling_myr=Decimal("1000000.00") if pending else ZERO,
            computation_note=f"Pending Ministerial commencement ({cutover}); RM 0 active fine"
            if pending
            else f"Active {regime} exposure",
            span_ids=["SPAN-ACT-882-SEC-45-V1"] if regime == "ACT_882" else [],
        )
    if regime == "MOSTI_AIGE":
        return RegimePenaltyEntry(
            regime_code="MOSTI_AIGE",
            statute_citation="MOSTI National Guidelines on AI Governance & Ethics (2024)",
            modality="VOLUNTARY_GUIDELINE",
            active_fine_ceiling_myr=ZERO,
            computation_note="Voluntary guideline; RM 0 statutory fine",
            span_ids=["SPAN-MOSTI-AIGE-2024-V1"],
        )
    return None


def evaluate_penalty_lattice(
    *,
    regimes: list[str],
    as_of_date: date,
    non_compliant_invoice_count: int = 0,
    invoice_penalty_mode: Literal["min", "max"] = "max",
    worldwide_turnover_myr: Decimal | None = None,
    act_873_overcharge_myr: Decimal | None = None,
) -> list[RegimePenaltyEntry]:
    """Maps active and advisory regimes as of `as_of_date` onto statutory fine ceilings."""
    out: list[RegimePenaltyEntry] = []
    for reg in normalize_regimes(regimes):
        entry = _eval_single_regime(
            reg,
            as_of_date=as_of_date,
            non_compliant_invoice_count=non_compliant_invoice_count,
            invoice_penalty_mode=invoice_penalty_mode,
            worldwide_turnover_myr=worldwide_turnover_myr,
            act_873_overcharge_myr=act_873_overcharge_myr,
        )
        if entry is not None:
            out.append(entry)
    return out


__all__ = ["compute_rule_of_78_overcharge", "evaluate_penalty_lattice"]
