"""Highest fines of each law on a given date, each with the provision that sets it."""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from typing import Literal, NamedTuple

from lexgraph_lah.core.rules import parse_dsl_rows, span_ids_for
from lexgraph_lah.exposure.fx import quantize_myr
from lexgraph_lah.exposure.models import RegimePenaltyEntry
from lexgraph_lah.exposure.rule78 import compute_rule_of_78_overcharge
from lexgraph_lah.graph.deontic_solver import normalize_regimes
from lexgraph_lah.graph.temporal_store import get_default_temporal_store

ZERO = Decimal("0.00")


class _Fine(NamedTuple):
    since: date
    amount: Decimal
    citation: str
    node_id: str
    binds: str


# Law | in force from | highest fine | set by | corpus provision | who can be fined
_FINES_DSL = """
ACT_709|2013-11-15|300000.00|Personal Data Protection Act 2010 [Act 709] s. 5(2)|PDPA-2010-SEC-9-V1|data users
ACT_709|2025-04-01|1000000.00|Personal Data Protection Act 2010 [Act 709] s. 5(2)|PDPA-2010-SEC-9-P2-PROC|data controllers and data processors
ACT_854|2024-08-26|500000.00|Cyber Security Act 2024 [Act 854] s. 23(2)|CSA-2024-SEC-23-V1|designated NCII entities
ACT_866|2026-01-01|10000000.00|Online Safety Act 2025 [Act 866] s. 39(2)|ACT-866-SEC-15-V1|licensed online platforms
ACT_758|2013-06-30|10000000.00|Financial Services Act 2013 [Act 758] s. 133(4)|ACT-758-SEC-133-4-V1|anyone with access to a financial institution's customer information
ACT_873|2026-06-01|5000000.00|Consumer Credit Act 2025 [Act 873] s. 40(2)|ACT-873-SEC-40-V1|credit businesses without the licence they need
"""
_FINES: dict[str, list[_Fine]] = {}
for _law, _since, _amount, *_rest in parse_dsl_rows(_FINES_DSL, 6):
    _FINES.setdefault(_law, []).append(
        _Fine(date.fromisoformat(_since), Decimal(_amount), *_rest)
    )
_INVOICE_FINE = {"min": Decimal("200.00"), "max": Decimal("20000.00")}
_EINVOICES_FROM = date(2024, 8, 1)  # for a yearly turnover above RM100 million


def _of_turnover(as_of: date, turnover: Decimal) -> tuple[RegimePenaltyEntry, str]:
    """Competition Act: up to 10% of worldwide turnover."""
    since_2026 = as_of >= date(2026, 12, 1)  # Act A1800
    return RegimePenaltyEntry(
        regime_code="ACT_712",
        statute_citation=f"Competition Act 2010 [Act 712] s. 40({5 if since_2026 else 4})",
        modality="ACTIVE_STATUTE",
        active_fine_ceiling_myr=quantize_myr(turnover / 10)
        if as_of >= date(2012, 1, 1)
        else ZERO,
        computation_note=f"Up to 10% of the worldwide turnover of RM {turnover:,.2f}"
        if turnover > ZERO
        else "Up to 10% of the worldwide turnover, which was not given",
    ), "ACT-712-SEC-40-V2" if since_2026 else "ACT-712-SEC-40-V1"


def _of_invoices(
    as_of: date, count: int, mode: Literal["min", "max"]
) -> tuple[RegimePenaltyEntry, str]:
    """Income Tax Act: a fine for each e-invoice that was not issued."""
    each = _INVOICE_FINE[mode]
    return RegimePenaltyEntry(
        regime_code="ACT_53",
        statute_citation="Income Tax Act 1967 [Act 53] s. 120(1)(d)",
        modality="ACTIVE_STATUTE",
        active_fine_ceiling_myr=quantize_myr(each * count)
        if as_of >= _EINVOICES_FROM
        else ZERO,
        multiplier_applied=count,
        computation_note=f"RM {each:,.0f} for each of {count} missing e-invoice(s); the range is RM 200 to RM 20,000",
    ), "ACT-53-SEC-120-1D-V1"


def _not_started(
    regime: str, contract_value: Decimal
) -> tuple[RegimePenaltyEntry, str]:
    """The two laws that are published but have no start date yet."""
    if regime == "ACT_882":
        amount = max(Decimal("1000000.00"), quantize_myr(contract_value * 3))
        cite = "Government Procurement Act 2026 [Act 882] s. 35"
        note = f"At least RM {amount:,.0f} (three times the contract value or RM 1,000,000, whichever is higher)"
        node_id = "ACT-882-SEC-35-V1"
    else:
        amount = Decimal("1000000.00")
        cite = "Cybercrimes Act 2026 [Act 889]"
        note = "Up to RM 1,000,000 for service providers"
        node_id = "CYBER-2026-CL-61-V1"
    return RegimePenaltyEntry(
        regime_code=regime,
        statute_citation=cite,
        modality="PRE_COMMENCEMENT_ADVISORY",
        active_fine_ceiling_myr=ZERO,
        advisory_fine_ceiling_myr=amount,
        computation_note=f"{note}. Not in force: no start date yet",
    ), node_id


def _eval_one(
    reg: str,
    *,
    as_of: date,
    invoices: int,
    invoice_mode: Literal["min", "max"],
    turnover: Decimal | None,
    contract_value: Decimal,
) -> tuple[RegimePenaltyEntry, str] | None:
    """The fine and the provision behind it."""
    if fines := _FINES.get(reg):
        begun = [f for f in fines if f.since <= as_of]
        fine = begun[-1] if begun else fines[0]
        return RegimePenaltyEntry(
            regime_code=reg,
            statute_citation=fine.citation,
            modality="ACTIVE_STATUTE",
            active_fine_ceiling_myr=fine.amount if begun else ZERO,
            computation_note=f"Up to RM {fine.amount:,.0f} for {fine.binds}"
            if begun
            else f"Not in force before {fine.since}",
        ), fine.node_id
    if reg == "ACT_712":
        return _of_turnover(as_of, quantize_myr(max(ZERO, turnover or ZERO)))
    if reg == "ACT_53":
        return _of_invoices(as_of, max(0, invoices), invoice_mode)
    if reg in {"ACT_882", "CYBERCRIMES_BILL_2026"}:
        return _not_started(reg, contract_value)
    if reg == "MOSTI_AIGE":
        return RegimePenaltyEntry(
            regime_code="MOSTI_AIGE",
            statute_citation="MOSTI National Guidelines on AI Governance & Ethics (2024)",
            modality="VOLUNTARY_GUIDELINE",
            active_fine_ceiling_myr=ZERO,
            computation_note="Voluntary guideline; RM 0 statutory fine",
        ), "MOSTI-AIGE-2024-PRINCIPLES-V1"
    return None


def evaluate_penalty_lattice(
    *,
    regimes: list[str],
    as_of_date: date,
    non_compliant_invoice_count: int = 0,
    invoice_penalty_mode: Literal["min", "max"] = "max",
    worldwide_turnover_myr: Decimal | None = None,
    contract_value_myr: Decimal = ZERO,
) -> list[RegimePenaltyEntry]:
    """The highest fine of each law on `as_of_date`, with the quotations behind it."""
    store = get_default_temporal_store()
    out: list[RegimePenaltyEntry] = []
    for regime in normalize_regimes(regimes):
        found = _eval_one(
            regime,
            as_of=as_of_date,
            invoices=non_compliant_invoice_count,
            invoice_mode=invoice_penalty_mode,
            turnover=worldwide_turnover_myr,
            contract_value=contract_value_myr,
        )
        if found:
            entry, node_id = found
            entry.span_ids = span_ids_for(store, [node_id])
            out.append(entry)
    return out


__all__ = ["compute_rule_of_78_overcharge", "evaluate_penalty_lattice"]
