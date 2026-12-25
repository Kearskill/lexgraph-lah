"""The stamp duty on common instruments (Stamp Act 1949, First Schedule)."""

from __future__ import annotations

from datetime import date
from decimal import ROUND_CEILING, Decimal
from typing import NamedTuple

from lexgraph_lah.exposure.fx import quantize_myr
from lexgraph_lah.exposure.models import InstrumentType

ZERO = Decimal("0.00")
ACT = "Stamp Act 1949 [Act 378]"
_FIXED_DUTY = Decimal("10.00")
# Duty above 0.1% on service agreements is remitted for those signed since this day.
_SERVICE_REMISSION_FROM = date(2018, 12, 28)
_MINIMUM_DUTY_FROM = date(2025, 1, 1)
# Transfers of homes to foreign buyers: from when, and the duty for each RM100.
_FOREIGN_BUYER_RATES = ((date(2026, 1, 1), 8), (date(2024, 1, 1), 4))
_TRANSFER_TIERS = ((100_000, 1), (400_000, 2), (500_000, 3), (None, 4))


class Duty(NamedTuple):
    amount: Decimal
    rests_on: str
    exempt_because: str = ""


def _for_each(principal: Decimal, unit: int, duty: int) -> Decimal:
    """So much duty "for every RM<unit> or part thereof"."""
    units = (max(ZERO, principal) / unit).to_integral_value(ROUND_CEILING)
    return quantize_myr(units * duty)


def _transfer_duty(principal: Decimal) -> Decimal:
    """The ordinary tiers for a transfer of land: RM1, 2, 3 and 4 for each RM100."""
    left, duty = max(ZERO, principal), ZERO
    for span, rate in _TRANSFER_TIERS:
        part = left if span is None else min(left, Decimal(span))
        duty += _for_each(part, 100, rate)
        left -= part
    return duty


def base_duty(
    instrument: InstrumentType,
    principal: Decimal,
    monthly_wage: Decimal | None,
    signed: date,
    *,
    is_principal_security: bool,
) -> Duty:
    """The duty on an instrument signed on that day, before any penalty."""
    if instrument == "employment_contract":
        item = f"{ACT} First Schedule item 4"
        if signed < date(2025, 1, 1):
            why = "Employment contracts made before 1 January 2025 are exempt (s. 80(1A))."
            return Duty(ZERO, item, why)
        limit = Decimal(3000 if signed >= date(2026, 1, 1) else 300)
        wage = principal if monthly_wage is None else monthly_wage
        if wage <= limit:
            why = f"Wages of RM{wage:,.2f} a month are within the exemption of RM{limit:,}."
            return Duty(ZERO, item, why)
        return Duty(_FIXED_DUTY, item)
    if instrument == "foreign_residential_transfer":
        for since, rate in _FOREIGN_BUYER_RATES:
            if signed >= since:
                item = "32(ab)" if rate == 8 else "32(aa)"
                return Duty(
                    _for_each(principal, 100, rate),
                    f"{ACT} First Schedule item {item}",
                )
        return Duty(_transfer_duty(principal), f"{ACT} First Schedule item 32(a)")
    if instrument == "corporate_guarantee":
        item = f"{ACT} First Schedule item 27"
        if is_principal_security and principal > ZERO:
            return Duty(_for_each(principal, 1000, 5), item)
        return Duty(_FIXED_DUTY, item)
    if instrument == "service_agreement" and principal > ZERO:
        duty = _for_each(principal, 1000, 5)
        item = f"{ACT} First Schedule item 22(1)(a)"
        if signed >= _SERVICE_REMISSION_FROM:
            duty = min(duty, quantize_myr(principal / 1000))
            item += "; Stamp Duty (Remission) Order 2021 [P.U. (A) 428/2021]"
        if signed >= _MINIMUM_DUTY_FROM:
            duty = max(duty, _FIXED_DUTY)
        return Duty(duty, item)
    return Duty(_FIXED_DUTY, f"{ACT} First Schedule item 4")


__all__ = ["ACT", "ZERO", "Duty", "base_duty"]
