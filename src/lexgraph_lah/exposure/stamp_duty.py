"""Stamp duty on common instruments, and the penalty for stamping late (Stamp Act 1949).

The duty follows the day an instrument was signed. When that day is not known, the date
of the check stands in for it.
"""

from __future__ import annotations

from datetime import date, timedelta
from decimal import ROUND_HALF_UP, Decimal
from typing import Literal

from lexgraph_lah.exposure.duty_rates import ACT, ZERO, base_duty
from lexgraph_lah.exposure.fx import quantize_myr
from lexgraph_lah.exposure.models import InstrumentType, StampDutyAssessment
from lexgraph_lah.schemas.domain import TerritorialScope

SELF_ASSESSMENT_FROM = date(2026, 1, 1)
_STAMP_WITHIN = timedelta(days=30)
_LABUAN_NOTE = (
    "An instrument that a Labuan entity makes for its Labuan business activity can be"
    " exempt (Stamp Duty (Exemption) (No. 3) Order 2012); this amount assumes that it is"
    " not."
)
_WAIVER_NOTE = (
    "No late penalty: the Inland Revenue Board waives it for instruments signed from 1"
    " January 2023 to 31 December 2025 that are stamped and paid by 31 December 2026."
)
_Bracket = Literal["NONE", "UP_TO_3_MONTHS", "OVER_3_MONTHS"]


def _months_after(day: date, months: int) -> date:
    years, month = divmod(day.month - 1 + months, 12)
    year, month = day.year + years, month + 1
    first_of_next = date(year + month // 12, month % 12 + 1, 1)
    last = (first_of_next - timedelta(days=1)).day
    return date(year, month, min(day.day, last))


def _late_penalty(
    missing: Decimal, days_late: int, *, stamped: date, due: date | None
) -> tuple[Decimal, _Bracket]:
    """Section 47A: the higher of a fixed sum and a share of the missing duty."""

    def within(months: int) -> bool:
        if due:
            return stamped <= _months_after(due, months)
        return days_late <= 30 * months

    soon = within(3)
    if stamped >= date(2025, 1, 1):
        least, share = (50, 10) if soon else (100, 20)
    elif soon:
        least, share = 25, 5
    else:
        least, share = (50, 10) if within(6) else (100, 20)
    part = (missing * share / 100).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    return max(quantize_myr(Decimal(least)), part), (
        "UP_TO_3_MONTHS" if soon else "OVER_3_MONTHS"
    )


def _is_waived(signed: date | None, stamped: date) -> bool:
    """The Inland Revenue Board's voluntary disclosure programme for 2026."""
    return (
        signed is not None
        and date(2023, 1, 1) <= signed <= date(2025, 12, 31)
        and date(2026, 1, 1) <= stamped <= date(2026, 12, 31)
    )


def calculate_stamp_duty(
    *,
    instrument_type: InstrumentType,
    principal_value_myr: Decimal,
    as_of_date: date,
    monthly_salary_myr: Decimal | None = None,
    is_principal_security: bool = False,
    execution_date: date | None = None,
    stamping_date: date | None = None,
    days_late: int | None = None,
    duty_paid_myr: Decimal = ZERO,
    territorial_scope: TerritorialScope = TerritorialScope.ALL_MALAYSIA,
) -> StampDutyAssessment:
    """The duty on an instrument, what is still owed, and the penalty for stamping late."""
    principal = quantize_myr(max(ZERO, principal_value_myr))
    paid = quantize_myr(max(ZERO, duty_paid_myr))
    wage = (
        None
        if monthly_salary_myr is None
        else quantize_myr(max(ZERO, monthly_salary_myr))
    )
    duty = base_duty(
        instrument_type,
        principal,
        wage,
        execution_date or as_of_date,
        is_principal_security=is_principal_security,
    )
    citations, notes = [duty.rests_on], list[str]()
    if as_of_date >= SELF_ASSESSMENT_FROM and not duty.exempt_because:
        citations.append(f"{ACT} ss 35A and 36 (since 1 January 2026)")
    if territorial_scope == TerritorialScope.LABUAN:
        notes.append(_LABUAN_NOTE)

    stamped = stamping_date or as_of_date
    due: date | None = None
    if days_late is not None:
        late = max(0, days_late)
    elif execution_date and stamping_date:
        due = execution_date + _STAMP_WITHIN
        late = max(0, (stamping_date - due).days)
    else:
        late = 0
    missing = quantize_myr(max(ZERO, duty.amount - paid))
    penalty, bracket = ZERO, "NONE"
    if missing > ZERO and late > 0:
        citations.append(f"{ACT} s. 47A")
        if _is_waived(execution_date, stamped):
            notes.append(_WAIVER_NOTE)
        else:
            penalty, bracket = _late_penalty(missing, late, stamped=stamped, due=due)
    if missing > ZERO:
        citations.append(f"{ACT} s. 52")
    return StampDutyAssessment(
        instrument_type=instrument_type,
        as_of_date=as_of_date,
        execution_date=execution_date,
        stamping_date=stamping_date,
        principal_value_myr=principal,
        monthly_salary_myr=wage,
        is_exempt=bool(duty.exempt_because),
        exemption_reason=duty.exempt_because,
        base_duty_myr=duty.amount,
        duty_paid_myr=paid,
        deficient_duty_myr=missing,
        days_late=late,
        penalty_bracket=bracket,  # type: ignore[arg-type]
        late_penalty_s47a_myr=penalty,
        total_payable_myr=quantize_myr(missing + penalty),
        inadmissible_s52=missing > ZERO,
        notes=notes,
        statutory_citations=citations,
    )


__all__ = ["calculate_stamp_duty"]
