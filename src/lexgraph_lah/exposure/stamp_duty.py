"""Exact Decimal Stamp Act 1949 [Act 378] SDSAS, s. 47A & s. 52 calculator."""

from __future__ import annotations

from datetime import date, timedelta
from decimal import ROUND_HALF_UP, Decimal

from lexgraph_lah.exposure.fx import quantize_myr
from lexgraph_lah.exposure.models import InstrumentType, StampDutyAssessment
from lexgraph_lah.schemas.domain import TerritorialScope

ZERO = Decimal("0.00")
SDSAS_CUTOVER = date(2026, 1, 1)


def _compute_mot_progressive_duty(principal: Decimal) -> Decimal:
    """Pre-2026 progressive Malaysian transfer duty brackets (1%, 2%, 3%, 4%)."""
    remaining = max(ZERO, principal)
    duty = ZERO
    tiers = (
        (Decimal(100000), Decimal("0.01")),
        (Decimal(400000), Decimal("0.02")),
        (Decimal(500000), Decimal("0.03")),
    )
    for span, rate in tiers:
        if remaining <= ZERO:
            break
        chunk = min(remaining, span)
        duty += chunk * rate
        remaining -= chunk
    if remaining > ZERO:
        duty += remaining * Decimal("0.04")
    return quantize_myr(duty)


def _compute_base_duty(
    *,
    instrument_type: InstrumentType,
    principal: Decimal,
    monthly_salary: Decimal | None,
    as_of_date: date,
    is_principal_security: bool,
) -> tuple[Decimal, bool, str, list[str]]:
    citations = ["Stamp Act 1949 [Act 378] s. 52"]
    if as_of_date >= SDSAS_CUTOVER:
        citations.append("Stamp Act 1949 [Act 378] SDSAS (eff. 2026-01-01)")

    if instrument_type == "employment_contract":
        threshold = Decimal(3000) if as_of_date >= SDSAS_CUTOVER else Decimal(300)
        sal = monthly_salary if monthly_salary is not None else principal
        if sal <= threshold:
            citations.append("Stamp Act 1949 [Act 378] First Schedule Item 4")
            return (
                ZERO,
                True,
                f"Monthly salary RM {quantize_myr(sal)} <= RM {threshold} exemption threshold.",
                citations,
            )
        citations.append("Stamp Act 1949 [Act 378] First Schedule Item 4")
        return Decimal("10.00"), False, "", citations

    if instrument_type == "foreign_residential_transfer":
        citations.append("Stamp Act 1949 [Act 378] First Schedule Item 32AB")
        if as_of_date >= SDSAS_CUTOVER:
            return (
                quantize_myr(max(ZERO, principal) * Decimal("0.08")),
                False,
                "",
                citations,
            )
        return _compute_mot_progressive_duty(principal), False, "", citations

    if instrument_type == "corporate_guarantee":
        citations.append("Stamp Act 1949 [Act 378] First Schedule Item 27")
        if is_principal_security and principal > ZERO:
            blocks = int((principal * Decimal(100) + Decimal(99999)) // Decimal(100000))
            return quantize_myr(Decimal(blocks) * Decimal("5.00")), False, "", citations
        return Decimal("10.00"), False, "", citations

    if instrument_type == "service_agreement":
        citations.append("Stamp Act 1949 [Act 378] First Schedule Item 22(1)(b)")
        if principal <= ZERO:
            return Decimal("10.00"), False, "", citations
        blocks = int((principal * Decimal(100) + Decimal(99999)) // Decimal(100000))
        return quantize_myr(Decimal(blocks) * Decimal("5.00")), False, "", citations

    return Decimal("10.00"), False, "", citations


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
    """Computes exact Act 378 duty, s. 47A late-stamping penalty, and s. 52 flag."""
    principal = quantize_myr(max(ZERO, principal_value_myr))
    paid = quantize_myr(max(ZERO, duty_paid_myr))
    sal_opt = (
        quantize_myr(max(ZERO, monthly_salary_myr))
        if monthly_salary_myr is not None
        else None
    )

    base_duty, is_exempt, exempt_reason, citations = _compute_base_duty(
        instrument_type=instrument_type,
        principal=principal,
        monthly_salary=sal_opt,
        as_of_date=as_of_date,
        is_principal_security=is_principal_security,
    )
    if territorial_scope == TerritorialScope.LABUAN and instrument_type in {
        "service_agreement",
        "corporate_guarantee",
        "general_agreement",
    }:
        base_duty, is_exempt = ZERO, True
        exempt_reason = "Labuan offshore commercial instrument exempt under Act 704 & Stamp Duty (Exemption) (No. 3) Order 2000."
        citations.append("Labuan Financial Services and Securities Act 2010 [Act 704]")
    elif territorial_scope in {TerritorialScope.SABAH, TerritorialScope.SARAWAK}:
        citations.append(f"Act 378 East Malaysia scope ({territorial_scope.value})")

    if days_late is not None:
        eff_days_late = max(0, days_late)
    elif execution_date is not None and stamping_date is not None:
        sdsas_due = execution_date + timedelta(days=30)
        eff_days_late = max(0, (stamping_date - sdsas_due).days)
    else:
        eff_days_late = 0

    deficient = quantize_myr(max(ZERO, base_duty - paid))
    penalty = ZERO
    bracket: str = "NONE"

    if not is_exempt and deficient > ZERO and eff_days_late > 0:
        citations.append("Stamp Act 1949 [Act 378] s. 47A")
        if eff_days_late <= 90:
            bracket = "UP_TO_3_MONTHS"
            pct_pen = (deficient * Decimal("0.10")).quantize(
                Decimal("0.01"), rounding=ROUND_HALF_UP
            )
            penalty = max(Decimal("50.00"), pct_pen)
        else:
            bracket = "OVER_3_MONTHS"
            pct_pen = (deficient * Decimal("0.20")).quantize(
                Decimal("0.01"), rounding=ROUND_HALF_UP
            )
            penalty = max(Decimal("100.00"), pct_pen)

    total_payable = quantize_myr(deficient + penalty)
    inadmissible_s52 = (not is_exempt) and (deficient > ZERO)

    return StampDutyAssessment(
        instrument_type=instrument_type,
        as_of_date=as_of_date,
        execution_date=execution_date,
        stamping_date=stamping_date,
        principal_value_myr=principal,
        monthly_salary_myr=sal_opt,
        is_exempt=is_exempt,
        exemption_reason=exempt_reason,
        base_duty_myr=base_duty,
        duty_paid_myr=paid,
        deficient_duty_myr=deficient,
        days_late=eff_days_late,
        penalty_bracket=bracket,  # type: ignore[arg-type]
        late_penalty_s47a_myr=penalty,
        total_payable_myr=total_payable,
        inadmissible_s52=inadmissible_s52,
        statutory_citations=citations,
    )
