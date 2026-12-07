"""Act 873 Rule-of-78 vs actuarial reducing-balance overcharge math (Decimal)."""

from __future__ import annotations

from decimal import Decimal

from lexgraph_lah.exposure.fx import quantize_myr

ZERO = Decimal("0.00")


def solve_monthly_irr(principal: Decimal, pmt: Decimal, n: int) -> Decimal:
    """Solves monthly internal rate of return via 44-step Decimal bisection."""
    if principal <= ZERO or n <= 0 or pmt * Decimal(n) <= principal:
        return ZERO
    lo, hi = Decimal(0), Decimal("0.20")
    for _ in range(44):
        mid = (lo + hi) / Decimal(2)
        one_plus_r_neg_n = (Decimal(1) + mid) ** (-n)
        pv = (
            pmt * (Decimal(1) - one_plus_r_neg_n) / mid
            if mid > ZERO
            else pmt * Decimal(n)
        )
        if pv > principal:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / Decimal(2)


def compute_rule_of_78_overcharge(
    principal_myr: Decimal,
    flat_rate_annual_pct: Decimal,
    tenure_months: int,
    settlement_month: int,
) -> Decimal:
    """Computes exact Decimal overcharge between Rule-of-78 and actuarial reducing-balance."""
    if settlement_month <= 0 or settlement_month >= tenure_months:
        return ZERO
    if principal_myr <= ZERO or flat_rate_annual_pct <= ZERO:
        return ZERO
    n = tenure_months
    k = n - settlement_month
    total_interest = (
        principal_myr
        * (flat_rate_annual_pct / Decimal(100))
        * (Decimal(n) / Decimal(12))
    )
    pmt = (principal_myr + total_interest) / Decimal(n)

    sum_digits = Decimal(n * (n + 1))
    rem_digits = Decimal(k * (k + 1))
    rule78_rebate = total_interest * (rem_digits / sum_digits)
    rule78_payoff = pmt * Decimal(k) - rule78_rebate

    r_m = solve_monthly_irr(principal_myr, pmt, n)
    if r_m <= ZERO:
        return ZERO
    actuarial_balance = pmt * (Decimal(1) - (Decimal(1) + r_m) ** (-k)) / r_m
    return quantize_myr(max(ZERO, rule78_payoff - actuarial_balance))
