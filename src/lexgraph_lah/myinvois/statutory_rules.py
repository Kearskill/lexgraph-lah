"""What the e-invoice rules say about a set of invoices on a given date (Act 53 s. 82C)."""

from __future__ import annotations

from datetime import date
from decimal import Decimal

from lexgraph_lah.compliance.limits import einvoice_exemption
from lexgraph_lah.myinvois.invoice_checks import (
    arithmetic,
    discrepancy,
    large_sales,
    late_cancellation,
    self_billing,
)
from lexgraph_lah.myinvois.models import CrossArtifactDiscrepancy, MyInvoisUBLDocument
from lexgraph_lah.schemas.domain import RiskSeverity

ZERO = Decimal("0.00")
SINGLE_SALE_LIMIT_FROM = date(2026, 1, 1)
# Taxpayers with up to this turnover may consolidate every sale until this day.
RELAXED_TURNOVER, RELAXED_UNTIL = Decimal(5_000_000), date(2027, 12, 31)
# Yearly turnover above which e-invoices are due, and from when.
_START_DATES = (
    (Decimal(100_000_000), date(2024, 8, 1)),
    (Decimal(25_000_000), date(2025, 1, 1)),
    (Decimal(5_000_000), date(2025, 7, 1)),
    (ZERO, date(2026, 1, 1)),
)


def _start_date(turnover: Decimal | None) -> date:
    """From when a taxpayer has to issue e-invoices, going by its yearly turnover."""
    if turnover is None:
        return _START_DATES[0][1]
    return next((day for above, day in _START_DATES if turnover > above), date.max)


def evaluate_myinvois_statutory_rules(
    invoices: list[MyInvoisUBLDocument],
    *,
    as_of_date: date,
    annual_turnover_myr: Decimal | None = None,
    is_related_company: bool = False,
) -> list[CrossArtifactDiscrepancy]:
    """Checks invoices against the e-invoice rules in force on `as_of_date`."""
    out: list[CrossArtifactDiscrepancy] = []
    if as_of_date < _START_DATES[0][1]:
        return out
    turnover, exemption = annual_turnover_myr, einvoice_exemption(as_of_date)
    small = exemption and turnover is not None and turnover < exemption.amount
    if exemption and turnover is not None and small and is_related_company:
        limit = exemption.amount
        out.append(
            discrepancy(
                1,
                "RELATED_COMPANY_EXEMPTION_CARVEOUT",
                RiskSeverity.HIGH,
                None,
                f"A yearly turnover of RM {turnover:,.2f} is below the exemption limit of RM {limit:,.0f}, but a company of a group is exempt only if its holding, related and shareholder companies are below the limit too.",
                f"Perolehan tahunan RM {turnover:,.2f} di bawah had pengecualian RM {limit:,.0f}, tetapi syarikat dalam kumpulan dikecualikan hanya jika syarikat pemegangan, berkaitan dan pemegang sahamnya juga di bawah had itu.",
                exp=limit,
                act=turnover,
                cite="IRBM e-Invoice Guideline para. 1.6.10",
                node_id=exemption.node_id,
            )
        )
    has_to_issue = as_of_date >= _start_date(turnover) and (
        not small or is_related_company
    )
    may_consolidate_all = as_of_date < SINGLE_SALE_LIMIT_FROM or (
        turnover is not None
        and turnover <= RELAXED_TURNOVER
        and as_of_date <= RELAXED_UNTIL
    )
    for inv in invoices:
        if wrong := arithmetic(inv, len(out) + 1):
            out.append(wrong)
        if not has_to_issue:
            continue
        if not may_consolidate_all:
            out.extend(large_sales(inv, len(out) + 1))
        out.extend(self_billing(inv, len(out) + 1))
        if late := late_cancellation(inv, len(out) + 1):
            out.append(late)
    return out


__all__ = ["evaluate_myinvois_statutory_rules"]
