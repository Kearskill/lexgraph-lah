"""Point-in-time Act 53 s. 82C & s. 120(1)(d) MyInvois statutory rule engine."""

from __future__ import annotations

from collections import defaultdict
from datetime import date, timedelta
from decimal import Decimal

from lexgraph_lah.exposure.fx import quantize_myr
from lexgraph_lah.myinvois.models import CrossArtifactDiscrepancy, MyInvoisUBLDocument
from lexgraph_lah.schemas.domain import RiskSeverity

ZERO = Decimal("0.00")
CONSOLIDATED_CUTOVER = date(2026, 1, 1)
MSME_3M_EXEMPTION_CUTOVER = date(2026, 8, 30)
RM_10K = Decimal("10000.00")
RM_3M = Decimal("3000000.00")


def _mk(
    idx: int,
    code: str,
    sev: RiskSeverity,
    inv_id: str | None,
    en: str,
    bm: str,
    *,
    exp: Decimal | None = None,
    act: Decimal | None = None,
    cite: str = "Income Tax Act 1967 [Act 53] s. 82C",
) -> CrossArtifactDiscrepancy:
    delta = quantize_myr(act - exp) if (exp is not None and act is not None) else None
    return CrossArtifactDiscrepancy(
        discrepancy_id=f"MYI-{idx:03d}",
        code=code,  # type: ignore[arg-type]
        severity=sev,
        invoice_id=inv_id,
        expected_myr=exp,
        actual_myr=act,
        delta_myr=delta,
        summary_en=en,
        summary_bm=bm,
        statutory_citation=cite,
        span_ids=["SPAN-ACT-53-SEC-120-1D-V1"],
    )


def _is_consolidated(inv: MyInvoisUBLDocument) -> bool:
    return any(li.classification_code.strip() == "004" for li in inv.line_items)


def _required_commencement_date(turnover_myr: Decimal | None) -> date:
    if turnover_myr is None or turnover_myr > Decimal("100000000.00"):
        return date(2024, 8, 1)
    if turnover_myr > Decimal("25000000.00"):
        return date(2025, 1, 1)
    return date(2025, 7, 1) if turnover_myr > Decimal("500000.00") else date(2026, 1, 1)


def evaluate_myinvois_statutory_rules(
    invoices: list[MyInvoisUBLDocument],
    *,
    as_of_date: date,
    annual_turnover_myr: Decimal | None = None,
    is_related_company: bool = False,
) -> list[CrossArtifactDiscrepancy]:
    """Evaluates Act 53 s. 82C rules using exact Decimal arithmetic as of `as_of_date`."""
    out: list[CrossArtifactDiscrepancy] = []
    if as_of_date < date(2024, 8, 1):
        return out
    if (
        as_of_date >= MSME_3M_EXEMPTION_CUTOVER
        and annual_turnover_myr is not None
        and annual_turnover_myr <= RM_3M
        and is_related_company
    ):
        t = quantize_myr(annual_turnover_myr)
        out.append(
            _mk(
                len(out) + 1,
                "RELATED_COMPANY_EXEMPTION_CARVEOUT",
                RiskSeverity.HIGH,
                None,
                f"Turnover RM {t} <= RM 3,000,000.00 is NOT exempt (related/holding company carve-out).",
                f"Pusing ganti RM {t} <= RM 3,000,000.00 tidak dikecualikan (syarikat berkaitan).",
                exp=RM_3M,
                act=t,
                cite="Act 53 s. 82C & LHDN MSME Carve-Out (eff. 2026-08-30)",
            )
        )
    comm_date = _required_commencement_date(annual_turnover_myr)
    by_day_004: dict[date, list[MyInvoisUBLDocument]] = defaultdict(list)
    for inv in invoices:
        ext = quantize_myr(
            sum((li.line_extension_amount for li in inv.line_items), ZERO)
        )
        tax = quantize_myr(sum((li.tax_amount for li in inv.line_items), ZERO))
        calc = quantize_myr(inv.tax_exclusive_amount + inv.tax_total_amount)
        if inv.line_items and (
            ext != inv.tax_exclusive_amount
            or tax != inv.tax_total_amount
            or calc != inv.payable_amount
        ):
            out.append(
                _mk(
                    len(out) + 1,
                    "TAX_TOTAL_ARITHMETIC_MISMATCH",
                    RiskSeverity.CRITICAL,
                    inv.invoice_id,
                    f"Invoice {inv.invoice_id} Decimal mismatch ({ext + tax} vs {inv.payable_amount}).",
                    f"Jumlah Decimal invois {inv.invoice_id} tidak seimbang ({ext + tax} lwn {inv.payable_amount}).",
                    exp=ext + tax,
                    act=inv.payable_amount,
                )
            )
        if as_of_date < comm_date:
            continue
        if _is_consolidated(inv) and as_of_date >= CONSOLIDATED_CUTOVER:
            if inv.payable_myr > RM_10K:
                out.append(
                    _mk(
                        len(out) + 1,
                        "CONSOLIDATED_OVER_10K_PROHIBITED",
                        RiskSeverity.HIGH,
                        inv.invoice_id,
                        f"Consolidated (004) {inv.invoice_id} RM {inv.payable_myr} > RM 10,000.00.",
                        f"e-Invois disatukan (004) {inv.invoice_id} RM {inv.payable_myr} > RM 10,000.00.",
                        exp=RM_10K,
                        act=inv.payable_myr,
                        cite="Act 53 s. 82C & LHDN Guideline (2026-01-01)",
                    )
                )
            else:
                by_day_004[inv.issue_date].append(inv)
        if inv.is_foreign_supplier and not inv.is_self_billed:
            out.append(
                _mk(
                    len(out) + 1,
                    "MISSING_SELF_BILLED_FOREIGN_VENDOR",
                    RiskSeverity.HIGH,
                    inv.invoice_id,
                    f"Foreign supplier {inv.invoice_id} ({inv.supplier_country}) requires self-billed (11).",
                    f"Pembekal asing {inv.invoice_id} ({inv.supplier_country}) perlu bil kendiri (11).",
                    exp=inv.payable_myr,
                    act=ZERO,
                )
            )
        if inv.is_gig_or_commission and not inv.is_self_billed:
            out.append(
                _mk(
                    len(out) + 1,
                    "MISSING_SELF_BILLED_GIG_COMMISSION",
                    RiskSeverity.HIGH,
                    inv.invoice_id,
                    f"Gig/commission {inv.invoice_id} requires self-billed e-Invoice (Act 53 / Act 872).",
                    f"Komisen/gig {inv.invoice_id} perlu e-Invois bil kendiri (Akta 53 / Akta 872).",
                    exp=inv.payable_myr,
                    act=ZERO,
                    cite="Act 53 s. 82C & Gig Workers Act 2025 [Act 872]",
                )
            )
        if inv.validation_timestamp_myt and inv.cancellation_timestamp_myt:
            elapsed = inv.cancellation_timestamp_myt - inv.validation_timestamp_myt
            if elapsed > timedelta(hours=72):
                hrs = elapsed.total_seconds() / 3600
                out.append(
                    _mk(
                        len(out) + 1,
                        "UIN_72H_WINDOW_EXPIRED",
                        RiskSeverity.HIGH,
                        inv.invoice_id,
                        f"Invoice {inv.invoice_id} cancelled {hrs:.2f}h after UIN (>72h).",
                        f"Invois {inv.invoice_id} dibatalkan {hrs:.2f} jam selepas UIN (>72 jam).",
                    )
                )
    for day, grp in sorted(by_day_004.items()):
        day_sum = quantize_myr(sum((i.payable_myr for i in grp), ZERO))
        if len(grp) >= 2 and day_sum > RM_10K:
            out.append(
                _mk(
                    len(out) + 1,
                    "ARTIFICIAL_SPLIT_INVOICING",
                    RiskSeverity.HIGH,
                    ",".join(i.invoice_id for i in grp),
                    f"{len(grp)} same-day 004 invoices on {day} sum RM {day_sum} > RM 10,000.00.",
                    f"{len(grp)} invois 004 pada {day} berjumlah RM {day_sum} > RM 10,000.00.",
                    exp=RM_10K,
                    act=day_sum,
                )
            )
    return out
