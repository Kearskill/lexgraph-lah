"""Checks on a single e-invoice: its sums, large sales, self-billing and cancellation."""

from __future__ import annotations

from datetime import timedelta
from decimal import Decimal

from lexgraph_lah.core.rules import span_ids_for
from lexgraph_lah.exposure.fx import quantize_myr
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.myinvois.models import CrossArtifactDiscrepancy, MyInvoisUBLDocument
from lexgraph_lah.schemas.domain import RiskSeverity

ZERO = Decimal("0.00")
SINGLE_SALE_LIMIT = Decimal("10000.00")
_SECTION = "ACT-53-SEC-82C-P1-V1"
_ACT = "Income Tax Act 1967 [Act 53] s. 82C"


def discrepancy(
    idx: int,
    code: str,
    sev: RiskSeverity,
    inv_id: str | None,
    en: str,
    bm: str,
    *,
    exp: Decimal | None = None,
    act: Decimal | None = None,
    cite: str = _ACT,
    node_id: str = "ACT-53-SEC-120-1D-V1",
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
        span_ids=span_ids_for(get_default_temporal_store(), [node_id]),
    )


def arithmetic(inv: MyInvoisUBLDocument, n: int) -> CrossArtifactDiscrepancy | None:
    """Whether the lines and the tax add up to what is payable."""
    net = quantize_myr(sum((li.line_extension_amount for li in inv.line_items), ZERO))
    tax = quantize_myr(sum((li.tax_amount for li in inv.line_items), ZERO))
    adds_up = (
        net == inv.tax_exclusive_amount
        and tax == inv.tax_total_amount
        and quantize_myr(inv.tax_exclusive_amount + inv.tax_total_amount)
        == inv.payable_amount
    )
    if adds_up or not inv.line_items:
        return None
    return discrepancy(
        n,
        "TAX_TOTAL_ARITHMETIC_MISMATCH",
        RiskSeverity.CRITICAL,
        inv.invoice_id,
        f"Invoice {inv.invoice_id} does not add up: its lines and tax come to {net + tax}, but {inv.payable_amount} is payable.",
        f"Invois {inv.invoice_id} tidak seimbang: butiran dan cukainya berjumlah {net + tax}, tetapi {inv.payable_amount} perlu dibayar.",
        exp=net + tax,
        act=inv.payable_amount,
        node_id=_SECTION,
    )


def large_sales(inv: MyInvoisUBLDocument, n: int) -> list[CrossArtifactDiscrepancy]:
    """Lines of a consolidated e-invoice that are above the limit for a single sale."""
    out: list[CrossArtifactDiscrepancy] = []
    for li in inv.line_items:
        amount = quantize_myr(li.line_extension_amount * inv.fx_rate_to_myr)
        if li.classification_code.strip() == "004" and amount > SINGLE_SALE_LIMIT:
            out.append(
                discrepancy(
                    n + len(out),
                    "CONSOLIDATED_OVER_10K_PROHIBITED",
                    RiskSeverity.HIGH,
                    inv.invoice_id,
                    f"Line {li.line_id} of consolidated e-invoice {inv.invoice_id} is RM {amount}. A single sale above RM 10,000 needs its own e-invoice; a line that adds up several receipts may stay.",
                    f"Butiran {li.line_id} dalam e-Invois disatukan {inv.invoice_id} ialah RM {amount}. Satu transaksi melebihi RM 10,000 memerlukan e-Invois sendiri; butiran yang menjumlahkan beberapa resit boleh kekal.",
                    exp=SINGLE_SALE_LIMIT,
                    act=amount,
                    cite=f"{_ACT}; IRBM e-Invoice Specific Guideline para. 3.7.2",
                    node_id="ACT-53-MYINVOIS-10K-V1",
                )
            )
    return out


def self_billing(inv: MyInvoisUBLDocument, n: int) -> list[CrossArtifactDiscrepancy]:
    """Payments for which the buyer has to issue the e-invoice."""
    if inv.is_self_billed:
        return []
    cases = (
        (
            inv.is_foreign_supplier,
            "MISSING_SELF_BILLED_FOREIGN_VENDOR",
            f"Invoice {inv.invoice_id} is from a foreign supplier ({inv.supplier_country}); the buyer has to issue a self-billed e-invoice (type 11).",
            f"Invois {inv.invoice_id} daripada pembekal asing ({inv.supplier_country}); pembeli perlu mengeluarkan e-Invois bil kendiri (jenis 11).",
        ),
        (
            inv.is_gig_or_commission,
            "MISSING_SELF_BILLED_GIG_COMMISSION",
            f"Invoice {inv.invoice_id} is for commission or for an individual's work; the payer has to issue a self-billed e-invoice (type 11).",
            f"Invois {inv.invoice_id} adalah bagi komisen atau kerja individu; pembayar perlu mengeluarkan e-Invois bil kendiri (jenis 11).",
        ),
    )
    out: list[CrossArtifactDiscrepancy] = []
    for applies, code, en, bm in cases:
        if applies:
            out.append(
                discrepancy(
                    n + len(out),
                    code,
                    RiskSeverity.HIGH,
                    inv.invoice_id,
                    en,
                    bm,
                    exp=inv.payable_myr,
                    act=ZERO,
                    cite=f"{_ACT}(6); IRBM e-Invoice Specific Guideline para. 8.3",
                    node_id=_SECTION,
                )
            )
    return out


def late_cancellation(
    inv: MyInvoisUBLDocument, n: int
) -> CrossArtifactDiscrepancy | None:
    """A cancellation more than 72 hours after the validation."""
    if not (inv.validation_timestamp_myt and inv.cancellation_timestamp_myt):
        return None
    took = inv.cancellation_timestamp_myt - inv.validation_timestamp_myt
    if took <= timedelta(hours=72):
        return None
    hours = took.total_seconds() / 3600
    return discrepancy(
        n,
        "UIN_72H_WINDOW_EXPIRED",
        RiskSeverity.HIGH,
        inv.invoice_id,
        f"Invoice {inv.invoice_id} was cancelled {hours:.2f} hours after its validation. That is possible only within 72 hours; later corrections need a credit, debit or refund note.",
        f"Invois {inv.invoice_id} dibatalkan {hours:.2f} jam selepas disahkan. Pembatalan hanya boleh dibuat dalam tempoh 72 jam; pembetulan selepas itu memerlukan nota kredit, nota debit atau nota bayaran balik.",
        cite="IRBM e-Invoice Guideline para. 2.3.6",
        node_id="ACT-53-EINV-72H-V1",
    )


__all__ = [
    "arithmetic",
    "discrepancy",
    "large_sales",
    "late_cancellation",
    "self_billing",
]
