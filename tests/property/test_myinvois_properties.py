"""Hypothesis property tests for LHDN MyInvois UBL 2.1 exact Decimal conservation."""

from __future__ import annotations

import json
from datetime import date
from decimal import Decimal

from hypothesis import given, settings
from hypothesis import strategies as st

from lexgraph_lah.myinvois import (
    MyInvoisReconciliationRequest,
    reconcile_myinvois_artifacts,
)


@settings(max_examples=25, deadline=None)
@given(
    line_cents=st.lists(
        st.integers(min_value=1, max_value=300_000), min_size=1, max_size=5
    ),
    tax_bps=st.sampled_from([0, 600, 800]),
)
def test_myinvois_exact_decimal_conservation(
    line_cents: list[int], tax_bps: int
) -> None:
    lines = []
    tot_ext = Decimal("0.00")
    tot_tax = Decimal("0.00")
    for idx, c in enumerate(line_cents, start=1):
        ext = (Decimal(c) / Decimal(100)).quantize(Decimal("0.01"))
        tx = (ext * Decimal(tax_bps) / Decimal(10000)).quantize(Decimal("0.01"))
        tot_ext += ext
        tot_tax += tx
        lines.append(
            {
                "line_id": str(idx),
                "classification_code": "022",
                "quantity": "1",
                "unit_price": str(ext),
                "line_extension_amount": str(ext),
                "tax_amount": str(tx),
            }
        )
    payable = tot_ext + tot_tax
    raw = json.dumps(
        {
            "ID": "PROP-INV",
            "InvoiceTypeCode": "01",
            "IssueDate": "2026-09-15",
            "DocumentCurrencyCode": "MYR",
            "line_items": lines,
            "tax_exclusive_amount": str(tot_ext),
            "tax_total_amount": str(tot_tax),
            "payable_amount": str(payable),
        }
    )
    rep = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2026, 9, 15),
            contract_tcv_myr_override=payable,
            invoices_raw=[raw],
        )
    )
    assert rep.is_compliant is True
    assert rep.invoiced_total_myr == payable
    assert not any(d.code == "TAX_TOTAL_ARITHMETIC_MISMATCH" for d in rep.discrepancies)
