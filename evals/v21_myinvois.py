"""LHDN MyInvois UBL 2.1 checks for v2.1.0 benchmark scenarios."""

from __future__ import annotations

import base64
import json
from decimal import Decimal

from evals.models import BenchmarkCase
from lexgraph_lah.myinvois import (
    MyInvoisReconciliationRequest,
    parse_myinvois_ubl,
    reconcile_myinvois_artifacts,
)
from lexgraph_lah.spreadsheet import CellSpec, assemble_xlsx_bytes


def _ubl(
    inv_id: str,
    amt: str,
    *,
    cls: str = "004",
    cc: str = "MYS",
    gig: bool = False,
    vt: str | None = None,
    ct: str | None = None,
) -> str:
    li = {
        "line_id": "1",
        "classification_code": cls,
        "line_extension_amount": amt,
        "tax_amount": "0.00",
    }
    doc = {
        "ID": inv_id,
        "InvoiceTypeCode": "01",
        "IssueDate": "2026-09-15",
        "DocumentCurrencyCode": "MYR",
        "supplier_country": cc,
        "is_gig_or_commission": gig,
        "validation_timestamp_myt": vt,
        "cancellation_timestamp_myt": ct,
        "line_items": [li],
        "tax_exclusive_amount": amt,
        "tax_total_amount": "0.00",
        "payable_amount": amt,
    }
    return json.dumps(doc)


def eval_myinvois(sub: str, case: BenchmarkCase, ablated: bool) -> tuple[bool, str]:
    """Runs a single deterministic MyInvois v2.1.0 benchmark scenario."""
    if ablated:
        return False, f"V21_ABLATED|{sub}"
    if sub == "xxe_block":
        bad = '<!DOCTYPE a [<!ENTITY x SYSTEM "file:///x">]><Invoice>&x;</Invoice>'
        try:
            parse_myinvois_ubl(bad)
            return False, "MYI|XXE_NOT_BLOCKED"
        except ValueError:
            return True, "MYI|XXE_BLOCKED"
    if sub == "three_way_drift":
        rows: list[list[CellSpec]] = [
            ["K", "V"],
            ["A", 6000],
            ["B", 6000],
            ["T", ("=SUM(B2:B3)", "12000")],
        ]
        xb = assemble_xlsx_bytes([("P", rows)])
        req = MyInvoisReconciliationRequest(
            contract_raw_text="Total Contract Value: RM 15,000.00.",
            schedule_xlsx_base64=base64.b64encode(xb).decode(),
            invoices_raw=[_ubl("I1", "12000.00", cls="022")],
        )
        rep = reconcile_myinvois_artifacts(req)
        ok = any(d.code == "CONSIDERATION_DRIFT" for d in rep.discrepancies)
        return ok, "MYI|DRIFT"
    cfg: dict[str, tuple[list[str], str | None, bool, bool]] = {
        "over_10k": (
            [_ubl("I1", "12000.00")],
            "CONSOLIDATED_OVER_10K_PROHIBITED",
            False,
            False,
        ),
        "exact_10k": ([_ubl("I1", "10000.00")], None, False, False),
        "pre2026_10k": ([_ubl("I1", "15000.00")], None, False, False),
        # The RM10,000 limit is per sale, so two smaller sales are fine.
        "split_inv": (
            [_ubl("I1", "6000.00"), _ubl("I2", "6000.00")],
            None,
            False,
            False,
        ),
        "foreign_sb": (
            [_ubl("I1", "500.00", cls="022", cc="SGP")],
            "MISSING_SELF_BILLED_FOREIGN_VENDOR",
            False,
            False,
        ),
        "gig_sb": (
            [_ubl("I1", "500.00", cls="022", gig=True)],
            "MISSING_SELF_BILLED_GIG_COMMISSION",
            False,
            False,
        ),
        "uin_72h": (
            [
                _ubl(
                    "I1",
                    "500.00",
                    cls="022",
                    vt="2026-09-01T09:00:00+08:00",
                    ct="2026-09-05T10:00:00+08:00",
                )
            ],
            "UIN_72H_WINDOW_EXPIRED",
            False,
            False,
        ),
        "related_3m": (
            [_ubl("I1", "500.00", cls="022")],
            "RELATED_COMPANY_EXEMPTION_CARVEOUT",
            True,
            True,
        ),
    }
    invs, want, use_t, rel = cfg[sub]
    req = MyInvoisReconciliationRequest(
        as_of_date=case.reference_date,
        invoices_raw=invs,
        annual_turnover_myr=Decimal(2000000) if use_t else None,
        is_related_company=rel,
    )
    codes = {d.code for d in reconcile_myinvois_artifacts(req).discrepancies}
    ok = (want in codes) if want else (not codes)
    return ok, f"MYI|{sub}|{ok}"
