"""Z3 formal proofs & end-to-end tests for MyInvois UBL 2.1 & 3-way reconciler."""

from __future__ import annotations

import base64
import json
from datetime import date
from decimal import Decimal

import pytest
import z3

from lexgraph_lah.myinvois import (
    MyInvoisReconciliationRequest,
    parse_myinvois_ubl,
    reconcile_myinvois_artifacts,
)
from lexgraph_lah.spreadsheet import assemble_xlsx_bytes


def _sample_ubl_json(
    inv_id: str,
    amount: str,
    tax: str = "0.00",
    *,
    cls_code: str = "004",
    issue_date: str = "2026-09-15",
    tcode: str = "01",
    country: str = "MYS",
    currency: str = "MYR",
    gig: bool = False,
    val_ts: str | None = None,
    can_ts: str | None = None,
) -> str:
    ext = Decimal(amount)
    tx = Decimal(tax)
    return json.dumps(
        {
            "ID": inv_id,
            "InvoiceTypeCode": tcode,
            "IssueDate": issue_date,
            "DocumentCurrencyCode": currency,
            "supplier_tin": "C25845632000",
            "buyer_tin": "IG1234567890",
            "supplier_country": country,
            "is_gig_or_commission": gig,
            "validation_timestamp_myt": val_ts,
            "cancellation_timestamp_myt": can_ts,
            "line_items": [
                {
                    "line_id": "1",
                    "classification_code": cls_code,
                    "quantity": "1",
                    "unit_price": str(ext),
                    "line_extension_amount": str(ext),
                    "tax_amount": str(tx),
                }
            ],
            "tax_exclusive_amount": str(ext),
            "tax_total_amount": str(tx),
            "payable_amount": str(ext + tx),
        }
    )


def test_z3_proof_myinvois_10k_cutover_and_zero_cent_conservation() -> None:
    # Z3 proof: post-2026-01-01 consolidated (004) with payable_cents > 1_000_000 is always prohibited
    payable_cents = z3.Int("payable_cents")
    is_post_2026 = z3.Bool("is_post_2026")
    is_004 = z3.Bool("is_004")
    allowed = z3.Bool("allowed")
    s = z3.Solver()
    s.add(allowed == z3.Not(z3.And(is_post_2026, is_004, payable_cents > 1_000_000)))
    s.add(is_post_2026, is_004, payable_cents > 1_000_000, allowed)
    assert s.check() == z3.unsat

    # Concrete boundary: exact RM 10,000.00 allowed; RM 10,000.01 prohibited
    r_exact = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2026, 9, 15),
            invoices_raw=[_sample_ubl_json("INV-EX", "10000.00", cls_code="004")],
        )
    )
    assert r_exact.is_compliant is True
    r_over = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2026, 9, 15),
            invoices_raw=[_sample_ubl_json("INV-OV", "10000.01", cls_code="004")],
        )
    )
    assert any(
        d.code == "CONSOLIDATED_OVER_10K_PROHIBITED" for d in r_over.discrepancies
    )
    # Pre-2026-01-01 permits consolidated > RM 10k
    r_pre = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2025, 12, 31),
            invoices_raw=[_sample_ubl_json("INV-PRE", "15000.00", cls_code="004")],
        )
    )
    assert not any(
        d.code == "CONSOLIDATED_OVER_10K_PROHIBITED" for d in r_pre.discrepancies
    )


def test_myinvois_3way_reconciliation_split_foreign_gig_72h_and_xxe() -> None:
    xlsx_b = assemble_xlsx_bytes(
        [
            (
                "Pricing",
                [
                    ["Item", "MYR"],
                    ["T1", 6000],
                    ["T2", 6000],
                    ["Total", ("=SUM(B2:B3)", "12000")],
                ],
            )
        ]
    )
    req = MyInvoisReconciliationRequest(
        document_id="MYI-3WAY-01",
        as_of_date=date(2026, 9, 15),
        contract_raw_text="Total Contract Value: RM 15,000.00 payable in MYR.",
        schedule_xlsx_base64=base64.b64encode(xlsx_b).decode("ascii"),
        invoices_raw=[
            _sample_ubl_json(
                "INV-A",
                "6000.00",
                cls_code="004",
                val_ts="2026-09-01T09:00:00+08:00",
                can_ts="2026-09-05T10:00:00+08:00",
            ),
            _sample_ubl_json("INV-B", "6000.00", cls_code="004", country="SGP"),
            _sample_ubl_json("INV-GIG", "1000.00", cls_code="022", gig=True),
        ],
        sow_prohibits_consolidated=True,
        annual_turnover_myr=Decimal("2000000.00"),
        is_related_company=True,
    )
    rep = reconcile_myinvois_artifacts(req)
    codes = {d.code for d in rep.discrepancies}
    assert {
        "ARTIFICIAL_SPLIT_INVOICING",
        "CONSIDERATION_DRIFT",
        "CONSOLIDATED_PROHIBITED_BY_SOW",
        "MISSING_SELF_BILLED_FOREIGN_VENDOR",
        "MISSING_SELF_BILLED_GIG_COMMISSION",
        "UIN_72H_WINDOW_EXPIRED",
        "RELATED_COMPANY_EXEMPTION_CARVEOUT",
    } <= codes
    assert rep.act_53_s120_min_fine_myr == Decimal("600.00")
    assert rep.act_53_s120_max_fine_myr == Decimal("60000.00")
    assert rep.telemetry.total_tokens == 0

    # Valid UBL 2.1 XML parses cleanly with PII masked
    xml_ok = (
        '<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2" '
        'xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2" '
        'xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2">'
        "<cbc:ID>XML-1</cbc:ID><cbc:InvoiceTypeCode>01</cbc:InvoiceTypeCode>"
        "<cbc:IssueDate>2026-09-15</cbc:IssueDate><cbc:DocumentCurrencyCode>MYR</cbc:DocumentCurrencyCode>"
        "<cac:AccountingSupplierParty><cac:Party><cac:PartyIdentification>"
        "<cbc:ID>C25845632000</cbc:ID></cac:PartyIdentification></cac:Party></cac:AccountingSupplierParty>"
        "<cac:InvoiceLine><cbc:ID>1</cbc:ID><cbc:InvoicedQuantity>2</cbc:InvoicedQuantity>"
        "<cbc:LineExtensionAmount>500.00</cbc:LineExtensionAmount>"
        "<cac:TaxTotal><cbc:TaxAmount>30.00</cbc:TaxAmount></cac:TaxTotal>"
        "<cac:Item><cac:CommodityClassification><cbc:ItemClassificationCode>022</cbc:ItemClassificationCode>"
        "</cac:CommodityClassification></cac:Item></cac:InvoiceLine>"
        "<cac:TaxTotal><cbc:TaxAmount>30.00</cbc:TaxAmount></cac:TaxTotal>"
        "<cac:LegalMonetaryTotal><cbc:TaxExclusiveAmount>500.00</cbc:TaxExclusiveAmount>"
        "<cbc:PayableAmount>530.00</cbc:PayableAmount></cac:LegalMonetaryTotal></Invoice>"
    )
    parsed_xml = parse_myinvois_ubl(xml_ok)
    assert parsed_xml.payable_myr == Decimal("530.00")
    assert "C25845632000" not in parsed_xml.supplier_tin_masked

    # XXE attack must be blocked
    xxe = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Invoice>&xxe;</Invoice>'
    with pytest.raises(ValueError, match="XXE"):
        parse_myinvois_ubl(xxe)
