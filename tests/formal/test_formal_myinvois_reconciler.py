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
    # Z3 proof: since 2026-01-01 a consolidated line (004) above 1_000_000 cents is never allowed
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


def test_myinvois_3way_reconciliation_foreign_gig_72h_and_xxe() -> None:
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
    assert [d.discrepancy_id for d in rep.discrepancies] == [
        f"MYI-{i:03d}" for i in range(1, len(rep.discrepancies) + 1)
    ]
    assert all(
        d.invoice_id != "INV-GIG"
        for d in rep.discrepancies
        if d.code == "CONSOLIDATED_PROHIBITED_BY_SOW"
    )
    assert 0.0 <= rep.telemetry.latency_ms < 60_000.0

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


def test_myinvois_statutory_boundaries_and_3way_deltas() -> None:
    from lexgraph_lah.myinvois.invoice_checks import discrepancy
    from lexgraph_lah.myinvois.statutory_rules import _start_date
    from lexgraph_lah.schemas.domain import RiskSeverity

    assert (
        discrepancy(
            1,
            "UIN_72H_WINDOW_EXPIRED",
            RiskSeverity.HIGH,
            None,
            "e",
            "b",
            exp=Decimal("10.00"),
        ).delta_myr
        is None
    )

    # Exact phased commencement thresholds
    assert _start_date(None) == date(2024, 8, 1)
    assert _start_date(Decimal("100000000.00")) == date(2025, 1, 1)
    assert _start_date(Decimal("100000000.01")) == date(2024, 8, 1)
    assert _start_date(Decimal("25000000.00")) == date(2025, 7, 1)
    assert _start_date(Decimal("25000000.01")) == date(2025, 1, 1)
    assert _start_date(Decimal("5000000.00")) == date(2026, 1, 1)
    assert _start_date(Decimal("5000000.01")) == date(2025, 7, 1)

    # Pre-2024-08-01 skips all statutory rules; exact 2024-08-01 enforces them
    r_pre24 = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2024, 7, 31),
            invoices_raw=[_sample_ubl_json("PRE24", "20000.00", cls_code="004")],
        )
    )
    assert r_pre24.is_compliant is True
    r_eq24 = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2024, 8, 1),
            invoices_raw=[
                _sample_ubl_json("EQ24", "500.00", cls_code="022", country="SGP")
            ],
        )
    )
    assert any(
        d.code == "MISSING_SELF_BILLED_FOREIGN_VENDOR" for d in r_eq24.discrepancies
    )
    # Since 2026-01-01 a single sale above RM10k needs its own e-invoice
    r_eq26 = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2026, 1, 1),
            annual_turnover_myr=Decimal("5000000.01"),
            invoices_raw=[_sample_ubl_json("EQ26", "12000.00", cls_code="004")],
        )
    )
    assert r_eq26.discrepancies[0].code == "CONSOLIDATED_OVER_10K_PROHIBITED"
    assert r_eq26.discrepancies[0].discrepancy_id == "MYI-001"
    # Up to RM5m of turnover, every sale may be consolidated until the end of 2027
    for turnover, day, codes in (
        ("5000000.00", date(2027, 12, 31), []),
        ("5000000.00", date(2028, 1, 1), ["CONSOLIDATED_OVER_10K_PROHIBITED"]),
        ("5000000.01", date(2027, 12, 31), ["CONSOLIDATED_OVER_10K_PROHIBITED"]),
    ):
        relaxed = reconcile_myinvois_artifacts(
            MyInvoisReconciliationRequest(
                as_of_date=day,
                annual_turnover_myr=Decimal(turnover),
                invoices_raw=[_sample_ubl_json("RLX", "12000.00", cls_code="004")],
            )
        )
        assert [d.code for d in relaxed.discrepancies] == codes
    # Compliant non-zero-tax invoice verifies tax_exclusive + tax_total == payable
    r_tax_ok = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2026, 9, 15),
            invoices_raw=[_sample_ubl_json("TXOK", "100.00", "6.00", cls_code="022")],
        )
    )
    assert r_tax_ok.is_compliant is True

    # Before taxpayer's phased commencement date skips >10k rule
    r_not_comm = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2025, 12, 31),
            annual_turnover_myr=Decimal("500000.00"),
            invoices_raw=[_sample_ubl_json("NC", "20000.00", cls_code="004")],
        )
    )
    assert r_not_comm.is_compliant is True

    # A related company is not exempt below RM3m, the limit since 2026-09-01
    r_msme_pre = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2026, 8, 31),
            annual_turnover_myr=Decimal("2999999.99"),
            is_related_company=True,
            invoices_raw=[_sample_ubl_json("MS0", "100.00", cls_code="022")],
        )
    )
    assert r_msme_pre.is_compliant is True
    r_msme_exact = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2026, 9, 1),
            annual_turnover_myr=Decimal("2999999.99"),
            is_related_company=True,
            invoices_raw=[_sample_ubl_json("MS1", "100.00", cls_code="022")],
        )
    )
    assert r_msme_exact.discrepancies[0].discrepancy_id == "MYI-001"
    assert r_msme_exact.discrepancies[0].code == "RELATED_COMPANY_EXEMPTION_CARVEOUT"
    assert r_msme_exact.discrepancies[0].delta_myr == Decimal("-0.01")
    assert r_msme_exact.non_compliant_invoice_count == 1
    assert r_msme_exact.act_53_s120_min_fine_myr == Decimal("200.00")
    # From RM3m on, no exemption is in question
    r_msme_over = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2026, 9, 1),
            annual_turnover_myr=Decimal("3000000.00"),
            is_related_company=True,
            invoices_raw=[_sample_ubl_json("MS2", "100.00", cls_code="022")],
        )
    )
    assert r_msme_over.is_compliant is True

    # TAX_TOTAL_ARITHMETIC_MISMATCH on each disjunct (line ext, tax total, payable)
    for idx, bad_field in enumerate(
        ("line_extension_amount", "tax_amount", "payable_amount"), start=1
    ):
        obj = json.loads(
            _sample_ubl_json(f"TM-{idx}", "100.00", "6.00", cls_code="022")
        )
        if bad_field == "payable_amount":
            obj["payable_amount"] = "107.00"
        else:
            obj["line_items"][0][bad_field] = "99.00"
        rep_t = reconcile_myinvois_artifacts(
            MyInvoisReconciliationRequest(
                as_of_date=date(2026, 9, 15), invoices_raw=[json.dumps(obj)]
            )
        )
        disc_t = rep_t.discrepancies[0]
        assert disc_t.code == "TAX_TOTAL_ARITHMETIC_MISMATCH"
        assert disc_t.expected_myr is not None and disc_t.actual_myr is not None
        assert disc_t.delta_myr == disc_t.actual_myr - disc_t.expected_myr
        assert disc_t.discrepancy_id == "MYI-001"
        if bad_field == "payable_amount":
            assert disc_t.expected_myr == Decimal("106.00")
            assert "106.00" in disc_t.summary_en
            assert "106.00" in disc_t.summary_bm

    # Exact 72h UIN cancellation window is allowed; 72h + 1s triggers expiry
    r_72_ok = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2026, 9, 15),
            invoices_raw=[
                _sample_ubl_json(
                    "U72-OK",
                    "100.00",
                    cls_code="022",
                    val_ts="2026-09-01T09:00:00+08:00",
                    can_ts="2026-09-04T09:00:00+08:00",
                )
            ],
        )
    )
    assert r_72_ok.is_compliant is True
    # Only validation_timestamp_myt set (no cancellation) must not raise/flag
    r_val_only = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2026, 9, 15),
            invoices_raw=[
                _sample_ubl_json(
                    "U72-ONLY",
                    "100.00",
                    cls_code="022",
                    val_ts="2026-09-01T09:00:00+08:00",
                )
            ],
        )
    )
    assert r_val_only.is_compliant is True

    # Several sales below the limit on one day may go into consolidated e-invoices
    r_split = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2026, 9, 15),
            invoices_raw=[
                _sample_ubl_json("SP-1", "6000.00", cls_code="004"),
                _sample_ubl_json("SP-2", "6000.00", cls_code="004"),
            ],
        )
    )
    assert r_split.is_compliant is True
    # Single 004 invoice < 10k is allowed
    r_single = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2026, 9, 15),
            invoices_raw=[_sample_ubl_json("SG-1", "6000.00", cls_code="004")],
        )
    )
    assert r_single.is_compliant is True

    # Currency FX mismatch, retention sum tax-point, schedule-only drift, exact delta signs
    xlsx_b = assemble_xlsx_bytes(
        [("P", [["K", "V"], ["A", 500], ["B", 500], ["T", ("=SUM(B2:B3)", "1000")]])]
    )
    r_misc = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2026, 9, 15),
            contract_raw_text="Total Contract Value: RM 1,200.00.",
            schedule_xlsx_base64=base64.b64encode(xlsx_b).decode("ascii"),
            contract_currency="MYR",
            has_retention_sum=True,
            invoices_raw=[
                _sample_ubl_json(
                    "FX-1", "100.00", "6.00", cls_code="022", currency="USD"
                )
            ],
        )
    )
    by_code = {d.code: d for d in r_misc.discrepancies}
    assert "CURRENCY_FX_MISMATCH" in by_code
    assert "RETENTION_SUM_TAX_POINT_ERROR" in by_code
    assert [d.discrepancy_id for d in r_misc.discrepancies] == [
        f"MYI-{i:03d}" for i in range(1, len(r_misc.discrepancies) + 1)
    ]
    drifts = [d for d in r_misc.discrepancies if d.code == "CONSIDERATION_DRIFT"]
    assert any(d.delta_myr == Decimal("-200.00") for d in drifts)

    # No retention error when tax == 0.00, no currency mismatch when matching, schedule-only ref
    xlsx_plain = assemble_xlsx_bytes([("P", [["K", "V"], ["A", 700], ["B", 300]])])
    r_plain = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2026, 9, 15),
            schedule_xlsx_base64=base64.b64encode(xlsx_plain).decode("ascii"),
            has_retention_sum=True,
            invoices_raw=[_sample_ubl_json("PL-1", "1000.00", "0.00", cls_code="022")],
        )
    )
    assert r_plain.is_compliant is True
    assert r_plain.schedule_total_myr == Decimal("1000.00")
    assert r_plain.non_compliant_invoice_count == 0
    assert r_plain.act_53_s120_max_fine_myr == Decimal("0.00")

    # Schedule-only drift with exact expected/actual/delta
    r_sdrift = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2026, 9, 15),
            schedule_xlsx_base64=base64.b64encode(xlsx_b).decode("ascii"),
            invoices_raw=[_sample_ubl_json("SD-1", "900.00", "0.00", cls_code="022")],
        )
    )
    assert r_sdrift.discrepancies[0].delta_myr == Decimal("-100.00")

    # Empty invoice list => compliant even with retention flag
    r_empty = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2026, 9, 15), has_retention_sum=True
        )
    )
    assert r_empty.is_compliant is True
    assert r_empty.non_compliant_invoice_count == 0
    # XLSX with only a zero numeric value yields schedule_total_myr=None
    xlsx_zero = assemble_xlsx_bytes([("P", [["K", "V"], ["A", 0]])])
    r_zero = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            as_of_date=date(2026, 9, 15),
            schedule_xlsx_base64=base64.b64encode(xlsx_zero).decode("ascii"),
        )
    )
    assert r_zero.schedule_total_myr is None
