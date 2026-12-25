"""Pydantic v2 schemas for LHDN MyInvois UBL 2.1 validation & 3-way reconciliation."""

from __future__ import annotations

from datetime import date, datetime
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, Field

from lexgraph_lah.core.clock import today
from lexgraph_lah.schemas.domain import RiskSeverity, TelemetrySummary

DiscrepancyCode = Literal[
    "CONSIDERATION_DRIFT",
    "CURRENCY_FX_MISMATCH",
    "CONSOLIDATED_PROHIBITED_BY_SOW",
    "CONSOLIDATED_OVER_10K_PROHIBITED",
    "ARTIFICIAL_SPLIT_INVOICING",
    "MISSING_SELF_BILLED_FOREIGN_VENDOR",
    "MISSING_SELF_BILLED_GIG_COMMISSION",
    "UIN_72H_WINDOW_EXPIRED",
    "TAX_TOTAL_ARITHMETIC_MISMATCH",
    "RETENTION_SUM_TAX_POINT_ERROR",
    "RELATED_COMPANY_EXEMPTION_CARVEOUT",
]


class MyInvoisLineItem(BaseModel):
    """Single UBL 2.1 invoice line item with exact Decimal monetary fields."""

    line_id: str
    classification_code: str = "022"
    description: str = ""
    quantity: Decimal = Decimal("1.00")
    unit_price: Decimal = Decimal("0.00")
    tax_amount: Decimal = Decimal("0.00")
    line_extension_amount: Decimal = Decimal("0.00")
    currency_code: str = "MYR"


class MyInvoisUBLDocument(BaseModel):
    """Parsed & PII-scrubbed LHDN MyInvois SDK v1.1 UBL 2.1 document."""

    invoice_id: str
    invoice_type_code: str = "01"
    issue_date: date
    issue_time_myt: datetime | None = None
    validation_timestamp_myt: datetime | None = None
    cancellation_timestamp_myt: datetime | None = None
    currency_code: str = "MYR"
    fx_rate_to_myr: Decimal = Decimal("1.0000")
    supplier_tin_masked: str = ""
    buyer_tin_masked: str = ""
    supplier_country: str = "MYS"
    is_foreign_supplier: bool = False
    is_self_billed: bool = False
    is_gig_or_commission: bool = False
    line_items: list[MyInvoisLineItem] = Field(default_factory=list)
    tax_exclusive_amount: Decimal = Decimal("0.00")
    tax_total_amount: Decimal = Decimal("0.00")
    payable_amount: Decimal = Decimal("0.00")
    payable_myr: Decimal = Decimal("0.00")
    pii_redaction_count: int = 0


class CrossArtifactDiscrepancy(BaseModel):
    """Cent-exact discrepancy witness across Contract, XLSX Schedule & UBL 2.1 invoice."""

    discrepancy_id: str
    code: DiscrepancyCode
    severity: RiskSeverity
    invoice_id: str | None = None
    expected_myr: Decimal | None = None
    actual_myr: Decimal | None = None
    delta_myr: Decimal | None = None
    summary_en: str
    summary_bm: str
    statutory_citation: str = "Income Tax Act 1967 [Act 53] s. 82C"
    span_ids: list[str] = Field(default_factory=list)


class MyInvoisReconciliationRequest(BaseModel):
    """3-way cross-artifact MyInvois reconciliation request payload."""

    document_id: str = "MYINVOIS-RECON-001"
    as_of_date: date = Field(default_factory=today)
    contract_raw_text: str = ""
    contract_docx_base64: str | None = None
    schedule_xlsx_base64: str | None = None
    invoices_raw: list[str] = Field(default_factory=list)
    contract_tcv_myr_override: Decimal | None = None
    contract_currency: str = "MYR"
    sow_prohibits_consolidated: bool = False
    annual_turnover_myr: Decimal | None = None
    is_related_company: bool = False
    has_retention_sum: bool = False
    tenant_id: str = "default-tenant"


class MyInvoisReconciliationReport(BaseModel):
    """Deterministic 3-way reconciliation report with Act 53 s. 120(1)(d) fine bounds."""

    document_id: str
    as_of_date: date
    parsed_invoices: list[MyInvoisUBLDocument] = Field(default_factory=list)
    contract_tcv_myr: Decimal | None = None
    schedule_total_myr: Decimal | None = None
    invoiced_total_myr: Decimal = Decimal("0.00")
    discrepancies: list[CrossArtifactDiscrepancy] = Field(default_factory=list)
    is_compliant: bool = True
    non_compliant_invoice_count: int = 0
    act_53_s120_min_fine_myr: Decimal = Decimal("0.00")
    act_53_s120_max_fine_myr: Decimal = Decimal("0.00")
    telemetry: TelemetrySummary
