"""3-Way Cross-Artifact Reconciler: Contract (.docx/.txt) <-> XLSX <-> MyInvois UBL 2.1."""

from __future__ import annotations

import base64
import re
import time
from decimal import Decimal

from lexgraph_lah.exposure.fx import quantize_myr
from lexgraph_lah.myinvois.models import (
    CrossArtifactDiscrepancy,
    MyInvoisReconciliationReport,
    MyInvoisReconciliationRequest,
)
from lexgraph_lah.myinvois.statutory_rules import (
    evaluate_myinvois_statutory_rules,
)
from lexgraph_lah.myinvois.ubl_parser import parse_myinvois_ubl
from lexgraph_lah.schemas.domain import RiskSeverity
from lexgraph_lah.spreadsheet import (
    evaluate_workbook_formulas,
    parse_xlsx_workbook,
)
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary

ZERO = Decimal("0.00")
_MIN_FINE_PER_INV = Decimal("200.00")
_MAX_FINE_PER_INV = Decimal("20000.00")
_TCV_RE = re.compile(
    r"(?:total\s+contract\s+value|contract\s+sum|total\s+fees?|jumlah\s+nilai\s+kontrak)[^0-9]{0,20}"
    r"(?:RM|MYR)\s*([0-9][0-9,]*(?:\.\d{1,2})?)",
    re.IGNORECASE,
)


def _extract_contract_text(req: MyInvoisReconciliationRequest) -> str:
    if req.contract_raw_text.strip():
        return req.contract_raw_text
    if req.contract_docx_base64:
        from lexgraph_lah.security.doc_firewall import sanitize_docx_bytes

        _, sec_rep = sanitize_docx_bytes(base64.b64decode(req.contract_docx_base64))
        return sec_rep.sanitized_text
    return ""


def _extract_contract_tcv(text: str) -> Decimal | None:
    if m := _TCV_RE.search(text):
        return quantize_myr(Decimal(m.group(1).replace(",", "")))
    return None


def _extract_xlsx_total(xlsx_b64: str) -> Decimal | None:
    wb = parse_xlsx_workbook(base64.b64decode(xlsx_b64))
    ev = evaluate_workbook_formulas(wb)
    best: Decimal | None = None
    for (sheet_name, coord), val in ev.values.items():
        if not isinstance(val, Decimal):
            continue
        sh = wb.sheets.get(sheet_name)
        if sh is None:
            continue
        cell = sh.cells.get(coord)
        if cell and cell.formula and "SUM" in cell.formula.upper():
            best = max(best, val) if best is not None else val
    if best is None:
        nums = [v for v in ev.values.values() if isinstance(v, Decimal) and v > ZERO]
        best = quantize_myr(sum(nums, ZERO)) if nums else None
    return quantize_myr(best) if best is not None else None


def reconcile_myinvois_artifacts(
    req: MyInvoisReconciliationRequest,
) -> MyInvoisReconciliationReport:
    """Reconciles Contract, XLSX Pricing Schedule & MyInvois UBL 2.1 with exact Decimal."""
    t0 = time.perf_counter()
    c_text = _extract_contract_text(req)
    c_tcv = (
        quantize_myr(req.contract_tcv_myr_override)
        if req.contract_tcv_myr_override is not None
        else _extract_contract_tcv(c_text)
    )
    sched_total = (
        _extract_xlsx_total(req.schedule_xlsx_base64)
        if req.schedule_xlsx_base64
        else None
    )
    invoices = [parse_myinvois_ubl(raw) for raw in req.invoices_raw]
    inv_total = quantize_myr(sum((i.payable_myr for i in invoices), ZERO))

    discs = evaluate_myinvois_statutory_rules(
        invoices,
        as_of_date=req.as_of_date,
        annual_turnover_myr=req.annual_turnover_myr,
        is_related_company=req.is_related_company,
    )

    def _add(
        code: str,
        sev: RiskSeverity,
        en: str,
        bm: str,
        *,
        inv_id: str | None = None,
        exp: Decimal | None = None,
        act: Decimal | None = None,
    ) -> None:
        discs.append(
            CrossArtifactDiscrepancy(
                discrepancy_id=f"MYI-{len(discs) + 1:03d}",
                code=code,  # type: ignore[arg-type]
                severity=sev,
                invoice_id=inv_id,
                expected_myr=exp,
                actual_myr=act,
                delta_myr=quantize_myr(act - exp)
                if (exp is not None and act is not None)
                else None,
                summary_en=en,
                summary_bm=bm,
                statutory_citation="Income Tax Act 1967 [Act 53] s. 82C & s. 120(1)(d)",
                span_ids=["SPAN-ACT-53-SEC-120-1D-V1"],
            )
        )

    if req.sow_prohibits_consolidated:
        for inv in invoices:
            if any(li.classification_code == "004" for li in inv.line_items):
                _add(
                    "CONSOLIDATED_PROHIBITED_BY_SOW",
                    RiskSeverity.HIGH,
                    f"Invoice {inv.invoice_id} uses consolidated code 004 prohibited by SOW.",
                    f"Invois {inv.invoice_id} menggunakan kod disatukan 004 yang dilarang oleh SOW.",
                    inv_id=inv.invoice_id,
                )

    for inv in invoices:
        if inv.currency_code != req.contract_currency.upper():
            _add(
                "CURRENCY_FX_MISMATCH",
                RiskSeverity.MEDIUM,
                f"Invoice {inv.invoice_id} currency {inv.currency_code} differs from contract {req.contract_currency.upper()}.",
                f"Mata wang invois {inv.invoice_id} ({inv.currency_code}) berbeza daripada kontrak ({req.contract_currency.upper()}).",
                inv_id=inv.invoice_id,
            )

    ref_tcv = c_tcv if c_tcv is not None else sched_total
    if ref_tcv is not None and invoices and inv_total != ref_tcv:
        _add(
            "CONSIDERATION_DRIFT",
            RiskSeverity.HIGH,
            f"3-way consideration drift: expected RM {ref_tcv} vs invoiced RM {inv_total}.",
            f"Perbezaan balasan 3-hala: dijangka RM {ref_tcv} lwn diinvois RM {inv_total}.",
            exp=ref_tcv,
            act=inv_total,
        )
    if c_tcv is not None and sched_total is not None and c_tcv != sched_total:
        _add(
            "CONSIDERATION_DRIFT",
            RiskSeverity.HIGH,
            f"Contract vs XLSX schedule drift: contract RM {c_tcv} vs schedule RM {sched_total}.",
            f"Perbezaan kontrak lwn jadual XLSX: kontrak RM {c_tcv} lwn jadual RM {sched_total}.",
            exp=c_tcv,
            act=sched_total,
        )
    if req.has_retention_sum and any(i.tax_total_amount > ZERO for i in invoices):
        _add(
            "RETENTION_SUM_TAX_POINT_ERROR",
            RiskSeverity.MEDIUM,
            "Retention sum with upfront tax; verify Act 53 tax-point deferral.",
            "Jumlah tahanan bersama cukai awal; sahkan penangguhan titik cukai Akta 53.",
        )

    bad_inv_ids = {
        p.strip()
        for d in discs
        if d.invoice_id
        for p in d.invoice_id.split(",")
        if p.strip()
    }
    nc = len(bad_inv_ids) if bad_inv_ids else (1 if discs and invoices else 0)
    tel = compute_telemetry_summary(0, 0, (time.perf_counter() - t0) * 1000.0, 0, True)
    return MyInvoisReconciliationReport(
        document_id=req.document_id,
        as_of_date=req.as_of_date,
        parsed_invoices=invoices,
        contract_tcv_myr=c_tcv,
        schedule_total_myr=sched_total,
        invoiced_total_myr=inv_total,
        discrepancies=discs,
        is_compliant=len(discs) == 0,
        non_compliant_invoice_count=nc,
        act_53_s120_min_fine_myr=quantize_myr(_MIN_FINE_PER_INV * Decimal(nc)),
        act_53_s120_max_fine_myr=quantize_myr(_MAX_FINE_PER_INV * Decimal(nc)),
        telemetry=tel,
    )
