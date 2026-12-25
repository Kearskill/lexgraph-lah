"""XXE-safe UBL 2.1 JSON/XML parser for LHDN MyInvois SDK v1.1 payloads."""

from __future__ import annotations

import json
from decimal import Decimal
from typing import Any

from lexgraph_lah.exposure.fx import DEFAULT_FX_RATES_TO_MYR, quantize_myr
from lexgraph_lah.middleware.pii_scrubber import ReversiblePIIVault
from lexgraph_lah.myinvois.models import MyInvoisLineItem, MyInvoisUBLDocument
from lexgraph_lah.myinvois.ubl_helpers import (
    SELF_BILLED_CODES,
    dec,
    group,
    issue_date,
    mask_tin,
    parse_dt,
    unwrap_ubl,
)
from lexgraph_lah.myinvois.ubl_xml import parse_xml_ubl

_MAX_UBL_BYTES = 5 * 1024 * 1024
_ZERO = Decimal("0.00")


def _parse_json_line(idx: int, ln: dict[str, Any], cur: str) -> MyInvoisLineItem:
    cls_c = str(
        unwrap_ubl(ln.get("classification_code") or ln.get("ItemClassificationCode"))
        or "022"
    )
    qty = dec(unwrap_ubl(ln.get("InvoicedQuantity") or ln.get("quantity")), "1.00")
    ext = quantize_myr(
        dec(
            unwrap_ubl(ln.get("LineExtensionAmount") or ln.get("line_extension_amount"))
        )
    )
    raw_tx = ln.get("tax_amount")
    if raw_tx is None and isinstance(ln.get("TaxTotal"), list) and ln["TaxTotal"]:
        raw_tx = group(ln["TaxTotal"], "TaxTotal").get("TaxAmount")
    tx = quantize_myr(dec(unwrap_ubl(raw_tx)))
    up = quantize_myr(
        dec(unwrap_ubl(ln.get("unit_price")), str(ext / qty if qty else ext))
    )
    return MyInvoisLineItem(
        line_id=str(unwrap_ubl(ln.get("ID") or ln.get("line_id")) or idx),
        classification_code=cls_c,
        description=str(ln.get("description") or ""),
        quantity=qty,
        unit_price=up,
        tax_amount=tx,
        line_extension_amount=ext,
        currency_code=cur,
    )


def _parse_json_ubl(
    data: dict[str, Any], vault: ReversiblePIIVault
) -> MyInvoisUBLDocument:
    root = group(unwrap_ubl(data.get("Invoice")) or data, "Invoice")
    inv_id = str(unwrap_ubl(root.get("ID") or root.get("invoice_id")) or "INV-UNKNOWN")
    tcode = str(
        unwrap_ubl(root.get("InvoiceTypeCode") or root.get("invoice_type_code")) or "01"
    )
    issued = issue_date(
        str(unwrap_ubl(root.get("IssueDate") or root.get("issue_date")) or ""), inv_id
    )
    cur = str(
        unwrap_ubl(root.get("DocumentCurrencyCode") or root.get("currency_code"))
        or "MYR"
    ).upper()
    fx = dec(
        root.get("fx_rate_to_myr"), str(DEFAULT_FX_RATES_TO_MYR.get(cur, Decimal(1)))
    )
    sup_r = root.get("supplier_tin") or unwrap_ubl(root.get("AccountingSupplierParty"))
    buy_r = root.get("buyer_tin") or unwrap_ubl(root.get("AccountingCustomerParty"))
    sup_m, r1 = mask_tin(sup_r if isinstance(sup_r, str) else "", vault)
    buy_m, r2 = mask_tin(buy_r if isinstance(buy_r, str) else "", vault)
    sup_cc = str(root.get("supplier_country") or "MYS").upper()
    raw_lines = root.get("InvoiceLine") or root.get("line_items") or []
    items = [
        _parse_json_line(i, group(ln, "an invoice line"), cur)
        for i, ln in enumerate(
            raw_lines if isinstance(raw_lines, list) else [raw_lines], 1
        )
    ]
    lmt = group(
        unwrap_ubl(root.get("LegalMonetaryTotal")) or root, "LegalMonetaryTotal"
    )
    txb = group(unwrap_ubl(root.get("TaxTotal")) or root, "TaxTotal")
    ext_s = str(sum((i.line_extension_amount for i in items), _ZERO))
    tax_s = str(sum((i.tax_amount for i in items), _ZERO))
    t_excl = quantize_myr(
        dec(
            unwrap_ubl(
                lmt.get("TaxExclusiveAmount") or root.get("tax_exclusive_amount")
            ),
            ext_s,
        )
    )
    t_tot = quantize_myr(
        dec(unwrap_ubl(txb.get("TaxAmount") or root.get("tax_total_amount")), tax_s)
    )
    pay = quantize_myr(
        dec(
            unwrap_ubl(lmt.get("PayableAmount") or root.get("payable_amount")),
            str(t_excl + t_tot),
        )
    )
    return MyInvoisUBLDocument(
        invoice_id=inv_id,
        invoice_type_code=tcode,
        issue_date=issued,
        issue_time_myt=parse_dt(root.get("issue_time_myt") or root.get("IssueTime")),
        validation_timestamp_myt=parse_dt(root.get("validation_timestamp_myt")),
        cancellation_timestamp_myt=parse_dt(root.get("cancellation_timestamp_myt")),
        currency_code=cur,
        fx_rate_to_myr=fx,
        supplier_tin_masked=sup_m,
        buyer_tin_masked=buy_m,
        supplier_country=sup_cc,
        is_foreign_supplier=bool(root.get("is_foreign_supplier") or sup_cc != "MYS"),
        is_self_billed=bool(root.get("is_self_billed") or tcode in SELF_BILLED_CODES),
        is_gig_or_commission=bool(root.get("is_gig_or_commission")),
        line_items=items,
        tax_exclusive_amount=t_excl,
        tax_total_amount=t_tot,
        payable_amount=pay,
        payable_myr=quantize_myr(pay * fx),
        pii_redaction_count=r1 + r2,
    )


def _read_json(text: str) -> dict[str, Any]:
    try:
        data: dict[str, Any] = json.loads(text)
        json.dumps(data, ensure_ascii=False).encode()  # half characters cannot be sent
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"The e-invoice is not valid JSON: {exc}") from exc
    return data


def parse_myinvois_ubl(
    raw: str | bytes, *, vault: ReversiblePIIVault | None = None
) -> MyInvoisUBLDocument:
    """Parses LHDN MyInvois UBL 2.1 JSON or XML safely with exact Decimal & PII masking."""
    text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    if len(text.encode("utf-8")) > _MAX_UBL_BYTES:
        raise ValueError("MyInvois UBL payload exceeds 5 MB safety limit.")
    stripped, eff_vault = text.strip(), vault or ReversiblePIIVault()
    if stripped.startswith("{"):
        return _parse_json_ubl(_read_json(stripped), eff_vault)
    if stripped.startswith("<"):
        return parse_xml_ubl(stripped, eff_vault)
    raise ValueError("Unsupported MyInvois UBL format; expected JSON object or XML.")
