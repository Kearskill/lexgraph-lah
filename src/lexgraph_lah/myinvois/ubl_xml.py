"""XXE-safe UBL 2.1 XML parser helper for LHDN MyInvois SDK v1.1 payloads."""

from __future__ import annotations

import re
from decimal import Decimal

from lxml import etree

from lexgraph_lah.exposure.fx import DEFAULT_FX_RATES_TO_MYR, quantize_myr
from lexgraph_lah.middleware.pii_scrubber import ReversiblePIIVault
from lexgraph_lah.myinvois.models import MyInvoisLineItem, MyInvoisUBLDocument
from lexgraph_lah.myinvois.ubl_helpers import (
    SELF_BILLED_CODES,
    dec,
    issue_date,
    mask_tin,
)

_XXE_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_SAFE_XML_PARSER = etree.XMLParser(
    resolve_entities=False, no_network=True, huge_tree=False, load_dtd=False
)
_ZERO = Decimal("0.00")


def _xt(elem: etree._Element, path: str, default: str = "") -> str:
    hit = elem.xpath(path)
    if not isinstance(hit, list) or not hit:
        return default
    node = hit[0]
    raw = node.text if isinstance(node, etree._Element) else str(node)
    return (raw or default).strip()


def parse_xml_ubl(raw: str, vault: ReversiblePIIVault) -> MyInvoisUBLDocument:
    """Parses UBL 2.1 XML safely (XXE/DTD/network disabled) with exact Decimal math."""
    if _XXE_RE.search(raw):
        raise ValueError("XXE / DTD entity declarations are forbidden in UBL XML.")
    try:
        root = etree.fromstring(raw.encode("utf-8"), parser=_SAFE_XML_PARSER)
    except etree.XMLSyntaxError as exc:
        raise ValueError(f"The e-invoice is not valid XML: {exc}") from exc
    inv_id = _xt(root, "./*[local-name()='ID']", "INV-XML")
    tcode = _xt(root, "./*[local-name()='InvoiceTypeCode']", "01")
    cur = _xt(root, "./*[local-name()='DocumentCurrencyCode']", "MYR").upper()
    fx = DEFAULT_FX_RATES_TO_MYR.get(cur, Decimal("1.0000"))
    sp = ".//*[local-name()='AccountingSupplierParty']"
    cp = ".//*[local-name()='AccountingCustomerParty']"
    sup_cc = _xt(root, f"{sp}//*[local-name()='IdentificationCode']", "MYS").upper()
    sup_m, r1 = mask_tin(_xt(root, f"{sp}//*[local-name()='ID']"), vault)
    buy_m, r2 = mask_tin(_xt(root, f"{cp}//*[local-name()='ID']"), vault)
    items: list[MyInvoisLineItem] = []
    line_nodes = root.xpath("./*[local-name()='InvoiceLine']")
    for i, ln in enumerate(line_nodes if isinstance(line_nodes, list) else [], 1):
        if not isinstance(ln, etree._Element):
            continue
        qty = dec(_xt(ln, "./*[local-name()='InvoicedQuantity']", "1"))
        ext = quantize_myr(dec(_xt(ln, "./*[local-name()='LineExtensionAmount']", "0")))
        tx = quantize_myr(
            dec(
                _xt(ln, "./*[local-name()='TaxTotal']/*[local-name()='TaxAmount']", "0")
            )
        )
        up = quantize_myr(
            dec(
                _xt(ln, ".//*[local-name()='PriceAmount']", ""),
                str(ext / qty if qty else ext),
            )
        )
        items.append(
            MyInvoisLineItem(
                line_id=_xt(ln, "./*[local-name()='ID']", str(i)),
                classification_code=_xt(
                    ln, ".//*[local-name()='ItemClassificationCode']", "022"
                ),
                description=_xt(ln, ".//*[local-name()='Description']"),
                quantity=qty,
                unit_price=up,
                tax_amount=tx,
                line_extension_amount=ext,
                currency_code=cur,
            )
        )
    lmt = "./*[local-name()='LegalMonetaryTotal']"
    ext_s = str(sum((i.line_extension_amount for i in items), _ZERO))
    tax_s = str(sum((i.tax_amount for i in items), _ZERO))
    t_excl = quantize_myr(
        dec(_xt(root, f"{lmt}/*[local-name()='TaxExclusiveAmount']", ""), ext_s)
    )
    t_tot = quantize_myr(
        dec(
            _xt(root, "./*[local-name()='TaxTotal']/*[local-name()='TaxAmount']", ""),
            tax_s,
        )
    )
    pay = quantize_myr(
        dec(
            _xt(root, f"{lmt}/*[local-name()='PayableAmount']", ""), str(t_excl + t_tot)
        )
    )
    return MyInvoisUBLDocument(
        invoice_id=inv_id,
        invoice_type_code=tcode,
        issue_date=issue_date(_xt(root, "./*[local-name()='IssueDate']", ""), inv_id),
        currency_code=cur,
        fx_rate_to_myr=fx,
        supplier_tin_masked=sup_m,
        buyer_tin_masked=buy_m,
        supplier_country=sup_cc,
        is_foreign_supplier=sup_cc != "MYS",
        is_self_billed=tcode in SELF_BILLED_CODES,
        line_items=items,
        tax_exclusive_amount=t_excl,
        tax_total_amount=t_tot,
        payable_amount=pay,
        payable_myr=quantize_myr(pay * fx),
        pii_redaction_count=r1 + r2,
    )
