"""Deterministic bilingual EN/BM (Act 388 s. 63) clause & .docx renderer."""

from __future__ import annotations

import base64
from decimal import Decimal

from lexgraph_lah.core.ooxml import (
    W_URI,
    XML_SPACE,
    etree,
    lxml_bytes,
    minimal_docx_parts,
    w_lxml_el,
    w_lxml_sub,
    write_deterministic_zip,
)
from lexgraph_lah.pareto.models import CounterOfferPackage, NegotiationIssueBounds


def render_bilingual_clauses(
    profile: str, terms: NegotiationIssueBounds, supercap_myr: Decimal
) -> tuple[str, str]:
    """Renders deterministic EN + authoritative BM replacement clauses per package."""
    notice_hrs = Decimal(terms.vendor_incident_notice_minutes) / Decimal(60)
    en = (
        f"[{profile}] Liability & Carve-Out: Aggregate liability shall be capped at "
        f"RM {terms.liability_cap_myr:,.2f} with a {terms.supercap_multiplier:.2f}x super-cap "
        f"(RM {supercap_myr:,.2f}) for statutory data breach, cybersecurity, and secrecy indemnities; "
        f"nothing limits unwaivable statutory fines. Incident Notice: Vendor shall notify within "
        f"{terms.vendor_incident_notice_minutes} minutes ({notice_hrs:.2f} hours). "
        f"LAD: {terms.lad_daily_rate_bps} bps/day capped at {terms.lad_cap_pct_tcv:.2f}% of TCV (Act 136 s. 75). "
        f"Audit & Retention: {terms.audit_notice_days} days audit notice; data purged within "
        f"{terms.data_retention_post_termination_days} days post-termination (2-year breach register preserved)."
    )
    bm = (
        f"[{profile} | Act 388 s. 63] Had Liabiliti: Liabiliti agregat dihadkan kepada "
        f"RM {terms.liability_cap_myr:,.2f} dengan had tambahan {terms.supercap_multiplier:.2f}x "
        f"(RM {supercap_myr:,.2f}) bagi pelanggaran data peribadi, keselamatan siber dan kerahsiaan; "
        f"denda berkanun tidak boleh dihadkan. Notis Insiden: Pembekal hendaklah memaklumkan dalam tempoh "
        f"{terms.vendor_incident_notice_minutes} minit ({notice_hrs:.2f} jam). "
        f"LAD: {terms.lad_daily_rate_bps} bps/hari tertakluk kepada siling {terms.lad_cap_pct_tcv:.2f}% TCV (Akta 136 s. 75). "
        f"Audit & Penyimpanan: Notis audit {terms.audit_notice_days} hari; pemadaman data dalam "
        f"{terms.data_retention_post_termination_days} hari selepas penamatan."
    )
    return en, bm


def compile_pareto_docx_b64(
    document_id: str, packages: list[CounterOfferPackage]
) -> str:
    """Compiles a minimal deterministic .docx containing all 3 Pareto counter-offer packages."""
    lines = [f"lexgraph-lah v2.1.0 Pareto Counter-Offer Package — {document_id}"]
    for pkg in packages:
        lines.append(
            f"=== {pkg.profile} (L1 Delta: {pkg.l1_concession_from_counterparty}) ==="
        )
        lines.append(pkg.clause_en)
        lines.append(pkg.clause_bm)
    doc = etree.Element(f"{{{W_URI}}}document", nsmap={"w": W_URI})
    body = w_lxml_sub(doc, "body")
    for line in lines:
        p = w_lxml_sub(body, "p")
        r = w_lxml_sub(p, "r")
        t = w_lxml_el("t")
        t.set(XML_SPACE, "preserve")
        t.text = line
        r.append(t)
    comments = etree.Element(f"{{{W_URI}}}comments", nsmap={"w": W_URI})
    parts = minimal_docx_parts(lxml_bytes(doc), lxml_bytes(comments))
    return base64.b64encode(write_deterministic_zip(parts)).decode("ascii")
