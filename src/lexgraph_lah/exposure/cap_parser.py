"""Bilingual EN/BM monetary & liability-cap AST extractor using Decimal."""

from __future__ import annotations

import re
from decimal import Decimal

from lexgraph_lah.exposure.cap_patterns import (
    CAP_SENT_HINT_RE,
    CARVEOUT_GUARD_RE,
    CARVEOUT_PATTERNS,
    CONSEQ_WAIVER_RE,
    FINES_CAPPED_RE,
    FINES_CAPPED_REV_RE,
    LAD_SENT_RE,
    MONTHS_FEES_RE,
    PCT_TCV_RE,
    PER_INCIDENT_PRE_RE,
    PER_INCIDENT_RE,
    SUPERCAP_RE,
    UNCAPPED_RE,
    match_currency_myr,
    norm_currency,
    parse_scaled_decimal,
)
from lexgraph_lah.exposure.fx import convert_to_myr, quantize_myr
from lexgraph_lah.exposure.models import CurrencyCode, ParsedLiabilityCap
from lexgraph_lah.ingestion.text_canonicalizer import canonicalize_legal_text


def _extract_clause_ref(text: str) -> str:
    m = re.search(
        r"\b(?:Clause|Section|Klausa|Seksyen)\s+\d+(?:\.\d+)*", text, re.IGNORECASE
    )
    return m.group(0) if m else "Clause 1"


def parse_liability_cap(
    raw_text: str,
    *,
    rates: dict[str, Decimal],
    total_contract_value_myr: Decimal = Decimal("0.00"),
    monthly_fee_myr: Decimal | None = None,
    contract_term_months: int = 12,
) -> ParsedLiabilityCap:
    """Extracts bilingual liability caps, carve-out super-caps, and LAD terms."""
    canon = canonicalize_legal_text(raw_text)
    tcv = max(Decimal("0.00"), total_contract_value_myr)
    monthly = (
        max(Decimal("0.00"), monthly_fee_myr)
        if monthly_fee_myr is not None
        else (
            tcv / Decimal(max(1, contract_term_months))
            if tcv > Decimal(0)
            else Decimal(0)
        )
    )

    cap_kind: str = "none"
    raw_amt: Decimal | None = None
    currency: CurrencyCode = "MYR"
    pct_val: Decimal | None = None
    months_val: int | None = None
    resolved_myr: Decimal | None = None
    quote = ""

    non_lad_sents = [
        s.strip()
        for s in re.split(r"(?<=[.;\n])\s+", canon)
        if not SUPERCAP_RE.search(s) and not LAD_SENT_RE.search(s)
    ]
    cap_sents = [s for s in non_lad_sents if CAP_SENT_HINT_RE.search(s)]
    target_block = cap_sents[0] if cap_sents else " ".join(non_lad_sents)

    if (m_unc := UNCAPPED_RE.search(target_block)) and not cap_sents:
        cap_kind = "uncapped"
        quote = m_unc.group(0)
    elif m_pct := PCT_TCV_RE.search(target_block):
        cap_kind = "pct_of_tcv"
        pct_val = Decimal(m_pct.group(1))
        if tcv > Decimal(0):
            resolved_myr = quantize_myr(tcv * (pct_val / Decimal(100)))
        quote = m_pct.group(0)
    elif m_mo := MONTHS_FEES_RE.search(target_block):
        cap_kind = "months_of_fees"
        months_val = int(m_mo.group(1) or m_mo.group(2))
        if monthly > Decimal(0):
            resolved_myr = quantize_myr(monthly * Decimal(months_val))
        quote = m_mo.group(0)
    elif (cur_hit := match_currency_myr(target_block, rates)) is not None and (
        cap_sents
        or re.search(
            r"\b(?:liability|liabiliti|cap|had|exceed|melebihi)\b", canon, re.IGNORECASE
        )
    ):
        cap_kind = "fixed_amount"
        resolved_myr, raw_amt, currency, quote = cur_hit
    elif m_unc2 := UNCAPPED_RE.search(canon):
        cap_kind = "uncapped"
        quote = m_unc2.group(0)

    per_inc_myr: Decimal | None = None
    if m_inc := (PER_INCIDENT_RE.search(canon) or PER_INCIDENT_PRE_RE.search(canon)):
        inc_raw = parse_scaled_decimal(m_inc.group("num"), m_inc.group("scale"))
        per_inc_myr = convert_to_myr(inc_raw, norm_currency(m_inc.group("cur")), rates)

    fines_capped = bool(
        FINES_CAPPED_RE.search(canon) or FINES_CAPPED_REV_RE.search(canon)
    )
    has_guard = bool(CARVEOUT_GUARD_RE.search(canon))
    carveouts = [
        name
        for name, pat in CARVEOUT_PATTERNS
        if not (name == "regulatory_fines" and fines_capped)
        and has_guard
        and pat.search(canon)
    ]

    supercap_myr: Decimal | None = None
    if m_sc := SUPERCAP_RE.search(canon):
        sc_text = m_sc.group(0)
        if (sc_hit := match_currency_myr(sc_text, rates)) is not None:
            supercap_myr = sc_hit[0]
        elif m_mult := re.search(
            r"\b(\d+(?:\.\d+)?)\s*(?:x|times)\b", sc_text, re.IGNORECASE
        ):
            base = resolved_myr if resolved_myr is not None else tcv
            if base > Decimal(0):
                supercap_myr = quantize_myr(base * Decimal(m_mult.group(1)))

    lad_rate: Decimal | None = None
    lad_period: str = "none"
    lad_cap_myr: Decimal | None = None
    lad_cap_pct: Decimal | None = None
    if m_lad := LAD_SENT_RE.search(canon):
        lt = m_lad.group(0)
        if (lad_hit := match_currency_myr(lt, rates)) is not None:
            lad_rate = lad_hit[0]
            lad_period = (
                "weekly"
                if re.search(r"\b(?:week|weekly|minggu)\b", lt, re.IGNORECASE)
                else "daily"
            )
        if m_lp := re.search(
            r"\b(?:cap(?:ped)?\s+at|maximum|maksimum)\s+(\d+(?:\.\d+)?)\s*%",
            lt,
            re.IGNORECASE,
        ):
            lad_cap_pct = Decimal(m_lp.group(1))
            if tcv > Decimal(0):
                lad_cap_myr = quantize_myr(tcv * (lad_cap_pct / Decimal(100)))

    return ParsedLiabilityCap(
        cap_kind=cap_kind,  # type: ignore[arg-type]
        raw_amount=raw_amt,
        currency=currency,
        percentage=pct_val,
        months=months_val,
        resolved_myr=resolved_myr,
        per_incident_subcap_myr=per_inc_myr,
        consequential_waiver=bool(CONSEQ_WAIVER_RE.search(canon)),
        carveouts=carveouts,
        carveout_supercap_myr=supercap_myr,
        purports_to_cap_statutory_fines=fines_capped,
        lad_rate_myr=lad_rate,
        lad_period=lad_period,  # type: ignore[arg-type]
        lad_cap_myr=lad_cap_myr,
        lad_cap_pct=lad_cap_pct,
        clause_ref=_extract_clause_ref(canon),
        source_quote=quote or canon[:120],
    )
