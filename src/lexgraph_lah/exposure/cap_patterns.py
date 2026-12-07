"""Compiled bilingual EN/BM regex patterns & currency helpers for liability-cap AST."""

from __future__ import annotations

import re
from decimal import Decimal

from lexgraph_lah.exposure.fx import convert_to_myr
from lexgraph_lah.exposure.models import CurrencyCode

CURR_RE = re.compile(
    r"\b(?P<cur>MYR|RM|USD|SGD|EUR|GBP)\s*(?P<num>\d[\d,]*(?:\.\d+)?)"
    r"(?:\s*(?P<scale>million|juta|thousand|ribu|k|m))?\b",
    re.IGNORECASE,
)
PCT_TCV_RE = re.compile(
    r"\b(\d+(?:\.\d+)?)\s*%\s*(?:of\s+)?(?:the\s+)?"
    r"(?:total\s+contract\s+value|tcv|contract\s+value|aggregate\s+fees?|"
    r"daripada\s+nilai\s+(?:keseluruhan\s+)?kontrak|yuran\s+keseluruhan)\b",
    re.IGNORECASE,
)
MONTHS_FEES_RE = re.compile(
    r"\b(?:(\d+)\s+months?(?:\s+of)?(?:\s+preceding|\s+prior)?\s+fees?|"
    r"yuran\s+(\d+)\s+bulan(?:\s+terdahulu)?)\b",
    re.IGNORECASE,
)
PER_INCIDENT_RE = re.compile(
    r"(?:per\s+(?:incident|claim|event|occurrence)|setiap\s+(?:insiden|tuntutan))"
    r"[^.\n;]{0,60}?(?P<cur>MYR|RM|USD|SGD|EUR|GBP)\s*(?P<num>\d[\d,]*(?:\.\d+)?)"
    r"(?:\s*(?P<scale>million|juta|thousand|ribu|k|m))?",
    re.IGNORECASE,
)
PER_INCIDENT_PRE_RE = re.compile(
    r"(?P<cur>MYR|RM|USD|SGD|EUR|GBP)\s*(?P<num>\d[\d,]*(?:\.\d+)?)"
    r"(?:\s*(?P<scale>million|juta|thousand|ribu|k|m))?"
    r"[^.\n;]{0,40}?(?:per\s+(?:incident|claim|event|occurrence)|setiap\s+(?:insiden|tuntutan))",
    re.IGNORECASE,
)
CONSEQ_WAIVER_RE = re.compile(
    r"\b(?:consequential|indirect|incidental|special|loss\s+of\s+profit|"
    r"kerugian\s+turutan|kerugian\s+tidak\s+langsung)\b",
    re.IGNORECASE,
)
FINES_CAPPED_RE = re.compile(
    r"\b(?:including|encompass(?:ing)?|inclusive\s+of|termasuk)\b[^.\n;]{0,80}"
    r"\b(?:statutory\s+fines?|regulatory\s+(?:fines?|penalt(?:y|ies))|"
    r"criminal\s+(?:fines?|penalt(?:y|ies))|denda\s+berkanun|penalti\s+pengawalseliaan)\b"
    r"[^.\n;]{0,90}\b(?:shall\s+not\s+exceed|capped\s+at|limited\s+to|"
    r"tidak\s+(?:boleh\s+)?melebihi|dihadkan\s+kepada)\b",
    re.IGNORECASE,
)
FINES_CAPPED_REV_RE = re.compile(
    r"\b(?:aggregate\s+liability|total\s+liability|liabiliti\s+keseluruhan)\b[^.\n;]{0,90}"
    r"\b(?:shall\s+not\s+exceed|capped\s+at|tidak\s+melebihi)\b[^.\n;]{0,90}"
    r"\b(?:statutory\s+fines?|regulatory\s+(?:fines?|penalt(?:y|ies))|denda\s+berkanun)\b",
    re.IGNORECASE,
)
SUPERCAP_RE = re.compile(
    r"\b(?:super[\s-]?cap|enhanced\s+cap|carve[\s-]?out\s+cap|had\s+tambahan)\b[^.\n;]{0,110}",
    re.IGNORECASE,
)
LAD_SENT_RE = re.compile(
    r"\b(?:liquidated\s+(?:and\s+)?ascertained\s+damages|lad|"
    r"ganti\s+rugi\s+tertentu(?:\s+dan\s+ditetapkan)?)\b[^.\n;]{0,160}",
    re.IGNORECASE,
)
UNCAPPED_RE = re.compile(
    r"\b(?:uncapped|unlimited\s+liability|without\s+cap|"
    r"liabiliti\s+tidak\s+terhad|tiada\s+had\s+liabiliti)\b",
    re.IGNORECASE,
)
CAP_SENT_HINT_RE = re.compile(
    r"\b(?:cap(?:ped)?|limit(?:ed)?\s+to|shall\s+not\s+exceed|maximum\s+liability|"
    r"aggregate\s+liability|tidak\s+(?:boleh\s+)?melebihi|had\s+liabiliti|dihadkan)\b",
    re.IGNORECASE,
)
CARVEOUT_GUARD_RE = re.compile(
    r"\b(?:carve[\s-]?out|exclud(?:e|ed|ing)|nothing\s+(?:in\s+this|shall)\s+limit|"
    r"super[\s-]?cap|dikecualikan|tidak\s+terhad|had\s+tambahan)\b",
    re.IGNORECASE,
)
CARVEOUT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "data_breach",
        re.compile(
            r"\b(?:data\s+breach|pdpa|personal\s+data|pelanggaran\s+data)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "confidentiality",
        re.compile(r"\b(?:confidential(?:ity)?|kerahsiaan)\b", re.IGNORECASE),
    ),
    (
        "ip_infringement",
        re.compile(
            r"\b(?:intellectual\s+property|ip\s+infringement|harta\s+intelek)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "fraud_wilful_misconduct",
        re.compile(
            r"\b(?:fraud|wilful\s+misconduct|gross\s+negligence|penipuan|salah\s+laku)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "regulatory_fines",
        re.compile(
            r"\b(?:regulatory\s+fines?|statutory\s+fines?|denda\s+berkanun)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "banking_secrecy",
        re.compile(
            r"\b(?:banking\s+secrecy|act\s*758|s\.?\s*133|kerahsiaan\s+perbankan)\b",
            re.IGNORECASE,
        ),
    ),
)


def norm_currency(raw: str) -> CurrencyCode:
    u = raw.strip().upper()
    return "MYR" if u == "RM" else u  # type: ignore[return-value]


def parse_scaled_decimal(num_s: str, scale: str | None) -> Decimal:
    val = Decimal(num_s.replace(",", ""))
    sc = (scale or "").strip().lower()
    if sc in {"million", "juta", "m"}:
        val *= Decimal(1000000)
    elif sc in {"thousand", "ribu", "k"}:
        val *= Decimal(1000)
    return val


def match_currency_myr(
    text: str, rates: dict[str, Decimal]
) -> tuple[Decimal, Decimal, CurrencyCode, str] | None:
    m = CURR_RE.search(text)
    if not m:
        return None
    cur = norm_currency(m.group("cur"))
    raw_amt = parse_scaled_decimal(m.group("num"), m.group("scale"))
    return convert_to_myr(raw_amt, cur, rates), raw_amt, cur, m.group(0)
