"""Compiled bilingual EN/BM regex patterns & currency helpers for liability-cap AST."""

from __future__ import annotations

import re
from decimal import Decimal

from lexgraph_lah.exposure.fx import convert_to_myr
from lexgraph_lah.exposure.models import CurrencyCode

_CM = r"(?P<cur>MYR|RM|USD|SGD|EUR|GBP)\s*(?P<num>\d[\d,]*(?:\.\d+)?)(?:\s*(?P<scale>million|juta|thousand|ribu|k|m))?"
_PI = r"(?:per\s+(?:incident|claim|event|occurrence)|setiap\s+(?:insiden|tuntutan))"
_c = lambda p: re.compile(p, re.IGNORECASE)

CURR_RE = _c(rf"\b{_CM}\b")
PCT_TCV_RE = _c(
    r"\b(\d+(?:\.\d+)?)\s*%\s*(?:of\s+)?(?:the\s+)?(?:total\s+contract\s+value|tcv|contract\s+value|aggregate\s+fees?|daripada\s+nilai\s+(?:keseluruhan\s+)?kontrak|yuran\s+keseluruhan)\b"
)
MONTHS_FEES_RE = _c(
    r"\b(?:(\d+)\s+months?(?:\s+of)?(?:\s+preceding|\s+prior)?\s+fees?|yuran\s+(\d+)\s+bulan(?:\s+terdahulu)?)\b"
)
PER_INCIDENT_RE = _c(rf"{_PI}[^.\n;]{{0,60}}?{_CM}")
PER_INCIDENT_PRE_RE = _c(rf"{_CM}[^.\n;]{{0,40}}?{_PI}")
CONSEQ_WAIVER_RE = _c(
    r"\b(?:consequential|indirect|incidental|special|loss\s+of\s+profit|kerugian\s+turutan|kerugian\s+tidak\s+langsung)\b"
)
FINES_CAPPED_RE = _c(
    r"\b(?:including|encompass(?:ing)?|inclusive\s+of|termasuk)\b[^.\n;]{0,80}\b(?:statutory\s+fines?|regulatory\s+(?:fines?|penalt(?:y|ies))|criminal\s+(?:fines?|penalt(?:y|ies))|denda\s+berkanun|penalti\s+pengawalseliaan)\b[^.\n;]{0,90}\b(?:shall\s+not\s+exceed|capped\s+at|limited\s+to|tidak\s+(?:boleh\s+)?melebihi|dihadkan\s+kepada)\b"
)
FINES_CAPPED_REV_RE = _c(
    r"\b(?:aggregate\s+liability|total\s+liability|liabiliti\s+keseluruhan)\b[^.\n;]{0,90}\b(?:shall\s+not\s+exceed|capped\s+at|tidak\s+melebihi)\b[^.\n;]{0,90}\b(?:statutory\s+fines?|regulatory\s+(?:fines?|penalt(?:y|ies))|denda\s+berkanun)\b"
)
SUPERCAP_RE = _c(
    r"\b(?:super[\s-]?cap|enhanced\s+cap|carve[\s-]?out\s+cap|had\s+tambahan)\b[^.\n;]{0,110}"
)
LAD_SENT_RE = _c(
    r"\b(?:liquidated\s+(?:and\s+)?ascertained\s+damages|lad|ganti\s+rugi\s+tertentu(?:\s+dan\s+ditetapkan)?)\b[^.\n;]{0,160}"
)
UNCAPPED_RE = _c(
    r"\b(?:uncapped|unlimited\s+liability|without\s+cap|liabiliti\s+tidak\s+terhad|tiada\s+had\s+liabiliti)\b"
)
CAP_SENT_HINT_RE = _c(
    r"\b(?:cap(?:ped)?|limit(?:ed)?\s+to|shall\s+not\s+exceed|maximum\s+liability|aggregate\s+liability|tidak\s+(?:boleh\s+)?melebihi|had\s+liabiliti|dihadkan)\b"
)
CARVEOUT_GUARD_RE = _c(
    r"\b(?:carve[\s-]?out|exclud(?:e|ed|ing)|nothing\s+(?:in\s+this|shall)\s+limit|super[\s-]?cap|dikecualikan|tidak\s+terhad|had\s+tambahan)\b"
)
CARVEOUT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "data_breach",
        _c(r"\b(?:data\s+breach|pdpa|personal\s+data|pelanggaran\s+data)\b"),
    ),
    ("confidentiality", _c(r"\b(?:confidential(?:ity)?|kerahsiaan)\b")),
    (
        "ip_infringement",
        _c(r"\b(?:intellectual\s+property|ip\s+infringement|harta\s+intelek)\b"),
    ),
    (
        "fraud_wilful_misconduct",
        _c(
            r"\b(?:fraud|wilful\s+misconduct|gross\s+negligence|penipuan|salah\s+laku)\b"
        ),
    ),
    (
        "regulatory_fines",
        _c(r"\b(?:regulatory\s+fines?|statutory\s+fines?|denda\s+berkanun)\b"),
    ),
    (
        "banking_secrecy",
        _c(r"\b(?:banking\s+secrecy|act\s*758|s\.?\s*133|kerahsiaan\s+perbankan)\b"),
    ),
)


def norm_currency(raw: str) -> CurrencyCode:
    u = raw.strip().upper()
    return "MYR" if u == "RM" else u  # type: ignore[return-value]


def parse_scaled_decimal(num_s: str, scale: str | None) -> Decimal:
    v, sc = Decimal(num_s.replace(",", "")), (scale or "").strip().lower()
    return (
        v * Decimal(1000000)
        if sc in {"million", "juta", "m"}
        else (v * Decimal(1000) if sc in {"thousand", "ribu", "k"} else v)
    )


def match_currency_myr(
    text: str, rates: dict[str, Decimal]
) -> tuple[Decimal, Decimal, CurrencyCode, str] | None:
    if not (m := CURR_RE.search(text)):
        return None
    cur, raw = (
        norm_currency(m.group("cur")),
        parse_scaled_decimal(m.group("num"), m.group("scale")),
    )
    return convert_to_myr(raw, cur, rates), raw, cur, m.group(0)
