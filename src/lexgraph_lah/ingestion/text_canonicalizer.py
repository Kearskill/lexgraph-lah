"""
Shared Unicode & Typographic Legal Text Canonicalizer ($0.00 USD / 0 tokens).

Normalizes messy Microsoft Word OOXML typography (NBSP, thin/ideographic spaces,
zero-width/soft-hyphen/bidi invisible formatters, smart quotes, Unicode hyphens/dashes,
and collapsed whitespace) for deterministic matching while callers preserve verbatim
source spans for exact-quote compliance proofs.
"""

from __future__ import annotations

import re

_UNICODE_SPACES_TRANS = str.maketrans(
    {
        "\u00a0": " ",  # NO-BREAK SPACE
        "\u1680": " ",
        "\u2000": " ",
        "\u2001": " ",
        "\u2002": " ",
        "\u2003": " ",
        "\u2004": " ",
        "\u2005": " ",
        "\u2006": " ",
        "\u2007": " ",
        "\u2008": " ",
        "\u2009": " ",
        "\u200a": " ",
        "\u202f": " ",  # NARROW NO-BREAK SPACE
        "\u205f": " ",
        "\u3000": " ",  # IDEOGRAPHIC SPACE
        "\u2018": "'",  # LEFT SINGLE QUOTATION MARK
        "\u2019": "'",  # RIGHT SINGLE QUOTATION MARK
        "\u201a": "'",
        "\u201b": "'",
        "\u201c": '"',  # LEFT DOUBLE QUOTATION MARK
        "\u201d": '"',  # RIGHT DOUBLE QUOTATION MARK
        "\u201e": '"',
        "\u2010": "-",  # HYPHEN
        "\u2011": "-",  # NON-BREAKING HYPHEN
        "\u2012": "-",  # FIGURE DASH
        "\u2013": "-",  # EN DASH
        "\u2014": "-",  # EM DASH
        "\u2015": "-",  # HORIZONTAL BAR
        "\u2212": "-",  # MINUS SIGN
    }
)

_INVISIBLE_FORMATTERS_RE = re.compile(
    r"[\u00AD\u034F\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]"
)

_HORIZ_SPACE_RE = re.compile(r"[ \t\r\f\v]+")

_CONSOLIDATED_EINVOICE_PROHIBITED_RE = re.compile(
    r"(?:\b(?:no|not|never|ban|bans|banned|prohibit(?:ed|s|ing)?|forbid(?:s|den)?|"
    r"strictly\s+prohibited|shall\s+not\s+(?:use|issue|permit|allow)|"
    r"may\s+not\s+(?:use|issue|permit)|cannot\s+(?:use|consolidate)|"
    r"without|instead\s+of|rather\s+than|"
    r"dilarang|tidak\s+dibenarkan|tidak\s+boleh|tiada)\b[^.;\n]{0,45}"
    r"\b(?:consolidated|consolidate|disatukan)\b|"
    r"\b(?:consolidated|consolidate|disatukan)\b[^.;\n]{0,65}"
    r"\b(?:strictly\s+prohibited|is\s+prohibited|are\s+prohibited|"
    r"shall\s+not\s+be\s+(?:used|permitted|allowed)|not\s+permitted|"
    r"not\s+allowed|dilarang|tidak\s+dibenarkan)\b)",
    re.IGNORECASE,
)


def canonicalize_legal_text(text: str) -> str:
    """
    Normalizes OOXML Unicode spaces, invisible formatters, smart quotes, and hyphens
    while keeping line boundaries (`\\n`) intact for clause segmentation and SLA parsing.
    """
    if not text:
        return ""
    cleaned = _INVISIBLE_FORMATTERS_RE.sub("", text)
    cleaned = cleaned.translate(_UNICODE_SPACES_TRANS)
    cleaned = _HORIZ_SPACE_RE.sub(" ", cleaned)
    return cleaned.strip()


def is_consolidated_einvoice_prohibited(text: str) -> bool:
    """
    Returns True when a consolidated e-invoice reference explicitly prohibits or
    negates consolidated billing rather than authorizing it.
    """
    canon = canonicalize_legal_text(text)
    low = canon.lower()
    if not (
        any(
            kw in low
            for kw in (
                "consolidated e-invoice",
                "consolidated einvoice",
                "consolidated invoice",
                "consolidated billing",
                "consolidated monthly",
                "monthly consolidated",
                "e-invois disatukan",
                "bil disatukan",
            )
        )
        or (
            "consolidated" in low
            and any(
                kw in low for kw in ("e-invoice", "einvoice", "e-invois", "invoice")
            )
        )
    ):
        return False

    # Evaluate per sentence so a single prohibiting clause does not leak into an adjacent clause,
    # while multi-part clauses banning consolidated billing do not false-fire.
    segments = [seg.strip() for seg in re.split(r"[.;\n]+", canon) if seg.strip()]
    has_positive = False
    has_prohibition = False
    for seg in segments:
        seg_low = seg.lower()
        if not any(
            kw in seg_low for kw in ("consolidated", "consolidate", "disatukan")
        ):
            continue
        if _CONSOLIDATED_EINVOICE_PROHIBITED_RE.search(seg):
            has_prohibition = True
        else:
            has_positive = True
    return has_prohibition and not has_positive


SLA_WORD_NUMBERS: dict[str, float] = {
    "one hundred and twenty": 120.0,
    "one hundred twenty": 120.0,
    "hundred and twenty": 120.0,
    "seratus dua puluh": 120.0,
    "ninety six": 96.0,
    "sembilan puluh enam": 96.0,
    "ninety": 90.0,
    "sembilan puluh": 90.0,
    "seventy two": 72.0,
    "tujuh puluh dua": 72.0,
    "sixty": 60.0,
    "enam puluh": 60.0,
    "forty eight": 48.0,
    "empat puluh lapan": 48.0,
    "thirty six": 36.0,
    "tiga puluh enam": 36.0,
    "thirty": 30.0,
    "tiga puluh": 30.0,
    "twenty four": 24.0,
    "dua puluh empat": 24.0,
    "twenty": 20.0,
    "dua puluh": 20.0,
    "eighteen": 18.0,
    "lapan belas": 18.0,
    "fifteen": 15.0,
    "lima belas": 15.0,
    "fourteen": 14.0,
    "empat belas": 14.0,
    "twelve": 12.0,
    "dua belas": 12.0,
    "eleven": 11.0,
    "sebelas": 11.0,
    "ten": 10.0,
    "sepuluh": 10.0,
    "nine": 9.0,
    "sembilan": 9.0,
    "eight": 8.0,
    "lapan": 8.0,
    "seven": 7.0,
    "tujuh": 7.0,
    "six": 6.0,
    "enam": 6.0,
    "five": 5.0,
    "lima": 5.0,
    "four": 4.0,
    "empat": 4.0,
    "three": 3.0,
    "tiga": 3.0,
    "two": 2.0,
    "dua": 2.0,
    "one": 1.0,
    "satu": 1.0,
}

# Longest-first regex alternation allowing spaces or hyphens between multi-word number tokens.
SLA_WORD_NUM_REGEX_ALT: str = "|".join(
    re.escape(k).replace(r"\ ", r"[-\s]+")
    for k in sorted(SLA_WORD_NUMBERS.keys(), key=len, reverse=True)
)


def parse_word_or_numeric_token(raw: str) -> float | None:
    """Converts a digit or EN/BM number-word token into a float, or None if invalid."""
    norm = re.sub(r"[-\s]+", " ", raw.strip().lower())
    if norm in SLA_WORD_NUMBERS:
        return SLA_WORD_NUMBERS[norm]
    try:
        return float(norm)
    except ValueError:
        return None


__all__ = [
    "SLA_WORD_NUMBERS",
    "SLA_WORD_NUM_REGEX_ALT",
    "canonicalize_legal_text",
    "is_consolidated_einvoice_prohibited",
    "parse_word_or_numeric_token",
]
