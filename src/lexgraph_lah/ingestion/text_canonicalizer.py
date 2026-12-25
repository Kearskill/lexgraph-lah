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


_EN_ONES = ["one", "two", "three", "four", "five", "six", "seven", "eight", "nine"]
_EN_TEENS = [
    "ten",
    "eleven",
    "twelve",
    "thirteen",
    "fourteen",
    "fifteen",
    "sixteen",
    "seventeen",
    "eighteen",
    "nineteen",
]
_EN_TENS = [
    "twenty",
    "thirty",
    "forty",
    "fifty",
    "sixty",
    "seventy",
    "eighty",
    "ninety",
]
_BM_ONES = [
    "satu",
    "dua",
    "tiga",
    "empat",
    "lima",
    "enam",
    "tujuh",
    "lapan",
    "sembilan",
]


def _spelled_numbers() -> dict[str, float]:
    """Spells out 1 to 999 in English and Malay, with the usual ways to say hundreds."""
    en = dict(enumerate([*_EN_ONES, *_EN_TEENS], 1))
    bm = {**dict(enumerate(_BM_ONES, 1)), 10: "sepuluh", 11: "sebelas"}
    for unit in range(2, 10):
        bm[10 + unit] = f"{bm[unit]} belas"
    for ten in range(2, 10):
        en[ten * 10], bm[ten * 10] = _EN_TENS[ten - 2], f"{bm[ten]} puluh"
        for unit in range(1, 10):
            en[ten * 10 + unit] = f"{en[ten * 10]} {en[unit]}"
            bm[ten * 10 + unit] = f"{bm[ten * 10]} {bm[unit]}"
    out = {w: float(n) for words in (en, bm) for n, w in words.items()}
    for hundred in range(1, 10):
        heads = [f"{en[hundred]} hundred"]
        heads += ["a hundred", "hundred"] if hundred == 1 else []
        bm_head = "seratus" if hundred == 1 else f"{bm[hundred]} ratus"
        out |= dict.fromkeys([*heads, bm_head], hundred * 100.0)
        for rest in range(1, 100):
            n = hundred * 100.0 + rest
            out |= {f"{h} {en[rest]}": n for h in heads}
            out |= {f"{h} and {en[rest]}": n for h in heads}
            out[f"{bm_head} {bm[rest]}"] = n
    return out


SLA_WORD_NUMBERS: dict[str, float] = _spelled_numbers()


def _spelled_number_pattern() -> str:
    """Matches what `_spelled_numbers` spells, always taking the whole number."""
    gap = r"[-\s]+"
    en1, teen, tens, bm1 = map("|".join, (_EN_ONES, _EN_TEENS, _EN_TENS, _BM_ONES))
    en99 = rf"(?:(?:{tens})(?:{gap}(?:{en1})\b)?|{teen}|{en1})"
    bm99 = (
        rf"(?:(?:{bm1}){gap}(?:puluh(?:{gap}(?:{bm1})\b)?|belas)|sepuluh|sebelas|{bm1})"
    )
    return (
        rf"(?:(?:(?:a|{en1}){gap})?hundred(?:{gap}(?:and{gap})?{en99}\b)?|{en99}"
        rf"|(?:seratus|(?:{bm1}){gap}ratus)(?:{gap}{bm99}\b)?|{bm99})"
    )


SLA_WORD_NUM_REGEX_ALT: str = _spelled_number_pattern()


def parse_word_or_numeric_token(raw: str) -> float | None:
    """Converts a digit or EN/BM number-word token into a float, or None if invalid."""
    norm = re.sub(r"[-\s]+", " ", raw.strip().lower())
    if norm in SLA_WORD_NUMBERS:
        return SLA_WORD_NUMBERS[norm]
    try:
        return float(norm)
    except ValueError:
        return None


_MALAY_WORDS_RE = re.compile(
    r"\b(?:yang|dan|hendaklah|dalam|tempoh|tidak|kepada|bagi|akan|oleh|untuk|daripada|dengan"
    r"|boleh|pihak|atau|ini|itu|adalah|mana-mana|wajib|perlu|tiada|jika|selepas|di|ke"
    r"|klausa|seksyen|perjanjian|syarikat|pelanggan|pembekal|pemproses|pengawal|pengguna|pekerja|peribadi"
    r"|maklumat|insiden|kebocoran|undang-undang|sebarang|setiap|semua|sahaja|serta|seperti|sebagai|telah"
    r"|kami|anda|mereka)\b"
)
_ENGLISH_WORDS_RE = re.compile(
    r"\b(?:the|and|shall|of|to|in|within|not|any|by|for|with|or|is|are|be|if|after|may|must"
    r"|will|no|from|its|this|that)\b"
)


# "ten (10)" and "10 (ten)": the number again, in brackets.
NUMBER_AGAIN = rf"(?:\s*\(\s*(?:\d+(?:\.\d+)?|{SLA_WORD_NUM_REGEX_ALT})\s*\))?"


def is_malay(text: str) -> bool:
    """True when a clause is written in Malay, even if it borrows English terms."""
    low = text.lower()
    return len(_MALAY_WORDS_RE.findall(low)) > len(_ENGLISH_WORDS_RE.findall(low))


def in_language_of(clause_text: str, wording: str) -> str:
    """Picks one language from wording given as "<English> | BM: <Malay>"."""
    english, _, malay = wording.partition(" | BM: ")
    return malay if malay and is_malay(clause_text) else english


__all__ = [
    "NUMBER_AGAIN",
    "SLA_WORD_NUMBERS",
    "SLA_WORD_NUM_REGEX_ALT",
    "canonicalize_legal_text",
    "in_language_of",
    "is_consolidated_einvoice_prohibited",
    "is_malay",
    "parse_word_or_numeric_token",
]
