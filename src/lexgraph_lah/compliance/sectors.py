"""Which rules a contract is checked against, judging from what it talks about.

Bank Negara Malaysia's policy documents bind financial institutions, and the incident
limits of the Cyber Security Act 2024 bind entities that run critical information
infrastructure. When the caller names no laws, these rules count only in a contract that
mentions the sector.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from lexgraph_lah.graph.deontic_solver import ALL_SUPPORTED_REGIMES, normalize_regimes

_FINANCIAL = (
    r"\b(?:bnm|bank\s+negara|financial\s+institutions?|core[- ]banking"
    r"|licensed\s+(?:(?:islamic|investment|commercial)\s+)?banks?|licensed\s+insurers?"
    r"|takaful\s+operators?|institusi\s+kewangan|pengendali\s+takaful|perbankan\s+teras"
    r"|bank\s+(?:(?:islam|pelaburan|perdagangan)\s+)?berlesen)\b"
)
# Any contract may mention a bank for its guarantees, payments, rates or business days.
_ORDINARY_BANKING_RE = re.compile(
    r"\b(?:guarantees?|bonds?|letters?\s+of\s+credit|(?:business|working|banking)\s+days?"
    r"|open\s+for|interest|(?:lending|base|policy|reference|exchange)\s+rates?"
    r"|foreign\s+(?:exchange|currency)|exchange\s+control|bank\s+accounts?|remit\w*"
    r"|telegraphic\s+transfer|jaminan\s+bank|bon\s+pelaksanaan|surat\s+kredit"
    r"|hari\s+(?:bekerja|perniagaan)|kadar\s+(?:faedah|pertukaran|asas)|akaun\s+bank)\b",
    re.IGNORECASE,
)
_NEARBY = 120  # characters on either side of a mention
# (words that settle it, words that count unless the text only speaks of banking services)
_SECTORS: dict[str, tuple[str, str | None]] = {
    "BNM_RMIT": (
        r"\brmit\b|\brisk\s+management\s+in\s+technology\b|\bpengurusan\s+risiko\s+teknologi\b",
        _FINANCIAL,
    ),
    "ACT_758": (
        (
            r"\b(?:act|akta)\s+758\b|\bfinancial\s+services\s+act\b|\bakta\s+perkhidmatan\s+kewangan\b"
            r"|\bbanking\s+secrecy\b|\bkerahsiaan\s+perbankan\b"
        ),
        _FINANCIAL,
    ),
    "ACT_854": (
        (
            r"\bnacsa\b|\bncii\b|\bcritical\s+(?:national\s+)?information\s+infrastructure\b"
            r"|\binfrastruktur\s+maklumat\s+kritikal\b|\b(?:act|akta)\s+854\b"
            r"|\bcyber\s+security\s+act\b|\bakta\s+keselamatan\s+siber\b"
        ),
        None,
    ),
    "ACT_864": (
        (
            r"\b(?:act|akta)\s+864\b|\bdata\s+sharing\s+act\b|\bakta\s+perkongsian\s+data\b"
            r"|\bpublic[- ]sector\s+(?:\w+\s+)?(?:data|records?|agenc(?:y|ies))\b"
            r"|\b(?:data|rekod|agensi)\s+sektor\s+awam\b"
        ),
        None,
    ),
}
_SECTOR_RES = {
    code: (
        re.compile(sure, re.IGNORECASE),
        re.compile(weak, re.IGNORECASE) if weak else None,
    )
    for code, (sure, weak) in _SECTORS.items()
}


def _mentions(text: str, code: str) -> bool:
    sure, weak = _SECTOR_RES[code]
    if sure.search(text):
        return True
    return weak is not None and any(
        not _ORDINARY_BANKING_RE.search(
            text, max(0, m.start() - _NEARBY), m.end() + _NEARBY
        )
        for m in weak.finditer(text)
    )


def applicable_regimes(text: str, regimes: Iterable[str]) -> list[str]:
    """Drops the rules of a sector that the text does not mention."""
    return [r for r in regimes if r not in _SECTOR_RES or _mentions(text, r)]


def laws_to_check(text: str, named: Iterable[str] | None) -> list[str]:
    """The laws the caller named, or else all that fit what the text talks about."""
    chosen = [r for r in named or () if r.strip()]
    if chosen:
        return normalize_regimes(chosen)
    return applicable_regimes(text, ALL_SUPPORTED_REGIMES)


__all__ = ["applicable_regimes", "laws_to_check"]
