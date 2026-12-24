"""Phrases that the editor flags by themselves, and the outline of a contract."""

from __future__ import annotations

import re
from typing import Any

from lexgraph_lah.ingestion.clause_split import split_clauses
from lexgraph_lah.lsp.protocol import char_span_to_lsp_range

_DEF_TERM_RE = re.compile(
    r'["\u201c]([A-Za-z][A-Za-z0-9\s\-]{1,40})["\u201d]\s+(?:means|shall\s+mean|bermaksud)',
    re.IGNORECASE,
)
_SCHEDULE_RE = re.compile(r"(?:Schedule|Jadual)\b", re.IGNORECASE)
_SAYS_NOT = (
    r"\b(?:not|never|nor|no|without|prohibit\w*|tidak|bukan|tanpa|dilarang|melarang)\b"
)
_ABOVE_10K = (
    r"(?:[1-9]\d{0,2}(?:,\d{3}){2,}|[1-9]\d{2},\d{3}|[1-9]\d{5,}|[2-9]\d,?\d{3}|1[1-9],?\d{3}"
    r"|10,?[1-9]\d{2}|10,?0[1-9]\d|10,?00[1-9]|10,?000\.\d*[1-9]\d*)(?:\.\d+)?"
)
# code, severity, regime, provisions, phrase, what else its line must say, what makes it
# harmless, message, compliant wording
_LSP_ROWS = (
    (
        "LEX-ACT53-10K",
        1,
        "ACT_53",
        ["ACT-53-MYINVOIS-10K-V1"],
        rf"\b(?:consolidated|disatukan)\b[^.\n]{{0,90}}\bRM\s*{_ABOVE_10K}\b",
        "",
        r"\b(?:not\s+consolidated|individual\s+myinvois|tidak\s+disatukan)\b",
        "Active Act 53 s. 82C breach: consolidated e-invoice exceeds RM 10,000.",
        "Supplier shall issue individual validated LHDN MyInvois e-Invoices (not consolidated) for each transaction above RM 10,000 under Act 53 s. 82C. | BM: Pembekal hendaklah mengeluarkan e-Invois individu MyInvois bagi setiap transaksi melebihi RM 10,000 menurut s. 82C Akta 53.",
    ),
    (
        "LEX-ACT378-EMP3K",
        1,
        "ACT_378",
        ["ACT-378-EMP-EXEMPT-V2", "ACT-378-SDSAS-2026-V1"],
        r"\bRM\s*300\b(?![,.]?\d)[^.\n]{0,50}\b(?:exempt|salary|employment|gaji)|(?:stamp\s+duty|duti\s+setem)[^.\n]{0,60}\b(?:45|60|90)\s*(?:days|hari)",
        r"\b(?:stamp\w*|(?:di)?setem\w*)\b",
        "",
        "Active Act 378 breach: superseded RM 300 threshold or >30d SDSAS deadline.",
        "Employment contracts up to RM 3,000/month are exempt and instruments shall be stamped via LHDN SDSAS within 30 days under Stamp Act 1949 [Act 378]. | BM: Kontrak penggajian sehingga RM 3,000/bulan dikecualikan dan instrumen disetemkan melalui SDSAS dalam tempoh 30 hari.",
    ),
    (
        "LEX-ACT873-R78",
        1,
        "ACT_873",
        ["ACT-873-SEC-35-V1"],
        r"\b(?:rule[\s-]?of[\s-]?78|peraturan[\s-]?78|sum[\s-]?of[\s-]?digits)\b",
        "",
        _SAYS_NOT,
        "Active Act 873 s. 35 breach: Rule-of-78 / flat-rate credit interest prohibited.",
        "Credit interest shall strictly apply the actuarial reducing-balance method under Consumer Credit Act 2025 [Act 873] s. 35. | BM: Faedah kredit hendaklah menggunakan kaedah baki berkurangan aktuari menurut Seksyen 35 Akta 873.",
    ),
    (
        "LEX-ACT882-ADVISORY",
        3,
        "ACT_882",
        ["ACT-882-SEC-45-V1"],
        r"(?:\bact\s*882\b|\bprocurement\s+appeal\s+tribunal\b|\bgovernment\s+procurement\b)[^.\n]{0,80}\b(?:oust|waiv|exclude|without\s+consent|rent[\s-]?seeking)\b",
        "",
        "",
        "PRE_COMMENCEMENT_ADVISORY (Act 882): Pending commencement procurement clause.",
        "Public-sector procurement subcontracting requires prior authority consent and preserves Procurement Appeal Tribunal jurisdiction (Act 882 readiness). | BM: Subkontrak perolehan awam mengekalkan bidang kuasa Tribunal Rayuan Perolehan (kesediaan Akta 882).",
    ),
    (
        "LEX-MOSTI-AIGE",
        4,
        "MOSTI_AIGE",
        ["MOSTI-AIGE-2024-PRINCIPLES-V1"],
        r"\b(?:mosti\s+aige|ai\s+governance\s+and\s+ethics|garis\s+panduan\s+ai)\b",
        "",
        r"\bnon-statutory\s+guideline\b|\bgaris\s+panduan\s+bukan\s+berkanun\b",
        "VOLUNTARY_GUIDELINE (MOSTI AIGE): Non-binding ethical governance alignment hint.",
        "AI governance adheres voluntarily to MOSTI AIGE human-oversight and transparency principles (non-statutory guideline). | BM: Tadbir urus AI mematuhi prinsip ketelusan dan pengawasan manusia AIGE MOSTI secara sukarela (garis panduan bukan berkanun).",
    ),
)


def _rx(pattern: str) -> re.Pattern[str] | None:
    return re.compile(pattern, re.IGNORECASE) if pattern else None


LSP_RULES: tuple[dict[str, Any], ...] = tuple(
    {
        "code": code,
        "severity": severity,
        "regime": regime,
        "statute_ids": statute_ids,
        "pattern": _rx(pattern),
        "needs": _rx(needs),
        "unless": _rx(unless),
        "message": message,
        "replacement": wording,
    }
    for code, severity, regime, statute_ids, pattern, needs, unless, message, wording in _LSP_ROWS
)


def extract_symbols(text: str) -> list[dict[str, Any]]:
    """Lists the clauses, schedules and defined terms of a contract as DocumentSymbols."""
    out: list[dict[str, Any]] = []
    for clause in split_clauses(text):
        heading = text[clause.start : clause.end].split("\n", 1)[0].strip()
        out.append(
            {
                "name": heading[:60],
                "kind": 5 if _SCHEDULE_RE.match(heading) else 12,
                "range": char_span_to_lsp_range(text, clause.start, clause.end),
                "selectionRange": char_span_to_lsp_range(
                    text, clause.start, clause.start + len(heading)
                ),
                "children": [],
            }
        )
    out.extend(
        {
            "name": f'Term "{m.group(1).strip()}"',
            "kind": 14,
            "range": rng,
            "selectionRange": rng,
            "children": [],
        }
        for m in _DEF_TERM_RE.finditer(text)
        for rng in (char_span_to_lsp_range(text, m.start(), m.end()),)
    )
    return out
