"""Deterministic LSP diagnostic rule table and DocumentSymbol extractor."""

from __future__ import annotations

import re
from typing import Any

from lexgraph_lah.lsp.protocol import char_span_to_lsp_range

_CLAUSE_HDR_RE = re.compile(
    r"^(?:(?:Clause|Section|Klausa|Seksyen)\s+\d+(?:\.\d+)*|"
    r"Schedule\s+[A-Za-z0-9]+|Jadual\s+[A-Za-z0-9]+)[^\n]*",
    re.MULTILINE | re.IGNORECASE,
)
_DEF_TERM_RE = re.compile(
    r'["\u201c]([A-Za-z][A-Za-z0-9\s\-]{1,40})["\u201d]\s+(?:means|shall\s+mean|bermaksud)',
    re.IGNORECASE,
)

LSP_RULES: tuple[dict[str, Any], ...] = (
    {
        "code": "LEX-PDPA-72H",
        "severity": 1,
        "regime": "ACT_709",
        "statute_ids": ["PDPA-2010-SEC-9-V2"],
        "span_ids": ["SPAN-PDPA-SEC9-V2"],
        "pattern": re.compile(
            r"(?:notify[^.\n]{0,70}\b(?:[89]\d|\d{3,})\s*hours|"
            r"\b(?:7|14|30|60)\s*days?\b[^.\n]{0,60}\b(?:breach|pdpa|data)|"
            r"(?:data\s+processor|pemproses\s+data)[^.\n]{0,70}\b(?:exempt|not\s+bound|excluded|dikecualikan))",
            re.IGNORECASE,
        ),
        "message": "Active PDPA 2010 [Act 709] s. 9/12B breach: >72h notice or processor exclusion.",
        "replacement": (
            "Data Processor complies directly with PDPA 2010 [Act 709] s. 9 and notifies personal data "
            "breaches within 48 hours for timely 72-hour Commissioner filing. | BM: Pemproses Data mematuhi "
            "Seksyen 9 Akta 709 dan memaklumkan pelanggaran data peribadi dalam tempoh 48 jam."
        ),
    },
    {
        "code": "LEX-ACT53-10K",
        "severity": 1,
        "regime": "ACT_53",
        "statute_ids": ["ACT-53-MYINVOIS-10K-V1"],
        "span_ids": ["SPAN-ACT-53-SEC-120-1D-V1"],
        "pattern": re.compile(
            r"(?!.*(?:not\s+consolidated|individual\s+myinvois))\b(?:consolidated|disatukan)\b[^.\n]{0,90}"
            r"\bRM\s*(?:[1-9]\d{0,2}(?:,\d{3}){2,}|[1-9]\d{2},\d{3}|[1-9]\d{5,}|[2-9]\d,?\d{3}|1[1-9],?\d{3}|10,?[1-9]\d{2}|10,?0[1-9]\d|10,?00[1-9]|10,?000\.\d*[1-9]\d*)(?:\.\d+)?\b",
            re.IGNORECASE,
        ),
        "message": "Active Act 53 s. 82C breach: consolidated e-invoice exceeds RM 10,000.",
        "replacement": (
            "Supplier shall issue individual validated LHDN MyInvois e-Invoices (not consolidated) "
            "for each transaction above RM 10,000 under Act 53 s. 82C. | BM: Pembekal hendaklah "
            "mengeluarkan e-Invois individu MyInvois bagi setiap transaksi melebihi RM 10,000 menurut s. 82C Akta 53."
        ),
    },
    {
        "code": "LEX-ACT378-EMP3K",
        "severity": 1,
        "regime": "ACT_378",
        "statute_ids": ["ACT-378-EMP-EXEMPT-V2", "ACT-378-SDSAS-2026-V1"],
        "span_ids": ["SPAN-ACT-378-SDSAS-2026-V1"],
        "pattern": re.compile(
            r"(?:\bRM\s*300\b[^.\n]{0,50}\b(?:exempt|salary|employment|gaji)|"
            r"(?:stamp\s+duty|duti\s+setem)[^.\n]{0,60}\b(?:45|60|90)\s*days)",
            re.IGNORECASE,
        ),
        "message": "Active Act 378 breach: superseded RM 300 threshold or >30d SDSAS deadline.",
        "replacement": (
            "Employment contracts up to RM 3,000/month are exempt and instruments shall be stamped "
            "via LHDN SDSAS within 30 days under Stamp Act 1949 [Act 378]. | BM: Kontrak penggajian "
            "sehingga RM 3,000/bulan dikecualikan dan instrumen disetemkan melalui SDSAS dalam tempoh 30 hari."
        ),
    },
    {
        "code": "LEX-ACT873-R78",
        "severity": 1,
        "regime": "ACT_873",
        "statute_ids": ["ACT-873-SEC-35-V1"],
        "span_ids": ["SPAN-ACT-873-SEC-35-V1"],
        "pattern": re.compile(
            r"\b(?:rule[\s-]?of[\s-]?78|peraturan[\s-]?78|sum[\s-]?of[\s-]?digits)\b",
            re.IGNORECASE,
        ),
        "message": "Active Act 873 s. 35 breach: Rule-of-78 / flat-rate credit interest prohibited.",
        "replacement": (
            "Credit interest shall strictly apply the actuarial reducing-balance method under "
            "Consumer Credit Act 2025 [Act 873] s. 35. | BM: Faedah kredit hendaklah menggunakan "
            "kaedah baki berkurangan aktuari menurut Seksyen 35 Akta 873."
        ),
    },
    {
        "code": "LEX-SLA-CASCADE",
        "severity": 2,
        "regime": "ACT_854",
        "statute_ids": ["ACT-854-SEC-23-V1", "BNM-RMIT-SEC-10-32-V1"],
        "span_ids": ["SPAN-ACT-854-SEC-23-V1"],
        "pattern": re.compile(
            r"(?:sub[\s-]?processor|vendor|sub[\s-]?pemproses)[^.\n]{0,90}\b(?:6|12|24|48)\s*hours?\b[^.\n]{0,50}\b(?:bnm|rmit|nacsa|act\s*854)\b|"
            r"(?:bnm|rmit|nacsa|act\s*854)[^.\n]{0,60}\b(?:6|12|24|48)\s*hours?\b[^.\n]{0,60}\b(?:sub[\s-]?processor|vendor|notice)",
            re.IGNORECASE,
        ),
        "message": "SLA Cascade Breach: vendor notice window leaves insufficient upstream triage buffer.",
        "replacement": (
            "Sub-processor shall notify within 30 minutes (0.5 hours) for BNM RMiT and within 4 hours "
            "for NACSA Act 854 incidents. | BM: Sub-pemproses hendaklah memberi notis dalam tempoh "
            "30 minit (BNM RMiT) dan 4 jam (NACSA Akta 854)."
        ),
    },
    {
        "code": "LEX-ACT882-ADVISORY",
        "severity": 3,
        "regime": "ACT_882",
        "statute_ids": ["ACT-882-SEC-45-V1"],
        "span_ids": ["SPAN-ACT-882-SEC-45-V1"],
        "pattern": re.compile(
            r"(?:\bact\s*882\b|\bprocurement\s+appeal\s+tribunal\b|\bgovernment\s+procurement\b)[^.\n]{0,80}\b(?:oust|waiv|exclude|without\s+consent|rent[\s-]?seeking)\b",
            re.IGNORECASE,
        ),
        "message": "PRE_COMMENCEMENT_ADVISORY (Act 882): Pending commencement procurement clause.",
        "replacement": (
            "Public-sector procurement subcontracting requires prior authority consent and preserves "
            "Procurement Appeal Tribunal jurisdiction (Act 882 readiness). | BM: Subkontrak perolehan "
            "awam mengekalkan bidang kuasa Tribunal Rayuan Perolehan (kesediaan Akta 882)."
        ),
    },
    {
        "code": "LEX-MOSTI-AIGE",
        "severity": 4,
        "regime": "MOSTI_AIGE",
        "statute_ids": ["MOSTI-AIGE-2024-PRINCIPLES-V1"],
        "span_ids": ["SPAN-MOSTI-AIGE-2024-V1"],
        "pattern": re.compile(
            r"(?!.*non-statutory\s+guideline)\b(?:mosti\s+aige|ai\s+governance\s+and\s+ethics|garis\s+panduan\s+ai)\b",
            re.IGNORECASE,
        ),
        "message": "VOLUNTARY_GUIDELINE (MOSTI AIGE): Non-binding ethical governance alignment hint.",
        "replacement": (
            "AI governance adheres voluntarily to MOSTI AIGE human-oversight and transparency "
            "principles (non-statutory guideline). | BM: Tadbir urus AI mematuhi prinsip ketelusan "
            "dan pengawasan manusia AIGE MOSTI secara sukarela (garis panduan bukan berkanun)."
        ),
    },
)


def extract_symbols(text: str) -> list[dict[str, Any]]:
    """Extracts hierarchical LSP DocumentSymbols for clauses, schedules, and defined terms."""
    symbols: list[dict[str, Any]] = []
    for m in _CLAUSE_HDR_RE.finditer(text):
        rng = char_span_to_lsp_range(text, m.start(), m.end())
        is_clause = (
            m.group(0).lower().startswith(("clause", "section", "klausa", "seksyen"))
        )
        symbols.append(
            {
                "name": m.group(0).strip()[:60],
                "kind": 12 if is_clause else 5,
                "range": rng,
                "selectionRange": rng,
                "children": [],
            }
        )
    for m in _DEF_TERM_RE.finditer(text):
        rng = char_span_to_lsp_range(text, m.start(), m.end())
        symbols.append(
            {
                "name": f'Term "{m.group(1).strip()}"',
                "kind": 14,
                "range": rng,
                "selectionRange": rng,
                "children": [],
            }
        )
    return symbols
