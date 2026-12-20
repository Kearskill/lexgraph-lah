"""Deterministic LSP diagnostic rule table and DocumentSymbol extractor."""

from __future__ import annotations

import re
from typing import Any

from lexgraph_lah.lsp.protocol import char_span_to_lsp_range

_CLAUSE_HDR_RE = re.compile(
    r"^(?:(?:Clause|Section|Klausa|Seksyen)\s+\d+(?:\.\d+)*|Schedule\s+[A-Za-z0-9]+|Jadual\s+[A-Za-z0-9]+)[^\n]*",
    re.MULTILINE | re.IGNORECASE,
)
_DEF_TERM_RE = re.compile(
    r'["\u201c]([A-Za-z][A-Za-z0-9\s\-]{1,40})["\u201d]\s+(?:means|shall\s+mean|bermaksud)',
    re.IGNORECASE,
)
_LSP_ROWS = (
    (
        "LEX-PDPA-72H",
        1,
        "ACT_709",
        ["PDPA-2010-SEC-9-V2"],
        ["SPAN-PDPA-SEC9-V2"],
        r"(?:notify[^.\n]{0,70}\b(?:[89]\d|\d{3,})\s*hours|\b(?:7|14|30|60)\s*days?\b[^.\n]{0,60}\b(?:breach|pdpa|data)|(?:data\s+processor|pemproses\s+data)[^.\n]{0,70}\b(?:exempt|not\s+bound|excluded|dikecualikan))",
        "Active PDPA 2010 [Act 709] s. 9/12B breach: >72h notice or processor exclusion.",
        "Data Processor complies directly with PDPA 2010 [Act 709] s. 9 and notifies personal data breaches within 48 hours for timely 72-hour Commissioner filing. | BM: Pemproses Data mematuhi Seksyen 9 Akta 709 dan memaklumkan pelanggaran data peribadi dalam tempoh 48 jam.",
    ),
    (
        "LEX-ACT53-10K",
        1,
        "ACT_53",
        ["ACT-53-MYINVOIS-10K-V1"],
        ["SPAN-ACT-53-SEC-120-1D-V1"],
        r"(?!.*(?:not\s+consolidated|individual\s+myinvois))\b(?:consolidated|disatukan)\b[^.\n]{0,90}\bRM\s*(?:[1-9]\d{0,2}(?:,\d{3}){2,}|[1-9]\d{2},\d{3}|[1-9]\d{5,}|[2-9]\d,?\d{3}|1[1-9],?\d{3}|10,?[1-9]\d{2}|10,?0[1-9]\d|10,?00[1-9]|10,?000\.\d*[1-9]\d*)(?:\.\d+)?\b",
        "Active Act 53 s. 82C breach: consolidated e-invoice exceeds RM 10,000.",
        "Supplier shall issue individual validated LHDN MyInvois e-Invoices (not consolidated) for each transaction above RM 10,000 under Act 53 s. 82C. | BM: Pembekal hendaklah mengeluarkan e-Invois individu MyInvois bagi setiap transaksi melebihi RM 10,000 menurut s. 82C Akta 53.",
    ),
    (
        "LEX-ACT378-EMP3K",
        1,
        "ACT_378",
        ["ACT-378-EMP-EXEMPT-V2", "ACT-378-SDSAS-2026-V1"],
        ["SPAN-ACT-378-SDSAS-2026-V1"],
        r"(?:\bRM\s*300\b[^.\n]{0,50}\b(?:exempt|salary|employment|gaji)|(?:stamp\s+duty|duti\s+setem)[^.\n]{0,60}\b(?:45|60|90)\s*days)",
        "Active Act 378 breach: superseded RM 300 threshold or >30d SDSAS deadline.",
        "Employment contracts up to RM 3,000/month are exempt and instruments shall be stamped via LHDN SDSAS within 30 days under Stamp Act 1949 [Act 378]. | BM: Kontrak penggajian sehingga RM 3,000/bulan dikecualikan dan instrumen disetemkan melalui SDSAS dalam tempoh 30 hari.",
    ),
    (
        "LEX-ACT873-R78",
        1,
        "ACT_873",
        ["ACT-873-SEC-35-V1"],
        ["SPAN-ACT-873-SEC-35-V1"],
        r"\b(?:rule[\s-]?of[\s-]?78|peraturan[\s-]?78|sum[\s-]?of[\s-]?digits)\b",
        "Active Act 873 s. 35 breach: Rule-of-78 / flat-rate credit interest prohibited.",
        "Credit interest shall strictly apply the actuarial reducing-balance method under Consumer Credit Act 2025 [Act 873] s. 35. | BM: Faedah kredit hendaklah menggunakan kaedah baki berkurangan aktuari menurut Seksyen 35 Akta 873.",
    ),
    (
        "LEX-SLA-CASCADE",
        2,
        "ACT_854",
        ["ACT-854-SEC-23-V1", "BNM-RMIT-SEC-10-32-V1"],
        ["SPAN-ACT-854-SEC-23-V1"],
        r"(?:sub[\s-]?processor|vendor|sub[\s-]?pemproses)[^.\n]{0,90}\b(?:6|12|24|48)\s*hours?\b[^.\n]{0,50}\b(?:bnm|rmit|nacsa|act\s*854)\b|(?:bnm|rmit|nacsa|act\s*854)[^.\n]{0,60}\b(?:6|12|24|48)\s*hours?\b[^.\n]{0,60}\b(?:sub[\s-]?processor|vendor|notice)",
        "SLA Cascade Breach: vendor notice window leaves insufficient upstream triage buffer.",
        "Sub-processor shall notify within 30 minutes (0.5 hours) for BNM RMiT and within 4 hours for NACSA Act 854 incidents. | BM: Sub-pemproses hendaklah memberi notis dalam tempoh 30 minit (BNM RMiT) dan 4 jam (NACSA Akta 854).",
    ),
    (
        "LEX-ACT882-ADVISORY",
        3,
        "ACT_882",
        ["ACT-882-SEC-45-V1"],
        ["SPAN-ACT-882-SEC-45-V1"],
        r"(?:\bact\s*882\b|\bprocurement\s+appeal\s+tribunal\b|\bgovernment\s+procurement\b)[^.\n]{0,80}\b(?:oust|waiv|exclude|without\s+consent|rent[\s-]?seeking)\b",
        "PRE_COMMENCEMENT_ADVISORY (Act 882): Pending commencement procurement clause.",
        "Public-sector procurement subcontracting requires prior authority consent and preserves Procurement Appeal Tribunal jurisdiction (Act 882 readiness). | BM: Subkontrak perolehan awam mengekalkan bidang kuasa Tribunal Rayuan Perolehan (kesediaan Akta 882).",
    ),
    (
        "LEX-MOSTI-AIGE",
        4,
        "MOSTI_AIGE",
        ["MOSTI-AIGE-2024-PRINCIPLES-V1"],
        ["SPAN-MOSTI-AIGE-2024-V1"],
        r"(?!.*non-statutory\s+guideline)\b(?:mosti\s+aige|ai\s+governance\s+and\s+ethics|garis\s+panduan\s+ai)\b",
        "VOLUNTARY_GUIDELINE (MOSTI AIGE): Non-binding ethical governance alignment hint.",
        "AI governance adheres voluntarily to MOSTI AIGE human-oversight and transparency principles (non-statutory guideline). | BM: Tadbir urus AI mematuhi prinsip ketelusan dan pengawasan manusia AIGE MOSTI secara sukarela (garis panduan bukan berkanun).",
    ),
)
LSP_RULES: tuple[dict[str, Any], ...] = tuple(
    {
        "code": c,
        "severity": s,
        "regime": r,
        "statute_ids": st,
        "span_ids": sp,
        "pattern": re.compile(p, re.IGNORECASE),
        "message": m,
        "replacement": rep,
    }
    for c, s, r, st, sp, p, m, rep in _LSP_ROWS
)


def extract_symbols(text: str) -> list[dict[str, Any]]:
    """Extracts hierarchical LSP DocumentSymbols for clauses, schedules, and defined terms."""
    out: list[dict[str, Any]] = [
        {
            "name": m.group(0).strip()[:60],
            "kind": 12
            if m.group(0).lower().startswith(("clause", "section", "klausa", "seksyen"))
            else 5,
            "range": rng,
            "selectionRange": rng,
            "children": [],
        }
        for m in _CLAUSE_HDR_RE.finditer(text)
        for rng in (char_span_to_lsp_range(text, m.start(), m.end()),)
    ]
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
