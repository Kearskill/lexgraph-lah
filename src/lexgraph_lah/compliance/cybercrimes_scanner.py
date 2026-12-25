"""Zero-token deterministic scanner for Cybercrimes Bill 2026 (PASSED_PENDING_COMMENCEMENT)."""

from __future__ import annotations

import re
from datetime import date
from typing import TYPE_CHECKING, Literal

from lexgraph_lah.compliance.clause_edits import edits_where
from lexgraph_lah.core import rules as _rl
from lexgraph_lah.graph.cybercrimes_statutes import get_cybercrimes_commencement_date
from lexgraph_lah.ingestion.text_canonicalizer import canonicalize_legal_text
from lexgraph_lah.schemas.domain import ClauseAudit, ContractASTGraph, RiskSeverity

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_NEG_PROHIBIT_RE = re.compile(
    r"\b(?:shall\s+not|must\s+not|prohibit(?:ed)?|forbidden|not\s+permitted|tidak\s+boleh|dilarang|tidak\s+dibenarkan)\b",
    re.IGNORECASE,
)
_METRIC_PATS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "cyber_unauth_access_or_interception",
        re.compile(
            r"\b(?:bypass\s+(?:access\s+controls?|authentication|mfa)|unauthorized\s+(?:computer\s+)?(?:access|interception)|covert\s+interception|unlicensed\s+scraping|permit\s+credential[\s-]+less\s+access|capaian\s+tanpa\s+(?:kuasa|kebenaran)|pemintasan\s+tidak\s+sah)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "cyber_evidence_preservation_conflict",
        re.compile(
            r"\b(?:purge\s+(?:all\s+)?(?:digital|forensic|audit)\s+logs?\s+immediately|delete\s+forensic\s+evidence|refuse\s+(?:service[\s-]+provider\s+)?digital\s+evidence\s+preservation|waive\s+evidence\s+preservation|padam\s+bukti\s+digital|musnahkan\s+log\s+serta[\s-]+merta)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "mydigital_id_delegation_trap",
        re.compile(
            r"\b(?:mydigital\s*id\b[^.\n]{0,90}\b(?:delegat|shar(?:e|ing|ed)|pool|transfer|escrow|proxy|store\s+biometric|shared\s+login|wakil|kongsi|pindah)|(?:delegat|shar(?:e|ing|ed)|pool|transfer|shared\s+login|wakil|kongsi)\b[^.\n]{0,90}\bmydigital\s*id)\b",
            re.IGNORECASE,
        ),
    ),
)
_Mod = Literal["PROHIBITION", "OBLIGATION", "PRE_COMMENCEMENT_ADVISORY"]
_RULES: tuple[tuple[str, str, str, RiskSeverity, _Mod, list[str], str, str], ...] = (
    (
        "mydigital_id_delegation_trap",
        "CYBER-MYDID",
        "Cybercrimes Bill 2026 MyDigital ID Credential Delegation Trap (Cl. 18-19)",
        RiskSeverity.CRITICAL,
        "PROHIBITION",
        ["CYBER-2026-CL-18-V1", "CYBER-2026-CL-61-V1"],
        "Shared login, biometric storage, or delegation of MyDigital ID credentials/certificates contravenes Cybercrimes Bill 2026 Clauses 18-19.",
        "Vendor personnel shall never delegate, pool, share, or store MyDigital ID credentials, biometric tokens, or digital certificates (Cybercrimes Bill 2026 Cl. 18-19 & Cl. 61).",
    ),
    (
        "cyber_unauth_access_or_interception",
        "CYBER-UNAUTH",
        "Cybercrimes Bill 2026 Unauthorized Access & Interception (Cl. 10-12)",
        RiskSeverity.CRITICAL,
        "PROHIBITION",
        ["CYBER-2026-CL-10-V1", "CYBER-2026-CL-61-V1"],
        "Clause authorizes access-control bypass or covert interception prohibited under Cybercrimes Bill 2026 Clauses 10-12 (repealing Act 563).",
        "All system telemetry and access must rely on documented authorization without unauthorized computer access or interception (Cybercrimes Bill 2026 Cl. 10-12).",
    ),
    (
        "cyber_evidence_preservation_conflict",
        "CYBER-EVID",
        "Cybercrimes Bill 2026 Digital Evidence Preservation Conflict (Cl. 12)",
        RiskSeverity.HIGH,
        "OBLIGATION",
        ["CYBER-2026-CL-10-V1", "CYBER-2026-CL-61-V1"],
        "Immediate purge of forensic logs conflicts with service-provider digital evidence preservation duties under Cybercrimes Bill 2026 Clause 12.",
        "Service provider shall preserve forensic and security audit logs upon statutory preservation orders under Cybercrimes Bill 2026 Clause 12 & Clause 61.",
    ),
)


def extract_cybercrimes_metrics(text: str) -> dict[str, float | str | bool]:
    """Extracts Cybercrimes Bill 2026 Cl. 10-12 & 18-19 (MyDigital ID) metrics."""
    canon = canonicalize_legal_text(text)
    return {
        k: True
        for k, pat in _METRIC_PATS
        if any(
            not _NEG_PROHIBIT_RE.search(
                canon[max(0, m.start() - 45) : min(len(canon), m.end() + 20)]
            )
            for m in pat.finditer(canon)
        )
    }


def evaluate_cybercrimes_clauses(
    *,
    ast_graph: ContractASTGraph,
    as_of_date: date,
    regimes: set[str],
    store: TemporalGraphStore,
) -> list[ClauseAudit]:
    """Evaluates clauses against Cybercrimes Bill 2026 honoring commencement cutover."""
    if "CYBERCRIMES_BILL_2026" not in regimes or as_of_date < date(2026, 8, 4):
        return []
    cutover = get_cybercrimes_commencement_date(store)
    pend = as_of_date < cutover
    pfx = (
        f"[PRE-COMMENCEMENT ADVISORY — Cybercrimes Bill 2026 passed 2026-08-04, est. commencement {cutover.isoformat()}; repeals Act 563 via Clause 61] "
        if pend
        else ""
    )
    findings: list[ClauseAudit] = []
    fired: set[str] = set()
    for c in ast_graph.clauses:
        for mk, fid, cat, sev, mod, v_ids, rat, red in _RULES:
            if c.extracted_metrics.get(mk) and fid not in fired:
                fired.add(fid)
                findings.append(
                    ClauseAudit(
                        clause_id=c.clause_id,
                        category=cat,
                        exact_quote=c.text,
                        severity=RiskSeverity.MEDIUM if pend else sev,
                        rationale=f"{pfx}{rat}",
                        recommended_redline=red,
                        edits=edits_where(
                            c.text,
                            lambda s, key=mk: key in extract_cybercrimes_metrics(s),  # type: ignore[misc]
                            red,
                            cat,
                        ),
                        violated_statute_ids=v_ids,
                        source_span_ids=_rl.span_ids_for(store, v_ids),
                        deontic_modality="PRE_COMMENCEMENT_ADVISORY" if pend else mod,
                        is_pre_commencement_advisory=pend,
                    )
                )
    return findings
