"""Zero-token deterministic scanner for Cybercrimes Bill 2026 (PASSED_PENDING_COMMENCEMENT)."""

from __future__ import annotations

import re
from datetime import date
from typing import TYPE_CHECKING

from lexgraph_lah.graph.cybercrimes_statutes import get_cybercrimes_commencement_date
from lexgraph_lah.ingestion.text_canonicalizer import canonicalize_legal_text
from lexgraph_lah.schemas.domain import (
    ClauseAudit,
    ContractASTGraph,
    RiskSeverity,
)

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_NEG_PROHIBIT_RE = re.compile(
    r"\b(?:shall\s+not|must\s+not|prohibit(?:ed)?|forbidden|not\s+permitted|"
    r"tidak\s+boleh|dilarang|tidak\s+dibenarkan)\b",
    re.IGNORECASE,
)
_UNAUTH_ACCESS_RE = re.compile(
    r"\b(?:bypass\s+(?:access\s+controls?|authentication|mfa)|unauthorized\s+(?:computer\s+)?(?:access|interception)|"
    r"covert\s+interception|unlicensed\s+scraping|permit\s+credential[\s-]+less\s+access|"
    r"capaian\s+tanpa\s+(?:kuasa|kebenaran)|pemintasan\s+tidak\s+sah)\b",
    re.IGNORECASE,
)
_EVIDENCE_PURGE_RE = re.compile(
    r"\b(?:purge\s+(?:all\s+)?(?:digital|forensic|audit)\s+logs?\s+immediately|"
    r"delete\s+forensic\s+evidence|refuse\s+(?:service[\s-]+provider\s+)?digital\s+evidence\s+preservation|"
    r"waive\s+evidence\s+preservation|padam\s+bukti\s+digital|musnahkan\s+log\s+serta[\s-]+merta)\b",
    re.IGNORECASE,
)
_MYDIGITAL_DELEGATION_RE = re.compile(
    r"\b(?:mydigital\s*id\b[^.\n]{0,90}\b(?:delegat|shar(?:e|ing|ed)|pool|transfer|escrow|proxy|"
    r"store\s+biometric|shared\s+login|wakil|kongsi|pindah)|"
    r"(?:delegat|shar(?:e|ing|ed)|pool|transfer|shared\s+login|wakil|kongsi)\b[^.\n]{0,90}\bmydigital\s*id)\b",
    re.IGNORECASE,
)


def _not_negated(canon: str, pat: re.Pattern[str]) -> bool:
    for m in pat.finditer(canon):
        win = canon[max(0, m.start() - 45) : min(len(canon), m.end() + 20)]
        if not _NEG_PROHIBIT_RE.search(win):
            return True
    return False


def extract_cybercrimes_metrics(text: str) -> dict[str, float | str | bool]:
    """Extracts Cybercrimes Bill 2026 Cl. 10-12 & 18-19 (MyDigital ID) metrics."""
    canon = canonicalize_legal_text(text)
    metrics: dict[str, float | str | bool] = {}
    if _not_negated(canon, _UNAUTH_ACCESS_RE):
        metrics["cyber_unauth_access_or_interception"] = True
    if _not_negated(canon, _EVIDENCE_PURGE_RE):
        metrics["cyber_evidence_preservation_conflict"] = True
    if _not_negated(canon, _MYDIGITAL_DELEGATION_RE):
        metrics["mydigital_id_delegation_trap"] = True
    return metrics


def _span_list(store: TemporalGraphStore, nids: list[str]) -> list[str]:
    out: list[str] = []
    for nid in nids:
        node = store.nodes.get(nid)
        if node:
            for sp in node.source_spans:
                if sp.span_id not in out:
                    out.append(sp.span_id)
    return out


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
    is_pending = as_of_date < cutover
    prefix = (
        f"[PRE-COMMENCEMENT ADVISORY — Cybercrimes Bill 2026 passed 2026-08-04, "
        f"est. commencement {cutover.isoformat()}; repeals Act 563 via Clause 61] "
        if is_pending
        else ""
    )
    findings: list[ClauseAudit] = []
    fired: set[str] = set()

    for c in ast_graph.clauses:
        m = c.extracted_metrics
        if m.get("mydigital_id_delegation_trap") and "CYBER-MYDID" not in fired:
            v_ids = ["CYBER-2026-CL-18-V1", "CYBER-2026-CL-61-V1"]
            findings.append(
                ClauseAudit(
                    clause_id=c.clause_id,
                    category="Cybercrimes Bill 2026 MyDigital ID Credential Delegation Trap (Cl. 18-19)",
                    exact_quote=c.text,
                    severity=RiskSeverity.MEDIUM
                    if is_pending
                    else RiskSeverity.CRITICAL,
                    rationale=f"{prefix}Shared login, biometric storage, or delegation of MyDigital ID credentials/certificates contravenes Cybercrimes Bill 2026 Clauses 18-19.",
                    recommended_redline="Vendor personnel shall never delegate, pool, share, or store MyDigital ID credentials, biometric tokens, or digital certificates (Cybercrimes Bill 2026 Cl. 18-19 & Cl. 61).",
                    violated_statute_ids=v_ids,
                    source_span_ids=_span_list(store, v_ids),
                    deontic_modality="PRE_COMMENCEMENT_ADVISORY"
                    if is_pending
                    else "PROHIBITION",
                    is_pre_commencement_advisory=is_pending,
                )
            )
            fired.add("CYBER-MYDID")
        if m.get("cyber_unauth_access_or_interception") and "CYBER-UNAUTH" not in fired:
            v_ids = ["CYBER-2026-CL-10-V1", "CYBER-2026-CL-61-V1"]
            findings.append(
                ClauseAudit(
                    clause_id=c.clause_id,
                    category="Cybercrimes Bill 2026 Unauthorized Access & Interception (Cl. 10-12)",
                    exact_quote=c.text,
                    severity=RiskSeverity.MEDIUM
                    if is_pending
                    else RiskSeverity.CRITICAL,
                    rationale=f"{prefix}Clause authorizes access-control bypass or covert interception prohibited under Cybercrimes Bill 2026 Clauses 10-12 (repealing Act 563).",
                    recommended_redline="All system telemetry and access must rely on documented authorization without unauthorized computer access or interception (Cybercrimes Bill 2026 Cl. 10-12).",
                    violated_statute_ids=v_ids,
                    source_span_ids=_span_list(store, v_ids),
                    deontic_modality="PRE_COMMENCEMENT_ADVISORY"
                    if is_pending
                    else "PROHIBITION",
                    is_pre_commencement_advisory=is_pending,
                )
            )
            fired.add("CYBER-UNAUTH")
        if m.get("cyber_evidence_preservation_conflict") and "CYBER-EVID" not in fired:
            v_ids = ["CYBER-2026-CL-10-V1", "CYBER-2026-CL-61-V1"]
            findings.append(
                ClauseAudit(
                    clause_id=c.clause_id,
                    category="Cybercrimes Bill 2026 Digital Evidence Preservation Conflict (Cl. 12)",
                    exact_quote=c.text,
                    severity=RiskSeverity.MEDIUM if is_pending else RiskSeverity.HIGH,
                    rationale=f"{prefix}Immediate purge of forensic logs conflicts with service-provider digital evidence preservation duties under Cybercrimes Bill 2026 Clause 12.",
                    recommended_redline="Service provider shall preserve forensic and security audit logs upon statutory preservation orders under Cybercrimes Bill 2026 Clause 12 & Clause 61.",
                    violated_statute_ids=v_ids,
                    source_span_ids=_span_list(store, v_ids),
                    deontic_modality="PRE_COMMENCEMENT_ADVISORY"
                    if is_pending
                    else "OBLIGATION",
                    is_pre_commencement_advisory=is_pending,
                )
            )
            fired.add("CYBER-EVID")
    return findings
