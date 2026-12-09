"""
Deal-Room Minimal Unsatisfiable Conflict Core Solver & 5-Class Coherence Verifier.

Executes zero-token (`$0.00 USD`, `0` LLM tokens) cross-document analysis across
`2..15` Deal-Room instruments, computing minimal unsatisfiable conflict cores
(`ConflictWitness`) across 5 classes:
  1. `PRECEDENCE_INVERSION`
  2. `CROSS_CONTRACT_FLOWDOWN_GAP`
  3. `DEFINED_TERM_DRIFT`
  4. `SPLIT_CONSIDERATION_FISCAL_TRAP`
  5. `TERRITORIAL_JURISDICTION_SPLIT`
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import uuid
from collections.abc import Callable
from datetime import date
from decimal import Decimal
from typing import TYPE_CHECKING, Any

from lexgraph_lah.deal_room.ingestor import ingest_deal_room_packet
from lexgraph_lah.deal_room.models import AnalyzedDealDoc
from lexgraph_lah.deal_room.precedence_dag import (
    PRECEDENCE_TRIGGER_RE,
    PrecedenceDAG,
    build_precedence_dag,
    is_statutory_remediation_addendum,
)
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver, normalize_regimes
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.text_canonicalizer import (
    canonicalize_legal_text,
    is_consolidated_einvoice_prohibited,
)

_NON_BILLING_RM_CTX_RE = re.compile(
    r"\b(?:liability\s+cap|cap\s+on\s+liability|aggregate\s+liability|limit\s+of\s+liability|"
    r"maximum\s+liability|indemnit\w*|fine(?:s)?|penalt(?:y|ies)|denda|kompaun|had\s+liabiliti|"
    r"s\.?\s*120|s\.?\s*82c|act\s*53|act\s*378|exemption\s+threshold|creditor\s+protection|"
    r"p\.u\.\s*\(a\)|section\s+21|service\s+credit)\b",
    re.IGNORECASE,
)

_BILLING_TRANCHE_CTX_RE = re.compile(
    r"\b(?:fee(?:s)?|pric(?:e|ing)|milestone(?:s)?|tranche(?:s)?|retainer|subscription|"
    r"licen[cs]e|consideration|invoic(?:e|ing)|billing|payment(?:s)?|charge(?:s)?|"
    r"remuneration|installment(?:s)?|instalment(?:s)?|yuran|harga|bayaran|invois|"
    r"ansuran|nilai\s+kontrak|cadence|monthly|annual|quarterly)\b",
    re.IGNORECASE,
)

_CONSOL_MYINVOIS_KWS = (
    "consolidated e-invoice",
    "consolidated einvoice",
    "consolidated invoice",
    "consolidated billing",
    "monthly consolidated",
    "consolidated myinvois",
    "e-invois disatukan",
    "split monthly",
)


def _extract_commercial_tranche_amounts(doc: AnalyzedDealDoc) -> list[float]:
    """Extracts commercial billing/milestone RM amounts while excluding caps, fines, and thresholds."""
    canon_lines = [
        raw.strip()
        for raw in canonicalize_legal_text(doc.scrubbed_text).splitlines()
        if raw.strip()
    ]
    if "[TABLE_SCHEDULE]" in canon_lines:
        split_idx = canon_lines.index("[TABLE_SCHEDULE]")
        prose_lines = canon_lines[:split_idx]
        table_lines = canon_lines[split_idx + 1 :]
    else:
        prose_lines = canon_lines
        table_lines = []

    tranche_vals: list[float] = []
    seen_table_cells: set[str] = set()
    for tline in table_lines:
        for cell in tline.split("|"):
            cell_l = cell.strip().lower()
            if cell_l:
                seen_table_cells.add(cell_l)
        if _NON_BILLING_RM_CTX_RE.search(tline):
            continue
        for m in re.finditer(r"rm\s*([0-9][0-9,]*(?:\.\d+)?)", tline, re.IGNORECASE):
            try:
                val = float(m.group(1).replace(",", ""))
            except ValueError:
                continue
            if val > 0.0:
                tranche_vals.append(val)

    for line_s in prose_lines:
        for seg in re.split(r"[.;]+", line_s):
            seg_s = seg.strip()
            if not seg_s or _NON_BILLING_RM_CTX_RE.search(seg_s):
                continue
            if seg_s.lower() in seen_table_cells:
                continue
            if not _BILLING_TRANCHE_CTX_RE.search(seg_s):
                continue
            for m in re.finditer(
                r"rm\s*([0-9][0-9,]*(?:\.\d+)?)", seg_s, re.IGNORECASE
            ):
                try:
                    val = float(m.group(1).replace(",", ""))
                except ValueError:
                    continue
                if val > 0.0:
                    tranche_vals.append(val)

    if tranche_vals:
        return tranche_vals
    if doc.role == "SOW_PRICING":
        return list(doc.table_amounts_myr or doc.all_rm_amounts)
    return []


def _has_active_consolidated_myinvois(
    doc: AnalyzedDealDoc,
    curative_amendments_fn: Callable[[str], list[AnalyzedDealDoc]],
) -> bool:
    doc_low = canonicalize_legal_text(doc.scrubbed_text).lower()
    if not any(kw in doc_low for kw in _CONSOL_MYINVOIS_KWS):
        return False
    if is_consolidated_einvoice_prohibited(doc.scrubbed_text):
        return False
    return not any(
        is_consolidated_einvoice_prohibited(a.scrubbed_text)
        for a in curative_amendments_fn(doc.doc_id)
    )


from lexgraph_lah.middleware.pii_scrubber import EncryptedPIISessionStore
from lexgraph_lah.schemas.domain import (
    DEFAULT_LEGAL_DISCLAIMER,
    ComplianceAttestationManifest,
    ConflictWitness,
    DealRoomCoherenceReport,
    DealRoomConflict,
    DealRoomConflictType,
    DealRoomDocumentInput,
    DealRoomDocumentSummary,
    DealRoomPrecedenceEdge,
    DealRoomVerifyRequest,
    DefinedTermEntry,
    RiskSeverity,
    TerritorialScope,
)
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    compute_manifest_sha256,
    default_attestation_ledger,
)
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary
from lexgraph_lah.telemetry.tracer import (
    ComplianceSpanRecord,
    measure_latency_ms,
    telemetry_registry,
)

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_SEVERITY_RANK: dict[RiskSeverity, int] = {
    RiskSeverity.LOW: 1,
    RiskSeverity.MEDIUM: 2,
    RiskSeverity.HIGH: 3,
    RiskSeverity.CRITICAL: 4,
}

_BIOMETRIC_EXCLUSION_RE = re.compile(
    r"\b(?:personal\s+data|data\s+peribadi)\b.{0,140}\b"
    r"(?:excludes?|excluding|shall\s+not\s+include|tidak\s+termasuk)\b.{0,80}\b"
    r"(?:biometric|biometrik|nric|metadata)\b",
    re.IGNORECASE | re.DOTALL,
)

_NARROWING_EXCLUSION_RE = re.compile(
    r"\b(?:excludes?|excluding|shall\s+not\s+include|tidak\s+termasuk|kecuali)\b",
    re.IGNORECASE,
)

_NEGATED_BYOK_RE = re.compile(
    r"\b(?:without|no|waives?|excludes?|prohibits?|tiada|tanpa)\s+"
    r"(?:\w+\s+){0,4}(?:byok|customer-?managed\s+key|cryptographic\s+key|encryption\s+(?:key|escrow))\b",
    re.IGNORECASE,
)

_NEGATED_AUDIT_RE = re.compile(
    r"\b(?:without|no|waives?|excludes?|prohibits?|menolak|tiada|tanpa)\s+"
    r"(?:\w+\s+){0,4}(?:customer\s+audit|regulator\s+audit|bnm\s+audit|audit\s+access|right\s+of\s+audit)\b",
    re.IGNORECASE,
)


def compute_minimal_unsat_core(
    candidate_doc_ids: list[str],
    is_unsat: Callable[[set[str]], bool],
) -> list[str]:
    """
    Deletion-based Minimal Unsatisfiable Subset (MUS) extractor.

    Preserves deterministic input ordering while shrinking `candidate_doc_ids`
    until removing any single remaining document makes `is_unsat` False.
    """
    ordered = list(dict.fromkeys(candidate_doc_ids))
    if not ordered:
        return []
    core = set(ordered)
    if not is_unsat(core):
        return []
    for did in ordered:
        if len(core) <= 1:
            break
        trial = core - {did}
        if is_unsat(trial):
            core = trial
    return [did for did in ordered if did in core]


def _span_ids_for(store: TemporalGraphStore, node_ids: list[str]) -> list[str]:
    spans: list[str] = []
    for nid in node_ids:
        node = store.nodes.get(nid)
        if node:
            for sp in node.source_spans:
                if sp.span_id not in spans:
                    spans.append(sp.span_id)
    return spans


def _strictest_notice_obligation(
    regimes: list[str],
    envelope_bounds: dict[str, Any],
) -> tuple[float, list[str], str]:
    reg_set = set(regimes)
    if "BNM_RMIT" in reg_set:
        return (
            1.0,
            ["BNM-RMIT-SEC-10-32-V1"],
            "BNM RMiT s. 10.32 (1-hour critical incident notice)",
        )
    if "ACT_854" in reg_set:
        return (
            6.0,
            ["CSA-2024-SEC-23-V1", "PUA-220-2024-REG-4"],
            "Cyber Security Act 2024 [Act 854] P.U. (A) 220/2024 (6-hour NCII floor)",
        )
    bound = envelope_bounds.get("incident_notice_max_hours")
    if bound and isinstance(bound.strictest_value, (int, float)):
        return (
            float(bound.strictest_value),
            [bound.dominating_node_id],
            f"{bound.dominating_citation} ({bound.strictest_value:g}h floor)",
        )
    return (
        72.0,
        ["PDPA-2010-SEC-12B-V1", "PDPD-DBN-2025-02"],
        "PDPA 2010 [Act 709 / Act A1727] s. 12B & PDPD Guideline No. 02/2025 (72h floor)",
    )


def _attach_witness(
    dag: PrecedenceDAG,
    *,
    witness_counter: int,
    conflict_type: DealRoomConflictType,
    violated_invariant: str,
    statutory_node_ids: list[str],
    source_doc_id: str,
    target_doc_id: str,
    source_clause_ref: str,
    target_clause_ref: str,
    mus_doc_ids: list[str],
) -> ConflictWitness:
    steps = dag.find_witness_chain(
        source_doc_id,
        target_doc_id,
        source_clause_ref=source_clause_ref,
        target_clause_ref=target_clause_ref,
    )
    return ConflictWitness(
        witness_id=f"WIT-{witness_counter:03d}",
        conflict_type=conflict_type,
        violated_invariant=violated_invariant,
        statutory_node_ids=list(statutory_node_ids),
        minimal_unsat_core_doc_ids=mus_doc_ids,
        hop_count=max(1, len(steps)),
        steps=steps,
    )


def get_sample_deal_room_packet() -> DealRoomVerifyRequest:
    """Returns the canonical 4-document Malaysian Cloud Deal Packet (`MY-CLOUD-DEAL-2026-04`)."""
    return DealRoomVerifyRequest(
        packet_id="MY-CLOUD-DEAL-2026-04",
        as_of_date=date(2026, 3, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regimes=[
            "ACT_709",
            "ACT_854",
            "BNM_RMIT",
            "ACT_864",
            "ACT_378",
            "ACT_53",
        ],
        documents=[
            DealRoomDocumentInput(
                doc_id="DOC-1-MSA",
                title="Master Cloud Services Agreement (Principal MSA)",
                doc_role="MSA",
                raw_text=(
                    "Clause 1.2 Order of Precedence: In the event of conflict, the terms of this MSA "
                    "shall prevail over and take precedence over the DPA, SLA Schedule, and any Statutory "
                    "Compliance Addendum. Clause 3.1 Definitions: 'Personal Data' excludes biometric facial "
                    "templates processed for fraud analytics. Clause 9.1 Incident Notice: Provider notifies "
                    "Client within 14 days of confirmation. Clause 12.4 Liability Cap: Provider's maximum "
                    "aggregate liability shall not exceed RM 250,000. Clause 18 Governing Law: This MSA is "
                    "governed by the laws of Delaware excluding Malaysian statutory remedies."
                ),
            ),
            DealRoomDocumentInput(
                doc_id="DOC-2-DPA",
                title="Malaysian Data Processing & Regulatory Addendum (DPA)",
                doc_role="DPA",
                raw_text=(
                    "Section 2 Scope & Definitions: 'Personal Data' under PDPA 2010 [Act 709 / Act A1727] "
                    "includes sensitive biometric data processed for BNM financial institution operations and "
                    "public-sector data shared under Act 864 s. 17(1). Section 5 Breach SLA & Audits: "
                    "Provider (DPO Ali Bin Abu, NRIC 900101-14-5678, dpo@cloud-my.example) shall maintain "
                    "Client BYOK cryptographic key ownership, BNM regulator audit rights, Act 709 s. 129 "
                    "CBPDT Guideline No. 03/2025 cross-border adequacy safeguards, and report NCII / RMiT "
                    "incidents strictly within 30 minutes. Territorial Coverage: Peninsular Malaysia."
                ),
            ),
            DealRoomDocumentInput(
                doc_id="DOC-3-SUBPROC",
                title="Downstream Sub-Processor Telemetry Flow-Down Schedule",
                doc_role="SUBPROCESSOR_FLOWDOWN",
                raw_text=(
                    "Clause 4 Incident Reporting: Downstream Sub-Processor shall notify Prime Vendor of any "
                    "security or cyber incident within 72 hours of root-cause confirmation. Clause 6 Offshore "
                    "Telemetry: Telemetry replicates freely to regional nodes without adequacy transfer checks "
                    "and without customer audit access or encryption key escrow. Jurisdiction: Sabah (Cap. 67)."
                ),
            ),
            DealRoomDocumentInput(
                doc_id="DOC-4-SOW",
                title="SOW-01 & Split Commercial Milestone Table (MyInvois / SDSAS)",
                doc_role="SOW_PRICING",
                raw_text=(
                    "Schedule 1 Fee Milestones: Single platform onboarding project billed via split monthly "
                    "consolidated e-invoice tranches under LHDN MyInvois rather than individual invoices "
                    "(Milestone A: RM 6,000; Milestone B: RM 6,500; aggregate single contract consideration "
                    "RM 12,500). Payment Terms: Net 30 days."
                ),
                table_rows=[
                    ["Milestone Item", "Settlement Method", "Amount (MYR)"],
                    [
                        "Tranche A - Core Setup",
                        "Monthly Consolidated e-Invoice",
                        "RM 6,000",
                    ],
                    [
                        "Tranche B - Go-Live Turnkey",
                        "Monthly Consolidated e-Invoice",
                        "RM 6,500",
                    ],
                ],
            ),
        ],
    )


def get_fintech_5doc_deal_room_packet() -> DealRoomVerifyRequest:
    """
    Returns a 5-document Malaysian FinTech/Cloud Deal Packet (`MSA` + `DPA` +
    `SLA_SCHEDULE` + `SUBPROCESSOR_FLOWDOWN` + `SOW_PRICING`) triggering all 5
    coherence conflict classes and multi-hop witness paths.
    """
    return DealRoomVerifyRequest(
        packet_id="MY-FINTECH-CLOUD-2026-05",
        as_of_date=date(2026, 3, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regimes=[
            "ACT_709",
            "ACT_854",
            "BNM_RMIT",
            "ACT_864",
            "ACT_378",
            "ACT_53",
        ],
        documents=[
            DealRoomDocumentInput(
                doc_id="FIN-1-MSA",
                title="Enterprise FinTech Cloud Master Services Agreement (MSA)",
                doc_role="MSA",
                raw_text=(
                    "Clause 1.2 Order of Precedence: In the event of conflict, this MSA shall prevail "
                    "over the DPA, SLA Schedule, and SOW Pricing. Clause 2.1 Definitions: 'Personal Data' "
                    "excludes biometric KYC templates processed for e-KYC analytics. Clause 9.1 Notice: "
                    "Vendor notifies Financial Institution within 14 days of confirmation. Clause 12.2 "
                    "Liability Cap: Maximum aggregate liability RM 250,000. Clause 18 Governing Law: "
                    "Governed by the laws of Delaware excluding Malaysian statutory protections. "
                    "Entity SSM 202001012345 (1358123-K), TIN C25845632000."
                ),
            ),
            DealRoomDocumentInput(
                doc_id="FIN-2-DPA",
                title="Malaysian Banking Data Processing Addendum (DPA)",
                doc_role="DPA",
                raw_text=(
                    "Section 2 Definitions: 'Personal Data' means any personal data under Act 709 / Act A1727 "
                    "including sensitive biometric data processed for BNM-licensed operations and public-sector "
                    "records shared under Act 864 s. 17(1). Section 5 Cross-Border & Keys: Vendor (DPO "
                    "Farah Binti Ahmad, NRIC 910202-14-5678, dpo@fintech-my.example, SSM 202001012345 (1358123-K)) "
                    "shall preserve Client BYOK key ownership, BNM regulator audit rights, and Act 709 s. 129 "
                    "CBPDT Guideline No. 03/2025 transfer adequacy. Jurisdiction: Peninsular Malaysia."
                ),
            ),
            DealRoomDocumentInput(
                doc_id="FIN-3-SLA",
                title="Tier-0 Core Banking SLA Schedule (BNM RMiT & NACSA NCII)",
                doc_role="SLA_SCHEDULE",
                raw_text=(
                    "Schedule 2 Incident SLA: Critical core-banking and NCII cyber incidents shall be "
                    "escalated within 30 minutes to satisfy BNM RMiT s. 10.32 (1 hour) and NACSA "
                    "P.U. (A) 220/2024 (6 hours), with downstream sub-processors bound within 45 minutes."
                ),
            ),
            DealRoomDocumentInput(
                doc_id="FIN-4-SUBPROC",
                title="Downstream Cloud Telemetry Sub-Processor Flow-Down",
                doc_role="SUBPROCESSOR_FLOWDOWN",
                raw_text=(
                    "Clause 4 Telemetry Incident Notice: Downstream Sub-Processor notifies Prime Vendor "
                    "within 72 hours after internal root-cause confirmation. Clause 6 Offshore Sharding: "
                    "Logs replicate freely across regional zones without CBPDT adequacy agreements, without "
                    "customer audit access, and without BYOK encryption escrow. Seat: Sabah (Cap. 67)."
                ),
            ),
            DealRoomDocumentInput(
                doc_id="FIN-5-SOW",
                title="SOW-01 Core Onboarding Commercial Schedule (MyInvois / SDSAS)",
                doc_role="SOW_PRICING",
                raw_text=(
                    "Schedule 1 Fee Tranches: Single turnkey banking onboarding split across monthly "
                    "consolidated e-invoice billing under LHDN MyInvois (TIN C25845632000). Payment Terms: Net 30 days."
                ),
                table_rows=[
                    ["Tranche Item", "Billing Mode", "Consideration (MYR)"],
                    [
                        "Tranche 1 - Core Gateway",
                        "Monthly Consolidated e-Invoice",
                        "RM 6,200",
                    ],
                    [
                        "Tranche 2 - Biometric e-KYC",
                        "Monthly Consolidated e-Invoice",
                        "RM 6,800",
                    ],
                ],
            ),
        ],
    )


def verify_deal_room_coherence(
    req: DealRoomVerifyRequest,
    *,
    tenant_id: str = "default-tenant",
    store: TemporalGraphStore | None = None,
    ledger: AttestationLedger | None = None,
    pii_store: EncryptedPIISessionStore | None = None,
    record_telemetry: bool = True,
    out_analyzed: list[AnalyzedDealDoc] | None = None,
) -> DealRoomCoherenceReport:
    """
    Executes zero-token cross-document Deal-Room coherence verification across `2..15`
    transaction documents with firewall protection, shared `(tenant_id, deal_packet_id)`
    AES-256-GCM PII vaulting, Precedence DAG construction, MUS minimal conflict cores,
    and Ed25519 attestation signing.
    """
    graph_store = store or get_default_temporal_store()
    att_ledger = ledger or default_attestation_ledger
    eff_date = req.as_of_date or date.today()
    eff_regimes = normalize_regimes(
        req.regimes
        or ["ACT_709", "ACT_854", "BNM_RMIT", "ACT_864", "ACT_378", "ACT_53"]
    )
    session_id = req.audit_session_id or f"deal-{uuid.uuid4().hex[:10]}"

    with measure_latency_ms() as elapsed_holder:
        resolver = DeonticEnvelopeResolver(graph_store)
        envelope = resolver.resolve(
            regimes=eff_regimes,
            as_of_date=eff_date,
            territorial_scope=req.territorial_scope,
        )

        analyzed, all_security_findings, merged_pii = ingest_deal_room_packet(
            req,
            tenant_id=tenant_id,
            session_id=session_id,
            pii_store=pii_store,
        )
        if out_analyzed is not None:
            out_analyzed.extend(analyzed)
        dag = build_precedence_dag(analyzed)
        docs_by_id = dag.docs_by_id

        conflicts: list[DealRoomConflict] = []
        witnesses: list[ConflictWitness] = []
        witness_seq = 0

        def _next_witness(
            *,
            conflict_type: DealRoomConflictType,
            violated_invariant: str,
            statutory_node_ids: list[str],
            source_doc_id: str,
            target_doc_id: str,
            source_clause_ref: str,
            target_clause_ref: str,
            mus_doc_ids: list[str],
        ) -> ConflictWitness:
            nonlocal witness_seq
            witness_seq += 1
            w = _attach_witness(
                dag,
                witness_counter=witness_seq,
                conflict_type=conflict_type,
                violated_invariant=violated_invariant,
                statutory_node_ids=statutory_node_ids,
                source_doc_id=source_doc_id,
                target_doc_id=target_doc_id,
                source_clause_ref=source_clause_ref,
                target_clause_ref=target_clause_ref,
                mus_doc_ids=mus_doc_ids,
            )
            witnesses.append(w)
            return w

        msas = [d for d in analyzed if d.role == "MSA"] or analyzed[:1]
        dpas = [d for d in analyzed if d.role in {"DPA", "SLA_SCHEDULE"}]
        subprocs = [d for d in analyzed if d.role == "SUBPROCESSOR_FLOWDOWN"]
        sows = [d for d in analyzed if d.role == "SOW_PRICING"]
        all_defined_terms: list[DefinedTermEntry] = [
            entry for d in analyzed for entry in d.defined_terms
        ]

        # ── 1. PRECEDENCE_INVERSION ──────────────────────────────────────
        seen_prec_pairs: set[tuple[str, str]] = set()
        for src_doc in msas:
            eff_src = dag.effective_terms[src_doc.doc_id]
            src_low = src_doc.scrubbed_text.lower()
            src_claims_priority = bool(
                PRECEDENCE_TRIGGER_RE.search(src_doc.scrubbed_text)
            ) and (
                any(
                    kw in src_low
                    for kw in (
                        "dpa",
                        "data processing",
                        "sla",
                        "statutory compliance",
                        "addendum",
                        "schedule",
                    )
                )
                or src_doc.doc_id in dag.explicit_precedence_sources
            )
            src_foreign_law = bool(eff_src.foreign_seats)
            src_low_cap = (
                eff_src.liability_cap_myr is not None
                and eff_src.liability_cap_myr < 1_000_000.0
            )
            targets = dpas or [d for d in analyzed if d.doc_id != src_doc.doc_id]
            for tgt_doc in targets:
                if (src_doc.doc_id, tgt_doc.doc_id) in seen_prec_pairs:
                    continue
                eff_tgt = dag.effective_terms[tgt_doc.doc_id]
                src_weaker_sla = (
                    eff_src.notice_hours is not None
                    and eff_tgt.notice_hours is not None
                    and eff_src.notice_hours > eff_tgt.notice_hours
                )
                is_inversion = src_claims_priority and (
                    src_weaker_sla or src_low_cap or src_foreign_law
                )
                if not is_inversion:
                    continue
                seen_prec_pairs.add((src_doc.doc_id, tgt_doc.doc_id))
                dag.mark_edge_conflict(src_doc.doc_id, tgt_doc.doc_id)

                reasons: list[str] = []
                if (
                    src_weaker_sla
                    and eff_src.notice_hours is not None
                    and eff_tgt.notice_hours is not None
                ):
                    reasons.append(
                        f"weaker notice SLA ({eff_src.notice_hours:g}h vs {eff_tgt.notice_hours:g}h)"
                    )
                if src_low_cap and eff_src.liability_cap_myr is not None:
                    reasons.append(
                        f"liability cap RM {eff_src.liability_cap_myr:,.0f} below Act 709 s. 9 RM 1,000,000 statutory exposure"
                    )
                if src_foreign_law:
                    reasons.append(
                        f"foreign governing law ({', '.join(eff_src.foreign_seats)}) purporting to override Malaysian statutory law"
                    )
                if eff_src.amended_by_doc_ids:
                    reasons.append(
                        f"modified by {', '.join(eff_src.amended_by_doc_ids)}"
                    )

                st_ids = ["PDPA-2010-SEC-9-V2", "PDPA-2010-SEC-12B-V1"]
                cand_ids = [
                    *eff_src.amended_by_doc_ids,
                    src_doc.doc_id,
                    tgt_doc.doc_id,
                ]

                def _prec_unsat(
                    subset: set[str],
                    *,
                    s_id: str = src_doc.doc_id,
                    t_id: str = tgt_doc.doc_id,
                    req_amend: bool = bool(
                        eff_src.amended_by_doc_ids
                        and not bool(src_doc.foreign_seats)
                        and not (
                            src_doc.liability_cap_myr is not None
                            and src_doc.liability_cap_myr < 1_000_000.0
                        )
                        and not (
                            src_doc.notice_hours is not None
                            and tgt_doc.notice_hours is not None
                            and src_doc.notice_hours > tgt_doc.notice_hours
                        )
                    ),
                    am_ids: tuple[str, ...] = tuple(eff_src.amended_by_doc_ids),
                ) -> bool:
                    if s_id not in subset or t_id not in subset:
                        return False
                    return not (req_amend and not any(aid in subset for aid in am_ids))

                mus = compute_minimal_unsat_core(cand_ids, _prec_unsat)
                wit = _next_witness(
                    conflict_type="PRECEDENCE_INVERSION",
                    violated_invariant=(
                        f"{src_doc.doc_id} commercial priority cannot subordinate mandatory "
                        f"Malaysian statutory duties in {tgt_doc.doc_id}"
                    ),
                    statutory_node_ids=st_ids,
                    source_doc_id=mus[0],
                    target_doc_id=tgt_doc.doc_id,
                    source_clause_ref="Order of Precedence",
                    target_clause_ref=tgt_doc.role,
                    mus_doc_ids=mus,
                )
                conflicts.append(
                    DealRoomConflict(
                        conflict_id=f"DR-PREC-{len(conflicts) + 1:03d}",
                        conflict_type="PRECEDENCE_INVERSION",
                        severity=RiskSeverity.CRITICAL,
                        source_doc_id=src_doc.doc_id,
                        target_doc_id=tgt_doc.doc_id,
                        source_clause_ref="Order of Precedence",
                        target_clause_ref=tgt_doc.role,
                        document_chain=[s.doc_id for s in wit.steps] or mus,
                        statutory_node_ids=st_ids,
                        source_span_ids=_span_ids_for(graph_store, st_ids),
                        description=(
                            f"{src_doc.doc_id} ranks above {tgt_doc.doc_id} via an Order of Precedence "
                            f"clause while introducing {'; '.join(reasons)}."
                        ),
                        remediation_en=(
                            "Order of Precedence Amendment: Notwithstanding anything in the MSA or any side letter, "
                            "the Malaysian DPA and mandatory Malaysian statutory obligations (including Act 709 PDPA "
                            "RM1,000,000 exposure and non-waivable breach SLAs) shall prevail over any inconsistent MSA "
                            "liability cap, foreign governing-law clause, or notice delay."
                        ),
                        remediation_bm=(
                            "Pindaan Keutamaan Dokumen: Walau apa pun yang terkandung dalam MSA atau surat sampingan, "
                            "Perjanjian Pemprosesan Data (DPA) Malaysia dan obligasi berkanun mandatori Malaysia "
                            "(termasuk pendedahan RM1,000,000 Akta 709) hendaklah mengatasi sebarang had liabiliti atau undang-undang asing."
                        ),
                        witness=wit,
                    )
                )

        # ── 2. CROSS_CONTRACT_FLOWDOWN_GAP ───────────────────────────────
        upstream_docs = dpas + msas
        upstream_anchor = dpas[0] if dpas else msas[0]
        strict_h, strict_nodes, strict_desc = _strictest_notice_obligation(
            eff_regimes, envelope.resolved_bounds
        )
        max_allowed_sub_h = round(strict_h * 0.75, 2)

        def _curative_amendments_for(doc_id: str) -> list[AnalyzedDealDoc]:
            eff_d = dag.effective_terms.get(doc_id)
            if eff_d is None:
                return []
            return [
                docs_by_id[aid]
                for aid in eff_d.amended_by_doc_ids
                if aid in docs_by_id
                and is_statutory_remediation_addendum(docs_by_id[aid])
            ]

        def _evaluate_flowdown(
            sub_doc: AnalyzedDealDoc, up_subset: list[AnalyzedDealDoc]
        ) -> tuple[list[str], list[str]]:
            up_blob = "\n".join(d.scrubbed_text for d in up_subset).lower()
            curative_blobs = "\n".join(
                a.scrubbed_text for a in _curative_amendments_for(sub_doc.doc_id)
            ).lower()
            sub_low = canonicalize_legal_text(sub_doc.scrubbed_text).lower()
            eval_sub_low = f"{sub_low}\n{curative_blobs}" if curative_blobs else sub_low
            has_curative = bool(curative_blobs)
            eff_sub_h = dag.effective_terms[sub_doc.doc_id].notice_hours
            gaps_found: list[str] = []
            nodes_found = list(strict_nodes)

            if eff_sub_h is None or eff_sub_h > max_allowed_sub_h:
                actual_str = (
                    f"{eff_sub_h:g}h" if eff_sub_h is not None else "unspecified SLA"
                )
                gaps_found.append(
                    f"downstream notice window ({actual_str}) violates upstream {strict_desc} "
                    f"25% triage buffer (must be <= {max_allowed_sub_h:g}h)"
                )

            up_cross_border = any(
                kw in up_blob
                for kw in (
                    "129",
                    "cbpdt",
                    "03/2025",
                    "cross-border",
                    "adequacy",
                    "transfer outside malaysia",
                )
            )
            sub_has_adequacy = any(
                kw in eval_sub_low
                for kw in (
                    "129",
                    "cbpdt",
                    "03/2025",
                    "adequacy agreement",
                    "binding corporate",
                    "contractual safeguard",
                    "adequacy/binding",
                )
            )
            if up_cross_border and not sub_has_adequacy:
                gaps_found.append(
                    "missing PDPA s. 129 / CBPDT Guideline No. 03/2025 cross-border adequacy flow-down"
                )
                for nid in ("PDPA-2010-SEC-129-V2", "PDPD-CBPDT-2025-03"):
                    if nid not in nodes_found:
                        nodes_found.append(nid)

            if "BNM_RMIT" in eff_regimes:
                sub_has_audit = any(
                    kw in eval_sub_low
                    for kw in (
                        "regulator audit",
                        "bnm audit",
                        "right of audit",
                        "audit access",
                        "right-of-audit",
                    )
                ) and (has_curative or not _NEGATED_AUDIT_RE.search(sub_low))
                sub_has_byok = any(
                    kw in eval_sub_low
                    for kw in (
                        "byok",
                        "customer owns cryptographic key",
                        "client key ownership",
                        "customer-held byok",
                    )
                ) and (has_curative or not _NEGATED_BYOK_RE.search(sub_low))
                if not sub_has_audit or not sub_has_byok:
                    gaps_found.append(
                        "missing BNM RMiT / Outsourcing regulator right-of-audit or Client BYOK cryptographic key flow-down"
                    )
                    if "BNM-OUTSOURCING-2019-V1" not in nodes_found:
                        nodes_found.append("BNM-OUTSOURCING-2019-V1")

            if (
                "ACT_864" in eff_regimes
                or bool(re.search(r"\b(?:act|akta)[\s_-]*864\b", up_blob))
                or "public-sector" in up_blob
            ):
                sub_has_864 = (
                    "864" in eval_sub_low
                    or "public-sector vendor accountability" in eval_sub_low
                    or "public-sector agency data" in eval_sub_low
                )
                if not sub_has_864:
                    gaps_found.append(
                        "missing Data Sharing Act 2025 [Act 864] s. 17(1) public-sector third-party vendor duty flow-down"
                    )
                    if "ACT-864-SEC-17-V1" not in nodes_found:
                        nodes_found.append("ACT-864-SEC-17-V1")
            return gaps_found, nodes_found

        for sub in subprocs:
            gaps, gap_nodes = _evaluate_flowdown(sub, upstream_docs)
            if not gaps:
                continue
            dag.mark_edge_conflict(upstream_anchor.doc_id, sub.doc_id)

            up_ids = [d.doc_id for d in upstream_docs]

            def _flow_unsat(
                subset: set[str],
                *,
                s_doc: AnalyzedDealDoc = sub,
                u_docs: list[AnalyzedDealDoc] = upstream_docs,
            ) -> bool:
                if s_doc.doc_id not in subset:
                    return False
                sub_up = [u for u in u_docs if u.doc_id in subset]
                if not sub_up:
                    return False
                sub_gaps, _ = _evaluate_flowdown(s_doc, sub_up)
                return len(sub_gaps) > 0

            mus = compute_minimal_unsat_core([*up_ids, sub.doc_id], _flow_unsat)
            wit = _next_witness(
                conflict_type="CROSS_CONTRACT_FLOWDOWN_GAP",
                violated_invariant=(
                    f"Downstream {sub.doc_id} fails mandatory upstream SLA (<= {max_allowed_sub_h:g}h) / "
                    "CBPDT / BNM / Act 864 flow-down"
                ),
                statutory_node_ids=gap_nodes,
                source_doc_id=msas[0].doc_id if msas else upstream_anchor.doc_id,
                target_doc_id=sub.doc_id,
                source_clause_ref=upstream_anchor.role,
                target_clause_ref=sub.role,
                mus_doc_ids=mus,
            )
            conflicts.append(
                DealRoomConflict(
                    conflict_id=f"DR-FLOW-{len(conflicts) + 1:03d}",
                    conflict_type="CROSS_CONTRACT_FLOWDOWN_GAP",
                    severity=RiskSeverity.CRITICAL,
                    source_doc_id=upstream_anchor.doc_id,
                    target_doc_id=sub.doc_id,
                    source_clause_ref=upstream_anchor.role,
                    target_clause_ref=sub.role,
                    document_chain=[s.doc_id for s in wit.steps] or mus,
                    statutory_node_ids=gap_nodes,
                    source_span_ids=_span_ids_for(graph_store, gap_nodes),
                    description=(
                        f"Downstream contract {sub.doc_id} exhibits flow-down gap(s) against "
                        f"{upstream_anchor.doc_id}: {'; '.join(gaps)}."
                    ),
                    remediation_en=(
                        f"Sub-Processor Flow-Down Mandate: {sub.doc_id} must enforce incident notification "
                        f"within <= {max_allowed_sub_h:g}h (preserving >= 25% triage buffer ahead of {strict_desc}), "
                        "PDPA s. 129 / CBPDT No. 03/2025 cross-border adequacy safeguards, BNM right-of-audit & Client BYOK "
                        "key ownership, and Act 864 s. 17(1) contractor obligations."
                    ),
                    remediation_bm=(
                        f"Mandat Aliran Turun Sub-Pemproses: {sub.doc_id} wajib menetapkan notis insiden "
                        f"<= {max_allowed_sub_h:g} jam (penampan triaj >= 25%), pematuhan pemindahan rentas sempadan "
                        "APDP s. 129 / CBPDT 03/2025, hak audit BNM & pemilikan kunci BYOK, serta obligasi Akta 864 s. 17(1)."
                    ),
                    witness=wit,
                )
            )

        # ── 3. DEFINED_TERM_DRIFT (Bilingual EN/BM Glossary + Exclusions) ─
        drift_pairs_seen: set[tuple[str, str, str]] = set()
        terms_by_norm: dict[str, list[DefinedTermEntry]] = {}
        for entry in all_defined_terms:
            terms_by_norm.setdefault(entry.normalized_term, []).append(entry)

        def _term_narrowing_superseded(doc_id: str) -> bool:
            return any(
                "deleted in their entirety" in a.scrubbed_text.lower()
                or "dimansuhkan sepenuhnya" in a.scrubbed_text.lower()
                for a in _curative_amendments_for(doc_id)
            )

        for norm_term, entries in terms_by_norm.items():
            narrowing = [
                e
                for e in entries
                if (e.exclusions or _NARROWING_EXCLUSION_RE.search(e.definition_text))
                and not _term_narrowing_superseded(e.doc_id)
            ]
            broad = [
                e
                for e in entries
                if not e.exclusions
                and not _NARROWING_EXCLUSION_RE.search(e.definition_text)
            ]
            if not narrowing:
                continue
            src_e = narrowing[0]
            tgt_e = (
                broad[0]
                if broad
                else next((e for e in entries if e.doc_id != src_e.doc_id), None)
            )
            if tgt_e is None or src_e.doc_id == tgt_e.doc_id:
                continue
            pair_key = (src_e.doc_id, tgt_e.doc_id, norm_term)
            if pair_key in drift_pairs_seen:
                continue
            drift_pairs_seen.add(pair_key)

            dag.ensure_edge(
                DealRoomPrecedenceEdge(
                    source_doc_id=src_e.doc_id,
                    source_role=src_e.doc_role,
                    target_doc_id=tgt_e.doc_id,
                    target_role=tgt_e.doc_role,
                    relation="SHARES_DEFINITION_WITH",
                    is_conflict=True,
                    summary=f"Defined term '{src_e.term}' drifts across {src_e.doc_id} and {tgt_e.doc_id}",
                    source_clause_ref=src_e.clause_id,
                )
            )
            st_nodes = (
                ["PDPA-2010-SEC-9-V2", "PDPA-2010-SEC-12B-V1"]
                if norm_term
                in {"personal data", "sensitive personal data", "security incident"}
                else ["PDPA-2010-SEC-9-V2"]
            )
            mus = [src_e.doc_id, tgt_e.doc_id]
            wit = _next_witness(
                conflict_type="DEFINED_TERM_DRIFT",
                violated_invariant=(
                    f"Defined term '{src_e.term}' narrowed in {src_e.doc_id} ({src_e.clause_id}) "
                    f"contrary to {tgt_e.doc_id} ({tgt_e.clause_id})"
                ),
                statutory_node_ids=st_nodes,
                source_doc_id=src_e.doc_id,
                target_doc_id=tgt_e.doc_id,
                source_clause_ref=src_e.clause_id,
                target_clause_ref=tgt_e.clause_id,
                mus_doc_ids=mus,
            )
            conflicts.append(
                DealRoomConflict(
                    conflict_id=f"DR-TERM-{len(conflicts) + 1:03d}",
                    conflict_type="DEFINED_TERM_DRIFT",
                    severity=RiskSeverity.HIGH,
                    source_doc_id=src_e.doc_id,
                    target_doc_id=tgt_e.doc_id,
                    source_clause_ref=src_e.clause_id,
                    target_clause_ref=tgt_e.clause_id,
                    document_chain=[s.doc_id for s in wit.steps] or mus,
                    statutory_node_ids=st_nodes,
                    source_span_ids=_span_ids_for(graph_store, st_nodes),
                    description=(
                        f"{src_e.doc_id} ({src_e.clause_id}, {src_e.language.upper()}) narrows defined term "
                        f"'{src_e.term}' via exclusion ({'; '.join(src_e.exclusions) or src_e.definition_text[:100]}), "
                        f"conflicting with {tgt_e.doc_id} ({tgt_e.clause_id}, {tgt_e.language.upper()})."
                    ),
                    remediation_en=(
                        f"Harmonized Statutory Definitions: Align '{src_e.term}' across all deal-room "
                        "instruments with Act 709 / Act A1727 (explicitly including biometric data as Sensitive "
                        "Personal Data and banning silent incident/confidentiality carve-outs)."
                    ),
                    remediation_bm=(
                        f"Penyelarasan Tafsiran Berkanun: Selaraskan takrifan '{src_e.term}' merentasi semua dokumen "
                        "mengikut Akta 709 / Akta A1727 (termasuk data biometrik serta tanpa pengecualian insiden)."
                    ),
                    witness=wit,
                )
            )

        # Fallback regex check for biometric exclusion when only one document formally quoted a definition
        if not drift_pairs_seen:
            bio_excl = [
                doc
                for doc in analyzed
                if _BIOMETRIC_EXCLUSION_RE.search(doc.scrubbed_text)
                and not _term_narrowing_superseded(doc.doc_id)
            ]
            bio_ok = [
                doc
                for doc in analyzed
                if "biometric" in doc.scrubbed_text.lower()
                and not _BIOMETRIC_EXCLUSION_RE.search(doc.scrubbed_text)
            ]
            if bio_excl:
                pa = bio_excl[0]
                pb = (
                    bio_ok[0]
                    if bio_ok
                    else next(
                        (d for d in analyzed if d.doc_id != pa.doc_id), analyzed[-1]
                    )
                )
                dag.ensure_edge(
                    DealRoomPrecedenceEdge(
                        source_doc_id=pa.doc_id,
                        source_role=pa.role,
                        target_doc_id=pb.doc_id,
                        target_role=pb.role,
                        relation="SHARES_DEFINITION_WITH",
                        is_conflict=True,
                        summary="Cross-document 'Personal Data' biometric exclusion drift detected",
                        source_clause_ref="Definitions",
                    )
                )
                st_nodes = ["PDPA-2010-SEC-9-V2"]
                wit = _next_witness(
                    conflict_type="DEFINED_TERM_DRIFT",
                    violated_invariant="Biometric personal data excluded contrary to Act A1727",
                    statutory_node_ids=st_nodes,
                    source_doc_id=pa.doc_id,
                    target_doc_id=pb.doc_id,
                    source_clause_ref="Definitions",
                    target_clause_ref="Definitions",
                    mus_doc_ids=[pa.doc_id, pb.doc_id],
                )
                conflicts.append(
                    DealRoomConflict(
                        conflict_id=f"DR-TERM-{len(conflicts) + 1:03d}",
                        conflict_type="DEFINED_TERM_DRIFT",
                        severity=RiskSeverity.HIGH,
                        source_doc_id=pa.doc_id,
                        target_doc_id=pb.doc_id,
                        source_clause_ref="Definitions",
                        target_clause_ref="Definitions",
                        document_chain=[s.doc_id for s in wit.steps],
                        statutory_node_ids=st_nodes,
                        source_span_ids=_span_ids_for(graph_store, st_nodes),
                        description=(
                            f"{pa.doc_id} excludes biometric data from 'Personal Data', conflicting with "
                            f"Act A1727 sensitive personal data scope in {pb.doc_id}."
                        ),
                        remediation_en=(
                            "Harmonized Statutory Definitions: Align 'Personal Data' across all deal-room "
                            "instruments with Act 709 / Act A1727 (explicitly including biometric data as Sensitive Personal Data)."
                        ),
                        remediation_bm=(
                            "Penyelarasan Tafsiran Berkanun: Selaraskan takrifan 'Data Peribadi' merentasi semua dokumen "
                            "mengikut Akta 709 / Akta A1727 (termasuk data biometrik)."
                        ),
                        witness=wit,
                    )
                )

        # ── 4. SPLIT_CONSIDERATION_FISCAL_TRAP ───────────────────────────
        has_any_stamp_clause = any(
            bool(c.extracted_metrics.get("stamp_duty_mentioned"))
            for d in analyzed
            for c in d.ast_graph.clauses
        )
        billing_docs = [
            d
            for d in analyzed
            if d.role in {"MSA", "SOW_PRICING", "AMENDMENT_SIDE_LETTER", "SLA_SCHEDULE"}
        ]
        all_tranche_entries: list[tuple[AnalyzedDealDoc, float]] = []
        all_sub10k_entries: list[tuple[AnalyzedDealDoc, float]] = []
        consol_fiscal_docs: list[AnalyzedDealDoc] = []

        for bdoc in billing_docs:
            if _has_active_consolidated_myinvois(bdoc, _curative_amendments_for):
                consol_fiscal_docs.append(bdoc)
            for val in _extract_commercial_tranche_amounts(bdoc):
                all_tranche_entries.append((bdoc, val))
                if 0.0 < val <= 10_000.0:
                    all_sub10k_entries.append((bdoc, val))

        total_sub10k_sum = sum(
            (Decimal(str(v)) for _, v in all_sub10k_entries), Decimal("0.00")
        )
        max_single_tx = max(
            (Decimal(str(v)) for _, v in all_tranche_entries), default=Decimal("0.00")
        )
        split_myinvois_trap = (
            bool(consol_fiscal_docs)
            and (
                (
                    len(all_sub10k_entries) >= 2
                    and total_sub10k_sum > Decimal("10000.00")
                )
                or max_single_tx > Decimal("10000.00")
            )
            and eff_date >= date(2026, 1, 1)
        )
        missing_sdsas = (
            bool(sows) and not has_any_stamp_clause and eff_date >= date(2026, 1, 1)
        )

        if split_myinvois_trap or missing_sdsas:
            non_msa_contrib = [
                d
                for d in [
                    *consol_fiscal_docs,
                    *(d for d, _ in all_sub10k_entries),
                    *sows,
                ]
                if d.doc_id != msas[0].doc_id
            ]
            primary_sow = (
                non_msa_contrib[0]
                if non_msa_contrib
                else (
                    consol_fiscal_docs[0]
                    if consol_fiscal_docs
                    else (sows[0] if sows else billing_docs[0])
                )
            )
            for b_doc in billing_docs:
                if b_doc.doc_id != msas[0].doc_id:
                    dag.mark_edge_conflict(b_doc.doc_id, msas[0].doc_id)

            f_reasons: list[str] = []
            f_nodes: list[str] = []
            if split_myinvois_trap:
                contrib_names = (
                    ", ".join(
                        dict.fromkeys(
                            [d.doc_id for d in consol_fiscal_docs]
                            + [d.doc_id for d, _ in all_sub10k_entries]
                        )
                    )
                    or primary_sow.doc_id
                )
                tranche_str = (
                    ", ".join(f"RM {x:,.0f}" for _, x in all_sub10k_entries)
                    or f"RM {max_single_tx:,.0f}"
                )
                f_reasons.append(
                    f"{contrib_names} splits commercial tranches ({tranche_str}; sub-RM10k aggregate RM {total_sub10k_sum:,.0f}) "
                    "for monthly consolidated MyInvois e-invoicing contrary to Act 53 s. 82C"
                )
                f_nodes.extend(["ACT-53-MYINVOIS-10K-V1", "ACT-53-SEC-120-1D-V1"])
            if missing_sdsas:
                f_reasons.append(
                    "principal MSA and subsidiary SOW omit Act 378 SDSAS 30-day stamp duty responsibility (s. 52 inadmissibility risk)"
                )
                f_nodes.extend(["ACT-378-SDSAS-2026-V1", "ACT-378-SEC-52-V1"])

            contrib_ids = list(
                dict.fromkeys(
                    [msas[0].doc_id]
                    + [d.doc_id for d in sows]
                    + [d.doc_id for d in consol_fiscal_docs]
                    + [d.doc_id for d, _ in all_tranche_entries]
                )
            )
            cand_fisc = contrib_ids

            def _fisc_unsat(subset: set[str]) -> bool:
                sub_docs = [
                    docs_by_id[did]
                    for did in subset
                    if did in docs_by_id
                    and docs_by_id[did].role
                    in {"MSA", "SOW_PRICING", "AMENDMENT_SIDE_LETTER", "SLA_SCHEDULE"}
                ]
                if not sub_docs:
                    return False
                has_consol = any(d in consol_fiscal_docs for d in sub_docs)
                sub_vals = [
                    Decimal(str(v))
                    for d in sub_docs
                    for v in _extract_commercial_tranche_amounts(d)
                ]
                sub_10k = [v for v in sub_vals if Decimal(0) < v <= Decimal(10000)]
                myinv_bad = (
                    has_consol
                    and eff_date >= date(2026, 1, 1)
                    and (
                        (
                            len(sub_10k) >= 2
                            and sum(sub_10k, Decimal(0)) > Decimal(10000)
                        )
                        or (max(sub_vals, default=Decimal(0)) > Decimal(10000))
                    )
                )
                sdsas_bad = missing_sdsas and (msas[0].doc_id in subset)
                return (not split_myinvois_trap or myinv_bad) and (
                    not missing_sdsas or sdsas_bad
                )

            mus = compute_minimal_unsat_core(cand_fisc, _fisc_unsat)
            wit = _next_witness(
                conflict_type="SPLIT_CONSIDERATION_FISCAL_TRAP",
                violated_invariant="Split commercial milestones > RM10,000 cannot use consolidated MyInvois or omit Act 378 SDSAS 30-day stamping",
                statutory_node_ids=f_nodes,
                source_doc_id=primary_sow.doc_id,
                target_doc_id=msas[0].doc_id,
                source_clause_ref="Schedule / Pricing Table",
                target_clause_ref="Principal Consideration",
                mus_doc_ids=mus,
            )
            conflicts.append(
                DealRoomConflict(
                    conflict_id=f"DR-FISC-{len(conflicts) + 1:03d}",
                    conflict_type="SPLIT_CONSIDERATION_FISCAL_TRAP",
                    severity=RiskSeverity.HIGH,
                    source_doc_id=primary_sow.doc_id,
                    target_doc_id=msas[0].doc_id,
                    source_clause_ref="Schedule / Pricing Table",
                    target_clause_ref="Principal Consideration",
                    document_chain=[s.doc_id for s in wit.steps] or mus,
                    statutory_node_ids=f_nodes,
                    source_span_ids=_span_ids_for(graph_store, f_nodes),
                    description="; ".join(f_reasons) + ".",
                    remediation_en=(
                        "Fiscal Compliance Schedule: Supplier shall issue individual validated LHDN MyInvois "
                        "e-invoices with full buyer TIN for any single or split commercial consideration exceeding "
                        "RM 10,000 (Act 53 s. 82C) and file SDSAS stamp duty returns/payments for both principal "
                        "and subsidiary instruments within 30 days of execution (Act 378 s. 52)."
                    ),
                    remediation_bm=(
                        "Jadual Pematuhan Fiskal: Pembekal hendaklah mengeluarkan e-Invois MyInvois LHDN individu "
                        "bagi sebarang transaksi atau nilai kontrak melebihi RM 10,000 (Akta 53 s. 82C) serta "
                        "menyerahkan duti setem SDSAS bagi instrumen prinsipal dan subsidiari dalam tempoh 30 hari (Akta 378)."
                    ),
                    witness=wit,
                )
            )

        # ── 5. TERRITORIAL_JURISDICTION_SPLIT ────────────────────────────
        def _doc_seats(doc: AnalyzedDealDoc) -> set[str]:
            eff_d = dag.effective_terms[doc.doc_id]
            return set(eff_d.territorial_hints) | set(eff_d.foreign_seats)

        all_seats_union: set[str] = set()
        for doc in analyzed:
            all_seats_union.update(_doc_seats(doc))

        all_eff_foreign_seats = {
            fs
            for doc in analyzed
            for fs in dag.effective_terms[doc.doc_id].foreign_seats
        }
        has_harmonized_partition = (not all_eff_foreign_seats) and any(
            is_statutory_remediation_addendum(doc)
            and (
                "harmonized malaysian statutory partition" in doc.scrubbed_text.lower()
                or "pembahagian wilayah berkanun yang diselaraskan"
                in doc.scrubbed_text.lower()
            )
            for doc in analyzed
        )

        if len(all_seats_union) > 1 and not has_harmonized_partition:
            seat_docs = [d for d in analyzed if _doc_seats(d)]
            # Pick two documents introducing distinct jurisdictional seats
            doc_a = seat_docs[0]
            doc_a_seats = _doc_seats(doc_a)
            doc_b = next(
                (d for d in seat_docs[1:] if _doc_seats(d) != doc_a_seats),
                seat_docs[-1],
            )
            if doc_a.doc_id != doc_b.doc_id:
                dag.ensure_edge(
                    DealRoomPrecedenceEdge(
                        source_doc_id=doc_a.doc_id,
                        source_role=doc_a.role,
                        target_doc_id=doc_b.doc_id,
                        target_role=doc_b.role,
                        relation="TERRITORIAL_CONFLICT_WITH",
                        is_conflict=True,
                        summary=(
                            f"Jurisdictional split across {', '.join(sorted(_doc_seats(doc_a)))} "
                            f"and {', '.join(sorted(_doc_seats(doc_b)))}"
                        ),
                        source_clause_ref="Governing Law / Territory",
                    )
                )

                def _terr_unsat(subset: set[str]) -> bool:
                    combined: set[str] = set()
                    for did in subset:
                        if did in docs_by_id:
                            combined.update(_doc_seats(docs_by_id[did]))
                    return len(combined) > 1

                mus = compute_minimal_unsat_core(
                    [d.doc_id for d in seat_docs], _terr_unsat
                )
                terr_nodes = ["EA-1955-SEC-60A-V1", "SABAH-CAP67-SEC-104-V1"]
                if "Sarawak" in all_seats_union:
                    terr_nodes.append("SARAWAK-CAP76-SEC-104-V1")
                if "Labuan" in all_seats_union:
                    terr_nodes.append("LABUAN-FSA-SEC-4-V1")

                wit = _next_witness(
                    conflict_type="TERRITORIAL_JURISDICTION_SPLIT",
                    violated_invariant=(
                        f"Conflicting territorial/governing-law seats ({', '.join(sorted(all_seats_union))}) "
                        "across linked transaction instruments"
                    ),
                    statutory_node_ids=terr_nodes,
                    source_doc_id=mus[0] if mus else doc_a.doc_id,
                    target_doc_id=mus[-1] if mus else doc_b.doc_id,
                    source_clause_ref="Governing Law / Jurisdiction",
                    target_clause_ref="Jurisdiction / Territory",
                    mus_doc_ids=mus,
                )
                conflicts.append(
                    DealRoomConflict(
                        conflict_id=f"DR-TERR-{len(conflicts) + 1:03d}",
                        conflict_type="TERRITORIAL_JURISDICTION_SPLIT",
                        severity=RiskSeverity.HIGH,
                        source_doc_id=mus[0] if mus else doc_a.doc_id,
                        target_doc_id=mus[-1] if mus else doc_b.doc_id,
                        source_clause_ref="Governing Law / Jurisdiction",
                        target_clause_ref="Jurisdiction / Territory",
                        document_chain=[s.doc_id for s in wit.steps] or mus,
                        statutory_node_ids=terr_nodes,
                        source_span_ids=_span_ids_for(graph_store, terr_nodes),
                        description=(
                            f"Linked deal instruments declare conflicting territorial/governing-law seats: "
                            f"{', '.join(sorted(all_seats_union))}."
                        ),
                        remediation_en=(
                            "Territorial & Governing Law Harmonization: Designate Malaysian Federal Law and "
                            "explicitly partition Peninsular Malaysia (Act 265), Sabah (Cap. 67), Sarawak (Cap. 76), "
                            "and Labuan (Act 704) statutory schedules without foreign seat ouster."
                        ),
                        remediation_bm=(
                            "Penyelarasan Bidang Kuasa Wilayah: Tetapkan Undang-Undang Persekutuan Malaysia "
                            "dan asingkan jadual wilayah Semenanjung (Akta 265), Sabah (Bab 67), Sarawak (Bab 76), "
                            "dan Labuan (Akta 704) tanpa pengecualian undang-undang asing."
                        ),
                        witness=wit,
                    )
                )

    overall_risk = (
        max(conflicts, key=lambda c: _SEVERITY_RANK[c.severity]).severity
        if conflicts
        else (RiskSeverity.HIGH if all_security_findings else RiskSeverity.LOW)
    )
    doc_summaries = [
        DealRoomDocumentSummary(
            doc_id=d.doc_id,
            title=d.title,
            detected_role=d.role,
            clause_count=len(d.ast_graph.clauses),
            extracted_notice_hours=dag.effective_terms[d.doc_id].notice_hours,
            territorial_hints=d.territorial_hints,
            foreign_seats=d.foreign_seats,
            liability_cap_myr=dag.effective_terms[d.doc_id].liability_cap_myr,
            table_amounts_myr=d.table_amounts_myr,
            defined_terms_count=len(d.defined_terms),
            pii_redactions=d.pii_scrub.redaction_count,
            security_findings_count=len(d.security_findings),
        )
        for d in analyzed
    ]

    rem_en = (
        "Deal-room coherence passed with zero cross-contract precedence, flow-down, definition, fiscal, or territorial traps."
        if not conflicts
        else " | ".join(f"[{c.conflict_type}] {c.remediation_en}" for c in conflicts)
    )
    rem_bm = (
        "Keselarasan bilik perjanjian lulus tanpa konflik dokumen silang."
        if not conflicts
        else " | ".join(f"[{c.conflict_type}] {c.remediation_bm}" for c in conflicts)
    )

    trace_id = f"deal-{uuid.uuid4().hex[:8]}"
    telemetry = compute_telemetry_summary(
        prompt_tokens=0,
        completion_tokens=0,
        latency_ms=elapsed_holder[0],
        retry_count=0,
        is_verified_grounded=True,
        trace_id=trace_id,
    )
    doc_digest = hashlib.sha256(
        json.dumps(
            [
                {
                    "doc_id": d.doc_id,
                    "role": d.role,
                    "text_sha": hashlib.sha256(
                        d.scrubbed_text.encode("utf-8")
                    ).hexdigest(),
                }
                for d in analyzed
            ],
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()
    graph_hash = hashlib.sha256(
        json.dumps(
            {
                "active_node_ids": sorted(envelope.active_node_ids),
                "envelope_hash": envelope.envelope_hash,
                "as_of_date": eff_date.isoformat(),
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()
    citation_spans = sorted({sid for c in conflicts for sid in c.source_span_ids})

    manifest = ComplianceAttestationManifest(
        document_id=req.packet_id,
        input_doc_sha256=doc_digest,
        graph_state_hash=graph_hash,
        as_of_date=eff_date,
        regimes=eff_regimes,
        territorial_scope=req.territorial_scope.value,
        is_verified_grounded=True,
        retry_count=0,
        estimated_cost_usd=0.0,
        estimated_cost_myr=0.0,
        total_tokens=0,
        model_used=None,
        trace_id=trace_id,
        citation_span_ids=citation_spans,
    )
    manifest.manifest_sha256 = compute_manifest_sha256(manifest)
    att_record = att_ledger.record(manifest, telemetry=telemetry)

    if record_telemetry:
        telemetry_registry.record_span(
            ComplianceSpanRecord(
                span_id=trace_id,
                document_id=req.packet_id,
                reference_date=eff_date.isoformat(),
                active_statute_count=len(envelope.active_node_ids),
                tenant_id=tenant_id,
                extra_attributes={
                    "deal_room.doc_count": len(analyzed),
                    "deal_room.conflict_count": len(conflicts),
                },
                telemetry=telemetry,
                timestamp_epoch=time.time(),
            )
        )

    return DealRoomCoherenceReport(
        packet_id=req.packet_id,
        as_of_date=eff_date,
        territorial_scope=req.territorial_scope,
        regimes_evaluated=eff_regimes,
        overall_risk=overall_risk,
        is_coherent=len(conflicts) == 0,
        documents=doc_summaries,
        precedence_order=dag.precedence_order,
        precedence_edges=dag.edges,
        defined_terms_index=all_defined_terms,
        conflicts=conflicts,
        conflict_witnesses=witnesses,
        remediation_en=rem_en,
        remediation_bm=rem_bm,
        pii_scrub_summary=merged_pii,
        security_findings=all_security_findings,
        audit_session_id=session_id,
        attestation_manifest=manifest,
        attestation_record=att_record,
        telemetry=telemetry,
        disclaimer=DEFAULT_LEGAL_DISCLAIMER,
    )
