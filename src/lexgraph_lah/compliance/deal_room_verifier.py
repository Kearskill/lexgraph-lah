"""
Zero-Token Multi-Document Deal-Room Coherence Verifier ($0.00 USD, 0 LLM tokens).

Analyzes linked transaction packets (`2..10` documents across `MSA`, `DPA`,
`SLA_SCHEDULE`, `SUBPROCESSOR_FLOWDOWN`, `SOW_PRICING`) after pre-AST
`doc_firewall.py` scanning and tenant-scoped `(tenant_id, audit_session_id)` PII
vaulting, building a Cross-Document Precedence & Flow-Down DAG that detects:
  1. `PRECEDENCE_INVERSION`
  2. `CROSS_CONTRACT_FLOWDOWN_GAP`
  3. `DEFINED_TERM_DRIFT`
  4. `SPLIT_CONSIDERATION_FISCAL_TRAP`
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import date
from typing import TYPE_CHECKING, Any

from lexgraph_lah.compliance.sla_cascade import _extract_vendor_windows
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver, normalize_regimes
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.contract_ast import (
    _extract_rm_amounts,
    build_contract_ast,
    extract_contract_paragraphs,
)
from lexgraph_lah.middleware.pii_scrubber import (
    ReversiblePIIVault,
    scrub_malaysian_pii,
)
from lexgraph_lah.schemas.domain import (
    DEFAULT_LEGAL_DISCLAIMER,
    ComplianceAttestationManifest,
    ContractASTGraph,
    DealRoomCoherenceReport,
    DealRoomConflict,
    DealRoomDocRole,
    DealRoomDocumentInput,
    DealRoomDocumentSummary,
    DealRoomPrecedenceEdge,
    DealRoomVerifyRequest,
    DocumentSecurityFinding,
    PIIScrubSummary,
    RiskSeverity,
    TerritorialScope,
)
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    compute_manifest_sha256,
    default_attestation_ledger,
)
from lexgraph_lah.security.doc_firewall import scan_document_security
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

_FOREIGN_GOVERNING_RE = re.compile(
    r"\b(?:governed\s+by\s+the\s+laws\s+of|exclusive\s+jurisdiction\s+of)\s+"
    r"(?:delaware|england\s+and\s+wales|english\s+law|state\s+of\s+new\s+york|california|uk)\b",
    re.IGNORECASE,
)

_TERRITORIAL_HINT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Sabah", re.compile(r"\b(?:sabah|cap\.?\s*67)\b", re.IGNORECASE)),
    ("Sarawak", re.compile(r"\b(?:sarawak|cap\.?\s*76)\b", re.IGNORECASE)),
    ("Labuan", re.compile(r"\b(?:labuan|act\s*704|akta\s*704)\b", re.IGNORECASE)),
    (
        "Peninsular Malaysia",
        re.compile(
            r"\b(?:peninsular\s+malaysia|west\s+malaysia|kuala\s+lumpur|selangor|act\s*265|employment\s+act\s*1955)\b",
            re.IGNORECASE,
        ),
    ),
)

_PRECEDENCE_TRIGGER_RE = re.compile(
    r"\b(?:order\s+of\s+precedence|keutamaan\s+dokumen|in\s+the\s+event\s+of\s+(?:any\s+)?conflict|"
    r"prevails?\s+over|mengatasi\s+peruntukan)\b",
    re.IGNORECASE,
)

_BIOMETRIC_EXCLUSION_RE = re.compile(
    r"\b(?:personal\s+data|data\s+peribadi)\b.{0,120}\b(?:excludes?|excluding|shall\s+not\s+include|tidak\s+termasuk)\b.{0,60}\bbiometric\b",
    re.IGNORECASE | re.DOTALL,
)


@dataclass
class _AnalyzedDoc:
    doc_id: str
    title: str
    role: DealRoomDocRole
    sanitized_text: str
    scrubbed_text: str
    ast_graph: ContractASTGraph
    notice_hours: float | None
    territorial_hints: list[str]
    liability_cap_myr: float | None
    table_amounts_myr: list[float]
    all_rm_amounts: list[float]
    pii_scrub: PIIScrubSummary
    security_findings: list[DocumentSecurityFinding] = field(default_factory=list)


def classify_deal_room_role(doc: DealRoomDocumentInput, text: str) -> DealRoomDocRole:
    """Deterministically classifies a packet instrument when `doc_role` is omitted."""
    if doc.doc_role is not None:
        return doc.doc_role
    hint = f"{doc.doc_id} {doc.title} {doc.filename or ''} {text[:400]}".lower()
    if any(
        kw in hint
        for kw in (
            "sub-processor",
            "subprocessor",
            "flow-down",
            "flowdown",
            "vendor downstream",
        )
    ):
        return "SUBPROCESSOR_FLOWDOWN"
    if any(
        kw in hint
        for kw in (
            "data processing agreement",
            "data processing addendum",
            " dpa ",
            "dpa-",
            "perjanjian pemprosesan data",
        )
    ):
        return "DPA"
    if any(
        kw in hint
        for kw in (
            "statement of work",
            "sow",
            "pricing schedule",
            "jadual pembayaran",
            "payment schedule",
            "fee milestone",
        )
    ) or bool(doc.table_rows):
        return "SOW_PRICING"
    if any(
        kw in hint for kw in ("sla schedule", "service level schedule", "jadual sla")
    ):
        return "SLA_SCHEDULE"
    if any(
        kw in hint
        for kw in (
            "master services agreement",
            "master service agreement",
            " msa ",
            "msa-",
            "principal agreement",
        )
    ):
        return "MSA"
    return "UNKNOWN"


def _decode_doc_bytes(doc: DealRoomDocumentInput) -> bytes | None:
    if doc.docx_base64:
        try:
            return base64.b64decode(doc.docx_base64.strip(), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(
                f"Document '{doc.doc_id}' contained invalid base64 in docx_base64."
            ) from exc
    if doc.pdf_base64:
        try:
            return base64.b64decode(doc.pdf_base64.strip(), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(
                f"Document '{doc.doc_id}' contained invalid base64 in pdf_base64."
            ) from exc
    return None


def _extract_liability_cap_myr(text: str) -> float | None:
    caps: list[float] = []
    cap_re = re.compile(
        r"(?:liability\s+cap|maximum\s+aggregate\s+liability|aggregate\s+liability|"
        r"had\s+liabiliti\s+maksimum)[^.\n]{0,80}?\bRM\s*([0-9][0-9,]*(?:\.\d+)?)\b",
        re.IGNORECASE,
    )
    for m in cap_re.finditer(text):
        try:
            caps.append(float(m.group(1).replace(",", "")))
        except ValueError:
            continue
    return min(caps) if caps else None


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


def get_sample_deal_room_packet() -> DealRoomVerifyRequest:
    """Returns a realistic 4-document Malaysian Cloud Deal Packet triggering all 4 coherence checks."""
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
                    "Section 2 Scope & Definitions: Personal Data under PDPA 2010 [Act 709 / Act A1727] "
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


def verify_deal_room_coherence(
    req: DealRoomVerifyRequest,
    *,
    tenant_id: str = "default-tenant",
    store: TemporalGraphStore | None = None,
    ledger: AttestationLedger | None = None,
    record_telemetry: bool = True,
) -> DealRoomCoherenceReport:
    """
    Executes zero-token cross-document Deal-Room coherence analysis across `2..10`
    transaction documents with firewall protection, tenant-scoped PII vaulting,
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

        analyzed: list[_AnalyzedDoc] = []
        all_security_findings: list[DocumentSecurityFinding] = []
        packet_vault = ReversiblePIIVault(token_style="vault")
        total_orig_len = 0
        total_scrub_ms = 0.0
        agg_entity_counts: dict[str, int] = {}
        total_redactions = 0

        for raw_doc in req.documents:
            file_bytes = _decode_doc_bytes(raw_doc)
            sec_report = scan_document_security(
                document_id=raw_doc.doc_id,
                raw_text=raw_doc.raw_text,
                file_bytes=file_bytes,
                filename=raw_doc.filename,
            )
            all_security_findings.extend(sec_report.findings)

            table_text_lines: list[str] = []
            if file_bytes is not None:
                _, _, _, doc_tables, _ = extract_contract_paragraphs(
                    raw_text=sec_report.sanitized_text or raw_doc.raw_text,
                    file_bytes=file_bytes,
                    filename=raw_doc.filename,
                )
                for tbl in doc_tables:
                    for row in tbl.rows:
                        table_text_lines.append(" | ".join(row))
            for row in raw_doc.table_rows:
                if row:
                    table_text_lines.append(" | ".join(str(cell) for cell in row))

            combined_safe = sec_report.sanitized_text or (raw_doc.raw_text or "")
            if table_text_lines:
                combined_safe = (
                    f"{combined_safe}\n[TABLE_SCHEDULE]\n" + "\n".join(table_text_lines)
                ).strip()

            scrubbed_text, vault_summary = packet_vault.scrub(combined_safe)
            doc_scrub = scrub_malaysian_pii(combined_safe)
            total_orig_len += doc_scrub.original_length
            total_scrub_ms += vault_summary.scrub_latency_ms
            total_redactions += doc_scrub.redaction_count
            for ek, ev in doc_scrub.entity_counts.items():
                agg_entity_counts[ek] = agg_entity_counts.get(ek, 0) + ev

            ast_graph, _ = build_contract_ast(
                document_id=raw_doc.doc_id,
                raw_text=scrubbed_text or "[EMPTY_DOCUMENT]",
                token_style="vault",
            )
            role = classify_deal_room_role(raw_doc, combined_safe)
            notice_h, _, _ = _extract_vendor_windows(scrubbed_text)
            territorial_hints = [
                label
                for label, pat in _TERRITORIAL_HINT_PATTERNS
                if pat.search(scrubbed_text)
            ]
            cap_myr = _extract_liability_cap_myr(scrubbed_text)
            table_rm: list[float] = []
            for row in raw_doc.table_rows:
                table_rm.extend(_extract_rm_amounts(" ".join(str(c) for c in row)))
            if not table_rm and table_text_lines:
                table_rm = _extract_rm_amounts("\n".join(table_text_lines))
            all_rm = _extract_rm_amounts(scrubbed_text)

            analyzed.append(
                _AnalyzedDoc(
                    doc_id=raw_doc.doc_id,
                    title=raw_doc.title or raw_doc.doc_id,
                    role=role,
                    sanitized_text=combined_safe,
                    scrubbed_text=scrubbed_text,
                    ast_graph=ast_graph,
                    notice_hours=notice_h,
                    territorial_hints=territorial_hints,
                    liability_cap_myr=cap_myr,
                    table_amounts_myr=table_rm,
                    all_rm_amounts=all_rm,
                    pii_scrub=doc_scrub,
                    security_findings=list(sec_report.findings),
                )
            )

        if packet_vault.token_map:
            packet_vault.persist_session(tenant_id, session_id)
        merged_pii = PIIScrubSummary(
            original_length=total_orig_len,
            masked_text="",
            redaction_count=total_redactions,
            placeholders={tok: "[VAULTED]" for tok in packet_vault.token_map},
            entity_counts=agg_entity_counts,
            scrub_latency_ms=round(total_scrub_ms, 4),
        )

        edges: list[DealRoomPrecedenceEdge] = []
        conflicts: list[DealRoomConflict] = []

        msas = [d for d in analyzed if d.role == "MSA"] or analyzed[:1]
        dpas = [d for d in analyzed if d.role in {"DPA", "SLA_SCHEDULE"}]
        subprocs = [d for d in analyzed if d.role == "SUBPROCESSOR_FLOWDOWN"]
        sows = [d for d in analyzed if d.role == "SOW_PRICING"]

        # ── 1. PRECEDENCE_INVERSION ──────────────────────────────────────
        for msa in msas:
            msa_low = msa.scrubbed_text.lower()
            msa_claims_priority = bool(
                _PRECEDENCE_TRIGGER_RE.search(msa.scrubbed_text)
            ) and any(
                kw in msa_low
                for kw in (
                    "dpa",
                    "data processing",
                    "sla",
                    "statutory compliance",
                    "addendum",
                    "schedule",
                )
            )
            msa_foreign_law = bool(_FOREIGN_GOVERNING_RE.search(msa.scrubbed_text))
            msa_low_cap = (
                msa.liability_cap_myr is not None
                and msa.liability_cap_myr < 1_000_000.0
            )
            for target_doc in dpas or [d for d in analyzed if d.doc_id != msa.doc_id]:
                msa_weaker_sla = (
                    msa.notice_hours is not None
                    and target_doc.notice_hours is not None
                    and msa.notice_hours > target_doc.notice_hours
                )
                is_inversion = msa_claims_priority and (
                    msa_weaker_sla or msa_low_cap or msa_foreign_law
                )
                if msa_claims_priority or target_doc.role == "DPA":
                    edges.append(
                        DealRoomPrecedenceEdge(
                            source_doc_id=msa.doc_id,
                            source_role=msa.role,
                            target_doc_id=target_doc.doc_id,
                            target_role=target_doc.role,
                            relation="TAKES_PRECEDENCE_OVER",
                            is_conflict=is_inversion,
                            summary=(
                                f"{msa.doc_id} claims commercial precedence over {target_doc.doc_id}"
                                if is_inversion
                                else f"{msa.doc_id} linked with {target_doc.doc_id}"
                            ),
                        )
                    )
                if is_inversion:
                    reasons: list[str] = []
                    if msa_weaker_sla:
                        reasons.append(
                            f"weaker notice SLA ({msa.notice_hours:g}h vs {target_doc.notice_hours:g}h)"
                        )
                    if msa_low_cap and msa.liability_cap_myr is not None:
                        reasons.append(
                            f"liability cap RM {msa.liability_cap_myr:,.0f} below Act 709 s. 9 RM 1,000,000 statutory exposure"
                        )
                    if msa_foreign_law:
                        reasons.append(
                            "foreign governing law purporting to override Malaysian statutory law"
                        )
                    st_ids = ["PDPA-2010-SEC-9-V2", "PDPA-2010-SEC-12B-V1"]
                    conflicts.append(
                        DealRoomConflict(
                            conflict_id=f"DR-PREC-{len(conflicts) + 1:03d}",
                            conflict_type="PRECEDENCE_INVERSION",
                            severity=RiskSeverity.CRITICAL,
                            source_doc_id=msa.doc_id,
                            target_doc_id=target_doc.doc_id,
                            source_clause_ref="Order of Precedence",
                            target_clause_ref=target_doc.role,
                            statutory_node_ids=st_ids,
                            source_span_ids=_span_ids_for(graph_store, st_ids),
                            description=(
                                f"{msa.doc_id} ranks above {target_doc.doc_id} via an Order of Precedence "
                                f"clause while introducing {'; '.join(reasons)}."
                            ),
                            remediation_en=(
                                "Order of Precedence Amendment: Notwithstanding anything in the MSA, the Malaysian DPA "
                                "and mandatory Malaysian statutory obligations (including Act 709 PDPA RM1,000,000 "
                                "exposure and non-waivable breach SLAs) shall prevail over any inconsistent MSA "
                                "liability cap, foreign governing-law clause, or notice delay."
                            ),
                            remediation_bm=(
                                "Pindaan Keutamaan Dokumen: Walau apa pun yang terkandung dalam MSA, Perjanjian Pemprosesan "
                                "Data (DPA) Malaysia dan obligasi berkanun mandatori Malaysia (termasuk pendedahan RM1,000,000 "
                                "Akta 709) hendaklah mengatasi sebarang had liabiliti atau undang-undang asing dalam MSA."
                            ),
                        )
                    )

        # ── 2. CROSS_CONTRACT_FLOWDOWN_GAP ───────────────────────────────
        upstream_blob = "\n".join(d.scrubbed_text for d in (dpas + msas)).lower()
        upstream_anchor = dpas[0] if dpas else msas[0]
        strict_h, strict_nodes, strict_desc = _strictest_notice_obligation(
            eff_regimes, envelope.resolved_bounds
        )

        for sub in subprocs:
            sub_low = sub.scrubbed_text.lower()
            edges.append(
                DealRoomPrecedenceEdge(
                    source_doc_id=upstream_anchor.doc_id,
                    source_role=upstream_anchor.role,
                    target_doc_id=sub.doc_id,
                    target_role=sub.role,
                    relation="FLOWS_DOWN_TO",
                    is_conflict=False,
                    summary=f"{upstream_anchor.doc_id} incident, transfer & audit duties flow down to {sub.doc_id}",
                )
            )
            gaps: list[str] = []
            gap_nodes = list(strict_nodes)
            max_allowed_sub_h = round(strict_h * 0.75, 2)

            if sub.notice_hours is None or sub.notice_hours > max_allowed_sub_h:
                actual_str = (
                    f"{sub.notice_hours:g}h"
                    if sub.notice_hours is not None
                    else "unspecified SLA"
                )
                gaps.append(
                    f"downstream notice window ({actual_str}) violates upstream {strict_desc} "
                    f"25% triage buffer (must be <= {max_allowed_sub_h:g}h)"
                )

            upstream_cross_border = any(
                kw in upstream_blob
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
                kw in sub_low
                for kw in (
                    "129",
                    "cbpdt",
                    "03/2025",
                    "adequacy agreement",
                    "binding corporate",
                    "contractual safeguard",
                )
            )
            if upstream_cross_border and not sub_has_adequacy:
                gaps.append(
                    "missing PDPA s. 129 / CBPDT Guideline No. 03/2025 cross-border adequacy flow-down"
                )
                for nid in ("PDPA-2010-SEC-129-V2", "PDPD-CBPDT-2025-03"):
                    if nid not in gap_nodes:
                        gap_nodes.append(nid)

            if "BNM_RMIT" in eff_regimes:
                sub_has_audit = (
                    any(
                        kw in sub_low
                        for kw in (
                            "regulator audit",
                            "bnm audit",
                            "right of audit",
                            "audit access",
                        )
                    )
                    and "no audit" not in sub_low
                    and "without customer audit" not in sub_low
                )
                sub_has_byok = (
                    any(
                        kw in sub_low
                        for kw in (
                            "byok",
                            "customer owns cryptographic key",
                            "client key ownership",
                        )
                    )
                    and "without" not in sub_low
                )
                if not sub_has_audit or not sub_has_byok:
                    gaps.append(
                        "missing BNM RMiT / Outsourcing regulator right-of-audit or Client BYOK cryptographic key flow-down"
                    )
                    if "BNM-OUTSOURCING-2019-V1" not in gap_nodes:
                        gap_nodes.append("BNM-OUTSOURCING-2019-V1")

            if (
                "ACT_864" in eff_regimes
                or "864" in upstream_blob
                or "public-sector" in upstream_blob
            ):
                sub_has_864 = (
                    "864" in sub_low or "public-sector vendor accountability" in sub_low
                )
                if not sub_has_864:
                    gaps.append(
                        "missing Data Sharing Act 2025 [Act 864] s. 17(1) public-sector third-party vendor duty flow-down"
                    )
                    if "ACT-864-SEC-17-V1" not in gap_nodes:
                        gap_nodes.append("ACT-864-SEC-17-V1")

            if gaps:
                edges[-1] = edges[-1].model_copy(update={"is_conflict": True})
                conflicts.append(
                    DealRoomConflict(
                        conflict_id=f"DR-FLOW-{len(conflicts) + 1:03d}",
                        conflict_type="CROSS_CONTRACT_FLOWDOWN_GAP",
                        severity=RiskSeverity.CRITICAL,
                        source_doc_id=upstream_anchor.doc_id,
                        target_doc_id=sub.doc_id,
                        source_clause_ref=upstream_anchor.role,
                        target_clause_ref=sub.role,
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
                    )
                )

        # ── 3. DEFINED_TERM_DRIFT ────────────────────────────────────────
        all_territories = {t for doc in analyzed for t in doc.territorial_hints}
        bio_excluding_docs = [
            doc for doc in analyzed if _BIOMETRIC_EXCLUSION_RE.search(doc.scrubbed_text)
        ]
        bio_compliant_docs = [
            doc
            for doc in analyzed
            if "biometric" in doc.scrubbed_text.lower()
            and not _BIOMETRIC_EXCLUSION_RE.search(doc.scrubbed_text)
        ]

        if bio_excluding_docs or len(all_territories) > 1:
            primary_a = bio_excluding_docs[0] if bio_excluding_docs else analyzed[0]
            primary_b = (
                bio_compliant_docs[0]
                if bio_compliant_docs
                else next(
                    (d for d in analyzed if d.doc_id != primary_a.doc_id), analyzed[-1]
                )
            )
            edges.append(
                DealRoomPrecedenceEdge(
                    source_doc_id=primary_a.doc_id,
                    source_role=primary_a.role,
                    target_doc_id=primary_b.doc_id,
                    target_role=primary_b.role,
                    relation="SHARES_DEFINITION_WITH",
                    is_conflict=True,
                    summary="Cross-document definition or territorial jurisdiction drift detected",
                )
            )
            drift_reasons: list[str] = []
            drift_nodes: list[str] = []
            if bio_excluding_docs:
                drift_reasons.append(
                    f"{primary_a.doc_id} excludes biometric data from 'Personal Data', conflicting "
                    f"with Act A1727 sensitive personal data scope in {primary_b.doc_id}"
                )
                drift_nodes.append("PDPA-2010-SEC-9-V2")
            if len(all_territories) > 1:
                drift_reasons.append(
                    f"conflicting territorial jurisdictions referenced across packet ({', '.join(sorted(all_territories))})"
                )
                for tid in ("EA-1955-SEC-60A-V1", "SABAH-CAP67-SEC-104-V1"):
                    if tid not in drift_nodes:
                        drift_nodes.append(tid)

            conflicts.append(
                DealRoomConflict(
                    conflict_id=f"DR-TERM-{len(conflicts) + 1:03d}",
                    conflict_type="DEFINED_TERM_DRIFT",
                    severity=RiskSeverity.HIGH,
                    source_doc_id=primary_a.doc_id,
                    target_doc_id=primary_b.doc_id,
                    source_clause_ref="Definitions / Jurisdiction",
                    target_clause_ref="Definitions / Scope",
                    statutory_node_ids=drift_nodes,
                    source_span_ids=_span_ids_for(graph_store, drift_nodes),
                    description="; ".join(drift_reasons) + ".",
                    remediation_en=(
                        "Harmonized Statutory Definitions: Align 'Personal Data' across all deal-room "
                        "instruments with Act 709 / Act A1727 (explicitly including biometric data as Sensitive "
                        "Personal Data) and explicitly harmonize state/federal territorial scope across schedules."
                    ),
                    remediation_bm=(
                        "Penyelarasan Tafsiran Berkanun: Selaraskan takrifan 'Data Peribadi' merentasi semua dokumen "
                        "mengikut Akta 709 / Akta A1727 (termasuk data biometrik) serta nyatakan bidang kuasa wilayah "
                        "secara konsisten."
                    ),
                )
            )

        # ── 4. SPLIT_CONSIDERATION_FISCAL_TRAP ───────────────────────────
        has_any_stamp_clause = any(
            bool(c.extracted_metrics.get("stamp_duty_mentioned"))
            for d in analyzed
            for c in d.ast_graph.clauses
        )
        for sow in sows:
            edges.append(
                DealRoomPrecedenceEdge(
                    source_doc_id=sow.doc_id,
                    source_role=sow.role,
                    target_doc_id=msas[0].doc_id,
                    target_role=msas[0].role,
                    relation="SCHEDULES_CONSIDERATION_FOR",
                    is_conflict=False,
                    summary=f"{sow.doc_id} schedules consideration and fiscal terms for {msas[0].doc_id}",
                )
            )
            sow_low = sow.scrubbed_text.lower()
            amounts = sow.table_amounts_myr or sow.all_rm_amounts
            sub_10k_amounts = [val for val in amounts if 0.0 < val <= 10_000.0]
            split_sum = sum(sub_10k_amounts)
            max_single = max(amounts) if amounts else 0.0
            consolidated_claimed = any(
                kw in sow_low
                for kw in (
                    "consolidated e-invoice",
                    "monthly consolidated",
                    "consolidated myinvois",
                    "e-invois disatukan",
                    "split monthly",
                )
            )
            split_myinvois_trap = (
                consolidated_claimed
                and (
                    len(sub_10k_amounts) >= 2
                    and split_sum > 10_000.0
                    or max_single > 10_000.0
                )
                and eff_date >= date(2026, 1, 1)
            )
            missing_sdsas = (
                ("ACT_378" in eff_regimes or not has_any_stamp_clause)
                and not has_any_stamp_clause
                and eff_date >= date(2026, 1, 1)
            )

            if split_myinvois_trap or missing_sdsas:
                edges[-1] = edges[-1].model_copy(update={"is_conflict": True})
                f_reasons: list[str] = []
                f_nodes: list[str] = []
                if split_myinvois_trap:
                    f_reasons.append(
                        f"{sow.doc_id} splits sub-RM10,000 tranches ({', '.join(f'RM {x:,.0f}' for x in sub_10k_amounts)}) "
                        f"totalling > RM 10,000 for monthly consolidated MyInvois e-invoicing contrary to Act 53 s. 82C"
                    )
                    f_nodes.extend(["ACT-53-MYINVOIS-10K-V1", "ACT-53-SEC-120-1D-V1"])
                if missing_sdsas:
                    f_reasons.append(
                        "principal MSA and subsidiary SOW omit Act 378 SDSAS 30-day stamp duty responsibility (s. 52 inadmissibility risk)"
                    )
                    f_nodes.extend(["ACT-378-SDSAS-2026-V1", "ACT-378-SEC-52-V1"])

                conflicts.append(
                    DealRoomConflict(
                        conflict_id=f"DR-FISC-{len(conflicts) + 1:03d}",
                        conflict_type="SPLIT_CONSIDERATION_FISCAL_TRAP",
                        severity=RiskSeverity.HIGH,
                        source_doc_id=sow.doc_id,
                        target_doc_id=msas[0].doc_id,
                        source_clause_ref="Schedule / Pricing Table",
                        target_clause_ref="Principal Consideration",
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
            extracted_notice_hours=d.notice_hours,
            territorial_hints=d.territorial_hints,
            liability_cap_myr=d.liability_cap_myr,
            table_amounts_myr=d.table_amounts_myr,
            pii_redactions=d.pii_scrub.redaction_count,
            security_findings_count=len(d.security_findings),
        )
        for d in analyzed
    ]

    rem_en = (
        "Deal-room coherence passed with zero cross-contract precedence, flow-down, definition, or fiscal traps."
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
        precedence_edges=edges,
        conflicts=conflicts,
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
