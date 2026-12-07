"""Pydantic schemas for Multi-Round Deal-Room Convergence & Sign-Off Gate."""

from __future__ import annotations

from datetime import date
from typing import Any, Literal

from pydantic import BaseModel, Field

from lexgraph_lah.schemas.domain import (
    DEFAULT_LEGAL_DISCLAIMER,
    AttestationLedgerRecord,
    ClauseAudit,
    ComplianceAttestationManifest,
    DealRoomDocRole,
    DealRoomDocumentInput,
    DocumentSecurityFinding,
    PIIScrubSummary,
    RiskSeverity,
    TelemetrySummary,
    TerritorialScope,
)

RoundDeltaClassification = Literal[
    "CONVERGED_COMPLIANT",
    "DIRECT_DEONTIC_REGRESSION",
    "CROSS_DOCUMENT_EVASION",
    "PLAYBOOK_CONCESSION_WITHIN_FLOOR",
    "STALLED_UNRESOLVED",
]
SignOffAuthority = Literal[
    "AUTO_APPROVE",
    "DPO_ACT_709",
    "CISO_ACT_854",
    "BNM_RMIT_RISK",
    "COMPANY_SECRETARY_ACT_777",
    "GENERAL_COUNSEL_PLAYBOOK_EXCEPTION",
    "HARD_BLOCK_STATUTORY_FLOOR",
]
EvasionKind = Literal[
    "CLAUSE_RELOCATION",
    "SIDE_LETTER_OVERRIDE",
    "SPLIT_CONSIDERATION",
    "DEFINED_TERM_DRIFT",
    "PRECEDENCE_INVERSION",
    "FLOWDOWN_EVASION",
    "TERRITORIAL_SPLIT",
]


class PersistedClauseSnapshot(BaseModel):
    doc_id: str
    doc_role: DealRoomDocRole
    title: str = ""
    clause_id: str
    heading: str = ""
    section_type: str = "OPERATIVE"
    scrubbed_text: str
    ast_fingerprint: str
    extracted_metrics: dict[str, Any] = Field(default_factory=dict)
    table_rows: list[list[str]] = Field(default_factory=list)
    notice_hours: float | None = None
    full_report_days: float | None = None
    liability_cap_myr: float | None = None
    foreign_seats: list[str] = Field(default_factory=list)
    territorial_hints: list[str] = Field(default_factory=list)
    shadow_trap_count: int = 0
    narrow_trap_count: int = 0


class ConcessionMargin(BaseModel):
    metric_key: str
    regime_id: str
    doc_id: str
    clause_id: str
    unit: str
    direction: Literal["max_cap", "min_floor"]
    baseline_value: float | None = None
    current_value: float
    preferred_value: float | None = None
    fallback_value: float | None = None
    statutory_floor: float
    concession_headroom: float
    headroom_pct: float
    status: Literal["WITHIN_PREFERRED", "WITHIN_FALLBACK", "AT_FLOOR", "BREACHED_FLOOR"]
    citation: str = ""


class EvasionWitness(BaseModel):
    witness_id: str
    evasion_kind: EvasionKind
    breach_key: str
    remediated_doc_id: str
    remediated_clause_id: str
    evading_doc_id: str
    evading_clause_id: str
    precedence_path: list[str] = Field(default_factory=list)
    minimal_unsat_core_doc_ids: list[str] = Field(default_factory=list)
    statutory_node_ids: list[str] = Field(default_factory=list)
    source_span_ids: list[str] = Field(default_factory=list)
    explanation: str


class ClauseRoundDelta(BaseModel):
    delta_id: str
    classification: RoundDeltaClassification
    severity: RiskSeverity
    doc_id: str
    doc_role: DealRoomDocRole
    clause_id: str
    heading: str = ""
    baseline_fingerprint: str | None = None
    incoming_fingerprint: str | None = None
    breach_keys: list[str] = Field(default_factory=list)
    statutory_node_ids: list[str] = Field(default_factory=list)
    deontic_modality: str = "OBLIGATION"
    summary: str
    baseline_excerpt: str = ""
    incoming_excerpt: str = ""
    concession_headroom: float | None = None
    evasion_witness_id: str | None = None
    remediation_en: str = ""
    remediation_bm: str = ""


class SignOffAuthorityRequirement(BaseModel):
    authority: SignOffAuthority
    status: Literal["APPROVED", "REQUIRED", "BLOCKED"]
    reasons: list[str] = Field(default_factory=list)
    statutory_node_ids: list[str] = Field(default_factory=list)


class SignOffMatrix(BaseModel):
    required_authorities: list[SignOffAuthority] = Field(default_factory=list)
    requirements: list[SignOffAuthorityRequirement] = Field(default_factory=list)
    is_hard_blocked: bool = False
    can_execute: bool = True
    auto_approved: bool = False
    summary_en: str
    summary_bm: str


class DealRoomRoundDiffRequest(BaseModel):
    baseline_packet_id: str | None = None
    incoming_packet_id: str | None = None
    baseline_documents: list[DealRoomDocumentInput] | None = None
    incoming_documents: list[DealRoomDocumentInput] | None = None
    as_of_date: date | None = None
    territorial_scope: TerritorialScope = TerritorialScope.ALL_MALAYSIA
    regimes: list[str] | None = None
    audit_session_id: str | None = None


class DealRoomRoundDiffReport(BaseModel):
    baseline_packet_id: str
    incoming_packet_id: str
    as_of_date: date
    territorial_scope: TerritorialScope
    regimes_evaluated: list[str] = Field(default_factory=list)
    audit_session_id: str
    convergence_score: float
    summary_counts: dict[str, int] = Field(default_factory=dict)
    clause_deltas: list[ClauseRoundDelta] = Field(default_factory=list)
    evasion_witnesses: list[EvasionWitness] = Field(default_factory=list)
    advisories: list[ClauseAudit] = Field(default_factory=list)
    signoff_matrix: SignOffMatrix
    concession_margins: list[ConcessionMargin] = Field(default_factory=list)
    baseline_conflict_count: int = 0
    incoming_conflict_count: int = 0
    pii_token_consistency_verified: bool = True
    pii_scrub_summary: PIIScrubSummary
    security_findings: list[DocumentSecurityFinding] = Field(default_factory=list)
    manifest_id: str
    attestation_manifest: ComplianceAttestationManifest
    attestation_record: AttestationLedgerRecord
    telemetry: TelemetrySummary
    disclaimer: str = DEFAULT_LEGAL_DISCLAIMER


class SignOffMemoPayload(BaseModel):
    packet_id: str
    baseline_packet_id: str | None = None
    round_number: int = 1
    as_of_date: date
    territorial_scope: TerritorialScope
    regimes_evaluated: list[str] = Field(default_factory=list)
    signoff_matrix: SignOffMatrix
    concession_margins: list[ConcessionMargin] = Field(default_factory=list)
    evasion_witnesses: list[EvasionWitness] = Field(default_factory=list)
    convergence_score: float = 1.0
    bilingual_executive_summary_en: str
    bilingual_executive_summary_bm: str
    pii_rehydrated: bool = False
    manifest_id: str
    attestation_record: AttestationLedgerRecord
    output_sha256: str
