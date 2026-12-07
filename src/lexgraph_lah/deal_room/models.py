"""Deal-Room domain models and internal analysis dataclasses."""

from __future__ import annotations

from dataclasses import dataclass, field

from lexgraph_lah.deal_room.round_diff_models import (
    ClauseRoundDelta,
    ConcessionMargin,
    DealRoomRoundDiffReport,
    DealRoomRoundDiffRequest,
    EvasionKind,
    EvasionWitness,
    PersistedClauseSnapshot,
    RoundDeltaClassification,
    SignOffAuthority,
    SignOffAuthorityRequirement,
    SignOffMatrix,
    SignOffMemoPayload,
)
from lexgraph_lah.schemas.domain import (
    ConflictWitness,
    ConflictWitnessStep,
    ContractASTGraph,
    DealRoomCoherenceReport,
    DealRoomConflict,
    DealRoomConflictType,
    DealRoomDocRole,
    DealRoomDocumentInput,
    DealRoomDocumentSummary,
    DealRoomEdgeRelation,
    DealRoomPacketListResponse,
    DealRoomPacketRecord,
    DealRoomPacketSummary,
    DealRoomPrecedenceEdge,
    DealRoomVerifyRequest,
    DefinedTermEntry,
    DocumentSecurityFinding,
    PIIScrubSummary,
)


@dataclass
class AnalyzedDealDoc:
    """Normalized, firewall-scanned, and PII-vaulted Deal-Room document representation."""

    doc_id: str
    title: str
    role: DealRoomDocRole
    sanitized_text: str
    scrubbed_text: str
    ast_graph: ContractASTGraph
    notice_hours: float | None
    territorial_hints: list[str]
    foreign_seats: list[str]
    liability_cap_myr: float | None
    table_amounts_myr: list[float]
    all_rm_amounts: list[float]
    defined_terms: list[DefinedTermEntry]
    pii_scrub: PIIScrubSummary
    security_findings: list[DocumentSecurityFinding] = field(default_factory=list)


__all__ = [
    "AnalyzedDealDoc",
    "ClauseRoundDelta",
    "ConcessionMargin",
    "ConflictWitness",
    "ConflictWitnessStep",
    "DealRoomCoherenceReport",
    "DealRoomConflict",
    "DealRoomConflictType",
    "DealRoomDocRole",
    "DealRoomDocumentInput",
    "DealRoomDocumentSummary",
    "DealRoomEdgeRelation",
    "DealRoomPacketListResponse",
    "DealRoomPacketRecord",
    "DealRoomPacketSummary",
    "DealRoomPrecedenceEdge",
    "DealRoomRoundDiffReport",
    "DealRoomRoundDiffRequest",
    "DealRoomVerifyRequest",
    "DefinedTermEntry",
    "EvasionKind",
    "EvasionWitness",
    "PersistedClauseSnapshot",
    "RoundDeltaClassification",
    "SignOffAuthority",
    "SignOffAuthorityRequirement",
    "SignOffMatrix",
    "SignOffMemoPayload",
]
