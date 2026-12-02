"""Multi-Document Deal-Room Coherence DAG & Minimal Unsatisfiable Conflict Core Package."""

from __future__ import annotations

from lexgraph_lah.deal_room.conflict_solver import (
    compute_minimal_unsat_core,
    get_fintech_5doc_deal_room_packet,
    get_sample_deal_room_packet,
    verify_deal_room_coherence,
)
from lexgraph_lah.deal_room.ingestor import (
    classify_deal_room_role,
    extract_deal_room_docs_from_zip,
    extract_defined_terms,
    ingest_deal_room_packet,
    normalize_defined_term,
)
from lexgraph_lah.deal_room.models import (
    AnalyzedDealDoc,
    ConflictWitness,
    ConflictWitnessStep,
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
)
from lexgraph_lah.deal_room.precedence_dag import (
    EffectiveDocTerms,
    PrecedenceDAG,
    build_precedence_dag,
)
from lexgraph_lah.deal_room.store import (
    DealRoomStore,
    DealRoomStoreBackend,
    InMemoryDealRoomBackend,
    PostgresDealRoomBackend,
    SQLiteDealRoomBackend,
    default_deal_room_store,
)

__all__ = [
    "AnalyzedDealDoc",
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
    "DealRoomStore",
    "DealRoomStoreBackend",
    "DealRoomVerifyRequest",
    "DefinedTermEntry",
    "EffectiveDocTerms",
    "InMemoryDealRoomBackend",
    "PostgresDealRoomBackend",
    "PrecedenceDAG",
    "SQLiteDealRoomBackend",
    "build_precedence_dag",
    "classify_deal_room_role",
    "compute_minimal_unsat_core",
    "default_deal_room_store",
    "extract_deal_room_docs_from_zip",
    "extract_defined_terms",
    "get_fintech_5doc_deal_room_packet",
    "get_sample_deal_room_packet",
    "ingest_deal_room_packet",
    "normalize_defined_term",
    "verify_deal_room_coherence",
]
