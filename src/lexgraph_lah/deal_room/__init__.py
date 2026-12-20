"""Multi-Document Deal-Room Coherence DAG & Minimal Unsatisfiable Conflict Core Package."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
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
        ClauseRoundDelta,
        ConcessionMargin,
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
        DealRoomRoundDiffReport,
        DealRoomRoundDiffRequest,
        DealRoomVerifyRequest,
        DefinedTermEntry,
        EvasionKind,
        EvasionWitness,
        PersistedClauseSnapshot,
        RoundDeltaClassification,
        SignOffAuthority,
        SignOffAuthorityRequirement,
        SignOffMatrix,
        SignOffMemoPayload,
    )
    from lexgraph_lah.deal_room.precedence_dag import (
        EffectiveDocTerms,
        PrecedenceDAG,
        build_precedence_dag,
    )
    from lexgraph_lah.deal_room.round_diff import (
        DealRoomRoundDiffSolver,
        diff_deal_room_rounds,
    )
    from lexgraph_lah.deal_room.round_diff_presets import (
        get_fintech_corguar_round_diff_preset,
    )
    from lexgraph_lah.deal_room.round_diff_snapshots import (
        build_clause_snapshots,
        compute_clause_fingerprint,
    )
    from lexgraph_lah.deal_room.signoff_gate import (
        SignOffMatrixResolver,
        compute_clause_concession_headroom,
        compute_concession_margins,
        resolve_signoff_matrix,
    )
    from lexgraph_lah.deal_room.store import (
        DealRoomStore,
        DealRoomStoreBackend,
        InMemoryDealRoomBackend,
        PostgresDealRoomBackend,
        SQLiteDealRoomBackend,
        default_deal_room_store,
    )

_EXPORTS_RAW = {
    "conflict_solver": "compute_minimal_unsat_core get_fintech_5doc_deal_room_packet get_sample_deal_room_packet verify_deal_room_coherence",
    "ingestor": "classify_deal_room_role extract_deal_room_docs_from_zip extract_defined_terms ingest_deal_room_packet normalize_defined_term",
    "models": "AnalyzedDealDoc ClauseRoundDelta ConcessionMargin ConflictWitness ConflictWitnessStep DealRoomCoherenceReport DealRoomConflict DealRoomConflictType DealRoomDocRole DealRoomDocumentInput DealRoomDocumentSummary DealRoomEdgeRelation DealRoomPacketListResponse DealRoomPacketRecord DealRoomPacketSummary DealRoomPrecedenceEdge DealRoomRoundDiffReport DealRoomRoundDiffRequest DealRoomVerifyRequest DefinedTermEntry EvasionKind EvasionWitness PersistedClauseSnapshot RoundDeltaClassification SignOffAuthority SignOffAuthorityRequirement SignOffMatrix SignOffMemoPayload",
    "precedence_dag": "EffectiveDocTerms PrecedenceDAG build_precedence_dag",
    "round_diff": "DealRoomRoundDiffSolver diff_deal_room_rounds",
    "round_diff_presets": "get_fintech_corguar_round_diff_preset",
    "round_diff_snapshots": "build_clause_snapshots compute_clause_fingerprint",
    "signoff_gate": "SignOffMatrixResolver compute_clause_concession_headroom compute_concession_margins resolve_signoff_matrix",
    "store": "DealRoomStore DealRoomStoreBackend InMemoryDealRoomBackend PostgresDealRoomBackend SQLiteDealRoomBackend default_deal_room_store",
}
_LAZY = {
    name: f"lexgraph_lah.deal_room.{sub}"
    for sub, raw in _EXPORTS_RAW.items()
    for name in raw.split()
}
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
    "DealRoomRoundDiffSolver",
    "DealRoomStore",
    "DealRoomStoreBackend",
    "DealRoomVerifyRequest",
    "DefinedTermEntry",
    "EffectiveDocTerms",
    "EvasionKind",
    "EvasionWitness",
    "InMemoryDealRoomBackend",
    "PersistedClauseSnapshot",
    "PostgresDealRoomBackend",
    "PrecedenceDAG",
    "RoundDeltaClassification",
    "SQLiteDealRoomBackend",
    "SignOffAuthority",
    "SignOffAuthorityRequirement",
    "SignOffMatrix",
    "SignOffMatrixResolver",
    "SignOffMemoPayload",
    "build_clause_snapshots",
    "build_precedence_dag",
    "classify_deal_room_role",
    "compute_clause_concession_headroom",
    "compute_clause_fingerprint",
    "compute_concession_margins",
    "compute_minimal_unsat_core",
    "default_deal_room_store",
    "diff_deal_room_rounds",
    "extract_deal_room_docs_from_zip",
    "extract_defined_terms",
    "get_fintech_5doc_deal_room_packet",
    "get_fintech_corguar_round_diff_preset",
    "get_sample_deal_room_packet",
    "ingest_deal_room_packet",
    "normalize_defined_term",
    "resolve_signoff_matrix",
    "verify_deal_room_coherence",
]


def __getattr__(name: str) -> Any:
    mod = _LAZY.get(name)
    if mod is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    val = getattr(importlib.import_module(mod), name)
    globals()[name] = val
    return val
