"""Post-signing Malaysian ObligationAutomaton, 16-state Act 388 s. 54 calendar & .ics runtime."""

from __future__ import annotations

from lexgraph_lah.runtime.automaton import (
    apply_obligation_event,
    verify_obligation_receipt_chain,
)
from lexgraph_lah.runtime.calendar_my import (
    MYT_TZ,
    DeadlineComputation,
    compute_statutory_deadline,
    to_myt,
)
from lexgraph_lah.runtime.compiler import (
    compile_obligations,
    compute_obligations_state_hash,
)
from lexgraph_lah.runtime.holidays_data import MALAYSIA_TERRITORIES, normalize_territory
from lexgraph_lah.runtime.ics_exporter import export_obligations_ics, fold_ics_line
from lexgraph_lah.runtime.models import (
    ConcurrencyConflictError,
    DuplicateObligationEventError,
    ExecutableObligation,
    NonMonotonicClockError,
    ObligationEvent,
    ObligationEventType,
    ObligationKind,
    ObligationLedgerRecord,
    ObligationState,
    TransitionDelta,
    TransitionReceipt,
)
from lexgraph_lah.runtime.store import (
    InMemoryObligationBackend,
    ObligationStore,
    default_obligation_store,
)
from lexgraph_lah.runtime.store_pg import PostgresObligationBackend
from lexgraph_lah.runtime.store_sql import SQLiteObligationBackend

__all__ = [
    "MALAYSIA_TERRITORIES",
    "MYT_TZ",
    "ConcurrencyConflictError",
    "DeadlineComputation",
    "DuplicateObligationEventError",
    "ExecutableObligation",
    "InMemoryObligationBackend",
    "NonMonotonicClockError",
    "ObligationEvent",
    "ObligationEventType",
    "ObligationKind",
    "ObligationLedgerRecord",
    "ObligationState",
    "ObligationStore",
    "PostgresObligationBackend",
    "SQLiteObligationBackend",
    "TransitionDelta",
    "TransitionReceipt",
    "apply_obligation_event",
    "compile_obligations",
    "compute_obligations_state_hash",
    "compute_statutory_deadline",
    "default_obligation_store",
    "export_obligations_ics",
    "fold_ics_line",
    "normalize_territory",
    "to_myt",
    "verify_obligation_receipt_chain",
]
