"""Pydantic domain models for post-signing ObligationAutomaton & CAS ledger."""

from __future__ import annotations

from datetime import UTC, date, datetime
from typing import Literal

from pydantic import BaseModel, Field

ObligationKind = Literal[
    "EXECUTION_STAMP_SDSAS_30D",
    "INCIDENT_BNM_2H",
    "INCIDENT_BNM_1H",  # only in ledgers written before the limit was corrected
    "INCIDENT_NACSA_6H",
    "INCIDENT_NACSA_14D_FULL",
    "INCIDENT_PDPA_72H",
    "INCIDENT_DATA_SUBJECT_7D",
    "NCII_ANNUAL_RISK_ASSESSMENT",
    "NCII_BIENNIAL_AUDIT",
    "MYINVOIS_72H_CANCEL_WINDOW",
    "PDPA_2Y_BREACH_REGISTER",
    # Only in older ledgers: no law sets these two.
    "MACC_ANNUAL_TRUST_AUDIT",
    "HORIZON_CUTOVER_REVIEW",
]

ObligationState = Literal[
    "DORMANT",
    "ARMED",
    "DUE_SOON",
    "ACT_388_HOLIDAY_EXTENDED",
    "SATISFIED",
    "BREACHED_OVERDUE",
    "BREACHED_LATE_ATTESTED",
    "SUPERSEDED",
]

ObligationEventType = Literal[
    "CONTRACT_SIGNED",
    "INCIDENT_DECLARED",
    "INVOICE_VALIDATED",
    "INVOICE_REJECTED",  # an older name for the same event
    "EVIDENCE_ATTESTED",
    "CLOCK_TICK",
    "GAZETTE_APPLIED",
]


class ConcurrencyConflictError(RuntimeError):
    """Raised on compare-and-swap (CAS) version mismatch in ObligationStore."""


class DuplicateObligationEventError(RuntimeError):
    """Raised when replaying an event_id already recorded in ObligationLedgerRecord."""


class NonMonotonicClockError(ValueError):
    """Raised when CLOCK_TICK occurred_at precedes the latest receipt timestamp."""


class ExecutableObligation(BaseModel):
    """Single deterministic post-signing statutory obligation node."""

    obligation_id: str
    kind: ObligationKind
    regime_code: str
    title_en: str
    title_bm: str
    trigger_event: Literal[
        "CONTRACT_SIGNED", "INCIDENT_DECLARED", "INVOICE_VALIDATED", "INVOICE_REJECTED"
    ]
    duration_amount: int
    duration_unit: Literal["hours", "days", "years"]
    state: ObligationState = "DORMANT"
    triggered_at: datetime | None = None
    raw_due_at: datetime | None = None
    effective_due_at: datetime | None = None
    rolled_over: bool = False
    rollover_reasons: list[str] = Field(default_factory=list)
    evidence_sha256: str | None = None
    late_by_seconds: int = 0
    gazette_ref: str | None = None
    statutory_citation: str
    span_ids: list[str] = Field(default_factory=list)


class ObligationEvent(BaseModel):
    """Discrete typed input event advancing the Mealy ObligationAutomaton."""

    event_id: str
    event_type: ObligationEventType
    occurred_at: datetime
    target_obligation_ids: list[str] = Field(default_factory=list)
    target_regimes: list[str] = Field(default_factory=list)
    evidence_sha256: str | None = None
    gazette_ref: str | None = None
    extra_holidays: list[date] = Field(default_factory=list)


class TransitionDelta(BaseModel):
    """Single obligation state change emitted inside a signed TransitionReceipt."""

    obligation_id: str
    kind: ObligationKind
    from_state: ObligationState
    to_state: ObligationState
    effective_due_at: datetime | None = None
    late_by_seconds: int = 0


class TransitionReceipt(BaseModel):
    """Hash-chained & Ed25519-signed receipt for one automaton transition."""

    seq: int
    event_id: str
    event_type: ObligationEventType
    occurred_at: datetime
    prev_state_hash: str
    new_state_hash: str
    prev_chain_hash: str
    chain_hash: str
    signature_b64: str
    signing_key_id: str
    deltas: list[TransitionDelta] = Field(default_factory=list)


class ObligationLedgerRecord(BaseModel):
    """Tenant-isolated persisted ObligationAutomaton state with CAS version."""

    ledger_id: str
    tenant_id: str = "default-tenant"
    document_id: str
    territory: str = "W.P. Kuala Lumpur"
    weekend_override: Literal["auto", "fri_sat", "sat_sun"] = "auto"
    as_of_date: date
    version: int = 1
    state_hash: str
    chain_tip_hash: str
    obligations: list[ExecutableObligation] = Field(default_factory=list)
    receipts: list[TransitionReceipt] = Field(default_factory=list)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
