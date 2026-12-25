"""Immutable Mealy ObligationAutomaton with SHA-256 + Ed25519 receipt chaining."""

from __future__ import annotations

import base64
import hashlib
from datetime import UTC, datetime

from lexgraph_lah.runtime.calendar_my import compute_statutory_deadline, to_myt
from lexgraph_lah.runtime.compiler import compute_obligations_state_hash
from lexgraph_lah.runtime.models import (
    DuplicateObligationEventError,
    NonMonotonicClockError,
    ObligationEvent,
    ObligationLedgerRecord,
    ObligationState,
    TransitionDelta,
    TransitionReceipt,
)
from lexgraph_lah.runtime.receipts import (
    compute_receipt_chain_hash,
    verify_obligation_receipt_chain,
)
from lexgraph_lah.security.attestation_ledger import (
    AttestationSigner,
    default_attestation_ledger,
)

# The events that start a period -> the event each one stands for.
_STARTS = {
    "CONTRACT_SIGNED": "CONTRACT_SIGNED",
    "INCIDENT_DECLARED": "INCIDENT_DECLARED",
    "INVOICE_VALIDATED": "INVOICE_VALIDATED",
    "INVOICE_REJECTED": "INVOICE_VALIDATED",
}


def apply_obligation_event(
    record: ObligationLedgerRecord,
    event: ObligationEvent,
    *,
    signer: AttestationSigner | None = None,
    updated_at: datetime | None = None,
) -> tuple[ObligationLedgerRecord, TransitionReceipt]:
    """Applies one discrete event purely without mutating `record`, returning signed receipt."""
    eff_signer = signer or default_attestation_ledger.signer
    prev_state_hash = record.state_hash
    prev_chain_hash = record.chain_tip_hash
    occurred_myt = to_myt(event.occurred_at)
    extra_hols = set(event.extra_holidays)
    ev_type = event.event_type

    if any(r.event_id == event.event_id for r in record.receipts):
        raise DuplicateObligationEventError(
            f"Duplicate obligation event_id '{event.event_id}' already recorded."
        )
    if ev_type == "CLOCK_TICK" and record.receipts:
        latest_ts = max(to_myt(r.occurred_at) for r in record.receipts)
        if occurred_myt < latest_ts:
            raise NonMonotonicClockError(
                f"CLOCK_TICK {occurred_myt.isoformat()} precedes latest receipt {latest_ts.isoformat()}."
            )

    updated_obs = [o.model_copy(deep=True) for o in record.obligations]
    deltas: list[TransitionDelta] = []

    for ob in updated_obs:
        old_state: ObligationState = ob.state
        if ev_type in _STARTS:
            if _STARTS[ob.trigger_event] == _STARTS[ev_type] and ob.state == "DORMANT":
                dl = compute_statutory_deadline(
                    occurred_myt,
                    amount=ob.duration_amount,
                    unit=ob.duration_unit,
                    territory=record.territory,
                    weekend_override=record.weekend_override,
                    extra_holidays=extra_hols,
                )
                ob.state = "ACT_388_HOLIDAY_EXTENDED" if dl.rolled_over else "ARMED"
                ob.triggered_at = dl.trigger_at
                ob.raw_due_at = dl.raw_due_at
                ob.effective_due_at = dl.effective_due_at
                ob.rolled_over = dl.rolled_over
                ob.rollover_reasons = list(dl.rollover_reasons)
        elif ev_type == "EVIDENCE_ATTESTED":
            targeted = (
                not event.target_obligation_ids
                or ob.obligation_id in event.target_obligation_ids
                or ob.kind in event.target_obligation_ids
            )
            if targeted and ob.state in {
                "ARMED",
                "DUE_SOON",
                "ACT_388_HOLIDAY_EXTENDED",
            }:
                ob.evidence_sha256 = (
                    event.evidence_sha256
                    or hashlib.sha256(event.event_id.encode("utf-8")).hexdigest()
                )
                if (
                    ob.effective_due_at is not None
                    and occurred_myt > ob.effective_due_at
                ):
                    ob.state = "BREACHED_LATE_ATTESTED"
                    ob.late_by_seconds = int(
                        (occurred_myt - ob.effective_due_at).total_seconds()
                    )
                else:
                    ob.state = "SATISFIED"
                    ob.late_by_seconds = 0
        elif ev_type == "CLOCK_TICK":
            if (
                ob.state in {"ARMED", "DUE_SOON", "ACT_388_HOLIDAY_EXTENDED"}
                and ob.effective_due_at is not None
                and ob.triggered_at is not None
            ):
                if occurred_myt > ob.effective_due_at:
                    ob.state = "BREACHED_OVERDUE"
                else:
                    total_s = max(
                        1.0, (ob.effective_due_at - ob.triggered_at).total_seconds()
                    )
                    rem_s = (ob.effective_due_at - occurred_myt).total_seconds()
                    if rem_s <= total_s * 0.25:
                        ob.state = "DUE_SOON"
        elif ev_type == "GAZETTE_APPLIED":
            matched = (
                (not event.target_obligation_ids and not event.target_regimes)
                or ob.obligation_id in event.target_obligation_ids
                or ob.kind in event.target_obligation_ids
                or ob.regime_code in event.target_regimes
            )
            if matched and ob.state not in {
                "SATISFIED",
                "SUPERSEDED",
                "BREACHED_OVERDUE",
                "BREACHED_LATE_ATTESTED",
            }:
                ob.state = "SUPERSEDED"
                ob.gazette_ref = event.gazette_ref

        if ob.state != old_state:
            deltas.append(
                TransitionDelta(
                    obligation_id=ob.obligation_id,
                    kind=ob.kind,
                    from_state=old_state,
                    to_state=ob.state,
                    effective_due_at=ob.effective_due_at,
                    late_by_seconds=ob.late_by_seconds,
                )
            )

    new_state_hash = compute_obligations_state_hash(updated_obs)
    seq = len(record.receipts) + 1
    chain_hash = compute_receipt_chain_hash(
        seq=seq,
        event_id=event.event_id,
        event_type=ev_type,
        occurred_at=occurred_myt,
        prev_state_hash=prev_state_hash,
        new_state_hash=new_state_hash,
        prev_chain_hash=prev_chain_hash,
        deltas=deltas,
    )
    sig_b64 = base64.b64encode(eff_signer.sign(chain_hash.encode("ascii"))).decode(
        "ascii"
    )
    receipt = TransitionReceipt(
        seq=seq,
        event_id=event.event_id,
        event_type=ev_type,
        occurred_at=occurred_myt,
        prev_state_hash=prev_state_hash,
        new_state_hash=new_state_hash,
        prev_chain_hash=prev_chain_hash,
        chain_hash=chain_hash,
        signature_b64=sig_b64,
        signing_key_id=eff_signer.key_id,
        deltas=deltas,
    )
    updated_rec = record.model_copy(
        update={
            "version": record.version + 1,
            "state_hash": new_state_hash,
            "chain_tip_hash": chain_hash,
            "obligations": updated_obs,
            "receipts": [*record.receipts, receipt],
            "updated_at": (
                updated_at.astimezone(UTC)
                if updated_at is not None
                else occurred_myt.astimezone(UTC)
            ),
        }
    )
    return updated_rec, receipt


__all__ = ["apply_obligation_event", "verify_obligation_receipt_chain"]
