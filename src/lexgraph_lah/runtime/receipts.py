"""SHA-256 chain & Ed25519 receipt verification helpers for ObligationAutomaton."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime

from lexgraph_lah.runtime.compiler import (
    GENESIS_CHAIN_HASH,
    compute_obligations_state_hash,
)
from lexgraph_lah.runtime.models import ObligationLedgerRecord, TransitionDelta
from lexgraph_lah.security.attestation_ledger import (
    AttestationSigner,
    default_attestation_ledger,
)


def compute_receipt_chain_hash(
    *,
    seq: int,
    event_id: str,
    event_type: str,
    occurred_at: datetime,
    prev_state_hash: str,
    new_state_hash: str,
    prev_chain_hash: str,
    deltas: list[TransitionDelta],
) -> str:
    """Computes canonical SHA-256 link over prev_chain_hash and transition deltas."""
    body = {
        "seq": seq,
        "event_id": event_id,
        "event_type": event_type,
        "occurred_at": occurred_at.isoformat(),
        "prev_state_hash": prev_state_hash,
        "new_state_hash": new_state_hash,
        "deltas": [d.model_dump(mode="json") for d in deltas],
    }
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(f"{prev_chain_hash}|{raw}".encode()).hexdigest()


def verify_obligation_receipt_chain(
    record: ObligationLedgerRecord,
    *,
    signer: AttestationSigner | None = None,
) -> bool:
    """Verifies canonical state hash, SHA-256 hash chain, and all Ed25519 signatures."""
    if record.state_hash != compute_obligations_state_hash(record.obligations):
        return False
    eff_signer = signer or default_attestation_ledger.signer
    prev = GENESIS_CHAIN_HASH
    prev_state: str | None = None
    for idx, rc in enumerate(record.receipts, start=1):
        if rc.seq != idx or rc.prev_chain_hash != prev:
            return False
        if prev_state is not None and rc.prev_state_hash != prev_state:
            return False
        expected = compute_receipt_chain_hash(
            seq=rc.seq,
            event_id=rc.event_id,
            event_type=rc.event_type,
            occurred_at=rc.occurred_at,
            prev_state_hash=rc.prev_state_hash,
            new_state_hash=rc.new_state_hash,
            prev_chain_hash=rc.prev_chain_hash,
            deltas=rc.deltas,
        )
        if rc.chain_hash != expected:
            return False
        try:
            sig_bytes = base64.b64decode(rc.signature_b64, validate=True)
        except ValueError:
            return False
        if not eff_signer.verify(rc.chain_hash.encode("ascii"), sig_bytes):
            return False
        prev = rc.chain_hash
        prev_state = rc.new_state_hash
    if record.receipts and record.receipts[-1].new_state_hash != record.state_hash:
        return False
    return record.chain_tip_hash == prev
