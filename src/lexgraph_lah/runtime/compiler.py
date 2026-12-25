"""Deterministic compiler translating audited regimes into ExecutableObligation graphs."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import date
from typing import Literal

from lexgraph_lah.compliance.sectors import laws_to_check
from lexgraph_lah.core.clock import today
from lexgraph_lah.core.rules import span_ids_for
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.runtime.catalog import OBLIGATION_CATALOG
from lexgraph_lah.runtime.holidays_data import normalize_territory
from lexgraph_lah.runtime.models import (
    ExecutableObligation,
    ObligationKind,
    ObligationLedgerRecord,
)

GENESIS_CHAIN_HASH = "0" * 64


def compute_obligations_state_hash(obligations: list[ExecutableObligation]) -> str:
    """Computes deterministic SHA-256 hash over canonically ordered obligations."""
    payload = [
        o.model_dump(mode="json")
        for o in sorted(obligations, key=lambda x: x.obligation_id)
    ]
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def compile_obligations(
    *,
    document_id: str,
    regimes: list[str] | None = None,
    raw_text: str = "",
    territory: str = "W.P. Kuala Lumpur",
    weekend_override: Literal["auto", "fri_sat", "sat_sun"] = "auto",
    as_of_date: date | None = None,
    tenant_id: str = "default-tenant",
    ledger_id: str | None = None,
    include_all_12: bool = False,
) -> ObligationLedgerRecord:
    """Compiles a tenant-scoped ObligationLedgerRecord with deterministic DORMANT nodes."""
    eff_reg = set(laws_to_check(raw_text, regimes))
    lid = ledger_id or f"OBL-{uuid.uuid4().hex[:10].upper()}"
    nodes: list[ExecutableObligation] = []
    for sp in OBLIGATION_CATALOG:
        if not include_all_12 and sp["regime"] not in eff_reg:
            continue
        kind: ObligationKind = sp["kind"]
        nodes.append(
            ExecutableObligation(
                obligation_id=f"{lid}:{kind}",
                kind=kind,
                regime_code=str(sp["regime"]),
                title_en=str(sp["title_en"]),
                title_bm=str(sp["title_bm"]),
                trigger_event=sp["trigger"],
                duration_amount=int(sp["amount"]),
                duration_unit=sp["unit"],
                state="DORMANT",
                statutory_citation=str(sp["citation"]),
                span_ids=span_ids_for(get_default_temporal_store(), sp["nodes"]),
            )
        )
    return ObligationLedgerRecord(
        ledger_id=lid,
        tenant_id=tenant_id,
        document_id=document_id,
        territory=normalize_territory(territory),
        weekend_override=weekend_override,
        as_of_date=as_of_date or today(),
        version=1,
        state_hash=compute_obligations_state_hash(nodes),
        chain_tip_hash=GENESIS_CHAIN_HASH,
        obligations=nodes,
        receipts=[],
    )
