"""Deterministic compiler translating audited regimes into ExecutableObligation graphs."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import date
from typing import Literal

from lexgraph_lah.graph.deontic_solver import ALL_SUPPORTED_REGIMES, normalize_regimes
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
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def compile_obligations(
    *,
    document_id: str,
    regimes: list[str] | None = None,
    territory: str = "W.P. Kuala Lumpur",
    weekend_override: Literal["auto", "fri_sat", "sat_sun"] = "auto",
    as_of_date: date | None = None,
    tenant_id: str = "default-tenant",
    ledger_id: str | None = None,
    include_all_12: bool = False,
) -> ObligationLedgerRecord:
    """Compiles a tenant-scoped ObligationLedgerRecord with deterministic DORMANT nodes."""
    eff_regimes = set(normalize_regimes(regimes or list(ALL_SUPPORTED_REGIMES)))
    eff_date = as_of_date or date(2026, 9, 15)
    canon_terr = normalize_territory(territory)
    lid = ledger_id or f"OBL-{uuid.uuid4().hex[:10].upper()}"

    nodes: list[ExecutableObligation] = []
    for spec in OBLIGATION_CATALOG:
        if not include_all_12 and spec["regime"] not in eff_regimes:
            continue
        kind: ObligationKind = spec["kind"]
        nodes.append(
            ExecutableObligation(
                obligation_id=f"{lid}:{kind}",
                kind=kind,
                regime_code=str(spec["regime"]),
                title_en=str(spec["title_en"]),
                title_bm=str(spec["title_bm"]),
                trigger_event=spec["trigger"],
                duration_amount=int(spec["amount"]),
                duration_unit=spec["unit"],
                state="DORMANT",
                statutory_citation=str(spec["citation"]),
                span_ids=list(spec["spans"]),
            )
        )

    state_hash = compute_obligations_state_hash(nodes)
    return ObligationLedgerRecord(
        ledger_id=lid,
        tenant_id=tenant_id,
        document_id=document_id,
        territory=canon_terr,
        weekend_override=weekend_override,
        as_of_date=eff_date,
        version=1,
        state_hash=state_hash,
        chain_tip_hash=GENESIS_CHAIN_HASH,
        obligations=nodes,
        receipts=[],
    )
