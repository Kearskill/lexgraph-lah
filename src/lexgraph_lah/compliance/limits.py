"""Limits in the legal corpus that change with the date."""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from typing import NamedTuple

from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)


class Limit(NamedTuple):
    amount: Decimal
    node_id: str  # the version of the provision that sets it


def einvoice_exemption(
    as_of: date, store: TemporalGraphStore | None = None
) -> Limit | None:
    """The yearly turnover below which a taxpayer need not issue e-invoices on a date."""
    store = store or get_default_temporal_store()
    limits = (
        Limit(Decimal(str(c.threshold_value)), i)
        for i in store.in_force(["ACT-53-MYINVOIS-EXEMPT-V4"], as_of)
        for c in store.nodes[i].deontic_constraints
        if c.metric_key == "myinvois_annual_revenue_exemption_myr"
    )
    return next(limits, None)


__all__ = ["Limit", "einvoice_exemption"]
