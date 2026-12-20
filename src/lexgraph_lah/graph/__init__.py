"""Bi-temporal statutory graph & retrieval exports (lazy loaded)."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from lexgraph_lah.graph.bilingual_critic import (
        audit_bilingual_divergence,
        audit_bilingual_pair,
    )
    from lexgraph_lah.graph.diff_engine import (
        diff_statute_lineage,
        evaluate_contract_delta_impact,
    )
    from lexgraph_lah.graph.horizon_sweep import (
        collect_statutory_cutover_dates,
        sweep_contract_horizon,
    )
    from lexgraph_lah.graph.ingestion import (
        BilingualCrosswalkResolver,
        ingest_amended_provision,
        ingest_structured_statute,
        load_lineage_fixture_store,
    )
    from lexgraph_lah.graph.portfolio_scanner import scan_portfolio_blast_radius
    from lexgraph_lah.graph.temporal_store import (
        CypherQueryBundle,
        TemporalGraphStore,
        build_point_in_time_cypher,
        build_repeal_cypher,
        build_upsert_amendment_cypher,
        get_default_temporal_store,
    )

_LAZY = {
    "audit_bilingual_divergence": "lexgraph_lah.graph.bilingual_critic",
    "audit_bilingual_pair": "lexgraph_lah.graph.bilingual_critic",
    "diff_statute_lineage": "lexgraph_lah.graph.diff_engine",
    "evaluate_contract_delta_impact": "lexgraph_lah.graph.diff_engine",
    "collect_statutory_cutover_dates": "lexgraph_lah.graph.horizon_sweep",
    "sweep_contract_horizon": "lexgraph_lah.graph.horizon_sweep",
    "BilingualCrosswalkResolver": "lexgraph_lah.graph.ingestion",
    "ingest_amended_provision": "lexgraph_lah.graph.ingestion",
    "ingest_structured_statute": "lexgraph_lah.graph.ingestion",
    "load_lineage_fixture_store": "lexgraph_lah.graph.ingestion",
    "scan_portfolio_blast_radius": "lexgraph_lah.graph.portfolio_scanner",
    "CypherQueryBundle": "lexgraph_lah.graph.temporal_store",
    "TemporalGraphStore": "lexgraph_lah.graph.temporal_store",
    "build_point_in_time_cypher": "lexgraph_lah.graph.temporal_store",
    "build_repeal_cypher": "lexgraph_lah.graph.temporal_store",
    "build_upsert_amendment_cypher": "lexgraph_lah.graph.temporal_store",
    "get_default_temporal_store": "lexgraph_lah.graph.temporal_store",
}
__all__ = [
    "BilingualCrosswalkResolver",
    "CypherQueryBundle",
    "TemporalGraphStore",
    "audit_bilingual_divergence",
    "audit_bilingual_pair",
    "build_point_in_time_cypher",
    "build_repeal_cypher",
    "build_upsert_amendment_cypher",
    "collect_statutory_cutover_dates",
    "diff_statute_lineage",
    "evaluate_contract_delta_impact",
    "get_default_temporal_store",
    "ingest_amended_provision",
    "ingest_structured_statute",
    "load_lineage_fixture_store",
    "scan_portfolio_blast_radius",
    "sweep_contract_horizon",
]


def __getattr__(name: str) -> Any:
    mod = _LAZY.get(name)
    if mod is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    val = getattr(importlib.import_module(mod), name)
    globals()[name] = val
    return val
