"""Bilingual EN/BM seeder for Cybercrimes Bill 2026 (PASSED_PENDING_COMMENCEMENT)."""

from __future__ import annotations

from datetime import date
from typing import TYPE_CHECKING

from lexgraph_lah.config import settings
from lexgraph_lah.graph.commercial_statutes import _span
from lexgraph_lah.graph.corpus_dsl import seed_pair_specs
from lexgraph_lah.graph.cybercrimes_statutes_data import (
    CYBERCRIMES_EDGE_TEMPLATES,
    CYBERCRIMES_META,
    CYBERCRIMES_PAIR_SPECS,
)
from lexgraph_lah.schemas import domain as _d

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

DEFAULT_CYBERCRIMES_CUTOVER = date(2027, 3, 1)
_PASSED_DATE = date(2026, 8, 4)
_REGIME = "CYBERCRIMES_BILL_2026"


def get_cybercrimes_commencement_date(store: TemporalGraphStore | None = None) -> date:
    """Returns configured or seeded Ministerial cutover date for Cybercrimes Bill 2026."""
    if store is not None and (nd := store.nodes.get("CYBER-2026-CL-10-V1")) is not None:
        return nd.effective_from or nd.valid_from
    if raw := (settings.cybercrimes_bill_2026_commencement_date or "").strip():
        try:
            return date.fromisoformat(raw)
        except ValueError:
            pass
    return DEFAULT_CYBERCRIMES_CUTOVER


def seed_cybercrimes_bill_2026(
    store: TemporalGraphStore, *, commencement_date: date | None = None
) -> None:
    """Seeds passed-but-uncommenced Cybercrimes Bill 2026 & Clause 61 Act 563 repeal."""
    cut = commencement_date or get_cybercrimes_commencement_date(None)
    gref = "Cybercrimes Bill 2026 (Dewan Rakyat 2026-07-01 / Dewan Negara 2026-08-04)"
    txt = "Cybercrimes Bill 2026 (Passed Dewan Negara 2026-08-04; repeals Act 563 via Clause 61 upon Ministerial commencement)."
    store.upsert_node(
        _d.StatutoryNode(
            node_id="CYBER-2026-ACT",
            act_name="Cybercrimes Bill 2026",
            act_number="Cybercrimes Bill 2026",
            section_code="BILL",
            hierarchy_level=_d.HierarchyLevel.ACT,
            language="en",
            authoritative_language=False,
            text=txt,
            source_spans=[
                _span(
                    "SPAN-CYBER-2026-ACT",
                    "Cybercrimes Bill 2026",
                    "BILL",
                    "Cybercrimes Bill 2026",
                    "en",
                    txt,
                )
            ],
            gazette_date=_PASSED_DATE,
            valid_from=cut,
            effective_from=cut,
            gazette_ref=gref,
            status=_d.StatutoryStatus.PASSED_PENDING_COMMENCEMENT,
            authority_tier=_d.AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[_d.TerritorialScope.ALL_MALAYSIA],
            regime_code=_REGIME,
            carve_out_metadata={**CYBERCRIMES_META},
        )
    )
    seed_pair_specs(
        store,
        CYBERCRIMES_PAIR_SPECS,
        regime_code=_REGIME,
        act_number="Cybercrimes Bill 2026",
        act_name_en="Cybercrimes Bill 2026",
        act_name_bm="Rang Undang-Undang Jenayah Siber 2026",
        parent_node_id="CYBER-2026-ACT",
        status=_d.StatutoryStatus.PASSED_PENDING_COMMENCEMENT,
        default_gazette_date=_PASSED_DATE,
        fixed_eff_date=cut,
        fixed_tier=_d.AuthorityTier.TIER_2_PRINCIPAL_ACT,
        fixed_gaz_ref=gref,
        carve_out_metadata=CYBERCRIMES_META,
    )
    for src, dst, rel, uc, ref in CYBERCRIMES_EDGE_TEMPLATES:
        if src in store.nodes and dst in store.nodes:
            store.add_edge(
                _d.StatutoryEdge(
                    source_id=src,
                    target_id=dst,
                    edge_type=_d.TemporalEdgeType(rel),
                    effective_date=cut if uc else _PASSED_DATE,
                    gazette_ref=ref,
                )
            )
