"""Bilingual EN/BM seeder for Companies Act 2016 [Act 777] Div. 8A (Act A1701)."""

from __future__ import annotations

from datetime import date
from typing import TYPE_CHECKING

from lexgraph_lah.graph.bo_guidelines_data import SSM_BO_GUIDELINE_SPECS
from lexgraph_lah.graph.bo_statutes_data import ACT777_PAIR_SPECS
from lexgraph_lah.graph.commercial_statutes import _span
from lexgraph_lah.graph.corpus_dsl import seed_pair_specs
from lexgraph_lah.schemas import domain as _d

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_ACT777_REGIME = "ACT_777_BO"
_ACT777_GAZETTE_DATE = date(2024, 2, 2)
_ACT777_COMMENCE = date(2024, 4, 1)


def seed_act777_bo(store: TemporalGraphStore) -> None:
    """Seeds Act 777 Div. 8A (ss. 60A-60E, Act A1701) & SSM BO circulars."""
    txt = "Companies Act 2016 [Act 777] Division 8A (Companies (Amendment) Act 2024 [Act A1701]): Beneficial Ownership Reporting Framework."
    store.upsert_node(
        _d.StatutoryNode(
            node_id="ACT-777-ACT",
            act_name="Companies Act 2016",
            act_number="Act 777",
            section_code="DIV-8A",
            hierarchy_level=_d.HierarchyLevel.ACT,
            language="en",
            authoritative_language=False,
            text=txt,
            source_spans=[
                _span(
                    "SPAN-ACT-777-ACT",
                    "Act 777",
                    "DIV-8A",
                    "Act 777 Div. 8A",
                    "en",
                    txt,
                )
            ],
            gazette_date=_ACT777_GAZETTE_DATE,
            valid_from=_ACT777_COMMENCE,
            effective_from=_ACT777_COMMENCE,
            gazette_ref="Act 777 / Act A1701 [P.U. (B) 111/2024]",
            status=_d.StatutoryStatus.ACTIVE,
            authority_tier=_d.AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[_d.TerritorialScope.ALL_MALAYSIA],
            regime_code=_ACT777_REGIME,
        )
    )
    seed_pair_specs(
        store,
        ACT777_PAIR_SPECS + SSM_BO_GUIDELINE_SPECS,
        regime_code=_ACT777_REGIME,
        act_number="Act 777",
        act_name_en="Companies Act 2016",
        act_name_bm="Akta Syarikat 2016",
        parent_node_id="ACT-777-ACT",
        status=_d.StatutoryStatus.ACTIVE,
        default_gazette_date=_ACT777_GAZETTE_DATE,
    )
    for src, dst, eff, ref in (
        (
            "ACT-777-SEC-60B-1-V1",
            "ACT-388-SEC-54-V1",
            _ACT777_COMMENCE,
            "Act 388 s. 54 e-BOS rollover",
        ),
        (
            "ACT-777-SEC-60B-1-V1",
            "SSM-PD-7-2021-REV2026-V1",
            date(2026, 8, 5),
            "SSM PD 7/2021 (rev. 2026-08-05)",
        ),
        (
            "ACT-777-SEC-60A-V1",
            "SSM-BO-GUIDELINES-2025-V1",
            date(2025, 1, 10),
            "SSM BO Guidelines (rev. 2025-01-10)",
        ),
        (
            "ACT-777-SEC-60A-V1",
            "ACT-694-SEC-17A-1-V1",
            _ACT777_COMMENCE,
            "Corporate transparency & MACC s. 17A",
        ),
        (
            "ACT-777-SEC-60E-V1",
            "ACT-777-SEC-60A-V1",
            _ACT777_COMMENCE,
            "Division 8A Ministerial exemption scope",
        ),
    ):
        if src in store.nodes and dst in store.nodes:
            store.add_edge(
                _d.StatutoryEdge(
                    source_id=src,
                    target_id=dst,
                    edge_type=_d.TemporalEdgeType.CITES,
                    effective_date=eff,
                    gazette_ref=ref,
                )
            )
