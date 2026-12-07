"""Bilingual EN/BM seeder for Companies Act 2016 [Act 777] Div. 8A (Act A1701)."""

from __future__ import annotations

from datetime import date
from typing import TYPE_CHECKING

from lexgraph_lah.graph.bo_guidelines_data import SSM_BO_GUIDELINE_SPECS
from lexgraph_lah.graph.bo_statutes_data import ACT777_PAIR_SPECS
from lexgraph_lah.graph.commercial_statutes import _add_pair, _span
from lexgraph_lah.schemas.domain import (
    AuthorityTier,
    DeonticConstraint,
    HierarchyLevel,
    StatutoryEdge,
    StatutoryNode,
    StatutoryStatus,
    TemporalEdgeType,
    TerritorialScope,
)

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_ACT777_REGIME = "ACT_777_BO"
_ACT777_GAZETTE_DATE = date(2024, 2, 2)
_ACT777_COMMENCE = date(2024, 4, 1)


def _mk_constraint(
    cid: str,
    modality: str,
    mkey: str,
    op: str,
    val: float | bool | str,
    unit: str,
    desc: str,
) -> DeonticConstraint:
    return DeonticConstraint(
        constraint_id=cid,
        regime_id=_ACT777_REGIME,
        modality=modality,  # type: ignore[arg-type]
        metric_key=mkey,
        operator=op,  # type: ignore[arg-type]
        threshold_value=val,
        unit=unit,
        description=desc,
    )


def seed_act777_bo(store: TemporalGraphStore) -> None:
    """Seeds Act 777 Div. 8A (ss. 60A-60E, Act A1701) & SSM BO circulars."""
    act_en = (
        "Companies Act 2016 [Act 777] Division 8A (Companies (Amendment) Act 2024 "
        "[Act A1701]): Beneficial Ownership Reporting Framework."
    )
    sp = _span("SPAN-ACT-777-ACT", "Act 777", "DIV-8A", "Act 777 Div. 8A", "en", act_en)
    store.upsert_node(
        StatutoryNode(
            node_id="ACT-777-ACT",
            act_name="Companies Act 2016",
            act_number="Act 777",
            section_code="DIV-8A",
            hierarchy_level=HierarchyLevel.ACT,
            language="en",
            authoritative_language=False,
            text=act_en,
            source_spans=[sp],
            gazette_date=_ACT777_GAZETTE_DATE,
            valid_from=_ACT777_COMMENCE,
            effective_from=_ACT777_COMMENCE,
            gazette_ref="Act 777 / Act A1701 [P.U. (B) 111/2024]",
            status=StatutoryStatus.ACTIVE,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            regime_code=_ACT777_REGIME,
        )
    )

    for (
        base_id,
        sec_code,
        cit,
        eff_date,
        tier,
        gaz_ref,
        text_en,
        text_bm,
        c_specs,
    ) in ACT777_PAIR_SPECS + SSM_BO_GUIDELINE_SPECS:
        bm_id = f"{base_id}-BM"
        constraints = [_mk_constraint(*spec) for spec in c_specs]
        g_date = _ACT777_GAZETTE_DATE if eff_date == _ACT777_COMMENCE else eff_date
        common = {
            "act_number": "Act 777",
            "section_code": sec_code,
            "parent_node_id": "ACT-777-ACT",
            "hierarchy_level": HierarchyLevel.SECTION,
            "gazette_date": g_date,
            "valid_from": eff_date,
            "effective_from": eff_date,
            "gazette_ref": gaz_ref,
            "status": StatutoryStatus.ACTIVE,
            "authority_tier": tier,
            "territorial_scope": [TerritorialScope.ALL_MALAYSIA],
            "regime_code": _ACT777_REGIME,
            "deontic_constraints": constraints,
        }
        sp_en = _span(f"SPAN-{base_id}", "Act 777", sec_code, cit, "en", text_en)
        sp_bm = _span(f"SPAN-{bm_id}", "Act 777", sec_code, cit, "ms", text_bm)
        en_node = StatutoryNode(
            node_id=base_id,
            act_name="Companies Act 2016",
            language="en",
            authoritative_language=False,
            translation_node_id=bm_id,
            text=text_en,
            source_spans=[sp_en],
            **common,  # type: ignore[arg-type]
        )
        bm_node = StatutoryNode(
            node_id=bm_id,
            act_name="Akta Syarikat 2016",
            language="bm",
            authoritative_language=True,
            translation_node_id=base_id,
            text=text_bm,
            source_spans=[sp_bm],
            **common,  # type: ignore[arg-type]
        )
        _add_pair(store, en_node, bm_node, authoritative="bm")

    nodes_map = store.nodes
    edges = (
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
    )
    for src_id, dst_id, eff, ref in edges:
        if src_id in nodes_map and dst_id in nodes_map:
            store.add_edge(
                StatutoryEdge(
                    source_id=src_id,
                    target_id=dst_id,
                    edge_type=TemporalEdgeType.CITES,
                    effective_date=eff,
                    gazette_ref=ref,
                )
            )
