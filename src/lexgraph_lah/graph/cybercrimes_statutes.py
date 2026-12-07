"""Bilingual EN/BM seeder for Cybercrimes Bill 2026 (PASSED_PENDING_COMMENCEMENT)."""

from __future__ import annotations

from datetime import date
from typing import TYPE_CHECKING

from lexgraph_lah.config import settings
from lexgraph_lah.graph.commercial_statutes import _add_pair, _span
from lexgraph_lah.graph.cybercrimes_statutes_data import (
    CYBERCRIMES_EDGE_TEMPLATES,
    CYBERCRIMES_META,
    CYBERCRIMES_PAIR_SPECS,
)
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

DEFAULT_CYBERCRIMES_CUTOVER = date(2027, 3, 1)
_PASSED_DATE = date(2026, 8, 4)
_REGIME = "CYBERCRIMES_BILL_2026"


def get_cybercrimes_commencement_date(store: TemporalGraphStore | None = None) -> date:
    """Returns configured or seeded Ministerial cutover date for Cybercrimes Bill 2026."""
    if store is not None:
        node = store.nodes.get("CYBER-2026-CL-10-V1")
        if node is not None:
            return node.effective_from or node.valid_from
    raw = (settings.cybercrimes_bill_2026_commencement_date or "").strip()
    if raw:
        try:
            return date.fromisoformat(raw)
        except ValueError:
            pass
    return DEFAULT_CYBERCRIMES_CUTOVER


def seed_cybercrimes_bill_2026(
    store: TemporalGraphStore, *, commencement_date: date | None = None
) -> None:
    """Seeds passed-but-uncommenced Cybercrimes Bill 2026 & Clause 61 Act 563 repeal."""
    cutover = commencement_date or get_cybercrimes_commencement_date(None)
    gaz_ref = (
        "Cybercrimes Bill 2026 (Dewan Rakyat 2026-07-01 / Dewan Negara 2026-08-04)"
    )
    act_txt = (
        "Cybercrimes Bill 2026 (Passed Dewan Negara 2026-08-04; repeals Act 563 "
        "via Clause 61 upon Ministerial commencement)."
    )
    sp_act = _span(
        "SPAN-CYBER-2026-ACT",
        "Cybercrimes Bill 2026",
        "BILL",
        "Cybercrimes Bill 2026",
        "en",
        act_txt,
    )
    store.upsert_node(
        StatutoryNode(
            node_id="CYBER-2026-ACT",
            act_name="Cybercrimes Bill 2026",
            act_number="Cybercrimes Bill 2026",
            section_code="BILL",
            hierarchy_level=HierarchyLevel.ACT,
            language="en",
            authoritative_language=False,
            text=act_txt,
            source_spans=[sp_act],
            gazette_date=_PASSED_DATE,
            valid_from=cutover,
            effective_from=cutover,
            gazette_ref=gaz_ref,
            status=StatutoryStatus.PASSED_PENDING_COMMENCEMENT,
            authority_tier=AuthorityTier.TIER_2_PRINCIPAL_ACT,
            territorial_scope=[TerritorialScope.ALL_MALAYSIA],
            regime_code=_REGIME,
            carve_out_metadata={**CYBERCRIMES_META},
        )
    )
    for base_id, sec_code, cit, text_en, text_bm, c_specs in CYBERCRIMES_PAIR_SPECS:
        bm_id = f"{base_id}-BM"
        constraints = [
            DeonticConstraint(
                constraint_id=cid,
                regime_id=_REGIME,
                modality=mod,  # type: ignore[arg-type]
                metric_key=mkey,
                operator=op,  # type: ignore[arg-type]
                threshold_value=val,
                unit=unit,
                description=desc,
            )
            for cid, mod, mkey, op, val, unit, desc in c_specs
        ]
        common = {
            "act_number": "Cybercrimes Bill 2026",
            "section_code": sec_code,
            "parent_node_id": "CYBER-2026-ACT",
            "hierarchy_level": HierarchyLevel.SECTION,
            "gazette_date": _PASSED_DATE,
            "valid_from": cutover,
            "effective_from": cutover,
            "gazette_ref": gaz_ref,
            "status": StatutoryStatus.PASSED_PENDING_COMMENCEMENT,
            "authority_tier": AuthorityTier.TIER_2_PRINCIPAL_ACT,
            "territorial_scope": [TerritorialScope.ALL_MALAYSIA],
            "regime_code": _REGIME,
            "carve_out_metadata": {**CYBERCRIMES_META},
            "deontic_constraints": constraints,
        }
        sp_en = _span(
            f"SPAN-{base_id}", "Cybercrimes Bill 2026", sec_code, cit, "en", text_en
        )
        sp_bm = _span(
            f"SPAN-{bm_id}", "Cybercrimes Bill 2026", sec_code, cit, "ms", text_bm
        )
        en_node = StatutoryNode(
            node_id=base_id,
            act_name="Cybercrimes Bill 2026",
            language="en",
            authoritative_language=False,
            translation_node_id=bm_id,
            text=text_en,
            source_spans=[sp_en],
            **common,  # type: ignore[arg-type]
        )
        bm_node = StatutoryNode(
            node_id=bm_id,
            act_name="Rang Undang-Undang Jenayah Siber 2026",
            language="bm",
            authoritative_language=True,
            translation_node_id=base_id,
            text=text_bm,
            source_spans=[sp_bm],
            **common,  # type: ignore[arg-type]
        )
        _add_pair(store, en_node, bm_node, authoritative="bm")

    nodes_map = store.nodes
    for src_id, dst_id, rel_name, use_cutover, ref in CYBERCRIMES_EDGE_TEMPLATES:
        if src_id in nodes_map and dst_id in nodes_map:
            store.add_edge(
                StatutoryEdge(
                    source_id=src_id,
                    target_id=dst_id,
                    edge_type=TemporalEdgeType(rel_name),
                    effective_date=cutover if use_cutover else _PASSED_DATE,
                    gazette_ref=ref,
                )
            )
