"""Compact table-driven DSL for seeding Malaysian bilingual statutory graphs."""

from __future__ import annotations

import json
from datetime import date
from typing import TYPE_CHECKING, Any

from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.schemas.citation import full_citation

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore


def _span(
    span_id: str,
    act_number: str,
    section_id: str,
    citation: str,
    language: str,
    text: str,
) -> _d.SourceSpan:
    return _d.SourceSpan(
        span_id=span_id,
        act_number=act_number,
        section_id=section_id,
        canonical_citation=citation,
        language="ms" if language in {"bm", "ms"} else "en",
        start_char=0,
        end_char=max(1, len(text)),
        text=text,
    )


def _add_pair(
    store: TemporalGraphStore,
    en_node: _d.StatutoryNode,
    bm_node: _d.StatutoryNode,
    *,
    authoritative: str = "bm",
) -> None:
    store.upsert_node(en_node)
    store.upsert_node(bm_node)
    auth_id = bm_node.node_id if authoritative == "bm" else en_node.node_id
    store.link_translation(
        en_node_id=en_node.node_id,
        bm_node_id=bm_node.node_id,
        authoritative_node_id=auth_id,
        effective_date=en_node.valid_from,
        gazette_ref=en_node.gazette_ref,
    )


def _parse_dc(parts: list[str]) -> _d.DeonticConstraint:
    p = (parts + [""] * 12)[:12]
    kw: dict[str, Any] = {
        "constraint_id": p[1],
        "regime_id": p[2] or "ACT_709",
        "modality": p[3],
        "metric_key": p[4],
        "operator": p[5],
        "threshold_value": json.loads(p[6]),
        "unit": p[7],
        "description": p[8],
    }
    if p[9]:
        kw["recipient"] = p[9]
    if p[10]:
        kw["notice_stage"] = p[10]
    if p[11]:
        kw["territorial_scope"] = [_d.TerritorialScope(s) for s in json.loads(p[11])]
    return _d.DeonticConstraint(**kw)


def _build_node(
    store: TemporalGraphStore,
    base: dict[str, Any],
    nid: str,
    sec_code: str,
    text: str,
    dc_csv: str,
    extra: dict[str, Any],
    dc_map: dict[str, _d.DeonticConstraint],
) -> None:
    kw: dict[str, Any] = {
        **base,
        "node_id": nid,
        "section_code": sec_code,
        "text": text,
    }
    ex = dict(extra)
    amends_id = ex.pop("amends_node_id", None)
    span_ov = ex.pop("span", None)
    reuse_dc_from = ex.pop("dc_from", None)
    kw.update(ex)
    if isinstance(kw.get("territorial_scope"), list):
        kw["territorial_scope"] = [
            _d.TerritorialScope(s) for s in kw["territorial_scope"]
        ]
    for df in (
        "valid_from",
        "valid_to",
        "effective_from",
        "effective_to",
        "gazette_date",
    ):
        if isinstance(kw.get(df), str):
            kw[df] = date.fromisoformat(kw[df])
    if isinstance(kw.get("hierarchy_level"), str):
        kw["hierarchy_level"] = _d.HierarchyLevel(kw["hierarchy_level"])
    if isinstance(kw.get("authority_tier"), (str, int)):
        kw["authority_tier"] = _d.AuthorityTier(kw["authority_tier"])
    if isinstance(kw.get("status"), str):
        kw["status"] = _d.StatutoryStatus(kw["status"])
    if reuse_dc_from:
        kw["deontic_constraints"] = list(store.nodes[reuse_dc_from].deontic_constraints)
    elif dc_csv:
        kw["deontic_constraints"] = [dc_map[cid] for cid in dc_csv.split(",")]
    if span_ov is not None:
        sp_kw: dict[str, Any] = {
            "span_id": f"SPAN-{nid}",
            "act_number": kw.get("act_number", ""),
            "section_id": sec_code,
            "language": "ms"
            if str(kw.get("language", "en")).lower() in {"bm", "ms"}
            else "en",
            "text": text,
            "canonical_citation": full_citation(
                kw.get("act_name", ""),
                kw.get("act_number", ""),
                sec_code,
                malay=str(kw.get("language", "en")).lower() in {"bm", "ms"},
            ),
            **span_ov,
        }
        kw["source_spans"] = [_d.SourceSpan(**sp_kw)]
    store.upsert_node(_d.StatutoryNode(**kw), amends_node_id=amends_id)


def seed_pair_specs(
    store: TemporalGraphStore,
    specs: tuple[tuple[Any, ...], ...],
    *,
    regime_code: str,
    act_number: str,
    act_name_en: str,
    act_name_bm: str,
    parent_node_id: str,
    status: _d.StatutoryStatus,
    default_gazette_date: date,
    fixed_eff_date: date | None = None,
    fixed_tier: _d.AuthorityTier | None = None,
    fixed_gaz_ref: str | None = None,
    carve_out_metadata: dict[str, Any] | None = None,
) -> None:
    """Seed bilingual EN/BM StatutoryNode pairs from compact spec tuples."""
    for spec in specs:
        if fixed_eff_date is None:
            nid, sec, cit, eff, tier, gaz, txt_en, txt_bm, c_specs = spec
            g_date = default_gazette_date if eff == date(2024, 4, 1) else eff
        else:
            nid, sec, cit, txt_en, txt_bm, c_specs = spec
            eff, tier, gaz, g_date = (
                fixed_eff_date,
                fixed_tier or _d.AuthorityTier.TIER_2_PRINCIPAL_ACT,
                fixed_gaz_ref or "",
                default_gazette_date,
            )
        bm_id = f"{nid}-BM"
        dcs = [
            _d.DeonticConstraint(
                constraint_id=cid,
                regime_id=regime_code,
                modality=mod,
                metric_key=mk,
                operator=op,
                threshold_value=val,
                unit=unit,
                description=desc,
            )
            for cid, mod, mk, op, val, unit, desc in c_specs
        ]
        common: dict[str, Any] = {
            "act_number": act_number,
            "section_code": sec,
            "parent_node_id": parent_node_id,
            "hierarchy_level": _d.HierarchyLevel.SECTION,
            "gazette_date": g_date,
            "valid_from": eff,
            "effective_from": eff,
            "gazette_ref": gaz,
            "status": status,
            "authority_tier": tier,
            "territorial_scope": [_d.TerritorialScope.ALL_MALAYSIA],
            "regime_code": regime_code,
            "deontic_constraints": dcs,
        }
        if carve_out_metadata is not None:
            common["carve_out_metadata"] = {**carve_out_metadata}
        en = _d.StatutoryNode(
            node_id=nid,
            act_name=act_name_en,
            language="en",
            authoritative_language=False,
            translation_node_id=bm_id,
            text=txt_en,
            source_spans=[_span(f"SPAN-{nid}", act_number, sec, cit, "en", txt_en)],
            **common,
        )
        bm = _d.StatutoryNode(
            node_id=bm_id,
            act_name=act_name_bm,
            language="bm",
            authoritative_language=True,
            translation_node_id=nid,
            text=txt_bm,
            source_spans=[_span(f"SPAN-{bm_id}", act_number, sec, cit, "ms", txt_bm)],
            **common,
        )
        _add_pair(store, en, bm, authoritative="bm")


def seed_corpus_table(store: TemporalGraphStore, table_text: str) -> None:
    """Seed acts, bilingual pairs (`BI`), deontic constraints, and edges from a ` | ` table."""
    act_defaults: dict[str, Any] = {}
    dc_map: dict[str, _d.DeonticConstraint] = {}
    for raw_line in table_text.splitlines():
        line = raw_line.rstrip("\r\n").lstrip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(" | ")
        tag = parts[0]
        if tag == "DC":
            dc = _parse_dc(parts)
            dc_map[dc.constraint_id] = dc
        elif tag == "ACT":
            act_defaults = json.loads(parts[1])
        elif tag == "NODE":
            _, nid, sec_code, text, dc_csv, extra_raw = (parts + ["", ""])[:6]
            _build_node(
                store,
                act_defaults,
                nid,
                sec_code,
                text,
                dc_csv,
                json.loads(extra_raw) if extra_raw else {},
                dc_map,
            )
        elif tag == "BI":
            # BI | en_id | sec_code | en_text | bm_text | dc_csv | extra_json
            _, en_id, sec_code, en_txt, bm_txt, dc_csv, extra_raw = (
                parts + ["", "", ""]
            )[:7]
            ex = json.loads(extra_raw) if extra_raw else {}
            bm_id = ex.pop("bm_id", f"{en_id}-BM")
            bm_dc = ex.pop("bm_dc", dc_csv)
            en_ov = ex.pop("en", {})
            bm_ov = ex.pop("bm", {})
            pair_eff = ex.pop("pair_eff", None)
            pair_gaz = ex.pop("pair_gaz", None)
            auth = ex.pop("auth", "bm")
            common = {**act_defaults, **ex}
            _build_node(store, common, en_id, sec_code, en_txt, dc_csv, en_ov, dc_map)
            _build_node(
                store,
                common,
                bm_id,
                sec_code,
                bm_txt,
                bm_dc,
                {"language": "bm", **bm_ov},
                dc_map,
            )
            store.link_translation(
                en_node_id=en_id,
                bm_node_id=bm_id,
                authoritative_node_id=en_id if auth == "en" else bm_id,
                effective_date=date.fromisoformat(pair_eff)
                if pair_eff
                else store.nodes[en_id].valid_from,
                gazette_ref=pair_gaz
                if pair_gaz is not None
                else store.nodes[en_id].gazette_ref,
            )
        elif tag == "PAIR":
            _, en_id, bm_id, auth_id, eff_s, gaz = (parts + [""])[:6]
            store.link_translation(
                en_node_id=en_id,
                bm_node_id=bm_id,
                authoritative_node_id=auth_id,
                effective_date=date.fromisoformat(eff_s)
                if eff_s
                else store.nodes[en_id].valid_from,
                gazette_ref=gaz or None,
            )
        elif tag == "EDGE":
            _, src, tgt, etype, eff_s, gaz = (parts + [""])[:6]
            store.add_edge(
                _d.StatutoryEdge(
                    source_id=src,
                    target_id=tgt,
                    edge_type=_d.TemporalEdgeType(etype),
                    effective_date=date.fromisoformat(eff_s)
                    if eff_s
                    else date(2024, 1, 1),
                    gazette_ref=gaz or None,
                )
            )
