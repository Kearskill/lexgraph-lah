"""Idempotent Federal Gazette (P.U. (A)/P.U. (B)) JSON/XML validator & ingestor."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import xml.etree.ElementTree as ET
from datetime import date
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, field_validator

from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    create_temporal_store,
    get_default_temporal_store,
)
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.schemas.citation import short_citation

_GAZETTE_REF_RE = re.compile(
    r"^(?:P\.U\.\s*\([AB]\)\s*\d+/\d{4}|Act\s+A?\d+|Akta\s+A?\d+)(?:\s.*)?$",
    re.IGNORECASE,
)


class GazetteProvisionSpec(BaseModel):
    node_id: str = Field(..., min_length=3)
    section_code: str = Field(..., min_length=1)
    text: str = Field(..., min_length=1)
    language: str = "en"
    version: int = Field(default=1, ge=1)
    hierarchy_level: _d.HierarchyLevel = _d.HierarchyLevel.SECTION
    parent_node_id: str | None = None
    amends_node_id: str | None = None
    repeals_node_id: str | None = None
    bilingual_pair_id: str | None = None
    authoritative_language: bool = True
    cites_node_ids: list[str] = Field(default_factory=list)
    territorial_scope: list[_d.TerritorialScope] = Field(
        default_factory=lambda: [_d.TerritorialScope.ALL_MALAYSIA]
    )
    deontic_constraints: list[_d.DeonticConstraint] = Field(default_factory=list)
    carve_out_metadata: dict[str, Any] | None = None
    source_uri: str = ""
    pdf_page: int = Field(default=1, ge=1)


class GazetteInstrumentPayload(BaseModel):
    gazette_ref: str = Field(..., min_length=3)
    act_name: str = Field(..., min_length=2)
    act_number: str = Field(..., min_length=2)
    gazette_date: date
    effective_from: date
    effective_to: date | None = None
    regime_code: str = "ACT_709"
    authority_tier: _d.AuthorityTier = _d.AuthorityTier.TIER_3_SUBSIDIARY_LEGISLATION
    provisions: list[GazetteProvisionSpec] = Field(..., min_length=1)

    @field_validator("gazette_ref")
    @classmethod
    def _validate_gazette_ref(cls, value: str) -> str:
        if not _GAZETTE_REF_RE.match(cleaned := value.strip()):
            raise ValueError(
                f"Invalid Malaysian gazette_ref '{value}': expected P.U. (A) N/YYYY, P.U. (B) N/YYYY, or Act/Akta ref."
            )
        return cleaned


class GazetteIngestionResult(BaseModel):
    gazette_ref: str
    inserted_node_ids: list[str] = Field(default_factory=list)
    updated_node_ids: list[str] = Field(default_factory=list)
    skipped_unchanged_node_ids: list[str] = Field(default_factory=list)
    repealed_node_ids: list[str] = Field(default_factory=list)
    edges_recorded: int = 0


def parse_gazette_json(raw: str | bytes) -> GazetteInstrumentPayload:
    return GazetteInstrumentPayload.model_validate(
        json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
    )


def _parse_constraint_val(raw_val: str) -> float | str | bool:
    if raw_val.lower() in {"true", "false"}:
        return raw_val.lower() == "true"
    try:
        return float(raw_val)
    except ValueError:
        return raw_val


def parse_gazette_xml(raw: str | bytes) -> GazetteInstrumentPayload:
    root = ET.fromstring(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
    if root.tag not in {"gazette_instrument", "GazetteInstrument"}:
        raise ValueError(f"Unexpected XML root tag '{root.tag}' for gazette payload.")

    def _opt(el: ET.Element, tag: str) -> str | None:
        c = el.find(tag)
        return c.text.strip() if c is not None and c.text and c.text.strip() else None

    def _req(el: ET.Element, tag: str) -> str:
        if (v := _opt(el, tag)) is None:
            raise ValueError(
                f"Missing required XML element <{tag}> in gazette payload."
            )
        return v

    def_reg = _opt(root, "regime_code") or "ACT_709"
    pc = root.find("provisions")
    provs = [
        GazetteProvisionSpec(
            node_id=_req(pe, "node_id"),
            section_code=_req(pe, "section_code"),
            text=_req(pe, "text"),
            language=_opt(pe, "language") or "en",
            version=int(_opt(pe, "version") or "1"),
            hierarchy_level=_d.HierarchyLevel(_opt(pe, "hierarchy_level") or "Section"),
            parent_node_id=_opt(pe, "parent_node_id"),
            amends_node_id=_opt(pe, "amends_node_id"),
            repeals_node_id=_opt(pe, "repeals_node_id"),
            bilingual_pair_id=_opt(pe, "bilingual_pair_id"),
            authoritative_language=(
                _opt(pe, "authoritative_language") or "true"
            ).lower()
            == "true",
            cites_node_ids=[
                c.text.strip()
                for c in pe.findall("cites/node_id")
                if c.text and c.text.strip()
            ],
            territorial_scope=[
                _d.TerritorialScope(s.text.strip())
                for s in pe.findall("territorial_scope/scope")
                if s.text and s.text.strip()
            ]
            or [_d.TerritorialScope.ALL_MALAYSIA],
            deontic_constraints=[
                _d.DeonticConstraint(
                    constraint_id=_opt(ce, "constraint_id") or "",
                    regime_id=_opt(ce, "regime_id") or def_reg,
                    modality=_opt(ce, "modality") or "OBLIGATION",  # type: ignore[arg-type]
                    metric_key=_req(ce, "metric_key"),
                    operator=_opt(ce, "operator") or "<=",  # type: ignore[arg-type]
                    threshold_value=_parse_constraint_val(_req(ce, "threshold_value")),
                    unit=_opt(ce, "unit") or "",
                    recipient=_opt(ce, "recipient"),
                    notice_stage=_opt(ce, "notice_stage"),
                    description=_opt(ce, "description") or "",
                )
                for ce in pe.findall("deontic_constraints/constraint")
            ],
            source_uri=_opt(pe, "source_uri") or "",
            pdf_page=int(_opt(pe, "pdf_page") or "1"),
        )
        for pe in (
            pc.findall("provision") if pc is not None else root.findall("provision")
        )
    ]
    et_raw, tr_raw = _opt(root, "effective_to"), _opt(root, "authority_tier")
    return GazetteInstrumentPayload(
        gazette_ref=_req(root, "gazette_ref"),
        act_name=_req(root, "act_name"),
        act_number=_req(root, "act_number"),
        gazette_date=date.fromisoformat(_req(root, "gazette_date")),
        effective_from=date.fromisoformat(_req(root, "effective_from")),
        effective_to=date.fromisoformat(et_raw) if et_raw else None,
        regime_code=def_reg,
        authority_tier=_d.AuthorityTier(int(tr_raw))
        if tr_raw
        else _d.AuthorityTier.TIER_3_SUBSIDIARY_LEGISLATION,
        provisions=provs,
    )


def ingest_gazette_instrument(
    payload: GazetteInstrumentPayload, store: TemporalGraphStore | None = None
) -> GazetteIngestionResult:
    """Idempotently ingests a validated `GazetteInstrumentPayload` into `store`."""
    st = store or get_default_temporal_store()
    ins, upd, skp, rep = list[str](), list[str](), list[str](), list[str]()
    e0 = len(st.edges)
    for sp in payload.provisions:
        ct = sp.text.strip()
        ch = hashlib.sha256(ct.encode("utf-8")).hexdigest()
        ex = st.nodes.get(sp.node_id)
        if ex is not None and (
            ex.content_hash,
            ex.gazette_ref,
            ex.effective_from,
            ex.effective_to,
            ex.deontic_constraints,
        ) == (
            ch,
            payload.gazette_ref,
            payload.effective_from,
            payload.effective_to,
            sp.deontic_constraints,
        ):
            skp.append(sp.node_id)
            continue
        node = _d.StatutoryNode(
            node_id=sp.node_id,
            act_name=payload.act_name,
            act_number=payload.act_number,
            section_code=sp.section_code,
            version=sp.version,
            hierarchy_level=sp.hierarchy_level,
            parent_node_id=sp.parent_node_id,
            language=sp.language,
            authoritative_language=sp.authoritative_language,
            text=sp.text,
            valid_from=payload.effective_from,
            effective_from=payload.effective_from,
            effective_to=payload.effective_to,
            gazette_ref=payload.gazette_ref,
            gazette_date=payload.gazette_date,
            authority_tier=payload.authority_tier,
            territorial_scope=sp.territorial_scope,
            regime_code=payload.regime_code,
            deontic_constraints=sp.deontic_constraints,
            carve_out_metadata=sp.carve_out_metadata,
            source_spans=[
                _d.SourceSpan(
                    span_id=f"SPAN-{sp.node_id}",
                    doc_id=payload.act_number.lower().replace(" ", "-"),
                    source_uri=sp.source_uri
                    or f"https://lom.agc.gov.my/ilims/{sp.node_id.lower()}",
                    act_number=payload.act_number,
                    section_id=sp.section_code,
                    canonical_citation=short_citation(
                        payload.gazette_ref, sp.section_code
                    ),
                    language=sp.language,
                    pdf_page=sp.pdf_page,
                    start_char=0,
                    end_char=max(1, len(ct)),
                    content_sha256=ch,
                    text=sp.text,
                )
            ],
        )
        st.upsert_node(node, amends_node_id=sp.amends_node_id)
        (ins if ex is None else upd).append(sp.node_id)
        if sp.repeals_node_id and sp.repeals_node_id in st.nodes:
            st.repeal_node(
                sp.repeals_node_id,
                sp.node_id,
                payload.effective_from,
                gazette_ref=payload.gazette_ref,
            )
            rep.append(sp.repeals_node_id)
        for cid in sp.cites_node_ids:
            st.add_citation(
                sp.node_id, cid, payload.effective_from, gazette_ref=payload.gazette_ref
            )
        if sp.bilingual_pair_id and (pt := st.nodes.get(sp.bilingual_pair_id)):
            en_id, bm_id = (
                (node.node_id, pt.node_id)
                if node.normalized_language == "en"
                else (pt.node_id, node.node_id)
            )
            st.link_translation(
                en_id,
                bm_id,
                node.node_id if sp.authoritative_language else pt.node_id,
                payload.effective_from,
                gazette_ref=payload.gazette_ref,
            )
    return GazetteIngestionResult(
        gazette_ref=payload.gazette_ref,
        inserted_node_ids=ins,
        updated_node_ids=upd,
        skipped_unchanged_node_ids=skp,
        repealed_node_ids=rep,
        edges_recorded=len(st.edges) - e0,
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Idempotent Malaysian Federal Gazette Ingestor CLI"
    )
    p.add_argument(
        "--input", required=True, help="Path to JSON or XML gazette instrument file."
    )
    p.add_argument("--backend", choices=["memory", "neo4j"], default="memory")
    a = p.parse_args(argv)
    ip = Path(a.input)
    raw = ip.read_text(encoding="utf-8")
    pl = (
        parse_gazette_xml(raw)
        if ip.suffix.lower() == ".xml" or raw.lstrip().startswith("<")
        else parse_gazette_json(raw)
    )
    print(
        ingest_gazette_instrument(
            pl, store=create_temporal_store(backend_mode=a.backend, seed_defaults=True)
        ).model_dump_json(indent=2)
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
