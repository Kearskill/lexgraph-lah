import hashlib
import json
import re
from datetime import date
from pathlib import Path
from typing import Any

from lexgraph_lah.graph.bilingual_router import resolve_cross_lingual_statute_aliases
from lexgraph_lah.graph.temporal_store import TemporalGraphStore
from lexgraph_lah.schemas import domain as _d

_TOP_HEADER_RE = re.compile(
    r"(?m)^(?P<kind>PART|BAHAGIAN|CHAPTER|BAB|Section|Seksyen)\s+(?P<code>[IVXLCDM0-9]+[A-Za-z]?)\b[^\n]*"
)
_SUB_RE = re.compile(r"(?m)^[ \t]*(?P<code>\(\d+[A-Za-z]?\))")
_PROVISO_RE = re.compile(
    r"(?im)^[ \t]*(?P<marker>Provided\s+that\b|Dengan\s+syarat\s+bahawa\b)"
)
_ILLUSTRATION_RE = re.compile(
    r"(?im)^[ \t]*(?P<marker>Illustrations?\b|Misalan\b)\s*:?"
)


def _trim_span(raw_text: str, start: int, end: int) -> tuple[int, int, str]:
    seg = raw_text[start:end]
    start += len(seg) - len(seg.lstrip())
    end = max(min(len(raw_text), start + 1), start + len(raw_text[start:end].rstrip()))
    return start, end, raw_text[start:end]


def _make_source_span(
    span_id: str,
    doc_id: str,
    source_uri: str,
    act_number: str,
    section_id: str,
    canonical_citation: str,
    language: str,
    start_char: int,
    end_char: int,
    text: str,
    pdf_page: int = 1,
) -> _d.SourceSpan:
    dg = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return _d.SourceSpan(
        span_id=span_id,
        doc_id=doc_id,
        source_uri=source_uri,
        act_number=act_number,
        section_id=section_id,
        canonical_citation=canonical_citation,
        language=language,
        pdf_page=pdf_page,
        start_char=start_char,
        end_char=end_char,
        char_offset_start=start_char,
        char_offset_end=end_char,
        content_sha256=dg,
        sha256_hash=dg,
        text=text,
    )


def ingest_structured_statute(
    store: TemporalGraphStore,
    raw_text: str,
    doc_id: str,
    source_uri: str,
    act_name: str,
    act_number: str,
    language: str,
    effective_from: date,
    version: int = 1,
    authority_tier: _d.AuthorityTier = _d.AuthorityTier.TIER_2_ACT_OF_PARLIAMENT,
    amendment_act_ref: str | None = None,
    territorial_scope: list[_d.TerritorialScope] | None = None,
    id_prefix: str | None = None,
) -> list[_d.StatutoryNode]:
    """Splits a Malaysian Act along Act -> Part -> Chapter -> Section -> Subsection/Proviso/Illustration boundaries."""
    scope = territorial_scope or [_d.TerritorialScope.ALL_MALAYSIA]
    nl = "ms" if language.lower() in {"bm", "ms"} else "en"
    lt, pfx = (
        nl.upper(),
        id_prefix or re.sub(r"[^A-Za-z0-9]+", "-", doc_id).strip("-").upper(),
    )
    out: list[_d.StatutoryNode] = []

    def _emit(
        nid: str,
        sc: str,
        lvl: _d.HierarchyLevel,
        txt: str,
        s_i: int,
        e_i: int,
        cit: str,
        pid: str | None = None,
        pc: str | None = None,
        cc: str | None = None,
        sub: str | None = None,
    ) -> None:
        node = _d.StatutoryNode(
            node_id=nid,
            act_name=act_name,
            act_number=act_number,
            section_code=sc,
            part_code=pc,
            chapter_code=cc,
            subsection_code=sub,
            hierarchy_level=lvl,
            parent_node_id=pid,
            version=version,
            language=nl,
            text=txt,
            valid_from=effective_from,
            effective_from=effective_from,
            is_in_force=True,
            amendment_act_ref=amendment_act_ref,
            gazette_ref=amendment_act_ref or act_number,
            authority_tier=authority_tier,
            territorial_scope=scope,
            source_spans=[
                _make_source_span(
                    f"SPAN-{nid}",
                    doc_id,
                    source_uri,
                    act_number,
                    sc,
                    cit,
                    nl,
                    s_i,
                    e_i,
                    txt,
                )
            ],
        )
        store.upsert_node(node)
        out.append(node)

    ms = list(_TOP_HEADER_RE.finditer(raw_text))
    a_s, a_e, a_t = _trim_span(
        raw_text, 0, max(1, ms[0].start() if ms else len(raw_text))
    )
    if not a_t:
        a_s, a_e, a_t = _trim_span(raw_text, 0, len(raw_text))
    aid = f"{pfx}-ACT-V{version}-{lt}"
    _emit(
        aid,
        act_number.upper().replace(" ", "-"),
        _d.HierarchyLevel.ACT,
        a_t,
        a_s,
        a_e,
        f"{act_name} [{act_number}]",
    )
    cpid = cpc = ccid = ccc = None
    for idx, m in enumerate(ms):
        kr, cd = m.group("kind").upper(), m.group("code").upper()
        b_s, b_e, b_t = _trim_span(
            raw_text,
            m.start(),
            ms[idx + 1].start() if idx + 1 < len(ms) else len(raw_text),
        )
        if kr in {"PART", "BAHAGIAN"}:
            cpc, cpid, ccid, ccc = (
                f"PART-{cd}",
                f"{pfx}-PART-{cd}-V{version}-{lt}",
                None,
                None,
            )
            _emit(
                cpid,
                cpc,
                _d.HierarchyLevel.PART,
                b_t,
                b_s,
                b_e,
                f"{act_number}, {kr.title()} {cd}",
                aid,
                cpc,
            )
        elif kr in {"CHAPTER", "BAB"}:
            ccc, ccid = f"CHAPTER-{cd}", f"{pfx}-CHAPTER-{cd}-V{version}-{lt}"
            _emit(
                ccid,
                ccc,
                _d.HierarchyLevel.CHAPTER,
                b_t,
                b_s,
                b_e,
                f"{act_number}, {kr.title()} {cd}",
                cpid or aid,
                cpc,
                ccc,
            )
        else:
            sc_c, sid = f"SEC-{cd}", f"{pfx}-SEC-{cd}-V{version}-{lt}"
            _emit(
                sid,
                sc_c,
                _d.HierarchyLevel.SECTION,
                b_t,
                b_s,
                b_e,
                f"{act_number} s. {cd}",
                ccid or cpid or aid,
                cpc,
                ccc,
            )
            subs = sorted(
                [
                    *(
                        (sm.start(), _d.HierarchyLevel.SUBSECTION, sm.group("code"))
                        for sm in _SUB_RE.finditer(raw_text, m.end(), b_e)
                    ),
                    *(
                        (pm.start(), _d.HierarchyLevel.PROVISO, "PROVISO")
                        for pm in _PROVISO_RE.finditer(raw_text, m.end(), b_e)
                    ),
                    *(
                        (im.start(), _d.HierarchyLevel.ILLUSTRATION, "ILLUSTRATION")
                        for im in _ILLUSTRATION_RE.finditer(raw_text, m.end(), b_e)
                    ),
                ],
                key=lambda x: x[0],
            )
            cnt = {_d.HierarchyLevel.PROVISO: 0, _d.HierarchyLevel.ILLUSTRATION: 0}
            for si, (sp, lv, mk) in enumerate(subs):
                cs, ce, ct = _trim_span(
                    raw_text, sp, subs[si + 1][0] if si + 1 < len(subs) else b_e
                )
                if not ct:
                    continue
                if lv == _d.HierarchyLevel.SUBSECTION:
                    cl = mk.strip("()").upper()
                    c_code, c_id, c_cit, s_fld = (
                        f"{sc_c}({cl})",
                        f"{sid}-SUB-{cl}",
                        f"{act_number} s. {cd}({cl})",
                        mk,
                    )
                else:
                    cnt[lv] += 1
                    n, (tag, itag, lbl) = (
                        cnt[lv],
                        (
                            ("PROVISO", "PROV", "Proviso")
                            if lv == _d.HierarchyLevel.PROVISO
                            else ("ILLUS", "ILLUS", "Illustration")
                        ),
                    )
                    c_code, c_id, c_cit, s_fld = (
                        f"{sc_c}-{tag}-{n}",
                        f"{sid}-{itag}-{n}",
                        f"{act_number} s. {cd} ({lbl} {n})",
                        f"{lbl} {n}",
                    )
                _emit(c_id, c_code, lv, ct, cs, ce, c_cit, sid, cpc, ccc, s_fld)
    return out


def ingest_amended_provision(
    store: TemporalGraphStore, prior_node_id: str, new_node: _d.StatutoryNode
) -> _d.StatutoryNode:
    """Ingests an amended provision strictly after `prior_node_id`'s effective_from."""
    ef = new_node.effective_from or new_node.valid_from
    if prior_node_id in store.nodes:
        pf = (pr := store.nodes[prior_node_id]).effective_from or pr.valid_from
        if ef <= pf:
            raise ValueError(
                f"Amendment effective_from ({ef}) must be strictly after prior node effective_from ({pf})."
            )
    store.upsert_node(new_node, amends_node_id=prior_node_id)
    return store.nodes[new_node.node_id]


class BilingualCrosswalkResolver:
    """Resolves cross-lingual Malaysian statutory aliases and links EN/BM node pairs."""

    @staticmethod
    def resolve_aliases(query: str) -> list[str]:
        return resolve_cross_lingual_statute_aliases(query)

    @staticmethod
    def link_corresponding_nodes(
        store: TemporalGraphStore,
        en_nodes: list[_d.StatutoryNode],
        bm_nodes: list[_d.StatutoryNode],
        authoritative: str = "ms",
        effective_date: date | None = None,
    ) -> list[tuple[str, str]]:
        idx = {
            (n.act_number, n.section_code, n.hierarchy_level, n.version): n
            for n in bm_nodes
            if n.normalized_language == "ms"
        }
        pairs: list[tuple[str, str]] = []
        for en in en_nodes:
            if en.normalized_language == "en" and (
                bm := idx.get(
                    (en.act_number, en.section_code, en.hierarchy_level, en.version)
                )
            ):
                store.link_translation(
                    en_node_id=en.node_id,
                    bm_node_id=bm.node_id,
                    authoritative_node_id=bm.node_id
                    if authoritative in {"ms", "bm"}
                    else en.node_id,
                    effective_date=effective_date or en.effective_from or en.valid_from,
                    gazette_ref=en.amendment_act_ref or en.gazette_ref,
                )
                pairs.append((en.node_id, bm.node_id))
        return pairs


def load_lineage_fixture_store(fixture_path: Path) -> TemporalGraphStore:
    """Loads a deterministic Malaysian bilingual statutory lineage JSON fixture."""
    pl: dict[str, Any] = json.loads(fixture_path.read_text(encoding="utf-8"))
    store = TemporalGraphStore()
    for d in pl.get("structured_statutes", []):
        ingest_structured_statute(
            store=store,
            raw_text=d["raw_text"],
            doc_id=d["doc_id"],
            source_uri=d["source_uri"],
            act_name=d["act_name"],
            act_number=d["act_number"],
            language=d["language"],
            effective_from=date.fromisoformat(d["effective_from"]),
            version=int(d.get("version", 1)),
            authority_tier=_d.AuthorityTier(int(d.get("authority_tier", 2))),
            amendment_act_ref=d.get("amendment_act_ref"),
            id_prefix=d.get("id_prefix"),
        )
    for p in pl.get("provisions", []):
        ef = date.fromisoformat(p["effective_from"])
        node = _d.StatutoryNode(
            node_id=p["node_id"],
            act_name=p["act_name"],
            act_number=p["act_number"],
            section_code=p["section_code"],
            part_code=p.get("part_code"),
            chapter_code=p.get("chapter_code"),
            subsection_code=p.get("subsection_code"),
            hierarchy_level=_d.HierarchyLevel(p.get("hierarchy_level", "Section")),
            parent_node_id=p.get("parent_node_id"),
            version=int(p.get("version", 1)),
            language=p["language"],
            text=p["text"],
            valid_from=ef,
            effective_from=ef,
            effective_to=date.fromisoformat(p["effective_to"])
            if p.get("effective_to")
            else None,
            is_in_force=bool(p.get("is_in_force", True)),
            amendment_act_ref=p.get("amendment_act_ref"),
            gazette_ref=p.get("amendment_act_ref") or p.get("gazette_ref"),
            authority_tier=_d.AuthorityTier(int(p.get("authority_tier", 2))),
            court_name=p.get("court_name"),
            case_citation=p.get("case_citation"),
            is_overruled=bool(p.get("is_overruled", False)),
            source_spans=[_d.SourceSpan(**sp) for sp in p.get("source_spans", [])],
        )
        if aids := p.get("amends_node_id"):
            ingest_amended_provision(store, aids, node)
        else:
            store.upsert_node(node)
    for lk in pl.get("bilingual_links", []):
        store.link_translation(
            en_node_id=lk["en_node_id"],
            bm_node_id=lk["bm_node_id"],
            authoritative_node_id=lk["authoritative_node_id"],
            effective_date=date.fromisoformat(lk["effective_date"]),
            gazette_ref=lk.get("gazette_ref"),
        )
    for jt in pl.get("judicial_treatments", []):
        store.add_judicial_treatment(
            case_node_id=jt["case_node_id"],
            target_node_id=jt["target_node_id"],
            edge_type=_d.TemporalEdgeType(jt["edge_type"]),
            effective_date=date.fromisoformat(jt["effective_date"]),
            gazette_ref=jt.get("gazette_ref"),
        )
    return store
