import math
import re
import threading
from collections import Counter

from lexgraph_lah.graph.bilingual_router import normalize_and_expand_query
from lexgraph_lah.schemas import domain as _d

_CONTENT_TOK_RE = re.compile(r"[a-z0-9.-]+")
_ALNUM_TOK_RE = re.compile(r"[a-z0-9]+")
_RERANK_CACHE_LOCK = threading.RLock()
_NKey = tuple[str, str, str, str, str, str, str, str, str]
_NODE_RERANK_CACHE: dict[_NKey, tuple[str, frozenset[str], str, str, str, str]] = {}
_NODE_TRIGRAM_CACHE: dict[_NKey, tuple[Counter[str], float]] = {}

AUTHORITY_WEIGHTS: dict[_d.AuthorityTier, float] = {
    _d.AuthorityTier.TIER_1_FEDERAL_CONSTITUTION: 1.00,
    _d.AuthorityTier.TIER_2_ACT_OF_PARLIAMENT: 0.90,
    _d.AuthorityTier.TIER_3_SUBSIDIARY_LEGISLATION: 0.80,
    _d.AuthorityTier.TIER_4_FEDERAL_COURT: 0.70,
    _d.AuthorityTier.TIER_5_COURT_OF_APPEAL: 0.60,
    _d.AuthorityTier.TIER_6_HIGH_COURT: 0.50,
    _d.AuthorityTier.TIER_7_SUBORDINATE_COURT: 0.40,
}
AUTHORITY_LABELS: dict[_d.AuthorityTier, str] = {
    _d.AuthorityTier.TIER_1_FEDERAL_CONSTITUTION: "Tier 1: Federal Constitution (Perlembagaan Persekutuan)",
    _d.AuthorityTier.TIER_2_ACT_OF_PARLIAMENT: "Tier 2: Acts of Parliament (Akta) & State Enactments",
    _d.AuthorityTier.TIER_3_SUBSIDIARY_LEGISLATION: "Tier 3: Subsidiary Legislation (P.U. (A), P.U. (B))",
    _d.AuthorityTier.TIER_4_FEDERAL_COURT: "Tier 4: Federal Court (Mahkamah Persekutuan)",
    _d.AuthorityTier.TIER_5_COURT_OF_APPEAL: "Tier 5: Court of Appeal (Mahkamah Rayuan)",
    _d.AuthorityTier.TIER_6_HIGH_COURT: "Tier 6: High Court (Mahkamah Tinggi Malaya & Sabah/Sarawak)",
    _d.AuthorityTier.TIER_7_SUBORDINATE_COURT: "Tier 7: Subordinate Courts & Statutory Tribunals",
}
_STOP_RAW = (
    "a an and apa apakah are as at atau bagaimana bagi be boleh by can dalam dan dari "
    "daripada dengan di do does for from how if in ini is it itu jika kalau ke kena "
    "kepada keperluan lah law laws legal malaysia may must of oleh on or pada "
    "peraturan provision provisions requirement requirements rule rules shall should "
    "statute statutory syarat tell tentang terangkan terhadap that the this tidak to "
    "under untuk what when where which who why will with yang"
)
_STOP = set(_STOP_RAW.split())


def filter_by_territorial_scope(
    nodes: list[_d.StatutoryNode], scope: _d.TerritorialScope | str | None
) -> list[_d.StatutoryNode]:
    """Filters statutory nodes by Malaysian territorial scope to prevent cross-jurisdiction leakage."""
    if scope is None:
        return list(nodes)
    tv = scope.value if isinstance(scope, _d.TerritorialScope) else str(scope).strip()
    all_my = _d.TerritorialScope.ALL_MALAYSIA.value
    if not tv or tv == all_my:
        return list(nodes)
    return [
        n for n in nodes if any(s.value in (tv, all_my) for s in n.territorial_scope)
    ]


def _trigram_profile(text: str) -> tuple[Counter[str], float]:
    if len(text) < 3:
        return Counter(), 0.0
    c = Counter(text[i : i + 3] for i in range(len(text) - 2))
    return c, math.sqrt(sum(v * v for v in c.values()))


def _cosine(ca: Counter[str], na: float, cb: Counter[str], nb: float) -> float:
    if na == 0.0 or nb == 0.0:
        return 0.0
    sm, lg = (cb, ca) if len(ca) > len(cb) else (ca, cb)
    dot = sum(v * lv for k, v in sm.items() if (lv := lg.get(k)))
    return min(1.0, max(0.0, dot / (na * nb))) if dot else 0.0


def _char_trigram_cosine(a: str, b: str) -> float:
    return _cosine(*_trigram_profile(a), *_trigram_profile(b))


def _content_tokens(text: str) -> list[str]:
    return [
        s
        for r in _CONTENT_TOK_RE.findall(text.lower())
        if len(s := r.strip(".-")) >= 2 and s not in _STOP
    ]


def _get_cached_node_features(
    node: _d.StatutoryNode,
) -> tuple[tuple[str, frozenset[str], str, str, str, str], tuple[Counter[str], float]]:
    key: _NKey = (
        node.node_id,
        node.content_hash,
        node.act_name,
        node.act_number,
        node.section_code,
        node.gazette_ref or "",
        node.amendment_act_ref or "",
        node.court_name or "",
        node.case_citation or "",
    )
    with _RERANK_CACHE_LOCK:
        feats, trig = _NODE_RERANK_CACHE.get(key), _NODE_TRIGRAM_CACHE.get(key)
    if feats is None:
        blob = " ".join(
            (
                node.node_id,
                node.act_name,
                node.act_number,
                node.section_code,
                node.gazette_ref or "",
                node.amendment_act_ref or "",
                node.court_name or "",
                node.case_citation or "",
                node.text,
            )
        ).lower()
        sec_n = (
            node.section_code.lower()
            .replace("sec-", "")
            .replace("seksyen-", "")
            .replace("art-", "")
        )
        feats = (
            blob,
            frozenset(_content_tokens(blob)),
            sec_n,
            node.act_number.lower(),
            node.act_name.lower(),
            (node.gazette_ref or "").lower(),
        )
        with _RERANK_CACHE_LOCK:
            if len(_NODE_RERANK_CACHE) >= 4096:
                _NODE_RERANK_CACHE.clear()
            _NODE_RERANK_CACHE[key] = feats
    if trig is None:
        trig = _trigram_profile(feats[0])
        with _RERANK_CACHE_LOCK:
            if len(_NODE_TRIGRAM_CACHE) >= 4096:
                _NODE_TRIGRAM_CACHE.clear()
            _NODE_TRIGRAM_CACHE[key] = trig
    return feats, trig


_QCtx = tuple[
    list[str], set[str], list[str], str, Counter[str], float, Counter[str], float
]


def _prepare_query_context(query: str, norm_q: str, exp: list[str]) -> _QCtx:
    qtok = _content_tokens(query) or [
        t for t in _ALNUM_TOK_RE.findall(query.lower()) if len(t) >= 2
    ]
    qset = set(qtok)
    etok = {t for t in _content_tokens(" ".join(exp)) if t not in qset}
    return (
        qtok,
        etok,
        [p for p in exp if " " in p],
        norm_q,
        *_trigram_profile(query.lower()),
        *_trigram_profile(norm_q),
    )


def _score_node_prepared(q_ctx: _QCtx, node: _d.StatutoryNode) -> float:
    qtok, etok, phrases, norm_q, qtr, qnr, qtn, qnn = q_ctx
    if not qtok:
        return 0.0
    (blob, ntok, sec_n, act_no, act_nm, gaz), (nt, nn) = _get_cached_node_features(node)
    dm = sum(1 for t in qtok if t in ntok or t in blob)
    em = sum(1 for t in etok if t in ntok or t in blob)
    if dm == 0 and em == 0:
        return round(min(0.32, _cosine(qtr, qnr, nt, nn) * 0.65), 4)
    ql = max(1.0, float(len(qtok)))
    cov = max(dm / ql, min(1.0, (dm + em * 0.85) / ql) * 0.96)
    pb = 0.10 if any(p in blob for p in phrases) else 0.0
    sb = (
        (
            0.14
            if sec_n
            and any(
                f"{pfx} {sec_n}" in norm_q or f"sec-{sec_n}" in norm_q
                for pfx in ("section", "seksyen", "article", "perkara")
            )
            else 0.0
        )
        + (0.08 if act_no in norm_q or act_nm in norm_q else 0.0)
        + (0.10 if gaz and gaz in norm_q else 0.0)
    )
    return round(
        max(0.0, min(1.0, 0.80 * cov + 0.14 * _cosine(qtn, qnn, nt, nn) + pb + sb)), 4
    )


def compute_hybrid_relevance_score(
    query: str, normalized_query: str, expanded_terms: list[str], node: _d.StatutoryNode
) -> float:
    return _score_node_prepared(
        _prepare_query_context(query, normalized_query, expanded_terms), node
    )


def rerank_statutes_and_spans(
    query: str,
    nodes: list[_d.StatutoryNode],
    abstention_threshold: float = 0.78,
    territorial_scope: _d.TerritorialScope | str | None = None,
) -> tuple[bool, float, str, str, list[_d.ScoredSourceSpan]]:
    """Executes bilingual normalization, territorial isolation, 7-tier reranking, and Abstention Gate."""
    norm_q, det_l, exp = normalize_and_expand_query(query)
    q_ctx = _prepare_query_context(query, norm_q, exp)
    spans, max_sc = list[_d.ScoredSourceSpan](), 0.0
    for n in filter_by_territorial_scope(nodes, territorial_scope):
        vs = _score_node_prepared(q_ctx, n)
        max_sc = max(max_sc, vs)
        if vs < abstention_threshold:
            continue
        aw = AUTHORITY_WEIGHTS.get(n.authority_tier, 0.70)
        comp = round(
            max(
                0.0, min(1.0, 0.75 * vs + 0.25 * aw - (0.25 if n.is_overruled else 0.0))
            ),
            4,
        )
        lbl = AUTHORITY_LABELS.get(
            n.authority_tier, "Tier 2: Acts of Parliament (Akta) & State Enactments"
        )
        spans.extend(
            _d.ScoredSourceSpan(
                span=sp,
                node_id=n.node_id,
                act_name=n.act_name,
                authority_tier=n.authority_tier,
                authority_label=lbl,
                territorial_scope=n.territorial_scope,
                gazette_ref=n.gazette_ref,
                vector_score=vs,
                authority_weight=aw,
                final_score=comp,
                bilingual_node_id=n.translation_node_id,
            )
            for sp in n.source_spans
        )
    spans.sort(
        key=lambda i: (-i.final_score, int(i.authority_tier), i.node_id, i.span.span_id)
    )
    return (not spans), round(max_sc, 4), norm_q, det_l, spans
