import base64
import importlib
import json
import threading
import urllib.error
import urllib.request
import uuid
from collections.abc import Iterable
from datetime import date, timedelta
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import BaseModel, Field

from lexgraph_lah.config import settings
from lexgraph_lah.core.clock import today
from lexgraph_lah.graph.bilingual_critic import (
    audit_bilingual_divergence,
    audit_bilingual_pair,
)
from lexgraph_lah.graph.bilingual_router import normalize_and_expand_query
from lexgraph_lah.graph.reranker import (
    AUTHORITY_LABELS,
    AUTHORITY_WEIGHTS,
    filter_by_territorial_scope,
)
from lexgraph_lah.schemas.domain import (
    DEFAULT_LEGAL_DISCLAIMER,
    AmendmentTimelineEntry,
    AuthorityBreakdownItem,
    AuthorityTier,
    BilingualClausePair,
    BilingualDivergenceReport,
    GroundedClaim,
    HierarchyLevel,
    JudicialTreatmentItem,
    PointInTimeResearchRequest,
    PointInTimeResearchResponse,
    ProvisionLineageResponse,
    RetrievalExplainResponse,
    RetrievalSearchResponse,
    ScoredSourceSpan,
    SourceSpan,
    StatutoryEdge,
    StatutoryNode,
    StatutoryStatus,
    StatutoryVersionDiff,
    SubgraphVisualizationData,
    TemporalEdgeType,
    TerritorialScope,
)
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary
from lexgraph_lah.telemetry.tracer import measure_latency_ms

_HIER_EDGE_MAP = {
    HierarchyLevel.PART: TemporalEdgeType.HAS_PART,
    HierarchyLevel.CHAPTER: TemporalEdgeType.HAS_CHAPTER,
    HierarchyLevel.SECTION: TemporalEdgeType.HAS_SECTION,
    HierarchyLevel.SUBSECTION: TemporalEdgeType.HAS_SUBSECTION,
    HierarchyLevel.PROVISO: TemporalEdgeType.HAS_PROVISO,
    HierarchyLevel.ILLUSTRATION: TemporalEdgeType.HAS_ILLUSTRATION,
    HierarchyLevel.SOURCE_SPAN: TemporalEdgeType.HAS_SOURCE_SPAN,
}


class CypherQueryBundle(BaseModel):
    """Encapsulates a parameterized Cypher query and its parameter dictionary."""

    query: str
    params: dict[str, Any] = Field(default_factory=dict)


def _scope_clause(territorial_scope: str | None) -> tuple[str, dict[str, Any]]:
    if territorial_scope and territorial_scope != TerritorialScope.ALL_MALAYSIA.value:
        return (
            "AND ($territorial_scope IN s.territorial_scope OR 'All Malaysia' IN s.territorial_scope)\n",
            {"territorial_scope": territorial_scope},
        )
    return "", {}


def _iso(d: date | None) -> str | None:
    return d.isoformat() if d is not None else None


def build_upsert_amendment_cypher(
    new_node: StatutoryNode, predecessor_node_id: str | None = None
) -> CypherQueryBundle:
    """Generates a parameterized Cypher query to merge a StatutoryNode and close out its predecessor."""
    n = new_node
    ef, et = n.effective_from or n.valid_from, n.effective_to or n.valid_to
    params: dict[str, Any] = {
        **{
            k: getattr(n, k)
            for k in (
                "node_id",
                "act_name",
                "act_number",
                "section_code",
                "language",
                "version",
                "text",
                "is_in_force",
                "gazette_ref",
                "content_hash",
                "regime_code",
            )
        },
        "hierarchy_level": n.hierarchy_level.value,
        "valid_from": n.valid_from.isoformat(),
        "valid_to": _iso(n.valid_to),
        "effective_from": ef.isoformat(),
        "effective_to": _iso(et),
        "prev_effective_to": (ef - timedelta(days=1)).isoformat(),
        "amendment_act_ref": n.amendment_act_ref or n.gazette_ref,
        "gazette_date": _iso(n.gazette_date),
        "authority_tier": int(n.authority_tier),
        "territorial_scope": [s.value for s in n.territorial_scope],
        "status": n.status.value,
        "carve_out_metadata_json": json.dumps(n.carve_out_metadata, sort_keys=True)
        if n.carve_out_metadata is not None
        else None,
        "predecessor_id": predecessor_node_id,
    }
    base = (
        "MERGE (n:StatutoryNode {node_id: $node_id})\nSET n.act_name = $act_name, n.act_number = $act_number, "
        "n.section_code = $section_code, n.hierarchy_level = $hierarchy_level, n.language = $language, n.version = $version, n.text = $text, "
        "n.valid_from = date($valid_from), n.valid_to = CASE WHEN $valid_to IS NOT NULL THEN date($valid_to) ELSE null END, "
        "n.effective_from = date($effective_from), n.effective_to = CASE WHEN $effective_to IS NOT NULL THEN date($effective_to) ELSE null END, "
        "n.is_in_force = $is_in_force, n.amendment_act_ref = $amendment_act_ref, n.gazette_ref = $gazette_ref, "
        "n.gazette_date = CASE WHEN $gazette_date IS NOT NULL THEN date($gazette_date) ELSE null END, "
        "n.authority_tier = $authority_tier, n.territorial_scope = $territorial_scope, n.status = $status, "
        "n.content_hash = $content_hash, n.regime_code = $regime_code, n.carve_out_metadata_json = $carve_out_metadata_json\n"
    )
    tail = (
        "WITH n\nMATCH (prev:StatutoryNode {node_id: $predecessor_id})\n"
        "SET prev.valid_to = date($valid_from), prev.effective_to = date($prev_effective_to), prev.is_in_force = false, prev.status = 'AMENDED'\n"
        "MERGE (prev)-[r:AMENDED_BY]->(n)\nSET r.effective_date = date($valid_from), r.gazette_ref = $gazette_ref\n"
        "MERGE (prev)-[rs:SUPERSEDED_BY]->(n)\nSET rs.effective_date = date($valid_from), rs.gazette_ref = $gazette_ref\n"
        "MERGE (n)-[ra:AMENDS]->(prev)\nSET ra.effective_date = date($valid_from), ra.gazette_ref = $gazette_ref\nRETURN n, prev"
        if predecessor_node_id
        else "RETURN n"
    )
    return CypherQueryBundle(query=base + tail, params=params)


def build_repeal_cypher(
    target_node_id: str,
    repealing_node_id: str,
    effective_date: date,
    gazette_ref: str | None = None,
) -> CypherQueryBundle:
    """Generates a parameterized Cypher query marking a statutory node as REPEALED_BY / REPEALS."""
    q = (
        "MATCH (target:StatutoryNode {node_id: $target_node_id})\nMATCH (rep:StatutoryNode {node_id: $repealing_node_id})\n"
        "SET target.valid_to = date($effective_date), target.effective_to = date($prev_effective_to), target.is_in_force = false, target.status = 'REPEALED'\n"
        "MERGE (target)-[r:REPEALED_BY]->(rep)\nSET r.effective_date = date($effective_date), r.gazette_ref = $gazette_ref\n"
        "MERGE (rep)-[rr:REPEALS]->(target)\nSET rr.effective_date = date($effective_date), rr.gazette_ref = $gazette_ref\nRETURN target, rep"
    )
    return CypherQueryBundle(
        query=q,
        params={
            "target_node_id": target_node_id,
            "repealing_node_id": repealing_node_id,
            "effective_date": effective_date.isoformat(),
            "prev_effective_to": (effective_date - timedelta(days=1)).isoformat(),
            "gazette_ref": gazette_ref,
        },
    )


def _not_repealed(var: str, r1: str, r2: str) -> str:
    return (
        f"AND NOT EXISTS {{ MATCH ({var})-[{r1}:REPEALED_BY]->(:StatutoryNode) WHERE {r1}.effective_date <= date($as_of_date) }}\n"
        f"AND NOT EXISTS {{ MATCH (:StatutoryNode)-[{r2}:REPEALS_UPON_COMMENCEMENT]->({var}) WHERE {r2}.effective_date <= date($as_of_date) }}\n"
    )


def build_point_in_time_cypher(
    as_of_date: date,
    act_name: str | None = None,
    max_citation_hops: int = 2,
    territorial_scope: str | None = None,
) -> CypherQueryBundle:
    """Generates a point-in-time Graph-RAG Cypher traversal query active on `as_of_date`."""
    hops = max(1, min(max_citation_hops, 4))
    sc_c, sc_p = _scope_clause(territorial_scope)
    act_c = "AND s.act_name = $act_name\n" if act_name else ""
    q = (
        "MATCH (s:StatutoryNode)\nWHERE s.valid_from <= date($as_of_date) AND (s.valid_to IS NULL OR s.valid_to > date($as_of_date))\n"
        f"{act_c}{sc_c}{_not_repealed('s', 'r', 'ru')}"
        f"OPTIONAL MATCH (s)-[:CITES|BM_EN_EQUIVALENT|HAS_TRANSLATION*1..{hops}]-(cited:StatutoryNode)\n"
        "WHERE cited.valid_from <= date($as_of_date) AND (cited.valid_to IS NULL OR cited.valid_to > date($as_of_date))\n"
        f"{_not_repealed('cited', 'cr', 'cru')}"
        "OPTIONAL MATCH (c:StatutoryNode)-[jt:INTERPRETS|APPLIES|DISTINGUISHES]->(s)\nWHERE c.effective_from <= date($as_of_date)\n"
        "RETURN s, collect(DISTINCT cited) AS cited_context, collect(DISTINCT c) AS judicial_context\n"
        "ORDER BY s.authority_tier ASC, s.act_name, s.section_code"
    )
    params: dict[str, Any] = {"as_of_date": as_of_date.isoformat(), **sc_p}
    if act_name:
        params["act_name"] = act_name
    return CypherQueryBundle(query=q, params=params)


def build_pending_commencement_cypher(
    as_of_date: date, territorial_scope: str | None = None
) -> CypherQueryBundle:
    """The Cypher query for provisions that are gazetted but not yet in force."""
    sc_c, sc_p = _scope_clause(territorial_scope)
    q = (
        "MATCH (s:StatutoryNode)\nWHERE s.gazette_date IS NOT NULL AND s.gazette_date <= date($as_of_date) AND s.valid_from > date($as_of_date)\n"
        f"{sc_c}RETURN s\nORDER BY s.authority_tier ASC, s.act_name, s.section_code"
    )
    return CypherQueryBundle(
        query=q, params={"as_of_date": as_of_date.isoformat(), **sc_p}
    )


def build_upsert_edge_cypher(edge: StatutoryEdge) -> CypherQueryBundle:
    """Generates a parameterized Cypher query to merge a typed StatutoryEdge between nodes."""
    rt = edge.edge_type.value
    if not rt.replace("_", "").isalnum():
        raise ValueError(f"Invalid Cypher relationship type: {rt}")
    return CypherQueryBundle(
        query=f"MATCH (src:StatutoryNode {{node_id: $source_id}})\nMATCH (dst:StatutoryNode {{node_id: $target_id}})\nMERGE (src)-[r:{rt}]->(dst)\nSET r.effective_date = date($effective_date), r.gazette_ref = $gazette_ref\nRETURN src.node_id AS source_id, dst.node_id AS target_id",
        params={
            "source_id": edge.source_id,
            "target_id": edge.target_id,
            "effective_date": edge.effective_date.isoformat(),
            "gazette_ref": edge.gazette_ref,
        },
    )


@runtime_checkable
class GraphBackend(Protocol):
    """Persistence backend contract for TemporalGraphStore."""

    def execute_cypher(self, bundle: CypherQueryBundle) -> list[dict[str, Any]]: ...
    def health_check(self) -> bool: ...
    def close(self) -> None: ...


class InMemoryGraphBackend:
    """Zero-dependency in-memory default backend (`GRAPH_BACKEND=memory`)."""

    def execute_cypher(self, bundle: CypherQueryBundle) -> list[dict[str, Any]]:
        return []

    def health_check(self) -> bool:
        return True

    def close(self) -> None:
        return None


def _normalize_neo4j_value(val: Any) -> Any:
    if isinstance(val, list):
        return [_normalize_neo4j_value(v) for v in val]
    if isinstance(val, dict) or (hasattr(val, "items") and hasattr(val, "element_id")):
        return {k: _normalize_neo4j_value(v) for k, v in val.items()}
    return val.iso_format() if hasattr(val, "iso_format") else val


class Neo4jGraphBackend:
    """Persistent Neo4j 5 backend (`GRAPH_BACKEND=neo4j`) via Bolt driver or Transactional HTTP API."""

    def __init__(
        self,
        uri: str | None = None,
        http_url: str | None = None,
        user: str | None = None,
        password: str | None = None,
        database: str | None = None,
        *,
        driver: Any | None = None,
        executor: Any | None = None,
    ) -> None:
        ru, rp = settings.resolved_neo4j_credentials()
        self.uri, self.http_url = (
            uri or settings.neo4j_uri,
            (http_url or settings.neo4j_http_url).rstrip("/"),
        )
        self.user, self.password, self.database = (
            user or ru,
            password or rp,
            database or settings.neo4j_database,
        )
        self._driver, self._executor, self._executed_bundles = (
            driver,
            executor,
            list[CypherQueryBundle](),
        )
        if self._driver is None and self._executor is None:
            try:
                gdb = getattr(importlib.import_module("neo4j"), "GraphDatabase", None)
                if gdb is not None:
                    self._driver = gdb.driver(self.uri, auth=(self.user, self.password))
            except ImportError:
                self._driver = None

    @property
    def executed_bundles(self) -> list[CypherQueryBundle]:
        return list(self._executed_bundles)

    def _execute_http_cypher(self, bundle: CypherQueryBundle) -> list[dict[str, Any]]:
        creds = base64.b64encode(f"{self.user}:{self.password}".encode()).decode(
            "ascii"
        )
        req = urllib.request.Request(
            f"{self.http_url}/db/{self.database}/tx/commit",
            data=json.dumps(
                {
                    "statements": [
                        {"statement": bundle.query, "parameters": bundle.params}
                    ]
                }
            ).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Authorization": f"Basic {creds}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                parsed = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RuntimeError(f"Neo4j HTTP Cypher execution failed: {exc}") from exc
        if errs := parsed.get("errors") or []:
            raise RuntimeError(f"Neo4j Cypher error: {errs}")
        return [
            dict(zip(res.get("columns") or [], item.get("row") or [], strict=False))
            for res in (parsed.get("results") or [])
            for item in (res.get("data") or [])
        ]

    def execute_cypher(self, bundle: CypherQueryBundle) -> list[dict[str, Any]]:
        self._executed_bundles.append(bundle)
        if self._executor is not None:
            return (
                list(out)
                if (out := self._executor(bundle.query, bundle.params)) is not None
                else []
            )
        if self._driver is not None:
            with self._driver.session(database=self.database) as sess:
                return [
                    {k: _normalize_neo4j_value(v) for k, v in dict(rec).items()}
                    for rec in sess.run(bundle.query, bundle.params)
                ]
        return self._execute_http_cypher(bundle)

    def ensure_constraints(self) -> None:
        from lexgraph_lah.storage.ddl import NEO4J_BOOTSTRAP_STATEMENTS

        for stmt in NEO4J_BOOTSTRAP_STATEMENTS:
            self.execute_cypher(CypherQueryBundle(query=stmt, params={}))

    def health_check(self) -> bool:
        errs: list[type[BaseException]] = [RuntimeError, OSError, ValueError]
        try:
            exc_m = importlib.import_module("neo4j.exceptions")
            errs.extend(
                c
                for n in ("Neo4jError", "DriverError")
                if isinstance(c := getattr(exc_m, n, None), type)
                and issubclass(c, BaseException)
            )
        except ImportError:
            pass
        try:
            self.execute_cypher(CypherQueryBundle(query="RETURN 1 AS ok", params={}))
            return True
        except tuple(errs):
            return False

    def close(self) -> None:
        if self._driver is not None and hasattr(self._driver, "close"):
            self._driver.close()


_SCOPE_BIT: dict[str, int] = {
    TerritorialScope.PENINSULAR_MALAYSIA.value: 1,
    TerritorialScope.SABAH.value: 2,
    TerritorialScope.SARAWAK.value: 4,
    TerritorialScope.LABUAN.value: 8,
    TerritorialScope.FEDERAL_TERRITORIES.value: 16,
    TerritorialScope.ALL_MALAYSIA.value: 63,
}
_CONT_LEVELS = frozenset(
    {
        HierarchyLevel.ACT,
        HierarchyLevel.PART,
        HierarchyLevel.CHAPTER,
        HierarchyLevel.PROVISO,
        HierarchyLevel.ILLUSTRATION,
    }
)
_INF_ORD = 9_999_999
_MAX_ANSWERS = 12  # provisions offered per question; each language version counts
_TEMPLATE_LOCK = threading.RLock()
_DEFAULT_STORE_TEMPLATE: "TemporalGraphStore | None" = None
_ORIG_SEED_FN: Any = None


def _node_scope_mask(scopes: list[TerritorialScope]) -> int:
    m = 0
    for s in scopes:
        m |= _SCOPE_BIT.get(s.value, 0)
    return m


class _CorpusIndex:
    """Immutable pre-sorted integer-indexed snapshot of a TemporalGraphStore."""

    __slots__ = (
        "act_name",
        "adj_cite",
        "adj_cite_tr",
        "eff_from_ord",
        "id_to_idx",
        "is_case",
        "is_container",
        "lang",
        "nodes",
        "norm_lang",
        "scope_mask",
        "upper_ord",
    )

    def __init__(
        self,
        nodes_map: dict[str, StatutoryNode],
        edges_by_source: dict[str, list[StatutoryEdge]],
        repeal_dates: dict[str, date],
    ) -> None:
        ordered = sorted(
            nodes_map.values(),
            key=lambda n: (
                int(n.authority_tier),
                n.act_name,
                n.section_code,
                n.version,
            ),
        )
        self.nodes: tuple[StatutoryNode, ...] = tuple(ordered)
        id_to_idx = {n.node_id: i for i, n in enumerate(ordered)}
        self.id_to_idx = id_to_idx
        ef_l: list[int] = []
        up_l: list[int] = []
        sm_l: list[int] = []
        ic_l: list[bool] = []
        is_c: list[bool] = []
        lg_l: list[str] = []
        nl_l: list[str] = []
        an_l: list[str] = []
        for n in ordered:
            ef = (n.effective_from or n.valid_from).toordinal()
            et = (
                n.effective_to.toordinal() + 1
                if n.effective_to is not None
                else _INF_ORD
            )
            vt = n.valid_to.toordinal() if n.valid_to is not None else _INF_ORD
            rd = repeal_dates.get(n.node_id)
            ro = rd.toordinal() if rd is not None else _INF_ORD
            ef_l.append(ef)
            up_l.append(min(et, vt, ro))
            sm_l.append(_node_scope_mask(n.territorial_scope))
            ic_l.append(n.hierarchy_level in _CONT_LEVELS)
            is_c.append(n.hierarchy_level == HierarchyLevel.CASE)
            lg_l.append(n.language)
            nl_l.append(n.normalized_language)
            an_l.append(n.act_name)
        self.eff_from_ord = tuple(ef_l)
        self.upper_ord = tuple(up_l)
        self.scope_mask = tuple(sm_l)
        self.is_container = tuple(ic_l)
        self.is_case = tuple(is_c)
        self.lang = tuple(lg_l)
        self.norm_lang = tuple(nl_l)
        self.act_name = tuple(an_l)
        tr_types = {TemporalEdgeType.HAS_TRANSLATION, TemporalEdgeType.BM_EN_EQUIVALENT}
        c_adj: list[tuple[tuple[int, int], ...]] = []
        ct_adj: list[tuple[tuple[int, int], ...]] = []
        for n in ordered:
            es = edges_by_source.get(n.node_id, ())
            c_rows: list[tuple[int, int]] = []
            ct_rows: list[tuple[int, int]] = []
            for e in es:
                ti = id_to_idx.get(e.target_id)
                if ti is None:
                    continue
                eo = e.effective_date.toordinal()
                if e.edge_type == TemporalEdgeType.CITES:
                    c_rows.append((ti, eo))
                    ct_rows.append((ti, eo))
                elif e.edge_type in tr_types:
                    ct_rows.append((ti, eo))
            c_adj.append(tuple(c_rows))
            ct_adj.append(tuple(ct_rows))
        self.adj_cite = tuple(c_adj)
        self.adj_cite_tr = tuple(ct_adj)


class TemporalGraphStore:
    """
    Bi-temporal, bilingual, hierarchy-aware Malaysian legal knowledge graph store
    supporting Act -> Part -> Chapter -> Section -> Subsection -> Proviso/Illustration ->
    SourceSpan provenance, BM/EN crosswalk, Gazette versioning, and judicial treatment.
    """

    def __init__(self, backend: GraphBackend | None = None) -> None:
        self._nodes: dict[str, StatutoryNode] = {}
        self._edges: list[StatutoryEdge] = []
        self._edge_keys: set[tuple[str, str, TemporalEdgeType, date, str | None]] = (
            set()
        )
        self._edges_by_source: dict[str, list[StatutoryEdge]] = {}
        self._edges_by_target: dict[str, list[StatutoryEdge]] = {}
        self._repeal_dates_by_node: dict[str, date] = {}
        self._overrule_edges_by_target: dict[str, list[StatutoryEdge]] = {}
        self._indexed_edge_count: int = 0
        self._indexed_node_count: int = 0
        self._corpus_index: _CorpusIndex | None = None
        self._mutation_version: int = 0
        self._envelope_cache: dict[tuple[Any, ...], Any] = {}
        self._pit_cache: dict[tuple[Any, ...], tuple[StatutoryNode, ...]] = {}
        self._cache_lock = threading.RLock()
        self._backend: GraphBackend = backend or InMemoryGraphBackend()

    def _clone_cow(self) -> "TemporalGraphStore":
        """O(1) copy-on-write clone sharing immutable _CorpusIndex until mutation."""
        c = TemporalGraphStore.__new__(TemporalGraphStore)
        c._nodes = dict(self._nodes)
        c._edges = list(self._edges)
        c._edge_keys = set(self._edge_keys)
        c._edges_by_source = {k: list(v) for k, v in self._edges_by_source.items()}
        c._edges_by_target = {k: list(v) for k, v in self._edges_by_target.items()}
        c._repeal_dates_by_node = dict(self._repeal_dates_by_node)
        c._overrule_edges_by_target = {
            k: list(v) for k, v in self._overrule_edges_by_target.items()
        }
        c._indexed_edge_count = self._indexed_edge_count
        c._indexed_node_count = self._indexed_node_count
        c._corpus_index = self._corpus_index
        c._mutation_version = 0
        c._envelope_cache = {}
        c._pit_cache = {}
        c._cache_lock = threading.RLock()
        c._backend = InMemoryGraphBackend()
        return c

    def _bump_mutation_version(self) -> None:
        lock = getattr(self, "_cache_lock", None)
        if lock is not None:
            lock.acquire()
        try:
            self._mutation_version = getattr(self, "_mutation_version", 0) + 1
            self._corpus_index = None
            if (cache := getattr(self, "_envelope_cache", None)) is not None:
                cache.clear()
            if (pcache := getattr(self, "_pit_cache", None)) is not None:
                pcache.clear()
        finally:
            if lock is not None:
                lock.release()

    @property
    def backend(self) -> GraphBackend:
        return self._backend

    @property
    def nodes(self) -> dict[str, StatutoryNode]:
        return dict(self._nodes)

    @property
    def edges(self) -> list[StatutoryEdge]:
        return list(self._edges)

    def _mk_edge(
        self,
        src: str,
        dst: str,
        et: TemporalEdgeType,
        d: date,
        g: str | None = None,
    ) -> None:
        self.add_edge(
            StatutoryEdge(
                source_id=src,
                target_id=dst,
                edge_type=et,
                effective_date=d,
                gazette_ref=g,
            )
        )

    def _close_node(
        self, node_id: str, cut_date: date, status: StatutoryStatus
    ) -> None:
        prev = self._nodes[node_id]
        eff_prev = prev.effective_from or prev.valid_from
        pet = cut_date - timedelta(days=1)
        self._nodes[node_id] = prev.model_copy(
            update={
                "valid_to": max(cut_date, prev.valid_from + timedelta(days=1)),
                "effective_to": pet if pet >= eff_prev else max(cut_date, eff_prev),
                "is_in_force": False,
                "status": status,
            }
        )

    def upsert_node(
        self, node: StatutoryNode, amends_node_id: str | None = None
    ) -> CypherQueryBundle:
        """Upsert node; if `amends_node_id` exists, close predecessor and link edges."""
        eff_date = node.effective_from or node.valid_from
        if amends_node_id and amends_node_id in self._nodes:
            self._close_node(amends_node_id, eff_date, StatutoryStatus.AMENDED)
            gref = node.amendment_act_ref or node.gazette_ref
            for s, t, et in (
                (amends_node_id, node.node_id, TemporalEdgeType.AMENDED_BY),
                (amends_node_id, node.node_id, TemporalEdgeType.SUPERSEDED_BY),
                (node.node_id, amends_node_id, TemporalEdgeType.AMENDS),
            ):
                self._mk_edge(s, t, et, eff_date, gref)
        self._nodes[node.node_id] = node
        self._bump_mutation_version()
        if node.parent_node_id and node.parent_node_id in self._nodes:
            self._mk_edge(
                node.node_id,
                node.parent_node_id,
                TemporalEdgeType.PART_OF,
                eff_date,
                node.gazette_ref,
            )
            if rel := _HIER_EDGE_MAP.get(node.hierarchy_level):
                self._mk_edge(
                    node.parent_node_id, node.node_id, rel, eff_date, node.gazette_ref
                )
        bundle = build_upsert_amendment_cypher(node, predecessor_node_id=amends_node_id)
        if not isinstance(self._backend, InMemoryGraphBackend):
            self._backend.execute_cypher(bundle)
        return bundle

    def repeal_node(
        self,
        target_node_id: str,
        repealing_node_id: str,
        effective_date: date,
        gazette_ref: str | None = None,
    ) -> CypherQueryBundle:
        """Marks `target_node_id` as repealed by `repealing_node_id` on `effective_date`."""
        for nid, lbl in (
            (target_node_id, "Target"),
            (repealing_node_id, "Repealing"),
        ):
            if nid not in self._nodes:
                raise KeyError(f"{lbl} statutory node '{nid}' not found in graph.")
        self._close_node(target_node_id, effective_date, StatutoryStatus.REPEALED)
        self._bump_mutation_version()
        self._mk_edge(
            target_node_id,
            repealing_node_id,
            TemporalEdgeType.REPEALED_BY,
            effective_date,
            gazette_ref,
        )
        self._mk_edge(
            repealing_node_id,
            target_node_id,
            TemporalEdgeType.REPEALS,
            effective_date,
            gazette_ref,
        )
        bundle = build_repeal_cypher(
            target_node_id, repealing_node_id, effective_date, gazette_ref=gazette_ref
        )
        if not isinstance(self._backend, InMemoryGraphBackend):
            self._backend.execute_cypher(bundle)
        return bundle

    def _index_edge(self, edge: StatutoryEdge) -> None:
        self._edge_keys.add(
            (
                edge.source_id,
                edge.target_id,
                edge.edge_type,
                edge.effective_date,
                edge.gazette_ref,
            )
        )
        self._edges_by_source.setdefault(edge.source_id, []).append(edge)
        self._edges_by_target.setdefault(edge.target_id, []).append(edge)
        if edge.edge_type == TemporalEdgeType.REPEALED_BY:
            cur = self._repeal_dates_by_node.get(edge.source_id)
            if cur is None or edge.effective_date < cur:
                self._repeal_dates_by_node[edge.source_id] = edge.effective_date
        elif edge.edge_type in {
            TemporalEdgeType.REPEALS,
            TemporalEdgeType.REPEALS_UPON_COMMENCEMENT,
        }:
            cur = self._repeal_dates_by_node.get(edge.target_id)
            if cur is None or edge.effective_date < cur:
                self._repeal_dates_by_node[edge.target_id] = edge.effective_date
        elif edge.edge_type == TemporalEdgeType.OVERRULES:
            self._overrule_edges_by_target.setdefault(edge.target_id, []).append(edge)

    def _ensure_edge_indexes(self) -> None:
        if getattr(self, "_indexed_edge_count", -1) == len(self._edges):
            return
        self._edge_keys = set()
        self._edges_by_source = {}
        self._edges_by_target = {}
        self._repeal_dates_by_node = {}
        self._overrule_edges_by_target = {}
        for edge in self._edges:
            self._index_edge(edge)
        self._indexed_edge_count = len(self._edges)
        self._corpus_index = None

    def _ensure_corpus_index(self) -> _CorpusIndex:
        self._ensure_edge_indexes()
        idx = getattr(self, "_corpus_index", None)
        if idx is not None and getattr(self, "_indexed_node_count", -1) == len(
            self._nodes
        ):
            return idx
        idx = _CorpusIndex(
            self._nodes, self._edges_by_source, self._repeal_dates_by_node
        )
        self._corpus_index = idx
        self._indexed_node_count = len(self._nodes)
        return idx

    def add_edge(self, edge: StatutoryEdge) -> None:
        self._ensure_edge_indexes()
        key = (
            edge.source_id,
            edge.target_id,
            edge.edge_type,
            edge.effective_date,
            edge.gazette_ref,
        )
        if key not in self._edge_keys:
            self._edges.append(edge)
            self._index_edge(edge)
            self._indexed_edge_count = len(self._edges)
            self._bump_mutation_version()
            if not isinstance(self._backend, InMemoryGraphBackend):
                self._backend.execute_cypher(build_upsert_edge_cypher(edge))

    def sync_to_backend(self) -> int:
        """Persists all in-memory StatutoryNodes and StatutoryEdges to the configured backend."""
        if isinstance(self._backend, InMemoryGraphBackend):
            return 0
        count = 0
        for node in self._nodes.values():
            self._backend.execute_cypher(build_upsert_amendment_cypher(node))
            count += 1
        for edge in self._edges:
            self._backend.execute_cypher(build_upsert_edge_cypher(edge))
            count += 1
        return count

    def query_point_in_time_from_backend(
        self,
        as_of_date: date,
        act_name: str | None = None,
        max_citation_hops: int = 2,
        territorial_scope: str | None = None,
    ) -> list[dict[str, Any]]:
        """Executes the parameterized point-in-time Cypher query against the backend."""
        bundle = build_point_in_time_cypher(
            as_of_date=as_of_date,
            act_name=act_name,
            max_citation_hops=max_citation_hops,
            territorial_scope=territorial_scope,
        )
        return self._backend.execute_cypher(bundle)

    def query_pending_commencement_from_backend(
        self,
        as_of_date: date,
        *,
        territorial_scope: str | None = None,
    ) -> list[dict[str, Any]]:
        """Asks the backend for provisions that are gazetted but not yet in force."""
        bundle = build_pending_commencement_cypher(
            as_of_date=as_of_date,
            territorial_scope=territorial_scope,
        )
        return self._backend.execute_cypher(bundle)

    def add_citation(
        self,
        source_id: str,
        target_id: str,
        effective_date: date,
        gazette_ref: str | None = None,
    ) -> None:
        self._mk_edge(
            source_id, target_id, TemporalEdgeType.CITES, effective_date, gazette_ref
        )

    def add_judicial_treatment(
        self,
        case_node_id: str,
        target_node_id: str,
        edge_type: TemporalEdgeType,
        effective_date: date,
        gazette_ref: str | None = None,
    ) -> None:
        """Records INTERPRETS, APPLIES, DISTINGUISHES, or OVERRULES edges."""
        if edge_type not in {
            TemporalEdgeType.INTERPRETS,
            TemporalEdgeType.APPLIES,
            TemporalEdgeType.DISTINGUISHES,
            TemporalEdgeType.OVERRULES,
        }:
            raise ValueError(f"Unsupported judicial treatment edge type: {edge_type}")
        self._mk_edge(
            case_node_id, target_node_id, edge_type, effective_date, gazette_ref
        )

    def link_translation(
        self,
        en_node_id: str,
        bm_node_id: str,
        authoritative_node_id: str,
        effective_date: date,
        gazette_ref: str | None = None,
    ) -> None:
        """Links EN/BM nodes with bidirectional translation and authority edges."""
        mutated = False
        for nid, other in ((en_node_id, bm_node_id), (bm_node_id, en_node_id)):
            if nid in self._nodes:
                self._nodes[nid] = self._nodes[nid].model_copy(
                    update={
                        "translation_node_id": other,
                        "authoritative_language": authoritative_node_id == nid,
                    }
                )
                mutated = True
        if mutated:
            self._bump_mutation_version()
        for rel in (
            TemporalEdgeType.HAS_TRANSLATION,
            TemporalEdgeType.BM_EN_EQUIVALENT,
        ):
            self._mk_edge(en_node_id, bm_node_id, rel, effective_date, gazette_ref)
            self._mk_edge(bm_node_id, en_node_id, rel, effective_date, gazette_ref)
        other_id = bm_node_id if authoritative_node_id == en_node_id else en_node_id
        self._mk_edge(
            other_id,
            authoritative_node_id,
            TemporalEdgeType.AUTHORITATIVE_TEXT,
            effective_date,
            gazette_ref,
        )

    def _is_repealed_on_or_before(self, node_id: str, as_of_date: date) -> bool:
        self._ensure_edge_indexes()
        repeal_date = self._repeal_dates_by_node.get(node_id)
        return repeal_date is not None and repeal_date <= as_of_date

    def _is_node_valid_on(self, node: StatutoryNode, as_of_date: date) -> bool:
        return node.is_active_on(as_of_date) and not self._is_repealed_on_or_before(
            node.node_id, as_of_date
        )

    def in_force(self, node_ids: Iterable[str], as_of_date: date) -> list[str]:
        """Returns the given provisions as they applied on `as_of_date`.

        If an amendment had not started yet, the version it amended is returned instead.
        Provisions that had not started at all are left out.
        """
        self._ensure_edge_indexes()
        found: dict[str, None] = {}
        for node_id in node_ids:
            node, seen = self._nodes.get(node_id), set[str]()
            while node and not self._is_node_valid_on(node, as_of_date):
                seen.add(node.node_id)
                amended = (
                    self._nodes.get(e.source_id)
                    for e in self._edges_by_target.get(node.node_id, ())
                    if e.edge_type == TemporalEdgeType.AMENDED_BY
                    and e.source_id not in seen
                )
                node = next(amended, None)
            if node:
                found[node.node_id] = None
        return list(found)

    def _overruling_case_on(self, node_id: str, as_of_date: date) -> str | None:
        self._ensure_edge_indexes()
        for edge in self._overrule_edges_by_target.get(node_id, ()):
            if edge.effective_date <= as_of_date:
                return edge.source_id
        return None

    def query_point_in_time(
        self,
        as_of_date: date,
        act_name: str | None = None,
        include_citations: bool = True,
        max_hops: int = 2,
        language: str | None = None,
        territorial_scope: TerritorialScope | str | None = None,
        include_containers: bool = False,
        include_translations: bool = False,
        include_cases: bool = False,
    ) -> list[StatutoryNode]:
        """Resolves StatutoryNodes active on `as_of_date` with optional territorial/citation traversal."""
        t_sv = (
            None
            if territorial_scope is None
            else (
                territorial_scope.value
                if isinstance(territorial_scope, TerritorialScope)
                else str(territorial_scope).strip()
            )
        )
        all_my = TerritorialScope.ALL_MALAYSIA.value
        ao = as_of_date.toordinal()
        pcache = getattr(self, "_pit_cache", None)
        lock = getattr(self, "_cache_lock", None)
        ck: tuple[Any, ...] | None = None
        if pcache is not None and lock is not None:
            ck = (
                getattr(self, "_mutation_version", 0),
                len(self._nodes),
                len(self._edges),
                ao,
                act_name,
                include_citations,
                max_hops,
                language,
                t_sv,
                include_containers,
                include_translations,
                include_cases,
            )
            with lock:
                if (hit := pcache.get(ck)) is not None:
                    return list(hit)
        idx = self._ensure_corpus_index()
        ef_o = idx.eff_from_ord
        up_o = idx.upper_ord
        sm_o = idx.scope_mask
        ic_o = idx.is_container
        ca_o = idx.is_case
        lg_o = idx.lang
        nl_o = idx.norm_lang
        an_o = idx.act_name
        nodes = idx.nodes
        norm_lang = "ms" if language in {"bm", "ms"} else language
        check_sc = bool(t_sv and t_sv != all_my)
        q_bit = _SCOPE_BIT.get(t_sv, 0) if check_sc and t_sv is not None else 0
        unknown_sc = check_sc and q_bit == 0
        n_total = len(nodes)

        def _scope_ok(i: int) -> bool:
            if not check_sc:
                return True
            if not unknown_sc:
                return bool(sm_o[i] & q_bit)
            return any(s.value in (t_sv, all_my) for s in nodes[i].territorial_scope)

        def _alive_i(i: int) -> bool:
            return (
                ef_o[i] <= ao < up_o[i]
                and (include_containers or not ic_o[i])
                and (include_cases or not ca_o[i])
                and (language is None or lg_o[i] == language or nl_o[i] == norm_lang)
                and _scope_ok(i)
            )

        selected = [
            i
            for i in range(n_total)
            if _alive_i(i) and (act_name is None or an_o[i] == act_name)
        ]
        if include_citations and max_hops > 0 and selected:
            sel_set = set(selected)
            frontier = list(selected)
            adj = idx.adj_cite_tr if include_translations else idx.adj_cite
            for _ in range(max_hops):
                nxt: list[int] = []
                for si in frontier:
                    for ti, eo in adj[si]:
                        if eo <= ao and ti not in sel_set and _alive_i(ti):
                            sel_set.add(ti)
                            nxt.append(ti)
                if not nxt:
                    break
                frontier = nxt
            selected = sorted(sel_set)
        result = tuple(nodes[i] for i in selected)
        if pcache is not None and lock is not None and ck is not None:
            with lock:
                if len(pcache) >= 512:
                    pcache.pop(next(iter(pcache)))
                pcache[ck] = result
        return list(result)

    def query_pending_commencement(
        self,
        as_of_date: date,
        *,
        territorial_scope: TerritorialScope | str | None = None,
        include_containers: bool = False,
        include_translations: bool = True,
    ) -> list[StatutoryNode]:
        """The provisions that are gazetted but not yet in force on a day."""
        self._ensure_edge_indexes()
        rep = self._repeal_dates_by_node
        excl = (
            set()
            if include_containers
            else {
                HierarchyLevel.ACT,
                HierarchyLevel.PART,
                HierarchyLevel.CHAPTER,
                HierarchyLevel.PROVISO,
                HierarchyLevel.ILLUSTRATION,
                HierarchyLevel.CASE,
            }
        )
        cands = [
            n
            for n in self._nodes.values()
            if n.is_gazetted_pending_on(as_of_date)
            and ((rd := rep.get(n.node_id)) is None or rd > as_of_date)
            and n.hierarchy_level not in excl
            and (include_translations or n.normalized_language == "en")
        ]
        return sorted(
            filter_by_territorial_scope(cands, territorial_scope),
            key=lambda n: (
                int(n.authority_tier),
                n.act_name,
                n.section_code,
                n.version,
            ),
        )

    def get_bilingual_pair(
        self,
        node_id: str,
        include_divergence: bool = False,
        as_of_date: date | None = None,
    ) -> BilingualClausePair | None:
        """Returns paired English and Bahasa Melayu StatutoryNodes + SourceSpans for a node."""
        if not (node := self._nodes.get(node_id)):
            return None
        partner = (
            self._nodes.get(node.translation_node_id)
            if node.translation_node_id
            else None
        )
        en_n = (
            node
            if node.normalized_language == "en"
            else (partner if partner and partner.normalized_language == "en" else None)
        )
        bm_n = (
            node
            if node.normalized_language == "ms"
            else (partner if partner and partner.normalized_language == "ms" else None)
        )
        auth_id = (
            partner.node_id
            if partner
            and partner.authoritative_language
            and not node.authoritative_language
            else node.node_id
        )
        spans = [
            *(en_n.source_spans if en_n else ()),
            *(bm_n.source_spans if bm_n else ()),
        ]
        div_rep = (
            audit_bilingual_pair(
                en_node=en_n,
                bm_node=bm_n,
                authoritative_node_id=auth_id,
                as_of_date=as_of_date,
                provision_id=node.node_id,
                act_name=node.act_name,
                act_number=node.act_number,
                section_code=node.section_code,
            )
            if include_divergence
            else None
        )
        return BilingualClausePair(
            section_code=node.section_code,
            act_name=node.act_name,
            act_number=node.act_number,
            en_node=en_n,
            bm_node=bm_n,
            authoritative_node_id=auth_id,
            gazette_ref=node.gazette_ref,
            source_spans=spans,
            divergence_report=div_rep,
        )

    def diff_statute_lineage(
        self, provision_id: str, from_date: date, to_date: date
    ) -> StatutoryVersionDiff:
        """Compares a statutory provision across `from_date` and `to_date` at zero token cost."""
        from lexgraph_lah.graph.diff_engine import diff_statute_lineage as _dsl

        return _dsl(
            provision_id=provision_id, from_date=from_date, to_date=to_date, store=self
        )

    def audit_bilingual_divergence(
        self, node_id: str, as_of_date: date | None = None
    ) -> BilingualDivergenceReport:
        """Runs the Act 388 s. 63 Bilingual Divergence Critic on a stored statutory pair."""
        return audit_bilingual_divergence(
            node_id=node_id, as_of_date=as_of_date, store=self
        )

    def get_hierarchy_chain(self, node_id: str) -> list[StatutoryNode]:
        """Walks parent pointers up to Act level and returns ordered hierarchy chain."""
        chain, seen, cur = [], set[str](), self._nodes.get(node_id)
        while cur and cur.node_id not in seen:
            seen.add(cur.node_id)
            chain.append(cur)
            cur = self._nodes.get(cur.parent_node_id) if cur.parent_node_id else None
        chain.reverse()
        return chain

    def _rank(
        self,
        question: str,
        nodes: list[StatutoryNode],
        as_of_date: date,
        territorial_scope: TerritorialScope | str | None,
        threshold: float,
    ) -> tuple[RetrievalExplainResponse, dict[str, float]]:
        """Returns the ranking and, best first, the score of each provision that answers."""
        from lexgraph_lah.retrieval.hybrid_retriever import default_hybrid_retriever

        found = default_hybrid_retriever.explain(
            query=question,
            as_of_date=as_of_date,
            territorial_scope=territorial_scope,
            top_k=_MAX_ANSWERS,
            abstention_threshold=threshold,
            candidate_nodes=nodes,
            store=self,
            both_languages=True,
        )
        return found, {
            c.node_id: c.calibrated_score
            for c in found.candidates
            if c.calibrated_score >= threshold
        }

    def search_with_abstention(
        self,
        query: str,
        as_of_date: date | None = None,
        territorial_scope: TerritorialScope | str | None = None,
        abstention_threshold: float = 0.78,
        act_name: str | None = None,
    ) -> RetrievalSearchResponse:
        """Hybrid bi-temporal + bilingual + 5-tier authority reranked retrieval with Abstention Gate."""
        eff_d = as_of_date or today()
        active = self.query_point_in_time(
            as_of_date=eff_d,
            act_name=act_name,
            include_citations=True,
            include_translations=True,
            territorial_scope=territorial_scope,
        )
        norm_q, det_l, _ = normalize_and_expand_query(query)
        found, scores = self._rank(
            query, active, eff_d, territorial_scope, abstention_threshold
        )
        max_sc = found.max_score
        spans = [
            ScoredSourceSpan(
                span=sp,
                node_id=n.node_id,
                act_name=n.act_name,
                authority_tier=n.authority_tier,
                authority_label=AUTHORITY_LABELS.get(
                    n.authority_tier, f"Tier {int(n.authority_tier)}"
                ),
                territorial_scope=n.territorial_scope,
                gazette_ref=n.gazette_ref,
                vector_score=score,
                authority_weight=(aw := AUTHORITY_WEIGHTS.get(n.authority_tier, 0.70)),
                final_score=round(
                    max(
                        0.0, 0.75 * score + 0.25 * aw - (0.25 if n.is_overruled else 0)
                    ),
                    4,
                ),
                bilingual_node_id=n.translation_node_id,
            )
            for nid, score in scores.items()
            for n in (self._nodes[nid],)
            for sp in n.source_spans
        ]
        sv = (
            territorial_scope.value
            if isinstance(territorial_scope, TerritorialScope)
            else territorial_scope
        )
        if not spans:
            return RetrievalSearchResponse(
                query=query,
                normalized_query=norm_q,
                detected_language=det_l,
                as_of_date=eff_d,
                territorial_scope=sv,
                abstention_threshold=abstention_threshold,
                is_abstained=True,
                abstention_reason=f"ABSTAINED: Verified Malaysian statutory retrieval returned 0 SourceSpans above relevance threshold {abstention_threshold:.2f} (max_score={max_sc:.4f}). Refusing ungrounded generation.",
                max_relevance_score=max_sc,
                results=[],
                bilingual_pairs=[],
            )
        pairs: dict[str, BilingualClausePair] = {}
        for it in spans:
            if (p := self.get_bilingual_pair(it.node_id)) is not None:
                pairs.setdefault(f"{p.act_number}:{p.section_code}", p)
        return RetrievalSearchResponse(
            query=query,
            normalized_query=norm_q,
            detected_language=det_l,
            as_of_date=eff_d,
            territorial_scope=sv,
            abstention_threshold=abstention_threshold,
            is_abstained=False,
            abstention_reason=None,
            max_relevance_score=max_sc,
            results=spans,
            bilingual_pairs=list(pairs.values()),
        )

    def _collect_lineage_node_ids(self, seed_node_id: str) -> list[str]:
        if not (seed := self._nodes.get(seed_node_id)):
            return []
        l_edges = {
            TemporalEdgeType.SUPERSEDED_BY,
            TemporalEdgeType.AMENDS,
            TemporalEdgeType.AMENDED_BY,
            TemporalEdgeType.REPEALED_BY,
            TemporalEdgeType.REPEALS,
        }
        visited, queue = {seed_node_id}, [seed_node_id]
        while queue:
            cur = queue.pop(0)
            for e in self._edges:
                if e.edge_type not in l_edges:
                    continue
                other = (
                    e.target_id
                    if e.source_id == cur
                    else (e.source_id if e.target_id == cur else "")
                )
                if other and other in self._nodes and other not in visited:
                    visited.add(other)
                    queue.append(other)
        visited.update(
            nid
            for nid, c in self._nodes.items()
            if c.act_number == seed.act_number
            and c.section_code == seed.section_code
            and c.normalized_language == seed.normalized_language
            and c.hierarchy_level == seed.hierarchy_level
        )
        return [
            n.node_id
            for n in sorted(
                (self._nodes[nid] for nid in visited),
                key=lambda n: (n.version, n.effective_from or n.valid_from, n.node_id),
            )
        ]

    def _mk_jt(
        self,
        cn: StatutoryNode,
        et: TemporalEdgeType,
        tgt: str,
        is_ov: bool,
        ov_by: str | None,
        court_fb: str,
    ) -> JudicialTreatmentItem:
        return JudicialTreatmentItem(
            case_node_id=cn.node_id,
            case_title=cn.act_name,
            case_citation=cn.case_citation or cn.act_number,
            court_name=cn.court_name or court_fb,
            authority_tier=cn.authority_tier,
            authority_label=AUTHORITY_LABELS.get(
                cn.authority_tier, "Tier 6: High Court"
            ),
            treatment_type=et,
            target_node_id=tgt,
            decision_date=cn.effective_from or cn.valid_from,
            is_overruled=is_ov,
            overruled_by_node_id=ov_by,
            extract_text=cn.text,
            source_spans=list(cn.source_spans),
        )

    def _collect_judicial_treatments(
        self, target_node_ids: set[str], as_of_date: date
    ) -> list[JudicialTreatmentItem]:
        t_edges = {
            TemporalEdgeType.INTERPRETS,
            TemporalEdgeType.APPLIES,
            TemporalEdgeType.DISTINGUISHES,
            TemporalEdgeType.OVERRULES,
        }
        items: list[JudicialTreatmentItem] = []
        seen: set[tuple[str, str, str]] = set()
        for e in self._edges:
            if (
                e.edge_type not in t_edges
                or e.target_id not in target_node_ids
                or e.effective_date > as_of_date
            ):
                continue
            cn = self._nodes.get(e.source_id)
            if (
                not cn
                or cn.hierarchy_level != HierarchyLevel.CASE
                or not self._is_node_valid_on(cn, as_of_date)
                or (dk := (cn.node_id, e.edge_type.value, e.target_id)) in seen
            ):
                continue
            seen.add(dk)
            ov_by = self._overruling_case_on(cn.node_id, as_of_date)
            is_ov = ov_by is not None or (
                cn.is_overruled
                and not any(
                    x.target_id == cn.node_id
                    and x.edge_type == TemporalEdgeType.OVERRULES
                    and x.effective_date > as_of_date
                    for x in self._edges
                )
            )
            items.append(
                self._mk_jt(
                    cn,
                    e.edge_type,
                    e.target_id,
                    is_ov,
                    ov_by,
                    AUTHORITY_LABELS.get(cn.authority_tier, "Court"),
                )
            )
        return sorted(
            items,
            key=lambda it: (
                it.is_overruled,
                int(it.authority_tier),
                -it.decision_date.toordinal(),
                it.case_node_id,
            ),
        )

    def _to_timeline_entry(
        self, node: StatutoryNode, as_of_date: date
    ) -> AmendmentTimelineEntry:
        eff_to = (
            node.effective_to
            if node.effective_to is not None
            else (
                node.valid_to - timedelta(days=1) if node.valid_to is not None else None
            )
        )
        return AmendmentTimelineEntry(
            node_id=node.node_id,
            act_name=node.act_name,
            act_number=node.act_number,
            section_code=node.section_code,
            version=node.version,
            language=node.normalized_language,
            effective_from=node.effective_from or node.valid_from,
            effective_to=eff_to,
            is_in_force=node.is_in_force,
            is_active_at_query_date=self._is_node_valid_on(node, as_of_date),
            status=node.status,
            amendment_act_ref=node.amendment_act_ref or node.gazette_ref,
            text=node.text,
            source_spans=list(node.source_spans),
        )

    def get_provision_lineage(
        self,
        provision_id: str,
        as_of_date: date | None = None,
        include_repealed_lineage: bool = True,
    ) -> ProvisionLineageResponse:
        """Returns chronological amendment history, linked BM/EN counterpart, judicial treatments, and edges."""
        if not (seed := self._nodes.get(provision_id)):
            raise KeyError(f"Provision '{provision_id}' not found.")
        eff_d = as_of_date or today()
        l_ids = self._collect_lineage_node_ids(provision_id)
        timeline: list[AmendmentTimelineEntry] = []
        active_id: str | None = None
        for nid in l_ids:
            en = self._to_timeline_entry(self._nodes[nid], eff_d)
            if en.is_active_at_query_date:
                active_id = nid
            if include_repealed_lineage or en.is_active_at_query_date:
                timeline.append(en)
        pair = self.get_bilingual_pair(active_id or provision_id)
        t_tgts = set(l_ids)
        for pn in (pair.en_node, pair.bm_node) if pair else ():
            if pn:
                t_tgts.update(self._collect_lineage_node_ids(pn.node_id))
        treatments = self._collect_judicial_treatments(t_tgts, eff_d)
        sub_ids = t_tgts | {t.case_node_id for t in treatments}
        return ProvisionLineageResponse(
            provision_id=provision_id,
            act_name=seed.act_name,
            act_number=seed.act_number,
            section_code=seed.section_code,
            as_of_date=eff_d,
            current_active_node_id=active_id,
            amendment_timeline=timeline,
            bilingual_equivalent=pair,
            judicial_treatments=treatments,
            lineage_edges=[
                e
                for e in self._edges
                if e.source_id in sub_ids and e.target_id in sub_ids
            ],
        )

    def execute_point_in_time_research(
        self, req: PointInTimeResearchRequest
    ) -> PointInTimeResearchResponse:
        """Executes 4-stage Point-in-Time Graph-First Retrieval & Zero-Hallucination Guardrail."""
        eff_d = req.as_of_date or today()
        rm = req.language_mode.lower()
        lang_mode: Literal["ms", "en", "bilingual"] = (
            "ms" if rm in {"ms", "bm"} else ("en" if rm == "en" else "bilingual")
        )
        thr = req.abstention_threshold if req.abstention_threshold is not None else 0.65
        sv = (
            req.territorial_scope.value
            if isinstance(req.territorial_scope, TerritorialScope)
            else req.territorial_scope
        )
        with measure_latency_ms() as elapsed:
            norm_q, det_l, _ = normalize_and_expand_query(req.query)
            _, scores = self._rank(
                req.query,
                self.query_point_in_time(
                    as_of_date=eff_d,
                    include_citations=False,
                    include_translations=False,
                    include_containers=False,
                    include_cases=True,
                    territorial_scope=req.territorial_scope,
                ),
                eff_d,
                req.territorial_scope,
                thr,
            )
            hits = [self._nodes[nid] for nid in scores]
            matched = [n for n in hits if n.hierarchy_level != HierarchyLevel.CASE]
            m_cases = {
                n.node_id: (n, scores[n.node_id])
                for n in hits
                if n.hierarchy_level == HierarchyLevel.CASE
            }

            def _abstain(reason: str, cq: str = "") -> PointInTimeResearchResponse:
                return PointInTimeResearchResponse(
                    status="insufficient_evidence",
                    query=req.query,
                    normalized_query=norm_q,
                    detected_language=det_l,
                    language_mode=lang_mode,
                    as_of_date=eff_d,
                    include_repealed_lineage=req.include_repealed_lineage,
                    is_abstained=True,
                    refusal_reason=reason,
                    answer=reason,
                    claims=[],
                    citations=[],
                    authority_breakdown=[],
                    amendment_timeline=[],
                    bilingual_crosswalk=[],
                    judicial_treatments=[],
                    subgraph=SubgraphVisualizationData(
                        nodes=[], edges=[], cypher_query=cq
                    ),
                    telemetry=compute_telemetry_summary(
                        0,
                        0,
                        elapsed[0],
                        0,
                        True,
                        trace_id=f"pit-{uuid.uuid4().hex[:8]}",
                    ),
                    disclaimer=DEFAULT_LEGAL_DISCLAIMER,
                )

            if not matched and not m_cases:
                return _abstain(
                    f"INSUFFICIENT_EVIDENCE: Verified Malaysian statutory and judicial graph traversal returned 0 SourceSpans above threshold {thr:.2f} as of {eff_d.isoformat()}. Refusing ungrounded generation.",
                    build_point_in_time_cypher(
                        as_of_date=eff_d, territorial_scope=sv
                    ).query,
                )

            exp_s: dict[str, StatutoryNode] = {n.node_id: n for n in matched}
            bp_map: dict[str, BilingualClausePair] = {}
            trav_ids: set[str] = set()

            def _add_exp(c: StatutoryNode | None, fsc: float) -> None:
                if c and self._is_node_valid_on(c, eff_d):
                    exp_s.setdefault(c.node_id, c)
                    scores.setdefault(c.node_id, fsc)
                    trav_ids.add(c.node_id)

            for n in matched:
                trav_ids.add(n.node_id)
                if p := self.get_bilingual_pair(
                    n.node_id, include_divergence=True, as_of_date=eff_d
                ):
                    bp_map.setdefault(f"{p.act_number}:{p.section_code}", p)
                    bsc = scores.get(n.node_id, thr)
                    _add_exp(p.en_node, bsc)
                    _add_exp(p.bm_node, bsc)
            for sid in list(exp_s):
                for e in self._edges:
                    if (
                        e.source_id == sid
                        and e.edge_type == TemporalEdgeType.CITES
                        and e.effective_date <= eff_d
                        and (ct := self._nodes.get(e.target_id))
                        and self._is_node_valid_on(ct, eff_d)
                    ):
                        _add_exp(ct, 0.70)

            t_map: dict[str, AmendmentTimelineEntry] = {}
            lin_ids: set[str] = set(trav_ids)
            for sid in list(exp_s):
                for lid in self._collect_lineage_node_ids(sid):
                    lin_ids.add(lid)
                    ln = self._nodes[lid]
                    en = self._to_timeline_entry(ln, eff_d)
                    if (
                        req.include_repealed_lineage or en.is_active_at_query_date
                    ) and (
                        lang_mode == "bilingual" or ln.normalized_language == lang_mode
                    ):
                        t_map[lid] = en
            if not t_map:
                t_map = {
                    lid: en
                    for lid in lin_ids
                    if req.include_repealed_lineage
                    or (
                        en := self._to_timeline_entry(self._nodes[lid], eff_d)
                    ).is_active_at_query_date
                }
            timeline = sorted(
                t_map.values(),
                key=lambda e: (
                    e.act_number,
                    e.section_code,
                    e.language,
                    e.version,
                    e.effective_from,
                ),
            )
            jts = self._collect_judicial_treatments(
                lin_ids if req.include_repealed_lineage else trav_ids, eff_d
            )
            seen_c = {jt.case_node_id for jt in jts}
            for cid, (cn, _) in m_cases.items():
                if cid not in seen_c:
                    ov = self._overruling_case_on(cid, eff_d)
                    jts.append(
                        self._mk_jt(
                            cn,
                            TemporalEdgeType.INTERPRETS,
                            cid,
                            ov is not None or cn.is_overruled,
                            ov,
                            "Court",
                        )
                    )

            sel = [
                n
                for n in exp_s.values()
                if lang_mode == "bilingual" or n.normalized_language == lang_mode
            ] or list(exp_s.values())

            def _mk_ab(
                nid: str,
                title: str,
                cite: str,
                hl: HierarchyLevel,
                at: AuthorityTier,
                albl: str,
                aw: float,
                rs: float,
                fs: float,
                lang: str,
                ef: date,
                et: date | None,
                tt: str | None,
                ov: bool,
                ov_by: str | None,
                spans: list[SourceSpan],
            ) -> AuthorityBreakdownItem:
                return AuthorityBreakdownItem(
                    node_id=nid,
                    title=title,
                    canonical_citation=cite,
                    hierarchy_level=hl,
                    authority_tier=at,
                    authority_label=albl,
                    authority_weight=aw,
                    relevance_score=round(rs, 4),
                    final_score=round(max(0.0, min(1.0, fs)), 4),
                    language=lang,
                    effective_from=ef,
                    effective_to=et,
                    treatment_type=tt,
                    is_overruled=ov,
                    overruled_by_node_id=ov_by,
                    source_span_ids=[sp.span_id for sp in spans],
                )

            ab: list[AuthorityBreakdownItem] = [
                _mk_ab(
                    sn.node_id,
                    f"{sn.act_name} ({sn.section_code} v{sn.version})",
                    f"{sn.act_number} {sn.section_code}",
                    sn.hierarchy_level,
                    sn.authority_tier,
                    AUTHORITY_LABELS.get(
                        sn.authority_tier,
                        "Tier 2: Acts of Parliament (Akta) & State Enactments",
                    ),
                    (aw := AUTHORITY_WEIGHTS.get(sn.authority_tier, 0.70)),
                    (rs := scores.get(sn.node_id, thr)),
                    0.75 * aw + 0.25 * rs,
                    sn.normalized_language,
                    sn.effective_from or sn.valid_from,
                    sn.effective_to
                    if sn.effective_to is not None
                    else (
                        sn.valid_to - timedelta(days=1)
                        if sn.valid_to is not None
                        else None
                    ),
                    None,
                    False,
                    None,
                    sn.source_spans,
                )
                for sn in sel
            ]
            seen_cb: set[str] = set()
            for jt in jts:
                if jt.case_node_id in seen_cb:
                    continue
                seen_cb.add(jt.case_node_id)
                cn = self._nodes[jt.case_node_id]
                rs, aw = (
                    m_cases.get(jt.case_node_id, (cn, 0.85))[1],
                    AUTHORITY_WEIGHTS.get(jt.authority_tier, 0.50),
                )
                ab.append(
                    _mk_ab(
                        jt.case_node_id,
                        jt.case_title,
                        jt.case_citation,
                        HierarchyLevel.CASE,
                        jt.authority_tier,
                        jt.authority_label,
                        aw,
                        rs,
                        0.75 * aw + 0.25 * rs - (0.25 if jt.is_overruled else 0.0),
                        cn.normalized_language,
                        jt.decision_date,
                        None,
                        jt.treatment_type.value,
                        jt.is_overruled,
                        jt.overruled_by_node_id,
                        jt.source_spans,
                    )
                )
            ab.sort(
                key=lambda it: (
                    it.is_overruled,
                    int(it.authority_tier),
                    0.0
                    if it.hierarchy_level == HierarchyLevel.CASE
                    else -it.relevance_score,
                    -it.effective_from.toordinal(),
                    -it.final_score,
                    it.node_id,
                )
            )

            cits_map: dict[str, SourceSpan] = {}
            for src_spans in (
                *(n.source_spans for n in exp_s.values()),
                *(jt.source_spans for jt in jts),
            ):
                for sp in src_spans:
                    cits_map.setdefault(sp.span_id, sp)
            if not cits_map:
                return _abstain(
                    "INSUFFICIENT_EVIDENCE: 0 verified SourceSpans available for synthesis."
                )
            claims: list[GroundedClaim] = []
            for idx, sn in enumerate(
                sorted(
                    sel,
                    key=lambda n: (
                        int(n.authority_tier),
                        -scores.get(n.node_id, 0.0),
                        n.node_id,
                    ),
                )[:3],
                start=1,
            ):
                if sids := [
                    sp.span_id for sp in sn.source_spans if sp.span_id in cits_map
                ]:
                    claims.append(
                        GroundedClaim(
                            claim_id=f"CLAIM-STAT-{idx}",
                            statement=f"As of {eff_d.isoformat()}, {sn.act_name} [{sn.act_number}] {sn.section_code} (v{sn.version}, {sn.normalized_language.upper()}) is in force: {sn.text}",
                            source_span_ids=sids,
                            node_ids=[sn.node_id],
                            authority_tier=sn.authority_tier,
                        )
                    )
            for idx, jt in enumerate(jts[:4], start=1):
                if cids := [
                    sp.span_id for sp in jt.source_spans if sp.span_id in cits_map
                ]:
                    claims.append(
                        GroundedClaim(
                            claim_id=f"CLAIM-CASE-{idx}",
                            statement=f"{jt.court_name} ({jt.case_citation}){f' [OVERRULED by {jt.overruled_by_node_id}]' if jt.is_overruled else ''} {jt.treatment_type.value.lower()} {jt.target_node_id}: {jt.extract_text}",
                            source_span_ids=cids,
                            node_ids=[jt.case_node_id, jt.target_node_id],
                            authority_tier=jt.authority_tier,
                        )
                    )
            if sup := [e for e in timeline if not e.is_active_at_query_date]:
                h = sup[0]
                for hs in h.source_spans:
                    cits_map.setdefault(hs.span_id, hs)
                if hids := [
                    sp.span_id for sp in h.source_spans if sp.span_id in cits_map
                ]:
                    claims.append(
                        GroundedClaim(
                            claim_id="CLAIM-LINEAGE-1",
                            statement=f"Statutory lineage includes {h.node_id} (v{h.version}, effective {h.effective_from.isoformat()} to {h.effective_to.isoformat() if h.effective_to else 'PRESENT'}, status={h.status.value}).",
                            source_span_ids=hids,
                            node_ids=[h.node_id],
                            authority_tier=AuthorityTier.TIER_2_ACT_OF_PARLIAMENT,
                        )
                    )
            sub_ids = (
                lin_ids
                | {jt.case_node_id for jt in jts}
                | {jt.overruled_by_node_id for jt in jts if jt.overruled_by_node_id}
            )
            b_list = list(bp_map.values())
            return PointInTimeResearchResponse(
                status="grounded",
                query=req.query,
                normalized_query=norm_q,
                detected_language=det_l,
                language_mode=lang_mode,
                as_of_date=eff_d,
                include_repealed_lineage=req.include_repealed_lineage,
                is_abstained=False,
                refusal_reason=None,
                answer="\n".join(
                    f"[{c.claim_id}] {c.statement} (Sources: {', '.join(c.source_span_ids)})"
                    for c in claims
                ),
                claims=claims,
                citations=list(cits_map.values()),
                authority_breakdown=ab,
                amendment_timeline=timeline,
                bilingual_crosswalk=b_list,
                bilingual_divergence_warnings=[
                    p.divergence_report
                    for p in b_list
                    if p.divergence_report is not None
                    and p.divergence_report.has_divergence
                ],
                judicial_treatments=jts,
                subgraph=SubgraphVisualizationData(
                    nodes=[
                        self._nodes[nid]
                        for nid in sorted(sub_ids)
                        if nid in self._nodes
                    ],
                    edges=[
                        e
                        for e in self._edges
                        if e.source_id in sub_ids and e.target_id in sub_ids
                    ],
                    cypher_query=build_point_in_time_cypher(
                        as_of_date=eff_d, territorial_scope=sv
                    ).query,
                ),
                telemetry=compute_telemetry_summary(
                    prompt_tokens=0,
                    completion_tokens=0,
                    latency_ms=elapsed[0],
                    retry_count=0,
                    is_verified_grounded=True,
                    trace_id=f"pit-{uuid.uuid4().hex[:8]}",
                ),
                disclaimer=DEFAULT_LEGAL_DISCLAIMER,
            )


def _add_bilingual_pair(
    store: TemporalGraphStore,
    en_node: StatutoryNode,
    bm_node: StatutoryNode,
    authoritative: str = "bm",
    amends_en_id: str | None = None,
    amends_bm_id: str | None = None,
) -> None:
    store.upsert_node(en_node, amends_node_id=amends_en_id)
    store.upsert_node(bm_node, amends_node_id=amends_bm_id)
    auth_id = bm_node.node_id if authoritative == "bm" else en_node.node_id
    store.link_translation(
        en_node_id=en_node.node_id,
        bm_node_id=bm_node.node_id,
        authoritative_node_id=auth_id,
        effective_date=en_node.valid_from,
        gazette_ref=en_node.gazette_ref,
    )


def create_temporal_store(
    backend_mode: str | None = None,
    *,
    backend: GraphBackend | None = None,
    seed_defaults: bool = True,
) -> TemporalGraphStore:
    """
    Factory creating a `TemporalGraphStore` backed by either the fast in-memory store
    (`GRAPH_BACKEND=memory`, default) or persistent `Neo4jGraphBackend` (`GRAPH_BACKEND=neo4j`).
    """
    mode = (backend_mode or settings.graph_backend or "memory").strip().lower()
    if backend is not None:
        active_backend = backend
    elif mode == "neo4j":
        active_backend = Neo4jGraphBackend()
    else:
        active_backend = InMemoryGraphBackend()

    if seed_defaults:
        store = _seed_default_corpus(TemporalGraphStore(backend=InMemoryGraphBackend()))
        store._backend = active_backend
        if not isinstance(active_backend, InMemoryGraphBackend):
            store.sync_to_backend()
        return store
    return TemporalGraphStore(backend=active_backend)


def get_default_temporal_store() -> TemporalGraphStore:
    """
    Returns a pre-populated Malaysian Legal Knowledge Graph containing:
    - Tier 1: Federal Constitution (Art 8)
    - Tier 2: PDPA 2010 [Act 709] (2010 baseline vs 2024 Amendment [Act A1727] Phases 1-3),
              Cyber Security Act 2024 [Act 854], Data Sharing Act 2025 [Act 864],
              Online Safety Act 2025 [Act 866], Consumer Credit Act 2025 [Act 873],
              Employment Act 1955 [Act 265], Act 562, Act 563, Act 658, Act 136, Act 388, Act 574
    - Tier 3: Sabah Labour Ordinance [Cap. 67], Sarawak Labour Ordinance [Cap. 76],
              P.U. (A) 219-222/2024, P.U. (A) 47/2025, P.U. (B) 522/2024, BNM RMiT
    - Tier 4-7: court decisions, the Personal Data Protection Commissioner's Circulars
      No. 1/2025 and 2/2025 and the Department's guidelines
    with full Act -> Part -> Section -> Subsection -> SourceSpan hierarchy and
    synchronized EN <-> BM translations.
    """
    global _DEFAULT_STORE_TEMPLATE, _ORIG_SEED_FN
    if (settings.graph_backend or "memory").strip().lower() == "neo4j":
        return create_temporal_store(backend_mode="neo4j", seed_defaults=True)
    if _ORIG_SEED_FN is None:
        _ORIG_SEED_FN = _seed_default_corpus
    if _seed_default_corpus is not _ORIG_SEED_FN:
        return _seed_default_corpus(TemporalGraphStore(backend=InMemoryGraphBackend()))
    with _TEMPLATE_LOCK:
        if _DEFAULT_STORE_TEMPLATE is None:
            tmpl = _seed_default_corpus(
                TemporalGraphStore(backend=InMemoryGraphBackend())
            )
            tmpl._ensure_corpus_index()
            _DEFAULT_STORE_TEMPLATE = tmpl
        return _DEFAULT_STORE_TEMPLATE._clone_cow()


_CORE_CORPUS_TABLE = """
# --- Deontic Constraints ---
DC | DC-ACT709-SEC9-PROC-LIABILITY | ACT_709 | PROHIBITION | processor_direct_liability | FORBIDDEN_CLAUSE | "zero_statutory_liability_waiver" |  | A data processor must itself comply with the Security Principle (ss. 5(1A) and 9(1)); a contract cannot exclude that duty or the penalty for breaking it (s. 5(2)).
DC | DC-ACT709-SEC129-2013 | ACT_709 | OBLIGATION | cross_border_transfer_condition | == | "consent_or_adequacy_required" |  | Until 31 March 2025: transfer personal data outside Malaysia only to a place specified by the Minister or on a ground in s. 129(3), such as consent.
DC | DC-ACT709-SEC12B-NOTICE | ACT_709 | OBLIGATION | incident_notice_max_hours | <= | 72.0 | hours | Notify the Commissioner as soon as practicable after having reason to believe that a personal data breach has occurred (s. 12B(1)). Commissioner's Circular No. 2/2025 sets the limit at 72 hours. | PDPA_COMMISSIONER | INITIAL_NOTICE
DC | EA-1955-MAX-WEEKLY-HOURS | ACT_265 | OBLIGATION | max_weekly_work_hours | <= | 45.0 | hours | An employee must not be required to work more than 45 hours a week. Overtime is not counted. |  |  | ["Peninsular Malaysia", "Federal Territories", "Labuan"]
DC | SABAH-CAP67-MAX-WEEKLY-HOURS | SABAH_CAP67 | OBLIGATION | max_weekly_work_hours | <= | 45.0 | hours | An employee must not be required to work more than 45 hours a week. Overtime is not counted. |  |  | ["Sabah"]
DC | SABAH-CAP67-MAX-WEEKLY-HOURS-2005 | SABAH_CAP67 | OBLIGATION | max_weekly_work_hours | <= | 48.0 | hours | An employee must not be required to work more than 48 hours a week. Overtime is not counted. |  |  | ["Sabah"]
DC | SABAH-CAP67-NON-RESIDENT-LICENCE | SABAH_CAP67 | OBLIGATION | sabah_non_resident_licence | == | true |  | Only an employer who holds a licence from the Director of Labour may employ someone who does not belong to Sabah (s. 118(1)). |  |  | ["Sabah"]
DC | SARAWAK-CAP76-MAX-WEEKLY-HOURS | SARAWAK_CAP76 | OBLIGATION | max_weekly_work_hours | <= | 45.0 | hours | An employee must not be required to work more than 45 hours a week. Overtime is not counted. |  |  | ["Sarawak"]
DC | SARAWAK-CAP76-MAX-WEEKLY-HOURS-2005 | SARAWAK_CAP76 | OBLIGATION | max_weekly_work_hours | <= | 48.0 | hours | An employee must not be required to work more than 48 hours a week. Overtime is not counted. |  |  | ["Sarawak"]
DC | SARAWAK-CAP76-NON-RESIDENT-LICENCE | SARAWAK_CAP76 | OBLIGATION | sarawak_non_resident_licence | == | true |  | Only an employer who holds a licence from the Director of Labour may employ someone who does not belong to Sarawak (s. 119(1)). |  |  | ["Sarawak"]
DC | LABUAN-FSA-LICENSE | ACT_704 | OBLIGATION | labuan_lfsa_license_required | == | true |  | Labuan banking, investment banking and financial business needs a licence (s. 87(1)). |  |  | ["Labuan"]
DC | ACT-658-ELEC-CONTRACT-VALID | ACT_658 | PERMISSION | electronic_contract_formation_valid | == | true |  | A contract may be made by electronic message; it is not invalid for that reason (s. 7).
DC | ACT-136-S75-REASONABLE-COMPENSATION | ACT_136 | PERMISSION | penalty_clause_reasonable_compensation_cap | == | true |  | Whoever suffers a breach may claim reasonable compensation up to the sum named in the contract, not the named sum as such (s. 75).
DC | DC-ACT854-SEC14-INFORMATION | ACT_854 | OBLIGATION | regulator_audit_access | == | true |  | Sections 14(1) and 51: anyone must give the Chief Executive of NACSA the information, documents and records asked for in writing, whatever a contract says.
DC | DC-ACT854-SEC22-REPORT-30D | ACT_854 | OBLIGATION | ncii_report_submission_max_days | <= | 30.0 | days | Section 22(2): the report on a risk assessment or an audit goes to the Chief Executive within 30 days of its completion.
DC | DC-ACT854-SEC23-6H | ACT_854 | OBLIGATION | incident_notice_max_hours | <= | 6.0 | hours | P.U. (A) 220/2024 reg. 2: an NCII entity tells the Chief Executive and its sector lead at once, and gives the first details within 6 hours of learning of the incident. | NACSA | INITIAL_NOTICE
DC | DC-ACT854-SEC23-14D | ACT_854 | OBLIGATION | full_report_max_days | <= | 14.0 | days | P.U. (A) 220/2024 reg. 2(3): the supplementary information follows within 14 days of the first notice. | NACSA | FULL_REPORT
DC | DC-BNM-BCM-2H | BNM_RMIT | OBLIGATION | incident_notice_max_hours | <= | 2.0 | hours | A financial institution must notify Bank Negara Malaysia within 2 hours of confirming a cyber incident (Business Continuity Management, para. 10.5). | BNM_SUPERVISOR | INITIAL_NOTICE
DC | DC-BNMRMIT-AUDIT | BNM_RMIT | OBLIGATION | regulator_audit_access | == | true |  | The service level agreement must give access rights to the regulator and to any party the financial institution appoints (RMiT para. 10.48(a), formerly 10.43(a)).
DC | DC-BNMRMIT-EXIT | BNM_RMIT | OBLIGATION | bnm_exit_arrangements_required | == | true |  | The service level agreement must secure business continuity on exit or termination of the provider (RMiT para. 10.48(f), formerly 10.43(f)).
DC | DC-BNMRMIT-PROVIDER-NOTICE | BNM_RMIT | OBLIGATION | bnm_provider_prompt_notice_required | == | true |  | The provider must be required to notify the financial institution promptly of service disruptions and cyber incidents (RMiT para. 10.48(g)).
DC | DC-BNM-OUTSOURCE-COMPENSATION | BNM_RMIT | PROHIBITION | processor_direct_liability | FORBIDDEN_CLAUSE | "zero_statutory_liability_waiver" |  | The outsourcing agreement must compensate the financial institution for losses from a security breach attributable to the service provider (Outsourcing para. 9.6(c)(iii)).
DC | DC-PUA219-RISK-ASSESSMENT-12M | ACT_854 | OBLIGATION | ncii_risk_assessment_max_interval_months | <= | 12.0 | months | P.U. (A) 219/2024 reg. 3(a): an NCII entity assesses its cyber security risk at least once a year.
DC | DC-PUA219-AUDIT-2Y | ACT_854 | OBLIGATION | ncii_audit_max_interval_years | <= | 2.0 | years | P.U. (A) 219/2024 reg. 3(b): an NCII entity has an audit carried out at least once every two years, by an auditor the Chief Executive has approved (s. 22(1)(b)).
DC | DC-ACT854-SEC27-LICENCE | ACT_854 | OBLIGATION | mssp_soc_pentest_nacsa_license_required | == | true |  | Section 27(1): a licence is needed to provide or advertise managed security operation centre monitoring or penetration testing. Exceptions: service to a related company, by a Government Entity, or for computers outside Malaysia.
DC | DC-ACT854-SEC32-RECORDS-6Y | ACT_854 | OBLIGATION | security_service_record_min_years | >= | 6.0 | years | Section 32(2)(b): a licensed provider keeps the records of each engagement for at least six years.
DC | DC-PUA222-COMPOUND-50PCT | ACT_854 | PERMISSION | csa_offence_compounding_max_fine_pct | <= | 50.0 | percent | Section 60(2): six listed offences may be compounded for up to half of the maximum fine. None of them concerns incident notices or licences.
DC | DC-ACT709-P2-FINE-1M | ACT_709 | PERMISSION | processor_direct_liability_max_fine_myr | <= | 1000000.0 | MYR | Maximum fine of RM 1,000,000 for a data controller that breaks the Principles or a data processor that breaks the Security Principle (s. 5(2), since 1 April 2025).
DC | DC-ACT709-P2-JAIL-3Y | ACT_709 | PERMISSION | processor_direct_liability_max_imprisonment_years | <= | 3.0 | years | Maximum imprisonment of 3 years for the same offence (s. 5(2), since 1 April 2025).
DC | DC-ACT709-BIOMETRIC-CONSENT | ACT_709 | OBLIGATION | biometric_sensitive_data_explicit_consent_required | == | true |  | Biometric data is sensitive personal data since 1 April 2025 (s. 4): processing it needs explicit consent or another ground in s. 40(1).
DC | DC-ACT709-SEC129-ADEQUACY | ACT_709 | OBLIGATION | cross_border_transfer_condition | == | "consent_or_adequacy_required" |  | Transfer personal data outside Malaysia only to a place with a substantially similar law or an adequate level of protection (s. 129(2)), or on a ground in s. 129(3), such as consent or all reasonable precautions and due diligence.
DC | DC-CBPDT-RECORDS | ACT_709 | OBLIGATION | cross_border_transfer_records_required | == | true |  | Keep a record of each receiver, country, type of data and purpose, with proof that every transfer meets s. 129 (Guideline paras 16.1 and 16.2). A Transfer Impact Assessment is one way to prove it (paras 5.3 and 6.2).
DC | DC-ACT709-SEC43A-PORTABILITY | ACT_709 | OBLIGATION | data_portability_right_enabled | == | true |  | Send a data subject's personal data directly to another data controller at their request, if technically feasible and the formats are compatible (s. 43A).
DC | DC-PDPD-DPO-COMPETENCY | ACT_709 | OBLIGATION | dpo_appointment_and_competency_required | == | true |  | Appoint a data protection officer when processing personal data of more than 20,000 people, sensitive personal data (including financial information) of more than 10,000, or when regular and systematic monitoring is needed, and register the officer with the Commissioner within 21 days (Commissioner's Circular No. 1/2025, paras 4(1) and 8(2)).
DC | DC-PDPD-DBN-COMM-72H | ACT_709 | OBLIGATION | incident_notice_max_hours | <= | 72.0 | hours | Give the Commissioner the particulars of the breach within 72 hours (Commissioner's Circular No. 2/2025, para. 4(4)). | PDPA_COMMISSIONER | INITIAL_NOTICE
DC | DC-PDPD-DBN-SUBJECT-7D | ACT_709 | OBLIGATION | data_subject_breach_notice_max_days | <= | 7.0 | days | Tell the affected data subjects within 7 days after the notice to the Commissioner if significant harm to them is likely (Commissioner's Circular No. 2/2025, para. 5). | AFFECTED_DATA_SUBJECT | DATA_SUBJECT_NOTICE
DC | DC-PDPD-DBN-REGISTER-2Y | ACT_709 | OBLIGATION | breach_register_min_retention_years | >= | 2.0 | years | Keep the record of breach notifications for at least 2 years (Commissioner's Circular No. 2/2025, para. 4(7)).
DC | DC-PDPD-DBN-PROCESSOR-DUTY | ACT_709 | OBLIGATION | processor_breach_duty_in_contract_required | == | true |  | Oblige data processors, by contract or other reasonable means, to report breaches and to give the data controller all reasonable help (Commissioner's Circular No. 2/2025, para. 7(2)).
DC | DC-ACT866-HARMFUL-CONTENT | ACT_866 | OBLIGATION | online_safety_harmful_content_mitigation | == | true |  | Sections 13, 16 and 19: a licensed applications or content applications service provider limits the risk of harmful content, lets users report it and can make priority harmful content inaccessible to everyone.
DC | DC-ACT866-SAFETY-PLAN | ACT_866 | OBLIGATION | online_safety_plan_required | == | true |  | Section 20: a licensed applications or content applications service provider prepares, publishes and updates an Online Safety Plan and sends a copy to MCMC.
DC | DC-ACT866-MAX-PENALTY-10M | ACT_866 | PERMISSION | online_safety_max_penalty_myr | <= | 10000000.0 | MYR | Section 39(2): financial penalty of up to RM10,000,000 for breaking a duty in Part III.
DC | DC-PUA465-ACKNOWLEDGE-1H | ACT_866 | OBLIGATION | harmful_content_report_acknowledged_max_hours | <= | 1.0 | hours | P.U. (A) 465/2025 item 2: a user's report of harmful content is acknowledged within one hour.
DC | DC-PUA465-ASSESS-12H | ACT_866 | OBLIGATION | harmful_content_report_assessed_max_hours | <= | 12.0 | hours | P.U. (A) 465/2025 item 3: the report is assessed and the user told its status within 12 hours of the acknowledgment.
DC | DC-PUA465-REMOVE-1H | ACT_866 | OBLIGATION | priority_harmful_content_removed_max_hours | <= | 1.0 | hours | P.U. (A) 465/2025 item 7: confirmed priority harmful content is made permanently inaccessible within one hour. It is blocked immediately while it is examined (s. 22(1)).
DC | DC-CPC-MIN-AGE-16 | ACT_866 | OBLIGATION | social_media_min_age_years | >= | 16.0 | years | Child Protection Code para. 3.1: only users identified as 16 or older may register with a licensed social media service that children are likely to use.
DC | DC-ACT562-DIGITAL-SIG | ACT_562 | PERMISSION | licensed_ca_digital_signature_valid | == | true |  | Licensed CA digital signatures satisfy statutory signature requirements under Act 562 s. 62.
DC | DC-ACT563-UNAUTH-ACCESS | ACT_563 | PROHIBITION | unauthorized_computer_access_prohibited | FORBIDDEN_CLAUSE | "unauthorized_computer_access_or_modification" |  | Sections 3 to 5: getting into a program or data without authority, or changing the contents of a computer without authority, is an offence.
DC | DC-ACT563-PASSWORDS | ACT_563 | PROHIBITION | password_communication_prohibited | FORBIDDEN_CLAUSE | "password_given_to_unauthorised_person" |  | Section 6(1): giving a password or other means of access to a person who may not have it is an offence.
DC | DC-AIGE-7-PRINCIPLES | MOSTI_AIGE | VOLUNTARY_GUIDELINE | aige_seven_principles_alignment | == | true |  | Voluntary alignment with MOSTI AIGE 7 Responsible AI Principles.
DC | DC-AIGE-HITL | MOSTI_AIGE | VOLUNTARY_GUIDELINE | aige_human_in_the_loop_controls | == | true |  | Voluntary human-in-the-loop / human-on-the-loop oversight controls for high-impact AI decisions.
DC | DC-AIGE-AUDIT-TRAIL | MOSTI_AIGE | VOLUNTARY_GUIDELINE | aige_ai_audit_trail_retention | == | true |  | Voluntary AI decision logging and audit trail retention under MOSTI AIGE.
DC | DC-BNM-CRYPTO-KEY-OWNERSHIP | BNM_RMIT | OBLIGATION | bnm_crypto_key_ownership_fi_retained | == | true |  | The financial institution must retain ownership and control of the encryption keys, itself or with an independent key custodian (RMiT para. 10.21(a); for cloud services para. 10.52, formerly 10.51).
DC | DC-BNM-SUBCONTRACTOR-NOTICE | BNM_RMIT | OBLIGATION | bnm_subcontractor_prior_notice_required | == | true |  | The provider must give the financial institution sufficient notice before it engages a sub-contractor (Outsourcing para. 9.6(l), footnote 16).
DC | DC-BNM-OUTSOURCE-AUDIT | BNM_RMIT | OBLIGATION | bnm_outsourcing_regulator_audit_rights | == | true |  | The agreement must give Bank Negara Malaysia direct, timely and unrestricted access and let the financial institution and its external auditor audit the provider and its sub-contractors (Outsourcing paras. 9.6(f) and 9.7(a) to (c)).
# --- Statutory Nodes ---
ACT | {"act_name":"Personal Data Protection Act 2010","act_number":"Act 709","authority_tier":2,"territorial_scope":["All Malaysia"],"gazette_ref":"Act 709","regime_code":"ACT_709","valid_from":"2013-11-15","language":"en","hierarchy_level":"Act","status":"ACTIVE"}
NODE | PDPA-2010-ACT | ACT-709 | Personal Data Protection Act 2010 [Act 709]: An Act to regulate the processing of personal data in commercial transactions. | 
ACT | {"act_name":"Personal Data Protection Act 2010","act_number":"Act 709","authority_tier":2,"territorial_scope":["All Malaysia"],"gazette_ref":"Act 709","regime_code":"ACT_709","valid_from":"2013-11-15","language":"en","hierarchy_level":"Part","status":"ACTIVE"}
NODE | PDPA-2010-PART-II | PART-II | Part II of the Act, Personal Data Protection (sections 5 to 44). Division 1 holds the Personal Data Protection Principles (sections 5 to 12); Division 1A, added on 1 June 2025, deals with data protection officers and breach notification (sections 12A and 12B). |  | {"parent_node_id":"PDPA-2010-ACT","part_code":"PART-II"}
ACT | {"act_number":"Federal Constitution","authority_tier":1,"territorial_scope":["All Malaysia"],"regime_code":"FEDERAL_CONSTITUTION","valid_from":"1957-08-31","hierarchy_level":"Section","status":"ACTIVE"}
BI | FC-ART-8-V1 | ART-8 | Article 8 (Equality): all persons are equal before the law and entitled to the equal protection of the law (cl. (1)). Unless the Constitution expressly allows it, no law, no appointment to public office or public employment and no administration of a law on property, trade, business, profession or employment may discriminate against citizens on the ground only of religion, race, descent, place of birth or gender (cl. (2)). | Perkara 8 (Kesamarataan): semua orang adalah sama rata di sisi undang-undang dan berhak mendapat perlindungan yang sama rata di sisi undang-undang (fasal (1)). Melainkan jika Perlembagaan membenarkannya dengan nyata, tiada undang-undang, pelantikan kepada jawatan atau pekerjaan awam atau pentadbiran undang-undang tentang harta, perdagangan, perniagaan, profesion atau pekerjaan boleh mendiskriminasikan warganegara semata-mata atas alasan agama, ras, keturunan, tempat lahir atau jantina (fasal (2)). |  | {"auth":"en","en":{"act_name":"Federal Constitution","language":"en","gazette_ref":"Federal Constitution Art. 8","span":{"span_id":"SPAN-FC-ART-8-EN","text":"Except as expressly authorized by this Constitution, there shall be no discrimination against citizens on the ground only of religion, race, descent, place of birth or gender in any law","pdf_page":26,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/2630992_BI/REPRINT%202025%20-%20BI%20WJW25%EF%80%A20908%20Teks%20B5.pdf","verbatim":true}},"bm":{"act_name":"Perlembagaan Persekutuan","gazette_ref":"Perlembagaan Persekutuan Perkara 8","span":{"language":"bm","span_id":"SPAN-FC-ART-8-BM","section_id":"PERKARA-8"}}}
ACT | {"act_number":"Act 709","authority_tier":2,"territorial_scope":["All Malaysia"],"regime_code":"ACT_709","valid_from":"2013-11-15","hierarchy_level":"Section","status":"ACTIVE","parent_node_id":"PDPA-2010-PART-II","part_code":"PART-II"}
BI | PDPA-2010-SEC-9-V1 | SEC-9 | Section 9 (Security Principle, until 31 March 2025): a data user must, when processing personal data, take practical steps to protect it from any loss, misuse, modification, unauthorised or accidental access or disclosure, alteration or destruction. Data processors were not bound directly: under section 9(2) the data user had to make sure that they gave sufficient guarantees about their security measures. The Act did not yet require notice of a data breach. | Seksyen 9 (Prinsip Keselamatan, sehingga 31 Mac 2025): pengguna data hendaklah, semasa memproses data peribadi, mengambil langkah praktikal untuk melindunginya daripada apa-apa kehilangan, salah guna, ubah suaian, akses atau penzahiran tanpa kebenaran atau secara tidak sengaja, pengubahan atau pemusnahan. Pemproses data tidak terikat secara langsung: di bawah seksyen 9(2), pengguna data hendaklah memastikan pemproses data memberikan jaminan yang mencukupi tentang langkah keselamatannya. Akta ini belum menghendaki pelanggaran data dimaklumkan. |  | {"en":{"act_name":"Personal Data Protection Act 2010","language":"en","gazette_ref":"Act 709 (P.U. (B) 464/2013)"},"bm":{"act_name":"Akta Perlindungan Data Peribadi 2010","gazette_ref":"Akta 709 (P.U. (B) 464/2013)","span":{"language":"bm"}}}
ACT | {"act_number":"Act 709","authority_tier":2,"territorial_scope":["All Malaysia"],"regime_code":"ACT_709","valid_from":"2025-04-01","gazette_date":"2024-12-24","hierarchy_level":"Section","status":"ACTIVE","parent_node_id":"PDPA-2010-PART-II","part_code":"PART-II","version":2}
BI | PDPA-2010-SEC-9-V2 | SEC-9 | Section 9 (Security Principle, as amended by Act A1727 from 1 April 2025): both a data controller and a data processor must, when processing personal data, take practical steps to protect it from any loss, misuse, modification, unauthorised or accidental access or disclosure, alteration or destruction, having regard to the nature of the data and the harm that could result, where it is stored, the security of the equipment, the reliability of staff and secure transfer. A data processor must also give sufficient guarantees about its security measures and take reasonable steps to comply with them (section 9(2)). The maximum penalty is RM 1,000,000 or 3 years' imprisonment or both (section 5(2)). | Seksyen 9 (Prinsip Keselamatan, sebagaimana dipinda oleh Akta A1727 mulai 1 April 2025): pengawal data dan pemproses data kedua-duanya hendaklah, semasa memproses data peribadi, mengambil langkah praktikal untuk melindunginya daripada apa-apa kehilangan, salah guna, ubah suaian, akses atau penzahiran tanpa kebenaran atau secara tidak sengaja, pengubahan atau pemusnahan, dengan mengambil kira sifat data dan kemudaratan yang boleh berlaku, tempat data disimpan, keselamatan peralatan, kebolehpercayaan kakitangan dan pemindahan yang selamat. Pemproses data juga hendaklah memberikan jaminan yang mencukupi tentang langkah keselamatannya dan mengambil langkah munasabah untuk mematuhinya (seksyen 9(2)). Penalti maksimum ialah RM 1,000,000 atau penjara 3 tahun atau kedua-duanya (seksyen 5(2)). | DC-ACT709-SEC9-PROC-LIABILITY | {"bm_dc":"","en":{"act_name":"Personal Data Protection Act 2010","language":"en","gazette_ref":"Act A1727 / P.U. (B) 522/2024 (Phase 2)","amends_node_id":"PDPA-2010-SEC-9-V1","span":{"text":"A data controller and a data processor shall, when processing personal data, take practical steps to protect the personal data from any loss, misuse, modification, unauthorized or accidental access or disclosure, alteration or destruction","pdf_page":21,"source_uri":"https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BI.pdf","verbatim":true,"canonical_citation":"Personal Data Protection Act 2010 [Act 709] s. 9(1)"}},"bm":{"act_name":"Akta Perlindungan Data Peribadi 2010","gazette_ref":"Akta A1727 / P.U. (B) 522/2024 (Fasa 2)","amends_node_id":"PDPA-2010-SEC-9-V1-BM","span":{"language":"bm"}}}
ACT | {"act_name":"Personal Data Protection Act 2010","act_number":"Act 709","authority_tier":2,"territorial_scope":["All Malaysia"],"gazette_ref":"Act A1727 / P.U. (B) 522/2024 (Phase 2)","regime_code":"ACT_709","valid_from":"2025-04-01","gazette_date":"2024-12-24","language":"en","hierarchy_level":"Subsection","status":"ACTIVE"}
NODE | PDPA-2010-SEC-9-V2-SUB-1A | SEC-5(1A) | Section 5(1A) (from 1 April 2025): where a data processor processes personal data on behalf of the data controller, the data processor must comply with the Security Principle in section 9. |  | {"parent_node_id":"PDPA-2010-SEC-9-V2","part_code":"PART-II","subsection_code":"(1A)","version":2,"span":{"text":"Where the processing of personal data is carried out by a data processor on behalf of the data controller, the data processor shall comply with the Security Principle as specified in section 9.","pdf_page":18,"source_uri":"https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BI.pdf","verbatim":true}}
ACT | {"act_number":"Act 709","authority_tier":2,"territorial_scope":["All Malaysia"],"regime_code":"ACT_709","valid_from":"2013-11-15","hierarchy_level":"Section","status":"ACTIVE","parent_node_id":"PDPA-2010-ACT"}
BI | PDPA-2010-SEC-130-V1 | SEC-130 | Section 130: a person must not knowingly or recklessly, without the consent of the data controller (called a data user until 31 March 2025), collect or disclose personal data held by the data controller or procure its disclosure to another person. Selling or offering to sell personal data collected in that way is also an offence. Fine up to RM 500,000 or imprisonment up to 3 years or both. | Seksyen 130: seseorang tidak boleh dengan disedarinya atau secara melulu, tanpa persetujuan pengawal data (dipanggil pengguna data sehingga 31 Mac 2025), mengumpulkan atau menzahirkan data peribadi yang dipegang oleh pengawal data itu atau mendapatkan penzahirannya kepada orang lain. Menjual atau menawarkan untuk menjual data peribadi yang dikumpulkan dengan cara itu juga suatu kesalahan. Denda tidak melebihi RM 500,000 atau penjara tidak melebihi 3 tahun atau kedua-duanya. |  | {"en":{"act_name":"Personal Data Protection Act 2010","language":"en","gazette_ref":"Act 709","span":{"text":"A person shall not knowingly or recklessly, without the consent of the data controller— (a) collect or disclose personal data that is held by the data controller; or (b) procure the disclosure to another person of personal data that is held by the data controller.","pdf_page":90,"source_uri":"https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BI.pdf","verbatim":true,"canonical_citation":"Personal Data Protection Act 2010 [Act 709] s. 130(1)"}},"bm":{"act_name":"Akta Perlindungan Data Peribadi 2010","gazette_ref":"Akta 709","span":{"language":"bm"}}}
ACT | {"act_number":"Act 709","authority_tier":2,"territorial_scope":["All Malaysia"],"gazette_ref":"Act 709","regime_code":"ACT_709","valid_from":"2013-11-15","hierarchy_level":"Section","status":"ACTIVE","parent_node_id":"PDPA-2010-PART-II","part_code":"PART-II"}
BI | PDPA-2010-SEC-6-V1 | SEC-6 | Section 6 (General Principle): a data controller (called a data user until 31 March 2025) must not process personal data without the data subject's consent, unless section 6(2) applies, for example where the processing is necessary to perform a contract with the data subject, to meet a legal obligation or to protect the data subject's vital interests. Sensitive personal data may be processed only as section 40 allows. The purpose must be lawful and directly related to the data controller's activity, the processing necessary for or directly related to that purpose, and the data adequate but not excessive (section 6(3)). | Seksyen 6 (Prinsip Am): pengawal data (dipanggil pengguna data sehingga 31 Mac 2025) tidak boleh memproses data peribadi tanpa persetujuan subjek data, melainkan seksyen 6(2) terpakai, contohnya jika pemprosesan itu perlu bagi melaksanakan kontrak dengan subjek data, mematuhi obligasi di sisi undang-undang atau melindungi kepentingan vital subjek data. Data peribadi sensitif hanya boleh diproses mengikut seksyen 40. Maksud pemprosesan hendaklah sah dan berhubungan secara langsung dengan aktiviti pengawal data, pemprosesan itu perlu bagi atau berhubungan secara langsung dengan maksud itu, dan data itu mencukupi tetapi tidak berlebihan (seksyen 6(3)). |  | {"en":{"act_name":"Personal Data Protection Act 2010","language":"en","span":{"text":"A data controller shall not— (a) in the case of personal data other than sensitive personal data, process personal data about a data subject unless the data subject has given his consent to the processing of the personal data; or (b) in the case of sensitive personal data, process sensitive personal data about a data subject except in accordance with the provisions of section 40.","pdf_page":18,"source_uri":"https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BI.pdf","verbatim":true,"canonical_citation":"Personal Data Protection Act 2010 [Act 709] s. 6(1)"}},"bm":{"act_name":"Akta Perlindungan Data Peribadi 2010","span":{"language":"bm"}}}
BI | PDPA-2010-SEC-7-V1 | SEC-7 | Section 7 (Notice and Choice Principle): a data controller (called a data user until 31 March 2025) must give the data subject a written notice, in both the national language and English, stating that their personal data is being processed, the purposes, the source, the right to access and correct the data and how to do so, the classes of third parties to whom it may be disclosed, the choices for limiting its processing and whether supplying it is obligatory. The notice must be given as soon as practicable, normally when the data is first asked for or collected. | Seksyen 7 (Prinsip Notis dan Pilihan): pengawal data (dipanggil pengguna data sehingga 31 Mac 2025) hendaklah memberi subjek data notis bertulis, dalam bahasa kebangsaan dan bahasa Inggeris, yang menyatakan bahawa data peribadinya sedang diproses, maksudnya, sumbernya, hak untuk mengakses dan membetulkan data itu serta caranya, golongan pihak ketiga yang kepadanya data itu boleh dizahirkan, pilihan untuk mengehadkan pemprosesannya dan sama ada data itu wajib diberikan. Notis itu hendaklah diberikan dengan seberapa segera yang dapat dilaksanakan, lazimnya apabila data itu mula-mula diminta atau dikumpulkan. |  | {"en":{"act_name":"Personal Data Protection Act 2010","language":"en","span":{"text":"A notice under subsection (1) shall be in the national and English languages, and the individual shall be provided with a clear and readily accessible means to exercise his choice, where necessary, in the national and English languages.","pdf_page":20,"source_uri":"https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BI.pdf","verbatim":true,"canonical_citation":"Personal Data Protection Act 2010 [Act 709] s. 7(3)"}},"bm":{"act_name":"Akta Perlindungan Data Peribadi 2010","span":{"language":"bm"}}}
BI | PDPA-2010-SEC-8-V1 | SEC-8 | Section 8 (Disclosure Principle): without the data subject's consent, personal data must not be disclosed for any purpose other than the one for which it was to be disclosed when it was collected or a directly related purpose, or to any party outside the classes of third parties named in the section 7 notice. Section 39 sets out exceptions. | Seksyen 8 (Prinsip Penzahiran): tanpa persetujuan subjek data, data peribadi tidak boleh dizahirkan bagi apa-apa maksud selain maksud data itu hendak dizahirkan semasa dikumpulkan atau maksud yang berhubungan secara langsung dengannya, atau kepada mana-mana pihak di luar golongan pihak ketiga yang dinyatakan dalam notis seksyen 7. Seksyen 39 menetapkan pengecualian. |  | {"en":{"act_name":"Personal Data Protection Act 2010","language":"en","span":{"text":"no personal data shall, without the consent of the data subject, be disclosed— (a) for any purpose other than— (i) the purpose for which the personal data was to be disclosed at the time of collection of the personal data; or (ii) a purpose directly related to the purpose referred to in subparagraph (i); or (b) to any party other than a third party of the class of third parties as specified in paragraph 7(1)(e).","pdf_page":21,"source_uri":"https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BI.pdf","verbatim":true}},"bm":{"act_name":"Akta Perlindungan Data Peribadi 2010","span":{"language":"bm"}}}
BI | PDPA-2010-SEC-10-V1 | SEC-10 | Section 10 (Retention Principle): personal data processed for any purpose must not be kept longer than is necessary for that purpose, and the data controller must take all reasonable steps to destroy or permanently delete it when it is no longer required. | Seksyen 10 (Prinsip Penyimpanan): data peribadi yang diproses bagi apa-apa maksud tidak boleh disimpan lebih lama daripada yang perlu bagi memenuhi maksud itu, dan pengawal data hendaklah mengambil segala langkah yang munasabah untuk memusnahkan atau memadamkannya secara kekal apabila tidak lagi dikehendaki. |  | {"en":{"act_name":"Personal Data Protection Act 2010","language":"en","span":{"text":"The personal data processed for any purpose shall not be kept longer than is necessary for the fulfilment of that purpose.","pdf_page":22,"source_uri":"https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BI.pdf","verbatim":true,"canonical_citation":"Personal Data Protection Act 2010 [Act 709] s. 10(1)"}},"bm":{"act_name":"Akta Perlindungan Data Peribadi 2010","span":{"language":"bm"}}}
BI | PDPA-2010-SEC-11-V1 | SEC-11 | Section 11 (Data Integrity Principle): a data controller must take reasonable steps to ensure that personal data is accurate, complete, not misleading and kept up to date, having regard to the purpose for which it was collected and further processed. | Seksyen 11 (Prinsip Integriti Data): pengawal data hendaklah mengambil langkah yang munasabah untuk memastikan data peribadi adalah tepat, lengkap, tidak mengelirukan dan terkini, dengan mengambil kira maksud data itu dikumpulkan dan diproses selanjutnya. |  | {"en":{"act_name":"Personal Data Protection Act 2010","language":"en","span":{"text":"A data controller shall take reasonable steps to ensure that the personal data is accurate, complete, not misleading and kept up-to-date by having regard to the purpose, including any directly related purpose, for which the personal data was collected and further processed.","pdf_page":22,"source_uri":"https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BI.pdf","verbatim":true}},"bm":{"act_name":"Akta Perlindungan Data Peribadi 2010","span":{"language":"bm"}}}
BI | PDPA-2010-SEC-12-V1 | SEC-12 | Section 12 (Access Principle): a data subject must be given access to their personal data held by a data controller and may correct it where it is inaccurate, incomplete, misleading or not up to date, except where the Act allows the request to be refused. | Seksyen 12 (Prinsip Akses): subjek data hendaklah diberi akses kepada data peribadinya yang dipegang oleh pengawal data dan boleh membetulkannya jika data itu tidak tepat, tidak lengkap, mengelirukan atau tidak terkini, kecuali jika Akta ini membenarkan permintaan itu ditolak. |  | {"en":{"act_name":"Personal Data Protection Act 2010","language":"en","span":{"text":"A data subject shall be given access to his personal data held by a data controller and be able to correct that personal data where the personal data is inaccurate, incomplete, misleading or not up-to-date, except where compliance with a request to such access or correction is refused under this Act.","pdf_page":22,"source_uri":"https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BI.pdf","verbatim":true}},"bm":{"act_name":"Akta Perlindungan Data Peribadi 2010","span":{"language":"bm"}}}
BI | PDPA-2010-SEC-40-V1 | SEC-40 | Section 40 (Processing of sensitive personal data): a data controller (called a data user until 31 March 2025) must not process sensitive personal data unless the data subject has given explicit consent, the processing is necessary for a purpose listed in section 40(1)(b), such as rights or duties under employment law, vital interests, medical purposes, legal proceedings or legal advice, or the data subject has deliberately made the information public. Contravention: fine up to RM 200,000 or imprisonment up to 2 years or both. | Seksyen 40 (Pemprosesan data peribadi sensitif): pengawal data (dipanggil pengguna data sehingga 31 Mac 2025) tidak boleh memproses data peribadi sensitif melainkan subjek data telah memberikan persetujuan nyata, pemprosesan itu perlu bagi maksud yang disenaraikan dalam seksyen 40(1)(b), seperti hak atau kewajipan di bawah undang-undang pekerjaan, kepentingan vital, maksud perubatan, prosiding undang-undang atau nasihat undang-undang, atau subjek data dengan sengaja telah mendedahkan maklumat itu kepada umum. Pelanggaran: denda tidak melebihi RM 200,000 atau penjara tidak melebihi 2 tahun atau kedua-duanya. |  | {"en":{"act_name":"Personal Data Protection Act 2010","language":"en","span":{"text":"Subject to subsection (2) and section 5, a data controller shall not process any sensitive personal data of a data subject except in accordance with the following conditions: (a) the data subject has given his explicit consent to the processing of the personal data;","pdf_page":43,"source_uri":"https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BI.pdf","verbatim":true,"canonical_citation":"Personal Data Protection Act 2010 [Act 709] s. 40(1)"}},"bm":{"act_name":"Akta Perlindungan Data Peribadi 2010","span":{"language":"bm"}}}
ACT | {"act_number":"Act 709","authority_tier":2,"territorial_scope":["All Malaysia"],"gazette_ref":"Act A1727 / P.U. (B) 522/2024 (Phase 3)","regime_code":"ACT_709","valid_from":"2025-06-01","gazette_date":"2024-12-24","hierarchy_level":"Section","status":"ACTIVE","parent_node_id":"PDPA-2010-PART-II","part_code":"PART-II"}
BI | PDPA-2010-SEC-12A-V1 | SEC-12A | Section 12A (Data Protection Officer, DPO, from 1 June 2025): a data controller must appoint one or more data protection officers who are accountable to it for compliance with the Act, and so must a data processor that processes personal data on a data controller's behalf. The data controller must notify the Commissioner of the appointment. The appointment does not discharge either of them from its own duties. Commissioner's Circular No. 1/2025 sets out who must appoint an officer. | Seksyen 12A (Pegawai Perlindungan Data, DPO, mulai 1 Jun 2025): pengawal data hendaklah melantik seorang atau lebih pegawai perlindungan data yang bertanggungjawab kepadanya bagi pematuhan Akta ini, dan begitu juga pemproses data yang memproses data peribadi bagi pihak pengawal data. Pengawal data hendaklah memaklumkan pelantikan itu kepada Pesuruhjaya. Pelantikan itu tidak melepaskan mana-mana daripada mereka daripada kewajipan sendiri. Pekeliling Pesuruhjaya Bil. 1/2025 menetapkan siapa yang mesti melantik pegawai itu. |  | {"en":{"act_name":"Personal Data Protection Act 2010","language":"en","span":{"text":"A data controller shall appoint one or more data protection officers who shall be accountable to the data controller for the compliance with this Act.","pdf_page":23,"source_uri":"https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BI.pdf","verbatim":true,"canonical_citation":"Personal Data Protection Act 2010 [Act 709] s. 12A(1)"}},"bm":{"act_name":"Akta Perlindungan Data Peribadi 2010","span":{"language":"bm"}}}
BI | PDPA-2010-SEC-12B-V1 | SEC-12B | Section 12B (Data breach notification, from 1 June 2025): a data controller that has reason to believe that a personal data breach has occurred must notify the Commissioner as soon as practicable, in the manner and form the Commissioner determines; Commissioner's Circular No. 2/2025 sets the limit at 72 hours. If the breach causes or is likely to cause significant harm to the data subject, the data controller must also notify the data subject without unnecessary delay; the Circular sets the limit at 7 days after the notice to the Commissioner. Failing to notify the Commissioner is an offence: fine up to RM 250,000 or imprisonment up to 2 years or both. | Seksyen 12B (Pemberitahuan pelanggaran data, mulai 1 Jun 2025): pengawal data yang mempunyai sebab untuk mempercayai bahawa pelanggaran data peribadi telah berlaku hendaklah memberitahu Pesuruhjaya dengan seberapa segera yang dapat dilaksanakan, mengikut cara dan bentuk yang ditentukan oleh Pesuruhjaya; Pekeliling Pesuruhjaya Bil. 2/2025 menetapkan had 72 jam. Jika pelanggaran itu menyebabkan atau mungkin menyebabkan kemudaratan ketara kepada subjek data, pengawal data juga hendaklah memberitahu subjek data tanpa kelengahan yang tidak perlu; Pekeliling itu menetapkan had 7 hari selepas pemberitahuan kepada Pesuruhjaya. Kegagalan memberitahu Pesuruhjaya ialah suatu kesalahan: denda tidak melebihi RM 250,000 atau penjara tidak melebihi 2 tahun atau kedua-duanya. | DC-ACT709-SEC12B-NOTICE | {"en":{"act_name":"Personal Data Protection Act 2010","language":"en","span":{"text":"Where a data controller has reason to believe that a personal data breach has occurred, the data controller shall, as soon as practicable, notify the Commissioner in the manner and form as determined by the Commissioner.","pdf_page":23,"source_uri":"https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BI.pdf","verbatim":true,"canonical_citation":"Personal Data Protection Act 2010 [Act 709] s. 12B(1)"}},"bm":{"act_name":"Akta Perlindungan Data Peribadi 2010","span":{"language":"bm"}}}
ACT | {"act_number":"Act 265","authority_tier":2,"territorial_scope":["Peninsular Malaysia","Federal Territories","Labuan"],"regime_code":"ACT_265","valid_from":"2023-01-01","hierarchy_level":"Section","status":"ACTIVE"}
BI | EA-1955-SEC-60A-V1 | SEC-60A | Section 60A (Hours of Work and Overtime - Peninsular Malaysia, Kuala Lumpur, Putrajaya and Labuan): an employer must not require an employee to work more than 8 hours a day or 45 hours a week, overtime not counted (s. 60A(1)). The 45 hours apply since 1 January 2023; before that the limit was 48 hours. Overtime is paid at not less than one and a half times the hourly rate (s. 60A(3)), for employees who earn up to RM4,000 a month. The Director General of Labour may permit longer hours (s. 60A(1A)). | Seksyen 60A (Waktu Kerja dan Kerja Lebih Masa - Semenanjung Malaysia, Kuala Lumpur, Putrajaya dan Labuan): majikan tidak boleh menghendaki pekerja bekerja lebih daripada 8 jam sehari atau 45 jam seminggu, tidak termasuk kerja lebih masa (s. 60A(1)). Had 45 jam terpakai sejak 1 Januari 2023; sebelum itu hadnya 48 jam. Kerja lebih masa dibayar tidak kurang daripada satu setengah kali kadar gaji sejam (s. 60A(3)), bagi pekerja yang bergaji sehingga RM4,000 sebulan. Ketua Pengarah Tenaga Kerja boleh membenarkan waktu yang lebih panjang (s. 60A(1A)). | EA-1955-MAX-WEEKLY-HOURS | {"en":{"act_name":"Employment Act 1955","language":"en","gazette_ref":"Act A1651 / P.U. (B) 394/2022","span":{"text":"more than forty-five hours in one week","pdf_page":52,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/1744567_BI/Reprint%20Act%20265%20(Final).pdf","verbatim":true}},"bm":{"act_name":"Akta Kerja 1955","gazette_ref":"Akta A1651 / P.U. (B) 394/2022","span":{"language":"bm"}}}
ACT | {"act_number":"Cap. 67","authority_tier":3,"territorial_scope":["Sabah"],"gazette_ref":"Sabah Cap. 67","regime_code":"SABAH_CAP67","valid_from":"2005-10-01","hierarchy_level":"Section","status":"ACTIVE"}
BI | SABAH-CAP67-SEC-104-V1 | SEC-104 | Section 104 (Hours of Work and Overtime - Sabah, until 30 April 2025): an employer must not require an employee to work more than 8 hours a day or 48 hours a week, overtime not counted. | Seksyen 104 (Waktu Kerja dan Kerja Lebih Masa - Sabah, sehingga 30 April 2025): majikan tidak boleh menghendaki pekerja bekerja lebih daripada 8 jam sehari atau 48 jam seminggu, tidak termasuk kerja lebih masa. | SABAH-CAP67-MAX-WEEKLY-HOURS-2005 | {"auth":"en","en":{"act_name":"Sabah Labour Ordinance","language":"en"},"bm":{"act_name":"Ordinan Buruh Sabah","span":{"language":"bm"}}}
BI | SABAH-CAP67-SEC-118-V1 | SEC-118 | Section 118 (Licence to Employ Non-Resident Employees - Sabah): an employer must have a licence from the Director of Labour before employing anyone who does not belong to Sabah, Malaysians from other States included (s. 118(1)). The licence is the employer's and cannot be transferred. | Seksyen 118 (Lesen Menggaji Pekerja Bukan Pemastautin - Sabah): majikan mesti mempunyai lesen daripada Pengarah Buruh sebelum menggaji sesiapa yang bukan orang Sabah, termasuk rakyat Malaysia dari Negeri lain (s. 118(1)). Lesen itu milik majikan dan tidak boleh dipindah milik. | SABAH-CAP67-NON-RESIDENT-LICENCE | {"auth":"en","en":{"act_name":"Sabah Labour Ordinance","language":"en","span":{"text":"No person shall employ any non- resident employee unless he has obtained from the Director a Licence to Employ Non-Resident Employee.","pdf_page":97,"source_uri":"https://sagc.sabah.gov.my/sites/default/files/law/Labour%20Ordinance%20(Sabah%20Cap.%2067).pdf","verbatim":true}},"bm":{"act_name":"Ordinan Buruh Sabah","span":{"language":"bm"}}}
ACT | {"act_number":"Cap. 67","authority_tier":3,"territorial_scope":["Sabah"],"gazette_ref":"Sabah Cap. 67, Act A1753 s. 32 / P.U. (B) 166/2025","regime_code":"SABAH_CAP67","valid_from":"2025-05-01","hierarchy_level":"Section","status":"ACTIVE"}
BI | SABAH-CAP67-SEC-104-V2 | SEC-104 | Section 104 (Hours of Work and Overtime - Sabah): an employer must not require an employee to work more than 8 hours a day or 45 hours a week, overtime not counted (s. 104(1)). The 45 hours apply since 1 May 2025; before that the limit was 48 hours. Overtime is paid at not less than one and a half times the hourly rate, for employees who earn up to RM4,000 a month. | Seksyen 104 (Waktu Kerja dan Kerja Lebih Masa - Sabah): majikan tidak boleh menghendaki pekerja bekerja lebih daripada 8 jam sehari atau 45 jam seminggu, tidak termasuk kerja lebih masa (s. 104(1)). Had 45 jam terpakai sejak 1 Mei 2025; sebelum itu hadnya 48 jam. Kerja lebih masa dibayar tidak kurang daripada satu setengah kali kadar gaji sejam, bagi pekerja yang bergaji sehingga RM4,000 sebulan. | SABAH-CAP67-MAX-WEEKLY-HOURS | {"auth":"en","en":{"act_name":"Sabah Labour Ordinance","language":"en","amends_node_id":"SABAH-CAP67-SEC-104-V1","span":{"text":"in subsection (1), by substituting for the words “forty-eight” wherever appearing the words “forty-five”","pdf_page":24,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/2759697_BI/A1753%20-Labour%20Ordinance%20of%20Sabah%20(Amendment)%20Act%202025.pdf","verbatim":true,"canonical_citation":"Act A1753 s. 32"}},"bm":{"act_name":"Ordinan Buruh Sabah","gazette_ref":"Sabah Cap. 67, Akta A1753 s. 32 / P.U. (B) 166/2025","amends_node_id":"SABAH-CAP67-SEC-104-V1-BM","span":{"language":"bm"}}}
ACT | {"act_number":"Cap. 76","authority_tier":3,"territorial_scope":["Sarawak"],"gazette_ref":"Sarawak Cap. 76","regime_code":"SARAWAK_CAP76","valid_from":"2005-10-01","hierarchy_level":"Section","status":"ACTIVE"}
BI | SARAWAK-CAP76-SEC-105-V1 | SEC-105 | Section 105 (Hours of Work and Overtime - Sarawak, until 30 April 2025): an employer must not require an employee to work more than 8 hours a day or 48 hours a week, overtime not counted. | Seksyen 105 (Waktu Kerja dan Kerja Lebih Masa - Sarawak, sehingga 30 April 2025): majikan tidak boleh menghendaki pekerja bekerja lebih daripada 8 jam sehari atau 48 jam seminggu, tidak termasuk kerja lebih masa. | SARAWAK-CAP76-MAX-WEEKLY-HOURS-2005 | {"auth":"en","en":{"act_name":"Sarawak Labour Ordinance","language":"en"},"bm":{"act_name":"Ordinan Buruh Sarawak","span":{"language":"bm"}}}
BI | SARAWAK-CAP76-SEC-119-V1 | SEC-119 | Section 119 (Licence to Employ Non-Resident Employees - Sarawak): an employer must have a licence from the Director of Labour before employing anyone who does not belong to Sarawak, Malaysians from other States included (s. 119(1)). The licence is the employer's and cannot be transferred. | Seksyen 119 (Lesen Menggaji Pekerja Bukan Pemastautin - Sarawak): majikan mesti mempunyai lesen daripada Pengarah Buruh sebelum menggaji sesiapa yang bukan orang Sarawak, termasuk rakyat Malaysia dari Negeri lain (s. 119(1)). Lesen itu milik majikan dan tidak boleh dipindah milik. | SARAWAK-CAP76-NON-RESIDENT-LICENCE | {"auth":"en","en":{"act_name":"Sarawak Labour Ordinance","language":"en","span":{"text":"No person shall employ any non-resident employee unless he has obtained from the Director a Licence to Employ Non-Resident Employee.","pdf_page":92,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/2162184_BI/Labour%20Ord.%20%5BSarawak%20Cap.76%5D%20as%20at%201%20Oct%202024%20Online%20Final.pdf","verbatim":true}},"bm":{"act_name":"Ordinan Buruh Sarawak","span":{"language":"bm"}}}
ACT | {"act_number":"Cap. 76","authority_tier":3,"territorial_scope":["Sarawak"],"gazette_ref":"Sarawak Cap. 76, Act A1754 s. 34 / P.U. (B) 165/2025","regime_code":"SARAWAK_CAP76","valid_from":"2025-05-01","hierarchy_level":"Section","status":"ACTIVE"}
BI | SARAWAK-CAP76-SEC-105-V2 | SEC-105 | Section 105 (Hours of Work and Overtime - Sarawak): an employer must not require an employee to work more than 8 hours a day or 45 hours a week, overtime not counted (s. 105(1)). The 45 hours apply since 1 May 2025; before that the limit was 48 hours. Overtime is paid at not less than one and a half times the hourly rate, for employees who earn up to RM4,000 a month. | Seksyen 105 (Waktu Kerja dan Kerja Lebih Masa - Sarawak): majikan tidak boleh menghendaki pekerja bekerja lebih daripada 8 jam sehari atau 45 jam seminggu, tidak termasuk kerja lebih masa (s. 105(1)). Had 45 jam terpakai sejak 1 Mei 2025; sebelum itu hadnya 48 jam. Kerja lebih masa dibayar tidak kurang daripada satu setengah kali kadar gaji sejam, bagi pekerja yang bergaji sehingga RM4,000 sebulan. | SARAWAK-CAP76-MAX-WEEKLY-HOURS | {"auth":"en","en":{"act_name":"Sarawak Labour Ordinance","language":"en","amends_node_id":"SARAWAK-CAP76-SEC-105-V1","span":{"text":"in subsection (1), by substituting for the words “forty-eight” wherever appearing the words “forty-five”","pdf_page":26,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/2790645_BI/Act%20A1754%20LABOUR%20ORDINANCE%20OF%20SARAWAK%20(AMENDMENT)%20ACT%202025.pdf","verbatim":true,"canonical_citation":"Act A1754 s. 34"}},"bm":{"act_name":"Ordinan Buruh Sarawak","gazette_ref":"Sarawak Cap. 76, Akta A1754 s. 34 / P.U. (B) 165/2025","amends_node_id":"SARAWAK-CAP76-SEC-105-V1-BM","span":{"language":"bm"}}}
ACT | {"act_number":"Act 704","authority_tier":2,"territorial_scope":["Labuan"],"regime_code":"ACT_704","valid_from":"2010-02-11","hierarchy_level":"Section","status":"ACTIVE"}
BI | LABUAN-FSA-SEC-87-V1 | SEC-87 | Section 87 (Licence for Labuan Banking and Financial Business): only a Labuan company, a foreign Labuan company or a Malaysian bank that holds a valid licence may carry on Labuan banking, investment banking or financial business (s. 87(1)). The maximum penalty is a fine of RM10 million, five years' imprisonment or both. The labour law of Labuan is the Employment Act 1955, not this Act. | Seksyen 87 (Lesen bagi Perniagaan Perbankan dan Kewangan Labuan): hanya syarikat Labuan, syarikat Labuan asing atau bank Malaysia yang memegang lesen yang sah boleh menjalankan perniagaan perbankan, perbankan pelaburan atau kewangan Labuan (s. 87(1)). Penalti maksimum ialah denda RM10 juta, penjara lima tahun atau kedua-duanya. Undang-undang buruh di Labuan ialah Akta Kerja 1955, bukan Akta ini. | LABUAN-FSA-LICENSE | {"auth":"en","en":{"act_name":"Labuan Financial Services and Securities Act 2010","language":"en","gazette_ref":"Act 704 / P.U. (B) 58/2010","span":{"text":"No person shall carry on Labuan banking business, Labuan investment banking business or Labuan financial business unless","pdf_page":93,"source_uri":"https://www.labuanfsa.gov.my/clients/asset_717D5286-17F8-4620-B852-83CA4FFCC30C/contentms/img/documents/regulations/legislation/2026/LFSSA-updated-2022_19102026.pdf","verbatim":true}},"bm":{"act_name":"Akta Perkhidmatan Kewangan dan Sekuriti Labuan 2010","gazette_ref":"Akta 704 / P.U. (B) 58/2010","span":{"language":"bm"}}}
ACT | {"act_number":"Act 658","authority_tier":2,"territorial_scope":["All Malaysia"],"regime_code":"ACT_658","valid_from":"2006-10-19","hierarchy_level":"Section","status":"ACTIVE"}
BI | ACT-658-SEC-7-V1 | SEC-7 | Section 7 (Electronic Contracts): offers, acceptances and other messages that make a contract may be sent electronically, and a contract is not invalid because an electronic message was used to make it. The Act covers commercial transactions, but not powers of attorney, wills, trusts or negotiable instruments (Schedule). Nobody is forced to deal electronically, though consent may be inferred from conduct (s. 3). | Seksyen 7 (Kontrak Elektronik): tawaran, penerimaan dan mesej lain yang membentuk kontrak boleh dihantar secara elektronik, dan kontrak tidak menjadi tidak sah kerana mesej elektronik digunakan untuk membentuknya. Akta ini meliputi transaksi komersial, tetapi bukan surat kuasa wakil, wasiat, amanah atau surat cara boleh niaga (Jadual). Tiada sesiapa dipaksa berurusan secara elektronik, tetapi persetujuan boleh disimpulkan daripada kelakuan (s. 3). | ACT-658-ELEC-CONTRACT-VALID | {"en":{"act_name":"Electronic Commerce Act 2006","language":"en","gazette_ref":"Act 658 / P.U. (B) 280/2006","span":{"text":"A contract shall not be denied legal effect, validity or enforceability on the ground that an electronic message is used in its formation.","pdf_page":7,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/670_BI/Act%20658%20BI_unlocked.pdf","verbatim":true}},"bm":{"act_name":"Akta Perdagangan Elektronik 2006","gazette_ref":"Akta 658 / P.U. (B) 280/2006","span":{"language":"bm"}}}
BI | ACT-658-SEC-16-V1 | SEC-16 | Section 16 (Electronic Service): where a law requires a document to be served, electronic service is enough if the system records origin, destination, time and receipt. This does not cover a notice of default, a notice of demand, a notice of repossession or a similar notice that must be served before going to court, nor court documents (s. 16(2)). | Seksyen 16 (Penyampaian Elektronik): jika undang-undang menghendaki dokumen disampaikan, penyampaian elektronik memadai jika sistem merekodkan asal, destinasi, masa dan penerimaan. Ini tidak meliputi notis kemungkiran, notis tuntutan, notis pengambilan semula milik atau notis serupa yang mesti disampaikan sebelum prosiding mahkamah, atau dokumen mahkamah (s. 16(2)). |  | {"en":{"act_name":"Electronic Commerce Act 2006","language":"en","gazette_ref":"Act 658 / P.U. (B) 280/2006","span":{"text":"any notice of default, notice of demand, notice to show cause, notice of repossession or any similar notices which are required to be served prior to commencing a legal proceeding","pdf_page":11,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/670_BI/Act%20658%20BI_unlocked.pdf","verbatim":true}},"bm":{"act_name":"Akta Perdagangan Elektronik 2006","gazette_ref":"Akta 658 / P.U. (B) 280/2006","span":{"language":"bm"}}}
ACT | {"act_number":"Act 32","authority_tier":2,"regime_code":"ACT_32","valid_from":"1967-09-01","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | ACT-32-SEC-6-V1 | SEC-6 | Section 6 (Authoritative Text of Laws - National Language Acts 1963/67): Acts of Parliament, State Enactments, Ordinances and subsidiary legislation are made in the national language and in English. The national language text is authoritative, unless the Yang di-Pertuan Agong prescribes otherwise in general or for a particular law. The English text has been prescribed for many recent Acts, so check each law. Laws made before 1 September 1967 are governed by section 7. The Act says nothing about contracts. | Seksyen 6 (Teks Sahih Undang-undang - Akta Bahasa Kebangsaan 1963/67): Akta Parlimen, Enakmen Negeri, Ordinan dan perundangan subsidiari dibuat dalam bahasa kebangsaan dan bahasa Inggeris. Teks bahasa kebangsaan adalah sahih, melainkan jika Yang di-Pertuan Agong menetapkan selainnya secara am atau bagi undang-undang tertentu. Teks bahasa Inggeris telah ditetapkan bagi banyak Akta baharu, jadi semak setiap undang-undang. Undang-undang yang dibuat sebelum 1 September 1967 dikawal oleh seksyen 7. Akta ini tidak menyebut tentang kontrak. |  | {"en":{"act_name":"National Language Acts 1963/67","language":"en","gazette_ref":"Act 32","span":{"text":"shall be in the national language and in the English language, the former being authoritative unless the Yang di-Pertuan Agong otherwise prescribes generally or in respect of any particular law or class of laws.","pdf_page":6,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/LOM/EN/Act%2032.pdf","verbatim":true}},"bm":{"act_name":"Akta Bahasa Kebangsaan 1963/67","gazette_ref":"Akta 32","span":{"language":"bm"}}}
ACT | {"act_number":"Act 136","authority_tier":2,"territorial_scope":["All Malaysia"],"regime_code":"ACT_136","valid_from":"1950-05-23","hierarchy_level":"Section","status":"ACTIVE"}
BI | ACT-136-SEC-24-V1 | SEC-24 | Section 24 (Unlawful Object or Consideration): an agreement is void if its object or consideration is forbidden by a law, would defeat a law, is fraudulent, involves injury to a person or property, or is immoral or against public policy. | Seksyen 24 (Tujuan atau Balasan yang Menyalahi Undang-undang): sesuatu perjanjian adalah batal jika tujuan atau balasannya dilarang oleh undang-undang, akan menggagalkan undang-undang, adalah fraud, melibatkan kecederaan kepada orang atau harta, atau tidak bermoral atau bertentangan dengan dasar awam. |  | {"auth":"en","en":{"act_name":"Contracts Act 1950","language":"en","gazette_ref":"Act 136 (Revised 1974)","span":{"text":"Every agreement of which the object or consideration is unlawful is void.","pdf_page":24,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/LOM/EN/Act%20136.pdf","verbatim":true}},"bm":{"act_name":"Akta Kontrak 1950","gazette_ref":"Akta 136 (Disemak 1974)","span":{"language":"bm"}}}
BI | ACT-136-SEC-28-V1 | SEC-28 | Section 28 (Restraint of Trade): a clause that stops someone from carrying on a lawful profession, trade or business is void to that extent, also after an employment ends. The exceptions are the sale of the goodwill of a business within reasonable local limits, and agreements between partners. | Seksyen 28 (Sekatan Perdagangan): fasal yang menghalang seseorang daripada menjalankan profesion, perdagangan atau perniagaan yang sah adalah batal setakat itu, termasuk selepas pekerjaan tamat. Pengecualiannya ialah penjualan nama baik perniagaan dalam had tempatan yang munasabah, dan perjanjian antara pekongsi. |  | {"auth":"en","en":{"act_name":"Contracts Act 1950","language":"en","gazette_ref":"Act 136 (Revised 1974)","span":{"text":"Every agreement by which anyone is restrained from exercising a lawful profession, trade, or business of any kind, is to that extent void.","pdf_page":27,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/LOM/EN/Act%20136.pdf","verbatim":true}},"bm":{"act_name":"Akta Kontrak 1950","gazette_ref":"Akta 136 (Disemak 1974)","span":{"language":"bm"}}}
BI | ACT-136-SEC-29-V1 | SEC-29 | Section 29 (Restraint of Legal Proceedings): a clause is void to the extent that it bars a party absolutely from enforcing its rights in the courts, or shortens the time for doing so. Agreements to go to arbitration are allowed. | Seksyen 29 (Sekatan Prosiding Undang-undang): sesuatu fasal adalah batal setakat ia menghalang satu pihak sama sekali daripada menguatkuasakan haknya di mahkamah, atau memendekkan tempoh untuk berbuat demikian. Perjanjian untuk timbang tara dibenarkan. |  | {"auth":"en","en":{"act_name":"Contracts Act 1950","language":"en","gazette_ref":"Act 136 (Revised 1974)","span":{"text":"Every agreement, by which any party thereto is restricted absolutely from enforcing his rights under or in respect of any contract, by the usual legal proceedings in the ordinary tribunals, or which limits the time within which he may thus enforce his rights, is void to that extent.","pdf_page":27,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/LOM/EN/Act%20136.pdf","verbatim":true}},"bm":{"act_name":"Akta Kontrak 1950","gazette_ref":"Akta 136 (Disemak 1974)","span":{"language":"bm"}}}
BI | ACT-136-SEC-74-V1 | SEC-74 | Section 74 (Compensation for Breach): whoever suffers from a breach of contract may claim compensation for loss that arose naturally from the breach or that both parties knew to be likely when they made the contract. Remote and indirect loss is not compensated (s. 74(2)). | Seksyen 74 (Pampasan bagi Pecah Kontrak): pihak yang mengalami pecah kontrak boleh menuntut pampasan bagi kerugian yang timbul secara semula jadi daripada pecah kontrak itu atau yang diketahui oleh kedua-dua pihak mungkin berlaku semasa kontrak dibuat. Kerugian yang jauh dan tidak langsung tidak dipampas (s. 74(2)). |  | {"auth":"en","en":{"act_name":"Contracts Act 1950","language":"en","gazette_ref":"Act 136 (Revised 1974)","span":{"text":"Such compensation is not to be given for any remote and indirect loss or damage sustained by reason of the breach.","pdf_page":47,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/LOM/EN/Act%20136.pdf","verbatim":true}},"bm":{"act_name":"Akta Kontrak 1950","gazette_ref":"Akta 136 (Disemak 1974)","span":{"language":"bm"}}}
BI | ACT-136-SEC-75-V1 | SEC-75 | Section 75 (Penalties and Agreed Damages): when a contract that names a sum payable on breach is broken, or contains another penalty, the other party gets reasonable compensation up to that sum, whether or not actual loss is proved. The named sum is a ceiling, not a guaranteed payment. In Malacca, Penang, Sabah and Sarawak the Act applies since 1 July 1974. | Seksyen 75 (Penalti dan Ganti Rugi yang Dipersetujui): apabila kontrak yang menamakan jumlah yang kena dibayar jika berlaku pecah kontrak telah dipecahkan, atau mengandungi penalti lain, pihak yang satu lagi berhak mendapat pampasan munasabah sehingga jumlah itu, sama ada atau tidak kerugian sebenar dibuktikan. Jumlah yang dinamakan ialah had maksimum, bukan bayaran yang terjamin. Di Melaka, Pulau Pinang, Sabah dan Sarawak Akta ini terpakai sejak 1 Julai 1974. | ACT-136-S75-REASONABLE-COMPENSATION | {"auth":"en","en":{"act_name":"Contracts Act 1950","language":"en","gazette_ref":"Act 136 (Revised 1974)","span":{"text":"the party complaining of the breach is entitled, whether or not actual damage or loss is proved to have been caused thereby, to receive from the party who has broken the contract reasonable compensation not exceeding the amount so named","pdf_page":50,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/LOM/EN/Act%20136.pdf","verbatim":true}},"bm":{"act_name":"Akta Kontrak 1950","gazette_ref":"Akta 136 (Disemak 1974)","span":{"language":"bm"}}}
ACT | {"act_number":"Act 574","authority_tier":2,"territorial_scope":["All Malaysia"],"regime_code":"ACT_574","valid_from":"1997-08-07","hierarchy_level":"Section","status":"ACTIVE"}
BI | ACT-574-SEC-420-V1 | SEC-420 | Section 420 (Cheating and Dishonestly Inducing Delivery of Property): whoever cheats someone and so dishonestly makes them deliver property, or make, alter or destroy a valuable security, faces imprisonment of one to ten years, whipping and a fine. | Seksyen 420 (Menipu dan dengan curangnya mendorong supaya harta diserahkan): sesiapa yang menipu dan dengan itu secara curang mendorong orang yang diperdaya menyerahkan harta, atau membuat, mengubah atau memusnahkan cagaran berharga, boleh dipenjarakan antara satu hingga sepuluh tahun, disebat dan didenda. |  | {"en":{"act_name":"Penal Code","language":"en","gazette_ref":"Act 574","span":{"text":"shall be punished with imprisonment for a term which shall not be less than one year and not more than ten years and with whipping, and shall also be liable to fine.","pdf_page":218,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/1841145_BI/WJW23%EF%80%A21011%20Act%20574.pdf","verbatim":true}},"bm":{"act_name":"Kanun Keseksaan","gazette_ref":"Akta 574","span":{"language":"bm"}}}
ACT | {"act_number":"Act 574","authority_tier":2,"regime_code":"ACT_574","valid_from":"2024-10-30","gazette_ref":"Act A1721 / P.U. (B) 433/2024","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | ACT-574-SEC-424B-V1 | SEC-424B | Sections 424A to 424C (Misuse of Bank Accounts and Payment Instruments, since 30 October 2024): it is an offence to possess someone else's bank account or payment instrument without lawful authority (s. 424A), to give away control of one's own (s. 424B) or to use one for a transaction without a lawful purpose (s. 424C). Giving away an account carries a fine of RM10,000 to RM100,000, imprisonment of one to seven years or both. | Seksyen 424A hingga 424C (Salah Guna Akaun Bank dan Instrumen Pembayaran, sejak 30 Oktober 2024): menjadi kesalahan untuk memiliki akaun bank atau instrumen pembayaran orang lain tanpa kuasa yang sah (s. 424A), menyerahkan kawalan akaun sendiri (s. 424B) atau menggunakannya bagi transaksi tanpa tujuan yang sah (s. 424C). Menyerahkan akaun boleh didenda RM10,000 hingga RM100,000, dipenjarakan satu hingga tujuh tahun atau kedua-duanya. |  | {"en":{"act_name":"Penal Code","language":"en","span":{"text":"gives possession or control of his payment instrument or his account at a financial institution to any other person, shall be punished with fine","pdf_page":4,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/2368163_BI/Act%20A1721.pdf","verbatim":true}},"bm":{"act_name":"Kanun Keseksaan","gazette_ref":"Akta A1721 / P.U. (B) 433/2024","span":{"language":"bm"}}}
ACT | {"act_name":"Cubic Electronics Sdn Bhd v Mars Telecommunications Sdn Bhd","act_number":"[2019] 6 MLJ 15","authority_tier":4,"territorial_scope":["All Malaysia"],"gazette_ref":null,"regime_code":"ACT_136","valid_from":"2018-11-21","language":"en","hierarchy_level":"Case","status":"ACTIVE"}
NODE | CASE-FC-2019-CUBIC | PARA-65-74 | Federal Court, 21 November 2018, [2019] 6 MLJ 15; [2019] 2 CLJ 723: under section 75 of the Contracts Act 1950 [Act 136], the innocent party need not prove actual loss in every case. It must show the breach and the clause that names the sum. It then gets reasonable compensation up to that sum, unless the party in breach proves that the sum is unreasonable. A legitimate interest and proportionality help decide what is reasonable. The same rule covers forfeited deposits. |  | {"case_citation":"[2019] 6 MLJ 15 (FC)","court_name":"Federal Court (Mahkamah Persekutuan)","span":{"doc_id":"mlj-2019-6-15","text":"there is no necessity for proof of actual loss or damage in every case where the innocent party seeks to enforce a damages clause","pdf_page":50,"source_uri":"https://zulrafique.com.my/ckfinder/userfiles/files/case%20update%20judgment/Cubic%20Electronics%20Sdn%20Bhd%20(in%20liquidation)%20v%20Mars%20Telecommunications%20Sdn%20Bhd%20Appeal%20No%2002(f)%20-%2064%20-%2009%202016%20(W).pdf","verbatim":true,"canonical_citation":"[2019] 6 MLJ 15 (FC), para 65"}}
EDGE | CASE-FC-2019-CUBIC | ACT-136-SEC-75-V1 | INTERPRETS | 2018-11-21 | 
ACT | {"act_number":"Commissioner's Circular No. 1/2025","authority_tier":7,"gazette_ref":"Commissioner's Circular No. 1/2025","regime_code":"ACT_709","valid_from":"2025-06-01","gazette_date":"2025-02-25","parent_node_id":"PDPA-2010-ACT","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | JPDP-CIRC-01-2025 | CIRC-01 | Commissioner's Circular No. 1/2025 (from 1 June 2025): a data controller or data processor must appoint one or more data protection officers if its processing involves the personal data of more than 20,000 data subjects, the sensitive personal data (including financial information) of more than 10,000 data subjects, or activities that need regular and systematic monitoring (paragraph 4(1)). The officer must be resident in Malaysia or easily contactable, and proficient in the national language and English (paragraph 4(4)). The data controller must register the officer with the Commissioner within 21 days of the appointment and a replacement within 14 days (paragraph 8). | Pekeliling Pesuruhjaya Bil. 1/2025 (mulai 1 Jun 2025): pengawal data atau pemproses data hendaklah melantik seorang atau lebih pegawai perlindungan data jika pemprosesannya melibatkan data peribadi lebih daripada 20,000 subjek data, data peribadi sensitif (termasuk maklumat kewangan) lebih daripada 10,000 subjek data, atau aktiviti yang memerlukan pemantauan berkala dan sistematik (perenggan 4(1)). Pegawai itu hendaklah bermastautin di Malaysia atau mudah dihubungi, dan mahir dalam bahasa kebangsaan dan bahasa Inggeris (perenggan 4(4)). Pengawal data hendaklah mendaftarkan pegawai itu dengan Pesuruhjaya dalam tempoh 21 hari dari tarikh pelantikan dan penggantinya dalam tempoh 14 hari (perenggan 8). | DC-PDPD-DPO-COMPETENCY | {"en":{"act_name":"Commissioner's Circular No. 1/2025 (Appointment of Data Protection Officer)","language":"en"},"bm":{"act_name":"Pekeliling Pesuruhjaya Perlindungan Data Peribadi Bilangan 1 Tahun 2025 (Pelantikan Pegawai Perlindungan Data)","span":{"language":"bm","text":"Pengawal data hendaklah mendaftarkan pegawai perlindungan data yang dilantik dalam tempoh dua puluh satu (21) hari dari tarikh pelantikan tersebut.","pdf_page":10,"source_uri":"https://www.pdp.gov.my/ppdpv1/wp-content/uploads/2025/02/Pekeliling-DPO.pdf","verbatim":true,"canonical_citation":"Pekeliling Pesuruhjaya Bil. 1/2025 perenggan 8(2)"}}}
ACT | {"act_name":"Cyber Security Act 2024","act_number":"Act 854","authority_tier":2,"gazette_ref":"Act 854 / P.U. (B) 334/2024","gazette_date":"2024-06-26","regime_code":"ACT_854","valid_from":"2024-08-26","language":"en","hierarchy_level":"Act","territorial_scope":["All Malaysia"],"status":"ACTIVE"}
NODE | CSA-2024-ACT | ACT-854 | Cyber Security Act 2024 [Act 854], in force since 26 August 2024: an Act to enhance the national cyber security, with duties for the sector leads and entities of the national critical information infrastructure (NCII), rules on cyber security threats and incidents, and a licence for cyber security service providers. |  | {"span":{"text":"the Minister appoints 26 August 2024 as the date on which the Act comes into operation.","pdf_page":2,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputp/2300295/PUB334_2024.pdf","verbatim":true}}
ACT | {"act_number":"Act 854","authority_tier":2,"regime_code":"ACT_854","valid_from":"2024-08-26","gazette_date":"2024-06-26","parent_node_id":"CSA-2024-ACT","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | CSA-2024-SEC-14-V1 | SEC-14 | Section 14 (Power to Gather Information - Act 854): the Chief Executive of NACSA may, by written notice, direct any person to give information, particulars or documents. A person who does so is not liable to a claim under any law or contract because of it. Not complying is an offence: fine up to RM200,000, up to three years in prison, or both. Under section 51 an authorized officer may also require computers and records to be produced. | Seksyen 14 (Kuasa untuk mengumpulkan maklumat - Akta 854): Ketua Eksekutif NACSA boleh, melalui notis bertulis, mengarahkan mana-mana orang memberikan maklumat, butiran atau dokumen. Orang yang berbuat demikian tidak boleh dituntut di bawah mana-mana undang-undang atau kontrak kerana pendedahan itu. Kegagalan mematuhi ialah kesalahan: denda sehingga RM200,000, penjara sehingga tiga tahun, atau kedua-duanya. Di bawah seksyen 51, pegawai diberi kuasa juga boleh menghendaki komputer dan rekod dikemukakan. | DC-ACT854-SEC14-INFORMATION | {"en":{"act_name":"Cyber Security Act 2024","language":"en","gazette_ref":"Act 854 / P.U. (B) 334/2024","span":{"text":"shall not, by reason only of such disclosure or production, be liable to prosecution for any offence under any written law, or to any proceedings or claim by any person under any law or under any contract, agreement or arrangement, or otherwise.","pdf_page":18,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/2177706_BI/Act%20854.pdf","verbatim":true,"canonical_citation":"Act 854 s. 14(4)"}},"bm":{"act_name":"Akta Keselamatan Siber 2024","gazette_ref":"Akta 854 / P.U. (B) 334/2024","span":{"language":"bm"}}}
BI | CSA-2024-SEC-22-V1 | SEC-22 | Section 22 (Cyber Security Risk Assessment and Audit - Act 854): an NCII entity must, within the prescribed periods, assess its cyber security risk and have an audit carried out by an auditor approved by the Chief Executive of NACSA, and send each report to the Chief Executive within 30 days of completion. Breach: fine up to RM200,000, up to three years in prison, or both. The duty binds designated NCII entities, not their suppliers. | Seksyen 22 (Penilaian risiko keselamatan siber dan audit - Akta 854): entiti infrastruktur maklumat kritikal negara (NCII) hendaklah, dalam tempoh yang ditetapkan, membuat penilaian risiko keselamatan siber dan menyebabkan audit dijalankan oleh juruaudit yang diluluskan oleh Ketua Eksekutif NACSA, serta mengemukakan setiap laporan kepada Ketua Eksekutif dalam tempoh 30 hari selepas siap. Pelanggaran: denda sehingga RM200,000, penjara sehingga tiga tahun, atau kedua-duanya. Kewajipan ini mengikat entiti NCII yang ditetapkan, dan bukan pembekalnya. | DC-ACT854-SEC22-REPORT-30D | {"en":{"act_name":"Cyber Security Act 2024","language":"en","gazette_ref":"Act 854 / P.U. (B) 334/2024","span":{"text":"cause to be carried out an audit by an auditor approved by the Chief Executive to determine the compliance of the national critical information infrastructure entity with this Act.","pdf_page":25,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/2177706_BI/Act%20854.pdf","verbatim":true,"canonical_citation":"Act 854 s. 22(1)(b)"}},"bm":{"act_name":"Akta Keselamatan Siber 2024","gazette_ref":"Akta 854 / P.U. (B) 334/2024","span":{"language":"bm"}}}
BI | CSA-2024-SEC-23-V1 | SEC-23 | Section 23 (Notification of Cyber Security Incident - Act 854): an NCII entity that learns that a cyber security incident has or might have occurred must notify the Chief Executive of NACSA and its sector lead. P.U. (A) 220/2024 sets the times: a notice immediately, the first details within 6 hours, supplementary information within 14 days. Breach: fine up to RM500,000, up to ten years in prison, or both. The Act sets no time for a supplier to tell its customer, so the contract has to. | Seksyen 23 (Pemberitahuan mengenai insiden keselamatan siber - Akta 854): entiti NCII yang mengetahui bahawa insiden keselamatan siber telah atau mungkin telah berlaku hendaklah melaporkan insiden itu dengan memberitahu Ketua Eksekutif NACSA dan ketua sektornya. P.U. (A) 220/2024 menetapkan tempohnya: pemberitahuan dengan segera, butiran awal dalam masa 6 jam, maklumat tambahan dalam masa 14 hari. Pelanggaran: denda sehingga RM500,000, penjara sehingga sepuluh tahun, atau kedua-duanya. Akta ini tidak menetapkan tempoh bagi pembekal untuk memberitahu pelanggannya, jadi kontrak perlu menetapkannya. | DC-ACT854-SEC23-6H,DC-ACT854-SEC23-14D | {"en":{"act_name":"Cyber Security Act 2024","language":"en","gazette_ref":"Act 854 / P.U. (B) 334/2024","span":{"text":"shall notify the Chief Executive and its national critical information infrastructure sector lead of such information within the period and in such manner as may be prescribed.","pdf_page":26,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/2177706_BI/Act%20854.pdf","verbatim":true,"canonical_citation":"Act 854 s. 23(1)"}},"bm":{"act_name":"Akta Keselamatan Siber 2024","gazette_ref":"Akta 854 / P.U. (B) 334/2024","span":{"language":"bm"}}}
ACT | {"act_number":"P.U. (A) 220/2024","gazette_ref":"P.U. (A) 220/2024","authority_tier":3,"regime_code":"ACT_854","valid_from":"2024-08-26","gazette_date":"2024-08-22","parent_node_id":"CSA-2024-ACT","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | PUA-220-2024-REG-2 | REG-2 | Regulation 2 [P.U. (A) 220/2024]: the authorized person of an NCII entity must notify a cyber security incident immediately by electronic means, submit the listed details within 6 hours of the entity learning of it (who, which sector, type and severity, when and how it was discovered), and give the listed supplementary information, as far as practicable, within 14 days of the first notice. | Peraturan 2 [P.U. (A) 220/2024]: orang yang diberi kuasa bagi entiti NCII hendaklah memberitahu insiden keselamatan siber dengan segera melalui cara elektronik, mengemukakan butiran yang disenaraikan dalam masa 6 jam selepas insiden diketahui oleh entiti itu (siapa, sektor mana, jenis dan keseriusan, bila dan bagaimana ia ditemui), dan mengemukakan maklumat tambahan yang disenaraikan, setakat yang dapat dilaksanakan, dalam masa 14 hari selepas pemberitahuan pertama. | DC-ACT854-SEC23-6H,DC-ACT854-SEC23-14D | {"en":{"act_name":"Cyber Security (Notification of Cyber Security Incident) Regulations 2024","language":"en","span":{"text":"Within six hours from the time the cyber security incident comes to the knowledge of the national critical information infrastructure entity, the authorized person shall submit the following particulars of information","pdf_page":5,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputp/2303986/PUA220_2024.pdf","verbatim":true,"canonical_citation":"P.U. (A) 220/2024 reg. 2(2)"}},"bm":{"act_name":"Peraturan-Peraturan Keselamatan Siber (Pemberitahuan Insiden Keselamatan Siber) 2024","span":{"language":"bm","text":"Dalam masa enam jam daripada insiden keselamatan siber itu diketahui oleh entiti infrastruktur maklumat kritikal negara, orang yang diberi kuasa hendaklah mengemukakan butiran maklumat seperti yang berikut","pdf_page":2,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputp/2303986/PUA220_2024.pdf","verbatim":true,"canonical_citation":"P.U. (A) 220/2024 per. 2(2)"}}}
ACT | {"act_number":"BNM/RH/PD 028-126","authority_tier":3,"gazette_ref":"BNM/RH/PD 028-126","regime_code":"BNM_RMIT","valid_from":"2023-12-19","gazette_date":"2022-12-19","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | BNM-BCM-10-5-V1 | PARA-10.5 | BNM Business Continuity Management policy document, paragraph 10.5: for all cyber incidents, a financial institution must notify Bank Negara Malaysia within 2 hours of confirming, after a preliminary investigation, that the disruption is a cyber incident. Paragraph 10.4 covers other disruptions: 2 hours from detection for levels 3 to 5, 24 hours for level 2 and 48 hours for level 1. RMiT paragraph 11.18 refers to these limits. | Dokumen polisi Pengurusan Kesinambungan Perniagaan BNM, perenggan 10.5: bagi semua insiden siber, institusi kewangan hendaklah memaklumkan Bank Negara Malaysia dalam tempoh 2 jam selepas mengesahkan, melalui siasatan awal, bahawa gangguan itu ialah insiden siber. Perenggan 10.4 meliputi gangguan lain: 2 jam dari pengesanan bagi tahap 3 hingga 5, 24 jam bagi tahap 2 dan 48 jam bagi tahap 1. Perenggan 11.18 RMiT merujuk kepada had ini. | DC-BNM-BCM-2H | {"auth":"en","en":{"act_name":"BNM Business Continuity Management Policy Document","language":"en","span":{"text":"For all cyber incidents, a financial institution must notify the Bank within 2 hours upon the confirmation of the disruption.","pdf_page":22,"source_uri":"https://www.bnm.gov.my/media/fyjbow4a/pd-bcm.pdf","verbatim":true}},"bm":{"act_name":"Dokumen Polisi BNM: Pengurusan Kesinambungan Perniagaan","span":{"language":"bm"}}}
ACT | {"act_number":"BNM/RH/PD 028-98","authority_tier":3,"gazette_ref":"BNM/RH/PD 028-98 (1 June 2023)","regime_code":"BNM_RMIT","valid_from":"2023-06-01","gazette_date":"2023-06-01","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | BNM-RMIT-SLA-V1 | PARA-10.43 | RMiT (June 2023 edition) paragraph 10.43: a financial institution's service level agreement with a third party service provider must contain at least access rights for the regulator and any party appointed by the financial institution (a), sufficient prior notice of substantial sub-contracting (b), a written undertaking on secrecy that continues after the engagement (c), disaster recovery and backup arrangements (d), critical system availability (e) and arrangements to secure business continuity on exit or termination (f). | RMiT (edisi Jun 2023) perenggan 10.43: perjanjian tahap perkhidmatan antara institusi kewangan dan penyedia perkhidmatan pihak ketiga hendaklah sekurang-kurangnya mengandungi hak akses bagi pengawal selia dan mana-mana pihak yang dilantik oleh institusi kewangan (a), notis awal yang mencukupi tentang subkontrak yang substansial (b), aku janji kerahsiaan bertulis yang berterusan selepas perkhidmatan tamat (c), aturan pemulihan bencana dan sandaran (d), ketersediaan sistem kritikal (e) dan aturan untuk menjamin kesinambungan perniagaan apabila keluar atau ditamatkan (f). | DC-BNMRMIT-AUDIT,DC-BNMRMIT-EXIT | {"auth":"en","en":{"act_name":"BNM Risk Management in Technology (RMiT)","language":"en","span":{"text":"(a) access rights for the regulator and any party appointed by the financial institution to examine any activity or entity of the financial institution.","pdf_page":18,"source_uri":"https://www.bnm.gov.my/documents/20124/938039/PD-RMiT-June2023.pdf","verbatim":true}},"bm":{"act_name":"Dokumen Polisi BNM: Pengurusan Risiko dalam Teknologi (RMiT)","span":{"language":"bm"}}}
BI | BNM-RMIT-KEYS-V1 | PARA-10.51 | RMiT (June 2023 edition) paragraph 10.51: when using cloud services, a financial institution must retain ownership, control and management of all customer and counterparty information and proprietary data and services hosted on the cloud, including the management of the relevant cryptographic keys. | RMiT (edisi Jun 2023) perenggan 10.51: apabila menggunakan perkhidmatan awan, institusi kewangan hendaklah mengekalkan pemilikan, kawalan dan pengurusan semua maklumat pelanggan dan rakan niaga serta data dan perkhidmatan proprietari yang dihoskan di awan, termasuk pengurusan kunci kriptografi yang berkaitan. | DC-BNM-CRYPTO-KEY-OWNERSHIP | {"auth":"en","en":{"act_name":"BNM Risk Management in Technology (RMiT)","language":"en","span":{"text":"This shall include retaining ownership, control and management of all data pertaining to customer and counterparty information, proprietary data and services hosted on the cloud, including the relevant cryptographic keys management.","pdf_page":20,"source_uri":"https://www.bnm.gov.my/documents/20124/938039/PD-RMiT-June2023.pdf","verbatim":true}},"bm":{"act_name":"Dokumen Polisi BNM: Pengurusan Risiko dalam Teknologi (RMiT)","span":{"language":"bm"}}}
ACT | {"act_number":"BNM/RH/PD 028-98","authority_tier":3,"gazette_ref":"BNM/RH/PD 028-98","regime_code":"BNM_RMIT","valid_from":"2025-11-28","gazette_date":"2025-11-28","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | BNM-RMIT-SLA-V2 | PARA-10.48 | RMiT paragraph 10.48: a financial institution's service level agreement with a third party service provider must contain at least access rights for the regulator and any party appointed by the financial institution (a), sufficient prior notice of substantial sub-contracting (b), a written undertaking on secrecy that continues after the engagement (c), disaster recovery and backup arrangements (d), service level objectives for availability (e), arrangements to secure business continuity on exit or termination, with timely recovery of data (f), and the provider's responsibility to notify the financial institution promptly of service disruptions and cyber incidents (g). RMiT sets no number of hours for the provider. | RMiT perenggan 10.48: perjanjian tahap perkhidmatan antara institusi kewangan dan penyedia perkhidmatan pihak ketiga hendaklah sekurang-kurangnya mengandungi hak akses bagi pengawal selia dan mana-mana pihak yang dilantik oleh institusi kewangan (a), notis awal yang mencukupi tentang subkontrak yang substansial (b), aku janji kerahsiaan bertulis yang berterusan selepas perkhidmatan tamat (c), aturan pemulihan bencana dan sandaran (d), objektif tahap perkhidmatan bagi ketersediaan (e), aturan untuk menjamin kesinambungan perniagaan apabila keluar atau ditamatkan, dengan pemulihan data yang tepat pada masanya (f), dan tanggungjawab penyedia untuk segera memaklumkan institusi kewangan tentang gangguan perkhidmatan dan insiden siber (g). RMiT tidak menetapkan bilangan jam bagi penyedia. | DC-BNMRMIT-AUDIT,DC-BNMRMIT-EXIT,DC-BNMRMIT-PROVIDER-NOTICE | {"auth":"en","en":{"act_name":"BNM Risk Management in Technology (RMiT)","language":"en","amends_node_id":"BNM-RMIT-SLA-V1","span":{"text":"(g) responsibility of third party service providers to promptly disclose and notify the financial institution of any service disruptions or cyber incidents that affect the financial institution or its customer data that occur within such service providers' or sub-contractors’ environment.","pdf_page":24,"source_uri":"https://www.bnm.gov.my/documents/20124/938039/pd-rmit-sep26.pdf","verbatim":true}},"bm":{"act_name":"Dokumen Polisi BNM: Pengurusan Risiko dalam Teknologi (RMiT)","amends_node_id":"BNM-RMIT-SLA-V1-BM","span":{"language":"bm"}}}
BI | BNM-RMIT-KEYS-V2 | PARA-10.21(a) | RMiT paragraph 10.21(a): except for non-critical systems or applications that do not contain customer information, a financial institution must retain ownership and control of the encryption keys, itself or with an independent key custodian. Paragraph 10.52 requires it to keep ownership, control and management of customer data and services hosted on the cloud, including the management of the relevant cryptographic keys. | RMiT perenggan 10.21(a): kecuali bagi sistem atau aplikasi tidak kritikal yang tidak mengandungi maklumat pelanggan, institusi kewangan hendaklah mengekalkan pemilikan dan kawalan kunci penyulitan, sendiri atau dengan penjaga kunci bebas. Perenggan 10.52 menghendaki institusi mengekalkan pemilikan, kawalan dan pengurusan data pelanggan dan perkhidmatan yang dihoskan di awan, termasuk pengurusan kunci kriptografi yang berkaitan. | DC-BNM-CRYPTO-KEY-OWNERSHIP | {"auth":"en","en":{"act_name":"BNM Risk Management in Technology (RMiT)","language":"en","amends_node_id":"BNM-RMIT-KEYS-V1","span":{"text":"(a) except for non-critical systems or applications that do not contain customer information, the financial institution must retain ownership and control of the encryption keys (themselves or with an independent key custodian) to minimize the risk of unauthorised access to the data","pdf_page":18,"source_uri":"https://www.bnm.gov.my/documents/20124/938039/pd-rmit-sep26.pdf","verbatim":true}},"bm":{"act_name":"Dokumen Polisi BNM: Pengurusan Risiko dalam Teknologi (RMiT)","amends_node_id":"BNM-RMIT-KEYS-V1-BM","span":{"language":"bm"}}}
EDGE | PDPA-2010-SEC-9-V1 | PDPA-2010-SEC-130-V1 | CITES | 2013-11-15 | 
EDGE | PDPA-2010-SEC-9-V2 | PDPA-2010-SEC-130-V1 | CITES | 2025-04-01 | 
EDGE | PDPA-2010-SEC-12A-V1 | JPDP-CIRC-01-2025 | CITES | 2025-06-01 | Commissioner's Circular No. 1/2025
EDGE | CSA-2024-SEC-23-V1 | PUA-220-2024-REG-2 | CITES | 2024-08-26 | P.U. (A) 220/2024
EDGE | BNM-BCM-10-5-V1 | CSA-2024-SEC-23-V1 | CITES | 2024-08-26 | Act 854
ACT | {"act_number":"P.U. (A) 219/2024","gazette_ref":"P.U. (A) 219/2024","authority_tier":3,"regime_code":"ACT_854","valid_from":"2024-08-26","gazette_date":"2024-08-22","parent_node_id":"CSA-2024-ACT","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | PUA-219-2024-REG-3 | REG-3 | Regulation 3 [P.U. (A) 219/2024]: an NCII entity must assess its cyber security risk at least once a year, and have an audit carried out at least once in every two years, or more often if the Chief Executive directs so in a particular case. | Peraturan 3 [P.U. (A) 219/2024]: entiti NCII hendaklah membuat penilaian risiko keselamatan siber sekurang-kurangnya sekali setahun, dan menjalankan audit sekurang-kurangnya sekali dalam tiap-tiap dua tahun, atau lebih kerap jika diarahkan oleh Ketua Eksekutif dalam sesuatu hal tertentu. | DC-PUA219-RISK-ASSESSMENT-12M,DC-PUA219-AUDIT-2Y | {"en":{"act_name":"Cyber Security (Period for Cyber Security Risk Assessment and Audit) Regulations 2024","language":"en","span":{"text":"carrying out an audit at least once in every two years or at such higher frequency as may be directed by the Chief Executive in any particular case.","pdf_page":3,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputp/2304311/PUA219_2024.pdf","verbatim":true}},"bm":{"act_name":"Peraturan-Peraturan Keselamatan Siber (Tempoh bagi Penilaian Risiko Keselamatan Siber dan Audit) 2024","span":{"language":"bm","text":"membuat penilaian risiko keselamatan siber sekurang-kurangnya sekali setahun","pdf_page":2,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputp/2304311/PUA219_2024.pdf","verbatim":true}}}
ACT | {"act_number":"Act 854","authority_tier":2,"regime_code":"ACT_854","valid_from":"2024-08-26","gazette_date":"2024-06-26","parent_node_id":"CSA-2024-ACT","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | CSA-2024-SEC-27-V1 | SEC-27 | Section 27 (Licence to Provide Cyber Security Service - Act 854): no person shall provide a prescribed cyber security service, advertise one or claim to be a provider without a licence. P.U. (A) 221/2024 prescribes two services: managed security operation centre monitoring and penetration testing. The Part does not apply to a company that serves its related company (s. 27(3)). Breach: fine up to RM500,000, up to ten years in prison, or both. A licence cannot be transferred without the Chief Executive's approval (s. 34). | Seksyen 27 (Lesen untuk memberikan perkhidmatan keselamatan siber - Akta 854): tiada sesiapa boleh memberikan perkhidmatan keselamatan siber yang ditetapkan, mengiklankannya atau mengemukakan dirinya sebagai pemberi perkhidmatan tanpa lesen. P.U. (A) 221/2024 menetapkan dua perkhidmatan: pemantauan pusat operasi keselamatan terurus dan pengujian penembusan. Bahagian ini tidak terpakai bagi syarikat yang memberikan perkhidmatan kepada syarikat berkaitannya (s. 27(3)). Pelanggaran: denda sehingga RM500,000, penjara sehingga sepuluh tahun, atau kedua-duanya. Lesen tidak boleh dipindah hak tanpa kelulusan Ketua Eksekutif (s. 34). | DC-ACT854-SEC27-LICENCE | {"en":{"act_name":"Cyber Security Act 2024","language":"en","gazette_ref":"Act 854 / P.U. (B) 334/2024","span":{"text":"advertise, or in any way hold himself out as a provider of a cyber security service, unless he holds a licence to provide a cyber security service issued under this Part.","pdf_page":29,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/2177706_BI/Act%20854.pdf","verbatim":true,"canonical_citation":"Act 854 s. 27(1)(b)"}},"bm":{"act_name":"Akta Keselamatan Siber 2024","gazette_ref":"Akta 854 / P.U. (B) 334/2024","span":{"language":"bm"}}}
BI | CSA-2024-SEC-32-V1 | SEC-32 | Section 32 (Duty to Keep and Maintain Record - Act 854): a licensed cyber security service provider must record each engagement (customer, person who did the work, date and time, type of service), keep the record for at least six years from the date of the service, and produce it when the Chief Executive asks. Breach: fine up to RM100,000, up to two years in prison, or both. | Seksyen 32 (Kewajipan untuk menyimpan dan menyenggara rekod - Akta 854): pemberi perkhidmatan keselamatan siber yang berlesen hendaklah merekodkan setiap khidmatnya (pelanggan, orang yang menjalankan kerja, tarikh dan masa, jenis perkhidmatan), menyimpan rekod itu selama sekurang-kurangnya enam tahun dari tarikh perkhidmatan, dan mengemukakannya apabila diminta oleh Ketua Eksekutif. Pelanggaran: denda sehingga RM100,000, penjara sehingga dua tahun, atau kedua-duanya. | DC-ACT854-SEC32-RECORDS-6Y | {"en":{"act_name":"Cyber Security Act 2024","language":"en","gazette_ref":"Act 854 / P.U. (B) 334/2024","span":{"text":"retained for a period of not less than six years from the date the cyber security service was provided","pdf_page":31,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/2177706_BI/Act%20854.pdf","verbatim":true,"canonical_citation":"Act 854 s. 32(2)(b)"}},"bm":{"act_name":"Akta Keselamatan Siber 2024","gazette_ref":"Akta 854 / P.U. (B) 334/2024","span":{"language":"bm"}}}
ACT | {"act_number":"P.U. (A) 221/2024","gazette_ref":"P.U. (A) 221/2024","authority_tier":3,"regime_code":"ACT_854","valid_from":"2024-08-26","gazette_date":"2024-08-22","parent_node_id":"CSA-2024-ACT","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | PUA-221-2024-REG-2 | REG-2 | Regulation 2 [P.U. (A) 221/2024]: the licence rules apply to managed security operation centre monitoring and penetration testing services. They do not apply if a Government Entity provides the service, if a person other than a company provides it to its related company, or if the computer or computer system is outside Malaysia. | Peraturan 2 [P.U. (A) 221/2024]: peraturan pelesenan terpakai bagi perkhidmatan pemantauan pusat operasi keselamatan terurus dan perkhidmatan pengujian penembusan. Ia tidak terpakai jika perkhidmatan itu diberikan oleh Entiti Kerajaan, oleh seseorang selain syarikat kepada syarikat berkaitannya, atau jika komputer atau sistem komputer itu terletak di luar Malaysia. | DC-ACT854-SEC27-LICENCE | {"en":{"act_name":"Cyber Security (Licensing of Cyber Security Service Provider) Regulations 2024","language":"en","span":{"text":"These Regulations shall apply to cyber security service relating to managed security operation centre monitoring service and penetration testing service.","pdf_page":7,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputp/2299241/PUA%20221.pdf","verbatim":true,"canonical_citation":"P.U. (A) 221/2024 reg. 2(1)"}},"bm":{"act_name":"Peraturan-Peraturan Keselamatan Siber (Pelesenan Pemberi Perkhidmatan Keselamatan Siber) 2024","span":{"language":"bm","text":"Peraturan-Peraturan ini hendaklah terpakai bagi perkhidmatan keselamatan siber yang berhubungan dengan perkhidmatan pemantauan pusat operasi keselamatan terurus dan perkhidmatan pengujian penembusan.","pdf_page":2,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputp/2299241/PUA%20221.pdf","verbatim":true,"canonical_citation":"P.U. (A) 221/2024 per. 2(1)"}}}
ACT | {"act_number":"P.U. (A) 222/2024","gazette_ref":"P.U. (A) 222/2024","authority_tier":3,"regime_code":"ACT_854","valid_from":"2024-08-26","gazette_date":"2024-08-22","parent_node_id":"CSA-2024-ACT","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | PUA-222-2024-REG-2 | REG-2 | Regulation 2 [P.U. (A) 222/2024]: offences under sections 20(6), 20(7), 22(7), 22(8), 24(4) and 32(3) of Act 854 may be compounded with the written consent of the Public Prosecutor. Under section 60(2) of the Act the amount is at most 50% of the maximum fine. Missing an incident notice (s. 23) or a licence (s. 27) cannot be compounded. | Peraturan 2 [P.U. (A) 222/2024]: kesalahan di bawah seksyen 20(6), 20(7), 22(7), 22(8), 24(4) dan 32(3) Akta 854 boleh dikompaun dengan keizinan bertulis Pendakwa Raya. Di bawah seksyen 60(2) Akta itu, jumlahnya tidak melebihi 50% daripada denda maksimum. Kegagalan memberitahu insiden (s. 23) atau memegang lesen (s. 27) tidak boleh dikompaun. | DC-PUA222-COMPOUND-50PCT | {"en":{"act_name":"Cyber Security (Compounding of Offences) Regulations 2024","language":"en","span":{"text":"The compoundable offences may be compounded with the consent in writing of the Public Prosecutor in Form 1 of the Second Schedule.","pdf_page":10,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputp/2304310/PUA222_2024.pdf","verbatim":true,"canonical_citation":"P.U. (A) 222/2024 reg. 2(2)"}},"bm":{"act_name":"Peraturan-Peraturan Keselamatan Siber (Pengkompaunan Kesalahan) 2024","span":{"language":"bm","text":"Kesalahan yang boleh dikompaun itu boleh dikompaun dengan keizinan secara bertulis Pendakwa Raya dalam Borang 1 Jadual Kedua.","pdf_page":2,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputp/2304310/PUA222_2024.pdf","verbatim":true,"canonical_citation":"P.U. (A) 222/2024 per. 2(2)"}}}
ACT | {"act_number":"P.U. (A) 47/2025","gazette_ref":"P.U. (A) 47/2025","authority_tier":3,"regime_code":"ACT_854","valid_from":"2025-02-01","gazette_date":"2025-01-28","parent_node_id":"CSA-2024-ACT","carve_out_metadata":{"instrument":"P.U. (A) 47/2025","title":"Cyber Security (Exemption) Order 2025","gazette_date":"2025-01-28","effective_from":"2025-02-01","parent_act":"Act 854","carve_out_type":"NAMED_COMPANIES","covered_sections":["ALL"],"exempted_scope":"Amazon Data Services Malaysia, Amazon Web Services Malaysia, Google Asia Pacific Pte. Ltd., Google Cloud Malaysia, Google Malaysia, Microsoft Knowledge Capital Centre, Microsoft (Malaysia), Microsoft Payments (Malaysia) and Pearl Computing Malaysia."},"territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | PUA-47-2025-EXEMPT | PARA-2 | Paragraph 2 [P.U. (A) 47/2025], since 1 February 2025: nine named companies are exempt from the whole of Act 854: Amazon Data Services Malaysia, Amazon Web Services Malaysia, Google Asia Pacific Pte. Ltd., Google Cloud Malaysia, Google Malaysia, Microsoft Knowledge Capital Centre, Microsoft (Malaysia), Microsoft Payments (Malaysia) and Pearl Computing Malaysia. Nobody else is exempt under this Order. | Perenggan 2 [P.U. (A) 47/2025], sejak 1 Februari 2025: sembilan syarikat yang dinamakan dikecualikan daripada keseluruhan Akta 854: Amazon Data Services Malaysia, Amazon Web Services Malaysia, Google Asia Pacific Pte. Ltd., Google Cloud Malaysia, Google Malaysia, Microsoft Knowledge Capital Centre, Microsoft (Malaysia), Microsoft Payments (Malaysia) dan Pearl Computing Malaysia. Tiada pihak lain dikecualikan di bawah Perintah ini. |  | {"en":{"act_name":"Cyber Security (Exemption) Order 2025","language":"en","span":{"text":"The Minister exempts the following persons from all of the provisions of the Act","pdf_page":3,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputp/2663825/PUA%2047%20(2025).pdf","verbatim":true}},"bm":{"act_name":"Perintah Keselamatan Siber (Pengecualian) 2025","span":{"language":"bm","text":"Menteri mengecualikan orang yang berikut daripada semua peruntukan Akta","pdf_page":2,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputp/2663825/PUA%2047%20(2025).pdf","verbatim":true}}}
EDGE | CSA-2024-SEC-22-V1 | PUA-219-2024-REG-3 | CITES | 2024-08-26 | P.U. (A) 219/2024
EDGE | CSA-2024-SEC-27-V1 | PUA-221-2024-REG-2 | CITES | 2024-08-26 | P.U. (A) 221/2024
EDGE | CSA-2024-SEC-27-V1 | PUA-47-2025-EXEMPT | CITES | 2025-02-01 | P.U. (A) 47/2025
EDGE | CSA-2024-SEC-32-V1 | CSA-2024-SEC-27-V1 | CITES | 2024-08-26 | Act 854
ACT | {"act_name":"Appointment of Date of Coming into Operation (Act A1727 Phase 1)","act_number":"P.U. (B) 522/2024","authority_tier":3,"territorial_scope":["All Malaysia"],"gazette_ref":"P.U. (B) 522/2024","regime_code":"ACT_709","valid_from":"2025-01-01","language":"en","hierarchy_level":"Section","status":"ACTIVE"}
NODE | PUB-522-2024-P1 | PHASE-1 | P.U. (B) 522/2024: sections 7, 11, 13 and 14 of Act A1727 came into operation on 1 January 2025. They allow notices to be served electronically (section 136 of Act 709), let the Commissioner authorise payments from the Fund (section 67) and keep earlier orders, circulars and codes of practice valid. |  | {"gazette_date":"2024-12-24","parent_node_id":"PDPA-2010-ACT"}
ACT | {"act_name":"Appointment of Date of Coming into Operation (Act A1727 Phase 2)","act_number":"P.U. (B) 522/2024","authority_tier":3,"territorial_scope":["All Malaysia"],"gazette_ref":"P.U. (B) 522/2024","regime_code":"ACT_709","valid_from":"2025-04-01","language":"en","hierarchy_level":"Section","status":"ACTIVE"}
NODE | PUB-522-2024-P2 | PHASE-2 | P.U. (B) 522/2024: sections 2, 3, 4, 5, 8, 10 and 12 of Act A1727 came into operation on 1 April 2025. The data user is now called a data controller, biometric data is sensitive personal data, data processors are bound by the Security Principle, the maximum penalty for breaking the Principles is RM 1,000,000 or 3 years' imprisonment, and section 129 allows cross-border transfers without a list of places from the Minister. |  | {"gazette_date":"2024-12-24","parent_node_id":"PDPA-2010-ACT"}
ACT | {"act_number":"Act 709","authority_tier":2,"territorial_scope":["All Malaysia"],"regime_code":"ACT_709","valid_from":"2025-04-01","hierarchy_level":"Section","status":"ACTIVE","gazette_date":"2024-12-24","parent_node_id":"PDPA-2010-PART-II","part_code":"PART-II"}
BI | PDPA-2010-SEC-9-P2-PROC | SEC-5(2) | Section 5(2) (from 1 April 2025): a data controller that contravenes the Personal Data Protection Principles, or a data processor that contravenes the Security Principle, commits an offence and is liable to a fine up to RM 1,000,000 or imprisonment up to 3 years or both. Until 31 March 2025 the maximum was RM 300,000 or 2 years, and only data users were liable. | Seksyen 5(2) (mulai 1 April 2025): pengawal data yang melanggar Prinsip Perlindungan Data Peribadi, atau pemproses data yang melanggar Prinsip Keselamatan, melakukan suatu kesalahan dan boleh didenda tidak melebihi RM 1,000,000 atau dipenjarakan tidak melebihi 3 tahun atau kedua-duanya. Sehingga 31 Mac 2025, maksimumnya ialah RM 300,000 atau 2 tahun, dan hanya pengguna data yang bertanggungan. | DC-ACT709-P2-FINE-1M,DC-ACT709-P2-JAIL-3Y | {"en":{"act_name":"Personal Data Protection Act 2010","language":"en","gazette_ref":"Act A1727 / P.U. (B) 522/2024 (Phase 2)","span":{"text":"a data controller who contravenes subsection (1) or a data processor who contravenes subsection (1a) commits an offence and shall, on conviction, be liable to a fine not exceeding one million ringgit or to imprisonment for a term not exceeding three years or to both.","pdf_page":18,"source_uri":"https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BI.pdf","verbatim":true}},"bm":{"act_name":"Akta Perlindungan Data Peribadi 2010","gazette_ref":"Akta A1727 / P.U. (B) 522/2024 (Fasa 2)","span":{"language":"bm"}}}
ACT | {"act_number":"Act 709","authority_tier":2,"territorial_scope":["All Malaysia"],"regime_code":"ACT_709","valid_from":"2025-04-01","hierarchy_level":"Section","status":"ACTIVE","gazette_date":"2024-12-24","parent_node_id":"PDPA-2010-ACT"}
BI | PDPA-2010-SEC-4-BIOMETRIC-V1 | SEC-4-BIOMETRIC | Section 4 (from 1 April 2025): biometric data, meaning personal data resulting from technical processing relating to a person's physical, physiological or behavioural characteristics, is sensitive personal data. Section 40 allows sensitive personal data to be processed only with the data subject's explicit consent or on the other grounds it lists. | Seksyen 4 (mulai 1 April 2025): data biometrik, iaitu data peribadi hasil pemprosesan teknikal yang berhubungan dengan ciri fizikal, fisiologi atau tingkah laku seseorang, ialah data peribadi sensitif. Seksyen 40 membenarkan data peribadi sensitif diproses hanya dengan persetujuan nyata subjek data atau atas alasan lain yang disenaraikan. | DC-ACT709-BIOMETRIC-CONSENT | {"en":{"act_name":"Personal Data Protection Act 2010","language":"en","gazette_ref":"Act A1727 / P.U. (B) 522/2024 (Phase 2)","span":{"text":"“biometric data” means any personal data resulting from technical processing relating to the physical, physiological or behavioural characteristics of a person;","pdf_page":13,"source_uri":"https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BI.pdf","verbatim":true}},"bm":{"act_name":"Akta Perlindungan Data Peribadi 2010","gazette_ref":"Akta A1727 / P.U. (B) 522/2024 (Fasa 2)","span":{"language":"bm"}}}
ACT | {"act_number":"Act 709","authority_tier":2,"territorial_scope":["All Malaysia"],"regime_code":"ACT_709","valid_from":"2013-11-15","hierarchy_level":"Section","status":"ACTIVE","parent_node_id":"PDPA-2010-ACT"}
BI | PDPA-2010-SEC-129-V1 | SEC-129 | Section 129 (until 31 March 2025): a data user could transfer personal data outside Malaysia only to a place specified by the Minister in the Gazette, or on a ground in section 129(3), such as the data subject's consent or the performance of a contract with the data subject. | Seksyen 129 (sehingga 31 Mac 2025): pengguna data hanya boleh memindahkan data peribadi ke luar Malaysia ke tempat yang ditentukan oleh Menteri dalam Warta, atau atas alasan dalam seksyen 129(3), seperti persetujuan subjek data atau pelaksanaan kontrak dengan subjek data. | DC-ACT709-SEC129-2013 | {"en":{"act_name":"Personal Data Protection Act 2010","language":"en","gazette_ref":"Act 709 (P.U. (B) 464/2013)"},"bm":{"act_name":"Akta Perlindungan Data Peribadi 2010","gazette_ref":"Akta 709 (P.U. (B) 464/2013)","span":{"language":"bm"}}}
ACT | {"act_number":"Act 709","authority_tier":2,"territorial_scope":["All Malaysia"],"regime_code":"ACT_709","valid_from":"2025-04-01","hierarchy_level":"Section","status":"ACTIVE","gazette_date":"2024-12-24","parent_node_id":"PDPA-2010-ACT","version":2}
BI | PDPA-2010-SEC-129-V2 | SEC-129 | Section 129 (cross-border transfer of personal data, from 1 April 2025): the Minister's list of permitted places is gone. A data controller may transfer personal data to a place outside Malaysia with a law substantially similar to the Act or an adequate level of protection at least equivalent to the Act's (section 129(2)), or on a ground in section 129(3): the data subject's consent; the performance of a contract with the data subject; a contract with a third party made at the data subject's request or in their interests; legal proceedings or advice; avoiding adverse action against the data subject; all reasonable precautions and due diligence to ensure that the data is not processed there in a way that would contravene the Act; or the data subject's vital interests. Contravention: fine up to RM 300,000 or imprisonment up to 2 years or both. | Seksyen 129 (pemindahan data peribadi rentas sempadan, mulai 1 April 2025): senarai tempat yang dibenarkan oleh Menteri telah dimansuhkan. Pengawal data boleh memindahkan data peribadi ke tempat di luar Malaysia yang mempunyai undang-undang yang sebahagian besarnya serupa dengan Akta ini atau tahap perlindungan mencukupi yang sekurang-kurangnya setara dengan Akta ini (seksyen 129(2)), atau atas alasan dalam seksyen 129(3): persetujuan subjek data; pelaksanaan kontrak dengan subjek data; kontrak dengan pihak ketiga yang dibuat atas permintaan atau demi kepentingan subjek data; prosiding atau nasihat undang-undang; mengelakkan tindakan memudaratkan terhadap subjek data; segala langkah berjaga-jaga yang munasabah dan usaha wajar untuk memastikan data itu tidak diproses di sana dengan cara yang akan melanggar Akta ini; atau kepentingan vital subjek data. Pelanggaran: denda tidak melebihi RM 300,000 atau penjara tidak melebihi 2 tahun atau kedua-duanya. | DC-ACT709-SEC129-ADEQUACY | {"en":{"act_name":"Personal Data Protection Act 2010","language":"en","gazette_ref":"Act A1727 / P.U. (B) 522/2024 (Phase 2)","amends_node_id":"PDPA-2010-SEC-129-V1","span":{"text":"A data controller may transfer any personal data of a data subject to any place outside Malaysia if— (a) there is in that place in force any law which is substantially similar to this Act; or (b) that place ensures an adequate level of protection in relation to the processing of personal data which is at least equivalent to the level of protection afforded by this Act.","pdf_page":89,"source_uri":"https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BI.pdf","verbatim":true,"canonical_citation":"Personal Data Protection Act 2010 [Act 709] s. 129(2)"}},"bm":{"act_name":"Akta Perlindungan Data Peribadi 2010","gazette_ref":"Akta A1727 / P.U. (B) 522/2024 (Fasa 2)","amends_node_id":"PDPA-2010-SEC-129-V1-BM","span":{"language":"bm"}}}
ACT | {"act_number":"PDPD Guideline on Cross Border Personal Data Transfer","authority_tier":7,"gazette_ref":"PDPD Guideline on Cross Border Personal Data Transfer (29 April 2025)","regime_code":"ACT_709","valid_from":"2025-04-29","gazette_date":"2025-04-29","parent_node_id":"PDPA-2010-ACT","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | PDPD-CBPDT-2025-03 | GUIDELINE-CBPDT | The Commissioner's guideline on cross-border transfers (CBPDT, 29 April 2025) explains the conditions in section 129. A data controller may use a Transfer Impact Assessment (TIA) to show that the place has a substantially similar law or an adequate level of protection; its findings are valid for up to three years (paragraphs 5.3, 5.6, 6.2 and 6.5). Binding corporate rules, contractual clauses or an approved certification can show reasonable precautions and due diligence (paragraph 12.1). The data controller must tell data subjects about the transfer in writing (paragraph 4.3), have clauses on processing and security in its contracts with third parties and data processors (paragraph 15.1) and keep records of each receiver, country, type of data and purpose, with proof that section 129 is met (paragraph 16). | Garis panduan Pesuruhjaya tentang pemindahan rentas sempadan (CBPDT, 29 April 2025) menerangkan syarat dalam seksyen 129. Pengawal data boleh menggunakan Penilaian Impak Pemindahan (TIA) untuk menunjukkan bahawa tempat itu mempunyai undang-undang yang sebahagian besarnya serupa atau tahap perlindungan yang mencukupi; dapatannya sah sehingga tiga tahun (perenggan 5.3, 5.6, 6.2 dan 6.5). Peraturan korporat yang mengikat, klausa kontrak atau pensijilan yang diluluskan boleh menunjukkan langkah berjaga-jaga yang munasabah dan usaha wajar (perenggan 12.1). Pengawal data hendaklah memberitahu subjek data tentang pemindahan itu secara bertulis (perenggan 4.3), memasukkan klausa tentang pemprosesan dan keselamatan dalam kontraknya dengan pihak ketiga dan pemproses data (perenggan 15.1) dan menyimpan rekod setiap penerima, negara, jenis data dan maksud, serta bukti bahawa seksyen 129 dipatuhi (perenggan 16). | DC-CBPDT-RECORDS | {"en":{"act_name":"Cross Border Personal Data Transfer Guideline (PDPD)","language":"en","span":{"text":"data controller that carries out cross border personal data transfer must keep and maintain record that may sufficiently prove that each cross border personal data transfer complies with Section 129 of the Act 709.","pdf_page":27,"source_uri":"https://www.pdp.gov.my/wp-content/uploads/2025/08/BUKU-GARIS-PANDUAN-PEMINDAHAN-DATA-PERIBADI-RENTAS-SEMPADAN-CBPDT-BI.pdf","verbatim":true,"canonical_citation":"PDPD Guideline on Cross Border Personal Data Transfer para. 16.2"}},"bm":{"act_name":"Garis Panduan Pemindahan Data Peribadi Rentas Sempadan (JPDP)","span":{"language":"bm"}}}
ACT | {"act_name":"Appointment of Date of Coming into Operation (Act A1727 Phase 3)","act_number":"P.U. (B) 522/2024","authority_tier":3,"territorial_scope":["All Malaysia"],"gazette_ref":"P.U. (B) 522/2024","regime_code":"ACT_709","valid_from":"2025-06-01","language":"en","hierarchy_level":"Section","status":"ACTIVE"}
NODE | PUB-522-2024-P3 | PHASE-3 | P.U. (B) 522/2024: sections 6 and 9 of Act A1727 came into operation on 1 June 2025. They added the appointment of a data protection officer (DPO, section 12A), the notification of personal data breaches to the Commissioner and to data subjects (section 12B) and the right to data portability (section 43A). |  | {"gazette_date":"2024-12-24","parent_node_id":"PDPA-2010-ACT"}
ACT | {"act_number":"Act 709","authority_tier":2,"territorial_scope":["All Malaysia"],"regime_code":"ACT_709","valid_from":"2025-06-01","hierarchy_level":"Section","status":"ACTIVE","gazette_date":"2024-12-24","parent_node_id":"PDPA-2010-ACT"}
BI | PDPA-2010-SEC-43A-V1 | SEC-43A | Section 43A (right to data portability, from 1 June 2025): a data subject may ask the data controller, by written notice sent electronically, to transmit their personal data directly to another data controller of their choice. The request is subject to technical feasibility and compatibility of the data format. The data controller must complete the transmission within the period that may be prescribed. | Seksyen 43A (hak kepada kemudahalihan data, mulai 1 Jun 2025): subjek data boleh meminta pengawal data, melalui notis bertulis secara elektronik, supaya menghantar data peribadinya terus kepada pengawal data lain pilihannya. Permintaan itu tertakluk kepada kebolehlaksanaan teknikal dan keserasian format data. Pengawal data hendaklah menyelesaikan penghantaran itu dalam tempoh yang boleh ditetapkan. | DC-ACT709-SEC43A-PORTABILITY | {"en":{"act_name":"Personal Data Protection Act 2010","language":"en","gazette_ref":"Act A1727 / P.U. (B) 522/2024 (Phase 3)","span":{"text":"Subject to subsection (2), a data subject may request the data controller to transmit his personal data to another data controller of his choice directly by giving a notice in writing by way of electronic means to the data controller.","pdf_page":48,"source_uri":"https://www.pdp.gov.my/wp-content/uploads/2026/10/Akta-709-cetakan-semula-2026-BI.pdf","verbatim":true,"canonical_citation":"Personal Data Protection Act 2010 [Act 709] s. 43A(1)"}},"bm":{"act_name":"Akta Perlindungan Data Peribadi 2010","gazette_ref":"Akta A1727 / P.U. (B) 522/2024 (Fasa 3)","span":{"language":"bm"}}}
ACT | {"act_number":"PDPD Guideline on the Appointment of a Data Protection Officer","authority_tier":7,"gazette_ref":"PDPD Guideline on the Appointment of a Data Protection Officer (25 February 2025)","regime_code":"ACT_709","valid_from":"2025-06-01","gazette_date":"2025-02-25","parent_node_id":"PDPA-2010-ACT","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | PDPD-DPO-2025-01 | GUIDELINE-DPO | The Commissioner's guideline on the appointment of a data protection officer (DPO) explains Commissioner's Circular No. 1/2025: who must appoint an officer, the skills and tasks of the officer and how to register the officer with the Commissioner. | Garis panduan Pesuruhjaya tentang pelantikan pegawai perlindungan data (DPO) menerangkan Pekeliling Pesuruhjaya Bil. 1/2025: siapa yang mesti melantik pegawai itu, kemahiran dan tugas pegawai itu serta cara mendaftarkannya dengan Pesuruhjaya. | DC-PDPD-DPO-COMPETENCY | {"en":{"act_name":"Data Protection Officer Guideline (PDPD)","language":"en"},"bm":{"act_name":"Garis Panduan Pelantikan Pegawai Perlindungan Data (JPDP)","span":{"language":"bm"}}}
ACT | {"act_number":"Commissioner's Circular No. 2/2025","authority_tier":7,"gazette_ref":"Commissioner's Circular No. 2/2025","regime_code":"ACT_709","valid_from":"2025-06-01","gazette_date":"2025-02-25","parent_node_id":"PDPA-2010-ACT","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | PDPD-DBN-2025-02 | CIRC-02 | Commissioner's Circular No. 2/2025 (from 1 June 2025): the data controller must give the Commissioner the particulars of a personal data breach that causes or is likely to cause significant harm within 72 hours (paragraph 4(4)); a later notice must give reasons (4(5)), and particulars that are still missing must follow within 30 days of the notice (4(6)). A breach that affects more than 1,000 data subjects counts as significant harm (4(3)). If data subjects themselves are likely to suffer significant harm, they must be told within 7 days after the notice to the Commissioner (5). Records of breach notifications must be kept for at least 2 years (4(7)). The data controller must oblige its data processors, by contract or other reasonable means, to report breaches and to help (7(2)). The Data Breach Notification Guideline counts the 72 hours from when the data controller becomes aware of the breach. | Pekeliling Pesuruhjaya Bil. 2/2025 (mulai 1 Jun 2025): pengawal data hendaklah mengemukakan kepada Pesuruhjaya butiran pelanggaran data peribadi yang mengakibatkan atau berkemungkinan mengakibatkan kemudaratan yang ketara dalam tempoh 72 jam (perenggan 4(4)); pemberitahuan yang lewat hendaklah menyatakan sebabnya (4(5)), dan butiran yang belum lengkap hendaklah menyusul dalam tempoh 30 hari dari tarikh pemberitahuan (4(6)). Pelanggaran yang menjejaskan lebih daripada 1,000 subjek data dianggap kemudaratan yang ketara (4(3)). Jika subjek data sendiri berkemungkinan mengalami kemudaratan yang ketara, mereka hendaklah diberitahu dalam masa 7 hari selepas pemberitahuan kepada Pesuruhjaya (5). Rekod pemberitahuan pelanggaran hendaklah disimpan sekurang-kurangnya 2 tahun (4(7)). Pengawal data hendaklah mewajibkan pemproses datanya, melalui kontrak atau cara lain yang munasabah, untuk melaporkan pelanggaran dan membantu (7(2)). Garis Panduan Pemberitahuan Pelanggaran Data mengira 72 jam itu dari masa pengawal data menyedari pelanggaran tersebut. | DC-PDPD-DBN-COMM-72H,DC-PDPD-DBN-SUBJECT-7D,DC-PDPD-DBN-REGISTER-2Y,DC-PDPD-DBN-PROCESSOR-DUTY | {"en":{"act_name":"Commissioner's Circular No. 2/2025 (Data Breach Notification)","language":"en"},"bm":{"act_name":"Pekeliling Pesuruhjaya Perlindungan Data Peribadi Bilangan 2 Tahun 2025 (Pemberitahuan Pelanggaran Data)","span":{"language":"bm","text":"Dalam tempoh tujuh puluh dua (72) jam daripada pelanggaran data peribadi, pengawal data hendaklah mengemukakan kepada Pesuruhjaya maklumat seperti yang berikut","pdf_page":5,"source_uri":"https://www.pdp.gov.my/ppdpv1/wp-content/uploads/2025/02/Pekeliling-DBN.pdf","verbatim":true,"canonical_citation":"Pekeliling Pesuruhjaya Bil. 2/2025 perenggan 4(4)"}}}
EDGE | PDPA-2010-SEC-129-V2 | PDPD-CBPDT-2025-03 | CITES | 2025-04-29 | PDPD Guideline on Cross Border Personal Data Transfer
EDGE | PDPA-2010-SEC-12A-V1 | PDPD-DPO-2025-01 | CITES | 2025-06-01 | PDPD Guideline on the Appointment of a Data Protection Officer
EDGE | PDPA-2010-SEC-12B-V1 | PDPD-DBN-2025-02 | CITES | 2025-06-01 | Commissioner's Circular No. 2/2025
EDGE | PDPA-2010-SEC-4-BIOMETRIC-V1 | PDPA-2010-SEC-40-V1 | CITES | 2025-04-01 | Act 709 s. 40
ACT | {"act_name":"Online Safety Act 2025","act_number":"Act 866","authority_tier":2,"gazette_ref":"Act 866 / P.U. (B) 449/2025","gazette_date":"2025-05-22","regime_code":"ACT_866","valid_from":"2026-01-01","language":"en","hierarchy_level":"Act","territorial_scope":["All Malaysia"],"status":"ACTIVE"}
NODE | ACT-866-ACT | ACT-866 | Online Safety Act 2025 [Act 866], in force since 1 January 2026: an Act to enhance and promote online safety in Malaysia by regulating harmful content and providing for duties and obligations of the applications service providers, content applications service providers and network service providers. It does not apply to private messaging features (s. 2(2)). |  | {"span":{"text":"An Act to enhance and promote online safety in Malaysia by regulating harmful content and providing for duties and obligations of the applications service providers, content applications service providers and network service providers, and to provide for related matters.","pdf_page":9,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/2867049_BI/Act%20866-Online%20Safety%20Act%202025.pdf","verbatim":true}}
ACT | {"act_number":"Act 866","authority_tier":2,"regime_code":"ACT_866","valid_from":"2026-01-01","gazette_date":"2025-05-22","parent_node_id":"ACT-866-ACT","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | ACT-866-SEC-13-V1 | SEC-13 | Sections 13 to 19 (Duties of Licensed Providers - Act 866): a licensed applications service provider and a licensed content applications service provider must take the measures in the code against harmful content (s. 13), publish guidelines (s. 14) and give users safety tools (s. 15), a way to report harmful content (s. 16) and help (s. 17), protect child users (s. 18), and have a mechanism that makes priority harmful content inaccessible to all users (s. 19). | Seksyen 13 hingga 19 (Kewajipan pemberi perkhidmatan berlesen - Akta 866): pemberi perkhidmatan aplikasi berlesen dan pemberi perkhidmatan aplikasi kandungan berlesen hendaklah melaksanakan langkah dalam kod terhadap kandungan memudaratkan (s. 13), mengeluarkan garis panduan (s. 14), menyediakan alat keselamatan (s. 15), mekanisme untuk melaporkan kandungan memudaratkan (s. 16) dan bantuan pengguna (s. 17), melindungi pengguna kanak-kanak (s. 18), dan mewujudkan mekanisme supaya kandungan memudaratkan keutamaan tidak dapat diakses oleh semua pengguna (s. 19). | DC-ACT866-HARMFUL-CONTENT | {"en":{"act_name":"Online Safety Act 2025","language":"en","gazette_ref":"Act 866 / P.U. (B) 449/2025","span":{"text":"shall establish a mechanism for making priority harmful content available on their services inaccessible to all users.","pdf_page":20,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/2867049_BI/Act%20866-Online%20Safety%20Act%202025.pdf","verbatim":true,"canonical_citation":"Act 866 s. 19"}},"bm":{"act_name":"Akta Keselamatan dalam Talian 2025","gazette_ref":"Akta 866 / P.U. (B) 449/2025","span":{"language":"bm"}}}
BI | ACT-866-SEC-20-V1 | SEC-20 | Section 20 (Online Safety Plan - Act 866): a licensed applications service provider and a licensed content applications service provider must prepare an Online Safety Plan on how they comply with their duties, make it easily accessible on their services, keep it up to date and submit a copy to the Commission (MCMC). | Seksyen 20 (Pelan Keselamatan dalam Talian - Akta 866): pemberi perkhidmatan aplikasi berlesen dan pemberi perkhidmatan aplikasi kandungan berlesen hendaklah menyediakan Pelan Keselamatan dalam Talian tentang pematuhan kewajipan mereka, menjadikannya mudah diakses dalam perkhidmatan mereka, mengemas kininya dan mengemukakan sesalinan kepada Suruhanjaya (MCMC). | DC-ACT866-SAFETY-PLAN | {"en":{"act_name":"Online Safety Act 2025","language":"en","gazette_ref":"Act 866 / P.U. (B) 449/2025","span":{"text":"A copy of the Online Safety Plan prepared under subsection (1) shall be submitted to the Commission.","pdf_page":21,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/2867049_BI/Act%20866-Online%20Safety%20Act%202025.pdf","verbatim":true,"canonical_citation":"Act 866 s. 20(5)"}},"bm":{"act_name":"Akta Keselamatan dalam Talian 2025","gazette_ref":"Akta 866 / P.U. (B) 449/2025","span":{"language":"bm"}}}
BI | ACT-866-SEC-22-V1 | SEC-22 | Sections 21 to 23 (Reports of Harmful Content - Act 866): a user may report content to the licensed provider. The provider must acknowledge and assess the report within the prescribed periods. Content that it considers priority harmful content must be made inaccessible immediately, and permanently once confirmed. The user who reported it and the user who posted it must be told in writing. | Seksyen 21 hingga 23 (Laporan kandungan memudaratkan - Akta 866): pengguna boleh melaporkan kandungan kepada pemberi perkhidmatan berlesen. Pemberi perkhidmatan itu hendaklah mengaku terima dan menilai laporan dalam tempoh yang ditetapkan. Kandungan yang pada pendapatnya kandungan memudaratkan keutamaan hendaklah dengan serta-merta dijadikan tidak dapat diakses, dan secara kekal setelah disahkan. Pengguna yang melaporkannya dan pengguna yang menyiarkannya hendaklah diberitahu secara bertulis. |  | {"en":{"act_name":"Online Safety Act 2025","language":"en","gazette_ref":"Act 866 / P.U. (B) 449/2025","span":{"text":"shall immediately make the content inaccessible on its service to all users for a period as may be prescribed.","pdf_page":23,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/2867049_BI/Act%20866-Online%20Safety%20Act%202025.pdf","verbatim":true,"canonical_citation":"Act 866 s. 22(1)"}},"bm":{"act_name":"Akta Keselamatan dalam Talian 2025","gazette_ref":"Akta 866 / P.U. (B) 449/2025","span":{"language":"bm"}}}
BI | ACT-866-SEC-39-2-V1 | SEC-39(2) | Section 39(2) (Financial Penalty - Act 866): a licensed applications or content applications service provider that fails to comply with a duty in Part III (ss 13 to 20) is liable to a financial penalty of up to RM10,000,000, payable to the Commission. | Seksyen 39(2) (Penalti kewangan - Akta 866): pemberi perkhidmatan aplikasi berlesen atau pemberi perkhidmatan aplikasi kandungan berlesen yang gagal mematuhi kewajipan dalam Bahagian III (s. 13 hingga 20) boleh dikenakan penalti kewangan sehingga RM10,000,000 yang dibayar kepada Suruhanjaya. | DC-ACT866-MAX-PENALTY-10M | {"en":{"act_name":"Online Safety Act 2025","language":"en","gazette_ref":"Act 866 / P.U. (B) 449/2025","span":{"text":"shall be liable to pay to the Commission a financial penalty an amount of which not exceeding ten million ringgit.","pdf_page":39,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputaktap/2867049_BI/Act%20866-Online%20Safety%20Act%202025.pdf","verbatim":true,"canonical_citation":"Act 866 s. 39(2)"}},"bm":{"act_name":"Akta Keselamatan dalam Talian 2025","gazette_ref":"Akta 866 / P.U. (B) 449/2025","span":{"language":"bm"}}}
ACT | {"act_number":"P.U. (A) 465/2025","authority_tier":3,"gazette_ref":"P.U. (A) 465/2025","regime_code":"ACT_866","valid_from":"2026-01-01","gazette_date":"2025-12-30","parent_node_id":"ACT-866-ACT","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | PUA-465-2025-SCH-V1 | SCH-1 | Schedule [P.U. (A) 465/2025]: the licensed provider must acknowledge a user's report within 1 hour, and assess it and tell the user its status within 12 hours of the acknowledgment. Priority harmful content is blocked for 24 hours while it is examined and removed permanently within 1 hour once confirmed. Other harmful content is removed permanently within 12 hours of the decision. Permanent removal that comes too late is an offence: fine up to RM1,000,000 (reg. 3). | Jadual [P.U. (A) 465/2025]: pemberi perkhidmatan berlesen hendaklah mengaku terima laporan pengguna dalam masa 1 jam, dan menilainya serta memberitahu pengguna statusnya dalam masa 12 jam selepas laporan diaku terima. Kandungan memudaratkan keutamaan disekat selama 24 jam sementara dinilai dan dialih keluar secara kekal dalam masa 1 jam setelah disahkan. Kandungan memudaratkan yang lain dialih keluar secara kekal dalam masa 12 jam selepas keputusan. Kelewatan pengalihan kekal ialah kesalahan: denda sehingga RM1,000,000 (per. 3). | DC-PUA465-ACKNOWLEDGE-1H,DC-PUA465-ASSESS-12H,DC-PUA465-REMOVE-1H | {"en":{"act_name":"Online Safety (Period) Regulations 2025","language":"en","span":{"text":"One hour from the time the report made by user through official channel is received","pdf_page":12,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputp/3269307/PUA%20465_2025.pdf","verbatim":true,"canonical_citation":"P.U. (A) 465/2025 Schedule item 2"}},"bm":{"act_name":"Peraturan-Peraturan Keselamatan dalam Talian (Tempoh) 2025","span":{"language":"bm","text":"Satu jam dari masa laporan yang dibuat oleh pengguna melalui saluran rasmi diterima","pdf_page":3,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputp/3269307/PUA%20465_2025.pdf","verbatim":true,"canonical_citation":"P.U. (A) 465/2025 Jadual butiran 2"}}}
ACT | {"act_number":"P.U. (A) 244/2026","authority_tier":3,"gazette_ref":"P.U. (A) 244/2026","regime_code":"ACT_866","valid_from":"2026-07-01","parent_node_id":"ACT-866-ACT","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | PUA-244-2026-REG-2-V1 | REG-2 | Regulations 2 and 4 [P.U. (A) 244/2026], since 1 July 2026: a licensed applications service provider and a licensed content applications service provider must submit the first Online Safety Plan within 180 days (from 1 July 2026, or from the start of a later licence), submit an updated plan every year and whenever the service changes materially, and appoint an Online Safety Officer. Breach: fine up to RM1,000,000 (reg. 5). | Peraturan 2 dan 4 [P.U. (A) 244/2026], sejak 1 Julai 2026: pemberi perkhidmatan aplikasi berlesen dan pemberi perkhidmatan aplikasi kandungan berlesen hendaklah mengemukakan Pelan Keselamatan dalam Talian yang pertama dalam tempoh 180 hari (dari 1 Julai 2026, atau dari tarikh kuat kuasa lesen yang kemudian), mengemukakan pelan yang dikemas kini setiap tahun dan apabila terdapat perubahan material, dan melantik pegawai Keselamatan dalam Talian. Pelanggaran: denda sehingga RM1,000,000 (per. 5). |  | {"en":{"act_name":"Online Safety (Online Safety Plan) Regulations 2026","language":"en","span":{"text":"shall prepare an Online Safety Plan and submit a copy of the Online Safety Plan to the Commission within the period of one hundred and eighty days from the date of commencement of these Regulations.","pdf_page":12,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputp/3582105/PUA%20244_2026.pdf","verbatim":true,"canonical_citation":"P.U. (A) 244/2026 reg. 2(1)"}},"bm":{"act_name":"Peraturan-Peraturan Keselamatan dalam Talian (Pelan Keselamatan dalam Talian) 2026","span":{"language":"bm","text":"hendaklah menyediakan suatu Pelan Keselamatan dalam Talian dan mengemukakan sesalinan Pelan Keselamatan dalam Talian itu kepada Suruhanjaya dalam tempoh satu ratus lapan puluh hari dari tarikh permulaan kuat kuasa Peraturan-Peraturan ini.","pdf_page":2,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/outputp/3582105/PUA%20244_2026.pdf","verbatim":true,"canonical_citation":"P.U. (A) 244/2026 per. 2(1)"}}}
ACT | {"act_number":"Child Protection Code","authority_tier":3,"gazette_ref":"Child Protection Code (MCMC, 22 May 2026)","regime_code":"ACT_866","valid_from":"2026-06-01","gazette_date":"2026-05-22","parent_node_id":"ACT-866-ACT","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | ACT-866-CPC-2026-V1 | PARA-3.1 | Paragraph 3.1 of the Child Protection Code (made under ss 18 and 80 of Act 866), age verification, since 1 June 2026: the minimum age for a social media account is 16. A licensed provider of a social media service that children are likely to use must verify ages, so that only users identified as 16 years or older can register and children under 16 cannot. Age is checked against government records such as an identity card (MyKad), passport or birth certificate, or equivalent foreign records (para. 3.2). Privacy settings for child users must suit their age or be at the highest level by default (para. 6.2.1). MCMC announced a grace period for existing accounts. | Perenggan 3.1 Kod Perlindungan Kanak-Kanak (dibuat di bawah s. 18 dan 80 Akta 866), pengesahan umur, sejak 1 Jun 2026: umur minimum untuk mendaftar akaun media sosial ialah 16 tahun. Pemberi perkhidmatan berlesen yang menawarkan perkhidmatan media sosial yang mungkin digunakan oleh kanak-kanak hendaklah mengesahkan umur, supaya pendaftaran terhad kepada pengguna yang dikenal pasti berumur 16 tahun ke atas dan kanak-kanak bawah 16 tahun tidak dapat mendaftar. Umur disemak dengan rekod Kerajaan seperti kad pengenalan (MyKad), pasport atau sijil kelahiran, atau rekod asing yang setara (perenggan 3.2). Tetapan privasi pengguna kanak-kanak hendaklah sesuai dengan umur atau pada tahap tertinggi secara lalai (perenggan 6.2.1). MCMC mengumumkan tempoh tangguh bagi akaun sedia ada. | DC-CPC-MIN-AGE-16 | {"en":{"act_name":"Child Protection Code 2026","language":"en","span":{"text":"shall implement effective age verification measures to ensure that only users whose ages have been identified as sixteen (16) years and above, are permitted to","pdf_page":6,"source_uri":"https://www.mcmc.gov.my/skmmgovmy/media/General/pdf2/ONSA-Child-Protection-Code_1.pdf","verbatim":true,"canonical_citation":"Child Protection Code para. 3.1"}},"bm":{"act_name":"Kod Perlindungan Kanak-Kanak 2026","span":{"language":"bm"}}}
ACT | {"act_number":"Risk Mitigation Code","authority_tier":3,"gazette_ref":"Risk Mitigation Code (MCMC, 22 May 2026)","regime_code":"ACT_866","valid_from":"2026-06-01","gazette_date":"2026-05-22","parent_node_id":"ACT-866-ACT","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | ACT-866-RMC-2026-V1 | PARA-4.2.4 | Paragraph 4.2.4 of the Risk Mitigation Code (made under ss 13 and 80 of Act 866), since 1 June 2026: a licensed provider may accept paid advertisements for goods and services only from advertisers verified against government-issued records, and must label realistic generated or manipulated images, sound and video. It reviews its risk assessment every year (para. 3.4.3). | Perenggan 4.2.4 Kod Mitigasi Risiko (dibuat di bawah s. 13 dan 80 Akta 866), sejak 1 Jun 2026: pemberi perkhidmatan berlesen hanya boleh menerima iklan berbayar bagi barang dan perkhidmatan daripada pengiklan yang disahkan dengan rekod yang dikeluarkan oleh Kerajaan, dan hendaklah melabelkan imej, bunyi dan video realistik yang dijana atau dimanipulasi. Penilaian risikonya disemak setiap tahun (perenggan 3.4.3). |  | {"en":{"act_name":"Risk Mitigation Code 2026","language":"en","span":{"text":"Ensure that paid-for advertisements for the sales of goods and/or services are only permitted on the service if they are from advertisers or users (as the case may be) who are verified against Government-issued records.","pdf_page":9,"source_uri":"https://www.mcmc.gov.my/skmmgovmy/media/General/pdf2/ONSA-Risk-Mitigation-Code_1.pdf","verbatim":true,"canonical_citation":"Risk Mitigation Code para. 4.2.4(b)"}},"bm":{"act_name":"Kod Mitigasi Risiko 2026","span":{"language":"bm"}}}
EDGE | ACT-866-SEC-13-V1 | ACT-866-CPC-2026-V1 | CITES | 2026-06-01 | Child Protection Code
EDGE | ACT-866-SEC-13-V1 | ACT-866-RMC-2026-V1 | CITES | 2026-06-01 | Risk Mitigation Code
EDGE | ACT-866-SEC-20-V1 | PUA-244-2026-REG-2-V1 | CITES | 2026-07-01 | P.U. (A) 244/2026
EDGE | ACT-866-SEC-22-V1 | PUA-465-2025-SCH-V1 | CITES | 2026-01-01 | P.U. (A) 465/2025
ACT | {"act_number":"Act 562","authority_tier":2,"territorial_scope":["All Malaysia"],"regime_code":"ACT_562","valid_from":"1998-10-01","hierarchy_level":"Section","status":"ACTIVE","gazette_date":"1998-09-24"}
BI | ACT-562-SEC-62-V1 | SEC-62 | Section 62 (Digital Signatures): a digital signature satisfies a legal requirement of a signature if it is verified with the public key in a valid certificate from a licensed certification authority, was affixed with the intention of signing, and the recipient does not know of a breach by the signer (s. 62(1)). Such a document binds like one signed by hand (s. 62(2)). Other kinds of signature stay valid under other laws (s. 62(3)). | Seksyen 62 (Tandatangan Digital): tandatangan digital memenuhi kehendak undang-undang tentang tandatangan jika ia disahkan dengan kunci awam dalam perakuan sah daripada pihak berkuasa pemerakuan berlesen, dibubuh dengan niat untuk menandatangani, dan penerima tidak mengetahui apa-apa pelanggaran oleh penandatangan (s. 62(1)). Dokumen itu mengikat seperti dokumen yang ditandatangani dengan tangan (s. 62(2)). Jenis tandatangan lain kekal sah di bawah undang-undang lain (s. 62(3)). | DC-ACT562-DIGITAL-SIG | {"en":{"act_name":"Digital Signature Act 1997","language":"en","gazette_ref":"Act 562 / P.U. (B) 397/1998","span":{"text":"a document signed with a digital signature in accordance with this Act shall be as legally binding as a document signed with a handwritten signature","pdf_page":40,"source_uri":"https://lom.agc.gov.my/ilims/upload/portal/akta/LOM/EN/Act%20562%20Reprint%202006.pdf","verbatim":true}},"bm":{"act_name":"Akta Tandatangan Digital 1997","gazette_ref":"Akta 562 / P.U. (B) 397/1998","span":{"language":"bm"}}}
EDGE | ACT-658-SEC-7-V1 | ACT-562-SEC-62-V1 | CITES | 2006-10-19 | Act 562
ACT | {"act_number":"Act 563","authority_tier":2,"regime_code":"ACT_563","valid_from":"2000-06-01","gazette_date":"1997-06-30","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | ACT-563-SEC-3-V1 | SEC-3 | Sections 3 to 5 (Unauthorised Access and Modification - Act 563): it is an offence to use a computer to get into a program or data knowingly without authority (s. 3: fine up to RM50,000, up to five years in prison, or both), to do so in order to commit fraud or cause injury (s. 4: RM150,000, ten years), or to do something that knowingly changes the contents of a computer without authority (s. 5: RM100,000, seven years; RM150,000 and ten years if injury is intended). | Seksyen 3 hingga 5 (Capaian dan pengubahsuaian tanpa kuasa - Akta 563): adalah menjadi kesalahan untuk menggunakan komputer bagi mencapai program atau data dengan mengetahui bahawa capaian itu tanpa kuasa (s. 3: denda sehingga RM50,000, penjara sehingga lima tahun, atau kedua-duanya), berbuat demikian untuk melakukan fraud atau menyebabkan bencana (s. 4: RM150,000, sepuluh tahun), atau melakukan sesuatu yang diketahui akan mengubah suai kandungan komputer tanpa kuasa (s. 5: RM100,000, tujuh tahun; RM150,000 dan sepuluh tahun jika bencana diniatkan). | DC-ACT563-UNAUTH-ACCESS | {"en":{"act_name":"Computer Crimes Act 1997","language":"en","gazette_ref":"Act 563 / P.U. (B) 175/2000","span":{"text":"he causes a computer to perform any function with intent to secure access to any program or data held in any computer","pdf_page":9,"source_uri":"https://asianlaws.org/gcld/cyberlawdb/MY/Computer%20Crimes%20Act%201997.pdf","verbatim":true,"canonical_citation":"Act 563 s. 3(1)(a)"}},"bm":{"act_name":"Akta Jenayah Komputer 1997","gazette_ref":"Akta 563 / P.U. (B) 175/2000","span":{"language":"bm"}}}
BI | ACT-563-SEC-6-V1 | SEC-6 | Section 6 (Wrongful Communication - Act 563): it is an offence to give a number, code, password or other means of access to a computer, directly or indirectly, to a person to whom one is not duly authorised to give it. Fine up to RM25,000, up to three years in prison, or both. It can cover any login, such as MyDigital ID. Section 21 of the Cybercrimes Act 2026 will replace it once that Act starts. | Seksyen 6 (Komunikasi salah - Akta 563): adalah menjadi kesalahan untuk memberikan nombor, kod, kata laluan atau cara lain untuk mencapai komputer, secara langsung atau tidak langsung, kepada orang yang tidak dibenarkan menerimanya. Denda sehingga RM25,000, penjara sehingga tiga tahun, atau kedua-duanya. Ini boleh meliputi mana-mana log masuk, seperti MyDigital ID. Seksyen 21 Akta Jenayah Siber 2026 akan menggantikannya apabila Akta itu mula berkuat kuasa. | DC-ACT563-PASSWORDS | {"en":{"act_name":"Computer Crimes Act 1997","language":"en","gazette_ref":"Act 563 / P.U. (B) 175/2000","span":{"text":"he communicates directly or indirectly a number, code, password or other means of access to a computer to any person other than a person to whom he is duly authorized to communicate.","pdf_page":11,"source_uri":"https://asianlaws.org/gcld/cyberlawdb/MY/Computer%20Crimes%20Act%201997.pdf","verbatim":true,"canonical_citation":"Act 563 s. 6(1)"}},"bm":{"act_name":"Akta Jenayah Komputer 1997","gazette_ref":"Akta 563 / P.U. (B) 175/2000","span":{"language":"bm"}}}
ACT | {"act_number":"Act 388","authority_tier":2,"territorial_scope":["All Malaysia"],"regime_code":"ACT_388","valid_from":"1967-05-18","hierarchy_level":"Section","status":"ACTIVE"}
BI | ACT-388-SEC-54-V1 | SEC-54 | Section 54 (Computation of Time): when a written law sets a period in days, the day of the event is not counted, and if the last day is the weekly holiday or a public holiday, the period runs to the next day that is not (s. 54(1)(a) and (b)). Where the law allows no more than six days, those holidays are not counted at all (s. 54(1)(d)). The weekly holiday is Sunday, or Friday in States that keep it; a Saturday is not excluded. Where a law sets no time, the thing must be done with all convenient speed (s. 54(2)). Contracts follow their own wording. | Seksyen 54 (Pengiraan Masa): apabila undang-undang bertulis menetapkan tempoh dalam hari, hari kejadian tidak dikira, dan jika hari terakhir jatuh pada hari kelepasan mingguan atau kelepasan am, tempoh itu berlanjutan hingga hari berikutnya yang bukan hari sedemikian (s. 54(1)(a) dan (b)). Jika undang-undang memberikan tidak lebih daripada enam hari, hari kelepasan itu tidak dikira langsung (s. 54(1)(d)). Hari kelepasan mingguan ialah Ahad, atau Jumaat di Negeri yang mengamalkannya; hari Sabtu tidak dikecualikan. Jika undang-undang tidak menetapkan masa, perkara itu hendaklah dilakukan dengan segera yang munasabah (s. 54(2)). Kontrak mengikut kata-katanya sendiri. |  | {"en":{"act_name":"Interpretation Acts 1948 and 1967","language":"en","gazette_ref":"Act 388 / P.U. (A) 204/1967","span":{"text":"if the last day of the period is a weekly holiday or a public holiday (referred to in this subsection as excluded days) the period shall include the next following day which is not an excluded day;","pdf_page":41,"source_uri":"https://web.archive.org/web/20180920204613id_/http://www.agc.gov.my/agcportal/uploads/files/Publications/LOM/EN/Act%20388%20-%20Pembetulan%20TP.pdf","verbatim":true}},"bm":{"act_name":"Akta Tafsiran 1948 dan 1967","gazette_ref":"Akta 388 / P.U. (A) 204/1967","span":{"language":"bm"}}}
ACT | {"act_number":"MOSTI AIGE 2024","authority_tier":5,"territorial_scope":["All Malaysia"],"gazette_ref":"MOSTI AIGE (2024-09-20)","regime_code":"MOSTI_AIGE","valid_from":"2024-09-20","hierarchy_level":"Section","status":"ACTIVE","carve_out_metadata":{"is_mandatory_statute":false,"governance_regime":"VOLUNTARY_GUIDELINE","seven_principles":["Fairness","Reliability, Safety and Control","Privacy and Security","Inclusiveness","Transparency","Accountability","Pursuit of Human Benefit and Happiness"]},"gazette_date":"2024-09-20"}
BI | MOSTI-AIGE-2024-PRINCIPLES-V1 | AIGE-7-PRINCIPLES | National Guidelines on AI Governance and Ethics (MOSTI, 20 September 2024), voluntary: developers and deployers of AI are encouraged to follow seven principles (fairness; reliability, safety and control; privacy and security; inclusiveness; transparency; accountability; pursuit of human benefit and happiness). People should keep control of AI systems, particularly in high-risk uses, for example through human-in-the-loop, human-on-the-loop or human-in-command oversight. Logs that make a system auditable appear as an example question. Malaysia has no law on AI yet. | Garis Panduan Tadbir Urus dan Etika AI Kebangsaan (MOSTI, 20 September 2024), sukarela: pembangun dan pengguna AI digalakkan mengikut tujuh prinsip (keadilan; kebolehpercayaan, keselamatan dan kawalan; privasi dan keselamatan data; keterangkuman; ketelusan; akauntabiliti; kesejahteraan dan kebahagiaan manusia). Manusia hendaklah mengekalkan kawalan ke atas sistem AI, terutamanya bagi kegunaan berisiko tinggi, contohnya melalui pengawasan manusia dalam gelung, manusia atas gelung atau manusia dalam kawalan. Log yang membolehkan audit disebut sebagai contoh soalan. Malaysia belum mempunyai undang-undang tentang AI. | DC-AIGE-7-PRINCIPLES,DC-AIGE-HITL,DC-AIGE-AUDIT-TRAIL | {"auth":"en","en":{"act_name":"MOSTI National Guidelines on AI Governance & Ethics (AIGE)","language":"en","span":{"text":"must have safeguards to ensure ultimate controllability by humans, particularly when it comes to the applications of AI in high-risk areas","pdf_page":35,"source_uri":"https://www.mosti.gov.my/wp-content/uploads/2024/09/NATIONAL-GUIDELINES-OF-AIGE-20241118.pdf","verbatim":true}},"bm":{"act_name":"Garis Panduan Tadbir Urus dan Etika AI Kebangsaan MOSTI (AIGE)","span":{"language":"bm"}}}
ACT | {"act_number":"BNM/RH/PD 028-93","authority_tier":3,"gazette_ref":"BNM/RH/PD 028-93","regime_code":"BNM_RMIT","valid_from":"2019-10-23","gazette_date":"2019-10-23","territorial_scope":["All Malaysia"],"hierarchy_level":"Section","status":"ACTIVE"}
BI | BNM-OUTSOURCING-2019-V1 | PARA-9.6 | BNM Outsourcing policy document, paragraphs 9.6 and 9.7: a legally enforceable written agreement must govern an outsourcing arrangement. It must provide for compensation for losses from a security breach attributable to the service provider (9.6(c)(iii)), notice of a security breach (9.6(c)(iv)), audits and on-site inspections of the provider and its sub-contractors by the financial institution and its external auditor (9.6(f)) and the primary provider's accountability for its sub-contractors, which it may engage only after sufficient notice to the financial institution (9.6(l)). It must also give Bank Negara Malaysia direct, timely and unrestricted access to the systems and to any information or documents relating to the outsourced activity (9.7(a)). | Dokumen polisi Penyumberan Luar BNM, perenggan 9.6 dan 9.7: perjanjian bertulis yang boleh dikuatkuasakan di sisi undang-undang hendaklah mengawal sesuatu penyumberan luar. Perjanjian itu hendaklah memperuntukkan pampasan bagi kerugian akibat pelanggaran keselamatan yang berpunca daripada penyedia perkhidmatan (9.6(c)(iii)), notis pelanggaran keselamatan (9.6(c)(iv)), audit dan pemeriksaan di tempat ke atas penyedia dan subkontraktornya oleh institusi kewangan dan juruaudit luarnya (9.6(f)) dan kebertanggungjawaban penyedia utama terhadap subkontraktornya, yang hanya boleh dilantik selepas notis yang mencukupi kepada institusi kewangan (9.6(l)). Perjanjian itu juga hendaklah memberi Bank Negara Malaysia akses langsung, tepat pada masanya dan tanpa sekatan kepada sistem serta maklumat atau dokumen berkaitan aktiviti yang disumber luar (9.7(a)). | DC-BNM-SUBCONTRACTOR-NOTICE,DC-BNM-OUTSOURCE-AUDIT,DC-BNM-OUTSOURCE-COMPENSATION | {"auth":"en","en":{"act_name":"BNM Outsourcing Policy Document","language":"en","span":{"text":"(a) enable the Bank to have direct, timely and unrestricted access to the systems and any information or documents relating to the outsourced activity;","pdf_page":12,"source_uri":"https://www.bnm.gov.my/documents/20124/938039/PD_Outsourcing_20191023.pdf","verbatim":true,"canonical_citation":"BNM Outsourcing Policy Document (BNM/RH/PD 028-93) para. 9.7(a)"}},"bm":{"act_name":"Dokumen Polisi BNM: Penyumberan Luar","span":{"language":"bm"}}}
EDGE | BNM-RMIT-SLA-V1 | BNM-OUTSOURCING-2019-V1 | CITES | 2023-06-01 | BNM/RH/PD 028-93
EDGE | BNM-RMIT-SLA-V2 | BNM-OUTSOURCING-2019-V1 | CITES | 2025-11-28 | BNM/RH/PD 028-93
EDGE | BNM-RMIT-SLA-V2 | BNM-BCM-10-5-V1 | CITES | 2025-11-28 | BNM/RH/PD 028-126
"""


def _seed_default_corpus(store: TemporalGraphStore) -> TemporalGraphStore:
    """Populates `store` with the curated Malaysian statutory and judicial corpus."""
    from lexgraph_lah.graph.commercial_statutes import seed_commercial_statutes
    from lexgraph_lah.graph.corpus_dsl import seed_corpus_table

    seed_corpus_table(store, _CORE_CORPUS_TABLE)
    seed_commercial_statutes(store)
    return store
