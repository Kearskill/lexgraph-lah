"""
Deal-Room Document Precedence, Amendment & Flow-Down Directed Graph (`PrecedenceDAG`).

Extracts explicit `Order of Precedence` / `Keutamaan Dokumen` clauses and
`Amendment / Supersession` edges across `2..15` Deal-Room instruments, computes
effective amended commercial terms, establishes topological precedence ordering,
and reconstructs shortest multi-hop `ConflictWitnessStep` paths.
"""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field

from lexgraph_lah.deal_room.models import AnalyzedDealDoc
from lexgraph_lah.schemas.domain import (
    ConflictWitnessStep,
    DealRoomDocRole,
    DealRoomEdgeRelation,
    DealRoomPrecedenceEdge,
)

PRECEDENCE_TRIGGER_RE = re.compile(
    r"\b(?:order\s+of\s+precedence|keutamaan\s+dokumen|in\s+the\s+event\s+of\s+(?:any\s+)?conflict|"
    r"prevails?\s+over|shall\s+prevail\s+over|mengatasi\s+peruntukan)\b",
    re.IGNORECASE,
)

AMENDMENT_TRIGGER_RE = re.compile(
    r"\b(?:amends?\s+and\s+supersedes?|hereby\s+amends?|supersedes?\s+(?:clause|section|the\s+terms)|"
    r"varies\s+and\s+overrides?|meminda\s+dan\s+menggantikan|mengatasi\s+klausa)\b",
    re.IGNORECASE,
)

_ROLE_SORT_RANK: dict[DealRoomDocRole, int] = {
    "AMENDMENT_SIDE_LETTER": 1,
    "MSA": 2,
    "DPA": 3,
    "SLA_SCHEDULE": 4,
    "SOW_PRICING": 5,
    "CORPORATE_GUARANTEE": 6,
    "SUBPROCESSOR_FLOWDOWN": 7,
    "UNKNOWN": 8,
}

_ROLE_MENTION_PATTERNS: tuple[tuple[DealRoomDocRole, re.Pattern[str]], ...] = (
    (
        "MSA",
        re.compile(
            r"\b(?:master\s+services?\s+agreement|this\s+msa|\bmsa\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "DPA",
        re.compile(
            r"\b(?:data\s+processing\s+(?:agreement|addendum)|this\s+dpa|\bdpa\b|perjanjian\s+pemprosesan\s+data)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SLA_SCHEDULE",
        re.compile(
            r"\b(?:sla\s+schedule|service\s+level\s+(?:schedule|agreement)|jadual\s+sla|\bsla\b)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SUBPROCESSOR_FLOWDOWN",
        re.compile(
            r"\b(?:sub-?processor|flow-?down|vendor\s+schedule)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "SOW_PRICING",
        re.compile(
            r"\b(?:statement\s+of\s+work|pricing\s+schedule|\bsow\b|jadual\s+pembayaran)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "CORPORATE_GUARANTEE",
        re.compile(
            r"\b(?:corporate\s+guarantee|parent\s+guarantee|jaminan\s+korporat)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "AMENDMENT_SIDE_LETTER",
        re.compile(
            r"\b(?:side\s+letter|amendment|surat\s+sampingan)\b",
            re.IGNORECASE,
        ),
    ),
)


@dataclass
class EffectiveDocTerms:
    """Post-amendment effective terms for a Deal-Room instrument."""

    doc_id: str
    notice_hours: float | None
    liability_cap_myr: float | None
    foreign_seats: list[str]
    territorial_hints: list[str]
    amended_by_doc_ids: list[str] = field(default_factory=list)


@dataclass
class PrecedenceDAG:
    """Directed precedence, amendment, guarantee, and flow-down graph across Deal-Room docs."""

    docs_by_id: dict[str, AnalyzedDealDoc]
    edges: list[DealRoomPrecedenceEdge]
    precedence_order: list[str]
    effective_terms: dict[str, EffectiveDocTerms]
    explicit_precedence_sources: dict[str, list[str]]

    def mark_edge_conflict(
        self,
        source_doc_id: str,
        target_doc_id: str,
        *,
        relation: DealRoomEdgeRelation | None = None,
    ) -> None:
        for idx, edge in enumerate(self.edges):
            if (
                edge.source_doc_id == source_doc_id
                and edge.target_doc_id == target_doc_id
                and (relation is None or edge.relation == relation)
            ):
                self.edges[idx] = edge.model_copy(update={"is_conflict": True})

    def ensure_edge(self, edge: DealRoomPrecedenceEdge) -> None:
        for idx, existing in enumerate(self.edges):
            if (
                existing.source_doc_id == edge.source_doc_id
                and existing.target_doc_id == edge.target_doc_id
                and existing.relation == edge.relation
            ):
                if edge.is_conflict and not existing.is_conflict:
                    self.edges[idx] = existing.model_copy(update={"is_conflict": True})
                return
        self.edges.append(edge)

    def find_witness_chain(
        self,
        source_doc_id: str,
        target_doc_id: str,
        *,
        source_clause_ref: str = "SEC-1.0",
        target_clause_ref: str = "SEC-1.0",
    ) -> list[ConflictWitnessStep]:
        """Reconstructs shortest directed (or bridge fallback) witness path between two docs."""
        if source_doc_id not in self.docs_by_id or target_doc_id not in self.docs_by_id:
            return []
        if source_doc_id == target_doc_id:
            doc = self.docs_by_id[source_doc_id]
            clause, span_id, excerpt = _pick_clause_excerpt(doc, source_clause_ref)
            return [
                ConflictWitnessStep(
                    step_index=1,
                    doc_id=doc.doc_id,
                    doc_role=doc.role,
                    clause_id=clause,
                    span_id=span_id,
                    excerpt=excerpt,
                    relation_to_next=None,
                )
            ]

        adj: dict[str, list[tuple[str, str]]] = {}
        undirected: dict[str, list[tuple[str, str]]] = {}
        for edge in self.edges:
            adj.setdefault(edge.source_doc_id, []).append(
                (edge.target_doc_id, edge.relation)
            )
            undirected.setdefault(edge.source_doc_id, []).append(
                (edge.target_doc_id, edge.relation)
            )
            undirected.setdefault(edge.target_doc_id, []).append(
                (edge.source_doc_id, edge.relation)
            )

        path = _bfs_path(adj, source_doc_id, target_doc_id)
        if not path:
            path = _bfs_path(undirected, source_doc_id, target_doc_id)
        if not path:
            path = [(source_doc_id, "CONFLICTS_WITH"), (target_doc_id, None)]

        steps: list[ConflictWitnessStep] = []
        last_idx = len(path) - 1
        for idx, (did, rel) in enumerate(path):
            doc = self.docs_by_id[did]
            hint = (
                source_clause_ref
                if idx == 0
                else (target_clause_ref if idx == last_idx else "")
            )
            clause, span_id, excerpt = _pick_clause_excerpt(doc, hint)
            steps.append(
                ConflictWitnessStep(
                    step_index=idx + 1,
                    doc_id=doc.doc_id,
                    doc_role=doc.role,
                    clause_id=clause,
                    span_id=span_id,
                    excerpt=excerpt,
                    relation_to_next=rel if idx < last_idx else None,
                )
            )
        return steps


def _bfs_path(
    graph: dict[str, list[tuple[str, str]]],
    start: str,
    goal: str,
) -> list[tuple[str, str | None]] | None:
    queue: deque[list[tuple[str, str | None]]] = deque([[(start, None)]])
    visited: set[str] = {start}
    while queue:
        cur_path = queue.popleft()
        cur_node = cur_path[-1][0]
        if cur_node == goal:
            # Shift relation labels so step[i] holds edge relation to step[i+1]
            normalized: list[tuple[str, str | None]] = []
            for idx, (nid, _) in enumerate(cur_path):
                next_rel = cur_path[idx + 1][1] if idx + 1 < len(cur_path) else None
                normalized.append((nid, next_rel))
            return normalized
        for nxt, rel in graph.get(cur_node, []):
            if nxt not in visited:
                visited.add(nxt)
                queue.append([*cur_path, (nxt, rel)])
    return None


def _pick_clause_excerpt(
    doc: AnalyzedDealDoc, hint: str
) -> tuple[str, str | None, str]:
    clauses = doc.ast_graph.clauses
    if not clauses:
        return (
            hint or doc.role,
            None,
            doc.scrubbed_text[:180],
        )
    hint_low = (hint or "").lower()
    if hint_low:
        for c in clauses:
            if (
                hint_low in c.clause_id.lower()
                or hint_low in c.heading.lower()
                or hint_low in c.text.lower()
            ):
                return (
                    c.clause_id,
                    c.source_span.span_id if c.source_span else None,
                    c.text[:200],
                )
    c0 = clauses[0]
    return (
        c0.clause_id,
        c0.source_span.span_id if c0.source_span else None,
        c0.text[:200],
    )


def _find_mentioned_docs(
    text: str,
    docs: list[AnalyzedDealDoc],
    *,
    exclude_doc_id: str,
) -> list[AnalyzedDealDoc]:
    matches: list[tuple[int, AnalyzedDealDoc]] = []
    seen_ids: set[str] = set()
    low = text.lower()
    for d in docs:
        if d.doc_id == exclude_doc_id:
            continue
        pos = low.find(d.doc_id.lower())
        if pos != -1:
            matches.append((pos, d))
            seen_ids.add(d.doc_id)

    for role, pat in _ROLE_MENTION_PATTERNS:
        m = pat.search(text)
        if m:
            for d in docs:
                if (
                    d.doc_id != exclude_doc_id
                    and d.role == role
                    and d.doc_id not in seen_ids
                ):
                    matches.append((m.start(), d))
                    seen_ids.add(d.doc_id)

    matches.sort(key=lambda item: item[0])
    return [d for _, d in matches]


def is_statutory_remediation_addendum(doc: AnalyzedDealDoc) -> bool:
    """True when an amendment side letter is a curative statutory omnibus variation."""
    if doc.role != "AMENDMENT_SIDE_LETTER" or doc.foreign_seats:
        return False
    low = doc.scrubbed_text.lower()
    if "omnibus statutory variation" in low and (
        "amends and supersedes" in low or "meminda dan menggantikan" in low
    ):
        return True
    return (
        "amends and supersedes" in low
        and "deleted in their entirety" in low
        and ("federal laws of malaysia" in low or "laws of malaysia" in low)
    )


def build_precedence_dag(analyzed_docs: list[AnalyzedDealDoc]) -> PrecedenceDAG:
    """
    Constructs a directed Precedence & Amendment DAG over `analyzed_docs`, resolving
    explicit `Order of Precedence` clauses, `Amendment / Supersession` overrides,
    corporate guarantees, and sub-processor flow-down relationships.
    """
    docs_by_id = {d.doc_id: d for d in analyzed_docs}
    edges: list[DealRoomPrecedenceEdge] = []
    seen_edges: set[tuple[str, str, DealRoomEdgeRelation]] = set()
    explicit_precedence_sources: dict[str, list[str]] = {}

    def _add_edge(
        src: AnalyzedDealDoc,
        dst: AnalyzedDealDoc,
        relation: DealRoomEdgeRelation,
        summary: str,
        *,
        clause_ref: str = "",
        is_conflict: bool = False,
    ) -> None:
        if src.doc_id == dst.doc_id:
            return
        key = (src.doc_id, dst.doc_id, relation)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append(
            DealRoomPrecedenceEdge(
                source_doc_id=src.doc_id,
                source_role=src.role,
                target_doc_id=dst.doc_id,
                target_role=dst.role,
                relation=relation,
                is_conflict=is_conflict,
                summary=summary,
                source_clause_ref=clause_ref,
            )
        )

    effective: dict[str, EffectiveDocTerms] = {
        d.doc_id: EffectiveDocTerms(
            doc_id=d.doc_id,
            notice_hours=d.notice_hours,
            liability_cap_myr=d.liability_cap_myr,
            foreign_seats=list(d.foreign_seats),
            territorial_hints=list(d.territorial_hints),
        )
        for d in analyzed_docs
    }

    # 1. Explicit Amendment / Side-Letter Supersession Edges
    msas = [d for d in analyzed_docs if d.role == "MSA"]
    dpas = [d for d in analyzed_docs if d.role == "DPA"]
    slas = [d for d in analyzed_docs if d.role == "SLA_SCHEDULE"]
    sows = [d for d in analyzed_docs if d.role == "SOW_PRICING"]
    subprocs = [d for d in analyzed_docs if d.role == "SUBPROCESSOR_FLOWDOWN"]
    amendments = [d for d in analyzed_docs if d.role == "AMENDMENT_SIDE_LETTER"]
    guarantees = [d for d in analyzed_docs if d.role == "CORPORATE_GUARANTEE"]

    for doc in analyzed_docs:
        has_amend_phrase = bool(AMENDMENT_TRIGGER_RE.search(doc.scrubbed_text))
        if doc.role != "AMENDMENT_SIDE_LETTER" and not has_amend_phrase:
            continue

        is_curative_addendum = is_statutory_remediation_addendum(doc)
        if is_curative_addendum:
            targets = [d for d in analyzed_docs if d.doc_id != doc.doc_id]
        else:
            targets = _find_mentioned_docs(
                doc.scrubbed_text, analyzed_docs, exclude_doc_id=doc.doc_id
            )
            if not targets and doc.role == "AMENDMENT_SIDE_LETTER":
                targets = (
                    msas or [d for d in analyzed_docs if d.doc_id != doc.doc_id][:1]
                )

        clause_ref = next(
            (
                c.clause_id
                for c in doc.ast_graph.clauses
                if AMENDMENT_TRIGGER_RE.search(c.text)
            ),
            "Amendment / Variation",
        )
        doc_low = doc.scrubbed_text.lower()
        for tgt in targets:
            _add_edge(
                doc,
                tgt,
                "AMENDS_SUPERSEDES",
                f"{doc.doc_id} amends and supersedes terms in {tgt.doc_id}",
                clause_ref=clause_ref,
            )
            eff = effective[tgt.doc_id]
            eff.amended_by_doc_ids.append(doc.doc_id)
            if doc.notice_hours is not None:
                eff.notice_hours = doc.notice_hours
            if doc.liability_cap_myr is not None:
                eff.liability_cap_myr = doc.liability_cap_myr
            elif is_curative_addendum and any(
                kw in doc_low
                for kw in (
                    "no commercial cap shall limit statutory",
                    "no commercial cap shall restrict statutory",
                    "deleted and superseded",
                )
            ):
                eff.liability_cap_myr = None

            if doc.foreign_seats:
                for fs in doc.foreign_seats:
                    if fs not in eff.foreign_seats:
                        eff.foreign_seats.append(fs)
            elif is_curative_addendum:
                eff.foreign_seats.clear()

            if PRECEDENCE_TRIGGER_RE.search(doc.scrubbed_text):
                explicit_precedence_sources.setdefault(doc.doc_id, []).append(
                    tgt.doc_id
                )

    # 2. Explicit Order of Precedence / Keutamaan Dokumen Extraction
    for doc in analyzed_docs:
        for clause in doc.ast_graph.clauses:
            if not PRECEDENCE_TRIGGER_RE.search(clause.text):
                continue
            targets = _find_mentioned_docs(
                clause.text, analyzed_docs, exclude_doc_id=doc.doc_id
            )
            if not targets and doc.role == "MSA":
                targets = dpas + slas + sows
            for tgt in targets:
                if doc.role == "AMENDMENT_SIDE_LETTER" or AMENDMENT_TRIGGER_RE.search(
                    clause.text
                ):
                    _add_edge(
                        doc,
                        tgt,
                        "TAKES_PRECEDENCE_OVER",
                        f"{doc.doc_id} overrides {tgt.doc_id} via explicit precedence clause",
                        clause_ref=clause.clause_id,
                    )
                else:
                    _add_edge(
                        doc,
                        tgt,
                        "TAKES_PRECEDENCE_OVER",
                        f"{doc.doc_id} claims commercial priority over {tgt.doc_id}",
                        clause_ref=clause.clause_id,
                    )
                explicit_precedence_sources.setdefault(doc.doc_id, []).append(
                    tgt.doc_id
                )

    # 3. Canonical Deal-Room Hierarchy & Flow-Down Edges
    primary_msa = msas[0] if msas else (analyzed_docs[0] if analyzed_docs else None)
    for amd in amendments:
        if primary_msa and not any(
            e.source_doc_id == amd.doc_id and e.target_doc_id == primary_msa.doc_id
            for e in edges
        ):
            _add_edge(
                amd,
                primary_msa,
                "AMENDS_SUPERSEDES",
                f"{amd.doc_id} varies {primary_msa.doc_id}",
                clause_ref="Amendment",
            )

    if primary_msa is not None:
        for dpa in dpas:
            _add_edge(
                primary_msa,
                dpa,
                "TAKES_PRECEDENCE_OVER",
                f"{primary_msa.doc_id} linked with {dpa.doc_id}",
                clause_ref="MSA <-> DPA",
            )
        for sla in slas:
            parent_for_sla = dpas[0] if dpas else primary_msa
            _add_edge(
                parent_for_sla,
                sla,
                "TAKES_PRECEDENCE_OVER",
                f"{parent_for_sla.doc_id} governs {sla.doc_id}",
                clause_ref="Service Schedule",
            )
        for sow in sows:
            _add_edge(
                sow,
                primary_msa,
                "SCHEDULES_CONSIDERATION_FOR",
                f"{sow.doc_id} schedules consideration and fiscal terms for {primary_msa.doc_id}",
                clause_ref="Pricing Schedule",
            )
        for guar in guarantees:
            _add_edge(
                guar,
                primary_msa,
                "GUARANTEES",
                f"{guar.doc_id} guarantees obligations under {primary_msa.doc_id}",
                clause_ref="Guarantee",
            )

    if analyzed_docs:
        upstream_anchor = (
            slas[0]
            if slas
            else (dpas[0] if dpas else (msas[0] if msas else analyzed_docs[0]))
        )
        for sub in subprocs:
            _add_edge(
                upstream_anchor,
                sub,
                "FLOWS_DOWN_TO",
                f"{upstream_anchor.doc_id} incident, transfer & audit duties flow down to {sub.doc_id}",
                clause_ref=upstream_anchor.role,
            )

    # 4. Topological precedence ordering (AMENDMENT -> MSA -> DPA -> SLA -> SOW -> GUARANTEE -> SUBPROC)
    order = _compute_topological_order(analyzed_docs, edges)

    return PrecedenceDAG(
        docs_by_id=docs_by_id,
        edges=edges,
        precedence_order=order,
        effective_terms=effective,
        explicit_precedence_sources=explicit_precedence_sources,
    )


def _compute_topological_order(
    docs: list[AnalyzedDealDoc],
    edges: list[DealRoomPrecedenceEdge],
) -> list[str]:
    doc_ids = [d.doc_id for d in docs]
    role_by_id = {d.doc_id: d.role for d in docs}
    hier_relations = {
        "AMENDS_SUPERSEDES",
        "TAKES_PRECEDENCE_OVER",
        "FLOWS_DOWN_TO",
    }
    in_degree: dict[str, int] = {did: 0 for did in doc_ids}
    adj: dict[str, list[str]] = {did: [] for did in doc_ids}
    for e in edges:
        if (
            e.relation in hier_relations
            and e.source_doc_id in adj
            and e.target_doc_id in in_degree
        ):
            adj[e.source_doc_id].append(e.target_doc_id)
            in_degree[e.target_doc_id] += 1

    ready = sorted(
        [did for did, deg in in_degree.items() if deg == 0],
        key=lambda did: (_ROLE_SORT_RANK.get(role_by_id[did], 9), did),
    )
    ordered: list[str] = []
    remaining = set(doc_ids)

    while remaining:
        if not ready:
            # Break any cycle deterministically by role priority
            nxt = min(
                remaining,
                key=lambda did: (_ROLE_SORT_RANK.get(role_by_id[did], 9), did),
            )
        else:
            nxt = ready.pop(0)
        if nxt not in remaining:
            continue
        remaining.remove(nxt)
        ordered.append(nxt)
        for child in adj.get(nxt, []):
            if child in remaining:
                in_degree[child] = max(0, in_degree[child] - 1)
                if in_degree[child] == 0 and child not in ready:
                    ready.append(child)
        ready.sort(key=lambda did: (_ROLE_SORT_RANK.get(role_by_id[did], 9), did))

    return ordered
