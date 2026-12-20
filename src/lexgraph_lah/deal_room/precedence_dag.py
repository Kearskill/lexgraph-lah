"""Deal-Room Document Precedence, Amendment & Flow-Down Directed Graph (`PrecedenceDAG`)."""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass, field

from lexgraph_lah.core import rules as _rl
from lexgraph_lah.deal_room.models import AnalyzedDealDoc
from lexgraph_lah.schemas import domain as _d

PRECEDENCE_TRIGGER_RE = re.compile(
    r"\b(?:order\s+of\s+precedence|keutamaan\s+dokumen|in\s+the\s+event\s+of\s+(?:any\s+)?conflict|prevails?\s+over|shall\s+prevail\s+over|mengatasi\s+peruntukan)\b",
    re.IGNORECASE,
)
AMENDMENT_TRIGGER_RE = re.compile(
    r"\b(?:amends?\s+and\s+supersedes?|hereby\s+amends?|supersedes?\s+(?:clause|section|the\s+terms)|varies\s+and\s+overrides?|meminda\s+dan\s+menggantikan|mengatasi\s+klausa)\b",
    re.IGNORECASE,
)
_ROLE_ORDER: tuple[_d.DealRoomDocRole, ...] = (
    "AMENDMENT_SIDE_LETTER",
    "MSA",
    "DPA",
    "SLA_SCHEDULE",
    "SOW_PRICING",
    "CORPORATE_GUARANTEE",
    "SUBPROCESSOR_FLOWDOWN",
    "UNKNOWN",
)
_ROLE_SORT_RANK: dict[_d.DealRoomDocRole, int] = {
    r: i for i, r in enumerate(_ROLE_ORDER, start=1)
}
_ROLE_MENTION_PATTERNS: tuple[tuple[_d.DealRoomDocRole, re.Pattern[str]], ...] = tuple(
    (r, p)  # type: ignore[misc]
    for r, p in _rl.compile_regex_dsl(r"""
MSA|\b(?:master\s+services?\s+agreement|this\s+msa|\bmsa\b)
DPA|\b(?:data\s+processing\s+(?:agreement|addendum)|this\s+dpa|\bdpa\b|perjanjian\s+pemprosesan\s+data)\b
SLA_SCHEDULE|\b(?:sla\s+schedule|service\s+level\s+(?:schedule|agreement)|jadual\s+sla|\bsla\b)\b
SUBPROCESSOR_FLOWDOWN|\b(?:sub-?processor|flow-?down|vendor\s+schedule)\b
SOW_PRICING|\b(?:statement\s+of\s+work|pricing\s+schedule|\bsow\b|jadual\s+pembayaran)\b
CORPORATE_GUARANTEE|\b(?:corporate\s+guarantee|parent\s+guarantee|jaminan\s+korporat)\b
AMENDMENT_SIDE_LETTER|\b(?:side\s+letter|amendment|surat\s+sampingan)\b
""")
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
    edges: list[_d.DealRoomPrecedenceEdge]
    precedence_order: list[str]
    effective_terms: dict[str, EffectiveDocTerms]
    explicit_precedence_sources: dict[str, list[str]]

    def mark_edge_conflict(
        self, src: str, dst: str, *, relation: _d.DealRoomEdgeRelation | None = None
    ) -> None:
        for i, e in enumerate(self.edges):
            if (
                e.source_doc_id == src
                and e.target_doc_id == dst
                and (relation is None or e.relation == relation)
            ):
                self.edges[i] = e.model_copy(update={"is_conflict": True})

    def ensure_edge(self, edge: _d.DealRoomPrecedenceEdge) -> None:
        for i, e in enumerate(self.edges):
            if (e.source_doc_id, e.target_doc_id, e.relation) == (
                edge.source_doc_id,
                edge.target_doc_id,
                edge.relation,
            ):
                if edge.is_conflict and not e.is_conflict:
                    self.edges[i] = e.model_copy(update={"is_conflict": True})
                return
        self.edges.append(edge)

    def find_witness_chain(
        self,
        src: str,
        dst: str,
        *,
        source_clause_ref: str = "SEC-1.0",
        target_clause_ref: str = "SEC-1.0",
    ) -> list[_d.ConflictWitnessStep]:
        """Reconstructs shortest directed (or bridge fallback) witness path between two docs."""
        if src not in self.docs_by_id or dst not in self.docs_by_id:
            return []
        if src == dst:
            d = self.docs_by_id[src]
            cid, sid, exc = _pick_clause_excerpt(d, source_clause_ref)
            return [
                _d.ConflictWitnessStep(
                    step_index=1,
                    doc_id=d.doc_id,
                    doc_role=d.role,
                    clause_id=cid,
                    span_id=sid,
                    excerpt=exc,
                    relation_to_next=None,
                )
            ]
        adj: dict[str, list[tuple[str, str]]] = {}
        und: dict[str, list[tuple[str, str]]] = {}
        for e in self.edges:
            adj.setdefault(e.source_doc_id, []).append((e.target_doc_id, e.relation))
            und.setdefault(e.source_doc_id, []).append((e.target_doc_id, e.relation))
            und.setdefault(e.target_doc_id, []).append((e.source_doc_id, e.relation))
        path = (
            _bfs_path(adj, src, dst)
            or _bfs_path(und, src, dst)
            or [(src, "CONFLICTS_WITH"), (dst, None)]
        )
        last = len(path) - 1
        out: list[_d.ConflictWitnessStep] = []
        for idx, (did, rel) in enumerate(path):
            d = self.docs_by_id[did]
            cid, sid, exc = _pick_clause_excerpt(
                d,
                source_clause_ref
                if idx == 0
                else (target_clause_ref if idx == last else ""),
            )
            out.append(
                _d.ConflictWitnessStep(
                    step_index=idx + 1,
                    doc_id=d.doc_id,
                    doc_role=d.role,
                    clause_id=cid,
                    span_id=sid,
                    excerpt=exc,
                    relation_to_next=rel if idx < last else None,
                )
            )
        return out


def _bfs_path(
    graph: dict[str, list[tuple[str, str]]], start: str, goal: str
) -> list[tuple[str, str | None]] | None:
    q: deque[list[tuple[str, str | None]]] = deque([[(start, None)]])
    seen = {start}
    while q:
        cur = q.popleft()
        if cur[-1][0] == goal:
            return [
                (nid, cur[i + 1][1] if i + 1 < len(cur) else None)
                for i, (nid, _) in enumerate(cur)
            ]
        for nxt, rel in graph.get(cur[-1][0], []):
            if nxt not in seen:
                seen.add(nxt)
                q.append([*cur, (nxt, rel)])
    return None


def _pick_clause_excerpt(
    doc: AnalyzedDealDoc, hint: str
) -> tuple[str, str | None, str]:
    clauses = doc.ast_graph.clauses
    if not clauses:
        return hint or doc.role, None, doc.scrubbed_text[:180]
    hl = (hint or "").lower()
    ch = next(
        (
            c
            for c in clauses
            if hl
            and (
                hl in c.clause_id.lower()
                or hl in c.heading.lower()
                or hl in c.text.lower()
            )
        ),
        clauses[0],
    )
    return (
        ch.clause_id,
        ch.source_span.span_id if ch.source_span else None,
        ch.text[:200],
    )


def _find_mentioned_docs(
    text: str, docs: list[AnalyzedDealDoc], *, exclude_doc_id: str
) -> list[AnalyzedDealDoc]:
    matches: list[tuple[int, AnalyzedDealDoc]] = []
    seen: set[str] = set()
    low = text.lower()
    for d in docs:
        if d.doc_id != exclude_doc_id and (pos := low.find(d.doc_id.lower())) != -1:
            matches.append((pos, d))
            seen.add(d.doc_id)
    for role, pat in _ROLE_MENTION_PATTERNS:
        if m := pat.search(text):
            for d in docs:
                if (
                    d.doc_id != exclude_doc_id
                    and d.role == role
                    and d.doc_id not in seen
                ):
                    matches.append((m.start(), d))
                    seen.add(d.doc_id)
    matches.sort(key=lambda x: x[0])
    return [d for _, d in matches]


def is_statutory_remediation_addendum(doc: AnalyzedDealDoc) -> bool:
    """True when an amendment side letter is a curative statutory omnibus variation."""
    if doc.role != "AMENDMENT_SIDE_LETTER" or doc.foreign_seats:
        return False
    low = doc.scrubbed_text.lower()
    return (
        "omnibus statutory variation" in low
        and ("amends and supersedes" in low or "meminda dan menggantikan" in low)
    ) or (
        "amends and supersedes" in low
        and "deleted in their entirety" in low
        and ("federal laws of malaysia" in low or "laws of malaysia" in low)
    )


def build_precedence_dag(analyzed_docs: list[AnalyzedDealDoc]) -> PrecedenceDAG:
    """Constructs a directed Precedence & Amendment DAG over `analyzed_docs`."""
    docs_by_id = {d.doc_id: d for d in analyzed_docs}
    edges: list[_d.DealRoomPrecedenceEdge] = []
    seen_e: set[tuple[str, str, _d.DealRoomEdgeRelation]] = set()
    explicit_src: dict[str, list[str]] = {}

    def _add(
        src: AnalyzedDealDoc,
        dst: AnalyzedDealDoc,
        rel: _d.DealRoomEdgeRelation,
        summary: str,
        ref: str = "",
    ) -> None:
        key = (src.doc_id, dst.doc_id, rel)
        if src.doc_id != dst.doc_id and key not in seen_e:
            seen_e.add(key)
            edges.append(
                _d.DealRoomPrecedenceEdge(
                    source_doc_id=src.doc_id,
                    source_role=src.role,
                    target_doc_id=dst.doc_id,
                    target_role=dst.role,
                    relation=rel,
                    is_conflict=False,
                    summary=summary,
                    source_clause_ref=ref,
                )
            )

    eff = {
        d.doc_id: EffectiveDocTerms(
            d.doc_id,
            d.notice_hours,
            d.liability_cap_myr,
            list(d.foreign_seats),
            list(d.territorial_hints),
        )
        for d in analyzed_docs
    }
    by_r = {r: [d for d in analyzed_docs if d.role == r] for r in _ROLE_SORT_RANK}
    msas, dpas, slas, sows, subprocs, amds, guars = (
        by_r[k]
        for k in (
            "MSA",
            "DPA",
            "SLA_SCHEDULE",
            "SOW_PRICING",
            "SUBPROCESSOR_FLOWDOWN",
            "AMENDMENT_SIDE_LETTER",
            "CORPORATE_GUARANTEE",
        )
    )

    for doc in analyzed_docs:
        if doc.role != "AMENDMENT_SIDE_LETTER" and not AMENDMENT_TRIGGER_RE.search(
            doc.scrubbed_text
        ):
            continue
        cur = is_statutory_remediation_addendum(doc)
        tgts = (
            [d for d in analyzed_docs if d.doc_id != doc.doc_id]
            if cur
            else (
                _find_mentioned_docs(
                    doc.scrubbed_text, analyzed_docs, exclude_doc_id=doc.doc_id
                )
                or (
                    msas or [d for d in analyzed_docs if d.doc_id != doc.doc_id][:1]
                    if doc.role == "AMENDMENT_SIDE_LETTER"
                    else []
                )
            )
        )
        cref = next(
            (
                c.clause_id
                for c in doc.ast_graph.clauses
                if AMENDMENT_TRIGGER_RE.search(c.text)
            ),
            "Amendment / Variation",
        )
        dlow = doc.scrubbed_text.lower()
        for tgt in tgts:
            _add(
                doc,
                tgt,
                "AMENDS_SUPERSEDES",
                f"{doc.doc_id} amends and supersedes terms in {tgt.doc_id}",
                cref,
            )
            ed = eff[tgt.doc_id]
            ed.amended_by_doc_ids.append(doc.doc_id)
            if doc.notice_hours is not None:
                ed.notice_hours = doc.notice_hours
            if doc.liability_cap_myr is not None:
                ed.liability_cap_myr = doc.liability_cap_myr
            elif cur and any(
                k in dlow
                for k in (
                    "no commercial cap shall limit statutory",
                    "no commercial cap shall restrict statutory",
                    "deleted and superseded",
                )
            ):
                ed.liability_cap_myr = None
            if doc.foreign_seats:
                ed.foreign_seats.extend(
                    f for f in doc.foreign_seats if f not in ed.foreign_seats
                )
            elif cur:
                ed.foreign_seats.clear()
            if PRECEDENCE_TRIGGER_RE.search(doc.scrubbed_text):
                explicit_src.setdefault(doc.doc_id, []).append(tgt.doc_id)

    for doc in analyzed_docs:
        for cl in doc.ast_graph.clauses:
            if not PRECEDENCE_TRIGGER_RE.search(cl.text):
                continue
            tgts = _find_mentioned_docs(
                cl.text, analyzed_docs, exclude_doc_id=doc.doc_id
            ) or (dpas + slas + sows if doc.role == "MSA" else [])
            is_ovr = doc.role == "AMENDMENT_SIDE_LETTER" or bool(
                AMENDMENT_TRIGGER_RE.search(cl.text)
            )
            for tgt in tgts:
                _add(
                    doc,
                    tgt,
                    "TAKES_PRECEDENCE_OVER",
                    f"{doc.doc_id} {'overrides' if is_ovr else 'claims commercial priority over'} {tgt.doc_id}"
                    + (" via explicit precedence clause" if is_ovr else ""),
                    cl.clause_id,
                )
                explicit_src.setdefault(doc.doc_id, []).append(tgt.doc_id)

    pmsa = msas[0] if msas else (analyzed_docs[0] if analyzed_docs else None)
    if pmsa is not None:
        for a in amds:
            if not any(
                e.source_doc_id == a.doc_id and e.target_doc_id == pmsa.doc_id
                for e in edges
            ):
                _add(
                    a,
                    pmsa,
                    "AMENDS_SUPERSEDES",
                    f"{a.doc_id} varies {pmsa.doc_id}",
                    "Amendment",
                )
        for d in dpas:
            _add(
                pmsa,
                d,
                "TAKES_PRECEDENCE_OVER",
                f"{pmsa.doc_id} linked with {d.doc_id}",
                "MSA <-> DPA",
            )
        for s in slas:
            p = dpas[0] if dpas else pmsa
            _add(
                p,
                s,
                "TAKES_PRECEDENCE_OVER",
                f"{p.doc_id} governs {s.doc_id}",
                "Service Schedule",
            )
        for s in sows:
            _add(
                s,
                pmsa,
                "SCHEDULES_CONSIDERATION_FOR",
                f"{s.doc_id} schedules consideration and fiscal terms for {pmsa.doc_id}",
                "Pricing Schedule",
            )
        for g in guars:
            _add(
                g,
                pmsa,
                "GUARANTEES",
                f"{g.doc_id} guarantees obligations under {pmsa.doc_id}",
                "Guarantee",
            )
    if analyzed_docs:
        up = (
            slas[0]
            if slas
            else (dpas[0] if dpas else (msas[0] if msas else analyzed_docs[0]))
        )
        for sub in subprocs:
            _add(
                up,
                sub,
                "FLOWS_DOWN_TO",
                f"{up.doc_id} incident, transfer & audit duties flow down to {sub.doc_id}",
                up.role,
            )

    return PrecedenceDAG(
        docs_by_id,
        edges,
        _compute_topological_order(analyzed_docs, edges),
        eff,
        explicit_src,
    )


def _compute_topological_order(
    docs: list[AnalyzedDealDoc], edges: list[_d.DealRoomPrecedenceEdge]
) -> list[str]:
    dids = [d.doc_id for d in docs]
    rbid = {d.doc_id: d.role for d in docs}
    in_deg = dict.fromkeys(dids, 0)
    adj: dict[str, list[str]] = {i: [] for i in dids}
    for e in edges:
        if (
            e.relation
            in {"AMENDS_SUPERSEDES", "TAKES_PRECEDENCE_OVER", "FLOWS_DOWN_TO"}
            and e.source_doc_id in adj
            and e.target_doc_id in in_deg
        ):
            adj[e.source_doc_id].append(e.target_doc_id)
            in_deg[e.target_doc_id] += 1

    def _sk(i: str) -> tuple[int, str]:
        return (_ROLE_SORT_RANK.get(rbid[i], 9), i)

    ready = sorted([i for i, d in in_deg.items() if d == 0], key=_sk)
    out: list[str] = []
    rem = set(dids)
    while rem:
        nxt = ready.pop(0) if ready else min(rem, key=_sk)
        if nxt not in rem:
            continue
        rem.remove(nxt)
        out.append(nxt)
        for ch in adj.get(nxt, []):
            if ch in rem:
                in_deg[ch] = max(0, in_deg[ch] - 1)
                if in_deg[ch] == 0 and ch not in ready:
                    ready.append(ch)
        ready.sort(key=_sk)
    return out
