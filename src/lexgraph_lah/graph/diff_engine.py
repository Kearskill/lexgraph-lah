from __future__ import annotations

import difflib
import re
import threading
from collections.abc import Iterable
from datetime import date
from typing import TYPE_CHECKING, Any, Literal, NamedTuple

from lexgraph_lah.core import rules as _rl
from lexgraph_lah.middleware.pii_scrubber import scrub_malaysian_pii
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary
from lexgraph_lah.telemetry.tracer import measure_latency_ms

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_ABBR = (
    ("P.U.", "P__U__"),
    ("p.u.", "p__u__"),
    ("Cap.", "Cap__"),
    ("Art.", "Art__"),
    ("Reg.", "Reg__"),
    ("Sek.", "Sek__"),
    ("Sec.", "Sec__"),
    ("ss.", "ss__"),
    ("s.", "s__"),
    ("No.", "No__"),
)


def _split_clauses(text: str) -> list[str]:
    m = text.strip()
    if not m:
        return []
    for raw, tok in _ABBR:
        m = m.replace(raw, tok)
    out = []
    for p in re.split(r"(?<=[.;?!])\s+|\n+", m):
        if s := p.strip():
            for raw, tok in _ABBR:
                s = s.replace(tok, raw)
            out.append(s)
    return out


_WIN_CACHE_LOCK = threading.RLock()
_WIN_CTX_CACHE: dict[tuple[Any, ...], dict[str, Any]] = {}


def _resolve_seed(store: TemporalGraphStore, pid: str) -> _d.StatutoryNode:
    nodes = store._nodes if hasattr(store, "_nodes") else store.nodes
    if pid in nodes:
        return nodes[pid]
    low = pid.strip().lower()
    if (n := next((v for k, v in nodes.items() if k.lower() == low), None)) is not None:
        return n
    raise KeyError(f"Statutory provision '{pid}' not found in TemporalGraphStore.")


def _same_versions(
    store: TemporalGraphStore, seed: _d.StatutoryNode
) -> list[_d.StatutoryNode]:
    etypes = {
        _d.TemporalEdgeType.AMENDED_BY,
        _d.TemporalEdgeType.SUPERSEDED_BY,
        _d.TemporalEdgeType.AMENDS,
    }
    has_idx = hasattr(store, "_ensure_edge_indexes") and hasattr(store, "_nodes")
    if has_idx:
        store._ensure_edge_indexes()
        nodes = store._nodes
        es = store._edges_by_source
        et = store._edges_by_target
        seen, q = {seed.node_id}, [seed.node_id]
        while q:
            cur = q.pop(0)
            for e in es.get(cur, ()):
                if (
                    e.edge_type in etypes
                    and e.target_id in nodes
                    and e.target_id not in seen
                ):
                    seen.add(e.target_id)
                    q.append(e.target_id)
            for e in et.get(cur, ()):
                if (
                    e.edge_type in etypes
                    and e.source_id in nodes
                    and e.source_id not in seen
                ):
                    seen.add(e.source_id)
                    q.append(e.source_id)
    else:
        seen, q, nodes, edges = {seed.node_id}, [seed.node_id], store.nodes, store.edges
        while q:
            cur = q.pop(0)
            for e in edges:
                if e.edge_type not in etypes:
                    continue
                nxt = (
                    e.target_id
                    if e.source_id == cur
                    else (e.source_id if e.target_id == cur else "")
                )
                if nxt and nxt in nodes and nxt not in seen:
                    seen.add(nxt)
                    q.append(nxt)
    seen.update(
        k
        for k, c in nodes.items()
        if (c.act_number, c.section_code, c.normalized_language, c.hierarchy_level)
        == (
            seed.act_number,
            seed.section_code,
            seed.normalized_language,
            seed.hierarchy_level,
        )
    )
    return sorted(
        (nodes[k] for k in seen),
        key=lambda n: (n.version, n.effective_from or n.valid_from, n.node_id),
    )


def _active_on(
    store: TemporalGraphStore, vers: list[_d.StatutoryNode], dt: date
) -> _d.StatutoryNode | None:
    act = [n for n in vers if store._is_node_valid_on(n, dt)]
    return (
        max(act, key=lambda n: (n.version, n.effective_from or n.valid_from))
        if act
        else None
    )


def _related_gazettes(
    store: TemporalGraphStore,
    vers: list[_d.StatutoryNode],
    trs: list[_d.StatutoryTransitionStep],
    fd: date,
    td: date,
) -> list[str]:
    out, seen = [], set[str]()

    def _add(r: str | None) -> None:
        if r and (s := r.strip()) and s not in seen:
            seen.add(s)
            out.append(s)

    vids, acts, regs = (
        {n.node_id for n in vers},
        {n.act_number for n in vers},
        {n.regime_code for n in vers if n.regime_code},
    )
    for n in vers:
        if fd < (n.effective_from or n.valid_from) <= td or n.is_active_on(td):
            _add(n.gazette_ref or n.amendment_act_ref)
    for t in trs:
        _add(t.gazette_ref)
    for e in store.edges:
        if (
            e.source_id in vids
            and e.edge_type == _d.TemporalEdgeType.CITES
            and e.effective_date <= td
        ):
            if tgt := store.nodes.get(e.target_id):
                _add(tgt.gazette_ref or tgt.act_number)
            _add(e.gazette_ref)
    for c in store.nodes.values():
        if (
            fd < (c.effective_from or c.valid_from) <= td
            and (
                c.act_number.startswith("P.U.")
                or (c.gazette_ref or "").startswith("P.U.")
            )
            and (c.regime_code in regs or c.act_number in acts)
        ):
            _add(c.gazette_ref or c.act_number)
    return out


def diff_statute_lineage(
    provision_id: str,
    from_date: date,
    to_date: date,
    store: TemporalGraphStore | None = None,
) -> _d.StatutoryVersionDiff:
    """Zero-token bi-temporal statutory diff comparing `provision_id` across `(from_date, to_date]`."""
    if from_date > to_date:
        raise ValueError(
            f"from_date ({from_date.isoformat()}) must be on or before to_date ({to_date.isoformat()})."
        )
    if store is None:
        from lexgraph_lah.graph.temporal_store import get_default_temporal_store

        store = get_default_temporal_store()
    with measure_latency_ms() as el:
        seed = _resolve_seed(store, provision_id)
        vers = _same_versions(store, seed)
        vids = {n.node_id for n in vers}
        fn, tn = _active_on(store, vers, from_date), _active_on(store, vers, to_date)
        t_types = {
            _d.TemporalEdgeType.AMENDED_BY,
            _d.TemporalEdgeType.SUPERSEDED_BY,
            _d.TemporalEdgeType.REPEALED_BY,
        }
        trs, seen_tr = [], set[tuple[str, str, str, date]]()
        if hasattr(store, "_edges_by_source") and hasattr(
            store, "_ensure_edge_indexes"
        ):
            store._ensure_edge_indexes()
            src_edges = (e for vid in vids for e in store._edges_by_source.get(vid, ()))
        else:
            src_edges = (e for e in store.edges if e.source_id in vids)
        for e in src_edges:
            k = (e.source_id, e.target_id, e.edge_type.value, e.effective_date)
            if (
                e.edge_type in t_types
                and from_date < e.effective_date <= to_date
                and k not in seen_tr
            ):
                seen_tr.add(k)
                trs.append(
                    _d.StatutoryTransitionStep(
                        source_node_id=e.source_id,
                        target_node_id=e.target_id,
                        edge_type=e.edge_type,
                        effective_date=e.effective_date,
                        gazette_ref=e.gazette_ref,
                    )
                )
        trs.sort(key=lambda t: (t.effective_date, t.edge_type.value, t.source_node_id))
        tdates = sorted(
            {t.effective_date for t in trs}
            | {
                v.effective_from or v.valid_from
                for v in vers
                if from_date < (v.effective_from or v.valid_from) <= to_date
            }
        )
        has_rep = any(
            t.edge_type == _d.TemporalEdgeType.REPEALED_BY for t in trs
        ) or any(
            store._is_repealed_on_or_before(n.node_id, to_date)
            and not store._is_repealed_on_or_before(n.node_id, from_date)
            for n in vers
        )
        st: Literal[
            "UNCHANGED", "AMENDED", "NEWLY_ENACTED", "REPEALED", "NOT_IN_FORCE"
        ] = (
            ("REPEALED" if has_rep else "NOT_IN_FORCE")
            if fn is None and tn is None
            else (
                "NEWLY_ENACTED"
                if fn is None
                else (
                    "REPEALED"
                    if tn is None
                    else (
                        "UNCHANGED"
                        if fn.node_id == tn.node_id and fn.text == tn.text
                        else "AMENDED"
                    )
                )
            )
        )
        ftxt, ttxt = (fn.text if fn else ""), (tn.text if tn else "")
        fsp, tsp = (
            (list(fn.source_spans) if fn else []),
            (list(tn.source_spans) if tn else []),
        )
        fsid, tsid = (
            (fsp[0].span_id if fsp else None),
            (tsp[0].span_id if tsp else None),
        )
        fc_l, tc_l = _split_clauses(ftxt), _split_clauses(ttxt)
        added: list[str] = []
        removed: list[str] = []
        mod: list[_d.ClauseDiffSegment] = []
        red: list[_d.ClauseDiffSegment] = []

        def _seg(
            ct: Literal["UNCHANGED", "ADDED", "REMOVED", "MODIFIED"],
            f: str = "",
            t: str = "",
        ) -> _d.ClauseDiffSegment:
            return _d.ClauseDiffSegment(
                change_type=ct,
                from_text=f,
                to_text=t,
                from_span_id=fsid if f or ct != "ADDED" else None,
                to_span_id=tsid if t or ct != "REMOVED" else None,
            )

        if ftxt == ttxt:
            red.extend(_seg("UNCHANGED", c, c) for c in fc_l)
        else:
            for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(
                None, fc_l, tc_l
            ).get_opcodes():
                if tag == "equal":
                    red.extend(
                        _seg("UNCHANGED", fc_l[i1 + i], tc_l[j1 + i])
                        for i in range(i2 - i1)
                    )
                elif tag == "delete":
                    removed.extend(fc_l[i1:i2])
                    red.extend(_seg("REMOVED", f=x) for x in fc_l[i1:i2])
                elif tag == "insert":
                    added.extend(tc_l[j1:j2])
                    red.extend(_seg("ADDED", t=x) for x in tc_l[j1:j2])
                else:
                    ds, ins = fc_l[i1:i2], tc_l[j1:j2]
                    cl = min(len(ds), len(ins))
                    for i in range(cl):
                        if (
                            difflib.SequenceMatcher(
                                None, ds[i].lower(), ins[i].lower()
                            ).ratio()
                            >= 0.40
                        ):
                            sg = _seg("MODIFIED", ds[i], ins[i])
                            mod.append(sg)
                            red.append(sg)
                        else:
                            removed.append(ds[i])
                            added.append(ins[i])
                            red.extend(
                                [_seg("REMOVED", f=ds[i]), _seg("ADDED", t=ins[i])]
                            )
                    removed.extend(ds[cl:])
                    red.extend(_seg("REMOVED", f=x) for x in ds[cl:])
                    added.extend(ins[cl:])
                    red.extend(_seg("ADDED", t=x) for x in ins[cl:])
        gaz = _related_gazettes(store, vers, trs, from_date, to_date)
    return _d.StatutoryVersionDiff(
        provision_id=seed.node_id,
        act_name=seed.act_name,
        act_number=seed.act_number,
        section_code=seed.section_code,
        language=seed.normalized_language,
        from_date=from_date,
        to_date=to_date,
        change_status=st,
        from_node_id=fn.node_id if fn else None,
        to_node_id=tn.node_id if tn else None,
        from_status=_d.StatutoryStatus.REPEALED
        if fn is None and has_rep
        else (fn.status if fn else None),
        to_status=_d.StatutoryStatus.REPEALED
        if tn is None and has_rep
        else (tn.status if tn else None),
        from_text=ftxt,
        to_text=ttxt,
        from_source_spans=fsp,
        to_source_spans=tsp,
        transition_dates=tdates,
        transitions=trs,
        added_clauses=added,
        removed_clauses=removed,
        modified_clauses=mod,
        unified_redline=red,
        related_gazettes=gaz,
        telemetry=compute_telemetry_summary(
            0, 0, el[0], 0, True, trace_id=f"diff-{seed.node_id.lower()}"
        ),
        disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
    )


def compute_statutory_window_context(
    *,
    from_date: date,
    to_date: date,
    regimes: list[str] | None = None,
    act_filter: str | None = None,
    territorial_scope: _d.TerritorialScope = _d.TerritorialScope.ALL_MALAYSIA,
    store: TemporalGraphStore | None = None,
) -> dict[str, Any]:
    """Precomputes bi-temporal envelopes and intervening diffs across `(from_date, to_date]`."""
    if store is None:
        from lexgraph_lah.graph.temporal_store import get_default_temporal_store

        store = get_default_temporal_store()
    from lexgraph_lah.graph.deontic_solver import (
        DeonticEnvelopeResolver,
        _clone_envelope,
        normalize_regimes,
    )

    regs = normalize_regimes(regimes) if regimes else ["ACT_709"]
    rn = getattr(store, "_nodes", None)
    re_l = getattr(store, "_edges", None)
    wkey: tuple[Any, ...] | None = (
        (
            id(store),
            getattr(store, "_mutation_version", 0),
            len(rn),
            len(re_l),
            from_date,
            to_date,
            tuple(regs),
            act_filter,
            territorial_scope,
        )
        if rn is not None and re_l is not None
        else None
    )
    if wkey is not None:
        with _WIN_CACHE_LOCK:
            if (hit := _WIN_CTX_CACHE.get(wkey)) is not None:
                return {
                    "env_from": _clone_envelope(hit["env_from"]),
                    "env_to": _clone_envelope(hit["env_to"]),
                    "intervening_diffs": list(hit["intervening_diffs"]),
                    "newly_commenced_gazettes": list(hit["newly_commenced_gazettes"]),
                    "active_nodes_from": list(hit["active_nodes_from"]),
                    "active_nodes_to": list(hit["active_nodes_to"]),
                    "bilingual_cache": {},
                }
    res = DeonticEnvelopeResolver(store)
    ef, et = (
        res.resolve(
            regimes=regs, as_of_date=from_date, territorial_scope=territorial_scope
        ),
        res.resolve(
            regimes=regs, as_of_date=to_date, territorial_scope=territorial_scope
        ),
    )
    diffs, seen_k, gazs, seen_g = [], set[tuple[str, str]](), [], set[str]()
    node_vals = (rn if rn is not None else store.nodes).values()
    for n in sorted(
        node_vals,
        key=lambda x: (
            x.normalized_language != "en",
            x.act_number,
            x.section_code,
            x.node_id,
        ),
    ):
        if (
            n.normalized_language != "en"
            or (act_filter and n.act_name != act_filter)
            or (regimes and n.regime_code not in regs)
            or (k := (n.act_number, n.section_code)) in seen_k
        ):
            continue
        seen_k.add(k)
        vd = diff_statute_lineage(n.node_id, from_date, to_date, store)
        if vd.change_status in {"AMENDED", "NEWLY_ENACTED", "REPEALED"}:
            diffs.append(vd)
            for g in vd.related_gazettes:
                if g not in seen_g:
                    seen_g.add(g)
                    gazs.append(g)
    out: dict[str, Any] = {
        "env_from": ef,
        "env_to": et,
        "intervening_diffs": diffs,
        "newly_commenced_gazettes": gazs,
        "active_nodes_from": store.query_point_in_time(
            from_date,
            include_citations=True,
            include_translations=True,
            territorial_scope=territorial_scope,
        ),
        "active_nodes_to": store.query_point_in_time(
            to_date,
            include_citations=True,
            include_translations=True,
            territorial_scope=territorial_scope,
        ),
        "bilingual_cache": {},
    }
    if wkey is not None:
        with _WIN_CACHE_LOCK:
            if len(_WIN_CTX_CACHE) >= 128:
                _WIN_CTX_CACHE.pop(next(iter(_WIN_CTX_CACHE)))
            _WIN_CTX_CACHE[wkey] = out
    return {
        **out,
        "env_from": _clone_envelope(ef),
        "env_to": _clone_envelope(et),
        "intervening_diffs": list(diffs),
        "newly_commenced_gazettes": list(gazs),
        "active_nodes_from": list(out["active_nodes_from"]),
        "active_nodes_to": list(out["active_nodes_to"]),
        "bilingual_cache": {},
    }


class _Problem(NamedTuple):
    """Something a contract breaches on one date."""

    rule_id: str
    section: str
    severity: _d.RiskSeverity
    quote: str
    node_ids: list[str]
    why: str
    plain: str


def _problems(
    req: _d.ContractDeltaAuditRequest,
    text: str,
    laws: list[str],
    day: date,
    store: TemporalGraphStore,
    active_nodes: list[_d.StatutoryNode] | None,
) -> dict[tuple[str, str], _Problem]:
    """What a contract breaches on a day, by rule and clause."""
    from lexgraph_lah.compliance.clause_scan import DATA_CODES, scan_clauses
    from lexgraph_lah.compliance.pdpa_scanner import scan_pdpa_compliance

    found: dict[tuple[str, str], _Problem] = {}
    if "ACT_709" in laws:
        scan = scan_pdpa_compliance(
            _d.PDPAComplianceScanRequest(
                document_id=req.document_id,
                raw_text=text,
                as_of_date=day,
                territorial_scope=req.territorial_scope,
                persona=req.persona,
            ),
            store=store,
            record_telemetry=False,
            precomputed_active_nodes=active_nodes,
        )
        owners = {
            s.span_id: n.node_id for n in store.nodes.values() for s in n.source_spans
        }
        for gap in scan.gaps:
            if gap.status != "COMPLIANT":
                found[gap.rule_id, gap.exact_quote] = _Problem(
                    gap.rule_id,
                    gap.section_ref,
                    gap.severity,
                    gap.exact_quote,
                    list(dict.fromkeys(owners[i] for i in gap.source_span_ids)),
                    gap.gap_description,
                    gap.rakyat_guidance.plain_summary_en,
                )
    for f in scan_clauses(
        text, regimes=laws, as_of=day, scope=req.territorial_scope, store=store
    ):
        law = store.nodes[f.node_ids[0]]
        # The scan above words the data-protection problems for both readers.
        if f.pending or (law.regime_code == "ACT_709" and f.code in DATA_CODES):
            continue
        clause = text[slice(*f.clause)]
        found[f.code, clause] = _Problem(
            f"DELTA-{f.code}",
            law.citation,
            f.severity,
            clause,
            f.node_ids,
            f.message,
            f.plain,
        )
    return found


def _change(
    now: _Problem,
    before: _Problem | None,
    window: tuple[date, date],
    store: TemporalGraphStore,
) -> _d.ContractDeltaFinding | None:
    """How a problem came about between two dates, or None when it is not new."""
    since, until = (d.isoformat() for d in window)
    if before and _rl.SEVERITY_RANK[now.severity] <= _rl.SEVERITY_RANK[before.severity]:
        return None
    nodes = [store.nodes[i] for i in now.node_ids if i in store.nodes]
    kind: Literal["NEW_STATUTORY_MANDATE", "NEWLY_NON_COMPLIANT", "SEVERITY_ESCALATED"]
    if before:
        kind, was = "SEVERITY_ESCALATED", "NON_COMPLIANT"
        note = f"The risk rose from {before.severity.value} to {now.severity.value} between {since} and {until}."
    elif nodes and not nodes[0].is_active_on(window[0]):
        kind, was = "NEW_STATUTORY_MANDATE", "NOT_IN_FORCE"
        note = f"The rule started between {since} and {until}."
    else:
        kind, was = "NEWLY_NON_COMPLIANT", "COMPLIANT"
        note = f"The clause met the law on {since} and no longer does on {until}."
    return _d.ContractDeltaFinding(
        rule_id=now.rule_id,
        section_ref=now.section,
        impact_type=kind,
        from_status=was,
        to_status="NON_COMPLIANT",
        from_severity=before.severity if before else None,
        to_severity=now.severity,
        exact_quote=now.quote,
        triggering_statute_ids=now.node_ids,
        triggering_gazettes=list(
            dict.fromkeys(n.gazette_ref for n in nodes if n.gazette_ref)
        ),
        source_spans=[s for n in nodes for s in n.source_spans],
        explanation_practitioner=f"{now.why} {note}",
        explanation_rakyat=f"{now.plain} {note}",
    )


def _risk(problems: Iterable[_Problem]) -> _d.RiskSeverity:
    return max(
        (p.severity for p in problems),
        key=_rl.SEVERITY_RANK.__getitem__,
        default=_d.RiskSeverity.LOW,
    )


def evaluate_contract_delta_impact(
    req: _d.ContractDeltaAuditRequest,
    store: TemporalGraphStore | None = None,
    *,
    precomputed_window: dict[str, Any] | None = None,
) -> _d.ContractDeltaAuditResponse:
    """Checks a contract on two dates and reports what the laws in between changed.

    Without `req.regimes`, against every law that fits what the contract talks about.
    """
    if req.from_date > req.to_date:
        raise ValueError(
            f"from_date ({req.from_date.isoformat()}) must be on or before to_date ({req.to_date.isoformat()})."
        )
    if store is None:
        from lexgraph_lah.graph.temporal_store import get_default_temporal_store

        store = get_default_temporal_store()
    from lexgraph_lah.compliance.sectors import laws_to_check

    with measure_latency_ms() as el:
        pii = scrub_malaysian_pii(req.raw_text)
        text = pii.masked_text
        laws = laws_to_check(text, req.regimes)
        win = precomputed_window or compute_statutory_window_context(
            from_date=req.from_date,
            to_date=req.to_date,
            regimes=req.regimes,
            act_filter=req.act_filter,
            territorial_scope=req.territorial_scope,
            store=store,
        )
        before, after = (
            _problems(req, text, laws, day, store, win.get(f"active_nodes_{end}"))
            for end, day in (("from", req.from_date), ("to", req.to_date))
        )
        window = (req.from_date, req.to_date)
        findings = [
            change
            for key, problem in after.items()
            if (change := _change(problem, before.get(key), window, store))
        ]
        was, now = _risk(before.values()), _risk(after.values())
        diffs, gazettes = win["intervening_diffs"], win["newly_commenced_gazettes"]
        since, until = req.from_date.isoformat(), req.to_date.isoformat()
        if findings:
            practitioner = (
                f"CHANGED ({since} -> {until}): {len(findings)} problem(s) that the contract did not have"
                f" on {since}. Risk {was.value} -> {now.value}. Laws changed in between: {len(diffs)}"
                f" ({', '.join(gazettes) or 'no gazette recorded'})."
            )
            rakyat = (
                f"Update needed: laws that changed between {since} and {until} cause"
                f" {len(findings)} new problem(s) in this contract. The risk is now {now.value}."
            )
        else:
            practitioner = (
                f"NO CHANGE ({since} -> {until}): risk remains {now.value} across"
                f" {len(diffs)} change(s) in the law."
            )
            rakyat = f"No law that changed between {since} and {until} causes a new problem in this contract."
    return _d.ContractDeltaAuditResponse(
        document_id=req.document_id,
        from_date=req.from_date,
        to_date=req.to_date,
        territorial_scope=req.territorial_scope,
        persona=req.persona,
        from_overall_risk=was,
        to_overall_risk=now,
        became_non_compliant=any(f.from_severity is None for f in findings),
        compliance_regression_detected=bool(findings),
        pii_scrub=pii,
        intervening_statutory_diffs=list(diffs),
        newly_commenced_gazettes=list(gazettes),
        delta_findings=findings,
        summary_practitioner=practitioner,
        summary_rakyat=rakyat,
        telemetry=compute_telemetry_summary(
            0, 0, el[0], 0, True, trace_id=f"delta-{req.document_id.lower()}"
        ),
        disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
    )
