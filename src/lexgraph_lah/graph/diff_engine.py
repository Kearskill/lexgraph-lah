from __future__ import annotations

import difflib
import re
import threading
from datetime import date
from typing import TYPE_CHECKING, Any, Literal

from lexgraph_lah.core import rules as _rl
from lexgraph_lah.ingestion.contract_ast import extract_numeric_sla_from_text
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
_SEV_INV = {v: k for k, v in _rl.SEVERITY_RANK.items()}
_MANDATE_ROWS = _rl.parse_dsl_rows(
    """
unlicensed,without nacsa license,without nacsa licence,no nacsa licence,tanpa lesen nacsa|soc,managed security,penetration test,pentest,mssp|mssp_soc_pentest_nacsa_license_required|DELTA-ACT_854-PUA221-MSSP|H|Managed SOC monitoring / penetration testing vendor lacks mandatory NACSA licence under Act 854 s. 27 & P.U. (A) 221/2024.|Cyber security monitoring and testing vendors must hold a valid NACSA licence.
public sector,public-sector,government agency,shared data,agensi awam,data dikongsi|no statutory duty,disclaims,waives,exempt from act 864,not bound,tiada kewajipan berkanun|public_sector_third_party_data_protection|DELTA-ACT_864-SEC17-VENDOR|C|Public-sector vendor/contractor cannot disclaim Data Sharing Act 2025 [Act 864] s. 17(1) shared-data protection duties.|Vendors handling Malaysian government shared data must protect it directly under Act 864.
rule of 78,rule-of-78,flat-rate interest,flat rate interest,peraturan 78,kadar rata||rule_of_78_interest_prohibition|DELTA-ACT_873-RULE78|H|Rule-of-78 / flat-rate interest calculation clauses are prohibited under Consumer Credit Act 2025 [Act 873] s. 35.|BNPL and credit contracts cannot charge Rule-of-78 or flat-rate interest.
bnpl,buy now pay later,debt collection,non-bank credit|without skp,unlicensed,no skp license,no skp licence,exempt from skp|skp_non_bank_credit_license_required|DELTA-ACT_873-SKP-LIC|C|Non-bank credit / BNPL / debt-collection operator requires Suruhanjaya Kredit Pengguna (SKP) licence from 2026-06-01 under Act 873.|BNPL and credit agencies must be licensed by SKP.
under-16,under 16,child,kanak-kanak|no age verification,without age verification,skip mykad,self-declaration only|online_safety_under_16_age_verification|DELTA-ACT_866-U16-AGE|H|Platform lacks mandatory under-16 MyKad/passport age verification under Act 866 Codes effective 2026-06-01.|Platforms must verify under-16 users with MyKad or passport checks.
""",
    7,
)
_SEVS = {
    "C": _d.RiskSeverity.CRITICAL,
    "H": _d.RiskSeverity.HIGH,
    "M": _d.RiskSeverity.MEDIUM,
}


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


def evaluate_contract_delta_impact(
    req: _d.ContractDeltaAuditRequest,
    store: TemporalGraphStore | None = None,
    *,
    precomputed_window: dict[str, Any] | None = None,
) -> _d.ContractDeltaAuditResponse:
    """Zero-token Contract Delta-Audit evaluator comparing `from_date` vs `to_date`."""
    if req.from_date > req.to_date:
        raise ValueError(
            f"from_date ({req.from_date.isoformat()}) must be on or before to_date ({req.to_date.isoformat()})."
        )
    if store is None:
        from lexgraph_lah.graph.temporal_store import get_default_temporal_store

        store = get_default_temporal_store()
    from lexgraph_lah.compliance.pdpa_scanner import scan_pdpa_compliance

    with measure_latency_ms() as el:
        pii = scrub_malaysian_pii(req.raw_text)
        stxt, low = pii.masked_text, pii.masked_text.lower()
        win = precomputed_window or compute_statutory_window_context(
            from_date=req.from_date,
            to_date=req.to_date,
            regimes=req.regimes,
            act_filter=req.act_filter,
            territorial_scope=req.territorial_scope,
            store=store,
        )
        sf = scan_pdpa_compliance(
            _d.PDPAComplianceScanRequest(
                document_id=f"{req.document_id}-FROM",
                raw_text=stxt,
                as_of_date=req.from_date,
                territorial_scope=req.territorial_scope,
                persona=req.persona,
            ),
            store=store,
            record_telemetry=False,
            precomputed_active_nodes=win.get("active_nodes_from"),
            precomputed_bilingual_cache=win.get("bilingual_cache"),
        )
        st = scan_pdpa_compliance(
            _d.PDPAComplianceScanRequest(
                document_id=f"{req.document_id}-TO",
                raw_text=stxt,
                as_of_date=req.to_date,
                territorial_scope=req.territorial_scope,
                persona=req.persona,
            ),
            store=store,
            record_telemetry=False,
            precomputed_active_nodes=win.get("active_nodes_to"),
            precomputed_bilingual_cache=win.get("bilingual_cache"),
        )
        ef, et = win["env_from"], win["env_to"]
        idiffs, gazs = (
            list(win["intervening_diffs"]),
            list(win["newly_commenced_gazettes"]),
        )
        findings: list[_d.ContractDeltaFinding] = []
        fg, tg = {g.rule_id: g for g in sf.gaps}, {g.rule_id: g for g in st.gaps}
        f_rk, t_rk = (
            _rl.SEVERITY_RANK[sf.overall_risk],
            _rl.SEVERITY_RANK[st.overall_risk],
        )

        def _add(
            rid: str,
            sref: str,
            it: Literal[
                "NEW_STATUTORY_MANDATE", "NEWLY_NON_COMPLIANT", "SEVERITY_ESCALATED"
            ],
            fst: str,
            tst: str,
            fsv: _d.RiskSeverity | None,
            tsv: _d.RiskSeverity,
            q: str,
            sids: list[str],
            gzs: list[str],
            sps: list[Any],
            ep: str,
            er: str,
        ) -> None:
            findings.append(
                _d.ContractDeltaFinding(
                    rule_id=rid,
                    section_ref=sref,
                    impact_type=it,
                    from_status=fst,
                    to_status=tst,
                    from_severity=fsv,
                    to_severity=tsv,
                    exact_quote=q,
                    triggering_statute_ids=sids,
                    triggering_gazettes=gzs,
                    source_spans=sps,
                    explanation_practitioner=ep,
                    explanation_rakyat=er,
                )
            )

        def _bdelta(
            mk: str, rid: str, sev: _d.RiskSeverity, fst: str, ep: str, er: str
        ) -> None:
            nonlocal t_rk
            b = et.resolved_bounds[mk]
            dn = store.nodes.get(b.dominating_node_id)
            t_rk = max(t_rk, _rl.SEVERITY_RANK[sev])
            _add(
                rid,
                b.dominating_citation,
                "NEW_STATUTORY_MANDATE",
                fst,
                "NON_COMPLIANT",
                _d.RiskSeverity.LOW,
                sev,
                stxt,
                [b.dominating_node_id],
                [dn.gazette_ref] if dn and dn.gazette_ref else [],
                list(dn.source_spans) if dn else [],
                ep,
                er,
            )

        def _rdelta(mk: str, rid: str, sev: _d.RiskSeverity, pm: str, rm: str) -> None:
            if mk in et.resolved_bounds and mk not in ef.resolved_bounds:
                _bdelta(mk, rid, sev, "NOT_IN_FORCE", pm, rm)

        fd_i, td_i = req.from_date.isoformat(), req.to_date.isoformat()
        for rid, gt in tg.items():
            if gt.status == "COMPLIANT":
                continue
            gf, gl = fg.get(rid), ([gt.gazette_ref] if gt.gazette_ref else [])
            if gf is None:
                _add(
                    rid,
                    gt.section_ref,
                    "NEW_STATUTORY_MANDATE",
                    "NOT_IN_FORCE",
                    gt.status,
                    None,
                    gt.severity,
                    gt.exact_quote,
                    [d.to_node_id for d in idiffs if d.to_node_id][:3],
                    gl,
                    list(gt.source_spans),
                    f"New statutory obligation ({gt.section_ref}) commenced between {fd_i} and {td_i}: {gt.gap_description}",
                    f"A new Malaysian rule ({gt.principle_name}) took effect after {fd_i}, making this clause non-compliant today.",
                )
            elif gf.status == "COMPLIANT":
                _add(
                    rid,
                    gt.section_ref,
                    "NEWLY_NON_COMPLIANT",
                    gf.status,
                    gt.status,
                    gf.severity,
                    gt.severity,
                    gt.exact_quote,
                    [],
                    gl,
                    list(gt.source_spans),
                    f"Clause compliant at {fd_i} became {gt.status} by {td_i} under {gt.section_ref}.",
                    f"This clause met the law on {fd_i}, but updated rules now classify it as a compliance gap.",
                )
            elif _rl.SEVERITY_RANK[gt.severity] > _rl.SEVERITY_RANK[gf.severity]:
                _add(
                    rid,
                    gt.section_ref,
                    "SEVERITY_ESCALATED",
                    gf.status,
                    gt.status,
                    gf.severity,
                    gt.severity,
                    gt.exact_quote,
                    [],
                    gl,
                    list(gt.source_spans),
                    f"Exposure escalated from {gf.severity.value} to {gt.severity.value} under {gt.section_ref} as of {td_i}.",
                    f"Legal risk for {gt.principle_name} increased from {gf.severity.value} to {gt.severity.value} under amended Malaysian law.",
                )

        ch, cd = extract_numeric_sla_from_text(stxt)
        if ch is not None and (
            bt := et.resolved_bounds.get("incident_notice_max_hours")
        ):
            lt, bf = (
                float(bt.strictest_value),
                ef.resolved_bounds.get("incident_notice_max_hours"),
            )
            if ch > lt and (bf is None or ch <= float(bf.strictest_value)):
                _bdelta(
                    "incident_notice_max_hours",
                    f"DELTA-{bt.dominating_regime}-NOTICE",
                    _d.RiskSeverity.HIGH,
                    "COMPLIANT" if bf is None else f"WITHIN_{bf.strictest_value}H",
                    f"Contract SLA ({ch:g}h) satisfied {fd_i}, but {bt.dominating_regime} ({bt.dominating_citation}) introduced strictest bound <= {lt:g}h by {td_i}.",
                    f"Your {ch:g}-hour incident reporting deadline was acceptable on {fd_i}, but newer rules require reporting within {lt:g} hours.",
                )
        if cd is not None and (bdt := et.resolved_bounds.get("full_report_max_days")):
            ld, bdf = (
                float(bdt.strictest_value),
                ef.resolved_bounds.get("full_report_max_days"),
            )
            if cd > ld and (bdf is None or cd <= float(bdf.strictest_value)):
                _bdelta(
                    "full_report_max_days",
                    f"DELTA-{bdt.dominating_regime}-REPORT",
                    _d.RiskSeverity.HIGH,
                    "COMPLIANT",
                    f"Full report timeline ({cd:g}d) violates {bdt.dominating_citation} <= {ld:g}d active as of {td_i}.",
                    f"Full incident reports must now be filed within {ld:g} days.",
                )
        for k1, k2, mk, rid, sv, pm, rm in _MANDATE_ROWS:
            if _rl.has_any(low, k1.split(",")) and (
                not k2 or _rl.has_any(low, k2.split(","))
            ):
                _rdelta(mk, rid, _SEVS[sv], pm, rm)
        sm = re.search(
            r"(?:data\s+subject|affected\s+individuals?|subjek\s+data)[^.;\n]{0,80}?(\d+)\s*(?:days?|hari)",
            low,
        )
        if (sm and float(sm.group(1)) > 7.0) or _rl.has_any(
            low,
            (
                "need not notify affected data subjects",
                "no notice to affected data subjects",
                "waives data subject breach notification",
            ),
        ):
            _rdelta(
                "data_subject_breach_notice_max_days",
                "DELTA-ACT709-P3-SUBJECT-7D",
                _d.RiskSeverity.HIGH,
                "The notice to affected data subjects is refused or later than the 7 days allowed since 1 June 2025 (Commissioner's Circular No. 2/2025, para. 5(2)).",
                "People must also be told within 7 days after the Commissioner if the breach could seriously harm them.",
            )
        rm_m = re.search(
            r"(?:breach\s+register|daftar\s+pelanggaran)[^.;\n]{0,60}?(\d+)\s*(?:months?|bulan)",
            low,
        )
        if (rm_m and float(rm_m.group(1)) < 24.0) or "no breach register" in low:
            _rdelta(
                "breach_register_min_retention_years",
                "DELTA-ACT709-P3-REGISTER-2Y",
                _d.RiskSeverity.MEDIUM,
                "Data breach register retention is below the mandatory 2-year minimum effective 2025-06-01.",
                "Companies must keep a personal data breach log for at least 2 years.",
            )
        if (
            (bet := et.resolved_bounds.get("employment_stamp_duty_exempt_monthly_myr"))
            and "employment" in low
            and re.search(r"\brm\s*300\b", low)
            and not re.search(r"\brm\s*3,?000\b", low)
        ):
            bef = ef.resolved_bounds.get("employment_stamp_duty_exempt_monthly_myr")
            if bef is None or float(bef.strictest_value) < float(bet.strictest_value):
                _bdelta(
                    "employment_stamp_duty_exempt_monthly_myr",
                    "DELTA-ACT_378-EMP-EXEMPT-3000",
                    _d.RiskSeverity.HIGH,
                    "COMPLIANT",
                    "Employment stamp duty exemption ceiling increased from RM 300 to RM 3,000/month effective 2026-01-01 under Stamp Act 1949 [Act 378].",
                    "From 2026, employment contracts at or below RM 3,000/month are exempt from stamp duty.",
                )
        if (
            _rl.has_any(
                low,
                (
                    "consolidated e-invoice",
                    "consolidated einvoice",
                    "consolidated billing",
                    "e-invois disatukan",
                ),
            )
            and (rh := _rl.extract_rm_amounts(low))
            and max(rh) > 10_000.0
        ):
            _rdelta(
                "myinvois_consolidated_over_10k_prohibited",
                "DELTA-ACT_53-MYINVOIS-10K",
                _d.RiskSeverity.HIGH,
                "Consolidated e-invoicing for single transactions > RM 10,000 is prohibited from 2026-01-01 under Income Tax Act 1967 [Act 53] s. 82C.",
                "Transactions above RM 10,000 require an individual validated MyInvois e-invoice.",
            )
        f_ov, t_ov = _SEV_INV[f_rk], _SEV_INV[t_rk]
        bnc = (f_ov == _d.RiskSeverity.LOW and t_ov != _d.RiskSeverity.LOW) or any(
            f.impact_type in {"NEWLY_NON_COMPLIANT", "NEW_STATUTORY_MANDATE"}
            and f.from_severity in {None, _d.RiskSeverity.LOW}
            for f in findings
        )
        reg = bnc or t_rk > f_rk or bool(findings)
        sp = (
            f"DELTA REGRESSION DETECTED ({fd_i} -> {td_i}): Risk shifted {f_ov.value} -> {t_ov.value} across {len(findings)} finding(s) triggered by {len(idiffs)} statutory/gazette transition(s) ({', '.join(gazs) or 'Act 709'})."
            if reg
            else f"NO COMPLIANCE REGRESSION ({fd_i} -> {td_i}): Risk remains {t_ov.value} across {len(idiffs)} intervening statutory update(s)."
        )
        sr = (
            f"Update needed: This contract was compliant on {fd_i} ({f_ov.value}), but new Malaysian laws taking effect by {td_i} raise risk to {t_ov.value}."
            if reg
            else f"No new compliance regressions were caused by law changes between {fd_i} and {td_i}."
        )
    return _d.ContractDeltaAuditResponse(
        document_id=req.document_id,
        from_date=req.from_date,
        to_date=req.to_date,
        territorial_scope=req.territorial_scope,
        persona=req.persona,
        from_overall_risk=f_ov,
        to_overall_risk=t_ov,
        became_non_compliant=bnc,
        compliance_regression_detected=reg,
        pii_scrub=pii,
        intervening_statutory_diffs=idiffs,
        newly_commenced_gazettes=gazs,
        delta_findings=findings,
        summary_practitioner=sp,
        summary_rakyat=sr,
        telemetry=compute_telemetry_summary(
            0, 0, el[0], 0, True, trace_id=f"delta-{req.document_id.lower()}"
        ),
        disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
    )
