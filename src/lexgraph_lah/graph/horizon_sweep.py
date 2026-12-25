"""Stateless Contract-Term Bi-Temporal Horizon Sweep ($0.00 USD / 0 tokens)."""

from __future__ import annotations

import time
from datetime import date, timedelta
from typing import TYPE_CHECKING

from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.compliance.sectors import applicable_regimes
from lexgraph_lah.graph import deontic_solver as ds
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion import contract_ast as cast
from lexgraph_lah.schemas import domain

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_S = domain.RiskSeverity
_Hit = tuple[str, domain.RiskSeverity, list[str], str]
_ClauseSLA = tuple[domain.ContractClauseNode, tuple[float | None, float | None]]
_SEV_RANK = {_S.LOW: 1, _S.MEDIUM: 2, _S.HIGH: 3, _S.CRITICAL: 4}
_CATS = (
    "Incident Notification Deadline Breach",
    "Post-Incident Report Deadline Breach",
    "Regulator Audit Access Exclusion",
    "Statutory Processor Liability Exclusion",
)


def collect_statutory_cutover_dates(
    store: TemporalGraphStore,
    *,
    start_date: date,
    end_date: date,
    regimes: list[str] | tuple[str, ...] | None = None,
    territorial_scope: domain.TerritorialScope = domain.TerritorialScope.ALL_MALAYSIA,
) -> list[date]:
    """Collects unique statutory boundary dates strictly inside `(start_date, end_date]`."""
    if end_date <= start_date:
        return []
    reg_set = set(ds.normalize_regimes(list(regimes))) if regimes else None
    all_my = domain.TerritorialScope.ALL_MALAYSIA
    cutovers: set[date] = set()
    nodes_map = getattr(store, "_nodes", None) or store.nodes
    for node in nodes_map.values():
        if reg_set and ds.infer_node_regime(node) not in reg_set:
            continue
        sc = node.territorial_scope
        if (
            territorial_scope != all_my
            and all_my not in sc
            and territorial_scope not in sc
        ):
            continue
        bounds = [node.effective_from or node.valid_from]
        if node.valid_to is not None:
            bounds.append(node.valid_to)
        if node.effective_to is not None:
            bounds.append(node.effective_to + timedelta(days=1))
        cutovers.update(b for b in bounds if start_date < b <= end_date)
    return sorted(cutovers)


def _eval_snapshot(
    ast_graph: domain.ContractASTGraph,
    store: TemporalGraphStore,
    resolver: ds.DeonticEnvelopeResolver,
    regimes: list[str],
    eval_date: date,
    scope: domain.TerritorialScope,
    c_slas: list[_ClauseSLA],
) -> dict[tuple[str, str], _Hit]:
    """Returns `(clause_id, category) -> (excerpt, severity, trigger_ids, msg)`."""
    env = resolver.resolve(regimes, eval_date, scope)
    b = env.resolved_bounds
    nb, rb = b.get("incident_notice_max_hours"), b.get("full_report_max_days")
    ab, lb = b.get("regulator_audit_access"), b.get("processor_direct_liability")
    hits: dict[tuple[str, str], _Hit] = {}

    for cn, (nh_p, rd_p) in c_slas:
        cid, m, q = cn.clause_id, cn.extracted_metrics, cn.text[:220]
        nh = m.get("incident_notice_max_hours")
        rd = m.get("full_report_max_days")
        nh_f = float(nh) if isinstance(nh, (int, float)) else nh_p
        rd_f = float(rd) if isinstance(rd, (int, float)) else rd_p
        if nb and nh_f is not None and nh_f > float(nb.strictest_value):
            msg = f"Clause {cid} allows {nh_f:g}h notice > {float(nb.strictest_value):g}h ({nb.dominating_citation})."
            hits[(cid, _CATS[0])] = (q, _S.HIGH, [nb.dominating_node_id], msg)
        if rb and rd_f is not None and rd_f > float(rb.strictest_value):
            msg = f"Clause {cid} allows {rd_f:g}d report > {float(rb.strictest_value):g}d ({rb.dominating_citation})."
            hits[(cid, _CATS[1])] = (q, _S.HIGH, [rb.dominating_node_id], msg)
        if ab and m.get("regulator_audit_access") is False:
            msg = f"Clause {cid} restricts regulatory audit ({ab.dominating_citation})."
            hits[(cid, _CATS[2])] = (q, _S.CRITICAL, [ab.dominating_node_id], msg)
        if lb and m.get("processor_direct_liability") is not None:
            msg = f"Clause {cid} excludes liability for data incidents ({lb.dominating_citation})."
            hits[(cid, _CATS[3])] = (q, _S.CRITICAL, [lb.dominating_node_id], msg)

    active = set(env.active_node_ids)
    fa_rows = evaluate_fiscal_aige_clauses(
        ast_graph=ast_graph,
        envelope=env,
        as_of_date=eval_date,
        store=store,
        active_statute_ids=active,
    )
    for fa in fa_rows:
        if not (fa.is_voluntary_guideline or fa.is_pre_commencement_advisory):
            cids = list(fa.violated_statute_ids)
            val: _Hit = (fa.exact_quote[:220], fa.severity, cids, fa.rationale)
            hits[(fa.clause_id, fa.category)] = val
    return hits


def sweep_contract_horizon(
    *,
    document_id: str = "HORIZON-AUDIT-001",
    raw_text: str | None = None,
    file_bytes: bytes | None = None,
    filename: str | None = None,
    ast_graph: domain.ContractASTGraph | None = None,
    start_date: date,
    end_date: date,
    regimes: list[str] | None = None,
    territorial_scope: domain.TerritorialScope
    | str = domain.TerritorialScope.ALL_MALAYSIA,
    store: TemporalGraphStore | None = None,
) -> domain.HorizonSweepResult:
    """Sweeps `[start_date, end_date]` across statutory cutovers at zero LLM cost."""
    t0 = time.perf_counter()
    gs = store or get_default_temporal_store()
    sc = domain.TerritorialScope(territorial_scope)
    ast_obj = (
        ast_graph
        or cast.build_contract_ast(
            document_id=document_id,
            raw_text=raw_text,
            file_bytes=file_bytes,
            filename=filename,
            token_style="vault",
        )[0]
    )
    regs = (
        ds.normalize_regimes(regimes)
        if regimes
        else applicable_regimes(
            "\n".join(c.text for c in ast_obj.clauses), ds.ALL_SUPPORTED_REGIMES
        )
    )
    cutovers = collect_statutory_cutover_dates(
        gs, start_date=start_date, end_date=end_date, regimes=regs, territorial_scope=sc
    )
    res = ds.DeonticEnvelopeResolver(gs)
    nodes_map = getattr(gs, "_nodes", None) or gs.nodes
    c_slas = [(c, cast.extract_numeric_sla_from_text(c.text)) for c in ast_obj.clauses]
    seen = set(_eval_snapshot(ast_obj, gs, res, regs, start_date, sc, c_slas).keys())
    bps: list[domain.HorizonBreakpoint] = []

    for cut_date in cutovers:
        cur = _eval_snapshot(ast_obj, gs, res, regs, cut_date, sc, c_slas)
        for (cid, cat), (exc, sev, tids, exp) in sorted(cur.items()):
            if (cid, cat) in seen:
                continue
            seen.add((cid, cat))
            matched = [nodes_map[tid] for tid in tids if tid in nodes_map]
            dom_reg = ds.infer_node_regime(matched[0]) if matched else regs[0]
            raw_cits = [nd.gazette_ref or nd.citation for nd in matched]
            bps.append(
                domain.HorizonBreakpoint(
                    effective_date=cut_date,
                    regime=dom_reg,
                    clause_id=cid,
                    clause_excerpt=exc,
                    severity=sev,
                    category=cat,
                    statutory_trigger_ids=tids,
                    statutory_trigger_citations=list(dict.fromkeys(raw_cits)),
                    explanation=exp,
                )
            )

    bps.sort(key=lambda bp: (bp.effective_date, -_SEV_RANK[bp.severity], bp.clause_id))
    return domain.HorizonSweepResult(
        document_id=document_id,
        start_date=start_date,
        end_date=end_date,
        regimes_evaluated=regs,
        territorial_scope=sc,
        evaluated_cutover_dates=cutovers,
        breakpoints=bps,
        is_horizon_clean=not bps,
        latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        token_count=0,
    )


__all__ = ["collect_statutory_cutover_dates", "sweep_contract_horizon"]
