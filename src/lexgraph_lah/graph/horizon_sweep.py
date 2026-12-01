"""Stateless Contract-Term Bi-Temporal Horizon Sweep ($0.00 USD / 0 LLM tokens)."""

from __future__ import annotations

import time
from datetime import date, timedelta
from typing import TYPE_CHECKING

from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.graph.deontic_solver import (
    ALL_SUPPORTED_REGIMES,
    DeonticEnvelopeResolver,
    infer_node_regime,
    normalize_regimes,
)
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.contract_ast import (
    build_contract_ast,
    extract_numeric_sla_from_text,
)
from lexgraph_lah.schemas.domain import (
    ContractASTGraph,
    HorizonBreakpoint,
    HorizonSweepResult,
    RiskSeverity,
    TerritorialScope,
)

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_SEV_RANK = {
    RiskSeverity.LOW: 1,
    RiskSeverity.MEDIUM: 2,
    RiskSeverity.HIGH: 3,
    RiskSeverity.CRITICAL: 4,
}


def collect_statutory_cutover_dates(
    store: TemporalGraphStore,
    *,
    start_date: date,
    end_date: date,
    regimes: list[str] | tuple[str, ...] | None = None,
    territorial_scope: TerritorialScope = TerritorialScope.ALL_MALAYSIA,
) -> list[date]:
    """Collects unique statutory boundary dates strictly inside `(start_date, end_date]`."""
    if end_date <= start_date:
        return []
    reg_set = set(normalize_regimes(list(regimes))) if regimes else None
    cutovers: set[date] = set()
    for node in store.nodes.values():
        if reg_set and infer_node_regime(node) not in reg_set:
            continue
        scopes = node.territorial_scope
        if (
            territorial_scope != TerritorialScope.ALL_MALAYSIA
            and TerritorialScope.ALL_MALAYSIA not in scopes
            and territorial_scope not in scopes
        ):
            continue
        eff_from = node.effective_from or node.valid_from
        bounds = [eff_from]
        if node.valid_to is not None:
            bounds.append(node.valid_to)
        if node.effective_to is not None:
            bounds.append(node.effective_to + timedelta(days=1))
        for b in bounds:
            if start_date < b <= end_date:
                cutovers.add(b)
    return sorted(cutovers)


def _eval_snapshot(
    ast_graph: ContractASTGraph,
    store: TemporalGraphStore,
    resolver: DeonticEnvelopeResolver,
    regimes: list[str],
    eval_date: date,
    scope: TerritorialScope,
) -> dict[tuple[str, str], tuple[str, RiskSeverity, list[str], str]]:
    """Returns `(clause_id, category) -> (excerpt, severity, trigger_ids, explanation)`."""
    env = resolver.resolve(regimes, eval_date, scope)
    b = env.resolved_bounds
    hits: dict[tuple[str, str], tuple[str, RiskSeverity, list[str], str]] = {}
    nb, rb = b.get("incident_notice_max_hours"), b.get("full_report_max_days")
    ab, lb = b.get("regulator_audit_access"), b.get("processor_direct_liability")

    for cn in ast_graph.clauses:
        m = cn.extracted_metrics
        nh_p, rd_p = extract_numeric_sla_from_text(cn.text)
        nh_v, rd_v = m.get("incident_notice_max_hours"), m.get("full_report_max_days")
        nh = float(nh_v) if isinstance(nh_v, (int, float)) else nh_p
        rd = float(rd_v) if isinstance(rd_v, (int, float)) else rd_p
        q = cn.text[:220]
        if nb and nh is not None and nh > float(nb.strictest_value):
            msg = f"Clause {cn.clause_id} allows {nh:g}h notice > {float(nb.strictest_value):g}h ({nb.dominating_citation})."
            hits[(cn.clause_id, "Incident Notification Deadline Breach")] = (
                q,
                RiskSeverity.HIGH,
                [nb.dominating_node_id],
                msg,
            )
        if rb and rd is not None and rd > float(rb.strictest_value):
            msg = f"Clause {cn.clause_id} allows {rd:g}d report > {float(rb.strictest_value):g}d ({rb.dominating_citation})."
            hits[(cn.clause_id, "Post-Incident Report Deadline Breach")] = (
                q,
                RiskSeverity.HIGH,
                [rb.dominating_node_id],
                msg,
            )
        if ab and m.get("regulator_audit_access") is False:
            msg = f"Clause {cn.clause_id} restricts regulatory audit ({ab.dominating_citation})."
            hits[(cn.clause_id, "Regulator Audit Access Exclusion")] = (
                q,
                RiskSeverity.CRITICAL,
                [ab.dominating_node_id],
                msg,
            )
        if lb and m.get("processor_direct_liability") is not None:
            msg = f"Clause {cn.clause_id} waives statutory liability ({lb.dominating_citation})."
            hits[(cn.clause_id, "Statutory Processor Liability Exclusion")] = (
                q,
                RiskSeverity.CRITICAL,
                [lb.dominating_node_id],
                msg,
            )

    for fa in evaluate_fiscal_aige_clauses(
        ast_graph=ast_graph,
        envelope=env,
        as_of_date=eval_date,
        store=store,
        active_statute_ids=set(env.active_node_ids),
    ):
        if not (fa.is_voluntary_guideline or fa.is_pre_commencement_advisory):
            hits[(fa.clause_id, fa.category)] = (
                fa.exact_quote[:220],
                fa.severity,
                list(fa.violated_statute_ids),
                fa.rationale,
            )
    return hits


def sweep_contract_horizon(
    *,
    document_id: str = "HORIZON-AUDIT-001",
    raw_text: str | None = None,
    file_bytes: bytes | None = None,
    filename: str | None = None,
    ast_graph: ContractASTGraph | None = None,
    start_date: date,
    end_date: date,
    regimes: list[str] | None = None,
    territorial_scope: TerritorialScope | str = TerritorialScope.ALL_MALAYSIA,
    store: TemporalGraphStore | None = None,
) -> HorizonSweepResult:
    """Sweeps `[start_date, end_date]` across discrete statutory cutovers at zero LLM cost."""
    t0 = time.perf_counter()
    gs = store or get_default_temporal_store()
    sc = (
        territorial_scope
        if isinstance(territorial_scope, TerritorialScope)
        else TerritorialScope(str(territorial_scope))
    )
    regs = normalize_regimes(regimes) if regimes else list(ALL_SUPPORTED_REGIMES)
    ast_obj = (
        ast_graph
        or build_contract_ast(
            document_id=document_id,
            raw_text=raw_text,
            file_bytes=file_bytes,
            filename=filename,
            token_style="vault",
        )[0]
    )
    cutovers = collect_statutory_cutover_dates(
        gs, start_date=start_date, end_date=end_date, regimes=regs, territorial_scope=sc
    )
    res = DeonticEnvelopeResolver(gs)
    seen = set(_eval_snapshot(ast_obj, gs, res, regs, start_date, sc).keys())
    bps: list[HorizonBreakpoint] = []

    for cut_date in cutovers:
        cur = _eval_snapshot(ast_obj, gs, res, regs, cut_date, sc)
        for key, (exc, sev, tids, exp) in sorted(cur.items()):
            if key in seen:
                continue
            seen.add(key)
            cid, cat = key
            cits: list[str] = []
            dom_reg = regs[0]
            for tid in tids:
                nd = gs.nodes.get(tid)
                if nd is not None:
                    if not cits:
                        dom_reg = infer_node_regime(nd)
                    cit = nd.gazette_ref or f"{nd.act_number} {nd.section_code}"
                    if cit not in cits:
                        cits.append(cit)
            bps.append(
                HorizonBreakpoint(
                    effective_date=cut_date,
                    regime=dom_reg,
                    clause_id=cid,
                    clause_excerpt=exc,
                    severity=sev,
                    category=cat,
                    statutory_trigger_ids=tids,
                    statutory_trigger_citations=cits,
                    explanation=exp,
                )
            )

    bps.sort(key=lambda bp: (bp.effective_date, -_SEV_RANK[bp.severity], bp.clause_id))
    return HorizonSweepResult(
        document_id=document_id,
        start_date=start_date,
        end_date=end_date,
        regimes_evaluated=regs,
        territorial_scope=sc,
        evaluated_cutover_dates=cutovers,
        breakpoints=bps,
        is_horizon_clean=len(bps) == 0,
        latency_ms=round((time.perf_counter() - t0) * 1000.0, 3),
        token_count=0,
    )


__all__ = ["collect_statutory_cutover_dates", "sweep_contract_horizon"]
