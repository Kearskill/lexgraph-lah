"""Z3 Optimize multi-issue Pareto counter-offer synthesizer & unsat-core extractor."""

from __future__ import annotations

import time
from decimal import Decimal

import z3

from lexgraph_lah.compliance.sectors import applicable_regimes
from lexgraph_lah.exposure.fx import quantize_myr
from lexgraph_lah.pareto.clause_renderer import (
    compile_pareto_docx_b64,
    render_bilingual_clauses,
)
from lexgraph_lah.pareto.constraints import (
    StatutoryFloorSpec,
    default_counsel_ideal,
    derive_statutory_floors,
)
from lexgraph_lah.pareto.models import (
    CounterOfferPackage,
    NegotiationIssueBounds,
    ParetoFrontierReport,
    ParetoProfile,
    ParetoSynthesisRequest,
    ParetoUnfeasibleCore,
)
from lexgraph_lah.pareto.proposal import (
    REFERENCE_CONTRACT_VALUE_MYR,
    read_counterparty_proposal,
)
from lexgraph_lah.pareto.z3_encoding import (
    LOCK_MAP,
    bound_constraints,
    floor_constraints,
    l1_decimal,
    make_vars,
    playbook_floor_myr,
    solve_mult_candidate,
    to_scaled,
)
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary


def _solve_profile(
    profile: ParetoProfile,
    floors: StatutoryFloorSpec,
    cp: NegotiationIssueBounds,
    ideal: NegotiationIssueBounds,
    locked_vals: dict[str, int],
) -> CounterOfferPackage:
    cps, ids = to_scaled(cp), to_scaled(ideal)
    cands = (
        [locked_vals["mult"]]
        if "mult" in locked_vals
        else (
            [max(100, 200, 300, 500, cps["mult"], ids["mult"])]
            if profile == "DEFENSIVE_COUNSEL"
            else sorted({100, 200, 300, 500, cps["mult"], ids["mult"]})
        )
    )
    best: tuple[int, dict[str, int]] | None = None
    for mc in cands:
        hit = solve_mult_candidate(profile, mc, floors, cps, ids, locked_vals)
        if hit is not None and (best is None or hit[0] < best[0]):
            best = hit
    assert best is not None
    mv = best[1]
    terms = NegotiationIssueBounds(
        liability_cap_myr=quantize_myr(Decimal(mv["cap"]) / Decimal(100)),
        supercap_multiplier=quantize_myr(Decimal(mv["mult"]) / Decimal(100)),
        vendor_incident_notice_minutes=mv["notice"],
        lad_daily_rate_bps=mv["lad_bps"],
        lad_cap_pct_tcv=quantize_myr(Decimal(mv["lad_pct"]) / Decimal(100)),
        audit_notice_days=mv["audit"],
        data_retention_post_termination_days=mv["ret"],
    )
    supercap = quantize_myr(terms.liability_cap_myr * terms.supercap_multiplier)
    en, bm = render_bilingual_clauses(profile, terms, supercap)
    return CounterOfferPackage(
        profile=profile,
        terms=terms,
        effective_supercap_myr=supercap,
        l1_concession_from_counterparty=l1_decimal(terms, cp),
        statutory_margin_summary={
            "notice_slack_min": str(
                floors.max_notice_minutes - terms.vendor_incident_notice_minutes
            ),
            "supercap_headroom_myr": str(
                supercap - Decimal(floors.min_supercap_cents) / Decimal(100)
            ),
        },
        clause_en=en,
        clause_bm=bm,
        statutory_citations=floors.citations,
    )


def synthesize_pareto_frontier(req: ParetoSynthesisRequest) -> ParetoFrontierReport:
    """Runs Z3 unsat-core check & synthesizes 3 Pareto-optimal compliant counter-offers."""
    t0 = time.perf_counter()
    regimes = req.regimes or applicable_regimes(
        req.raw_text, ("ACT_709", "ACT_854", "BNM_RMIT")
    )
    assumed: list[str] = []
    if (tcv := req.total_contract_value_myr) is None:
        tcv = REFERENCE_CONTRACT_VALUE_MYR
        assumed.append(f"No contract value given: RM{tcv:,.2f} assumed.")
    floors = derive_statutory_floors(
        regimes=regimes,
        as_of_date=req.as_of_date,
        territorial_scope=req.territorial_scope,
        total_contract_value_myr=tcv,
        playbook_min_cap_myr=playbook_floor_myr(req.tenant_id, req.use_tenant_playbook),
    )
    if (cp := req.counterparty_proposal) is None:
        cp, not_stated = read_counterparty_proposal(req.raw_text, tcv)
        assumed += not_stated
    if (ideal := req.counsel_ideal) is None:
        ideal = default_counsel_ideal(floors, tcv)
        assumed.append(
            f"No aims given: a cap of RM{ideal.liability_cap_myr:,.2f} and typical "
            "terms assumed."
        )
    cps = to_scaled(cp)
    locked_vals = {
        LOCK_MAP[k]: cps[LOCK_MAP[k]] for k in cp.locked_issues if k in LOCK_MAP
    }
    v, chk = make_vars(), z3.Solver()
    chk.add(*bound_constraints(v, cps["cap"], to_scaled(ideal)["cap"]))
    for cname, expr in floor_constraints(v, floors):
        if cname == "FLOOR_SUPERCAP_MYR":
            if "mult" in locked_vals:
                mc_l = locked_vals["mult"]
                expr = v["cap"] >= (floors.min_supercap_cents * 100 + mc_l - 1) // mc_l
            elif "cap" in locked_vals:
                cp_l = locked_vals["cap"]
                expr = (
                    v["mult"] >= (floors.min_supercap_cents * 100 + cp_l - 1) // cp_l
                    if cp_l > 0
                    else z3.BoolVal(floors.min_supercap_cents == 0)
                )
            else:
                expr = v["cap"] >= (floors.min_supercap_cents + 4) // 5
        chk.assert_and_track(expr, z3.Bool(cname))
    for k, val in locked_vals.items():
        chk.assert_and_track(v[k] == val, z3.Bool(f"LOCK_{k}"))

    if chk.check() == z3.unsat:
        core_ids = sorted(str(c) for c in chk.unsat_core())
        nodes = sorted({n for cid in core_ids for n in floors.node_map.get(cid, [])})
        tel = compute_telemetry_summary(
            0, 0, (time.perf_counter() - t0) * 1000.0, 0, True
        )
        return ParetoFrontierReport(
            document_id=req.document_id,
            as_of_date=req.as_of_date,
            regimes=regimes,
            territorial_scope=req.territorial_scope,
            status="UNSAT_STATUTORY_CONFLICT",
            statutory_floors=floors.summary,
            assumptions=assumed,
            unsat_core=ParetoUnfeasibleCore(
                blocking_constraint_ids=core_ids,
                blocking_statute_node_ids=nodes,
                explanation_en=f"Locked anchors conflict with limits based on Malaysian law in force: {', '.join(nodes)}."
                if nodes
                else f"Locked anchors conflict with the default negotiation limits: {', '.join(core_ids)}.",
                explanation_bm=f"Tuntutan terkunci bercanggah dengan had berdasarkan undang-undang Malaysia yang berkuat kuasa: {', '.join(nodes)}."
                if nodes
                else f"Tuntutan terkunci bercanggah dengan had rundingan lalai: {', '.join(core_ids)}.",
            ),
            telemetry=tel,
        )
    profiles: tuple[ParetoProfile, ...] = (
        "DEFENSIVE_COUNSEL",
        "COMMERCIAL_BALANCED",
        "FAST_CLOSE_MINIMUM_FLOOR",
    )
    pkgs = [_solve_profile(p, floors, cp, ideal, locked_vals) for p in profiles]
    b64 = compile_pareto_docx_b64(req.document_id, pkgs) if req.compile_docx else None
    tel = compute_telemetry_summary(0, 0, (time.perf_counter() - t0) * 1000.0, 0, True)
    return ParetoFrontierReport(
        document_id=req.document_id,
        as_of_date=req.as_of_date,
        regimes=regimes,
        territorial_scope=req.territorial_scope,
        status="FEASIBLE",
        statutory_floors=floors.summary,
        assumptions=assumed,
        packages=pkgs,
        docx_base64=b64,
        telemetry=tel,
    )
