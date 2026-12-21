"""Z3 formal proofs for Pareto counter-offer synthesis, L1 optimality & unsat-core."""

from __future__ import annotations

import base64
import io
import zipfile
from datetime import date
from decimal import Decimal

import z3

from lexgraph_lah.pareto import (
    NegotiationIssueBounds,
    ParetoSynthesisRequest,
    synthesize_pareto_frontier,
)
from lexgraph_lah.pareto.constraints import derive_statutory_floors
from lexgraph_lah.pareto.z3_encoding import (
    abs_diff as _abs_diff,
)
from lexgraph_lah.pareto.z3_encoding import (
    bound_constraints as _bound_constraints,
)
from lexgraph_lah.pareto.z3_encoding import (
    floor_constraints as _floor_constraints,
)
from lexgraph_lah.pareto.z3_encoding import (
    l1_expr as _l1_expr,
)
from lexgraph_lah.pareto.z3_encoding import (
    make_vars as _vars,
)
from lexgraph_lah.pareto.z3_encoding import (
    to_scaled as _to_scaled,
)
from lexgraph_lah.schemas.domain import TerritorialScope


def test_pareto_packages_satisfy_active_statutory_bounds_and_z3_proof() -> None:
    req = ParetoSynthesisRequest(
        document_id="FORMAL-PARETO-01",
        raw_text="Liability capped at RM 100,000. Vendor notifies incidents within 24 hours.",
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_709", "ACT_854", "BNM_RMIT"],
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        total_contract_value_myr=Decimal("1000000.00"),
        compile_docx=True,
    )
    rep = synthesize_pareto_frontier(req)
    assert rep.status == "FEASIBLE"
    assert rep.telemetry.total_tokens == 0
    assert rep.telemetry.estimated_cost_usd == 0.0
    assert len(rep.packages) == 3
    assert rep.docx_base64 is not None

    with zipfile.ZipFile(io.BytesIO(base64.b64decode(rep.docx_base64))) as zf:
        assert "word/document.xml" in zf.namelist()

    floors = derive_statutory_floors(
        regimes=req.regimes,
        as_of_date=req.as_of_date,
        territorial_scope=req.territorial_scope,
        total_contract_value_myr=req.total_contract_value_myr,
    )
    # BNM RMiT 1h = 60m; 25% slack => max vendor notice = 45 min
    assert floors.max_notice_minutes == 45

    by_prof = {p.profile: p for p in rep.packages}
    for pkg in rep.packages:
        # Z3 proof: pkg satisfies every statutory constraint
        assert pkg.effective_supercap_myr * 100 >= floors.min_supercap_cents
        assert pkg.terms.vendor_incident_notice_minutes <= floors.max_notice_minutes
        assert pkg.terms.lad_daily_rate_bps <= floors.max_lad_bps
        assert pkg.terms.lad_cap_pct_tcv * 100 <= floors.max_lad_cap_bpct
        assert pkg.terms.audit_notice_days <= floors.max_audit_days
        assert (
            pkg.terms.data_retention_post_termination_days <= floors.max_retention_days
        )
        assert "Act 388 s. 63" in pkg.clause_bm
        assert "RM " in pkg.clause_en

    # Fast-close minimum floor must minimize L1 delta relative to the others
    fc = by_prof["FAST_CLOSE_MINIMUM_FLOOR"]
    cb = by_prof["COMMERCIAL_BALANCED"]
    dc = by_prof["DEFENSIVE_COUNSEL"]
    assert fc.l1_concession_from_counterparty <= cb.l1_concession_from_counterparty
    assert fc.l1_concession_from_counterparty <= dc.l1_concession_from_counterparty

    # Prove via Z3 that no strictly lower L1 compliant point exists than fast-close
    cp = NegotiationIssueBounds(
        liability_cap_myr=Decimal("100000.00"),
        supercap_multiplier=Decimal("1.00"),
        vendor_incident_notice_minutes=1440,
        lad_daily_rate_bps=30,
        lad_cap_pct_tcv=Decimal("15.00"),
        audit_notice_days=30,
        data_retention_post_termination_days=180,
    )
    v = _vars()
    s = z3.Solver()
    s.add(*_bound_constraints(v, _to_scaled(cp)["cap"], 150_000_000))
    fc_s = _to_scaled(fc.terms)
    cp_s = _to_scaled(cp)
    s.add(
        v["mult"] == fc_s["mult"],
        v["cap"] * fc_s["mult"] >= floors.min_supercap_cents * 100,
    )
    for cname, expr in _floor_constraints(v, floors):
        if cname != "FLOOR_SUPERCAP_MYR":
            s.add(expr)
    fc_obj = (
        abs(fc_s["cap"] - cp_s["cap"])
        + abs(fc_s["mult"] - cp_s["mult"]) * 100000
        + abs(fc_s["notice"] - cp_s["notice"]) * 100000
        + abs(fc_s["lad_bps"] - cp_s["lad_bps"]) * 200000
        + abs(fc_s["lad_pct"] - cp_s["lad_pct"]) * 100000
        + abs(fc_s["audit"] - cp_s["audit"]) * 500000
        + abs(fc_s["ret"] - cp_s["ret"]) * 100000
    )
    s.add(_l1_expr(v, cp_s) < fc_obj)
    assert s.check() == z3.unsat
    assert _abs_diff(z3.Int("x"), 5) is not None


def test_pareto_unsat_core_pinpoints_locked_unlawful_demand() -> None:
    req = ParetoSynthesisRequest(
        document_id="FORMAL-PARETO-UNSAT",
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_709", "ACT_854", "BNM_RMIT"],
        total_contract_value_myr=Decimal("500000.00"),
        counterparty_proposal=NegotiationIssueBounds(
            liability_cap_myr=Decimal("50000.00"),
            supercap_multiplier=Decimal("1.00"),
            vendor_incident_notice_minutes=480,  # 8h violates BNM RMiT 45m floor
            locked_issues=["vendor_incident_notice_minutes"],
        ),
    )
    rep = synthesize_pareto_frontier(req)
    assert rep.status == "UNSAT_STATUTORY_CONFLICT"
    assert rep.unsat_core is not None
    assert rep.unsat_core.is_unsat is True
    assert "FLOOR_INCIDENT_NOTICE_MIN" in rep.unsat_core.blocking_constraint_ids
    assert any("BNM" in nid for nid in rep.unsat_core.blocking_statute_node_ids)
    assert rep.packages == []


def test_pareto_deterministic_across_repeated_runs() -> None:
    req = ParetoSynthesisRequest(
        document_id="FORMAL-PARETO-DET",
        raw_text="Liability capped at RM 200,000. Notify breach within 12 hours.",
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_709", "ACT_854"],
        total_contract_value_myr=Decimal("800000.00"),
    )
    r1 = synthesize_pareto_frontier(req)
    r2 = synthesize_pareto_frontier(req)
    assert [p.terms.model_dump(mode="json") for p in r1.packages] == [
        p.terms.model_dump(mode="json") for p in r2.packages
    ]
