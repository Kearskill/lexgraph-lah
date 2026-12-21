"""Z3 LIA variable builders, scaled L1 distance & constraint helpers for Pareto solving."""

from __future__ import annotations

from decimal import Decimal
from typing import Any

import z3

from lexgraph_lah.exposure.fx import quantize_myr
from lexgraph_lah.pareto.constraints import StatutoryFloorSpec
from lexgraph_lah.pareto.models import NegotiationIssueBounds

LOCK_MAP = {
    "liability_cap_myr": "cap",
    "supercap_multiplier": "mult",
    "vendor_incident_notice_minutes": "notice",
    "lad_daily_rate_bps": "lad_bps",
    "lad_cap_pct_tcv": "lad_pct",
    "audit_notice_days": "audit",
    "data_retention_post_termination_days": "ret",
}


def make_vars() -> dict[str, Any]:
    return {
        "cap": z3.Int("liability_cap_cents"),
        "mult": z3.Int("supercap_mult_x100"),
        "notice": z3.Int("vendor_notice_min"),
        "lad_bps": z3.Int("lad_daily_bps"),
        "lad_pct": z3.Int("lad_cap_bpct"),
        "audit": z3.Int("audit_notice_days"),
        "ret": z3.Int("retention_days"),
    }


def floor_constraints(
    v: dict[str, Any], f: StatutoryFloorSpec
) -> list[tuple[str, Any]]:
    # Linearized super-cap lower bound (pure LIA => sub-millisecond Z3 Optimize):
    # At max allowed multiplier 5.00x, cap must be >= ceil(min_supercap / 5);
    # and cap * 100 + (mult - 100) * ... exact nonlinear check enforced in Solver.
    return [
        ("FLOOR_SUPERCAP_MYR", v["cap"] * 5 >= f.min_supercap_cents),
        ("FLOOR_INCIDENT_NOTICE_MIN", v["notice"] <= f.max_notice_minutes),
        ("FLOOR_LAD_DAILY_BPS", v["lad_bps"] <= f.max_lad_bps),
        ("FLOOR_LAD_CAP_PCT", v["lad_pct"] <= f.max_lad_cap_bpct),
        ("FLOOR_AUDIT_NOTICE_DAYS", v["audit"] <= f.max_audit_days),
        ("FLOOR_RETENTION_DAYS", v["ret"] <= f.max_retention_days),
    ]


def bound_constraints(v: dict[str, Any], cp_cap: int, ideal_cap: int) -> list[Any]:
    hi_cap = max(cp_cap, ideal_cap, 1_000_000_000)
    return [
        v["cap"] >= 0,
        v["cap"] <= hi_cap,
        v["mult"] >= 100,
        v["mult"] <= 500,
        v["notice"] >= 1,
        v["notice"] <= 43200,
        v["lad_bps"] >= 0,
        v["lad_bps"] <= 1000,
        v["lad_pct"] >= 0,
        v["lad_pct"] <= 10000,
        v["audit"] >= 1,
        v["audit"] <= 365,
        v["ret"] >= 1,
        v["ret"] <= 3650,
    ]


def to_scaled(b: NegotiationIssueBounds) -> dict[str, int]:
    return {
        "cap": int(b.liability_cap_myr * 100),
        "mult": int(b.supercap_multiplier * 100),
        "notice": int(b.vendor_incident_notice_minutes),
        "lad_bps": int(b.lad_daily_rate_bps),
        "lad_pct": int(b.lad_cap_pct_tcv * 100),
        "audit": int(b.audit_notice_days),
        "ret": int(b.data_retention_post_termination_days),
    }


def abs_diff(x: Any, target: int) -> Any:
    return z3.If(x >= target, x - target, target - x)


def l1_expr(v: dict[str, Any], tgt: dict[str, int]) -> Any:
    return (
        abs_diff(v["cap"], tgt["cap"])
        + abs_diff(v["mult"], tgt["mult"]) * 100000
        + abs_diff(v["notice"], tgt["notice"]) * 100000
        + abs_diff(v["lad_bps"], tgt["lad_bps"]) * 200000
        + abs_diff(v["lad_pct"], tgt["lad_pct"]) * 100000
        + abs_diff(v["audit"], tgt["audit"]) * 500000
        + abs_diff(v["ret"], tgt["ret"]) * 100000
    )


def l1_decimal(a: NegotiationIssueBounds, b: NegotiationIssueBounds) -> Decimal:
    val = (
        abs(a.liability_cap_myr - b.liability_cap_myr) / Decimal("1000.00")
        + abs(a.supercap_multiplier - b.supercap_multiplier) * Decimal(100)
        + Decimal(
            abs(a.vendor_incident_notice_minutes - b.vendor_incident_notice_minutes)
        )
        + Decimal(abs(a.lad_daily_rate_bps - b.lad_daily_rate_bps) * 2)
        + abs(a.lad_cap_pct_tcv - b.lad_cap_pct_tcv) * Decimal(100)
        + Decimal(abs(a.audit_notice_days - b.audit_notice_days) * 5)
        + Decimal(
            abs(
                a.data_retention_post_termination_days
                - b.data_retention_post_termination_days
            )
        )
    )
    return quantize_myr(val)


def playbook_floor_myr(tenant_id: str, enabled: bool) -> Decimal:
    """Returns strictest tenant-playbook liability cap floor (0.00 if none/disabled)."""
    if not enabled:
        return Decimal("0.00")
    from lexgraph_lah.hitl.precedent_playbook import default_precedent_playbook_store

    hi = Decimal("0.00")
    for r in default_precedent_playbook_store.list_rules(tenant_id=tenant_id).rules:
        val = (r.statutory_floor_bounds.get("liability_cap_myr") or {}).get(
            "strictest_value"
        )
        if val is not None:
            hi = max(hi, quantize_myr(Decimal(str(val))))
    return hi


def l1_lin_expr(opt: z3.Optimize, v: dict[str, Any], tgt: dict[str, int]) -> Any:
    weights = {
        "cap": 1,
        "mult": 100000,
        "notice": 100000,
        "lad_bps": 200000,
        "lad_pct": 100000,
        "audit": 500000,
        "ret": 100000,
    }
    terms: list[Any] = []
    for k, w in weights.items():
        dk = z3.Int(f"d_{k}")
        opt.add(dk >= 0, dk >= v[k] - tgt[k], dk >= tgt[k] - v[k])
        terms.append(dk * w)
    return z3.Sum(terms)


def solve_mult_candidate(
    profile: str,
    mc: int,
    floors: StatutoryFloorSpec,
    cps: dict[str, int],
    ids: dict[str, int],
    locked_vals: dict[str, int],
) -> tuple[int, dict[str, int]] | None:
    """Solves one pure-LIA Z3 Optimize subproblem for a fixed multiplier `mc`."""
    v = make_vars()
    opt = z3.Optimize()
    opt.add(*bound_constraints(v, cps["cap"], ids["cap"]))
    min_cap_mc = (floors.min_supercap_cents * 100 + mc - 1) // mc
    opt.add(v["mult"] == mc, v["cap"] >= min_cap_mc)
    for cname, c in floor_constraints(v, floors):
        if cname != "FLOOR_SUPERCAP_MYR":
            opt.add(c)
    for k, val in locked_vals.items():
        opt.add(v[k] == val)
    if profile == "DEFENSIVE_COUNSEL":
        obj = (
            v["cap"]
            + v["mult"] * 1000000
            - v["notice"] * 1000
            - v["lad_bps"] * 500
            - v["audit"] * 1000
            - v["ret"] * 100
        )
        h = opt.maximize(obj)
        if opt.check() != z3.sat:
            return None
        score = -int(h.value().as_long())
    else:
        tgt = (
            {k: (cps[k] + ids[k]) // 2 for k in cps}
            if profile == "COMMERCIAL_BALANCED"
            else cps
        )
        h = opt.minimize(l1_lin_expr(opt, v, tgt))
        if opt.check() != z3.sat:
            return None
        score = int(h.value().as_long())
    m = opt.model()
    return score, {k: int(m[v[k]].as_long()) for k in v}
