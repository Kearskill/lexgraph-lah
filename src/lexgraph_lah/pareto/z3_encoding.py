"""Z3 variable builders, scaled L1 distance & LP helpers for Pareto solving."""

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
_WEIGHTS: dict[str, int] = {
    "cap": 1,
    "mult": 100000,
    "notice": 100000,
    "lad_bps": 200000,
    "lad_pct": 100000,
    "audit": 500000,
    "ret": 100000,
}
_VAR_NAMES = (
    ("cap", "liability_cap_cents"),
    ("mult", "supercap_mult_x100"),
    ("notice", "vendor_notice_min"),
    ("lad_bps", "lad_daily_bps"),
    ("lad_pct", "lad_cap_bpct"),
    ("audit", "audit_notice_days"),
    ("ret", "retention_days"),
)


def make_vars(*, use_real: bool = False) -> dict[str, Any]:
    ctor = z3.Real if use_real else z3.Int
    return {k: ctor(name) for k, name in _VAR_NAMES}


def _as_int(ref: Any) -> int:
    if hasattr(ref, "as_long"):
        return int(ref.as_long())
    frac = ref.as_fraction()
    if frac.denominator != 1:
        msg = f"Expected exact integer LP optimum, got {frac}"
        raise RuntimeError(msg)
    return int(frac.numerator)


def floor_constraints(
    v: dict[str, Any], f: StatutoryFloorSpec
) -> list[tuple[str, Any]]:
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
    bounds = (
        ("cap", 0, hi_cap),
        ("mult", 100, 500),
        ("notice", 1, 43200),
        ("lad_bps", 0, 1000),
        ("lad_pct", 0, 10000),
        ("audit", 1, 365),
        ("ret", 1, 3650),
    )
    out: list[Any] = []
    for k, lo, hi in bounds:
        out.extend((v[k] >= lo, v[k] <= hi))
    return out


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
    return z3.Sum([abs_diff(v[k], tgt[k]) * w for k, w in _WEIGHTS.items()])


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


def l1_lin_expr(
    opt: z3.Optimize, v: dict[str, Any], tgt: dict[str, int], *, use_real: bool = False
) -> Any:
    ctor = z3.Real if use_real else z3.Int
    terms: list[Any] = []
    for k, w in _WEIGHTS.items():
        dk = ctor(f"d_{k}")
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
    """Solves one totally-unimodular L1 LP subproblem via Z3 Optimize over Reals."""
    v, opt = make_vars(use_real=True), z3.Optimize()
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
        score = -_as_int(h.value())
    else:
        tgt = (
            {k: (cps[k] + ids[k]) // 2 for k in cps}
            if profile == "COMMERCIAL_BALANCED"
            else cps
        )
        h = opt.minimize(l1_lin_expr(opt, v, tgt, use_real=True))
        if opt.check() != z3.sat:
            return None
        score = _as_int(h.value())
    m = opt.model()
    return score, {k: _as_int(m[v[k]]) for k in v}
