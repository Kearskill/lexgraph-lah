"""Point-in-time statutory floor extraction & Z3 constraint encoding for Pareto solving."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from decimal import Decimal

from lexgraph_lah.exposure.cap_parser import parse_liability_cap
from lexgraph_lah.exposure.fx import DEFAULT_FX_RATES_TO_MYR, quantize_myr
from lexgraph_lah.exposure.penalty_lattice import evaluate_penalty_lattice
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver, normalize_regimes
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.pareto.models import NegotiationIssueBounds
from lexgraph_lah.schemas.domain import TerritorialScope

ZERO = Decimal("0.00")
_NOTICE_RE = re.compile(
    r"(?:notif(?:y|ication)|report|maklum(?:kan)?|lapor(?:kan)?)[^.\n]{0,70}?"
    r"(\d+(?:\.\d+)?)\s*(minutes?|mins?|minit|hours?|hrs?|jam|days?|hari)\b",
    re.IGNORECASE,
)


@dataclass
class StatutoryFloorSpec:
    """Exact scaled integer statutory bounds and linked StatutoryNode IDs."""

    min_supercap_cents: int
    max_notice_minutes: int
    max_lad_bps: int = 50
    max_lad_cap_bpct: int = 1500
    max_audit_days: int = 30
    max_retention_days: int = 90
    node_map: dict[str, list[str]] = field(default_factory=dict)
    citations: list[str] = field(default_factory=list)
    summary: dict[str, str] = field(default_factory=dict)


def _extract_notice_minutes(raw_text: str) -> int | None:
    hits = [
        int(Decimal(m.group(1)))
        if (u := m.group(2).lower()).startswith("min")
        else int(
            Decimal(m.group(1)) * (60 if u.startswith(("hour", "hr", "jam")) else 1440)
        )
        for m in _NOTICE_RE.finditer(raw_text or "")
    ]
    return max(1, min(hits)) if hits else None


def derive_statutory_floors(
    *,
    regimes: list[str],
    as_of_date: date,
    territorial_scope: TerritorialScope,
    total_contract_value_myr: Decimal,
    playbook_min_cap_myr: Decimal = ZERO,
) -> StatutoryFloorSpec:
    """Translates DeonticEnvelopeResolver + penalty lattice into exact Z3 integer floors."""
    eff_regimes = normalize_regimes(regimes)
    env = DeonticEnvelopeResolver().resolve(eff_regimes, as_of_date, territorial_scope)
    penalties = evaluate_penalty_lattice(
        regimes=eff_regimes, as_of_date=as_of_date, non_compliant_invoice_count=0
    )
    active_ceil = quantize_myr(
        sum(
            (
                p.active_fine_ceiling_myr
                for p in penalties
                if p.modality == "ACTIVE_STATUTE"
            ),
            ZERO,
        )
    )
    min_cap_myr = max(active_ceil, quantize_myr(playbook_min_cap_myr))
    cap_nodes = [
        p.regime_code
        for p in penalties
        if p.modality == "ACTIVE_STATUTE" and p.active_fine_ceiling_myr > ZERO
    ]
    citations = sorted(
        {p.statute_citation for p in penalties if p.modality == "ACTIVE_STATUTE"}
    )

    in_force = get_default_temporal_store().in_force
    notice_bound = env.resolved_bounds.get("incident_notice_max_hours")
    # With no notice limit in force, 72h serves as a reference and cites no provision.
    stat_minutes, notice_nodes = 4320, list[str]()
    stat_window = "none in force (4320 used as reference)"
    if (
        notice_bound is not None
        and notice_bound.modality != "PRE_COMMENCEMENT_ADVISORY"
    ):
        val = float(notice_bound.strictest_value)
        if val > 0:
            stat_minutes = max(4, round(val * 60))
            stat_window = str(stat_minutes)
            notice_nodes = [notice_bound.dominating_node_id]
            citations.append(notice_bound.dominating_citation)

    max_vendor_min = max(1, (stat_minutes * 3) // 4)
    tight_audit = any(r in {"BNM_RMIT", "ACT_694", "ACT_854"} for r in eff_regimes)
    max_audit_d = 14 if tight_audit else 30
    max_ret_d = 90 if "ACT_709" in eff_regimes else 180

    node_map = {
        "FLOOR_SUPERCAP_MYR": cap_nodes,
        "FLOOR_INCIDENT_NOTICE_MIN": notice_nodes,
        "FLOOR_LAD_DAILY_BPS": ["ACT-136-SEC-75-V1"],
        "FLOOR_LAD_CAP_PCT": ["ACT-136-SEC-75-V1"],
        "FLOOR_AUDIT_NOTICE_DAYS": (
            ["BNM-OUTSOURCING-2019-V1"]
            if "BNM_RMIT" in eff_regimes
            else in_force(["PDPA-2010-SEC-9-V2"], as_of_date)
        ),
        "FLOOR_RETENTION_DAYS": ["PDPA-2010-SEC-10-V1"],
    }
    summary = {
        "min_effective_supercap_myr": str(min_cap_myr),
        "statutory_incident_window_minutes": stat_window,
        "max_vendor_notice_minutes_25pct_slack": str(max_vendor_min),
        "max_lad_daily_rate_bps": "50",
        "max_lad_cap_pct_tcv": "15.00",
        "max_audit_notice_days": str(max_audit_d),
        "max_post_termination_retention_days": str(max_ret_d),
        "reference_tcv_myr": f"RM {quantize_myr(total_contract_value_myr)}",
    }
    return StatutoryFloorSpec(
        min_supercap_cents=int(min_cap_myr * 100),
        max_notice_minutes=max_vendor_min,
        max_lad_bps=50,
        max_lad_cap_bpct=1500,
        max_audit_days=max_audit_d,
        max_retention_days=max_ret_d,
        node_map=node_map,
        citations=sorted(set(citations)),
        summary=summary,
    )


def infer_counterparty_proposal(
    raw_text: str, tcv_myr: Decimal
) -> NegotiationIssueBounds:
    """Extracts counterparty initial anchor vector from raw contract text via AST parser."""
    parsed = parse_liability_cap(
        raw_text, rates=DEFAULT_FX_RATES_TO_MYR, total_contract_value_myr=tcv_myr
    )
    cap_myr = (
        parsed.resolved_myr
        if parsed.resolved_myr is not None
        else max(Decimal("50000.00"), quantize_myr(tcv_myr * Decimal("0.25")))
    )
    notice_min = _extract_notice_minutes(raw_text) or 1440
    lad_bps = (
        100
        if (
            parsed.lad_rate_myr
            and tcv_myr > ZERO
            and parsed.lad_rate_myr > tcv_myr * Decimal("0.005")
        )
        else 30
    )
    lad_pct = parsed.lad_cap_pct if parsed.lad_cap_pct is not None else Decimal("15.00")
    return NegotiationIssueBounds(
        liability_cap_myr=quantize_myr(cap_myr),
        supercap_multiplier=Decimal("1.00"),
        vendor_incident_notice_minutes=notice_min,
        lad_daily_rate_bps=lad_bps,
        lad_cap_pct_tcv=quantize_myr(lad_pct),
        audit_notice_days=30,
        data_retention_post_termination_days=180,
    )


def default_counsel_ideal(
    floors: StatutoryFloorSpec, tcv_myr: Decimal
) -> NegotiationIssueBounds:
    """Builds institutional defensive counsel ideal point satisfying every floor with buffer."""
    floor_myr = Decimal(floors.min_supercap_cents) / Decimal(100)
    target_cap = quantize_myr(
        max(floor_myr, tcv_myr * Decimal("1.50"), Decimal("500000.00"))
    )
    return NegotiationIssueBounds(
        liability_cap_myr=target_cap,
        supercap_multiplier=Decimal("2.00"),
        vendor_incident_notice_minutes=max(1, floors.max_notice_minutes // 2),
        lad_daily_rate_bps=min(25, floors.max_lad_bps),
        lad_cap_pct_tcv=Decimal("10.00"),
        audit_notice_days=min(7, floors.max_audit_days),
        data_retention_post_termination_days=min(30, floors.max_retention_days),
    )
