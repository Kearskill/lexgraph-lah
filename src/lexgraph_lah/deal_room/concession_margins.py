"""Numeric concession headroom & statutory margin calculators."""

from __future__ import annotations

from typing import Any, Literal

from lexgraph_lah.deal_room.round_diff_models import ConcessionMargin
from lexgraph_lah.deal_room.round_diff_snapshots import RoundPacketView
from lexgraph_lah.schemas.domain import CompositeDeonticEnvelope

_Dir = Literal["max_cap", "min_floor"]
_Status = Literal["WITHIN_PREFERRED", "WITHIN_FALLBACK", "AT_FLOOR", "BREACHED_FLOOR"]
_STAT_SPECS: tuple[tuple[str, str, str, _Dir, float, str], ...] = (
    (
        "ACT_777_BO",
        "ebos_lodgement_max_days",
        "days",
        "max_cap",
        14.0,
        "Act 777 s. 60B",
    ),
    (
        "ACT_777_BO",
        "bo_retention_min_years",
        "years",
        "min_floor",
        7.0,
        "Act 777 s. 60B(5)",
    ),
    ("ACT_378", "stamp_duty_payment_days", "days", "max_cap", 30.0, "Act 378 s. 52"),
)


def compute_clause_concession_headroom(
    *,
    metrics: dict[str, Any],
    envelope: CompositeDeonticEnvelope | None,
    preferred_hours: float | None = None,
) -> dict[str, Any] | None:
    """Computes compact concession headroom metadata for Word Add-in & clause badges."""
    bounds = envelope.resolved_bounds if envelope else {}
    nh, nb = (
        metrics.get("incident_notice_max_hours"),
        bounds.get("incident_notice_max_hours"),
    )
    if (
        isinstance(nh, (int, float))
        and nb
        and isinstance(nb.strictest_value, (int, float))
    ):
        fl, cur = float(nb.strictest_value), float(nh)
        hr = round(fl - cur, 2)
        pref = preferred_hours is not None and cur <= preferred_hours
        st = "BREACHED" if hr < 0 else ("PREFERRED" if pref else "WITHIN_FLOOR")
        return {
            "metric_key": "incident_notice_max_hours",
            "current": cur,
            "floor": fl,
            "headroom": hr,
            "unit": "h",
            "status": st,
            "label": f"{hr:+g}h vs {fl:g}h floor",
        }
    ebos = metrics.get("ebos_lodgement_max_days")
    if isinstance(ebos, (int, float)):
        cur = float(ebos)
        hr = round(14.0 - cur, 2)
        return {
            "metric_key": "ebos_lodgement_max_days",
            "current": cur,
            "floor": 14.0,
            "headroom": hr,
            "unit": "d",
            "status": "BREACHED" if hr < 0 else "WITHIN_FLOOR",
            "label": f"e-BOS {hr:+g}d vs 14d floor",
        }
    return None


def _margin(
    metric: str,
    regime: str,
    doc_id: str,
    cid: str,
    unit: str,
    dr: _Dir,
    cur: float,
    base: float | None,
    fl: float,
    cit: str,
) -> ConcessionMargin:
    hr = round(fl - cur, 2) if dr == "max_cap" else round(cur - fl, 2)
    pct = round((hr / max(1.0, fl)) * 100.0, 2)
    st: _Status = (
        "BREACHED_FLOOR"
        if hr < 0
        else (
            "AT_FLOOR"
            if hr == 0
            else ("WITHIN_PREFERRED" if pct >= 25.0 else "WITHIN_FALLBACK")
        )
    )
    pref = round(fl * 0.5, 2) if dr == "max_cap" else fl
    return ConcessionMargin(
        metric_key=metric,
        regime_id=regime,
        doc_id=doc_id,
        clause_id=cid,
        unit=unit,
        direction=dr,
        baseline_value=base,
        current_value=cur,
        preferred_value=pref,
        fallback_value=fl,
        statutory_floor=fl,
        concession_headroom=hr,
        headroom_pct=pct,
        status=st,
        citation=cit,
    )


def _num(m: dict[str, Any], key: str) -> float | None:
    v = m.get(key)
    return float(v) if isinstance(v, (int, float)) else None


def compute_concession_margins(
    base_view: RoundPacketView | None,
    inc_view: RoundPacketView,
    *,
    envelope: CompositeDeonticEnvelope,
    regimes: list[str],
) -> list[ConcessionMargin]:
    """Computes numeric headroom vs statutory bounds across incoming round clauses."""
    base_map = {
        (s.doc_id, s.clause_id): s for s in (base_view.snapshots if base_view else [])
    }
    margins: list[ConcessionMargin] = []
    bounds, reg_set = envelope.resolved_bounds, set(regimes)
    for s in inc_view.snapshots:
        bs = base_map.get((s.doc_id, s.clause_id))
        m, bm = s.extracted_metrics, (bs.extracted_metrics if bs else {})
        for mk, unit in (
            ("incident_notice_max_hours", "hours"),
            ("full_report_max_days", "days"),
        ):
            b, cv = bounds.get(mk), _num(m, mk)
            if cv is not None and b and isinstance(b.strictest_value, (int, float)):
                margins.append(
                    _margin(
                        mk,
                        b.dominating_regime,
                        s.doc_id,
                        s.clause_id,
                        unit,
                        "max_cap",
                        cv,
                        _num(bm, mk),
                        float(b.strictest_value),
                        b.dominating_citation,
                    )
                )
        for rreg, mk, unit, dr, fl, cit in _STAT_SPECS:
            if rreg in reg_set and (cv := _num(m, mk)) is not None:
                margins.append(
                    _margin(
                        mk,
                        rreg,
                        s.doc_id,
                        s.clause_id,
                        unit,
                        dr,
                        cv,
                        _num(bm, mk),
                        fl,
                        cit,
                    )
                )
        if (
            "ACT_709" in reg_set
            and s.liability_cap_myr is not None
            and s.doc_role in {"MSA", "DPA"}
        ):
            margins.append(
                _margin(
                    "liability_cap_myr",
                    "ACT_709",
                    s.doc_id,
                    s.clause_id,
                    "MYR",
                    "min_floor",
                    float(s.liability_cap_myr),
                    bs.liability_cap_myr if bs else None,
                    1_000_000.0,
                    "PDPA s. 9",
                )
            )
    return margins
