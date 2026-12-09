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


def _real(v: Any) -> float | None:
    return None if isinstance(v, bool) or not isinstance(v, (int, float)) else float(v)


def compute_clause_concession_headroom(
    *,
    metrics: dict[str, Any],
    envelope: CompositeDeonticEnvelope | None,
    preferred_hours: float | None = None,
) -> dict[str, Any] | None:
    """Computes compact concession headroom metadata for Word Add-in & clause badges."""
    bounds = envelope.resolved_bounds if envelope else {}
    nb = bounds.get("incident_notice_max_hours")
    cur = _real(metrics.get("incident_notice_max_hours"))
    fl = _real(nb.strictest_value if nb else None)
    if cur is not None and fl is not None:
        raw_hr = fl - cur
        hr = round(raw_hr, 2)
        st = (
            "BREACHED"
            if raw_hr < 0
            else (
                "PREFERRED"
                if preferred_hours is not None and cur <= preferred_hours
                else "WITHIN_FLOOR"
            )
        )
        return {
            "metric_key": "incident_notice_max_hours",
            "current": cur,
            "floor": fl,
            "headroom": hr,
            "unit": "h",
            "status": st,
            "label": f"{hr:+g}h vs {fl:g}h floor",
        }
    ebos = _real(metrics.get("ebos_lodgement_max_days"))
    if ebos is not None:
        raw_hr = 14.0 - ebos
        hr = round(raw_hr, 2)
        return {
            "metric_key": "ebos_lodgement_max_days",
            "current": ebos,
            "floor": 14.0,
            "headroom": hr,
            "unit": "d",
            "status": "BREACHED" if raw_hr < 0 else "WITHIN_FLOOR",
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
    raw_hr = (fl - cur) if dr == "max_cap" else (cur - fl)
    hr = round(raw_hr, 2)
    pct = round((raw_hr / max(1.0, fl)) * 100.0, 2)
    st: _Status = (
        "BREACHED_FLOOR"
        if raw_hr < 0
        else (
            "AT_FLOOR"
            if raw_hr == 0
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
    return _real(m.get(key))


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
        items: list[tuple[str, str, str, _Dir, float, float | None, float, str]] = []
        for mk, unit in (
            ("incident_notice_max_hours", "hours"),
            ("full_report_max_days", "days"),
        ):
            b, cv = bounds.get(mk), _num(m, mk)
            fl_v = _real(b.strictest_value) if b else None
            if cv is not None and b and fl_v is not None:
                items.append(
                    (
                        mk,
                        b.dominating_regime,
                        unit,
                        "max_cap",
                        cv,
                        _num(bm, mk),
                        fl_v,
                        b.dominating_citation,
                    )
                )
        for rreg, mk, unit, dr, fl, cit in _STAT_SPECS:
            if rreg in reg_set and (cv := _num(m, mk)) is not None:
                items.append((mk, rreg, unit, dr, cv, _num(bm, mk), fl, cit))
        if (
            "ACT_709" in reg_set
            and s.liability_cap_myr is not None
            and s.doc_role in {"MSA", "DPA"}
        ):
            items.append(
                (
                    "liability_cap_myr",
                    "ACT_709",
                    "MYR",
                    "min_floor",
                    float(s.liability_cap_myr),
                    bs.liability_cap_myr if bs else None,
                    1_000_000.0,
                    "PDPA s. 9",
                )
            )
        for mk, reg, unit, dr, cv, bv, fl, cit in items:
            margins.append(
                _margin(mk, reg, s.doc_id, s.clause_id, unit, dr, cv, bv, fl, cit)
            )
    return margins
