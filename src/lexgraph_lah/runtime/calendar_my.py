"""16-Territory Act 388 s. 54 deadline computation engine (Asia/Kuala_Lumpur)."""

from __future__ import annotations

import calendar
from datetime import date, datetime, timedelta
from typing import Literal

from pydantic import BaseModel, Field

from lexgraph_lah.compliance.sla_cascade import get_kuala_lumpur_tz
from lexgraph_lah.runtime.holidays_data import (
    holidays_for_territory,
    normalize_territory,
    weekly_rest_days,
)

MYT_TZ = get_kuala_lumpur_tz()


class DeadlineComputation(BaseModel):
    """Exact Asia/Kuala_Lumpur statutory deadline with Act 388 s. 54 rollover audit trail."""

    trigger_at: datetime
    raw_due_at: datetime
    effective_due_at: datetime
    territory: str
    weekend_mode: Literal["fri_sat", "sat_sun"]
    rolled_over: bool
    rollover_days: int
    rollover_reasons: list[str] = Field(default_factory=list)
    statutory_citation: str
    span_ids: list[str] = Field(default_factory=list)


def to_myt(dt: datetime) -> datetime:
    """Normalizes naive or tz-aware datetime onto Asia/Kuala_Lumpur (UTC+08:00)."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=MYT_TZ)
    return dt.astimezone(MYT_TZ)


def _add_years(d: date, years: int) -> date:
    """Adds whole calendar years preserving valid end-of-month dates.

    pre: 1 <= d.year + years <= 9999 and years >= 0
    post: _.year == d.year + years and _.month == d.month
    """
    target_year = d.year + years
    max_day = calendar.monthrange(target_year, d.month)[1]
    return date(target_year, d.month, min(d.day, max_day))


def compute_statutory_deadline(
    trigger_dt: datetime,
    *,
    amount: int,
    unit: Literal["hours", "days", "years"],
    territory: str = "W.P. Kuala Lumpur",
    weekend_override: Literal["auto", "fri_sat", "sat_sun"] = "auto",
    extra_holidays: set[date] | None = None,
) -> DeadlineComputation:
    """
    Computes exact statutory deadline under Act 388 s. 54:
      - Hour-denominated clocks (`1h`, `6h`, `72h`) run continuously in wall-clock MYT hours.
      - Day/year periods exclude trigger day and roll past weekly rest days & gazetted holidays.
    """
    if amount < 0:
        raise ValueError("Statutory deadline amount must be non-negative.")
    trig = to_myt(trigger_dt)
    canon_terr = normalize_territory(territory)
    _rest_days, wmode = weekly_rest_days(canon_terr, trig.date(), weekend_override)

    if unit == "hours":
        due_hr = trig + timedelta(hours=amount)
        return DeadlineComputation(
            trigger_at=trig,
            raw_due_at=due_hr,
            effective_due_at=due_hr,
            territory=canon_terr,
            weekend_mode=wmode,  # type: ignore[arg-type]
            rolled_over=False,
            rollover_days=0,
            rollover_reasons=[],
            statutory_citation="Exact Wall-Clock Statutory Hour Clock (Asia/Kuala_Lumpur)",
            span_ids=[],
        )

    raw_date = (
        trig.date() + timedelta(days=amount)
        if unit == "days"
        else _add_years(trig.date(), amount)
    )
    raw_due = datetime(
        raw_date.year, raw_date.month, raw_date.day, 23, 59, 59, tzinfo=MYT_TZ
    )
    holiday_map = holidays_for_territory(canon_terr, extra_holidays=extra_holidays)

    eff_date = raw_date
    reasons: list[str] = []
    while True:
        cur_rest_days, cur_wmode = weekly_rest_days(
            canon_terr, eff_date, weekend_override
        )
        if eff_date.weekday() not in cur_rest_days and eff_date not in holiday_map:
            break
        r_bits: list[str] = []
        if eff_date.weekday() in cur_rest_days:
            r_bits.append(f"Weekly rest ({cur_wmode})")
        if eff_date in holiday_map:
            r_bits.append(holiday_map[eff_date])
        reasons.append(f"{eff_date.isoformat()}: {', '.join(r_bits)}")
        eff_date += timedelta(days=1)

    _, eff_wmode = weekly_rest_days(canon_terr, eff_date, weekend_override)
    eff_due = datetime(
        eff_date.year, eff_date.month, eff_date.day, 23, 59, 59, tzinfo=MYT_TZ
    )
    roll_days = (eff_date - raw_date).days
    return DeadlineComputation(
        trigger_at=trig,
        raw_due_at=raw_due,
        effective_due_at=eff_due,
        territory=canon_terr,
        weekend_mode=eff_wmode,  # type: ignore[arg-type]
        rolled_over=roll_days > 0,
        rollover_days=roll_days,
        rollover_reasons=reasons,
        statutory_citation="Interpretation Acts 1948 and 1967 [Act 388] s. 54",
        span_ids=["SPAN-ACT-388-SEC-54-V1"],
    )
