"""16-Territory Act 388 s. 54 deadline computation engine (Asia/Kuala_Lumpur)."""

from __future__ import annotations

import calendar
from datetime import date, datetime, timedelta
from typing import Literal

from pydantic import BaseModel, Field

from lexgraph_lah.compliance.sla_cascade import get_kuala_lumpur_tz
from lexgraph_lah.core.rules import SHORT_PERIOD_DAYS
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
      - Day/year periods exclude the trigger day. One that ends on the weekly holiday (Sunday,
        or Friday in some States) or a public holiday ends on the next ordinary day.
      - In a period of up to six days those holidays are not counted at all.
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

    reasons: list[str] = []

    def next_ordinary_day(day: date) -> date:
        while True:
            rest_days, _ = weekly_rest_days(canon_terr, day, weekend_override)
            why = [f"Weekly holiday ({day:%A})"] if day.weekday() in rest_days else []
            why += [holiday_map[day]] if day in holiday_map else []
            if not why:
                return day
            reasons.append(f"{day.isoformat()}: {', '.join(why)}")
            day += timedelta(days=1)

    if unit == "days" and amount <= SHORT_PERIOD_DAYS:
        eff_date = trig.date()
        for _ in range(amount):
            eff_date = next_ordinary_day(eff_date + timedelta(days=1))
    else:
        eff_date = next_ordinary_day(raw_date)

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
