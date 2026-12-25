"""The date in Malaysia, which decides the law in force when the caller names no date."""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

# Malaysia has had one time zone, without daylight saving time, since 1982.
MALAYSIA_TIME = timezone(timedelta(hours=8), name="Asia/Kuala_Lumpur")


def today() -> date:
    """Today in Malaysia. A server that runs on UTC is a day behind until 8 a.m. there."""
    return datetime.now(MALAYSIA_TIME).date()


__all__ = ["MALAYSIA_TIME", "today"]
