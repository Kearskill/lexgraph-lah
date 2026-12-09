"""16-Territory Malaysian public holidays and Act 388 s. 54 weekly rest-day calendar."""

from __future__ import annotations

import re
from datetime import date
from typing import Literal

MALAYSIA_TERRITORIES: tuple[str, ...] = (
    "Johor",
    "Kedah",
    "Kelantan",
    "Melaka",
    "Negeri Sembilan",
    "Pahang",
    "Perak",
    "Perlis",
    "Pulau Pinang",
    "Sabah",
    "Sarawak",
    "Selangor",
    "Terengganu",
    "W.P. Kuala Lumpur",
    "W.P. Labuan",
    "W.P. Putrajaya",
)

_TERRITORY_ALIASES: dict[str, str] = {t.lower(): t for t in MALAYSIA_TERRITORIES}
_TERRITORY_ALIASES.update(
    {
        "kl": "W.P. Kuala Lumpur",
        "kuala lumpur": "W.P. Kuala Lumpur",
        "wp kuala lumpur": "W.P. Kuala Lumpur",
        "putrajaya": "W.P. Putrajaya",
        "wp putrajaya": "W.P. Putrajaya",
        "labuan": "W.P. Labuan",
        "wp labuan": "W.P. Labuan",
        "penang": "Pulau Pinang",
        "klang": "Selangor",
        "kluang": "Johor",
        "all malaysia": "W.P. Kuala Lumpur",
        "peninsular malaysia": "W.P. Kuala Lumpur",
    }
)
_ALIAS_REGEXES: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(rf"(?<!\w){re.escape(alias)}(?!\w)"), canon)
    for alias, canon in sorted(
        _TERRITORY_ALIASES.items(), key=lambda kv: (-len(kv[0]), kv[0])
    )
)

FRI_SAT_STATES: frozenset[str] = frozenset({"Kedah", "Kelantan", "Terengganu"})

FEDERAL_HOLIDAYS: dict[date, str] = {
    date(2025, 1, 29): "Chinese New Year",
    date(2025, 1, 30): "Chinese New Year Day 2",
    date(2025, 3, 31): "Hari Raya Aidilfitri",
    date(2025, 4, 1): "Hari Raya Aidilfitri Day 2",
    date(2025, 5, 1): "Labour Day",
    date(2025, 5, 12): "Wesak Day",
    date(2025, 6, 2): "Agong Birthday",
    date(2025, 6, 7): "Hari Raya Aidiladha",
    date(2025, 6, 27): "Awal Muharram",
    date(2025, 8, 31): "Merdeka Day",
    date(2025, 9, 5): "Maulidur Rasul",
    date(2025, 9, 16): "Malaysia Day",
    date(2025, 10, 20): "Deepavali",
    date(2025, 12, 25): "Christmas Day",
    date(2026, 2, 17): "Chinese New Year",
    date(2026, 2, 18): "Chinese New Year Day 2",
    date(2026, 3, 20): "Hari Raya Aidilfitri",
    date(2026, 3, 21): "Hari Raya Aidilfitri Day 2",
    date(2026, 5, 1): "Labour Day",
    date(2026, 5, 27): "Hari Raya Aidiladha",
    date(2026, 5, 31): "Wesak Day",
    date(2026, 6, 1): "Agong Birthday",
    date(2026, 6, 17): "Awal Muharram",
    date(2026, 8, 25): "Maulidur Rasul",
    date(2026, 8, 31): "Merdeka Day",
    date(2026, 9, 16): "Malaysia Day",
    date(2026, 11, 8): "Deepavali",
    date(2026, 12, 25): "Christmas Day",
    date(2027, 2, 6): "Chinese New Year",
    date(2027, 5, 1): "Labour Day",
    date(2027, 8, 31): "Merdeka Day",
    date(2027, 9, 16): "Malaysia Day",
    date(2027, 12, 25): "Christmas Day",
}

STATE_HOLIDAYS: dict[str, dict[date, str]] = {
    "Johor": {
        date(2025, 3, 23): "Sultan of Johor Birthday",
        date(2026, 3, 23): "Sultan of Johor Birthday",
        date(2026, 7, 21): "Hari Hol Almarhum Sultan Iskandar",
    },
    "Kedah": {
        date(2026, 6, 21): "Sultan of Kedah Birthday",
        date(2026, 1, 18): "Israk & Mikraj (Kedah)",
    },
    "Kelantan": {
        date(2026, 9, 29): "Sultan of Kelantan Birthday",
        date(2026, 5, 28): "Hari Raya Aidiladha Day 2 (Kelantan)",
    },
    "Melaka": {date(2026, 4, 15): "Melaka Historical City Day"},
    "Negeri Sembilan": {date(2026, 1, 14): "Yang di-Pertuan Besar Birthday"},
    "Pahang": {date(2026, 7, 30): "Sultan of Pahang Birthday"},
    "Perak": {date(2026, 11, 6): "Sultan of Perak Birthday"},
    "Perlis": {date(2026, 5, 17): "Raja of Perlis Birthday"},
    "Pulau Pinang": {date(2026, 7, 7): "George Town Heritage Day"},
    "Sabah": {
        date(2026, 5, 30): "Pesta Kaamatan",
        date(2026, 5, 31): "Pesta Kaamatan Day 2",
    },
    "Sarawak": {
        date(2026, 6, 1): "Hari Gawai Dayak",
        date(2026, 6, 2): "Hari Gawai Dayak Day 2",
        date(2026, 7, 22): "Sarawak Independence Day",
    },
    "Selangor": {
        date(2026, 3, 7): "Nuzul Al-Quran (Selangor)",
        date(2026, 12, 11): "Sultan of Selangor Birthday",
    },
    "Terengganu": {
        date(2026, 4, 26): "Sultan of Terengganu Birthday",
        date(2026, 5, 28): "Hari Raya Aidiladha Day 2 (Terengganu)",
    },
    "W.P. Kuala Lumpur": {
        date(2026, 2, 1): "Federal Territory Day",
        date(2026, 3, 7): "Nuzul Al-Quran (FT)",
    },
    "W.P. Labuan": {
        date(2026, 2, 1): "Federal Territory Day",
        date(2026, 5, 30): "Pesta Kaamatan (Labuan)",
    },
    "W.P. Putrajaya": {
        date(2026, 2, 1): "Federal Territory Day",
        date(2026, 3, 7): "Nuzul Al-Quran (FT)",
    },
}


def normalize_territory(raw: str | None) -> str:
    """Normalizes any Malaysian state or FT alias onto one of the 16 canonical territories."""
    cleaned = (raw or "").strip().lower()
    if cleaned in _TERRITORY_ALIASES:
        return _TERRITORY_ALIASES[cleaned]
    for pat, canon in _ALIAS_REGEXES:
        if pat.search(cleaned):
            return canon
    return "W.P. Kuala Lumpur"


def weekly_rest_days(
    territory: str,
    ref_date: date,
    weekend_override: Literal["auto", "fri_sat", "sat_sun"] = "auto",
) -> tuple[set[int], str]:
    """Returns Python `weekday()` set (`{4,5}` Fri-Sat or `{5,6}` Sat-Sun) & label."""
    if weekend_override == "fri_sat":
        return {4, 5}, "fri_sat"
    if weekend_override == "sat_sun":
        return {5, 6}, "sat_sun"
    canon = normalize_territory(territory)
    if canon in FRI_SAT_STATES or (canon == "Johor" and ref_date < date(2025, 1, 1)):
        return {4, 5}, "fri_sat"
    return {5, 6}, "sat_sun"


def holidays_for_territory(
    territory: str, *, extra_holidays: set[date] | None = None
) -> dict[date, str]:
    """Merges Federal, State/FT, and caller-supplied gazetted holiday dates."""
    canon = normalize_territory(territory)
    merged = dict(FEDERAL_HOLIDAYS)
    merged.update(STATE_HOLIDAYS.get(canon, {}))
    for d in extra_holidays or set():
        merged.setdefault(d, "Gazetted Special Holiday")
    return merged
