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
_ALIAS_DSL = (
    "kl:W.P. Kuala Lumpur|kuala lumpur:W.P. Kuala Lumpur|wp kuala lumpur:W.P. Kuala Lumpur|"
    "putrajaya:W.P. Putrajaya|wp putrajaya:W.P. Putrajaya|labuan:W.P. Labuan|"
    "wp labuan:W.P. Labuan|penang:Pulau Pinang|klang:Selangor|kluang:Johor|"
    "all malaysia:W.P. Kuala Lumpur|peninsular malaysia:W.P. Kuala Lumpur"
)
_TERRITORY_ALIASES: dict[str, str] = {
    **{t.lower(): t for t in MALAYSIA_TERRITORIES},
    **dict(pair.split(":", 1) for pair in _ALIAS_DSL.split("|")),
}
_ALIAS_REGEXES = tuple(
    (re.compile(rf"(?<!\w){re.escape(a)}(?!\w)"), c)
    for a, c in sorted(_TERRITORY_ALIASES.items(), key=lambda kv: (-len(kv[0]), kv[0]))
)
FRI_SAT_STATES: frozenset[str] = frozenset({"Kedah", "Kelantan", "Terengganu"})


def _parse_dates(raw: str) -> dict[date, str]:
    return {
        date.fromisoformat(k): v
        for row in raw.strip().splitlines()
        if (k := row.split("|", 1)[0].strip())
        for v in (row.split("|", 1)[1].strip(),)
    }


_FED_RAW = """
2025-01-29|Chinese New Year
2025-01-30|Chinese New Year Day 2
2025-03-31|Hari Raya Aidilfitri
2025-04-01|Hari Raya Aidilfitri Day 2
2025-05-01|Labour Day
2025-05-12|Wesak Day
2025-06-02|Agong Birthday
2025-06-07|Hari Raya Aidiladha
2025-06-27|Awal Muharram
2025-08-31|Merdeka Day
2025-09-05|Maulidur Rasul
2025-09-16|Malaysia Day
2025-10-20|Deepavali
2025-12-25|Christmas Day
2026-02-17|Chinese New Year
2026-02-18|Chinese New Year Day 2
2026-03-20|Hari Raya Aidilfitri
2026-03-21|Hari Raya Aidilfitri Day 2
2026-05-01|Labour Day
2026-05-27|Hari Raya Aidiladha
2026-05-31|Wesak Day
2026-06-01|Agong Birthday
2026-06-17|Awal Muharram
2026-08-25|Maulidur Rasul
2026-08-31|Merdeka Day
2026-09-16|Malaysia Day
2026-11-08|Deepavali
2026-12-25|Christmas Day
2027-02-06|Chinese New Year
2027-05-01|Labour Day
2027-08-31|Merdeka Day
2027-09-16|Malaysia Day
2027-12-25|Christmas Day
"""
FEDERAL_HOLIDAYS: dict[date, str] = _parse_dates(_FED_RAW)

_STATE_RAW = """
Johor|2025-03-23=Sultan of Johor Birthday;2026-03-23=Sultan of Johor Birthday;2026-07-21=Hari Hol Almarhum Sultan Iskandar
Kedah|2026-06-21=Sultan of Kedah Birthday;2026-01-18=Israk & Mikraj (Kedah)
Kelantan|2026-09-29=Sultan of Kelantan Birthday;2026-05-28=Hari Raya Aidiladha Day 2 (Kelantan)
Melaka|2026-04-15=Melaka Historical City Day
Negeri Sembilan|2026-01-14=Yang di-Pertuan Besar Birthday
Pahang|2026-07-30=Sultan of Pahang Birthday
Perak|2026-11-06=Sultan of Perak Birthday
Perlis|2026-05-17=Raja of Perlis Birthday
Pulau Pinang|2026-07-07=George Town Heritage Day
Sabah|2026-05-30=Pesta Kaamatan;2026-05-31=Pesta Kaamatan Day 2
Sarawak|2026-06-01=Hari Gawai Dayak;2026-06-02=Hari Gawai Dayak Day 2;2026-07-22=Sarawak Independence Day
Selangor|2026-03-07=Nuzul Al-Quran (Selangor);2026-12-11=Sultan of Selangor Birthday
Terengganu|2026-04-26=Sultan of Terengganu Birthday;2026-05-28=Hari Raya Aidiladha Day 2 (Terengganu)
W.P. Kuala Lumpur|2026-02-01=Federal Territory Day;2026-03-07=Nuzul Al-Quran (FT)
W.P. Labuan|2026-02-01=Federal Territory Day;2026-05-30=Pesta Kaamatan (Labuan)
W.P. Putrajaya|2026-02-01=Federal Territory Day;2026-03-07=Nuzul Al-Quran (FT)
"""
STATE_HOLIDAYS: dict[str, dict[date, str]] = {
    st: {
        date.fromisoformat(d): n
        for pair in entries.split(";")
        for d, n in (pair.split("=", 1),)
    }
    for line in _STATE_RAW.strip().splitlines()
    for st, entries in (line.split("|", 1),)
}


def normalize_territory(raw: str | None) -> str:
    """Normalizes any Malaysian state or FT alias onto one of the 16 canonical territories."""
    cl = (raw or "").strip().lower()
    if cl in _TERRITORY_ALIASES:
        return _TERRITORY_ALIASES[cl]
    return next((c for p, c in _ALIAS_REGEXES if p.search(cl)), "W.P. Kuala Lumpur")


def weekly_rest_days(
    territory: str,
    ref_date: date,
    weekend_override: Literal["auto", "fri_sat", "sat_sun"] = "auto",
) -> tuple[set[int], str]:
    """The weekly holiday as a `weekday()` set, and the weekend it belongs to.

    Act 388 s. 3: it is Sunday, or Friday in a State that observes Friday. The Saturday of a
    weekend is an ordinary day when a legal period is counted.
    """
    mode: str = weekend_override
    if mode not in {"fri_sat", "sat_sun"}:
        c = normalize_territory(territory)
        friday = c in FRI_SAT_STATES or (c == "Johor" and ref_date < date(2025, 1, 1))
        mode = "fri_sat" if friday else "sat_sun"
    return ({4} if mode == "fri_sat" else {6}), mode


def holidays_for_territory(
    territory: str, *, extra_holidays: set[date] | None = None
) -> dict[date, str]:
    """Merges Federal, State/FT, and caller-supplied gazetted holiday dates."""
    merged = {
        **FEDERAL_HOLIDAYS,
        **STATE_HOLIDAYS.get(normalize_territory(territory), {}),
    }
    for d in extra_holidays or ():
        merged.setdefault(d, "Gazetted Special Holiday")
    return merged
