"""What a clause says about working hours, competing, going to court and agreed damages.

A part of `business_facts`. The sentences are lower-case with single spaces, in English or
Malay. What the facts mean in law is decided in `compliance.clause_rules`.
"""

from __future__ import annotations

import re

from lexgraph_lah.ingestion.business_wording import GIVES_UP
from lexgraph_lah.ingestion.text_canonicalizer import (
    SLA_WORD_NUM_REGEX_ALT,
    parse_word_or_numeric_token,
)

Facts = dict[str, float | str | bool]
_YEARS = {"day": 1 / 365, "week": 7 / 365, "month": 1 / 12, "year": 1.0}
_UNITS = {"hari": "day", "minggu": "week", "bulan": "month", "tahun": "year"}


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(rf"\b(?:{''.join(map(str.strip, pattern.splitlines()))})")


_NUMBER = rf"(?:\d+(?:\.\d+)?|{SLA_WORD_NUM_REGEX_ALT})(?: \(\d+\))?"
_NOT = r"""(?:(?:shall|will|must|may|can|could|should|would|do|does|agrees?|undertakes?|covenants?|promises?|warrants?) not(?: to)?|cannot|(?:shall|will|must) (?:refrain|abstain) from
    |(?:neither|no) (?:[\w'-]+ ){1,4}?(?:shall|will|must|may|can)|(?:is|are|be) (?:not (?:permitted|allowed|entitled) to|prohibited from|barred from|restrained from)
    |tidak (?:boleh|akan|dibenarkan|berhak)|bersetuju (?:untuk )?tidak(?: akan)?|dilarang(?: daripada)?)"""

# --- Working hours -------------------------------------------------------------------

_WORKER_RE = _rx(
    r"""(?:employees?|workers?|workmen|staff|you|guards?|crew|personnel)\b|(?:working|work|normal|duty) (?:hours|week|schedule)|hours of (?:work|duty)|employment\b
    |(?:pekerja|kakitangan|buruh|pengawal|pekerjaan)\b|waktu (?:kerja|bekerja)|masa bekerja|jam bekerja"""
)
_NOT_WORK_RE = _rx(
    r"""(?:support|help ?desk|service desk|up-?time|availab\w*|maintenance|cover(?:age)?|store|shop|outlet|premises|office is|open(?:ing|s)?\b|operat(?:es|ion|ions|ing hours)|machine\w*|equipment|consultan\w*|contractors? (?:shall|will|must)
    |training hours|sokongan|meja bantuan|ketersediaan|premis|kedai|mesin|peralatan|dibuka)"""
)
_WEEK = r"(?:(?:per|a|each|every|in (?:a|any|one|any one|each)) (?:calendar |working )?week|weekly|/ ?week|seminggu|setiap minggu|dalam (?:satu )?minggu|bagi (?:setiap|satu) minggu)"
_WEEKLY_RE = _rx(
    rf"""(?P<a>{_NUMBER})(?: |-)?(?:working |normal )?(?:hours?|hrs?|jam)(?:' work| of work| of duty| kerja| bekerja)? {_WEEK}
    |(?P<b>{_NUMBER})[ -](?:hour|hr)[ -](?:work(?:ing)?[ -])?week\b
    |(?:weekly|normal) (?:working hours|hours of work|work hours)[^.;\d]{{0,60}}?(?P<c>{_NUMBER}) (?:hours?|hrs?)\b
    |waktu (?:kerja|bekerja) mingguan[^.;\d]{{0,60}}?(?P<d>{_NUMBER}) jam\b"""
)
_DAILY_RE = _rx(
    rf"(?P<n>{_NUMBER}) (?:working |consecutive )?(?:hours?|jam) (?:per|a|each|every|in (?:a|any|one)) ?(?:working |calendar )?day\b|(?P<m>{_NUMBER}) jam (?:sehari|setiap hari)"
)
_DAYS_RE = _rx(
    rf"(?P<n>{_NUMBER}) (?:working |consecutive )?days (?:per|a|each|every|in (?:a|any|one|each)) week|(?P<m>{_NUMBER}) hari (?:seminggu|setiap minggu)"
)
# "Overtime shall not exceed 10 hours a week", "60 hours a week including overtime"
_OVERTIME_BEFORE_RE = re.compile(r"\b(?:overtime|over-time|lebih masa)\b[^.;,]{0,50}$")
_WITH_OVERTIME_RE = _rx(
    r"(?:including|inclusive of|together with|with|of|termasuk) (?:any |all |the |sebarang )?(?:kerja )?(?:overtime|lebih masa)"
)
_AVERAGE_RE = _rx(r"average|averaged|purata")
_BREAK_RE = _rx(r"breaks?|rest|meal|lunch|rehat")

# --- Competing after the end ---------------------------------------------------------

_ENDS = r"""(?:terminat\w*|expir\w*|cessation|leav(?:es|ing)|left|departure|resign\w*|ends?|ended|ending|completion|ceas\w*|dismissal|last day)"""
_AFTER_THE_END_RE = _rx(
    rf"""(?:after|following|upon|from|beyond|since|once|when) (?:[\w'-]+ ){{0,8}}?{_ENDS}\b|post-?\s?(?:termination|employment|contractual)\b|thereafter\b|after(?:wards| that)\b
    |(?:selepas|berikutan|setelah|apabila|dari) (?:[\w-]+ ){{0,8}}?(?:penamatan|tamat\w*|ditamatkan|berhenti|jawatan|berakhir\w*|meninggalkan|pemberhentian)\b|selepas itu\b"""
)
_RIVAL = r"""(?:compet(?:es?|ing|itors?|itive|ition)|rivals?|(?:the )?(?:similar|same|like|identical) (?:[\w-]+ ){0,3}?(?:business\w*|trade|profession|industry|field|line)
    |(?:business|products?|services?|goods|projects?|websites?)\b(?: [\w-]+){0,6}? (?:similar|identical) to|(?:similar|same|identical) (?:products?|services?|goods)|bersaing\w*|pesaing\w*|persaingan|(?:perniagaan|perusahaan|perdagangan|syarikat)\b[^.;]{0,40}? (?:serupa|sama))\b"""
_NO_SECRETS = r"(?:(?!\b(?:us(?:e|es|ing)|disclos\w*|reveal\w*|divulg\w*|copy|menggunakan|mendedahkan|prevent\w*|preclud\w*|restrict\w*)\b)[^.;])"
_BANNED_RE = _rx(
    rf"""{_NOT}\b{_NO_SECRETS}{{0,260}}?\b(?:compete\b|bersaing\b|(?:engag|carry|carri|participat|join|work|employ|accept|tak(?:e|ing) (?:up )?|set|establish|start|own|operat|manag|run|invest|assist|provid|render|sell|distribut|market|promot|suppl|deal|act|be (?!prevent|preclud|restrict|prohibit|barred|required|obliged)|hold|interest|conduct|involve|associat
        |terlibat|menjalankan|menyertai|bekerja|memulakan|menubuhkan|menerima|mengendalikan|memiliki|membuka|menjual|mengedar)[^.;]{{0,200}}?\b{_RIVAL})"""
)
# "This restriction applies for a year after termination."
_GOES_ON_RE = _rx(
    r"(?:this|these|the|such|sekatan|larangan) (?:\w+ )?(?:restrictions?|covenants?|undertakings?|obligations?|bans?|prohibitions?|restraints?|clause|sekatan|larangan)\b"
)
# The sale of a business and agreements between partners are the exceptions in the Act.
_MAY_BE_BANNED_RE = _rx(
    r"""goodwill|(?:sale|purchase|acquisition|transfer) of (?:the |its |his |her |their |all |any )?(?:\w+ ){0,2}?(?:business|shares|assets|company)|(?:the|each) sellers?\b|selling shareholders?|partnership|(?:retiring|outgoing|former) partners?
    |waivers?\b|waived?\b|trade ?marks?\b|nama baik|penjualan (?:perniagaan|saham|syarikat)|penjual\b|perkongsian|pekongsi|solicit\w*[^.;]{0,20}?(?:only|sahaja)"""
)

# --- Going to court --------------------------------------------------------------------

_COURT = r"""(?:(?:legal|court|judicial) (?:actions?|proceedings?|process|remed(?:y|ies)|recourse|claims?)|law ?suits?|litigation|actions? (?:at law|in court)|suits?|proceedings? (?:in|before) (?:a|any|the) (?:\w+ )?courts?|(?:to|in|before) (?:a|any|the) courts?(?: of law)?
    |tindakan (?:undang-undang|mahkamah|guaman)|prosiding (?:undang-undang|mahkamah|kehakiman)|(?:ke|di|kepada) (?:mana-mana )?mahkamah|saman)\b"""
_STARTS = r"""(?:bring|commenc\w*|institut\w*|initiat\w*|start|file|tak(?:e|ing)|pursue|maintain|issue|lodge|go|have recourse|resort|seek|refer|challenge|contest|appeal|memulakan|memfailkan|mengambil|membawa|merujuk|mengemukakan|mencabar|pergi)"""
_NO_COURT_RE = _rx(
    rf"""{_NOT} (?:be (?:entitled|permitted|allowed|able) to |have (?:the|any) right to |under any circumstances |in any (?:event|way|circumstances?) |ever |at any time )?(?:{_STARTS}\b[^.;]{{0,80}}? ?{_COURT}|sue\b|menyaman\b)
    |{GIVES_UP} [^.;]{{0,80}}?\b(?:rights?|entitlements?|recourse|hak(?:nya)?)\b[^.;]{{0,60}}?(?:to sue\b|{_COURT}|menyaman\b)
    |(?:has|have|shall have|with) no (?:right|recourse|entitlement) (?:to|of) [^.;]{{0,40}}?(?:sue\b|{_COURT})|no (?:right|recourse) (?:to|before) (?:a|any|the) courts?\b
    |(?:decision|determination|finding|keputusan)\b[^.;]{{0,80}}? (?:shall|may|can|will)?(?: ?not|cannot) be (?:challenged|questioned|reviewed|appealed|contested)[^.;]{{0,40}}? courts?\b
    |keputusan\b[^.;]{{0,80}}? tidak boleh (?:dicabar|dipersoalkan|dirayu)[^.;]{{0,40}}? mahkamah\b|tiada (?:hak|pihak)\b[^.;]{{0,60}}?(?:menyaman\b|{_COURT})"""
)
_COURT_LATER_RE = _rx(
    r"""arbitrat\w*|timbang tara|penimbang tara|until|unless|before (?!any|a |the court)|prior to|except|other than|save (?:for|as|that|where|in)|without (?:first|prior)|pending|(?:more|later) than|within|after|not permitted by law
    |other (?:courts?|jurisdictions?|forums?|venues?)|jurisdiction|elsewhere|objection\w*|inconvenient|venue|immunity|jury|class|collective|representative|winding|bankrupt\w*|insolven\w*|petition\w*|infring\w*|patents?|third part(?:y|ies)|consent|on behalf of
    |settlement|released? claims?|(?:directors?|officers?|shareholders?|affiliates?) (?:personally|individually)|sehingga|melainkan|kecuali|sebelum|selain|bidang kuasa|pihak ketiga"""
)
_PERIOD = rf"(?:(?:a|the) (?:period|term) of )?(?P<{{0}}>{_NUMBER}|an?|se)[ -]?(?:calendar )?(?P<{{0}}_unit>days?|weeks?|months?|years?|hari|minggu|bulan|tahun)\b"
_SUIT = r"(?:actions?|suits?|law ?suits?|proceedings?|litigation|claims?|demand|tindakan|tuntutan|prosiding|saman)"
_BROUGHT = r"(?:brought|commenced|instituted|initiated|started|maintained|asserted|dimulakan|dibawa|diambil)"
_LATE = r"(?:more than|later than|after(?: the (?:expiry|expiration|lapse|end) of)?|beyond|once|lebih daripada|melebihi|selepas|lewat daripada)"
_TIME_TO_SUE_RE = _rx(
    rf"""(?:no|neither|tiada)\b[^.;]{{0,120}}?\b{_SUIT}\b[^.;]{{0,200}}?\b(?:{_BROUGHT}|bring|commence|institute|filed|difailkan)\b[^.;]{{0,160}}?\b{_LATE} {_PERIOD.format("a")}
    |{_SUIT}\b[^.;]{{0,160}}?\b(?:must|shall|may|will|has to|have to|is to|are to|hendaklah|mesti|mestilah|perlu) (?:only |also )?(?:be )?{_BROUGHT}\b[^.;]{{0,100}}?\b(?:within|dalam(?: tempoh| masa)?|no later than|not later than) {_PERIOD.format("b")}
    |{_NOT} (?:be entitled to |have the right to )?(?:bring|commence|institute|initiate|file|sue|memulakan|membawa|memfailkan|menyaman)\b[^.;]{{0,200}}?\b{_LATE} {_PERIOD.format("c")}
    |(?:must|shall|agrees? to|hendaklah|mesti) (?:bring|commence|institute|initiate|sue|memulakan|membawa)\b[^.;]{{0,30}}?\b{_SUIT}\b[^.;]{{0,120}}?\b(?:within|dalam(?: tempoh| masa)?|no later than|not later than) {_PERIOD.format("d")}
    |(?:barred|extinguished|waived|released|lapses?|terhalang|luput)\b[^.;]{{0,40}}? (?:unless|if (?:it is |they are )?not|kecuali|jika tidak)\b[^.;]{{0,120}}?(?:{_BROUGHT}|sues?|suit|filed|dimulakan)\b[^.;]{{0,80}}?\b(?:within|dalam(?: tempoh| masa)?) {_PERIOD.format("e")}"""
)
_NOT_IN_COURT_RE = _rx(
    r"arbitrat\w*|timbang tara|(?:statutes?|period|law) of limitations?|limitation (?:act|period)|third part(?:y|ies)|infring\w*|insur\w*|insuran\w*|akta had masa"
)

# --- Agreed damages ----------------------------------------------------------------------

_NAMED_SUM_RE = _rx(
    r"""liquidated (?:and ascertained )?(?:damages|sums?)|lads?\b|lds?\b|agreed (?:damages|sums?|compensation)|(?:named|fixed|stipulated|pre-agreed) (?:sums?|damages|amounts?)|(?:early )?(?:termination|cancellation|break) (?:fees?|charges?|payments?|sums?)
    |penalt(?:y|ies)|ganti ?rugi (?:jumlah )?(?:tertentu|yang (?:dipersetujui|ditetapkan|ditentukan))|penalti|jumlah (?:yang )?(?:dipersetujui|ditetapkan)"""
)
_NO_DISPUTE_RE = _rx(
    rf"""(?:{_NOT}|waives? (?:any |all |its |the )?rights? to|{GIVES_UP} [^.;]{{0,60}}?|no (?:right|party) (?:to|may|shall)) (?:[\w,]+ ){{0,4}}?(?:(?:challeng|disput|contest|object|question|argu|alleg|contend|plead|defen[cs]e|mempertikai|membantah|mencabar|menyoal|mendakwa|bantahan)\w*|(?:claim|assert)\w* that)[^.;]{{0,160}}?
        \b(?:penalt(?:y|ies)|(?:un)?reasonabl\w*|excessive\w*|extravagant|unconscionable|disproportionate|section 75|s\. ?75|validity|enforceab\w*|amount|sums?|liquidated|penalti|munasabah|berlebihan|kesahan|jumlah|ganti ?rugi)"""
)
_EVEN_UNREASONABLE_RE = _rx(
    r"""(?:payable|due|pays?|paid|dibayar|membayar)\b[^.;]{0,140}?\b(?:even if|even though|although|whether or not|regardless of whether|irrespective of whether|no matter (?:how|whether)|notwithstanding that|walaupun|sama ada|tanpa mengira)\b(?:(?!\b(?:proved|proven|proof|suffered|incurred|dibuktikan|dialami)\b)[^.;]){0,60}?
        (?:unreasonable|excessive|disproportionate|reasonable|(?:exceeds?|greater than|more than|above) (?:the |its |any |our )?(?:actual |real |true )?(?:loss|damage)|tidak munasabah|munasabah|berlebihan|melebihi kerugian)"""
)


def _number(words: str | None) -> float | None:
    if not words:
        return None
    first = words.partition(" (")[0]
    return parse_word_or_numeric_token(first)


def _weekly_hours(low: str, before: str) -> float | None:
    """The normal hours of work a week in a sentence about people at work."""
    if not _WORKER_RE.search(f"{before} {low}") or _NOT_WORK_RE.search(low):
        return None
    hours = [
        n
        for m in _WEEKLY_RE.finditer(low)
        if not _OVERTIME_BEFORE_RE.search(low, 0, m.start())
        and not _WITH_OVERTIME_RE.match(low[m.end() :].lstrip(" ,("))
        and (n := _number(m["a"] or m["b"] or m["c"] or m["d"])) is not None
    ]
    if hours:
        return min(hours) if _AVERAGE_RE.search(low) else max(hours)
    a_day, days = _DAILY_RE.search(low), _DAYS_RE.search(low)
    if a_day and days and not _BREAK_RE.search(low):
        n, m = _number(a_day["n"] or a_day["m"]), _number(days["n"] or days["m"])
        if n is not None and m is not None:
            return n * m
    return None


def _time_to_sue(low: str) -> tuple[str, float] | None:
    """How long a sentence leaves for going to court: in words and in years."""
    if _NOT_IN_COURT_RE.search(low) or not (m := _TIME_TO_SUE_RE.search(low)):
        return None
    group = next(g for g in "abcde" if m[g])
    unit = m[f"{group}_unit"]
    n = 1.0 if m[group] in {"a", "an", "se"} else _number(m[group])
    if n is None:
        return None
    return f"{n:g} {unit}", n * _YEARS[_UNITS.get(unit, unit.rstrip("s"))]


def read_contract_law(whole: list[str], plain: list[str], facts: Facts) -> None:
    """Adds what the sentences say. `whole` still has the parts about wrongs in it."""
    hours = [
        h
        for before, low in zip(["", *plain], plain, strict=False)
        if (h := _weekly_hours(low, before)) is not None
    ]
    if hours:
        facts["weekly_hours"] = max(hours)
    clause = " ".join(plain)
    if _AFTER_THE_END_RE.search(clause) and not _MAY_BE_BANNED_RE.search(clause):
        for i, low in enumerate(plain):
            after = plain[i + 1] if i + 1 < len(plain) else ""
            if _BANNED_RE.search(low) and (
                _AFTER_THE_END_RE.search(low)
                or (_GOES_ON_RE.match(after) and _AFTER_THE_END_RE.search(after))
            ):
                facts["competing_banned_after_end"] = True
    for low in plain:
        if limit := _time_to_sue(low):
            facts["time_to_sue"], facts["time_to_sue_years"] = limit
        elif _NO_COURT_RE.search(low) and not _COURT_LATER_RE.search(clause):
            facts["court_barred"] = True
    for low in whole:
        if _NAMED_SUM_RE.search(low) and (
            _NO_DISPUTE_RE.search(low) or _EVEN_UNREASONABLE_RE.search(low)
        ):
            facts["agreed_damages_beyond_question"] = True


__all__ = ["read_contract_law"]
