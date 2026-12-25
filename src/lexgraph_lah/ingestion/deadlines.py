"""Reads deadlines ("within 24 hours", "dalam tempoh tujuh hari") from a clause (EN and BM)."""

from __future__ import annotations

import functools
import re

from lexgraph_lah.core import rules as _rl
from lexgraph_lah.ingestion.text_canonicalizer import (
    NUMBER_AGAIN,
    SLA_WORD_NUM_REGEX_ALT,
    canonicalize_legal_text,
    parse_word_or_numeric_token,
)

_RX = dict(
    _rl.compile_regex_dsl(
        r"""
defer_fl|(?:\b(?:shall\s+not\s+be\s+(?:required|obliged|obligated)|not\s+(?:be\s+)?(?:required|obliged|obligated)\s+to\s+(?:notify|report|disclose|escalate|provide|inform)|need\s+not\s+(?:notify|report|disclose|provide|inform)|no\s+(?:duty|obligation|requirement)\s+to\s+(?:notify|report|disclose|inform)|under\s+no\s+obligation\s+to\s+(?:notify|report|disclose)|exempt(?:ed)?\s+from\s+(?:notifying|reporting)|shall\s+not\s+(?:notify|report))\b[^;\n]{0,95}(?:\b(?:earlier\s+than|before|prior\s+to|sooner\s+than|less\s+than|within|until)\b)?|\b(?:tidak\s+(?:perlu|wajib|diwajibkan|dikehendaki)|tiada\s+kewajipan(?:\s+untuk)?|dikecualikan\s+daripada)\b[^;\n]{0,95}(?:\b(?:sebelum|kurang\s+daripada|lebih\s+awal\s+daripada|dalam\s+tempoh)\b)?|\b(?:not\s+earlier\s+than|no\s+earlier\s+than|no\s+sooner\s+than|not\s+sooner\s+than|not\s+less\s+than|only\s+after|earliest\s+(?:after|at)|minimum\s+(?:waiting\s+)?(?:period|delay)\s+of|tidak\s+lebih\s+awal\s+daripada|hanya\s+selepas|sekurang-kurangnya\s+selepas))$
asp_sla|\b(?:endeavou?r(?:s|ing)?(?:\s+to)?|strive(?:s|ing)?\s+to|aim(?:s|ing)?\s+(?:to|for)|as\s+a\s+(?:non-binding\s+)?(?:target|goal)|(?:target|goal|preference)\s+(?:of|is)|prefer(?:s|ably)?|ideally|commercially\s+reasonable\s+efforts?|best\s+(?:reasonable\s+)?efforts?|non-binding|where\s+practicable|sasaran|berusaha\s+untuk|sebaik-baiknya)\b
abbr_dot|(?:^|[^a-z])(?:s|sec|cl|art|no|reg|para|p\.u)$
stat_pre|(?:rmit|nacsa|pdpa|act\s*\d+|section\s*\d+|sec\.?\s*\d+|s\.\s*\d+(?:\.\d+)*|p\.u\.\s*\([ab]\)\s*[\d/]+)\s*\($
stat_post|(?:statutory|regulatory)\s+window\b
stat_comm|\b(?:commissioner|pesuruhjaya)\b[^.;\n]{0,25}$
stat_under|\b(?:under\s+(?:act|pdpa|section|sec|s\.|akta)|statutory)\b
stat_enab|\b(?:so\s+(?:data\s+user|controller|client)|to\s+enable|to\s+allow|and\s+preserve)\b
non_sla_h|\b(?:uin|myinvois|e-?invoi(?:ce|s)|invois|cancel(?:lation)?|pembatalan|retention|backup|uptime|maintenance|cooling-?off)\b
non_br_d|\b(?:retain|retention|stor(?:e|age)|terminat\w*|renew\w*|audit\s+notice|invoice|billing|payment|stamp|cooling-?off)\b
incident|\b(?:breach\w*|incident\w*|kebocoran|insiden|pelanggaran)\b
br_d|\b(?:notify|notification|breach|incident|kebocoran|insiden|pemberitahuan|memaklumkan)\b
follow_up|^(?:of|after|from|following|selepas|dari(?:pada)?)\s+(?:\w+\s+){0,3}?(?:notifications?|notices?|notis|pemberitahuan)\b
"""
    )
)
DEFER_FLOOR_RE = _RX["defer_fl"]
_SLA_NUM_PAT = rf"\b(?P<num>\d+(?:\.\d+)?|{SLA_WORD_NUM_REGEX_ALT}){NUMBER_AGAIN}"
HOURS_RE = re.compile(
    rf"{_SLA_NUM_PAT}(?:\s*-\s*|\s+)(?:hour|hours|hr|hrs|jam)\b", re.IGNORECASE
)
DAYS_RE = re.compile(
    rf"{_SLA_NUM_PAT}(?:\s*-\s*|\s+)(?:business\s+days?|calendar\s+days?|working\s+days?|days?|hari\s+bekerja|hari)\b",
    re.IGNORECASE,
)
_REPORT_KWS = (
    "full report",
    "comprehensive report",
    "post-incident",
    "forensic",
    "root-cause",
    "root cause",
    "written report",
    "detailed report",
    "final report",
    "supplementary information",
    "supplementary report",
    "further information",
    "additional information",
    "laporan penuh",
    "laporan lengkap",
    "laporan terperinci",
    "laporan susulan",
    "laporan forensik",
    "laporan bertulis",
    "maklumat tambahan",
)
# "Full incident report", "laporan insiden penuh".
_REPORT_RE = re.compile(
    r"\b(?:full|comprehensive|complete|detailed|written|final)\s+(?:\w+\s+){1,2}reports?\b"
    r"|\blaporan\s+(?:\w+\s+){1,2}(?:penuh|lengkap|terperinci|bertulis|akhir)\b"
)


def _is_about_report(low: str) -> bool:
    return _rl.has_any(low, _REPORT_KWS) or bool(_REPORT_RE.search(low))


def _local_sla_window(low: str, start: int, end: int) -> tuple[str, str]:
    pre_r = low[max(0, start - 160) : start]
    cut = max(pre_r.rfind(";"), pre_r.rfind("\n"))
    pos = pre_r.rfind(". ")
    while pos != -1 and pos > cut:
        if _RX["abbr_dot"].search(pre_r[:pos].rstrip()):
            pos = pre_r.rfind(". ", 0, pos)
            continue
        cut = pos + 1
        break
    pre = pre_r[cut + 1 :].strip() if cut >= 0 else pre_r.strip()
    post_r = low[end : min(len(low), end + 55)]
    pcut = len(post_r)
    for sep in (";", "\n", ". "):
        if (
            (i := post_r.find(sep)) != -1
            and i < pcut
            and not (sep == ". " and _RX["abbr_dot"].search(post_r[:i].rstrip()))
        ):
            pcut = i
    return pre, post_r[:pcut].strip()


def _is_for_something_else(others: str, pre: str, post: str) -> bool:
    """True when a period belongs to an e-invoice, a backup or the like, not an incident.

    The word closest before the period decides: "... issue e-invoices and report a data
    breach within 96 hours" is about the breach.
    """
    last = max((m.start() for m in _RX[others].finditer(pre)), default=-1)
    incident = max((m.start() for m in _RX["incident"].finditer(pre)), default=-1)
    if incident > last:
        return False
    return last >= 0 or bool(_RX[others].search(post))


def _classify_sla_match(
    low: str, m: re.Match[str], val_h: float
) -> tuple[bool, bool, bool]:
    pre, post = _local_sla_window(low, m.start(), m.end())
    if _RX["defer_fl"].search(pre.rstrip()):
        return True, False, False
    is_st = val_h <= 72.0 and bool(
        _RX["stat_pre"].search(pre[-55:])
        or _RX["stat_post"].search(post[:35])
        or (
            _RX["stat_comm"].search(pre[-55:])
            and (_RX["stat_under"].search(post[:40]) or _RX["stat_enab"].search(pre))
        )
    )
    return False, bool(_RX["asp_sla"].search(f"{pre} {post[:28]}")), is_st


@functools.lru_cache(maxsize=512)
def extract_numeric_sla_from_text(text: str) -> tuple[float | None, float | None]:
    """Extracts `(incident_notice_hours, full_report_days)` supporting EN/BM digits, word-numbers, and deferral floors."""
    low = canonicalize_legal_text(text).lower()
    fl_h, op_h, asp_h, st_h = list[float](), list[float](), list[float](), list[float]()
    for m in HOURS_RE.finditer(low):
        if (v := parse_word_or_numeric_token(m.group("num"))) is None:
            continue
        is_f, is_a, is_s = _classify_sla_match(low, m, v)
        if not is_f and _is_for_something_else(
            "non_sla_h", *_local_sla_window(low, m.start(), m.end())
        ):
            continue
        (fl_h if is_f else st_h if is_s else asp_h if is_a else op_h).append(v)
    nh = (
        max(fl_h)
        if fl_h
        else max(op_h)
        if op_h
        else max(asp_h)
        if asp_h
        else min(st_h)
        if st_h
        else None
    )
    fl_r, op_r, asp_r, fb_d, op_d = (
        list[float](),
        list[float](),
        list[float](),
        list[float](),
        list[float](),
    )
    dms = [
        (dm, vd)
        for dm in DAYS_RE.finditer(low)
        if (vd := parse_word_or_numeric_token(dm.group("num"))) is not None
    ]
    for dm, vd in dms:
        pre, post = _local_sla_window(low, dm.start(), dm.end())
        lw = f"{pre} {post}"
        is_f, is_a, _ = _classify_sla_match(low, dm, vd * 24.0)
        # A period that runs from the first notice is for what follows it.
        if _is_about_report(lw) or _RX["follow_up"].search(post):
            (fl_r if is_f else asp_r if is_a else op_r).append(vd)
        elif not _is_for_something_else("non_br_d", pre, post):
            if is_f:
                fl_h.append(vd * 24.0)
            elif not is_a:
                (op_d if _RX["br_d"].search(lw) else fb_d).append(vd * 24.0)
    nh = (
        max(fl_h)
        if fl_h
        else max([*op_h, *op_d])
        if (op_h or op_d)
        else max(asp_h)
        if asp_h
        else max(fb_d)
        if (fb_d and nh is None)
        else min(st_h)
        if (st_h and nh is None)
        else nh
    )
    rd = (
        max(fl_r)
        if fl_r
        else max(op_r)
        if op_r
        else max(asp_r)
        if asp_r
        else min(vd for _, vd in dms)
        if (
            dms
            and _rl.has_any(low, ("full report", "laporan penuh", "written report"))
            and not fl_h
        )
        else None
    )
    return (
        0.5 if nh is None and _rl.has_any(low, ("immediately", "dengan segera")) else nh
    ), rd
