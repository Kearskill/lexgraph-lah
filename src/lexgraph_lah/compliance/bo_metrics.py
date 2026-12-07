"""Zero-token metric extractor & Act 388 s. 54 e-BOS calculator for Act 777 Div. 8A."""

from __future__ import annotations

import re
from datetime import date, timedelta
from typing import Any, Literal

from lexgraph_lah.ingestion.text_canonicalizer import canonicalize_legal_text

_NEG_GUARD_RE = re.compile(
    r"\b(?:prohibit(?:ed)?|shall\s+not|must\s+not|invalid|forbidden|not\s+permitted|"
    r"dilarang|tidak\s+boleh|tidak\s+dibenarkan|shall\s+disclose\s+ultimate)\b",
    re.IGNORECASE,
)
_PCT_RE = re.compile(r"\b(\d+(?:\.\d+)?)\s*%(?:\s|$|[^\w])")
_NOMINEE_SHIELD_RE = re.compile(
    r"\b(?:corporate\s+nominee\s+(?:shield|only|arrangement)|nominee\s+shareholder\s+only|"
    r"need\s+not\s+disclose\s+(?:ultimate\s+)?natural[\s-]+person|"
    r"conceal\s+beneficial\s+owner|bearer\s+share|layered\s+offshore\s+(?:entity|trust)|"
    r"penama\s+korporat\s+sahaja|tidak\s+perlu\s+mendedahkan\s+(?:pemunya|orang\s+sebenar))\b",
    re.IGNORECASE,
)
_TBL_NOMINEE_ROW_RE = re.compile(
    r"\b(?:nominee|penama|trustee|offshore\s+holding|bearer)\b", re.IGNORECASE
)
_TBL_OPAQUE_RE = re.compile(
    r"\b(?:undisclosed|withheld|not\s+disclosed|nominee\s+only|n/a|none|tiada)\b",
    re.IGNORECASE,
)
_TBL_DISCLOSED_NAT_RE = re.compile(
    r"(?:\[MYKAD_|natural\s+person:|orang\s+sebenar:)", re.IGNORECASE
)
_EBOS_DAYS_RE = re.compile(
    r"(?:e-?bos|beneficial\s+owner(?:ship)?(?:\s+register)?|register\s+of\s+beneficial|"
    r"daftar\s+pemunya\s+benefisial|s\.?\s*60b|ssm|mbrs)[^.\n]{0,110}?\b(\d+)\s*(?:days?|hari)\b",
    re.IGNORECASE,
)
_BO_RET_YEARS_RE = re.compile(
    r"(?:beneficial\s+owner|bo\s+record|bo\s+register|pemunya\s+benefisial|s\.?\s*60b)"
    r"[^.\n]{0,110}?\b(\d+)\s*(?:years?|tahun)\b",
    re.IGNORECASE,
)
_BO_WARRANTY_RE = re.compile(
    r"\b(?:section\s*60[cd]|s\.?\s*60[cd]|bo\s+change[\s-]+of[\s-]+control\s+warranty|"
    r"bilateral\s+beneficial\s+ownership\s+notice|self[\s-]+notif(?:y|ication)\s+(?:within\s+14\s+days|under\s+s\.?\s*60d)|"
    r"disclose\s+ultimate\s+natural[\s-]+person\s+beneficial\s+owner|"
    r"notis\s+penzahiran\s+pemunya\s+benefisial)\b",
    re.IGNORECASE,
)
_BO_EXCLUDED_RE = re.compile(
    r"\b(?:waiv(?:e|es|ed)|exclud(?:e|es|ed)|disclaim(?:s|ed)?|no\s+obligation\s+to\s+(?:issue|deliver|notify))\b"
    r"[^.\n]{0,80}\b(?:60[cd]|beneficial\s+owner(?:ship)?\s+(?:notice|disclosure|warranty)|"
    r"bo\s+change[\s-]+of[\s-]+control|pemunya\s+benefisial)\b",
    re.IGNORECASE,
)
_BO_CTX_RE = re.compile(
    r"\b(?:beneficial\s+owner(?:ship)?|pemunya\s+benefisial|corporate\s+guarantee|"
    r"jaminan\s+korporat|shareholding|joint\s+venture|e-?bos|mbrs|act\s*777|a1701|60[a-e])\b",
    re.IGNORECASE,
)
_BO_EXEMPT_CLAIM_RE = re.compile(
    r"\b(?:exempt\s+from\s+division\s*8a|exempt\s+from\s+act\s*777\s+bo|dikecualikan\s+daripada\s+bahagian\s*8a)\b",
    re.IGNORECASE,
)


def compute_ebos_deadline_s54(
    trigger_date: date,
    *,
    days: int = 14,
    public_holidays: set[date] | None = None,
    state_weekend: Literal["sat_sun", "fri_sat"] = "sat_sun",
) -> dict[str, Any]:
    """Computes SSM e-BOS deadline applying Act 388 s. 54 holiday rollover."""
    raw_due = trigger_date + timedelta(days=days)
    due = raw_due
    weekend_days = {5, 6} if state_weekend == "sat_sun" else {4, 5}
    holidays = public_holidays or set()
    while due.weekday() in weekend_days or due in holidays:
        due += timedelta(days=1)
    return {
        "trigger_date": trigger_date.isoformat(),
        "raw_due_date": raw_due.isoformat(),
        "effective_due_date": due.isoformat(),
        "rolled_over": due != raw_due,
        "rollover_days": (due - raw_due).days,
        "statutory_citation": "Interpretation Acts 1948 and 1967 [Act 388] s. 54",
        "span_ids": ["SPAN-ACT-388-SEC-54-V1"],
    }


def extract_bo_metrics(
    text: str, table_rows: list[list[str]] | None = None
) -> dict[str, float | str | bool]:
    """Extracts Act 777 Div. 8A BO metrics from prose and `<w:tbl>` shareholding rows."""
    canon = canonicalize_legal_text(text)
    metrics: dict[str, float | str | bool] = {}
    rows: list[str] = [" | ".join(str(c) for c in r) for r in (table_rows or []) if r]
    rows.extend(ln for ln in canon.splitlines() if "|" in ln)

    max_pct = 0.0
    for row in rows:
        rc = canonicalize_legal_text(row)
        pcts = [float(m.group(1)) for m in _PCT_RE.finditer(rc)]
        if pcts:
            max_pct = max(max_pct, max(pcts))
        if pcts and max(pcts) >= 20.0 and _TBL_NOMINEE_ROW_RE.search(rc):
            has_nat = bool(_TBL_DISCLOSED_NAT_RE.search(rc))
            if _TBL_OPAQUE_RE.search(rc) or (
                not has_nat and not _NEG_GUARD_RE.search(rc)
            ):
                metrics["bo_nominee_shield"] = True

    for m in _PCT_RE.finditer(canon):
        win = canon[max(0, m.start() - 40) : min(len(canon), m.end() + 40)].lower()
        if any(k in win for k in ("share", "voting", "equity", "beneficial", "saham")):
            max_pct = max(max_pct, float(m.group(1)))
    if max_pct > 0.0:
        metrics["bo_shareholding_max_pct"] = max_pct

    nom_m = _NOMINEE_SHIELD_RE.search(canon)
    if nom_m:
        win = canon[max(0, nom_m.start() - 50) : min(len(canon), nom_m.end() + 30)]
        if not _NEG_GUARD_RE.search(win):
            metrics["bo_nominee_shield"] = True
    ebos_days = [float(m.group(1)) for m in _EBOS_DAYS_RE.finditer(canon)]
    if ebos_days:
        metrics["ebos_lodgement_max_days"] = max(ebos_days)
    ret_years = [float(m.group(1)) for m in _BO_RET_YEARS_RE.finditer(canon)]
    if ret_years:
        metrics["bo_retention_min_years"] = min(ret_years)
    if _BO_WARRANTY_RE.search(canon) and not _BO_EXCLUDED_RE.search(canon):
        metrics["bo_disclosure_warranty_present"] = True
    if _BO_EXCLUDED_RE.search(canon):
        metrics["bo_disclosure_excluded"] = True
    if _BO_EXEMPT_CLAIM_RE.search(canon) and "minister" not in canon.lower():
        metrics["bo_unilateral_exemption_claim"] = True
    if _BO_CTX_RE.search(canon):
        metrics["bo_relevant_instrument"] = True
    return metrics


def span_ids_for_nodes(store: Any, nids: list[str]) -> list[str]:
    """Collects unique SourceSpan IDs for statutory node IDs."""
    return list(
        dict.fromkeys(
            sp.span_id
            for nid in nids
            if (node := store.nodes.get(nid)) is not None
            for sp in node.source_spans
        )
    )


__all__ = ["compute_ebos_deadline_s54", "extract_bo_metrics", "span_ids_for_nodes"]
