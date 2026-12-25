from __future__ import annotations

import hashlib
import re
import threading
from datetime import date
from typing import TYPE_CHECKING, Any, Literal

from lexgraph_lah.core import rules as _rl
from lexgraph_lah.core.clock import today
from lexgraph_lah.ingestion.text_canonicalizer import (
    NUMBER_AGAIN,
    SLA_WORD_NUM_REGEX_ALT,
    canonicalize_legal_text,
    parse_word_or_numeric_token,
)
from lexgraph_lah.middleware.pii_scrubber import scrub_malaysian_pii
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary
from lexgraph_lah.telemetry.tracer import measure_latency_ms

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

ACT_388_SECTION_63_BASIS = (
    "Interpretation Acts 1948 and 1967 [Act 388], s. 63: Where a statute or subsidiary "
    "instrument exists in both the national language (Bahasa Melayu) and English, the "
    "designated authoritative text prevails in the event of any conflict or divergence in legal meaning."
)
_MOD_RES = dict(
    _rl.compile_regex_dsl(r"""
en_ex|\b(?:need\s+not|not\s+(?:be\s+)?(?:required|obliged|obligated)\s+to|no\s+(?:duty|obligation|requirement)\s+to|under\s+no\s+obligation\s+to|exempt(?:ed)?\s+from|shall\s+not\s+be\s+(?:required|obliged|obligated)\s+to)\b
en_pr|\b(?:shall\s+not|shall\s+be\s+no|must\s+not|may\s+not|cannot|prohibited\s+from|no\s+(?:\w+\s+){1,4}shall)\b
en_ob|\b(?:shall|must|is\s+required\s+to|are\s+required\s+to|mandates?|directly\s+bound|is\s+bound\s+to|are\s+bound\s+to)\b
en_pe|\b(?:may|is\s+entitled\s+to|are\s+entitled\s+to|at\s+(?:its|his|her|their)\s+discretion|permitted\s+to)\b
ms_ex|\b(?:(?<!yang\s)tidak\s+(?:perlu|wajib|diwajibkan|dikehendaki)|tiada\s+kewajipan(?:\s+untuk)?|dikecualikan\s+daripada)\b
ms_pr|\b(?:tidak\s+boleh|dilarang|tiada\s+(?:\w+\s+){0,5}boleh|tanpa\s+diskriminasi)\b
ms_ob|\b(?:hendaklah|wajib|mewajibkan|mesti|terikat\s+secara\s+langsung|dikehendaki)\b
ms_pe|\b(?:boleh(?!\s+(?:berlaku|didenda|dihukum|dipenjarakan|menyebabkan|mengakibatkan|dihubungi)\b)|berhak|mengikut\s+budi\s+bicaranya|dibenarkan(?!\s+di\s+bawah))\b
en_pv|\bProvided\s+that\b
ms_pv|\bDengan\s+syarat\s+bahawa\b
rm|\bRM\s*([0-9][0-9,]*(?:\.\d+)?)(?:\s*(million|juta|billion|bilion|thousand|ribu))?\b
sub_n|(?<!\w)\((\d+[A-Za-z]?)\)
sub_a|(?<![A-Za-z0-9.])\(([a-z])\)
""")
)
_UNIT_CANONICAL: dict[str, str] = {
    alias: canon
    for canon, aliases in _rl.parse_kw_dsl("""
minutes|min,mins,minute,minutes,minit
hours|hr,hrs,hour,hours,jam
days|day,days,hari
weeks|week,weeks,minggu
months|month,months,bulan
years|year,years,tahun
""")
    for alias in aliases
}
_RM_MULT = {
    "thousand": 1e3,
    "ribu": 1e3,
    "million": 1e6,
    "juta": 1e6,
    "billion": 1e9,
    "bilion": 1e9,
}
_DEADLINE_RE = re.compile(
    rf"\b(?P<num>\d+(?:\.\d+)?|{SLA_WORD_NUM_REGEX_ALT}){NUMBER_AGAIN}(?:\s*-\s*|\s+)(?:(?:working|calendar|business|hari)\s+)?(?P<unit>mins?|minutes?|minit|hrs?|hours?|days?|weeks?|months?|years?|jam|hari|minggu|bulan|tahun)\b",
    re.IGNORECASE,
)


def _extract_modalities(text: str, lang: Literal["en", "ms"]) -> list[str]:
    found, masked = [], text
    for sfx, label, mask in (
        ("ex", "EXEMPTION", True),
        ("pr", "PROHIBITION", True),
        ("ob", "OBLIGATION", False),
        ("pe", "PERMISSION", False),
    ):
        pat = _MOD_RES[f"{lang}_{sfx}"]
        if pat.search(masked):
            found.append(label)
            if mask:
                masked = pat.sub(f" __{label[:4]}__ ", masked)
    return found


def _extract_deadlines(text: str) -> set[tuple[float, str]]:
    out: set[tuple[float, str]] = set()
    for m in _DEADLINE_RE.finditer(text):
        q, u = (
            parse_word_or_numeric_token(m.group("num")),
            _UNIT_CANONICAL.get(m.group("unit").lower()),
        )
        if q is not None and u is not None:
            out.add((q, u))
    return out


def _extract_rm_penalties(text: str) -> set[float]:
    out: set[float] = set()
    for m in _MOD_RES["rm"].finditer(text):
        try:
            out.add(
                float(m.group(1).replace(",", ""))
                * _RM_MULT.get((m.group(2) or "").strip().lower(), 1.0)
            )
        except ValueError:
            continue
    return out


def _extract_subclauses(text: str, lang: Literal["en", "ms"]) -> set[str]:
    mk = {f"({m.group(1).upper()})" for m in _MOD_RES["sub_n"].finditer(text)}
    mk.update(f"({m.group(1).lower()})" for m in _MOD_RES["sub_a"].finditer(text))
    if _MOD_RES[f"{lang}_pv"].search(text):
        mk.add("PROVISO")
    return mk


def _inline_span(
    sid: str, act_no: str, sec: str, lang: str, text: str
) -> _d.SourceSpan:
    dig = hashlib.sha256(text.encode("utf-8")).hexdigest()
    end = max(1, len(text))
    return _d.SourceSpan(
        span_id=sid,
        doc_id=f"{act_no or 'INLINE'}-{lang}",
        act_number=act_no or "INLINE",
        section_id=sec or "SEC-1",
        canonical_citation=f"{act_no or 'Inline Provision'} {sec}".strip(),
        language=lang,
        pdf_page=1,
        start_char=0,
        end_char=end,
        char_offset_start=0,
        char_offset_end=end,
        content_sha256=dig,
        sha256_hash=dig,
        text=text,
    )


def _fmt_dl(items: set[tuple[float, str]]) -> str:
    return (
        "none"
        if not items
        else ", ".join(
            f"{int(v) if v.is_integer() else v:g} {u}" for v, u in sorted(items)
        )
    )


def _fmt_rm(amounts: set[float]) -> str:
    return (
        "none"
        if not amounts
        else ", ".join(
            f"RM {int(v):,}" if v.is_integer() else f"RM {v:,.2f}"
            for v in sorted(amounts)
        )
    )


def _excerpt(text: str, limit: int = 220) -> str:
    c = text.strip()
    return c if len(c) <= limit else c[: limit - 3].rstrip() + "..."


_BI_CACHE_LOCK = threading.RLock()
_BI_PAIR_CACHE: dict[tuple[Any, ...], _d.BilingualDivergenceReport] = {}


def audit_bilingual_pair(
    en_node: _d.StatutoryNode | None,
    bm_node: _d.StatutoryNode | None,
    authoritative_node_id: str | None = None,
    authoritative_language: str | None = None,
    as_of_date: date | None = None,
    provision_id: str | None = None,
    act_name: str = "",
    act_number: str = "",
    section_code: str = "",
    en_text: str | None = None,
    bm_text: str | None = None,
) -> _d.BilingualDivergenceReport:
    """Deterministic zero-token Act 388 s. 63 Bilingual Divergence Critic."""
    eff_d = as_of_date or today()
    bck: tuple[Any, ...] | None = (
        (
            en_node.node_id if en_node else "",
            en_node.content_hash if en_node else "",
            bm_node.node_id if bm_node else "",
            bm_node.content_hash if bm_node else "",
            authoritative_node_id,
            authoritative_language,
            eff_d,
            provision_id,
            act_name,
            act_number,
            section_code,
        )
        if en_text is None and bm_text is None and (en_node or bm_node)
        else None
    )
    if bck is not None:
        with _BI_CACHE_LOCK:
            if (bhit := _BI_PAIR_CACHE.get(bck)) is not None:
                return _d.BilingualDivergenceReport.model_construct(
                    **{**bhit.__dict__, "issues": list(bhit.issues)}
                )
    with measure_latency_ms() as elapsed:
        en_t = canonicalize_legal_text(
            en_node.text
            if en_node
            else (
                scrub_malaysian_pii(en_text).masked_text if en_text is not None else ""
            )
        )
        bm_t = canonicalize_legal_text(
            bm_node.text
            if bm_node
            else (
                scrub_malaysian_pii(bm_text).masked_text if bm_text is not None else ""
            )
        )
        r_name = (
            (en_node.act_name if en_node else None)
            or (bm_node.act_name if bm_node else None)
            or act_name
            or "Malaysian Statutory Provision"
        )
        r_num = (
            (en_node.act_number if en_node else None)
            or (bm_node.act_number if bm_node else None)
            or act_number
            or "STATUTE"
        )
        r_sec = (
            (en_node.section_code if en_node else None)
            or (bm_node.section_code if bm_node else None)
            or section_code
            or "SEC-1"
        )
        r_pid = (
            provision_id
            or (en_node.node_id if en_node else None)
            or (bm_node.node_id if bm_node else None)
            or f"{r_num}-{r_sec}"
        )
        if authoritative_language is not None:
            auth_l: Literal["ms", "en"] = (
                "ms" if authoritative_language.lower() in {"ms", "bm"} else "en"
            )
        elif (
            bm_node
            and bm_node.authoritative_language
            and not (en_node and en_node.authoritative_language)
        ):
            auth_l = "ms"
        elif (
            en_node
            and en_node.authoritative_language
            and not (bm_node and bm_node.authoritative_language)
        ):
            auth_l = "en"
        elif (
            authoritative_node_id
            and bm_node
            and authoritative_node_id == bm_node.node_id
        ):
            auth_l = "ms"
        elif (
            authoritative_node_id
            and en_node
            and authoritative_node_id == en_node.node_id
        ):
            auth_l = "en"
        else:
            auth_l = "ms" if bm_node or bm_t else "en"
        auth_nid = authoritative_node_id or (
            (bm_node.node_id if bm_node else "BM-TEXT")
            if auth_l == "ms"
            else (en_node.node_id if en_node else "EN-TEXT")
        )
        auth_lbl = "Bahasa Melayu (National Language)" if auth_l == "ms" else "English"
        en_sp = (
            list(en_node.source_spans)
            if en_node and en_node.source_spans
            else (
                [_inline_span("SPAN-INLINE-EN", r_num, r_sec, "en", en_t)]
                if en_t.strip()
                else []
            )
        )
        bm_sp = (
            list(bm_node.source_spans)
            if bm_node and bm_node.source_spans
            else (
                [_inline_span("SPAN-INLINE-BM", r_num, r_sec, "ms", bm_t)]
                if bm_t.strip()
                else []
            )
        )
        en_m = _extract_modalities(en_t, "en") if en_t.strip() else []
        bm_m = _extract_modalities(bm_t, "ms") if bm_t.strip() else []
        issues: list[_d.BilingualDivergenceIssue] = []

        if not en_t.strip() or not bm_t.strip():
            status: Literal[
                "ALIGNED", "DIVERGENCE_DETECTED", "SINGLE_LANGUAGE_ONLY"
            ] = "SINGLE_LANGUAGE_ONLY"
            sp_p = f"Single-language provision ({r_pid}); no paired translation available for Act 388 s. 63 cross-check. Authoritative: {auth_lbl}."
            sp_r = f"Only one language version was found for {r_num} {r_sec}."
            tid = "act388-single-lang"
        else:
            es, bs, soft = set(en_m), set(bm_m), {"PERMISSION", "EXEMPTION"}

            def _iss(
                sfx: str,
                dt: Literal[
                    "DEONTIC_MODALITY_MISMATCH",
                    "NUMERIC_DEADLINE_DISCREPANCY",
                    "PENALTY_CEILING_DISCREPANCY",
                    "MISSING_SUBCLAUSE",
                ],
                sev: _d.RiskSeverity,
                auth: str,
                pr: str,
                rk: str,
            ) -> None:
                issues.append(
                    _d.BilingualDivergenceIssue(
                        issue_id=f"DIV-{sfx}-{r_sec}",
                        divergence_type=dt,
                        severity=sev,
                        en_excerpt=_excerpt(en_t),
                        bm_excerpt=_excerpt(bm_t),
                        en_span_id=en_sp[0].span_id if en_sp else None,
                        bm_span_id=bm_sp[0].span_id if bm_sp else None,
                        authoritative_resolution=auth,
                        practitioner_note=pr,
                        rakyat_note=rk,
                    )
                )

            if (
                (
                    ({"OBLIGATION", "PROHIBITION"} & es)
                    and (soft & bs)
                    and not (soft & es)
                )
                or (
                    ({"OBLIGATION", "PROHIBITION"} & bs)
                    and (soft & es)
                    and not (soft & bs)
                )
            ) or (es and bs and es.isdisjoint(bs)):
                _iss(
                    "MODALITY",
                    "DEONTIC_MODALITY_MISMATCH",
                    _d.RiskSeverity.HIGH,
                    f"Under Act 388 s. 63, the {auth_lbl} text ({auth_nid}) governs: apply {bm_m if auth_l == 'ms' else en_m} modality.",
                    f"Deontic modality conflict between EN {en_m} and BM {bm_m}. Pursuant to Act 388 s. 63, {auth_lbl} ({auth_nid}) prevails.",
                    f"The English and Bahasa Melayu versions disagree on whether this rule is mandatory or optional. Under Malaysian law (Act 388), the {auth_lbl} wording applies.",
                )
            if (ed := _extract_deadlines(en_t)) != (bd := _extract_deadlines(bm_t)):
                eds, bds = _fmt_dl(ed), _fmt_dl(bd)
                _iss(
                    "DEADLINE",
                    "NUMERIC_DEADLINE_DISCREPANCY",
                    _d.RiskSeverity.HIGH,
                    f"Under Act 388 s. 63, {auth_lbl} ({auth_nid}) governs time/numeric bounds: EN=[{eds}] vs BM=[{bds}].",
                    f"Timeframe/numeric mismatch detected: EN specifies [{eds}] while BM specifies [{bds}]. Follow {auth_lbl} ({auth_nid}).",
                    f"The English ({eds}) and Bahasa Melayu ({bds}) versions state different time limits. The {auth_lbl} rule counts.",
                )
            if (er := _extract_rm_penalties(en_t)) != (
                br := _extract_rm_penalties(bm_t)
            ):
                ers, brs = _fmt_rm(er), _fmt_rm(br)
                _iss(
                    "PENALTY",
                    "PENALTY_CEILING_DISCREPANCY",
                    _d.RiskSeverity.CRITICAL,
                    f"Under Act 388 s. 63, {auth_lbl} ({auth_nid}) governs statutory fine ceiling: EN=[{ers}] vs BM=[{brs}].",
                    f"Monetary penalty ceiling discrepancy: EN states [{ers}] vs BM [{brs}]. {auth_lbl} text prevails under Act 388 s. 63.",
                    f"The maximum fine differs between English ({ers}) and Bahasa Melayu ({brs}). The {auth_lbl} limit applies.",
                )
            if (eu := _extract_subclauses(en_t, "en")) != (
                bu := _extract_subclauses(bm_t, "ms")
            ):
                mib, mie = sorted(eu - bu), sorted(bu - eu)
                _iss(
                    "SUBCLAUSE",
                    "MISSING_SUBCLAUSE",
                    _d.RiskSeverity.HIGH,
                    f"Under Act 388 s. 63, rely on {auth_lbl} ({auth_nid}); missing_in_bm={mib}, missing_in_en={mie}.",
                    f"Structural sub-clause mismatch between paired texts (EN only: {mib or 'none'}; BM only: {mie or 'none'}).",
                    f"One language version contains an extra sub-section or proviso that is missing from the translation. Follow the {auth_lbl} version.",
                )
            status = "DIVERGENCE_DETECTED" if issues else "ALIGNED"
            tid = f"act388-{r_sec.lower()}"
            sp_p = (
                (
                    f"ACT 388 DIVERGENCE ({len(issues)} issue(s)) in {r_num} {r_sec}: "
                    + "; ".join(i.divergence_type for i in issues)
                    + f". Authoritative precedence: {auth_lbl} ({auth_nid}) under Act 388 s. 63."
                )
                if issues
                else f"ACT 388 ALIGNED: EN ({en_m or ['STATEMENT']}) and BM ({bm_m or ['STATEMENT']}) texts for {r_num} {r_sec} match across deontic modality, deadlines, penalties, and sub-clauses. Authoritative: {auth_lbl} ({auth_nid})."
            )
            sp_r = (
                f"Warning: {len(issues)} difference(s) found between English and Bahasa Melayu for {r_num} {r_sec}. Under Malaysian law, the {auth_lbl} version governs."
                if issues
                else f"Aligned: Both English and Bahasa Melayu versions of {r_num} {r_sec} say the same thing. Authoritative text: {auth_lbl}."
            )
    rep = _d.BilingualDivergenceReport(
        provision_id=r_pid,
        act_name=r_name,
        act_number=r_num,
        section_code=r_sec,
        as_of_date=eff_d,
        authoritative_language=auth_l,
        authoritative_node_id=auth_nid,
        act_388_authority_basis=ACT_388_SECTION_63_BASIS,
        alignment_status=status,
        has_divergence=bool(issues),
        en_node_id=en_node.node_id if en_node else None,
        bm_node_id=bm_node.node_id if bm_node else None,
        en_source_spans=en_sp,
        bm_source_spans=bm_sp,
        detected_en_modalities=en_m,
        detected_bm_modalities=bm_m,
        issues=issues,
        summary_practitioner=sp_p,
        summary_rakyat=sp_r,
        telemetry=compute_telemetry_summary(0, 0, elapsed[0], 0, True, trace_id=tid),
        disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
    )
    if bck is not None:
        with _BI_CACHE_LOCK:
            if len(_BI_PAIR_CACHE) >= 512:
                _BI_PAIR_CACHE.pop(next(iter(_BI_PAIR_CACHE)))
            _BI_PAIR_CACHE[bck] = rep
        return _d.BilingualDivergenceReport.model_construct(
            **{**rep.__dict__, "issues": list(rep.issues)}
        )
    return rep


def audit_bilingual_divergence(
    node_id: str | None = None,
    as_of_date: date | None = None,
    store: TemporalGraphStore | None = None,
    en_text: str | None = None,
    bm_text: str | None = None,
    authoritative_language: str | None = None,
    act_name: str = "",
    act_number: str = "",
    section_code: str = "",
) -> _d.BilingualDivergenceReport:
    """Audits a `TemporalGraphStore` pair by `node_id` or explicit `en_text`/`bm_text` at 0 tokens."""
    if node_id:
        if store is None:
            from lexgraph_lah.graph.temporal_store import get_default_temporal_store

            store = get_default_temporal_store()
        tid = node_id
        if as_of_date is not None and node_id in store.nodes:
            tid = next(
                (
                    lid
                    for lid in store._collect_lineage_node_ids(node_id)
                    if store._is_node_valid_on(store.nodes[lid], as_of_date)
                ),
                node_id,
            )
        if (pair := store.get_bilingual_pair(tid)) is None:
            raise KeyError(
                f"Statutory node '{node_id}' not found in TemporalGraphStore."
            )
        return audit_bilingual_pair(
            pair.en_node,
            pair.bm_node,
            pair.authoritative_node_id,
            authoritative_language,
            as_of_date or today(),
            tid,
            pair.act_name,
            pair.act_number,
            pair.section_code,
        )
    if not en_text and not bm_text:
        raise ValueError("Provide either 'node_id' or paired 'en_text'/'bm_text'.")
    return audit_bilingual_pair(
        None,
        None,
        None,
        authoritative_language,
        as_of_date or today(),
        f"{act_number or 'INLINE'}-{section_code or 'SEC-1'}",
        act_name or "Inline Bilingual Comparison",
        act_number or "ACT-388-CHECK",
        section_code or "SEC-1",
        en_text,
        bm_text,
    )
