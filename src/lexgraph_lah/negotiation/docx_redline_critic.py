"""Zero-token counterparty OOXML track-changes & comment-thread negotiation critic."""

from __future__ import annotations

import difflib
import hashlib
import io
import re
import uuid
import zipfile
from dataclasses import dataclass, field
from datetime import date
from typing import TYPE_CHECKING, Literal, NamedTuple

from lxml import etree

from lexgraph_lah.compliance.clause_checks import clause_issues
from lexgraph_lah.compliance.clause_edits import (
    addition,
    edits_for,
    edits_where,
    locate,
    merge,
    period_wording,
    sentence_at,
)
from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.compliance.sectors import applicable_regimes
from lexgraph_lah.core import ooxml as _ox
from lexgraph_lah.core.clock import today
from lexgraph_lah.core.ooxml_edit import NO_WORDS, body_paragraphs, text_changes
from lexgraph_lah.core.rules import (
    compute_envelope_state_hash,
    has_any,
    record_zero_token_attestation,
    span_ids_for,
)
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver, normalize_regimes
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.clause_facts import (
    clause_metrics,
    mentions_personal_data,
    overrides_and_weakens,
    protections,
)
from lexgraph_lah.ingestion.clause_split import clause_name
from lexgraph_lah.ingestion.contract_ast import build_contract_ast, narrowed_term
from lexgraph_lah.ingestion.deadlines import extract_numeric_sla_from_text
from lexgraph_lah.ingestion.text_canonicalizer import (
    canonicalize_legal_text,
    in_language_of,
    is_malay,
)
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    ReversiblePIIVault,
    default_pii_session_store,
)
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.schemas.citation import short_citation, without_own_numbers
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    default_attestation_ledger,
)
from lexgraph_lah.security.doc_firewall import (
    ZipBombError,
    sanitize_docx_bytes,
    scan_document_security,
)
from lexgraph_lah.telemetry.tracer import measure_latency_ms

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_W_NS = f"{{{_ox.W_URI}}}"
_W15_NS = "{http://schemas.microsoft.com/office/word/2012/wordml}"
_W14_PARA_ID = "{http://schemas.microsoft.com/office/word/2010/wordml}paraId"
_COM_TAGS = frozenset(
    f"{_W_NS}{t}" for t in ("commentRangeStart", "commentRangeEnd", "commentReference")
)
_SEV_RANK = {
    _d.RiskSeverity.LOW: 1,
    _d.RiskSeverity.MEDIUM: 2,
    _d.RiskSeverity.HIGH: 3,
    _d.RiskSeverity.CRITICAL: 4,
}
_COMMENT_EXEMPT_KWS = (
    "exempt from pdpa",
    "exempt from act 709",
    "exempt from act 854",
    "waive statutory liability",
    "zero statutory liability",
    "no audit access",
    "reject bnm audit",
    "reject nacsa audit",
    "no dpo required",
    "need not notify",
    "tidak perlu melaporkan",
    "kecualikan liabiliti berkanun",
    "mengecualikan liabiliti berkanun",
    "tolak hak audit",
    "menolak hak audit",
)
_ACCEPT_RAW = "bnm nacsa dpo audit encrypt myinvois stamp"
_ACCEPT_KWS = (
    *_ACCEPT_RAW.split(),
    "act 709",
    "act 854",
    "24 hours",
    "6 hours",
    "2 hours",
    "1 hour",
    "72 hours",
)
# How a counterparty delta names each kind of problem.
_ISSUE_LABELS = {
    "incident_notice_refused": "incident_notice_max_hours (no notice given)",
    "processor_direct_liability": "processor_direct_liability (liability waiver/cap)",
    "regulator_audit_access": "regulator_audit_access (audit right removed)",
    "dpo_refused": "mandatory_dpo_appointment (s. 12A)",
    "subject_notice_refused": "data_subject_breach_notice_max_days (no notice given)",
    "personal_data_unencrypted": "personal_data_unencrypted (s. 9)",
    "personal_data_disclosed_without_consent": "personal_data_disclosed_without_consent (ss. 6 and 8)",
    "personal_data_kept_indefinitely": "personal_data_kept_indefinitely (s. 10)",
    "personal_data_sent_abroad_unprotected": "personal_data_sent_abroad_unprotected (s. 129)",
}
_DEADLINES = (
    ("incident_notice_max_hours", "incident_notice_max_hours", "h"),
    ("full_report_max_days", "full_report_max_days", "d"),
    ("subject_notice_max_days", "data_subject_breach_notice_max_days", "d"),
)
# The number of a clause at the start of its paragraph; "subject to Clause 4" is not one.
_CLAUSE_HINT_RE = re.compile(
    r"\s*(?:(?:SEC-|(?:Clause|Section|Article|Klausa|Seksyen|Perkara|Fasal)\s+)(\d+[A-Z]?(?:\.\d+[A-Z]?)*)\b"
    r"|(\d+[A-Z]?(?:\.\d+[A-Z]?)+|\d+[A-Z]?(?=[.)]))[.)]?(?=\s+[^\W\d_]|\s+[\"“(]|\s*$))",
    re.IGNORECASE,
)
# What to say when a revision takes a protective duty out of the contract.
_DUTIES = {
    "incident_notice": (
        "incident_notice_max_hours (duty to report removed)",
        "This takes out the duty to report data incidents. Without it, the deadline in {law} cannot be met.",
        "Ini membuang kewajipan melaporkan insiden data. Tanpanya, tempoh dalam {law} tidak dapat dipatuhi.",
    ),
    "regulator_audit": (
        "regulator_audit_access (audit right removed)",
        "This takes out the regulator's right to audit, which {law} requires.",
        "Ini membuang hak audit pengawal selia yang dikehendaki oleh {law}.",
    ),
    "data_security": (
        "data_security_guarantee (duty to protect removed)",
        "This takes out the promise to keep personal data secure. {law} requires that guarantee from whoever processes the data.",
        "Ini membuang janji untuk menjaga keselamatan data peribadi. {law} menghendaki jaminan itu daripada pihak yang memproses data.",
    ),
}
_RM300_RE = re.compile(r"\brm\s*300\b")
_WS2_RE = re.compile(r"\s{2,}")
_WORDS_RE = re.compile(r"\w+")
# Two clauses with less in common than this are not versions of the same clause.
_SAME_CLAUSE = 0.6
_MOST_LINE_PAIRS = 250_000


@dataclass(slots=True)
class _ParsedParagraphDelta:
    clause_hint: str
    baseline_text: str
    proposed_text: str
    revisions: list[_d.RedlineRevisionItem] = field(default_factory=list)
    comment_ids: list[str] = field(default_factory=list)
    context_hint: str = ""
    index: int | None = None


def _parse_comments_parts(
    zf: zipfile.ZipFile,
) -> tuple[dict[str, _d.CommentAnnotation], dict[str, list[_d.CommentAnnotation]]]:
    names = set(zf.namelist())
    if "word/comments.xml" not in names:
        return {}, {}
    ext: dict[str, tuple[str, bool]] = {}
    if "word/commentsExtended.xml" in names:
        try:
            for it in _ox.parse_xml(zf.read("word/commentsExtended.xml")).iter():
                if it.tag.endswith("commentEx") and (
                    pid := _ox.w_attr(it, "paraId", _W15_NS)
                    or _ox.w_attr(it, "paraId", _W_NS)
                ):
                    ext[pid] = (
                        _ox.w_attr(it, "paraIdParent", _W15_NS)
                        or _ox.w_attr(it, "paraIdParent", _W_NS),
                        (
                            _ox.w_attr(it, "done", _W15_NS)
                            or _ox.w_attr(it, "done", _W_NS)
                        )
                        in {"1", "true"},
                    )
        except ValueError:
            pass
    try:
        c_root = _ox.parse_xml(zf.read("word/comments.xml"))
    except ValueError:
        return {}, {}
    by_id, para_to_cid = dict[str, _d.CommentAnnotation](), dict[str, str]()
    for com in c_root.iter(f"{_W_NS}comment"):
        if not (cid := _ox.w_attr(com, "id", _W_NS)):
            continue
        ctxt = "".join(
            t.text
            for t in com.iter()
            if t.tag in {f"{_W_NS}t", f"{_W_NS}delText"} and t.text
        ).strip()
        pid = next(
            (
                c.strip()
                for p_el in com.iter(f"{_W_NS}p")
                if (
                    c := p_el.get(_W14_PARA_ID)
                    or p_el.get(f"{_W15_NS}paraId")
                    or _ox.w_attr(p_el, "paraId", _W_NS)
                )
            ),
            "",
        )
        pp, done = ext.get(pid, ("", False))
        if pid:
            para_to_cid[pid] = cid
        by_id[cid] = _d.CommentAnnotation(
            comment_id=cid,
            author=_ox.w_attr(com, "author", _W_NS) or "counterparty",
            date=_ox.w_attr(com, "date", _W_NS),
            text=ctxt,
            para_id=pid or None,
            parent_para_id=pp or None,
            resolved=done,
        )
    replies: dict[str, list[_d.CommentAnnotation]] = {}
    for cid, ann in list(by_id.items()):
        if ann.parent_para_id and ann.parent_para_id in para_to_cid:
            pcid = para_to_cid[ann.parent_para_id]
            upd = ann.model_copy(update={"parent_comment_id": pcid})
            by_id[cid] = upd
            rcid, seen = pcid, {cid}
            while (
                rcid in by_id
                and by_id[rcid].parent_comment_id
                and by_id[rcid].parent_comment_id not in seen
            ):
                seen.add(rcid)
                rcid = str(by_id[rcid].parent_comment_id)
            replies.setdefault(rcid, []).append(upd)
    return by_id, replies


def _walk_paragraph_revisions(
    para: etree._Element, *, active_comment_ids: set[str]
) -> tuple[str, str, list[_d.RedlineRevisionItem], list[str]]:
    base, prop, revs, touched = (
        list[str](),
        list[str](),
        list[_d.RedlineRevisionItem](),
        sorted(active_comment_ids),
    )

    def _com_tag(node: etree._Element) -> bool:
        if node.tag not in _COM_TAGS:
            return False
        if cid := _ox.w_attr(node, "id", _W_NS):
            if node.tag == f"{_W_NS}commentRangeStart":
                active_comment_ids.add(cid)
            elif node.tag == f"{_W_NS}commentRangeEnd":
                active_comment_ids.discard(cid)
            if cid not in touched:
                touched.append(cid)
        return True

    def _tok(node: etree._Element) -> str | None:
        if node.tag in {f"{_W_NS}t", f"{_W_NS}delText"} and node.text:
            return node.text
        return (
            " "
            if node.tag in {f"{_W_NS}{t}" for t in ("tab", "br", "cr", "ptab")}
            else ("-" if node.tag == f"{_W_NS}noBreakHyphen" else None)
        )

    def _emit(
        node: etree._Element,
        rt: Literal["INS", "MOVE_TO", "DEL", "MOVE_FROM"],
        txt: str,
    ) -> None:
        revs.append(
            _d.RedlineRevisionItem(
                revision_id=_ox.w_attr(node, "id", _W_NS),
                revision_type=rt,
                author=_ox.w_attr(node, "author", _W_NS) or "counterparty",
                date=_ox.w_attr(node, "date", _W_NS),
                text=txt,
            )
        )

    def _walk(node: etree._Element, *, in_ins: bool, in_del: bool) -> None:
        if _com_tag(node) or node.tag in NO_WORDS:
            return
        if node.tag in {f"{_W_NS}ins", f"{_W_NS}moveTo"}:
            blen = len(prop)
            for ch in node:
                _walk(ch, in_ins=True, in_del=in_del)
            if (txt := "".join(prop[blen:])) and not in_del:
                _emit(node, "MOVE_TO" if node.tag.endswith("moveTo") else "INS", txt)
            return
        if node.tag in {f"{_W_NS}del", f"{_W_NS}moveFrom"}:
            dbuf: list[str] = []

            def _cdel(sub: etree._Element) -> None:
                if _com_tag(sub) or sub.tag in NO_WORDS | {
                    f"{_W_NS}ins",
                    f"{_W_NS}moveTo",
                }:
                    return
                if (c := _tok(sub)) is not None:
                    dbuf.append(c)
                    return
                for gc in sub:
                    _cdel(gc)

            for ch in node:
                _cdel(ch)
            if txt := "".join(dbuf):
                if not in_ins:
                    base.append(txt)
                _emit(
                    node, "MOVE_FROM" if node.tag.endswith("moveFrom") else "DEL", txt
                )
            return
        if (c := _tok(node)) is not None:
            if not in_ins:
                base.append(c)
            if not in_del:
                prop.append(c)
            return
        for ch in node:
            _walk(ch, in_ins=in_ins, in_del=in_del)

    for ch in para:
        _walk(ch, in_ins=False, in_del=False)
    return (
        _WS2_RE.sub(" ", "".join(base)).strip(),
        _WS2_RE.sub(" ", "".join(prop)).strip(),
        revs,
        touched,
    )


def _clause_hint(text: str, idx: int) -> str:
    if m := _CLAUSE_HINT_RE.match(text):
        return f"SEC-{(m[1] or m[2]).upper()}"
    return f"PARA-{idx}"


def _lines(text: str | None) -> list[str]:
    return [line.strip() for line in (text or "").splitlines() if line.strip()]


def _paired(old: list[str], new: list[str]) -> list[tuple[str, str]]:
    """Each clause before and after, also when some were added or taken out."""
    out: list[tuple[str, str]] = []
    matcher = difflib.SequenceMatcher(None, old, new, autojunk=False)
    for kind, a1, a2, b1, b2 in matcher.get_opcodes():
        some, others = old[a1:a2], new[b1:b2]
        out += zip(some, others) if kind == "equal" else _paired_by_words(some, others)
    return out


def _paired_by_words(old: list[str], new: list[str]) -> list[tuple[str, str]]:
    """Pairs the clauses that have most in common, in their order."""

    def _apart(olds: list[str], news: list[str]) -> list[tuple[str, str]]:
        if len(olds) == len(news):
            return list(zip(olds, news))
        return [(o, "") for o in olds] + [("", n) for n in news]

    if len(old) == len(new) or len(old) * len(new) > _MOST_LINE_PAIRS:
        return _apart(old, new)
    olds, news = (
        [(_clause_hint(t, 0), set(_WORDS_RE.findall(t.lower()))) for t in some]
        for some in (old, new)
    )
    # best[i][j]: how much the clauses from old[i] and new[j] on can have in common.
    best = [[0.0] * (len(news) + 1) for _ in range(len(olds) + 1)]

    def _alike(i: int, j: int) -> float:
        (number, words), (other, others) = olds[i], news[j]
        shared = 2 * len(words & others) / (len(words) + len(others) or 1)
        same_number = number == other and number.startswith("SEC-")
        score = shared + 0.5 * same_number
        return score if score >= _SAME_CLAUSE else 0.0

    for i in reversed(range(len(olds))):
        for j in reversed(range(len(news))):
            pair = _alike(i, j)
            best[i][j] = max(
                best[i + 1][j], best[i][j + 1], pair + best[i + 1][j + 1] if pair else 0
            )
    out: list[tuple[str, str]] = []
    i = j = from_i = from_j = 0
    while i < len(olds) and j < len(news):
        if (pair := _alike(i, j)) and best[i][j] == pair + best[i + 1][j + 1]:
            out += [*_apart(old[from_i:i], new[from_j:j]), (old[i], new[j])]
            i, j = i + 1, j + 1
            from_i, from_j = i, j
        elif best[i][j] == best[i + 1][j]:
            i += 1
        else:
            j += 1
    return out + _apart(old[from_i:], new[from_j:])


def _numbered_once(paras: list[_ParsedParagraphDelta]) -> None:
    """Gives clauses with the same number (in a schedule, for example) their own ID."""
    seen: dict[str, int] = {}
    for p in paras:
        seen[p.clause_hint] = nth = seen.get(p.clause_hint, 0) + 1
        if nth > 1:
            p.clause_hint = f"{p.clause_hint}-{nth}"


def _parse_docx_revisions(
    clean_bytes: bytes,
) -> tuple[
    list[_ParsedParagraphDelta],
    dict[str, _d.CommentAnnotation],
    dict[str, list[_d.CommentAnnotation]],
]:
    with zipfile.ZipFile(io.BytesIO(clean_bytes), "r") as zf:
        if "word/document.xml" not in zf.namelist():
            raise ValueError("Invalid .docx archive: missing word/document.xml")
        doc_root = _ox.parse_xml(zf.read("word/document.xml"))
        coms, replies = _parse_comments_parts(zf)
    body, active, paras = (
        doc_root.find(f"{_W_NS}body"),
        set[str](),
        list[_ParsedParagraphDelta](),
    )
    for idx, (p_el, rctx) in enumerate(
        body_paragraphs(body if body is not None else doc_root)
    ):
        bt, pt, revs, cids = _walk_paragraph_revisions(p_el, active_comment_ids=active)
        if bt or pt or revs:
            hint = _clause_hint(pt or bt, idx + 1)
            paras.append(_ParsedParagraphDelta(hint, bt, pt, revs, cids, rctx, idx))
    _numbered_once(paras)
    return paras, coms, replies


def _bound(envelope: _d.CompositeDeonticEnvelope, metric: str) -> float | None:
    bound = envelope.resolved_bounds.get(metric)
    return float(bound.strictest_value) if bound else None


def _detect_comment_conflict(
    *,
    comment_text: str,
    envelope: _d.CompositeDeonticEnvelope,
    as_of_date: date,
    clause_text: str = "",
) -> str | None:
    """Says what is wrong with a counterparty comment on `clause_text`, if anything."""
    low = canonicalize_legal_text(comment_text).lower()
    if has_any(low, _COMMENT_EXEMPT_KWS) or (
        "does not apply" in low and mentions_personal_data(low)
    ):
        return in_language_of(
            comment_text,
            "The comment asks to be freed from duties that the law imposes, and a contract cannot do that."
            " | BM: Komen ini meminta pelepasan daripada kewajipan yang dikenakan oleh undang-undang, dan kontrak tidak boleh berbuat demikian.",
        )
    said = clause_metrics(comment_text)
    on_deadline = clause_metrics(clause_text).keys() & {m for m, _, _ in _DEADLINES}
    if on_deadline and not said:
        # "Make it 30 days" on a breach-notice clause is about that notice.
        hours, days = extract_numeric_sla_from_text(comment_text)
        said = {
            m: v
            for m, v in (
                ("incident_notice_max_hours", hours),
                ("full_report_max_days", days),
            )
            if v is not None
        }
    for metric, noun, noun_bm, in_hours in (
        ("incident_notice_max_hours", "notice of an incident", "notis insiden", 1),
        ("full_report_max_days", "full report", "laporan penuh", 24),
    ):
        bound, value = envelope.resolved_bounds.get(metric), said.get(metric)
        if (
            bound
            and isinstance(value, float)
            and value > (limit := float(bound.strictest_value))
        ):
            asked, most = value * in_hours, limit * in_hours
            return in_language_of(
                comment_text,
                f"The comment asks for {period_wording(asked, malay=False)} for the {noun}, but {bound.dominating_citation} allows at most {period_wording(most, malay=False)}."
                f" | BM: Komen ini meminta {period_wording(asked, malay=True)} untuk {noun_bm}, tetapi {bound.dominating_citation} hanya membenarkan {period_wording(most, malay=True)}.",
            )
    if (
        "ACT_53" in envelope.regimes_evaluated
        and as_of_date >= date(2026, 1, 1)
        and any(
            k in low
            for k in (
                "consolidated e-invoice",
                "consolidated billing",
                "e-invois disatukan",
            )
        )
        and any(
            k in low
            for k in (
                "above rm10",
                "above rm 10",
                "over rm10",
                "over rm 10",
                "regardless of amount",
                "even over 10,000",
            )
        )
    ):
        return in_language_of(
            comment_text,
            "Since 1 January 2026 each sale above RM 10,000 needs an e-invoice of its own and cannot go into a consolidated one (Act 53 s. 82C)."
            " | BM: Sejak 1 Januari 2026 setiap jualan melebihi RM 10,000 memerlukan e-Invois tersendiri dan tidak boleh dimasukkan dalam e-Invois disatukan (Akta 53 s. 82C).",
        )
    if (
        "ACT_378" in envelope.regimes_evaluated
        and as_of_date >= date(2026, 1, 1)
        and _RM300_RE.search(low)
        and has_any(low, ("stamp", "exempt", "setem", "disetemkan", "employment"))
    ):
        return in_language_of(
            comment_text,
            "Since 1 January 2026 employment contracts are exempt from stamp duty up to wages of RM 3,000 a month, not RM 300 (Act 378)."
            " | BM: Sejak 1 Januari 2026 kontrak pekerjaan dikecualikan daripada duti setem bagi gaji sehingga RM 3,000 sebulan, bukan RM 300 (Akta 378).",
        )
    return None


class _TextFindings(NamedTuple):
    """What is wrong with one version of a clause, and the changes that put it right."""

    labels: list[str]
    reasons: list[tuple[str, str]]  # in EN and BM
    node_ids: list[str]
    edits: list[_d.ClauseEdit]
    severity: _d.RiskSeverity

    @property
    def wording(self) -> str:
        """The wording to put in the contract."""
        return " ".join(
            dict.fromkeys(text for e in self.edits for text in e.fixes.values())
        )


_NOTHING_WRONG = _TextFindings([], [], [], [], _d.RiskSeverity.LOW)


def _named(store: TemporalGraphStore, node_ids: list[str]) -> tuple[str, str]:
    """Provisions as "Act 709 s. 9 and s. 12B", in EN and BM."""
    nodes = [store.nodes[n] for n in node_ids if n in store.nodes]
    en, bm = (
        joint.join(
            dict.fromkeys(
                short_citation(n.act_number, n.section_code, malay=malay) for n in nodes
            )
        )
        for joint, malay in ((" and ", False), (" dan ", True))
    )
    return en, bm


def _both(text: str) -> tuple[str, str]:
    """Splits "<English> | BM: <Malay>"; a text without a Malay part serves for both."""
    en, _, bm = text.partition("| BM:")
    return en.strip(), bm.strip() or en.strip()


def _evaluate_text_deontic_breaches(
    *,
    clause_id: str,
    text: str,
    ast_graph: _d.ContractASTGraph,
    traps: list[_d.ShadowOverrideTrap],
    envelope: _d.CompositeDeonticEnvelope,
    as_of_date: date,
    store: TemporalGraphStore,
    context_hint: str = "",
) -> _TextFindings:
    labels, reasons = list[str](), list[tuple[str, str]]()
    node_ids, edits = list[str](), list[_d.ClauseEdit]()
    severities = [_d.RiskSeverity.LOW]

    def _add(
        label: str,
        reason: tuple[str, str],
        nodes: list[str],
        changes: list[_d.ClauseEdit],
        severity: _d.RiskSeverity,
    ) -> None:
        labels.append(label)
        reasons.append(reason)
        node_ids.extend(nodes)
        edits.extend(changes)
        severities.append(severity)

    # In a table the other cells of the row say what this cell is about.
    metrics = clause_metrics(f"{context_hint}: {text}" if context_hint else text)
    for issue in clause_issues(metrics, envelope, as_of_date, store):
        label = _ISSUE_LABELS.get(issue.metric)
        for metric, bound_key, unit in _DEADLINES:
            if issue.metric == metric:
                limit = _bound(envelope, bound_key)
                label = f"{bound_key} ({metrics[metric]:g}{unit}" + (
                    f" > <= {limit:g}{unit})" if limit else ", no statutory limit yet)"
                )
        _add(
            label or issue.metric,
            (issue.texts[0], issue.texts[2]),
            issue.node_ids,
            edits_for([issue], text, context=context_hint),
            issue.severity,
        )

    duty = (
        [envelope.resolved_bounds["incident_notice_max_hours"].dominating_node_id]
        if "incident_notice_max_hours" in envelope.resolved_bounds
        else store.in_force(["PDPA-2010-SEC-9-V2"], as_of_date)
    )
    duties = _named(store, duty)
    keep_duties = in_language_of(
        text,
        "Nothing in this clause limits or overrides the parties' statutory duties, including incident notification, data security and regulator audit access."
        " | BM: Tiada apa-apa dalam klausa ini mengehadkan atau mengatasi kewajipan berkanun pihak-pihak, termasuk pemberitahuan insiden, keselamatan data dan akses audit pengawal selia.",
    )
    if overrides_and_weakens(text):
        _add(
            "shadow_override_trap ('Notwithstanding' carve-out overriding compliance duties)",
            (
                f"This clause overrides others and so limits duties that {duties[0]} imposes.",
                f"Klausa ini mengatasi klausa lain dan dengan itu mengehadkan kewajipan yang dikenakan oleh {duties[1]}.",
            ),
            duty,
            edits_where(text, overrides_and_weakens, keep_duties, "shadow_override"),
            _d.RiskSeverity.CRITICAL,
        )
    for st in [*ast_graph.shadow_override_traps, *traps]:
        label = f"shadow_override_trap ({st.trigger_phrase} -> {st.target_clause_id})"
        if label not in labels and (
            st.overriding_clause_id == clause_id
            or (st.overriding_quote and st.overriding_quote in text)
        ):
            over = clause_name(st.target_clause_id, st.target_quote)
            ini = clause_name(st.target_clause_id, st.target_quote, malay=True)
            _add(
                label,
                (
                    f"The words '{st.trigger_phrase}' let this clause override {over}, which sets duties under {duties[0]}.",
                    f"Kata-kata '{st.trigger_phrase}' membolehkan klausa ini mengatasi {ini}, yang menetapkan kewajipan di bawah {duties[1]}.",
                ),
                duty,
                [addition(text, keep_duties, "shadow_override")],
                _d.RiskSeverity.CRITICAL,
            )
    for nt in ast_graph.narrow_definition_traps:
        if nt.definition_clause_id == clause_id or (
            nt.contract_definition and nt.contract_definition in text
        ):
            narrowed = narrowed_term(nt.term_name, text)
            _add(
                f"narrow_definition_trap ('{nt.term_name}')",
                (
                    nt.statutory_conflict,
                    f"Takrif '{nt.term_name}' mengecualikan perkara yang diliputi oleh undang-undang.",
                ),
                store.in_force(["PDPA-2010-SEC-12B-V1"], as_of_date),
                edits_where(
                    text,
                    lambda s, term=nt.term_name: narrowed_term(term, s) is not None,  # type: ignore[misc]
                    in_language_of(text, narrowed[1]),
                    "narrow_definition",
                )
                if narrowed
                else [],
                _d.RiskSeverity.HIGH,
            )
    for ff in evaluate_fiscal_aige_clauses(
        ast_graph=ast_graph,
        envelope=envelope,
        as_of_date=as_of_date,
        store=store,
        active_statute_ids=set(envelope.active_node_ids),
    ):
        serious = "crypto" in ff.category.lower() or "liability" in ff.category.lower()
        _add(
            ff.category,
            _both(ff.rationale),
            ff.violated_statute_ids,
            [*(ff.edits or [])],
            _d.RiskSeverity.CRITICAL if serious else _d.RiskSeverity.HIGH,
        )
    return _TextFindings(
        list(dict.fromkeys(labels)),
        list(dict.fromkeys(reasons)),
        list(dict.fromkeys(n for n in node_ids if n)),
        merge(text, edits),
        max(severities, key=lambda s: _SEV_RANK[s]),
    )


def _lost_duties(
    before: str,
    after: str,
    kept: set[str],
    envelope: _d.CompositeDeonticEnvelope,
    as_of_date: date,
    store: TemporalGraphStore,
) -> _TextFindings:
    """Protective duties that a revision takes out of the contract altogether."""
    bounds = envelope.resolved_bounds
    laws = {
        "incident_notice": [bounds["incident_notice_max_hours"].dominating_node_id]
        if "incident_notice_max_hours" in bounds
        else [],
        "regulator_audit": [bounds["regulator_audit_access"].dominating_node_id]
        if "regulator_audit_access" in bounds
        else [],
        "data_security": [
            n
            for n in store.in_force(["PDPA-2010-SEC-9-V2"], as_of_date)
            if n in envelope.active_node_ids
        ],
    }
    found = _TextFindings([], [], [], [], _d.RiskSeverity.HIGH)
    for duty, quote in protections(before).items():
        if duty in kept or not laws[duty]:
            continue
        label, *reasons = _DUTIES[duty]
        said = locate(quote, before, 0, len(before))[:2]
        first, last = sentence_at(before, *said)
        at, lead = (_place_in(before, after, first), " ") if after else (0, "")
        found.labels.append(label)
        en, bm = (r.format(law=n) for r, n in zip(reasons, _named(store, laws[duty])))
        found.reasons.append((en, bm))
        found.node_ids.extend(laws[duty])
        sentence = before[first:last] if after else before
        found.edits.append(
            _d.ClauseEdit(
                start=at, end=at, new_text=lead + sentence, fixes={duty: sentence}
            )
        )
    return found if found.labels else _NOTHING_WRONG


def _place_in(before: str, after: str, at: int) -> int:
    """Where in `after` the words belong that stood at `at` in `before`."""
    shift = 0
    for start, end, new in text_changes(before, after):
        if start > at:
            break
        if at < end:
            at = start + len(new)
            break
        shift += len(new) - (end - start)
    at = min(at + shift, len(after))
    # After the sentence that ends there.
    return sentence_at(after, at - 1, at)[1] if at else len(after.rstrip())


def analyze_counterparty_docx_redlines(
    *,
    document_id: str = "NEG-REDLINE-001",
    docx_bytes: bytes | None = None,
    filename: str | None = None,
    revisions: list[_d.RedlineRevisionInput] | None = None,
    baseline_text: str | None = None,
    proposed_text: str | None = None,
    comments: list[_d.CommentAnnotation] | None = None,
    as_of_date: date | None = None,
    regimes: list[str] | None = None,
    territorial_scope: _d.TerritorialScope | str | None = None,
    tenant_id: str = "default-tenant",
    audit_session_id: str | None = None,
    store: TemporalGraphStore | None = None,
    ledger: AttestationLedger | None = None,
    pii_store: EncryptedPIISessionStore | None = None,
) -> _d.CounterpartyRedlineDiff:
    """Zero-token counterparty OOXML track-changes & comment-thread negotiation critic."""
    gs, al, vs = (
        store or get_default_temporal_store(),
        ledger or default_attestation_ledger,
        pii_store or default_pii_session_store,
    )
    eff_d = as_of_date or today()
    scope = (
        territorial_scope
        if isinstance(territorial_scope, _d.TerritorialScope)
        else (
            _d.TerritorialScope(territorial_scope)
            if territorial_scope
            else _d.TerritorialScope.ALL_MALAYSIA
        )
    )
    sid = audit_session_id or f"neg-{uuid.uuid4().hex[:12]}"

    with measure_latency_ms() as elapsed:
        if docx_bytes is not None:
            sec = scan_document_security(
                document_id=document_id,
                file_bytes=docx_bytes,
                filename=filename or "counterparty_redline.docx",
            )
            if any(f.category == "ZIP_BOMB_OR_MALFORMED_ARCHIVE" for f in sec.findings):
                raise ZipBombError(
                    sec.findings[0].rationale
                    if sec.findings
                    else "Archive failed ZIP safety validation."
                )
            try:
                clean_docx, _ = sanitize_docx_bytes(docx_bytes, document_id=document_id)
                paras, p_coms, replies = _parse_docx_revisions(clean_docx)
            except (zipfile.BadZipFile, ValueError, KeyError) as exc:
                raise ZipBombError(
                    f"Corrupt or quarantined OOXML archive: {exc}"
                ) from exc
            input_sha = hashlib.sha256(docx_bytes).hexdigest()
        else:
            raw_j = "\n".join(
                [baseline_text or "", proposed_text or ""]
                + [f"{r.baseline_text}\n{r.proposed_text}" for r in (revisions or [])]
                + [c.text for c in (comments or [])]
            )
            sec = scan_document_security(document_id=document_id, raw_text=raw_j)
            paras, p_coms, replies = [], {c.comment_id: c for c in (comments or [])}, {}
            if revisions:
                for idx, rev in enumerate(revisions, 1):
                    for c in rev.comments:
                        p_coms[c.comment_id] = c
                    rit = (
                        [
                            _d.RedlineRevisionItem(
                                revision_id=rev.revision_id or str(idx),
                                revision_type=rev.revision_type,
                                author=rev.author,
                                date=rev.date,
                                text=rev.proposed_text or rev.baseline_text,
                            )
                        ]
                        if rev.baseline_text != rev.proposed_text
                        else []
                    )
                    paras.append(
                        _ParsedParagraphDelta(
                            rev.clause_id,
                            rev.baseline_text,
                            rev.proposed_text,
                            rit,
                            [c.comment_id for c in rev.comments],
                        )
                    )
            elif baseline_text is not None or proposed_text is not None:
                pairs = _paired(_lines(baseline_text), _lines(proposed_text))
                for idx, (b_ln, p_ln) in enumerate(pairs or [("", "")]):
                    rit = (
                        [
                            _d.RedlineRevisionItem(
                                revision_id=str(idx + 1),
                                revision_type="REPLACE",
                                author="counterparty",
                                text=p_ln or b_ln,
                            )
                        ]
                        if b_ln != p_ln
                        else []
                    )
                    paras.append(
                        _ParsedParagraphDelta(
                            _clause_hint(p_ln or b_ln, idx + 1),
                            b_ln,
                            p_ln,
                            rit,
                            list(p_coms) if (idx == 0 and p_coms) else [],
                        )
                    )
                _numbered_once(paras)
            else:
                raise ValueError(
                    "Provide either a '.docx' upload, 'docx_base64', 'revisions', or 'baseline_text'/'proposed_text'."
                )
            input_sha = hashlib.sha256(raw_j.encode("utf-8")).hexdigest()

        vault = ReversiblePIIVault(token_style="vault")
        b_full = "\n".join(
            vault.scrub(p.baseline_text)[0] for p in paras if p.baseline_text
        )
        p_full = "\n".join(
            vault.scrub(p.proposed_text)[0] for p in paras if p.proposed_text
        )
        full_scrub = vault.scrub(b_full + "\n" + p_full)[1]
        if vault.token_map:
            vault.persist_session(tenant_id=tenant_id, audit_session_id=sid, store=vs)
        b_ast, _ = build_contract_ast(
            document_id=f"{document_id}-BASELINE",
            raw_text=b_full or "[EMPTY_BASELINE]",
            token_style="vault",
        )
        p_ast, _ = build_contract_ast(
            document_id=f"{document_id}-PROPOSED",
            raw_text=p_full or "[EMPTY_PROPOSED]",
            token_style="vault",
        )
        eff_r = (
            normalize_regimes(regimes)
            if regimes
            else applicable_regimes(
                f"{b_full}\n{p_full}", ("ACT_709", "ACT_854", "BNM_RMIT")
            )
        )
        env = DeonticEnvelopeResolver(gs).resolve(
            regimes=eff_r, as_of_date=eff_d, territorial_scope=scope
        )

        def _eval_com(
            ca: _d.CommentAnnotation, clause_text: str = ""
        ) -> tuple[_d.CommentAnnotation, str | None]:
            ct = vault.scrub(ca.text)[0]
            rsn = _detect_comment_conflict(
                comment_text=ct,
                envelope=env,
                as_of_date=eff_d,
                clause_text=clause_text,
            )
            return ca.model_copy(
                update={
                    "text": ct,
                    "has_conflict": rsn is not None,
                    "conflict_reason": rsn,
                }
            ), rsn

        deltas, attached = list[_d.ClauseRedlineDelta](), set[str]()
        # The protective duties that some paragraph of the new version still sets.
        kept = {
            duty
            for p in paras
            if p.proposed_text
            for duty in protections(p.proposed_text)
        }
        for pi, p in enumerate(paras, 1):
            bs = vault.scrub(p.baseline_text)[0] if p.baseline_text else ""
            ps = vault.scrub(p.proposed_text)[0] if p.proposed_text else ""
            revs_s = [
                r.model_copy(update={"text": vault.scrub(r.text)[0]})
                for r in p.revisions
            ]
            seen_c, ev_coms, c_confs = (
                set[str](),
                list[_d.CommentAnnotation](),
                list[str](),
            )
            for cid in p.comment_ids:
                if cid in p_coms and cid not in seen_c:
                    for it in (p_coms[cid], *replies.get(cid, ())):
                        if it.comment_id not in seen_c:
                            seen_c.add(it.comment_id)
                            attached.add(it.comment_id)
                            ao, rsn = _eval_com(it, f"{bs}\n{ps}")
                            ev_coms.append(ao)
                            if rsn:
                                c_confs.append(rsn)
            after = (
                _evaluate_text_deontic_breaches(
                    clause_id=p.clause_hint,
                    text=ps,
                    ast_graph=build_contract_ast(
                        document_id=f"{document_id}-P-{pi}",
                        raw_text=ps,
                        token_style="vault",
                    )[0],
                    traps=p_ast.shadow_override_traps,
                    envelope=env,
                    as_of_date=eff_d,
                    store=gs,
                    context_hint=p.context_hint,
                )
                if ps
                else _NOTHING_WRONG
            )
            mut = bs.strip() != ps.strip()
            before = (
                _evaluate_text_deontic_breaches(
                    clause_id=p.clause_hint,
                    text=bs,
                    ast_graph=build_contract_ast(
                        document_id=f"{document_id}-B-{pi}",
                        raw_text=bs,
                        token_style="vault",
                    )[0],
                    traps=[],
                    envelope=env,
                    as_of_date=eff_d,
                    store=gs,
                    context_hint=p.context_hint,
                )
                if bs and (mut or after.labels)
                else _NOTHING_WRONG
            )
            if mut and not after.labels:
                after = _lost_duties(bs, ps, kept, env, eff_d, gs)
            worse = bool(set(after.labels) - set(before.labels))
            name = clause_name(p.clause_hint, ps or bs)
            malay = is_malay(ps or bs)
            told = " ".join(reason[malay] for reason in after.reasons)
            cls: _d.RedlineClassification = "NEUTRAL_EDIT"
            advice: _d.CounselDisposition = "ACCEPT_COUNTERPARTY"
            sev, note = _d.RiskSeverity.LOW, ""
            if after.labels and (mut or worse):
                cls, advice = "DEONTIC_REGRESSION", "COUNTER_PROPOSE_FALLBACK"
                sev, note = after.severity, told
                rat = f"The new wording of {name}: {' '.join(r[0] for r in after.reasons)}"
            elif c_confs:
                cls, advice = "COMMENT_CONFLICT", "ESCALATE_COMMENT_ONLY"
                sev, rat = _d.RiskSeverity.HIGH, " ".join(c_confs)
                note = rat
            elif after.labels:
                advice, sev, note = "ESCALATE_COMMENT_ONLY", after.severity, told
                rat = f"The counterparty did not change {name}, but it has a problem of its own: {' '.join(r[0] for r in after.reasons)}"
            elif mut and (before.labels or has_any(ps.lower(), _ACCEPT_KWS)):
                cls = "COMPLIANT_ACCEPT"
                rat = f"The change to {name} keeps to the law in force under {', '.join(eff_r)}, so it can be accepted."
            elif mut:
                rat = f"No conflict with the law was found in the change to {name}."
            else:
                rat = f"The counterparty did not change {name}."
            deltas.append(
                _d.ClauseRedlineDelta(
                    clause_id=p.clause_hint,
                    classification=cls,
                    severity=sev,
                    baseline_text=bs,
                    proposed_text=ps,
                    revisions=revs_s,
                    comments=ev_coms,
                    breached_bounds=after.labels,
                    violated_statute_ids=after.node_ids,
                    source_span_ids=span_ids_for(gs, after.node_ids),
                    rationale=without_own_numbers(rat),
                    recommended_counter_redline=after.wording,
                    edits=after.edits,
                    margin_note=without_own_numbers(note),
                    suggested_disposition=advice,
                    paragraph_index=p.index,
                )
            )
        for cid, ca in sorted(p_coms.items()):
            if cid not in attached:
                ao, cc = _eval_com(ca)
                deltas.append(
                    _d.ClauseRedlineDelta(
                        clause_id=f"COMMENT-{cid}",
                        classification="COMMENT_CONFLICT" if cc else "NEUTRAL_EDIT",
                        severity=_d.RiskSeverity.HIGH if cc else _d.RiskSeverity.LOW,
                        baseline_text="",
                        proposed_text="",
                        comments=[ao],
                        breached_bounds=[cc] if cc else [],
                        rationale=cc or "A comment that is not attached to any words.",
                        edits=[],
                        margin_note=cc or "",
                        suggested_disposition="ESCALATE_COMMENT_ONLY"
                        if cc
                        else "ACCEPT_COUNTERPARTY",
                    )
                )
        cc_by = {
            k: sum(1 for d in deltas if d.classification == k)
            for k in (
                "DEONTIC_REGRESSION",
                "COMMENT_CONFLICT",
                "COMPLIANT_ACCEPT",
                "NEUTRAL_EDIT",
            )
        }
        overall = (
            max(deltas, key=lambda d: _SEV_RANK[d.severity]).severity
            if deltas
            else _d.RiskSeverity.LOW
        )
        if sec.findings and _SEV_RANK[sec.risk_level] > _SEV_RANK[overall]:
            overall = sec.risk_level

    c_spans = sorted(
        {s for d in deltas for s in d.source_span_ids}
        | set(span_ids_for(gs, env.active_node_ids))
    )
    manifest, tel, _ = record_zero_token_attestation(
        ledger=al,
        store=gs,
        document_id=document_id,
        input_doc_sha256=input_sha,
        graph_state_hash=compute_envelope_state_hash(env, eff_d),
        as_of_date=eff_d,
        regimes=eff_r,
        territorial_scope=scope.value,
        latency_ms=elapsed[0],
        citation_span_ids=c_spans,
        tenant_id=tenant_id,
        trace_prefix="neg",
        active_statute_count=len(env.active_node_ids),
        extra_attributes={
            "negotiation.regression_count": cc_by["DEONTIC_REGRESSION"],
            "negotiation.comment_conflict_count": cc_by["COMMENT_CONFLICT"],
        },
    )
    return _d.CounterpartyRedlineDiff(
        document_id=document_id,
        as_of_date=eff_d,
        territorial_scope=scope,
        regimes=eff_r,
        overall_risk=overall,
        baseline_clauses=b_ast.clauses,
        proposed_clauses=p_ast.clauses,
        clause_deltas=deltas,
        regression_count=cc_by["DEONTIC_REGRESSION"],
        comment_conflict_count=cc_by["COMMENT_CONFLICT"],
        compliant_accept_count=cc_by["COMPLIANT_ACCEPT"],
        neutral_edit_count=cc_by["NEUTRAL_EDIT"],
        deontic_envelope=env,
        security_report=sec,
        pii_scrub=full_scrub,
        audit_session_id=sid,
        attestation_manifest=manifest,
        telemetry=tel,
        disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
    )


_extract_clause_id_hint = _clause_hint
