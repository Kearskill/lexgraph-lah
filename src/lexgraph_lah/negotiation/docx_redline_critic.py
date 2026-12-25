"""Zero-token counterparty OOXML track-changes & comment-thread negotiation critic."""

from __future__ import annotations

import hashlib
import io
import re
import uuid
import zipfile
from dataclasses import dataclass, field
from datetime import date
from typing import TYPE_CHECKING, Literal, NamedTuple
from xml.etree import ElementTree as ET

from lexgraph_lah.compliance.clause_checks import clause_issues
from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.compliance.sectors import applicable_regimes
from lexgraph_lah.core import ooxml as _ox
from lexgraph_lah.core.clock import today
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
)
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.ingestion.deadlines import extract_numeric_sla_from_text
from lexgraph_lah.ingestion.text_canonicalizer import (
    canonicalize_legal_text,
    in_language_of,
)
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    ReversiblePIIVault,
    default_pii_session_store,
)
from lexgraph_lah.schemas import domain as _d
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
_SKIP_RAW = (
    "rPr pPr rPrChange pPrChange sectPrChange proofErr bookmarkStart bookmarkEnd"
)
_SKIP_REV_TAGS = frozenset(f"{_W_NS}{t}" for t in _SKIP_RAW.split())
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
_CLAUSE_HINT_RE = re.compile(
    r"\b(?:SEC-|Clause\s+|Section\s+|Klausa\s+|Seksyen\s+)(\d+[A-Za-z]?(?:\.\d+[A-Za-z]?)*)\b",
    re.IGNORECASE,
)
_RM300_RE = re.compile(r"\brm\s*300\b")
_WS2_RE = re.compile(r"\s{2,}")


@dataclass(slots=True)
class _ParsedParagraphDelta:
    clause_hint: str
    baseline_text: str
    proposed_text: str
    revisions: list[_d.RedlineRevisionItem] = field(default_factory=list)
    comment_ids: list[str] = field(default_factory=list)
    context_hint: str = ""


def _parse_comments_parts(
    zf: zipfile.ZipFile,
) -> tuple[dict[str, _d.CommentAnnotation], dict[str, list[_d.CommentAnnotation]]]:
    names = set(zf.namelist())
    if "word/comments.xml" not in names:
        return {}, {}
    ext: dict[str, tuple[str, bool]] = {}
    if "word/commentsExtended.xml" in names:
        try:
            for it in ET.fromstring(zf.read("word/commentsExtended.xml")).iter():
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
        except ET.ParseError:
            pass
    try:
        c_root = ET.fromstring(zf.read("word/comments.xml"))
    except ET.ParseError:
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
                    c := p_el.attrib.get(_W14_PARA_ID)
                    or p_el.attrib.get(f"{_W15_NS}paraId")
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
    para: ET.Element, *, active_comment_ids: set[str]
) -> tuple[str, str, list[_d.RedlineRevisionItem], list[str]]:
    base, prop, revs, touched = (
        list[str](),
        list[str](),
        list[_d.RedlineRevisionItem](),
        sorted(active_comment_ids),
    )

    def _com_tag(node: ET.Element) -> bool:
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

    def _tok(node: ET.Element) -> str | None:
        if node.tag in {f"{_W_NS}t", f"{_W_NS}delText"} and node.text:
            return node.text
        return (
            " "
            if node.tag in {f"{_W_NS}tab", f"{_W_NS}br", f"{_W_NS}cr"}
            else ("-" if node.tag == f"{_W_NS}noBreakHyphen" else None)
        )

    def _emit(
        node: ET.Element, rt: Literal["INS", "MOVE_TO", "DEL", "MOVE_FROM"], txt: str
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

    def _walk(node: ET.Element, *, in_ins: bool, in_del: bool) -> None:
        if _com_tag(node) or node.tag in _SKIP_REV_TAGS:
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

            def _cdel(sub: ET.Element) -> None:
                if _com_tag(sub) or sub.tag in _SKIP_REV_TAGS | {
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


def _collect_revision_paragraphs(
    container: ET.Element, *, ctx: str = ""
) -> list[tuple[ET.Element, str]]:
    out: list[tuple[ET.Element, str]] = []
    for ch in container:
        if ch.tag == f"{_W_NS}p":
            out.append((ch, ctx))
        elif ch.tag == f"{_W_NS}tbl":
            for tr in ch.findall(f"{_W_NS}tr"):
                tcs = tr.findall(f"{_W_NS}tc")
                surfs = [
                    " ".join(
                        _ox.extract_paragraph_surface(p) for p in tc.iter(f"{_W_NS}p")
                    ).strip()
                    for tc in tcs
                ]
                for i, tc in enumerate(tcs):
                    peer = " | ".join(s for j, s in enumerate(surfs) if j != i and s)
                    out.extend(
                        _collect_revision_paragraphs(
                            tc, ctx=f"{ctx} | {peer}".strip(" |") if ctx else peer
                        )
                    )
        elif ch.tag in {f"{_W_NS}sdt", f"{_W_NS}sdtContent"}:
            tgt = ch.find(f"{_W_NS}sdtContent") if ch.tag == f"{_W_NS}sdt" else None
            out.extend(
                _collect_revision_paragraphs(tgt if tgt is not None else ch, ctx=ctx)
            )
    return out


def _clause_hint(text: str, idx: int) -> str:
    return (
        f"SEC-{m.group(1).upper()}"
        if (m := _CLAUSE_HINT_RE.search(text))
        else f"PARA-{idx}"
    )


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
        doc_root = ET.fromstring(zf.read("word/document.xml"))
        coms, replies = _parse_comments_parts(zf)
    body, active, paras = (
        doc_root.find(f"{_W_NS}body"),
        set[str](),
        list[_ParsedParagraphDelta](),
    )
    for idx, (p_el, rctx) in enumerate(
        _collect_revision_paragraphs(body if body is not None else doc_root), 1
    ):
        bt, pt, revs, cids = _walk_paragraph_revisions(p_el, active_comment_ids=active)
        if bt or pt or revs:
            paras.append(
                _ParsedParagraphDelta(
                    _clause_hint(pt or bt, idx), bt, pt, revs, cids, rctx
                )
            )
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
        return "Counterparty comment proposes non-compliant exclusion or statutory exemption conflicting with active Malaysian regulatory bounds."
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
    for metric, noun, unit in (
        ("incident_notice_max_hours", "incident notice", "h"),
        ("full_report_max_days", "report window", "d"),
    ):
        bound, value = envelope.resolved_bounds.get(metric), said.get(metric)
        if (
            bound
            and isinstance(value, float)
            and value > (limit := float(bound.strictest_value))
        ):
            return f"Counterparty comment proposes {value:g}{unit} {noun}, violating strictest envelope <= {limit:g}{unit} ({bound.dominating_regime} {bound.dominating_citation})."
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
        return "Counterparty comment asserts consolidated e-invoicing above RM 10,000, contravening Act 53 s. 82C (effective 2026-01-01)."
    if (
        "ACT_378" in envelope.regimes_evaluated
        and as_of_date >= date(2026, 1, 1)
        and _RM300_RE.search(low)
        and has_any(low, ("stamp", "exempt", "setem", "disetemkan", "employment"))
    ):
        return "Counterparty comment cites legacy RM 300 employment stamp duty exemption; effective 2026-01-01 threshold is RM 3,000/month under Stamp Act 1949 [Act 378]."
    return None


class _TextFindings(NamedTuple):
    """What is wrong with one version of a clause."""

    labels: list[str]
    node_ids: list[str]
    span_ids: list[str]
    counter_text: str
    severity: _d.RiskSeverity


_NOTHING_WRONG = _TextFindings([], [], [], "", _d.RiskSeverity.LOW)


def _evaluate_text_deontic_breaches(
    *,
    clause_id: str,
    text: str,
    ast_graph: _d.ContractASTGraph,
    envelope: _d.CompositeDeonticEnvelope,
    as_of_date: date,
    store: TemporalGraphStore,
    context_hint: str = "",
) -> _TextFindings:
    labels, node_ids, counter = list[str](), list[str](), list[str]()
    severities = [_d.RiskSeverity.LOW]

    def _add(
        label: str, nodes: list[str], sentence: str, severity: _d.RiskSeverity
    ) -> None:
        labels.append(label)
        node_ids.extend(nodes)
        counter.append(sentence)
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
            issue.node_ids,
            issue.redline_for(text),
            issue.severity,
        )

    duty = (
        [envelope.resolved_bounds["incident_notice_max_hours"].dominating_node_id]
        if "incident_notice_max_hours" in envelope.resolved_bounds
        else store.in_force(["PDPA-2010-SEC-9-V2"], as_of_date)
    )
    keep_duties = in_language_of(
        text,
        "Nothing in this clause limits or overrides the parties' statutory duties, including incident notification, data security and regulator audit access."
        " | BM: Tiada apa-apa dalam klausa ini mengehadkan atau mengatasi kewajipan berkanun pihak-pihak, termasuk pemberitahuan insiden, keselamatan data dan akses audit pengawal selia.",
    )
    if overrides_and_weakens(text):
        _add(
            "shadow_override_trap ('Notwithstanding' carve-out overriding compliance duties)",
            duty,
            keep_duties,
            _d.RiskSeverity.CRITICAL,
        )
    for st in ast_graph.shadow_override_traps:
        if st.overriding_clause_id == clause_id or (
            st.overriding_quote and st.overriding_quote in text
        ):
            _add(
                f"shadow_override_trap ({st.trigger_phrase} -> {st.target_clause_id})",
                duty,
                keep_duties,
                _d.RiskSeverity.CRITICAL,
            )
    for nt in ast_graph.narrow_definition_traps:
        if nt.definition_clause_id == clause_id or (
            nt.contract_definition and nt.contract_definition in text
        ):
            _add(
                f"narrow_definition_trap ('{nt.term_name}')",
                store.in_force(["PDPA-2010-SEC-12B-V1"], as_of_date),
                in_language_of(
                    text,
                    f'"{nt.term_name}" has the full meaning that Malaysian law gives it.'
                    f' | BM: "{nt.term_name}" membawa maksud sepenuhnya seperti yang ditetapkan oleh undang-undang Malaysia.',
                ),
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
            ff.violated_statute_ids,
            in_language_of(text, ff.recommended_redline),
            _d.RiskSeverity.CRITICAL if serious else _d.RiskSeverity.HIGH,
        )
    nodes = list(dict.fromkeys(n for n in node_ids if n))
    return _TextFindings(
        list(dict.fromkeys(labels)),
        nodes,
        span_ids_for(store, nodes),
        " ".join(dict.fromkeys(counter)),
        max(severities, key=lambda s: _SEV_RANK[s]),
    )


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
            except (zipfile.BadZipFile, ET.ParseError, ValueError, KeyError) as exc:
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
                bl = [
                    ln.strip()
                    for ln in (baseline_text or "").splitlines()
                    if ln.strip()
                ]
                pl = [
                    ln.strip()
                    for ln in (proposed_text or "").splitlines()
                    if ln.strip()
                ]
                for idx in range(max(len(bl), len(pl), 1)):
                    b_ln, p_ln = (
                        (bl[idx] if idx < len(bl) else ""),
                        (pl[idx] if idx < len(pl) else ""),
                    )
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
            before = (
                _evaluate_text_deontic_breaches(
                    clause_id=p.clause_hint,
                    text=bs,
                    ast_graph=build_contract_ast(
                        document_id=f"{document_id}-B-{pi}",
                        raw_text=bs,
                        token_style="vault",
                    )[0],
                    envelope=env,
                    as_of_date=eff_d,
                    store=gs,
                    context_hint=p.context_hint,
                )
                if bs
                else _NOTHING_WRONG
            )
            after = (
                _evaluate_text_deontic_breaches(
                    clause_id=p.clause_hint,
                    text=ps,
                    ast_graph=build_contract_ast(
                        document_id=f"{document_id}-P-{pi}",
                        raw_text=ps,
                        token_style="vault",
                    )[0],
                    envelope=env,
                    as_of_date=eff_d,
                    store=gs,
                    context_hint=p.context_hint,
                )
                if ps
                else _NOTHING_WRONG
            )
            b_br, p_br, severity = before.labels, after.labels, after.severity
            for st in p_ast.shadow_override_traps:
                if (
                    st.overriding_clause_id == p.clause_hint
                    or (st.overriding_quote and st.overriding_quote in ps)
                ) and (
                    msg
                    := f"shadow_override_trap ({st.trigger_phrase} -> {st.target_clause_id})"
                ) not in p_br:
                    p_br.append(msg)
                    severity = _d.RiskSeverity.CRITICAL
            mut = bs.strip() != ps.strip()
            cls: _d.RedlineClassification
            if (set(p_br) - set(b_br)) or (p_br and mut and len(p_br) >= len(b_br)):
                cls = "DEONTIC_REGRESSION"
                sev = severity
                rat, cred = (
                    f"Counterparty revision in {p.clause_hint} introduces/retains statutory regression(s): {'; '.join(p_br)}.",
                    after.counter_text
                    or bs
                    or "Restore baseline compliance clause satisfying strictest Malaysian statutory envelope.",
                )
            elif c_confs:
                cls, sev, rat, cred = (
                    "COMMENT_CONFLICT",
                    _d.RiskSeverity.HIGH,
                    " | ".join(c_confs),
                    f"Reject counterparty comment position and confirm adherence to active Malaysian statutory bounds as of {eff_d.isoformat()}.",
                )
            elif mut and not p_br and (b_br or has_any(ps.lower(), _ACCEPT_KWS)):
                cls, sev, rat, cred = (
                    "COMPLIANT_ACCEPT",
                    _d.RiskSeverity.LOW,
                    f"Revision in {p.clause_hint} preserves or strengthens statutory compliance under {', '.join(eff_r)}.",
                    "Accept counterparty revision — compliant with statutory floor.",
                )
            else:
                cls, sev, rat, cred = (
                    "NEUTRAL_EDIT",
                    _d.RiskSeverity.LOW,
                    f"Editorial or non-statutory modification in {p.clause_hint} with no deontic regression or comment conflict.",
                    "No compliance counter-redline required.",
                )
            deltas.append(
                _d.ClauseRedlineDelta(
                    clause_id=p.clause_hint,
                    classification=cls,
                    severity=sev,
                    baseline_text=bs,
                    proposed_text=ps,
                    revisions=revs_s,
                    comments=ev_coms,
                    breached_bounds=p_br,
                    violated_statute_ids=after.node_ids,
                    source_span_ids=after.span_ids,
                    rationale=rat,
                    recommended_counter_redline=cred,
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
                        rationale=cc or "Unanchored counterparty comment annotation.",
                        recommended_counter_redline="Reject non-compliant comment proposal."
                        if cc
                        else "No counter-redline required.",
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
_quick_para_surface = _ox.extract_paragraph_surface
