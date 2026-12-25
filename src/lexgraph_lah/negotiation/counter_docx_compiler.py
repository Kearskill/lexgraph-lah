"""Answers a counterparty's redline with a Word file of tracked changes and comments."""

from __future__ import annotations

import base64
import hashlib
import io
import uuid
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any, Literal, cast

from lxml import etree

from lexgraph_lah.compliance.clause_edits import body_start, in_other_words, instead
from lexgraph_lah.config import settings
from lexgraph_lah.core import ooxml as _ox
from lexgraph_lah.core.ooxml_edit import (
    Alignment,
    ParagraphEditor,
    RevisionIds,
    add_words,
    align,
    body_paragraphs,
    paragraph_text,
    plain_moves,
)
from lexgraph_lah.core.rules import record_zero_token_attestation
from lexgraph_lah.drafting.ooxml_verifier import verify_counter_docx_roundtrip
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver, normalize_regimes
from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)
from lexgraph_lah.hitl.precedent_playbook import (
    HousePosition,
    PrecedentPlaybookStore,
    default_precedent_playbook_store,
)
from lexgraph_lah.ingestion.clause_split import clause_name
from lexgraph_lah.ingestion.text_canonicalizer import is_malay
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    default_pii_session_store,
)
from lexgraph_lah.negotiation.docx_redline_critic import (
    analyze_counterparty_docx_redlines,
)
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.schemas.citation import short_citation
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    default_attestation_ledger,
)
from lexgraph_lah.security.doc_firewall import (
    sanitize_docx_bytes,
    scan_document_security,
    validate_zip_archive_safety,
)
from lexgraph_lah.telemetry.tracer import measure_latency_ms

_W = f"{{{_ox.W_URI}}}"
_Source = Literal[
    "COUNTERPARTY_ACCEPTED",
    "COUNSEL_OVERRIDE",
    "TENANT_PLAYBOOK",
    "STATUTORY_REMEDIATION",
    "BASELINE_REVERT",
    "COMMENT_ONLY",
]
# What to do with a change when nobody says otherwise.
_USUAL: dict[_d.RedlineClassification, _d.CounselDisposition] = {
    "DEONTIC_REGRESSION": "COUNTER_PROPOSE_FALLBACK",
    "COMMENT_CONFLICT": "ESCALATE_COMMENT_ONLY",
    "COMPLIANT_ACCEPT": "ACCEPT_COUNTERPARTY",
    "NEUTRAL_EDIT": "ACCEPT_COUNTERPARTY",
}
# How a margin comment starts, in EN and BM.
_NOT_AGREED = ("Not agreed.", "Tidak dipersetujui.")
_REDRAFTED = (
    "Not agreed as drafted. We propose the wording shown here.",
    "Tidak dipersetujui seperti yang digubal. Kami mencadangkan kata-kata yang ditunjukkan di sini.",
)
_PUT_BACK = (
    "Not agreed. We have put back the earlier wording.",
    "Tidak dipersetujui. Kami telah mengembalikan kata-kata terdahulu.",
)
_TO_DISCUSS = ("To be discussed.", "Perlu dibincangkan.")


@dataclass(slots=True)
class _Answer:
    """What to do with one change of the counterparty, and what to say about it."""

    delta: _d.ClauseRedlineDelta
    disposition: _d.CounselDisposition
    source: _Source
    comment: str
    citations: list[str]
    edits: list[_d.ClauseEdit] = field(default_factory=list)
    custom_text: str = ""
    house: HousePosition | None = None

    @property
    def has_text(self) -> bool:
        return bool(self.delta.proposed_text or self.delta.baseline_text)

    @property
    def changes_text(self) -> bool:
        return self.delta.baseline_text.strip() != self.delta.proposed_text.strip()


def _cited(
    delta: _d.ClauseRedlineDelta, store: TemporalGraphStore, *, malay: bool
) -> tuple[list[str], list[str]]:
    """The provisions behind a finding: in full for the report, in short for a comment."""
    nodes = [store.nodes[i] for i in delta.violated_statute_ids if i in store.nodes]
    full = (n.reference for n in nodes)
    short = (short_citation(n.act_number, n.section_code, malay=malay) for n in nodes)
    return list(dict.fromkeys(full)), list(dict.fromkeys(short))


def _margin_comment(
    delta: _d.ClauseRedlineDelta,
    disposition: _d.CounselDisposition,
    sources: list[str],
    *,
    malay: bool,
) -> str:
    """What the counterparty reads next to our answer. Says nothing of our own policies."""
    if disposition == "ACCEPT_COUNTERPARTY":
        return ""
    lead = {
        "COUNTER_PROPOSE_FALLBACK": _REDRAFTED if delta.edits else _NOT_AGREED,
        "REJECT_REVERT_BASELINE": _PUT_BACK,
        "ESCALATE_COMMENT_ONLY": _NOT_AGREED
        if delta.classification == "COMMENT_CONFLICT"
        else _TO_DISCUSS,
    }[disposition]
    basis = f"{'Asas' if malay else 'Basis'}: {'; '.join(sources)}." if sources else ""
    return " ".join(part for part in (lead[malay], delta.margin_note, basis) if part)


def _find(
    delta: _d.ClauseRedlineDelta,
    paragraphs: list[etree._Element],
    used: set[int],
    values: dict[str, str],
) -> tuple[int, Alignment] | None:
    """The paragraph that a change is about, and where its characters are in it."""
    order = list(range(len(paragraphs)))
    if (at := delta.paragraph_index) is not None and at in range(len(paragraphs)):
        order.insert(0, at)
    for i in order:
        if i in used:
            continue
        now = align(delta.proposed_text, paragraph_text(paragraphs[i]), values)
        before = paragraph_text(paragraphs[i], before=True)
        if now and align(delta.baseline_text, before, values):
            return i, now
    return None


def _written_out(
    answer: _Answer,
    fill: Callable[[str], str],
    *,
    date: str,
    ids: RevisionIds,
) -> tuple[etree._Element, int]:
    """A paragraph with the counterparty's change, when there is no Word file to edit.

    Also returns where the text of the clause starts, after its number.
    """
    delta, paragraph = answer.delta, _ox.w_lxml_el("p")
    before, after = fill(delta.baseline_text).strip(), fill(delta.proposed_text).strip()
    text = after or before
    named = delta.clause_id.startswith("PARA-") or body_start(text)
    name = clause_name(delta.clause_id, text, malay=is_malay(text))
    label = "" if named or name.lower() in text.lower() else f"{name}: "
    for words, bold in ((label, True), (before, False)):
        if words:
            run = _ox.w_lxml_sub(paragraph, "r")
            if bold:
                _ox.w_lxml_sub(_ox.w_lxml_sub(run, "rPr"), "b")
            add_words(run, _ox.xml_safe(words))
    if before != after:
        author = delta.revisions[0].author if delta.revisions else "counterparty"
        ParagraphEditor(
            paragraph, author=author.capitalize(), date=date, new_id=ids.next
        ).rewrite(after, start=len(label))
    return paragraph, len(label)


def _carry_out(
    answer: _Answer,
    editor: ParagraphEditor,
    where: Alignment,
    offset: int,
    fill: Callable[[str], str],
) -> None:
    """Makes our changes in the paragraph of a clause."""
    if answer.disposition == "REJECT_REVERT_BASELINE":
        editor.reverse()
    elif answer.custom_text:
        text = fill(answer.custom_text)
        start = 0 if body_start(text) else body_start(editor.text[offset:])
        editor.rewrite(text, start=offset + start)
    elif not answer.delta.proposed_text and answer.edits:
        editor.restore()  # the counterparty took out the whole paragraph
    else:
        for edit in sorted(answer.edits, key=lambda e: (e.start, e.end), reverse=True):
            start, end = where.span(edit.start, edit.end)
            editor.change(offset + start, offset + end, fill(edit.new_text))


def _whole_text_edits(delta: _d.ClauseRedlineDelta) -> list[_d.ClauseEdit]:
    """For findings from before the exact changes were recorded: the recommended wording."""
    words = delta.recommended_counter_redline.strip()
    if delta.classification != "DEONTIC_REGRESSION" or not words:
        return []
    return instead(delta.proposed_text, words, delta.classification)


def compile_counter_redline_docx(
    *,
    document_id: str = "COUNTER-REDLINE-001",
    docx_bytes: bytes | None = None,
    filename: str | None = None,
    diff: _d.CounterpartyRedlineDiff | None = None,
    baseline_text: str | None = None,
    proposed_text: str | None = None,
    revisions: list[_d.RedlineRevisionInput] | None = None,
    comments: list[_d.CommentAnnotation] | None = None,
    dispositions: dict[str, _d.CounselDisposition | _d.ClauseDispositionOverride]
    | None = None,
    counsel_author: str | None = None,
    counsel_initials: str | None = None,
    as_of_date: date | None = None,
    regimes: list[str] | None = None,
    territorial_scope: _d.TerritorialScope | str = _d.TerritorialScope.ALL_MALAYSIA,
    tenant_id: str = "default-tenant",
    audit_session_id: str | None = None,
    rehydrate_pii: bool = True,
    use_tenant_playbook: bool = True,
    preferred_playbook_tier: _d.PlaybookTier = "TIER_2_FALLBACK",
    store: TemporalGraphStore | None = None,
    ledger: AttestationLedger | None = None,
    pii_store: EncryptedPIISessionStore | None = None,
    playbook_store: PrecedentPlaybookStore | None = None,
    timestamp_iso: str | None = None,
) -> tuple[bytes, _d.CounterRedlineCompileResult]:
    """Answers a counterparty's redline in its own Word file, without any LLM.

    Our changes are tracked and touch only the words that have to change. Without a Word
    file a new one is written that shows the counterparty's changes and ours.
    """
    gs, al = store or get_default_temporal_store(), ledger or default_attestation_ledger
    vs, pbs = (
        pii_store or default_pii_session_store,
        playbook_store or default_precedent_playbook_store,
    )
    author = (
        counsel_author or settings.counter_redline_default_author
    ).strip() or "LexGraph Counsel"
    initials = (
        counsel_initials or settings.counter_redline_default_initials
    ).strip() or "LGC"
    rev_date = timestamp_iso or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    safe_docx: bytes | None = None
    if docx_bytes is not None:
        validate_zip_archive_safety(docx_bytes)
        scan_document_security(
            document_id=document_id,
            file_bytes=docx_bytes,
            filename=filename or f"{document_id}.docx",
        )
        safe_docx, _ = sanitize_docx_bytes(docx_bytes, document_id)
    in_place = safe_docx is not None

    with measure_latency_ms() as elapsed:
        sid = (
            audit_session_id
            or (diff.audit_session_id if diff else None)
            or f"neg-{uuid.uuid4().hex[:12]}"
        )
        if diff is None:
            diff = analyze_counterparty_docx_redlines(
                document_id=document_id,
                docx_bytes=safe_docx,
                filename=filename,
                revisions=revisions,
                baseline_text=baseline_text,
                proposed_text=proposed_text,
                comments=comments,
                as_of_date=as_of_date,
                regimes=regimes,
                territorial_scope=territorial_scope,
                tenant_id=tenant_id,
                audit_session_id=sid,
                store=gs,
                ledger=al,
                pii_store=vs,
            )
        eff_d = as_of_date or diff.as_of_date
        eff_s = (
            territorial_scope
            if isinstance(territorial_scope, _d.TerritorialScope)
            else _d.TerritorialScope(str(territorial_scope))
        )
        eff_r = normalize_regimes(regimes or diff.regimes or ["ACT_709"])
        env = diff.deontic_envelope or DeonticEnvelopeResolver(gs).resolve(
            regimes=eff_r, as_of_date=eff_d, territorial_scope=eff_s
        )
        lp = vs.load_session(tenant_id, sid) if (rehydrate_pii and sid) else None
        pii_map = dict(lp) if isinstance(lp, dict) else {}
        rehydrated = 0

        def _fill(text: str) -> str:
            """Puts masked personal data back."""
            nonlocal rehydrated
            text, hits = _ox.rehydrate_with_count(text, pii_map)
            rehydrated += hits
            return text

        def _answer(delta: _d.ClauseRedlineDelta) -> _Answer:
            said = (dispositions or {}).get(delta.clause_id)
            own = said if isinstance(said, _d.ClauseDispositionOverride) else None
            disposition = (
                own.disposition
                if own
                else said
                if isinstance(said, str)
                else delta.suggested_disposition or _USUAL[delta.classification]
            )
            clause = delta.proposed_text or delta.baseline_text
            malay = is_malay(clause or delta.margin_note)
            full, short = _cited(delta, gs, malay=malay)
            answer = _Answer(
                delta,
                cast(_d.CounselDisposition, disposition),
                "COMMENT_ONLY",
                _margin_comment(
                    delta, cast(_d.CounselDisposition, disposition), short, malay=malay
                ),
                full,
            )
            if own and own.custom_comment and own.custom_comment.strip():
                answer.comment = own.custom_comment.strip()
            if disposition == "ACCEPT_COUNTERPARTY":
                answer.source = "COUNTERPARTY_ACCEPTED"
            elif disposition == "REJECT_REVERT_BASELINE":
                answer.source = "BASELINE_REVERT"
            elif disposition == "COUNTER_PROPOSE_FALLBACK":
                if own and own.custom_text and own.custom_text.strip():
                    answer.custom_text = own.custom_text.strip()
                    answer.source = "COUNSEL_OVERRIDE"
                    return answer
                answer.edits = (
                    delta.edits if delta.edits is not None else _whole_text_edits(delta)
                )
                if not answer.edits:
                    return answer
                answer.source = "STATUTORY_REMEDIATION"
                house = (
                    pbs.position_for(
                        tenant_id=tenant_id,
                        clause_text=clause,
                        envelope=env,
                        preferred_tier=own.playbook_tier
                        if own
                        else preferred_playbook_tier,
                    )
                    if use_tenant_playbook
                    else None
                )
                if house and any(
                    house.deals_with(k) for e in answer.edits for k in e.fixes
                ):
                    answer.house, answer.source = house, "TENANT_PLAYBOOK"
                    answer.edits = in_other_words(
                        delta.proposed_text,
                        answer.edits,
                        lambda k: house.text if house.deals_with(k) else None,
                    )
            return answer

        answers = [_answer(delta) for delta in diff.clause_deltas]

        items: dict[str, bytes | str] = {}
        if safe_docx is not None:
            with zipfile.ZipFile(io.BytesIO(safe_docx), "r") as zin:
                items = {n: zin.read(n) for n in zin.namelist()}
            root = _ox.parse_xml(cast(bytes, items["word/document.xml"]))
            plain_moves(root)
        else:
            root = etree.Element(
                f"{_W}document", nsmap=cast(Any, {"w": _ox.W_URI, "r": _ox.R_URI})
            )
        if (body := root.find(f"{_W}body")) is None:
            body = _ox.w_lxml_sub(root, "body")
        if not in_place:
            title = _ox.w_lxml_sub(_ox.w_lxml_sub(body, "p"), "r")
            _ox.w_lxml_sub(title, "t", xml_space="preserve").text = _ox.xml_safe(
                f"Counter-draft of {document_id}, prepared by {author}. Law as of {eff_d.isoformat()}."
            )
        ids = RevisionIds(root)
        old_comments = cast("bytes | None", items.get("word/comments.xml"))
        comment_id = _ox.last_comment_id(root, old_comments)
        paragraphs = [p for p, _ in body_paragraphs(body)]
        used: set[int] = set()
        new_comments = list[tuple[int, str, str, str, str]]()
        actions = list[_d.CompiledClauseAction]()
        done: dict[_d.CounselDisposition, int] = {}

        def _comment(editor: ParagraphEditor, text: str) -> str:
            nonlocal comment_id
            comment_id += 1
            editor.comment(comment_id)
            new_comments.append((comment_id, author, initials, rev_date, _fill(text)))
            return str(comment_id)

        def _editor(paragraph: etree._Element) -> ParagraphEditor:
            return ParagraphEditor(
                paragraph, author=author, date=rev_date, new_id=ids.next
            )

        for answer in answers:
            delta, disposition = answer.delta, answer.disposition
            accepted = disposition == "ACCEPT_COUNTERPARTY"
            if accepted and not answer.changes_text and not answer.comment:
                continue
            editor, noted = None, None
            if in_place and answer.has_text:
                _fill(delta.proposed_text or delta.baseline_text)
                if found := _find(delta, paragraphs, used, pii_map):
                    used.add(found[0])
                    editor, where, offset = _editor(paragraphs[found[0]]), found[1], 0
            elif answer.has_text:
                paragraph, offset = _written_out(answer, _fill, date=rev_date, ids=ids)
                body.append(paragraph)
                paragraphs.append(paragraph)
                editor = _editor(paragraph)
                matched = align(delta.proposed_text, editor.text[offset:], pii_map)
                where = matched or Alignment([])
            if editor is None:
                # Not in the file: say it at the start of the document instead.
                first = next((p for p in paragraphs if paragraph_text(p).strip()), None)
                if first is not None and answer.comment:
                    wording = " ".join(e.new_text.strip() for e in answer.edits)
                    about = "" if not answer.has_text else f"{delta.clause_id}: "
                    noted = _comment(
                        _editor(first), f"{about}{answer.comment} {wording}".strip()
                    )
            else:
                if not accepted and disposition != "ESCALATE_COMMENT_ONLY":
                    _carry_out(answer, editor, where, offset, _fill)
                if answer.comment:
                    noted = _comment(editor, answer.comment)
                if accepted:
                    editor.accept()
            done[disposition] = done.get(disposition, 0) + 1
            actions.append(
                _d.CompiledClauseAction(
                    clause_id=delta.clause_id,
                    classification=delta.classification,
                    disposition=disposition,
                    counter_text_source=answer.source,
                    playbook_rule_id=answer.house.rule.rule_id
                    if answer.house
                    else None,
                    playbook_tier=answer.house.tier if answer.house else None,
                    comment_id=noted,
                    cited_provisions=answer.citations,
                    emitted_del=editor is not None and editor.marked("del"),
                    emitted_ins=editor is not None and editor.marked("ins"),
                )
            )

        comments_xml = _ox.merge_comments_xml(old_comments, new_comments)
        if in_place:
            for node in root.iter(f"{_W}t", f"{_W}delText") if pii_map else ():
                node.text = _fill(node.text or "")
            for name, ensure in (
                ("[Content_Types].xml", _ox.ensure_content_types),
                ("word/_rels/document.xml.rels", _ox.ensure_doc_rels),
                ("word/settings.xml", _ox.ensure_settings),
            ):
                items[name] = ensure(cast("bytes | None", items.get(name)))
            items |= {
                "word/document.xml": _ox.lxml_bytes(root),
                "word/comments.xml": comments_xml,
            }
        else:
            _ox.w_lxml_sub(body, "sectPr")
            items = _ox.minimal_docx_parts(_ox.lxml_bytes(root), comments_xml)
        out_b = _ox.write_deterministic_zip(items, sort_keys=False, fixed_dt=None)
        rt = verify_counter_docx_roundtrip(
            out_b,
            document_id=document_id,
            as_of_date=eff_d,
            regimes=eff_r,
            territorial_scope=eff_s,
            store=gs,
            author=author,
        )
        out_sha = hashlib.sha256(out_b).hexdigest()
        c_spans = list(
            dict.fromkeys(
                sp
                for d in diff.clause_deltas
                for sp in (d.source_span_ids or d.violated_statute_ids)
            )
        )

    counts = {
        "accepted_count": done.get("ACCEPT_COUNTERPARTY", 0),
        "counter_proposed_count": done.get("COUNTER_PROPOSE_FALLBACK", 0),
        "reverted_count": done.get("REJECT_REVERT_BASELINE", 0),
        "comments_appended": len(new_comments),
        "rehydrated_pii_count": rehydrated,
    }
    manifest, tel, _ = record_zero_token_attestation(
        ledger=al,
        store=gs,
        document_id=document_id,
        input_doc_sha256=out_sha,
        graph_state_hash=env.envelope_hash,
        as_of_date=eff_d,
        regimes=eff_r,
        territorial_scope=eff_s.value,
        latency_ms=elapsed[0],
        citation_span_ids=c_spans,
        tenant_id=tenant_id,
        trace_prefix="counter-docx",
        manifest_id=f"CRD-{uuid.uuid4().hex[:12].upper()}",
        model_used="deterministic-counter-redline-compiler",
        active_statute_count=len(env.active_node_ids),
        extra_attributes={
            **{f"counter_docx.{name}": n for name, n in counts.items()},
            "counter_docx.post_remediation_verified": rt.post_remediation_verified,
        },
    )
    res = _d.CounterRedlineCompileResult(
        document_id=document_id,
        filename=f"{(filename or document_id).removesuffix('.docx')}_counter_redline.docx",
        audit_session_id=sid,
        as_of_date=eff_d,
        regimes=eff_r,
        territorial_scope=eff_s,
        counsel_author=author,
        in_place_ooxml_mutation=in_place,
        **counts,
        escalated_count=done.get("ESCALATE_COMMENT_ONLY", 0),
        output_docx_sha256=out_sha,
        docx_base64=base64.b64encode(out_b).decode("ascii"),
        clause_actions=actions,
        attestation_manifest=manifest,
        telemetry=tel,
        post_remediation_verified=rt.post_remediation_verified,
        roundtrip_verification=rt,
        roundtrip_diagnostics=rt.residual_diagnostics,
        disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
    )
    return out_b, res


__all__ = ["compile_counter_redline_docx"]
