"""Zero-token closed-loop counterparty `.docx` counter-redline compiler."""

from __future__ import annotations

import base64
import copy
import hashlib
import io
import re
import uuid
import zipfile
from datetime import UTC, date, datetime
from typing import Any
from xml.etree import ElementTree as ET

from lexgraph_lah.config import settings
from lexgraph_lah.core import ooxml as _ox
from lexgraph_lah.core.rules import record_zero_token_attestation
from lexgraph_lah.drafting.ooxml_verifier import verify_counter_docx_roundtrip
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver, normalize_regimes
from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)
from lexgraph_lah.hitl.precedent_playbook import (
    PrecedentPlaybookStore,
    default_precedent_playbook_store,
)
from lexgraph_lah.ingestion.contract_ast import extract_numeric_sla_from_text
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    default_pii_session_store,
)
from lexgraph_lah.negotiation.docx_redline_critic import (
    analyze_counterparty_docx_redlines,
)
from lexgraph_lah.schemas import domain as _d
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
_WS_RE = re.compile(r"\s+")
_TIER_FIELD = {
    "TIER_1_PREFERRED": "tier_1_preferred",
    "TIER_2_FALLBACK": "tier_2_fallback",
    "TIER_3_STATUTORY_FLOOR": "tier_3_statutory_floor",
}


def _norm_key(text: str) -> str:
    return _WS_RE.sub(" ", (text or "").lower()).strip()


def _extract_rpr(p_el: ET.Element) -> ET.Element | None:
    return next(
        (
            copy.deepcopy(rpr)
            for r in p_el.iter(f"{_W}r")
            if (rpr := r.find(f"{_W}rPr")) is not None
        ),
        None,
    )


def _prefix_cid(cid: str, text: str) -> str:
    c = (cid or "").strip()
    return (
        text
        if (not c or c.startswith(("PARA-", "COMMENT-")) or c.lower() in text.lower())
        else f"{c}: {text}"
    )


def _resolve_bilingual_remediation(
    *,
    delta: _d.ClauseRedlineDelta,
    store: TemporalGraphStore,
    envelope: _d.CompositeDeonticEnvelope | None = None,
) -> tuple[str, list[str]]:
    en = (delta.recommended_counter_redline or delta.baseline_text or "").strip()
    if delta.classification in {"DEONTIC_REGRESSION", "COMMENT_CONFLICT"}:
        en = _prefix_cid(delta.clause_id, en)
    cits, bm_snips = list[str](), list[str]()
    nb = envelope.resolved_bounds.get("incident_notice_max_hours") if envelope else None
    rb = envelope.resolved_bounds.get("full_report_max_days") if envelope else None
    lh = (
        float(nb.strictest_value)
        if nb and isinstance(nb.strictest_value, (int, float))
        else None
    )
    ld = (
        float(rb.strictest_value)
        if rb and isinstance(rb.strictest_value, (int, float))
        else None
    )
    for sid in delta.violated_statute_ids:
        if (nd := store.nodes.get(sid)) is None:
            cits.append(sid)
            continue
        cits.append(
            f"{nd.act_number} {nd.section_code}"
            + (f" [{nd.gazette_ref}]" if nd.gazette_ref else "")
        )
        if nd.translation_node_id and (bn := store.nodes.get(nd.translation_node_id)):
            bf = bn.text.strip()
            bh, bd = extract_numeric_sla_from_text(bf)
            if (
                (lh is not None and bh is not None and bh > lh)
                or (ld is not None and bd is not None and bd > ld)
            ) and lh is not None:
                hs = f"{int(lh)}" if lh.is_integer() else f"{lh:g}"
                bf = f"Notis insiden siber dan data peribadi wajib dikemukakan dalam tempoh {hs} jam serta mengekalkan liabiliti berkanun penuh dan hak audit."
            elif len(bf) > 180:
                bf = bf[:177].rstrip() + "..."
            bm_snips.append(f"{bn.act_number} {bn.section_code}: {bf}")
    if not cits and delta.breached_bounds:
        cits.extend(delta.breached_bounds[:3])
    composed = (
        f"{en} | BM: {bm_snips[0]}"
        if bm_snips and "BM:" not in en and "Bahasa Melayu" not in en
        else en
    )
    return composed, cits


def _select_playbook_text(
    rule: _d.PrecedentPlaybookRule, preferred: _d.PlaybookTier
) -> tuple[str, _d.PlaybookTier]:
    val = getattr(rule, _TIER_FIELD.get(preferred, "tier_2_fallback"))
    return (val, preferred) if val else (rule.tier_1_preferred, "TIER_1_PREFERRED")


def _format_margin_comment(
    *,
    delta: _d.ClauseRedlineDelta,
    disposition: _d.CounselDisposition,
    citations: list[str],
    as_of_date: date,
    envelope: _d.CompositeDeonticEnvelope | None,
    pb_rule: _d.PrecedentPlaybookRule | None,
    pb_tier: _d.PlaybookTier | None,
    custom_comment: str | None = None,
) -> str:
    parts = [
        f"[LexGraph Counter-Redline | {delta.clause_id} | {delta.classification} -> {disposition} | as_of={as_of_date.isoformat()}]"
    ]
    if citations or delta.violated_statute_ids:
        parts.append(
            "Provisions: "
            + (
                "; ".join(citations)
                if citations
                else ", ".join(delta.violated_statute_ids)
            )
        )
    if envelope is not None and envelope.resolved_bounds:
        bn = [
            f"{b.dominating_citation} ({b.dominating_regime}): {mk} {b.operator} {b.strictest_value}"
            + (f" {b.unit}" if b.unit else "")
            for mk, b in sorted(envelope.resolved_bounds.items())
        ]
        parts.append("Deontic Bound: " + "; ".join(bn[:3]))
    elif delta.breached_bounds:
        parts.append("Breached Bounds: " + "; ".join(delta.breached_bounds))
    if pb_rule is not None:
        parts.append(
            f"Tenant Playbook: {pb_rule.rule_id} ({pb_tier or 'TIER_2_FALLBACK'})"
        )
    if custom_comment:
        parts.append(f"Counsel Note: {custom_comment.strip()}")
    elif delta.rationale:
        parts.append(f"Rationale: {delta.rationale.strip()}")
    return " | ".join(parts)


def _populate_paragraph_children(
    p_el: ET.Element,
    *,
    disposition: _d.CounselDisposition,
    old_text: str,
    counter_text: str,
    accepted_text: str,
    author: str,
    rev_date: str,
    rev_counter: list[int],
    comment_id: int | None,
    rpr_template: ET.Element | None = None,
) -> tuple[bool, bool]:
    ppr, rpr = (
        p_el.find(f"{_W}pPr"),
        rpr_template if rpr_template is not None else _extract_rpr(p_el),
    )
    for child in list(p_el):
        p_el.remove(child)
    if ppr is not None:
        p_el.append(ppr)

    def _run(tt: str, txt: str) -> ET.Element:
        r = _ox.w_el_et("r")
        if rpr is not None:
            r.append(copy.deepcopy(rpr))
        r.append(_ox.w_el_et(tt, {_ox.XML_SPACE: "preserve"}, txt))
        return r

    def _rev(tag: str, tt: str, txt: str) -> ET.Element:
        rid = str(rev_counter[0])
        rev_counter[0] += 1
        el = _ox.w_el_et(
            tag, {f"{_W}id": rid, f"{_W}author": author, f"{_W}date": rev_date}
        )
        el.append(_run(tt, txt))
        return el

    em_del = em_ins = False
    if comment_id is not None:
        p_el.append(_ox.w_el_et("commentRangeStart", {f"{_W}id": str(comment_id)}))
    if disposition in {"ACCEPT_COUNTERPARTY", "ESCALATE_COMMENT_ONLY"}:
        p_el.append(
            _run(
                "t", accepted_text if disposition == "ACCEPT_COUNTERPARTY" else old_text
            )
        )
    else:
        if old_text:
            p_el.append(_rev("del", "delText", old_text))
            p_el.append(_run("t", " "))
            em_del = True
        if counter_text:
            p_el.append(_rev("ins", "t", counter_text))
            em_ins = True
    if comment_id is not None:
        p_el.append(_ox.w_el_et("commentRangeEnd", {f"{_W}id": str(comment_id)}))
        ref_r = _ox.w_el_et("r")
        ref_r.append(_ox.w_el_et("commentReference", {f"{_W}id": str(comment_id)}))
        p_el.append(ref_r)
    return em_del, em_ins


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
    """Compile a zero-token Microsoft Word counter-redline `.docx` response turn."""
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
    in_place = False
    if docx_bytes is not None:
        validate_zip_archive_safety(docx_bytes)
        scan_document_security(
            document_id=document_id,
            file_bytes=docx_bytes,
            filename=filename or f"{document_id}.docx",
        )
        safe_docx, _ = sanitize_docx_bytes(docx_bytes, document_id)
        in_place = True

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
        pii_map, ov_map = dict(lp) if isinstance(lp, dict) else {}, dispositions or {}
        cnt = {"acc": 0, "ctr": 0, "rev": 0, "esc": 0, "rh": 0}
        prep: list[tuple[Any, ...]] = []
        for delta in diff.clause_deltas:
            raw_ov = ov_map.get(delta.clause_id)
            ov = raw_ov if isinstance(raw_ov, _d.ClauseDispositionOverride) else None
            disp: _d.CounselDisposition = (
                ov.disposition
                if ov
                else (
                    raw_ov
                    if isinstance(raw_ov, str)
                    else (
                        "ACCEPT_COUNTERPARTY"
                        if delta.classification in {"COMPLIANT_ACCEPT", "NEUTRAL_EDIT"}
                        else "COUNTER_PROPOSE_FALLBACK"
                    )
                )
            )  # type: ignore[assignment]
            tc = ov.playbook_tier if ov else preferred_playbook_tier
            mpb, pbt = None, None
            stat_rem, cits = _resolve_bilingual_remediation(
                delta=delta, store=gs, envelope=env
            )
            old_raw, ctr_raw = (
                (delta.proposed_text or delta.baseline_text or "").strip(),
                stat_rem,
            )
            if disp == "ACCEPT_COUNTERPARTY":
                src, cnt["acc"] = "COUNTERPARTY_ACCEPTED", cnt["acc"] + 1
            elif disp == "REJECT_REVERT_BASELINE":
                src, ctr_raw, cnt["rev"] = (
                    "BASELINE_REVERT",
                    (delta.baseline_text or old_raw).strip(),
                    cnt["rev"] + 1,
                )
            elif disp == "ESCALATE_COMMENT_ONLY":
                src, ctr_raw, cnt["esc"] = "COMMENT_ONLY", old_raw, cnt["esc"] + 1
            else:
                cnt["ctr"] += 1
                if ov and ov.custom_text and ov.custom_text.strip():
                    ctr_raw, src = ov.custom_text.strip(), "COUNSEL_OVERRIDE"
                else:
                    if use_tenant_playbook:
                        mpb = pbs.match_clause(
                            tenant_id=tenant_id,
                            clause_text=delta.proposed_text or delta.baseline_text,
                            regimes=eff_r,
                            territorial_scope=eff_s.value,
                            preferred_tier=tc,
                        )
                    if mpb is not None:
                        sel, pbt = _select_playbook_text(mpb, tc)
                        ctr_raw, src = (
                            _prefix_cid(delta.clause_id, sel),
                            "TENANT_PLAYBOOK",
                        )
                    else:
                        ctr_raw, src = stat_rem, "STATUTORY_REMEDIATION"
            old_out, c1 = _ox.rehydrate_with_count(old_raw, pii_map)
            ctr_out, c2 = _ox.rehydrate_with_count(ctr_raw, pii_map)
            cnt["rh"] += c1 + c2 + c1
            cbody: str | None = None
            if (
                disp != "ACCEPT_COUNTERPARTY"
                or (ov and ov.custom_comment)
                or delta.violated_statute_ids
                or delta.breached_bounds
            ):
                cbody, c4 = _ox.rehydrate_with_count(
                    _format_margin_comment(
                        delta=delta,
                        disposition=disp,
                        citations=cits,
                        as_of_date=eff_d,
                        envelope=env,
                        pb_rule=mpb,
                        pb_tier=pbt,
                        custom_comment=ov.custom_comment if ov else None,
                    ),
                    pii_map,
                )
                cnt["rh"] += c4
            prep.append((delta, disp, src, old_out, ctr_out, cbody, mpb, pbt, cits))

        zip_items: dict[str, bytes | str] = {}
        if in_place and safe_docx is not None:
            with zipfile.ZipFile(io.BytesIO(safe_docx), "r") as zin:
                zip_items = {n: zin.read(n) for n in zin.namelist()}
            in_place = "word/document.xml" in zip_items
        paras, used = list[ET.Element](), set[int]()
        if in_place:
            rd = zip_items["word/document.xml"]
            doc_root = ET.fromstring(rd if isinstance(rd, bytes) else rd.encode())
            rc = zip_items.get("word/comments.xml")
            mr, mc = _ox.max_existing_ids(
                doc_root, rc if isinstance(rc, bytes) else None
            )
            rev_ctr, com_ctr = [mr + 1], mc + 1
            if (body := doc_root.find(f"{_W}body")) is None:
                body = _ox.w_el_et("body")
                doc_root.append(body)
            paras = _ox.collect_all_body_paragraphs(body)
        else:
            doc_root, body = ET.Element(f"{_W}document"), _ox.w_el_et("body")
            doc_root.append(body)
            hp, hr = _ox.w_el_et("p"), _ox.w_el_et("r")
            hr.append(
                _ox.w_el_et(
                    "t",
                    {_ox.XML_SPACE: "preserve"},
                    f"LEXGRAPH COUNTER-REDLINE TURN | Document: {document_id} | Counsel: {author} | As-Of: {eff_d.isoformat()} | Regimes: {', '.join(eff_r)}",
                )
            )
            hp.append(hr)
            body.append(hp)
            rev_ctr, com_ctr = [1], 1

        def _match(delta: _d.ClauseRedlineDelta, old_out: str) -> int | None:
            cl = delta.clause_id.lower()
            ks = [
                _norm_key(old_out),
                _norm_key(_ox.rehydrate_with_count(delta.baseline_text, pii_map)[0]),
                _norm_key(delta.proposed_text),
                _norm_key(delta.baseline_text),
            ]
            for i, p_el in enumerate(paras):
                if (
                    i not in used
                    and (sf := _norm_key(_ox.extract_paragraph_surface(p_el)))
                    and (
                        any(k and (k in sf or sf in k) for k in ks) or (cl and cl in sf)
                    )
                ):
                    return i
            return next(
                (
                    i
                    for i, p_el in enumerate(paras)
                    if i not in used and _ox.extract_paragraph_surface(p_el).strip()
                ),
                None,
            )

        new_coms, actions = (
            list[tuple[int, str, str, str, str]](),
            list[_d.CompiledClauseAction](),
        )
        for delta, disp, src, old_out, ctr_out, cbody, mpb, pbt, cits in prep:
            cid_i: int | None = None
            if cbody is not None:
                cid_i, com_ctr = com_ctr, com_ctr + 1
                new_coms.append((cid_i, author, initials, rev_date, cbody))
            if in_place and (pidx := _match(delta, old_out)) is not None:
                tp = paras[pidx]
                used.add(pidx)
            else:
                tp = _ox.w_el_et("p")
                if in_place and (sp := body.find(f"{_W}sectPr")) is not None:
                    body.insert(list(body).index(sp), tp)
                else:
                    body.append(tp)
            acc_out = _ox.rehydrate_with_count(
                delta.proposed_text or delta.baseline_text, pii_map
            )[0].strip()
            ed, ei = _populate_paragraph_children(
                tp,
                disposition=disp,
                old_text=old_out,
                counter_text=ctr_out,
                accepted_text=acc_out,
                author=author,
                rev_date=rev_date,
                rev_counter=rev_ctr,
                comment_id=cid_i,
            )
            actions.append(
                _d.CompiledClauseAction(
                    clause_id=delta.clause_id,
                    classification=delta.classification,
                    disposition=disp,
                    counter_text_source=src,
                    playbook_rule_id=mpb.rule_id if mpb else None,
                    playbook_tier=pbt,
                    comment_id=str(cid_i) if cid_i is not None else None,
                    cited_provisions=cits or list(delta.violated_statute_ids),
                    emitted_del=ed,
                    emitted_ins=ei,
                )
            )

        if in_place:
            if rehydrate_pii and pii_map:
                for i, p_el in enumerate(paras):
                    if i not in used:
                        for t_el in p_el.iter():
                            if t_el.tag in {f"{_W}t", f"{_W}delText"} and t_el.text:
                                upd, c_n = _ox.rehydrate_with_count(t_el.text, pii_map)
                                if c_n:
                                    t_el.text, cnt["rh"] = upd, cnt["rh"] + c_n
            zip_items["word/document.xml"] = ET.tostring(
                doc_root, encoding="utf-8", xml_declaration=True
            )
            for k, fn in (
                ("[Content_Types].xml", _ox.ensure_content_types),
                ("word/_rels/document.xml.rels", _ox.ensure_doc_rels),
                ("word/settings.xml", _ox.ensure_settings),
            ):
                rv = zip_items.get(k)
                zip_items[k] = fn(rv if isinstance(rv, bytes) else None)
            if new_coms or "word/comments.xml" in zip_items:
                cr = zip_items.get("word/comments.xml")
                zip_items["word/comments.xml"] = _ox.merge_comments_xml(
                    cr if isinstance(cr, bytes) else None, new_coms
                )
        else:
            body.append(_ox.w_el_et("sectPr"))
            zip_items = _ox.minimal_docx_parts(
                ET.tostring(doc_root, encoding="utf-8", xml_declaration=True),
                _ox.merge_comments_xml(None, new_coms),
            )
        out_b = _ox.write_deterministic_zip(zip_items, sort_keys=False, fixed_dt=None)
        rt = verify_counter_docx_roundtrip(
            out_b,
            document_id=document_id,
            as_of_date=eff_d,
            regimes=eff_r,
            territorial_scope=eff_s,
            store=gs,
            source_docx_bytes=safe_docx,
        )
        out_sha = hashlib.sha256(out_b).hexdigest()
        c_spans = list(
            dict.fromkeys(
                sp
                for d in diff.clause_deltas
                for sp in (d.source_span_ids or d.violated_statute_ids)
            )
        )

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
            "counter_docx.accepted_count": cnt["acc"],
            "counter_docx.counter_proposed_count": cnt["ctr"],
            "counter_docx.reverted_count": cnt["rev"],
            "counter_docx.comments_appended": len(new_coms),
            "counter_docx.rehydrated_pii_count": cnt["rh"],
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
        accepted_count=cnt["acc"],
        counter_proposed_count=cnt["ctr"],
        reverted_count=cnt["rev"],
        escalated_count=cnt["esc"],
        comments_appended=len(new_coms),
        rehydrated_pii_count=cnt["rh"],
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

_ensure_clause_prefix = _prefix_cid
_extract_paragraph_surface = _ox.extract_paragraph_surface
