"""Deterministic OOXML revision-accept & closed-loop re-ingestion verifier."""

from __future__ import annotations

import base64
import copy
import io
import re
import zipfile
from datetime import date
from typing import TYPE_CHECKING, Any, TypeGuard

from lxml import etree

from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.core import ooxml as _ox
from lexgraph_lah.drafting.ooxml_builder import validate_ooxml_package
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.ingestion.contract_ast import (
    build_contract_ast,
    extract_docx_structured,
)
from lexgraph_lah.middleware.pii_scrubber import EncryptedPIISessionStore
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.security.attestation_ledger import AttestationLedger
from lexgraph_lah.security.doc_firewall import (
    scan_document_security,
    validate_zip_archive_safety,
)

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_W = f"{{{_ox.W_URI}}}"
_DROP_TAGS_RAW = (
    "del moveFrom moveFromRangeStart moveFromRangeEnd moveToRangeStart "
    "moveToRangeEnd delText rPrChange pPrChange tblPrChange trPrChange tcPrChange sectPrChange"
)
_DROP_TAGS = frozenset(f"{_W}{t}" for t in _DROP_TAGS_RAW.split())
_UNWRAP_TAGS = frozenset({f"{_W}ins", f"{_W}moveTo"})
_INTERNAL_CLAUSE_REF_RE = re.compile(
    r"\b(?:SEC-|Clause\s+|Klausa\s+)(\d+(?:\.\d+)*)\b", re.IGNORECASE
)
_EXT_REF_TAIL_RE = re.compile(
    r"^\s+of\s+(?:the\s+)?(?:MSA|DPA|Master|Schedule|Act|Agreement|Contract)\b",
    re.IGNORECASE,
)


def _accept_children_inplace(parent: etree._Element) -> None:
    out: list[etree._Element] = []
    for ch in list(parent):
        if ch.tag in _DROP_TAGS:
            continue
        _accept_children_inplace(ch)
        out.extend(list(ch) if ch.tag in _UNWRAP_TAGS else [ch])
    parent[:] = out


def accept_ooxml_revisions(docx_bytes: bytes) -> bytes:
    """Accept tracked insertions and strip tracked deletions across document/headers/footers."""
    validate_zip_archive_safety(docx_bytes)
    with zipfile.ZipFile(io.BytesIO(docx_bytes), "r") as zin:
        if "word/document.xml" not in zin.namelist():
            raise ValueError("Invalid .docx archive: missing word/document.xml")
        items: dict[str, bytes | str] = {n: zin.read(n) for n in zin.namelist()}
    for name, raw in list(items.items()):
        if name == "word/document.xml" or (
            name.startswith(("word/header", "word/footer")) and name.endswith(".xml")
        ):
            root = etree.fromstring(
                raw if isinstance(raw, bytes) else raw.encode(),
                parser=_ox.SAFE_XML_PARSER,
            )
            _accept_children_inplace(root)
            items[name] = _ox.lxml_bytes(root)
    return _ox.write_deterministic_zip(items, sort_keys=False, fixed_dt=None)


def _validate_minimal_ooxml_archive(docx_bytes: bytes) -> bool:
    try:
        validate_zip_archive_safety(docx_bytes)
        with zipfile.ZipFile(io.BytesIO(docx_bytes), "r") as zf:
            names = set(zf.namelist())
            return {"[Content_Types].xml", "_rels/.rels", "word/document.xml"}.issubset(
                names
            ) and _ox.validate_ooxml_xml_and_rels(zf, names)
    except (zipfile.BadZipFile, etree.XMLSyntaxError, ValueError, KeyError, OSError):
        return False


def _has_styled_runs(root: etree._Element) -> bool:
    return any(
        r.find(f"{_W}rPr") is not None
        and any(
            t.text and t.text.strip()
            for t in r.iter()
            if t.tag in {f"{_W}t", f"{_W}delText"}
        )
        for r in root.iter(f"{_W}r")
    )


def verify_rpr_preservation(
    source_docx_bytes: bytes | None, output_docx_bytes: bytes
) -> bool:
    """Verify `<w:rPr>` run formatting is preserved across mutated `<w:ins>` runs."""
    try:
        with zipfile.ZipFile(io.BytesIO(output_docx_bytes), "r") as zout:
            out_root = etree.fromstring(
                zout.read("word/document.xml"), parser=_ox.SAFE_XML_PARSER
            )
    except (zipfile.BadZipFile, etree.XMLSyntaxError, KeyError, OSError):
        return False
    if source_docx_bytes is not None:
        try:
            with zipfile.ZipFile(io.BytesIO(source_docx_bytes), "r") as zin:
                if not _has_styled_runs(
                    etree.fromstring(
                        zin.read("word/document.xml"), parser=_ox.SAFE_XML_PARSER
                    )
                ):
                    return True
        except (zipfile.BadZipFile, etree.XMLSyntaxError, KeyError, OSError):
            return True
    ins_runs = [
        r
        for ins in out_root.iter(f"{_W}ins")
        for r in ins.iter(f"{_W}r")
        if any(t.text and t.text.strip() for t in r.iter(f"{_W}t"))
    ]
    return (
        all(r.find(f"{_W}rPr") is not None for r in ins_runs)
        if ins_runs
        else _has_styled_runs(out_root)
    )


def extract_docx_cross_ref_issues(ast_graph: _d.ContractASTGraph) -> list[str]:
    """Detect broken internal `Clause N` / `SEC-N` references in the accepted AST."""
    cids = {c.clause_id for c in ast_graph.clauses}
    return list(
        dict.fromkeys(
            f"{cn.clause_id} -> missing target {tgt}"
            for cn in ast_graph.clauses
            for m in _INTERNAL_CLAUSE_REF_RE.finditer(cn.text)
            if not _EXT_REF_TAIL_RE.match(cn.text[m.end() : m.end() + 45])
            and (tgt := f"SEC-{m.group(1)}") != cn.clause_id
            and not any(cid == tgt or cid.startswith(f"{tgt}.") for cid in cids)
        )
    )


def _is_num(val: Any) -> TypeGuard[int | float]:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _bound_float(
    env: _d.CompositeDeonticEnvelope, key: str, default: float | None
) -> float | None:
    b = env.resolved_bounds.get(key)
    return float(b.strictest_value) if b and _is_num(b.strictest_value) else default


def _rt_fail(msg: str, diag: dict[str, Any], **kw: Any) -> _d.DocxRoundTripVerification:
    return _d.DocxRoundTripVerification(
        post_remediation_verified=False,
        firewall_passed=kw.get("fw_ok", False),
        ooxml_package_valid=False,
        rpr_preserved=kw.get("rpr_ok", False),
        residual_breaches=[msg],
        residual_breach_count=1,
        residual_diagnostics=diag,
    )


def _evaluate_accepted_ast_breaches(
    *,
    ast_graph: _d.ContractASTGraph,
    as_of_date: date,
    regimes: list[str],
    territorial_scope: _d.TerritorialScope,
    store: TemporalGraphStore,
) -> list[str]:
    env = DeonticEnvelopeResolver(store).resolve(
        regimes=regimes, as_of_date=as_of_date, territorial_scope=territorial_scope
    )
    breaches = [
        f"{fc.clause_id}:{fc.category}"
        for fc in evaluate_fiscal_aige_clauses(
            ast_graph=ast_graph,
            envelope=env,
            as_of_date=as_of_date,
            store=store,
            active_statute_ids=set(env.active_node_ids),
        )
        if not (fc.is_voluntary_guideline or fc.is_pre_commencement_advisory)
    ]
    th, td = (
        _bound_float(env, "incident_notice_max_hours", 72.0) or 72.0,
        _bound_float(env, "full_report_max_days", None),
    )
    for cn in ast_graph.clauses:
        m = cn.extracted_metrics
        nh, rd = m.get("incident_notice_max_hours"), m.get("full_report_max_days")
        if _is_num(nh) and float(nh) > th:
            breaches.append(
                f"{cn.clause_id}:incident_notice_max_hours({float(nh):g}h>{th:g}h)"
            )
        if td is not None and _is_num(rd) and float(rd) > td:
            breaches.append(
                f"{cn.clause_id}:full_report_max_days({float(rd):g}d>{td:g}d)"
            )
        if m.get("processor_direct_liability") == "zero_statutory_liability_waiver":
            breaches.append(f"{cn.clause_id}:zero_statutory_liability_waiver")
        if (
            "regulator_audit_access" in env.resolved_bounds
            and m.get("regulator_audit_access") is False
        ):
            breaches.append(f"{cn.clause_id}:regulator_audit_access_waived")
    breaches.extend(
        f"{t.overriding_clause_id}:shadow_override_trap->{t.target_clause_id}"
        for t in ast_graph.shadow_override_traps
    )
    breaches.extend(
        f"{t.definition_clause_id}:narrow_definition_trap({t.term_name})"
        for t in ast_graph.narrow_definition_traps
    )
    return list(dict.fromkeys(breaches))


def verify_counter_docx_roundtrip(
    docx_bytes: bytes,
    *,
    document_id: str,
    as_of_date: date,
    regimes: list[str],
    territorial_scope: _d.TerritorialScope,
    store: TemporalGraphStore,
    source_docx_bytes: bytes | None = None,
) -> _d.DocxRoundTripVerification:
    """Accept tracked changes, re-ingest raw `.docx` bytes, and verify zero breaches."""
    pkg_ok = _validate_minimal_ooxml_archive(docx_bytes)
    sec = scan_document_security(
        document_id=f"{document_id}-RT",
        file_bytes=docx_bytes,
        filename=f"{document_id}.docx",
    )
    fw_ok, rpr_ok = (
        bool(sec.passed and not sec.findings),
        verify_rpr_preservation(source_docx_bytes, docx_bytes),
    )
    if not pkg_ok:
        return _rt_fail(
            "INVALID_OOXML_PACKAGE",
            {"error": "Malformed OOXML package after compilation."},
            fw_ok=fw_ok,
            rpr_ok=rpr_ok,
        )
    acc = accept_ooxml_revisions(docx_bytes)
    paras, tables = extract_docx_structured(acc)
    ast_g, _ = build_contract_ast(
        document_id=f"{document_id}-ACCEPTED",
        file_bytes=acc,
        filename=f"{document_id}.docx",
        token_style="vault",
    )
    breaches = _evaluate_accepted_ast_breaches(
        ast_graph=ast_g,
        as_of_date=as_of_date,
        regimes=regimes,
        territorial_scope=territorial_scope,
        store=store,
    )
    broken = extract_docx_cross_ref_issues(ast_g)
    return _d.DocxRoundTripVerification(
        post_remediation_verified=fw_ok
        and pkg_ok
        and rpr_ok
        and not breaches
        and not broken,
        firewall_passed=fw_ok,
        ooxml_package_valid=pkg_ok,
        rpr_preserved=rpr_ok,
        residual_breach_count=len(breaches),
        residual_breaches=breaches,
        residual_mus_conflicts=0,
        broken_cross_references=broken,
        accepted_paragraph_count=len(paras),
        accepted_table_count=len(tables),
        residual_diagnostics={
            "clause_count": len(ast_g.clauses),
            "security_finding_count": len(sec.findings),
            "residual_breaches": breaches,
            "broken_cross_references": broken,
            "rpr_preserved": rpr_ok,
        },
    )


def verify_omnibus_addendum_roundtrip(
    addendum_docx_bytes: bytes,
    *,
    record: _d.DealRoomPacketRecord,
    tenant_id: str,
    store: TemporalGraphStore,
) -> _d.DocxRoundTripVerification:
    """Validate omnibus addendum `.docx` and re-ingest into Deal-Room coherence solver."""
    from lexgraph_lah.deal_room.conflict_solver import verify_deal_room_coherence

    try:
        pv = validate_ooxml_package(
            addendum_docx_bytes, filename=f"{record.packet_id}-omnibus-addendum.docx"
        )
        pkg_ok, fw_ok = bool(pv.get("valid_ooxml")), bool(pv.get("firewall_passed"))
    except ValueError as exc:
        return _rt_fail(str(exc), {"validation_error": str(exc)})
    req = _d.DealRoomVerifyRequest.model_construct(
        packet_id=f"{record.packet_id}-ROUNDTRIP",
        documents=[
            *record.documents,
            _d.DealRoomDocumentInput(
                doc_id=f"{record.packet_id}-OMNIBUS-ADDENDUM",
                title=f"Executed Omnibus Statutory Variation Addendum ({record.packet_id})",
                filename=f"{record.packet_id}-omnibus-addendum.docx",
                doc_role="AMENDMENT_SIDE_LETTER",
                docx_base64=base64.b64encode(addendum_docx_bytes).decode("ascii"),
            ),
        ],
        as_of_date=record.as_of_date,
        regimes=list(record.regimes_evaluated),
        territorial_scope=record.territorial_scope,
        audit_session_id=f"{record.audit_session_id}-rt",
    )
    post = verify_deal_room_coherence(
        req,
        tenant_id=tenant_id,
        store=store,
        ledger=AttestationLedger(":memory:"),
        pii_store=EncryptedPIISessionStore(backend="memory"),
        record_telemetry=False,
    )
    mus = [
        f"{c.conflict_id}:{c.conflict_type}({'->'.join(c.document_chain)})"
        for c in post.conflicts
    ]
    return _d.DocxRoundTripVerification(
        post_remediation_verified=pkg_ok
        and fw_ok
        and post.is_coherent
        and not post.conflicts
        and not post.security_findings,
        firewall_passed=fw_ok,
        ooxml_package_valid=pkg_ok,
        rpr_preserved=True,
        residual_breach_count=len(post.security_findings),
        residual_breaches=[
            f"{sf.category}:{sf.location}" for sf in post.security_findings
        ],
        residual_mus_conflicts=len(post.conflicts),
        broken_cross_references=[],
        accepted_paragraph_count=sum(d.clause_count for d in post.documents),
        accepted_table_count=0,
        residual_diagnostics={
            "post_is_coherent": post.is_coherent,
            "residual_conflict_count": len(post.conflicts),
            "residual_conflicts": mus,
            "precedence_order": post.precedence_order,
        },
    )


def clone_rpr(rpr: etree._Element | None) -> etree._Element | None:
    """Deep-copy a representative `<w:rPr>` formatting element for mutated runs."""
    return copy.deepcopy(rpr) if rpr is not None else None


__all__ = [
    "accept_ooxml_revisions",
    "clone_rpr",
    "extract_docx_cross_ref_issues",
    "verify_counter_docx_roundtrip",
    "verify_omnibus_addendum_roundtrip",
    "verify_rpr_preservation",
]
