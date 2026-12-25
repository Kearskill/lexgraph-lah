"""Deterministic OOXML revision-accept & closed-loop re-ingestion verifier."""

from __future__ import annotations

import base64
import io
import re
import zipfile
from datetime import date
from typing import TYPE_CHECKING, Any

from lxml import etree

from lexgraph_lah.compliance.clause_checks import clause_issues
from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.core import ooxml as _ox
from lexgraph_lah.core.ooxml_edit import paragraph_text
from lexgraph_lah.drafting.ooxml_builder import validate_ooxml_package
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.ingestion.clause_numbers import find_marks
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


def _drop_deleted_blocks(root: etree._Element) -> None:
    """Removes the table rows and paragraphs that are marked as deleted as a whole."""
    rows = [r for r in root.iter(f"{_W}tr") if r.find(f"{_W}trPr/{_W}del") is not None]
    marks = [f"{_W}pPr/{_W}rPr/{_W}{kind}" for kind in ("del", "moveFrom")]
    paragraphs = [
        p
        for p in root.iter(f"{_W}p")
        if any(p.find(mark) is not None for mark in marks)
        and not paragraph_text(p).strip()
        and p.find(f"{_W}pPr/{_W}sectPr") is None
        and (following := p.getnext()) is not None
        and following.tag == f"{_W}p"
    ]
    for block in [*rows, *paragraphs]:
        if (parent := block.getparent()) is not None:
            parent.remove(block)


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
            _drop_deleted_blocks(root)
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


def _looks(run: etree._Element) -> frozenset[bytes]:
    """The formatting of a run, leaving out how links look and its earlier formatting."""
    ignored = {f"{_W}{name}" for name in ("rPrChange", "rStyle", "color", "u")}
    return frozenset(
        etree.tostring(prop, method="c14n", exclusive=True, with_tail=False)
        for prop in run.iterfind(f"{_W}rPr/*")
        if prop.tag not in ignored
    )


def verify_rpr_preservation(docx_bytes: bytes, author: str | None = None) -> bool:
    """True when the words that an author inserted look like other words of their paragraph."""
    try:
        with zipfile.ZipFile(io.BytesIO(docx_bytes), "r") as package:
            root = _ox.parse_xml(package.read("word/document.xml"))
    except (zipfile.BadZipFile, ValueError, KeyError, OSError):
        return False
    for paragraph in root.iter(f"{_W}p"):
        inserted, others = list[frozenset[bytes]](), set[frozenset[bytes]]()
        for run in paragraph.iter(f"{_W}r"):
            if not _ox.extract_paragraph_surface(run).strip():
                continue
            mark = next(run.iterancestors(f"{_W}ins"), None)
            ours = mark is not None and author in (None, mark.get(f"{_W}author"))
            if ours and next(run.iterancestors(f"{_W}del"), None) is None:
                inserted.append(_looks(run))
            else:
                others.add(_looks(run))
        if others and not others.issuperset(inserted):
            return False
    return True


def extract_docx_cross_ref_issues(ast_graph: _d.ContractASTGraph) -> list[str]:
    """Detect broken internal `Clause N` / `SEC-N` references in the accepted AST."""
    cids = {c.clause_id for c in ast_graph.clauses}
    # The parts of a sentence ("5. The Supplier shall: 5.1 ...") are in the text of clause 5.
    cids |= {f"SEC-{m.label}" for m in find_marks(ast_graph.scrubbed_text)}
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
        )
        if not (fc.is_voluntary_guideline or fc.is_pre_commencement_advisory)
    ]
    for cn in ast_graph.clauses:
        for issue in clause_issues(cn.extracted_metrics, env, as_of_date, store):
            if issue.severity in {_d.RiskSeverity.HIGH, _d.RiskSeverity.CRITICAL}:
                breaches.append(f"{cn.clause_id}:{issue.metric}")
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
    author: str | None = None,
) -> _d.DocxRoundTripVerification:
    """Accepts all tracked changes, reads the file again and checks that nothing is left.

    `author` is who made our own changes.
    """
    pkg_ok = _validate_minimal_ooxml_archive(docx_bytes)
    sec = scan_document_security(
        document_id=f"{document_id}-RT",
        file_bytes=docx_bytes,
        filename=f"{document_id}.docx",
    )
    fw_ok, rpr_ok = (
        bool(sec.passed and not sec.findings),
        verify_rpr_preservation(docx_bytes, author),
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


__all__ = [
    "accept_ooxml_revisions",
    "extract_docx_cross_ref_issues",
    "verify_counter_docx_roundtrip",
    "verify_omnibus_addendum_roundtrip",
    "verify_rpr_preservation",
]
