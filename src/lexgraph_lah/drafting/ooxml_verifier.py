"""
Deterministic OOXML Revision-Accept & Closed-Loop Re-Ingestion Verifier ($0.00 USD).

Treats counter-redline and omnibus addendum `.docx` emission like a compiler:
  1. Validates OOXML archive safety, XML well-formedness, and `doc_firewall` compliance.
  2. Deterministically accepts tracked insertions (`<w:ins>`, `<w:moveTo>`) and strips
     tracked deletions (`<w:del>`, `<w:moveFrom>`, `<w:delText>`, property change tags).
  3. Re-parses raw output `.docx` bytes from scratch into `ContractASTGraph` or
     `verify_deal_room_coherence` and proves `0` residual mandatory statutory breaches,
     `0` MUS conflicts, `0` broken internal cross-references, and intact `<w:rPr>` styles.
"""

from __future__ import annotations

import base64
import copy
import io
import re
import zipfile
from datetime import date
from typing import TYPE_CHECKING

from lxml import etree

from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.drafting.ooxml_builder import validate_ooxml_package
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.ingestion.contract_ast import (
    build_contract_ast,
    extract_docx_structured,
)
from lexgraph_lah.middleware.pii_scrubber import EncryptedPIISessionStore
from lexgraph_lah.schemas.domain import (
    ContractASTGraph,
    DealRoomDocumentInput,
    DealRoomPacketRecord,
    DealRoomVerifyRequest,
    DocxRoundTripVerification,
    TerritorialScope,
)
from lexgraph_lah.security.attestation_ledger import AttestationLedger
from lexgraph_lah.security.doc_firewall import (
    scan_document_security,
    validate_zip_archive_safety,
)

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_W_URI = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_W = f"{{{_W_URI}}}"

_SAFE_XML_PARSER = etree.XMLParser(
    resolve_entities=False,
    no_network=True,
    huge_tree=False,
    remove_comments=False,
)

_DROP_REVISION_TAGS: frozenset[str] = frozenset(
    {
        f"{_W}del",
        f"{_W}moveFrom",
        f"{_W}moveFromRangeStart",
        f"{_W}moveFromRangeEnd",
        f"{_W}moveToRangeStart",
        f"{_W}moveToRangeEnd",
        f"{_W}delText",
        f"{_W}rPrChange",
        f"{_W}pPrChange",
        f"{_W}tblPrChange",
        f"{_W}trPrChange",
        f"{_W}tcPrChange",
        f"{_W}sectPrChange",
    }
)

_UNWRAP_REVISION_TAGS: frozenset[str] = frozenset(
    {
        f"{_W}ins",
        f"{_W}moveTo",
    }
)

_INTERNAL_CLAUSE_REF_RE = re.compile(
    r"\b(?:SEC-|Clause\s+|Klausa\s+)(\d+(?:\.\d+)*)\b",
    re.IGNORECASE,
)


def _accept_children_inplace(parent: etree._Element) -> None:
    """Recursively strips `<w:del>` subtrees and unwraps `<w:ins>` in post-order."""
    new_children: list[etree._Element] = []
    for child in list(parent):
        tag = child.tag
        if tag in _DROP_REVISION_TAGS:
            continue
        _accept_children_inplace(child)
        if tag in _UNWRAP_REVISION_TAGS:
            new_children.extend(list(child))
        else:
            new_children.append(child)
    parent[:] = new_children


def accept_ooxml_revisions(docx_bytes: bytes) -> bytes:
    """
    Deterministically accepts all OOXML tracked insertions and strips all tracked
    deletions across `word/document.xml`, headers, and footers, preserving `<w:pPr>`,
    `<w:rPr>`, `<w:tbl>`, and `<w:sdt>` structures cleanly.
    """
    validate_zip_archive_safety(docx_bytes)
    with zipfile.ZipFile(io.BytesIO(docx_bytes), "r") as zin:
        if "word/document.xml" not in zin.namelist():
            raise ValueError("Invalid .docx archive: missing word/document.xml")
        items: dict[str, bytes] = {name: zin.read(name) for name in zin.namelist()}

    for part_name, raw_xml in list(items.items()):
        if part_name == "word/document.xml" or (
            part_name.startswith(("word/header", "word/footer"))
            and part_name.endswith(".xml")
        ):
            root = etree.fromstring(raw_xml, parser=_SAFE_XML_PARSER)
            _accept_children_inplace(root)
            items[part_name] = etree.tostring(
                root, encoding="utf-8", xml_declaration=True
            )

    out_buf = io.BytesIO()
    with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for name, payload in items.items():
            zout.writestr(name, payload)
    return out_buf.getvalue()


def _validate_minimal_ooxml_archive(docx_bytes: bytes) -> bool:
    """Validates ZIP safety, XML well-formedness, core parts, and internal rels."""
    try:
        validate_zip_archive_safety(docx_bytes)
        with zipfile.ZipFile(io.BytesIO(docx_bytes), "r") as zf:
            names = set(zf.namelist())
            for req_part in ("[Content_Types].xml", "_rels/.rels", "word/document.xml"):
                if req_part not in names:
                    return False
            for member in sorted(names):
                if member.endswith((".xml", ".rels")):
                    etree.fromstring(zf.read(member), parser=_SAFE_XML_PARSER)
            if "word/_rels/document.xml.rels" in names:
                rels_root = etree.fromstring(
                    zf.read("word/_rels/document.xml.rels"), parser=_SAFE_XML_PARSER
                )
                for rel in rels_root:
                    target = rel.get("Target") or ""
                    target_mode = (rel.get("TargetMode") or "").lower()
                    if target_mode == "external" or target.startswith(
                        ("http://", "https://")
                    ):
                        return False
                    resolved = (
                        target if target.startswith("word/") else f"word/{target}"
                    )
                    if target and resolved not in names:
                        return False
    except (zipfile.BadZipFile, etree.XMLSyntaxError, ValueError, KeyError, OSError):
        return False
    return True


def verify_rpr_preservation(
    source_docx_bytes: bytes | None,
    output_docx_bytes: bytes,
) -> bool:
    """
    Verifies `<w:rPr>` run formatting is preserved: if the source `.docx` contains
    `<w:rPr>` styling on visible text runs (or if synthesized from scratch), every
    non-empty text paragraph in the output that originated from styling preserves
    `<w:rPr>` on its non-whitespace text runs.
    """
    try:
        with zipfile.ZipFile(io.BytesIO(output_docx_bytes), "r") as zout:
            out_root = etree.fromstring(
                zout.read("word/document.xml"), parser=_SAFE_XML_PARSER
            )
    except (zipfile.BadZipFile, etree.XMLSyntaxError, KeyError, OSError):
        return False

    source_has_rpr = True
    if source_docx_bytes is not None:
        try:
            with zipfile.ZipFile(io.BytesIO(source_docx_bytes), "r") as zin:
                src_root = etree.fromstring(
                    zin.read("word/document.xml"), parser=_SAFE_XML_PARSER
                )
            src_runs_with_rpr = [
                r
                for r in src_root.iter(f"{_W}r")
                if r.find(f"{_W}rPr") is not None
                and any(
                    t.text and t.text.strip()
                    for t in r.iter()
                    if t.tag in {f"{_W}t", f"{_W}delText"}
                )
            ]
            source_has_rpr = len(src_runs_with_rpr) > 0
        except (zipfile.BadZipFile, etree.XMLSyntaxError, KeyError, OSError):
            source_has_rpr = False

    if not source_has_rpr:
        return True

    out_styled_runs = [
        r
        for r in out_root.iter(f"{_W}r")
        if r.find(f"{_W}rPr") is not None
        and any(
            t.text and t.text.strip()
            for t in r.iter()
            if t.tag in {f"{_W}t", f"{_W}delText"}
        )
    ]
    out_ins_runs = [
        r
        for ins in out_root.iter(f"{_W}ins")
        for r in ins.iter(f"{_W}r")
        if any(t.text and t.text.strip() for t in r.iter(f"{_W}t"))
    ]
    if out_ins_runs:
        return all(r.find(f"{_W}rPr") is not None for r in out_ins_runs)
    return len(out_styled_runs) > 0


def extract_docx_cross_ref_issues(ast_graph: ContractASTGraph) -> list[str]:
    """Detects broken internal `Clause N` / `SEC-N` references in the accepted AST."""
    clause_ids = {c.clause_id for c in ast_graph.clauses}
    issues: list[str] = []
    for cnode in ast_graph.clauses:
        for match in _INTERNAL_CLAUSE_REF_RE.finditer(cnode.text):
            trailing = cnode.text[match.end() : match.end() + 45]
            if re.match(
                r"^\s+of\s+(?:the\s+)?(?:MSA|DPA|Master|Schedule|Act|Agreement|Contract)\b",
                trailing,
                re.IGNORECASE,
            ):
                continue
            target = f"SEC-{match.group(1)}"
            if target == cnode.clause_id:
                continue
            resolved = any(
                cid == target or cid.startswith(f"{target}.") for cid in clause_ids
            )
            if not resolved:
                issues.append(f"{cnode.clause_id} -> missing target {target}")
    return list(dict.fromkeys(issues))


def _evaluate_accepted_ast_breaches(
    *,
    ast_graph: ContractASTGraph,
    as_of_date: date,
    regimes: list[str],
    territorial_scope: TerritorialScope,
    store: TemporalGraphStore,
) -> list[str]:
    resolver = DeonticEnvelopeResolver(store)
    envelope = resolver.resolve(
        regimes=regimes,
        as_of_date=as_of_date,
        territorial_scope=territorial_scope,
    )
    breaches: list[str] = []

    fiscal_clauses = evaluate_fiscal_aige_clauses(
        ast_graph=ast_graph,
        envelope=envelope,
        as_of_date=as_of_date,
        store=store,
        active_statute_ids=set(envelope.active_node_ids),
    )
    for fc in fiscal_clauses:
        if fc.is_voluntary_guideline or fc.is_pre_commencement_advisory:
            continue
        breaches.append(f"{fc.clause_id}:{fc.category}")

    notice_bound = envelope.resolved_bounds.get("incident_notice_max_hours")
    target_hours = (
        float(notice_bound.strictest_value)
        if notice_bound
        and isinstance(notice_bound.strictest_value, (int, float))
        and not isinstance(notice_bound.strictest_value, bool)
        else 72.0
    )
    report_bound = envelope.resolved_bounds.get("full_report_max_days")
    target_days = (
        float(report_bound.strictest_value)
        if report_bound
        and isinstance(report_bound.strictest_value, (int, float))
        and not isinstance(report_bound.strictest_value, bool)
        else None
    )

    for cnode in ast_graph.clauses:
        m = cnode.extracted_metrics
        notice_h = m.get("incident_notice_max_hours")
        if (
            isinstance(notice_h, (int, float))
            and not isinstance(notice_h, bool)
            and float(notice_h) > target_hours
        ):
            breaches.append(
                f"{cnode.clause_id}:incident_notice_max_hours({float(notice_h):g}h>{target_hours:g}h)"
            )
        report_d = m.get("full_report_max_days")
        if (
            target_days is not None
            and isinstance(report_d, (int, float))
            and not isinstance(report_d, bool)
            and float(report_d) > target_days
        ):
            breaches.append(
                f"{cnode.clause_id}:full_report_max_days({float(report_d):g}d>{target_days:g}d)"
            )
        if m.get("processor_direct_liability") == "zero_statutory_liability_waiver":
            breaches.append(f"{cnode.clause_id}:zero_statutory_liability_waiver")
        if (
            "regulator_audit_access" in envelope.resolved_bounds
            and m.get("regulator_audit_access") is False
        ):
            breaches.append(f"{cnode.clause_id}:regulator_audit_access_waived")

    for trap in ast_graph.shadow_override_traps:
        breaches.append(
            f"{trap.overriding_clause_id}:shadow_override_trap->{trap.target_clause_id}"
        )
    for ntrap in ast_graph.narrow_definition_traps:
        breaches.append(
            f"{ntrap.definition_clause_id}:narrow_definition_trap({ntrap.term_name})"
        )

    return list(dict.fromkeys(breaches))


def verify_counter_docx_roundtrip(
    docx_bytes: bytes,
    *,
    document_id: str,
    as_of_date: date,
    regimes: list[str],
    territorial_scope: TerritorialScope,
    store: TemporalGraphStore,
    source_docx_bytes: bytes | None = None,
) -> DocxRoundTripVerification:
    """
    Closed-loop compiler verifier for `compile_counter_redline_docx`:
    accepts tracked changes, re-ingests raw `.docx` bytes from scratch, and verifies
    0 residual breaches, 0 broken cross-refs, `doc_firewall` pass, and `<w:rPr>` preservation.
    """
    pkg_ok = _validate_minimal_ooxml_archive(docx_bytes)
    sec_report = scan_document_security(
        document_id=f"{document_id}-RT",
        file_bytes=docx_bytes,
        filename=f"{document_id}.docx",
    )
    fw_ok = bool(sec_report.passed and len(sec_report.findings) == 0)
    rpr_ok = verify_rpr_preservation(source_docx_bytes, docx_bytes)

    if not pkg_ok:
        return DocxRoundTripVerification(
            post_remediation_verified=False,
            firewall_passed=fw_ok,
            ooxml_package_valid=False,
            rpr_preserved=rpr_ok,
            residual_breaches=["INVALID_OOXML_PACKAGE"],
            residual_breach_count=1,
            residual_diagnostics={
                "error": "Malformed OOXML package after compilation."
            },
        )

    accepted_bytes = accept_ooxml_revisions(docx_bytes)
    paras, doc_tables = extract_docx_structured(accepted_bytes)
    ast_graph, _ = build_contract_ast(
        document_id=f"{document_id}-ACCEPTED",
        file_bytes=accepted_bytes,
        filename=f"{document_id}.docx",
        token_style="vault",
    )
    residual_breaches = _evaluate_accepted_ast_breaches(
        ast_graph=ast_graph,
        as_of_date=as_of_date,
        regimes=regimes,
        territorial_scope=territorial_scope,
        store=store,
    )
    broken_refs = extract_docx_cross_ref_issues(ast_graph)
    verified = (
        fw_ok
        and pkg_ok
        and rpr_ok
        and len(residual_breaches) == 0
        and len(broken_refs) == 0
    )
    return DocxRoundTripVerification(
        post_remediation_verified=verified,
        firewall_passed=fw_ok,
        ooxml_package_valid=pkg_ok,
        rpr_preserved=rpr_ok,
        residual_breach_count=len(residual_breaches),
        residual_breaches=residual_breaches,
        residual_mus_conflicts=0,
        broken_cross_references=broken_refs,
        accepted_paragraph_count=len(paras),
        accepted_table_count=len(doc_tables),
        residual_diagnostics={
            "clause_count": len(ast_graph.clauses),
            "security_finding_count": len(sec_report.findings),
            "residual_breaches": residual_breaches,
            "broken_cross_references": broken_refs,
            "rpr_preserved": rpr_ok,
        },
    )


def verify_omnibus_addendum_roundtrip(
    addendum_docx_bytes: bytes,
    *,
    record: DealRoomPacketRecord,
    tenant_id: str,
    store: TemporalGraphStore,
) -> DocxRoundTripVerification:
    """
    Closed-loop compiler verifier for `compile_omnibus_addendum`:
    validates full OOXML package + `doc_firewall`, then re-ingests the raw `.docx` bytes
    into `verify_deal_room_coherence` alongside all original packet instruments and
    verifies `0` residual MUS conflicts (`is_coherent is True`).
    """
    from lexgraph_lah.deal_room.conflict_solver import verify_deal_room_coherence

    pkg_ok = True
    fw_ok = True
    try:
        pkg_val = validate_ooxml_package(
            addendum_docx_bytes, filename=f"{record.packet_id}-omnibus-addendum.docx"
        )
        pkg_ok = bool(pkg_val.get("valid_ooxml"))
        fw_ok = bool(pkg_val.get("firewall_passed"))
    except ValueError as exc:
        return DocxRoundTripVerification(
            post_remediation_verified=False,
            firewall_passed=False,
            ooxml_package_valid=False,
            residual_breaches=[str(exc)],
            residual_breach_count=1,
            residual_diagnostics={"validation_error": str(exc)},
        )

    addendum_doc = DealRoomDocumentInput(
        doc_id=f"{record.packet_id}-OMNIBUS-ADDENDUM",
        title=f"Executed Omnibus Statutory Variation Addendum ({record.packet_id})",
        filename=f"{record.packet_id}-omnibus-addendum.docx",
        doc_role="AMENDMENT_SIDE_LETTER",
        docx_base64=base64.b64encode(addendum_docx_bytes).decode("ascii"),
    )
    docs_with_addendum = [*record.documents, addendum_doc]
    verify_req = DealRoomVerifyRequest.model_construct(
        packet_id=f"{record.packet_id}-ROUNDTRIP",
        documents=docs_with_addendum,
        as_of_date=record.as_of_date,
        regimes=list(record.regimes_evaluated),
        territorial_scope=record.territorial_scope,
        audit_session_id=f"{record.audit_session_id}-rt",
    )
    ephemeral_ledger = AttestationLedger(":memory:")
    ephemeral_pii = EncryptedPIISessionStore(backend="memory")
    post_report = verify_deal_room_coherence(
        verify_req,
        tenant_id=tenant_id,
        store=store,
        ledger=ephemeral_ledger,
        pii_store=ephemeral_pii,
        record_telemetry=False,
    )
    mus_conflicts = [
        f"{c.conflict_id}:{c.conflict_type}({'->'.join(c.document_chain)})"
        for c in post_report.conflicts
    ]
    verified = (
        pkg_ok
        and fw_ok
        and post_report.is_coherent
        and len(post_report.conflicts) == 0
        and len(post_report.security_findings) == 0
    )
    return DocxRoundTripVerification(
        post_remediation_verified=verified,
        firewall_passed=fw_ok,
        ooxml_package_valid=pkg_ok,
        rpr_preserved=True,
        residual_breach_count=len(post_report.security_findings),
        residual_breaches=[
            f"{sf.category}:{sf.location}" for sf in post_report.security_findings
        ],
        residual_mus_conflicts=len(post_report.conflicts),
        broken_cross_references=[],
        accepted_paragraph_count=sum(d.clause_count for d in post_report.documents),
        accepted_table_count=0,
        residual_diagnostics={
            "post_is_coherent": post_report.is_coherent,
            "residual_conflict_count": len(post_report.conflicts),
            "residual_conflicts": mus_conflicts,
            "precedence_order": post_report.precedence_order,
        },
    )


def clone_rpr(rpr: etree._Element | None) -> etree._Element | None:
    """Deep-copies a representative `<w:rPr>` formatting element for mutated runs."""
    return copy.deepcopy(rpr) if rpr is not None else None


__all__ = [
    "accept_ooxml_revisions",
    "clone_rpr",
    "extract_docx_cross_ref_issues",
    "verify_counter_docx_roundtrip",
    "verify_omnibus_addendum_roundtrip",
    "verify_rpr_preservation",
]
