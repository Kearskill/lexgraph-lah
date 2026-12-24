"""Compiles the review copy of a schedule: its figures as they are, beside what was found."""

from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import date
from decimal import Decimal

from lexgraph_lah.core import rules as _rl
from lexgraph_lah.graph.deontic_solver import (
    ALL_SUPPORTED_REGIMES,
    DeonticEnvelopeResolver,
    normalize_regimes,
)
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    ReversiblePIIVault,
    default_pii_session_store,
)
from lexgraph_lah.schemas.domain import TerritorialScope
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    default_attestation_ledger,
)
from lexgraph_lah.spreadsheet.formula_eval import evaluate_workbook_formulas
from lexgraph_lah.spreadsheet.xlsx_columns import SheetView, read_layout
from lexgraph_lah.spreadsheet.xlsx_firewall import inspect_xlsx_security
from lexgraph_lah.spreadsheet.xlsx_models import XlsxReviewMetadata, XlsxScheduleFinding
from lexgraph_lah.spreadsheet.xlsx_parser import parse_xlsx_workbook
from lexgraph_lah.spreadsheet.xlsx_review_sheets import (
    Rows,
    annotated,
    attestation_sheet,
    findings_sheet,
    free_name,
    source_rows,
    summary_sheet,
)
from lexgraph_lah.spreadsheet.xlsx_scanner import audit_workbook
from lexgraph_lah.spreadsheet.xlsx_xml_helpers import assemble_xlsx_bytes


def _notes_by_row(
    findings: list[XlsxScheduleFinding], sheet: str
) -> dict[int, tuple[str, str]]:
    by_row: dict[int, list[XlsxScheduleFinding]] = defaultdict(list)
    for f in findings:
        if f.sheet == sheet:
            by_row[f.row].append(f)
    return {
        row: (" ".join(f.summary for f in fs), " ".join(f.action for f in fs))
        for row, fs in by_row.items()
    }


def holds_source_values(output: bytes, source: dict[str, Rows]) -> bool:
    """Reads the finished file back and compares every source cell."""
    written = evaluate_workbook_formulas(parse_xlsx_workbook(output))
    views = {n: SheetView(s, written) for n, s in written.workbook.sheets.items()}
    return all(
        views[sheet].shown(col, row) == value
        for sheet, rows in source.items()
        for row, cells in enumerate(rows, start=1)
        for col, value in enumerate(cells, start=1)
    )


def compile_review_workbook(
    xlsx_bytes: bytes,
    *,
    document_id: str = "XLSX-REVIEW-001",
    as_of_date: date | None = None,
    regimes: list[str] | None = None,
    tenant_id: str = "default-tenant",
    audit_session_id: str | None = None,
    pii_store: EncryptedPIISessionStore | None = None,
    ledger: AttestationLedger | None = None,
    rehydrate_pii: bool = False,
    total_contract_value_myr: Decimal | None = None,
) -> tuple[bytes, XlsxReviewMetadata]:
    """Returns the schedule with findings and actions added, and a signed receipt.

    No figure is ever changed: a corrected amount, order number or deadline has to come
    from the people who know the facts.
    """
    pii = pii_store or default_pii_session_store
    laws = normalize_regimes(regimes or list(ALL_SUPPORTED_REGIMES))
    audit, workbook = audit_workbook(
        xlsx_bytes,
        document_id=document_id,
        as_of_date=as_of_date,
        regimes=laws,
        tenant_id=tenant_id,
        audit_session_id=audit_session_id,
        pii_store=pii,
        total_contract_value_myr=total_contract_value_myr,
    )
    known = pii.load_session(tenant_id, audit.audit_session_id) or {}
    vault = ReversiblePIIVault(initial_mapping=known)

    source: dict[str, Rows] = {}
    reviewed: list[tuple[str, Rows]] = []
    for name in workbook.workbook.sheet_order:
        view = SheetView(workbook.workbook.sheets[name], workbook)
        source[name] = source_rows(view, vault, rehydrate=rehydrate_pii)
        notes = _notes_by_row(audit.schedule_findings, name)
        header_row = read_layout(view).header_row
        reviewed.append((name, annotated(source[name], notes, header_row)))

    store = get_default_temporal_store()
    cited = [nid for f in audit.schedule_findings for nid in f.statute_ids]
    span_ids, spans = _rl.spans_for_nodes(store, cited)
    envelope = DeonticEnvelopeResolver(store).resolve(
        regimes=laws, as_of_date=audit.as_of_date
    )
    *_, record = _rl.record_zero_token_attestation(
        ledger=ledger or default_attestation_ledger,
        store=store,
        document_id=document_id,
        input_doc_sha256=audit.ast_graph.raw_sha256,
        graph_state_hash=_rl.compute_envelope_state_hash(envelope, audit.as_of_date),
        as_of_date=audit.as_of_date,
        regimes=laws,
        territorial_scope=TerritorialScope.ALL_MALAYSIA.value,
        latency_ms=audit.exposure_report.telemetry.latency_ms,
        citation_span_ids=span_ids,
        tenant_id=tenant_id,
        trace_prefix="xlsx",
        record_span=False,
    )
    citations = sorted({s.canonical_citation for s in spans})
    names = list(source)
    output = assemble_xlsx_bytes(
        [
            (free_name("LexGraph Summary", names), summary_sheet(audit)),
            *reviewed,
            (free_name("LexGraph Findings", names), findings_sheet(audit)),
            (
                free_name("LexGraph Attestation", names),
                attestation_sheet(record, citations),
            ),
        ]
    )
    if inspect_xlsx_security(output).findings:
        raise ValueError("The review copy did not pass the spreadsheet security check.")
    if not holds_source_values(output, source):
        raise ValueError("The review copy differs from the uploaded schedule.")
    return output, XlsxReviewMetadata(
        document_id=document_id,
        output_sha256=hashlib.sha256(output).hexdigest(),
        manifest_id=record.manifest_id,
        signature_b64=record.signature_b64,
        chain_hash=record.chain_hash,
        findings_count=len(audit.schedule_findings),
        source_values_unchanged=True,
    )
