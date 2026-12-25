"""OpenXML .xlsx schedule scanner converting sheets to PII-scrubbed SCHEDULE AST nodes."""

from __future__ import annotations

import hashlib
import uuid
from datetime import date
from decimal import Decimal
from typing import Any

from lexgraph_lah.compliance.sectors import laws_to_check
from lexgraph_lah.compliance.sla_cascade import incident_deadlines
from lexgraph_lah.core.clock import today
from lexgraph_lah.exposure.models import ExposureCalculationRequest
from lexgraph_lah.exposure.solver import solve_quantitative_exposure
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    ReversiblePIIVault,
    default_pii_session_store,
)
from lexgraph_lah.schemas.domain import (
    ContractASTGraph,
    ContractClauseNode,
    PIIScrubSummary,
    SourceSpan,
)
from lexgraph_lah.spreadsheet.formula_eval import (
    EvaluatedWorkbook,
    evaluate_workbook_formulas,
)
from lexgraph_lah.spreadsheet.xlsx_columns import SheetView
from lexgraph_lah.spreadsheet.xlsx_firewall import inspect_xlsx_security
from lexgraph_lah.spreadsheet.xlsx_models import XlsxAuditReport, XlsxScheduleFinding
from lexgraph_lah.spreadsheet.xlsx_parser import parse_xlsx_workbook
from lexgraph_lah.spreadsheet.xlsx_trap_rules import detect_sheet_traps


def audit_workbook(
    xlsx_bytes: bytes,
    *,
    document_id: str = "XLSX-DOC-001",
    as_of_date: date | None = None,
    regimes: list[str] | None = None,
    tenant_id: str = "default-tenant",
    audit_session_id: str | None = None,
    pii_store: EncryptedPIISessionStore | None = None,
    total_contract_value_myr: Decimal | None = None,
) -> tuple[XlsxAuditReport, EvaluatedWorkbook]:
    """Audits a schedule; also returns the calculated workbook the audit is based on."""
    eff_date = as_of_date or today()
    sid = audit_session_id or f"xlsx-{uuid.uuid4().hex[:8]}"
    vault_store = pii_store or default_pii_session_store

    fw = inspect_xlsx_security(xlsx_bytes)
    eff_regimes = laws_to_check(fw.sanitized_text, regimes)
    wb = parse_xlsx_workbook(xlsx_bytes, firewall=fw)
    eval_wb = evaluate_workbook_formulas(wb)

    existing_map = vault_store.load_session(tenant_id, sid) or {}
    vault = ReversiblePIIVault(initial_mapping=existing_map)
    store = get_default_temporal_store()
    deadlines = incident_deadlines(
        DeonticEnvelopeResolver(store).resolve(regimes=eff_regimes, as_of_date=eff_date)
    )

    clauses: list[ContractClauseNode] = []
    eval_sheets: dict[str, list[list[str]]] = {}
    found: list[XlsxScheduleFinding] = []
    missing_einvoices = 0
    scrubbed_parts: list[str] = []
    total_redactions = 0

    for idx, sname in enumerate(wb.sheet_order, start=1):
        view = SheetView(wb.sheets[sname], eval_wb)
        scrubbed_rows: list[list[str]] = []
        for row in range(1, view.sheet.max_row + 1):
            cells = view.row(row)
            if not any(cells):
                continue
            masked = [vault.scrub(c) for c in cells]
            total_redactions += sum(s.redaction_count for _, s in masked)
            scrubbed_rows.append([text for text, _ in masked])
        eval_sheets[sname] = scrubbed_rows

        serialized = f"Schedule {sname}:\n" + "\n".join(
            " | ".join(r) for r in scrubbed_rows
        )
        scrubbed_parts.append(serialized)
        clauses.append(
            ContractClauseNode(
                clause_id=f"SCHEDULE-{idx}",
                heading=f"Schedule {sname}",
                section_type="SCHEDULE",
                text=serialized,
                paragraph_idx=idx - 1,
                source_span=SourceSpan(
                    span_id=f"XLSX-SPAN-{idx}",
                    doc_id=document_id,
                    act_number="Uploaded Schedule",
                    section_id=sname,
                    canonical_citation=f"{document_id} ({sname})",
                ),
                table_rows=scrubbed_rows,
            )
        )
        sheet_findings, missing = detect_sheet_traps(
            view, as_of_date=eff_date, regimes=set(eff_regimes), deadlines=deadlines
        )
        missing_einvoices += missing
        for f in sheet_findings:
            # Findings may quote cells, and a cell may hold an identity-card number.
            f.summary = vault.scrub(f.summary)[0]
            f.statute_ids = store.in_force(f.statute_ids, eff_date)
        found.extend(sheet_findings)

    if vault.token_map:
        vault_store.merge_session(tenant_id, sid, vault.token_map)

    full_scrubbed = "\n\n".join(scrubbed_parts)
    report = XlsxAuditReport(
        document_id=document_id,
        as_of_date=eff_date,
        regimes_evaluated=eff_regimes,
        audit_session_id=sid,
        firewall_passed=not fw.findings,
        security_findings=fw.findings,
        schedule_findings=found,
        evaluated_sheets=eval_sheets,
        ast_graph=ContractASTGraph(
            document_id=document_id,
            source_format="xlsx",
            scrubbed_text=full_scrubbed,
            raw_sha256=hashlib.sha256(xlsx_bytes).hexdigest(),
            clauses=clauses,
        ),
        pii_scrub=PIIScrubSummary(
            original_length=len(fw.sanitized_text),
            masked_text=full_scrubbed,
            redaction_count=total_redactions,
            entity_counts={},
            scrub_latency_ms=0.0,
        ),
        exposure_report=solve_quantitative_exposure(
            ExposureCalculationRequest(
                document_id=document_id,
                raw_text=full_scrubbed,
                as_of_date=eff_date,
                regimes=eff_regimes,
                total_contract_value_myr=total_contract_value_myr or Decimal(0),
                non_compliant_invoice_count=missing_einvoices,
            ),
            tenant_id=tenant_id,
        ),
    )
    return report, eval_wb


def scan_xlsx_schedule(xlsx_bytes: bytes, **options: Any) -> XlsxAuditReport:
    """Audits a schedule. Takes the options of `audit_workbook`."""
    return audit_workbook(xlsx_bytes, **options)[0]
