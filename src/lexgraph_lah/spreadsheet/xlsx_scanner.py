"""OpenXML .xlsx schedule scanner converting sheets to PII-scrubbed SCHEDULE AST nodes."""

from __future__ import annotations

import hashlib
import uuid
from datetime import date
from decimal import Decimal

from lexgraph_lah.exposure.models import ExposureCalculationRequest
from lexgraph_lah.exposure.solver import solve_quantitative_exposure
from lexgraph_lah.graph.deontic_solver import ALL_SUPPORTED_REGIMES, normalize_regimes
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
from lexgraph_lah.spreadsheet.formula_eval import evaluate_workbook_formulas
from lexgraph_lah.spreadsheet.xlsx_firewall import inspect_xlsx_security
from lexgraph_lah.spreadsheet.xlsx_models import (
    XlsxAuditReport,
    XlsxScheduleFinding,
    extract_table_rows,
)
from lexgraph_lah.spreadsheet.xlsx_parser import parse_xlsx_workbook
from lexgraph_lah.spreadsheet.xlsx_trap_rules import detect_sheet_traps


def scan_xlsx_schedule(
    xlsx_bytes: bytes,
    *,
    document_id: str = "XLSX-DOC-001",
    as_of_date: date | None = None,
    regimes: list[str] | None = None,
    tenant_id: str = "default-tenant",
    audit_session_id: str | None = None,
    pii_store: EncryptedPIISessionStore | None = None,
    total_contract_value_myr: Decimal | None = None,
) -> XlsxAuditReport:
    """Runs firewall, Decimal formula DAG, shared PII vault, 6 schedule traps & exposure solver."""
    eff_date = as_of_date or date(2026, 9, 15)
    eff_regimes = normalize_regimes(regimes or list(ALL_SUPPORTED_REGIMES))
    regime_set = set(eff_regimes)
    sid = audit_session_id or f"xlsx-{uuid.uuid4().hex[:8]}"
    vault_store = pii_store or default_pii_session_store

    fw = inspect_xlsx_security(xlsx_bytes)
    wb = parse_xlsx_workbook(xlsx_bytes, firewall=fw)
    eval_wb = evaluate_workbook_formulas(wb)

    existing_map = vault_store.load_session(tenant_id, sid) or {}
    vault = ReversiblePIIVault(initial_mapping=existing_map)

    clauses: list[ContractClauseNode] = []
    eval_sheets: dict[str, list[list[str]]] = {}
    all_traps: list[XlsxScheduleFinding] = []
    bad_inv_total = 0
    overcharge_873 = Decimal(0)
    scrubbed_parts: list[str] = []
    total_redactions = 0

    for idx, sname in enumerate(wb.sheet_order, start=1):
        sheet = wb.sheets[sname]
        raw_rows = extract_table_rows(sname, eval_wb, sheet.max_row, sheet.max_col)
        scrubbed_rows: list[list[str]] = []
        for row in raw_rows:
            s_row: list[str] = []
            for cell_txt in row:
                masked, cell_sum = vault.scrub(cell_txt)
                total_redactions += cell_sum.redaction_count
                s_row.append(masked)
            scrubbed_rows.append(s_row)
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

        traps, inv_cnt, ov_873 = detect_sheet_traps(
            sheet, eval_wb, as_of_date=eff_date, regimes=regime_set
        )
        bad_inv_total += inv_cnt
        overcharge_873 = max(overcharge_873, ov_873)
        all_traps.extend(XlsxScheduleFinding(**t) for t in traps)  # type: ignore[arg-type]

    if vault.token_map:
        vault_store.merge_session(tenant_id, sid, vault.token_map)

    full_scrubbed = "\n\n".join(scrubbed_parts)
    ast_graph = ContractASTGraph(
        document_id=document_id,
        source_format="xlsx",
        scrubbed_text=full_scrubbed,
        raw_sha256=hashlib.sha256(xlsx_bytes).hexdigest(),
        clauses=clauses,
    )
    pii_summary = PIIScrubSummary(
        original_length=len(fw.sanitized_text),
        masked_text=full_scrubbed,
        redaction_count=total_redactions,
        entity_counts={},
        scrub_latency_ms=0.0,
    )
    exposure = solve_quantitative_exposure(
        ExposureCalculationRequest(
            document_id=document_id,
            raw_text=full_scrubbed,
            as_of_date=eff_date,
            regimes=eff_regimes,
            total_contract_value_myr=total_contract_value_myr or Decimal(0),
            non_compliant_invoice_count=bad_inv_total,
            act_873_overcharge_myr=overcharge_873
            if overcharge_873 > Decimal(0)
            else None,
        ),
        tenant_id=tenant_id,
    )
    return XlsxAuditReport(
        document_id=document_id,
        as_of_date=eff_date,
        audit_session_id=sid,
        firewall_passed=len(fw.findings) == 0,
        security_findings=fw.findings,
        schedule_findings=all_traps,
        evaluated_sheets=eval_sheets,
        ast_graph=ast_graph,
        pii_scrub=pii_summary,
        exposure_report=exposure,
    )
