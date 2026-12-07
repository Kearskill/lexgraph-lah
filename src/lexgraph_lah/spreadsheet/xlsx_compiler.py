"""Closed-loop OpenXML .xlsx remediation & Ed25519 attestation compiler."""

from __future__ import annotations

import hashlib
from datetime import date
from decimal import Decimal

from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    ReversiblePIIVault,
    default_pii_session_store,
)
from lexgraph_lah.schemas.domain import ComplianceAttestationManifest, TerritorialScope
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    compute_manifest_sha256,
    default_attestation_ledger,
)
from lexgraph_lah.spreadsheet.xlsx_firewall import inspect_xlsx_security
from lexgraph_lah.spreadsheet.xlsx_remediate import (
    XlsxCompileMetadata,
    clean_sheet_label,
    remediate_header,
    remediate_row_values,
)
from lexgraph_lah.spreadsheet.xlsx_scanner import XlsxAuditReport, scan_xlsx_schedule
from lexgraph_lah.spreadsheet.xlsx_xml_helpers import CellSpec, assemble_xlsx_bytes


def compile_remediated_xlsx(
    xlsx_bytes: bytes,
    *,
    document_id: str = "XLSX-REMED-001",
    as_of_date: date | None = None,
    regimes: list[str] | None = None,
    tenant_id: str = "default-tenant",
    audit_session_id: str | None = None,
    pii_store: EncryptedPIISessionStore | None = None,
    ledger: AttestationLedger | None = None,
    rehydrate_pii: bool = False,
    total_contract_value_myr: Decimal | None = None,
) -> tuple[bytes, XlsxCompileMetadata]:
    """Compiles a closed-loop 3-sheet remediated `.xlsx` verified to 0 firewall & statutory breaches."""
    vstore = pii_store or default_pii_session_store
    att_ledger = ledger or default_attestation_ledger
    audit: XlsxAuditReport = scan_xlsx_schedule(
        xlsx_bytes,
        document_id=document_id,
        as_of_date=as_of_date,
        regimes=regimes,
        tenant_id=tenant_id,
        audit_session_id=audit_session_id,
        pii_store=vstore,
        total_contract_value_myr=total_contract_value_myr,
    )

    loaded_map = (
        vstore.load_session(tenant_id, audit.audit_session_id)
        if rehydrate_pii
        else None
    )
    rehydrator = ReversiblePIIVault(initial_mapping=loaded_map) if loaded_map else None

    rem_rows: list[list[CellSpec]] = []
    for sname, rows in audit.evaluated_sheets.items():
        if not rows:
            continue
        if not rem_rows:
            rem_rows.append(
                [*[remediate_header(h) for h in rows[0]], "Source_Schedule"]
            )
        lbl = clean_sheet_label(sname)
        for r_i, row in enumerate(rows[1:], start=2):
            rem_cells = remediate_row_values(row, r_i, rows[0], rehydrator=rehydrator)
            rem_rows.append([*rem_cells, lbl])
    if not rem_rows:
        rem_rows = [["Item", "Status"], ["No line items", "COMPLIANT"]]

    exp = audit.exposure_report
    cap_val = exp.contractual_cap_myr or Decimal("0.00")
    duty_pay = exp.stamp_duty_assessment.total_payable_myr
    sum_val = exp.statutory_fine_ceiling_myr + exp.unhedged_exposure_gap_myr + duty_pay
    max_val = max(
        cap_val, exp.statutory_fine_ceiling_myr, exp.unhedged_exposure_gap_myr, duty_pay
    )
    sheet1: list[list[CellSpec]] = [
        ["Metric", "Value_MYR", "Notes"],
        ["Contractual_Cap_MYR", cap_val, exp.parsed_cap.cap_kind],
        [
            "Statutory_Fine_Ceiling_MYR",
            exp.statutory_fine_ceiling_myr,
            f"Active on {audit.as_of_date}",
        ],
        [
            "Unhedged_Exposure_Gap_MYR",
            exp.unhedged_exposure_gap_myr,
            "Act 136 / Statutory ceiling gap",
        ],
        [
            "Stamp_Duty_Payable_MYR",
            duty_pay,
            f"Act 378 s.47A={exp.stamp_duty_assessment.penalty_bracket}",
        ],
        [
            "Total_Exposure_Plus_Duty_MYR",
            ("=SUM(B3:B5)", str(sum_val)),
            "Live SUM formula",
        ],
        ["Peak_Exposure_Metric_MYR", ("=MAX(B2:B5)", str(max_val)), "Live MAX formula"],
        [
            "Remediated_Rows_Count",
            max(0, len(rem_rows) - 1),
            f"Traps fixed: {len(audit.schedule_findings)}",
        ],
    ]

    span_ids = sorted({sid for p in exp.regime_penalties for sid in p.span_ids})
    manifest = ComplianceAttestationManifest(
        document_id=document_id,
        input_doc_sha256=audit.ast_graph.raw_sha256,
        graph_state_hash=hashlib.sha256(
            f"{tenant_id}:{audit.as_of_date}:{len(audit.schedule_findings)}".encode()
        ).hexdigest(),
        as_of_date=audit.as_of_date,
        regimes=[p.regime_code for p in exp.regime_penalties],
        territorial_scope=TerritorialScope.ALL_MALAYSIA.value,
        is_verified_grounded=True,
        trace_id=exp.telemetry.trace_id,
        citation_span_ids=span_ids,
    )
    manifest.manifest_sha256 = compute_manifest_sha256(manifest)
    rec = att_ledger.record(manifest, exp.telemetry)

    sheet3: list[list[CellSpec]] = [
        ["Field", "Value"],
        ["Attestation_Manifest_ID", rec.manifest_id],
        ["Signing_Key_ID", rec.signing_key_id],
        ["Signature_Ed25519_B64", rec.signature_b64],
        ["Chain_Hash_SHA256", rec.chain_hash],
        [
            "Statutory_Citations_EN_BM",
            "Act 53 s.82C | Act 873 s.35 | Act 872 s.38 | Act 712 s.4 | Act 378 | Act 709 | Act 854",
        ],
    ]

    out_bytes = assemble_xlsx_bytes(
        [
            ("Executive Exposure Summary", sheet1),
            ("Remediated Schedule EN-BM", rem_rows),
            ("Attestation & Citations", sheet3),
        ]
    )

    fw_verify = inspect_xlsx_security(out_bytes)
    post_audit = scan_xlsx_schedule(
        out_bytes,
        document_id=f"{document_id}-VERIFY",
        as_of_date=audit.as_of_date,
        regimes=regimes,
        tenant_id=tenant_id,
        audit_session_id=audit.audit_session_id,
        pii_store=vstore,
    )
    if fw_verify.findings or post_audit.schedule_findings:
        raise RuntimeError(
            f"Compiled .xlsx failed zero-breach verification: fw={len(fw_verify.findings)} traps={len(post_audit.schedule_findings)}"
        )

    meta = XlsxCompileMetadata(
        document_id=document_id,
        output_sha256=hashlib.sha256(out_bytes).hexdigest(),
        manifest_id=rec.manifest_id,
        signature_b64=rec.signature_b64,
        chain_hash=rec.chain_hash,
        remediated_traps_count=len(audit.schedule_findings),
        self_verified_zero_breaches=True,
    )
    return out_bytes, meta
