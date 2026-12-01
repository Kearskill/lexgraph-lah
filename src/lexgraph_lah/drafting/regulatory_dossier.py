"""
Deterministic Regulator Filing & Closing Dossier OOXML Assembler ($0.00 USD).

Renders a complete `RegulatoryPackResponse` into a multi-part structured `.docx`
dossier containing bilingual EN/BM notices, Mandatory 2-Year Data Breach Register
`<w:tbl>`, NACSA/BNM 1h/6h/14d filings with `Act 388 s. 54` computation metadata,
`Act 378 SDSAS` + `Act 53 MyInvois` closing tables, and embedded Ed25519 block.
"""

from __future__ import annotations

from lexgraph_lah.drafting.ooxml_builder import (
    OOXMLDocumentBuilder,
    validate_ooxml_package,
)
from lexgraph_lah.schemas.domain import RegulatoryPackResponse


def build_regulatory_dossier_docx(pack: RegulatoryPackResponse) -> bytes:
    """Renders `RegulatoryPackResponse` into a validated publication-grade OOXML `.docx`."""
    builder = OOXMLDocumentBuilder(
        title=f"Malaysian Regulatory Filing & Closing Dossier — {pack.pack_id}",
        header_text=f"MALAYSIAN REGULATOR FILING & CLOSING DOSSIER | {pack.pack_id} | {pack.party_role}",
        footer_text=f"lexgraph-lah Regulator Pack | As-Of {pack.as_of_date.isoformat()} | $0.00 USD",
    )

    builder.add_title(
        "MALAYSIAN REGULATOR FILING & CLOSING READINESS DOSSIER",
        subtitle=(
            f"Pack ID: {pack.pack_id} | Document: {pack.document_id} | "
            f"Party Role: {pack.party_role} | Discovery MYT: {pack.discovery_timestamp_myt}"
        ),
    )

    builder.add_table(
        ["Dossier Attribute", "Computed Determination"],
        [
            [
                "Discovery Time (UTC / MYT)",
                f"{pack.discovery_timestamp_utc} | {pack.discovery_timestamp_myt}",
            ],
            ["Effective As-Of Date", pack.as_of_date.isoformat()],
            ["Triggered Regimes", ", ".join(pack.triggered_regimes)],
            ["PII Re-hydrated Entities", str(pack.pii_rehydrated_count)],
            ["Audit Session ID", pack.audit_session_id],
        ],
        col_widths_dxa=[2800, 6560],
        mono_columns={1},
    )

    # Part I — PDPD Guideline No. 02/2025
    builder.add_heading(
        "PART I — PDPD GUIDELINE NO. 02/2025 BREACH FILINGS & 2-YEAR REGISTER",
        level=1,
    )
    register_rows: list[list[str]] = []
    for sec in pack.pdpd_pack:
        builder.add_heading(
            f"[{sec.artifact_id}] {sec.title_en} / {sec.title_bm}", level=2
        )
        s54_note = ""
        if sec.act_388_s54_metadata:
            s54_note = (
                f" | Act 388 s. 54 Expiry: {sec.act_388_s54_metadata.get('effective_expiry_date', '-')}"
                f" (Rolled={sec.act_388_s54_metadata.get('rolled_from_weekly_holiday', False)})"
            )
        builder.add_paragraph(
            f"{sec.statutory_basis} | Deadline MYT: {sec.deadline_myt or '-'}{s54_note}",
            bold_prefix="Statutory Basis & Timeline: ",
            mono=True,
        )
        builder.add_paragraph(sec.body_en, bold_prefix="[EN] ")
        builder.add_paragraph(sec.body_bm, bold_prefix="[BM] ", color_hex="334155")
        register_rows.append(
            [
                sec.artifact_id,
                sec.regulator,
                sec.deadline_myt or "-",
                sec.statutory_basis,
                "Mandatory 2-Year PDPA Retention",
            ]
        )

    builder.add_heading(
        "MANDATORY 2-YEAR DATA BREACH REGISTER LOG (PDPD NO. 02/2025)", level=2
    )
    builder.add_table(
        [
            "Artifact Ref",
            "Regulator",
            "MYT Deadline",
            "Statutory Basis",
            "Retention Mandate",
        ],
        register_rows or [["NONE", "PDPD", "-", "Guideline No. 02/2025", "2 Years"]],
        col_widths_dxa=[1700, 1500, 2000, 2260, 1900],
        mono_columns={0, 2},
    )

    # Part II — NACSA P.U. (A) 220/2024 & BNM RMiT
    builder.add_heading(
        "PART II — NACSA P.U. (A) 220/2024 & BNM RMIT INCIDENT SUBMISSIONS",
        level=1,
    )
    for sec in pack.nacsa_bnm_pack:
        builder.add_heading(
            f"[{sec.artifact_id}] {sec.title_en} / {sec.title_bm}", level=2
        )
        s54_note = ""
        if sec.act_388_s54_metadata:
            s54_note = (
                f" | Act 388 s. 54 Effective Date: "
                f"{sec.act_388_s54_metadata.get('effective_expiry_date', '-')}"
            )
        builder.add_paragraph(
            f"{sec.statutory_basis} | Deadline MYT: {sec.deadline_myt or '-'}{s54_note}",
            bold_prefix="Statutory Basis & SLA: ",
            mono=True,
        )
        builder.add_paragraph(sec.body_en, bold_prefix="[EN] ")
        builder.add_paragraph(sec.body_bm, bold_prefix="[BM] ", color_hex="334155")

    # Part III — Closing Tax & Stamp Dossier
    builder.add_heading(
        "PART III — CLOSING STAMP DUTY (ACT 378 SDSAS) & MYINVOIS (ACT 53) SHEET",
        level=1,
    )
    closing_rows: list[list[str]] = []
    for sec in pack.closing_tax_stamp_sheet:
        builder.add_heading(
            f"[{sec.artifact_id}] {sec.title_en} / {sec.title_bm}", level=2
        )
        builder.add_paragraph(sec.body_en, bold_prefix="[EN] ")
        builder.add_paragraph(sec.body_bm, bold_prefix="[BM] ", color_hex="334155")
        closing_rows.append(
            [
                sec.artifact_id,
                sec.regulator,
                sec.deadline_myt or "-",
                sec.statutory_basis,
            ]
        )

    builder.add_table(
        ["Checklist Item", "Authority", "Statutory Deadline", "Provision"],
        closing_rows or [["CLOSING", "LHDN", "30d / 72h", "Act 378 / Act 53"]],
        col_widths_dxa=[1800, 1700, 2200, 3660],
        mono_columns={0, 2},
    )

    builder.add_attestation_block(
        manifest_id=pack.attestation_manifest.manifest_id,
        signature_b64=pack.attestation_record.signature_b64,
        signing_key_id=pack.attestation_record.signing_key_id,
        payload_sha256=pack.attestation_manifest.input_doc_sha256,
        regimes=pack.triggered_regimes,
        as_of_date=pack.as_of_date.isoformat(),
    )

    docx_bytes = builder.build_bytes()
    validate_ooxml_package(docx_bytes, filename=f"{pack.pack_id}.docx")
    return docx_bytes
