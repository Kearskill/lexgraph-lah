"""Deterministic regulator filing & closing dossier OOXML assembler ($0.00 USD)."""

from __future__ import annotations

from lexgraph_lah.drafting.ooxml_builder import (
    OOXMLDocumentBuilder,
    validate_ooxml_package,
)
from lexgraph_lah.schemas.domain import (
    RegulatoryArtifactSection,
    RegulatoryPackResponse,
)


def _add_sections(
    builder: OOXMLDocumentBuilder,
    sections: list[RegulatoryArtifactSection],
    *,
    sla_prefix: str | None = None,
    s54_label: str = "Act 388 s. 54 Effective Date",
    detailed_s54: bool = False,
) -> None:
    for sec in sections:
        builder.add_heading(
            f"[{sec.artifact_id}] {sec.title_en} / {sec.title_bm}", level=2
        )
        if sla_prefix:
            s54 = ""
            if sec.act_388_s54_metadata:
                eff = sec.act_388_s54_metadata.get("effective_expiry_date", "-")
                tail = (
                    f" (Rolled={sec.act_388_s54_metadata.get('rolled_from_weekly_holiday', False)})"
                    if detailed_s54
                    else ""
                )
                s54 = f" | {s54_label}: {eff}{tail}"
            builder.add_paragraph(
                f"{sec.statutory_basis} | Deadline MYT: {sec.deadline_myt or '-'}{s54}",
                bold_prefix=sla_prefix,
                mono=True,
            )
        builder.add_paragraph(sec.body_en, bold_prefix="[EN] ")
        builder.add_paragraph(sec.body_bm, bold_prefix="[BM] ", color_hex="334155")


def build_regulatory_dossier_docx(pack: RegulatoryPackResponse) -> bytes:
    """Render `RegulatoryPackResponse` into a validated publication-grade OOXML `.docx`."""
    b = OOXMLDocumentBuilder(
        title=f"Malaysian Regulatory Filing & Closing Dossier — {pack.pack_id}",
        header_text=f"MALAYSIAN REGULATOR FILING & CLOSING DOSSIER | {pack.pack_id} | {pack.party_role}",
        footer_text=f"lexgraph-lah Regulator Pack | As-Of {pack.as_of_date.isoformat()} | $0.00 USD",
    )
    b.add_title(
        "MALAYSIAN REGULATOR FILING & CLOSING READINESS DOSSIER",
        subtitle=(
            f"Pack ID: {pack.pack_id} | Document: {pack.document_id} | "
            f"Party Role: {pack.party_role} | Discovery MYT: {pack.discovery_timestamp_myt}"
        ),
    )
    b.add_table(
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
    b.add_heading(
        "PART I — PDPD GUIDELINE NO. 02/2025 BREACH FILINGS & 2-YEAR REGISTER", level=1
    )
    _add_sections(
        b,
        pack.pdpd_pack,
        sla_prefix="Statutory Basis & Timeline: ",
        s54_label="Act 388 s. 54 Expiry",
        detailed_s54=True,
    )
    b.add_heading(
        "MANDATORY 2-YEAR DATA BREACH REGISTER LOG (PDPD NO. 02/2025)", level=2
    )
    b.add_table(
        [
            "Artifact Ref",
            "Regulator",
            "MYT Deadline",
            "Statutory Basis",
            "Retention Mandate",
        ],
        [
            [
                s.artifact_id,
                s.regulator,
                s.deadline_myt or "-",
                s.statutory_basis,
                "Mandatory 2-Year PDPA Retention",
            ]
            for s in pack.pdpd_pack
        ]
        or [["NONE", "PDPD", "-", "Guideline No. 02/2025", "2 Years"]],
        col_widths_dxa=[1700, 1500, 2000, 2260, 1900],
        mono_columns={0, 2},
    )
    b.add_heading(
        "PART II — NACSA P.U. (A) 220/2024 & BNM RMIT INCIDENT SUBMISSIONS", level=1
    )
    _add_sections(b, pack.nacsa_bnm_pack, sla_prefix="Statutory Basis & SLA: ")
    b.add_heading(
        "PART III — CLOSING STAMP DUTY (ACT 378 SDSAS) & MYINVOIS (ACT 53) SHEET",
        level=1,
    )
    _add_sections(b, pack.closing_tax_stamp_sheet)
    b.add_table(
        ["Checklist Item", "Authority", "Statutory Deadline", "Provision"],
        [
            [s.artifact_id, s.regulator, s.deadline_myt or "-", s.statutory_basis]
            for s in pack.closing_tax_stamp_sheet
        ]
        or [["CLOSING", "LHDN", "30d / 72h", "Act 378 / Act 53"]],
        col_widths_dxa=[1800, 1700, 2200, 3660],
        mono_columns={0, 2},
    )
    b.add_attestation_block(
        manifest_id=pack.attestation_manifest.manifest_id,
        signature_b64=pack.attestation_record.signature_b64,
        signing_key_id=pack.attestation_record.signing_key_id,
        payload_sha256=pack.attestation_manifest.input_doc_sha256,
        regimes=pack.triggered_regimes,
        as_of_date=pack.as_of_date.isoformat(),
    )
    docx_bytes = b.build_bytes()
    validate_ooxml_package(docx_bytes, filename=f"{pack.pack_id}.docx")
    return docx_bytes
