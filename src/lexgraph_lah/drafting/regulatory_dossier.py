"""Sets out the drafted notices and closing checklists as a Word document."""

from __future__ import annotations

from datetime import datetime

from lexgraph_lah.drafting.ooxml_builder import (
    OOXMLDocumentBuilder,
    validate_ooxml_package,
)
from lexgraph_lah.schemas.domain import (
    PartyRole,
    RegulatoryArtifactSection,
    RegulatoryPackResponse,
)

_ROLES: dict[PartyRole, str] = {
    "DATA_USER_CONTROLLER": "Data controller",
    "NCII_ENTITY": "National critical information infrastructure entity",
    "BNM_FINANCIAL_INSTITUTION": "Financial institution",
    "PUBLIC_SECTOR_AGENCY_ACT_864": "Public sector agency",
}
_PARTS = (
    ("pdpd_pack", "PERSONAL DATA BREACH / PELANGGARAN DATA PERIBADI"),
    ("nacsa_bnm_pack", "CYBER INCIDENT / INSIDEN SIBER"),
    ("closing_tax_stamp_sheet", "SIGNED AGREEMENT / PERJANJIAN YANG DITANDATANGANI"),
)
_NOTHING = "No notice or checklist: none of the laws checked sets this party a deadline on this date. / Tiada notis atau senarai semak: tiada undang-undang yang disemak menetapkan had masa bagi pihak ini pada tarikh ini."


def _deadline(section: RegulatoryArtifactSection) -> str:
    if not section.deadline_myt:
        return "-"
    due = datetime.fromisoformat(section.deadline_myt)
    return (
        f"{due:%Y-%m-%d}"
        if len(section.deadline_myt) == 10
        else f"{due:%Y-%m-%d %H:%M}"
    )


def _add_section(b: OOXMLDocumentBuilder, section: RegulatoryArtifactSection) -> None:
    b.add_heading(f"{section.title_en} / {section.title_bm}", level=2)
    if section.deadline_myt:
        b.add_paragraph(
            f"{_deadline(section)} (Malaysia time / waktu Malaysia)",
            bold_prefix="Due / Tarikh akhir: ",
        )
    b.add_paragraph(section.regulator, bold_prefix="To / Kepada: ")
    b.add_paragraph(section.statutory_basis, bold_prefix="Basis / Asas: ")
    for prefix, text, color in (
        ("[EN] When: ", section.applies_en, "0F172A"),
        ("[EN] ", section.body_en, "0F172A"),
        ("[EN] Still to add: ", section.missing_en, "0F172A"),
        ("[BM] Bila: ", section.applies_bm, "334155"),
        ("[BM] ", section.body_bm, "334155"),
        ("[BM] Masih perlu ditambah: ", section.missing_bm, "334155"),
    ):
        if text:
            b.add_paragraph(text, bold_prefix=prefix, color_hex=color)


def build_regulatory_dossier_docx(pack: RegulatoryPackResponse) -> bytes:
    """Writes the drafts of a pack into a `.docx`, with an overview of what is due when."""
    title = "Incident notices and closing checklists (drafts)"
    b = OOXMLDocumentBuilder(
        title=f"{title}: {pack.document_id}",
        header_text=f"DRAFT | {pack.document_id} | {pack.pack_id}",
        footer_text=f"Draft for review before sending | Law as of {pack.as_of_date.isoformat()} | lexgraph-lah",
    )
    b.add_title(
        title,
        subtitle="Notis insiden dan senarai semak penutupan (draf). Check, complete and approve each draft before it is sent. / Semak, lengkapkan dan luluskan setiap draf sebelum dihantar.",
    )
    b.add_table(
        ["Overview / Ringkasan", ""],
        [
            ["Case / Kes", pack.document_id],
            ["Party / Pihak", _ROLES[pack.party_role]],
            ["Detected / Dikesan", pack.discovery_timestamp_myt],
            ["Law as of / Undang-undang setakat", pack.as_of_date.isoformat()],
            ["Laws checked / Undang-undang disemak", ", ".join(pack.triggered_regimes)],
        ],
        col_widths_dxa=[3400, 5960],
    )
    parts = [(heading, getattr(pack, field)) for field, heading in _PARTS]
    sections = [section for _, group in parts for section in group]
    if not sections:
        b.add_paragraph(_NOTHING)
    else:
        b.add_heading("WHAT IS DUE WHEN / TARIKH AKHIR", level=1)
        b.add_table(
            ["Due (Malaysia time)", "What", "To", "Basis"],
            [
                [_deadline(s), s.title_en, s.regulator, s.statutory_basis]
                for s in sorted(sections, key=lambda s: s.deadline_myt or "9999")
            ],
            col_widths_dxa=[1500, 3000, 2060, 2800],
        )
    for heading, group in parts:
        if group:
            b.add_heading(heading, level=1)
            for section in group:
                _add_section(b, section)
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
