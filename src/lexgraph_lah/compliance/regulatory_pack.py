"""
Zero-Token Regulator Notification & Closing Readiness Pack Compiler ($0.00 USD, 0 LLM tokens).

Extends `compile_incident_playbook(...)` to produce pre-populated, bilingual (EN/BM),
Ed25519-signed regulatory filing & closing packs across:
  1. PDPD Guideline No. 02/2025: 72h Commissioner Notice, 7-day Affected Data Subject
     Notice (with Act 388 s. 54 computation metadata), & 2-Year Data Breach Register.
  2. NACSA P.U. (A) 220/2024 & BNM RMiT: 1h BNM Critical Incident Notice, 6h NCII
     Initial Alert, & 14-day Full Incident Investigation Report skeleton.
  3. Closing Stamp & Tax Readiness Sheet: Act 378 SDSAS 30-day self-assessment
     timeline + Act 53 MyInvois (>RM10k, 72h UIN window, TIN) checklist.
"""

from __future__ import annotations

import hashlib
import io
import json
import time
import uuid
import zipfile
from datetime import UTC, date, datetime, timedelta
from typing import TYPE_CHECKING, Any
from xml.sax.saxutils import escape

from lexgraph_lah.attestation.bundle import build_lexpack_bundle
from lexgraph_lah.compliance.sla_cascade import (
    _parse_discovery_timestamp,
    compile_incident_playbook,
)
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.middleware.pii_scrubber import (
    default_pii_session_store,
    scrub_malaysian_pii,
)
from lexgraph_lah.schemas.domain import (
    DEFAULT_LEGAL_DISCLAIMER,
    ComplianceAttestationManifest,
    IncidentPlaybookRequest,
    IncidentPlaybookResponse,
    IncidentTimelineMilestone,
    RegulatoryArtifactSection,
    RegulatoryPackRequest,
    RegulatoryPackResponse,
)
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    compute_manifest_sha256,
    default_attestation_ledger,
)
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary
from lexgraph_lah.telemetry.tracer import (
    ComplianceSpanRecord,
    measure_latency_ms,
    telemetry_registry,
)

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_FIXED_ZIP_DT = (2026, 1, 1, 0, 0, 0)

_CONTENT_TYPES_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-officedocument.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>
"""

_ROOT_RELS_XML = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>
"""


def _apply_act_388_s54_days(base_date: date, days: int) -> tuple[date, dict[str, Any]]:
    raw_target = base_date + timedelta(days=days)
    adjusted = raw_target
    rolled = False
    if raw_target.weekday() == 5:
        adjusted = raw_target + timedelta(days=2)
        rolled = True
    elif raw_target.weekday() == 6:
        adjusted = raw_target + timedelta(days=1)
        rolled = True
    return adjusted, {
        "statute": "Interpretation Acts 1948 and 1967 [Act 388] s. 54",
        "start_date_excluded": base_date.isoformat(),
        "period_days": days,
        "unadjusted_expiry_date": raw_target.isoformat(),
        "effective_expiry_date": adjusted.isoformat(),
        "rolled_from_weekly_holiday": rolled,
    }


def _find_milestone(
    playbook: IncidentPlaybookResponse,
    *,
    regime: str,
    stage_substr: str = "",
) -> IncidentTimelineMilestone | None:
    for ms in playbook.milestones:
        if ms.regime_id == regime and (
            not stage_substr or stage_substr in ms.notice_stage.upper()
        ):
            return ms
    for ms in playbook.milestones:
        if ms.regime_id == regime:
            return ms
    return None


def _rehydrate_text_with_count(
    text: str,
    *,
    rehydrate_pii: bool,
    vault_map: dict[str, str],
) -> tuple[str, int]:
    if not rehydrate_pii or not vault_map or not text:
        return text, 0
    out = text
    count = 0
    for token, raw_val in vault_map.items():
        if token in out:
            count += out.count(token)
            out = out.replace(token, raw_val)
    return out, count


def _build_pack_docx_bytes(pack: RegulatoryPackResponse) -> bytes:
    """Renders structured RegulatoryPackResponse sections into valid zero-dependency OOXML .docx."""
    lines: list[tuple[str, bool]] = [
        ("LEXGRAPH-LAH — MALAYSIAN REGULATOR FILING & CLOSING READINESS PACK", True),
        (
            f"Pack ID: {pack.pack_id} | Document: {pack.document_id} | As-Of: {pack.as_of_date.isoformat()}",
            True,
        ),
        (
            f"Discovery UTC: {pack.discovery_timestamp_utc} | MYT: {pack.discovery_timestamp_myt}",
            False,
        ),
        (
            f"Ed25519 Manifest: {pack.attestation_manifest.manifest_id} | Key: {pack.attestation_manifest.signing_key_id} | Cost: $0.00 USD (0 tokens)",
            False,
        ),
        ("PART 1 — PDPD GUIDELINE NO. 02/2025 BREACH & 2-YEAR REGISTER PACK", True),
    ]
    for sec in pack.pdpd_pack:
        lines.append((f"[{sec.artifact_id}] {sec.title_en} / {sec.title_bm}", True))
        lines.append(
            (
                f"Statutory Basis: {sec.statutory_basis} | MYT Deadline: {sec.deadline_myt or '-'}",
                False,
            )
        )
        lines.append((f"EN: {sec.body_en}", False))
        lines.append((f"BM: {sec.body_bm}", False))

    lines.append(("PART 2 — NACSA P.U. (A) 220/2024 & BNM RMiT INCIDENT FILINGS", True))
    for sec in pack.nacsa_bnm_pack:
        lines.append((f"[{sec.artifact_id}] {sec.title_en} / {sec.title_bm}", True))
        lines.append(
            (
                f"Statutory Basis: {sec.statutory_basis} | MYT Deadline: {sec.deadline_myt or '-'}",
                False,
            )
        )
        lines.append((f"EN: {sec.body_en}", False))
        lines.append((f"BM: {sec.body_bm}", False))

    lines.append(
        (
            "PART 3 — CLOSING STAMP DUTY (ACT 378 SDSAS) & TAX (ACT 53 MYINVOIS) SHEET",
            True,
        )
    )
    for sec in pack.closing_tax_stamp_sheet:
        lines.append((f"[{sec.artifact_id}] {sec.title_en} / {sec.title_bm}", True))
        lines.append(
            (
                f"Statutory Basis: {sec.statutory_basis} | MYT Deadline: {sec.deadline_myt or '-'}",
                False,
            )
        )
        lines.append((f"EN: {sec.body_en}", False))
        lines.append((f"BM: {sec.body_bm}", False))

    paragraphs_xml = []
    for txt, is_bold in lines:
        rpr = "<w:rPr><w:b/></w:rPr>" if is_bold else ""
        paragraphs_xml.append(
            f'<w:p><w:r>{rpr}<w:t xml:space="preserve">{escape(txt)}</w:t></w:r></w:p>'
        )

    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{''.join(paragraphs_xml)}<w:sectPr/></w:body></w:document>"
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in (
            ("[Content_Types].xml", _CONTENT_TYPES_XML),
            ("_rels/.rels", _ROOT_RELS_XML),
            ("word/document.xml", doc_xml),
        ):
            zi = zipfile.ZipInfo(filename=name, date_time=_FIXED_ZIP_DT)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zi, content.encode("utf-8"))
    return buf.getvalue()


def compile_regulatory_pack(
    req: RegulatoryPackRequest,
    *,
    tenant_id: str = "default-tenant",
    store: TemporalGraphStore | None = None,
    ledger: AttestationLedger | None = None,
) -> tuple[RegulatoryPackResponse, bytes | None]:
    """
    Compiles a zero-token Malaysian Regulator Filing & Closing Readiness Pack across
    PDPD 02/2025, NACSA P.U. (A) 220/2024, BNM RMiT, Act 378 SDSAS, and Act 53 MyInvois.
    """
    graph_store = store or get_default_temporal_store()
    att_ledger = ledger or default_attestation_ledger
    session_id = req.audit_session_id or f"regpack-{uuid.uuid4().hex[:10]}"

    with measure_latency_ms() as elapsed_holder:
        disc_utc, disc_myt = _parse_discovery_timestamp(req.discovery_timestamp)
        eff_date = req.as_of_date or disc_myt.date()
        exec_date = req.execution_date or eff_date

        # Scrub inputs & preserve existing session tokens strictly under (tenant_id, audit_session_id)
        summary_scrub = scrub_malaysian_pii(req.incident_summary or "")
        contact_scrub = scrub_malaysian_pii(req.dpo_contact or "")
        org_scrub = scrub_malaysian_pii(req.organization_name or "")

        combined_new_tokens: dict[str, str] = {}
        combined_new_tokens.update(summary_scrub.placeholders)
        combined_new_tokens.update(contact_scrub.placeholders)
        combined_new_tokens.update(org_scrub.placeholders)

        existing_vault_map = (
            default_pii_session_store.load_session(tenant_id, session_id) or {}
        )
        merged_vault_map = dict(existing_vault_map)
        if combined_new_tokens:
            merged_vault_map.update(combined_new_tokens)
            default_pii_session_store.save_session(
                tenant_id, session_id, merged_vault_map
            )

        playbook = compile_incident_playbook(
            IncidentPlaybookRequest(
                document_id=req.document_id,
                discovery_timestamp=req.discovery_timestamp,
                party_role=req.party_role,
                triggered_regimes=req.triggered_regimes,
                territorial_scope=req.territorial_scope,
                as_of_date=eff_date,
                contract_text=req.contract_text,
            ),
            store=graph_store,
            ledger=att_ledger,
            tenant_id=tenant_id,
        )

        # Compute statutory deadlines cleanly (with Act 388 s. 54 where day-based)
        ms_bnm_1h = _find_milestone(playbook, regime="BNM_RMIT")
        ms_nacsa_6h = _find_milestone(
            playbook, regime="ACT_854", stage_substr="INITIAL"
        )
        ms_nacsa_14d = _find_milestone(playbook, regime="ACT_854", stage_substr="FULL")
        ms_pdpa_72h = _find_milestone(
            playbook, regime="ACT_709", stage_substr="COMMISSIONER"
        )
        ms_pdpa_7d = _find_milestone(playbook, regime="ACT_709", stage_substr="SUBJECT")

        bnm_1h_myt = (
            ms_bnm_1h.deadline_myt
            if ms_bnm_1h
            else (disc_myt + timedelta(hours=1)).isoformat()
        )
        bnm_1h_utc = (
            ms_bnm_1h.deadline_utc
            if ms_bnm_1h
            else (disc_utc + timedelta(hours=1)).isoformat()
        )
        nacsa_6h_myt = (
            ms_nacsa_6h.deadline_myt
            if ms_nacsa_6h
            else (disc_myt + timedelta(hours=6)).isoformat()
        )
        nacsa_6h_utc = (
            ms_nacsa_6h.deadline_utc
            if ms_nacsa_6h
            else (disc_utc + timedelta(hours=6)).isoformat()
        )
        if ms_nacsa_14d:
            nacsa_14d_myt, nacsa_14d_utc, nacsa_14d_s54 = (
                ms_nacsa_14d.deadline_myt,
                ms_nacsa_14d.deadline_utc,
                ms_nacsa_14d.act_388_s54_metadata,
            )
        else:
            d14, nacsa_14d_s54 = _apply_act_388_s54_days(disc_myt.date(), 14)
            dt14_myt = datetime(
                d14.year,
                d14.month,
                d14.day,
                disc_myt.hour,
                disc_myt.minute,
                disc_myt.second,
                tzinfo=disc_myt.tzinfo,
            )
            nacsa_14d_myt, nacsa_14d_utc = (
                dt14_myt.isoformat(),
                dt14_myt.astimezone(UTC).isoformat(),
            )

        pdpa_72h_myt = (
            ms_pdpa_72h.deadline_myt
            if ms_pdpa_72h
            else (disc_myt + timedelta(hours=72)).isoformat()
        )
        pdpa_72h_utc = (
            ms_pdpa_72h.deadline_utc
            if ms_pdpa_72h
            else (disc_utc + timedelta(hours=72)).isoformat()
        )
        if ms_pdpa_7d:
            pdpa_7d_myt, pdpa_7d_utc, pdpa_7d_s54 = (
                ms_pdpa_7d.deadline_myt,
                ms_pdpa_7d.deadline_utc,
                ms_pdpa_7d.act_388_s54_metadata,
            )
        else:
            d7, pdpa_7d_s54 = _apply_act_388_s54_days(disc_myt.date(), 7)
            dt7_myt = datetime(
                d7.year,
                d7.month,
                d7.day,
                disc_myt.hour,
                disc_myt.minute,
                disc_myt.second,
                tzinfo=disc_myt.tzinfo,
            )
            pdpa_7d_myt, pdpa_7d_utc = (
                dt7_myt.isoformat(),
                dt7_myt.astimezone(UTC).isoformat(),
            )

        retention_date = date(disc_myt.year + 2, disc_myt.month, min(disc_myt.day, 28))
        sdsas_30d, sdsas_s54 = _apply_act_388_s54_days(exec_date, 30)
        myinvois_72h_myt = (disc_myt + timedelta(hours=72)).isoformat()
        myinvois_72h_utc = (disc_utc + timedelta(hours=72)).isoformat()

        safe_summary = (
            summary_scrub.masked_text
            or "Confirmed security/personal data incident affecting vendor environment."
        )
        safe_org = org_scrub.masked_text
        safe_dpo = contact_scrub.masked_text

        rehyd_total = 0

        def _render(txt: str) -> str:
            nonlocal rehyd_total
            out, hits = _rehydrate_text_with_count(
                txt,
                rehydrate_pii=req.rehydrate_pii,
                vault_map=merged_vault_map,
            )
            rehyd_total += hits
            return out

        pdpd_pack = [
            RegulatoryArtifactSection(
                artifact_id="PDPD-72H-COMMISSIONER-NOTICE",
                regulator="Personal Data Protection Commissioner (JPDP)",
                statutory_basis="Act 709 (Act A1727) s. 12B & PDPD Guideline No. 02/2025",
                deadline_myt=pdpa_72h_myt,
                deadline_utc=pdpa_72h_utc,
                title_en="72-Hour Commissioner Initial Personal Data Breach Notification",
                title_bm="Notis Awal Pelanggaran Data Peribadi 72 Jam kepada Pesuruhjaya (JPDP)",
                body_en=_render(
                    f"To: Personal Data Protection Commissioner (JPDP). Organization: {safe_org}. "
                    f"Designated DPO Contact: {safe_dpo}. Discovery (MYT): {disc_myt.isoformat()}. "
                    f"Initial Filing Deadline (<=72h): {pdpa_72h_myt}. Summary: {safe_summary}"
                ),
                body_bm=_render(
                    f"Kepada: Pesuruhjaya Perlindungan Data Peribadi (JPDP). Organisasi: {safe_org}. "
                    f"Pegawai DPO: {safe_dpo}. Masa Pengesanan (MYT): {disc_myt.isoformat()}. "
                    f"Tarikh Akhir Notis (<=72 jam): {pdpa_72h_myt}. Ringkasan: {safe_summary}"
                ),
                structured_fields={
                    "organization": _render(safe_org),
                    "dpo_contact": _render(safe_dpo),
                    "deadline_myt": pdpa_72h_myt,
                    "submission_channel": "JPDP Personal Data Breach Notification Portal",
                },
            ),
            RegulatoryArtifactSection(
                artifact_id="PDPD-7D-DATA-SUBJECT-NOTICE",
                regulator="Affected Data Subjects",
                statutory_basis="Act 709 s. 12B & PDPD Guideline No. 02/2025 (7-Day Mandate; Act 388 s. 54)",
                deadline_myt=pdpa_7d_myt,
                deadline_utc=pdpa_7d_utc,
                act_388_s54_metadata=pdpa_7d_s54,
                title_en="7-Day Affected Data Subject Breach Notification",
                title_bm="Notis Pelanggaran Data 7 Hari kepada Subjek Data Terjejas",
                body_en=_render(
                    f"Notice of Personal Data Incident issued by {safe_org} pursuant to Act 709 s. 12B "
                    f"(Statutory 7-Day Window with Act 388 s. 54 rollover -> {pdpa_7d_myt}). "
                    f"Contact DPO at {safe_dpo} for protective remediation steps. Incident: {safe_summary}"
                ),
                body_bm=_render(
                    f"Notis Insiden Data Peribadi oleh {safe_org} menurut Seksyen 12B Akta 709 "
                    f"(Tempoh 7 hari dengan pelarasan Akta 388 s. 54 -> {pdpa_7d_myt}). "
                    f"Hubungi DPO di {safe_dpo} bagi langkah perlindungan lanjut. Insiden: {safe_summary}"
                ),
                structured_fields={
                    "deadline_myt": pdpa_7d_myt,
                    "dpo_contact": _render(safe_dpo),
                    "act_388_s54_applied": True,
                },
            ),
            RegulatoryArtifactSection(
                artifact_id="PDPD-2Y-BREACH-REGISTER",
                regulator="Internal Mandatory Compliance Register (JPDP Inspection Ready)",
                statutory_basis="PDPD Guideline No. 02/2025 Mandatory 2-Year Data Breach Register",
                deadline_myt=pdpa_72h_myt,
                deadline_utc=pdpa_72h_utc,
                title_en="Mandatory 2-Year Data Breach Register Record",
                title_bm="Rekod Wajib Daftar Pelanggaran Data Peribadi 2 Tahun",
                body_en=_render(
                    f"Register Entry for {req.document_id} ({safe_org}): Discovery {disc_myt.isoformat()}; "
                    f"Commissioner Due {pdpa_72h_myt}; Data Subject Due {pdpa_7d_myt}; Mandatory Register Retention Until "
                    f"{retention_date.isoformat()} (>= 2 years per PDPD Guideline No. 02/2025)."
                ),
                body_bm=_render(
                    f"Entri Daftar bagi {req.document_id} ({safe_org}): Pengesanan {disc_myt.isoformat()}; "
                    f"Notis JPDP {pdpa_72h_myt}; Subjek Data {pdpa_7d_myt}; Penyimpanan Rekod Wajib Sehingga "
                    f"{retention_date.isoformat()} (>= 2 tahun menurut Garis Panduan PDPD No. 02/2025)."
                ),
                structured_fields={
                    "retention_years": 2,
                    "retention_until": retention_date.isoformat(),
                    "incident_ref": req.document_id,
                    "summary": _render(safe_summary),
                },
            ),
        ]

        nacsa_bnm_pack = [
            RegulatoryArtifactSection(
                artifact_id="BNM-RMIT-1H-CRITICAL-NOTICE",
                regulator="Bank Negara Malaysia (BNM)",
                statutory_basis="BNM RMiT (BNM/RH/PD 028-98) s. 10.32",
                deadline_myt=bnm_1h_myt,
                deadline_utc=bnm_1h_utc,
                title_en="1-Hour BNM RMiT Critical IT/Cyber Incident Initial Notification",
                title_bm="Notis Awal Insiden Siber Kritikal BNM RMiT (1 Jam)",
                body_en=_render(
                    f"To: Bank Negara Malaysia Supervisory Team. Entity: {safe_org}. "
                    f"Critical RMiT Incident discovered {disc_myt.isoformat()}; Initial Notice strictly "
                    f"due within 1 hour ({bnm_1h_myt}). Preliminary Impact: {safe_summary}"
                ),
                body_bm=_render(
                    f"Kepada: Bank Negara Malaysia. Entiti: {safe_org}. "
                    f"Insiden Kritikal RMiT dikesan pada {disc_myt.isoformat()}; Notis awal wajib dalam "
                    f"tempoh 1 jam ({bnm_1h_myt}). Kesan Awal: {safe_summary}"
                ),
                structured_fields={
                    "window_hours": 1,
                    "deadline_myt": bnm_1h_myt,
                    "regulator_code": "BNM_RMIT",
                },
            ),
            RegulatoryArtifactSection(
                artifact_id="NACSA-6H-INITIAL-ALERT",
                regulator="National Cyber Security Agency (NACSA) & NCII Sector Lead",
                statutory_basis="Cyber Security Act 2024 [Act 854] s. 23 & P.U. (A) 220/2024",
                deadline_myt=nacsa_6h_myt,
                deadline_utc=nacsa_6h_utc,
                title_en="6-Hour NACSA NCII Cyber Security Incident Alert",
                title_bm="Amaran Awal Insiden Keselamatan Siber NCII 6 Jam kepada NACSA",
                body_en=_render(
                    f"To: NACSA NCII Coordination Centre & Sector Lead. Entity: {safe_org}. "
                    f"Immediate 6-hour statutory initial alert due {nacsa_6h_myt} under Act 854 s. 23 / "
                    f"P.U. (A) 220/2024. Telemetry Summary: {safe_summary}"
                ),
                body_bm=_render(
                    f"Kepada: Pusat Penyelarasan NACSA & Ketua Sektor NCII. Entiti: {safe_org}. "
                    f"Amaran awal 6 jam wajib dihantar sebelum {nacsa_6h_myt} di bawah Akta 854 s. 23 / "
                    f"P.U. (A) 220/2024. Ringkasan: {safe_summary}"
                ),
                structured_fields={
                    "window_hours": 6,
                    "deadline_myt": nacsa_6h_myt,
                    "regulator_code": "NACSA_ACT_854",
                },
            ),
            RegulatoryArtifactSection(
                artifact_id="NACSA-14D-FULL-REPORT",
                regulator="National Cyber Security Agency (NACSA)",
                statutory_basis="P.U. (A) 220/2024 Reg. 4 (14-Day Full Incident Report; Act 388 s. 54)",
                deadline_myt=nacsa_14d_myt,
                deadline_utc=nacsa_14d_utc,
                act_388_s54_metadata=nacsa_14d_s54,
                title_en="14-Day NACSA NCII Full Root-Cause & Remediation Report Skeleton",
                title_bm="Rangka Laporan Lengkap Punca & Pemulihan 14 Hari NACSA NCII",
                body_en=_render(
                    f"14-Day Full Forensic, Root-Cause & Containment Report for {safe_org} pursuant to "
                    f"P.U. (A) 220/2024 (Due MYT {nacsa_14d_myt} under Act 388 s. 54). Must attach "
                    "IOC indicators, containment timestamps, and sub-processor SLA remediation log."
                ),
                body_bm=_render(
                    f"Laporan Penuh Forensik, Punca & Pengawalan 14 Hari bagi {safe_org} menurut "
                    f"P.U. (A) 220/2024 (Tarikh Akhir MYT {nacsa_14d_myt} dengan pelarasan Akta 388 s. 54)."
                ),
                structured_fields={
                    "window_days": 14,
                    "deadline_myt": nacsa_14d_myt,
                    "act_388_s54_applied": True,
                },
            ),
        ]

        closing_tax_stamp_sheet = [
            RegulatoryArtifactSection(
                artifact_id="ACT378-SDSAS-30D-SHEET",
                regulator="Inland Revenue Board Malaysia (LHDN) — STAMPS / SDSAS",
                statutory_basis="Stamp Act 1949 [Act 378] s. 52 & Tax Measures Act 2025 (SDSAS)",
                deadline_myt=sdsas_30d.isoformat(),
                deadline_utc=sdsas_30d.isoformat(),
                act_388_s54_metadata=sdsas_s54,
                title_en="Act 378 SDSAS 30-Day Self-Assessment Stamping & Closing Readiness Sheet",
                title_bm="Jadual Kesiapsiagaan Duti Setem Penilaian Kendiri 30 Hari (SDSAS Akta 378)",
                body_en=(
                    f"Execution Date: {exec_date.isoformat()}. 30-Day SDSAS Self-Assessment Return & Duty "
                    f"Payment Deadline (Act 388 s. 54 adjusted): {sdsas_30d.isoformat()}. "
                    "Verify First Schedule employment exemption (<= RM3,000/month eff. 2026-01-01) and "
                    "avoid s. 52 evidentiary inadmissibility & late stamping penalties."
                ),
                body_bm=(
                    f"Tarikh Tandatangan: {exec_date.isoformat()}. Tarikh Akhir Penyata & Bayaran SDSAS 30 Hari "
                    f"(pelarasan Akta 388 s. 54): {sdsas_30d.isoformat()}. Pastikan pengecualian kontrak kerja "
                    "<= RM3,000/bulan dan elakkan ketidakbolehterimaan keterangan di bawah Seksyen 52 Akta 378."
                ),
                structured_fields={
                    "execution_date": exec_date.isoformat(),
                    "sdsas_due_date": sdsas_30d.isoformat(),
                    "employment_exemption_threshold_myr": 3000.0,
                    "s52_admissibility_guard": True,
                },
            ),
            RegulatoryArtifactSection(
                artifact_id="ACT53-MYINVOIS-CHECKLIST",
                regulator="Inland Revenue Board Malaysia (LHDN) — MyInvois Portal / API",
                statutory_basis="Income Tax Act 1967 [Act 53] s. 82C & s. 120(1)(d)",
                deadline_myt=myinvois_72h_myt,
                deadline_utc=myinvois_72h_utc,
                title_en="Act 53 s. 82C MyInvois e-Invoicing (>RM10k & 72h UIN) Closing Checklist",
                title_bm="Senarai Semak Pematuhan e-Invois MyInvois Akta 53 s. 82C (>RM10k & UIN 72 Jam)",
                body_en=(
                    f"Transaction Value: RM {req.transaction_value_myr:,.2f}. "
                    + (
                        "INDIVIDUAL E-INVOICE REQUIRED: Exceeds RM 10,000 single-transaction threshold (consolidation prohibited eff. 2026-01-01). "
                        if req.transaction_value_myr > 10_000.0
                        else "Below RM 10,000 individual transaction cap (confirm buyer request & related-company non-exemption). "
                    )
                    + f"Enforce 72-hour UIN cancellation/rejection window (by {myinvois_72h_myt}), mandatory buyer TIN "
                    "validation, and avoid s. 120(1)(d) penalties (RM200-RM20,000 / 6m)."
                ),
                body_bm=(
                    f"Nilai Transaksi: RM {req.transaction_value_myr:,.2f}. "
                    + (
                        "E-INVOIS INDIVIDU WAJIB: Melebihi nilai ambang RM 10,000 (penyatuan e-Invois dilarang mulai 2026-01-01). "
                        if req.transaction_value_myr > 10_000.0
                        else "Di bawah had RM 10,000 setiap transaksi. "
                    )
                    + f"Patuhi tempoh pembatalan/penolakan UIN 72 jam ({myinvois_72h_myt}) dan pengesahan TIN pembeli."
                ),
                structured_fields={
                    "transaction_value_myr": req.transaction_value_myr,
                    "individual_einvoice_required": req.transaction_value_myr
                    > 10_000.0,
                    "uin_window_hours": 72,
                    "uin_deadline_myt": myinvois_72h_myt,
                },
            ),
        ]

        pack_id = f"REGPACK-{hashlib.sha256(f'{req.document_id}|{disc_utc.isoformat()}|{tenant_id}'.encode()).hexdigest()[:10].upper()}"
        pack_basis = {
            "pack_id": pack_id,
            "document_id": req.document_id,
            "pdpd_count": len(pdpd_pack),
            "nacsa_bnm_count": len(nacsa_bnm_pack),
            "closing_count": len(closing_tax_stamp_sheet),
        }
        input_sha = hashlib.sha256(
            json.dumps(pack_basis, sort_keys=True).encode("utf-8")
        ).hexdigest()

        trace_id = f"regp-{uuid.uuid4().hex[:8]}"
        telemetry = compute_telemetry_summary(
            prompt_tokens=0,
            completion_tokens=0,
            latency_ms=elapsed_holder[0],
            retry_count=0,
            is_verified_grounded=True,
            trace_id=trace_id,
        )
        manifest = ComplianceAttestationManifest(
            document_id=req.document_id,
            input_doc_sha256=input_sha,
            graph_state_hash=playbook.attestation_manifest.graph_state_hash
            if playbook.attestation_manifest
            else input_sha,
            as_of_date=eff_date,
            regimes=playbook.triggered_regimes,
            territorial_scope=req.territorial_scope.value,
            is_verified_grounded=True,
            retry_count=0,
            estimated_cost_usd=0.0,
            estimated_cost_myr=0.0,
            total_tokens=0,
            model_used=None,
            trace_id=trace_id,
            citation_span_ids=playbook.attestation_manifest.citation_span_ids
            if playbook.attestation_manifest
            else [],
        )
        manifest.manifest_sha256 = compute_manifest_sha256(manifest)
        att_record = att_ledger.record(manifest, telemetry=telemetry)

        response = RegulatoryPackResponse(
            pack_id=pack_id,
            document_id=req.document_id,
            as_of_date=eff_date,
            discovery_timestamp_utc=disc_utc.isoformat(),
            discovery_timestamp_myt=disc_myt.isoformat(),
            party_role=req.party_role,
            triggered_regimes=playbook.triggered_regimes,
            pdpd_pack=pdpd_pack,
            nacsa_bnm_pack=nacsa_bnm_pack,
            closing_tax_stamp_sheet=closing_tax_stamp_sheet,
            playbook_snapshot=playbook,
            pii_rehydrated_count=rehyd_total,
            audit_session_id=session_id,
            output_sha256=input_sha,
            attestation_manifest=manifest,
            attestation_record=att_record,
            telemetry=telemetry,
            disclaimer=DEFAULT_LEGAL_DISCLAIMER,
        )

        artifact_bytes: bytes | None = None
        if req.format == "docx":
            artifact_bytes = _build_pack_docx_bytes(response)
            response.output_sha256 = hashlib.sha256(artifact_bytes).hexdigest()
        elif req.format == "lexpack":
            pack_docx = _build_pack_docx_bytes(response)
            artifact_bytes = build_lexpack_bundle(
                manifest.manifest_id,
                ledger=att_ledger,
                store=graph_store,
                docx_bytes=pack_docx,
                tenant_id=tenant_id,
            )
            response.output_sha256 = hashlib.sha256(artifact_bytes).hexdigest()

        telemetry_registry.record_span(
            ComplianceSpanRecord(
                span_id=trace_id,
                document_id=req.document_id,
                reference_date=eff_date.isoformat(),
                active_statute_count=len(playbook.milestones),
                tenant_id=tenant_id,
                extra_attributes={
                    "regulatory_pack.format": req.format,
                    "regulatory_pack.pdpd_count": len(pdpd_pack),
                    "regulatory_pack.nacsa_bnm_count": len(nacsa_bnm_pack),
                },
                telemetry=telemetry,
                timestamp_epoch=time.time(),
            )
        )
        return response, artifact_bytes
