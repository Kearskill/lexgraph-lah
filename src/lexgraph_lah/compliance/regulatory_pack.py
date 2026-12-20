"""Zero-Token Regulator Notification & Closing Readiness Pack Compiler ($0.00 USD, 0 LLM tokens)."""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta
from typing import TYPE_CHECKING, Any

from lexgraph_lah.attestation.bundle import build_lexpack_bundle
from lexgraph_lah.compliance.sla_cascade import (
    _parse_discovery_timestamp,
    compile_incident_playbook,
)
from lexgraph_lah.core import ooxml as _ox
from lexgraph_lah.core import rules as _rl
from lexgraph_lah.drafting.regulatory_dossier import build_regulatory_dossier_docx
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.middleware.pii_scrubber import (
    default_pii_session_store,
    scrub_malaysian_pii,
)
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    default_attestation_ledger,
)
from lexgraph_lah.telemetry.tracer import measure_latency_ms

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

# GROUP|ARTIFACT_ID|REGULATOR|BASIS|DL_KEY|S54_KEY|REHYD|TITLE_EN|TITLE_BM|BODY_EN|BODY_BM
_PACK_ROWS = _rl.parse_dsl_rows(
    """
pdpd|PDPD-72H-COMMISSIONER-NOTICE|Personal Data Protection Commissioner (JPDP)|Act 709 (Act A1727) s. 12B & PDPD Guideline No. 02/2025|p72||1|72-Hour Commissioner Initial Personal Data Breach Notification|Notis Awal Pelanggaran Data Peribadi 72 Jam kepada Pesuruhjaya (JPDP)|To: Personal Data Protection Commissioner (JPDP). Organization: {org}. Designated DPO Contact: {dpo}. Discovery (MYT): {dm_i}. Initial Filing Deadline (<=72h): {p72m}. Summary: {safe_sum}|Kepada: Pesuruhjaya Perlindungan Data Peribadi (JPDP). Organisasi: {org}. Pegawai DPO: {dpo}. Masa Pengesanan (MYT): {dm_i}. Tarikh Akhir Notis (<=72 jam): {p72m}. Ringkasan: {safe_sum}
pdpd|PDPD-7D-DATA-SUBJECT-NOTICE|Affected Data Subjects|Act 709 s. 12B & PDPD Guideline No. 02/2025 (7-Day Mandate; Act 388 s. 54)|p7|p7s|1|7-Day Affected Data Subject Breach Notification|Notis Pelanggaran Data 7 Hari kepada Subjek Data Terjejas|Notice of Personal Data Incident issued by {org} pursuant to Act 709 s. 12B (Statutory 7-Day Window with Act 388 s. 54 rollover -> {p7m}). Contact DPO at {dpo} for protective remediation steps. Incident: {safe_sum}|Notis Insiden Data Peribadi oleh {org} menurut Seksyen 12B Akta 709 (Tempoh 7 hari dengan pelarasan Akta 388 s. 54 -> {p7m}). Hubungi DPO di {dpo} bagi langkah perlindungan lanjut. Insiden: {safe_sum}
pdpd|PDPD-2Y-BREACH-REGISTER|Internal Mandatory Compliance Register (JPDP Inspection Ready)|PDPD Guideline No. 02/2025 Mandatory 2-Year Data Breach Register|p72||1|Mandatory 2-Year Data Breach Register Record|Rekod Wajib Daftar Pelanggaran Data Peribadi 2 Tahun|Register Entry for {doc_id} ({org}): Discovery {dm_i}; Commissioner Due {p72m}; Data Subject Due {p7m}; Mandatory Register Retention Until {ret_d} (>= 2 years per PDPD Guideline No. 02/2025).|Entri Daftar bagi {doc_id} ({org}): Pengesanan {dm_i}; Notis JPDP {p72m}; Subjek Data {p7m}; Penyimpanan Rekod Wajib Sehingga {ret_d} (>= 2 tahun menurut Garis Panduan PDPD No. 02/2025).
nacsa|BNM-RMIT-1H-CRITICAL-NOTICE|Bank Negara Malaysia (BNM)|BNM RMiT (BNM/RH/PD 028-98) s. 10.32|b1||1|1-Hour BNM RMiT Critical IT/Cyber Incident Initial Notification|Notis Awal Insiden Siber Kritikal BNM RMiT (1 Jam)|To: Bank Negara Malaysia Supervisory Team. Entity: {org}. Critical RMiT Incident discovered {dm_i}; Initial Notice strictly due within 1 hour ({b1m}). Preliminary Impact: {safe_sum}|Kepada: Bank Negara Malaysia. Entiti: {org}. Insiden Kritikal RMiT dikesan pada {dm_i}; Notis awal wajib dalam tempoh 1 jam ({b1m}). Kesan Awal: {safe_sum}
nacsa|NACSA-6H-INITIAL-ALERT|National Cyber Security Agency (NACSA) & NCII Sector Lead|Cyber Security Act 2024 [Act 854] s. 23 & P.U. (A) 220/2024|n6||1|6-Hour NACSA NCII Cyber Security Incident Alert|Amaran Awal Insiden Keselamatan Siber NCII 6 Jam kepada NACSA|To: NACSA NCII Coordination Centre & Sector Lead. Entity: {org}. Immediate 6-hour statutory initial alert due {n6m} under Act 854 s. 23 / P.U. (A) 220/2024. Telemetry Summary: {safe_sum}|Kepada: Pusat Penyelarasan NACSA & Ketua Sektor NCII. Entiti: {org}. Amaran awal 6 jam wajib dihantar sebelum {n6m} di bawah Akta 854 s. 23 / P.U. (A) 220/2024. Ringkasan: {safe_sum}
nacsa|NACSA-14D-FULL-REPORT|National Cyber Security Agency (NACSA)|P.U. (A) 220/2024 Reg. 4 (14-Day Full Incident Report; Act 388 s. 54)|n14|n14s|1|14-Day NACSA NCII Full Root-Cause & Remediation Report Skeleton|Rangka Laporan Lengkap Punca & Pemulihan 14 Hari NACSA NCII|14-Day Full Forensic, Root-Cause & Containment Report for {org} pursuant to P.U. (A) 220/2024 (Due MYT {n14m} under Act 388 s. 54). Must attach IOC indicators, containment timestamps, and sub-processor SLA remediation log.|Laporan Penuh Forensik, Punca & Pengawalan 14 Hari bagi {org} menurut P.U. (A) 220/2024 (Tarikh Akhir MYT {n14m} dengan pelarasan Akta 388 s. 54).
close|ACT378-SDSAS-30D-SHEET|Inland Revenue Board Malaysia (LHDN) — STAMPS / SDSAS|Stamp Act 1949 [Act 378] s. 52 & Tax Measures Act 2025 (SDSAS)|sds|sds_s|0|Act 378 SDSAS 30-Day Self-Assessment Stamping & Closing Readiness Sheet|Jadual Kesiapsiagaan Duti Setem Penilaian Kendiri 30 Hari (SDSAS Akta 378)|Execution Date: {exec_iso}. 30-Day SDSAS Self-Assessment Return & Duty Payment Deadline (Act 388 s. 54 adjusted): {sds_iso}. Verify First Schedule employment exemption (<= RM3,000/month eff. 2026-01-01) and avoid s. 52 evidentiary inadmissibility & late stamping penalties.|Tarikh Tandatangan: {exec_iso}. Tarikh Akhir Penyata & Bayaran SDSAS 30 Hari (pelarasan Akta 388 s. 54): {sds_iso}. Pastikan pengecualian kontrak kerja <= RM3,000/bulan dan elakkan ketidakbolehterimaan keterangan di bawah Seksyen 52 Akta 378.
close|ACT53-MYINVOIS-CHECKLIST|Inland Revenue Board Malaysia (LHDN) — MyInvois Portal / API|Income Tax Act 1967 [Act 53] s. 82C & s. 120(1)(d)|myi||0|Act 53 s. 82C MyInvois e-Invoicing (>RM10k & 72h UIN) Closing Checklist|Senarai Semak Pematuhan e-Invois MyInvois Akta 53 s. 82C (>RM10k & UIN 72 Jam)|Transaction Value: RM {tx_val}. {en_10k}Enforce 72-hour UIN cancellation/rejection window (by {myi_m}), mandatory buyer TIN validation, and avoid s. 120(1)(d) penalties (RM200-RM20,000 / 6m).|Nilai Transaksi: RM {tx_val}. {bm_10k}Patuhi tempoh pembatalan/penolakan UIN 72 jam ({myi_m}) dan pengesahan TIN pembeli.
""",
    11,
)


def _apply_act_388_s54_days(base_date: date, days: int) -> tuple[date, dict[str, Any]]:
    raw, adj = _rl.roll_act_388_s54(base_date, days)
    return adj, {
        "statute": "Interpretation Acts 1948 and 1967 [Act 388] s. 54",
        "start_date_excluded": base_date.isoformat(),
        "period_days": days,
        "unadjusted_expiry_date": raw.isoformat(),
        "effective_expiry_date": adj.isoformat(),
        "rolled_from_weekly_holiday": raw != adj,
    }


def _find_ms(
    pb: _d.IncidentPlaybookResponse, reg: str, st: str = ""
) -> _d.IncidentTimelineMilestone | None:
    return next(
        (
            m
            for m in pb.milestones
            if m.regime_id == reg and (not st or st in m.notice_stage.upper())
        ),
        None,
    ) or next((m for m in pb.milestones if m.regime_id == reg), None)


def _rehydrate_text_with_count(
    text: str, *, rehydrate_pii: bool, vault_map: dict[str, str]
) -> tuple[str, int]:
    return (
        _ox.rehydrate_with_count(text, vault_map)
        if (rehydrate_pii and vault_map and text)
        else (text, 0)
    )


def _build_pack_docx_bytes(pack: _d.RegulatoryPackResponse) -> bytes:
    """Renders structured RegulatoryPackResponse sections via deterministic OOXML assembler."""
    return build_regulatory_dossier_docx(pack)


def _hr_dl(
    ms: _d.IncidentTimelineMilestone | None, dm: datetime, du: datetime, hrs: int
) -> tuple[str, str]:
    return (
        (ms.deadline_myt, ms.deadline_utc)
        if ms
        else (
            (dm + timedelta(hours=hrs)).isoformat(),
            (du + timedelta(hours=hrs)).isoformat(),
        )
    )


def _day_dl(
    ms: _d.IncidentTimelineMilestone | None, dm: datetime, days: int
) -> tuple[str, str, dict[str, Any] | None]:
    if ms:
        return ms.deadline_myt, ms.deadline_utc, ms.act_388_s54_metadata
    d, meta = _apply_act_388_s54_days(dm.date(), days)
    dt = datetime(
        d.year, d.month, d.day, dm.hour, dm.minute, dm.second, tzinfo=dm.tzinfo
    )
    return dt.isoformat(), dt.astimezone(UTC).isoformat(), meta


def compile_regulatory_pack(
    req: _d.RegulatoryPackRequest,
    *,
    tenant_id: str = "default-tenant",
    store: TemporalGraphStore | None = None,
    ledger: AttestationLedger | None = None,
) -> tuple[_d.RegulatoryPackResponse, bytes | None]:
    """Compiles a zero-token Malaysian Regulator Filing & Closing Readiness Pack."""
    gs, att_l = (
        store or get_default_temporal_store(),
        ledger or default_attestation_ledger,
    )
    sess = req.audit_session_id or f"regpack-{uuid.uuid4().hex[:10]}"
    with measure_latency_ms() as el:
        disc_u, disc_m = _parse_discovery_timestamp(req.discovery_timestamp)
        eff_d, exec_d = (
            req.as_of_date or disc_m.date(),
            req.execution_date or (req.as_of_date or disc_m.date()),
        )
        s_s, d_s, o_s = (
            scrub_malaysian_pii(x or "")
            for x in (req.incident_summary, req.dpo_contact, req.organization_name)
        )
        nt = {**s_s.placeholders, **d_s.placeholders, **o_s.placeholders}
        vault = dict(default_pii_session_store.load_session(tenant_id, sess) or {})
        if nt:
            vault.update(nt)
            default_pii_session_store.save_session(tenant_id, sess, vault)
        pb = compile_incident_playbook(
            _d.IncidentPlaybookRequest(
                document_id=req.document_id,
                discovery_timestamp=req.discovery_timestamp,
                party_role=req.party_role,
                triggered_regimes=req.triggered_regimes,
                territorial_scope=req.territorial_scope,
                as_of_date=eff_d,
                contract_text=req.contract_text,
            ),
            store=gs,
            ledger=att_l,
            tenant_id=tenant_id,
        )
        b1m, b1u = _hr_dl(_find_ms(pb, "BNM_RMIT"), disc_m, disc_u, 1)
        n6m, n6u = _hr_dl(_find_ms(pb, "ACT_854", "INITIAL"), disc_m, disc_u, 6)
        n14m, n14u, n14s = _day_dl(_find_ms(pb, "ACT_854", "FULL"), disc_m, 14)
        p72m, p72u = _hr_dl(_find_ms(pb, "ACT_709", "COMMISSIONER"), disc_m, disc_u, 72)
        p7m, p7u, p7s = _day_dl(_find_ms(pb, "ACT_709", "SUBJECT"), disc_m, 7)
        sds_d, sds_s = _apply_act_388_s54_days(exec_d, 30)
        sds_i, exec_i = sds_d.isoformat(), exec_d.isoformat()
        ret_d = date(disc_m.year + 2, disc_m.month, min(disc_m.day, 28)).isoformat()
        myi_m, myi_u = (
            (disc_m + timedelta(hours=72)).isoformat(),
            (disc_u + timedelta(hours=72)).isoformat(),
        )
        safe_sum, org, dpo = (
            s_s.masked_text
            or "Confirmed security/personal data incident affecting vendor environment.",
            o_s.masked_text,
            d_s.masked_text,
        )
        gt10 = req.transaction_value_myr > 10_000.0
        ctx: dict[str, Any] = {
            "org": org,
            "dpo": dpo,
            "dm_i": disc_m.isoformat(),
            "doc_id": req.document_id,
            "safe_sum": safe_sum,
            "p72m": p72m,
            "p7m": p7m,
            "ret_d": ret_d,
            "b1m": b1m,
            "n6m": n6m,
            "n14m": n14m,
            "exec_iso": exec_i,
            "sds_iso": sds_i,
            "myi_m": myi_m,
            "tx_val": f"{req.transaction_value_myr:,.2f}",
            "en_10k": "INDIVIDUAL E-INVOICE REQUIRED: Exceeds RM 10,000 single-transaction threshold (consolidation prohibited eff. 2026-01-01). "
            if gt10
            else "Below RM 10,000 individual transaction cap (confirm buyer request & related-company non-exemption). ",
            "bm_10k": "E-INVOIS INDIVIDU WAJIB: Melebihi nilai ambang RM 10,000 (penyatuan e-Invois dilarang mulai 2026-01-01). "
            if gt10
            else "Di bawah had RM 10,000 setiap transaksi. ",
        }
        dls = {
            "p72": (p72m, p72u),
            "p7": (p7m, p7u),
            "b1": (b1m, b1u),
            "n6": (n6m, n6u),
            "n14": (n14m, n14u),
            "sds": (sds_i, sds_i),
            "myi": (myi_m, myi_u),
        }
        s54s: dict[str, dict[str, Any] | None] = {
            "p7s": p7s,
            "n14s": n14s,
            "sds_s": sds_s,
        }
        rehyd = 0

        def _r(t: str) -> str:
            nonlocal rehyd
            out, h = _rehydrate_text_with_count(
                t, rehydrate_pii=req.rehydrate_pii, vault_map=vault
            )
            rehyd += h
            return out

        fmap: dict[str, dict[str, Any]] = {
            "PDPD-72H-COMMISSIONER-NOTICE": {
                "organization": _r(org),
                "dpo_contact": _r(dpo),
                "deadline_myt": p72m,
                "submission_channel": "JPDP Personal Data Breach Notification Portal",
            },
            "PDPD-7D-DATA-SUBJECT-NOTICE": {
                "deadline_myt": p7m,
                "dpo_contact": _r(dpo),
                "act_388_s54_applied": True,
            },
            "PDPD-2Y-BREACH-REGISTER": {
                "retention_years": 2,
                "retention_until": ret_d,
                "incident_ref": req.document_id,
                "summary": _r(safe_sum),
            },
            "BNM-RMIT-1H-CRITICAL-NOTICE": {
                "window_hours": 1,
                "deadline_myt": b1m,
                "regulator_code": "BNM_RMIT",
            },
            "NACSA-6H-INITIAL-ALERT": {
                "window_hours": 6,
                "deadline_myt": n6m,
                "regulator_code": "NACSA_ACT_854",
            },
            "NACSA-14D-FULL-REPORT": {
                "window_days": 14,
                "deadline_myt": n14m,
                "act_388_s54_applied": True,
            },
            "ACT378-SDSAS-30D-SHEET": {
                "execution_date": exec_i,
                "sdsas_due_date": sds_i,
                "employment_exemption_threshold_myr": 3000.0,
                "s52_admissibility_guard": True,
            },
            "ACT53-MYINVOIS-CHECKLIST": {
                "transaction_value_myr": req.transaction_value_myr,
                "individual_einvoice_required": gt10,
                "uin_window_hours": 72,
                "uin_deadline_myt": myi_m,
            },
        }
        grps: dict[str, list[_d.RegulatoryArtifactSection]] = {
            "pdpd": [],
            "nacsa": [],
            "close": [],
        }
        for grp, aid, reg, basis, dk, sk, reh, ten, tbm, ben, bbm in _PACK_ROWS:
            en, bm = ben.format(**ctx), bbm.format(**ctx)
            grps[grp].append(
                _d.RegulatoryArtifactSection(
                    artifact_id=aid,
                    regulator=reg,
                    statutory_basis=basis,
                    deadline_myt=dls[dk][0],
                    deadline_utc=dls[dk][1],
                    act_388_s54_metadata=s54s.get(sk) if sk else None,
                    title_en=ten,
                    title_bm=tbm,
                    body_en=_r(en) if reh == "1" else en,
                    body_bm=_r(bm) if reh == "1" else bm,
                    structured_fields=fmap[aid],
                )
            )
        pid = f"REGPACK-{_rl.sha256_hex(f'{req.document_id}|{disc_u.isoformat()}|{tenant_id}')[:10].upper()}"
        in_sha = _rl.sha256_hex(
            _rl.canonical_json(
                {
                    "pack_id": pid,
                    "document_id": req.document_id,
                    "pdpd_count": 3,
                    "nacsa_bnm_count": 3,
                    "closing_count": 2,
                }
            )
        )
        pm = pb.attestation_manifest
        man, tel, att = _rl.record_zero_token_attestation(
            ledger=att_l,
            store=gs,
            document_id=req.document_id,
            input_doc_sha256=in_sha,
            graph_state_hash=pm.graph_state_hash if pm else in_sha,
            as_of_date=eff_d,
            regimes=pb.triggered_regimes,
            territorial_scope=req.territorial_scope.value,
            latency_ms=el[0],
            citation_span_ids=pm.citation_span_ids if pm else [],
            tenant_id=tenant_id,
            trace_prefix="regp",
            active_statute_count=len(pb.milestones),
            extra_attributes={
                "regulatory_pack.format": req.format,
                "regulatory_pack.pdpd_count": 3,
                "regulatory_pack.nacsa_bnm_count": 3,
            },
        )
        resp = _d.RegulatoryPackResponse(
            pack_id=pid,
            document_id=req.document_id,
            as_of_date=eff_d,
            discovery_timestamp_utc=disc_u.isoformat(),
            discovery_timestamp_myt=disc_m.isoformat(),
            party_role=req.party_role,
            triggered_regimes=pb.triggered_regimes,
            pdpd_pack=grps["pdpd"],
            nacsa_bnm_pack=grps["nacsa"],
            closing_tax_stamp_sheet=grps["close"],
            playbook_snapshot=pb,
            pii_rehydrated_count=rehyd,
            audit_session_id=sess,
            output_sha256=in_sha,
            attestation_manifest=man,
            attestation_record=att,
            telemetry=tel,
            disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
        )
        art: bytes | None = None
        if req.format in {"docx", "lexpack"}:
            dx = _build_pack_docx_bytes(resp)
            art = (
                dx
                if req.format == "docx"
                else build_lexpack_bundle(
                    man.manifest_id,
                    ledger=att_l,
                    store=gs,
                    docx_bytes=dx,
                    tenant_id=tenant_id,
                )
            )
            resp.output_sha256 = _rl.sha256_hex(art)
        return resp, art
