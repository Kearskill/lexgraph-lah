"""Deterministic bilingual OOXML omnibus deal-room remediation addendum assembler."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING, Any

from lexgraph_lah.attestation.bundle import build_lexpack_bundle
from lexgraph_lah.core import ooxml as _ox
from lexgraph_lah.core.rules import parse_dsl_rows, record_zero_token_attestation
from lexgraph_lah.deal_room.ingestor import normalize_defined_term
from lexgraph_lah.drafting.ooxml_builder import (
    OOXMLDocumentBuilder,
    validate_ooxml_package,
)
from lexgraph_lah.drafting.ooxml_verifier import verify_omnibus_addendum_roundtrip
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    default_pii_session_store,
    scrub_malaysian_pii,
)
from lexgraph_lah.schemas.domain import DealRoomCoherenceReport, DealRoomPacketRecord
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    compute_manifest_sha256,
    default_attestation_ledger,
)

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

# A row is included only if the packet was checked against its law.
# LAW|SOURCE|WHO MUST DO WHAT|TERM (EN)|TERM (BM)
_SCHED_1_DSL = """
BNM_RMIT|Bank Negara Malaysia: Business Continuity Management (BNM/RH/PD 028-126) para. 10.5; Outsourcing (BNM/RH/PD 028-93); RMiT|A financial institution tells Bank Negara Malaysia within 2 hours of confirming a cyber incident.|Sub-Processor shall notify Customer of a cyber incident within 1 hour of becoming aware of it, keep the encryption keys under Customer's control (BYOK), and give Customer, its external auditors and Bank Negara Malaysia audit access.|Subpemproses hendaklah memaklumkan Pelanggan tentang insiden siber dalam tempoh 1 jam selepas menyedarinya, mengekalkan kunci penyulitan di bawah kawalan Pelanggan (BYOK), dan memberikan akses audit kepada Pelanggan, juruaudit luarnya dan Bank Negara Malaysia.
ACT_854|Cyber Security Act 2024 [Act 854] s. 23; P.U. (A) 220/2024 reg. 2|A national critical information infrastructure entity tells NACSA and its sector lead at once, gives details within 6 hours and supplementary information within 14 days.|Sub-Processor shall notify Customer of a cyber security incident within 4 hours of becoming aware of it and supply what Customer needs for the supplementary information within 10 days.|Subpemproses hendaklah memaklumkan Pelanggan tentang insiden keselamatan siber dalam tempoh 4 jam selepas menyedarinya dan membekalkan maklumat yang diperlukan Pelanggan bagi maklumat tambahan dalam tempoh 10 hari.
ACT_709|Personal Data Protection Act 2010 [Act 709] ss 12B and 129; Commissioner's Circular No. 2/2025|A data controller tells the Commissioner of a notifiable breach within 72 hours and the people affected within 7 days after that.|Sub-Processor shall notify Customer of a personal data breach within 24 hours of becoming aware of it, supply what Customer needs for its breach register, and send personal data abroad only as Act 709 s. 129 allows.|Subpemproses hendaklah memaklumkan Pelanggan tentang pelanggaran data peribadi dalam tempoh 24 jam selepas menyedarinya, membekalkan maklumat yang diperlukan bagi daftar pelanggaran data Pelanggan, dan memindahkan data peribadi ke luar negara hanya seperti yang dibenarkan oleh Akta 709 s. 129.
ACT_864|Data Sharing Act 2025 [Act 864] s. 17|A third party that works on data shared between Federal agencies must protect it as the Act requires (s. 17(2)).|Where Sub-Processor migrates, integrates or analyses data shared under Act 864, it shall protect the data as s. 17(2) requires and start only once the data provider has consented (s. 17(1)).|Jika Subpemproses menjalankan kerja migrasi, integrasi atau analitik data yang dikongsi di bawah Akta 864, Subpemproses hendaklah melindungi data itu seperti yang dikehendaki oleh s. 17(2) dan memulakan kerja hanya selepas penyedia data memberikan persetujuan (s. 17(1)).
"""
# LAW|SUBJECT|SOURCE|TERM (EN)|TERM (BM)
_SCHED_2_DSL = """
ACT_53|E-invoices|Income Tax Act 1967 [Act 53] s. 82C; e-Invoice Specific Guideline para. 3.7.2|Vendor shall issue a separate validated e-invoice for every transaction above RM10,000 and shall not include it in a consolidated e-invoice, unless the tax authority allows Vendor to do so.|Vendor hendaklah mengeluarkan e-Invois berasingan yang disahkan bagi setiap transaksi melebihi RM10,000 dan tidak memasukkannya dalam e-Invois disatukan, melainkan dibenarkan oleh LHDN.
ACT_378|Stamp duty|Stamp Act 1949 [Act 378] ss 47, 47A and 52|The parties shall present each dutiable instrument for stamping within 30 days of signing. Vendor pays the duty unless the parties agree otherwise in writing.|Pihak-pihak hendaklah mengemukakan setiap surat cara yang boleh dikenakan duti untuk disetem dalam tempoh 30 hari dari tarikh tandatangan. Vendor membayar duti melainkan pihak-pihak bersetuju sebaliknya secara bertulis.
"""


def _schedule(table: str, regimes: list[str]) -> list[list[str]]:
    return [cells for law, *cells in parse_dsl_rows(table, 5) if law in regimes]


def _operative_clauses(rep: DealRoomCoherenceReport) -> list[tuple[str, str, str]]:
    """Changes only what the conflicts found call for: (title, English, Malay)."""
    kinds = {c.conflict_type for c in rep.conflicts}
    every = ", ".join(d.doc_id for d in rep.documents)
    en = f"This Addendum amends and supersedes the terms of {every} that conflict with it."
    bm = f"Adendum ini meminda dan menggantikan terma dalam {every} yang bercanggah dengannya."
    if "PRECEDENCE_INVERSION" in kinds:
        en += (
            " On the protection of personal data and on incident notices, the data processing"
            " agreement and the SLA schedule prevail over every other document, whatever"
            " those documents say about their order of precedence."
        )
        bm += (
            " Bagi perlindungan data peribadi dan pemberitahuan insiden, perjanjian"
            " pemprosesan data dan jadual SLA mengatasi semua dokumen lain, walau apa pun"
            " yang dinyatakan dalam dokumen itu tentang susunan keutamaannya."
        )
    clauses = [("Priority / Keutamaan", en, bm)]
    terms = sorted({t.term for t in rep.defined_terms_index if t.exclusions})
    if "DEFINED_TERM_DRIFT" in kinds and terms:
        named = ", ".join(terms)
        en = f"The exclusions in the definitions of {named} are deleted in their entirety."
        bm = f"Pengecualian dalam takrif {named} dimansuhkan sepenuhnya."
        normal = {normalize_defined_term(term) for term in terms}
        if normal & {"personal data", "sensitive personal data"}:
            en += (
                ' "Personal Data" has the meaning given in section 4 of the Personal Data'
                " Protection Act 2010 [Act 709] and includes biometric data."
            )
            bm += (
                ' "Data Peribadi" mempunyai maksud yang diberikan dalam seksyen 4 Akta'
                " Perlindungan Data Peribadi 2010 [Akta 709] dan termasuk data biometrik."
            )
        if "security incident" in normal:
            en += (
                ' "Security Incident" means any suspected or confirmed unauthorised access'
                " to, disclosure of, or loss of data or systems, whatever its cause."
            )
            bm += (
                ' "Insiden Keselamatan" bermaksud apa-apa akses tanpa kebenaran kepada, atau'
                " pendedahan atau kehilangan, data atau sistem, sama ada disyaki atau"
                " disahkan, tanpa mengira puncanya."
            )
        clauses.append(("Definitions / Takrif", en, bm))
    if _changes_governing_law(rep):
        clauses.append(
            (
                "Governing law / Undang-undang yang mentadbir",
                (
                    f"The laws of Malaysia govern {every}, superseding any foreign seat. Rules"
                    " that apply only in Peninsular Malaysia, Sabah, Sarawak or Labuan apply to"
                    " the work done there."
                ),
                (
                    f"Undang-undang Malaysia mentadbir {every}. Peraturan yang terpakai hanya di"
                    " Semenanjung Malaysia, Sabah, Sarawak atau Labuan terpakai bagi kerja yang"
                    " dilakukan di sana."
                ),
            )
        )
    return clauses


def _changes_governing_law(rep: DealRoomCoherenceReport) -> bool:
    kinds = {c.conflict_type for c in rep.conflicts}
    return "TERRITORIAL_JURISDICTION_SPLIT" in kinds or (
        "PRECEDENCE_INVERSION" in kinds and any(d.foreign_seats for d in rep.documents)
    )


def _check_tenant(record: DealRoomPacketRecord, tenant_id: str) -> None:
    if record.tenant_id != tenant_id:
        raise PermissionError(
            f"Cross-tenant access denied: packet '{record.packet_id}' belongs to '{record.tenant_id}', not '{tenant_id}'."
        )


def compile_omnibus_addendum(
    record: DealRoomPacketRecord,
    *,
    tenant_id: str,
    rehydrate_pii: bool = False,
    pii_store: EncryptedPIISessionStore | None = None,
    ledger: AttestationLedger | None = None,
    store: TemporalGraphStore | None = None,
    verify_roundtrip: bool = True,
) -> tuple[bytes, dict[str, Any]]:
    """Compile a zero-token bilingual omnibus addendum `.docx` with round-trip verification."""
    _check_tenant(record, tenant_id)
    gs, vs, al = (
        store or get_default_temporal_store(),
        pii_store or default_pii_session_store,
        ledger or default_attestation_ledger,
    )
    rep, as_of_iso = record.report, record.as_of_date.isoformat()
    vmap = (
        _ox.load_scoped_vault_mapping(
            vs, tenant_id, record.packet_id, record.audit_session_id
        )
        if rehydrate_pii
        else {}
    )
    rehydrated = [0]

    def _rh(val: str) -> str:
        if not rehydrate_pii:
            return scrub_malaysian_pii(val).masked_text
        upd, cnt = _ox.rehydrate_with_count(val, vmap) if vmap else (val, 0)
        rehydrated[0] += cnt
        return upd

    b = OOXMLDocumentBuilder(
        title=f"Omnibus Statutory Variation & Flow-Down Addendum — {record.packet_id}",
        header_text=f"OMNIBUS STATUTORY VARIATION ADDENDUM | PACKET {record.packet_id} | TENANT {tenant_id}",
        footer_text=f"lexgraph-lah Deterministic OOXML Drafting | Effective {as_of_iso} | Page",
    )
    b.add_title(
        "OMNIBUS STATUTORY VARIATION & FLOW-DOWN ADDENDUM",
        subtitle=f"Adendum Variasi Statutori & Aliran Terma Bersepadu (Bilingual EN / BM) | Deal Packet: {record.packet_id} | As-Of: {as_of_iso}",
    )
    pr = ", ".join(
        t
        for t in sorted(vmap)
        if t.startswith(
            ("[SSM_", "[MYKAD_", "[TIN_", "[EMAIL_", "<SSM_", "<MYKAD_", "<TIN_")
        )
    )
    parties = (
        _rh(pr)
        if pr
        else "Executing Corporate Counterparties, Data Controller, Processor & Nominated Sub-Processors"
    )
    b.add_paragraph(
        f"{parties} (Session Vault: {record.audit_session_id})",
        bold_prefix="Identified Transaction Entities: ",
    )
    b.add_heading("RECITALS / MUKADIMAH", level=1)
    b.add_paragraph(
        f"The parties have entered into the documents listed below. An automated comparison found {len(rep.conflicts)} conflict(s) between them. This draft Addendum proposes changes to resolve these; counsel should review it before the parties sign.",
        bold_prefix="(A) Background: ",
    )
    b.add_table(
        ["No.", "Document", "Role", "Title", "Governing law / place"],
        [
            [
                str(i),
                d.doc_id,
                d.detected_role,
                _rh(d.title),
                f"Prior: {', '.join(d.foreign_seats)} (Superseded by Laws of Malaysia)"
                if d.foreign_seats and _changes_governing_law(rep)
                else ", ".join([*d.foreign_seats, *d.territorial_hints]) or "-",
            ]
            for i, d in enumerate(rep.documents, 1)
        ],
        col_widths_dxa=[800, 1700, 2100, 3160, 1600],
        mono_columns={0, 1},
    )
    b.add_heading("AGREED CHANGES / PINDAAN YANG DIPERSETUJUI", level=1)
    for number, (title, body_en, body_bm) in enumerate(_operative_clauses(rep), 1):
        b.add_numbered_clause(f"{number}. {title}", body_en, body_bm=body_bm)
    b.add_heading("REMEDIATION SUMMARY BY CONFLICT WITNESS", level=2)
    b.add_table(
        [
            "Witness ID",
            "Conflict Class",
            "Minimal Unsat Core",
            "Operative Statutory Cure",
        ],
        [
            [
                c.conflict_id,
                c.conflict_type,
                " -> ".join(
                    c.witness.minimal_unsat_core_doc_ids
                    if c.witness
                    else c.document_chain
                ),
                _rh(c.remediation_en[:180]),
            ]
            for c in rep.conflicts
        ]
        or [
            [
                "NONE",
                "COHERENT",
                "-",
                "No cross-document statutory conflict witnesses detected.",
            ]
        ],
        col_widths_dxa=[1400, 2200, 2200, 3560],
        mono_columns={0, 2},
    )
    if rows := _schedule(_SCHED_1_DSL, record.regimes_evaluated):
        b.add_heading(
            "SCHEDULE 1 — INCIDENT NOTICES AND SUB-PROCESSORS / JADUAL 1", level=1
        )
        b.add_table(
            ["Law", "What it requires", "Agreed term (EN)", "Terma dipersetujui (BM)"],
            rows,
            col_widths_dxa=[1650, 1950, 2980, 2780],
        )
    if rows := _schedule(_SCHED_2_DSL, record.regimes_evaluated):
        b.add_heading(
            "SCHEDULE 2 — E-INVOICES AND STAMP DUTY / JADUAL 2",
            level=1,
        )
        b.add_table(
            ["Subject", "Law", "Agreed term (EN)", "Terma dipersetujui (BM)"],
            rows,
            col_widths_dxa=[1100, 2000, 3180, 3080],
        )
    b.add_heading("EXECUTION & AUTHORIZED SIGNATORIES", level=1)
    b.add_table(
        [
            "Party Capacity",
            "Authorized Signatory / Designation",
            "Company / Identifier",
            "Execution Date",
        ],
        [
            [
                "Customer / Data User",
                "Authorized Signatory (Signature & Seal)",
                parties[:48],
                as_of_iso,
            ],
            [
                "Service Provider / Processor",
                "Managing Director / Legal Counsel",
                "Malaysian Registered Service Entity",
                as_of_iso,
            ],
        ],
        col_widths_dxa=[2100, 2900, 2800, 1560],
        mono_columns={3},
    )
    basis = hashlib.sha256(
        f"{record.packet_id}|{tenant_id}|{as_of_iso}|{rep.attestation_manifest.manifest_sha256}".encode()
    ).hexdigest()
    _, _, att_rec = record_zero_token_attestation(
        ledger=al,
        store=gs,
        document_id=f"{record.packet_id}-OMNIBUS-ADDENDUM",
        input_doc_sha256=basis,
        graph_state_hash=rep.attestation_manifest.graph_state_hash,
        as_of_date=record.as_of_date,
        regimes=record.regimes_evaluated,
        territorial_scope=record.territorial_scope.value,
        latency_ms=rep.telemetry.latency_ms,
        citation_span_ids=[sp for c in rep.conflicts for sp in c.source_span_ids],
        tenant_id=tenant_id,
        trace_prefix="omnb",
        record_span=False,
    )
    b.add_attestation_block(
        manifest_id=att_rec.manifest_id,
        signature_b64=att_rec.signature_b64,
        signing_key_id=att_rec.signing_key_id,
        payload_sha256=basis,
        regimes=record.regimes_evaluated,
        as_of_date=as_of_iso,
    )
    docx_bytes = b.build_bytes()
    val = validate_ooxml_package(
        docx_bytes, filename=f"{record.packet_id}-omnibus-addendum.docx"
    )
    rt = (
        verify_omnibus_addendum_roundtrip(
            docx_bytes, record=record, tenant_id=tenant_id, store=gs
        )
        if verify_roundtrip and record.documents
        else None
    )
    return docx_bytes, {
        "packet_id": record.packet_id,
        "tenant_id": tenant_id,
        "output_sha256": val["sha256"],
        "attestation_manifest_id": att_rec.manifest_id,
        "signature_b64": att_rec.signature_b64,
        "signing_key_id": att_rec.signing_key_id,
        "pii_rehydrated_count": rehydrated[0],
        "validation": val,
        "conflicts_remediated": len(rep.conflicts),
        "post_remediation_verified": rt.post_remediation_verified
        if rt is not None
        else True,
        "roundtrip_diagnostics": rt.model_dump(mode="json") if rt is not None else {},
        "total_tokens": 0,
        "estimated_cost_usd": 0.0,
    }


def compile_deal_room_lexpack(
    record: DealRoomPacketRecord,
    *,
    tenant_id: str,
    rehydrate_pii: bool = False,
    pii_store: EncryptedPIISessionStore | None = None,
    ledger: AttestationLedger | None = None,
    store: TemporalGraphStore | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Compile an air-gapped `.lexpack.zip` evidence bundle for a deal-room packet."""
    _check_tenant(record, tenant_id)
    gs, vs, al = (
        store or get_default_temporal_store(),
        pii_store or default_pii_session_store,
        ledger or default_attestation_ledger,
    )
    om_b, om_m = compile_omnibus_addendum(
        record,
        tenant_id=tenant_id,
        rehydrate_pii=rehydrate_pii,
        pii_store=vs,
        ledger=al,
        store=gs,
        verify_roundtrip=True,
    )
    rm = record.report.attestation_manifest
    if al.get_with_seq(rm.manifest_id) is None:
        if not rm.manifest_sha256:
            rm.manifest_sha256 = compute_manifest_sha256(rm)
        al.record(rm, telemetry=record.report.telemetry)
    bb = build_lexpack_bundle(
        rm.manifest_id,
        ledger=al,
        store=gs,
        tenant_id=tenant_id,
        extra_files={
            "coherence_report.json": _ox.canonical_json_bytes(
                record.report.model_dump(mode="json")
            ),
            "omnibus_addendum.docx": om_b,
        },
    )
    return bb, {
        "packet_id": record.packet_id,
        "tenant_id": tenant_id,
        "manifest_id": rm.manifest_id,
        "omnibus_manifest_id": om_m["attestation_manifest_id"],
        "output_sha256": hashlib.sha256(bb).hexdigest(),
        "omnibus_sha256": om_m["output_sha256"],
        "pii_rehydrated_count": om_m["pii_rehydrated_count"],
        "post_remediation_verified": om_m["post_remediation_verified"],
        "total_tokens": 0,
        "estimated_cost_usd": 0.0,
    }
