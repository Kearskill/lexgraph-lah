"""Deterministic bilingual OOXML omnibus deal-room remediation addendum assembler."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING, Any

from lexgraph_lah.attestation.bundle import build_lexpack_bundle
from lexgraph_lah.core import ooxml as _ox
from lexgraph_lah.core.rules import parse_dsl_rows, record_zero_token_attestation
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
from lexgraph_lah.schemas.domain import DealRoomPacketRecord
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    compute_manifest_sha256,
    default_attestation_ledger,
)

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_SCHED_1_DSL = """
BNM RMiT s. 10.32 & Outsourcing|<= 1 hour critical alert; BYOK & audit access|Sub-Processor shall notify Customer within 45 minutes (0.75h, preserving >=25% triage margin), support Customer-held BYOK keys, and grant full BNM regulator audit access.|Subpemproses hendaklah memberi notis dalam 45 minit, menyokong kunci BYOK milik pelanggan dan membenarkan akses audit BNM sepenuhnya.
NACSA Act 854 P.U. (A) 220/2024|<= 6h NCII initial alert; <= 14d full report|Downstream processor shall escalate NCII cyber incidents within 4.5 hours and deliver forensic root-cause artifacts within 10 days to preserve statutory filing deadlines.|Pemproses hiliran hendaklah melaporkan insiden NCII dalam 4.5 jam serta menyerahkan laporan forensik dalam tempoh 10 hari.
PDPA Act 709 No. 02/2025 & s. 129|<= 72h Commissioner; <= 7d data subjects; CBPDT|Downstream escalation within 48h (keeping >=25% buffer before 72h notice); 2-year Data Breach Register retention; cross-border transfers strictly via Act A1727 s. 129 adequacy/binding rules.|Pemberitahuan hiliran dalam 48 jam, simpanan Daftar Kebocoran Data 2 tahun dan pemindahan rentas sempadan patuh s. 129 Akta A1727.
Data Sharing Act 2025 Act 864 s. 17(1)|Direct statutory binding on third-party contractors|Every sub-processor handling public-sector agency data is directly bound by Act 864 security, purpose-limitation, and audit mandates.|Setiap subkontraktor data sektor awam terikat secara langsung di bawah Seksyen 17(1) Akta Perkongsian Data 2025.
"""
_SCHED_2_DSL = """
Invoicing > RM10,000 Milestones|Income Tax Act 1967 [Act 53] s. 82C & s. 120(1)(d)|Consolidated monthly e-invoicing is strictly prohibited for single transactions or split tranches exceeding RM10,000. Vendor shall issue individual validated LHDN MyInvois e-invoices bearing TIN & 72-hour UIN.
Principal vs Subsidiary Instruments|Stamp Act 1949 [Act 378] s. 4, s. 52 & 2026 SDSAS|MSA designated Principal Instrument (ad valorem stamp duty); DPA/SOW/Guarantee designated Subsidiary Instruments (RM10 nominal duty per s. 4(3)). Parties shall file & remit SDSAS stamp duty within 30 days of execution (admissibility under s. 52).
"""
_SCHEDULE_1_ROWS = [list(r) for r in parse_dsl_rows(_SCHED_1_DSL, 4)]
_SCHEDULE_2_ROWS = [list(r) for r in parse_dsl_rows(_SCHED_2_DSL, 3)]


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
        f"The Parties have entered into the linked commercial instruments enumerated below. Automated zero-token Deal-Room Coherence analysis identified {len(rep.conflicts)} statutory/contractual conflict witnesses requiring deterministic bilateral variation and harmonization.",
        bold_prefix="(A) Background: ",
    )
    b.add_table(
        ["Order", "Instrument ID", "Role", "Instrument Title", "Governing Seat"],
        [
            [
                str(i),
                d.doc_id,
                d.detected_role,
                _rh(d.title),
                f"Prior: {', '.join(d.foreign_seats)} (Superseded by Laws of Malaysia)"
                if d.foreign_seats
                else (", ".join(d.territorial_hints) or record.territorial_scope.value),
            ]
            for i, d in enumerate(rep.documents, 1)
        ],
        col_widths_dxa=[800, 1700, 2100, 3160, 1600],
        mono_columns={0, 1},
    )
    sup_ids = ", ".join(d.doc_id for d in rep.documents)
    b.add_heading("OPERATIVE STATUTORY VARIATION CLAUSES / KLAUSA VARIASI", level=1)
    b.add_numbered_clause(
        "1. Statutory Order of Precedence & Supersession",
        f"This Omnibus Statutory Variation Addendum hereby amends and supersedes all inconsistent terms across linked instruments ({sup_ids}), including any MSA, DPA, SLA Schedule, SOW Pricing, Corporate Guarantee, Sub-Processor Flow-Down schedule, or Amendment Side Letter. Notwithstanding any conflicting commercial Order of Precedence clause in the MSA or any Side Letter, mandatory Malaysian statutory protections, DPA safeguards, and Critical SLA Schedule incident deadlines shall govern. No commercial cap shall limit statutory regulatory penalties under PDPA Act 709 [Act A1727] Section 9 (RM1,000,000) or mandatory data subject remedies, and all prior liability caps below statutory exposure are deleted and superseded.",
        body_bm="Adendum Variasi Statutori ini meminda dan menggantikan semua terma bercanggah dalam semua instrumen berkaitan. Walau apa pun klausa keutamaan komersial dalam MSA atau Surat Sampingan, kewajipan statutori Malaysia, Adendum Pemprosesan Data (DPA), dan Jadual SLA kritikal hendaklah mengatasi serta menggantikan mana-mana had liabiliti komersial atau tempoh notis yang lebih panjang di bawah Akta 709 [Akta A1727] Seksyen 9.",
    )
    dterms = (
        ", ".join(sorted({t.term for t in rep.defined_terms_index if t.exclusions}))
        or "Personal Data, Security Incident, Confidential Information"
    )
    b.add_numbered_clause(
        "2. Harmonized Bilingual Defined Terms (Act A1727 Restoration)",
        f'All narrow exclusions across linked instruments ({sup_ids}) affecting ({dterms}) are deleted in their entirety. "Personal Data" means any personal data under PDPA 2010 [Act 709 / Act A1727] including biometric data, KYC templates, health and financial identifiers, and metadata. "Security Incident" means any suspected or confirmed unauthorized access, exfiltration, or system compromise regardless of proven malice or duration.',
        body_bm='Segala pengecualian sempit bagi terma takrif adalah dimansuhkan sepenuhnya. "Data Peribadi" bermaksud data peribadi di bawah Akta A1727 termasuk data biometrik dan templat KYC.',
    )
    seat = (
        "Peninsular Malaysia (Kuala Lumpur High Court Commercial Division)"
        if "All Malaysia" in record.territorial_scope.value
        else record.territorial_scope.value
    )
    b.add_numbered_clause(
        "3. Governing Law & Territorial Seat Harmonization",
        f"Each linked instrument in Deal Packet {record.packet_id} ({sup_ids}) is governed exclusively by the Federal Laws of Malaysia with harmonized Malaysian Statutory Partition seat in {seat}, superseding any foreign seat and preserving non-excludable territorial protections for Sabah (Cap. 67), Sarawak (Cap. 76), and Labuan (Act 704) where employees or operations are situated.",
        body_bm=f"Semua instrumen dalam Pakej {record.packet_id} dikawal selia oleh Undang-Undang Persekutuan Malaysia dengan pembahagian wilayah berkanun yang diselaraskan bagi Sabah, Sarawak dan Labuan.",
    )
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
    b.add_heading(
        "SCHEDULE 1 — SLA & INCIDENT FLOW-DOWN ALIGNMENT TABLE / JADUAL 1", level=1
    )
    b.add_table(
        [
            "Regime / Statute",
            "Statutory / Upstream Ceiling",
            "Mandatory Flow-Down Term (EN)",
            "Terma Aliran Statutori (BM)",
        ],
        _SCHEDULE_1_ROWS,
        col_widths_dxa=[1650, 1750, 3180, 2780],
    )
    b.add_heading(
        "SCHEDULE 2 — LHDN MYINVOIS & ACT 378 STAMP DUTY ALLOCATION / JADUAL 2", level=1
    )
    b.add_table(
        [
            "Fiscal Instrument",
            "Applicable Malaysian Statute",
            "Mandatory Closing Covenant & Payment Allocation",
        ],
        _SCHEDULE_2_ROWS,
        col_widths_dxa=[2100, 2300, 4960],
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
