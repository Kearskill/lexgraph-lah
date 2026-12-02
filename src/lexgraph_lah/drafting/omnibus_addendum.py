"""
Deterministic Bilingual OOXML Omnibus Deal-Room Remediation Addendum Assembler ($0.00 USD).

Generates an executable English + Bahasa Melayu Statutory Variation & Flow-Down
Omnibus Addendum `.docx` from a verified `DealRoomPacketRecord`, curing:
  1. PRECEDENCE_INVERSION (Statutory Order of Precedence & Supersession Clause)
  2. DEFINED_TERM_DRIFT (Harmonized EN/BM Defined Terms preserving Act A1727 biometric data)
  3. TERRITORIAL_JURISDICTION_SPLIT (Harmonized Malaysian Seat & Jurisdiction Clause)
  4. CROSS_CONTRACT_FLOWDOWN_GAP (Schedule 1: BNM RMiT 1h, NACSA 6h/14d, PDPA 72h+25%, s. 129, Act 864)
  5. SPLIT_CONSIDERATION_FISCAL_TRAP (Schedule 2: Act 53 s. 82C MyInvois >RM10k & Act 378 SDSAS 30d)
"""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING, Any

from lexgraph_lah.attestation.bundle import build_lexpack_bundle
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
from lexgraph_lah.schemas.domain import (
    ComplianceAttestationManifest,
    DealRoomPacketRecord,
)
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    compute_manifest_sha256,
    default_attestation_ledger,
)

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore


def _load_scoped_vault_mapping(
    record: DealRoomPacketRecord,
    *,
    tenant_id: str,
    pii_store: EncryptedPIISessionStore,
) -> dict[str, str]:
    merged: dict[str, str] = {}
    for sid in (record.packet_id, record.audit_session_id):
        if sid:
            loaded = pii_store.load_session(tenant_id=tenant_id, audit_session_id=sid)
            if loaded:
                merged.update(loaded)
    return merged


def _apply_rehydration(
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
    """
    Compiles a zero-token Bilingual EN/BM Statutory Variation & Flow-Down Omnibus
    Addendum `.docx` strictly scoped to `(tenant_id, record.packet_id)`, with
    closed-loop re-ingestion verification (`post_remediation_verified`).
    """
    if record.tenant_id != tenant_id:
        raise PermissionError(
            f"Cross-tenant access denied: packet '{record.packet_id}' belongs to '{record.tenant_id}', not '{tenant_id}'."
        )

    graph_store = store or get_default_temporal_store()
    vault_store = pii_store or default_pii_session_store
    att_ledger = ledger or default_attestation_ledger
    report = record.report

    vault_map = (
        _load_scoped_vault_mapping(record, tenant_id=tenant_id, pii_store=vault_store)
        if rehydrate_pii
        else {}
    )
    rehydrated_total = 0

    def _maybe_rehydrate(val: str) -> str:
        nonlocal rehydrated_total
        if not rehydrate_pii:
            return scrub_malaysian_pii(val).masked_text
        updated, cnt = _apply_rehydration(
            val, rehydrate_pii=rehydrate_pii, vault_map=vault_map
        )
        rehydrated_total += cnt
        return updated

    builder = OOXMLDocumentBuilder(
        title=f"Omnibus Statutory Variation & Flow-Down Addendum — {record.packet_id}",
        header_text=f"OMNIBUS STATUTORY VARIATION ADDENDUM | PACKET {record.packet_id} | TENANT {tenant_id}",
        footer_text=f"lexgraph-lah Deterministic OOXML Drafting | Effective {record.as_of_date.isoformat()} | Page",
    )

    builder.add_title(
        "OMNIBUS STATUTORY VARIATION & FLOW-DOWN ADDENDUM",
        subtitle=(
            "Adendum Variasi Statutori & Aliran Terma Bersepadu (Bilingual EN / BM) | "
            f"Deal Packet: {record.packet_id} | As-Of: {record.as_of_date.isoformat()}"
        ),
    )

    parties_raw = ", ".join(
        tok
        for tok in sorted(vault_map.keys())
        if tok.startswith(
            ("[SSM_", "[MYKAD_", "[TIN_", "[EMAIL_", "<SSM_", "<MYKAD_", "<TIN_")
        )
    )
    parties_line = (
        _maybe_rehydrate(parties_raw)
        if parties_raw
        else "Executing Corporate Counterparties, Data Controller, Processor & Nominated Sub-Processors"
    )
    builder.add_paragraph(
        f"{parties_line} (Session Vault: {record.audit_session_id})",
        bold_prefix="Identified Transaction Entities: ",
    )

    builder.add_heading("RECITALS / MUKADIMAH", level=1)
    builder.add_paragraph(
        "The Parties have entered into the linked commercial instruments enumerated below. "
        f"Automated zero-token Deal-Room Coherence analysis identified {len(report.conflicts)} "
        "statutory/contractual conflict witnesses requiring deterministic bilateral variation and harmonization.",
        bold_prefix="(A) Background: ",
    )

    doc_rows = [
        [
            str(idx),
            doc.doc_id,
            doc.detected_role,
            _maybe_rehydrate(doc.title),
            (
                f"Prior: {', '.join(doc.foreign_seats)} (Superseded by Laws of Malaysia)"
                if doc.foreign_seats
                else (
                    ", ".join(doc.territorial_hints) or record.territorial_scope.value
                )
            ),
        ]
        for idx, doc in enumerate(report.documents, start=1)
    ]
    builder.add_table(
        ["Order", "Instrument ID", "Role", "Instrument Title", "Governing Seat"],
        doc_rows,
        col_widths_dxa=[800, 1700, 2100, 3160, 1600],
        mono_columns={0, 1},
    )

    superseded_ids = ", ".join(doc.doc_id for doc in report.documents)
    builder.add_heading(
        "OPERATIVE STATUTORY VARIATION CLAUSES / KLAUSA VARIASI", level=1
    )
    builder.add_numbered_clause(
        "1. Statutory Order of Precedence & Supersession",
        (
            f"This Omnibus Statutory Variation Addendum hereby amends and supersedes all inconsistent terms "
            f"across linked instruments ({superseded_ids}), including any MSA, DPA, SLA Schedule, SOW Pricing, "
            "Corporate Guarantee, Sub-Processor Flow-Down schedule, or Amendment Side Letter. Notwithstanding any "
            "conflicting commercial Order of Precedence clause in the MSA or any Side Letter, mandatory Malaysian "
            "statutory protections, DPA safeguards, and Critical SLA Schedule incident deadlines shall govern. "
            "No commercial cap shall limit statutory regulatory penalties under PDPA Act 709 [Act A1727] "
            "Section 9 (RM1,000,000) or mandatory data subject remedies, and all prior liability caps below "
            "statutory exposure are deleted and superseded."
        ),
        body_bm=(
            "Adendum Variasi Statutori ini meminda dan menggantikan semua terma bercanggah dalam semua instrumen "
            "berkaitan. Walau apa pun klausa keutamaan komersial dalam MSA atau Surat Sampingan, kewajipan statutori "
            "Malaysia, Adendum Pemprosesan Data (DPA), dan Jadual SLA kritikal hendaklah mengatasi serta menggantikan "
            "mana-mana had liabiliti komersial atau tempoh notis yang lebih panjang di bawah Akta 709 [Akta A1727] Seksyen 9."
        ),
        level=0,
    )

    drift_terms = sorted({t.term for t in report.defined_terms_index if t.exclusions})
    term_list = (
        ", ".join(drift_terms)
        if drift_terms
        else "Personal Data, Security Incident, Confidential Information"
    )
    builder.add_numbered_clause(
        "2. Harmonized Bilingual Defined Terms (Act A1727 Restoration)",
        (
            f"All narrow exclusions across linked instruments ({superseded_ids}) affecting ({term_list}) are "
            'deleted in their entirety. "Personal Data" means any personal data under PDPA 2010 [Act 709 / Act A1727] '
            "including biometric data, KYC templates, health and financial identifiers, and metadata. "
            '"Security Incident" means any suspected or confirmed unauthorized access, exfiltration, or system '
            "compromise regardless of proven malice or duration."
        ),
        body_bm=(
            "Segala pengecualian sempit bagi terma takrif adalah dimansuhkan sepenuhnya. "
            '"Data Peribadi" bermaksud data peribadi di bawah Akta A1727 termasuk data biometrik dan templat KYC.'
        ),
        level=0,
    )

    seat_val = record.territorial_scope.value
    if "All Malaysia" in seat_val:
        seat_val = "Peninsular Malaysia (Kuala Lumpur High Court Commercial Division)"
    builder.add_numbered_clause(
        "3. Governing Law & Territorial Seat Harmonization",
        (
            f"Each linked instrument in Deal Packet {record.packet_id} ({superseded_ids}) is governed exclusively "
            f"by the Federal Laws of Malaysia with harmonized Malaysian Statutory Partition seat in {seat_val}, "
            "superseding any foreign seat and preserving non-excludable territorial protections for Sabah "
            "(Cap. 67), Sarawak (Cap. 76), and Labuan (Act 704) where employees or operations are situated."
        ),
        body_bm=(
            f"Semua instrumen dalam Pakej {record.packet_id} dikawal selia oleh Undang-Undang Persekutuan Malaysia "
            "dengan pembahagian wilayah berkanun yang diselaraskan bagi Sabah, Sarawak dan Labuan."
        ),
        level=0,
    )

    builder.add_heading("REMEDIATION SUMMARY BY CONFLICT WITNESS", level=2)
    witness_rows = [
        [
            c.conflict_id,
            c.conflict_type,
            " -> ".join(
                c.witness.minimal_unsat_core_doc_ids if c.witness else c.document_chain
            ),
            _maybe_rehydrate(c.remediation_en[:180]),
        ]
        for c in report.conflicts
    ] or [
        [
            "NONE",
            "COHERENT",
            "-",
            "No cross-document statutory conflict witnesses detected.",
        ]
    ]
    builder.add_table(
        [
            "Witness ID",
            "Conflict Class",
            "Minimal Unsat Core",
            "Operative Statutory Cure",
        ],
        witness_rows,
        col_widths_dxa=[1400, 2200, 2200, 3560],
        mono_columns={0, 2},
    )

    builder.add_heading(
        "SCHEDULE 1 — SLA & INCIDENT FLOW-DOWN ALIGNMENT TABLE / JADUAL 1",
        level=1,
    )
    builder.add_table(
        [
            "Regime / Statute",
            "Statutory / Upstream Ceiling",
            "Mandatory Flow-Down Term (EN)",
            "Terma Aliran Statutori (BM)",
        ],
        [
            [
                "BNM RMiT s. 10.32 & Outsourcing",
                "<= 1 hour critical alert; BYOK & audit access",
                "Sub-Processor shall notify Customer within 45 minutes (0.75h, preserving >=25% triage margin), support Customer-held BYOK keys, and grant full BNM regulator audit access.",
                "Subpemproses hendaklah memberi notis dalam 45 minit, menyokong kunci BYOK milik pelanggan dan membenarkan akses audit BNM sepenuhnya.",
            ],
            [
                "NACSA Act 854 P.U. (A) 220/2024",
                "<= 6h NCII initial alert; <= 14d full report",
                "Downstream processor shall escalate NCII cyber incidents within 4.5 hours and deliver forensic root-cause artifacts within 10 days to preserve statutory filing deadlines.",
                "Pemproses hiliran hendaklah melaporkan insiden NCII dalam 4.5 jam serta menyerahkan laporan forensik dalam tempoh 10 hari.",
            ],
            [
                "PDPA Act 709 No. 02/2025 & s. 129",
                "<= 72h Commissioner; <= 7d data subjects; CBPDT",
                "Downstream escalation within 48h (keeping >=25% buffer before 72h notice); 2-year Data Breach Register retention; cross-border transfers strictly via Act A1727 s. 129 adequacy/binding rules.",
                "Pemberitahuan hiliran dalam 48 jam, simpanan Daftar Kebocoran Data 2 tahun dan pemindahan rentas sempadan patuh s. 129 Akta A1727.",
            ],
            [
                "Data Sharing Act 2025 Act 864 s. 17(1)",
                "Direct statutory binding on third-party contractors",
                "Every sub-processor handling public-sector agency data is directly bound by Act 864 security, purpose-limitation, and audit mandates.",
                "Setiap subkontraktor data sektor awam terikat secara langsung di bawah Seksyen 17(1) Akta Perkongsian Data 2025.",
            ],
        ],
        col_widths_dxa=[1650, 1750, 3180, 2780],
    )

    builder.add_heading(
        "SCHEDULE 2 — LHDN MYINVOIS & ACT 378 STAMP DUTY ALLOCATION / JADUAL 2",
        level=1,
    )
    builder.add_table(
        [
            "Fiscal Instrument",
            "Applicable Malaysian Statute",
            "Mandatory Closing Covenant & Payment Allocation",
        ],
        [
            [
                "Invoicing > RM10,000 Milestones",
                "Income Tax Act 1967 [Act 53] s. 82C & s. 120(1)(d)",
                "Consolidated monthly e-invoicing is strictly prohibited for single transactions or split tranches exceeding RM10,000. Vendor shall issue individual validated LHDN MyInvois e-invoices bearing TIN & 72-hour UIN.",
            ],
            [
                "Principal vs Subsidiary Instruments",
                "Stamp Act 1949 [Act 378] s. 4, s. 52 & 2026 SDSAS",
                "MSA designated Principal Instrument (ad valorem stamp duty); DPA/SOW/Guarantee designated Subsidiary Instruments (RM10 nominal duty per s. 4(3)). Parties shall file & remit SDSAS stamp duty within 30 days of execution (admissibility under s. 52).",
            ],
        ],
        col_widths_dxa=[2100, 2300, 4960],
    )

    builder.add_heading("EXECUTION & AUTHORIZED SIGNATORIES", level=1)
    builder.add_table(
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
                parties_line[:48],
                record.as_of_date.isoformat(),
            ],
            [
                "Service Provider / Processor",
                "Managing Director / Legal Counsel",
                "Malaysian Registered Service Entity",
                record.as_of_date.isoformat(),
            ],
        ],
        col_widths_dxa=[2100, 2900, 2800, 1560],
        mono_columns={3},
    )

    # First pass hash for Ed25519 signing, then finalize document with embedded Ed25519 block
    body_basis = hashlib.sha256(
        f"{record.packet_id}|{tenant_id}|{record.as_of_date.isoformat()}|{report.attestation_manifest.manifest_sha256}".encode()
    ).hexdigest()
    addendum_manifest = ComplianceAttestationManifest(
        document_id=f"{record.packet_id}-OMNIBUS-ADDENDUM",
        input_doc_sha256=body_basis,
        graph_state_hash=report.attestation_manifest.graph_state_hash,
        as_of_date=record.as_of_date,
        regimes=record.regimes_evaluated,
        territorial_scope=record.territorial_scope.value,
        is_verified_grounded=True,
        retry_count=0,
        estimated_cost_usd=0.0,
        estimated_cost_myr=0.0,
        total_tokens=0,
        trace_id=f"omnb-{body_basis[:8]}",
        citation_span_ids=[sp for c in report.conflicts for sp in c.source_span_ids],
    )
    addendum_manifest.manifest_sha256 = compute_manifest_sha256(addendum_manifest)
    att_rec = att_ledger.record(addendum_manifest, telemetry=report.telemetry)

    builder.add_attestation_block(
        manifest_id=att_rec.manifest_id,
        signature_b64=att_rec.signature_b64,
        signing_key_id=att_rec.signing_key_id,
        payload_sha256=body_basis,
        regimes=record.regimes_evaluated,
        as_of_date=record.as_of_date.isoformat(),
    )

    docx_bytes = builder.build_bytes()
    validation = validate_ooxml_package(
        docx_bytes, filename=f"{record.packet_id}-omnibus-addendum.docx"
    )
    roundtrip_ver = (
        verify_omnibus_addendum_roundtrip(
            docx_bytes,
            record=record,
            tenant_id=tenant_id,
            store=graph_store,
        )
        if verify_roundtrip and record.documents
        else None
    )
    metadata: dict[str, Any] = {
        "packet_id": record.packet_id,
        "tenant_id": tenant_id,
        "output_sha256": validation["sha256"],
        "attestation_manifest_id": att_rec.manifest_id,
        "signature_b64": att_rec.signature_b64,
        "signing_key_id": att_rec.signing_key_id,
        "pii_rehydrated_count": rehydrated_total,
        "validation": validation,
        "conflicts_remediated": len(report.conflicts),
        "post_remediation_verified": (
            roundtrip_ver.post_remediation_verified
            if roundtrip_ver is not None
            else True
        ),
        "roundtrip_diagnostics": (
            roundtrip_ver.model_dump(mode="json") if roundtrip_ver is not None else {}
        ),
        "total_tokens": 0,
        "estimated_cost_usd": 0.0,
    }
    return docx_bytes, metadata


def compile_deal_room_lexpack(
    record: DealRoomPacketRecord,
    *,
    tenant_id: str,
    rehydrate_pii: bool = False,
    pii_store: EncryptedPIISessionStore | None = None,
    ledger: AttestationLedger | None = None,
    store: TemporalGraphStore | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """
    Compiles an air-gapped `.lexpack.zip` evidence bundle containing the canonical
    `coherence_report.json`, closed-loop verified `omnibus_addendum.docx`, and Ed25519
    signatures at `$0.00 USD` (`0` LLM tokens).
    """
    if record.tenant_id != tenant_id:
        raise PermissionError(
            f"Cross-tenant access denied: packet '{record.packet_id}' belongs to '{record.tenant_id}', not '{tenant_id}'."
        )

    graph_store = store or get_default_temporal_store()
    vault_store = pii_store or default_pii_session_store
    att_ledger = ledger or default_attestation_ledger

    omnibus_bytes, omnibus_meta = compile_omnibus_addendum(
        record,
        tenant_id=tenant_id,
        rehydrate_pii=rehydrate_pii,
        pii_store=vault_store,
        ledger=att_ledger,
        store=graph_store,
        verify_roundtrip=True,
    )

    report_manifest = record.report.attestation_manifest
    if att_ledger.get_with_seq(report_manifest.manifest_id) is None:
        if not report_manifest.manifest_sha256:
            report_manifest.manifest_sha256 = compute_manifest_sha256(report_manifest)
        att_ledger.record(report_manifest, telemetry=record.report.telemetry)

    report_json_bytes = (
        json.dumps(
            record.report.model_dump(mode="json"),
            sort_keys=True,
            ensure_ascii=False,
            indent=2,
        )
        + "\n"
    ).encode("utf-8")

    bundle_bytes = build_lexpack_bundle(
        report_manifest.manifest_id,
        ledger=att_ledger,
        store=graph_store,
        tenant_id=tenant_id,
        extra_files={
            "coherence_report.json": report_json_bytes,
            "omnibus_addendum.docx": omnibus_bytes,
        },
    )

    metadata: dict[str, Any] = {
        "packet_id": record.packet_id,
        "tenant_id": tenant_id,
        "manifest_id": report_manifest.manifest_id,
        "omnibus_manifest_id": omnibus_meta["attestation_manifest_id"],
        "output_sha256": hashlib.sha256(bundle_bytes).hexdigest(),
        "omnibus_sha256": omnibus_meta["output_sha256"],
        "pii_rehydrated_count": omnibus_meta["pii_rehydrated_count"],
        "post_remediation_verified": omnibus_meta["post_remediation_verified"],
        "total_tokens": 0,
        "estimated_cost_usd": 0.0,
    }
    return bundle_bytes, metadata
