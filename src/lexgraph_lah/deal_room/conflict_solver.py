"""Deal-Room Minimal Unsatisfiable Conflict Core Solver & 5-Class Coherence Verifier ($0.00 USD, 0 tokens)."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from datetime import date
from decimal import Decimal
from typing import TYPE_CHECKING, Any

from lexgraph_lah.compliance.sectors import applicable_regimes
from lexgraph_lah.core import rules as _rl
from lexgraph_lah.core.clock import today
from lexgraph_lah.deal_room.ingestor import ingest_deal_room_packet
from lexgraph_lah.deal_room.models import AnalyzedDealDoc
from lexgraph_lah.deal_room.precedence_dag import (
    PRECEDENCE_TRIGGER_RE,
    build_precedence_dag,
    is_statutory_remediation_addendum,
)
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver, normalize_regimes
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.business_facts import bills_by_consolidated_invoice
from lexgraph_lah.ingestion.text_canonicalizer import (
    canonicalize_legal_text,
    is_consolidated_einvoice_prohibited,
)
from lexgraph_lah.middleware.pii_scrubber import EncryptedPIISessionStore
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    default_attestation_ledger,
)
from lexgraph_lah.telemetry.tracer import measure_latency_ms

if TYPE_CHECKING:
    from lexgraph_lah.graph.temporal_store import TemporalGraphStore

_RE_MAP = dict(
    _rl.compile_regex_dsl(r"""
non_billing|\b(?:liability\s+cap|cap\s+on\s+liability|aggregate\s+liability|limit\s+of\s+liability|maximum\s+liability|indemnit\w*|fine(?:s)?|penalt(?:y|ies)|denda|kompaun|had\s+liabiliti|s\.?\s*120|s\.?\s*82c|act\s*53|act\s*378|exemption\s+threshold|creditor\s+protection|p\.u\.\s*\(a\)|section\s+21|service\s+credit)\b
billing|\b(?:fee(?:s)?|pric(?:e|ing)|milestone(?:s)?|tranche(?:s)?|retainer|subscription|licen[cs]e|consideration|invoic(?:e|ing)|billing|payment(?:s)?|charge(?:s)?|remuneration|installment(?:s)?|instalment(?:s)?|yuran|harga|bayaran|invois|ansuran|nilai\s+kontrak|cadence|monthly|annual|quarterly)\b
narrow|\b(?:excludes?|excluding|shall\s+not\s+include|tidak\s+termasuk|kecuali)\b
neg_byok|\b(?:without|no|waives?|excludes?|prohibits?|tiada|tanpa)\s+(?:\w+\s+){0,4}(?:byok|customer-?managed\s+key|cryptographic\s+key|encryption\s+(?:key|escrow))\b
neg_audit|\b(?:without|no|waives?|excludes?|prohibits?|menolak|tiada|tanpa)\s+(?:\w+\s+){0,4}(?:customer\s+audit|regulator\s+audit|bnm\s+audit|audit\s+access|right\s+of\s+audit)\b
""")
)
_BIOMETRIC_EXCL_RE = re.compile(
    r"\b(?:personal\s+data|data\s+peribadi)\b.{0,140}\b(?:excludes?|excluding|shall\s+not\s+include|tidak\s+termasuk)\b.{0,80}\b(?:biometric|biometrik|nric|metadata)\b",
    re.IGNORECASE | re.DOTALL,
)
# A bare "129" or "864" could be part of a price or a phone number.
_SECTION_129_RE = re.compile(
    r"(?:\b(?:s|ss|sec|section|seksyen)\b\.?|§)[\s-]*129\b", re.IGNORECASE
)
_ACT_864_RE = re.compile(r"\b(?:act|akta)[\s_-]*864\b", re.IGNORECASE)
_DEFAULT_REGIMES = ["ACT_709", "ACT_854", "BNM_RMIT", "ACT_864", "ACT_378", "ACT_53"]
_EINVOICE_LIMIT = Decimal(10_000)
# Terms whose meaning the Personal Data Protection Act 2010 fixes -> its provisions.
_DATA_TERMS = {
    "personal data": ["PDPA-2010-SEC-9-V2", "PDPA-2010-SEC-12B-V1"],
    "sensitive personal data": [
        "PDPA-2010-SEC-4-BIOMETRIC-V1",
        "PDPA-2010-SEC-9-V2",
        "PDPA-2010-SEC-12B-V1",
    ],
    "security incident": ["PDPA-2010-SEC-9-V2", "PDPA-2010-SEC-12B-V1"],
}
# Each part of Malaysia has its own labour law.
_LABOUR_LAWS = {
    "Peninsular Malaysia": "EA-1955-SEC-60A-V1",
    "Sabah": "SABAH-CAP67-SEC-104-V2",
    "Sarawak": "SARAWAK-CAP76-SEC-105-V2",
    "Labuan": "EA-1955-SEC-60A-V1",
}
_WORK_RE = re.compile(
    r"\b(?:employ\w*|labour|working hours|overtime|personnel|shifts?|pekerja\w*|buruh|waktu kerja"
    r"|kerja lebih masa|cap\.?\s*(?:67|76)|(?:act|akta)\s*265)\b",
    re.IGNORECASE,
)
_BILLING_ROLES = {"MSA", "SOW_PRICING", "AMENDMENT_SIDE_LETTER", "SLA_SCHEDULE"}

# KEY|EN|BM
_REMED_MAP = {
    r[0]: (r[1], r[2])
    for r in _rl.parse_dsl_rows(
        """
prec|On personal data and incident notices, the data processing agreement and the SLA schedule shall prevail over the MSA and any side letter. A choice of foreign law does not displace the duties that Malaysian statutes impose.|Bagi data peribadi dan pemberitahuan insiden, perjanjian pemprosesan data dan jadual SLA hendaklah mengatasi MSA dan sebarang surat sampingan. Pilihan undang-undang asing tidak mengetepikan kewajipan yang dikenakan oleh statut Malaysia.
flow|Add to {sub}: the sub-processor shall {needs_en}.|Tambah dalam {sub}: subpemproses hendaklah {needs_bm}.
term|Harmonized Statutory Definitions: Align '{term}' across all deal-room instruments with Act 709 / Act A1727 (explicitly including biometric data as Sensitive Personal Data and banning silent incident/confidentiality carve-outs).|Penyelarasan Tafsiran Berkanun: Selaraskan takrifan '{term}' merentasi semua dokumen mengikut Akta 709 / Akta A1727 (termasuk data biometrik serta tanpa pengecualian insiden).
bio|Harmonized Statutory Definitions: Align 'Personal Data' across all deal-room instruments with Act 709 / Act A1727 (explicitly including biometric data as Sensitive Personal Data).|Penyelarasan Tafsiran Berkanun: Selaraskan takrifan 'Data Peribadi' merentasi semua dokumen mengikut Akta 709 / Akta A1727 (termasuk data biometrik).
same|The documents shall give '{term}' one and the same meaning, or state whose definition prevails.|Dokumen-dokumen itu hendaklah memberikan maksud yang sama kepada '{term}', atau menyatakan takrif dokumen mana yang mengatasi.
fisc|Supplier shall issue a separate validated e-invoice for each sale above RM10,000, including a sale paid in instalments, and shall not include it in a consolidated e-invoice.|Pembekal hendaklah mengeluarkan e-Invois berasingan yang disahkan bagi setiap jualan melebihi RM10,000, termasuk jualan yang dibayar secara ansuran, dan tidak memasukkannya dalam e-Invois disatukan.
local|State which law governs the work in each place: Sabah and Sarawak have labour laws of their own; the Employment Act covers Peninsular Malaysia and Labuan.|Nyatakan undang-undang yang terpakai bagi kerja di setiap tempat: Sabah dan Sarawak mempunyai undang-undang buruh sendiri; Akta Kerja meliputi Semenanjung Malaysia dan Labuan.
terr|Territorial & Governing Law Harmonization: Designate Malaysian Federal Law and state which law governs the work in each place: the Employment Act (Act 265) in Peninsular Malaysia and Labuan, Cap. 67 in Sabah and Cap. 76 in Sarawak, without foreign seat ouster.|Penyelarasan Bidang Kuasa Wilayah: Tetapkan Undang-Undang Persekutuan Malaysia dan nyatakan undang-undang yang terpakai bagi kerja di setiap tempat: Akta Kerja (Akta 265) di Semenanjung Malaysia dan Labuan, Bab 67 di Sabah dan Bab 76 di Sarawak, tanpa pengecualian undang-undang asing.
""",
        3,
    )
}
# What a sub-processor's contract lacks -> what to add to it.
_FLOW_NEEDS = {
    r[0]: (r[1], r[2])
    for r in _rl.parse_dsl_rows(
        """
notice|report incidents within {hours:g} hours, so that {law} can be met|melaporkan insiden dalam tempoh {hours:g} jam supaya {law} dapat dipatuhi
abroad|send personal data abroad only as Act 709 s. 129 allows|memindahkan data peribadi ke luar negara hanya seperti yang dibenarkan oleh Akta 709 s. 129
audit|allow audits by the financial institution and Bank Negara Malaysia|membenarkan audit oleh institusi kewangan dan Bank Negara Malaysia
keys|leave the encryption keys under the financial institution's control|mengekalkan kunci penyulitan di bawah kawalan institusi kewangan
shared|protect public-sector data shared under Act 864 as s. 17(2) requires|melindungi data sektor awam yang dikongsi di bawah Akta 864 seperti yang dikehendaki oleh s. 17(2)
""",
        3,
    )
}
# PACKET_ID|DOC_ID|TITLE|ROLE|ROWS(row~row,cell^cell)|TEXT
_PACKETS_DSL = """
MY-CLOUD-DEAL-2026-04|DOC-1-MSA|Master Cloud Services Agreement (Principal MSA)|MSA||Clause 1.2 Order of Precedence: In the event of conflict, the terms of this MSA shall prevail over and take precedence over the DPA, SLA Schedule, and any Statutory Compliance Addendum. Clause 3.1 Definitions: 'Personal Data' excludes biometric facial templates processed for fraud analytics. Clause 9.1 Incident Notice: Provider notifies Client within 14 days of confirmation. Clause 12.4 Liability Cap: Provider's maximum aggregate liability shall not exceed RM 250,000. Clause 18 Governing Law: This MSA is governed by the laws of Delaware excluding Malaysian statutory remedies.
MY-CLOUD-DEAL-2026-04|DOC-2-DPA|Malaysian Data Processing & Regulatory Addendum (DPA)|DPA||Section 2 Scope & Definitions: 'Personal Data' under PDPA 2010 [Act 709 / Act A1727] includes sensitive biometric data processed for BNM financial institution operations and public-sector data shared under Act 864 s. 17(1). Section 5 Breach SLA & Audits: Provider (DPO Ali Bin Abu, NRIC 900101-14-5678, dpo@cloud-my.example) shall maintain Client BYOK cryptographic key ownership, BNM regulator audit rights, Act 709 s. 129 (CBPDT Guideline) cross-border adequacy safeguards, and report NCII / RMiT incidents strictly within 30 minutes. Territorial Coverage: Peninsular Malaysia.
MY-CLOUD-DEAL-2026-04|DOC-3-SUBPROC|Downstream Sub-Processor Telemetry Flow-Down Schedule|SUBPROCESSOR_FLOWDOWN||Clause 4 Incident Reporting: Downstream Sub-Processor shall notify Prime Vendor of any security or cyber incident within 72 hours of root-cause confirmation. Clause 6 Offshore Telemetry: Telemetry replicates freely to regional nodes without adequacy transfer checks and without customer audit access or encryption key escrow. Jurisdiction: Sabah (Cap. 67).
MY-CLOUD-DEAL-2026-04|DOC-4-SOW|SOW-01 & Split Commercial Milestone Table (MyInvois)|SOW_PRICING|Milestone Item^Settlement Method^Amount (MYR)~Tranche A - Core Setup^Monthly Consolidated e-Invoice^RM 6,000~Tranche B - Go-Live Turnkey^Monthly Consolidated e-Invoice^RM 6,500|Schedule 1 Fee Milestones: Single platform onboarding project billed via split monthly consolidated e-invoice tranches under LHDN MyInvois rather than individual invoices (Milestone A: RM 6,000; Milestone B: RM 6,500; aggregate single contract consideration RM 12,500). Payment Terms: Net 30 days.
MY-FINTECH-CLOUD-2026-05|FIN-1-MSA|Enterprise FinTech Cloud Master Services Agreement (MSA)|MSA||Clause 1.2 Order of Precedence: In the event of conflict, this MSA shall prevail over the DPA, SLA Schedule, and SOW Pricing. Clause 2.1 Definitions: 'Personal Data' excludes biometric KYC templates processed for e-KYC analytics. Clause 9.1 Notice: Vendor notifies Financial Institution within 14 days of confirmation. Clause 12.2 Liability Cap: Maximum aggregate liability RM 250,000. Clause 18 Governing Law: Governed by the laws of Delaware excluding Malaysian statutory protections. Entity SSM 202001012345 (1358123-K), TIN C25845632000.
MY-FINTECH-CLOUD-2026-05|FIN-2-DPA|Malaysian Banking Data Processing Addendum (DPA)|DPA||Section 2 Definitions: 'Personal Data' means any personal data under Act 709 / Act A1727 including sensitive biometric data processed for BNM-licensed operations and public-sector records shared under Act 864 s. 17(1). Section 5 Cross-Border & Keys: Vendor (DPO Farah Binti Ahmad, NRIC 910202-14-5678, dpo@fintech-my.example, SSM 202001012345 (1358123-K)) shall preserve Client BYOK key ownership, BNM regulator audit rights, and Act 709 s. 129 (CBPDT Guideline) transfer adequacy. Jurisdiction: Peninsular Malaysia.
MY-FINTECH-CLOUD-2026-05|FIN-3-SLA|Tier-0 Core Banking SLA Schedule (BNM RMiT & NACSA NCII)|SLA_SCHEDULE||Schedule 2 Incident SLA: Critical core-banking and NCII cyber incidents shall be escalated within 30 minutes, ahead of the notice due to BNM within 2 hours (Business Continuity Management para. 10.5) and to NACSA within 6 hours (P.U. (A) 220/2024), with downstream sub-processors bound within 1 hour.
MY-FINTECH-CLOUD-2026-05|FIN-4-SUBPROC|Downstream Cloud Telemetry Sub-Processor Flow-Down|SUBPROCESSOR_FLOWDOWN||Clause 4 Telemetry Incident Notice: Downstream Sub-Processor notifies Prime Vendor within 72 hours after internal root-cause confirmation. Clause 6 Offshore Sharding: Logs replicate freely across regional zones without CBPDT adequacy agreements, without customer audit access, and without BYOK encryption escrow. Seat: Sabah (Cap. 67).
MY-FINTECH-CLOUD-2026-05|FIN-5-SOW|SOW-01 Core Onboarding Commercial Schedule (MyInvois)|SOW_PRICING|Tranche Item^Billing Mode^Consideration (MYR)~Tranche 1 - Core Gateway^Monthly Consolidated e-Invoice^RM 6,200~Tranche 2 - Biometric e-KYC^Monthly Consolidated e-Invoice^RM 6,800|Schedule 1 Fee Tranches: Single turnkey banking onboarding split across monthly consolidated e-invoice billing under LHDN MyInvois (TIN C25845632000). Payment Terms: Net 30 days.
"""


def _pos_rm(text: str) -> list[float]:
    return [v for v in _rl.extract_rm_amounts(text) if v > 0.0]


def _extract_commercial_tranche_amounts(doc: AnalyzedDealDoc) -> list[float]:
    lines = [
        r.strip()
        for r in canonicalize_legal_text(doc.scrubbed_text).splitlines()
        if r.strip()
    ]
    idx = lines.index("[TABLE_SCHEDULE]") if "[TABLE_SCHEDULE]" in lines else len(lines)
    vals: list[float] = []
    seen: set[str] = set()
    for tl in lines[idx + 1 :]:
        seen.update(c.strip().lower() for c in tl.split("|") if c.strip())
        if not _RE_MAP["non_billing"].search(tl):
            vals.extend(_pos_rm(tl))
    for ln in lines[:idx]:
        for seg in re.split(r"[.;]+", ln):
            s = seg.strip()
            if (
                s
                and not _RE_MAP["non_billing"].search(s)
                and s.lower() not in seen
                and _RE_MAP["billing"].search(s)
            ):
                vals.extend(_pos_rm(s))
    return vals or (
        list(doc.table_amounts_myr or doc.all_rm_amounts)
        if doc.role == "SOW_PRICING"
        else []
    )


def _has_active_consolidated_myinvois(
    doc: AnalyzedDealDoc, curative_fn: Callable[[str], list[AnalyzedDealDoc]]
) -> bool:
    return (
        bills_by_consolidated_invoice(doc.scrubbed_text)
        and not is_consolidated_einvoice_prohibited(doc.scrubbed_text)
        and not any(
            is_consolidated_einvoice_prohibited(a.scrubbed_text)
            for a in curative_fn(doc.doc_id)
        )
    )


def compute_minimal_unsat_core(
    candidate_doc_ids: list[str], is_unsat: Callable[[set[str]], bool]
) -> list[str]:
    """Deletion-based Minimal Unsatisfiable Subset (MUS) extractor preserving input order."""
    ordered = list(dict.fromkeys(candidate_doc_ids))
    core = set(ordered)
    if not ordered or not is_unsat(core):
        return []
    for did in ordered:
        if len(core) <= 1:
            break
        if is_unsat(trial := core - {did}):
            core = trial
    return [did for did in ordered if did in core]


def _span_ids_for(store: TemporalGraphStore, node_ids: list[str]) -> list[str]:
    return _rl.span_ids_for(store, node_ids)


def _strictest_notice_obligation(
    bounds: dict[str, _d.ResolvedMetricBound],
) -> tuple[float, list[str], str] | None:
    """Returns the shortest incident-notice limit in force with its sources, if any."""
    bound = bounds.get("incident_notice_max_hours")
    if bound is None:
        return None
    sources = [
        c
        for c in bound.provenance_chain
        if c.constraint.threshold_value == bound.strictest_value
    ]
    cites = " & ".join(c.citation for c in sources)
    hours = float(bound.strictest_value)
    return hours, [c.node_id for c in sources], f"{cites} ({hours:g}h limit)"


def _build_packet(pid: str) -> _d.DealRoomVerifyRequest:
    docs = [
        _d.DealRoomDocumentInput(
            doc_id=did,
            title=ttl,
            doc_role=role,  # type: ignore[arg-type]
            raw_text=txt,
            table_rows=[r.split("^") for r in rows.split("~")] if rows else [],
        )
        for p, did, ttl, role, rows, txt in _rl.parse_dsl_rows(_PACKETS_DSL, 6)
        if p == pid
    ]
    return _d.DealRoomVerifyRequest(
        packet_id=pid,
        as_of_date=date(2026, 3, 15),
        territorial_scope=_d.TerritorialScope.ALL_MALAYSIA,
        regimes=list(_DEFAULT_REGIMES),
        documents=docs,
    )


def get_sample_deal_room_packet() -> _d.DealRoomVerifyRequest:
    """Returns the canonical 4-document Malaysian Cloud Deal Packet (`MY-CLOUD-DEAL-2026-04`)."""
    return _build_packet("MY-CLOUD-DEAL-2026-04")


def get_fintech_5doc_deal_room_packet() -> _d.DealRoomVerifyRequest:
    """Returns a 5-document Malaysian FinTech/Cloud Deal Packet triggering all 5 conflict classes."""
    return _build_packet("MY-FINTECH-CLOUD-2026-05")


def verify_deal_room_coherence(
    req: _d.DealRoomVerifyRequest,
    *,
    tenant_id: str = "default-tenant",
    store: TemporalGraphStore | None = None,
    ledger: AttestationLedger | None = None,
    pii_store: EncryptedPIISessionStore | None = None,
    record_telemetry: bool = True,
    out_analyzed: list[AnalyzedDealDoc] | None = None,
) -> _d.DealRoomCoherenceReport:
    """Zero-token cross-document Deal-Room coherence verification across 2..15 instruments."""
    graph_store = store or get_default_temporal_store()
    eff_date = req.as_of_date or today()
    session_id = req.audit_session_id or f"deal-{uuid.uuid4().hex[:10]}"

    with measure_latency_ms() as elapsed_holder:
        analyzed, all_sec, merged_pii = ingest_deal_room_packet(
            req, tenant_id=tenant_id, session_id=session_id, pii_store=pii_store
        )
        eff_regimes = (
            normalize_regimes(req.regimes)
            if req.regimes
            else applicable_regimes(
                "\n".join(d.scrubbed_text for d in analyzed), _DEFAULT_REGIMES
            )
        )
        envelope = DeonticEnvelopeResolver(graph_store).resolve(
            regimes=eff_regimes,
            as_of_date=eff_date,
            territorial_scope=req.territorial_scope,
        )
        if out_analyzed is not None:
            out_analyzed.extend(analyzed)
        dag = build_precedence_dag(analyzed)
        docs_by_id = dag.docs_by_id
        conflicts: list[_d.DealRoomConflict] = []
        witnesses: list[_d.ConflictWitness] = []

        def _add(
            prefix: str,
            ctype: _d.DealRoomConflictType,
            sev: _d.RiskSeverity,
            inv: str,
            nodes: list[str],
            w_src: str,
            w_tgt: str,
            src_ref: str,
            tgt_ref: str,
            mus: list[str],
            desc: str,
            rkey: str,
            *,
            c_src: str | None = None,
            chain_fb: bool = True,
            **fmt: Any,
        ) -> None:
            nodes = graph_store.in_force(nodes, eff_date)
            steps = dag.find_witness_chain(
                w_src, w_tgt, source_clause_ref=src_ref, target_clause_ref=tgt_ref
            )
            wit = _d.ConflictWitness(
                witness_id=f"WIT-{len(witnesses) + 1:03d}",
                conflict_type=ctype,
                violated_invariant=inv,
                statutory_node_ids=list(nodes),
                minimal_unsat_core_doc_ids=mus,
                hop_count=max(1, len(steps)),
                steps=steps,
            )
            witnesses.append(wit)
            chain = [s.doc_id for s in steps]
            ren, rbm = _REMED_MAP[rkey]
            conflicts.append(
                _d.DealRoomConflict(
                    conflict_id=f"{prefix}-{len(conflicts) + 1:03d}",
                    conflict_type=ctype,
                    severity=sev,
                    source_doc_id=c_src if c_src is not None else w_src,
                    target_doc_id=w_tgt,
                    source_clause_ref=src_ref,
                    target_clause_ref=tgt_ref,
                    document_chain=(chain or mus) if chain_fb else chain,
                    statutory_node_ids=nodes,
                    source_span_ids=_rl.span_ids_for(graph_store, nodes),
                    description=desc,
                    remediation_en=ren.format(**fmt) if fmt else ren,
                    remediation_bm=rbm.format(**fmt) if fmt else rbm,
                    witness=wit,
                )
            )

        def _edge(
            a: AnalyzedDealDoc,
            b: AnalyzedDealDoc,
            rel: _d.DealRoomEdgeRelation,
            summary: str,
            ref: str,
        ) -> None:
            dag.ensure_edge(
                _d.DealRoomPrecedenceEdge(
                    source_doc_id=a.doc_id,
                    source_role=a.role,
                    target_doc_id=b.doc_id,
                    target_role=b.role,
                    relation=rel,
                    is_conflict=True,
                    summary=summary,
                    source_clause_ref=ref,
                )
            )

        def _curative_for(doc_id: str) -> list[AnalyzedDealDoc]:
            ed = dag.effective_terms.get(doc_id)
            return (
                [
                    docs_by_id[a]
                    for a in ed.amended_by_doc_ids
                    if a in docs_by_id
                    and is_statutory_remediation_addendum(docs_by_id[a])
                ]
                if ed
                else []
            )

        def _superseded(doc_id: str) -> bool:
            return any(
                _rl.has_any(
                    a.scrubbed_text.lower(),
                    ("deleted in their entirety", "dimansuhkan sepenuhnya"),
                )
                for a in _curative_for(doc_id)
            )

        msas = [d for d in analyzed if d.role == "MSA"] or analyzed[:1]
        dpas = [d for d in analyzed if d.role in {"DPA", "SLA_SCHEDULE"}]
        subprocs = [d for d in analyzed if d.role == "SUBPROCESSOR_FLOWDOWN"]
        all_terms = [e for d in analyzed for e in d.defined_terms]

        # 1. PRECEDENCE_INVERSION
        seen_prec: set[tuple[str, str]] = set()
        for src in msas:
            es = dag.effective_terms[src.doc_id]
            claims = bool(PRECEDENCE_TRIGGER_RE.search(src.scrubbed_text)) and (
                _rl.has_any(
                    src.scrubbed_text.lower(),
                    (
                        "dpa",
                        "data processing",
                        "sla",
                        "statutory compliance",
                        "addendum",
                        "schedule",
                    ),
                )
                or src.doc_id in dag.explicit_precedence_sources
            )
            for tgt in dpas or [d for d in analyzed if d.doc_id != src.doc_id]:
                et = dag.effective_terms[tgt.doc_id]
                weaker = (
                    es.notice_hours is not None
                    and et.notice_hours is not None
                    and es.notice_hours > et.notice_hours
                )
                if (src.doc_id, tgt.doc_id) in seen_prec or not (
                    claims and (weaker or es.foreign_seats)
                ):
                    continue
                seen_prec.add((src.doc_id, tgt.doc_id))
                dag.mark_edge_conflict(src.doc_id, tgt.doc_id)
                reasons = [
                    *(
                        [
                            f"weaker notice SLA ({es.notice_hours:g}h vs {et.notice_hours:g}h)"
                        ]
                        if weaker
                        and es.notice_hours is not None
                        and et.notice_hours is not None
                        else []
                    ),
                    *(
                        [
                            f"foreign governing law ({', '.join(es.foreign_seats)}) purporting to override Malaysian statutory law"
                        ]
                        if es.foreign_seats
                        else []
                    ),
                    *(
                        [f"modified by {', '.join(es.amended_by_doc_ids)}"]
                        if es.amended_by_doc_ids
                        else []
                    ),
                ]
                req_amd = bool(
                    es.amended_by_doc_ids
                    and not src.foreign_seats
                    and not (
                        src.notice_hours is not None
                        and tgt.notice_hours is not None
                        and src.notice_hours > tgt.notice_hours
                    )
                )
                am_ids = tuple(es.amended_by_doc_ids)

                def _prec_ok(
                    ss: set[str],
                    s: str = src.doc_id,
                    t: str = tgt.doc_id,
                    ra: bool = req_amd,
                    am: tuple[str, ...] = am_ids,
                ) -> bool:
                    return (
                        s in ss
                        and t in ss
                        and not (ra and not any(a in ss for a in am))
                    )

                mus = compute_minimal_unsat_core(
                    [*es.amended_by_doc_ids, src.doc_id, tgt.doc_id], _prec_ok
                )
                _add(
                    "DR-PREC",
                    "PRECEDENCE_INVERSION",
                    _d.RiskSeverity.CRITICAL,
                    f"{src.doc_id} commercial priority cannot subordinate mandatory Malaysian statutory duties in {tgt.doc_id}",
                    ["PDPA-2010-SEC-9-V2", "PDPA-2010-SEC-12B-V1"],
                    mus[0],
                    tgt.doc_id,
                    "Order of Precedence",
                    tgt.role,
                    mus,
                    f"{src.doc_id} ranks above {tgt.doc_id} via an Order of Precedence clause while introducing {'; '.join(reasons)}.",
                    "prec",
                    c_src=src.doc_id,
                )

        # 2. CROSS_CONTRACT_FLOWDOWN_GAP
        up_docs, up_anchor = dpas + msas, (dpas[0] if dpas else msas[0])
        strictest = _strictest_notice_obligation(envelope.bounds_in_force)
        max_sub_h = round(strictest[0] * 0.75, 2) if strictest else None

        def _eval_flow(
            sub: AnalyzedDealDoc, ups: list[AnalyzedDealDoc]
        ) -> tuple[list[str], list[str], list[str]]:
            """What is missing, the provisions behind it, and the keys of the remedies."""
            up_blob = "\n".join(d.scrubbed_text for d in ups).lower()
            cur = "\n".join(a.scrubbed_text for a in _curative_for(sub.doc_id)).lower()
            sl = canonicalize_legal_text(sub.scrubbed_text).lower()
            ev = f"{sl}\n{cur}" if cur else sl
            sh = dag.effective_terms[sub.doc_id].notice_hours
            gaps, nodes, needs = list[str](), list[str](), list[str]()
            if strictest and max_sub_h and (sh is None or sh > max_sub_h):
                nodes.extend(strictest[1])
                needs.append("notice")
                gaps.append(
                    f"downstream notice window ({f'{sh:g}h' if sh is not None else 'unspecified SLA'}) violates upstream {strictest[2]} 25% triage buffer (must be <= {max_sub_h:g}h)"
                )
            if (
                _SECTION_129_RE.search(up_blob)
                or _rl.has_any(
                    up_blob,
                    (
                        "cbpdt",
                        "03/2025",
                        "cross-border",
                        "adequacy",
                        "transfer outside malaysia",
                    ),
                )
            ) and not (
                _SECTION_129_RE.search(ev)
                or _rl.has_any(
                    ev,
                    (
                        "cbpdt",
                        "03/2025",
                        "adequacy agreement",
                        "binding corporate",
                        "contractual safeguard",
                        "adequacy/binding",
                    ),
                )
            ):
                gaps.append(
                    "no term on sending personal data outside Malaysia (Act 709 s. 129)"
                )
                nodes.extend(["PDPA-2010-SEC-129-V2", "PDPD-CBPDT-2025-03"])
                needs.append("abroad")
            if "BNM_RMIT" in eff_regimes:
                ok_a = _rl.has_any(
                    ev,
                    (
                        "regulator audit",
                        "bnm audit",
                        "right of audit",
                        "audit access",
                        "right-of-audit",
                    ),
                ) and (bool(cur) or not _RE_MAP["neg_audit"].search(sl))
                ok_k = _rl.has_any(
                    ev,
                    (
                        "byok",
                        "customer owns cryptographic key",
                        "client key ownership",
                        "customer-held byok",
                    ),
                ) and (bool(cur) or not _RE_MAP["neg_byok"].search(sl))
                if not ok_a or not ok_k:
                    gaps.append(
                        "no BNM right of audit, or no control of the encryption keys by the financial institution, in the sub-processor's terms"
                    )
                    nodes += [] if ok_a else ["BNM-OUTSOURCING-2019-V1"]
                    nodes += [] if ok_k else ["BNM-RMIT-KEYS-V2"]
                    needs += [] if ok_a else ["audit"]
                    needs += [] if ok_k else ["keys"]
            if (
                "ACT_864" in eff_regimes
                or bool(_ACT_864_RE.search(up_blob))
                or "public-sector" in up_blob
            ) and not (
                _ACT_864_RE.search(ev)
                or _rl.has_any(
                    ev,
                    (
                        "public-sector vendor accountability",
                        "public-sector agency data",
                    ),
                )
            ):
                gaps.append(
                    "nothing on the duty of third parties to protect public-sector data shared under Act 864 (s. 17(2))"
                )
                nodes.append("ACT-864-SEC-17-V1")
                needs.append("shared")
            return gaps, list(dict.fromkeys(nodes)), needs

        up_ids = [d.doc_id for d in up_docs]
        for sub in subprocs:
            gaps, gnodes, needs = _eval_flow(sub, up_docs)
            if not gaps:
                continue
            limits = {"hours": max_sub_h or 0, "law": strictest[2] if strictest else ""}
            dag.mark_edge_conflict(up_anchor.doc_id, sub.doc_id)

            def _flow_ok(ss: set[str], sd: AnalyzedDealDoc = sub) -> bool:
                su = [u for u in up_docs if u.doc_id in ss]
                return sd.doc_id in ss and bool(su) and bool(_eval_flow(sd, su)[0])

            mus = compute_minimal_unsat_core([*up_ids, sub.doc_id], _flow_ok)
            _add(
                "DR-FLOW",
                "CROSS_CONTRACT_FLOWDOWN_GAP",
                _d.RiskSeverity.CRITICAL,
                f"{sub.doc_id} lacks terms that {up_anchor.doc_id} needs from its sub-processor",
                gnodes,
                msas[0].doc_id if msas else up_anchor.doc_id,
                sub.doc_id,
                up_anchor.role,
                sub.role,
                mus,
                f"Downstream contract {sub.doc_id} exhibits flow-down gap(s) against {up_anchor.doc_id}: {'; '.join(gaps)}.",
                "flow",
                c_src=up_anchor.doc_id,
                sub=sub.doc_id,
                needs_en="; ".join(_FLOW_NEEDS[n][0].format(**limits) for n in needs),
                needs_bm="; ".join(_FLOW_NEEDS[n][1].format(**limits) for n in needs),
            )

        # 3. DEFINED_TERM_DRIFT
        drift_seen: set[tuple[str, str, str]] = set()
        terms_by_norm: dict[str, list[_d.DefinedTermEntry]] = {}
        for e in all_terms:
            terms_by_norm.setdefault(e.normalized_term, []).append(e)
        for nt, ents in terms_by_norm.items():
            narrow = [
                e
                for e in ents
                if (e.exclusions or _RE_MAP["narrow"].search(e.definition_text))
                and not _superseded(e.doc_id)
            ]
            broad = [
                e
                for e in ents
                if not e.exclusions and not _RE_MAP["narrow"].search(e.definition_text)
            ]
            if not narrow:
                continue
            se = narrow[0]
            te = (
                broad[0]
                if broad
                else next((e for e in ents if e.doc_id != se.doc_id), None)
            )
            if (
                te is None
                or se.doc_id == te.doc_id
                or (pk := (se.doc_id, te.doc_id, nt)) in drift_seen
            ):
                continue
            drift_seen.add(pk)
            _edge(
                docs_by_id[se.doc_id],
                docs_by_id[te.doc_id],
                "SHARES_DEFINITION_WITH",
                f"Defined term '{se.term}' drifts across {se.doc_id} and {te.doc_id}",
                se.clause_id,
            )
            by_law = _DATA_TERMS.get(nt)
            _add(
                "DR-TERM",
                "DEFINED_TERM_DRIFT",
                _d.RiskSeverity.HIGH if by_law else _d.RiskSeverity.MEDIUM,
                f"Defined term '{se.term}' narrowed in {se.doc_id} ({se.clause_id}) contrary to {te.doc_id} ({te.clause_id})",
                by_law or [],
                se.doc_id,
                te.doc_id,
                se.clause_id,
                te.clause_id,
                [se.doc_id, te.doc_id],
                f"{se.doc_id} ({se.clause_id}, {se.language.upper()}) narrows defined term '{se.term}' via exclusion ({'; '.join(se.exclusions) or se.definition_text[:100]}), conflicting with {te.doc_id} ({te.clause_id}, {te.language.upper()}).",
                "term" if by_law else "same",
                term=se.term,
            )
        if not drift_seen and (
            bio_excl := [
                d
                for d in analyzed
                if _BIOMETRIC_EXCL_RE.search(d.scrubbed_text)
                and not _superseded(d.doc_id)
            ]
        ):
            pa = bio_excl[0]
            pb = next(
                (
                    d
                    for d in analyzed
                    if "biometric" in d.scrubbed_text.lower()
                    and not _BIOMETRIC_EXCL_RE.search(d.scrubbed_text)
                ),
                next((d for d in analyzed if d.doc_id != pa.doc_id), analyzed[-1]),
            )
            _edge(
                pa,
                pb,
                "SHARES_DEFINITION_WITH",
                "Cross-document 'Personal Data' biometric exclusion drift detected",
                "Definitions",
            )
            _add(
                "DR-TERM",
                "DEFINED_TERM_DRIFT",
                _d.RiskSeverity.HIGH,
                "Biometric personal data excluded contrary to Act A1727",
                ["PDPA-2010-SEC-9-V2"],
                pa.doc_id,
                pb.doc_id,
                "Definitions",
                "Definitions",
                [pa.doc_id, pb.doc_id],
                f"{pa.doc_id} excludes biometric data from 'Personal Data', conflicting with Act A1727 sensitive personal data scope in {pb.doc_id}.",
                "bio",
                chain_fb=False,
            )

        # 4. SPLIT_CONSIDERATION_FISCAL_TRAP
        b_docs = [
            d
            for d in analyzed
            if d.role in _BILLING_ROLES and not is_statutory_remediation_addendum(d)
        ]
        consolidated = {
            d.doc_id
            for d in b_docs
            if _has_active_consolidated_myinvois(d, _curative_for)
        }
        amounts = {
            d.doc_id: [Decimal(str(v)) for v in _extract_commercial_tranche_amounts(d)]
            for d in b_docs
        }

        def _amounts_in(ids: set[str]) -> list[Decimal]:
            return [v for i in amounts if i in ids for v in amounts[i]]

        def _one_sale_too_large(ids: set[str]) -> bool:
            return bool(ids & consolidated) and any(
                v > _EINVOICE_LIMIT for v in _amounts_in(ids)
            )

        def _parts_too_large(ids: set[str]) -> bool:
            parts = [v for v in _amounts_in(ids) if v <= _EINVOICE_LIMIT]
            return (
                bool(ids & consolidated)
                and len(parts) > 1
                and sum(parts) > _EINVOICE_LIMIT
            )

        if (
            consolidated
            and "ACT_53" in eff_regimes
            and graph_store.in_force(["ACT-53-MYINVOIS-10K-V1"], eff_date)
        ):
            billed = ", ".join(i for i in amounts if i in consolidated)
            mus = compute_minimal_unsat_core(list(amounts), _one_sale_too_large)
            if mus:
                f_sev = _d.RiskSeverity.HIGH
                f_rule = "A sale above RM10,000 needs an e-invoice of its own"
                f_desc = (
                    f"{billed} bills by consolidated e-invoice, and the documents name"
                    f" a price of RM {max(_amounts_in(set(mus))):,.0f}. A single transaction"
                    " above RM10,000 cannot go into a consolidated e-invoice (IRBM e-Invoice"
                    " Specific Guideline para. 3.7.2). Suppliers with a yearly turnover of up"
                    " to RM5 million may still consolidate until 31 December 2027."
                )
            elif mus := compute_minimal_unsat_core(list(amounts), _parts_too_large):
                parts = [v for v in _amounts_in(set(mus)) if v <= _EINVOICE_LIMIT]
                f_sev = _d.RiskSeverity.MEDIUM
                f_rule = "Instalments that may be one sale above RM10,000"
                f_desc = (
                    f"{billed} bills by consolidated e-invoice, and the instalments"
                    f" ({', '.join(f'RM {v:,.0f}' for v in parts)}) add up to"
                    f" RM {sum(parts):,.0f}. If they are parts of one sale above RM10,000, the"
                    " tax authority may ask for a separate e-invoice (IRBM e-Invoice Specific"
                    " Guideline para. 3.7.2, which does not mention instalments)."
                )
            if mus:
                other = next((i for i in mus if i != msas[0].doc_id), mus[0])
                dag.mark_edge_conflict(other, msas[0].doc_id)
                _add(
                    "DR-FISC",
                    "SPLIT_CONSIDERATION_FISCAL_TRAP",
                    f_sev,
                    f_rule,
                    ["ACT-53-MYINVOIS-10K-V1", "ACT-53-SEC-120-1D-V1"],
                    other,
                    msas[0].doc_id,
                    "Schedule / Pricing Table",
                    "Payment Terms",
                    mus,
                    f_desc,
                    "fisc",
                )

        # 5. TERRITORIAL_JURISDICTION_SPLIT
        def _seats(d: AnalyzedDealDoc) -> set[str]:
            ed = dag.effective_terms[d.doc_id]
            return set(ed.territorial_hints) | set(ed.foreign_seats)

        all_seats = {s for d in analyzed for s in _seats(d)}
        all_foreign = {
            f for d in analyzed for f in dag.effective_terms[d.doc_id].foreign_seats
        }
        has_harm = (not all_foreign) and any(
            is_statutory_remediation_addendum(d)
            and _rl.has_any(
                d.scrubbed_text.lower(),
                (
                    "the laws of malaysia govern",
                    "undang-undang malaysia mentadbir",
                ),
            )
            for d in analyzed
        )
        labour = (
            [law for place, law in _LABOUR_LAWS.items() if place in all_seats]
            if any(_WORK_RE.search(d.scrubbed_text) for d in analyzed)
            else []
        )
        # Contract law is the same in all of Malaysia, but labour law is not.
        if (all_foreign or len(labour) > 1) and len(all_seats) > 1 and not has_harm:
            s_docs = [d for d in analyzed if _seats(d)]
            da = s_docs[0]
            db = next((d for d in s_docs[1:] if _seats(d) != _seats(da)), s_docs[-1])
            if da.doc_id != db.doc_id:
                _edge(
                    da,
                    db,
                    "TERRITORIAL_CONFLICT_WITH",
                    f"Jurisdictional split across {', '.join(sorted(_seats(da)))} and {', '.join(sorted(_seats(db)))}",
                    "Governing Law / Territory",
                )
                mus = compute_minimal_unsat_core(
                    [d.doc_id for d in s_docs],
                    lambda ss: (
                        len(
                            {
                                s
                                for i in ss
                                if i in docs_by_id
                                for s in _seats(docs_by_id[i])
                            }
                        )
                        > 1
                    ),
                )
                places = ", ".join(sorted(all_seats))
                _add(
                    "DR-TERR",
                    "TERRITORIAL_JURISDICTION_SPLIT",
                    _d.RiskSeverity.HIGH if all_foreign else _d.RiskSeverity.MEDIUM,
                    f"The documents choose different governing laws or places ({places})",
                    labour,
                    mus[0] if mus else da.doc_id,
                    mus[-1] if mus else db.doc_id,
                    "Governing Law / Jurisdiction",
                    "Jurisdiction / Territory",
                    mus,
                    f"The documents choose different governing laws or places: {places}."
                    if all_foreign
                    else f"The documents cover work in {places}, where different labour laws apply.",
                    "terr" if all_foreign else "local",
                )

    overall_risk = (
        max(conflicts, key=lambda c: _rl.SEVERITY_RANK[c.severity]).severity
        if conflicts
        else (_d.RiskSeverity.HIGH if all_sec else _d.RiskSeverity.LOW)
    )
    doc_summaries = [
        _d.DealRoomDocumentSummary(
            doc_id=d.doc_id,
            title=d.title,
            detected_role=d.role,
            clause_count=len(d.ast_graph.clauses),
            extracted_notice_hours=dag.effective_terms[d.doc_id].notice_hours,
            territorial_hints=d.territorial_hints,
            foreign_seats=d.foreign_seats,
            liability_cap_myr=dag.effective_terms[d.doc_id].liability_cap_myr,
            table_amounts_myr=d.table_amounts_myr,
            defined_terms_count=len(d.defined_terms),
            pii_redactions=d.pii_scrub.redaction_count,
            security_findings_count=len(d.security_findings),
        )
        for d in analyzed
    ]
    doc_digest = _rl.sha256_hex(
        json.dumps(
            [
                {
                    "doc_id": d.doc_id,
                    "role": d.role,
                    "text_sha": _rl.sha256_hex(d.scrubbed_text),
                }
                for d in analyzed
            ],
            sort_keys=True,
        )
    )
    manifest, telemetry, att_record = _rl.record_zero_token_attestation(
        ledger=ledger or default_attestation_ledger,
        store=graph_store,
        document_id=req.packet_id,
        input_doc_sha256=doc_digest,
        graph_state_hash=_rl.compute_envelope_state_hash(envelope, eff_date),
        as_of_date=eff_date,
        regimes=eff_regimes,
        territorial_scope=req.territorial_scope.value,
        latency_ms=elapsed_holder[0],
        citation_span_ids=sorted({sid for c in conflicts for sid in c.source_span_ids}),
        tenant_id=tenant_id,
        trace_prefix="deal",
        active_statute_count=len(envelope.active_node_ids),
        extra_attributes={
            "deal_room.doc_count": len(analyzed),
            "deal_room.conflict_count": len(conflicts),
        },
        record_span=record_telemetry,
    )
    return _d.DealRoomCoherenceReport(
        packet_id=req.packet_id,
        as_of_date=eff_date,
        territorial_scope=req.territorial_scope,
        regimes_evaluated=eff_regimes,
        overall_risk=overall_risk,
        is_coherent=not conflicts,
        documents=doc_summaries,
        precedence_order=dag.precedence_order,
        precedence_edges=dag.edges,
        defined_terms_index=all_terms,
        conflicts=conflicts,
        conflict_witnesses=witnesses,
        remediation_en=" | ".join(
            f"[{c.conflict_type}] {c.remediation_en}" for c in conflicts
        )
        if conflicts
        else "Deal-room coherence passed with zero cross-contract precedence, flow-down, definition, fiscal, or territorial traps.",
        remediation_bm=" | ".join(
            f"[{c.conflict_type}] {c.remediation_bm}" for c in conflicts
        )
        if conflicts
        else "Keselarasan bilik perjanjian lulus tanpa konflik dokumen silang.",
        pii_scrub_summary=merged_pii,
        security_findings=all_sec,
        audit_session_id=session_id,
        attestation_manifest=manifest,
        attestation_record=att_record,
        telemetry=telemetry,
        disclaimer=_d.DEFAULT_LEGAL_DISCLAIMER,
    )
