"""Bilingual EN/BM OOXML builder helpers for Closing Sign-Off Memoranda."""

from __future__ import annotations

from typing import Any

from lexgraph_lah.deal_room.models import DealRoomPacketRecord
from lexgraph_lah.deal_room.round_diff_models import (
    ClauseRoundDelta,
    ConcessionMargin,
    EvasionWitness,
    SignOffMatrix,
)
from lexgraph_lah.drafting.ooxml_builder import (
    OOXMLDocumentBuilder,
    validate_ooxml_package,
    xml_safe,
)
from lexgraph_lah.drafting.signoff_memo_helpers import apply_memo_rehydration
from lexgraph_lah.schemas.domain import AttestationLedgerRecord


def render_signoff_memo_docx(
    *,
    record: DealRoomPacketRecord,
    matrix: SignOffMatrix,
    margins: list[ConcessionMargin],
    evasions: list[EvasionWitness],
    deltas: list[ClauseRoundDelta],
    summary_en: str,
    summary_bm: str,
    att_record: AttestationLedgerRecord,
    pii_map: dict[str, str],
) -> tuple[bytes, dict[str, Any]]:
    """Compiles bilingual EN/BM Sign-Off Memo `.docx` and runs `doc_firewall` check."""

    def rh(s: str) -> str:
        return apply_memo_rehydration(s, pii_map)

    as_of = record.as_of_date.isoformat()
    doc = OOXMLDocumentBuilder(
        title=f"Closing Sign-Off Gate Memorandum - {record.packet_id}",
        header_text=f"LEXGRAPH-LAH | SIGN-OFF GATE | {record.packet_id}",
        footer_text=f"As-Of {as_of} | Round {record.round_number} | 0 Tokens",
    )
    doc.add_title(
        "Closing Sign-Off & Concession Matrix Memorandum",
        f"Packet {record.packet_id} | Round {record.round_number} | As-Of {as_of}",
    )
    doc.add_heading("1. Executive Summary (EN / BM)", level=1)
    doc.add_paragraph(xml_safe(rh(summary_en)), bold_prefix="English: ")
    doc.add_paragraph(xml_safe(rh(summary_bm)), bold_prefix="Bahasa Melayu: ")
    doc.add_heading("2. Sign-Off Authority Matrix / Matriks Kuasa Kelulusan", level=1)
    doc.add_table(
        ["Authority", "Gate", "Statutory Nodes", "Deterministic Rationale"],
        [
            [
                r.authority,
                r.status,
                ", ".join(r.statutory_node_ids[:4]) or "-",
                xml_safe(rh("; ".join(r.reasons[:2]))),
            ]
            for r in matrix.requirements
        ],
        col_widths_dxa=[2300, 1100, 2100, 3860],
        mono_columns={0, 1, 2},
    )
    if margins:
        doc.add_heading("3. Quantitative Concession Headroom Schedule", level=1)
        doc.add_table(
            ["Clause", "Regime", "Incoming", "Floor", "Headroom", "Status"],
            [
                [
                    f"{m.doc_id}/{m.clause_id}",
                    m.regime_id,
                    f"{m.current_value:g}{m.unit}",
                    f"{m.statutory_floor:g}{m.unit}",
                    f"{m.concession_headroom:+g} ({m.headroom_pct:.1f}%)",
                    m.status,
                ]
                for m in margins[:16]
            ],
            col_widths_dxa=[1800, 1300, 1300, 1300, 1960, 1700],
            mono_columns={2, 3, 4, 5},
        )
    if evasions or deltas:
        doc.add_heading("4. Evasion & Round Convergence Remediation", level=1)
        for ew in evasions[:8]:
            doc.add_numbered_clause(
                f"{ew.evasion_kind} ({ew.evading_doc_id}/{ew.evading_clause_id})",
                xml_safe(rh(ew.explanation)),
                xml_safe(
                    f"Elakkan pengelakan bagi {ew.breach_key}; selaraskan {ew.evading_doc_id}."
                ),
            )
        for idx, d in enumerate(deltas[:8], start=1):
            if d.classification != "CONVERGED_COMPLIANT":
                doc.add_numbered_clause(
                    f"Delta #{idx} [{d.classification}] {d.doc_id}/{d.clause_id}",
                    xml_safe(rh(d.remediation_en or d.summary)),
                    xml_safe(rh(d.remediation_bm or d.summary)),
                )
    doc.add_attestation_block(
        manifest_id=att_record.manifest_id,
        signature_b64=att_record.signature_b64,
        signing_key_id=att_record.signing_key_id,
        payload_sha256=att_record.chain_hash,
        regimes=record.regimes_evaluated,
        as_of_date=as_of,
    )
    docx_bytes = doc.build_bytes()
    return docx_bytes, validate_ooxml_package(docx_bytes, filename="signoff_memo.docx")
