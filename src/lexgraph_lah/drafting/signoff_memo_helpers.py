"""PII vault, executive summary, and Ed25519 attestation helpers for Sign-Off Memo."""

from __future__ import annotations

from typing import Any

from lexgraph_lah.core import ooxml as _ox
from lexgraph_lah.core.rules import record_zero_token_attestation
from lexgraph_lah.deal_room.models import DealRoomPacketRecord
from lexgraph_lah.deal_room.round_diff_models import DealRoomRoundDiffReport
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    default_pii_session_store,
)
from lexgraph_lah.schemas.domain import (
    AttestationLedgerRecord,
    ComplianceAttestationManifest,
)
from lexgraph_lah.security.attestation_ledger import AttestationLedger


def load_tenant_pii_map(
    *,
    tenant_id: str,
    session_ids: tuple[str | None, ...],
    pii_store: EncryptedPIISessionStore | None,
) -> dict[str, str]:
    """Load reverse placeholder->value map scoped to `(tenant_id, session_id)`."""
    return _ox.load_scoped_vault_mapping(
        pii_store or default_pii_session_store, tenant_id, *session_ids
    )


def apply_memo_rehydration(text: str, mapping: dict[str, str]) -> str:
    if not text or not mapping:
        return text
    ordered = dict(sorted(mapping.items(), key=lambda kv: len(kv[0]), reverse=True))
    return _ox.rehydrate_with_count(text, ordered)[0]


def build_exec_summaries(
    *,
    record: DealRoomPacketRecord,
    diff_rep: DealRoomRoundDiffReport,
    baseline_id: str | None,
) -> tuple[str, str]:
    cmp_en = (
        f"comparing Baseline {baseline_id} vs Incoming {record.packet_id}"
        if baseline_id
        else f"for Packet {record.packet_id} (Round {record.round_number})"
    )
    cmp_bm = (
        f"membandingkan Asas {baseline_id} lwn Masuk {record.packet_id}"
        if baseline_id
        else f"bagi Paket {record.packet_id} (Pusingan {record.round_number})"
    )
    m = diff_rep.signoff_matrix
    en = (
        f"Zero-token deterministic Closing Sign-Off Gate {cmp_en} as of "
        f"{record.as_of_date.isoformat()}. Convergence Score: {diff_rep.convergence_score:.2f}. "
        f"Cross-Document Evasions: {len(diff_rep.evasion_witnesses)}. "
        f"Numeric Margins: {len(diff_rep.concession_margins)}. {m.summary_en}"
    )
    bm = (
        f"Gerbang Kelulusan Penutupan deterministik sifar-token {cmp_bm} setakat "
        f"{record.as_of_date.isoformat()}. Skor Penumpuan: {diff_rep.convergence_score:.2f}. "
        f"Pengelakan Silang Dokumen: {len(diff_rep.evasion_witnesses)}. "
        f"Margin Konsesi: {len(diff_rep.concession_margins)}. {m.summary_bm}"
    )
    return en, bm


def record_memo_attestation(
    *,
    record: DealRoomPacketRecord,
    diff_rep: DealRoomRoundDiffReport,
    att_ledger: AttestationLedger,
    latency_ms: float,
    tenant_id: str,
    output_format: str,
) -> tuple[ComplianceAttestationManifest, AttestationLedgerRecord]:
    store_stub: Any = None
    manifest, _, att_rec = record_zero_token_attestation(
        ledger=att_ledger,
        store=store_stub,
        document_id=f"signoff-memo-{record.packet_id}",
        input_doc_sha256=diff_rep.attestation_manifest.input_doc_sha256,
        graph_state_hash=diff_rep.attestation_manifest.graph_state_hash,
        as_of_date=record.as_of_date,
        regimes=record.regimes_evaluated,
        territorial_scope=record.territorial_scope.value,
        latency_ms=latency_ms,
        citation_span_ids=diff_rep.attestation_manifest.citation_span_ids,
        tenant_id=tenant_id,
        trace_prefix="memo",
        active_statute_count=len(record.regimes_evaluated),
        extra_attributes={
            "signoff.format": output_format,
            "signoff.blocked": diff_rep.signoff_matrix.is_hard_blocked,
        },
    )
    return manifest, att_rec
