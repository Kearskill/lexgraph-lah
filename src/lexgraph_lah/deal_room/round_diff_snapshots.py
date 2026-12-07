"""PII-scrubbed clause snapshot builder & sanitized record view reconstructor."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

from lexgraph_lah.deal_room.models import (
    AnalyzedDealDoc,
    DealRoomCoherenceReport,
    DealRoomPacketRecord,
)
from lexgraph_lah.deal_room.precedence_dag import PrecedenceDAG, build_precedence_dag
from lexgraph_lah.deal_room.round_diff_models import PersistedClauseSnapshot
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.schemas.domain import (
    ContractClauseNode,
    DocumentSecurityFinding,
    PIIScrubSummary,
)

_WS_RE = re.compile(r"\s+")


def _empty_pii() -> PIIScrubSummary:
    return PIIScrubSummary(
        original_length=0,
        masked_text="",
        redaction_count=0,
        scrub_latency_ms=0.0,
    )


@dataclass
class RoundPacketView:
    packet_id: str
    analyzed_docs: list[AnalyzedDealDoc]
    snapshots: list[PersistedClauseSnapshot]
    dag: PrecedenceDAG | None = None
    coherence_report: DealRoomCoherenceReport | None = None
    security_findings: list[DocumentSecurityFinding] = field(default_factory=list)
    pii_summary: PIIScrubSummary = field(default_factory=_empty_pii)


def compute_clause_fingerprint(clause: ContractClauseNode) -> str:
    """Computes isomorphic SHA-256 over scrubbed clause AST preserving vault tokens."""
    payload = {
        "heading": _WS_RE.sub(" ", clause.heading.strip()).lower(),
        "section_type": clause.section_type,
        "text": _WS_RE.sub(" ", clause.text.strip()),
        "metrics": {
            k: clause.extracted_metrics[k] for k in sorted(clause.extracted_metrics)
        },
        "table_rows": [
            [_WS_RE.sub(" ", str(c).strip()) for c in r] for r in clause.table_rows
        ],
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def build_clause_snapshots(
    analyzed_docs: list[AnalyzedDealDoc],
) -> list[dict[str, Any]]:
    """Extracts strictly PII-scrubbed clause snapshots for round-to-round persistence."""
    snaps: list[dict[str, Any]] = []
    for doc in analyzed_docs:
        sh_cnt = len(doc.ast_graph.shadow_override_traps)
        nr_cnt = len(doc.ast_graph.narrow_definition_traps)
        for c in doc.ast_graph.clauses:
            m = c.extracted_metrics
            v_nh = m.get("incident_notice_max_hours")
            v_rd = m.get("full_report_max_days")
            nh = float(v_nh) if isinstance(v_nh, (int, float)) else None
            rd = float(v_rd) if isinstance(v_rd, (int, float)) else None
            snap = PersistedClauseSnapshot(
                doc_id=doc.doc_id,
                doc_role=doc.role,
                title=doc.title,
                clause_id=c.clause_id,
                heading=c.heading,
                section_type=c.section_type,
                scrubbed_text=c.text,
                ast_fingerprint=compute_clause_fingerprint(c),
                extracted_metrics=dict(m),
                table_rows=[list(r) for r in c.table_rows],
                notice_hours=nh if nh is not None else doc.notice_hours,
                full_report_days=rd,
                liability_cap_myr=doc.liability_cap_myr,
                foreign_seats=list(doc.foreign_seats),
                territorial_hints=list(doc.territorial_hints),
                shadow_trap_count=sh_cnt,
                narrow_trap_count=nr_cnt,
            )
            snaps.append(snap.model_dump(mode="json"))
    return snaps


def view_from_snapshots(record: DealRoomPacketRecord) -> RoundPacketView:
    """Reconstructs a RoundPacketView from persisted PII-scrubbed clause snapshots."""
    snaps = [PersistedClauseSnapshot.model_validate(s) for s in record.clause_snapshots]
    by_doc: dict[str, list[PersistedClauseSnapshot]] = {}
    for s in snaps:
        by_doc.setdefault(s.doc_id, []).append(s)
    docs: list[AnalyzedDealDoc] = []
    for doc_id, c_snaps in by_doc.items():
        joined = "\n".join(cs.scrubbed_text for cs in c_snaps)
        ast_graph, _ = build_contract_ast(
            document_id=doc_id, raw_text=joined or "[EMPTY]", token_style="vault"
        )
        for cn, cs in zip(ast_graph.clauses, c_snaps, strict=False):
            cn.extracted_metrics.update(cs.extracted_metrics)
            cn.table_rows = list(cs.table_rows)
        first = c_snaps[0]
        pii = PIIScrubSummary(
            original_length=len(joined),
            masked_text=joined,
            redaction_count=0,
            scrub_latency_ms=0.0,
        )
        docs.append(
            AnalyzedDealDoc(
                doc_id=doc_id,
                title=first.title or doc_id,
                role=first.doc_role,
                sanitized_text=joined,
                scrubbed_text=joined,
                ast_graph=ast_graph,
                notice_hours=first.notice_hours,
                territorial_hints=list(first.territorial_hints),
                foreign_seats=list(first.foreign_seats),
                liability_cap_myr=first.liability_cap_myr,
                table_amounts_myr=[],
                all_rm_amounts=[],
                defined_terms=[],
                pii_scrub=pii,
            )
        )
    dag = build_precedence_dag(docs) if len(docs) >= 2 else None
    return RoundPacketView(
        packet_id=record.packet_id,
        analyzed_docs=docs,
        snapshots=snaps,
        dag=dag,
        coherence_report=record.report,
    )
