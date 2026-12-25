"""Human-in-the-Loop (HITL) counsel adjudication ledger & PII-safe JSONL exporter."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from lexgraph_lah.config import settings
from lexgraph_lah.core.clock import today
from lexgraph_lah.core.rules import citations_known
from lexgraph_lah.graph.deontic_solver import normalize_regimes
from lexgraph_lah.middleware.pii_scrubber import scrub_malaysian_pii
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    default_attestation_ledger,
)
from lexgraph_lah.storage.sql import SQLAdapter

_RISK_BY_DECISION = {
    "REJECT_FALSE_POSITIVE": _d.RiskSeverity.LOW,
    "MODIFY_REDLINE": _d.RiskSeverity.MEDIUM,
    "ESCALATE_TO_COUNSEL": _d.RiskSeverity.MEDIUM,
}


def _scrub_opt(val: str | None) -> tuple[str | None, int]:
    if val is None:
        return None, 0
    s = scrub_malaysian_pii(val)
    return s.masked_text, s.redaction_count


class HITLReviewLedger:
    """Thread-safe, tenant-scoped SQLite WAL ledger for counsel HITL adjudications."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self._db_path = str(db_path or settings.hitl_db_path or ":memory:")
        self._sql = SQLAdapter("sqlite", db_path=self._db_path)
        self._lock, self._conn = self._sql.lock, self._sql.conn
        self._sql.ensure_schema(("hitl_reviews",))

    def clear(self) -> None:
        self._sql.delete_where("hitl_reviews")

    def close(self) -> None:
        self._sql.close()

    def record_review(
        self,
        req: _d.HITLReviewRequest,
        *,
        tenant_id: str = "default-tenant",
        reviewer_subject: str | None = None,
        ledger: AttestationLedger | None = None,
    ) -> _d.HITLReviewRecord:
        if (
            req.decision == "MODIFY_REDLINE"
            and not (req.counsel_modified_text or "").strip()
        ):
            raise ValueError(
                "MODIFY_REDLINE requires non-empty 'counsel_modified_text'."
            )
        cs, rs = (
            scrub_malaysian_pii(req.original_clause_text),
            scrub_malaysian_pii(req.rationale),
        )
        rec_t, rec_n = _scrub_opt(req.recommended_redline)
        mod_t, mod_n = _scrub_opt(req.counsel_modified_text)
        eff_d, eff_reg = (
            req.as_of_date or today(),
            normalize_regimes(req.regimes or ["ACT_709"]),
        )
        eff_risk = req.expected_overall_risk or _RISK_BY_DECISION.get(
            req.decision, _d.RiskSeverity.HIGH
        )
        rid = f"HITL-{uuid.uuid4().hex[:10].upper()}"
        reviewer = (
            req.reviewer_id or reviewer_subject or "counsel"
        ).strip() or "counsel"
        recorded_at, sorted_nids = (
            datetime.now(UTC).isoformat(),
            sorted(set(req.statutory_node_ids)),
        )
        canon = json.dumps(
            {
                "review_id": rid,
                "tenant_id": tenant_id,
                "audit_session_id": req.audit_session_id,
                "source_manifest_id": req.manifest_id,
                "document_id": req.document_id,
                "clause_id": req.clause_id,
                "decision": req.decision,
                "scrubbed_clause_text": cs.masked_text,
                "scrubbed_counsel_modified_text": mod_t,
                "scrubbed_rationale": rs.masked_text,
                "statutory_node_ids": sorted_nids,
                "regimes": eff_reg,
                "as_of_date": eff_d.isoformat(),
                "territorial_scope": req.territorial_scope,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        lrec = (ledger or default_attestation_ledger).record(
            _d.ComplianceAttestationManifest(
                document_id=f"{req.document_id}:{req.clause_id}:{rid}",
                input_doc_sha256=hashlib.sha256(canon.encode("utf-8")).hexdigest(),
                graph_state_hash=hashlib.sha256(
                    "|".join(sorted_nids).encode("utf-8")
                ).hexdigest(),
                as_of_date=eff_d,
                regimes=eff_reg,
                territorial_scope=req.territorial_scope
                or _d.TerritorialScope.ALL_MALAYSIA.value,
                is_verified_grounded=citations_known(sorted_nids),
                retry_count=0,
                estimated_cost_usd=0.0,
                estimated_cost_myr=0.0,
                total_tokens=0,
                model_used="hitl-counsel-adjudication",
                citation_span_ids=sorted_nids,
            )
        )
        rec = _d.HITLReviewRecord(
            review_id=rid,
            tenant_id=tenant_id,
            audit_session_id=req.audit_session_id,
            manifest_id=req.manifest_id,
            document_id=req.document_id,
            clause_id=req.clause_id,
            decision=req.decision,
            scrubbed_clause_text=cs.masked_text,
            scrubbed_recommended_redline=rec_t,
            scrubbed_counsel_modified_text=mod_t,
            scrubbed_rationale=rs.masked_text,
            pii_redaction_count=cs.redaction_count + rs.redaction_count + rec_n + mod_n,
            statutory_node_ids=list(dict.fromkeys(req.statutory_node_ids)),
            regimes=eff_reg,
            as_of_date=eff_d,
            territorial_scope=req.territorial_scope,
            expected_overall_risk=eff_risk,
            reviewer_id=reviewer,
            attestation_manifest_id=lrec.manifest_id,
            attestation_signature_b64=lrec.signature_b64,
            attestation_chain_hash=lrec.chain_hash,
            signing_key_id=lrec.signing_key_id,
            recorded_at=recorded_at,
        )
        with self._sql.tx():
            self._sql.execute(
                "INSERT INTO hitl_reviews (review_id, tenant_id, audit_session_id, manifest_id, recorded_at, payload_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    rec.review_id,
                    rec.tenant_id,
                    rec.audit_session_id,
                    rec.manifest_id,
                    rec.recorded_at,
                    rec.model_dump_json(),
                ),
            )
        return rec

    def list_reviews(self, *, tenant_id: str) -> list[_d.HITLReviewRecord]:
        rows = self._sql.fetchall(
            "SELECT payload_json FROM hitl_reviews WHERE tenant_id = ? ORDER BY recorded_at ASC, review_id ASC",
            (tenant_id,),
        )
        return [_d.HITLReviewRecord.model_validate_json(str(r[0])) for r in rows]

    def get_review(
        self, review_id: str, *, tenant_id: str
    ) -> _d.HITLReviewRecord | None:
        row = self._sql.fetchone(
            "SELECT payload_json FROM hitl_reviews WHERE review_id = ? AND tenant_id = ? LIMIT 1",
            (review_id, tenant_id),
        )
        return (
            _d.HITLReviewRecord.model_validate_json(str(row[0]))
            if row is not None
            else None
        )

    def export_golden_jsonl(self, *, tenant_id: str) -> str:
        """Export tenant-scoped PII-scrubbed HITL adjudications as deterministic JSONL."""
        lines: list[str] = []
        for r in self.list_reviews(tenant_id=tenant_id):
            rr = (
                r.scrubbed_counsel_modified_text
                if r.scrubbed_counsel_modified_text is not None
                else r.scrubbed_recommended_redline
            )
            payload: dict[str, Any] = {
                "case_id": r.review_id,
                "title": f"HITL {r.decision} - {r.document_id} ({r.clause_id})",
                "reference_date": r.as_of_date.isoformat(),
                "act_filter": None,
                "regimes": r.regimes,
                "territorial_scope": r.territorial_scope,
                "expect_abstained": False,
                "contract_text": scrub_malaysian_pii(
                    r.scrubbed_clause_text
                ).masked_text,
                "expected_overall_risk": r.expected_overall_risk.value,
                "expected_active_statute_ids": sorted(r.statutory_node_ids),
                "expected_clause_ids": [r.clause_id]
                if r.decision != "REJECT_FALSE_POSITIVE"
                else [],
                "hitl_metadata": {
                    "review_id": r.review_id,
                    "decision": r.decision,
                    "audit_session_id": r.audit_session_id,
                    "source_manifest_id": r.manifest_id,
                    "attestation_manifest_id": r.attestation_manifest_id,
                    "attestation_signature_b64": r.attestation_signature_b64,
                    "recommended_or_modified_redline": _scrub_opt(rr)[0],
                    "rationale": scrub_malaysian_pii(r.scrubbed_rationale).masked_text,
                    "recorded_at": r.recorded_at,
                },
            }
            lines.append(json.dumps(payload, sort_keys=True, ensure_ascii=False))
        return "\n".join(lines) + ("\n" if lines else "")


default_hitl_review_ledger = HITLReviewLedger()
