"""Pydantic output models for .xlsx schedule auditing."""

from __future__ import annotations

from datetime import date

from pydantic import BaseModel, Field

from lexgraph_lah.exposure.models import QuantitativeExposureReport
from lexgraph_lah.schemas.domain import (
    ContractASTGraph,
    DocumentSecurityFinding,
    PIIScrubSummary,
)


class XlsxScheduleFinding(BaseModel):
    """One problem found in a schedule, and what the person responsible should do."""

    rule_id: str
    regime: str
    severity: str
    sheet: str
    row: int
    summary: str
    action: str = ""
    statute_ids: list[str] = Field(default_factory=list)


class XlsxAuditReport(BaseModel):
    """Full pre-AST firewall, formula-evaluated schedule, PII scrub, and exposure report."""

    document_id: str
    as_of_date: date
    regimes_evaluated: list[str]
    audit_session_id: str
    firewall_passed: bool
    security_findings: list[DocumentSecurityFinding] = Field(default_factory=list)
    schedule_findings: list[XlsxScheduleFinding] = Field(default_factory=list)
    evaluated_sheets: dict[str, list[list[str]]] = Field(default_factory=dict)
    ast_graph: ContractASTGraph
    pii_scrub: PIIScrubSummary
    exposure_report: QuantitativeExposureReport


class XlsxReviewMetadata(BaseModel):
    """What a review copy is, with its Ed25519 signature receipt."""

    document_id: str
    output_sha256: str
    manifest_id: str
    signature_b64: str
    chain_hash: str
    findings_count: int
    source_values_unchanged: bool
