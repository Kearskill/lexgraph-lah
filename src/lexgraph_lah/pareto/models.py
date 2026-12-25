"""Pydantic v2 schemas for Z3 Pareto multi-issue contract negotiation synthesis."""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, Field

from lexgraph_lah.core.clock import today
from lexgraph_lah.schemas.domain import TelemetrySummary, TerritorialScope

ParetoProfile = Literal[
    "DEFENSIVE_COUNSEL",
    "COMMERCIAL_BALANCED",
    "FAST_CLOSE_MINIMUM_FLOOR",
]


class NegotiationIssueBounds(BaseModel):
    """Exact Decimal/integer negotiation vector across 7 Malaysian contract issues."""

    liability_cap_myr: Decimal = Field(..., ge=Decimal("0.00"))
    supercap_multiplier: Decimal = Field(default=Decimal("1.00"), ge=Decimal("1.00"))
    vendor_incident_notice_minutes: int = Field(..., ge=1, le=43200)
    lad_daily_rate_bps: int = Field(default=25, ge=0, le=1000)
    lad_cap_pct_tcv: Decimal = Field(
        default=Decimal("10.00"), ge=Decimal("0.00"), le=Decimal("100.00")
    )
    audit_notice_days: int = Field(default=14, ge=0, le=365)
    data_retention_post_termination_days: int = Field(default=30, ge=0, le=3650)
    locked_issues: list[str] = Field(default_factory=list)


class ParetoSynthesisRequest(BaseModel):
    """Request payload for zero-token Z3 Pareto counter-offer synthesis."""

    document_id: str = "PARETO-DOC-001"
    raw_text: str = ""
    as_of_date: date = Field(default_factory=today)
    # Empty means the PDPA and the rules of the sectors that the text mentions.
    regimes: list[str] = Field(default_factory=list)
    territorial_scope: TerritorialScope = TerritorialScope.ALL_MALAYSIA
    # None means not given: RM1,000,000 is used and `assumptions` says so.
    total_contract_value_myr: Decimal | None = Field(default=None, ge=Decimal("0.00"))
    counterparty_proposal: NegotiationIssueBounds | None = None
    counsel_ideal: NegotiationIssueBounds | None = None
    use_tenant_playbook: bool = True
    tenant_id: str = "default-tenant"
    compile_docx: bool = False


class CounterOfferPackage(BaseModel):
    """Single Pareto-optimal compliant counter-offer with bilingual EN/BM clauses."""

    profile: ParetoProfile
    terms: NegotiationIssueBounds
    effective_supercap_myr: Decimal
    l1_concession_from_counterparty: Decimal
    statutory_margin_summary: dict[str, str] = Field(default_factory=dict)
    clause_en: str
    clause_bm: str
    statutory_citations: list[str] = Field(default_factory=list)


class ParetoUnfeasibleCore(BaseModel):
    """Minimal Z3 unsat_core identifying statutory provisions blocking locked demands."""

    is_unsat: bool = True
    blocking_constraint_ids: list[str] = Field(default_factory=list)
    blocking_statute_node_ids: list[str] = Field(default_factory=list)
    explanation_en: str
    explanation_bm: str


class ParetoFrontierReport(BaseModel):
    """Complete deterministic Z3 Pareto synthesis report ($0.00 USD / 0 LLM tokens)."""

    document_id: str
    as_of_date: date
    regimes: list[str]
    territorial_scope: TerritorialScope
    status: Literal["FEASIBLE", "UNSAT_STATUTORY_CONFLICT"]
    statutory_floors: dict[str, str] = Field(default_factory=dict)
    # Figures that neither the request nor the text gave
    assumptions: list[str] = Field(default_factory=list)
    packages: list[CounterOfferPackage] = Field(default_factory=list)
    unsat_core: ParetoUnfeasibleCore | None = None
    docx_base64: str | None = None
    telemetry: TelemetrySummary
