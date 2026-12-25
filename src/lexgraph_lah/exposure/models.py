"""Pydantic domain models for zero-token Decimal monetary, stamp duty & cap exposure solving."""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, Field

from lexgraph_lah.core.clock import today
from lexgraph_lah.schemas.domain import TelemetrySummary, TerritorialScope

CurrencyCode = Literal["MYR", "USD", "SGD", "EUR", "GBP"]
InstrumentType = Literal[
    "service_agreement",
    "employment_contract",
    "corporate_guarantee",
    "foreign_residential_transfer",
    "general_agreement",
]


class RuleOf78Params(BaseModel):
    """Parameters for Act 873 Rule-of-78 vs actuarial interest overcharge."""

    principal_myr: Decimal = Field(..., gt=Decimal(0))
    flat_rate_annual_pct: Decimal = Field(..., ge=Decimal(0))
    tenure_months: int = Field(..., ge=2, le=120)
    settlement_month: int = Field(..., ge=1, le=119)


class ParsedLiabilityCap(BaseModel):
    """Bilingual AST extraction of contractual liability cap, carve-outs, and LAD."""

    cap_kind: Literal[
        "fixed_amount", "pct_of_tcv", "months_of_fees", "uncapped", "none"
    ] = "none"
    raw_amount: Decimal | None = None
    currency: CurrencyCode = "MYR"
    percentage: Decimal | None = None
    months: int | None = None
    resolved_myr: Decimal | None = None
    per_incident_subcap_myr: Decimal | None = None
    consequential_waiver: bool = False
    carveouts: list[str] = Field(default_factory=list)
    carveout_supercap_myr: Decimal | None = None
    purports_to_cap_statutory_fines: bool = False
    lad_rate_myr: Decimal | None = None
    lad_period: Literal["daily", "weekly", "none"] = "none"
    lad_cap_myr: Decimal | None = None
    lad_cap_pct: Decimal | None = None
    clause_ref: str = ""
    source_quote: str = ""

    @property
    def needs_contract_value(self) -> bool:
        """Whether the cap is a share of a contract value or fee that nobody gave."""
        return self.resolved_myr is None and self.cap_kind in {
            "pct_of_tcv",
            "months_of_fees",
        }


class RegimePenaltyEntry(BaseModel):
    """Statutory penalty ceiling & modality evaluated point-in-time as of `as_of_date`."""

    regime_code: str
    statute_citation: str
    modality: Literal[
        "ACTIVE_STATUTE", "PRE_COMMENCEMENT_ADVISORY", "VOLUNTARY_GUIDELINE"
    ]
    active_fine_ceiling_myr: Decimal
    advisory_fine_ceiling_myr: Decimal = Decimal("0.00")
    multiplier_applied: int = 1
    computation_note: str = ""
    span_ids: list[str] = Field(default_factory=list)


class StampDutyAssessment(BaseModel):
    """Stamp duty on an instrument, the late penalty (s. 47A), and whether a court may read it (s. 52)."""

    instrument_type: InstrumentType
    as_of_date: date
    execution_date: date | None = None
    stamping_date: date | None = None
    principal_value_myr: Decimal
    monthly_salary_myr: Decimal | None = None
    is_exempt: bool = False
    exemption_reason: str = ""
    base_duty_myr: Decimal
    duty_paid_myr: Decimal = Decimal("0.00")
    deficient_duty_myr: Decimal
    days_late: int = 0
    penalty_bracket: Literal["NONE", "UP_TO_3_MONTHS", "OVER_3_MONTHS"] = "NONE"
    late_penalty_s47a_myr: Decimal = Decimal("0.00")
    total_payable_myr: Decimal
    inadmissible_s52: bool = False
    notes: list[str] = Field(default_factory=list)
    statutory_citations: list[str] = Field(default_factory=list)


class CapIllusionWitness(BaseModel):
    """Minimal mathematical witness proving a cap purports to cap unwaivable/under-capped exposure."""

    witness_id: str
    illusion_type: Literal[
        "UNWAIVABLE_STATUTORY_FINE_CAP",
        "DATA_BREACH_UNDER_CAPPED",
        "BANKING_SECRECY_UNDER_CAPPED",
        "CYBERSECURITY_UNDER_CAPPED",
        "CARVEOUT_MISSING",
        "UNCAPPED_CONTRACTUAL_EXPOSURE",
    ]
    regime_code: str
    clause_ref: str
    contractual_cap_myr: Decimal
    statutory_ceiling_myr: Decimal
    shortfall_myr: Decimal
    proof_summary_en: str
    proof_summary_bm: str
    statutory_citation: str


class LADRiskAssessment(BaseModel):
    """Contracts Act 1950 [Act 136] s. 75 punitive LAD assessment."""

    flagged: bool = False
    lad_daily_equivalent_myr: Decimal | None = None
    lad_cap_pct_of_tcv: Decimal | None = None
    rationale: str = ""
    citation: str = "Contracts Act 1950 [Act 136] s. 75"


class ExposureCalculationRequest(BaseModel):
    """Input payload for zero-token symbolic quantitative exposure calculation."""

    document_id: str = "EXPOSURE-DOC-001"
    raw_text: str = ""
    as_of_date: date = Field(default_factory=today)
    territorial_scope: TerritorialScope = TerritorialScope.ALL_MALAYSIA
    scrub_pii: bool = True
    # None named: the PDPA, the Stamp Act and, if the text concerns critical
    # infrastructure, the Cyber Security Act.
    regimes: list[str] = Field(default_factory=list)
    total_contract_value_myr: Decimal = Decimal("0.00")
    monthly_fee_myr: Decimal | None = None
    contract_term_months: int = Field(default=12, ge=1)
    instrument_type: InstrumentType = "service_agreement"
    principal_value_myr: Decimal | None = None
    monthly_salary_myr: Decimal | None = None
    is_principal_security: bool = False
    execution_date: date | None = None
    stamping_date: date | None = None
    days_late: int | None = None
    duty_paid_myr: Decimal = Decimal("0.00")
    non_compliant_invoice_count: int = Field(default=0, ge=0)
    invoice_penalty_mode: Literal["min", "max"] = "max"
    worldwide_turnover_myr: Decimal | None = None
    act_873_overcharge_myr: Decimal | None = None
    rule_of_78_params: RuleOf78Params | None = None
    fx_overrides: dict[str, Decimal] | None = None
    record_attestation: bool = False


class QuantitativeExposureReport(BaseModel):
    """Complete deterministic MYR quantitative exposure, stamp duty & CapIllusionWitness report."""

    document_id: str
    as_of_date: date
    territorial_scope: TerritorialScope = TerritorialScope.ALL_MALAYSIA
    is_uncapped_liability: bool = False
    uncapped_statutory_exposure_myr: Decimal = Decimal("0.00")
    unicode_security_flags: list[str] = Field(default_factory=list)
    contractual_cap_myr: Decimal | None = None
    carveout_supercap_myr: Decimal | None = None
    effective_cap_myr: Decimal | None = None
    statutory_fine_ceiling_myr: Decimal
    advisory_exposure_myr: Decimal = Decimal("0.00")
    unhedged_exposure_gap_myr: Decimal
    fx_rates_used: dict[str, str] = Field(default_factory=dict)
    fx_source: str = "fallback"
    parsed_cap: ParsedLiabilityCap
    regime_penalties: list[RegimePenaltyEntry] = Field(default_factory=list)
    stamp_duty_assessment: StampDutyAssessment
    # Interest charged above the reducing balance by the Rule of 78. It is not a fine.
    credit_overcharge_myr: Decimal | None = None
    act_136_s75_lad_risk: LADRiskAssessment
    cap_illusion_witnesses: list[CapIllusionWitness] = Field(default_factory=list)
    manifest_id: str | None = None
    telemetry: TelemetrySummary
