"""Shared Pydantic evaluation models for golden benchmarks and 6-way ablations."""

from __future__ import annotations

from datetime import date
from typing import Any, Literal

from pydantic import BaseModel, Field

from lexgraph_lah.schemas.domain import ClauseAudit, RiskSeverity


class BenchmarkCase(BaseModel):
    """Structured compliance benchmark case for determinism and FinOps evaluation."""

    case_id: str
    title: str
    reference_date: date
    act_filter: str | None = "Personal Data Protection Act 2010"
    regimes: list[str] | None = None
    territorial_scope: str | None = None
    expect_abstained: bool = False
    expect_pii_redactions_min: int = 0
    expected_pii_tokens_absent: list[str] = Field(default_factory=list)
    check_kind: Literal[
        "langgraph",
        "territorial_rerank",
        "lineage_diff",
        "bilingual_divergence",
        "ooxml_quarantine",
        "bilingual_ipi",
        "sabah_peninsular_deontic",
        "sarawak_labuan_deontic",
        "portfolio_blast_radius",
        "attestation_and_neon",
        "act378_sdsas_2026",
        "act53_myinvois_2026",
        "aige_bnm_outsourcing",
        "counterparty_docx_redline",
        "sla_cascade_playbook",
        "lexpack_cache_finops",
        "counter_docx_roundtrip",
        "playbook_floor_guardrail",
        "act872_act882_statutes",
        "deal_room_coherence",
        "act877_insolvency",
        "regulatory_filing_pack",
        "hitl_golden",
        "commercial_statute_ast",
        "deal_room_scenario",
        "deal_room_round_diff",
        "omnibus_addendum_ooxml",
        "deontic_lattice_case",
        "retrieval_abstention",
        "unicode_firewall_case",
        "v2_exposure_cap",
        "v2_stamp_duty",
        "v2_xlsx_engine",
        "v2_obligation_runtime",
        "v2_lsp_server",
        "v21_pareto",
        "v21_myinvois",
        "v21_automaton",
        "v21_merkle_lsp",
    ] = "langgraph"
    contract_text: str
    expected_overall_risk: RiskSeverity
    expected_active_statute_ids: set[str]
    forbidden_statute_ids: set[str] = Field(default_factory=set)
    expected_clause_ids: set[str] = Field(default_factory=set)
    mock_attempts: list[tuple[list[ClauseAudit], int, int]] = Field(
        default_factory=list
    )
    metadata: dict[str, Any] = Field(default_factory=dict)


class CaseTrialResult(BaseModel):
    case_id: str
    trial_index: int
    overall_risk: RiskSeverity
    verdict_correct: bool
    is_grounded: bool
    retry_count: int
    temporal_recall: float
    temporal_contamination: float
    clause_recall: float
    grounding_precision: float
    total_tokens: int
    cost_usd: float
    cost_myr: float
    latency_ms: float
    signature: str
    abstained: bool = False
    expected_abstained: bool = False
    citation_hallucinations_rejected: int = 0
    recovered_after_retry: bool = False


class BenchmarkSummary(BaseModel):
    mode: str
    total_cases: int
    trials_per_case: int
    total_runs: int
    determinism_consistency_pct: float
    verdict_accuracy_pct: float
    verbatim_grounding_pct: float
    temporal_recall_pct: float
    temporal_contamination_pct: float
    latency_p50_ms: float
    latency_p95_ms: float
    mean_tokens_per_audit: float
    mean_cost_usd: float
    mean_cost_myr: float
    total_cost_usd: float
    total_cost_myr: float
    cross_trial_verdict_stability_pct: float = 100.0
    counterfactual_retry_recovery_rate_pct: float = 100.0
    citation_hallucination_rejection_count: int = 0
    abstention_precision_pct: float = 100.0
    fx_rate_used: float = 4.40
    fx_rate_source: str = "fallback"
    suite: str = "canonical"
    calibration_report: dict[str, Any] | None = None
    ablation_report: dict[str, Any] | None = None
    results_artifact_path: str | None = None
    case_results: list[CaseTrialResult] = Field(default_factory=list)
