"""Symbolic monetary, Act 378 stamp duty & liability-cap exposure solver package."""

from __future__ import annotations

from lexgraph_lah.exposure.cap_parser import parse_liability_cap
from lexgraph_lah.exposure.fx import convert_to_myr, quantize_myr, resolve_fx_rates
from lexgraph_lah.exposure.models import (
    CapIllusionWitness,
    CurrencyCode,
    ExposureCalculationRequest,
    InstrumentType,
    LADRiskAssessment,
    ParsedLiabilityCap,
    QuantitativeExposureReport,
    RegimePenaltyEntry,
    RuleOf78Params,
    StampDutyAssessment,
)
from lexgraph_lah.exposure.penalty_lattice import (
    compute_rule_of_78_overcharge,
    evaluate_penalty_lattice,
)
from lexgraph_lah.exposure.solver import solve_quantitative_exposure
from lexgraph_lah.exposure.stamp_duty import calculate_stamp_duty

__all__ = [
    "CapIllusionWitness",
    "CurrencyCode",
    "ExposureCalculationRequest",
    "InstrumentType",
    "LADRiskAssessment",
    "ParsedLiabilityCap",
    "QuantitativeExposureReport",
    "RegimePenaltyEntry",
    "RuleOf78Params",
    "StampDutyAssessment",
    "calculate_stamp_duty",
    "compute_rule_of_78_overcharge",
    "convert_to_myr",
    "evaluate_penalty_lattice",
    "parse_liability_cap",
    "quantize_myr",
    "resolve_fx_rates",
    "solve_quantitative_exposure",
]
