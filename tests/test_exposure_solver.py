"""Unit & property tests for Phase 1 zero-token Decimal monetary, stamp duty & cap solver."""

from __future__ import annotations

from datetime import date
from decimal import Decimal

from hypothesis import given
from hypothesis import strategies as st

from lexgraph_lah.exposure import (
    ExposureCalculationRequest,
    RuleOf78Params,
    calculate_stamp_duty,
    compute_rule_of_78_overcharge,
    evaluate_penalty_lattice,
    solve_quantitative_exposure,
)
from lexgraph_lah.security.attestation_ledger import AttestationLedger
from lexgraph_lah.telemetry.cost_tracker import default_bnm_fx_provider


def test_bilingual_caps_fx_and_cap_illusion_witness() -> None:
    default_bnm_fx_provider.clear_cache()
    req = ExposureCalculationRequest(
        document_id="CAP-ILLUSION-01",
        raw_text=(
            "Clause 11.2 Liability Cap: Vendor aggregate liability including statutory fines and "
            "regulatory penalties shall not exceed USD 50,000. Personal data breach is capped within "
            "this limit."
        ),
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_709", "ACT_854", "ACT_758", "ACT_882", "MOSTI_AIGE"],
        total_contract_value_myr=Decimal("500000.00"),
        record_attestation=True,
    )
    ledger = AttestationLedger(db_path=":memory:")
    rep = solve_quantitative_exposure(req, ledger=ledger, tenant_id="tenant-alpha")

    assert rep.telemetry.total_tokens == 0
    assert rep.telemetry.estimated_cost_usd == 0.0
    assert rep.contractual_cap_myr == Decimal("220000.00")
    assert rep.parsed_cap.purports_to_cap_statutory_fines is True
    # Active: ACT_709 (1M) + ACT_854 (500k) + ACT_758 (10M) = 11,500,000.00; ACT_882 & MOSTI_AIGE = 0 active
    assert rep.statutory_fine_ceiling_myr == Decimal("11500000.00")
    assert rep.advisory_exposure_myr == Decimal("1000000.00")
    assert rep.unhedged_exposure_gap_myr == Decimal("11280000.00")
    types = {w.illusion_type for w in rep.cap_illusion_witnesses}
    assert {
        "UNWAIVABLE_STATUTORY_FINE_CAP",
        "DATA_BREACH_UNDER_CAPPED",
        "BANKING_SECRECY_UNDER_CAPPED",
        "CYBERSECURITY_UNDER_CAPPED",
    } <= types
    assert rep.manifest_id is not None


def test_bm_months_fees_supercap_and_carveouts() -> None:
    req = ExposureCalculationRequest(
        document_id="BM-SUPERCAP-01",
        raw_text=(
            "Klausa 9.1 Had Liabiliti: Liabiliti keseluruhan tidak melebihi yuran 12 bulan terdahulu. "
            "Had tambahan (super-cap) sebanyak 2x yuran terpakai bagi pelanggaran data peribadi dan kerahsiaan, "
            "dikecualikan daripada had asas, dengan kerugian turutan dikecualikan."
        ),
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_709"],
        total_contract_value_myr=Decimal("600000.00"),
        contract_term_months=12,
    )
    rep = solve_quantitative_exposure(req)
    assert rep.parsed_cap.cap_kind == "months_of_fees"
    assert rep.contractual_cap_myr == Decimal("600000.00")
    assert rep.carveout_supercap_myr == Decimal("1200000.00")
    assert rep.effective_cap_myr == Decimal("1200000.00")
    assert rep.parsed_cap.consequential_waiver is True
    assert "data_breach" in rep.parsed_cap.carveouts
    assert rep.unhedged_exposure_gap_myr == Decimal("0.00")
    assert rep.cap_illusion_witnesses == []


def test_temporal_penalty_lattice_boundaries_and_rule78() -> None:
    pre_a1727 = evaluate_penalty_lattice(
        regimes=["ACT_709", "ACT_866", "ACT_882", "ACT_53"],
        as_of_date=date(2024, 12, 31),
        non_compliant_invoice_count=3,
    )
    by_r = {e.regime_code: e for e in pre_a1727}
    assert by_r["ACT_709"].active_fine_ceiling_myr == Decimal("300000.00")
    assert by_r["ACT_866"].active_fine_ceiling_myr == Decimal("0.00")
    assert by_r["ACT_53"].active_fine_ceiling_myr == Decimal("0.00")
    assert by_r["ACT_882"].modality == "PRE_COMMENCEMENT_ADVISORY"
    assert by_r["ACT_882"].active_fine_ceiling_myr == Decimal("0.00")

    overcharge = compute_rule_of_78_overcharge(
        Decimal("24000.00"), Decimal("8.0"), 24, 6
    )
    assert overcharge > Decimal("0.00")

    rep = solve_quantitative_exposure(
        ExposureCalculationRequest(
            document_id="LATTICE-2026",
            raw_text="Clause 4: Liability capped at 50% of total contract value; RM 500 per incident.",
            as_of_date=date(2026, 9, 15),
            regimes=["ACT_712", "ACT_53", "ACT_873", "ACT_866"],
            total_contract_value_myr=Decimal("200000.00"),
            non_compliant_invoice_count=4,
            worldwide_turnover_myr=Decimal("5000000.00"),
            rule_of_78_params=RuleOf78Params(
                principal_myr=Decimal(24000),
                flat_rate_annual_pct=Decimal("8.0"),
                tenure_months=24,
                settlement_month=6,
            ),
        )
    )
    assert rep.contractual_cap_myr == Decimal("100000.00")
    assert rep.parsed_cap.per_incident_subcap_myr == Decimal("500.00")
    by_rep = {e.regime_code: e for e in rep.regime_penalties}
    assert by_rep["ACT_712"].active_fine_ceiling_myr == Decimal("500000.00")
    assert by_rep["ACT_53"].active_fine_ceiling_myr == Decimal("80000.00")
    assert by_rep["ACT_873"].active_fine_ceiling_myr == overcharge
    assert by_rep["ACT_866"].active_fine_ceiling_myr == Decimal("10000000.00")


def test_act378_stamp_duty_cutovers_s47a_and_act136_lad() -> None:
    emp_pre = calculate_stamp_duty(
        instrument_type="employment_contract",
        principal_value_myr=Decimal("2500.00"),
        monthly_salary_myr=Decimal("2500.00"),
        as_of_date=date(2025, 12, 31),
    )
    assert emp_pre.is_exempt is False
    assert emp_pre.base_duty_myr == Decimal("10.00")

    emp_post = calculate_stamp_duty(
        instrument_type="employment_contract",
        principal_value_myr=Decimal("3000.00"),
        monthly_salary_myr=Decimal("3000.00"),
        as_of_date=date(2026, 1, 1),
    )
    assert emp_post.is_exempt is True
    assert emp_post.base_duty_myr == Decimal("0.00")
    assert emp_post.inadmissible_s52 is False

    svc_late_3m = calculate_stamp_duty(
        instrument_type="service_agreement",
        principal_value_myr=Decimal("100500.00"),
        as_of_date=date(2026, 6, 1),
        execution_date=date(2026, 1, 1),
        stamping_date=date(2026, 3, 2),  # 60d from exec = 30d late after 30d SDSAS
    )
    # 101 blocks * RM 5 = RM 505.00; 10% = 50.50 (> RM 50 min)
    assert svc_late_3m.base_duty_myr == Decimal("505.00")
    assert svc_late_3m.penalty_bracket == "UP_TO_3_MONTHS"
    assert svc_late_3m.late_penalty_s47a_myr == Decimal("50.50")
    assert svc_late_3m.inadmissible_s52 is True

    svc_over_3m = calculate_stamp_duty(
        instrument_type="foreign_residential_transfer",
        principal_value_myr=Decimal("1000000.00"),
        as_of_date=date(2026, 9, 1),
        days_late=120,
    )
    assert svc_over_3m.base_duty_myr == Decimal("80000.00")
    assert svc_over_3m.penalty_bracket == "OVER_3_MONTHS"
    assert svc_over_3m.late_penalty_s47a_myr == Decimal("16000.00")
    assert svc_over_3m.total_payable_myr == Decimal("96000.00")

    lad_rep = solve_quantitative_exposure(
        ExposureCalculationRequest(
            document_id="LAD-RISK",
            raw_text=(
                "Clause 7 LAD: Vendor pays Liquidated Ascertained Damages of RM 2,000 per day "
                "capped at 25% of contract value as a penalty without proof of actual loss."
            ),
            as_of_date=date(2026, 9, 15),
            regimes=["ACT_378"],
            total_contract_value_myr=Decimal("100000.00"),
        )
    )
    assert lad_rep.act_136_s75_lad_risk.flagged is True
    assert lad_rep.act_136_s75_lad_risk.lad_daily_equivalent_myr == Decimal("2000.00")


@given(
    tcv_lo=st.integers(min_value=10_000, max_value=500_000),
    delta=st.integers(min_value=1, max_value=500_000),
    days_lo=st.integers(min_value=0, max_value=90),
    days_add=st.integers(min_value=0, max_value=200),
)
def test_decimal_cap_and_s47a_penalty_monotonicity(
    tcv_lo: int, delta: int, days_lo: int, days_add: int
) -> None:
    req_lo = ExposureCalculationRequest(
        document_id="PROP-1",
        raw_text="Liability capped at 25% of total contract value.",
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_709"],
        total_contract_value_myr=Decimal(tcv_lo),
    )
    req_hi = req_lo.model_copy(
        update={"total_contract_value_myr": Decimal(tcv_lo + delta)}
    )
    r_lo = solve_quantitative_exposure(req_lo)
    r_hi = solve_quantitative_exposure(req_hi)
    assert r_lo.contractual_cap_myr is not None
    assert r_hi.contractual_cap_myr is not None
    assert r_hi.contractual_cap_myr >= r_lo.contractual_cap_myr
    assert r_lo.unhedged_exposure_gap_myr == max(
        Decimal("0.00"),
        r_lo.statutory_fine_ceiling_myr - r_lo.effective_cap_myr,  # type: ignore[operator]
    )

    s_lo = calculate_stamp_duty(
        instrument_type="service_agreement",
        principal_value_myr=Decimal(tcv_lo),
        as_of_date=date(2026, 9, 15),
        days_late=days_lo,
    )
    s_hi = calculate_stamp_duty(
        instrument_type="service_agreement",
        principal_value_myr=Decimal(tcv_lo),
        as_of_date=date(2026, 9, 15),
        days_late=days_lo + days_add,
    )
    assert s_hi.late_penalty_s47a_myr >= s_lo.late_penalty_s47a_myr


def test_exposure_edge_boundaries_fx_weekly_lad_and_pre2026() -> None:
    # Exact RM 1,000 service agreement block boundary & s.47A minimum RM 50 / RM 100 floors
    s_exact = calculate_stamp_duty(
        instrument_type="service_agreement",
        principal_value_myr=Decimal("1000.00"),
        as_of_date=date(2026, 9, 15),
        days_late=90,
    )
    assert s_exact.base_duty_myr == Decimal("5.00")
    assert s_exact.penalty_bracket == "UP_TO_3_MONTHS"
    assert s_exact.late_penalty_s47a_myr == Decimal("50.00")

    s_over = calculate_stamp_duty(
        instrument_type="service_agreement",
        principal_value_myr=Decimal("1000.01"),
        as_of_date=date(2026, 9, 15),
        days_late=91,
    )
    assert s_over.base_duty_myr == Decimal("10.00")
    assert s_over.penalty_bracket == "OVER_3_MONTHS"
    assert s_over.late_penalty_s47a_myr == Decimal("100.00")

    cg_non_p = calculate_stamp_duty(
        instrument_type="corporate_guarantee",
        principal_value_myr=Decimal("500000.00"),
        as_of_date=date(2026, 9, 15),
        is_principal_security=False,
    )
    assert cg_non_p.base_duty_myr == Decimal("10.00")

    cg_p = calculate_stamp_duty(
        instrument_type="corporate_guarantee",
        principal_value_myr=Decimal("2000.00"),
        as_of_date=date(2026, 9, 15),
        is_principal_security=True,
    )
    assert cg_p.base_duty_myr == Decimal("10.00")

    mot_pre = calculate_stamp_duty(
        instrument_type="foreign_residential_transfer",
        principal_value_myr=Decimal("1200000.00"),
        as_of_date=date(2025, 12, 31),
    )
    # 100k*1% + 400k*2% + 500k*3% + 200k*4% = 1k + 8k + 15k + 8k = 32,000.00
    assert mot_pre.base_duty_myr == Decimal("32000.00")

    rep_wk = solve_quantitative_exposure(
        ExposureCalculationRequest(
            document_id="WEEKLY-FX-UNCAPPED",
            raw_text=(
                "Uncapped liability. Liquidated Ascertained Damages of SGD 7,000 per week "
                "capped at 10% of contract value."
            ),
            as_of_date=date(2026, 9, 15),
            regimes=["ACT_709", "CYBERCRIMES_BILL_2026", "MOSTI_AIGE"],
            total_contract_value_myr=Decimal("100000.00"),
            fx_overrides={"SGD": Decimal("3.50")},
        )
    )
    assert rep_wk.parsed_cap.cap_kind == "uncapped"
    assert rep_wk.fx_source == "override"
    assert rep_wk.act_136_s75_lad_risk.lad_daily_equivalent_myr == Decimal("3500.00")
    assert rep_wk.act_136_s75_lad_risk.flagged is True
    by_reg = {p.regime_code: p for p in rep_wk.regime_penalties}
    assert by_reg["CYBERCRIMES_BILL_2026"].modality == "PRE_COMMENCEMENT_ADVISORY"
    assert by_reg["CYBERCRIMES_BILL_2026"].active_fine_ceiling_myr == Decimal("0.00")
    assert by_reg["MOSTI_AIGE"].modality == "VOLUNTARY_GUIDELINE"
    assert by_reg["MOSTI_AIGE"].active_fine_ceiling_myr == Decimal("0.00")
