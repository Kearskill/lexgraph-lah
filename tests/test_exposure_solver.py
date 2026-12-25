"""Unit & property tests for Phase 1 zero-token Decimal monetary, stamp duty & cap solver."""

from __future__ import annotations

from datetime import date
from decimal import Decimal

import pytest
from hypothesis import given
from hypothesis import strategies as st

from lexgraph_lah.exposure import (
    ExposureCalculationRequest,
    LADRiskAssessment,
    ParsedLiabilityCap,
    RegimePenaltyEntry,
    RuleOf78Params,
    calculate_stamp_duty,
    compute_rule_of_78_overcharge,
    evaluate_penalty_lattice,
    solve_quantitative_exposure,
)
from lexgraph_lah.exposure.stamp_duty import (
    _is_waived,
    _late_penalty,
    _months_after,
)
from lexgraph_lah.exposure.witnesses import (
    assess_lad_risk,
    build_cap_illusion_witnesses,
)
from lexgraph_lah.schemas.domain import TerritorialScope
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
    assert rep.advisory_exposure_myr == Decimal("1500000.00")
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
    # Large businesses had to issue e-invoices from August 2024: three are missing.
    assert by_r["ACT_53"].active_fine_ceiling_myr == Decimal("60000.00")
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
    # What a customer was overcharged is money to give back, not a fine.
    assert by_rep["ACT_873"].active_fine_ceiling_myr == Decimal("5000000.00")
    assert rep.credit_overcharge_myr == overcharge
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
        stamping_date=date(2026, 3, 2),  # 60 days after signing: 30 days late
    )
    # 0.1 % of RM100,500; the penalty is RM50 or 10 %, whichever is higher.
    assert svc_late_3m.base_duty_myr == Decimal("100.50")
    assert svc_late_3m.penalty_bracket == "UP_TO_3_MONTHS"
    assert svc_late_3m.late_penalty_s47a_myr == Decimal("50.00")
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
    # Service agreements cost at least RM10; late stamping at least RM50, then RM100.
    s_exact = calculate_stamp_duty(
        instrument_type="service_agreement",
        principal_value_myr=Decimal("1000.00"),
        as_of_date=date(2026, 9, 15),
        days_late=90,
    )
    assert s_exact.base_duty_myr == Decimal("10.00")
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
    # Foreign buyers paid a flat 4 % in 2024 and 2025: 8 % only applies since 2026.
    assert mot_pre.base_duty_myr == Decimal("48000.00")

    rep_wk = solve_quantitative_exposure(
        ExposureCalculationRequest(
            document_id="WEEKLY-FX-UNCAPPED",
            raw_text=(
                "Uncapped liability. Liquidated Ascertained Damages of SGD 7,000 per week "
                "capped at 10% of contract value."
            ),
            as_of_date=date(2026, 9, 15),
            regimes=["ACT_709", "ACT_889", "MOSTI_AIGE"],
            total_contract_value_myr=Decimal("100000.00"),
            fx_overrides={"SGD": Decimal("3.50")},
        )
    )
    assert rep_wk.parsed_cap.cap_kind == "uncapped"
    assert rep_wk.fx_source == "override"
    assert rep_wk.act_136_s75_lad_risk.lad_daily_equivalent_myr == Decimal("3500.00")
    assert rep_wk.act_136_s75_lad_risk.flagged is True
    by_reg = {p.regime_code: p for p in rep_wk.regime_penalties}
    assert by_reg["ACT_889"].modality == "PRE_COMMENCEMENT_ADVISORY"
    assert by_reg["ACT_889"].active_fine_ceiling_myr == Decimal("0.00")
    assert by_reg["MOSTI_AIGE"].modality == "VOLUNTARY_GUIDELINE"
    assert by_reg["MOSTI_AIGE"].active_fine_ceiling_myr == Decimal("0.00")


def test_mutation_killing_stamp_duty_and_witness_boundaries() -> None:
    # Partial duty_paid_myr, days_late=0 vs 1, exempt+late, execution_date without stamping_date
    sd_partial = calculate_stamp_duty(
        instrument_type="service_agreement",
        principal_value_myr=Decimal("20000.00"),
        as_of_date=date(2026, 9, 15),
        duty_paid_myr=Decimal("5.00"),
        days_late=1,
    )
    assert sd_partial.base_duty_myr == Decimal("20.00")
    assert sd_partial.deficient_duty_myr == Decimal("15.00")
    assert sd_partial.late_penalty_s47a_myr == Decimal("50.00")
    assert sd_partial.inadmissible_s52 is True

    sd_paid_full = calculate_stamp_duty(
        instrument_type="service_agreement",
        principal_value_myr=Decimal("0.00"),
        as_of_date=date(2026, 9, 15),
        duty_paid_myr=Decimal("10.00"),
        days_late=60,
        execution_date=date(2026, 5, 1),
        stamping_date=None,
    )
    assert sd_paid_full.base_duty_myr == Decimal("10.00")
    assert sd_paid_full.deficient_duty_myr == Decimal("0.00")
    assert sd_paid_full.days_late == 60
    assert sd_paid_full.late_penalty_s47a_myr == Decimal("0.00")
    assert sd_paid_full.inadmissible_s52 is False

    sd_exec_only = calculate_stamp_duty(
        instrument_type="service_agreement",
        principal_value_myr=Decimal("2000.00"),
        as_of_date=date(2026, 9, 15),
        execution_date=date(2026, 5, 1),
        stamping_date=None,
        days_late=None,
    )
    assert sd_exec_only.days_late == 0
    assert sd_exec_only.late_penalty_s47a_myr == Decimal("0.00")

    sd_timely = calculate_stamp_duty(
        instrument_type="service_agreement",
        principal_value_myr=Decimal("2000.00"),
        as_of_date=date(2026, 9, 15),
        execution_date=date(2026, 1, 1),
        stamping_date=date(2026, 1, 20),
    )
    assert sd_timely.days_late == 0
    assert sd_timely.late_penalty_s47a_myr == Decimal("0.00")

    sd_exempt_late = calculate_stamp_duty(
        instrument_type="employment_contract",
        principal_value_myr=Decimal("2500.00"),
        monthly_salary_myr=Decimal("3000.00"),
        as_of_date=date(2026, 1, 1),
        days_late=120,
    )
    assert sd_exempt_late.is_exempt is True
    assert sd_exempt_late.late_penalty_s47a_myr == Decimal("0.00")
    assert sd_exempt_late.inadmissible_s52 is False

    # The first day of self-assessment, a guarantee without an amount, the 4 % rate of 2025
    cg0 = calculate_stamp_duty(
        instrument_type="corporate_guarantee",
        principal_value_myr=Decimal("0.00"),
        as_of_date=date(2026, 1, 1),
        is_principal_security=True,
    )
    assert cg0.base_duty_myr == Decimal("10.00")

    fr_cutover = calculate_stamp_duty(
        instrument_type="foreign_residential_transfer",
        principal_value_myr=Decimal("100000.00"),
        as_of_date=date(2026, 1, 1),
    )
    assert fr_cutover.base_duty_myr == Decimal("8000.00")
    assert fr_cutover.late_penalty_s47a_myr == Decimal("0.00")
    assert fr_cutover.total_payable_myr == Decimal("8000.00")
    assert (
        "Stamp Act 1949 [Act 378] ss 35A and 36 (since 1 January 2026)"
        in fr_cutover.statutory_citations
    )

    mot_1m = calculate_stamp_duty(
        instrument_type="foreign_residential_transfer",
        principal_value_myr=Decimal("1000000.00"),
        as_of_date=date(2025, 12, 31),
    )
    assert mot_1m.base_duty_myr == Decimal("40000.00")

    # LAD boundaries & witness exact cap equality vs 0.01 shortfall
    lad_tcv0 = assess_lad_risk(
        ParsedLiabilityCap(
            lad_rate_myr=Decimal("700.00"),
            lad_period="weekly",
            lad_cap_myr=Decimal("5000.00"),
        ),
        tcv_myr=Decimal("0.00"),
        raw_text="normal damages",
    )
    assert lad_tcv0.flagged is False
    assert lad_tcv0.lad_cap_pct_of_tcv is None
    assert lad_tcv0.lad_daily_equivalent_myr == Decimal("100.00")
    assert lad_tcv0.rationale == "Nothing found that points to a penalty."

    lad_exact = assess_lad_risk(
        ParsedLiabilityCap(
            lad_rate_myr=Decimal("500.00"),
            lad_period="daily",
            lad_cap_pct=Decimal("15.00"),
        ),
        tcv_myr=Decimal("100000.00"),
        raw_text="standard liquidated damages",
    )
    assert lad_exact.flagged is False
    assert (
        assess_lad_risk(
            ParsedLiabilityCap(),
            tcv_myr=Decimal("100000.00"),
            raw_text="paid as a penalty",
        ).flagged
        is True
    )
    # Section 75 asks for no proof of loss, and most contracts say "not as a penalty".
    for ordinary in (
        "payable without proof of actual loss",
        "payable as a genuine pre-estimate of loss and not as a penalty",
    ):
        assert not assess_lad_risk(
            ParsedLiabilityCap(),
            tcv_myr=Decimal("100000.00"),
            raw_text=ordinary,
        ).flagged

    act709_only = [
        RegimePenaltyEntry(
            regime_code="ACT_709",
            statute_citation="Act 709 s. 9",
            modality="ACTIVE_STATUTE",
            active_fine_ceiling_myr=Decimal("1000000.00"),
        ),
        RegimePenaltyEntry(
            regime_code="ACT_882",
            statute_citation="Act 882",
            modality="PRE_COMMENCEMENT_ADVISORY",
            active_fine_ceiling_myr=Decimal("0.00"),
            advisory_fine_ceiling_myr=Decimal("500000.00"),
        ),
        RegimePenaltyEntry(
            regime_code="ACT_53",
            statute_citation="Act 53",
            modality="ACTIVE_STATUTE",
            active_fine_ceiling_myr=Decimal("0.00"),
        ),
    ]
    assert (
        build_cap_illusion_witnesses(
            ParsedLiabilityCap(purports_to_cap_statutory_fines=False),
            act709_only,
            effective_cap_myr=Decimal("1000000.00"),
        )
        == []
    )
    assert (
        build_cap_illusion_witnesses(
            ParsedLiabilityCap(purports_to_cap_statutory_fines=True),
            [
                RegimePenaltyEntry(
                    regime_code="ACT_882",
                    statute_citation="Act 882",
                    modality="PRE_COMMENCEMENT_ADVISORY",
                    active_fine_ceiling_myr=Decimal("500000.00"),
                )
            ],
            effective_cap_myr=Decimal("100.00"),
        )
        == []
    )
    assert (
        build_cap_illusion_witnesses(
            ParsedLiabilityCap(purports_to_cap_statutory_fines=True),
            [],
            effective_cap_myr=Decimal("100.00"),
        )
        == []
    )
    w_gap = build_cap_illusion_witnesses(
        ParsedLiabilityCap(purports_to_cap_statutory_fines=True, clause_ref="Cl.9"),
        act709_only,
        effective_cap_myr=Decimal("200000.00"),
    )
    assert {w.illusion_type for w in w_gap} == {
        "UNWAIVABLE_STATUTORY_FINE_CAP",
        "DATA_BREACH_UNDER_CAPPED",
    }
    assert w_gap[0].shortfall_myr == Decimal("800000.00")
    assert w_gap[1].shortfall_myr == Decimal("800000.00")
    assert isinstance(lad_tcv0, LADRiskAssessment)

    # Uncapped witness boundaries (tcv_myr=0 & no active fines => empty; tcv_myr>0 => GENERAL)
    assert (
        build_cap_illusion_witnesses(
            ParsedLiabilityCap(clause_ref="Cl.1"),
            [],
            effective_cap_myr=None,
            tcv_myr=Decimal("0.00"),
        )
        == []
    )
    w_gen = build_cap_illusion_witnesses(
        ParsedLiabilityCap(clause_ref="Cl.1"),
        [],
        effective_cap_myr=None,
        tcv_myr=Decimal("100.00"),
    )
    assert len(w_gen) == 1
    assert w_gen[0].illusion_type == "UNCAPPED_CONTRACTUAL_EXPOSURE"
    assert w_gen[0].regime_code == "GENERAL"

    # Foreign buyers of homes in 2025: a flat 4 %
    mot_0 = calculate_stamp_duty(
        instrument_type="foreign_residential_transfer",
        principal_value_myr=Decimal("0.00"),
        as_of_date=date(2025, 12, 31),
    )
    assert mot_0.base_duty_myr == Decimal("0.00")
    mot_100k = calculate_stamp_duty(
        instrument_type="foreign_residential_transfer",
        principal_value_myr=Decimal("100000.00"),
        as_of_date=date(2025, 12, 31),
    )
    assert mot_100k.base_duty_myr == Decimal("4000.00")
    mot_1m = calculate_stamp_duty(
        instrument_type="foreign_residential_transfer",
        principal_value_myr=Decimal("1000000.00"),
        as_of_date=date(2025, 12, 31),
    )
    assert mot_1m.base_duty_myr == Decimal("40000.00")


def test_a_cap_in_per_cent_needs_the_contract_value() -> None:
    text = "The Supplier's total liability shall not exceed 100% of the Contract Value."
    unknown = solve_quantitative_exposure(ExposureCalculationRequest(raw_text=text))
    assert unknown.effective_cap_myr is None
    assert not unknown.is_uncapped_liability
    assert unknown.cap_illusion_witnesses == []

    known = solve_quantitative_exposure(
        ExposureCalculationRequest(
            raw_text=text, total_contract_value_myr=Decimal(200000)
        )
    )
    assert known.effective_cap_myr == Decimal("200000.00")
    assert "RM200,000" in known.cap_illusion_witnesses[0].proof_summary_en


@pytest.mark.parametrize(
    ("text", "laws"),
    [
        ("The Supplier hosts the website.", {"ACT_709"}),
        (
            "The Supplier runs national critical information infrastructure.",
            {"ACT_709", "ACT_854"},
        ),
    ],
)
def test_fines_count_only_for_laws_that_fit_the_contract(
    text: str, laws: set[str]
) -> None:
    report = solve_quantitative_exposure(ExposureCalculationRequest(raw_text=text))
    assert {p.regime_code for p in report.regime_penalties} == laws


@pytest.mark.parametrize(
    ("start", "months", "end"),
    [
        (date(2025, 1, 31), 1, date(2025, 2, 28)),
        (date(2025, 10, 15), 3, date(2026, 1, 15)),
        (date(2025, 8, 31), 3, date(2025, 11, 30)),
        (date(2025, 9, 30), 3, date(2025, 12, 30)),
    ],
)
def test_months_follow_the_calendar(start: date, months: int, end: date) -> None:
    assert _months_after(start, months) == end


@pytest.mark.parametrize(
    ("days", "stamped", "due", "penalty", "bracket"),
    [
        (92, date(2025, 1, 1), date(2024, 10, 1), "1000.00", "UP_TO_3_MONTHS"),
        (93, date(2025, 1, 2), date(2024, 10, 1), "2000.00", "OVER_3_MONTHS"),
        (90, date(2025, 6, 1), None, "1000.00", "UP_TO_3_MONTHS"),
        (91, date(2025, 6, 1), None, "2000.00", "OVER_3_MONTHS"),
        (90, date(2024, 12, 31), None, "500.00", "UP_TO_3_MONTHS"),
        (180, date(2024, 12, 31), None, "1000.00", "OVER_3_MONTHS"),
        (181, date(2024, 12, 31), None, "2000.00", "OVER_3_MONTHS"),
    ],
)
def test_the_late_penalty_changes_on_the_exact_day(
    days: int, stamped: date, due: date | None, penalty: str, bracket: str
) -> None:
    found = _late_penalty(Decimal("10000.00"), days, stamped=stamped, due=due)
    assert found == (Decimal(penalty), bracket)


def test_the_waiver_covers_its_first_and_last_days() -> None:
    first, last = date(2026, 1, 1), date(2026, 12, 31)
    assert _is_waived(date(2023, 1, 1), first)
    assert _is_waived(date(2025, 12, 31), last)
    assert not _is_waived(date(2022, 12, 31), first)
    assert not _is_waived(date(2026, 1, 1), first)
    assert not _is_waived(date(2025, 12, 31), date(2025, 12, 31))
    assert not _is_waived(date(2025, 12, 31), date(2027, 1, 1))
    assert not _is_waived(None, first)


def test_an_assessment_cites_only_what_applies_to_it() -> None:
    def assess(day: date, scope: TerritorialScope, paid: str) -> str:
        found = calculate_stamp_duty(
            instrument_type="service_agreement",
            principal_value_myr=Decimal("100000.00"),
            as_of_date=day,
            execution_date=day,
            duty_paid_myr=Decimal(paid),
            territorial_scope=scope,
        )
        return " ".join((*found.statutory_citations, *found.notes))

    everywhere, labuan = TerritorialScope.ALL_MALAYSIA, TerritorialScope.LABUAN
    before = assess(date(2025, 12, 31), everywhere, "0")
    assert "35A" not in before
    assert "Labuan" not in before
    assert "s. 52" in before
    assert "35A" in assess(date(2026, 1, 1), everywhere, "0")
    assert "Labuan" in assess(date(2026, 1, 1), labuan, "0")
    assert "s. 52" not in assess(date(2026, 1, 1), everywhere, "100.00")
