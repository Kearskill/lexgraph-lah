"""Zero-token QuantitativeExposureReport orchestrator with optional Ed25519 attestation."""

from __future__ import annotations

import hashlib
import time
from decimal import Decimal

from lexgraph_lah.compliance.sectors import applicable_regimes
from lexgraph_lah.core.rules import citations_known
from lexgraph_lah.exposure.cap_parser import parse_liability_cap
from lexgraph_lah.exposure.fx import quantize_myr, resolve_fx_rates
from lexgraph_lah.exposure.models import (
    ExposureCalculationRequest,
    QuantitativeExposureReport,
)
from lexgraph_lah.exposure.penalty_lattice import (
    compute_rule_of_78_overcharge,
    evaluate_penalty_lattice,
)
from lexgraph_lah.exposure.stamp_duty import calculate_stamp_duty
from lexgraph_lah.exposure.witnesses import (
    assess_lad_risk,
    build_cap_illusion_witnesses,
)
from lexgraph_lah.middleware.pii_scrubber import ReversiblePIIVault
from lexgraph_lah.schemas.domain import (
    ComplianceAttestationManifest,
    DocumentSecurityFinding,
)
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    compute_manifest_sha256,
)
from lexgraph_lah.security.doc_firewall import normalize_and_scan_unicode
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary

ZERO = Decimal("0.00")


def _canonical_graph_state_hash(
    tenant_id: str, as_of_iso: str, territory: str, regimes: list[str]
) -> str:
    parts = [tenant_id, as_of_iso, territory, *sorted(set(regimes))]
    framed = "".join(f"{len(p.encode('utf-8'))}:{p}|" for p in parts)
    return hashlib.sha256(framed.encode("utf-8")).hexdigest()


def solve_quantitative_exposure(
    req: ExposureCalculationRequest,
    *,
    ledger: AttestationLedger | None = None,
    tenant_id: str = "default-tenant",
) -> QuantitativeExposureReport:
    """Computes exact Decimal exposure, Act 378 duty, LAD risk, and CapIllusionWitness proofs."""
    started = time.perf_counter()
    u_findings: list[DocumentSecurityFinding] = []
    norm_text = normalize_and_scan_unicode(
        req.raw_text,
        source_format="text",
        location="exposure_solver",
        findings=u_findings,
        quarantined=[],
    )
    safe_text = ReversiblePIIVault().scrub(norm_text)[0] if req.scrub_pii else norm_text
    u_flags = sorted({str(f.category) for f in u_findings})

    rates, fx_src = resolve_fx_rates(req.fx_overrides)
    parsed = parse_liability_cap(
        safe_text,
        rates=rates,
        total_contract_value_myr=req.total_contract_value_myr,
        monthly_fee_myr=req.monthly_fee_myr,
        contract_term_months=req.contract_term_months,
    )
    overcharge_873 = req.act_873_overcharge_myr
    if overcharge_873 is None and (p78 := req.rule_of_78_params) is not None:
        overcharge_873 = compute_rule_of_78_overcharge(
            p78.principal_myr,
            p78.flat_rate_annual_pct,
            p78.tenure_months,
            p78.settlement_month,
        )
    # A company that runs no critical infrastructure cannot be fined for its incidents.
    regimes = req.regimes or applicable_regimes(
        safe_text, ("ACT_709", "ACT_854", "ACT_378")
    )
    penalties = evaluate_penalty_lattice(
        regimes=regimes,
        as_of_date=req.as_of_date,
        non_compliant_invoice_count=req.non_compliant_invoice_count,
        invoice_penalty_mode=req.invoice_penalty_mode,
        worldwide_turnover_myr=req.worldwide_turnover_myr,
        contract_value_myr=req.total_contract_value_myr,
    )
    principal_val = (
        req.principal_value_myr
        if req.principal_value_myr is not None
        else req.total_contract_value_myr
    )
    stamp = calculate_stamp_duty(
        instrument_type=req.instrument_type,
        principal_value_myr=principal_val,
        as_of_date=req.as_of_date,
        monthly_salary_myr=req.monthly_salary_myr,
        is_principal_security=req.is_principal_security,
        execution_date=req.execution_date,
        stamping_date=req.stamping_date,
        days_late=req.days_late,
        duty_paid_myr=req.duty_paid_myr,
        territorial_scope=req.territorial_scope,
    )
    statutory_ceiling = quantize_myr(
        sum(
            (
                p.active_fine_ceiling_myr
                for p in penalties
                if p.modality == "ACTIVE_STATUTE"
            ),
            ZERO,
        )
    )
    advisory_exposure = quantize_myr(
        sum(
            (
                p.advisory_fine_ceiling_myr
                for p in penalties
                if p.modality == "PRE_COMMENCEMENT_ADVISORY"
            ),
            ZERO,
        )
    )
    effective_cap = (
        parsed.carveout_supercap_myr
        if parsed.carveout_supercap_myr is not None
        else parsed.resolved_myr
    )
    is_uncapped = (
        effective_cap is None
        and not parsed.needs_contract_value
        and (statutory_ceiling > ZERO or req.total_contract_value_myr > ZERO)
    )
    unhedged_gap = (
        quantize_myr(max(ZERO, statutory_ceiling - effective_cap))
        if effective_cap is not None
        else ZERO
    )
    lad_risk = assess_lad_risk(
        parsed, tcv_myr=req.total_contract_value_myr, raw_text=safe_text
    )
    witnesses = build_cap_illusion_witnesses(
        parsed,
        penalties,
        effective_cap_myr=effective_cap,
        tcv_myr=req.total_contract_value_myr,
    )
    cited = [sid for p in penalties for sid in p.span_ids]
    verified = citations_known(cited)
    tel = compute_telemetry_summary(
        0, 0, (time.perf_counter() - started) * 1000.0, 0, verified
    )
    manifest_id: str | None = None
    if req.record_attestation and ledger is not None:
        manifest = ComplianceAttestationManifest(
            document_id=req.document_id,
            input_doc_sha256=hashlib.sha256(safe_text.encode("utf-8")).hexdigest(),
            graph_state_hash=_canonical_graph_state_hash(
                tenant_id,
                req.as_of_date.isoformat(),
                req.territorial_scope.value,
                regimes,
            ),
            as_of_date=req.as_of_date,
            regimes=[p.regime_code for p in penalties],
            territorial_scope=req.territorial_scope.value,
            is_verified_grounded=verified,
            trace_id=tel.trace_id,
            citation_span_ids=cited,
        )
        manifest.manifest_sha256 = compute_manifest_sha256(manifest)
        manifest_id = ledger.record(manifest, tel).manifest_id
    return QuantitativeExposureReport(
        document_id=req.document_id,
        as_of_date=req.as_of_date,
        territorial_scope=req.territorial_scope,
        is_uncapped_liability=is_uncapped,
        uncapped_statutory_exposure_myr=statutory_ceiling if is_uncapped else ZERO,
        unicode_security_flags=u_flags,
        contractual_cap_myr=parsed.resolved_myr,
        carveout_supercap_myr=parsed.carveout_supercap_myr,
        effective_cap_myr=effective_cap,
        statutory_fine_ceiling_myr=statutory_ceiling,
        advisory_exposure_myr=advisory_exposure,
        unhedged_exposure_gap_myr=unhedged_gap,
        fx_rates_used={k: str(v) for k, v in rates.items()},
        fx_source=fx_src,
        parsed_cap=parsed,
        regime_penalties=penalties,
        stamp_duty_assessment=stamp,
        credit_overcharge_myr=overcharge_873,
        act_136_s75_lad_risk=lad_risk,
        cap_illusion_witnesses=witnesses,
        manifest_id=manifest_id,
        telemetry=tel,
    )


__all__ = ["solve_quantitative_exposure"]
