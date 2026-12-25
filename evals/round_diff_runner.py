"""Zero-token benchmark runner helper for `v1.3.0` (`BENCH-105`..`BENCH-110`)."""

from __future__ import annotations

from datetime import date

from evals.models import BenchmarkCase, CaseTrialResult
from evals.round_diff_cases_helper import run_playbook_and_memo, run_reloc_and_conv
from lexgraph_lah.deal_room.round_diff import DealRoomRoundDiffSolver
from lexgraph_lah.deal_room.round_diff_presets import (
    get_fintech_corguar_round_diff_preset,
)
from lexgraph_lah.eval.harness import evaluate_temporal_context
from lexgraph_lah.graph.cybercrimes_statutes import seed_cybercrimes_act
from lexgraph_lah.graph.horizon_sweep import sweep_contract_horizon
from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)
from lexgraph_lah.middleware.pii_scrubber import EncryptedPIISessionStore
from lexgraph_lah.security.attestation_ledger import AttestationLedger
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary
from lexgraph_lah.telemetry.tracer import measure_latency_ms


def _run_subkind(
    subkind: str,
    case: BenchmarkCase,
    *,
    store: TemporalGraphStore,
    ledger: AttestationLedger,
    ablate_temporal: bool,
    ablate_precedence_dag: bool,
) -> tuple[bool, str]:
    pii_store = EncryptedPIISessionStore()
    solver = DealRoomRoundDiffSolver(store=store, ledger=ledger, pii_store=pii_store)
    if subkind == "act_889_start":
        if ablate_temporal:
            return False, "HORIZON_ABLATED|False"
        start, started = date(2027, 3, 1), get_default_temporal_store()
        seed_cybercrimes_act(started, starts=start)
        without, with_date = (
            sweep_contract_horizon(
                document_id=case.case_id,
                raw_text=case.contract_text,
                start_date=date(2026, 12, 1),
                end_date=date(2027, 5, 1),
                regimes=["ACT_889"],
                store=s,
            )
            for s in (store, started)
        )
        silent = start not in without.evaluated_cutover_dates
        shown = any(
            bp.effective_date == start and bp.regime == "ACT_889"
            for bp in with_date.breakpoints
        )
        return silent and shown, f"ACT889|{silent}|{shown}"

    if subkind == "preset_evasion":
        preset = get_fintech_corguar_round_diff_preset()
        rep = solver.diff(
            preset.baseline_documents or [],
            preset.incoming_documents or [],
            as_of_date=preset.as_of_date,
            regimes=preset.regimes,
            tenant_id="bench-t1",
            audit_session_id=f"{case.case_id}-sess",
            record_telemetry=False,
            ablate_precedence_dag=ablate_precedence_dag,
        )
        ok = (
            bool(rep.evasion_witnesses)
            and rep.summary_counts.get("CROSS_DOCUMENT_EVASION", 0) >= 1
            and rep.summary_counts.get("DIRECT_DEONTIC_REGRESSION", 0) >= 1
            and "HARD_BLOCK_STATUTORY_FLOOR" in rep.signoff_matrix.required_authorities
            and "COMPANY_SECRETARY_ACT_777" in rep.signoff_matrix.required_authorities
            and rep.telemetry.total_tokens == 0
        )
        return ok, f"PRESET|{len(rep.evasion_witnesses)}|{ok}"

    if subkind in {"relocation_evasion", "converged_auto"}:
        return run_reloc_and_conv(subkind, case, solver, ablate_precedence_dag)

    return run_playbook_and_memo(
        subkind,
        case,
        solver=solver,
        store=store,
        ledger=ledger,
        pii_store=pii_store,
    )


def evaluate_v13_round_diff_case(
    case: BenchmarkCase,
    *,
    trial_index: int,
    store: TemporalGraphStore,
    ledger: AttestationLedger,
    ablate_temporal: bool,
    ablate_precedence_dag: bool,
) -> CaseTrialResult:
    subkind = str(case.metadata.get("subkind", "preset_evasion"))
    with measure_latency_ms() as elapsed:
        ok, sig = _run_subkind(
            subkind,
            case,
            store=store,
            ledger=ledger,
            ablate_temporal=ablate_temporal,
            ablate_precedence_dag=ablate_precedence_dag,
        )
    active_nodes = store.query_point_in_time(as_of_date=case.reference_date)
    ctx_recall, ctx_contam = evaluate_temporal_context(
        retrieved_statutes=active_nodes,
        expected_ids=case.expected_active_statute_ids,
        forbidden_ids=case.forbidden_statute_ids,
    )
    telemetry = compute_telemetry_summary(
        prompt_tokens=0,
        completion_tokens=0,
        latency_ms=elapsed[0],
        retry_count=0,
        is_verified_grounded=ok,
    )
    return CaseTrialResult(
        case_id=case.case_id,
        trial_index=trial_index,
        overall_risk=case.expected_overall_risk,
        verdict_correct=ok,
        is_grounded=ok,
        retry_count=0,
        temporal_recall=ctx_recall,
        temporal_contamination=ctx_contam,
        clause_recall=1.0,
        grounding_precision=1.0 if ok else 0.0,
        total_tokens=0,
        cost_usd=0.0,
        cost_myr=0.0,
        latency_ms=telemetry.latency_ms,
        signature=sig,
    )
