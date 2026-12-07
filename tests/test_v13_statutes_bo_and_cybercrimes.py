"""Unit & structural LOC tests for Act 777 Div. 8A (Act A1701) & Cybercrimes Bill 2026."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from lexgraph_lah.compliance.bo_metrics import compute_ebos_deadline_s54
from lexgraph_lah.compliance.bo_scanner import evaluate_bo_clauses
from lexgraph_lah.compliance.cybercrimes_scanner import evaluate_cybercrimes_clauses
from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.graph.deontic_solver import (
    ALL_SUPPORTED_REGIMES,
    DeonticEnvelopeResolver,
)
from lexgraph_lah.graph.horizon_sweep import sweep_contract_horizon
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.schemas.domain import RiskSeverity, TerritorialScope

_V13_NEW_PY_FILES = (
    "src/lexgraph_lah/graph/bo_statutes_data.py",
    "src/lexgraph_lah/graph/bo_guidelines_data.py",
    "src/lexgraph_lah/graph/bo_statutes.py",
    "src/lexgraph_lah/graph/cybercrimes_statutes_data.py",
    "src/lexgraph_lah/graph/cybercrimes_statutes.py",
    "src/lexgraph_lah/compliance/bo_metrics.py",
    "src/lexgraph_lah/compliance/bo_scanner.py",
    "src/lexgraph_lah/compliance/cybercrimes_scanner.py",
    "src/lexgraph_lah/deal_room/round_diff_models.py",
    "src/lexgraph_lah/deal_room/round_diff_snapshots.py",
    "src/lexgraph_lah/deal_room/round_diff_io.py",
    "src/lexgraph_lah/deal_room/concession_margins.py",
    "src/lexgraph_lah/deal_room/signoff_gate.py",
    "src/lexgraph_lah/deal_room/round_diff_analysis.py",
    "src/lexgraph_lah/deal_room/round_diff_evasion.py",
    "src/lexgraph_lah/deal_room/round_diff_delta_helpers.py",
    "src/lexgraph_lah/deal_room/round_diff_deltas.py",
    "src/lexgraph_lah/deal_room/round_diff_report.py",
    "src/lexgraph_lah/deal_room/round_diff.py",
    "src/lexgraph_lah/deal_room/round_diff_presets.py",
    "src/lexgraph_lah/drafting/signoff_memo_helpers.py",
    "src/lexgraph_lah/drafting/signoff_memo_builder.py",
    "src/lexgraph_lah/drafting/signoff_memo.py",
    "src/lexgraph_lah/api/round_diff_multipart.py",
    "src/lexgraph_lah/api/signoff_routes.py",
    "src/lexgraph_lah/api/round_diff_routes.py",
    "src/lexgraph_lah/cli/diff_rounds_formatters.py",
    "src/lexgraph_lah/cli/diff_rounds_cli.py",
    "src/lexgraph_lah/mcp/round_diff_schemas.py",
    "src/lexgraph_lah/mcp/round_diff_tools.py",
    "evals/scenarios_v13.py",
    "evals/round_diff_cases_helper.py",
    "evals/round_diff_runner.py",
    "tests/test_v13_statutes_bo_and_cybercrimes.py",
    "tests/test_v13_round_diff_and_signoff.py",
    "tests/test_v13_api_memo.py",
    "tests/test_v13_cli_mcp.py",
    "tests/property/test_round_diff_properties.py",
)


def test_v13_new_modules_under_200_loc() -> None:
    root = Path(__file__).resolve().parent.parent
    assert len(ALL_SUPPORTED_REGIMES) == 26
    for rel in _V13_NEW_PY_FILES:
        p = root / rel
        assert p.is_file(), f"Missing v1.3.0 module: {rel}"
        loc = len(p.read_text(encoding="utf-8").splitlines())
        assert loc < 200, f"{rel} has {loc} LOC (must be < 200)"


def test_act_777_bo_graph_and_bilingual_alignment() -> None:
    store = get_default_temporal_store()
    bo_nodes = (
        "ACT-777-SEC-60A-V1",
        "ACT-777-SEC-60B-1-V1",
        "ACT-777-SEC-60B-5-V1",
        "ACT-777-SEC-60C-V1",
        "ACT-777-SEC-60D-V1",
        "ACT-777-SEC-60E-V1",
        "SSM-BO-GUIDELINES-2025-V1",
        "SSM-PD-7-2021-REV2026-V1",
    )
    for nid in bo_nodes:
        assert nid in store.nodes
        pair = store.get_bilingual_pair(
            nid, include_divergence=True, as_of_date=date(2026, 12, 7)
        )
        assert pair is not None and pair.divergence_report is not None
        assert pair.divergence_report.alignment_status == "ALIGNED"
        assert pair.divergence_report.has_divergence is False


def test_act_777_bo_scanner_table_nominee_and_s54_holiday_rollover() -> None:
    store = get_default_temporal_store()
    text = (
        "Clause 4 Guarantee: Guarantor acts as corporate nominee shareholder and need not disclose "
        "natural-person beneficial owners; SSM e-BOS lodgement extends to 45 days and retention is 2 years.\n"
        "| Shareholder | Equity % | Ultimate Natural Person |\n"
        "| Apex Nominees Ltd | 25% | Withheld |\n"
    )
    ast_g, _ = build_contract_ast(
        document_id="BO-TST", raw_text=text, token_style="vault"
    )
    findings = evaluate_bo_clauses(
        ast_graph=ast_g,
        as_of_date=date(2026, 12, 7),
        regimes={"ACT_777_BO"},
        store=store,
        doc_role="CORPORATE_GUARANTEE",
    )
    cats = " | ".join(f.category for f in findings)
    assert "Nominee Shield" in cats
    assert "14-Day Lodgement" in cats
    assert "7-Year" in cats
    assert all(f.deontic_modality != "PRE_COMMENCEMENT_ADVISORY" for f in findings)
    # Act 388 s. 54 rollover: 2026-12-06 + 14d = Sunday 2026-12-20 -> Monday 2026-12-21
    due_info = compute_ebos_deadline_s54(date(2026, 12, 6))
    assert (
        due_info["rolled_over"] is True
        and due_info["effective_due_date"] == "2026-12-21"
    )


def test_cybercrimes_2026_pre_vs_post_repeal_and_horizon_and_aige() -> None:
    store = get_default_temporal_store()
    text = (
        "Clause 6 Access: Vendor personnel may delegate and share MyDigital ID credentials, "
        "purge all digital logs immediately, and deploy generative AI model decisions without human oversight."
    )
    ast_g, _ = build_contract_ast(
        document_id="CYB-TST", raw_text=text, token_style="vault"
    )

    pre = evaluate_cybercrimes_clauses(
        ast_graph=ast_g,
        as_of_date=date(2026, 12, 7),
        regimes={"CYBERCRIMES_BILL_2026"},
        store=store,
    )
    assert pre and all(
        f.is_pre_commencement_advisory
        and f.deontic_modality == "PRE_COMMENCEMENT_ADVISORY"
        for f in pre
    )
    pre_ids = {
        n.node_id for n in store.query_point_in_time(as_of_date=date(2026, 12, 7))
    }
    assert "ACT-563-SEC-3-V1" in pre_ids and "CYBER-2026-CL-18-V1" not in pre_ids

    post = evaluate_cybercrimes_clauses(
        ast_graph=ast_g,
        as_of_date=date(2027, 4, 1),
        regimes={"CYBERCRIMES_BILL_2026"},
        store=store,
    )
    assert post and all(
        not f.is_pre_commencement_advisory and f.severity == RiskSeverity.CRITICAL
        for f in post
        if "MyDigital ID" in f.category
    )
    post_ids = {
        n.node_id for n in store.query_point_in_time(as_of_date=date(2027, 4, 1))
    }
    assert "ACT-563-SEC-3-V1" not in post_ids and "CYBER-2026-CL-18-V1" in post_ids

    horizon = sweep_contract_horizon(
        document_id="CYB-HORIZON",
        raw_text=text,
        ast_graph=ast_g,
        start_date=date(2026, 12, 1),
        end_date=date(2027, 5, 1),
        regimes=["CYBERCRIMES_BILL_2026"],
        store=store,
    )
    assert date(2027, 3, 1) in horizon.evaluated_cutover_dates
    assert (not horizon.is_horizon_clean) and any(
        bp.effective_date == date(2027, 3, 1) for bp in horizon.breakpoints
    )

    env = DeonticEnvelopeResolver(store).resolve(
        ["MOSTI_AIGE", "CYBERCRIMES_BILL_2026"],
        date(2026, 12, 7),
        TerritorialScope.ALL_MALAYSIA,
    )
    comb = evaluate_fiscal_aige_clauses(
        ast_graph=ast_g, envelope=env, as_of_date=date(2026, 12, 7), store=store
    )
    assert any(
        f.is_voluntary_guideline and f.deontic_modality == "VOLUNTARY_GUIDELINE"
        for f in comb
    )
    assert any(
        f.is_pre_commencement_advisory
        and f.deontic_modality == "PRE_COMMENCEMENT_ADVISORY"
        for f in comb
    )
