"""Tests for beneficial ownership (Companies Act 2016, Division 8A) and the size of modules."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.graph.deontic_solver import (
    ALL_SUPPORTED_REGIMES,
    DeonticEnvelopeResolver,
)
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.schemas.domain import TerritorialScope

_V13_NEW_PY_FILES = (
    "src/lexgraph_lah/graph/bo_statutes_data.py",
    "src/lexgraph_lah/graph/cybercrimes_statutes.py",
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


def test_hidden_owners_late_lodging_and_short_records_are_reported() -> None:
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
    as_of = date(2026, 12, 7)
    env = DeonticEnvelopeResolver(store).resolve(
        ["ACT_777_BO"], as_of, TerritorialScope.ALL_MALAYSIA
    )
    findings = evaluate_fiscal_aige_clauses(
        ast_graph=ast_g, envelope=env, as_of_date=as_of, store=store
    )
    assert {f.category for f in findings} >= {
        "Beneficial Owner Not Disclosed",
        "Beneficial Ownership Change Lodged After 14 Days",
        "Beneficial Ownership Records Kept Under Seven Years",
    }
    assert all(f.deontic_modality != "PRE_COMMENCEMENT_ADVISORY" for f in findings)
