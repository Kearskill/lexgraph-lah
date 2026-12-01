"""Comprehensive unit & integration tests for Epic 4 CLI Suite, SARIF 2.1.0 & JUnit."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from lxml import etree

from lexgraph_lah.cli import build_sarif_210_log, run_cli_audit
from lexgraph_lah.drafting import validate_ooxml_package
from lexgraph_lah.main import main as root_main
from lexgraph_lah.schemas.domain import TerritorialScope


def test_cli_audit_sarif_fixes_logical_locations_baseline_and_junit(
    tmp_path: Path,
) -> None:
    contract_v1 = tmp_path / "vendor_msa.txt"
    contract_v1.write_text(
        (
            "SEC-8.1 Statutory Exclusion: Data Processor bears zero statutory liability.\n"
            "SEC-8.2 Breach Notice: Notify Client within 10 days of incident discovery.\n"
        ),
        encoding="utf-8",
    )

    baseline_sarif = tmp_path / "baseline.sarif"
    code1, sarif1_str = run_cli_audit(
        paths=[str(contract_v1)],
        as_of_date=__import__("datetime").date(2026, 3, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regimes=["ACT_709"],
        output_format="sarif",
        output_path=baseline_sarif,
        persona="rakyat",
        fail_on="BREACH",
    )
    assert code1 == 1
    sarif1 = json.loads(sarif1_str)
    run0 = sarif1["runs"][0]
    assert run0["tool"]["driver"]["semanticVersion"] == "1.0.0"
    assert len(run0["results"]) >= 2
    first_res = run0["results"][0]
    assert first_res["locations"][0]["logicalLocations"][0]["kind"] == "clause"
    assert first_res["fixes"][0]["artifactChanges"][0]["replacements"][0][
        "insertedContent"
    ]["text"]
    assert "clauseRuleFingerprint/v1" in first_res["partialFingerprints"]

    # Re-running with --baseline-sarif suppresses existing baseline findings -> exit 0!
    code_base, sarif_suppressed_str = run_cli_audit(
        paths=[str(contract_v1)],
        as_of_date=__import__("datetime").date(2026, 3, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regimes=["ACT_709"],
        output_format="sarif",
        baseline_sarif=baseline_sarif,
        fail_on="BREACH",
    )
    assert code_base == 0
    sarif_sup = json.loads(sarif_suppressed_str)
    assert sarif_sup["runs"][0]["results"] == []
    assert (
        sarif_sup["runs"][0]["invocations"][0]["properties"][
            "baseline_suppressed_count"
        ]
        >= 2
    )

    # Adding a brand-new regression on top of baseline only surfaces the new regression!
    contract_v2 = tmp_path / "vendor_dpa.txt"
    contract_v2.write_text(
        "SEC-9.1 Competition Violation: Reseller shall not resell below fixed resale price RM 200.\n",
        encoding="utf-8",
    )
    code_new, sarif_new_str = run_cli_audit(
        paths=[str(tmp_path)],
        as_of_date=__import__("datetime").date(2026, 3, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regimes=["ACT_709", "ACT_712"],
        output_format="sarif",
        baseline_sarif=baseline_sarif,
        fail_on="BREACH",
    )
    assert code_new == 1
    sarif_new = json.loads(sarif_new_str)
    assert len(sarif_new["runs"][0]["results"]) == 1
    assert "ACT-712" in sarif_new["runs"][0]["results"][0]["ruleId"]

    # JUnit XML format well-formedness & failure count
    junit_path = tmp_path / "report.junit.xml"
    code_junit, junit_str = run_cli_audit(
        paths=[str(contract_v1)],
        as_of_date=__import__("datetime").date(2026, 3, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regimes=["ACT_709"],
        output_format="junit",
        output_path=junit_path,
        fail_on="BREACH",
    )
    assert code_junit == 1
    root_xml = etree.fromstring(junit_str.encode("utf-8"))
    ts = root_xml.find("testsuite")
    assert ts is not None
    assert int(ts.get("failures", "0")) >= 2


def test_cli_subcommands_deal_room_diff_statute_regpack_and_bare_server(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    deal_dir = tmp_path / "deal"
    deal_dir.mkdir()
    (deal_dir / "msa.txt").write_text(
        "MSA Clause 1 Order of Precedence: MSA prevails over DPA and SLA. Cap RM 200,000. Seat: Delaware.",
        encoding="utf-8",
    )
    (deal_dir / "dpa.txt").write_text(
        "DPA Clause 2: Act 709 RM 1,000,000 liability; 1h BNM RMiT alert. Seat: Peninsular Malaysia.",
        encoding="utf-8",
    )
    addendum_out = tmp_path / "omnibus.docx"
    sarif_out = tmp_path / "dealroom.sarif"

    with pytest.raises(SystemExit) as e1:
        root_main(
            [
                "deal-room",
                str(deal_dir),
                "--packet-id",
                "CLI-DR-TEST",
                "--as-of",
                "2026-09-15",
                "--regimes",
                "ACT_709,BNM_RMIT",
                "--format",
                "sarif",
                "--output",
                str(sarif_out),
                "--compile-addendum",
                str(addendum_out),
                "--fail-on",
                "BREACH",
            ]
        )
    assert e1.value.code == 1
    assert sarif_out.is_file()
    assert addendum_out.is_file()
    assert validate_ooxml_package(addendum_out.read_bytes())["valid_ooxml"] is True

    # diff-statute subcommand
    diff_out = tmp_path / "diff.json"
    with pytest.raises(SystemExit) as e2:
        root_main(
            [
                "diff-statute",
                "--act",
                "PDPA-2010-SEC-9-V1",
                "--from",
                "2020-01-01",
                "--to",
                "2026-03-15",
                "--format",
                "json",
                "--output",
                str(diff_out),
            ]
        )
    assert e2.value.code == 0
    diff_json = json.loads(diff_out.read_text(encoding="utf-8"))
    assert diff_json["changed_count"] == 1
    assert diff_json["llm_tokens"] == 0

    # regulatory-pack subcommand
    docx_out = tmp_path / "regpack.docx"
    with pytest.raises(SystemExit) as e3:
        root_main(
            [
                "regulatory-pack",
                "--doc-id",
                "CLI-REG-EP4",
                "--discovery",
                "2026-03-15T10:00:00+08:00",
                "--format",
                "docx",
                "--output",
                str(docx_out),
            ]
        )
    assert e3.value.code == 0
    reg_stdout = json.loads(capsys.readouterr().out)
    assert reg_stdout["llm_tokens"] == 0
    assert docx_out.is_file()
    assert validate_ooxml_package(docx_out.read_bytes())["valid_ooxml"] is True

    # Bare invocation preserves launching uvicorn FastAPI server
    with (
        patch("lexgraph_lah.main.telemetry_registry.init_otel") as mock_otel,
        patch("lexgraph_lah.main.uvicorn.run") as mock_uvicorn,
    ):
        root_main([])
        mock_otel.assert_called_once()
        mock_uvicorn.assert_called_once()
    assert callable(build_sarif_210_log)


def test_github_composite_action_yml_valid_and_complete() -> None:
    action_path = Path(".github/actions/lexgraph-contract-gate/action.yml")
    assert action_path.is_file()
    parsed = yaml.safe_load(action_path.read_text(encoding="utf-8"))
    assert parsed["name"] == "LexGraph-Lah Contract-as-Code Gate"
    assert parsed["runs"]["using"] == "composite"
    assert {
        "paths",
        "mode",
        "as-of",
        "fail-on",
        "baseline-sarif",
        "junit-output",
    } <= set(parsed["inputs"].keys())
    assert {"exit-code", "sarif-path", "junit-path"} <= set(parsed["outputs"].keys())
