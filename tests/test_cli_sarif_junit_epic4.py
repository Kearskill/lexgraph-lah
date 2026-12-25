"""Comprehensive unit & integration tests for Epic 4 CLI Suite, SARIF 2.1.0 & JUnit."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from lxml import etree

from lexgraph_lah import __version__
from lexgraph_lah.cli import build_sarif_210_log, run_cli_audit
from lexgraph_lah.cli.commands import SUBCOMMAND_HANDLERS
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
    assert run0["tool"]["driver"]["semanticVersion"] == "2.1.0"
    assert len(run0["results"]) >= 2
    first_res = run0["results"][0]
    assert first_res["locations"][0]["logicalLocations"][0]["kind"] == "clause"
    assert "clauseRuleFingerprint/v1" in first_res["partialFingerprints"]
    # A fix changes the words that are a problem, not the whole line.
    late = next(r for r in run0["results"] if "SEC-8.2" in r["message"]["text"])
    (change,) = late["fixes"][0]["artifactChanges"][0]["replacements"]
    line = contract_v1.read_text(encoding="utf-8").split("\n")[1]
    region = change["deletedRegion"]
    assert (region["startLine"], region["endLine"]) == (2, 2)
    assert line[region["startColumn"] - 1 : region["endColumn"] - 1] == "10 days"
    assert change["insertedContent"]["text"] == "24 hours"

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
        "DPA Clause 2: Act 709 RM 1,000,000 liability; 2h BNM incident notice. Seat: Peninsular Malaysia.",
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


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["--help"], "\n  ".join(["commands:", *SUBCOMMAND_HANDLERS])),
        (["--version"], f"lexgraph-lah {__version__}"),
        *(([c, "--help"], f"usage: lexgraph-lah {c}") for c in SUBCOMMAND_HANDLERS),
    ],
)
def test_every_cli_command_runs_instead_of_starting_the_server(
    argv: list[str], expected: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with (
        patch("lexgraph_lah.main.uvicorn.run") as server,
        pytest.raises(SystemExit) as exit_info,
    ):
        root_main(argv)
    assert exit_info.value.code == 0
    assert expected in capsys.readouterr().out
    server.assert_not_called()


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["audti"], "unknown command 'audti'"),
        (["audit", "missing.txt"], "missing.txt"),
        (["audit", "."], "No .docx, .pdf or .txt contracts found"),
    ],
)
def test_cli_usage_errors_exit_2(
    argv: list[str],
    message: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    with (
        patch("lexgraph_lah.main.uvicorn.run") as server,
        pytest.raises(SystemExit) as exit_info,
    ):
        root_main(argv)
    assert exit_info.value.code == 2
    assert message in capsys.readouterr().err
    server.assert_not_called()


ACTION_DIR = Path(__file__).parents[1] / ".github/actions/lexgraph-contract-gate"


def _run_action_gate(
    cwd: Path, *, exit_code: int = 0, **inputs: str
) -> tuple[int, list[list[str]]]:
    """Runs the action's gate script with a recording `uv`; returns its exit code and calls."""
    bash = shutil.which("bash")
    if os.name == "nt":
        # The first bash on a Windows PATH may be WSL, which cannot see these paths.
        git = Path(shutil.which("git") or "")
        bash = next(
            (str(b) for p in git.parents if (b := p / "bin/bash.exe").is_file()), None
        )
    if bash is None:
        pytest.skip("needs bash")

    action = yaml.safe_load((ACTION_DIR / "action.yml").read_text(encoding="utf-8"))
    gate = next(s for s in action["runs"]["steps"] if s.get("id") == "gate")
    values = {name: spec["default"] for name, spec in action["inputs"].items()}
    values |= {name.replace("_", "-"): value for name, value in inputs.items()}
    script = cwd / "gate.sh"
    script.write_text(
        'uv() { printf "%s\\n" "$@" "" >> uv_calls; return "$UV_EXIT"; }\n'
        + gate["run"],
        encoding="utf-8",
        newline="\n",
    )
    result = subprocess.run(
        [bash, "--noprofile", "--norc", "-eo", "pipefail", script.name],
        check=False,
        cwd=cwd,
        env=os.environ
        | {
            name: re.sub(r"\$\{\{ inputs\.([\w-]+) \}\}", lambda m: values[m[1]], value)
            for name, value in gate["env"].items()
        }
        | {
            "GITHUB_ACTION_PATH": ACTION_DIR.as_posix(),
            "GITHUB_OUTPUT": "github_output",
            "UV_EXIT": str(exit_code),
        },
        timeout=60,
    )
    assert (cwd / "github_output").read_text().strip() == f"exit_code={exit_code}"
    calls = (cwd / "uv_calls").read_text(encoding="utf-8").strip().split("\n\n")
    return result.returncode, [call.split("\n") for call in calls]


def test_github_action_installs_and_runs_from_its_own_checkout(tmp_path: Path) -> None:
    """Workflows in other repositories have neither uv nor this project."""
    steps = yaml.safe_load((ACTION_DIR / "action.yml").read_text(encoding="utf-8"))[
        "runs"
    ]["steps"]
    assert steps[0]["uses"].startswith("astral-sh/setup-uv@")

    _, [call] = _run_action_gate(tmp_path)
    project = Path(call[call.index("--project") + 1])
    assert (project / "pyproject.toml").is_file()
    assert call[call.index("lexgraph-lah") + 1 :][:2] == ["audit", "."]


def test_github_action_accepts_several_paths_and_reports_the_gate_result(
    tmp_path: Path,
) -> None:
    (tmp_path / "my contracts").mkdir()

    code, [audit, junit] = _run_action_gate(
        tmp_path, exit_code=1, paths="a.docx  b\nc.txt", junit_output="junit.xml"
    )
    assert code == 1
    start = audit.index("audit")
    assert audit[start : start + 5] == ["audit", "a.docx", "b", "c.txt", "--territory"]
    assert "--as-of" not in audit  # no date given: the law of today
    assert audit[audit.index("--fail-on") + 1] == "BREACH"
    assert junit[junit.index("--fail-on") + 1] == "NONE"
    assert junit[-2:] == ["--output", "junit.xml"]

    (tmp_path / "uv_calls").unlink()
    (tmp_path / "github_output").unlink()
    code, [audit] = _run_action_gate(tmp_path, paths="my contracts")
    assert code == 0
    assert audit[audit.index("audit") + 1] == "my contracts"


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
