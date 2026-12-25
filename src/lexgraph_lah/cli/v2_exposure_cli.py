"""Offline CLI handlers for `exposure` and shared output/formatting helpers."""

from __future__ import annotations

import argparse
import json
from datetime import date
from pathlib import Path

from lexgraph_lah.cli.audit_cli import _amount, _day
from lexgraph_lah.cli.contract_file import read_contract_text
from lexgraph_lah.cli.junit import build_junit_xml
from lexgraph_lah.cli.sarif import CLIAuditFinding, build_sarif_210_log
from lexgraph_lah.compliance.sectors import laws_to_check
from lexgraph_lah.core.clock import today
from lexgraph_lah.exposure import (
    ExposureCalculationRequest,
    InstrumentType,
    solve_quantitative_exposure,
)
from lexgraph_lah.schemas.domain import RiskSeverity, TerritorialScope


def emit_cli_output(rendered: str, out: Path | None) -> None:
    """Writes rendered text to disk or stdout."""
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)


def render_findings_report(
    *,
    fmt: str,
    findings: list[CLIAuditFinding],
    suite_name: str,
    as_of_date: date,
    regimes: list[str],
    table_text: str,
    markdown_text: str,
    json_text: str,
) -> str:
    """Formats CLI audit/exposure output consistently across json/table/md/sarif/junit."""
    if fmt == "sarif":
        return json.dumps(
            build_sarif_210_log(
                findings=findings,
                as_of_date=as_of_date,
                territorial_scope=TerritorialScope.ALL_MALAYSIA,
                regimes=regimes,
            ),
            indent=2,
        )
    if fmt == "junit":
        return build_junit_xml(
            findings, suite_name=suite_name, file_count=1, as_of_date=as_of_date
        )
    if fmt == "table":
        return table_text
    if fmt == "markdown":
        return markdown_text
    return json_text


def run_exposure_cli(argv: list[str] | None = None) -> int:
    """Offline `lexgraph-lah exposure` MYR quantitative & Act 378 stamp solver."""
    p = argparse.ArgumentParser(prog="lexgraph-lah exposure")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--file", type=Path)
    src.add_argument("--text", type=str)
    p.add_argument("--as-of", dest="as_of", type=_day, default=today())
    p.add_argument(
        "--regimes",
        default="",
        help="laws to check, separated by commas (default: those that fit the text)",
    )
    p.add_argument(
        "--tcv-myr",
        dest="tcv_myr",
        type=_amount,
        default="0",
        help="contract value in RM; the stamp duty is worked out from it",
    )
    p.add_argument("--instrument", default="service_agreement")
    p.add_argument("--days-late", dest="days_late", type=int, default=0)
    p.add_argument(
        "--format",
        dest="fmt",
        choices=("json", "table", "markdown", "sarif", "junit"),
        default="json",
    )
    p.add_argument("--output", type=Path, default=None)
    args = p.parse_args(argv)

    raw = read_contract_text(args.file) if args.file else args.text
    eff_d = args.as_of
    regs = laws_to_check(raw, args.regimes.split(","))
    inst: InstrumentType = args.instrument
    rep = solve_quantitative_exposure(
        ExposureCalculationRequest(
            document_id=args.file.stem if args.file else "CLI-EXPOSURE-001",
            raw_text=raw,
            as_of_date=eff_d,
            regimes=regs,
            total_contract_value_myr=args.tcv_myr,
            instrument_type=inst,
            days_late=args.days_late,
        )
    )
    findings = [
        CLIAuditFinding(
            rule_id=f"LEX-EXP-{w.illusion_type}",
            category=f"Cap Illusion ({w.regime_code})",
            severity=RiskSeverity.HIGH,
            artifact_uri=str(args.file or "inline.txt"),
            clause_id=w.clause_ref,
            message=w.proof_summary_en,
            recommended_redline=w.proof_summary_bm,
        )
        for w in rep.cap_illusion_witnesses
    ]
    sd = rep.stamp_duty_assessment
    notes = list(sd.notes)
    if rep.credit_overcharge_myr:
        notes.append(
            f"The Rule of 78 adds RM {rep.credit_overcharge_myr} to the interest."
        )
    rendered = render_findings_report(
        fmt=args.fmt,
        findings=findings,
        suite_name="lexgraph-lah-exposure",
        as_of_date=eff_d,
        regimes=regs,
        table_text=(
            f"Cap={rep.effective_cap_myr} MYR | FineCeiling={rep.statutory_fine_ceiling_myr} MYR | "
            f"Unhedged={rep.unhedged_exposure_gap_myr} MYR | StampPayable={sd.total_payable_myr} MYR"
            + "".join(f"\n{note}" for note in notes)
        ),
        markdown_text=(
            f"## Exposure Report ({rep.document_id})\n"
            f"- **Unhedged Gap:** `RM {rep.unhedged_exposure_gap_myr}`\n"
            f"- **Stamp Duty:** `RM {sd.total_payable_myr}`"
            + "".join(f"\n- {note}" for note in notes)
        ),
        json_text=rep.model_dump_json(indent=2),
    )
    emit_cli_output(rendered, args.output)
    return 0
