"""Offline CLI subcommands for v2.1.0: pareto and myinvois-audit."""

from __future__ import annotations

import argparse
import base64
from pathlib import Path
from typing import Any

from lexgraph_lah.cli.audit_cli import _evaluate_exit_code, add_args_dsl, parse_regimes
from lexgraph_lah.cli.contract_file import read_contract_text
from lexgraph_lah.cli.sarif import CLIAuditFinding
from lexgraph_lah.cli.v2_exposure_cli import emit_cli_output, render_findings_report
from lexgraph_lah.core.text_files import decode_text_file
from lexgraph_lah.myinvois import (
    MyInvoisReconciliationRequest,
    reconcile_myinvois_artifacts,
)
from lexgraph_lah.pareto import ParetoSynthesisRequest, synthesize_pareto_frontier
from lexgraph_lah.schemas.domain import RiskSeverity

_PARETO_ARGS = """
--file|path|-|None|-|-
--as-of|date|as_of|today|-|check against the law of this day (default: today)
--tcv-myr|amount|tcv_myr|None|-|contract value in RM (without it, RM1,000,000 is assumed)
--regimes|opt|-|None|-|laws to respect, separated by commas (default: those that fit the contract)
--territory|territory|-|All Malaysia|-|-
--format|opt|fmt|json|table,json,markdown,docx|-
--output|path|-|None|-|-
"""
_MYINVOIS_ARGS = """
--invoice|path|-|None|-|-
--contract|path|-|None|-|-
--schedule|path|-|None|-|-
--as-of|date|as_of|today|-|check against the law of this day (default: today)
--turnover-myr|amount|turnover_myr|None|-|-
--related-company|flag|related_company|-|-|-
--format|opt|fmt|json|table,json,sarif,junit|-
--fail-on|opt|fail_on|BREACH|BREACH,WARNING,NONE|-
--output|path|-|None|-|-
"""


def run_pareto_cli(argv: list[str] | None = None) -> int:
    """Runs zero-token Z3 Pareto negotiation synthesizer offline."""
    p = argparse.ArgumentParser(prog="lexgraph-lah pareto")
    add_args_dsl(p, _PARETO_ARGS)
    args = p.parse_args(argv)
    text = read_contract_text(Path(args.file)) if args.file else ""
    doc_id = Path(args.file).stem if args.file else "CLI-PARETO"
    rep = synthesize_pareto_frontier(
        ParetoSynthesisRequest(
            document_id=doc_id,
            raw_text=text,
            as_of_date=args.as_of,
            regimes=parse_regimes(args.regimes) or [],
            territorial_scope=args.territory,
            total_contract_value_myr=args.tcv_myr,
            compile_docx=args.fmt == "docx",
        )
    )
    if args.fmt == "docx" and rep.docx_base64 and args.output:
        out_p = Path(args.output)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(base64.b64decode(rep.docx_base64))
        return 0
    if args.fmt == "table":
        rows = [f"Pareto {rep.document_id}: status={rep.status}"]
        rows.extend(
            f"  [{pk.profile}] cap=RM {pk.terms.liability_cap_myr} mult={pk.terms.supercap_multiplier}x notice={pk.terms.vendor_incident_notice_minutes}m delta={pk.l1_concession_from_counterparty}"
            for pk in rep.packages
        )
        rows.extend(f"  Note: {line}" for line in rep.assumptions)
        rendered = "\n".join(rows)
    elif args.fmt == "markdown":
        lines = [
            f"## Pareto Frontier: {rep.document_id} (`{rep.status}`)",
            "| Profile | Cap (MYR) | Supercap | Notice (min) | L1 Delta |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
        lines.extend(
            f"| `{pk.profile}` | `RM {pk.terms.liability_cap_myr}` | `RM {pk.effective_supercap_myr}` | `{pk.terms.vendor_incident_notice_minutes}` | `{pk.l1_concession_from_counterparty}` |"
            for pk in rep.packages
        )
        if rep.assumptions:
            lines += ["", "**Assumed**", ""]
            lines += [f"- {line}" for line in rep.assumptions]
        rendered = "\n".join(lines)
    else:
        rendered = rep.model_dump_json(indent=2)
    emit_cli_output(rendered, args.output)
    return 0 if rep.status == "FEASIBLE" else 1


def run_myinvois_audit_cli(argv: list[str] | None = None) -> int:
    """Runs zero-token MyInvois UBL 2.1 & 3-way cross-artifact audit offline."""
    p = argparse.ArgumentParser(prog="lexgraph-lah myinvois-audit")
    add_args_dsl(p, _MYINVOIS_ARGS)
    args = p.parse_args(argv)
    if args.invoice is None:
        raise ValueError("--invoice path is required.")
    inv_raw = decode_text_file(Path(args.invoice).read_bytes())
    c_txt, c_b64, s_b64 = "", None, None
    if args.contract is not None:
        cp = Path(args.contract)
        if cp.suffix.lower() == ".docx":
            c_b64 = base64.b64encode(cp.read_bytes()).decode("ascii")
        else:
            c_txt = read_contract_text(cp)
    if args.schedule is not None:
        s_b64 = base64.b64encode(Path(args.schedule).read_bytes()).decode("ascii")
    eff_d = args.as_of
    rep = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            document_id=Path(args.invoice).stem,
            as_of_date=eff_d,
            contract_raw_text=c_txt,
            contract_docx_base64=c_b64,
            schedule_xlsx_base64=s_b64,
            invoices_raw=[inv_raw],
            annual_turnover_myr=args.turnover_myr,
            is_related_company=bool(args.related_company),
        )
    )
    findings = [
        CLIAuditFinding(
            rule_id=d.code,
            category="ACT_53",
            severity=RiskSeverity(d.severity.value),
            artifact_uri=Path(args.invoice).name,
            clause_id=d.invoice_id or d.discrepancy_id,
            start_line=1,
            message=d.summary_en,
        )
        for d in rep.discrepancies
    ]
    rendered = render_findings_report(
        fmt=args.fmt,
        findings=findings,
        suite_name="lexgraph-lah-myinvois",
        as_of_date=eff_d,
        regimes=["ACT_53"],
        table_text=(
            f"MyInvois {rep.document_id}: compliant={rep.is_compliant} "
            f"discrepancies={len(rep.discrepancies)} "
            f"fine=RM {rep.act_53_s120_min_fine_myr}..{rep.act_53_s120_max_fine_myr}"
        ),
        markdown_text=f"## MyInvois Audit: {rep.document_id}\n- Compliant: `{rep.is_compliant}`",
        json_text=rep.model_dump_json(indent=2),
    )
    emit_cli_output(rendered, args.output)
    return _evaluate_exit_code(findings, fail_on=args.fail_on)


V21_SUBCOMMAND_HANDLERS: dict[str, Any] = {
    "pareto": run_pareto_cli,
    "myinvois-audit": run_myinvois_audit_cli,
}
