"""Offline CLI subcommands for v2.1.0: pareto and myinvois-audit."""

from __future__ import annotations

import argparse
import base64
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

from lexgraph_lah.cli.audit_cli import _evaluate_exit_code, add_args_dsl
from lexgraph_lah.cli.sarif import CLIAuditFinding
from lexgraph_lah.cli.v2_exposure_cli import emit_cli_output, render_findings_report
from lexgraph_lah.graph.deontic_solver import ALL_SUPPORTED_REGIMES, normalize_regimes
from lexgraph_lah.myinvois import (
    MyInvoisReconciliationRequest,
    reconcile_myinvois_artifacts,
)
from lexgraph_lah.pareto import ParetoSynthesisRequest, synthesize_pareto_frontier
from lexgraph_lah.schemas.domain import RiskSeverity, TerritorialScope

_PARETO_ARGS = """
--file|path|-|None|-|-
--as-of|opt|as_of|2026-09-15|-|-
--tcv-myr|opt|tcv_myr|1000000.00|-|-
--regimes|opt|-|ACT_709,ACT_854,BNM_RMIT|-|-
--territory|opt|-|All Malaysia|-|-
--format|opt|fmt|json|table,json,markdown,docx|-
--output|path|-|None|-|-
"""
_MYINVOIS_ARGS = """
--invoice|path|-|None|-|-
--contract|path|-|None|-|-
--schedule|path|-|None|-|-
--as-of|opt|as_of|2026-09-15|-|-
--turnover-myr|opt|turnover_myr|None|-|-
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
    text = Path(args.file).read_text(encoding="utf-8") if args.file else ""
    doc_id = Path(args.file).stem if args.file else "CLI-PARETO"
    regs = normalize_regimes([r.strip() for r in args.regimes.split(",") if r.strip()])
    rep = synthesize_pareto_frontier(
        ParetoSynthesisRequest(
            document_id=doc_id,
            raw_text=text,
            as_of_date=date.fromisoformat(args.as_of),
            regimes=regs,
            territorial_scope=TerritorialScope(args.territory),
            total_contract_value_myr=Decimal(args.tcv_myr),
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
    inv_raw = Path(args.invoice).read_text(encoding="utf-8")
    c_txt, c_b64, s_b64 = "", None, None
    if args.contract is not None:
        cp = Path(args.contract)
        if cp.suffix.lower() == ".docx":
            c_b64 = base64.b64encode(cp.read_bytes()).decode("ascii")
        else:
            c_txt = cp.read_text(encoding="utf-8")
    if args.schedule is not None:
        s_b64 = base64.b64encode(Path(args.schedule).read_bytes()).decode("ascii")
    eff_d = date.fromisoformat(args.as_of)
    rep = reconcile_myinvois_artifacts(
        MyInvoisReconciliationRequest(
            document_id=Path(args.invoice).stem,
            as_of_date=eff_d,
            contract_raw_text=c_txt,
            contract_docx_base64=c_b64,
            schedule_xlsx_base64=s_b64,
            invoices_raw=[inv_raw],
            annual_turnover_myr=Decimal(args.turnover_myr)
            if args.turnover_myr
            else None,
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
        regimes=list(ALL_SUPPORTED_REGIMES[:1]) + ["ACT_53"],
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
