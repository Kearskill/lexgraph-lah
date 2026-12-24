"""Offline CLI subcommands for v2.0.0: xlsx-audit, obligations, lsp, and dispatch."""

from __future__ import annotations

import argparse
import sys
from datetime import date, datetime
from pathlib import Path
from typing import Any

from lexgraph_lah.cli.audit_cli import _evaluate_exit_code, add_args_dsl
from lexgraph_lah.cli.sarif import CLIAuditFinding
from lexgraph_lah.cli.v2_exposure_cli import (
    emit_cli_output,
    render_findings_report,
    run_exposure_cli,
)
from lexgraph_lah.graph.deontic_solver import ALL_SUPPORTED_REGIMES, normalize_regimes
from lexgraph_lah.lsp import run_stdio_server
from lexgraph_lah.runtime import (
    MYT_TZ,
    ObligationEvent,
    ObligationEventType,
    ObligationStore,
    SQLiteObligationBackend,
    compile_obligations,
    export_obligations_ics,
)
from lexgraph_lah.schemas.domain import RiskSeverity
from lexgraph_lah.spreadsheet import compile_review_workbook, scan_xlsx_schedule

_XLSX_ARGS = """
file|pos|-|None|-|-
--as-of|opt|as_of|2026-09-15|-|-
--regimes|opt|-|@r|-|-
--review-out,--remediate-out|path|review_out|None|-|write a copy with findings and actions beside the unchanged figures
--rehydrate-pii|flag|rehydrate_pii|-|-|-
--format|opt|fmt|json|json,table,markdown,sarif,junit|-
--fail-on|opt|fail_on|BREACH|BREACH,WARNING,NONE|-
--output|path|-|None|-|-
"""
_OBL_ARGS = """
--action|req|-|-|compile,event,export-ics|-
--db|opt|-|:memory:|-|-
--ledger-id|opt|ledger_id|CLI-LEDGER-001|-|-
--doc-id|opt|doc_id|CLI-CONTRACT-001|-|-
--territory|opt|-|W.P. Kuala Lumpur|-|-
--weekend-override|opt|weekend_override|auto|-|-
--regimes|opt|-|@r|-|-
--event-type|opt|event_type|CONTRACT_SIGNED|-|-
--occurred-at|opt|occurred_at|2026-08-24T10:00:00+08:00|-|-
--format|opt|fmt|json|json,ics,table|-
--output|path|-|None|-|-
"""


def run_xlsx_audit_cli(argv: list[str] | None = None) -> int:
    """Offline `lexgraph-lah xlsx-audit` firewall, formula DAG & schedule trap auditor."""
    p = argparse.ArgumentParser(prog="lexgraph-lah xlsx-audit")
    add_args_dsl(p, _XLSX_ARGS, {"r": ",".join(ALL_SUPPORTED_REGIMES)})
    args = p.parse_args(argv)
    fp = Path(args.file)
    raw_bytes = fp.read_bytes()
    eff_d = date.fromisoformat(args.as_of)
    regs = normalize_regimes([r.strip() for r in args.regimes.split(",") if r.strip()])
    rep = scan_xlsx_schedule(
        raw_bytes, document_id=fp.stem, as_of_date=eff_d, regimes=regs
    )
    if args.review_out is not None:
        review, _ = compile_review_workbook(
            raw_bytes,
            document_id=fp.stem,
            as_of_date=eff_d,
            regimes=regs,
            audit_session_id=rep.audit_session_id,
            rehydrate_pii=args.rehydrate_pii,
        )
        args.review_out.parent.mkdir(parents=True, exist_ok=True)
        args.review_out.write_bytes(review)
    findings = [
        CLIAuditFinding(
            rule_id=f.rule_id,
            category=f.regime,
            severity=RiskSeverity(f.severity),
            artifact_uri=fp.name,
            clause_id=f"{f.sheet}:R{f.row}",
            start_line=f.row,
            message=f"{f.summary} {f.action}",
        )
        for f in rep.schedule_findings
    ]
    count = len(findings)
    lines = [f"[{f.severity.value}] {f.clause_id}: {f.message}" for f in findings]
    security = "passed" if rep.firewall_passed else "found hidden or active content"
    rendered = render_findings_report(
        fmt=args.fmt,
        findings=findings,
        suite_name="lexgraph-lah-xlsx",
        as_of_date=eff_d,
        regimes=regs,
        table_text="\n".join(
            [f"{fp.name}: {count} finding(s); security check {security}", *lines]
        ),
        markdown_text="\n".join(
            [f"## {fp.name}: {count} finding(s)", f"Security check: {security}", ""]
            + [f"- {line}" for line in lines]
        ),
        json_text=rep.model_dump_json(indent=2),
    )
    emit_cli_output(rendered, args.output)
    return _evaluate_exit_code(findings, fail_on=args.fail_on)


def run_obligations_cli(argv: list[str] | None = None) -> int:
    """Offline `lexgraph-lah obligations` compiler, CAS event driver & .ics exporter."""
    p = argparse.ArgumentParser(prog="lexgraph-lah obligations")
    add_args_dsl(p, _OBL_ARGS, {"r": ",".join(ALL_SUPPORTED_REGIMES)})
    args = p.parse_args(argv)
    store = ObligationStore(backend=SQLiteObligationBackend(args.db))
    if args.action == "compile":
        regs = normalize_regimes(
            [r.strip() for r in args.regimes.split(",") if r.strip()]
        )
        rec = compile_obligations(
            document_id=args.doc_id,
            regimes=regs,
            territory=args.territory,
            weekend_override=args.weekend_override,
            ledger_id=args.ledger_id,
            include_all_12=True,
        )
        store.save_ledger(rec)
    elif args.action == "event":
        ev_t: ObligationEventType = args.event_type
        rec, _ = store.apply_and_persist_event(
            args.ledger_id,
            ObligationEvent(
                event_id=f"CLI-{ev_t}",
                event_type=ev_t,
                occurred_at=datetime.fromisoformat(args.occurred_at).astimezone(MYT_TZ),
            ),
            tenant_id="default-tenant",
        )
    else:
        if (
            loaded := store.get_ledger(args.ledger_id, tenant_id="default-tenant")
        ) is None:
            raise KeyError(f"Ledger '{args.ledger_id}' not found.")
        rec = loaded
    rendered = (
        export_obligations_ics(rec, include_dormant=True)
        if (args.action == "export-ics" or args.fmt == "ics")
        else (
            f"Ledger {rec.ledger_id} v{rec.version}: {len(rec.obligations)} obligations"
            if args.fmt == "table"
            else rec.model_dump_json(indent=2)
        )
    )
    emit_cli_output(rendered, args.output)
    return 0


def run_lsp_cli(argv: list[str] | None = None) -> int:
    """Starts `lexgraph-lah lsp --stdio` Content-Length JSON-RPC 2.0 language server."""
    p = argparse.ArgumentParser(prog="lexgraph-lah lsp")
    p.add_argument("--stdio", action="store_true")
    p.parse_args(argv)
    return run_stdio_server(sys.stdin.buffer, sys.stdout.buffer)


V2_SUBCOMMAND_HANDLERS: dict[str, Any] = {
    "exposure": run_exposure_cli,
    "xlsx-audit": run_xlsx_audit_cli,
    "obligations": run_obligations_cli,
    "lsp": run_lsp_cli,
}
