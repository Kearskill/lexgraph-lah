"""Offline CLI subcommands for v2.0.0: xlsx-audit, obligations, lsp, and dispatch."""

from __future__ import annotations

import argparse
import sys
from datetime import date, datetime
from pathlib import Path
from typing import Any

from lexgraph_lah.cli.audit_cli import _evaluate_exit_code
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
from lexgraph_lah.spreadsheet import compile_remediated_xlsx, scan_xlsx_schedule


def run_xlsx_audit_cli(argv: list[str] | None = None) -> int:
    """Offline `lexgraph-lah xlsx-audit` firewall, formula DAG & schedule trap auditor."""
    p = argparse.ArgumentParser(prog="lexgraph-lah xlsx-audit")
    p.add_argument("file", type=Path)
    p.add_argument("--as-of", dest="as_of", default="2026-09-15")
    p.add_argument("--regimes", default=",".join(ALL_SUPPORTED_REGIMES))
    p.add_argument("--remediate-out", dest="remediate_out", type=Path, default=None)
    p.add_argument("--rehydrate-pii", dest="rehydrate_pii", action="store_true")
    p.add_argument(
        "--format",
        dest="fmt",
        choices=("json", "table", "markdown", "sarif", "junit"),
        default="json",
    )
    p.add_argument(
        "--fail-on",
        dest="fail_on",
        choices=("BREACH", "WARNING", "NONE"),
        default="BREACH",
    )
    p.add_argument("--output", type=Path, default=None)
    args = p.parse_args(argv)

    raw_bytes = args.file.read_bytes()
    eff_d = date.fromisoformat(args.as_of)
    regs = normalize_regimes([r.strip() for r in args.regimes.split(",") if r.strip()])
    rep = scan_xlsx_schedule(
        raw_bytes, document_id=args.file.stem, as_of_date=eff_d, regimes=regs
    )
    if args.remediate_out is not None:
        rem_bytes, _ = compile_remediated_xlsx(
            raw_bytes,
            document_id=args.file.stem,
            as_of_date=eff_d,
            regimes=regs,
            audit_session_id=rep.audit_session_id,
            rehydrate_pii=args.rehydrate_pii,
        )
        args.remediate_out.parent.mkdir(parents=True, exist_ok=True)
        args.remediate_out.write_bytes(rem_bytes)

    findings = [
        CLIAuditFinding(
            rule_id=f.rule_id,
            category=f.regime,
            severity=RiskSeverity(f.severity),
            artifact_uri=args.file.name,
            clause_id=f"{f.sheet}:R{f.row}",
            start_line=f.row,
            message=f.summary,
        )
        for f in rep.schedule_findings
    ]
    traps = len(rep.schedule_findings)
    rendered = render_findings_report(
        fmt=args.fmt,
        findings=findings,
        suite_name="lexgraph-lah-xlsx",
        as_of_date=eff_d,
        regimes=regs,
        table_text=f"XLSX {args.file.name}: firewall={rep.firewall_passed} traps={traps}",
        markdown_text=(
            f"## XLSX Audit: {args.file.name}\n"
            f"- **Firewall Passed:** `{rep.firewall_passed}` | **Traps:** `{traps}`"
        ),
        json_text=rep.model_dump_json(indent=2),
    )
    emit_cli_output(rendered, args.output)
    return _evaluate_exit_code(findings, fail_on=args.fail_on)


def run_obligations_cli(argv: list[str] | None = None) -> int:
    """Offline `lexgraph-lah obligations` compiler, CAS event driver & .ics exporter."""
    p = argparse.ArgumentParser(prog="lexgraph-lah obligations")
    p.add_argument(
        "--action", choices=("compile", "event", "export-ics"), required=True
    )
    p.add_argument("--db", default=":memory:")
    p.add_argument("--ledger-id", dest="ledger_id", default="CLI-LEDGER-001")
    p.add_argument("--doc-id", dest="doc_id", default="CLI-CONTRACT-001")
    p.add_argument("--territory", default="W.P. Kuala Lumpur")
    p.add_argument("--weekend-override", dest="weekend_override", default="auto")
    p.add_argument("--regimes", default=",".join(ALL_SUPPORTED_REGIMES))
    p.add_argument("--event-type", dest="event_type", default="CONTRACT_SIGNED")
    p.add_argument(
        "--occurred-at", dest="occurred_at", default="2026-08-24T10:00:00+08:00"
    )
    p.add_argument(
        "--format", dest="fmt", choices=("json", "ics", "table"), default="json"
    )
    p.add_argument("--output", type=Path, default=None)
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
        loaded = store.get_ledger(args.ledger_id, tenant_id="default-tenant")
        if loaded is None:
            raise KeyError(f"Ledger '{args.ledger_id}' not found.")
        rec = loaded

    if args.action == "export-ics" or args.fmt == "ics":
        rendered = export_obligations_ics(rec, include_dormant=True)
    elif args.fmt == "table":
        rendered = (
            f"Ledger {rec.ledger_id} v{rec.version}: {len(rec.obligations)} obligations"
        )
    else:
        rendered = rec.model_dump_json(indent=2)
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
