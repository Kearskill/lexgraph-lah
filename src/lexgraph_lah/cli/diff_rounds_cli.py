"""Offline CLI subcommand `lexgraph-lah diff-rounds` ($0.00 USD / 0 tokens)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import date
from pathlib import Path
from typing import cast

from lexgraph_lah.cli.audit_cli import add_args_dsl
from lexgraph_lah.cli.diff_rounds_formatters import render_diff_rounds_output
from lexgraph_lah.deal_room.models import DealRoomDocRole
from lexgraph_lah.deal_room.round_diff import DealRoomRoundDiffSolver
from lexgraph_lah.deal_room.round_diff_models import DealRoomRoundDiffReport
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.middleware.pii_scrubber import default_pii_session_store
from lexgraph_lah.schemas.domain import TerritorialScope
from lexgraph_lah.security.attestation_ledger import default_attestation_ledger
from lexgraph_lah.security.doc_firewall import ZipBombError

_BREACH_EQUIV = {
    "CROSS_DOCUMENT_EVASION",
    "DIRECT_DEONTIC_REGRESSION",
    "STALLED_UNRESOLVED",
}
_DIFF_ARGS = """
--baseline|req_path|-|-|-|Round t-1 dir, .zip, or .docx
--incoming|req_path|-|-|-|Round t dir, .zip, or .docx
--as-of|opt|as_of|None|-|Point-in-time ISO date (YYYY-MM-DD)
--territory|opt|-|@t|-|-
--regimes|opt|-|-|-|Comma-separated regime IDs
--roles-json|opt|roles_json|None|-|Inline JSON or path mapping filenames to roles
--format|opt|output_format|table|table,json,sarif,junit,lexpack|-
--output|path|-|None|-|Output file path
--fail-on|opt|fail_on|-|-|Comma-separated delta classes or NONE
--fail-on-evasion|flag|-|-|-|Fail with exit code 1 when any CROSS_DOCUMENT_EVASION is detected
"""


def _parse_roles_arg(raw: str | None) -> dict[str, DealRoomDocRole] | None:
    if not raw:
        return None
    p = Path(raw)
    obj = json.loads(p.read_text(encoding="utf-8") if p.is_file() else raw)
    if not isinstance(obj, dict):
        raise TypeError("--roles-json must resolve to a JSON object.")
    return {str(k): cast(DealRoomDocRole, str(v)) for k, v in obj.items()}


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="lexgraph-lah diff-rounds",
        description="Zero-token multi-round deal-room convergence & evasion diff gate.",
    )
    add_args_dsl(ap, _DIFF_ARGS, {"t": TerritorialScope.ALL_MALAYSIA.value})
    return ap


def _evaluate_diff_exit(
    report: DealRoomRoundDiffReport, *, fail_on: str, fail_on_evasion: bool
) -> int:
    toks = {t.strip().upper() for t in (fail_on or "").split(",") if t.strip()}
    toks.discard("NONE")
    if "BREACH" in toks:
        toks.discard("BREACH")
        toks.update(_BREACH_EQUIV)
    if fail_on_evasion:
        toks.add("CROSS_DOCUMENT_EVASION")
    if not toks:
        return 0
    return (
        1
        if any(d.classification in toks for d in report.clause_deltas)
        or ("CROSS_DOCUMENT_EVASION" in toks and report.evasion_witnesses)
        else 0
    )


def run_diff_rounds_cli(argv: Sequence[str] | None = None) -> int:
    """Executes offline `lexgraph-lah diff-rounds` at 0 LLM tokens ($0.00 USD)."""
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    for lbl, p in (("baseline", args.baseline), ("incoming", args.incoming)):
        if not p.exists():
            print(f"Error: {lbl} path not found: {p}", file=sys.stderr)
            return 2
    try:
        eff_d = date.fromisoformat(args.as_of) if args.as_of else date.today()
        regs = (
            [r.strip() for r in (args.regimes or "").split(",") if r.strip()]
            if (args.regimes or "").strip()
            else None
        )
        store = get_default_temporal_store()
        report = DealRoomRoundDiffSolver(
            store=store,
            ledger=default_attestation_ledger,
            pii_store=default_pii_session_store,
        ).diff(
            args.baseline,
            args.incoming,
            as_of_date=eff_d,
            territory=TerritorialScope(args.territory),
            regimes=regs,
            tenant_id="cli-offline",
            baseline_label=args.baseline.name,
            incoming_label=args.incoming.name,
            role_overrides=_parse_roles_arg(args.roles_json),
            record_telemetry=False,
        )
    except (ZipBombError, ValueError, TypeError, FileNotFoundError) as exc:
        print(f"Error running diff-rounds: {exc}", file=sys.stderr)
        return 2
    rc = _evaluate_diff_exit(
        report, fail_on=args.fail_on, fail_on_evasion=bool(args.fail_on_evasion)
    )
    txt, bundle = render_diff_rounds_output(
        report,
        output_format=args.output_format,
        ledger=default_attestation_ledger,
        store=store,
    )
    if bundle is not None:
        out_p = args.output or Path(
            f"{report.baseline_packet_id}_VS_{report.incoming_packet_id}.lexpack.zip"
        )
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(bundle)
        print(f"Wrote diff-rounds LEXPACK -> {out_p} (exit={rc})", file=sys.stderr)
        return rc
    assert txt is not None
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(txt + "\n", encoding="utf-8")
        print(
            f"Wrote diff-rounds {args.output_format.upper()} -> {args.output} (exit={rc})",
            file=sys.stderr,
        )
    else:
        print(txt)
    return rc
