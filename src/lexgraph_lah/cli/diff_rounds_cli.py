"""Offline CLI subcommand `lexgraph-lah diff-rounds` ($0.00 USD / 0 tokens)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import date
from pathlib import Path
from typing import cast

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


def _parse_roles_arg(raw: str | None) -> dict[str, DealRoomDocRole] | None:
    if not raw:
        return None
    p = Path(raw)
    text = p.read_text(encoding="utf-8") if p.is_file() else raw
    obj = json.loads(text)
    if not isinstance(obj, dict):
        raise TypeError("--roles-json must resolve to a JSON object.")
    return {str(k): cast(DealRoomDocRole, str(v)) for k, v in obj.items()}


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="lexgraph-lah diff-rounds",
        description="Zero-token multi-round deal-room convergence & evasion diff gate.",
    )
    ap.add_argument(
        "--baseline", required=True, type=Path, help="Round t-1 dir, .zip, or .docx"
    )
    ap.add_argument(
        "--incoming", required=True, type=Path, help="Round t dir, .zip, or .docx"
    )
    ap.add_argument("--as-of", dest="as_of", help="Point-in-time ISO date (YYYY-MM-DD)")
    ap.add_argument("--territory", default=TerritorialScope.ALL_MALAYSIA.value)
    ap.add_argument("--regimes", default="", help="Comma-separated regime IDs")
    ap.add_argument(
        "--roles-json",
        dest="roles_json",
        help="Inline JSON or path mapping filenames to roles",
    )
    ap.add_argument(
        "--format",
        dest="output_format",
        choices=("table", "json", "sarif", "junit", "lexpack"),
        default="table",
    )
    ap.add_argument("--output", type=Path, help="Output file path")
    ap.add_argument(
        "--fail-on",
        dest="fail_on",
        default="",
        help="Comma-separated delta classes or NONE",
    )
    ap.add_argument(
        "--fail-on-evasion",
        action="store_true",
        help="Fail with exit code 1 when any CROSS_DOCUMENT_EVASION is detected",
    )
    return ap


def _evaluate_diff_exit(
    report: DealRoomRoundDiffReport, *, fail_on: str, fail_on_evasion: bool
) -> int:
    tokens = {tok.strip().upper() for tok in (fail_on or "").split(",") if tok.strip()}
    tokens.discard("NONE")
    if "BREACH" in tokens:
        tokens.discard("BREACH")
        tokens.update(_BREACH_EQUIV)
    if fail_on_evasion:
        tokens.add("CROSS_DOCUMENT_EVASION")
    if not tokens:
        return 0
    if any(d.classification in tokens for d in report.clause_deltas):
        return 1
    if "CROSS_DOCUMENT_EVASION" in tokens and report.evasion_witnesses:
        return 1
    return 0


def run_diff_rounds_cli(argv: Sequence[str] | None = None) -> int:
    """Executes offline `lexgraph-lah diff-rounds` at 0 LLM tokens ($0.00 USD)."""
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    for lbl, p in (("baseline", args.baseline), ("incoming", args.incoming)):
        if not p.exists():
            print(f"Error: {lbl} path not found: {p}", file=sys.stderr)
            return 2

    try:
        eff_date = date.fromisoformat(args.as_of) if args.as_of else date.today()
        territory = TerritorialScope(args.territory)
        regs = (
            [r.strip() for r in args.regimes.split(",") if r.strip()]
            if args.regimes.strip()
            else None
        )
        roles = _parse_roles_arg(args.roles_json)
        store = get_default_temporal_store()
        report = DealRoomRoundDiffSolver(
            store=store,
            ledger=default_attestation_ledger,
            pii_store=default_pii_session_store,
        ).diff(
            args.baseline,
            args.incoming,
            as_of_date=eff_date,
            territory=territory,
            regimes=regs,
            tenant_id="cli-offline",
            baseline_label=args.baseline.name,
            incoming_label=args.incoming.name,
            role_overrides=roles,
            record_telemetry=False,
        )
    except (ZipBombError, ValueError, TypeError, FileNotFoundError) as exc:
        print(f"Error running diff-rounds: {exc}", file=sys.stderr)
        return 2

    exit_code = _evaluate_diff_exit(
        report, fail_on=args.fail_on, fail_on_evasion=bool(args.fail_on_evasion)
    )
    rendered_text, bundle_bytes = render_diff_rounds_output(
        report,
        output_format=args.output_format,
        ledger=default_attestation_ledger,
        store=store,
    )
    if bundle_bytes is not None:
        out_p = args.output or Path(
            f"{report.baseline_packet_id}_VS_{report.incoming_packet_id}.lexpack.zip"
        )
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(bundle_bytes)
        print(
            f"Wrote diff-rounds LEXPACK -> {out_p} (exit={exit_code})", file=sys.stderr
        )
        return exit_code

    assert rendered_text is not None
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered_text + "\n", encoding="utf-8")
        print(
            f"Wrote diff-rounds {args.output_format.upper()} -> {args.output} (exit={exit_code})",
            file=sys.stderr,
        )
    else:
        print(rendered_text)
    return exit_code
