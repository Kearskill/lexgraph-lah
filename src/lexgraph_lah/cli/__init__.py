"""Offline CLI modules for zero-server Contract-as-Code scanning (`lexgraph-lah`)."""

from lexgraph_lah.cli.audit_cli import main, run_cli_audit
from lexgraph_lah.cli.commands import dispatch_cli_subcommand
from lexgraph_lah.cli.junit import build_junit_xml
from lexgraph_lah.cli.sarif import (
    CLIAuditFinding,
    build_sarif_210_log,
    filter_baseline_findings,
    load_baseline_fingerprints,
)

__all__ = [
    "CLIAuditFinding",
    "build_junit_xml",
    "build_sarif_210_log",
    "dispatch_cli_subcommand",
    "filter_baseline_findings",
    "load_baseline_fingerprints",
    "main",
    "run_cli_audit",
]
