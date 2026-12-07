"""Output formatters & SARIF/JUnit/LexPack renderers for `lexgraph-lah diff-rounds`."""

from __future__ import annotations

import json

from lexgraph_lah.attestation.bundle import build_lexpack_bundle
from lexgraph_lah.cli.junit import build_junit_xml
from lexgraph_lah.cli.sarif import (
    CLIAuditFinding,
    build_sarif_210_log,
)
from lexgraph_lah.deal_room.round_diff_models import DealRoomRoundDiffReport
from lexgraph_lah.graph.temporal_store import TemporalGraphStore
from lexgraph_lah.schemas.domain import RiskSeverity
from lexgraph_lah.security.attestation_ledger import AttestationLedger

_ACTIONABLE_DELTAS = {
    "CROSS_DOCUMENT_EVASION",
    "DIRECT_DEONTIC_REGRESSION",
    "STALLED_UNRESOLVED",
    "PLAYBOOK_CONCESSION_WITHIN_FLOOR",
}


def deltas_to_cli_findings(report: DealRoomRoundDiffReport) -> list[CLIAuditFinding]:
    """Converts round-diff deltas and pre-commencement advisories to CLI findings."""
    out: list[CLIAuditFinding] = []
    for d in report.clause_deltas:
        if d.classification not in _ACTIONABLE_DELTAS:
            continue
        out.append(
            CLIAuditFinding(
                rule_id=d.classification,
                category=d.classification,
                severity=d.severity,
                artifact_uri=f"{d.doc_id}/{d.clause_id}",
                clause_id=d.clause_id,
                start_line=1,
                deontic_modality=d.deontic_modality,
                is_voluntary_guideline=d.deontic_modality == "VOLUNTARY_GUIDELINE",
                is_pre_commencement_advisory=(
                    d.deontic_modality == "PRE_COMMENCEMENT_ADVISORY"
                ),
                statutory_node_ids=list(d.statutory_node_ids),
                message=d.summary,
                recommended_redline=d.remediation_en or d.summary,
            )
        )
    for adv in report.advisories:
        out.append(
            CLIAuditFinding(
                rule_id="PRE_COMMENCEMENT_ADVISORY",
                category=adv.category,
                severity=RiskSeverity.LOW,
                artifact_uri=adv.clause_id,
                clause_id=adv.clause_id,
                start_line=1,
                deontic_modality=adv.deontic_modality or "OBLIGATION",
                is_pre_commencement_advisory=True,
                statutory_node_ids=list(adv.violated_statute_ids),
                message=adv.rationale,
                recommended_redline=adv.recommended_redline,
            )
        )
    return out


def format_diff_rounds_table(report: DealRoomRoundDiffReport) -> str:
    """Formats concise deterministic terminal summary table ($0.00 USD / 0 tokens)."""
    auths = ", ".join(report.signoff_matrix.required_authorities)
    lines = [
        f"Deal-Room Round Diff: {report.baseline_packet_id} -> {report.incoming_packet_id}",
        f"As-Of Date        : {report.as_of_date.isoformat()} | Territory: {report.territorial_scope.value}",
        f"Convergence Score : {report.convergence_score:.2f} | Blocked: {report.signoff_matrix.is_hard_blocked}",
        f"Sign-Off Gate     : {auths}",
        f"Telemetry         : 0 tokens | $0.00 USD | {report.telemetry.latency_ms:.2f} ms",
        "",
        "DELTA SUMMARY:",
    ]
    for k, v in report.summary_counts.items():
        lines.append(f"  - {k}: {v}")
    if report.evasion_witnesses:
        lines.append("")
        lines.append("EVASION WITNESSES:")
        for w in report.evasion_witnesses:
            lines.append(
                f"  * [{w.evasion_kind}] {w.evading_doc_id}/{w.evading_clause_id} "
                f"neutralized {w.remediated_doc_id}/{w.remediated_clause_id} ({w.breach_key})"
            )
    if report.concession_margins:
        lines.append("")
        lines.append("CONCESSION HEADROOM:")
        for m in report.concession_margins[:10]:
            lines.append(
                f"  - {m.doc_id}/{m.clause_id} {m.metric_key}: {m.current_value:g}{m.unit} "
                f"(floor {m.statutory_floor:g}{m.unit}, headroom {m.concession_headroom:+g}) [{m.status}]"
            )
    return "\n".join(lines)


def render_diff_rounds_output(
    report: DealRoomRoundDiffReport,
    *,
    output_format: str,
    ledger: AttestationLedger,
    store: TemporalGraphStore,
) -> tuple[str | None, bytes | None]:
    """Returns `(text_output, binary_lexpack_bytes)` for `lexgraph-lah diff-rounds`."""
    if output_format == "lexpack":
        bundle = build_lexpack_bundle(
            report.manifest_id,
            ledger=ledger,
            store=store,
            tenant_id="cli-offline",
            extra_files={
                "round_diff_report.json": report.model_dump_json(indent=2).encode(
                    "utf-8"
                )
            },
        )
        return None, bundle
    if output_format == "json":
        return report.model_dump_json(indent=2), None
    findings = deltas_to_cli_findings(report)
    if output_format == "sarif":
        return (
            json.dumps(
                build_sarif_210_log(
                    findings=findings,
                    as_of_date=report.as_of_date,
                    territorial_scope=report.territorial_scope,
                    regimes=report.regimes_evaluated,
                ),
                indent=2,
            ),
            None,
        )
    if output_format == "junit":
        return (
            build_junit_xml(
                findings,
                suite_name="lexgraph-lah-diff-rounds",
                file_count=max(1, len(report.clause_deltas)),
                as_of_date=report.as_of_date,
            ),
            None,
        )
    return format_diff_rounds_table(report), None
