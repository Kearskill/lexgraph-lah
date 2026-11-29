"""
Offline Zero-Token "Contract-as-Code" CLI with OASIS SARIF 2.1.0 Output (`lexgraph-lah audit`).

Recursively scans single contracts, directories, or multi-document Deal-Room packets
(`.docx`, `.pdf`, `.txt`) in $0.00 USD deterministic mode (`0` LLM tokens), supporting:
  - `--as-of YYYY-MM-DD`
  - `--territory "<Malaysian Scope>"`
  - `--regimes ACT_709,ACT_854,...`
  - `--deal-room`
  - `--format table|json|markdown|sarif`
  - `--fail-on BREACH|WARNING|NONE`
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import date
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from lexgraph_lah.compliance.deal_room_verifier import verify_deal_room_coherence
from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.graph.deontic_solver import (
    ALL_SUPPORTED_REGIMES,
    DeonticEnvelopeResolver,
    normalize_regimes,
)
from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)
from lexgraph_lah.ingestion.contract_ast import (
    build_contract_ast,
    extract_contract_paragraphs,
)
from lexgraph_lah.middleware.pii_scrubber import scrub_malaysian_pii
from lexgraph_lah.schemas.domain import (
    DealRoomDocumentInput,
    DealRoomVerifyRequest,
    RiskSeverity,
    TerritorialScope,
)
from lexgraph_lah.security.doc_firewall import scan_document_security

_SUPPORTED_EXTS: frozenset[str] = frozenset({".docx", ".pdf", ".txt"})
_FAIL_ON_CHOICES: tuple[str, ...] = ("BREACH", "WARNING", "NONE")
_FORMAT_CHOICES: tuple[str, ...] = ("table", "json", "markdown", "sarif")


class CLIAuditFinding(BaseModel):
    rule_id: str
    category: str
    severity: RiskSeverity
    artifact_uri: str
    clause_id: str = "SEC-1.0"
    start_line: int = 1
    deontic_modality: str = "OBLIGATION"
    is_voluntary_guideline: bool = False
    is_pre_commencement_advisory: bool = False
    statutory_node_ids: list[str] = Field(default_factory=list)
    message: str
    recommended_redline: str = ""


def _discover_target_files(raw_paths: list[str]) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()
    for raw in raw_paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Audit path not found: {raw}")
        if p.is_file():
            resolved = p.resolve()
            if resolved not in seen:
                seen.add(resolved)
                found.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in _SUPPORTED_EXTS:
                    resolved = child.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        found.append(child)
    return found


def _to_sarif_uri(file_path: Path, base_dir: Path) -> str:
    try:
        rel = file_path.resolve().relative_to(base_dir.resolve())
        return rel.as_posix()
    except ValueError:
        return file_path.name


def _estimate_start_line(text: str, quote: str) -> int:
    if not text or not quote:
        return 1
    snippet = quote.strip()[:60]
    idx = text.find(snippet)
    if idx == -1:
        return 1
    return text[:idx].count("\n") + 1


def _severity_to_sarif_level(
    finding: CLIAuditFinding,
) -> Literal["error", "warning", "note"]:
    if finding.is_voluntary_guideline:
        return "note"
    if finding.is_pre_commencement_advisory:
        return "warning"
    if finding.severity in {RiskSeverity.CRITICAL, RiskSeverity.HIGH}:
        return "error"
    if finding.severity == RiskSeverity.MEDIUM:
        return "warning"
    return "note"


def _make_rule_id(statutory_nodes: list[str], fallback_label: str) -> str:
    if statutory_nodes:
        primary = statutory_nodes[0].upper().replace(" ", "-")
        return f"LEX-{primary}"
    slug = "".join(c if c.isalnum() else "-" for c in fallback_label.upper()).strip("-")
    while "--" in slug:
        slug = slug.replace("--", "-")
    return f"LEX-{slug[:36] or 'RULE'}"


def _scan_single_file(
    file_path: Path,
    *,
    artifact_uri: str,
    as_of_date: date,
    territorial_scope: TerritorialScope,
    regimes: list[str],
    store: TemporalGraphStore,
) -> tuple[list[CLIAuditFinding], str]:
    raw_bytes = file_path.read_bytes()
    doc_id = file_path.stem
    sec_report = scan_document_security(
        document_id=doc_id,
        file_bytes=raw_bytes,
        filename=file_path.name,
    )
    findings: list[CLIAuditFinding] = []
    for sf in sec_report.findings:
        findings.append(
            CLIAuditFinding(
                rule_id=f"LEX-SEC-{sf.category}",
                category=sf.category,
                severity=sf.severity,
                artifact_uri=artifact_uri,
                clause_id=sf.location or "SECURITY-LAYER",
                start_line=1,
                deontic_modality="PROHIBITION",
                statutory_node_ids=["CCA-1997-SEC-5-V1"],
                message=sf.rationale,
                recommended_redline="Remove hidden/adversarial OOXML/PDF/BiDi payload prior to execution.",
            )
        )

    _, _, extracted_raw, doc_tables, _ = extract_contract_paragraphs(
        raw_text=sec_report.sanitized_text,
        file_bytes=raw_bytes,
        filename=file_path.name,
    )
    visible_text = sec_report.sanitized_text or extracted_raw
    if doc_tables:
        table_lines = [" | ".join(row) for tbl in doc_tables for row in tbl.rows if row]
        if table_lines:
            visible_text = f"{visible_text}\n" + "\n".join(table_lines)

    scrubbed = scrub_malaysian_pii(visible_text)
    ast_graph, _ = build_contract_ast(
        document_id=doc_id,
        raw_text=scrubbed.masked_text or "[EMPTY_DOCUMENT]",
        token_style="vault",
    )

    resolver = DeonticEnvelopeResolver(store)
    envelope = resolver.resolve(
        regimes=regimes,
        as_of_date=as_of_date,
        territorial_scope=territorial_scope,
    )

    # Zero-token fiscal, AI governance, Gig Act 872, Insolvency Act 877 & Procurement Act 882 checks
    fiscal_clauses = evaluate_fiscal_aige_clauses(
        ast_graph=ast_graph,
        envelope=envelope,
        as_of_date=as_of_date,
        store=store,
        active_statute_ids=set(envelope.active_node_ids),
    )
    for fc in fiscal_clauses:
        findings.append(
            CLIAuditFinding(
                rule_id=_make_rule_id(fc.violated_statute_ids, fc.category),
                category=fc.category,
                severity=fc.severity,
                artifact_uri=artifact_uri,
                clause_id=fc.clause_id,
                start_line=_estimate_start_line(scrubbed.masked_text, fc.exact_quote),
                deontic_modality=fc.deontic_modality or "OBLIGATION",
                is_voluntary_guideline=fc.is_voluntary_guideline,
                is_pre_commencement_advisory=fc.is_pre_commencement_advisory,
                statutory_node_ids=list(fc.violated_statute_ids),
                message=fc.rationale,
                recommended_redline=fc.recommended_redline,
            )
        )

    # Zero-token Core PDPA / Act 854 / BNM RMiT Notice SLA & Statutory Liability Checks
    notice_bound = envelope.resolved_bounds.get("incident_notice_max_hours")
    target_hours = (
        float(notice_bound.strictest_value)
        if notice_bound
        and isinstance(notice_bound.strictest_value, (int, float))
        and not isinstance(notice_bound.strictest_value, bool)
        else 72.0
    )
    dom_node_id = (
        notice_bound.dominating_node_id if notice_bound else "PDPA-2010-SEC-12B-V1"
    )
    dom_cite = notice_bound.dominating_citation if notice_bound else "Act 709 s. 12B"

    for cnode in ast_graph.clauses:
        m = cnode.extracted_metrics
        notice_h = m.get("incident_notice_max_hours")
        if (
            isinstance(notice_h, (int, float))
            and not isinstance(notice_h, bool)
            and float(notice_h) > target_hours
        ):
            findings.append(
                CLIAuditFinding(
                    rule_id=_make_rule_id([dom_node_id], "INCIDENT-NOTICE-SLA"),
                    category="Mandatory Incident Notification Window Breach",
                    severity=RiskSeverity.HIGH,
                    artifact_uri=artifact_uri,
                    clause_id=cnode.clause_id,
                    start_line=_estimate_start_line(scrubbed.masked_text, cnode.text),
                    deontic_modality="OBLIGATION",
                    statutory_node_ids=[dom_node_id],
                    message=(
                        f"{cnode.clause_id} permits {float(notice_h):g}h incident notification, "
                        f"violating strictest Malaysian statutory envelope <= {target_hours:g}h ({dom_cite})."
                    ),
                    recommended_redline=(
                        f"Notify Client and relevant regulators strictly within <= {target_hours:g} hours "
                        f"of incident discovery pursuant to {dom_cite}."
                    ),
                )
            )

        if m.get("processor_direct_liability") == "zero_statutory_liability_waiver":
            findings.append(
                CLIAuditFinding(
                    rule_id="LEX-PDPA-2010-SEC-9-V2",
                    category="Unlawful Data Processor Statutory Liability Exclusion",
                    severity=RiskSeverity.CRITICAL,
                    artifact_uri=artifact_uri,
                    clause_id=cnode.clause_id,
                    start_line=_estimate_start_line(scrubbed.masked_text, cnode.text),
                    deontic_modality="PROHIBITION",
                    statutory_node_ids=["PDPA-2010-SEC-9-V2"],
                    message=(
                        f"{cnode.clause_id} excludes direct Data Processor statutory liability contrary "
                        "to PDPA 2010 [Act 709 / Act A1727] Section 9."
                    ),
                    recommended_redline=(
                        "Data Processor shall comply directly with PDPA 2010 [Act 709 / Act A1727] s. 9 "
                        "security safeguards and bear direct statutory accountability."
                    ),
                )
            )

    return findings, scrubbed.masked_text


def build_sarif_210_log(
    *,
    findings: list[CLIAuditFinding],
    as_of_date: date,
    territorial_scope: TerritorialScope,
    regimes: list[str],
) -> dict[str, Any]:
    """Emits an OASIS SARIF 2.1.0 JSON structure suitable for GitHub Code Scanning."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        level = _severity_to_sarif_level(f)
        if f.rule_id not in rules_by_id:
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "name": f.category,
                "shortDescription": {"text": f.category},
                "fullDescription": {"text": f.message},
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": ["legal-compliance", "malaysia", *f.statutory_node_ids[:3]],
                    "statutory_node_ids": f.statutory_node_ids,
                },
            }

        results.append(
            {
                "ruleId": f.rule_id,
                "level": level,
                "message": {"text": f"[{f.clause_id}] {f.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f.artifact_uri,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {"startLine": max(1, f.start_line)},
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": hashlib.sha256(
                        f"{f.artifact_uri}|{f.rule_id}|{f.clause_id}".encode()
                    ).hexdigest()[:16]
                },
                "properties": {
                    "severity": f.severity.value,
                    "clause_id": f.clause_id,
                    "as_of_date": as_of_date.isoformat(),
                    "territorial_scope": territorial_scope.value,
                    "deontic_modality": f.deontic_modality,
                    "statutory_node_ids": f.statutory_node_ids,
                    "recommended_redline": f.recommended_redline,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "lexgraph-lah",
                        "informationUri": "https://github.com/Kearskill/lexgraph-lah",
                        "semanticVersion": "0.2.0",
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "as_of_date": as_of_date.isoformat(),
                            "territorial_scope": territorial_scope.value,
                            "regimes": regimes,
                            "llm_tokens_used": 0,
                            "cost_usd": 0.0,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }


def _evaluate_exit_code(
    findings: list[CLIAuditFinding],
    *,
    fail_on: Literal["BREACH", "WARNING", "NONE"],
) -> int:
    if fail_on == "NONE":
        return 0
    if fail_on == "WARNING":
        return 1 if len(findings) > 0 else 0
    # fail_on == "BREACH"
    breaches = [
        f
        for f in findings
        if f.severity in {RiskSeverity.HIGH, RiskSeverity.CRITICAL}
        and not f.is_voluntary_guideline
        and not f.is_pre_commencement_advisory
    ]
    return 1 if len(breaches) > 0 else 0


def _format_table_output(findings: list[CLIAuditFinding], file_count: int) -> str:
    if not findings:
        return f"PASS: Scanned {file_count} contract artifact(s) with 0 statutory findings ($0.00 USD / 0 tokens)."
    lines = [
        f"lexgraph-lah Contract-as-Code Audit ({file_count} file(s), {len(findings)} finding(s), $0.00 USD):",
        "SEVERITY  | RULE ID                     | FILE -> CLAUSE               | SUMMARY",
        "-" * 96,
    ]
    for f in findings:
        loc = f"{f.artifact_uri}:{f.clause_id}"
        lines.append(
            f"{f.severity.value:<9} | {f.rule_id:<27} | {loc:<28} | {f.message[:80]}"
        )
    return "\n".join(lines)


def _format_markdown_output(
    findings: list[CLIAuditFinding],
    *,
    file_count: int,
    as_of_date: date,
    scope: TerritorialScope,
) -> str:
    header = (
        f"## lexgraph-lah Contract Compliance Audit\n\n"
        f"- **Files Scanned:** `{file_count}` | **As-Of Date:** `{as_of_date.isoformat()}` | "
        f"**Territory:** `{scope.value}` | **Cost:** `$0.00 USD` (`0` tokens)\n\n"
    )
    if not findings:
        return header + "Zero statutory regressions or deal-room conflicts detected.\n"
    rows = [
        "| Severity | Rule ID | File & Clause | Statutory Citation | Summary |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for f in findings:
        cites = ", ".join(f.statutory_node_ids) or "-"
        rows.append(
            f"| `{f.severity.value}` | `{f.rule_id}` | `{f.artifact_uri}` (`{f.clause_id}`) | `{cites}` | {f.message} |"
        )
    return header + "\n".join(rows) + "\n"


def run_cli_audit(
    *,
    paths: list[str],
    as_of_date: date,
    territorial_scope: TerritorialScope,
    regimes: list[str],
    deal_room: bool = False,
    output_format: Literal["table", "json", "markdown", "sarif"] = "table",
    output_path: Path | None = None,
    fail_on: Literal["BREACH", "WARNING", "NONE"] = "BREACH",
    store: TemporalGraphStore | None = None,
) -> tuple[int, str]:
    """Executes offline contract-as-code scanning and returns `(exit_code, formatted_output)`."""
    target_files = _discover_target_files(paths)
    base_dir = Path.cwd()
    graph_store = store or get_default_temporal_store()

    all_findings: list[CLIAuditFinding] = []
    deal_room_inputs: list[DealRoomDocumentInput] = []
    uri_by_doc_id: dict[str, str] = {}

    for fp in target_files:
        uri = _to_sarif_uri(fp, base_dir)
        file_findings, masked_txt = _scan_single_file(
            fp,
            artifact_uri=uri,
            as_of_date=as_of_date,
            territorial_scope=territorial_scope,
            regimes=regimes,
            store=graph_store,
        )
        all_findings.extend(file_findings)
        uri_by_doc_id[fp.stem] = uri
        if deal_room:
            deal_room_inputs.append(
                DealRoomDocumentInput(
                    doc_id=fp.stem,
                    title=fp.name,
                    filename=fp.name,
                    raw_text=masked_txt,
                )
            )

    if deal_room and len(deal_room_inputs) >= 2:
        packet = deal_room_inputs[:10]
        dr_report = verify_deal_room_coherence(
            DealRoomVerifyRequest(
                packet_id="CLI-DEAL-ROOM",
                documents=packet,
                as_of_date=as_of_date,
                regimes=regimes,
                territorial_scope=territorial_scope,
            ),
            store=graph_store,
        )
        for conf in dr_report.conflicts:
            all_findings.append(
                CLIAuditFinding(
                    rule_id=f"LEX-DR-{conf.conflict_type}",
                    category=f"Deal-Room {conf.conflict_type}",
                    severity=conf.severity,
                    artifact_uri=uri_by_doc_id.get(
                        conf.source_doc_id, conf.source_doc_id
                    ),
                    clause_id=f"{conf.source_doc_id}->{conf.target_doc_id}",
                    start_line=1,
                    deontic_modality="PROHIBITION",
                    statutory_node_ids=list(conf.statutory_node_ids),
                    message=conf.description,
                    recommended_redline=conf.remediation_en,
                )
            )

    exit_code = _evaluate_exit_code(all_findings, fail_on=fail_on)

    if output_format == "sarif":
        rendered = json.dumps(
            build_sarif_210_log(
                findings=all_findings,
                as_of_date=as_of_date,
                territorial_scope=territorial_scope,
                regimes=regimes,
            ),
            indent=2,
        )
    elif output_format == "json":
        rendered = json.dumps(
            {
                "files_scanned": len(target_files),
                "as_of_date": as_of_date.isoformat(),
                "territorial_scope": territorial_scope.value,
                "regimes": regimes,
                "fail_on": fail_on,
                "exit_code": exit_code,
                "llm_tokens": 0,
                "cost_usd": 0.0,
                "findings": [f.model_dump(mode="json") for f in all_findings],
            },
            indent=2,
        )
    elif output_format == "markdown":
        rendered = _format_markdown_output(
            all_findings,
            file_count=len(target_files),
            as_of_date=as_of_date,
            scope=territorial_scope,
        )
    else:
        rendered = _format_table_output(all_findings, len(target_files))

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered + "\n", encoding="utf-8")

    return exit_code, rendered


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lexgraph-lah audit",
        description="Zero-server Contract-as-Code compliance scanner with OASIS SARIF 2.1.0 output ($0.00 USD).",
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="Contract file(s) or directory (.docx, .pdf, .txt) to audit.",
    )
    parser.add_argument(
        "--as-of",
        dest="as_of",
        default="2026-03-15",
        help="Point-in-time Malaysian statutory evaluation date (YYYY-MM-DD).",
    )
    parser.add_argument(
        "--territory",
        default=TerritorialScope.ALL_MALAYSIA.value,
        help="Malaysian territorial scope (e.g., 'All Malaysia', 'Sabah', 'Sarawak').",
    )
    parser.add_argument(
        "--regimes",
        default=",".join(ALL_SUPPORTED_REGIMES),
        help="Comma-separated statutory regime codes (default: all seeded regimes).",
    )
    parser.add_argument(
        "--deal-room",
        action="store_true",
        help="Also run cross-document Deal-Room Precedence & Flow-Down Coherence checks across scanned files.",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=_FORMAT_CHOICES,
        default="table",
        help="Output format (table | json | markdown | sarif).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional output file path (defaults to stdout).",
    )
    parser.add_argument(
        "--fail-on",
        dest="fail_on",
        choices=_FAIL_ON_CHOICES,
        default="BREACH",
        help="Exit status threshold: BREACH (HIGH/CRITICAL mandatory), WARNING (any), or NONE (always 0).",
    )
    args = parser.parse_args(argv)

    eff_date = date.fromisoformat(args.as_of)
    scope = TerritorialScope(args.territory)
    regimes = normalize_regimes(
        [r.strip() for r in args.regimes.split(",") if r.strip()]
    )

    code, rendered = run_cli_audit(
        paths=args.paths,
        as_of_date=eff_date,
        territorial_scope=scope,
        regimes=regimes,
        deal_room=bool(args.deal_room),
        output_format=args.output_format,
        output_path=args.output,
        fail_on=args.fail_on,
    )
    if args.output is None:
        print(rendered)
    else:
        print(
            f"Wrote {args.output_format.upper()} report -> {args.output} (exit={code})",
            file=sys.stderr,
        )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
