"""
Unified Offline CLI Subcommand Handlers ($0.00 USD / 0 LLM tokens, zero server required):
  - `deal-room`: Multi-document Deal-Room Coherence + Omnibus `.docx` compilation
  - `diff-statute`: Point-in-time Malaysian statutory amendment & commencement lineage diff
  - `regulatory-pack`: Bilingual Regulator Filing & Closing Dossier compiler (`json|docx|lexpack`)
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from datetime import date
from pathlib import Path
from typing import Any

from lexgraph_lah.cli.audit_cli import (
    _discover_target_files,
    _evaluate_exit_code,
    _to_sarif_uri,
)
from lexgraph_lah.cli.audit_cli import main as audit_main
from lexgraph_lah.cli.diff_rounds_cli import run_diff_rounds_cli
from lexgraph_lah.cli.junit import build_junit_xml
from lexgraph_lah.cli.sarif import (
    CLIAuditFinding,
    build_sarif_210_log,
    filter_baseline_findings,
    load_baseline_fingerprints,
)
from lexgraph_lah.cli.v2_commands import V2_SUBCOMMAND_HANDLERS
from lexgraph_lah.compliance.regulatory_pack import compile_regulatory_pack
from lexgraph_lah.deal_room import (
    DealRoomDocumentInput,
    DealRoomVerifyRequest,
    default_deal_room_store,
    extract_deal_room_docs_from_zip,
    verify_deal_room_coherence,
)
from lexgraph_lah.drafting.omnibus_addendum import (
    compile_deal_room_lexpack,
    compile_omnibus_addendum,
)
from lexgraph_lah.graph.deontic_solver import (
    ALL_SUPPORTED_REGIMES,
    normalize_regime_key,
    normalize_regimes,
)
from lexgraph_lah.graph.diff_engine import diff_statute_lineage
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.middleware.pii_scrubber import default_pii_session_store
from lexgraph_lah.schemas.domain import (
    DealRoomDocRole,
    RegulatoryPackRequest,
    StatutoryVersionDiff,
    TerritorialScope,
)
from lexgraph_lah.security.attestation_ledger import default_attestation_ledger


def _parse_roles_json_arg(raw: str | None) -> dict[str, DealRoomDocRole] | None:
    if not raw or not raw.strip():
        return None
    stripped = raw.strip()
    candidate_path = Path(stripped)
    text_val = (
        candidate_path.read_text(encoding="utf-8")
        if not stripped.startswith("{") and candidate_path.is_file()
        else stripped
    )
    parsed = json.loads(text_val)
    if not isinstance(parsed, dict):
        raise TypeError(
            "--roles-json must be a JSON object mapping doc names to roles."
        )
    return {str(k): str(v) for k, v in parsed.items()}  # type: ignore[misc]


def _load_doc_input(file_path: Path) -> DealRoomDocumentInput:
    raw = file_path.read_bytes()
    ext = file_path.suffix.lower()
    b64 = base64.b64encode(raw).decode("ascii")
    if ext == ".docx":
        return DealRoomDocumentInput(
            doc_id=file_path.stem,
            title=file_path.name,
            filename=file_path.name,
            docx_base64=b64,
        )
    if ext == ".pdf":
        return DealRoomDocumentInput(
            doc_id=file_path.stem,
            title=file_path.name,
            filename=file_path.name,
            pdf_base64=b64,
        )
    return DealRoomDocumentInput(
        doc_id=file_path.stem,
        title=file_path.name,
        filename=file_path.name,
        raw_text=raw.decode("utf-8", errors="replace"),
    )


def run_deal_room_cli(argv: list[str] | None = None) -> int:
    """Offline `lexgraph-lah deal-room` verifier + optional Omnibus `.docx` / `.lexpack.zip` generator."""
    parser = argparse.ArgumentParser(
        prog="lexgraph-lah deal-room",
        description="Verify cross-document Deal-Room coherence & compile Omnibus Addendum / .lexpack.zip offline ($0.00 USD).",
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="Deal-room .zip archive, directory, or 2..15 .docx/.pdf/.txt files.",
    )
    parser.add_argument("--packet-id", dest="packet_id", default="CLI-DEAL-PACKET")
    parser.add_argument("--as-of", dest="as_of", default="2026-09-15")
    parser.add_argument(
        "--territory",
        default=TerritorialScope.ALL_MALAYSIA.value,
    )
    parser.add_argument(
        "--regimes",
        default=",".join(ALL_SUPPORTED_REGIMES),
    )
    parser.add_argument(
        "--roles-json",
        dest="roles_json",
        default=None,
        help="Optional JSON object (or .json path) overriding detected document roles.",
    )
    parser.add_argument(
        "--rehydrate-pii",
        dest="rehydrate_pii",
        action="store_true",
        help="Re-hydrate vaulted Malaysian PII locally in compiled Omnibus .docx / .lexpack.zip.",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=("table", "json", "markdown", "sarif", "junit", "lexpack"),
        default="table",
    )
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument(
        "--baseline-sarif", dest="baseline_sarif", type=Path, default=None
    )
    parser.add_argument(
        "--compile-addendum",
        dest="compile_addendum",
        type=Path,
        default=None,
        help="Optional output .docx path for deterministic Bilingual Omnibus Addendum.",
    )
    parser.add_argument(
        "--fail-on",
        dest="fail_on",
        choices=("BREACH", "WARNING", "NONE"),
        default="BREACH",
    )
    args = parser.parse_args(argv)

    role_overrides = _parse_roles_json_arg(args.roles_json)
    single_zip: Path | None = (
        Path(args.paths[0])
        if len(args.paths) == 1
        and Path(args.paths[0]).is_file()
        and Path(args.paths[0]).suffix.lower() == ".zip"
        else None
    )
    if single_zip is not None:
        docs = extract_deal_room_docs_from_zip(
            single_zip.read_bytes(), role_overrides=role_overrides
        )
        uri_by_doc_id = {d.doc_id: (d.filename or d.doc_id) for d in docs}
        file_count = len(docs)
    else:
        target_files = _discover_target_files(args.paths)
        if len(target_files) < 2 or len(target_files) > 15:
            raise ValueError(
                f"Deal-room verification requires 2..15 files; discovered {len(target_files)}."
            )
        docs = [_load_doc_input(fp) for fp in target_files]
        if role_overrides:
            for d in docs:
                ov = role_overrides.get(d.doc_id) or (
                    role_overrides.get(d.filename) if d.filename else None
                )
                if ov is not None:
                    d.doc_role = ov
        base_dir = Path.cwd()
        uri_by_doc_id = {fp.stem: _to_sarif_uri(fp, base_dir) for fp in target_files}
        file_count = len(target_files)

    eff_date = date.fromisoformat(args.as_of)
    scope = TerritorialScope(args.territory)
    regimes = normalize_regimes(
        [r.strip() for r in args.regimes.split(",") if r.strip()]
    )

    req = DealRoomVerifyRequest(
        packet_id=args.packet_id,
        documents=docs,
        as_of_date=eff_date,
        regimes=regimes,
        territorial_scope=scope,
    )
    store = get_default_temporal_store()
    report = verify_deal_room_coherence(
        req,
        tenant_id="cli-offline",
        store=store,
        ledger=default_attestation_ledger,
        pii_store=default_pii_session_store,
    )

    if args.compile_addendum is not None or args.output_format == "lexpack":
        rec = default_deal_room_store.save_packet(
            tenant_id="cli-offline", request=req, report=report
        )
        if args.compile_addendum is not None:
            docx_bytes, _meta = compile_omnibus_addendum(
                rec,
                tenant_id="cli-offline",
                rehydrate_pii=args.rehydrate_pii,
                pii_store=default_pii_session_store,
                ledger=default_attestation_ledger,
                store=store,
            )
            args.compile_addendum.parent.mkdir(parents=True, exist_ok=True)
            args.compile_addendum.write_bytes(docx_bytes)

    findings = [
        CLIAuditFinding(
            rule_id=f"LEX-DR-{conf.conflict_type}",
            category=f"Deal-Room {conf.conflict_type}",
            severity=conf.severity,
            artifact_uri=uri_by_doc_id.get(conf.source_doc_id, conf.source_doc_id),
            clause_id=conf.source_clause_ref
            or f"{conf.source_doc_id}->{conf.target_doc_id}",
            start_line=1,
            deontic_modality="PROHIBITION",
            statutory_node_ids=list(conf.statutory_node_ids),
            message=conf.description,
            recommended_redline=conf.remediation_en,
        )
        for conf in report.conflicts
    ]

    suppressed = 0
    if args.baseline_sarif is not None:
        base_fps = load_baseline_fingerprints(args.baseline_sarif)
        findings, suppressed = filter_baseline_findings(findings, base_fps)

    exit_code = _evaluate_exit_code(findings, fail_on=args.fail_on)

    if args.output_format == "lexpack":
        out_lexpack = args.output or Path(f"{report.packet_id}.lexpack.zip")
        bundle_bytes, _lex_meta = compile_deal_room_lexpack(
            rec,
            tenant_id="cli-offline",
            rehydrate_pii=args.rehydrate_pii,
            pii_store=default_pii_session_store,
            ledger=default_attestation_ledger,
            store=store,
        )
        out_lexpack.parent.mkdir(parents=True, exist_ok=True)
        out_lexpack.write_bytes(bundle_bytes)
        print(
            f"Wrote deal-room LEXPACK -> {out_lexpack} (exit={exit_code})",
            file=sys.stderr,
        )
        return exit_code

    if args.output_format == "sarif":
        rendered = json.dumps(
            build_sarif_210_log(
                findings=findings,
                as_of_date=eff_date,
                territorial_scope=scope,
                regimes=regimes,
                suppressed_count=suppressed,
            ),
            indent=2,
        )
    elif args.output_format == "junit":
        rendered = build_junit_xml(
            findings,
            suite_name="lexgraph-lah-deal-room",
            file_count=file_count,
            as_of_date=eff_date,
        )
    elif args.output_format == "json":
        rendered = report.model_dump_json(indent=2)
    elif args.output_format == "markdown":
        rows = "\n".join(
            f"| `{c.conflict_id}` | `{c.conflict_type}` | `{c.severity.value}` | `{' -> '.join(c.document_chain)}` | {c.description} |"
            for c in report.conflicts
        )
        rendered = (
            f"## Deal-Room Coherence: {report.packet_id}\n\n"
            f"- **Coherent:** `{report.is_coherent}` | **Conflicts:** `{len(report.conflicts)}` | **Cost:** `$0.00 USD`\n\n"
            f"| ID | Type | Severity | Chain | Summary |\n| :--- | :--- | :--- | :--- | :--- |\n{rows}\n"
        )
    else:
        rendered = (
            f"Deal-Room {report.packet_id}: coherent={report.is_coherent} "
            f"risk={report.overall_risk.value} conflicts={len(report.conflicts)} ($0.00 USD)"
        )

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
        print(
            f"Wrote deal-room {args.output_format.upper()} -> {args.output} (exit={exit_code})",
            file=sys.stderr,
        )
    else:
        print(rendered)
    return exit_code


def _resolve_diff_targets(raw_act_or_id: str) -> list[str]:
    store = get_default_temporal_store()
    if raw_act_or_id in store.nodes:
        return [raw_act_or_id]
    low = raw_act_or_id.strip().lower()
    for nid in store.nodes:
        if nid.lower() == low:
            return [nid]
    canon_regime = normalize_regime_key(raw_act_or_id)
    seen_roots: set[tuple[str, str]] = set()
    targets: list[str] = []
    for nid, node in sorted(store.nodes.items()):
        if node.language != "en":
            continue
        if (node.regime_code or "").upper() == canon_regime or canon_regime.replace(
            "_", " "
        ) in node.act_number.upper():
            key = (node.act_number, node.section_code)
            if key not in seen_roots:
                seen_roots.add(key)
                targets.append(nid)
    if not targets:
        raise KeyError(f"No statutory nodes matched '{raw_act_or_id}'.")
    return targets


def run_diff_statute_cli(argv: list[str] | None = None) -> int:
    """Offline `lexgraph-lah diff-statute` lineage diff across Malaysian amendments."""
    parser = argparse.ArgumentParser(
        prog="lexgraph-lah diff-statute",
        description="Compute deterministic bi-temporal Malaysian statutory amendment diffs ($0.00 USD).",
    )
    parser.add_argument(
        "--act",
        required=True,
        help="Statutory provision ID (e.g. PDPA-2010-SEC-9-V1) or regime/act code (e.g. PDPA, ACT_378, ACT_877).",
    )
    parser.add_argument(
        "--from", dest="from_date", required=True, help="Start date (YYYY-MM-DD)."
    )
    parser.add_argument(
        "--to", dest="to_date", required=True, help="End date (YYYY-MM-DD)."
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=("table", "json", "markdown"),
        default="table",
    )
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)

    from_d = date.fromisoformat(args.from_date)
    to_d = date.fromisoformat(args.to_date)
    store = get_default_temporal_store()
    provision_ids = _resolve_diff_targets(args.act)

    diffs: list[StatutoryVersionDiff] = [
        diff_statute_lineage(pid, from_d, to_d, store=store) for pid in provision_ids
    ]

    if args.output_format == "json":
        rendered = json.dumps(
            {
                "query": args.act,
                "from_date": from_d.isoformat(),
                "to_date": to_d.isoformat(),
                "total_provisions_diffed": len(diffs),
                "changed_count": sum(
                    1 for d in diffs if d.change_status != "UNCHANGED"
                ),
                "llm_tokens": 0,
                "cost_usd": 0.0,
                "diffs": [d.model_dump(mode="json") for d in diffs],
            },
            indent=2,
        )
    elif args.output_format == "markdown":
        rows = "\n".join(
            f"| `{d.provision_id}` | `{d.change_status}` | `{d.from_node_id or 'NONE'}` | `{d.to_node_id or 'NONE'}` | `{len(d.transitions)}` |"
            for d in diffs
        )
        rendered = (
            f"## Malaysian Statute Lineage Diff: `{args.act}` ({from_d.isoformat()} -> {to_d.isoformat()})\n\n"
            f"| Provision | Change | From Version | To Version | Transitions |\n"
            f"| :--- | :--- | :--- | :--- | :--- |\n{rows}\n"
        )
    else:
        lines = [
            f"Statute Diff `{args.act}` ({from_d.isoformat()} -> {to_d.isoformat()}, $0.00 USD):"
        ]
        for d in diffs:
            frm = d.from_node_id or "NOT_IN_FORCE"
            to_id = d.to_node_id or "REPEALED_OR_INACTIVE"
            lines.append(
                f"  [{d.change_status:<13}] {d.provision_id}: {frm} -> {to_id}"
            )
        rendered = "\n".join(lines)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
        print(f"Wrote statute diff -> {args.output}", file=sys.stderr)
    else:
        print(rendered)
    return 0


def run_regulatory_pack_cli(argv: list[str] | None = None) -> int:
    """Offline `lexgraph-lah regulatory-pack` compiler generating JSON / OOXML `.docx` / `.lexpack.zip`."""
    parser = argparse.ArgumentParser(
        prog="lexgraph-lah regulatory-pack",
        description="Compile zero-token Malaysian Regulator Filing & Closing Dossier offline ($0.00 USD).",
    )
    parser.add_argument("--doc-id", dest="doc_id", default="CLI-REGPACK-001")
    parser.add_argument(
        "--discovery",
        required=True,
        help="ISO-8601 discovery timestamp (e.g. 2026-03-15T10:00:00+08:00).",
    )
    parser.add_argument("--execution-date", dest="execution_date", default=None)
    parser.add_argument(
        "--role",
        default="BNM_FINANCIAL_INSTITUTION",
        choices=(
            "DATA_USER_CONTROLLER",
            "NCII_ENTITY",
            "BNM_FINANCIAL_INSTITUTION",
            "PUBLIC_SECTOR_AGENCY_ACT_864",
        ),
    )
    parser.add_argument(
        "--regimes",
        default="ACT_709,ACT_854,BNM_RMIT,ACT_378,ACT_53",
    )
    parser.add_argument("--territory", default=TerritorialScope.ALL_MALAYSIA.value)
    parser.add_argument("--summary", default="Incident & Closing Readiness Filing Pack")
    parser.add_argument("--value-myr", dest="value_myr", type=float, default=25000.0)
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=("json", "docx", "lexpack"),
        default="json",
    )
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)

    regimes = normalize_regimes(
        [r.strip() for r in args.regimes.split(",") if r.strip()]
    )
    exec_d = date.fromisoformat(args.execution_date) if args.execution_date else None
    req = RegulatoryPackRequest(
        document_id=args.doc_id,
        discovery_timestamp=args.discovery,
        execution_date=exec_d,
        party_role=args.role,
        triggered_regimes=regimes,
        territorial_scope=TerritorialScope(args.territory),
        incident_summary=args.summary,
        transaction_value_myr=args.value_myr,
        format=args.output_format,
    )
    resp, artifact = compile_regulatory_pack(
        req,
        tenant_id="cli-offline",
        store=get_default_temporal_store(),
        ledger=default_attestation_ledger,
    )

    if args.output_format in {"docx", "lexpack"} and artifact is not None:
        out_path = args.output or Path(
            f"{resp.pack_id}.{'docx' if args.output_format == 'docx' else 'lexpack.zip'}"
        )
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(artifact)
        print(
            json.dumps(
                {
                    "pack_id": resp.pack_id,
                    "format": args.output_format,
                    "output_path": str(out_path),
                    "bytes": len(artifact),
                    "output_sha256": resp.output_sha256,
                    "attestation_manifest_id": resp.attestation_manifest.manifest_id,
                    "llm_tokens": 0,
                    "cost_usd": 0.0,
                },
                indent=2,
            )
        )
        return 0

    rendered = resp.model_dump_json(indent=2)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0


def run_horizon_cli(argv: list[str] | None = None) -> int:
    """Stateless multi-year contract horizon sweep over discrete statutory cutovers."""
    import argparse

    from lexgraph_lah.graph.horizon_sweep import sweep_contract_horizon

    parser = argparse.ArgumentParser(
        prog="lexgraph-lah horizon",
        description="Sweep contract clauses across discrete future statutory cutover dates ($0.00 USD / 0 tokens).",
    )
    src_group = parser.add_mutually_exclusive_group(required=True)
    src_group.add_argument(
        "--file", type=Path, help="Contract file (.docx, .pdf, .txt)"
    )
    src_group.add_argument("--text", type=str, help="Inline contract clause text")
    parser.add_argument(
        "--start-date",
        dest="start_date",
        default=date.today().isoformat(),
        help="Contract baseline date YYYY-MM-DD (default: today).",
    )
    parser.add_argument(
        "--end-date",
        dest="end_date",
        required=True,
        help="Horizon end / contract expiry date YYYY-MM-DD.",
    )
    parser.add_argument(
        "--regimes",
        default="",
        help="Comma-separated statutory regime codes (default: all supported regimes).",
    )
    parser.add_argument(
        "--territory",
        default=TerritorialScope.ALL_MALAYSIA.value,
        help="Malaysian territorial scope (default: 'All Malaysia').",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=("json", "text"),
        default="json",
        help="Output format (json | text).",
    )
    parser.add_argument(
        "--output", type=Path, default=None, help="Optional output file path."
    )
    args = parser.parse_args(argv)

    start_d = date.fromisoformat(args.start_date)
    end_d = date.fromisoformat(args.end_date)
    reg_list = [r.strip() for r in args.regimes.split(",") if r.strip()] or None
    scope = TerritorialScope(args.territory)

    raw_bytes: bytes | None = None
    raw_text: str | None = args.text
    filename: str | None = None
    doc_id = "HORIZON-CLI-001"
    if args.file is not None:
        raw_bytes = args.file.read_bytes()
        filename = args.file.name
        doc_id = args.file.stem
        if args.file.suffix.lower() not in {".docx", ".pdf"}:
            raw_text = raw_bytes.decode("utf-8", errors="replace")
            raw_bytes = None

    result = sweep_contract_horizon(
        document_id=doc_id,
        raw_text=raw_text,
        file_bytes=raw_bytes,
        filename=filename,
        start_date=start_d,
        end_date=end_d,
        regimes=reg_list,
        territorial_scope=scope,
    )
    if args.output_format == "text":
        lines = [
            f"Horizon Sweep [{result.start_date} -> {result.end_date}] | clean={result.is_horizon_clean} | cutovers={len(result.evaluated_cutover_dates)} | latency_ms={result.latency_ms}",
            *[
                f"- {bp.effective_date.isoformat()} [{bp.regime}] {bp.clause_id} ({bp.severity.value}): {bp.category}"
                for bp in result.breakpoints
            ],
        ]
        rendered = "\n".join(lines)
    else:
        rendered = result.model_dump_json(indent=2)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0 if result.is_horizon_clean else 1


SUBCOMMAND_HANDLERS: dict[str, Any] = {
    "audit": audit_main,
    "deal-room": run_deal_room_cli,
    "diff-rounds": run_diff_rounds_cli,
    "diff-statute": run_diff_statute_cli,
    "horizon": run_horizon_cli,
    "regulatory-pack": run_regulatory_pack_cli,
    **V2_SUBCOMMAND_HANDLERS,
}


def dispatch_cli_subcommand(subcommand: str, args: list[str]) -> int:
    handler = SUBCOMMAND_HANDLERS.get(subcommand)
    if handler is None:
        raise ValueError(f"Unknown CLI subcommand: {subcommand}")
    return int(handler(args))
