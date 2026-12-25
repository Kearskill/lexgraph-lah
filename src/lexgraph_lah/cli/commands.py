"""Unified Offline CLI Subcommand Handlers (`deal-room`, `diff-statute`, `regulatory-pack`, `horizon`)."""

from __future__ import annotations

import argparse
import base64
import json
import sys
from datetime import date
from pathlib import Path
from typing import Any

from lexgraph_lah import __version__
from lexgraph_lah.cli.audit_cli import (
    _discover_target_files,
    _dr_conflict_to_finding,
    _evaluate_exit_code,
    _to_sarif_uri,
    add_args_dsl,
    parse_regimes,
)
from lexgraph_lah.cli.audit_cli import main as audit_main
from lexgraph_lah.cli.diff_rounds_cli import run_diff_rounds_cli
from lexgraph_lah.cli.junit import build_junit_xml
from lexgraph_lah.cli.sarif import (
    build_sarif_210_log,
    filter_baseline_findings,
    load_baseline_fingerprints,
)
from lexgraph_lah.cli.v2_commands import V2_SUBCOMMAND_HANDLERS
from lexgraph_lah.cli.v21_commands import V21_SUBCOMMAND_HANDLERS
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
from lexgraph_lah.graph.deontic_solver import normalize_regime_key
from lexgraph_lah.graph.diff_engine import diff_statute_lineage
from lexgraph_lah.graph.horizon_sweep import sweep_contract_horizon
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.middleware.pii_scrubber import default_pii_session_store
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.security.attestation_ledger import default_attestation_ledger


def _write_or_print(rendered: str, out: Path | None, label: str | None = None) -> None:
    if out is None:
        print(rendered)
        return
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(rendered + "\n", encoding="utf-8")
    if label:
        print(f"Wrote {label} -> {out}", file=sys.stderr)


def _write_bytes(data: bytes, out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(data)


def _parse_roles_json_arg(raw: str | None) -> dict[str, _d.DealRoomDocRole] | None:
    if not (s := (raw or "").strip()):
        return None
    p = Path(s)
    parsed = json.loads(
        p.read_text(encoding="utf-8") if not s.startswith("{") and p.is_file() else s
    )
    if not isinstance(parsed, dict):
        raise TypeError(
            "--roles-json must be a JSON object mapping doc names to roles."
        )
    return {str(k): str(v) for k, v in parsed.items()}  # type: ignore[misc]


def _load_doc_input(fp: Path) -> DealRoomDocumentInput:
    raw, ext = fp.read_bytes(), fp.suffix.lower()
    if ext == ".docx":
        return DealRoomDocumentInput(
            doc_id=fp.stem,
            title=fp.name,
            filename=fp.name,
            docx_base64=base64.b64encode(raw).decode("ascii"),
        )
    if ext == ".pdf":
        return DealRoomDocumentInput(
            doc_id=fp.stem,
            title=fp.name,
            filename=fp.name,
            pdf_base64=base64.b64encode(raw).decode("ascii"),
        )
    return DealRoomDocumentInput(
        doc_id=fp.stem,
        title=fp.name,
        filename=fp.name,
        raw_text=raw.decode("utf-8", errors="replace"),
    )


_DR_ARGS = """
paths|pos|-|+|-|Deal-room .zip archive, directory, or 2..15 .docx/.pdf/.txt files.
--packet-id|opt|packet_id|CLI-DEAL-PACKET|-|-
--as-of|opt|as_of|2026-09-15|-|-
--territory|opt|-|@t|-|-
--regimes|opt|-|None|-|Comma-separated codes of the laws to check. Default: the laws that fit the documents.
--roles-json|opt|roles_json|None|-|Optional JSON object or path overriding document roles.
--rehydrate-pii|flag|rehydrate_pii|-|-|Re-hydrate vaulted PII locally in compiled artifacts.
--format|opt|output_format|table|table,json,markdown,sarif,junit,lexpack|-
--output|path|-|None|-|-
--baseline-sarif|path|baseline_sarif|None|-|-
--compile-addendum|path|compile_addendum|None|-|Output .docx path for Omnibus Addendum.
--fail-on|opt|fail_on|BREACH|BREACH,WARNING,NONE|-
"""
_DIFF_ARGS = """
--act|req|-|-|-|Statutory provision ID or regime/act code.
--from|req|from_date|-|-|Start date (YYYY-MM-DD).
--to|req|to_date|-|-|End date (YYYY-MM-DD).
--format|opt|output_format|table|table,json,markdown|-
--output|path|-|None|-|-
"""
_RP_ARGS = """
--doc-id|opt|doc_id|CLI-REGPACK-001|-|-
--discovery|req|-|-|-|ISO-8601 discovery timestamp.
--execution-date|opt|execution_date|None|-|Signing date (YYYY-MM-DD). Adds the stamping checklist.
--role|opt|-|DATA_USER_CONTROLLER|DATA_USER_CONTROLLER,NCII_ENTITY,BNM_FINANCIAL_INSTITUTION,PUBLIC_SECTOR_AGENCY_ACT_864|-
--regimes|opt|-|None|-|Comma-separated codes of the laws to check. Default: the laws that bind the role.
--territory|opt|-|@t|-|-
--summary|opt|-||-|What happened, for the drafts.
--organization|opt|-||-|Name of the organisation, for the drafts.
--contact|opt|-||-|Contact person, for the drafts.
--value-myr|float|value_myr|None|-|Transaction value. Adds the e-invoice checklist.
--format|opt|output_format|json|json,docx,lexpack|-
--output|path|-|None|-|-
"""
_HZ_ARGS = """
--start-date|opt|start_date|@s|-|Contract baseline date YYYY-MM-DD.
--end-date|req|end_date|-|-|Horizon end / contract expiry date YYYY-MM-DD.
--regimes|opt|-|None|-|Comma-separated codes of the laws to check. Default: the laws that fit the contract.
--territory|opt|-|@t|-|-
--format|opt|output_format|json|json,text|-
--output|path|-|None|-|-
"""


def run_deal_room_cli(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="lexgraph-lah deal-room",
        description="Verify Deal-Room coherence & compile Omnibus Addendum / .lexpack.zip offline.",
    )
    add_args_dsl(p, _DR_ARGS, {"t": _d.TerritorialScope.ALL_MALAYSIA.value})
    a = p.parse_args(argv)
    rov, p0 = _parse_roles_json_arg(a.roles_json), Path(a.paths[0])
    if len(a.paths) == 1 and p0.is_file() and p0.suffix.lower() == ".zip":
        docs = extract_deal_room_docs_from_zip(p0.read_bytes(), role_overrides=rov)
        uris = {d.doc_id: (d.filename or d.doc_id) for d in docs}
    else:
        if not 2 <= len(tfiles := _discover_target_files(a.paths)) <= 15:
            raise ValueError(
                f"Deal-room verification requires 2..15 files; discovered {len(tfiles)}."
            )
        docs = [_load_doc_input(fp) for fp in tfiles]
        for d in docs:
            if rov and (
                (
                    ov := rov.get(d.doc_id)
                    or (rov.get(d.filename) if d.filename else None)
                )
                is not None
            ):
                d.doc_role = ov
        bd = Path.cwd()
        uris = {fp.stem: _to_sarif_uri(fp, bd) for fp in tfiles}
    eff_d, sc = date.fromisoformat(a.as_of), _d.TerritorialScope(a.territory)
    req = DealRoomVerifyRequest(
        packet_id=a.packet_id,
        documents=docs,
        as_of_date=eff_d,
        regimes=parse_regimes(a.regimes),
        territorial_scope=sc,
    )
    st = get_default_temporal_store()
    rep = verify_deal_room_coherence(
        req,
        tenant_id="cli-offline",
        store=st,
        ledger=default_attestation_ledger,
        pii_store=default_pii_session_store,
    )
    if a.compile_addendum is not None or a.output_format == "lexpack":
        rec = default_deal_room_store.save_packet(
            tenant_id="cli-offline", request=req, report=rep
        )
        if a.compile_addendum is not None:
            _write_bytes(
                compile_omnibus_addendum(
                    rec,
                    tenant_id="cli-offline",
                    rehydrate_pii=a.rehydrate_pii,
                    pii_store=default_pii_session_store,
                    ledger=default_attestation_ledger,
                    store=st,
                )[0],
                a.compile_addendum,
            )
    findings = [
        _dr_conflict_to_finding(c, uris, use_source_ref=True) for c in rep.conflicts
    ]
    supp = 0
    if a.baseline_sarif is not None:
        findings, supp = filter_baseline_findings(
            findings, load_baseline_fingerprints(a.baseline_sarif)
        )
    code = _evaluate_exit_code(findings, fail_on=a.fail_on)
    if a.output_format == "lexpack":
        olx = a.output or Path(f"{rep.packet_id}.lexpack.zip")
        _write_bytes(
            compile_deal_room_lexpack(
                rec,
                tenant_id="cli-offline",
                rehydrate_pii=a.rehydrate_pii,
                pii_store=default_pii_session_store,
                ledger=default_attestation_ledger,
                store=st,
            )[0],
            olx,
        )
        print(f"Wrote deal-room LEXPACK -> {olx} (exit={code})", file=sys.stderr)
        return code
    if a.output_format == "sarif":
        out = json.dumps(
            build_sarif_210_log(
                findings=findings,
                as_of_date=eff_d,
                territorial_scope=sc,
                regimes=rep.regimes_evaluated,
                suppressed_count=supp,
            ),
            indent=2,
        )
    elif a.output_format == "junit":
        out = build_junit_xml(
            findings,
            suite_name="lexgraph-lah-deal-room",
            file_count=len(docs),
            as_of_date=eff_d,
        )
    elif a.output_format == "json":
        out = rep.model_dump_json(indent=2)
    elif a.output_format == "markdown":
        rows = "\n".join(
            f"| `{c.conflict_id}` | `{c.conflict_type}` | `{c.severity.value}` | `{' -> '.join(c.document_chain)}` | {c.description} |"
            for c in rep.conflicts
        )
        out = f"## Deal-Room Coherence: {rep.packet_id}\n\n- **Coherent:** `{rep.is_coherent}` | **Conflicts:** `{len(rep.conflicts)}` | **Cost:** `$0.00 USD`\n\n| ID | Type | Severity | Chain | Summary |\n| :--- | :--- | :--- | :--- | :--- |\n{rows}\n"
    else:
        out = f"Deal-Room {rep.packet_id}: coherent={rep.is_coherent} risk={rep.overall_risk.value} conflicts={len(rep.conflicts)} ($0.00 USD)"
    _write_or_print(
        out, a.output, f"deal-room {a.output_format.upper()}" if a.output else None
    )
    return code


def _resolve_diff_targets(raw: str) -> list[str]:
    st = get_default_temporal_store()
    if raw in st.nodes:
        return [raw]
    low = raw.strip().lower()
    if exact := next((nid for nid in st.nodes if nid.lower() == low), None):
        return [exact]
    canon, seen, targets = (
        normalize_regime_key(raw),
        set[tuple[str, str]](),
        list[str](),
    )
    for nid, n in sorted(st.nodes.items()):
        if (
            n.language == "en"
            and (
                (n.regime_code or "").upper() == canon
                or canon.replace("_", " ") in n.act_number.upper()
            )
            and (k := (n.act_number, n.section_code)) not in seen
        ):
            seen.add(k)
            targets.append(nid)
    if not targets:
        raise KeyError(f"No statutory nodes matched '{raw}'.")
    return targets


def run_diff_statute_cli(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="lexgraph-lah diff-statute",
        description="Compute deterministic bi-temporal statutory amendment diffs ($0.00 USD).",
    )
    add_args_dsl(p, _DIFF_ARGS)
    a = p.parse_args(argv)
    fd, td, st = (
        date.fromisoformat(a.from_date),
        date.fromisoformat(a.to_date),
        get_default_temporal_store(),
    )
    diffs = [
        diff_statute_lineage(pid, fd, td, store=st)
        for pid in _resolve_diff_targets(a.act)
    ]
    if a.output_format == "json":
        out = json.dumps(
            {
                "query": a.act,
                "from_date": fd.isoformat(),
                "to_date": td.isoformat(),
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
    elif a.output_format == "markdown":
        rows = "\n".join(
            f"| `{d.provision_id}` | `{d.change_status}` | `{d.from_node_id or 'NONE'}` | `{d.to_node_id or 'NONE'}` | `{len(d.transitions)}` |"
            for d in diffs
        )
        out = f"## Malaysian Statute Lineage Diff: `{a.act}` ({fd.isoformat()} -> {td.isoformat()})\n\n| Provision | Change | From Version | To Version | Transitions |\n| :--- | :--- | :--- | :--- | :--- |\n{rows}\n"
    else:
        out = "\n".join(
            [
                f"Statute Diff `{a.act}` ({fd.isoformat()} -> {td.isoformat()}, $0.00 USD):",
                *(
                    f"  [{d.change_status:<13}] {d.provision_id}: {d.from_node_id or 'NOT_IN_FORCE'} -> {d.to_node_id or 'REPEALED_OR_INACTIVE'}"
                    for d in diffs
                ),
            ]
        )
    _write_or_print(out, a.output, "statute diff")
    return 0


def run_regulatory_pack_cli(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="lexgraph-lah regulatory-pack",
        description="Draft the notices an incident calls for, and the checklists for a signed agreement.",
    )
    add_args_dsl(p, _RP_ARGS, {"t": _d.TerritorialScope.ALL_MALAYSIA.value})
    a = p.parse_args(argv)
    req = _d.RegulatoryPackRequest(
        document_id=a.doc_id,
        discovery_timestamp=a.discovery,
        execution_date=date.fromisoformat(a.execution_date)
        if a.execution_date
        else None,
        party_role=a.role,
        triggered_regimes=parse_regimes(a.regimes) or [],
        territorial_scope=_d.TerritorialScope(a.territory),
        incident_summary=a.summary,
        organization_name=a.organization,
        dpo_contact=a.contact,
        transaction_value_myr=a.value_myr,
        format=a.output_format,
    )
    resp, art = compile_regulatory_pack(
        req,
        tenant_id="cli-offline",
        store=get_default_temporal_store(),
        ledger=default_attestation_ledger,
    )
    if a.output_format in {"docx", "lexpack"} and art is not None:
        op = a.output or Path(
            f"{resp.pack_id}.{'docx' if a.output_format == 'docx' else 'lexpack.zip'}"
        )
        _write_bytes(art, op)
        print(
            json.dumps(
                {
                    "pack_id": resp.pack_id,
                    "format": a.output_format,
                    "output_path": str(op),
                    "bytes": len(art),
                    "output_sha256": resp.output_sha256,
                    "attestation_manifest_id": resp.attestation_manifest.manifest_id,
                    "llm_tokens": 0,
                    "cost_usd": 0.0,
                },
                indent=2,
            )
        )
        return 0
    _write_or_print(resp.model_dump_json(indent=2), a.output)
    return 0


def run_horizon_cli(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="lexgraph-lah horizon",
        description="Sweep contract clauses across discrete future statutory cutovers ($0.00 USD).",
    )
    sg = p.add_mutually_exclusive_group(required=True)
    sg.add_argument("--file", type=Path, help="Contract file (.docx, .pdf, .txt)")
    sg.add_argument("--text", type=str, help="Inline contract clause text")
    add_args_dsl(
        p,
        _HZ_ARGS,
        {
            "s": date.today().isoformat(),
            "t": _d.TerritorialScope.ALL_MALAYSIA.value,
        },
    )
    a = p.parse_args(argv)
    rb, rt, fn, did = None, a.text, None, "HORIZON-CLI-001"
    if a.file is not None:
        rb, fn, did = a.file.read_bytes(), a.file.name, a.file.stem
        if a.file.suffix.lower() not in {".docx", ".pdf"}:
            rt, rb = rb.decode("utf-8", errors="replace"), None
    res = sweep_contract_horizon(
        document_id=did,
        raw_text=rt,
        file_bytes=rb,
        filename=fn,
        start_date=date.fromisoformat(a.start_date),
        end_date=date.fromisoformat(a.end_date),
        regimes=parse_regimes(a.regimes),
        territorial_scope=_d.TerritorialScope(a.territory),
    )
    out = (
        "\n".join(
            [
                f"Horizon Sweep [{res.start_date} -> {res.end_date}] | clean={res.is_horizon_clean} | cutovers={len(res.evaluated_cutover_dates)} | latency_ms={res.latency_ms}",
                *(
                    f"- {bp.effective_date.isoformat()} [{bp.regime}] {bp.clause_id} ({bp.severity.value}): {bp.category}"
                    for bp in res.breakpoints
                ),
            ]
        )
        if a.output_format == "text"
        else res.model_dump_json(indent=2)
    )
    _write_or_print(out, a.output)
    return 0 if res.is_horizon_clean else 1


SUBCOMMAND_HANDLERS: dict[str, Any] = {
    "audit": audit_main,
    "deal-room": run_deal_room_cli,
    "diff-rounds": run_diff_rounds_cli,
    "diff-statute": run_diff_statute_cli,
    "horizon": run_horizon_cli,
    "regulatory-pack": run_regulatory_pack_cli,
    **V2_SUBCOMMAND_HANDLERS,
    **V21_SUBCOMMAND_HANDLERS,
}


def dispatch_cli_subcommand(subcommand: str, args: list[str]) -> int:
    if (h := SUBCOMMAND_HANDLERS.get(subcommand)) is None:
        raise ValueError(f"Unknown CLI subcommand: {subcommand}")
    return int(h(args))


def run_cli(argv: list[str]) -> int:
    """Runs `lexgraph-lah <argv>` and returns its exit code (2 means a usage error)."""
    command, *args = argv
    usage = "\n".join(
        [
            "usage: lexgraph-lah [command] [options]",
            "",
            "Without a command, starts the API server on port 8000.",
            "",
            "commands:",
            *(f"  {name}" for name in SUBCOMMAND_HANDLERS),
            "",
            "Run 'lexgraph-lah <command> --help' for the options of a command.",
        ]
    )
    if command in {"-h", "--help"}:
        print(usage)
        return 0
    if command == "--version":
        print(f"lexgraph-lah {__version__}")
        return 0
    if command not in SUBCOMMAND_HANDLERS:
        print(f"lexgraph-lah: unknown command '{command}'\n\n{usage}", file=sys.stderr)
        return 2
    try:
        return dispatch_cli_subcommand(command, args)
    except FileNotFoundError as exc:
        print(f"lexgraph-lah {command}: error: {exc}", file=sys.stderr)
        return 2
