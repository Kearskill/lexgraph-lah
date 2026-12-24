"""Offline Zero-Token Contract-as-Code CLI with OASIS SARIF 2.1.0 & JUnit output."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping
from datetime import date
from pathlib import Path
from typing import Any, Literal

from lexgraph_lah.cli.junit import build_junit_xml
from lexgraph_lah.cli.sarif import (
    CLIAuditFinding,
    build_sarif_210_log,
    filter_baseline_findings,
    load_baseline_fingerprints,
)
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
from lexgraph_lah.schemas import domain as _d
from lexgraph_lah.security.doc_firewall import scan_document_security

_SUPPORTED_EXTS = frozenset({".docx", ".pdf", ".txt"})
_TYPES: dict[str, Any] = {"path": Path, "float": float, "int": int, "str": str}


def add_args_dsl(
    parser: argparse.ArgumentParser,
    spec: str,
    defaults: Mapping[str, Any] | None = None,
    choices: Mapping[str, tuple[str, ...]] | None = None,
) -> None:
    """Adds CLI arguments from pipe-delimited rows: `flags|kind|dest|default_or_key|choices_or_nargs|help`."""
    dm, cm = defaults or {}, choices or {}
    for raw in spec.splitlines():
        if not (ln := raw.strip()) or ln.startswith("#"):
            continue
        fl, kind, dest, dval, extra, hlp = ln.split("|", 5)
        names = fl.split(",")
        kw: dict[str, Any] = {}
        if dest != "-":
            kw["dest"] = dest
        if hlp != "-":
            kw["help"] = hlp
        if kind == "flag":
            kw["action"] = "store_true"
        elif kind == "pos":
            if dval not in ("-", "None"):
                kw["nargs"] = dval
        else:
            if kind == "req":
                kw["required"] = True
            elif kind in _TYPES:
                kw["type"] = _TYPES[kind]
            elif kind == "req_path":
                kw["type"], kw["required"] = Path, True
            if dval != "-":
                kw["default"] = (
                    dm[dval[1:]]
                    if dval.startswith("@")
                    else (None if dval == "None" else dval)
                )
            if extra != "-":
                kw["choices"] = (
                    cm[extra[1:]] if extra.startswith("@") else tuple(extra.split(","))
                )
        parser.add_argument(*names, **kw)


def _discover_target_files(raw_paths: list[str]) -> list[Path]:
    found, seen = list[Path](), set[Path]()
    for raw in raw_paths:
        if not (p := Path(raw)).exists():
            raise FileNotFoundError(f"Audit path not found: {raw}")
        for ch in (
            [p]
            if p.is_file()
            else [
                c
                for c in sorted(p.rglob("*"))
                if c.is_file() and c.suffix.lower() in _SUPPORTED_EXTS
            ]
        ):
            if (res := ch.resolve()) not in seen:
                seen.add(res)
                found.append(ch)
    return found


def _to_sarif_uri(file_path: Path, base_dir: Path) -> str:
    try:
        return file_path.resolve().relative_to(base_dir.resolve()).as_posix()
    except ValueError:
        return file_path.name


def _estimate_start_line(text: str, quote: str) -> int:
    return (
        text[:idx].count("\n") + 1
        if text and quote and (idx := text.find(quote.strip()[:60])) != -1
        else 1
    )


def _make_rule_id(sids: list[str], fallback: str) -> str:
    if sids:
        return f"LEX-{sids[0].upper().replace(' ', '-')}"
    slug = "-".join(
        p
        for p in "".join(c if c.isalnum() else "-" for c in fallback.upper()).split("-")
        if p
    )
    return f"LEX-{slug[:36] or 'RULE'}"


def _dr_conflict_to_finding(
    conf: _d.DealRoomConflict,
    uri_by_doc_id: dict[str, str],
    *,
    use_source_ref: bool = False,
) -> CLIAuditFinding:
    pair = f"{conf.source_doc_id}->{conf.target_doc_id}"
    return CLIAuditFinding(
        rule_id=f"LEX-DR-{conf.conflict_type}",
        category=f"Deal-Room {conf.conflict_type}",
        severity=conf.severity,
        artifact_uri=uri_by_doc_id.get(conf.source_doc_id, conf.source_doc_id),
        clause_id=(conf.source_clause_ref or pair) if use_source_ref else pair,
        start_line=1,
        deontic_modality="PROHIBITION",
        statutory_node_ids=list(conf.statutory_node_ids),
        message=conf.description,
        recommended_redline=conf.remediation_en,
    )


def _scan_single_file(
    file_path: Path,
    *,
    artifact_uri: str,
    as_of_date: date,
    territorial_scope: _d.TerritorialScope,
    regimes: list[str],
    store: TemporalGraphStore,
) -> tuple[list[CLIAuditFinding], str]:
    raw_b, doc_id = file_path.read_bytes(), file_path.stem
    sec = scan_document_security(
        document_id=doc_id, file_bytes=raw_b, filename=file_path.name
    )
    findings = [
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
        for sf in sec.findings
    ]
    _, _, ex_raw, tbls, _ = extract_contract_paragraphs(
        raw_text=sec.sanitized_text, file_bytes=raw_b, filename=file_path.name
    )
    vis = sec.sanitized_text or ex_raw
    if tl := [" | ".join(r) for t in tbls for r in t.rows if r]:
        vis = f"{vis}\n" + "\n".join(tl)
    scr = scrub_malaysian_pii(vis)
    ast_g, _ = build_contract_ast(
        document_id=doc_id,
        raw_text=scr.masked_text or "[EMPTY_DOCUMENT]",
        token_style="vault",
    )
    env = DeonticEnvelopeResolver(store).resolve(
        regimes=regimes, as_of_date=as_of_date, territorial_scope=territorial_scope
    )
    findings.extend(
        CLIAuditFinding(
            rule_id=_make_rule_id(fc.violated_statute_ids, fc.category),
            category=fc.category,
            severity=fc.severity,
            artifact_uri=artifact_uri,
            clause_id=fc.clause_id,
            start_line=_estimate_start_line(scr.masked_text, fc.exact_quote),
            deontic_modality=fc.deontic_modality or "OBLIGATION",
            is_voluntary_guideline=fc.is_voluntary_guideline,
            is_pre_commencement_advisory=fc.is_pre_commencement_advisory,
            statutory_node_ids=list(fc.violated_statute_ids),
            message=fc.rationale,
            recommended_redline=fc.recommended_redline,
        )
        for fc in evaluate_fiscal_aige_clauses(
            ast_graph=ast_g,
            envelope=env,
            as_of_date=as_of_date,
            store=store,
            active_statute_ids=set(env.active_node_ids),
        )
    )
    nb = env.resolved_bounds.get("incident_notice_max_hours")
    lb = env.resolved_bounds.get("processor_direct_liability")
    for cn in ast_g.clauses:
        m, nh, sl = (
            cn.extracted_metrics,
            cn.extracted_metrics.get("incident_notice_max_hours"),
            _estimate_start_line(scr.masked_text, cn.text),
        )
        if (
            nb
            and isinstance(nh, (int, float))
            and not isinstance(nh, bool)
            and float(nh) > (th := float(nb.strictest_value))
        ):
            dnid, dcit = nb.dominating_node_id, nb.dominating_citation
            findings.append(
                CLIAuditFinding(
                    rule_id=_make_rule_id([dnid], "INCIDENT-NOTICE-SLA"),
                    category="Mandatory Incident Notification Window Breach",
                    severity=_d.RiskSeverity.HIGH,
                    artifact_uri=artifact_uri,
                    clause_id=cn.clause_id,
                    start_line=sl,
                    deontic_modality="OBLIGATION",
                    statutory_node_ids=[dnid],
                    message=f"{cn.clause_id} permits {float(nh):g}h incident notification, violating strictest Malaysian statutory envelope <= {th:g}h ({dcit}).",
                    recommended_redline=f"Notify Client and relevant regulators strictly within <= {th:g} hours of incident discovery pursuant to {dcit}.",
                )
            )
        if (
            lb
            and m.get("processor_direct_liability") == "zero_statutory_liability_waiver"
        ):
            # The PDPA duty binds every data processor, so it leads the citations.
            breached = sorted(
                lb.provenance_chain, key=lambda c: c.regime_id != "ACT_709"
            )
            cites = ", ".join(f"{c.act_number} {c.section_code}" for c in breached)
            findings.append(
                CLIAuditFinding(
                    rule_id=_make_rule_id([breached[0].node_id], "LIABILITY-WAIVER"),
                    category="Unlawful Data Processor Statutory Liability Exclusion",
                    severity=_d.RiskSeverity.CRITICAL,
                    artifact_uri=artifact_uri,
                    clause_id=cn.clause_id,
                    start_line=sl,
                    deontic_modality="PROHIBITION",
                    statutory_node_ids=[c.node_id for c in breached],
                    message=f"{cn.clause_id} excludes direct Data Processor statutory liability contrary to {cites}.",
                    recommended_redline=f"Data Processor shall comply directly with its security duties under {cites} and bear direct statutory accountability.",
                )
            )
    return findings, scr.masked_text


def _evaluate_exit_code(
    findings: list[CLIAuditFinding], *, fail_on: Literal["BREACH", "WARNING", "NONE"]
) -> int:
    if fail_on == "NONE":
        return 0
    if fail_on == "WARNING":
        return int(bool(findings))
    return int(
        any(
            f.severity in {_d.RiskSeverity.HIGH, _d.RiskSeverity.CRITICAL}
            and not f.is_voluntary_guideline
            and not f.is_pre_commencement_advisory
            for f in findings
        )
    )


def _format_table_output(findings: list[CLIAuditFinding], file_count: int) -> str:
    if not findings:
        return f"PASS: Scanned {file_count} contract artifact(s) with 0 statutory findings ($0.00 USD / 0 tokens)."
    return "\n".join(
        [
            f"lexgraph-lah Contract-as-Code Audit ({file_count} file(s), {len(findings)} finding(s), $0.00 USD):",
            "SEVERITY  | RULE ID                     | FILE -> CLAUSE               | SUMMARY",
            "-" * 96,
            *(
                f"{f.severity.value:<9} | {f.rule_id:<27} | {f.artifact_uri + ':' + f.clause_id:<28} | {f.message[:80]}"
                for f in findings
            ),
        ]
    )


def _format_markdown_output(
    findings: list[CLIAuditFinding],
    *,
    file_count: int,
    as_of_date: date,
    scope: _d.TerritorialScope,
) -> str:
    hdr = f"## lexgraph-lah Contract Compliance Audit\n\n- **Files Scanned:** `{file_count}` | **As-Of Date:** `{as_of_date.isoformat()}` | **Territory:** `{scope.value}` | **Cost:** `$0.00 USD` (`0` tokens)\n\n"
    if not findings:
        return hdr + "Zero statutory regressions or deal-room conflicts detected.\n"
    return (
        hdr
        + "\n".join(
            [
                "| Severity | Rule ID | File & Clause | Statutory Citation | Summary |",
                "| :--- | :--- | :--- | :--- | :--- |",
                *(
                    f"| `{f.severity.value}` | `{f.rule_id}` | `{f.artifact_uri}` (`{f.clause_id}`) | `{', '.join(f.statutory_node_ids) or '-'}` | {f.message} |"
                    for f in findings
                ),
            ]
        )
        + "\n"
    )


def run_cli_audit(
    *,
    paths: list[str],
    as_of_date: date,
    territorial_scope: _d.TerritorialScope,
    regimes: list[str],
    deal_room: bool = False,
    output_format: Literal["table", "json", "markdown", "sarif", "junit"] = "table",
    output_path: Path | None = None,
    baseline_sarif: Path | None = None,
    persona: str = "PRACTITIONER",
    fail_on: Literal["BREACH", "WARNING", "NONE"] = "BREACH",
    horizon_until: date | None = None,
    store: TemporalGraphStore | None = None,
) -> tuple[int, str]:
    tfiles, base_dir, gs = (
        _discover_target_files(paths),
        Path.cwd(),
        store or get_default_temporal_store(),
    )
    if not tfiles:
        raise FileNotFoundError(
            f"No .docx, .pdf or .txt contracts found in: {', '.join(paths)}"
        )
    all_f, dr_in, uris = (
        list[CLIAuditFinding](),
        list[_d.DealRoomDocumentInput](),
        dict[str, str](),
    )
    for fp in tfiles:
        uri = _to_sarif_uri(fp, base_dir)
        fl, mtxt = _scan_single_file(
            fp,
            artifact_uri=uri,
            as_of_date=as_of_date,
            territorial_scope=territorial_scope,
            regimes=regimes,
            store=gs,
        )
        all_f.extend(fl)
        uris[fp.stem] = uri
        if deal_room:
            dr_in.append(
                _d.DealRoomDocumentInput(
                    doc_id=fp.stem, title=fp.name, filename=fp.name, raw_text=mtxt
                )
            )
    if deal_room and len(dr_in) >= 2:
        dr = verify_deal_room_coherence(
            _d.DealRoomVerifyRequest(
                packet_id="CLI-DEAL-ROOM",
                documents=dr_in[:15],
                as_of_date=as_of_date,
                regimes=regimes,
                territorial_scope=territorial_scope,
            ),
            store=gs,
        )
        all_f.extend(_dr_conflict_to_finding(c, uris) for c in dr.conflicts)
    if persona.strip().upper() == "RAKYAT":
        for f in all_f:
            f.persona_summary = f"[Plain Language] {f.category}: {f.recommended_redline[:180] or f.message}"
    if horizon_until is not None and horizon_until > as_of_date:
        from lexgraph_lah.graph.horizon_sweep import sweep_contract_horizon

        for fp in tfiles:
            rb, uri, is_b = (
                fp.read_bytes(),
                _to_sarif_uri(fp, base_dir),
                fp.suffix.lower() in {".docx", ".pdf"},
            )
            hs = sweep_contract_horizon(
                document_id=fp.stem,
                raw_text=None if is_b else rb.decode("utf-8", errors="replace"),
                file_bytes=rb if is_b else None,
                filename=fp.name,
                start_date=as_of_date,
                end_date=horizon_until,
                regimes=regimes,
                territorial_scope=territorial_scope,
                store=gs,
            )
            all_f.extend(
                CLIAuditFinding(
                    rule_id=f"LEX-HORIZON-{bp.effective_date.isoformat()}",
                    category=f"Horizon Breakpoint ({bp.effective_date.isoformat()}) {bp.category}",
                    severity=bp.severity,
                    artifact_uri=uri,
                    clause_id=bp.clause_id,
                    start_line=1,
                    deontic_modality="PROHIBITION",
                    statutory_node_ids=list(bp.statutory_trigger_ids),
                    message=f"[Effective {bp.effective_date.isoformat()} | {bp.regime}] {bp.explanation}",
                    recommended_redline=f"Remediate {bp.clause_id} prior to {bp.effective_date.isoformat()} cutover.",
                )
                for bp in hs.breakpoints
            )
    supp = 0
    if baseline_sarif is not None:
        all_f, supp = filter_baseline_findings(
            all_f, load_baseline_fingerprints(baseline_sarif)
        )
    code = _evaluate_exit_code(all_f, fail_on=fail_on)
    if output_format == "sarif":
        rendered = json.dumps(
            build_sarif_210_log(
                findings=all_f,
                as_of_date=as_of_date,
                territorial_scope=territorial_scope,
                regimes=regimes,
                suppressed_count=supp,
            ),
            indent=2,
        )
    elif output_format == "junit":
        rendered = build_junit_xml(all_f, file_count=len(tfiles), as_of_date=as_of_date)
    elif output_format == "json":
        rendered = json.dumps(
            {
                "files_scanned": len(tfiles),
                "as_of_date": as_of_date.isoformat(),
                "territorial_scope": territorial_scope.value,
                "regimes": regimes,
                "persona": persona.strip().upper(),
                "baseline_suppressed_count": supp,
                "fail_on": fail_on,
                "exit_code": code,
                "llm_tokens": 0,
                "cost_usd": 0.0,
                "findings": [f.model_dump(mode="json") for f in all_f],
            },
            indent=2,
        )
    elif output_format == "markdown":
        rendered = _format_markdown_output(
            all_f,
            file_count=len(tfiles),
            as_of_date=as_of_date,
            scope=territorial_scope,
        )
    else:
        rendered = _format_table_output(all_f, len(tfiles))
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(rendered + "\n", encoding="utf-8")
    return code, rendered


_AUDIT_ARGS_DSL = """
paths|pos|-|+|-|Contract file(s) or directory (.docx, .pdf, .txt) to audit.
--as-of|opt|as_of|2026-03-15|-|Point-in-time Malaysian statutory evaluation date (YYYY-MM-DD).
--horizon-until,--horizon-end|opt|horizon_until|None|-|Optional contract expiry date (YYYY-MM-DD) for cutover sweep.
--territory|opt|-|@t|-|Malaysian territorial scope.
--regimes|opt|-|@r|-|Comma-separated statutory regime codes.
--deal-room|flag|-|-|-|Run cross-document Deal-Room coherence checks across scanned files.
--baseline-sarif|path|baseline_sarif|None|-|Prior SARIF 2.1.0 baseline file to suppress pre-existing findings.
--persona|opt|-|practitioner|practitioner,rakyat|Explanation voice persona.
--format|opt|output_format|table|table,json,markdown,sarif,junit|Output format.
--output|path|-|None|-|Optional output file path.
--fail-on|opt|fail_on|BREACH|BREACH,WARNING,NONE|Exit status threshold.
"""


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="lexgraph-lah audit",
        description="Zero-server Contract-as-Code compliance scanner with OASIS SARIF 2.1.0 & JUnit output ($0.00 USD).",
    )
    add_args_dsl(
        p,
        _AUDIT_ARGS_DSL,
        {
            "t": _d.TerritorialScope.ALL_MALAYSIA.value,
            "r": ",".join(ALL_SUPPORTED_REGIMES),
        },
    )
    a = p.parse_args(argv)
    code, out = run_cli_audit(
        paths=a.paths,
        as_of_date=date.fromisoformat(a.as_of),
        territorial_scope=_d.TerritorialScope(a.territory),
        regimes=normalize_regimes(
            [r.strip() for r in a.regimes.split(",") if r.strip()]
        ),
        deal_room=bool(a.deal_room),
        output_format=a.output_format,
        output_path=a.output,
        baseline_sarif=a.baseline_sarif,
        persona=a.persona,
        fail_on=a.fail_on,
        horizon_until=date.fromisoformat(a.horizon_until) if a.horizon_until else None,
    )
    print(out) if a.output is None else print(
        f"Wrote {a.output_format.upper()} report -> {a.output} (exit={code})",
        file=sys.stderr,
    )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
