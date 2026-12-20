"""Microsoft Word OOXML Track Changes `.docx` compiler & inspector."""

from __future__ import annotations

import io
import zipfile
from datetime import UTC, datetime
from typing import Any
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape

from lexgraph_lah.core import ooxml as _ox
from lexgraph_lah.middleware.pii_scrubber import ReversiblePIIVault
from lexgraph_lah.schemas import domain as _d

W_NS = _ox.W_URI
XML_NS = _ox.XML_URI


def _rehydrate_text(
    text: str,
    rehydrate_pii: bool,
    pii_vault: ReversiblePIIVault | None,
    pii_placeholders: dict[str, str] | None,
) -> str:
    if not rehydrate_pii:
        return text
    out = pii_vault.rehydrate(text) if pii_vault is not None else text
    return _ox.rehydrate_with_count(out, pii_placeholders)[0]


def _format_comment_body(
    finding: _d.ClauseAudit,
    statutes_by_id: dict[str, _d.StatutoryNode],
    deontic_envelope: _d.CompositeDeonticEnvelope | None,
    manifest: _d.ComplianceAttestationManifest | None,
) -> str:
    citations = [
        (
            f"{sid}: {sn.act_name} ({sn.act_number} {sn.section_code})"
            + (f" [{sn.gazette_ref}]" if sn.gazette_ref else "")
        )
        if (sn := statutes_by_id.get(sid))
        else sid
        for sid in finding.violated_statute_ids
    ]
    parts = [
        f"[lexgraph-lah {finding.severity.value} | {finding.clause_id} — {finding.category}]",
        f"Rationale: {finding.rationale}",
    ]
    if finding.overriding_clause_id:
        parts.append(
            f"Shadow Override Trap: Linked to {finding.overriding_clause_id} (neutralized={finding.addresses_shadow_override})."
        )
    if citations:
        parts.append("Statutory & P.U. Lineage: " + " | ".join(citations))
    if deontic_envelope and deontic_envelope.resolved_bounds:
        env_notes = [
            f"{mk} {b.operator} {b.strictest_value} ({b.dominating_regime} / {b.dominating_citation})"
            for mk, b in deontic_envelope.resolved_bounds.items()
        ]
        parts.append("Strictest Envelope: " + "; ".join(env_notes[:3]))
    if manifest:
        parts.append(
            f"Attestation SHA-256: {manifest.manifest_sha256[:16]}... | "
            f"FinOps: ${manifest.estimated_cost_usd:.6f} USD / RM {manifest.estimated_cost_myr:.6f} MYR"
        )
    return " ".join(parts)


def compile_track_changes_docx(
    document_id: str,
    raw_text: str,
    findings: list[_d.ClauseAudit],
    active_statutes: list[_d.StatutoryNode] | None = None,
    deontic_envelope: _d.CompositeDeonticEnvelope | None = None,
    contract_ast: _d.ContractASTGraph | None = None,
    manifest: _d.ComplianceAttestationManifest | None = None,
    rehydrate_pii: bool = True,
    pii_vault: ReversiblePIIVault | None = None,
    pii_placeholders: dict[str, str] | None = None,
    author: str = "lexgraph-lah",
    timestamp_iso: str | None = None,
) -> bytes:
    """Compile a Track Changes `.docx` with native `<w:del>`, `<w:ins>`, and `<w:comment>`."""
    rev_date = timestamp_iso or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    statutes_by_id = {s.node_id: s for s in (active_statutes or [])}
    rev_id, comment_entries, blocks = [1], list[tuple[int, str]](), list[str]()
    rh = lambda t: _rehydrate_text(t, rehydrate_pii, pii_vault, pii_placeholders)

    def _next_rev() -> int:
        val = rev_id[0]
        rev_id[0] += 1
        return val

    def _p(txt: str, rpr: str = "") -> None:
        blocks.append(
            f'<w:p><w:r>{rpr}<w:t xml:space="preserve">{escape(txt)}</w:t></w:r></w:p>'
        )

    reg_lbl = (
        ", ".join(deontic_envelope.regimes_evaluated)
        if deontic_envelope and deontic_envelope.regimes_evaluated
        else "ACT_709"
    )
    as_of_lbl = (
        manifest.as_of_date.isoformat()
        if manifest
        else (
            deontic_envelope.as_of_date.isoformat() if deontic_envelope else "CURRENT"
        )
    )
    _p(
        f"LEXGRAPH-LAH TRACK CHANGES COMPLIANCE REDLINE | Document: {document_id} | As-Of Date: {as_of_lbl} | Regimes: {reg_lbl}",
        "<w:rPr><w:b/></w:rPr>",
    )
    if contract_ast and (
        contract_ast.shadow_override_traps or contract_ast.narrow_definition_traps
    ):
        _p(
            f"AST Trap Summary: {len(contract_ast.shadow_override_traps)} Shadow Override Trap(s), "
            f"{len(contract_ast.narrow_definition_traps)} Narrow Definition Trap(s) detected.",
            '<w:rPr><w:color w:val="B45309"/><w:b/></w:rPr>',
        )

    src = contract_ast.scrubbed_text if contract_ast else raw_text
    spans = sorted(
        (
            (pos, pos + len(f.exact_quote), f)
            for f in findings
            if f.exact_quote and (pos := src.find(f.exact_quote)) != -1
        ),
        key=lambda item: item[0],
    )
    non_ov: list[tuple[int, int, _d.ClauseAudit]] = []
    for item in spans:
        if not non_ov or item[0] >= non_ov[-1][1]:
            non_ov.append(item)

    def _emit_finding(finding: _d.ClauseAudit, *, force_change: bool = False) -> None:
        cid = len(comment_entries)
        comment_entries.append(
            (
                cid,
                _format_comment_body(
                    finding, statutes_by_id, deontic_envelope, manifest
                ),
            )
        )
        old_t, new_t = rh(finding.exact_quote), rh(finding.recommended_redline)
        changed = force_change or (
            bool(new_t.strip())
            and not new_t.lower().startswith("no redline required")
            and new_t.strip() != old_t.strip()
        )
        if changed:
            body = (
                f'<w:del w:id="{_next_rev()}" w:author="{escape(author)}" w:date="{escape(rev_date)}">'
                f'<w:r><w:delText xml:space="preserve">{escape(old_t)}</w:delText></w:r></w:del>'
                '<w:r><w:t xml:space="preserve"> </w:t></w:r>'
                f'<w:ins w:id="{_next_rev()}" w:author="{escape(author)}" w:date="{escape(rev_date)}">'
                f'<w:r><w:t xml:space="preserve">{escape(new_t)}</w:t></w:r></w:ins>'
            )
        else:
            body = f'<w:r><w:t xml:space="preserve">{escape(old_t)}</w:t></w:r>'
        blocks.append(
            f'<w:p><w:commentRangeStart w:id="{cid}"/>{body}<w:commentRangeEnd w:id="{cid}"/><w:r><w:commentReference w:id="{cid}"/></w:r></w:p>'
        )

    cursor = 0
    for s_pos, e_pos, f in non_ov:
        if s_pos > cursor and (seg := rh(src[cursor:s_pos]).strip()):
            _p(seg)
        _emit_finding(f)
        cursor = e_pos
    if cursor < len(src) and (tail := rh(src[cursor:]).strip()):
        _p(tail)
    if not non_ov:
        for f in findings:
            _emit_finding(f, force_change=True)
    if manifest:
        _p(
            f"Compliance Attestation Manifest | Doc SHA-256: {manifest.input_doc_sha256} | "
            f"Graph Hash: {manifest.graph_state_hash} | Manifest SHA-256: {manifest.manifest_sha256} | "
            f"FinOps: ${manifest.estimated_cost_usd:.6f} USD / RM {manifest.estimated_cost_myr:.6f} MYR"
        )
    doc_xml = (
        f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<w:document xmlns:w="{W_NS}" xmlns:r="{_ox.R_URI}"><w:body>{"".join(blocks)}<w:sectPr/></w:body></w:document>'
    )
    com_nodes = "".join(
        f'<w:comment w:id="{cid}" w:author="{escape(author)}" w:date="{escape(rev_date)}" w:initials="LG">'
        f'<w:p><w:r><w:t xml:space="preserve">{escape(cb)}</w:t></w:r></w:p></w:comment>'
        for cid, cb in comment_entries
    )
    com_xml = f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?><w:comments xmlns:w="{W_NS}">{com_nodes}</w:comments>'
    return _ox.write_deterministic_zip(
        _ox.minimal_docx_parts(doc_xml, com_xml), sort_keys=False, fixed_dt=None
    )


def inspect_ooxml_docx(docx_bytes: bytes) -> dict[str, Any]:
    """Parse a Track-Changes `.docx` archive and summarize `<w:del>`, `<w:ins>`, and `<w:comment>`."""
    with zipfile.ZipFile(io.BytesIO(docx_bytes), "r") as zf:
        names = set(zf.namelist())
        doc_root = ET.fromstring(zf.read("word/document.xml"))
        com_root = (
            ET.fromstring(zf.read("word/comments.xml"))
            if "word/comments.xml" in names
            else None
        )
        settings_xml = (
            zf.read("word/settings.xml").decode("utf-8", errors="ignore")
            if "word/settings.xml" in names
            else ""
        )
    ns = f"{{{W_NS}}}"

    def _collect(
        root: ET.Element | None, tag: str, txt_tag: str, with_id: bool = False
    ) -> list[dict[str, str]]:
        if root is None:
            return []
        return [
            {
                "author": el.attrib.get(f"{ns}author", ""),
                "text": "".join(t.text or "" for t in el.iter(f"{ns}{txt_tag}")),
                **({"id": el.attrib.get(f"{ns}id", "")} if with_id else {}),
            }
            for el in root.iter(f"{ns}{tag}")
        ]

    return {
        "track_revisions_enabled": "trackRevisions" in settings_xml,
        "deletions": _collect(doc_root, "del", "delText"),
        "insertions": _collect(doc_root, "ins", "t"),
        "comments": _collect(com_root, "comment", "t", with_id=True),
    }
