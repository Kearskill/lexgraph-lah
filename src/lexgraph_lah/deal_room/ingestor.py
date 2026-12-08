"""
Multi-Document Deal-Room Ingestor & Shared AES-256-GCM PII Vault Session.

Ingests `2..15` linked instruments (`.docx`, `.pdf`, `.txt`, or structured JSON),
runs pre-AST `doc_firewall.py` scanning, extracts OOXML `<w:tbl>` schedules,
tokenizes recurring Malaysian PII identically across all documents in a single
shared `(tenant_id, deal_packet_id)` vault session, classifies document roles,
and parses bilingual (EN/BM) glossary definitions.
"""

from __future__ import annotations

import base64
import binascii
import io
import re
import zipfile
from datetime import date
from pathlib import Path
from typing import Literal

from lexgraph_lah.compliance.sla_cascade import _extract_vendor_windows
from lexgraph_lah.config import settings
from lexgraph_lah.deal_room.models import AnalyzedDealDoc
from lexgraph_lah.deal_room.precedence_dag import is_statutory_remediation_addendum
from lexgraph_lah.ingestion.contract_ast import (
    _DEFER_FLOOR_RE,
    _extract_rm_amounts,
    build_contract_ast,
    extract_contract_paragraphs,
)
from lexgraph_lah.ingestion.text_canonicalizer import canonicalize_legal_text
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    ReversiblePIIVault,
    default_pii_session_store,
)
from lexgraph_lah.schemas.domain import (
    ContractASTGraph,
    DealRoomDocRole,
    DealRoomDocumentInput,
    DealRoomVerifyRequest,
    DefinedTermEntry,
    DocumentSecurityFinding,
    PIIScrubSummary,
)
from lexgraph_lah.security.doc_firewall import (
    scan_document_security,
    validate_zip_archive_safety,
)
from lexgraph_lah.spreadsheet import scan_xlsx_schedule

TERRITORIAL_HINT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Sabah", re.compile(r"\b(?:sabah|cap\.?\s*67)\b", re.IGNORECASE)),
    ("Sarawak", re.compile(r"\b(?:sarawak|cap\.?\s*76)\b", re.IGNORECASE)),
    ("Labuan", re.compile(r"\b(?:labuan|act\s*704|akta\s*704)\b", re.IGNORECASE)),
    (
        "Peninsular Malaysia",
        re.compile(
            r"\b(?:peninsular\s+malaysia|west\s+malaysia|kuala\s+lumpur|selangor|act\s*265|employment\s+act\s*1955)\b",
            re.IGNORECASE,
        ),
    ),
)

FOREIGN_SEAT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Delaware", re.compile(r"\b(?:state\s+of\s+)?delaware\b", re.IGNORECASE)),
    (
        "England and Wales",
        re.compile(
            r"\b(?:england\s+and\s+wales|english\s+law|courts?\s+of\s+london|laws\s+of\s+the\s+united\s+kingdom)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "New York",
        re.compile(
            r"\b(?:state\s+of\s+new\s+york|laws\s+of\s+new\s+york|new\s+york\s+courts)\b",
            re.IGNORECASE,
        ),
    ),
    ("California", re.compile(r"\b(?:state\s+of\s+)?california\b", re.IGNORECASE)),
    (
        "Singapore",
        re.compile(
            r"\b(?:laws\s+of\s+singapore|courts\s+of\s+singapore|siac\s+singapore)\b",
            re.IGNORECASE,
        ),
    ),
)

_GLOSSARY_DEF_RE = re.compile(
    r"""["'\u201c\u2018](?P<term>[A-Za-z][A-Za-z0-9\s\-/]{1,50})["'\u201d\u2019]\s+"""
    r"(?P<verb>means|shall\s+mean|refers\s+to|excludes|shall\s+not\s+include|"
    r"ertinya|bermaksud|hendaklah\s+bermaksud|adalah\s+ditakrifkan\s+sebagai|tidak\s+termasuk)\b"
    r"(?P<body>[^.\n;]{1,320})",
    re.IGNORECASE,
)

_EXCLUSION_FRAGMENT_RE = re.compile(
    r"\b(?:excludes?|excluding|shall\s+not\s+include|other\s+than|"
    r"tidak\s+termasuk|kecuali|selain\s+daripada)\b\s*([^.;\n]{1,160})",
    re.IGNORECASE,
)

_CANONICAL_TERM_ALIASES: dict[str, str] = {
    "personal data": "personal data",
    "data peribadi": "personal data",
    "sensitive personal data": "sensitive personal data",
    "data peribadi sensitif": "sensitive personal data",
    "security incident": "security incident",
    "insiden keselamatan": "security incident",
    "personal data breach": "security incident",
    "pelanggaran data peribadi": "security incident",
    "confidential information": "confidential information",
    "maklumat sulit": "confidential information",
    "sub-processor": "sub-processor",
    "subprocessor": "sub-processor",
    "sub-pemproses": "sub-processor",
}


def normalize_defined_term(term: str) -> str:
    """Normalizes EN/BM defined terms onto canonical cross-document keys."""
    collapsed = re.sub(r"\s+", " ", term.strip().lower())
    return _CANONICAL_TERM_ALIASES.get(collapsed, collapsed)


_VALID_DEAL_ROOM_ROLES: set[str] = {
    "MSA",
    "DPA",
    "SLA_SCHEDULE",
    "SUBPROCESSOR_FLOWDOWN",
    "SOW_PRICING",
    "AMENDMENT_SIDE_LETTER",
    "CORPORATE_GUARANTEE",
    "UNKNOWN",
}


def _match_role_hint(hint: str) -> DealRoomDocRole | None:
    if any(
        kw in hint
        for kw in (
            "amendment",
            "side letter",
            "variation agreement",
            "supplemental agreement",
            "surat sampingan",
            "pindaan perjanjian",
        )
    ):
        return "AMENDMENT_SIDE_LETTER"
    if any(
        kw in hint
        for kw in (
            "corporate guarantee",
            "parent guarantee",
            "deed of guarantee",
            "guarantee and indemnity",
            "jaminan korporat",
            "surat jaminan",
            " guarantee ",
        )
    ):
        return "CORPORATE_GUARANTEE"
    if any(
        kw in hint
        for kw in (
            "sub processor",
            "subprocessor",
            "flow down",
            "flowdown",
            "vendor downstream",
        )
    ):
        return "SUBPROCESSOR_FLOWDOWN"
    if any(
        kw in hint
        for kw in (
            "data processing agreement",
            "data processing addendum",
            " dpa ",
            "perjanjian pemprosesan data",
        )
    ):
        return "DPA"
    if any(
        kw in hint
        for kw in (
            "statement of work",
            " sow ",
            "pricing schedule",
            "jadual pembayaran",
            "payment schedule",
            "fee milestone",
        )
    ):
        return "SOW_PRICING"
    if any(
        kw in hint
        for kw in (
            "sla schedule",
            "service level schedule",
            "service level agreement",
            "jadual sla",
            " sla ",
        )
    ):
        return "SLA_SCHEDULE"
    if any(
        kw in hint
        for kw in (
            "master services agreement",
            "master service agreement",
            " msa ",
            "principal agreement",
            "perjanjian induk",
        )
    ):
        return "MSA"
    return None


def classify_deal_room_role(doc: DealRoomDocumentInput, text: str) -> DealRoomDocRole:
    """Deterministically classifies a Deal-Room instrument into its canonical role."""
    if doc.doc_role is not None:
        return doc.doc_role

    meta_raw = f"{doc.doc_id} {doc.title} {doc.filename or ''}".lower()
    meta_norm = f" {re.sub(r'[^a-z0-9]+', ' ', meta_raw).strip()} "
    matched = _match_role_hint(meta_norm)
    if matched is not None:
        return matched

    body_norm = f" {re.sub(r'[^a-z0-9]+', ' ', text[:500].lower()).strip()} "
    matched = _match_role_hint(body_norm)
    if matched is not None:
        return matched
    if doc.table_rows:
        return "SOW_PRICING"
    return "UNKNOWN"


def extract_deal_room_docs_from_zip(
    zip_bytes: bytes,
    *,
    role_overrides: dict[str, DealRoomDocRole] | None = None,
    max_files: int = 15,
    max_uncompressed_bytes: int = 50 * 1024 * 1024,
) -> list[DealRoomDocumentInput]:
    """
    Safely extracts `2..15` raw `.docx`, `.pdf`, or `.txt` instruments from a Deal-Room `.zip`
    archive with zip-bomb and path-traversal guards, preserving raw binary `.docx`/`.pdf` bytes
    so downstream `doc_firewall` and OOXML `<w:tbl>` parsers run identically to raw uploads.
    """
    validate_zip_archive_safety(
        zip_bytes,
        max_uncompressed_bytes=max_uncompressed_bytes,
        max_compression_ratio=settings.docx_max_compression_ratio,
        max_entries=max(settings.docx_max_entries, max_files + 64),
    )

    overrides: dict[str, DealRoomDocRole] = {}
    if role_overrides:
        for k, v in role_overrides.items():
            if v not in _VALID_DEAL_ROOM_ROLES:
                raise ValueError(
                    f"Unsupported deal-room role override '{v}' for '{k}'."
                )
            overrides[k] = v

    docs: list[DealRoomDocumentInput] = []
    seen_doc_ids: dict[str, int] = {}

    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        infos = sorted(zf.infolist(), key=lambda item: item.filename.lower())
        for idx, info in enumerate(infos, start=1):
            if info.is_dir():
                continue
            name = info.filename
            base = Path(name).name
            if name.startswith("__MACOSX/") or base.startswith("._"):
                continue
            ext = Path(base).suffix.lower()
            if ext not in {".docx", ".pdf", ".txt", ".xlsx"}:
                continue
            if len(docs) >= max_files:
                raise ValueError(
                    f"Deal-room ZIP archive contains more than the maximum allowed {max_files} instruments."
                )

            raw_entry = zf.read(info)
            stem_id = (
                re.sub(r"[^A-Za-z0-9._-]+", "-", Path(base).stem).strip("-")
                or f"ZIP-DOC-{idx:02d}"
            )
            occ = seen_doc_ids.get(stem_id, 0) + 1
            seen_doc_ids[stem_id] = occ
            doc_id = stem_id if occ == 1 else f"{stem_id}-{occ}"

            override_role = (
                overrides.get(doc_id)
                or overrides.get(stem_id)
                or overrides.get(base)
                or overrides.get(name)
            )
            b64 = base64.b64encode(raw_entry).decode("ascii")
            if ext == ".docx":
                docs.append(
                    DealRoomDocumentInput(
                        doc_id=doc_id,
                        title=base,
                        filename=base,
                        doc_role=override_role,
                        docx_base64=b64,
                    )
                )
            elif ext == ".pdf":
                docs.append(
                    DealRoomDocumentInput(
                        doc_id=doc_id,
                        title=base,
                        filename=base,
                        doc_role=override_role,
                        pdf_base64=b64,
                    )
                )
            elif ext == ".xlsx":
                docs.append(
                    DealRoomDocumentInput(
                        doc_id=doc_id,
                        title=base,
                        filename=base,
                        doc_role=override_role,
                        xlsx_base64=b64,
                    )
                )
            else:
                docs.append(
                    DealRoomDocumentInput(
                        doc_id=doc_id,
                        title=base,
                        filename=base,
                        doc_role=override_role,
                        raw_text=raw_entry.decode("utf-8", errors="replace"),
                    )
                )

    if len(docs) < 2:
        raise ValueError(
            f"Deal-room verification requires between 2 and {max_files} supported (.docx/.pdf/.txt/.xlsx) files in the ZIP archive; found {len(docs)}."
        )
    return docs


def decode_doc_bytes(doc: DealRoomDocumentInput) -> bytes | None:
    """Decodes optional base64 `.docx`, `.pdf`, or `.xlsx` payloads with strict validation."""
    if doc.docx_base64:
        try:
            return base64.b64decode(doc.docx_base64.strip(), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(
                f"Document '{doc.doc_id}' contained invalid base64 in docx_base64."
            ) from exc
    if doc.pdf_base64:
        try:
            return base64.b64decode(doc.pdf_base64.strip(), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(
                f"Document '{doc.doc_id}' contained invalid base64 in pdf_base64."
            ) from exc
    if doc.xlsx_base64:
        try:
            return base64.b64decode(doc.xlsx_base64.strip(), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(
                f"Document '{doc.doc_id}' contained invalid base64 in xlsx_base64."
            ) from exc
    return None


def extract_liability_cap_myr(text: str) -> float | None:
    """Extracts the strictest (lowest) contractual aggregate liability cap in MYR."""
    canon = canonicalize_legal_text(text)
    caps: list[float] = []
    cap_re = re.compile(
        r"(?:liability\s+cap|maximum\s+aggregate\s+liability|aggregate\s+liability|"
        r"total\s+liability\s+(?:is\s+)?capped|had\s+liabiliti\s+maksimum)[^.\n]{0,80}?\bRM\s*([0-9][0-9,]*(?:\.\d+)?)\b",
        re.IGNORECASE,
    )
    for match in cap_re.finditer(canon):
        prefix = canon[max(0, match.start() - 35) : match.start()].lower()
        if any(
            neg in prefix
            for neg in (
                "no ",
                "without ",
                "deleted",
                "superseded",
                "not ",
                "prohibit",
            )
        ):
            continue
        try:
            caps.append(float(match.group(1).replace(",", "")))
        except ValueError:
            continue
    return min(caps) if caps else None


_SUPERSEDED_SEAT_LINE_RE = re.compile(
    r"(?:Prior:\s*[^|;\n]*?\(Superseded[^)\n]*\)|superseding\s+any\s+foreign\s+seat[^.;\n]*)",
    re.IGNORECASE,
)


def _extract_foreign_seats(text: str) -> list[str]:
    cleaned = _SUPERSEDED_SEAT_LINE_RE.sub(" ", canonicalize_legal_text(text))
    return [label for label, pat in FOREIGN_SEAT_PATTERNS if pat.search(cleaned)]


def extract_defined_terms(
    doc_id: str,
    doc_role: DealRoomDocRole,
    ast_graph: ContractASTGraph,
) -> list[DefinedTermEntry]:
    """Parses bilingual EN/BM glossary definitions (`"Term" means...` / `"Istilah" ertinya...`)."""
    entries: list[DefinedTermEntry] = []
    seen_keys: set[tuple[str, str, str]] = set()

    for clause in ast_graph.clauses:
        for match in _GLOSSARY_DEF_RE.finditer(clause.text):
            raw_term = match.group("term").strip()
            verb = match.group("verb").strip()
            body = match.group("body").strip()
            norm = normalize_defined_term(raw_term)
            key = (doc_id, norm, clause.clause_id)
            if key in seen_keys:
                continue
            seen_keys.add(key)

            def_snippet = f'"{raw_term}" {verb} {body}'.strip()
            exclusions: list[str] = []
            if any(
                v in verb.lower()
                for v in ("excludes", "shall not include", "tidak termasuk")
            ):
                exclusions.append(body.strip())
            for ex_match in _EXCLUSION_FRAGMENT_RE.finditer(def_snippet):
                frag = ex_match.group(1).strip()
                if frag and frag not in exclusions:
                    exclusions.append(frag)

            is_bm = any(
                kw in verb.lower()
                for kw in ("ertinya", "bermaksud", "ditakrifkan", "tidak termasuk")
            )
            lang: Literal["en", "ms"] = "ms" if is_bm else "en"
            entries.append(
                DefinedTermEntry(
                    term=raw_term,
                    normalized_term=norm,
                    definition_text=def_snippet,
                    language=lang,
                    doc_id=doc_id,
                    doc_role=doc_role,
                    clause_id=clause.clause_id,
                    span_id=clause.source_span.span_id if clause.source_span else None,
                    exclusions=exclusions,
                )
            )
    return entries


def ingest_deal_room_packet(
    req: DealRoomVerifyRequest,
    *,
    tenant_id: str,
    session_id: str,
    pii_store: EncryptedPIISessionStore | None = None,
) -> tuple[
    list[AnalyzedDealDoc],
    list[DocumentSecurityFinding],
    PIIScrubSummary,
]:
    """
    Ingests `2..15` Deal-Room instruments through `doc_firewall.py`, shared packet-wide
    AES-256-GCM PII vaulting, AST extraction, `<w:tbl>` parsing, and glossary indexing.
    """
    active_pii_store = pii_store or default_pii_session_store
    seed_map = active_pii_store.load_session(tenant_id, session_id)
    packet_vault = ReversiblePIIVault(
        initial_mapping=seed_map,
        token_style="vault",
    )
    analyzed: list[AnalyzedDealDoc] = []
    all_security_findings: list[DocumentSecurityFinding] = []

    total_orig_len = 0
    total_scrub_ms = 0.0
    agg_entity_counts: dict[str, int] = {}
    total_redactions = 0

    for raw_doc in req.documents:
        file_bytes = decode_doc_bytes(raw_doc)
        sec_report = scan_document_security(
            document_id=raw_doc.doc_id,
            raw_text=raw_doc.raw_text,
            file_bytes=file_bytes,
            filename=raw_doc.filename,
        )
        all_security_findings.extend(sec_report.findings)

        table_text_lines: list[str] = []
        extracted_tbl_amounts: list[float] = []
        xlsx_redactions = 0
        if file_bytes is not None and sec_report.source_format == "xlsx":
            if packet_vault.token_map:
                active_pii_store.merge_session(
                    tenant_id, session_id, packet_vault.token_map
                )
            xlsx_rep = scan_xlsx_schedule(
                file_bytes,
                document_id=raw_doc.doc_id,
                as_of_date=req.as_of_date or date(2026, 9, 15),
                regimes=req.regimes,
                tenant_id=tenant_id,
                audit_session_id=session_id,
                pii_store=active_pii_store,
            )
            xlsx_redactions = xlsx_rep.pii_scrub.redaction_count
            merged_map = active_pii_store.load_session(tenant_id, session_id)
            if merged_map:
                packet_vault = ReversiblePIIVault(
                    initial_mapping=merged_map,
                    token_style="vault",
                )
            for sname, srows in xlsx_rep.evaluated_sheets.items():
                for srow in srows:
                    row_line = " | ".join(srow)
                    table_text_lines.append(f"[{sname}] {row_line}")
                    extracted_tbl_amounts.extend(_extract_rm_amounts(row_line))
            for trap in xlsx_rep.schedule_findings:
                table_text_lines.append(
                    f"[TRAP {trap.rule_id} {trap.regime}] {trap.summary}"
                )
        elif file_bytes is not None:
            _, _, _, doc_tables, _ = extract_contract_paragraphs(
                raw_text=sec_report.sanitized_text or raw_doc.raw_text,
                file_bytes=file_bytes,
                filename=raw_doc.filename,
            )
            for tbl in doc_tables:
                for row in tbl.rows:
                    row_line = " | ".join(row)
                    table_text_lines.append(row_line)
                    extracted_tbl_amounts.extend(_extract_rm_amounts(row_line))
        for row in raw_doc.table_rows:
            if row:
                row_line = " | ".join(str(cell) for cell in row)
                table_text_lines.append(row_line)
                extracted_tbl_amounts.extend(_extract_rm_amounts(row_line))

        combined_safe = sec_report.sanitized_text or (raw_doc.raw_text or "")
        if table_text_lines:
            combined_safe = (
                f"{combined_safe}\n[TABLE_SCHEDULE]\n" + "\n".join(table_text_lines)
            ).strip()

        scrubbed_text, doc_scrub = packet_vault.scrub(combined_safe)
        eff_redactions = max(doc_scrub.redaction_count, xlsx_redactions)
        if eff_redactions > doc_scrub.redaction_count:
            doc_scrub = doc_scrub.model_copy(update={"redaction_count": eff_redactions})
        total_orig_len += doc_scrub.original_length
        total_scrub_ms += doc_scrub.scrub_latency_ms
        total_redactions += eff_redactions
        for ek, ev in doc_scrub.entity_counts.items():
            agg_entity_counts[ek] = agg_entity_counts.get(ek, 0) + ev

        ast_graph, _ = build_contract_ast(
            document_id=raw_doc.doc_id,
            raw_text=scrubbed_text or "[EMPTY_DOCUMENT]",
            token_style="vault",
        )
        canon_scrubbed = canonicalize_legal_text(scrubbed_text)
        role = classify_deal_room_role(raw_doc, canonicalize_legal_text(combined_safe))
        notice_h, _, _ = _extract_vendor_windows(canon_scrubbed)
        territorial_hints = [
            label
            for label, pat in TERRITORIAL_HINT_PATTERNS
            if pat.search(canon_scrubbed)
        ]
        foreign_seats = _extract_foreign_seats(canon_scrubbed)
        cap_myr = extract_liability_cap_myr(canon_scrubbed)
        all_rm = _extract_rm_amounts(canon_scrubbed)
        defined_terms = extract_defined_terms(raw_doc.doc_id, role, ast_graph)

        doc_obj = AnalyzedDealDoc(
            doc_id=raw_doc.doc_id,
            title=raw_doc.title or raw_doc.doc_id,
            role=role,
            sanitized_text=combined_safe,
            scrubbed_text=scrubbed_text,
            ast_graph=ast_graph,
            notice_hours=notice_h,
            territorial_hints=territorial_hints,
            foreign_seats=foreign_seats,
            liability_cap_myr=cap_myr,
            table_amounts_myr=extracted_tbl_amounts,
            all_rm_amounts=all_rm,
            defined_terms=defined_terms,
            pii_scrub=doc_scrub,
            security_findings=list(sec_report.findings),
        )
        if is_statutory_remediation_addendum(doc_obj) and not _DEFER_FLOOR_RE.search(
            canon_scrubbed.lower()
        ):
            strictest_hits: list[float] = []
            for seg in re.split(r"[;\n]+", canon_scrubbed):
                seg_l = seg.lower()
                if not any(
                    kw in seg_l
                    for kw in (
                        "incident",
                        "breach",
                        "notify",
                        "escalat",
                        "notis",
                        "insiden",
                        "pemberitahuan",
                        "sla",
                        "alert",
                    )
                ):
                    continue
                sh, _, _ = _extract_vendor_windows(seg)
                if sh is not None and sh > 0.0:
                    strictest_hits.append(sh)
            if strictest_hits:
                doc_obj.notice_hours = min(strictest_hits)
        analyzed.append(doc_obj)

    if packet_vault.token_map:
        packet_vault.persist_session(tenant_id, session_id, store=active_pii_store)
        if req.packet_id and req.packet_id != session_id:
            packet_vault.persist_session(
                tenant_id, req.packet_id, store=active_pii_store
            )

    merged_pii = PIIScrubSummary(
        original_length=total_orig_len,
        masked_text="",
        redaction_count=total_redactions,
        placeholders={tok: "[VAULTED]" for tok in packet_vault.token_map},
        entity_counts=agg_entity_counts,
        scrub_latency_ms=round(total_scrub_ms, 4),
    )
    return analyzed, all_security_findings, merged_pii
