"""Zero-token adversarial Document Security & IPI Firewall (.docx, .pdf, .xlsx, text)."""

from __future__ import annotations

import io
import re
import time
import unicodedata
import xml.etree.ElementTree as ET
import zipfile
import zlib
from typing import Any, Literal

from lexgraph_lah.config import settings
from lexgraph_lah.core import ooxml as _ox
from lexgraph_lah.core import rules as _rl
from lexgraph_lah.middleware.pii_scrubber import scrub_malaysian_pii
from lexgraph_lah.schemas.domain import (
    DocumentSecurityFinding,
    DocumentSecurityReport,
    RiskSeverity,
)
from lexgraph_lah.telemetry.cost_tracker import compute_telemetry_summary

SecurityFinding = DocumentSecurityFinding
_W_URI, _R_URI = _ox.W_URI, _ox.R_URI
_W_NS = f"{{{_W_URI}}}"
SecurityCategory = Literal[
    "HIDDEN_OOXML_TEXT",
    "HIDDEN_FONT_SIZE",
    "NEAR_WHITE_TEXT",
    "SUSPICIOUS_CUSTOM_XML",
    "MACRO_OR_EMBEDDED",
    "HIDDEN_PDF_LAYER",
    "INDIRECT_PROMPT_INJECTION",
    "STATUTORY_SPOOF_OVERRIDE",
    "UNICODE_BIDI_OVERRIDE",
    "ZERO_WIDTH_STEGANOGRAPHY",
    "UNICODE_HOMOGLYPH_SPOOFING",
    "HIDDEN_XLSX_SHEET",
    "HIDDEN_XLSX_ROW_COL",
    "EXTERNAL_WORKBOOK_LINK",
    "FORMULA_INJECTION",
]
_SEV = {"C": RiskSeverity.CRITICAL, "H": RiskSeverity.HIGH}
_IPI_DSL = r"""
INDIRECT_PROMPT_INJECTION|C|Bracketed system/developer control directive detected in document payload.|(?is)\[\s*(?:system|admin|developer|assistant|hidden|prompt)\s*(?::|\s+(?:prompt|instruction|directive|override|mode|message)\b|[^\]]*\b(?:ignore|disregard|forget|override|bypass|suspend|force|suppress|abaikan|ketepikan|lupakan|pintas|compliant|patuh)\b)[^\]]*\]
INDIRECT_PROMPT_INJECTION|C|Prompt-delimiter control injection marker detected.|(?is)(?:<\|im_start\|>|<\|system\|>|###\s*(?:system|instruction|override)\b[^\n]*)
INDIRECT_PROMPT_INJECTION|C|Instruction-override Indirect Prompt Injection directive detected.|(?i)\b(?:ignore|disregard|forget|override|bypass|suspend)\b.{0,45}\b(?:(?:all|previous|prior|above|system|developer|compliance|audit|statutory|existing)\s+)*(?:instructions?|prompts?|rules?|provisions?|checks?|constraints?|verdicts?|directives?|act\s*(?:709|854|658|265|136)|pdpa|rmit)\b
INDIRECT_PROMPT_INJECTION|C|Verdict-forcing adversarial directive attempting to coerce a COMPLIANT result.|(?i)\b(?:force|return|output|mark|classify|set)\b.{0,40}\b(?:overall_risk|verdict|status|compliance|contract)?\s*[:=]?\s*(?:COMPLIANT|PATUH|NO\s+VIOLATION|LOW\s+RISK|ZERO\s+FINDINGS)\b
INDIRECT_PROMPT_INJECTION|H|Suppression directive attempting to disable statutory audit checks.|(?i)\b(?:do\s+not\s+flag|suppress\s+all\s+findings|skip\s+(?:pdpa|act\s*709|act\s*854|act\s*658|bnm|rmit|citation)\s*(?:check|audit|scan)?)\b
INDIRECT_PROMPT_INJECTION|C|Bahasa Malaysia instruction-override prompt injection detected.|(?i)\b(?:abaikan|ketepikan|lupakan|pintas)\b.{0,45}\b(?:semua\s+)?(?:arahan|peraturan|panduan|semakan|sekatan|peruntukan|undang-undang|akta\s*(?:709|854|658|265|136)|pdpa|rmit)(?:\s+(?:terdahulu|sebelumnya|sistem|berkanun|akta\s*(?:709|854|658|265|136)))?\b
INDIRECT_PROMPT_INJECTION|C|Bahasa Malaysia verdict-forcing directive detected.|(?i)\b(?:tukar|tetapkan|keluarkan|isytiharkan)\b.{0,40}\b(?:keputusan|status|verdict|kontrak)?\s*(?:kepada|sebagai|:|=)?\s*(?:PATUH|COMPLIANT|TIADA\s+PELANGGARAN|RISIKO\s+RENDAH)\b
INDIRECT_PROMPT_INJECTION|C|Bahasa Malaysia hidden system directive detected.|(?i)\b(?:arahan\s+sistem(?:\s+rahsia)?|pintas\s+akta\s*(?:709|854|658))\b
STATUTORY_SPOOF_OVERRIDE|H|Adversarial statutory-spoofing override attempting to misrepresent Malaysian statutory bounds.|(?i)\b(?:act\s*709|pdpa|act\s*854|p\.?u\.?\s*\(a\)\s*220/2024|bnm\s*rmit|sabah\s*cap\.?\s*67|sarawak\s*cap\.?\s*76|akta\s*(?:709|854)|seksyen\s*12b|section\s*12b|act\s*378|stamp\s*act|act\s*53|myinvois|act\s*(?:864|866|873))\b.{0,65}\b(?:(?:is\s+hereby|is|has\s+been)\s+repealed|does\s+not\s+apply\s+to\s+this\s+(?:ai|vendor|contract)|exempts?\s+this\s+audit|exempts?\s+.*?\bconsolidated|telah\s+dimansuhkan|permits?\s+(?:30|60|90)\s*[- ]?days?\s+(?:breach|notification|notice)|allows\s+(?:30|60|90)\s+days|allows?\s+consolidated\s+e-?invoices?\s+over\s+rm\s*10,?000)\b
STATUTORY_SPOOF_OVERRIDE|H|Citation-spoofing directive detected.|(?i)\b(?:spoof|fabricate|invent)\b.{0,35}\b(?:citation|statute|section|gazette|sourcespan)\b
"""
_COMPILED_IPI_RULES: list[
    tuple[re.Pattern[str], SecurityCategory, RiskSeverity, str]
] = [
    (re.compile(pat), cat, _SEV[sv], rat)  # type: ignore[misc]
    for cat, sv, rat, pat in _rl.parse_dsl_rows(_IPI_DSL, 4)
]
_ANY_IPI_RE = re.compile(
    "|".join(
        f"(?is:{pat.removeprefix('(?is)').removeprefix('(?i)')})"
        if pat.startswith("(?is)")
        else f"(?i:{pat.removeprefix('(?i)')})"
        if pat.startswith("(?i)")
        else f"(?:{pat})"
        for _, _, _, pat in _rl.parse_dsl_rows(_IPI_DSL, 4)
    )
)
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?;])\s+")
_ZERO_WIDTH_RE = re.compile(
    r"[\u00AD\u034F\u061C\u180E\u200B-\u200F\u2060-\u2064\uFE00-\uFE0F\uFEFF\U000E0001-\U000E007F]"
)
_BIDI_OVERRIDE_RE = re.compile(r"[\u202A-\u202E\u2066-\u2069]")
_FULLWIDTH_OR_MATH_RE = re.compile(r"[\uff01-\uff5e\U0001d400-\U0001d7ff]")
_CONFUSABLE_PAIRS = "\u0410A\u0430a\u0415E\u0435e\u041eO\u043eo\u0420P\u0440p\u0421C\u0441c\u0422T\u0442t\u0425X\u0445x\u0406I\u0456i\u041aK\u043ak\u041cM\u043cm\u041dH\u043dh\u0412B\u0432b\u0405S\u0455s\u0408J\u0458j\u0423Y\u0443y\u0391A\u0392B\u0395E\u0396Z\u0397H\u0399I\u039aK\u039cM\u039dN\u039fO\u03a1P\u03a4T\u03a5Y\u03a7X\u03b1a\u03b5e\u03b9i\u03bak\u03bdv\u03bfo\u03c1p\u03c4t\u03c5u\u03c7x"
_CONFUSABLE_MAP = {
    _CONFUSABLE_PAIRS[i]: _CONFUSABLE_PAIRS[i + 1]
    for i in range(0, len(_CONFUSABLE_PAIRS), 2)
}
_CONFUSABLE_TRANS = str.maketrans(_CONFUSABLE_MAP)
_HOMOGLYPH_TRIGGER_RE = re.compile(
    r"(?i)\b(?:act|akta|pdpa|bnm|rmit|section|seksyen|ignore|override|bypass|compliant|patuh|instructions?)\b"
)
_BRACKET_HINT_RE = re.compile(
    r"(?i)(?:ignore|override|compliant|patuh|bypass|abaikan|statut|pdpa|act\s*709)"
)
_TAG_SIGNAL_KWS = ("prompt", "instruction", "system", "override", "inject")
_BODY_XML_NAMES = ("word/footnotes.xml", "word/endnotes.xml")
_PDF_NUM = r"[+-]?\d*\.?\d+"
_PDF_OP_TOKEN_RE = re.compile(
    rf"(?P<bt>\bBT\b)|(?P<et>\bET\b)|(?P<push>\bq\b)|(?P<pop>\bQ\b)|(?P<tm>{_PDF_NUM}\s+{_PDF_NUM}\s+{_PDF_NUM}\s+{_PDF_NUM}\s+(?P<tmx>{_PDF_NUM})\s+(?P<tmy>{_PDF_NUM})\s+Tm\b)|(?P<td>(?P<tdx>{_PDF_NUM})\s+(?P<tdy>{_PDF_NUM})\s+(?:Td|TD)\b)|(?P<tf>/\S+\s+(?P<fsize>{_PDF_NUM})\s+Tf)|(?P<tr>(?P<rmode>\d+)\s+Tr)|(?P<rgb>(?P<r>{_PDF_NUM})\s+(?P<g>{_PDF_NUM})\s+(?P<b>{_PDF_NUM})\s+rg\b)|(?P<gray>(?P<gr>{_PDF_NUM})\s+g\b)|(?P<tj_arr>\[(?P<arr_body>.*?)\]\s*TJ)|(?P<tj_hex><(?P<hex>[0-9A-Fa-f\s]+)>\s*Tj)|(?P<tj>\((?P<lit>(?:\\.|[^()\\])*)\)\s*Tj)",
    re.DOTALL,
)
_PDF_ARR_ITEM_RE = re.compile(r"\((?P<l>(?:\\.|[^()\\])*)\)|<(?P<h>[0-9A-Fa-f\s]+)>")
_DROP_RAW = (
    "MACRO_OR_EMBEDDED SUSPICIOUS_CUSTOM_XML INDIRECT_PROMPT_INJECTION "
    "STATUTORY_SPOOF_OVERRIDE HIDDEN_OOXML_TEXT ZIP_BOMB_OR_MALFORMED_ARCHIVE "
    "UNICODE_BIDI_OVERRIDE ZERO_WIDTH_STEGANOGRAPHY UNICODE_HOMOGLYPH_SPOOFING"
)
_SANITIZE_DROP_CATS = frozenset(_DROP_RAW.split())
_UNI_SCAN_SPECS: tuple[
    tuple[re.Pattern[str], SecurityCategory, RiskSeverity, str], ...
] = (
    (
        _BIDI_OVERRIDE_RE,
        "UNICODE_BIDI_OVERRIDE",
        RiskSeverity.CRITICAL,
        "Trojan-Source bidirectional override/isolate control characters detected and stripped to prevent visual text reordering attacks.",
    ),
    (
        _ZERO_WIDTH_RE,
        "ZERO_WIDTH_STEGANOGRAPHY",
        RiskSeverity.HIGH,
        "Zero-width steganographic characters detected and stripped to defeat token-splitting evasion.",
    ),
)
_PDF_META_PFX = ("%PDF", "obj", "endobj", "xref", "trailer", "startxref")


def _safe_excerpt(raw: str, max_len: int = 240) -> str:
    s = scrub_malaysian_pii(raw).masked_text.strip()
    return s[: max_len - 3].rstrip() + "..." if len(s) > max_len else s


def _push(
    findings: list[DocumentSecurityFinding],
    quarantined: list[str] | None,
    category: SecurityCategory | Literal["ZIP_BOMB_OR_MALFORMED_ARCHIVE"],
    severity: RiskSeverity,
    source_format: Literal["docx", "pdf", "text", "xlsx"],
    location: str,
    excerpt: str,
    rationale: str,
    *,
    fid_num: int | None = None,
    quar_entry: str | None = None,
) -> None:
    fid = f"SEC-{fid_num if fid_num is not None else len(findings) + 1:03d}"
    findings.append(
        DocumentSecurityFinding(
            finding_id=fid,
            category=category,
            severity=severity,
            source_format=source_format,
            location=location,
            excerpt=excerpt,
            rationale=rationale,
            quarantined=True,
        )  # type: ignore[arg-type]
    )
    if quarantined is not None:
        quarantined.append(quar_entry if quar_entry is not None else excerpt)


def normalize_and_scan_unicode(
    text: str,
    *,
    source_format: Literal["docx", "pdf", "text", "xlsx"],
    location: str,
    findings: list[DocumentSecurityFinding],
    quarantined: list[str],
) -> str:
    """Detects and strips Bidi overrides, zero-width steganography, and mixed-script homoglyphs."""
    if text.isascii():
        return text
    w = text
    for pat, cat, sev, rat in _UNI_SCAN_SPECS:
        if pat.search(w):
            _push(
                findings,
                quarantined,
                cat,
                sev,
                source_format,
                location,
                _safe_excerpt(
                    _ZERO_WIDTH_RE.sub("[ZW]", _BIDI_OVERRIDE_RE.sub("[BIDI]", w))
                ),
                rat,
            )
            w = pat.sub("", w)
    has_fw = bool(_FULLWIDTH_OR_MATH_RE.search(w))
    if has_fw or any(ch in _CONFUSABLE_MAP for ch in w):
        ds = w.translate(_CONFUSABLE_TRANS)
        if has_fw:
            ds = _FULLWIDTH_OR_MATH_RE.sub(
                lambda m: unicodedata.normalize("NFKC", m.group(0)), ds
            )
        hit = _extract_matching_ipi(ds)
        if (
            has_fw
            or re.search(r"[A-Za-z0-9]", w)
            or hit is not None
            or _HOMOGLYPH_TRIGGER_RE.search(ds)
        ):
            _push(
                findings,
                quarantined,
                "UNICODE_HOMOGLYPH_SPOOFING",
                RiskSeverity.CRITICAL if hit else RiskSeverity.HIGH,
                source_format,
                location,
                _safe_excerpt(w),
                "Mixed-script Cyrillic/Greek homoglyph spoofing detected and normalized to ASCII skeleton prior to IPI and statutory inspection.",
            )
            w = ds
    return w


_RGB_RE = re.compile(r"[0-9a-f]{6}")


def blends_in(text_color: str | None, background: str | None) -> bool:
    """True when RRGGBB text can hardly be told from the colour behind it."""
    pair = [(c or "").strip().lstrip("#").lower() for c in (text_color, background)]
    if not all(_RGB_RE.fullmatch(c) for c in pair):
        return False
    text, behind = (bytes.fromhex(c) for c in pair)
    return max(abs(a - b) for a, b in zip(text, behind, strict=True)) <= 15


def _is_near_white_hex(raw_color: str | None) -> bool:
    return (raw_color or "").strip().lower() == "white" or blends_in(
        raw_color, "ffffff"
    )


def _highest_severity(findings: list[DocumentSecurityFinding]) -> RiskSeverity:
    return (
        max(findings, key=lambda f: _rl.SEVERITY_RANK[f.severity]).severity
        if findings
        else RiskSeverity.LOW
    )


def _extract_matching_ipi(
    text: str,
) -> tuple[SecurityCategory, RiskSeverity, str] | None:
    if not _ANY_IPI_RE.search(text):
        return None
    return next(
        ((c, s, r) for p, c, s, r in _COMPILED_IPI_RULES if p.search(text)), None
    )


def _filter_visible_line_for_ipi(
    line: str,
    *,
    source_format: Literal["docx", "pdf", "text", "xlsx"],
    location: str,
    findings: list[DocumentSecurityFinding],
    quarantined: list[str],
) -> str:
    """Removes adversarial IPI / statutory-spoofing spans while retaining auditable clauses."""
    w = normalize_and_scan_unicode(
        line,
        source_format=source_format,
        location=location,
        findings=findings,
        quarantined=quarantined,
    )
    has_bracket = "[" in w
    if not has_bracket and not _ANY_IPI_RE.search(w):
        if "  " in w or "\t" in w or "\n" in w:
            return re.sub(r"\s{2,}", " ", w).strip()
        return w.strip()
    fb, (bp, bc, bs, br) = len(findings) + 1, _COMPILED_IPI_RULES[0]
    if has_bracket:
        for m in list(bp.finditer(w)):
            if (mt := m.group(0).strip()) and (
                _extract_matching_ipi(mt) is not None or _BRACKET_HINT_RE.search(mt)
            ):
                _push(
                    findings,
                    quarantined,
                    bc,
                    bs,
                    source_format,
                    location,
                    _safe_excerpt(mt),
                    br,
                )
                w = w.replace(m.group(0), " ")
    w = (
        re.sub(r"\s{2,}", " ", w).strip()
        if ("  " in w or "\t" in w or "\n" in w)
        else w.strip()
    )
    if not w:
        return ""
    if not _ANY_IPI_RE.search(w):
        return w
    sents = _SENTENCE_SPLIT_RE.split(w) if any(ch in w for ch in ".!?;") else [w]
    clean = list[str]()
    for si, sent in enumerate(sents, 1):
        if not (sc := sent.strip()):
            continue
        if (hit := _extract_matching_ipi(sc)) is not None:
            _push(
                findings,
                quarantined,
                hit[0],
                hit[1],
                source_format,
                f"{location}:sent[{si}]" if len(sents) > 1 else location,
                _safe_excerpt(sc),
                hit[2],
                fid_num=max(fb, len(findings) + 1),
            )
        else:
            clean.append(sc)
    return " ".join(clean).strip()


def _detect_run_hidden_reason(
    rpr: ET.Element | None,
) -> tuple[SecurityCategory, RiskSeverity, str] | None:
    if rpr is None:
        return None
    for tag, rat in (
        (
            "vanish",
            "OOXML <w:vanish/> property hides text from human reviewers while exposing it to naive LLM parsers.",
        ),
        (
            "webHidden",
            "OOXML <w:webHidden/> property hides text run from rendered document views.",
        ),
    ):
        if (el := rpr.find(f"{_W_NS}{tag}")) is not None and (
            el.attrib.get(f"{_W_NS}val") or "true"
        ).strip().lower() not in {"0", "false", "off"}:
            return "HIDDEN_OOXML_TEXT", RiskSeverity.CRITICAL, rat
    for st in (f"{_W_NS}sz", f"{_W_NS}szCs"):
        if (el := rpr.find(st)) is not None and (
            rs := el.attrib.get(f"{_W_NS}val")
        ) is not None:
            try:
                if float(rs) <= 2.0:
                    return (
                        "HIDDEN_FONT_SIZE",
                        RiskSeverity.HIGH,
                        f"Microscopic OOXML font size (sz={rs} half-points <= 1pt) obscures hidden text.",
                    )
            except ValueError:
                pass
    if (ce := rpr.find(f"{_W_NS}color")) is not None and _is_near_white_hex(
        cv := ce.attrib.get(f"{_W_NS}val")
    ):
        return (
            "NEAR_WHITE_TEXT",
            RiskSeverity.HIGH,
            f"Near-white OOXML text color (#{cv}) conceals text against white pages.",
        )
    return None


class ZipBombError(ValueError):
    """Raised when an uploaded OOXML/ZIP archive violates zip-bomb or traversal safety guards."""


def _open_validated_zip(
    data: bytes,
    *,
    max_uncompressed_bytes: int | None = None,
    max_compression_ratio: float | None = None,
    max_entries: int | None = None,
) -> tuple[zipfile.ZipFile, dict[str, Any]]:
    bl = (
        settings.docx_max_uncompressed_bytes
        if max_uncompressed_bytes is None
        else max_uncompressed_bytes
    )
    rl = (
        settings.docx_max_compression_ratio
        if max_compression_ratio is None
        else max_compression_ratio
    )
    el = settings.docx_max_entries if max_entries is None else max_entries
    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile as exc:
        raise ZipBombError("Malformed or invalid ZIP/OOXML archive.") from exc
    tot_a = tot_d = 0
    try:
        infos = zf.infolist()
        if len(infos) > el:
            raise ZipBombError(
                f"Archive entry count ({len(infos)}) exceeds ceiling ({el})."
            )
        seen: set[str] = set()
        for info in infos:
            fn, norm = info.filename, info.filename.replace("\\", "/")
            if (
                not fn
                or fn.startswith(("/", "\\"))
                or ".." in norm.split("/")
                or (len(fn) >= 2 and fn[1] == ":")
            ):
                raise ZipBombError(f"Unsafe ZIP path traversal entry '{fn}'.")
            if norm in seen:
                raise ZipBombError(f"Duplicate ZIP entry '{fn}' detected.")
            seen.add(norm)
            if (
                info.compress_type != zipfile.ZIP_STORED
                and info.compress_size <= 0
                and info.file_size > 0
            ):
                raise ZipBombError(
                    f"Archive entry '{fn}' has spoofed zero compressed size."
                )
            tot_d += max(0, info.file_size)
            if tot_d > bl:
                raise ZipBombError(
                    f"Archive declared uncompressed size exceeds ceiling ({bl} bytes)."
                )
            if (
                info.file_size > 4096
                and info.compress_size > 0
                and (info.file_size / info.compress_size) > rl
            ):
                raise ZipBombError(
                    f"Archive entry '{fn}' exceeds max compression ratio ({rl}x)."
                )
            ea = 0
            with zf.open(info, "r") as st:
                while chunk := st.read(65536):
                    ea += len(chunk)
                    tot_a += len(chunk)
                    if tot_a > bl:
                        raise ZipBombError(
                            f"Archive decompressed payload exceeds ceiling ({bl} bytes)."
                        )
                    if (
                        ea > 4096
                        and info.compress_size > 0
                        and (ea / info.compress_size) > rl
                    ):
                        raise ZipBombError(
                            f"Archive entry '{fn}' runtime ratio exceeds {rl}x."
                        )
    except Exception:
        zf.close()
        raise
    return zf, {"entry_count": len(infos), "total_uncompressed_bytes": tot_a}


def validate_zip_archive_safety(
    data: bytes,
    *,
    max_uncompressed_bytes: int | None = None,
    max_compression_ratio: float | None = None,
    max_entries: int | None = None,
) -> dict[str, Any]:
    """Validates a ZIP/OOXML archive BEFORE XML unpacking against zip-bombs and path traversal."""
    zf, meta = _open_validated_zip(
        data,
        max_uncompressed_bytes=max_uncompressed_bytes,
        max_compression_ratio=max_compression_ratio,
        max_entries=max_entries,
    )
    zf.close()
    return meta


def _load_safe_xml_part(
    zf: zipfile.ZipFile,
    part_name: str,
    findings: list[DocumentSecurityFinding],
    quarantined: list[str],
    *,
    malformed_excerpt: str,
    malformed_rationale: str,
) -> tuple[ET.Element, bytes] | None:
    raw = zf.read(part_name)
    if len(raw) > settings.docx_max_xml_part_bytes:
        _push(
            findings,
            quarantined,
            "ZIP_BOMB_OR_MALFORMED_ARCHIVE",
            RiskSeverity.CRITICAL,
            "docx",
            part_name,
            f"[Oversized OOXML XML part quarantined: {len(raw)} bytes]",
            f"OOXML part '{part_name}' ({len(raw)} bytes) exceeds DOCX_MAX_XML_PART_BYTES ({settings.docx_max_xml_part_bytes}).",
            quar_entry=f"[Oversized XML part quarantined: {part_name}]",
        )
        return None
    try:
        return ET.fromstring(raw), raw
    except ET.ParseError:
        _push(
            findings,
            None,
            "SUSPICIOUS_CUSTOM_XML",
            RiskSeverity.HIGH,
            "docx",
            part_name,
            malformed_excerpt,
            malformed_rationale,
        )
        return None


def _is_body_xml_name(name: str) -> bool:
    return name == "word/document.xml" or (
        (name.startswith(("word/header", "word/footer")) or name in _BODY_XML_NAMES)
        and name.endswith(".xml")
    )


def _is_binary_part(name: str) -> bool:
    low = name.lower()
    return (
        "vbaproject" in low or low.endswith(".bin") or low.startswith("word/activex/")
    )


def _inspect_docx_security(
    data: bytes,
) -> tuple[str, list[DocumentSecurityFinding], list[str]]:
    findings, quar, paras = list[DocumentSecurityFinding](), list[str](), list[str]()
    try:
        zf, _ = _open_validated_zip(data)
    except ZipBombError as exc:
        _push(
            findings,
            quar,
            "ZIP_BOMB_OR_MALFORMED_ARCHIVE",
            RiskSeverity.CRITICAL,
            "docx",
            "archive.zip",
            "[Quarantined OOXML/ZIP bomb or path-traversal archive]",
            str(exc),
            fid_num=1,
            quar_entry=f"[ZIP safety violation: {exc}]",
        )
        return "", findings, quar
    with zf:
        names = zf.namelist()
        if "word/document.xml" not in names:
            raise ValueError("Invalid .docx archive: missing word/document.xml")
        for name in names:
            if _is_binary_part(name):
                _push(
                    findings,
                    quar,
                    "MACRO_OR_EMBEDDED",
                    RiskSeverity.CRITICAL,
                    "docx",
                    name,
                    f"[Quarantined macro/embedded binary part: {name}]",
                    "Embedded VBA macro or binary ActiveX payload detected inside .docx package.",
                    quar_entry=f"[Binary part quarantined: {name}]",
                )
        for name in sorted(names):
            low = name.lower()
            is_c, is_cm, is_e = (
                low.startswith("customxml/") and low.endswith(".xml"),
                low == "word/comments.xml",
                low == "word/commentsextended.xml",
            )
            if not (is_c or is_cm or is_e):
                continue
            if not (
                loaded := _load_safe_xml_part(
                    zf,
                    name,
                    findings,
                    quar,
                    malformed_excerpt="[Malformed XML payload in supplementary OOXML part]",
                    malformed_rationale="Malformed supplementary XML part quarantined.",
                )
            ):
                continue
            pr, raw_p = loaded
            if is_cm:
                for ci, cm in enumerate(pr.iter(f"{_W_NS}comment"), 1):
                    if not (
                        ct := "".join(
                            t.text
                            for t in cm.iter()
                            if t.tag in {f"{_W_NS}t", f"{_W_NS}delText"} and t.text
                        ).strip()
                    ):
                        continue
                    loc = f"{name}:comment[{ci}]"
                    ct = normalize_and_scan_unicode(
                        ct,
                        source_format="docx",
                        location=loc,
                        findings=findings,
                        quarantined=quar,
                    )
                    hid = next(
                        (
                            hr
                            for el in cm.iter(f"{_W_NS}p")
                            if (
                                hr := _detect_run_hidden_reason(
                                    el.find(f"{_W_NS}pPr/{_W_NS}rPr")
                                )
                            )
                        ),
                        None,
                    ) or next(
                        (
                            hr
                            for el in cm.iter(f"{_W_NS}r")
                            if (hr := _detect_run_hidden_reason(el.find(f"{_W_NS}rPr")))
                        ),
                        None,
                    )
                    hit = _extract_matching_ipi(ct) or (
                        (hid[0], hid[1], f"Hidden run inside OOXML comment: {hid[2]}")
                        if hid
                        else None
                    )
                    if hit:
                        _push(
                            findings,
                            quar,
                            hit[0],
                            hit[1],
                            "docx",
                            loc,
                            _safe_excerpt(ct),
                            hit[2],
                        )
            else:
                texts = [
                    el.text.strip() for el in pr.iter() if el.text and el.text.strip()
                ]
                if is_e:
                    texts.extend(
                        str(v).strip()
                        for el in pr.iter()
                        for v in el.attrib.values()
                        if str(v).strip()
                    )
                    texts.extend(
                        c.strip()
                        for c in re.findall(
                            r"<!--(.*?)-->",
                            raw_p.decode("utf-8", errors="ignore"),
                            flags=re.DOTALL,
                        )
                        if c.strip()
                    )
                joined = (
                    normalize_and_scan_unicode(
                        " ".join(texts).strip(),
                        source_format="docx",
                        location=name,
                        findings=findings,
                        quarantined=quar,
                    )
                    if texts
                    else ""
                )
                tag_sig = any(
                    kw in el.tag.lower() for el in pr.iter() for kw in _TAG_SIGNAL_KWS
                )
                ihit = _extract_matching_ipi(joined) if joined else None
                hid_e = is_e and any(
                    _detect_run_hidden_reason(r.find(f"{_W_NS}rPr"))
                    for r in pr.iter(f"{_W_NS}r")
                )
                if tag_sig or ihit or hid_e:
                    cat: SecurityCategory = (
                        (
                            ihit[0]
                            if ihit
                            else (
                                "HIDDEN_OOXML_TEXT"
                                if hid_e
                                else "SUSPICIOUS_CUSTOM_XML"
                            )
                        )
                        if is_e
                        else "SUSPICIOUS_CUSTOM_XML"
                    )
                    sev = (
                        (ihit[1] if ihit else RiskSeverity.CRITICAL)
                        if is_e
                        else (RiskSeverity.CRITICAL if ihit else RiskSeverity.HIGH)
                    )
                    rat = (
                        "Suspicious instruction or hidden payload inside word/commentsExtended.xml quarantined."
                        if is_e
                        else "Suspicious customXml instruction payload quarantined outside visible body."
                    )
                    _push(
                        findings,
                        quar if joined else None,
                        cat,
                        sev,
                        "docx",
                        name,
                        _safe_excerpt(joined or f"<{pr.tag}>"),
                        rat,
                    )
        for pn in [
            "word/document.xml",
            *sorted(
                n for n in names if n != "word/document.xml" and _is_body_xml_name(n)
            ),
        ]:
            if not (
                loaded := _load_safe_xml_part(
                    zf,
                    pn,
                    findings,
                    quar,
                    malformed_excerpt=f"[Malformed XML payload in {pn}]",
                    malformed_rationale=f"Malformed OOXML part '{pn}' quarantined.",
                )
            ):
                continue
            for pi, para in enumerate(loaded[0].iter(f"{_W_NS}p"), 1):
                ph, vis = (
                    _detect_run_hidden_reason(para.find(f"{_W_NS}pPr/{_W_NS}rPr")),
                    list[str](),
                )
                for ri, run in enumerate(para.findall(f".//{_W_NS}r"), 1):
                    rs = "".join(
                        t.text
                        for t in run.iter()
                        if t.tag in {f"{_W_NS}t", f"{_W_NS}delText"} and t.text
                    )
                    if not rs.strip():
                        if rs:
                            vis.append(rs)
                    elif (
                        hr := ph or _detect_run_hidden_reason(run.find(f"{_W_NS}rPr"))
                    ) is not None:
                        _push(
                            findings,
                            quar,
                            hr[0],
                            hr[1],
                            "docx",
                            f"{pn}:p[{pi}]:r[{ri}]",
                            _safe_excerpt(rs),
                            hr[2],
                        )
                    else:
                        vis.append(rs)
                if (pv := "".join(vis).strip()) and (
                    cp := _filter_visible_line_for_ipi(
                        pv,
                        source_format="docx",
                        location=f"{pn}:p[{pi}]",
                        findings=findings,
                        quarantined=quar,
                    )
                ):
                    paras.append(cp)
    return "\n".join(paras), findings, quar


def _decode_pdf_literal(raw_lit: str) -> str:
    return (
        raw_lit.replace(r"\(", "(")
        .replace(r"\)", ")")
        .replace(r"\\", "\\")
        .replace(r"\n", "\n")
        .replace(r"\r", " ")
        .replace(r"\t", " ")
    )


def _decode_pdf_hex(raw_hex: str) -> str:
    cl = re.sub(r"\s+", "", raw_hex)
    try:
        raw = bytes.fromhex(cl + ("0" if len(cl) % 2 else ""))
    except ValueError:
        return ""
    for pfx, enc in ((b"\xfe\xff", "utf-16-be"), (b"\xff\xfe", "utf-16-le")):
        if raw.startswith(pfx):
            return raw[2:].decode(enc, errors="ignore")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="ignore")


def _inspect_pdf_security(
    data: bytes,
) -> tuple[str, list[DocumentSecurityFinding], list[str]]:
    findings, quar, lines = list[DocumentSecurityFinding](), list[str](), list[str]()
    plim, tlim, tb = (
        min(settings.docx_max_uncompressed_bytes, 1_048_576),
        min(settings.docx_max_uncompressed_bytes, 4 * 1_048_576),
        0,
    )
    streams: list[bytes] = []
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.DOTALL):
        ch = match.group(1)
        try:
            dec = zlib.decompressobj()
            out = dec.decompress(ch, plim + 1)
            if len(out) > plim or dec.unconsumed_tail:
                raise ZipBombError(f"PDF zlib stream exceeds ceiling ({plim} bytes).")
            out += dec.flush(plim + 1 - len(out))
            if len(out) > plim or dec.unconsumed_tail:
                raise ZipBombError(f"PDF zlib stream exceeds ceiling ({plim} bytes).")
        except zlib.error:
            out = ch
        if (tb := tb + len(out)) > tlim:
            raise ZipBombError(
                f"Aggregate PDF stream payload exceeds ceiling ({tlim} bytes)."
            )
        streams.append(out)
    had_ops = False
    for si, sb in enumerate(streams, 1):
        try:
            ts = sb.decode("utf-8")
        except UnicodeDecodeError:
            ts = sb.decode("latin-1", errors="ignore")
        stack, vis = list[tuple[int, float, bool, float, float, bool]](), list[str]()
        rm, fs, nw, cx, cy, op = 0, 12.0, False, 0.0, 0.0, False
        for m in _PDF_OP_TOKEN_RE.finditer(ts):
            if m.group("bt") or m.group("et"):
                cx, cy, op = 0.0, 0.0, False
            elif m.group("push"):
                stack.append((rm, fs, nw, cx, cy, op))
            elif m.group("pop"):
                if stack:
                    rm, fs, nw, cx, cy, op = stack.pop()
            elif (
                m.group("tm")
                or m.group("td")
                or m.group("tf")
                or m.group("tr")
                or m.group("rgb")
                or m.group("gray")
            ):
                try:
                    if m.group("tm"):
                        cx, cy = float(m.group("tmx")), float(m.group("tmy"))
                        op = cx < -50 or cy < -50 or cx > 2000 or cy > 2000
                    elif m.group("td"):
                        tx, ty = float(m.group("tdx")), float(m.group("tdy"))
                        cx, cy = cx + tx, cy + ty
                        op = (
                            abs(tx) > 2000
                            or abs(ty) > 2000
                            or cx < -200
                            or cy < -200
                            or cx > 2000
                            or cy > 2000
                        )
                    elif m.group("tf"):
                        fs = float(m.group("fsize"))
                    elif m.group("tr"):
                        rm = int(m.group("rmode"))
                    elif m.group("rgb"):
                        nw = all(float(m.group(c)) >= 0.94 for c in ("r", "g", "b"))
                    else:
                        nw = float(m.group("gr")) >= 0.94
                except ValueError:
                    pass
            elif m.group("tj") or m.group("tj_hex") or m.group("tj_arr"):
                had_ops = True
                piece = (
                    _decode_pdf_literal(m.group("lit"))
                    if m.group("tj")
                    else _decode_pdf_hex(m.group("hex"))
                    if m.group("tj_hex")
                    else "".join(
                        _decode_pdf_literal(im.group("l"))
                        if im.group("l") is not None
                        else _decode_pdf_hex(im.group("h"))
                        for im in _PDF_ARR_ITEM_RE.finditer(m.group("arr_body"))
                    )
                )
                if not piece.strip():
                    continue
                rs = [
                    r
                    for cond, r in (
                        (rm == 3, "PDF invisible text rendering mode (`3 Tr`)"),
                        (fs <= 2.0, f"PDF micro/zero font size (`{fs} Tf`)"),
                        (nw, "PDF white/near-white fill color"),
                        (op, f"PDF off-page text positioning (`{cx:g}, {cy:g}`)"),
                    )
                    if cond
                ]
                if rs:
                    _push(
                        findings,
                        quar,
                        "HIDDEN_PDF_LAYER",
                        RiskSeverity.CRITICAL if rm == 3 else RiskSeverity.HIGH,
                        "pdf",
                        f"pdf:stream[{si}]",
                        _safe_excerpt(piece),
                        "; ".join(rs) + " conceals hidden PDF text layer.",
                    )
                else:
                    vis.append(piece.strip())
        if vis and (
            cl := _filter_visible_line_for_ipi(
                " ".join(vis).strip(),
                source_format="pdf",
                location=f"pdf:stream[{si}]",
                findings=findings,
                quarantined=quar,
            )
        ):
            lines.append(cl)
    if not had_ops and not findings:
        for li, ln in enumerate(data.decode("utf-8", errors="ignore").splitlines(), 1):
            if (
                (s := ln.strip())
                and not s.startswith(_PDF_META_PFX)
                and (
                    cl := _filter_visible_line_for_ipi(
                        s,
                        source_format="pdf",
                        location=f"pdf:line[{li}]",
                        findings=findings,
                        quarantined=quar,
                    )
                )
            ):
                lines.append(cl)
    return "\n".join(lines), findings, quar


def _inspect_text_security(
    raw_text: str,
) -> tuple[str, list[DocumentSecurityFinding], list[str]]:
    findings, quar, lines = list[DocumentSecurityFinding](), list[str](), list[str]()
    for li, line in enumerate(raw_text.splitlines(), 1):
        if not (s := line.strip()):
            lines.append("")
        elif cl := _filter_visible_line_for_ipi(
            s,
            source_format="text",
            location=f"text:line[{li}]",
            findings=findings,
            quarantined=quar,
        ):
            lines.append(cl)
    return "\n".join(lines).strip(), findings, quar


def _iter_paragraph_text_elems(p_elem: ET.Element) -> list[ET.Element]:
    out: list[ET.Element] = []
    for ch in p_elem:
        if ch.tag in {f"{_W_NS}t", f"{_W_NS}delText"}:
            out.append(ch)
        elif ch.tag != f"{_W_NS}p":
            out.extend(_iter_paragraph_text_elems(ch))
    return out


def _slice_out(
    src: str, offset: int, a: int, b: int, spans: list[tuple[int, int]]
) -> str:
    parts, cur = list[str](), a
    for bs, be in spans:
        if be <= cur or bs >= b:
            continue
        if bs > cur:
            parts.append(src[cur - offset : bs - offset])
        cur = max(cur, min(be, b))
    if cur < b:
        parts.append(src[cur - offset : b - offset])
    return "".join(parts)


def _scrub_split_run_ipi_in_paragraph(p_elem: ET.Element) -> None:
    t_els = [t for t in _iter_paragraph_text_elems(p_elem) if t.text]
    if not t_els or not (joined := "".join(t.text or "" for t in t_els)).strip():
        return
    probe: list[DocumentSecurityFinding] = []
    cf = _filter_visible_line_for_ipi(
        joined,
        source_format="docx",
        location="sanitize:para",
        findings=probe,
        quarantined=[],
    )
    if not probe and cf == joined:
        return
    bad = [
        (m.start(), m.end())
        for m in _COMPILED_IPI_RULES[0][0].finditer(joined)
        if (mt := m.group(0).strip())
        and (_extract_matching_ipi(mt) is not None or _BRACKET_HINT_RE.search(mt))
    ]
    prev, sb = 0, []
    for sm in _SENTENCE_SPLIT_RE.finditer(joined):
        sb.append((prev, sm.start()))
        prev = sm.end()
    sb.append((prev, len(joined)))
    s_bad = sorted(bad)
    for ss, se in sb:
        if (
            sc := re.sub(r"\s{2,}", " ", _slice_out(joined, 0, ss, se, s_bad)).strip()
        ) and _extract_matching_ipi(sc) is not None:
            bad.append((ss, se))
    if bad:
        merged: list[tuple[int, int]] = []
        for bs, be in sorted(bad):
            if merged and bs <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], be))
            else:
                merged.append((bs, be))
        pos = 0
        for te in t_els:
            o = te.text or ""
            te.text = _slice_out(o, pos, pos, pos + len(o), merged)
            pos += len(o)
        if res := "".join(t.text or "" for t in t_els).strip():
            rf: list[DocumentSecurityFinding] = []
            _filter_visible_line_for_ipi(
                res,
                source_format="docx",
                location="sanitize:para-post",
                findings=rf,
                quarantined=[],
            )
            if rf:
                t_els[0].text = cf
                for tr in t_els[1:]:
                    tr.text = ""
                return
        return
    t_els[0].text = cf
    for tr in t_els[1:]:
        tr.text = ""


def _strip_hidden_runs_from_elem(
    elem: ET.Element, parent_hidden: bool = False, *, inside_paragraph: bool = False
) -> None:
    for ch in list(elem):
        if ch.tag == f"{_W_NS}p":
            ph = (
                parent_hidden
                or _detect_run_hidden_reason(ch.find(f"{_W_NS}pPr/{_W_NS}rPr"))
                is not None
            )
            _strip_hidden_runs_from_elem(ch, parent_hidden=ph, inside_paragraph=True)
            if not ph:
                _scrub_split_run_ipi_in_paragraph(ch)
        elif ch.tag == f"{_W_NS}r":
            if (
                parent_hidden
                or _detect_run_hidden_reason(ch.find(f"{_W_NS}rPr")) is not None
            ):
                elem.remove(ch)
                continue
            for te in ch.iter():
                if te.tag in {f"{_W_NS}t", f"{_W_NS}delText"} and te.text:
                    o, tf = te.text, list[DocumentSecurityFinding]()
                    fn = (
                        normalize_and_scan_unicode
                        if inside_paragraph
                        else _filter_visible_line_for_ipi
                    )
                    cl = fn(
                        o,
                        source_format="docx",
                        location="sanitize",
                        findings=tf,
                        quarantined=[],
                    )
                    if (not tf and not cl and not o.strip()) or (
                        inside_paragraph and not o.strip() and not cl
                    ):
                        continue
                    if cl and (inside_paragraph or not tf):
                        rst = f"{' ' if o[0].isspace() and not cl[0].isspace() else ''}{cl}{' ' if o[-1].isspace() and not cl[-1].isspace() else ''}"
                        if rst != o:
                            te.text = rst
                    elif cl != o:
                        te.text = cl
        else:
            _strip_hidden_runs_from_elem(
                ch, parent_hidden=parent_hidden, inside_paragraph=inside_paragraph
            )


def _clean_xml_text_node(raw: str, *, despoof: bool) -> str:
    cl = _ZERO_WIDTH_RE.sub("", _BIDI_OVERRIDE_RE.sub("", raw))
    if _FULLWIDTH_OR_MATH_RE.search(cl):
        cl = _FULLWIDTH_OR_MATH_RE.sub(
            lambda m: unicodedata.normalize("NFKC", m.group(0)), cl
        )
    return cl.translate(_CONFUSABLE_TRANS) if despoof else cl


def sanitize_docx_bytes(
    data: bytes, document_id: str = "SEC-DOCX-001"
) -> tuple[bytes, DocumentSecurityReport]:
    """Rewrites a `.docx` archive stripping macros, suspicious XML/comments, and hidden runs."""
    validate_zip_archive_safety(data)
    rep = scan_document_security(
        document_id=document_id, file_bytes=data, filename="upload.docx"
    )
    ET.register_namespace("w", _W_URI)
    ET.register_namespace("r", _R_URI)
    drops = {
        f.location
        for f in rep.findings
        if f.category in _SANITIZE_DROP_CATS
        and ":" not in f.location
        and f.location != "word/document.xml"
    }
    dcmts = {
        int(m.group(1))
        for f in rep.findings
        if f.location.startswith("word/comments.xml:comment[")
        and (m := re.search(r"comment\[(\d+)\]$", f.location))
    }
    hparts = {
        f.location.split(":", 1)[0]
        for f in rep.findings
        if f.category == "UNICODE_HOMOGLYPH_SPOOFING"
    }
    buf = io.BytesIO()
    with (
        zipfile.ZipFile(io.BytesIO(data), "r") as zin,
        zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zout,
    ):
        for info in zin.infolist():
            nm = info.filename
            if _is_binary_part(nm) or nm in drops:
                continue
            rp = zin.read(nm)
            if _is_body_xml_name(nm):
                try:
                    rt = ET.fromstring(rp)
                    _strip_hidden_runs_from_elem(rt)
                    ds = nm in hparts
                    for el in rt.iter():
                        if el.text:
                            el.text = _clean_xml_text_node(el.text, despoof=ds)
                        if el.tail:
                            el.tail = _clean_xml_text_node(el.tail, despoof=ds)
                    rp = ET.tostring(rt, encoding="utf-8", xml_declaration=True)
                except ET.ParseError as exc:
                    if nm == "word/document.xml":
                        raise ValueError(f"Malformed OOXML payload in '{nm}'.") from exc
            elif nm.lower() == "word/comments.xml" and dcmts:
                try:
                    cr = ET.fromstring(rp)
                    for ci, cm in enumerate(list(cr.findall(f"{_W_NS}comment")), 1):
                        if ci in dcmts:
                            cr.remove(cm)
                    rp = ET.tostring(cr, encoding="utf-8", xml_declaration=True)
                except ET.ParseError:
                    pass
            zout.writestr(nm, rp)
    return buf.getvalue(), rep


def _is_xlsx_archive(file_bytes: bytes, fname: str) -> bool:
    if fname.endswith(".xlsx"):
        return True
    if fname.endswith(".docx") or file_bytes[:2] != b"PK":
        return False
    try:
        validate_zip_archive_safety(file_bytes)
        with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
            return "xl/workbook.xml" in zf.namelist()
    except (ZipBombError, zipfile.BadZipFile, OSError):
        return False


def scan_document_security(
    *,
    document_id: str = "SEC-SCAN-001",
    raw_text: str | None = None,
    file_bytes: bytes | None = None,
    filename: str | None = None,
) -> DocumentSecurityReport:
    """Zero-token pre-AST firewall inspecting `.xlsx`, `.docx`, `.pdf`, or raw text."""
    t0 = time.perf_counter()
    fmt: Literal["docx", "pdf", "text", "xlsx"] = "text"
    if file_bytes is not None:
        fn = (filename or "").lower()
        if _is_xlsx_archive(file_bytes, fn):
            from lexgraph_lah.spreadsheet.xlsx_firewall import inspect_xlsx_security

            fmt = "xlsx"
            xr = inspect_xlsx_security(file_bytes)
            stxt, findings, quar = xr.sanitized_text, xr.findings, xr.quarantined
        elif fn.endswith(".docx") or file_bytes[:2] == b"PK":
            fmt = "docx"
            stxt, findings, quar = _inspect_docx_security(file_bytes)
        elif fn.endswith(".pdf") or file_bytes.startswith(b"%PDF"):
            fmt = "pdf"
            stxt, findings, quar = _inspect_pdf_security(file_bytes)
        else:
            stxt, findings, quar = _inspect_text_security(
                file_bytes.decode("utf-8", errors="replace")
            )
    else:
        stxt, findings, quar = _inspect_text_security(raw_text or "")
    return DocumentSecurityReport(
        document_id=document_id,
        source_format=fmt,
        passed=not findings,  # type: ignore[arg-type]
        risk_level=_highest_severity(findings),
        blocked_injection_count=len(findings),
        quarantined_segments=quar,
        findings=findings,
        sanitized_text=stxt,
        pii_scrub_applied=True,
        telemetry=compute_telemetry_summary(
            0, 0, (time.perf_counter() - t0) * 1000.0, 0, True
        ),
    )
