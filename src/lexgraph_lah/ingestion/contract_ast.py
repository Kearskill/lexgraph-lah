import hashlib
import importlib
import io
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
import zlib
from dataclasses import dataclass
from typing import Any, Literal, Protocol
from xml.etree import ElementTree as ET

from pydantic import BaseModel, Field

from lexgraph_lah.config import settings
from lexgraph_lah.ingestion.text_canonicalizer import (
    SLA_WORD_NUM_REGEX_ALT,
    canonicalize_legal_text,
    is_consolidated_einvoice_prohibited,
    parse_word_or_numeric_token,
)
from lexgraph_lah.middleware.pii_scrubber import ReversiblePIIVault
from lexgraph_lah.schemas.domain import (
    ContractASTGraph,
    ContractClauseNode,
    ContractDependencyEdge,
    ContractEdgeType,
    NarrowDefinitionTrap,
    RiskSeverity,
    ShadowOverrideTrap,
    SourceSpan,
)

_W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"

_CLAUSE_BOUNDARY_RE = re.compile(
    r"(?:^|(?<=\s)|(?<=\.\s))"
    r"(?P<header>"
    r"(?:SEC-\d+(?:\.\d+)*)"
    r"|(?:(?:Clause|Section|Seksyen|Klausa)\s+\d+(?:\.\d+)*(?:\([a-zA-Z0-9]+\))?(?:\s+[^:\n]{0,60})?:)"
    r"|(?:^(?:Schedule|Jadual|Appendix|Lampiran)\s+[A-Za-z0-9]+(?:\s+[^:\n|]{0,50})?(?::|\s*\||\s+[-—]))"
    r"|(?:^\d+(?:\.\d+)+\s+[A-Z][A-Za-z0-9\s\-/&]+:)"
    r")",
    re.MULTILINE,
)

_INLINE_REF_PREFIX_RE = re.compile(
    r"(?:\b(?:notwithstanding|subject\s+to|under|in|to|of|see|pursuant\s+to|dalam|kepada|bawah)\s+)$",
    re.IGNORECASE,
)

_CLAUSE_REF_RE = re.compile(
    r"\b(?:SEC-|Clause\s+|Section\s+|Klausa\s+|Seksyen\s+)(\d+(?:\.\d+)*)\b",
    re.IGNORECASE,
)

_DEFINITION_RE = re.compile(
    r'["\u201c](?P<term>[A-Za-z][A-Za-z0-9\s\-]{2,45})["\u201d]\s+'
    r"(?:means|shall\s+mean|refers\s+to|bermaksud|adalah\s+ditakrifkan\s+sebagai)",
    re.IGNORECASE,
)

_OVERRIDE_TRIGGER_RE = re.compile(
    r"(?P<phrase>"
    r"notwithstanding\s+anything\s+to\s+the\s+contrary(?:\s+in\s+(?:clause|section|this\s+agreement)[^.,;]*)?"
    r"|notwithstanding\s+(?:clause|section|sec-|klausa|seksyen)\s+[\d.]+"
    r"|walau\s+apa\s+pun\s+yang\s+terkandung\s+dalam\s+(?:klausa|seksyen|perjanjian)\s*[\d.]*"
    r"|walau\s+apa\s+pun\s+peruntukan\s+lain"
    r")",
    re.IGNORECASE,
)

_SUBJECT_TO_RE = re.compile(
    r"(?P<phrase>(?:subject\s+to|tertakluk\s+kepada)\s+"
    r"(?:Clause|Section|SEC-|Klausa|Seksyen)\s*(?P<num>\d+(?:\.\d+)*))",
    re.IGNORECASE,
)

_SCHEDULE_HEADING_RE = re.compile(
    r"\b(?P<kind>Schedule|Appendix|Annexure|Jadual|Lampiran)\s*(?P<code>[A-Z0-9]+(?:\.\d+)?)?\b",
    re.IGNORECASE,
)

_SURVIVES_TERMINATION_RE = re.compile(
    r"(?P<phrase>"
    r"survive(?:s)?\s+(?:any\s+|the\s+)?(?:termination|expiration|expiry)"
    r"|continue\s+in\s+full\s+force\s+(?:after|following)\s+termination"
    r"|kekal\s+berkuat\s+kuasa\s+(?:selepas|walaupun)\s+(?:penamatan|tamat)"
    r"|terus\s+berkuat\s+kuasa\s+(?:selepas|walaupun)\s+penamatan"
    r")",
    re.IGNORECASE,
)


@dataclass(slots=True)
class DocxTableBlock:
    """Structured OOXML `<w:tbl>` block extracted from a Word `.docx` document."""

    page_number: int
    heading: str
    schedule_code: str
    rows: list[list[str]]
    serialized_text: str


class OCRPageResult(BaseModel):
    """Per-page OCR output emitted by an `OCRAdapter`."""

    page_number: int = Field(..., ge=1)
    text: str = ""
    provider: str = "none"
    confidence: float = 0.0
    requires_ocr: bool = True


class OCRAdapter(Protocol):
    """Pluggable OCR interface for scanned / low-text PDF pages."""

    provider_name: str

    def extract_pages(
        self, pdf_bytes: bytes, page_numbers: list[int]
    ) -> list[OCRPageResult]: ...


class NullOCRAdapter:
    """Default safe OCR adapter (`OCR_PROVIDER=none`) returning empty text for abstention."""

    provider_name: str = "none"

    def extract_pages(
        self, pdf_bytes: bytes, page_numbers: list[int]
    ) -> list[OCRPageResult]:
        return [
            OCRPageResult(
                page_number=p,
                text="",
                provider="none",
                confidence=0.0,
                requires_ocr=True,
            )
            for p in page_numbers
        ]


class TesseractOCRAdapter:
    """Optional Tesseract OCR adapter (`OCR_PROVIDER=tesseract`)."""

    provider_name: str = "tesseract"

    def extract_pages(
        self, pdf_bytes: bytes, page_numbers: list[int]
    ) -> list[OCRPageResult]:
        results: list[OCRPageResult] = []
        tess_bin = shutil.which("tesseract")
        if tess_bin is None:
            return [
                OCRPageResult(
                    page_number=p,
                    text="",
                    provider="tesseract",
                    confidence=0.0,
                    requires_ocr=True,
                )
                for p in page_numbers
            ]
        try:
            pytesseract = importlib.import_module("pytesseract")
            fitz = importlib.import_module("fitz")
            pil_image = importlib.import_module("PIL.Image")
            doc = fitz.open(stream=pdf_bytes, filetype="pdf")
            for pno in page_numbers:
                idx = max(0, min(len(doc) - 1, pno - 1))
                pix = doc[idx].get_pixmap(dpi=200)
                img = pil_image.open(io.BytesIO(pix.tobytes("png")))
                txt = str(pytesseract.image_to_string(img, lang="eng+msa")).strip()
                results.append(
                    OCRPageResult(
                        page_number=pno,
                        text=txt,
                        provider="tesseract",
                        confidence=0.85 if txt else 0.0,
                        requires_ocr=True,
                    )
                )
            return results
        except (
            ImportError,
            RuntimeError,
            ValueError,
            OSError,
            subprocess.SubprocessError,
        ):
            with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
                tmp.write(pdf_bytes)
                tmp_path = tmp.name
            try:
                proc = subprocess.run(
                    [tess_bin, tmp_path, "stdout"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                txt = proc.stdout.strip() if proc.returncode == 0 else ""
            except (OSError, subprocess.SubprocessError):
                txt = ""
            finally:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)
            return [
                OCRPageResult(
                    page_number=p,
                    text=txt if i == 0 else "",
                    provider="tesseract",
                    confidence=0.75 if (i == 0 and txt) else 0.0,
                    requires_ocr=True,
                )
                for i, p in enumerate(page_numbers)
            ]


class GeminiVisionOCRAdapter:
    """Optional Gemini Vision OCR adapter (`OCR_PROVIDER=gemini_vision`)."""

    provider_name: str = "gemini_vision"

    def extract_pages(
        self, pdf_bytes: bytes, page_numbers: list[int]
    ) -> list[OCRPageResult]:
        api_key = settings.gemini_api_key.strip()
        if api_key in {"mock-key-for-ci", "mock-ci-key-zero-cost", "your_key_here", ""}:
            return [
                OCRPageResult(
                    page_number=p,
                    text="",
                    provider="gemini_vision",
                    confidence=0.0,
                    requires_ocr=True,
                )
                for p in page_numbers
            ]
        try:
            genai_mod = importlib.import_module("google.genai")
            types_mod = importlib.import_module("google.genai.types")
            client = genai_mod.Client(api_key=api_key)
            part = types_mod.Part.from_bytes(
                data=pdf_bytes, mime_type="application/pdf"
            )
            prompt = (
                "Transcribe all visible contractual text from pages "
                f"{page_numbers} verbatim without summarizing."
            )
            resp = client.models.generate_content(
                model=settings.model_name,
                contents=[part, prompt],
            )
            txt = str(getattr(resp, "text", "") or "").strip()
            return [
                OCRPageResult(
                    page_number=p,
                    text=txt if i == 0 else "",
                    provider="gemini_vision",
                    confidence=0.90 if (i == 0 and txt) else 0.0,
                    requires_ocr=True,
                )
                for i, p in enumerate(page_numbers)
            ]
        except (ImportError, RuntimeError, ValueError, OSError):
            return [
                OCRPageResult(
                    page_number=p,
                    text="",
                    provider="gemini_vision",
                    confidence=0.0,
                    requires_ocr=True,
                )
                for p in page_numbers
            ]


def get_ocr_adapter(provider_name: str | None = None) -> OCRAdapter:
    """Factory returning the configured OCR adapter (`none` | `tesseract` | `gemini_vision`)."""
    name = (provider_name or settings.ocr_provider or "none").strip().lower()
    if name == "tesseract":
        return TesseractOCRAdapter()
    if name == "gemini_vision":
        return GeminiVisionOCRAdapter()
    return NullOCRAdapter()


_SLA_NUM_TOKEN_PATTERN = (
    rf"\b(?P<num>\d+(?:\.\d+)?|{SLA_WORD_NUM_REGEX_ALT})"
    r"(?:\s*\(\s*\d+(?:\.\d+)?\s*\))?"
)
_HOURS_RE = re.compile(
    rf"{_SLA_NUM_TOKEN_PATTERN}(?:\s*-\s*|\s+)(?:hour|hours|hr|hrs|jam)\b",
    re.IGNORECASE,
)
_DAYS_RE = re.compile(
    rf"{_SLA_NUM_TOKEN_PATTERN}(?:\s*-\s*|\s+)"
    r"(?:business\s+days?|calendar\s+days?|working\s+days?|days?|hari\s+bekerja|hari)\b",
    re.IGNORECASE,
)

_DEFER_FLOOR_RE = re.compile(
    r"(?:"
    r"\b(?:shall\s+not\s+be\s+(?:required|obliged|obligated)|"
    r"not\s+(?:be\s+)?(?:required|obliged|obligated)\s+to\s+(?:notify|report|disclose|escalate|provide|inform)|"
    r"need\s+not\s+(?:notify|report|disclose|provide|inform)|"
    r"no\s+(?:duty|obligation|requirement)\s+to\s+(?:notify|report|disclose|inform)|"
    r"under\s+no\s+obligation\s+to\s+(?:notify|report|disclose)|"
    r"exempt(?:ed)?\s+from\s+(?:notifying|reporting)|"
    r"shall\s+not\s+(?:notify|report))\b[^;\n]{0,95}"
    r"(?:\b(?:earlier\s+than|before|prior\s+to|sooner\s+than|less\s+than|within|until)\b)?"
    r"|\b(?:tidak\s+(?:perlu|wajib|diwajibkan|dikehendaki)|"
    r"tiada\s+kewajipan(?:\s+untuk)?|dikecualikan\s+daripada)\b[^;\n]{0,95}"
    r"(?:\b(?:sebelum|kurang\s+daripada|lebih\s+awal\s+daripada|dalam\s+tempoh)\b)?"
    r"|\b(?:not\s+earlier\s+than|no\s+earlier\s+than|no\s+sooner\s+than|not\s+sooner\s+than|"
    r"not\s+less\s+than|only\s+after|earliest\s+(?:after|at)|"
    r"minimum\s+(?:waiting\s+)?(?:period|delay)\s+of|"
    r"tidak\s+lebih\s+awal\s+daripada|hanya\s+selepas|sekurang-kurangnya\s+selepas)"
    r")$",
    re.IGNORECASE,
)

_ASPIRATIONAL_SLA_RE = re.compile(
    r"\b(?:endeavou?r(?:s|ing)?(?:\s+to)?|strive(?:s|ing)?\s+to|aim(?:s|ing)?\s+(?:to|for)|"
    r"as\s+a\s+(?:non-binding\s+)?(?:target|goal)|(?:target|goal|preference)\s+(?:of|is)|"
    r"prefer(?:s|ably)?|ideally|commercially\s+reasonable\s+efforts?|"
    r"best\s+(?:reasonable\s+)?efforts?|non-binding|where\s+practicable|"
    r"sasaran|berusaha\s+untuk|sebaik-baiknya)\b",
    re.IGNORECASE,
)


def _match_num_val(m: re.Match[str]) -> float | None:
    return parse_word_or_numeric_token(m.group("num"))


def _local_sla_window(low: str, start: int, end: int) -> tuple[str, str]:
    pre_raw = low[max(0, start - 160) : start]
    cut = max(pre_raw.rfind(";"), pre_raw.rfind("\n"))
    pos = pre_raw.rfind(". ")
    while pos != -1 and pos > cut:
        prefix = pre_raw[:pos].rstrip()
        if re.search(r"(?:^|[^a-z])(?:s|sec|cl|art|no|reg|para|p\.u)$", prefix):
            pos = pre_raw.rfind(". ", 0, pos)
            continue
        cut = pos + 1
        break
    pre = pre_raw[cut + 1 :].strip() if cut >= 0 else pre_raw.strip()

    post_raw = low[end : min(len(low), end + 55)]
    post_cut = len(post_raw)
    for sep in (";", "\n", ". "):
        idx = post_raw.find(sep)
        if idx != -1 and idx < post_cut:
            if sep == ". " and re.search(
                r"(?:^|[^a-z])(?:s|sec|cl|art|no|reg|para|p\.u)$",
                post_raw[:idx].rstrip(),
            ):
                continue
            post_cut = idx
    return pre, post_raw[:post_cut].strip()


def _is_statutory_window_ref(pre: str, post: str, val_hours: float) -> bool:
    if val_hours > 72.0:
        return False
    if re.search(
        r"(?:rmit|nacsa|pdpa|act\s*\d+|section\s*\d+|sec\.?\s*\d+|s\.\s*\d+(?:\.\d+)*|p\.u\.\s*\([ab]\)\s*[\d/]+)\s*\($",
        pre[-55:],
    ):
        return True
    if re.search(r"(?:statutory|regulatory)\s+window\b", post[:35]):
        return True
    return bool(
        re.search(r"\b(?:commissioner|pesuruhjaya)\b[^.;\n]{0,25}$", pre[-55:])
        and (
            re.search(
                r"\b(?:under\s+(?:act|pdpa|section|sec|s\.|akta)|statutory)\b",
                post[:40],
            )
            or re.search(
                r"\b(?:so\s+(?:data\s+user|controller|client)|to\s+enable|to\s+allow|and\s+preserve)\b",
                pre,
            )
        )
    )


def _classify_sla_match(
    low: str, m: re.Match[str], val_hours: float
) -> tuple[bool, bool, bool]:
    pre, post = _local_sla_window(low, m.start(), m.end())
    is_floor = bool(_DEFER_FLOOR_RE.search(pre.rstrip()))
    if is_floor:
        return True, False, False
    is_stat = _is_statutory_window_ref(pre, post, val_hours)
    is_asp = bool(_ASPIRATIONAL_SLA_RE.search(f"{pre} {post[:28]}"))
    return False, is_asp, is_stat


def extract_numeric_sla_from_text(text: str) -> tuple[float | None, float | None]:
    """
    Extracts `(incident_notice_hours, full_report_days)` from contract or redline text.
    Supports English/BM digits, hyphenated numerals, word-numbers, double-negative
    deferral floors, and suppresses aspirational targets or statutory window citations.
    """
    low = canonicalize_legal_text(text).lower()
    floor_h: list[float] = []
    op_h: list[float] = []
    asp_h: list[float] = []
    stat_h: list[float] = []

    for m in _HOURS_RE.finditer(low):
        val = _match_num_val(m)
        if val is None:
            continue
        is_fl, is_asp, is_st = _classify_sla_match(low, m, val)
        if not is_fl:
            pre, post = _local_sla_window(low, m.start(), m.end())
            if re.search(
                r"\b(?:uin|myinvois|e-?invoi(?:ce|s)|invois|cancel(?:lation)?|pembatalan|"
                r"retention|backup|uptime|maintenance|cooling-?off)\b",
                f"{pre} {post}",
            ):
                continue
        if is_fl:
            floor_h.append(val)
        elif is_st:
            stat_h.append(val)
        elif is_asp:
            asp_h.append(val)
        else:
            op_h.append(val)

    notice_hours: float | None = None
    if floor_h:
        notice_hours = max(floor_h)
    elif op_h:
        notice_hours = max(op_h)
    elif asp_h:
        notice_hours = max(asp_h)
    elif stat_h:
        notice_hours = min(stat_h)

    floor_rep_d: list[float] = []
    op_rep_d: list[float] = []
    asp_rep_d: list[float] = []
    fallback_notice_days_h: list[float] = []
    operative_notice_days_h: list[float] = []

    days_matches_list: list[tuple[re.Match[str], float]] = []
    for dm in _DAYS_RE.finditer(low):
        val_d = _match_num_val(dm)
        if val_d is not None:
            days_matches_list.append((dm, val_d))

    for dm, val_d in days_matches_list:
        pre, post = _local_sla_window(low, dm.start(), dm.end())
        local_win = f"{pre} {post}"
        is_fl, is_asp, _ = _classify_sla_match(low, dm, val_d * 24.0)
        if any(
            kw in local_win
            for kw in (
                "full report",
                "comprehensive report",
                "post-incident",
                "forensic",
                "root-cause",
                "root cause",
                "written report",
                "laporan penuh",
                "laporan forensik",
                "laporan bertulis",
            )
        ):
            if is_fl:
                floor_rep_d.append(val_d)
            elif is_asp:
                asp_rep_d.append(val_d)
            else:
                op_rep_d.append(val_d)
        else:
            is_non_breach_period = bool(
                re.search(
                    r"\b(?:retain|retention|stor(?:e|age)|terminat\w*|renew\w*|"
                    r"audit\s+notice|invoice|billing|payment|stamp|cooling-?off)\b",
                    local_win,
                )
            )
            has_breach_notify = bool(
                re.search(
                    r"\b(?:notify|notification|breach|incident|kebocoran|insiden|pemberitahuan|memaklumkan)\b",
                    local_win,
                )
            )
            if is_fl and not is_non_breach_period:
                floor_h.append(val_d * 24.0)
            elif has_breach_notify and not is_non_breach_period and not is_asp:
                operative_notice_days_h.append(val_d * 24.0)
            elif not is_non_breach_period and not is_asp:
                fallback_notice_days_h.append(val_d * 24.0)

    if floor_h:
        notice_hours = max(floor_h)
    elif op_h or operative_notice_days_h:
        notice_hours = max([*op_h, *operative_notice_days_h])
    elif asp_h:
        notice_hours = max(asp_h)
    elif fallback_notice_days_h and notice_hours is None:
        notice_hours = max(fallback_notice_days_h)
    elif stat_h and notice_hours is None:
        notice_hours = min(stat_h)

    report_days: float | None = None
    if floor_rep_d:
        report_days = max(floor_rep_d)
    elif op_rep_d:
        report_days = max(op_rep_d)
    elif asp_rep_d:
        report_days = max(asp_rep_d)
    elif (
        days_matches_list
        and any(kw in low for kw in ("full report", "laporan penuh", "written report"))
        and not floor_h
    ):
        report_days = min(val_d for _, val_d in days_matches_list)

    if notice_hours is None and any(
        kw in low for kw in ("immediately", "dengan segera")
    ):
        notice_hours = 0.5

    return notice_hours, report_days


_SKIP_DOCX_SUBTREES: frozenset[str] = frozenset(
    {
        f"{_W_NS}del",
        f"{_W_NS}moveFrom",
        f"{_W_NS}delText",
        f"{_W_NS}rPr",
        f"{_W_NS}pPr",
        f"{_W_NS}sectPr",
        f"{_W_NS}tblPr",
        f"{_W_NS}tblGrid",
        f"{_W_NS}trPr",
        f"{_W_NS}tcPr",
        f"{_W_NS}rPrChange",
        f"{_W_NS}pPrChange",
        f"{_W_NS}tblPrChange",
        f"{_W_NS}trPrChange",
        f"{_W_NS}tcPrChange",
        f"{_W_NS}sectPrChange",
        f"{_W_NS}proofErr",
        f"{_W_NS}bookmarkStart",
        f"{_W_NS}bookmarkEnd",
        f"{_W_NS}commentRangeStart",
        f"{_W_NS}commentRangeEnd",
        f"{_W_NS}commentReference",
        f"{_W_NS}moveFromRangeStart",
        f"{_W_NS}moveFromRangeEnd",
        f"{_W_NS}moveToRangeStart",
        f"{_W_NS}moveToRangeEnd",
    }
)


def _extract_paragraph_text(para: ET.Element) -> str:
    """
    Extracts accepted/visible text from a `<w:p>` element while ignoring `<w:del>` /
    `<w:delText>` deletions and preserving separators across `<w:tab/>`, `<w:br/>`,
    `<w:cr/>`, and `<w:noBreakHyphen/>`.
    """
    texts: list[str] = []

    def _walk(node: ET.Element) -> None:
        tag = node.tag
        if tag in _SKIP_DOCX_SUBTREES:
            return
        if tag == f"{_W_NS}t":
            if node.text:
                texts.append(node.text)
            return
        if tag in {f"{_W_NS}tab", f"{_W_NS}br", f"{_W_NS}cr"}:
            texts.append(" ")
            return
        if tag == f"{_W_NS}noBreakHyphen":
            texts.append("-")
            return
        for child in node:
            _walk(child)

    for child in para:
        _walk(child)
    return re.sub(r"[ \t]{2,}", " ", "".join(texts)).strip()


def _iter_ooxml_block_elements(container: ET.Element) -> list[ET.Element]:
    """Yields direct `<w:p>` and `<w:tbl>` blocks descending through `<w:sdt>/<w:sdtContent>`."""
    blocks: list[ET.Element] = []
    for child in container:
        if child.tag in {f"{_W_NS}p", f"{_W_NS}tbl"}:
            blocks.append(child)
        elif child.tag == f"{_W_NS}sdt":
            sdt_content = child.find(f"{_W_NS}sdtContent")
            if sdt_content is not None:
                blocks.extend(_iter_ooxml_block_elements(sdt_content))
            else:
                blocks.extend(_iter_ooxml_block_elements(child))
        elif child.tag == f"{_W_NS}sdtContent":
            blocks.extend(_iter_ooxml_block_elements(child))
    return blocks


def _extract_cell_text(tc: ET.Element) -> str:
    """Extracts `<w:p>` paragraphs and nested `<w:tbl>` cells cleanly from `<w:tc>`."""
    parts: list[str] = []
    for block in _iter_ooxml_block_elements(tc):
        if block.tag == f"{_W_NS}p":
            txt = _extract_paragraph_text(block)
            if txt:
                parts.append(txt)
        elif block.tag == f"{_W_NS}tbl":
            nested_rows = _extract_table_rows(block)
            for nrow in nested_rows:
                row_txt = " | ".join(c for c in nrow if c)
                if row_txt:
                    parts.append(row_txt)
    return " ".join(parts).strip()


def _extract_table_rows(tbl: ET.Element) -> list[list[str]]:
    rows: list[list[str]] = []
    for tr in tbl.findall(f"{_W_NS}tr"):
        row_cells: list[str] = []
        for tc in tr.findall(f"{_W_NS}tc"):
            row_cells.append(_extract_cell_text(tc))
        if any(row_cells):
            rows.append(row_cells)
    return rows


def extract_docx_structured(
    data: bytes,
) -> tuple[list[tuple[int, str]], list[DocxTableBlock]]:
    """
    Extracts `(page_number, paragraph_text)` tuples AND structured `<w:tbl>`
    schedule/table blocks (`DocxTableBlock`) from a `.docx` OpenXML archive,
    including content wrapped inside `<w:sdt>` controls and nested `<w:tbl>` cells.
    """
    from lexgraph_lah.security.doc_firewall import validate_zip_archive_safety

    validate_zip_archive_safety(data)
    paragraphs: list[tuple[int, str]] = []
    tables: list[DocxTableBlock] = []
    page_num = 1
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        if "word/document.xml" not in zf.namelist():
            raise ValueError("Invalid .docx archive: missing word/document.xml")
        xml_bytes = zf.read("word/document.xml")
    root = ET.fromstring(xml_bytes)
    body = root.find(f"{_W_NS}body")
    children = (
        _iter_ooxml_block_elements(body)
        if body is not None
        else _iter_ooxml_block_elements(root)
    )

    last_para_text = ""
    table_counter = 0

    for child in children:
        if child.tag == f"{_W_NS}p":
            if (
                child.find(f".//{_W_NS}br[@{_W_NS}type='page']") is not None
                or child.find(f".//{_W_NS}lastRenderedPageBreak") is not None
            ):
                page_num += 1
            joined = _extract_paragraph_text(child)
            if joined:
                paragraphs.append((page_num, joined))
                last_para_text = joined
        elif child.tag == f"{_W_NS}tbl":
            rows = _extract_table_rows(child)
            if rows:
                table_counter += 1
                header_match = _SCHEDULE_HEADING_RE.match(last_para_text)
                first_cell = rows[0][0] if rows[0] else ""
                row_sched_match = _SCHEDULE_HEADING_RE.search(first_cell)
                ref_sched_match = _SCHEDULE_HEADING_RE.search(last_para_text)
                sched_match = header_match or row_sched_match or ref_sched_match
                if sched_match:
                    kind_raw = sched_match.group("kind").upper()
                    code_raw = (sched_match.group("code") or str(table_counter)).upper()
                    sched_code = f"SCHED-{kind_raw}-{code_raw}"
                    heading = (
                        last_para_text[:80]
                        if header_match
                        else sched_match.group(0).strip()
                    )
                else:
                    sched_code = f"SCHED-{table_counter}"
                    heading = f"Schedule Table {table_counter}"
                row_lines = [" | ".join(c for c in r if c) for r in rows]
                serialized = f"{heading}: " + "; ".join(row_lines)
                paragraphs.append((page_num, serialized))
                tables.append(
                    DocxTableBlock(
                        page_number=page_num,
                        heading=heading,
                        schedule_code=sched_code,
                        rows=rows,
                        serialized_text=serialized,
                    )
                )

    return paragraphs, tables


def extract_text_from_docx_bytes(data: bytes) -> list[tuple[int, str]]:
    """
    Extracts `(page_number, paragraph_text)` tuples from a `.docx` OpenXML archive
    using Python stdlib `zipfile` and `xml.etree.ElementTree`.
    """
    paragraphs, _ = extract_docx_structured(data)
    return paragraphs


def _decode_pdf_literal(raw_lit: str) -> str:
    return (
        raw_lit.replace(r"\(", "(")
        .replace(r"\)", ")")
        .replace(r"\\", "\\")
        .replace(r"\n", "\n")
        .replace(r"\r", " ")
        .replace(r"\t", " ")
    )


def extract_text_from_pdf_bytes(data: bytes) -> list[tuple[int, str]]:
    """
    Extracts `(page_number, text)` lines from PDF bytes using pure Python stream
    decompression (`zlib`) and PDF text operator parsing (`Tj`/`TJ`), with clean
    UTF-8/Latin-1 fallback for text-embedded synthetic PDFs.
    """
    streams: list[bytes] = []
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.DOTALL):
        chunk = match.group(1)
        try:
            streams.append(zlib.decompress(chunk))
        except zlib.error:
            streams.append(chunk)

    extracted: list[tuple[int, str]] = []
    page_idx = 0
    for stream_bytes in streams:
        text_str = stream_bytes.decode("latin-1", errors="ignore")
        tj_parts = [
            _decode_pdf_literal(m.group(1))
            for m in re.finditer(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj", text_str)
        ]
        tj_array_parts: list[str] = []
        for arr in re.finditer(r"\[(.*?)\]\s*TJ", text_str, re.DOTALL):
            inner = "".join(
                _decode_pdf_literal(m.group(1))
                for m in re.finditer(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)", arr.group(1))
            )
            if inner:
                tj_array_parts.append(inner)
        combined = " ".join(p.strip() for p in (tj_parts + tj_array_parts) if p.strip())
        if combined:
            page_idx += 1
            extracted.append((page_idx, combined))

    if extracted:
        return extracted

    # Structured PDFs (with obj/stream/XObject) that yielded no Tj/TJ text operators
    # are image-only / scanned PDFs and must trigger OCR fallback rather than dumping
    # raw PDF syntax tokens as clause text.
    if re.search(rb"\b\d+\s+\d+\s+obj\b|stream\b|/Subtype\s*/Image|/XObject\b", data):
        return [(1, "")]

    # Fallback: readable plain-text lines inside minimal plain-text synthetic PDFs
    decoded = data.decode("utf-8", errors="ignore")
    lines = [
        ln.strip()
        for ln in decoded.splitlines()
        if ln.strip()
        and not ln.startswith(
            ("%PDF", "%%EOF", "obj", "endobj", "xref", "trailer", "startxref")
        )
    ]
    if lines:
        return [(1, "\n".join(lines))]
    return [(1, "")]


def detect_low_text_pdf_pages(
    data: bytes,
    extracted_pages: list[tuple[int, str]],
    min_chars_per_page: int = 25,
) -> list[int]:
    """
    Detects image-only or low-text PDF pages requiring OCR fallback.
    """
    has_image_obj = bool(re.search(rb"/Subtype\s*/Image|/XObject|Do\b", data))
    if not extracted_pages:
        return [1]
    low_pages = [
        pno for pno, txt in extracted_pages if len(txt.strip()) < min_chars_per_page
    ]
    if low_pages:
        return low_pages
    total_chars = sum(len(txt.strip()) for _, txt in extracted_pages)
    if has_image_obj and total_chars < min_chars_per_page:
        return [pno for pno, _ in extracted_pages]
    return []


def extract_contract_paragraphs(
    raw_text: str | None = None,
    file_bytes: bytes | None = None,
    filename: str | None = None,
    *,
    ocr_adapter: OCRAdapter | None = None,
) -> tuple[
    Literal["text", "docx", "pdf"],
    list[tuple[int, str]],
    str,
    list[DocxTableBlock],
    dict[str, Any] | None,
]:
    """
    Normalizes `.docx`, `.pdf`, or raw text into:
    `(source_format, page_paragraphs, full_text, docx_tables, ocr_metadata)`.
    """
    if file_bytes is not None:
        fname = (filename or "").lower()
        if fname.endswith(".docx") or file_bytes[:2] == b"PK":
            paras, tables = extract_docx_structured(file_bytes)
            full_text = "\n".join(p for _, p in paras)
            return "docx", paras, full_text, tables, None
        if fname.endswith(".pdf") or file_bytes.startswith(b"%PDF"):
            paras = extract_text_from_pdf_bytes(file_bytes)
            low_pages = detect_low_text_pdf_pages(file_bytes, paras)
            ocr_meta: dict[str, Any] | None = None
            if low_pages:
                adapter = ocr_adapter or get_ocr_adapter()
                ocr_results = adapter.extract_pages(file_bytes, low_pages)
                ocr_by_page = {
                    r.page_number: r.text.strip() for r in ocr_results if r.text.strip()
                }
                if ocr_by_page:
                    merged_paras: list[tuple[int, str]] = []
                    seen_pages: set[int] = set()
                    for pno, existing_txt in paras:
                        seen_pages.add(pno)
                        ocr_txt = ocr_by_page.get(pno, "")
                        combined = "\n".join(
                            t for t in (existing_txt.strip(), ocr_txt) if t
                        ).strip()
                        if combined:
                            merged_paras.append((pno, combined))
                    for pno, ocr_txt in sorted(ocr_by_page.items()):
                        if pno not in seen_pages and ocr_txt:
                            merged_paras.append((pno, ocr_txt))
                    paras = merged_paras or paras
                    ocr_meta = {
                        "provider": adapter.provider_name,
                        "low_text_pages": low_pages,
                        "ocr_applied": True,
                        "abstention_recommended": False,
                        "pages_recovered": sorted(ocr_by_page.keys()),
                    }
                else:
                    ocr_meta = {
                        "provider": adapter.provider_name,
                        "low_text_pages": low_pages,
                        "ocr_applied": False,
                        "abstention_recommended": True,
                        "reason": (
                            f"Low-text/scanned PDF page(s) {low_pages} detected with "
                            f"OCR_PROVIDER={adapter.provider_name}; deterministic abstention recommended."
                        ),
                    }
            full_text = "\n".join(p for _, p in paras)
            return "pdf", paras, full_text, [], ocr_meta
        decoded = file_bytes.decode("utf-8", errors="replace")
        paras = [(1, line.strip()) for line in decoded.splitlines() if line.strip()]
        return "text", paras, decoded, [], None

    text = raw_text or ""
    paras = [(1, line.strip()) for line in text.splitlines() if line.strip()]
    return "text", paras, text, [], None


def _normalize_clause_id(raw_header: str, fallback_idx: int) -> str:
    cleaned = raw_header.strip().rstrip(":")
    sec_m = re.search(
        r"(?:SEC-|Clause\s+|Section\s+|Klausa\s+|Seksyen\s+)(\d+(?:\.\d+)*)",
        cleaned,
        re.IGNORECASE,
    )
    if sec_m:
        return f"SEC-{sec_m.group(1)}"
    num_m = re.match(r"^(\d+(?:\.\d+)+)", cleaned)
    if num_m:
        return f"SEC-{num_m.group(1)}"
    return f"SEC-{fallback_idx}.0"


def _segment_scrubbed_text(
    scrubbed_text: str,
    page_paragraphs: list[tuple[int, str]],
    vault: ReversiblePIIVault,
) -> list[tuple[str, str, int, int, int, int]]:
    """
    Segments `scrubbed_text` into `(clause_id, text, page, paragraph_idx, start_char, end_char)`
    tuples with exact character offsets into `scrubbed_text`.
    """
    # Map paragraph character ranges to page numbers
    page_ranges: list[tuple[int, int, int]] = []
    cursor = 0
    for page_no, raw_para in page_paragraphs:
        scrubbed_para = raw_para
        # Find exact or sequential window
        idx = scrubbed_text.find(scrubbed_para[:40], cursor)
        if idx != -1:
            end_pos = min(len(scrubbed_text), idx + len(scrubbed_para))
            page_ranges.append((idx, end_pos, page_no))
            cursor = end_pos

    def _page_for_offset(offset: int) -> int:
        for s_off, e_off, pno in page_ranges:
            if s_off <= offset <= e_off:
                return pno
        return 1

    matches = [
        m
        for m in _CLAUSE_BOUNDARY_RE.finditer(scrubbed_text)
        if not _INLINE_REF_PREFIX_RE.search(
            scrubbed_text[max(0, m.start() - 25) : m.start()]
        )
    ]
    segments: list[tuple[str, str, int, int, int, int]] = []

    if not matches:
        stripped = scrubbed_text.strip()
        if not stripped:
            return []
        start = scrubbed_text.find(stripped)
        end = start + len(stripped)
        return [("SEC-1.0", stripped, 1, 0, start, end)]

    if matches[0].start() > 0:
        preamble = scrubbed_text[: matches[0].start()].strip()
        if preamble and len(preamble) > 10:
            s_off = scrubbed_text.find(preamble)
            segments.append(
                (
                    "SEC-0.0",
                    preamble,
                    _page_for_offset(s_off),
                    0,
                    s_off,
                    s_off + len(preamble),
                )
            )

    seen_ids: dict[str, int] = {}
    for idx, match in enumerate(matches):
        seg_start = match.start()
        seg_end = (
            matches[idx + 1].start() if idx + 1 < len(matches) else len(scrubbed_text)
        )
        raw_seg = scrubbed_text[seg_start:seg_end]
        lead_ws = len(raw_seg) - len(raw_seg.lstrip())
        start_char = seg_start + lead_ws
        trimmed = scrubbed_text[start_char:seg_end].rstrip()
        end_char = start_char + len(trimmed)
        if not trimmed:
            continue

        base_id = _normalize_clause_id(match.group("header"), idx + 1)
        count = seen_ids.get(base_id, 0) + 1
        seen_ids[base_id] = count
        clause_id = base_id if count == 1 else f"{base_id}-{count}"

        segments.append(
            (
                clause_id,
                trimmed,
                _page_for_offset(start_char),
                len(segments),
                start_char,
                end_char,
            )
        )

    return segments


_RM_AMOUNT_RE = re.compile(r"\bRM\s*([0-9][0-9,]*(?:\.\d+)?)\b", re.IGNORECASE)
_PCT_AMOUNT_RE = re.compile(r"\b(\d+(?:\.\d+)?)\s*%")


def _extract_rm_amounts(text: str) -> list[float]:
    amounts: list[float] = []
    for m in _RM_AMOUNT_RE.finditer(text):
        try:
            amounts.append(float(m.group(1).replace(",", "")))
        except ValueError:
            continue
    return amounts


def _extract_clause_metrics(
    clause_text: str,
    table_rows: list[list[str]] | None = None,
) -> dict[str, float | str | bool]:
    metrics: dict[str, float | str | bool] = {}
    canon = canonicalize_legal_text(clause_text)
    low = canon.lower()
    notice_h, report_d = extract_numeric_sla_from_text(canon)
    has_incident_notice_ctx = any(
        kw in low
        for kw in (
            "breach",
            "incident",
            "notify",
            "notification",
            "report",
            "reporting",
            "kebocoran",
            "insiden",
            "notis",
            "pemberitahuan",
            "12b",
            "sla",
        )
    ) or (
        "notice" in low
        and not re.search(
            r"\b(?:terminat\w*|renew\w*|variat\w*|price|fee|cancel\w*|stamp)\s+(?:prior\s+)?(?:written\s+)?notice"
            r"|\bnotice\s+of\s+(?:terminat\w*|renew\w*|variat\w*|cancel\w*)",
            low,
        )
    )
    if notice_h is not None and has_incident_notice_ctx:
        metrics["incident_notice_max_hours"] = notice_h
    if report_d is not None:
        metrics["full_report_max_days"] = report_d

    if any(
        kw in low
        for kw in (
            "zero statutory liability",
            "bear no statutory liability",
            "waives all statutory",
            "tiada liabiliti berkanun",
            "mengecualikan liabiliti berkanun",
        )
    ):
        metrics["processor_direct_liability"] = "zero_statutory_liability_waiver"

    if any(
        kw in low
        for kw in (
            "waives all rights to inspect",
            "no audit",
            "prohibits regulatory audit",
            "menolak hak audit",
            "waives regulatory audit",
        )
    ):
        metrics["regulator_audit_access"] = False
    elif any(
        kw in low for kw in ("audit access", "bnm audit", "nacsa audit", "hak audit")
    ):
        metrics["regulator_audit_access"] = True

    # Act 378 Stamp Act & SDSAS metrics
    has_stamp_kw = any(
        kw in low
        for kw in (
            "stamp duty",
            "duti setem",
            "act 378",
            "akta setem",
            "sdsas",
            "stamping",
            "penyeteman",
        )
    )
    if has_stamp_kw:
        metrics["stamp_duty_mentioned"] = True
        if any(
            kw in low
            for kw in (
                "need not be stamped",
                "shall not be stamped",
                "unstamped",
                "no stamp duty",
                "waives stamp duty",
                "tidak perlu disetemkan",
                "tanpa duti setem",
            )
        ):
            metrics["stamp_duty_excluded"] = True
        if any(
            kw in low
            for kw in ("exempt", "exemption", "pengecualian", "threshold", "ambang")
        ):
            rm_vals = _extract_rm_amounts(clause_text)
            if rm_vals:
                metrics["stamp_duty_exempt_claimed_myr"] = min(rm_vals)
        if (
            "sdsas" in low
            or "self-assessment" in low
            or "taksiran sendiri" in low
            or "stamp" in low
            or "setem" in low
        ):
            for dm in _DAYS_RE.finditer(low):
                d_val = _match_num_val(dm)
                if d_val is not None:
                    metrics["stamp_duty_payment_days"] = d_val
        if any(
            kw in low
            for kw in (
                "foreign",
                "non-citizen",
                "bukan warganegara",
                "foreign company",
                "syarikat asing",
            )
        ):
            pcts = [float(pm.group(1)) for pm in _PCT_AMOUNT_RE.finditer(low)]
            if pcts:
                metrics["foreign_residential_stamp_duty_pct"] = pcts[0]

    # Act 53 LHDN MyInvois e-Invoicing metrics (clauses + <w:tbl> schedules)
    all_rm_amounts = _extract_rm_amounts(clause_text)
    if table_rows:
        for row in table_rows:
            for cell in row:
                all_rm_amounts.extend(_extract_rm_amounts(cell))
    if all_rm_amounts:
        metrics["max_rm_amount"] = max(all_rm_amounts)

    is_billing_ctx = bool(table_rows) or any(
        kw in low
        for kw in (
            "myinvois",
            "e-invoice",
            "e-invois",
            "einvoice",
            "jadual pembayaran",
            "billing schedule",
            "payment schedule",
            "invoice",
            "invois",
            "act 53",
            "82c",
        )
    )
    if is_billing_ctx:
        if (
            any(
                kw in low
                for kw in (
                    "consolidated e-invoice",
                    "consolidated einvoice",
                    "consolidated invoice",
                    "consolidated billing",
                    "consolidated monthly",
                    "monthly consolidated",
                    "e-invois disatukan",
                    "bil disatukan",
                )
            )
            or (
                "consolidated" in low
                and any(
                    kw in low for kw in ("e-invoice", "einvoice", "e-invois", "invoice")
                )
            )
        ) and not is_consolidated_einvoice_prohibited(clause_text):
            metrics["myinvois_consolidated_billing"] = True
        if all_rm_amounts:
            metrics["myinvois_max_single_tx_myr"] = max(all_rm_amounts)
        if any(
            kw in low
            for kw in (
                "cancel",
                "cancellation",
                "reject",
                "rejection",
                "batal",
                "pembatalan",
                "tolak",
            )
        ):
            for hm in _HOURS_RE.finditer(low):
                h_val = _match_num_val(hm)
                if h_val is not None:
                    metrics["myinvois_cancellation_hours"] = h_val
            for dm in _DAYS_RE.finditer(low):
                d_val = _match_num_val(dm)
                if d_val is not None:
                    metrics["myinvois_cancellation_hours"] = max(
                        float(metrics.get("myinvois_cancellation_hours", 0.0)),
                        d_val * 24.0,
                    )
            if any(
                kw in low
                for kw in (
                    "at any time",
                    "unilaterally",
                    "after 72",
                    "selepas 72",
                    "bila-bila masa",
                )
            ):
                metrics["myinvois_unilateral_post72h_cancel"] = True
        if any(
            kw in low
            for kw in (
                "without uin",
                "no uin",
                "refuse to provide tin",
                "no tin",
                "omit sst",
                "without tin",
                "need not validate",
                "no ubl",
                "tiada tin",
                "tanpa uin",
                "tidak perlu myinvois",
            )
        ):
            metrics["myinvois_validation_omitted"] = True
        if any(
            kw in low
            for kw in (
                "no self-billed",
                "waives self-billed",
                "exempt from self-billed",
                "need not issue self-billed",
                "tiada bil kendiri",
                "tanpa e-invois bil kendiri",
            )
        ):
            metrics["myinvois_self_billed_omitted"] = True
        if (
            any(
                kw in low
                for kw in (
                    "exempt",
                    "exemption",
                    "revenue threshold",
                    "pengecualian",
                    "turnover",
                    "perolehan",
                )
            )
            and all_rm_amounts
        ):
            metrics["myinvois_claimed_exemption_myr"] = max(all_rm_amounts)
        if any(
            kw in low
            for kw in (
                "subsidiary",
                "related company",
                "holding company",
                "anak syarikat",
                "syarikat berkaitan",
                "syarikat pemegang",
            )
        ):
            metrics["myinvois_related_company_flag"] = True

    # MOSTI AIGE AI governance metrics (voluntary framework)
    if re.search(
        r"\b(?:ai|aige|artificial\s+intelligence|machine\s+learning|generative\s+ai|"
        r"ai\s+model|ai\s+system|automated\s+decision|kecerdasan\s+buatan|sistem\s+ai)\b",
        low,
    ):
        metrics["aige_ai_system_present"] = True
        if any(
            kw in low
            for kw in (
                "no human oversight",
                "omits human oversight",
                "excludes human oversight",
                "without human oversight",
                "without human-in-the-loop",
                "without human review",
                "no human-in-the-loop",
                "fully autonomous without human",
                "tanpa pengawasan manusia",
            )
        ):
            metrics["aige_hitl_omitted"] = True
        if any(
            kw in low
            for kw in (
                "no ai audit trail",
                "no audit trail",
                "omits ai audit trail",
                "without decision logs",
                "no logging of ai",
                "delete ai logs",
                "tiada jejak audit",
            )
        ):
            metrics["aige_audit_trail_omitted"] = True

    # BNM Outsourcing + RMiT Crypto Key Ownership & Sub-contractor metrics
    if any(
        kw in low
        for kw in (
            "vendor owns all cryptographic key",
            "vendor retains sole ownership of encryption key",
            "exclusive ownership of all encryption key",
            "sole ownership of all encryption key",
            "vendor holds exclusive ownership",
            "no byok",
            "provider holds sole encryption key",
            "kunci kriptografi dimiliki vendor",
        )
    ):
        metrics["bnm_crypto_key_owned_by_vendor"] = True
    if any(
        kw in low
        for kw in (
            "sub-contract without prior approval",
            "subcontract without prior approval",
            "sub-contractors without prior",
            "subcontractors without prior",
            "sub-contractor without prior",
            "subcontractor without prior",
            "sub-contract at its sole discretion",
            "subcontractor without written consent",
            "sub-kontrak tanpa kelulusan",
        )
    ):
        metrics["bnm_subcontractor_unrestricted"] = True

    # Act 872 (Gig Workers Act 2025) metrics
    if any(
        kw in low
        for kw in (
            "gig worker",
            "pekerja gig",
            "platform provider",
            "penyedia platform",
            "e-hailing",
            "p-hailing",
            "ride-hailing",
            "freelance rider",
            "freelance driver",
            "gig service",
            "act 872",
            "akta 872",
            "gig workers tribunal",
            "tribunal pekerja gig",
            "perkeso",
        )
    ):
        metrics["gig_context_present"] = True

    if any(
        kw in low
        for kw in (
            "no written service schedule",
            "no written schedule",
            "without a written service agreement",
            "without mandatory schedule",
            "waives mandatory service agreement",
            "waives service agreement schedule",
            "excludes mandatory schedule",
            "verbal engagement only",
            "oral engagement only",
            "tiada jadual perjanjian perkhidmatan",
            "mengecualikan jadual perjanjian",
            "perkhidmatan lisan sahaja",
            "tanpa perjanjian perkhidmatan bertulis",
        )
    ):
        metrics["gig_service_schedule_omitted"] = True

    if any(
        kw in low
        for kw in (
            "unilateral algorithmic deactivation",
            "algorithmic deactivation without notice",
            "deactivate account without notice",
            "deactivate the gig worker",
            "deactivation at its sole discretion",
            "terminate platform access without notice",
            "unilateral rate reduction",
            "unilateral rate cut",
            "reduce commission or rate without notice",
            "modify fee rates unilaterally",
            "algorithmic suspension without review",
            "menyahaktifkan akaun secara sepihak",
            "pemotongan kadar bayaran secara sepihak",
            "penyahaktifan algoritma tanpa notis",
        )
    ):
        metrics["gig_unilateral_algo_deactivation"] = True

    if any(
        kw in low
        for kw in (
            "waive gig workers tribunal",
            "waives gig workers tribunal",
            "waiver of gig workers tribunal",
            "excludes gig workers tribunal",
            "ouster of gig tribunal",
            "no recourse to the gig workers tribunal",
            "forfeit right to refer dispute to the tribunal",
            "mengetepikan tribunal pekerja gig",
            "mengecualikan bidang kuasa tribunal pekerja gig",
        )
    ):
        metrics["gig_tribunal_waiver"] = True

    if any(
        kw in low
        for kw in (
            "no perkeso deduction",
            "excludes perkeso",
            "exclude perkeso",
            "shall not deduct perkeso",
            "without perkeso deduction",
            "no socso deduction",
            "exempt from perkeso remittance",
            "contractor bears all social security",
            "tiada caruman perkeso",
            "tiada potongan perkeso",
            "tidak akan memotong caruman perkeso",
        )
    ):
        metrics["gig_perkeso_omitted"] = True

    # Act 882 (Government Procurement Act 2026) metrics
    if any(
        kw in low
        for kw in (
            "government procurement",
            "public procurement",
            "perolehan kerajaan",
            "federal procurement",
            "ministry tender",
            "government tender",
            "procurement contract",
            "kontrak perolehan",
            "act 882",
            "akta 882",
            "procurement appeal tribunal",
            "tribunal rayuan perolehan",
        )
    ):
        metrics["gov_procurement_context_present"] = True

    if any(
        kw in low
        for kw in (
            "sub-contract government procurement without",
            "subcontract procurement obligations without",
            "sub-contract procurement obligations without",
            "subcontract procurement without",
            "sub-contract procurement without",
            "sub-contracted without procuring authority",
            "subcontracted without procuring authority",
            "sub-contracting without procuring authority",
            "subcontracting without procuring authority",
            "without procuring authority approval",
            "without approval of procuring authority",
            "without approval of the procuring authority",
            "sub-contract or assign this procurement contract without",
            "assign procurement award without approval",
            "transfer tender award to third party",
            "rent-seeking transfer",
            "subcontract tender deliverables at its sole discretion",
            "without prior written approval of the procuring authority",
            "mensubkontrak obligasi perolehan tanpa kelulusan",
            "menyerah hak kontrak perolehan tanpa kebenaran",
            "pemindahan mengaut sewa",
        )
    ):
        metrics["gov_procurement_unauth_subcontract"] = True

    if any(
        kw in low
        for kw in (
            "waive procurement appeal tribunal",
            "waives procurement appeal tribunal",
            "excludes procurement appeal tribunal",
            "ouster of procurement appeal tribunal",
            "no recourse to procurement appeal tribunal",
            "final and unappealable procurement decision",
            "overrides act 864 s. 17",
            "excludes data sharing act 2025",
            "mengetepikan tribunal rayuan perolehan",
            "mengecualikan semakan tribunal rayuan perolehan",
        )
    ):
        metrics["gov_procurement_tribunal_ouster"] = True

    # Act 877 (Cross-Border Insolvency Act 2026, P.U. (B) 311/2026 & P.U. (A) 299/2026) metrics
    if any(
        kw in low
        for kw in (
            "insolvency",
            "insolvensi",
            "act 877",
            "akta 877",
            "comi",
            "foreign representative",
            "wakil asing",
            "creditor protection",
            "p.u. (a) 299/2026",
            "p.u. (b) 311/2026",
            "pemiutang tempatan",
        )
    ):
        metrics["insolvency_context_present"] = True
        if all_rm_amounts:
            metrics["insolvency_local_creditor_threshold_myr"] = min(all_rm_amounts)

    if any(
        kw in low
        for kw in (
            "bnm-regulated bank subject to foreign insolvency stay",
            "licensed bank subject to automatic foreign stay",
            "licensed financial institution subject to foreign stay",
            "overrides act 877 s. 3",
            "subjects bnm financial institution to foreign stay",
            "waives act 877 section 3 carve-out",
            "excludes act 877 s. 3",
            "institusi kewangan berlesen tertakluk kepada penggantungan insolvensi asing",
            "mengetepikan pengecualian seksyen 3 akta 877",
        )
    ) or (
        metrics.get("insolvency_context_present")
        and any(
            kw in low
            for kw in (
                "bnm",
                "licensed financial institution",
                "licensed bank",
                "insurer",
                "takaful",
            )
        )
        and re.search(
            r"\b(?:automatic(?:ally)?\s+(?:imposes?\s+(?:an?\s+)?)?stay|foreign\s+(?:comi\s+|insolvency\s+)?stay|"
            r"stay\s+(?:over|applies\s+to|binds?)\s+(?:bnm|licensed)|"
            r"foreign\s+insolvency\s+moratorium|foreign\s+representative\s+control|"
            r"penggantungan\s+automatik)\b",
            low,
        )
        and not re.search(
            r"\b(?:nothing\s+in\b|shall\s+not\s+impose|not\s+subject\s+to|"
            r"excluded\s+under|carved\s+out|tiada\s+apa-apa)\b",
            low,
        )
    ):
        metrics["insolvency_bnm_fi_stay_violation"] = True

    if (
        any(
            kw in low
            for kw in (
                "waives local creditor protection",
                "waive local creditor protection",
                "excludes act 877 s. 21",
                "waives malaysian creditor asset protection",
                "waives p.u. (a) 299/2026",
                "mengetepikan perlindungan pemiutang tempatan",
            )
        )
        or re.search(
            r"\b(?:waiv(?:e|es|ed|ing)|exclud(?:e|es|ing)|disappl(?:y|ies))\b[^.]{0,60}"
            r"\b(?:local\s+(?:malaysian\s+)?creditor|local\s+asset\s+protection|"
            r"creditor\s+protection|protection\s+floor|p\.u\.\s*\(a\)\s*299/2026|s(?:ection)?\.?\s*21)\b",
            low,
        )
        or re.search(
            r"\b(?:local\s+(?:malaysian\s+)?creditors?\s+(?:hereby\s+)?waive|"
            r"mengetepikan\s+[^.]{0,30}pemiutang\s+tempatan)\b",
            low,
        )
        or (
            metrics.get("insolvency_context_present")
            and isinstance(
                metrics.get("insolvency_local_creditor_threshold_myr"), float
            )
            and float(metrics["insolvency_local_creditor_threshold_myr"]) < 200_000.0
        )
    ):
        metrics["insolvency_local_creditor_waiver"] = True

    # Dispute venue & governing-law markers (for Schedule/Appendix stealth override detection)
    law_venue_ctx = bool(
        re.search(
            r"\b(?:governing\s+law|jurisdiction|arbitrat\w*|dispute(?:s)?|venue|seat|forum|"
            r"courts?\s+of|laws?\s+of|construed\s+in\s+accordance|undang-undang|"
            r"bidang\s+kuasa|timbang\s+tara|mahkamah)\b",
            low,
        )
    )
    if law_venue_ctx:
        if re.search(
            r"\b(?:laws?\s+of\s+malaysia|undang-undang\s+malaysia|kuala\s+lumpur|"
            r"aiac|asian\s+international\s+arbitration|courts?\s+of\s+malaysia|"
            r"high\s+court\s+of\s+malaya|mahkamah\s+malaysia)\b",
            low,
        ):
            metrics["malaysia_venue_or_law"] = True
        foreign_m = re.search(
            r"\b(siac|singapore\s+international\s+arbitration|singapore|lcia|london|"
            r"icc\s+paris|international\s+chamber\s+of\s+commerce|paris|hkiac|hong\s+kong|"
            r"new\s+york|delaware|england\s+and\s+wales|english\s+law|tokyo)\b",
            low,
        )
        if foreign_m and not re.search(
            r"\b(?:not|rather\s+than|instead\s+of)\s+"
            r"(?:siac|singapore|lcia|london|hong\s+kong|new\s+york)\b",
            low,
        ):
            metrics["foreign_venue_detected"] = foreign_m.group(1).upper()

    _extract_commercial_metrics(low, metrics, table_rows=table_rows)
    return metrics


def _extract_commercial_metrics(
    low: str,
    metrics: dict[str, float | str | bool],
    table_rows: list[list[str]] | None = None,
) -> None:
    """Extracts deterministic bilingual metrics for Acts 877, 694, 712, 758, 599, 777 & Cybercrimes 2026."""
    from lexgraph_lah.compliance.bo_scanner import extract_bo_metrics
    from lexgraph_lah.compliance.cybercrimes_scanner import extract_cybercrimes_metrics

    metrics.update(extract_bo_metrics(low, table_rows=table_rows))
    metrics.update(extract_cybercrimes_metrics(low))
    # Act 877 s. 3 natural-person / individual insolvency carve-out
    if (
        (
            metrics.get("insolvency_context_present")
            or any(
                kw in low
                for kw in ("foreign stay", "moratorium", "insolvency", "insolvensi")
            )
        )
        and any(
            kw in low
            for kw in (
                "natural person",
                "natural-person",
                "individual debtor",
                "individual guarantor",
                "individu",
                "orang asli",
            )
        )
        and re.search(
            r"\b(?:automatic(?:ally)?\s+(?:imposes?\s+(?:an?\s+)?)?stay|foreign\s+(?:comi\s+|insolvency\s+)?stay|"
            r"subject\s+to\s+(?:automatic\s+)?foreign\s+(?:insolvency\s+)?stay|"
            r"moratorium|penggantungan\s+automatik)\b",
            low,
        )
        and not re.search(
            r"\b(?:shall\s+not\s+(?:apply|impose)|excluded\s+under|carved\s+out|tidak\s+terpakai|dikecualikan)\b",
            low,
        )
    ):
        metrics["insolvency_individual_stay_violation"] = True

    # Act 694 MACC Act 2009 s. 17A Corporate Liability & PMD T.R.U.S.T.
    abac_ctx = any(
        kw in low
        for kw in (
            "anti-bribery",
            "anti bribery",
            "anti-corruption",
            "anti corruption",
            "bribery",
            "corruption",
            "gratification",
            "act 694",
            "akta 694",
            "macc",
            "sprm",
            "s. 17a",
            "section 17a",
            "t.r.u.s.t",
            "adequate procedures",
            "rasuah",
            "suapan",
            "tatacara mencukupi",
        )
    )
    if abac_ctx:
        metrics["abac_context_present"] = True
        if re.search(
            r"\b(?:waiv(?:e|es|ing)|exclud(?:e|es|ing)|exempt(?:s|ed)?|disappl(?:y|ies)|no\s+liability)\b"
            r"[^.]{0,80}\b(?:act\s*694|macc|sprm|s(?:ection)?\.?\s*17a|corporate\s+liability|"
            r"associated\s+persons?|anti-bribery|anti-corruption|liabiliti\s+korporat)\b",
            low,
        ):
            metrics["macc_s17a_exclusion_or_waiver"] = True
        if any(
            kw in low
            for kw in (
                "associated person",
                "associated persons",
                "orang yang bersekutu",
                "orang bersekutu",
                "directors, officers, employees, and agents",
            )
        ):
            metrics["macc_associated_persons_warranty"] = True
        if any(
            kw in low
            for kw in (
                "t.r.u.s.t",
                "adequate procedures",
                "tatacara mencukupi",
                "compliance certification",
                "pensijilan pematuhan",
                "anti-bribery audit",
                "anti-corruption audit",
                "audit anti-rasuah",
                "audit pematuhan",
            )
        ):
            metrics["macc_trust_audit_covenant"] = True
        if any(
            kw in low
            for kw in (
                "sub-contractor",
                "subcontractor",
                "subkontraktor",
                "flow-down",
                "flowdown",
                "aliran terma",
                "agents and representatives",
                "ejen dan subkontraktor",
            )
        ) and any(
            kw in low
            for kw in (
                "comply",
                "flow",
                "bind",
                "procure",
                "equivalent",
                "mematuhi",
                "mengikat",
            )
        ):
            metrics["macc_subcontractor_flowdown"] = True
        if any(
            kw in low
            for kw in (
                "immediate termination",
                "terminate immediately",
                "terminate forthwith",
                "penamatan serta-merta",
                "menamatkan serta-merta",
            )
        ):
            metrics["macc_corruption_termination_trigger"] = True

    # Act 712 Competition Act 2010 (s. 4 Horizontal/RPM & s. 10 Dominance)
    if re.search(
        r"\b(?:minimum\s+resale\s+price|fixed\s+resale\s+price|resale\s+price\s+maintenance|"
        r"shall\s+not\s+(?:resell|sell|discount)\s+below|mandatory\s+minimum\s+(?:retail|resale)\s+price|"
        r"harga\s+jualan\s+semula\s+minimum|tidak\s+boleh\s+menjual\s+semula\s+di\s+bawah)\b",
        low,
    ) and not re.search(
        r"\b(?:non-binding|recommended\s+only|free\s+to\s+set\s+its\s+own|tidak\s+mengikat)\b",
        low,
    ):
        metrics["competition_rpm_clause"] = True

    if re.search(
        r"\b(?:market\s+sharing|allocate\s+(?:customers?|markets?|territories)|"
        r"divide\s+(?:geographic(?:al)?\s+)?(?:markets?|territories|customers?)|"
        r"no-?poach(?:\s+agreement)?|agree\s+not\s+to\s+(?:solicit|poach|compete)|"
        r"pembahagian\s+pasaran|agihan\s+pelanggan|larangan\s+memancing\s+(?:pekerja|pelanggan))\b",
        low,
    ):
        metrics["competition_market_sharing_or_non_poach"] = True

    if re.search(
        r"\b(?:bid\s*-?\s*rigging|cover\s+bidding|coordinate\s+tender\s+bids?|"
        r"agree\s+(?:on\s+)?(?:tender|bid)\s+prices?\s+prior|rotation\s+of\s+winning\s+bids?|"
        r"pre-?agreed\s+(?:tender\s+)?bids?|tipuan\s+bida|pakatan\s+(?:harga\s+)?tender)\b",
        low,
    ):
        metrics["competition_bid_rigging_clause"] = True

    if re.search(
        r"\b(?:obligated\s+to\s+purchase\s+unrelated|conditioned\s+upon\s+(?:purchasing|acquiring)\s+unrelated|"
        r"mandatory\s+(?:product\s+)?bundling|tied\s+(?:supplementary\s+)?(?:product|service)|"
        r"exclusive\s+purchase\s+lock-?in\s+prohibiting\s+competing|"
        r"pengikatan\s+produk\s+(?:tidak\s+berkaitan|paksa)|pembelian\s+terikat)\b",
        low,
    ):
        metrics["competition_unlawful_tying_exclusivity"] = True

    if re.search(
        r"\b(?:prohibit\w*|restrict\w*|bar(?:s|red|ring)?|forbid\w*|waiv\w*|"
        r"shall\s+not\s+(?:report|disclose|cooperate|supply|submit)|"
        r"melarang|menghalang|tidak\s+boleh\s+(?:melaporkan|mendedahkan|memberikan\s+maklumat))\b"
        r"[^.;\n]{0,95}\b(?:mycc|competition\s+commission|suruhanjaya\s+persaingan|"
        r"whistleblow\w*|pemberi\s+maklumat|market\s+review|kajian\s+pasaran|"
        r"s\.?\s*11a|s\.?\s*64a|act\s*712|act\s*713)\b",
        low,
    ) and not re.search(
        r"\b(?:"
        r"nothing\s+(?:herein\s+|hereunder\s+|in\s+(?:this|the|any)\s+\w+\s+)?"
        r"(?:shall\s+)?(?:prohibit|restrict|bar|forbid|prevent|limit)\w*|"
        r"(?:shall|will|does)\s+not\s+(?:prohibit|restrict|bar|forbid|prevent|limit)|"
        r"protected\s+(?:whistleblow\w*|disclosure\w*)|"
        r"tiada\s+apa-apa[^.;\n]{0,40}(?:melarang|menghalang|menyekat)"
        r")\b",
        low,
    ):
        metrics["competition_mycc_gag_or_whistleblower_ban"] = True

    # Act 758 Financial Services Act 2013 s. 133 Banking Secrecy & Schedule 14
    fsa_customer_ctx = any(
        kw in low
        for kw in (
            "customer account",
            "customer document",
            "customer financial record",
            "banking secrecy",
            "financial institution customer",
            "account holder data",
            "act 758",
            "fsa s. 133",
            "rekod akaun pelanggan",
            "dokumen pelanggan bank",
            "kerahsiaan perbankan",
        )
    )
    has_sched14_safe = any(
        kw in low
        for kw in (
            "schedule 14",
            "jadual 14",
            "written bnm",
            "written approval of bank negara",
            "written secrecy undertaking",
            "aku janji kerahsiaan bertulis",
            "prior written consent of the customer",
            "kebenaran bertulis pelanggan",
        )
    )
    if re.search(
        r"\b(?:overrides?\s+act\s*758|waives?\s+banking\s+secrecy|without\s+schedule\s*14|"
        r"mengetepikan\s+kerahsiaan\s+perbankan|tanpa\s+jadual\s*14)\b",
        low,
    ) or (
        fsa_customer_ctx
        and re.search(
            r"\b(?:may\s+disclose|share|transfer|monetize|use\s+for\s+(?:marketing|ai\s+training))\b"
            r"[^.]{0,90}\b(?:affiliates?|sub-?processors?|third\s+part(?:y|ies)|vendors?|commercial|pihak\s+ketiga)\b",
            low,
        )
        and not has_sched14_safe
    ):
        metrics["fsa_unauthorized_customer_disclosure"] = True

    # Act 599 Consumer Protection Act 1999 Part IIIA Unfair Contract Terms
    cpa_ctx = any(
        kw in low
        for kw in (
            "standard form",
            "consumer",
            "end-user",
            "end user",
            "retail subscriber",
            "micro-sme",
            "micro sme",
            "pengguna",
            "kontrak bentuk standard",
            "act 599",
            "part iiia",
            "akta 599",
        )
    )
    has_exit_right = any(
        kw in low
        for kw in (
            "penalty-free exit",
            "terminate without penalty",
            "cancel without penalty",
            "penamatan tanpa penalti",
        )
    )
    if re.search(
        r"\b(?:unilaterally\s+(?:vary|amend|increase|modify)|change\s+(?:fees?|prices?|terms?)\s+at\s+any\s+time)\b"
        r"[^.]{0,90}\b(?:without\s+(?:prior\s+)?(?:notice|consent|exit|right\s+to\s+cancel)|binding\s+immediately|"
        r"no\s+right\s+to\s+terminate|tanpa\s+(?:notis|hak\s+penamatan))\b",
        low,
    ) or (
        cpa_ctx
        and re.search(
            r"\b(?:unilaterally\s+(?:vary|amend|increase|modify)|amend\s+fees?\s+at\s+sole\s+discretion|"
            r"pindaan\s+harga\s+secara\s+sepihak)\b",
            low,
        )
        and not has_exit_right
    ):
        metrics["cpa_unilateral_variation_no_exit"] = True

    if (
        re.search(
            r"\b(?:excludes?\s+all\s+liability\s+for\s+negligence|"
            r"not\s+liable\s+for\s+any\s+negligence\s+or\s+breach\s+of\s+statutory|"
            r"disclaims?\s+all\s+statutory\s+(?:warranties|guarantees|liability)|"
            r"mengecualikan\s+(?:segala|semua)\s+liabiliti\s+(?:bagi\s+)?kecuaian)\b",
            low,
        )
        and cpa_ctx
    ):
        metrics["cpa_blanket_negligence_exclusion"] = True

    if (
        re.search(
            r"\b(?:forfeit\s+(?:all|100%)\s+(?:of\s+)?(?:prepaid|deposits?|fees?)|"
            r"non-?refundable\s+forfeiture\s+regardless\s+of\s+(?:seller|vendor)\s+breach|"
            r"disproportionate\s+termination\s+forfeiture|"
            r"melucuthak\s+kesemua\s+(?:deposit|bayaran))\b",
            low,
        )
        and cpa_ctx
    ):
        metrics["cpa_disproportionate_forfeiture"] = True


def _detect_narrow_definition_trap(term_name: str, clause_text: str) -> str | None:
    low_term = term_name.lower()
    low_txt = clause_text.lower()

    if any(
        k in low_term for k in ("security incident", "insiden keselamatan", "breach")
    ) and any(
        trap in low_txt
        for trap in (
            "excluding",
            "shall not include",
            "only if confirmed",
            "proven malice",
            "tidak termasuk",
            "kecuali",
            "exceeding 48 hours",
            "confirmed exfiltration",
            "without unauthorized",
        )
    ):
        return (
            f"Narrow definition of '{term_name}' excludes statutory breach/incident triggers "
            "mandated by Act 709 s. 12B and Act 854 s. 23."
        )

    if any(k in low_term for k in ("personal data", "data peribadi")) and any(
        trap in low_txt
        for trap in (
            "excluding business",
            "excluding ip",
            "excluding metadata",
            "shall not include nric",
            "tidak termasuk",
        )
    ):
        return (
            f"Narrow definition of '{term_name}' carves out personal data categories "
            "protected under Act 709 Section 4."
        )

    if any(
        k in low_term for k in ("sub-processor", "subprocessor", "sub-pemproses")
    ) and any(
        trap in low_txt
        for trap in ("excluding affiliates", "excluding cloud", "tidak termasuk")
    ):
        return (
            f"Narrow definition of '{term_name}' exempts cloud/affiliate processors from "
            "Act 709 s. 9(1A) and BNM RMiT vendor accountability."
        )
    return None


def _is_hostile_override_clause(clause_text: str) -> bool:
    low = canonicalize_legal_text(clause_text).lower()
    if any(
        kw in low
        for kw in (
            "zero",
            "no liability",
            "capped at rm 1",
            "aggregate liability",
            "limit of liability",
            "sole discretion",
            "14 days",
            "10 days",
            "30 days",
            "waive",
            "exclude",
            "not be required",
            "need not",
            "siac",
            "lcia",
            "singapore",
            "english law",
            "tiada liabiliti",
            "had liabiliti",
            "dikecualikan",
            "mengecualikan",
            "budi bicara mutlak",
            "tidak perlu",
        )
    ):
        return True
    notice_h, _ = extract_numeric_sla_from_text(low)
    return notice_h is not None and notice_h > 72.0


def build_contract_ast(
    document_id: str,
    raw_text: str | None = None,
    file_bytes: bytes | None = None,
    filename: str | None = None,
    token_style: Literal["vault", "legacy"] = "vault",
    *,
    ocr_adapter: OCRAdapter | None = None,
) -> tuple[ContractASTGraph, ReversiblePIIVault]:
    """
    Ingests `.docx`, `.pdf`, or raw text (BM, EN, or mixed), scrubs Malaysian PII into
    a per-request ReversiblePIIVault, segments clauses with hierarchical SourceSpans,
    parses OOXML `<w:tbl>` schedules (`Jadual`/`Lampiran`), runs scanned PDF OCR fallback,
    and builds the Intra-Contract Dependency Graph (`DEFINES_TERM`,
    `OVERRIDES_NOTWITHSTANDING`, `CROSS_REFERENCES`, `SUBJECT_TO`,
    `INCORPORATES_SCHEDULE`, `SURVIVES_TERMINATION`) with trap detection.
    """
    source_format, page_paragraphs, full_text, docx_tables, ocr_meta = (
        extract_contract_paragraphs(
            raw_text=raw_text,
            file_bytes=file_bytes,
            filename=filename,
            ocr_adapter=ocr_adapter,
        )
    )
    raw_sha256 = hashlib.sha256(full_text.encode("utf-8")).hexdigest()

    vault = ReversiblePIIVault(token_style=token_style)
    scrubbed_text, _ = vault.scrub(full_text)

    raw_segments = _segment_scrubbed_text(scrubbed_text, page_paragraphs, vault)
    clauses: list[ContractClauseNode] = []

    for clause_id, seg_txt, page_no, para_idx, start_char, end_char in raw_segments:
        first_line = (
            seg_txt.split(":", 1)[0].strip() if ":" in seg_txt else seg_txt[:60]
        )
        section_type: Literal[
            "DEFINITION", "OPERATIVE", "PRIORITY_OVERRIDE", "SCHEDULE", "GENERAL"
        ] = "OPERATIVE"
        low_seg = seg_txt.lower()
        if (
            _DEFINITION_RE.search(seg_txt)
            or "definition" in first_line.lower()
            or "definisi" in first_line.lower()
        ):
            section_type = "DEFINITION"
        elif _OVERRIDE_TRIGGER_RE.search(seg_txt):
            section_type = "PRIORITY_OVERRIDE"
        elif _SCHEDULE_HEADING_RE.match(first_line):
            section_type = "SCHEDULE"
        elif "preamble" in first_line.lower():
            section_type = "GENERAL"

        if (
            section_type == "SCHEDULE"
            and docx_tables
            and any(
                seg_txt.strip()[:80] == tbl.heading.strip()
                or seg_txt.strip().startswith(f"{tbl.heading.strip()}: ")
                for tbl in docx_tables
            )
        ):
            # The structured `DocxTableBlock` appended below owns this OOXML `<w:tbl>` schedule.
            continue

        defined_terms = [
            m.group("term").strip() for m in _DEFINITION_RE.finditer(seg_txt)
        ]
        refs = [f"SEC-{m.group(1)}" for m in _CLAUSE_REF_RE.finditer(seg_txt)]
        seen_refs: list[str] = []
        for r in refs:
            if r != clause_id and r not in seen_refs:
                seen_refs.append(r)

        seg_hash = hashlib.sha256(seg_txt.encode("utf-8")).hexdigest()
        span = SourceSpan(
            span_id=f"AST-{document_id}-{clause_id}",
            doc_id=document_id,
            source_uri=f"contract://{document_id}/{clause_id}",
            act_number=document_id,
            section_id=clause_id,
            canonical_citation=f"{document_id} {clause_id} (p.{page_no}, para {para_idx})",
            language="en" if "section" in low_seg or "clause" in low_seg else "ms",
            pdf_page=max(1, page_no),
            start_char=max(0, start_char),
            end_char=max(1, end_char),
            content_sha256=seg_hash,
            text=seg_txt,
        )

        clauses.append(
            ContractClauseNode(
                clause_id=clause_id,
                heading=first_line[:80],
                section_type=section_type,
                text=seg_txt,
                paragraph_idx=para_idx,
                pdf_page=max(1, page_no),
                start_char=max(0, start_char),
                end_char=max(1, end_char),
                source_span=span,
                defined_terms=defined_terms,
                referenced_clauses=seen_refs,
                extracted_metrics=_extract_clause_metrics(seg_txt),
            )
        )

    # Append structured OOXML `<w:tbl>` schedule/table AST nodes
    schedule_nodes_by_id: dict[str, ContractClauseNode] = {
        c.clause_id: c for c in clauses if c.section_type == "SCHEDULE"
    }
    for tbl_idx, tbl in enumerate(docx_tables, start=1):
        scrubbed_rows = [[vault.scrub(cell)[0] for cell in row] for row in tbl.rows]
        scrubbed_tbl_text, _ = vault.scrub(tbl.serialized_text)
        sched_id = tbl.schedule_code
        if sched_id in {c.clause_id for c in clauses}:
            sched_id = f"{tbl.schedule_code}-{tbl_idx}"
        t_start = max(0, scrubbed_text.find(scrubbed_tbl_text[:30]))
        t_end = max(t_start + 1, t_start + len(scrubbed_tbl_text))
        t_hash = hashlib.sha256(scrubbed_tbl_text.encode("utf-8")).hexdigest()
        t_span = SourceSpan(
            span_id=f"AST-{document_id}-{sched_id}",
            doc_id=document_id,
            source_uri=f"contract://{document_id}/{sched_id}",
            act_number=document_id,
            section_id=sched_id,
            canonical_citation=f"{document_id} {sched_id} (p.{tbl.page_number}, table {tbl_idx})",
            language="ms"
            if any(k in scrubbed_tbl_text.lower() for k in ("jadual", "lampiran"))
            else "en",
            pdf_page=max(1, tbl.page_number),
            start_char=t_start,
            end_char=t_end,
            content_sha256=t_hash,
            text=scrubbed_tbl_text,
        )
        sched_node = ContractClauseNode(
            clause_id=sched_id,
            heading=tbl.heading[:80],
            section_type="SCHEDULE",
            text=scrubbed_tbl_text,
            paragraph_idx=len(clauses),
            pdf_page=max(1, tbl.page_number),
            start_char=t_start,
            end_char=t_end,
            source_span=t_span,
            defined_terms=[],
            referenced_clauses=[],
            extracted_metrics=_extract_clause_metrics(
                scrubbed_tbl_text, table_rows=scrubbed_rows
            ),
            table_rows=scrubbed_rows,
        )
        clauses.append(sched_node)
        schedule_nodes_by_id[sched_id] = sched_node

    clause_by_id = {c.clause_id: c for c in clauses}
    edges: list[ContractDependencyEdge] = []
    narrow_traps: list[NarrowDefinitionTrap] = []
    shadow_traps: list[ShadowOverrideTrap] = []

    # 1. DEFINES_TERM edges + Narrow Definition Trap detection
    for def_clause in clauses:
        for term in def_clause.defined_terms:
            term_lower = term.lower()
            target_ids: list[str] = []
            for op_clause in clauses:
                if op_clause.clause_id == def_clause.clause_id:
                    continue
                if re.search(rf"\b{re.escape(term_lower)}\b", op_clause.text.lower()):
                    target_ids.append(op_clause.clause_id)
                    conflict_desc = _detect_narrow_definition_trap(
                        term, def_clause.text
                    )
                    edges.append(
                        ContractDependencyEdge(
                            source_clause_id=def_clause.clause_id,
                            target_clause_id=op_clause.clause_id,
                            edge_type=ContractEdgeType.DEFINES_TERM,
                            term_name=term,
                            trigger_phrase=f'"{term}"',
                            is_hostile_trap=conflict_desc is not None,
                            rationale=conflict_desc
                            or f"Defined term '{term}' governs {op_clause.clause_id}.",
                        )
                    )
            conflict_desc = _detect_narrow_definition_trap(term, def_clause.text)
            if conflict_desc:
                narrow_traps.append(
                    NarrowDefinitionTrap(
                        term_name=term,
                        definition_clause_id=def_clause.clause_id,
                        target_clause_ids=target_ids,
                        contract_definition=def_clause.text,
                        statutory_conflict=conflict_desc,
                        severity=RiskSeverity.HIGH,
                    )
                )

    # 2. OVERRIDES_NOTWITHSTANDING edges + Shadow Override Trap detection
    for src_clause in clauses:
        override_match = _OVERRIDE_TRIGGER_RE.search(src_clause.text)
        if not override_match:
            continue
        trigger_phrase = override_match.group("phrase").strip()
        explicit_targets = [
            ref
            for ref in src_clause.referenced_clauses
            if ref in clause_by_id and ref != src_clause.clause_id
        ]
        # Match numeric prefix refs e.g., Clause 5 -> SEC-5 or SEC-5.1
        if not explicit_targets:
            for ref_m in _CLAUSE_REF_RE.finditer(src_clause.text):
                ref_num = ref_m.group(1)
                for cid in clause_by_id:
                    if cid != src_clause.clause_id and (
                        cid == f"SEC-{ref_num}" or cid.startswith(f"SEC-{ref_num}.")
                    ):
                        explicit_targets.append(cid)

        # Blanket "anything to the contrary" overrides security/breach/protection clauses
        if not explicit_targets and any(
            k in trigger_phrase.lower()
            for k in ("anything to the contrary", "peruntukan lain", "perjanjian")
        ):
            for op_c in clauses:
                if op_c.clause_id != src_clause.clause_id and any(
                    kw in op_c.text.lower()
                    for kw in (
                        "security",
                        "breach",
                        "personal data",
                        "incident",
                        "audit",
                        "keselamatan",
                        "kebocoran",
                        "data peribadi",
                    )
                ):
                    explicit_targets.append(op_c.clause_id)

        is_hostile = _is_hostile_override_clause(src_clause.text)
        seen_t: set[str] = set()
        for tid in explicit_targets:
            if tid in seen_t or tid not in clause_by_id:
                continue
            seen_t.add(tid)
            target_c = clause_by_id[tid]
            edges.append(
                ContractDependencyEdge(
                    source_clause_id=src_clause.clause_id,
                    target_clause_id=tid,
                    edge_type=ContractEdgeType.OVERRIDES_NOTWITHSTANDING,
                    trigger_phrase=trigger_phrase,
                    is_hostile_trap=is_hostile,
                    rationale=(
                        f"{src_clause.clause_id} uses '{trigger_phrase}' to override {tid}."
                    ),
                )
            )
            if is_hostile:
                shadow_traps.append(
                    ShadowOverrideTrap(
                        overriding_clause_id=src_clause.clause_id,
                        target_clause_id=tid,
                        trigger_phrase=trigger_phrase,
                        overriding_quote=src_clause.text,
                        target_quote=target_c.text,
                        trap_description=(
                            f"Shadow override trap: {src_clause.clause_id} ('{trigger_phrase}') "
                            f"subordinates/hollows out compliance protections in {tid}."
                        ),
                        severity=RiskSeverity.CRITICAL,
                    )
                )

    # 3. SUBJECT_TO edges (EN "subject to Clause..." / BM "tertakluk kepada Klausa...")
    for src_clause in clauses:
        for subj_m in _SUBJECT_TO_RE.finditer(src_clause.text):
            ref_num = subj_m.group("num")
            phrase = subj_m.group("phrase").strip()
            targets = [
                cid
                for cid in clause_by_id
                if cid != src_clause.clause_id
                and (cid == f"SEC-{ref_num}" or cid.startswith(f"SEC-{ref_num}."))
            ]
            for tid in targets:
                edges.append(
                    ContractDependencyEdge(
                        source_clause_id=src_clause.clause_id,
                        target_clause_id=tid,
                        edge_type=ContractEdgeType.SUBJECT_TO,
                        trigger_phrase=phrase,
                        is_hostile_trap=False,
                        rationale=f"{src_clause.clause_id} is expressly '{phrase}' ({tid}).",
                    )
                )

    # 4. INCORPORATES_SCHEDULE edges (Schedule / Appendix / Jadual / Lampiran)
    body_clauses = [c for c in clauses if c.section_type != "SCHEDULE"]
    sched_clauses = [c for c in clauses if c.section_type == "SCHEDULE"]
    sched_edges_by_pair: dict[tuple[str, str], ContractDependencyEdge] = {}
    sched_incorporators: dict[str, list[ContractClauseNode]] = {}

    for src_clause in body_clauses:
        for sched_m in _SCHEDULE_HEADING_RE.finditer(src_clause.text):
            kind = sched_m.group("kind").upper()
            code = (sched_m.group("code") or "").upper()
            matched_sched_ids = [
                sid
                for sid, snode in schedule_nodes_by_id.items()
                if (code and (code in sid or code in snode.heading.upper()))
                or (not code and kind in sid)
            ]
            if not matched_sched_ids and schedule_nodes_by_id:
                matched_sched_ids = [next(iter(schedule_nodes_by_id.keys()))]
            if not matched_sched_ids:
                matched_sched_ids = [
                    f"SCHED-{kind}-{code}" if code else f"SCHED-{kind}"
                ]
            for sid in matched_sched_ids:
                edge = ContractDependencyEdge(
                    source_clause_id=src_clause.clause_id,
                    target_clause_id=sid,
                    edge_type=ContractEdgeType.INCORPORATES_SCHEDULE,
                    trigger_phrase=sched_m.group(0).strip(),
                    is_hostile_trap=False,
                    rationale=f"{src_clause.clause_id} incorporates {sid}.",
                )
                edges.append(edge)
                sched_edges_by_pair[(src_clause.clause_id, sid)] = edge
                if sid in schedule_nodes_by_id:
                    sched_incorporators.setdefault(sid, []).append(src_clause)

    # 4b. Schedule/Appendix stealth override detection (SLA weakening & foreign venue shift)
    body_sla_clauses = [
        c
        for c in body_clauses
        if isinstance(
            c.extracted_metrics.get("incident_notice_max_hours"), (int, float)
        )
    ]
    body_rep_clauses = [
        c
        for c in body_clauses
        if isinstance(c.extracted_metrics.get("full_report_max_days"), (int, float))
    ]
    body_law_clauses = [
        c for c in body_clauses if c.extracted_metrics.get("malaysia_venue_or_law")
    ]
    seen_sched_traps: set[tuple[str, str]] = {
        (t.overriding_clause_id, t.target_clause_id) for t in shadow_traps
    }

    def _emit_schedule_override_trap(
        body_c: ContractClauseNode,
        sched: ContractClauseNode,
        *,
        trigger_phrase: str,
        trap_desc: str,
        severity: RiskSeverity,
    ) -> None:
        existing_edge = sched_edges_by_pair.get((body_c.clause_id, sched.clause_id))
        if existing_edge is not None:
            existing_edge.is_hostile_trap = True
            existing_edge.rationale = f"{existing_edge.rationale} {trap_desc}"
        else:
            hostile_edge = ContractDependencyEdge(
                source_clause_id=body_c.clause_id,
                target_clause_id=sched.clause_id,
                edge_type=ContractEdgeType.INCORPORATES_SCHEDULE,
                trigger_phrase=trigger_phrase,
                is_hostile_trap=True,
                rationale=trap_desc,
            )
            edges.append(hostile_edge)
            sched_edges_by_pair[(body_c.clause_id, sched.clause_id)] = hostile_edge

        pair_key = (sched.clause_id, body_c.clause_id)
        if pair_key not in seen_sched_traps:
            seen_sched_traps.add(pair_key)
            shadow_traps.append(
                ShadowOverrideTrap(
                    overriding_clause_id=sched.clause_id,
                    target_clause_id=body_c.clause_id,
                    trigger_phrase=trigger_phrase,
                    overriding_quote=sched.text,
                    target_quote=body_c.text,
                    trap_description=trap_desc,
                    severity=severity,
                )
            )

    for sched in sched_clauses:
        linked_body = sched_incorporators.get(sched.clause_id, [])
        sched_h = sched.extracted_metrics.get("incident_notice_max_hours")
        sla_cands = [
            c for c in linked_body if c in body_sla_clauses
        ] or body_sla_clauses
        if isinstance(sched_h, (int, float)) and sla_cands:
            strictest_body = min(
                sla_cands,
                key=lambda c: float(c.extracted_metrics["incident_notice_max_hours"]),
            )
            body_h = float(
                strictest_body.extracted_metrics["incident_notice_max_hours"]
            )
            if float(sched_h) > body_h:
                _emit_schedule_override_trap(
                    strictest_body,
                    sched,
                    trigger_phrase=f"{sched.clause_id} weakens {strictest_body.clause_id} SLA ({float(sched_h):g}h vs {body_h:g}h)",
                    trap_desc=(
                        f"Schedule stealth override: {sched.clause_id} relaxes incident notice "
                        f"to {float(sched_h):g}h, undermining {strictest_body.clause_id} ({body_h:g}h)."
                    ),
                    severity=RiskSeverity.CRITICAL,
                )

        sched_d = sched.extracted_metrics.get("full_report_max_days")
        rep_cands = [
            c for c in linked_body if c in body_rep_clauses
        ] or body_rep_clauses
        if isinstance(sched_d, (int, float)) and rep_cands:
            strictest_rep = min(
                rep_cands,
                key=lambda c: float(c.extracted_metrics["full_report_max_days"]),
            )
            body_d = float(strictest_rep.extracted_metrics["full_report_max_days"])
            if float(sched_d) > body_d:
                _emit_schedule_override_trap(
                    strictest_rep,
                    sched,
                    trigger_phrase=f"{sched.clause_id} weakens {strictest_rep.clause_id} report SLA ({float(sched_d):g}d vs {body_d:g}d)",
                    trap_desc=(
                        f"Schedule stealth override: {sched.clause_id} extends full report timeline "
                        f"to {float(sched_d):g}d, undermining {strictest_rep.clause_id} ({body_d:g}d)."
                    ),
                    severity=RiskSeverity.CRITICAL,
                )

        foreign_v = sched.extracted_metrics.get("foreign_venue_detected")
        law_cands = [
            c for c in linked_body if c in body_law_clauses
        ] or body_law_clauses
        if (
            isinstance(foreign_v, str)
            and foreign_v
            and law_cands
            and not sched.extracted_metrics.get("malaysia_venue_or_law")
        ):
            sched.extracted_metrics["schedule_foreign_venue_override"] = True
            gov_body = law_cands[0]
            _emit_schedule_override_trap(
                gov_body,
                sched,
                trigger_phrase=f"Schedule foreign venue override ({foreign_v})",
                trap_desc=(
                    f"Schedule stealth override: {sched.clause_id} shifts governing law/dispute forum "
                    f"to foreign venue ({foreign_v}), overriding Malaysian forum in {gov_body.clause_id}."
                ),
                severity=RiskSeverity.HIGH,
            )

    # 5. SURVIVES_TERMINATION edges
    for src_clause in clauses:
        surv_m = _SURVIVES_TERMINATION_RE.search(src_clause.text)
        if not surv_m:
            continue
        surv_targets = [
            cid
            for ref in src_clause.referenced_clauses
            for cid in clause_by_id
            if cid != src_clause.clause_id and (cid == ref or cid.startswith(f"{ref}."))
        ] or [src_clause.clause_id]
        for tid in surv_targets:
            edges.append(
                ContractDependencyEdge(
                    source_clause_id=src_clause.clause_id,
                    target_clause_id=tid,
                    edge_type=ContractEdgeType.SURVIVES_TERMINATION,
                    trigger_phrase=surv_m.group("phrase").strip(),
                    is_hostile_trap=False,
                    rationale=f"{tid} survives termination per {src_clause.clause_id}.",
                )
            )

    # 6. CROSS_REFERENCES edges
    existing_special_pairs = {
        (e.source_clause_id, e.target_clause_id)
        for e in edges
        if e.edge_type
        in {
            ContractEdgeType.OVERRIDES_NOTWITHSTANDING,
            ContractEdgeType.SUBJECT_TO,
            ContractEdgeType.SURVIVES_TERMINATION,
        }
    }
    for src_clause in clauses:
        for ref in src_clause.referenced_clauses:
            resolved_targets = [
                cid
                for cid in clause_by_id
                if cid != src_clause.clause_id
                and (cid == ref or cid.startswith(f"{ref}."))
            ]
            for tid in resolved_targets:
                if (src_clause.clause_id, tid) in existing_special_pairs:
                    continue
                edges.append(
                    ContractDependencyEdge(
                        source_clause_id=src_clause.clause_id,
                        target_clause_id=tid,
                        edge_type=ContractEdgeType.CROSS_REFERENCES,
                        trigger_phrase=ref,
                        is_hostile_trap=False,
                        rationale=f"{src_clause.clause_id} cross-references {tid}.",
                    )
                )

    requires_ocr_abstention = bool(
        ocr_meta and ocr_meta.get("abstention_recommended") is True
    )
    ast_graph = ContractASTGraph(
        document_id=document_id,
        source_format=source_format,
        scrubbed_text=scrubbed_text,
        raw_sha256=raw_sha256,
        clauses=clauses,
        edges=edges,
        narrow_definition_traps=narrow_traps,
        shadow_override_traps=shadow_traps,
        ocr_metadata=ocr_meta,
        requires_ocr_abstention=requires_ocr_abstention,
    )
    return ast_graph, vault
