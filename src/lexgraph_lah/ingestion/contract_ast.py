import importlib
import io
import os
import re
import shutil
import subprocess
import tempfile
import threading
import zipfile
import zlib
from dataclasses import dataclass
from typing import Any, Literal, Protocol
from xml.etree import ElementTree as ET

from pydantic import BaseModel, Field

from lexgraph_lah.config import settings
from lexgraph_lah.core import rules as _rl
from lexgraph_lah.core.text_files import decode_text_file
from lexgraph_lah.ingestion.business_facts import business_facts, contract_topics
from lexgraph_lah.ingestion.clause_context import in_context, topics_with
from lexgraph_lah.ingestion.clause_facts import (
    clause_metrics,
    is_protective,
    overrides_and_weakens,
    overrides_protection,
    protections,
)
from lexgraph_lah.ingestion.clause_split import ClauseSpan, split_clauses
from lexgraph_lah.ingestion.deadlines import (
    extract_numeric_sla_from_text,
)
from lexgraph_lah.ingestion.docx_numbers import WordNumbers
from lexgraph_lah.ingestion.text_canonicalizer import (
    canonicalize_legal_text,
    is_malay,
)
from lexgraph_lah.middleware.pii_scrubber import ReversiblePIIVault
from lexgraph_lah.schemas import domain as _d

_W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_MOD_RES = dict(
    _rl.compile_regex_dsl(
        r"""
clause_ref|\b(?:SEC-|Clause\s+|Section\s+|Klausa\s+|Seksyen\s+)(\d+(?:\.\d+)*)\b
definition|["\u201c](?P<term>[A-Za-z][A-Za-z0-9\s\-]{2,45})["\u201d]\s+(?:means|shall\s+mean|refers\s+to|bermaksud|adalah\s+ditakrifkan\s+sebagai)
override|(?P<phrase>notwithstanding\s+anything\s+to\s+the\s+contrary(?:\s+in\s+(?:clause|section|this\s+agreement)[^.,;]*)?|notwithstanding\s+(?:clause|section|sec-|klausa|seksyen)\s+[\d.]+|walau\s+apa\s+pun\s+yang\s+terkandung\s+dalam\s+(?:klausa|seksyen|perjanjian)\s*[\d.]*|walau\s+apa\s+pun\s+peruntukan\s+lain)
subject_to|(?P<phrase>(?:subject\s+to|tertakluk\s+kepada)\s+(?:Clause|Section|SEC-|Klausa|Seksyen)\s*(?P<num>\d+(?:\.\d+)*))
sched_hdr|\b(?P<kind>Schedule|Appendix|Annexure|Jadual|Lampiran)\s*(?P<code>[A-Z0-9]+(?:\.\d+)?)?\b
survives|(?P<phrase>survive(?:s)?\s+(?:any\s+|the\s+)?(?:termination|expiration|expiry)|continue\s+in\s+full\s+force\s+(?:after|following)\s+termination|kekal\s+berkuat\s+kuasa\s+(?:selepas|walaupun)\s+(?:penamatan|tamat)|terus\s+berkuat\s+kuasa\s+(?:selepas|walaupun)\s+penamatan)
venue_ctx|\b(?:governing\s+law|jurisdiction|arbitrat\w*|dispute(?:s)?|venue|seat|forum|courts?\s+of|laws?\s+of|construed\s+in\s+accordance|undang-undang|bidang\s+kuasa|timbang\s+tara|mahkamah)\b
my_venue|\b(?:laws?\s+of\s+malaysia|undang-undang\s+malaysia|kuala\s+lumpur|aiac|asian\s+international\s+arbitration|courts?\s+of\s+malaysia|high\s+court\s+of\s+malaya|mahkamah\s+malaysia)\b
for_venue|\b(siac|singapore\s+international\s+arbitration|singapore|lcia|london|icc\s+paris|international\s+chamber\s+of\s+commerce|paris|hkiac|hong\s+kong|new\s+york|delaware|england\s+and\s+wales|english\s+law|tokyo)\b
for_neg|\b(?:not|rather\s+than|instead\s+of)\s+(?:siac|singapore|lcia|london|hong\s+kong|new\s+york)\b
"""
    )
)
_extract_rm_amounts = _rl.extract_rm_amounts
_AUDIT_ACCESS_RE = re.compile(
    r"\b(?:(?:bnm\s+|nacsa\s+)audit|audit\s+access|hak\s+audit)"
)
_NARROW_DEF_RULES = tuple(
    (tuple(tk.split(",")), tuple(rk.split(",")), msg, wording)
    for tk, rk, msg, wording in _rl.parse_dsl_rows(
        """
security incident,insiden keselamatan,breach|excluding,shall not include,only if confirmed,proven malice,tidak termasuk,kecuali,exceeding 48 hours,confirmed exfiltration,without unauthorized,dikecualikan,mengecualikan|Narrow definition of '{t}' excludes statutory breach/incident triggers mandated by Act 709 s. 12B and Act 854 s. 23.|"{t}" includes any actual or suspected breach, loss or misuse of, or unauthorised access to, personal data, and any cyber security incident affecting the systems used to provide the services. | BM: "{t}" termasuk apa-apa pelanggaran, kehilangan atau penyalahgunaan data peribadi atau akses tanpa kebenaran kepadanya, sama ada berlaku atau disyaki, dan apa-apa insiden keselamatan siber yang menjejaskan sistem yang digunakan untuk menyediakan perkhidmatan.
personal data,data peribadi|excluding business,excluding ip,excluding metadata,shall not include nric,tidak termasuk|Narrow definition of '{t}' carves out personal data categories protected under Act 709 Section 4.|"{t}" has the meaning given to "personal data" in Section 4 of the Personal Data Protection Act 2010, and includes sensitive personal data. | BM: "{t}" mempunyai maksud "data peribadi" dalam Seksyen 4 Akta Perlindungan Data Peribadi 2010, dan termasuk data peribadi sensitif.
sub-processor,subprocessor,sub-pemproses|excluding affiliates,excluding cloud,tidak termasuk|Narrow definition of '{t}' leaves out cloud or affiliate processors, which Act 709 s. 5(1A) binds directly.|"{t}" means any person, including an affiliate or a cloud service provider, that processes personal data on behalf of the data processor in connection with this Agreement. | BM: "{t}" bermaksud mana-mana orang, termasuk syarikat gabungan atau penyedia perkhidmatan awan, yang memproses data peribadi bagi pihak pemproses data berhubung dengan Perjanjian ini.
""",
        4,
    )
)
_SKIP_RAW = (
    "del moveFrom delText rPr pPr sectPr tblPr tblGrid trPr tcPr rPrChange "
    "pPrChange tblPrChange trPrChange tcPrChange sectPrChange proofErr "
    "bookmarkStart bookmarkEnd commentRangeStart commentRangeEnd commentReference "
    "moveFromRangeStart moveFromRangeEnd moveToRangeStart moveToRangeEnd"
)
_SKIP_DOCX_SUBTREES = frozenset(f"{_W_NS}{t}" for t in _SKIP_RAW.split())


@dataclass(slots=True)
class DocxTableBlock:
    page_number: int
    heading: str
    schedule_code: str
    rows: list[list[str]]
    serialized_text: str


class OCRPageResult(BaseModel):
    page_number: int = Field(..., ge=1)
    text: str = ""
    provider: str = "none"
    confidence: float = 0.0
    requires_ocr: bool = True


class OCRAdapter(Protocol):
    provider_name: str

    def extract_pages(
        self, pdf_bytes: bytes, page_numbers: list[int]
    ) -> list[OCRPageResult]: ...


def _ocr_pages(
    pns: list[int],
    prov: str,
    txt: str = "",
    conf: float = 0.0,
    first_only: bool = False,
) -> list[OCRPageResult]:
    return [
        OCRPageResult(
            page_number=p,
            text=txt if (not first_only or i == 0) else "",
            provider=prov,
            confidence=conf if (txt and (not first_only or i == 0)) else 0.0,
            requires_ocr=True,
        )
        for i, p in enumerate(pns)
    ]


class NullOCRAdapter:
    provider_name: str = "none"

    def extract_pages(
        self, pdf_bytes: bytes, page_numbers: list[int]
    ) -> list[OCRPageResult]:
        return _ocr_pages(page_numbers, "none")


class TesseractOCRAdapter:
    provider_name: str = "tesseract"

    def extract_pages(
        self, pdf_bytes: bytes, page_numbers: list[int]
    ) -> list[OCRPageResult]:
        if (tb := shutil.which("tesseract")) is None:
            return _ocr_pages(page_numbers, "tesseract")
        try:
            pytess, fitz, pil = (
                importlib.import_module("pytesseract"),
                importlib.import_module("fitz"),
                importlib.import_module("PIL.Image"),
            )
            doc = fitz.open(stream=pdf_bytes, filetype="pdf")
            return [
                OCRPageResult(
                    page_number=p,
                    text=(
                        t := str(
                            pytess.image_to_string(
                                pil.open(
                                    io.BytesIO(
                                        doc[max(0, min(len(doc) - 1, p - 1))]
                                        .get_pixmap(dpi=200)
                                        .tobytes("png")
                                    )
                                ),
                                lang="eng+msa",
                            )
                        ).strip()
                    ),
                    provider="tesseract",
                    confidence=0.85 if t else 0.0,
                    requires_ocr=True,
                )
                for p in page_numbers
            ]
        except (
            ImportError,
            RuntimeError,
            ValueError,
            OSError,
            subprocess.SubprocessError,
        ):
            with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
                tmp.write(pdf_bytes)
                tp = tmp.name
            try:
                pr = subprocess.run(
                    [tb, tp, "stdout"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                t = pr.stdout.strip() if pr.returncode == 0 else ""
            except (OSError, subprocess.SubprocessError):
                t = ""
            finally:
                if os.path.exists(tp):
                    os.unlink(tp)
            return _ocr_pages(page_numbers, "tesseract", t, 0.75, first_only=True)


class GeminiVisionOCRAdapter:
    provider_name: str = "gemini_vision"

    def extract_pages(
        self, pdf_bytes: bytes, page_numbers: list[int]
    ) -> list[OCRPageResult]:
        ak = settings.gemini_api_key.strip()
        if ak in {"mock-key-for-ci", "mock-ci-key-zero-cost", "your_key_here", ""}:
            return _ocr_pages(page_numbers, "gemini_vision")
        try:
            gm, tm = (
                importlib.import_module("google.genai"),
                importlib.import_module("google.genai.types"),
            )
            resp = gm.Client(api_key=ak).models.generate_content(
                model=settings.model_name,
                contents=[
                    tm.Part.from_bytes(data=pdf_bytes, mime_type="application/pdf"),
                    f"Transcribe all visible contractual text from pages {page_numbers} verbatim without summarizing.",
                ],
            )
            return _ocr_pages(
                page_numbers,
                "gemini_vision",
                str(getattr(resp, "text", "") or "").strip(),
                0.90,
                first_only=True,
            )
        except (ImportError, RuntimeError, ValueError, OSError):
            return _ocr_pages(page_numbers, "gemini_vision")


def get_ocr_adapter(provider_name: str | None = None) -> OCRAdapter:
    nm = (provider_name or settings.ocr_provider or "none").strip().lower()
    return (
        TesseractOCRAdapter()
        if nm == "tesseract"
        else GeminiVisionOCRAdapter()
        if nm == "gemini_vision"
        else NullOCRAdapter()
    )


def _has_kw(low: str, raw: str) -> bool:
    return _rl.has_any(low, raw.split("|"))


def _extract_paragraph_text(para: ET.Element) -> str:
    texts: list[str] = []

    def _w(n: ET.Element) -> None:
        if n.tag in _SKIP_DOCX_SUBTREES:
            return
        if n.tag == f"{_W_NS}t":
            if n.text:
                texts.append(n.text)
        elif n.tag in {f"{_W_NS}tab", f"{_W_NS}br", f"{_W_NS}cr"}:
            texts.append(" ")
        elif n.tag == f"{_W_NS}noBreakHyphen":
            texts.append("-")
        else:
            for c in n:
                _w(c)

    for c in para:
        _w(c)
    return re.sub(r"[ \t]{2,}", " ", "".join(texts)).strip()


def _iter_ooxml_block_elements(c: ET.Element) -> list[ET.Element]:
    out: list[ET.Element] = []
    for ch in c:
        if ch.tag in {f"{_W_NS}p", f"{_W_NS}tbl"}:
            out.append(ch)
        elif ch.tag in {f"{_W_NS}sdt", f"{_W_NS}sdtContent"}:
            sub = ch.find(f"{_W_NS}sdtContent") if ch.tag == f"{_W_NS}sdt" else None
            out.extend(_iter_ooxml_block_elements(sub if sub is not None else ch))
    return out


def _extract_table_rows(tbl: ET.Element) -> list[list[str]]:
    def _ct(tc: ET.Element) -> str:
        ps = [
            _extract_paragraph_text(b)
            if b.tag == f"{_W_NS}p"
            else " ".join(
                rt
                for r in _extract_table_rows(b)
                if (rt := " | ".join(x for x in r if x))
            )
            for b in _iter_ooxml_block_elements(tc)
            if b.tag in {f"{_W_NS}p", f"{_W_NS}tbl"}
        ]
        return " ".join(p for p in ps if p).strip()

    return [
        cs
        for tr in tbl.findall(f"{_W_NS}tr")
        if any(cs := [_ct(tc) for tc in tr.findall(f"{_W_NS}tc")])
    ]


def extract_docx_structured(
    data: bytes,
) -> tuple[list[tuple[int, str]], list[DocxTableBlock]]:
    from lexgraph_lah.security.doc_firewall import validate_zip_archive_safety

    validate_zip_archive_safety(data)
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        if "word/document.xml" not in zf.namelist():
            raise ValueError("Invalid .docx archive: missing word/document.xml")
        root = ET.fromstring(zf.read("word/document.xml"))
        numbers = WordNumbers(zf)
    body, paras, tbls, pno, lp, tc = (
        root.find(f"{_W_NS}body"),
        list[tuple[int, str]](),
        list[DocxTableBlock](),
        1,
        "",
        0,
    )
    for ch in _iter_ooxml_block_elements(body if body is not None else root):
        if ch.tag == f"{_W_NS}p":
            if (
                ch.find(f".//{_W_NS}br[@{_W_NS}type='page']") is not None
                or ch.find(f".//{_W_NS}lastRenderedPageBreak") is not None
            ):
                pno += 1
            j, taken_out = (
                _extract_paragraph_text(ch),
                f"{_W_NS}pPr/{_W_NS}rPr/{_W_NS}del",
            )
            number = numbers.next(ch) if j or ch.find(taken_out) is None else ""
            if j:
                shown = f"{number} {j}" if number else j
                paras.append((pno, shown))
                lp = shown if number[:1].isalpha() else j  # "Schedule 1", not "1."
        elif ch.tag == f"{_W_NS}tbl" and (rows := _extract_table_rows(ch)):
            tc += 1
            for cell_paragraph in ch.iter(f"{_W_NS}p"):
                numbers.next(cell_paragraph)
            hm = _MOD_RES["sched_hdr"].match(lp)
            sm = (
                hm
                or _MOD_RES["sched_hdr"].search(rows[0][0] if rows[0] else "")
                or _MOD_RES["sched_hdr"].search(lp)
            )
            sc, hd = (
                (
                    f"SCHED-{sm.group('kind').upper()}-{(sm.group('code') or str(tc)).upper()}",
                    lp[:80] if hm else sm.group(0).strip(),
                )
                if sm
                else (f"SCHED-{tc}", f"Schedule Table {tc}")
            )
            ser = f"{hd}: " + "; ".join(" | ".join(c for c in r if c) for r in rows)
            paras.append((pno, ser))
            tbls.append(DocxTableBlock(pno, hd, sc, rows, ser))
    return paras, tbls


def extract_text_from_docx_bytes(data: bytes) -> list[tuple[int, str]]:
    return extract_docx_structured(data)[0]


def _dec_pdf(lit: str) -> str:
    return (
        lit.replace(r"\(", "(")
        .replace(r"\)", ")")
        .replace(r"\\", "\\")
        .replace(r"\n", "\n")
        .replace(r"\r", " ")
        .replace(r"\t", " ")
    )


def extract_text_from_pdf_bytes(data: bytes) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.DOTALL):
        ch = match.group(1)
        try:
            ts = zlib.decompress(ch).decode("latin-1", errors="ignore")
        except zlib.error:
            ts = ch.decode("latin-1", errors="ignore")
        ps = [
            _dec_pdf(m.group(1))
            for m in re.finditer(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj", ts)
        ] + [
            inn
            for arr in re.finditer(r"\[(.*?)\]\s*TJ", ts, re.DOTALL)
            if (
                inn := "".join(
                    _dec_pdf(m.group(1))
                    for m in re.finditer(
                        r"\(([^()\\]*(?:\\.[^()\\]*)*)\)", arr.group(1)
                    )
                )
            )
        ]
        if comb := " ".join(p.strip() for p in ps if p.strip()):
            out.append((len(out) + 1, comb))
    if out:
        return out
    if re.search(rb"\b\d+\s+\d+\s+obj\b|stream\b|/Subtype\s*/Image|/XObject\b", data):
        return [(1, "")]
    lns = [
        ln.strip()
        for ln in data.decode("utf-8", errors="ignore").splitlines()
        if ln.strip()
        and not ln.startswith(
            ("%PDF", "%%EOF", "obj", "endobj", "xref", "trailer", "startxref")
        )
    ]
    return [(1, "\n".join(lns))] if lns else [(1, "")]


def detect_low_text_pdf_pages(
    data: bytes, extracted_pages: list[tuple[int, str]], min_chars_per_page: int = 25
) -> list[int]:
    if not extracted_pages:
        return [1]
    if low := [p for p, t in extracted_pages if len(t.strip()) < min_chars_per_page]:
        return low
    return (
        [p for p, _ in extracted_pages]
        if re.search(rb"/Subtype\s*/Image|/XObject|Do\b", data)
        and sum(len(t.strip()) for _, t in extracted_pages) < min_chars_per_page
        else []
    )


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
    if file_bytes is not None:
        fn = (filename or "").lower()
        if file_bytes[:2] == b"PK":
            ps, ts = extract_docx_structured(file_bytes)
            return "docx", ps, "\n".join(p for _, p in ps), ts, None
        if fn.endswith(".pdf") or file_bytes.startswith(b"%PDF"):
            ps = extract_text_from_pdf_bytes(file_bytes)
            lp, om = detect_low_text_pdf_pages(file_bytes, ps), None
            if lp:
                ad = ocr_adapter or get_ocr_adapter()
                obp = {
                    r.page_number: r.text.strip()
                    for r in ad.extract_pages(file_bytes, lp)
                    if r.text.strip()
                }
                if obp:
                    seen, mrg = set[int](), list[tuple[int, str]]()
                    for pno, ex in ps:
                        seen.add(pno)
                        if c := "\n".join(
                            t for t in (ex.strip(), obp.get(pno, "")) if t
                        ).strip():
                            mrg.append((pno, c))
                    mrg.extend(
                        (p, t) for p, t in sorted(obp.items()) if p not in seen and t
                    )
                    ps = mrg or ps
                    om = {
                        "provider": ad.provider_name,
                        "low_text_pages": lp,
                        "ocr_applied": True,
                        "abstention_recommended": False,
                        "pages_recovered": sorted(obp),
                    }
                else:
                    om = {
                        "provider": ad.provider_name,
                        "low_text_pages": lp,
                        "ocr_applied": False,
                        "abstention_recommended": True,
                        "reason": f"Low-text/scanned PDF page(s) {lp} detected with OCR_PROVIDER={ad.provider_name}; deterministic abstention recommended.",
                    }
            return "pdf", ps, "\n".join(p for _, p in ps), [], om
        dec = decode_text_file(file_bytes)
        if fn.endswith(".docx"):
            raise ValueError("Malformed or invalid ZIP/OOXML archive.")
        return (
            "text",
            [(1, ln.strip()) for ln in dec.splitlines() if ln.strip()],
            dec,
            [],
            None,
        )
    txt = raw_text or ""
    return (
        "text",
        [(1, ln.strip()) for ln in txt.splitlines() if ln.strip()],
        txt,
        [],
        None,
    )


def _segment_scrubbed_text(
    scrubbed_text: str, page_paragraphs: list[tuple[int, str]]
) -> list[tuple[ClauseSpan, str, int, int]]:
    """Returns (clause, its text, page, position) for each clause."""
    pages, cur = list[tuple[int, int, int]](), 0
    for page, para in page_paragraphs:
        if (i := scrubbed_text.find(para[:40], cur)) != -1:
            cur = min(len(scrubbed_text), i + len(para))
            pages.append((i, cur, page))
    return [
        (
            clause,
            scrubbed_text[clause.start : clause.end],
            next((page for s, e, page in pages if s <= clause.start <= e), 1),
            position,
        )
        for position, clause in enumerate(split_clauses(scrubbed_text))
    ]


def _heading_of(clause: str) -> str:
    """The first words of a clause, up to its first colon or the end of its title."""
    line = clause.strip().split("\n", 1)[0]
    if ":" in line[:120] or not re.match(r"[\d.]+[.)]?\s", line):
        return clause.split(":", 1)[0].strip() if ":" in clause else clause[:60]
    title = re.match(r"[\d.]+[.)]?\s+[^.;]{3,70}(?=[.;]|$)", line)
    return title[0] if title else line[:60]


def narrowed_term(term: str, text: str) -> tuple[str, str] | None:
    """What is wrong with a definition that leaves out something the law covers.

    Returns the problem and a definition to use instead ("<English> | BM: <Malay>").
    """
    about, low = term.lower(), text.lower()
    return next(
        (
            (problem.format(t=term), wording.format(t=term))
            for terms, narrowing, problem, wording in _NARROW_DEF_RULES
            if _rl.has_any(about, terms) and _rl.has_any(low, narrowing)
        ),
        None,
    )


def extract_clause_metrics(
    clause_text: str,
    table_rows: list[list[str]] | None = None,
    *,
    topics: frozenset[str] = frozenset(),
    context: str = "",
) -> dict[str, float | str | bool]:
    """What a clause says, as facts the rules can test.

    `topics` is what the contract around the clause is about, `context` the heading it stands under.
    """
    m = clause_metrics(in_context(clause_text, context))
    low = canonicalize_legal_text(clause_text).lower()
    if "regulator_audit_access" not in m and _AUDIT_ACCESS_RE.search(low):
        m["regulator_audit_access"] = True
    m.update(
        business_facts(clause_text, table_rows, topics=topics_with(topics, context))
    )
    if _MOD_RES["venue_ctx"].search(low):
        if _MOD_RES["my_venue"].search(low):
            m["malaysia_venue_or_law"] = True
        if (fm := _MOD_RES["for_venue"].search(low)) and not _MOD_RES["for_neg"].search(
            low
        ):
            m["foreign_venue_detected"] = fm.group(1).upper()
    return m


def _make_clause_node(
    doc_id: str,
    cid: str,
    heading: str,
    stype: Literal[
        "DEFINITION", "OPERATIVE", "PRIORITY_OVERRIDE", "SCHEDULE", "GENERAL"
    ],
    txt: str,
    pidx: int,
    page: int,
    cit_sfx: str,
    lang: str,
    s: int,
    e: int,
    dterms: list[str],
    refs: list[str],
    trows: list[list[str]] | None = None,
    *,
    topics: frozenset[str],
    context: str = "",
) -> _d.ContractClauseNode:
    return _d.ContractClauseNode(
        clause_id=cid,
        heading=heading[:80],
        section_type=stype,
        text=txt,
        context=context,
        paragraph_idx=pidx,
        pdf_page=max(1, page),
        start_char=max(0, s),
        end_char=max(1, e),
        source_span=_d.SourceSpan(
            span_id=f"AST-{doc_id}-{cid}",
            doc_id=doc_id,
            source_uri=f"contract://{doc_id}/{cid}",
            act_number=doc_id,
            section_id=cid,
            canonical_citation=f"{doc_id} {cid} ({cit_sfx})",
            language=lang,
            pdf_page=max(1, page),
            start_char=max(0, s),
            end_char=max(1, e),
            content_sha256=_rl.sha256_hex(txt),
            text=txt,
        ),
        defined_terms=dterms,
        referenced_clauses=refs,
        extracted_metrics=extract_clause_metrics(
            txt, trows, topics=topics, context=context
        ),
        table_rows=trows or [],
    )


_AST_CACHE_LOCK = threading.RLock()
_AST_TEXT_CACHE: dict[
    tuple[str, str, Literal["vault", "legacy"]],
    tuple[_d.ContractASTGraph, dict[str, str]],
] = {}


def _clone_ast(g: _d.ContractASTGraph) -> _d.ContractASTGraph:
    return _d.ContractASTGraph.model_construct(
        document_id=g.document_id,
        source_format=g.source_format,
        scrubbed_text=g.scrubbed_text,
        raw_sha256=g.raw_sha256,
        clauses=list(g.clauses),
        edges=list(g.edges),
        narrow_definition_traps=list(g.narrow_definition_traps),
        shadow_override_traps=list(g.shadow_override_traps),
        ocr_metadata=dict(g.ocr_metadata) if g.ocr_metadata is not None else None,
        requires_ocr_abstention=g.requires_ocr_abstention,
    )


def build_contract_ast(
    document_id: str,
    raw_text: str | None = None,
    file_bytes: bytes | None = None,
    filename: str | None = None,
    token_style: Literal["vault", "legacy"] = "vault",
    *,
    ocr_adapter: OCRAdapter | None = None,
) -> tuple[_d.ContractASTGraph, ReversiblePIIVault]:
    """Ingests `.docx`/`.pdf`/text, scrubs PII, segments clauses/tables, and detects AST traps."""
    ack: tuple[str, str, Literal["vault", "legacy"]] | None = (
        (document_id, raw_text, token_style)
        if file_bytes is None and ocr_adapter is None and raw_text is not None
        else None
    )
    if ack is not None:
        with _AST_CACHE_LOCK:
            if (ahit := _AST_TEXT_CACHE.get(ack)) is not None:
                return _clone_ast(ahit[0]), ReversiblePIIVault(
                    initial_mapping=ahit[1], token_style=token_style
                )
    fmt, pparas, full_t, dtbls, ometa = extract_contract_paragraphs(
        raw_text=raw_text,
        file_bytes=file_bytes,
        filename=filename,
        ocr_adapter=ocr_adapter,
    )
    raw_sha = _rl.sha256_hex(full_t)
    vault = ReversiblePIIVault(token_style=token_style)
    scr, _ = vault.scrub(full_t)
    clauses, thds = list[_d.ContractClauseNode](), [t.heading.strip() for t in dtbls]
    topics = contract_topics(scr)
    for (cid, s_off, ec, ctx), seg, pno, pidx in _segment_scrubbed_text(scr, pparas):
        fl = _heading_of(seg)
        fll = fl.lower()
        st: Literal[
            "DEFINITION", "OPERATIVE", "PRIORITY_OVERRIDE", "SCHEDULE", "GENERAL"
        ] = (
            "DEFINITION"
            if (
                _MOD_RES["definition"].search(seg)
                or "definition" in fll
                or "definisi" in fll
            )
            else "PRIORITY_OVERRIDE"
            if _MOD_RES["override"].search(seg)
            else "SCHEDULE"
            if _MOD_RES["sched_hdr"].match(fl)
            else "GENERAL"
            if "preamble" in fll
            else "OPERATIVE"
        )
        if (
            st == "SCHEDULE"
            and thds
            and any(
                seg.strip()[:80] == h or seg.strip().startswith(f"{h}: ") for h in thds
            )
        ):
            continue
        refs = list(
            dict.fromkeys(
                r
                for m in _MOD_RES["clause_ref"].finditer(seg)
                if (r := f"SEC-{m.group(1)}") != cid
            )
        )
        clauses.append(
            _make_clause_node(
                document_id,
                cid,
                fl,
                st,
                seg,
                pidx,
                pno,
                f"p.{pno}, para {pidx}",
                "ms" if is_malay(seg) else "en",
                s_off,
                ec,
                [m.group("term").strip() for m in _MOD_RES["definition"].finditer(seg)],
                refs,
                topics=topics,
                context=ctx,
            )
        )
    s_by_id = {c.clause_id: c for c in clauses if c.section_type == "SCHEDULE"}
    seen_c = {c.clause_id for c in clauses}
    for ti, tbl in enumerate(dtbls, 1):
        sr = [[vault.scrub(c)[0] for c in r] for r in tbl.rows]
        stxt, _ = vault.scrub(tbl.serialized_text)
        sid = (
            f"{tbl.schedule_code}-{ti}"
            if tbl.schedule_code in seen_c
            else tbl.schedule_code
        )
        seen_c.add(sid)
        ts = max(0, scr.find(stxt[:30]))
        s_by_id[sid] = sn = _make_clause_node(
            document_id,
            sid,
            tbl.heading,
            "SCHEDULE",
            stxt,
            len(clauses),
            tbl.page_number,
            f"p.{tbl.page_number}, table {ti}",
            "ms" if is_malay(stxt) else "en",
            ts,
            max(ts + 1, ts + len(stxt)),
            [],
            [],
            sr,
            topics=topics,
        )
        clauses.append(sn)
    c_by_id = {c.clause_id: c for c in clauses}
    edges, ntraps, strps = (
        list[_d.ContractDependencyEdge](),
        list[_d.NarrowDefinitionTrap](),
        list[_d.ShadowOverrideTrap](),
    )

    def _ae(
        s: str, d: str, et: _d.ContractEdgeType, tr: str, ho: bool, rat: str
    ) -> _d.ContractDependencyEdge:
        edges.append(
            e := _d.ContractDependencyEdge(
                source_clause_id=s,
                target_clause_id=d,
                edge_type=et,
                trigger_phrase=tr,
                is_hostile_trap=ho,
                rationale=rat,
            )
        )
        return e

    def _pt(src: str, refs: list[str]) -> list[str]:
        return [
            cid
            for r in refs
            for cid in c_by_id
            if cid != src and (cid == r or cid.startswith((f"{r}.", f"{r}-p")))
        ]

    for dc in clauses:
        for term in dc.defined_terms:
            tre = re.compile(rf"\b{re.escape(term.lower())}\b")
            narrowed = narrowed_term(term, dc.text)
            cd = narrowed[0] if narrowed else None
            tids = [
                oc.clause_id
                for oc in clauses
                if oc.clause_id != dc.clause_id and tre.search(oc.text.lower())
            ]
            for tid in tids:
                _ae(
                    dc.clause_id,
                    tid,
                    _d.ContractEdgeType.DEFINES_TERM,
                    f'"{term}"',
                    cd is not None,
                    cd or f"Defined term '{term}' governs {tid}.",
                )
            if cd:
                ntraps.append(
                    _d.NarrowDefinitionTrap(
                        term_name=term,
                        definition_clause_id=dc.clause_id,
                        target_clause_ids=tids,
                        contract_definition=dc.text,
                        statutory_conflict=cd,
                        severity=_d.RiskSeverity.HIGH,
                    )
                )
    for sc in clauses:
        if not (om := _MOD_RES["override"].search(sc.text)):
            continue
        trig = om.group("phrase").strip()
        tgts = _pt(
            sc.clause_id,
            [f"SEC-{m.group(1)}" for m in _MOD_RES["clause_ref"].finditer(sc.text)],
        )
        nh_ov, _ = extract_numeric_sla_from_text(sc.text)
        abroad = bool(sc.extracted_metrics.get("foreign_venue_detected"))
        # A deadline in the overriding clause replaces the one it overrides.
        late = nh_ov is not None and nh_ov > 72.0
        weakens = overrides_and_weakens(sc.text)
        if not tgts and _has_kw(
            trig.lower(), "anything to the contrary|peruntukan lain|perjanjian"
        ):
            # It overrides the whole agreement: only what it is about counts.
            weakens = overrides_protection(sc.text)
            late = late and "incident_notice_max_hours" in sc.extracted_metrics
            tgts = [
                oc.clause_id
                for oc in clauses
                if oc.clause_id != sc.clause_id
                and (
                    protections(in_context(oc.text, oc.context))
                    or (abroad and oc.extracted_metrics.get("malaysia_venue_or_law"))
                )
            ]
        for tid in dict.fromkeys(tgts):
            if tid in c_by_id:
                target = c_by_id[tid]
                ho = (
                    (weakens and is_protective(in_context(target.text, target.context)))
                    or (
                        late and "incident_notice_max_hours" in target.extracted_metrics
                    )
                    or (
                        abroad
                        and bool(target.extracted_metrics.get("malaysia_venue_or_law"))
                    )
                )
                _ae(
                    sc.clause_id,
                    tid,
                    _d.ContractEdgeType.OVERRIDES_NOTWITHSTANDING,
                    trig,
                    ho,
                    f"{sc.clause_id} uses '{trig}' to override {tid}.",
                )
                if ho:
                    strps.append(
                        _d.ShadowOverrideTrap(
                            overriding_clause_id=sc.clause_id,
                            target_clause_id=tid,
                            trigger_phrase=trig,
                            overriding_quote=sc.text,
                            target_quote=c_by_id[tid].text,
                            trap_description=f"Shadow override trap: {sc.clause_id} ('{trig}') subordinates/hollows out compliance protections in {tid}.",
                            severity=_d.RiskSeverity.CRITICAL,
                        )
                    )
    for sc in clauses:
        for sm in _MOD_RES["subject_to"].finditer(sc.text):
            ph = sm.group("phrase").strip()
            for tid in _pt(sc.clause_id, [f"SEC-{sm.group('num')}"]):
                _ae(
                    sc.clause_id,
                    tid,
                    _d.ContractEdgeType.SUBJECT_TO,
                    ph,
                    False,
                    f"{sc.clause_id} is expressly '{ph}' ({tid}).",
                )
    body = [c for c in clauses if c.section_type != "SCHEDULE"]
    se_map, s_incs = (
        dict[tuple[str, str], _d.ContractDependencyEdge](),
        dict[str, list[_d.ContractClauseNode]](),
    )
    for sc in body:
        for sm in _MOD_RES["sched_hdr"].finditer(sc.text):
            k, cd = sm.group("kind").upper(), (sm.group("code") or "").upper()
            msids = [
                sid
                for sid, sn in s_by_id.items()
                if (cd and (cd in sid or cd in sn.heading.upper()))
                or (not cd and k in sid)
            ] or (
                [next(iter(s_by_id))]
                if s_by_id
                else [f"SCHED-{k}-{cd}" if cd else f"SCHED-{k}"]
            )
            for sid in msids:
                se_map[(sc.clause_id, sid)] = _ae(
                    sc.clause_id,
                    sid,
                    _d.ContractEdgeType.INCORPORATES_SCHEDULE,
                    sm.group(0).strip(),
                    False,
                    f"{sc.clause_id} incorporates {sid}.",
                )
                if sid in s_by_id:
                    s_incs.setdefault(sid, []).append(sc)
    seen_st = {(t.overriding_clause_id, t.target_clause_id) for t in strps}

    def _est(
        bc: _d.ContractClauseNode,
        sch: _d.ContractClauseNode,
        tr: str,
        desc: str,
        sev: _d.RiskSeverity,
    ) -> None:
        if (ex := se_map.get((bc.clause_id, sch.clause_id))) is not None:
            ex.is_hostile_trap, ex.rationale = True, f"{ex.rationale} {desc}"
        else:
            se_map[(bc.clause_id, sch.clause_id)] = _ae(
                bc.clause_id,
                sch.clause_id,
                _d.ContractEdgeType.INCORPORATES_SCHEDULE,
                tr,
                True,
                desc,
            )
        if (sch.clause_id, bc.clause_id) not in seen_st:
            seen_st.add((sch.clause_id, bc.clause_id))
            strps.append(
                _d.ShadowOverrideTrap(
                    overriding_clause_id=sch.clause_id,
                    target_clause_id=bc.clause_id,
                    trigger_phrase=tr,
                    overriding_quote=sch.text,
                    target_quote=bc.text,
                    trap_description=desc,
                    severity=sev,
                )
            )

    blaw = [c for c in body if c.extracted_metrics.get("malaysia_venue_or_law")]
    for sch in (c for c in clauses if c.section_type == "SCHEDULE"):
        lk = s_incs.get(sch.clause_id, [])
        for mk, u, noun in (
            ("incident_notice_max_hours", "h", "incident notice"),
            ("full_report_max_days", "d", "full report timeline"),
        ):
            bc_l = [
                c for c in body if isinstance(c.extracted_metrics.get(mk), (int, float))
            ]
            cds = [c for c in lk if c in bc_l] or bc_l
            sv = sch.extracted_metrics.get(mk)
            if isinstance(sv, (int, float)) and cds:
                sb = min(cds, key=lambda c: float(c.extracted_metrics[mk]))
                bv = float(sb.extracted_metrics[mk])
                if float(sv) > bv:
                    _est(
                        sb,
                        sch,
                        f"{sch.clause_id} weakens {sb.clause_id} {'SLA' if u == 'h' else 'report SLA'} ({float(sv):g}{u} vs {bv:g}{u})",
                        f"Schedule stealth override: {sch.clause_id} {'relaxes' if u == 'h' else 'extends'} {noun} to {float(sv):g}{u}, undermining {sb.clause_id} ({bv:g}{u}).",
                        _d.RiskSeverity.CRITICAL,
                    )
        fv, lc = (
            sch.extracted_metrics.get("foreign_venue_detected"),
            [c for c in lk if c in blaw] or blaw,
        )
        if (
            isinstance(fv, str)
            and fv
            and lc
            and not sch.extracted_metrics.get("malaysia_venue_or_law")
        ):
            sch.extracted_metrics["schedule_foreign_venue_override"] = True
            _est(
                lc[0],
                sch,
                f"Schedule foreign venue override ({fv})",
                f"Schedule stealth override: {sch.clause_id} shifts governing law/dispute forum to foreign venue ({fv}), overriding Malaysian forum in {lc[0].clause_id}.",
                _d.RiskSeverity.HIGH,
            )
    for sc in clauses:
        if surv_m := _MOD_RES["survives"].search(sc.text):
            for tid in _pt(sc.clause_id, sc.referenced_clauses) or [sc.clause_id]:
                _ae(
                    sc.clause_id,
                    tid,
                    _d.ContractEdgeType.SURVIVES_TERMINATION,
                    surv_m.group("phrase").strip(),
                    False,
                    f"{tid} survives termination per {sc.clause_id}.",
                )
    sp = {
        (e.source_clause_id, e.target_clause_id)
        for e in edges
        if e.edge_type
        in {
            _d.ContractEdgeType.OVERRIDES_NOTWITHSTANDING,
            _d.ContractEdgeType.SUBJECT_TO,
            _d.ContractEdgeType.SURVIVES_TERMINATION,
        }
    }
    for sc in clauses:
        for ref in sc.referenced_clauses:
            for tid in _pt(sc.clause_id, [ref]):
                if (sc.clause_id, tid) not in sp:
                    _ae(
                        sc.clause_id,
                        tid,
                        _d.ContractEdgeType.CROSS_REFERENCES,
                        ref,
                        False,
                        f"{sc.clause_id} cross-references {tid}.",
                    )
    ast_out = _d.ContractASTGraph(
        document_id=document_id,
        source_format=fmt,
        scrubbed_text=scr,
        raw_sha256=raw_sha,
        clauses=clauses,
        edges=edges,
        narrow_definition_traps=ntraps,
        shadow_override_traps=strps,
        ocr_metadata=ometa,
        requires_ocr_abstention=bool(
            ometa and ometa.get("abstention_recommended") is True
        ),
    )
    if ack is not None:
        with _AST_CACHE_LOCK:
            if len(_AST_TEXT_CACHE) >= 256:
                _AST_TEXT_CACHE.pop(next(iter(_AST_TEXT_CACHE)))
            _AST_TEXT_CACHE[ack] = (ast_out, vault.token_map)
        return _clone_ast(ast_out), vault
    return ast_out, vault
