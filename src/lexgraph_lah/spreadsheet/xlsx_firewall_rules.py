"""Security rules, XML parser & finding constructors for OpenXML .xlsx firewall."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from lxml import etree

from lexgraph_lah.config import settings
from lexgraph_lah.schemas.domain import DocumentSecurityFinding, RiskSeverity
from lexgraph_lah.security.doc_firewall import _safe_excerpt

SAFE_XML_PARSER = etree.XMLParser(
    resolve_entities=False,
    no_network=True,
    load_dtd=False,
    huge_tree=False,
)
MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"

_FORMULA_INJECT_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"^[=+@-]\s*(?:cmd|powershell|wscript|cscript|mshta|certutil)\s*[|!]",
            re.IGNORECASE,
        ),
        "DDE command-execution formula injection prefix detected.",
    ),
    (
        re.compile(r"^@[A-Za-z0-9_]+\([^)]*\)\s*\*\s*cmd", re.IGNORECASE),
        "CSV/Excel @-prefix DDE command injection detected.",
    ),
    (
        re.compile(
            r"(?:^|[=+\-*/(,\s])(?:_xlfn\.|_xlws\.)?(?:WEBSERVICE|IMPORTXML|FILTERXML|IMPORTDATA|IMPORTRANGE|RTD|REGISTER\.ID|CALL)\s*\(",
            re.IGNORECASE,
        ),
        "External network exfiltration formula (WEBSERVICE/IMPORTXML) quarantined.",
    ),
    (
        re.compile(
            r"HYPERLINK\s*\([^)]*(?:https?://|ftp://|\\\\)[^)]*&",
            re.IGNORECASE,
        ),
        "Dynamic HYPERLINK exfiltration concatenation quarantined.",
    ),
)

_PART_CEILING_RE = re.compile(
    r"^xl/(?:workbook\.xml|sharedStrings\.xml|styles\.xml|_rels/[^/]+\.rels|"
    r"worksheets/[^/]+\.xml|comments\d*\.xml|threadedComments/[^/]+\.xml)$",
    re.IGNORECASE,
)


@dataclass(slots=True)
class XlsxFirewallResult:
    """Quarantine metadata and sanitized visible text emitted by `inspect_xlsx_security`."""

    sanitized_text: str
    findings: list[DocumentSecurityFinding] = field(default_factory=list)
    quarantined: list[str] = field(default_factory=list)
    hidden_sheets: set[str] = field(default_factory=set)
    hidden_rows: dict[str, set[int]] = field(default_factory=dict)
    hidden_cols: dict[str, set[int]] = field(default_factory=dict)
    hidden_style_ids: set[int] = field(default_factory=set)
    blocked_cells: dict[str, set[str]] = field(default_factory=dict)


def parse_safe_xml(
    raw_bytes: bytes,
    part_name: str,
    *,
    max_part_bytes: int | None = None,
) -> etree._Element:
    """Enforces per-part byte ceiling and parses XML safely with XXE/network disabled."""
    limit = max_part_bytes or settings.docx_max_xml_part_bytes
    if _PART_CEILING_RE.match(part_name) and len(raw_bytes) > limit:
        raise ValueError(
            f"XML part '{part_name}' ({len(raw_bytes)} bytes) exceeds ceiling ({limit} bytes)."
        )
    return etree.fromstring(raw_bytes, parser=SAFE_XML_PARSER)


def detect_formula_injection(expr: str) -> str | None:
    """Returns rationale if formula/cell text contains DDE/CSV or exfiltration payload."""
    cleaned = expr.strip()
    if not cleaned:
        return None
    for pat, rationale in _FORMULA_INJECT_RULES:
        if pat.search(cleaned):
            return rationale
    return None


def add_xlsx_finding(
    findings: list[DocumentSecurityFinding],
    quarantined: list[str],
    *,
    category: str,
    severity: RiskSeverity,
    location: str,
    excerpt: str,
    rationale: str,
) -> None:
    safe_ex = _safe_excerpt(excerpt)
    findings.append(
        DocumentSecurityFinding(
            finding_id=f"SEC-{len(findings) + 1:03d}",
            category=category,  # type: ignore[arg-type]
            severity=severity,
            source_format="xlsx",
            location=location,
            excerpt=safe_ex,
            rationale=rationale,
            quarantined=True,
        )
    )
    quarantined.append(safe_ex)
