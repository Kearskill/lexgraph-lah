"""LSP 3.17 textDocument/definition resolver for defined terms & clause cross-refs."""

from __future__ import annotations

import re
from typing import Any

from lexgraph_lah.lsp.protocol import char_span_to_lsp_range, position_to_char_offset

_DEF_TERM_RE = re.compile(
    r'["\u201c]([A-Za-z][A-Za-z0-9\s\-]{1,40})["\u201d]\s+(?:means|shall\s+mean|bermaksud)',
    re.IGNORECASE,
)
_CLAUSE_HDR_RE = re.compile(
    r"^((?:Clause|Section|Klausa|Seksyen)\s+(\d+(?:\.\d+)*)|(?:Schedule|Jadual)\s+([A-Za-z0-9]+))",
    re.MULTILINE | re.IGNORECASE,
)
_CLAUSE_REF_RE = re.compile(
    r"\b((?:Clause|Section|Klausa|Seksyen)\s+(\d+(?:\.\d+)*)|(?:Schedule|Jadual)\s+([A-Za-z0-9]+))\b",
    re.IGNORECASE,
)


def _norm_key(raw: str) -> str:
    return re.sub(r"\s+", " ", raw.strip().lower())


def resolve_definition(
    uri: str, text: str, position: dict[str, int]
) -> dict[str, Any] | None:
    """Resolves intra-document defined terms or Clause/Schedule references to Location."""
    offset = position_to_char_offset(
        text, int(position.get("line", 0)), int(position.get("character", 0))
    )
    # 1. Check Clause / Section / Schedule cross-references under cursor
    headers: dict[str, tuple[int, int]] = {}
    for hm in _CLAUSE_HDR_RE.finditer(text):
        key = _norm_key(hm.group(1))
        headers[key] = (hm.start(1), hm.end(1))
        if hm.group(2):
            headers[f"clause {hm.group(2)}"] = (hm.start(1), hm.end(1))
            headers[f"section {hm.group(2)}"] = (hm.start(1), hm.end(1))
    for rm in _CLAUSE_REF_RE.finditer(text):
        if rm.start() <= offset <= rm.end():
            tgt = headers.get(_norm_key(rm.group(1)))
            if tgt is None and rm.group(2):
                tgt = headers.get(f"clause {rm.group(2)}") or headers.get(
                    f"section {rm.group(2)}"
                )
            if tgt is not None:
                return {
                    "uri": uri,
                    "range": char_span_to_lsp_range(text, tgt[0], tgt[1]),
                }

    # 2. Check defined terms ("Term" means / shall mean / bermaksud)
    defs: dict[str, tuple[int, int]] = {}
    for dm in _DEF_TERM_RE.finditer(text):
        defs[_norm_key(dm.group(1))] = (dm.start(1), dm.end(1))
    for term_key, span in defs.items():
        pat = re.compile(rf"\b{re.escape(term_key)}\b", re.IGNORECASE)
        for tm in pat.finditer(text):
            if tm.start() <= offset <= tm.end():
                return {
                    "uri": uri,
                    "range": char_span_to_lsp_range(text, span[0], span[1]),
                }
    return None
