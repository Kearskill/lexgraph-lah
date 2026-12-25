"""The outline of a contract for the editor."""

from __future__ import annotations

import re
from typing import Any

from lexgraph_lah.ingestion.clause_split import split_clauses
from lexgraph_lah.lsp.protocol import char_span_to_lsp_range

_DEF_TERM_RE = re.compile(
    r'["\u201c]([A-Za-z][A-Za-z0-9\s\-]{1,40})["\u201d]\s+(?:means|shall\s+mean|bermaksud)',
    re.IGNORECASE,
)
_SCHEDULE_RE = re.compile(r"(?:Schedule|Jadual)\b", re.IGNORECASE)


def extract_symbols(text: str) -> list[dict[str, Any]]:
    """Lists the clauses, schedules and defined terms of a contract as DocumentSymbols."""
    out: list[dict[str, Any]] = []
    for clause in split_clauses(text):
        heading = text[clause.start : clause.end].split("\n", 1)[0].strip()
        out.append(
            {
                "name": heading[:60],
                "kind": 5 if _SCHEDULE_RE.match(heading) else 12,
                "range": char_span_to_lsp_range(text, clause.start, clause.end),
                "selectionRange": char_span_to_lsp_range(
                    text, clause.start, clause.start + len(heading)
                ),
                "children": [],
            }
        )
    out.extend(
        {
            "name": f'Term "{m.group(1).strip()}"',
            "kind": 14,
            "range": rng,
            "selectionRange": rng,
            "children": [],
        }
        for m in _DEF_TERM_RE.finditer(text)
        for rng in (char_span_to_lsp_range(text, m.start(), m.end()),)
    )
    return out
