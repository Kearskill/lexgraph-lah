"""Document ingestion and OOXML redlining (lazy exports)."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from lexgraph_lah.ingestion.contract_ast import (
        build_contract_ast,
        extract_contract_paragraphs,
        extract_numeric_sla_from_text,
        extract_text_from_docx_bytes,
        extract_text_from_pdf_bytes,
    )
    from lexgraph_lah.ingestion.ooxml_redliner import (
        compile_track_changes_docx,
        inspect_ooxml_docx,
    )

_LAZY = {
    "build_contract_ast": "lexgraph_lah.ingestion.contract_ast",
    "extract_contract_paragraphs": "lexgraph_lah.ingestion.contract_ast",
    "extract_numeric_sla_from_text": "lexgraph_lah.ingestion.contract_ast",
    "extract_text_from_docx_bytes": "lexgraph_lah.ingestion.contract_ast",
    "extract_text_from_pdf_bytes": "lexgraph_lah.ingestion.contract_ast",
    "compile_track_changes_docx": "lexgraph_lah.ingestion.ooxml_redliner",
    "inspect_ooxml_docx": "lexgraph_lah.ingestion.ooxml_redliner",
}
__all__ = [
    "build_contract_ast",
    "compile_track_changes_docx",
    "extract_contract_paragraphs",
    "extract_numeric_sla_from_text",
    "extract_text_from_docx_bytes",
    "extract_text_from_pdf_bytes",
    "inspect_ooxml_docx",
]


def __getattr__(name: str) -> Any:
    mod = _LAZY.get(name)
    if mod is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    val = getattr(importlib.import_module(mod), name)
    globals()[name] = val
    return val
