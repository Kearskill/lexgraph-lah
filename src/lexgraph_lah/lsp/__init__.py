"""Zero-dependency Contract-as-Code LSP server package."""

from __future__ import annotations

from lexgraph_lah.lsp.actions import build_code_actions, build_hover_response
from lexgraph_lah.lsp.diagnostics import analyze_document
from lexgraph_lah.lsp.protocol import (
    apply_incremental_change,
    char_span_to_lsp_range,
    read_lsp_message,
    utf8_col_to_utf16,
    utf16_col_to_utf8,
    write_lsp_message,
)
from lexgraph_lah.lsp.server import ContractLSPServer, run_stdio_server

__all__ = [
    "ContractLSPServer",
    "analyze_document",
    "apply_incremental_change",
    "build_code_actions",
    "build_hover_response",
    "char_span_to_lsp_range",
    "read_lsp_message",
    "run_stdio_server",
    "utf8_col_to_utf16",
    "utf16_col_to_utf8",
    "write_lsp_message",
]
