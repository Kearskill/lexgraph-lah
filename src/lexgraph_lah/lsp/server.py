"""Zero-dependency Contract-as-Code JSON-RPC 2.0 LSP server (`lexgraph-lah lsp --stdio`)."""

from __future__ import annotations

import sys
from datetime import date
from typing import Any, BinaryIO

from lexgraph_lah.exposure.models import QuantitativeExposureReport
from lexgraph_lah.lsp.actions import build_code_actions, build_hover_response
from lexgraph_lah.lsp.diagnostics import analyze_document
from lexgraph_lah.lsp.protocol import (
    apply_incremental_change,
    read_lsp_message,
    write_lsp_message,
)


class ContractLSPServer:
    """Stateful incremental Language Server publishing zero-token legal diagnostics."""

    def __init__(self, *, as_of_date: date | None = None) -> None:
        self.as_of_date = as_of_date or date(2026, 9, 15)
        self.docs: dict[str, str] = {}
        self.diags: dict[str, list[dict[str, Any]]] = {}
        self.symbols: dict[str, list[dict[str, Any]]] = {}
        self.exposures: dict[str, QuantitativeExposureReport] = {}
        self.shutdown_requested = False

    def _refresh_doc(self, uri: str) -> dict[str, Any]:
        text = self.docs.get(uri, "")
        d, syms, exp = analyze_document(uri, text, as_of_date=self.as_of_date)
        self.diags[uri] = d
        self.symbols[uri] = syms
        self.exposures[uri] = exp
        return {
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {"uri": uri, "diagnostics": d},
        }

    def handle_message(self, msg: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
        """Handles one JSON-RPC message; returns `(outbound_messages, should_exit)`."""
        method = str(msg.get("method") or "")
        req_id = msg.get("id")
        params = msg.get("params") or {}
        outbound: list[dict[str, Any]] = []

        if method == "initialize":
            outbound.append(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "capabilities": {
                            "textDocumentSync": 2,
                            "hoverProvider": True,
                            "codeActionProvider": {"codeActionKinds": ["quickfix"]},
                            "documentSymbolProvider": True,
                        },
                        "serverInfo": {"name": "lexgraph-lah-lsp", "version": "2.0.0"},
                    },
                }
            )
        elif method == "initialized":
            return outbound, False
        elif method == "shutdown":
            self.shutdown_requested = True
            outbound.append({"jsonrpc": "2.0", "id": req_id, "result": None})
        elif method == "exit":
            return outbound, True
        elif method == "textDocument/didOpen":
            td = params.get("textDocument") or {}
            uri = str(td.get("uri") or "")
            self.docs[uri] = str(td.get("text") or "")
            outbound.append(self._refresh_doc(uri))
        elif method == "textDocument/didChange":
            td = params.get("textDocument") or {}
            uri = str(td.get("uri") or "")
            txt = self.docs.get(uri, "")
            for ch in params.get("contentChanges") or []:
                txt = apply_incremental_change(txt, ch)
            self.docs[uri] = txt
            outbound.append(self._refresh_doc(uri))
        elif method == "textDocument/didSave":
            td = params.get("textDocument") or {}
            uri = str(td.get("uri") or "")
            if "text" in params and params["text"] is not None:
                self.docs[uri] = str(params["text"])
            outbound.append(self._refresh_doc(uri))
        elif method == "textDocument/didClose":
            uri = str((params.get("textDocument") or {}).get("uri") or "")
            self.docs.pop(uri, None)
            self.diags.pop(uri, None)
            self.symbols.pop(uri, None)
            self.exposures.pop(uri, None)
            outbound.append(
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/publishDiagnostics",
                    "params": {"uri": uri, "diagnostics": []},
                }
            )
        elif method == "textDocument/hover":
            uri = str((params.get("textDocument") or {}).get("uri") or "")
            pos = params.get("position") or {"line": 0, "character": 0}
            if uri in self.docs:
                res = build_hover_response(
                    self.docs[uri], pos, self.diags.get(uri, []), self.exposures[uri]
                )
            else:
                res = None
            outbound.append({"jsonrpc": "2.0", "id": req_id, "result": res})
        elif method == "textDocument/codeAction":
            uri = str((params.get("textDocument") or {}).get("uri") or "")
            rng = params.get("range") or {
                "start": {"line": 0, "character": 0},
                "end": {"line": 0, "character": 0},
            }
            acts = build_code_actions(uri, rng, self.diags.get(uri, []))
            outbound.append({"jsonrpc": "2.0", "id": req_id, "result": acts})
        elif method == "textDocument/documentSymbol":
            uri = str((params.get("textDocument") or {}).get("uri") or "")
            outbound.append(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": self.symbols.get(uri, []),
                }
            )
        elif req_id is not None:
            outbound.append(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                }
            )

        return outbound, False


def run_stdio_server(
    in_stream: BinaryIO | None = None,
    out_stream: BinaryIO | None = None,
) -> int:
    """Runs blocking JSON-RPC 2.0 Content-Length LSP loop over binary stdio streams."""
    inp = in_stream or sys.stdin.buffer
    outp = out_stream or sys.stdout.buffer
    srv = ContractLSPServer()
    while True:
        msg = read_lsp_message(inp)
        if msg is None:
            return 0
        responses, should_exit = srv.handle_message(msg)
        for resp in responses:
            write_lsp_message(outp, resp)
        if should_exit:
            return 0 if srv.shutdown_requested else 1
