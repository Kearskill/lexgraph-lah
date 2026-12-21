"""Zero-dependency Contract-as-Code JSON-RPC 2.0 LSP server (`lexgraph-lah lsp --stdio`)."""

from __future__ import annotations

import sys
from datetime import date
from decimal import Decimal, InvalidOperation
from typing import Any, BinaryIO

from lexgraph_lah.exposure.models import QuantitativeExposureReport
from lexgraph_lah.lsp.actions import build_code_actions, build_hover_response
from lexgraph_lah.lsp.diagnostics import analyze_document
from lexgraph_lah.lsp.protocol import (
    apply_incremental_change,
    read_lsp_message,
    write_lsp_message,
)
from lexgraph_lah.schemas.domain import TerritorialScope


def _parse_scope(raw: Any) -> TerritorialScope:
    val = str(raw or "").strip()
    for sc in TerritorialScope:
        if sc.value.lower() == val.lower() or sc.name.lower() == val.lower():
            return sc
    return TerritorialScope.ALL_MALAYSIA


class ContractLSPServer:
    """Stateful incremental Language Server publishing zero-token legal diagnostics."""

    def __init__(self, *, as_of_date: date | None = None) -> None:
        self.as_of_date = as_of_date or date(2026, 9, 15)
        self.territory = TerritorialScope.ALL_MALAYSIA
        self.regimes: list[str] | None = None
        self.tcv_myr = Decimal("500000.00")
        self.docs: dict[str, str] = {}
        self.diags: dict[str, list[dict[str, Any]]] = {}
        self.symbols: dict[str, list[dict[str, Any]]] = {}
        self.exposures: dict[str, QuantitativeExposureReport] = {}
        self.shutdown_requested = False

    def _apply_options(self, opts: dict[str, Any]) -> None:
        if (raw_d := opts.get("asOfDate")) and isinstance(raw_d, str):
            try:
                self.as_of_date = date.fromisoformat(raw_d.strip())
            except ValueError:
                pass
        if opts.get("territory"):
            self.territory = _parse_scope(opts["territory"])
        if isinstance(opts.get("regimes"), list) and opts["regimes"]:
            self.regimes = [str(r) for r in opts["regimes"]]
        if opts.get("tcvMyr") is not None:
            try:
                self.tcv_myr = max(Decimal("0.00"), Decimal(str(opts["tcvMyr"])))
            except (InvalidOperation, ValueError):
                pass

    def _refresh_doc(self, uri: str) -> dict[str, Any]:
        text = self.docs.get(uri, "")
        d, syms, exp = analyze_document(
            uri,
            text,
            as_of_date=self.as_of_date,
            regimes=self.regimes,
            territorial_scope=self.territory,
            tcv_myr=self.tcv_myr,
        )
        self.diags[uri], self.symbols[uri], self.exposures[uri] = d, syms, exp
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

        if self.shutdown_requested and method != "exit":
            if req_id is not None:
                err = {
                    "code": -32600,
                    "message": "Invalid Request: server is shutting down",
                }
                outbound.append({"jsonrpc": "2.0", "id": req_id, "error": err})
            return outbound, False

        if method == "initialize":
            if isinstance(init_opts := params.get("initializationOptions"), dict):
                self._apply_options(init_opts)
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
                        "serverInfo": {"name": "lexgraph-lah-lsp", "version": "2.0.1"},
                    },
                }
            )
        elif method in {"initialized", "$/cancelRequest"}:
            return outbound, False
        elif method == "workspace/didChangeConfiguration":
            cfg = params.get("settings") or {}
            if isinstance(cfg, dict):
                sub = cfg.get("lexgraphLah")
                self._apply_options(sub if isinstance(sub, dict) else cfg)
            outbound.extend(self._refresh_doc(u) for u in list(self.docs))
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
            for store in (self.docs, self.diags, self.symbols, self.exposures):
                store.pop(uri, None)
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
            exp = self.exposures.get(uri)
            res = (
                build_hover_response(self.docs[uri], pos, self.diags.get(uri, []), exp)
                if (uri in self.docs and exp is not None)
                else None
            )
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
            syms = self.symbols.get(uri, [])
            outbound.append({"jsonrpc": "2.0", "id": req_id, "result": syms})
        elif req_id is not None:
            err = {"code": -32601, "message": f"Method not found: {method}"}
            outbound.append({"jsonrpc": "2.0", "id": req_id, "error": err})
        return outbound, False


def run_stdio_server(
    in_stream: BinaryIO | None = None, out_stream: BinaryIO | None = None
) -> int:
    """Runs blocking JSON-RPC 2.0 Content-Length LSP loop over binary stdio streams."""
    inp, outp, srv = (
        in_stream or sys.stdin.buffer,
        out_stream or sys.stdout.buffer,
        ContractLSPServer(),
    )
    while (msg := read_lsp_message(inp)) is not None:
        responses, should_exit = srv.handle_message(msg)
        for resp in responses:
            write_lsp_message(outp, resp)
        if should_exit:
            return 0 if srv.shutdown_requested else 1
    return 0
