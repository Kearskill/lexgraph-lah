"""Zero-dependency Contract-as-Code JSON-RPC 2.0 LSP server (`lexgraph-lah lsp --stdio`)."""

from __future__ import annotations

import sys
from contextlib import suppress
from datetime import date
from decimal import Decimal, InvalidOperation
from typing import Any, BinaryIO

from lexgraph_lah import __version__
from lexgraph_lah.compliance.clause_scan import notice_limit_hours
from lexgraph_lah.compliance.sectors import laws_to_check
from lexgraph_lah.core.clock import today
from lexgraph_lah.exposure.models import QuantitativeExposureReport
from lexgraph_lah.lsp.actions import build_code_actions, build_hover_response
from lexgraph_lah.lsp.codelens import build_code_lenses, parse_lsp_laws, parse_lsp_scope
from lexgraph_lah.lsp.definition import resolve_definition
from lexgraph_lah.lsp.diagnostics import analyze_document
from lexgraph_lah.lsp.protocol import (
    apply_incremental_change,
    read_lsp_message,
    write_lsp_message,
)
from lexgraph_lah.schemas.domain import TerritorialScope

_CAPABILITIES: dict[str, Any] = {
    "textDocumentSync": 2,
    "hoverProvider": True,
    "codeActionProvider": {"codeActionKinds": ["quickfix"]},
    "documentSymbolProvider": True,
    "codeLensProvider": {"resolveProvider": False},
    "definitionProvider": True,
}


class ContractLSPServer:
    """Stateful incremental Language Server publishing zero-token legal diagnostics."""

    def __init__(self, *, as_of_date: date | None = None) -> None:
        self.as_of_date = as_of_date  # None follows the calendar
        self.territory = TerritorialScope.ALL_MALAYSIA
        self.regimes: list[str] | None = None
        self.tcv_myr = Decimal(0)  # not known unless the editor says so
        self.docs: dict[str, str] = {}
        self.diags: dict[str, list[dict[str, Any]]] = {}
        self.symbols: dict[str, list[dict[str, Any]]] = {}
        self.exposures: dict[str, QuantitativeExposureReport] = {}
        self.shutdown_requested = False

    def _apply_options(self, opts: dict[str, Any]) -> None:
        if isinstance(raw_d := opts.get("asOfDate"), str):
            day = raw_d.strip()
            with suppress(ValueError):
                self.as_of_date = date.fromisoformat(day) if day else None
        if opts.get("territory"):
            self.territory = parse_lsp_scope(opts["territory"])
        if isinstance(opts.get("regimes"), list) and opts["regimes"]:
            self.regimes = parse_lsp_laws(opts["regimes"])
        if opts.get("tcvMyr") is not None:
            with suppress(InvalidOperation, ValueError):
                self.tcv_myr = max(Decimal("0.00"), Decimal(str(opts["tcvMyr"])))

    def _refresh_doc(self, uri: str) -> dict[str, Any]:
        d, syms, exp = analyze_document(
            uri,
            self.docs.get(uri, ""),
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

    def _code_lenses(self, uri: str) -> list[dict[str, Any]]:
        if (exposure := self.exposures.get(uri)) is None:
            return []
        text = self.docs.get(uri, "")
        limit = notice_limit_hours(
            laws_to_check(text, self.regimes),
            self.as_of_date or today(),
            self.territory,
        )
        return build_code_lenses(
            uri, text, self.diags.get(uri, []), exposure, notice_limit_hours=limit
        )

    def handle_message(self, msg: dict[str, Any]) -> tuple[list[dict[str, Any]], bool]:
        """Handles one JSON-RPC message; returns `(outbound_messages, should_exit)`."""
        method, req_id = str(msg.get("method") or ""), msg.get("id")
        params, out = msg.get("params") or {}, list[dict[str, Any]]()
        if self.shutdown_requested and method != "exit":
            if req_id is not None:
                err = {
                    "code": -32600,
                    "message": "Invalid Request: server is shutting down",
                }
                out.append({"jsonrpc": "2.0", "id": req_id, "error": err})
            return out, False
        td = params.get("textDocument") or {}
        uri = str(td.get("uri") or "")
        pos = params.get("position") or {"line": 0, "character": 0}
        if method == "initialize":
            if isinstance(io := params.get("initializationOptions"), dict):
                self._apply_options(io)
            info = {"name": "lexgraph-lah-lsp", "version": __version__}
            res: Any = {"capabilities": _CAPABILITIES, "serverInfo": info}
            out.append({"jsonrpc": "2.0", "id": req_id, "result": res})
        elif method in {"initialized", "$/cancelRequest"}:
            return out, False
        elif method == "workspace/didChangeConfiguration":
            cfg = params.get("settings") or {}
            if isinstance(cfg, dict):
                sub = cfg.get("lexgraphLah")
                self._apply_options(sub if isinstance(sub, dict) else cfg)
            out.extend(self._refresh_doc(u) for u in list(self.docs))
        elif method == "shutdown":
            self.shutdown_requested = True
            out.append({"jsonrpc": "2.0", "id": req_id, "result": None})
        elif method == "exit":
            return out, True
        elif method == "textDocument/didOpen":
            self.docs[uri] = str(td.get("text") or "")
            out.append(self._refresh_doc(uri))
        elif method == "textDocument/didChange":
            txt = self.docs.get(uri, "")
            for ch in params.get("contentChanges") or []:
                txt = apply_incremental_change(txt, ch)
            self.docs[uri] = txt
            out.append(self._refresh_doc(uri))
        elif method == "textDocument/didSave":
            if params.get("text") is not None:
                self.docs[uri] = str(params["text"])
            out.append(self._refresh_doc(uri))
        elif method == "textDocument/didClose":
            for s in (self.docs, self.diags, self.symbols, self.exposures):
                s.pop(uri, None)
            p_d = {"uri": uri, "diagnostics": []}
            out.append(
                {
                    "jsonrpc": "2.0",
                    "method": "textDocument/publishDiagnostics",
                    "params": p_d,
                }
            )
        elif method == "textDocument/hover":
            exp = self.exposures.get(uri)
            hv = (
                build_hover_response(self.docs[uri], pos, self.diags.get(uri, []), exp)
                if (uri in self.docs and exp is not None)
                else None
            )
            out.append({"jsonrpc": "2.0", "id": req_id, "result": hv})
        elif method == "textDocument/codeAction":
            rng = params.get("range") or {
                "start": {"line": 0, "character": 0},
                "end": {"line": 0, "character": 0},
            }
            acts = build_code_actions(uri, rng, self.diags.get(uri, []))
            out.append({"jsonrpc": "2.0", "id": req_id, "result": acts})
        elif method == "textDocument/documentSymbol":
            out.append(
                {"jsonrpc": "2.0", "id": req_id, "result": self.symbols.get(uri, [])}
            )
        elif method == "textDocument/codeLens":
            out.append(
                {"jsonrpc": "2.0", "id": req_id, "result": self._code_lenses(uri)}
            )
        elif method == "textDocument/definition":
            loc = (
                resolve_definition(uri, self.docs[uri], pos)
                if uri in self.docs
                else None
            )
            out.append({"jsonrpc": "2.0", "id": req_id, "result": loc})
        elif req_id is not None:
            err = {"code": -32601, "message": f"Method not found: {method}"}
            out.append({"jsonrpc": "2.0", "id": req_id, "error": err})
        return out, False


def run_stdio_server(
    in_stream: BinaryIO | None = None, out_stream: BinaryIO | None = None
) -> int:
    """Runs blocking JSON-RPC 2.0 Content-Length LSP loop over binary stdio streams."""
    inp, outp = in_stream or sys.stdin.buffer, out_stream or sys.stdout.buffer
    srv = ContractLSPServer()
    while (msg := read_lsp_message(inp)) is not None:
        responses, should_exit = srv.handle_message(msg)
        for resp in responses:
            write_lsp_message(outp, resp)
        if should_exit:
            return 0 if srv.shutdown_requested else 1
    return 0
