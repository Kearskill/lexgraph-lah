"""Tests for Phase 4 Contract-as-Code LSP server, UTF-16 incremental edits & Quick-Fixes."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import time
from typing import Any

import pytest

from lexgraph_lah.lsp import (
    ContractLSPServer,
    analyze_document,
    apply_incremental_change,
    char_span_to_lsp_range,
    read_lsp_message,
    run_stdio_server,
    write_lsp_message,
)


def _frame(payload: dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    write_lsp_message(buf, payload)
    return buf.getvalue()


def _read_all_frames(data: bytes) -> list[dict[str, Any]]:
    stream = io.BytesIO(data)
    out: list[dict[str, Any]] = []
    while True:
        msg = read_lsp_message(stream)
        if msg is None:
            return out
        out.append(msg)


def _apply_workspace_edit(text: str, edit: dict[str, Any]) -> str:
    updated = text
    for changes in (edit.get("changes") or {}).values():
        # Apply in reverse position order so earlier offsets stay valid.
        ordered = sorted(
            changes,
            key=lambda c: (
                c["range"]["start"]["line"],
                c["range"]["start"]["character"],
            ),
            reverse=True,
        )
        for ch in ordered:
            updated = apply_incremental_change(
                updated, {"range": ch["range"], "text": ch["newText"]}
            )
    return updated


def test_lsp_stdio_roundtrip_incremental_utf16_hover_quickfix_and_symbols() -> None:
    uri = "file:///contract.txt"
    initial_text = (
        'Clause 1: "Vendor" means Syarikat Contoh Sdn Bhd 😀.\n'
        "Clause 2: Supplier shall issue consolidated invoice RM 25,000 and "
        "notify personal data breach within 96 hours.\n"
        "Clause 3: Maximum aggregate liability is capped at RM 50,000.\n"
    )
    stream_in = io.BytesIO(
        b"".join(
            [
                _frame(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {"processId": None, "rootUri": None},
                    }
                ),
                _frame({"jsonrpc": "2.0", "method": "initialized", "params": {}}),
                _frame(
                    {
                        "jsonrpc": "2.0",
                        "method": "textDocument/didOpen",
                        "params": {
                            "textDocument": {
                                "uri": uri,
                                "languageId": "plaintext",
                                "version": 1,
                                "text": initial_text,
                            }
                        },
                    }
                ),
                # Append Rule-of-78 line on line 3 using incremental UTF-16 change
                _frame(
                    {
                        "jsonrpc": "2.0",
                        "method": "textDocument/didChange",
                        "params": {
                            "textDocument": {"uri": uri, "version": 2},
                            "contentChanges": [
                                {
                                    "range": {
                                        "start": {"line": 3, "character": 0},
                                        "end": {"line": 3, "character": 0},
                                    },
                                    "text": "Schedule A: Interest uses Rule-of-78.\n",
                                }
                            ],
                        },
                    }
                ),
                _frame(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "textDocument/hover",
                        "params": {
                            "textDocument": {"uri": uri},
                            "position": {"line": 1, "character": 15},
                        },
                    }
                ),
                _frame(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "textDocument/codeAction",
                        "params": {
                            "textDocument": {"uri": uri},
                            "range": {
                                "start": {"line": 1, "character": 0},
                                "end": {"line": 3, "character": 45},
                            },
                            "context": {"diagnostics": []},
                        },
                    }
                ),
                _frame(
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "textDocument/documentSymbol",
                        "params": {"textDocument": {"uri": uri}},
                    }
                ),
                _frame({"jsonrpc": "2.0", "id": 5, "method": "shutdown"}),
                _frame({"jsonrpc": "2.0", "method": "exit"}),
            ]
        )
    )
    stream_out = io.BytesIO()
    exit_code = run_stdio_server(stream_in, stream_out)
    assert exit_code == 0

    msgs = _read_all_frames(stream_out.getvalue())
    init_res = next(m for m in msgs if m.get("id") == 1)["result"]
    assert init_res["capabilities"]["textDocumentSync"] == 2
    assert init_res["capabilities"]["hoverProvider"] is True

    pub_diags = [
        m for m in msgs if m.get("method") == "textDocument/publishDiagnostics"
    ]
    assert len(pub_diags) == 2
    diags = pub_diags[-1]["params"]["diagnostics"]
    codes = {d["code"] for d in diags}
    assert {
        "LEX-ACT53-10K",
        "LEX-PDPA-72H",
        "LEX-ACT873-R78",
        "LEX-CAP-ILLUSION",
    } <= codes

    hover_md = next(m for m in msgs if m.get("id") == 2)["result"]["contents"]["value"]
    assert "Act 388 s. 63" in hover_md
    assert "RM " in hover_md

    actions = next(m for m in msgs if m.get("id") == 3)["result"]
    assert len(actions) >= 3
    for act in actions:
        assert act["kind"] == "quickfix"
        fixed_text = _apply_workspace_edit(
            initial_text + "Schedule A: Interest uses Rule-of-78.\n", act["edit"]
        )
        post_diags, _, _ = analyze_document(uri, fixed_text)
        target_code = act["diagnostics"][0]["code"]
        assert not any(d["code"] == target_code for d in post_diags)

    syms = next(m for m in msgs if m.get("id") == 4)["result"]
    sym_names = [s["name"] for s in syms]
    assert any("Clause 1" in n for n in sym_names)
    assert any('Term "Vendor"' == n for n in sym_names)


def test_lsp_utf16_emoji_offsets_latency_and_error_handling() -> None:
    line = "Prefix 😀 Clause 1: notify breach within 14 days."
    idx = line.index("notify")
    rng = char_span_to_lsp_range(line, idx, idx + 6)
    # 😀 occupies 2 UTF-16 code units, so UTF-16 col = len("Prefix ") + 2 + len(" Clause 1: ") = 20
    assert rng["start"] == {"line": 0, "character": idx + 1}

    edited = apply_incremental_change(
        line,
        {
            "range": {"start": rng["start"], "end": rng["end"]},
            "text": "escalate",
        },
    )
    assert "escalate breach" in edited

    # Warm latency check (< 15 ms per incremental update)
    srv = ContractLSPServer()
    srv.handle_message(
        {
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": "file:///w.txt", "text": line}},
        }
    )
    t0 = time.perf_counter()
    for _ in range(5):
        srv.handle_message(
            {
                "jsonrpc": "2.0",
                "method": "textDocument/didChange",
                "params": {
                    "textDocument": {"uri": "file:///w.txt"},
                    "contentChanges": [{"text": line}],
                },
            }
        )
    avg_ms = ((time.perf_counter() - t0) * 1000.0) / 5.0
    assert avg_ms < 15.0

    # Non-object payload raises TypeError
    bad_payload = json.dumps([1, 2, 3]).encode("utf-8")
    bad_stream = io.BytesIO(
        f"Content-Length: {len(bad_payload)}\r\n\r\n".encode("ascii") + bad_payload
    )
    with pytest.raises(TypeError):
        read_lsp_message(bad_stream)


def test_lsp_subprocess_stdio_roundtrip() -> None:
    payload = b"".join(
        [
            _frame({"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {}}),
            _frame({"jsonrpc": "2.0", "id": 11, "method": "shutdown"}),
            _frame({"jsonrpc": "2.0", "method": "exit"}),
        ]
    )
    proc = subprocess.run(
        [sys.executable, "-m", "lexgraph_lah.main", "lsp", "--stdio"],
        input=payload,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0
    replies = _read_all_frames(proc.stdout)
    assert [r["id"] for r in replies] == [10, 11]
    assert replies[0]["result"]["serverInfo"]["name"] == "lexgraph-lah-lsp"
