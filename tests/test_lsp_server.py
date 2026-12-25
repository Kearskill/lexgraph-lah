"""Tests for Phase 4 Contract-as-Code LSP server, UTF-16 incremental edits & Quick-Fixes."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import time
from datetime import date
from decimal import Decimal
from typing import Any

import pytest

from lexgraph_lah.exposure.models import (
    LADRiskAssessment,
    ParsedLiabilityCap,
    QuantitativeExposureReport,
    StampDutyAssessment,
)
from lexgraph_lah.lsp import (
    ContractLSPServer,
    analyze_document,
    apply_incremental_change,
    char_span_to_lsp_range,
    read_lsp_message,
    run_stdio_server,
    write_lsp_message,
)
from lexgraph_lah.lsp.actions import (
    _pos_in_range,
    _ranges_overlap,
    build_code_actions,
    build_hover_response,
)
from lexgraph_lah.lsp.codelens import build_code_lenses
from lexgraph_lah.lsp.protocol import (
    position_to_char_offset,
    utf8_col_to_utf16,
    utf16_col_to_utf8,
)
from lexgraph_lah.schemas.domain import TelemetrySummary
from tests.clause_examples import ORDINARY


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
        "Clause 2: Supplier shall issue consolidated e-invoice RM 25,000 and "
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
        "LEX-ACT53-CONSOLIDATED",
        "LEX-PDPA-72H",
        "LEX-ACT873-RULE-78",
        "LEX-CAP-ILLUSION",
    } <= codes

    hover_md = next(m for m in msgs if m.get("id") == 2)["result"]["contents"]["value"]
    assert "Act 32 s. 6" in hover_md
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


def test_an_ordinary_contract_is_clean_in_the_editor() -> None:
    text = "\n".join(f"Clause {i}: {c}" for i, c in enumerate(ORDINARY, 1))
    diagnostics, _, exposure = analyze_document(
        "u", text, as_of_date=date(2026, 3, 15), regimes=["ACT_709"]
    )
    assert diagnostics == []  # not even for having no liability cap
    first, *clauses = build_code_lenses(
        "u", text, diagnostics, exposure, notice_limit_hours=72.0
    )
    assert "Incident notice limit: 72h | Issues: 0" in first["command"]["title"]
    assert {c["command"]["title"] for c in clauses} == {"lexgraph-lah: no issues found"}


@pytest.mark.parametrize(
    "clause, fixed",
    [
        (
            "The Processor shall report a data breach to the Controller within fourteen (14) days, in writing.",
            "The Processor shall report a data breach to the Controller within 24 hours, in writing.",
        ),
        (
            "Pemproses hendaklah memaklumkan Pengawal tentang kebocoran data dalam tempoh 14 hari secara bertulis.",
            "Pemproses hendaklah memaklumkan Pengawal tentang kebocoran data dalam tempoh 24 jam secara bertulis.",
        ),
    ],
)
def test_the_quick_fix_changes_only_the_period(clause: str, fixed: str) -> None:
    diagnostics, *_ = analyze_document("u", clause, as_of_date=date(2026, 3, 15))
    everywhere = {
        "start": {"line": 0, "character": 0},
        "end": {"line": 0, "character": len(clause)},
    }
    (action,) = build_code_actions("u", everywhere, diagnostics)
    assert _apply_workspace_edit(clause, action["edit"]) == fixed


def test_a_sector_limit_applies_only_where_the_contract_names_the_sector() -> None:
    clause = "The Vendor shall notify the Client of any cyber incident within 24 hours"
    assert analyze_document("u", f"{clause}.", as_of_date=date(2026, 3, 15))[0] == []
    (finding,), *_ = analyze_document(
        "u", f"{clause}, as BNM RMiT requires.", as_of_date=date(2026, 3, 15)
    )
    assert finding["code"] == "LEX-SLA-CASCADE"
    assert "notify Bank Negara Malaysia within 2 hours" in finding["message"]
    assert "BNM-BCM-10-5-V1" in finding["message"]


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
    times_ms = []
    for _ in range(9):
        t0 = time.perf_counter()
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
        times_ms.append((time.perf_counter() - t0) * 1000.0)
    # The best one, so that other work on the machine cannot fail the test.
    assert min(times_ms) < 15.0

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
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0
    replies = _read_all_frames(proc.stdout)
    assert [r["id"] for r in replies] == [10, 11]
    assert replies[0]["result"]["serverInfo"]["name"] == "lexgraph-lah-lsp"


def test_mutation_killing_lsp_protocol_and_action_boundaries() -> None:
    # UTF-16 & multiline offsets
    assert utf8_col_to_utf16("\uffff", 1) == 1
    assert utf16_col_to_utf8("\uffffx", 1) == 1
    assert utf16_col_to_utf8("😀abc", 0) == 0
    assert utf16_col_to_utf8("😀abc", 1) == 0
    assert utf16_col_to_utf8("😀abc", 2) == 1
    assert position_to_char_offset("abc\ndef", 0, 2) == 2
    assert position_to_char_offset("abc\ndef", 1, 2) == 6
    assert position_to_char_offset("a\nb", 2, 0) == 3
    assert position_to_char_offset("a\nb", -1, 1) == 1
    assert read_lsp_message(io.BytesIO(b"Content-Length: 16777216\r\n\r\n")) is None
    with pytest.raises(ValueError):
        read_lsp_message(io.BytesIO(b"Content-Length: 16777217\r\n\r\n"))
    assert char_span_to_lsp_range("\nfoo", 1, 4) == {
        "start": {"line": 1, "character": 0},
        "end": {"line": 1, "character": 3},
    }

    # Content-Length validation
    for hdr in (b"X-Other: 1\r\n\r\n{}", b"Content-Length: abc\r\n\r\n{}"):
        with pytest.raises(ValueError):
            read_lsp_message(io.BytesIO(hdr))

    # _pos_in_range & _ranges_overlap boundaries
    rng = {"start": {"line": 1, "character": 5}, "end": {"line": 3, "character": 4}}
    assert _pos_in_range({"line": 0, "character": 9}, rng) is False
    assert _pos_in_range({"line": 4, "character": 0}, rng) is False
    assert _pos_in_range({"line": 1, "character": 4}, rng) is False
    assert _pos_in_range({"line": 1, "character": 5}, rng) is True
    assert _pos_in_range({"line": 2, "character": 0}, rng) is True
    assert _pos_in_range({"line": 3, "character": 4}, rng) is True
    assert _pos_in_range({"line": 3, "character": 5}, rng) is False

    r_a = {"start": {"line": 1, "character": 0}, "end": {"line": 1, "character": 5}}
    r_touch = {"start": {"line": 1, "character": 5}, "end": {"line": 1, "character": 7}}
    r_b = {"start": {"line": 1, "character": 6}, "end": {"line": 1, "character": 9}}
    assert _ranges_overlap(r_a, r_b) is False
    assert _ranges_overlap(r_b, r_a) is False
    assert _ranges_overlap(r_a, r_touch) is True
    assert _ranges_overlap(r_touch, r_a) is True
    assert _ranges_overlap(r_a, r_a) is True

    # Hover fallbacks for empty text and CAP-ILLUSION with empty statute_ids/span_ids
    dummy_exp = QuantitativeExposureReport(
        document_id="HOV",
        as_of_date=date(2026, 9, 15),
        statutory_fine_ceiling_myr=Decimal("100.00"),
        unhedged_exposure_gap_myr=Decimal("100.00"),
        parsed_cap=ParsedLiabilityCap(),
        stamp_duty_assessment=StampDutyAssessment(
            instrument_type="service_agreement",
            as_of_date=date(2026, 9, 15),
            principal_value_myr=Decimal("0.00"),
            base_duty_myr=Decimal("10.00"),
            deficient_duty_myr=Decimal("10.00"),
            total_payable_myr=Decimal("10.00"),
        ),
        act_136_s75_lad_risk=LADRiskAssessment(),
        telemetry=TelemetrySummary(
            model_name="det",
            prompt_tokens=0,
            completion_tokens=0,
            total_tokens=0,
            estimated_cost_usd=0.0,
            estimated_cost_myr=0.0,
            latency_ms=0.1,
            retry_count=0,
            is_verified_grounded=True,
        ),
    )
    assert (
        build_hover_response("   ", {"line": 0, "character": 0}, [], dummy_exp) is None
    )
    hov_plain = build_hover_response(
        "Clean clause.", {"line": 0, "character": 2}, [], dummy_exp
    )
    assert hov_plain is not None and "Act 32 s. 6" in hov_plain["contents"]["value"]
    _, _, exp2 = analyze_document(
        "u", "Clause 1: Maximum liability is capped at RM 50,000."
    )
    diags2, _, _ = analyze_document(
        "u", "Clause 1: Maximum liability is capped at RM 50,000."
    )
    hov_cap = build_hover_response(
        "Clause 1: Maximum liability is capped at RM 50,000.",
        {"line": 0, "character": 12},
        diags2,
        exp2,
    )
    assert (
        hov_cap is not None
        and "Statutory Lattice" in hov_cap["contents"]["value"]
        and "Act 32 s. 6" in hov_cap["contents"]["value"]
    )
