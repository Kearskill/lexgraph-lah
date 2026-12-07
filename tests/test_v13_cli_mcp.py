"""Integration tests for offline CLI `diff-rounds` & MCP v1.3.0 security."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import httpx
import pytest

from lexgraph_lah.cli.diff_rounds_cli import run_diff_rounds_cli
from lexgraph_lah.config import settings
from lexgraph_lah.deal_room.round_diff_presets import (
    get_fintech_corguar_round_diff_preset,
)
from lexgraph_lah.main import app
from lexgraph_lah.security.auth import hash_api_key


@pytest.mark.asyncio
async def test_cli_diff_rounds_and_mcp_tenant_spoofing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    preset = get_fintech_corguar_round_diff_preset()
    bdir, idir = tmp_path / "r1", tmp_path / "r2"
    bdir.mkdir()
    idir.mkdir()
    for d in preset.baseline_documents or []:
        (bdir / f"{d.doc_id}.txt").write_text(d.raw_text or "", encoding="utf-8")
    for d in preset.incoming_documents or []:
        (idir / f"{d.doc_id}.txt").write_text(d.raw_text or "", encoding="utf-8")

    sarif_p = tmp_path / "diff.sarif"
    junit_p = tmp_path / "diff.junit.xml"
    lex_p = tmp_path / "diff.lexpack.zip"
    base_args = [
        "--baseline",
        str(bdir),
        "--incoming",
        str(idir),
        "--as-of",
        date(2026, 12, 7).isoformat(),
    ]
    assert (
        run_diff_rounds_cli(
            [
                *base_args,
                "--format",
                "sarif",
                "--output",
                str(sarif_p),
                "--fail-on-evasion",
            ]
        )
        == 1
    )
    assert "CROSS_DOCUMENT_EVASION" in sarif_p.read_text(encoding="utf-8")
    assert (
        run_diff_rounds_cli(
            [
                *base_args,
                "--format",
                "junit",
                "--output",
                str(junit_p),
                "--fail-on",
                "NONE",
            ]
        )
        == 0
    )
    assert "testsuite" in junit_p.read_text(encoding="utf-8")
    assert (
        run_diff_rounds_cli(
            [
                *base_args,
                "--format",
                "lexpack",
                "--output",
                str(lex_p),
                "--fail-on",
                "NONE",
            ]
        )
        == 0
    )
    assert lex_p.is_file()
    assert (
        run_diff_rounds_cli(
            ["--baseline", str(tmp_path / "missing"), "--incoming", str(idir)]
        )
        == 2
    )

    k_aud = "lex-v13-aud-key"
    monkeypatch.setattr(settings, "auth_mode", "api_key")
    monkeypatch.setattr(
        settings,
        "auth_api_keys_json",
        json.dumps(
            {
                hash_api_key(k_aud): {
                    "tenant_id": "t-auth",
                    "role": "auditor",
                    "subject": "aud1",
                }
            }
        ),
    )
    b_dump = [d.model_dump(mode="json") for d in preset.baseline_documents or []]
    i_dump = [d.model_dump(mode="json") for d in preset.incoming_documents or []]
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        r_list = await client.post(
            "/mcp",
            headers={"X-API-Key": k_aud},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        names = {t["name"] for t in r_list.json()["result"]["tools"]}
        assert (
            len(names) == 20
            and {"diff_deal_room_rounds", "resolve_signoff_matrix"} <= names
        )

        spoof = await client.post(
            "/mcp",
            headers={"X-API-Key": k_aud},
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "diff_deal_room_rounds",
                    "arguments": {
                        "tenant_id": "t-evil",
                        "baseline_documents": b_dump,
                        "incoming_documents": i_dump,
                    },
                },
            },
        )
        assert spoof.status_code == 200 and spoof.json()["error"]["code"] == -32003

        ok_m = await client.post(
            "/mcp",
            headers={"X-API-Key": k_aud},
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "resolve_signoff_matrix",
                    "arguments": {
                        "packet_id": "MCP-PKT",
                        "documents": i_dump,
                        "as_of_date": "2026-12-07",
                    },
                },
            },
        )
        assert (
            ok_m.status_code == 200
            and ok_m.json()["result"]["structuredContent"]["signoff_matrix"][
                "is_hard_blocked"
            ]
            is True
        )
