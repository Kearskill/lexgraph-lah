"""Comprehensive Phase 4 integration tests for v2.0 REST API, RBAC, CLI, and MCP."""

from __future__ import annotations

import base64
import io
import json
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from urllib.parse import quote

import httpx
import pytest

from lexgraph_lah.attestation.bundle import verify_lexpack_bundle
from lexgraph_lah.cli.commands import dispatch_cli_subcommand
from lexgraph_lah.config import settings
from lexgraph_lah.main import app
from lexgraph_lah.security.auth import hash_api_key
from lexgraph_lah.spreadsheet import (
    assemble_xlsx_bytes,
    inspect_xlsx_security,
    parse_xlsx_workbook,
)


def _sample_breaching_xlsx(*, include_nric: str | None = None) -> bytes:
    pic = f"Contact: {include_nric}" if include_nric else "Billing Desk"
    return assemble_xlsx_bytes(
        [
            (
                "Pricing",
                [
                    ["Item", "Amount MYR", "Notes"],
                    ["Consolidated Billing", 15000, f"Consolidated e-invoice ({pic})"],
                    ["Interest Schedule", "Rule-of-78", "Pre-computed flat add-on"],
                ],
            )
        ]
    )


def _assert_review_copy(xlsx_bytes: bytes) -> None:
    """The figures are as they were, with a finding beside the breaching line."""
    cells = parse_xlsx_workbook(xlsx_bytes).sheets["Pricing"].cells
    assert cells["B2"].raw_value == 15000
    assert "RM 15,000.00" in str(cells["D2"].raw_value)
    assert "880101-14-5521" not in str(cells["C2"].raw_value)


@pytest.mark.asyncio
async def test_v2_rest_rbac_cas_tenant_isolation_remediate_and_deal_room_zip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    k_view = "lex-v2-view"
    k_aud = "lex-v2-aud"
    k_other = "lex-v2-other"
    monkeypatch.setattr(settings, "auth_mode", "api_key")
    monkeypatch.setattr(
        settings,
        "auth_api_keys_json",
        json.dumps(
            {
                hash_api_key(k_view): {
                    "tenant_id": "t-v2-a",
                    "role": "viewer",
                    "subject": "view1",
                },
                hash_api_key(k_aud): {
                    "tenant_id": "t-v2-a",
                    "role": "auditor",
                    "subject": "aud1",
                },
                hash_api_key(k_other): {
                    "tenant_id": "t-v2-b",
                    "role": "admin",
                    "subject": "adm-b",
                },
            }
        ),
    )

    xlsx_bytes = _sample_breaching_xlsx(include_nric="880101-14-5521")
    h_view = {"X-API-Key": k_view}
    h_aud = {"X-API-Key": k_aud}
    h_other = {"X-API-Key": k_other}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        # 1. RBAC: viewer denied POST v2 endpoints; spoofed X-Tenant-ID rejected (403)
        r_v_exp = await client.post(
            "/api/v1/exposure/calculate",
            headers=h_view,
            json={"raw_text": "Maximum liability capped at RM 10,000."},
        )
        assert r_v_exp.status_code == 403

        r_spoof = await client.post(
            "/api/v1/exposure/calculate",
            headers={**h_aud, "X-Tenant-ID": "t-v2-b"},
            json={"raw_text": "Maximum liability capped at RM 10,000."},
        )
        assert r_spoof.status_code == 403

        # 2. Auditor calculates quantitative exposure + Act 378 stamp duty
        r_exp = await client.post(
            "/api/v1/exposure/calculate",
            headers=h_aud,
            json={
                "document_id": "EXP-REST-1",
                "raw_text": "Maximum aggregate liability is capped at RM 50,000.",
                "as_of_date": "2026-09-15",
                "regimes": ["ACT_709", "ACT_854", "ACT_378"],
                "total_contract_value_myr": "500000.00",
                "instrument_type": "service_agreement",
            },
        )
        assert r_exp.status_code == 200
        exp_j = r_exp.json()
        assert exp_j["telemetry"]["total_tokens"] == 0
        assert len(exp_j["cap_illusion_witnesses"]) >= 1

        # 3. remediate-xlsx: json / xlsx / lexpack + viewer RBAC check
        assert (
            await client.post(
                "/api/v1/spreadsheet/remediate-xlsx",
                headers=h_view,
                files={"file": ("sched.xlsx", xlsx_bytes, "application/octet-stream")},
            )
        ).status_code == 403

        r_x_json = await client.post(
            "/api/v1/spreadsheet/remediate-xlsx?format=json",
            headers=h_aud,
            files={"file": ("sched.xlsx", xlsx_bytes, "application/octet-stream")},
        )
        assert r_x_json.status_code == 200
        assert len(r_x_json.json()["schedule_findings"]) >= 1

        r_x_xlsx = await client.post(
            "/api/v1/spreadsheet/remediate-xlsx?format=xlsx",
            headers=h_aud,
            files={"file": ("sched.xlsx", xlsx_bytes, "application/octet-stream")},
        )
        assert r_x_xlsx.status_code == 200
        assert r_x_xlsx.headers.get("X-LexGraph-Manifest-ID")
        assert inspect_xlsx_security(r_x_xlsx.content).quarantined == []
        assert "sched-reviewed.xlsx" in r_x_xlsx.headers["content-disposition"]
        _assert_review_copy(r_x_xlsx.content)

        r_x_lex = await client.post(
            "/api/v1/spreadsheet/remediate-xlsx?format=lexpack",
            headers=h_aud,
            files={"file": ("sched.xlsx", xlsx_bytes, "application/octet-stream")},
        )
        assert r_x_lex.status_code == 200
        assert verify_lexpack_bundle(r_x_lex.content)["verified"] is True
        with zipfile.ZipFile(io.BytesIO(r_x_lex.content)) as pack:
            (copy,) = [n for n in pack.namelist() if n.endswith(".xlsx")]
            _assert_review_copy(pack.read(copy))

        # A file name in any script, and values that make no sense
        r_name = await client.post(
            "/api/v1/spreadsheet/remediate-xlsx",
            headers=h_aud,
            files={"file": ('价目表 "A".xlsx', xlsx_bytes, "application/octet-stream")},
        )
        assert r_name.status_code == 200
        assert quote("价目表") in r_name.headers["content-disposition"]
        for bad in (
            {"as_of_date": "31/12/2026"},
            {"total_contract_value_myr": "a lot"},
            {"format": "pdf"},
        ):
            r_bad = await client.post(
                "/api/v1/spreadsheet/remediate-xlsx",
                headers=h_aud,
                files={"file": ("sched.xlsx", xlsx_bytes, "application/octet-stream")},
                data=bad,
            )
            assert r_bad.status_code == 422, bad

        # 4. /compliance/upload accepts .xlsx natively
        r_up = await client.post(
            "/compliance/upload",
            headers=h_aud,
            files={"file": ("sched.xlsx", xlsx_bytes, "application/octet-stream")},
            data={"regimes": "ACT_53,ACT_873", "as_of_date": "2026-09-15"},
        )
        assert r_up.status_code == 200
        assert r_up.json()["security_report"]["source_format"] == "xlsx"

        # 5. Deal-Room ZIP mixing .txt + .xlsx shares same PII token across both
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "MSA.txt",
                "Clause 1 Master Services Agreement. Data Officer NRIC 880101-14-5521. Notify breach within 24 hours.",
            )
            zf.writestr("Pricing.xlsx", xlsx_bytes)
        r_dz = await client.post(
            "/api/v1/deal-room/upload-zip",
            headers=h_aud,
            files={"file": ("packet.zip", zbuf.getvalue(), "application/zip")},
            data={"packet_id": "V2-ZIP-PKT", "audit_session_id": "v2-zip-sess"},
        )
        assert r_dz.status_code == 200
        dz_j = r_dz.json()
        assert len(dz_j["documents"]) == 2
        assert dz_j["pii_scrub_summary"]["redaction_count"] >= 2

        # 6. Obligation runtime compile -> CAS event -> 409 conflict -> 404 cross-tenant -> .ics viewer GET
        r_comp = await client.post(
            "/api/v1/runtime/obligations/compile",
            headers=h_aud,
            json={
                "document_id": "OBL-REST-1",
                "ledger_id": "OBL-V2-LEDGER",
                "territory": "Johor",
                "weekend_override": "fri_sat",
            },
        )
        assert r_comp.status_code == 200
        assert r_comp.json()["version"] == 1

        r_ev1 = await client.post(
            "/api/v1/runtime/obligations/OBL-V2-LEDGER/events",
            headers=h_aud,
            json={
                "event_type": "CONTRACT_SIGNED",
                "occurred_at": "2026-08-27T10:00:00+08:00",
                "expected_version": 1,
            },
        )
        assert r_ev1.status_code == 200
        assert r_ev1.json()["ledger"]["version"] == 2

        # Stale version -> 409
        r_stale = await client.post(
            "/api/v1/runtime/obligations/OBL-V2-LEDGER/events",
            headers=h_aud,
            json={
                "event_type": "CLOCK_TICK",
                "occurred_at": "2026-09-01T10:00:00+08:00",
                "expected_version": 1,
            },
        )
        assert r_stale.status_code == 409

        # Cross-tenant -> 404
        assert (
            await client.post(
                "/api/v1/runtime/obligations/OBL-V2-LEDGER/events",
                headers=h_other,
                json={
                    "event_type": "CLOCK_TICK",
                    "occurred_at": "2026-09-01T10:00:00+08:00",
                },
            )
        ).status_code == 404
        assert (
            await client.get(
                "/api/v1/runtime/obligations/OBL-V2-LEDGER/calendar.ics",
                headers=h_other,
            )
        ).status_code == 404

        # Viewer same tenant GET calendar.ics -> 200 text/calendar
        r_ics = await client.get(
            "/api/v1/runtime/obligations/OBL-V2-LEDGER/calendar.ics",
            headers=h_view,
        )
        assert r_ics.status_code == 200
        assert "text/calendar" in r_ics.headers["content-type"]
        assert "BEGIN:VCALENDAR" in r_ics.text


def test_v2_cli_subcommands_formats(tmp_path: Path) -> None:
    xlsx_path = tmp_path / "trap.xlsx"
    xlsx_path.write_bytes(_sample_breaching_xlsx())
    contract_path = tmp_path / "contract.txt"
    contract_path.write_text(
        "Maximum aggregate liability is capped at RM 20,000.", encoding="utf-8"
    )

    # 1. exposure CLI formats
    for fmt, ext in (
        ("json", "json"),
        ("table", "txt"),
        ("markdown", "md"),
        ("sarif", "sarif"),
        ("junit", "xml"),
    ):
        out_p = tmp_path / f"exp.{ext}"
        rc = dispatch_cli_subcommand(
            "exposure",
            ["--file", str(contract_path), "--format", fmt, "--output", str(out_p)],
        )
        assert rc == 0
        txt = out_p.read_text(encoding="utf-8")
        if fmt == "sarif":
            assert json.loads(txt)["version"] == "2.1.0"
        elif fmt == "junit":
            assert ET.fromstring(txt).tag == "testsuites"

    # 2. xlsx-audit CLI + review copy
    review_p = tmp_path / "reviewed.xlsx"
    sarif_x = tmp_path / "xlsx.sarif"
    assert (
        dispatch_cli_subcommand(
            "xlsx-audit",
            [
                str(xlsx_path),
                "--review-out",
                str(review_p),
                "--format",
                "sarif",
                "--output",
                str(sarif_x),
                "--fail-on",
                "NONE",
            ],
        )
        == 0
    )
    _assert_review_copy(review_p.read_bytes())
    assert json.loads(sarif_x.read_text(encoding="utf-8"))["version"] == "2.1.0"

    # 3. obligations CLI compile -> event -> export-ics
    db_p = str(tmp_path / "obl.sqlite")
    assert (
        dispatch_cli_subcommand(
            "obligations",
            [
                "--action",
                "compile",
                "--db",
                db_p,
                "--ledger-id",
                "CLI-OBL-1",
                "--territory",
                "W.P. Kuala Lumpur",
            ],
        )
        == 0
    )
    assert (
        dispatch_cli_subcommand(
            "obligations",
            [
                "--action",
                "event",
                "--db",
                db_p,
                "--ledger-id",
                "CLI-OBL-1",
                "--event-type",
                "CONTRACT_SIGNED",
            ],
        )
        == 0
    )
    ics_out = tmp_path / "cli.ics"
    assert (
        dispatch_cli_subcommand(
            "obligations",
            [
                "--action",
                "export-ics",
                "--db",
                db_p,
                "--ledger-id",
                "CLI-OBL-1",
                "--output",
                str(ics_out),
            ],
        )
        == 0
    )
    assert "BEGIN:VEVENT" in ics_out.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_v2_mcp_tools_list_and_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    k_aud = "lex-v2-mcp-aud"
    monkeypatch.setattr(settings, "auth_mode", "api_key")
    monkeypatch.setattr(
        settings,
        "auth_api_keys_json",
        json.dumps(
            {
                hash_api_key(k_aud): {
                    "tenant_id": "t-v2-mcp",
                    "role": "auditor",
                    "subject": "aud-mcp",
                }
            }
        ),
    )
    xlsx_b64 = base64.b64encode(_sample_breaching_xlsx()).decode("ascii")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        r_list = await client.post(
            "/mcp",
            headers={"X-API-Key": k_aud},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert r_list.status_code == 200
        names = {t["name"] for t in r_list.json()["result"]["tools"]}
        assert len(names) == 28
        assert {
            "calculate_quantitative_exposure",
            "audit_xlsx_schedule",
            "compile_obligation_automaton",
            "advance_obligation_event",
        } <= names

        # Anti-spoofing -32003
        r_spoof = await client.post(
            "/mcp",
            headers={"X-API-Key": k_aud},
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "calculate_quantitative_exposure",
                    "arguments": {"tenant_id": "evil-t", "raw_text": "Cap RM 1,000."},
                },
            },
        )
        assert r_spoof.json()["error"]["code"] == -32003

        # Call all 4 v2 MCP tools cleanly
        r_exp = await client.post(
            "/mcp",
            headers={"X-API-Key": k_aud},
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "calculate_quantitative_exposure",
                    "arguments": {"raw_text": "Liability capped at RM 20,000."},
                },
            },
        )
        assert (
            len(r_exp.json()["result"]["structuredContent"]["cap_illusion_witnesses"])
            >= 1
        )

        r_xlsx = await client.post(
            "/mcp",
            headers={"X-API-Key": k_aud},
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "audit_xlsx_schedule",
                    "arguments": {"xlsx_base64": xlsx_b64, "remediate": True},
                },
            },
        )
        sc_x = r_xlsx.json()["result"]["structuredContent"]
        assert sc_x["review_metadata"]["source_values_unchanged"] is True

        r_comp = await client.post(
            "/mcp",
            headers={"X-API-Key": k_aud},
            json={
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "compile_obligation_automaton",
                    "arguments": {
                        "document_id": "MCP-DOC",
                        "ledger_id": "MCP-OBL-LEDGER",
                    },
                },
            },
        )
        assert r_comp.json()["result"]["structuredContent"]["version"] == 1

        r_adv = await client.post(
            "/mcp",
            headers={"X-API-Key": k_aud},
            json={
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "advance_obligation_event",
                    "arguments": {
                        "ledger_id": "MCP-OBL-LEDGER",
                        "event_type": "CONTRACT_SIGNED",
                        "occurred_at": "2026-08-24T10:00:00+08:00",
                        "expected_version": 1,
                    },
                },
            },
        )
        assert r_adv.json()["result"]["structuredContent"]["ledger"]["version"] == 2
