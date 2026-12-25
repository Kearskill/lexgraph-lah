"""Comprehensive unit & integration tests for Epic 3 Bilingual OOXML Drafting."""

from __future__ import annotations

import base64
import io
import json
import zipfile
from datetime import date

import pytest
from httpx import ASGITransport, AsyncClient
from lxml import etree

from lexgraph_lah.attestation.bundle import verify_lexpack_bundle
from lexgraph_lah.compliance.regulatory_pack import compile_regulatory_pack
from lexgraph_lah.deal_room import (
    DealRoomDocumentInput,
    DealRoomVerifyRequest,
    default_deal_room_store,
    get_fintech_5doc_deal_room_packet,
    verify_deal_room_coherence,
)
from lexgraph_lah.drafting import (
    REQUIRED_OOXML_PARTS,
    compile_omnibus_addendum,
    validate_ooxml_package,
)
from lexgraph_lah.main import app
from lexgraph_lah.middleware.pii_scrubber import default_pii_session_store
from lexgraph_lah.schemas.domain import RegulatoryPackRequest
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    default_attestation_ledger,
)
from lexgraph_lah.security.auth import hash_api_key
from lexgraph_lah.security.doc_firewall import scan_document_security


def test_omnibus_addendum_ooxml_structure_bilingual_schedules_and_firewall() -> None:
    default_deal_room_store.clear()
    req = get_fintech_5doc_deal_room_packet()
    rep = verify_deal_room_coherence(
        req, tenant_id="tenant-omnb", record_telemetry=False
    )
    rec = default_deal_room_store.save_packet(
        tenant_id="tenant-omnb", request=req, report=rep
    )

    ledger = AttestationLedger(":memory:")
    docx_bytes, meta = compile_omnibus_addendum(
        rec,
        tenant_id="tenant-omnb",
        rehydrate_pii=False,
        ledger=ledger,
    )
    assert meta["total_tokens"] == 0
    assert meta["estimated_cost_usd"] == 0.0
    assert meta["conflicts_remediated"] == len(rep.conflicts) == 6
    assert meta["validation"]["valid_ooxml"] is True
    assert meta["validation"]["firewall_passed"] is True

    # Independently validate OOXML package and inspect document.xml parts
    val = validate_ooxml_package(docx_bytes, filename="omnibus-test.docx")
    assert val["firewall_findings"] == 0

    with zipfile.ZipFile(io.BytesIO(docx_bytes), "r") as zf:
        names = set(zf.namelist())
        for req_part in REQUIRED_OOXML_PARTS:
            assert req_part in names
        doc_xml_text = zf.read("word/document.xml").decode("utf-8")
        assert "OMNIBUS STATUTORY VARIATION &amp; FLOW-DOWN ADDENDUM" in doc_xml_text
        assert "SCHEDULE 1" in doc_xml_text
        assert "SCHEDULE 2" in doc_xml_text
        assert "BNM/RH/PD 028-126" in doc_xml_text
        assert "Act 53" in doc_xml_text and "Act 378" in doc_xml_text
        assert "[Act 709]" in doc_xml_text
        assert meta["attestation_manifest_id"] in doc_xml_text
        # Styles & numbering & headers/footers well-formed XML
        for part in (
            "word/styles.xml",
            "word/numbering.xml",
            "word/header1.xml",
            "word/footer1.xml",
            "word/_rels/document.xml.rels",
        ):
            etree.fromstring(zf.read(part))

    fw = scan_document_security(
        document_id="REINGEST-OMNB", file_bytes=docx_bytes, filename="omnibus.docx"
    )
    assert fw.passed is True
    assert fw.blocked_injection_count == 0


def test_regulatory_dossier_docx_and_lexpack_structural_and_firewall_integrity() -> (
    None
):
    ledger = AttestationLedger(":memory:")
    req_docx = RegulatoryPackRequest(
        document_id="EPIC3-DOSSIER-01",
        discovery_timestamp="2026-03-15T10:30:00+08:00",
        execution_date=date(2026, 3, 15),
        party_role="BNM_FINANCIAL_INSTITUTION",
        triggered_regimes=["ACT_709", "ACT_854", "BNM_RMIT", "ACT_378", "ACT_53"],
        incident_summary="Incident notice involving SSM 201901001234 and RM 25,000 fee.",
        transaction_value_myr=25000.0,
        format="docx",
    )
    resp_docx, docx_bytes = compile_regulatory_pack(
        req_docx, tenant_id="tenant-reg", ledger=ledger
    )
    assert docx_bytes is not None
    assert len(resp_docx.pdpd_pack) == 3
    assert len(resp_docx.nacsa_bnm_pack) == 3
    assert len(resp_docx.closing_tax_stamp_sheet) == 2

    val = validate_ooxml_package(docx_bytes, filename="reg-dossier.docx")
    assert val["valid_ooxml"] is True
    assert val["firewall_passed"] is True
    with zipfile.ZipFile(io.BytesIO(docx_bytes), "r") as zf:
        assert set(REQUIRED_OOXML_PARTS) <= set(zf.namelist())
        doc_txt = zf.read("word/document.xml").decode("utf-8")
        assert "Entry in the data breach register (keep at least 2 years)" in doc_txt
        assert "P.U. (A) 220/2024 reg. 2" in doc_txt
        assert "Stamping of the signed agreement (30 days)" in doc_txt

    # Lexpack verification
    req_lp = req_docx.model_copy(update={"format": "lexpack"})
    resp_lp, lp_bytes = compile_regulatory_pack(
        req_lp, tenant_id="tenant-reg", ledger=ledger
    )
    assert lp_bytes is not None
    pub_pem = ledger.get_public_key_info().public_key_pem
    ver = verify_lexpack_bundle(lp_bytes, pubkey_pem=pub_pem)
    assert ver["verified"] is True
    assert resp_lp.telemetry.total_tokens == 0


@pytest.mark.asyncio
async def test_omnibus_rest_endpoint_tenant_rehydration_and_mcp_tools_18(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    default_deal_room_store.clear()
    default_attestation_ledger.clear()

    key_a = "lg_ep3_a"
    key_b = "lg_ep3_b"
    api_keys = {
        hash_api_key(key_a): {
            "tenant_id": "tenant-ep3-a",
            "role": "auditor",
            "subject": "a",
        },
        hash_api_key(key_b): {
            "tenant_id": "tenant-ep3-b",
            "role": "auditor",
            "subject": "b",
        },
    }
    monkeypatch.setattr("lexgraph_lah.config.settings.auth_mode", "api_key")
    monkeypatch.setattr(
        "lexgraph_lah.config.settings.auth_api_keys_json", json.dumps(api_keys)
    )

    verify_req = DealRoomVerifyRequest(
        packet_id="PKT-EP3-VAULT-01",
        audit_session_id="sess-ep3-vault-01",
        as_of_date=date(2026, 3, 15),
        regimes=["ACT_709", "ACT_53", "ACT_378"],
        documents=[
            DealRoomDocumentInput(
                doc_id="DOC-MSA",
                title="MSA with SSM 201901001234",
                doc_role="MSA",
                raw_text=(
                    "Order of Precedence: MSA prevails over DPA. Entity SSM 201901001234 "
                    "and officer 900101-14-5678 cap liability at RM 200,000."
                ),
            ),
            DealRoomDocumentInput(
                doc_id="DOC-DPA",
                title="Malaysian DPA",
                doc_role="DPA",
                raw_text="DPA mandates Act 709 s. 9 RM 1,000,000 liability and 72h notice.",
            ),
        ],
    )
    report = verify_deal_room_coherence(
        verify_req, tenant_id="tenant-ep3-a", pii_store=default_pii_session_store
    )
    default_deal_room_store.save_packet(
        tenant_id="tenant-ep3-a", request=verify_req, report=report
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Tenant A compiles with rehydrate_pii=false -> raw PII stays scrubbed
        r_no = await client.post(
            "/api/v1/deal-room/PKT-EP3-VAULT-01/compile-omnibus-addendum",
            headers={"X-API-Key": key_a},
        )
        assert r_no.status_code == 200
        assert r_no.headers["x-lexgraph-pii-rehydrated"] == "0"
        with zipfile.ZipFile(io.BytesIO(r_no.content), "r") as zf:
            xml_no = zf.read("word/document.xml").decode("utf-8")
            assert "201901001234" not in xml_no

        # 2. Tenant A compiles with rehydrate_pii=true -> strictly rehydrated under (tenant-ep3-a, packet)
        r_yes = await client.post(
            "/api/v1/deal-room/PKT-EP3-VAULT-01/compile-omnibus-addendum?rehydrate_pii=true",
            headers={"X-API-Key": key_a},
        )
        assert r_yes.status_code == 200
        assert int(r_yes.headers["x-lexgraph-pii-rehydrated"]) >= 1
        with zipfile.ZipFile(io.BytesIO(r_yes.content), "r") as zf:
            xml_yes = zf.read("word/document.xml").decode("utf-8")
            assert "201901001234" in xml_yes or "900101-14-5678" in xml_yes

        # 3. Tenant B cannot access Tenant A's packet to compile addendum -> 404
        r_b = await client.post(
            "/api/v1/deal-room/PKT-EP3-VAULT-01/compile-omnibus-addendum?rehydrate_pii=true",
            headers={"X-API-Key": key_b},
        )
        assert r_b.status_code == 404

        # 4. MCP lists 18 tools & calls both new tools cleanly
        r_list = await client.post(
            "/mcp",
            headers={"X-API-Key": key_a},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert r_list.status_code == 200
        tool_names = {t["name"] for t in r_list.json()["result"]["tools"]}
        assert len(tool_names) == 28
        assert {
            "compile_deal_room_omnibus_addendum",
            "compile_regulatory_filing_pack",
            "diff_deal_room_rounds",
            "resolve_signoff_matrix",
        } <= tool_names

        r_omnb = await client.post(
            "/mcp",
            headers={"X-API-Key": key_a},
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "compile_deal_room_omnibus_addendum",
                    "arguments": {
                        "packet_id": "PKT-EP3-VAULT-01",
                        "tenant_id": "tenant-ep3-a",
                    },
                },
            },
        )
        assert r_omnb.status_code == 200
        omnb_res = r_omnb.json()["result"]["structuredContent"]
        assert validate_ooxml_package(base64.b64decode(omnb_res["docx_base64"]))[
            "valid_ooxml"
        ]

        r_reg = await client.post(
            "/mcp",
            headers={"X-API-Key": key_a},
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "compile_regulatory_filing_pack",
                    "arguments": {
                        "document_id": "MCP-REG-EP3",
                        "discovery_timestamp": "2026-03-15T10:00:00+08:00",
                        "format": "docx",
                        "tenant_id": "tenant-ep3-a",
                    },
                },
            },
        )
        assert r_reg.status_code == 200
        reg_res = r_reg.json()["result"]["structuredContent"]
        assert validate_ooxml_package(base64.b64decode(reg_res["artifact_base64"]))[
            "valid_ooxml"
        ]
