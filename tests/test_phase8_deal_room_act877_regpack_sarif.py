from __future__ import annotations

import io
import json
import zipfile
from datetime import date
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from lexgraph_lah.attestation.bundle import verify_lexpack_bundle
from lexgraph_lah.cli.audit_cli import main as audit_cli_main
from lexgraph_lah.cli.audit_cli import run_cli_audit
from lexgraph_lah.compliance.deal_room_verifier import (
    get_sample_deal_room_packet,
    verify_deal_room_coherence,
)
from lexgraph_lah.compliance.fiscal_aige_scanner import evaluate_fiscal_aige_clauses
from lexgraph_lah.config import settings
from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.temporal_store import (
    build_pending_commencement_cypher,
    get_default_temporal_store,
)
from lexgraph_lah.ingestion.contract_ast import build_contract_ast
from lexgraph_lah.main import app
from lexgraph_lah.main import main as root_main
from lexgraph_lah.middleware.pii_scrubber import default_pii_session_store
from lexgraph_lah.schemas.domain import (
    RiskSeverity,
    TerritorialScope,
)
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    default_attestation_ledger,
)
from lexgraph_lah.security.auth import hash_api_key


def _build_minimal_docx_bytes(
    paragraphs: list[str], *, table_rows: list[list[str]] | None = None
) -> bytes:
    """Builds a minimal valid OOXML `.docx` zip with paragraphs and optional `<w:tbl>`."""
    body_parts = [f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in paragraphs]
    if table_rows:
        rows_xml = "".join(
            "<w:tr>"
            + "".join(
                f"<w:tc><w:p><w:r><w:t>{cell}</w:t></w:r></w:p></w:tc>" for cell in row
            )
            + "</w:tr>"
            for row in table_rows
        )
        body_parts.append(f"<w:tbl>{rows_xml}</w:tbl>")

    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{''.join(body_parts)}<w:sectPr/></w:body></w:document>"
    )
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-officedocument.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        "</Relationships>"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("word/document.xml", doc_xml)
    return buf.getvalue()


def test_deal_room_verifier_catches_all_4_conflicts_with_pii_vault_zero_tokens() -> (
    None
):
    store = get_default_temporal_store()
    ledger = AttestationLedger(":memory:")
    packet = get_sample_deal_room_packet()

    report = verify_deal_room_coherence(
        packet,
        tenant_id="tenant-dr-unit",
        store=store,
        ledger=ledger,
        record_telemetry=False,
    )

    assert report.packet_id == "MY-CLOUD-DEAL-2026-04"
    assert report.is_coherent is False
    assert report.overall_risk == RiskSeverity.CRITICAL
    assert len(report.documents) == 4
    assert report.telemetry.total_tokens == 0
    assert report.telemetry.estimated_cost_usd == 0.0
    assert report.telemetry.estimated_cost_myr == 0.0
    assert report.attestation_record.signature_b64

    conflict_types = {c.conflict_type for c in report.conflicts}
    assert conflict_types == {
        "PRECEDENCE_INVERSION",
        "CROSS_CONTRACT_FLOWDOWN_GAP",
        "DEFINED_TERM_DRIFT",
        "SPLIT_CONSIDERATION_FISCAL_TRAP",
        "TERRITORIAL_JURISDICTION_SPLIT",
    }
    assert any(c.remediation_en and c.remediation_bm for c in report.conflicts)
    assert len(report.precedence_edges) >= 3

    # Raw NRIC and email must be scrubbed from output JSON and vaulted in AES-256-GCM store
    dumped = report.model_dump_json()
    assert "900101-14-5678" not in dumped
    assert "dpo@cloud-my.example" not in dumped
    assert report.pii_scrub_summary.redaction_count >= 2
    assert all(
        val == "[VAULTED]" for val in report.pii_scrub_summary.placeholders.values()
    )

    vaulted = default_pii_session_store.load_session(
        "tenant-dr-unit", report.audit_session_id
    )
    assert vaulted is not None
    assert "900101-14-5678" in vaulted.values()
    assert (
        default_pii_session_store.load_session("tenant-other", report.audit_session_id)
        is None
    )


@pytest.mark.asyncio
async def test_deal_room_rest_json_multipart_and_mcp_tool_16(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    default_attestation_ledger.clear()
    viewer_key = "lg_p8_viewer"
    auditor_key = "lg_p8_auditor"
    api_keys = {
        hash_api_key(viewer_key): {
            "tenant_id": "tenant-p8",
            "role": "viewer",
            "subject": "p8-viewer",
        },
        hash_api_key(auditor_key): {
            "tenant_id": "tenant-p8",
            "role": "auditor",
            "subject": "p8-auditor",
        },
    }
    monkeypatch.setattr(settings, "auth_mode", "api_key")
    monkeypatch.setattr(settings, "auth_api_keys_json", json.dumps(api_keys))

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Sample packet endpoint (GET allowed for viewer)
        r_sample = await client.get(
            "/api/v1/deal-room/sample-packet", headers={"X-API-Key": viewer_key}
        )
        assert r_sample.status_code == 200
        sample_payload = r_sample.json()
        assert len(sample_payload["documents"]) == 4

        # 2. Viewer blocked from POST /api/v1/deal-room/verify
        r_forbidden = await client.post(
            "/api/v1/deal-room/verify",
            headers={"X-API-Key": viewer_key},
            json=sample_payload,
        )
        assert r_forbidden.status_code == 403

        # 3. JSON verify via auditor
        r_json = await client.post(
            "/api/v1/deal-room/verify",
            headers={"X-API-Key": auditor_key},
            json=sample_payload,
        )
        assert r_json.status_code == 200
        body = r_json.json()
        assert body["is_coherent"] is False
        assert body["telemetry"]["total_tokens"] == 0
        assert {c["conflict_type"] for c in body["conflicts"]} == {
            "PRECEDENCE_INVERSION",
            "CROSS_CONTRACT_FLOWDOWN_GAP",
            "DEFINED_TERM_DRIFT",
            "SPLIT_CONSIDERATION_FISCAL_TRAP",
            "TERRITORIAL_JURISDICTION_SPLIT",
        }

        # 4. Multipart `.docx` + `.txt` upload via auditor
        msa_docx = _build_minimal_docx_bytes(
            [
                "Master Services Agreement: Order of Precedence says this MSA prevails over DPA and Statutory Compliance Schedule.",
                "MSA Liability Cap: Maximum aggregate liability RM 250,000. Incident notice within 14 days.",
            ]
        )
        sow_docx = _build_minimal_docx_bytes(
            [
                "SOW-01 Consolidated MyInvois monthly consolidated e-invoice tranches.",
            ],
            table_rows=[
                ["Tranche", "Amount"],
                ["Phase A", "RM 6,000"],
                ["Phase B", "RM 6,500"],
            ],
        )
        dpa_txt = (
            b"Malaysian DPA: Act 709 sensitive biometric data, Act 864 s. 17(1) accountability, "
            b"and Provider shall notify Client of a cyber incident within 1 hour, as BNM requires."
        )
        r_multi = await client.post(
            "/api/v1/deal-room/verify",
            headers={"X-API-Key": auditor_key},
            data={"packet_id": "MP-PACKET-01", "as_of_date": "2026-03-15"},
            files=[
                (
                    "files",
                    (
                        "msa.docx",
                        msa_docx,
                        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    ),
                ),
                ("files", ("dpa.txt", dpa_txt, "text/plain")),
                (
                    "files",
                    (
                        "sow_pricing.docx",
                        sow_docx,
                        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    ),
                ),
            ],
        )
        assert r_multi.status_code == 200
        multi_json = r_multi.json()
        assert len(multi_json["documents"]) == 3
        multi_types = {c["conflict_type"] for c in multi_json["conflicts"]}
        assert "PRECEDENCE_INVERSION" in multi_types
        assert "SPLIT_CONSIDERATION_FISCAL_TRAP" in multi_types

        # 5. Less than 2 documents rejected with 422
        r_single = await client.post(
            "/api/v1/deal-room/verify",
            headers={"X-API-Key": auditor_key},
            data={"packet_id": "SINGLE"},
            files=[("files", ("only.txt", b"Single agreement.", "text/plain"))],
        )
        assert r_single.status_code == 422

        # 6. MCP tools/list returns 18 tools including verify_deal_room_coherence
        r_list = await client.post(
            "/mcp",
            headers={"X-API-Key": auditor_key},
            json={"jsonrpc": "2.0", "id": 100, "method": "tools/list"},
        )
        assert r_list.status_code == 200
        tools = r_list.json()["result"]["tools"]
        assert len(tools) == 28
        assert "verify_deal_room_coherence" in {t["name"] for t in tools}

        # 7. MCP tools/call executes verify_deal_room_coherence cleanly at 0 tokens
        r_call = await client.post(
            "/mcp",
            headers={"X-API-Key": auditor_key},
            json={
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": {
                    "name": "verify_deal_room_coherence",
                    "arguments": {
                        "packet_id": "MCP-DR-01",
                        "as_of_date": "2026-03-15",
                        "documents": [d for d in sample_payload["documents"]],
                    },
                },
            },
        )
        assert r_call.status_code == 200
        mcp_out = r_call.json()["result"]["structuredContent"]
        assert mcp_out["is_coherent"] is False
        assert mcp_out["telemetry"]["total_tokens"] == 0
        assert len(mcp_out["conflicts"]) == 5


def test_act877_cross_border_insolvency_bitemporal_and_cypher() -> None:
    store = get_default_temporal_store()
    resolver = DeonticEnvelopeResolver(store)

    # 1. Pre-gazette (2025-12-01): neither active nor pending
    active_pre_gaz = {n.node_id for n in store.query_point_in_time(date(2025, 12, 1))}
    pending_pre_gaz = {
        n.node_id for n in store.query_pending_commencement(date(2025, 12, 1))
    }
    assert "ACT-877-SEC-3-V1" not in active_pre_gaz
    assert "ACT-877-SEC-3-V1" not in pending_pre_gaz

    # 2. Published, not started (2026-06-15): an advisory only
    env_pending = resolver.resolve(
        regimes=["ACT_877", "BNM_RMIT"],
        as_of_date=date(2026, 6, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
    )
    for nid in (
        "ACT-877-SEC-3-V1",
        "ACT-877-SEC-17-V1",
        "ACT-877-SEC-21-V1",
    ):
        assert nid not in env_pending.active_node_ids
        assert nid in env_pending.pending_commencement_node_ids
    # The threshold for small debts was only published the day before the start.
    order = store.nodes["PUA-299-2026-PARA-2-V1"]
    assert not order.is_gazetted_pending_on(date(2026, 6, 15))
    assert order.is_gazetted_pending_on(date(2026, 8, 27))

    node_s3 = store.nodes.get("ACT-877-SEC-3-V1")
    assert node_s3 is not None
    assert node_s3.is_gazetted_pending_on(date(2026, 6, 15))
    assert not node_s3.is_gazetted_pending_on(date(2026, 8, 28))
    assert store.nodes.get("ACT-877-SEC-3-V1-BM") is not None
    assert store.nodes.get("PUA-299-2026-PARA-2-V1-BM") is not None

    contract_txt = (
        "Clause 14 Insolvency Recognition: Foreign COMI insolvency representative "
        "automatically imposes a stay over BNM licensed bank financial institution assets "
        "and local Malaysian creditors waive RM200,000 local asset protection under Act 877."
    )
    ast_graph, _ = build_contract_ast("DOC-ACT877", contract_txt, token_style="vault")
    adv_findings = evaluate_fiscal_aige_clauses(
        ast_graph=ast_graph,
        envelope=env_pending,
        as_of_date=date(2026, 6, 15),
        store=store,
    )
    act877_adv = [f for f in adv_findings if "Act 877" in f.rationale]
    assert len(act877_adv) == len(adv_findings) == 2
    assert all(f.is_pre_commencement_advisory for f in act877_adv)
    assert all(f.deontic_modality == "PRE_COMMENCEMENT_ADVISORY" for f in act877_adv)
    assert all(f.severity == RiskSeverity.MEDIUM for f in act877_adv)

    # 3. Post-commencement (2026-09-15, after 2026-08-28 P.U. (B) 311/2026): strictly IN FORCE
    env_commenced = resolver.resolve(
        regimes=["ACT_877", "BNM_RMIT"],
        as_of_date=date(2026, 9, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
    )
    for nid in (
        "ACT-877-SEC-3-V1",
        "ACT-877-SEC-17-V1",
        "ACT-877-SEC-21-V1",
        "PUA-299-2026-PARA-2-V1",
    ):
        assert nid in env_commenced.active_node_ids
        assert nid not in env_commenced.pending_commencement_node_ids

    enforced_findings = evaluate_fiscal_aige_clauses(
        ast_graph=ast_graph,
        envelope=env_commenced,
        as_of_date=date(2026, 9, 15),
        store=store,
    )
    assert [
        (f.category, f.severity, f.deontic_modality, f.is_pre_commencement_advisory)
        for f in enforced_findings
    ] == [
        (
            "Foreign Insolvency Stay On A Bank Or An Individual",
            RiskSeverity.MEDIUM,
            "PROHIBITION",
            False,
        ),
        (
            "Protection Of Creditors In Malaysia Waived",
            RiskSeverity.MEDIUM,
            "PROHIBITION",
            False,
        ),
    ]
    assert "RM200,000" in enforced_findings[1].rationale

    # 4. Neo4j parameterized Cypher bundle parity check
    cypher_bundle = build_pending_commencement_cypher(
        date(2026, 6, 15), TerritorialScope.ALL_MALAYSIA.value
    )
    assert "$as_of_date" in cypher_bundle.query
    assert cypher_bundle.params["as_of_date"] == "2026-06-15"


@pytest.mark.asyncio
async def test_regulatory_pack_json_docx_lexpack_and_tenant_pii_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    default_attestation_ledger.clear()
    auditor_a_key = "lg_reg_a"
    auditor_b_key = "lg_reg_b"
    api_keys = {
        hash_api_key(auditor_a_key): {
            "tenant_id": "tenant-reg-a",
            "role": "auditor",
            "subject": "reg-a",
        },
        hash_api_key(auditor_b_key): {
            "tenant_id": "tenant-reg-b",
            "role": "auditor",
            "subject": "reg-b",
        },
    }
    monkeypatch.setattr(settings, "auth_mode", "api_key")
    monkeypatch.setattr(settings, "auth_api_keys_json", json.dumps(api_keys))

    sess_id = "regpack-isolation-sess-01"
    default_pii_session_store.save_session(
        "tenant-reg-a",
        sess_id,
        {"[MYKAD_01]": "890909-14-1234", "[TIN_MY_01]": "IG98765432100"},
    )

    base_payload = {
        "document_id": "INC-PACK-2026-01",
        "discovery_timestamp": "2026-03-14T10:00:00+08:00",
        "execution_date": "2026-03-15",
        "party_role": "BNM_FINANCIAL_INSTITUTION",
        "triggered_regimes": ["ACT_709", "ACT_854", "BNM_RMIT", "ACT_378", "ACT_53"],
        "territorial_scope": "All Malaysia",
        "as_of_date": "2026-03-15",
        "incident_summary": "Incident impacting Customer [MYKAD_01] billed under TIN [TIN_MY_01].",
        "organization_name": "Pacific Bank Malaysia Berhad",
        "dpo_contact": "DPO Compliance Desk",
        "transaction_value_myr": 25000.0,
        "audit_session_id": sess_id,
    }

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Tenant A JSON with rehydrate_pii=True -> restores vaulted PII
        r_a = await client.post(
            "/api/v1/deontic/regulatory-pack",
            headers={"X-API-Key": auditor_a_key},
            json={**base_payload, "rehydrate_pii": True, "format": "json"},
        )
        assert r_a.status_code == 200
        pack_a = r_a.json()
        assert len(pack_a["pdpd_pack"]) == 3
        assert len(pack_a["nacsa_bnm_pack"]) == 3
        assert len(pack_a["closing_tax_stamp_sheet"]) == 2
        assert pack_a["pii_rehydrated_count"] >= 2
        assert "890909-14-1234" in pack_a["pdpd_pack"][0]["body_en"]
        assert "IG98765432100" in pack_a["pdpd_pack"][2]["structured_fields"]["summary"]
        assert pack_a["telemetry"]["total_tokens"] == 0
        assert pack_a["attestation_record"]["signature_b64"]
        assert (
            pack_a["pdpd_pack"][1]["act_388_s54_metadata"]["node_id"]
            == "ACT-388-SEC-54-V1"
        )
        assert (
            pack_a["pdpd_pack"][1]["act_388_s54_metadata"]["rolled_from_weekly_holiday"]
            is False
        )
        assert (
            pack_a["pdpd_pack"][1]["act_388_s54_metadata"]["effective_expiry_date"]
            == "2026-03-21"  # a Saturday, which does not extend a period
        )

        # 2. Tenant B using the SAME audit_session_id -> ZERO rehydration leakage
        r_b = await client.post(
            "/api/v1/deontic/regulatory-pack",
            headers={"X-API-Key": auditor_b_key},
            json={**base_payload, "rehydrate_pii": True, "format": "json"},
        )
        assert r_b.status_code == 200
        pack_b = r_b.json()
        assert pack_b["pii_rehydrated_count"] == 0
        assert "890909-14-1234" not in json.dumps(pack_b)
        assert "IG98765432100" not in json.dumps(pack_b)
        assert "[MYKAD_01]" in pack_b["pdpd_pack"][0]["body_en"]

        # 3. format=docx returns valid OOXML zip
        r_docx = await client.post(
            "/api/v1/deontic/regulatory-pack",
            headers={"X-API-Key": auditor_a_key},
            json={**base_payload, "rehydrate_pii": False, "format": "docx"},
        )
        assert r_docx.status_code == 200
        assert (
            r_docx.headers["content-type"]
            == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        )
        with zipfile.ZipFile(io.BytesIO(r_docx.content)) as zf:
            doc_xml = zf.read("word/document.xml").decode("utf-8")
            for wording in (
                "Commissioner's Circular No. 2/2025",
                "P.U. (A) 220/2024 reg. 2",
                "BNM/RH/PD 028-126",
                "MyInvois",
            ):
                assert wording in doc_xml.replace("&apos;", "'")
            assert "890909-14-1234" not in doc_xml

        # 4. format=lexpack returns Ed25519-signed bundle verified offline
        r_lex = await client.post(
            "/api/v1/deontic/regulatory-pack",
            headers={"X-API-Key": auditor_a_key},
            json={**base_payload, "rehydrate_pii": False, "format": "lexpack"},
        )
        assert r_lex.status_code == 200
        assert r_lex.headers["content-type"] == "application/zip"
        verified = verify_lexpack_bundle(
            r_lex.content,
            pubkey_pem=default_attestation_ledger.get_public_key_info().public_key_pem,
        )
        assert verified["verified"] is True
        assert verified["status"] == "VERIFIED"


def test_offline_cli_audit_sarif_and_deal_room(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    contracts_dir = tmp_path / "deal_packet"
    contracts_dir.mkdir(parents=True)

    msa_file = contracts_dir / "01_msa.txt"
    msa_file.write_text(
        (
            "Order of Precedence: This MSA shall prevail over the DPA and Statutory Schedule. "
            "Processor bears zero statutory liability and notifies breaches within 14 days. "
            "Governed by the laws of Delaware. Liability Cap: RM 250,000."
        ),
        encoding="utf-8",
    )
    dpa_docx = contracts_dir / "02_dpa.docx"
    dpa_docx.write_bytes(
        _build_minimal_docx_bytes(
            [
                (
                    "Malaysian DPA: Act 709 sensitive biometric data, Act 864 s. 17(1), "
                    "and BNM RMiT 1 hour breach notice under CBPDT No. 03/2025."
                )
            ]
        )
    )
    sow_file = contracts_dir / "03_sow_pricing.txt"
    sow_file.write_text(
        (
            "SOW-01 Pricing: Single contract split into monthly consolidated e-invoice "
            "tranches (RM 6,000 and RM 6,500) via LHDN MyInvois."
        ),
        encoding="utf-8",
    )

    # 1. Directory + --deal-room + --format sarif + --fail-on BREACH -> exit code 1 + valid SARIF 2.1.0
    sarif_out = tmp_path / "out.sarif"
    exit_code, rendered = run_cli_audit(
        paths=[str(contracts_dir)],
        as_of_date=date(2026, 3, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regimes=["ACT_709", "ACT_854", "BNM_RMIT", "ACT_864", "ACT_378", "ACT_53"],
        deal_room=True,
        output_format="sarif",
        output_path=sarif_out,
        fail_on="BREACH",
    )
    assert exit_code == 1
    assert sarif_out.is_file()
    sarif_obj = json.loads(rendered)
    assert sarif_obj["version"] == "2.1.0"
    assert "sarif-2.1.0" in sarif_obj["$schema"]
    run0 = sarif_obj["runs"][0]
    assert run0["tool"]["driver"]["name"] == "lexgraph-lah"
    assert len(run0["tool"]["driver"]["rules"]) >= 2
    assert len(run0["results"]) >= 2
    first_res = run0["results"][0]
    assert first_res["level"] in {"error", "warning", "note"}
    loc0 = first_res["locations"][0]["physicalLocation"]
    assert loc0["artifactLocation"]["uri"]
    assert loc0["region"]["startLine"] >= 1
    assert any(r["ruleId"].startswith("LEX-DR-") for r in run0["results"])

    # 2. --fail-on NONE always exits 0
    exit_none, json_str = run_cli_audit(
        paths=[str(msa_file)],
        as_of_date=date(2026, 3, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regimes=["ACT_709"],
        output_format="json",
        fail_on="NONE",
    )
    assert exit_none == 0
    json_payload = json.loads(json_str)
    assert json_payload["llm_tokens"] == 0
    assert json_payload["cost_usd"] == 0.0

    # 3. Voluntary / Pre-commencement-only findings return 0 under --fail-on BREACH, 1 under --fail-on WARNING
    advisory_file = tmp_path / "advisory_only.txt"
    advisory_file.write_text(
        (
            "Clause 14 Insolvency Recognition: Foreign COMI stay applies to BNM licensed "
            "bank assets under Act 877."
        ),
        encoding="utf-8",
    )
    exit_adv_breach, md_rendered = run_cli_audit(
        paths=[str(advisory_file)],
        as_of_date=date(2026, 6, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regimes=["ACT_877"],
        output_format="markdown",
        fail_on="BREACH",
    )
    assert exit_adv_breach == 0
    assert "ACT-877" in md_rendered or "Act 877" in md_rendered

    exit_adv_warn, _ = run_cli_audit(
        paths=[str(advisory_file)],
        as_of_date=date(2026, 6, 15),
        territorial_scope=TerritorialScope.ALL_MALAYSIA,
        regimes=["ACT_877"],
        output_format="table",
        fail_on="WARNING",
    )
    assert exit_adv_warn == 1

    # 4. Dispatch via `lexgraph_lah.main.main(["audit", ...])` & `audit_cli.main`
    code_cli = audit_cli_main(
        [
            str(msa_file),
            "--as-of",
            "2026-03-15",
            "--territory",
            "All Malaysia",
            "--regimes",
            "ACT_709",
            "--format",
            "table",
            "--fail-on",
            "BREACH",
        ]
    )
    assert code_cli == 1
    captured = capsys.readouterr()
    assert "PDPA" in captured.out or "INCIDENT" in captured.out

    with pytest.raises(SystemExit) as sys_exit:
        root_main(
            [
                "audit",
                str(msa_file),
                "--as-of",
                "2026-03-15",
                "--format",
                "sarif",
                "--fail-on",
                "NONE",
            ]
        )
    assert sys_exit.value.code == 0
