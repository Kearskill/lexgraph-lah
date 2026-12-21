"""Integration tests for v2.1.0 LSP codeLens/definition, VS Code, REST, CLI & 28-tool MCP."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from fastapi.testclient import TestClient

from lexgraph_lah.cli.commands import dispatch_cli_subcommand
from lexgraph_lah.lsp.server import ContractLSPServer
from lexgraph_lah.main import app
from lexgraph_lah.mcp.tools import MCP_TOOL_DEFINITIONS, dispatch_mcp_tool
from lexgraph_lah.schemas.domain import ComplianceAttestationManifest
from lexgraph_lah.security.attestation_ledger import default_attestation_ledger


def test_lsp_codelens_definition_and_vscode_manifest() -> None:
    srv = ContractLSPServer()
    init_res, _ = srv.handle_message(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    )
    caps = init_res[0]["result"]["capabilities"]
    assert caps["codeLensProvider"] == {"resolveProvider": False}
    assert caps["definitionProvider"] is True

    text = (
        'Clause 1: "Data Processor" means Syarikat Contoh Sdn Bhd.\n'
        "Clause 2: Refer to Clause 1; Data Processor notifies breach within 96 hours.\n"
    )
    uri = "file:///v21_test.txt"
    srv.handle_message(
        {
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": uri, "text": text}},
        }
    )
    cl_out, _ = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/codeLens",
            "params": {"textDocument": {"uri": uri}},
        }
    )
    lenses = cl_out[0]["result"]
    assert len(lenses) >= 2
    assert "Act 378 Stamp Duty" in lenses[0]["command"]["title"]

    # Jump from "Clause 1" ref on line 1 to line 0
    def_ref, _ = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "textDocument/definition",
            "params": {
                "textDocument": {"uri": uri},
                "position": {"line": 1, "character": 22},
            },
        }
    )
    assert def_ref[0]["result"]["range"]["start"]["line"] == 0

    # Jump from "Data Processor" term usage on line 1 to definition on line 0
    def_term, _ = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "textDocument/definition",
            "params": {
                "textDocument": {"uri": uri},
                "position": {"line": 1, "character": 33},
            },
        }
    )
    assert def_term[0]["result"]["range"]["start"]["line"] == 0

    ext_dir = Path(__file__).resolve().parents[1] / "editors" / "vscode-lexgraph-lah"
    pkg = json.loads((ext_dir / "package.json").read_text(encoding="utf-8"))
    assert pkg["main"] == "./extension.js"
    assert (ext_dir / "extension.js").is_file()
    assert (ext_dir / "language-configuration.json").is_file()


def test_v21_rest_routes_tree_head_routing_and_tenant_isolation() -> None:
    client = TestClient(app)

    # 1. Pareto frontier endpoint
    r_p = client.post(
        "/api/v1/negotiation/pareto-frontier",
        json={
            "document_id": "API-PARETO",
            "raw_text": "Liability capped at RM 50,000. Notify breach within 24 hours.",
            "regimes": ["ACT_709", "ACT_854", "BNM_RMIT"],
            "total_contract_value_myr": "500000.00",
        },
    )
    assert r_p.status_code == 200
    assert r_p.json()["status"] == "FEASIBLE"
    assert len(r_p.json()["packages"]) == 3

    # 2. MyInvois JSON & multipart reconcile endpoints
    inv_json = json.dumps(
        {
            "ID": "API-INV-1",
            "InvoiceTypeCode": "01",
            "IssueDate": "2026-09-15",
            "DocumentCurrencyCode": "MYR",
            "line_items": [
                {
                    "line_id": "1",
                    "classification_code": "004",
                    "line_extension_amount": "15000.00",
                    "tax_amount": "0.00",
                }
            ],
            "tax_exclusive_amount": "15000.00",
            "tax_total_amount": "0.00",
            "payable_amount": "15000.00",
        }
    )
    r_m = client.post(
        "/api/v1/myinvois/reconcile",
        json={"as_of_date": "2026-09-15", "invoices_raw": [inv_json]},
    )
    assert r_m.status_code == 200
    assert any(
        d["code"] == "CONSOLIDATED_OVER_10K_PROHIBITED"
        for d in r_m.json()["discrepancies"]
    )
    r_mp = client.post(
        "/api/v1/myinvois/reconcile",
        data={"as_of_date": "2026-09-15", "document_id": "MP-1"},
        files={"invoice": ("inv.json", inv_json.encode("utf-8"), "application/json")},
    )
    assert r_mp.status_code == 200
    assert r_mp.json()["is_compliant"] is False

    # 3. Merkle tree-head MUST NOT be swallowed by /api/v1/attestation/{manifest_id}
    rec = default_attestation_ledger.record(
        ComplianceAttestationManifest(
            document_id="MERKLE-API-DOC",
            input_doc_sha256="a" * 64,
            graph_state_hash="b" * 64,
            as_of_date=date(2026, 9, 15),
            regimes=["ACT_709"],
            territorial_scope="All Malaysia",
            is_verified_grounded=True,
        ),
        tenant_id="tenant-owner",
    )
    r_th = client.get("/api/v1/attestation/tree-head")
    assert r_th.status_code == 200
    assert r_th.json()["tree_size"] >= 1

    # Owner gets proof; foreign tenant gets 404
    r_ok = client.get(
        f"/api/v1/attestation/{rec.manifest_id}/merkle-proof",
        headers={"X-Tenant-ID": "tenant-owner"},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["manifest_id"] == rec.manifest_id

    r_bad = client.get(
        f"/api/v1/attestation/{rec.manifest_id}/merkle-proof",
        headers={"X-Tenant-ID": "tenant-other"},
    )
    assert r_bad.status_code == 404


def test_v21_cli_and_28_mcp_tools(tmp_path: Path) -> None:
    assert len(MCP_TOOL_DEFINITIONS) == 28
    c_file = tmp_path / "msa.txt"
    c_file.write_text(
        "Liability capped at RM 50,000. Notify breach within 24h.", encoding="utf-8"
    )
    p_out = tmp_path / "pareto.json"
    rc_p = dispatch_cli_subcommand(
        "pareto",
        [
            "--file",
            str(c_file),
            "--as-of",
            "2026-09-15",
            "--tcv-myr",
            "500000",
            "--output",
            str(p_out),
        ],
    )
    assert (
        rc_p == 0
        and json.loads(p_out.read_text(encoding="utf-8"))["status"] == "FEASIBLE"
    )

    inv_file = tmp_path / "inv.json"
    inv_file.write_text(
        json.dumps(
            {
                "ID": "CLI-INV-1",
                "InvoiceTypeCode": "01",
                "IssueDate": "2026-09-15",
                "DocumentCurrencyCode": "MYR",
                "line_items": [
                    {
                        "line_id": "1",
                        "classification_code": "004",
                        "line_extension_amount": "12000.00",
                        "tax_amount": "0.00",
                    }
                ],
                "tax_exclusive_amount": "12000.00",
                "tax_total_amount": "0.00",
                "payable_amount": "12000.00",
            }
        ),
        encoding="utf-8",
    )
    sarif_out = tmp_path / "myi.sarif"
    rc_m = dispatch_cli_subcommand(
        "myinvois-audit",
        [
            "--invoice",
            str(inv_file),
            "--as-of",
            "2026-09-15",
            "--format",
            "sarif",
            "--output",
            str(sarif_out),
        ],
    )
    assert rc_m == 1
    assert json.loads(sarif_out.read_text(encoding="utf-8"))["version"] == "2.1.0"

    # Exercise all 4 new MCP tools
    m_pareto = dispatch_mcp_tool(
        "synthesize_pareto_counteroffers",
        {"raw_text": "Cap RM 50,000.", "regimes": ["ACT_709"]},
    )
    assert m_pareto["status"] == "FEASIBLE"
    m_myi = dispatch_mcp_tool(
        "reconcile_myinvois_artifacts",
        {"invoices_raw": [inv_file.read_text(encoding="utf-8")]},
    )
    assert m_myi["is_compliant"] is False
    m_th = dispatch_mcp_tool("get_attestation_tree_head", {})
    assert "root_hash_sha256" in m_th
    rec = default_attestation_ledger.record(
        ComplianceAttestationManifest(
            document_id="MCP-MERKLE-DOC",
            input_doc_sha256="c" * 64,
            graph_state_hash="d" * 64,
            as_of_date=date(2026, 9, 15),
            regimes=["ACT_709"],
            territorial_scope="All Malaysia",
            is_verified_grounded=True,
        ),
        tenant_id="default-tenant",
    )
    m_inc = dispatch_mcp_tool(
        "verify_merkle_inclusion_proof",
        {"manifest_id": rec.manifest_id, "tenant_id": "default-tenant"},
    )
    assert m_inc["verified"] is True
