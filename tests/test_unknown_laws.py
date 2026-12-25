"""A law that does not exist is refused: a check against no law used to look like a pass."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from lexgraph_lah.cli.commands import run_cli
from lexgraph_lah.graph.deontic_solver import (
    ALL_SUPPORTED_REGIMES,
    SEARCH_ONLY_REGIMES,
    infer_node_regime,
    named_regimes,
)
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.lsp.server import ContractLSPServer
from lexgraph_lah.main import app
from lexgraph_lah.mcp.jsonrpc import handle_jsonrpc_message

client = TestClient(app)
TYPO = "ACT_7O9"  # the letter O instead of a zero
REFUSAL = f"'{TYPO}' is not a known law. Use one of: ACT_709, "
LATE = (
    "Clause 1: The Vendor shall notify the Customer of a personal data breach "
    "within 30 days after discovery."
)
LATER = LATE.replace("30", "90")
DATES = {"from_date": "2024-06-01", "to_date": "2026-06-01"}
FOUND_AT = {"discovery_timestamp": "2026-12-01T10:00:00"}


def test_the_known_laws_are_those_of_the_corpus() -> None:
    nodes = get_default_temporal_store().nodes.values()
    known = {*ALL_SUPPORTED_REGIMES, *SEARCH_ONLY_REGIMES}
    assert {infer_node_regime(node) for node in nodes} == known


@pytest.mark.parametrize(
    ("name", "codes"),
    [
        ("PDPA", ["ACT_709"]),
        (" akta 709 ", ["ACT_709"]),
        ("CYBERCRIMES_BILL_2026", ["ACT_889"]),
        ("labour", ["ACT_265", "SABAH_CAP67", "SARAWAK_CAP76"]),
        ("ACT_32", ["ACT_32"]),
        ("all", list(ALL_SUPPORTED_REGIMES)),
    ],
)
def test_other_names_of_known_laws_still_work(name: str, codes: list[str]) -> None:
    assert named_regimes([name]) == codes


@pytest.mark.parametrize("laws", [TYPO, f"ACT_709,{TYPO}"])
@pytest.mark.parametrize(
    "command",
    [
        ["audit", "a.txt"],
        ["deal-room", "a.txt", "b.txt"],
        ["diff-rounds", "--baseline", "a.txt", "--incoming", "b.txt"],
        ["exposure", "--file", "a.txt"],
        ["pareto", "--file", "a.txt"],
    ],
    ids=lambda command: command[0],
)
def test_the_command_line_names_the_mistake(
    command: list[str],
    laws: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    Path("a.txt").write_text(LATE, encoding="utf-8")
    Path("b.txt").write_text(LATER, encoding="utf-8")
    assert run_cli([*command, "--regimes", laws]) == 2
    out, err = capsys.readouterr()
    assert REFUSAL in err
    assert out == ""


@pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/compliance/check", {"document_id": "D", "raw_text": LATE}),
        ("/compliance/stream", {"document_id": "D", "raw_text": LATE}),
        ("/api/v1/lineage/delta-audit", {"raw_text": LATE, **DATES}),
        (
            "/api/v1/portfolio/blast-radius",
            {"contracts": [{"contract_id": "C", "raw_text": LATE}], **DATES},
        ),
        ("/api/v1/exposure/calculate", {"raw_text": LATE}),
        ("/api/v1/negotiation/pareto-frontier", {"raw_text": LATE}),
        (
            "/api/v1/negotiation/diff-docx",
            {"baseline_text": LATE, "proposed_text": LATER},
        ),
        (
            "/api/v1/deal-room/verify",
            {
                "packet_id": "P",
                "documents": [
                    {"doc_id": "A", "doc_role": "MSA", "raw_text": LATE},
                    {"doc_id": "B", "doc_role": "DPA", "raw_text": LATER},
                ],
            },
        ),
        ("/api/v1/deontic/incident-playbook", FOUND_AT),
        ("/api/v1/deontic/regulatory-pack", FOUND_AT),
    ],
)
def test_the_api_names_the_mistake(path: str, body: dict[str, Any]) -> None:
    field = "triggered_regimes" if "/deontic/" in path else "regimes"
    assert client.post(path, json={**body, field: ["ACT_709"]}).status_code == 200
    response = client.post(path, json={**body, field: ["ACT_709", TYPO]})
    assert response.status_code == 422
    assert REFUSAL in str(response.json()["detail"])


@pytest.mark.parametrize("place", ["job", "contract"])
def test_a_portfolio_job_is_refused_at_once(place: str) -> None:
    contract = {"contract_id": "C", "raw_text": LATE}
    job: dict[str, Any] = {"contracts": [contract], "regimes": ["ACT_709"], **DATES}
    if place == "job":
        job["regimes"] = [TYPO]
    else:
        job["contracts"] = [{**contract, "regimes": [TYPO]}]
    response = client.post("/api/v1/portfolio/jobs", json=job)
    assert response.status_code == 422
    assert REFUSAL in response.json()["detail"]


def test_uploads_and_queries_name_the_mistake() -> None:
    upload = client.post(
        "/compliance/upload",
        files={"file": ("a.txt", LATE.encode())},
        data={"regimes": TYPO},
    )
    query = client.get("/api/v1/deontic/envelope", params={"regimes": TYPO})
    for response in (upload, query):
        assert response.status_code == 422
        assert REFUSAL in response.json()["detail"]


def test_mcp_names_the_mistake_and_reads_a_plain_text_of_laws() -> None:
    def audit(regimes: Any) -> dict[str, Any]:
        arguments = {"document_id": "D", "raw_text": LATE, "regimes": regimes}
        call = {"name": "audit_and_redline_contract", "arguments": arguments}
        message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": call}
        return asyncio.run(handle_jsonrpc_message(message)) or {}

    assert REFUSAL in audit([TYPO])["error"]["message"]
    assert "SEC-12B" in str(audit("ACT_709, ACT_854")["result"])


def test_the_editor_falls_back_to_all_laws_that_fit() -> None:
    server = ContractLSPServer()
    options = {"initializationOptions": {"regimes": [TYPO]}}
    server.handle_message({"id": 1, "method": "initialize", "params": options})
    document = {"textDocument": {"uri": "file:///a.txt", "text": LATE}}
    server.handle_message({"method": "textDocument/didOpen", "params": document})
    assert server.regimes is None
    assert [d["code"] for d in server.diags["file:///a.txt"]]
