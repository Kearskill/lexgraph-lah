"""Phase 4 Verification: Holdout Torture Suite & Enterprise Security/Attestation Invariants."""

from __future__ import annotations

import asyncio
import io
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import httpx
import pytest

from evals.holdout_torture_v11 import run_holdout_torture_suite
from lexgraph_lah.api.routes import _COMPLIANCE_CACHE
from lexgraph_lah.compliance.clause_cache import default_clause_cache
from lexgraph_lah.config import settings
from lexgraph_lah.main import app
from lexgraph_lah.security.attestation_ledger import Ed25519AttestationSigner
from lexgraph_lah.security.auth import (
    default_api_key_registry,
    default_rate_limiter,
    hash_api_key,
)


def _run_verify_cli(
    bundle: Path, pubkey: Path | None = None
) -> subprocess.CompletedProcess[str]:
    cmd = [
        sys.executable,
        "-m",
        "lexgraph_lah.attestation.verify_cli",
        "--bundle",
        str(bundle),
    ]
    if pubkey is not None:
        cmd.extend(["--pubkey", str(pubkey)])
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _tamper_zip_entry(src_bytes: bytes, entry_name: str, payload: bytes) -> bytes:
    out = io.BytesIO()
    with (
        zipfile.ZipFile(io.BytesIO(src_bytes), "r") as zin,
        zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zout,
    ):
        for info in zin.infolist():
            raw = payload if info.filename == entry_name else zin.read(info.filename)
            zout.writestr(info.filename, raw)
    return out.getvalue()


def test_v11_holdout_torture_targets() -> None:
    report = run_holdout_torture_suite(trials=5)
    assert report["all_targets_met"] is True, report
    assert report["determinism_pct"] == 100.0
    assert report["adversarial_evasion_rate_pct"] == 0.0
    assert report["docx_roundtrip_verified_pct"] == 100.0
    assert report["temporal_contamination_pct"] == 0.0
    assert report["total_llm_tokens"] == 0
    assert report["total_cost_usd"] == 0.0
    assert report["p50_symbolic_latency_ms"] < 15.0


@pytest.mark.asyncio
async def test_enterprise_rbac_tenant_isolation_mcp_and_offline_lexpack_cli(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    default_api_key_registry.clear()
    default_rate_limiter.reset()
    _COMPLIANCE_CACHE.clear()
    default_clause_cache.clear()

    viewer_key = "v11_viewer_a"
    auditor_a = "v11_auditor_a"
    auditor_b = "v11_auditor_b"
    api_keys_map = {
        hash_api_key(viewer_key): {
            "tenant_id": "tenant-a",
            "role": "viewer",
            "subject": "viewer-a",
        },
        hash_api_key(auditor_a): {
            "tenant_id": "tenant-a",
            "role": "auditor",
            "subject": "auditor-a",
        },
        hash_api_key(auditor_b): {
            "tenant_id": "tenant-b",
            "role": "auditor",
            "subject": "auditor-b",
        },
    }
    monkeypatch.setattr(settings, "env", "test")
    monkeypatch.setattr(settings, "auth_mode", "api_key")
    monkeypatch.setattr(settings, "auth_api_keys_json", json.dumps(api_keys_map))

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        # 1. Unauthenticated access rejected
        assert (await client.get("/graph/nodes")).status_code == 401

        # 2. Viewer cannot mutate /compliance/check or invoke MCP tools/call
        assert (
            await client.post(
                "/compliance/check",
                headers={"X-API-Key": viewer_key},
                json={
                    "document_id": "V11-RBAC-DENY",
                    "raw_text": "Clause 1: Data Processor bears zero statutory liability.",
                },
            )
        ).status_code == 403

        assert (
            await client.post(
                "/mcp",
                headers={"X-API-Key": viewer_key},
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "scrub_malaysian_pii",
                        "arguments": {"text": "test"},
                    },
                },
            )
        ).status_code == 403

        # 3. MCP tools/list preserves exact 18 tools
        r_tools = await client.post(
            "/mcp",
            headers={"X-API-Key": viewer_key},
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        )
        assert r_tools.status_code == 200
        assert len(r_tools.json()["result"]["tools"]) == 18

        # 4. Cross-tenant X-Tenant-ID spoofing rejected
        assert (
            await client.get(
                "/graph/nodes",
                headers={"X-API-Key": auditor_a, "X-Tenant-ID": "tenant-b"},
            )
        ).status_code == 403

        # 5. Tenant-scoped compliance check with contract_end_date + .lexpack.zip bundle isolation
        chk = await client.post(
            "/compliance/check",
            headers={"X-API-Key": auditor_a},
            json={
                "document_id": "V11-SEC-HORIZON",
                "raw_text": (
                    "Clause 1 PDPA: Data Processor shall notify within 24 hours under Act 709 and bears full statutory liability.\n"
                    "Clause 2 Stamp Duty: Agreement stamped under Stamp Act 1949 within 14 days.\n"
                    "Clause 3 NDA: Party shall not report whistleblower complaints to MyCC under Act 712 or Act 713.\n"
                ),
                "as_of_date": "2026-06-01",
                "contract_end_date": "2029-05-31",
                "regimes": ["ACT_709", "ACT_378", "ACT_712"],
                "audit_session_id": "sess-v11-sec",
            },
        )
        assert chk.status_code == 200
        chk_body = chk.json()
        assert chk_body["horizon_sweep"] is not None
        assert chk_body["horizon_sweep"]["token_count"] == 0
        manifest_id = chk_body["attestation_manifest"]["manifest_id"]

        b_owner = await client.get(
            f"/api/v1/attestation/{manifest_id}/bundle?include_docx=true&audit_session_id=sess-v11-sec",
            headers={"X-API-Key": auditor_a},
        )
        assert b_owner.status_code == 200

        b_other_tenant = await client.get(
            f"/api/v1/attestation/{manifest_id}/bundle?include_docx=true&audit_session_id=sess-v11-sec",
            headers={"X-API-Key": auditor_b},
        )
        assert b_other_tenant.status_code == 404

    # 6. Offline verify_cli passes intact bundle and rejects tampering / wrong pubkey
    bundle_path = tmp_path / "v11_bundle.lexpack.zip"
    pub_path = tmp_path / "v11_pub.pem"
    bundle_path.write_bytes(b_owner.content)
    with zipfile.ZipFile(bundle_path, "r") as zf:
        pub_path.write_bytes(zf.read("public_key.pem"))
        orig_manifest = zf.read("manifest.json")
        orig_sig = zf.read("signature.ed25519")

    ok_proc = await asyncio.to_thread(_run_verify_cli, bundle_path, pub_path)
    assert ok_proc.returncode == 0
    ok_json = json.loads(ok_proc.stdout)
    assert ok_json["verified"] is True
    assert ok_json["status"] == "VERIFIED"

    for label, entry, tampered_bytes in (
        ("manifest", "manifest.json", orig_manifest + b" "),
        (
            "signature",
            "signature.ed25519",
            bytes([orig_sig[0] ^ 0xFF]) + orig_sig[1:],
        ),
    ):
        t_path = tmp_path / f"tampered_{label}.lexpack.zip"
        t_path.write_bytes(_tamper_zip_entry(b_owner.content, entry, tampered_bytes))
        bad_proc = await asyncio.to_thread(_run_verify_cli, t_path)
        assert bad_proc.returncode != 0
        assert json.loads(bad_proc.stdout)["verified"] is False

    wrong_signer = Ed25519AttestationSigner(key_id="v11-wrong-key")
    wrong_pub = tmp_path / "wrong_pub.pem"
    wrong_pub.write_text(wrong_signer.public_key_pem(), encoding="utf-8")
    wrong_proc = await asyncio.to_thread(_run_verify_cli, bundle_path, wrong_pub)
    assert wrong_proc.returncode != 0
    assert json.loads(wrong_proc.stdout)["verified"] is False

    default_api_key_registry.clear()
    default_rate_limiter.reset()
    default_clause_cache.clear()
    _COMPLIANCE_CACHE.clear()


def test_chesterton_architectural_guardrails() -> None:
    line_count = len(
        Path("src/lexgraph_lah/graph/horizon_sweep.py")
        .read_text(encoding="utf-8")
        .splitlines()
    )
    assert line_count < 250
