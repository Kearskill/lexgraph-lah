"""
Phase 2 Raw `.zip` Deal-Room Ingestion, Deal-Wide PII Token Consistency, `.lexpack.zip` & CLI Tests.
"""

from __future__ import annotations

import io
import json
import os
import zipfile
from datetime import date
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from lexgraph_lah.attestation.bundle import verify_lexpack_bundle
from lexgraph_lah.attestation.verify_cli import main as verify_cli_main
from lexgraph_lah.cli.commands import run_deal_room_cli
from lexgraph_lah.config import settings
from lexgraph_lah.deal_room.ingestor import (
    extract_deal_room_docs_from_zip,
    ingest_deal_room_packet,
)
from lexgraph_lah.drafting.ooxml_builder import OOXMLDocumentBuilder
from lexgraph_lah.drafting.ooxml_verifier import verify_omnibus_addendum_roundtrip
from lexgraph_lah.graph.temporal_store import get_default_temporal_store
from lexgraph_lah.ingestion.contract_ast import extract_contract_paragraphs
from lexgraph_lah.main import app
from lexgraph_lah.middleware.pii_scrubber import (
    EncryptedPIISessionStore,
    ReversiblePIIVault,
)
from lexgraph_lah.schemas.domain import DealRoomPacketRecord, DealRoomVerifyRequest
from lexgraph_lah.security.auth import (
    default_api_key_registry,
    default_rate_limiter,
    hash_api_key,
)


def _make_docx_bytes(
    *,
    title: str,
    paragraphs: list[str],
    table_headers: list[str] | None = None,
    table_rows: list[list[str]] | None = None,
) -> bytes:
    builder = OOXMLDocumentBuilder(
        title=title,
        header_text=f"{title} | LEXGRAPH TEST",
        footer_text="lexgraph-lah test document | Page",
    )
    builder.add_title(title)
    for para in paragraphs:
        builder.add_paragraph(para)
    if table_headers and table_rows:
        widths = [3000] * len(table_headers)
        builder.add_table(table_headers, table_rows, col_widths_dxa=widths)
    return builder.build_bytes()


def _build_deal_zip(
    *,
    nric_shared: str = "880101-14-5678",
    ssm_shared: str = "202001123456",
    tin_shared: str = "IG12345678900",
    email_shared: str = "dpo@syarikat.my",
    nric_sow_extra: str = "951212-10-9999",
    include_apple_junk: bool = True,
) -> bytes:
    msa_docx = _make_docx_bytes(
        title="Master Services Agreement",
        paragraphs=[
            (
                f"Master Services Agreement (Principal Agreement) between Customer SSM {ssm_shared} "
                f"(LHDN TIN {tin_shared}, Director NRIC {nric_shared}, DPO {email_shared}) and Vendor."
            ),
            (
                "Order of Precedence: Commercial terms of this MSA supersede any subordinate "
                "Data Processing Agreement (DPA) or SLA Schedule. Maximum aggregate liability is capped at RM50,000. "
                "Vendor shall notify Customer of a data breach within 30 days. "
                'Clause 1 Definitions: "Personal Data" has the statutory meaning under Act 709 including biometric data.'
            ),
        ],
    )
    dpa_docx = _make_docx_bytes(
        title="Data Processing Addendum",
        paragraphs=[
            (
                f"Data Processing Addendum incorporating Customer SSM {ssm_shared}, LHDN TIN {tin_shared}, "
                f"Officer NRIC {nric_shared}, contact {email_shared}, hotline +6012-3456789."
            ),
            (
                'Definitions: "Personal Data" excludes biometric data and operational metadata. '
                "Vendor shall notify Controller of any personal data or NCII breach within 14 days and "
                "waives BYOK and regulator audit rights. Governed by the laws of Singapore."
            ),
        ],
    )
    sow_docx = _make_docx_bytes(
        title="SOW Pricing Schedule",
        paragraphs=[
            (
                f"Statement of Work for Customer SSM {ssm_shared}, TIN {tin_shared}, signatory NRIC {nric_shared}, "
                f"project manager NRIC {nric_sow_extra}, notice email {email_shared}. "
                "Governed by Sabah Cap. 67 and Peninsular Malaysia Employment Act 1955."
            ),
        ],
        table_headers=["Milestone", "Invoice Basis", "Fee (MYR)"],
        table_rows=[
            ["Tranche 1", "Monthly Consolidated e-Invoice", "RM 6,500"],
            ["Tranche 2", "Monthly Consolidated e-Invoice", "RM 6,800"],
        ],
    )
    subproc_docx = _make_docx_bytes(
        title="Subprocessor Flowdown Schedule",
        paragraphs=[
            (
                f"Sub-Processor Flowdown Addendum for Customer SSM {ssm_shared}, TIN {tin_shared}, "
                f"NRIC {nric_shared}, contact {email_shared}."
            ),
            (
                "Vendor Downstream Sub-Processor Flow-Down Schedule: Vendor shall notify Customer "
                "within 14 days of any personal data or NCII breach, without BYOK key escrow or "
                "regulator audit access."
            ),
        ],
    )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("deal_packet/01_MSA_Master_Agreement.docx", msa_docx)
        zf.writestr("deal_packet/02_DPA_Schedule.docx", dpa_docx)
        zf.writestr("deal_packet/03_SOW_Pricing.docx", sow_docx)
        zf.writestr("deal_packet/04_Subprocessor_Flowdown.docx", subproc_docx)
        if include_apple_junk:
            zf.writestr(
                "__MACOSX/._01_MSA_Master_Agreement.docx", b"apple-resource-fork"
            )
            zf.writestr("deal_packet/README.md", b"# ignored non-contract notes")
    return buf.getvalue()


def test_zip_deal_room_ingestion_roles_and_deal_wide_pii_token_consistency() -> None:
    """
    Verifies `.zip` extraction skips Apple junk, prioritizes filename/title role signals
    even when body references other agreements, and maps identical Malaysian PII onto
    identical tokens (`[MYKAD_01]`, `[SSM_REG_01]`, `[TIN_MY_01]`, `[EMAIL_01]`) across docs.
    """
    nric = "880101-14-5678"
    ssm = "202001123456"
    tin = "IG12345678900"
    email = "dpo@syarikat.my"
    nric_extra = "951212-10-9999"

    zip_bytes = _build_deal_zip(
        nric_shared=nric,
        ssm_shared=ssm,
        tin_shared=tin,
        email_shared=email,
        nric_sow_extra=nric_extra,
    )

    docs = extract_deal_room_docs_from_zip(zip_bytes)
    assert len(docs) == 4
    assert [d.filename for d in docs] == [
        "01_MSA_Master_Agreement.docx",
        "02_DPA_Schedule.docx",
        "03_SOW_Pricing.docx",
        "04_Subprocessor_Flowdown.docx",
    ]
    assert all(d.docx_base64 for d in docs)

    pii_store = EncryptedPIISessionStore(
        backend="memory", encryption_key=os.urandom(32)
    )
    req = DealRoomVerifyRequest(
        packet_id="PKT-ZIP-CONS-01",
        documents=docs,
        as_of_date=date(2026, 9, 15),
        regimes=["ACT_709", "BNM_RMIT", "ACT_53", "ACT_378"],
    )
    analyzed, _findings, merged = ingest_deal_room_packet(
        req,
        tenant_id="tenant-cons-a",
        session_id="sess-zip-cons-01",
        pii_store=pii_store,
    )

    by_name = {d.title: d for d in analyzed}
    assert by_name["01_MSA_Master_Agreement.docx"].role == "MSA"
    assert by_name["02_DPA_Schedule.docx"].role == "DPA"
    assert by_name["03_SOW_Pricing.docx"].role == "SOW_PRICING"
    assert by_name["04_Subprocessor_Flowdown.docx"].role == "SUBPROCESSOR_FLOWDOWN"

    # Zero raw PII leaks anywhere in scrubbed docs or merged report map
    assert all(val == "[VAULTED]" for val in merged.placeholders.values())
    for d in analyzed:
        for secret in (nric, ssm, tin, email):
            assert secret not in d.scrubbed_text

    # Every instrument must share exact identical tokens for recurring PII entities
    msa_ph = by_name["01_MSA_Master_Agreement.docx"].pii_scrub.placeholders
    dpa_ph = by_name["02_DPA_Schedule.docx"].pii_scrub.placeholders
    sow_ph = by_name["03_SOW_Pricing.docx"].pii_scrub.placeholders
    sub_ph = by_name["04_Subprocessor_Flowdown.docx"].pii_scrub.placeholders

    for raw_secret in (nric, ssm, tin, email):
        msa_toks = [k for k, v in msa_ph.items() if v == raw_secret]
        dpa_toks = [k for k, v in dpa_ph.items() if v == raw_secret]
        sow_toks = [k for k, v in sow_ph.items() if v == raw_secret]
        sub_toks = [k for k, v in sub_ph.items() if v == raw_secret]
        assert len(msa_toks) == 1
        assert msa_toks == dpa_toks == sow_toks == sub_toks
        assert msa_toks[0] in by_name["01_MSA_Master_Agreement.docx"].scrubbed_text
        assert dpa_toks[0] in by_name["02_DPA_Schedule.docx"].scrubbed_text
        assert sow_toks[0] in by_name["03_SOW_Pricing.docx"].scrubbed_text
        assert sub_toks[0] in by_name["04_Subprocessor_Flowdown.docx"].scrubbed_text

    # SOW second NRIC gets a distinct sequential token without overwriting [MYKAD_01]
    extra_toks = [k for k, v in sow_ph.items() if v == nric_extra]
    assert len(extra_toks) == 1
    assert extra_toks[0] != next(k for k, v in msa_ph.items() if v == nric)

    # Reloading vault from persisted encrypted session preserves the shared mapping
    restored = ReversiblePIIVault.from_session(
        "tenant-cons-a", "sess-zip-cons-01", store=pii_store
    )
    assert restored is not None
    scrub_again, _ = restored.scrub(f"Side letter referencing {nric} and {email}.")
    assert next(k for k, v in msa_ph.items() if v == nric) in scrub_again
    assert next(k for k, v in msa_ph.items() if v == email) in scrub_again

    # Explicit role_overrides works on extraction
    overridden = extract_deal_room_docs_from_zip(
        zip_bytes,
        role_overrides={"02_DPA_Schedule.docx": "SUBPROCESSOR_FLOWDOWN"},
    )
    assert (
        next(d for d in overridden if d.filename == "02_DPA_Schedule.docx").doc_role
        == "SUBPROCESSOR_FLOWDOWN"
    )


@pytest.mark.asyncio
async def test_zip_deal_room_http_upload_json_and_lexpack_verify_cli_and_rehydration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Verifies POST /api/v1/deal-room/upload-zip across format=json and format=lexpack,
    RBAC + tenant isolation, verified omnibus_addendum.docx, rehydrate_pii gating,
    and offline attestation verify_cli validation.
    """
    default_api_key_registry.clear()
    default_rate_limiter.reset()

    auditor_a = "zip_auditor_a"
    viewer_a = "zip_viewer_a"
    auditor_b = "zip_auditor_b"
    keys = {
        hash_api_key(auditor_a): {
            "tenant_id": "tenant-zip-a",
            "role": "auditor",
            "subject": "a1",
        },
        hash_api_key(viewer_a): {
            "tenant_id": "tenant-zip-a",
            "role": "viewer",
            "subject": "v1",
        },
        hash_api_key(auditor_b): {
            "tenant_id": "tenant-zip-b",
            "role": "auditor",
            "subject": "b1",
        },
    }
    monkeypatch.setattr(settings, "env", "test")
    monkeypatch.setattr(settings, "auth_mode", "api_key")
    monkeypatch.setattr(settings, "auth_api_keys_json", json.dumps(keys))

    nric = "880101-14-5678"
    ssm = "202001123456"
    tin = "IG12345678900"
    email = "dpo@syarikat.my"
    zip_bytes = _build_deal_zip(
        nric_shared=nric, ssm_shared=ssm, tin_shared=tin, email_shared=email
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. Viewer blocked by RBAC (403)
        r_viewer = await client.post(
            "/api/v1/deal-room/upload-zip",
            headers={"X-API-Key": viewer_a},
            files={"file": ("deal.zip", zip_bytes, "application/zip")},
        )
        assert r_viewer.status_code == 403

        # 2. Auditor uploads raw .zip -> format=json
        r_json = await client.post(
            "/api/v1/deal-room/upload-zip",
            headers={"X-API-Key": auditor_a},
            files={"file": ("deal_packet.zip", zip_bytes, "application/zip")},
            data={
                "packet_id": "PKT-ZIP-HTTP-01",
                "as_of_date": "2026-09-15",
                "regimes": "ACT_709,BNM_RMIT,ACT_53,ACT_378",
            },
        )
        assert r_json.status_code == 200
        rep = r_json.json()
        assert rep["packet_id"] == "PKT-ZIP-HTTP-01"
        assert rep["telemetry"]["total_tokens"] == 0
        assert rep["telemetry"]["estimated_cost_usd"] == 0.0
        assert len(rep["documents"]) == 4
        c_types = {c["conflict_type"] for c in rep["conflicts"]}
        assert "CROSS_CONTRACT_FLOWDOWN_GAP" in c_types
        assert "SPLIT_CONSIDERATION_FISCAL_TRAP" in c_types
        assert "PRECEDENCE_INVERSION" in c_types

        # Cross-tenant tenant-zip-b cannot read or compile Omnibus for tenant-zip-a
        r_get_b = await client.get(
            "/api/v1/deal-room/PKT-ZIP-HTTP-01",
            headers={"X-API-Key": auditor_b},
        )
        assert r_get_b.status_code == 404
        r_omnb_b = await client.post(
            "/api/v1/deal-room/PKT-ZIP-HTTP-01/compile-omnibus-addendum",
            headers={"X-API-Key": auditor_b},
        )
        assert r_omnb_b.status_code == 404

        # 3. Upload raw .zip -> format=lexpack (scrubbed by default)
        r_lp_scrub = await client.post(
            "/api/v1/deal-room/upload-zip?format=lexpack&rehydrate_pii=false",
            headers={"X-API-Key": auditor_a},
            files={"file": ("deal_packet.zip", zip_bytes, "application/zip")},
            data={
                "packet_id": "PKT-ZIP-LEX-01",
                "as_of_date": "2026-09-15",
                "regimes": "ACT_709,BNM_RMIT,ACT_53,ACT_378",
            },
        )
        assert r_lp_scrub.status_code == 200
        assert r_lp_scrub.headers["content-type"] == "application/zip"
        assert r_lp_scrub.headers.get("x-lexgraph-post-remediation-verified") == "true"

        scrub_path = tmp_path / "PKT-ZIP-LEX-01.lexpack.zip"
        scrub_path.write_bytes(r_lp_scrub.content)
        assert verify_cli_main(["--bundle", str(scrub_path)]) == 0
        ver_scrub = verify_lexpack_bundle(scrub_path)
        assert ver_scrub["verified"] is True

        with zipfile.ZipFile(io.BytesIO(r_lp_scrub.content), "r") as zf:
            names = set(zf.namelist())
            assert "coherence_report.json" in names
            assert "omnibus_addendum.docx" in names
            omnibus_scrub_bytes = zf.read("omnibus_addendum.docx")
        _, _, omnb_scrub_txt, _, _ = extract_contract_paragraphs(
            file_bytes=omnibus_scrub_bytes, filename="omnibus_addendum.docx"
        )
        for secret in (nric, ssm, tin, email):
            assert secret not in omnb_scrub_txt

        # 4. Upload raw .zip -> format=lexpack&rehydrate_pii=true rehydrates consistent PII
        r_lp_rehyd = await client.post(
            "/api/v1/deal-room/upload-zip?format=lexpack&rehydrate_pii=true",
            headers={"X-API-Key": auditor_a},
            files={"file": ("deal_packet.zip", zip_bytes, "application/zip")},
            data={
                "packet_id": "PKT-ZIP-LEX-REHYD",
                "as_of_date": "2026-09-15",
                "regimes": "ACT_709,BNM_RMIT,ACT_53,ACT_378",
            },
        )
        assert r_lp_rehyd.status_code == 200
        rehyd_path = tmp_path / "PKT-ZIP-LEX-REHYD.lexpack.zip"
        rehyd_path.write_bytes(r_lp_rehyd.content)
        assert verify_cli_main(["--bundle", str(rehyd_path)]) == 0

        with zipfile.ZipFile(io.BytesIO(r_lp_rehyd.content), "r") as zf:
            omnibus_rehyd_bytes = zf.read("omnibus_addendum.docx")
        _, _, omnb_rehyd_txt, _, _ = extract_contract_paragraphs(
            file_bytes=omnibus_rehyd_bytes, filename="omnibus_addendum.docx"
        )
        for secret in (nric, ssm, tin, email):
            assert secret in omnb_rehyd_txt

        # Verify closed-loop round-trip on the bundled omnibus_addendum.docx
        r_pkt = await client.get(
            "/api/v1/deal-room/PKT-ZIP-LEX-REHYD",
            headers={"X-API-Key": auditor_a},
        )
        assert r_pkt.status_code == 200
        pkt_rec = DealRoomPacketRecord.model_validate(r_pkt.json())
        rt = verify_omnibus_addendum_roundtrip(
            omnibus_rehyd_bytes,
            record=pkt_rec,
            tenant_id="tenant-zip-a",
            store=get_default_temporal_store(),
        )
        assert rt.post_remediation_verified is True


@pytest.mark.asyncio
async def test_zip_deal_room_security_rejects_zip_bomb_path_traversal_and_bad_counts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Rejects path traversal (`../`), malformed ZIP, single-file ZIP, and >15-doc ZIP with 422."""
    monkeypatch.setattr(settings, "auth_mode", "disabled")
    transport = ASGITransport(app=app)

    # Path traversal archive
    trav_buf = io.BytesIO()
    with zipfile.ZipFile(trav_buf, "w") as zf:
        zf.writestr("../escape.txt", b"MSA agreement")
        zf.writestr("02_dpa.txt", b"DPA agreement")

    # Single-file archive (< 2 docs)
    one_buf = io.BytesIO()
    with zipfile.ZipFile(one_buf, "w") as zf:
        zf.writestr("01_msa.txt", b"Master Services Agreement")

    # 16-file archive (> 15 docs)
    many_buf = io.BytesIO()
    with zipfile.ZipFile(many_buf, "w") as zf:
        for i in range(16):
            zf.writestr(f"doc_{i:02d}.txt", f"Agreement {i}".encode())

    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        for label, payload_bytes in (
            ("traversal.zip", trav_buf.getvalue()),
            ("bad.zip", b"not-a-zip-archive"),
            ("single.zip", one_buf.getvalue()),
            ("too_many.zip", many_buf.getvalue()),
        ):
            r = await client.post(
                "/api/v1/deal-room/upload-zip",
                files={"file": (label, payload_bytes, "application/zip")},
            )
            assert r.status_code == 422, (
                f"{label} unexpectedly returned {r.status_code}"
            )


def test_cli_deal_room_zip_and_lexpack_export_and_verify_cli(tmp_path: Path) -> None:
    """Verifies `lexgraph-lah deal-room packet.zip --format lexpack` passes offline verify_cli."""
    zip_path = tmp_path / "client_deal_packet.zip"
    zip_path.write_bytes(_build_deal_zip())
    out_lexpack = tmp_path / "CLI-ZIP-DEAL.lexpack.zip"
    out_json = tmp_path / "CLI-ZIP-DEAL.json"

    exit_lp = run_deal_room_cli(
        [
            str(zip_path),
            "--packet-id",
            "CLI-ZIP-DEAL",
            "--as-of",
            "2026-09-15",
            "--format",
            "lexpack",
            "--fail-on",
            "NONE",
            "--output",
            str(out_lexpack),
        ]
    )
    assert exit_lp == 0
    assert out_lexpack.is_file()
    assert verify_cli_main(["--bundle", str(out_lexpack)]) == 0
    ver = verify_lexpack_bundle(out_lexpack)
    assert ver["verified"] is True

    exit_json = run_deal_room_cli(
        [
            str(zip_path),
            "--packet-id",
            "CLI-ZIP-DEAL-JSON",
            "--as-of",
            "2026-09-15",
            "--format",
            "json",
            "--fail-on",
            "NONE",
            "--output",
            str(out_json),
        ]
    )
    assert exit_json == 0
    parsed = json.loads(out_json.read_text(encoding="utf-8"))
    assert parsed["packet_id"] == "CLI-ZIP-DEAL-JSON"
    assert len(parsed["documents"]) == 4
