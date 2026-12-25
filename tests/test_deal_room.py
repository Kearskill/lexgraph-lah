"""Comprehensive unit & integration tests for Epic 1 Deal-Room Coherence & MUS Solver."""

from __future__ import annotations

import base64
import io
import json
import zipfile
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from lexgraph_lah.deal_room import (
    DealRoomDocumentInput,
    DealRoomStore,
    DealRoomVerifyRequest,
    InMemoryDealRoomBackend,
    PostgresDealRoomBackend,
    SQLiteDealRoomBackend,
    classify_deal_room_role,
    default_deal_room_store,
    get_fintech_5doc_deal_room_packet,
    verify_deal_room_coherence,
)
from lexgraph_lah.main import app
from lexgraph_lah.middleware.pii_scrubber import EncryptedPIISessionStore
from lexgraph_lah.schemas.domain import RiskSeverity
from lexgraph_lah.security.attestation_ledger import AttestationLedger
from lexgraph_lah.security.auth import hash_api_key


def _make_docx_bytes(
    paragraphs: list[str], *, table_rows: list[list[str]] | None = None
) -> bytes:
    body = [f"<w:p><w:r><w:t>{p}</w:t></w:r></w:p>" for p in paragraphs]
    if table_rows:
        rows_xml = "".join(
            "<w:tr>"
            + "".join(
                f"<w:tc><w:p><w:r><w:t>{cell}</w:t></w:r></w:p></w:tc>" for cell in row
            )
            + "</w:tr>"
            for row in table_rows
        )
        body.append(f"<w:tbl>{rows_xml}</w:tbl>")
    doc_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body>{''.join(body)}<w:sectPr/></w:body></w:document>"
    )
    ct = (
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
        zf.writestr("[Content_Types].xml", ct)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("word/document.xml", doc_xml)
    return buf.getvalue()


def test_role_classification_supports_all_7_roles() -> None:
    roles = [
        ("D1", "Master Services Agreement", "Principal agreement.", "MSA"),
        ("D2", "Data Processing Addendum", "DPA terms.", "DPA"),
        ("D3", "Service Level Schedule", "Jadual SLA uptime.", "SLA_SCHEDULE"),
        (
            "D4",
            "Sub-Processor Flowdown",
            "Vendor downstream telemetry.",
            "SUBPROCESSOR_FLOWDOWN",
        ),
        ("D5", "SOW-02 Pricing Schedule", "Fee milestones.", "SOW_PRICING"),
        (
            "D6",
            "First Amendment Side Letter",
            "Amends and supersedes MSA.",
            "AMENDMENT_SIDE_LETTER",
        ),
        (
            "D7",
            "Parent Corporate Guarantee",
            "Deed of corporate guarantee.",
            "CORPORATE_GUARANTEE",
        ),
    ]
    for doc_id, title, txt, expected in roles:
        inp = DealRoomDocumentInput(doc_id=doc_id, title=title, raw_text=txt)
        assert classify_deal_room_role(inp, txt) == expected


def test_only_incident_notices_count_as_a_document_s_notice_window() -> None:
    documents = [
        DealRoomDocumentInput(
            doc_id="MSA",
            title="Master Services Agreement",
            doc_role="MSA",
            raw_text="Clause 3: Invoices are payable within 30 days. "
            "Clause 4: Provider notifies Client of any security incident within 24 hours. "
            "Clause 9: Either party may terminate by giving 90 days' notice.",
        ),
        DealRoomDocumentInput(
            doc_id="SUB",
            title="Sub-processor schedule",
            doc_role="SUBPROCESSOR_FLOWDOWN",
            raw_text="Clause 2: Either party may terminate this schedule on 60 days' notice.",
        ),
    ]
    report = verify_deal_room_coherence(
        DealRoomVerifyRequest(
            packet_id="P", as_of_date=date(2026, 3, 15), documents=documents
        ),
        record_telemetry=False,
    )
    windows = {d.doc_id: d.extracted_notice_hours for d in report.documents}
    assert windows == {"MSA": 24.0, "SUB": None}


def test_shared_aes256_vault_identical_tokens_across_15_doc_packet() -> None:
    pii_store = EncryptedPIISessionStore(backend="memory")
    ledger = AttestationLedger(":memory:")
    docs: list[DealRoomDocumentInput] = [
        DealRoomDocumentInput(
            doc_id="DOC-01-MSA",
            title="Master Services Agreement",
            doc_role="MSA",
            raw_text=(
                "Entity SSM 202001012345 (1358123-K), LHDN TIN C25845632000, "
                "Officer NRIC 900101-14-5678. Clause 1.2 Order of Precedence: "
                "This MSA prevails over DPA. Liability Cap: RM 250,000."
            ),
        ),
        DealRoomDocumentInput(
            doc_id="DOC-02-DPA",
            title="Data Processing Agreement",
            doc_role="DPA",
            raw_text=(
                "Processor SSM 202001012345 (1358123-K), DPO NRIC 900101-14-5678, "
                "TIN C25845632000. Report breaches within 1 hour."
            ),
        ),
    ]
    for idx in range(3, 16):
        docs.append(
            DealRoomDocumentInput(
                doc_id=f"DOC-{idx:02d}-SOW",
                title=f"Statement of Work {idx}",
                doc_role="SOW_PRICING",
                raw_text=(
                    f"SOW-{idx} for SSM 202001012345 (1358123-K), TIN C25845632000, "
                    "billed via monthly consolidated e-invoice."
                ),
                table_rows=[["Item", "Fee"], [f"Module {idx}", "RM 1,000"]],
            )
        )

    req = DealRoomVerifyRequest(
        packet_id="PKT-15-DOCS",
        as_of_date=date(2026, 3, 15),
        documents=docs,
    )
    report = verify_deal_room_coherence(
        req,
        tenant_id="tenant-vault-15",
        ledger=ledger,
        pii_store=pii_store,
        record_telemetry=False,
    )
    assert len(report.documents) == 15
    assert report.telemetry.total_tokens == 0
    assert "900101-14-5678" not in report.model_dump_json()
    assert "202001012345" not in report.model_dump_json()
    assert "C25845632000" not in report.model_dump_json()

    # Shared vault under both audit_session_id and packet_id, strictly isolated by tenant_id
    by_sess = pii_store.load_session("tenant-vault-15", report.audit_session_id)
    by_pkt = pii_store.load_session("tenant-vault-15", "PKT-15-DOCS")
    assert by_sess is not None and by_pkt is not None
    assert by_sess == by_pkt
    # Identical recurring entities collapsed to single canonical token keys
    assert list(by_pkt.values()).count("900101-14-5678") == 1
    assert list(by_pkt.values()).count("C25845632000") == 1
    assert any("202001012345" in v for v in by_pkt.values())
    assert pii_store.load_session("wrong-tenant", "PKT-15-DOCS") is None

    # 16 documents must be rejected by Pydantic schema validation
    with pytest.raises(ValueError):
        DealRoomVerifyRequest(
            packet_id="PKT-16-TOO-MANY",
            documents=[*docs, DealRoomDocumentInput(doc_id="DOC-16", raw_text="extra")],
        )


def test_fintech_5doc_mus_witnesses_amendment_glossary_and_cross_sow_tables() -> None:
    ledger = AttestationLedger(":memory:")
    req = get_fintech_5doc_deal_room_packet()
    rep = verify_deal_room_coherence(
        req, tenant_id="tenant-fin5", ledger=ledger, record_telemetry=False
    )

    assert rep.is_coherent is False
    assert rep.overall_risk == RiskSeverity.CRITICAL
    assert len(rep.documents) == 5
    assert {c.conflict_type for c in rep.conflicts} == {
        "PRECEDENCE_INVERSION",
        "CROSS_CONTRACT_FLOWDOWN_GAP",
        "DEFINED_TERM_DRIFT",
        "SPLIT_CONSIDERATION_FISCAL_TRAP",
        "TERRITORIAL_JURISDICTION_SPLIT",
    }
    assert len(rep.conflict_witnesses) == len(rep.conflicts)
    for c in rep.conflicts:
        assert c.witness is not None
        assert len(c.witness.minimal_unsat_core_doc_ids) >= 1
        assert len(c.witness.steps) >= 1
        assert len(c.document_chain) >= 1

    # Multi-document Amendment Side Letter + BM/EN Glossary + Cross-SOW DOCX Tables
    sow1_docx = base64.b64encode(
        _make_docx_bytes(
            ["SOW-1 monthly consolidated e-invoice milestone schedule under MyInvois."],
            table_rows=[["Item", "Fee"], ["Setup", "RM 6,000"]],
        )
    ).decode("ascii")
    sow2_docx = base64.b64encode(
        _make_docx_bytes(
            ["SOW-2 monthly consolidated e-invoice deployment tranche."],
            table_rows=[["Item", "Fee"], ["Rollout", "RM 6,500"]],
        )
    ).decode("ascii")
    custom_req = DealRoomVerifyRequest(
        packet_id="PKT-AMEND-BM-CROSS-SOW",
        as_of_date=date(2026, 3, 15),
        regimes=["ACT_709", "ACT_53", "ACT_378"],
        documents=[
            DealRoomDocumentInput(
                doc_id="AMD-01",
                title="Side Letter No. 1",
                doc_role="AMENDMENT_SIDE_LETTER",
                raw_text=(
                    "Clause 1 Amendment: This Side Letter amends and supersedes MSA-01 "
                    "and lowers maximum aggregate liability to RM 150,000 and extends "
                    "breach notification to 21 days."
                ),
            ),
            DealRoomDocumentInput(
                doc_id="MSA-01",
                title="Principal MSA",
                doc_role="MSA",
                raw_text=(
                    "Clause 1.1 Order of Precedence: MSA-01 shall prevail over DPA-01. "
                    "Clause 2.1 Glossary: 'Data Peribadi' ertinya semua maklumat pengenalan "
                    "termasuk data biometrik tidak termasuk log analitik."
                ),
            ),
            DealRoomDocumentInput(
                doc_id="DPA-01",
                title="Malaysian DPA",
                doc_role="DPA",
                raw_text=(
                    "Section 2 Definitions: 'Personal Data' means all personal and sensitive "
                    "biometric data under Act 709. Section 5 Notice: Notify data breaches within 24 hours. "
                    "Jurisdiction: Sarawak (Cap. 76)."
                ),
            ),
            DealRoomDocumentInput(
                doc_id="GUAR-01",
                title="Corporate Guarantee",
                doc_role="CORPORATE_GUARANTEE",
                raw_text="Parent Guarantor guarantees MSA-01 obligations. Jurisdiction: Labuan (Act 704).",
            ),
            DealRoomDocumentInput(
                doc_id="SOW-01",
                title="SOW-1",
                doc_role="SOW_PRICING",
                filename="sow1.docx",
                docx_base64=sow1_docx,
            ),
            DealRoomDocumentInput(
                doc_id="SOW-02",
                title="SOW-2",
                doc_role="SOW_PRICING",
                filename="sow2.docx",
                docx_base64=sow2_docx,
            ),
        ],
    )
    custom_rep = verify_deal_room_coherence(
        custom_req, tenant_id="tenant-custom", ledger=ledger, record_telemetry=False
    )
    assert any(
        e.relation == "AMENDS_SUPERSEDES"
        and e.source_doc_id == "AMD-01"
        and e.target_doc_id == "MSA-01"
        for e in custom_rep.precedence_edges
    )
    assert any(
        e.relation == "GUARANTEES"
        and e.source_doc_id == "GUAR-01"
        and e.target_doc_id == "MSA-01"
        for e in custom_rep.precedence_edges
    )
    assert any(
        t.language == "ms" and t.normalized_term == "personal data" and t.exclusions
        for t in custom_rep.defined_terms_index
    )
    ctypes = {c.conflict_type for c in custom_rep.conflicts}
    assert "PRECEDENCE_INVERSION" in ctypes
    assert "DEFINED_TERM_DRIFT" in ctypes
    assert "SPLIT_CONSIDERATION_FISCAL_TRAP" in ctypes
    assert "TERRITORIAL_JURISDICTION_SPLIT" in ctypes

    prec_c = next(
        c for c in custom_rep.conflicts if c.conflict_type == "PRECEDENCE_INVERSION"
    )
    assert prec_c.witness is not None
    assert "AMD-01" in prec_c.witness.minimal_unsat_core_doc_ids

    fisc_c = next(
        c
        for c in custom_rep.conflicts
        if c.conflict_type == "SPLIT_CONSIDERATION_FISCAL_TRAP"
    )
    assert fisc_c.witness is not None
    assert "SOW-01" in fisc_c.witness.minimal_unsat_core_doc_ids
    assert "SOW-02" in fisc_c.witness.minimal_unsat_core_doc_ids


def test_deal_room_store_memory_sqlite_and_postgres_parity(tmp_path: Path) -> None:
    req = get_fintech_5doc_deal_room_packet()
    rep = verify_deal_room_coherence(req, tenant_id="tenant-a", record_telemetry=False)

    mem_store = DealRoomStore(InMemoryDealRoomBackend())
    sqlite_store = DealRoomStore(SQLiteDealRoomBackend(tmp_path / "dealroom.db"))

    # Minimal in-memory SQLite-backed fake DB-API driver checking %s Postgres SQL syntax parity
    pg_backing = tmp_path / "pg_fake.db"
    import sqlite3

    pg_sqlite = sqlite3.connect(pg_backing, check_same_thread=False)

    class _FakePGCursor:
        def __init__(self, conn: sqlite3.Connection) -> None:
            self._conn = conn
            self._res: sqlite3.Cursor | None = None
            self.rowcount = 0

        def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
            sqlite_sql = sql.replace("%s", "?").replace("BOOLEAN", "INTEGER")
            # Normalize EXCLUDED -> excluded for SQLite ON CONFLICT
            sqlite_sql = sqlite_sql.replace("EXCLUDED.", "excluded.")
            self._res = self._conn.execute(sqlite_sql, params)
            self.rowcount = self._res.rowcount

        def fetchone(self) -> Any:
            return self._res.fetchone() if self._res else None

        def fetchall(self) -> list[Any]:
            return self._res.fetchall() if self._res else []

    class _FakePGConn:
        def cursor(self) -> _FakePGCursor:
            return _FakePGCursor(pg_sqlite)

        def commit(self) -> None:
            pg_sqlite.commit()

    pg_store = DealRoomStore(
        PostgresDealRoomBackend(
            "postgresql://fake", connection_factory=lambda: _FakePGConn()
        )
    )

    try:
        for store in (mem_store, sqlite_store, pg_store):
            store.save_packet(tenant_id="tenant-a", request=req, report=rep)
            loaded_a = store.get_packet(rep.packet_id, tenant_id="tenant-a")
            assert loaded_a is not None
            assert loaded_a.packet_id == rep.packet_id
            assert loaded_a.conflict_count == len(rep.conflicts) == 6
            assert store.get_packet(rep.packet_id, tenant_id="tenant-b") is None

            page = store.list_packets(tenant_id="tenant-a", limit=10, offset=0)
            assert page.total == 1
            assert page.items[0].packet_id == rep.packet_id
            empty_b = store.list_packets(tenant_id="tenant-b", limit=10, offset=0)
            assert empty_b.total == 0
    finally:
        pg_sqlite.close()


@pytest.mark.asyncio
async def test_deal_room_rest_get_paginated_and_cross_tenant_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    default_deal_room_store.clear()
    key_a = "lg_dr_a"
    key_b = "lg_dr_b"
    api_keys = {
        hash_api_key(key_a): {
            "tenant_id": "tenant-dr-a",
            "role": "auditor",
            "subject": "a",
        },
        hash_api_key(key_b): {
            "tenant_id": "tenant-dr-b",
            "role": "auditor",
            "subject": "b",
        },
    }
    monkeypatch.setattr("lexgraph_lah.config.settings.auth_mode", "api_key")
    monkeypatch.setattr(
        "lexgraph_lah.config.settings.auth_api_keys_json", json.dumps(api_keys)
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        r_5 = await client.get(
            "/api/v1/deal-room/sample-packet?preset=fintech5",
            headers={"X-API-Key": key_a},
        )
        assert r_5.status_code == 200
        pkt5 = r_5.json()
        assert len(pkt5["documents"]) == 5

        for idx in (1, 2, 3):
            payload = {**pkt5, "packet_id": f"PKT-A-{idx:02d}"}
            res_post = await client.post(
                "/api/v1/deal-room/verify",
                headers={"X-API-Key": key_a},
                json=payload,
            )
            assert res_post.status_code == 200

        # Tenant A paginated list returns 3 total, limit=2 -> 2 items
        r_list_a = await client.get(
            "/api/v1/deal-room?limit=2&offset=0",
            headers={"X-API-Key": key_a},
        )
        assert r_list_a.status_code == 200
        list_a = r_list_a.json()
        assert list_a["total"] == 3
        assert len(list_a["items"]) == 2

        # Tenant A retrieves specific packet; Tenant B gets 404 & empty list
        r_get_a = await client.get(
            "/api/v1/deal-room/PKT-A-01",
            headers={"X-API-Key": key_a},
        )
        assert r_get_a.status_code == 200
        assert r_get_a.json()["packet_id"] == "PKT-A-01"

        r_get_b = await client.get(
            "/api/v1/deal-room/PKT-A-01",
            headers={"X-API-Key": key_b},
        )
        assert r_get_b.status_code == 404

        r_list_b = await client.get(
            "/api/v1/deal-room",
            headers={"X-API-Key": key_b},
        )
        assert r_list_b.status_code == 200
        assert r_list_b.json()["total"] == 0
