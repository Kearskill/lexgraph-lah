"""
Live PostgreSQL 16 and Neo4j 5 Integration Parity Tests.

Executed automatically in the CI `integration-backends` job against real
`postgres:16-alpine` and `neo4j:5-community` services. Skipped by default
during fast local/unit pytest runs unless `LEXGRAPH_RUN_LIVE_DB_TESTS=1`.
"""

from __future__ import annotations

import importlib
import os
import uuid
from datetime import date

import pytest

from lexgraph_lah.db.bootstrap import (
    NEO4J_BOOTSTRAP_STATEMENTS,
    bootstrap_neo4j_schema,
    bootstrap_postgres_schema,
)
from lexgraph_lah.graph.portfolio_scanner import PostgresPortfolioJobStore
from lexgraph_lah.graph.temporal_store import (
    InMemoryGraphBackend,
    Neo4jGraphBackend,
    TemporalGraphStore,
    _seed_default_corpus,
    create_temporal_store,
)
from lexgraph_lah.hitl.precedent_playbook import PostgresPlaybookBackend
from lexgraph_lah.schemas.domain import (
    ComplianceAttestationManifest,
    PortfolioJobStatusResponse,
    PrecedentPlaybookRule,
)
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    Ed25519AttestationSigner,
    PostgresAttestationBackend,
)

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.getenv("LEXGRAPH_RUN_LIVE_DB_TESTS") != "1",
        reason="Live Postgres/Neo4j integration tests require LEXGRAPH_RUN_LIVE_DB_TESTS=1",
    ),
]


def _pg_dsn() -> str:
    return os.getenv(
        "TEST_POSTGRES_DSN",
        "postgresql://lexgraph:ci-postgres-pass@127.0.0.1:5432/lexgraph",
    )


def _neo4j_backend() -> Neo4jGraphBackend:
    return Neo4jGraphBackend(
        uri=os.getenv("TEST_NEO4J_URI", "bolt://127.0.0.1:7687"),
        http_url=os.getenv("TEST_NEO4J_HTTP_URL", "http://127.0.0.1:7474"),
        user=os.getenv("TEST_NEO4J_USER", "neo4j"),
        password=os.getenv("TEST_NEO4J_PASSWORD", "ci-neo4j-pass"),
    )


def test_live_postgres_bootstrap_and_store_parity() -> None:
    """Verifies idempotent schema bootstrap + round-trips against live PostgreSQL 16."""
    dsn = _pg_dsn()
    first = bootstrap_postgres_schema(dsn)
    second = bootstrap_postgres_schema(dsn)
    assert first["healthy"] is True
    assert second["statements_executed"] == first["statements_executed"]

    signer = Ed25519AttestationSigner(seed="live-pg-ci-seed", key_id="ci-pg-v1")
    pg_backend = PostgresAttestationBackend(dsn)
    ledger = AttestationLedger(signer=signer, backend=pg_backend)
    ledger.clear()
    manifest = ComplianceAttestationManifest(
        manifest_id=f"ATT-PG-{uuid.uuid4().hex[:8]}",
        document_id="LIVE-PG-DOC-01",
        input_doc_sha256="1" * 64,
        graph_state_hash="2" * 64,
        as_of_date=date(2026, 3, 15),
        regimes=["ACT_709", "ACT_854"],
        territorial_scope="All Malaysia",
        is_verified_grounded=True,
    )
    ledger.record(manifest)
    verify = ledger.verify(manifest_id=manifest.manifest_id, manifest=manifest)
    assert verify.verified is True
    assert verify.signature_valid is True
    ledger.close()

    job_store = PostgresPortfolioJobStore(dsn)
    job = PortfolioJobStatusResponse(
        job_id=f"job-{uuid.uuid4().hex[:8]}",
        tenant_id="tenant-ci-pg",
        status="QUEUED",
        total_contracts=2,
        processed_contracts=0,
        created_at="2026-03-15T00:00:00+00:00",
    )
    job_store.save(job)
    loaded = job_store.get(job.job_id, tenant_id="tenant-ci-pg")
    assert loaded is not None
    assert loaded.job_id == job.job_id
    claimed = job_store.claim_job_by_id(job.job_id, "worker-ci-1", lease_seconds=30.0)
    assert claimed is not None and claimed.status == "RUNNING"

    playbook_backend = PostgresPlaybookBackend(dsn)
    rule = PrecedentPlaybookRule(
        rule_id=f"rule-{uuid.uuid4().hex[:8]}",
        tenant_id="tenant-ci-pg",
        ast_fingerprint="fp-ci-001",
        clause_archetype="pdpa_breach_notification",
        regimes=["ACT_709"],
        territorial_scope="All Malaysia",
        as_of_date=date(2026, 3, 15),
        tier_1_preferred="Notify Commissioner within 48 hours.",
        tier_2_fallback="Notify Commissioner within 72 hours.",
        tier_3_statutory_floor="Commissioner's Circular No. 2/2025: within 72 hours.",
        rationale="CI live Postgres parity rule.",
        attestation_manifest_id=manifest.manifest_id,
        created_by="ci-auditor",
        created_at="2026-03-15T00:00:00+00:00",
        updated_at="2026-03-15T00:00:00+00:00",
    )
    playbook_backend.upsert_rule(rule)
    assert len(playbook_backend.list_rules(tenant_id="tenant-ci-pg")) >= 1
    assert playbook_backend.list_rules(tenant_id="other-tenant") == []

    psycopg = importlib.import_module("psycopg")
    with psycopg.connect(dsn) as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT count(*) FROM information_schema.tables WHERE table_name = 'finops_usage_ledger'"
        )
        row = cur.fetchone()
        assert row is not None and int(row[0]) == 1


def test_live_neo4j_bootstrap_and_temporal_query_parity() -> None:
    """Verifies constraints, corpus sync & point-in-time parity against live Neo4j 5."""
    backend = _neo4j_backend()
    try:
        assert backend.health_check() is True
        boot1 = bootstrap_neo4j_schema(backend, sync_seed_graph=False)
        boot2 = bootstrap_neo4j_schema(backend, sync_seed_graph=False)
        assert boot1["statements_executed"] == len(NEO4J_BOOTSTRAP_STATEMENTS)
        assert boot2["statements_executed"] == len(NEO4J_BOOTSTRAP_STATEMENTS)

        mem_store = _seed_default_corpus(
            TemporalGraphStore(backend=InMemoryGraphBackend())
        )
        neo_store = create_temporal_store("neo4j", backend=backend, seed_defaults=True)

        target_date = date(2026, 3, 15)
        expected_ids = {
            n.node_id
            for n in mem_store.query_point_in_time(
                target_date,
                include_citations=False,
                include_containers=True,
                include_cases=True,
            )
        }
        neo_rows = neo_store.query_point_in_time_from_backend(as_of_date=target_date)
        neo_ids = {
            str(r["s"]["node_id"])
            for r in neo_rows
            if isinstance(r.get("s"), dict) and r["s"].get("node_id")
        }
        assert "PDPA-2010-SEC-9-V2" in neo_ids
        assert "PDPA-2010-SEC-9-V1" not in neo_ids
        assert expected_ids.issubset(neo_ids)

        pending_rows = neo_store.query_pending_commencement_from_backend(
            as_of_date=date(2026, 6, 15)
        )
        pending_ids = {
            str(r["s"]["node_id"])
            for r in pending_rows
            if isinstance(r.get("s"), dict) and r["s"].get("node_id")
        }
        assert "ACT-882-SEC-28-V1" in pending_ids
        assert "ACT-882-SEC-45-V1" in pending_ids
    finally:
        backend.close()
