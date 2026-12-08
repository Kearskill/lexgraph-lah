"""
Idempotent PostgreSQL 16 and Neo4j 5 Schema & Constraint Bootstrap.

Creates uniqueness constraints and temporal indexes in Neo4j plus relational tables
and indexes in PostgreSQL for portfolio leases, checkpoints, attestation chains,
tenant 3-tier playbooks, HITL reviews, and monthly FinOps usage ledgers.
"""

from __future__ import annotations

import argparse
import importlib
from collections.abc import Callable
from typing import Any

from lexgraph_lah.config import settings
from lexgraph_lah.graph.temporal_store import (
    CypherQueryBundle,
    Neo4jGraphBackend,
    create_temporal_store,
)

NEO4J_BOOTSTRAP_STATEMENTS: tuple[str, ...] = (
    (
        "CREATE CONSTRAINT statutory_node_id_unique IF NOT EXISTS "
        "FOR (n:StatutoryNode) REQUIRE n.node_id IS UNIQUE"
    ),
    (
        "CREATE INDEX statutory_node_temporal_idx IF NOT EXISTS "
        "FOR (n:StatutoryNode) ON (n.valid_from, n.valid_to)"
    ),
    (
        "CREATE INDEX statutory_node_act_status_idx IF NOT EXISTS "
        "FOR (n:StatutoryNode) ON (n.act_name, n.status)"
    ),
    (
        "CREATE INDEX statutory_node_gazette_idx IF NOT EXISTS "
        "FOR (n:StatutoryNode) ON (n.gazette_date)"
    ),
    (
        "CREATE INDEX statutory_node_regime_idx IF NOT EXISTS "
        "FOR (n:StatutoryNode) ON (n.regime_code, n.language)"
    ),
)

POSTGRES_BOOTSTRAP_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS portfolio_jobs (
        job_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        status TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_portfolio_jobs_tenant_status ON portfolio_jobs (tenant_id, status)",
    """
    CREATE TABLE IF NOT EXISTS portfolio_job_idempotency (
        tenant_id TEXT NOT NULL,
        idempotency_key TEXT NOT NULL,
        job_id TEXT NOT NULL,
        payload_fingerprint TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (tenant_id, idempotency_key)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS portfolio_job_requests (
        job_id TEXT PRIMARY KEY,
        request_json TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS portfolio_job_checkpoints (
        job_id TEXT NOT NULL,
        contract_id TEXT NOT NULL,
        impact_json TEXT NOT NULL,
        gazettes_json TEXT NOT NULL,
        statutes_json TEXT NOT NULL,
        is_hit BOOLEAN NOT NULL,
        PRIMARY KEY (job_id, contract_id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_portfolio_checkpoints_job ON portfolio_job_checkpoints (job_id)",
    """
    CREATE TABLE IF NOT EXISTS attestations (
        seq INTEGER PRIMARY KEY,
        manifest_id TEXT UNIQUE NOT NULL,
        document_id TEXT NOT NULL,
        input_doc_sha256 TEXT NOT NULL,
        graph_state_hash TEXT NOT NULL,
        as_of_date TEXT NOT NULL,
        regimes_json TEXT NOT NULL,
        territorial_scope TEXT NOT NULL,
        is_verified_grounded INTEGER NOT NULL,
        retry_count INTEGER NOT NULL,
        estimated_cost_usd DOUBLE PRECISION NOT NULL,
        estimated_cost_myr DOUBLE PRECISION NOT NULL,
        total_tokens INTEGER NOT NULL,
        model_used TEXT,
        trace_id TEXT,
        citation_span_ids_json TEXT NOT NULL,
        manifest_sha256 TEXT NOT NULL,
        prev_chain_hash TEXT NOT NULL,
        chain_hash TEXT NOT NULL,
        signature_b64 TEXT NOT NULL DEFAULT '',
        signing_key_id TEXT NOT NULL DEFAULT '',
        signature_algorithm TEXT NOT NULL DEFAULT 'Ed25519',
        recorded_at TEXT NOT NULL,
        telemetry_json TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_attestations_document_date ON attestations (document_id, as_of_date)",
    """
    CREATE TABLE IF NOT EXISTS precedent_playbook_rules (
        rule_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        ast_fingerprint TEXT NOT NULL,
        clause_archetype TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        PRIMARY KEY (tenant_id, rule_id)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_playbook_tenant_archetype ON precedent_playbook_rules (tenant_id, clause_archetype)",
    "CREATE INDEX IF NOT EXISTS idx_playbook_tenant_fp ON precedent_playbook_rules (tenant_id, ast_fingerprint)",
    """
    CREATE TABLE IF NOT EXISTS hitl_reviews (
        review_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        audit_session_id TEXT,
        manifest_id TEXT,
        recorded_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_hitl_reviews_tenant_recorded ON hitl_reviews (tenant_id, recorded_at)",
    """
    CREATE TABLE IF NOT EXISTS finops_usage_ledger (
        tenant_id TEXT NOT NULL,
        billing_month TEXT NOT NULL,
        total_runs INTEGER NOT NULL,
        cache_hit_runs INTEGER NOT NULL,
        deterministic_fallback_runs INTEGER NOT NULL,
        prompt_tokens INTEGER NOT NULL,
        completion_tokens INTEGER NOT NULL,
        total_tokens INTEGER NOT NULL,
        cumulative_cost_usd DOUBLE PRECISION NOT NULL,
        cumulative_cost_myr DOUBLE PRECISION NOT NULL,
        fx_rate_used DOUBLE PRECISION NOT NULL,
        fx_rate_source TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (tenant_id, billing_month)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_finops_ledger_month ON finops_usage_ledger (billing_month)",
    """
    CREATE TABLE IF NOT EXISTS deal_room_packets (
        tenant_id TEXT NOT NULL,
        packet_id TEXT NOT NULL,
        audit_session_id TEXT NOT NULL,
        as_of_date TEXT NOT NULL,
        overall_risk TEXT NOT NULL,
        is_coherent BOOLEAN NOT NULL,
        document_count INTEGER NOT NULL,
        conflict_count INTEGER NOT NULL,
        round_number INTEGER NOT NULL DEFAULT 1,
        previous_packet_id TEXT,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        PRIMARY KEY (tenant_id, packet_id)
    )
    """,
    "ALTER TABLE deal_room_packets ADD COLUMN IF NOT EXISTS round_number INTEGER NOT NULL DEFAULT 1",
    "ALTER TABLE deal_room_packets ADD COLUMN IF NOT EXISTS previous_packet_id TEXT",
    "CREATE INDEX IF NOT EXISTS idx_deal_room_tenant_updated ON deal_room_packets (tenant_id, updated_at)",
    "CREATE INDEX IF NOT EXISTS idx_deal_room_tenant_prev ON deal_room_packets (tenant_id, previous_packet_id)",
    """
    CREATE TABLE IF NOT EXISTS obligation_ledgers (
        tenant_id TEXT NOT NULL,
        ledger_id TEXT NOT NULL,
        version INTEGER NOT NULL,
        state_hash TEXT NOT NULL,
        chain_tip_hash TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        PRIMARY KEY (tenant_id, ledger_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS obligation_events (
        tenant_id TEXT NOT NULL,
        ledger_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        event_id TEXT NOT NULL,
        chain_hash TEXT NOT NULL,
        recorded_at TEXT NOT NULL,
        receipt_json TEXT NOT NULL,
        PRIMARY KEY (tenant_id, ledger_id, seq)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_obligation_ledgers_tenant_updated ON obligation_ledgers (tenant_id, updated_at)",
)


def bootstrap_neo4j_schema(
    backend: Neo4jGraphBackend | None = None,
    *,
    sync_seed_graph: bool = False,
) -> dict[str, Any]:
    """Idempotently creates Neo4j constraints/indexes and optionally syncs seed nodes."""
    owned = backend is None
    active_backend = backend or Neo4jGraphBackend()
    statements_executed = 0
    synced_items = 0
    try:
        for stmt in NEO4J_BOOTSTRAP_STATEMENTS:
            active_backend.execute_cypher(CypherQueryBundle(query=stmt, params={}))
            statements_executed += 1
        if sync_seed_graph:
            seeded = create_temporal_store(
                "neo4j", backend=active_backend, seed_defaults=True
            )
            synced_items = len(seeded.nodes) + len(seeded.edges)
        return {
            "backend": "neo4j",
            "statements_executed": statements_executed,
            "synced_items": synced_items,
            "healthy": active_backend.health_check(),
        }
    finally:
        if owned:
            active_backend.close()


def bootstrap_postgres_schema(
    dsn: str,
    *,
    connection_factory: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Idempotently creates PostgreSQL tables and indexes across LexGraph stores."""
    if connection_factory is not None:
        conn = connection_factory()
    else:
        psycopg = importlib.import_module("psycopg")
        conn = psycopg.connect(dsn)

    statements_executed = 0
    try:
        with conn.cursor() as cur:
            for stmt in POSTGRES_BOOTSTRAP_STATEMENTS:
                cur.execute(stmt.strip())
                statements_executed += 1
        conn.commit()
    finally:
        if hasattr(conn, "close"):
            conn.close()

    return {
        "backend": "postgres",
        "statements_executed": statements_executed,
        "healthy": True,
    }


def _collect_configured_postgres_dsns() -> list[str]:
    candidates = (
        settings.attestation_postgres_dsn,
        settings.portfolio_job_postgres_dsn,
        settings.playbook_postgres_dsn,
        settings.hitl_postgres_dsn,
        settings.finops_postgres_dsn,
        settings.deal_room_postgres_dsn,
        settings.obligation_postgres_dsn,
    )
    unique: list[str] = []
    seen: set[str] = set()
    for raw in candidates:
        cleaned = (raw or "").strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            unique.append(cleaned)
    return unique


def bootstrap_configured_backends() -> dict[str, Any]:
    """
    Bootstraps external PostgreSQL/Neo4j backends when configured; no-ops cleanly in
    default in-memory/SQLite mode so local development remains zero-dependency.
    """
    summary: dict[str, Any] = {"neo4j": None, "postgres": []}
    if settings.graph_backend.strip().lower() == "neo4j":
        summary["neo4j"] = bootstrap_neo4j_schema(sync_seed_graph=True)

    for dsn in _collect_configured_postgres_dsns():
        summary["postgres"].append(bootstrap_postgres_schema(dsn))
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Idempotent Neo4j 5 & PostgreSQL 16 schema bootstrap for lexgraph-lah."
    )
    parser.add_argument(
        "--neo4j",
        action="store_true",
        help="Apply Neo4j uniqueness constraints and temporal indexes.",
    )
    parser.add_argument(
        "--sync-seed-graph",
        action="store_true",
        help="Sync default Malaysian statutory seed nodes and edges to Neo4j.",
    )
    parser.add_argument(
        "--postgres-dsn",
        default="",
        help="Explicit PostgreSQL DSN to initialize with tables and indexes.",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Bootstrap all backends currently configured in environment settings.",
    )
    args = parser.parse_args(argv)

    if args.all or (not args.neo4j and not args.postgres_dsn):
        result = bootstrap_configured_backends()
        print(f"Bootstrapped configured backends: {result}")
        return 0

    if args.neo4j:
        neo_res = bootstrap_neo4j_schema(sync_seed_graph=args.sync_seed_graph)
        print(f"Neo4j bootstrap: {neo_res}")
    if args.postgres_dsn:
        pg_res = bootstrap_postgres_schema(args.postgres_dsn)
        print(f"Postgres bootstrap: {pg_res}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
