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
from lexgraph_lah.storage.ddl import (
    NEO4J_BOOTSTRAP_STATEMENTS,
    POSTGRES_BOOTSTRAP_STATEMENTS,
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
