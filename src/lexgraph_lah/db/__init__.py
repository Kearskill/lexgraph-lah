"""Database schema and index bootstrap helpers for PostgreSQL and Neo4j backends."""

from lexgraph_lah.db.bootstrap import (
    NEO4J_BOOTSTRAP_STATEMENTS,
    POSTGRES_BOOTSTRAP_STATEMENTS,
    bootstrap_configured_backends,
    bootstrap_neo4j_schema,
    bootstrap_postgres_schema,
)

__all__ = [
    "NEO4J_BOOTSTRAP_STATEMENTS",
    "POSTGRES_BOOTSTRAP_STATEMENTS",
    "bootstrap_configured_backends",
    "bootstrap_neo4j_schema",
    "bootstrap_postgres_schema",
]
