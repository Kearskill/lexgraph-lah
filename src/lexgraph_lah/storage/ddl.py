"""Canonical PostgreSQL, SQLite, and Neo4j DDL definitions."""

from __future__ import annotations

NEO4J_BOOTSTRAP_STATEMENTS: tuple[str, ...] = (
    "CREATE CONSTRAINT statutory_node_id_unique IF NOT EXISTS FOR (n:StatutoryNode) REQUIRE n.node_id IS UNIQUE",
    "CREATE INDEX statutory_node_temporal_idx IF NOT EXISTS FOR (n:StatutoryNode) ON (n.valid_from, n.valid_to)",
    "CREATE INDEX statutory_node_act_status_idx IF NOT EXISTS FOR (n:StatutoryNode) ON (n.act_name, n.status)",
    "CREATE INDEX statutory_node_gazette_idx IF NOT EXISTS FOR (n:StatutoryNode) ON (n.gazette_date)",
    "CREATE INDEX statutory_node_regime_idx IF NOT EXISTS FOR (n:StatutoryNode) ON (n.regime_code, n.language)",
)

TABLE_DDL_PG: dict[str, tuple[str, ...]] = {
    "portfolio_jobs": (
        "CREATE TABLE IF NOT EXISTS portfolio_jobs (job_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, status TEXT NOT NULL, payload_json TEXT NOT NULL, updated_at TEXT NOT NULL)",
        "CREATE INDEX IF NOT EXISTS idx_portfolio_jobs_tenant_status ON portfolio_jobs (tenant_id, status)",
        "CREATE TABLE IF NOT EXISTS portfolio_job_idempotency (tenant_id TEXT NOT NULL, idempotency_key TEXT NOT NULL, job_id TEXT NOT NULL, payload_fingerprint TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (tenant_id, idempotency_key))",
        "CREATE TABLE IF NOT EXISTS portfolio_job_requests (job_id TEXT PRIMARY KEY, request_json TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS portfolio_job_checkpoints (job_id TEXT NOT NULL, contract_id TEXT NOT NULL, impact_json TEXT NOT NULL, gazettes_json TEXT NOT NULL, statutes_json TEXT NOT NULL, is_hit BOOLEAN NOT NULL, PRIMARY KEY (job_id, contract_id))",
        "CREATE INDEX IF NOT EXISTS idx_portfolio_checkpoints_job ON portfolio_job_checkpoints (job_id)",
    ),
    "attestations": (
        "CREATE TABLE IF NOT EXISTS attestations (seq INTEGER PRIMARY KEY, manifest_id TEXT UNIQUE NOT NULL, document_id TEXT NOT NULL, input_doc_sha256 TEXT NOT NULL, graph_state_hash TEXT NOT NULL, as_of_date TEXT NOT NULL, regimes_json TEXT NOT NULL, territorial_scope TEXT NOT NULL, is_verified_grounded INTEGER NOT NULL, retry_count INTEGER NOT NULL, estimated_cost_usd DOUBLE PRECISION NOT NULL, estimated_cost_myr DOUBLE PRECISION NOT NULL, total_tokens INTEGER NOT NULL, model_used TEXT, trace_id TEXT, citation_span_ids_json TEXT NOT NULL, manifest_sha256 TEXT NOT NULL, prev_chain_hash TEXT NOT NULL, chain_hash TEXT NOT NULL, signature_b64 TEXT NOT NULL DEFAULT '', signing_key_id TEXT NOT NULL DEFAULT '', signature_algorithm TEXT NOT NULL DEFAULT 'Ed25519', recorded_at TEXT NOT NULL, telemetry_json TEXT NOT NULL)",
        "CREATE INDEX IF NOT EXISTS idx_attestations_document_date ON attestations (document_id, as_of_date)",
    ),
    "precedent_playbook_rules": (
        "CREATE TABLE IF NOT EXISTS precedent_playbook_rules (rule_id TEXT NOT NULL, tenant_id TEXT NOT NULL, ast_fingerprint TEXT NOT NULL, clause_archetype TEXT NOT NULL, updated_at TEXT NOT NULL, payload_json TEXT NOT NULL, PRIMARY KEY (tenant_id, rule_id))",
        "CREATE INDEX IF NOT EXISTS idx_playbook_tenant_archetype ON precedent_playbook_rules (tenant_id, clause_archetype)",
        "CREATE INDEX IF NOT EXISTS idx_playbook_tenant_fp ON precedent_playbook_rules (tenant_id, ast_fingerprint)",
    ),
    "hitl_reviews": (
        "CREATE TABLE IF NOT EXISTS hitl_reviews (review_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, audit_session_id TEXT, manifest_id TEXT, recorded_at TEXT NOT NULL, payload_json TEXT NOT NULL)",
        "CREATE INDEX IF NOT EXISTS idx_hitl_reviews_tenant_recorded ON hitl_reviews (tenant_id, recorded_at)",
    ),
    "finops_usage_ledger": (
        "CREATE TABLE IF NOT EXISTS finops_usage_ledger (tenant_id TEXT NOT NULL, billing_month TEXT NOT NULL, total_runs INTEGER NOT NULL, cache_hit_runs INTEGER NOT NULL, deterministic_fallback_runs INTEGER NOT NULL, prompt_tokens INTEGER NOT NULL, completion_tokens INTEGER NOT NULL, total_tokens INTEGER NOT NULL, cumulative_cost_usd DOUBLE PRECISION NOT NULL, cumulative_cost_myr DOUBLE PRECISION NOT NULL, fx_rate_used DOUBLE PRECISION NOT NULL, fx_rate_source TEXT NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (tenant_id, billing_month))",
        "CREATE INDEX IF NOT EXISTS idx_finops_ledger_month ON finops_usage_ledger (billing_month)",
    ),
    "deal_room_packets": (
        "CREATE TABLE IF NOT EXISTS deal_room_packets (tenant_id TEXT NOT NULL, packet_id TEXT NOT NULL, audit_session_id TEXT NOT NULL, as_of_date TEXT NOT NULL, overall_risk TEXT NOT NULL, is_coherent BOOLEAN NOT NULL, document_count INTEGER NOT NULL, conflict_count INTEGER NOT NULL, round_number INTEGER NOT NULL DEFAULT 1, previous_packet_id TEXT, updated_at TEXT NOT NULL, payload_json TEXT NOT NULL, PRIMARY KEY (tenant_id, packet_id))",
        "ALTER TABLE deal_room_packets ADD COLUMN IF NOT EXISTS round_number INTEGER NOT NULL DEFAULT 1",
        "ALTER TABLE deal_room_packets ADD COLUMN IF NOT EXISTS previous_packet_id TEXT",
        "CREATE INDEX IF NOT EXISTS idx_deal_room_tenant_updated ON deal_room_packets (tenant_id, updated_at)",
        "CREATE INDEX IF NOT EXISTS idx_deal_room_tenant_prev ON deal_room_packets (tenant_id, previous_packet_id)",
    ),
    "obligation_ledgers": (
        "CREATE TABLE IF NOT EXISTS obligation_ledgers (tenant_id TEXT NOT NULL, ledger_id TEXT NOT NULL, version INTEGER NOT NULL, state_hash TEXT NOT NULL, chain_tip_hash TEXT NOT NULL, updated_at TEXT NOT NULL, payload_json TEXT NOT NULL, PRIMARY KEY (tenant_id, ledger_id))",
        "CREATE TABLE IF NOT EXISTS obligation_events (tenant_id TEXT NOT NULL, ledger_id TEXT NOT NULL, seq INTEGER NOT NULL, event_id TEXT NOT NULL, chain_hash TEXT NOT NULL, recorded_at TEXT NOT NULL, receipt_json TEXT NOT NULL, PRIMARY KEY (tenant_id, ledger_id, seq))",
        "CREATE INDEX IF NOT EXISTS idx_obligation_ledgers_tenant_updated ON obligation_ledgers (tenant_id, updated_at)",
    ),
    "pii_sessions": (
        "CREATE TABLE IF NOT EXISTS pii_sessions (tenant_id TEXT NOT NULL, audit_session_id TEXT NOT NULL, payload_b64 TEXT NOT NULL, expires_at REAL NOT NULL, PRIMARY KEY (tenant_id, audit_session_id))",
    ),
}

POSTGRES_BOOTSTRAP_STATEMENTS: tuple[str, ...] = tuple(
    stmt
    for key in (
        "portfolio_jobs",
        "attestations",
        "precedent_playbook_rules",
        "hitl_reviews",
        "finops_usage_ledger",
        "deal_room_packets",
        "obligation_ledgers",
    )
    for stmt in TABLE_DDL_PG[key]
)


def ddl_for(key: str, dialect: str = "sqlite") -> tuple[str, ...]:
    """Return DDL statements adapted for `sqlite` or `postgres`."""
    stmts = TABLE_DDL_PG[key]
    if dialect == "postgres":
        return stmts
    return tuple(
        s.replace("DOUBLE PRECISION", "REAL").replace("BOOLEAN", "INTEGER")
        for s in stmts
        if not s.lstrip().upper().startswith("ALTER TABLE")
    )
