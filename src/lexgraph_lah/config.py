from datetime import date
from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_env: str = "development"
    gemini_api_key: str = "mock-key-for-ci"
    model_name: str = "gemini-3.5-flash-lite"
    fast_model_name: str = "gemini-4-hydrogen"
    complex_model_name: str = "gemini-4-neon"
    usd_to_myr_rate: float = 4.40
    phoenix_collector_endpoint: str = "http://localhost:6006/v1/traces"

    # Prices for a model that telemetry/cost_tracker.py doesn't list
    input_cost_per_1m_usd: float = 0.30
    output_cost_per_1m_usd: float = 2.50
    cached_input_cost_per_1m_usd: float = 0.03

    abstention_threshold: float = 0.78
    pii_scrub_enabled: bool = True
    attestation_db_path: str = ":memory:"

    # Phase 2: Graph persistence backend & OCR adapter
    graph_backend: str = "memory"
    neo4j_uri: str = "bolt://localhost:7687"
    neo4j_http_url: str = "http://localhost:7474"
    neo4j_user: str = "neo4j"
    neo4j_password: str = "lexgraph-dev-password"
    neo4j_database: str = "neo4j"
    ocr_provider: str = "none"

    # Phase 3: AuthN/RBAC, rate limiting, OOXML zip-bomb limits, PII vault, Ed25519 attestation
    env: str = "development"
    auth_mode: str = "disabled"
    auth_api_keys_json: str = ""
    jwt_secret: str = ""
    jwt_public_key_pem: str = ""
    jwt_issuer: str | None = None
    jwt_audience: str | None = None
    rate_limit_enabled: bool = False
    rate_limit_rpm: int = 120
    rate_limit_window_seconds: int = 60

    docx_max_uncompressed_bytes: int = 25 * 1024 * 1024
    docx_max_compression_ratio: float = 100.0
    docx_max_entries: int = 500

    pii_vault_backend: str = "memory"
    pii_vault_db_path: str = ":memory:"
    pii_vault_redis_url: str = "redis://localhost:6379/0"
    pii_vault_ttl_seconds: int = 1800
    pii_vault_encryption_key_b64: str = ""

    attestation_backend: str = "sqlite"
    attestation_postgres_dsn: str = ""
    attestation_ed25519_private_key_pem: str = ""
    attestation_ed25519_key_id: str = "lexgraph-ed25519-v1"

    # Phase 4: Production Gemini tier aliasing, LLM retry/backoff & live BNM FX adapter
    lexgraph_model_fast: str = "gemini-3.5-flash-lite"
    lexgraph_model_reasoning: str = "gemini-3.8-flash"
    llm_max_retries: int = 3
    llm_backoff_base_seconds: float = 0.5
    bnm_fx_enabled: bool = False
    bnm_fx_api_url: str = "https://api.bnm.gov.my/public/exchange-rate"
    bnm_fx_cache_ttl_seconds: int = 86400
    lexgraph_usd_myr_fallback: float | None = None

    # Phase 5: Firewall XML limits, durable portfolio jobs/webhooks, clause AST cache & tenant FinOps budget
    docx_max_xml_part_bytes: int = 5 * 1024 * 1024
    # Larger requests get HTTP 413. A file of 25 MB sent as base64 in JSON needs 34 MB.
    max_request_bytes: int = 50 * 1024 * 1024
    portfolio_job_store: str = "memory"
    portfolio_job_db_path: str = ":memory:"
    portfolio_job_postgres_dsn: str = ""
    portfolio_webhook_hmac_secret: str = "lexgraph-webhook-dev-secret"
    portfolio_webhook_timeout_seconds: float = 5.0
    portfolio_webhook_max_attempts: int = 3
    portfolio_webhook_backoff_base_seconds: float = 0.25
    clause_cache_backend: str = "memory"
    clause_cache_redis_url: str = "redis://localhost:6379/0"
    clause_cache_ttl_seconds: int = 3600
    lexgraph_tenant_monthly_budget_myr: float = 0.0
    lexgraph_budget_exceeded_policy: Literal["deterministic_fallback", "reject_429"] = (
        "deterministic_fallback"
    )

    # Phase 6: Hybrid retrieval embeddings, lease-based portfolio worker & HITL ledger
    embedding_provider: str = "subword"
    embedding_api_url: str = ""
    embedding_api_key: str = ""
    embedding_model: str = "text-embedding-004"
    embedding_dim: int = 256
    embedding_timeout_seconds: float = 10.0

    portfolio_worker_mode: Literal["embedded", "external"] = "embedded"
    portfolio_job_lease_seconds: float = 60.0
    portfolio_job_max_attempts: int = 3

    hitl_db_path: str = ":memory:"

    # Phase 7: Tenant-isolated Precedent Playbook store & counter-redline author defaults
    playbook_store_backend: str = "memory"
    playbook_db_path: str = ":memory:"
    playbook_postgres_dsn: str = ""
    counter_redline_default_author: str = "LexGraph Counsel"
    counter_redline_default_initials: str = "LGC"

    # Production hardening, deterministic Ed25519 seed, Word Add-in & DB bootstrap
    lexgraph_api_keys: str = ""
    lexgraph_attestation_seed: str = ""
    lexgraph_public_base_url: str = "https://localhost:8000"
    neo4j_auth: str = ""
    auto_bootstrap_db: bool = True
    finops_postgres_dsn: str = ""
    hitl_postgres_dsn: str = ""

    # v1.0.0: Multi-Document Deal-Room Store
    deal_room_store_backend: str = "memory"
    deal_room_db_path: str = ":memory:"
    deal_room_postgres_dsn: str = ""

    # The day the Cybercrimes Act 2026 [Act 889] starts. Empty until the Minister appoints one.
    act_889_commencement_date: date | None = None

    # v2.0.0: Post-signing Obligation Automaton Store
    obligation_store_backend: str = "memory"
    obligation_db_path: str = ":memory:"
    obligation_postgres_dsn: str = ""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    @field_validator("act_889_commencement_date", mode="before")
    @classmethod
    def _empty_means_no_date(cls, value: object) -> object:
        return value or None

    @property
    def is_production(self) -> bool:
        return (
            self.env.strip().lower() == "production"
            or self.app_env.strip().lower() == "production"
        )

    def resolved_neo4j_credentials(self) -> tuple[str, str]:
        """Resolves `(user, password)` honoring `NEO4J_AUTH` (`user/password`) when configured."""
        raw_auth = (self.neo4j_auth or "").strip()
        if "/" in raw_auth and self.neo4j_password == "lexgraph-dev-password":
            user_part, pass_part = raw_auth.split("/", 1)
            if user_part.strip() and pass_part:
                return user_part.strip(), pass_part
        return self.neo4j_user, self.neo4j_password

    def resolved_api_keys_raw(self) -> str:
        """Returns configured API keys JSON or compact `LEXGRAPH_API_KEYS` string."""
        return (self.auth_api_keys_json or "").strip() or (
            self.lexgraph_api_keys or ""
        ).strip()


settings = Settings()
