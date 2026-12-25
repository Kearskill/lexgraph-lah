"""Docker-free unit tests for Stage 1 hardened Docker, Compose & DB bootstrap."""

from __future__ import annotations

import copy
import subprocess
import sys
import tomllib
from datetime import date
from importlib.metadata import packages_distributions
from pathlib import Path

import pytest
import yaml

from lexgraph_lah.config import Settings, settings
from lexgraph_lah.db.bootstrap import (
    NEO4J_BOOTSTRAP_STATEMENTS,
    POSTGRES_BOOTSTRAP_STATEMENTS,
    bootstrap_configured_backends,
    bootstrap_neo4j_schema,
    bootstrap_postgres_schema,
)
from lexgraph_lah.graph.temporal_store import Neo4jGraphBackend
from lexgraph_lah.schemas.domain import ComplianceAttestationManifest
from lexgraph_lah.security.attestation_ledger import (
    AttestationLedger,
    Ed25519AttestationSigner,
    build_chain_tip_signing_message,
)
from lexgraph_lah.security.auth import APIKeyRegistry
from scripts.verify_prod_config import (
    validate_compose_backend_drivers,
    validate_compose_dict,
    validate_dockerfile_text,
    validate_env_example_text,
    validate_prod_config,
    validate_pyproject_and_dockerfile_extras,
)

ROOT_DIR = Path(__file__).resolve().parents[1]


def test_prod_docker_and_compose_security_invariants_pass() -> None:
    """Static validator passes with zero security violations on repo artifacts."""
    violations = validate_prod_config(ROOT_DIR)
    assert violations == [], f"Unexpected security violations: {violations}"


def test_prod_compose_validator_rejects_security_regressions() -> None:
    """Static validator catches exposed DB ports, missing cap_drop, or hardcoded secrets."""
    raw = (ROOT_DIR / "docker-compose.prod.yml").read_text(encoding="utf-8")
    parsed = yaml.safe_load(raw)

    # 1. Exposed Postgres port regression
    mutated_port = copy.deepcopy(parsed)
    mutated_port["services"]["postgres"]["ports"] = ["5432:5432"]
    port_errors = validate_compose_dict(mutated_port, raw_text=raw)
    assert any("postgres" in err and "ports" in err for err in port_errors)

    # 2. Missing internal: true on db_net
    mutated_net = copy.deepcopy(parsed)
    mutated_net["networks"]["db_net"]["internal"] = False
    net_errors = validate_compose_dict(mutated_net, raw_text=raw)
    assert any("internal: true" in err for err in net_errors)

    # 3. Missing cap_drop: ALL on lexgraph-api
    mutated_cap = copy.deepcopy(parsed)
    mutated_cap["services"]["lexgraph-api"]["cap_drop"] = []
    cap_errors = validate_compose_dict(mutated_cap, raw_text=raw)
    assert any("cap_drop" in err for err in cap_errors)

    # 4. Forbidden default secret string & missing fail-fast :?
    bad_raw = raw.replace(
        "${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is required}", "lexgraph-dev-password"
    )
    secret_errors = validate_compose_dict(parsed, raw_text=bad_raw)
    assert any("lexgraph-dev-password" in err for err in secret_errors)

    # 5. Dockerfile and .env.prod.example regression checks
    bad_df = "FROM python:latest\nCMD python app.py\n"
    df_errors = validate_dockerfile_text(bad_df)
    assert len(df_errors) >= 4

    bad_env = "POSTGRES_PASSWORD=hardcoded\nNEO4J_AUTH=\n"
    env_errors = validate_env_example_text(bad_env)
    assert any("no hardcoded defaults" in err for err in env_errors)

    py_errs = validate_pyproject_and_dockerfile_extras(
        "[project]\ndependencies = []\n",
        "FROM python:3.12\nRUN uv sync --frozen --no-dev\n",
    )
    assert any("cryptography" in err for err in py_errs)
    assert any("optional-dependencies" in err for err in py_errs)
    assert any("INSTALL_EXTRAS" in err for err in py_errs)


def _production_distributions() -> set[str]:
    """Names of the packages that `uv sync --no-dev` installs, read from uv.lock."""
    lock = tomllib.loads((ROOT_DIR / "uv.lock").read_text(encoding="utf-8"))
    found: set[tuple[str, str]] = set()
    pending = [("lexgraph-lah", "")]
    while pending:
        name, extra = pending.pop()
        if (name, extra) in found:
            continue
        found.add((name, extra))
        for package in (p for p in lock["package"] if p["name"] == name):
            for dep in (
                package.get("optional-dependencies", {}).get(extra, [])
                if extra
                else package.get("dependencies", [])
            ):
                pending += [(dep["name"], e) for e in ("", *dep.get("extra", []))]
    return {name for name, _ in found}


def test_every_module_imports_with_production_dependencies_only() -> None:
    """Dev-only packages (as z3 once was) must not be needed to start the server or CLI."""
    production = _production_distributions()
    dev_only = [
        module
        for module, dists in packages_distributions().items()
        if not production & {d.lower().replace("_", "-") for d in dists}
    ]
    assert "pytest" in dev_only
    script = """
import importlib, pkgutil, sys
sys.modules.update(dict.fromkeys(sys.argv[1:]))  # None makes `import x` fail
import lexgraph_lah
for module in pkgutil.walk_packages(lexgraph_lah.__path__, "lexgraph_lah."):
    importlib.import_module(module.name)
"""
    result = subprocess.run(
        [sys.executable, "-c", script, *dev_only],
        check=False,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr[-2000:]


def test_requests_do_not_wait_for_an_unreachable_trace_collector() -> None:
    """The quick start runs without Phoenix; each request once took 40 s in that case."""
    script = """
import os, time
from fastapi.testclient import TestClient
from lexgraph_lah.main import app
from lexgraph_lah.telemetry.tracer import telemetry_registry
assert telemetry_registry.init_otel(endpoint="http://127.0.0.1:9/v1/traces")
client, start = TestClient(app), time.monotonic()
assert client.get("/health").status_code == 200
os._exit(0 if time.monotonic() - start < 20 else 1)
"""
    subprocess.run([sys.executable, "-c", script], check=True, timeout=120)


@pytest.mark.parametrize(
    ("install_extras", "missing_drivers"),
    [
        ("--extra enterprise", []),
        ("--extra postgres --extra neo4j", []),
        ("--extra postgres", ["neo4j"]),
        ("", ["psycopg", "neo4j"]),
    ],
)
def test_prod_compose_installs_a_driver_for_each_selected_backend(
    install_extras: str, missing_drivers: list[str]
) -> None:
    compose = yaml.safe_load(
        (ROOT_DIR / "docker-compose.prod.yml").read_text(encoding="utf-8")
    )
    compose["services"]["lexgraph-api"]["build"]["args"] = {
        "INSTALL_EXTRAS": install_extras
    }
    errors = validate_compose_backend_drivers(
        compose, (ROOT_DIR / "pyproject.toml").read_text(encoding="utf-8")
    )
    assert len(errors) == len(missing_drivers)
    for error, driver in zip(errors, missing_drivers, strict=True):
        assert f"`{driver}`" in error


def test_deterministic_ed25519_seed_across_restarts() -> None:
    """LEXGRAPH_ATTESTATION_SEED derives identical Ed25519 keypairs across instances."""
    s1 = Ed25519AttestationSigner(seed="prod-rotation-seed-2026", key_id="seed-v1")
    s2 = Ed25519AttestationSigner(seed="prod-rotation-seed-2026", key_id="seed-v1")
    s3 = Ed25519AttestationSigner(seed="different-seed-2026", key_id="seed-v1")

    assert s1.public_key_pem() == s2.public_key_pem()
    assert s1.public_key_pem() != s3.public_key_pem()

    ledger1 = AttestationLedger(signer=s1)
    ledger2 = AttestationLedger(signer=s2)
    manifest = ComplianceAttestationManifest(
        document_id="DOC-SEED-001",
        input_doc_sha256="a" * 64,
        graph_state_hash="b" * 64,
        as_of_date=date(2026, 3, 15),
        regimes=["ACT_709"],
        territorial_scope="All Malaysia",
        is_verified_grounded=True,
    )
    rec = ledger1.record(manifest)
    verify = ledger2.verify(manifest_id=rec.manifest_id, manifest=manifest)
    # ledger2 doesn't have the row in sqlite memory, but s2 verifies s1's tip signature directly
    assert verify.verified is False  # row missing in ledger2
    tip_msg = build_chain_tip_signing_message(
        seq=1,
        manifest_id=rec.manifest_id,
        manifest_sha256=rec.manifest_sha256,
        chain_hash=rec.chain_hash,
    )
    assert s2.verify(tip_msg, __import__("base64").b64decode(rec.signature_b64))


def test_settings_neo4j_auth_and_compact_api_keys() -> None:
    """Supports NEO4J_AUTH split and compact `LEXGRAPH_API_KEYS` env format."""
    cfg = Settings(neo4j_auth="neo4j/my-ultra-strong-secret")
    assert cfg.resolved_neo4j_credentials() == ("neo4j", "my-ultra-strong-secret")

    registry = APIKeyRegistry()
    spec = "raw-prod-secret-01:tenant-alpha:admin:partner-lead"
    hit = registry.lookup("raw-prod-secret-01", extra_json=spec)
    assert hit is not None
    assert hit["tenant_id"] == "tenant-alpha"
    assert hit["role"] == "admin"
    assert hit["subject"] == "partner-lead"
    assert registry.lookup("wrong-key", extra_json=spec) is None


def test_bootstrap_neo4j_and_postgres_schemas_idempotent() -> None:
    """Neo4j and Postgres schema bootstrappers execute all idempotent DDL statements cleanly."""
    executed_cypher: list[str] = []

    def _fake_cypher(query: str, _params: dict) -> list[dict]:
        executed_cypher.append(query)
        return []

    neo_backend = Neo4jGraphBackend(executor=_fake_cypher)
    neo_res = bootstrap_neo4j_schema(neo_backend, sync_seed_graph=False)
    assert neo_res["statements_executed"] == len(NEO4J_BOOTSTRAP_STATEMENTS)
    assert any("statutory_node_temporal_idx" in q for q in executed_cypher)

    executed_sql: list[str] = []

    class _FakeCursor:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def execute(self, stmt: str) -> None:
            executed_sql.append(stmt)

    class _FakeConn:
        def __init__(self) -> None:
            self.committed = False
            self.closed = False

        def cursor(self) -> _FakeCursor:
            return _FakeCursor()

        def commit(self) -> None:
            self.committed = True

        def close(self) -> None:
            self.closed = True

    fake_conn = _FakeConn()
    pg_res = bootstrap_postgres_schema(
        "postgresql://user:pass@postgres:5432/lexgraph",
        connection_factory=lambda: fake_conn,
    )
    assert pg_res["statements_executed"] == len(POSTGRES_BOOTSTRAP_STATEMENTS)
    assert fake_conn.committed is True
    assert fake_conn.closed is True
    assert any("finops_usage_ledger" in sql for sql in executed_sql)
    assert any("precedent_playbook_rules" in sql for sql in executed_sql)


def test_bootstrap_configured_backends_noop_in_memory_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """In default local memory/sqlite mode, startup bootstrap is a zero-cost no-op."""
    monkeypatch.setattr(settings, "graph_backend", "memory")
    monkeypatch.setattr(settings, "attestation_postgres_dsn", "")
    monkeypatch.setattr(settings, "portfolio_job_postgres_dsn", "")
    monkeypatch.setattr(settings, "playbook_postgres_dsn", "")
    monkeypatch.setattr(settings, "hitl_postgres_dsn", "")
    monkeypatch.setattr(settings, "finops_postgres_dsn", "")
    res = bootstrap_configured_backends()
    assert res == {"neo4j": None, "postgres": []}
