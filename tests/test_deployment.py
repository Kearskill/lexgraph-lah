"""The files that run the server in containers agree with the code. No Docker needed."""

from __future__ import annotations

import re
import tomllib
from importlib.resources import files
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from lexgraph_lah import __version__
from lexgraph_lah.config import Settings, settings
from lexgraph_lah.main import app
from lexgraph_lah.mcp.jsonrpc import SERVER_INFO
from lexgraph_lah.telemetry.tracer import TelemetryRegistry, telemetry_registry

ROOT = Path(__file__).resolve().parents[1]
SETTINGS = {name.upper() for name in Settings.model_fields}
# Read by the compose file itself: they are part of an address, a port or a host name.
FOR_COMPOSE = {
    *("POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD"),
    *("LEXGRAPH_BIND_HOST", "LEXGRAPH_PORT", "LEXGRAPH_DOMAIN"),
}


def _api_service(compose: str) -> dict[str, Any]:
    text = (ROOT / compose).read_text(encoding="utf-8")
    service: dict[str, Any] = yaml.safe_load(text)["services"]["lexgraph-api"]
    return service


def _documented(example: str) -> set[str]:
    text = (ROOT / example).read_text(encoding="utf-8")
    return set(re.findall(r"^([A-Z][A-Z0-9_]*)=", text, re.MULTILINE))


def _fill_in(value: str, given: dict[str, str]) -> str:
    """What Docker Compose makes of `${NAME:-default}` and `${NAME:?message}`."""
    innermost = re.compile(r"\$\{(\w+)(?::([-?])([^${}]*))?\}")

    def replace(match: re.Match[str]) -> str:
        name, kind, text = match.groups()
        if found := given.get(name):
            return found
        assert kind != "?", text
        return text or ""

    while innermost.search(value):
        value = innermost.sub(replace, value)
    return value


def test_an_operator_can_set_everything_that_the_example_documents() -> None:
    environment = _api_service("docker-compose.prod.yml")["environment"]
    documented = _documented(".env.prod.example")

    assert set(environment) <= SETTINGS
    assert documented <= SETTINGS | FOR_COMPOSE
    for name in documented - FOR_COMPOSE:
        assert f"${{{name}:" in environment[name], name


def test_the_production_settings_are_valid_and_keep_the_data() -> None:
    secrets = {
        name: f"value-of-{name}"
        for name in ("POSTGRES_PASSWORD", "NEO4J_AUTH", "LEXGRAPH_API_KEYS")
        + ("JWT_SECRET", "LEXGRAPH_ATTESTATION_SEED", "PORTFOLIO_WEBHOOK_HMAC_SECRET")
    }
    environment = _api_service("docker-compose.prod.yml")["environment"]
    given = {name: _fill_in(str(v), secrets) for name, v in environment.items()}

    production = Settings(
        _env_file=None,  # type: ignore[call-arg]
        **{name.lower(): value for name, value in given.items()},  # type: ignore[arg-type]
    )

    dsn = "postgresql://lexgraph:value-of-POSTGRES_PASSWORD@postgres:5432/lexgraph"
    assert production.obligation_store_backend == "postgres"
    assert production.obligation_postgres_dsn == dsn
    assert production.deal_room_store_backend == "postgres"
    assert production.deal_room_postgres_dsn == dsn
    assert production.portfolio_webhook_hmac_secret.startswith("value-of-")
    assert production.max_request_bytes == settings.max_request_bytes
    assert production.phoenix_collector_endpoint == ""


def test_the_webhook_secret_has_no_default_in_production() -> None:
    """The default in the code is public: anyone could sign with it."""
    environment = _api_service("docker-compose.prod.yml")["environment"]

    with pytest.raises(AssertionError, match="PORTFOLIO_WEBHOOK_HMAC_SECRET is requi"):
        _fill_in(environment["PORTFOLIO_WEBHOOK_HMAC_SECRET"], {})


@pytest.mark.parametrize("compose", ["docker-compose.yml", "docker-compose.prod.yml"])
def test_the_health_check_uses_what_is_in_the_image(compose: str) -> None:
    """`uv` is only in the image that builds the dependencies."""
    assert _api_service(compose)["healthcheck"]["test"][:3] == ["CMD", "python", "-c"]


def test_the_version_is_the_same_everywhere() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    assert project["project"]["version"] == __version__
    assert app.version == __version__
    assert SERVER_INFO["version"] == __version__
    assert TestClient(app).get("/health").json()["version"] == __version__


def test_the_package_is_marked_as_typed() -> None:
    assert files("lexgraph_lah").joinpath("py.typed").is_file()


@pytest.mark.parametrize(("app_env", "calls"), [("production", 1), ("test", 0)])
def test_tracing_starts_with_the_server(
    monkeypatch: pytest.MonkeyPatch, app_env: str, calls: int
) -> None:
    """The image runs uvicorn itself, and tracing was only started by `main()`."""
    endpoints: list[str | None] = []
    monkeypatch.setattr(settings, "app_env", app_env)
    monkeypatch.setattr(
        telemetry_registry, "init_otel", lambda endpoint: endpoints.append(endpoint)
    )

    with TestClient(app):
        pass

    assert endpoints == [settings.phoenix_collector_endpoint] * calls


def test_without_a_collector_there_is_no_tracing() -> None:
    assert TelemetryRegistry().init_otel(endpoint="") is False
