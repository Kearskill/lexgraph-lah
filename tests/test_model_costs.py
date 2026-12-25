"""Costs belong to calls that were made, at the price of the model that answered."""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi.testclient import TestClient

from lexgraph_lah.agents import graph
from lexgraph_lah.config import Settings, settings
from lexgraph_lah.main import app
from lexgraph_lah.schemas.domain import ClauseExtractionList
from lexgraph_lah.telemetry import cost_tracker
from lexgraph_lah.telemetry.cost_tracker import (
    MODEL_PRICING_CATALOG,
    compute_telemetry_summary,
    get_model_pricing,
)


def test_a_live_call_is_priced_by_the_model_behind_its_tier(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(settings, "gemini_api_key", "a-real-key")
    monkeypatch.setattr(settings, "lexgraph_model_reasoning", "gemini-2.5-flash-lite")
    used = MODEL_PRICING_CATALOG["gemini-2.5-flash-lite"]
    for name in (
        "reasoning_tier",
        settings.complex_model_name,
        "gemini-2.5-flash-lite",
    ):
        assert get_model_pricing(name) == used, name


@pytest.mark.parametrize(
    ("day", "price"),
    [
        (datetime(2026, 12, 31, 23, 59, tzinfo=UTC), 0.75),
        (datetime(2027, 1, 1, tzinfo=UTC), 1.50),
    ],
)
def test_the_price_follows_the_published_dates(
    monkeypatch: pytest.MonkeyPatch, day: datetime, price: float
) -> None:
    clock = Mock(now=Mock(return_value=day))
    monkeypatch.setattr(cost_tracker, "datetime", clock)
    for name in ("gemini-3.8-flash", "gemini-2.5-pro"):  # the first answers for both
        assert get_model_pricing(name).input_cost_per_1m_usd == price, name


def test_the_default_models_are_ones_with_a_known_price() -> None:
    fields = Settings.model_fields
    for name in ("model_name", "lexgraph_model_fast", "lexgraph_model_reasoning"):
        assert fields[name].default in MODEL_PRICING_CATALOG, name


def test_a_check_without_a_model_costs_nothing() -> None:
    summary = compute_telemetry_summary(
        0, 0, 12.0, 0, True, model_name=settings.complex_model_name
    )
    assert summary.total_tokens == 0
    assert summary.estimated_cost_usd == summary.estimated_cost_myr == 0


def _checked() -> dict[str, Any]:
    body = {
        "document_id": "MODEL-NAME",
        "raw_text": "The Processor shall protect personal data.",
        "regimes": ["ACT_709"],
    }
    response = TestClient(app).post("/compliance/check?use_cache=false", json=body)
    assert response.status_code == 200, response.text
    result: dict[str, Any] = response.json()
    return result


def test_the_record_names_no_model_when_none_was_asked() -> None:
    record = _checked()["attestation_manifest"]
    assert record["model_used"] == "deterministic-rules-zero-token"


def test_the_record_names_the_model_that_answered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    answer = {
        "parsed": ClauseExtractionList(clauses=[]),
        "raw": SimpleNamespace(usage_metadata={"input_tokens": 9, "output_tokens": 3}),
    }
    asked = Mock(ainvoke=AsyncMock(return_value=answer))
    model = Mock(with_structured_output=Mock(return_value=asked))
    monkeypatch.setattr(graph, "get_llm", Mock(return_value=model))
    monkeypatch.setattr(settings, "gemini_api_key", "a-real-key")
    result = _checked()
    asked.ainvoke.assert_awaited()
    used = {settings.lexgraph_model_fast, settings.lexgraph_model_reasoning}
    assert result["attestation_manifest"]["model_used"] in used
    assert result["telemetry"]["model_name"] in used
    assert result["telemetry"]["total_tokens"] > 0


def test_only_older_models_are_told_a_temperature() -> None:
    assert graph.get_llm("gemini-3.5-flash-lite").temperature is None
    assert graph.get_llm("gemini-3.8-flash").temperature is None
    assert graph.get_llm("gemini-2.5-flash-lite").temperature == 0.0
