"""Hypothesis property-based test fixtures for formal verification."""

from __future__ import annotations

import os
from typing import Any

import pytest
from hypothesis import HealthCheck, settings
from hypothesis.errors import InvalidArgument

from lexgraph_lah.graph.deontic_solver import DeonticEnvelopeResolver
from lexgraph_lah.graph.temporal_store import (
    TemporalGraphStore,
    get_default_temporal_store,
)
from lexgraph_lah.security.attestation_ledger import AttestationLedger


def pytest_configure(config: Any) -> None:
    """Ensure Hypothesis profiles are active even when invoked directly inside `tests/property`."""
    try:
        settings.get_profile("fast")
    except InvalidArgument:
        settings.register_profile(
            "fast",
            max_examples=25,
            deadline=None,
            derandomize=True,
            suppress_health_check=[HealthCheck.too_slow],
        )
    try:
        settings.get_profile("marathon")
    except InvalidArgument:
        settings.register_profile(
            "marathon",
            max_examples=500,
            deadline=None,
            derandomize=False,
            suppress_health_check=[HealthCheck.too_slow],
        )
    use_marathon = bool(config.getoption("--run-fuzz", default=False)) or (
        os.getenv("HYPOTHESIS_PROFILE", "").strip().lower() == "marathon"
    )
    settings.load_profile("marathon" if use_marathon else "fast")


@pytest.fixture(scope="module")
def default_store() -> TemporalGraphStore:
    """Shared seeded Malaysian statutory temporal store (`224+` nodes)."""
    return get_default_temporal_store()


@pytest.fixture(scope="module")
def default_resolver(default_store: TemporalGraphStore) -> DeonticEnvelopeResolver:
    """Shared `DeonticEnvelopeResolver` bound to the default statutory corpus."""
    return DeonticEnvelopeResolver(default_store)


@pytest.fixture(scope="module")
def memory_ledger() -> AttestationLedger:
    """Shared in-memory Ed25519 attestation ledger to avoid disk I/O in 500x fuzzing."""
    return AttestationLedger(db_path=":memory:")
