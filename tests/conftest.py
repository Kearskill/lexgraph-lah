"""Top-level pytest configuration registering custom CLI flags."""

from __future__ import annotations

import os
from typing import Any

from hypothesis import HealthCheck, settings


def pytest_addoption(parser: Any) -> None:
    """Register `--run-fuzz` flag to execute 500-example Hypothesis marathon runs."""
    parser.addoption(
        "--run-fuzz",
        action="store_true",
        default=False,
        help="Run Hypothesis property tests under the 500-example marathon profile.",
    )


def pytest_configure(config: Any) -> None:
    """Register and activate Hypothesis `fast` or `marathon` profile."""
    settings.register_profile(
        "fast",
        max_examples=25,
        deadline=None,
        derandomize=True,
        suppress_health_check=[HealthCheck.too_slow],
    )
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
    active = "marathon" if use_marathon else os.getenv("HYPOTHESIS_PROFILE", "fast")
    if active not in {"fast", "marathon"}:
        active = "fast"
    settings.load_profile(active)
