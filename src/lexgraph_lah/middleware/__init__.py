"""Middleware components (lazy exports for fast package startup)."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from lexgraph_lah.middleware.pii_scrubber import (
        PIIScrubberMiddleware,
        scrub_malaysian_pii,
    )

__all__ = ["PIIScrubberMiddleware", "scrub_malaysian_pii"]

_LAZY = {
    "PIIScrubberMiddleware": (
        "lexgraph_lah.middleware.pii_scrubber",
        "PIIScrubberMiddleware",
    ),
    "scrub_malaysian_pii": (
        "lexgraph_lah.middleware.pii_scrubber",
        "scrub_malaysian_pii",
    ),
}


def __getattr__(name: str) -> Any:
    spec = _LAZY.get(name)
    if spec is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    val = getattr(importlib.import_module(spec[0]), spec[1])
    globals()[name] = val
    return val
