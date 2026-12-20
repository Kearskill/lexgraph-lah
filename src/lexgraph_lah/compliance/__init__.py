"""Compliance scanners and caches (lazy exports for fast package startup)."""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from lexgraph_lah.compliance.pdpa_scanner import scan_pdpa_compliance

__all__ = ["scan_pdpa_compliance"]

_LAZY = {
    "scan_pdpa_compliance": (
        "lexgraph_lah.compliance.pdpa_scanner",
        "scan_pdpa_compliance",
    )
}


def __getattr__(name: str) -> Any:
    spec = _LAZY.get(name)
    if spec is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    val = getattr(importlib.import_module(spec[0]), spec[1])
    globals()[name] = val
    return val
