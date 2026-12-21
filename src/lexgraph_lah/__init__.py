"""LexGraph-LAH package exports with lazy app construction."""

import importlib
from typing import Any

__version__ = "2.1.0"
__all__ = ["__version__", "app", "create_app", "main"]


def __getattr__(name: str) -> Any:
    if name in __all__:
        _m = importlib.import_module("lexgraph_lah.main")
        globals().update({"app": _m.app, "create_app": _m.create_app, "main": _m.main})
        return getattr(_m, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
